/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_acme — outbound HTTP/1.1-over-TLS client (M4b). See the header
 * for the contract. Flow per request:
 *
 *   parse URL -> resolve host (ngx_resolver) -> ngx_event_connect_peer ->
 *   TLS handshake (ngx_ssl, verify peer) -> write HTTP request -> read +
 *   parse response -> fire handler(NGX_OK) -> caller destroys the pool.
 *
 * Any failure logs a reason and fires handler(NGX_ERROR). The handler runs at
 * most once (guarded by r->done); the request owns no global state, so many
 * could run concurrently, though the ACME flow issues them one at a time.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_autocert_acme.h"

#include <openssl/x509v3.h>


#define NGX_AUTOCERT_RECV_MAX   (256 * 1024)   /* cap a CA response */
#define NGX_AUTOCERT_RECV_INIT  (16 * 1024)

#define NGX_AUTOCERT_DECHUNK_CHUNKS            0
#define NGX_AUTOCERT_DECHUNK_TRAILER_START     1
#define NGX_AUTOCERT_DECHUNK_TRAILER_NONEMPTY  2

#ifndef NGX_AUTOCERT_TEST_MEMMEM_VISIT
#define NGX_AUTOCERT_TEST_MEMMEM_VISIT()       (void) 0
#endif

/* Total wall-clock budget for reading one response body, independent of the
 * per-IO read timer (which resets on every NGX_AGAIN). Bounds a slow/dripping
 * peer; an ACME response is small, so 60 s is very generous. Overridable at
 * compile time (a test build can shrink it to exercise the slowloris abort). */
#ifndef NGX_AUTOCERT_READ_TOTAL
#define NGX_AUTOCERT_READ_TOTAL  (60 * 1000)   /* ms */
#endif

/* Limit for one whole request: DNS, connect, TLS handshake, send and read. The
 * phases have their own, shorter timers; this bounds their sum, and a peer that
 * takes the request body a few bytes at a time. A test build can shrink it. */
#ifndef NGX_AUTOCERT_REQUEST_TOTAL
#define NGX_AUTOCERT_REQUEST_TOTAL  (150 * 1000)   /* ms */
#endif

/* "autocert_pqc require" needs the OpenSSL 3.5 peer signature getter (an
 * SSL_ctrl macro) plus the 3.0 group and verified-chain getters. A CA group
 * that requires PQ transport refuses to start on any other backend. */
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined LIBRESSL_VERSION_NUMBER \
     && defined SSL_get0_peer_signature_name)
#define NGX_AUTOCERT_ACME_PQC_VERIFY  1
#endif


typedef struct ngx_autocert_acme_addr_s {
    ngx_sockaddr_t  sockaddr;
    socklen_t       socklen;
} ngx_autocert_acme_addr_t;


static ngx_int_t ngx_autocert_acme_parse_url(ngx_autocert_acme_request_t *r);
static ngx_int_t ngx_autocert_acme_read_url(ngx_autocert_acme_request_t *r);
static ngx_int_t ngx_autocert_acme_check_origin(ngx_autocert_acme_request_t *r);
static ngx_str_t ngx_autocert_acme_log_safe(ngx_pool_t *pool, ngx_str_t *src);
static ngx_int_t ngx_autocert_acme_url_part_safe(ngx_str_t *s);
static void ngx_autocert_acme_total_handler(ngx_event_t *ev);
static void ngx_autocert_acme_resolve_handler(ngx_resolver_ctx_t *ctx);
static ngx_int_t ngx_autocert_acme_connect(ngx_autocert_acme_request_t *r,
    struct sockaddr *sockaddr, socklen_t socklen);
static void ngx_autocert_acme_connect_next(ngx_autocert_acme_request_t *r);
static void ngx_autocert_acme_connect_handler(ngx_event_t *ev);
static void ngx_autocert_acme_connect_failed(ngx_autocert_acme_request_t *r,
    ngx_err_t err, ngx_uint_t timedout);
static ngx_int_t ngx_autocert_acme_ssl_init(ngx_autocert_acme_request_t *r);
static void ngx_autocert_acme_ssl_handshake_handler(ngx_connection_t *c);
#if (NGX_AUTOCERT_ACME_PQC_VERIFY)
static ngx_int_t ngx_autocert_acme_verify_pqc(ngx_autocert_acme_request_t *r,
    SSL *ssl);
#endif
static ngx_int_t
ngx_autocert_acme_build_request( ngx_autocert_acme_request_t *r );
static void ngx_autocert_acme_write_handler(ngx_event_t *ev);
static void ngx_autocert_acme_read_handler(ngx_event_t *ev);
static ngx_int_t ngx_autocert_acme_parse_response(
    ngx_autocert_acme_request_t *r);
static ngx_int_t ngx_autocert_acme_dechunk(ngx_autocert_acme_request_t *r);
static void ngx_autocert_acme_finalize(ngx_autocert_acme_request_t *r,
    ngx_int_t rc);

/*
 * Every in-flight ACME request. There can be more than one: the retry kick
 * registers a dead CA's account while an order of a live CA is running. Once
 * ngx_autocert_acme_request() returns NGX_OK an async resolver/connect/read/
 * write event is armed and owns *r, whose handler uses an account or order the
 * driver will destroy. On a `master_process off` reload the driver tears those
 * down while the process keeps running, so a pending event would fire on freed
 * memory. Reload therefore cancels every request on this queue (close its
 * connection / stop its resolve) BEFORE the pools die. A request is linked just
 * before it can be armed and unlinked in finalize (the one completion choke
 * point every request passes through exactly once), on a synchronous start
 * failure, or by the cancel itself.
 */
static ngx_queue_t  ngx_autocert_acme_inflight = {
    &ngx_autocert_acme_inflight, &ngx_autocert_acme_inflight
};


/* The request structure is zeroed by its owner, so inflight.next is NULL
 * exactly when the request is not linked. Both calls may be repeated. The timer
 * for the whole request runs while it is linked; it is cancelable, so it does
 * not delay a worker that is shutting down. */
static void
ngx_autocert_acme_track(ngx_autocert_acme_request_t *r)
{
    if (r->inflight.next == NULL) {
        ngx_queue_insert_tail(&ngx_autocert_acme_inflight, &r->inflight);

        r->total.handler = ngx_autocert_acme_total_handler;
        r->total.data = r;
        r->total.log = r->log;
        r->total.cancelable = 1;
        ngx_add_timer(&r->total, NGX_AUTOCERT_REQUEST_TOTAL);
    }
}


static void
ngx_autocert_acme_untrack(ngx_autocert_acme_request_t *r)
{
    if (r->inflight.next != NULL) {
        ngx_queue_remove(&r->inflight);
        r->inflight.prev = NULL;
        r->inflight.next = NULL;

        if (r->total.timer_set) {
            ngx_del_timer(&r->total);
        }
    }
}


static void
ngx_autocert_acme_total_handler(ngx_event_t *ev)
{
    ngx_autocert_acme_request_t  *r = ev->data;

    ngx_log_error(NGX_LOG_ERR, r->log, 0,
                  "autocert: request to \"%V\" exceeded its total time limit",
                  &r->host);
    ngx_autocert_acme_finalize(r, NGX_ERROR);
}


ngx_int_t
ngx_autocert_acme_client_create(ngx_autocert_acme_client_t *client,
    ngx_cycle_t *cycle, ngx_str_t *trusted_cert, ngx_resolver_t *resolver,
    ngx_msec_t timeout)
{
    ngx_memzero(&client->ssl, sizeof(ngx_ssl_t));
    client->ssl.log = cycle->log;

    if (ngx_ssl_create(&client->ssl,
                       NGX_SSL_TLSv1_2|NGX_SSL_TLSv1_3, NULL)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0,
                      "autocert: ngx_ssl_create() failed");
        return NGX_ERROR;
    }

    /*
     * Verify the ACME server's certificate against the configured trust. A
     * non-empty trusted_cert is loaded explicitly with OpenSSL below; an empty
     * value uses OpenSSL's default CA paths. SSL_VERIFY_PEER enables chain
     * verification independently of loading those trust roots. The worker-0
     * driver has no config-time ngx_conf_t, so it cannot use
     * ngx_ssl_trusted_certificate(); ngx_http_autocert_resolve_ca_conf() makes
     * the configured path absolute during postconfiguration. The path is
     * NUL-terminated as a directive argument.
     */
    if (trusted_cert->len != 0) {
        if (SSL_CTX_load_verify_locations(client->ssl.ctx,
                                          (char *) trusted_cert->data, NULL)
            == 0)
        {
            ngx_ssl_error(
                NGX_LOG_EMERG, cycle->log, 0,
                "autocert: SSL_CTX_load_verify_locations(\"%V\") failed",
                trusted_cert );
            ngx_ssl_cleanup_ctx(&client->ssl);
            client->ssl.ctx = NULL;
            return NGX_ERROR;
        }
    }

    /*
     * Loading trust roots does not enable certificate verification; the SSL
     * context starts with SSL_VERIFY_NONE. Enable peer verification explicitly
     * so a self-signed impostor cannot pass. When trusted_cert is empty, load
     * OpenSSL's system default trust paths so public ACME certificates can
     * chain to their roots.
     */
    SSL_CTX_set_verify(client->ssl.ctx, SSL_VERIFY_PEER, NULL);
    /*
     * Generous chain depth. The chain length an ACME CA presents is outside our
     * control and changes without notice (cross-signed roots, extra
     * intermediates); a tight cap (was 2) would reject a perfectly valid CA
     * with a confusing "verify failed". Depth only bounds pathological chains —
     * peer identity is still enforced by SSL_VERIFY_PEER + the trust store +
     * the host check below — so a high value does not weaken security.
     */
    SSL_CTX_set_verify_depth(client->ssl.ctx, 100);

    if (trusted_cert->len == 0) {
        if (SSL_CTX_set_default_verify_paths(client->ssl.ctx) == 0) {
            ngx_log_error(
                NGX_LOG_EMERG, cycle->log, 0,
                "autocert: SSL_CTX_set_default_verify_paths() failed" );
            ngx_ssl_cleanup_ctx(&client->ssl);
            client->ssl.ctx = NULL;
            return NGX_ERROR;
        }
    }

    client->resolver = resolver;
    client->resolver_timeout = 30000;
    client->connect_timeout = timeout;
    client->timeout = timeout;

#if (NGX_AUTOCERT_TEST)
    /* Test builds only: AUTOCERT_TEST_CONNECT_TIMEOUT_MS shortens the TCP
     * connect timeout so e2e scenarios can walk several blackholed addresses
     * well inside the driver's kick-retry window. */
    {
        const char  *value = getenv("AUTOCERT_TEST_CONNECT_TIMEOUT_MS");
        ngx_int_t    ms;

        if (value != NULL) {
            ms = ngx_atoi((u_char *) value, ngx_strlen(value));
            if (ms > 0) {
                client->connect_timeout = (ngx_msec_t) ms;
            }
        }
    }
#endif

    client->log = cycle->log;
    ngx_str_null(&client->origin_host);
    client->origin_port = 0;
    client->origin_is_ipv6 = 0;
    client->origin_pinned = 0;
    client->magnolia_preset = 0;
    client->pqc_require = 0;

    return NGX_OK;
}


ngx_int_t
ngx_autocert_acme_client_set_origin(ngx_autocert_acme_client_t *client,
    ngx_pool_t *pool, ngx_str_t *dir_url, ngx_uint_t magnolia_preset,
    ngx_uint_t pqc_require)
{
    ngx_autocert_acme_request_t  probe;

    /*
     * Reuse the request URL parser to extract the authority of the configured
     * directory URL. parse_url only reads r->url and writes host/port/is_ipv6
     * (host becomes a NUL-terminated copy in r->pool), so a stack request with
     * just pool+url set is enough.
     */
    ngx_memzero(&probe, sizeof(ngx_autocert_acme_request_t));
    probe.pool = pool;
    probe.url = *dir_url;

    if (ngx_autocert_acme_read_url(&probe) != NGX_OK) {
        return NGX_ERROR;
    }

    client->origin_host = probe.host;     /* NUL-terminated pool copy */
    client->origin_port = probe.port;
    client->origin_is_ipv6 = probe.host_is_ipv6 ? 1 : 0;
    client->origin_pinned = 1;
    client->magnolia_preset = magnolia_preset ? 1 : 0;
    client->pqc_require = pqc_require ? 1 : 0;

#if !(NGX_AUTOCERT_ACME_PQC_VERIFY)
    if (client->pqc_require) {
        ngx_str_t  safe_url = ngx_autocert_acme_log_url(pool, dir_url);

        ngx_log_error(NGX_LOG_EMERG, client->log, 0,
                      "autocert: CA \"%V\" requires PQ transport, but this "
                      "TLS backend cannot report the negotiated group and "
                      "peer signature", &safe_url);
        return NGX_ERROR;
    }
#endif

    return NGX_OK;
}


/*
 * One character of a request target after RFC 3986 6.2.2.1-2 normalization:
 * an encoded unreserved character is its literal; any other escape is its
 * octet value with bit 8 set, whatever the case of its hex digits.
 */
static ngx_uint_t
ngx_autocert_acme_uri_unit(u_char **pos, u_char *last)
{
    u_char     *p, c;
    ngx_int_t   n;

    p = *pos;

    if (*p == '%' && last - p >= 3) {
        n = ngx_hextoi(p + 1, 2);
        if (n != NGX_ERROR) {
            *pos = p + 3;
            c = (u_char) n;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')
                || c == '-' || c == '.' || c == '_' || c == '~')
            {
                return c;
            }
            return 0x100 | c;
        }
    }

    *pos = p + 1;

    return *p;
}


static ngx_uint_t
ngx_autocert_acme_uri_equal(ngx_str_t *a, ngx_str_t *b)
{
    u_char  *pa, *pb, *la, *lb;

    pa = a->data;
    la = pa + a->len;
    pb = b->data;
    lb = pb + b->len;

    while (pa < la && pb < lb) {
        if (ngx_autocert_acme_uri_unit(&pa, la)
            != ngx_autocert_acme_uri_unit(&pb, lb))
        {
            return 0;
        }
    }

    return pa == la && pb == lb;
}


/*
 * Read the address of an IPv6 literal (without its brackets). NGX_ERROR when
 * the text is not one, a zone id included. ngx_inet6_addr() also takes a lone
 * ':' at either end and empty or zero-padded IPv4 octets, so those are refused
 * here first: only a valid literal may compare equal to another.
 */
static ngx_int_t
ngx_autocert_acme_ipv6_addr(ngx_str_t *host, u_char addr[16])
{
#if (NGX_HAVE_INET6)
    u_char  *p, *last;

    p = host->data;
    last = p + host->len;

    if (host->len < 2 || (p[0] == ':' && p[1] != ':')
        || (last[-1] == ':' && last[-2] != ':'))
    {
        return NGX_ERROR;
    }

    if (ngx_strlchr(p, last, '.') != NULL) {
        /* the IPv4 tail follows the last ':' */
        for (p = last; p > host->data && p[-1] != ':'; p--) { /* void */ }

        while (p != NULL) {
            if (p == last || *p == '.'
                || (*p == '0' && last - p > 1 && p[1] != '.'))
            {
                return NGX_ERROR;
            }
            p = ngx_strlchr(p, last, '.');
            if (p != NULL) {
                p++;
            }
        }
    }

    return ngx_inet6_addr(host->data, host->len, addr);
#else
    (void) host;
    (void) addr;

    return NGX_ERROR;
#endif
}


/*
 * Whether two parsed URL hosts are the same. IPv6 literals compare by address,
 * names and IPv4 addresses by text without case. A literal never equals a name
 * or an IPv4 address.
 */
static ngx_uint_t
ngx_autocert_acme_same_host(ngx_str_t *a, ngx_uint_t a_ipv6, ngx_str_t *b,
    ngx_uint_t b_ipv6)
{
    u_char  addr_a[16], addr_b[16];

    if (a_ipv6 != b_ipv6) {
        return 0;
    }

    if (a_ipv6) {
        return ngx_autocert_acme_ipv6_addr(a, addr_a) == NGX_OK
               && ngx_autocert_acme_ipv6_addr(b, addr_b) == NGX_OK
               && ngx_memcmp(addr_a, addr_b, 16) == 0;
    }

    return a->len == b->len && ngx_strncasecmp(a->data, b->data, a->len) == 0;
}


/*
 * NGX_OK when the URLs match, NGX_DECLINED when two parsed URLs differ, and
 * NGX_ERROR when either URL cannot be parsed or a host copy cannot be
 * allocated: the URLs may still name the same resource.
 */
static ngx_int_t
ngx_autocert_acme_compare_url(ngx_pool_t *pool, ngx_str_t *a, ngx_str_t *b,
    ngx_uint_t resource)
{
    ngx_autocert_acme_request_t  pa, pb;

    /* parse_url accepts only https://, so the scheme matches by construction.
     * Hosts are compared like the client origin pin. */
    ngx_memzero(&pa, sizeof(ngx_autocert_acme_request_t));
    ngx_memzero(&pb, sizeof(ngx_autocert_acme_request_t));
    pa.pool = pool;
    pa.url = *a;
    pb.pool = pool;
    pb.url = *b;

    if (ngx_autocert_acme_read_url(&pa) != NGX_OK
        || ngx_autocert_acme_read_url(&pb) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (pa.port != pb.port
        || !ngx_autocert_acme_same_host(&pa.host, pa.host_is_ipv6,
                                        &pb.host, pb.host_is_ipv6))
    {
        return NGX_DECLINED;
    }

    if (resource && !ngx_autocert_acme_uri_equal(&pa.uri, &pb.uri)) {
        return NGX_DECLINED;
    }

    return NGX_OK;
}


ngx_uint_t
ngx_autocert_acme_same_origin(ngx_pool_t *pool, ngx_str_t *a, ngx_str_t *b)
{
    return ngx_autocert_acme_compare_url(pool, a, b, 0) == NGX_OK;
}


/*
 * Same origin and the same path and query: two spellings of one resource,
 * such as a host in another case, an explicit default port, or an escaped
 * unreserved character. Dot segments are not removed; callers that must
 * catch them refuse such URLs instead.
 */
ngx_uint_t
ngx_autocert_acme_same_resource(ngx_pool_t *pool, ngx_str_t *a, ngx_str_t *b)
{
    return ngx_autocert_acme_compare_url(pool, a, b, 1) == NGX_OK;
}


/*
 * The same_resource comparison in three states, for a caller that may act
 * only on proof that the URLs differ.
 */
ngx_int_t
ngx_autocert_acme_compare_resource(ngx_pool_t *pool, ngx_str_t *a,
    ngx_str_t *b)
{
    return ngx_autocert_acme_compare_url(pool, a, b, 1);
}


void
ngx_autocert_acme_client_destroy(ngx_autocert_acme_client_t *client)
{
    if (client->ssl.ctx) {
        ngx_ssl_cleanup_ctx(&client->ssl);
        client->ssl.ctx = NULL;
    }
}


/*
 * Cancel every in-flight request WITHOUT invoking its completion handler. Used
 * by the `master_process off` reload path: the driver is about to destroy the
 * pools the handler closures live in, so any pending resolver/socket event must
 * be detached first, and the handlers (which would touch the dead-cycle driver
 * state) must NOT run. Mirrors the teardown half of
 * ngx_autocert_acme_finalize() but skips the r->handler call. Safe to call when
 * nothing is in flight (no-op). The queue head is read again for every request,
 * so a teardown step may start or finish another one.
 */
void
ngx_autocert_acme_cancel_inflight(void)
{
    ngx_queue_t                  *q;
    ngx_connection_t             *c;
    ngx_autocert_acme_request_t  *r;

    while (!ngx_queue_empty(&ngx_autocert_acme_inflight)) {
        q = ngx_queue_head(&ngx_autocert_acme_inflight);
        r = ngx_queue_data(q, ngx_autocert_acme_request_t, inflight);

        ngx_autocert_acme_untrack(r);
        r->done = 1;                   /* a late finalize must become a no-op */

        if (r->resolve) {
            ngx_resolve_name_done(r->resolve);
            r->resolve = NULL;
        }

        c = r->peer.connection;
        if (c) {
            if (c->ssl) {
                c->ssl->no_wait_shutdown = 1;
                c->ssl->no_send_shutdown = 1;
                (void) ngx_ssl_shutdown(c);
            }
            ngx_close_connection(c);
            r->peer.connection = NULL;
        }

        /*
         * The request pool is normally destroyed by the step's *_done handler,
         * but we suppress that handler here (done=1, no r->handler call).
         * Nothing else aliases this pool once the connection is closed:
         * c->pool == r->pool but ngx_close_connection() does not destroy
         * c->pool. `r` itself lives in this pool, so nothing may touch it after
         * this. Without it the pool leaks on every master_process-off reload
         * that lands with a request in flight.
         */
        ngx_destroy_pool(r->pool);
    }
}


ngx_int_t
ngx_autocert_acme_request(ngx_autocert_acme_request_t *r)
{
    ngx_int_t            rc;
    ngx_resolver_ctx_t  *ctx, temp;

    if (r->method.len == 0) {
        ngx_str_set(&r->method, "GET");
    }

    /* Debug log: runtime-gated (normally OFF), low-integrity stream. &r->url
     * is unvalidated but safe here since ngx_log_debug* is not emitted unless
     * explicitly enabled. Wrapping would add per-request allocation cost. */
    ngx_log_debug2(NGX_LOG_DEBUG_CORE, r->log, 0,
                   "autocert: request %V \"%V\"", &r->method, &r->url);

    if (ngx_autocert_acme_read_url(r) != NGX_OK) {
        ngx_str_t  safe_url = ngx_autocert_acme_log_url(r->pool, &r->url);

        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: invalid CA URL \"%V\"", &safe_url);
        return NGX_ERROR;
    }

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, r->log, 0,
                   "autocert: parsed URL host %V port %d uri %V",
                   &r->host, (int) r->port, &r->uri);

    if (ngx_autocert_acme_check_origin(r) != NGX_OK) {
        return NGX_ERROR;
    }

    r->content_length = -1;
    r->addrs = NULL;
    r->naddrs = 0;
    r->addr_start = 0;
    r->addr_tried = 0;

    /*
     * A literal IP host needs no DNS; ngx_parse_addr fast-paths it. Otherwise
     * start an async resolve; the handler continues to connect.
     */
    {
        ngx_addr_t  addr;

        r->host_is_ip = 0;
        if (ngx_parse_addr(r->pool, &addr, r->host.data, r->host.len)
            == NGX_OK)
        {
            r->host_is_ip = 1;
            ngx_log_debug1(NGX_LOG_DEBUG_CORE, r->log, 0,
                           "autocert: host %V is a literal IP, skip resolve",
                           &r->host);
            ngx_inet_set_port(addr.sockaddr, r->port);

            rc = ngx_autocert_acme_connect(r, addr.sockaddr, addr.socklen);

            if (rc == NGX_DECLINED) {
                /* A literal IP has no other address to fall back to. */
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: connect to \"%V\" failed",
                              &r->host);
                return NGX_ERROR;
            }

            return rc;
        }
    }

    if (r->client->resolver == NULL) {
        ngx_log_error(
            NGX_LOG_ERR, r->log, 0,
            "autocert: no resolver configured (set autocert_resolver) "
            "- cannot reach the ACME server \"%V\"",
            &r->host );
        return NGX_ERROR;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, r->log, 0,
                   "autocert: resolving host %V", &r->host);

    temp.name = r->host;

    ctx = ngx_resolve_start(r->client->resolver, &temp);
    if (ctx == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: ngx_resolve_start() failed for \"%V\"",
                      &r->host);
        return NGX_ERROR;
    }

    if (ctx == NGX_NO_RESOLVER) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: no resolver to resolve \"%V\"", &r->host);
        return NGX_ERROR;
    }

    ctx->name = r->host;
    ctx->handler = ngx_autocert_acme_resolve_handler;
    ctx->data = r;
    ctx->timeout = r->client->resolver_timeout;

    r->resolve = ctx;

    /*
     * Track the request NOW, before ngx_resolve_name(), for the same reason the
     * connect path tracks it before ssl_init (see the long comment at the
     * ngx_autocert_acme_track() call in ngx_autocert_acme_connect): nginx's
     * resolver can invoke ctx->handler SYNCHRONOUSLY (cached/quick name) and
     * still return NGX_OK, so resolve_handler -> connect -> ssl_init ->
     * finalize can run inline on this stack and the *_done handler may destroy
     * r->pool before ngx_resolve_name() returns. Tracking `r` AFTER the call
     * would therefore be a use-after-free: it would link a request in an
     * already-freed pool. finalize unlinks it on completion; the
     * sync-start-failure path just below unlinks it explicitly before the
     * caller frees the pool.
     */
    ngx_autocert_acme_track(r);         /* armed; cancelable on reload */

    if (ngx_resolve_name(ctx) != NGX_OK) {
        ngx_autocert_acme_untrack(r);
        r->resolve = NULL;
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: ngx_resolve_name() failed for \"%V\"",
                      &r->host);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Reject any byte outside the printable-ASCII range (control chars < 0x21,
 * or DEL 0x7f). Used to sanity-check CA-controlled URL parts before they are
 * trusted elsewhere (e.g. before logging or further parsing).
 */
static ngx_int_t
ngx_autocert_acme_url_part_safe(ngx_str_t *s)
{
    size_t  i;
    u_char  ch;

    for (i = 0; i < s->len; i++) {
        ch = s->data[i];
        if (ch < 0x21 || ch == 0x7f) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/*
 * Parse an absolute https:// URL into host/port/uri. Only https is accepted —
 * ACME is TLS-only. IPv6 literals in [..] are supported. Defaults: port 443,
 * uri "/". The authority ends at '/' or '?'; an empty path before a query is
 * sent as "/" (RFC 3986 6.2.3), so "https://h?q" requests "/?q".
 */
static ngx_int_t
ngx_autocert_acme_parse_url(ngx_autocert_acme_request_t *r)
{
    u_char  *p, *last, *host_start, *host_end, *colon;
    ngx_str_t  scheme = ngx_string("https://");

    if (r->url.len <= scheme.len
        || ngx_strncasecmp(r->url.data, scheme.data, scheme.len) != 0)
    {
        return NGX_ERROR;
    }

    p = r->url.data + scheme.len;
    last = r->url.data + r->url.len;

    if (p >= last) {
        return NGX_ERROR;
    }

    host_start = p;

    r->host_is_ipv6 = 0;

    if (*p == '[') {
        /* IPv6 literal: host is everything up to and including ']' minus
         * brackets */
        r->host_is_ipv6 = 1;
        host_start = p + 1;
        host_end = ngx_strlchr(p, last, ']');
        if (host_end == NULL) {
            return NGX_ERROR;
        }
        p = host_end + 1;       /* may point at ':', '/', '?' or end */
        colon = (p < last && *p == ':') ? p : NULL;

    } else {
        /* host runs until ':' (port), '/' (path), '?' (query) or end */
        host_end = p;
        while (host_end < last && *host_end != ':' && *host_end != '/'
               && *host_end != '?')
        {
            host_end++;
        }
        colon = (host_end < last && *host_end == ':') ? host_end : NULL;
        p = host_end;
    }

    if (host_end <= host_start) {
        return NGX_ERROR;
    }

    r->host.data = host_start;
    r->host.len = host_end - host_start;

    /* port */
    r->port = 443;
    if (colon) {
        u_char     *pe = colon + 1;
        ngx_int_t   n;

        while (pe < last && *pe != '/' && *pe != '?') {
            pe++;
        }
        /* "https://h:/" has an empty port: the default (RFC 3986 6.2.3). */
        if (pe != colon + 1) {
            n = ngx_atoi(colon + 1, pe - (colon + 1));
            if (n == NGX_ERROR || n < 1 || n > 65535) {
                return NGX_ERROR;
            }
            r->port = (in_port_t) n;
        }
        p = pe;
    }

    /* uri = remainder, "/" before a bare query, or "/" */
    if (p < last && *p == '/') {
        r->uri.data = p;
        r->uri.len = last - p;
    } else if (p == last) {
        ngx_str_set(&r->uri, "/");
    } else if (*p == '?') {
        r->uri.len = last - p + 1;
        r->uri.data = ngx_pnalloc(r->pool, r->uri.len);
        if (r->uri.data == NULL) {
            return NGX_ERROR;
        }
        r->uri.data[0] = '/';
        ngx_memcpy(r->uri.data + 1, p, last - p);
    } else {
        return NGX_ERROR;
    }

    if (ngx_autocert_acme_url_part_safe(&r->host) != NGX_OK
        || ngx_autocert_acme_url_part_safe(&r->uri) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /*
     * Re-point host at a NUL-terminated pool copy: SSL_set_tlsext_host_name
     * needs a C string, and host as sliced from the URL buffer is not
     * terminated. ngx_ssl_check_host / Host header use the (len,data) form, so
     * the copy serves both.
     */
    {
        u_char  *h = ngx_pnalloc(r->pool, r->host.len + 1);
        if (h == NULL) {
            return NGX_ERROR;
        }
        ngx_memcpy(h, r->host.data, r->host.len);
        h[r->host.len] = '\0';
        r->host.data = h;
    }

    return NGX_OK;
}


/*
 * parse_url for every caller: also refuse text in brackets that is not an
 * IPv6 address.
 */
static ngx_int_t
ngx_autocert_acme_read_url(ngx_autocert_acme_request_t *r)
{
    u_char  addr[16];

    if (ngx_autocert_acme_parse_url(r) != NGX_OK) {
        return NGX_ERROR;
    }

    if (r->host_is_ipv6
        && ngx_autocert_acme_ipv6_addr(&r->host, addr) != NGX_OK)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* Cap logged length so a hostile/misbehaving CA cannot flood the error log,
 * and JSON-escape control bytes (CR/LF included) so it cannot forge log
 * lines. ngx_escape_json's growth factor is bounded (worst case "\uXXXX",
 * 6x), so the pool allocation below cannot overflow for any capped input. */
#define NGX_AUTOCERT_LOG_MAX  256

static ngx_str_t
ngx_autocert_acme_log_safe(ngx_pool_t *pool, ngx_str_t *src)
{
    ngx_str_t   out;
    size_t      cap;
    uintptr_t   n;

    cap = src->len > NGX_AUTOCERT_LOG_MAX ? NGX_AUTOCERT_LOG_MAX : src->len;

    n = ngx_escape_json(NULL, src->data, cap);
    out.data = ngx_pnalloc(pool, cap + n);
    if (out.data == NULL) {
        out.len = 0;
        return out;
    }
    out.len = (size_t) ((u_char *) ngx_escape_json(out.data, src->data, cap)
                         - out.data);
    return out;
}

/*
 * log_safe for a URL or request URI above debug level: the query and fragment
 * are dropped, they can hold a CA token.
 */
ngx_str_t
ngx_autocert_acme_log_url(ngx_pool_t *pool, ngx_str_t *url)
{
    size_t     i;
    ngx_str_t  path = *url;

    for (i = 0; i < path.len; i++) {
        if (path.data[i] == '?' || path.data[i] == '#') {
            path.len = i;
            break;
        }
    }

    return ngx_autocert_acme_log_safe(pool, &path);
}

/*
 * A GET (directory, newNonce, renewalInfo) whose reply is not a success: the
 * caller only sees that something it needed is missing, so say which status
 * the CA sent. POST errors are reported with their problem document instead.
 */
static void
ngx_autocert_acme_log_get_status(ngx_autocert_acme_request_t *r)
{
    ngx_str_t  uri;

    if (r->status < 300 || ngx_strcasecmp(r->method.data, (u_char *) "GET")) {
        return;
    }

    uri = ngx_autocert_acme_log_url(r->pool, &r->uri);

    ngx_log_error(NGX_LOG_ERR, r->log, 0,
                  "autocert: GET \"%V\" from \"%V\" returned HTTP status %ui",
                  &uri, &r->host, r->status);
}


/* parse_url has already verified the HTTPS scheme and split the authority.
 * The Magnolia preset uses a second host for certificates and renewalInfo. */
static ngx_uint_t
ngx_autocert_acme_origin_matches(ngx_autocert_acme_request_t *r)
{
    ngx_autocert_acme_client_t  *c = r->client;
    static const ngx_str_t      magnolia_host =
        ngx_string("insecure.exp.magnolia-ca.dev");

    if (r->port == c->origin_port
        && ngx_autocert_acme_same_host(&r->host, r->host_is_ipv6 ? 1 : 0,
                                       &c->origin_host,
                                       c->origin_is_ipv6 ? 1 : 0))
    {
        return 1;
    }

    return c->magnolia_preset && !r->host_is_ipv6 && r->port == 443
           && r->host.len == magnolia_host.len
           && ngx_strncasecmp(r->host.data, magnolia_host.data,
                              r->host.len) == 0;
}


ngx_uint_t
ngx_autocert_acme_url_allowed(ngx_autocert_acme_client_t *client,
    ngx_pool_t *pool, ngx_str_t *url)
{
    ngx_autocert_acme_request_t  probe;

    if (client == NULL || !client->origin_pinned) {
        return 0;
    }

    ngx_memzero(&probe, sizeof(ngx_autocert_acme_request_t));
    probe.client = client;
    probe.pool = pool;
    probe.url = *url;

    return ngx_autocert_acme_read_url(&probe) == NGX_OK
           && ngx_autocert_acme_origin_matches(&probe);
}


static ngx_int_t
ngx_autocert_acme_check_origin(ngx_autocert_acme_request_t *r)
{
    ngx_autocert_acme_client_t  *c = r->client;

    if (c == NULL || !c->origin_pinned) {
        return NGX_OK;
    }

    if (!ngx_autocert_acme_origin_matches(r)) {
        ngx_str_t  safe_url = ngx_autocert_acme_log_url(r->pool, &r->url);

        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: ACME URL \"%V\" leaves the configured CA "
                      "origin (host \"%V\" port %ui); refusing",
                      &safe_url, &c->origin_host,
                      (ngx_uint_t) c->origin_port);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_autocert_acme_resolve_handler(ngx_resolver_ctx_t *ctx)
{
    ngx_autocert_acme_request_t  *r = ctx->data;
    ngx_uint_t                    i, n;
    ngx_autocert_acme_addr_t     *addrs;

    if (ctx->state) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: resolve \"%V\" failed: %s",
                      &r->host, ngx_resolver_strerror(ctx->state));
        ngx_resolve_name_done(ctx);
        r->resolve = NULL;
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    /* state==0 means success, for which the resolver guarantees naddrs>=1;
     * guard defensively so a contract violation can't read addrs[0] OOB. */
    if (ctx->naddrs == 0) {
        ngx_log_error( NGX_LOG_ERR, r->log, 0,
                       "autocert: resolve \"%V\" returned no addresses",
                       &r->host );
        ngx_resolve_name_done(ctx);
        r->resolve = NULL;
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, r->log, 0,
                   "autocert: resolve \"%V\" returned %ui address(es)",
                   &r->host, ctx->naddrs);

    /*
     * Copy EVERY resolved address out (one pool array, port set) before
     * releasing the resolver ctx, so a failed connect on one address can fall
     * through to the next: on an IPv4-only host a dual-stack CA's AAAA fails
     * connect() at once (ENETUNREACH -> NGX_DECLINED) while its A record
     * works, and a dead PoP behind a blackholed route only fails later, from
     * the connect handler. Oversized sockaddrs (a resolver contract
     * violation) are dropped rather than truncated.
     */
    if (ctx->naddrs > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_autocert_acme_addr_t)) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: resolve \"%V\" returned too many addresses",
                      &r->host);
        ngx_resolve_name_done(ctx);
        r->resolve = NULL;
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    addrs = ngx_palloc(r->pool, ctx->naddrs * sizeof(ngx_autocert_acme_addr_t));
    if (addrs == NULL) {
        ngx_resolve_name_done(ctx);
        r->resolve = NULL;
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    n = 0;
    for (i = 0; i < ctx->naddrs; i++) {
        if (ctx->addrs[i].socklen == 0
            || (size_t) ctx->addrs[i].socklen > sizeof(ngx_sockaddr_t))
        {
            continue;
        }
        ngx_memcpy(&addrs[n].sockaddr, ctx->addrs[i].sockaddr,
                   ctx->addrs[i].socklen);
        addrs[n].socklen = ctx->addrs[i].socklen;
        ngx_inet_set_port(&addrs[n].sockaddr.sockaddr, r->port);
        n++;
    }

    ngx_resolve_name_done(ctx);
    r->resolve = NULL;

    if (n == 0) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: resolve \"%V\" returned no usable address",
                      &r->host);
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    /*
     * Start at a random address (like nginx upstream does) rather than always
     * addrs[0]: a multi-homed ACME CA whose first record points at a dead/stale
     * PoP would otherwise fail every order on the same address.
     */
    r->addrs = addrs;
    r->naddrs = n;
    r->addr_start = (ngx_uint_t) ngx_random() % n;
    r->addr_tried = 0;

    ngx_autocert_acme_connect_next(r);
}


/*
 * Connect to the next untried resolved address, walking the rest once
 * (wrapping) while connects fail synchronously. Finalizes the request when no
 * address is left or post-connect setup fails. On return the request may
 * already have finalized (and its pool been destroyed), so callers must not
 * touch r afterwards.
 */
static void
ngx_autocert_acme_connect_next(ngx_autocert_acme_request_t *r)
{
    ngx_int_t                  rc;
    ngx_uint_t                 k;
    ngx_str_t                  text;
    ngx_autocert_acme_addr_t  *a;
    u_char                     buf[NGX_SOCKADDR_STRLEN];

    /* Without a limit for the whole walk, N blackholed addresses would take
     * N connect timeouts. */
    if (r->addr_tried == 0) {
        r->connect_deadline = ngx_current_msec
                              + 2 * r->client->connect_timeout;
    }

    while (r->addr_tried < r->naddrs) {
        if ((ngx_msec_int_t) (r->connect_deadline - ngx_current_msec) <= 0) {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: connect to \"%V\" failed: time limit "
                          "reached after %ui of %ui addresses",
                          &r->host, r->addr_tried, r->naddrs);
            ngx_autocert_acme_finalize(r, NGX_ERROR);
            return;
        }

        k = (r->addr_start + r->addr_tried) % r->naddrs;
        a = &r->addrs[k];
        r->addr_tried++;

        rc = ngx_autocert_acme_connect(r, &a->sockaddr.sockaddr, a->socklen);

        if (rc != NGX_DECLINED) {
            /* NGX_OK: the request now belongs to its event handlers and may
             * already have finalized inline (r->pool destroyed), so do not
             * touch r. NGX_ERROR: setup failed after the connect, which is
             * not an address problem. */
            if (rc != NGX_OK) {
                ngx_autocert_acme_finalize(r, NGX_ERROR);
            }
            return;
        }

        if (r->naddrs > 1) {
            text.len = ngx_sock_ntop(&a->sockaddr.sockaddr, a->socklen, buf,
                                     NGX_SOCKADDR_STRLEN, 0);
            text.data = buf;

            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: connect to \"%V\" address %V failed%s",
                          &r->host, &text,
                          r->addr_tried < r->naddrs
                          && (ngx_msec_int_t)
                             (r->connect_deadline - ngx_current_msec) > 0
                          ? ", trying next address" : "");
        }
    }

    if (r->naddrs > 1) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: connect to \"%V\" failed on all %ui "
                      "addresses", &r->host, r->naddrs);

    } else {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: connect to \"%V\" failed", &r->host);
    }

    ngx_autocert_acme_finalize(r, NGX_ERROR);
}


static ngx_int_t
ngx_autocert_acme_connect(ngx_autocert_acme_request_t *r,
    struct sockaddr *sockaddr, socklen_t socklen)
{
    ngx_int_t              rc;
    ngx_msec_t             timer, left, share, least;
    ngx_connection_t      *c;
    ngx_peer_connection_t *peer = &r->peer;

    peer->sockaddr = sockaddr;
    peer->socklen = socklen;
    peer->name = &r->host;
    peer->get = ngx_event_get_peer;
    peer->log = r->log;
    peer->log_error = NGX_ERROR_ERR;

    rc = ngx_event_connect_peer(peer);

    if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED) {
        /* Synchronous connect failure for THIS address: no connection and no
         * event exist yet, so the caller may try another address or report the
         * failure (it logs). */
        return NGX_DECLINED;
    }

    c = peer->connection;
    c->data = r;
    c->pool = r->pool;
    c->log = r->log;
    c->read->log = r->log;
    c->write->log = r->log;

    c->write->handler = ngx_autocert_acme_connect_handler;
    c->read->handler = ngx_autocert_acme_connect_handler;

    /*
     * Track the request NOW, before any call chain that can complete it. On the
     * fully-synchronous connect+handshake path ngx_autocert_acme_ssl_init() may
     * drive the handshake (and, on a loopback / same-host CA, even the write +
     * first read) inline, reaching ngx_autocert_acme_finalize() on this very
     * stack; finalize unlinks the request and the caller's handler may then
     * destroy r->pool. So we must NOT track `r` AFTER such a chain returns
     * (that would be a use-after-free). Track it once here (a no-op after a
     * resolve, which already did); finalize unlinks it; the sync-fail path
     * below unlinks it explicitly before the caller frees the pool.
     */
    ngx_autocert_acme_track(r);           /* armed; cancelable on reload */

    if (rc == NGX_AGAIN) {
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, r->log, 0,
                       "autocert: connect to \"%V\" in progress", &r->host);
        timer = r->client->connect_timeout;

        /* A resolved address gets an equal share of the time left among the
         * addresses still to try (this one included), at least 5s (a sixth of
         * a shorter connect timeout), but never more than the connect timeout
         * or the time left. A literal IP (naddrs 0) keeps the full timeout. */
        if (r->naddrs > 1) {
            left = r->connect_deadline - ngx_current_msec;
            share = left / (r->naddrs - r->addr_tried + 1);
            least = timer / 6 < 5000 ? timer / 6 : 5000;

            if (share < least) {
                share = least;
            }
            if (share < timer) {
                timer = share;
            }
            if (left < timer) {
                timer = left;
            }
        }

        ngx_add_timer(c->write, timer);
        return NGX_OK;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, r->log, 0,
                   "autocert: connected to \"%V\", starting TLS", &r->host);

    /*
     * rc == NGX_OK: connected immediately. If TLS setup fails synchronously
     * here (before any event is pending), tear the connection down ourselves
     * and report start-failure: the caller (request/resolve path) destroys the
     * request pool on NGX_ERROR, so no live event handler may reference r after
     * we return — unlink it first so the queue never dangles.
     * (The async + sync-finalize paths unlink it via finalize instead.)
     */
    if (ngx_autocert_acme_ssl_init(r) != NGX_OK) {
        ngx_autocert_acme_untrack(r);
        c = r->peer.connection;
        if (c) {
            if (c->ssl) {
                /* Dispose of TLS without arming another event. */
                c->ssl->no_wait_shutdown = 1;
                c->ssl->no_send_shutdown = 1;
                (void) ngx_ssl_shutdown(c);
            }
            ngx_close_connection(c);
            r->peer.connection = NULL;
        }
        return NGX_ERROR;
    }

    /* ssl_init returned NGX_OK: either the handshake is pending (r stays
     * tracked, handler fires later) or it finalized inline (finalize already
     * unlinked r, and its pool may be gone). Either way do NOT touch r here. */
    return NGX_OK;
}


static void
ngx_autocert_acme_connect_handler(ngx_event_t *ev)
{
    ngx_connection_t             *c = ev->data;
    ngx_autocert_acme_request_t  *r = c->data;

    if (ev->timedout) {
        ngx_autocert_acme_connect_failed(r, 0, 1);
        return;
    }

    /*
     * Confirm the nonblocking connect actually succeeded before starting TLS:
     * a failed connect also wakes the write event, and without this check the
     * failure would be misreported as a TLS error. Mirrors nginx upstream's
     * ngx_event_connect test.
     */
    {
        int        err = 0;
        socklen_t  len = sizeof(int);

        if ( getsockopt( c->fd, SOL_SOCKET, SO_ERROR, (void *) &err, &len ) ==
             -1 ) {
            err = ngx_socket_errno;
        }
        if (err) {
            ngx_autocert_acme_connect_failed(r, err, 0);
            return;
        }
    }

    /*
     * SO_ERROR is also 0 while the connect is still in progress. That happens
     * when a stale event reaches this connection: after an async failure the
     * read side reconnects, and a synchronous failure in between frees and
     * reuses the same connection slot again, so its instance bit is back to
     * the failed socket's value and that socket's pending write event passes
     * the stale check. Start TLS only once the socket has a peer; until then
     * keep waiting, with the connect timer still armed.
     */
    {
        ngx_sockaddr_t  sa;
        socklen_t       len = sizeof(ngx_sockaddr_t);

        if (getpeername(c->fd, &sa.sockaddr, &len) == -1) {
            ngx_err_t  err = ngx_socket_errno;

            if (err == NGX_ENOTCONN) {
                return;
            }
            ngx_autocert_acme_connect_failed(r, err, 0);
            return;
        }
    }

    if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    if (ngx_autocert_acme_ssl_init(r) != NGX_OK) {
        ngx_autocert_acme_finalize(r, NGX_ERROR);
    }
}


/*
 * An in-progress connect failed (err) or timed out. No TLS exists yet. With
 * one address (or a literal IP) report it and finalize as before. Otherwise
 * log this address, drop its connection (ngx_close_connection() also removes
 * its timers and posted events) and connect to the next untried address. The
 * request stays tracked throughout: nothing returns to the event loop between
 * the close and the next connect, so a reload cancel always sees the live
 * connection. Callers must not touch r afterwards.
 */
static void
ngx_autocert_acme_connect_failed(ngx_autocert_acme_request_t *r,
    ngx_err_t err, ngx_uint_t timedout)
{
    ngx_str_t  text;
    u_char     buf[NGX_SOCKADDR_STRLEN];

    if (r->naddrs <= 1) {
        if (timedout) {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: connect to \"%V\" timed out", &r->host);
        } else {
            ngx_log_error(NGX_LOG_ERR, r->log, err,
                          "autocert: connect to \"%V\" failed", &r->host);
        }
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    text.len = ngx_sock_ntop(r->peer.sockaddr, r->peer.socklen, buf,
                             NGX_SOCKADDR_STRLEN, 0);
    text.data = buf;

    ngx_log_error(NGX_LOG_ERR, r->log, err,
                  "autocert: connect to \"%V\" address %V %s%s",
                  &r->host, &text, timedout ? "timed out" : "failed",
                  r->addr_tried < r->naddrs
                  && (ngx_msec_int_t)
                     (r->connect_deadline - ngx_current_msec) > 0
                  ? ", trying next address" : "");

    if (r->peer.connection) {
        ngx_close_connection(r->peer.connection);
        r->peer.connection = NULL;
    }

    ngx_autocert_acme_connect_next(r);
}


/*
 * Note the peer's closure alert. Neither the ngx_ssl_recv() result nor
 * SSL_get_shutdown() tells it from a bare TCP close: nginx sets
 * SSL_OP_IGNORE_UNEXPECTED_EOF, which makes OpenSSL report both the same way.
 */
static void
ngx_autocert_acme_ssl_msg(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    ngx_autocert_acme_request_t  *r = arg;
    const u_char                 *alert = buf;

    (void) version;
    (void) ssl;

    if (!write_p && content_type == SSL3_RT_ALERT && len == 2
        && alert[1] == SSL_AD_CLOSE_NOTIFY)
    {
        r->close_notify = 1;
    }
}


static ngx_int_t
ngx_autocert_acme_ssl_init(ngx_autocert_acme_request_t *r)
{
    ngx_int_t          rc;
    ngx_connection_t  *c = r->peer.connection;

    if (ngx_ssl_create_connection(&r->client->ssl, c,
                                  NGX_SSL_BUFFER|NGX_SSL_CLIENT)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: ngx_ssl_create_connection() failed");
        return NGX_ERROR;
    }

    SSL_set_msg_callback(c->ssl->connection, ngx_autocert_acme_ssl_msg);
    SSL_set_msg_callback_arg(c->ssl->connection, r);

    /* SNI is for DNS hostnames, never a literal IP address. host is a
     * NUL-terminated pool copy (see parse_url). */
    if (!r->host_is_ip
        && SSL_set_tlsext_host_name(c->ssl->connection, (char *) r->host.data)
           == 0)
    {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: SSL_set_tlsext_host_name(\"%V\") failed",
                      &r->host);
        return NGX_ERROR;
    }

    rc = ngx_ssl_handshake(c);

    if (rc == NGX_AGAIN) {
        ngx_add_timer(c->read, r->client->timeout);
        c->ssl->handler = ngx_autocert_acme_ssl_handshake_handler;
        return NGX_OK;
    }

    /*
     * Synchronous handshake (rc == NGX_OK): drive the handshake handler inline.
     * This runs build_request + write_handler synchronously. Usually the reply
     * is not yet readable (a remote RTT away), so read_handler returns on the
     * first NGX_AGAIN and finalize fires later from the event loop. But on a
     * loopback / same-host CA the response CAN already be buffered, in which
     * case read_handler reads it to completion and ngx_autocert_acme_finalize()
     * runs on THIS stack. That is why ngx_autocert_acme_connect() tracks the
     * request BEFORE calling ssl_init and never afterward (finalize unlinks
     * it) — otherwise the inline-finalize path would leave a dangling queue
     * link. Callers must therefore treat completion as signalled by
     * the handler, not by the return value of ngx_autocert_acme_request().
     */
    ngx_autocert_acme_ssl_handshake_handler(c);
    return NGX_OK;
}


static void
ngx_autocert_acme_ssl_handshake_handler(ngx_connection_t *c)
{
    ngx_autocert_acme_request_t  *r = c->data;
    long                          rc;

    if (c->read->timedout) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: TLS handshake to \"%V\" timed out", &r->host);
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    if (!c->ssl->handshaked) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: TLS handshake to \"%V\" failed", &r->host);
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    /* Enforce certificate verification: reject an untrusted ACME server. */
    rc = SSL_get_verify_result(c->ssl->connection);
    if (rc != X509_V_OK) {
        ngx_log_error( NGX_LOG_ERR, r->log, 0,
                       "autocert: ACME server \"%V\" certificate verify failed "
                       "(%l: %s)",
                       &r->host, rc, X509_verify_cert_error_string( rc ) );
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    if (r->host_is_ip) {
        X509  *cert;

        cert = SSL_get_peer_certificate(c->ssl->connection);
        if (cert == NULL
            || X509_check_ip_asc(cert, (char *) r->host.data, 0) != 1)
        {
            if (cert != NULL) {
                X509_free(cert);
            }
            ngx_log_error(
                NGX_LOG_ERR, r->log, 0,
                "autocert: ACME server \"%V\" certificate name mismatch",
                &r->host );
            ngx_autocert_acme_finalize(r, NGX_ERROR);
            return;
        }
        X509_free(cert);

    } else if (ngx_ssl_check_host(c, &r->host) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: ACME server \"%V\" certificate name mismatch",
                      &r->host);
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

#if (NGX_AUTOCERT_ACME_PQC_VERIFY)
    /* Nothing is written, so no directory is read and no JWS is sent, until
     * a "require" CA has proven PQ transport on this connection. */
    if (r->client->pqc_require
        && ngx_autocert_acme_verify_pqc(r, c->ssl->connection) != NGX_OK)
    {
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }
#endif

    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    if (ngx_autocert_acme_build_request(r) != NGX_OK) {
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    c->write->handler = ngx_autocert_acme_write_handler;
    c->read->handler = ngx_autocert_acme_read_handler;

    ngx_autocert_acme_write_handler(c->write);
}


#if (NGX_AUTOCERT_ACME_PQC_VERIFY)

static ngx_uint_t
ngx_autocert_acme_pqc_name(const char *name, const char *const *list,
    ngx_uint_t n)
{
    ngx_uint_t  i;

    for (i = 0; name != NULL && i < n; i++) {
        if (ngx_strcmp(name, list[i]) == 0) {
            return 1;
        }
    }

    return 0;
}


/*
 * "autocert_pqc require": prove PQ transport after chain verification and the
 * host check passed, before this connection carries a request.
 *
 *  - Key exchange is one of the strict hybrid groups of
 *    NGX_AUTOCERT_REQUIRE_GROUPS.
 *  - CertificateVerify is ML-DSA. OpenSSL accepts a peer signature algorithm
 *    only when it matches the leaf key, so this also proves an ML-DSA leaf.
 *    A resumed session carries no CertificateVerify and fails here; the
 *    client never offers one anyway.
 *  - Every issuer in the verified path, through the trust anchor, holds an
 *    ML-DSA key, so every certificate signature in the path is ML-DSA. The
 *    path is the one OpenSSL built to a configured anchor, never the
 *    certificates the server merely sent.
 */
static ngx_int_t
ngx_autocert_acme_verify_pqc(ngx_autocert_acme_request_t *r, SSL *ssl)
{
    static const char *const  groups[] = {
        "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"
    };
    static const char *const  sigalgs[] = { "mldsa44", "mldsa65", "mldsa87" };
    static const char *const  keys[] = {
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"
    };

    int              i, n;
    EVP_PKEY        *pkey;
    ngx_uint_t       k;
    const char      *name;
    STACK_OF(X509)  *chain;

    name = SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl));
    if (!ngx_autocert_acme_pqc_name(name, groups, 3)) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: ACME server \"%V\" negotiated key exchange "
                      "\"%s\", not a PQ hybrid; refusing (autocert_pqc "
                      "require)", &r->host, name != NULL ? name : "unknown");
        return NGX_ERROR;
    }

    name = NULL;
    if (SSL_get0_peer_signature_name(ssl, &name) != 1
        || !ngx_autocert_acme_pqc_name(name, sigalgs, 3))
    {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: ACME server \"%V\" signed the handshake with "
                      "\"%s\", not ML-DSA; refusing (autocert_pqc require)",
                      &r->host, name != NULL ? name : "none");
        return NGX_ERROR;
    }

    chain = SSL_get0_verified_chain(ssl);
    n = chain != NULL ? sk_X509_num(chain) : 0;
    if (n <= 0) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: ACME server \"%V\" has no verified "
                      "certificate path; refusing (autocert_pqc require)",
                      &r->host);
        return NGX_ERROR;
    }

    for (i = 1; i < n; i++) {
        pkey = X509_get0_pubkey(sk_X509_value(chain, i));

        for (k = 0; pkey != NULL && k < 3; k++) {
            if (EVP_PKEY_is_a(pkey, keys[k])) {
                break;
            }
        }

        if (pkey == NULL || k == 3) {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: ACME server \"%V\" certificate path "
                          "has a classical issuer key at depth %d; refusing "
                          "(autocert_pqc require)", &r->host, i);
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}

#endif


static ngx_int_t
ngx_autocert_acme_build_request(ngx_autocert_acme_request_t *r)
{
    u_char  *p;
    size_t   len;
    ngx_str_t  ct = r->content_type;
    ngx_str_t  accept = r->accept;

    if (ct.len == 0) {
        ngx_str_set(&ct, "application/jose+json");
    }
    if (accept.len == 0) {
        ngx_str_set(&accept, "application/json");
    }

    /*
     * Minimal HTTP/1.1: request line, Host, User-Agent, Connection: close,
     * Accept, and for a body Content-Type + Content-Length. We always send
     * Connection: close so the response ends at EOF if no Content-Length.
     */
    /* Host header: include the port when it is not the https default (443),
     * per RFC 7230. ACME servers (e.g. Pebble) derive the directory endpoint
     * URLs from this header, so dropping a non-default port makes every
     * subsequent URL point at :443 and fail to connect. */
    len = r->method.len + 1 + r->uri.len + sizeof(" HTTP/1.1" CRLF) - 1
        + sizeof("Host: ") - 1 + r->host.len
        + (r->host_is_ipv6 ? 2 : 0)
        + (r->port != 443 ? sizeof(":65535") - 1 : 0)
        + sizeof(CRLF) - 1
        + sizeof("User-Agent: ngx-autocert" CRLF) - 1
        + sizeof("Accept: ") - 1 + accept.len + sizeof(CRLF) - 1
        + sizeof("Connection: close" CRLF) - 1
        + sizeof(CRLF) - 1;

    if (r->body.len) {
        len += sizeof("Content-Type: ") - 1 + ct.len + sizeof(CRLF) - 1
             + sizeof("Content-Length: ") - 1 + NGX_OFF_T_LEN + sizeof(CRLF) - 1
             + r->body.len;
    }

    r->send = ngx_create_temp_buf(r->pool, len);
    if (r->send == NULL) {
        return NGX_ERROR;
    }

    p = r->send->last;
    p = ngx_cpymem(p, r->method.data, r->method.len);
    *p++ = ' ';
    p = ngx_cpymem(p, r->uri.data, r->uri.len);
    p = ngx_cpymem(p, " HTTP/1.1" CRLF, sizeof(" HTTP/1.1" CRLF) - 1);
    p = ngx_cpymem(p, "Host: ", sizeof("Host: ") - 1);
    if (r->host_is_ipv6) {
        *p++ = '[';
    }
    p = ngx_cpymem(p, r->host.data, r->host.len);
    if (r->host_is_ipv6) {
        *p++ = ']';
    }
    if (r->port != 443) {
        p = ngx_sprintf(p, ":%d", (int) r->port);
    }
    p = ngx_cpymem(p, CRLF, sizeof(CRLF) - 1);
    p = ngx_cpymem(p, "User-Agent: ngx-autocert" CRLF,
                   sizeof("User-Agent: ngx-autocert" CRLF) - 1);
    p = ngx_cpymem(p, "Accept: ", sizeof("Accept: ") - 1);
    p = ngx_cpymem(p, accept.data, accept.len);
    p = ngx_cpymem(p, CRLF, sizeof(CRLF) - 1);
    p = ngx_cpymem(p, "Connection: close" CRLF,
                   sizeof("Connection: close" CRLF) - 1);

    if (r->body.len) {
        p = ngx_cpymem(p, "Content-Type: ", sizeof("Content-Type: ") - 1);
        p = ngx_cpymem(p, ct.data, ct.len);
        p = ngx_cpymem(p, CRLF, sizeof(CRLF) - 1);
        p = ngx_sprintf(p, "Content-Length: %uz" CRLF, r->body.len);
    }

    p = ngx_cpymem(p, CRLF, sizeof(CRLF) - 1);

    if (r->body.len) {
        p = ngx_cpymem(p, r->body.data, r->body.len);
    }

    r->send->last = p;

    return NGX_OK;
}


static void
ngx_autocert_acme_write_handler(ngx_event_t *ev)
{
    ngx_connection_t             *c = ev->data;
    ngx_autocert_acme_request_t  *r = c->data;
    ssize_t                       n;
    size_t                        size;

    /*
     * The request is fully sent once r->recv is allocated below. A spurious
     * later write event (some event methods keep the write event armed) must
     * not re-enter and clobber the receive buffer / response state.
     */
    if (r->recv != NULL) {
        return;
    }

    if (ev->timedout) {
        ngx_log_error(NGX_LOG_ERR, r->log, 0,
                      "autocert: send to \"%V\" timed out", &r->host);
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    while (r->send->pos < r->send->last) {
        size = r->send->last - r->send->pos;

        n = c->send(c, r->send->pos, size);

        if (n == NGX_AGAIN) {
            ngx_add_timer(c->write, r->client->timeout);
            if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
                ngx_autocert_acme_finalize(r, NGX_ERROR);
            }
            return;
        }

        if (n == NGX_ERROR) {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: send to \"%V\" failed", &r->host);
            ngx_autocert_acme_finalize(r, NGX_ERROR);
            return;
        }

        r->send->pos += n;
    }

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    /* request fully sent; allocate the receive buffer and wait for the reply */
    r->recv = ngx_create_temp_buf(r->pool, NGX_AUTOCERT_RECV_INIT);
    if (r->recv == NULL) {
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    /* Start the total-read deadline now (the response read begins here). Arm
     * the first read timer at the smaller of the per-IO timeout and the total
     * budget so a tiny (test) budget is honoured even if no byte ever arrives.
     */
    r->read_deadline = ngx_current_msec + NGX_AUTOCERT_READ_TOTAL;

    ngx_add_timer(c->read,
                  ngx_min((ngx_msec_t) NGX_AUTOCERT_READ_TOTAL,
                          r->client->timeout));

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    ngx_autocert_acme_read_handler(c->read);
}


static void
ngx_autocert_acme_read_handler(ngx_event_t *ev)
{
    ngx_connection_t             *c = ev->data;
    ngx_autocert_acme_request_t  *r = c->data;
    ssize_t                       n;
    size_t                        avail;
    ngx_buf_t                    *b = r->recv;

    if (ev->timedout) {
        if ((ngx_msec_int_t) (r->read_deadline - ngx_current_msec) <= 0) {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: read from \"%V\" exceeded the total time "
                          "budget", &r->host);
        } else {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: read from \"%V\" timed out", &r->host);
        }
        ngx_autocert_acme_finalize(r, NGX_ERROR);
        return;
    }

    if (b == NULL) {
        /* The request is still being sent, and the peer already sent something
         * (TLS 1.3 session tickets, for one). The write handler reads it once
         * the request is out; keep a level-triggered event off until then. */
        if (ngx_handle_read_event(ev, 0) != NGX_OK) {
            ngx_autocert_acme_finalize(r, NGX_ERROR);
        }
        return;
    }

    for ( ;; ) {

        avail = b->end - b->last;

        if (avail == 0) {
            /*
             * Grow the buffer. The common ACME response (order/authz JSON, a
             * cert chain) fits the RECV_INIT buffer in one read; growth is the
             * rare case. Geometric doubling would copy-and-abandon every
             * intermediate buffer (16K+32K+64K+128K) into the request pool,
             * which has no per-alloc free — dead memory until the request ends.
             * Instead jump straight to the RECV_MAX ceiling on the first grow,
             * so at most ONE buffer (the RECV_INIT one) is ever abandoned.
             */
            size_t      used = b->last - b->start;
            size_t      cap = NGX_AUTOCERT_RECV_MAX;
            u_char     *nb;

            if (cap <= (size_t) (b->end - b->start)) {
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: response from \"%V\" too large",
                              &r->host);
                ngx_autocert_acme_finalize(r, NGX_ERROR);
                return;
            }

            nb = ngx_palloc(r->pool, cap);
            if (nb == NULL) {
                ngx_autocert_acme_finalize(r, NGX_ERROR);
                return;
            }
            ngx_memcpy(nb, b->start, used);
            b->start = nb;
            b->pos = nb;
            b->last = nb + used;
            b->end = nb + cap;
            avail = b->end - b->last;
        }

        n = c->recv(c, b->last, avail);

        if (n == NGX_AGAIN) {
            ngx_msec_int_t  remaining;

            /* Bound the TOTAL read time: re-arming the per-IO timer on every
             * NGX_AGAIN turns it into an inactivity timeout a dripping peer can
             * hold open up to the recv cap. Abort once the deadline passes, and
             * cap the next timer at the remaining budget so a peer that goes
             * silent right before the deadline is still cut at it (not one full
             * per-IO timeout later). Signed diff is wraparound-safe. */
            remaining = (ngx_msec_int_t) (r->read_deadline - ngx_current_msec);
            if (remaining <= 0) {
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: read from \"%V\" exceeded the total "
                              "time budget", &r->host);
                ngx_autocert_acme_finalize(r, NGX_ERROR);
                return;
            }
            ngx_add_timer(c->read,
                          ngx_min((ngx_msec_t) remaining, r->client->timeout));
            if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
                ngx_autocert_acme_finalize(r, NGX_ERROR);
            }
            return;
        }

        if (n == NGX_ERROR) {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: read from \"%V\" failed", &r->host);
            ngx_autocert_acme_finalize(r, NGX_ERROR);
            return;
        }

        if (n == 0) {
            /* peer closed: response complete if we at least have headers */
            if (!r->headers_done) {
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: \"%V\" closed before full response",
                              &r->host);
                ngx_autocert_acme_finalize(r, NGX_ERROR);
                return;
            }
            /* A chunked body is only complete when the terminating zero chunk
             * was seen (parse returns NGX_DONE then). EOF before that is a
             * truncated download, not success. */
            if (r->chunked) {
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: \"%V\" closed before the final chunk",
                              &r->host);
                ngx_autocert_acme_finalize(r, NGX_ERROR);
                return;
            }
            /* If a Content-Length was advertised, EOF before it is satisfied is
             * a truncated response, not success. */
            if (r->content_length >= 0
                && (b->last - b->start) - (off_t) r->body_offset
                   < r->content_length)
            {
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: \"%V\" closed before full body "
                              "(%O of %O bytes)", &r->host,
                              (off_t) ((b->last - b->start) - r->body_offset),
                              r->content_length);
                ngx_autocert_acme_finalize(r, NGX_ERROR);
                return;
            }

            /* With no length the end of the connection is the end of the body,
             * so only the TLS closure alert proves that nothing was cut off
             * (RFC 9112 s9.8). */
            if (r->content_length < 0 && !r->close_notify) {
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: reply from \"%V\" may be cut off: it "
                              "has no length and the connection closed without "
                              "a TLS closure alert", &r->host);
                ngx_autocert_acme_finalize(r, NGX_ERROR);
                return;
            }

            /* Connection: close framing — EOF marks end of body */
            r->body_out.data = b->start + r->body_offset;
            r->body_out.len = (b->last - b->start) - r->body_offset;
            ngx_autocert_acme_log_get_status(r);
            ngx_autocert_acme_finalize(r, NGX_OK);
            return;
        }

        b->last += n;

        switch (ngx_autocert_acme_parse_response(r)) {
        case NGX_DONE:
            ngx_autocert_acme_log_get_status(r);
            ngx_autocert_acme_finalize(r, NGX_OK);
            return;
        case NGX_ERROR:
            ngx_autocert_acme_finalize(r, NGX_ERROR);
            return;
        default:                /* NGX_AGAIN: read more */
            break;
        }
    }
}


/*
 * Locate the first occurrence of needle in [hay, hay+n) WITHOUT relying on a
 * NUL terminator (the receive buffer is raw socket data, not a C string, so
 * ngx_strstr/ngx_strnstr must not be used on it). Returns NULL if not found.
 */
static u_char *
ngx_autocert_memmem(u_char *hay, size_t n, const char *needle, size_t m)
{
    u_char  *p;

    if (m == 0 || n < m) {
        return NULL;
    }

    for (p = hay; p <= hay + n - m; p++) {
        NGX_AUTOCERT_TEST_MEMMEM_VISIT();
        if (ngx_memcmp(p, needle, m) == 0) {
            return p;
        }
    }

    return NULL;
}


/*
 * Return the first value of a response header; see ngx_autocert_acme.h.
 */
ngx_str_t *
ngx_autocert_acme_header(ngx_autocert_acme_request_t *r, const char *name)
{
    ngx_autocert_acme_header_t  *h;
    ngx_uint_t                   i;
    size_t                       len;

    if (r->headers == NULL) {
        return NULL;
    }

    len = ngx_strlen(name);
    h = r->headers->elts;

    for (i = 0; i < r->headers->nelts; i++) {
        if (h[i].name.len == len
            && ngx_strncasecmp(h[i].name.data, (u_char *) name, len) == 0)
        {
            return &h[i].value;
        }
    }

    return NULL;
}


/* code_end is at or before eol, after the three status digits. */
static ngx_int_t
ngx_autocert_acme_status_separator(const u_char *code_end, const u_char *eol)
{
    return code_end == eol || *code_end == ' ';
}


/*
 * Incremental response parse. Returns NGX_DONE when a complete response is
 * available (Content-Length satisfied), NGX_AGAIN to read more, or NGX_ERROR on
 * a malformed response (the caller finalizes; this never finalizes itself, so
 * the read loop never touches freed memory after an error). Minimal: status
 * line (HTTP/1.0|1.1 + 3-digit code), headers (Content-Length interpreted,
 * Transfer-Encoding: chunked decoded), then body by length or de-chunked.
 * Bodies with neither are framed by Connection: close and end at EOF (handled
 * in the read handler). Interim (1xx) replies before the final one are skipped.
 */
static ngx_int_t
ngx_autocert_acme_parse_response(ngx_autocert_acme_request_t *r)
{
    ngx_buf_t  *b = r->recv;
    u_char     *start, *line, *eol, *hdr_end, *limit;
    size_t      total;

    if (!r->headers_done) {
        size_t     scan_from;
        size_t     back;
        ngx_int_t  code;

        const ssize_t  code_end = sizeof("HTTP/1.0 000") - 1;

        /* cap on interim (1xx) header blocks skipped before the final one */
        const size_t  interim_max = 16 * 1024;

        total = b->last - b->start;

        /* Until the final header block is found, body_offset is the start of
         * the block being read: 0, then the end of each skipped 1xx block. */
        for ( ;; ) {
            start = b->start + r->body_offset;

            /* Resume the CRLFCRLF search where the last read event left off
             * instead of re-scanning from the block start every time (O(N^2)
             * across incremental reads). Back off by up to (marker length - 1)
             * bytes so a boundary split across two reads (e.g. "...CRLF" in
             * one read, "CRLF..." in the next) is never skipped over, but not
             * into a skipped block. */
            back = sizeof(CRLF CRLF) - 2;
            scan_from = r->hdr_scan_pos > back ? r->hdr_scan_pos - back : 0;
            if (scan_from < r->body_offset) {
                scan_from = r->body_offset;
            }

            /* end of headers (CRLFCRLF) */
            hdr_end = ngx_autocert_memmem(b->start + scan_from,
                                          total - scan_from,
                                          CRLF CRLF, sizeof(CRLF CRLF) - 1);
            if (hdr_end == NULL) {
                /* Nothing to re-examine next time except the last (marker
                 * length - 1) bytes, which the backoff above re-includes. */
                r->hdr_scan_pos = total;
                return NGX_AGAIN;
            }
            hdr_end += sizeof(CRLF CRLF) - 1;

            /* A reason phrase must follow a space. Also accept CRLF
             * immediately after the code for compatibility. */
            eol = ngx_autocert_memmem(start, hdr_end - start, CRLF,
                                      sizeof(CRLF) - 1);
            if (eol == NULL
                || eol - start < code_end
                || ngx_strncmp(start, "HTTP/1.", sizeof("HTTP/1.") - 1) != 0
                || (start[7] != '0' && start[7] != '1')
                || start[8] != ' '
                || !ngx_autocert_acme_status_separator(start + code_end, eol))
            {
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: malformed status line from \"%V\"",
                              &r->host);
                return NGX_ERROR;
            }

            code = ngx_atoi(start + 9, 3);

            /* 101 is never valid here: the request does not send Upgrade. */
            if (code == NGX_ERROR || code < 100 || code > 599 || code == 101) {
                ngx_log_error( NGX_LOG_ERR, r->log, 0,
                               "autocert: bad status code from \"%V\"",
                               &r->host );
                return NGX_ERROR;
            }

            r->body_offset = hdr_end - b->start;

            if (code >= 200) {
                break;
            }

            /* interim reply (RFC 9110 s15.2): drop it with its headers */
            if (r->body_offset > interim_max) {
                ngx_log_error(NGX_LOG_ERR, r->log, 0,
                              "autocert: too many interim replies from \"%V\"",
                              &r->host);
                return NGX_ERROR;
            }
        }

        r->status = (ngx_uint_t) code;
        limit = hdr_end - (sizeof(CRLF) - 1);   /* last byte before CRLFCRLF */

        /* scan header lines */
        r->headers = ngx_array_create(r->pool, 8,
                                      sizeof(ngx_autocert_acme_header_t));
        if (r->headers == NULL) {
            return NGX_ERROR;
        }

        line = eol + sizeof(CRLF) - 1;
        while (line < limit) {
            u_char  *colon, *vend;

            eol = ngx_autocert_memmem(line, limit - line, CRLF,
                                      sizeof(CRLF) - 1);
            if (eol == NULL) {
                eol = limit;
            }

            /* end of the value, without trailing blanks */
            vend = eol;
            while (vend > line && (vend[-1] == ' ' || vend[-1] == '\t')) {
                vend--;
            }

            /* capture "Name: value" generically (value LWS-trimmed). A line
             * without a colon is malformed; skip it rather than abort. */
            colon = ngx_autocert_memmem(line, eol - line, ":", 1);
            if (colon != NULL && colon > line) {
                ngx_autocert_acme_header_t  *h;
                u_char                      *v = colon + 1;

                while (v < vend && (*v == ' ' || *v == '\t')) v++;

                h = ngx_array_push(r->headers);
                if (h == NULL) {
                    return NGX_ERROR;
                }

                /* Copy into the pool: the recv buffer can be reallocated as the
                 * body streams in (read handler grows it), which would dangle a
                 * pointer aliased into it. */
                h->name.len = colon - line;
                h->name.data = ngx_pnalloc(r->pool, h->name.len);
                h->value.len = vend - v;
                h->value.data = ngx_pnalloc(r->pool, h->value.len);
                if (h->name.data == NULL
                    || (h->value.len && h->value.data == NULL))
                {
                    return NGX_ERROR;
                }
                ngx_memcpy(h->name.data, line, h->name.len);
                ngx_memcpy(h->value.data, v, h->value.len);
            }

            if ((size_t) (eol - line) > sizeof("Content-Length:") - 1
                && ngx_strncasecmp(line, (u_char *) "Content-Length:",
                                   sizeof("Content-Length:") - 1) == 0)
            {
                u_char  *v = line + sizeof("Content-Length:") - 1;
                off_t    cl;

                while (v < vend && (*v == ' ' || *v == '\t')) v++;
                cl = ngx_atoof(v, vend - v);
                if (cl == NGX_ERROR || cl < 0
                    || (r->content_length >= 0 && r->content_length != cl))
                {
                    ngx_log_error(
                        NGX_LOG_ERR, r->log, 0,
                        "autocert: invalid/conflicting Content-Length "
                        "from \"%V\"",
                        &r->host );
                    return NGX_ERROR;
                }
                r->content_length = cl;

            } else if ( (size_t) ( eol - line ) >
                            sizeof( "Transfer-Encoding:" ) - 1 &&
                        ngx_strncasecmp( line, (u_char *) "Transfer-Encoding:",
                                         sizeof( "Transfer-Encoding:" ) - 1 ) ==
                            0 ) {
                u_char  *v = line + sizeof("Transfer-Encoding:") - 1;

                while (v < vend && (*v == ' ' || *v == '\t')) v++;

                /* Only "chunked" is supported (some ACME servers — Pebble — use
                 * it for the certificate download). Any other coding is
                 * rejected rather than mis-framed. */
                if ((size_t) (vend - v) == sizeof("chunked") - 1
                    && ngx_strncasecmp(v, (u_char *) "chunked",
                                       sizeof("chunked") - 1) == 0)
                {
                    r->chunked = 1;

                } else {
                    ngx_log_error(
                        NGX_LOG_ERR, r->log, 0,
                        "autocert: unsupported Transfer-Encoding from "
                        "\"%V\"",
                        &r->host );
                    return NGX_ERROR;
                }
            }

            line = eol + sizeof(CRLF) - 1;
        }

        if (r->chunked && r->content_length >= 0) {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: response from \"%V\" has both "
                          "Transfer-Encoding and Content-Length", &r->host);
            return NGX_ERROR;
        }

        r->headers_done = 1;
    }

    /* chunked transfer-coding (RFC 7230 §4.1): decode the accumulated body. */
    if (r->chunked) {
        ngx_int_t  rc = ngx_autocert_acme_dechunk(r);

        if (rc == NGX_ERROR) {
            ngx_log_error(NGX_LOG_ERR, r->log, 0,
                          "autocert: cannot decode the chunked body from "
                          "\"%V\"", &r->host);
        }
        return rc;
    }

    /* body by Content-Length */
    if (r->content_length >= 0) {
        off_t  have = (b->last - b->start) - r->body_offset;

        if (have >= r->content_length) {
            r->body_out.data = b->start + r->body_offset;
            r->body_out.len = (size_t) r->content_length;
            return NGX_DONE;
        }
        return NGX_AGAIN;
    }

    /* a 204 never has a body, so there is nothing to wait for */
    if (r->status == 204) {
        r->body_out.data = b->start + r->body_offset;
        r->body_out.len = 0;
        return NGX_DONE;
    }

    /* no Content-Length: wait for EOF (handled in read handler) */
    return NGX_AGAIN;
}


/*
 * Parse one hex chunk-size token from [p, eol) (RFC 7230 §4.1.1), tolerating a
 * trailing ";ext" / whitespace. Returns NGX_OK with *out set, or NGX_ERROR on
 * an empty line (p == eol), a non-hex/non-delimiter byte, or a size that would
 * overflow size_t. A line that starts with a delimiter (";", SP, HTAB) parses
 * as size 0 — matching the original pass-1 grammar (so the terminating
 * zero-chunk and a bare ";ext" line are both read as 0). Used by BOTH passes of
 * the decoder so the overflow guard and grammar can't drift between a
 * validating first pass and a trusting second pass.
 */
static ngx_int_t
ngx_autocert_acme_chunk_size(u_char *p, u_char *eol, size_t *out)
{
    size_t      size = 0;
    u_char     *q;
    ngx_uint_t  ndigits = 0;

    if (p == eol) {
        return NGX_ERROR;                   /* empty size line */
    }

    for (q = p; q < eol; q++) {
        u_char  c = *q;
        int     d;

        if (c >= '0' && c <= '9')      d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else if (c == ';' || c == ' ' || c == '\t') break;   /* ext / pad */
        else return NGX_ERROR;

        if (size > (NGX_MAX_SIZE_T_VALUE >> 4)) {
            return NGX_ERROR;               /* would overflow size_t */
        }
        size = (size << 4) | (size_t) d;
        ndigits++;
    }

    /* A chunk-size line must carry at least one hex digit before any extension
     * (";"), padding, or CRLF. Reject a digit-less line (e.g. ";ext" or " ")
     * rather than silently treat malformed CA input as a 0-size (terminating)
     * chunk, which could truncate the body. */
    if (ndigits == 0) {
        return NGX_ERROR;
    }

    *out = size;
    return NGX_OK;
}


/*
 * Decode a chunked body (RFC 7230 §4.1). Operates on the whole accumulated
 * body region [body_offset, last) each call — cheap for the small ACME cert
 * responses. Returns NGX_DONE once the terminating zero-size chunk is seen
 * (body_out points at a freshly decoded, pool-allocated buffer), NGX_AGAIN if
 * more bytes are needed, or NGX_ERROR on a malformed framing. Chunk extensions
 * and trailers are tolerated/ignored; we do not enforce a maximum but the read
 * buffer growth is already bounded by the client.
 */
static ngx_int_t
ngx_autocert_acme_dechunk(ngx_autocert_acme_request_t *r)
{
    ngx_buf_t  *b = r->recv;
    u_char     *p, *end, *eol, *out, *o;
    size_t      total, size;

    end = b->last;

    /*
     * First pass: validate framing and sum the decoded size, resuming from the
     * cursor so already-validated chunks are not re-walked on every read (which
     * would be O(N^2) across incremental reads). dechunk_pos == 0 means we have
     * not started — body_offset is always > 0 (headers precede the body). The
     * cursor is an OFFSET, so it survives a recv-buffer reallocation (b->start
     * moves but the offset stays valid).
     */
    if (r->dechunk_pos == 0) {
        r->dechunk_pos = r->body_offset;
        r->dechunk_total = 0;
    }
    p = b->start + r->dechunk_pos;
    total = r->dechunk_total;

    /* Bail NGX_AGAIN if we hit the end mid-chunk; the cursor stays at the last
     * fully-validated chunk boundary, so the next read resumes there.
     *
     * Trailer parsing has three states. CHUNKS transitions to TRAILER_START
     * exactly once, after validating the zero chunk. TRAILER_START means no
     * non-CRLF byte has yet been seen on the current line; after one is seen,
     * TRAILER_NONEMPTY makes that line ineligible to terminate the message.
     * dechunk_pos is the next CRLF scan offset in both trailer states. On an
     * incomplete line it retains only a final CR, the sole byte that can begin
     * a delimiter split across reads. Thus each trailer byte is examined at
     * most twice across incremental calls.
     */
    if (r->dechunk_state != NGX_AUTOCERT_DECHUNK_CHUNKS) {
        goto trailers;
    }

    for ( ;; ) {
        eol = ngx_autocert_memmem(p, end - p, CRLF, sizeof(CRLF) - 1);
        if (eol == NULL) {
            return NGX_AGAIN;               /* size line not complete yet */
        }

        /* hex chunk-size, optionally followed by ";ext" */
        if (ngx_autocert_acme_chunk_size(p, eol, &size) != NGX_OK) {
            return NGX_ERROR;
        }

        p = eol + sizeof(CRLF) - 1;         /* past the size line */

        if (size == 0) {
            /*
             * Last chunk. RFC 7230 SS4.1.2: zero or more trailer fields, each
             * terminated by CRLF, followed by a genuine EMPTY line (a bare
             * CRLF) that ends the message. A naive "any following CRLF ends
             * it" search (the pre-fix behaviour) accepts a truncated
             * "0\r\nFoo: x\r\n" as complete: the first CRLF found is the one
             * ending the trailer FIELD, not the empty line ending the
             * message, so a real trailer or a genuinely incomplete stream is
             * misread as a clean end-of-body. Walk trailer lines one at a
             * time and require the terminator to be an EMPTY line.
             */
            r->dechunk_state = NGX_AUTOCERT_DECHUNK_TRAILER_START;
            r->dechunk_pos = p - b->start;

trailers:
            p = b->start + r->dechunk_pos;

            for ( ;; ) {
                eol = ngx_autocert_memmem(p, end - p, CRLF, sizeof(CRLF) - 1);
                if (eol == NULL) {
                    size_t  pending = end - p;

                    if (pending != 0
                        && !(r->dechunk_state
                             == NGX_AUTOCERT_DECHUNK_TRAILER_START
                             && pending == 1 && *p == '\r'))
                    {
                        r->dechunk_state =
                            NGX_AUTOCERT_DECHUNK_TRAILER_NONEMPTY;
                        r->dechunk_pos = (end - b->start)
                            - (end[-1] == '\r' ? 1 : 0);
                    }
                    return NGX_AGAIN;      /* line not complete yet */
                }
                if (r->dechunk_state
                        == NGX_AUTOCERT_DECHUNK_TRAILER_START
                    && eol == p)
                {
                    /* genuine empty line: end of trailers, end of message */
                    break;
                }
                /* a trailer field line; skip it and look for the next one */
                p = eol + sizeof(CRLF) - 1;
                r->dechunk_state = NGX_AUTOCERT_DECHUNK_TRAILER_START;
                r->dechunk_pos = p - b->start;
            }
            break;
        }

        /* need size bytes + the trailing CRLF. Compare against the available
         * span without forming size + CRLF (which could wrap for a huge size
         * and let p escape the buffer). */
        if ((size_t) (end - p) < sizeof(CRLF) - 1
            || size > (size_t) (end - p) - (sizeof(CRLF) - 1))
        {
            return NGX_AGAIN;
        }
        total += size;
        p += size;
        if (ngx_memcmp(p, CRLF, sizeof(CRLF) - 1) != 0) {
            return NGX_ERROR;               /* chunk not CRLF-terminated */
        }
        p += sizeof(CRLF) - 1;

        /* whole chunk validated; advance the resume cursor past it. */
        r->dechunk_pos = p - b->start;
        r->dechunk_total = total;
    }

    /* Second pass: copy chunk data into a fresh contiguous buffer. */
    out = ngx_pnalloc(r->pool, total ? total : 1);
    if (out == NULL) {
        return NGX_ERROR;
    }
    o = out;
    p = b->start + r->body_offset;
    for ( ;; ) {
        eol = ngx_autocert_memmem(p, end - p, CRLF, sizeof(CRLF) - 1);
        /* eol is guaranteed non-NULL here (validated in pass 1); the same
         * guarded parser is reused so pass 2 can't diverge from pass 1. */
        if (ngx_autocert_acme_chunk_size(p, eol, &size) != NGX_OK) {
            return NGX_ERROR;
        }
        p = eol + sizeof(CRLF) - 1;
        if (size == 0) {
            break;
        }
        o = ngx_cpymem(o, p, size);
        p += size + sizeof(CRLF) - 1;
    }

    r->body_out.data = out;
    r->body_out.len = total;
    return NGX_DONE;
}


static void
ngx_autocert_acme_finalize(ngx_autocert_acme_request_t *r, ngx_int_t rc)
{
    ngx_connection_t  *c;

    if (r->done) {
        return;
    }
    r->done = 1;

    ngx_autocert_acme_untrack(r);

    if (r->resolve) {
        ngx_resolve_name_done(r->resolve);
        r->resolve = NULL;
    }

    c = r->peer.connection;
    if (c) {
        if (c->ssl) {
            /* immediate teardown: don't wait for the peer's close_notify and
             * don't block sending ours, so ngx_ssl_shutdown can't return
             * NGX_AGAIN and leave the SSL object alive past pool destruction.
             */
            c->ssl->no_wait_shutdown = 1;
            c->ssl->no_send_shutdown = 1;
            (void) ngx_ssl_shutdown(c);
        }
        ngx_close_connection(c);
        r->peer.connection = NULL;
    }

    r->handler(r, rc);
}
