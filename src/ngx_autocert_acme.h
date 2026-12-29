/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_acme — outbound HTTP/1.1-over-TLS client for the worker-0
 * ACME driver (M4b).
 *
 * A minimal, single-request-at-a-time HTTPS client that runs entirely on the
 * worker-0 driver's nginx event loop: async DNS via ngx_resolver, non-blocking
 * connect via ngx_event_connect_peer, a TLS handshake via ngx_ssl with peer
 * certificate verification, then one HTTP/1.1 request and a buffered response.
 *
 * This is the transport the ACME state machine (M4c+) builds on. M4b proves it
 * by fetching the CA directory document over TLS (Pebble in CI). Only GET is
 * needed for the directory; POST (for newAccount/newOrder, JWS bodies) lands
 * with the ACME flow in later milestones — the request struct already carries a
 * method + body so adding POST is additive.
 *
 * Lifecycle: one ngx_autocert_acme_request_t per in-flight request, allocated
 * from a per-request pool the caller owns. The caller's completion handler is
 * invoked exactly once, on success OR failure; after it returns the request
 * (and its pool) may be destroyed.
 */

#ifndef _NGX_AUTOCERT_ACME_H_INCLUDED_
#define _NGX_AUTOCERT_ACME_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_event_connect.h>


/*
 * Shared client context: the TLS config (CA trust store) and the resolver,
 * both built once when the helper starts and reused for every request. Created
 * with ngx_autocert_acme_client_create() and torn down with _client_destroy().
 */
typedef struct {
    ngx_ssl_t        ssl;            /* trust store + client SSL_CTX */
    ngx_resolver_t  *resolver;       /* async DNS (NULL => not configured) */
    ngx_msec_t       resolver_timeout;
    ngx_msec_t       connect_timeout;
    ngx_msec_t       timeout;        /* per-request read/write/handshake */
    ngx_log_t       *log;

    /*
     * Origin pin (SSRF-shaped hardening). Parsed once from the configured ACME
     * directory URL: every subsequent resource URL the CA hands back (newOrder,
     * finalize, authorizations, challenge, certificate, ...) MUST resolve to
     * the pinned HTTPS origin. The Magnolia preset also permits its fixed
     * resource origin. This keeps account-signed requests away from arbitrary
     * HTTPS origins that happen to be in the trust store. host is a
     * NUL-terminated pool copy. Host matching is case-insensitive, or by
     * address for an IPv6 literal, and port matching is exact. host_is_ipv6
     * identifies a bracketed authority.
     * Set with ngx_autocert_acme_client_set_origin().
     */
    ngx_str_t        origin_host;
    in_port_t        origin_port;
    /*
     * A 1-bit bitfield's signedness is implementation-defined: MSVC treats
     * `unsigned x:1` as signed here and warns C4389 when it is compared
     * against a plain int (fatal under -WX). Always normalise BOTH sides of
     * such a comparison to 0/1 with `(x ? 1 : 0)` — the ternary on the
     * bitfield side is not redundant, do not "simplify" it away.
     */
    unsigned         origin_is_ipv6:1;
    unsigned         origin_pinned:1;
    unsigned         magnolia_preset:1;
    /*
     * A vhost of this CA group runs "autocert_pqc require" (test builds
     * only until PQC-18). Each handshake must then prove a hybrid ML-KEM
     * group, an ML-DSA CertificateVerify and an ML-DSA issuer path before
     * any request byte is written. Set by ..._client_set_origin().
     */
    unsigned         pqc_require:1;
} ngx_autocert_acme_client_t;


struct ngx_autocert_acme_request_s;
typedef struct ngx_autocert_acme_request_s  ngx_autocert_acme_request_t;

/* One resolved peer address (port set); private to ngx_autocert_acme.c. */
struct ngx_autocert_acme_addr_s;

/*
 * One captured response header, copied into the request pool (NOT aliased into
 * the recv buffer, which may be reallocated as the body streams in). Valid
 * until the request pool is destroyed. value has surrounding linear whitespace
 * trimmed; name keeps its original case but is matched case-insensitively by
 * ngx_autocert_acme_header().
 */
typedef struct {
    ngx_str_t  name;
    ngx_str_t  value;
} ngx_autocert_acme_header_t;

/*
 * Completion callback. rc is NGX_OK if a full HTTP response was read (inspect
 * r->status and r->body), NGX_ERROR on any transport/TLS/resolve failure (a
 * reason is already logged). Invoked exactly once.
 */
typedef void (*ngx_autocert_acme_handler_pt)(ngx_autocert_acme_request_t *r,
    ngx_int_t rc);


struct ngx_autocert_acme_request_s {
    ngx_autocert_acme_client_t   *client;
    ngx_pool_t                   *pool;   /* per-request, caller-owned */
    ngx_log_t                    *log;

    /* request inputs */
    ngx_str_t                     method;   /* "GET" (default) / "POST" */
    ngx_str_t                     url;      /* absolute https:// URL */
    ngx_str_t                     body;     /* POST body, "" for GET */
    ngx_str_t                     content_type;
    ngx_str_t                     accept;   /* "": application/json */

    /* parsed from url */
    ngx_str_t                     host;     /* bare DNS name or IP literal */
    ngx_uint_t                    host_is_ip;   /* skip SNI; verify IP SAN */
    ngx_uint_t host_is_ipv6; /* URL authority used [brackets] */
    in_port_t                     port;
    ngx_str_t                     uri;      /* path[?query], at least "/" */

    /* response outputs (valid when handler rc == NGX_OK) */
    ngx_uint_t                    status;   /* HTTP status code */
    /* The account layer could not get a nonce or send the one-shot badNonce
     * retry, so the POST was not sent or was explicitly rejected, and the
     * caller may safely try a new order later. */
    ngx_uint_t                    bad_nonce_retry_not_sent;
    ngx_uint_t                    fresh_nonce; /* usable POST reply nonce */
    /* Then also the seconds that a 429 or 503 answer to newNonce asked to
     * wait; not positive if it did not. */
    ngx_int_t                     nonce_retry_after;
    ngx_str_t                     body_out; /* response body (pool-allocated) */
    ngx_array_t                  *headers;  /* ngx_autocert_acme_header_t,
                                             * response headers in order; query
                                             * see ngx_autocert_acme_header().
                                             */

    ngx_autocert_acme_handler_pt  handler;
    void                         *data;     /* caller context */

    /* internals */
    ngx_peer_connection_t         peer;
    ngx_resolver_ctx_t           *resolve;

    /* Resolved addresses (pool-owned, DNS path only; NULL/0 for a literal
     * IP). Each is tried at most once, starting at addr_start and wrapping;
     * addr_tried counts the attempts made so far. A synchronous connect
     * failure and an in-progress connect that later fails or times out both
     * move on to the next untried address. */
    struct ngx_autocert_acme_addr_s  *addrs;
    ngx_uint_t                    naddrs;
    ngx_uint_t                    addr_start;
    ngx_uint_t                    addr_tried;
    /* Time limit (ngx_current_msec scale) for the whole address walk, set at
     * its first attempt: no attempt starts or waits past it. */
    ngx_msec_t                    connect_deadline;

    ngx_buf_t                    *send;
    ngx_buf_t                    *recv;
    ngx_uint_t                    done;     /* handler already fired */
    ngx_queue_t                   inflight; /* linked while armed; next is NULL
                                             * otherwise, so zero the request */
    ngx_event_t                   total;    /* limits the whole request, from
                                             * DNS to the last byte; armed
                                             * exactly while linked */

    /* response parse state */
    unsigned                      close_notify:1; /* peer closed TLS properly */
    ngx_uint_t                    headers_done;
    ngx_uint_t                    chunked; /* Transfer-Encoding: chunked */
    off_t                         content_length;  /* -1 if unknown */
    size_t                        body_offset;     /* start of body in recv;
                                                    * before headers_done, of
                                                    * the header block */

    /* Header-boundary scan cursor: offset into recv (from b->start) already
     * searched for CRLFCRLF, so each read event resumes the scan instead of
     * re-walking the whole accumulated buffer from b->start (O(N^2) across
     * incremental reads). Reset to 0 per request/response. Backed off by up
     * to (CRLFCRLF length - 1) bytes before use so a boundary split across
     * two reads is never skipped. */
    size_t                        hdr_scan_pos;

    /* Incremental chunked-decode validation state (avoids re-walking the whole
     * accumulated body on every read — that would be O(N^2)). dechunk_pos is
     * the next framing scan offset into recv; dechunk_total is the decoded byte
     * count accumulated so far. dechunk_state distinguishes chunks, a possible
     * empty trailer line, and a known-nonempty trailer line. */
    size_t                        dechunk_pos;
    size_t                        dechunk_total;
    ngx_uint_t                    dechunk_state;

    /* Absolute deadline (ngx_current_msec scale) for the WHOLE response read.
     * The per-IO read timer resets on every NGX_AGAIN, so on its own it is an
     * inactivity timeout a byte-dripping peer can hold open up to the recv cap;
     * this bounds the total read time. Set when the read phase starts. */
    ngx_msec_t                    read_deadline;
};


/*
 * Build the shared client. trusted_cert is a PEM bundle path used to verify the
 * ACME server (empty => use OpenSSL's default trust store). resolver is the
 * already-built ngx_resolver_t the helper owns (may be NULL, in which case
 * requests fail at resolve with a clear message). Returns NGX_OK / NGX_ERROR.
 */
ngx_int_t ngx_autocert_acme_client_create(ngx_autocert_acme_client_t *client,
    ngx_cycle_t *cycle, ngx_str_t *trusted_cert, ngx_resolver_t *resolver,
    ngx_msec_t timeout);

void ngx_autocert_acme_client_destroy(ngx_autocert_acme_client_t *client);

/*
 * Pin the client's ACME origin to the configured directory URL. Parses dir_url
 * (must be an absolute https:// URL) and records its host/port so every later
 * request must use an allowed origin. The Magnolia preset also permits its
 * fixed resource origin. pool owns the NUL-terminated host copy (worker
 * lifetime). A client with no origin set accepts any parseable https:// URL.
 *
 * The caller supplies the same CA group's PQ transport policy. Returns
 * NGX_ERROR if dir_url cannot be parsed or the TLS backend cannot report the
 * negotiated group and peer signature required by that policy.
 */
ngx_int_t ngx_autocert_acme_client_set_origin(
    ngx_autocert_acme_client_t *client, ngx_pool_t *pool, ngx_str_t *dir_url,
    ngx_uint_t magnolia_preset, ngx_uint_t pqc_require);

/* Return 1 when url parses and its origin is allowed by this pinned client. */
ngx_uint_t ngx_autocert_acme_url_allowed(ngx_autocert_acme_client_t *client,
    ngx_pool_t *pool, ngx_str_t *url);

/*
 * Return 1 when both URLs are absolute https:// URLs with the same host
 * and port, else 0. Names compare case-insensitively and IPv6 literals by
 * address; a literal never equals a name or an IPv4 address. Parsing copies
 * the hosts into pool.
 */
ngx_uint_t ngx_autocert_acme_same_origin(ngx_pool_t *pool, ngx_str_t *a,
    ngx_str_t *b);
ngx_uint_t ngx_autocert_acme_same_resource(ngx_pool_t *pool, ngx_str_t *a,
    ngx_str_t *b);

/*
 * Compare two URLs like ngx_autocert_acme_same_resource(): NGX_OK when they
 * name the same resource, NGX_DECLINED when both parse and differ, and
 * NGX_ERROR when either does not parse or an allocation fails, which proves
 * nothing.
 *
 * NGX_DECLINED also covers URLs that differ only in origin. It shows another
 * resource only after the caller has checked that both URLs share an origin
 * and are comparable; alone it does not prove another account.
 */
ngx_int_t ngx_autocert_acme_compare_resource(ngx_pool_t *pool, ngx_str_t *a,
    ngx_str_t *b);

/*
 * Cancel every in-flight request WITHOUT calling its handler: detach its
 * pending resolver/socket event so it can't fire on memory the caller is about
 * to free, and destroy its pool. For the driver teardown on a `master_process
 * off` reload and at exit. No-op if idle.
 */
void ngx_autocert_acme_cancel_inflight(void);

/*
 * A copy of url for a log line above debug level: query and fragment dropped,
 * escaped and cut short. Empty if the pool allocation fails.
 */
ngx_str_t ngx_autocert_acme_log_url(ngx_pool_t *pool, ngx_str_t *url);


/*
 * Start an async request. r must have client, pool, log, method (or "" => GET),
 * url, handler set; body/content_type for POST. Returns NGX_OK when setup
 * started or completed inline, or NGX_ERROR if it could not even start (bad
 * URL, no resolver) — in the NGX_ERROR case the handler is NOT called. A
 * literal-IP loopback peer can complete the TLS/read path synchronously, so
 * callers MUST treat the handler as the completion signal and must not touch
 * `r` after an NGX_OK return unless their handler retains it safely.
 */
ngx_int_t ngx_autocert_acme_request(ngx_autocert_acme_request_t *r);


/*
 * Look up a response header by name (case-insensitive) on a completed request.
 * Returns the (whitespace-trimmed) value, or NULL if absent. If a header
 * appears more than once the first occurrence is returned. Valid only inside
 * the completion handler, before the request pool is destroyed.
 */
ngx_str_t *ngx_autocert_acme_header(ngx_autocert_acme_request_t *r,
    const char *name);


#endif /* _NGX_AUTOCERT_ACME_H_INCLUDED_ */
