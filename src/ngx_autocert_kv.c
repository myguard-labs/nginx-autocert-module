/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_kv - see ngx_autocert_kv.h
 *
 * A handler of the caller may destroy the client. So every function here that
 * can run one is the last call of the function above it, or tells that function
 * to stop: after it the client may be gone.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_event_connect.h>

#include "ngx_autocert_acme.h"
#include "ngx_autocert_kv.h"

#include <openssl/x509v3.h>


/* One operation, or one connect with name lookup and login, all in all. */
#ifndef NGX_AUTOCERT_KV_TIMEOUT
#define NGX_AUTOCERT_KV_TIMEOUT      5000    /* ms */
#endif

#if (NGX_AUTOCERT_TEST)
#define NGX_AUTOCERT_KV_IDLE         3000    /* so that a test sees it */
#else
#define NGX_AUTOCERT_KV_IDLE         60000   /* ms until an idle close */
#endif

#define NGX_AUTOCERT_KV_RETRY_MIN    1000    /* ms between two connects */
#define NGX_AUTOCERT_KV_RETRY_MAX    60000

#define NGX_AUTOCERT_KV_LOG_PERIOD   3600    /* s between equal errors */

#define NGX_AUTOCERT_KV_REQUEST_MAX  (256 * 1024)
#define NGX_AUTOCERT_KV_RECV_INIT    (16 * 1024)
#define NGX_AUTOCERT_KV_ADDRS        8


typedef enum {
    ngx_autocert_kv_idle = 0,       /* no connection, connects on request */
    ngx_autocert_kv_connecting,     /* name lookup, connect, TLS */
    ngx_autocert_kv_login,
    ngx_autocert_kv_ready,
    ngx_autocert_kv_waiting         /* after a failure, until the next try */
} ngx_autocert_kv_state_e;

/* Each cause is logged once per hour. */
typedef enum {
    ngx_autocert_kv_cause_resolve = 0,
    ngx_autocert_kv_cause_connect,
    ngx_autocert_kv_cause_tls,
    ngx_autocert_kv_cause_login,
    ngx_autocert_kv_cause_reply,
    ngx_autocert_kv_cause_closed,
    ngx_autocert_kv_cause_timeout,
    ngx_autocert_kv_cause_internal,
    ngx_autocert_kv_causes
} ngx_autocert_kv_cause_e;

typedef enum {
    ngx_autocert_kv_auth = 0,
    ngx_autocert_kv_select,
    ngx_autocert_kv_ping
} ngx_autocert_kv_step_e;


typedef struct {
    ngx_queue_t                  queue;
    ngx_autocert_kv_handler_pt   handler;    /* NULL: a step of the login */
    void                        *data;
    ngx_autocert_kv_step_e       step;
    ngx_msec_t                   deadline;
    u_char                      *bytes;
    size_t                       len;
    size_t                       sent;
} ngx_autocert_kv_req_t;


typedef struct {
    ngx_sockaddr_t               sockaddr;
    socklen_t                    socklen;
} ngx_autocert_kv_addr_t;


struct ngx_autocert_kv_s {
    ngx_pool_t                  *pool;
    ngx_log_t                   *log;
    ngx_log_t                    quiet;      /* for errors already logged */
    ngx_autocert_kv_conf_t       conf;
    ngx_str_t                    name;       /* for the log */
    ngx_autocert_acme_client_t   tls;

    ngx_autocert_kv_state_e      state;
    ngx_uint_t                   busy;       /* our frames that run handlers */
    ngx_msec_t                   retry;
    ngx_err_t                    err;        /* of the last address */
    time_t                       logged[ngx_autocert_kv_causes];

    ngx_event_t                  timer;      /* meaning depends on state */
    ngx_event_t                  kick;       /* new requests in the queue */
    ngx_msec_t                   deadline;   /* of the connect */

    ngx_queue_t                  login;      /* not sent, sent first */
    ngx_queue_t                  queue;      /* not sent */
    ngx_queue_t                  sent;       /* wait for a reply, in order */
    ngx_queue_t                  failed;     /* wait for their handler */

    ngx_resolver_ctx_t          *resolve;
    ngx_peer_connection_t        peer;
    ngx_pool_t                  *conn_pool;  /* lives as long as one connect */
    ngx_autocert_kv_addr_t       addrs[NGX_AUTOCERT_KV_ADDRS];
    ngx_uint_t                   naddrs;
    ngx_uint_t                   first;
    ngx_uint_t                   tried;

    u_char                      *buf;
    size_t                       size;
    size_t                       len;
    ngx_autocert_kv_reply_t      reply;

    unsigned                     named:1;    /* the host needs a lookup */
    unsigned                     down:1;
    unsigned                     reported:1; /* the log says it is down */
    unsigned                     stopped:1;
};


static ngx_int_t ngx_autocert_kv_copy(ngx_pool_t *pool, ngx_str_t *dst,
    ngx_str_t *src);
static ngx_int_t ngx_autocert_kv_set_addr(ngx_autocert_kv_t *kv);
static void ngx_autocert_kv_release(ngx_autocert_kv_t *kv);
static ngx_autocert_kv_req_t *ngx_autocert_kv_encode(ngx_autocert_kv_t *kv,
    ngx_uint_t argc, ngx_str_t *argv);
static void ngx_autocert_kv_finish(ngx_autocert_kv_req_t *req, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);
static void ngx_autocert_kv_finish_all(ngx_autocert_kv_t *kv, ngx_int_t rc);
static ngx_autocert_kv_req_t *ngx_autocert_kv_oldest(ngx_autocert_kv_t *kv);
static void ngx_autocert_kv_arm(ngx_event_t *ev, ngx_msec_t timer);
static void ngx_autocert_kv_arm_ready(ngx_autocert_kv_t *kv);
static void ngx_autocert_kv_kick_handler(ngx_event_t *ev);
static void ngx_autocert_kv_timer_handler(ngx_event_t *ev);
static ngx_uint_t ngx_autocert_kv_log_due(ngx_autocert_kv_t *kv,
    ngx_autocert_kv_cause_e cause);
static void ngx_autocert_kv_set_log(ngx_autocert_kv_t *kv,
    ngx_autocert_kv_cause_e cause);
static void ngx_autocert_kv_fail(ngx_autocert_kv_t *kv,
    ngx_autocert_kv_cause_e cause, ngx_err_t err, const char *what,
    ngx_str_t *detail);
static void ngx_autocert_kv_disconnect(ngx_autocert_kv_t *kv);
static void ngx_autocert_kv_close(ngx_autocert_kv_t *kv);
static void ngx_autocert_kv_connect(ngx_autocert_kv_t *kv);
static void ngx_autocert_kv_resolve_handler(ngx_resolver_ctx_t *ctx);
static void ngx_autocert_kv_connect_next(ngx_autocert_kv_t *kv);
static ngx_int_t ngx_autocert_kv_connect_addr(ngx_autocert_kv_t *kv,
    ngx_autocert_kv_addr_t *addr);
static void ngx_autocert_kv_connect_handler(ngx_event_t *ev);
static void ngx_autocert_kv_connected(ngx_autocert_kv_t *kv);
static ngx_int_t ngx_autocert_kv_next_address(ngx_autocert_kv_t *kv,
    ngx_err_t err);
static void ngx_autocert_kv_tls_handler(ngx_connection_t *c);
static ngx_int_t ngx_autocert_kv_login_step(ngx_autocert_kv_t *kv,
    ngx_autocert_kv_step_e step, ngx_uint_t argc, ngx_str_t *argv);
static void ngx_autocert_kv_start_login(ngx_autocert_kv_t *kv);
static ngx_int_t ngx_autocert_kv_send(ngx_autocert_kv_t *kv);
static void ngx_autocert_kv_write_handler(ngx_event_t *ev);
static void ngx_autocert_kv_read_handler(ngx_event_t *ev);
static ngx_int_t ngx_autocert_kv_grow(ngx_autocert_kv_t *kv);
static ngx_int_t ngx_autocert_kv_replies(ngx_autocert_kv_t *kv);
static ngx_int_t ngx_autocert_kv_login_reply(ngx_autocert_kv_t *kv,
    ngx_autocert_kv_step_e step);

static ngx_int_t ngx_autocert_kv_parse_number(u_char **pos, u_char *last,
    int64_t *num);
static ngx_int_t ngx_autocert_kv_parse_line(u_char **pos, u_char *last,
    ngx_str_t *line);
static ngx_int_t ngx_autocert_kv_parse_value(ngx_autocert_kv_value_t *v,
    u_char *buf, u_char **pos, u_char *last, ngx_uint_t in_array);


ngx_autocert_kv_t *
ngx_autocert_kv_create(ngx_cycle_t *cycle, ngx_autocert_kv_conf_t *conf)
{
    ngx_pool_t         *pool;
    ngx_autocert_kv_t  *kv;

    pool = ngx_create_pool(1024, cycle->log);
    if (pool == NULL) {
        return NULL;
    }

    kv = ngx_pcalloc(pool, sizeof(ngx_autocert_kv_t));
    if (kv == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    kv->pool = pool;
    kv->log = cycle->log;
    kv->quiet = *cycle->log;
    kv->quiet.log_level = NGX_LOG_ALERT;
    kv->quiet.next = NULL;

    ngx_queue_init(&kv->login);
    ngx_queue_init(&kv->queue);
    ngx_queue_init(&kv->sent);
    ngx_queue_init(&kv->failed);

    /* cancelable: they do not keep a worker that shuts down */
    kv->timer.handler = ngx_autocert_kv_timer_handler;
    kv->timer.data = kv;
    kv->timer.log = kv->log;
    kv->timer.cancelable = 1;

    kv->kick.handler = ngx_autocert_kv_kick_handler;
    kv->kick.data = kv;
    kv->kick.log = kv->log;
    kv->kick.cancelable = 1;

    kv->conf = *conf;

    /* first, as release() wipes the copy and not the caller's password */
    if (ngx_autocert_kv_copy(pool, &kv->conf.password, &conf->password)
        != NGX_OK)
    {
        ngx_destroy_pool(pool);
        return NULL;
    }

    if (ngx_autocert_kv_copy(pool, &kv->conf.host, &conf->host) != NGX_OK
        || ngx_autocert_kv_copy(pool, &kv->conf.user, &conf->user) != NGX_OK
        || ngx_autocert_kv_copy(pool, &kv->conf.trusted_certificate,
                                &conf->trusted_certificate)
           != NGX_OK
        || ngx_autocert_kv_set_addr(kv) != NGX_OK)
    {
        ngx_autocert_kv_release(kv);
        return NULL;
    }

    if (conf->tls
        && ngx_autocert_acme_client_create(&kv->tls, cycle,
                                           &kv->conf.trusted_certificate,
                                           conf->resolver,
                                           NGX_AUTOCERT_KV_TIMEOUT)
           != NGX_OK)
    {
        ngx_autocert_kv_release(kv);
        return NULL;
    }

    /* OpenSSL retains its own references; the old cycle can be cleaned up. */
    if (conf->tls && conf->client_cert != NULL
        && SSL_CTX_use_cert_and_key(kv->tls.ssl.ctx, conf->client_cert,
                                    conf->client_key, conf->client_chain, 1)
           != 1)
    {
        ngx_ssl_error(NGX_LOG_ERR, kv->log, 0,
                      "autocert: cannot install the shared store client "
                      "certificate");
        ngx_autocert_kv_release(kv);
        return NULL;
    }

    kv->conf.client_cert = NULL;
    kv->conf.client_chain = NULL;
    kv->conf.client_key = NULL;

    return kv;
}


/* The copy ends with a zero byte: OpenSSL takes C strings. */
static ngx_int_t
ngx_autocert_kv_copy(ngx_pool_t *pool, ngx_str_t *dst, ngx_str_t *src)
{
    u_char  *p;

    p = ngx_pnalloc(pool, src->len + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    if (src->len != 0) {
        ngx_memcpy(p, src->data, src->len);
    }
    p[src->len] = '\0';

    dst->data = p;
    dst->len = src->len;

    return NGX_OK;
}


static ngx_int_t
ngx_autocert_kv_set_addr(ngx_autocert_kv_t *kv)
{
    size_t                   len;
    ngx_addr_t               addr;
    ngx_str_t               *host = &kv->conf.host;
    ngx_autocert_kv_addr_t  *a = &kv->addrs[0];

    len = host->len + sizeof("unix:[]:65535") - 1;

    kv->name.data = ngx_pnalloc(kv->pool, len);
    if (kv->name.data == NULL) {
        return NGX_ERROR;
    }

    if (kv->conf.unix_socket) {
        kv->name.len = ngx_snprintf(kv->name.data, len, "unix:%V", host)
                       - kv->name.data;

#if (NGX_HAVE_UNIX_DOMAIN)
        /* There is no host name on a Unix socket that TLS could check. */
        if (!kv->conf.tls && host->len != 0
            && host->len < sizeof(a->sockaddr.sockaddr_un.sun_path))
        {
            a->sockaddr.sockaddr_un.sun_family = AF_UNIX;
            ngx_memcpy(a->sockaddr.sockaddr_un.sun_path, host->data,
                       host->len + 1);
            a->socklen = sizeof(struct sockaddr_un);
            kv->naddrs = 1;
            return NGX_OK;
        }
#endif

        ngx_log_error(NGX_LOG_EMERG, kv->log, 0,
                      "autocert: shared store \"%V\" cannot be used",
                      &kv->name);
        return NGX_ERROR;
    }

    kv->name.len = ngx_snprintf(kv->name.data, len,
                                ngx_strlchr(host->data, host->data + host->len,
                                            ':')
                                ? "[%V]:%ui" : "%V:%ui",
                                host, (ngx_uint_t) kv->conf.port)
                   - kv->name.data;

    if (ngx_parse_addr(kv->pool, &addr, host->data, host->len) == NGX_OK) {
        ngx_memcpy(&a->sockaddr, addr.sockaddr, addr.socklen);
        a->socklen = addr.socklen;
        ngx_inet_set_port(&a->sockaddr.sockaddr, kv->conf.port);
        kv->naddrs = 1;
        return NGX_OK;
    }

    /* Without the resolver directive nginx has a resolver without servers. */
    if (host->len == 0 || kv->conf.resolver == NULL
#if (defined(angie_version) && angie_version >= 1012000)
        || kv->conf.resolver->connections == NULL)
#else
        || kv->conf.resolver->connections.nelts == 0)
#endif
    {
        ngx_log_error(NGX_LOG_EMERG, kv->log, 0,
                      "autocert: no resolver for shared store \"%V\"",
                      &kv->name);
        return NGX_ERROR;
    }

    kv->named = 1;

    return NGX_OK;
}


void
ngx_autocert_kv_destroy(ngx_autocert_kv_t *kv)
{
    if (kv == NULL || kv->stopped) {
        return;
    }

    kv->stopped = 1;

    if (kv->state == ngx_autocert_kv_ready) {
        (void) ngx_autocert_kv_send(kv);
    }

    if (kv->timer.timer_set) {
        ngx_del_timer(&kv->timer);
    }

    if (kv->kick.timer_set) {
        ngx_del_timer(&kv->kick);
    }

    ngx_autocert_kv_disconnect(kv);
    kv->state = ngx_autocert_kv_idle;

    ngx_autocert_kv_finish_all(kv, NGX_ABORT);
}


static void
ngx_autocert_kv_release(ngx_autocert_kv_t *kv)
{
    OPENSSL_cleanse(kv->conf.password.data, kv->conf.password.len);
    ngx_autocert_acme_client_destroy(&kv->tls);

    if (kv->buf != NULL) {
        ngx_free(kv->buf);
    }

    ngx_destroy_pool(kv->pool);
}


ngx_uint_t
ngx_autocert_kv_down(ngx_autocert_kv_t *kv)
{
    return kv->down ? 1 : 0;
}


ngx_int_t
ngx_autocert_kv_request(ngx_autocert_kv_t *kv, ngx_uint_t argc,
    ngx_str_t *argv, ngx_autocert_kv_handler_pt handler, void *data)
{
    ngx_autocert_kv_req_t  *req;

    if (kv->stopped || handler == NULL) {
        return NGX_ERROR;
    }

    if (kv->down) {
        return NGX_DECLINED;
    }

    req = ngx_autocert_kv_encode(kv, argc, argv);
    if (req == NULL) {
        return NGX_ERROR;
    }

    req->handler = handler;
    req->data = data;
    req->deadline = ngx_current_msec + NGX_AUTOCERT_KV_TIMEOUT;

    ngx_queue_insert_tail(&kv->queue, &req->queue);

    /* Work starts from the event loop, so no handler runs in this call. */
    if (!kv->kick.timer_set) {
        ngx_add_timer(&kv->kick, 0);
    }

    return NGX_OK;
}


/* One block of memory for the request and the bytes to send. */
static ngx_autocert_kv_req_t *
ngx_autocert_kv_encode(ngx_autocert_kv_t *kv, ngx_uint_t argc, ngx_str_t *argv)
{
    u_char                 *p;
    size_t                  len;
    ngx_uint_t              i;
    ngx_autocert_kv_req_t  *req;

    len = sizeof("*\r\n") - 1 + NGX_INT_T_LEN;

    for (i = 0; i < argc; i++) {
        if (argv[i].len > NGX_AUTOCERT_KV_REQUEST_MAX
            || len > NGX_AUTOCERT_KV_REQUEST_MAX)
        {
            return NULL;
        }

        len += sizeof("$\r\n\r\n") - 1 + NGX_SIZE_T_LEN + argv[i].len;
    }

    if (argc == 0 || len > NGX_AUTOCERT_KV_REQUEST_MAX) {
        return NULL;
    }

    req = ngx_alloc(sizeof(ngx_autocert_kv_req_t) + len, kv->log);
    if (req == NULL) {
        return NULL;
    }

    ngx_memzero(req, sizeof(ngx_autocert_kv_req_t));
    req->bytes = (u_char *) req + sizeof(ngx_autocert_kv_req_t);

    p = ngx_sprintf(req->bytes, "*%ui\r\n", argc);

    for (i = 0; i < argc; i++) {
        p = ngx_sprintf(p, "$%uz\r\n", argv[i].len);
        if (argv[i].len != 0) {
            p = ngx_cpymem(p, argv[i].data, argv[i].len);
        }
        *p++ = CR;
        *p++ = LF;
    }

    req->len = p - req->bytes;

    return req;
}


/* The request is in no queue any more. */
static void
ngx_autocert_kv_finish(ngx_autocert_kv_req_t *req, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    if (req->handler != NULL) {
        req->handler(req->data, rc, reply);
    }

    OPENSSL_cleanse(req->bytes, req->len);
    ngx_free(req);
}


/*
 * End every request. The client may be gone afterwards. A handler that destroys
 * it ends the rest itself, and the outermost of these frames frees it.
 */
static void
ngx_autocert_kv_finish_all(ngx_autocert_kv_t *kv, ngx_int_t rc)
{
    ngx_uint_t    i;
    ngx_queue_t  *q, *from[3];

    from[0] = &kv->sent;
    from[1] = &kv->login;
    from[2] = &kv->queue;

    for (i = 0; i < 3; i++) {
        while (!ngx_queue_empty(from[i])) {
            q = ngx_queue_head(from[i]);
            ngx_queue_remove(q);
            ngx_queue_insert_tail(&kv->failed, q);
        }
    }

    kv->busy++;

    while (!ngx_queue_empty(&kv->failed)) {
        q = ngx_queue_head(&kv->failed);
        ngx_queue_remove(q);
        ngx_autocert_kv_finish(ngx_queue_data(q, ngx_autocert_kv_req_t, queue),
                               rc, NULL);
    }

    kv->busy--;

    if (kv->stopped && kv->busy == 0) {
        ngx_autocert_kv_release(kv);
    }
}


/* All requests have the same time limit, so the oldest one ends first. */
static ngx_autocert_kv_req_t *
ngx_autocert_kv_oldest(ngx_autocert_kv_t *kv)
{
    ngx_queue_t  *q;

    if (!ngx_queue_empty(&kv->sent)) {
        q = ngx_queue_head(&kv->sent);

    } else if (!ngx_queue_empty(&kv->queue)) {
        q = ngx_queue_head(&kv->queue);

    } else {
        return NULL;
    }

    return ngx_queue_data(q, ngx_autocert_kv_req_t, queue);
}


/* ngx_add_timer() alone keeps an old time that is less than 300 ms away. */
static void
ngx_autocert_kv_arm(ngx_event_t *ev, ngx_msec_t timer)
{
    if (ev->timer_set) {
        ngx_del_timer(ev);
    }

    ngx_add_timer(ev, timer);
}


static void
ngx_autocert_kv_arm_ready(ngx_autocert_kv_t *kv)
{
    ngx_msec_int_t          left;
    ngx_autocert_kv_req_t  *req;

    left = NGX_AUTOCERT_KV_IDLE;

    req = ngx_autocert_kv_oldest(kv);
    if (req != NULL) {
        left = (ngx_msec_int_t) (req->deadline - ngx_current_msec);
        left = ngx_max(left, 0);
    }

    ngx_autocert_kv_arm(&kv->timer, (ngx_msec_t) left);
}


static void
ngx_autocert_kv_kick_handler(ngx_event_t *ev)
{
    ngx_autocert_kv_t  *kv = ev->data;

    if (kv->state == ngx_autocert_kv_idle) {
        if (!ngx_queue_empty(&kv->queue)) {
            ngx_autocert_kv_connect(kv);
        }
        return;
    }

    /* In any other state the queue is sent after the login. */
    if (kv->state == ngx_autocert_kv_ready) {
        ngx_autocert_kv_write_handler(kv->peer.connection->write);
    }
}


static void
ngx_autocert_kv_timer_handler(ngx_event_t *ev)
{
    ngx_autocert_kv_t      *kv = ev->data;
    ngx_autocert_kv_req_t  *req;

    switch (kv->state) {

    case ngx_autocert_kv_idle:
        return;

    case ngx_autocert_kv_waiting:
        ngx_autocert_kv_connect(kv);
        return;

    case ngx_autocert_kv_connecting:
        if (kv->resolve != NULL) {
            ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_resolve, 0,
                                 "the lookup of its name timed out", NULL);
            return;
        }
        if (kv->peer.connection != NULL && kv->peer.connection->ssl != NULL) {
            ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_tls, 0,
                                 "the TLS handshake timed out", NULL);
            return;
        }
        /* kv->err is of an address before this one. */
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_connect, 0,
                             "the connect timed out", NULL);
        return;

    case ngx_autocert_kv_ready:
        req = ngx_autocert_kv_oldest(kv);
        if (req == NULL) {
            ngx_autocert_kv_close(kv);
            return;
        }
        if ((ngx_msec_int_t) (req->deadline - ngx_current_msec) > 0) {
            ngx_autocert_kv_arm_ready(kv);
            return;
        }
        break;

    case ngx_autocert_kv_login:
        break;
    }

    ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_timeout, 0,
                         "no answer in time", NULL);
}


static ngx_uint_t
ngx_autocert_kv_log_due(ngx_autocert_kv_t *kv, ngx_autocert_kv_cause_e cause)
{
    time_t  now = ngx_time(), last = kv->logged[cause];

    return last == 0 || now < last || now - last >= NGX_AUTOCERT_KV_LOG_PERIOD;
}


/* What nginx itself logs about the connection follows the same limit. */
static void
ngx_autocert_kv_set_log(ngx_autocert_kv_t *kv, ngx_autocert_kv_cause_e cause)
{
    ngx_log_t         *log;
    ngx_connection_t  *c = kv->peer.connection;

    log = ngx_autocert_kv_log_due(kv, cause) ? kv->log : &kv->quiet;

    c->log = log;
    c->read->log = log;
    c->write->log = log;
}


/*
 * The store is down: drop the connection, end every request and plan the next
 * connect. The client may be gone afterwards. detail must be safe to log.
 */
static void
ngx_autocert_kv_fail(ngx_autocert_kv_t *kv, ngx_autocert_kv_cause_e cause,
    ngx_err_t err, const char *what, ngx_str_t *detail)
{
    ngx_str_t  none = ngx_string("");

    if (ngx_autocert_kv_log_due(kv, cause)) {
        kv->logged[cause] = ngx_time();
        kv->reported = 1;

        ngx_log_error(NGX_LOG_ERR, kv->log, err,
                      "autocert: shared store \"%V\" is down: %s%s%V",
                      &kv->name, what, detail != NULL ? ": " : "",
                      detail != NULL ? detail : &none);
    }

    ngx_autocert_kv_disconnect(kv);

    kv->state = ngx_autocert_kv_waiting;
    kv->down = 1;

    kv->retry = kv->retry == 0 ? NGX_AUTOCERT_KV_RETRY_MIN
                : ngx_min(kv->retry * 2, NGX_AUTOCERT_KV_RETRY_MAX);
    ngx_autocert_kv_arm(&kv->timer, kv->retry);

    ngx_autocert_kv_finish_all(kv, NGX_ERROR);
}


static void
ngx_autocert_kv_disconnect(ngx_autocert_kv_t *kv)
{
    ngx_connection_t  *c = kv->peer.connection;

    if (kv->resolve != NULL) {
        ngx_resolve_name_done(kv->resolve);
        kv->resolve = NULL;
    }

    if (c != NULL) {
        if (c->ssl) {
            /* Dispose of TLS without arming another event. */
            c->ssl->no_wait_shutdown = 1;
            c->ssl->no_send_shutdown = 1;
            (void) ngx_ssl_shutdown(c);
        }
        ngx_close_connection(c);
        kv->peer.connection = NULL;
    }

    if (kv->conn_pool != NULL) {
        ngx_destroy_pool(kv->conn_pool);
        kv->conn_pool = NULL;
    }

    /* Keep the buffer: a handler may still be reading a reply in it. */
    kv->len = 0;
}


/* Close a connection that is not in use. This is not a failure. */
static void
ngx_autocert_kv_close(ngx_autocert_kv_t *kv)
{
    ngx_autocert_kv_disconnect(kv);
    kv->state = ngx_autocert_kv_idle;

    if (kv->timer.timer_set) {
        ngx_del_timer(&kv->timer);
    }

    if (kv->buf != NULL) {
        ngx_free(kv->buf);
        kv->buf = NULL;
        kv->size = 0;
    }

    if (!ngx_queue_empty(&kv->queue)) {
        ngx_autocert_kv_arm(&kv->kick, 0);
    }
}


/* Runs from an event only. The client may be gone afterwards. */
static void
ngx_autocert_kv_connect(ngx_autocert_kv_t *kv)
{
    ngx_msec_int_t          left;
    ngx_resolver_ctx_t     *ctx, temp;
    ngx_autocert_kv_req_t  *req;

    left = NGX_AUTOCERT_KV_TIMEOUT;

    req = ngx_autocert_kv_oldest(kv);
    if (req != NULL) {
        left = (ngx_msec_int_t) (req->deadline - ngx_current_msec);
        left = ngx_max(left, 1);
    }

    kv->state = ngx_autocert_kv_connecting;
    kv->deadline = ngx_current_msec + (ngx_msec_t) left;
    kv->err = 0;
    kv->tried = 0;
    ngx_autocert_kv_arm(&kv->timer, (ngx_msec_t) left);

    if (!kv->named) {
        ngx_autocert_kv_connect_next(kv);
        return;
    }

    ngx_memzero(&temp, sizeof(ngx_resolver_ctx_t));
    temp.name = kv->conf.host;

    ctx = ngx_resolve_start(kv->conf.resolver, &temp);
    if (ctx == NULL || ctx == NGX_NO_RESOLVER) {
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_resolve, 0,
                             "its name cannot be looked up", NULL);
        return;
    }

    ctx->name = kv->conf.host;
    ctx->handler = ngx_autocert_kv_resolve_handler;
    ctx->data = kv;
    ctx->timeout = NGX_AUTOCERT_KV_TIMEOUT;
    ctx->cancelable = 1;
    kv->resolve = ctx;

    /* The handler can run inside this call: do not use kv after NGX_OK. */
    if (ngx_resolve_name(ctx) != NGX_OK) {
        kv->resolve = NULL;
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_resolve, 0,
                             "its name cannot be looked up", NULL);
    }
}


static void
ngx_autocert_kv_resolve_handler(ngx_resolver_ctx_t *ctx)
{
    ngx_autocert_kv_t       *kv = ctx->data;
    ngx_str_t                reason;
    ngx_uint_t               i;
    ngx_resolver_addr_t     *from;
    ngx_autocert_kv_addr_t  *to;

    if (ctx->state) {
        reason.data = (u_char *) ngx_resolver_strerror(ctx->state);
        reason.len = ngx_strlen(reason.data);
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_resolve, 0,
                             "its name cannot be looked up", &reason);
        return;
    }

    kv->naddrs = 0;

    for (i = 0; i < ctx->naddrs && kv->naddrs < NGX_AUTOCERT_KV_ADDRS; i++) {
        from = &ctx->addrs[i];

        if (from->socklen == 0
            || (size_t) from->socklen > sizeof(ngx_sockaddr_t))
        {
            continue;
        }

        to = &kv->addrs[kv->naddrs++];
        ngx_memcpy(&to->sockaddr, from->sockaddr, from->socklen);
        to->socklen = from->socklen;
        ngx_inet_set_port(&to->sockaddr.sockaddr, kv->conf.port);
    }

    ngx_resolve_name_done(ctx);
    kv->resolve = NULL;

    if (kv->naddrs != 0) {
        kv->first = (ngx_uint_t) ngx_random() % kv->naddrs;
    }

    ngx_autocert_kv_connect_next(kv);
}


/* The client may be gone afterwards. */
static void
ngx_autocert_kv_connect_next(ngx_autocert_kv_t *kv)
{
    ngx_int_t   rc;
    ngx_uint_t  i;

    while (kv->tried < kv->naddrs
           && (ngx_msec_int_t) (kv->deadline - ngx_current_msec) > 0)
    {
        i = (kv->first + kv->tried++) % kv->naddrs;

        rc = ngx_autocert_kv_connect_addr(kv, &kv->addrs[i]);

        if (rc == NGX_OK) {
            ngx_autocert_kv_connected(kv);
            return;
        }

        if (rc == NGX_AGAIN) {
            return;
        }
    }

    ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_connect, kv->err,
                         "cannot connect", NULL);
}


/* NGX_DECLINED: try the next address. */
static ngx_int_t
ngx_autocert_kv_connect_addr(ngx_autocert_kv_t *kv,
    ngx_autocert_kv_addr_t *addr)
{
    ngx_int_t               rc;
    ngx_msec_int_t          left;
    ngx_connection_t       *c;
    ngx_peer_connection_t  *peer = &kv->peer;

    if (kv->conn_pool == NULL) {
        kv->conn_pool = ngx_create_pool(1024, kv->log);
        if (kv->conn_pool == NULL) {
            return NGX_DECLINED;
        }
    }

    ngx_memzero(peer, sizeof(ngx_peer_connection_t));
    peer->sockaddr = &addr->sockaddr.sockaddr;
    peer->socklen = addr->socklen;
    peer->name = &kv->name;
    peer->get = ngx_event_get_peer;
    peer->log = ngx_autocert_kv_log_due(kv, ngx_autocert_kv_cause_connect)
                ? kv->log : &kv->quiet;
    peer->log_error = NGX_ERROR_ERR;

    rc = ngx_event_connect_peer(peer);

    if (rc != NGX_OK && rc != NGX_AGAIN) {
        return NGX_DECLINED;
    }

    c = peer->connection;
    c->data = kv;
    c->pool = kv->conn_pool;
    c->read->handler = ngx_autocert_kv_connect_handler;
    c->write->handler = ngx_autocert_kv_connect_handler;

    /* This address's budget includes TLS, even if TCP connected at once. */
    if ((rc == NGX_AGAIN || kv->conf.tls) && kv->tried < kv->naddrs) {
        left = (ngx_msec_int_t) (kv->deadline - ngx_current_msec);
        left = ngx_max(left, 0);
        c->write->cancelable = 1;
        ngx_add_timer(c->write,
                      (ngx_msec_t) left / (kv->naddrs - kv->tried + 1));
    }

    return rc;
}


static ngx_uint_t
ngx_autocert_kv_address_expired(ngx_connection_t *c)
{
    ngx_event_t  *ev = c->write;

    return ev->timedout || (ev->timer_set
                            && (ngx_msec_int_t)
                               (ev->timer.key - ngx_current_msec) <= 0);
}


static void
ngx_autocert_kv_connect_handler(ngx_event_t *ev)
{
    int                 err;
    socklen_t           len;
    ngx_sockaddr_t      sa;
    ngx_connection_t   *c = ev->data;
    ngx_autocert_kv_t  *kv = c->data;

    err = 0;

    if (ngx_autocert_kv_address_expired(c)) {
        err = NGX_ETIMEDOUT;

    } else {
        len = sizeof(int);

        if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, (void *) &err, &len)
            == -1)
        {
            err = ngx_socket_errno;
        }

        if (err == 0) {
            /* A stale event can arrive while the connect is in progress. */
            len = sizeof(ngx_sockaddr_t);

            if (getpeername(c->fd, &sa.sockaddr, &len) == -1) {
                err = ngx_socket_errno;

                if (err == NGX_ENOTCONN) {
                    return;
                }
            }
        }
    }

    if (err != 0) {
        kv->err = err;
        ngx_close_connection(c);
        kv->peer.connection = NULL;
        ngx_autocert_kv_connect_next(kv);
        return;
    }

    if (!kv->conf.tls && c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_internal, 0,
                             "internal error", NULL);
        return;
    }

    ngx_autocert_kv_connected(kv);
}


static void
ngx_autocert_kv_connected(ngx_autocert_kv_t *kv)
{
    SSL               *ssl;
    const char        *host;
    ngx_connection_t  *c = kv->peer.connection;

    /* Requests are small, and several can go out without an answer between. */
    if (ngx_tcp_nodelay(c) != NGX_OK) {
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_connect, 0,
                             "cannot connect", NULL);
        return;
    }

    if (!kv->conf.tls) {
        ngx_autocert_kv_start_login(kv);
        return;
    }

    ngx_autocert_kv_set_log(kv, ngx_autocert_kv_cause_tls);

    if (ngx_ssl_create_connection(&kv->tls.ssl, c, NGX_SSL_CLIENT) != NGX_OK) {
        goto failed;
    }

    ssl = c->ssl->connection;
    host = (char *) kv->conf.host.data;

    /* Verify the expected identity before sending a client certificate. */
    if (kv->named) {
        if (SSL_set_tlsext_host_name(ssl, host) != 1
            || SSL_set1_host(ssl, host) != 1)
        {
            goto failed;
        }

    } else if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) != 1) {
        goto failed;
    }

    if (ngx_ssl_handshake(c) == NGX_AGAIN) {
        c->ssl->handler = ngx_autocert_kv_tls_handler;
        return;
    }

    ngx_autocert_kv_tls_handler(c);
    return;

failed:

    ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_tls, 0,
                         "cannot start TLS", NULL);
}


/*
 * Leave an address whose TLS handshake did not complete. NGX_DECLINED: there is
 * no other address or no time, and nothing has changed. After NGX_OK the
 * connection is gone, and the client may be gone too.
 */
static ngx_int_t
ngx_autocert_kv_next_address(ngx_autocert_kv_t *kv, ngx_err_t err)
{
    if (kv->tried >= kv->naddrs
        || (ngx_msec_int_t) (kv->deadline - ngx_current_msec) <= 0)
    {
        return NGX_DECLINED;
    }

    kv->err = err;
    ngx_autocert_kv_disconnect(kv);
    ngx_autocert_kv_connect_next(kv);

    return NGX_OK;
}


/* Nothing is sent before the server has proven its name. */
static void
ngx_autocert_kv_tls_handler(ngx_connection_t *c)
{
    long                rc;
    X509               *cert;
    ngx_int_t           match;
    ngx_str_t           reason;
    ngx_autocert_kv_t  *kv = c->data;

    /* nginx calls the handler directly when the write event times out. */
    if (c->write->timedout) {
        goto timedout;
    }

    rc = SSL_get_verify_result(c->ssl->connection);

    if (rc == X509_V_ERR_HOSTNAME_MISMATCH
        || rc == X509_V_ERR_IP_ADDRESS_MISMATCH)
    {
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_tls, 0,
                             "its certificate is for another name", NULL);
        return;
    }

    if (!c->ssl->handshaked) {
        /* A certificate that was refused ends the attempt. */
        if (rc == X509_V_OK && ngx_autocert_kv_next_address(kv, 0) == NGX_OK) {
            return;
        }

        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_tls, 0,
                             "the TLS handshake failed", NULL);
        return;
    }

    if (rc != X509_V_OK) {
        reason.data = (u_char *) X509_verify_cert_error_string(rc);
        reason.len = ngx_strlen(reason.data);
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_tls, 0,
                             "its certificate is not trusted", &reason);
        return;
    }

    if (kv->named) {
        match = ngx_ssl_check_host(c, &kv->conf.host) == NGX_OK;

    } else {
        cert = SSL_get_peer_certificate(c->ssl->connection);
        match = cert != NULL
                && X509_check_ip_asc(cert, (char *) kv->conf.host.data, 0) == 1;
        X509_free(cert);
    }

    if (!match) {
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_tls, 0,
                             "its certificate is for another name", NULL);
        return;
    }

    if (ngx_autocert_kv_address_expired(c)
        || (ngx_msec_int_t) (kv->deadline - ngx_current_msec) <= 0)
    {
        goto timedout;
    }

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    ngx_autocert_kv_start_login(kv);
    return;

timedout:

    if (ngx_autocert_kv_next_address(kv, NGX_ETIMEDOUT) == NGX_OK) {
        return;
    }

    ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_tls, 0,
                         "the TLS handshake timed out", NULL);
}


static ngx_int_t
ngx_autocert_kv_login_step(ngx_autocert_kv_t *kv, ngx_autocert_kv_step_e step,
    ngx_uint_t argc, ngx_str_t *argv)
{
    ngx_autocert_kv_req_t  *req;

    req = ngx_autocert_kv_encode(kv, argc, argv);
    if (req == NULL) {
        return NGX_ERROR;
    }

    req->step = step;
    ngx_queue_insert_tail(&kv->login, &req->queue);

    return NGX_OK;
}


/*
 * The PING also finds a server that wants a password that is not configured, or
 * that is still loading its data.
 */
static void
ngx_autocert_kv_start_login(ngx_autocert_kv_t *kv)
{
    u_char             db[NGX_INT_T_LEN];
    ngx_int_t          rc = NGX_OK;
    ngx_str_t          argv[3];
    ngx_uint_t         n;
    ngx_connection_t  *c = kv->peer.connection;

    kv->state = ngx_autocert_kv_login;

    ngx_autocert_kv_set_log(kv, ngx_autocert_kv_cause_closed);
    c->read->handler = ngx_autocert_kv_read_handler;
    c->write->handler = ngx_autocert_kv_write_handler;

    if (kv->conf.password.len != 0) {
        n = 0;
        ngx_str_set(&argv[n], "AUTH");
        n++;
        if (kv->conf.user.len != 0) {
            argv[n++] = kv->conf.user;
        }
        argv[n++] = kv->conf.password;
        rc = ngx_autocert_kv_login_step(kv, ngx_autocert_kv_auth, n, argv);
    }

    if (rc == NGX_OK && kv->conf.db != 0) {
        ngx_str_set(&argv[0], "SELECT");
        argv[1].data = db;
        argv[1].len = ngx_sprintf(db, "%ui", kv->conf.db) - db;
        rc = ngx_autocert_kv_login_step(kv, ngx_autocert_kv_select, 2, argv);
    }

    if (rc == NGX_OK) {
        ngx_str_set(&argv[0], "PING");
        rc = ngx_autocert_kv_login_step(kv, ngx_autocert_kv_ping, 1, argv);
    }

    if (rc != NGX_OK) {
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_internal, 0,
                             "out of memory", NULL);
        return;
    }

    ngx_autocert_kv_write_handler(c->write);
}


/* NGX_DECLINED: deadline reached. This runs no handler. */
static ngx_int_t
ngx_autocert_kv_send(ngx_autocert_kv_t *kv)
{
    ssize_t                 n;
    ngx_msec_t              deadline;
    ngx_queue_t            *q, *queue;
    ngx_connection_t       *c = kv->peer.connection;
    ngx_autocert_kv_req_t  *req;

    queue = kv->state == ngx_autocert_kv_ready ? &kv->queue : &kv->login;
    if (ngx_queue_empty(queue)) {
        return ngx_handle_write_event(c->write, 0);
    }

    /* Until a reply is handled, the oldest request controls the connection. */
    deadline = kv->state == ngx_autocert_kv_ready
               ? ngx_autocert_kv_oldest(kv)->deadline : kv->deadline;

    while (!ngx_queue_empty(queue)) {
        q = ngx_queue_head(queue);
        req = ngx_queue_data(q, ngx_autocert_kv_req_t, queue);

        while (req->sent < req->len) {
            if ((ngx_msec_int_t) (deadline - ngx_current_msec) <= 0) {
                /* Close the connection before sending any more of a frame. */
                return NGX_DECLINED;
            }

            n = c->send(c, req->bytes + req->sent, req->len - req->sent);

            if (n == NGX_AGAIN) {
                return ngx_handle_write_event(c->write, 0);
            }
            if (n <= 0) {
                return NGX_ERROR;
            }

            req->sent += n;
        }

        ngx_queue_remove(q);
        ngx_queue_insert_tail(&kv->sent, q);
    }

    return ngx_handle_write_event(c->write, 0);
}


/* The client may be gone afterwards. */
static void
ngx_autocert_kv_send_failed(ngx_autocert_kv_t *kv, ngx_int_t rc)
{
    if (rc == NGX_DECLINED) {
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_timeout, 0,
                             "no answer in time", NULL);
    } else {
        ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_closed, 0,
                             "the connection was lost", NULL);
    }
}


/*
 * Sends, and then reads: bytes or a close can have arrived with an event that
 * an earlier handler of this connection used up.
 */
static void
ngx_autocert_kv_write_handler(ngx_event_t *ev)
{
    ngx_int_t           rc;
    ngx_connection_t   *c = ev->data;
    ngx_autocert_kv_t  *kv = c->data;

    rc = ngx_autocert_kv_send(kv);
    if (rc != NGX_OK) {
        ngx_autocert_kv_send_failed(kv, rc);
        return;
    }

    if (kv->state == ngx_autocert_kv_ready) {
        ngx_autocert_kv_arm_ready(kv);
    }

    ngx_autocert_kv_read_handler(c->read);
}


static void
ngx_autocert_kv_read_handler(ngx_event_t *ev)
{
    ssize_t                 n;
    ngx_connection_t       *c = ev->data;
    ngx_autocert_kv_t      *kv = c->data;
    ngx_autocert_kv_req_t  *req;

    for ( ;; ) {
        if (kv->len == kv->size && ngx_autocert_kv_grow(kv) != NGX_OK) {
            ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_internal, 0,
                                 "out of memory", NULL);
            return;
        }

        n = c->recv(c, kv->buf + kv->len, kv->size - kv->len);

        if (n == NGX_AGAIN) {
            if (ngx_handle_read_event(ev, 0) != NGX_OK) {
                ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_internal, 0,
                                     "internal error", NULL);
            }
            return;
        }

        if (n <= 0) {
            break;
        }

        kv->len += n;

        if (ngx_autocert_kv_replies(kv) != NGX_OK) {
            return;
        }
    }

    /*
     * A server may close a connection that waits for nothing. A request that
     * was not sent yet then goes over a new connection.
     */
    if (kv->state == ngx_autocert_kv_ready && ngx_queue_empty(&kv->sent)) {
        req = ngx_autocert_kv_oldest(kv);

        if (req == NULL || req->sent == 0) {
            ngx_autocert_kv_close(kv);
            return;
        }
    }

    ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_closed, 0,
                         "the connection was lost", NULL);
}


/* The parser gives its verdict on a full buffer of the largest size. */
static ngx_int_t
ngx_autocert_kv_grow(ngx_autocert_kv_t *kv)
{
    u_char  *p;
    size_t   size;

    size = kv->size == 0 ? NGX_AUTOCERT_KV_RECV_INIT : kv->size * 2;

    if (size > NGX_AUTOCERT_KV_REPLY_MAX) {
        return NGX_ERROR;
    }

    p = ngx_alloc(size, kv->log);
    if (p == NULL) {
        return NGX_ERROR;
    }

    if (kv->buf != NULL) {
        ngx_memcpy(p, kv->buf, kv->len);
        ngx_free(kv->buf);
    }

    kv->buf = p;
    kv->size = size;

    return NGX_OK;
}


/* Hand out the complete replies. NGX_DONE: the client may be gone. */
static ngx_int_t
ngx_autocert_kv_replies(ngx_autocert_kv_t *kv)
{
    size_t                   pos = 0;
    ngx_int_t                rc;
    ngx_uint_t               user;
    ngx_msec_t               deadline;
    ngx_queue_t             *q;
    ngx_autocert_kv_req_t   *req;
    ngx_autocert_kv_step_e   step;

    while (pos < kv->len) {

        if (ngx_queue_empty(&kv->sent)) {
            ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_reply, 0,
                                 "it sent a reply without a request", NULL);
            return NGX_DONE;
        }

        q = ngx_queue_head(&kv->sent);
        req = ngx_queue_data(q, ngx_autocert_kv_req_t, queue);
        deadline = kv->state == ngx_autocert_kv_login ? kv->deadline
                                                     : req->deadline;

        if ((ngx_msec_int_t) (deadline - ngx_current_msec) <= 0) {
            ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_timeout, 0,
                                 "no answer in time", NULL);
            return NGX_DONE;
        }

        rc = ngx_autocert_kv_parse(&kv->reply, kv->buf + pos, kv->len - pos);

        if (rc == NGX_AGAIN) {
            break;
        }

        if (rc != NGX_OK) {
            ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_reply, 0,
                                 "it sent a malformed or too large reply",
                                 NULL);
            return NGX_DONE;
        }

        pos += kv->reply.size;

        ngx_queue_remove(q);

        user = req->handler != NULL;
        step = req->step;

        kv->busy++;
        ngx_autocert_kv_finish(req, NGX_OK, &kv->reply);
        kv->busy--;

        if (kv->stopped) {
            if (kv->busy == 0) {
                ngx_autocert_kv_release(kv);
            }
            return NGX_DONE;
        }

        if (!user && ngx_autocert_kv_login_reply(kv, step) != NGX_OK) {
            return NGX_DONE;
        }
    }

    kv->len -= pos;
    if (pos != 0 && kv->len != 0) {
        ngx_memmove(kv->buf, kv->buf + pos, kv->len);
    }

    if (kv->state == ngx_autocert_kv_login && ngx_queue_empty(&kv->login)
        && ngx_queue_empty(&kv->sent))
    {
        kv->state = ngx_autocert_kv_ready;
        kv->down = 0;
        kv->retry = 0;

        if (kv->reported) {
            kv->reported = 0;
            ngx_log_error(NGX_LOG_NOTICE, kv->log, 0,
                          "autocert: shared store \"%V\" is back", &kv->name);
        }

        rc = ngx_autocert_kv_send(kv);
        if (rc != NGX_OK) {
            ngx_autocert_kv_send_failed(kv, rc);
            return NGX_DONE;
        }
    }

    if (kv->state == ngx_autocert_kv_ready) {
        ngx_autocert_kv_arm_ready(kv);
    }

    return NGX_OK;
}


/* NGX_DONE: the client may be gone. */
static ngx_int_t
ngx_autocert_kv_login_reply(ngx_autocert_kv_t *kv, ngx_autocert_kv_step_e step)
{
    ngx_str_t                 code;
    ngx_autocert_kv_value_t  *v = &kv->reply.value;

    static ngx_str_t  want[] = {
        ngx_string("OK"),
        ngx_string("OK"),
        ngx_string("PONG")
    };
    static const char  *what[] = {
        "the login failed",
        "the database cannot be selected",
        "it is not ready"
    };

    if (v->type == NGX_AUTOCERT_KV_STATUS && v->str.len == want[step].len
        && ngx_memcmp(v->str.data, want[step].data, want[step].len) == 0)
    {
        return NGX_OK;
    }

    code = ngx_autocert_kv_error_code(v);
    ngx_autocert_kv_fail(kv, ngx_autocert_kv_cause_login, 0, what[step], &code);

    return NGX_DONE;
}


/* A decimal number in its one canonical form, and the end of the line. */
static ngx_int_t
ngx_autocert_kv_parse_number(u_char **pos, u_char *last, int64_t *num)
{
    u_char      *p = *pos;
    uint64_t     n, max;
    ngx_uint_t   digit, digits, negative;

    n = 0;
    digits = 0;
    negative = 0;

    if (p < last && *p == '-') {
        negative = 1;
        p++;
    }

    max = ((uint64_t) 1 << 63) - (negative ? 0 : 1);

    for ( /* void */ ; p < last; p++) {

        if (*p == CR) {
            if (digits == 0 || (negative && n == 0)) {
                return NGX_ERROR;
            }
            if (last - p < 2) {
                return NGX_AGAIN;
            }
            if (p[1] != LF) {
                return NGX_ERROR;
            }

            /* in two steps, as -(2^63) has no positive counterpart */
            *num = negative ? -(int64_t) (n - 1) - 1 : (int64_t) n;
            *pos = p + 2;
            return NGX_OK;
        }

        if (*p < '0' || *p > '9' || (digits != 0 && n == 0)) {
            return NGX_ERROR;
        }

        digit = *p - '0';

        if (n > (max - digit) / 10) {
            return NGX_ERROR;
        }

        n = n * 10 + digit;
        digits++;
    }

    return NGX_AGAIN;
}


static ngx_int_t
ngx_autocert_kv_parse_line(u_char **pos, u_char *last, ngx_str_t *line)
{
    u_char  *p, *start = *pos;

    for (p = start; p < last; p++) {

        if (*p == CR) {
            if (last - p < 2) {
                return NGX_AGAIN;
            }
            if (p[1] != LF) {
                return NGX_ERROR;
            }

            line->data = start;
            line->len = p - start;
            *pos = p + 2;
            return NGX_OK;
        }

        if (*p == LF || p - start == NGX_AUTOCERT_KV_LINE_MAX) {
            return NGX_ERROR;
        }
    }

    return NGX_AGAIN;
}


/* One value; of an array only its header, with the count in v->num. */
static ngx_int_t
ngx_autocert_kv_parse_value(ngx_autocert_kv_value_t *v, u_char *buf,
    u_char **pos, u_char *last, ngx_uint_t in_array)
{
    u_char     *p = *pos;
    size_t      used;
    ngx_int_t   rc;

    if (p == last) {
        return NGX_AGAIN;
    }

    ngx_memzero(v, sizeof(ngx_autocert_kv_value_t));
    v->type = *p++;

    switch (v->type) {

    case NGX_AUTOCERT_KV_STATUS:
    case NGX_AUTOCERT_KV_ERROR:
        rc = ngx_autocert_kv_parse_line(&p, last, &v->str);
        break;

    case NGX_AUTOCERT_KV_INTEGER:
        rc = ngx_autocert_kv_parse_number(&p, last, &v->num);
        break;

    case NGX_AUTOCERT_KV_ARRAY:
        if (in_array) {
            return NGX_ERROR;
        }

        rc = ngx_autocert_kv_parse_number(&p, last, &v->num);
        if (rc != NGX_OK) {
            break;
        }
        if (v->num == -1) {
            v->nil = 1;
            break;
        }
        if (v->num < 0 || v->num > NGX_AUTOCERT_KV_ELTS_MAX) {
            return NGX_ERROR;
        }
        break;

    case NGX_AUTOCERT_KV_BULK:
        rc = ngx_autocert_kv_parse_number(&p, last, &v->num);
        if (rc != NGX_OK) {
            break;
        }
        if (v->num == -1) {
            v->nil = 1;
            break;
        }

        /* Refuse the length before its bytes arrive. */
        used = p - buf;
        if (v->num < 0 || used + 2 > NGX_AUTOCERT_KV_REPLY_MAX
            || v->num > (int64_t) (NGX_AUTOCERT_KV_REPLY_MAX - 2 - used))
        {
            return NGX_ERROR;
        }

        v->str.data = p;
        v->str.len = (size_t) v->num;

        if ((size_t) (last - p) <= v->str.len) {
            return NGX_AGAIN;
        }
        p += v->str.len;

        if (*p != CR || (last - p >= 2 && p[1] != LF)) {
            return NGX_ERROR;
        }
        if (last - p < 2) {
            return NGX_AGAIN;
        }
        p += 2;
        break;

    default:
        return NGX_ERROR;
    }

    if (rc == NGX_OK) {
        *pos = p;
    }

    return rc;
}


ngx_int_t
ngx_autocert_kv_parse(ngx_autocert_kv_reply_t *reply, u_char *buf, size_t len)
{
    u_char      *p = buf, *last = buf + len;
    ngx_int_t    rc;
    ngx_uint_t   i, n;

    reply->nelts = 0;
    reply->size = 0;

    rc = ngx_autocert_kv_parse_value(&reply->value, buf, &p, last, 0);

    if (rc == NGX_OK && reply->value.type == NGX_AUTOCERT_KV_ARRAY
        && !reply->value.nil)
    {
        n = (ngx_uint_t) reply->value.num;

        for (i = 0; i < n && rc == NGX_OK; i++) {
            rc = ngx_autocert_kv_parse_value(&reply->elts[i], buf, &p, last, 1);
        }

        reply->nelts = n;
    }

    /* Short values can still add up to more than the limit. */
    if (rc == NGX_AGAIN && len >= NGX_AUTOCERT_KV_REPLY_MAX) {
        return NGX_ERROR;
    }

    if (rc == NGX_OK) {
        reply->size = p - buf;

        if (reply->size > NGX_AUTOCERT_KV_REPLY_MAX) {
            return NGX_ERROR;
        }
    }

    return rc;
}


ngx_str_t
ngx_autocert_kv_error_code(ngx_autocert_kv_value_t *value)
{
    size_t      i, len;
    ngx_str_t   unknown = ngx_string("unknown error");

    static const ngx_str_t  codes[] = {
        ngx_string("ERR"),
        ngx_string("NOAUTH"),
        ngx_string("WRONGPASS"),
        ngx_string("NOPERM"),
        ngx_string("OOM"),
        ngx_string("LOADING"),
        ngx_string("BUSY"),
        ngx_string("READONLY"),
        ngx_string("MISCONF"),
        ngx_string("TRYAGAIN"),
        ngx_string("CLUSTERDOWN"),
        ngx_string("MASTERDOWN"),
        ngx_string("MOVED"),
        ngx_string("ASK")
    };

    if (value->type == NGX_AUTOCERT_KV_ERROR) {
        for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
            len = codes[i].len;
            if (value->str.len >= len
                && (value->str.len == len || value->str.data[len] == ' ')
                && ngx_memcmp(value->str.data, codes[i].data, len) == 0)
            {
                return codes[i];
            }
        }
    }

    return unknown;
}
