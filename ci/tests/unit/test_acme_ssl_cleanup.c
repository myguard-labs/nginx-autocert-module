/*
 * Check ACME SSL ownership with the shipped function bodies and real OpenSSL
 * objects. Fail one OpenSSL allocation only while setting the SNI hostname.
 * An SSL ex-data callback independently observes SSL destruction.
 *
 * Peer connect, SO_ERROR, getpeername, SSL wrapper creation and shutdown,
 * timers, event dispatch, connection close and post-TLS callbacks are
 * modeled. No socket or nginx backend is used. TLS success here means a
 * pending handshake, and the test supplies host_is_ip without exercising
 * address parsing. The resolved-address fallback (connect_next and
 * connect_failed) is sliced too, and runs over a test-owned address array.
 *
 * The request start and the resolve handler are sliced too: the resolver is a
 * stub that fails to start or calls back inline, while URL reading and the
 * origin check are accepted unconditionally.
 *
 * The reload cancel is sliced as well and runs with several requests in flight.
 * Those requests are heap blocks that their modeled pool frees, so a sanitizer
 * build reports any use after the cancel.
 */
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

typedef unsigned char u_char;
typedef int ngx_int_t;
typedef unsigned int ngx_uint_t;
typedef unsigned long ngx_msec_t;
typedef long ngx_msec_int_t;
typedef int ngx_err_t;

typedef union {
    struct sockaddr sockaddr;
    struct sockaddr_storage storage;
} ngx_sockaddr_t;

#define NGX_OK 0
#define NGX_ERROR (-1)
#define NGX_AGAIN (-2)
#define NGX_BUSY (-3)
#define NGX_DECLINED (-4)
#define NGX_ERROR_ERR 1
#define NGX_LOG_ERR 3
#define NGX_LOG_DEBUG_CORE 0
#define NGX_SSL_BUFFER 1
#define NGX_SSL_CLIENT 2
#define NGX_SOCKADDR_STRLEN 64
#define NGX_AUTOCERT_REQUEST_TOTAL 150000
#define NGX_ENOTCONN ENOTCONN

typedef struct {
    size_t len;
    u_char *data;
} ngx_str_t;

static ngx_msec_t ngx_current_msec;
/* What the address walk logged, by format string. */
static int time_limit_logs;
static int total_logs;
static int all_failed_logs;
static int next_address_logs;

/* A function, not a no-op macro, so logged values count as used. */
static void test_log_error(ngx_uint_t level, void *log, ngx_err_t err,
                           const char *fmt, ...)
{
    va_list args;
    int i;

    (void) level;
    (void) log;
    (void) err;
    time_limit_logs += strstr(fmt, "time limit reached") != NULL;
    total_logs += strstr(fmt, "exceeded its total time limit") != NULL;
    all_failed_logs += strstr(fmt, "failed on all") != NULL;
    /* The per-address messages end in "%s", the fallback suffix. */
    if (strstr(fmt, "address %V") != NULL) {
        va_start(args, fmt);
        (void) va_arg(args, ngx_str_t *);
        (void) va_arg(args, ngx_str_t *);
        for (i = strstr(fmt, "%V %s%s") != NULL; i > 0; i--) {
            (void) va_arg(args, const char *);
        }
        next_address_logs += *va_arg(args, const char *) != '\0';
        va_end(args);
    }
}

#define ngx_log_error(level, log, err, ...) \
    test_log_error((level), (log), (err), __VA_ARGS__)
#define ngx_log_debug1(...) ((void) 0)
#define ngx_log_debug2(...) ((void) 0)
#define ngx_log_debug3(...) ((void) 0)

typedef struct ngx_queue_s ngx_queue_t;

/* As in ngx_queue.h. */
struct ngx_queue_s {
    ngx_queue_t *prev;
    ngx_queue_t *next;
};

#define ngx_queue_empty(h) ((h) == (h)->prev)
#define ngx_queue_head(h) ((h)->next)
#define ngx_queue_insert_tail(h, x) \
    (x)->prev = (h)->prev; \
    (x)->prev->next = x; \
    (x)->next = h; \
    (h)->prev = x
#define ngx_queue_remove(x) \
    (x)->next->prev = (x)->prev; \
    (x)->prev->next = (x)->next
#define ngx_queue_data(q, type, link) \
    ((type *) (void *) ((u_char *) (q) - offsetof(type, link)))

typedef struct ngx_event_s ngx_event_t;
typedef struct ngx_connection_s ngx_connection_t;
typedef struct ngx_ssl_connection_s ngx_ssl_connection_t;
typedef struct ngx_autocert_acme_request_s ngx_autocert_acme_request_t;

struct ngx_event_s {
    void *data;
    void *log;
    unsigned timedout : 1;
    unsigned timer_set : 1;
    unsigned cancelable : 1;
    void (*handler)(ngx_event_t *ev);
};

struct ngx_ssl_connection_s {
    SSL *connection;
    void (*handler)(ngx_connection_t *c);
    unsigned no_wait_shutdown : 1;
    unsigned no_send_shutdown : 1;
};

struct ngx_connection_s {
    int fd;
    void *data;
    void *pool;
    void *log;
    ngx_event_t *read;
    ngx_event_t *write;
    ngx_ssl_connection_t *ssl;
    int closed;
};

typedef struct {
    SSL_CTX *ctx;
} ngx_ssl_t;

typedef struct {
    struct sockaddr *sockaddr;
    socklen_t socklen;
    ngx_str_t *name;
    ngx_int_t (*get)(void *, void *);
    void *log;
    int log_error;
    ngx_connection_t *connection;
} ngx_peer_connection_t;

typedef struct {
    struct sockaddr *sockaddr;
    socklen_t socklen;
} ngx_addr_t;

typedef struct ngx_resolver_ctx_s ngx_resolver_ctx_t;
typedef struct { int unused; } ngx_resolver_t;

struct ngx_resolver_ctx_s {
    ngx_str_t name;
    void (*handler)(ngx_resolver_ctx_t *ctx);
    void *data;
    ngx_msec_t timeout;
    ngx_int_t state;
    size_t naddrs; /* pointer-sized, as ngx_uint_t is */
    ngx_addr_t *addrs;
};

typedef struct {
    ngx_ssl_t ssl;
    ngx_msec_t connect_timeout;
    ngx_msec_t timeout;
    ngx_resolver_t *resolver;
    ngx_msec_t resolver_timeout;
} ngx_autocert_acme_client_t;

/* Same tag and layout as the address type in ngx_autocert_acme.c. */
typedef struct ngx_autocert_acme_addr_s {
    ngx_sockaddr_t sockaddr;
    socklen_t socklen;
} ngx_autocert_acme_addr_t;

struct ngx_autocert_acme_request_s {
    ngx_autocert_acme_client_t *client;
    void *pool;
    void *log;
    ngx_str_t host;
    ngx_uint_t host_is_ip;
    ngx_peer_connection_t peer;
    ngx_autocert_acme_addr_t *addrs;
    ngx_uint_t naddrs;
    ngx_uint_t addr_start;
    ngx_uint_t addr_tried;
    ngx_msec_t connect_deadline;
    ngx_resolver_ctx_t *resolve;
    ngx_str_t method;
    ngx_str_t url;
    ngx_str_t uri;
    ngx_uint_t port;
    long content_length;
    ngx_uint_t done;
    ngx_queue_t inflight;
    ngx_event_t total;
    unsigned close_notify : 1;
    void (*handler)(ngx_autocert_acme_request_t *r, ngx_int_t rc);
};

enum scenario {
    SCENARIO_SUCCESS,
    SCENARIO_SNI_ALLOC_FAIL,
    SCENARIO_CREATE_FAIL,
};

static enum scenario current_scenario;
static ngx_int_t connect_result;
static ngx_int_t handshake_result;
static int fail_next_crypto_alloc;
static int crypto_alloc_failures;
static int ssl_new_calls;
static int sni_calls;
static int shutdown_calls;
static int close_calls;
static int live_ssl_objects;
static int completion_calls;
static int free_notifications;
static int invalid_free_notifications;
static int invalid_shutdown_state;
static int invalid_close_state;
static int invalid_completion_state;
static int timer_arms;
static int timer_deletes;
static ngx_msec_t last_timer;
/* The timer of the whole request, counted apart from the phase timers. */
static int total_arms;
static int total_deletes;
/* The next N peer connects fail synchronously. */
static int sync_failures;
/* SO_ERROR and getpeername() errno the next connect-handler run observes. */
static int so_error_value;
static int getpeername_errno;
static int getpeername_calls;
/* Closes made by the address fallback while the request is still inflight,
 * before the final close (or completion) of the case. */
static int fallback_closes;
static int inflight_lost_on_fallback_close;
/* Closes that must have happened when the completion handler runs. */
static int completion_closes;
static int allocation_index;
static int allocation_marker;
static ngx_int_t completion_rc;
static ngx_connection_t connection;
static ngx_event_t read_event;
static ngx_event_t write_event;
/* The connection the next peer connect hands out. */
static ngx_connection_t *next_connection;
static int resolve_done_calls;
static int pool_destroys;
static int invalid_pool_destroys;
/* Runs once, from the next connection close. */
static void (*close_hook)(void);
static ngx_queue_t ngx_autocert_acme_inflight = {
    &ngx_autocert_acme_inflight, &ngx_autocert_acme_inflight
};

static int tracked_requests(void)
{
    const ngx_queue_t *q;
    int n = 0;

    for (q = ngx_autocert_acme_inflight.next;
         q != &ngx_autocert_acme_inflight; q = q->next)
    {
        n++;
    }
    return n;
}

static int is_tracked(const ngx_autocert_acme_request_t *r)
{
    const ngx_queue_t *q;

    for (q = ngx_autocert_acme_inflight.next;
         q != &ngx_autocert_acme_inflight; q = q->next)
    {
        if (q == &r->inflight) {
            return 1;
        }
    }
    return 0;
}

static void ngx_autocert_acme_total_handler(ngx_event_t *ev);

static int total_armed(const ngx_autocert_acme_request_t *r)
{
    return r->total.timer_set && r->total.data == r
           && r->total.handler == ngx_autocert_acme_total_handler;
}

static int only_tracked(const ngx_autocert_acme_request_t *r)
{
    return tracked_requests() == 1 && is_tracked(r) && total_armed(r);
}

static void *tracked_crypto_malloc(size_t bytes, const char *file, int line)
{
    (void) file;
    (void) line;
    if (fail_next_crypto_alloc) {
        fail_next_crypto_alloc = 0;
        crypto_alloc_failures++;
        return NULL;
    }
    return malloc(bytes);
}

static void *tracked_crypto_realloc(void *ptr, size_t bytes, const char *file,
                                    int line)
{
    (void) file;
    (void) line;
    if (fail_next_crypto_alloc) {
        fail_next_crypto_alloc = 0;
        crypto_alloc_failures++;
        return NULL;
    }
    return realloc(ptr, bytes);
}

static void tracked_crypto_free(void *ptr, const char *file, int line)
{
    (void) file;
    (void) line;
    free(ptr);
}

static void observe_ssl_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                             int index, long argl, void *argp)
{
    (void) parent;
    (void) ad;
    (void) index;
    (void) argl;
    (void) argp;
    free_notifications++;
    invalid_free_notifications += ptr != &allocation_marker;
}

static long test_set_tlsext_host_name(SSL *ssl, const char *name)
{
    long result;

    sni_calls++;
    fail_next_crypto_alloc = current_scenario == SCENARIO_SNI_ALLOC_FAIL;
    result = SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME,
                      TLSEXT_NAMETYPE_host_name, (void *) name);
    fail_next_crypto_alloc = 0;
    return result;
}

#undef SSL_set_tlsext_host_name
#define SSL_set_tlsext_host_name(ssl, name) \
    test_set_tlsext_host_name((ssl), (name))

static ngx_int_t ngx_autocert_acme_connect(ngx_autocert_acme_request_t *r,
                                           struct sockaddr *sockaddr,
                                           socklen_t socklen);
static void ngx_autocert_acme_connect_failed(ngx_autocert_acme_request_t *r,
                                             ngx_err_t err,
                                             ngx_uint_t timedout);
static ngx_int_t ngx_autocert_acme_ssl_init(ngx_autocert_acme_request_t *r);
static void ngx_autocert_acme_finalize(ngx_autocert_acme_request_t *r,
                                       ngx_int_t rc);
static void ngx_autocert_acme_connect_handler(ngx_event_t *ev);
static void ngx_autocert_acme_connect_next(ngx_autocert_acme_request_t *r);
static void ngx_autocert_acme_resolve_handler(ngx_resolver_ctx_t *ctx);

static ngx_int_t ngx_event_get_peer(void *pc, void *data)
{
    (void) pc;
    (void) data;
    return NGX_OK;
}

static ngx_int_t ngx_event_connect_peer(ngx_peer_connection_t *peer)
{
    if (sync_failures > 0) {
        sync_failures--;
        return NGX_DECLINED;
    }
    if (connect_result == NGX_ERROR || connect_result == NGX_BUSY
        || connect_result == NGX_DECLINED)
    {
        return connect_result;
    }
    next_connection->closed = 0;
    peer->connection = next_connection;
    return connect_result;
}

static void ngx_add_timer(ngx_event_t *event, ngx_msec_t timeout)
{
    event->timer_set = 1;
    if (event->cancelable) {
        total_arms += timeout == NGX_AUTOCERT_REQUEST_TOTAL;
        return;
    }
    timer_arms++;
    last_timer = timeout;
}

static int test_getsockopt(int fd, int level, int option, void *value,
                           socklen_t *length)
{
    int err = so_error_value;

    (void) fd;
    (void) level;
    (void) option;
    if (*length >= sizeof(err)) {
        memcpy(value, &err, sizeof(err));
        *length = sizeof(err);
        return 0;
    }
    errno = EINVAL;
    return -1;
}

static int test_getpeername(int fd, struct sockaddr *sa, socklen_t *length)
{
    (void) fd;
    getpeername_calls++;
    if (getpeername_errno != 0) {
        errno = getpeername_errno;
        return -1;
    }
    memset(sa, 0, *length);
    return 0;
}

static size_t ngx_sock_ntop(struct sockaddr *sa, socklen_t socklen,
                            u_char *text, size_t len, ngx_uint_t port)
{
    (void) sa;
    (void) socklen;
    (void) port;
    if (len < 5) {
        abort();
    }
    memcpy(text, "addr", 4);
    return 4;
}

#define getsockopt test_getsockopt
#define getpeername test_getpeername
#define ngx_socket_errno errno

static ngx_int_t ngx_handle_write_event(ngx_event_t *event, unsigned flags)
{
    (void) event;
    (void) flags;
    return NGX_OK;
}

static void ngx_del_timer(ngx_event_t *event)
{
    event->timer_set = 0;
    if (event->cancelable) {
        total_deletes++;
        return;
    }
    timer_deletes++;
}

static ngx_int_t ngx_ssl_create_connection(ngx_ssl_t *ssl,
                                            ngx_connection_t *c,
                                            unsigned flags)
{
    ngx_ssl_connection_t *sc;

    (void) flags;
    if (current_scenario == SCENARIO_CREATE_FAIL) {
        return NGX_ERROR;
    }
    sc = calloc(1, sizeof(*sc));
    if (sc == NULL) {
        abort();
    }
    sc->connection = SSL_new(ssl->ctx);
    ssl_new_calls++;
    if (sc->connection == NULL) {
        free(sc);
        return NGX_ERROR;
    }
    if (!SSL_set_ex_data(sc->connection, allocation_index, &allocation_marker)) {
        abort();
    }
    c->ssl = sc;
    live_ssl_objects++;
    return NGX_OK;
}

static ngx_int_t ngx_ssl_handshake(ngx_connection_t *c)
{
    (void) c;
    return handshake_result;
}

static void ngx_autocert_acme_ssl_handshake_handler(ngx_connection_t *c)
{
    (void) c;
}

static ngx_int_t ngx_ssl_shutdown(ngx_connection_t *c)
{
    shutdown_calls++;
    if (c->ssl != NULL) {
        if (!c->ssl->no_wait_shutdown || !c->ssl->no_send_shutdown
            || is_tracked(c->data) || c->closed
            || close_calls < fallback_closes)
        {
            invalid_shutdown_state++;
        }
        SSL_free(c->ssl->connection);
        free(c->ssl);
        c->ssl = NULL;
        live_ssl_objects--;
    } else {
        invalid_shutdown_state++;
    }
    return NGX_OK;
}

static void ngx_close_connection(ngx_connection_t *c)
{
    void (*hook)(void) = close_hook;

    if (close_calls < fallback_closes) {
        /* Address fallback: no TLS yet, and the request stays published so
         * a reload cancel still finds it while the next connect starts. */
        if (c->ssl != NULL || live_ssl_objects != 0) {
            invalid_close_state++;
        }
        if (!is_tracked(c->data)) {
            inflight_lost_on_fallback_close++;
        }
    } else if (c->ssl != NULL || is_tracked(c->data) || c->closed) {
        invalid_close_state++;
    }
    /* Model event detachment on close. No nginx event backend is linked. */
    c->read->handler = NULL;
    c->write->handler = NULL;
    c->read->timer_set = 0;
    c->write->timer_set = 0;
    c->closed = 1;
    close_calls++;
    if (hook != NULL) {
        close_hook = NULL;
        hook();
    }
}

static void ngx_resolve_name_done(ngx_resolver_ctx_t *resolve)
{
    (void) resolve;
    resolve_done_calls++;
}

/* The pool of an overlap case is the request block itself. */
static void ngx_destroy_pool(void *pool)
{
    ngx_autocert_acme_request_t *r = pool;

    pool_destroys++;
    invalid_pool_destroys += is_tracked(r) || r->total.timer_set;
    free(pool);
}

#define ngx_str_set(str, text) \
    ((str)->len = sizeof(text) - 1, (str)->data = (u_char *) (text))
#define NGX_NO_RESOLVER ((ngx_resolver_ctx_t *) -1)
#define NGX_MAX_SIZE_T_VALUE SIZE_MAX
#define ngx_memcpy memcpy
#define ngx_random() 0
#define ngx_inet_set_port(sa, port) ((void) (sa), (void) (port))
#define ngx_resolver_strerror(state) ((void) (state), "error")

enum resolve_mode {
    RESOLVE_START_FAIL,
    RESOLVE_INLINE_OK,
    RESOLVE_INLINE_ERROR,
};

static enum resolve_mode resolve_mode;
static ngx_resolver_ctx_t resolve_ctx;
/* The request was on the cancel list when the resolver was entered. */
static int tracked_at_resolve;

static ngx_int_t ngx_autocert_acme_read_url(ngx_autocert_acme_request_t *r)
{
    (void) r;
    return NGX_OK;
}

static ngx_int_t ngx_autocert_acme_check_origin(ngx_autocert_acme_request_t *r)
{
    (void) r;
    return NGX_OK;
}

static ngx_str_t ngx_autocert_acme_log_url(void *pool, ngx_str_t *src)
{
    (void) pool;
    return *src;
}

static ngx_int_t ngx_parse_addr(void *pool, ngx_addr_t *addr, u_char *text,
                                size_t len)
{
    (void) pool;
    (void) addr;
    (void) text;
    (void) len;
    return NGX_DECLINED;
}

static void *ngx_palloc(void *pool, size_t size)
{
    static ngx_autocert_acme_addr_t block[1];

    (void) pool;
    return size <= sizeof(block) ? block : NULL;
}

static ngx_resolver_ctx_t *ngx_resolve_start(ngx_resolver_t *resolver,
                                             ngx_resolver_ctx_t *temp)
{
    (void) resolver;
    (void) temp;
    memset(&resolve_ctx, 0, sizeof(resolve_ctx));
    return &resolve_ctx;
}

/* As nginx may: fail, or run the handler before returning. */
static ngx_int_t ngx_resolve_name(ngx_resolver_ctx_t *ctx)
{
    static struct sockaddr sa;
    static ngx_addr_t addr = { &sa, sizeof(sa) };

    tracked_at_resolve = is_tracked(ctx->data);
    if (resolve_mode == RESOLVE_START_FAIL) {
        return NGX_ERROR;
    }
    ctx->state = resolve_mode == RESOLVE_INLINE_ERROR;
    ctx->addrs = &addr;
    ctx->naddrs = 1;
    ctx->handler(ctx);
    return NGX_OK;
}

#include "extracted_functions.inc"

static void completion_handler(ngx_autocert_acme_request_t *r, ngx_int_t rc)
{
    if (!r->done || r->peer.connection != NULL || is_tracked(r) ||
        r->total.timer_set ||
        close_calls != completion_closes)
    {
        invalid_completion_state++;
    }
    completion_calls++;
    completion_rc = rc;
}

static void reset_case(ngx_autocert_acme_request_t *request,
                       ngx_autocert_acme_client_t *client,
                       const char *host)
{
    memset(&connection, 0, sizeof(connection));
    memset(&read_event, 0, sizeof(read_event));
    memset(&write_event, 0, sizeof(write_event));
    memset(request, 0, sizeof(*request));
    connection.read = &read_event;
    connection.write = &write_event;
    read_event.data = &connection;
    write_event.data = &connection;
    request->client = client;
    request->host.data = (u_char *) host;
    request->host.len = strlen(host);
    request->handler = completion_handler;
    connect_result = NGX_OK;
    handshake_result = NGX_AGAIN;
    fail_next_crypto_alloc = 0;
    crypto_alloc_failures = 0;
    ssl_new_calls = 0;
    sni_calls = 0;
    shutdown_calls = 0;
    close_calls = 0;
    live_ssl_objects = 0;
    completion_calls = 0;
    completion_rc = 999;
    free_notifications = 0;
    invalid_free_notifications = 0;
    invalid_shutdown_state = 0;
    invalid_close_state = 0;
    invalid_completion_state = 0;
    timer_arms = 0;
    timer_deletes = 0;
    total_arms = 0;
    total_deletes = 0;
    total_logs = 0;
    last_timer = 0;
    sync_failures = 0;
    time_limit_logs = 0;
    all_failed_logs = 0;
    next_address_logs = 0;
    ngx_current_msec = 1000;
    so_error_value = 0;
    getpeername_errno = 0;
    getpeername_calls = 0;
    fallback_closes = 0;
    inflight_lost_on_fallback_close = 0;
    completion_closes = 1;
    next_connection = &connection;
    resolve_done_calls = 0;
    pool_destroys = 0;
    invalid_pool_destroys = 0;
    close_hook = NULL;
    ERR_clear_error();
    ngx_autocert_acme_inflight.prev = &ngx_autocert_acme_inflight;
    ngx_autocert_acme_inflight.next = &ngx_autocert_acme_inflight;
}

struct expected_case {
    const char *name;
    int rc;
    int ssl_new;
    int sni;
    int fault;
    int shutdown;
    int close;
    int completion;
    int callback_rc;
    int arms;
    int deletes;
};

static int inspect_end(const struct expected_case *expected,
                       const ngx_autocert_acme_request_t *request,
                       int rc, int prior_state_ok)
{
    int detached = request->peer.connection == NULL
                   && tracked_requests() == 0
                   && connection.ssl == NULL
                   && read_event.handler == NULL
                   && write_event.handler == NULL
                   && !read_event.timer_set
                   && !write_event.timer_set
                   && !request->total.timer_set
                   && total_arms == total_deletes + total_logs;
    int invalid = invalid_free_notifications + invalid_shutdown_state
                  + invalid_close_state + invalid_completion_state
                  + inflight_lost_on_fallback_close;
    int pass = prior_state_ok && detached && invalid == 0
               && rc == expected->rc && ssl_new_calls == expected->ssl_new
               && sni_calls == expected->sni
               && crypto_alloc_failures == expected->fault
               && shutdown_calls == expected->shutdown
               && free_notifications == expected->shutdown
               && live_ssl_objects == 0 && close_calls == expected->close
               && completion_calls == expected->completion
               && completion_rc == expected->callback_rc
               && request->done == (ngx_uint_t) expected->completion
               && timer_arms == expected->arms
               && timer_deletes == expected->deletes;

    printf("CASE %s rc=%d ssl_new=%d sni=%d alloc_fail=%d shutdown=%d "
           "openssl_free=%d close=%d live_ssl=%d completion=%d callback_rc=%d "
           "timer_arms=%d timer_deletes=%d prior_ok=%d detached=%d "
           "invalid_order_or_state=%d verdict=%s\n",
           expected->name, rc, ssl_new_calls, sni_calls, crypto_alloc_failures,
           shutdown_calls, free_notifications, close_calls, live_ssl_objects,
           completion_calls, completion_rc, timer_arms, timer_deletes,
           prior_state_ok, detached, invalid, pass ? "PASS" : "FAIL");
    /* Restore only the test fixture, and only after recording the verdict. */
    if (connection.ssl != NULL) {
        SSL_free(connection.ssl->connection);
        free(connection.ssl);
        connection.ssl = NULL;
    }
    return !pass;
}

static int check_pending_connect(const ngx_autocert_acme_request_t *request,
                                 int rc)
{
    return rc == NGX_OK && !request->done && ssl_new_calls == 0
           && only_tracked(request)
           && request->peer.connection == &connection
           && read_event.handler == ngx_autocert_acme_connect_handler
           && write_event.handler == ngx_autocert_acme_connect_handler
           && write_event.timer_set && !read_event.timer_set
           && timer_arms == 1 && completion_calls == 0 && close_calls == 0;
}

static int check_pending_tls(const ngx_autocert_acme_request_t *request,
                             int rc, const char *expected_hostname,
                             int closes)
{
    const char *hostname;

    if (rc != NGX_OK || connection.ssl == NULL || request->done ||
        !only_tracked(request) ||
        request->peer.connection != &connection || free_notifications != 0 ||
        shutdown_calls != 0 || close_calls != closes || completion_calls != 0 ||
        connection.ssl->handler != ngx_autocert_acme_ssl_handshake_handler ||
        !read_event.timer_set || write_event.timer_set || live_ssl_objects != 1)
    {
        return 0;
    }

    hostname = SSL_get_servername(connection.ssl->connection,
                                  TLSEXT_NAMETYPE_host_name);
    return expected_hostname == NULL ? hostname == NULL
           : (hostname != NULL && strcmp(hostname, expected_hostname) == 0);
}

/* After a fallback the request waits on the next address's connect. */
static int check_fallback_connect(const ngx_autocert_acme_request_t *request,
                                  const ngx_autocert_acme_addr_t *next,
                                  ngx_uint_t tried, int closes)
{
    return !request->done && ssl_new_calls == 0
           && only_tracked(request)
           && request->peer.connection == &connection
           && request->peer.sockaddr == &next->sockaddr.sockaddr
           && request->peer.socklen == next->socklen
           && request->addr_tried == tried
           && read_event.handler == ngx_autocert_acme_connect_handler
           && write_event.handler == ngx_autocert_acme_connect_handler
           && write_event.timer_set && !read_event.timer_set
           && timer_arms == closes + 1 && close_calls == closes
           && completion_calls == 0 && inflight_lost_on_fallback_close == 0;
}

static void set_addrs(ngx_autocert_acme_request_t *request,
                      ngx_autocert_acme_addr_t *addrs, ngx_uint_t n,
                      ngx_uint_t start)
{
    ngx_uint_t i;

    memset(addrs, 0, n * sizeof(*addrs));
    for (i = 0; i < n; i++) {
        addrs[i].socklen = (socklen_t) sizeof(struct sockaddr);
    }
    request->addrs = addrs;
    request->naddrs = n;
    request->addr_start = start;
    request->addr_tried = 0;
}

static int run_all(ngx_autocert_acme_client_t *client)
{
    static const struct expected_case checks[] = {
        { "sync_sni_alloc_failure", NGX_ERROR, 1, 1, 1, 1, 1, 0, 999, 0, 0 },
        { "async_sni_alloc_failure", NGX_OK, 1, 1, 1, 1, 1, 1, NGX_ERROR, 1, 1 },
        { "ordinary_success_then_finalize_twice", NGX_OK, 1, 1, 0, 1, 1, 1, NGX_OK, 1, 0 },
        { "ip_boundary_skips_sni", NGX_OK, 1, 0, 0, 1, 1, 1, NGX_OK, 1, 0 },
        { "pre_ssl_new_failure", NGX_ERROR, 0, 0, 0, 0, 1, 0, 999, 0, 0 },
        { "async_connect_timeout_before_tls", NGX_OK, 0, 0, 0, 0, 1, 1, NGX_ERROR, 1, 0 },
        /* A synchronous connect failure is reported as NGX_DECLINED so the
         * resolve handler can try the next address. No connection exists
         * (ngx_event_connect_peer freed it), so nothing is closed, finalized
         * or published. */
        { "peer_declined_before_tls", NGX_DECLINED, 0, 0, 0, 0, 0, 0, 999, 0, 0 },
        { "peer_error_before_tls", NGX_DECLINED, 0, 0, 0, 0, 0, 0, 999, 0, 0 },
        { "peer_busy_before_tls", NGX_DECLINED, 0, 0, 0, 0, 0, 0, 999, 0, 0 },
        /* SO_ERROR is 0 but the socket has no peer yet (a stale write event
         * on a reused slot): keep waiting, then start TLS once connected. */
        { "stale_write_event_keeps_waiting", NGX_OK, 1, 1, 0, 1, 1, 1, NGX_OK, 2, 1 },
        /* Async refusal on the first of two addresses (start index 1, so the
         * walk wraps to index 0) connects to the next one and completes TLS
         * there. */
        { "async_refused_falls_back_to_next", NGX_OK, 1, 1, 0, 1, 2, 1, NGX_OK, 3, 1 },
        /* Refusal, then timeout on the last address: finalize with error. */
        { "async_failures_on_all_addresses", NGX_OK, 0, 0, 0, 0, 2, 1, NGX_ERROR, 2, 0 },
        /* One address keeps the old behaviour: no fallback, finalize. */
        { "async_refused_single_address", NGX_OK, 0, 0, 0, 0, 1, 1, NGX_ERROR, 1, 0 },
        /* A getpeername() error other than ENOTCONN is a connect failure. */
        { "getpeername_error_fails", NGX_OK, 0, 0, 0, 0, 1, 1, NGX_ERROR, 1, 0 },
    };
    ngx_autocert_acme_addr_t addrs[2];
    ngx_autocert_acme_request_t request;
    int rc, prior, failures = 0;

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SNI_ALLOC_FAIL;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    failures += inspect_end(&checks[0], &request, rc, 1);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SNI_ALLOC_FAIL;
    connect_result = NGX_AGAIN;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    prior = check_pending_connect(&request, rc);
    if (prior) {
        write_event.handler(&write_event);
        ngx_autocert_acme_finalize(&request, NGX_OK);
    }
    failures += inspect_end(&checks[1], &request, rc, prior);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SUCCESS;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    prior = check_pending_tls(&request, rc, "ca.example", 0);
    if (prior) {
        ngx_autocert_acme_finalize(&request, NGX_OK);
        ngx_autocert_acme_finalize(&request, NGX_ERROR);
    }
    failures += inspect_end(&checks[2], &request, rc, prior);

    reset_case(&request, client, "127.0.0.1");
    current_scenario = SCENARIO_SNI_ALLOC_FAIL;
    request.host_is_ip = 1;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    prior = check_pending_tls(&request, rc, NULL, 0);
    if (prior) {
        ngx_autocert_acme_finalize(&request, NGX_OK);
    }
    failures += inspect_end(&checks[3], &request, rc, prior);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_CREATE_FAIL;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    failures += inspect_end(&checks[4], &request, rc, 1);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SUCCESS;
    connect_result = NGX_AGAIN;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    prior = check_pending_connect(&request, rc);
    if (prior) {
        write_event.timedout = 1;
        write_event.handler(&write_event);
    }
    failures += inspect_end(&checks[5], &request, rc, prior);

    reset_case(&request, client, "ca.example");
    connect_result = NGX_DECLINED;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    failures += inspect_end(&checks[6], &request, rc, 1);

    reset_case(&request, client, "ca.example");
    connect_result = NGX_ERROR;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    failures += inspect_end(&checks[7], &request, rc, 1);

    reset_case(&request, client, "ca.example");
    connect_result = NGX_BUSY;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    failures += inspect_end(&checks[8], &request, rc, 1);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SUCCESS;
    connect_result = NGX_AGAIN;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    prior = check_pending_connect(&request, rc);
    if (prior) {
        getpeername_errno = ENOTCONN;
        write_event.handler(&write_event);
        prior = check_pending_connect(&request, rc) && getpeername_calls == 1;
    }
    if (prior) {
        getpeername_errno = 0;
        write_event.handler(&write_event);
        prior = check_pending_tls(&request, rc, "ca.example", 0);
    }
    if (prior) {
        ngx_autocert_acme_finalize(&request, NGX_OK);
    }
    failures += inspect_end(&checks[9], &request, rc, prior);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SUCCESS;
    connect_result = NGX_AGAIN;
    fallback_closes = 1;
    completion_closes = 2;
    set_addrs(&request, addrs, 2, 1);
    ngx_autocert_acme_connect_next(&request);
    rc = NGX_OK;
    prior = check_fallback_connect(&request, &addrs[1], 1, 0);
    if (prior) {
        so_error_value = ECONNREFUSED;
        write_event.handler(&write_event);
        prior = check_fallback_connect(&request, &addrs[0], 2, 1)
                && getpeername_calls == 0;
    }
    if (prior) {
        so_error_value = 0;
        write_event.handler(&write_event);
        prior = check_pending_tls(&request, rc, "ca.example", 1);
    }
    if (prior) {
        ngx_autocert_acme_finalize(&request, NGX_OK);
    }
    failures += inspect_end(&checks[10], &request, rc, prior);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SUCCESS;
    connect_result = NGX_AGAIN;
    fallback_closes = 2;
    completion_closes = 2;
    set_addrs(&request, addrs, 2, 0);
    ngx_autocert_acme_connect_next(&request);
    rc = NGX_OK;
    prior = check_fallback_connect(&request, &addrs[0], 1, 0);
    if (prior) {
        so_error_value = ECONNREFUSED;
        write_event.handler(&write_event);
        prior = check_fallback_connect(&request, &addrs[1], 2, 1);
    }
    if (prior) {
        so_error_value = 0;
        write_event.timedout = 1;
        write_event.handler(&write_event);
    }
    failures += inspect_end(&checks[11], &request, rc, prior);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SUCCESS;
    connect_result = NGX_AGAIN;
    set_addrs(&request, addrs, 1, 0);
    ngx_autocert_acme_connect_next(&request);
    rc = NGX_OK;
    prior = check_pending_connect(&request, rc) && request.addr_tried == 1;
    if (prior) {
        so_error_value = ECONNREFUSED;
        write_event.handler(&write_event);
    }
    failures += inspect_end(&checks[12], &request, rc, prior);

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SUCCESS;
    connect_result = NGX_AGAIN;
    rc = ngx_autocert_acme_connect(&request, NULL, 0);
    prior = check_pending_connect(&request, rc);
    if (prior) {
        getpeername_errno = EINVAL;
        write_event.handler(&write_event);
    }
    failures += inspect_end(&checks[13], &request, rc, prior);

    printf("SUMMARY cases=%zu failures=%d\n", sizeof(checks) / sizeof(*checks),
           failures);
    return failures != 0;
}

#define WALK_MAX 16

/* A walk over naddrs resolved addresses: the first sync_fail fail at connect(),
 * every later one is blackholed (times out exactly when its timer says) unless
 * it is attempt number good, which connects. */
struct walk_case {
    const char *name;
    ngx_msec_t connect_timeout;
    ngx_msec_t start;            /* ngx_current_msec at the first attempt */
    ngx_uint_t naddrs;
    int sync_fail;
    ngx_uint_t good;             /* 1-based attempt, 0: none */
    ngx_uint_t tried;            /* addresses attempted by the end */
    ngx_msec_t first_timer;
    ngx_msec_t last_timer;
    ngx_msec_t elapsed;
    int time_limit;
};

static int run_walk(ngx_autocert_acme_client_t *client,
                    const struct walk_case *w)
{
    ngx_autocert_acme_addr_t addrs[WALK_MAX];
    ngx_autocert_acme_request_t request;
    ngx_msec_t first = 0, last = 0, elapsed;
    int pass, expected_next, timeouts = 0;

    reset_case(&request, client, "ca.example");
    current_scenario = SCENARIO_SUCCESS;
    connect_result = NGX_AGAIN;
    client->connect_timeout = w->connect_timeout;
    ngx_current_msec = w->start;
    sync_failures = w->sync_fail;
    fallback_closes = 1000;      /* every close below is a fallback or final */
    set_addrs(&request, addrs, w->naddrs, 0);
    ngx_autocert_acme_connect_next(&request);

    while (!request.done && connection.ssl == NULL
           && timeouts <= WALK_MAX)
    {
        last = last_timer;       /* this attempt's connect timer */
        if (first == 0) {
            first = last;
        }
        if (request.addr_tried == w->good) {
            write_event.handler(&write_event);
            break;
        }
        ngx_current_msec += last_timer;
        write_event.timedout = 1;
        timeouts++;
        write_event.handler(&write_event);
        write_event.timedout = 0;
    }

    elapsed = ngx_current_msec - w->start;
    /* "trying next address" only when another attempt really follows. */
    expected_next = w->tried > 0 ? (int) w->tried - 1 : 0;
    pass = request.addr_tried == w->tried && first == w->first_timer
           && last == w->last_timer && elapsed == w->elapsed
           && time_limit_logs == w->time_limit
           && all_failed_logs == (!w->time_limit && w->good == 0
                                   && w->naddrs > 1)
           && next_address_logs == expected_next
           && (w->good == 0 ? request.done && completion_rc == NGX_ERROR
                              && completion_calls == 1
                            : !request.done && connection.ssl != NULL);

    printf("WALK %s tried=%u first_timer=%lu last_timer=%lu elapsed=%lu "
           "time_limit=%d all_failed=%d next=%d verdict=%s\n",
           w->name, request.addr_tried, first, last, elapsed,
           time_limit_logs, all_failed_logs, next_address_logs,
           pass ? "PASS" : "FAIL");

    if (!request.done) {
        ngx_autocert_acme_finalize(&request, NGX_OK);
    }
    return !pass;
}

static int run_walks(ngx_autocert_acme_client_t *client)
{
    static const struct walk_case walks[] = {
        { "one_blackholed", 30000, 1000, 1, 0, 0, 1, 30000, 30000, 30000, 0 },
        { "two_blackholed", 30000, 1000, 2, 0, 0, 2, 30000, 30000, 60000, 0 },
        { "four_share_the_limit", 30000, 1000, 4, 0, 0, 4,
          15000, 15000, 60000, 0 },
        { "sixteen_floor_and_limit", 30000, 1000, 16, 0, 0, 12,
          5000, 5000, 60000, 1 },
        { "good_address_last", 30000, 1000, 8, 0, 8, 8, 7500, 7500, 52500, 0 },
        { "sync_failures_leave_the_time", 30000, 1000, 16, 14, 0, 16,
          30000, 30000, 60000, 0 },
        { "all_sync_failures", 30000, 1000, 16, 16, 0, 16, 0, 0, 0, 0 },
        { "short_timeout_scales_floor", 1200, 1000, 16, 0, 0, 12,
          200, 200, 2400, 1 },
        { "clock_wrap", 30000, (ngx_msec_t) -7000, 16, 0, 0, 12,
          5000, 5000, 60000, 1 },
    };
    ngx_autocert_acme_addr_t addrs[16];
    ngx_autocert_acme_request_t request;
    size_t i;
    int failures = 0, pass;

    for (i = 0; i < sizeof(walks) / sizeof(*walks); i++) {
        failures += run_walk(client, &walks[i]);
    }

    /* 1ms before the limit an attempt still starts, and waits only that 1ms;
     * at the limit none starts. */
    for (i = 0; i < 2; i++) {
        reset_case(&request, client, "ca.example");
        current_scenario = SCENARIO_SUCCESS;
        connect_result = NGX_AGAIN;
        client->connect_timeout = 30000;
        fallback_closes = 1000;
        set_addrs(&request, addrs, 16, 0);
        ngx_autocert_acme_connect_next(&request);
        ngx_current_msec = request.connect_deadline - 1 + i;
        write_event.timedout = 1;
        write_event.handler(&write_event);
        pass = i == 0 ? !request.done && request.addr_tried == 2
                        && last_timer == 1 && time_limit_logs == 0
                        && next_address_logs == 1
                      : request.done && request.addr_tried == 1
                        && timer_arms == 1 && time_limit_logs == 1
                        && next_address_logs == 0
                        && completion_rc == NGX_ERROR;
        printf("WALK deadline_%s verdict=%s\n",
               i == 0 ? "minus_1ms" : "reached", pass ? "PASS" : "FAIL");
        failures += !pass;
        if (!request.done) {
            ngx_autocert_acme_finalize(&request, NGX_OK);
        }
    }

    printf("SUMMARY walks failures=%d\n", failures);
    return failures != 0;
}

/* One in-flight request of an overlap case, with its own connection. */
struct flight {
    ngx_autocert_acme_request_t *r;
    ngx_connection_t c;
    ngx_event_t read;
    ngx_event_t write;
};

static struct flight flights[3];
static ngx_autocert_acme_client_t *flight_client;

/* A step's handler destroys the request pool, as the real ones do. */
static void flight_done(ngx_autocert_acme_request_t *r, ngx_int_t rc)
{
    completion_calls++;
    completion_rc = rc;
    ngx_destroy_pool(r->pool);
}

static ngx_autocert_acme_request_t *new_flight(int n)
{
    struct flight *f = &flights[n];

    memset(f, 0, sizeof(*f));
    f->r = calloc(1, sizeof(*f->r));
    if (f->r == NULL) {
        abort();
    }
    f->c.read = &f->read;
    f->c.write = &f->write;
    f->read.data = &f->c;
    f->write.data = &f->c;
    f->r->client = flight_client;
    f->r->pool = f->r;
    f->r->host.data = (u_char *) "ca.example";
    f->r->host.len = strlen("ca.example");
    f->r->handler = flight_done;
    return f->r;
}

/* Leave flight n waiting for its TLS handshake, or for its connect. */
static ngx_autocert_acme_request_t *arm_flight(int n, ngx_int_t connect)
{
    ngx_autocert_acme_request_t *r = new_flight(n);

    connect_result = connect;
    next_connection = &flights[n].c;
    if (ngx_autocert_acme_connect(r, NULL, 0) != NGX_OK) {
        abort();
    }
    return r;
}

static void hook_arm_third(void)
{
    (void) arm_flight(2, NGX_OK);
}

static void hook_finish_second(void)
{
    ngx_autocert_acme_finalize(flights[1].r, NGX_ERROR);
}

struct overlap_case {
    const char *name;
    int prior;
    int close;
    int resolve_done;
    int pools;
    int completion;
};

/* After the cancel: nothing tracked, every pool gone once, no handler run
 * beyond the expected ones, and no event left on any connection. */
static int inspect_overlap(const struct overlap_case *expected)
{
    int i, armed = 0, pass;

    for (i = 0; i < 3; i++) {
        armed += flights[i].read.handler != NULL
                 || flights[i].write.handler != NULL
                 || flights[i].read.timer_set || flights[i].write.timer_set;
    }
    pass = expected->prior && tracked_requests() == 0 && armed == 0
           && close_calls == expected->close
           && resolve_done_calls == expected->resolve_done
           && pool_destroys == expected->pools
           && completion_calls == expected->completion
           && live_ssl_objects == 0 && invalid_shutdown_state == 0
           && invalid_close_state == 0 && invalid_pool_destroys == 0;

    printf("OVERLAP %s prior_ok=%d still_tracked=%d still_armed=%d close=%d "
           "resolve_done=%d pools=%d completion=%d live_ssl=%d "
           "invalid_order_or_state=%d verdict=%s\n",
           expected->name, expected->prior, tracked_requests(), armed,
           close_calls, resolve_done_calls, pool_destroys, completion_calls,
           live_ssl_objects, invalid_shutdown_state + invalid_close_state
           + invalid_pool_destroys, pass ? "PASS" : "FAIL");
    return !pass;
}

/* Several requests in flight when the driver cancels them. */
static int run_overlaps(ngx_autocert_acme_client_t *client)
{
    ngx_autocert_acme_request_t unused, *first, *second;
    int prior, failures = 0;

    flight_client = client;
    current_scenario = SCENARIO_SUCCESS;

    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "cancel_nothing", 1, 0, 0, 0, 0 });

    /* The order request of one CA and the account request of another; a second
     * cancel finds nothing. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    first = arm_flight(0, NGX_OK);
    second = arm_flight(1, NGX_AGAIN);
    prior = is_tracked(first) && is_tracked(second);
    ngx_autocert_acme_cancel_inflight();
    prior = prior && tracked_requests() == 0 && pool_destroys == 2;
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "cancel_two", prior, 2, 0, 2, 0 });

    /* The newer request ends first: the older one stays tracked. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    first = arm_flight(0, NGX_OK);
    second = arm_flight(1, NGX_OK);
    ngx_autocert_acme_finalize(second, NGX_OK);
    prior = only_tracked(first) && completion_calls == 1;
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "newer_finishes_then_cancel", prior, 2, 0, 2, 1 });

    /* The older request ends first. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    first = arm_flight(0, NGX_OK);
    second = arm_flight(1, NGX_OK);
    ngx_autocert_acme_finalize(first, NGX_OK);
    prior = only_tracked(second) && completion_calls == 1;
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "older_finishes_then_cancel", prior, 2, 0, 2, 1 });

    /* A request still resolving has no connection. Its connect tracks it a
     * second time, which must not link it twice. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    first = new_flight(0);
    first->resolve = &resolve_ctx;
    ngx_autocert_acme_track(first);
    ngx_autocert_acme_track(first);
    (void) arm_flight(1, NGX_OK);
    prior = tracked_requests() == 2;
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "cancel_resolving_and_connected", prior, 1, 1, 2, 0 });

    /* Closing the first request starts a third, which is cancelled too. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    (void) arm_flight(0, NGX_OK);
    (void) arm_flight(1, NGX_OK);
    prior = tracked_requests() == 2;
    close_hook = hook_arm_third;
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "cancel_starts_another", prior, 3, 0, 3, 0 });

    /* Closing the first request finishes the second, whose handler frees it. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    (void) arm_flight(0, NGX_OK);
    (void) arm_flight(1, NGX_OK);
    prior = tracked_requests() == 2;
    close_hook = hook_finish_second;
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "cancel_finishes_another", prior, 2, 0, 2, 1 });

    printf("SUMMARY overlaps failures=%d\n", failures);
    return failures != 0;
}

/* The limit of the whole request ends it in any phase, once. */
static int run_total_limit(ngx_autocert_acme_client_t *client)
{
    static const char *const phases[] = { "dns", "connect", "tls" };
    ngx_autocert_acme_request_t unused, *r, *other;
    int i, prior, pass, failures = 0;

    flight_client = client;
    current_scenario = SCENARIO_SUCCESS;

    for (i = 0; i < 3; i++) {
        reset_case(&unused, client, "ca.example");
        memset(flights, 0, sizeof(flights));
        if (i == 0) {
            r = new_flight(0);
            r->resolve = &resolve_ctx;
            ngx_autocert_acme_track(r);
        } else {
            r = arm_flight(0, i == 1 ? NGX_AGAIN : NGX_OK);
        }
        ngx_autocert_acme_track(r);         /* repeated: must not re-arm */
        prior = only_tracked(r) && total_arms == 1 && r->total.cancelable;
        other = arm_flight(1, NGX_AGAIN);

        r->total.timer_set = 0;             /* as the event loop does */
        r->total.timedout = 1;
        r->total.handler(&r->total);

        pass = prior && only_tracked(other) && total_arms == 2
               && total_deletes == 0 && total_logs == 1
               && completion_calls == 1 && completion_rc == NGX_ERROR
               && pool_destroys == 1 && invalid_pool_destroys == 0
               && resolve_done_calls == (i == 0)
               && close_calls == (i != 0) && invalid_close_state == 0
               && flights[0].read.handler == NULL
               && !flights[0].read.timer_set && !flights[0].write.timer_set;
        ngx_autocert_acme_cancel_inflight();
        pass = pass && total_deletes == 1 && pool_destroys == 2
               && invalid_pool_destroys == 0 && live_ssl_objects == 0;
        printf("TOTAL %s verdict=%s\n", phases[i], pass ? "PASS" : "FAIL");
        failures += !pass;
    }

    printf("SUMMARY total failures=%d\n", failures);
    return failures != 0;
}

/* Only a received close_notify alert counts as a proper close. */
static int run_close_notify(void)
{
    static const struct {
        const char *name;
        int write_p;
        int type;
        size_t len;
        unsigned char data[2];
        unsigned expected;
    } cases[] = {
        { "received", 0, SSL3_RT_ALERT, 2, { 1, SSL_AD_CLOSE_NOTIFY }, 1 },
        { "sent", 1, SSL3_RT_ALERT, 2, { 1, SSL_AD_CLOSE_NOTIFY }, 0 },
        { "other_alert", 0, SSL3_RT_ALERT, 2,
          { 2, SSL_AD_INTERNAL_ERROR }, 0 },
        { "not_an_alert", 0, SSL3_RT_HANDSHAKE, 2, { 0, 0 }, 0 },
        { "short", 0, SSL3_RT_ALERT, 1, { 1, 0 }, 0 },
    };
    ngx_autocert_acme_request_t r;
    size_t i;
    int pass, failures = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(&r, 0, sizeof(r));
        ngx_autocert_acme_ssl_msg(cases[i].write_p, TLS1_3_VERSION,
                                  cases[i].type, cases[i].data, cases[i].len,
                                  NULL, &r);
        pass = r.close_notify == cases[i].expected;
        printf("CLOSE_NOTIFY %s verdict=%s\n", cases[i].name,
               pass ? "PASS" : "FAIL");
        failures += !pass;
    }
    return failures != 0;
}

/* A second request whose name resolution fails to start, or completes inline,
 * beside one already in flight. */
static int run_resolves(ngx_autocert_acme_client_t *client)
{
    static ngx_resolver_t resolver;
    ngx_autocert_acme_request_t unused, *first, *second;
    int rc, prior, failures = 0;

    client->resolver = &resolver;
    flight_client = client;
    current_scenario = SCENARIO_SUCCESS;

    /* The failed request leaves the list, so its owner may free the pool. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    first = arm_flight(0, NGX_OK);
    second = new_flight(1);
    resolve_mode = RESOLVE_START_FAIL;
    rc = ngx_autocert_acme_request(second);
    prior = rc == NGX_ERROR && tracked_at_resolve && only_tracked(first)
            && second->resolve == NULL && completion_calls == 0;
    if (!is_tracked(second)) {
        ngx_destroy_pool(second->pool);
    }
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "resolve_start_fails", prior, 1, 0, 2, 0 });

    /* The handler connects before ngx_resolve_name() returns. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    first = arm_flight(0, NGX_OK);
    second = new_flight(1);
    next_connection = &flights[1].c;
    connect_result = NGX_OK;
    resolve_mode = RESOLVE_INLINE_OK;
    rc = ngx_autocert_acme_request(second);
    prior = rc == NGX_OK && tracked_at_resolve && tracked_requests() == 2
            && is_tracked(first) && is_tracked(second)
            && second->resolve == NULL && flights[1].c.ssl != NULL
            && completion_calls == 0;
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "resolve_inline_connects", prior, 2, 1, 2, 0 });

    /* The handler fails the request and frees its pool before the return. */
    reset_case(&unused, client, "ca.example");
    memset(flights, 0, sizeof(flights));
    first = arm_flight(0, NGX_OK);
    second = new_flight(1);
    resolve_mode = RESOLVE_INLINE_ERROR;
    rc = ngx_autocert_acme_request(second);
    prior = rc == NGX_OK && tracked_at_resolve && only_tracked(first)
            && completion_calls == 1 && completion_rc == NGX_ERROR;
    ngx_autocert_acme_cancel_inflight();
    failures += inspect_overlap(&(struct overlap_case) {
        "resolve_inline_fails", prior, 1, 1, 2, 1 });

    printf("SUMMARY resolves failures=%d\n", failures);
    return failures != 0;
}

int main(void)
{
    ngx_autocert_acme_client_t client = { .connect_timeout = 30000 };
    int rc;

    if (!CRYPTO_set_mem_functions(tracked_crypto_malloc,
                                  tracked_crypto_realloc,
                                  tracked_crypto_free))
    {
        fprintf(stderr, "CRYPTO_set_mem_functions failed\n");
        return 2;
    }
    printf("OPENSSL %s\n", OpenSSL_version(OPENSSL_VERSION));
    allocation_index = SSL_get_ex_new_index(0, NULL, NULL, NULL,
                                            observe_ssl_free);
    client.ssl.ctx = SSL_CTX_new(TLS_client_method());
    if (allocation_index < 0 || client.ssl.ctx == NULL) {
        fprintf(stderr, "SSL ex-data index or context unavailable\n");
        SSL_CTX_free(client.ssl.ctx);
        return 2;
    }
    rc = run_all(&client);
    rc |= run_walks(&client);
    rc |= run_overlaps(&client);
    rc |= run_total_limit(&client);
    rc |= run_close_notify();
    rc |= run_resolves(&client);
    SSL_CTX_free(client.ssl.ctx);
    return rc;
}
