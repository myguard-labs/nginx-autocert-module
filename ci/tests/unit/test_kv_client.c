/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The connection to a shared certificate store: the shipped client against a
 * scripted server. The event layer, the resolver and the connect are stubs;
 * pools, timers and the protocol are the real code. TLS is not covered here.
 */

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#include "../../../src/ngx_autocert_kv.c"


static unsigned  checks, failures;

#define CHECK(cond, ...)                                                      \
    do {                                                                      \
        checks++;                                                             \
        if (!(cond)) {                                                        \
            failures++;                                                       \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                       \
            printf(__VA_ARGS__);                                              \
            printf("\n");                                                     \
        }                                                                     \
    } while (0)


/* -- what nginx provides ------------------------------------------------- */

volatile ngx_msec_t   ngx_current_msec;
static ngx_time_t     now_time;
volatile ngx_time_t  *ngx_cached_time = &now_time;
volatile ngx_cycle_t  *ngx_cycle;      /* ngx_string.o wants it */

static char    logged[65536];
static size_t  logged_len;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#if (defined(angie_version))
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
    u_char   line[2048], *p;
    va_list  args;

    (void) log;
    (void) err;

    va_start(args, fmt);
    p = ngx_vslprintf(line, line + sizeof(line) - 1, fmt, args);
    va_end(args);
    *p = '\0';

    logged_len += snprintf(logged + logged_len, sizeof(logged) - logged_len,
                           "%u %s\n", (unsigned) level, line);
    assert(logged_len < sizeof(logged));
}

static void
log_clear(void)
{
    logged[0] = '\0';
    logged_len = 0;
}

static unsigned
log_count(const char *what)
{
    unsigned     n = 0;
    const char  *p = logged;

    while ((p = strstr(p, what)) != NULL) {
        n++;
        p++;
    }

    return n;
}

void ngx_cdecl
ngx_ssl_error(ngx_uint_t level, ngx_log_t *log, ngx_err_t err, char *fmt, ...)
{
    (void) level;
    (void) log;
    (void) err;
    (void) fmt;
}

/* TLS is never enabled here: these must not run. */
ngx_int_t
ngx_ssl_create_connection(ngx_ssl_t *ssl, ngx_connection_t *c, ngx_uint_t flags)
{
    abort();
}

ngx_int_t
ngx_ssl_handshake(ngx_connection_t *c)
{
    abort();
}

ngx_int_t
ngx_ssl_shutdown(ngx_connection_t *c)
{
    abort();
}

ngx_int_t
ngx_ssl_check_host(ngx_connection_t *c, ngx_str_t *name)
{
    abort();
}

ngx_int_t
ngx_autocert_acme_client_create(ngx_autocert_acme_client_t *client,
    ngx_cycle_t *cycle, ngx_str_t *trusted_cert, ngx_resolver_t *resolver,
    ngx_msec_t timeout)
{
    abort();
}

void
ngx_autocert_acme_client_destroy(ngx_autocert_acme_client_t *client)
{
    (void) client;
}

ngx_int_t
ngx_tcp_nodelay(ngx_connection_t *c)
{
    (void) c;
    return NGX_OK;
}

static ngx_int_t
event_ok(ngx_event_t *ev, ngx_uint_t flags)
{
    (void) ev;
    (void) flags;
    return NGX_OK;
}

ngx_int_t
ngx_handle_read_event(ngx_event_t *rev, ngx_uint_t flags)
{
    return event_ok(rev, flags);
}

ngx_int_t
ngx_handle_write_event(ngx_event_t *wev, size_t lowat)
{
    return event_ok(wev, lowat);
}


/* -- the server ----------------------------------------------------------- */

typedef struct {
    ngx_connection_t  c;
    ngx_event_t       read, write;
    int               peer_fd;
    unsigned          open:1;
} conn_t;

#define CONNS  32

static conn_t      conns[CONNS];
static unsigned    nconns, nconnects;
static conn_t     *current;

static ngx_int_t   connect_rc[CONNS];     /* per connect; 0: NGX_OK */
static int         connect_badfd[CONNS];  /* fd that getsockopt refuses */
static struct sockaddr_storage  connect_to[CONNS];

static u_char      wire[1 << 20];         /* bytes the client sent */
static size_t      wire_len;
static u_char      input[1 << 20];        /* bytes the server will answer */
static size_t      input_len, input_pos, input_chunk;
static int         input_closed;
static ssize_t     send_result;           /* 0: take all; else returned once */
static size_t      send_chunk;            /* 0: all of it */
static int         send_once;             /* 1: one piece; then 2: NGX_AGAIN */

static ssize_t
srv_send(ngx_connection_t *c, u_char *buf, size_t size)
{
    ssize_t  n;

    (void) c;

    if (send_result != 0) {
        n = send_result == -100 ? 0 : send_result;
        send_result = 0;
        return n;
    }

    if (send_once == 2) {
        return NGX_AGAIN;
    }

    if (send_chunk != 0 && size > send_chunk) {
        size = send_chunk;
    }

    assert(wire_len + size <= sizeof(wire));
    memcpy(wire + wire_len, buf, size);
    wire_len += size;
    send_once *= 2;

    return size;
}

static ssize_t
srv_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    size_t  n = input_len - input_pos;

    (void) c;

    if (n == 0) {
        return input_closed ? 0 : NGX_AGAIN;
    }

    if (n > size) {
        n = size;
    }
    if (input_chunk != 0 && n > input_chunk) {
        n = input_chunk;
    }

    memcpy(buf, input + input_pos, n);
    input_pos += n;

    return n;
}

ngx_int_t
ngx_event_get_peer(ngx_peer_connection_t *pc, void *data)
{
    (void) pc;
    (void) data;
    return NGX_OK;
}

ngx_int_t
ngx_event_connect_peer(ngx_peer_connection_t *pc)
{
    int        fd[2], rc;
    conn_t    *conn;
    unsigned   i = nconnects++;

    assert(i < CONNS && nconns < CONNS);
    memcpy(&connect_to[i], pc->sockaddr, pc->socklen);

    if (connect_rc[i] != NGX_OK && connect_rc[i] != NGX_AGAIN) {
        return connect_rc[i];
    }

    conn = &conns[nconns++];
    memset(conn, 0, sizeof(*conn));
    rc = socketpair(AF_UNIX, SOCK_STREAM, 0, fd);
    assert(rc == 0);
    conn->c.fd = fd[0];
    conn->peer_fd = fd[1];
    if (connect_badfd[i]) {
        close(fd[0]);
        conn->c.fd = -1;
    }
    conn->c.read = &conn->read;
    conn->c.write = &conn->write;
    conn->read.data = &conn->c;
    conn->write.data = &conn->c;
    conn->c.log = pc->log;
    conn->read.log = pc->log;
    conn->write.log = pc->log;
    conn->c.send = srv_send;
    conn->c.recv = srv_recv;
    conn->open = 1;
    current = conn;
    pc->connection = &conn->c;

    return connect_rc[i];
}

void
ngx_close_connection(ngx_connection_t *c)
{
    conn_t  *conn = (conn_t *) c;

    assert(conn->open);
    conn->open = 0;

    if (conn->read.timer_set) {
        ngx_del_timer(&conn->read);
    }
    if (conn->write.timer_set) {
        ngx_del_timer(&conn->write);
    }
    if (c->fd != -1) {
        close(c->fd);
    }
    close(conn->peer_fd);
}


/* -- the resolver --------------------------------------------------------- */

static ngx_resolver_t        resolver;
static ngx_resolver_ctx_t    ctx_store, *lookup;
static ngx_resolver_addr_t   ctx_addrs[10];
static struct sockaddr_in    ctx_sin[10];
static int                   start_mode;   /* 1: NULL, 2: no resolver */
static ngx_int_t             name_rc;
static unsigned              name_done;

ngx_resolver_ctx_t *
ngx_resolve_start(ngx_resolver_t *r, ngx_resolver_ctx_t *temp)
{
    (void) r;
    (void) temp;

    if (start_mode != 0) {
        return start_mode == 1 ? NULL : NGX_NO_RESOLVER;
    }

    memset(&ctx_store, 0, sizeof(ctx_store));
    return &ctx_store;
}

ngx_int_t
ngx_resolve_name(ngx_resolver_ctx_t *ctx)
{
    if (name_rc == NGX_OK) {
        lookup = ctx;
    }
    return name_rc;
}

void
ngx_resolve_name_done(ngx_resolver_ctx_t *ctx)
{
    assert(ctx == &ctx_store);
    name_done++;
    lookup = NULL;
}

char *
ngx_resolver_strerror(ngx_int_t err)
{
    return err == NGX_RESOLVE_NXDOMAIN ? "Host not found" : "other";
}

static void
answer(ngx_int_t state, ngx_uint_t naddrs)
{
    ngx_uint_t           i;
    ngx_resolver_ctx_t  *ctx = lookup;

    assert(ctx != NULL);

    for (i = 0; i < naddrs; i++) {
        ctx_sin[i].sin_family = AF_INET;
        ctx_sin[i].sin_addr.s_addr = htonl(0xC0000201u + i);
        ctx_addrs[i].sockaddr = (struct sockaddr *) &ctx_sin[i];
        ctx_addrs[i].socklen = sizeof(struct sockaddr_in);
    }

    ctx->state = state;
    ctx->naddrs = naddrs;
    ctx->addrs = ctx_addrs;
    ctx->handler(ctx);
}


/* -- the caller ----------------------------------------------------------- */

typedef struct {
    unsigned                  calls;
    ngx_int_t                 rc;
    ngx_uint_t                type;
    char                      str[128];
    ngx_autocert_kv_t       **destroy;   /* destroy the client in the call */
} result_t;

static ngx_log_t    test_log;
static ngx_cycle_t  cycle;

static void
done(void *data, ngx_int_t rc, ngx_autocert_kv_reply_t *reply)
{
    result_t  *r = data;

    r->calls++;
    r->rc = rc;

    if (reply != NULL) {
        r->type = reply->value.type;
        snprintf(r->str, sizeof(r->str), "%.*s",
                 (int) reply->value.str.len, (char *) reply->value.str.data);
    }

    if (r->destroy != NULL && *r->destroy != NULL) {
        ngx_autocert_kv_destroy(*r->destroy);
        *r->destroy = NULL;
    }
}

static void
reset(void)
{
    unsigned  i;

    for (i = 0; i < nconns; i++) {
        assert(!conns[i].open);
    }
    nconns = nconnects = 0;
    current = NULL;
    memset(connect_rc, 0, sizeof(connect_rc));
    memset(connect_badfd, 0, sizeof(connect_badfd));
    wire_len = input_len = input_pos = input_chunk = 0;
    input_closed = 0;
    send_result = 0;
    send_chunk = 0;
    send_once = 0;
    start_mode = 0;
    name_rc = NGX_OK;
    name_done = 0;
    lookup = NULL;
    log_clear();

    /* every client has been destroyed, so no timer is left */
    assert(ngx_event_timer_rbtree.root == ngx_event_timer_rbtree.sentinel);
}

static void
server_says(const char *bytes)
{
    size_t  n = strlen(bytes);

    assert(input_len + n <= sizeof(input));
    memcpy(input + input_len, bytes, n);
    input_len += n;
}

/* Run the timers that are due, after ms more. */
static void
advance(ngx_msec_t ms)
{
    ngx_current_msec += ms;
    ngx_event_expire_timers();
}

static void
readable(void)
{
    assert(current != NULL && current->open);
    current->read.handler(&current->read);
}

static void
writable(void)
{
    assert(current != NULL && current->open);
    current->write.handler(&current->write);
}

static int
wire_is(const char *expect)
{
    int  same = wire_len == strlen(expect)
                && memcmp(wire, expect, wire_len) == 0;

    wire_len = 0;
    return same;
}

static ngx_autocert_kv_t *
client(const char *host, const char *user, const char *password, ngx_uint_t db)
{
    ngx_autocert_kv_conf_t  conf;

    ngx_memzero(&conf, sizeof(conf));
    conf.host.data = (u_char *) host;
    conf.host.len = strlen(host);
    conf.port = 6379;
    conf.db = db;
    conf.user.data = (u_char *) user;
    conf.user.len = strlen(user);
    conf.password.data = (u_char *) password;
    conf.password.len = strlen(password);
    conf.resolver = &resolver;

    return ngx_autocert_kv_create(&cycle, &conf);
}

static ngx_int_t
get(ngx_autocert_kv_t *kv, result_t *r)
{
    ngx_str_t  argv[2] = { ngx_string("GET"), ngx_string("key") };

    memset(r, 0, offsetof(result_t, destroy));
    return ngx_autocert_kv_request(kv, 2, argv, done, r);
}

#define GET_WIRE   "*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"
#define PING_WIRE  "*1\r\n$4\r\nPING\r\n"

/* A client with one request queued and its login answered. */
static ngx_autocert_kv_t *
ready_client(result_t *r)
{
    ngx_autocert_kv_t  *kv;

    reset();
    kv = client("192.0.2.1", "", "", 0);
    assert(kv != NULL);
    if (get(kv, r) != NGX_OK) {
        abort();
    }
    advance(0);
    server_says("+PONG\r\n");
    readable();
    if (!wire_is(PING_WIRE GET_WIRE)) {
        abort();
    }
    return kv;
}


/* -- the cases ------------------------------------------------------------ */

/* Whether the resolver directive named a server; Angie keeps a pointer. */
static void
resolver_servers(unsigned any)
{
#if (defined(angie_version) && angie_version >= 1012000)
    static ngx_resolver_connection_t  server;

    resolver.connections = any ? &server : NULL;
#else
    resolver.connections.nelts = any;
#endif
}

static void
test_addresses(void)
{
    char                     path[200];
    ngx_autocert_kv_t       *kv;
    ngx_autocert_kv_conf_t   conf;
    result_t                 r = { 0 };

    reset();

    kv = client("::1", "", "", 0);
    CHECK(kv != NULL, "IPv6 literal");
    connect_rc[0] = NGX_DECLINED;
    CHECK(get(kv, &r) == NGX_OK, "request queued");
    advance(0);
    CHECK(log_count("shared store \"[::1]:6379\" is down: cannot connect") == 1,
          "IPv6 name in the log: %s", logged);
    CHECK(connect_to[0].ss_family == AF_INET6
          && ntohs(((struct sockaddr_in6 *) &connect_to[0])->sin6_port)
             == 6379, "IPv6 address and port");
    ngx_autocert_kv_destroy(kv);

    reset();
    ngx_memzero(&conf, sizeof(conf));
    conf.unix_socket = 1;
    conf.host.data = (u_char *) "/run/redis.sock";
    conf.host.len = strlen("/run/redis.sock");
    kv = ngx_autocert_kv_create(&cycle, &conf);
    CHECK(kv != NULL, "unix socket");
    CHECK(get(kv, &r) == NGX_OK, "request queued");
    advance(0);
    CHECK(connect_to[0].ss_family == AF_UNIX
          && strcmp(((struct sockaddr_un *) &connect_to[0])->sun_path,
                    "/run/redis.sock") == 0, "unix path");
    ngx_autocert_kv_destroy(kv);
    CHECK(r.calls == 1 && r.rc == NGX_ABORT, "destroy aborts the request");

    reset();
    conf.tls = 1;
    CHECK(ngx_autocert_kv_create(&cycle, &conf) == NULL,
          "TLS over a unix socket is refused");
    CHECK(log_count("\"unix:/run/redis.sock\" cannot be used") == 1,
          "why: %s", logged);
    conf.tls = 0;
    conf.host.len = 0;
    CHECK(ngx_autocert_kv_create(&cycle, &conf) == NULL, "empty unix path");
    memset(path, 'a', sizeof(path));
    path[0] = '/';
    conf.host.data = (u_char *) path;
    conf.host.len = sizeof(((struct sockaddr_un *) 0)->sun_path);
    CHECK(ngx_autocert_kv_create(&cycle, &conf) == NULL, "path too long");
    conf.host.len--;
    kv = ngx_autocert_kv_create(&cycle, &conf);
    CHECK(kv != NULL, "longest path that fits");
    ngx_autocert_kv_destroy(kv);

    reset();
    resolver_servers(0);
    CHECK(client("store.example", "", "", 0) == NULL,
          "a name needs a resolver with a server");
    CHECK(log_count("no resolver for shared store \"store.example:6379\"") == 1,
          "why: %s", logged);
    resolver_servers(1);
    CHECK(client("", "", "", 0) == NULL, "empty host");
}

static void
test_login_and_replies(void)
{
    result_t            r = { 0 }, r2 = { 0 };
    ngx_autocert_kv_t  *kv;

    reset();
    kv = client("192.0.2.1", "admin", "s3cret", 3);
    CHECK(get(kv, &r) == NGX_OK, "request queued");
    CHECK(nconnects == 0, "no work inside request()");
    advance(0);
    CHECK(wire_is("*3\r\n$4\r\nAUTH\r\n$5\r\nadmin\r\n$6\r\ns3cret\r\n"
                  "*2\r\n$6\r\nSELECT\r\n$1\r\n3\r\n" PING_WIRE),
          "login bytes, and no request before the login is answered");

    /* One byte at a time, with the request in the middle of the replies. */
    input_chunk = 1;
    server_says("+OK\r\n+OK\r\n+PONG\r\n$5\r\nhello\r\n");
    send_chunk = 3;
    readable();
    CHECK(wire_is(GET_WIRE), "request bytes in pieces");
    CHECK(r.calls == 1 && r.rc == NGX_OK && r.type == NGX_AUTOCERT_KV_BULK
          && strcmp(r.str, "hello") == 0, "reply %u %s", r.calls, r.str);
    CHECK(!ngx_autocert_kv_down(kv), "up");

    /* A second request on the open connection, sent from the kick. */
    CHECK(get(kv, &r2) == NGX_OK, "second request");
    advance(0);
    CHECK(nconnects == 1 && wire_is(GET_WIRE), "same connection");

    /* A send that would block is finished by the write event. */
    send_result = NGX_AGAIN;
    CHECK(get(kv, &r) == NGX_OK, "third request");
    advance(0);
    CHECK(wire_len == 0, "nothing sent yet");
    writable();
    CHECK(wire_is(GET_WIRE), "sent on the write event");
    server_says("-ERR x\r\n:7\r\n");
    input_chunk = 0;
    readable();
    CHECK(r2.calls == 1 && r2.type == NGX_AUTOCERT_KV_ERROR
          && strcmp(r2.str, "ERR x") == 0, "an error reply is a reply");
    CHECK(r.calls == 1 && r.type == NGX_AUTOCERT_KV_INTEGER, "integer reply");
    CHECK(!ngx_autocert_kv_down(kv), "still up");

    ngx_autocert_kv_destroy(kv);
}

static void
test_login_refused(void)
{
    static const struct {
        const char  *replies, *what;
    } cases[] = {
        { "-WRONGPASS invalid\r\n",
          "the login failed: WRONGPASS" },
        { "+OK\r\n-ERR DB index is out of range\r\n",
          "the database cannot be selected: ERR" },
        { "+OK\r\n+OK\r\n-LOADING busy\r\n", "it is not ready: LOADING" },
        { "+OK\r\n+OK\r\n+PANG\r\n", "it is not ready" },
        { "+OK\r\n+OK\r\n:1\r\n", "it is not ready" },
    };

    result_t            r = { 0 }, after = { 0 };
    unsigned            i;
    ngx_autocert_kv_t  *kv;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset();
        kv = client("192.0.2.1", "", "s3cret", 2);
        CHECK(get(kv, &r) == NGX_OK, "queued");
        advance(0);
        wire_len = 0;
        server_says(cases[i].replies);
        readable();
        CHECK(r.calls == 1 && r.rc == NGX_ERROR, "%u: the request fails", i);
        CHECK(log_count(cases[i].what) == 1, "%u: %s", i, logged);
        CHECK(log_count("s3cret") == 0, "%u: the password is not logged", i);
        CHECK(memmem(wire, wire_len, "GET", 3) == NULL,
              "%u: the request is not sent", i);
        CHECK(ngx_autocert_kv_down(kv), "%u: down", i);
        CHECK(!current->open, "%u: connection closed", i);
        CHECK(get(kv, &after) == NGX_DECLINED && after.calls == 0,
              "%u: refused while down", i);
        ngx_autocert_kv_destroy(kv);
    }
}

static void
test_bad_replies(void)
{
    static const struct {
        const char  *bytes, *what;
    } cases[] = {
        { "?what\r\n", "malformed or too large reply" },
        { "$99999999\r\n", "malformed or too large reply" },
        { ":1\r\n:2\r\n", "a reply without a request" },
    };

    static char         big[NGX_AUTOCERT_KV_REPLY_MAX + 64];
    result_t            r = { 0 };
    size_t              before;
    unsigned            i;
    ngx_autocert_kv_t  *kv;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        kv = ready_client(&r);
        server_says(cases[i].bytes);
        readable();
        CHECK(log_count(cases[i].what) == 1, "%u: %s", i, logged);
        CHECK(ngx_autocert_kv_down(kv), "%u: down", i);
        CHECK(!current->open, "%u: closed", i);
        ngx_autocert_kv_destroy(kv);
    }

    /* A reply that needs a larger buffer than the first one. */
    kv = ready_client(&r);
    server_says("$40000\r\n");
    memset(big, 'x', 40000);
    big[40000] = '\0';
    server_says(big);
    server_says("\r\n");
    readable();
    CHECK(r.calls == 1 && r.rc == NGX_OK, "a large reply");
    ngx_autocert_kv_destroy(kv);

    /* Values that stay under each limit but together exceed the reply's. */
    kv = ready_client(&r);
    before = input_pos;
    server_says("*4\r\n");
    memset(big, 'x', 100000);
    big[100000] = '\0';
    for (i = 0; i < 3; i++) {
        server_says("$100000\r\n");
        server_says(big);
        server_says("\r\n");
    }
    readable();
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "an endless array");
    CHECK(log_count("malformed or too large reply") == 1, "%s", logged);
    CHECK(input_pos - before <= NGX_AUTOCERT_KV_REPLY_MAX,
          "no more than one reply is read: %zu", input_pos - before);
    ngx_autocert_kv_destroy(kv);
}

static void
test_lost_connection(void)
{
    result_t            r = { 0 };
    ngx_autocert_kv_t  *kv;

    /* Closed with a request on the wire. */
    kv = ready_client(&r);
    input_closed = 1;
    readable();
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "the request fails");
    CHECK(log_count("the connection was lost") == 1, "%s", logged);
    CHECK(ngx_autocert_kv_down(kv), "down");
    ngx_autocert_kv_destroy(kv);

    /* Closed while idle: not a failure. */
    kv = ready_client(&r);
    server_says("+OK\r\n");
    readable();
    input_closed = 1;
    readable();
    CHECK(!current->open && !ngx_autocert_kv_down(kv), "closed, not down");
    CHECK(log_count("is down") == 0, "%s", logged);
    input_closed = 0;
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    CHECK(nconnects == 2, "a new connection");
    ngx_autocert_kv_destroy(kv);

    /* A request that no byte of went out moves to a new connection. */
    kv = ready_client(&r);
    server_says("+OK\r\n");
    readable();
    CHECK(get(kv, &r) == NGX_OK, "queued");
    send_result = NGX_AGAIN;
    advance(0);
    input_closed = 1;
    readable();
    input_closed = 0;
    CHECK(r.calls == 0 && !ngx_autocert_kv_down(kv), "not failed");
    advance(0);
    CHECK(nconnects == 2, "reconnected: %u", nconnects);
    server_says("+PONG\r\n");
    readable();
    server_says(":1\r\n");
    readable();
    CHECK(r.calls == 1 && r.rc == NGX_OK, "answered on the new one");
    ngx_autocert_kv_destroy(kv);

    /* The same close after part of it went out is a failure. */
    kv = ready_client(&r);
    server_says("+OK\r\n");
    readable();
    CHECK(get(kv, &r) == NGX_OK, "queued");
    send_chunk = 4;
    send_once = 1;
    wire_len = 0;
    advance(0);
    CHECK(wire_len == 4, "only the first piece went out: %zu", wire_len);
    input_closed = 1;
    readable();
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "failed");
    ngx_autocert_kv_destroy(kv);

    /* A send that fails, with a byte count of -1 and of 0. */
    kv = ready_client(&r);
    server_says("+OK\r\n");
    readable();
    CHECK(get(kv, &r) == NGX_OK, "queued");
    send_result = NGX_ERROR;
    advance(0);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "send error");
    CHECK(log_count("the connection was lost") == 1, "%s", logged);
    ngx_autocert_kv_destroy(kv);

    reset();
    kv = client("192.0.2.1", "", "", 0);
    CHECK(get(kv, &r) == NGX_OK, "queued");
    send_result = -100;
    advance(0);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "send of nothing during login");
    CHECK(log_count("the connection was lost") == 1, "%s", logged);
    ngx_autocert_kv_destroy(kv);
}

static void
test_time_limits(void)
{
    result_t            r = { 0 }, r2 = { 0 };
    ngx_autocert_kv_t  *kv;

    /* No answer to the login. */
    reset();
    kv = client("192.0.2.1", "", "", 0);
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    advance(NGX_AUTOCERT_KV_TIMEOUT - 1);
    CHECK(r.calls == 0, "not before the limit");
    advance(1);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "login times out");
    CHECK(log_count("no answer in time") == 1, "%s", logged);
    ngx_autocert_kv_destroy(kv);

    /* No answer to a request. */
    kv = ready_client(&r);
    advance(NGX_AUTOCERT_KV_TIMEOUT - 1);
    CHECK(r.calls == 0, "not before the limit");
    advance(1);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "request times out");
    CHECK(ngx_autocert_kv_down(kv), "down");
    ngx_autocert_kv_destroy(kv);

    /* An answer that arrives after the limit does not count. */
    kv = ready_client(&r);
    ngx_current_msec += NGX_AUTOCERT_KV_TIMEOUT;
    server_says("+OK\r\n");
    readable();
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "late reply");
    ngx_autocert_kv_destroy(kv);

    /* The idle connection closes and the next request opens one. */
    kv = ready_client(&r);
    server_says("+OK\r\n");
    readable();
    advance(NGX_AUTOCERT_KV_IDLE - 1);
    CHECK(current->open, "still open");
    advance(1);
    CHECK(!current->open && !ngx_autocert_kv_down(kv), "idle close");
    CHECK(get(kv, &r2) == NGX_OK, "queued");
    advance(0);
    CHECK(nconnects == 2, "a new connection");
    ngx_autocert_kv_destroy(kv);
}

static void
test_backoff(void)
{
    static const ngx_msec_t  wait[] =
        { 1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000 };

    result_t            r = { 0 };
    unsigned            i, n;
    ngx_autocert_kv_t  *kv;

    reset();
    now_time.sec = 100000;
    kv = client("192.0.2.1", "", "", 0);
    for (i = 0; i < CONNS; i++) {
        connect_rc[i] = NGX_ERROR;
    }
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "connect refused");

    for (i = 0; i < sizeof(wait) / sizeof(wait[0]); i++) {
        n = nconnects;
        advance(wait[i] - 1);
        CHECK(nconnects == n, "%u: no retry before %lu ms", i,
              (unsigned long) wait[i]);
        advance(1);
        CHECK(nconnects == n + 1, "%u: retry after %lu ms", i,
              (unsigned long) wait[i]);
    }
    CHECK(log_count("is down") == 1, "one line per hour: %s", logged);

    now_time.sec += NGX_AUTOCERT_KV_LOG_PERIOD - 1;
    advance(60000);
    CHECK(log_count("is down") == 1, "not yet");
    now_time.sec += 1;
    advance(60000);
    CHECK(log_count("is down") == 2, "again after an hour");

    /* It answers again: one notice, requests are taken, the delay restarts. */
    connect_rc[nconnects] = NGX_OK;
    advance(60000);
    server_says("+PONG\r\n");
    readable();
    CHECK(!ngx_autocert_kv_down(kv), "up");
    CHECK(log_count("is back") == 1, "%s", logged);
    CHECK(get(kv, &r) == NGX_OK, "taken again");
    input_closed = 1;
    advance(0);
    CHECK(ngx_autocert_kv_down(kv), "lost");
    input_closed = 0;
    n = nconnects;
    advance(1000);
    CHECK(nconnects == n + 1, "first delay again");

    ngx_autocert_kv_destroy(kv);
    now_time.sec = 0;
}

static void
test_connect_states(void)
{
    result_t            r = { 0 };
    ngx_autocert_kv_t  *kv;

    /* In progress, then done. */
    reset();
    kv = client("192.0.2.1", "", "", 0);
    connect_rc[0] = NGX_AGAIN;
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    CHECK(wire_len == 0, "nothing before the connect is done");
    writable();
    CHECK(wire_is(PING_WIRE), "login after the connect");
    ngx_autocert_kv_destroy(kv);

    /* In progress, never done. */
    reset();
    kv = client("192.0.2.1", "", "", 0);
    connect_rc[0] = NGX_AGAIN;
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    advance(NGX_AUTOCERT_KV_TIMEOUT);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "connect times out");
    CHECK(log_count("the connect timed out") == 1, "%s", logged);
    CHECK(!current->open, "closed");
    ngx_autocert_kv_destroy(kv);

    /* In progress, then refused. */
    reset();
    kv = client("192.0.2.1", "", "", 0);
    connect_rc[0] = NGX_AGAIN;
    connect_badfd[0] = 1;
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    writable();
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "connect refused");
    CHECK(log_count("cannot connect") == 1, "%s", logged);
    ngx_autocert_kv_destroy(kv);
}

static void
test_resolver(void)
{
    result_t            r = { 0 };
    unsigned            mode, i;
    ngx_autocert_kv_t  *kv;

    for (mode = 1; mode <= 3; mode++) {
        reset();
        kv = client("store.example", "", "", 0);
        CHECK(kv != NULL, "a name with a resolver");
        start_mode = mode < 3 ? (int) mode : 0;
        name_rc = mode == 3 ? NGX_ERROR : NGX_OK;
        CHECK(get(kv, &r) == NGX_OK, "queued");
        advance(0);
        CHECK(r.calls == 1 && r.rc == NGX_ERROR, "%u: no lookup", mode);
        CHECK(log_count("its name cannot be looked up") == 1, "%s", logged);
        CHECK(nconnects == 0, "no connect");
        ngx_autocert_kv_destroy(kv);
    }

    reset();
    kv = client("store.example", "", "", 0);
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    answer(NGX_RESOLVE_NXDOMAIN, 0);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "lookup failed");
    CHECK(log_count("cannot be looked up: Host not found") == 1, "%s", logged);
    CHECK(name_done == 1, "lookup released");
    ngx_autocert_kv_destroy(kv);

    reset();
    kv = client("store.example", "", "", 0);
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    answer(0, 0);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "no address");
    CHECK(log_count("cannot connect") == 1, "%s", logged);
    ngx_autocert_kv_destroy(kv);

    reset();
    kv = client("store.example", "", "", 0);
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    advance(NGX_AUTOCERT_KV_TIMEOUT);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "lookup times out");
    CHECK(log_count("lookup of its name timed out") == 1, "%s", logged);
    CHECK(name_done == 1, "lookup cancelled");
    ngx_autocert_kv_destroy(kv);

    /* All addresses are tried, once each, and no more than eight of them. */
    reset();
    kv = client("store.example", "", "", 0);
    for (i = 0; i < CONNS; i++) {
        connect_rc[i] = NGX_DECLINED;
    }
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    answer(0, 10);
    CHECK(nconnects == NGX_AUTOCERT_KV_ADDRS, "tried %u", nconnects);
    CHECK(r.calls == 1 && r.rc == NGX_ERROR, "all refused");
    ngx_autocert_kv_destroy(kv);

    /* The first address stalls: its share of the time, then the next one. */
    reset();
    kv = client("store.example", "", "", 0);
    connect_rc[0] = NGX_AGAIN;
    CHECK(get(kv, &r) == NGX_OK, "queued");
    advance(0);
    answer(0, 2);
    CHECK(nconnects == 1, "one at a time");
    advance(NGX_AUTOCERT_KV_TIMEOUT / 2);
    CHECK(nconnects == 2, "the second address: %u", nconnects);
    CHECK(memcmp(&connect_to[0], &connect_to[1], sizeof(struct sockaddr_in))
          != 0, "not the same one");
    CHECK(!conns[0].open, "the first one is closed");
    CHECK(wire_is(PING_WIRE) && r.calls == 0, "logging in");
    ngx_autocert_kv_destroy(kv);
}

static void
test_destroy_in_handler(void)
{
    result_t            r = { 0 }, r2 = { 0 };
    ngx_autocert_kv_t  *kv, *p;

    /* In the handler of a reply, with a second reply behind it. */
    kv = ready_client(&r);
    p = kv;
    r.destroy = &p;
    CHECK(get(kv, &r2) == NGX_OK, "queued");
    advance(0);
    server_says("+OK\r\n+OK\r\n");
    readable();
    CHECK(p == NULL && r.calls == 1 && r.rc == NGX_OK, "destroyed");
    CHECK(r2.calls == 1 && r2.rc == NGX_ABORT, "the other one is aborted");

    /* In the handler of a failure: every other request still ends once. */
    r.destroy = NULL;
    kv = ready_client(&r);
    p = kv;
    r.destroy = &p;
    CHECK(get(kv, &r2) == NGX_OK, "queued");
    advance(0);
    input_closed = 1;
    readable();
    CHECK(p == NULL && r.calls == 1 && r.rc == NGX_ERROR, "destroyed");
    CHECK(r2.calls == 1 && r2.rc == NGX_ABORT, "ended once: %u", r2.calls);
}

static void
test_request_limits(void)
{
    static u_char        big[NGX_AUTOCERT_KV_REQUEST_MAX + 1];
    result_t             r = { 0 };
    ngx_str_t            argv[2];
    ngx_autocert_kv_t   *kv;

    reset();
    kv = client("192.0.2.1", "", "", 0);
    argv[0].data = big;
    argv[0].len = sizeof(big);
    CHECK(ngx_autocert_kv_request(kv, 1, argv, done, &r) == NGX_ERROR,
          "one argument above the limit");
    argv[0].len = NGX_AUTOCERT_KV_REQUEST_MAX / 2;
    argv[1] = argv[0];
    CHECK(ngx_autocert_kv_request(kv, 2, argv, done, &r) == NGX_ERROR,
          "two arguments above the limit together");
    CHECK(ngx_autocert_kv_request(kv, 0, argv, done, &r) == NGX_ERROR,
          "no argument");
    CHECK(ngx_autocert_kv_request(kv, 1, argv, NULL, &r) == NGX_ERROR,
          "no handler");
    advance(0);
    CHECK(nconnects == 0 && r.calls == 0, "nothing queued");
    ngx_autocert_kv_destroy(kv);
    ngx_autocert_kv_destroy(NULL);
}


int
main(void)
{
    test_log.log_level = NGX_LOG_DEBUG;
    cycle.log = &test_log;
    resolver_servers(1);
    ngx_event_timer_init(&test_log);

    test_addresses();
    test_login_and_replies();
    test_login_refused();
    test_bad_replies();
    test_lost_connection();
    test_time_limits();
    test_backoff();
    test_connect_states();
    test_resolver();
    test_destroy_in_handler();
    test_request_limits();
    reset();

    printf("%u checks, %u failures\n", checks, failures);
    return failures != 0;
}
