/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Claims, certificate publication, challenge answers and the walk
 * (ngx_autocert_shared_store.c), with a fake Redis client that notes each
 * request and answers when the case says so. The sealing is real. Whether the
 * Lua scripts do what they should only a real Redis can show.
 *
 * Every pool allocation is a malloc() of its exact size and is freed with its
 * pool, so AddressSanitizer sees a job or a session that is used too late.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_autocert_alpn.h"
#include "ngx_autocert_shared_store.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PREFIX  "autocert"
#define CA      "https://ca.test/dir"
#define NAME    "example.com"
#define SECRET  "-----PRIVATE KEY MARKER-----"
#define CHAIN   "-----CHAIN-----"
#define NOW     1800000000
#define DAY     86400
#define HOUR    3600
#define WINDOW  (7 * DAY)    /* renew_before */
#define SECOND  1000
#define MAXREQ  1024
#define MAXARG  (3 + 64)     /* a batch of the walk */
#define CHAL_KEY  PREFIX ":v1:chal"
#define THUMBPRINT "abcdefghijklmnopqrstuvwxyzABCDEFGH012345678"
#define OWN_KEYAUTH "own-token-_." THUMBPRINT
#define PEER_KEYAUTH "peer-token." THUMBPRINT
#define ANSWERS_MAX NGX_AUTOCERT_SEAL_ANSWERS_MAX
#define HTTP_01 NGX_AUTOCERT_CHALLENGE_HTTP_01
#define ALPN_01 NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01

#define ORDER    NGX_AUTOCERT_SHARED_ORDER
#define RECORD   NGX_AUTOCERT_SHARED_RECORD
#define BUSY     NGX_AUTOCERT_SHARED_BUSY
#define DOWN     NGX_AUTOCERT_SHARED_DOWN
#define FOREIGN  NGX_AUTOCERT_SHARED_FOREIGN
#define NONE     99

#define CHECK(cond, ...)                                                      \
    do {                                                                      \
        checks++;                                                             \
        if (!(cond)) {                                                        \
            printf("FAIL: line %d: ", __LINE__);                              \
            printf(__VA_ARGS__);                                              \
            printf("\n");                                                     \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* For what the next lines use: a CHECK that fails does not stop. */
#define REQUIRE(cond, ...)                                                    \
    do {                                                                      \
        unsigned  before = failures;                                          \
        CHECK(cond, __VA_ARGS__);                                             \
        if (failures != before) {                                             \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

/* Argument j of request i, which must be there. */
#define ARG(i, j)  (*arg(i, j))

/* The requests so far, one letter each; see kind_of(). */
#define TRACE(want)                                                           \
    CHECK(strcmp(trace(), want) == 0, "requests are \"%s\", not \"%s\"",      \
          trace(), want)

struct ngx_autocert_kv_s {
    int  unused;
};

typedef struct {
    ngx_uint_t                  argc;
    ngx_str_t                   argv[MAXARG];
    ngx_autocert_kv_handler_pt  handler;
    void                       *data;
} request_t;

typedef struct block_s  block_t;

struct block_s {
    block_t  *next;
    size_t    size;
    u_char   *data;
};

typedef struct {
    ngx_pool_t  pool;
    block_t    *blocks;
} fake_pool_t;

volatile ngx_cycle_t   *ngx_cycle;
volatile ngx_msec_t     ngx_current_msec;
volatile ngx_time_t    *ngx_cached_time;
ngx_rbtree_t            ngx_event_timer_rbtree;

static ngx_rbtree_node_t  sentinel;
static ngx_time_t         clock_now;
static ngx_log_t          test_log;
static ngx_cycle_t        cycle;

static unsigned   failures, checks;
static char       logged[8192];
static unsigned   pools, unwiped;
static unsigned   fail_alloc;           /* the call that fails; 0 is none */

static struct ngx_autocert_kv_s  kv;
static request_t  reqs[MAXREQ];
static unsigned   nreqs, answered, aborted, kv_live;
static unsigned   is_down, fail_create;
static unsigned   fail_request;         /* the call that fails; 0 is none */

static ngx_str_t  ca = ngx_string(CA);
static ngx_str_t  name = ngx_string(NAME);
static ngx_str_t  key_pem = ngx_string(SECRET);
static ngx_str_t  chain = ngx_string(CHAIN);

static ngx_autocert_shared_conf_t  conf;
static ngx_autocert_shared_t      *sh;
static ngx_autocert_shared_job_t  *job;
static unsigned                    calls;
static unsigned                    result;
static unsigned                    destroy_in_handler;


ngx_pool_t *
ngx_create_pool(size_t size, ngx_log_t *log)
{
    fake_pool_t  *p;

    (void) size;

    if (fail_alloc != 0 && --fail_alloc == 0) {
        return NULL;
    }

    p = calloc(1, sizeof(fake_pool_t));
    if (p == NULL) {
        abort();
    }
    p->pool.log = log;
    pools++;

    return &p->pool;
}


/* No private key and no sealing key may be left in freed memory. */
void
ngx_destroy_pool(ngx_pool_t *pool)
{
    block_t      *b;
    fake_pool_t  *p = (fake_pool_t *) pool;

    while ((b = p->blocks) != NULL) {
        p->blocks = b->next;

        if (memmem(b->data, b->size, SECRET, strlen(SECRET)) != NULL
            || memmem(b->data, b->size, PEER_KEYAUTH, strlen(PEER_KEYAUTH))
               != NULL
            || memmem(b->data, b->size, conf.keys.key[0].secret,
                      NGX_AUTOCERT_SEAL_KEY_LEN)
               != NULL)
        {
            unwiped++;
        }

        free(b->data);
        free(b);
    }

    free(p);
    pools--;
}


void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    block_t      *b;
    fake_pool_t  *p = (fake_pool_t *) pool;

    if (fail_alloc != 0 && --fail_alloc == 0) {
        return NULL;
    }

    b = malloc(sizeof(block_t));
    if (b == NULL || (b->data = malloc(size)) == NULL) {
        abort();
    }
    memset(b->data, 0xa5, size);
    b->size = size;
    b->next = p->blocks;
    p->blocks = b;

    return b->data;
}


/* ngx_string.o wants it for ngx_sort(), which nothing here calls. */
void *
ngx_alloc(size_t size, ngx_log_t *log)
{
    (void) log;
    return malloc(size);
}


void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    return ngx_pnalloc(pool, size);
}


void *
ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    void  *p;

    p = ngx_pnalloc(pool, size);
    if (p != NULL) {
        memset(p, 0, size);
    }

    return p;
}


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
    u_char   *last;
    size_t    used;
    va_list   args;

#ifdef ngx_src_file
    (void) filename;
#endif
    (void) level;
    (void) log;
    (void) err;

    used = strlen(logged);
    if (used >= sizeof(logged) - 1) {
        return;
    }

    va_start(args, fmt);
    last = ngx_vslprintf((u_char *) logged + used,
                         (u_char *) logged + sizeof(logged) - 2, fmt, args);
    va_end(args);
    *last++ = '\n';
    *last = '\0';
}


static unsigned
count(const char *text)
{
    unsigned     n;
    const char  *p;

    for (n = 0, p = logged; (p = strstr(p, text)) != NULL; p++) {
        n++;
    }

    return n;
}


ngx_autocert_kv_t *
ngx_autocert_kv_create(ngx_cycle_t *c, ngx_autocert_kv_conf_t *cf)
{
    (void) c;

    CHECK(cf->resolver == (ngx_resolver_t *) &cycle, "resolver is not set");

    if (fail_create) {
        return NULL;
    }

    kv_live++;
    return &kv;
}


void
ngx_autocert_kv_destroy(ngx_autocert_kv_t *k)
{
    request_t  *r;

    CHECK(k == &kv && kv_live == 1, "destroy of no client");
    kv_live--;

    while (answered < nreqs) {
        r = &reqs[answered++];
        aborted++;
        r->handler(r->data, NGX_ABORT, NULL);
    }
}


ngx_uint_t
ngx_autocert_kv_down(ngx_autocert_kv_t *k)
{
    (void) k;
    return is_down;
}


ngx_int_t
ngx_autocert_kv_request(ngx_autocert_kv_t *k, ngx_uint_t argc, ngx_str_t *argv,
    ngx_autocert_kv_handler_pt handler, void *data)
{
    ngx_uint_t   i;
    request_t   *r;

    CHECK(k == &kv && kv_live == 1, "request without a client");

    if (is_down) {
        return NGX_DECLINED;
    }

    if (fail_request != 0 && --fail_request == 0) {
        return NGX_ERROR;
    }

    if (nreqs == MAXREQ || argc > sizeof(r->argv) / sizeof(r->argv[0])) {
        abort();
    }

    r = &reqs[nreqs++];
    r->argc = argc;
    r->handler = handler;
    r->data = data;

    for (i = 0; i < argc; i++) {
        r->argv[i].len = argv[i].len;
        r->argv[i].data = malloc(argv[i].len + 1);
        if (r->argv[i].data == NULL) {
            abort();
        }
        memcpy(r->argv[i].data, argv[i].data, argv[i].len);
        r->argv[i].data[argv[i].len] = '\0';
    }

    return NGX_OK;
}


/* As the client does it: capitals up to the first blank. */
ngx_str_t
ngx_autocert_kv_error_code(ngx_autocert_kv_value_t *value)
{
    ngx_str_t  code = value->str;

    for (code.len = 0; code.len < value->str.len; code.len++) {
        if (code.data[code.len] == ' ') {
            break;
        }
    }

    return code;
}


/*
 * claim, extend, end, end after a success (d), hold, publish; certificate,
 * fails; add, read, renew, remove; headers of a batch, look at one record
 */
static char
kind_of(request_t *r)
{
    const char  *script;

    if (strcmp((char *) r->argv[0].data, "GET") == 0) {
        return strstr((char *) r->argv[1].data, ":cert:") != NULL ? 'g' : 'f';
    }
    if (strcmp((char *) r->argv[0].data, "ZREM") == 0) {
        return 'z';
    }
    if (strcmp((char *) r->argv[0].data, "EVAL") != 0) {
        return '?';
    }
    script = (char *) r->argv[1].data;

    return strstr(script, "#KEYS") != NULL ? 'b'
           : strstr(script, "return false") != NULL ? 'l'
           : strstr(script, "pttl") != NULL ? 'c'
           : strstr(script, "KEYS[1],KEYS[2]") != NULL ? 'd'
           : strstr(script, "KEYS[2]") != NULL ? 'h'
           : strstr(script, "hold") != NULL ? 'e'
           : strstr(script, "getrange") != NULL ? 'p'
           : strstr(script, "zcard") != NULL ? 'a'
           : strstr(script, "'XX'") != NULL ? 'u'
           : strstr(script, "zrange") != NULL ? 'r' : 'x';
}


static const char *
trace(void)
{
    unsigned     i;
    static char  text[MAXREQ + 1];

    for (i = 0; i < nreqs; i++) {
        text[i] = kind_of(&reqs[i]);
    }
    text[i] = '\0';

    return text;
}


/* Whether argument i of the last request is this text. */
static int
last_is(unsigned i, const char *text)
{
    request_t  *r;

    if (nreqs == 0) {
        return 0;
    }
    r = &reqs[nreqs - 1];

    return i < r->argc && r->argv[i].len == strlen(text)
           && memcmp(r->argv[i].data, text, strlen(text)) == 0;
}


static ngx_str_t *
arg(unsigned i, ngx_uint_t j)
{
    if (i >= nreqs || j >= reqs[i].argc) {
        printf("FAIL: request %u has no argument %u after \"%s\"\n", i,
               (unsigned) j, trace());
        exit(1);
    }

    return &reqs[i].argv[j];
}


/* The token of the claim that is request i, as a string. */
static void
copy_token(char token[49], unsigned i)
{
    REQUIRE(ARG(i, 4).len == 48, "a token of %zu bytes", ARG(i, 4).len);
    memcpy(token, ARG(i, 4).data, 49);
}


/* Answer the oldest request. */
static void
answer(ngx_int_t rc, ngx_autocert_kv_reply_t *reply)
{
    request_t  *r;

    if (answered == nreqs) {
        printf("FAIL: nothing to answer after \"%s\"\n", trace());
        exit(1);
    }

    r = &reqs[answered++];
    r->handler(r->data, rc, reply);
}


static void
answer_none(void)
{
    answer(NGX_ERROR, NULL);
}


static void
answer_value(ngx_uint_t type, const void *data, size_t len, int64_t num)
{
    u_char                          *copy;
    static ngx_autocert_kv_reply_t   reply;

    memset(&reply, 0, sizeof(reply));
    reply.value.type = type;
    reply.value.num = num;

    copy = malloc(len + 1);
    if (copy == NULL) {
        abort();
    }
    if (data != NULL) {
        memcpy(copy, data, len);
        reply.value.str.data = copy;
        reply.value.str.len = len;

    } else if (type == NGX_AUTOCERT_KV_BULK) {
        reply.value.nil = 1;
    }

    answer(NGX_OK, &reply);
    free(copy);                 /* it is only valid in the handler */
}


static void
answer_int(int64_t n)
{
    answer_value(NGX_AUTOCERT_KV_INTEGER, NULL, 0, n);
}


static void
answer_nil(void)
{
    answer_value(NGX_AUTOCERT_KV_BULK, NULL, 0, 0);
}


static void
answer_text(const char *text)
{
    answer_value(NGX_AUTOCERT_KV_BULK, text, strlen(text), 0);
}


static void
answer_str(ngx_str_t *s)
{
    answer_value(NGX_AUTOCERT_KV_BULK, s->data, s->len, 0);
}


static void
answer_error(const char *text)
{
    answer_value(NGX_AUTOCERT_KV_ERROR, text, strlen(text), 0);
}


static void
answer_claim(int64_t mine, int64_t left)
{
    ngx_autocert_kv_reply_t  reply;

    memset(&reply, 0, sizeof(reply));
    reply.value.type = NGX_AUTOCERT_KV_ARRAY;
    reply.nelts = 2;
    reply.elts[0].type = NGX_AUTOCERT_KV_INTEGER;
    reply.elts[0].num = mine;
    reply.elts[1].type = NGX_AUTOCERT_KV_INTEGER;
    reply.elts[1].num = left;

    answer(NGX_OK, &reply);
}


static ngx_event_t *
next_timer(void)
{
    ngx_rbtree_node_t  *node;

    if (ngx_event_timer_rbtree.root == &sentinel) {
        return NULL;
    }

    node = ngx_rbtree_min(ngx_event_timer_rbtree.root, &sentinel);
    return ngx_rbtree_data(node, ngx_event_t, timer);
}


/* Let time pass and run what is due, as the event loop does. */
static void
pass(ngx_msec_t ms)
{
    ngx_event_t  *ev;

    ngx_current_msec += ms;
    clock_now.sec = NOW + ngx_current_msec / 1000;

    while ((ev = next_timer()) != NULL
           && (ngx_msec_int_t) (ev->timer.key - ngx_current_msec) <= 0)
    {
        ngx_rbtree_delete(&ngx_event_timer_rbtree, &ev->timer);
        ev->timer_set = 0;
        ev->timedout = 1;
        ev->handler(ev);
    }
}


static void
handler(void *data, ngx_autocert_shared_rc_e rc)
{
    CHECK(data == &calls, "wrong data");
    calls++;
    result = rc;

    if (destroy_in_handler) {
        ngx_autocert_shared_destroy(sh);
        sh = NULL;
    }
}


static void
new_job(void)
{
    ngx_pool_t  *pool;

    pool = ngx_create_pool(1024, &test_log);
    job = ngx_pcalloc(pool, sizeof(ngx_autocert_shared_job_t));
    job->pool = pool;
    job->handler = handler;
    job->data = &calls;
}


/* An order that ends frees its pool. */
static void
free_job(void)
{
    if (job != NULL) {
        ngx_destroy_pool(job->pool);
        job = NULL;
    }
}


static void
start(void)
{
    unsigned    i;
    ngx_uint_t  j;

    for (i = 0; i < nreqs; i++) {
        for (j = 0; j < reqs[i].argc; j++) {
            free(reqs[i].argv[j].data);
        }
    }

    nreqs = answered = aborted = 0;
    is_down = fail_create = fail_request = fail_alloc = 0;
    calls = destroy_in_handler = unwiped = 0;
    result = NONE;
    logged[0] = '\0';

    pass(SECOND);

    sh = ngx_autocert_shared_create(&cycle, &conf, (ngx_resolver_t *) &cycle,
                                    WINDOW, 1);
    REQUIRE(sh != NULL, "no session");
    new_job();
}


/* End a case. Nothing may stay behind, whatever the state was. */
static void
stop(void)
{
    ngx_autocert_shared_destroy(sh);
    sh = NULL;
    free_job();

    CHECK(pools == 0, "%u pools left", pools);
    CHECK(kv_live == 0, "client left");
    CHECK(next_timer() == NULL, "timer left");
    CHECK(unwiped == 0, "%u times key text in freed memory", unwiped);
}


static void
claim(void)
{
    CHECK(ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_OK,
          "claim failed");
}


/* A claim that is ours, with this record (NULL: none). */
static void
claimed(ngx_str_t *record)
{
    claim();
    answer_claim(1, 0);
    if (record != NULL) {
        answer_str(record);
    } else {
        answer_nil();
    }
    answer_nil();
    REQUIRE(calls == 1, "handler ran %u times", calls);
}


/* Seal a record as another host would, from its own notBefore. */
static ngx_str_t *
record_path(const char *for_name, time_t not_before, time_t not_after,
    time_t leaf_after, ngx_autocert_seal_keys_t *k)
{
    u_char                      *p;
    ngx_str_t                    prefix = ngx_string(PREFIX);
    ngx_str_t                    who, store_key, out;
    ngx_pool_t                  *pool;
    ngx_autocert_seal_record_t   rec;
    static u_char                text[4096];
    static ngx_str_t             result_str;

    pool = ngx_create_pool(1024, &test_log);
    who.data = (u_char *) for_name;
    who.len = strlen(for_name);

    memset(&rec, 0, sizeof(rec));
    rec.name = who;
    rec.key = key_pem;
    rec.chain = chain;
    rec.header.not_before = not_before;
    rec.header.not_after = not_after;
    rec.header.leaf_after = leaf_after;

    if (ngx_autocert_seal_store_key(pool, &prefix, NGX_AUTOCERT_SEAL_CERT, &ca,
                                    0, &who, &store_key)
        != NGX_OK
        || ngx_autocert_seal(pool, k, NGX_AUTOCERT_SEAL_CERT, &store_key, &rec,
                             &out)
           != NGX_AUTOCERT_SEAL_OK
        || out.len > sizeof(text))
    {
        printf("FAIL: cannot seal\n");
        exit(1);
    }

    p = memcpy(text, out.data, out.len);
    result_str.data = p;
    result_str.len = out.len;
    ngx_destroy_pool(pool);

    return &result_str;
}


static ngx_str_t *
record_until(const char *for_name, time_t not_before, time_t not_after,
    ngx_autocert_seal_keys_t *k)
{
    return record_path(for_name, not_before, not_after, 0, k);
}


static ngx_str_t *
record_of(const char *for_name, time_t not_before, ngx_autocert_seal_keys_t *k)
{
    return record_until(for_name, not_before, not_before + 90 * DAY, k);
}


static void
test_claim(void)
{
    char        first[49], own[49];
    ngx_str_t  *r;

    start();
    claim();

    /* the claim first: only then is the record read after it */
    TRACE("cgf");
    CHECK(reqs[0].argc == 6 && ARG(0, 2).data[0] == '1'
          && ngx_strncmp(ARG(0, 3).data, "autocert:v1:claim:", 18) == 0
          && ARG(0, 4).len == 48
          && strspn((char *) ARG(0, 4).data, "0123456789abcdef") == 48
          && strcmp((char *) ARG(0, 5).data, "90000") == 0,
          "arguments of the claim");
    CHECK(reqs[1].argc == 2
          && ngx_strncmp(ARG(1, 1).data, "autocert:v1:cert:", 17) == 0,
          "arguments of the record");
    CHECK(reqs[2].argc == 2
          && ngx_strncmp(ARG(2, 1).data, "autocert:v1:fails:", 18) == 0,
          "arguments of the fail count");
    copy_token(first, 0);

    CHECK(ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_BUSY,
          "second job");
    CHECK(!ngx_autocert_shared_held(sh), "held before the answer");

    answer_claim(1, 0);
    answer_nil();
    CHECK(calls == 0, "handler ran before the last answer");
    answer_nil();
    CHECK(calls == 1 && result == ORDER, "result %u", result);
    CHECK(job->seen.len == 0 && job->fails == 0, "nothing was there");
    CHECK(ngx_autocert_shared_held(sh), "not held");
    CHECK(ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_BUSY,
          "claim over a claim");
    stop();

    /* every session is another owner */
    start();
    r = record_of(NAME, NOW, &conf.keys);
    claim();
    copy_token(own, 0);
    CHECK(strncmp(first, own, 32) != 0, "two sessions with one owner");
    answer_claim(1, 0);
    answer_str(r);
    answer_text("3");
    CHECK(result == RECORD && job->fails == 3, "result %u fails %u", result,
          (unsigned) job->fails);
    CHECK(job->rec.key.len == key_pem.len
          && memcmp(job->rec.key.data, SECRET, key_pem.len) == 0
          && job->rec.header.not_before == NOW, "record not open");
    CHECK(job->seen.len == 16 && memcmp(job->seen.data, r->data + 11, 16) == 0,
          "generation");
    ngx_autocert_shared_release(sh);
    CHECK(job->rec.key.len == 0, "record not wiped");
    TRACE("cgfe");
    CHECK(last_is(4, own) && last_is(5, "0"), "arguments of the release");
    CHECK(!ngx_autocert_shared_held(sh) && next_timer() == NULL, "still held");
    ngx_autocert_shared_release(sh);
    TRACE("cgfe");
    stop();
}


/* Answers of the type or size that nobody expects. */
static void
test_records(void)
{
    static u_char  big[128 * 1024 + 1];
    unsigned       i, want;
    ngx_str_t      r, *good;

    static ngx_autocert_seal_keys_t  other;
    static const struct {
        const char  *what;
        unsigned     rc;
        size_t       seen;
        unsigned     rejected;
    } cases[] = {
        { "good", RECORD, 16, 0 },
        { "damaged", ORDER, 16, 1 },
        { "for another name", ORDER, 16, 1 },
        { "cut at 20", ORDER, 9, 1 },
        { "cut at 5", ORDER, 0, 1 },
        { "empty", ORDER, 0, 1 },
        { "too large", ORDER, 16, 1 },
        { "another key", FOREIGN, 16, 0 },
        { "later version", FOREIGN, 16, 0 },
        { "not a string", DOWN, 0, 0 },
        { "an error", DOWN, 0, 0 },
        { "no answer", DOWN, 0, 0 },
        { "no memory", DOWN, 16, 0 },
        { "short later version", FOREIGN, 0, 0 }
    };

    other = conf.keys;
    memset(&other.key[0], 0x42, sizeof(other.key[0]));

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        start();
        want = cases[i].rc;

        good = record_of(i == 2 ? "example.org" : NAME, NOW,
                         i == 7 ? &other : &conf.keys);
        r = *good;

        switch (i) {
        case 1:
            r.data[r.len - 1] ^= 1;
            break;
        case 3:
            r.len = 20;
            break;
        case 4:
            r.len = 5;
            break;
        case 5:
            r.len = 0;
            break;
        case 6:
            memcpy(big, r.data, r.len);
            r.data = big;
            r.len = sizeof(big);
            break;
        case 8:
            r.data[2] = '2';
            break;
        case 13:
            r.data[2] = '2';
            r.len = 3;
            break;
        }

        claim();
        answer_claim(1, 0);

        switch (i) {
        case 9:
            answer_int(1);
            break;
        case 10:
            answer_error("NOPERM no");
            break;
        case 11:
            answer_none();
            break;
        case 12:
            fail_alloc = 1;
            /* fall through */
        default:
            answer_str(&r);
        }

        CHECK(calls == 0, "%s: early", cases[i].what);
        answer_text("2");

        REQUIRE(calls == 1 && result == want, "%s: result %u", cases[i].what,
                result);
        CHECK(job->seen.len == cases[i].seen
              && memcmp(job->seen.data, r.data + 11, job->seen.len) == 0,
              "%s: %u bytes seen", cases[i].what, (unsigned) job->seen.len);
        CHECK(count("was rejected") == cases[i].rejected, "%s: log \"%s\"",
              cases[i].what, logged);

        if (want == ORDER || want == RECORD) {
            CHECK(ngx_autocert_shared_held(sh), "%s: not held", cases[i].what);
            TRACE("cgf");

        } else {
            /* the claim went back, and the job is over */
            CHECK(!ngx_autocert_shared_held(sh), "%s: held", cases[i].what);
            TRACE("cgfe");
            CHECK(last_is(5, "0"), "%s: not a release", cases[i].what);
            free_job();
        }
        stop();
    }
}


static void
test_fails(void)
{
    unsigned    i;
    ngx_str_t  *r;

    static const struct {
        const char  *text;
        unsigned     want;
    } cases[] = {
        { "0", 0 }, { "7", 7 }, { "9999", 9999 }, { "10000", 9999 },
        { "-1", 0 }, { "", 0 }, { "many", 0 },
        { "99999999999999999999999", 0 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        start();
        claim();
        answer_claim(1, 0);
        answer_nil();
        answer_text(cases[i].text);
        CHECK(result == ORDER && job->fails == cases[i].want,
              "\"%s\": result %u fails %u", cases[i].text, result,
              (unsigned) job->fails);
        stop();
    }

    /* no count, no order; the record was open already */
    for (i = 0; i < 3; i++) {
        start();
        r = record_of(NAME, NOW, &conf.keys);
        claim();
        answer_claim(1, 0);
        answer_str(r);
        if (i == 0) {
            answer_none();
        } else if (i == 1) {
            answer_error("NOPERM no");
        } else {
            answer_int(3);
        }
        CHECK(result == DOWN && job->rec.key.len == 0, "case %u: result %u", i,
              result);
        TRACE("cgfe");
        stop();
    }
}


static void
test_busy(void)
{
    unsigned                 i;
    ngx_str_t               *r;
    ngx_autocert_kv_reply_t  reply;

    static const struct {
        int64_t     left;
        ngx_msec_t  wait;
    } cases[] = {
        { 1234, 1234 }, { 0, 0 }, { -5, 0 },
        { 86400000, 86400000 }, { (int64_t) 1 << 40, NGX_MAX_INT32_VALUE }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        start();
        r = record_of(NAME, NOW, &conf.keys);
        claim();
        answer_claim(0, cases[i].left);
        answer_str(r);
        answer_text("1");
        REQUIRE(result == BUSY && job->wait == cases[i].wait, "result %u wait %lu",
                result, (unsigned long) job->wait);
        CHECK(job->rec.key.len == 0, "record was opened");
        CHECK(!ngx_autocert_shared_held(sh) && next_timer() == NULL, "held");
        TRACE("cgf");       /* the claim of the other host is not touched */
        free_job();
        stop();
        CHECK(nreqs == 3, "request at the end");
    }

    /* answers that say nothing: the claim may be ours, so end it */
    for (i = 0; i < 6; i++) {
        start();
        claim();
        memset(&reply, 0, sizeof(reply));
        reply.value.type = NGX_AUTOCERT_KV_ARRAY;
        reply.nelts = 2;
        reply.elts[0].type = NGX_AUTOCERT_KV_INTEGER;
        reply.elts[0].num = 1;
        reply.elts[1].type = NGX_AUTOCERT_KV_INTEGER;

        switch (i) {
        case 0:
            reply.nelts = 1;
            break;
        case 1:
            reply.elts[0].type = NGX_AUTOCERT_KV_STATUS;
            break;
        case 2:
            reply.elts[1].type = NGX_AUTOCERT_KV_BULK;
            break;
        case 3:
            reply.value.nil = 1;
            break;
        case 4:
            reply.elts[0].num = 2;
            break;
        default:
            reply.value.type = NGX_AUTOCERT_KV_INTEGER;
        }

        answer(NGX_OK, &reply);
        answer_nil();
        answer_nil();
        CHECK(result == DOWN, "case %u: result %u", i, result);
        TRACE("cgfe");
        stop();
    }
}


static void
test_down(void)
{
    unsigned  i;

    start();
    is_down = 1;
    CHECK(ngx_autocert_shared_down(sh), "not down");
    REQUIRE(ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_DECLINED,
            "claim while down");
    free_job();
    new_job();
    is_down = 0;
    CHECK(!ngx_autocert_shared_down(sh), "still down");

    fail_request = 1;
    CHECK(ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_ERROR,
          "claim that cannot be sent");

    for (i = 1; i <= 2; i++) {
        fail_alloc = i;
        CHECK(ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_ERROR,
              "claim without memory");
    }
    fail_alloc = 0;
    TRACE("");
    CHECK(calls == 0, "handler ran");

    /* The answer is lost. The claim may be ours, and the next one takes it. */
    claim();
    answer_none();
    answer_none();
    is_down = 1;
    answer_none();
    CHECK(calls == 1 && result == DOWN, "result %u", result);
    is_down = 0;
    TRACE("cgf");
    claim();
    TRACE("cgfcgf");
    CHECK(strncmp((char *) ARG(0, 4).data, (char *) ARG(3, 4).data, 32) == 0
          && strcmp((char *) ARG(0, 4).data + 32,
                    (char *) ARG(3, 4).data + 32) < 0,
          "not a later claim of the same session");
    answer_claim(1, 0);
    answer_nil();
    answer_nil();
    CHECK(calls == 2 && result == ORDER, "result %u", result);
    stop();

    /* only a part of the requests could be sent */
    for (i = 2; i <= 3; i++) {
        start();
        fail_request = i;
        claim();
        CHECK(calls == 0, "handler ran inside");
        answer_claim(1, 0);
        if (i == 3) {
            answer_nil();
        }
        CHECK(calls == 1 && result == DOWN, "request %u: result %u", i, result);
        CHECK(!ngx_autocert_shared_held(sh), "held");
        TRACE(i == 2 ? "ce" : "cge");
        stop();
    }
}


static void
test_busy_after_enqueue_failure(void)
{
    unsigned  i, unavailable;

    for (i = 2; i <= 3; i++) {
        for (unavailable = 0; unavailable <= 1; unavailable++) {
            start();
            fail_request = i;
            claim();
            CHECK(calls == 0, "claim handler ran inside enqueue");
            if (unavailable) {
                answer_none();
            } else {
                answer_claim(0, 1234);
            }
            if (i == 3) {
                answer_none();
            }
            CHECK(calls == 1 && result == (unavailable ? DOWN : BUSY),
                  "request %u: result %u without claim %u", i, result,
                  unavailable);
            CHECK(job->wait == (unavailable ? 0u : 1234u),
                  "request %u: wait %lu", i, (unsigned long) job->wait);
            CHECK(!ngx_autocert_shared_held(sh) && next_timer() == NULL,
                  "request %u: claim held", i);
            if (unavailable) {
                TRACE(i == 2 ? "ce" : "cge");
            } else {
                TRACE(i == 2 ? "c" : "cg");
            }
            stop();
        }
    }
}


static void
test_create(void)
{
    unsigned  i;

    start();
    stop();
    TRACE("");

    fail_create = 1;
    CHECK(ngx_autocert_shared_create(&cycle, &conf, (ngx_resolver_t *) &cycle,
                                     WINDOW, 1)
          == NULL, "session without a client");
    fail_create = 0;

    for (i = 1; i <= 4; i++) {
        fail_alloc = i;
        CHECK(ngx_autocert_shared_create(&cycle, &conf,
                                         (ngx_resolver_t *) &cycle, WINDOW,
                                         1)
              == NULL, "session without memory");
    }
    fail_alloc = 0;

    i = conf.keys.n;
    conf.keys.n = 0;
    CHECK(ngx_autocert_shared_create(&cycle, &conf, (ngx_resolver_t *) &cycle,
                                     WINDOW, 1)
          == NULL, "session without a key");
    conf.keys.n = i;

    CHECK(pools == 0 && kv_live == 0, "something left");
    ngx_autocert_shared_destroy(NULL);
}


static void
test_extend(void)
{
    /* the time counts from the sending, not from the answer */
    start();
    claim();
    pass(4 * SECOND);
    answer_claim(1, 0);
    answer_nil();
    answer_nil();
    pass(20 * SECOND);
    TRACE("cgfx");
    CHECK(last_is(4, (char *) ARG(0, 4).data) && last_is(5, "90000")
          && strcmp((char *) ARG(3, 3).data,
                    (char *) ARG(0, 3).data)
             == 0, "arguments of the renewal");

    pass(20 * SECOND);
    TRACE("cgfx");                  /* one at a time */
    answer_none();
    pass(20 * SECOND);
    TRACE("cgfxx");                 /* and again after a failure */
    answer_error("LOADING wait");
    pass(11 * SECOND - 1);
    CHECK(ngx_autocert_shared_held(sh), "lost too early");
    pass(1);
    CHECK(!ngx_autocert_shared_held(sh), "held after 75 s");

    /* the store was only away: the claim was ours all the time */
    pass(9 * SECOND);
    TRACE("cgfxxx");
    pass(4 * SECOND);
    answer_int(1);
    CHECK(ngx_autocert_shared_held(sh), "not held after a renewal");
    pass(71 * SECOND - 1);
    CHECK(ngx_autocert_shared_held(sh), "lost too early");
    pass(1);
    CHECK(!ngx_autocert_shared_held(sh), "held after 75 s");
    stop();

    /* taken by another host: hands off */
    start();
    claimed(NULL);
    pass(20 * SECOND);
    answer_int(0);
    CHECK(!ngx_autocert_shared_held(sh) && next_timer() == NULL, "not lost");
    ngx_autocert_shared_hold(sh, 60 * SECOND, 1);
    TRACE("cgfx");
    free_job();
    new_job();
    calls = 0;
    claim();
    answer_claim(1, 0);
    answer_nil();
    answer_nil();
    CHECK(ngx_autocert_shared_held(sh), "the next claim is not held");
    stop();

    /* an answer about the last claim says nothing about this one */
    start();
    claimed(NULL);
    pass(20 * SECOND);
    ngx_autocert_shared_release(sh);
    free_job();
    new_job();
    calls = 0;
    claim();
    TRACE("cgfxecgf");
    answer_int(0);
    answer_int(1);
    answer_claim(1, 0);
    answer_nil();
    answer_nil();
    CHECK(calls == 1 && ngx_autocert_shared_held(sh), "lost by an old answer");
    stop();
}


static void
test_hold(void)
{
    unsigned  i;

    static const struct {
        ngx_msec_t   ms;
        unsigned     fails;
        const char  *count, *count_ttl, *hold;
    } cases[] = {
        { 60 * SECOND, 1, "1", "7200000", "60000" },
        { 3600 * SECOND, 9, "9", "7200000", "3600000" },
        { DAY * SECOND, 20000, "9999", "90000000", "86400000" },
        { 0, 2, "2", "7200000", "0" }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        start();
        claimed(NULL);
        ngx_autocert_shared_hold(sh, cases[i].ms, cases[i].fails);
        free_job();
        TRACE("cgfh");
        CHECK(last_is(2, "2")
              && ngx_strncmp(ARG(3, 3).data, "autocert:v1:claim:", 18) == 0
              && ngx_strncmp(ARG(3, 4).data, "autocert:v1:fails:", 18) == 0
              && ngx_strcmp(ARG(3, 5).data, ARG(0, 4).data) == 0
              && last_is(6, cases[i].hold) && last_is(7, cases[i].count)
              && last_is(8, cases[i].count_ttl), "case %u: hold arguments", i);
        CHECK(!ngx_autocert_shared_held(sh), "held");
        answer_int(i % 2);          /* ownership may have changed */
        stop();
        CHECK(nreqs == 4, "release after a hold");
    }
}


static ngx_int_t
publish_chain(ngx_str_t *pem, time_t not_before, time_t not_after)
{
    ngx_autocert_seal_header_t  dates;

    memset(&dates, 0, sizeof(dates));
    dates.not_before = not_before;
    dates.not_after = not_after;

    return ngx_autocert_shared_publish(sh, job, &key_pem, pem, &dates);
}


static void
publish_from(time_t not_before, ngx_int_t want)
{
    ngx_int_t  rc;

    rc = publish_chain(&chain, not_before, not_before + 90 * DAY);
    REQUIRE(rc == want, "publish: %d", (int) rc);
    free_job();             /* the order ends at once */
}


static void
publish(ngx_int_t want)
{
    publish_from(NOW, want);
}


static void
test_publish(void)
{
    char                         ttl[32];
    ngx_str_t                   *old;
    ngx_pool_t                  *pool;
    ngx_autocert_seal_record_t   rec;

    start();
    old = record_of(NAME, NOW - 60 * DAY, &conf.keys);
    claimed(old);
    CHECK(result == RECORD, "result %u", result);
    publish(NGX_OK);
    TRACE("cgfp");

    CHECK(reqs[3].argc == 9 && last_is(7, "1")
          && strcmp((char *) ARG(3, 3).data,
                    (char *) ARG(1, 1).data)
             == 0
          && ARG(3, 4).len == 16
          && memcmp(ARG(3, 4).data, old->data + 11, 16) == 0
          && ARG(3, 8).len == 11
          && memcmp(ARG(3, 8).data, old->data, 11) == 0,
          "arguments of the publish");
    snprintf(ttl, sizeof(ttl), "%lld",
             (long long) (NOW + 91 * DAY - ngx_time()) * 1000);
    CHECK(last_is(6, ttl), "lives %s", ARG(3, 6).data);

    pool = ngx_create_pool(1024, &test_log);
    CHECK(ngx_autocert_seal_open(pool, &conf.keys, NGX_AUTOCERT_SEAL_CERT,
                                 &ARG(3, 3), &name, &ARG(3, 5),
                                 &rec)
          == NGX_AUTOCERT_SEAL_OK, "record does not open");
    CHECK(rec.header.not_before == NOW
          && rec.header.not_after == NOW + 90 * DAY
          && rec.key.len == key_pem.len && rec.chain.len == chain.len
          && memcmp(rec.key.data, SECRET, key_pem.len) == 0
          && memcmp(rec.chain.data, CHAIN, chain.len) == 0, "wrong record");
    ngx_autocert_seal_wipe(&rec);
    ngx_destroy_pool(pool);

    /* the claim stays until the store has answered */
    new_job();
    CHECK(ngx_autocert_shared_publishing(sh)
          && ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_BUSY,
          "claim while publishing");
    ngx_autocert_shared_release(sh);
    pass(20 * SECOND);
    TRACE("cgfpx");
    answer_int(1);
    TRACE("cgfpxd");
    CHECK(count("published to the shared store") == 1, "log \"%s\"", logged);
    answer_int(1);
    answer_int(1);
    CHECK(calls == 1, "handler ran again");
    CHECK(!ngx_autocert_shared_publishing(sh)
          && ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_OK,
          "no claim after publishing");
    CHECK(!ngx_autocert_shared_publishing(sh), "a claim is no publish");
    stop();
}


static void
test_observed_record(void)
{
    start();
    claimed(record_of(NAME, NOW + 1, &conf.keys));
    CHECK(result == RECORD, "an observed certificate");
    ngx_autocert_seal_wipe(&job->rec);  /* the driver has consumed the PEM */
    publish(NGX_OK);
    TRACE("cgfd");
    CHECK(count("has a newer certificate") == 1
          && !ngx_autocert_shared_publishing(sh), "newer record was replaced");
    answer_int(1);
    stop();

    start();
    claimed(record_of(NAME, NOW + 1, &conf.keys));
    CHECK(result == RECORD, "an observed certificate");
    ngx_autocert_seal_wipe(&job->rec);
    job->seen_usable = 0;           /* the driver rejected the certificate */
    publish(NGX_OK);
    TRACE("cgfp");
    CHECK(ARG(3, 4).len == NGX_AUTOCERT_SEAL_GENERATION_LEN,
          "replacement lost the generation check");
    answer_int(1);
    TRACE("cgfpd");
    answer_int(1);
    stop();

    /* it was due, and the CA gave its replacement an earlier start */
    start();
    claimed(record_until(NAME, NOW - DAY, NOW + HOUR, &conf.keys));
    CHECK(result == RECORD, "an observed certificate");
    ngx_autocert_seal_wipe(&job->rec);
    publish_from(NOW - 2 * DAY, NGX_OK);
    TRACE("cgfp");
    CHECK(ARG(3, 4).len == NGX_AUTOCERT_SEAL_GENERATION_LEN
          && count("has a newer certificate") == 0,
          "the record that is due stays: \"%s\"", logged);
    answer_int(1);
    TRACE("cgfpd");
    answer_int(1);
    stop();
}


/*
 * A request from a connection that dropped can reach the store after the next
 * claim of the name. The scripts compare the owner, so no request of the first
 * claim may carry the owner of the second one.
 */
static void
test_delayed_end(void)
{
    unsigned     i, late, owner;
    const char  *sent[] = { "cgfecgf", "cgfhcgf", "cgfpdcgf", "cgfxecgf" };

    for (i = 0; i < sizeof(sent) / sizeof(sent[0]); i++) {
        start();
        claimed(NULL);
        late = 3;
        owner = 4;

        if (i == 1) {
            ngx_autocert_shared_hold(sh, 5000, 1);
            owner = 5;

        } else if (i == 2) {
            publish(NGX_OK);
            answer_int(1);
            free_job();
            new_job();
            late = 4;
            owner = 5;

        } else {
            if (i == 3) {
                pass(20 * SECOND);
            }
            ngx_autocert_shared_release(sh);
        }

        while (answered < nreqs) {
            answer_none();          /* the connection is gone */
        }

        claim();
        TRACE(sent[i]);
        CHECK(strcmp((char *) ARG(late, 3).data,
                     (char *) ARG(0, 3).data) == 0
              && strcmp((char *) ARG(late, owner).data, (char *) ARG(0, 4).data)
                 == 0, "case %u: not a request of the first claim", i);
        CHECK(strcmp((char *) ARG(nreqs - 3, 3).data, (char *) ARG(0, 3).data)
              == 0, "case %u: the second claim is of another name", i);
        CHECK(strcmp((char *) ARG(nreqs - 3, 4).data,
                     (char *) ARG(late, owner).data) != 0,
              "case %u: a late request of the first claim hits the second", i);
        stop();
    }
}


/* Whether request i names the claim of request 0, and its token there. */
static int
ends_claim(unsigned i, ngx_uint_t token)
{
    return reqs[i].argc == 6
           && strcmp((char *) ARG(i, 3).data, (char *) ARG(0, 3).data) == 0
           && strcmp((char *) ARG(i, token).data, (char *) ARG(0, 4).data) == 0;
}


/* Only a certificate in the store ends the row of failures. */
static void
test_failure_count(void)
{
    /* published: claim and count go in one request, under our token */
    start();
    claim();
    answer_claim(1, 0);
    answer_nil();
    answer_text("3");
    CHECK(result == ORDER && job->fails == 3, "fails %u",
          (unsigned) job->fails);
    publish(NGX_OK);
    answer_int(1);
    REQUIRE(nreqs == 5, "end of a publish: \"%s\"", trace());
    CHECK(last_is(2, "2") && last_is(4, (char *) ARG(2, 1).data)
          && ends_claim(4, 5), "the count stays after a publish: \"%s\"",
          trace());
    answer_int(0);                  /* another host has it by now */
    CHECK(nreqs == 5 && !ngx_autocert_shared_publishing(sh),
          "a second try to clear the count");
    stop();

    /* cancelled: no certificate, so the end names the claim only */
    start();
    claimed(NULL);
    ngx_autocert_shared_release(sh);
    TRACE("cgfe");
    CHECK(last_is(2, "1") && last_is(5, "0") && ends_claim(3, 4),
          "a cancel touches the count");
    stop();

    /* lost while the record is on its way: claim and count are of others */
    start();
    claimed(NULL);
    publish(NGX_OK);
    pass(20 * SECOND);
    TRACE("cgfpx");
    answer_none();                  /* the publish waits for the next tick */
    answer_int(0);
    TRACE("cgfpx");
    CHECK(!ngx_autocert_shared_publishing(sh), "publishes without a claim");
    stop();
    TRACE("cgfpx");
}


/* A value of another type is damage; any other error is no answer. */
static void
test_other_type(void)
{
    static const struct {
        const char  *error;
        ngx_int_t    result;
    } cases[] = {
        { "WRONGTYPE no string", ORDER },
        { "WRONGTYPES no string", NGX_AUTOCERT_SHARED_DOWN },
        { "NOPERM no permission", NGX_AUTOCERT_SHARED_DOWN },
    };
    unsigned  i;

    for (i = 0; i < 3; i++) {
        start();
        claim();
        answer_claim(1, 0);
        answer_error(cases[i].error);
        answer_nil();
        CHECK(calls == 1 && (ngx_int_t) result == cases[i].result,
              "\"%s\" gave %u", cases[i].error, result);
        stop();
    }

    /* it turns up where the record was to go: again, over it */
    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_int(0);
    TRACE("cgfpg");
    answer_error("WRONGTYPE no string");
    TRACE("cgfpgp");
    CHECK(reqs[5].argc == 9 && last_is(7, "1") && ARG(5, 8).len == 0
          && ARG(5, 4).len == 0, "not bound to an empty value");
    answer_int(1);
    TRACE("cgfpgpd");
    stop();
}


static void
test_conflict(void)
{
    unsigned    i;
    u_char      ours[16];
    ngx_str_t   mine, *r;

    static ngx_autocert_seal_keys_t  other;

    /* ours is newer: again, over the record that is there now */
    start();
    claimed(NULL);
    publish(NGX_OK);
    CHECK(reqs[3].argc == 9 && ARG(3, 4).len == 0 && last_is(7, "0")
          && last_is(8, ""),
          "missing record binds absent, not a present empty generation");
    answer_int(0);
    TRACE("cgfpg");
    r = record_of(NAME, NOW - DAY, &conf.keys);
    answer_str(r);
    TRACE("cgfpgp");
    CHECK(reqs[5].argc == 9 && last_is(7, "1")
          && ARG(5, 8).len == 11
          && memcmp(ARG(5, 8).data, r->data, 11) == 0
          && ARG(5, 4).len == 16
          && memcmp(ARG(5, 4).data, r->data + 11, 16) == 0
          && ARG(5, 5).len == ARG(3, 5).len
          && memcmp(ARG(5, 5).data, ARG(3, 5).data,
                    ARG(3, 5).len)
             == 0, "second publish");
    answer_int(1);
    TRACE("cgfpgpd");
    CHECK(count("published to the shared store") == 1, "log \"%s\"", logged);
    stop();

    /* three times is enough */
    start();
    claimed(NULL);
    publish(NGX_OK);
    for (i = 0; i < 2; i++) {
        answer_int(0);
        answer_str(record_of(NAME, NOW - DAY + (time_t) i, &conf.keys));
    }
    answer_int(0);
    TRACE("cgfpgpgpe");
    CHECK(count("keeps changing") == 1, "log \"%s\"", logged);
    stop();

    /* theirs is newer */
    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_int(0);
    answer_str(record_of(NAME, NOW + 1, &conf.keys));
    TRACE("cgfpgd");
    CHECK(count("has a newer certificate") == 1, "log \"%s\"", logged);
    stop();

    /* theirs starts later, but is due */
    start();
    claimed(NULL);
    publish_from(NOW - 2 * DAY, NGX_OK);
    answer_int(0);
    answer_str(record_until(NAME, NOW - DAY, NOW + HOUR, &conf.keys));
    TRACE("cgfpgp");
    CHECK(count("has a newer certificate") == 0, "log \"%s\"", logged);
    answer_int(1);
    TRACE("cgfpgpd");
    stop();

    /* gone, or bad */
    for (i = 0; i < 4; i++) {
        start();
        claimed(NULL);
        publish(NGX_OK);
        answer_int(0);
        if (i == 0) {
            answer_nil();
        } else if (i == 1) {
            answer_text("AC1 this is not a record");
        } else {
            answer_text(i == 2 ? "AC1" : "");
        }
        TRACE("cgfpgp");
        CHECK(ARG(5, 4).len == (i == 1 ? 13 : 0), "seen %u",
              (unsigned) ARG(5, 4).len);
        CHECK(reqs[5].argc == 9 && last_is(7, i == 0 ? "0" : "1"),
              "reread binds actual presence, including empty and short bad");
        CHECK(last_is(8, i == 0 || i == 3 ? ""
                        : i == 2 ? "AC1" : "AC1 this is"),
              "reread binds its format/key prefix too");
        stop();
    }

    /* of another key: leave it alone */
    other = conf.keys;
    memset(&other.key[0], 0x42, sizeof(other.key[0]));
    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_int(0);
    answer_str(record_of(NAME, NOW - DAY, &other));
    TRACE("cgfpge");
    CHECK(count("of another key") == 1, "log \"%s\"", logged);
    stop();

    /* A short future version after a nil observation is protected too. */
    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_int(0);
    answer_text("AC2");
    TRACE("cgfpge");
    CHECK(!ngx_autocert_shared_publishing(sh)
          && !ngx_autocert_shared_held(sh)
          && count("of another key") == 1 && count("was rejected") == 0,
          "short foreign record ends publication and releases only our claim");
    stop();

    /* A short or empty damaged value was actually observed, not absent. */
    for (i = 0; i < 2; i++) {
        start();
        mine.data = (u_char *) (i == 0 ? "AC1" : "");
        mine.len = i == 0 ? 3 : 0;
        claimed(&mine);
        publish(NGX_OK);
        CHECK(reqs[3].argc == 9 && last_is(7, "1")
              && last_is(8, i == 0 ? "AC1" : "")
              && ARG(3, 4).len == 0,
              "initial observed short/empty record keeps presence and prefix");
        free_job();
        answer_int(1);
        TRACE("cgfpd");
        stop();
    }

    /* the record had arrived, only the answer was lost */
    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_none();
    TRACE("cgfp");
    CHECK(ngx_autocert_shared_held(sh), "claim given up");
    pass(20 * SECOND);
    TRACE("cgfpxp");
    CHECK(reqs[5].argc == 9 && last_is(7, "0") && last_is(8, ""),
          "lost-reply retry owns the original nil observation");
    answer_int(1);
    answer_int(0);
    mine = ARG(3, 5);
    REQUIRE(mine.len >= 11 + 16, "a record of %zu bytes", mine.len);
    memcpy(ours, mine.data + 11, 16);
    answer_str(&mine);
    TRACE("cgfpxpgd");
    CHECK(count("published to the shared store") == 1
          && count("newer") == 0, "log \"%s\"", logged);
    stop();
}


static void
test_publish_fails(void)
{
    char        ttl[32];
    time_t      end;
    unsigned    i;
    ngx_int_t   rc;
    ngx_str_t   large;

    /* The store is full: it renews the claim and refuses the record. */
    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_error("OOM command not allowed");
    for (i = 0; i < 3; i++) {
        CHECK(ngx_autocert_shared_held(sh), "gave up after %u", i + 1);
        pass(20 * SECOND);
        snprintf(ttl, sizeof(ttl), "%lld",
                 (long long) (NOW + 91 * DAY - ngx_time()) * 1000);
        CHECK(last_is(6, ttl), "retry lives %s", ARG(nreqs - 1, 6).data);
        answer_int(1);
        answer_error("OOM command not allowed");
    }
    TRACE("cgfpxpxpxp");            /* no release: it may have arrived */
    CHECK(!ngx_autocert_shared_held(sh) && next_timer() == NULL, "held");
    CHECK(count("could not be published") == 1 && count("\"OOM\"") == 1,
          "log \"%s\"", logged);
    new_job();
    CHECK(ngx_autocert_shared_claim(sh, job, &ca, 0, &name) == NGX_OK,
          "the session is stuck");
    stop();

    /* An unanswered publish is no longer retried at its retention deadline. */
    start();
    claimed(NULL);
    end = ngx_time() - DAY + 20;
    rc = publish_chain(&chain, end - DAY, end);
    REQUIRE(rc == NGX_OK, "publish before retention deadline: %d", (int) rc);
    free_job();
    CHECK(last_is(6, "20000"), "initial retention");
    answer_none();
    pass(20 * SECOND);
    TRACE("cgfpx");
    answer_int(1);
    CHECK(!ngx_autocert_shared_publishing(sh) && !ngx_autocert_shared_held(sh)
          && next_timer() == NULL, "publish continued past its retention");
    stop();

    /* the step that failed is the one that is repeated */
    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_int(0);
    answer_none();
    pass(20 * SECOND);
    TRACE("cgfpgxg");
    answer_int(1);
    fail_alloc = 1;
    answer_nil();
    pass(20 * SECOND);
    TRACE("cgfpgxgxg");
    stop();

    /* the store is away for longer than the claim lives */
    start();
    claimed(NULL);
    is_down = 1;
    publish(NGX_OK);
    pass(20 * SECOND);
    pass(20 * SECOND);
    CHECK(ngx_autocert_shared_held(sh), "gave up early");
    pass(35 * SECOND);
    CHECK(!ngx_autocert_shared_held(sh) && next_timer() == NULL, "held");
    CHECK(count("could not be published") == 1, "log \"%s\"", logged);
    is_down = 0;
    TRACE("cgf");
    stop();

    /* the claim goes while the publish waits for the next tick */
    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_none();
    is_down = 1;
    pass(20 * SECOND);
    is_down = 0;
    pass(20 * SECOND);
    TRACE("cgfpxp");
    answer_int(0);
    TRACE("cgfpxp");
    CHECK(count("could not be published") == 0, "log \"%s\"", logged);
    answer_none();
    CHECK(count("could not be published") == 1, "log \"%s\"", logged);
    stop();

    /* lost after finalize: the certificate is there, so publish it */
    start();
    claimed(NULL);
    pass(20 * SECOND);
    answer_int(0);
    publish(NGX_OK);
    TRACE("cgfxp");
    answer_int(1);
    TRACE("cgfxp");
    CHECK(count("published to the shared store") == 1, "log \"%s\"", logged);
    stop();

    /* cannot be sealed */
    large.len = 128 * 1024;
    large.data = calloc(1, large.len);
    if (large.data == NULL) {
        abort();
    }

    start();
    claimed(NULL);
    rc = publish_chain(&large, NOW, NOW + 90 * DAY);
    CHECK(rc == NGX_DECLINED, "too large: %d", (int) rc);
    TRACE("cgfe");
    CHECK(publish_chain(&chain, NOW, NOW + 90 * DAY) == NGX_ERROR, "publish without a claim");
    TRACE("cgfe");
    stop();
    free(large.data);

    start();
    claimed(NULL);
    rc = publish_chain(&chain, NOW - 90 * DAY, NOW - DAY);
    CHECK(rc == NGX_ERROR, "ended: %d", (int) rc);
    TRACE("cgfe");
    stop();

    for (i = 1; i <= 7; i++) {
        start();
        claimed(record_of(NAME, NOW - DAY, &conf.keys));
        fail_alloc = i;
        publish(NGX_ERROR);
        TRACE("cgfe");
        stop();
    }
}


/* The end of the worker, in every state. */
static void
test_destroy(void)
{
    /* no answer yet, so the claim may be ours */
    start();
    claim();
    stop();
    TRACE("cgfe");
    CHECK(last_is(5, "0") && calls == 0 && aborted == 4, "%u aborted", aborted);

    start();
    claim();
    answer_claim(1, 0);
    answer_str(record_of(NAME, NOW, &conf.keys));
    stop();                         /* wipes the open record */
    TRACE("cgfe");
    CHECK(calls == 0, "handler ran");

    start();
    claimed(record_of(NAME, NOW, &conf.keys));
    pass(20 * SECOND);
    stop();
    TRACE("cgfxe");

    start();
    claimed(NULL);
    pass(20 * SECOND);
    answer_int(0);
    stop();
    TRACE("cgfx");

    /* another host would order at once if the record did not arrive */
    start();
    claimed(NULL);
    publish(NGX_OK);
    stop();
    TRACE("cgfp");

    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_none();
    stop();
    TRACE("cgfp");

    start();
    claimed(NULL);
    publish(NGX_OK);
    answer_int(0);
    stop();
    TRACE("cgfpg");

    start();
    claimed(NULL);
    ngx_autocert_shared_release(sh);
    stop();
    TRACE("cgfe");

    start();
    claimed(NULL);
    ngx_autocert_shared_hold(sh, SECOND, 1);
    stop();
    TRACE("cgfh");

    /* from inside the handler */
    start();
    destroy_in_handler = 1;
    claimed(NULL);
    CHECK(result == ORDER, "result %u", result);
    stop();
    TRACE("cgfe");
}


static void
test_error_log(void)
{
    unsigned  i;
    char      text[32];

    start();
    claimed(NULL);
    for (i = 0; i < 3; i++) {
        pass(20 * SECOND);
        answer_error("NOPERM hunter2");
    }
    CHECK(count("\"NOPERM\"") == 1 && count("hunter2") == 0, "log \"%s\"",
          logged);
    pass(3600 * SECOND);
    answer_error("NOPERM hunter2");
    CHECK(count("\"NOPERM\"") == 2, "log \"%s\"", logged);

    /* a server that makes up codes cannot fill the log */
    for (i = 0; i < 20; i++) {
        snprintf(text, sizeof(text), "CODE%c no", (char) ('A' + i));
        pass(20 * SECOND);
        answer_error(text);
    }
    CHECK(count("answered with error") == 9, "%u lines",
          count("answered with error"));
    stop();
}


static void
test_log_capacity(void)
{
    char  text[sizeof(logged) + 1];

    logged[0] = '\0';
    ngx_log_error(NGX_LOG_INFO, &test_log, 0, "first");
    CHECK(strcmp(logged, "first\n") == 0, "short log line was changed");

    memset(text, 'x', sizeof(text) - 1);
    text[sizeof(text) - 1] = '\0';
        ngx_log_error(NGX_LOG_INFO, &test_log, 0, "%s", text);
    REQUIRE(memchr(logged, '\0', sizeof(logged)) == logged + sizeof(logged) - 1,
            "full log is not terminated within the buffer");
    CHECK(logged[sizeof(logged) - 2] == '\n', "full log lacks its final newline");
    CHECK(memcmp(logged, "first\n", sizeof("first\n") - 1) == 0,
          "full log did not preserve the first line");

    memcpy(text, logged, sizeof(logged));
    ngx_log_error(NGX_LOG_INFO, &test_log, 0, "ignored");
    CHECK(memcmp(text, logged, sizeof(logged)) == 0, "full log changed");
}


typedef struct {
    unsigned   calls;
    ngx_int_t  rc;
    unsigned   destroy;
} add_result_t;


typedef struct {
    unsigned    calls;
    unsigned    destroy;
    ngx_uint_t  n;
    ngx_uint_t  challenge[ANSWERS_MAX];
    time_t      expires[ANSWERS_MAX];
    char        names[ANSWERS_MAX][254];
    char        keyauth[ANSWERS_MAX][174];
} watch_result_t;


static void
add_done(void *data, ngx_int_t rc)
{
    add_result_t  *result = data;

    result->calls++;
    result->rc = rc;
    if (result->destroy) {
        ngx_autocert_shared_destroy(sh);
        sh = NULL;
    }
}


static void
watch_done(void *data, ngx_uint_t n, ngx_autocert_shared_answer_t *answers)
{
    watch_result_t  *seen = data;
    ngx_uint_t       i;

    seen->calls++;
    seen->n = n;
    CHECK(n <= ANSWERS_MAX, "watch returned %lu answers", (unsigned long) n);
    if (seen->destroy) {
        ngx_autocert_shared_destroy(sh);
        sh = NULL;
    }

    for (i = 0; i < n && i < ANSWERS_MAX; i++) {
        CHECK(answers[i].name.len < sizeof(seen->names[i])
              && answers[i].keyauth.len < sizeof(seen->keyauth[i]),
              "watch returned oversized fields");
        /* A length that takes in a NUL would pass the strcmp() checks. */
        CHECK(memchr(answers[i].name.data, '\0', answers[i].name.len) == NULL
              && memchr(answers[i].keyauth.data, '\0',
                        answers[i].keyauth.len) == NULL,
              "watch returned a field with a NUL inside its length");
        snprintf(seen->names[i], sizeof(seen->names[i]), "%.*s",
                 (int) answers[i].name.len, (char *) answers[i].name.data);
        snprintf(seen->keyauth[i], sizeof(seen->keyauth[i]), "%.*s",
                 (int) answers[i].keyauth.len, (char *) answers[i].keyauth.data);
        seen->challenge[i] = answers[i].challenge;
        seen->expires[i] = answers[i].not_after;
    }
}


static ngx_str_t
str(const char *text)
{
    ngx_str_t  value;

    value.data = (u_char *) text;
    value.len = strlen(text);
    return value;
}


static ngx_str_t
challenge_record(ngx_pool_t *pool, const char *store_key, const char *domain,
    const char *keyauth, const char *type, time_t begins, time_t ends,
    ngx_autocert_seal_keys_t *keys)
{
    ngx_str_t                   key, out;
    ngx_autocert_seal_record_t  rec;

    memset(&rec, 0, sizeof(rec));
    rec.name = str(domain);
    rec.key = str(keyauth);
    rec.chain = str(type);
    rec.header.not_before = begins;
    rec.header.not_after = ends;
    key = str(store_key);

    if (ngx_autocert_seal(pool, keys, NGX_AUTOCERT_SEAL_ANSWER, &key, &rec, &out)
        != NGX_AUTOCERT_SEAL_OK)
    {
        printf("FAIL: cannot seal challenge fixture\n");
        exit(1);
    }
    return out;
}


static ngx_int_t
add_challenge(const char *domain, ngx_uint_t type, add_result_t *result,
    ngx_uint_t *id)
{
    ngx_autocert_shared_answer_t  item = { 0 };

    item.name = str(domain);
    item.keyauth = str(OWN_KEYAUTH);
    item.challenge = type;
    return ngx_autocert_shared_answer_add(sh, &item, add_done, result, id);
}


static void
answer_list(ngx_int_t status, ngx_uint_t n, ngx_str_t *records)
{
    ngx_uint_t               i;
    ngx_autocert_kv_reply_t  reply;

    memset(&reply, 0, sizeof(reply));
    reply.value.type = NGX_AUTOCERT_KV_ARRAY;
    if (status >= 0) {
        reply.elts[0].type = NGX_AUTOCERT_KV_INTEGER;
        reply.elts[0].num = status;
        reply.nelts = 1;
    }

    for (i = 0; i < n; i++) {
        reply.elts[reply.nelts].type = NGX_AUTOCERT_KV_BULK;
        reply.elts[reply.nelts++].str = records[i];
    }

    answer(NGX_OK, &reply);
}


static void
test_challenge_lifecycle(void)
{
    ngx_uint_t                    id;
    ngx_str_t                     member, key;
    ngx_pool_t                   *pool;
    ngx_autocert_seal_record_t    rec;
    add_result_t                  added = { 0 };
    watch_result_t                seen = { 0 };

    start();
    ngx_autocert_shared_watch(sh, watch_done, &seen);
    TRACE("r");
    CHECK(last_is(0, "EVAL") && last_is(2, "1") && last_is(3, CHAL_KEY)
          && last_is(4, "64"), "wrong read arguments");
    answer_list(NGX_DECLINED, 0, NULL);
    CHECK(seen.calls == 1 && seen.n == 0, "empty read was not delivered");

    REQUIRE(add_challenge(NAME, ALPN_01, &added, &id) == NGX_OK, "add failed");
    TRACE("ra");
    CHECK(id != 0 && added.calls == 0, "add must return an id before completion");
    CHECK(last_is(0, "EVAL") && last_is(2, "1") && last_is(3, CHAL_KEY)
          && last_is(5, "90000") && last_is(6, "64"), "wrong add arguments");
    member = ARG(1, 4);
    pool = ngx_create_pool(1024, &test_log);
    key = str(CHAL_KEY);
    CHECK(ngx_autocert_seal_open(pool, &conf.keys, NGX_AUTOCERT_SEAL_ANSWER,
                                &key, &name, &member, &rec)
          == NGX_AUTOCERT_SEAL_OK, "add did not seal its challenge member");
    CHECK(rec.header.not_before == (time_t) ngx_time()
          && rec.header.not_after == (time_t) ngx_time() + 600,
          "add did not authenticate the 600-second lifetime");
    CHECK(rec.key.len == strlen(OWN_KEYAUTH)
          && memcmp(rec.key.data, OWN_KEYAUTH, rec.key.len) == 0
          && rec.chain.len == strlen("tls-alpn-01")
          && memcmp(rec.chain.data, "tls-alpn-01", rec.chain.len) == 0,
          "wrong sealed add contents");
    ngx_autocert_seal_wipe(&rec);
    ngx_destroy_pool(pool);

    answer_list(1, 1, &member);
    CHECK(added.calls == 1 && added.rc == NGX_OK, "successful add completion");
    pass(2 * SECOND);
    TRACE("rar");
    answer_list(NGX_DECLINED, 1, &member);
    CHECK(seen.calls == 2 && seen.n == 0, "own member leaked to the watcher");
    ngx_autocert_shared_watch(sh, NULL, NULL);

    pass(17 * SECOND);
    TRACE("rar");
    pass(SECOND);
    TRACE("raru");
    CHECK(last_is(3, CHAL_KEY) && last_is(5, "90000")
          && ARG(3, 4).len == member.len
          && memcmp(ARG(3, 4).data, member.data, member.len) == 0,
          "renewal used a different sealed member");
    answer_int(0);
    pass(20 * SECOND);
    TRACE("raru");
    CHECK(added.calls == 1, "lease lapse repeated the one-shot completion");

    ngx_autocert_shared_answer_remove(sh, id);
    TRACE("raruz");
    CHECK(last_is(1, CHAL_KEY) && ARG(4, 2).len == member.len
          && memcmp(ARG(4, 2).data, member.data, member.len) == 0,
          "remove addressed a different member");
    answer_int(0);
    ngx_autocert_shared_answer_remove(sh, id);
    ngx_autocert_shared_answer_remove(sh, 0);
    stop();
    TRACE("raruz");

    start();
    REQUIRE(add_challenge(NAME, HTTP_01, &added, &id) == NGX_OK, "add failed");
    member = ARG(0, 4);
    pass(3 * SECOND);
    answer_list(1, 1, &member);
    pass(17 * SECOND);
    TRACE("au");
    answer_int(1);
    pass(20 * SECOND);
    TRACE("auu");
    answer_none();
    pass(20 * SECOND);
    TRACE("auuu");
    answer_int(1);
    pass(540 * SECOND);
    TRACE("auuu");
    stop();
    TRACE("auuuz");
}


static void
test_challenge_contention(void)
{
    ngx_uint_t       id;
    ngx_str_t        records[2];
    ngx_pool_t      *pool;
    add_result_t     added = { 0 };
    time_t           now;

    start();
    now = ngx_time();
    pool = ngx_create_pool(1024, &test_log);
    records[0] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "tls-alpn-01", now, now + 600, &conf.keys);
    REQUIRE(add_challenge(NAME, ALPN_01, &added, &id) == NGX_OK, "add failed");
    records[1] = ARG(0, 4);
    answer_list(1, 2, records);
    CHECK(added.calls == 1 && added.rc == NGX_BUSY,
          "second host wins TLS-ALPN despite the first host's usable answer");
    TRACE("az");
    CHECK(last_is(1, CHAL_KEY) && ARG(1, 2).len == records[1].len
          && memcmp(ARG(1, 2).data, records[1].data, records[1].len) == 0,
          "contention did not withdraw the second host's member");
    ngx_autocert_shared_answer_remove(sh, id);
    TRACE("az");
    answer_int(1);

    REQUIRE(add_challenge(NAME, HTTP_01, &added, &id) == NGX_OK, "HTTP add failed");
    records[1] = ARG(2, 4);
    answer_list(1, 2, records);
    CHECK(added.calls == 2 && added.rc == NGX_OK,
          "TLS-ALPN contention changed HTTP independence");
    ngx_autocert_shared_answer_remove(sh, id);
    answer_int(1);

    records[0] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "http-01", now, now + 600, &conf.keys);
    REQUIRE(add_challenge(NAME, ALPN_01, &added, &id) == NGX_OK, "ALPN add failed");
    records[1] = ARG(4, 4);
    answer_list(1, 2, records);
    CHECK(added.calls == 3 && added.rc == NGX_OK,
          "HTTP answer blocked a same-name TLS-ALPN answer");
    ngx_autocert_shared_answer_remove(sh, id);
    answer_int(1);

    records[0] = challenge_record(pool, CHAL_KEY, "2001:db8::1", PEER_KEYAUTH,
                                  "tls-alpn-01", now, now + 600, &conf.keys);
    REQUIRE(add_challenge("2001:0db8:0:0:0:0:0:1", ALPN_01, &added, &id)
            == NGX_OK, "IPv6 add failed");
    records[1] = ARG(6, 4);
    answer_list(1, 2, records);
    CHECK(added.calls == 4 && added.rc == NGX_BUSY,
          "equivalent IPv6 TLS-ALPN names did not contend");
    answer_int(1);
    ngx_destroy_pool(pool);
    stop();
    TRACE("azazazaz");
}


static void
test_challenge_inputs(void)
{
    char                      domain[32];
    u_char                    oversized[1025] = "AC1";
    ngx_uint_t                i, id;
    ngx_str_t                 records[ANSWERS_MAX + 1];
    ngx_pool_t               *pool;
    ngx_autocert_seal_keys_t  foreign;
    add_result_t              added = { 0 };
    watch_result_t            seen = { 0 };
    time_t                    now;

    start();
    now = ngx_time();
    pool = ngx_create_pool(1024, &test_log);
    foreign = conf.keys;
    foreign.key[0].id[0]++;
    ngx_autocert_shared_watch(sh, watch_done, &seen);
    records[0] = challenge_record(pool, CHAL_KEY, "192.0.2.1", PEER_KEYAUTH,
                                  "http-01", now, now + 1, &conf.keys);
    records[1] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "http-01", now, now + 600, &foreign);
    records[2] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "http-01", now, now + 600, &conf.keys);
    records[2].data[records[2].len - 1] ^= 1;
    records[3] = challenge_record(pool, "different:v1:chal", NAME, PEER_KEYAUTH,
                                  "http-01", now, now + 600, &conf.keys);
    records[4] = *record_of(NAME, now, &conf.keys);
    records[5] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "http-01", now - 600, now, &conf.keys);
    records[6] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "http-01", now - 601, now - 91, &conf.keys);
    records[7] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "http-01", now + 601, now + 1201, &conf.keys);
    records[8] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "http-01", now, now + 601, &conf.keys);
    records[9] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                  "http-01", now + 10, now + 10, &conf.keys);
    records[10] = challenge_record(pool, CHAL_KEY, "*.example.com", PEER_KEYAUTH,
                                   "http-01", now, now + 600, &conf.keys);
    records[11] = challenge_record(pool, CHAL_KEY, "Example.com", PEER_KEYAUTH,
                                   "http-01", now, now + 600, &conf.keys);
    records[12] = challenge_record(pool, CHAL_KEY, "bad..name", PEER_KEYAUTH,
                                   "http-01", now, now + 600, &conf.keys);
    records[13] = challenge_record(pool, CHAL_KEY, NAME, "bad/." THUMBPRINT,
                                   "http-01", now, now + 600, &conf.keys);
    records[14] = challenge_record(pool, CHAL_KEY, NAME, "bad." THUMBPRINT "=",
                                   "http-01", now, now + 600, &conf.keys);
    records[15] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                   "dns-01", now, now + 600, &conf.keys);
    records[16] = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                                   "http-01", now, now + 600, &conf.keys);
    records[16].data[2] = '2';
    records[17].data = oversized;
    records[17].len = sizeof(oversized);
    records[18] = str("random fixture bytes");
    answer_list(NGX_DECLINED, 19, records);
    CHECK(seen.calls == 1 && seen.n == 1 && strcmp(seen.names[0], "192.0.2.1") == 0
          && strcmp(seen.keyauth[0], PEER_KEYAUTH) == 0 && seen.challenge[0] == HTTP_01,
          "watch did not isolate the valid record from rejected fixtures");
    CHECK(seen.expires[0] == now + 1,
          "watch did not expose the near-expiry answer's authenticated cutoff");
    CHECK(count("challenge answer that was rejected") == 1
          && count("challenge answer sealed with another key") == 1
          && count("challenge answer in the shared store is out of date") == 1,
          "challenge rejection and clock logs were not rate limited by cause");
    CHECK(count(PEER_KEYAUTH) == 0, "watch logged key authorization");

    is_down = 1;
    CHECK(add_challenge(NAME, HTTP_01, &added, &id) == NGX_DECLINED,
          "down add was not declined");
    is_down = 0;
    CHECK(add_challenge("", ALPN_01, &added, &id) == NGX_ERROR,
          "empty add name accepted");
    CHECK(add_challenge(NAME, NGX_AUTOCERT_CHALLENGE_DNS_01, &added, &id)
          == NGX_ERROR, "unshared challenge type accepted");
    for (i = 1; i <= 3; i++) {
        fail_alloc = i;
        CHECK(add_challenge(NAME, ALPN_01, &added, &id) == NGX_ERROR,
              "add allocation failure %lu hidden", (unsigned long) i);
    }
    fail_request = 1;
    CHECK(add_challenge(NAME, ALPN_01, &added, &id) == NGX_ERROR,
          "add enqueue error hidden");
    CHECK(added.calls == 0, "synchronous add error called completion");
    TRACE("r");

    for (i = 0; i < ANSWERS_MAX + 1; i++) {
        snprintf(domain, sizeof(domain), "answer-%02lu.test", (unsigned long) i);
        records[i] = challenge_record(pool, CHAL_KEY, domain, PEER_KEYAUTH,
                                       "tls-alpn-01", now, now + 600, &conf.keys);
    }
    pass(2 * SECOND);
    answer_list(NGX_DECLINED, ANSWERS_MAX + 1, records);
    CHECK(seen.calls == 1, "watch accepted an oversized reply array");
    pass(2 * SECOND);
    fail_alloc = 2;
    answer_list(NGX_DECLINED, ANSWERS_MAX, records);
    CHECK(seen.calls == 1, "watch delivered a partial list after open failed");
    pass(2 * SECOND);
    seen.destroy = 1;
    answer_list(NGX_DECLINED, ANSWERS_MAX, records);
    CHECK(seen.calls == 2 && seen.n == ANSWERS_MAX, "watch lost a bounded answer");
    for (i = 0; i < ANSWERS_MAX; i++) {
        snprintf(domain, sizeof(domain), "answer-%02lu.test", (unsigned long) i);
        CHECK(strcmp(seen.names[i], domain) == 0 && seen.challenge[i] == ALPN_01
              && strcmp(seen.keyauth[i], PEER_KEYAUTH) == 0
              && seen.expires[i] == now + 600,
              "watch changed bounded answer %lu", (unsigned long) i);
    }
    ngx_destroy_pool(pool);
    ngx_autocert_seal_wipe_keys(&foreign);
    stop();
    TRACE("rrrr");
}


static void
test_challenge_late(void)
{
    ngx_uint_t                 i, ids[4], next_id;
    ngx_str_t                  held;
    add_result_t               added = { 0 };
    watch_result_t             seen = { 0 };
    ngx_autocert_kv_reply_t    malformed;

    start();
    for (i = 0; i < 4; i++) {
        REQUIRE(add_challenge(NAME, HTTP_01, &added, &ids[i]) == NGX_OK, "add failed");
    }
    ngx_autocert_shared_answer_remove(sh, ids[0]);
    CHECK(add_challenge(NAME, HTTP_01, &added, &next_id) == NGX_BUSY,
          "slot reused before its add response");
    held = ARG(0, 4);
    answer_list(1, 1, &held);
    CHECK(added.calls == 0, "late add completion ran after removal");
    CHECK(add_challenge(NAME, HTTP_01, &added, &next_id) == NGX_BUSY,
          "slot reused while its ZREM was unanswered");
    answer_list(0, 0, NULL);
    CHECK(added.calls == 1 && added.rc == NGX_DECLINED, "full list was not declined");
    CHECK(add_challenge(NAME, HTTP_01, &added, &next_id) == NGX_OK
          && next_id > ids[3], "full-list id was not retired");
    ngx_autocert_shared_answer_remove(sh, ids[1]);
    TRACE("aaaaza");
    answer_list(1, 0, NULL);
    CHECK(added.calls == 2 && added.rc == NGX_ERROR,
          "success without the submitted member was accepted");
    ngx_autocert_shared_answer_remove(sh, ids[2]);
    answer_error("ERR fixture marker");
    CHECK(added.calls == 3 && added.rc == NGX_ERROR
          && count("fixture marker") == 0, "bad add response leaked or succeeded");
    answer_int(1);
    answer_none();
    CHECK(added.calls == 4 && added.rc == NGX_ERROR, "add loss did not report error");
    answer_int(1);
    stop();
    TRACE("aaaazazzz");

    start();
    claim();
    ngx_autocert_shared_watch(sh, watch_done, &seen);
    REQUIRE(add_challenge(NAME, HTTP_01, &added, &next_id) == NGX_OK, "add failed");
    stop();
    TRACE("cgfraze");
    CHECK(added.calls == 4 && seen.calls == 0 && aborted == 7,
          "destroy delivered a pending callback");

    start();
    memset(&malformed, 0, sizeof(malformed));
    malformed.value.type = NGX_AUTOCERT_KV_ARRAY;
    malformed.nelts = 1;
    malformed.elts[0].type = NGX_AUTOCERT_KV_STATUS;
    ngx_autocert_shared_watch(sh, watch_done, &seen);
    answer(NGX_OK, &malformed);
    CHECK(seen.calls == 0, "read accepted a wrong-type element");
    REQUIRE(add_challenge(NAME, HTTP_01, &added, &next_id) == NGX_OK, "add failed");
    held = ARG(1, 4);
    added.destroy = 1;
    answer_list(1, 1, &held);
    CHECK(added.calls == 5 && added.rc == NGX_OK && sh == NULL,
          "add callback could not destroy its session");
    stop();
    TRACE("raz");
}


static void
test_challenge_refresh(void)
{
    ngx_uint_t       id;
    ngx_str_t        member;
    add_result_t     added = { 0 }, refreshed = { 0 };

    start();
    REQUIRE(add_challenge(NAME, ALPN_01, &added, &id) == NGX_OK, "add failed");
    CHECK(ngx_autocert_shared_answer_refresh(sh, id, add_done, &refreshed)
          == NGX_DECLINED, "unconfirmed answer must not refresh");
    member = ARG(0, 4);
    answer_list(1, 1, &member);
    CHECK(ngx_autocert_shared_answer_refresh(sh, id, add_done, &refreshed)
          == NGX_OK && !refreshed.calls, "refresh waits for Redis");
    TRACE("au");
    CHECK(ARG(1, 4).len == member.len
          && memcmp(ARG(1, 4).data, member.data, member.len) == 0,
          "refresh renews the accepted member");
    CHECK(ngx_autocert_shared_answer_refresh(sh, id, add_done, &refreshed)
          == NGX_DECLINED, "refresh cannot replace a live callback");
    answer_int(1);
    CHECK(refreshed.calls == 1 && refreshed.rc == NGX_OK,
          "successful refresh confirmed exactly once");

    pass(20 * SECOND);
    TRACE("auu");
    CHECK(ngx_autocert_shared_answer_refresh(sh, id, add_done, &refreshed)
          == NGX_OK, "queue refresh before Redis becomes unavailable");
    answer_int(1);
    CHECK(refreshed.calls == 1, "an earlier renewal cannot confirm the refresh");
    answer_none();
    CHECK(refreshed.calls == 2 && refreshed.rc == NGX_DECLINED,
          "no answer from Redis means no confirmation");

    CHECK(ngx_autocert_shared_answer_refresh(sh, id, add_done, &refreshed)
          == NGX_OK, "queue refresh before removing the answer");
    ngx_autocert_shared_answer_remove(sh, id);
    answer_int(1);
    answer_int(1);
    CHECK(refreshed.calls == 2, "removal cancels the queued confirmation");
    stop();
    TRACE("auuuuz");
}


static void
test_challenge_no_read(void)
{
    ngx_pool_t      *pool;
    ngx_str_t        member;
    watch_result_t   seen = { 0 };
    time_t           now;

    start();
    now = ngx_time();
    pool = ngx_create_pool(1024, &test_log);
    member = challenge_record(pool, CHAL_KEY, NAME, PEER_KEYAUTH,
                               "http-01", now, now + 600, &conf.keys);
    ngx_autocert_shared_watch(sh, watch_done, &seen);
    pass(SECOND);
    answer_list(NGX_DECLINED, 1, &member);
    CHECK(seen.calls == 1 && seen.n == 1, "initial read did not publish answer");
    pass(SECOND);
    TRACE("rr");
    pass(87999);
    TRACE("rr");
    CHECK(seen.calls == 1, "watch expired earlier than one lease from send");
    pass(1);
    CHECK(seen.calls == 2 && seen.n == 0, "watch did not expire after one lease");
    pass(4 * SECOND);
    TRACE("rr");
    answer_list(NGX_DECLINED, 1, &member);
    CHECK(seen.calls == 2, "watch accepted a snapshot older than one lease");
    pass(2 * SECOND);
    answer_list(NGX_DECLINED, 1, &member);
    CHECK(seen.calls == 3 && seen.n == 1, "watch did not recover after outage");
    is_down = 1;
    pass(90 * SECOND);
    CHECK(seen.calls == 4 && seen.n == 0, "second outage did not expire copies");
    pass(2 * SECOND);
    CHECK(seen.calls == 4, "watch repeated the no-read expiration");
    ngx_destroy_pool(pool);
    stop();
    TRACE("rrr");
}


/*
 * The walk. The store is a table here, so that a case can say what is in it
 * and look at the result; walk_reply() does what the scripts do.
 */
#define HOSTS      200
#define PERIOD     (600 * SECOND)
#define RETRY      (60 * SECOND)
#define JITTER     (30 * SECOND)
#define OLD        (NOW - 20 * DAY)
#define NEW        (NOW - 10 * DAY)

typedef struct {
    char        name[32];
    time_t      local;              /* notBefore of our files, 0: none */
    time_t      until;              /* their notAfter, 0: after 90 days */
    time_t      leaf;               /* the end of the leaf if it is later */
    ngx_uint_t  busy;               /* an order has the name */
    ngx_str_t   key;
    ngx_str_t   record;             /* data NULL: none */
    unsigned    imports;
    unsigned    other_type;         /* the value is no string */
} site_t;

static site_t     sites[HOSTS];
static unsigned   nsites, lists, locals, loads, imports, uploads, refuse_load;
static time_t     load_shift;       /* our files changed since local() */
static time_t     leaf_shift;       /* only the leaf did */
static size_t     load_size;
static long       random_value;


/* For ngx_random(): the wait before uploads. */
long
random(void)
{
    return random_value;
}


static void
set_record(site_t *s, ngx_str_t *record)
{
    free(s->record.data);
    s->record.data = NULL;
    s->record.len = 0;

    if (record != NULL) {
        s->record.data = malloc(record->len + 1);
        if (s->record.data == NULL) {
            abort();
        }
        memcpy(s->record.data, record->data, record->len);
        s->record.len = record->len;
    }
}


static void
store(unsigned i, time_t not_before)
{
    set_record(&sites[i], not_before == 0 ? NULL
                          : record_of(sites[i].name, not_before, &conf.keys));
}


static ngx_int_t
walk_names(void *data, ngx_pool_t *pool, ngx_autocert_shared_item_t **items,
    ngx_uint_t *n)
{
    unsigned                     i;
    ngx_autocert_shared_item_t  *item;

    CHECK(data == sites, "wrong data");
    lists++;

    item = ngx_pcalloc(pool, HOSTS * sizeof(ngx_autocert_shared_item_t));
    if (item == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < nsites; i++) {
        item[i].ca = ca;
        item[i].name.data = (u_char *) sites[i].name;
        item[i].name.len = strlen(sites[i].name);
        item[i].data = &sites[i];
    }

    *items = item;
    *n = nsites;

    return NGX_OK;
}


static time_t
local_until(site_t *s)
{
    return s->until != 0 ? s->until : s->local + 90 * DAY;
}


static ngx_int_t
walk_local(void *data, ngx_autocert_shared_item_t *item)
{
    site_t  *s = item->data;

    CHECK(data == sites, "wrong data");
    locals++;

    if (s->busy) {
        return NGX_BUSY;
    }
    if (s->local == 0) {
        return NGX_DECLINED;
    }

    item->not_before = s->local;
    item->not_after = local_until(s);
    item->leaf_after = s->leaf;

    return NGX_OK;
}


static void
walk_import(void *data, ngx_autocert_shared_item_t *item,
    ngx_autocert_seal_record_t *rec)
{
    site_t  *s = item->data;

    CHECK(data == sites, "wrong data");
    CHECK(rec->key.len == key_pem.len
          && memcmp(rec->key.data, SECRET, key_pem.len) == 0,
          "another key");
    imports++;
    s->imports++;
    s->local = rec->header.not_before;
    s->until = rec->header.not_after;
    s->leaf = rec->header.leaf_after;
}


static ngx_int_t
walk_load(void *data, ngx_autocert_shared_item_t *item, ngx_pool_t *pool,
    ngx_autocert_seal_record_t *rec)
{
    site_t  *s = item->data;

    CHECK(data == sites, "wrong data");
    loads++;

    if (refuse_load) {
        return NGX_ERROR;
    }

    rec->chain.len = load_size;
    rec->chain.data = ngx_pcalloc(pool, load_size);
    rec->key.len = key_pem.len;
    rec->key.data = ngx_pnalloc(pool, key_pem.len);
    if (rec->chain.data == NULL || rec->key.data == NULL) {
        return NGX_ERROR;
    }
    memset(rec->chain.data, 'c', load_size);
    memcpy(rec->key.data, key_pem.data, key_pem.len);
    rec->header.not_before = s->local + load_shift;
    rec->header.not_after = local_until(s) + load_shift;
    rec->header.leaf_after = s->leaf + leaf_shift;

    return NGX_OK;
}


static ngx_autocert_shared_walk_cb_t  walk_cb = {
    walk_names, walk_local, walk_import, walk_load
};


/* A session that walks through n names, which are nowhere yet. */
static void
walk_start(unsigned n)
{
    unsigned     i;
    ngx_str_t    who, prefix = ngx_string(PREFIX);
    ngx_pool_t  *pool;

    start();

    for (i = 0; i < HOSTS; i++) {
        set_record(&sites[i], NULL);
        free(sites[i].key.data);
        memset(&sites[i], 0, sizeof(site_t));
    }

    pool = ngx_create_pool(1024, &test_log);
    for (i = 0; i < n; i++) {
        snprintf(sites[i].name, sizeof(sites[i].name), "n%u.example.com", i);
        who.data = (u_char *) sites[i].name;
        who.len = strlen(sites[i].name);
        REQUIRE(ngx_autocert_seal_store_key(pool, &prefix,
                                            NGX_AUTOCERT_SEAL_CERT, &ca, 0,
                                            &who, &sites[i].key)
                == NGX_OK, "no store key");
        who = sites[i].key;
        sites[i].key.data = malloc(who.len);
        if (sites[i].key.data == NULL) {
            abort();
        }
        memcpy(sites[i].key.data, who.data, who.len);
    }
    ngx_destroy_pool(pool);

    nsites = n;
    lists = locals = loads = imports = uploads = refuse_load = 0;
    load_shift = 0;
    leaf_shift = 0;
    load_size = 32;
    random_value = 0;

    ngx_autocert_shared_walk(sh, &walk_cb, sites);
}


static site_t *
site_of(ngx_str_t *key)
{
    unsigned  i;

    for (i = 0; i < nsites; i++) {
        if (sites[i].key.len == key->len
            && memcmp(sites[i].key.data, key->data, key->len) == 0)
        {
            return &sites[i];
        }
    }

    printf("FAIL: request for an unknown key\n");
    exit(1);
}


/* Whether len bytes of the record from this offset are the text. */
static int
part_is(site_t *s, size_t from, size_t len, ngx_str_t *text)
{
    size_t  have;

    if (s->record.data == NULL) {
        return text->len == 0;
    }

    have = s->record.len > from ? s->record.len - from : 0;
    have = have < len ? have : len;

    return text->len == have
           && (have == 0 || memcmp(s->record.data + from, text->data, have)
                            == 0);
}


/* Answer the oldest request as the store would. */
static void
walk_reply(void)
{
    site_t                          *s;
    char                            *range;
    unsigned                         i, n, last;
    request_t                       *r = &reqs[answered];
    static ngx_autocert_kv_reply_t   reply;

    switch (kind_of(r)) {

    case 'b':
        n = atoi((char *) r->argv[2].data);
        REQUIRE(n > 0 && r->argc == 3 + n, "batch of %u in %u arguments", n,
                (unsigned) r->argc);
        range = strstr((char *) r->argv[1].data, "'getrange',KEYS[i],0,");
        REQUIRE(range != NULL, "the script reads another range");
        last = atoi(range + strlen("'getrange',KEYS[i],0,"));

        memset(&reply, 0, sizeof(reply));
        reply.value.type = NGX_AUTOCERT_KV_ARRAY;
        reply.nelts = n;

        for (i = 0; i < n; i++) {
            s = site_of(&r->argv[3 + i]);
            reply.elts[i].type = NGX_AUTOCERT_KV_BULK;
            reply.elts[i].str.data = s->record.data;
            reply.elts[i].str.len = ngx_min(s->record.len, last + 1);
        }

        answer(NGX_OK, &reply);
        break;

    case 'l':
        s = site_of(&r->argv[3]);
        if (s->other_type) {
            answer_error("WRONGTYPE Operation against a key");
        } else if (s->record.data == NULL) {
            answer_nil();
        } else {
            answer_value(NGX_AUTOCERT_KV_BULK, s->record.data,
                         ngx_min(s->record.len,
                                 (size_t) atoi((char *) r->argv[4].data) + 1),
                         0);
        }
        break;

    case 'p':
        s = site_of(&r->argv[3]);
        uploads++;
        if ((s->record.data != NULL || s->other_type)
            != (r->argv[7].data[0] == '1')
            || !part_is(s, 0, 11, &r->argv[8])
            || !part_is(s, 11, 16, &r->argv[4]))
        {
            answer_int(0);
            break;
        }
        set_record(s, &r->argv[5]);
        s->other_type = 0;
        answer_int(1);
        break;

    default:
        printf("FAIL: the walk sent \"%s\"\n", trace());
        exit(1);
    }
}


/*
 * Run this long with a store that answers. A turn of the event loop asks the
 * driver about one name and sends one request, however many names there are.
 */
static void
walk_run(ngx_msec_t ms)
{
    unsigned    asked, sent;
    ngx_msec_t  end = ngx_current_msec + ms;

    while (ngx_current_msec != end) {
        asked = locals;
        sent = nreqs;
        pass(1);
        CHECK(locals - asked <= 1 && nreqs - sent <= 1,
              "%u names and %u requests in one turn", locals - asked,
              nreqs - sent);

        while (answered < nreqs) {
            asked = imports + loads;
            walk_reply();
            CHECK(imports + loads - asked <= 1, "%u files in one turn",
                  imports + loads - asked);
        }
    }
}


/*
 * A certificate that is due never replaces one that is not, whatever their
 * start dates say. Two hosts that differ settle on one certificate.
 */
static void
test_walk_due(void)
{
    time_t    now;
    unsigned  i;

    static const struct {
        const char  *name;
        time_t       ours, ours_end;        /* from now, 0: none */
        time_t       theirs, theirs_end;
        unsigned     import, upload;
    } cases[] = {
        { "record starts later, but is due",
          -20 * DAY, 70 * DAY, -10 * DAY, 2 * DAY, 0, 1 },
        { "ours starts later, but is due",
          -10 * DAY, 2 * DAY, -20 * DAY, 70 * DAY, 1, 0 },
        { "due since this second",
          -20 * DAY, 70 * DAY, -10 * DAY, 5 * DAY, 0, 1 },
        { "due within the hour",
          -20 * DAY, 70 * DAY, -10 * DAY, 5 * DAY + HOUR, 1, 0 },
        { "both are due, the record is newer",
          -20 * DAY, 2 * DAY, -10 * DAY, 2 * DAY, 1, 0 },
        { "both are due, ours is newer",
          -10 * DAY, 2 * DAY, -20 * DAY, 2 * DAY, 0, 1 },
        { "both are due, the newer record has expired",
          -20 * DAY, 2 * DAY, -10 * DAY, -HOUR, 0, 1 },
        { "none here, and the record is due",
          0, 0, -10 * DAY, 2 * DAY, 1, 0 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        walk_start(1);
        now = ngx_time();       /* the cases before took time */
        if (cases[i].ours != 0) {
            sites[0].local = now + cases[i].ours;
            sites[0].until = now + cases[i].ours_end;
        }
        set_record(&sites[0], record_until(sites[0].name,
                                           now + cases[i].theirs,
                                           now + cases[i].theirs_end,
                                           &conf.keys));
        walk_run(JITTER + SECOND);
        CHECK(imports == cases[i].import && uploads == cases[i].upload,
              "%s: %u imports, %u uploads", cases[i].name, imports, uploads);

        walk_run(2 * PERIOD);
        CHECK(imports == cases[i].import && uploads == cases[i].upload,
              "%s: not settled, %u imports, %u uploads", cases[i].name,
              imports, uploads);
        stop();
    }
}


/* A chain that ends before its leaf, with the hold of the scheduler. */
static void
test_walk_path(void)
{
    time_t    now;
    unsigned  i;

    static const struct {
        const char  *name;
        time_t       ours, ours_end, ours_leaf;     /* from now, 0: none */
        time_t       theirs, theirs_end, theirs_leaf;
        unsigned     import, upload;
    } cases[] = {
        { "ours is held",
          -HOUR, 3 * DAY, 90 * DAY, -20 * DAY, 70 * DAY, 0, 0, 1 },
        { "the record is held",
          -20 * DAY, 70 * DAY, 0, -HOUR, 3 * DAY, 90 * DAY, 1, 0 },
        { "ours ends soon, an hour of hold left",
          HOUR - 2 * DAY, HOUR, 88 * DAY, -20 * DAY, 70 * DAY, 0, 0, 1 },
        { "ours ends soon, the hold is over",
          -2 * DAY, HOUR, 88 * DAY, -20 * DAY, 70 * DAY, 0, 1, 0 },
        { "the record ends soon, its hold is over",
          -20 * DAY, 70 * DAY, 0, -2 * DAY, HOUR, 88 * DAY, 0, 1 },
        { "ours has ended and is held, the record is due",
          -DAY, -HOUR, 89 * DAY, -12 * HOUR, 4 * HOUR, 0, 0, 0 },
        { "ours has ended and is held, the record is older",
          -DAY, -HOUR, 89 * DAY, -20 * DAY, 70 * DAY, 0, 0, 0 },
        { "ours has ended and is held, the record is newer",
          -DAY, -HOUR, 89 * DAY, -12 * HOUR, 80 * DAY, 0, 1, 0 },
        { "ours has ended, the hold is over",
          -3 * DAY, -HOUR, 87 * DAY, -20 * DAY, 70 * DAY, 0, 1, 0 },
        { "the same leaf, repaired in the store",
          -DAY, 3 * DAY, 89 * DAY, -DAY, 89 * DAY, 0, 1, 0 },
        { "the same leaf, repaired here",
          -DAY, 89 * DAY, 0, -DAY, 3 * DAY, 89 * DAY, 0, 1 },
        { "another leaf with the same path end",
          -DAY, 3 * DAY, 89 * DAY, -DAY, 3 * DAY, 60 * DAY, 1, 0 },
        { "another leaf with the same path end, that is due",
          -DAY, HOUR, 89 * DAY, -DAY, HOUR, 2 * HOUR, 0, 1 },
        { "the newer record has ended",
          -3 * DAY, HOUR, 87 * DAY, -DAY, -HOUR, 89 * DAY, 0, 1 },
        { "both have ended",
          -3 * DAY, -HOUR, 87 * DAY, -DAY, -HOUR, 89 * DAY, 0, 0 },
        { "none here, and the record has ended",
          0, 0, 0, -DAY, -HOUR, 89 * DAY, 0, 0 },
        { "ours has ended, no record",
          -DAY, -HOUR, 89 * DAY, 0, 0, 0, 0, 0 },
        { "ours is held, no record",
          -DAY, DAY, 89 * DAY, 0, 0, 0, 0, 1 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        walk_start(1);
        now = ngx_time();
        if (cases[i].ours != 0) {
            sites[0].local = now + cases[i].ours;
            sites[0].until = now + cases[i].ours_end;
            sites[0].leaf = cases[i].ours_leaf != 0
                            ? now + cases[i].ours_leaf : 0;
        }
        if (cases[i].theirs != 0) {
            set_record(&sites[0],
                       record_path(sites[0].name, now + cases[i].theirs,
                                   now + cases[i].theirs_end,
                                   cases[i].theirs_leaf != 0
                                   ? now + cases[i].theirs_leaf : 0,
                                   &conf.keys));
        }
        walk_run(JITTER + SECOND);
        CHECK(imports == cases[i].import && uploads == cases[i].upload,
              "%s: %u imports, %u uploads", cases[i].name, imports, uploads);

        walk_run(2 * PERIOD);
        CHECK(imports == cases[i].import && uploads == cases[i].upload,
              "%s: not settled, %u imports, %u uploads", cases[i].name,
              imports, uploads);
        stop();
    }
}


/* Newer, older, the same, only there, nowhere. */
static void
test_walk_compare(void)
{
    /* another host replaced it before it was due */
    walk_start(1);
    sites[0].local = OLD;
    store(0, NEW);
    walk_run(10);
    TRACE("bl");
    CHECK(imports == 1 && sites[0].local == NEW, "newer record not taken");
    walk_run(JITTER);
    TRACE("bl");
    CHECK(loads == 0, "own files read");
    walk_run(PERIOD - JITTER - 2 * SECOND);
    TRACE("bl");
    walk_run(4 * SECOND);
    TRACE("blbl");
    CHECK(imports == 1, "%u imports", imports);
    stop();

    /* an older one is never taken, and is replaced */
    walk_start(1);
    sites[0].local = NEW;
    store(0, OLD);
    walk_run(10);
    CHECK(imports == 0 && sites[0].local == NEW, "older record taken");
    walk_run(JITTER);
    TRACE("blp");
    CHECK(imports == 0 && uploads == 1, "%u imports, %u uploads", imports,
          uploads);
    CHECK(count("published to the shared store") == 1, "log: %s", logged);
    walk_run(PERIOD);
    TRACE("blpbl");
    stop();

    walk_start(1);
    sites[0].local = NEW;
    store(0, NEW);
    walk_run(JITTER + SECOND);
    TRACE("bl");
    CHECK(locals == 2 && loads == 0 && imports == 0, "work for nothing");
    stop();

    /* the same start is not enough to be ours: look at the whole record */
    walk_start(1);
    sites[0].local = NEW;
    set_record(&sites[0], record_of(sites[0].name, NEW, &conf.keys));
    sites[0].record.data[NGX_AUTOCERT_SEAL_HEADER_LEN - 9] ^= 1;
    walk_run(10);
    CHECK(trace()[0] == 'b' && trace()[1] == 'l', "requests are \"%s\"",
          trace());
    stop();

    /* a new host, and a name without a certificate anywhere */
    walk_start(2);
    store(0, OLD);
    walk_run(JITTER + SECOND);
    TRACE("bl");
    CHECK(sites[0].imports == 1 && imports == 1, "%u imports", imports);
    stop();

    /* an expired record is no gain */
    walk_start(2);
    store(0, NOW - 100 * DAY);
    sites[1].local = NOW - 110 * DAY;
    store(1, NOW - 100 * DAY);
    walk_run(JITTER + SECOND);
    TRACE("b");
    CHECK(imports == 0, "%u imports", imports);
    stop();
}


static void
test_walk_many(void)
{
    unsigned  i, held;

    walk_start(HOSTS);
    for (i = 0; i < HOSTS; i++) {
        sites[i].local = OLD;
        store(i, NEW);
    }
    walk_run(SECOND);
    CHECK(imports == HOSTS && lists == 1, "%u imports", imports);
    CHECK(trace()[0] == 'b' && ARG(0, 2).len == 2
          && memcmp(ARG(0, 2).data, "64", 2) == 0, "first batch is not 64");
    CHECK(nreqs == HOSTS + 4, "%u requests", nreqs);
    walk_run(JITTER);
    CHECK(uploads == 0 && nreqs == HOSTS + 4, "%u requests", nreqs);
    stop();

    walk_start(HOSTS);
    for (i = 0; i < HOSTS; i++) {
        sites[i].local = NEW;
    }
    walk_run(SECOND);
    CHECK(uploads == HOSTS && imports == 0, "%u uploads", uploads);
    CHECK(nreqs == 4 + 2 * HOSTS, "%u requests", nreqs);
    for (i = 0, held = 0; i < HOSTS; i++) {
        held += sites[i].record.data != NULL;
    }
    CHECK(held == HOSTS, "%u records", held);
    walk_run(PERIOD);
    CHECK(uploads == HOSTS && nreqs == 12 + 2 * HOSTS, "%u requests", nreqs);
    stop();

    /* exactly one batch, and none */
    walk_start(64);
    walk_run(SECOND);
    TRACE("b");
    stop();

    walk_start(0);
    walk_run(SECOND);
    TRACE("");
    CHECK(lists == 1, "%u walks", lists);
    stop();
}


/* An emptied store gets the certificates back, after a random wait. */
static void
test_walk_refill(void)
{
    unsigned            i;
    static const long   wait[] = { 5000, 12345, JITTER, JITTER + 1 + 7000 };
    static const long   want[] = { 5000, 12345, JITTER, 7000 };

    for (i = 0; i < sizeof(wait) / sizeof(wait[0]); i++) {
        walk_start(3);
        sites[0].local = sites[1].local = sites[2].local = NEW;
        random_value = wait[i];

        walk_run(want[i]);
        TRACE("b");
        CHECK(loads == 0, "key read before the wait");
        walk_run(50);
        TRACE("blplplp");
        CHECK(uploads == 3, "%u uploads after %ld ms", uploads, want[i]);
        stop();
    }

    /* emptied while nobody noticed */
    walk_start(1);
    sites[0].local = NEW;
    store(0, NEW);
    walk_run(SECOND);
    store(0, 0);
    walk_run(PERIOD + SECOND);
    TRACE("blblp");
    CHECK(sites[0].record.data != NULL, "no record");
    stop();
}


/* Of many hosts one uploads. The others see its record after their wait. */
static void
test_walk_second_look(void)
{
    unsigned  turns;

    walk_start(1);
    sites[0].local = NEW;
    random_value = 20 * SECOND;
    walk_run(10 * SECOND);
    TRACE("b");
    store(0, NEW);                          /* another host was faster */
    uploads++;
    walk_run(JITTER);
    TRACE("bl");
    CHECK(uploads == 1, "%u uploads of one certificate", uploads);
    CHECK(loads == 0 && imports == 0, "work for nothing");
    stop();

    /* it even has a newer one */
    walk_start(1);
    sites[0].local = OLD;
    random_value = 20 * SECOND;
    walk_run(10 * SECOND);
    store(0, NEW);
    walk_run(JITTER);
    TRACE("bl");
    CHECK(imports == 1 && uploads == 0, "%u imports", imports);
    stop();

    /* between our look and our upload: no second attempt */
    walk_start(1);
    sites[0].local = NEW;
    walk_run(2);
    for (turns = 0; loads == 0 && turns < 1000; turns++) {
        pass(1);
        if (loads == 0 && answered < nreqs) {
            walk_reply();
        }
    }
    REQUIRE(loads == 1, "no upload, requests are \"%s\"", trace());
    TRACE("blp");
    store(0, NEW);
    walk_run(JITTER);
    TRACE("blp");
    CHECK(count("published") == 0, "log: %s", logged);
    stop();
}


/* Let the walk come to its request number n, which is not answered. */
static void
walk_until(unsigned n)
{
    unsigned  turns;

    for (turns = 0; nreqs < n && turns < 1000; turns++) {
        if (answered < nreqs) {
            walk_reply();
        } else {
            pass(1);
        }
    }
    REQUIRE(nreqs == n && answered == n - 1, "requests are \"%s\"", trace());
}


static void
test_walk_outage(void)
{
    unsigned  n;

    /* no answer: to the headers, to a look, to an upload */
    for (n = 1; n <= 3; n++) {
        walk_start(2);
        sites[0].local = sites[1].local = NEW;
        walk_until(n);
        is_down = 1;
        answer_none();
        walk_run(2 * PERIOD);
        CHECK(nreqs == n && lists == 1, "requests are \"%s\"", trace());

        is_down = 0;
        walk_run(2 * SECOND);
        CHECK(lists == 2 && sites[0].record.data != NULL
              && sites[1].record.data != NULL, "no walk after the outage");
        CHECK(kind_of(&reqs[n]) == 'b', "requests are \"%s\"", trace());
        stop();
    }

    /* it goes down between two requests */
    walk_start(1);
    sites[0].local = NEW;
    is_down = 1;
    walk_run(PERIOD);
    TRACE("");
    CHECK(lists == 0, "%u walks without a store", lists);
    is_down = 0;
    walk_run(2 * SECOND);
    TRACE("blp");
    stop();

    walk_start(65);
    sites[0].local = NEW;
    walk_run(40);
    is_down = 1;
    walk_run(PERIOD);
    TRACE("");
    CHECK(lists == 1, "%u walks", lists);
    is_down = 0;
    walk_run(2 * SECOND);
    TRACE("bblp");
    stop();

    /* while it waits, the other name can be lost */
    walk_start(2);
    sites[0].local = sites[1].local = NEW;
    store(1, NEW);
    random_value = 20 * SECOND;
    walk_run(5 * SECOND);
    TRACE("bl");                    /* the whole record of the one that is ours */
    is_down = 1;
    walk_run(2 * SECOND);
    store(1, 0);
    is_down = 0;
    walk_run(2 * SECOND);
    TRACE("blb");
    walk_run(JITTER);
    TRACE("blblplp");
    stop();

    /* between two walks */
    walk_start(1);
    sites[0].local = NEW;
    store(0, NEW);
    walk_run(SECOND);
    is_down = 1;
    walk_run(2 * SECOND);
    store(0, 0);
    is_down = 0;
    walk_run(2 * SECOND);
    TRACE("blblp");
    stop();
}


/* The store is up and says no. That must not become a loop. */
static void
test_walk_refused(void)
{
    unsigned  n;

    for (n = 1; n <= 3; n += 2) {
        walk_start(2);
        sites[0].local = sites[1].local = NEW;
        walk_until(n);
        answer_error("OOM command not allowed");
        walk_run(RETRY - 2 * SECOND);
        CHECK(nreqs == n, "requests are \"%s\"", trace());
        walk_run(4 * SECOND);
        CHECK(lists == 2 && sites[1].record.data != NULL, "no new walk");
        CHECK(count("answered with error \"OOM\"") == 1, "log: %s", logged);
        stop();
    }

    /* one value that cannot be read does not stop the other names */
    walk_start(2);
    sites[0].local = sites[1].local = NEW;
    walk_until(2);
    answer_error("NOPERM no permission");
    walk_run(SECOND);
    TRACE("bllp");
    CHECK(uploads == 1 && sites[1].record.data != NULL, "no record");
    stop();

    /* of another type, it is uploaded over like a missing one */
    walk_start(2);
    sites[0].local = sites[1].local = NEW;
    walk_until(2);
    answer_error("WRONGTYPE no string");
    walk_run(SECOND);
    TRACE("blplp");
    CHECK(uploads == 2 && sites[1].record.data != NULL, "no upload");
    stop();

    /* a value of another type in the store is repaired */
    walk_start(1);
    sites[0].local = NEW;
    sites[0].other_type = 1;
    walk_run(SECOND);
    TRACE("blp");
    CHECK(uploads == 1 && !sites[0].other_type && sites[0].record.data != NULL,
          "value of another type stays");
    stop();

    /* answers of another shape */
    walk_start(2);
    sites[0].local = sites[1].local = NEW;
    walk_until(1);
    answer_int(1);
    walk_run(SECOND);
    TRACE("b");
    stop();

    walk_start(3);
    sites[0].local = sites[1].local = NEW;
    walk_until(1);
    answer_claim(1, 0);             /* two elements for three names */
    walk_run(SECOND);
    TRACE("b");
    stop();

    walk_start(2);
    sites[0].local = sites[1].local = NEW;
    walk_until(1);
    answer_claim(1, 0);             /* no strings */
    walk_run(SECOND);
    TRACE("b");
    CHECK(lists == 1, "%u walks", lists);
    stop();

    walk_start(1);
    sites[0].local = NEW;
    walk_until(2);
    answer_int(1);
    walk_run(SECOND);
    TRACE("bl");
    stop();

    /* the client cannot take the request */
    for (n = 1; n <= 3; n++) {
        walk_start(1);
        sites[0].local = NEW;
        fail_request = n;
        walk_run(RETRY - 2 * SECOND);
        CHECK(nreqs == n - 1 && lists == 1, "requests are \"%s\"", trace());
        walk_run(4 * SECOND);
        CHECK(lists == 2 && sites[0].record.data != NULL, "no new walk");
        stop();
    }
}


/* What nobody can verify is never taken, and only the damaged is replaced. */
static void
test_walk_records(void)
{
    unsigned                  i, n;
    ngx_str_t                 text;
    ngx_autocert_seal_keys_t  other;

    walk_start(1);
    sites[0].local = OLD;
    store(0, NEW);
    sites[0].record.data[sites[0].record.len - 1] ^= 1;
    random_value = SECOND;
    walk_run(100);
    TRACE("bl");
    walk_run(2 * SECOND);
    TRACE("bllp");
    CHECK(imports == 0 && uploads == 1, "%u imports", imports);
    CHECK(count("was rejected") == 1, "log: %s", logged);
    walk_run(PERIOD);
    TRACE("bllpbl");
    stop();

    /* damaged behind the header, which still shows what we have */
    walk_start(1);
    sites[0].local = NEW;
    store(0, NEW);
    sites[0].record.data[sites[0].record.len - 1] ^= 1;
    walk_run(SECOND);
    TRACE("bllp");
    CHECK(imports == 0 && uploads == 1, "%u uploads", uploads);
    walk_run(PERIOD);
    TRACE("bllpbl");
    CHECK(uploads == 1, "%u uploads", uploads);
    stop();

    /* one such look per batch, at any of its names */
    for (i = 0; i < 3; i++) {
        walk_start(3);
        for (n = 0; n < 3; n++) {
            sites[n].local = NEW;
            store(n, NEW);
            sites[n].record.data[sites[n].record.len - 1] ^= 1;
        }
        random_value = i;
        walk_run(SECOND);
        TRACE("bllp");
        CHECK(uploads == 1
              && ngx_memcmp(ARG(1, 3).data, sites[(i + 2) % 3].key.data,
                            sites[i].key.len) == 0, "not record %u",
              (i + 2) % 3);
        stop();
    }

    /* a name that needs its upload anyway does not take the look */
    walk_start(2);
    sites[0].local = sites[1].local = NEW;
    store(1, NEW);
    sites[1].record.data[sites[1].record.len - 1] ^= 1;
    walk_run(SECOND);
    CHECK(uploads == 2, "%u uploads, requests \"%s\"", uploads, trace());
    stop();

    /* damaged, and we have nothing better */
    walk_start(1);
    store(0, NEW);
    sites[0].record.data[sites[0].record.len - 1] ^= 1;
    walk_run(SECOND);
    TRACE("bl");
    CHECK(imports == 0, "damaged record taken");
    stop();

    walk_start(2);
    sites[0].local = NEW;
    ngx_str_set(&text, "junk");
    set_record(&sites[0], &text);
    set_record(&sites[1], &text);
    walk_run(SECOND);
    TRACE("blp");
    CHECK(sites[0].record.len > 100, "junk stays");
    stop();

    walk_start(1);
    sites[0].local = NEW;
    ngx_str_set(&text, "AC2 of a later version");
    set_record(&sites[0], &text);
    walk_run(SECOND);
    TRACE("b");
    CHECK(sites[0].record.len == text.len, "later format replaced");
    stop();

    /* of a key that we lack */
    other = conf.keys;
    other.key[0].id[0] ^= 1;
    other.key[0].secret[0] ^= 1;

    walk_start(2);
    sites[0].local = OLD;
    set_record(&sites[0], record_of(sites[0].name, NEW, &other));
    sites[1].local = NEW;
    set_record(&sites[1], record_of(sites[1].name, OLD, &other));
    walk_run(SECOND);
    TRACE("bll");
    CHECK(imports == 0 && uploads == 0, "record of another key touched");
    stop();

    /* larger than any record */
    walk_start(1);
    sites[0].local = NEW;
    text.len = 300 * 1024;
    text.data = calloc(1, text.len);
    if (text.data == NULL) {
        abort();
    }
    set_record(&sites[0], &text);
    free(text.data);
    walk_run(SECOND);
    TRACE("blp");
    CHECK(sites[0].record.len < 1024, "huge value stays");
    stop();
}


/* The answers of the driver. */
static void
test_walk_driver(void)
{
    /* an order has the name, from the start or during the wait */
    walk_start(2);
    sites[0].local = OLD;
    sites[0].busy = 1;
    store(0, NEW);
    sites[1].local = NEW;
    random_value = SECOND;
    walk_run(500);
    TRACE("b");
    CHECK(ARG(0, 3).len == sites[1].key.len
          && memcmp(ARG(0, 3).data, sites[1].key.data, sites[1].key.len) == 0
          && ARG(0, 2).data[0] == '1', "another name");
    sites[1].busy = 1;
    walk_run(2 * SECOND);
    TRACE("b");
    CHECK(imports == 0 && loads == 0, "name of an order touched");
    stop();

    walk_start(1);
    sites[0].busy = 1;
    walk_run(SECOND);
    TRACE("");
    stop();

    /* our files cannot be read, or are others than before */
    walk_start(1);
    sites[0].local = NEW;
    refuse_load = 1;
    walk_run(SECOND);
    TRACE("bl");
    CHECK(loads == 1, "%u loads", loads);
    stop();

    walk_start(1);
    sites[0].local = NEW;
    load_shift = DAY;
    walk_run(SECOND);
    TRACE("bl");
    CHECK(loads == 1, "%u loads", loads);
    stop();

    /* only the leaf is another one */
    walk_start(1);
    sites[0].local = NEW;
    sites[0].leaf = NEW + 100 * DAY;
    leaf_shift = DAY;
    walk_run(SECOND);
    TRACE("bl");
    CHECK(loads == 1 && uploads == 0, "%u uploads", uploads);
    stop();

    walk_start(1);
    sites[0].local = NEW;
    load_size = 200 * 1024;
    walk_run(SECOND);
    TRACE("bl");
    CHECK(count("too large for the shared store") == 1, "log: %s", logged);
    stop();

    /* the walk needs no claim and leaves one alone */
    walk_start(1);
    sites[0].local = NEW;
    claim();
    answer_claim(1, 0);
    answer_nil();
    answer_nil();
    walk_run(SECOND);
    TRACE("cgfblp");
    CHECK(ngx_autocert_shared_held(sh), "claim lost");
    stop();
}


/* Each allocation in turn fails. The next walk makes up for it. */
static void
test_walk_no_memory(void)
{
    unsigned  n, done;

    for (n = 1, done = 0; !done && n < 100; n++) {
        walk_start(2);
        sites[0].local = NEW;
        sites[1].local = OLD;
        store(1, NEW);
        fail_alloc = n;
        walk_run(SECOND);
        done = fail_alloc != 0;     /* there were fewer */
        fail_alloc = 0;
        walk_run(PERIOD + SECOND);
        CHECK(sites[0].record.data != NULL && sites[1].local == NEW,
              "not made up for allocation %u", n);
        stop();
    }

    CHECK(done && n > 6, "only %u allocations", n);
}


/* The end of the worker after each step of a walk. */
static void
test_walk_destroy(void)
{
    unsigned     n, i, before, open, seen[256];
    const char  *p;

    memset(seen, 0, sizeof(seen));

    for (n = 0; n < 100; n++) {
        walk_start(3);
        sites[0].local = NEW;
        sites[1].local = OLD;
        store(1, NEW);
        random_value = 3;

        for (i = 0; i < n; i++) {
            if (answered < nreqs) {
                walk_reply();
            } else {
                pass(1);
            }
        }

        open = nreqs - answered;
        if (open != 0) {
            p = trace();
            seen[(unsigned char) p[nreqs - 1]]++;
        }

        before = lists + locals + loads + imports;
        stop();
        CHECK(aborted == open, "%u requests aborted", aborted);
        pass(PERIOD);
        CHECK(lists + locals + loads + imports == before,
              "callback after the end, step %u", n);
    }

    CHECK(seen['b'] == 1 && seen['l'] == 2 && seen['p'] == 1,
          "not every request was open once: %u %u %u", seen['b'], seen['l'],
          seen['p']);
    CHECK(uploads == 1 && imports == 1, "the last walk did not end");
    walk_start(0);
    stop();
}


/*
 * Four hosts for four weeks, with a CA that sends no good chain. The hosts are
 * simulated; the decisions are the ones of the module: when a certificate is
 * due, which of two to keep, and what to take from the store. A CA allows about
 * five certificates a week for a name.
 */
#define FLEET        4
#define FLEET_WEEKS  4
#define MINUTE       60

typedef struct {
    const char  *name;
    time_t       path[3];           /* of the new chains in turn, from now */
    time_t       back;              /* host 3 is off until then */
    time_t       repair;            /* host 2 gets a good chain, 0: never */
    ngx_uint_t   types;
    unsigned     ari;               /* only ARI wants the first certificate */
    unsigned     per_host;          /* the limit is for each host */
} fleet_t;


/* The most orders in any seven days. */
static unsigned
fleet_week(time_t *at, unsigned n)
{
    unsigned  first, last, most = 0;

    for (first = last = 0; last < n; last++) {
        while (at[last] - at[first] >= 7 * DAY) {
            first++;
        }
        most = ngx_max(most, last - first + 1);
    }

    return most;
}


/* The store keeps the better record; a host cannot seal one that ended before
 * it began, or more than a day ago. */
static void
fleet_publish(const fleet_t *c, ngx_autocert_seal_header_t *store,
    ngx_autocert_seal_header_t *local, unsigned serial)
{
    if (local->not_after < local->not_before
        || local->not_after <= ngx_time() - DAY
        || !ngx_autocert_shared_better(WINDOW, c->types, local, store))
    {
        return;
    }

    *store = *local;
    store->generation[0] = 1;
    store->generation[1] = (u_char) (serial >> 8);
    store->generation[2] = (u_char) serial;
}


static void
fleet_import(ngx_autocert_seal_header_t *local,
    ngx_autocert_seal_header_t *store)
{
    *local = *store;
    memset(local->generation, 0, sizeof(local->generation));
}


static void
fleet_run(const fleet_t *c)
{
    time_t                       now, start, first;
    unsigned                     h, i, n, all, most, repaired;
    ngx_autocert_seal_header_t   store, host[FLEET], *local;

    static time_t                at[FLEET + 1][4096];
    unsigned                     orders[FLEET + 1];

    memset(orders, 0, sizeof(orders));
    memset(&store, 0, sizeof(store));
    start = NOW;
    first = c->ari ? start - 20 * DAY : start - 84 * DAY;
    store.not_before = first;
    store.not_after = first + 90 * DAY;
    for (h = 0; h < FLEET; h++) {
        fleet_import(&host[h], &store);
    }
    store.generation[0] = 1;
    n = 0;

    for (now = start; now < start + FLEET_WEEKS * 7 * DAY; now += MINUTE) {
        clock_now.sec = now;

        if (c->repair != 0 && now == start + c->repair) {
            host[2].not_after = host[2].leaf_after;
            host[2].leaf_after = 0;
        }

        for (h = 0; h < FLEET; h++) {
            if (h == 3 && now < start + c->back) {
                continue;
            }
            local = &host[h];

            /* the walk */
            if ((now / MINUTE + 3 * h) % 10 == 0
                && !ngx_autocert_shared_same(&store, local))
            {
                if (ngx_autocert_shared_take(WINDOW, c->types, &store, local)) {
                    fleet_import(local, &store);

                } else if (local->not_after > now) {
                    fleet_publish(c, &store, local, ++n);
                }
            }

            /* the scheduler, and the record before the order */
            for (i = 0; i < 2; i++) {
                if (!(c->ari && local->not_before == first)
                    && now < ngx_autocert_renew_at(WINDOW, local->not_before,
                                 local->leaf_after != 0 ? local->leaf_after
                                                        : local->not_after,
                                 local->not_after, c->types))
                {
                    break;
                }

                if (i == 0 && ngx_autocert_shared_take(WINDOW, c->types, &store,
                                                       local))
                {
                    fleet_import(local, &store);
                    continue;
                }

                all = orders[FLEET];
                REQUIRE(all < 4096, "%s: orders without end", c->name);
                at[FLEET][all] = at[h][orders[h]++] = now;
                orders[FLEET]++;

                memset(local, 0, sizeof(*local));
                local->not_before = now - HOUR;
                local->not_after = now + c->path[all % 3];
                local->leaf_after = now - HOUR + 90 * DAY;
                fleet_publish(c, &store, local, ++n);
                break;
            }
        }
    }

    clock_now.sec = NOW + ngx_current_msec / 1000;

    all = fleet_week(at[FLEET], orders[FLEET]);
    for (most = h = 0; h < FLEET; h++) {
        most = ngx_max(most, fleet_week(at[h], orders[h]));
    }
    printf("fleet, %s: %u orders, in seven days %u by one host, %u by all\n",
           c->name, orders[FLEET], most, all);

    if (c->repair != 0) {
        for (repaired = h = 0; h < FLEET; h++) {
            repaired += host[h].leaf_after == 0
                        && ngx_autocert_shared_same(&host[h], &host[2]);
        }
        CHECK(orders[FLEET] == 1 && repaired == FLEET,
              "%s: %u orders, %u hosts have the good chain", c->name,
              orders[FLEET], repaired);
        return;
    }

    CHECK((c->per_host ? most : all) * c->types <= 4,
          "%s: %u orders in seven days", c->name, c->per_host ? most : all);
    CHECK(orders[FLEET] >= FLEET_WEEKS * 7 / (2 * c->types) - 1,
          "%s: only %u orders", c->name, orders[FLEET]);
}


static void
test_fleet(void)
{
    unsigned  i;

    static const fleet_t cases[] = {
        { "chains of 1 to 3 days, first one due",
          { DAY, 2 * DAY, 3 * DAY }, 0, 0, 1, 0, 0 },
        { "chains of 1 to 3 days, first one wanted by ARI",
          { DAY, 2 * DAY, 3 * DAY }, 0, 0, 1, 1, 0 },
        { "chains of 1 day, a host returns with the first one",
          { DAY, DAY, DAY }, 20 * HOUR, 0, 1, 1, 0 },
        { "chains of 1 to 3 days, two key types",
          { DAY, 2 * DAY, 3 * DAY }, 20 * HOUR, 0, 2, 1, 0 },
        { "chains that have ended, first one due",
          { -MINUTE, -30 * DAY, -MINUTE }, 0, 0, 1, 0, 1 },
        { "chains that have ended, first one wanted by ARI",
          { -MINUTE, -30 * DAY, -MINUTE }, 0, 0, 1, 1, 1 },
        { "chains of 20 minutes, first one wanted by ARI",
          { 20 * MINUTE, 20 * MINUTE, 20 * MINUTE }, 0, 0, 1, 1, 1 },
        { "ended and early chains in turn",
          { -MINUTE, DAY, 3 * DAY }, 20 * HOUR, 0, 1, 1, 1 },
        { "one host has its chain repaired",
          { 3 * DAY, 3 * DAY, 3 * DAY }, 0, DAY, 1, 1, 0 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        fleet_run(&cases[i]);
    }
}


int
main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);       /* keep the lines before a crash */

    ngx_rbtree_init(&ngx_event_timer_rbtree, &sentinel,
                    ngx_rbtree_insert_timer_value);
    ngx_cached_time = &clock_now;
    test_log.log_level = NGX_LOG_INFO;
    cycle.log = &test_log;

    ngx_str_set(&conf.prefix, PREFIX);
    conf.keys.n = 1;
    memset(conf.keys.key[0].id, 0x11, sizeof(conf.keys.key[0].id));
    memset(conf.keys.key[0].secret, 0x37, sizeof(conf.keys.key[0].secret));

    test_create();
    test_claim();
    test_records();
    test_fails();
    test_busy();
    test_down();
    test_busy_after_enqueue_failure();
    test_extend();
    test_hold();
    test_publish();
    test_observed_record();
    test_delayed_end();
    test_failure_count();
    test_conflict();
    test_publish_fails();
    test_destroy();
    test_error_log();
    test_log_capacity();
    test_challenge_lifecycle();
    test_challenge_contention();
    test_challenge_inputs();
    test_challenge_late();
    test_challenge_refresh();
    test_challenge_no_read();
    test_walk_compare();
    test_walk_due();
    test_walk_path();
    test_walk_many();
    test_walk_refill();
    test_walk_second_look();
    test_walk_outage();
    test_walk_refused();
    test_walk_records();
    test_walk_driver();
    test_walk_no_memory();
    test_walk_destroy();
    test_fleet();
    test_other_type();

    if (failures != 0) {
        printf("%u of %u checks failed\n", failures, checks);
        return 1;
    }

    printf("ok: shared store protocol, %u checks\n", checks);
    return 0;
}
