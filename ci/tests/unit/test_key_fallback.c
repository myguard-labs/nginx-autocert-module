/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * What an order does when the CA refuses its CSR. The finalize, order poll,
 * start and teardown functions are the real ones; the account layer is a
 * scripted CA, and keys are counted stand-ins.
 */

#include "ngx_autocert_ident.h"
#include "ngx_autocert_alpn.h"
#include "ngx_autocert_json.h"
#include "ngx_autocert_order.h"
#include "ngx_http_autocert_conf.h"
#include "ngx_http_autocert_crypto.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


#define URN          "urn:ietf:params:acme:error:"
#define PROBLEM(t)   "{\"type\":\"" URN t "\",\"detail\":\"no\"}"
#define BAD_CSR      { 400, PROBLEM("badCSR") }
#define EARLY        { 403, PROBLEM("orderNotReady") }
#define ACCEPT       { 200, "{\"status\":\"processing\"}" }
#define CERT_URL     "https://ca.example/cert/1"

#define ADVICE       "; set autocert_key_type to a type this CA accepts\n"
#define STEP         "a p384 key for \"a.example.com\" (badCSR: no); "       \
                     "trying p256 in the same order\n"
#define FINAL        "finalize failed for \"a.example.com\", status "

#define REPLIES      4
#define KEYS         8


typedef struct {
    ngx_uint_t   status;                /* 0: no answer */
    const char  *body;
} reply_t;

typedef struct {
    const char  *name;
    reply_t      finalize[REPLIES];     /* the last one repeats */
    const char  *csrs;                  /* key type of every CSR sent */
    ngx_uint_t   issued;
    const char  *log;                   /* must be there */
    const char  *not_log;
    const char  *poll[REPLIES];         /* order status, NULL: as the CSR did */
    ngx_uint_t   key_type;              /* EXPLICIT(type), 0: default */
    ngx_uint_t   pqc;
} case_t;

typedef struct {
    ngx_uint_t   type;
    ngx_uint_t   freed;
    ngx_str_t    pem;
} fake_key_t;


static ngx_log_t       test_log = { .log_level = NGX_LOG_NOTICE };
static char            logged[16384];
static fake_key_t      keys[KEYS];
static ngx_uint_t      nkeys, errors, finalizes, polls, finished, downloads;
static ngx_int_t       result;
static char            csrs[256];
static const case_t   *ca;
static ngx_uint_t      answered_ok;     /* the last CSR was accepted */

static ngx_autocert_acme_handler_pt  reply_handler;     /* request in flight */
static ngx_uint_t                    reply_is_finalize;

static ngx_time_t      test_time = { .sec = 1000000 };
volatile ngx_time_t   *ngx_cached_time = &test_time;
volatile ngx_cycle_t  *ngx_cycle;

static const char *const  type_names[] = {
    "p256", "p384", "rsa2048", "rsa3072", "rsa4096"
};


static void ngx_autocert_order_finalize_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_order_poll_order_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_order_directory_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_order_poll_order_timer(ngx_event_t *ev);
static ngx_int_t ngx_autocert_order_finalize_csr(ngx_autocert_order_t *order);


static void
expect(int ok, const char *what)
{
    if (!ok) {
        printf("  not ok: %s\n", what);
        errors++;
    }
}


/* One line, cut where nginx cuts it: 64 bytes stand for the time and pid. */
void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
    va_list  args;
    u_char  *p, *last;

#ifdef ngx_src_file
    (void) filename;
#endif
    (void) level; (void) log; (void) err;

    p = (u_char *) logged + strlen(logged);
    assert(p + NGX_MAX_ERROR_STR < (u_char *) logged + sizeof(logged));
    last = p + NGX_MAX_ERROR_STR - 64;
    va_start(args, fmt);
    p = ngx_vslprintf(p, last, fmt, args);
    va_end(args);
    *p++ = '\n';
    *p = '\0';
}


/* Keys: every one is freed once, and its PEM is wiped before the next CSR. */
EVP_PKEY *
ngx_http_autocert_key_generate(ngx_uint_t type)
{
    assert(nkeys < KEYS && type < sizeof(type_names) / sizeof(type_names[0]));
    keys[nkeys].type = type;
    return (EVP_PKEY *) &keys[nkeys++];
}


void
ngx_http_autocert_key_free(EVP_PKEY *key)
{
    ((fake_key_t *) key)->freed++;
}


ngx_int_t
ngx_http_autocert_key_to_pem(ngx_pool_t *pool, EVP_PKEY *key, ngx_str_t *out)
{
    out->len = 32;
    out->data = ngx_pnalloc(pool, out->len);
    assert(out->data != NULL);
    memset(out->data, 'K', out->len);
    ((fake_key_t *) key)->pem = *out;
    return NGX_OK;
}


void
ngx_http_autocert_cleanse(ngx_str_t *s)
{
    if (s->len != 0) {
        memset(s->data, 0, s->len);
        s->len = 0;
    }
}


static ngx_uint_t
wiped(fake_key_t *key)
{
    size_t  i;

    for (i = 0; i < key->pem.len; i++) {
        if (key->pem.data[i] != 0) {
            return 0;
        }
    }
    return 1;
}


/* The "CSR" is the name of its key type. */
ngx_int_t
ngx_http_autocert_csr_der(ngx_pool_t *pool, EVP_PKEY *key, ngx_str_t *domain,
    ngx_str_t *out)
{
    (void) pool; (void) domain;
    out->data = (u_char *) type_names[((fake_key_t *) key)->type];
    out->len = strlen((char *) out->data);
    return NGX_OK;
}


ngx_int_t
ngx_http_autocert_base64url_encode(ngx_pool_t *pool, ngx_str_t *src,
    ngx_str_t *dst)
{
    (void) pool;
    *dst = *src;
    return NGX_OK;
}


#if (NGX_THREADS)

static ngx_int_t
ngx_autocert_keygen_is_rsa(ngx_uint_t type)
{
    return type >= NGX_HTTP_AUTOCERT_KEY_RSA2048;
}


static ngx_int_t
ngx_autocert_keygen_post(ngx_autocert_order_t *order, ngx_uint_t type)
{
    order->cert_key = ngx_http_autocert_key_generate(type);
    return ngx_autocert_order_finalize_csr(order);
}


static void
ngx_autocert_keygen_abandon(ngx_autocert_order_t *order)
{
    (void) order;
}

#endif


ngx_int_t
ngx_autocert_account_post(ngx_autocert_account_t *account, ngx_str_t *url,
    ngx_str_t *payload, ngx_autocert_acme_handler_pt handler, void *data)
{
    ngx_autocert_order_t  *order = data;
    ngx_uint_t             i;
    size_t                 len, skip;

    (void) account;
    assert(reply_handler == NULL);
    reply_handler = handler;
    reply_is_finalize = url == &order->finalize_url;

    if (!reply_is_finalize) {
        expect(url == &order->order_url && payload->len == 0,
               "the poll reads the order");
        return NGX_OK;
    }

    skip = sizeof("{\"csr\":\"") - 1;
    len = strlen(csrs);
    snprintf(csrs + len, sizeof(csrs) - len, "%s%.*s", len ? " " : "",
             (int) (payload->len - skip - 2), payload->data + skip);

    for (i = 0; i + 1 < nkeys; i++) {
        expect(keys[i].freed == 1, "an earlier key is freed once");
        expect(wiped(&keys[i]), "an earlier key's PEM is wiped");
    }
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_order_get(ngx_autocert_order_t *order, ngx_str_t *url,
    ngx_autocert_acme_handler_pt handler)
{
    (void) order; (void) url;
    expect(handler == ngx_autocert_order_directory_done, "directory first");
    return NGX_OK;
}


static void
ngx_autocert_order_directory_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    (void) req; (void) rc;
}


ngx_str_t *
ngx_autocert_acme_header(ngx_autocert_acme_request_t *req, const char *name)
{
    (void) req; (void) name;
    return NULL;
}


static ngx_uint_t
ngx_autocert_order_pqc_profile_matches(ngx_autocert_json_value_t *object,
    const ngx_str_t *profile)
{
    (void) object; (void) profile;
    return 1;
}


static ngx_int_t
ngx_autocert_order_download(ngx_autocert_order_t *order)
{
    expect(order->pqc || (order->cert_key == (EVP_PKEY *) &keys[nkeys - 1]
                          && order->cert_key_pem.len != 0
                          && !wiped(&keys[nkeys - 1])),
           "the key of the last CSR is there to be stored");
    downloads++;
    return NGX_OK;
}


static void
ngx_autocert_order_finish(ngx_autocert_order_t *order, ngx_int_t rc)
{
    (void) order;
    finished++;
    result = rc;
}


static void
ngx_autocert_order_orphan_hook(ngx_autocert_order_t *order)
{
    (void) order;
}


static void
ngx_autocert_order_unpublish(ngx_autocert_order_t *order)
{
    (void) order;
}


#undef ngx_add_timer
#undef ngx_del_timer
#define ngx_add_timer(ev, ms)  ((void) (ms), (ev)->timer_set = 1)
#define ngx_del_timer(ev)      ((ev)->timer_set = 0)
#include "key_fallback.inc"


/* The CA's answer to the request in flight. */
static void
answer(ngx_autocert_order_t *order)
{
    char                          body[256];
    const char                   *status;
    ngx_int_t                     rc = NGX_OK;
    ngx_uint_t                    i;
    ngx_autocert_acme_request_t   req = {0};
    ngx_autocert_acme_handler_pt  handler = reply_handler;

    req.pool = ngx_create_pool(4096, &test_log);
    assert(req.pool != NULL);
    req.log = &test_log;
    req.data = order;

    if (reply_is_finalize) {
        i = finalizes++;
        while (i >= REPLIES || (i > 0 && ca->finalize[i].body == NULL)) {
            i--;
        }
        req.status = ca->finalize[i].status;
        if (req.status == 0) {          /* cut off: what was read is there */
            req.status = 400;
            rc = NGX_ERROR;
        }
        req.body_out.data = (u_char *) ca->finalize[i].body;
        req.body_out.len = strlen(ca->finalize[i].body);
        answered_ok = req.status == 200;

    } else {
        status = polls < REPLIES ? ca->poll[polls] : NULL;
        if (status == NULL) {
            status = answered_ok ? "valid" : "ready";
        }
        polls++;
        req.status = 200;
        req.body_out.len = snprintf(body, sizeof(body),
                                    "{\"status\":\"%s\",\"certificate\":\"%s\"}",
                                    status, CERT_URL);
        req.body_out.data = (u_char *) body;
    }

    /* The body must not be read once the request pool is gone. */
    status = (char *) req.body_out.data;
    req.body_out.data = ngx_pnalloc(req.pool, req.body_out.len + 1);
    assert(req.body_out.data != NULL);
    memcpy(req.body_out.data, status, req.body_out.len);

    reply_handler = NULL;
    handler(&req, rc);
}


/* Run one order; stop_waiting ends it while it waits for its first poll. */
static int
run(const case_t *c, ngx_uint_t stop_waiting)
{
    char                    *p;
    ngx_uint_t               i, before = errors;
    ngx_autocert_order_t     order = {0};
    ngx_autocert_account_t   account = {0};

    ca = c;
    nkeys = finalizes = polls = finished = downloads = answered_ok = 0;
    memset(keys, 0, sizeof(keys));
    csrs[0] = logged[0] = '\0';
    reply_handler = NULL;
    result = NGX_DECLINED;

    ngx_str_set(&account.kid, "https://ca.example/acct/1");
    order.account = &account;
    order.log = &test_log;
    ngx_str_set(&order.domain, "a.example.com");
    order.pqc = c->pqc;
    order.key_default = c->key_type == 0;
    order.key_type = c->key_type ? c->key_type - 1 : NGX_HTTP_AUTOCERT_KEY_P384;

    /* Left over from an earlier use of the structure. */
    order.key_step = 1;
    order.csr_key_type = NGX_HTTP_AUTOCERT_KEY_RSA4096;

    if (ngx_autocert_order_start(&order) != NGX_OK) {
        expect(0, "order start");
        return 1;
    }
    ngx_str_set(&order.order_url, "https://ca.example/order/1");
    ngx_str_set(&order.finalize_url, "https://ca.example/order/1/finalize");
    ngx_str_set(&order.pqc_csr, "pq");

    expect(ngx_autocert_order_finalize(&order) == NGX_OK, "first finalize");

    while (!finished && !downloads && finalizes < 7) {
        if (reply_handler != NULL) {
            answer(&order);

        } else if (order.order_timer.timer_set) {
            if (stop_waiting) {
                break;
            }
            order.order_timer.timer_set = 0;
            order.order_timer.handler(&order.order_timer);

        } else {
            expect(0, "the order waits for something");
            break;
        }
    }

    if (stop_waiting) {
        expect(!finished && nkeys == 1 && keys[0].freed == 0,
               "stopped while the first key is still held");
    } else {
        expect(downloads == c->issued && finished == !c->issued
               && result == (c->issued ? NGX_DECLINED : NGX_ERROR), "outcome");
        expect(strcmp(csrs, c->csrs) == 0, "key type of every CSR");
        expect(order.key_type == (c->key_type ? c->key_type - 1
                                  : NGX_HTTP_AUTOCERT_KEY_P384),
               "the storage key type stays");
    }

    expect(c->log == NULL || strstr(logged, c->log) != NULL, "log line");
    expect(c->not_log == NULL || strstr(logged, c->not_log) == NULL,
           "line that must not be logged");
    p = strstr(logged, "finalize failed");
    expect(p == NULL || strstr(p + 1, "finalize failed") == NULL,
           "a failure is logged once");
    for (p = logged; *p; p++) {
        if ((u_char) *p < ' ' && *p != '\n') {
            expect(0, "no control byte in the log");
            break;
        }
    }

    /* What a refused PQ order keeps: after a 400 or 403 one poll, plus one to
     * see the certificate, and one retry if a second CSR went out. No key
     * step, no hold. */
    if (c->pqc) {
        i = c->finalize[0].status == 400 || c->finalize[0].status == 403;
        expect(polls == i + c->issued
               && order.finalize_retried == (finalizes == 2),
               "PQ: polls and retries");
        expect(!order.finalized && !order.key_step && !order.refused
               && order.retry_after == 0, "PQ: no key step, no hold");
    }

    /* The wipe is checked before the pool with the PEM goes. */
    if (nkeys > 0 && order.pool != NULL) {
        ngx_pool_t  *pool = order.pool;

        order.pool = NULL;
        ngx_autocert_order_free(&order);
        for (i = 0; i < nkeys; i++) {
            expect(keys[i].freed == 1, "every key is freed once");
            expect(wiped(&keys[i]), "every PEM is wiped");
        }
        ngx_destroy_pool(pool);
    } else {
        ngx_autocert_order_free(&order);
    }

    printf("%s %s (csrs: %s)\n", errors == before ? "PASS" : "FAIL", c->name,
           csrs);
    if (errors != before) {
        printf("  log: %.1200s\n", logged);
    }
    return errors != before;
}


/* autocert_key_type is set to this type. */
#define EXPLICIT(t)  .key_type = (t) + 1

static const case_t  cases[] = {
    { "accepted at once", { ACCEPT }, "p384", 1, NULL, "refused", {0}, 0, 0 },

    { "badCSR: P-256 in the same order", { BAD_CSR, ACCEPT }, "p384 p256", 1,
      STEP, "finalize got", {0}, 0, 0 },
    { "badPublicKey: P-256 in the same order",
      { { 400, PROBLEM("badPublicKey") }, ACCEPT }, "p384 p256", 1,
      " (badPublicKey: no); trying p256", NULL, {0}, 0, 0 },
    { "everything refused: one step", { BAD_CSR }, "p384 p256", 0,
      FINAL "400 (badCSR: no)" ADVICE, "finalize got", {0}, 0, 0 },

    /* Not a refusal of the key: P-384 again, as before. */
    { "malformed", { { 400, PROBLEM("malformed") }, ACCEPT }, "p384 p384", 1,
      "finalize got 400", "refused", {0}, 0, 0 },
    { "malformed twice", { { 400, PROBLEM("malformed") } }, "p384 p384", 0,
      FINAL "400 (malformed: no)\n", "autocert_key_type", {0}, 0, 0 },
    { "403 orderNotReady", { EARLY, ACCEPT }, "p384 p384", 1,
      "finalize got 403", "refused", {0}, 0, 0 },
    { "403 with badCSR", { { 403, PROBLEM("badCSR") } }, "p384 p384", 0,
      FINAL "403 (badCSR: no)\n", "autocert_key_type", {0}, 0, 0 },
    { "prefix of badCSR", { { 400, PROBLEM("badCS") } }, "p384 p384", 0,
      "(badCS: no)\n", "autocert_key_type", {0}, 0, 0 },
    { "longer than badCSR", { { 400, PROBLEM("badCSRs") } }, "p384 p384", 0,
      "(badCSRs: no)\n", "autocert_key_type", {0}, 0, 0 },
    { "wrong case", { { 400, PROBLEM("badcsr") } }, "p384 p384", 0,
      "(badcsr: no)\n", "autocert_key_type", {0}, 0, 0 },
    { "badCSR without the URN", { { 400, "{\"type\":\"badCSR\"}" } },
      "p384 p384", 0, "(badCSR)\n", "autocert_key_type", {0}, 0, 0 },
    { "the URN alone", { { 400, "{\"type\":\"" URN "\"}" } },
      "p384 p384", 0, "(" URN ")\n", "autocert_key_type", {0}, 0, 0 },
    { "type member twice",
      { { 400, "{\"type\":\"" URN "badCSR\",\"type\":\"" URN "badCSR\"}" } },
      "p384 p384", 0, FINAL "400\n", "autocert_key_type", {0}, 0, 0 },
    { "type is not a string", { { 400, "{\"type\":[\"" URN "badCSR\"]}" } },
      "p384 p384", 0, FINAL "400\n", "autocert_key_type", {0}, 0, 0 },
    { "empty type", { { 400, "{\"type\":\"\",\"detail\":\"no\"}" } },
      "p384 p384", 0, FINAL "400\n", "autocert_key_type", {0}, 0, 0 },
    { "no body", { { 400, "" } }, "p384 p384", 0, FINAL "400\n",
      "autocert_key_type", {0}, 0, 0 },
    { "not JSON", { { 400, "<html>" URN "badCSR</html>" } }, "p384 p384", 0,
      FINAL "400\n", "autocert_key_type", {0}, 0, 0 },
    { "JSON, not an object", { { 400, "[\"" URN "badCSR\"]" } }, "p384 p384",
      0, FINAL "400\n", "autocert_key_type", {0}, 0, 0 },
    { "server error", { { 500, PROBLEM("serverInternal") } }, "p384", 0,
      FINAL "500 (serverInternal: no)\n", "autocert_key_type", {0}, 0, 0 },
    { "answer cut off", { { 0, PROBLEM("badCSR") } }, "p384", 0,
      FINAL "400\n", "autocert_key_type", {0}, 0, 0 },

    /* A key type from the configuration is never replaced. */
    { "explicit p384", { BAD_CSR }, "p384 p384", 0,
      FINAL "400 (badCSR: no)" ADVICE, "refused", {0},
      EXPLICIT(NGX_HTTP_AUTOCERT_KEY_P384), 0 },
    { "explicit p256", { BAD_CSR }, "p256 p256", 0,
      FINAL "400 (badCSR: no)" ADVICE, "refused", {0},
      EXPLICIT(NGX_HTTP_AUTOCERT_KEY_P256), 0 },
    { "explicit rsa2048", { BAD_CSR }, "rsa2048 rsa2048", 0,
      FINAL "400 (badCSR: no)" ADVICE, "refused", {0},
      EXPLICIT(NGX_HTTP_AUTOCERT_KEY_RSA2048), 0 },
    /* A PQ order: the reason in both lines, no key step, no key advice. */
    { "ML-DSA-65 order", { BAD_CSR }, "pq pq", 0,
      FINAL "400 (badCSR: no)\n", "autocert_key_type", {0}, 0, 1 },
    { "PQ: the order turns invalid", { BAD_CSR }, "pq", 0,
      "finalize got 400 for \"a.example.com\" (badCSR: no); polling",
      "autocert_key_type", { "invalid" }, 0, 1 },
    { "PQ: 403, then accepted", { EARLY, ACCEPT }, "pq pq", 1,
      "finalize got 403 for \"a.example.com\" (orderNotReady: no); polling",
      "finalize failed", {0}, 0, 1 },
    { "PQ: no reason", { { 400, "" } }, "pq pq", 0, FINAL "400\n", "(",
      {0}, 0, 1 },
    { "PQ: server error", { { 500, PROBLEM("serverInternal") } }, "pq", 0,
      FINAL "500 (serverInternal: no)\n", "polling", {0}, 0, 1 },
    { "PQ: answer cut off", { { 0, PROBLEM("badCSR") } }, "pq", 0,
      FINAL "400\n", "badCSR", {0}, 0, 1 },
    { "PQ: quotes and control bytes in detail",
      { { 400, "{\"type\":\"" URN "badCSR\",\"detail\":"
               "\"a\\\"b\\r\\n[crit] c\\u0000\\u001b\"}" } }, "pq pq", 0,
      FINAL "400 (badCSR: a\\\"b\\r\\n[crit] c\\u0000\\u001B)\n", NULL,
      {0}, 0, 1 },

    /* The key step and the early retry do not use up each other. */
    { "early, then refused", { EARLY, BAD_CSR, ACCEPT }, "p384 p384 p256", 1,
      STEP, NULL, {0}, 0, 0 },
    { "refused, then early", { BAD_CSR, EARLY, ACCEPT }, "p384 p256 p256", 1,
      STEP, NULL, {0}, 0, 0 },
    { "early, refused, early: three at most", { EARLY, BAD_CSR, EARLY },
      "p384 p384 p256", 0, FINAL "403 (orderNotReady: no)\n", NULL, {0}, 0, 0 },
    { "refused, early, refused: three at most", { BAD_CSR, EARLY, BAD_CSR },
      "p384 p256 p256", 0, FINAL "400 (badCSR: no)" ADVICE, NULL, {0}, 0, 0 },

    /* What the order does after the refusal. */
    { "pending before ready", { BAD_CSR, ACCEPT }, "p384 p256", 1, STEP, NULL,
      { "pending", "processing", "ready" }, 0, 0 },
    { "CA cancels the order", { BAD_CSR }, "p384", 0,
      "order did not become valid after the CA refused its p384 key; "
      "set autocert_key_type p256\n", NULL, { "invalid" }, 0, 0 },
    { "invalid after P-256 went out", { BAD_CSR, ACCEPT }, "p384 p256", 0,
      "order did not become valid\n", NULL, { "ready", "invalid" }, 0, 0 },
    { "invalid without a refusal", { EARLY }, "p384", 0,
      "order did not become valid\n", "autocert_key_type", { "invalid" },
      0, 0 },
    { "CA issues after all: the P-384 key is stored", { BAD_CSR }, "p384", 1,
      STEP, NULL, { "valid" }, 0, 0 },

    /* The CA's text in the log. */
    { "quotes and control bytes in detail",
      { { 400, "{\"type\":\"" URN "badCSR\",\"detail\":"
               "\"a\\\"b\\r\\n[crit] c\\u0000\\u001b\"}" } }, "p384 p256", 0,
      " (badCSR: a\\\"b\\r\\n[crit] c\\u0000\\u001B)" ADVICE, NULL,
      {0}, 0, 0 },
    { "detail member twice",
      { { 400, "{\"type\":\"" URN "badCSR\",\"detail\":\"a\","
               "\"detail\":\"b\"}" } }, "p384 p256", 0,
      FINAL "400 (badCSR)" ADVICE, NULL, {0}, 0, 0 },
};


/* `n` members, one of them a badCSR type. */
static int
check_members(const char *name, ngx_uint_t n, const char *want,
    const char *log)
{
    char        body[2048];
    size_t      len;
    ngx_uint_t  i;
    case_t      c = { "", {{0}}, "", 0, NULL, NULL, {0}, 0, 0 };

    len = snprintf(body, sizeof(body), "{\"type\":\"" URN "badCSR\"");
    for (i = 1; i < n; i++) {
        len += snprintf(body + len, sizeof(body) - len, ",\"m%u\":0",
                        (unsigned) i);
    }
    snprintf(body + len, sizeof(body) - len, "}");

    c.name = name;
    c.finalize[0].status = 400;
    c.finalize[0].body = body;
    c.csrs = want;
    c.log = log;
    return run(&c, 0);
}


/* Type and detail of `n` control bytes each, logged as six bytes per byte. */
static int
check_cut(const char *name, const char *type, ngx_uint_t type_n, ngx_uint_t n,
    ngx_uint_t want_type, ngx_uint_t want, const char *want_csrs,
    const char *tail, ngx_uint_t pqc)
{
    static char  body[8192], log[2048];
    char        *p;
    ngx_uint_t   i;
    case_t       c = { "", {{0}}, "", 0, NULL, NULL, {0}, 0, 0 };

    p = body + sprintf(body, "{\"type\":\"" URN "%s", type);
    for (i = 0; i < type_n; i++) {
        p += sprintf(p, "\\u0001");
    }
    p += sprintf(p, "\",\"detail\":\"");
    for (i = 0; i < n; i++) {
        p += sprintf(p, "\\u0002");
    }
    sprintf(p, "\"}");

    p = log + sprintf(log, FINAL "400 (%s", type);
    for (i = 0; i < want_type; i++) {
        p += sprintf(p, "\\u0001");
    }
    p += sprintf(p, ": ");
    for (i = 0; i < want; i++) {
        p += sprintf(p, "\\u0002");
    }
    sprintf(p, ")%s", tail);

    c.name = name;
    c.finalize[0].status = 400;
    c.finalize[0].body = body;
    c.csrs = want_csrs;
    c.log = log;
    c.pqc = pqc;
    return run(&c, 0);
}


/* How many times the gate still says yes. */
static ngx_uint_t  gate_left;


static ngx_int_t
gate(ngx_autocert_order_t *order)
{
    (void) order;
    if (gate_left == 0) {
        return NGX_ERROR;
    }
    gate_left--;
    return NGX_OK;
}


/* may_commit is asked before each CSR goes out, after its key was made. */
static int
check_gate(const char *name, ngx_uint_t allow)
{
    ngx_uint_t                i, before = errors;
    ngx_int_t                 rc;
    ngx_pool_t               *pool;
    ngx_autocert_order_t      order = {0};
    ngx_autocert_account_t    account = {0};
    static const case_t       c = { "gate", { BAD_CSR }, "", 0, NULL, NULL,
        {0}, 0, 0 };

    ca = &c;
    nkeys = finalizes = polls = finished = downloads = answered_ok = 0;
    memset(keys, 0, sizeof(keys));
    csrs[0] = logged[0] = '\0';
    reply_handler = NULL;
    result = NGX_DECLINED;

    ngx_str_set(&account.kid, "https://ca.example/acct/1");
    order.account = &account;
    order.log = &test_log;
    ngx_str_set(&order.domain, "a.example.com");
    order.key_default = 1;
    order.key_type = NGX_HTTP_AUTOCERT_KEY_P384;
    order.may_commit = gate;
    gate_left = allow;

    test_log.log_level = NGX_LOG_INFO;  /* the refusal is an INFO line */
    order.refused = 1;          /* left over from an earlier order */
    if (ngx_autocert_order_start(&order) != NGX_OK) {
        expect(0, "order start");
        return 1;
    }
    expect(order.refused == 0, "start clears an earlier refusal");
    ngx_str_set(&order.order_url, "https://ca.example/order/1");
    ngx_str_set(&order.finalize_url, "https://ca.example/order/1/finalize");

    rc = ngx_autocert_order_finalize(&order);
    expect(rc == (allow ? NGX_OK : NGX_ERROR), "first finalize");

    while (rc == NGX_OK && !finished && finalizes < 3) {
        if (reply_handler != NULL) {
            answer(&order);

        } else if (order.order_timer.timer_set) {
            order.order_timer.timer_set = 0;
            order.order_timer.handler(&order.order_timer);

        } else {
            expect(0, "the order waits for something");
            break;
        }
    }

    expect(reply_handler == NULL, "no request is left");
    expect(strcmp(csrs, allow ? "p384" : "") == 0, "only allowed CSRs sent");
    expect(nkeys == allow + 1, "the key is made before the gate is asked");
    expect(order.refused == 1, "the refusal is recorded");
    expect(finished == allow && (!allow || result == NGX_ERROR),
           "a later refusal ends the order");
    expect(strstr(logged, "stopped before it was committed") != NULL,
           "log line");

    pool = order.pool;
    order.pool = NULL;
    ngx_autocert_order_free(&order);
    for (i = 0; i < nkeys; i++) {
        expect(keys[i].freed == 1 && wiped(&keys[i]), "keys freed and wiped");
    }
    ngx_destroy_pool(pool);
    test_log.log_level = NGX_LOG_NOTICE;

    printf("%s %s (csrs: %s)\n", errors == before ? "PASS" : "FAIL", name,
           csrs);
    return errors != before;
}


int
main(void)
{
    int                  failed = 0;
    ngx_uint_t           i;
    static const case_t  waiting = { "torn down before the first poll",
        { BAD_CSR }, "", 0, STEP, NULL, {0}, 0, 0 };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        failed |= run(&cases[i], 0);
    }

    failed |= run(&waiting, 1);
    failed |= check_members("64 members", 64, "p384 p256",
                            FINAL "400 (badCSR)" ADVICE);
    failed |= check_members("65 members", 65, "p384 p384", FINAL "400\n");
    failed |= check_cut("detail of 200 bytes", "badCSR", 0, 200, 0, 200,
                        "p384 p256", ADVICE, 0);
    failed |= check_cut("detail of 201 bytes", "badCSR", 0, 201, 0, 200,
                        "p384 p256", ADVICE, 0);
    failed |= check_cut("detail of 1000 bytes", "badCSR", 0, 1000, 0, 200,
                        "p384 p256", ADVICE, 0);
    failed |= check_cut("type and detail both too long", "", 100, 300, 32, 200,
                        "p384 p384", "\n", 0);
    failed |= check_cut("PQ: detail of 1000 bytes", "badCSR", 0, 1000, 0, 200,
                        "pq pq", "\n", 1);
    failed |= check_cut("PQ: type and detail both too long", "", 100, 300, 32,
                        200, "pq pq", "\n", 1);
    failed |= check_gate("finalize the gate refuses", 0);
    failed |= check_gate("P-256 second finalize the gate refuses", 1);
    return failed;
}
