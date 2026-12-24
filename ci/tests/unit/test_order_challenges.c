/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Run the real directory, newOrder, authorization, order poll and certificate
 * download callbacks, JSON reader and pool copies; replace only the actions
 * that would publish, make an ACME request, arm a timer or finish an order.
 */

#include "ngx_autocert_alpn.h"
#include "ngx_autocert_challenge.h"
#include "ngx_autocert_ident.h"
#include "ngx_autocert_json.h"
#include "ngx_autocert_order.h"
#include "ngx_autocert_shared.h"
#include "ngx_http_autocert_crypto.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


enum { PUBLISHED_HTTP = 1, PUBLISHED_ALPN = 2, PUBLISHED_DNS = 4,
       RESPONDED = 8, FINALIZED = 16, FAILED = 32, PAUSED = 64,
       SETTLED = 128 };

static unsigned  actions, visits, rescans, copy_calls, fail_copy;
static ngx_log_t test_log = { .log_level = NGX_LOG_INFO };
static char      logged[4096];      /* "<level>:<message>\n" per line */
volatile ngx_cycle_t *ngx_cycle;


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
    (void) log; (void) err;

    p = (u_char *) logged + strlen(logged);
    last = (u_char *) logged + sizeof(logged) - 2;
    p = ngx_slprintf(p, last, "%ui:", level);
    va_start(args, fmt);
    p = ngx_vslprintf(p, last, fmt, args);
    va_end(args);
    *p++ = '\n';
    *p = '\0';
}


static void
ngx_autocert_order_finish(ngx_autocert_order_t *order, ngx_int_t rc)
{
    /* The account may be freed with the order: poison it against later reads. */
    order->account = NULL;
    actions |= rc == NGX_OK ? SETTLED : FAILED;
}


static ngx_int_t
ngx_autocert_order_finalize(ngx_autocert_order_t *order)
{
    (void) order;
    actions |= FINALIZED;
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_order_respond(ngx_autocert_order_t *order)
{
    (void) order;
    actions |= RESPONDED;
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_order_publish_alpn(ngx_autocert_order_t *order)
{
    (void) order;
    actions |= PUBLISHED_ALPN;
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_order_publish_dns(ngx_autocert_order_t *order)
{
    (void) order;
    actions |= PUBLISHED_DNS;
    return NGX_OK;
}


ngx_int_t
ngx_autocert_challenge_set(ngx_shm_zone_t *zone, ngx_str_t *token,
    ngx_str_t *keyauth)
{
    (void) zone; (void) token; (void) keyauth;
    actions |= PUBLISHED_HTTP;
    return NGX_OK;
}


ngx_int_t
ngx_http_autocert_jwk_thumbprint(ngx_pool_t *pool, EVP_PKEY *key, ngx_str_t *out)
{
    (void) pool; (void) key;
    ngx_str_set(out, "thumb");
    return NGX_OK;
}


static ngx_int_t
visit(ngx_autocert_json_value_t *v, const char *key, ngx_str_t *out)
{
    if (strcmp(key, "type") == 0) {
        visits++;
    }
    return ngx_autocert_json_object_str(v, key, out);
}


static ngx_inline ngx_uint_t
count_from_head(ngx_autocert_json_value_t *v)
{
    rescans++;
    return ngx_autocert_json_array_count(v);
}


static ngx_inline ngx_autocert_json_value_t *
item_from_head(ngx_autocert_json_value_t *v, ngx_uint_t i)
{
    rescans++;
    return ngx_autocert_json_array_item(v, i);
}


static void *
order_alloc(ngx_pool_t *pool, size_t size)
{
    return ++copy_calls == fail_copy ? NULL : ngx_pnalloc(pool, size);
}


static ngx_time_t      test_time = { .sec = 1000000 };
volatile ngx_time_t   *ngx_cached_time = &test_time;
static ngx_msec_t      timer;              /* 0: none armed */
static ngx_str_t       retry_after_header;


ngx_str_t *
ngx_autocert_acme_header(ngx_autocert_acme_request_t *req, const char *name)
{
    (void) req; (void) name;
    return retry_after_header.len ? &retry_after_header : NULL;
}


static void
ngx_autocert_order_pause(ngx_autocert_order_t *order)
{
    (void) order;
    actions |= PAUSED;
}


static unsigned     downloads;


static ngx_int_t
ngx_autocert_order_download(ngx_autocert_order_t *order)
{
    (void) order;
    downloads++;
    return NGX_ERROR;
}


/* Reached only by a PQ order's 200 reply, which no case here sends. */
static ngx_int_t
ngx_autocert_order_unique_string(ngx_autocert_json_value_t *object,
    const ngx_str_t *key, ngx_str_t *value)
{
    (void) object; (void) key; (void) value;
    abort();
}


static ngx_uint_t
ngx_autocert_order_pqc_profile_matches(ngx_autocert_json_value_t *object,
    const ngx_str_t *profile)
{
    (void) object; (void) profile;
    abort();
}


static ngx_int_t ngx_autocert_order_dup(ngx_autocert_order_t *order,
    ngx_str_t *dst, ngx_str_t *src);


#undef ngx_add_timer
#define ngx_add_timer(ev, ms)  (timer = (ms))
#include "order_poll.inc"


/* The order poll's answer to a CA hold, as the account layer reports it. */
static int
check_poll(const char *name, ngx_uint_t pqc, ngx_uint_t status,
    ngx_int_t nonce_hold, const char *header, time_t earlier_hold,
    ngx_msec_t want_timer)
{
    static const char            pending[] = "{\"status\":\"pending\"}";
    int                          ok;
    ngx_autocert_order_t         order = {0};
    ngx_autocert_account_t       account = {0};
    ngx_autocert_acme_request_t  req = {0};

    order.log = &test_log;
    order.account = &account;
    order.pqc = pqc;
    order.retry_after = earlier_hold ? ngx_time() + earlier_hold : 0;
    ngx_str_set(&order.domain, "a.example.com");
    req.pool = ngx_create_pool(4096, &test_log);
    assert(req.pool != NULL);
    req.data = &order;
    req.status = status;
    req.nonce_retry_after = nonce_hold;
    req.body_out.data = (u_char *) pending;
    req.body_out.len = status == 200 ? sizeof(pending) - 1 : 0;
    retry_after_header.data = (u_char *) header;
    retry_after_header.len = header ? strlen(header) : 0;
    actions = 0;
    timer = 0;
    logged[0] = '\0';

    ngx_autocert_order_poll_order_done(&req, status ? NGX_OK : NGX_ERROR);

    ok = timer == want_timer
         && actions == (want_timer ? PAUSED : FAILED)
         && (strstr(logged, "long order poll hold") != NULL) == !want_timer;
    printf("%s %s (actions=%u timer=%lu)\n", ok ? "PASS" : "FAIL", name,
           actions, (unsigned long) timer);
    return !ok;
}


static int
check_poll_holds(void)
{
    int  failed;

    failed = check_poll("long nonce hold ends a classical order",
                        0, 0, 7200, NULL, 0, 0);
    failed |= check_poll("short nonce hold polls again",
                         0, 0, 5, NULL, 0, 5000);
    failed |= check_poll("long 503 hold ends a classical order",
                         0, 503, 0, "7200", 0, 0);
    failed |= check_poll("long nonce hold keeps a PQ order polling",
                         1, 0, 7200, NULL, 0, 7200000);
    failed |= check_poll("earlier hold does not end a good reply",
                         0, 200, 0, NULL, 7200, 7200000);
    return failed;
}


/* A finished order is downloaded only from a URL inside the URI grammar. */
static int
check_cert_url(const char *name, const char *cert_url, ngx_uint_t usable)
{
    char                         json[256];
    int                          ok;
    ngx_autocert_order_t         order = {0};
    ngx_autocert_account_t       account = {0};
    ngx_autocert_acme_request_t  req = {0};

    order.log = &test_log;
    order.account = &account;
    order.pool = ngx_create_pool(4096, &test_log);
    ngx_str_set(&order.domain, "a.example.com");
    req.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL && req.pool != NULL);
    req.data = &order;
    req.status = 200;
    snprintf(json, sizeof(json),
             "{\"status\":\"valid\",\"certificate\":\"%s\"}", cert_url);
    req.body_out.data = (u_char *) json;
    req.body_out.len = strlen(json);
    retry_after_header.len = 0;
    actions = downloads = 0;
    logged[0] = '\0';

    ngx_autocert_order_poll_order_done(&req, NGX_OK);

    /* The download stub fails, so both outcomes finish the order. */
    ok = downloads == usable && actions == FAILED
         && (strstr(logged, "invalid character") != NULL) == !usable
         && (order.cert_url.len != 0) == usable;
    printf("%s %s (downloads=%u)\n", ok ? "PASS" : "FAIL", name, downloads);
    ngx_destroy_pool(order.pool);
    return !ok;
}


static int
check_cert_urls(void)
{
    int  failed;

    failed = check_cert_url("certificate URL",
                            "https://ca.example/cert/a%2Fb?x=1", 1);
    failed |= check_cert_url("certificate URL with a space",
                             "https://ca.example/cert/a b", 0);
    failed |= check_cert_url("certificate URL with '<'",
                             "https://ca.example/cert/<", 0);
    failed |= check_cert_url("certificate URL with a fragment",
                             "https://ca.example/cert#1", 0);
    failed |= check_cert_url("certificate URL with a dot segment",
                             "https://ca.example/a/../cert", 0);
    failed |= check_cert_url("certificate URL with a bad escape",
                             "https://ca.example/cert/%zz", 0);
    failed |= check_cert_url("certificate URL with a cut escape",
                             "https://ca.example/cert/%2", 0);
    failed |= check_cert_url("certificate URL without a host",
                             "https://", 0);
    return failed;
}


/* Reached only past a successful download, which no case here has. */
static ngx_int_t
ngx_autocert_order_validate_cert(ngx_autocert_order_t *order, ngx_str_t *chain,
    ngx_str_t *url, ngx_autocert_pqc_validation_t *validation)
{
    (void) order; (void) chain; (void) url; (void) validation;
    abort();
}


static ngx_int_t
ngx_autocert_order_alt_collect(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req)
{
    (void) order; (void) req;
    abort();
}


static ngx_int_t
ngx_autocert_order_store(ngx_autocert_order_t *order)
{
    (void) order;
    abort();
}


static void
ngx_autocert_order_poll_order_timer(ngx_event_t *ev)
{
    (void) ev;
}


static ngx_msec_t
ngx_autocert_order_alt_jitter(ngx_msec_t base)
{
    return base;
}


static void
ngx_autocert_order_alt_timer(ngx_event_t *ev)
{
    (void) ev;
}


volatile ngx_msec_t  ngx_current_msec;

#include "order_lost.inc"


/* A reply saying the CA lost the account; the account layer has flagged it. */
static int
check_lost_poll(const char *name, ngx_uint_t lost, ngx_uint_t status,
    ngx_msec_t want_timer)
{
    int                          ok;
    ngx_autocert_order_t         order = {0};
    ngx_autocert_account_t       account = {0};
    ngx_autocert_acme_request_t  req = {0};

    order.log = &test_log;
    order.account = &account;
    account.lost = lost;
    order.order_poll_tries = 1;
    ngx_str_set(&order.domain, "a.example.com");
    req.pool = ngx_create_pool(4096, &test_log);
    assert(req.pool != NULL);
    req.data = &order;
    req.status = status;
    retry_after_header.len = 0;
    actions = 0;
    timer = 0;
    logged[0] = '\0';

    ngx_autocert_order_poll_order_done(&req, NGX_OK);

    ok = timer == want_timer
         && actions == (want_timer ? PAUSED : FAILED)
         && (strstr(logged, "no longer knows the account") != NULL) == !!lost;
    printf("%s %s (actions=%u timer=%lu)\n", ok ? "PASS" : "FAIL", name,
           actions, (unsigned long) timer);
    return !ok;
}


static int
check_lost_download(const char *name, ngx_uint_t lost, ngx_msec_t want_timer)
{
    int                          ok;
    ngx_autocert_order_t         order = {0};
    ngx_autocert_account_t       account = {0};
    ngx_autocert_acme_request_t  req = {0};

    order.log = &test_log;
    order.account = &account;
    account.lost = lost;
    ngx_str_set(&order.domain, "a.example.com");
    req.pool = ngx_create_pool(4096, &test_log);
    assert(req.pool != NULL);
    req.data = &order;
    req.status = 400;
    retry_after_header.len = 0;
    actions = 0;
    timer = 0;
    logged[0] = '\0';

    ngx_autocert_order_download_done(&req, NGX_OK);

    ok = timer == want_timer
         && actions == (want_timer ? PAUSED : FAILED);
    printf("%s %s (actions=%u timer=%lu)\n", ok ? "PASS" : "FAIL", name,
           actions, (unsigned long) timer);
    return !ok;
}


/* One alternate is still waiting when another one's reply lost the account. */
static int
check_lost_alternates(const char *name, ngx_uint_t lost, ngx_msec_t want_timer)
{
    int                     ok;
    ngx_autocert_order_t    order = {0};
    ngx_autocert_account_t  account = {0};

    order.log = &test_log;
    order.account = &account;
    account.lost = lost;
    ngx_str_set(&order.domain, "a.example.com");
    order.alt_n = 2;
    order.alt[0].state = NGX_AUTOCERT_ALT_QUARANTINED;
    order.alt[1].state = NGX_AUTOCERT_ALT_PENDING;
    order.alt[1].due = 60000;
    actions = 0;
    timer = 0;
    logged[0] = '\0';

    ngx_autocert_order_alt_next(&order);

    ok = timer == want_timer
         && actions == (want_timer ? PAUSED : SETTLED)
         && order.alt[1].state == (want_timer ? NGX_AUTOCERT_ALT_PENDING
                                              : NGX_AUTOCERT_ALT_ABANDONED);
    printf("%s %s (actions=%u timer=%lu)\n", ok ? "PASS" : "FAIL", name,
           actions, (unsigned long) timer);
    return !ok;
}


static int
check_lost_account(void)
{
    int  failed;

    failed = check_lost_poll("lost account ends the order after one poll",
                             1, 400, 0);
    failed |= check_lost_poll("plain 503 polls again", 0, 503,
                              NGX_AUTOCERT_ORDER_FIN_DELAY);
    failed |= check_lost_download("lost account ends the download", 1, 0);
    failed |= check_lost_download("plain 400 download re-polls the order", 0,
                                  NGX_AUTOCERT_ORDER_FIN_DELAY);
    failed |= check_lost_alternates("lost account abandons pending alternates",
                                    1, 0);
    failed |= check_lost_alternates("pending alternate is waited for", 0,
                                    60000);
    return failed;
}


/* Included before the probes, so the counts cover the selection loop only. */
#include "order_offers.inc"

#define ngx_autocert_json_object_str visit
#define ngx_autocert_json_array_count count_from_head
#define ngx_autocert_json_array_item item_from_head
#define ngx_pnalloc order_alloc
#include "order_challenges.inc"
#undef ngx_pnalloc


#define CHALLENGE(kind, token, status)                                        \
    "{\"type\":\"" kind "\",\"token\":\"" token "\",\"url\":\"https://ca.example/"   \
    token "\"" status "}"
#define PENDING ",\"status\":\"pending\""

static const char mixed[] = "{\"challenges\":["
    CHALLENGE("tls-alpn-01", "tls", PENDING) ","
    CHALLENGE("http-01", "done", ",\"status\":\"valid\"") ","
    "null,"
    CHALLENGE("http-01", "", PENDING) ","
    "{\"type\":\"http-01\",\"token\":\"no-url\"},"
    CHALLENGE("http-01", "first", "") ","
    CHALLENGE("http-01", "second", ",\"status\":false") ","
    CHALLENGE("dns-01", "dns", PENDING) "]}";


static int
matches(ngx_str_t value, const char *want)
{
    return value.data != NULL && value.len == strlen(want)
           && memcmp(value.data, want, value.len) == 0;
}


/* How the next check() starts and must end; reset by check(). */
static ngx_uint_t   fallback_in, status_in = 200;
static ngx_int_t    challenge_out = -1;      /* -1: unchanged */
static const char  *log_out;                 /* NULL: not compared */


static int
check(const char *name, const char *json, ngx_uint_t kind, unsigned fail_at,
    unsigned want_actions, unsigned want_visits, const char *token)
{
    char                         url[64], keyauth[32];
    int                          ok;
    ngx_autocert_order_t          order = {0};
    ngx_autocert_account_t        account = {0};
    ngx_autocert_acme_request_t   req = {0};

    order.log = &test_log;
    order.account = &account;
    order.pool = ngx_create_pool(4096, &test_log);
    order.challenge = kind;
    order.http01_fallback = fallback_in;
    /* The query can hold a secret: no log line may show it. */
    ngx_str_set(&order.directory_url, "https://ca.example/dir?token=s3cr3t");
    ngx_str_set(&order.domain, "a.example.com");
    req.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL && req.pool != NULL);
    req.data = &order;
    req.status = status_in;
    req.body_out.data = (u_char *) json;
    req.body_out.len = strlen(json);
    actions = visits = rescans = copy_calls = 0;
    fail_copy = fail_at;
    logged[0] = '\0';

    ngx_autocert_order_authz_done(&req, NGX_OK);

    ok = actions == want_actions && visits == want_visits;
    if (token != NULL) {
        snprintf(url, sizeof(url), "https://ca.example/%s", token);
        snprintf(keyauth, sizeof(keyauth), "%s.thumb", token);
        ok &= matches(order.token, token) && matches(order.challenge_url, url)
              && matches(order.keyauth, keyauth);
    }
    ok &= order.challenge == (challenge_out < 0 ? kind
                                                : (ngx_uint_t) challenge_out);
    if (log_out != NULL && strcmp(logged, log_out) != 0) {
        printf("log:  %swant: %s", logged, log_out);
        ok = 0;
    }
    fallback_in = 0;
    status_in = 200;
    challenge_out = -1;
    log_out = NULL;
    printf("%s %s (contract=%s actions=%u visits=%u rescans=%u)\n",
           ok && rescans == 0 ? "PASS" : "FAIL", name,
           ok ? "PASS" : "FAIL", actions, visits, rescans);
    ngx_destroy_pool(order.pool);
    return !ok || rescans != 0;
}


#define HTTP    CHALLENGE("http-01", "http", PENDING)
#define ALPN    CHALLENGE("tls-alpn-01", "tls", PENDING)
#define DNS     CHALLENGE("dns-01", "dns", PENDING)
#define LIST(items)  "{\"challenges\":[" items "]}"
#define X32     "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

#define TYPE_X32  "{\"type\":\"" X32 "\"}"
#define FIVE(s)   s ", " s ", " s ", " s ", " s

#define NOTICE  "6:autocert: CA \"https://ca.example/dir\" offers no "         \
    "tls-alpn-01 for \"a.example.com\", using http-01; set "                  \
    "\"autocert_challenge\" to choose the challenge\n"
#define UNUSABLE(want, offered)                                               \
    "4:autocert: CA \"https://ca.example/dir\" offers no usable " want        \
    " challenge for \"a.example.com\"; offered: " offered "\n"


/* The choice between the default tls-alpn-01 and http-01. */
static int
check_offers(void)
{
    int               failed;
    const ngx_uint_t  alpn = NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01;
    const ngx_uint_t  http = NGX_AUTOCERT_CHALLENGE_HTTP_01;

    fallback_in = NGX_AUTOCERT_HTTP01_PORT80;
    challenge_out = http;
    log_out = NOTICE;
    failed = check("default, CA without tls-alpn-01", LIST(DNS "," HTTP), alpn,
                   0, PUBLISHED_HTTP | RESPONDED, 2, "http");

    fallback_in = NGX_AUTOCERT_HTTP01_PORT80_OTHER;
    challenge_out = http;
    log_out = NOTICE "6:autocert: http-01 is in use but only servers without "
              "autocert listen on port 80; they must redirect or proxy "
              "/.well-known/acme-challenge/ to a server with autocert on\n";
    failed |= check("fallback, port 80 without autocert", LIST(HTTP), alpn,
                    0, PUBLISHED_HTTP | RESPONDED, 1, "http");

    fallback_in = NGX_AUTOCERT_HTTP01_PORT80_NONE;
    challenge_out = http;
    log_out = NOTICE "5:autocert: http-01 is in use but no server listens on "
              "port 80; validation fails unless port 80 is forwarded to a "
              "server with autocert on\n";
    failed |= check("fallback, no port 80", LIST(HTTP), alpn,
                    0, PUBLISHED_HTTP | RESPONDED, 1, "http");

    fallback_in = NGX_AUTOCERT_HTTP01_PORT80_NONE;
    log_out = "";
    failed |= check("default, both offered", LIST(HTTP "," ALPN), alpn,
                    0, PUBLISHED_ALPN | RESPONDED, 2, "tls");

    log_out = UNUSABLE("tls-alpn-01", "dns-01, http-01");
    failed |= check("explicit tls-alpn-01 stays", LIST(DNS "," HTTP), alpn,
                    0, FAILED, 2, NULL);

    fallback_in = NGX_AUTOCERT_HTTP01_PORT80;
    log_out = UNUSABLE("tls-alpn-01 or http-01", "dns-01");
    failed |= check("default, neither offered", LIST(DNS), alpn,
                    0, FAILED, 1, NULL);

    fallback_in = NGX_AUTOCERT_HTTP01_PORT80;
    log_out = UNUSABLE("tls-alpn-01 or http-01", "none");
    failed |= check("default, nothing offered", LIST(""), alpn,
                    0, FAILED, 0, NULL);

    /* Listed but already failed: a retry with another type is not wanted. */
    fallback_in = NGX_AUTOCERT_HTTP01_PORT80;
    log_out = UNUSABLE("tls-alpn-01", "tls-alpn-01, http-01");
    failed |= check("default, tls-alpn-01 listed as invalid",
                    LIST(CHALLENGE("tls-alpn-01", "tls",
                                   ",\"status\":\"invalid\"") "," HTTP), alpn,
                    0, FAILED, 2, NULL);

    fallback_in = NGX_AUTOCERT_HTTP01_PORT80;
    challenge_out = http;
    log_out = UNUSABLE("http-01", "http-01");
    failed |= check("fallback, http-01 listed as invalid",
                    LIST(CHALLENGE("http-01", "http",
                                   ",\"status\":\"invalid\"")), alpn,
                    0, FAILED, 1, NULL);

    /* The PQ record of a reused authorization names the type too. */
    fallback_in = NGX_AUTOCERT_HTTP01_PORT80;
    challenge_out = http;
    failed |= check("reused authorization over http-01",
                    "{\"status\":\"valid\",\"challenges\":[" HTTP "]}", alpn,
                    0, FINALIZED, 0, NULL);

    fallback_in = NGX_AUTOCERT_HTTP01_PORT80;
    failed |= check("reused authorization over tls-alpn-01",
                    "{\"status\":\"valid\",\"challenges\":[" ALPN "]}", alpn,
                    0, FINALIZED, 0, NULL);

    /* CA text: escaped, cut to 32 bytes, a non-string type skipped. */
    log_out = UNUSABLE("tls-alpn-01", "a\\nb\\u001B, " X32);
    failed |= check("offered types are escaped and cut",
                    LIST("{\"type\":\"a\\nb\\u001b\"},{\"type\":7},null,"
                         "{\"type\":\"" X32 "yy\"}"), alpn,
                    0, FAILED, 4, NULL);

    /* A long list ends early instead of overrunning the buffer. */
    log_out = UNUSABLE("tls-alpn-01", FIVE(X32) ", " FIVE(X32));
    failed |= check("offered list is bounded",
                    LIST(FIVE(TYPE_X32) "," FIVE(TYPE_X32) "," FIVE(TYPE_X32)),
                    alpn, 0, FAILED, 15, NULL);

    status_in = 500;
    fallback_in = NGX_AUTOCERT_HTTP01_PORT80;
    log_out = "4:autocert: could not read the authorization for "
              "\"a.example.com\" (status 500)\n";
    failed |= check("HTTP error, no fallback", LIST(HTTP), alpn,
                    0, FAILED, 0, NULL);

    return failed;
}


static char  posted[512];


ngx_int_t
ngx_autocert_account_post(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_str_t *payload, ngx_autocert_acme_handler_pt handler, void *data)
{
    (void) acct; (void) url; (void) handler; (void) data;
    assert(payload->len < sizeof(posted));
    memcpy(posted, payload->data, payload->len);
    posted[payload->len] = '\0';
    return NGX_OK;
}


static void
ngx_autocert_order_new_order_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    (void) req; (void) rc;
    abort();
}


#if (NGX_THREADS)
/* Only a PQ order generates its key this early. */
static ngx_int_t
ngx_autocert_keygen_post(ngx_autocert_order_t *order, ngx_uint_t kind)
{
    (void) order; (void) kind;
    abort();
}
#endif


#include "order_directory.inc"


#define DIRECTORY(meta)                                                       \
    "{\"newOrder\":\"https://ca.example/new\"" meta "}"
#define PROFILES(value)  DIRECTORY(",\"meta\":{\"profiles\":" value "}")
#define LISTED           PROFILES("{\"classic\":\"c\",\"shortlived\":\"s\"}")
#define MEMBERS_8(p)                                                          \
    "\"" p "0\":\"\",\"" p "1\":\"\",\"" p "2\":\"\",\"" p "3\":\"\","          \
    "\"" p "4\":\"\",\"" p "5\":\"\",\"" p "6\":\"\",\"" p "7\":\"\","


/* The profile an order asks for; configured NULL: autocert_profile not set. */
static int
check_profile(const char *name, const char *domain, const char *configured,
    const char *json, const char *want)
{
    char                         body[256];
    int                          ok;
    ngx_uint_t                   chosen;
    ngx_autocert_order_t         order = {0};
    ngx_autocert_account_t       account = {0};
    ngx_autocert_acme_request_t  req = {0};

    order.log = &test_log;
    order.account = &account;
    order.pool = ngx_create_pool(4096, &test_log);
    order.domain.data = (u_char *) domain;
    order.domain.len = strlen(domain);
    order.profile.data = (u_char *) configured;
    order.profile.len = configured ? strlen(configured) : 0;
    req.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL && req.pool != NULL);
    req.data = &order;
    req.status = 200;
    req.body_out.data = (u_char *) json;
    req.body_out.len = strlen(json);
    retry_after_header.len = 0;
    actions = 0;
    logged[0] = posted[0] = '\0';

    ngx_autocert_order_directory_done(&req, NGX_OK);

    snprintf(body, sizeof(body),
             "{%s%s%s\"identifiers\":[{\"type\":\"%s\",\"value\":\"%s\"}]}",
             want ? "\"profile\":\"" : "", want ? want : "",
             want ? "\"," : "",
             strspn(domain, "0123456789abcdef.:") == strlen(domain)
             ? "ip" : "dns", domain);
    chosen = want != NULL && configured == NULL;
    ok = actions == 0 && strcmp(posted, body) == 0
         && (strstr(logged, "offers profile \"shortlived\"") != NULL) == chosen;
    printf("%s %s (%s)\n", ok ? "PASS" : "FAIL", name, posted);
    ngx_destroy_pool(order.pool);
    return !ok;
}


static int
check_profiles(void)
{
    int  failed;

    failed = check_profile("IPv4 name, profile listed", "192.0.2.1", NULL,
                           LISTED, "shortlived");
    failed |= check_profile("IPv6 name, profile listed", "2001:db8::1", NULL,
                            LISTED, "shortlived");
    failed |= check_profile("IP name, other profiles only", "192.0.2.1", NULL,
                            PROFILES("{\"classic\":\"c\"}"), NULL);
    failed |= check_profile("IP name, no profiles", "192.0.2.1", NULL,
                            DIRECTORY(",\"meta\":{}"), NULL);
    failed |= check_profile("IP name, no meta", "192.0.2.1", NULL,
                            DIRECTORY(""), NULL);
    failed |= check_profile("DNS name, profile listed", "a.example.com", NULL,
                            LISTED, NULL);
    failed |= check_profile("explicit profile wins", "192.0.2.1", "classic",
                            LISTED, "classic");
    failed |= check_profile("explicit empty profile wins", "192.0.2.1", "",
                            LISTED, NULL);

    /* Malformed lists choose nothing, and the order still goes out. */
    failed |= check_profile("profiles is an array", "192.0.2.1", NULL,
                            PROFILES("[\"shortlived\"]"), NULL);
    failed |= check_profile("profiles is a string", "192.0.2.1", NULL,
                            PROFILES("\"shortlived\""), NULL);
    failed |= check_profile("meta is null", "192.0.2.1", NULL,
                            DIRECTORY(",\"meta\":null"), NULL);
    failed |= check_profile("description is not a string", "192.0.2.1", NULL,
                            PROFILES("{\"shortlived\":1}"), NULL);
    failed |= check_profile("profile listed twice", "192.0.2.1", NULL,
                            PROFILES("{\"shortlived\":\"a\","
                                     "\"shortlived\":\"b\"}"), NULL);
    failed |= check_profile("longer profile name", "192.0.2.1", NULL,
                            PROFILES("{\"shortlived2\":\"a\"}"), NULL);
    failed |= check_profile("64 profiles", "192.0.2.1", NULL,
                            PROFILES("{" MEMBERS_8("a") MEMBERS_8("b")
                                     MEMBERS_8("c") MEMBERS_8("d")
                                     MEMBERS_8("e") MEMBERS_8("f")
                                     MEMBERS_8("g")
                                     "\"h0\":\"\",\"h1\":\"\",\"h2\":\"\","
                                     "\"h3\":\"\",\"h4\":\"\",\"h5\":\"\","
                                     "\"h6\":\"\",\"shortlived\":\"s\"}"),
                            "shortlived");
    failed |= check_profile("65 profiles", "192.0.2.1", NULL,
                            PROFILES("{" MEMBERS_8("a") MEMBERS_8("b")
                                     MEMBERS_8("c") MEMBERS_8("d")
                                     MEMBERS_8("e") MEMBERS_8("f")
                                     MEMBERS_8("g") MEMBERS_8("h")
                                     "\"shortlived\":\"s\"}"), NULL);
    return failed;
}


int
main(void)
{
    int failed;

    /* Keep both probes available to run this test against the indexed loop. */
    (void) count_from_head;
    (void) item_from_head;

    failed = check("first usable HTTP", mixed, NGX_AUTOCERT_CHALLENGE_HTTP_01,
                   0, PUBLISHED_HTTP | RESPONDED, 6, "first");
    failed |= check("URL copy failure falls through", mixed,
                    NGX_AUTOCERT_CHALLENGE_HTTP_01, 2,
                    PUBLISHED_HTTP | RESPONDED, 7, "second");
    failed |= check("ALPN stops at head", mixed, NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01,
                    0, PUBLISHED_ALPN | RESPONDED, 1, "tls");
    failed |= check("DNS reaches tail and waits", mixed,
                    NGX_AUTOCERT_CHALLENGE_DNS_01, 0, PUBLISHED_DNS, 8, "dns");
    failed |= check("no matching challenge", "{\"challenges\":["
                    CHALLENGE("dns-01", "dns", PENDING) "]}",
                    NGX_AUTOCERT_CHALLENGE_HTTP_01, 0, FAILED, 1, NULL);
    failed |= check("empty array", "{\"challenges\":[]}", 0, 0, FAILED, 0, NULL);
    failed |= check("not an array", "{\"challenges\":{}}", 0, 0, FAILED, 0, NULL);
    failed |= check("missing array", "{}", 0, 0, FAILED, 0, NULL);
    failed |= check("invalid response", "{", 0, 0, FAILED, 0, NULL);
    failed |= check("valid authorization", "{\"status\":\"valid\",\"challenges\":[]}",
                    0, 0, FINALIZED, 0, NULL);
    return failed | check_offers() | check_poll_holds() | check_cert_urls()
           | check_lost_account() | check_profiles();
}
