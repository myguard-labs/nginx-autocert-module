/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Run the real authorization callback, JSON reader and pool copies; replace
 * only the actions that would publish, make an ACME request or finish an order.
 */

#include "ngx_autocert_alpn.h"
#include "ngx_autocert_challenge.h"
#include "ngx_autocert_json.h"
#include "ngx_autocert_order.h"
#include "ngx_http_autocert_crypto.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>


enum { PUBLISHED_HTTP = 1, PUBLISHED_ALPN = 2, PUBLISHED_DNS = 4,
       RESPONDED = 8, FINALIZED = 16, FAILED = 32 };

static unsigned  actions, visits, rescans, copy_calls, fail_copy;
static ngx_log_t test_log;
volatile ngx_cycle_t *ngx_cycle;


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
#ifdef ngx_src_file
    (void) filename;
#endif
    (void) level; (void) log; (void) err; (void) fmt;
}


static void
ngx_autocert_order_note_retry_after(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req)
{
    (void) order; (void) req;
}


static void
ngx_autocert_order_finish(ngx_autocert_order_t *order, ngx_int_t rc)
{
    (void) order;
    assert(rc == NGX_ERROR);
    actions |= FAILED;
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
    req.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL && req.pool != NULL);
    req.data = &order;
    req.status = 200;
    req.body_out.data = (u_char *) json;
    req.body_out.len = strlen(json);
    actions = visits = rescans = copy_calls = 0;
    fail_copy = fail_at;

    ngx_autocert_order_authz_done(&req, NGX_OK);

    ok = actions == want_actions && visits == want_visits;
    if (token != NULL) {
        snprintf(url, sizeof(url), "https://ca.example/%s", token);
        snprintf(keyauth, sizeof(keyauth), "%s.thumb", token);
        ok &= matches(order.token, token) && matches(order.challenge_url, url)
              && matches(order.keyauth, keyauth);
    }
    printf("%s %s (contract=%s actions=%u visits=%u rescans=%u)\n",
           ok && rescans == 0 ? "PASS" : "FAIL", name,
           ok ? "PASS" : "FAIL", actions, visits, rescans);
    ngx_destroy_pool(order.pool);
    return !ok || rescans != 0;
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
    return failed;
}
