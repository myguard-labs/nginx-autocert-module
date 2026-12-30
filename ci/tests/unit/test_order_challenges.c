/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Run the real directory, newOrder, authorization, challenge, finalize, order
 * poll and certificate download callbacks, the poll timers, the resume of a
 * waiting order, JSON reader and pool copies. Stub the challenge stores,
 * transport, event loop and external DNS hook.
 */

#include "ngx_autocert_alpn.h"
#include "ngx_autocert_challenge.h"
#include "ngx_autocert_ident.h"
#include "ngx_autocert_json.h"
#include "ngx_autocert_order.h"
#include "ngx_autocert_pqpolicy.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_timeconv.h"
#include "ngx_http_autocert_conf.h"
#include "ngx_http_autocert_crypto.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>


enum { PUBLISHED_HTTP = 1, PUBLISHED_ALPN = 2, PUBLISHED_DNS = 4,
       RESPONDED = 8, FINALIZED = 16, FAILED = 32, PAUSED = 64,
       SETTLED = 128, WAITING = 256, UNPUBLISHED = 512, RESTRICTED = 1024 };

static unsigned  actions, visits, rescans, copy_calls, fail_copy;
static ngx_log_t test_log = { .log_level = NGX_LOG_INFO };
static ngx_shm_zone_t  test_zone;
static ngx_int_t       alpn_rc = NGX_OK;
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
    if (p >= last) {
        return;                 /* full: keep what is there */
    }
    p = ngx_slprintf(p, last, "%ui:", level);
    va_start(args, fmt);
    p = ngx_vslprintf(p, last, fmt, args);
    va_end(args);
    *p++ = '\n';
    *p = '\0';
}


static void
test_order_done(ngx_autocert_order_t *order, ngx_int_t rc)
{
    /* The account may be freed with the order: poison it against later reads. */
    order->account = NULL;
    actions |= rc == NGX_OK ? SETTLED : rc == NGX_AGAIN ? WAITING : FAILED;
}


static ngx_int_t
ngx_autocert_order_finalize(ngx_autocert_order_t *order)
{
    (void) order;
    actions |= FINALIZED;
    return NGX_OK;
}


ngx_int_t
ngx_autocert_alpn_publish_answer(ngx_shm_zone_t *zone, ngx_str_t *identifier,
    ngx_str_t *keyauth, ngx_log_t *log, uint64_t *publication)
{
    (void) zone; (void) log;
    assert(identifier->len != 0 && keyauth->len != 0 && *publication == 0);
    actions |= PUBLISHED_ALPN;
    if (alpn_rc == NGX_OK) {
        *publication = 42;
    }
    return alpn_rc;
}


/* A strict order's answer is restricted while it is published and before the
 * CA is told; anything else sets no flag, which fails the caller's check. */
static ngx_int_t  restrict_rc = NGX_OK;

ngx_int_t
ngx_autocert_alpn_restrict(ngx_shm_zone_t *zone, ngx_str_t *domain,
    uint64_t publication)
{
    assert(zone == &test_zone && domain->len != 0 && publication == 42);
    if ((actions & (PUBLISHED_ALPN | RESPONDED)) == PUBLISHED_ALPN) {
        actions |= RESTRICTED;
    }
    return restrict_rc;
}


static void ngx_autocert_order_dns_delay_start(ngx_autocert_order_t *order);


static ngx_int_t
ngx_autocert_order_publish_dns(ngx_autocert_order_t *order)
{
    actions |= PUBLISHED_DNS;
    order->dns_set = 1;
    ngx_autocert_order_dns_delay_start(order);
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
    (void) req;
    return retry_after_header.len
           && ngx_strcasecmp((u_char *) name, (u_char *) "Retry-After") == 0
           ? &retry_after_header : NULL;
}


static void ngx_autocert_order_pause(ngx_autocert_order_t *order);

/* Existing poll probes observe every yield point, including classical orders. */
static void
observe_pause(ngx_autocert_order_t *order)
{
    actions |= PAUSED;
    ngx_autocert_order_pause(order);
}


static unsigned     downloads;


static ngx_int_t
ngx_autocert_order_download(ngx_autocert_order_t *order)
{
    (void) order;
    downloads++;
    return NGX_ERROR;
}


/* Every PQ reply here is for the profile that was asked for. */
static ngx_uint_t
ngx_autocert_order_pqc_profile_matches(ngx_autocert_json_value_t *object,
    const ngx_str_t *profile)
{
    (void) object; (void) profile;
    return 1;
}


ngx_int_t
ngx_autocert_challenge_remove(ngx_shm_zone_t *zone, ngx_str_t *token)
{
    assert(zone == &test_zone && token->len != 0);
    assert(!(actions & UNPUBLISHED));
    actions |= UNPUBLISHED;
    return NGX_OK;
}


ngx_str_t
ngx_autocert_alpn_name(const ngx_str_t *identifier, u_char *buf)
{
    (void) buf;
    return *identifier;
}


ngx_int_t
ngx_autocert_alpn_release(ngx_shm_zone_t *zone, ngx_str_t *domain,
    uint64_t publication)
{
    assert(zone == &test_zone && domain->len != 0 && publication == 42);
    assert(!(actions & UNPUBLISHED));
    actions |= UNPUBLISHED;
    return NGX_OK;
}


static void
ngx_autocert_order_orphan_hook(ngx_autocert_order_t *order)
{
    assert(order->dns_hook_pid == 0 || order->dns_hook_pid == NGX_INVALID_PID);
}


#if (NGX_THREADS)
static void
ngx_autocert_keygen_abandon(ngx_autocert_order_t *order)
{
    (void) order;
}
#endif


static unsigned  hooks_removed;


/* Only the end of an order with hooks gets here: publish_dns is a stub. */
static ngx_int_t
ngx_autocert_order_dns_hook(ngx_autocert_order_t *order, ngx_keyval_t *conf,
    ngx_uint_t is_add)
{
    assert(!is_add && order->dns_set && conf == &order->dns_hook_remove);
    hooks_removed++;
    return NGX_OK;
}


/* The real timers, sliced below: they post through the stub. */
static void ngx_autocert_order_finish(ngx_autocert_order_t *order, ngx_int_t rc);
static ngx_int_t ngx_autocert_order_gate(ngx_autocert_order_t *order);
static void ngx_autocert_order_unpublish(ngx_autocert_order_t *order);
static void ngx_autocert_order_respond_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_order_poll_timer(ngx_event_t *ev);
static void ngx_autocert_order_poll_order_timer(ngx_event_t *ev);
static void ngx_autocert_order_poll_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_order_poll_order_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static ngx_msec_t ngx_autocert_order_poll_delay(ngx_autocert_order_t *order,
    ngx_msec_t normal);
static ngx_int_t ngx_autocert_order_dup(ngx_autocert_order_t *order,
    ngx_str_t *dst, ngx_str_t *src);


/* The order never looks inside its key. */
static u_char                        test_key;
static unsigned                      keys_freed, posts, fail_pem, fail_post;
static ngx_str_t                     post_url;
static ngx_autocert_acme_handler_pt  post_handler;
static char                          posted[512];


void
ngx_http_autocert_key_free(EVP_PKEY *key)
{
    assert(key == (EVP_PKEY *) &test_key);
    keys_freed++;
}


ngx_int_t
ngx_http_autocert_key_to_pem(ngx_pool_t *pool, EVP_PKEY *key, ngx_str_t *out)
{
    static ngx_str_t  pem = ngx_string("PEM");

    assert(key == (EVP_PKEY *) &test_key);
    if (fail_pem) {
        return NGX_ERROR;
    }
    out->len = pem.len;
    out->data = ngx_pstrdup(pool, &pem);
    return NGX_OK;
}


void
ngx_http_autocert_cleanse(ngx_str_t *s)
{
    ngx_str_null(s);
}


ngx_int_t
ngx_autocert_account_post(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_str_t *payload, ngx_autocert_acme_handler_pt handler, void *data)
{
    (void) acct; (void) data;
    assert(payload->len < sizeof(posted));
    if (payload->len != 0) {
        ngx_memcpy(posted, payload->data, payload->len);
    }
    posted[payload->len] = '\0';
    posts++;
    post_url = *url;
    post_handler = handler;
    if (handler == ngx_autocert_order_respond_done) {
        actions |= RESPONDED;
    }
    return fail_post ? NGX_ERROR : NGX_OK;
}


static void
test_add_timer(ngx_event_t *ev, ngx_msec_t delay)
{
    ev->timer_set = 1;
    timer = delay;
}


static void
test_del_timer(ngx_event_t *ev)
{
    assert(ev->timer_set);
    ev->timer_set = 0;
    timer = 0;
}


#undef ngx_add_timer
#undef ngx_del_timer
#define ngx_add_timer test_add_timer
#define ngx_del_timer test_del_timer
#define ngx_autocert_order_pause observe_pause
#include "order_poll.inc"
#undef ngx_autocert_order_pause
#include "order_challenge_lifecycle.inc"


/* The order poll's answer to a CA hold, as the account layer reports it. */
static int
check_poll(const char *name, ngx_uint_t pqc, ngx_uint_t status,
    ngx_int_t nonce_hold, const char *header, time_t earlier_hold,
    ngx_msec_t want_timer)
{
    static const char            pending[] = "{\"status\":\"pending\"}";
    int                          ok;
    ngx_autocert_order_t         order = { .handler = test_order_done };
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
    ngx_autocert_order_t         order = { .handler = test_order_done };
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


/* Reached only past a successful download, which only check_store() and
 * check_refused_cert() have. */
static unsigned    downloaded, stores;
static ngx_int_t   store_result;
static ngx_int_t   refuse_cert;

static ngx_int_t
ngx_autocert_order_validate_cert(ngx_autocert_order_t *order, ngx_str_t *chain,
    ngx_str_t *url, ngx_autocert_pqc_validation_t *validation)
{
    (void) order; (void) chain; (void) url; (void) validation;
    if (refuse_cert) {
        return refuse_cert;
    }
    if (!downloaded) {
        abort();
    }
    return NGX_OK;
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
    if (!downloaded) {
        abort();
    }
    stores++;
    return store_result;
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

#define ngx_autocert_order_pause observe_pause
#include "order_lost.inc"
#undef ngx_autocert_order_pause


/* A reply saying the CA lost the account; the account layer has flagged it. */
static int
check_lost_poll(const char *name, ngx_uint_t lost, ngx_uint_t status,
    ngx_msec_t want_timer)
{
    int                          ok;
    ngx_autocert_order_t         order = { .handler = test_order_done };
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
    ngx_autocert_order_t         order = { .handler = test_order_done };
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
    ngx_autocert_order_t    order = { .handler = test_order_done };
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


/* What the driver answers about the downloaded pair, asked before the store. */
static ngx_int_t  storable;
static unsigned   asked;

static ngx_int_t
order_storable(ngx_autocert_order_t *order)
{
    asked++;
    assert(stores == 0 && order->cert_chain.len != 0);
    return storable;
}


/* Only NGX_OK lets a validated pair replace the stored files. A refusal also
 * tells the driver to wait longer; no answer, or a failed write, does not. */
static int
check_store(const char *name, ngx_uint_t hook, ngx_int_t answer,
    unsigned want_stores, unsigned want_actions)
{
    int                          ok;
    ngx_autocert_order_t         order = { .handler = test_order_done };
    ngx_autocert_account_t       account = {0};
    ngx_autocert_acme_request_t  req = {0};

    order.log = &test_log;
    order.account = &account;
    order.on_store = hook ? order_storable : NULL;
    ngx_str_set(&order.domain, "a.example.com");
    order.pool = ngx_create_pool(4096, &test_log);
    req.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL && req.pool != NULL);
    req.data = &order;
    req.status = 200;
    ngx_str_set(&req.body_out, "chain");
    retry_after_header.len = 0;
    actions = stores = asked = 0;
    storable = answer;
    downloaded = 1;

    ngx_autocert_order_download_done(&req, NGX_OK);

    downloaded = 0;
    ngx_destroy_pool(order.pool);
    ok = asked == hook && stores == want_stores && actions == want_actions
         && order.cert_refused == (hook && answer == NGX_DECLINED);
    printf("%s %s (asked=%u stores=%u actions=%u refused=%lu)\n",
           ok ? "PASS" : "FAIL", name, asked, stores, actions,
           (unsigned long) order.cert_refused);
    return !ok;
}


static int
check_stores(void)
{
    int  failed;

    failed = check_store("accepted pair is stored", 1, NGX_OK, 1, SETTLED);
    failed |= check_store("refused pair is not stored", 1, NGX_DECLINED, 0,
                          FAILED);
    failed |= check_store("no answer: not stored", 1, NGX_ERROR, 0, FAILED);
    failed |= check_store("nobody to ask: stored", 0, NGX_ERROR, 1, SETTLED);
    store_result = NGX_ERROR;
    failed |= check_store("accepted pair cannot be written", 1, NGX_OK, 1,
                          FAILED);
    store_result = NGX_OK;
    return failed;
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


static ngx_uint_t  fresh_reply_nonce;
static ngx_uint_t  reply_broken;  /* the status arrived, the body did not */


/* Send one reply to the order through the real callback. */
static void
reply(ngx_autocert_order_t *order, ngx_autocert_acme_handler_pt callback,
    ngx_uint_t status, const char *body, const char *header,
    ngx_int_t nonce_hold)
{
    ngx_autocert_acme_request_t  req = {0};

    req.pool = ngx_create_pool(4096, &test_log);
    assert(req.pool != NULL);
    req.data = order;
    req.status = status;
    req.nonce_retry_after = nonce_hold;
    req.fresh_nonce = fresh_reply_nonce;
    req.body_out.data = (u_char *) body;
    req.body_out.len = strlen(body);
    retry_after_header.data = (u_char *) header;
    retry_after_header.len = header ? strlen(header) : 0;
    actions = 0;
    timer = 0;

    callback(&req, status && !reply_broken ? NGX_OK : NGX_ERROR);
}


/* Only a certificate that was issued and cannot be used tells the driver to
 * wait longer; a download that fails has not shown that there is one, and a
 * check that ran out of memory has not shown that it cannot be used. */
static int
check_refused_cert(void)
{
    int                     ok, failed = 0;
    ngx_uint_t              i;
    ngx_autocert_order_t    order;
    ngx_autocert_account_t  account = {0};
    static const struct {
        const char  *name;
        ngx_uint_t   status, refused;
        ngx_int_t    verdict;
    } cases[] = {
        { "download fails", 404, 0, NGX_ABORT },
        { "issued certificate is refused", 200, 1, NGX_ABORT },
        { "issued certificate cannot be checked", 200, 0, NGX_ERROR },
    };

    for (i = 0; i < 2 * sizeof(cases) / sizeof(cases[0]); i++) {
        ngx_memzero(&order, sizeof(order));
        order.handler = test_order_done;
        order.log = &test_log;
        order.account = &account;
        order.pqc = i / 3;
        order.pool = ngx_create_pool(4096, &test_log);
        assert(order.pool != NULL);
        ngx_str_set(&order.domain, "a.example.com");

        refuse_cert = cases[i % 3].verdict;
        reply(&order, ngx_autocert_order_download_done, cases[i % 3].status,
              "not a certificate", NULL, 0);
        refuse_cert = 0;

        ok = actions == FAILED && order.cert_refused == cases[i % 3].refused;
        printf("%s %s%s (actions=%u refused=%lu)\n", ok ? "PASS" : "FAIL",
               i / 3 ? "PQ " : "", cases[i % 3].name, actions,
               (unsigned long) order.cert_refused);
        failed |= !ok;
        ngx_destroy_pool(order.pool);
    }

    return failed;
}


enum { POLL, DOWNLOAD, DOWNLOAD_AGAIN };


/* An order whose finalize was answered with `finalize` gets a hold. */
static int
check_hold(const char *name, ngx_uint_t finalize, int step, ngx_uint_t lost,
    ngx_uint_t status, ngx_int_t nonce_hold, const char *header, unsigned want,
    ngx_msec_t want_timer)
{
    int                     ok;
    ngx_autocert_order_t    order = { .handler = test_order_done };
    ngx_autocert_account_t  account = {0};

    order.log = &test_log;
    order.account = &account;
    ngx_str_set(&order.domain, "a.example.com");
    logged[0] = '\0';

    reply(&order, ngx_autocert_order_finalize_done, finalize, "{}", NULL, 0);
    assert(actions == PAUSED && timer == NGX_AUTOCERT_ORDER_FIN_DELAY);

    order.download_retried = step == DOWNLOAD_AGAIN;
    account.lost = lost;
    reply(&order, step == POLL ? ngx_autocert_order_poll_order_done
                               : ngx_autocert_order_download_done,
          status, "", header, nonce_hold);

    ok = actions == want && timer == want_timer;
    printf("%s %s (actions=%u timer=%lu)\n", ok ? "PASS" : "FAIL", name,
           actions, (unsigned long) timer);
    return !ok;
}


static int
check_holds(void)
{
    int  failed;

    failed = check_hold("poll hold keeps a finalized order", 200, POLL, 0,
                        429, 0, "7200", WAITING, 0);
    failed |= check_hold("poll 429 without a delay keeps it", 200, POLL, 0,
                         429, 0, NULL, WAITING, 0);
    failed |= check_hold("nonce hold before the poll keeps it", 200, POLL, 0,
                         0, 7200, NULL, WAITING, 0);
    failed |= check_hold("download hold keeps it", 200, DOWNLOAD, 0,
                         503, 0, "7200", WAITING, 0);
    failed |= check_hold("nonce hold before the download keeps it", 200,
                         DOWNLOAD, 0, 0, 7200, NULL, WAITING, 0);
    failed |= check_hold("second download hold keeps it", 200,
                         DOWNLOAD_AGAIN, 0, 503, 0, "7200", WAITING, 0);
    failed |= check_hold("second download 429 keeps it", 200,
                         DOWNLOAD_AGAIN, 0, 429, 0, NULL, WAITING, 0);

    failed |= check_hold("poll hold without a finalize ends the order", 403,
                         POLL, 0, 429, 0, "7200", FAILED, 0);
    failed |= check_hold("download hold without a finalize ends it", 403,
                         DOWNLOAD, 0, 503, 0, "7200", FAILED, 0);
    failed |= check_hold("second download hold without a finalize ends it",
                         403, DOWNLOAD_AGAIN, 0, 503, 0, "7200", FAILED, 0);

    failed |= check_hold("poll hold of a lost account ends it", 200, POLL, 1,
                         429, 0, "7200", FAILED, 0);
    failed |= check_hold("download hold of a lost account ends it", 200,
                         DOWNLOAD, 1, 503, 0, "7200", FAILED, 0);
    failed |= check_hold("download 404 ends it", 200, DOWNLOAD, 0, 404, 7200,
                         NULL, FAILED, 0);

    failed |= check_hold("poll waits 10 s", 200, POLL, 0, 429, 0, "10",
                         PAUSED, 10000);
    failed |= check_hold("download waits 10 s", 200, DOWNLOAD, 0, 503, 0,
                         "10", PAUSED, 10000);
    failed |= check_hold("second download hold of 10 s ends it", 200,
                         DOWNLOAD_AGAIN, 0, 503, 0, "10", FAILED, 0);
    failed |= check_hold("poll hold of 11 s keeps it", 200, POLL, 0, 429, 0,
                         "11", WAITING, 0);
    return failed;
}


#define STATUS(status)  "{\"status\":\"" status "\"}"
#define PLAIN_DELAY     1000            /* ms, both polls without a wait */

static const ngx_autocert_acme_handler_pt  answers[] = {
    ngx_autocert_order_respond_done, ngx_autocert_order_poll_done,
    ngx_autocert_order_finalize_done, ngx_autocert_order_poll_order_done
};

enum { RESPOND, AUTHZ, FINALIZE, ORDER };


/* The HTTP-date `secs` from now. */
static const char *
date_in(time_t secs)
{
    static char  text[64];
    struct tm    tm;
    time_t       when = ngx_time() + secs;

    assert(gmtime_r(&when, &tm) != NULL);
    assert(strftime(text, sizeof(text), "%a, %d %b %Y %H:%M:%S GMT", &tm) > 0);
    return text;
}


/* One answer to an order. `hold` is how long the driver must leave its name
 * alone afterwards, 0 for no hold. */
static int
check_wait(const char *name, int step, ngx_uint_t pqc, ngx_uint_t finalized,
    ngx_uint_t status, const char *body, const char *header, unsigned want,
    ngx_msec_t want_timer, time_t hold)
{
    int                     ok;
    ngx_autocert_order_t    order = { .handler = test_order_done };
    ngx_autocert_account_t  account = {0};

    order.log = &test_log;
    order.account = &account;
    order.pqc = pqc;
    order.finalized = finalized;
    ngx_str_set(&order.domain, "a.example.com");
    logged[0] = '\0';

    if (want & UNPUBLISHED) {
        order.challenge_set = 1;
        order.challenge_zone = &test_zone;
        ngx_str_set(&order.token, "http");
    }
    reply(&order, answers[step], status, body, header, 0);

    ok = actions == want && timer == want_timer
         && order.retry_after == (hold ? ngx_time() + hold : 0);
    printf("%s wait: %s (step=%d actions=%u timer=%lu hold=%ld)\n",
           ok ? "PASS" : "FAIL", name, step, actions, (unsigned long) timer,
           order.retry_after ? (long) (order.retry_after - ngx_time()) : 0);
    return !ok;
}


/* Every step: an answer that is not final yet, with a wait up to 10 s, with
 * a wait that only a PQ order sits out, and without a usable one. */
static int
check_step_waits(int step, const char *unfinished)
{
    int                 failed;
    char                label[64];
    size_t              i;
    ngx_uint_t          fin = step == ORDER;
    static const char  *none[] = { NULL, "0", "-5", "soon", "5 s", "" };

    failed = check_wait("5 s", step, 0, fin, 200, unfinished, "5",
                        PAUSED, 5000, 0);
    failed |= check_wait("date in 5 s", step, 0, fin, 200, unfinished,
                         date_in(5), PAUSED, 5000, 0);
    failed |= check_wait("10 s", step, 0, fin, 200, unfinished, "10",
                         PAUSED, 10000, 0);
    failed |= check_wait("PQ 299 s", step, 1, 0, 200, unfinished, "299",
                         PAUSED, 299000, 0);
    failed |= check_wait("PQ 7200 s", step, 1, 0, 200, unfinished, "7200",
                         PAUSED, 300000, 0);
    failed |= check_wait("PQ, a count too large to parse", step, 1, 0, 200,
                         unfinished, "99999999999999999999", PAUSED, 300000,
                         0);
    failed |= check_wait("date in the past", step, 0, fin, 200, unfinished,
                         date_in(-5), PAUSED, PLAIN_DELAY, 0);
    for (i = 0; i < sizeof(none) / sizeof(none[0]); i++) {
        snprintf(label, sizeof(label), "unusable: %s",
                 none[i] ? none[i] : "no header");
        failed |= check_wait(label, step, 0, fin, 200, unfinished, none[i],
                             PAUSED, PLAIN_DELAY, 0);
    }
    return failed;
}


/* A wait on a successful answer counts for at most 300 s. An accepted order
 * parks for that long; a PQ order waits it outside the slot. */
static int
check_wait_cap(void)
{
    int     failed, step;
    size_t  i;
    static const struct {
        const char  *delta;
        time_t       secs, counted;
    } waits[] = {
        { "299", 299, 299 }, { "300", 300, 300 }, { "301", 301, 300 },
        { "86400", 86400, 300 }
    };

    failed = 0;
    for (i = 0; i < sizeof(waits) / sizeof(waits[0]); i++) {
        for (step = FINALIZE; step <= ORDER; step++) {
            failed |= check_wait(waits[i].delta, step, 0, 1, 200,
                                 STATUS("processing"), waits[i].delta, WAITING,
                                 0, waits[i].counted);
            failed |= check_wait("the same as a date", step, 0, 1, 200,
                                 STATUS("processing"), date_in(waits[i].secs),
                                 WAITING, 0, waits[i].counted);
        }
        for (step = RESPOND; step <= AUTHZ; step++) {
            failed |= check_wait(waits[i].delta, step, 1, 0, 200,
                                 STATUS("pending"), waits[i].delta, PAUSED,
                                 (ngx_msec_t) waits[i].counted * 1000, 0);
            failed |= check_wait("the same as a date", step, 1, 0, 200,
                                 STATUS("pending"), date_in(waits[i].secs),
                                 PAUSED, (ngx_msec_t) waits[i].counted * 1000,
                                 0);
        }
    }

    /* A 429 or 503 is no hint: it keeps the limit of a day. */
    failed |= check_wait("503 for an order, a day", ORDER, 0, 1, 503, "",
                         "86400", WAITING, 0, 86400);
    failed |= check_wait("429 for a challenge, a day", RESPOND, 0, 0, 429, "",
                         "86400", FAILED, 0, 86400);
    return failed;
}


static int
check_waits(void)
{
    int  failed, step;

    failed = check_step_waits(RESPOND, STATUS("processing"));
    failed |= check_step_waits(AUTHZ, STATUS("pending"));
    failed |= check_step_waits(FINALIZE, STATUS("processing"));
    failed |= check_step_waits(ORDER, STATUS("processing"));

    /* The challenge stays published and the order in its slot. */
    for (step = RESPOND; step <= AUTHZ; step++) {
        failed |= check_wait("11 s for an authorization", step, 0, 0, 200,
                             STATUS("pending"), "11", PAUSED, 10000, 0);
        failed |= check_wait("date in 7200 s for an authorization", step, 0, 0,
                             200, STATUS("processing"), date_in(7200), PAUSED,
                             10000, 0);
    }

    /* The CA has the CSR: the order leaves the slot and is continued. */
    for (step = FINALIZE; step <= ORDER; step++) {
        failed |= check_wait("11 s for an order", step, 0, 1, 200,
                             STATUS("processing"), "11", WAITING, 0, 11);
        failed |= check_wait("date in 7200 s for an order", step, 0, 1, 200,
                             STATUS("processing"), date_in(7200), WAITING, 0,
                             300);
    }
    failed |= check_wait("order without an accepted CSR", ORDER, 0, 0, 200,
                         STATUS("processing"), "7200", PAUSED, 10000, 0);

    /* Nothing is in progress: the header changes nothing. */
    failed |= check_wait("202 for a decided challenge", RESPOND, 0, 0, 202,
                         STATUS("valid"), "7200", PAUSED, PLAIN_DELAY, 0);
    failed |= check_wait("challenge without a status", RESPOND, 0, 0, 200,
                         "{}", "7200", PAUSED, PLAIN_DELAY, 0);
    failed |= check_wait("challenge 400", RESPOND, 0, 0, 400, "", "7200",
                         PAUSED, PLAIN_DELAY, 0);
    failed |= check_wait("valid authorization", AUTHZ, 0, 0, 200,
                         STATUS("valid"), "7200", UNPUBLISHED | FINALIZED, 0,
                         0);
    failed |= check_wait("invalid authorization", AUTHZ, 0, 0, 200,
                         STATUS("invalid"), "7200", FAILED, 0, 0);
    failed |= check_wait("finalize answered valid", FINALIZE, 0, 0, 200,
                         STATUS("valid"), "7200", PAUSED, PLAIN_DELAY, 0);
    failed |= check_wait("finalize answered without JSON", FINALIZE, 0, 0, 200,
                         "", "7200", PAUSED, PLAIN_DELAY, 0);
    failed |= check_wait("pending order", ORDER, 0, 1, 200, STATUS("pending"),
                         "7200", PAUSED, PLAIN_DELAY, 0);
    failed |= check_wait("ready order", ORDER, 0, 0, 200, STATUS("ready"),
                         "7200", FINALIZED, 0, 0);
    failed |= check_wait("invalid order", ORDER, 0, 1, 200, STATUS("invalid"),
                         "7200", FAILED, 0, 0);

    /* A 202 or a broken 200 is no usable poll answer: no wait is taken. */
    failed |= check_wait("202 for an order", ORDER, 0, 1, 202,
                         STATUS("processing"), "7200", PAUSED, PLAIN_DELAY, 0);
    failed |= check_wait("202 for an authorization", AUTHZ, 0, 0, 202,
                         STATUS("pending"), "7200", FAILED, 0, 0);
    reply_broken = 1;
    failed |= check_wait("broken 200 for an order", ORDER, 0, 1, 200,
                         STATUS("processing"), "7200", PAUSED, PLAIN_DELAY, 0);
    failed |= check_wait("broken 200 for an authorization", AUTHZ, 0, 0, 200,
                         STATUS("pending"), "7200", FAILED, 0, 0);
    failed |= check_wait("broken 200 for a challenge", RESPOND, 0, 0, 200,
                         STATUS("pending"), "7200", FAILED, 0, 0);
    failed |= check_wait("broken 200 for finalize", FINALIZE, 0, 0, 200,
                         STATUS("processing"), "7200", FAILED, 0, 0);
    reply_broken = 0;

    /* A 429 or 503 still holds the name itself. */
    failed |= check_wait("429 for a challenge", RESPOND, 0, 0, 429, "", "5",
                         FAILED, 0, 5);
    failed |= check_wait("503 for an authorization", AUTHZ, 0, 0, 503, "",
                         "7200", FAILED, 0, 7200);
    failed |= check_wait("429 for finalize", FINALIZE, 0, 0, 429, "", NULL,
                         FAILED, 0, 60);
    failed |= check_wait("429 for an order", ORDER, 0, 1, 429, "", "5",
                         PAUSED, 5000, 5);
    failed |= check_wait("503 for an order", ORDER, 0, 1, 503, "", "7200",
                         WAITING, 0, 7200);
    return failed;
}


/* The log an operator reads tells an order the CA is still working on from an
 * answer it cannot use: only the second logs an error. error NULL: none. */
static int
check_answer_log(const char *name, int step, ngx_uint_t pqc,
    ngx_uint_t status, const char *body, unsigned want, const char *error)
{
    int   failed;
    char  level[8];

    failed = check_wait(name, step, pqc, step == ORDER, status, body, NULL,
                        want, want == PAUSED ? PLAIN_DELAY : 0, 0);
    snprintf(level, sizeof(level), "%d:", NGX_LOG_ERR);

    if (error == NULL
        ? strncmp(logged, level, strlen(level)) == 0
          || strstr(logged, "finalize failed") != NULL
          || strstr(logged, "did not become valid") != NULL
        : strncmp(logged, level, strlen(level)) != 0
          || strstr(logged, error) == NULL)
    {
        printf("FAIL log: %s (\"%s\")\n", name, logged);
        return 1;
    }
    printf("PASS log: %s\n", name);
    return failed;
}


static int
check_status_logs(void)
{
    int  failed;

    failed = check_answer_log("order still processing", ORDER, 0, 200,
                              STATUS("processing"), PAUSED, NULL);
    failed |= check_answer_log("PQ order still processing", ORDER, 1, 200,
                               STATUS("processing"), PAUSED, NULL);
    failed |= check_answer_log("PQ finalize accepted, processing", FINALIZE, 1,
                               200, STATUS("processing"), PAUSED, NULL);
    failed |= check_answer_log("suspicious order status", ORDER, 0, 200,
                               STATUS("surprise"), FAILED,
                               "order did not become valid");
    failed |= check_answer_log("suspicious PQ order status", ORDER, 1, 200,
                               STATUS("surprise"), FAILED,
                               "order did not become valid");
    failed |= check_answer_log("suspicious PQ finalize answer", FINALIZE, 1,
                               200, STATUS("surprise"), FAILED,
                               "no usable ML-DSA order");
    failed |= check_answer_log("PQ finalize answered without JSON", FINALIZE,
                               1, 200, "", FAILED, "no usable ML-DSA order");
    /* The CA's words stay out of the line. */
    if (strstr(logged, "surprise") != NULL) {
        printf("FAIL log: CA text quoted\n");
        failed = 1;
    }
    return failed;
}


/* An order that stays unfinished for ever: run its real timers and answer each
 * poll with the same wait until it gives up. `seconds` is what it armed. */
static int
check_budget(const char *name, int step, ngx_uint_t pqc, ngx_uint_t status,
    const char *body, const char *header, unsigned want_polls,
    unsigned long want_seconds)
{
    int                     ok;
    unsigned                sent, before;
    unsigned long           seconds;
    ngx_event_t            *ev;
    ngx_autocert_order_t    order = { .handler = test_order_done };
    ngx_autocert_account_t  account = {0};

    order.log = &test_log;
    order.account = &account;
    order.pqc = pqc;
    ngx_str_set(&order.domain, "a.example.com");
    logged[0] = '\0';
    ev = step <= AUTHZ ? &order.poll_timer : &order.order_timer;

    reply(&order, answers[step], status, status == 200 ? body : "", header, 0);

    for (sent = 0, seconds = 0; timer != 0 && sent < 1000; sent++) {
        seconds += timer / 1000;
        before = posts;
        actions = 0;
        timer = 0;
        ev->handler(ev);
        if (posts == before) {
            break;
        }
        reply(&order, post_handler, 200, body, header, 0);
    }

    ok = actions == FAILED && sent == want_polls && seconds == want_seconds;
    printf("%s budget: %s (polls=%u seconds=%lu actions=%u)\n",
           ok ? "PASS" : "FAIL", name, sent, seconds, actions);
    return !ok;
}


/* Waits spend the 180 polls, so a classical order leaves the slot after about
 * three minutes either way. A PQ order waits outside it and spends one poll per
 * 20 s begun: a poll phase of hinted waits ends after at most about an hour. */
static int
check_budgets(void)
{
    int  failed;

    failed = check_budget("authorization, no wait", RESPOND, 0, 200,
                          STATUS("pending"), NULL, 180, 181);
    failed |= check_budget("authorization, 10 s", RESPOND, 0, 200,
                           STATUS("pending"), "10", 18, 181);
    failed |= check_budget("authorization, 3600 s", RESPOND, 0, 200,
                           STATUS("pending"), "3600", 18, 181);
    failed |= check_budget("accepted order, no wait", FINALIZE, 0, 200,
                           STATUS("processing"), NULL, 180, 180);
    failed |= check_budget("accepted order, 10 s", FINALIZE, 0, 200,
                           STATUS("processing"), "10", 18, 180);
    failed |= check_budget("order not yet accepted, 7200 s", FINALIZE, 0, 403,
                           STATUS("processing"), "7200", 18, 172);
    failed |= check_budget("PQ authorization, 300 s", RESPOND, 1, 200,
                           STATUS("pending"), "300", 12, 12 * 300 + 1);
    failed |= check_budget("PQ authorization, 10 s", RESPOND, 1, 200,
                           STATUS("pending"), "10", 180, 180 * 10 + 1);
    failed |= check_budget("PQ authorization, 30 s", RESPOND, 1, 200,
                           STATUS("pending"), "30", 90, 90 * 30 + 1);
    failed |= check_budget("PQ accepted order, 300 s", FINALIZE, 1, 200,
                           STATUS("processing"), "300", 12, 12 * 300);
    /* The last wait would leave no poll, so it is not sat out. */
    failed |= check_budget("PQ accepted order, 130 s", FINALIZE, 1, 200,
                           STATUS("processing"), "130", 25, 25 * 130 + 1);
    failed |= check_budget("accepted order, 7 s", FINALIZE, 0, 200,
                           STATUS("processing"), "7", 25, 25 * 7 + 1);
    return failed;
}


/* Resume a waiting order and answer its one request. */
static int
check_resume(const char *name, ngx_uint_t status, const char *body,
    const char *header, unsigned want, unsigned want_downloads,
    ngx_msec_t want_timer)
{
    int                     ok;
    ngx_int_t               rc;
    ngx_str_t               url = ngx_string("https://ca.example/order/1");
    ngx_autocert_order_t    order = { .handler = test_order_done };
    ngx_autocert_account_t  account = {0};

    order.log = &test_log;
    order.account = &account;
    ngx_str_set(&account.kid, "https://ca.example/acct/1");
    ngx_str_set(&order.domain, "a.example.com");
    /* Leftovers that the reset must clear. */
    order.retry_after = ngx_time() + 7200;
    order.order_poll_tries = NGX_AUTOCERT_ORDER_FIN_POLL_MAX;
    order.download_retried = 1;
    posts = keys_freed = downloads = 0;
    logged[0] = '\0';

    posted[0] = 'x';
    rc = ngx_autocert_order_resume(&order, &url, (EVP_PKEY *) &test_key, 42);

    ok = rc == NGX_OK && posts == 1 && posted[0] == '\0' && keys_freed == 0
         && post_handler == ngx_autocert_order_poll_order_done
         && post_url.len == url.len && post_url.data != url.data
         && ngx_strncmp(post_url.data, url.data, url.len) == 0
         && order.cert_key == (EVP_PKEY *) &test_key
         && order.cert_key_pem.len == 3 && order.finalize_url.len == 0
         && order.retry_after == 0 && order.order_poll_tries == 0
         && order.download_retried == 0
         && order.order_timer.handler == ngx_autocert_order_poll_order_timer
         && order.order_timer.data == &order && order.order_timer.cancelable;
    assert(rc == NGX_OK);

    reply(&order, post_handler, status, body, header, 0);

    ok = ok && actions == want && downloads == want_downloads
         && timer == want_timer && posts == 1 && order.parked_at == 42;
    printf("%s %s (rc=%ld posts=%u actions=%u downloads=%u timer=%lu)\n",
           ok ? "PASS" : "FAIL", name, (long) rc, posts, actions, downloads,
           (unsigned long) timer);
    ngx_destroy_pool(order.pool);
    return !ok;
}


/* A resume that cannot start frees the key it was given, once. */
static int
check_resume_fails(const char *name, unsigned pem, unsigned post,
    ngx_uint_t no_kid)
{
    int                     ok;
    ngx_int_t               rc;
    ngx_str_t               url = ngx_string("https://ca.example/order/1");
    ngx_autocert_order_t    order = { .handler = test_order_done };
    ngx_autocert_account_t  account = {0};

    order.log = &test_log;
    order.account = &account;
    if (!no_kid) {
        ngx_str_set(&account.kid, "https://ca.example/acct/1");
    }
    ngx_str_set(&order.domain, "a.example.com");
    posts = keys_freed = actions = 0;
    logged[0] = '\0';
    fail_pem = pem;
    fail_post = post;

    rc = ngx_autocert_order_resume(&order, &url, (EVP_PKEY *) &test_key, 42);

    fail_pem = fail_post = 0;
    ok = rc == NGX_ERROR && keys_freed == 1 && order.cert_key == NULL
         && order.pool == NULL && order.cert_key_pem.data == NULL
         && posts == post && actions == 0;
    printf("%s %s (rc=%ld freed=%u)\n", ok ? "PASS" : "FAIL", name, (long) rc,
           keys_freed);
    return !ok;
}


static int
check_resumes(void)
{
    int  failed;

    failed = check_resume("resumed valid order downloads", 200,
                          "{\"status\":\"valid\",\"certificate\":"
                          "\"https://ca.example/cert/1\"}", NULL,
                          FAILED /* the download stub */, 1, 0);
    failed |= check_resume("resumed processing order polls again", 200,
                           "{\"status\":\"processing\"}", NULL, PAUSED, 0,
                           NGX_AUTOCERT_ORDER_FIN_DELAY);
    failed |= check_resume("resumed processing order waits 5 s", 200,
                           "{\"status\":\"processing\"}", "5", PAUSED, 0, 5000);
    failed |= check_resume("resumed processing order waits again", 200,
                           "{\"status\":\"processing\"}", "7200", WAITING, 0,
                           0);
    failed |= check_resume("resumed order waits again", 503, "", "7200",
                           WAITING, 0, 0);
    failed |= check_resume("resumed order that is gone ends", 404, "", NULL,
                           FAILED, 0, 0);
    failed |= check_resume("resumed order survives a 500", 500, "", NULL,
                           PAUSED, 0, NGX_AUTOCERT_ORDER_FIN_DELAY);
    failed |= check_resume("resumed invalid order ends", 200,
                           "{\"status\":\"invalid\"}", NULL, FAILED, 0, 0);
    failed |= check_resume_fails("resume without an account", 0, 0, 1);
    failed |= check_resume_fails("resume without a PEM key", 1, 0, 0);
    failed |= check_resume_fails("resume without a request", 0, 1, 0);
    return failed;
}


/* A new finalize makes a new key, which the CA has not accepted yet. */
static int
check_refinalize(void)
{
    int                     ok;
    ngx_autocert_order_t    order = { .handler = test_order_done };
    ngx_autocert_account_t  account = {0};

    order.log = &test_log;
    order.account = &account;
    order.key_type = order.csr_key_type = NGX_HTTP_AUTOCERT_KEY_P384;
    order.key_default = 1;
    ngx_str_set(&order.domain, "a.example.com");
    logged[0] = '\0';

    reply(&order, ngx_autocert_order_finalize_done, 200, "{}", NULL, 0);
    reply(&order, ngx_autocert_order_poll_order_done, 200,
          "{\"status\":\"ready\"}", NULL, 0);
    ok = actions == FINALIZED;
    reply(&order, ngx_autocert_order_finalize_done, 400,
          "{\"type\":\"urn:ietf:params:acme:error:badPublicKey\"}", NULL, 0);
    ok = ok && actions == PAUSED;
    reply(&order, ngx_autocert_order_poll_order_done, 429, "", "7200", 0);
    ok = ok && actions == FAILED;
    printf("%s a new finalize starts unaccepted (actions=%u)\n",
           ok ? "PASS" : "FAIL", actions);
    return !ok;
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
    ngx_autocert_order_t          order = { .handler = test_order_done };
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


static void ngx_autocert_order_new_order_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static ngx_int_t ngx_autocert_order_get_authz(ngx_autocert_order_t *order);

static void
ngx_autocert_order_load_replaces(ngx_autocert_order_t *order, ngx_pool_t *scratch)
{
    (void) scratch;
    ngx_str_set(&order->replaces, "AQID.AIE");
}


static unsigned  keygens;

#if (NGX_THREADS)
/* Only a PQ order generates its key this early. */
static ngx_int_t
ngx_autocert_keygen_post(ngx_autocert_order_t *order, ngx_uint_t kind)
{
    (void) order; (void) kind;
    keygens++;
    return NGX_AGAIN;
}
#endif


#include "order_directory.inc"


static unsigned  new_order_charged;

static void
count_new_order(ngx_autocert_order_t *order)
{
    (void) order;
    new_order_charged++;
}


static int
check_replaces(const char *label, const char *directory, ngx_uint_t status,
    const char *problem, unsigned expect_replaces, unsigned expect_retry,
    ngx_uint_t fresh)
{
    ngx_autocert_order_t    order = {0};
    ngx_autocert_account_t  account = {0};
    int                     ok;

    ngx_str_set(&order.domain, "a.example.com");
    ngx_str_set(&account.renewal_info_url, "https://ca.example/ari");
    order.account = &account;
    order.log = &test_log;
    order.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL);
    order.allow_replaces = 1;
    order.handler = test_order_done;
    order.on_new_order = count_new_order;
    posts = new_order_charged = 0;

    reply(&order, ngx_autocert_order_directory_done, 200, directory, NULL, 0);
    ok = posts == 1 && new_order_charged == 1
         && !!strstr(posted, "\"replaces\":\"AQID.AIE\"") == expect_replaces;

    ngx_str_set(&account.nonce, "stored-nonce");
    fresh_reply_nonce = fresh;
    reply(&order, ngx_autocert_order_new_order_done, status, problem,
          status == 429 ? "120" : NULL, 0);
    fresh_reply_nonce = 0;
    ok = ok && posts == 1 + expect_retry && new_order_charged == posts;
    if (expect_retry) {
        ok = ok && actions == 0 && order.replaces.len == 0
             && (account.nonce.len != 0) == fresh
             && strstr(posted, "\"replaces\"") == NULL;
        reply(&order, ngx_autocert_order_new_order_done, 409, problem, NULL, 0);
        ok = ok && actions == FAILED && posts == 2 && new_order_charged == 2;
    } else {
        ok = ok && actions == FAILED;
    }
    if (status == 429) {
        ok = ok && order.retry_after == test_time.sec + 120;
    }
    ngx_destroy_pool(order.pool);
    printf("%s %s (posts=%u, charges=%u)\n", ok ? "PASS" : "FAIL",
           label, posts, new_order_charged);
    return !ok;
}


/* One scheduled attempt: a new order up to its newOrder answer. Returns
 * whether "replaces" was sent; *ok drops on an extra POST or a success. */
static int
replaces_attempt(const char *directory, ngx_uint_t status,
    const char *problem, const char *retry_after, time_t *wait, int *ok)
{
    ngx_autocert_order_t    order = {0};
    ngx_autocert_account_t  account = {0};
    int                     sent;

    ngx_str_set(&order.domain, "a.example.com");
    ngx_str_set(&account.renewal_info_url, "https://ca.example/ari");
    order.account = &account;
    order.log = &test_log;
    order.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL);
    order.allow_replaces = 1;
    order.handler = test_order_done;
    posts = 0;

    reply(&order, ngx_autocert_order_directory_done, 200, directory, NULL, 0);
    sent = !!strstr(posted, "\"replaces\":\"AQID.AIE\"");
    reply(&order, ngx_autocert_order_new_order_done, status, problem,
          retry_after, 0);
    *ok = *ok && posts == 1 && actions == FAILED;
    *wait = order.retry_after;
    ngx_destroy_pool(order.pool);
    return sent;
}


/* A CA that answers "replaces" with an error gets the next attempt without
 * it, and the one after that with it again. */
static int
check_replaces_next(const char *label, ngx_uint_t status, const char *type,
    const char *retry_after, int drop)
{
    const char  *ari = "{\"newOrder\":\"https://ca.example/new\","
                       "\"renewalInfo\":\"https://ca.example/ari\"}";
    char         problem[128];
    time_t       wait;
    int          ok = 1, first, second, third;

    snprintf(problem, sizeof(problem),
             "{\"type\":\"urn:ietf:params:acme:error:%s\"}", type);
    first = replaces_attempt(ari, status, problem, retry_after, &wait, &ok);
    ok = ok && wait == (retry_after != NULL ? test_time.sec + 120 : 0);
    /* The second answer is one that never drops the field. */
    second = replaces_attempt(ari, 429, "{}", NULL, &wait, &ok);
    third = replaces_attempt(ari, 429, "{}", NULL, &wait, &ok);
    ok = ok && first && second == !drop && third;
    printf("%s %s (replaces sent: %d %d %d)\n", ok ? "PASS" : "FAIL", label,
           first, second, third);
    return !ok;
}


static int
check_replacement_orders(void)
{
    const char *ari = "{\"newOrder\":\"https://ca.example/new\","
                      "\"renewalInfo\":\"https://ca.example/ari\"}";
    const char *no_ari = "{\"newOrder\":\"https://ca.example/new\"}";
    const char *other = "{\"newOrder\":\"https://ca.example/new\","
                        "\"renewalInfo\":\"https://other.example/ari\"}";
    const char *replaced = "{\"type\":"
                           "\"urn:ietf:params:acme:error:alreadyReplaced\"}";
    int         failed;

    failed = check_replaces("409 retries exactly once using the fresh nonce",
                            ari, 409, replaced, 1, 1, 1);
    failed |= check_replaces("409 without a usable nonce clears the spent nonce",
                             ari, 409, replaced, 1, 1, 0);
    failed |= check_replaces("429 keeps Retry-After and makes no fallback POST",
                             ari, 429, replaced, 1, 0, 0);
    failed |= check_replaces("an unrelated 409 makes no fallback POST",
                             ari, 409, "{\"type\":\"alreadyReplaced\"}", 1, 0, 0);
    failed |= check_replaces("409 with duplicate problem type makes no fallback",
                             ari, 409, "{\"type\":\"other\",\"type\":\"urn:ietf:"
                             "params:acme:error:alreadyReplaced\"}", 1, 0, 0);
    failed |= check_replaces("directory without ARI omits replaces",
                             no_ari, 409, replaced, 0, 0, 0);
    failed |= check_replaces("directory with changed ARI origin omits replaces",
                             other, 409, replaced, 0, 0, 0);
    failed |= check_replaces_next("500 drops replaces from the next attempt",
                                  500, "serverInternal", NULL, 1);
    failed |= check_replaces_next("503 keeps Retry-After and drops replaces",
                                  503, "serverInternal", "120", 1);
    failed |= check_replaces_next("400 malformed drops replaces", 400,
                                  "malformed", NULL, 1);
    failed |= check_replaces_next("403 unauthorized drops replaces", 403,
                                  "unauthorized", NULL, 1);
    failed |= check_replaces_next("429 keeps Retry-After and replaces", 429,
                                  "rateLimited", "120", 0);
    failed |= check_replaces_next("400 badNonce keeps replaces", 400,
                                  "badNonce", NULL, 0);
    failed |= check_replaces_next("400 rejectedIdentifier keeps replaces", 400,
                                  "rejectedIdentifier", NULL, 0);
    failed |= check_replaces_next("403 accountDoesNotExist keeps replaces",
                                  403, "accountDoesNotExist", NULL, 0);
    {
        /* Without the field a server error changes nothing. */
        time_t  wait;
        int     ok = 1, sent;

        sent = replaces_attempt("{\"newOrder\":\"https://ca.example/new\"}",
                                500, "{}", NULL, &wait, &ok);
        sent |= replaces_attempt("{\"newOrder\":\"https://ca.example/new\"}",
                                 500, "{}", NULL, &wait, &ok);
        ok = ok && !sent && wait == 0;
        printf("%s 500 without replaces keeps the backoff path\n",
               ok ? "PASS" : "FAIL");
        failed |= !ok;
    }
    return failed;
}


#define DIRECTORY(meta)                                                       \
    "{\"newOrder\":\"https://ca.example/new\"" meta "}"
#define PROFILES(value)  DIRECTORY(",\"meta\":{\"profiles\":" value "}")
#define LISTED           PROFILES("{\"classic\":\"c\",\"shortlived\":\"s\"}")
#define MEMBERS_8(p)                                                          \
    "\"" p "0\":\"\",\"" p "1\":\"\",\"" p "2\":\"\",\"" p "3\":\"\","          \
    "\"" p "4\":\"\",\"" p "5\":\"\",\"" p "6\":\"\",\"" p "7\":\"\","

#define NORMAL_MEMBERS_8(p)                                                   \
    "\"" p "0\":\"a\",\"" p "1\":\"a\",\"" p "2\":\"a\",\"" p "3\":\"a\"," \
    "\"" p "4\":\"a\",\"" p "5\":\"a\",\"" p "6\":\"a\",\"" p "7\":\"a\","


/* The profile an order asks for; configured NULL: autocert_profile not set. */
static int
check_profile_log(const char *name, const char *domain, const char *configured,
    const char *json, const char *want, const char *warning)
{
    char                         body[256];
    const char                  *message;
    int                          ok;
    ngx_uint_t                   chosen;
    ngx_autocert_order_t         order = { .handler = test_order_done }, second;
    ngx_autocert_account_t       account = {0};
    ngx_autocert_acme_request_t  req = {0};

    order.log = &test_log;
    order.account = &account;
    order.pool = ngx_create_pool(4096, &test_log);
    order.domain.data = (u_char *) domain;
    order.domain.len = strlen(domain);
    ngx_str_set(&order.directory_url, "https://ca.example/directory?hidden");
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

    second = order;
    ngx_autocert_order_directory_done(&req, NGX_OK);

    snprintf(body, sizeof(body),
             "{%s%s%s\"identifiers\":[{\"type\":\"%s\",\"value\":\"%s\"}]}",
             want ? "\"profile\":\"" : "", want ? want : "",
             want ? "\"," : "",
             strspn(domain, "0123456789abcdef.:") == strlen(domain)
             ? "ip" : "dns", domain);
    chosen = want != NULL && configured == NULL;
    message = strstr(logged, "configured profile ");
    ok = actions == 0 && strcmp(posted, body) == 0
         && (strstr(logged, "offers profile \"shortlived\"") != NULL) == chosen
         && (message != NULL) == (warning != NULL);

    if (warning != NULL) {
        ok = ok && strstr(message + 1,
                          "configured profile ") == NULL
             && strstr(logged, warning) != NULL
             && strstr(logged, "hidden") == NULL
             && strstr(logged, "unsafe") == NULL;

        /* A second name with the same account still sends the private
         * profile and shares the warning suppression. */
        ngx_str_set(&second.domain, "second.example.com");
        req.data = &second;
        req.pool = ngx_create_pool(4096, &test_log);
        assert(req.pool != NULL);
        logged[0] = posted[0] = '\0';
        ngx_autocert_order_directory_done(&req, NGX_OK);
        snprintf(body, sizeof(body),
                 "{\"profile\":\"%s\",\"identifiers\":["
                 "{\"type\":\"dns\",\"value\":\"second.example.com\"}]}",
                 want);
        ok = ok && actions == 0 && strcmp(posted, body) == 0
             && strstr(logged, "configured profile") == NULL;
    }

    printf("%s %s (%s)\n", ok ? "PASS" : "FAIL", name, posted);
    ngx_destroy_pool(order.pool);
    return !ok;
}


static int
check_profile(const char *name, const char *domain, const char *configured,
    const char *json, const char *want)
{
    return check_profile_log(name, domain, configured, json, want, NULL);
}


/* A PQ order for a profile the CA does not list says so, once, and stops. */
static int
check_pqc_profile(const char *name, const char *json, int listed)
{
    int                          ok;
    const char                  *notice;
    ngx_autocert_order_t         order = { .handler = test_order_done };
    ngx_autocert_account_t       account = {0};
    ngx_autocert_acme_request_t  req = {0};

    order.log = &test_log;
    order.account = &account;
    order.pool = ngx_create_pool(4096, &test_log);
    order.pqc = 1;
    ngx_str_set(&order.domain, "a.example.com");
    ngx_str_set(&order.directory_url, "https://ca.example/directory?hidden");
    ngx_str_set(&order.profile, "mldsa");
    req.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL && req.pool != NULL);
    req.data = &order;
    req.status = 200;
    req.body_out.data = (u_char *) json;
    req.body_out.len = strlen(json);
    retry_after_header.len = 0;
    actions = keygens = 0;
    logged[0] = posted[0] = '\0';

    ngx_autocert_order_directory_done(&req, NGX_OK);

    notice = strstr(logged, "does not list a usable profile \"mldsa\"");
    if (listed) {
        /* The key is generated first; without threads that fails. */
        ok = notice == NULL && posted[0] == '\0';
#if (NGX_THREADS)
        ok = ok && actions == 0 && keygens == 1;
#else
        ok = ok && actions == FAILED;
#endif
    } else {
        ok = actions == FAILED && keygens == 0 && posted[0] == '\0'
             && notice != NULL
             && strstr(notice + 1, "does not list") == NULL
             && strstr(logged, "CA \"https://ca.example/directory") != NULL
             && strstr(logged, "hidden") == NULL
             && strstr(logged, "for \"a.example.com\"") != NULL;
    }

    printf("%s %s (actions=%u)\n", ok ? "PASS" : "FAIL", name, actions);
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
    failed |= check_profile_log("private profile still sent, warning shared",
                                "a.example.com", "private", LISTED, "private",
                                "advertised profiles (safe names): classic, "
                                "shortlived\n");
    failed |= check_profile_log("duplicate configured profile omitted",
                                "a.example.com", "private",
                                PROFILES("{\"private\":\"a\",\"private\":\"b\","
                                         "\"classic\":\"c\"}"),
                                "private",
                                "advertised profiles (safe names): classic\n");
    failed |= check_profile_log("unsafe and malformed names omitted",
                                "a.example.com", "private",
                                PROFILES("{\"unsafe\\nname\":\"c\","
                                         "\"invalid\":null,\"valid.1\":\"c\"}"),
                                "private",
                                "advertised profiles (safe names): valid.1\n");
    failed |= check_profile_log("private profile with malformed advertisement",
                                "a.example.com", "private", PROFILES("[]"),
                                "private",
                                "advertised profiles (safe names): none\n");
    failed |= check_profile_log("private profile with absent metadata",
                                "a.example.com", "private", DIRECTORY(""),
                                "private",
                                "advertised profiles (safe names): none\n");

    failed |= check_profile("configured profile at member cap", "a.example.com",
                            "private", PROFILES("{" NORMAL_MEMBERS_8("a") NORMAL_MEMBERS_8("b")
                            NORMAL_MEMBERS_8("c") NORMAL_MEMBERS_8("d") NORMAL_MEMBERS_8("e")
                            NORMAL_MEMBERS_8("f") NORMAL_MEMBERS_8("g")
                            "\"h0\":\"a\",\"h1\":\"a\",\"h2\":\"a\","
                            "\"h3\":\"a\",\"h4\":\"a\",\"h5\":\"a\","
                            "\"h6\":\"a\",\"private\":\"description\"}"),
                            "private");
    failed |= check_pqc_profile("PQ profile, directory without profiles",
                                DIRECTORY(""), 0);
    failed |= check_pqc_profile("PQ profile, another profile only",
                                LISTED, 0);
    failed |= check_pqc_profile("PQ profile listed",
                                PROFILES("{\"mldsa\":\"m\"}"), 1);

    failed |= check_profile_log("configured profile above member cap",
                            "a.example.com", "private",
                            PROFILES("{" NORMAL_MEMBERS_8("a") NORMAL_MEMBERS_8("b")
                            NORMAL_MEMBERS_8("c") NORMAL_MEMBERS_8("d") NORMAL_MEMBERS_8("e")
                            NORMAL_MEMBERS_8("f") NORMAL_MEMBERS_8("g") NORMAL_MEMBERS_8("h")
                            "\"private\":\"description\"}"), "private",
                            "autocert: could not verify configured profile "
                            "\"private\"; profile list exceeds 64 members");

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


static ngx_int_t   gate_answer;
static ngx_uint_t  gate_asked, new_orders;


static ngx_int_t
gate(ngx_autocert_order_t *order)
{
    (void) order;
    gate_asked++;
    return gate_answer;
}


static void
count_gate_order(ngx_autocert_order_t *order)
{
    (void) order;
    new_orders++;
}


/* may_commit is asked before newOrder; a refusal sends and counts nothing. */
static int
check_gate(const char *name, ngx_uint_t set, ngx_int_t answer)
{
    int                       ok, goes;
    ngx_int_t                 rc;
    ngx_autocert_order_t      order = { .handler = test_order_done };
    ngx_autocert_account_t    account = {0};

    order.log = &test_log;
    order.account = &account;
    order.pool = ngx_create_pool(4096, &test_log);
    assert(order.pool != NULL);
    ngx_str_set(&order.domain, "a.example.com");
    ngx_str_set(&order.new_order_url, "https://ca.example/new");
    order.may_commit = set ? gate : NULL;
    order.on_new_order = count_gate_order;
    gate_answer = answer;
    gate_asked = new_orders = 0;
    posts = 0;
    logged[0] = posted[0] = '\0';

    rc = ngx_autocert_order_new_order(&order);

    goes = !set || answer == NGX_OK;
    ok = rc == (goes ? NGX_OK : NGX_ERROR)
         && posts == (ngx_uint_t) goes && new_orders == (ngx_uint_t) goes
         && gate_asked == set && order.refused == (ngx_uint_t) !goes
         && (strstr(logged, "stopped before it was committed") != NULL)
            == !goes;
    printf("%s %s (rc=%ld posts=%u)\n", ok ? "PASS" : "FAIL", name,
           (long) rc, posts);
    ngx_destroy_pool(order.pool);
    return !ok;
}


static int
check_gates(void)
{
    int  failed;

    failed = check_gate("newOrder without a gate", 0, NGX_ERROR);
    failed |= check_gate("newOrder the gate allows", 1, NGX_OK);
    failed |= check_gate("newOrder the gate refuses", 1, NGX_ERROR);
    failed |= check_gate("newOrder refused by any other answer", 1,
                         NGX_DECLINED);
    return failed;
}


typedef struct {
    ngx_int_t  publish_rc, resume_rc;
    unsigned   published, unpublished, pauses, resumes;
    unsigned   completion_pending, confirmations;
} share_probe_t;


static ngx_int_t
publish_answer(ngx_autocert_order_t *order)
{
    share_probe_t  *probe = order->data;

    assert(order->answer_shared && (order->challenge_set
                                    || order->alpn_publication != 0));
    assert(posts == 0 && !order->dns_delay_timer.timer_set);
    probe->published++;
    probe->completion_pending = probe->publish_rc == NGX_AGAIN;
    return probe->publish_rc;
}


static void
share_ready(ngx_autocert_order_t *order)
{
    share_probe_t  *probe = order->data;

    probe->confirmations++;
    probe->completion_pending = 1;
}


static void
unpublish_answer(ngx_autocert_order_t *order)
{
    share_probe_t  *probe = order->data;

    assert(order->pool != NULL && !order->answer_shared);
    assert(!order->challenge_set && order->alpn_publication == 0);
    assert(!order->dns_delay_timer.timer_set && (actions & UNPUBLISHED));
    probe->unpublished++;
    probe->completion_pending = 0;
}


static void
pause_answer(ngx_autocert_order_t *order)
{
    share_probe_t  *probe = order->data;

    assert(order->dns_delay_timer.timer_set);
    probe->pauses++;
}


static ngx_int_t
resume_answer(ngx_autocert_order_t *order)
{
    share_probe_t  *probe = order->data;

    assert(posts == 0 && !order->dns_delay_timer.timer_set);
    probe->resumes++;
    return probe->resume_rc;
}


/* Advance the one challenge timer. Like nginx, clear timer_set first. */
static void
advance_delay(ngx_autocert_order_t *order, ngx_msec_t elapsed)
{
    ngx_event_t  *ev = &order->dns_delay_timer;

    if (!ev->timer_set) {
        return;
    }
    if (elapsed < timer) {
        timer -= elapsed;
        return;
    }
    test_del_timer(ev);
    ev->handler(ev);
}


static int
share_check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    return !ok;
}


static void
start_challenge(ngx_autocert_order_t *order, ngx_autocert_account_t *account,
    share_probe_t *probe, ngx_uint_t kind)
{
    const char  *body = LIST(HTTP "," ALPN "," DNS);

    order->log = &test_log;
    order->handler = test_order_done;
    order->account = account;
    order->data = probe;
    order->challenge = kind;
    order->challenge_zone = order->alpn_zone = &test_zone;
    ngx_str_set(&account->kid, "https://ca.example/account");
    ngx_str_set(&order->domain, "a.example.com");
    order->answer_shared = 1;
    assert(ngx_autocert_order_open(order) == NGX_OK);
    assert(!order->answer_shared);
    posts = fail_copy = 0;
    reply(order, ngx_autocert_order_authz_done, 200, body, NULL, 0);
}


static int
check_share_delay(ngx_uint_t pqc, ngx_int_t resume_rc, unsigned post_error)
{
    int                     failed;
    share_probe_t           probe = { .publish_rc = NGX_AGAIN,
                                     .resume_rc = resume_rc };
    ngx_autocert_account_t  account = {0};
    ngx_autocert_order_t    order = { .on_publish = publish_answer,
                                     .on_unpublish = unpublish_answer,
                                     .on_pause = pause_answer,
                                     .on_resume = resume_answer, .pqc = pqc };

    start_challenge(&order, &account, &probe, NGX_AUTOCERT_CHALLENGE_HTTP_01);
    failed = share_check("NGX_AGAIN waits for the publication callback",
                         probe.completion_pending && probe.published == 1
                         && posts == 0 && !order.dns_delay_timer.timer_set);

    probe.completion_pending = 0;
    fail_post = post_error;
    ngx_autocert_order_answered(&order, NGX_OK);
    failed |= share_check("shared answer arms a cancelable delay",
                          timer == 5000 && order.dns_delay_timer.timer_set
                          && order.dns_delay_timer.cancelable
                          && probe.pauses == pqc);
    advance_delay(&order, 4999);
    failed |= share_check("nothing is sent before 5 s",
                          posts == 0 && probe.resumes == 0);
    advance_delay(&order, 1);

    if (resume_rc == NGX_AGAIN) {
        failed |= share_check("ML-DSA waits when the order slot is busy",
                              !posts && probe.resumes == 1 && timer == 100
                              && order.dns_delay_timer.timer_set);
        probe.resume_rc = NGX_OK;
        advance_delay(&order, 99);
        failed |= share_check("ML-DSA waits the full slot retry delay",
                              !posts && probe.resumes == 1);
        advance_delay(&order, 1);
    }

    fail_post = 0;
    if (resume_rc == NGX_ERROR || post_error) {
        failed |= share_check("resume or transport failure cleans up",
                              posts == post_error && order.done && !order.refused
                              && probe.unpublished == 1 && (actions & FAILED));
    } else {
        failed |= share_check("notify the CA once after the scheduled delay",
                              posts == 1 && strcmp(posted, "{}") == 0
                              && post_handler == ngx_autocert_order_respond_done
                              && probe.resumes == pqc + (resume_rc == NGX_AGAIN)
                              && !order.dns_delay_timer.timer_set
                              && !order.done && !probe.unpublished);
        reply(&order, ngx_autocert_order_poll_done, 200, STATUS("valid"),
              NULL, 0);
        failed |= share_check("valid authorization unpublishes before finalize",
                              probe.unpublished == 1
                              && actions == (UNPUBLISHED | FINALIZED));
        ngx_autocert_order_finish(&order, NGX_OK);
    }

    ngx_autocert_order_free(&order);
    failed |= share_check("finish and free leave no duplicate unpublish",
                          probe.unpublished == 1 && order.pool == NULL);
    return failed;
}


enum { SHARE_VALID, SHARE_FINISH, SHARE_FREE };


static int
check_share_confirmation(ngx_int_t rc, ngx_uint_t lose_claim, int cancel)
{
    int                     failed;
    share_probe_t           probe = { .publish_rc = NGX_AGAIN };
    ngx_autocert_account_t  account = {0};
    ngx_autocert_order_t    order = { .may_commit = gate,
                                     .on_publish = publish_answer,
                                     .on_share_ready = share_ready,
                                     .on_unpublish = unpublish_answer };

    gate_answer = NGX_OK;
    gate_asked = 0;
    start_challenge(&order, &account, &probe, NGX_AUTOCERT_CHALLENGE_HTTP_01);
    probe.completion_pending = 0;
    ngx_autocert_order_answered(&order, NGX_OK);
    advance_delay(&order, 4999);
    failed = share_check("claimed answer still waits for propagation",
                         !posts && !probe.confirmations);
    advance_delay(&order, 1);
    failed |= share_check("claimed answer waits for fresh Redis confirmation",
                          !posts && probe.confirmations == 1
                          && probe.completion_pending && gate_asked == 1);
    if (cancel) {
        ngx_autocert_order_free(&order);
        return failed | share_check("teardown cancels Redis confirmation",
                                    !posts && !probe.completion_pending
                                    && probe.unpublished == 1);
    }

    probe.completion_pending = 0;
    gate_answer = lose_claim ? NGX_ERROR : NGX_OK;
    ngx_autocert_order_answered(&order, rc);
    if (rc == NGX_DONE && !lose_claim) {
        failed |= share_check("fresh Redis confirmation notifies the CA once",
                              posts == 1 && gate_asked == 2 && !order.refused);
        ngx_autocert_order_finish(&order, NGX_ERROR);
    } else {
        failed |= share_check("a missing confirmation or lost claim holds",
                              !posts && order.refused && probe.unpublished == 1);
    }
    ngx_autocert_order_free(&order);
    return failed;
}


static int
check_share_end(const char *name, ngx_int_t publish_rc, ngx_int_t answer_rc,
    int end, unsigned want_posts, unsigned want_refused)
{
    int                     failed;
    unsigned                before_free;
    share_probe_t           probe = { .publish_rc = publish_rc };
    ngx_autocert_account_t  account = {0};
    ngx_autocert_order_t    order = { .on_publish = publish_answer,
                                      .on_unpublish = unpublish_answer };

    start_challenge(&order, &account, &probe,
                    NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01);
    assert(probe.published == 1);
    if (publish_rc == NGX_AGAIN && answer_rc != NGX_AGAIN) {
        assert(probe.completion_pending && posts == 0);
        probe.completion_pending = 0;
        ngx_autocert_order_answered(&order, answer_rc);
    }
    failed = share_check(name, posts == want_posts
                         && order.refused == want_refused
                         && order.done == want_refused
                         && probe.unpublished == want_refused);

    if (end == SHARE_VALID) {
        reply(&order, ngx_autocert_order_poll_done, 200, STATUS("valid"),
              NULL, 0);
        failed |= share_check("valid ALPN authorization releases its publication",
                              actions == (UNPUBLISHED | FINALIZED));
        ngx_autocert_order_finish(&order, NGX_OK);
    } else if (end == SHARE_FINISH) {
        ngx_autocert_order_finish(&order, NGX_ERROR);
    }
    before_free = probe.unpublished;
    ngx_autocert_order_free(&order);
    failed |= share_check("teardown clears the timer and cancels sharing once",
                          before_free == (end != SHARE_FREE)
                          && !order.dns_delay_timer.timer_set && !order.pool
                          && probe.unpublished == 1 && !probe.completion_pending);
    return failed;
}


static int
check_share_post_error(void)
{
    share_probe_t           probe = { .publish_rc = NGX_AGAIN };
    ngx_autocert_account_t  account = {0};
    ngx_autocert_order_t    order = { .on_publish = publish_answer,
                                      .on_unpublish = unpublish_answer };

    start_challenge(&order, &account, &probe, NGX_AUTOCERT_CHALLENGE_HTTP_01);
    probe.completion_pending = 0;
    fail_post = 1;
    ngx_autocert_order_answered(&order, NGX_DONE);
    fail_post = 0;
    ngx_autocert_order_free(&order);
    return share_check("NGX_DONE transport failure unpublishes once",
                       posts == 1 && order.done && (actions & FAILED)
                       && !order.refused && probe.unpublished == 1);
}


static int
check_share_busy(ngx_int_t rc, ngx_uint_t callbacks)
{
    int                     failed;
    share_probe_t           probe = {0};
    ngx_autocert_account_t  account = {0};
    ngx_autocert_order_t    order = {0};

    order.on_publish = callbacks ? publish_answer : NULL;
    order.on_unpublish = callbacks ? unpublish_answer : NULL;
    alpn_rc = rc;
    start_challenge(&order, &account, &probe,
                    NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01);
    alpn_rc = NGX_OK;
    ngx_autocert_order_free(&order);
    failed = share_check(callbacks ? "local ALPN failure with callbacks"
                                   : "local ALPN failure without callbacks",
                         order.done && (actions & FAILED) && !posts
                         && order.refused == (rc == NGX_BUSY && callbacks)
                         && !probe.published && !probe.unpublished
                         && !order.alpn_publication && !order.answer_shared);
    return failed;
}


static int
check_dns_delay(void)
{
    int                     failed;
    share_probe_t           probe = {0};
    ngx_autocert_account_t  account = {0};
    ngx_autocert_order_t    order = { .on_publish = publish_answer,
                                      .on_unpublish = unpublish_answer,
                                      .dns_propagation_delay = 2 };

    start_challenge(&order, &account, &probe, NGX_AUTOCERT_CHALLENGE_DNS_01);
    failed = share_check("DNS uses its own propagation delay",
                         order.dns_set && posts == 0 && !probe.published
                         && order.dns_delay_timer.timer_set && timer == 2000);
    advance_delay(&order, 1999);
    failed |= share_check("DNS waits until the configured deadline", posts == 0);
    advance_delay(&order, 1);
    ngx_autocert_order_finish(&order, NGX_ERROR);
    ngx_autocert_order_free(&order);
    failed |= share_check("DNS sends once and bypasses both sharing callbacks",
                          posts == 1 && !order.dns_set && !probe.unpublished);
    return failed;
}


/* The claim is asked for after the wait, not only when the order starts. */
static int
check_dns_claim(ngx_int_t answer)
{
    int                     failed, goes = answer == NGX_OK;
    share_probe_t           probe = {0};
    ngx_autocert_account_t  account = {0};
    ngx_autocert_order_t    order = { .may_commit = gate,
                                      .dns_propagation_delay = 2 };

    ngx_str_set(&order.dns_hook_remove.key, "/hook/remove");
    hooks_removed = 0;
    gate_answer = NGX_OK;

    start_challenge(&order, &account, &probe, NGX_AUTOCERT_CHALLENGE_DNS_01);
    actions = 0;
    gate_asked = 0;
    advance_delay(&order, 1999);
    failed = share_check("DNS asks for no claim before the wait is over",
                         posts == 0 && gate_asked == 0 && hooks_removed == 0);

    gate_answer = answer;               /* lost during the wait, or not */
    advance_delay(&order, 1);

    if (goes) {
        failed |= share_check("DNS answers with the claim held",
                              gate_asked == 1 && posts == 1
                              && post_handler == ngx_autocert_order_respond_done
                              && !order.done && !order.refused
                              && hooks_removed == 0);
        ngx_autocert_order_finish(&order, NGX_ERROR);
    } else {
        failed |= share_check("DNS with a lost claim ends without an answer",
                              gate_asked == 1 && posts == 0 && order.done
                              && order.refused && actions == FAILED
                              && !order.dns_delay_timer.timer_set);
    }

    failed |= share_check("DNS removes its record once",
                          hooks_removed == 1 && !order.dns_set);
    ngx_autocert_order_free(&order);
    failed |= share_check("free after that runs no second hook",
                          hooks_removed == 1 && order.pool == NULL);
    return failed;
}


static int
check_optional_unpublish(void)
{
    share_probe_t           probe = { .publish_rc = NGX_OK };
    ngx_autocert_account_t  account = {0};
    ngx_autocert_order_t    order = { .on_publish = publish_answer };

    start_challenge(&order, &account, &probe, NGX_AUTOCERT_CHALLENGE_HTTP_01);
    ngx_autocert_order_free(&order);
    return share_check("optional unpublish leaves no owned answer",
                       posts == 1 && probe.published == 1
                       && (actions & UNPUBLISHED) && !order.answer_shared
                       && !order.challenge_set);
}


static int
check_shared_answers(void)
{
    int  failed;

    failed = check_share_delay(0, NGX_OK, 0);
    failed |= check_share_delay(1, NGX_AGAIN, 0);
    failed |= check_share_delay(1, NGX_ERROR, 0);
    failed |= check_share_delay(0, NGX_OK, 1);
    failed |= check_share_confirmation(NGX_DONE, 0, 0);
    failed |= check_share_confirmation(NGX_DECLINED, 0, 0);
    failed |= check_share_confirmation(NGX_DONE, 1, 0);
    failed |= check_share_confirmation(NGX_DONE, 0, 1);
    failed |= check_share_end("NGX_OK from on_publish notifies now",
                              NGX_OK, NGX_AGAIN, SHARE_VALID, 1, 0);
    failed |= check_share_end("NGX_DONE from answered notifies now",
                              NGX_AGAIN, NGX_DONE, SHARE_VALID, 1, 0);
    failed |= check_share_end("NGX_DECLINED from on_publish refuses",
                              NGX_DECLINED, NGX_AGAIN, SHARE_FINISH, 0, 1);
    failed |= check_share_end("NGX_DECLINED from answered refuses",
                              NGX_AGAIN, NGX_DECLINED, SHARE_FINISH, 0, 1);
    failed |= check_share_end("NGX_ERROR from answered refuses",
                              NGX_AGAIN, NGX_ERROR, SHARE_FINISH, 0, 1);
    failed |= check_share_end("finish while the share timer is pending",
                              NGX_AGAIN, NGX_OK, SHARE_FINISH, 0, 0);
    failed |= check_share_end("free while the share timer is pending",
                              NGX_AGAIN, NGX_OK, SHARE_FREE, 0, 0);
    failed |= check_share_end("free before async completion",
                              NGX_AGAIN, NGX_AGAIN, SHARE_FREE, 0, 0);
    failed |= check_share_post_error();
    failed |= check_share_busy(NGX_BUSY, 0);
    failed |= check_share_busy(NGX_BUSY, 1);
    failed |= check_share_busy(NGX_ERROR, 1);
    failed |= check_dns_delay();
    failed |= check_dns_claim(NGX_OK);
    failed |= check_dns_claim(NGX_ERROR);
    failed |= check_optional_unpublish();
    return failed;
}


/* One step of a strict order: name, what was done, and the log text. */
static int
strict_step(const char *name, unsigned want, const char *text)
{
    int  ok = actions == want && (text == NULL || strstr(logged, text) != NULL);

    printf("%s strict: %s (actions=%u want=%u)\n", ok ? "PASS" : "FAIL", name,
           actions, want);
    if (!ok) {
        printf("log:  %s", logged);
    }
    logged[0] = '\0';
    return !ok;
}


static void
strict_order(ngx_autocert_order_t *order, ngx_autocert_account_t *account)
{
    ngx_memzero(order, sizeof(ngx_autocert_order_t));
    ngx_memzero(account, sizeof(ngx_autocert_account_t));
    order->handler = test_order_done;
    order->log = &test_log;
    order->account = account;
    ngx_str_set(&account->kid, "https://ca.example/acct/1");
    ngx_str_set(&order->directory_url, "https://ca.example/dir");
    ngx_str_set(&order->domain, "a.example.com");
    order->pqc = 1;
    order->pqc_strict = 1;
    order->challenge = NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01;
    order->alpn_zone = &test_zone;
    order->pool = ngx_create_pool(4096, &test_log);
    assert(order->pool != NULL);
    alpn_rc = NGX_OK;
    logged[0] = '\0';
}


/* The authorization answer of a strict order. */
static int
check_strict_authz(const char *name, const char *body, ngx_uint_t fallback,
    ngx_int_t rc, unsigned want, const char *text)
{
    int                     failed;
    ngx_autocert_order_t    order;
    ngx_autocert_account_t  account;

    strict_order(&order, &account);
    order.http01_fallback = fallback;
    restrict_rc = rc;
    reply(&order, ngx_autocert_order_authz_done, 200, body, NULL, 0);
    restrict_rc = NGX_OK;
    failed = strict_step(name, want, text);
    failed |= order.challenge != NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01
              || order.pqc_proven;
    ngx_destroy_pool(order.pool);
    return failed;
}


/* A strict order whose authorization becomes valid with this answer. */
static int
check_strict_valid(const char *name, const char *body, ngx_uint_t strict,
    ngx_uint_t uncertain, unsigned want, ngx_uint_t proven)
{
    int                     failed;
    ngx_autocert_order_t    order;
    ngx_autocert_account_t  account;

    strict_order(&order, &account);
    order.pqc_strict = strict;
    reply(&order, ngx_autocert_order_authz_done, 200, LIST(HTTP "," ALPN),
          NULL, 0);
    failed = !(actions & RESTRICTED) != !strict;
    reply(&order, ngx_autocert_order_respond_done, 200, "{}", NULL, 0);
    reply(&order, ngx_autocert_order_poll_done, 200,
          "{\"status\":\"pending\",\"challenges\":["
          CHALLENGE("tls-alpn-01", "tls", ",\"status\":\"valid\"") "]}",
          NULL, 0);
    failed |= order.pqc_proven || !(actions & PAUSED);
    order.authz_uncertain = uncertain;
    logged[0] = '\0';
    reply(&order, ngx_autocert_order_poll_done, 200, body, NULL, 0);
    failed |= strict_step(name, want, want & FAILED ? "is not proven" : NULL);
    if (order.pqc_proven != proven || failed) {
        printf("FAIL strict: %s: proven=%lu\n", name,
               (unsigned long) order.pqc_proven);
        failed = 1;
    }
    ngx_destroy_pool(order.pool);
    return failed;
}


#define VALID(items)  "{\"status\":\"valid\",\"challenges\":[" items "]}"
#define OVER(kind, token)                                                     \
    VALID(CHALLENGE(kind, token, ",\"status\":\"valid\""))
#define TLS(status)  VALID(CHALLENGE("tls-alpn-01", "tls", status))


/* PQC-18a: an order of a CA group with only "require" servers ends before its
 * CSR unless its own tls-alpn-01 answer made the authorization valid. */
static int
check_strict(void)
{
    int                     failed;
    size_t                  i;
    ngx_autocert_order_t    order;
    ngx_autocert_account_t  account;
    static const ngx_uint_t  refused[] = { NGX_AUTOCERT_CHALLENGE_HTTP_01,
                                           NGX_AUTOCERT_CHALLENGE_DNS_01 };
    static const char *const  unproven[][2] = {
        { "no challenge listed", VALID("") },
        { "no challenge array", "{\"status\":\"valid\"}" },
        { "challenges is an object", "{\"status\":\"valid\","
                                     "\"challenges\":{}}" },
        { "entries without a type", VALID("null,{},7") },
        { "tls-alpn-01 pending", TLS(PENDING) },
        { "tls-alpn-01 without a status", TLS("") },
        { "tls-alpn-01 with a longer status", TLS(",\"status\":\"validx\"") },
        { "tls-alpn-01 of another answer", OVER("tls-alpn-01", "tlt") },
        { "tls-alpn-01 of a longer token", OVER("tls-alpn-01", "tlsx") },
        { "http-01 valid", OVER("http-01", "tls") },
        { "dns-01 valid, tls-alpn-01 pending",
          VALID(CHALLENGE("dns-01", "tls", ",\"status\":\"valid\"") ","
                ALPN) },
    };

    failed = check_strict_authz("restricted before the CA is told",
                                LIST(HTTP "," ALPN), 0, NGX_OK,
                                PUBLISHED_ALPN | RESTRICTED | RESPONDED, NULL);
    failed |= check_strict_authz("answer replaced before the restriction",
                                 LIST(ALPN), 0, NGX_DECLINED,
                                 PUBLISHED_ALPN | RESTRICTED | UNPUBLISHED
                                 | FAILED, "could not restrict");
    failed |= check_strict_authz("restriction error", LIST(ALPN), 0, NGX_ERROR,
                                 PUBLISHED_ALPN | RESTRICTED | UNPUBLISHED
                                 | FAILED, "could not restrict");
    failed |= check_strict_authz("reused authorization",
                                 OVER("tls-alpn-01", "tls"), 0, NGX_OK, FAILED,
                                 "reuses an earlier authorization");
    failed |= check_strict_authz("no http-01 fallback", LIST(HTTP),
                                 NGX_AUTOCERT_HTTP01_PORT80, NGX_OK, FAILED,
                                 UNUSABLE("tls-alpn-01", "http-01"));

    strict_order(&order, &account);
    reply(&order, ngx_autocert_order_authz_done, 200, LIST(ALPN), NULL, 0);
    logged[0] = '\0';
    reply(&order, ngx_autocert_order_respond_done, 400, "{}", NULL, 0);
    failed |= strict_step("400 for the challenge", UNPUBLISHED | FAILED,
                          "challenge respond failed, status 400");
    failed |= timer != 0 || order.authz_uncertain;
    ngx_destroy_pool(order.pool);

    failed |= check_strict_valid("tls-alpn-01 valid",
                                 VALID(HTTP ","
                                       CHALLENGE("tls-alpn-01", "tls",
                                                 ",\"status\":\"valid\"")),
                                 1, 0, UNPUBLISHED | FINALIZED, 1);
    failed |= check_strict_valid("uncertain authorization",
                                 OVER("tls-alpn-01", "tls"), 1, 1,
                                 UNPUBLISHED | FAILED, 0);
    failed |= check_strict_valid("another order needs no proof", VALID(""),
                                 0, 0, UNPUBLISHED | FINALIZED, 0);
    failed |= check_strict_valid("another order is never proven",
                                 OVER("tls-alpn-01", "tls"), 0, 0,
                                 UNPUBLISHED | FINALIZED, 0);

    for (i = 0; i < sizeof(unproven) / sizeof(unproven[0]); i++) {
        failed |= check_strict_valid(unproven[i][0], unproven[i][1], 1, 0,
                                     UNPUBLISHED | FAILED, 0);
    }

    for (i = 0; i < 2; i++) {
        strict_order(&order, &account);
        ngx_destroy_pool(order.pool);
        order.pool = NULL;
        order.challenge = refused[i];
        actions = 0;
        if (ngx_autocert_order_open(&order) != NGX_ERROR || order.pool != NULL) {
            actions |= SETTLED;
        }
        failed |= strict_step(i ? "dns-01 does not start"
                                : "http-01 does not start", 0,
                              "only tls-alpn-01 can prove");
    }

    strict_order(&order, &account);
    ngx_destroy_pool(order.pool);
    order.pqc_proven = 1;
    actions = 0;
    if (ngx_autocert_order_open(&order) != NGX_OK || order.pqc_proven) {
        actions |= FAILED;
    }
    failed |= strict_step("tls-alpn-01 starts unproven", 0, NULL);
    ngx_destroy_pool(order.pool);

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
           | check_lost_account() | check_refused_cert() | check_stores()
           | check_holds() | check_waits()
           | check_wait_cap() | check_budgets() | check_resumes()
           | check_status_logs()
           | check_refinalize() | check_profiles() | check_replacement_orders()
           | check_gates() | check_shared_answers() | check_strict();
}
