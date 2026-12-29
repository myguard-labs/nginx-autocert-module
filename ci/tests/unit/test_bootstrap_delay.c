/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped end of an account bootstrap, and the end of an order on
 * an account that the CA lost, to see when the CA is asked again and when the
 * account is freed. Requests, timers and the rest of the bootstrap chain are
 * modelled; an account lives in one heap block, so ASan sees any later use.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_account.h"
#include "ngx_autocert_json.h"
#include "ngx_autocert_order.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOUR  ((ngx_msec_t) 3600 * 1000)

volatile ngx_msec_t   ngx_current_msec;
volatile ngx_time_t  *ngx_cached_time;
volatile ngx_cycle_t *ngx_cycle;
sig_atomic_t          ngx_quit, ngx_terminate;
ngx_uint_t            ngx_exiting;

static unsigned    failures;
static ngx_uint_t  chained;       /* CA index the chain went on with */
static int         accounts;      /* not freed yet */
static int         pools;         /* not destroyed yet */
static ngx_log_t   test_log;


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


static int  real_pools;     /* made by nginx, not counted */


static void
model_free_pool(ngx_pool_t *pool)
{
    if (real_pools) {
        ngx_destroy_pool(pool);
        return;
    }

    pools--;
    free(pool);
}


static void
model_free_account(ngx_autocert_account_t *acct)
{
    if (acct->kid.len != 1) {
        printf("FAIL: account freed twice\n");
        failures++;
    }
    acct->kid.len = 0;
    accounts--;
}


static void
model_add_timer(ngx_event_t *ev, ngx_msec_t delay)
{
    ev->timer.key = ngx_current_msec + delay;
    ev->timer_set = 1;
}


#undef ngx_log_error
#ifdef ngx_src_file
#define ngx_log_error(level, log, ...)                                      \
    ngx_log_error_core(level, log, ngx_src_file(), __VA_ARGS__)
#else
#define ngx_log_error(level, log, ...)                                      \
    ngx_log_error_core(level, log, __VA_ARGS__)
#endif
#undef ngx_log_debug2
#define ngx_log_debug2(...)
#undef ngx_add_timer
#define ngx_add_timer(ev, delay)  model_add_timer(ev, delay)
#define ngx_autocert_account_free(acct)  model_free_account(acct)
#define ngx_destroy_pool(pool)  model_free_pool(pool)
#define EVP_PKEY_is_a(key, name) 0
#define ngx_autocert_bootstrap_ca(cycle, next)                              \
    ((void) (cycle), chained = (next))

typedef struct {
    ngx_autocert_ca_entry_t  *entry;
    ngx_str_t                 ca_log;
    ngx_autocert_account_t   *account;
    ngx_pool_t               *account_pool;
    ngx_uint_t                account_live;
    ngx_uint_t                account_declined;
    ngx_uint_t                account_pqc;
    ngx_uint_t                rollover_attempted;
    ngx_msec_t                bootstrap_at;
    ngx_uint_t                bootstrap_fails;
    ngx_uint_t                bootstrap_told;
} ngx_autocert_ca_state_t;

static ngx_autocert_ca_state_t  cas[2];
static ngx_autocert_ca_state_t *ngx_autocert_ca_states = cas;
static ngx_uint_t               ngx_autocert_ca_states_n = 2;
static ngx_cycle_t             *ngx_autocert_cycle;
static ngx_event_t              ngx_autocert_kick_timer;
static ngx_event_t              ngx_autocert_sched_timer;
static time_t                   ngx_autocert_sched_due_at;
static ngx_uint_t               ngx_autocert_sched_waiting;
static ngx_autocert_order_t    *ngx_autocert_pqc_paused;
static ngx_autocert_account_t  *ngx_autocert_pqc_account;
static ngx_pool_t              *ngx_autocert_pqc_account_pool;

static ngx_str_t  *reply_delay;    /* Retry-After of the modelled answer */

#define ngx_autocert_acme_header(req, name)  ((void) (req), reply_delay)
/* The parser is tested in test_http_date.c. */
#define ngx_autocert_order_retry_delay(value, now)                          \
    ((void) (now), ngx_atoi((value)->data, (value)->len))

static ngx_int_t                     request_rc;   /* of a modelled start */
static ngx_autocert_acme_request_t  *request;      /* the started one */


ngx_int_t
ngx_autocert_acme_request(ngx_autocert_acme_request_t *req)
{
    request = req;
    if (request_rc != NGX_OK) {
        (void) ngx_pfree(req->pool, req);   /* the model frees only the pool */
    }
    return request_rc;
}


/* Signing is tested in test_crypto.c. */
#define ngx_http_autocert_jws_alg(key)  ((void) (key), "ES256")

ngx_int_t
ngx_http_autocert_jws_sign(ngx_pool_t *pool, EVP_PKEY *key,
    ngx_str_t *protected_json, ngx_str_t *payload, ngx_str_t *out)
{
    (void) pool; (void) key; (void) payload;
    *out = *protected_json;
    return NGX_OK;
}


static void ngx_autocert_account_post_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_account_renonce_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);




#include "bootstrap_delay.inc"


static void
check(int ok, const char *what)
{
    if (!ok) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}


/* Starts a bootstrap of a CA. The account is the first thing in its pool. */
static ngx_autocert_account_t *
start(ngx_autocert_ca_state_t *state)
{
    ngx_autocert_account_t  *acct = calloc(1, sizeof(*acct));

    if (acct == NULL) {
        abort();
    }
    acct->data = state;
    acct->kid.len = 1;
    state->account = acct;
    state->account_pool = (ngx_pool_t *) acct;
    state->account_live = 0;
    accounts++;
    pools++;
    return acct;
}


static void
drop(ngx_autocert_ca_state_t *state)
{
    if (state->account != NULL) {
        model_free_account(state->account);
        model_free_pool(state->account_pool);
        state->account = NULL;
        state->account_pool = NULL;
        state->account_live = 0;
    }
}


/* Ends one bootstrap of the first CA; want is the delay in seconds. */
static void
finish(const char *what, ngx_int_t rc, ngx_uint_t answered, ngx_int_t hint,
    ngx_msec_t want)
{
    ngx_msec_t               got;
    ngx_autocert_account_t  *acct;

    drop(&cas[0]);
    acct = start(&cas[0]);
    acct->answered = answered;
    acct->retry_after = hint;
    cas[0].bootstrap_at = ngx_current_msec;
    chained = 0;

    ngx_autocert_account_done(acct, rc);

    got = cas[0].bootstrap_at - ngx_current_msec;
    if (got != want * 1000 || chained != 1) {
        printf("FAIL: %s: %lu ms, want %lu s\n", what, (unsigned long) got,
               (unsigned long) want);
        failures++;
    }
    if (accounts != (rc == NGX_OK) || pools != accounts
        || (cas[0].account != NULL) != (rc == NGX_OK)
        || cas[0].account_live != (ngx_uint_t) (rc == NGX_OK))
    {
        printf("FAIL: %s: account state\n", what);
        failures++;
    }
}


/* The first CA registers, then an order ends with the account lost. */
static void
lose(const char *what, ngx_int_t hint, ngx_msec_t want)
{
    finish(what, NGX_OK, 1, 0, 0);
    ngx_memzero(&ngx_autocert_kick_timer, sizeof(ngx_event_t));
    cas[0].bootstrap_told = 0;
    cas[0].account->lost = 1;
    cas[0].account->retry_after = hint;

    ngx_autocert_account_settle(cas[0].account, NGX_ERROR);

    if (cas[0].bootstrap_at - ngx_current_msec != want * 1000
        || !ngx_autocert_kick_timer.timer_set
        || ngx_autocert_kick_timer.timer.key != cas[0].bootstrap_at)
    {
        printf("FAIL: %s: %lu ms, want %lu s\n", what,
               (unsigned long) (cas[0].bootstrap_at - ngx_current_msec),
               (unsigned long) want);
        failures++;
    }
    if (accounts != 0 || pools != 0 || cas[0].account != NULL
        || cas[0].account_pool != NULL || cas[0].account_live
        || !cas[0].bootstrap_told)
    {
        printf("FAIL: %s: lost account still in use\n", what);
        failures++;
    }
}


static void
test_failed_bootstrap(void)
{
    static const ngx_msec_t  steps[] = { 30, 60, 120, 240, 480, 960, 1920,
                                         3600, 3600, 3600 };
    ngx_uint_t               i;

    for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        finish("doubling", NGX_ERROR, 1, 0, steps[i]);
    }

    finish("hint above the maximum", NGX_ERROR, 1, 86400, 86400);
    finish("hint below the delay", NGX_ERROR, 1, 45, 3600);
    finish("other CA untouched", NGX_ERROR, 1, 0, 3600);
    check(cas[1].bootstrap_at == 0 && cas[1].bootstrap_fails == 0,
          "another CA was delayed");

    /* Only an order that works proves that the account does. */
    finish("success", NGX_OK, 1, 0, 0);
    ngx_autocert_account_settle(cas[0].account, NGX_ERROR);
    check(cas[0].account_live && accounts == 1, "failed order keeps account");
    finish("failure after a failed order", NGX_ERROR, 1, 0, 3600);
    finish("success", NGX_OK, 1, 0, 0);
    ngx_autocert_account_settle(cas[0].account, NGX_OK);
    check(cas[0].account_live && accounts == 1, "good order keeps account");
    finish("first failure after a good order", NGX_ERROR, 1, 0, 30);
    finish("hint above the delay", NGX_ERROR, 1, 300, 300);

    /* No answer: retried soon, and a long outage does not add up. */
    cas[0].bootstrap_fails = 0;
    finish("outage", NGX_ERROR, 0, 0, 30);
    for (i = 0; i < 20; i++) {
        finish("outage goes on", NGX_ERROR, 0, 0, 60);
    }
    finish("first answer after the outage", NGX_ERROR, 1, 0, 60);
    finish("second answer after the outage", NGX_ERROR, 1, 0, 120);
    finish("outage after answers", NGX_ERROR, 0, 0, 60);
    finish("outage keeps the count", NGX_ERROR, 1, 0, 240);

    cas[0].bootstrap_fails = (ngx_uint_t) 1 << 20;
    finish("many failures", NGX_ERROR, 1, 0, 3600);

    finish("declined", NGX_DECLINED, 1, 0, 0);
    check(cas[0].account_declined, "declined CA not marked");
    cas[0].account_declined = 0;
    cas[0].bootstrap_fails = 0;
}


static void
test_lost_account(void)
{
    ngx_msec_t               at;
    ngx_autocert_order_t     paused;
    ngx_autocert_account_t  *old;

    lose("first loss", 0, 30);
    lose("second loss", 45, 60);
    lose("third loss", 300, 300);
    finish("refused after losses", NGX_ERROR, 1, 0, 240);
    check(cas[1].bootstrap_at == 0 && cas[1].bootstrap_fails == 0,
          "a loss delayed another CA");

    finish("registered again", NGX_OK, 1, 0, 0);
    ngx_autocert_account_settle(cas[0].account, NGX_OK);
    lose("first loss after a good order", 86400, 86400);

    /* The kick timer moves to the CA that is due first. */
    finish("registered again", NGX_OK, 1, 0, 0);
    ngx_add_timer(&ngx_autocert_kick_timer, HOUR);
    cas[0].account->lost = 1;
    ngx_autocert_account_settle(cas[0].account, NGX_ERROR);
    check(ngx_autocert_kick_timer.timer.key == ngx_current_msec + 60 * 1000,
          "kick timer not pulled earlier");

    finish("registered again", NGX_OK, 1, 0, 0);
    ngx_add_timer(&ngx_autocert_kick_timer, 1000);
    at = ngx_autocert_kick_timer.timer.key;
    cas[0].account->lost = 1;
    ngx_autocert_account_settle(cas[0].account, NGX_ERROR);
    check(ngx_autocert_kick_timer.timer.key == at, "kick timer moved later");

    /* The end of a running chain arms the timer for all CAs. */
    finish("registered again", NGX_OK, 1, 0, 0);
    ngx_memzero(&ngx_autocert_kick_timer, sizeof(ngx_event_t));
    (void) start(&cas[1]);
    cas[0].account->lost = 1;
    ngx_autocert_account_settle(cas[0].account, NGX_ERROR);
    check(!ngx_autocert_kick_timer.timer_set, "timer armed during a chain");
    check(cas[0].account == NULL && cas[1].account != NULL && accounts == 1,
          "wrong account dropped during a chain");
    drop(&cas[1]);

    finish("registered again", NGX_OK, 1, 0, 0);
    ngx_exiting = 1;
    cas[0].account->lost = 1;
    ngx_autocert_account_settle(cas[0].account, NGX_ERROR);
    check(!ngx_autocert_kick_timer.timer_set, "timer armed while exiting");
    check(accounts == 0 && pools == 0, "account kept while exiting");
    ngx_exiting = 0;

    /* A paused PQ order goes on with its account until it ends. */
    cas[0].bootstrap_fails = 0;
    finish("registered", NGX_OK, 1, 0, 0);
    old = cas[0].account;
    ngx_memzero(&paused, sizeof(paused));
    paused.account = old;
    ngx_autocert_pqc_paused = &paused;
    old->lost = 1;
    ngx_autocert_account_settle(old, NGX_ERROR);
    check(accounts == 1 && pools == 1 && ngx_autocert_pqc_account == old,
          "account of the paused order not kept");
    check(cas[0].account == NULL && !cas[0].account_live,
          "account of the paused order still used for new ones");

    ngx_autocert_account_done(start(&cas[0]), NGX_OK);
    cas[0].account->lost = 1;
    ngx_autocert_account_settle(cas[0].account, NGX_ERROR);
    check(accounts == 1 && ngx_autocert_pqc_account == old
          && cas[0].bootstrap_fails == 2,
          "second loss during the paused order");

    ngx_autocert_account_done(start(&cas[0]), NGX_OK);
    ngx_autocert_pqc_paused = NULL;             /* resumed */
    ngx_autocert_account_settle(old, NGX_OK);
    check(accounts == 1 && pools == 1 && ngx_autocert_pqc_account == NULL
          && ngx_autocert_pqc_account_pool == NULL,
          "old account not freed once");
    check(cas[0].account_live && cas[0].bootstrap_fails == 2,
          "end of the old order changed the new account");
    drop(&cas[0]);
    cas[0].bootstrap_fails = 0;
}


static void
test_sweep(void)
{
    ngx_event_t  *timer = &ngx_autocert_sched_timer;

    ngx_autocert_sched_due_at = NGX_MAX_TIME_T_VALUE;
    finish("before the scheduler", NGX_OK, 1, 0, 0);
    check(!timer->timer_set
          && ngx_autocert_sched_due_at == NGX_MAX_TIME_T_VALUE,
          "sweep changed before the scheduler was armed");

    timer->handler = (ngx_event_handler_pt) abort;
    ngx_add_timer(timer, 12 * HOUR);
    finish("sweep far away", NGX_OK, 1, 0, 0);
    check(timer->timer.key == ngx_current_msec + 60 * 1000,
          "sweep not pulled earlier");

    ngx_add_timer(timer, 1000);
    finish("sweep soon", NGX_OK, 1, 0, 0);
    check(timer->timer.key == ngx_current_msec + 1000, "sweep moved later");

    timer->timer_set = 0;
    finish("sweep running", NGX_OK, 1, 0, 0);
    check(!timer->timer_set && ngx_autocert_sched_due_at == ngx_time(),
          "running sweep not marked");
    ngx_autocert_sched_due_at = 5;
    finish("sweep marked before", NGX_OK, 1, 0, 0);
    check(ngx_autocert_sched_due_at == 5, "mark of the sweep moved later");

    ngx_autocert_sched_due_at = NGX_MAX_TIME_T_VALUE;
    finish("failed registration", NGX_ERROR, 1, 0, 30);
    check(ngx_autocert_sched_due_at == NGX_MAX_TIME_T_VALUE,
          "dead CA marked the sweep");
}


/* The CA has not answered a request until its reply is here. */
static void
test_request_start(void)
{
    static const ngx_int_t  results[] = { NGX_ERROR, NGX_OK };
    ngx_autocert_account_t  acct;
    ngx_str_t               s = ngx_null_string, delay;
    ngx_uint_t              i;

    for (i = 0; i < 2; i++) {
        ngx_memzero(&acct, sizeof(acct));
        acct.log = &test_log;
        acct.answered = 1;
        acct.retry_after = 5;
        request_rc = results[i];
        pools += request_rc != NGX_OK;      /* the model counts its destroy */
        check(ngx_autocert_account_start(&acct, &s, &s, &s, &s, NULL)
              == request_rc, "result of a start");
        check(acct.answered == (results[i] != NGX_OK),
              "answer of the request before kept or lost at a start");
        check(acct.retry_after == 5, "hint lost at a start");
    }

    ngx_str_set(&delay, "300");
    reply_delay = &delay;
    request->status = 503;
    ngx_autocert_account_note_reply(&acct, request);
    check(acct.answered && acct.retry_after == 300, "reply not noted");
    (ngx_destroy_pool)(request->pool);
}


/* The status of the made-up request: 0, or a 429 with no usable delay. */
static ngx_uint_t  unsent_status;


/* The caller of a POST: an order, or the key rollover of a bootstrap. */
static void
order_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    check(rc == NGX_ERROR && req->status == unsent_status
          && req->bad_nonce_retry_not_sent,
          "failed POST not reported as unsent");
    ngx_autocert_order_note_retry_after(req->data, req);
}


static void
rollover_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    (void) rc;
    ngx_autocert_account_note_reply(req->data, req);
}


/* A POST or newNonce request that is never sent does not turn a CA that
 * answered into one that is down, so its retry delay keeps growing. */
static void
test_unsent_request(void)
{
    static const char  nonce_error[] =
        "{\"type\":\"urn:ietf:params:acme:error:badNonce\"}";
    ngx_str_t                    delay;
    ngx_uint_t                   i, fails;
    ngx_autocert_account_t       acct;
    ngx_autocert_acme_request_t  req, reserved;

    ngx_memzero(&acct, sizeof(acct));
    acct.log = &test_log;
    ngx_str_set(&acct.kid, "k");
    ngx_str_set(&acct.post_url, "u");
    ngx_str_set(&acct.nonce, "n");
    acct.post_pool = ngx_create_pool(NGX_MIN_POOL_SIZE, &test_log);
    acct.answered = 1;
    request_rc = NGX_ERROR;
    real_pools = 1;
    check(ngx_autocert_account_send_post(&acct) == NGX_ERROR,
          "unsent POST reported as sent");
    check(acct.answered == 1, "answer lost by a POST that was not sent");

    fails = 0;
    for (i = 0; i < 3; i++) {
        check(ngx_autocert_bootstrap_delay(&fails, acct.answered, 0)
              == (ngx_msec_t) 30000 << i,
              "delay does not grow after a POST that was not sent");
    }
    (ngx_destroy_pool)(acct.post_pool);

    /* The CA answers badNonce and the retry cannot be sent: with the nonce of
     * that answer, then without one, which asks newNonce first. */
    for (i = 0; i < 2; i++) {
        ngx_memzero(&acct, sizeof(acct));
        ngx_memzero(&req, sizeof(req));
        ngx_memzero(&reserved, sizeof(reserved));
        acct.log = &test_log;
        ngx_str_set(&acct.kid, "k");
        ngx_str_set(&acct.post_url, "u");
        acct.post_pool = ngx_create_pool(NGX_MIN_POOL_SIZE, &test_log);
        acct.post_fail_req = &reserved;
        acct.post_handler = rollover_done;
        acct.post_data = &acct;
        req.data = &acct;
        req.status = 400;
        req.pool = ngx_create_pool(1024, &test_log);
        req.body_out.data = (u_char *) nonce_error;
        req.body_out.len = sizeof(nonce_error) - 1;
        ngx_str_set(&delay, "Bw");      /* the model: the nonce header */
        reply_delay = i == 0 ? &delay : NULL;
        request = NULL;
        ngx_autocert_account_post_done(&req, NGX_OK);
        check(request != NULL && acct.post_fail_req == NULL,
              "badNonce retry not tried or not failed");
        check(acct.answered == 1, "badNonce answer lost by an unsent retry");
        if (acct.nonce_pool != NULL) {
            (ngx_destroy_pool)(acct.nonce_pool);
        }
    }

    real_pools = 0;
    request_rc = NGX_OK;
}


static ngx_uint_t  reply_nonce_is_fresh;

static void
capture_post_nonce(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    check(rc == NGX_OK, "409 response did not complete as a POST");
    reply_nonce_is_fresh = req->fresh_nonce;
    (ngx_destroy_pool)(req->pool);
}


static void
test_post_reply_nonce(void)
{
    ngx_autocert_account_t       acct = {0};
    ngx_autocert_acme_request_t  req = {0};
    ngx_str_t                    invalid = ngx_string("a=b");
    ngx_str_t                    valid = ngx_string("AQID");

    acct.log = &test_log;
    acct.post_handler = capture_post_nonce;
    acct.post_data = &acct;
    req.status = 409;
    real_pools = 1;

    req.pool = ngx_create_pool(1024, &test_log);
    req.data = &acct;
    reply_delay = NULL;
    ngx_autocert_account_post_done(&req, NGX_OK);
    check(!reply_nonce_is_fresh, "absent Replay-Nonce was accepted");

    req.pool = ngx_create_pool(1024, &test_log);
    req.data = &acct;
    reply_delay = &invalid;
    ngx_autocert_account_post_done(&req, NGX_OK);
    check(!reply_nonce_is_fresh && acct.nonce.len == 0,
          "invalid Replay-Nonce was accepted");

    req.pool = ngx_create_pool(1024, &test_log);
    req.data = &acct;
    reply_delay = &valid;
    ngx_autocert_account_post_done(&req, NGX_OK);
    check(reply_nonce_is_fresh && acct.nonce.len == valid.len
          && ngx_memcmp(acct.nonce.data, valid.data, valid.len) == 0,
          "valid Replay-Nonce was unavailable to the next POST");

    if (acct.nonce_pool != NULL) {
        (ngx_destroy_pool)(acct.nonce_pool);
    }
    reply_delay = NULL;
    real_pools = 0;
}


/* The answer to a newNonce request for a POST counts as one to the POST. */
static void
test_no_nonce(void)
{
    static const struct {
        ngx_uint_t   status;
        const char  *delay;
        ngx_int_t    hint;          /* of the account; 5 was there before */
        ngx_int_t    hold;          /* of the order */
    } t[] = {
        { 503, "300", 300, 300 },
        { 429, "300", 300, 300 },
        { 429, "3", 5, 3 },         /* the longest one stays */
        { 503, "0", 5, 0 },
        { 503, "soon", 5, 0 },
        { 503, NULL, 5, 0 },
        { 429, NULL, 5, 60 },       /* as for a POST */
        { 429, "soon", 5, 60 },
        { 429, "0", 5, 0 },
        { 500, "300", 300, 0 },     /* as for a POST */
        { 200, NULL, 5, 0 },        /* no nonce in it */
        { 0, NULL, 5, 0 },          /* no answer */
    };
    ngx_str_t                    delay;
    ngx_uint_t                   i, rollover;
    ngx_autocert_order_t         order;
    ngx_autocert_account_t       acct;
    ngx_autocert_acme_request_t  req, reserved;

    for (i = 0; i < 2 * sizeof(t) / sizeof(t[0]); i++) {
        const char  *text = t[i / 2].delay;

        rollover = i % 2;
        ngx_memzero(&order, sizeof(order));
        ngx_memzero(&acct, sizeof(acct));
        ngx_memzero(&req, sizeof(req));
        ngx_memzero(&reserved, sizeof(reserved));
        reply_delay = NULL;
        if (text != NULL) {
            delay.data = (u_char *) text;
            delay.len = strlen(text);
            reply_delay = &delay;
        }
        acct.retry_after = 5;
        acct.post_retried = 1;
        acct.post_fail_req = &reserved;
        acct.post_handler = rollover ? rollover_done : order_done;
        acct.post_data = rollover ? (void *) &acct : (void *) &order;
        req.data = &acct;
        req.status = t[i / 2].status;
        req.pool = malloc(sizeof(ngx_pool_t));
        pools++;
        request = NULL;
        unsent_status = t[i / 2].status == 429 && t[i / 2].hold == 60
                        ? 429 : 0;

        ngx_autocert_account_renonce_done(&req, req.status ? NGX_OK
                                                           : NGX_ERROR);

        if (request != NULL || acct.post_fail_req != NULL
            || acct.answered != (t[i / 2].status != 0)
            || acct.retry_after != t[i / 2].hint
            || (!rollover && order.retry_after
                != (t[i / 2].hold ? ngx_time() + t[i / 2].hold : 0)))
        {
            printf("FAIL: newNonce %lu%s: answered %lu, delay %ld, "
                   "hold %ld\n", (unsigned long) t[i / 2].status,
                   rollover ? " in a rollover" : "",
                   (unsigned long) acct.answered, (long) acct.retry_after,
                   (long) order.retry_after);
            failures++;
        }
    }

    /* With a nonce the POST goes out, and its own answer counts. */
    ngx_str_set(&delay, "Bw");      /* the model gives it for any header */
    reply_delay = &delay;
    request_rc = NGX_OK;
    acct.log = &test_log;
    ngx_str_set(&acct.kid, "k");
    ngx_str_set(&acct.post_url, "u");
    acct.post_pool = ngx_create_pool(NGX_MIN_POOL_SIZE, &test_log);
    req.status = 200;
    req.pool = malloc(sizeof(ngx_pool_t));
    pools++;
    ngx_autocert_account_renonce_done(&req, NGX_OK);
    check(request != NULL && acct.nonce.len == delay.len,
          "POST not sent with the nonce");
    check(!acct.answered, "answer to newNonce counted for the POST");
    ngx_memzero(&reserved, sizeof(reserved));
    reserved.data = &acct;
    rollover_done(&reserved, NGX_ERROR);
    check(!acct.answered, "unanswered POST counted as answered");
    (ngx_destroy_pool)(request->pool);
    (ngx_destroy_pool)(acct.post_pool);
    (ngx_destroy_pool)(acct.nonce_pool);
}


static void
test_error_type(void)
{
#define TYPE  "\"type\":\"urn:ietf:params:acme:error:"
    static const struct {
        ngx_uint_t   done, was, status;
        const char  *body;
        ngx_uint_t   want;
        ngx_int_t    hint;          /* 5 is the one left by the bootstrap */
        const char  *delay;
    } t[] = {
        { 1, 0, 400, "{" TYPE "accountDoesNotExist\"}", 1, 0, NULL },
        { 1, 0, 400, "{" TYPE "accountDoesNotExist\"}", 1, 300, "300" },
        { 1, 0, 400, "{" TYPE "accountDoesNotExist\"}", 1, 0, "soon" },
        { 1, 0, 403, "{" TYPE "unauthorized\"}", 0, 5, "300" },
        { 1, 0, 403, "{\"detail\":\"x\"," TYPE "accountDoesNotExist\"}", 1, 0, NULL },
        { 0, 0, 400, "{" TYPE "accountDoesNotExist\"}", 0, 5, NULL },
        { 1, 0, 500, "{" TYPE "accountDoesNotExist\"}", 0, 5, NULL },
        { 1, 0, 200, "{" TYPE "accountDoesNotExist\"}", 0, 5, NULL },
        { 1, 0, 403, "{" TYPE "unauthorized\"}", 0, 5, NULL },
        { 1, 0, 400, "{" TYPE "accountDoesNotExistX\"}", 0, 5, NULL },
        { 1, 0, 400, "{" TYPE "accountDoesNotExist\"," TYPE "malformed\"}", 0, 5, NULL },
        { 1, 0, 400, "{\"type\":1}", 0, 5, NULL },
        { 1, 0, 400, "accountDoesNotExist", 0, 5, NULL },
        { 1, 0, 400, "", 0, 5, NULL },
        { 1, 1, 200, "{}", 0, 5, NULL },
        { 1, 1, 429, "{" TYPE "rateLimited\"}", 1, 5, NULL },
        { 1, 1, 503, "", 1, 5, NULL },
    };
    ngx_str_t                    delay;
    ngx_uint_t                   i;
    ngx_autocert_account_t       acct;
    ngx_autocert_acme_request_t  req;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        ngx_memzero(&acct, sizeof(acct));
        ngx_memzero(&req, sizeof(req));
        acct.done = t[i].done;
        acct.lost = t[i].was;
        acct.retry_after = 5;
        ngx_str_null(&delay);
        reply_delay = NULL;
        if (t[i].delay != NULL) {
            delay.data = (u_char *) t[i].delay;
            delay.len = strlen(t[i].delay);
            reply_delay = &delay;
        }
        req.pool = ngx_create_pool(1024, &test_log);
        if (req.pool == NULL) {
            abort();
        }
        req.status = t[i].status;
        req.body_out.data = (u_char *) t[i].body;
        req.body_out.len = strlen(t[i].body);
        ngx_autocert_account_note_lost(&acct, &req);
        if (acct.lost != t[i].want || acct.retry_after != t[i].hint) {
            printf("FAIL: answer %lu: lost %lu, delay %ld\n",
                   (unsigned long) i, (unsigned long) acct.lost,
                   (long) acct.retry_after);
            failures++;
        }
        (ngx_destroy_pool)(req.pool);
    }
}


int
main(void)
{
    static ngx_time_t  now = { .sec = 1800000000 };

    ngx_cached_time = &now;
    /* Close to the end of the range, where the deadline wraps. */
    ngx_current_msec = (ngx_msec_t) -5000;

    test_failed_bootstrap();
    test_lost_account();
    test_sweep();
    test_request_start();
    test_no_nonce();
    test_unsent_request();
    test_post_reply_nonce();
    test_error_type();
    check(accounts == 0 && pools == 0, "accounts left");

    printf("%s: bootstrap retry delay\n", failures ? "FAIL" : "ok");
    return failures != 0;
}
