/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped code that parks an order while its CA asks for a long
 * wait and goes on with it later: the end and the start of an order, the
 * table, the sweep and the teardown. Requests, the registry, the backoff and
 * the metrics are modelled. A key is one heap block, so ASan sees a key that
 * is freed twice or never.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_http_autocert_crypto.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_account.h"
#include "ngx_autocert_alpn.h"
#include "ngx_autocert_metrics.h"
#include "ngx_autocert_order.h"
#include "ngx_autocert_ratecap.h"
#include "ngx_autocert_requests.h"
#include "ngx_autocert_shared_store.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define T0    1700000000
#define HOUR  3600
#define P256  NGX_HTTP_AUTOCERT_KEY_P256
#define P384  NGX_HTTP_AUTOCERT_KEY_P384
#define NGX_AUTOCERT_SCHED_INTERVAL  1
#define ORDER_URL  "https://ca.example/order/1"

typedef struct {
    time_t                       next_eligible;
    ngx_uint_t                   fails;
} ngx_autocert_backoff_t;

typedef struct {
    ngx_autocert_ca_entry_t     *entry;
    ngx_autocert_account_t      *account;
    time_t                       pqc_retry_after;
    ngx_autocert_backoff_t      *backoff;
    ngx_uint_t                   backoff_n;
} ngx_autocert_ca_state_t;

volatile ngx_time_t          *ngx_cached_time;
volatile ngx_cycle_t         *ngx_cycle;
static ngx_time_t             clock_now;
static ngx_log_t              test_log;
static ngx_cycle_t            cycle;
static ngx_autocert_conf_t    conf;

static ngx_autocert_ca_entry_t   entries[2];
static ngx_autocert_account_t    accounts[2];
static ngx_autocert_ca_state_t   states[2];
static ngx_autocert_ca_state_t  *ngx_autocert_ca_states = states;
static ngx_autocert_order_t     *ngx_autocert_order, *ngx_autocert_pqc_paused;
static ngx_pool_t  *ngx_autocert_order_pool, *ngx_autocert_pqc_paused_pool;
static ngx_pool_t  *ngx_autocert_ari_pool, *ngx_autocert_pqc_account_pool;
static ngx_autocert_account_t   *ngx_autocert_pqc_account;
static ngx_event_t               ngx_autocert_sched_timer;
static ngx_uint_t  ngx_autocert_sched_runtime, ngx_autocert_sched_cur_ca,
    ngx_autocert_sched_cur, ngx_autocert_runtime_poll_order,
    ngx_autocert_ari_starting, ngx_autocert_pqc_ca, ngx_autocert_pqc_index,
    ngx_autocert_pqc_revisit, ngx_autocert_order_claimed;
static ngx_autocert_shared_t      *ngx_autocert_shared;
static ngx_autocert_shared_job_t   ngx_autocert_order_job;
static ngx_uint_t                  ngx_autocert_sched_waiting;
static time_t      ngx_autocert_sched_window, ngx_autocert_sched_sweep_start;

/* The runtime ARI cache and the issued-name snapshot, which teardown drops. */
static void       *ngx_autocert_rt_ari;
static struct {
    ngx_array_t  *names;
    ngx_uint_t    index;
} ngx_autocert_runtime_scan;

/* What the code did since the last reset(). */
static unsigned    starts, posts, metrics, fail_records, backoffs, sweeps;
static time_t      held_until, node_hold;
static ngx_uint_t  node_state;
static char        posted_url[64];

static unsigned    keys_made, keys_freed, failures;
static unsigned    fail_post, fail_alloc, alpn_taken, end_inline;

#define CHECK(cond, message)                                                \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("FAIL: %s (line %d)\n", message, __LINE__);              \
            failures++;                                                     \
        }                                                                   \
    } while (0)

#define ngx_quit 0
#define ngx_terminate 0
#define ngx_exiting 0
#undef ngx_add_timer
#define ngx_add_timer(ev, ms)  ((ev)->timer_set = 1, (void) (ms))


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) err; (void) fmt;
}


static EVP_PKEY *
new_key(void)
{
    char  *key = malloc(16);

    if (key == NULL) {
        abort();
    }
    keys_made++;
    return (EVP_PKEY *) key;
}


void
ngx_http_autocert_key_free(EVP_PKEY *key)
{
    if (key != NULL) {
        keys_freed++;
        free(key);
    }
}


ngx_int_t
ngx_http_autocert_key_to_pem(ngx_pool_t *pool, EVP_PKEY *key, ngx_str_t *out)
{
    (void) pool; (void) key;
    ngx_str_null(out);
    return NGX_OK;
}


void
ngx_http_autocert_cleanse(ngx_str_t *s)
{
    ngx_str_null(s);
}


static ngx_int_t
ngx_autocert_order_domain_identifier_safe(ngx_str_t *domain)
{
    (void) domain;
    return NGX_OK;
}


static void
ngx_autocert_order_poll_order_timer(ngx_event_t *ev)
{
    (void) ev;
}


static void
ngx_autocert_order_poll_order_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    (void) req; (void) rc;
}


static void ngx_autocert_order_complete(ngx_autocert_order_t *order,
    ngx_int_t rc, ngx_uint_t due);


ngx_int_t
ngx_autocert_account_post(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_str_t *payload, ngx_autocert_acme_handler_pt handler, void *data)
{
    ngx_autocert_order_t  *order = data;

    CHECK(acct == order->account && payload->len == 0
          && handler == ngx_autocert_order_poll_order_done,
          "the first request polls the order");
    CHECK(url->len < sizeof(posted_url), "a short order URL");
    ngx_memzero(posted_url, sizeof(posted_url));
    ngx_memcpy(posted_url, url->data, url->len);
    posts++;

    if (fail_post) {
        return NGX_ERROR;
    }
    if (end_inline) {
        order->retry_after = ngx_time() + HOUR;
        ngx_autocert_order_complete(order, NGX_AGAIN, 0);
    }
    return NGX_OK;
}


ngx_int_t
ngx_autocert_order_start(ngx_autocert_order_t *order)
{
    order->pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, order->log);
    starts++;
    return order->pool != NULL ? NGX_OK : NGX_ERROR;
}


void
ngx_autocert_order_free(ngx_autocert_order_t *order)
{
    ngx_http_autocert_key_free(order->cert_key);
    order->cert_key = NULL;
    if (order->pool != NULL) {
        ngx_destroy_pool(order->pool);
        order->pool = NULL;
    }
}


void
ngx_autocert_account_free(ngx_autocert_account_t *acct)
{
    (void) acct;
}


ngx_str_t
ngx_autocert_alpn_name(const ngx_str_t *identifier, u_char *buf)
{
    (void) buf;
    return *identifier;
}


ngx_uint_t
ngx_autocert_alpn_busy(ngx_shm_zone_t *zone, ngx_str_t *domain)
{
    (void) zone; (void) domain;
    return alpn_taken;
}


ngx_int_t
ngx_autocert_get_conf(ngx_cycle_t *c, ngx_autocert_conf_t *out)
{
    (void) c;
    *out = conf;
    return NGX_OK;
}


ngx_int_t
ngx_autocert_requests_set_state(ngx_shm_zone_t *zone, ngx_str_t *host,
    ngx_uint_t state, time_t next_eligible)
{
    (void) zone; (void) host;
    node_state = state;
    node_hold = next_eligible;
    return NGX_OK;
}


ngx_int_t
ngx_autocert_requests_record_issuance(ngx_shm_zone_t *zone, ngx_str_t *host,
    time_t next_eligible)
{
    return ngx_autocert_requests_set_state(zone, host, NGX_AUTOCERT_REQ_ISSUED,
                                           next_eligible);
}


void
ngx_autocert_metrics_order_done(ngx_cycle_t *c, ngx_str_t *name,
    ngx_uint_t key_type, ngx_int_t rc)
{
    (void) c; (void) name; (void) key_type; (void) rc;
    metrics++;
}


static void
ngx_autocert_runtime_marker_write(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *host)
{
    (void) c; (void) acf; (void) host;
}


static void
ngx_autocert_rt_fail_record(ngx_str_t *host, time_t now)
{
    (void) host; (void) now;
    fail_records++;
}


static void
ngx_autocert_rt_order_accounted(ngx_autocert_order_t *order)
{
    (void) order;
}


static void
ngx_autocert_backoff_record(ngx_autocert_ca_state_t *state, ngx_uint_t index,
    ngx_uint_t success)
{
    (void) state; (void) index;
    backoffs += !success;
}


static void
ngx_autocert_backoff_hold(ngx_autocert_ca_state_t *state, ngx_uint_t index,
    time_t when)
{
    (void) state; (void) index;
    held_until = when;
}


static void
ngx_autocert_account_settle(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    (void) acct; (void) rc;
}


static void
ngx_autocert_sched_order_done(ngx_cycle_t *c)
{
    (void) c;
}


static void
ngx_autocert_sched_rescan(void)
{
}


static void
ngx_autocert_sched_pump(ngx_cycle_t *c)
{
    (void) c;
    sweeps++;
}


/* No shared store here: see test_shared_gate.c. */
static time_t
ngx_autocert_backoff_delay(ngx_uint_t fails)
{
    (void) fails;
    return 0;
}


static ngx_int_t
ngx_autocert_order_claim(ngx_autocert_order_t *order)
{
    (void) order;
    CHECK(0, "no claim without a shared store");
    return NGX_ERROR;
}


static ngx_int_t
ngx_autocert_shared_gate(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_autocert_order_t *order, ngx_autocert_shared_rc_e rc, ngx_msec_t wait,
    time_t *until)
{
    (void) c; (void) acf; (void) order; (void) rc; (void) wait; (void) until;
    return NGX_ERROR;
}


static void
ngx_autocert_order_publish(ngx_autocert_order_t *order)
{
    (void) order;
    CHECK(0, "no claim to publish under");
}


void
ngx_autocert_shared_hold(ngx_autocert_shared_t *sh, ngx_msec_t ms,
    ngx_uint_t fails)
{
    (void) sh; (void) ms; (void) fails;
    CHECK(0, "no claim to hold");
}


/* The driver's callbacks; an order here ends through order_complete. */
static void
ngx_autocert_order_issued(ngx_autocert_order_t *order, ngx_int_t rc)
{
    (void) order; (void) rc;
}


static void
ngx_autocert_pqc_complete(ngx_autocert_order_t *order, ngx_int_t rc)
{
    (void) order; (void) rc;
}


static void
ngx_autocert_pqc_pause(ngx_autocert_order_t *order)
{
    (void) order;
}


static ngx_int_t
ngx_autocert_pqc_resume(ngx_autocert_order_t *order)
{
    (void) order;
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_pqc_candidate(ngx_autocert_order_t *order, ngx_uint_t variant,
    const ngx_autocert_pqc_validation_t *validation)
{
    (void) order; (void) variant; (void) validation;
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_order_storable(ngx_autocert_order_t *order)
{
    (void) order;
    return NGX_OK;
}


static void *
test_alloc(size_t size, ngx_log_t *log)
{
    return fail_alloc ? NULL : ngx_alloc(size, log);
}


static ngx_int_t ngx_autocert_order_launch(ngx_autocert_order_t *order);


/* These cases use parked CA orders with no shared challenge. */
static ngx_int_t
ngx_autocert_order_share(ngx_autocert_order_t *order)
{
    (void) order;
    abort();
}


static void
ngx_autocert_order_unshare(ngx_autocert_order_t *order)
{
    (void) order;
    abort();
}


/* A certificate that is refused or replaces one is in test_shared_gate.c. */
static time_t
ngx_autocert_refused_record(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle; (void) acf; (void) name; (void) key_type;
    (void) pqc_alg;
    abort();
}


static void
ngx_autocert_refused_clear(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle; (void) acf; (void) name; (void) key_type;
    (void) pqc_alg;
}


#include "parked_type.inc"
#define ngx_alloc(size, log)  test_alloc(size, log)
#include "parked.inc"
#undef ngx_alloc


static ngx_str_t
str(const char *s)
{
    ngx_str_t  out;

    out.len = strlen(s);
    out.data = (u_char *) s;
    return out;
}


static unsigned
tickets(void)
{
    unsigned  i, n = 0;

    for (i = 0; i < NGX_AUTOCERT_PARKED_MAX; i++) {
        n += ngx_autocert_parked[i] != NULL;
    }
    return n;
}


static void
reset(void)
{
    starts = posts = metrics = fail_records = backoffs = sweeps = 0;
    held_until = node_hold = 0;
    node_state = 0;
    posted_url[0] = '\0';
}


static ngx_int_t
launch(ngx_uint_t ca, const char *name, ngx_uint_t key_type,
    ngx_uint_t runtime, ngx_uint_t pqc)
{
    ngx_str_t  host = str(name);

    ngx_autocert_sched_cur_ca = ca;
    return ngx_autocert_start_order_for(&cycle, &conf, &states[ca], &host,
                                        key_type, runtime, pqc);
}


/* The active order reached an accepted finalize and must now wait. */
static void
wait_long(const char *url, time_t wait)
{
    ngx_autocert_order_t  *order = ngx_autocert_order;

    if (order->cert_key == NULL) {
        order->cert_key = new_key();
    }
    if (order->order_url.len == 0) {
        order->order_url = str(url);
    }
    order->retry_after = ngx_time() + wait;
    ngx_autocert_order_complete(order, NGX_AGAIN, 0);
}


static void
park(ngx_uint_t ca, const char *name, ngx_uint_t key_type, ngx_uint_t runtime)
{
    CHECK(launch(ca, name, key_type, runtime, 0) == NGX_OK, "an order starts");
    wait_long(ORDER_URL, HOUR);
}


/* End the active order; every key made so far must be gone or in a ticket. */
static void
finish(ngx_int_t rc)
{
    if (ngx_autocert_order != NULL) {
        ngx_autocert_order_complete(ngx_autocert_order, rc, 0);
    }
    CHECK(keys_made - keys_freed == tickets(), "one owner for every key");
}


static void
test_continue(void)
{
    EVP_PKEY    *key;
    ngx_uint_t   runtime;

    for (runtime = 0; runtime < 2; runtime++) {
        reset();
        CHECK(launch(0, "a.example.com", P256, runtime, 0) == NGX_OK
              && starts == 1 && posts == 0, "a name without a ticket");
        key = ngx_autocert_order->cert_key = new_key();
        wait_long(ORDER_URL, HOUR);

        CHECK(ngx_autocert_order == NULL && ngx_autocert_order_pool == NULL,
              "a waiting order leaves the slot");
        CHECK(tickets() == 1 && keys_freed == keys_made - 1,
              "the ticket has the key");
        CHECK(ngx_autocert_parked[0]->retry_after == ngx_time() + HOUR,
              "the ticket has the CA's deadline");
        CHECK(metrics == 0 && fail_records == 0, "waiting is no failure");
        CHECK(states[0].pqc_retry_after == ngx_time() + HOUR,
              "the CA is held for ML-DSA-65 orders");
        if (runtime) {
            CHECK(node_state == NGX_AUTOCERT_REQ_FAILED
                  && node_hold == ngx_time() + HOUR && backoffs == 0,
                  "a waiting runtime name is not pending");
        } else {
            CHECK(backoffs == 1 && held_until == ngx_time() + HOUR,
                  "a waiting name is held until the deadline");
        }

        clock_now.sec += HOUR;
        reset();
        CHECK(launch(0, "a.example.com", P256, runtime, 0) == NGX_OK,
              "the name is due again");
        CHECK(starts == 0 && posts == 1 && strcmp(posted_url, ORDER_URL) == 0,
              "the order goes on without a new one");
        CHECK(tickets() == 0 && ngx_autocert_order->cert_key == key
              && ngx_autocert_order->finalized
              && ngx_autocert_order->parked_at == ngx_time() - HOUR,
              "the order has the key again");
        finish(NGX_OK);
        CHECK(metrics == !runtime && fail_records == 0 && tickets() == 0,
              "the end counts once");
    }
}


/* Any other CA, name, key type or account gets a new order. */
static void
test_lookup(void)
{
    ngx_str_t  kid = accounts[0].kid;

    park(0, "a.example.com", P256, 0);
    reset();
    CHECK(launch(0, "a.example.com", P384, 0, 0) == NGX_OK, "other key type");
    finish(NGX_ERROR);
    CHECK(launch(1, "a.example.com", P256, 0, 0) == NGX_OK, "other CA");
    finish(NGX_ERROR);
    CHECK(launch(0, "b.example.com", P256, 0, 0) == NGX_OK, "other name");
    finish(NGX_ERROR);
    CHECK(launch(0, "a.example.co", P256, 0, 0) == NGX_OK, "shorter name");
    finish(NGX_ERROR);
    CHECK(launch(0, "a.example.com", P256, 0, 1) == NGX_OK, "ML-DSA-65 order");
    finish(NGX_ERROR);
    CHECK(starts == 5 && posts == 0 && tickets() == 1,
          "none of these uses the ticket");

    /* Two key types of one name wait side by side. */
    park(0, "a.example.com", P384, 0);
    CHECK(tickets() == 2, "one ticket for each key type");
    reset();
    CHECK(launch(0, "a.example.com", P384, 0, 0) == NGX_OK && posts == 1
          && tickets() == 1, "each continues its own order");
    finish(NGX_OK);

    accounts[0].kid = str("https://ca.example/acct/9");
    CHECK(kid.len == accounts[0].kid.len, "account URLs of one length");
    reset();
    CHECK(launch(0, "a.example.com", P256, 0, 0) == NGX_OK && starts == 1
          && posts == 0 && tickets() == 0,
          "a ticket of another account is dropped");
    finish(NGX_ERROR);
    accounts[0].kid = kid;
}


static void
test_limits(void)
{
    static char  url[2050], name[255], names[NGX_AUTOCERT_PARKED_MAX + 1][8];
    unsigned     i;
    ngx_str_t    kid = accounts[0].kid;

    memset(url, 'u', sizeof(url) - 1);
    memset(name, 'n', sizeof(name) - 1);

    reset();
    CHECK(launch(0, "a.example.com", P256, 0, 0) == NGX_OK, "launch");
    wait_long(url, HOUR);
    CHECK(tickets() == 0 && metrics == 1 && backoffs == 1
          && held_until == ngx_time() + HOUR, "order URL of 2049 bytes fails");
    finish(NGX_ERROR);
    CHECK(launch(0, "a.example.com", P256, 0, 0) == NGX_OK, "launch");
    wait_long(url + 1, HOUR);
    CHECK(tickets() == 1 && ngx_autocert_parked[0]->url.len == 2048,
          "order URL of 2048 bytes waits");
    ngx_autocert_parked_drop(0);

    accounts[0].kid = str(url);
    park(0, "a.example.com", P256, 0);
    CHECK(tickets() == 0, "account URL of 2049 bytes fails");
    accounts[0].kid = str(url + 1);
    park(0, "a.example.com", P256, 0);
    CHECK(tickets() == 1, "account URL of 2048 bytes waits");
    ngx_autocert_parked_drop(0);
    accounts[0].kid = kid;

    park(0, name, P256, 0);
    CHECK(tickets() == 0, "name of 254 bytes fails");
    park(0, name + 1, P256, 0);
    CHECK(tickets() == 1, "name of 253 bytes waits");
    ngx_autocert_parked_drop(0);

    reset();
    fail_alloc = 1;
    park(0, "a.example.com", P256, 1);
    fail_alloc = 0;
    CHECK(tickets() == 0 && fail_records == 1
          && node_state == NGX_AUTOCERT_REQ_FAILED
          && node_hold == ngx_time() + HOUR, "no memory: a failed order");

    /* A full table refuses the next order and evicts nothing. */
    for (i = 0; i <= NGX_AUTOCERT_PARKED_MAX; i++) {
        snprintf(names[i], sizeof(names[i]), "n%u", i);
        reset();
        park(0, names[i], P256, 0);
        CHECK(metrics == (i == NGX_AUTOCERT_PARKED_MAX),
              "only the order without a place fails");
    }
    CHECK(tickets() == 32, "32 orders wait");
    finish(NGX_ERROR);
    reset();
    for (i = 0; i < NGX_AUTOCERT_PARKED_MAX; i++) {
        CHECK(launch(0, names[i], P256, 0, 0) == NGX_OK, "launch");
        finish(NGX_OK);
    }
    CHECK(posts == 32 && starts == 0 && tickets() == 0, "all of them go on");
}


static void
test_times(void)
{
    ngx_autocert_sched_timer.data = &cycle;

    clock_now.sec = T0;
    park(0, "a.example.com", P256, 0);
    clock_now.sec = T0 + 24 * HOUR - 1;
    park(0, "a.example.com", P256, 0);
    CHECK(tickets() == 1 && ngx_autocert_parked[0]->parked_at == T0,
          "a second wait keeps the time of the first");
    CHECK(ngx_autocert_parked[0]->retry_after == ngx_time() + HOUR,
          "and has its own deadline");
    clock_now.sec = T0 + 24 * HOUR;
    reset();
    park(0, "a.example.com", P256, 0);
    CHECK(posts == 1 && tickets() == 0 && metrics == 1,
          "no new wait after 24 hours");
    finish(NGX_ERROR);

    clock_now.sec = T0;
    park(0, "a.example.com", P256, 0);
    clock_now.sec = T0 + 1;
    park(0, "b.example.com", P256, 0);
    clock_now.sec = T0 + 48 * HOUR - 1;
    reset();
    ngx_autocert_sched_handler(&ngx_autocert_sched_timer);
    CHECK(sweeps == 1 && tickets() == 2, "a sweep keeps younger tickets");
    clock_now.sec = T0 + 48 * HOUR;
    ngx_autocert_sched_handler(&ngx_autocert_sched_timer);
    CHECK(sweeps == 2 && tickets() == 1, "a sweep drops one of 48 hours");
    finish(NGX_ERROR);
    clock_now.sec++;
    CHECK(launch(0, "b.example.com", P256, 0, 0) == NGX_OK && starts == 1
          && posts == 0 && tickets() == 0, "too old to go on");
    finish(NGX_ERROR);
}


static void
test_start(void)
{
    park(0, "a.example.com", P256, 0);
    conf.challenge = NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01;
    conf.alpn_zone = (ngx_shm_zone_t *) &conf;
    alpn_taken = 1;
    CHECK(launch(0, "a.example.com", P256, 0, 0) == NGX_BUSY
          && tickets() == 1, "a busy name keeps its ticket");
    alpn_taken = 0;
    conf.challenge = NGX_AUTOCERT_CHALLENGE_HTTP_01;
    conf.alpn_zone = NULL;

    reset();
    fail_post = 1;
    CHECK(launch(0, "a.example.com", P256, 0, 0) == NGX_ERROR && posts == 1
          && ngx_autocert_order == NULL && ngx_autocert_order_pool == NULL
          && tickets() == 0, "the first request cannot start");
    fail_post = 0;
    finish(NGX_ERROR);

    /* The first request ends the order before the launch returns. */
    park(0, "a.example.com", P256, 0);
    end_inline = 1;
    CHECK(launch(0, "a.example.com", P256, 0, 0) == NGX_OK
          && ngx_autocert_order == NULL && tickets() == 1,
          "parked again within the launch");
    end_inline = 0;
    CHECK(launch(0, "a.example.com", P256, 0, 0) == NGX_OK
          && tickets() == 0, "and continued after that");
    finish(NGX_OK);
}


static void
test_exit(void)
{
    ngx_pool_t   *pool;
    ngx_array_t  *names;

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, &test_log);
    names = pool != NULL ? ngx_pcalloc(pool, sizeof(ngx_array_t)) : NULL;
    if (names == NULL) {
        abort();
    }
    names->pool = pool;
    ngx_autocert_runtime_scan.names = names;
    ngx_autocert_runtime_scan.index = 1;
    ngx_autocert_rt_ari = &cycle;

    park(0, "a.example.com", P256, 0);
    park(1, "a.example.com", P256, 0);
    park(0, "b.example.com", P256, 1);
    CHECK(launch(0, "a.example.com", P256, 0, 0) == NGX_OK && tickets() == 2,
          "one of three goes on");

    ngx_autocert_driver_drop_order();
    CHECK(ngx_autocert_order == NULL && tickets() == 0
          && keys_freed == keys_made, "the exit frees every key");
    CHECK(ngx_autocert_runtime_scan.names == NULL
          && ngx_autocert_runtime_scan.index == 0
          && ngx_autocert_rt_ari == NULL,
          "and drops the runtime scan and the ARI cache");
    ngx_autocert_driver_drop_order();
    CHECK(keys_freed == keys_made, "and only once");

    /* Lose the last pointers, so that the leak check sees what is left. */
    ngx_memzero(ngx_autocert_parked, sizeof(ngx_autocert_parked));
}


int
main(void)
{
    unsigned  i;

    setbuf(stdout, NULL);       /* the leak check ends without a flush */
    ngx_pagesize = 4096;
    clock_now.sec = T0;
    ngx_cached_time = &clock_now;
    cycle.log = &test_log;
    conf.requests_zone = (ngx_shm_zone_t *) &conf;
    conf.challenge = NGX_AUTOCERT_CHALLENGE_HTTP_01;
    for (i = 0; i < 2; i++) {
        states[i].entry = &entries[i];
        states[i].account = &accounts[i];
        accounts[i].data = &states[i];
        accounts[i].kid = str("https://ca.example/acct/1");
    }

    test_continue();
    test_lookup();
    test_limits();
    test_times();
    test_start();
    test_exit();

    printf("parked: %u keys, %u failures\n", keys_made, failures);
    return failures ? 1 : 0;
}
