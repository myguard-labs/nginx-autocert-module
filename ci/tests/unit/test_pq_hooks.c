/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The ML-DSA-65 metric hooks, driven through the shipped driver code that
 * calls them: an order that ends, an order that fails to start, a renewalInfo
 * answer and a dropped renewal hint. Each must change its series once, so a
 * removed, doubled or misdirected hook call fails here. The order table is
 * the real one; the store, the transport and the scheduler are modelled.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_acme.h"
#include "ngx_autocert_order.h"
#include "ngx_autocert_ari.h"
#include "ngx_autocert_pqdue.h"
#include "ngx_autocert_metrics.h"
#include "ngx_autocert_metrics_fmt.h"
#include <stdio.h>
#include <stdlib.h>

volatile ngx_cycle_t  *ngx_cycle;

static time_t    fake_now = 1700000000;
static unsigned  failures;

#define CHECK(cond, message)                                                \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("FAIL: %s (line %d)\n", message, __LINE__);              \
            failures++;                                                     \
        }                                                                   \
    } while (0)

#undef ngx_time
#define ngx_time() fake_now
#undef ngx_log_error
#define ngx_log_error(...) log_ignored(__VA_ARGS__)

static void
log_ignored(ngx_uint_t level, ...)
{
    (void) level;
}

#undef ngx_log_debug1
#define ngx_log_debug1(...)
#undef ngx_log_debug2
#define ngx_log_debug2(...)
#define ngx_destroy_pool(pool) ((void) (pool))

typedef struct {
    time_t      next_eligible;
    ngx_uint_t  fails;
} ngx_autocert_backoff_t;

typedef struct ngx_autocert_ca_state_s  ngx_autocert_ca_state_t;

#include "pq_state.inc"

struct ngx_autocert_ca_state_s {
    ngx_autocert_ca_entry_t     *entry;
    ngx_autocert_account_t      *account;
    ngx_uint_t                   account_live;
    ngx_autocert_pqc_attempt_t  *pqc;
    time_t                       pqc_retry_after;
    time_t                       ari_hold;
};

/* The table's lock and slab. */
void ngx_shmtx_lock(ngx_shmtx_t *mtx);
void ngx_shmtx_lock(ngx_shmtx_t *mtx) { (void) mtx; }
void ngx_shmtx_unlock(ngx_shmtx_t *mtx);
void ngx_shmtx_unlock(ngx_shmtx_t *mtx) { (void) mtx; }
void *ngx_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size);
void *ngx_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size)
{
    (void) pool;
    return malloc(size);
}
void ngx_slab_free_locked(ngx_slab_pool_t *pool, void *p);
void ngx_slab_free_locked(ngx_slab_pool_t *pool, void *p)
{
    (void) pool;
    free(p);
}
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...);
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{ (void) level; (void) log; (void) err; (void) fmt; }

static ngx_slab_pool_t                 table;
static ngx_shm_zone_t                  zone;
static ngx_http_autocert_main_conf_t   main_conf;

static ngx_http_autocert_main_conf_t *
ngx_autocert_metrics_main_conf(ngx_cycle_t *cycle)
{
    (void) cycle;
    return &main_conf;
}

static ngx_autocert_ca_state_t    ca_state;
static ngx_autocert_ca_state_t   *ngx_autocert_ca_states = &ca_state;
static ngx_uint_t                 ngx_autocert_ca_states_n = 1;
static ngx_autocert_order_t      *ngx_autocert_order;
static ngx_autocert_order_t      *ngx_autocert_pqc_paused;
static ngx_autocert_order_t      *ngx_autocert_answer_full;
static ngx_pool_t                *ngx_autocert_order_pool;
static ngx_pool_t                *ngx_autocert_pqc_paused_pool;
static ngx_pool_t                *ngx_autocert_ari_pool;
static ngx_uint_t                 ngx_autocert_ari_starting;
static ngx_uint_t  ngx_autocert_pqc_ca, ngx_autocert_pqc_index,
    ngx_autocert_pqc_revisit, ngx_autocert_pqc_recheck, ngx_autocert_sched_ca,
    ngx_autocert_sched_index, ngx_autocert_sched_kt,
    ngx_autocert_sched_mark_ca, ngx_autocert_sched_mark_index,
    ngx_autocert_sched_mark_kt, ngx_autocert_sched_replayed;
static time_t      ngx_autocert_sched_classic_at, ngx_autocert_sched_due_at;
static time_t      ngx_autocert_sched_classic_ari_wake,
    ngx_autocert_sched_classic_ari_hint;
/* sched_rescan() restarts the runtime pass over the issued names. */
static struct {
    ngx_array_t  *names;
    ngx_uint_t    index;
} ngx_autocert_runtime_scan;

/* Modelled store: one snapshot, and what a leaf comparison says about it. */
static time_t      snapshot_nb, snapshot_na;
static const char *stored_alg = "ML-DSA-65";   /* named in its header */
static ngx_int_t   same_cert_result;
static ngx_uint_t  backoff_cleared;    /* else the last call took a step */
static ngx_int_t   start_result;

static ngx_int_t
ngx_autocert_pq_snapshot_validity(ngx_str_t *path, ngx_str_t *seg,
    time_t *not_before, time_t *not_after, const ngx_autocert_mldsa_t **alg,
    ngx_uint_t *proven, ngx_log_t *log)
{
    (void) path;
    (void) seg;
    (void) log;
    *not_before = snapshot_nb;
    *not_after = snapshot_na;
    *alg = ngx_autocert_mldsa_by_name((const u_char *) stored_alg,
                                      strlen(stored_alg));
    *proven = 0;
    return NGX_OK;
}

static void
ngx_autocert_pqc_unstorable(ngx_cycle_t *cycle, ngx_str_t *name,
    const ngx_autocert_mldsa_t *alg, ngx_autocert_pqc_attempt_t *attempt,
    const char *why)
{
    (void) alg;
    (void) cycle;
    (void) name;
    (void) attempt;
    (void) why;
}

static ngx_int_t
ngx_autocert_ari_same_cert(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *seg, ngx_autocert_pqc_attempt_t *attempt)
{
    (void) cycle;
    (void) acf;
    (void) seg;
    (void) attempt;
    return same_cert_result;
}

static ngx_int_t
ngx_autocert_ari_fetch(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_autocert_pqc_attempt_t *attempt)
{
    (void) cycle;
    (void) acf;
    (void) state;
    (void) name;
    (void) attempt;
    return NGX_OK;
}

static ngx_int_t
ngx_autocert_start_order_for(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type,
    ngx_uint_t runtime, ngx_uint_t pqc)
{
    (void) cycle;
    (void) acf;
    (void) state;
    (void) name;
    (void) key_type;
    (void) runtime;
    (void) pqc;
    return start_result;
}

static void
ngx_autocert_backoff_update(ngx_autocert_backoff_t *backoff, ngx_uint_t index,
    ngx_uint_t success)
{
    (void) index;
    backoff_cleared = success;
    backoff->next_eligible = fake_now + 3600;
}

static ngx_int_t  conf_result = NGX_OK;

ngx_int_t
ngx_autocert_get_conf(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf)
{
    (void) cycle;
    ngx_str_set(&acf->path, "/store");
    acf->serve = &conf_result;      /* only its address is used */
    return conf_result;
}

/* What the serving side answers about an issued pair, and what it was asked. */
static ngx_int_t   replaceable;
static ngx_uint_t  replaceable_asked, replaceable_pqc, published;

ngx_int_t
ngx_autocert_serve_replaceable(void *serve, ngx_str_t *id, ngx_uint_t key_type,
    ngx_uint_t pqc, const ngx_str_t *chain_pem, EVP_PKEY *key, ngx_log_t *log)
{
    (void) key_type; (void) key; (void) log;
    CHECK(serve == &conf_result && id->len == 2 && chain_pem->len == 5,
          "asks the serving side about the order's name and chain");
    CHECK(published == 0, "asks before it publishes");
    replaceable_asked++;
    replaceable_pqc = pqc;
    return replaceable;
}

ngx_int_t
ngx_autocert_order_publish_pq(ngx_autocert_order_t *order, ngx_uint_t variant,
    const ngx_autocert_pqc_validation_t *validation)
{
    (void) order; (void) variant; (void) validation;
    published++;
    return NGX_OK;
}

ngx_str_t *
ngx_autocert_acme_header(ngx_autocert_acme_request_t *r, const char *name)
{
    (void) r;
    (void) name;
    return NULL;
}

void
ngx_autocert_order_free(ngx_autocert_order_t *order)
{
    (void) order;
}

static void
ngx_autocert_sched_pump(ngx_cycle_t *cycle)
{
    (void) cycle;
}

/* The account bookkeeping is not a metric hook. */
static void
ngx_autocert_account_settle(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    (void) acct;
    (void) rc;
}

/* The record of a refused certificate: the driver's own is in
 * test_shared_gate.c. */
static ngx_uint_t                   recorded, cleared;
static const ngx_autocert_mldsa_t  *refused_alg;

static time_t
ngx_autocert_refused_until(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle; (void) acf; (void) name; (void) key_type; (void) pqc_alg;
    return 0;
}

static time_t
ngx_autocert_refused_record(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle; (void) acf; (void) name; (void) key_type;
    recorded++;
    refused_alg = pqc_alg;
    return fake_now + 2 * 86400;
}

static void
ngx_autocert_refused_clear(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle; (void) acf; (void) name; (void) key_type;
    cleared++;
    refused_alg = pqc_alg;
}

#include "pq_hooks.inc"


static ngx_str_t                name = ngx_string("pq.example.test");
static ngx_cycle_t              cycle;
static ngx_log_t                test_log;


static ngx_autocert_metrics_order_t
series(void)
{
    ngx_autocert_metrics_order_t  o;

    ngx_autocert_metrics_lookup(&table, &name, NGX_AUTOCERT_METRICS_KEY_PQ,
                                &o);
    return o;
}


static int
counts(uint64_t success, uint64_t failure, uint64_t declined)
{
    ngx_autocert_metrics_order_t  o = series();

    return o.known && o.success == success && o.failure == failure
           && o.declined == declined;
}


static int
window(time_t start, time_t end, time_t nb, time_t na)
{
    ngx_autocert_metrics_order_t  o = series();

    return o.ari_start == start && o.ari_end == end && o.ari_nb == nb
           && o.ari_na == na;
}


static ngx_uint_t  cert_refused;       /* of the next order */


static void
complete(ngx_int_t rc)
{
    static ngx_autocert_order_t  order;

    ngx_memzero(&order, sizeof(order));
    order.data = &cycle;
    order.log = &test_log;
    order.domain = name;
    order.pqc_created = 1;
    order.pqc_alg = ca_state.entry->pqc_alg;
    order.cert_refused = cert_refused;
    recorded = cleared = 0;
    refused_alg = NULL;
    ngx_autocert_order = &order;
    ngx_autocert_pqc_index = 1;
    ngx_autocert_pqc_complete(&order, rc);
}


static void
launch(ngx_int_t rc)
{
    ngx_autocert_conf_t  acf;

    ngx_memzero(&acf, sizeof(acf));             /* no store path: always due */
    ngx_memzero(ca_state.pqc, sizeof(*ca_state.pqc));
    ngx_autocert_pqc_ca = 0;
    ngx_autocert_pqc_index = 0;
    start_result = rc;
    ngx_autocert_sched_pump_pqc(&cycle, &acf);
}


/* The answer is for the ML-DSA-65 attempt, or for a classical leaf of the
 * same name when `classic` is set. */
static void
renewal_info(ngx_uint_t status, ngx_autocert_ari_classic_t *classic)
{
    /* 2023-11-20 and 2023-11-21 UTC */
    static u_char  body[] = "{\"suggestedWindow\":{"
                            "\"start\":\"2023-11-20T00:00:00Z\","
                            "\"end\":\"2023-11-21T00:00:00Z\"}}";
    static u_char  certid[] = "aWQ.c2Vy";
    ngx_autocert_acme_request_t  req;
    ngx_autocert_ari_ctx_t       ctx;

    ngx_memzero(&req, sizeof(req));
    ngx_memzero(&ctx, sizeof(ctx));
    req.data = &ctx;
    req.status = status;
    req.body_out.data = body;
    req.body_out.len = sizeof(body) - 1;
    req.pool = ngx_create_pool(4096, &test_log);
    if (req.pool == NULL) {
        exit(2);
    }
    ctx.cycle = &cycle;
    ctx.state = &ca_state;
    ctx.pq = classic == NULL ? ca_state.pqc : NULL;
    ctx.classic = classic;
    ctx.name = name;
    ctx.certid.data = certid;
    ctx.certid.len = sizeof(certid) - 1;
    ctx.not_before = snapshot_nb;
    ctx.not_after = snapshot_na;
    ngx_autocert_ari_starting = 1;
    ngx_autocert_ari_done(&req, NGX_OK);
    free(req.pool);             /* ngx_destroy_pool is stubbed; no chain */
}


/* One candidate: its result, and whether it was asked about and published. */
static void
candidate(ngx_autocert_order_t *order, ngx_uint_t variant, ngx_int_t answer,
    ngx_int_t want, ngx_uint_t asked, ngx_uint_t publishes, const char *what)
{
    order->cert_refused = 0;
    replaceable = answer;
    replaceable_asked = replaceable_pqc = published = 0;
    CHECK(ngx_autocert_pqc_candidate(order, variant, NULL) == want
          && replaceable_asked == asked && published == publishes
          && replaceable_pqc == asked
          && order->cert_refused == (asked && answer == NGX_DECLINED)
          && (!asked || order->unservable == (answer == NGX_DONE)), what);
}

/* A snapshot the TLS library refuses does not replace one that works. */
static void
check_candidates(const ngx_autocert_mldsa_t *alg)
{
    ngx_autocert_order_t  order;

    ngx_memzero(&order, sizeof(order));
    order.data = &cycle;
    order.pqc = 1;
    order.pqc_alg = alg;
    ngx_str_set(&order.domain, "pq");
    ngx_str_set(&order.cert_chain, "chain");

    candidate(&order, 0, NGX_DONE, NGX_OK, 1, 1,
              "refused, but none works: published");
    candidate(&order, 0, NGX_OK, NGX_OK, 1, 1, "accepted: published");
    candidate(&order, 0, NGX_DECLINED, NGX_ERROR, 1, 0, "refused: kept back");
    candidate(&order, 0, NGX_ERROR, NGX_ERROR, 1, 0, "no answer: kept back");
    candidate(&order, 1, NGX_DECLINED, NGX_OK, 0, 1, "alternate: not asked");
    conf_result = NGX_ERROR;
    candidate(&order, 0, NGX_OK, NGX_ERROR, 0, 0, "no configuration: kept back");
    conf_result = NGX_OK;
}

/* Its answer about a classical pair: a refusal, which ends the order for days,
 * is told apart from no answer. */
static void
check_storable(void)
{
    ngx_autocert_order_t  order;

    ngx_memzero(&order, sizeof(order));
    order.data = &cycle;
    ngx_str_set(&order.domain, "ec");
    ngx_str_set(&order.cert_chain, "chain");
    published = 0;

    replaceable = NGX_DECLINED;
    CHECK(ngx_autocert_order_storable(&order) == NGX_DECLINED,
          "a refused classical pair is declined");
    replaceable = NGX_ERROR;
    CHECK(ngx_autocert_order_storable(&order) == NGX_ERROR,
          "no answer about a classical pair is an error");
    replaceable = NGX_DONE;
    CHECK(ngx_autocert_order_storable(&order) == NGX_OK && order.unservable,
          "a refused pair is stored when none works");
    replaceable = NGX_DECLINED;
    conf_result = NGX_ERROR;
    CHECK(ngx_autocert_order_storable(&order) == NGX_ERROR,
          "no configuration is no refusal");
    conf_result = NGX_OK;
}

int
main(void)
{
    static ngx_str_t                names[1];
    static ngx_array_t              array;
    static ngx_autocert_ca_entry_t  entry;
    static ngx_autocert_pqc_attempt_t  attempt;
    static ngx_autocert_ari_classic_t  classic;
    const time_t                    start = 1700438400, end = 1700524800;
    ngx_autocert_conf_t             acf;

    ngx_pagesize = 4096;
    names[0] = name;
    array.elts = names;
    array.nelts = 1;
    entry.names = &array;
    ca_state.entry = &entry;
    ca_state.account_live = 1;
    ngx_str_set(&entry.pqc_profile, "tlsserver");
    entry.pqc_alg = ngx_autocert_mldsa_by_name((const u_char *) "ML-DSA-65", 9);
    ca_state.pqc = &attempt;
    cycle.log = &test_log;
    snapshot_nb = fake_now - 86400;
    snapshot_na = fake_now + 60 * 86400;

    /* Without a metrics zone the hooks do nothing. */
    complete(NGX_OK);
    CHECK(backoff_cleared, "a fresh snapshot of the ordered algorithm clears");
    /* PQC-24a: an order that left the other algorithm stored must wait. */
    stored_alg = "ML-DSA-44";
    complete(NGX_OK);
    CHECK(!backoff_cleared && attempt.next_due == 0,
          "the other algorithm still stored takes a backoff step");
    stored_alg = "ML-DSA-65";

    /* Only an issued certificate that was refused starts the long wait, and
     * the stored snapshot, which is still fresh, does not end it. */
    complete(NGX_OK);
    CHECK(cleared == 1 && recorded == 0 && refused_alg == entry.pqc_alg,
          "a success ends the wait of its algorithm");
    complete(NGX_ERROR);
    CHECK(cleared == 0 && recorded == 0
          && attempt.backoff.next_eligible == fake_now + 3600,
          "another failure leaves it alone");
    cert_refused = 1;
    complete(NGX_ERROR);
    CHECK(cleared == 0 && recorded == 1 && refused_alg == entry.pqc_alg
          && attempt.backoff.next_eligible == fake_now + 2 * 86400
          && ca_state.pqc_retry_after == 0,
          "a refused certificate makes this name wait");
    conf_result = NGX_ERROR;
    complete(NGX_ERROR);
    CHECK(recorded == 0 && attempt.backoff.next_eligible == fake_now + 3600,
          "no configuration: the ordinary wait");
    conf_result = NGX_OK;
    cert_refused = 0;
    ngx_memzero(&attempt, sizeof(attempt));
    renewal_info(200, NULL);

    if (ngx_autocert_metrics_table_init(&table) != NGX_OK) {
        return 2;
    }
    zone.shm.addr = (u_char *) &table;
    main_conf.metrics_zone = &zone;
    ngx_autocert_metrics_sync_begin(&table);
    ngx_autocert_metrics_sync_name(&table, &name, NGX_AUTOCERT_METRICS_KEY_PQ, 1);
    ngx_autocert_metrics_sync_sweep(&table);
    CHECK(counts(0, 0, 0) && window(0, 0, 0, 0), "a new series is empty");

    complete(NGX_OK);
    CHECK(counts(1, 0, 0), "a finished order counts one success");
    CHECK(series().last_order == fake_now, "and sets the last order time");
    complete(NGX_ERROR);
    CHECK(counts(1, 1, 0), "a failed order counts one failure");
    complete(NGX_DECLINED);
    CHECK(counts(1, 1, 1), "a declined order counts one declined");

    launch(NGX_ERROR);
    CHECK(counts(1, 2, 1), "a failed start counts one failure");
    launch(NGX_BUSY);
    CHECK(counts(1, 2, 1), "a busy start counts nothing");
    launch(NGX_DECLINED);
    CHECK(counts(1, 2, 1) && attempt.backoff.fails == 0
          && attempt.backoff.next_eligible == fake_now + 30,
          "a shared hold delays without a failure or a backoff step");
    launch(NGX_OK);
    CHECK(counts(1, 2, 1), "a started order counts nothing yet");

    ngx_memzero(&attempt, sizeof(attempt));
    renewal_info(200, NULL);
    CHECK(window(start, end, snapshot_nb, snapshot_na),
          "an accepted window is stored with its leaf's validity");
    renewal_info(500, NULL);
    CHECK(window(0, 0, snapshot_nb, snapshot_na),
          "a refused answer clears the window");

    /* A classical answer for the same name has no ML-DSA-65 series. */
    renewal_info(200, NULL);
    snapshot_na += 86400;       /* the classical leaf has its own validity */
    renewal_info(200, &classic);
    snapshot_na -= 86400;
    CHECK(classic.valid && classic.start == start && classic.end == end,
          "a classical answer stores its window");
    CHECK(window(start, end, snapshot_nb, snapshot_na),
          "and leaves the ML-DSA-65 window alone");

    /* A due hint for this leaf renews and keeps the window; one for another
     * leaf of the same validity is dropped with its window. */
    ngx_memzero(&attempt, sizeof(attempt));
    renewal_info(200, NULL);
    ngx_memzero(&acf, sizeof(acf));
    ngx_str_set(&acf.path, "/store");
    attempt.ari_nb = snapshot_nb;
    attempt.ari_na = snapshot_na;
    attempt.ari_at = fake_now;

    same_cert_result = NGX_OK;
    CHECK(ngx_autocert_pqc_due(&cycle, &acf, &name, &entry, &attempt)
          == NGX_AUTOCERT_PQC_DUE, "the hinted leaf is due");
    CHECK(window(start, end, snapshot_nb, snapshot_na),
          "and keeps its window");

    same_cert_result = NGX_DECLINED;
    CHECK(ngx_autocert_pqc_due(&cycle, &acf, &name, &entry, &attempt)
          == NGX_AUTOCERT_PQC_NOT_DUE, "another leaf is not due");
    CHECK(window(0, 0, 0, 0), "a dropped hint clears the window");
    CHECK(counts(1, 2, 1), "window hooks leave the counters alone");

    check_candidates(entry.pqc_alg);
    check_storable();

    if (failures != 0) {
        printf("%u PQ metric hook checks failed\n", failures);
        return 1;
    }
    printf("PQ metric hook tests passed\n");
    return 0;
}
