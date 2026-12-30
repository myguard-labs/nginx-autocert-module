/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped sweep handler and pump to see in which order the names
 * are served and when the next sweep is armed. Certificate reads, orders and
 * runtime work are modelled; the clock moves while an order or the runtime
 * pump runs. A CA whose account comes up late goes through the shipped
 * registration callback. With a shared store the sweep waits at the next name
 * until the last certificate is published.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_ari.h"
#include "ngx_autocert_shared_store.h"
#include <openssl/evp.h>
#include <stdio.h>

#define SLOTS      4               /* (CA, name, keytype) triples */
#define MAX_SLOTS  32              /* the same in the long sweep */
#define LONG_TIME  (90 * 24 * 60 * 60)

static time_t      fake_now = 1700000000;
static time_t      due_at[MAX_SLOTS];  /* 0: the slot is due */
static time_t      window[MAX_SLOTS];  /* an issued certificate is due after this */
static unsigned    fails[MAX_SLOTS];   /* the next orders of the slot fail */
static unsigned    runtime_left;   /* runtime orders still queued */
static char        served[1024];   /* '0' + slot, R: runtime order */
static time_t      sweep_takes;
static ngx_int_t   start_result;
static ngx_msec_t  delay;
static unsigned    failures;
static ngx_uint_t  has_pqc;        /* the CA has ML-DSA-65 names */
static ngx_uint_t  ari_on;         /* its attempts want renewalInfo */
static unsigned    reads[MAX_SLOTS];   /* of the stored pair, per slot */
static ngx_uint_t  publishes;      /* each new certificate is published */
static ngx_uint_t  publishing;     /* one is on its way to the shared store */
static ngx_uint_t  registering;    /* the CA whose registration ends */

#define CHECK(cond, message)                                                \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("FAIL: %s (delay %lu ms, line %d)\n", message,           \
                   (unsigned long) delay, __LINE__);                        \
            failures++;                                                     \
        }                                                                   \
    } while (0)

#undef ngx_time
#define ngx_time() fake_now
#undef ngx_log_error
#define ngx_log_error(...)
#undef ngx_log_debug0
#define ngx_log_debug0(...)
#undef ngx_log_debug1
#define ngx_log_debug1(...)
#undef ngx_log_debug2
#define ngx_log_debug2(...)
#undef ngx_add_timer
#define ngx_add_timer(ev, ms)                                               \
    (delay = (ms), (ev)->timer_set = 1,                                     \
     (ev)->timer.key = ngx_current_msec + delay)
#undef ngx_destroy_pool
#define ngx_destroy_pool(pool) ((void) (pool))
#define NGX_AUTOCERT_PARKED_AGE 0
#define ngx_autocert_parked_drop(age) ((void) (age))
#define ngx_quit 0
#define ngx_terminate 0
#define ngx_exiting 0

typedef struct {
    ngx_str_t    domain;
    void        *data;
    ngx_uint_t   key_type;
    ngx_uint_t   refused;
    ngx_log_t   *log;
} ngx_autocert_order_t;

typedef struct {
    time_t      next_eligible;
    ngx_uint_t  fails;
} ngx_autocert_backoff_t;

typedef struct {
    ngx_autocert_backoff_t  backoff;
    time_t                  next_due;
    time_t                  ari_next;
    time_t                  ari_at;
} ngx_autocert_pqc_attempt_t;

typedef struct {
    ngx_log_t   *log;
    void        *data;
    EVP_PKEY    *key;
    ngx_uint_t   rollover_attempted;
    ngx_uint_t   answered;
    ngx_int_t    retry_after;
} ngx_autocert_account_t;

typedef struct {
    ngx_autocert_ca_entry_t     *entry;
    void                        *account;
    ngx_pool_t                  *account_pool;
    ngx_uint_t                   account_live;
    ngx_uint_t                   account_declined;
    ngx_uint_t                   account_pqc;
    ngx_uint_t                   rollover_attempted;
    ngx_uint_t                   bootstrap_fails;
    ngx_msec_t                   bootstrap_at;
    ngx_autocert_backoff_t      *backoff;
    ngx_autocert_ari_classic_t  *classic_ari;
    ngx_uint_t                   backoff_n;
    ngx_uint_t                   backoff_nkt;
    ngx_autocert_pqc_attempt_t  *pqc;
    time_t                       pqc_retry_after;
    time_t                       ari_hold;
} ngx_autocert_ca_state_t;

static ngx_autocert_backoff_t    slots[MAX_SLOTS];
static ngx_autocert_ca_state_t   ca_state[MAX_SLOTS];
static ngx_autocert_ca_state_t  *ngx_autocert_ca_states = ca_state;
static ngx_uint_t                ngx_autocert_ca_states_n;
static ngx_autocert_order_t      order;
static ngx_autocert_conf_t       test_conf;
static ngx_cycle_t              *ngx_autocert_cycle;
static void                     *ngx_autocert_order;
static void                     *ngx_autocert_ari_pool;
static void                     *ngx_autocert_pqc_paused;
static struct {
    ngx_array_t  *names;
    ngx_uint_t    index;
} ngx_autocert_runtime_scan;
static ngx_event_t               ngx_autocert_sched_timer;
static ngx_autocert_shared_t    *ngx_autocert_shared;
volatile ngx_msec_t              ngx_current_msec;
ngx_uint_t  ngx_autocert_runtime_poll_order, ngx_autocert_sched_ca,
    ngx_autocert_sched_index, ngx_autocert_sched_kt,
    ngx_autocert_sched_cur_ca, ngx_autocert_sched_cur,
    ngx_autocert_sched_runtime, ngx_autocert_sched_mark_ca,
    ngx_autocert_sched_mark_index, ngx_autocert_sched_mark_kt,
    ngx_autocert_sched_replayed, ngx_autocert_sched_waiting,
    ngx_autocert_pqc_ca, ngx_autocert_pqc_index, ngx_autocert_pqc_revisit;
time_t  ngx_autocert_sched_classic_at, ngx_autocert_sched_due_at,
    ngx_autocert_sched_window, ngx_autocert_chain_hold_tell,
    ngx_autocert_sched_sweep_start,
    ngx_autocert_sched_hint, ngx_autocert_sched_classic_ari_wake,
    ngx_autocert_sched_classic_ari_hint;

static void ngx_autocert_sched_pump(ngx_cycle_t *cycle);
static void ngx_autocert_order_complete(ngx_autocert_order_t *done,
    ngx_int_t rc, ngx_uint_t due);

static time_t
ngx_autocert_order_refusal_wait(ngx_autocert_order_t *refused)
{
    (void) refused;
    abort();
}


/* A refused order is in test_shared_gate.c. */
static void
ngx_autocert_order_held(ngx_autocert_order_t *refused, time_t until)
{
    (void) refused;
    (void) until;
    CHECK(0, "no order is refused here");
}

/* Each name is '0' + its first slot. */
static ngx_uint_t
slot_of(ngx_str_t *name, ngx_uint_t key_type)
{
    return name->data[0] - '0' + key_type - 1;
}

static void
serve(char c)
{
    size_t  n = strlen(served);

    if (n < sizeof(served) - 1) {
        served[n] = c;
        served[n + 1] = '\0';
    }
}

ngx_int_t
ngx_autocert_get_conf(ngx_cycle_t *cycle, ngx_autocert_conf_t *out)
{
    (void) cycle;
    *out = test_conf;
    return NGX_OK;
}

static ngx_int_t
ngx_autocert_ca_backoff_ensure(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state)
{
    (void) cycle;
    (void) acf;
    (void) state;
    return NGX_OK;
}

static ngx_int_t
ngx_autocert_name_due(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, time_t *next_at)
{
    (void) cycle;
    (void) acf;
    reads[slot_of(name, key_type)]++;
    if (fake_now >= due_at[slot_of(name, key_type)]) {
        return 1;
    }
    if (next_at != NULL) {
        *next_at = due_at[slot_of(name, key_type)];
    }
    return 0;
}

static ngx_int_t
ngx_autocert_classic_check(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type,
    ngx_autocert_ari_classic_t *hint, ngx_uint_t runtime, time_t *next_at)
{
    (void) state;
    (void) hint;
    (void) runtime;
    return ngx_autocert_name_due(cycle, acf, name, key_type, next_at);
}


static ngx_uint_t
ngx_autocert_pqc_alpn_busy(ngx_autocert_conf_t *acf, ngx_str_t *name)
{
    (void) acf;
    (void) name;
    return 0;
}

static ngx_int_t
ngx_autocert_start_order_for(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type,
    ngx_uint_t runtime, ngx_uint_t pqc)
{
    (void) cycle;
    (void) acf;
    (void) state;
    (void) pqc;
    if (publishing) {
        return NGX_DECLINED;
    }
    if (start_result == NGX_OK) {
        CHECK(ngx_autocert_order == NULL, "one order at a time");
        order.domain = *name;
        order.key_type = key_type;
        order.data = cycle;
        ngx_autocert_order = &order;
        ngx_autocert_sched_runtime = runtime;
        serve(runtime ? 'R' : (char) ('0' + slot_of(name, key_type)));
    }
    return start_result;
}

static void
ngx_autocert_metrics_order_done(ngx_cycle_t *cycle, ngx_str_t *name,
    ngx_uint_t key_type, ngx_int_t rc)
{
    (void) cycle;
    (void) name;
    (void) key_type;
    (void) rc;
}

static void
ngx_autocert_backoff_record(ngx_autocert_ca_state_t *state, ngx_uint_t index,
    ngx_uint_t success)
{
    state->backoff[index].next_eligible = success ? 0 : fake_now + 3600;
}

static void
ngx_autocert_sched_pump_runtime(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_uint_t maintenance)
{
    static ngx_str_t  host = ngx_string("0");

    (void) maintenance;
    fake_now += sweep_takes;
    if (runtime_left != 0) {
        runtime_left--;
        (void) ngx_autocert_start_order_for(cycle, acf, &ca_state[0], &host,
                                            1, 1, 0);
    }
}

static void
ngx_autocert_sched_pump_pqc(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf)
{
    (void) cycle;
    (void) acf;
}

static ngx_uint_t
ngx_autocert_pqc_has_names(ngx_autocert_ca_state_t *state)
{
    (void) state;
    return has_pqc;
}

static ngx_uint_t
ngx_autocert_ari_enabled(ngx_autocert_ca_state_t *state,
    ngx_autocert_pqc_attempt_t *attempt)
{
    (void) state;
    (void) attempt;
    return ari_on;
}

static void
ngx_autocert_account_free(ngx_autocert_account_t *acct)
{
    (void) acct;
}

/* The next CA of the chain; its registration is not modelled. */
static void
ngx_autocert_bootstrap_ca(ngx_cycle_t *cycle, ngx_uint_t ca_idx)
{
    (void) cycle;
    CHECK(ca_idx == registering + 1, "the chain goes on");
}

ngx_uint_t
ngx_autocert_shared_publishing(ngx_autocert_shared_t *sh)
{
    CHECK(sh != NULL, "a session to ask");
    return publishing;
}

/* The hold after a refused certificate is in test_shared_gate.c. */
static time_t
ngx_autocert_refused_until(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle; (void) acf; (void) name; (void) key_type;
    (void) pqc_alg;
    return 0;
}

#include "sched_rearm.inc"

static void
ngx_autocert_order_complete(ngx_autocert_order_t *done, ngx_int_t rc,
    ngx_uint_t due)
{
    if (!ngx_autocert_sched_runtime) {
        ngx_autocert_backoff_record(
            &ngx_autocert_ca_states[ngx_autocert_sched_cur_ca],
            ngx_autocert_sched_cur, rc == NGX_OK && !due);
    }
    publishing = publishes && rc == NGX_OK;
    ngx_autocert_order = NULL;
    ngx_autocert_sched_pump(done->data);
}

/* The sweep order in flight ends after `takes` seconds. */
static void
finish_order(time_t takes)
{
    ngx_uint_t  i = slot_of(&order.domain, order.key_type);
    ngx_int_t   rc = NGX_OK;

    fake_now += takes;
    if (!ngx_autocert_sched_runtime) {
        if (fails[i] != 0) {
            fails[i]--;
            rc = NGX_ERROR;
        } else {
            due_at[i] = fake_now + window[i];
        }
    }
    ngx_autocert_order_issued(&order, rc);
}

/* Spread the slots over `cas` CAs with `n` names of `nkt` key types each. */
static void
layout(ngx_uint_t cas, ngx_uint_t n, ngx_uint_t nkt)
{
    static u_char      digits[MAX_SLOTS];
    static ngx_uint_t  kts[] = { 1, 2, 3, 4 };
    static ngx_str_t   name[MAX_SLOTS];
    static ngx_array_t names[MAX_SLOTS], key_types;
    static ngx_autocert_ca_entry_t  entry[MAX_SLOTS];
    ngx_uint_t         c, i;

    ngx_memzero(slots, sizeof(slots));
    ngx_memzero(ca_state, sizeof(ca_state));
    ngx_memzero(fails, sizeof(fails));
    for (i = 0; i < cas * n; i++) {
        name[i].len = 1;
        name[i].data = &digits[i * nkt];
        digits[i * nkt] = '0' + i * nkt;
    }
    for (c = 0; c < cas; c++) {
        names[c].elts = &name[c * n];
        names[c].nelts = n;
        entry[c].names = &names[c];
        ca_state[c].entry = &entry[c];
        ca_state[c].account = &order;
        ca_state[c].account_live = 1;
        ca_state[c].backoff = &slots[c * n * nkt];
        ca_state[c].backoff_n = n * nkt;
        ca_state[c].backoff_nkt = nkt;
    }
    ngx_autocert_ca_states_n = cas;
    key_types.elts = kts;
    key_types.nelts = nkt;
    test_conf.cert_key_types = &key_types;
    ngx_autocert_order = NULL;
    runtime_left = 0;
}

/* The timer expires. */
static void
tick(ngx_cycle_t *cycle)
{
    ngx_event_t  ev;

    ngx_memzero(&ev, sizeof(ev));
    ev.data = cycle;
    delay = 0;
    ngx_autocert_sched_timer.timer_set = 0;
    ngx_autocert_sched_handler(&ev);
}

static void
start_sweep(ngx_cycle_t *cycle, time_t takes)
{
    sweep_takes = takes;
    served[0] = '\0';
    tick(cycle);
}

static void
sweep(ngx_cycle_t *cycle, time_t due, time_t takes)
{
    due_at[0] = due;
    start_sweep(cycle, takes);
}

/* Sweep to the end, each order taking `takes` seconds, and compare the order
 * in which the slots were served. */
static void
expect(ngx_cycle_t *cycle, time_t takes, const char *want, const char *what)
{
    unsigned  n;

    start_sweep(cycle, 0);
    for (n = 0; ngx_autocert_order != NULL && n < 20; n++) {
        finish_order(takes);
    }
    if (strcmp(served, want) != 0) {
        printf("FAIL: %s: served %s, want %s\n", what, served, want);
        failures++;
    }
    CHECK(ngx_autocert_order == NULL && delay != 0, "the sweep ends");
}

static void
test_order(ngx_cycle_t *cycle, ngx_uint_t cas, ngx_uint_t n, ngx_uint_t nkt)
{
    const ngx_msec_t  ceiling = 12 * 60 * 60 * 1000;
    ngx_uint_t        i;

    printf("layout: %lu CAs, %lu names, %lu key types\n", (unsigned long) cas,
           (unsigned long) n, (unsigned long) nkt);

    for (i = 0; i < SLOTS; i++) {
        window[i] = LONG_TIME;
    }

    /* No deadline passes: plain cursor order, regular interval. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    due_at[0] = fake_now + LONG_TIME;
    expect(cycle, 900, "123", "no deadline in the sweep");
    CHECK(delay == ceiling, "no deadline keeps the interval");

    /* Slot 0 falls due while the order of slot 1 runs. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    due_at[0] = fake_now + 600;
    expect(cycle, 900, "1023", "a passed deadline goes before the next order");
    CHECK(delay == ceiling, "a served deadline keeps the interval");

    /* The same at the exact second, and one second before it. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    due_at[0] = fake_now + 900;
    expect(cycle, 900, "1023", "a deadline reached as an order ends");
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    due_at[0] = fake_now + 901;
    expect(cycle, 900, "1203", "a deadline one second ahead waits");

    /* A failed order keeps its backoff when the scan goes back. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    due_at[0] = fake_now + 1500;
    fails[1] = 1;
    expect(cycle, 900, "1203", "a failed order is held by its backoff");

    /* Slots 0 and 1 fall due again during each other's order. Every later
     * slot still gets its turn: two repeated orders, then two new ones. The
     * rest waits for the 60 s floor. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    window[0] = window[1] = 600;
    expect(cycle, 900, "01012301", "short certificates do not starve others");
    CHECK(delay == NGX_AUTOCERT_SCHED_FLOOR,
          "a deadline left at the end rescans at the floor");

    /* That sweep ended right after repeated orders; the next starts clean. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    window[0] = window[1] = LONG_TIME;
    due_at[0] = fake_now + 600;
    expect(cycle, 900, "1023", "repeated orders do not count in a new sweep");

    /* One short certificate alternates with the other names. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    window[0] = 600;
    expect(cycle, 900, "0102030", "one short certificate takes every turn");

    /* The same while runtime orders follow the last name. */
    layout(cas, n, nkt);
    for (i = 0; i < SLOTS; i++) {
        due_at[i] = fake_now + LONG_TIME;
    }
    due_at[0] = fake_now + 600;
    runtime_left = 3;
    expect(cycle, 900, "R0R0R0", "a deadline goes before a runtime order");

    /* One runtime order is enough after two repeated orders. */
    layout(cas, n, nkt);
    due_at[0] = due_at[1] = fake_now + 600;
    window[1] = 600;
    runtime_left = 3;
    expect(cycle, 900, "R01R01R01", "two deadlines go before a runtime order");
}

/* A name that only "autocert_pqc require" servers use has no classical order,
 * whatever its key type. Any other server that uses it keeps its orders. */
static void
test_only_require(ngx_cycle_t *cycle)
{
    static ngx_uint_t  modes[] = {
        NGX_AUTOCERT_PQC_REQUIRE,
        NGX_AUTOCERT_PQC_REQUIRE | NGX_AUTOCERT_PQC_AUTO,
        NGX_AUTOCERT_PQC_AUTO,
        NGX_AUTOCERT_PQC_REQUIRE
    };
    ngx_array_t               name_modes;
    ngx_autocert_ca_entry_t  *entry;

    ngx_memzero(&name_modes, sizeof(name_modes));
    name_modes.elts = modes;
    name_modes.nelts = 4;

    layout(1, 4, 1);
    entry = ca_state[0].entry;
    ngx_memzero(due_at, sizeof(due_at));
    expect(cycle, 1, "0123", "a build without the modes orders every name");

    layout(1, 4, 1);
    entry->pqc_name_modes = &name_modes;
    ngx_memzero(due_at, sizeof(due_at));
    expect(cycle, 1, "12", "a name of require servers only is not ordered");
    CHECK(slots[0].next_eligible == 0 && slots[3].next_eligible == 0,
          "it has no failure either");

    layout(1, 2, 2);
    ngx_memzero(due_at, sizeof(due_at));
    expect(cycle, 1, "23", "none of its key types is");

    entry->pqc_name_modes = NULL;
}

/* Every certificate falls due again during the next order. The orders until
 * the last slot is served may grow with the slots, not with their square. */
static void
test_long_sweep(ngx_cycle_t *cycle, ngx_uint_t cas, ngx_uint_t n,
    ngx_uint_t nkt)
{
    const ngx_uint_t  total = cas * n * nkt;
    const char        last = (char) ('0' + total - 1);
    ngx_uint_t        i;
    size_t            orders;

    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    for (i = 0; i < total; i++) {
        window[i] = 600;
    }

    start_sweep(cycle, 0);
    while (ngx_autocert_order != NULL && strchr(served, last) == NULL
           && strlen(served) < sizeof(served) - 1)
    {
        finish_order(900);
    }
    orders = strlen(served);
    printf("long sweep: %lu CAs, %lu names, %lu key types: %lu orders\n",
           (unsigned long) cas, (unsigned long) n, (unsigned long) nkt,
           (unsigned long) orders);
    CHECK(strchr(served, last) != NULL, "the last name is served");
    CHECK(orders <= 3 * total, "orders before the last name stay linear");
    CHECK(orders > total, "passed deadlines are served during the sweep");
}

/* The registration of the CA `registering` ends. A failed rollover keyChange that
 * stays uncertain ends like any other failure; the next kick confirms it. */
static void
register_ca(ngx_int_t rc, ngx_uint_t rollover)
{
    static ngx_log_t          log;
    ngx_autocert_account_t    acct;
    ngx_autocert_ca_state_t  *state = &ca_state[registering];

    ngx_memzero(&acct, sizeof(acct));
    acct.log = &log;
    acct.data = state;
    acct.key = EVP_PKEY_new();
    acct.answered = 1;
    acct.rollover_attempted = rollover;
    if (rc == NGX_OK) {
        state->account = &order;
    }
    ngx_autocert_account_done(&acct, rc);
    CHECK(state->account_live == (ngx_uint_t) (rc == NGX_OK),
          "the account of the CA");
    EVP_PKEY_free(acct.key);
}

/* CA 1 armed the scheduler; CA 2 failed its first registration and gets its
 * account later. Its name is served at most one floor after that. */
static void
test_late_ca(ngx_cycle_t *cycle, ngx_uint_t rollover)
{
    const ngx_msec_t  ceiling = 12 * 60 * 60 * 1000;
    ngx_uint_t        i;

    printf("late CA%s\n", rollover ? " after a rollover" : "");
    ngx_autocert_cycle = cycle;
    registering = 1;
    ngx_autocert_sched_timer.handler = ngx_autocert_sched_handler;
    for (i = 0; i < SLOTS; i++) {
        window[i] = LONG_TIME;
    }

    /* The sweep is over and its timer pending. */
    layout(2, 1, 1);
    ca_state[1].account_live = 0;
    ca_state[1].account = NULL;
    register_ca(NGX_ERROR, rollover);
    CHECK(ca_state[1].rollover_attempted == rollover, "rollover remembered");
    ngx_memzero(due_at, sizeof(due_at));
    expect(cycle, 10, "0", "the dead CA is skipped");
    CHECK(delay == ceiling, "a dead CA does not shorten the interval");
    ngx_current_msec += 30 * 1000;
    fake_now += 30;
    register_ca(NGX_OK, 0);
    CHECK(ngx_autocert_sched_timer.timer_set
          && ngx_autocert_sched_timer.timer.key
             == ngx_current_msec + NGX_AUTOCERT_SCHED_FLOOR,
          "a late CA pulls the idle sweep to the floor");
    expect(cycle, 10, "1", "the late CA is served by that sweep");
    CHECK(delay == ceiling, "the next sweep is a regular one");

    /* The sweep has passed CA 2; only runtime orders are left. */
    layout(2, 1, 1);
    ca_state[1].account_live = 0;
    ca_state[1].account = NULL;
    register_ca(NGX_ERROR, rollover);
    due_at[0] = fake_now + LONG_TIME;
    due_at[1] = 0;
    runtime_left = 1;
    start_sweep(cycle, 0);
    CHECK(strcmp(served, "R") == 0, "a sweep past the dead CA");
    register_ca(NGX_OK, 0);
    CHECK(ngx_autocert_order != NULL && !ngx_autocert_sched_timer.timer_set,
          "a late CA leaves the running sweep alone");
    for (i = 0; ngx_autocert_order != NULL && i < 20; i++) {
        finish_order(10);
    }
    if (strchr(served, '1') == NULL) {
        CHECK(delay == NGX_AUTOCERT_SCHED_FLOOR,
              "the running sweep is followed by one at the floor");
        expect(cycle, 10, "1", "the late CA is served by the next sweep");
    }

    /* CA 2 is still ahead of the running sweep. */
    layout(2, 1, 1);
    ca_state[1].account_live = 0;
    ca_state[1].account = NULL;
    ngx_memzero(due_at, sizeof(due_at));
    start_sweep(cycle, 0);
    CHECK(strcmp(served, "0") == 0, "the order of the first CA runs");
    register_ca(NGX_OK, 0);
    for (i = 0; ngx_autocert_order != NULL && i < 20; i++) {
        finish_order(10);
    }
    CHECK(strcmp(served, "01") == 0, "each name is ordered once");

    ngx_autocert_sched_timer.handler = NULL;
}

/* The order in flight ends, and its certificate is published. The sweep waits
 * for that, for a second at a time. */
static void
finish_and_wait(const char *want)
{
    finish_order(10);
    CHECK(publishing && ngx_autocert_order == NULL, "no order meanwhile");
    CHECK(ngx_autocert_sched_timer.timer_set && delay == 1000,
          "looked at again after a second");
    CHECK(strcmp(served, want) == 0, "no name is passed");
}

/* While a certificate is published the shared store gives no claim. The sweep
 * goes on at the same name after that, and reads no other certificate again. */
static void
test_publishing(ngx_cycle_t *cycle, ngx_uint_t cas, ngx_uint_t n,
    ngx_uint_t nkt)
{
    static const char *const  want[] = { "0", "01", "012", "0123" };
    const ngx_msec_t          ceiling = 12 * 60 * 60 * 1000;
    ngx_uint_t                i, k;

    ngx_autocert_shared = (ngx_autocert_shared_t *) &order;
    publishes = 1;
    for (i = 0; i < SLOTS; i++) {
        window[i] = LONG_TIME;
    }

    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    ngx_memzero(reads, sizeof(reads));
    start_sweep(cycle, 0);
    for (i = 0; i < SLOTS - 1; i++) {
        finish_and_wait(want[i]);
        CHECK(slots[i + 1].next_eligible == 0, "the next name is not held");

        ngx_memzero(reads, sizeof(reads));
        tick(cycle);
        CHECK(delay == 1000 && strcmp(served, want[i]) == 0,
              "still publishing: another second");
        publishing = 0;
        tick(cycle);
        CHECK(ngx_autocert_order != NULL && strcmp(served, want[i + 1]) == 0,
              "the next name follows at once");
        for (k = 0; k < SLOTS; k++) {
            CHECK(reads[k] == (k == i + 1 ? 2 : 0),
                  "only the name that waits is read again");
        }
    }
    finish_order(10);
    CHECK(ngx_autocert_order == NULL && delay == ceiling,
          "nothing left to order: a regular interval");
    publishing = 0;
    due_at[0] = 0;
    start_sweep(cycle, 0);
    CHECK(strcmp(served, "0") == 0, "the next sweep starts at the first name");

    /* An ML-DSA-65 order ends before the tick, and pumps. */
    layout(cas, n, nkt);
    for (i = 0; i < SLOTS; i++) {
        due_at[i] = i < 2 ? 0 : fake_now + LONG_TIME;
    }
    start_sweep(cycle, 0);
    finish_and_wait("0");
    publishing = 0;
    ngx_autocert_sched_rescan();
    ngx_autocert_sched_pump(cycle);
    CHECK(strcmp(served, "01") == 0, "it need not wait for the tick");
    finish_order(10);
    CHECK(ngx_autocert_order == NULL && delay == ceiling, "the sweep ends");
    publishing = 0;
    due_at[0] = 0;
    start_sweep(cycle, 0);
    CHECK(strcmp(served, "0") == 0, "and the next one is a new one");

    /* A runtime poll starts an order while the sweep waits. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    start_sweep(cycle, 0);
    finish_and_wait("0");
    publishing = 0;
    ngx_autocert_order = &order;
    ngx_autocert_runtime_poll_order = 1;
    tick(cycle);
    CHECK(delay == 0 && strcmp(served, "0") == 0, "one order at a time");
    ngx_autocert_order = NULL;
    ngx_autocert_runtime_poll_order = 0;
    ngx_memzero(reads, sizeof(reads));
    tick(cycle);
    CHECK(strcmp(served, "01") == 0 && reads[0] == 0,
          "the sweep goes on after it");

    /* The store is down, or another host has the claim: the name is held and
     * the others get their turn. */
    layout(cas, n, nkt);
    ngx_memzero(due_at, sizeof(due_at));
    start_result = NGX_DECLINED;
    start_sweep(cycle, 0);
    for (i = 0; i < SLOTS; i++) {
        CHECK(slots[i].next_eligible >= fake_now + NGX_AUTOCERT_SHARED_WAIT,
              "a claim that is refused holds the name");
    }
    CHECK(delay == NGX_AUTOCERT_SCHED_FLOOR, "until the next sweep");
    start_result = NGX_OK;

    publishes = 0;
    ngx_autocert_shared = NULL;
}

/* A CA that the sweep has passed gets its account while the sweep waits. */
static void
test_publishing_late_ca(ngx_cycle_t *cycle)
{
    ngx_uint_t  i;

    ngx_autocert_shared = (ngx_autocert_shared_t *) &order;
    ngx_autocert_cycle = cycle;
    ngx_autocert_sched_timer.handler = ngx_autocert_sched_handler;
    registering = 0;
    publishes = 1;

    layout(2, 2, 1);
    ca_state[0].account_live = 0;
    ca_state[0].account = NULL;
    ngx_memzero(due_at, sizeof(due_at));
    start_sweep(cycle, 0);
    finish_and_wait("2");
    register_ca(NGX_OK, 0);
    CHECK(ngx_autocert_sched_timer.timer.key == ngx_current_msec + 1000,
          "a late CA does not put off the tick");
    publishing = publishes = 0;
    tick(cycle);
    for (i = 0; ngx_autocert_order != NULL && i < 20; i++) {
        finish_order(10);
    }
    CHECK(strcmp(served, "2013") == 0, "a late CA is served in this sweep");

    ngx_autocert_sched_timer.handler = NULL;
    ngx_autocert_shared = NULL;
}

/* One sweep over a name the PQ cursor already passed (its pump does nothing
 * here): when is the next one armed for its renewalInfo fetch? */
static ngx_msec_t
ari_wake(ngx_cycle_t *cycle, time_t ari_next, time_t ari_hold,
    time_t retry_after, ngx_uint_t enabled)
{
    static ngx_autocert_pqc_attempt_t  attempt;

    layout(1, 1, 1);
    due_at[0] = fake_now + LONG_TIME;
    ngx_memzero(&attempt, sizeof(attempt));
    attempt.ari_next = ari_next;
    ca_state[0].pqc = &attempt;
    ca_state[0].ari_hold = ari_hold;
    ca_state[0].pqc_retry_after = retry_after;
    has_pqc = 1;
    ari_on = enabled;
    start_sweep(cycle, 0);
    has_pqc = 0;
    ari_on = 0;
    return delay;
}

/* A first issuance leaves ari_next 0 and no restart follows: the fetch still
 * has to wake the worker, after the holds. */
static void
test_ari_first_fetch(ngx_cycle_t *cycle)
{
    const ngx_msec_t  ceiling = 12 * 60 * 60 * 1000;

    CHECK(ari_wake(cycle, 0, 0, 0, 1) == NGX_AUTOCERT_SCHED_FLOOR,
          "a never fetched renewalInfo wakes at the floor");
    CHECK(ari_wake(cycle, 0, fake_now + 3600, 0, 1) == 3600 * 1000,
          "it waits for the CA renewalInfo hold");
    CHECK(ari_wake(cycle, 0, 0, fake_now + 1800, 1) == 1800 * 1000,
          "it waits for the CA-wide Retry-After");
    CHECK(ari_wake(cycle, 0, 0, 0, 0) == ceiling,
          "no renewalInfo, no early wake");
    CHECK(ari_wake(cycle, fake_now + 7200, 0, 0, 1) == 7200 * 1000,
          "a scheduled fetch keeps its time");
    CHECK(ari_wake(cycle, fake_now - 100, 0, 0, 1) == ceiling,
          "an elapsed fetch time does not loop");
}

/* One sweep over a name with an accepted renewal hint: the armed delay. */
static ngx_msec_t
hint_wake(ngx_cycle_t *cycle, time_t ari_at, time_t next_due, time_t held)
{
    static ngx_autocert_pqc_attempt_t  attempt;

    layout(1, 1, 1);
    due_at[0] = fake_now + LONG_TIME;
    ngx_memzero(&attempt, sizeof(attempt));
    attempt.ari_at = ari_at;
    attempt.next_due = next_due;
    attempt.backoff.next_eligible = held;
    ca_state[0].pqc = &attempt;
    has_pqc = 1;
    start_sweep(cycle, 0);
    has_pqc = 0;
    return delay;
}

/* A hint inside the floor is acted on in time, once per floor. */
static void
test_hint_wake(ngx_cycle_t *cycle)
{
    const ngx_msec_t  floor_ms = NGX_AUTOCERT_SCHED_FLOOR;
    time_t            t;

    ngx_autocert_sched_hint = 0;
    fake_now += 1000;
    t = fake_now + 10;
    CHECK(hint_wake(cycle, t, t, 0) == 10 * 1000,
          "a hint inside the floor wakes below it");
    CHECK(hint_wake(cycle, t, t, 0) == 10 * 1000,
          "a rearm keeps the pending hint wake");
    CHECK(hint_wake(cycle, t + 5, t + 5, 0) == floor_ms,
          "a second hint within the floor gets no extra wake");
    CHECK(hint_wake(cycle, t - 4, t - 4, 0) == 6 * 1000,
          "an earlier hint replaces the pending wake");
    fake_now += 70;
    t = fake_now + 5;
    CHECK(hint_wake(cycle, t, t, 0) == 5 * 1000,
          "a hint a floor later wakes again");

    ngx_autocert_sched_hint = 0;
    CHECK(hint_wake(cycle, t, t + 100, 0) == 105 * 1000,
          "a hint that is not the due time is left alone");
    CHECK(hint_wake(cycle, t, t, fake_now + 30) == floor_ms,
          "a held name gets no hint wake");
    CHECK(hint_wake(cycle, 0, t, 0) == floor_ms,
          "a local renewal time keeps the floor");
}

/* The interval before any hold: the 12h ceiling, or half the smallest
 * renewal window, or the runtime TTL. */
static void
test_base_interval(void)
{
    const ngx_msec_t     ceiling = 12 * 60 * 60 * 1000;
    static int           zone;
    ngx_autocert_conf_t  acf;

    ngx_memzero(&acf, sizeof(acf));
    ngx_autocert_sched_window = 0;
    acf.configured = 1;
    acf.renew_before = 30 * 24 * 60 * 60;
    CHECK(ngx_autocert_sched_base_interval(&acf) == ceiling,
          "a long renewal window keeps the plain interval");
    acf.renew_before = 3600;
    CHECK(ngx_autocert_sched_base_interval(&acf) == 1800 * 1000,
          "a short renew_before halves into the interval");
    ngx_autocert_sched_window = 600;
    CHECK(ngx_autocert_sched_base_interval(&acf) == 300 * 1000,
          "a shorter certificate window shortens it further");
    ngx_autocert_sched_window = 0;
    acf.runtime_ttl = 120;
    acf.requests_zone = (ngx_shm_zone_t *) &zone;
    CHECK(ngx_autocert_sched_base_interval(&acf) == 120 * 1000,
          "the runtime TTL bounds the interval");
}

int
main(void)
{
    static ngx_log_t        log;
    static ngx_cycle_t      cycle;
    static int              zone;
    const ngx_msec_t        ceiling = 12 * 60 * 60 * 1000;

    cycle.log = &log;
    test_conf.configured = 1;
    test_conf.challenge_zone = (ngx_shm_zone_t *) &zone;
    test_conf.renew_before = 30 * 24 * 60 * 60;
    layout(1, 1, 1);

    start_result = NGX_ERROR;

    sweep(&cycle, fake_now + 600, 3600);
    CHECK(delay == NGX_AUTOCERT_SCHED_FLOOR,
          "a deadline passed during the sweep rescans at the floor");

    sweep(&cycle, fake_now + 600, 600);
    CHECK(delay == NGX_AUTOCERT_SCHED_FLOOR,
          "a deadline reached as the sweep ends rescans at the floor");

    sweep(&cycle, fake_now + 600, 599);
    CHECK(delay == ceiling, "a deadline still ahead keeps the interval");

    /* An order that fails to start: the backoff end decides. */
    sweep(&cycle, 0, 600);
    CHECK(delay == 3000 * 1000, "a failed start waits for its backoff");
    sweep(&cycle, 0, 600);
    CHECK(delay == 2400 * 1000, "a held name waits for its backoff");

    /* An order that runs for a long time and fails. */
    slots[0].next_eligible = 0;
    start_result = NGX_OK;
    sweep(&cycle, 0, 0);
    CHECK(delay == 0 && ngx_autocert_order != NULL, "an order is in flight");
    fake_now += 600;
    ngx_autocert_order = NULL;
    ngx_autocert_backoff_record(&ca_state[0], 0, 0);
    sweep_takes = 0;
    ngx_autocert_sched_pump(&cycle);
    CHECK(delay == 3600 * 1000, "a long failed order waits for its backoff");

    test_order(&cycle, 1, 4, 1);
    test_order(&cycle, 1, 1, 4);
    test_order(&cycle, 4, 1, 1);
    test_order(&cycle, 1, 2, 2);
    test_order(&cycle, 2, 2, 1);
    test_order(&cycle, 2, 1, 2);
    test_only_require(&cycle);

    test_late_ca(&cycle, 0);
    test_late_ca(&cycle, 1);

    test_publishing(&cycle, 1, 4, 1);
    test_publishing(&cycle, 1, 1, 4);
    test_publishing(&cycle, 4, 1, 1);
    test_publishing(&cycle, 2, 2, 1);
    test_publishing(&cycle, 2, 1, 2);
    test_publishing_late_ca(&cycle);

    test_ari_first_fetch(&cycle);
    test_hint_wake(&cycle);
    test_base_interval();

    test_long_sweep(&cycle, 1, 8, 1);
    test_long_sweep(&cycle, 1, 16, 1);
    test_long_sweep(&cycle, 1, 32, 1);
    test_long_sweep(&cycle, 32, 1, 1);
    test_long_sweep(&cycle, 4, 4, 2);

    printf("sched-rearm: %u failures\n", failures);
    return failures ? 1 : 0;
}
