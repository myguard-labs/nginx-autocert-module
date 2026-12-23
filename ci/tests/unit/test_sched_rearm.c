/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped sweep handler and pump to see when the next sweep is
 * armed. Certificate reads, orders and runtime work are modelled; a long
 * serial sweep is a clock that moves while the runtime pump runs.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include <stdio.h>

static time_t      fake_now = 1700000000;
static time_t      due_at;         /* 0: the name is due */
static time_t      sweep_takes;
static ngx_int_t   start_result;
static ngx_msec_t  delay;
static unsigned    failures;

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
#define ngx_add_timer(ev, ms) ((void) (ev), delay = (ms))
#define ngx_quit 0
#define ngx_terminate 0
#define ngx_exiting 0

typedef struct {
    time_t      next_eligible;
    ngx_uint_t  fails;
} ngx_autocert_backoff_t;

typedef struct {
    ngx_autocert_backoff_t  backoff;
    time_t                  next_due;
    time_t                  ari_next;
} ngx_autocert_pqc_attempt_t;

typedef struct {
    ngx_autocert_ca_entry_t     *entry;
    void                        *account;
    ngx_uint_t                   account_live;
    ngx_autocert_backoff_t      *backoff;
    ngx_uint_t                   backoff_n;
    ngx_uint_t                   backoff_nkt;
    ngx_autocert_pqc_attempt_t  *pqc;
    time_t                       pqc_retry_after;
    time_t                       ari_hold;
} ngx_autocert_ca_state_t;

static ngx_autocert_backoff_t    slot;
static ngx_autocert_ca_state_t   ca_state;
static ngx_autocert_ca_state_t  *ngx_autocert_ca_states = &ca_state;
static ngx_uint_t                ngx_autocert_ca_states_n = 1;
static ngx_autocert_conf_t       test_conf;
static void                     *ngx_autocert_order;
static void                     *ngx_autocert_ari_pool;
static void                     *ngx_autocert_pqc_paused;
static ngx_event_t               ngx_autocert_sched_timer;
ngx_uint_t  ngx_autocert_runtime_poll_order, ngx_autocert_sched_ca,
    ngx_autocert_sched_index, ngx_autocert_sched_kt,
    ngx_autocert_sched_cur_ca, ngx_autocert_sched_cur,
    ngx_autocert_pqc_ca, ngx_autocert_pqc_index, ngx_autocert_pqc_revisit;
time_t  ngx_autocert_sched_classic_at, ngx_autocert_sched_due_at,
    ngx_autocert_sched_window, ngx_autocert_sched_sweep_start;

static void ngx_autocert_sched_pump(ngx_cycle_t *cycle);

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
    (void) name;
    (void) key_type;
    if (due_at == 0 || fake_now >= due_at) {
        return 1;
    }
    *next_at = due_at;
    return 0;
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
    (void) name;
    (void) key_type;
    (void) runtime;
    (void) pqc;
    if (start_result == NGX_OK) {
        ngx_autocert_order = &slot;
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
    (void) success;
    state->backoff[index].next_eligible = fake_now + 3600;
}

static void
ngx_autocert_sched_pump_runtime(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_uint_t maintenance)
{
    (void) cycle;
    (void) acf;
    (void) maintenance;
    fake_now += sweep_takes;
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
    return 0;
}

static ngx_uint_t
ngx_autocert_ari_enabled(ngx_autocert_ca_state_t *state,
    ngx_autocert_pqc_attempt_t *attempt)
{
    (void) state;
    (void) attempt;
    return 0;
}

#include "sched_rearm.inc"

static void
sweep(ngx_cycle_t *cycle, time_t due, time_t takes)
{
    ngx_event_t  ev;

    ngx_memzero(&ev, sizeof(ev));
    ev.data = cycle;
    due_at = due;
    sweep_takes = takes;
    delay = 0;
    ngx_autocert_sched_handler(&ev);
}

int
main(void)
{
    static ngx_log_t        log;
    static ngx_cycle_t      cycle;
    static ngx_str_t        name = ngx_string("a.example");
    static ngx_uint_t       key_type = 1;
    static ngx_array_t      names, key_types;
    static ngx_autocert_ca_entry_t  entry;
    static int              zone;
    const ngx_msec_t        ceiling = 12 * 60 * 60 * 1000;

    cycle.log = &log;
    names.elts = &name;
    names.nelts = 1;
    key_types.elts = &key_type;
    key_types.nelts = 1;
    entry.names = &names;
    ca_state.entry = &entry;
    ca_state.account = &zone;
    ca_state.account_live = 1;
    ca_state.backoff = &slot;
    ca_state.backoff_n = 1;
    ca_state.backoff_nkt = 1;
    test_conf.configured = 1;
    test_conf.challenge_zone = (ngx_shm_zone_t *) &zone;
    test_conf.cert_key_types = &key_types;
    test_conf.renew_before = 30 * 24 * 60 * 60;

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
    slot.next_eligible = 0;
    start_result = NGX_OK;
    sweep(&cycle, 0, 0);
    CHECK(delay == 0 && ngx_autocert_order != NULL, "an order is in flight");
    fake_now += 600;
    ngx_autocert_order = NULL;
    ngx_autocert_backoff_record(&ca_state, 0, 0);
    sweep_takes = 0;
    ngx_autocert_sched_pump(&cycle);
    CHECK(delay == 3600 * 1000, "a long failed order waits for its backoff");

    printf("sched-rearm: %u failures\n", failures);
    return failures ? 1 : 0;
}
