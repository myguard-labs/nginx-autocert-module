/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped runtime pump against one modelled registry node: the
 * idle collection must not remove the node of an order that the same call
 * launches, and a name the configuration covers must be reported by what its
 * stored pair is. The rate caps hold a new order, not one that waited for its
 * CA, and that one is not resumed before the CA's deadline. A build that
 * enforces PQ authentication (PUMP_TEST_EXPECT_REFUSAL) orders nothing for a
 * host whose CA has "autocert_pqc require" servers only. The registry itself is
 * tested in test_requests.c.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_requests.h"
#include "ngx_autocert_ari.h"
#include "ngx_autocert_shared_store.h"
#include <stdio.h>

#define TTL  100

static unsigned  failures;

#define CHECK(cond, message)                                                \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("FAIL: %s (line %d)\n", message, __LINE__);              \
            failures++;                                                     \
        }                                                                   \
    } while (0)

#undef ngx_time
#define ngx_time() ((time_t) 1700000000)
#undef ngx_log_error
#define ngx_log_error(level, ...)                                           \
    (notices += (level) == NGX_LOG_NOTICE, warnings += (level) == NGX_LOG_WARN)
#undef ngx_log_debug1
#define ngx_log_debug1(...)
#define ngx_create_pool(size, log) (&test_pool)
#define ngx_destroy_pool(pool) ((void) (pool))
#define ngx_quit 0
#define ngx_terminate 0
#define ngx_exiting 0
#define NGX_AUTOCERT_RT_ORDER_MAX     1
#define NGX_AUTOCERT_RT_ORDER_WINDOW  1
#define NGX_AUTOCERT_RT_FAIL_MAX      1
#define NGX_AUTOCERT_RT_FAIL_WINDOW   1

typedef struct {
    ngx_uint_t                account_live;
    void                     *account;
    ngx_autocert_ca_entry_t  *entry;
} ngx_autocert_ca_state_t;

typedef struct {
    time_t  ring[1];
} ngx_autocert_rt_fail_t;

static ngx_pool_t                test_pool;
typedef struct {
    time_t  retry_after;
} ngx_autocert_parked_t;

static ngx_autocert_ca_entry_t   ca_entry;
static ngx_autocert_ca_state_t   ca_state = { 1, &test_pool, &ca_entry };
static ngx_autocert_ca_state_t  *ngx_autocert_ca_states = &ca_state;
static ngx_uint_t                ngx_autocert_ca_states_n = 1;
static struct {
    ngx_array_t  *names;
    ngx_uint_t    index;
} ngx_autocert_runtime_scan;

static void                     *ngx_autocert_order;
static void                     *ngx_autocert_ari_pool;
static time_t                    ngx_autocert_rt_order_ring[1];

/* The node: 0 is absent. */
static ngx_uint_t   node_state;
static time_t       node_age;
static ngx_str_t    node_host = ngx_string("host.example.com");
static ngx_uint_t   markers_removed;
static ngx_uint_t   notices, warnings;
static ngx_int_t    start_result;
static time_t       node_hold;

/* The shared store takes the certificate of the last order. */
static ngx_uint_t              publishing;
static ngx_autocert_shared_t  *ngx_autocert_shared;

/* The configured name that covers the host, and its stored pair. */
static ngx_str_t   *config_name;
static ngx_uint_t   pair_available;
static ngx_uint_t   pair_due;
static ngx_uint_t   config_checks;
static ngx_uint_t   launches, issued_lists, hold_ari;
static ngx_uint_t   retained;    /* a usable pair of the host is on disk */

/* The rate caps, and an order for the host that waits for its CA. */
static ngx_uint_t   order_cap, fail_cap;
static ngx_autocert_parked_t   ticket, *waiting;

/* The end of the hold after a refused certificate; test_shared_gate.c has the
 * file it comes from. */
static time_t       refused_until;

ngx_array_t *
ngx_array_create(ngx_pool_t *p, ngx_uint_t n, size_t size)
{
    static ngx_array_t  arrays[8];
    static ngx_str_t    items[8];
    static ngx_uint_t   next;
    ngx_uint_t          slot = next++ % (sizeof(arrays) / sizeof(arrays[0]));
    ngx_array_t        *a = &arrays[slot];

    (void) n;
    CHECK(size == sizeof(ngx_str_t), "arrays of names");
    a->elts = &items[slot];
    a->pool = p;
    a->nelts = 0;
    return a;
}

static void
put(ngx_array_t *out)
{
    *(ngx_str_t *) out->elts = node_host;
    out->nelts = 1;
}

ngx_int_t
ngx_autocert_requests_gc(ngx_shm_zone_t *zone, time_t ttl, ngx_pool_t *pool,
    ngx_array_t *out)
{
    (void) zone;
    (void) pool;
    if (node_state == 0 || node_age <= ttl) {
        return 0;
    }
    node_state = 0;
    put(out);
    return 1;
}

ngx_int_t
ngx_autocert_requests_drain_idle_driver(ngx_shm_zone_t *zone,
    ngx_pool_t *pool, ngx_array_t *out, time_t ttl)
{
    (void) zone;
    (void) pool;
    (void) ttl;
    if (node_state != NGX_AUTOCERT_REQ_REQUESTED || node_hold > ngx_time()) {
        return 0;
    }
    node_state = NGX_AUTOCERT_REQ_PENDING;
    put(out);
    return 1;
}

ngx_int_t
ngx_autocert_requests_list_issued(ngx_shm_zone_t *zone, ngx_pool_t *pool,
    ngx_array_t *out, ngx_uint_t max)
{
    (void) zone;
    (void) pool;
    (void) max;
    issued_lists++;
    if (node_state != NGX_AUTOCERT_REQ_ISSUED) {
        return 0;
    }
    put(out);
    return 1;
}

ngx_int_t
ngx_autocert_requests_set_state(ngx_shm_zone_t *zone, ngx_str_t *host,
    ngx_uint_t state, time_t next_eligible)
{
    (void) zone;
    (void) host;
    if (node_state != NGX_AUTOCERT_REQ_UNKNOWN) {
        node_hold = next_eligible;
        node_state = state;
    }
    return NGX_OK;
}

ngx_int_t
ngx_autocert_requests_requeue_issued(ngx_shm_zone_t *zone, ngx_str_t *host)
{
    if (node_state != NGX_AUTOCERT_REQ_ISSUED) {
        return NGX_DECLINED;
    }

    return ngx_autocert_requests_set_state(zone, host,
                                           NGX_AUTOCERT_REQ_REQUESTED, 0);
}

ngx_int_t
ngx_autocert_requests_defer_reuse(ngx_shm_zone_t *zone, ngx_str_t *host,
    time_t next_eligible)
{
    return ngx_autocert_requests_set_state(zone, host,
                                           NGX_AUTOCERT_REQ_REQUESTED,
                                           next_eligible);
}

static ngx_uint_t
ngx_autocert_name_is_config(ngx_str_t *host, ngx_str_t **covering)
{
    (void) host;
    if (covering != NULL) {
        *covering = config_name;
    }
    return config_name != NULL;
}

/* The outputs of the shipped check, which test_worker_cache.c runs. */
static ngx_int_t
ngx_autocert_name_check(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, ngx_uint_t *available,
    ngx_pool_t *reuse_pool, const ngx_str_t *issuance_anchor,
    ngx_int_t *read_result, time_t *next_at, ngx_autocert_ari_leaf_t *leaf)
{
    (void) cycle;
    (void) acf;
    (void) key_type;
    (void) reuse_pool;
    (void) issuance_anchor;
    (void) read_result;
    (void) leaf;
    (void) next_at;
    CHECK(name == config_name, "the pair of the covering name is checked");
    config_checks++;
    *available = pair_available;
    return pair_due;
}

/* An issued certificate is always due here. */
static ngx_int_t
ngx_autocert_classic_check(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type,
    ngx_autocert_ari_classic_t *hint, ngx_uint_t runtime, time_t *next_at)
{
    (void) cycle;
    (void) acf;
    (void) state;
    (void) hint;
    (void) runtime;
    (void) key_type;
    (void) next_at;
    if (hold_ari) {
        hold_ari = 0;
        return NGX_AGAIN;
    }
    return name == config_name ? pair_due : 1;
}

static ngx_int_t
ngx_autocert_runtime_reuse(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *host, ngx_uint_t key_type)
{
    (void) cycle;
    (void) acf;
    (void) host;
    (void) key_type;
    if (retained) {
        node_state = NGX_AUTOCERT_REQ_ISSUED;
        return NGX_OK;
    }
    return NGX_DECLINED;
}

static ngx_uint_t
ngx_autocert_pqc_alpn_busy(ngx_autocert_conf_t *acf, ngx_str_t *name)
{
    (void) acf;
    (void) name;
    return 0;
}

static ngx_uint_t
ngx_autocert_rt_order_at_cap(time_t now)
{
    (void) now;
    return order_cap;
}

static ngx_uint_t
ngx_autocert_rt_fail_at_cap(ngx_str_t *host, time_t now)
{
    (void) host;
    (void) now;
    return fail_cap;
}

static ngx_autocert_parked_t **
ngx_autocert_parked_find(ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_uint_t key_type)
{
    CHECK(state == &ca_state && name->data == node_host.data
          && key_type == NGX_HTTP_AUTOCERT_KEY_P256,
          "the ticket of the claimed host");
    return waiting != NULL ? &waiting : NULL;
}

static ngx_autocert_rt_fail_t *
ngx_autocert_rt_fail_find(ngx_str_t *host)
{
    (void) host;
    return NULL;
}

static time_t
ngx_autocert_rt_window_oldest(time_t *ring, ngx_uint_t max, time_t now,
    time_t window)
{
    (void) ring;
    (void) max;
    (void) now;
    (void) window;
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
    launches++;
    if (start_result == NGX_OK) {
        ngx_autocert_order = &test_pool;
    }
    return start_result;
}

static void
ngx_autocert_runtime_marker_remove(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *host)
{
    (void) cycle;
    (void) acf;
    CHECK(host->data == node_host.data, "the marker of the removed host");
    markers_removed++;
}

ngx_uint_t
ngx_autocert_shared_publishing(ngx_autocert_shared_t *sh)
{
    CHECK(sh != NULL, "a session to ask");
    return publishing;
}

static time_t
ngx_autocert_refused_until(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle;
    (void) acf;
    CHECK(name->data == node_host.data
          && key_type == NGX_HTTP_AUTOCERT_KEY_P256 && pqc_alg == NULL,
          "the claimed host");
    return refused_until;
}

#include "runtime_pump.inc"

static void
run_pump(time_t ttl, ngx_uint_t maintenance)
{
    static ngx_log_t       log;
    static ngx_cycle_t     cycle;
    static ngx_shm_zone_t  zone;
    ngx_autocert_conf_t    acf;

    cycle.log = &log;
    ngx_memzero(&acf, sizeof(acf));
    acf.requests_zone = &zone;
    acf.runtime_ttl = ttl;
    ngx_autocert_order = NULL;
    markers_removed = 0;
    notices = warnings = 0;

    ngx_autocert_sched_pump_runtime(&cycle, &acf, maintenance);
}

/* Run one pump; want is the node's state after it. */
static void
pump(ngx_uint_t state, time_t age, time_t ttl, ngx_uint_t maintenance,
    ngx_int_t start, ngx_uint_t want, const char *what)
{
    node_state = state;
    node_age = age;
    node_hold = 0;
    start_result = start;
    run_pump(ttl, maintenance);

    if (node_state != want) {
        printf("FAIL: %s: state %lu, want %lu\n", what,
               (unsigned long) node_state, (unsigned long) want);
        failures++;
    }
    CHECK((ngx_autocert_order != NULL) == (want == NGX_AUTOCERT_REQ_PENDING),
          "a claimed node has its order");
    CHECK(markers_removed == (want == 0), "a marker goes with its node");
}

/* One request for a name that the configuration covers. */
static void
covered(ngx_uint_t available, ngx_uint_t due, ngx_uint_t want,
    const char *what)
{
    static ngx_str_t  wildcard = ngx_string("*.example.com");

    config_name = &wildcard;
    pair_available = available;
    pair_due = due;
    config_checks = 0;
    launches = 0;

    pump(NGX_AUTOCERT_REQ_REQUESTED, 0, TTL, 1, NGX_OK, want, what);

    CHECK(config_checks == 1, "one check of the stored pair");
    CHECK(launches == 0, "the config sweep owns the order");
    CHECK(node_hold == (want == NGX_AUTOCERT_REQ_ISSUED ? 0
                                                        : ngx_time() + 300),
          "only a request without a usable pair is held");
    config_name = NULL;
}

/* One request at a rate cap, without and with a waiting order. */
static void
capped(ngx_uint_t orders, ngx_uint_t fails, const char *what)
{
    order_cap = orders;
    fail_cap = fails;
    launches = 0;
    pump(NGX_AUTOCERT_REQ_REQUESTED, 0, TTL, 0, NGX_OK,
         NGX_AUTOCERT_REQ_REQUESTED, what);
    CHECK(launches == 0 && node_hold > ngx_time(), "a new order is held");

    waiting = &ticket;
    ticket.retry_after = ngx_time();
    pump(NGX_AUTOCERT_REQ_REQUESTED, 0, TTL, 0, NGX_OK,
         NGX_AUTOCERT_REQ_PENDING, what);
    CHECK(launches == 1, "a waiting order goes on");
    waiting = NULL;
    order_cap = fail_cap = 0;
}

/* A new order waits after a refused certificate, one that the CA has does not. */
static void
refused(void)
{
    refused_until = ngx_time() + 3600;
    launches = 0;
    pump(NGX_AUTOCERT_REQ_REQUESTED, 0, TTL, 0, NGX_OK,
         NGX_AUTOCERT_REQ_REQUESTED, "a host whose certificate was refused");
    CHECK(launches == 0 && node_hold == refused_until, "waits until then");

    waiting = &ticket;
    ticket.retry_after = ngx_time();
    pump(NGX_AUTOCERT_REQ_REQUESTED, 0, TTL, 0, NGX_OK,
         NGX_AUTOCERT_REQ_PENDING, "an order that the CA already has");
    CHECK(launches == 1, "goes on");
    waiting = NULL;
    refused_until = 0;
}

/* The idle collection removes the node, and with it the hold of the node; the
 * new node of the same host gets the ticket's deadline. */
static void
evicted(void)
{
    waiting = &ticket;
    ticket.retry_after = ngx_time() + 60;
    launches = 0;
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL + 1, TTL, 1, NGX_OK, 0,
         "the node of a waiting order is removed");
    pump(NGX_AUTOCERT_REQ_REQUESTED, 0, TTL, 1, NGX_OK,
         NGX_AUTOCERT_REQ_REQUESTED, "the host comes back");
    CHECK(launches == 0 && node_hold == ngx_time() + 60,
          "not resumed before the CA's deadline");

    ticket.retry_after = ngx_time();
    pump(NGX_AUTOCERT_REQ_REQUESTED, 0, TTL, 1, NGX_OK,
         NGX_AUTOCERT_REQ_PENDING, "the deadline is reached");
    CHECK(launches == 1, "resumed at the deadline");
    waiting = NULL;
}

static void
suspend_issued_scan(void)
{
    issued_lists = 0;
    hold_ari = 1;
    pump(NGX_AUTOCERT_REQ_ISSUED, 0, TTL, 1, NGX_OK,
         NGX_AUTOCERT_REQ_ISSUED, "ARI in flight leaves the issued node alone");
    CHECK(issued_lists == 1 && ngx_autocert_runtime_scan.names != NULL,
          "ARI keeps the issued scan across completion");
}

/* The next pump can see a hold or failure recorded while the GET was pending. */
static void
stale_issued_scan(ngx_uint_t state, const char *what)
{
    time_t  deadline = ngx_time() + 60;

    suspend_issued_scan();
    node_state = state;
    node_hold = deadline;

    run_pump(TTL, 1);
    CHECK(node_state == state && node_hold == deadline, what);
    CHECK(notices == 0, "a held or failed node has no renewal notice");
    CHECK(issued_lists == 1 && ngx_autocert_runtime_scan.names == NULL,
          "ARI consumes the stale snapshot without relisting");
}

/* One request for a host of a group whose servers use these modes. */
static void
grouped(ngx_uint_t modes, ngx_uint_t want, const char *what)
{
    ca_entry.pqc_modes = modes;
    launches = 0;
    pump(NGX_AUTOCERT_REQ_REQUESTED, 0, TTL, 0, NGX_OK, want, what);
    CHECK(launches == (want == NGX_AUTOCERT_REQ_PENDING), what);
    ca_entry.pqc_modes = 0;
}

static void
required(void)
{
    grouped(NGX_AUTOCERT_PQC_AUTO, NGX_AUTOCERT_REQ_PENDING, "an auto group");
    grouped(NGX_AUTOCERT_PQC_OFF, NGX_AUTOCERT_REQ_PENDING, "an off group");
    grouped(NGX_AUTOCERT_PQC_REQUIRE | NGX_AUTOCERT_PQC_AUTO,
            NGX_AUTOCERT_REQ_PENDING, "a group of require and auto");
    grouped(NGX_AUTOCERT_PQC_REQUIRE | NGX_AUTOCERT_PQC_OFF,
            NGX_AUTOCERT_REQ_PENDING, "a group of require and off");

#if (PUMP_TEST_EXPECT_REFUSAL)
    grouped(NGX_AUTOCERT_PQC_REQUIRE, NGX_AUTOCERT_REQ_FAILED,
            "a require group has no classical order");
    CHECK(node_hold == 0 && warnings == 1,
          "the node sets its backoff, and the refusal is logged");

    /* One line an hour, whatever the number of hosts. Refused before the caps
     * and the ticket, so neither can turn it into a plain wait. */
    order_cap = fail_cap = 1;
    grouped(NGX_AUTOCERT_PQC_REQUIRE, NGX_AUTOCERT_REQ_FAILED,
            "a require group at the caps");
    CHECK(warnings == 0, "the next refusal is not logged");
    order_cap = fail_cap = 0;

    waiting = &ticket;
    ticket.retry_after = ngx_time();
    ca_entry.pqc_strict = 1;
    grouped(NGX_AUTOCERT_PQC_REQUIRE, NGX_AUTOCERT_REQ_FAILED,
            "a waiting classical order of a strict group");
    ca_entry.pqc_strict = 0;
    waiting = NULL;
#else
    grouped(NGX_AUTOCERT_PQC_REQUIRE, NGX_AUTOCERT_REQ_PENDING,
            "a build without PQ authentication keeps the order");
    CHECK(warnings == 0, "and logs no refusal");
#endif

    retained = 1;
    grouped(NGX_AUTOCERT_PQC_REQUIRE, NGX_AUTOCERT_REQ_ISSUED,
            "a retained pair needs no order");
    retained = 0;
}

int
main(void)
{
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL, TTL, 1, NGX_OK,
         NGX_AUTOCERT_REQ_PENDING, "a retry at the TTL is launched");
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL + 1, TTL, 1, NGX_OK, 0,
         "an expired retry is removed, not launched");
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL + 1, TTL, 0, NGX_OK,
         NGX_AUTOCERT_REQ_PENDING, "the poll between sweeps removes nothing");
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL + 1, 0, 1, NGX_OK,
         NGX_AUTOCERT_REQ_PENDING, "no TTL, no removal");
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL, TTL, 1, NGX_ERROR,
         NGX_AUTOCERT_REQ_FAILED, "a failed launch");
    pump(NGX_AUTOCERT_REQ_ISSUED, TTL, TTL, 1, NGX_OK,
         NGX_AUTOCERT_REQ_REQUESTED, "a due renewal is queued again");
    CHECK(node_hold == 0 && notices == 1,
          "a due renewal is immediately eligible and logged");
    pump(NGX_AUTOCERT_REQ_ISSUED, TTL + 1, TTL, 1, NGX_OK, 0,
         "an expired host is not renewed");

    /* The shared store is down: not a failure of the host. */
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL, TTL, 1, NGX_DECLINED,
         NGX_AUTOCERT_REQ_REQUESTED, "a launch that has to wait");
    CHECK(node_hold >= ngx_time() + NGX_AUTOCERT_SHARED_WAIT,
          "looked at again later");

    ngx_autocert_shared = (ngx_autocert_shared_t *) &test_pool;
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL, TTL, 1, NGX_DECLINED,
         NGX_AUTOCERT_REQ_REQUESTED, "a launch while the store is down");
    CHECK(node_hold >= ngx_time() + NGX_AUTOCERT_SHARED_WAIT,
          "a session that does not publish changes nothing");
    publishing = 1;
    pump(NGX_AUTOCERT_REQ_REQUESTED, TTL, TTL, 1, NGX_DECLINED,
         NGX_AUTOCERT_REQ_REQUESTED, "a launch during a publish");
    CHECK(node_hold == ngx_time() + 1, "looked at again after a second");
    publishing = 0;
    ngx_autocert_shared = NULL;

    capped(1, 0, "the cap on new orders");
    capped(0, 1, "the cap on failures of the host");

    refused();
    evicted();
    required();

    covered(1, 0, NGX_AUTOCERT_REQ_ISSUED, "a fresh configured pair");
    covered(1, 1, NGX_AUTOCERT_REQ_ISSUED, "a valid pair due for renewal");
    covered(0, 0, NGX_AUTOCERT_REQ_REQUESTED, "a pair that cannot be read");
    covered(0, 1, NGX_AUTOCERT_REQ_REQUESTED, "no pair");
    covered(1, 0, NGX_AUTOCERT_REQ_ISSUED, "the pair can be read again");

    suspend_issued_scan();
    ngx_autocert_ari_pool = &test_pool;
    pump(NGX_AUTOCERT_REQ_ISSUED, 0, TTL, 1, NGX_OK,
         NGX_AUTOCERT_REQ_ISSUED, "reentry does not advance the in-flight scan");
    ngx_autocert_ari_pool = NULL;
    pump(NGX_AUTOCERT_REQ_ISSUED, 0, TTL, 1, NGX_OK,
         NGX_AUTOCERT_REQ_REQUESTED, "ARI completion revisits the same host");
    CHECK(issued_lists == 1 && ngx_autocert_runtime_scan.names == NULL,
          "completing ARI drains the original snapshot without relisting");
    CHECK(node_hold == 0 && notices == 1,
          "ARI completion requeues a still-issued host and logs it");

    stale_issued_scan(NGX_AUTOCERT_REQ_FAILED,
                      "resumed ARI preserves the failure state and deadline");
    stale_issued_scan(NGX_AUTOCERT_REQ_REQUESTED,
                      "resumed ARI preserves the deferred request deadline");

    suspend_issued_scan();
    node_age = TTL + 1;
    run_pump(TTL, 1);
    CHECK(markers_removed == 1 && node_state == NGX_AUTOCERT_REQ_UNKNOWN,
          "the host evicted before ARI resumes stays absent");
    CHECK(notices == 0, "an evicted host has no renewal notice");

    printf("runtime-pump: %u failures\n", failures);
    return failures ? 1 : 0;
}
