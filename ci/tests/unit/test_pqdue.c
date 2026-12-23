/*
 * Unit tests for ngx_autocert_pqdue.h -- the pure ML-DSA-65 snapshot
 * renewal-window arithmetic (PQC-11a). No nginx runtime needed; links only
 * ngx_string.o with the same stubs as test_timeconv.c.
 *
 * Exit 0 = all pass; non-zero on any failure.
 */

#include "../../../src/ngx_autocert_pqdue.h"

#include <stdio.h>


volatile ngx_cycle_t  *ngx_cycle;

void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...);
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{ (void) level; (void) log; (void) err; (void) fmt; }

void *ngx_pnalloc(ngx_pool_t *pool, size_t size);
void *ngx_pnalloc(ngx_pool_t *pool, size_t size)
{ (void) pool; (void) size; return NULL; }

void *ngx_alloc(size_t size, ngx_log_t *log);
void *ngx_alloc(size_t size, ngx_log_t *log)
{ (void) size; (void) log; return NULL; }


static int  failures;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s\n", msg);                                \
            failures++;                                                        \
        } else {                                                               \
            fprintf(stderr, "ok:   %s\n", msg);                                \
        }                                                                      \
    } while (0)

#define DAY   86400
#define NB    ((time_t) 1800000000)


static int
parse_ok(const char *s, time_t want)
{
    time_t  t = -1;

    if (ngx_autocert_pq_time_parse((const u_char *) s, strlen(s), &t)
        != NGX_OK)
    {
        return 0;
    }

    return t == want;
}


static int
parse_bad(const char *s)
{
    time_t  t = 0;

    return ngx_autocert_pq_time_parse((const u_char *) s, strlen(s), &t)
           == NGX_ERROR;
}


/* Every seed in 0..1000 (the jitter modulus): returns the min/max renew_at. */
static void
span(time_t nb, time_t na, time_t *lo, time_t *hi)
{
    uint32_t  s;
    time_t    at;

    *lo = *hi = ngx_autocert_pq_renew_at(nb, na, 0);

    for (s = 0; s <= 1000; s++) {
        at = ngx_autocert_pq_renew_at(nb, na, s);
        if (at < *lo) { *lo = at; }
        if (at > *hi) { *hi = at; }
    }
}


int
main(void)
{
    time_t     lo, hi, next, na, w;
    uint32_t   seed;
    ngx_uint_t rc;

    /* --- time parse --- */
    CHECK(parse_ok("1970-01-01T00:00:00Z", 0), "parse: epoch");
    CHECK(parse_ok("2000-03-01T00:00:00Z", 951868800), "parse: 2000-03-01");
    CHECK(parse_ok("2024-02-29T12:34:56Z", 1709210096),
          "parse: leap day 2024-02-29");
    CHECK(parse_ok("2026-12-17T16:22:44Z", 1797524564),
          "parse: 2026-12-17T16:22:44Z");
    CHECK(parse_bad("2026-12-17 16:22:44Z"), "parse: space for T rejected");
    CHECK(parse_bad("2026-12-17T16:22:44"), "parse: missing Z rejected");
    CHECK(parse_bad("2026-12-17T16:22:44ZZ"), "parse: trailing byte rejected");
    CHECK(parse_bad(""), "parse: empty rejected");
    CHECK(parse_bad("2026-1x-17T16:22:44Z"), "parse: non-digit rejected");
    CHECK(parse_bad("2026-13-01T00:00:00Z"), "parse: month 13 rejected");
    CHECK(parse_bad("2026-00-01T00:00:00Z"), "parse: month 0 rejected");
    CHECK(parse_bad("2026-02-29T00:00:00Z"), "parse: Feb 29 non-leap rejected");
    CHECK(parse_bad("1900-02-29T00:00:00Z"), "parse: 1900 not leap");
    CHECK(parse_bad("2026-04-31T00:00:00Z"), "parse: Apr 31 rejected");
    CHECK(parse_bad("2026-01-00T00:00:00Z"), "parse: day 0 rejected");
    CHECK(parse_bad("2026-01-01T24:00:00Z"), "parse: hour 24 rejected");
    CHECK(parse_bad("2026-01-01T00:60:00Z"), "parse: minute 60 rejected");
    CHECK(parse_bad("2026-01-01T00:00:60Z"), "parse: second 60 rejected");
    CHECK(parse_bad("1969-12-31T23:59:59Z"), "parse: year < 1970 rejected");
    CHECK(parse_bad("1969-01-01T00:00:00Z"), "parse: 1969-01-01 rejected");

    /* --- window sizes --- */
    na = NB + 90 * DAY;
    span(NB, na, &lo, &hi);
    w = 30 * DAY;
    CHECK(hi == na - w, "90d: window W = 30d (L/3 at the cap), jitter 0 latest");
    CHECK(lo == na - w - w / 10, "90d: earliest = na - W - W/10");
    CHECK(lo >= na - w - w / 10, "90d: jitter never earlier than W/10");

    na = NB + 7 * DAY;
    span(NB, na, &lo, &hi);
    w = 7 * DAY / 3;
    CHECK(hi == na - w, "7d: W = L/3");
    CHECK(lo == na - w - w / 10, "7d: earliest = na - W - W/10");

    na = NB + 3600;
    span(NB, na, &lo, &hi);
    CHECK(hi == na - 1200, "1h: W = 20min");
    CHECK(lo == na - 1200 - 120, "1h: earliest = na - 1320");

    /* margin: L = 600 -> W = 200, so na - W - jitter (na-220..na-200) is
     * later than na - MARGIN (300): the margin clamp wins */
    na = NB + 600;
    span(NB, na, &lo, &hi);
    CHECK(hi == na - NGX_AUTOCERT_PQ_MARGIN,
          "margin: L=600 latest renew_at == na - 300");
    CHECK(lo == na - 300, "margin: renew_at never earlier either (W=200 case)");
    CHECK(ngx_autocert_pq_renew_at(NB, na, 12345) == na - 300,
          "margin: L=600 renew_at == na - 300 for any seed");
    na = NB + 100;
    CHECK(ngx_autocert_pq_renew_at(NB, na, 7) <= na - 300,
          "margin: tiny lifetime renew_at <= na - MARGIN (already past)");

    /* --- jitter bounds and determinism --- */
    seed = ngx_autocert_pq_jitter_seed((const u_char *) "example.test", 12);
    CHECK(seed == ngx_autocert_pq_jitter_seed((const u_char *) "example.test",
                                              12),
          "jitter: seed deterministic per name");
    CHECK(seed != ngx_autocert_pq_jitter_seed((const u_char *) "example.tesu",
                                              12),
          "jitter: different name, different seed");
    na = NB + 90 * DAY;
    CHECK(ngx_autocert_pq_renew_at(NB, na, seed)
          == ngx_autocert_pq_renew_at(NB, na, seed),
          "jitter: renew_at deterministic for a seed");
    CHECK(ngx_autocert_pq_renew_at(NB, na, seed) <= na - 30 * DAY
          && ngx_autocert_pq_renew_at(NB, na, seed) >= na - 33 * DAY,
          "jitter: 90d renew_at within [na-33d, na-30d]");

    /* --- due decision --- */
    na = NB + 90 * DAY;
    rc = ngx_autocert_pq_due(NB + DAY, NB, na, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_NOT_DUE && next == na - 30 * DAY,
          "due: fresh 90d is NOT_DUE, next = renew_at");
    rc = ngx_autocert_pq_due(na - 30 * DAY, NB, na, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_DUE, "due: at renew_at is DUE");
    rc = ngx_autocert_pq_due(na - 30 * DAY - 1, NB, na, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_NOT_DUE, "due: 1s before renew_at NOT_DUE");
    rc = ngx_autocert_pq_due(na + DAY, NB, na, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_DUE, "due: expired snapshot is DUE");

    rc = ngx_autocert_pq_due(NB, NB, NB, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_DUE, "due: L=0 is DUE");
    rc = ngx_autocert_pq_due(NB, NB, NB - 10, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_DUE, "due: L<0 is DUE");

    rc = ngx_autocert_pq_due(NB - 299, NB, na, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_NOT_DUE,
          "future nb within tolerance (299s) is ordinary NOT_DUE");
    rc = ngx_autocert_pq_due(NB - 300, NB, na, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_NOT_DUE,
          "future nb at tolerance (300s) is NOT_DUE");
    rc = ngx_autocert_pq_due(NB - 301, NB, na, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_NOT_YET && next == na - 30 * DAY,
          "future nb beyond tolerance is NOT_YET, next = max(renew_at, nb)");
    rc = ngx_autocert_pq_due(NB - 301, NB, NB + 600, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_NOT_YET && next == NB + 300,
          "NOT_YET: next = renew_at when it is later than nb");
    rc = ngx_autocert_pq_due(NB - 1000, NB, NB + 100, 0, &next);
    CHECK(rc == NGX_AUTOCERT_PQ_NOT_YET && next == NB,
          "NOT_YET: next = not_before when renew_at is earlier");

    CHECK(ngx_autocert_pqc_backoff_action(1, NGX_AUTOCERT_PQC_NOT_DUE)
          == NGX_AUTOCERT_PQC_BACKOFF_CLEAR, "backoff: ok + NOT_DUE clears");
    CHECK(ngx_autocert_pqc_backoff_action(0, NGX_AUTOCERT_PQC_NOT_DUE)
          == NGX_AUTOCERT_PQC_BACKOFF_CLEAR, "backoff: failed + NOT_DUE clears");
    CHECK(ngx_autocert_pqc_backoff_action(1, NGX_AUTOCERT_PQC_UNKNOWN)
          == NGX_AUTOCERT_PQC_BACKOFF_HOLD,
          "backoff: ok + UNKNOWN leaves backoff unchanged");
    CHECK(ngx_autocert_pqc_backoff_action(0, NGX_AUTOCERT_PQC_UNKNOWN)
          == NGX_AUTOCERT_PQC_BACKOFF_STEP, "backoff: failed + UNKNOWN steps");
    CHECK(ngx_autocert_pqc_backoff_action(1, NGX_AUTOCERT_PQC_DUE)
          == NGX_AUTOCERT_PQC_BACKOFF_STEP, "backoff: ok + DUE steps");
    CHECK(ngx_autocert_pqc_backoff_action(0, NGX_AUTOCERT_PQC_DUE)
          == NGX_AUTOCERT_PQC_BACKOFF_STEP, "backoff: failed + DUE steps");

    CHECK(ngx_autocert_pqc_hold_eligible(1000, 1060) == 1060,
          "hold: later next_due raises next_eligible");
    CHECK(ngx_autocert_pqc_hold_eligible(1000, 900) == 1000,
          "hold: earlier next_due keeps next_eligible");
    CHECK(ngx_autocert_pqc_hold_eligible(1000, 1000) == 1000,
          "hold: equal next_due keeps next_eligible");
    CHECK(ngx_autocert_pqc_hold_eligible(1000, 0) == 1000,
          "hold: zero next_due keeps next_eligible");
    CHECK(ngx_autocert_pqc_hold_eligible(0, 60) == 60,
          "hold: next_due raises a zero next_eligible");

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    fprintf(stderr, "all checks passed\n");
    return 0;
}
