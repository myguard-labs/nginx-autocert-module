/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * PQC-11a: pure renewal-window arithmetic for a stored ML-DSA-65 snapshot.
 * The driver reads not_before/not_after from the snapshot header (through
 * the cache's strict header parser) and asks these helpers whether the
 * credential is due; not_after is there the earliest expiry of the leaf and
 * the stored intermediates (version 2 headers). Header-only static-inline so
 * the math is unit-tested without the driver's event-loop TU
 * (ci/tests/unit/test_pqdue.c).
 *
 * Window on the real lifetime L = not_after - not_before:
 *   W        = clamp(L / 3, WINDOW_MIN, WINDOW_MAX)
 *   jitter   = deterministic per name, 0 .. W / 10, only ever earlier
 *   renew_at = min(not_after - W - jitter, not_after - MARGIN)
 *
 * L / 3 matches the common practice of renewing a 90-day certificate 30 days
 * before expiry and scales down for the short MTC/test lifetimes (7 days ->
 * about 2.3 days, 1 hour -> 20 minutes). WINDOW_MAX keeps a very long
 * lifetime from renewing absurdly early (30 days, the 90-day case). MARGIN is
 * the least lead time before not_after: one scheduler floor (60 s) plus an
 * order's authorization, finalization and download polling, so even a tiny
 * lifetime is re-ordered before it expires. WINDOW_MIN keeps W positive for
 * the jitter bound when L / 3 rounds to nothing.
 */
#ifndef NGX_AUTOCERT_PQDUE_H_INCLUDED
#define NGX_AUTOCERT_PQDUE_H_INCLUDED


#include <ngx_config.h>
#include <ngx_core.h>


#define NGX_AUTOCERT_PQ_WINDOW_MIN      60                  /* seconds */
#define NGX_AUTOCERT_PQ_WINDOW_MAX      (30 * 24 * 60 * 60) /* seconds */
#define NGX_AUTOCERT_PQ_MARGIN          (5 * 60)            /* seconds */
/* A not_before up to this far ahead of the local clock is ordinary CA
 * backdating/skew; beyond it the snapshot is not yet valid here. */
#define NGX_AUTOCERT_PQ_SKEW_TOLERANCE  (5 * 60)            /* seconds */

#define NGX_AUTOCERT_PQ_NOT_DUE   0  /* *next: when it becomes due */
#define NGX_AUTOCERT_PQ_DUE       1  /* order now (backoff still applies) */
#define NGX_AUTOCERT_PQ_NOT_YET   2  /* not_before ahead of the clock */


/*
 * "YYYY-MM-DDTHH:MM:SSZ" (exactly 20 bytes) as seconds since 1970, negative
 * for 1969. Calendar fields are range checked, the day against its month.
 * No time_t range check: the caller may still apply a UTC offset.
 */
static ngx_inline ngx_int_t
ngx_autocert_pq_civil_parse(const u_char *p, size_t len, int64_t *out)
{
    static const u_char  shape[] = "dddd-dd-ddTdd:dd:ddZ";
    static const int     mdays[] = { 31, 28, 31, 30, 31, 30,
                                     31, 31, 30, 31, 30, 31 };
    size_t     i;
    int        year, mon, day, hour, min, sec, leap;
    int64_t    y, era, yoe, doy, doe, days;

    if (len != sizeof(shape) - 1) {
        return NGX_ERROR;
    }

    for (i = 0; i < len; i++) {
        if (shape[i] == 'd' ? (p[i] < '0' || p[i] > '9') : p[i] != shape[i]) {
            return NGX_ERROR;
        }
    }

#define ngx_autocert_pq_d2(o)  ((p[o] - '0') * 10 + (p[(o) + 1] - '0'))
    year = ngx_autocert_pq_d2(0) * 100 + ngx_autocert_pq_d2(2);
    mon = ngx_autocert_pq_d2(5);
    day = ngx_autocert_pq_d2(8);
    hour = ngx_autocert_pq_d2(11);
    min = ngx_autocert_pq_d2(14);
    sec = ngx_autocert_pq_d2(17);
#undef ngx_autocert_pq_d2

    if (year < 1969 || mon < 1 || mon > 12 || hour > 23 || min > 59
        || sec > 59)
    {
        return NGX_ERROR;
    }

    leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if (day < 1 || day > mdays[mon - 1] + (mon == 2 && leap)) {
        return NGX_ERROR;
    }

    /* Days from 1970-01-01 (proleptic Gregorian, March-based year). */
    y = year - (mon <= 2);
    era = y / 400;
    yoe = y - era * 400;
    doy = (153 * (mon + (mon > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    days = era * 146097 + doe - 719468;

    *out = days * 86400 + hour * 3600 + min * 60 + sec;
    return NGX_OK;
}


/*
 * The header's "YYYY-MM-DDTHH:MM:SSZ" (UTC, as written by
 * ngx_autocert_order_pq_header()). NGX_ERROR for anything else, a time
 * before 1970 or one that does not fit time_t.
 */
static ngx_inline ngx_int_t
ngx_autocert_pq_time_parse(const u_char *p, size_t len, time_t *out)
{
    int64_t  t;

    if (ngx_autocert_pq_civil_parse(p, len, &t) != NGX_OK
        || t < 0 || t > (int64_t) NGX_MAX_TIME_T_VALUE)
    {
        return NGX_ERROR;
    }

    *out = (time_t) t;
    return NGX_OK;
}


/* ngx_autocert_pqc_due() verdicts. Unknown (a transient read failure) is not
 * ordered now, but is not proof the snapshot is fresh either. */
#define NGX_AUTOCERT_PQC_NOT_DUE   0
#define NGX_AUTOCERT_PQC_DUE       1
#define NGX_AUTOCERT_PQC_UNKNOWN   2

#define NGX_AUTOCERT_PQC_BACKOFF_STEP   0
#define NGX_AUTOCERT_PQC_BACKOFF_CLEAR  1
#define NGX_AUTOCERT_PQC_BACKOFF_HOLD   2


/* Backoff action after an order's recheck: NOT_DUE clears; UNKNOWN after a
 * successful order is a HOLD (backoff steps nothing; the pump waits for the
 * UNKNOWN retry time instead, see ngx_autocert_pqc_hold_eligible()); anything
 * else steps it. */
static ngx_inline ngx_uint_t
ngx_autocert_pqc_backoff_action(ngx_uint_t order_ok, ngx_uint_t verdict)
{
    if (verdict == NGX_AUTOCERT_PQC_NOT_DUE) {
        return NGX_AUTOCERT_PQC_BACKOFF_CLEAR;
    }
    if (verdict == NGX_AUTOCERT_PQC_UNKNOWN && order_ok) {
        return NGX_AUTOCERT_PQC_BACKOFF_HOLD;
    }
    return NGX_AUTOCERT_PQC_BACKOFF_STEP;
}


/* HOLD is the UNKNOWN retry, not a backoff step: the pump gates only on
 * backoff.next_eligible, so raise it to the UNKNOWN retry time when that is
 * later. An unset (zero) or earlier next_due keeps the current value. */
static ngx_inline time_t
ngx_autocert_pqc_hold_eligible(time_t eligible, time_t next_due)
{
    return next_due > eligible ? next_due : eligible;
}


/* FNV-1a over the configured name: a stable per-name jitter seed, so a
 * restart computes the same renewal time and names spread apart. */
static ngx_inline uint32_t
ngx_autocert_pq_jitter_seed(const u_char *name, size_t len)
{
    uint32_t  h = 2166136261u;

    while (len--) {
        h = (h ^ *name++) * 16777619u;
    }

    return h;
}


/* Caller guarantees not_after > not_before. */
static ngx_inline time_t
ngx_autocert_pq_renew_at(time_t not_before, time_t not_after, uint32_t seed)
{
    time_t  life, w, jitter, at;

    life = not_after - not_before;

    w = life / 3;
    if (w < NGX_AUTOCERT_PQ_WINDOW_MIN) {
        w = NGX_AUTOCERT_PQ_WINDOW_MIN;
    }
    if (w > NGX_AUTOCERT_PQ_WINDOW_MAX) {
        w = NGX_AUTOCERT_PQ_WINDOW_MAX;
    }

    /* 0 .. w / 10 inclusive; w / 10 * 1000 stays far below 2^31. */
    jitter = (time_t) ((int64_t) (w / 10) * (seed % 1001) / 1000);

    at = not_after - w - jitter;

    if (at > not_after - NGX_AUTOCERT_PQ_MARGIN) {
        at = not_after - NGX_AUTOCERT_PQ_MARGIN;
    }

    return at;
}


/*
 * The due decision at `now`. NGX_AUTOCERT_PQ_DUE for a zero or negative
 * lifetime (the caller's backoff bounds re-orders) and once renew_at has
 * passed, also when the snapshot already expired. NGX_AUTOCERT_PQ_NOT_YET
 * when not_before is more than the skew tolerance ahead: *next is the later
 * of not_before and renew_at, so the scheduler sleeps instead of looping.
 * NGX_AUTOCERT_PQ_NOT_DUE sets *next to renew_at.
 */
static ngx_inline ngx_uint_t
ngx_autocert_pq_due(time_t now, time_t not_before, time_t not_after,
    uint32_t seed, time_t *next)
{
    time_t  at;

    *next = now;

    if (not_after <= not_before) {
        return NGX_AUTOCERT_PQ_DUE;
    }

    at = ngx_autocert_pq_renew_at(not_before, not_after, seed);

    if (not_before > now
        && not_before - now > NGX_AUTOCERT_PQ_SKEW_TOLERANCE)
    {
        *next = ngx_max(at, not_before);
        return NGX_AUTOCERT_PQ_NOT_YET;
    }

    if (now >= at) {
        return NGX_AUTOCERT_PQ_DUE;
    }

    *next = at;
    return NGX_AUTOCERT_PQ_NOT_DUE;
}


/*
 * How long before notAfter one certificate is renewed: renew_before, but no
 * more than a third of its own lifetime, so a short-lived certificate is not
 * due from the moment it is issued. Unusable dates keep renew_before.
 * Classical certificates only; the scheduler and autocert_metrics share it.
 */
static ngx_inline time_t
ngx_autocert_renew_window(time_t renew_before, time_t not_before,
    time_t not_after)
{
    time_t  third;

    if (not_before <= 0 || not_after <= not_before) {
        return renew_before;
    }

    third = (not_after - not_before) / 3;

    if (third == 0 || third > renew_before) {
        return renew_before;
    }

    return third;
}


/*
 * Public CAs issue about five certificates a week for the same name. The key
 * types of a name share that, and a CA dates notBefore back by an hour or so,
 * so two days for each type leave at most four orders in any seven days.
 */
#define NGX_AUTOCERT_CHAIN_HOLD  (2 * 86400)


/*
 * When a stored classical certificate becomes due: its window before the chain
 * ends. A CA can keep sending an issuer that ends early, and then every new
 * certificate would be due at once. So the chain alone does not make it due
 * before NGX_AUTOCERT_CHAIN_HOLD for each of the `types` key types of the name
 * has passed since notBefore. That date is in the stored file, so a restart
 * does not end the hold. The leaf is due by its own window as always.
 * The scheduler, the shared store and autocert_metrics share this.
 */
static ngx_inline time_t
ngx_autocert_renew_at(time_t renew_before, time_t not_before, time_t leaf_ends,
    time_t chain_ends, ngx_uint_t types)
{
    time_t  at, leaf_at, hold;

    at = chain_ends - ngx_autocert_renew_window(renew_before, not_before,
                                                chain_ends);
    if (not_before <= 0 || chain_ends >= leaf_ends) {
        return at;
    }

    leaf_at = leaf_ends - ngx_autocert_renew_window(renew_before, not_before,
                                                    leaf_ends);
    hold = (time_t) types * NGX_AUTOCERT_CHAIN_HOLD;

    /* Compared as a difference: the sum could overflow a 32-bit time_t. */
    hold = leaf_at - not_before > hold ? not_before + hold : leaf_at;

    return ngx_max(at, hold);
}


#endif /* NGX_AUTOCERT_PQDUE_H_INCLUDED */
