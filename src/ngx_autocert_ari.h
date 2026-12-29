/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * RFC 9773 (ACME Renewal Information, ARI) helpers for stored certificates.
 * Header-only static-inline so the CertID
 * encoding, the CA-controlled suggestedWindow parser and the Retry-After
 * clamp are unit-tested without the driver's event-loop TU
 * (ci/tests/unit/test_ari.c).
 *
 * A hint only moves a renewal earlier. An unusable response leaves the
 * local renewal deadline in effect.
 */
#ifndef NGX_AUTOCERT_ARI_H_INCLUDED
#define NGX_AUTOCERT_ARI_H_INCLUDED


#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_autocert_json.h"
#include "ngx_autocert_pqdue.h"


/* Longest AKI keyIdentifier accepted (SHA-1 is 20 octets, SHA-512 64). */
#define NGX_AUTOCERT_ARI_KEYID_MAX    64
/* RFC 5280 4.1.2.2: at most 20 serial octets, plus a DER sign octet. */
#define NGX_AUTOCERT_ARI_SERIAL_MAX   21
/* base64url(64) "." base64url(21), unpadded: 86 + 1 + 28. */
#define NGX_AUTOCERT_ARI_CERTID_MAX   128

/* A renewalInfo document is about 150 bytes; anything far larger is not one. */
#define NGX_AUTOCERT_ARI_BODY_MAX     4096

/* "YYYY-MM-DDTHH:MM:SS" "." up to 14 digits "Z", or fewer digits + "+HH:MM" */
#define NGX_AUTOCERT_ARI_TIME_MAX     35

/* Next renewalInfo fetch: Retry-After clamped to [MIN, MAX] seconds; absent or
 * unusable is DEFAULT. RFC 9773 4.3.2 asks for "reasonable limits"; one hour
 * keeps a name list from polling the CA hard, one day matches the order-path
 * Retry-After cap. */
#define NGX_AUTOCERT_ARI_RETRY_MIN      (60 * 60)
#define NGX_AUTOCERT_ARI_RETRY_MAX      (24 * 60 * 60)
#define NGX_AUTOCERT_ARI_RETRY_DEFAULT  (6 * 60 * 60)


/*
 * RFC 9773 4.1 CertID: base64url(AKI keyIdentifier) "." base64url(serial),
 * both unpadded; `serial` is the DER INTEGER content octets (no tag/length,
 * a leading 0x00 kept). Writes into out[cap]; returns the length, or 0 when
 * either part is empty or too long or out is too small.
 */
static ngx_inline size_t
ngx_autocert_ari_certid(u_char *out, size_t cap, const u_char *keyid,
    size_t keyid_len, const u_char *serial, size_t serial_len)
{
    ngx_str_t  src, dst;

    if (keyid_len == 0 || keyid_len > NGX_AUTOCERT_ARI_KEYID_MAX
        || serial_len == 0 || serial_len > NGX_AUTOCERT_ARI_SERIAL_MAX
        || cap < ngx_base64_encoded_length(keyid_len) + 1
                 + ngx_base64_encoded_length(serial_len))
    {
        return 0;
    }

    src.data = (u_char *) keyid;
    src.len = keyid_len;
    dst.data = out;
    ngx_encode_base64url(&dst, &src);

    out[dst.len] = '.';

    src.data = (u_char *) serial;
    src.len = serial_len;
    dst.data = out + dst.len + 1;
    ngx_encode_base64url(&dst, &src);

    return (size_t) (dst.data + dst.len - out);
}


/*
 * Is `cur` exactly the CertID a renewal hint was fetched for (`id`, `len`)?
 * A successor leaf can share its predecessor's validity, so a hint is bound to
 * the CertID, not to the dates. An empty binding matches nothing.
 */
static ngx_inline ngx_uint_t
ngx_autocert_ari_same_certid(const u_char *id, size_t len,
    const u_char *cur, size_t cur_len)
{
    return len != 0 && len == cur_len && ngx_memcmp(id, cur, len) == 0;
}


/*
 * Strict RFC 3339 date-time (section 5.6) as UTC seconds:
 * "YYYY-MM-DD" ("T"|"t") "HH:MM:SS" ["." 1*DIGIT] ("Z"|"z"|("+"|"-")"HH:MM").
 * *out is truncated to whole seconds; *frac is the dropped fraction in units
 * of 10^-14 s (NGX_AUTOCERT_ARI_TIME_MAX allows no more digits). A leap
 * second (60) is refused, as is a UTC time before 1970 or outside time_t.
 * NGX_ERROR for anything else.
 */
static ngx_inline ngx_int_t
ngx_autocert_ari_time_parse(const u_char *p, size_t len, time_t *out,
    uint64_t *frac)
{
    size_t    i, n;
    int       oh, om;
    int64_t   off, t, local;
    uint64_t  f;
    u_char    buf[20];

    if (len < 20 || len > NGX_AUTOCERT_ARI_TIME_MAX
        || (p[10] != 'T' && p[10] != 't'))
    {
        return NGX_ERROR;
    }

    /* The 11a calendar parser checks the shape and date of the UTC form. */
    ngx_memcpy(buf, p, 19);
    buf[10] = 'T';
    buf[19] = 'Z';

    i = 19;
    f = 0;

    if (p[i] == '.') {
        for (n = 0, i++; i < len && p[i] >= '0' && p[i] <= '9'; i++, n++) {
            f = f * 10 + (p[i] - '0');
        }
        if (n == 0 || i == len) {
            return NGX_ERROR;
        }
        for ( /* void */ ; n < 14; n++) {
            f *= 10;
        }
    }

    if (p[i] == 'Z' || p[i] == 'z') {
        if (i + 1 != len) {
            return NGX_ERROR;
        }
        off = 0;

    } else if (p[i] == '+' || p[i] == '-') {
        if (len - i != 6 || p[i + 3] != ':'
            || p[i + 1] < '0' || p[i + 1] > '9'
            || p[i + 2] < '0' || p[i + 2] > '9'
            || p[i + 4] < '0' || p[i + 4] > '9'
            || p[i + 5] < '0' || p[i + 5] > '9')
        {
            return NGX_ERROR;
        }
        oh = (p[i + 1] - '0') * 10 + (p[i + 2] - '0');
        om = (p[i + 4] - '0') * 10 + (p[i + 5] - '0');
        if (oh > 23 || om > 59) {
            return NGX_ERROR;
        }
        off = (int64_t) oh * 3600 + om * 60;
        if (p[i] == '-') {
            off = -off;
        }

    } else {
        return NGX_ERROR;
    }

    if (ngx_autocert_pq_civil_parse(buf, sizeof(buf), &local) != NGX_OK) {
        return NGX_ERROR;
    }

    /* local = utc + offset */
    t = local - off;
    if (t < 0 || t > (int64_t) NGX_MAX_TIME_T_VALUE) {
        return NGX_ERROR;
    }

    *out = (time_t) t;
    *frac = f;
    return NGX_OK;
}


/*
 * A renewalInfo response body: a JSON object whose "suggestedWindow" object
 * holds RFC 3339 strings "start" and "end". The window is accepted only when
 * start < end and it lies inside [not_before, not_after], fractions counted.
 * Other members, including "explanationURL", are ignored. Returns NULL and
 * fills *start and *end (whole seconds, so they may be equal), or a static
 * reason (never CA bytes) when the body is discarded.
 */
static ngx_inline const char *
ngx_autocert_ari_window(ngx_pool_t *pool, u_char *body, size_t len,
    time_t not_before, time_t not_after, time_t *start, time_t *end)
{
    uint64_t                    sf, ef;
    ngx_str_t                   s, e;
    ngx_autocert_json_value_t  *root, *win;

    if (len == 0) {
        return "empty body";
    }
    if (len > NGX_AUTOCERT_ARI_BODY_MAX) {
        return "oversized body";
    }

    root = ngx_autocert_json_parse(pool, body, len);
    if (root == NULL || root->type != NGX_AUTOCERT_JSON_OBJECT) {
        return "malformed JSON";
    }

    win = ngx_autocert_json_object_get(root, "suggestedWindow");
    if (win == NULL || win->type != NGX_AUTOCERT_JSON_OBJECT) {
        return "no suggestedWindow object";
    }

    if (ngx_autocert_json_object_str(win, "start", &s) != NGX_OK
        || ngx_autocert_json_object_str(win, "end", &e) != NGX_OK)
    {
        return "missing window start or end";
    }

    if (ngx_autocert_ari_time_parse(s.data, s.len, start, &sf) != NGX_OK
        || ngx_autocert_ari_time_parse(e.data, e.len, end, &ef) != NGX_OK)
    {
        return "malformed window timestamp";
    }

    if (*start > *end || (*start == *end && sf >= ef)) {
        return "empty or inverted window";
    }

    if (*start < not_before || *end > not_after
        || (*end == not_after && ef != 0))
    {
        return "window outside the certificate lifetime";
    }

    return NULL;
}


/* Deterministic point within an accepted window. */
static ngx_inline time_t
ngx_autocert_ari_window_point(time_t start, time_t end, uint32_t seed)
{
    /* end - start is inside the lifetime, far below 2^53 / 1000. */
    return start + (time_t) ((int64_t) (end - start) * (seed % 1001) / 1000);
}


/*
 * Deterministic per-name time inside an accepted window (the 11a jitter seed
 * spreads names), never later than the 11a margin before not_after. The
 * caller guarantees start <= end <= not_after.
 */
static ngx_inline time_t
ngx_autocert_ari_pick(time_t start, time_t end, time_t not_after,
    uint32_t seed)
{
    time_t  at;

    at = ngx_autocert_ari_window_point(start, end, seed);

    if (at > not_after - NGX_AUTOCERT_PQ_MARGIN) {
        at = not_after - NGX_AUTOCERT_PQ_MARGIN;
    }

    return at;
}


/* Classical hints are advisory and apply only to the same validated leaf. */
typedef struct {
    time_t  not_before;
    time_t  not_after;
    size_t  len;
    u_char  id[NGX_AUTOCERT_ARI_CERTID_MAX];
} ngx_autocert_ari_leaf_t;


typedef struct {
    time_t                   start;
    time_t                   end;
    time_t                   next;
    ngx_uint_t               valid;
    ngx_autocert_ari_leaf_t  leaf;
} ngx_autocert_ari_classic_t;


static ngx_inline ngx_uint_t
ngx_autocert_ari_same_leaf(const ngx_autocert_ari_leaf_t *a,
    const ngx_autocert_ari_leaf_t *b)
{
    return a->not_before == b->not_before && a->not_after == b->not_after
           && ngx_autocert_ari_same_certid(a->id, a->len, b->id, b->len);
}


static ngx_inline time_t
ngx_autocert_ari_classic_at(const ngx_autocert_ari_classic_t *hint,
    const ngx_autocert_ari_leaf_t *leaf, time_t local, uint32_t seed)
{
    time_t  at;

    if (hint == NULL || !hint->valid
        || !ngx_autocert_ari_same_leaf(&hint->leaf, leaf))
    {
        return local;
    }

    at = ngx_autocert_ari_window_point(hint->start, hint->end, seed);
    return at < local ? at : local;
}


/*
 * Seconds until the next renewalInfo fetch from a Retry-After value
 * (delta-seconds or HTTP-date, RFC 9110 10.2.3), clamped to
 * [NGX_AUTOCERT_ARI_RETRY_MIN, NGX_AUTOCERT_ARI_RETRY_MAX]. NULL, empty or
 * unparsable (including a delta-seconds too large for ngx_int_t) is
 * NGX_AUTOCERT_ARI_RETRY_DEFAULT.
 */
static ngx_inline time_t
ngx_autocert_ari_retry(ngx_str_t *ra, time_t now)
{
    time_t     d, when;
    ngx_int_t  secs;

    if (ra == NULL || ra->len == 0) {
        return NGX_AUTOCERT_ARI_RETRY_DEFAULT;
    }

    secs = ngx_atoi(ra->data, ra->len);
    if (secs != NGX_ERROR) {
        d = secs > NGX_AUTOCERT_ARI_RETRY_MAX ? NGX_AUTOCERT_ARI_RETRY_MAX
                                              : (time_t) secs;

    } else {
        when = ngx_parse_http_time(ra->data, ra->len);
        if (when == NGX_ERROR) {
            return NGX_AUTOCERT_ARI_RETRY_DEFAULT;
        }
        d = when > now ? when - now : 0;
    }

    if (d < NGX_AUTOCERT_ARI_RETRY_MIN) {
        d = NGX_AUTOCERT_ARI_RETRY_MIN;
    }
    if (d > NGX_AUTOCERT_ARI_RETRY_MAX) {
        d = NGX_AUTOCERT_ARI_RETRY_MAX;
    }

    return d;
}


#endif /* NGX_AUTOCERT_ARI_H_INCLUDED */
