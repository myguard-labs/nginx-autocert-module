/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Prometheus text exposition (format 0.0.4) writer for autocert_metrics.
 * Header-only and free of HTTP types so ci/tests/unit/test_metrics.c can
 * drive it with nothing but ngx_string.o.
 *
 * The writer runs twice over the same data: first with out->pos == NULL,
 * which only adds up out->len, then into a buffer of exactly that size. The
 * handler therefore allocates once and never copies the body again. A write
 * that would pass out->end is dropped whole and sets out->overflow; with the
 * measured size that cannot happen, and the handler fails the request if it
 * ever does instead of serving a torn line.
 *
 * Label values are escaped per the exposition format: backslash, double
 * quote and line feed take a backslash escape. Every other control byte and
 * every byte >= 0x80 becomes '?', so the output is always 7-bit ASCII and a
 * strict parser can never reject it for invalid UTF-8. autocert names are
 * DNS names (punycode) or IP literals, so the replacement only ever touches a
 * name that could not have been issued anyway.
 */

#ifndef _NGX_AUTOCERT_METRICS_FMT_H_INCLUDED_
#define _NGX_AUTOCERT_METRICS_FMT_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>


typedef struct {
    u_char      *pos;       /* NULL: measure only */
    u_char      *end;
    size_t       len;       /* bytes produced (or measured) so far */
    ngx_uint_t   overflow;  /* a write was dropped for lack of room */
} ngx_autocert_metrics_out_t;

typedef struct {
    const char  *name;      /* label name, a fixed identifier */
    ngx_str_t    value;     /* raw label value, escaped on output */
} ngx_autocert_metrics_label_t;


/* Escaped length of a label value. */
static ngx_inline size_t
ngx_autocert_metrics_escape_len(const u_char *s, size_t len)
{
    size_t  i, n;

    n = len;
    for (i = 0; i < len; i++) {
        if (s[i] == '\\' || s[i] == '"' || s[i] == '\n') {
            n++;
        }
    }

    return n;
}


/* Write the escaped label value; dst must hold escape_len() bytes. */
static ngx_inline u_char *
ngx_autocert_metrics_escape(u_char *dst, const u_char *s, size_t len)
{
    size_t  i;
    u_char  c;

    for (i = 0; i < len; i++) {
        c = s[i];

        switch (c) {
        case '\\':
            *dst++ = '\\';
            *dst++ = '\\';
            break;
        case '"':
            *dst++ = '\\';
            *dst++ = '"';
            break;
        case '\n':
            *dst++ = '\\';
            *dst++ = 'n';
            break;
        default:
            *dst++ = (u_char) ((c < 0x20 || c >= 0x7f) ? '?' : c);
        }
    }

    return dst;
}


/* Length of one sample line: name{l="v",...} value\n */
static ngx_inline size_t
ngx_autocert_metrics_sample_len(const char *name,
    const ngx_autocert_metrics_label_t *labels, ngx_uint_t nlabels,
    size_t value_len)
{
    size_t      n;
    ngx_uint_t  i;

    n = ngx_strlen(name) + 1 + value_len + 1;     /* name ' ' value '\n' */

    if (nlabels != 0) {
        n += 2;                                   /* { } */
        for (i = 0; i < nlabels; i++) {
            n += ngx_strlen(labels[i].name) + 3   /* =" " */
                 + ngx_autocert_metrics_escape_len(labels[i].value.data,
                                                   labels[i].value.len);
        }
        n += nlabels - 1;                         /* commas */
    }

    return n;
}


/* Account for n bytes; returns where to write them, or NULL to skip. */
static ngx_inline u_char *
ngx_autocert_metrics_reserve(ngx_autocert_metrics_out_t *out, size_t n)
{
    u_char  *p;

    if (out->overflow) {
        return NULL;
    }

    if (out->pos == NULL) {
        out->len += n;
        return NULL;
    }

    if ((size_t) (out->end - out->pos) < n) {
        out->overflow = 1;
        return NULL;
    }

    p = out->pos;
    out->pos += n;
    out->len += n;

    return p;
}


/* "# HELP <name> <help>\n# TYPE <name> <type>\n" */
static ngx_inline void
ngx_autocert_metrics_family(ngx_autocert_metrics_out_t *out,
    const char *name, const char *type, const char *help)
{
    size_t   nl, hl, tl;
    u_char  *p;

    nl = ngx_strlen(name);
    hl = ngx_strlen(help);
    tl = ngx_strlen(type);

    p = ngx_autocert_metrics_reserve(out,
                                     sizeof("# HELP  \n") - 1 + nl + hl
                                     + sizeof("# TYPE  \n") - 1 + nl + tl);
    if (p == NULL) {
        return;
    }

    p = ngx_cpymem(p, "# HELP ", sizeof("# HELP ") - 1);
    p = ngx_cpymem(p, name, nl);
    *p++ = ' ';
    p = ngx_cpymem(p, help, hl);
    *p++ = '\n';
    p = ngx_cpymem(p, "# TYPE ", sizeof("# TYPE ") - 1);
    p = ngx_cpymem(p, name, nl);
    *p++ = ' ';
    p = ngx_cpymem(p, type, tl);
    *p++ = '\n';
}


/* One sample line with an integer value (timestamps, counts, flags). */
static ngx_inline void
ngx_autocert_metrics_sample(ngx_autocert_metrics_out_t *out,
    const char *name, const ngx_autocert_metrics_label_t *labels,
    ngx_uint_t nlabels, int64_t value)
{
    size_t      vl, ll;
    u_char     *p;
    ngx_uint_t  i;
    u_char      num[NGX_INT64_LEN + 1];

    vl = (size_t) (ngx_sprintf(num, "%L", value) - num);

    p = ngx_autocert_metrics_reserve(out,
            ngx_autocert_metrics_sample_len(name, labels, nlabels, vl));
    if (p == NULL) {
        return;
    }

    p = ngx_cpymem(p, name, ngx_strlen(name));

    if (nlabels != 0) {
        *p++ = '{';
        for (i = 0; i < nlabels; i++) {
            if (i != 0) {
                *p++ = ',';
            }
            ll = ngx_strlen(labels[i].name);
            p = ngx_cpymem(p, labels[i].name, ll);
            *p++ = '=';
            *p++ = '"';
            p = ngx_autocert_metrics_escape(p, labels[i].value.data,
                                            labels[i].value.len);
            *p++ = '"';
        }
        *p++ = '}';
    }

    *p++ = ' ';
    p = ngx_cpymem(p, num, vl);
    *p = '\n';
}


/*
 * The snapshot the handler collects and the renderer turns into exposition
 * text. Strings point at worker memory owned by the caller (config, request
 * pool); nothing here references shared memory, so rendering takes no lock.
 */

#define NGX_AUTOCERT_METRICS_CERT_VALID    0
#define NGX_AUTOCERT_METRICS_CERT_MISSING  1
#define NGX_AUTOCERT_METRICS_CERT_INVALID  2
#define NGX_AUTOCERT_METRICS_CERT_ERROR    3

#define NGX_AUTOCERT_METRICS_PQ_VALID      0
#define NGX_AUTOCERT_METRICS_PQ_UNUSABLE   1
#define NGX_AUTOCERT_METRICS_PQ_ERROR      2

typedef struct {
    ngx_str_t    name;
    ngx_str_t    key_type;     /* "p384", "rsa2048", ... */
    ngx_uint_t   runtime;      /* learned at runtime, not from server_name */
    ngx_uint_t   status;       /* NGX_AUTOCERT_METRICS_CERT_* */
    time_t       not_after;    /* meaningful only when status is VALID */
} ngx_autocert_metrics_cert_t;

typedef struct {
    ngx_str_t    name;
    ngx_uint_t   status;       /* NGX_AUTOCERT_METRICS_PQ_* */
    time_t       not_after;    /* meaningful only when status is VALID */
} ngx_autocert_metrics_pq_t;

typedef struct {
    ngx_str_t    name;
    ngx_uint_t   state;        /* ngx_autocert_request_state_e value */
    ngx_uint_t   fail_count;
    ngx_uint_t   available;    /* a stored certificate is being served */
    time_t       last_attempt; /* <= 0: never, or a driver claim in flight */
    time_t       next_eligible;
} ngx_autocert_metrics_rt_t;

typedef struct {
    time_t                        renew_before;
    ngx_uint_t                    omitted;     /* entries dropped by the cap */
    ngx_uint_t                    rt_active;   /* registry has a live owner */

    ngx_autocert_metrics_cert_t  *certs;
    ngx_uint_t                    ncerts;
    ngx_autocert_metrics_pq_t    *pq;
    ngx_uint_t                    npq;
    ngx_autocert_metrics_rt_t    *rt;
    ngx_uint_t                    nrt;
} ngx_autocert_metrics_snapshot_t;


/* Registry states as label values. Index = ngx_autocert_request_state_e;
 * 0 (UNKNOWN) is never stored, so it is not listed by the state counts. */
#define NGX_AUTOCERT_METRICS_RT_STATES  6

static ngx_inline ngx_str_t
ngx_autocert_metrics_rt_state_name(ngx_uint_t state)
{
    static const char  *names[NGX_AUTOCERT_METRICS_RT_STATES] = {
        "unknown", "requested", "pending", "issued", "failed", "denied"
    };
    ngx_str_t  s;

    if (state >= NGX_AUTOCERT_METRICS_RT_STATES) {
        state = 0;
    }

    s.data = (u_char *) names[state];
    s.len = ngx_strlen(names[state]);

    return s;
}


static ngx_inline ngx_str_t
ngx_autocert_metrics_cert_status_name(ngx_uint_t status)
{
    ngx_str_t  s;

    switch (status) {
    case NGX_AUTOCERT_METRICS_CERT_VALID:
        ngx_str_set(&s, "valid");
        break;
    case NGX_AUTOCERT_METRICS_CERT_MISSING:
        ngx_str_set(&s, "missing");
        break;
    case NGX_AUTOCERT_METRICS_CERT_INVALID:
        ngx_str_set(&s, "invalid");
        break;
    default:
        ngx_str_set(&s, "error");
    }

    return s;
}


static ngx_inline ngx_str_t
ngx_autocert_metrics_pq_status_name(ngx_uint_t status)
{
    ngx_str_t  s;

    switch (status) {
    case NGX_AUTOCERT_METRICS_PQ_VALID:
        ngx_str_set(&s, "valid");
        break;
    case NGX_AUTOCERT_METRICS_PQ_UNUSABLE:
        ngx_str_set(&s, "unusable");
        break;
    default:
        ngx_str_set(&s, "error");
    }

    return s;
}


/*
 * Render a snapshot. Two families are always present, so the body is never
 * empty; any other family is written only when it has a sample, which keeps
 * every family in the output non-empty for strict parsers.
 */
static ngx_inline void
ngx_autocert_metrics_render(ngx_autocert_metrics_out_t *out,
    const ngx_autocert_metrics_snapshot_t *s)
{
    ngx_uint_t                     i, n, st;
    ngx_uint_t                     counts[NGX_AUTOCERT_METRICS_RT_STATES];
    ngx_autocert_metrics_label_t   l[4];

    ngx_autocert_metrics_family(out, "autocert_metrics_names_omitted", "gauge",
        "Names left out of this response by the per-response cap.");
    ngx_autocert_metrics_sample(out, "autocert_metrics_names_omitted",
                                NULL, 0, (int64_t) s->omitted);

    ngx_autocert_metrics_family(out, "autocert_renew_before_seconds", "gauge",
        "Configured autocert_renew_before: renewal starts at most this long "
        "before notAfter, or a third of the certificate lifetime if less.");
    ngx_autocert_metrics_sample(out, "autocert_renew_before_seconds",
                                NULL, 0, (int64_t) s->renew_before);

    /* Certificate slot status: one sample per name and key type. */
    if (s->ncerts != 0) {
        ngx_autocert_metrics_family(out, "autocert_certificate_status",
            "gauge", "Stored certificate state per name and key type "
            "(valid, missing, invalid, error); the sample is always 1.");

        for (i = 0; i < s->ncerts; i++) {
            l[0].name = "name";
            l[0].value = s->certs[i].name;
            l[1].name = "key_type";
            l[1].value = s->certs[i].key_type;
            l[2].name = "source";
            if (s->certs[i].runtime) {
                ngx_str_set(&l[2].value, "runtime");
            } else {
                ngx_str_set(&l[2].value, "config");
            }
            l[3].name = "status";
            l[3].value = ngx_autocert_metrics_cert_status_name(
                             s->certs[i].status);
            ngx_autocert_metrics_sample(out, "autocert_certificate_status",
                                        l, 4, 1);
        }
    }

    for (n = 0, i = 0; i < s->ncerts; i++) {
        if (s->certs[i].status == NGX_AUTOCERT_METRICS_CERT_VALID) {
            n++;
        }
    }

    if (n != 0) {
        ngx_autocert_metrics_family(out,
            "autocert_certificate_expiry_timestamp_seconds", "gauge",
            "notAfter of the stored leaf certificate, Unix seconds.");

        for (i = 0; i < s->ncerts; i++) {
            if (s->certs[i].status != NGX_AUTOCERT_METRICS_CERT_VALID) {
                continue;
            }
            l[0].name = "name";
            l[0].value = s->certs[i].name;
            l[1].name = "key_type";
            l[1].value = s->certs[i].key_type;
            ngx_autocert_metrics_sample(out,
                "autocert_certificate_expiry_timestamp_seconds", l, 2,
                (int64_t) s->certs[i].not_after);
        }
    }

    /* PQ standalone (ML-DSA-65) snapshot slot. */
    if (s->npq != 0) {
        ngx_autocert_metrics_family(out, "autocert_pq_certificate_status",
            "gauge", "Stored ML-DSA-65 standalone snapshot state per name "
            "(valid, unusable, error); the sample is always 1.");

        for (i = 0; i < s->npq; i++) {
            l[0].name = "name";
            l[0].value = s->pq[i].name;
            l[1].name = "status";
            l[1].value = ngx_autocert_metrics_pq_status_name(s->pq[i].status);
            ngx_autocert_metrics_sample(out, "autocert_pq_certificate_status",
                                        l, 2, 1);
        }
    }

    for (n = 0, i = 0; i < s->npq; i++) {
        if (s->pq[i].status == NGX_AUTOCERT_METRICS_PQ_VALID) {
            n++;
        }
    }

    if (n != 0) {
        ngx_autocert_metrics_family(out,
            "autocert_pq_certificate_expiry_timestamp_seconds", "gauge",
            "notAfter of the stored ML-DSA-65 snapshot, Unix seconds.");

        for (i = 0; i < s->npq; i++) {
            if (s->pq[i].status != NGX_AUTOCERT_METRICS_PQ_VALID) {
                continue;
            }
            l[0].name = "name";
            l[0].value = s->pq[i].name;
            ngx_autocert_metrics_sample(out,
                "autocert_pq_certificate_expiry_timestamp_seconds", l, 1,
                (int64_t) s->pq[i].not_after);
        }
    }

    /* Runtime request registry. */
    if (!s->rt_active) {
        return;
    }

    ngx_memzero(counts, sizeof(counts));
    for (i = 0; i < s->nrt; i++) {
        st = s->rt[i].state;
        counts[st < NGX_AUTOCERT_METRICS_RT_STATES ? st : 0]++;
    }

    ngx_autocert_metrics_family(out, "autocert_runtime_requests", "gauge",
        "Runtime certificate requests in the shared registry, by state.");

    for (st = 1; st < NGX_AUTOCERT_METRICS_RT_STATES; st++) {
        l[0].name = "state";
        l[0].value = ngx_autocert_metrics_rt_state_name(st);
        ngx_autocert_metrics_sample(out, "autocert_runtime_requests", l, 1,
                                    (int64_t) counts[st]);
    }

    if (s->nrt == 0) {
        return;
    }

    ngx_autocert_metrics_family(out, "autocert_runtime_request_state",
        "gauge", "Registry state per runtime name; the sample is always 1.");

    for (i = 0; i < s->nrt; i++) {
        l[0].name = "name";
        l[0].value = s->rt[i].name;
        l[1].name = "state";
        l[1].value = ngx_autocert_metrics_rt_state_name(s->rt[i].state);
        ngx_autocert_metrics_sample(out, "autocert_runtime_request_state",
                                    l, 2, 1);
    }

    ngx_autocert_metrics_family(out, "autocert_runtime_request_failures",
        "gauge", "Consecutive failed orders per runtime name since its last "
        "issuance.");

    for (i = 0; i < s->nrt; i++) {
        l[0].name = "name";
        l[0].value = s->rt[i].name;
        ngx_autocert_metrics_sample(out, "autocert_runtime_request_failures",
                                    l, 1, (int64_t) s->rt[i].fail_count);
    }

    for (n = 0, i = 0; i < s->nrt; i++) {
        if (s->rt[i].last_attempt > 0) {
            n++;
        }
    }

    if (n != 0) {
        ngx_autocert_metrics_family(out,
            "autocert_runtime_request_last_attempt_timestamp_seconds",
            "gauge", "Last driver state change for a runtime name, Unix "
            "seconds.");

        for (i = 0; i < s->nrt; i++) {
            if (s->rt[i].last_attempt <= 0) {
                continue;
            }
            l[0].name = "name";
            l[0].value = s->rt[i].name;
            ngx_autocert_metrics_sample(out,
                "autocert_runtime_request_last_attempt_timestamp_seconds",
                l, 1, (int64_t) s->rt[i].last_attempt);
        }
    }

    for (n = 0, i = 0; i < s->nrt; i++) {
        if (s->rt[i].next_eligible > 0) {
            n++;
        }
    }

    if (n != 0) {
        ngx_autocert_metrics_family(out,
            "autocert_runtime_request_next_eligible_timestamp_seconds",
            "gauge", "Earliest retry time after a failed runtime order, Unix "
            "seconds.");

        for (i = 0; i < s->nrt; i++) {
            if (s->rt[i].next_eligible <= 0) {
                continue;
            }
            l[0].name = "name";
            l[0].value = s->rt[i].name;
            ngx_autocert_metrics_sample(out,
                "autocert_runtime_request_next_eligible_timestamp_seconds",
                l, 1, (int64_t) s->rt[i].next_eligible);
        }
    }
}


#endif /* _NGX_AUTOCERT_METRICS_FMT_H_INCLUDED_ */
