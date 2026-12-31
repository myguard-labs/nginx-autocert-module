/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Prometheus text exposition (format 0.0.4) writer for autocert_metrics.
 * Header-only and free of HTTP types so ci/tests/unit/test_metrics.c can
 * drive it with nothing but ngx_string.o. Also holds the shared order table
 * (below), the only part that touches shared memory.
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

#include "ngx_autocert_pqc_status.h"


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


/* A label value from a fixed name list. */
static ngx_inline ngx_str_t
ngx_autocert_metrics_str(const char *s)
{
    ngx_str_t  v;

    v.data = (u_char *) s;
    v.len = ngx_strlen(s);

    return v;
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

/* What the ACME driver recorded for one name and key type, copied out of the
 * order table. known == 0: no table entry, so no series. */
typedef struct {
    ngx_uint_t   known;
    uint64_t     success;
    uint64_t     failure;
    uint64_t     declined;     /* PQ only: CA does not offer the profile */
    time_t       last_order;   /* 0: no order finished yet */
    time_t       ari_start;    /* PQ only; 0/0: no accepted window */
    time_t       ari_end;
    time_t       ari_nb;       /* validity of the leaf the window is for */
    time_t       ari_na;
    uint64_t     ari_id;       /* hash of its RFC 9773 CertID; 0: none */
} ngx_autocert_metrics_order_t;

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
    time_t       renew_at;     /* meaningful only when status is VALID */
    ngx_autocert_metrics_order_t  order;
} ngx_autocert_metrics_cert_t;

typedef struct {
    ngx_str_t    name;
    ngx_uint_t   status;       /* NGX_AUTOCERT_METRICS_PQ_* */
    time_t       not_before;   /* meaningful only when status is VALID */
    time_t       not_after;    /* meaningful only when status is VALID */
    uint64_t     certid;       /* hash of the stored leaf's CertID; 0: none */
    ngx_autocert_metrics_order_t  order;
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

    /* Server blocks by mode and key exchange status, CA groups by what they
     * order. */
    ngx_uint_t                    pqc_servers[NGX_AUTOCERT_PQC_NMODES]
                                             [NGX_AUTOCERT_PQC_NREASONS];
    ngx_uint_t                    pqc_ca[NGX_AUTOCERT_PQC_NCA];
    ngx_uint_t                    hs_active;   /* handshakes are counted */
    uint64_t                      hs[NGX_AUTOCERT_HS_NGROUPS]
                                    [NGX_AUTOCERT_HS_NAUTHS];
    ngx_uint_t                    hs_certs_active;
    uint64_t                      hs_certs[NGX_AUTOCERT_HS_NCERTS];
} ngx_autocert_metrics_snapshot_t;


/*
 * Whether the recorded renewal window is for the snapshot this scrape read. A
 * replaced, removed or damaged snapshot, by the driver or by anyone else, hides
 * the window without a further table write.
 */
static ngx_inline ngx_uint_t
ngx_autocert_metrics_pq_window_current(const ngx_autocert_metrics_pq_t *pq)
{
    return pq->order.known && pq->order.ari_end != 0
           && pq->status == NGX_AUTOCERT_METRICS_PQ_VALID
           && pq->order.ari_nb == pq->not_before
           && pq->order.ari_na == pq->not_after
           && pq->order.ari_id != 0 && pq->order.ari_id == pq->certid;
}


/* FNV-1a of a CertID, to tell one leaf from another; never 0, which stands
 * for no CertID. */
static ngx_inline uint64_t
ngx_autocert_metrics_certid_hash(const ngx_str_t *certid)
{
    size_t    i;
    uint64_t  h = 14695981039346656037ULL;

    for (i = 0; i < certid->len; i++) {
        h = (h ^ certid->data[i]) * 1099511628211ULL;
    }

    return h != 0 ? h : 1;
}


/*
 * The order table: per configured name and key type, how its ACME orders
 * ended. The driver runs on one worker and any worker answers a scrape, so
 * the table lives in its own shared zone and is inherited across reloads.
 *
 * Only the driver changes it: sync() when it starts on a configuration, then
 * one record() per finished order and one window() per renewalInfo answer. An
 * entry exists for exactly the names of the last synced configuration, which
 * bounds the table and drops the counters of removed names. record() and
 * window() never create an entry, so a retiring worker that finishes an order
 * for a removed name changes nothing.
 *
 * Every operation holds the slab mutex for one chain walk at most.
 */

#define NGX_AUTOCERT_METRICS_BUCKETS   1024

/* Longest name kept or shown. DNS names stop at 253 octets and a wildcard
 * adds nothing past that; anything longer cannot have been issued. */
#define NGX_AUTOCERT_METRICS_NAME_MAX  255

/* Table key type of the ML-DSA-65 slot, apart from NGX_HTTP_AUTOCERT_KEY_*. */
#define NGX_AUTOCERT_METRICS_KEY_PQ    0xffff

typedef struct ngx_autocert_metrics_node_s  ngx_autocert_metrics_node_t;

struct ngx_autocert_metrics_node_s {
    ngx_autocert_metrics_node_t   *next;
    ngx_autocert_metrics_order_t   order;
    ngx_uint_t                     generation;
    u_short                        key_type;
    u_short                        len;
    u_char                         name[1];
};

typedef struct {
    ngx_uint_t                     generation;    /* bumped by each sync */
    /* Completed handshakes on managed contexts; added to without the mutex. */
    ngx_atomic_t                   handshakes[NGX_AUTOCERT_HS_NGROUPS]
                                             [NGX_AUTOCERT_HS_NAUTHS];
    ngx_autocert_metrics_node_t   *buckets[NGX_AUTOCERT_METRICS_BUCKETS];
} ngx_autocert_metrics_table_t;


/* Create the table in a new zone; keep the one a reload inherited. */
static ngx_inline ngx_int_t
ngx_autocert_metrics_table_init(ngx_slab_pool_t *shpool)
{
    ngx_autocert_metrics_table_t  *t;

    /* shpool->data, not shm.exists: see ngx_autocert_challenge_init_zone(). */
    if (shpool->data != NULL) {
        return NGX_OK;
    }

    /* A full table is reported once per sync, not once per entry. */
    shpool->log_nomem = 0;

    ngx_shmtx_lock(&shpool->mutex);
    t = ngx_slab_alloc_locked(shpool, sizeof(ngx_autocert_metrics_table_t));
    ngx_shmtx_unlock(&shpool->mutex);

    if (t == NULL) {
        return NGX_ERROR;
    }

    ngx_memzero(t, sizeof(ngx_autocert_metrics_table_t));
    shpool->data = t;

    return NGX_OK;
}


static ngx_inline ngx_uint_t
ngx_autocert_metrics_bucket(const ngx_str_t *name, ngx_uint_t key_type)
{
    size_t    i;
    uint32_t  h;

    h = (uint32_t) key_type;
    for (i = 0; i < name->len; i++) {
        h = h * 31 + name->data[i];
    }

    return h % NGX_AUTOCERT_METRICS_BUCKETS;
}


/* Caller holds the mutex. */
static ngx_inline ngx_autocert_metrics_node_t *
ngx_autocert_metrics_find(ngx_autocert_metrics_table_t *t, ngx_uint_t bucket,
    const ngx_str_t *name, ngx_uint_t key_type)
{
    ngx_autocert_metrics_node_t  *n;

    for (n = t->buckets[bucket]; n != NULL; n = n->next) {
        if (n->key_type == key_type && n->len == name->len
            && ngx_memcmp(n->name, name->data, name->len) == 0)
        {
            return n;
        }
    }

    return NULL;
}


/* Sync, step 1: start a generation. */
static ngx_inline void
ngx_autocert_metrics_sync_begin(ngx_slab_pool_t *shpool)
{
    ngx_autocert_metrics_table_t  *t = shpool->data;

    ngx_shmtx_lock(&shpool->mutex);
    t->generation++;
    ngx_shmtx_unlock(&shpool->mutex);
}


/*
 * Sync, steps 2 and 4: keep the entry of a configured name. With create set, a
 * missing entry is added at zero; NGX_ERROR means the zone is full.
 */
static ngx_inline ngx_int_t
ngx_autocert_metrics_sync_name(ngx_slab_pool_t *shpool, const ngx_str_t *name,
    ngx_uint_t key_type, ngx_uint_t create)
{
    ngx_int_t                      rc = NGX_OK;
    ngx_uint_t                     b;
    ngx_autocert_metrics_node_t   *n;
    ngx_autocert_metrics_table_t  *t = shpool->data;

    if (name->len > NGX_AUTOCERT_METRICS_NAME_MAX) {
        return NGX_OK;                  /* never shown either */
    }

    b = ngx_autocert_metrics_bucket(name, key_type);

    ngx_shmtx_lock(&shpool->mutex);

    n = ngx_autocert_metrics_find(t, b, name, key_type);

    if (n == NULL && create) {
        n = ngx_slab_alloc_locked(shpool,
                                  offsetof(ngx_autocert_metrics_node_t, name)
                                  + name->len);
        if (n == NULL) {
            rc = NGX_ERROR;

        } else {
            ngx_memzero(n, offsetof(ngx_autocert_metrics_node_t, name));
            n->order.known = 1;
            n->key_type = (u_short) key_type;
            n->len = (u_short) name->len;
            ngx_memcpy(n->name, name->data, name->len);
            n->next = t->buckets[b];
            t->buckets[b] = n;
        }
    }

    if (n != NULL) {
        n->generation = t->generation;
        /* The window belongs to the driver that fetched it, not to this one. */
        n->order.ari_start = 0;
        n->order.ari_end = 0;
    }

    ngx_shmtx_unlock(&shpool->mutex);

    return rc;
}


/* Sync, step 3: free the entries no configured name kept. */
static ngx_inline void
ngx_autocert_metrics_sync_sweep(ngx_slab_pool_t *shpool)
{
    ngx_uint_t                      b;
    ngx_autocert_metrics_node_t    *n, **p;
    ngx_autocert_metrics_table_t   *t = shpool->data;

    for (b = 0; b < NGX_AUTOCERT_METRICS_BUCKETS; b++) {
        ngx_shmtx_lock(&shpool->mutex);

        p = &t->buckets[b];
        while ((n = *p) != NULL) {
            if (n->generation == t->generation) {
                p = &n->next;
                continue;
            }
            *p = n->next;
            ngx_slab_free_locked(shpool, n);
        }

        ngx_shmtx_unlock(&shpool->mutex);
    }
}


/* Count one finished order: NGX_OK, NGX_DECLINED, anything else a failure. */
static ngx_inline void
ngx_autocert_metrics_record(ngx_slab_pool_t *shpool, const ngx_str_t *name,
    ngx_uint_t key_type, ngx_int_t rc, time_t now)
{
    ngx_uint_t                    b;
    ngx_autocert_metrics_node_t  *n;

    b = ngx_autocert_metrics_bucket(name, key_type);

    ngx_shmtx_lock(&shpool->mutex);

    n = ngx_autocert_metrics_find(shpool->data, b, name, key_type);
    if (n != NULL) {
        if (rc == NGX_OK) {
            n->order.success++;
        } else if (rc == NGX_DECLINED) {
            n->order.declined++;
        } else {
            n->order.failure++;
        }
        n->order.last_order = now;
    }

    ngx_shmtx_unlock(&shpool->mutex);
}


/* Store the CA's renewal window for a PQ name and the validity and CertID hash
 * of the leaf it was given for; zeros clear it. */
static ngx_inline void
ngx_autocert_metrics_window(ngx_slab_pool_t *shpool, const ngx_str_t *name,
    time_t start, time_t end, time_t not_before, time_t not_after,
    uint64_t certid)
{
    ngx_uint_t                    b;
    ngx_autocert_metrics_node_t  *n;

    b = ngx_autocert_metrics_bucket(name, NGX_AUTOCERT_METRICS_KEY_PQ);

    ngx_shmtx_lock(&shpool->mutex);

    n = ngx_autocert_metrics_find(shpool->data, b, name,
                                  NGX_AUTOCERT_METRICS_KEY_PQ);
    if (n != NULL) {
        n->order.ari_start = start;
        n->order.ari_end = end;
        n->order.ari_nb = not_before;
        n->order.ari_na = not_after;
        n->order.ari_id = certid;
    }

    ngx_shmtx_unlock(&shpool->mutex);
}


/* Copy one entry out; out->known stays 0 without a table or an entry. */
static ngx_inline void
ngx_autocert_metrics_lookup(ngx_slab_pool_t *shpool, const ngx_str_t *name,
    ngx_uint_t key_type, ngx_autocert_metrics_order_t *out)
{
    ngx_uint_t                    b;
    ngx_autocert_metrics_node_t  *n;

    ngx_memzero(out, sizeof(ngx_autocert_metrics_order_t));

    if (shpool == NULL) {
        return;
    }

    b = ngx_autocert_metrics_bucket(name, key_type);

    ngx_shmtx_lock(&shpool->mutex);

    n = ngx_autocert_metrics_find(shpool->data, b, name, key_type);
    if (n != NULL) {
        *out = n->order;
    }

    ngx_shmtx_unlock(&shpool->mutex);
}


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


/* One counter sample of an orders_total family: labels plus result. */
static ngx_inline void
ngx_autocert_metrics_result(ngx_autocert_metrics_out_t *out,
    const char *name, ngx_autocert_metrics_label_t *l, ngx_uint_t nlabels,
    const char *result, uint64_t value)
{
    l[nlabels].name = "result";
    l[nlabels].value.data = (u_char *) result;
    l[nlabels].value.len = ngx_strlen(result);
    ngx_autocert_metrics_sample(out, name, l, nlabels + 1, (int64_t) value);
}


/* Order results of configured names, from the shared order table. */
static ngx_inline void
ngx_autocert_metrics_render_orders(ngx_autocert_metrics_out_t *out,
    const ngx_autocert_metrics_snapshot_t *s)
{
    ngx_uint_t                           i, head;
    const ngx_autocert_metrics_order_t  *o;
    ngx_autocert_metrics_label_t         l[3];

    l[0].name = "name";
    l[1].name = "key_type";

    for (head = 0, i = 0; i < s->ncerts; i++) {
        o = &s->certs[i].order;
        if (!o->known) {
            continue;
        }
        if (!head) {
            head = 1;
            ngx_autocert_metrics_family(out, "autocert_orders_total",
                "counter", "Finished ACME orders per configured name and key "
                "type, by result.");
        }
        l[0].value = s->certs[i].name;
        l[1].value = s->certs[i].key_type;
        ngx_autocert_metrics_result(out, "autocert_orders_total", l, 2,
                                    "success", o->success);
        ngx_autocert_metrics_result(out, "autocert_orders_total", l, 2,
                                    "failure", o->failure);
    }

    for (head = 0, i = 0; i < s->ncerts; i++) {
        o = &s->certs[i].order;
        if (!o->known || o->last_order == 0) {
            continue;
        }
        if (!head) {
            head = 1;
            ngx_autocert_metrics_family(out,
                "autocert_last_order_timestamp_seconds", "gauge",
                "When the last ACME order finished, whatever its result, "
                "Unix seconds.");
        }
        l[0].value = s->certs[i].name;
        l[1].value = s->certs[i].key_type;
        ngx_autocert_metrics_sample(out,
            "autocert_last_order_timestamp_seconds", l, 2,
            (int64_t) o->last_order);
    }

    for (head = 0, i = 0; i < s->npq; i++) {
        o = &s->pq[i].order;
        if (!o->known) {
            continue;
        }
        if (!head) {
            head = 1;
            ngx_autocert_metrics_family(out, "autocert_pq_orders_total",
                "counter", "Finished ML-DSA-65 ACME orders per name, by "
                "result; declined: the CA does not offer the profile.");
        }
        l[0].value = s->pq[i].name;
        ngx_autocert_metrics_result(out, "autocert_pq_orders_total", l, 1,
                                    "success", o->success);
        ngx_autocert_metrics_result(out, "autocert_pq_orders_total", l, 1,
                                    "failure", o->failure);
        ngx_autocert_metrics_result(out, "autocert_pq_orders_total", l, 1,
                                    "declined", o->declined);
    }

    for (head = 0, i = 0; i < s->npq; i++) {
        o = &s->pq[i].order;
        if (!o->known || o->last_order == 0) {
            continue;
        }
        if (!head) {
            head = 1;
            ngx_autocert_metrics_family(out,
                "autocert_pq_last_order_timestamp_seconds", "gauge",
                "When the last ML-DSA-65 order finished, whatever its "
                "result, Unix seconds.");
        }
        l[0].value = s->pq[i].name;
        ngx_autocert_metrics_sample(out,
            "autocert_pq_last_order_timestamp_seconds", l, 1,
            (int64_t) o->last_order);
    }

    for (head = 0, i = 0; i < s->npq; i++) {
        if (!ngx_autocert_metrics_pq_window_current(&s->pq[i])) {
            continue;
        }
        o = &s->pq[i].order;
        if (!head) {
            head = 1;
            ngx_autocert_metrics_family(out,
                "autocert_pq_renewal_window_start_timestamp_seconds", "gauge",
                "Start of the CA's suggested ML-DSA-65 renewal window (RFC "
                "9773), Unix seconds.");
        }
        l[0].value = s->pq[i].name;
        ngx_autocert_metrics_sample(out,
            "autocert_pq_renewal_window_start_timestamp_seconds", l, 1,
            (int64_t) o->ari_start);
    }

    for (head = 0, i = 0; i < s->npq; i++) {
        if (!ngx_autocert_metrics_pq_window_current(&s->pq[i])) {
            continue;
        }
        o = &s->pq[i].order;
        if (!head) {
            head = 1;
            ngx_autocert_metrics_family(out,
                "autocert_pq_renewal_window_end_timestamp_seconds", "gauge",
                "End of the CA's suggested ML-DSA-65 renewal window (RFC "
                "9773), Unix seconds.");
        }
        l[0].value = s->pq[i].name;
        ngx_autocert_metrics_sample(out,
            "autocert_pq_renewal_window_end_timestamp_seconds", l, 1,
            (int64_t) o->ari_end);
    }
}


/*
 * Render a snapshot. Two families are always present, so the body is never
 * empty; any other family is written only when it has a sample, which keeps
 * every family in the output non-empty for strict parsers.
 */
/* The post-quantum families: configured policy, CA groups, handshakes. */
static ngx_inline void
ngx_autocert_metrics_render_pqc(ngx_autocert_metrics_out_t *out,
    const ngx_autocert_metrics_snapshot_t *s)
{
    ngx_uint_t                     i, j, seen;
    ngx_autocert_metrics_label_t   l[2];

    for (seen = 0, i = 0; i < NGX_AUTOCERT_PQC_NMODES; i++) {
        for (j = 0; j < NGX_AUTOCERT_PQC_NREASONS; j++) {
            if (s->pqc_servers[i][j] == 0) {
                continue;
            }

            if (!seen) {
                seen = 1;
                ngx_autocert_metrics_family(out, "autocert_pqc_servers",
                    "gauge", "Managed HTTPS server blocks by autocert_pqc "
                    "mode and configured key exchange status.");
            }

            l[0].name = "mode";
            l[0].value = ngx_autocert_metrics_str(
                             ngx_autocert_pqc_mode_name(i));
            l[1].name = "key_exchange";
            l[1].value = ngx_autocert_metrics_str(
                             ngx_autocert_pqc_reason_name(j));
            ngx_autocert_metrics_sample(out, "autocert_pqc_servers", l, 2,
                                        (int64_t) s->pqc_servers[i][j]);
        }
    }

    for (seen = 0, i = 0; i < NGX_AUTOCERT_PQC_NCA; i++) {
        if (s->pqc_ca[i] == 0) {
            continue;
        }

        if (!seen) {
            seen = 1;
            ngx_autocert_metrics_family(out, "autocert_pqc_ca_groups",
                "gauge", "CA groups by post-quantum order status.");
        }

        l[0].name = "certificates";
        l[0].value = ngx_autocert_metrics_str(ngx_autocert_pqc_ca_name(i));
        ngx_autocert_metrics_sample(out, "autocert_pqc_ca_groups", l, 1,
                                    (int64_t) s->pqc_ca[i]);
    }

    if (!s->hs_active) {
        return;
    }

    ngx_autocert_metrics_family(out, "autocert_tls_handshakes_total",
        "counter", "Completed TLS handshakes on managed servers, by "
        "negotiated group class and server authentication.");

    for (i = 0; i < NGX_AUTOCERT_HS_NGROUPS; i++) {
        for (j = 0; j < NGX_AUTOCERT_HS_NAUTHS; j++) {
            l[0].name = "group";
            l[0].value = ngx_autocert_metrics_str(
                             ngx_autocert_hs_group_name(i));
            l[1].name = "authentication";
            l[1].value = ngx_autocert_metrics_str(
                             ngx_autocert_hs_auth_name(j));
            ngx_autocert_metrics_sample(out, "autocert_tls_handshakes_total",
                                        l, 2, (int64_t) s->hs[i][j]);
        }
    }

    if (s->hs_certs_active) {
        static const char *variants[NGX_AUTOCERT_HS_NCERTS] = {
            "unknown", "none", "classical", "standalone",
            "alternate-1", "alternate-2"
        };

        static const char family[] = "autocert_tls_certificate_variants_total";

        ngx_autocert_metrics_family(out, family, "counter",
            "Completed TLS handshakes by served certificate variant.");
        l[0].name = "variant";
        for (i = 0; i < NGX_AUTOCERT_HS_NCERTS; i++) {
            l[0].value = ngx_autocert_metrics_str(variants[i]);
            ngx_autocert_metrics_sample(out, family, l, 1,
                (int64_t) s->hs_certs[i]);
        }
    }
}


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

        ngx_autocert_metrics_family(out,
            "autocert_certificate_renewal_timestamp_seconds", "gauge",
            "Unix seconds from which renewal of the stored leaf certificate is "
            "due. The next renewal sweep, up to 12 hours later, starts the "
            "order. A retry backoff after a failed order can delay it.");

        for (i = 0; i < s->ncerts; i++) {
            if (s->certs[i].status != NGX_AUTOCERT_METRICS_CERT_VALID) {
                continue;
            }
            l[0].name = "name";
            l[0].value = s->certs[i].name;
            l[1].name = "key_type";
            l[1].value = s->certs[i].key_type;
            ngx_autocert_metrics_sample(out,
                "autocert_certificate_renewal_timestamp_seconds", l, 2,
                (int64_t) s->certs[i].renew_at);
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

    ngx_autocert_metrics_render_orders(out, s);
    ngx_autocert_metrics_render_pqc(out, s);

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
