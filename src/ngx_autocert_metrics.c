/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * autocert_metrics content handler and the order table the ACME driver fills
 * for it. Any worker can answer a scrape: every value comes from state that
 * worker can read itself.
 *
 *   - stored certificates: the leaf notAfter of each configured name and key
 *     type (and of each issued runtime name), read from the store with the
 *     same reader and path layout the renewal scheduler uses;
 *   - ML-DSA snapshots: the header validity of each name in a CA group
 *     with autocert_pqc_profile, through serve.c's strict header parser;
 *   - the runtime request registry: copied out of the shared zone under its
 *     slab mutex, which is held only for the copy;
 *   - order results and ARI windows: looked up per configured name in the
 *     order table (ngx_autocert_metrics_fmt.h), one short lock per lookup.
 *
 * Nothing on the handshake path changes; the driver writes one table entry
 * when an order ends or a renewal window changes. A scrape costs one small
 * file read per name and key type, so the work is capped at
 * NGX_AUTOCERT_METRICS_ENTRIES_MAX entries; entries beyond it are counted in
 * autocert_metrics_names_omitted instead of being emitted. The private keys
 * are never opened.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "ngx_http_autocert_conf.h"
#include "ngx_http_autocert_crypto.h"
#include "ngx_autocert_requests.h"
#include "ngx_autocert_pqdue.h"
#include "ngx_autocert_ratecap.h"
#include "ngx_autocert_serve.h"
#include "ngx_autocert_metrics.h"
#include "ngx_autocert_metrics_fmt.h"

/* SSL_group_to_name() is OpenSSL 3.0. */
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)                                    \
    && !defined(LIBRESSL_VERSION_NUMBER) && !defined(OPENSSL_IS_BORINGSSL)
#define NGX_AUTOCERT_HAVE_HANDSHAKE_STATUS  1
#else
#define NGX_AUTOCERT_HAVE_HANDSHAKE_STATUS  0
#endif


/* Certificate plus PQ entries per response. Bounds both the store reads one
 * scrape performs and, with the name length cap, the response size. */
#define NGX_AUTOCERT_METRICS_ENTRIES_MAX  2048


static ngx_int_t ngx_http_autocert_metrics_handler(ngx_http_request_t *r);


ngx_int_t
ngx_autocert_metrics_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    (void) data;        /* the table is found through shpool->data */

    return ngx_autocert_metrics_table_init(
               (ngx_slab_pool_t *) shm_zone->shm.addr);
}


/* The order table's pool, or NULL when this configuration has none. */
static ngx_slab_pool_t *
ngx_autocert_metrics_pool(ngx_http_autocert_main_conf_t *amcf)
{
    ngx_slab_pool_t  *shpool;

    if (amcf == NULL || amcf->metrics_zone == NULL
        || amcf->metrics_zone->shm.addr == NULL)
    {
        return NULL;
    }

    shpool = (ngx_slab_pool_t *) amcf->metrics_zone->shm.addr;

    return shpool->data != NULL ? shpool : NULL;
}


static ngx_http_autocert_main_conf_t *
ngx_autocert_metrics_main_conf(ngx_cycle_t *cycle)
{
    return ngx_http_cycle_get_module_main_conf(cycle,
                                               ngx_http_autocert_module);
}


/* Enabled key types: the list, or the single default. */
static ngx_uint_t *
ngx_autocert_metrics_key_types(ngx_http_autocert_main_conf_t *amcf,
    ngx_uint_t *n)
{
    if (amcf->key_types != NULL && amcf->key_types->nelts != 0) {
        *n = amcf->key_types->nelts;
        return amcf->key_types->elts;
    }

    *n = 1;
    return &amcf->key_type;
}


/* One pass over every configured (name, key type) and PQ name. */
static ngx_int_t
ngx_autocert_metrics_sync_pass(ngx_http_autocert_main_conf_t *amcf,
    ngx_slab_pool_t *shpool, ngx_uint_t create)
{
    ngx_str_t                *names;
    ngx_int_t                 rc;
    ngx_uint_t                i, j, k, nkt, *kts;
    ngx_autocert_ca_entry_t  *ca;

    /* A full zone does not end the pass: a shorter name may still fit. */
    rc = NGX_OK;

    kts = ngx_autocert_metrics_key_types(amcf, &nkt);

    if (amcf->names != NULL) {
        names = amcf->names->elts;
        for (i = 0; i < amcf->names->nelts; i++) {
            for (k = 0; k < nkt; k++) {
                if (ngx_autocert_metrics_sync_name(shpool, &names[i], kts[k],
                                                   create) != NGX_OK)
                {
                    rc = NGX_ERROR;
                }
            }
        }
    }

    if (amcf->ca_list == NULL) {
        return rc;
    }

    ca = amcf->ca_list->elts;

    for (i = 0; i < amcf->ca_list->nelts; i++) {
        if (ca[i].pqc_profile.len == 0 || ca[i].names == NULL) {
            continue;
        }

        names = ca[i].names->elts;
        for (j = 0; j < ca[i].names->nelts; j++) {
            if (ngx_autocert_metrics_sync_name(shpool, &names[j],
                                               NGX_AUTOCERT_METRICS_KEY_PQ,
                                               create) != NGX_OK)
            {
                rc = NGX_ERROR;
            }
        }
    }

    return rc;
}


/*
 * Run by the driver, not by the zone's init callback: init runs before a
 * reload is certain to succeed, and dropping entries there would lose the
 * counters of a configuration that stays live.
 */
void
ngx_autocert_metrics_sync(ngx_cycle_t *cycle)
{
    ngx_slab_pool_t                *shpool;
    ngx_http_autocert_main_conf_t  *amcf;

    amcf = ngx_autocert_metrics_main_conf(cycle);
    shpool = ngx_autocert_metrics_pool(amcf);
    if (shpool == NULL) {
        return;
    }

    ngx_autocert_metrics_sync_begin(shpool);
    (void) ngx_autocert_metrics_sync_pass(amcf, shpool, 0);
    ngx_autocert_metrics_sync_sweep(shpool);

    if (ngx_autocert_metrics_sync_pass(amcf, shpool, 1) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                      "autocert: metrics zone \"" NGX_AUTOCERT_METRICS_ZONE
                      "\" is full; some names have no order metrics");
    }
}


void
ngx_autocert_metrics_order_done(ngx_cycle_t *cycle, ngx_str_t *name,
    ngx_uint_t key_type, ngx_int_t rc)
{
    ngx_slab_pool_t  *shpool;

    shpool = ngx_autocert_metrics_pool(ngx_autocert_metrics_main_conf(cycle));
    if (shpool != NULL) {
        ngx_autocert_metrics_record(shpool, name, key_type,
                                    rc == NGX_OK ? NGX_OK : NGX_ERROR,
                                    ngx_time());
    }
}


void
ngx_autocert_metrics_pq_order_done(ngx_cycle_t *cycle, ngx_str_t *name,
    ngx_int_t rc)
{
    ngx_slab_pool_t  *shpool;

    shpool = ngx_autocert_metrics_pool(ngx_autocert_metrics_main_conf(cycle));
    if (shpool != NULL) {
        ngx_autocert_metrics_record(shpool, name, NGX_AUTOCERT_METRICS_KEY_PQ,
                                    rc, ngx_time());
    }
}


void
ngx_autocert_metrics_pq_window(ngx_cycle_t *cycle, ngx_str_t *name,
    time_t start, time_t end, time_t not_before, time_t not_after,
    const ngx_str_t *certid)
{
    ngx_slab_pool_t  *shpool;

    shpool = ngx_autocert_metrics_pool(ngx_autocert_metrics_main_conf(cycle));
    if (shpool != NULL) {
        ngx_autocert_metrics_window(shpool, name, start, end,
            not_before, not_after,
            certid != NULL ? ngx_autocert_metrics_certid_hash(certid) : 0);
    }
}


static ngx_str_t
ngx_autocert_metrics_key_type_name(ngx_uint_t key_type)
{
    ngx_str_t  s;

    switch (key_type) {
    case NGX_HTTP_AUTOCERT_KEY_P256:
        ngx_str_set(&s, "p256");
        break;
    case NGX_HTTP_AUTOCERT_KEY_P384:
        ngx_str_set(&s, "p384");
        break;
    case NGX_HTTP_AUTOCERT_KEY_RSA2048:
        ngx_str_set(&s, "rsa2048");
        break;
    case NGX_HTTP_AUTOCERT_KEY_RSA3072:
        ngx_str_set(&s, "rsa3072");
        break;
    case NGX_HTTP_AUTOCERT_KEY_RSA4096:
        ngx_str_set(&s, "rsa4096");
        break;
    default:
        ngx_str_set(&s, "unknown");
    }

    return s;
}


/*
 * Read one stored leaf. The path and the name check match
 * ngx_autocert_name_check() in the driver, so "valid" here means the leaf
 * the scheduler would see: present, parseable, covering the name and of the
 * slot's key family (a legacy RSA leaf in the EC slot is due for the driver).
 * The key pair is not checked; the metrics path never reads private keys.
 */
static void
ngx_autocert_metrics_read_cert(ngx_http_autocert_main_conf_t *amcf,
    ngx_autocert_metrics_cert_t *c, ngx_uint_t key_type, ngx_log_t *log)
{
    u_char                         *p;
    int                             want_id;
    size_t                          need;
    time_t                          chain_ends;
    ngx_int_t                       rc;
    ngx_str_t                       seg, chain;
    ngx_http_autocert_leaf_info_t   info;
    u_char       seg_buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];
    u_char       path[NGX_MAX_PATH];

    c->status = NGX_AUTOCERT_METRICS_CERT_INVALID;
    c->not_after = 0;
    c->renew_at = 0;

    if (amcf->path.len == 0) {
        c->status = NGX_AUTOCERT_METRICS_CERT_MISSING;
        return;
    }

    ngx_str_set(&chain, "/fullchain.pem");
    want_id = EVP_PKEY_EC;
    if (ngx_http_autocert_keytype_is_rsa(key_type))
    {
        ngx_str_set(&chain, "/fullchain.rsa.pem");
        want_id = EVP_PKEY_RSA;
    }

    if (c->name.len == 0 || c->name.data[0] == '.'
        || ngx_strlchr(c->name.data, c->name.data + c->name.len, '/') != NULL
        || ngx_strlchr(c->name.data, c->name.data + c->name.len, '\0')
           != NULL)
    {
        return;                         /* the driver refuses it too */
    }

    seg.data = seg_buf;
    seg.len = ngx_autocert_fs_segment(seg_buf, sizeof(seg_buf), &c->name);
    if (seg.len == 0) {
        return;
    }

    need = amcf->path.len
           + (amcf->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT
              ? sizeof("/live") - 1 : 0)
           + 1 + seg.len + chain.len + 1;
    if (need > sizeof(path)) {
        return;
    }

    p = ngx_cpymem(path, amcf->path.data, amcf->path.len);
    if (amcf->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT) {
        p = ngx_cpymem(p, "/live", sizeof("/live") - 1);
    }
    *p++ = '/';
    p = ngx_cpymem(p, seg.data, seg.len);
    p = ngx_cpymem(p, chain.data, chain.len);
    *p = '\0';

    info.key_id = EVP_PKEY_NONE;
    info.started = 0;
    rc = ngx_http_autocert_cert_not_after((const char *) path, &chain_ends,
                                          &info, &c->name, NULL, log);

    switch (rc) {
    case NGX_OK:
        if (info.key_id != want_id) {
            c->status = NGX_AUTOCERT_METRICS_CERT_INVALID;
            break;                      /* the driver reissues this slot */
        }
        c->status = NGX_AUTOCERT_METRICS_CERT_VALID;
        c->not_after = info.not_after;
        c->renew_at = ngx_autocert_renew_at(amcf->renew_before,
                          info.not_before, info.not_after, chain_ends,
                          amcf->key_types != NULL
                          ? amcf->key_types->nelts : 1);
        break;
    case NGX_DECLINED:
        c->status = NGX_AUTOCERT_METRICS_CERT_MISSING;
        break;
    case NGX_ABORT:
        c->status = NGX_AUTOCERT_METRICS_CERT_INVALID;
        break;
    default:
        c->status = NGX_AUTOCERT_METRICS_CERT_ERROR;
    }
}


/* Add one certificate entry, or count it as omitted. */
static void
ngx_autocert_metrics_add_cert(ngx_http_autocert_main_conf_t *amcf,
    ngx_autocert_metrics_snapshot_t *s, ngx_uint_t cap, ngx_str_t *name,
    ngx_uint_t key_type, ngx_uint_t runtime, ngx_log_t *log)
{
    ngx_autocert_metrics_cert_t  *c;

    if (s->ncerts + s->npq >= cap
        || name->len > NGX_AUTOCERT_METRICS_NAME_MAX)
    {
        s->omitted++;
        return;
    }

    c = &s->certs[s->ncerts++];
    c->name = *name;
    c->key_type = ngx_autocert_metrics_key_type_name(key_type);
    c->runtime = runtime;

    /* Orders for runtime names are in the registry, not in the table. */
    ngx_autocert_metrics_lookup(runtime ? NULL
                                        : ngx_autocert_metrics_pool(amcf),
                                name, key_type, &c->order);

    ngx_autocert_metrics_read_cert(amcf, c, key_type, log);
}


/* Which leaf is stored, read only when a window of this validity is recorded.
 * Left 0 when it cannot be read, which hides the window. */
static void
ngx_autocert_metrics_pq_certid(ngx_str_t *root, ngx_str_t *seg,
    ngx_autocert_metrics_pq_t *pq, ngx_log_t *log)
{
    time_t       nb, na;
    ngx_str_t    certid;
    ngx_pool_t  *pool;

    if (pq->order.ari_end == 0 || pq->order.ari_nb != pq->not_before
        || pq->order.ari_na != pq->not_after)
    {
        return;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, log);
    if (pool == NULL) {
        return;
    }

    if (ngx_autocert_pq_snapshot_certid(root, seg, pool, &certid, &nb, &na,
                                        log) == NGX_OK
        && nb == pq->not_before && na == pq->not_after)
    {
        pq->certid = ngx_autocert_metrics_certid_hash(&certid);
    }

    ngx_destroy_pool(pool);
}


/*
 * Copy the registry out under the slab mutex: the tree can be relinked by
 * any worker, so no pointer into it outlives the lock. The destination is
 * allocated before locking; the lock covers only the walk and the copies.
 */
static ngx_int_t
ngx_autocert_metrics_registry(ngx_http_request_t *r,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_metrics_snapshot_t *s)
{
    size_t                       len;
    u_char                      *names;
    ngx_slab_pool_t             *shpool;
    ngx_rbtree_node_t           *node, *sentinel;
    ngx_autocert_request_t      *rn;
    ngx_autocert_requests_sh_t  *sh;
    ngx_autocert_metrics_rt_t   *e;

    if (amcf->requests_zone == NULL || amcf->requests_zone->shm.addr == NULL) {
        return NGX_OK;
    }

    shpool = (ngx_slab_pool_t *) amcf->requests_zone->shm.addr;
    sh = shpool->data;

    if (sh == NULL || sh->api_version != NGX_AUTOCERT_API_VERSION) {
        return NGX_OK;                  /* no active owner: nothing to show */
    }

    s->rt = ngx_palloc(r->pool,
                       NGX_AUTOCERT_REQUESTS_MAX
                       * sizeof(ngx_autocert_metrics_rt_t));
    names = ngx_pnalloc(r->pool,
                        NGX_AUTOCERT_REQUESTS_MAX
                        * NGX_AUTOCERT_REQUEST_NAME_MAX);
    if (s->rt == NULL || names == NULL) {
        return NGX_ERROR;
    }

    s->rt_active = 1;

    ngx_shmtx_lock(&shpool->mutex);

    sentinel = sh->rbtree.sentinel;

    if (sh->rbtree.root != sentinel) {
        for (node = ngx_rbtree_min(sh->rbtree.root, sentinel);
             node != NULL && s->nrt < NGX_AUTOCERT_REQUESTS_MAX;
             node = ngx_rbtree_next(&sh->rbtree, node))
        {
            rn = (ngx_autocert_request_t *) node;

            len = ngx_min((size_t) rn->host_len,
                          (size_t) NGX_AUTOCERT_REQUEST_NAME_MAX);

            e = &s->rt[s->nrt];
            e->name.data = names + s->nrt * NGX_AUTOCERT_REQUEST_NAME_MAX;
            e->name.len = len;
            ngx_memcpy(e->name.data, rn->host, len);
            e->state = rn->state;
            e->fail_count = rn->fail_count;
            e->last_attempt = rn->last_attempt;
            e->next_eligible = rn->next_eligible;

            e->available = rn->available;

            s->nrt++;
        }
    }

    ngx_shmtx_unlock(&shpool->mutex);

    return NGX_OK;
}


static ngx_int_t
ngx_autocert_metrics_collect(ngx_http_request_t *r,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_metrics_snapshot_t *s)
{
    ngx_int_t                 rc;
    ngx_log_t                 quiet;
    ngx_str_t                *names, *cnames, seg;
    ngx_uint_t                i, j, k, nkt, cap, slots, covered;
    ngx_uint_t               *kts;
    ngx_autocert_ca_entry_t  *ca;
    ngx_autocert_metrics_pq_t *pq;
    u_char                    seg_buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];

    ngx_memzero(s, sizeof(ngx_autocert_metrics_snapshot_t));

    s->renew_before = amcf->renew_before;

    /*
     * The store readers log a damaged entry at notice/warn so the scheduler's
     * decision is explained once per sweep. A scrape repeats every few
     * seconds and reports the same fact as a metric, so only errors reach the
     * log from here.
     */
    quiet = *r->connection->log;
    if (quiet.log_level > NGX_LOG_ERR) {
        quiet.log_level = NGX_LOG_ERR;
    }

    if (ngx_autocert_metrics_registry(r, amcf, s) != NGX_OK) {
        return NGX_ERROR;
    }

    kts = ngx_autocert_metrics_key_types(amcf, &nkt);

    cap = NGX_AUTOCERT_METRICS_ENTRIES_MAX;

    /*
     * One slot per configured name and key type plus one per runtime name,
     * never more than cap.  Entries are still omitted against cap itself.
     */
    slots = amcf->names != NULL ? ngx_min(amcf->names->nelts, cap) : 0;
    slots = ngx_min(slots * nkt + s->nrt, cap);

    if (slots != 0) {
        s->certs = ngx_palloc(r->pool,
                              slots * sizeof(ngx_autocert_metrics_cert_t));
        if (s->certs == NULL) {
            return NGX_ERROR;
        }
    }

    /* Configured names, every enabled key type. */
    cnames = NULL;
    if (amcf->names != NULL) {
        cnames = amcf->names->elts;
        for (i = 0; i < amcf->names->nelts; i++) {
            for (k = 0; k < nkt; k++) {
                ngx_autocert_metrics_add_cert(amcf, s, cap, &cnames[i],
                                              kts[k], 0, &quiet);
            }
        }
    }

    /*
     * Issued runtime names. The driver orders them with the first key type
     * only, and a name a configured wildcard covers is served from that
     * wildcard's slot, which the loop above already reported.
     */
    for (i = 0; i < s->nrt; i++) {
        if (!s->rt[i].available) {
            continue;
        }

        covered = 0;
        for (j = 0; cnames != NULL && j < amcf->names->nelts; j++) {
            if (ngx_autocert_name_covers(cnames[j].data, cnames[j].len,
                                         s->rt[i].name.data,
                                         s->rt[i].name.len))
            {
                covered = 1;
                break;
            }
        }

        if (!covered) {
            ngx_autocert_metrics_add_cert(amcf, s, cap, &s->rt[i].name,
                                          kts[0], 1, &quiet);
        }
    }

    /* ML-DSA snapshots, for the names of CA groups that order them. */
    if (amcf->ca_list == NULL) {
        return NGX_OK;
    }

    ca = amcf->ca_list->elts;

    for (i = 0; i < amcf->ca_list->nelts; i++) {
        if (ca[i].pqc_profile.len == 0 || ca[i].names == NULL) {
            continue;
        }

        names = ca[i].names->elts;

        for (j = 0; j < ca[i].names->nelts; j++) {
            if (s->ncerts + s->npq >= cap
                || names[j].len > NGX_AUTOCERT_METRICS_NAME_MAX)
            {
                s->omitted++;
                continue;
            }

            if (s->pq == NULL) {
                /* What the certificate pass left of the shared cap. */
                s->pq = ngx_palloc(r->pool, (cap - s->ncerts)
                                   * sizeof(ngx_autocert_metrics_pq_t));
                if (s->pq == NULL) {
                    return NGX_ERROR;
                }
            }

            pq = &s->pq[s->npq++];
            pq->name = names[j];
            pq->not_before = 0;
            pq->not_after = 0;
            pq->certid = 0;
            pq->status = NGX_AUTOCERT_METRICS_PQ_UNUSABLE;
            ngx_autocert_metrics_lookup(ngx_autocert_metrics_pool(amcf),
                                        &names[j], NGX_AUTOCERT_METRICS_KEY_PQ,
                                        &pq->order);

            seg.data = seg_buf;
            seg.len = ngx_autocert_fs_segment(seg_buf, sizeof(seg_buf),
                                              &names[j]);
            if (amcf->path.len == 0 || seg.len == 0) {
                continue;
            }

            rc = ngx_autocert_pq_snapshot_validity(&amcf->path, &seg,
                                                   &pq->not_before,
                                                   &pq->not_after, NULL, NULL,
                                                   &quiet);
            if (rc == NGX_OK) {
                pq->status = NGX_AUTOCERT_METRICS_PQ_VALID;
                ngx_autocert_metrics_pq_certid(&amcf->path, &seg, pq, &quiet);

            } else if (rc == NGX_AGAIN || rc == NGX_ERROR) {
                pq->status = NGX_AUTOCERT_METRICS_PQ_ERROR;
            }
        }
    }

    return NGX_OK;
}


#if (NGX_AUTOCERT_HAVE_HANDSHAKE_STATUS)

typedef struct {
    ngx_atomic_t  variants[NGX_AUTOCERT_HS_NCERTS];
} ngx_autocert_hs_certs_t;


static int  ngx_autocert_hs_key_index = -1;


static ngx_int_t
ngx_autocert_hs_cert_init(ngx_shm_zone_t *zone, void *data)
{
    ngx_slab_pool_t  *shpool = (ngx_slab_pool_t *) zone->shm.addr;

    (void) data;

    if (shpool->data == NULL) {
        shpool->data = ngx_slab_calloc(shpool,
                                      sizeof(ngx_autocert_hs_certs_t));
    }

    return shpool->data != NULL ? NGX_OK : NGX_ERROR;
}


static ngx_autocert_hs_certs_t *
ngx_autocert_hs_certs(ngx_shm_zone_t *zone)
{
    ngx_slab_pool_t  *shpool;

    if (zone == NULL || zone->shm.addr == NULL) {
        return NULL;
    }

    shpool = (ngx_slab_pool_t *) zone->shm.addr;
    return shpool->data;
}


typedef void (*ngx_autocert_info_pt)(const SSL *ssl, int where, int ret);

typedef struct {
    ngx_autocert_info_pt   next;    /* the callback this one wraps */
    ngx_shm_zone_t        *zone;
    ngx_shm_zone_t        *cert_zone;
} ngx_autocert_hs_watch_t;

static int  ngx_autocert_hs_ctx_index = -1;

static void ngx_autocert_hs_info(const SSL *ssl, int where, int ret);


static ngx_inline ngx_autocert_hs_watch_t *
ngx_autocert_hs_forward(const SSL *ssl, int where, int ret)
{
    SSL_CTX                 *ctx;
    ngx_autocert_hs_watch_t  *w;
    ngx_autocert_info_pt     next;

    ctx = SSL_get_SSL_CTX(ssl);
    w = SSL_CTX_get_ex_data(ctx, ngx_autocert_hs_ctx_index);

    if (w != NULL) {
        next = w->next;

    } else {
        /* A state machine can retain the wrapper across a context switch. */
        next = SSL_CTX_get_info_callback(ctx);
        if (next == ngx_autocert_hs_info) {
            return NULL;
        }
    }

    if (next != NULL) {
        next(ssl, where, ret);
    }

    return w;
}


static ngx_uint_t
ngx_autocert_hs_negotiated_group(SSL *ssl, int reused)
{
    EVP_PKEY  *peer_key;

    if (reused) {
        /* OpenSSL can inherit the session's group on resumption. */
        if (SSL_version(ssl) != TLS1_3_VERSION
            || SSL_get_peer_tmp_key(ssl, &peer_key) != 1)
        {
            return NGX_AUTOCERT_HS_GROUP_OTHER;
        }

        EVP_PKEY_free(peer_key);
    }

    return ngx_autocert_hs_group(
                SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl)));
}


/* The shared credential backend returns the selected credential's borrowed
 * key, as ordinary OpenSSL does for a selected legacy certificate slot.
 * Looking at the key preserves the tag even if two variants use the same
 * key material, without decoding the credential leaf or touching the cache.
 */
static ngx_uint_t
ngx_autocert_hs_cert_variant(SSL *ssl, int reused)
{
    EVP_PKEY          *key;
    const ngx_uint_t  *variant;

    if (reused) {
        return NGX_AUTOCERT_HS_CERT_NONE;
    }

    if (ngx_autocert_hs_key_index == -1) {
        return NGX_AUTOCERT_HS_CERT_UNKNOWN;
    }

    key = SSL_get_privatekey(ssl);
    variant = key != NULL
              ? EVP_PKEY_get_ex_data(key, ngx_autocert_hs_key_index) : NULL;

    return variant != NULL ? *variant : NGX_AUTOCERT_HS_CERT_UNKNOWN;
}


/* Only the completion event updates the bounded shared counters. */
static void
ngx_autocert_hs_info(const SSL *ssl, int where, int ret)
{
    SSL                           *s = (SSL *) ssl;
    int                            nid, reused;
    unsigned                       len;
    ngx_uint_t                     group, auth, variant;
    const u_char                  *alpn;
    ngx_slab_pool_t               *shpool;
    ngx_autocert_hs_watch_t       *w;
    ngx_autocert_hs_certs_t       *certs;
    ngx_autocert_metrics_table_t  *t;

    w = ngx_autocert_hs_forward(ssl, where, ret);
    if (w == NULL) {
        return;
    }

    if (!(where & SSL_CB_HANDSHAKE_DONE) || !SSL_is_server(s)) {
        return;
    }

    /*
     * With "ssl_early_data on" the event occurs at the early data pause and
     * again at the end. Accepted early data counts at the pause, as nginx may
     * answer it and close before the end. All else counts at the end.
     */
    if ((SSL_get_state(s) == TLS_ST_EARLY_DATA)
        != (SSL_get_early_data_status(s) == SSL_EARLY_DATA_ACCEPTED))
    {
        return;
    }

    /* A CA's tls-alpn-01 validation is not a client's handshake. */
    SSL_get0_alpn_selected(ssl, &alpn, &len);
    if (len == sizeof("acme-tls/1") - 1
        && ngx_memcmp(alpn, "acme-tls/1", len) == 0)
    {
        return;
    }

    reused = SSL_session_reused(s);
    group = ngx_autocert_hs_negotiated_group(s, reused);

    if (reused) {
        auth = NGX_AUTOCERT_HS_RESUMED;

    } else {
        nid = NID_undef;
        if (SSL_get_signature_type_nid(s, &nid) != 1) {
            nid = NID_undef;
        }
        auth = ngx_autocert_hs_auth(nid);
    }

    shpool = (ngx_slab_pool_t *) w->zone->shm.addr;
    t = shpool->data;
    (void) ngx_atomic_fetch_add(&t->handshakes[group][auth], 1);

    certs = ngx_autocert_hs_certs(w->cert_zone);
    if (certs != NULL) {
        variant = ngx_autocert_hs_cert_variant(s, reused);
        (void) ngx_atomic_fetch_add(&certs->variants[variant], 1);
    }
}

#endif


ngx_int_t
ngx_autocert_metrics_cert_zone(ngx_conf_t *cf, ngx_shm_zone_t **zone)
{
#if (NGX_AUTOCERT_HAVE_HANDSHAKE_STATUS)
    int        marked;
    ngx_str_t  name = ngx_string("autocert_metrics_tls_certificates");

    *zone = ngx_shared_memory_add(cf, &name, 8 * ngx_pagesize,
                                  &ngx_http_autocert_module);
    if (*zone == NULL) {
        return NGX_ERROR;
    }

    (*zone)->init = ngx_autocert_hs_cert_init;

    if (ngx_autocert_hs_key_index == -1) {
        marked = ERR_set_mark();
        ngx_autocert_hs_key_index =
            EVP_PKEY_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        if (marked) {
            ERR_pop_to_mark();
        } else {
            ERR_clear_error();
        }
    }
#else
    (void) cf;
    (void) zone;
#endif

    return NGX_OK;
}


void
ngx_autocert_metrics_tag_key(EVP_PKEY *key, ngx_uint_t variant)
{
#if (NGX_AUTOCERT_HAVE_HANDSHAKE_STATUS)
    static ngx_uint_t  tags[NGX_AUTOCERT_HS_NCERTS] = {
        NGX_AUTOCERT_HS_CERT_UNKNOWN,
        NGX_AUTOCERT_HS_CERT_NONE,
        NGX_AUTOCERT_HS_CERT_CLASSICAL,
        NGX_AUTOCERT_HS_CERT_STANDALONE,
        NGX_AUTOCERT_HS_CERT_ALTERNATE_1,
        NGX_AUTOCERT_HS_CERT_ALTERNATE_2
    };

    int  marked;

    if (ngx_autocert_hs_key_index == -1) {
        return;
    }

    marked = ERR_set_mark();
    (void) EVP_PKEY_set_ex_data(key, ngx_autocert_hs_key_index, &tags[variant]);
    if (marked) {
        ERR_pop_to_mark();
    } else {
        ERR_clear_error();
    }
#else
    (void) key;
    (void) variant;
#endif
}


ngx_int_t
ngx_autocert_metrics_watch_handshakes(ngx_conf_t *cf, ngx_shm_zone_t *zone,
    ngx_shm_zone_t *cert_zone, SSL_CTX *ctx)
{
#if (NGX_AUTOCERT_HAVE_HANDSHAKE_STATUS)
    ngx_autocert_hs_watch_t  *w;

    if (SSL_CTX_get_info_callback(ctx) == ngx_autocert_hs_info) {
        return NGX_OK;
    }

    if (ngx_autocert_hs_ctx_index == -1) {
        ngx_autocert_hs_ctx_index =
            SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    }

    w = ngx_palloc(cf->pool, sizeof(ngx_autocert_hs_watch_t));
    if (w == NULL || ngx_autocert_hs_ctx_index == -1) {
        return NGX_ERROR;
    }

    w->next = SSL_CTX_get_info_callback(ctx);
    w->zone = zone;
    w->cert_zone = cert_zone;

    if (SSL_CTX_set_ex_data(ctx, ngx_autocert_hs_ctx_index, w) != 1) {
        ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert: SSL_CTX_set_ex_data() failed");
        return NGX_ERROR;
    }

    SSL_CTX_set_info_callback(ctx, ngx_autocert_hs_info);
#else
    (void) cf;
    (void) zone;
    (void) cert_zone;
    (void) ctx;
#endif

    return NGX_OK;
}


/* The configured policy and the handshake counters. Reads only. */
static void
ngx_autocert_metrics_pqc(ngx_http_request_t *r,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_metrics_snapshot_t *s)
{
    ngx_uint_t                     i, mode;
    ngx_http_core_srv_conf_t     **cscfp;
    ngx_http_core_main_conf_t     *cmcf;
    ngx_http_autocert_srv_conf_t  *ascf;
    ngx_autocert_ca_entry_t       *ca;
#if (NGX_AUTOCERT_HAVE_HANDSHAKE_STATUS)
    ngx_uint_t                     j;
    ngx_slab_pool_t               *shpool;
    ngx_autocert_hs_certs_t       *certs;
    ngx_autocert_metrics_table_t  *t;
#endif

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
    cscfp = cmcf->servers.elts;

    for (i = 0; i < cmcf->servers.nelts; i++) {
        ascf = cscfp[i]->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
        if (ascf->enable != 1 || !ascf->tls_managed) {
            continue;
        }

        mode = ngx_autocert_pqc_mode_index(ascf->pqc_mode);
        if (mode < NGX_AUTOCERT_PQC_NMODES
            && (ngx_uint_t) ascf->pqc_tls < NGX_AUTOCERT_PQC_NREASONS)
        {
            s->pqc_servers[mode][ascf->pqc_tls]++;
        }
    }

    if (amcf->ca_list != NULL) {
        ca = amcf->ca_list->elts;
        for (i = 0; i < amcf->ca_list->nelts; i++) {
            mode = ngx_autocert_pqc_ca_status(ca[i].pqc_profile.len != 0,
                       ca[i].pqc_modes, ca[i].pqc_acme);
            if (mode < NGX_AUTOCERT_PQC_NCA) {
                s->pqc_ca[mode]++;
            }
        }
    }

#if (NGX_AUTOCERT_HAVE_HANDSHAKE_STATUS)
    shpool = ngx_autocert_metrics_pool(amcf);
    if (shpool == NULL) {
        return;
    }

    t = shpool->data;
    s->hs_active = 1;

    for (i = 0; i < NGX_AUTOCERT_HS_NGROUPS; i++) {
        for (j = 0; j < NGX_AUTOCERT_HS_NAUTHS; j++) {
            s->hs[i][j] = t->handshakes[i][j];
        }
    }

    certs = ngx_autocert_hs_certs(amcf->metrics_cert_zone);
    if (certs != NULL) {
        s->hs_certs_active = 1;
        for (i = 0; i < NGX_AUTOCERT_HS_NCERTS; i++) {
            s->hs_certs[i] = certs->variants[i];
        }
    }
#endif
}


static ngx_int_t
ngx_http_autocert_metrics_handler(ngx_http_request_t *r)
{
    ngx_int_t                         rc;
    ngx_buf_t                        *b;
    ngx_chain_t                       out;
    ngx_autocert_metrics_out_t        w;
    ngx_autocert_metrics_snapshot_t   s;
    ngx_http_autocert_main_conf_t    *amcf;

    if (!(r->method & (NGX_HTTP_GET | NGX_HTTP_HEAD))) {
        ngx_table_elt_t  *allow;

        /* RFC 9110 15.5.6: a 405 lists the methods the resource supports. */
        allow = ngx_list_push(&r->headers_out.headers);
        if (allow != NULL) {
            allow->hash = 1;
            ngx_str_set(&allow->key, "Allow");
            ngx_str_set(&allow->value, "GET, HEAD");
        }
        return NGX_HTTP_NOT_ALLOWED;
    }

    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    amcf = ngx_http_get_module_main_conf(r, ngx_http_autocert_module);
    if (amcf == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (ngx_autocert_metrics_collect(r, amcf, &s) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_autocert_metrics_pqc(r, amcf, &s);

    /* Measure, then write into a buffer of exactly that size. */
    ngx_memzero(&w, sizeof(ngx_autocert_metrics_out_t));
    ngx_autocert_metrics_render(&w, &s);

    b = ngx_create_temp_buf(r->pool, w.len);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_memzero(&w, sizeof(ngx_autocert_metrics_out_t));
    w.pos = b->pos;
    w.end = b->end;
    ngx_autocert_metrics_render(&w, &s);

    if (w.overflow) {
        ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                      "autocert: metrics body outgrew its measured size");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->last = w.pos;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = b->last - b->pos;
    ngx_str_set(&r->headers_out.content_type,
                "text/plain; version=0.0.4; charset=utf-8");
    r->headers_out.content_type_len = r->headers_out.content_type.len;
    r->headers_out.content_type_lowcase = NULL;

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


char *
ngx_http_autocert_metrics(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t       *clcf;
    ngx_http_autocert_main_conf_t  *amcf;

    (void) cmd;
    (void) conf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

    if (clcf->handler == ngx_http_autocert_metrics_handler) {
        return "is duplicate";
    }

    clcf->handler = ngx_http_autocert_metrics_handler;

    amcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_autocert_module);
    amcf->metrics = 1;

    return NGX_CONF_OK;
}
