/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_shared_store - who orders a certificate, when several hosts
 * share a store.
 *
 * A host takes the claim of a name before it orders, renews it while it works,
 * and ends it with a release, with a hold after a failure, or by publishing
 * the new certificate. A claim that nobody renews ends after 90 seconds.
 *
 * One session in the driver worker, with one job at a time.
 *
 * Next to the jobs a slow walk compares the local certificates with the store.
 * It takes newer ones and refills a store that lost its records.
 *
 * "Newer" is a later start date. A certificate that is due for renewal is never
 * preferred to one that is not: a CA can give a replacement an earlier start.
 */

#ifndef _NGX_AUTOCERT_SHARED_STORE_H_INCLUDED_
#define _NGX_AUTOCERT_SHARED_STORE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_autocert_kv.h"
#include "ngx_autocert_pqdue.h"
#include "ngx_autocert_seal.h"


typedef struct ngx_autocert_shared_conf_s  ngx_autocert_shared_conf_t;

struct ngx_autocert_shared_conf_s {
    ngx_autocert_kv_conf_t    kv;          /* resolver: set by the session */
    ngx_str_t                 url;         /* for messages: has no password */
    ngx_str_t                 prefix;      /* "autocert" */
    ngx_str_t                 key_file;    /* full path, NUL-terminated */
    ngx_uint_t                key_default; /* key_file is not set */
    ngx_autocert_seal_keys_t  keys;        /* n == 0: no usable key */
};


typedef enum {
    NGX_AUTOCERT_SHARED_ORDER = 0,  /* claimed, and there is no usable record */
    NGX_AUTOCERT_SHARED_RECORD,     /* claimed, and job->rec is open */
    NGX_AUTOCERT_SHARED_BUSY,       /* another host has it, for job->wait ms */
    NGX_AUTOCERT_SHARED_DOWN,       /* no answer, or an error */
    NGX_AUTOCERT_SHARED_FOREIGN     /* a later format, or a key we lack */
} ngx_autocert_shared_rc_e;


/* The caller sets the last three and zeroes the rest. */
typedef struct {
    ngx_str_t                     name;
    ngx_str_t                     claim_key;
    ngx_str_t                     cert_key;
    ngx_str_t                     fails_key;
    ngx_uint_t                    pending;  /* answers to come */
    ngx_uint_t                    fails;    /* failed orders in a row */
    ngx_msec_t                    sent;
    ngx_msec_t                    wait;
    ngx_str_t                     seen;     /* generation that was read, raw */
    time_t                        seen_since;
    time_t                        seen_until;
    time_t                        seen_leaf;
    ngx_autocert_seal_record_t    rec;      /* wiped by the end calls */
    ngx_autocert_shared_rc_e      rc;
    unsigned                      seen_usable:1;

    ngx_pool_t                   *pool;
    void                        (*handler)(void *data,
                                      ngx_autocert_shared_rc_e rc);
    void                         *data;
} ngx_autocert_shared_job_t;


typedef struct ngx_autocert_shared_s  ngx_autocert_shared_t;


/* When the certificate itself ends. */
static ngx_inline time_t
ngx_autocert_shared_leaf_ends(ngx_autocert_seal_header_t *h)
{
    return h->leaf_after != 0 ? h->leaf_after : h->not_after;
}


/* Due as the scheduler sees it, with its hold for an early chain end. */
static ngx_inline ngx_uint_t
ngx_autocert_shared_due(time_t renew_before, ngx_uint_t types,
    ngx_autocert_seal_header_t *h)
{
    return ngx_time() >= ngx_autocert_renew_at(renew_before, h->not_before,
                             ngx_autocert_shared_leaf_ends(h), h->not_after,
                             types);
}


/* 0: it or its chain has ended, 1: due for renewal, 2: neither. */
static ngx_inline ngx_uint_t
ngx_autocert_shared_rank(time_t renew_before, ngx_uint_t types,
    ngx_autocert_seal_header_t *h)
{
    if (h->not_after <= ngx_time()) {
        return 0;
    }

    return ngx_autocert_shared_due(renew_before, types, h) ? 1 : 2;
}


/*
 * Whether to keep `a` rather than `b`. Every choice between a certificate and
 * a record uses this, so that hosts with the same autocert_renew_before and the
 * same number of key types agree.
 */
static ngx_inline ngx_uint_t
ngx_autocert_shared_better(time_t renew_before, ngx_uint_t types,
    ngx_autocert_seal_header_t *a, ngx_autocert_seal_header_t *b)
{
    ngx_uint_t  ra, rb;

    ra = ngx_autocert_shared_rank(renew_before, types, a);
    rb = ngx_autocert_shared_rank(renew_before, types, b);

    if (ra != rb) {
        return ra > rb;
    }

    return ngx_autocert_seal_newer(a, b);
}


static ngx_inline ngx_uint_t
ngx_autocert_shared_same(ngx_autocert_seal_header_t *a,
    ngx_autocert_seal_header_t *b)
{
    return a->not_before == b->not_before && a->not_after == b->not_after
           && ngx_autocert_shared_leaf_ends(a)
              == ngx_autocert_shared_leaf_ends(b);
}


/*
 * Whether the record `rec` should replace the pair on disk. A chain that has
 * ended is never taken. On disk it is kept while its hold lasts, unless the
 * record is newer and not due: a due one would only lead to the next order.
 */
static ngx_inline ngx_uint_t
ngx_autocert_shared_take(time_t renew_before, ngx_uint_t types,
    ngx_autocert_seal_header_t *rec, ngx_autocert_seal_header_t *local)
{
    /* With the same validity it is the one we have. */
    if (rec->not_after <= ngx_time() || ngx_autocert_shared_same(rec, local)) {
        return 0;
    }

    if (local->not_after <= ngx_time()
        && ngx_autocert_shared_leaf_ends(local) > ngx_time()
        && !ngx_autocert_shared_due(renew_before, types, local))
    {
        return !ngx_autocert_shared_due(renew_before, types, rec)
               && ngx_autocert_seal_newer(rec, local);
    }

    return ngx_autocert_shared_better(renew_before, types, rec, local);
}


/* NULL on failure or without a key. Makes no connection. */
ngx_autocert_shared_t *ngx_autocert_shared_create(ngx_cycle_t *cycle,
    ngx_autocert_shared_conf_t *conf, ngx_resolver_t *resolver,
    time_t renew_before, ngx_uint_t types);

/*
 * Give the claim back, in one attempt without waiting, and free the session.
 * The handler of a job does not run any more. Call it before the job is freed.
 */
void ngx_autocert_shared_destroy(ngx_autocert_shared_t *sh);

ngx_uint_t ngx_autocert_shared_down(ngx_autocert_shared_t *sh);

/* A publish runs, and claim() gives NGX_BUSY until it ends. */
ngx_uint_t ngx_autocert_shared_publishing(ngx_autocert_shared_t *sh);

/*
 * Claim a name and read its record. NGX_OK: job->handler will run once, never
 * from inside this call. The other results leave nothing behind: NGX_DECLINED,
 * the store is down; NGX_BUSY, the last job or its publishing has not ended;
 * NGX_ERROR.
 *
 * After ORDER and RECORD the session renews the claim, and the caller must end
 * with release(), hold(), publish() or destroy(). Until then the job must stay.
 * After the other results the job has ended. Until the handler runs only
 * destroy() may end the job.
 */
ngx_int_t ngx_autocert_shared_claim(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_job_t *job, ngx_str_t *ca, ngx_uint_t rsa,
    ngx_str_t *name);

/* Whether the claim is certainly still ours. Ask before each step at the CA. */
ngx_uint_t ngx_autocert_shared_held(ngx_autocert_shared_t *sh);

/* The end calls do nothing without a job, and never touch a claim of others. */
void ngx_autocert_shared_release(ngx_autocert_shared_t *sh);

/* After a failed order: nobody orders for `ms`; `fails` is the new count. */
void ngx_autocert_shared_hold(ngx_autocert_shared_t *sh, ngx_msec_t ms,
    ngx_uint_t fails);

/*
 * Seal the certificate at once, end the job and send the record, also when the
 * claim was lost: a better record is never replaced. Of `dates` it reads only
 * the times. NGX_OK: the session gives
 * the claim back when that is done, and logs how it ended. NGX_DECLINED: the
 * certificate is too large for the store. NGX_ERROR: it could not be sealed.
 * The claim was given back in the last two cases.
 */
ngx_int_t ngx_autocert_shared_publish(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_job_t *job, ngx_str_t *key_pem, ngx_str_t *chain,
    ngx_autocert_seal_header_t *dates);


typedef struct {
    ngx_str_t   name;       /* lower-case DNS name or IP address */
    ngx_str_t   keyauth;    /* token "." thumbprint */
    ngx_uint_t  challenge;  /* NGX_AUTOCERT_CHALLENGE_HTTP_01 or _TLS_ALPN_01 */
    time_t      not_after;  /* authenticated cutoff on read; ignored on add */
} ngx_autocert_shared_answer_t;


typedef void (*ngx_autocert_shared_answers_pt)(void *data, ngx_uint_t n,
    ngx_autocert_shared_answer_t *answers);

/*
 * Read now and every two seconds. Each good read yields the usable answers of
 * other hosts, borrowed until handler returns. The watcher must expire its
 * copies at their not_after even during a read outage. A lease without a good
 * read yields an empty list once. Passing NULL stops reads.
 */
void ngx_autocert_shared_watch(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_answers_pt handler, void *data);

/*
 * NGX_OK sets id and schedules one completion. NGX_DECLINED: store down.
 * NGX_BUSY: no free slot. NGX_ERROR: invalid answer or local failure.
 *
 * The completion gets NGX_OK for an accepted answer, NGX_BUSY for another
 * TLS-ALPN answer of the same name, NGX_DECLINED for a full list, or NGX_ERROR
 * when the outcome is uncertain. After BUSY or DECLINED the id has retired.
 * After OK or ERROR call remove. Renewal has no completion of its own.
 */
ngx_int_t ngx_autocert_shared_answer_add(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_answer_t *answer,
    void (*done)(void *data, ngx_int_t rc), void *data, ngx_uint_t *id);

/* Renew an accepted answer after the peer propagation wait. NGX_OK queues a
 * completion. That completion returns NGX_OK only on confirmation by Redis;
 * removal or session destruction cancels it. */
ngx_int_t ngx_autocert_shared_answer_refresh(ngx_autocert_shared_t *sh,
    ngx_uint_t id, void (*done)(void *data, ngx_int_t rc), void *data);

/* Retire id and cancel its completion. An unknown or old id does nothing. */
void ngx_autocert_shared_answer_remove(ngx_autocert_shared_t *sh,
    ngx_uint_t id);


/* One certificate that the walk looks at. */
typedef struct {
    ngx_str_t                     ca;       /* the first four are set by */
    ngx_uint_t                    rsa;      /* names(); all text is in its */
    ngx_str_t                     name;     /* pool */
    void                         *data;     /* of the callbacks */

    time_t                        not_before;  /* set by local() */
    time_t                        not_after;
    time_t                        leaf_after;

    ngx_str_t                     cert_key;    /* the rest is of the session */
    ngx_uint_t                    todo;
    unsigned                      asked:1;
    unsigned                      valid:1;
} ngx_autocert_shared_item_t;


/*
 * What the walk needs from the driver. It calls local() at most once per turn
 * of the event loop, and import() or load() at most once per answer. None of
 * them may destroy the session.
 */
typedef struct {
    /*
     * List the names, in memory of the pool and zeroed beyond the first four
     * members. The pool stays until the walk ends.
     */
    ngx_int_t                   (*names)(void *data, ngx_pool_t *pool,
                                      ngx_autocert_shared_item_t **items,
                                      ngx_uint_t *n);

    /*
     * Judge our own files. NGX_OK: they can be served now; set the validity.
     * NGX_DECLINED: no usable certificate, or the servers refuse it. Anything
     * else: leave the name alone in this walk, for example because an order for
     * it is under way.
     */
    ngx_int_t                   (*local)(void *data,
                                      ngx_autocert_shared_item_t *item);

    /*
     * Store a record that is better than what local() saw. The order may have
     * been faster, so compare again. The record is wiped after the call.
     */
    void                        (*import)(void *data,
                                      ngx_autocert_shared_item_t *item,
                                      ngx_autocert_seal_record_t *rec);

    /*
     * Read our own files for an upload: set key, chain and the validity in the
     * header. The text is in memory of the pool, and the session wipes the key.
     * On another result than NGX_OK nothing secret may be left in the pool.
     */
    ngx_int_t                   (*load)(void *data,
                                      ngx_autocert_shared_item_t *item,
                                      ngx_pool_t *pool,
                                      ngx_autocert_seal_record_t *rec);
} ngx_autocert_shared_walk_cb_t;


/*
 * Walk through the names now, every ten minutes, and when the store is back
 * after an outage. Needs no claim, no job and no CA account. Call it once; the
 * walk ends with the session.
 */
void ngx_autocert_shared_walk(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_walk_cb_t *callbacks, void *data);


#endif /* _NGX_AUTOCERT_SHARED_STORE_H_INCLUDED_ */
