/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped code between the scheduler and the shared store: who may
 * order, what a record of another host does, and how each order ends its claim.
 * The session, the requests to the CA, the registry and the stored pair are
 * modelled. The record of a refused certificate is a real file.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_http_autocert_crypto.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_account.h"
#include "ngx_autocert_alpn.h"
#include "ngx_autocert_answers.h"
#include "ngx_autocert_ari.h"
#include "ngx_autocert_challenge.h"
#include "ngx_autocert_metrics.h"
#include "ngx_autocert_order.h"
#include "ngx_autocert_pqdue.h"
#include "ngx_autocert_ratecap.h"
#include "ngx_autocert_requests.h"
#include "ngx_autocert_serve.h"
#include "ngx_autocert_shared_store.h"
#include "ngx_autocert_json.h"
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define T0      1700000000
#define DAY     86400
#define P256    NGX_HTTP_AUTOCERT_KEY_P256
#define WINDOW  (28 * DAY)      /* renew_before; a pair lives 90 days */
#define JITTER  7
#define NEW_KEY    "NEW KEY"
#define NEW_CHAIN  "NEW CHAIN"

typedef struct {
    time_t                       next_eligible;
    ngx_uint_t                   fails;
} ngx_autocert_backoff_t;

typedef struct ngx_autocert_ca_state_s ngx_autocert_ca_state_t;

#include "shared_gate_defs.inc"

struct ngx_autocert_ca_state_s {
    ngx_autocert_ca_entry_t     *entry;
    ngx_autocert_account_t      *account;
    ngx_uint_t                   account_live;
    time_t                       pqc_retry_after;
    time_t                       ari_hold;
    ngx_autocert_backoff_t      *backoff;
    ngx_uint_t                   backoff_n, backoff_nkt;
    ngx_autocert_ari_classic_t  *classic_ari;
    ngx_autocert_pqc_attempt_t  *pqc;
};

typedef struct {
    void        (*done)(void *data, ngx_int_t rc);
    void         *data;
    ngx_uint_t    id;
    ngx_uint_t    refresh;      /* a declined refresh keeps its id */
} test_publication_t;

/* The session of the shared store: claimed is 1 while it renews a claim. */
struct ngx_autocert_shared_s {
    ngx_autocert_shared_job_t   *job;
    ngx_uint_t                   claimed;
    ngx_uint_t                   lost;
    ngx_uint_t                   publishing, answer_id;
    test_publication_t           answers[2];
    ngx_autocert_shared_answers_pt watch;
    void                        *watch_data;
    ngx_autocert_shared_walk_cb_t *walk;
    void                        *walk_data;
};

struct ngx_autocert_answers_s {
    ngx_uint_t   (*own_token)(ngx_str_t *token);
};

volatile ngx_time_t          *ngx_cached_time;
volatile ngx_msec_t           ngx_current_msec;
volatile ngx_cycle_t         *ngx_cycle;
static ngx_time_t             clock_now;
static ngx_log_t              test_log;
static ngx_cycle_t            cycle;
static ngx_autocert_conf_t    conf;
static ngx_int_t              conf_rc;

static ngx_autocert_ca_entry_t   entry;
static ngx_autocert_mldsa_t      mldsa = { .name = "ML-DSA-65" };
static ngx_autocert_account_t    account;
static ngx_autocert_backoff_t    backoff[3];
static ngx_autocert_pqc_attempt_t attempt;
static ngx_autocert_ca_state_t   states[1];
static ngx_autocert_ca_state_t  *ngx_autocert_ca_states = states;
static ngx_uint_t                ngx_autocert_ca_states_n = 1;
static ngx_autocert_order_t     *ngx_autocert_order, *ngx_autocert_pqc_paused;
static ngx_pool_t  *ngx_autocert_order_pool, *ngx_autocert_pqc_paused_pool;
static ngx_pool_t  *ngx_autocert_ari_pool, *ngx_autocert_pqc_account_pool;
static ngx_autocert_account_t   *ngx_autocert_pqc_account;
static ngx_uint_t  ngx_autocert_sched_runtime, ngx_autocert_sched_cur_ca,
    ngx_autocert_sched_cur, ngx_autocert_sched_ca, ngx_autocert_sched_index,
    ngx_autocert_sched_kt, ngx_autocert_sched_mark_ca,
    ngx_autocert_sched_mark_index, ngx_autocert_sched_mark_kt,
    ngx_autocert_sched_replayed, ngx_autocert_ari_starting,
    ngx_autocert_order_claimed, ngx_autocert_sched_waiting,
    ngx_autocert_pqc_ca, ngx_autocert_pqc_index, ngx_autocert_pqc_revisit,
    ngx_autocert_pqc_recheck,
    ngx_autocert_runtime_poll_order, ngx_autocert_test_seeded,
    ngx_autocert_test_alpn_seeded, ngx_autocert_test_runtime_seeded;
static time_t  ngx_autocert_sched_classic_at, ngx_autocert_sched_due_at;
static ngx_autocert_shared_t      *ngx_autocert_shared;
static ngx_autocert_shared_job_t   ngx_autocert_order_job;
static ngx_autocert_answers_t     *ngx_autocert_answers, copier;
static ngx_autocert_order_answer_t ngx_autocert_order_answers[2];
static ngx_autocert_order_t       *ngx_autocert_answer_full;
static ngx_event_t ngx_autocert_kick_timer, ngx_autocert_sched_timer,
    ngx_autocert_runtime_timer;
static ngx_cycle_t               *ngx_autocert_cycle;
static time_t                     ngx_autocert_sched_window;
static time_t                     ngx_autocert_chain_hold_tell;
static int                        ngx_autocert_lock_fd = -1;
ngx_pid_t                         ngx_pid;

/* The stored pair, and how it reads. */
static struct {
    time_t      not_before, not_after;
    time_t      chain_ends;                 /* 0: with the leaf */
    ngx_int_t   read_rc, path_rc;
    int         key_id;
    ngx_uint_t  not_started;
} pair;

/* A regular file; what it holds comes from the read functions below. */
static char                       chain_file[NGX_MAX_PATH];

/* The registry of runtime names, as the walk sees it. */
static struct {
    ngx_str_t   names[3];
    ngx_uint_t  n;
    ngx_int_t   state;
} registry;

/* The record that an import stores, and the order it is stored with. */
static ngx_autocert_seal_header_t *import_header;
static ngx_autocert_order_t        import_order;

/* What a key file holds, and where the last one was read to. */
static ngx_str_t                   key_pem;
static u_char                     *key_read;

/* Pools with a key that are gone, and those whose key was still there. */
static unsigned                    key_pools, key_pools_left;

/* The validity of the chain file when it was read. */
static struct {
    time_t  not_before, not_after, ends;
} chain_read;

/* How the parts around the driver answer. */
static struct {
    ngx_int_t   claim, start, import, issuance, publish, add_answer;
    ngx_int_t   read_chain, read_key;
    ngx_int_t   present, present_theirs;    /* our pair, that of a record */
    time_t      renew;          /* while the key is read */
    time_t      flash;          /* only while the chain is read */
    time_t      flash_ends;     /* the same, only the end of its path */
    ngx_uint_t  torn;
    ngx_uint_t  broken_key;
    ngx_uint_t  no_session, no_copier, alpn_busy;
    ngx_uint_t  end_inline, parked, park_fails, native_ca;
    ngx_uint_t  quit, terminate, exiting;
} does;

/* What the driver did since the last reset(). */
static struct {
    unsigned    claims, releases, holds, starts, resumes, imports, metrics;
    unsigned    fail_records, markers, turns, parks, tightens;
    unsigned    publishes, wiped, settles, pq_metrics;
    unsigned    copies, watches, drops, locks, adds, removes, delays, posts;
    unsigned    told_busy, told_full;
    time_t      not_before, not_after;      /* as published */
    time_t      leaf_after;
    ngx_msec_t  hold_ms;
    ngx_int_t   settle_rc;
    ngx_uint_t  hold_fails, node_state;
    time_t      node_hold;
    unsigned    told_warn, told_refusals, told_err, told_none, told_foreign, told_lost;
    unsigned    told_warn_foreign;
    unsigned    told_large, told_unpublished, told_flush, told_unservable;
    unsigned    walks, told_taken, told_unusable, presents, presents_theirs;
} did;

static char                    told_refused[1024];   /* the last such line */
static ngx_autocert_shared_t   session;
static unsigned                checks, failures;
static const char             *at = "";

#define CHECK(cond, message)                                                \
    do {                                                                    \
        checks++;                                                           \
        if (!(cond)) {                                                      \
            printf("FAIL: %s: %s (line %d)\n", at, message, __LINE__);      \
            failures++;                                                     \
        }                                                                   \
    } while (0)

/* For what the next lines use: a CHECK that fails does not stop. */
#define REQUIRE(cond, message)                                              \
    do {                                                                    \
        unsigned  before = failures;                                        \
        CHECK(cond, message);                                               \
        if (failures != before) {                                           \
            exit(1);                                                        \
        }                                                                   \
    } while (0)

#define ngx_quit       does.quit
#define ngx_terminate  does.terminate
#define ngx_exiting    does.exiting
#undef ngx_random
#define ngx_random()   JITTER   /* below the most, SHARED_WAIT / 3 */


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    va_list  args;

    (void) log; (void) err;

    if (strstr(fmt, "was refused; the next order waits")) {
        did.told_refusals++;
        va_start(args, fmt);
        *ngx_vslprintf((u_char *) told_refused,
                       (u_char *) told_refused + sizeof(told_refused) - 1,
                       fmt, args) = '\0';
        va_end(args);
    }
    if (strstr(fmt, "autocert: flushing ") && strstr(fmt, "\" failed")
        && (strstr(fmt, "of the refusal record") || strstr(fmt, "for \"%s")))
    {
        did.told_flush++;
        CHECK(level == NGX_LOG_ERR, "a failed directory flush is an error");
    }
    if (strstr(fmt, "shared store is down, ordering \"%V\" without a claim")) {
        did.told_warn++;
        CHECK(level == NGX_LOG_WARN, "an order without a claim is a warning");
    }
    if (strstr(fmt, "record in the shared store cannot be opened, ordering "
                    "\"%V\" without a claim"))
    {
        did.told_warn_foreign++;
        CHECK(level == NGX_LOG_WARN, "an order without a claim is a warning");
    }
    if (strstr(fmt, "taken from the shared store")) {
        did.told_taken++;
        CHECK(level == NGX_LOG_NOTICE, "a certificate that came in is news");
    }
    if (strstr(fmt, "in the shared store cannot be used")) {
        did.told_unusable++;
        CHECK(level == NGX_LOG_ERR, "a record we refuse is an error");
    }
    if (strstr(fmt, "has no certificate")) {
        did.told_none++;
        CHECK(level == NGX_LOG_ERR, "no certificate, no order: an error");
    }
    if (strstr(fmt, "sealed with another key")) {
        did.told_foreign++;
        CHECK(level == NGX_LOG_ERR, "a key we lack is an error");
    }
    if (strstr(fmt, "lost the claim")) {
        did.told_lost++;
        CHECK(level == NGX_LOG_WARN, "a lost claim is a warning");
    }
    if (strstr(fmt, "another host is validating")) {
        did.told_busy++;
        CHECK(level == NGX_LOG_INFO, "busy is informational");
    }
    if (strstr(fmt, "has no room for a challenge answer")) {
        did.told_full++;
        CHECK(level == NGX_LOG_WARN, "a full answer list is a warning");
    }
    if (strstr(fmt, "is too large for the shared store")) {
        did.told_large++;
        CHECK(level == NGX_LOG_INFO, "a certificate that is too large is no "
              "trouble");
    }
    if (strstr(fmt, "could not be published to the shared store")) {
        did.told_unpublished++;
        CHECK(level == NGX_LOG_WARN, "a publish that fails is a warning");
    }
    if (strstr(fmt, "as the TLS library refuses it")) {
        did.told_unservable++;
        CHECK(level == NGX_LOG_WARN, "a refused certificate is a warning");
    }
    did.told_err += level == NGX_LOG_ERR;
}


/* The session. */

static void
wipe(ngx_autocert_seal_record_t *rec)
{
    if (rec->plain.data != NULL) {
        memset(rec->plain.data, 0, rec->plain.len);
    }
    ngx_memzero(rec, sizeof(ngx_autocert_seal_record_t));
}


void
ngx_autocert_seal_wipe(ngx_autocert_seal_record_t *rec)
{
    wipe(rec);
}


/* As the real one: the record is wiped, so the job must still be there. */
static void
end_job(ngx_autocert_shared_t *sh)
{
    if (sh->job != NULL) {
        wipe(&sh->job->rec);
    }
    sh->job = NULL;
    sh->claimed = 0;
}


ngx_int_t
ngx_autocert_shared_claim(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_job_t *job, ngx_str_t *ca, ngx_uint_t rsa,
    ngx_str_t *name)
{
    did.claims++;
    CHECK(sh->job == NULL, "one job at a time");
    CHECK(job->pool == ngx_autocert_order_pool && job->pool != NULL
          && job->handler != NULL && job->data == ngx_autocert_order,
          "a complete job");
    CHECK(ca->data == entry.ca_conf.ca.data && !rsa
          && name->len == sizeof("a.example.com") - 1
          && memcmp(name->data, "a.example.com", name->len) == 0,
          "the CA, key type and name of the order");

    if (sh->publishing) {
        return NGX_BUSY;
    }
    if (does.claim == NGX_OK) {
        job->pending = 2;
        sh->job = job;
    }
    return does.claim;
}


ngx_uint_t
ngx_autocert_shared_held(ngx_autocert_shared_t *sh)
{
    return sh->claimed && !sh->lost;
}


void
ngx_autocert_shared_release(ngx_autocert_shared_t *sh)
{
    REQUIRE(sh != NULL && sh->job != NULL && sh->claimed, "a claim to release");
    did.releases++;
    end_job(sh);
}


void
ngx_autocert_shared_hold(ngx_autocert_shared_t *sh, ngx_msec_t ms,
    ngx_uint_t fails)
{
    REQUIRE(sh != NULL && sh->job != NULL && sh->claimed, "a claim to hold");
    did.holds++;
    did.hold_ms = ms;
    did.hold_fails = fails;
    end_job(sh);
}


ngx_uint_t
ngx_autocert_shared_publishing(ngx_autocert_shared_t *sh)
{
    return sh->publishing;
}


/* As the real one: the key is read here and not later, the job ends in every
 * case, and without a validity there is nothing to send. */
ngx_int_t
ngx_autocert_shared_publish(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_job_t *job, ngx_str_t *key_pem, ngx_str_t *chain,
    ngx_autocert_seal_header_t *dates)
{
    REQUIRE(sh != NULL && job == &ngx_autocert_order_job && sh->job == job
            && sh->claimed, "a claim to publish under");
    if (does.native_ca) {
        BIO       *kb = BIO_new_mem_buf(key_pem->data, (int) key_pem->len);
        BIO       *cb = BIO_new_mem_buf(chain->data, (int) chain->len);
        EVP_PKEY  *key = kb == NULL ? NULL : PEM_read_bio_PrivateKey(kb, NULL,
                                                                  NULL, NULL);
        X509      *cert = cb == NULL ? NULL : PEM_read_bio_X509(cb, NULL,
                                                             NULL, NULL);

        CHECK(key != NULL && cert != NULL
              && X509_check_private_key(cert, key) == 1,
              "publication copies the completed native pair before pool free");
        EVP_PKEY_free(key);
        X509_free(cert);
        BIO_free(kb);
        BIO_free(cb);
    } else {
        CHECK(key_pem->len == sizeof(NEW_KEY) - 1
              && memcmp(key_pem->data, NEW_KEY, sizeof(NEW_KEY) - 1) == 0,
              "the key of the order, before it is wiped");
        CHECK(chain->len == sizeof(NEW_CHAIN) - 1
              && memcmp(chain->data, NEW_CHAIN, sizeof(NEW_CHAIN) - 1) == 0,
              "the chain of the order");
    }
    did.publishes++;
    did.not_before = dates->not_before;
    did.not_after = dates->not_after;
    did.leaf_after = dates->leaf_after;
    end_job(sh);
    if (dates->not_after == 0) {
        return NGX_ERROR;
    }
    sh->publishing = does.publish == NGX_OK;
    return does.publish;
}


ngx_autocert_shared_t *
ngx_autocert_shared_create(ngx_cycle_t *c, ngx_autocert_shared_conf_t *config,
    ngx_resolver_t *resolver, time_t renew_before, ngx_uint_t types)
{
    CHECK(c == &cycle && config == conf.shared && resolver == conf.resolver
          && renew_before == conf.renew_before && types == 1,
          "session uses the active config");
    return does.no_session ? NULL : &session;
}


void
ngx_autocert_shared_watch(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_answers_pt cb, void *data)
{
    CHECK(sh == &session, "the live shared session watches");
    sh->watch = cb;
    sh->watch_data = data;
    did.watches += cb != NULL;
}


void
ngx_autocert_shared_walk(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_walk_cb_t *callbacks, void *data)
{
    CHECK(sh == &session, "the live shared session walks");
    sh->walk = callbacks;
    sh->walk_data = data;
    did.walks++;
}


ngx_autocert_answers_t *
ngx_autocert_answers_create(ngx_log_t *log, ngx_shm_zone_t *http,
    ngx_shm_zone_t *alpn, ngx_uint_t (*own_token)(ngx_str_t *token))
{
    CHECK(log == &test_log && http == conf.challenge_zone
          && alpn == conf.alpn_zone, "copier uses the configured local zones");
    did.copies++;
    copier.own_token = own_token;
    return does.no_copier ? NULL : &copier;
}


void
ngx_autocert_answers_apply(void *data, ngx_uint_t n,
    ngx_autocert_shared_answer_t *answers)
{
    (void) n; (void) answers;
    CHECK(data == &copier && did.drops == 0, "watcher applies to a live copier");
}


void
ngx_autocert_answers_destroy(ngx_autocert_answers_t *copied)
{
    CHECK(copied == &copier && session.watch == NULL && did.locks == 0,
          "the watcher is detached and the lock is held while removing copies");
    did.drops++;
}


ngx_int_t
ngx_autocert_shared_answer_add(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_answer_t *answer,
    void (*done)(void *data, ngx_int_t rc), void *data, ngx_uint_t *id)
{
    ngx_autocert_order_t  *order = data;
    test_publication_t    *publication = &sh->answers[order->pqc != 0];

    CHECK(sh == &session && publication->id == 0
          && answer->name.data == order->domain.data
          && answer->challenge == order->challenge
          && answer->keyauth.data == order->keyauth.data,
          "answer submitted with its owning order and active challenge");
    did.adds++;
    if (does.add_answer != NGX_OK) {
        return does.add_answer;
    }
    *id = ++sh->answer_id;
    publication->id = *id;
    publication->done = done;
    publication->data = data;
    return NGX_OK;
}


ngx_int_t
ngx_autocert_shared_answer_refresh(ngx_autocert_shared_t *sh, ngx_uint_t id,
    void (*done)(void *data, ngx_int_t rc), void *data)
{
    test_publication_t *publication = &session.answers[0];

    CHECK(sh == &session && publication->id == id && id != 0
          && publication->done == NULL && publication->data == data,
          "confirmation addresses the accepted claimed answer");
    if (does.add_answer != NGX_OK) {
        return does.add_answer;
    }
    publication->done = done;
    publication->refresh = 1;
    return NGX_OK;
}


void
ngx_autocert_shared_answer_remove(ngx_autocert_shared_t *sh, ngx_uint_t id)
{
    ngx_uint_t  i;

    CHECK(sh == &session && id != 0, "remove from the owning session");
    for (i = 0; i < 2; i++) {
        if (sh->answers[i].id == id) {
            did.removes++;
            ngx_memzero(&sh->answers[i], sizeof(sh->answers[i]));
            return;
        }
    }
    CHECK(0, "remove only a live id");
}


static ngx_uint_t
complete_share(ngx_uint_t pqc, ngx_uint_t id, ngx_int_t rc)
{
    test_publication_t  *publication = &session.answers[pqc];
    test_publication_t   pending = *publication;

    if (id == 0 || pending.id != id || pending.done == NULL) {
        return 0;
    }
    publication->done = NULL;

    if (!pending.refresh && (rc == NGX_BUSY || rc == NGX_DECLINED)) {
        ngx_memzero(publication, sizeof(*publication));
    }

    pending.done(pending.data, rc);
    return 1;
}


void
ngx_autocert_shared_destroy(ngx_autocert_shared_t *sh)
{
    if (sh != NULL) {
        CHECK(sh->watch == NULL && ngx_autocert_answers == NULL
              && did.locks == 0, "copies are gone before session and lock");
        ngx_memzero(sh->answers, sizeof(sh->answers));
        end_job(sh);
        sh->publishing = 0;
    }
}


/* The order. */

static void ngx_autocert_order_issued(ngx_autocert_order_t *order,
    ngx_int_t rc);
static ngx_int_t ngx_autocert_order_launch(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_storable(ngx_autocert_order_t *order);
static void ngx_autocert_order_unpublish(ngx_autocert_order_t *order);
static void ngx_autocert_pqc_complete(ngx_autocert_order_t *order, ngx_int_t rc);
static void ngx_autocert_pqc_pause(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_pqc_resume(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_start_order_for(ngx_cycle_t *c,
    ngx_autocert_conf_t *acf, ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_uint_t key_type, ngx_uint_t runtime, ngx_uint_t pqc);


static void
ngx_autocert_order_delay(ngx_autocert_order_t *order, ngx_msec_t delay)
{
    CHECK(order->answer_shared && delay == 5000,
          "a confirmed answer defers the challenge response");
    did.delays++;
}


static ngx_int_t
ngx_autocert_order_respond(ngx_autocert_order_t *order)
{
    CHECK(order->answer_shared, "an uncertain unclaimed answer may continue");
    did.posts++;
    return NGX_OK;
}
static ngx_int_t ngx_autocert_order_may_commit(ngx_autocert_order_t *order);
static ngx_int_t native_resume(ngx_autocert_order_t *order, ngx_str_t *url,
    EVP_PKEY *key, time_t parked_at);
static void ngx_autocert_shared_claimed(void *data,
    ngx_autocert_shared_rc_e rc);


static ngx_int_t
started(ngx_autocert_order_t *order)
{
    CHECK(ngx_autocert_order_job.rec.plain.data == NULL,
          "no key of a record is left in memory");

    if (does.start != NGX_OK) {
        return does.start;
    }
    if (does.end_inline) {
        ngx_autocert_order_issued(order, NGX_ERROR);
        return NGX_OK;
    }
    order->pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, order->log);
    if (order->pool == NULL) {
        abort();
    }
    order->cert_key_pem.len = sizeof(NEW_KEY) - 1;
    order->cert_key_pem.data = ngx_palloc(order->pool, sizeof(NEW_KEY) - 1);
    ngx_memcpy(order->cert_key_pem.data, NEW_KEY, sizeof(NEW_KEY) - 1);
    ngx_str_set(&order->cert_chain, NEW_CHAIN);
    return NGX_OK;
}


ngx_int_t
ngx_autocert_order_start(ngx_autocert_order_t *order)
{
    did.starts++;
    return started(order);
}


ngx_int_t
ngx_autocert_order_resume(ngx_autocert_order_t *order, ngx_str_t *url,
    EVP_PKEY *key, time_t parked_at)
{
    (void) url; (void) key; (void) parked_at;
    did.resumes++;
    if (does.native_ca) {
        return native_resume(order, url, key, parked_at);
    }
    return started(order);
}


ngx_int_t
ngx_autocert_order_import(ngx_autocert_order_t *order, ngx_str_t *key,
    ngx_str_t *chain)
{
    ngx_autocert_seal_header_t  *header = import_header != NULL
                                 ? import_header
                                 : &ngx_autocert_order_job.rec.header;

    import_order = *order;
    CHECK(order->on_store == ngx_autocert_order_storable
          && order->data == &cycle, "the TLS library is asked about the pair");
    did.imports++;
    if (import_header != NULL) {
        CHECK(key->data == key_pem.data && key->len == key_pem.len
              && chain->len == 5 && memcmp(chain->data, "THEIR", 5) == 0,
              "the key and chain of the record");
    } else {
        CHECK(key->len == 3 && memcmp(key->data, "KEY", 3) == 0
              && chain->len == 5 && memcmp(chain->data, "CHAIN", 5) == 0,
              "the key and chain of the record");
    }
    if (does.import == NGX_OK) {
        pair.read_rc = NGX_OK;
        pair.key_id = EVP_PKEY_EC;
        pair.not_before = header->not_before;
        pair.not_after = header->leaf_after != 0 ? header->leaf_after
                                                 : header->not_after;
        pair.chain_ends = header->leaf_after != 0 ? header->not_after : 0;
    }
    return does.import;
}


void
ngx_autocert_order_free(ngx_autocert_order_t *order)
{
    CHECK(order->pqc || session.job == NULL, "the claim ends before its order");
    ngx_autocert_order_unpublish(order);
    if (order->pool != NULL) {
        if (does.native_ca) {
            EVP_PKEY_free(order->cert_key);
            order->cert_key = NULL;
        }
        ngx_memzero(order->cert_key_pem.data, order->cert_key_pem.len);
        did.wiped++;
        ngx_destroy_pool(order->pool);
        order->pool = NULL;
    }
}


/* The files. */

static ngx_int_t
ngx_autocert_name_paths(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, u_char *path, u_char *key_path)
{
    (void) c; (void) acf; (void) name; (void) key_type;
    ngx_cpystrn(path, (u_char *) chain_file, NGX_MAX_PATH);
    key_path[0] = '\0';
    return pair.path_rc;
}


ngx_int_t
ngx_http_autocert_cert_not_after(const char *path, time_t *out,
    ngx_http_autocert_leaf_info_t *info, const ngx_str_t *verify_name,
    const char *key_path, ngx_log_t *log)
{
    (void) path; (void) key_path; (void) log;
    CHECK(verify_name != NULL, "the pair must be for this name");
    if (pair.read_rc != NGX_OK) {
        return pair.read_rc;
    }
    ngx_memzero(info, sizeof(ngx_http_autocert_leaf_info_t));
    info->key_id = pair.key_id;
    info->started = !pair.not_started;
    info->not_before = pair.not_before;
    info->not_after = pair.not_after;
    *out = pair.chain_ends != 0 ? pair.chain_ends : pair.not_after;
    return NGX_OK;
}


ngx_int_t
ngx_http_autocert_reuse_cert_not_after(ngx_pool_t *pool, const char *path,
    time_t *out, ngx_http_autocert_leaf_info_t *info,
    const ngx_str_t *verify_name, const char *key_path,
    const ngx_str_t *anchor, ngx_log_t *log)
{
    CHECK(pool != NULL && anchor == &entry.ca_conf.issuance_certificate,
          "the whole chain is checked, with the issuance certificate");
    return ngx_http_autocert_cert_not_after(path, out, info, verify_name,
                                            key_path, log);
}


ngx_int_t
ngx_http_autocert_read_pem(ngx_pool_t *pool, int fd, off_t fsize,
    ngx_str_t *out)
{
    CHECK(pool != NULL && fd != -1 && fsize > 0, "the chain file is open");
    ngx_str_set(out, "CHAIN");
    chain_read.not_before = pair.not_before + does.flash;
    chain_read.not_after = pair.not_after + does.flash;
    chain_read.ends = (pair.chain_ends != 0 ? pair.chain_ends : pair.not_after)
                      + does.flash + does.flash_ends;
    return does.read_chain;
}


ngx_int_t
ngx_http_autocert_chain_not_after(const ngx_str_t *pem, time_t *out,
    ngx_http_autocert_leaf_info_t *info)
{
    CHECK(pem->len == 5 && memcmp(pem->data, "CHAIN", 5) == 0,
          "of the chain that was read");
    ngx_memzero(info, sizeof(ngx_http_autocert_leaf_info_t));
    info->key_id = pair.key_id;
    info->started = 1;
    info->not_before = chain_read.not_before;
    info->not_after = chain_read.not_after;
    *out = chain_read.ends;
    return NGX_OK;
}


/* The pool of a key goes: nobody can wipe the key after this. */
static void
key_pool_gone(void *data)
{
    key_pools++;
    key_pools_left += *(u_char *) data != 0;
}


ngx_int_t
ngx_http_autocert_read_key(ngx_pool_t *pool, const char *path, ngx_str_t *out,
    ngx_log_t *log)
{
    ngx_pool_cleanup_t  *cln;

    (void) path; (void) log;
    if (does.renew != 0) {      /* the files are replaced right now */
        pair.not_before += does.renew;
        pair.not_after += does.renew;
    }
    if (does.torn) {
        pair.read_rc = NGX_ABORT;
    }
    if (does.read_key == NGX_OK) {
        out->len = does.broken_key ? 3 : key_pem.len;
        out->data = ngx_pnalloc(pool, out->len);
        REQUIRE(out->data != NULL, "memory for the key");
        ngx_memcpy(out->data, key_pem.data, out->len);
        key_read = out->data;
        cln = ngx_pool_cleanup_add(pool, 0);
        REQUIRE(cln != NULL, "a look at the key when its pool goes");
        cln->handler = key_pool_gone;
        cln->data = key_read;
    }
    return does.read_key;
}


int
ngx_http_autocert_no_passphrase_cb(char *buf, int size, int rwflag, void *u)
{
    (void) buf; (void) size; (void) rwflag; (void) u;
    return -1;
}


ngx_int_t
ngx_autocert_serve_replaceable(void *serve, ngx_str_t *id, ngx_uint_t key_type,
    ngx_uint_t pqc, const ngx_str_t *chain_pem, EVP_PKEY *key, ngx_log_t *log)
{
    ngx_uint_t  theirs = chain_pem->len == 5
                         && memcmp(chain_pem->data, "THEIR", 5) == 0;

    if (theirs) {
        did.presents_theirs++;
    } else {
        did.presents++;
    }
    CHECK(serve == conf.serve && id->len == sizeof("a.example.com") - 1
          && key_type == P256 && !pqc && chain_pem->len == 5
          && EVP_PKEY_is_a(key, "EC"), "about a classical pair");
    CHECK(log->log_level == 0 && test_log.log_level != 0,
          "without the messages for a new pair");
    return theirs ? does.present_theirs : does.present;
}


static ngx_uint_t
ngx_autocert_name_due(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, time_t *next_at)
{
    time_t  ends = pair.chain_ends != 0 ? pair.chain_ends : pair.not_after;
    time_t  due = ngx_autocert_renew_at(acf->renew_before, pair.not_before,
                                        pair.not_after, ends, 1);

    (void) c; (void) name; (void) key_type;
    if (pair.read_rc != NGX_OK || due <= ngx_time()) {
        return 1;
    }
    *next_at = due;
    return 0;
}


/* The accounts here have no renewalInfo: as the real one without a hint. */
static ngx_int_t
ngx_autocert_classic_check(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type,
    ngx_autocert_ari_classic_t *hint, ngx_uint_t runtime, time_t *next_at)
{
    CHECK(state->account->renewal_info_url.len == 0 && hint == NULL
          && !runtime, "no renewal information to ask for");
    return ngx_autocert_name_due(c, acf, name, key_type, next_at);
}


/* The registry and the rest of the driver. */

ngx_int_t
ngx_autocert_get_conf(ngx_cycle_t *c, ngx_autocert_conf_t *out)
{
    (void) c;
    *out = conf;
    return conf_rc;
}


ngx_int_t
ngx_autocert_requests_set_state(ngx_shm_zone_t *zone, ngx_str_t *host,
    ngx_uint_t state, time_t next_eligible)
{
    (void) zone; (void) host;
    did.node_state = state;
    did.node_hold = next_eligible;
    return NGX_OK;
}


ngx_int_t
ngx_autocert_requests_state(ngx_shm_zone_t *zone, ngx_str_t *host)
{
    CHECK(zone == conf.requests_zone && zone != NULL && host->len != 0,
          "a runtime name is in the registry");
    return registry.state;
}


ngx_int_t
ngx_autocert_requests_list_issued(ngx_shm_zone_t *zone, ngx_pool_t *pool,
    ngx_array_t *out, ngx_uint_t max)
{
    ngx_uint_t  i;

    CHECK(zone == conf.requests_zone && zone != NULL && pool != NULL
          && max == 0, "all issued names are listed");
    for (i = 0; i < registry.n; i++) {
        *(ngx_str_t *) ngx_array_push(out) = registry.names[i];
    }
    return registry.n == 0 ? -1 : (ngx_int_t) registry.n;
}


ngx_int_t
ngx_autocert_requests_defer_reuse(ngx_shm_zone_t *zone, ngx_str_t *host,
    time_t next_eligible)
{
    return ngx_autocert_requests_set_state(zone, host,
               NGX_AUTOCERT_REQ_REQUESTED, next_eligible);
}


ngx_int_t
ngx_autocert_requests_record_issuance(ngx_shm_zone_t *zone, ngx_str_t *host,
    time_t next_eligible)
{
    if (does.issuance != NGX_OK) {
        return does.issuance;
    }
    return ngx_autocert_requests_set_state(zone, host, NGX_AUTOCERT_REQ_ISSUED,
                                           next_eligible);
}


void
ngx_autocert_metrics_order_done(ngx_cycle_t *c, ngx_str_t *name,
    ngx_uint_t key_type, ngx_int_t rc)
{
    (void) c; (void) name; (void) key_type; (void) rc;
    did.metrics++;
}


static void
ngx_autocert_runtime_marker_write(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *host)
{
    (void) c; (void) acf; (void) host;
    did.markers++;
}


static void
ngx_autocert_rt_fail_record(ngx_str_t *host, time_t now)
{
    (void) host; (void) now;
    did.fail_records++;
}


static void
ngx_autocert_rt_order_accounted(ngx_autocert_order_t *order)
{
    (void) order;
}


static void
ngx_autocert_account_settle(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    CHECK(acct == &account, "the account of the order");
    did.settles++;
    did.settle_rc = rc;
}


void
ngx_autocert_account_free(ngx_autocert_account_t *acct)
{
    (void) acct;
}


ngx_str_t
ngx_autocert_alpn_name(const ngx_str_t *identifier, u_char *buf)
{
    (void) buf;
    return *identifier;
}


ngx_uint_t
ngx_autocert_alpn_busy(ngx_shm_zone_t *zone, ngx_str_t *domain)
{
    (void) zone; (void) domain;
    return does.alpn_busy;
}


ngx_int_t
ngx_autocert_alpn_release(ngx_shm_zone_t *zone, ngx_str_t *domain, uint64_t id)
{
    (void) zone; (void) domain; (void) id;
    return NGX_OK;
}


ngx_int_t
ngx_autocert_challenge_remove(ngx_shm_zone_t *zone, ngx_str_t *token)
{
    (void) zone; (void) token;
    return NGX_OK;
}


static ngx_uint_t
ngx_autocert_pqc_alpn_busy(const ngx_autocert_conf_t *acf, const ngx_str_t *name)
{
    (void) acf; (void) name;
    return 0;
}


static void
ngx_autocert_sched_order_done(ngx_cycle_t *c)
{
    CHECK(c == &cycle && ngx_autocert_order == NULL
          && ngx_autocert_order_pool == NULL && !ngx_autocert_order_claimed,
          "the slot is free for the next name");
    did.turns++;
}


static void
ngx_autocert_sched_tighten(void)
{
    did.tightens++;
}


void
ngx_autocert_metrics_pq_order_done(ngx_cycle_t *c, ngx_str_t *name, ngx_int_t rc)
{
    (void) c; (void) name; (void) rc;
    did.pq_metrics++;
}


static ngx_uint_t  pq_due;     /* no usable PQ snapshot is stored */


static ngx_uint_t
ngx_autocert_pqc_due(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_autocert_ca_entry_t *entry,
    ngx_autocert_pqc_attempt_t *try)
{
    (void) c; (void) acf; (void) name; (void) entry; (void) try;
    return pq_due ? NGX_AUTOCERT_PQC_DUE : NGX_AUTOCERT_PQC_NOT_DUE;
}


/* The account here has no renewalInfo. */
static ngx_int_t
ngx_autocert_ari_fetch(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_autocert_pqc_attempt_t *try)
{
    (void) c; (void) acf; (void) state; (void) name; (void) try;
    abort();
}


static ngx_int_t
ngx_autocert_order_storable(ngx_autocert_order_t *order)
{
    (void) order;
    return NGX_OK;
}


static void
ngx_autocert_sched_rescan(void)
{
}


static void
ngx_autocert_sched_pump(ngx_cycle_t *c)
{
    (void) c;
}


static ngx_int_t
ngx_autocert_pqc_candidate(ngx_autocert_order_t *order, ngx_uint_t variant,
    const ngx_autocert_pqc_validation_t *validation)
{
    (void) order; (void) variant; (void) validation;
    return NGX_OK;
}


static ngx_autocert_parked_t  *parked_slot;
static ngx_autocert_parked_t  *ngx_autocert_parked[NGX_AUTOCERT_PARKED_MAX];
static ngx_int_t native_parked_add(ngx_autocert_order_t *order);
static ngx_autocert_parked_t **native_parked_find(ngx_autocert_ca_state_t *state,
    ngx_str_t *name, ngx_uint_t key_type);
static void native_parked_drop(time_t age);


static ngx_int_t
ngx_autocert_parked_add(ngx_autocert_order_t *order)
{
    (void) order;
    did.parks++;
    if (does.native_ca) {
        return native_parked_add(order);
    }
    return does.park_fails ? NGX_ERROR : NGX_OK;
}


static ngx_autocert_parked_t **
ngx_autocert_parked_find(ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_uint_t key_type)
{
    (void) name; (void) key_type;
    if (does.native_ca) {
        return native_parked_find(state, name, key_type);
    }
    CHECK(state == &states[0], "the CA of the order");
    if (!does.parked) {
        return NULL;
    }
    parked_slot = calloc(1, sizeof(ngx_autocert_parked_t));
    return &parked_slot;
}


static void
ngx_autocert_parked_drop(time_t age)
{
    (void) age;
    if (does.native_ca) {
        native_parked_drop(age);
    }
}


static void
ngx_autocert_kick_handler(ngx_event_t *ev)
{
    (void) ev;
    abort();
}


void
ngx_autocert_metrics_sync(ngx_cycle_t *c)
{
    CHECK(c == &cycle, "metrics sync belongs to the active cycle");
}


static void
ngx_autocert_driver_drop_ca_states(void)
{
}


static void
ngx_autocert_driver_cancel_timers(void)
{
    ngx_autocert_kick_timer.timer_set = 0;
}


void
ngx_autocert_acme_cancel_inflight(void)
{
}


void
ngx_autocert_driver_init_process(ngx_cycle_t *c)
{
    CHECK(c == &cycle && ngx_autocert_lock_fd == -1,
          "reloaded driver starts after releasing its old lock");
}


/* What the runtime pump asks. The one node of the registry is in `did`: it is
 * absent (0) until the host is asked for, which is at once here. */

ngx_int_t
ngx_autocert_requests_drain_idle_driver(ngx_shm_zone_t *zone, ngx_pool_t *pool,
    ngx_array_t *out, time_t ttl)
{
    ngx_str_t  *host;

    (void) zone; (void) pool; (void) ttl;
    if (did.node_state == NGX_AUTOCERT_REQ_PENDING
        || did.node_hold > ngx_time())
    {
        return 0;
    }
    host = ngx_array_push(out);
    REQUIRE(host != NULL, "room for a host");
    ngx_str_set(host, "a.example.com");
    did.node_state = NGX_AUTOCERT_REQ_PENDING;
    return 1;
}


ngx_int_t
ngx_autocert_requests_gc(ngx_shm_zone_t *zone, time_t ttl, ngx_pool_t *pool,
    ngx_array_t *out)
{
    (void) zone; (void) ttl; (void) pool; (void) out;
    return 0;
}


ngx_int_t
ngx_autocert_requests_requeue_issued(ngx_shm_zone_t *zone, ngx_str_t *host)
{
    (void) zone; (void) host;
    return NGX_DECLINED;
}


static void
ngx_autocert_runtime_marker_remove(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *host)
{
    (void) c; (void) acf; (void) host;
}


static ngx_uint_t
ngx_autocert_name_is_config(ngx_str_t *host, ngx_str_t **covering)
{
    (void) host; (void) covering;
    return 0;
}


static ngx_int_t
ngx_autocert_name_check(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, ngx_uint_t *available,
    ngx_pool_t *reuse_pool, const ngx_str_t *issuance_anchor,
    ngx_int_t *read_result, time_t *next_at, ngx_autocert_ari_leaf_t *leaf)
{
    (void) c; (void) acf; (void) name; (void) key_type; (void) available;
    (void) reuse_pool; (void) issuance_anchor; (void) read_result;
    (void) next_at; (void) leaf;
    abort();
}


static ngx_int_t
ngx_autocert_runtime_reuse(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *host, ngx_uint_t key_type)
{
    (void) c; (void) acf; (void) host; (void) key_type;
    return NGX_DECLINED;
}


/* No rate cap: only the hold under test may keep the orders apart. */
static ngx_uint_t
ngx_autocert_rt_order_at_cap(time_t now)
{
    (void) now;
    return 0;
}


static ngx_uint_t
ngx_autocert_rt_fail_at_cap(ngx_str_t *host, time_t now)
{
    (void) host; (void) now;
    return 0;
}


static ngx_autocert_rt_fail_t *
ngx_autocert_rt_fail_find(ngx_str_t *host)
{
    (void) host;
    return NULL;
}


/* What to fail while a record is written, and the record at that moment. */
static enum {
    RECORD_OK, RECORD_WRITE, RECORD_FSYNC, RECORD_RENAME,
    RECORD_DIRSYNC, RECORD_PARENTSYNC
} record_fault;
static const char  *record_path;
/* The flushes and the rename, in order: the file f, the rename r, the record
 * directory D, the store root P. */
static char         record_calls[8];
static const char  *record_dir, *record_root;


static void
record_call(char what)
{
    size_t  n = strlen(record_calls);

    if (n < sizeof(record_calls) - 1) {
        record_calls[n] = what;
        record_calls[n + 1] = '\0';
    }
}


static ngx_uint_t
record_is(int fd, const char *path)
{
    struct stat  a, b;

    return path != NULL && fstat(fd, &a) == 0 && stat(path, &b) == 0
           && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}


static int
record_sync_dir(int fd)
{
    char  what = record_is(fd, record_dir) ? 'D'
                 : record_is(fd, record_root) ? 'P' : '?';

    record_call(what);
    if ((what == 'D' && record_fault == RECORD_DIRSYNC)
        || (what == 'P' && record_fault == RECORD_PARENTSYNC))
    {
        errno = EIO;
        return -1;
    }
    return ngx_autocert_sync_dir(fd);
}
static char         record_then[32];


static ssize_t
record_write(int fd, const void *buf, size_t n)
{
    FILE  *f;

    ngx_memzero(record_then, sizeof(record_then));
    f = record_path != NULL ? fopen(record_path, "r") : NULL;
    if (f != NULL) {
        (void) !fread(record_then, 1, sizeof(record_then) - 1, f);
        (void) fclose(f);
    }

    /* The disk is full after some of it. */
    return write(fd, buf, record_fault == RECORD_WRITE ? n - 1 : n);
}


static int
record_fsync(int fd)
{
    record_call('f');
    if (record_fault == RECORD_FSYNC) {
        errno = EIO;
        return -1;
    }
    return fsync(fd);
}


static int
record_renameat(int from_fd, const char *from, int to_fd, const char *to)
{
    record_call('r');
    if (record_fault == RECORD_RENAME) {
        errno = EIO;
        return -1;
    }
    return renameat(from_fd, from, to_fd, to);
}


#undef ngx_autocert_write
#define ngx_autocert_write  record_write
#undef ngx_autocert_fsync
#define ngx_autocert_fsync  record_fsync
#define renameat            record_renameat
#define ngx_autocert_sync_dir  record_sync_dir
#include "shared_gate_refused.inc"
#undef ngx_autocert_sync_dir
#undef renameat
#undef ngx_autocert_fsync
#define ngx_autocert_fsync(fd)        fsync(fd)
#undef ngx_autocert_write
#define ngx_autocert_write(fd, b, n)  write(fd, b, n)


static int
close_driver_lock(int fd)
{
    if (fd != 42) {
        return close(fd);       /* a file that the walk has read */
    }

    CHECK(ngx_autocert_answers == NULL
          && ngx_autocert_shared == NULL && ngx_autocert_order == NULL
          && ngx_autocert_pqc_paused == NULL, "teardown precedes lock handover");
    did.locks++;
    return 0;
}


#undef ngx_autocert_close
#define ngx_autocert_close close_driver_lock
#undef ngx_add_timer
#define ngx_add_timer(ev, delay) ((ev)->timer_set = 1, (void) (delay))

#include "shared_gate.inc"
#undef ngx_autocert_close
#define ngx_autocert_close close
#include "shared_gate_parked_ca.inc"


/* Forget what happened, and start with an empty slot and a claim to get. */
static void
reset(void)
{
    ngx_memzero(&did, sizeof(did));
    ngx_memzero(&does, sizeof(does));
    ngx_memzero(&session, sizeof(session));
    ngx_memzero(backoff, sizeof(backoff));
    ngx_memzero(&attempt, sizeof(attempt));
    ngx_memzero(&ngx_autocert_shared_told, sizeof(ngx_autocert_shared_told));
    states[0].pqc_retry_after = 0;
    ngx_autocert_shared = &session;
    ngx_autocert_sched_cur = 1;
    ngx_autocert_sched_classic_at = NGX_MAX_TIME_T_VALUE;
    ngx_autocert_sched_due_at = NGX_MAX_TIME_T_VALUE;
    conf_rc = NGX_OK;
    pair.not_started = 0;
    import_header = NULL;
    key_pools = key_pools_left = 0;
    ngx_memzero(&registry, sizeof(registry));
}


/* The first end on the path of the pair. */
static time_t
path_ends(void)
{
    return pair.chain_ends != 0 ? pair.chain_ends : pair.not_after;
}


/* A pair of 90 days that has `left` seconds to go. */
static void
have_pair(time_t left)
{
    pair.path_rc = pair.read_rc = NGX_OK;
    pair.key_id = EVP_PKEY_EC;
    pair.not_after = T0 + left;
    pair.not_before = pair.not_after - 90 * DAY;
    pair.chain_ends = 0;
}


static ngx_int_t
launch(ngx_uint_t runtime)
{
    ngx_str_t  host = ngx_string("a.example.com");

    return ngx_autocert_start_order_for(&cycle, &conf, &states[0], &host, P256,
                                        runtime, 0);
}


/* The order that runs, which must be there. */
static ngx_autocert_order_t *
running_order(void)
{
    REQUIRE(ngx_autocert_order != NULL, "an order runs");
    return ngx_autocert_order;
}


/* The store answers for the job that waits. */
static void
answer(ngx_autocert_shared_rc_e rc, ngx_msec_t wait, ngx_uint_t fails)
{
    ngx_autocert_shared_job_t  *job = session.job;

    REQUIRE(job == &ngx_autocert_order_job, "an order waits for its claim");
    job->pending = 0;
    job->wait = wait;
    job->fails = fails;
    session.claimed = rc == NGX_AUTOCERT_SHARED_ORDER
                      || rc == NGX_AUTOCERT_SHARED_RECORD;
    if (!session.claimed) {
        end_job(&session);
    }
    job->handler(job->data, rc);
}


/* End what is left, so that the next case has an empty slot. */
static void
clean(void)
{
    ngx_autocert_driver_drop_shared();
    ngx_autocert_driver_drop_order();
}


/* The name is looked at again at `until`, and nobody was asked to order it. */
static void
is_held(ngx_uint_t runtime, time_t until)
{
    CHECK(ngx_autocert_order == NULL && did.turns == 1, "the turn is over");
    CHECK(did.starts == 0 && did.resumes == 0, "no order");
    CHECK(did.metrics == 0 && did.fail_records == 0, "not a failure");
    CHECK(did.holds == 0, "other hosts are not held");
    if (runtime) {
        CHECK(did.node_state == NGX_AUTOCERT_REQ_REQUESTED
              && did.node_hold == until, "the node waits until then");
        CHECK(backoff[1].next_eligible == 0, "no configured name is held");
    } else {
        CHECK(backoff[1].next_eligible == until && backoff[1].fails == 0,
              "the name waits until then");
        CHECK(ngx_autocert_sched_classic_at == until, "a scan comes then");
        CHECK(did.node_state == 0, "no node changes");
    }
}


/* What the stored pair is, and whether it lets a host order without a claim. */
static const struct {
    const char  *name;
    time_t       left;
    ngx_int_t    read_rc, path_rc;
    int          key_id;
    ngx_uint_t   usable, urgent;
} pairs[] = {
    { "no pair", 0, NGX_DECLINED, NGX_OK, EVP_PKEY_EC, 0, 0 },
    { "unreadable", 0, NGX_ERROR, NGX_OK, EVP_PKEY_EC, 0, 0 },
    { "bad pair", 0, NGX_ABORT, NGX_OK, EVP_PKEY_EC, 0, 0 },
    { "no path", 0, NGX_OK, NGX_DECLINED, EVP_PKEY_EC, 0, 0 },
    { "RSA pair in the EC slot", 0, NGX_OK, NGX_OK, EVP_PKEY_RSA, 0, 0 },
    { "just due", WINDOW, NGX_OK, NGX_OK, EVP_PKEY_EC, 1, 0 },
    { "half", WINDOW / 2, NGX_OK, NGX_OK, EVP_PKEY_EC, 1, 0 },
    { "above a quarter", WINDOW / 4 + 1, NGX_OK, NGX_OK, EVP_PKEY_EC, 1, 0 },
    { "a quarter", WINDOW / 4, NGX_OK, NGX_OK, EVP_PKEY_EC, 1, 1 },
    { "last second", 1, NGX_OK, NGX_OK, EVP_PKEY_EC, 1, 1 },
    { "expired", -DAY, NGX_OK, NGX_OK, EVP_PKEY_EC, 1, 1 }
};

/* How the store says no. The last three answer within the launch. */
static const struct {
    const char                *name;
    ngx_int_t                  claim;
    ngx_uint_t                 session;
    ngx_autocert_shared_rc_e   rc;
} nos[] = {
    { "busy", NGX_OK, 1, NGX_AUTOCERT_SHARED_BUSY },
    { "down", NGX_OK, 1, NGX_AUTOCERT_SHARED_DOWN },
    { "foreign", NGX_OK, 1, NGX_AUTOCERT_SHARED_FOREIGN },
    { "known to be down", NGX_DECLINED, 1, NGX_AUTOCERT_SHARED_DOWN },
    { "no session", NGX_DECLINED, 0, NGX_AUTOCERT_SHARED_DOWN },
    { "session at work", NGX_BUSY, 1, NGX_AUTOCERT_SHARED_BUSY }
};


static void
test_gate(void)
{
    char        where[128];
    time_t      wait;
    ngx_int_t   rc;
    ngx_uint_t  p, n, runtime, orders;

    for (p = 0; p < sizeof(pairs) / sizeof(pairs[0]); p++) {
    for (n = 0; n < sizeof(nos) / sizeof(nos[0]); n++) {
    for (runtime = 0; runtime < 2; runtime++) {
        snprintf(where, sizeof(where), "%s, %s%s", pairs[p].name, nos[n].name,
                 runtime ? ", runtime" : "");
        at = where;
        reset();
        have_pair(pairs[p].left);
        pair.read_rc = pairs[p].read_rc;
        pair.path_rc = pairs[p].path_rc;
        pair.key_id = pairs[p].key_id;
        does.claim = nos[n].claim;
        ngx_autocert_shared = nos[n].session ? &session : NULL;
        orders = pairs[p].urgent && nos[n].rc != NGX_AUTOCERT_SHARED_BUSY;

        rc = launch(runtime);
        CHECK(did.claims == nos[n].session, "the store is asked first");

        if (nos[n].claim == NGX_OK) {
            CHECK(rc == NGX_OK && did.starts == 0, "no order before the answer");
            CHECK(launch(runtime) == NGX_ERROR, "one order at a time");
            answer(nos[n].rc, 3600 * 1000, 0);
        }

        CHECK(did.told_none == (!pairs[p].usable
                                && nos[n].rc != NGX_AUTOCERT_SHARED_BUSY),
              "a name without a certificate is reported");
        CHECK(did.told_warn
              == (orders && nos[n].rc != NGX_AUTOCERT_SHARED_FOREIGN),
              "an order without a claim is reported for a store that is down");
        CHECK(did.told_warn_foreign
              == (orders && nos[n].rc == NGX_AUTOCERT_SHARED_FOREIGN),
              "and for a record that cannot be opened by its own cause");
        CHECK(did.told_foreign == (nos[n].rc == NGX_AUTOCERT_SHARED_FOREIGN),
              "a key we lack is reported");
        CHECK(did.releases == 0 && did.holds == 0, "there is no claim to end");

        if (orders) {
            CHECK(ngx_autocert_order != NULL && did.starts == 1,
                  "ordered without a claim");
            CHECK(ngx_autocert_order != NULL
                  && ngx_autocert_order->may_commit == NULL,
                  "which nobody can refuse");
        } else if (nos[n].claim == NGX_OK) {
            wait = nos[n].rc == NGX_AUTOCERT_SHARED_FOREIGN ? 600 : 30;
            is_held(runtime, T0 + wait + JITTER);
        } else {
            CHECK(rc == NGX_DECLINED && ngx_autocert_order == NULL
                  && ngx_autocert_order_pool == NULL && did.starts == 0,
                  "the caller holds the name");
        }
        clean();
    }
    }
    }
}


/* Behind a claim: as long as it lasts, at most 30 s and at least 1 s. */
static void
test_busy_wait(void)
{
    ngx_uint_t  i;

    static const struct {
        ngx_msec_t  wait;
        time_t      seconds;
    } waits[] = {
        { 0, 1 }, { 1, 1 }, { 1000, 1 }, { 1001, 2 }, { 12000, 12 },
        { 29000, 29 }, { 29001, 30 }, { 30000, 30 }, { 30001, 30 },
        { 90000, 30 }, { 86400000, 30 }, { (ngx_msec_t) -1, 30 }
    };

    for (i = 0; i < sizeof(waits) / sizeof(waits[0]); i++) {
        at = "busy wait";
        reset();
        have_pair(-DAY);
        CHECK(launch(i % 2) == NGX_OK, "a claim is asked");
        answer(NGX_AUTOCERT_SHARED_BUSY, waits[i].wait, 0);
        is_held(i % 2, T0 + waits[i].seconds + JITTER);
        clean();
    }
}


/* The window of a short certificate is a third of its life. */
static void
test_short_pair(void)
{
    at = "certificate of 6 days";
    reset();
    have_pair(DAY / 2 + 1);
    pair.not_before = pair.not_after - 6 * DAY;
    does.claim = NGX_DECLINED;
    CHECK(launch(0) == NGX_DECLINED, "above a quarter of 2 days");
    pair.not_before--;
    pair.not_after--;
    CHECK(launch(0) == NGX_OK && did.starts == 1, "a quarter of 2 days");
    clean();
}


/* The leaf has 68 days left. The chain that ends in 2 days counts: its window
 * is a third of the 24 days since the start of the leaf. */
static void
test_short_chain(void)
{
    at = "chain that ends before the leaf";
    reset();
    have_pair(68 * DAY);
    does.claim = NGX_DECLINED;
    CHECK(launch(0) == NGX_DECLINED, "the leaf alone can wait");
    pair.chain_ends = T0 + 2 * DAY + 1;
    CHECK(launch(0) == NGX_DECLINED, "above a quarter of 8 days");
    pair.chain_ends--;
    CHECK(launch(0) == NGX_OK && did.starts == 1, "a quarter of 8 days");
    clean();
}


/* Each kind of trouble is logged once an hour, for all names together. */
static void
test_tell(void)
{
    ngx_uint_t  i;

    at = "once an hour";
    reset();
    does.claim = NGX_DECLINED;
    for (i = 0; i < 3; i++) {
        clock_now.sec = T0 + (i == 0 ? 0 : i == 1 ? 3599 : 3600);
        pair.read_rc = NGX_DECLINED;
        CHECK(launch(i % 2) == NGX_DECLINED, "no certificate, no order");
        have_pair(1);
        CHECK(launch(0) == NGX_OK, "nearly expired");
        ngx_autocert_order_issued(running_order(), NGX_OK);
        CHECK(did.told_none == 1 + i / 2 && did.told_warn == 1 + i / 2,
              "again after an hour, not before");
    }

    does.claim = NGX_OK;
    for (i = 0; i < 2; i++) {
        CHECK(launch(0) == NGX_OK, "a claim is asked");
        answer(NGX_AUTOCERT_SHARED_FOREIGN, 0, 0);
        ngx_autocert_order_issued(running_order(), NGX_OK);
    }
    CHECK(did.told_foreign == 1 && did.told_warn == 2
          && did.told_warn_foreign == 0,
          "an unknown key has its own hour, the order has not");
    clock_now.sec = T0;
    clean();
}


/* An order that has its claim, after `fails` failures of all hosts. */
static ngx_autocert_order_t *
claimed(ngx_uint_t runtime, ngx_uint_t fails)
{
    reset();
    CHECK(launch(runtime) == NGX_OK, "a claim is asked");
    answer(NGX_AUTOCERT_SHARED_ORDER, 0, fails);
    CHECK(did.starts == 1, "the order starts");
    return running_order();
}


static void
is_ended(unsigned releases, unsigned holds)
{
    CHECK(ngx_autocert_order == NULL && did.turns == 1, "the turn is over");
    CHECK(did.releases == releases && did.holds == holds
          && did.publishes == 0, "the claim ends in the right way");
}


/* The new certificate went to the shared store, which ends the claim. */
static void
is_published(void)
{
    CHECK(ngx_autocert_order == NULL && did.turns == 1, "the turn is over");
    CHECK(did.publishes == 1 && did.releases == 0 && did.holds == 0,
          "published once, and nothing else ends the claim");
    CHECK(did.not_before == pair.not_before
          && did.not_after == path_ends()
          && did.leaf_after == (pair.chain_ends != 0 ? pair.not_after : 0),
          "with the validity of the stored pair");
    CHECK(did.wiped == 1, "the key of the order is wiped");
}


static void
test_may_commit(void)
{
    ngx_autocert_order_t  *order;

    at = "may commit";
    order = claimed(0, 0);
    REQUIRE(order->may_commit != NULL, "a claimed order asks before it commits");
    CHECK(order->may_commit(order) == NGX_OK, "with the claim");
    session.lost = 1;
    CHECK(order->may_commit(order) != NGX_OK, "not after it was lost");
    session.lost = 0;
    ngx_autocert_order_claimed = 0;
    CHECK(order->may_commit(order) != NGX_OK, "not without a claim");
    ngx_autocert_order_claimed = 1;
    ngx_autocert_shared = NULL;
    CHECK(order->may_commit(order) != NGX_OK, "not without a session");
    ngx_autocert_shared = &session;
    clean();
}


static void
test_success(void)
{
    ngx_uint_t             runtime;
    ngx_autocert_order_t  *order;

    for (runtime = 0; runtime < 2; runtime++) {
        at = runtime ? "issued, runtime" : "issued";
        order = claimed(runtime, 3);
        backoff[1].fails = 2;
        have_pair(90 * DAY);
        ngx_autocert_order_issued(order, NGX_OK);
        is_published();
        CHECK(did.told_large == 0 && did.told_unpublished == 0,
              "the session tells how it ends");
        CHECK(did.settles == 1 && did.settle_rc == NGX_OK,
              "the account settles once successfully");
        if (runtime) {
            CHECK(did.node_state == NGX_AUTOCERT_REQ_ISSUED
                  && did.markers == 1, "the node is issued");
        } else {
            CHECK(backoff[1].fails == 0 && did.metrics == 1, "counts end");
        }
    }
}


/* A certificate our TLS library refuses was stored, as none here works. It
 * stays on this host, and the others wait as after a failure. */
static void
test_unservable(void)
{
    ngx_uint_t             runtime;
    ngx_autocert_order_t  *order;

    for (runtime = 0; runtime < 2; runtime++) {
        at = runtime ? "unservable, runtime" : "unservable";
        order = claimed(runtime, 3);
        backoff[1].fails = 2;
        have_pair(90 * DAY);
        order->unservable = 1;
        ngx_autocert_order_issued(order, NGX_OK);
        is_ended(0, 1);
        CHECK(did.hold_fails == 4 && did.hold_ms == 480 * 1000,
              "the other hosts wait");
        CHECK(did.told_unservable == 1 && did.told_err == 0, "the log says it");
        CHECK(did.settles == 1 && did.settle_rc == NGX_OK,
              "the CA did its part");
        if (runtime) {
            CHECK(did.node_state == NGX_AUTOCERT_REQ_ISSUED,
                  "the node is issued");
        } else {
            CHECK(backoff[1].fails == 0, "no failure of this host");
        }

        /* It must also be renewed at once: held back here and there. */
        at = runtime ? "unservable and due, runtime" : "unservable and due";
        order = claimed(runtime, 3);
        backoff[1].fails = 2;
        have_pair(DAY);
        order->unservable = 1;
        ngx_autocert_order_issued(order, NGX_OK);
        is_ended(0, 1);
        CHECK(did.hold_fails == 4 && did.told_unservable == 1,
              "the other hosts wait");
        CHECK(runtime ? did.fail_records == 1
                      : backoff[1].fails == 3
                        && backoff[1].next_eligible == T0 + 240,
              "and this host waits longer");
    }
}


/* A new certificate that is due at once by its own dates must not be ordered
 * again on every sweep. The other hosts still get it. If only its chain has
 * ended it is not due yet, and nothing is counted. */
static void
test_success_still_due(void)
{
    ngx_uint_t             i, runtime;
    ngx_autocert_order_t  *order;

    for (runtime = 0; runtime < 2; runtime++) {
        at = runtime ? "issued but due, runtime" : "issued but due";
        for (i = 0; i < 3; i++) {
            order = claimed(runtime, 0);
            backoff[1].fails = i;
            have_pair(DAY);
            ngx_autocert_order_issued(order, NGX_OK);
            is_published();
            CHECK(did.settles == 1 && did.settle_rc == NGX_OK,
                  "the account settles successfully");
            if (runtime) {
                CHECK(did.fail_records == 1 && did.markers == 1
                      && did.node_state == NGX_AUTOCERT_REQ_ISSUED,
                      "issued, and counted against the host");
            } else {
                CHECK(did.metrics == 1 && backoff[1].fails == i + 1
                      && backoff[1].next_eligible == T0 + (60 << i),
                      "each time a longer wait");
            }
        }

        order = claimed(runtime, 0);
        backoff[1].fails = 3;
        backoff[1].next_eligible = T0 + 240;
        have_pair(90 * DAY);
        pair.chain_ends = T0;
        ngx_autocert_order_issued(order, NGX_OK);
        is_published();
        CHECK(did.fail_records == 0, "not due: nothing counted");
        CHECK(runtime || (backoff[1].fails == 0
                          && backoff[1].next_eligible == 0),
              "not due: the wait ends");
    }
}


/* The certificate is stored here, whatever comes of its publishing. */
static void
test_publish(void)
{
    ngx_uint_t             i, runtime;
    ngx_autocert_order_t  *order;

    static const struct {
        const char  *name;
        ngx_int_t    publish, conf;
        unsigned     large, unpublished;
    } cases[] = {
        { "publish", NGX_OK, NGX_OK, 0, 0 },
        { "too large to publish", NGX_DECLINED, NGX_OK, 1, 0 },
        { "cannot be sealed", NGX_ERROR, NGX_OK, 0, 1 },
        { "publish without a configuration", NGX_OK, NGX_ERROR, 0, 1 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    for (runtime = 0; runtime < 2; runtime++) {
        at = cases[i].name;
        order = claimed(runtime, 0);
        have_pair(90 * DAY);
        does.publish = cases[i].publish;
        conf_rc = cases[i].conf;
        ngx_autocert_order_issued(order, NGX_OK);
        if (conf_rc == NGX_OK) {
            is_published();
        }
        CHECK(did.publishes == 1 && did.releases == 0 && did.holds == 0,
              "the claim ends in the publish");
        CHECK(did.told_large == cases[i].large
              && did.told_unpublished == cases[i].unpublished
              && did.told_err == 0, "one line says why not");
        CHECK(did.settles == 1 && did.settle_rc == NGX_OK,
              "the account settles once successfully");
        CHECK(did.fail_records == 0
              && backoff[1].fails == 0 && backoff[1].next_eligible == 0,
              "the order has worked");

        /* The next name waits, also one that may do without a claim. */
        conf_rc = NGX_OK;
        have_pair(1);
        CHECK(ngx_autocert_order_publishing()
              == (cases[i].publish == NGX_OK && cases[i].conf == NGX_OK),
              "whether a publish runs");
        if (ngx_autocert_order_publishing()) {
            CHECK(launch(runtime) == NGX_DECLINED && did.claims == 2
                  && ngx_autocert_order == NULL && did.starts == 1
                  && did.told_warn == 0, "no order during a publish");
            session.publishing = 0;
        }
        CHECK(launch(runtime) == NGX_OK && ngx_autocert_order != NULL,
              "a claim is asked after it");
        clean();
        CHECK(!ngx_autocert_order_publishing(), "no session, no publish");
    }
    }

    for (runtime = 0; runtime < 2; runtime++) {
        at = "the claim is lost after the last step at the CA";
        order = claimed(runtime, 0);
        session.lost = 1;
        have_pair(90 * DAY);
        ngx_autocert_order_issued(order, NGX_OK);
        is_published();

        at = "issued without a claim";
        reset();
        have_pair(1);
        CHECK(launch(runtime) == NGX_OK, "a claim is asked");
        answer(runtime ? NGX_AUTOCERT_SHARED_FOREIGN
                       : NGX_AUTOCERT_SHARED_DOWN, 0, 0);
        CHECK(did.starts == 1, "ordered all the same");
        have_pair(90 * DAY);
        ngx_autocert_order_issued(running_order(), NGX_OK);
        is_ended(0, 0);
    }
}


/* The hosts count failures together; the CA's own wait goes first. */
static void
test_failure(void)
{
    ngx_uint_t             i, runtime;
    ngx_autocert_order_t  *order;

    static const struct {
        ngx_uint_t  local, shared;
        time_t      retry_after;
        ngx_uint_t  local_after;
        time_t      held, node_held;    /* a node has its own count */
    } cases[] = {
        { 0, 0, 0, 1, 60, 60 },
        { 0, 4, 0, 5, 960, 960 },
        { 6, 1, 0, 7, 3600, 120 },
        { 0, 20, 0, 21, 3600, 3600 },
        { 0, 0, 30, 1, 60, 60 },
        { 0, 1, 1800, 2, 1800, 1800 },
        { 0, 0, DAY, 1, DAY, DAY },
        { 0, 0, 30 * DAY, 1, 30 * DAY, 30 * DAY }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    for (runtime = 0; runtime < 2; runtime++) {
        at = runtime ? "failed, runtime" : "failed";
        order = claimed(runtime, cases[i].shared);
        backoff[1].fails = cases[i].local;
        if (cases[i].retry_after != 0) {
            order->retry_after = T0 + cases[i].retry_after;
        }
        ngx_autocert_order_issued(order, NGX_ERROR);
        is_ended(0, 1);
        CHECK(did.hold_fails == cases[i].shared + 1, "one more failure");
        if (runtime) {
            CHECK(did.hold_ms == (ngx_msec_t) cases[i].node_held * 1000,
                  "the other hosts wait as long");
            CHECK(did.node_state == NGX_AUTOCERT_REQ_FAILED
                  && did.node_hold == T0 + cases[i].node_held
                  && did.fail_records == 1, "the node waits");
        } else {
            CHECK(did.hold_ms == (ngx_msec_t) cases[i].held * 1000,
                  "the other hosts wait as long");
            CHECK(backoff[1].fails == cases[i].local_after
                  && backoff[1].next_eligible == T0 + cases[i].held
                  && did.metrics == 1, "the name waits");
        }
    }
    }
}


static void
test_parked(void)
{
    ngx_uint_t             runtime, fails;
    ngx_autocert_order_t  *order;

    for (runtime = 0; runtime < 2; runtime++) {
    for (fails = 0; fails < 2; fails++) {
        at = fails ? "no place to wait for the CA" : "waits for the CA";
        order = claimed(runtime, 2);
        does.park_fails = fails;
        order->retry_after = T0 + 7200;
        ngx_autocert_order_issued(order, NGX_AGAIN);
        is_ended(0, 1);
        CHECK(did.parks == 1 && did.hold_fails == 2 + fails
              && did.hold_ms == 7200 * 1000, "the hosts wait for the CA");
        CHECK(did.metrics + did.fail_records == fails,
              "waiting is no failure");
    }

        at = "goes on after the CA's wait";
        reset();
        does.parked = 1;
        CHECK(launch(runtime) == NGX_OK, "a claim is asked");
        answer(NGX_AUTOCERT_SHARED_ORDER, 0, 0);
        CHECK(did.resumes == 1 && did.starts == 0 && ngx_autocert_order != NULL
              && ngx_autocert_order->may_commit != NULL
              && ngx_autocert_order->may_commit(ngx_autocert_order) == NGX_OK,
              "the CA has its CSR; a fresh commitment still needs the claim");
        have_pair(90 * DAY);
        ngx_autocert_order_issued(running_order(), NGX_OK);
        is_published();
    }
}


/* A claim that was lost ends the order; nobody has failed. */
static void
test_refused(void)
{
    ngx_uint_t             runtime;
    ngx_autocert_order_t  *order;

    for (runtime = 0; runtime < 2; runtime++) {
        at = runtime ? "refused, runtime" : "refused";
        order = claimed(runtime, 2);
        session.lost = 1;
        REQUIRE(order->may_commit != NULL, "a claimed order asks first");
        order->refused = order->may_commit(order) != NGX_OK;
        did.starts = 0;
        ngx_autocert_order_issued(order, NGX_ERROR);
        is_held(runtime, T0 + 30 + JITTER);
        is_ended(1, 0);
        CHECK(did.told_lost == 1 && did.told_err == 0, "a warning");
        CHECK(did.settles == 1 && did.settle_rc == NGX_ERROR,
              "the account settles without a CA result");
    }
}


/* An order that does not start, or that ends before the launch returns. */
static void
test_launch(void)
{
    ngx_uint_t  runtime, i, fails;

    for (runtime = 0; runtime < 2; runtime++) {
    for (i = 0; i < 4; i++) {
        at = i < 2 ? "with a claim" : "without a claim";
        reset();
        have_pair(1);
        does.start = i % 2 ? NGX_OK : NGX_ERROR;
        does.end_inline = i % 2;
        CHECK(launch(runtime) == NGX_OK, "a claim is asked");
        answer(i < 2 ? NGX_AUTOCERT_SHARED_ORDER : NGX_AUTOCERT_SHARED_DOWN,
               0, 1);
        is_ended(0, i < 2);
        fails = i < 2 ? 2 : 1;
        CHECK(did.starts == 1 && did.metrics + did.fail_records == 1,
              "one failure");
        CHECK(i >= 2 || did.hold_fails == fails, "for all hosts");
        CHECK(runtime || backoff[1].fails == fails, "and for this one");
    }

        /* The store is known to be down: the caller counts the failure. */
        at = "without a claim";
        reset();
        have_pair(1);
        does.claim = NGX_DECLINED;
        does.start = NGX_ERROR;
        CHECK(launch(runtime) == NGX_ERROR && ngx_autocert_order == NULL
              && ngx_autocert_order_pool == NULL && did.turns == 0,
              "the slot is free");

        at = "no memory for a claim";
        reset();
        have_pair(1);
        does.claim = NGX_ERROR;
        CHECK(launch(runtime) == NGX_ERROR && ngx_autocert_order == NULL
              && ngx_autocert_order_pool == NULL && did.starts == 0,
              "no order");
    }
}


/* ML-DSA-65 orders and hosts without a store do not ask. */
static void
test_no_store(void)
{
    ngx_str_t                    host = ngx_string("a.example.com");
    ngx_autocert_shared_conf_t  *shared = conf.shared;

    at = "no store";
    reset();
    CHECK(ngx_autocert_start_order_for(&cycle, &conf, &states[0], &host, P256,
                                       0, 1)
          == NGX_OK && did.claims == 0 && did.starts == 1
          && running_order()->handler == ngx_autocert_pqc_complete,
          "an ML-DSA-65 order has no claim, and an end of its own");
    clean();
    reset();
    conf.shared = NULL;
    CHECK(launch(0) == NGX_OK && did.claims == 0 && did.starts == 1
          && running_order()->may_commit == NULL
          && ngx_autocert_order->on_publish == NULL
          && ngx_autocert_order->on_unpublish == NULL, "no shared store hooks");
    ngx_autocert_order_issued(running_order(), NGX_ERROR);
    is_ended(0, 0);
    conf.shared = shared;
}


/* Only the PQ order of a strict group asks for a proven PQ validation. */
static void
test_strict(void)
{
    ngx_str_t   host = ngx_string("a.example.com");
    ngx_uint_t  strict, pqc;

    at = "strict";
    for (strict = 0; strict < 2; strict++) {
        for (pqc = 0; pqc < 2; pqc++) {
            reset();
            entry.pqc_strict = strict;
            CHECK(ngx_autocert_start_order_for(&cycle, &conf, &states[0],
                                               &host, P256, 0, pqc) == NGX_OK
                  && running_order()->pqc == pqc
                  && running_order()->pqc_strict == (strict && pqc),
                  "strict for a PQ order of a strict group only");
            clean();
        }
    }
    entry.pqc_strict = 0;
}


/* The record in the store: a pair of 90 days that has `left` seconds to go. In
 * the pool of the job, as the session opens it. */
static void
read_record(time_t left)
{
    u_char                      *p;
    ngx_autocert_shared_job_t   *job = session.job;
    ngx_autocert_seal_record_t  *rec;

    REQUIRE(job != NULL, "a job waits for the record");
    rec = &job->rec;
    p = ngx_pnalloc(job->pool, 8);
    if (p == NULL) {
        abort();
    }
    ngx_memcpy(p, "KEYCHAIN", 8);
    rec->plain.data = rec->key.data = p;
    rec->plain.len = 8;
    rec->key.len = 3;
    rec->chain.data = p + 3;
    rec->chain.len = 5;
    rec->header.not_after = T0 + left;
    rec->header.not_before = rec->header.not_after - 90 * DAY;
}


static void
test_import(void)
{
    ngx_uint_t  i, runtime;

    static const struct {
        const char  *name;
        time_t       ours, theirs;      /* seconds left, ours 0: no pair */
        ngx_int_t    import;
        unsigned     imports, orders;
    } cases[] = {
        { "newer", DAY, 80 * DAY, NGX_OK, 1, 0 },
        { "we have none", 0, 80 * DAY, NGX_OK, 1, 0 },
        { "one second newer", DAY, WINDOW + 1, NGX_OK, 1, 0 },
        { "newer, but due", DAY, WINDOW, NGX_OK, 1, 1 },
        { "older", 2 * DAY, DAY, NGX_OK, 0, 1 },
        { "our own", DAY, DAY, NGX_OK, 0, 1 },
        { "cannot be used", DAY, 80 * DAY, NGX_DECLINED, 1, 1 },
        { "cannot be stored", DAY, 80 * DAY, NGX_ERROR, 1, 0 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    for (runtime = 0; runtime < 2; runtime++) {
        at = cases[i].name;
        reset();
        have_pair(cases[i].ours);
        pair.read_rc = cases[i].ours == 0 ? NGX_DECLINED : NGX_OK;
        does.import = cases[i].import;
        backoff[1].fails = 2;

        CHECK(launch(runtime) == NGX_OK, "a claim is asked");
        read_record(cases[i].theirs);
        answer(NGX_AUTOCERT_SHARED_RECORD, 0, 2);
        CHECK(did.imports == cases[i].imports && did.starts == cases[i].orders,
              "stored or ordered");

        if (cases[i].orders) {
            CHECK(did.releases == 0 && did.holds == 0
                  && ngx_autocert_order != NULL
                  && ngx_autocert_order->may_commit != NULL
                  && ngx_autocert_order->may_commit(ngx_autocert_order)
                     == NGX_OK, "ordered with the claim");
            CHECK(did.told_err == (cases[i].import == NGX_DECLINED),
                  "only a record that cannot be used is an error");
            have_pair(90 * DAY);
            ngx_autocert_order_issued(running_order(), NGX_OK);
            is_published();
            continue;
        }

        is_ended(1, 0);
        CHECK(did.metrics == 0 && did.fail_records == 0,
              "the CA had no part in it");
        CHECK(did.settles == 1 && did.settle_rc == NGX_ERROR,
              "the account settles without a CA result");

        if (cases[i].import == NGX_ERROR) {
            if (runtime) {
                CHECK(did.node_state == NGX_AUTOCERT_REQ_FAILED
                      && did.node_hold == 0 && did.markers == 0,
                      "the node counts the failure");
            } else {
                CHECK(backoff[1].fails == 3
                      && backoff[1].next_eligible == T0 + 240
                      && ngx_autocert_sched_classic_at == T0 + 240,
                      "the name counts the failure");
            }
            continue;
        }

        CHECK(did.tightens == 1, "the next sweep may come sooner");
        if (runtime) {
            CHECK(did.node_state == NGX_AUTOCERT_REQ_ISSUED
                  && did.markers == 1, "the node is issued");
        } else {
            CHECK(backoff[1].fails == 0 && backoff[1].next_eligible == 0
                  && ngx_autocert_sched_due_at
                     == T0 + cases[i].theirs - WINDOW,
                  "the name is due with its new certificate");
        }
    }
    }

    /* A due record that starts later is no replacement; a fresh one that
     * starts earlier is, and saves the order. */
    for (i = 0; i < 2; i++) {
        at = i ? "a fresh record that starts before ours"
               : "a due record that starts after ours";
        reset();
        have_pair(i ? DAY : 60 * DAY);
        CHECK(launch(0) == NGX_OK, "a claim is asked");
        read_record(i ? 70 * DAY : 2 * DAY);
        session.job->rec.header.not_before = pair.not_before
                                             + (i ? -DAY : 25 * DAY);
        answer(NGX_AUTOCERT_SHARED_RECORD, 0, 0);
        CHECK(did.imports == i && did.starts == !i, "stored or ordered");
        clean();
    }

    at = "a node that cannot be issued";
    reset();
    have_pair(DAY);
    does.issuance = NGX_ERROR;
    CHECK(launch(1) == NGX_OK, "a claim is asked");
    read_record(80 * DAY);
    answer(NGX_AUTOCERT_SHARED_RECORD, 0, 0);
    is_ended(1, 0);
    CHECK(did.node_state == NGX_AUTOCERT_REQ_REQUESTED && did.node_hold == 0,
          "is not left pending");
}


/* A worker that ends does not keep a claim, and starts nothing. */
static void
test_retiring(void)
{
    ngx_uint_t  how, rc, runtime, has_claim;

    for (how = 0; how < 4; how++) {
    for (rc = NGX_AUTOCERT_SHARED_ORDER; rc <= NGX_AUTOCERT_SHARED_FOREIGN;
         rc++)
    {
    for (runtime = 0; runtime < 2; runtime++) {
        at = "retiring";
        reset();
        have_pair(1);
        CHECK(launch(runtime) == NGX_OK, "a claim is asked");
        if (rc == NGX_AUTOCERT_SHARED_RECORD) {
            read_record(80 * DAY);
        }
        does.quit = how == 0;
        does.terminate = how == 1;
        does.exiting = how == 2;
        conf_rc = how == 3 ? NGX_ERROR : NGX_OK;
        answer(rc, 1000, 0);
        has_claim = rc == NGX_AUTOCERT_SHARED_ORDER
                    || rc == NGX_AUTOCERT_SHARED_RECORD;
        is_ended(has_claim, 0);
        CHECK(did.imports == 0, "no import");
        if (how == 3 && runtime) {
            CHECK(did.starts == 0 && did.node_state == 0, "no registry");
        } else {
            is_held(runtime, T0);
        }
    }
    }
    }
}


static ngx_autocert_order_t *
start_answer_order(ngx_uint_t kind, ngx_uint_t runtime)
{
    ngx_str_t  host = ngx_string("pq.example.com");

    if (kind == 2) {
        ngx_autocert_pqc_index = 1;
        CHECK(ngx_autocert_start_order_for(&cycle, &conf, &states[0], &host,
                                          P256, 0, 1) == NGX_OK, "PQ starts");
    } else {
        have_pair(1);
        CHECK(launch(runtime) == NGX_OK, "a claim is requested");
        answer(kind == 0 ? NGX_AUTOCERT_SHARED_ORDER
                         : NGX_AUTOCERT_SHARED_DOWN, 0, 0);
    }

    REQUIRE(ngx_autocert_order != NULL
            && ngx_autocert_order->on_publish != NULL
            && ngx_autocert_order->on_unpublish != NULL,
            "all orders under a shared configuration get hooks");
    REQUIRE((ngx_autocert_order->on_share_ready != NULL) == (kind == 0),
            "only a claimed order checks Redis after the propagation delay");
    return ngx_autocert_order;
}


static ngx_int_t
publish_answer(ngx_autocert_order_t *order, const char *token)
{
    order->token.data = (u_char *) token;
    order->token.len = strlen(token);
    ngx_str_set(&order->keyauth, "token.thumbprint");
    order->challenge_set = order->challenge == NGX_AUTOCERT_CHALLENGE_HTTP_01;
    order->alpn_publication =
        order->challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01;
    order->answer_shared = 1;
    return order->on_publish(order);
}


static void
test_share_outcomes(void)
{
    static const ngx_int_t  outcomes[] = { NGX_OK, NGX_ERROR, NGX_BUSY,
                                            NGX_DECLINED };
    ngx_uint_t             kind, i, runtime, pqc, refused, id;
    ngx_int_t              rc;
    time_t                 delay;
    ngx_autocert_order_t  *order;

    for (kind = 0; kind < 3; kind++) {
    for (i = 0; i < sizeof(outcomes) / sizeof(outcomes[0]); i++) {
        at = "shared answer completion";
        reset();
        pqc = kind == 2;
        runtime = kind == 0 && i % 2;
        order = start_answer_order(kind, runtime);
        attempt.backoff.fails = 2;
        backoff[1].fails = 2;
        CHECK(publish_answer(order, "answer-token") == NGX_AGAIN,
              "an accepted submission waits for its store result");
        CHECK(did.posts == 0 && did.delays == 0, "no CA response yet");
        rc = outcomes[i];
        id = session.answers[pqc].id;
        CHECK(complete_share(pqc, id, rc), "the store delivers once");
        refused = rc == NGX_BUSY || rc == NGX_DECLINED
                  || (rc == NGX_ERROR && kind == 0);
        CHECK(did.posts == (unsigned) (rc == NGX_ERROR && kind != 0)
              && did.delays == (unsigned) (rc == NGX_OK),
              "only success waits; an unclaimed uncertain result goes local");
        CHECK(did.told_busy == (unsigned) (rc == NGX_BUSY)
              && did.told_full == (unsigned) (rc == NGX_DECLINED),
              "busy and full have different diagnostics");
        CHECK(!complete_share(pqc, id, NGX_OK), "no repeated completion");
        if (refused) {
            delay = rc == NGX_DECLINED ? 90 : 30;
            CHECK(ngx_autocert_order == NULL && did.metrics == 0
                  && did.fail_records == 0 && did.pq_metrics == 0
                  && backoff[1].fails == 2 && attempt.backoff.fails == 2,
                  "a refused answer leaves counters and failure steps alone");
            CHECK(pqc ? attempt.backoff.next_eligible == T0 + delay
                      : runtime ? did.node_hold == T0 + delay + JITTER
                                : backoff[1].next_eligible
                                  == T0 + delay + JITTER,
                  "a full list is held longer than busy or unavailable");
            CHECK(did.releases == (unsigned) (kind == 0)
                  && did.removes == (unsigned) (rc == NGX_ERROR),
                  "release our claim and remove only a still-live id");
        } else {
            REQUIRE(ngx_autocert_order == order, "the order can still validate");
            ngx_autocert_order_unpublish(order);
            CHECK(did.removes == 1, "unpublish removes the submitted id");
        }
        clean();
    }
    }

    for (kind = 0; kind < 3; kind++) {
    for (i = 1; i <= sizeof(outcomes) / sizeof(outcomes[0]); i++) {
        at = "shared answer submission refused";
        reset();
        order = start_answer_order(kind, 0);
        if (i == sizeof(outcomes) / sizeof(outcomes[0])) {
            ngx_autocert_shared = NULL;
        } else {
            does.add_answer = outcomes[i];
        }
        CHECK(publish_answer(order, "answer-token")
              == (kind == 0 ? NGX_DECLINED : NGX_OK),
              "unsubmitted answers hold claims and let other orders continue");
        ngx_autocert_shared = &session;
        ngx_autocert_order_unpublish(order);
        CHECK(did.removes == 0, "an unsubmitted answer has no id");
        clean();
    }
    }
}


static void
test_share_confirmation(void)
{
    static const struct {
        ngx_int_t   rc;
        ngx_uint_t  at_once;    /* the refresh call itself returns rc */
    } cases[] = {
        { NGX_OK, 0 }, { NGX_ERROR, 0 }, { NGX_DECLINED, 1 },
        { NGX_DECLINED, 0 }
    };
    ngx_uint_t               i, id;
    ngx_autocert_order_t    *order;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        at = "claimed answer confirmation";
        reset();
        order = start_answer_order(0, 0);
        CHECK(publish_answer(order, "answer-token") == NGX_AGAIN,
              "initial publication queued");
        id = session.answers[0].id;
        CHECK(complete_share(0, id, NGX_OK), "initial publication confirmed");

        if (cases[i].at_once) {
            does.add_answer = cases[i].rc;
        }
        order->on_share_ready(order);
        CHECK(did.posts == 0, "no CA notification before Redis confirms");
        if (!cases[i].at_once) {
            CHECK(complete_share(0, id, cases[i].rc), "refresh completion runs");
        }

        if (cases[i].rc == NGX_OK) {
            CHECK(did.posts == 1 && ngx_autocert_order == order,
                  "confirmation sends the challenge notification once");
        } else {
            CHECK(ngx_autocert_order == NULL && did.posts == 0
                  && did.releases == 1 && did.removes == 1
                  && did.metrics == 0 && did.fail_records == 0
                  && backoff[1].next_eligible == T0 + 30 + JITTER,
                  "unavailable Redis holds without recording an order failure");
        }
        clean();
    }
}


static void
test_share_owners(void)
{
    ngx_autocert_order_t  *paused, *running;
    ngx_pool_t            *running_pool;
    ngx_str_t              other = ngx_string("answer");
    ngx_str_t              same_len = ngx_string("ANSWER-TOKEN");
    ngx_str_t              first = ngx_string("answer-token");
    ngx_str_t              second = ngx_string("classic");
    ngx_uint_t             id, running_id;

    at = "paused and running answer owners";
    reset();
    ngx_autocert_shared = NULL;
    ngx_autocert_driver_arm(&cycle);
    paused = start_answer_order(2, 0);
    CHECK(publish_answer(paused, "answer-token") == NGX_AGAIN, "PQ publication");
    id = session.answers[1].id;
    CHECK(complete_share(1, id, NGX_OK), "PQ publication is confirmed");
    paused->on_pause(paused);
    REQUIRE(ngx_autocert_pqc_paused == paused && ngx_autocert_order == NULL
            && copier.own_token != NULL, "PQ pauses for the challenge timer");
    CHECK(copier.own_token(&paused->token) && !copier.own_token(&other)
          && !copier.own_token(&same_len), "the paused token compares exactly");

    running = start_answer_order(0, 1);
    running_pool = ngx_autocert_order_pool;
    CHECK(publish_answer(running, "classic") == NGX_AGAIN, "runtime publication");
    running_id = session.answers[0].id;
    CHECK(copier.own_token(&running->token) && copier.own_token(&paused->token),
          "both locally published HTTP tokens are protected");
    REQUIRE(paused->on_resume(paused) == NGX_AGAIN,
            "a running order owns the slot");

    ngx_autocert_order_finish(paused, NGX_ERROR);
    REQUIRE(did.removes == 1 && session.answers[1].id == 0
            && session.answers[0].id == running_id
            && ngx_autocert_order_pool == running_pool
            && ngx_autocert_order == running && session.claimed,
            "retiring paused PQ removes its own id and keeps running state");
    ngx_autocert_order_finish(running, NGX_ERROR);
    CHECK(did.removes == 2 && !complete_share(0, running_id, NGX_OK)
          && did.delays == 1,
          "unpublish cancels a late store completion before order free");
    CHECK(!copier.own_token(&first) && !copier.own_token(&second),
          "no token is owned after both orders end");
    clean();
}


static void
test_shared_watch(void)
{
    static const struct {
        ngx_uint_t  challenge, runtime, shared, session, copier, watches;
    } cases[] = {
        { NGX_AUTOCERT_CHALLENGE_HTTP_01, 0, 1, 1, 1, 1 },
        { NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01, 0, 1, 1, 1, 1 },
        { NGX_AUTOCERT_CHALLENGE_DNS_01, 0, 1, 1, 0, 0 },
        { NGX_AUTOCERT_CHALLENGE_DNS_01, 1, 1, 1, 1, 1 },
        { NGX_AUTOCERT_CHALLENGE_HTTP_01, 1, 0, 0, 0, 0 },
        { NGX_AUTOCERT_CHALLENGE_HTTP_01, 1, 1, 0, 0, 0 },
        { NGX_AUTOCERT_CHALLENGE_HTTP_01, 1, 1, 1, 1, 0 }
    };
    ngx_autocert_conf_t  original = conf;
    ngx_uint_t           i;

    at = "watch startup";
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset();
        ngx_autocert_shared = NULL;
        conf.challenge = cases[i].challenge;
        conf.requests_zone = cases[i].runtime ? original.requests_zone : NULL;
        conf.shared = cases[i].shared ? original.shared : NULL;
        does.no_session = !cases[i].session;
        does.no_copier = !cases[i].watches;
        ngx_autocert_driver_arm(&cycle);
        CHECK(did.copies == cases[i].copier && did.watches == cases[i].watches
              && ngx_autocert_kick_timer.timer_set && !did.starts,
              "copying is armed before account bootstrap when HTTP/ALPN is used");
        CHECK(did.walks == cases[i].session
              && (session.walk != NULL) == cases[i].session
              && (!cases[i].session || session.walk_data == &cycle),
              "the walk starts with the session, whatever the challenge is");
        if (session.watch != NULL) {
            session.watch(session.watch_data, 0, NULL);
        }
        clean();
        CHECK(did.drops == cases[i].watches, "copier is destroyed once");
    }
    conf = original;
}


static ngx_autocert_walk_name_t    walk_name;
static ngx_autocert_shared_item_t  walk_item;


static void
make_key(void)
{
    BIO       *bio = BIO_new(BIO_s_mem());
    char      *data;
    EVP_PKEY  *key = EVP_EC_gen("P-256");

    REQUIRE(bio != NULL && key != NULL
            && PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL)
               == 1, "a key");
    key_pem.len = BIO_get_mem_data(bio, &data);
    key_pem.data = malloc(key_pem.len);
    REQUIRE(key_pem.data != NULL, "memory for the key");
    memcpy(key_pem.data, data, key_pem.len);
    EVP_PKEY_free(key);
    BIO_free(bio);
}


/* The walk has come to a name; `runtime` as registry.state, 0: configured. */
static void
walk_to(ngx_uint_t runtime)
{
    reset();
    registry.state = runtime;
    ngx_memzero(&walk_item, sizeof(walk_item));
    ngx_memzero(&walk_name, sizeof(walk_name));
    walk_name.ca = &entry;
    walk_name.key_type = P256;
    walk_name.slot = 1;
    walk_name.runtime = runtime != 0;
    walk_item.ca = entry.ca_conf.ca;
    ngx_str_set(&walk_item.name, "a.example.com");
    walk_item.data = &walk_name;
    backoff[1].fails = 3;
    backoff[1].next_eligible = T0 + 900;
}


static void
test_walk_names(void)
{
    static ngx_autocert_ca_entry_t  list[3];

    ngx_str_t                    first[] = { ngx_string("a.example.com"),
                                             ngx_string("*.b.example.com") };
    ngx_str_t                    last[] = { ngx_string("192.0.2.1") };
    ngx_uint_t                   keys[] = { P256, NGX_HTTP_AUTOCERT_KEY_RSA2048 };
    ngx_array_t                  first_names = { .elts = first, .nelts = 2 };
    ngx_array_t                  last_names = { .elts = last, .nelts = 1 };
    ngx_array_t                  key_types = { .elts = keys, .nelts = 2 };
    ngx_uint_t                   modes[] = {
        NGX_AUTOCERT_PQC_REQUIRE | NGX_AUTOCERT_PQC_AUTO,
        NGX_AUTOCERT_PQC_REQUIRE
    };
    ngx_array_t                  name_modes = { .elts = modes, .nelts = 2 };
    ngx_array_t                  cas = { .elts = list, .nelts = 3 };
    ngx_uint_t                   n;
    ngx_pool_t                  *pool;
    ngx_autocert_conf_t          original = conf;
    ngx_autocert_walk_name_t    *wn;
    ngx_autocert_shared_item_t  *items;

    at = "names of the walk";
    reset();
    pool = ngx_create_pool(4096, &test_log);
    REQUIRE(pool != NULL, "a pool");
    ngx_str_set(&list[0].ca_conf.ca, "https://one.example/dir");
    ngx_str_set(&list[1].ca_conf.ca, "https://two.example/dir");
    ngx_str_set(&list[2].ca_conf.ca, "https://three.example/dir");
    list[0].names = &first_names;
    list[2].names = &last_names;
    ngx_str_set(&registry.names[0], "c.example.com");
    ngx_str_set(&registry.names[1], "x.b.example.com");
    ngx_str_set(&registry.names[2], "a.example.com");
    registry.n = 3;

    CHECK(ngx_autocert_walk_callbacks.names(&cycle, pool, &items, &n) == NGX_OK
          && n == 0, "no CA, no names");

    conf.ca_list = &cas;
    conf.cert_key_types = &key_types;
    REQUIRE(ngx_autocert_walk_callbacks.names(&cycle, pool, &items, &n)
            == NGX_OK && n == 7, "each name and key type, and one runtime name");

    wn = items[3].data;
    CHECK(items[3].name.data == first[1].data && items[3].rsa
          && items[3].ca.data == list[0].ca_conf.ca.data
          && wn->ca == &list[0] && wn->ca_index == 0 && wn->slot == 3
          && wn->key_type == keys[1] && !wn->runtime,
          "the second key type of the second name");
    wn = items[4].data;
    CHECK(items[4].name.data == last[0].data && !items[4].rsa
          && items[4].ca.data == list[2].ca_conf.ca.data
          && wn->ca_index == 2 && wn->slot == 0,
          "a name of another CA has the slot of that CA");
    wn = items[6].data;
    CHECK(items[6].name.data == registry.names[0].data && !items[6].rsa
          && items[6].ca.data == list[0].ca_conf.ca.data && wn->runtime
          && wn->key_type == P256,
          "a runtime name is of the first CA and key type");

    list[0].pqc_name_modes = &name_modes;
    list[0].pqc_modes = NGX_AUTOCERT_PQC_REQUIRE | NGX_AUTOCERT_PQC_AUTO;
    REQUIRE(ngx_autocert_walk_callbacks.names(&cycle, pool, &items, &n)
            == NGX_OK && n == 5,
            "only-require names and covered runtime entries stay out");
    wn = items[1].data;
    CHECK(items[1].name.data == first[0].data && items[1].rsa
          && wn->slot == 1, "both key types of a mixed name keep their slots");
    wn = items[4].data;
    CHECK(items[4].name.data == registry.names[0].data && wn->runtime,
          "an uncovered runtime name stays in a mixed cohort");

    list[0].pqc_modes = NGX_AUTOCERT_PQC_REQUIRE;
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    REQUIRE(ngx_autocert_walk_callbacks.names(&cycle, pool, &items, &n)
            == NGX_OK && n == 4, "a require-only cohort has no runtime import");
    CHECK(items[3].name.data == last[0].data && items[3].rsa,
          "excluding the runtime cohort leaves other CA items intact");
#else
    REQUIRE(ngx_autocert_walk_callbacks.names(&cycle, pool, &items, &n)
            == NGX_OK && n == 5, "a key-exchange-only build keeps runtime import");
#endif
    list[0].pqc_name_modes = NULL;
    list[0].pqc_modes = 0;

    conf.cert_key_types = NULL;
    REQUIRE(ngx_autocert_walk_callbacks.names(&cycle, pool, &items, &n)
            == NGX_OK && n == 4, "one key type without a list");

    conf.requests_zone = NULL;
    first_names.nelts = last_names.nelts = 0;
    CHECK(ngx_autocert_walk_callbacks.names(&cycle, pool, &items, &n) == NGX_OK
          && n == 0, "no names at all");

    conf_rc = NGX_ERROR;
    CHECK(ngx_autocert_walk_callbacks.names(&cycle, pool, &items, &n)
          == NGX_ERROR, "no configuration");

    ngx_destroy_pool(pool);
    conf = original;
}


/* Our own files, and what else may keep the walk from a name. */
static const struct {
    const char  *name;
    time_t       left;
    ngx_int_t    read_rc, path_rc;
    int          key_id;
    ngx_uint_t   not_started, runtime;
    ngx_int_t    rc;
} walk_files[] = {
    { "good pair", DAY, NGX_OK, NGX_OK, EVP_PKEY_EC, 0, 0, NGX_OK },
    { "no files", DAY, NGX_DECLINED, NGX_OK, EVP_PKEY_EC, 0, 0, NGX_DECLINED },
    { "refused pair", DAY, NGX_ABORT, NGX_OK, EVP_PKEY_EC, 0, 0,
      NGX_DECLINED },
    { "read error", DAY, NGX_ERROR, NGX_OK, EVP_PKEY_EC, 0, 0, NGX_ERROR },
    { "no path", DAY, NGX_OK, NGX_DECLINED, EVP_PKEY_EC, 0, 0, NGX_ERROR },
    { "other key family", DAY, NGX_OK, NGX_OK, EVP_PKEY_RSA, 0, 0,
      NGX_DECLINED },
    { "not valid yet", DAY, NGX_OK, NGX_OK, EVP_PKEY_EC, 1, 0, NGX_DECLINED },
    { "ends now", 0, NGX_OK, NGX_OK, EVP_PKEY_EC, 0, 0, NGX_DECLINED },
    { "issued runtime name", DAY, NGX_OK, NGX_OK, EVP_PKEY_EC, 0,
      NGX_AUTOCERT_REQ_ISSUED, NGX_OK },
    { "runtime name that waits for its order", DAY, NGX_OK, NGX_OK,
      EVP_PKEY_EC, 0, NGX_AUTOCERT_REQ_REQUESTED, NGX_BUSY }
};


/* A pair that passes the checks of the files and may not go to the store. The
 * walk replaces it only when the servers refuse it. */
static const struct {
    const char  *name;
    ngx_int_t    present;
    ngx_uint_t   broken_key;
    ngx_int_t    rc;
} presents[] = {
    { "a pair the TLS library refuses", NGX_DONE, 0, NGX_DECLINED },
    { "a pair replaced by one that works", NGX_DECLINED, 0, NGX_ERROR },
    { "no answer of the TLS library", NGX_ERROR, 0, NGX_ERROR },
    { "a key that does not parse", NGX_OK, 1, NGX_ERROR }
};


/* The store has a certificate that starts `age` after ours. Its path ends in
 * `left` seconds, the leaf in `leaf` seconds if that is not 0. */
static void
walk_import_path(time_t age, time_t left, time_t leaf)
{
    ngx_str_t                   chain = ngx_string("THEIR");
    ngx_autocert_seal_record_t  rec;

    ngx_memzero(&rec, sizeof(rec));
    rec.header.not_before = pair.not_before + age;
    rec.header.not_after = T0 + left;
    rec.header.leaf_after = leaf != 0 ? T0 + leaf : 0;
    ngx_memset(rec.header.generation, 'g', sizeof(rec.header.generation));
    rec.key = key_pem;
    rec.chain = chain;
    import_header = &rec.header;
    ngx_autocert_walk_callbacks.import(&cycle, &walk_item, &rec);
    import_header = NULL;
}


static void
walk_import(time_t age, time_t left)
{
    walk_import_path(age, left, 0);
}


static void
test_walk_files(void)
{
    ngx_int_t                    rc;
    ngx_uint_t                   i, j;
    ngx_pool_t                  *pool;
    ngx_autocert_conf_t          original = conf;
    ngx_autocert_seal_record_t   rec;

    pool = ngx_create_pool(4096, &test_log);
    REQUIRE(pool != NULL, "a pool");

    for (i = 0; i < sizeof(walk_files) / sizeof(walk_files[0]); i++) {
        at = walk_files[i].name;
        walk_to(walk_files[i].runtime);
        have_pair(walk_files[i].left);
        pair.read_rc = walk_files[i].read_rc;
        pair.path_rc = walk_files[i].path_rc;
        pair.key_id = walk_files[i].key_id;
        pair.not_started = walk_files[i].not_started;

        rc = ngx_autocert_walk_callbacks.local(&cycle, &walk_item);
        CHECK(rc == walk_files[i].rc, "the verdict on our files");
        CHECK(rc != NGX_OK || (walk_item.not_before == pair.not_before
                               && walk_item.not_after == pair.not_after),
              "with their validity");

        ngx_memzero(&rec, sizeof(rec));
        rc = ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool, &rec);
        CHECK((rc == NGX_OK) == (walk_files[i].rc == NGX_OK),
              "only a usable pair is uploaded");
        CHECK(rc == NGX_OK
              ? rec.header.not_before == pair.not_before
                && rec.header.not_after == pair.not_after
                && rec.key.len == key_pem.len && rec.chain.len == 5
              : rec.key.len == 0, "with its validity, or no key is read");
        CHECK(did.presents == (rc == NGX_OK ? 2 : 0),
              "that the servers can present");
        CHECK(key_pools == (rc == NGX_OK) && key_pools_left == 0,
              "and its key is wiped");
    }

    for (i = 0; i < 2; i++) {
        at = i ? "a chain that has ended" : "a chain that ends early";
        walk_to(0);
        have_pair(89 * DAY);
        pair.chain_ends = T0 + (i ? -3600 : 3 * DAY);
        CHECK(ngx_autocert_walk_callbacks.local(&cycle, &walk_item) == NGX_OK
              && walk_item.not_before == pair.not_before
              && walk_item.not_after == pair.chain_ends
              && walk_item.leaf_after == pair.not_after,
              "is judged by both ends");
        ngx_memzero(&rec, sizeof(rec));
        CHECK(ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool, &rec)
              == NGX_OK
              && rec.header.not_after == pair.chain_ends
              && rec.header.leaf_after == pair.not_after,
              "and read with them");
    }

    at = "a runtime name evicted since the walk began";
    walk_to(NGX_AUTOCERT_REQ_ISSUED);
    have_pair(DAY);
    registry.state = NGX_AUTOCERT_REQ_UNKNOWN;
    CHECK(ngx_autocert_walk_callbacks.local(&cycle, &walk_item) == NGX_BUSY,
          "is left alone");
    CHECK(ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool, &rec)
          != NGX_OK, "and not uploaded");

    at = "files that change under an upload";
    walk_to(0);
    does.read_chain = NGX_ABORT;
    ngx_memzero(&rec, sizeof(rec));
    CHECK(ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool, &rec)
          != NGX_OK && rec.key.len == 0, "no key without a chain");
    does.read_chain = NGX_OK;
    does.read_key = NGX_ABORT;
    CHECK(ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool, &rec)
          != NGX_OK && rec.key.len == 0, "a refused key");
    CHECK(ngx_autocert_walk_callbacks.local(&cycle, &walk_item) == NGX_ERROR
          && did.presents == 0, "is no refusal of the servers");

    for (i = 0; i < 2; i++) {
        at = i ? "another chain only while it is read, with the same leaf"
               : "another pair only while the chain is read";
        walk_to(0);
        have_pair(DAY);
        if (i) {
            pair.chain_ends = T0 + 3600;
            does.flash_ends = 3600;
        } else {
            does.flash = 3600;
        }
        key_read = NULL;
        ngx_memzero(&rec, sizeof(rec));
        CHECK(ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool, &rec)
              == NGX_DECLINED && rec.key.len == 0,
              "is not uploaded under the dates of ours");
        CHECK(did.presents == 0 && key_read == NULL, "and its key not read");
        CHECK(ngx_autocert_walk_callbacks.local(&cycle, &walk_item)
              == NGX_ERROR && did.presents == 0, "is not judged with them");
        walk_import(1800, 91 * DAY);    /* older than the one read */
        CHECK(did.imports == 0 && did.presents == 0 && key_read == NULL,
              "nor replaced because of them");
    }

    for (i = 0; i < 2; i++) {
        at = i ? "a key and a chain of two renewals"
               : "a renewal while the pair is read";
        walk_to(0);
        have_pair(DAY);
        does.renew = i ? 0 : 3600;
        does.torn = i;
        key_read = NULL;
        ngx_memzero(&rec, sizeof(rec));
        CHECK(ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool, &rec)
              == NGX_DECLINED && rec.key.len == 0, "is not uploaded");
        CHECK(did.presents == 0 && key_read != NULL && key_read[0] == 0,
              "and its key is wiped");
        does.renew = 0;
        does.torn = 0;
        pair.read_rc = NGX_OK;
        ngx_memzero(&rec, sizeof(rec));
        CHECK(ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool, &rec)
              == NGX_OK && rec.header.not_after == pair.not_after,
              "until the next round");
    }

    for (i = 0; i < sizeof(presents) / sizeof(presents[0]); i++) {
        at = presents[i].name;
        walk_to(0);
        have_pair(DAY);
        does.present = presents[i].present;
        does.broken_key = presents[i].broken_key;

        /* Twice: the log has one line an hour. */
        for (j = 0; j < 2; j++) {
            ngx_memzero(&rec, sizeof(rec));
            key_read = NULL;
            CHECK(ngx_autocert_walk_callbacks.local(&cycle, &walk_item)
                  == presents[i].rc, "is replaced only when it is refused");
            CHECK(key_pools == j + 1 && key_pools_left == 0,
                  "its key is wiped before the pool goes");
            CHECK(ngx_autocert_walk_callbacks.load(&cycle, &walk_item, pool,
                                                   &rec)
                  == presents[i].rc && rec.key.len == 0, "is not uploaded");
            CHECK(key_read != NULL && key_read[0] == 0 && key_read[2] == 0,
                  "and its key is wiped");
        }

        CHECK(did.told_unservable == (presents[i].rc == NGX_DECLINED),
              "the log says it once");
    }

    at = "no store path";
    walk_to(0);
    conf.path.len = 0;
    CHECK(ngx_autocert_walk_callbacks.local(&cycle, &walk_item) == NGX_ERROR,
          "nothing to judge");
    conf = original;

    at = "an order has the name";
    walk_to(0);
    CHECK(launch(0) == NGX_OK, "an order waits for its claim");
    CHECK(ngx_autocert_walk_callbacks.local(&cycle, &walk_item) == NGX_BUSY,
          "the order compares itself");
    ngx_str_set(&walk_item.name, "b.example.com");
    CHECK(ngx_autocert_walk_callbacks.local(&cycle, &walk_item) == NGX_OK,
          "another name does not wait for it");
    clean();

    ngx_destroy_pool(pool);
}


/* Pairs and records with a chain that ends before the leaf. */
static void
test_walk_import_path(void)
{
    ngx_uint_t  i;

    static const struct {
        const char  *name;
        time_t       age;               /* of our pair, which lives 90 days */
        time_t       ours;              /* our path; 0: ends with the leaf */
        time_t       newer, theirs, leaf;
        unsigned     imports;
    } cases[] = {
        { "ours ended and held, a newer one is due", DAY, -3600,
          DAY / 2, 4 * 3600, 0, 0 },
        { "ours ended and held, a newer one is not due", DAY, -3600,
          DAY / 2, 89 * DAY, 0, 1 },
        { "ours ended and held, a newer one is held", DAY, -3600,
          DAY / 2, 3 * DAY, 89 * DAY, 1 },
        { "ours ended and held, an older one is not due", DAY, -3600,
          -DAY, 70 * DAY, 0, 0 },
        { "ours ended, one second of hold left", 2 * DAY - 1, -3600,
          -DAY, 70 * DAY, 0, 0 },
        { "ours ended, the hold is over", 2 * DAY, -3600,
          -DAY, 70 * DAY, 0, 1 },
        { "the record has ended", 3 * DAY, -3600,
          DAY, 0, 88 * DAY, 0 },
        { "the same leaf, repaired in the store", DAY, 3 * DAY,
          0, 89 * DAY, 0, 1 },
        { "the same leaf, repaired here", DAY, 0,
          0, 3 * DAY, 89 * DAY, 0 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        at = cases[i].name;
        walk_to(0);
        have_pair(90 * DAY - cases[i].age);
        pair.chain_ends = cases[i].ours != 0 ? T0 + cases[i].ours : 0;
        walk_import_path(cases[i].newer, cases[i].theirs, cases[i].leaf);
        CHECK(did.imports == cases[i].imports
              && did.told_taken == cases[i].imports, "taken or left");
        if (cases[i].imports) {
            CHECK(path_ends() == T0 + cases[i].theirs, "with its path");
            walk_import_path(0, cases[i].theirs, cases[i].leaf);
            CHECK(did.imports == 1, "once");
        }
    }
}


static void
test_walk_import(void)
{
    ngx_uint_t  i;
    time_t      due;

    at = "early replacement of a configured name";
    walk_to(0);
    have_pair(60 * DAY);
    walk_import(5 * DAY, 65 * DAY);
    due = pair.not_after - ngx_autocert_renew_window(WINDOW, pair.not_before,
                                                     pair.not_after);
    CHECK(did.imports == 1 && did.told_taken == 1
          && pair.not_after == T0 + 65 * DAY, "it is stored");
    CHECK(import_order.account == NULL && import_order.pool == NULL
          && import_order.key_type == P256 && !import_order.pqc
          && import_order.domain.len == walk_item.name.len
          && import_order.store_path.data == conf.path.data
          && import_order.log == &test_log, "without an account");
    CHECK(ngx_autocert_order == NULL && did.claims == 0 && did.releases == 0
          && did.turns == 0 && did.metrics == 0 && did.settles == 0,
          "without the slot, a claim or a turn of the scheduler");
    CHECK(backoff[1].fails == 0 && backoff[1].next_eligible == 0,
          "earlier failures of the name are over");
    CHECK(ngx_autocert_sched_due_at == due && did.tightens == 1,
          "the scheduler knows when it is due");
    CHECK(did.markers == 0 && did.node_state == 0, "no runtime name");

    at = "a new certificate that is due as well";
    walk_to(0);
    have_pair(DAY);
    walk_import(DAY, 2 * DAY);
    CHECK(did.imports == 1 && backoff[1].fails == 3
          && ngx_autocert_sched_due_at == NGX_MAX_TIME_T_VALUE,
          "is stored, and the name keeps its wait");

    at = "early replacement of a runtime name";
    walk_to(NGX_AUTOCERT_REQ_ISSUED);
    have_pair(60 * DAY);
    walk_import(5 * DAY, 65 * DAY);
    CHECK(did.imports == 1 && did.markers == 1,
          "the marker is written again, for the new directory has none");
    CHECK(did.node_state == 0 && backoff[1].fails == 3
          && ngx_autocert_sched_due_at == NGX_MAX_TIME_T_VALUE,
          "the node keeps its idle age, and no configured name changes");

    for (i = 0; i < 2; i++) {
        at = i ? "a runtime name that waits for its order"
               : "a runtime name evicted since the walk began";
        walk_to(NGX_AUTOCERT_REQ_ISSUED);
        have_pair(60 * DAY);
        registry.state = i ? NGX_AUTOCERT_REQ_REQUESTED
                           : NGX_AUTOCERT_REQ_UNKNOWN;
        walk_import(5 * DAY, 65 * DAY);
        CHECK(did.imports == 0 && did.markers == 0 && did.told_taken == 0,
              "gets no files and no marker");
    }

    at = "an order started since the comparison";
    walk_to(0);
    have_pair(60 * DAY);
    CHECK(launch(0) == NGX_OK, "an order waits for its claim");
    walk_import(5 * DAY, 65 * DAY);
    CHECK(did.imports == 0, "the order takes the record itself");
    clean();

    at = "the certificate we have";
    walk_to(0);
    have_pair(60 * DAY);
    walk_import(0, 60 * DAY);
    CHECK(did.imports == 0, "is not stored again");

    at = "an older certificate";
    walk_import(-DAY, 70 * DAY);
    CHECK(did.imports == 0 && did.told_taken == 0, "is never stored");

    at = "a later certificate that is due, while ours is not";
    walk_to(0);
    have_pair(60 * DAY);
    walk_import(25 * DAY, 2 * DAY);
    CHECK(did.imports == 0 && did.told_taken == 0, "does not come back");

    at = "an earlier certificate that is not due, while ours is";
    walk_to(0);
    have_pair(DAY);
    walk_import(-DAY, 70 * DAY);
    CHECK(did.imports == 1 && did.told_taken == 1, "is stored");

    at = "a pair that cannot be read now";
    walk_to(0);
    have_pair(60 * DAY);
    pair.read_rc = NGX_ERROR;
    walk_import(5 * DAY, 65 * DAY);
    CHECK(did.imports == 0 && did.told_taken == 0, "stays");

    at = "no usable pair here, and a record that is due";
    walk_to(0);
    have_pair(60 * DAY);
    pair.read_rc = NGX_DECLINED;
    walk_import(25 * DAY, 2 * DAY);
    CHECK(did.imports == 1 && did.told_taken == 1, "is filled");

    at = "no usable pair here";
    walk_to(0);
    have_pair(60 * DAY);
    pair.read_rc = NGX_DECLINED;
    walk_import(0, 60 * DAY);
    CHECK(did.imports == 1 && did.told_taken == 1, "is filled");

    at = "no usable pair here, though it starts later than the record";
    walk_to(0);
    have_pair(60 * DAY);
    pair.not_started = 1;
    walk_import(-DAY, 70 * DAY);
    CHECK(did.imports == 1 && did.told_taken == 1, "is replaced");

    at = "an unusable pair with the validity of the record";
    walk_to(0);
    have_pair(60 * DAY);
    pair.not_started = 1;
    walk_import(0, 60 * DAY);
    CHECK(did.imports == 0, "is not stored again");

    at = "a record that is refused";
    walk_to(0);
    have_pair(60 * DAY);
    does.import = NGX_DECLINED;
    walk_import(5 * DAY, 65 * DAY);
    CHECK(did.imports == 1 && did.told_unusable == 1 && did.told_taken == 0
          && backoff[1].fails == 3 && did.tightens == 0, "changes nothing");

    at = "a store that cannot be written";
    walk_to(NGX_AUTOCERT_REQ_ISSUED);
    have_pair(60 * DAY);
    does.import = NGX_ERROR;
    walk_import(5 * DAY, 65 * DAY);
    CHECK(did.told_unusable == 0 && did.told_taken == 0 && did.markers == 0,
          "is not blamed on the record");
}


/* Our own pair is newer than the record or not, and the servers refuse it. */
static void
test_walk_import_refused(void)
{
    ngx_uint_t  i;

    static const struct {
        const char  *name;
        ngx_int_t    ours, theirs;      /* what the servers say */
        time_t       age, left;         /* of the record */
        unsigned     asked;             /* about the record */
        unsigned     imports;
    } cases[] = {
        { "ours is refused, a newer record works", NGX_DONE, NGX_OK,
          5 * DAY, 65 * DAY, 1, 1 },
        { "ours is refused, an older record works", NGX_DONE, NGX_OK,
          -DAY, 59 * DAY, 1, 1 },
        { "ours is refused, a record that is due works", NGX_DONE, NGX_OK,
          -50 * DAY, DAY, 1, 1 },
        { "ours is refused, a newer record as well", NGX_DONE, NGX_DONE,
          5 * DAY, 65 * DAY, 1, 0 },
        { "ours is refused, one server refuses the record", NGX_DONE,
          NGX_DECLINED, 5 * DAY, 65 * DAY, 1, 0 },
        { "ours is refused, no answer about the record", NGX_DONE, NGX_ERROR,
          5 * DAY, 65 * DAY, 1, 0 },
        { "no answer about ours", NGX_ERROR, NGX_OK,
          5 * DAY, 65 * DAY, 0, 0 },
        { "ours was replaced by one that works", NGX_DECLINED, NGX_OK,
          5 * DAY, 65 * DAY, 0, 0 },
        { "ours works and is newer", NGX_OK, NGX_OK,
          -DAY, 59 * DAY, 0, 0 },
        { "ours works, a newer record comes in", NGX_OK, NGX_OK,
          5 * DAY, 65 * DAY, 0, 1 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        at = cases[i].name;
        walk_to(0);
        have_pair(60 * DAY);
        does.present = cases[i].ours;
        does.present_theirs = cases[i].theirs;
        walk_import(cases[i].age, cases[i].left);
        CHECK(did.imports == cases[i].imports
              && did.told_taken == cases[i].imports, "taken or left");
        CHECK(did.presents == 1 && did.presents_theirs == cases[i].asked,
              "each pair is asked about at most once");
        CHECK(key_pools == 1 && key_pools_left == 0, "our key is wiped");
    }
}


static void
test_copied_name_busy(void)
{
    ngx_autocert_conf_t   original = conf;
    ngx_str_t             host = ngx_string("a.example.com");
    ngx_array_t           names = { .elts = &host, .nelts = 1 };
    ngx_uint_t            key = P256;
    ngx_array_t           keys = { .elts = &key, .nelts = 1 };
    ngx_shm_zone_t        alpn = {0};

    at = "copied ALPN name busy";
    reset();
    conf.challenge = NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01;
    conf.alpn_zone = &alpn;
    conf.cert_key_types = &keys;
    entry.names = &names;
    have_pair(1);
    does.alpn_busy = 1;
    CHECK(!ngx_autocert_sched_try_variant(&cycle, &conf, &states[0], 0, 0)
          && did.claims == 0 && did.starts == 0, "busy name gets no claim");
    CHECK(backoff[0].fails == 0 && did.metrics == 0,
          "copied name busy counts no failure");
    CHECK(backoff[0].next_eligible == T0 + 30 + JITTER,
          "the shared name is held until the normal retry");
    clean();

    at = "local ALPN name busy";
    reset();
    does.alpn_busy = 1;
    conf.shared = NULL;
    CHECK(launch(0) == NGX_BUSY, "local busy keeps its launch result");
    CHECK(!ngx_autocert_sched_try_variant(&cycle, &conf, &states[0], 0, 0)
          && backoff[0].fails == 1 && did.metrics == 0,
          "the local scheduler keeps its existing backoff");
    clean();
    entry.names = NULL;
    conf = original;
}


#define HOST  "a.example.com"

static char         store[] = "refused-store.XXXXXX";
static char         refused_file[sizeof(store) + 64];
static ngx_uint_t   node_fails;


static ngx_uint_t
has_record(void)
{
    struct stat  st;

    return lstat(refused_file, &st) == 0;
}


/* A new process with fresh shared memory. */
static void
restart(void)
{
    reset();
    ngx_autocert_shared = NULL;
    node_fails = 0;
}


/* Let the scheduler look at the name, and end an order that it starts. */
static ngx_uint_t
turn(ngx_uint_t runtime, ngx_uint_t k, ngx_uint_t refused, ngx_int_t rc)
{
    if (runtime) {
        ngx_autocert_sched_pump_runtime(&cycle, &conf, 0);
    } else {
        ngx_autocert_sched_kt = k + 1;
        (void) ngx_autocert_sched_try_variant(&cycle, &conf, &states[0], 0, k);
    }
    if (ngx_autocert_order == NULL) {
        return 0;
    }

    ngx_autocert_order->cert_refused = refused;
    ngx_autocert_order_issued(ngx_autocert_order, rc);
    if (did.node_state == NGX_AUTOCERT_REQ_FAILED && did.node_hold == 0) {
        /* The node's own backoff, as in ngx_autocert_requests_set_state(). */
        did.node_hold = ngx_time()
                        + ngx_min(300 << ngx_min(node_fails, 9), DAY);
        node_fails++;
    }
    return 1;
}


/* The orders of a week in which each certificate is refused, with a restart
 * every `every` seconds. */
static ngx_uint_t
refused_week(ngx_uint_t runtime, time_t every)
{
    time_t      t;
    ngx_uint_t  k, orders = 0;

    (void) unlink(refused_file);
    restart();
    for (t = 0; t < 7 * DAY; t += 60) {
        clock_now.sec = T0 + t;
        if (t != 0 && t % every == 0) {
            restart();
        }
        for (k = 0; k < (runtime ? 1 : conf.cert_key_types->nelts); k++) {
            orders += turn(runtime, k, 1, NGX_ERROR);
        }
    }
    clock_now.sec = T0;
    return orders;
}


static void
put_record(const char *text)
{
    int      fd;
    ssize_t  len = (ssize_t) strlen(text);

    (void) unlink(refused_file);
    fd = open(refused_file, O_WRONLY | O_CREAT | O_EXCL, 0600);
    REQUIRE(fd != -1 && write(fd, text, len) == len && close(fd) == 0,
            "a record is written");
}


/* Only a plain file with a past time holds a name. */
static void
test_refused_file(void)
{
    char         target[sizeof(store) + 16], dir[sizeof(store) + 32];
    time_t       until;
    ngx_uint_t   i;
    ngx_str_t    host = ngx_string(HOST);
    ngx_str_t    wild = ngx_string("*.example.com");
    ngx_str_t    base = ngx_string("example.com");
    struct stat  st;

    static const struct {
        const char  *text;
        time_t       until;
    } files[] = {
        { "1700000000", T0 + 2 * DAY },
        { "1699827201", T0 + 1 },
        { "1699827200", 0 },            /* over */
        { "1700000001", 0 },            /* in the future */
        { "", 0 },
        { "17", 0 },                    /* cut short */
        { "17000x0000", 0 },
        { "1700000000\n", 0 },
        { "-1700000000", 0 },
        { "99999999999999999999", 0 },
        { "000000000000000000001700000000", 0 }
    };

    at = "the record of a refused certificate";
    restart();
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        put_record(files[i].text);
        until = ngx_autocert_refused_until(&cycle, &conf, &host, P256, NULL);
        if (until != files[i].until) {
            printf("\"%s\": %ld\n", files[i].text, (long) until);
        }
        CHECK(until == files[i].until, "the time in the file counts");
    }

    snprintf(target, sizeof(target), "%s/target", store);
    snprintf(dir, sizeof(dir), "%s/%s", store, NGX_AUTOCERT_REFUSED_DIR);
    put_record("1700000000");
    REQUIRE(rename(refused_file, target) == 0
            && symlink("../target", refused_file) == 0, "a link");
    CHECK(ngx_autocert_refused_until(&cycle, &conf, &host, P256, NULL) == 0,
          "a link is not read");
    told_refused[0] = '\0';
    CHECK(ngx_autocert_refused_record(&cycle, &conf, &host, P256, NULL)
          == T0 + 2 * DAY && strstr(told_refused, "cannot be stored") != NULL,
          "nor written, and that is logged");
    CHECK(stat(target, &st) == 0 && st.st_size == 10, "its target stays");

    REQUIRE(unlink(refused_file) == 0 && mkfifo(refused_file, 0600) == 0,
            "a FIFO");
    CHECK(ngx_autocert_refused_until(&cycle, &conf, &host, P256, NULL) == 0
          && ngx_autocert_refused_record(&cycle, &conf, &host, P256, NULL)
             == T0 + 2 * DAY, "a FIFO does not block");

    REQUIRE(unlink(refused_file) == 0 && link(target, refused_file) == 0,
            "a second name");
    clock_now.sec = T0 + 5;
    told_refused[0] = '\0';
    (void) ngx_autocert_refused_record(&cycle, &conf, &host, P256, NULL);
    clock_now.sec = T0;
    CHECK(strstr(told_refused, "cannot be stored") != NULL,
          "a file with two names is not written");
    REQUIRE(unlink(refused_file) == 0, "the second name goes");

    REQUIRE(rmdir(dir) == 0 && symlink(".", dir) == 0, "a linked directory");
    told_refused[0] = '\0';
    (void) ngx_autocert_refused_record(&cycle, &conf, &host, P256, NULL);
    CHECK(strstr(told_refused, "cannot be stored") != NULL,
          "a linked directory is not used");
    REQUIRE(unlink(dir) == 0 && unlink(target) == 0, "the links go");

    until = ngx_autocert_refused_record(&cycle, &conf, &wild, P256, NULL);
    CHECK(until == T0 + 2 * DAY
          && ngx_autocert_refused_until(&cycle, &conf, &wild, P256, NULL) == until
          && ngx_autocert_refused_until(&cycle, &conf, &base, P256, NULL) == 0
          && ngx_autocert_refused_until(&cycle, &conf, &wild,
                                        NGX_HTTP_AUTOCERT_KEY_RSA2048, NULL) == 0,
          "a wildcard has its own record, for this key type");
    CHECK(stat(dir, &st) == 0 && (st.st_mode & 0777) == 0700,
          "the directory is private");
    ngx_autocert_refused_clear(&cycle, &conf, &wild, P256, NULL);
    CHECK(ngx_autocert_refused_until(&cycle, &conf, &wild, P256, NULL) == 0,
          "and it can be removed");
}


/* Let the PQ pump look at the name, and end an order that it starts. */
static ngx_uint_t
pq_turn(ngx_uint_t refused, ngx_int_t rc)
{
    ngx_autocert_order_t  *order;

    ngx_autocert_pqc_ca = ngx_autocert_pqc_index = 0;
    ngx_autocert_sched_pump_pqc(&cycle, &conf);
    order = ngx_autocert_order;
    if (order == NULL) {
        return 0;
    }

    CHECK(order->pqc && order->pqc_alg == entry.pqc_alg, "a PQ order");
    order->pqc_created = refused || rc == NGX_OK;
    order->cert_refused = refused;
    pq_due = rc != NGX_OK;
    ngx_autocert_pqc_complete(order, rc);
    pq_due = 1;
    return 1;
}


/* A refused PQ certificate waits like a classical one, on its own: the other
 * algorithm and the classical certificate of the name are not held. */
static void
test_refused_pq(ngx_array_t *keys)
{
    char                   dir[sizeof(store) + 64], pq_file[sizeof(dir) + 16];
    char                  *from, *to;
    time_t                 t, every, first, last;
    ngx_uint_t             i, orders, classic;
    ngx_str_t              host = ngx_string(HOST);
    ngx_autocert_mldsa_t   other = { .name = "ML-DSA-44" };

    snprintf(dir, sizeof(dir), "%s/%s.%s", store, NGX_AUTOCERT_REFUSED_DIR,
             mldsa.name);
    snprintf(pq_file, sizeof(pq_file), "%s/%s", dir, HOST);
    ngx_str_set(&entry.pqc_profile, "mldsa");
    pq_due = 1;
    (void) unlink(refused_file);

    for (i = 0; i < 4; i++) {
        at = "PQ refused for a week";
        keys->nelts = states[0].backoff_nkt = 1 + i / 2;
        every = i % 2 ? 3600 : 36 * 3600;
        (void) unlink(pq_file);
        restart();
        orders = classic = 0;
        first = last = -1;
        for (t = 0; t < 7 * DAY; t += 60) {
            clock_now.sec = T0 + t;
            if (t != 0 && t % every == 0) {
                restart();
            }
            if (pq_turn(1, NGX_ERROR)) {
                orders++;
                first = first == -1 ? t : first;
                last = t;
            }
            /* Once a day the classical certificate of the name is due. */
            if (t % DAY == 60) {
                classic += turn(0, 0, 0, NGX_OK);
            }
        }
        clock_now.sec = T0;
        printf("%s, %u key types, restart every %u h: %u orders\n", at,
               (unsigned) keys->nelts, (unsigned) (every / 3600),
               (unsigned) orders);
        CHECK(orders >= 2 && orders <= 4, "at most four orders");
        CHECK(first == 0 && last - first
              == (time_t) (orders - 1) * 2 * DAY * (time_t) keys->nelts,
              "each as soon as the hold ends");
        CHECK(classic == 7, "the classical orders of the name do not wait");
    }
    keys->nelts = states[0].backoff_nkt = 1;

    at = "after a PQ refusal";
    (void) unlink(pq_file);
    restart();
    CHECK(pq_turn(1, NGX_ERROR) == 1 && access(pq_file, F_OK) == 0,
          "a refusal is recorded");
    CHECK(attempt.backoff.next_eligible == T0 + 2 * DAY, "the name waits");
    CHECK(states[0].pqc_retry_after == 0, "other names of the CA do not");
    CHECK(!has_record() && backoff[0].next_eligible == 0
          && ngx_autocert_refused_until(&cycle, &conf, &host, P256, NULL) == 0,
          "nor does the classical certificate");
    restart();
    CHECK(pq_turn(0, NGX_OK) == 0
          && attempt.backoff.next_eligible == T0 + 2 * DAY,
          "it waits as long after a restart");

    entry.pqc_alg = &other;
    restart();
    CHECK(pq_turn(0, NGX_OK) == 1, "the other algorithm is not held");
    CHECK(access(pq_file, F_OK) == 0, "and its success leaves the record");
    entry.pqc_alg = &mldsa;

    /* What the log tells the operator to do, also with a shared store. */
    from = strstr(told_refused, "remove \"");
    REQUIRE(from != NULL, "the log names the file");
    from += sizeof("remove \"") - 1;
    to = strchr(from, '"');
    REQUIRE(to != NULL && strcmp(to, "\" and restart") == 0, "and the restart");
    *to = '\0';
    CHECK(strcmp(from, pq_file) == 0 && unlink(from) == 0, "it is the record");
    restart();
    CHECK(pq_turn(1, NGX_ERROR) == 1, "it ends the wait");

    clock_now.sec = T0 + 2 * DAY;
    CHECK(pq_turn(0, NGX_OK) == 1 && access(pq_file, F_OK) == -1,
          "a usable certificate removes the record");
    clock_now.sec = T0;

    at = "a classical refusal beside PQ";
    restart();
    CHECK(turn(0, 0, 1, NGX_ERROR) == 1 && has_record(), "it is recorded");
    CHECK(pq_turn(0, NGX_OK) == 1 && has_record(),
          "PQ orders go on and leave that record");

    at = "a PQ failure before the CA has issued";
    restart();
    CHECK(pq_turn(0, NGX_ERROR) == 1 && access(pq_file, F_OK) == -1
          && attempt.backoff.next_eligible == T0 + 60,
          "no record, and the ordinary wait");
    restart();
    CHECK(pq_turn(0, NGX_ERROR) == 1, "not over a restart");

    at = "a PQ refusal with a shared store";
    conf.shared = (ngx_autocert_shared_conf_t *) &conf;
    restart();
    CHECK(pq_turn(1, NGX_ERROR) == 1
          && strstr(told_refused, "shared store") == NULL,
          "the log names no hold that PQ orders do not have");
    conf.shared = NULL;

    at = "a PQ refusal that cannot be stored";
    REQUIRE(unlink(pq_file) == 0 && rmdir(dir) == 0 && symlink(".", dir) == 0,
            "a linked directory");
    restart();
    CHECK(pq_turn(1, NGX_ERROR) == 1
          && strstr(told_refused, "cannot be stored") != NULL
          && attempt.backoff.next_eligible == T0 + 2 * DAY,
          "is logged, and this process still waits");
    REQUIRE(unlink(dir) == 0, "the link goes");

    snprintf(dir, sizeof(dir), "%s/%s.%s", store, NGX_AUTOCERT_REFUSED_DIR,
             other.name);
    CHECK(access(dir, F_OK) == -1, "a success makes no directory");
    pq_due = 0;
    ngx_str_null(&entry.pqc_profile);
}


/* Until a new record is complete the old one holds the name. */
static void
test_refused_replace(void)
{
    char         tmp[sizeof(store) + 48], target[sizeof(store) + 16];
    ngx_uint_t   i;
    ngx_str_t    host = ngx_string(HOST);
    struct stat  st;

    at = "a new record of a refused certificate";
    snprintf(tmp, sizeof(tmp), "%s/%s/%s", store, NGX_AUTOCERT_REFUSED_DIR,
             NGX_AUTOCERT_REFUSED_TMP);
    snprintf(target, sizeof(target), "%s/target", store);
    record_path = refused_file;
    clock_now.sec = T0 + 5;

    for (i = RECORD_WRITE; i <= RECORD_RENAME; i++) {
        put_record("1700000000");
        told_refused[0] = '\0';
        record_fault = i;
        CHECK(ngx_autocert_refused_record(&cycle, &conf, &host, P256, NULL)
              == T0 + 5 + 2 * DAY
              && strstr(told_refused, "cannot be stored") != NULL,
              "a failure is logged");
        record_fault = RECORD_OK;
        CHECK(ngx_autocert_refused_until(&cycle, &conf, &host, P256, NULL)
              == T0 + 2 * DAY, "after a failure the old record holds");
        CHECK(lstat(tmp, &st) == -1 && errno == ENOENT,
              "a failure leaves no other file");
    }

    /* What a crash or somebody else left under the other name: a file, a link,
     * a second name, a FIFO. */
    for (i = 0; i < 4; i++) {
        put_record("1700000000");
        (void) unlink(target);
        REQUIRE(link(refused_file, target) == 0 && unlink(refused_file) == 0,
                "a file elsewhere");
        put_record("1700000000");
        REQUIRE((i == 0 ? mknod(tmp, S_IFREG | 0644, 0)
                 : i == 1 ? symlink("../target", tmp)
                 : i == 2 ? link(target, tmp) : mkfifo(tmp, 0600)) == 0,
                "a file under the other name");
        told_refused[0] = '\0';
        CHECK(ngx_autocert_refused_record(&cycle, &conf, &host, P256, NULL)
              == T0 + 5 + 2 * DAY
              && strstr(told_refused, "To order sooner") != NULL
              && ngx_autocert_refused_until(&cycle, &conf, &host, P256, NULL)
                 == T0 + 5 + 2 * DAY, "a file left behind does not block");
        CHECK(strcmp(record_then, "1700000000") == 0,
              "a crash during the write leaves the old record");
        CHECK(lstat(tmp, &st) == -1 && errno == ENOENT
              && lstat(refused_file, &st) == 0 && S_ISREG(st.st_mode)
              && st.st_nlink == 1 && (st.st_mode & 0777) == 0600,
              "the new record is a private file of its own");
        CHECK(stat(target, &st) == 0 && st.st_size == 10,
              "the file elsewhere stays");
    }

    REQUIRE(unlink(target) == 0 && unlink(refused_file) == 0, "the files go");
    record_path = NULL;
    clock_now.sec = T0;
}


/* A new record is durable: the file, then its name, then the directories. */
static void
test_refused_flush(void)
{
    char         dir[sizeof(store) + 32];
    ngx_uint_t   i;
    ngx_str_t    host = ngx_string(HOST);

    static const struct {
        ngx_uint_t    fault;
        const char   *calls;
        unsigned      told;
        const char   *log;
        time_t        holds;    /* what the file says afterwards */
    } runs[] = {
        { RECORD_OK, "PfrD", 0, "To order sooner", T0 + 5 + 2 * DAY },
        { RECORD_DIRSYNC, "PfrD", 1, "To order sooner", T0 + 5 + 2 * DAY },
        { RECORD_PARENTSYNC, "PfrD", 1, "To order sooner",
          T0 + 5 + 2 * DAY },
        { RECORD_FSYNC, "Pf", 0, "cannot be stored", 0 },
        { RECORD_RENAME, "Pfr", 0, "cannot be stored", 0 }
    };

    at = "the flushes of a record of a refused certificate";
    restart();
    snprintf(dir, sizeof(dir), "%s/%s", store, NGX_AUTOCERT_REFUSED_DIR);
    record_dir = dir;
    record_root = store;
    clock_now.sec = T0 + 5;

    for (i = 0; i < sizeof(runs) / sizeof(runs[0]); i++) {
        /* Also the directory is new. */
        (void) unlink(refused_file);
        REQUIRE(rmdir(dir) == 0 || errno == ENOENT, "no directory");
        record_calls[0] = '\0';
        told_refused[0] = '\0';
        did.told_flush = 0;
        record_fault = runs[i].fault;
        CHECK(ngx_autocert_refused_record(&cycle, &conf, &host, P256, NULL)
              == T0 + 5 + 2 * DAY
              && strstr(told_refused, runs[i].log) != NULL,
              "the hold and what is said of it");
        record_fault = RECORD_OK;
        if (strcmp(record_calls, runs[i].calls) != 0) {
            printf("calls \"%s\", want \"%s\"\n", record_calls,
                   runs[i].calls);
        }
        CHECK(strcmp(record_calls, runs[i].calls) == 0,
              "the order of the flushes and the rename");
        CHECK(did.told_flush == runs[i].told, "a failed flush is logged");
        CHECK(ngx_autocert_refused_until(&cycle, &conf, &host, P256, NULL)
              == runs[i].holds, "the record in place stays");
    }

    REQUIRE(unlink(refused_file) == 0 || errno == ENOENT, "the record goes");
    record_dir = NULL;
    record_root = NULL;
    clock_now.sec = T0;
}


/* The certificates that a CA issues and we refuse are few, also over restarts;
 * a success or the operator ends the wait, and other failures do not start
 * it. */
static void
test_refused_pace(void)
{
    char                  *from, *to;
    ngx_uint_t             runtime, both, n;
    ngx_autocert_order_t  *order;
    ngx_autocert_conf_t    original = conf;
    ngx_str_t              host = ngx_string(HOST);
    ngx_array_t            names = { .elts = &host, .nelts = 1 };
    ngx_uint_t             key[] = { P256, NGX_HTTP_AUTOCERT_KEY_RSA2048 };
    ngx_array_t            keys = { .elts = key, .nelts = 1 };

    REQUIRE(mkdtemp(store) != NULL, "a store");
    snprintf(refused_file, sizeof(refused_file), "%s/%s/%s", store,
             NGX_AUTOCERT_REFUSED_DIR, HOST);
    conf.path.data = (u_char *) store;
    conf.path.len = strlen(store);
    conf.shared = NULL;
    conf.cert_key_types = &keys;
    entry.names = &names;
    states[0].account_live = 1;
    have_pair(0);
    pair.read_rc = NGX_DECLINED;

    for (runtime = 0; runtime < 2; runtime++) {
        for (both = 0; both < 2; both++) {
            keys.nelts = states[0].backoff_nkt = 1 + both;
            at = runtime ? "refused for a week, runtime" : "refused for a week";
            n = refused_week(runtime, 36 * 3600);
            printf("%s, %u key types: %u orders\n", at, (unsigned) both + 1,
                   (unsigned) n);
            CHECK(n >= 1 && n <= 4, "at most four orders");
            n = refused_week(runtime, 3600);
            CHECK(n >= 1 && n <= 4, "also with a restart every hour");
        }
        keys.nelts = states[0].backoff_nkt = 1;

        at = runtime ? "after a refusal, runtime" : "after a refusal";
        (void) unlink(refused_file);
        restart();
        CHECK(turn(runtime, 0, 1, NGX_ERROR) == 1 && has_record(),
              "a refusal is recorded");
        CHECK(did.told_refusals == 1, "and told once");
        CHECK(states[0].pqc_retry_after == 0, "other orders of the CA go on");
        restart();
        CHECK(turn(runtime, 0, 0, NGX_OK) == 0, "the name waits");
        CHECK(runtime ? did.node_hold == T0 + 2 * DAY
                        && did.node_state == NGX_AUTOCERT_REQ_REQUESTED
                      : backoff[0].next_eligible == T0 + 2 * DAY
                        && ngx_autocert_sched_classic_at == T0 + 2 * DAY,
              "until the hold ends");

        /* What the log tells the operator to do. */
        from = strstr(told_refused, "remove \"");
        REQUIRE(from != NULL, "the log names the file");
        from += sizeof("remove \"") - 1;
        to = strchr(from, '"');
        REQUIRE(to != NULL && strcmp(to, "\" and restart") == 0,
                "and the restart");
        *to = '\0';
        CHECK(unlink(from) == 0, "that file is there");
        restart();
        CHECK(turn(runtime, 0, 1, NGX_ERROR) == 1, "it ends the wait");

        clock_now.sec = T0 + 2 * DAY;
        CHECK(has_record() && turn(runtime, 0, 0, NGX_OK) == 1
              && !has_record(), "a usable certificate removes the record");
        clock_now.sec = T0;

        restart();
        CHECK(turn(runtime, 0, 0, NGX_ERROR) == 1 && !has_record(),
              "a failure before the CA has issued leaves no record");
        CHECK(runtime ? did.node_hold == T0 + 300
                      : backoff[0].next_eligible == T0 + 60,
              "and waits as before");
        restart();
        CHECK(turn(runtime, 0, 0, NGX_ERROR) == 1, "not over a restart");

        at = runtime ? "refused with a claim, runtime" : "refused with a claim";
        conf.shared = original.shared;
        order = claimed(runtime, 0);
        order->cert_refused = 1;
        ngx_autocert_order_issued(order, NGX_ERROR);
        CHECK(did.holds == 1 && did.hold_ms == 2 * DAY * 1000,
              "the other hosts wait as long");
        CHECK(strstr(told_refused, "\" and the retry hold in the shared store "
                                   "and restart") != NULL,
              "the log names that hold too");
        conf.shared = NULL;
        have_pair(0);
        pair.read_rc = NGX_DECLINED;
    }

    test_refused_file();
    test_refused_pq(&keys);
    test_refused_replace();
    test_refused_flush();

    clean();
    (void) unlink(refused_file);
    snprintf(refused_file, sizeof(refused_file), "%s/%s", store,
             NGX_AUTOCERT_REFUSED_DIR);
    (void) rmdir(refused_file);
    snprintf(refused_file, sizeof(refused_file), "%s/%s/%s", store,
             NGX_AUTOCERT_REFUSED_DIR_RSA, HOST);
    (void) unlink(refused_file);
    snprintf(refused_file, sizeof(refused_file), "%s/%s", store,
             NGX_AUTOCERT_REFUSED_DIR_RSA);
    (void) rmdir(refused_file);
    CHECK(rmdir(store) == 0, "nothing else is left in the store");
    entry.names = NULL;
    states[0].account_live = 0;
    states[0].backoff_nkt = 1;
    conf = original;
}


/* The calls of the driver, in its order. */
static void
teardown(ngx_uint_t reload)
{
    if (reload) {
        ngx_autocert_driver_reload(&cycle);
    } else {
        ngx_autocert_driver_exit_process(&cycle);
    }
}


static void
test_answer_teardown(void)
{
    ngx_autocert_order_t  *paused, *running;
    ngx_uint_t             ids[2], reload;

    for (reload = 0; reload < 2; reload++) {
        at = reload ? "reload with shared answers" : "exit with shared answers";
        reset();
        ngx_autocert_shared = NULL;
        ngx_autocert_lock_fd = 42;
        ngx_autocert_driver_arm(&cycle);
        paused = start_answer_order(2, 0);
        CHECK(publish_answer(paused, "pq-token") == NGX_AGAIN, "PQ submit");
        ids[1] = session.answers[1].id;
        CHECK(complete_share(1, ids[1], NGX_OK), "PQ confirmation");
        paused->on_pause(paused);

        running = start_answer_order(0, 1);
        CHECK(publish_answer(running, "classic-token") == NGX_AGAIN,
              "classical answer is still in flight");
        ids[0] = session.answers[0].id;

        teardown(reload);

        CHECK(did.locks == 1 && did.drops == 1
              && ngx_autocert_order_pool == NULL
              && ngx_autocert_pqc_paused_pool == NULL,
              "teardown drops copies and both orders before releasing lock");
        CHECK(!complete_share(0, ids[0], NGX_OK)
              && !complete_share(1, ids[1], NGX_ERROR)
              && did.delays == 1 && did.posts == 0,
              "no store completion or CA response survives handover");
    }
}


/* The worker ends or reloads, at each point of a claim and during a publish.
 * The job has memory of the order's pool, so the session goes first. */
static void
test_teardown(void)
{
    ngx_uint_t  i, runtime, reload;

    for (reload = 0; reload < 2; reload++) {
    for (runtime = 0; runtime < 2; runtime++) {
    for (i = 0; i < 5; i++) {
        at = reload ? "reload" : "exit";
        reset();
        have_pair(1);
        if (i > 0) {
            CHECK(launch(runtime) == NGX_OK, "a claim is asked");
        }
        if (i == 2) {
            read_record(80 * DAY);   /* the other answer is still to come */
        }
        if (i >= 3) {
            answer(NGX_AUTOCERT_SHARED_ORDER, 0, 0);
        }
        if (i == 4) {
            have_pair(90 * DAY);
            ngx_autocert_order_issued(running_order(), NGX_OK);
            is_published();
            CHECK(ngx_autocert_order_publishing(), "a publish runs");
        }
        ngx_autocert_sched_waiting = 1;
        ngx_autocert_lock_fd = 42;
        teardown(reload);
        CHECK(did.locks == 1, "lock closes once");
        CHECK(ngx_autocert_sched_waiting == !reload, "a reload drops the wait");
        CHECK(!session.publishing, "nothing waits for the network");
        CHECK(ngx_autocert_shared == NULL && ngx_autocert_order == NULL
              && ngx_autocert_order_pool == NULL
              && !ngx_autocert_order_claimed, "nothing is left");
        CHECK(session.job == NULL
              && ngx_autocert_order_job.rec.plain.data == NULL,
              "the key of a record is wiped");
        CHECK(did.node_state == (!runtime || i == 0 ? 0
                                 : i == 4 ? NGX_AUTOCERT_REQ_ISSUED
                                          : NGX_AUTOCERT_REQ_REQUESTED),
              "the node can be ordered again, or has its certificate");
        CHECK(did.turns == (i == 4), "no other name follows");
        CHECK(did.settles == (i == 4), "only a completed order settles");
        teardown(reload);
    }
    }
    }
}


int
main(int argc, char **argv)
{
    setbuf(stdout, NULL);       /* the leak check ends without a flush */
    if (argc != 1 || realpath(argv[0], chain_file) == NULL) {
        return 2;
    }
    ngx_pagesize = 4096;
    clock_now.sec = T0;
    ngx_cached_time = &clock_now;
    test_log.log_level = NGX_LOG_INFO;
    cycle.log = &test_log;
    ngx_cycle = &cycle;
    conf.requests_zone = (ngx_shm_zone_t *) &conf;
    conf.challenge_zone = (ngx_shm_zone_t *) &conf;
    conf.shared = (ngx_autocert_shared_conf_t *) &conf;
    conf.challenge = NGX_AUTOCERT_CHALLENGE_HTTP_01;
    ngx_str_set(&conf.path, "/store");
    conf.renew_before = WINDOW;
    ngx_str_set(&entry.ca_conf.ca, "https://ca.example/dir");
    entry.pqc_alg = &mldsa;
    states[0].entry = &entry;
    states[0].account = &account;
    states[0].backoff = backoff;
    states[0].backoff_n = 3;
    states[0].backoff_nkt = 1;
    states[0].pqc = &attempt;
    account.data = &states[0];

    test_gate();
    test_busy_wait();
    test_short_pair();
    test_short_chain();
    test_tell();
    test_may_commit();
    test_success();
    test_unservable();
    test_success_still_due();
    test_publish();
    test_failure();
    test_parked();
    test_refused();
    test_launch();
    test_no_store();
    test_strict();
    test_import();
    test_retiring();
    test_teardown();
    test_parked_ca();
    test_share_outcomes();
    test_share_confirmation();
    test_share_owners();
    test_shared_watch();
    test_walk_names();
    make_key();
    test_walk_files();
    test_walk_import();
    test_walk_import_path();
    test_walk_import_refused();
    free(key_pem.data);
    test_answer_teardown();
    test_copied_name_busy();
    test_refused_pace();

    printf("shared gate: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
