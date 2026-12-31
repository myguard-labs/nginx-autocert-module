/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_order — ACME order + authorization + issuance flow (M6a/M6b).
 *
 * Drives full RFC 8555 issuance on the worker-0 driver event loop, reusing a
 * LIVE registered account (ngx_autocert_account_t) for every kid-signed POST:
 *
 *   1. POST newOrder {identifiers:[{type:dns,value:<name>}]}
 *        -> order URL (Location), authorizations[], finalize URL
 *   2. for the single authorization: POST-as-GET it
 *        -> find challenges[] with type=="http-01" -> token + challenge url
 *   3. keyauth = token "." base64url(SHA-256(account JWK))  [M3 thumbprint]
 *      challenge store SET token->keyauth  [M5], so the :80 worker can serve it
 *   4. POST the challenge url {} to tell the CA we are ready
 *   5. poll the authorization (POST-as-GET) until status=="valid"
 *      (or "invalid"/"deactivated"/"revoked"/"expired" -> fail)
 *   6. challenge store REMOVE token                              <-- M6a ends
 *   7. generate a fresh ECDSA certificate key (key_type), build a CSR with
 *      SAN=<name> [M3], POST finalize {csr}                      <-- M6b
 *   8. poll the order (POST-as-GET) until status=="valid", read certificate URL
 *   9. POST-as-GET the certificate URL -> PEM chain
 *  10. store cert key + fullchain to disk under store_path/<domain>/ (0600 key,
 *      atomic temp+rename)
 *
 * M6a/M6b handle exactly ONE identifier (the first collected server name).
 * Multi-name iteration is a later milestone.
 *
 * Single in-flight order per helper. The caller allocates the order struct,
 * fills the inputs, and is notified once via the handler with NGX_OK (cert
 * issued + stored), NGX_ERROR, or NGX_AGAIN: the CA accepted the CSR and then
 * asked for a long wait. That order can go on after retry_after, see
 * ngx_autocert_order_resume().
 */

#ifndef _NGX_AUTOCERT_ORDER_H_INCLUDED_
#define _NGX_AUTOCERT_ORDER_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#if !(NGX_WIN32)
#include <signal.h>
#endif

#include <openssl/evp.h>

#include "ngx_autocert_account.h"
#include "ngx_autocert_tls_caps.h"


typedef struct ngx_autocert_order_s  ngx_autocert_order_t;

typedef struct ngx_autocert_pqc_validation_s  ngx_autocert_pqc_validation_t;

/* The longest a classical order waits for the CA in the one order slot. */
#define NGX_AUTOCERT_CLASSIC_HOLD_MAX     10    /* seconds */
/* The wait on a successful answer is only a hint, so it is bounded too. */
#define NGX_AUTOCERT_PROCESSING_WAIT_MAX  300   /* seconds */
/* The seconds of a wait that spend one poll of a PQ order. */
#define NGX_AUTOCERT_PQC_WAIT_PER_POLL    20

/* A wait spends polls of *tries. A classical order spends one for each second,
 * so waits do not make it hold the slot longer than one-second polls would. A
 * PQ order waits outside the slot but holds back other PQ orders: it spends one
 * for each 20 seconds begun, so hinted waits end after about an hour. Returns
 * the wait, or 0 when no poll of `max` is left after it: the timer then ends
 * the order without that wait. */
static ngx_inline ngx_int_t
ngx_autocert_order_charge_wait(ngx_uint_t pqc, ngx_uint_t *tries,
    ngx_uint_t max, ngx_int_t wait)
{
    ngx_int_t  polls = wait;

    if (pqc) {
        polls = (wait + NGX_AUTOCERT_PQC_WAIT_PER_POLL - 1)
                / NGX_AUTOCERT_PQC_WAIT_PER_POLL;
    }

    if (polls > 1) {
        *tries += polls - 1;    /* the poll itself counts one */
    }

    return *tries < max ? wait : 0;
}

/* PQC-08b: at most this many `Link: <...>;rel="alternate"` certificate
 * variants are fetched per PQ order. */
#define NGX_AUTOCERT_ORDER_ALT_MAX  2

typedef enum {
    NGX_AUTOCERT_ALT_PENDING = 0,  /* still being polled */
    NGX_AUTOCERT_ALT_VALID,        /* downloaded and validated */
    NGX_AUTOCERT_ALT_QUARANTINED,  /* bad response or certificate */
    NGX_AUTOCERT_ALT_ABANDONED     /* not ready within the poll bound */
} ngx_autocert_alt_state_e;

/* One alternate certificate variant. Everything lives in the order pool. */
typedef struct {
    ngx_str_t                        url;   /* same origin as directory_url */
    ngx_msec_t                       due;   /* next poll, ngx_current_msec */
    ngx_uint_t                       tries; /* polls sent */
    ngx_uint_t                       state; /* ngx_autocert_alt_state_e */
} ngx_autocert_order_alt_t;

typedef void (*ngx_autocert_order_handler_pt)(ngx_autocert_order_t *order,
    ngx_int_t rc);


struct ngx_autocert_order_s {
    /* inputs (caller fills before _start) */
    ngx_autocert_account_t          *account;       /* live, registered */
    ngx_log_t                       *log;
    ngx_str_t                        directory_url;  /* ACME directory */
    /* PEM trust anchor for the issued chain (autocert_ca_issuance_certificate).
     * "" = skip chain verification. NOT the transport anchor. */
    ngx_str_t                        issuance_certificate;
    /* PEM MTC CA anchors for a PQ Merkle Tree Certificate
     * (autocert_pqc_mtc_ca); "" = none. Set only on PQ orders. */
    ngx_str_t                        pqc_mtc_ca;
    ngx_str_t                        pqc_mtc_landmarks;
    ngx_str_t                        pqc_mtc_subtrees;
    ngx_str_t                        domain;         /* identifier (one) */
    ngx_shm_zone_t                  *challenge_zone; /* M5 token store */
    ngx_uint_t                       key_type;       /* cert key curve (M6b) */
    /* key_type is the built-in default: the order may use P-256 instead if the
     * CA refuses it. key_type stays the slot for storage and backoff. */
    ngx_uint_t                       key_default;
    ngx_str_t                        store_path;     /* cert store dir (M6b) */
    ngx_uint_t                       store; /* ngx_http_autocert_store_e */

    /* ACME Profiles: CA issuance profile emitted in newOrder. "" = omit the
     * field; data NULL (not configured) lets an IP order use "shortlived" if
     * the CA's directory lists it. */
    ngx_str_t                        profile;
    ngx_uint_t                       pqc;            /* ML-DSA order */
    const ngx_autocert_mldsa_t      *pqc_alg;        /* its leaf algorithm */
    ngx_uint_t                       pqc_created;    /* CA accepted newOrder */
    ngx_uint_t                       authz_reused;   /* CA already said valid */
    ngx_uint_t                       authz_uncertain; /* recovery poll valid */
    /* Set by the caller, PQ orders only: end the order before its CSR unless
     * the CA validated the name over a post-quantum connection made for this
     * order (ngx_autocert_pqpolicy.h). */
    ngx_uint_t                       pqc_strict;
    ngx_uint_t                       pqc_proven;     /* and the CA did */

    /* M10c challenge selection: NGX_AUTOCERT_CHALLENGE_* (0 = http-01).
     * tls-alpn-01 publishes a challenge cert into alpn_zone instead of a token
     * into challenge_zone. */
    ngx_uint_t                       challenge;
    /* NGX_AUTOCERT_HTTP01_*: if set and the CA offers http-01 but no
     * tls-alpn-01, the authorization callback changes challenge to http-01. */
    ngx_uint_t                       http01_fallback;
    ngx_shm_zone_t                  *alpn_zone; /* M10b tls-alpn cert store */

    /* M16 dns-01: publish a TXT via the exec hooks, wait, then validate. */
    ngx_keyval_t                     dns_hook_add; /* publish-TXT exec, "" */
    ngx_keyval_t                     dns_hook_remove;  /* remove-TXT exec, "" */
    time_t                           dns_propagation_delay;  /* seconds */
    time_t dns_hook_timeout; /* hook exec wait, secs */

    ngx_autocert_order_handler_pt    handler;
    void                            *data;

    /* The driver leaves room for a possible second newOrder before enabling
     * classical ARI on a runtime order. The CertID is owned by order->pool. */
    ngx_uint_t                       allow_replaces;
    ngx_str_t                        replaces;

    /* Count each logical newOrder POST accepted for sending. The account's
     * badNonce retry is part of the same POST. NULL for configured orders. */
    void                           (*on_new_order)(ngx_autocert_order_t *order);

    /* Low-priority PQ orders yield while waiting on local timers so classical
     * renewals can use the single transport slot. The driver owns the paused
     * order and restores it before a timer handler resumes the state
     * machine. */
    void                           (*on_pause)(ngx_autocert_order_t *order);
    ngx_int_t                     (*on_resume)(ngx_autocert_order_t *order);

    /* PQ orders only: called once per validated certificate variant, the
     * standalone one first (variant 0), then each alternate (1..ALT_MAX) as
     * it validates. The standalone candidate is reported before any
     * alternate is polled, so a slow alternate never delays it. NULL = not
     * reported. The callback borrows that candidate's chain and provenance
     * for the duration of the call.
     * A non-NGX_OK standalone result ends the order before alternate polling;
     * alternate callback results are ignored. */
    ngx_int_t                      (*on_candidate)(ngx_autocert_order_t *order,
        ngx_uint_t variant, const ngx_autocert_pqc_validation_t *validation);

    /* Classical orders: called with the validated pair (cert_chain, cert_key)
     * before it replaces the stored one, also for a pair of the shared store.
     * Any result but NGX_OK keeps the stored pair and fails the order or the
     * import. NGX_DECLINED: the pair is refused, which sets `cert_refused` for
     * an order but not for an import, as that has cost no order at the CA.
     * NGX_ERROR: no answer. */
    ngx_int_t                      (*on_store)(ngx_autocert_order_t *order);

    /* Asked right before newOrder, after the wait before the CA is told to
     * validate, and before the CSR is sent. Anything but NGX_OK ends the
     * order as failed, with `refused` set. NULL = always. */
    ngx_int_t                      (*may_commit)(ngx_autocert_order_t *order);

    /* Optional hooks for a locally published HTTP-01 or TLS-ALPN-01 answer.
     * NGX_OK notifies the CA now; NGX_AGAIN defers to order_answered();
     * NGX_DECLINED refuses the order. The unpublish hook runs once after
     * on_publish was called and must cancel any outstanding completion. */
    ngx_int_t                      (*on_publish)(ngx_autocert_order_t *order);
    /* After the shared-answer delay, confirm via order_answered(). */
    void                           (*on_share_ready)(
        ngx_autocert_order_t *order);
    void                           (*on_unpublish)(ngx_autocert_order_t *order);

    /* outputs (valid on handler NGX_OK) */
    ngx_str_t                        order_url;      /* order resource URL */
    ngx_str_t                        finalize_url;   /* finalize endpoint */

    /* Set when the CA rate-limited a request (HTTP 429): the absolute time
     * (ngx_time() base) before which this name must not be retried, taken from
     * the Retry-After header. 0 = no rate-limit hint. The scheduler folds this
     * into the per-name backoff so it waits exactly as long as the CA asks.
     * Also set when an accepted order asks for a long wait (NGX_AGAIN); a short
     * one stays in the poll timer, as it is no reason to hold the name. */
    time_t                           retry_after;

    ngx_uint_t                       refused;        /* local refusal */
    /* The CA has issued the certificate, but it cannot be used: it is not valid
     * for the order, or on_store refused it. */
    ngx_uint_t                       cert_refused;
    ngx_uint_t                       unservable;     /* the TLS library refuses
                                                        the pair on_store saw */

    /* internals */
    ngx_pool_t                      *pool;           /* whole-order pool */
    ngx_str_t                        new_order_url;
    ngx_str_t                        authz_url; /* the one authorization */
    ngx_str_t                        challenge_url;    /* http-01 challenge */
    ngx_str_t                        token;            /* http-01 token */
    ngx_str_t                        keyauth;          /* token.thumbprint */
    ngx_uint_t                       poll_tries;       /* authz poll counter */
    ngx_uint_t                       order_poll_tries; /* order poll counter */
    ngx_uint_t finalize_retried; /* re-finalized after ready? */
    ngx_uint_t                       finalized; /* CA has cert_key's CSR */
    time_t                           parked_at; /* first long wait, 0: none */
    ngx_uint_t                       csr_key_type; /* key of the next CSR */
    ngx_uint_t                       key_step; /* P-256 CSR not sent yet */
    ngx_uint_t download_retried; /* re-downloaded after transient non-200? */
    ngx_uint_t                       challenge_set;    /* token in store? */
    ngx_uint_t                       answer_shared;    /* on_publish ran */
    uint64_t                         alpn_publication; /* 0 if unpublished */
    ngx_uint_t                       dns_set;          /* M16: TXT published? */
    ngx_uint_t dns_hook_is_add; /* current hook publishes TXT */
    ngx_uint_t                       dns_hook_timed_out;
    ngx_uint_t dns_hook_cleanup;     /* finish waits for remove */
    ngx_uint_t dns_hook_after_authz; /* remove then finalize */
    ngx_int_t                        finish_rc;
    ngx_str_t                        dns_txt_value; /* M16: base64url digest */
    ngx_uint_t                       done;
    ngx_event_t                      poll_timer;       /* authz polling */
    ngx_event_t                      order_timer;      /* order polling (M6b) */
    ngx_event_t                      dns_delay_timer; /* challenge wait */
    ngx_event_t dns_hook_timer; /* nonblocking child status */
    ngx_event_t                      dns_hook_deadline_timer;
    ngx_pid_t                        dns_hook_pid;
#if (NGX_WIN32)
    void                            *dns_hook_process;
    void                            *dns_hook_job;
#else
    sigset_t                         dns_hook_sigmask;
#endif

    /* M6b issuance state */
    EVP_PKEY                        *cert_key;        /* fresh cert key */
    ngx_pool_t                      *pqc_csr_pool;    /* owns prebuilt CSR */
    ngx_str_t                        pqc_csr;
    ngx_str_t                        cert_key_pem;     /* PEM of cert_key */
    ngx_str_t                        cert_url;         /* download URL */
    ngx_str_t                        cert_chain;       /* PEM fullchain */
    ngx_uint_t                       imported; /* set while import() stores */

    /* PQC-08b alternates, polled after the standalone candidate validates */
    ngx_autocert_order_alt_t         alt[NGX_AUTOCERT_ORDER_ALT_MAX];
    ngx_uint_t                       alt_n;   /* accepted alternates */
    ngx_uint_t                       alt_cur; /* alternate being polled */
};


/*
 * Allocate-and-go is the caller's job: fill account/log/directory_url/domain/
 * challenge_zone/handler, then call _start. Returns NGX_OK once started
 * (handler fires later) or NGX_ERROR if it could not start (handler NOT
 * called). On the terminal handler the caller releases resources with
 * ngx_autocert_order_free().
 */
ngx_int_t ngx_autocert_order_start(ngx_autocert_order_t *order);


/*
 * As _start, but go on with an order that ended with NGX_AGAIN: poll order_url
 * and download the certificate made for `key`. The key is the order's from
 * this call on, also when it returns NGX_ERROR (the key is then freed).
 * `parked_at` is when that order first had to wait.
 */
ngx_int_t ngx_autocert_order_resume(ngx_autocert_order_t *order,
    ngx_str_t *order_url, EVP_PKEY *key, time_t parked_at);


/*
 * Store a certificate that was issued elsewhere, with its key, in place of an
 * order. Fill the order as for _start, but do not start it. Only the handler
 * may stay unset. The chain must pass the checks of a downloaded one and the
 * key must be of the slot's family (EC or RSA). Classical orders only.
 *
 * NGX_OK: stored. NGX_DECLINED: the key or chain is not acceptable, the store
 * is untouched. NGX_ERROR: it could not be stored.
 *
 * `key` is wiped before return, whatever the result, and so is the copy the
 * order made. A pool the order did not have yet is destroyed again, so the
 * order can still be started afterwards. ngx_autocert_order_free() as ever.
 */
ngx_int_t ngx_autocert_order_import(ngx_autocert_order_t *order,
    ngx_str_t *key, ngx_str_t *chain);


/* The longest snapshot header ngx_autocert_order_publish_pq() writes and the
 * worker cache reads, including the blank line that ends it. */
#define NGX_AUTOCERT_PQ_HEADER_MAX      1280
/* Hex digits of the random id in the header's second line. */
#define NGX_AUTOCERT_PQ_GENERATION_LEN  32


/* Publish a validated PQ candidate while holding the driver lock.
 * NGX_DECLINED means the file was installed but cleanup or directory
 * durability is unconfirmed; callers must not assume the previous snapshot
 * is still live. */
ngx_int_t ngx_autocert_order_publish_pq(ngx_autocert_order_t *order,
    ngx_uint_t variant, const ngx_autocert_pqc_validation_t *validation);

ngx_uint_t ngx_autocert_order_leaf_is_mtc(X509 *leaf);

/* Seconds a CA's Retry-After value asks to wait, at most a day, or NGX_ERROR
 * if the value is not usable. */
ngx_int_t ngx_autocert_order_retry_delay(ngx_str_t *value, time_t now);

/*
 * Config-time check of MTC anchors and optional landmark trust files.
 * The paths are NUL-terminated. Logs any configuration or load error.
 */
ngx_int_t ngx_autocert_order_mtc_ca_check(ngx_log_t *log, ngx_str_t *path,
    ngx_str_t *landmarks, ngx_str_t *subtrees);

/* As NGX_AUTOCERT_NO_RENAMEAT2; this header can come before the shared one. */
#if !(NGX_WIN32)                                                              \
    && (!defined(__linux__) || (NGX_AUTOCERT_TEST_NO_RENAMEAT2))
/*
 * Repair an interrupted store update of <domain> in the store container <cfd>,
 * while holding the store lock. NGX_OK: the old certificate is live again, read
 * it once more. NGX_DECLINED: nothing to put back. NGX_ERROR: failed, logged.
 */
ngx_int_t ngx_autocert_order_recover(ngx_log_t *log, int cfd,
    ngx_str_t *domain);
#endif

/* Complete a deferred on_publish or on_share_ready before on_unpublish.
 * NGX_OK waits for propagation, NGX_DONE checks the claim and notifies the
 * CA, and other results refuse. */
void ngx_autocert_order_answered(ngx_autocert_order_t *order, ngx_int_t rc);

void ngx_autocert_order_free(ngx_autocert_order_t *order);

/*
 * Drop the module-scoped dns-01 orphan-reap timer. Called from the driver's
 * cancel-timers path (reload and exit_process) so the timer never survives
 * into a replaced cycle's timer tree. Safe to call when no timer is set.
 */
void ngx_autocert_order_cancel_timers(void);


#endif /* _NGX_AUTOCERT_ORDER_H_INCLUDED_ */
