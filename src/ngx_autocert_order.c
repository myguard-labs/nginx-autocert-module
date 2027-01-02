/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_order — ACME order + authorization + issuance flow (M6a/M6b).
 * See the header for the contract. A chained state machine over the live
 * account's kid-signed POST primitive (ngx_autocert_account_post) plus one
 * unauthenticated GET for the directory's newOrder URL. Any failure funnels to
 * _finish(NGX_ERROR).
 */

#include <ngx_config.h>

#if (NGX_THREADS)
#include <ngx_thread_pool.h>
#endif

#include "ngx_autocert_ari.h"
#include "ngx_autocert_order.h"
#include "ngx_autocert_acme.h"
#include "ngx_autocert_json.h"
#include "ngx_autocert_challenge.h"
#include "ngx_autocert_alpn.h"
#include "ngx_autocert_pqpolicy.h"
#include "ngx_http_autocert_crypto.h"
#include "ngx_http_autocert_conf.h"     /* key-type enum mapping */
#include "ngx_autocert_shared.h"        /* shared ngx_autocert_renameat2() */
#include "ngx_autocert_timeconv.h"      /* ngx_autocert_sec_to_msec_clamped() */

#include <fcntl.h>
#if !(NGX_WIN32)
#include <sys/stat.h>
#endif
#include <signal.h>

#if !(NGX_WIN32)
#include <sys/wait.h> /* waitpid(2) — dns-01 hook reap (W8 ports this) */
#include <unistd.h>
#endif

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/err.h>

#if (NGX_AUTOCERT_TLS_HAVE_PROOF)
#include <openssl/mtc.h>
#include <openssl/proof.h>
#endif

/*
 * Atomic two-file commit uses renameat2(RENAME_EXCHANGE) to swap the freshly
 * written per-domain dir with the live one in a single syscall (Linux 3.15+).
 * Called via syscall() so the build does not depend on a glibc renameat2
 * wrapper; an old kernel / unsupporting filesystem returns ENOSYS/EINVAL, which
 * we surface as NGX_DECLINED so the caller defers renewal and leaves the live
 * cert untouched (never a non-atomic sequential rename). RENAME_EXCHANGE may be
 * absent from old UAPI headers, so define it if needed.
 */
#if defined(__linux__)
#include <sys/syscall.h>
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#endif

/*
 * TOCTOU hardening: every store mutation is performed through a directory fd
 * pinned with O_DIRECTORY|O_NOFOLLOW (ngx_autocert_open_dir_path) and *at()
 * syscalls relative to it. Pinning the container inode means an attacker who
 * can swap a path *component* (e.g. replace <store>/live with a symlink between
 * two path lookups) cannot redirect a subsequent mkdir/rename/open: the kernel
 * resolves the leaf against the already-opened inode, not the swapped name.
 * Leaf components are single names (no '/'), so they cannot themselves
 * traverse.
 */

/* ngx_autocert_renameat2() is shared via ngx_autocert_shared.h — the same
 * fd-pinned rename primitive used by the account-key migration in driver.c. */


/* Authorization poll: up to ~180 tries, 1s apart. Pebble validates fast, but
 * production CAs can legitimately take longer than the old 30s test budget. */
#define NGX_AUTOCERT_ORDER_POLL_MAX     180
#define NGX_AUTOCERT_ORDER_POLL_DELAY   1000    /* ms */

/* Order (finalize) poll: same budget. */
#define NGX_AUTOCERT_ORDER_FIN_POLL_MAX 180
#define NGX_AUTOCERT_ORDER_FIN_DELAY    1000    /* ms */
/* Merkle Tree Certificate proof signature algorithm (PLANTS draft) */
#define NGX_AUTOCERT_MTC_PROOF_OID      "1.3.6.1.5.5.7.6.67"
/* mtcProof-draft-experimental: the same proof under the experimental arc */
#define NGX_AUTOCERT_MTC_PROOF_EXP_OID  "1.3.6.1.4.1.44363.47.0"
/* id-pe-mtcCertificationAuthority-SHA256: experimental PLANTS arc, id-pe 38 */
#define NGX_AUTOCERT_MTC_CA_EXT_OID     "1.3.6.1.4.1.44363.47.4"
#define NGX_AUTOCERT_MTC_CA_EXT_ID_PE   "1.3.6.1.5.5.7.1.38"
#define NGX_AUTOCERT_ORDER_RESUME_DELAY 100     /* ms */
#define NGX_AUTOCERT_ORDER_SHARE_DELAY  5000    /* ms */
#define NGX_AUTOCERT_ORDER_PROFILE_MEMBERS  64
#define NGX_AUTOCERT_LOG_PROFILE_MAX    64

/* Challenge types listed in an error: bytes per type, and escaped in total. */
#define NGX_AUTOCERT_LOG_TYPE_MAX       32
#define NGX_AUTOCERT_LOG_OFFERED_MAX    512
/* Bytes of a problem document's "detail" in an error, before escaping. */
#define NGX_AUTOCERT_LOG_DETAIL_MAX     200

/* PQC-08b alternate polling. Each alternate has its own budget: a 202 waits
 * for its Retry-After (or the default), plus up to 10% jitter. A single wait
 * beyond ALT_WAIT_MAX abandons that alternate instead of polling it early. */
#define NGX_AUTOCERT_ALT_POLL_MAX       6
#define NGX_AUTOCERT_ALT_DEFAULT_DELAY  5       /* s, 202 without Retry-After */
#define NGX_AUTOCERT_ALT_WAIT_MAX       3600    /* s */
#define NGX_AUTOCERT_ALT_URL_MAX        2048

/* Test builds only: an alternate link whose target starts with "/alt-nomem/"
 * fails its allocation, so the e2e suite can drive the out-of-memory path. */
#if (NGX_AUTOCERT_TEST)
#define NGX_AUTOCERT_TEST_ALT_NOMEM(uri, len)                                 \
    ((len) > sizeof("/alt-nomem/") - 1                                        \
     && ngx_strncmp((uri), "/alt-nomem/", sizeof("/alt-nomem/") - 1) == 0)
#else
#define NGX_AUTOCERT_TEST_ALT_NOMEM(uri, len)  0
#endif


struct ngx_autocert_pqc_validation_s {
    ngx_str_t   chain;
    ngx_str_t   certificate_url;
    struct tm   not_before;
    struct tm   not_after;
    struct tm   chain_not_before;
    struct tm   chain_not_after;
    u_char      anchor[SHA256_DIGEST_LENGTH];
    u_char      landmarks[SHA256_DIGEST_LENGTH];
    u_char      subtrees[SHA256_DIGEST_LENGTH];
    ngx_uint_t  recordable;
    ngx_uint_t  mtc;
    ngx_uint_t  mtc_verified;
    ngx_uint_t  x509_verified;
    ngx_uint_t  mtc_landmarks_loaded;
};


static void ngx_autocert_order_directory_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_order_new_order(ngx_autocert_order_t *order);
static void ngx_autocert_order_load_replaces(ngx_autocert_order_t *order,
    ngx_pool_t *scratch);
static void ngx_autocert_order_new_order_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_order_get_authz(ngx_autocert_order_t *order);
static void ngx_autocert_order_authz_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_order_respond(ngx_autocert_order_t *order);
static void ngx_autocert_order_respond_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static void ngx_autocert_order_poll_timer(ngx_event_t *ev);
static void ngx_autocert_order_poll_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static void ngx_autocert_order_pause(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_resume_timer(ngx_event_t *ev);
static ngx_msec_t ngx_autocert_order_poll_delay(ngx_autocert_order_t *order,
    ngx_msec_t normal);
static ngx_msec_t ngx_autocert_order_authz_delay(ngx_autocert_order_t *order,
    ngx_int_t wait);
static ngx_uint_t ngx_autocert_order_classic_hold_excessive(
    ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_finalize(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_finalize_csr(ngx_autocert_order_t *order);
#if (NGX_THREADS)
static ngx_int_t ngx_autocert_keygen_is_rsa(ngx_uint_t curve);
static ngx_int_t ngx_autocert_keygen_post(ngx_autocert_order_t *order,
    ngx_uint_t curve);
static void ngx_autocert_keygen_thread(void *data, ngx_log_t *log);
static void ngx_autocert_keygen_completion(ngx_event_t *ev);
static void ngx_autocert_keygen_abandon(ngx_autocert_order_t *order);
#endif
static void ngx_autocert_order_finalize_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static void ngx_autocert_order_poll_order_timer(ngx_event_t *ev);
static void ngx_autocert_order_poll_order_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_order_download(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_validate_cert(ngx_autocert_order_t *order,
    ngx_str_t *chain, const ngx_str_t *certificate_url,
    ngx_autocert_pqc_validation_t *validation);
static ngx_int_t ngx_autocert_order_alt_collect(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req);
static ngx_msec_t ngx_autocert_order_alt_jitter(ngx_msec_t base);
static void ngx_autocert_order_alt_next(ngx_autocert_order_t *order);
static void ngx_autocert_order_alt_timer(ngx_event_t *ev);
static void ngx_autocert_order_alt_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_order_download_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_order_store(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_domain_safe(ngx_str_t *domain);
static ngx_int_t ngx_autocert_order_domain_identifier_safe(ngx_str_t *domain);
static ngx_int_t ngx_autocert_order_write_tmp_at(ngx_autocert_order_t *order,
    int sfd, const char *leaf, ngx_str_t *data, ngx_uint_t mode);
static ngx_int_t ngx_autocert_order_write_chunks_at(ngx_autocert_order_t *order,
    int sfd, const char *leaf, ngx_str_t *chunks, ngx_uint_t count,
    ngx_uint_t mode, int flags);
static ngx_int_t ngx_autocert_order_fsync_dirfd(ngx_autocert_order_t *order,
    int fd, const char *label);
static void ngx_autocert_order_rm_staging_at(ngx_autocert_order_t *order,
    int cfd, const char *leaf, const char *dir);
static ngx_int_t ngx_autocert_order_seed_staging_at(ngx_autocert_order_t *order,
    int cfd, const char *dir, int sfd, ngx_uint_t skip_kt,
    ngx_uint_t *left_out);
#if (NGX_AUTOCERT_NO_RENAMEAT2)
static ngx_int_t ngx_autocert_order_swap_by_rename(ngx_autocert_order_t *order,
    int cfd, u_char *staging, const char *dir, const char *cdir);
static ngx_int_t ngx_autocert_order_recover_at(ngx_autocert_order_t *order,
    int cfd, const u_char *staging, const char *dir, const char *cdir);
#else
static ngx_int_t ngx_autocert_order_swap_dirs_at(ngx_autocert_order_t *order,
    int cfd, const char *staging, const char *dir);
#endif
#if !(NGX_WIN32)
static ngx_int_t ngx_autocert_order_set_aside_at(ngx_autocert_order_t *order,
    int cfd, u_char *staging);
#endif
static void ngx_autocert_order_keep_old_at(ngx_autocert_order_t *order,
    int cfd, const char *leaf, const char *dir, ngx_uint_t flushed);
#if (NGX_WIN32)
static ngx_int_t ngx_autocert_order_publish_files_at(
    ngx_autocert_order_t *order, int cfd, const char *staging,
    const char *dir);
#endif
static ngx_int_t ngx_autocert_order_publish_dns(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_dns_hook(ngx_autocert_order_t *order,
    ngx_keyval_t *conf, ngx_uint_t is_add);
static void ngx_autocert_order_dns_hook_timer(ngx_event_t *ev);
static void ngx_autocert_order_dns_hook_deadline(ngx_event_t *ev);
static void ngx_autocert_order_dns_hook_done(ngx_autocert_order_t *order,
    ngx_int_t rc);
static void ngx_autocert_order_delay_timer(ngx_event_t *ev);
static void ngx_autocert_order_delay(ngx_autocert_order_t *order,
    ngx_msec_t delay);
static void ngx_autocert_order_dns_delay_start(ngx_autocert_order_t *order);
static void ngx_autocert_order_unpublish(ngx_autocert_order_t *order);
static void ngx_autocert_order_finish(ngx_autocert_order_t *order,
    ngx_int_t rc);
static ngx_int_t ngx_autocert_order_note_retry_after(
    ngx_autocert_order_t *order, ngx_autocert_acme_request_t *req);
static ngx_int_t ngx_autocert_order_dup(ngx_autocert_order_t *order,
    ngx_str_t *dst, ngx_str_t *src);
static ngx_int_t ngx_autocert_order_get(ngx_autocert_order_t *order,
    ngx_str_t *url, ngx_autocert_acme_handler_pt handler);
static ngx_uint_t ngx_autocert_order_cert_url_usable(
    ngx_autocert_order_t *order, ngx_str_t *url);


/* Copy an ngx_str_t into the order pool (the source aliases a per-request pool
 * freed when that request completes). */
static ngx_int_t
ngx_autocert_order_dup(ngx_autocert_order_t *order, ngx_str_t *dst,
    ngx_str_t *src)
{
    dst->data = ngx_pnalloc(order->pool, src->len);
    if (dst->data == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(dst->data, src->data, src->len);
    dst->len = src->len;
    return NGX_OK;
}


/*
 * Validate a CA-supplied challenge token before it is used as the http-01
 * challenge-store key, spliced into the key authorization, or fed into the
 * tls-alpn-01 challenge certificate. RFC 8555 §8.3 tokens are base64url
 * (`[A-Za-z0-9_-]`); reject anything else, the empty token, and anything
 * longer than the store accepts. This keeps a hostile/buggy CA from injecting
 * path/control bytes into the :80 handler's match key or unbounded data into
 * cert generation. Returns 1 if safe.
 */
static ngx_uint_t
ngx_autocert_order_token_safe(ngx_str_t *token)
{
    size_t  i;
    u_char  c;

    if (token->len == 0 || token->len > NGX_AUTOCERT_TOKEN_MAX) {
        return 0;
    }

    for (i = 0; i < token->len; i++) {
        c = token->data[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9') || c == '-' || c == '_'))
        {
            return 0;
        }
    }

    return 1;
}


/*
 * If a completed ACME response is a 429 (rate limited) or a 503, or the POST
 * failed because newNonce answered so, stamp
 * order->retry_after with the absolute time before which this name must not be
 * retried. A 429 without a usable Retry-After falls back to a 60s hold so a
 * rate-limited CA is never hammered; a 503 without one keeps the caller's own
 * retry delay. Called at the top of every response handler (must run before
 * req->pool is destroyed: the header aliases it).
 *
 * Returns the seconds a 200 or 202 answer asks to wait, at most
 * NGX_AUTOCERT_PROCESSING_WAIT_MAX, or 0. That is no hold: only the caller
 * knows whether the order or authorization is in progress.
 */
static ngx_int_t
ngx_autocert_order_note_retry_after(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req)
{
    ngx_str_t   *ra;
    ngx_int_t    secs;
    time_t       when, now;
    const char  *why;

    if (req == NULL) {
        return 0;
    }

    now = ngx_time();

    if (req->nonce_retry_after > 0) {
        why = "CA sent no nonce";
        secs = req->nonce_retry_after;

    } else if (req->status == 429 || req->status == 503) {
        why = req->status == 429 ? "rate limited (429)"
                                 : "CA unavailable (503)";
        ra = ngx_autocert_acme_header(req, "Retry-After");
        secs = ra != NULL ? ngx_autocert_order_retry_delay(ra, now)
                          : NGX_ERROR;

    } else if (req->status == 200 || req->status == 202) {
        ra = ngx_autocert_acme_header(req, "Retry-After");
        secs = ra != NULL ? ngx_autocert_order_retry_delay(ra, now)
                          : NGX_ERROR;
        return secs == NGX_ERROR
               ? 0 : ngx_min(secs, NGX_AUTOCERT_PROCESSING_WAIT_MAX);

    } else {
        return 0;
    }

    if (secs != NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: %s for \"%V\", honouring Retry-After %i s",
                      why, &order->domain, secs);

    } else if (req->status == 429) {
        secs = 60;
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: %s for \"%V\", no usable Retry-After; "
                      "holding 60 s", why, &order->domain);

    } else {
        return 0;
    }

    when = now + secs;
    if (when > order->retry_after) {
        order->retry_after = when;
    }

    return 0;
}


/* A PQ order is deliberately lower priority than ordinary renewal. Once its
 * state is durable at the CA, timer waits can release the driver's one-order
 * slot. The driver retains the order pool and restores it before the timer
 * handler continues, so yielding never sends a second newOrder. */
static void
ngx_autocert_order_pause(ngx_autocert_order_t *order)
{
    if (order->pqc && order->on_pause != NULL) {
        order->on_pause(order);
    }
}


static ngx_int_t
ngx_autocert_order_resume_timer(ngx_event_t *ev)
{
    ngx_autocert_order_t  *order = ev->data;
    ngx_int_t              rc;

    if (!order->pqc || order->on_resume == NULL) {
        return NGX_OK;
    }

    rc = order->on_resume(order);
    if (rc == NGX_AGAIN) {
        ngx_add_timer(ev, ngx_autocert_order_poll_delay(
                              order, NGX_AUTOCERT_ORDER_RESUME_DELAY));
    } else if (rc != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
    }
    return rc;
}


/* Retry-After is an absolute wall-clock deadline. Keep the normal poll
 * cadence when there is no hold, but never access the same ACME resource
 * before a recorded 429 or 503 deadline. The parser caps holds at 24 hours,
 * which is safely representable as milliseconds on every nginx target. */
static ngx_msec_t
ngx_autocert_order_poll_delay(ngx_autocert_order_t *order, ngx_msec_t normal)
{
    time_t      now = ngx_time();
    uint64_t    hold;

    if (order->retry_after <= now) {
        return normal;
    }

    hold = (uint64_t) (order->retry_after - now) * 1000;
    return hold > (uint64_t) normal ? (ngx_msec_t) hold : normal;
}


/* The delay before the next authorization poll, when the last answer asked to
 * wait. The challenge must stay published until the CA has looked at it, so a
 * classical order is neither ended nor parked here: a longer wait is cut to
 * what an order may spend in the one slot. A PQ order waits outside it. */
static ngx_msec_t
ngx_autocert_order_authz_delay(ngx_autocert_order_t *order, ngx_int_t wait)
{
    if (!order->pqc && wait > NGX_AUTOCERT_CLASSIC_HOLD_MAX) {
        wait = NGX_AUTOCERT_CLASSIC_HOLD_MAX;
    }

    wait = ngx_autocert_order_charge_wait(order->pqc, &order->poll_tries,
                                          NGX_AUTOCERT_ORDER_POLL_MAX, wait);

    return ngx_autocert_order_poll_delay(order,
               ngx_max(NGX_AUTOCERT_ORDER_POLL_DELAY,
                       (ngx_msec_t) wait * 1000));
}


/* A long CA hold belongs in the classical per-name backoff, not in the sole
 * active order slot. Short holds can still recover the same durable order. */
static ngx_uint_t
ngx_autocert_order_classic_hold_excessive(ngx_autocert_order_t *order)
{
    time_t  now = ngx_time();

    return !order->pqc && order->retry_after > now
           && order->retry_after - now > NGX_AUTOCERT_CLASSIC_HOLD_MAX;
}


/* How an order ends on a long CA hold. Once the CA has the CSR, the order and
 * its key are worth keeping: NGX_AGAIN lets the caller resume it later. */
static ngx_int_t
ngx_autocert_order_hold_rc(ngx_autocert_order_t *order)
{
    return order->finalized && !order->account->lost ? NGX_AGAIN : NGX_ERROR;
}


/* Reset the private fields, check the inputs and create the order pool. */
static ngx_int_t
ngx_autocert_order_open(ngx_autocert_order_t *order)
{
    order->done = 0;
    order->challenge_set = 0;
    order->answer_shared = 0;
    order->alpn_publication = 0;
    order->dns_set = 0;
    order->dns_hook_timed_out = 0;
    order->dns_hook_cleanup = 0;
    order->dns_hook_after_authz = 0;
    order->dns_hook_pid = NGX_INVALID_PID;
    order->poll_tries = 0;
    order->order_poll_tries = 0;
    order->finalize_retried = 0;
    order->finalized = 0;
    order->parked_at = 0;
    order->csr_key_type = order->key_type;
    order->key_step = 0;
    order->download_retried = 0;
    order->retry_after = 0;
    order->refused = 0;
    order->cert_refused = 0;
    order->pqc_proven = 0;
    order->alt_n = 0;
    order->alt_cur = 0;
    ngx_str_null(&order->order_url);
    ngx_str_null(&order->finalize_url);
    ngx_str_null(&order->new_order_url);
    ngx_str_null(&order->replaces);
    ngx_str_null(&order->authz_url);
    ngx_str_null(&order->challenge_url);
    ngx_str_null(&order->token);
    ngx_str_null(&order->keyauth);

    if (order->account == NULL || order->account->kid.len == 0
        || order->domain.len == 0)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: order start without account/domain");
        return NGX_ERROR;
    }

    if (ngx_autocert_order_domain_identifier_safe(&order->domain) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: refusing unsafe domain identifier \"%V\"",
                      &order->domain);
        return NGX_ERROR;
    }

    if (order->pqc_strict
        && order->challenge != NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: no order for \"%V\": only tls-alpn-01 can "
                      "prove a post-quantum validation", &order->domain);
        return NGX_ERROR;
    }

    order->pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, order->log);

    return order->pool != NULL ? NGX_OK : NGX_ERROR;
}


ngx_int_t
ngx_autocert_order_start(ngx_autocert_order_t *order)
{
    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: order start for \"%V\", challenge %ui",
                   &order->domain, (ngx_uint_t) order->challenge);

    if (ngx_autocert_order_open(order) != NGX_OK) {
        return NGX_ERROR;
    }

    /* Step 1: GET the directory to discover the newOrder URL. */
    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: GET directory \"%V\"", &order->directory_url);
    if (ngx_autocert_order_get(order, &order->directory_url,
                               ngx_autocert_order_directory_done)
        != NGX_OK)
    {
        ngx_destroy_pool(order->pool);
        order->pool = NULL;
        return NGX_ERROR;
    }

    return NGX_OK;
}


ngx_int_t
ngx_autocert_order_resume(ngx_autocert_order_t *order, ngx_str_t *order_url,
    EVP_PKEY *key, time_t parked_at)
{
    ngx_str_t  empty = ngx_null_string;

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: order resume for \"%V\", order URL \"%V\"",
                   &order->domain, order_url);

    if (ngx_autocert_order_open(order) != NGX_OK) {
        ngx_http_autocert_key_free(key);
        return NGX_ERROR;
    }

    order->cert_key = key;
    order->finalized = 1;
    order->parked_at = parked_at;

    /* The reply's handler rearms this timer to poll again. */
    ngx_memzero(&order->order_timer, sizeof(ngx_event_t));
    order->order_timer.handler = ngx_autocert_order_poll_order_timer;
    order->order_timer.data = order;
    order->order_timer.log = order->log;
    order->order_timer.cancelable = 1;   /* don't pin exiting worker 0 */

    if (ngx_autocert_order_dup(order, &order->order_url, order_url) != NGX_OK
        || ngx_http_autocert_key_to_pem(order->pool, key, &order->cert_key_pem)
           != NGX_OK
        || ngx_autocert_account_post(order->account, &order->order_url, &empty,
                                     ngx_autocert_order_poll_order_done, order)
           != NGX_OK)
    {
        ngx_http_autocert_key_free(order->cert_key);
        order->cert_key = NULL;
        ngx_http_autocert_cleanse(&order->cert_key_pem);
        ngx_destroy_pool(order->pool);
        order->pool = NULL;
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* Fire an unauthenticated GET on its own request pool. */
static ngx_int_t
ngx_autocert_order_get(ngx_autocert_order_t *order, ngx_str_t *url,
    ngx_autocert_acme_handler_pt handler)
{
    ngx_pool_t                   *pool;
    ngx_autocert_acme_request_t  *req;
    ngx_str_t                     get = ngx_string("GET");

    pool = ngx_create_pool(NGX_MIN_POOL_SIZE, order->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    req = ngx_pcalloc(pool, sizeof(ngx_autocert_acme_request_t));
    if (req == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    req->client = order->account->client;
    req->pool = pool;
    req->log = order->log;
    req->method = get;
    req->url = *url;
    req->handler = handler;
    req->data = order;

    if (ngx_autocert_acme_request(req) != NGX_OK) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* A profile is a trust decision for the PQ path. Reject ambiguity without
 * changing how the existing JSON consumers deal with duplicate members. */
static ngx_autocert_json_value_t *
ngx_autocert_order_unique_member(ngx_autocert_json_value_t *obj,
    const ngx_str_t *name)
{
    ngx_autocert_json_member_t  *member;
    ngx_autocert_json_value_t   *found = NULL;
    ngx_uint_t                   n = 0;

    if (obj == NULL || obj->type != NGX_AUTOCERT_JSON_OBJECT) {
        return NULL;
    }

    for (member = obj->u.members; member != NULL; member = member->next) {
        if (++n > NGX_AUTOCERT_ORDER_PROFILE_MEMBERS) {
            return NULL;
        }
        if (member->name.len == name->len
            && ngx_memcmp(member->name.data, name->data, name->len) == 0)
        {
            if (found != NULL) {
                return NULL;
            }
            found = member->value;
        }
    }

    return found;
}


static ngx_int_t
ngx_autocert_order_unique_string(ngx_autocert_json_value_t *obj,
    const ngx_str_t *name, ngx_str_t *value)
{
    ngx_autocert_json_value_t  *member;

    member = ngx_autocert_order_unique_member(obj, name);
    if (member == NULL || member->type != NGX_AUTOCERT_JSON_STRING) {
        return NGX_DECLINED;
    }

    *value = member->u.string;
    return NGX_OK;
}


static ngx_autocert_json_value_t *
ngx_autocert_order_profiles(ngx_autocert_json_value_t *root)
{
    static const ngx_str_t      meta = ngx_string("meta");
    static const ngx_str_t      profiles = ngx_string("profiles");

    root = ngx_autocert_order_unique_member(root, &meta);
    return ngx_autocert_order_unique_member(root, &profiles);
}


static ngx_int_t
ngx_autocert_order_profile_advertised(ngx_autocert_json_value_t *root,
    const ngx_str_t *profile)
{
    static const ngx_str_t      new_order = ngx_string("newOrder");
    ngx_autocert_json_value_t  *description;

    if (ngx_autocert_order_unique_member(root, &new_order) == NULL) {
        return NGX_DECLINED;
    }
    root = ngx_autocert_order_profiles(root);
    description = ngx_autocert_order_unique_member(root, profile);
    if (description == NULL || description->type != NGX_AUTOCERT_JSON_STRING
        || description->u.string.len == 0)
    {
        return NGX_DECLINED;
    }

    /* Draft -01 permits human-readable prose here; later drafts use a URL.
     * The value is descriptive only and is never fetched or trusted. */
    return NGX_OK;
}


static void
ngx_autocert_order_warn_profile(ngx_autocert_order_t *order, ngx_pool_t *pool,
    ngx_autocert_json_value_t *root)
{
    ngx_autocert_json_value_t   *profiles;
    ngx_autocert_json_member_t  *member;
    ngx_str_t                   ca, name, advertised = ngx_string("none");
    ngx_uint_t                  n = 0;
    u_char                     *p, buf[NGX_AUTOCERT_LOG_OFFERED_MAX];

    if (order->account->profile_warned
        || ngx_autocert_order_profile_advertised(root, &order->profile)
           == NGX_OK)
    {
        return;
    }

    /* A private profile can still work. Warn once per live account, even
     * when multiple domains or key types use that CA. */
    order->account->profile_warned = 1;
    profiles = ngx_autocert_order_profiles(root);
    member = profiles != NULL && profiles->type == NGX_AUTOCERT_JSON_OBJECT
             ? profiles->u.members : NULL;
    /* The uniqueness check refuses an oversized list, so absence cannot be
     * inferred from its result. Do not describe that list as empty. */
    for (n = 0; member != NULL && n < NGX_AUTOCERT_ORDER_PROFILE_MEMBERS;
         member = member->next, n++)
    {
        /* void */
    }
    if (member != NULL) {
        ca = ngx_autocert_acme_log_url(pool, &order->directory_url);
        name = order->profile;
        name.len = ngx_min(name.len, NGX_AUTOCERT_LOG_PROFILE_MAX);
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: could not verify configured profile "
                      "\"%V%s\"; profile list exceeds %ui members; "
                      "sending it as requested (CA \"%V\")", &name,
                      name.len < order->profile.len ? "..." : "",
                      (ngx_uint_t) NGX_AUTOCERT_ORDER_PROFILE_MEMBERS, &ca);
        return;
    }

    member = profiles != NULL && profiles->type == NGX_AUTOCERT_JSON_OBJECT
             ? profiles->u.members : NULL;
    n = 0;
    p = buf;

    for ( /* void */ ; member != NULL && n < NGX_AUTOCERT_ORDER_PROFILE_MEMBERS;
         member = member->next, n++)
    {
        name = member->name;
        if (name.len == 0 || name.len > NGX_AUTOCERT_LOG_PROFILE_MAX
            || member->value->type != NGX_AUTOCERT_JSON_STRING
            || member->value->u.string.len == 0
            || ngx_autocert_order_unique_member(profiles, &name)
               != member->value
            || !ngx_autocert_profile_token_valid(&name))
        {
            continue;
        }
        if ((size_t) (buf + sizeof(buf) - p) < 2 + name.len) {
            break;
        }
        if (p != buf) {
            p = ngx_cpymem(p, ", ", 2);
        }
        p = ngx_cpymem(p, name.data, name.len);
    }

    if (p != buf) {
        advertised.data = buf;
        advertised.len = p - buf;
    }

    ca = ngx_autocert_acme_log_url(pool, &order->directory_url);
    name = order->profile;
    name.len = ngx_min(name.len, NGX_AUTOCERT_LOG_PROFILE_MAX);
    ngx_log_error(NGX_LOG_WARN, order->log, 0,
                  "autocert: CA \"%V\" does not advertise configured profile "
                  "\"%V%s\"; sending it as requested; advertised profiles "
                  "(safe names): %V", &ca, &name,
                  name.len < order->profile.len ? "..." : "", &advertised);
}


static ngx_uint_t
ngx_autocert_order_member_is(ngx_autocert_json_value_t *root,
    const ngx_str_t *name, const ngx_str_t *expected)
{
    ngx_autocert_json_value_t  *member;

    member = ngx_autocert_order_unique_member(root, name);
    return member != NULL && member->type == NGX_AUTOCERT_JSON_STRING
           && member->u.string.len == expected->len
           && ngx_memcmp(member->u.string.data, expected->data,
                         expected->len) == 0;
}


static ngx_int_t
ngx_autocert_order_pqc_profile_matches(ngx_autocert_json_value_t *root,
    const ngx_str_t *expected)
{
    static const ngx_str_t  profile = ngx_string("profile");

    return ngx_autocert_order_member_is(root, &profile, expected);
}


/*
 * "replaces" is optional (RFC 9773 5), and a CA that fails on it must not
 * block renewal. `remember` notes a CertID a newOrder failed with; without it,
 * answer whether the CertID was noted, and forget it: one attempt goes without
 * the field. Worker-local; a CertID names one certificate, so a renewed one is
 * sent again.
 */
static ngx_uint_t
ngx_autocert_order_replaces_skip(const ngx_str_t *id, ngx_uint_t remember)
{
    static uint64_t    skip[4096];
    static ngx_uint_t  next;
    uint64_t           hash = 14695981039346656037ULL;    /* FNV-1a */
    ngx_uint_t         i;

    for (i = 0; i < id->len; i++) {
        hash = (hash ^ id->data[i]) * 1099511628211ULL;
    }
    hash |= 1;                                      /* 0 is a free slot */

    for (i = 0; i < sizeof(skip) / sizeof(skip[0]); i++) {
        if (skip[i] == hash) {
            if (!remember) {
                skip[i] = 0;
            }
            return 1;
        }
    }

    if (remember) {
        skip[next] = hash;
        next = (next + 1) % (sizeof(skip) / sizeof(skip[0]));
    }

    return 0;
}


static void
ngx_autocert_order_directory_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    static const ngx_str_t      shortlived = ngx_string("shortlived");
    ngx_autocert_order_t       *order = req->data;
    ngx_autocert_json_value_t  *root;
    static const ngx_str_t      renewal_info = ngx_string("renewalInfo");
    ngx_str_t                   no;
    ngx_int_t                   ok = NGX_ERROR;

    ngx_autocert_order_note_retry_after(order, req);

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: directory done rc:%i status:%ui", rc,
                   req->status);

    if (rc == NGX_OK && req->status == 200) {
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        if (root != NULL
            && ngx_autocert_json_object_str(root, "newOrder", &no) == NGX_OK
            && ngx_autocert_order_dup(order, &order->new_order_url, &no)
               == NGX_OK)
        {
            ok = order->pqc
                 ? ngx_autocert_order_profile_advertised(root, &order->profile)
                 : NGX_OK;

            /* Without this line only the classical certificate appears, and
             * nothing says why. The caller holds the name after a decline,
             * which bounds the repeats. */
            if (ok == NGX_DECLINED) {
                ngx_str_t  ca, name = order->profile;

                ca = ngx_autocert_acme_log_url(req->pool,
                                               &order->directory_url);
                name.len = ngx_min(name.len, NGX_AUTOCERT_LOG_PROFILE_MAX);
                ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                              "autocert: CA \"%V\" does not list a usable "
                              "profile \"%V%s\"; no ML-DSA certificate is "
                              "ordered for \"%V\"", &ca, &name,
                              name.len < order->profile.len ? "..." : "",
                              &order->domain);
            }

            if (!order->pqc && order->profile.len != 0) {
                ngx_autocert_order_warn_profile(order, req->pool, root);
            }

            /* Let's Encrypt issues IP certificates under this profile only.
             * An explicit autocert_profile wins, also an empty one. */
            if (!order->pqc && order->profile.data == NULL
                && ngx_autocert_str_is_ip(&order->domain, NULL) != 0
                && ngx_autocert_order_profile_advertised(root, &shortlived)
                   == NGX_OK)
            {
                order->profile = shortlived;
                ngx_log_error(NGX_LOG_INFO, order->log, 0,
                              "autocert: the CA offers profile \"%V\", using "
                              "it for IP address \"%V\"", &order->profile,
                              &order->domain);
            }

            /* The live account already checked the endpoint's origin and
             * URL shape. Require the current directory to advertise it too. */
            if (order->allow_replaces && order->account->renewal_info_url.len
                && ngx_autocert_order_member_is(root, &renewal_info,
                       &order->account->renewal_info_url))
            {
                ngx_autocert_order_load_replaces(order, req->pool);
                if (order->replaces.len != 0
                    && ngx_autocert_order_replaces_skip(&order->replaces, 0))
                {
                    ngx_str_null(&order->replaces);
                }
            }

            ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                           "autocert: discovered newOrder \"%V\"",
                           &order->new_order_url);
        }
    }

    ngx_destroy_pool(req->pool);

    if (ok == NGX_DECLINED) {
        ngx_autocert_order_finish(order, NGX_DECLINED);
        return;
    }

    if (ok != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: ACME directory missing newOrder");
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    if (order->pqc) {
#if (NGX_THREADS)
        /* Don't consume an order until this worker can generate and sign
         * with ML-DSA-65. The task owns its inputs even if we reload. */
        if (ngx_autocert_keygen_post(order, 0) == NGX_AGAIN) {
            return;
        }
#endif
        ngx_autocert_order_finish(order, NGX_ERROR);

    } else if (ngx_autocert_order_new_order(order) != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
    }
}


/* Ask the caller before a request that commits to a new certificate. */
static ngx_int_t
ngx_autocert_order_gate(ngx_autocert_order_t *order)
{
    if (order->may_commit == NULL || order->may_commit(order) == NGX_OK) {
        return NGX_OK;
    }

    order->refused = 1;
    ngx_log_error(NGX_LOG_INFO, order->log, 0,
                  "autocert: order for \"%V\" stopped before it was committed",
                  &order->domain);

    return NGX_ERROR;
}


/* Step 2: POST newOrder with the single dns identifier. */
static ngx_int_t
ngx_autocert_order_new_order(ngx_autocert_order_t *order)
{
    ngx_str_t  payload;
    u_char    *p;
    size_t     size;
    ngx_str_t  type;
    ngx_int_t  rc;
    void       (*on_new_order)(ngx_autocert_order_t *) = order->on_new_order;

    if (ngx_autocert_order_gate(order) != NGX_OK) {
        return NGX_ERROR;
    }

    /* An IP-address identifier (LE IP certs, RFC 8738) uses type "ip"; a dns
     * name uses "dns". The value is the literal in both cases. */
    if (ngx_autocert_str_is_ip(&order->domain, NULL) != 0) {
        ngx_str_set(&type, "ip");
    } else {
        ngx_str_set(&type, "dns");
    }

    /*
     * {"profile":"<p>",}{"identifiers":[{"type":"<type>","value":"<domain>"}]}
     * The optional profile member (ACME Profiles draft) is emitted only when
     * autocert_profile is set or directory_done chose one for an IP. The
     * profile value is a CA-defined token (letters/digits/'-'), no JSON-special
     * chars, so it needs no escaping. It is placed FIRST inside the object.
     */
    size = sizeof("{\"identifiers\":[{\"type\":\"\",\"value\":\"\"}]}") - 1
           + type.len + order->domain.len;
    if (order->profile.len) {
        size += sizeof("\"profile\":\"\",") - 1 + order->profile.len;
    }
    if (order->replaces.len != 0) {
        size += sizeof("\"replaces\":\"\",") - 1 + order->replaces.len;
    }

    payload.data = ngx_pnalloc(order->pool, size);
    if (payload.data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(payload.data, "{", 1);
    if (order->profile.len) {
        p = ngx_cpymem(p, "\"profile\":\"", sizeof("\"profile\":\"") - 1);
        p = ngx_cpymem(p, order->profile.data, order->profile.len);
        p = ngx_cpymem(p, "\",", sizeof("\",") - 1);
    }
    if (order->replaces.len != 0) {
        p = ngx_cpymem(p, "\"replaces\":\"", sizeof("\"replaces\":\"") - 1);
        p = ngx_cpymem(p, order->replaces.data, order->replaces.len);
        p = ngx_cpymem(p, "\",", sizeof("\",") - 1);
    }
    p = ngx_cpymem(p, "\"identifiers\":[{\"type\":\"",
                   sizeof("\"identifiers\":[{\"type\":\"") - 1);
    p = ngx_cpymem(p, type.data, type.len);
    p = ngx_cpymem(p, "\",\"value\":\"", sizeof("\",\"value\":\"") - 1);
    p = ngx_cpymem(p, order->domain.data, order->domain.len);
    p = ngx_cpymem(p, "\"}]}", sizeof("\"}]}") - 1);
    payload.len = p - payload.data;

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: POST newOrder for \"%V\" to \"%V\"",
                   &order->domain, &order->new_order_url);

    rc = ngx_autocert_account_post(order->account, &order->new_order_url,
                                   &payload,
                                   ngx_autocert_order_new_order_done, order);

    /* A3.4: the newOrder POST is now accepted for sending — a real order
     * against the CA budget. Count both the initial POST and any replacement
     * fallback; account-level badNonce handling stays within its own POST. */
    if (rc == NGX_OK && on_new_order != NULL) {
        on_new_order(order);
    }

    return rc;
}


static void
ngx_autocert_order_new_order_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_order_t       *order;
    ngx_autocert_json_value_t  *root, *authzs, *a0;
    ngx_str_t                  *loc, fin, az;
    ngx_int_t                   ok = NGX_ERROR;
    static const ngx_str_t      already_replaced =
        ngx_string("urn:ietf:params:acme:error:alreadyReplaced");
    static const ngx_str_t      type_key = ngx_string("type");

    if (req == NULL) {
        /*
         * Defensive only — not reached in practice. The account POST primitive
         * reserves a non-NULL post_fail_req up front (M9d), so an *async*
         * failure still calls this handler with a real req; a *synchronous*
         * ngx_autocert_account_post() error returns NGX_ERROR to the caller,
         * which finishes the order itself and never invokes this handler. So a
         * NULL req would mean the order is already being torn down elsewhere:
         * we cannot recover the order (it lives in req->data), so just return.
         * The same invariant covers the bare `req == NULL` guards in the other
         * order *_done callbacks below.
         */
        return;
    }

    order = req->data;
    ngx_autocert_order_note_retry_after(order, req);

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: newOrder done rc:%i status:%ui", rc,
                   req->status);

    /* Once a PQ newOrder has an ambiguous asynchronous outcome, the CA may
     * have committed the order even when the response was lost or replaced by
     * a gateway/server response. Consume that attempt so a later sweep cannot
     * create a second order. An explicit 4xx rejection is safe to retry; a
     * synchronous account_post() error never reaches this callback because
     * the request was not accepted for sending. */
    if (order->pqc && !req->bad_nonce_retry_not_sent
        && (rc != NGX_OK || req->status < 400 || req->status >= 500))
    {
        order->pqc_created = 1;
    }

    if (rc == NGX_OK && req->status == 409 && order->replaces.len != 0) {
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        if (ngx_autocert_order_member_is(root, &type_key, &already_replaced)) {
            ngx_str_null(&order->replaces);  /* fallback cannot repeat */
            if (!req->fresh_nonce) {
                ngx_str_null(&order->account->nonce);
            }
            ngx_destroy_pool(req->pool);
            if (ngx_autocert_order_new_order(order) != NGX_OK) {
                ngx_autocert_order_finish(order, NGX_ERROR);
            }
            return;
        }
    }

    /* newOrder replies 201 Created with the order URL in Location. */
    if (rc == NGX_OK && req->status == 201) {
        order->pqc_created = order->pqc;
        loc = ngx_autocert_acme_header(req, "Location");
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);

        if (loc != NULL && loc->len > 0 && root != NULL
            && (!order->pqc
                || ngx_autocert_order_pqc_profile_matches(root,
                                                          &order->profile))
            && ngx_autocert_json_object_str(root, "finalize", &fin) == NGX_OK)
        {
            authzs = ngx_autocert_json_object_get(root, "authorizations");
            if (authzs != NULL
                && ngx_autocert_json_array_count(authzs) >= 1)
            {
                a0 = ngx_autocert_json_array_item(authzs, 0);
                if ( a0 != NULL && a0->type == NGX_AUTOCERT_JSON_STRING &&
                     ( az = a0->u.string, az.len > 0 ) /* reject "" authz URL */
                     && fin.len > 0 &&
                     ngx_autocert_order_dup( order, &order->order_url, loc ) ==
                         NGX_OK &&
                     ngx_autocert_order_dup( order, &order->finalize_url,
                                             &fin ) == NGX_OK &&
                     ngx_autocert_order_dup( order, &order->authz_url, &az ) ==
                         NGX_OK ) {
                    ok = NGX_OK;
                }
            }
        }
    }

    if (ok != NGX_OK) {
        static const ngx_str_t  invalid_profile =
            ngx_string("urn:ietf:params:acme:error:invalidProfile");
        if (order->pqc && req->status == 400 && rc == NGX_OK) {
            root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                           req->body_out.len);
            if (ngx_autocert_order_member_is(root, &type_key, &invalid_profile))
            {
                ok = NGX_DECLINED;
            }
        }
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: newOrder failed, status %ui", req->status);

        /* A server error, or a problem that can be about the field. The
         * scheduled retry omits it: no extra request now. */
        if (rc == NGX_OK && order->replaces.len != 0) {
            ngx_uint_t  drop = req->status >= 500 && req->status < 600;

            if (req->status >= 400 && req->status < 500
                && req->status != 429)
            {
                static const ngx_str_t  malformed =
                    ngx_string("urn:ietf:params:acme:error:malformed");
                static const ngx_str_t  unauthorized =
                    ngx_string("urn:ietf:params:acme:error:unauthorized");

                root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                               req->body_out.len);
                drop = ngx_autocert_order_member_is(root, &type_key,
                                                    &malformed)
                       || ngx_autocert_order_member_is(root, &type_key,
                                                       &unauthorized);
            }

            if (drop) {
                (void) ngx_autocert_order_replaces_skip(&order->replaces, 1);
                ngx_log_error(NGX_LOG_WARN, order->log, 0,
                              "autocert: newOrder with \"replaces\" for "
                              "\"%V\" failed, the next attempt omits it",
                              &order->domain);
            }
        }
    }

    ngx_destroy_pool(req->pool);

    if (ok != NGX_OK) {
        ngx_autocert_order_finish(order, ok);
        return;
    }

    if (ngx_autocert_order_get_authz(order) != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
    }
}


/* Step 3: POST-as-GET the authorization to read its challenges. */
static ngx_int_t
ngx_autocert_order_get_authz(ngx_autocert_order_t *order)
{
    ngx_str_t  empty = ngx_null_string;

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: POST-as-GET authz \"%V\"", &order->authz_url);

    return ngx_autocert_account_post(order->account, &order->authz_url, &empty,
                                     ngx_autocert_order_authz_done, order);
}


/* Whether the authorization lists a challenge of this type, usable or not. */
static ngx_uint_t
ngx_autocert_order_offers(ngx_autocert_json_value_t *challenges,
    const char *want)
{
    ngx_str_t                     type;
    ngx_autocert_json_element_t  *element;

    if (challenges == NULL || challenges->type != NGX_AUTOCERT_JSON_ARRAY) {
        return 0;
    }

    for (element = challenges->u.elements;
         element != NULL;
         element = element->next)
    {
        if (element->value != NULL
            && ngx_autocert_json_object_str(element->value, "type", &type)
               == NGX_OK
            && type.len == ngx_strlen(want)
            && ngx_strncmp(type.data, want, type.len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


/* The offered challenge types for the log. This is text from the CA, so each
 * type is cut short and escaped. */
static ngx_str_t
ngx_autocert_order_offered(ngx_autocert_json_value_t *challenges, u_char *buf,
    size_t size)
{
    u_char                       *p = buf;
    ngx_str_t                     type, out;
    ngx_autocert_json_element_t  *element;

    element = (challenges != NULL
               && challenges->type == NGX_AUTOCERT_JSON_ARRAY)
              ? challenges->u.elements : NULL;

    for ( /* void */ ; element != NULL; element = element->next) {
        if (element->value == NULL
            || ngx_autocert_json_object_str(element->value, "type", &type)
               != NGX_OK)
        {
            continue;
        }

        type.len = ngx_min(type.len, NGX_AUTOCERT_LOG_TYPE_MAX);
        if ((size_t) (buf + size - p) < 2 + 6 * type.len) {
            break;
        }

        if (p != buf) {
            p = ngx_cpymem(p, ", ", 2);
        }
        p = (u_char *) ngx_escape_json(p, type.data, type.len);
    }

    if (p == buf) {
        ngx_str_set(&out, "none");
        return out;
    }

    out.data = buf;
    out.len = p - buf;
    return out;
}


/* Copy token and URL of the first usable `want` challenge into the order. */
static ngx_int_t
ngx_autocert_order_select_challenge(ngx_autocert_order_t *order,
    ngx_autocert_json_value_t *challenges, ngx_str_t *want)
{
    ngx_str_t                     token, type, url, chstatus;
    ngx_autocert_json_value_t    *ch;
    ngx_autocert_json_element_t  *element;

    if (challenges != NULL && challenges->type == NGX_AUTOCERT_JSON_ARRAY)
    {
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                       "autocert: selecting authz challenge, want \"%V\"",
                       want);

        /* Indexed lookups would restart at the list head each time. */
        for (element = challenges->u.elements;
             element != NULL;
             element = element->next)
        {
            ch = element->value;
            if (ch == NULL) {
                continue;
            }
            if (ngx_autocert_json_object_str(ch, "type", &type) != NGX_OK
                || type.len != want->len
                || ngx_strncmp(type.data, want->data, want->len) != 0)
            {
                continue;
            }
            if (ngx_autocert_json_object_str(ch, "status", &chstatus)
                == NGX_OK)
            {
                if (chstatus.len != sizeof("pending") - 1
                    || ngx_strncmp(chstatus.data, "pending",
                                   sizeof("pending") - 1) != 0)
                {
                    continue;
                }
            }
            if (ngx_autocert_json_object_str(ch, "token", &token) == NGX_OK
                && ngx_autocert_order_token_safe(&token)
                && ngx_autocert_json_object_str(ch, "url", &url) == NGX_OK
                && ngx_autocert_order_dup(order, &order->token, &token)
                   == NGX_OK
                && ngx_autocert_order_dup(order, &order->challenge_url,
                                          &url) == NGX_OK)
            {
                ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                               "autocert: selected %V challenge token "
                               "\"%V\"", want, &order->token);
                return NGX_OK;  /* first usable challenge */
            }
            /* malformed/unsafe challenge entry — keep scanning for a usable
             * one (a hostile token never reaches the keyauth/store/cert).
             */
        }
    }

    return NGX_ERROR;
}


/* Set order->keyauth. Destroys the request pool in every case. */
static ngx_int_t
ngx_autocert_order_build_keyauth(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req)
{
    u_char     *p;
    ngx_str_t   thumb, keyauth;

    /* keyauth = token "." base64url(SHA-256(account JWK)). */
    if (ngx_http_autocert_jwk_thumbprint(req->pool, order->account->key,
                                         &thumb)
        != NGX_OK)
    {
        ngx_destroy_pool(req->pool);
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: JWK thumbprint failed");
        return NGX_ERROR;
    }

    keyauth.len = order->token.len + 1 + thumb.len;
    keyauth.data = ngx_pnalloc(order->pool, keyauth.len);
    if (keyauth.data == NULL) {
        ngx_destroy_pool(req->pool);
        return NGX_ERROR;
    }
    p = ngx_cpymem(keyauth.data, order->token.data, order->token.len);
    *p++ = '.';
    ngx_memcpy(p, thumb.data, thumb.len);
    order->keyauth = keyauth;

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: built key authorization for \"%V\", %uz bytes",
                   &order->domain, keyauth.len);

    ngx_destroy_pool(req->pool);

    return NGX_OK;
}


/* NGX_AGAIN: dns-01 is armed and responds later by itself. */
static ngx_int_t
ngx_autocert_order_publish_challenge(ngx_autocert_order_t *order)
{
    ngx_int_t  rc;

    /*
     * Publish the challenge answer where the worker can serve it:
     *  - tls-alpn-01: a self-signed challenge cert (SAN + acmeIdentifier) in
     * the ALPN store, served at the handshake on ALPN "acme-tls/1" (M10b);
     *  - http-01: token->keyauth in the token store, served by the :80 handler.
     */
    if (order->challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01) {
        rc = ngx_autocert_alpn_publish_answer(order->alpn_zone, &order->domain,
                                    &order->keyauth, order->log,
                                    order->pqc_strict,
                                    &order->alpn_publication);
        if (rc != NGX_OK) {
            if (rc == NGX_BUSY && order->on_publish != NULL) {
                order->refused = 1;
            }
            return NGX_ERROR;
        }
    } else if (order->challenge == NGX_AUTOCERT_CHALLENGE_DNS_01) {
        /*
         * dns-01 publishes a TXT record out-of-band (an operator exec hook,
         * D3) and must then WAIT for DNS propagation before asking the CA to
         * validate. publish_dns arms the propagation-delay timer, whose handler
         * calls ngx_autocert_order_respond — so the caller must NOT
         * respond itself.
         */
        if (ngx_autocert_order_publish_dns(order) != NGX_OK) {
            return NGX_ERROR;
        }
        return NGX_AGAIN;
    } else {
        if (ngx_autocert_challenge_set(order->challenge_zone, &order->token,
                                       &order->keyauth)
            != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: could not publish challenge token");
            return NGX_ERROR;
        }
        order->challenge_set = 1;
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                       "autocert: published http-01 challenge for \"%V\"",
                       &order->domain);
    }

    return NGX_OK;
}


static void
ngx_autocert_order_authz_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_order_t       *order;
    ngx_autocert_json_value_t  *root, *challenges;
    ngx_uint_t                  fallback = 0;
    ngx_int_t                   ok = NGX_ERROR;

    if (req == NULL) {
        return;
    }

    order = req->data;
    ngx_autocert_order_note_retry_after(order, req);

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: authz done rc:%i status:%ui", rc, req->status);

    if (rc == NGX_OK && req->status == 200) {
        ngx_str_t  azstatus, want;

        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        challenges = (root != NULL)
                     ? ngx_autocert_json_object_get(root, "challenges") : NULL;

        /* Validation over http-01 cannot be proven to be post-quantum. */
        if (order->pqc_strict) {
            order->http01_fallback = NGX_AUTOCERT_HTTP01_FALLBACK_OFF;
        }

        /* The default tls-alpn-01 is only a guess about the CA: follow what it
         * offers. Before the reuse check, as the PQ record names the type. */
        if (order->http01_fallback != NGX_AUTOCERT_HTTP01_FALLBACK_OFF
            && ngx_autocert_order_offers(challenges, "http-01")
            && !ngx_autocert_order_offers(challenges, "tls-alpn-01"))
        {
            order->challenge = NGX_AUTOCERT_CHALLENGE_HTTP_01;
            fallback = 1;
        }

        /*
         * If the CA already considers this authorization valid (it caches a
         * recent successful validation — common on reissue/renewal), there is
         * no pending challenge to answer: POSTing the challenge would 400.
         * Skip straight to finalize. (RFC 8555 §7.5.1: an order may reuse an
         * existing valid authz.)
         */
        if (root != NULL
            && ngx_autocert_json_object_str(root, "status", &azstatus) == NGX_OK
            && azstatus.len == sizeof("valid") - 1
            && ngx_strncmp(azstatus.data, "valid", azstatus.len) == 0)
        {
            order->authz_reused = 1;
            ngx_destroy_pool(req->pool);
            if (order->pqc_strict) {
                ngx_log_error(NGX_LOG_ERR, order->log, 0,
                              "autocert: the CA reuses an earlier "
                              "authorization for \"%V\", which does not prove "
                              "a post-quantum validation; no certificate until "
                              "it expires", &order->domain);
                ngx_autocert_order_finish(order, NGX_ERROR);
                return;
            }
            ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                          "autocert: authorization for \"%V\" already valid; "
                          "skipping challenge", &order->domain);
            if (ngx_autocert_order_finalize(order) == NGX_ERROR) {
                ngx_autocert_order_finish(order, NGX_ERROR);
            }
            return;
        }

        /* The challenge type to answer. */
        if (order->challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01) {
            ngx_str_set(&want, "tls-alpn-01");
        } else if (order->challenge == NGX_AUTOCERT_CHALLENGE_DNS_01) {
            ngx_str_set(&want, "dns-01");
        } else {
            ngx_str_set(&want, "http-01");
        }

        ok = ngx_autocert_order_select_challenge(order, challenges, &want);
        if (ok != NGX_OK) {
            u_char     buf[NGX_AUTOCERT_LOG_OFFERED_MAX];
            ngx_str_t  offered, ca;

            if (order->http01_fallback != NGX_AUTOCERT_HTTP01_FALLBACK_OFF
                && !fallback
                && !ngx_autocert_order_offers(challenges, "tls-alpn-01"))
            {
                ngx_str_set(&want, "tls-alpn-01 or http-01");
            }

            offered = ngx_autocert_order_offered(challenges, buf, sizeof(buf));
            ca = ngx_autocert_acme_log_url(req->pool, &order->directory_url);
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: CA \"%V\" offers no usable %V challenge "
                          "for \"%V\"; offered: %V", &ca,
                          &want, &order->domain, &offered);
            ngx_destroy_pool(req->pool);
            ngx_autocert_order_finish(order, NGX_ERROR);
            return;
        }

        if (fallback) {
            ngx_str_t  ca = ngx_autocert_acme_log_url(req->pool,
                                                      &order->directory_url);

            ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                          "autocert: CA \"%V\" offers no tls-alpn-01 for "
                          "\"%V\", using http-01; set \"autocert_challenge\" "
                          "to choose the challenge", &ca, &order->domain);
            ngx_autocert_http01_port80_log(order->log, order->http01_fallback);
        }
    }

    if (ok != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: could not read the authorization for \"%V\" "
                      "(status %ui)", &order->domain, req->status);
        ngx_destroy_pool(req->pool);
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    if (ngx_autocert_order_build_keyauth(order, req) != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    rc = ngx_autocert_order_publish_challenge(order);
    if (rc == NGX_OK && order->on_publish != NULL) {
        order->answer_shared = 1;
        rc = order->on_publish(order);
        if (rc != NGX_OK && rc != NGX_AGAIN) {
            order->refused = 1;
        }
    }

    if (rc == NGX_AGAIN) {
        return;
    }
    if (rc != NGX_OK || ngx_autocert_order_respond(order) != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
    }
}

void
ngx_autocert_order_answered(ngx_autocert_order_t *order, ngx_int_t rc)
{
    if (rc == NGX_OK) {
        ngx_log_error(NGX_LOG_INFO, order->log, 0,
                      "autocert: challenge answer for \"%V\" shared, "
                      "waiting %M ms for the other hosts", &order->domain,
                      (ngx_msec_t) NGX_AUTOCERT_ORDER_SHARE_DELAY);
        ngx_autocert_order_delay(order, NGX_AUTOCERT_ORDER_SHARE_DELAY);
        return;
    }

    if (rc == NGX_DONE) {
        if (ngx_autocert_order_gate(order) != NGX_OK
            || ngx_autocert_order_respond(order) != NGX_OK)
        {
            ngx_autocert_order_finish(order, NGX_ERROR);
        }
        return;
    }

    order->refused = 1;
    ngx_autocert_order_finish(order, NGX_ERROR);
}


/*
 * M16 (D3): run a dns-01 operator hook (publish or remove the TXT record) by
 * fork+execve, argv = { hook, "_acme-challenge.<name>", <txt>, NULL }, or
 * { hook, "--", "_acme-challenge.<name>", <txt>, NULL } with end_of_options.
 *
 * The hook inherits the worker's environment by design: operators routinely
 * pass DNS-provider credentials to the hook via environment (certbot-manual
 * convention), so sanitizing it would break the common case. The hook path is
 * an absolute, config-validated path the operator controls, not attacker input.
 *
 * Completion is observed asynchronously by a timer callback. Hooks are expected
 * to be short (e.g. a curl to a DNS-provider API); the separate propagation
 * delay is also handled asynchronously. Neither wait may block worker 0.
 *
 * Safety: never system()/popen() (no shell, no injection surface); the child
 * closes every inherited descriptor above stderr (the worker's epoll/listen fds
 * are not guaranteed FD_CLOEXEC) and _exit()s — never exit() — on execve
 * failure so no nginx atexit/cleanup handler runs in the half-forked child. The
 * domain and base64url TXT value are validated before they reach the child
 * argv.
 */

#if (NGX_WIN32)
/*
 * Worst-case win32 lpCommandLine size: hook path (NGX_MAX_PATH) + the
 * "_acme-challenge." name (bounded by domain_identifier_safe's own length
 * checks, well under NGX_MAX_PATH) + the fixed 43-char TXT value + an optional
 * "--", each wrapped in quotes and worst-case byte-doubled by
 * ngx_autocert_win32_quote_arg(), plus separators. Generous by design —
 * quote_arg() itself is the hard bound (ENAMETOOLONG on overflow), this only
 * sizes the stack buffer comfortably above any real input.
 */
#define NGX_AUTOCERT_DNS_HOOK_CMDLINE_MAX  (NGX_MAX_PATH * 4)
#endif

#if (NGX_WIN32)

/*
 * win32 half of the dns-01 hook spawn: CreateProcessW + Job Object, the
 * platform counterpart of the POSIX fork/execve/waitpid/kill arm above.
 * Each POSIX behaviour has a required win32 counterpart (see the design
 * comment on ngx_autocert_order_dns_hook() above); this function preserves
 * all of them:
 *
 *  - process GROUP -> JOB OBJECT: CreateJobObjectW + JOB_OBJECT_LIMIT_KILL_
 *    ON_JOB_CLOSE is what makes TerminateJobObject() on timeout equivalent
 *    to kill(-pid, SIGKILL) — it kills the hook's whole subtree, not just
 *    the direct process. A bare TerminateProcess() would leak children.
 *  - double-setpgid race -> CREATE_SUSPENDED + AssignProcessToJobObject +
 *    ResumeThread: the process cannot start running (and possibly spawn a
 *    child of its own that escapes the job) before it is assigned.
 *  - no shell, ever: CreateProcessW with lpApplicationName set to the hook
 *    path and a quoted lpCommandLine built by ngx_autocert_win32_quote_arg()
 *    (ngx_autocert_shared.h) — the CommandLineToArgvW quoting rules, unit
 *    tested on Linux since the function has no win32-header dependency.
 *  - environ -> lpEnvironment = NULL: the child inherits the worker's
 *    environment, matching POSIX (operators pass DNS credentials via env).
 *    Never reference environ/__p__environ on win32.
 *  - close-every-fd -> bInheritHandles = TRUE with a
 *    PROC_THREAD_ATTRIBUTE_HANDLE_LIST that names only the NUL handle used
 *    for the standard streams: the child inherits no other handle.
 *  - status polling -> the timer callback uses WaitForSingleObject(proc, 0),
 *    never an in-worker wait.
 *  - SIGKILL -> TerminateJobObject() on the deadline, then the status timer
 *    performs nonblocking cleanup.
 *  - WIFEXITED/WEXITSTATUS -> GetExitCodeProcess(); no signal concept, so
 *    only the exit-code branch of the failure log line applies.
 *
 * Every handle (process, thread, job) is closed on every path, including
 * every error path, through the single `cleanup:` label — a leaked job
 * handle would keep KILL_ON_JOB_CLOSE from ever firing on the next call.
 */
static ngx_int_t
ngx_autocert_dns_hook_spawn_win32(ngx_autocert_order_t *order, ngx_str_t *hook,
    char **argv, ngx_msec_t timeout_ms)
{
    ngx_int_t                          rc;
    ngx_int_t                          off;
    ngx_uint_t                         n;
    char cmdline[NGX_AUTOCERT_DNS_HOOK_CMDLINE_MAX];
    HANDLE                              job, proc, thr, nul;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION  jeli;
    NGX_AUTOCERT_STARTUPINFOEXW        six;
    PROCESS_INFORMATION                pi;
    SECURITY_ATTRIBUTES                sa;
    LPVOID                             attrlist;
    SIZE_T                             attrlist_size;
    HANDLE                             handles[1];
    wchar_t                             hook_w[NGX_MAX_PATH];
    wchar_t cmdline_w[NGX_AUTOCERT_DNS_HOOK_CMDLINE_MAX];

    job = NULL;
    proc = NULL;
    thr = NULL;
    nul = NULL;
    attrlist = NULL;
    rc = NGX_ERROR;

    /* Build one lpCommandLine string from the NULL-terminated argv[] the
     * POSIX arm execve()s -- properly quoted, never shell-interpreted. */
    off = 0;
    for (n = 0; argv[n] != NULL && off >= 0; n++) {
        off = ngx_autocert_win32_quote_arg(argv[n], cmdline, sizeof(cmdline),
                                            (size_t) off);
    }
    if (off < 0) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: dns-01 hook command line too long for "
                      "\"%V\"", hook);
        goto cleanup;
    }

    /* UTF-8 -> UTF-16, same MultiByteToWideChar idiom the rest of this
     * module's win32 paths use (ngx_autocert_win32_oa() et al.): caller-
     * owned stack buffers, no heap allocation, so there is no wide-string
     * cleanup path to get wrong. */
    if (MultiByteToWideChar(CP_UTF8, 0, argv[0], -1, hook_w,
                             NGX_MAX_PATH) <= 0
        || MultiByteToWideChar(CP_UTF8, 0, cmdline, -1, cmdline_w,
                                NGX_AUTOCERT_DNS_HOOK_CMDLINE_MAX) <= 0)
    {
        errno = ngx_autocert_win32_errno(ERROR_BAD_PATHNAME);
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 hook path conversion failed for "
                      "\"%V\"", hook);
        goto cleanup;
    }

    job = CreateJobObjectW(NULL, NULL);
    if (job == NULL) {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 CreateJobObjectW() failed");
        goto cleanup;
    }

    ngx_memzero(&jeli, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                  &jeli, sizeof(jeli)))
    {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 SetInformationJobObject() failed");
        goto cleanup;
    }

    ngx_memzero(&six, sizeof(six));
    /* EXTENDED_STARTUPINFO_PRESENT: the size of the whole extended struct,
     * else CreateProcessW() fails with ERROR_INVALID_PARAMETER. */
    six.StartupInfo.cb = sizeof(six);
    ngx_memzero(&pi, sizeof(pi));

    /* Open NUL as the child's stdin/stdout/stderr: one inheritable handle,
     * reused for all three std slots (the hook's output is not captured,
     * only given somewhere valid to go -- see the comment below). */
    ngx_memzero(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    sa.lpSecurityDescriptor = NULL;

    nul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                       OPEN_EXISTING, 0, NULL);
    if (nul == INVALID_HANDLE_VALUE) {
        nul = NULL;
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 CreateFileW(NUL) failed");
        goto cleanup;
    }

    six.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
    six.StartupInfo.hStdInput = nul;
    six.StartupInfo.hStdOutput = nul;
    six.StartupInfo.hStdError = nul;

    /* bInheritHandles = TRUE below is only safe paired with an explicit
     * PROC_THREAD_ATTRIBUTE_HANDLE_LIST naming exactly the handles the child
     * needs -- a bare bInheritHandles = TRUE would hand the hook every
     * inheritable worker handle. Size the list first (NULL buffer, per the
     * documented two-call protocol), allocate from the order pool, then
     * build it for real. `handles` holds ONE unique handle (nul, reused for
     * all three std slots): the attribute list count is the number of
     * unique inheritable handles, not the number of std slots pointing at
     * them, so this is sized for 1, not 3. */
    attrlist_size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrlist_size);

    attrlist = ngx_pnalloc(order->pool, attrlist_size);
    if (attrlist == NULL) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: dns-01 attribute list allocation failed "
                      "for \"%V\"", hook);
        goto cleanup;
    }

    if (!InitializeProcThreadAttributeList(attrlist, 1, 0, &attrlist_size)) {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 InitializeProcThreadAttributeList() "
                      "failed");
        attrlist = NULL;    /* not initialized -- do not Delete it */
        goto cleanup;
    }

    handles[0] = nul;

    if (!UpdateProcThreadAttribute(attrlist, 0,
                                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                    handles, sizeof(handles), NULL, NULL))
    {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 UpdateProcThreadAttribute() failed");
        goto cleanup;
    }

    six.lpAttributeList = attrlist;

    /* lpEnvironment = NULL: inherit, matching POSIX environ (DNS-provider
     * credentials are passed via env by operator convention). bInheritHandles
     * = TRUE, paired with the PROC_THREAD_ATTRIBUTE_HANDLE_LIST above, so the
     * child inherits exactly the NUL handle used for its three std slots and
     * nothing else -- the win32 analogue of, and as tight as, the POSIX
     * close-every-fd-above-stderr loop. CREATE_SUSPENDED: hold the process
     * before it can run (or spawn a child that escapes the job) until
     * AssignProcessToJobObject() below completes -- the win32 analogue of
     * the double-setpgid race guard. EXTENDED_STARTUPINFO_PRESENT: required
     * whenever lpStartupInfo carries an attribute list via STARTUPINFOEXW
     * rather than a plain STARTUPINFOW.
     *
     * The child gets valid stdin/stdout/stderr handles (NUL), so a hook
     * relying on them not being invalid no longer misbehaves; the hook's
     * actual output is still not captured into the nginx error log (NUL
     * discards it), matching the exit-code-only contract this function
     * already documents below. Closing that gap fully would need a pipe
     * pumped into ngx_log_error, which is a larger change than this item's
     * scope -- the point of W8b was only that the child gets valid handles,
     * never that we hand it the whole worker's handle table. */
    if (!CreateProcessW(hook_w, cmdline_w, NULL, NULL, TRUE,
                         CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
                         NULL, NULL, &six.StartupInfo, &pi))
    {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 CreateProcessW() failed for \"%V\"",
                      hook);
        goto cleanup;
    }

    proc = pi.hProcess;
    thr = pi.hThread;

    if (!AssignProcessToJobObject(job, proc)) {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 AssignProcessToJobObject() failed");
        TerminateProcess(proc, 1);
        ResumeThread(thr);      /* let it die instead of leaking suspended */
        goto cleanup;
    }

    if (ResumeThread(thr) == (DWORD) -1) {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 ResumeThread() failed");
        TerminateJobObject(job, 1);
        goto cleanup;
    }

    /* The nginx worker never waits for a hook.  Retain these handles until a
     * timer callback observes its terminal state with a zero-time wait. */
    order->dns_hook_process = proc;
    order->dns_hook_job = job;
    proc = NULL;
    job = NULL;
    ngx_memzero(&order->dns_hook_timer, sizeof(ngx_event_t));
    ngx_memzero(&order->dns_hook_deadline_timer, sizeof(ngx_event_t));
    order->dns_hook_timer.handler = ngx_autocert_order_dns_hook_timer;
    order->dns_hook_timer.data = order;
    order->dns_hook_timer.log = order->log;
    order->dns_hook_timer.cancelable = 1;
    order->dns_hook_deadline_timer.handler =
        ngx_autocert_order_dns_hook_deadline;
    order->dns_hook_deadline_timer.data = order;
    order->dns_hook_deadline_timer.log = order->log;
    order->dns_hook_deadline_timer.cancelable = 1;
    ngx_add_timer(&order->dns_hook_timer, 20);
    ngx_add_timer(&order->dns_hook_deadline_timer, timeout_ms);
    rc = NGX_AGAIN;

cleanup:

    /* Close every handle on every path -- process, thread, job, NUL, and the
     * attribute list -- so a leaked job handle never keeps
     * KILL_ON_JOB_CLOSE from firing on a future call, and a leaked NUL
     * handle or attribute list never accumulates across hook invocations.
     * attrlist is set to NULL above whenever InitializeProcThreadAttribute
     * List() did not successfully initialize it, so Delete is only called
     * on a list that was actually initialized -- the pool allocation itself
     * is freed with order->pool, not here. */
    if (attrlist != NULL) {
        DeleteProcThreadAttributeList(attrlist);
    }
    if (nul != NULL) {
        CloseHandle(nul);
    }
    if (thr != NULL) {
        CloseHandle(thr);
    }
    if (proc != NULL) {
        CloseHandle(proc);
    }
    if (job != NULL) {
        CloseHandle(job);
    }

    return rc;
}

#endif /* NGX_WIN32 */


/* Launch once; completion is observed only from nginx timer callbacks.  SIGCHLD
 * stays blocked in this worker while the raw child is outstanding so nginx's
 * generic reaper cannot consume the status before our one-shot waitpid call. */
static ngx_int_t
ngx_autocert_dns_hook_spawn(ngx_autocert_order_t *order, ngx_str_t *hook,
    char **argv, ngx_msec_t timeout_ms)
{
#if (NGX_WIN32)
    return ngx_autocert_dns_hook_spawn_win32(order, hook, argv, timeout_ms);
#else
    pid_t      pid;
    sigset_t   set;

    sigemptyset(&set);
    sigaddset(&set, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &set, &order->dns_hook_sigmask) != 0) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 sigprocmask() failed");
        return NGX_ERROR;
    }

    pid = fork();
    if (pid < 0) {
        (void) sigprocmask(SIG_SETMASK, &order->dns_hook_sigmask, NULL);
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 fork() failed");
        return NGX_ERROR;
    }

    if (pid == 0) {
#if !defined(__FreeBSD__)
        long  maxfd, fd;
#endif
        int   nullfd;
        extern char **environ;

        (void) sigprocmask(SIG_SETMASK, &order->dns_hook_sigmask, NULL);
        (void) setpgid(0, 0);

        /*
         * nginx's master ignores SIGPIPE and SIGSYS (ngx_init_signals()),
         * and both a SIG_IGN disposition and a blocked signal survive
         * fork() and execve() unchanged (POSIX only resets a *handler*,
         * never SIG_IGN, and only for signals not also being caught by the
         * new image). Left alone, the hook program would run with SIGPIPE
         * ignored, silently diverging from the default shell/process
         * expectation that writing to a closed pipe kills the process
         * (e.g. a hook piping into "head"). SIGSYS gets the same treatment
         * for a different reason: an inherited SIG_IGN there turns a
         * seccomp SECCOMP_RET_TRAP into a silent -ENOSYS on the offending
         * syscall instead of killing the hook outright, i.e. a fail-open
         * instead of the fail-closed the sandbox intended. SIGPIPE and
         * SIGSYS are also the COMPLETE set of SIG_IGN entries in nginx's
         * signals[] table (ngx_init_signals()) -- every other entry there
         * installs a real handler, and execve() resets an installed handler
         * to SIG_DFL automatically, so those need no help here. That
         * completeness is what makes restoring just these two a full fix
         * rather than a partial one. Restore SIG_DFL here, in the child
         * only, before exec.
         */
        {
            struct sigaction  sa;

            ngx_memzero(&sa, sizeof(struct sigaction));
            sa.sa_handler = SIG_DFL;
            /* (void) is deliberate, not a missed error path like the fd
             * redirection below: sigaction() cannot fail restoring SIG_DFL
             * for these two signals -- its only failure is EINVAL, which
             * fires solely for SIGKILL/SIGSTOP or an out-of-range signo,
             * neither of which applies here. */
            (void) sigaction(SIGPIPE, &sa, NULL);
            (void) sigaction(SIGSYS, &sa, NULL);

            /* The mask half of the same problem: execve() preserves it too,
             * and a blocked signal defeats the SIG_DFL restore above just as
             * an inherited SIG_IGN would. Clear the whole mask rather than
             * unblocking these two -- the hook is an arbitrary
             * operator-configured program, and the standard contract for
             * spawning one (a shell, posix_spawn with POSIX_SPAWN_SETSIGMASK,
             * glibc system()) is a clean mask. Unblocking only SIGPIPE/SIGSYS
             * would still hand the hook, say, a blocked SIGALRM that stops
             * timeout(1) inside it from ever firing. (void) for the same
             * reason as above: SIG_SETMASK is always valid, and a child
             * between fork and exec has no safe way to report a failure. */
            sigemptyset(&set);
            (void) sigprocmask(SIG_SETMASK, &set, NULL);
        }

        /*
         * Redirect stdin and stdout to /dev/null before the close-everything
         * loop below: without this the hook inherits this worker's real
         * stdin/stdout (whatever nginx was started against — a log pipe, a
         * terminal, or nothing at all), and an arbitrary operator-configured
         * hook program has no business reading or writing either. stderr
         * (fd 2) is deliberately LEFT connected to the worker's stderr: the
         * win32 arm of this same hook only reports an exit code (see its
         * comment above), so fd 2 is the one channel a hook has to surface a
         * diagnostic, and nginx's own stderr is already whatever the admin
         * chose it to be (typically the error log or /dev/null), not a
         * secret. A failed open()/dup2() here aborts the child via _exit()
         * rather than silently running with the wrong stdio.
         */
        nullfd = open("/dev/null", O_RDWR);
        if (nullfd < 0 || dup2(nullfd, STDIN_FILENO) < 0
            || dup2(nullfd, STDOUT_FILENO) < 0)
        {
            _exit(127);
        }
        if (nullfd > STDOUT_FILENO) {
            (void) ngx_autocert_close(nullfd);
        }
#if defined(__FreeBSD__)
        closefrom(3);
#else
#if defined(__linux__) && defined(SYS_close_range)
        if (syscall(SYS_close_range, 3, ~0U, 0) != 0)
#endif
        {
            maxfd = sysconf(_SC_OPEN_MAX);
            if (maxfd < 0) { maxfd = 1024; }
            for ( fd = 3; fd < maxfd; fd++ ) {
                (void) ngx_autocert_close( (int) fd );
            }
        }
#endif
        (void) execve(argv[0], argv, environ);
        _exit(127);
    }

    (void) setpgid(pid, pid);
    order->dns_hook_pid = pid;
    ngx_memzero(&order->dns_hook_timer, sizeof(ngx_event_t));
    ngx_memzero(&order->dns_hook_deadline_timer, sizeof(ngx_event_t));
    order->dns_hook_timer.handler = ngx_autocert_order_dns_hook_timer;
    order->dns_hook_timer.data = order;
    order->dns_hook_timer.log = order->log;
    order->dns_hook_timer.cancelable = 1;
    order->dns_hook_deadline_timer.handler =
        ngx_autocert_order_dns_hook_deadline;
    order->dns_hook_deadline_timer.data = order;
    order->dns_hook_deadline_timer.log = order->log;
    order->dns_hook_deadline_timer.cancelable = 1;
    ngx_add_timer(&order->dns_hook_timer, 20);
    ngx_add_timer(&order->dns_hook_deadline_timer, timeout_ms);
    return NGX_AGAIN;
#endif
}


static void
ngx_autocert_order_dns_hook_done(ngx_autocert_order_t *order, ngx_int_t rc)
{
    if (order->dns_hook_deadline_timer.timer_set) {
        ngx_del_timer(&order->dns_hook_deadline_timer);
    }
    order->dns_hook_pid = NGX_INVALID_PID;

    if (!order->dns_hook_is_add) {
        order->dns_set = 0;
        if (order->dns_hook_after_authz) {
            order->dns_hook_after_authz = 0;
            if (ngx_autocert_order_finalize(order) == NGX_ERROR) {
                ngx_autocert_order_finish(order, NGX_ERROR);
            }
            return;
        }
        if (order->dns_hook_cleanup && order->handler) {
            order->dns_hook_cleanup = 0;
            order->handler(order, order->finish_rc);
        }
        return;
    }

    if (rc != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }
    ngx_autocert_order_dns_delay_start(order);
}


static void
ngx_autocert_order_dns_hook_timer(ngx_event_t *ev)
{
#if (NGX_WIN32)
    ngx_autocert_order_t  *order;
    HANDLE                  proc, job;
    DWORD                   wait_rc, exit_code;

    order = ev->data;
    proc = order->dns_hook_process;
    job = order->dns_hook_job;
    if (proc == NULL) {
        return;
    }
    wait_rc = WaitForSingleObject(proc, 0);
    if (wait_rc == WAIT_TIMEOUT) {
        ngx_add_timer(ev, 20);
        return;
    }
    order->dns_hook_process = NULL;
    order->dns_hook_job = NULL;
    if (job != NULL) { CloseHandle(job); }
    if (wait_rc != WAIT_OBJECT_0) {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 hook status failed");
        CloseHandle(proc);
        ngx_autocert_order_dns_hook_done(order, NGX_ERROR);
        return;
    }
    if (!GetExitCodeProcess(proc, &exit_code)) {
        errno = ngx_autocert_win32_errno(GetLastError());
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 hook status failed");
        CloseHandle(proc);
        ngx_autocert_order_dns_hook_done(order, NGX_ERROR);
        return;
    }
    CloseHandle(proc);
    if (order->dns_hook_timed_out || exit_code != 0) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: dns-01 hook failed (exit %d) for \"%V\"",
                      (int) exit_code, &order->domain);
        ngx_autocert_order_dns_hook_done(order, NGX_ERROR);
        return;
    }
    ngx_autocert_order_dns_hook_done(order, NGX_OK);
#else
    ngx_autocert_order_t  *order;
    pid_t                   w;
    int                     status;

    order = ev->data;
    do {
        w = waitpid(order->dns_hook_pid, &status, WNOHANG);
    } while (w == -1 && ngx_autocert_err_is_intr(ngx_errno));
    if (w == 0) {
        ngx_add_timer(ev, 20);
        return;
    }
    (void) sigprocmask(SIG_SETMASK, &order->dns_hook_sigmask, NULL);
    if (w != order->dns_hook_pid) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: dns-01 waitpid() failed");
        ngx_autocert_order_dns_hook_done(order, NGX_ERROR);
        return;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        ngx_log_error( NGX_LOG_ERR, order->log, 0,
                       "autocert: dns-01 hook failed (%s %d) for \"%V\"",
                       WIFEXITED( status ) ? "exit" : "signal",
                       WIFEXITED( status ) ? WEXITSTATUS( status )
                                           : WTERMSIG( status ),
                       &order->domain );
        ngx_autocert_order_dns_hook_done(order, NGX_ERROR);
        return;
    }
    ngx_autocert_order_dns_hook_done(order, NGX_OK);
#endif
}


static void
ngx_autocert_order_dns_hook_deadline(ngx_event_t *ev)
{
    ngx_autocert_order_t  *order = ev->data;

#if !(NGX_WIN32)
    if (order->dns_hook_pid > 0) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: dns-01 hook timed out after %T s, killing",
                      order->dns_hook_timeout);
        if (kill(-order->dns_hook_pid, SIGKILL) != 0) {
            (void) kill(order->dns_hook_pid, SIGKILL);
        }
        order->dns_hook_timed_out = 1;
        if ( !order->dns_hook_timer.timer_set ) {
            ngx_add_timer( &order->dns_hook_timer, 20 );
        }
    }
#else
    if (order->dns_hook_process != NULL) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: dns-01 hook timed out after %T s, killing",
                      order->dns_hook_timeout);
        if (order->dns_hook_job != NULL) {
            (void) TerminateJobObject(order->dns_hook_job, 1);
        } else {
            (void) TerminateProcess(order->dns_hook_process, 1);
        }
        order->dns_hook_timed_out = 1;
        if ( !order->dns_hook_timer.timer_set ) {
            ngx_add_timer( &order->dns_hook_timer, 20 );
        }
    }
#endif
}


static ngx_int_t
ngx_autocert_order_dns_hook(ngx_autocert_order_t *order, ngx_keyval_t *conf,
    ngx_uint_t is_add)
{
    ngx_str_t        *hook = &conf->key;
    ngx_str_t         name;      /* _acme-challenge.<base> */
    ngx_str_t         base;      /* domain with any leading "*." stripped */
    size_t            i;
    u_char           *hook_cstr, *name_cstr, *txt_cstr;
    char             *argv[5];
    ngx_uint_t        n;
    ngx_msec_t        timeout_ms;

    /* A dns-01 identifier may be a wildcard ("*.example.com", D4); the TXT is
     * published at _acme-challenge.<base>, so strip a leading "*." for the name
     * the hook must set. */
    base = order->domain;
    if (base.len >= 2 && base.data[0] == '*' && base.data[1] == '.') {
        base.data += 2;
        base.len -= 2;
    }

    if (ngx_autocert_order_domain_identifier_safe(&base) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: dns-01 refusing to exec hook for unsafe "
                      "domain \"%V\"", &order->domain);
        return NGX_ERROR;
    }

    /* TXT value is base64url(SHA-256(...)) = exactly 43 unpadded chars; reject
     * anything else before it becomes a child argv. */
    if (is_add) {
        if (order->dns_txt_value.len != 43) {
            ngx_log_error(
                NGX_LOG_ERR, order->log, 0,
                "autocert: dns-01 TXT value has bad length for \"%V\"",
                &order->domain );
            return NGX_ERROR;
        }
        for (i = 0; i < order->dns_txt_value.len; i++) {
            u_char  c = order->dns_txt_value.data[i];

            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                  || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            {
                ngx_log_error(NGX_LOG_ERR, order->log, 0,
                              "autocert: dns-01 TXT value not base64url for "
                              "\"%V\"", &order->domain);
                return NGX_ERROR;
            }
        }
    }

    /* Build "_acme-challenge.<base>" and NUL-terminated argv strings in the
     * order pool (execve needs C strings; ngx_str_t are not NUL-terminated). */
    name.len = sizeof("_acme-challenge.") - 1 + base.len;
    name.data = ngx_pnalloc(order->pool, name.len + 1);
    if (name.data == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(ngx_cpymem(name.data, "_acme-challenge.",
                          sizeof("_acme-challenge.") - 1),
               base.data, base.len);
    name.data[name.len] = '\0';
    name_cstr = name.data;

    hook_cstr = ngx_pnalloc(order->pool, hook->len + 1);
    if (hook_cstr == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(hook_cstr, hook->data, hook->len);
    hook_cstr[hook->len] = '\0';

    txt_cstr = ngx_pnalloc(order->pool, order->dns_txt_value.len + 1);
    if (txt_cstr == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(txt_cstr, order->dns_txt_value.data, order->dns_txt_value.len);
    txt_cstr[order->dns_txt_value.len] = '\0';

    /* argv layout: { hook, "_acme-challenge.<name>", <txt>, NULL }. The name
     * always starts with '_' and is never option-like. The TXT value is
     * base64url(SHA-256(keyauth)): a uniform 43-char string over
     * [A-Za-z0-9_-], so it CAN start with '-' (~1/64 of challenges) and a
     * getopt-based hook can misparse it as a flag. This default is a
     * documented contract and must not change: `--` goes in front of the name
     * only for a hook configured with end_of_options. */
    n = 0;
    argv[n++] = (char *) hook_cstr;
    if (conf->value.len != 0) {
        argv[n++] = (char *) "--";
    }
    argv[n++] = (char *) name_cstr;
    argv[n++] = (char *) txt_cstr;
    argv[n] = NULL;

    ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                  "autocert: dns-01 exec %s hook \"%V\" for \"%V\"",
                  is_add ? "add" : "remove", hook, &name);

    /* Same 3600s cap as the propagation delay, computed here so both platform
     * spawn arms below clamp identically — neither one re-derives it. This
     * stays open-coded rather than calling ngx_autocert_sec_to_msec_clamped():
     * that helper treats only "< 0" as "no timeout" (-> 0ms), but config load
     * already rejects a non-positive dns_hook_timeout, and 0 reaching here
     * would still need to mean "no timeout" for a caller that ever passed 0
     * directly. The helper's "< 0 -> 0" is not equivalent to "<= 0 -> 0": a
     * blind substitution would convert an explicit 0 into 0ms (correct here
     * only by coincidence) while changing the boundary this site actually
     * depends on. */
    if (order->dns_hook_timeout <= 0) {
        timeout_ms = 0;
    } else if (order->dns_hook_timeout > 3600) {
        timeout_ms = (ngx_msec_t) 3600 * 1000;
    } else {
        timeout_ms = (ngx_msec_t) order->dns_hook_timeout * 1000;
    }

    /* Each hook has its own deadline outcome.  In particular, a timed-out
     * add-hook must not make the later remove-hook report a timeout too. */
    order->dns_hook_timed_out = 0;

    return ngx_autocert_dns_hook_spawn(order, hook, argv, timeout_ms);
}


/*
 * M16: publish the dns-01 challenge. The TXT record value is
 * base64url(SHA-256(keyauth)) (RFC 8555 §8.4), published at
 * _acme-challenge.<domain>. Publishing is out-of-band via an operator exec
 * hook (wired in D3); here in D2 it is a stub that computes + logs the value
 * (tests pre-seed the record). Either way it sets dns_set and arms the
 * propagation-delay timer, whose handler then POSTs the challenge response.
 */
static ngx_int_t
ngx_autocert_order_publish_dns(ngx_autocert_order_t *order)
{
    ngx_str_t  base;

    if (ngx_http_autocert_dns01_txt(order->pool, &order->keyauth,
                                    &order->dns_txt_value)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: dns-01 TXT value computation failed for "
                      "\"%V\"", &order->domain);
        return NGX_ERROR;
    }

    /* Report the same owner as the hook, without changing the identifier. */
    base = order->domain;
    if (base.len >= 2 && base.data[0] == '*' && base.data[1] == '.') {
        base.data += 2;
        base.len -= 2;
    }

    ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                  "autocert: dns-01 challenge for \"%V\": publish TXT "
                  "_acme-challenge.%V = \"%V\"",
                  &order->domain, &base, &order->dns_txt_value);

    /*
     * D3: publish the TXT via the operator add-hook. Mark dns_set BEFORE the
     * exec so a later unpublish always runs the remove-hook even if the add
     * partially applied (a half-published record must still be cleaned up). An
     * empty hook keeps the D2 stub behaviour (compute + log only) for the
     * plumbing test; production dns-01 requires the hook (enforced at config).
     */
    order->dns_set = 1;
    if (order->dns_hook_add.key.len != 0) {
        ngx_int_t  hook_rc;

        order->dns_hook_is_add = 1;
        hook_rc = ngx_autocert_order_dns_hook(order, &order->dns_hook_add, 1);
        if (hook_rc == NGX_ERROR) {
            return NGX_ERROR;
        }
        if (hook_rc == NGX_AGAIN) {
            return NGX_OK;
        }
    }

    ngx_autocert_order_dns_delay_start(order);
    return NGX_OK;
}


/* Wait for DNS propagation before asking the CA to validate. Clamp the
     * seconds→ms conversion so a negative or absurd configured delay can't wrap
     * the time_t multiply (esp. 32-bit time_t) into a tiny/huge ngx_msec_t.
     * A propagation wait beyond an hour is nonsensical, so cap there.
     * dns_propagation_delay's "< 0 -> 0" semantics match the shared helper's
     * exactly (unlike dns_hook_timeout below, whose "<= 0 -> 0" means
     * something different and stays open-coded), so this uses it directly. */
static void
ngx_autocert_order_dns_delay_start(ngx_autocert_order_t *order)
{
    ngx_autocert_order_delay(order, ngx_autocert_sec_to_msec_clamped(
                                         order->dns_propagation_delay));
}


static void
ngx_autocert_order_delay(ngx_autocert_order_t *order, ngx_msec_t delay)
{
    ngx_memzero(&order->dns_delay_timer, sizeof(ngx_event_t));
    order->dns_delay_timer.handler = ngx_autocert_order_delay_timer;
    order->dns_delay_timer.data = order;
    order->dns_delay_timer.log = order->log;
    /* cancelable: a pending ACME timer must not pin a gracefully-exiting worker
     * 0 open (which would retain .driver.lock and block driver hand-off on
     * reload). The in-flight order is abandoned on exit — ACME is idempotent,
     * it re-orders next sweep. */
    order->dns_delay_timer.cancelable = 1;
    ngx_add_timer(&order->dns_delay_timer, delay);
    ngx_autocert_order_pause(order);
}


static void
ngx_autocert_order_delay_timer(ngx_event_t *ev)
{
    ngx_autocert_order_t  *order = ev->data;

    if (ngx_autocert_order_resume_timer(ev) != NGX_OK) {
        return;
    }

    /* Another host may have taken the claim during the wait. */
    if (ngx_autocert_order_gate(order) != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    if (order->answer_shared && order->on_share_ready != NULL) {
        order->on_share_ready(order);
        return;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: challenge wait elapsed for \"%V\", "
                   "responding", &order->domain);

    if (ngx_autocert_order_respond(order) != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
    }
}


/* Step 4: POST the challenge URL with {} to tell the CA we are ready. */
static ngx_int_t
ngx_autocert_order_respond(ngx_autocert_order_t *order)
{
    ngx_str_t  payload = ngx_string("{}");

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: POST challenge response \"%V\"",
                   &order->challenge_url);

    return ngx_autocert_account_post(order->account, &order->challenge_url,
                                     &payload,
                                     ngx_autocert_order_respond_done, order);
}


/* Is a challenge or authorization with this status still undecided? */
static ngx_uint_t
ngx_autocert_order_authz_unfinished(ngx_str_t *status)
{
    return (status->len == sizeof("pending") - 1
            && ngx_strncmp(status->data, "pending", status->len) == 0)
           || (status->len == sizeof("processing") - 1
               && ngx_strncmp(status->data, "processing", status->len) == 0);
}


static void
ngx_autocert_order_respond_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_order_t       *order;
    ngx_autocert_json_value_t  *root;
    ngx_str_t                   status;
    ngx_int_t                   wait;
    ngx_msec_t                  delay;

    if (req == NULL) {
        return;
    }

    order = req->data;
    wait = ngx_autocert_order_note_retry_after(order, req);

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: challenge response done rc:%i status:%ui", rc,
                   req->status);

    /* The CA accepts the challenge with 200 and status "pending"/"processing".
     */
    if (rc != NGX_OK || (req->status != 200 && req->status != 202)) {
        /*
         * A 400 here is recoverable: on a reorder (a renewal sweep, or just
         * ordering the same name twice) the CA reuses a recently-valid
         * authorization (RFC 8555 §7.5.1), so its challenge is no longer
         * "pending" and POSTing it "ready" is rejected. The authz itself may
         * already be valid -- poll it instead of failing the order: poll_done
         * routes valid->finalize, still-pending->keep polling, invalid->fail.
         * Any other outcome (transport error, 5xx, ...) stays terminal, and so
         * is a 400 for a strict order: "valid" would not prove its validation.
         */
        if (rc == NGX_OK && req->status == 400 && !order->pqc_strict) {
            order->authz_uncertain = 1;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: challenge respond got 400 for \"%V\"; "
                          "re-polling authorization (likely already valid)",
                          &order->domain);

        } else {
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: challenge respond failed, status %ui",
                          req->status);
            ngx_destroy_pool(req->pool);
            ngx_autocert_order_finish(order, NGX_ERROR);
            return;
        }
    }

    /* A challenge that is already decided has nothing to wait for. */
    if (wait > 0) {
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        if (root == NULL
            || ngx_autocert_json_object_str(root, "status", &status) != NGX_OK
            || !ngx_autocert_order_authz_unfinished(&status))
        {
            wait = 0;
        }
    }

    ngx_destroy_pool(req->pool);

    /* Step 5: begin polling the authorization for "valid". */
    ngx_memzero(&order->poll_timer, sizeof(ngx_event_t));
    order->poll_timer.handler = ngx_autocert_order_poll_timer;
    order->poll_timer.data = order;
    order->poll_timer.log = order->log;
    /* cancelable: never pin a gracefully-exiting worker 0 (driver-lock handoff
     * on reload — see audit MED). The bare re-arm in the handler reuses this
     * event, so the flag persists across re-arms. */
    order->poll_timer.cancelable = 1;
    delay = ngx_autocert_order_authz_delay(order, wait);
    ngx_add_timer(&order->poll_timer, delay);
    ngx_autocert_order_pause(order);
    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: authz poll armed in %M ms", delay);
}


static void
ngx_autocert_order_poll_timer(ngx_event_t *ev)
{
    ngx_autocert_order_t  *order = ev->data;
    ngx_str_t              empty = ngx_null_string;

    if (ngx_autocert_order_resume_timer(ev) != NGX_OK) {
        return;
    }

    if (++order->poll_tries > NGX_AUTOCERT_ORDER_POLL_MAX) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: authorization poll timed out");
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: authz poll try %ui for \"%V\"",
                   order->poll_tries, &order->domain);

    if (ngx_autocert_account_post(order->account, &order->authz_url, &empty,
                                  ngx_autocert_order_poll_done, order)
        != NGX_OK)
    {
        ngx_autocert_order_finish(order, NGX_ERROR);
    }
}


/*
 * Whether the valid authorization proves a post-quantum validation: the CA
 * must list the tls-alpn-01 challenge this order answered as valid. Another
 * challenge can have made the authorization valid without a connection to the
 * restricted answer.
 */
static ngx_uint_t
ngx_autocert_order_prove(ngx_autocert_order_t *order,
    ngx_autocert_json_value_t *root)
{
    ngx_str_t                     type, token, status;
    ngx_autocert_json_value_t    *challenges, *ch;
    ngx_autocert_json_element_t  *element;

    challenges = ngx_autocert_json_object_get(root, "challenges");

    if (challenges == NULL || challenges->type != NGX_AUTOCERT_JSON_ARRAY) {
        return 0;
    }

    for (element = challenges->u.elements;
         element != NULL;
         element = element->next)
    {
        ch = element->value;

        if (ch != NULL
            && ngx_autocert_json_object_str(ch, "type", &type) == NGX_OK
            && type.len == sizeof("tls-alpn-01") - 1
            && ngx_strncmp(type.data, "tls-alpn-01", type.len) == 0
            && ngx_autocert_json_object_str(ch, "token", &token) == NGX_OK
            && token.len == order->token.len
            && ngx_strncmp(token.data, order->token.data, token.len) == 0
            && ngx_autocert_json_object_str(ch, "status", &status) == NGX_OK
            && status.len == sizeof("valid") - 1
            && ngx_strncmp(status.data, "valid", status.len) == 0)
        {
            return ngx_autocert_pqpolicy_proven(order->challenge,
                                                order->authz_reused,
                                                order->authz_uncertain);
        }
    }

    return 0;
}


static void
ngx_autocert_order_poll_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_order_t       *order;
    ngx_autocert_json_value_t  *root;
    ngx_str_t                   status;
    ngx_uint_t                  valid, pending;
    ngx_int_t                   wait;

    if (req == NULL) {
        return;
    }

    order = req->data;
    wait = ngx_autocert_order_note_retry_after(order, req);
    valid = 0;
    pending = 0;

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: authz poll done rc:%i status:%ui", rc,
                   req->status);

    if (rc == NGX_OK && req->status == 200) {
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        if (root != NULL
            && ngx_autocert_json_object_str(root, "status", &status) == NGX_OK)
        {
            if (status.len == sizeof("valid") - 1
                && ngx_strncmp(status.data, "valid", status.len) == 0)
            {
                valid = 1;

                if (order->pqc_strict) {
                    order->pqc_proven = ngx_autocert_order_prove(order, root);
                }

            } else if (ngx_autocert_order_authz_unfinished(&status)) {
                pending = 1;
            }
            /* anything else (invalid/deactivated/revoked/expired) -> fail */
        }
    }

    ngx_destroy_pool(req->pool);

    if (valid && order->pqc_strict && !order->pqc_proven) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: the CA did not validate \"%V\" with the "
                      "tls-alpn-01 answer of this order, so a post-quantum "
                      "validation is not proven", &order->domain);
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    if (valid) {
        ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                      "autocert: authorization for \"%V\" is valid",
                      &order->domain);

        /* Step 6: challenge answer no longer needed once validation completed.
         * DNS removal is asynchronous; do not finalize until its callback has
         * cleared the record (a failed remove remains non-fatal). */
        if (order->dns_set && order->dns_hook_remove.key.len != 0) {
            ngx_int_t  hook_rc;

            order->dns_hook_is_add = 0;
            order->dns_hook_after_authz = 1;
            hook_rc = ngx_autocert_order_dns_hook(order,
                                                  &order->dns_hook_remove, 0);
            if (hook_rc == NGX_AGAIN) {
                return;
            }
            order->dns_hook_after_authz = 0;
            order->dns_set = 0;
        } else {
            ngx_autocert_order_unpublish(order);
        }

        /* M6b: finalize the order with a CSR. */
        if (ngx_autocert_order_finalize(order) == NGX_ERROR) {
            ngx_autocert_order_finish(order, NGX_ERROR);
        }
        return;
    }

    if (!pending) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: authorization did not become valid");
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    /* still pending/processing -> poll again after the delay */
    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: authz still pending for \"%V\"", &order->domain);
    ngx_add_timer(&order->poll_timer,
                  ngx_autocert_order_authz_delay(order, wait));
    ngx_autocert_order_pause(order);
}


#if (NGX_THREADS)

/* Which key types route through the thread pool (see the block comment on the
 * keygen slot below). Kept as one predicate so the finalize path and the tests
 * cannot disagree about what "expensive" means. */
static ngx_int_t
ngx_autocert_keygen_is_rsa(ngx_uint_t curve)
{
    return (curve == NGX_HTTP_AUTOCERT_CRYPTO_RSA2048
            || curve == NGX_HTTP_AUTOCERT_CRYPTO_RSA3072
            || curve == NGX_HTTP_AUTOCERT_CRYPTO_RSA4096);
}


/*
 * Off-event-loop RSA certificate-key generation.
 *
 * An nginx thread task CANNOT BE CANCELLED. Once ngx_thread_task_post()
 * accepts it, the worker thread will run it and its completion event will fire
 * on the event loop afterwards — there is no withdraw. Meanwhile a reload or
 * shutdown calls ngx_autocert_driver_drop_order() -> ngx_autocert_order_free(),
 * which destroys order->pool and the pool the order struct itself lives in.
 *
 * So NOTHING the task touches may live in either pool. This slot is a
 * process-lifetime static for exactly the reason the dns-01 orphan table above
 * is one: order->pool is destroyed by _free(), and a cycle pool is released by
 * ngx_clean_old_cycles() once the old cycle retires — either would leave the
 * task dangling across a reload. The driver keeps a single in-flight order per
 * worker (ngx_autocert_order), so one slot is sufficient by construction; the
 * `busy` flag makes that assumption checkable rather than assumed.
 *
 * The worker thread touches ONLY key_type (read) and key/failed (written). It
 * never dereferences `order`, never allocates from a pool, and never logs — so
 * order lifetime is irrelevant to it. The event-loop side owns `order`.
 *
 * Cancellation is therefore a flag, not a stop: ngx_autocert_keygen_abandon()
 * clears the back-pointer, and the completion handler — which always runs, on
 * the event loop — frees the generated EVP_PKEY and releases the slot instead
 * of writing into freed memory. A key generated for a dead order is freed, not
 * leaked and not stored.
 */

typedef struct {
    ngx_thread_task_t       *task;   /* process-pool allocated, reused */
    ngx_autocert_order_t    *order;  /* NULL once abandoned */
    ngx_uint_t               key_type;
    EVP_PKEY                *key;    /* thread -> event loop */
    ngx_uint_t               failed; /* thread -> event loop */
    ngx_uint_t               busy;   /* task posted, completion pending */
    ngx_pool_t              *pqc_pool; /* owns the task's inputs and CSR */
    ngx_str_t                domain;
    const ngx_autocert_mldsa_t  *pqc_alg; /* static table row */
    ngx_str_t                pqc_csr;
} ngx_autocert_keygen_t;

static ngx_autocert_keygen_t  ngx_autocert_keygen;
static ngx_log_t              ngx_autocert_pqc_pool_log;
static ngx_open_file_t        ngx_autocert_pqc_pool_log_file;
static ngx_uint_t             ngx_autocert_pqc_pool_log_ready;


/*
 * Detach the in-flight task from a dying order. Called from
 * ngx_autocert_order_free(). The task keeps running; its completion handler
 * sees order == NULL and cleans up. Idempotent, and a no-op when this order
 * has no task in flight.
 */
static void
ngx_autocert_keygen_abandon(ngx_autocert_order_t *order)
{
    if (ngx_autocert_keygen.busy && ngx_autocert_keygen.order == order) {
        ngx_autocert_keygen.order = NULL;
    }
}


/* Runs on a THREAD-POOL THREAD. No pools, no logging, no order access. */
static void
ngx_autocert_keygen_thread(void *data, ngx_log_t *log)
{
    ngx_autocert_keygen_t  *kg = data;
    ngx_autocert_tls_caps_t  caps;

    (void) log;

    if (kg->pqc_pool != NULL) {
        ngx_autocert_tls_probe(NULL, NULL, &caps);
        kg->key = ngx_http_autocert_mldsa_key_generate(NULL, NULL, &caps,
                                                       kg->pqc_alg);
        kg->failed = (kg->key == NULL
                      || ngx_http_autocert_mldsa_csr_der(kg->pqc_pool, NULL,
                            NULL, kg->key, &kg->domain, &kg->pqc_csr)
                         != NGX_OK);
        return;
    }

    kg->key = ngx_http_autocert_key_generate(kg->key_type);
    kg->failed = (kg->key == NULL);
}


/* Runs on the EVENT LOOP once the task completes. */
static void
ngx_autocert_keygen_completion(ngx_event_t *ev)
{
    ngx_autocert_keygen_t  *kg = ev->data;
    ngx_autocert_order_t   *order;
    EVP_PKEY               *key;
    ngx_pool_t             *pqc_pool;
    ngx_str_t               pqc_csr;

    order = kg->order;
    key = kg->key;
    pqc_pool = kg->pqc_pool;
    pqc_csr = kg->pqc_csr;

    /* Release the slot BEFORE re-entering the state machine: _finalize_csr()
     * can fail and finish the order, which runs the driver's completion and
     * may start the next order — which needs the slot free. */
    kg->order = NULL;
    kg->key = NULL;
    kg->pqc_pool = NULL;
    ngx_str_null(&kg->pqc_csr);
    kg->busy = 0;

    if (order == NULL || kg->failed || key == NULL) {
        /* Reload/shutdown freed the order while the task was in flight. The
         * key belongs to nobody: free it rather than leak it. */
        ngx_http_autocert_key_free(key);
        if (pqc_pool != NULL) {
            ngx_destroy_pool(pqc_pool);
        }

        if (order != NULL) {
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: certificate key or CSR preparation "
                          "failed");
            ngx_autocert_order_finish(order, NGX_ERROR);
        }
        return;
    }

    order->cert_key = key;

    if (pqc_pool != NULL) {
        order->pqc_csr_pool = pqc_pool;
        order->pqc_csr = pqc_csr;
        if (ngx_autocert_order_new_order(order) != NGX_OK) {
            ngx_autocert_order_finish(order, NGX_ERROR);
        }

    } else if (ngx_autocert_order_finalize_csr(order) != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
    }
}


/*
 * Every degraded path's shared answer: generate the key on the event loop and
 * carry on. One stall is bad; losing the name's issuance attempt is worse, and
 * the stall is exactly the pre-existing behaviour this change improves on.
 */
static ngx_int_t
ngx_autocert_keygen_inline(ngx_autocert_order_t *order, ngx_uint_t curve)
{
    order->cert_key = ngx_http_autocert_key_generate(curve);
    if (order->cert_key == NULL) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: certificate key generation failed");
        return NGX_ERROR;
    }
    return ngx_autocert_order_finalize_csr(order);
}


/*
 * Post an RSA keygen to the thread pool. Returns NGX_AGAIN when the task is in
 * flight (the caller must NOT treat that as failure: the state machine resumes
 * from the completion handler), NGX_OK when the key was generated inline by one
 * of the degraded fallbacks below, or NGX_ERROR when even that failed.
 */
static ngx_int_t
ngx_autocert_keygen_post(ngx_autocert_order_t *order, ngx_uint_t curve)
{
    ngx_thread_pool_t  *tp;
    ngx_str_t           name = ngx_string("default");
    ngx_pool_t         *pqc_pool = NULL;

    /* PQ crypto may not fall back to the event loop. */
    if (order->pqc && ngx_autocert_keygen.busy) {
        return NGX_ERROR;
    }

    if (ngx_autocert_keygen.busy) {
        /*
         * REACHABLE, and not an invariant break: _abandon() deliberately
         * leaves an abandoned task in flight (busy=1, order=NULL) for the
         * remainder of its prime search, because a posted task cannot be
         * withdrawn. A reload runs drop_order() inside the live event loop and
         * re-arms the kick, so the next order can reach finalize while that
         * orphan is still running. Failing here would lose that name's
         * issuance and log an ALERT blaming an invariant that is intact.
         *
         * Generate inline instead — same fallback as the no-pool case below.
         * This is one stall PER ORDER that reaches finalize inside the window,
         * not one stall total: sched_pump() starts the next name on completion,
         * so a long RSA-4096 orphan can cover a short burst. Bounded by the
         * orphan finishing, and still better than losing those issuances.
         * Keep the ALERT for the genuinely impossible state:
         * a busy slot still ATTACHED to an order, which would mean two orders
         * are in flight at once.
         */
        if (ngx_autocert_keygen.order != NULL) {
            ngx_log_error(NGX_LOG_ALERT, order->log, 0,
                          "autocert: certificate keygen slot busy");
            return NGX_ERROR;
        }

        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: an abandoned keygen task is still in flight; "
                      "generating the RSA certificate key on the event loop "
                      "for \"%V\"", &order->domain);
        return ngx_autocert_keygen_inline(order, curve);
    }

    tp = ngx_thread_pool_get((ngx_cycle_t *) ngx_cycle, &name);
    if (tp == NULL
        || !ngx_autocert_account_pool_started((ngx_cycle_t *) ngx_cycle))
    {
        if (order->pqc) {
            return NGX_ERROR;
        }
        /* No "default" thread pool, or one nginx never started (a
         * "master_process off" reload): a task posted there never runs. Fall
         * back to generating inline: a stalled worker is bad, but failing
         * issuance outright is worse. */
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: no running \"default\" thread pool; "
                      "generating the "
                      "RSA certificate key on the event loop");
        return ngx_autocert_keygen_inline(order, curve);
    }

    /* Allocated once from the CYCLE-INDEPENDENT process heap, not a pool: it
     * must survive both order->pool destruction and a cycle retirement. It is
     * then REUSED for the life of the process and deliberately never freed —
     * exactly one ngx_thread_task_t per worker, and freeing it is never safe
     * because a posted task may still be in flight or queued for completion.
     * (This mirrors the orphan table above: process-lifetime state, because
     * process lifetime is how long it must remain valid.) */
    if (ngx_autocert_keygen.task == NULL) {
        ngx_autocert_keygen.task = ngx_alloc(sizeof(ngx_thread_task_t),
                                             order->log);
        if (ngx_autocert_keygen.task == NULL) {
            /* Same policy as every other degraded path below: one stall on the
             * event loop beats losing this name's issuance attempt. Not
             * reachable from the unit slice — run.sh links the real
             * ngx_alloc.o, so this branch is not injectable there.
             *
             * Clear .order defensively. It is provably already NULL here --
             * _post() only reaches this allocation when !busy, and busy == 0
             * implies .order == NULL today -- but that invariant is incidental,
             * not enforced: it holds because every clear (post failure,
             * _abandon(), the completion handler) happens to accompany a busy
             * clear. This is the one early return that leaves the slot without
             * passing the assignment below, so a future path that clears busy
             * alone would park a stale order pointer in a process-lifetime
             * static. One line to make it true by construction. */
            ngx_autocert_keygen.order = NULL;
            if (order->pqc) {
                return NGX_ERROR;
            }
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: could not allocate the certificate "
                          "keygen task; generating the RSA certificate key "
                          "on the event loop for \"%V\"", &order->domain);
            return ngx_autocert_keygen_inline(order, curve);
        }
        ngx_memzero(ngx_autocert_keygen.task, sizeof(ngx_thread_task_t));
    }

    if (order->pqc) {
        /* A standalone CSR pool can survive an in-process cycle reload.
         * Its log must have process lifetime as well. Keep rare allocator
         * errors on stderr, whose descriptor remains valid across cycles. */
        if (!ngx_autocert_pqc_pool_log_ready) {
            ngx_autocert_pqc_pool_log_file.fd = ngx_stderr;
            ngx_autocert_pqc_pool_log.log_level = NGX_LOG_ERR;
            ngx_autocert_pqc_pool_log.file = &ngx_autocert_pqc_pool_log_file;
            ngx_autocert_pqc_pool_log_ready = 1;
        }
        pqc_pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE,
                                   &ngx_autocert_pqc_pool_log);
        if (pqc_pool == NULL) {
            return NGX_ERROR;
        }
        ngx_autocert_keygen.domain.data = ngx_pstrdup(pqc_pool, &order->domain);
        if (ngx_autocert_keygen.domain.data == NULL) {
            ngx_destroy_pool(pqc_pool);
            return NGX_ERROR;
        }
        ngx_autocert_keygen.domain.len = order->domain.len;
        ngx_autocert_keygen.pqc_alg = order->pqc_alg;
    }

    ngx_autocert_keygen.order = order;
    ngx_autocert_keygen.pqc_pool = pqc_pool;
    ngx_autocert_keygen.key_type = curve;
    ngx_autocert_keygen.key = NULL;
    ngx_autocert_keygen.failed = 0;

    ngx_autocert_keygen.task->handler = ngx_autocert_keygen_thread;
    ngx_autocert_keygen.task->ctx = &ngx_autocert_keygen;
    ngx_autocert_keygen.task->event.data = &ngx_autocert_keygen;
    ngx_autocert_keygen.task->event.handler = ngx_autocert_keygen_completion;
    /* A PQ task may outlive its creating cycle in single-process mode;
     * classical tasks only need to outlive the order pool. */
    ngx_autocert_keygen.task->event.log = pqc_pool != NULL
                                          ? &ngx_autocert_pqc_pool_log
                                          : ngx_cycle->log;

    if (ngx_thread_task_post(tp, ngx_autocert_keygen.task) != NGX_OK) {
        /*
         * ngx_thread_task_post() sets task->event.active = 1 (line 252 of
         * ngx_thread_pool.c) only after every pre-active exit has already
         * returned: the already-active guard at line 233, the mutex-lock
         * failure at line 239, and the queue-overflow exit at lines 243-249.
         * All three leave active=0 and the task is reusable. Exactly one exit
         * comes AFTER active is set: the cond_signal failure at lines
         * 257-259, which is extremely rare, and it returns with active=1
         * still set, so nothing will ever clear it (only
         * ngx_thread_pool_handler() does that). Every other nginx consumer
         * allocates a fresh task per request; this slot reuses ONE task for
         * the worker's lifetime. If we kept a poisoned task, every later
         * post would trip the "task #N already active" guard and RSA
         * issuance would stop until worker restart.
         *
         * Test the observable (event.active) to distinguish the cases: if
         * active is set, the cond_signal failure happened and the task must
         * be discarded; if clear, it is one of the pre-active exits and is
         * reusable. On the cond_signal path the task was never linked into
         * the pool's queue (that happens at lines 262-263, after the failing
         * call) and tp->waiting was never incremented (line 265), so no pool
         * thread can ever see or run it — it is unreachable, not in flight.
         * It is still permanently stuck with active=1, a flag only
         * ngx_thread_pool_handler() clears; rather than hand-clear another
         * subsystem's state, we drop the reference and allocate fresh, at the
         * cost of one bounded ngx_thread_task_t leaked on a path that
         * requires a broken thread pool.
         */
        ngx_autocert_keygen.order = NULL;

        if (ngx_autocert_keygen.task->event.active) {
            /* Cond_signal failed, task is permanently stuck with active=1.
             * Leak it and allocate fresh on next entry. */
            ngx_autocert_keygen.task = NULL;
        }
        /* Otherwise reuse the task on the next call. */

        if (pqc_pool != NULL) {
            ngx_autocert_keygen.pqc_pool = NULL;
            ngx_destroy_pool(pqc_pool);
            return NGX_ERROR;
        }

        /*
         * Then fall back inline like every other degraded path. The dominant
         * cause here is queue overflow, and this is nginx's SHARED "default"
         * pool — co-tenanted with AIO and ngx_http_file_cache — so a busy
         * cache-heavy server can legitimately fill it. Failing the order would
         * lose the name's issuance attempt for a transient condition.
         */
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: could not post the certificate keygen task; "
                      "generating the RSA certificate key on the event loop "
                      "for \"%V\"", &order->domain);
        return ngx_autocert_keygen_inline(order, curve);
    }

    ngx_autocert_keygen.busy = 1;

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: %s keygen (type %ui) offloaded for \"%V\"",
                   order->pqc ? order->pqc_alg->name : "RSA", curve,
                   &order->domain);

    return NGX_AGAIN;
}

#endif /* NGX_THREADS */


/*
 * M6b step 7: generate a fresh certificate key, build a CSR with SAN=domain,
 * and POST it to the finalize URL. base64url(DER(CSR)) goes in {"csr":…}.
 */
static ngx_int_t
ngx_autocert_order_finalize(ngx_autocert_order_t *order)
{
    ngx_uint_t  curve;

    if (order->finalize_url.len == 0) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: order has no finalize URL");
        return NGX_ERROR;
    }

    if (order->pqc) {
        return ngx_autocert_order_finalize_csr(order);
    }

    /* conf key_type enum and crypto curve enum share identical ordering
     * (P256,P384,RSA2048,RSA3072,RSA4096) — map 1:1 by value. */
    curve = order->csr_key_type;

    /* A ready->re-finalize cycle (finalize-400 recovery) re-enters here; free
     * the prior key handle first so it does not leak in the long-lived worker,
     * and wipe its PEM, which the new key's PEM replaces.
     */
    if (order->cert_key != NULL) {
        ngx_http_autocert_key_free(order->cert_key);
        order->cert_key = NULL;
    }
    ngx_http_autocert_cleanse(&order->cert_key_pem);

#if (NGX_THREADS)
    /*
     * RSA keygen is a prime search: unbounded in principle and measured here at
     * ~70ms (2048) / ~200ms (3072) / ~700ms+ (4096) for a SINGLE key, with a
     * long tail. That is a hard stall of the worker's event loop — every
     * connection this worker owns stops being served for the duration. Hand it
     * to the thread pool and resume at _finalize_csr() on the event loop.
     *
     * EC stays synchronous and deliberately so: P-256 measures ~30us and P-384
     * ~150us, four to five orders of magnitude below the RSA arm and far below
     * the cost of a thread round-trip. Offloading it would add the in-flight
     * cancellation window below for no benefit at all.
     */
    if (ngx_autocert_keygen_is_rsa(curve)) {
        return ngx_autocert_keygen_post(order, curve);
    }
#endif

    order->cert_key = ngx_http_autocert_key_generate(curve);
    if (order->cert_key == NULL) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: certificate key generation failed");
        return NGX_ERROR;
    }

    return ngx_autocert_order_finalize_csr(order);
}


/*
 * Second half of finalize: build the CSR from order->cert_key and POST it.
 * Split out of ngx_autocert_order_finalize() so the threaded RSA path can
 * re-enter here from the completion handler, on the event loop, with exactly
 * the same code the synchronous EC path runs.
 */
static ngx_int_t
ngx_autocert_order_finalize_csr(ngx_autocert_order_t *order)
{
    ngx_str_t   csr_der, csr_b64, payload;
    u_char     *p;

    /* PEM now (in the order pool) — needed at store time, and the key handle is
     * freed in _free; capturing the PEM up front decouples the two. */
    if (order->pqc) {
        csr_der = order->pqc_csr;
        if (csr_der.len == 0) {
            return NGX_ERROR;
        }

    } else if (ngx_http_autocert_key_to_pem(order->pool, order->cert_key,
                                     &order->cert_key_pem)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: certificate key PEM failed");
        return NGX_ERROR;
    } else if (ngx_http_autocert_csr_der(order->pool, order->cert_key,
                                  &order->domain,
                                  &csr_der)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: CSR build failed for \"%V\"", &order->domain);
        return NGX_ERROR;
    }

    if (ngx_http_autocert_base64url_encode(order->pool, &csr_der, &csr_b64)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* payload = {"csr":"<b64url>"} */
    payload.len = sizeof("{\"csr\":\"\"}") - 1 + csr_b64.len;
    payload.data = ngx_pnalloc(order->pool, payload.len);
    if (payload.data == NULL) {
        return NGX_ERROR;
    }
    p = ngx_cpymem(payload.data, "{\"csr\":\"", sizeof("{\"csr\":\"") - 1);
    p = ngx_cpymem(p, csr_b64.data, csr_b64.len);
    *p++ = '"';
    *p++ = '}';
    payload.len = p - payload.data;

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: finalize \"%V\" csr_der:%uz csr_b64:%uz",
                   &order->domain, csr_der.len, csr_b64.len);

    if (ngx_autocert_order_gate(order) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_autocert_account_post(order->account, &order->finalize_url,
                                     &payload,
                                     ngx_autocert_order_finalize_done, order);
}


/* Read the problem document of a failed finalize. `reason` becomes
 * " (TYPE: DETAIL)" for the log, or stays empty: this is text from the CA, so
 * both parts are cut short and escaped into `buf`. Returns 1 if the CA refused
 * the key or the CSR made with it. */
static ngx_uint_t
ngx_autocert_order_key_refused(ngx_autocert_acme_request_t *req, u_char *buf,
    ngx_str_t *reason)
{
    static const ngx_str_t      type_key = ngx_string("type");
    static const ngx_str_t      detail_key = ngx_string("detail");
    static const ngx_str_t      prefix =
        ngx_string("urn:ietf:params:acme:error:");
    ngx_autocert_json_value_t  *root;
    ngx_str_t                   type, detail;
    ngx_uint_t                  refused = 0;
    u_char                     *p;

    root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                   req->body_out.len);
    if (ngx_autocert_order_unique_string(root, &type_key, &type) != NGX_OK
        || type.len == 0)
    {
        return 0;
    }

    if (type.len > prefix.len
        && ngx_memcmp(type.data, prefix.data, prefix.len) == 0)
    {
        type.data += prefix.len;
        type.len -= prefix.len;

        refused = req->status == 400
                  && ((type.len == sizeof("badCSR") - 1
                       && ngx_memcmp(type.data, "badCSR", type.len) == 0)
                      || (type.len == sizeof("badPublicKey") - 1
                          && ngx_memcmp(type.data, "badPublicKey", type.len)
                             == 0));
    }

    p = ngx_cpymem(buf, " (", 2);
    p = (u_char *) ngx_escape_json(p, type.data,
                                   ngx_min(type.len,
                                           NGX_AUTOCERT_LOG_TYPE_MAX));
    if (ngx_autocert_order_unique_string(root, &detail_key, &detail) == NGX_OK
        && detail.len != 0)
    {
        p = ngx_cpymem(p, ": ", 2);
        p = (u_char *) ngx_escape_json(p, detail.data,
                                       ngx_min(detail.len,
                                               NGX_AUTOCERT_LOG_DETAIL_MAX));
    }
    *p++ = ')';

    reason->data = buf;
    reason->len = p - buf;

    return refused;
}


static void
ngx_autocert_order_finalize_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_order_t  *order;
    ngx_str_t              reason = ngx_null_string;
    ngx_uint_t             refused, step;
    ngx_int_t              wait;
    ngx_msec_t             delay;
    u_char                 buf[sizeof(" (: )")
                               + 6 * (NGX_AUTOCERT_LOG_TYPE_MAX
                                      + NGX_AUTOCERT_LOG_DETAIL_MAX)];

    if (req == NULL) {
        return;
    }

    order = req->data;
    wait = ngx_autocert_order_note_retry_after(order, req);

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: finalize done rc:%i status:%ui", rc,
                   req->status);

    /* The reason is read for every order. The key step and the key type
     * advice are for classical keys, so a PQ order is never `refused`. */
    refused = rc == NGX_OK && req->status >= 400
              && ngx_autocert_order_key_refused(req, buf, &reason)
              && !order->pqc;

    /* One step per order: the CSR key is P-256 from here on. The old key stays
     * until the next finalize replaces it. */
    step = refused && order->key_default
           && order->csr_key_type == order->key_type;

    /* A 400/403 here is recoverable: the CA can report a valid authorization
     * before its order reaches "ready". Poll the same durable order and
     * re-finalize its prepared CSR once, for both classical and PQ orders.
     * A refusal of the P-256 key as well is final. */
    if (step
        || (rc == NGX_OK && (req->status == 400 || req->status == 403)
            && !order->finalize_retried
            && !(refused && order->csr_key_type != order->key_type)))
    {
        if (step) {
            ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                          "autocert: the CA refused a p384 key for \"%V\"%V; "
                          "trying p256 in the same order",
                          &order->domain, &reason);
            order->csr_key_type = NGX_HTTP_AUTOCERT_KEY_P256;
            order->key_step = 1;

        } else {
            /* A PQ order can turn invalid before the next finalize, so its
             * reason is named here already. */
            if (!order->pqc) {
                ngx_str_null(&reason);
            }

            ngx_log_error(
                NGX_LOG_WARN, order->log, 0,
                "autocert: finalize got %ui for \"%V\"%V; polling order "
                "until ready, then retrying",
                req->status, &order->domain, &reason);
        }
        ngx_destroy_pool(req->pool);

        ngx_memzero(&order->order_timer, sizeof(ngx_event_t));
        order->order_timer.handler = ngx_autocert_order_poll_order_timer;
        order->order_timer.data = order;
        order->order_timer.log = order->log;
        order->order_timer.cancelable = 1;
        ngx_add_timer(&order->order_timer,
                      ngx_autocert_order_poll_delay(
                          order, NGX_AUTOCERT_ORDER_FIN_DELAY));
        ngx_autocert_order_pause(order);
        return;
    }

    if (wait > 0) {
        ngx_autocert_json_value_t  *object;
        ngx_str_t                   state;

        /* RFC 8555, 7.4: only an order in "processing" has a wait. */
        object = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                         req->body_out.len);
        if (object == NULL
            || ngx_autocert_json_object_str(object, "status", &state)
               != NGX_OK
            || state.len != sizeof("processing") - 1
            || ngx_strncmp(state.data, "processing", state.len) != 0)
        {
            wait = 0;
        }
    }

    if (order->pqc) {
        static const ngx_str_t      status_key = ngx_string("status");
        ngx_autocert_json_value_t  *root, *status;
        ngx_int_t                   result = NGX_ERROR;

        if (rc == NGX_OK && req->status == 200) {
            root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                           req->body_out.len);
            status = ngx_autocert_order_unique_member(root, &status_key);
            if (status != NULL && status->type == NGX_AUTOCERT_JSON_STRING
                && ((status->u.string.len == sizeof("processing") - 1
                     && ngx_memcmp(status->u.string.data, "processing",
                                   sizeof("processing") - 1) == 0)
                    || (status->u.string.len == sizeof("valid") - 1
                        && ngx_memcmp(status->u.string.data, "valid",
                                      sizeof("valid") - 1) == 0))
                && ngx_autocert_order_pqc_profile_matches(root,
                                                          &order->profile))
            {
                result = NGX_OK;
            }
        }

        /* One line per failure. An answer that is not the order object has the
         * CA's reason; without the second line an order object that cannot be
         * trusted reads like any other failed order. Nothing the CA sent is
         * quoted there. */
        if (rc != NGX_OK || req->status != 200) {
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: finalize failed for \"%V\", status %ui%V",
                          &order->domain, req->status, &reason);

        } else if (result != NGX_OK) {
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: finalize failed for \"%V\", status %ui: "
                          "no usable ML-DSA order in the CA's answer",
                          &order->domain, req->status);
        }

        ngx_destroy_pool(req->pool);

        if (result != NGX_OK) {
            ngx_autocert_order_finish(order, NGX_ERROR);
            return;
        }

        /* The signed CSR was accepted. Fall through to the bounded order poll
         * shared with the classical path; publication stays separate. */

    } else if (rc != NGX_OK || req->status != 200) {
        /* Finalize returns the order object (200). The order may already be
         * "valid" with a certificate URL, or still "processing" -> poll. */
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: finalize failed for \"%V\", status %ui%V%s",
                      &order->domain, req->status, &reason,
                      refused ? "; set autocert_key_type to a type this CA "
                                "accepts" : "");
        ngx_destroy_pool(req->pool);
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;

    } else {
        order->finalized = 1;
        ngx_destroy_pool(req->pool);
    }

    if (!order->pqc && wait > NGX_AUTOCERT_CLASSIC_HOLD_MAX) {
        order->retry_after = ngx_time() + wait;
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: long finalize hold for \"%V\"; "
                      "deferring classical retry", &order->domain);
        ngx_autocert_order_finish(order, ngx_autocert_order_hold_rc(order));
        return;
    }

    /* Begin polling the order resource for "valid" + certificate URL. */
    ngx_memzero(&order->order_timer, sizeof(ngx_event_t));
    order->order_timer.handler = ngx_autocert_order_poll_order_timer;
    order->order_timer.data = order;
    order->order_timer.log = order->log;
    order->order_timer.cancelable = 1;   /* don't pin exiting worker 0 */
    wait = ngx_autocert_order_charge_wait(order->pqc, &order->order_poll_tries,
                                          NGX_AUTOCERT_ORDER_FIN_POLL_MAX,
                                          wait);
    delay = ngx_autocert_order_poll_delay(order,
                ngx_max(NGX_AUTOCERT_ORDER_FIN_DELAY,
                        (ngx_msec_t) wait * 1000));
    ngx_add_timer(&order->order_timer, delay);
    ngx_autocert_order_pause(order);
    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: order poll armed in %M ms", delay);
}

/* M6b step 8: POST-as-GET the order URL, look for status=valid + certificate.
 */
static void
ngx_autocert_order_poll_order_timer(ngx_event_t *ev)
{
    ngx_autocert_order_t  *order = ev->data;
    ngx_str_t              empty = ngx_null_string;

    if (ngx_autocert_order_resume_timer(ev) != NGX_OK) {
        return;
    }

    if (++order->order_poll_tries > NGX_AUTOCERT_ORDER_FIN_POLL_MAX) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: order poll timed out");
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: order poll try %ui for \"%V\"",
                   order->order_poll_tries, &order->domain);

    if (ngx_autocert_account_post(order->account, &order->order_url, &empty,
                                  ngx_autocert_order_poll_order_done, order)
        != NGX_OK)
    {
        ngx_autocert_order_finish(order, NGX_ERROR);
    }
}


/* Read the order object: set the flag of its status. A valid order needs a
 * usable certificate URL, which is copied into the order. The wait that the
 * answer asked for is kept only for an order in "processing". */
static void
ngx_autocert_order_poll_status(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req, ngx_uint_t *valid, ngx_uint_t *ready,
    ngx_uint_t *pending, ngx_int_t *wait)
{
    static const ngx_str_t      status_key = ngx_string("status");
    static const ngx_str_t      certificate_key = ngx_string("certificate");
    ngx_str_t                   status, cert_url;
    ngx_autocert_json_value_t  *root;

    ngx_str_null(&cert_url);

    root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                   req->body_out.len);
    if (root != NULL
        && (!order->pqc
            || ngx_autocert_order_pqc_profile_matches(root,
                                                      &order->profile))
        && (order->pqc
            ? ngx_autocert_order_unique_string(root, &status_key, &status)
            : ngx_autocert_json_object_str(root, "status", &status))
           == NGX_OK)
    {
        if (status.len == sizeof("valid") - 1
            && ngx_strncmp(status.data, "valid", status.len) == 0)
        {
            /* A PQ order needs exactly one certificate URL, as it
             * needs exactly one status. */
            if ((order->pqc
                 ? ngx_autocert_order_unique_string(root, &certificate_key,
                                                    &cert_url)
                 : ngx_autocert_json_object_str(root, "certificate",
                                                &cert_url)) == NGX_OK
                && cert_url.len != 0
                && ngx_autocert_order_cert_url_usable(order, &cert_url)
                && ngx_autocert_order_dup(order, &order->cert_url,
                                          &cert_url) == NGX_OK)
            {
                *valid = 1;
            }

        } else if (status.len == sizeof("ready") - 1
                   && ngx_strncmp(status.data, "ready", status.len) == 0)
        {
            /* The order is ready to be finalized. This is the state a
             * recovered finalize-400 was waiting for: re-finalize once.
             * (A first-time finalize never lands here -- finalize moves a
             * ready order straight to processing/valid -- so "ready" on a
             * poll means our earlier finalize was too early.) */
            *ready = 1;

        } else if (status.len == sizeof("pending") - 1
                   && ngx_strncmp(status.data, "pending", status.len) == 0)
        {
            *pending = 1;
            *wait = 0;

        } else if (status.len == sizeof("processing") - 1
                   && ngx_strncmp(status.data, "processing", status.len) == 0)
        {
            *pending = 1;
        }
        /* "invalid" or anything else -> fail */
    }
}


static void
ngx_autocert_order_poll_order_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_order_t  *order;
    ngx_uint_t             valid, pending, ready, transient, held;
    ngx_uint_t             status_code;
    ngx_int_t              wait;

    if (req == NULL) {
        return;
    }

    order = req->data;
    wait = ngx_autocert_order_note_retry_after(order, req);
    valid = 0;
    pending = 0;
    ready = 0;
    status_code = req->status;
    transient = (rc != NGX_OK || req->status != 200);
    /* This reply's own hold, or that of a newNonce answer: its delay, or a 429
     * without one. */
    held = req->status == 429 || req->status == 503
           || req->nonce_retry_after > 0;

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: order poll done rc:%i status:%ui", rc,
                   req->status);

    if (rc == NGX_OK && req->status == 200) {
        ngx_autocert_order_poll_status(order, req, &valid, &ready, &pending,
                                       &wait);
    }

    ngx_destroy_pool(req->pool);

    if (pending && !order->pqc && wait > NGX_AUTOCERT_CLASSIC_HOLD_MAX) {
        if (order->finalized) {
            order->retry_after = ngx_time() + wait;
            held = 1;

        } else {
            /* Nothing to park: this order goes on in its slot. */
            wait = NGX_AUTOCERT_CLASSIC_HOLD_MAX;
        }
    }

    if (held && ngx_autocert_order_classic_hold_excessive(order)) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: long order poll hold for \"%V\"; "
                      "deferring classical retry", &order->domain);
        ngx_autocert_order_finish(order, ngx_autocert_order_hold_rc(order));
        return;
    }

    if (valid) {
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                       "autocert: order valid, certificate URL \"%V\"",
                       &order->cert_url);
        if (ngx_autocert_order_download(order) != NGX_OK) {
            ngx_autocert_order_finish(order, NGX_ERROR);
        }
        return;
    }

    if (ready) {
        /* The order reached "ready" after an early finalize was rejected.
         * Re-finalize exactly once (the flag also gates finalize_done's
         * recovery, so a second rejection is terminal -- no infinite loop).
         * The one P-256 step after a refused key does not use up that retry. */
        if (order->key_step) {
            order->key_step = 0;

        } else if (order->finalize_retried) {
            ngx_log_error(
                NGX_LOG_ERR, order->log, 0,
                "autocert: order \"%V\" still 'ready' after a finalize "
                "retry",
                &order->domain );
            ngx_autocert_order_finish(order, NGX_ERROR);
            return;

        } else {
            order->finalize_retried = 1;
        }
        order->finalized = 0;       /* the next CSR has a new key */
        ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                      "autocert: order \"%V\" now ready, re-finalizing",
                      &order->domain);
        if (ngx_autocert_order_finalize(order) == NGX_ERROR) {
            ngx_autocert_order_finish(order, NGX_ERROR);
        }
        return;
    }

    /* A final transient/pending response has consumed the poll budget. Fail
     * now instead of parking a PQ order through a Retry-After that cannot lead
     * to another request. Completion keeps the CA hold for its next attempt. */
    if ((transient || pending)
        && order->order_poll_tries >= NGX_AUTOCERT_ORDER_FIN_POLL_MAX)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: order poll timed out");
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    if (!pending) {
        /*
         * A transient poll with no usable response (rc != OK or non-200) must
         * not discard a fully issued order: the account layer exhausting its
         * one-shot badNonce retry on this POST-as-GET surfaces here as status 0
         * (a CA 5xx/blip is the same class). The order resource is durable, so
         * re-poll instead of failing. order_poll_tries still caps the total, so
         * a persistently failing CA terminates at the poll timeout rather than
         * looping forever. A real 200 carrying "invalid" is NOT transient and
         * stays terminal below.
         */
        if (transient && order->account->lost) {
            /* Polling on would only delay the new registration. */
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: order poll for \"%V\": the CA no longer "
                          "knows the account; giving up", &order->domain);
            ngx_autocert_order_finish(order, NGX_ERROR);
            return;
        }
        if (transient && order->parked_at != 0 && status_code == 404) {
            /* The wait outlived the order: polling on only holds the slot. */
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: the CA no longer has the order for "
                          "\"%V\"", &order->domain);
            ngx_autocert_order_finish(order, NGX_ERROR);
            return;
        }
        if (transient) {
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: order poll for \"%V\" got no usable "
                          "response (rc:%i status:%ui); re-polling",
                          &order->domain, rc, status_code);
            ngx_add_timer(&order->order_timer,
                          ngx_autocert_order_poll_delay(
                              order, NGX_AUTOCERT_ORDER_FIN_DELAY));
            ngx_autocert_order_pause(order);
            return;
        }

        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: order did not become valid%s",
                      order->key_step
                      ? " after the CA refused its p384 key; set "
                        "autocert_key_type p256" : "");
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: order still pending for \"%V\"", &order->domain);
    wait = ngx_autocert_order_charge_wait(order->pqc, &order->order_poll_tries,
                                          NGX_AUTOCERT_ORDER_FIN_POLL_MAX,
                                          wait);
    ngx_add_timer(&order->order_timer,
                  ngx_autocert_order_poll_delay(order,
                      ngx_max(NGX_AUTOCERT_ORDER_FIN_DELAY,
                              (ngx_msec_t) wait * 1000)));
    ngx_autocert_order_pause(order);
}


/* M6b step 9: POST-as-GET the certificate URL -> PEM chain in the body. */
static ngx_int_t
ngx_autocert_order_download(ngx_autocert_order_t *order)
{
    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: downloading certificate from \"%V\"",
                   &order->cert_url);

    return ngx_autocert_account_post_chain(order->account, &order->cert_url,
                                           ngx_autocert_order_download_done,
                                           order);
}


/*
 * A Merkle Tree Certificate carries an inclusion proof where a CA signature
 * would be. Recognise it by the signature algorithm in either field: the
 * draft OID or the experimental one, which the pinned MTC backend accepts
 * too. Both compare as text, so a backend without a NID for either still
 * classifies the leaf.
 */
ngx_uint_t
ngx_autocert_order_leaf_is_mtc(X509 *leaf)
{
    const X509_ALGOR   *algs[2];
    const ASN1_OBJECT  *obj;
    char                text[32];
    int                 n;
    ngx_uint_t          i;

    X509_get0_signature(NULL, &algs[0], leaf);
    algs[1] = X509_get0_tbs_sigalg(leaf);

    for (i = 0; i < 2; i++) {
        if (algs[i] == NULL) {
            continue;
        }
        X509_ALGOR_get0(&obj, NULL, NULL, algs[i]);
        n = OBJ_obj2txt(text, sizeof(text), obj, 1);
        if (n > 0 && (size_t) n < sizeof(text)
            && (ngx_strcmp(text, NGX_AUTOCERT_MTC_PROOF_OID) == 0
                || ngx_strcmp(text, NGX_AUTOCERT_MTC_PROOF_EXP_OID) == 0))
        {
            return 1;
        }
    }

    return 0;
}


/* How the live TLS backend treats an MTC leaf (NGX_AUTOCERT_TLS_MTC_*). */
static unsigned
ngx_autocert_order_mtc_policy(void)
{
    ngx_autocert_tls_caps_t  caps;

    ngx_autocert_tls_probe(NULL, NULL, &caps);

    return ngx_autocert_tls_mtc_policy(caps.available_apis);
}


/*
 * Open an MTC trust file once and test that descriptor, so the regular-file
 * test and the later read see the same file, never a path that was swapped
 * after the test. O_NONBLOCK keeps a FIFO without a writer from stalling the
 * open, and O_NOCTTY keeps a terminal from becoming the controlling one.
 * NGX_INVALID_FILE is logged at level.
 */
static ngx_fd_t
ngx_autocert_order_mtc_open(ngx_log_t *log, ngx_uint_t level,
    const char *kind, ngx_str_t *path, ngx_file_info_t *fi)
{
    ngx_fd_t  fd;

#if !(NGX_WIN32)
    fd = open((const char *) path->data,
              O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
#else
    fd = ngx_open_file(path->data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
#endif
    if (fd == NGX_INVALID_FILE) {
        ngx_log_error(level, log, ngx_errno,
                      "autocert: cannot read the MTC %s \"%V\"", kind, path);
        return NGX_INVALID_FILE;
    }

    if (ngx_fd_info(fd, fi) == NGX_FILE_ERROR) {
        ngx_log_error(level, log, ngx_errno,
                      "autocert: cannot read the MTC %s \"%V\"", kind, path);
        goto failed;
    }

    if (!ngx_is_file(fi)) {
        ngx_log_error(level, log, 0,
                      "autocert: MTC %s \"%V\" is not a regular file",
                      kind, path);
        goto failed;
    }

    return fd;

failed:

    (void) ngx_close_file(fd);
    return NGX_INVALID_FILE;
}


/*
 * Keep read failures separate from parser EOF. One spare byte detects growth
 * past the size of the opened file. The caller frees contents->data.
 */
static ngx_int_t
ngx_autocert_order_mtc_read(ngx_log_t *log, ngx_uint_t level, const char *kind,
    ngx_str_t *path, off_t limit, ngx_str_t *contents)
{
    off_t             size;
    size_t            len;
    u_char           *buf;
    ssize_t           n;
    ngx_fd_t          fd;
    ngx_int_t         rc;
    ngx_file_info_t   fi;

    fd = ngx_autocert_order_mtc_open(log, level, kind, path, &fi);
    if (fd == NGX_INVALID_FILE) {
        return NGX_ERROR;
    }

    rc = NGX_ERROR;
    buf = NULL;

    size = ngx_file_size(&fi);
    if (size < 0 || size >= limit) {
        ngx_log_error(level, log, 0,
                      "autocert: MTC %s \"%V\" is too large", kind, path);
        goto done;
    }

    buf = ngx_alloc((size_t) size + 1, log);
    if (buf == NULL) {
        goto done;
    }

    for (len = 0; /* void */; len += n) {
        n = ngx_read_fd(fd, buf + len, (size_t) size + 1 - len);

        if (n == -1) {
            ngx_log_error(level, log, ngx_errno,
                          "autocert: cannot read the MTC %s \"%V\"",
                          kind, path);
            goto done;
        }

        if (n == 0) {
            break;
        }

        if ((size_t) n > (size_t) size - len) {
            ngx_log_error(level, log, 0,
                          "autocert: MTC %s \"%V\" grew while it was read",
                          kind, path);
            goto done;
        }
    }

    contents->data = buf;
    contents->len = len;
    buf = NULL;
    rc = NGX_OK;

done:

    ngx_free(buf);
    (void) ngx_close_file(fd);
    return rc;
}


/*
 * Every PEM block of an MTC CA anchor must be a certificate that carries
 * the critical MTC CA extension, under its experimental or id-pe OID (the
 * pinned MTC backend accepts both), and no bytes after its DER encoding. This
 * needs no MTC-aware backend, so a malformed file fails on every build. A file
 * without a block names no CA.
 */
static ngx_int_t
ngx_autocert_order_mtc_ca_shape(ngx_log_t *log, ngx_uint_t level,
    ngx_str_t *path, ngx_str_t *pem)
{
    int               idx, ok;
    long              len;
    BIO              *bio;
    X509             *x;
    char             *name, *header;
    u_char           *data;
    ngx_int_t         rc;
    ngx_uint_t        n;
    ASN1_OBJECT      *oid, *id_pe;
    const u_char     *p;
    unsigned long     err;

    rc = NGX_ERROR;
    oid = NULL;
    id_pe = NULL;

    bio = BIO_new_mem_buf(pem->data, (int) pem->len);
    oid = OBJ_txt2obj(NGX_AUTOCERT_MTC_CA_EXT_OID, 1);
    id_pe = OBJ_txt2obj(NGX_AUTOCERT_MTC_CA_EXT_ID_PE, 1);
    if (bio == NULL || oid == NULL || id_pe == NULL) {
        ngx_log_error(level, log, 0,
                      "autocert: cannot read the MTC CA anchor \"%V\"", path);
        goto done;
    }

    /* The end-of-input test below reads the last queued error. */
    ERR_clear_error();

    for (n = 0; /* void */; n++) {
        name = NULL;
        header = NULL;
        data = NULL;

        if (PEM_read_bio(bio, &name, &header, &data, &len) != 1) {
            err = ERR_peek_last_error();
            if (ERR_GET_LIB(err) != ERR_LIB_PEM
                || ERR_GET_REASON(err) != PEM_R_NO_START_LINE)
            {
                ngx_log_error(level, log, 0,
                              "autocert: MTC CA anchor \"%V\" has a "
                              "malformed PEM block", path);

            } else if (n == 0) {
                ngx_log_error(level, log, 0,
                              "autocert: MTC CA anchor \"%V\" holds no "
                              "certificate", path);

            } else {
                rc = NGX_OK;
            }
            break;
        }

        x = NULL;
        p = data;
        if (ngx_strcmp(name, PEM_STRING_X509) == 0) {
            x = d2i_X509(NULL, &p, len);
        }

        ok = 0;
        if (x != NULL && p == data + len) {
            idx = X509_get_ext_by_OBJ(x, oid, -1);
            if (idx < 0) {
                idx = X509_get_ext_by_OBJ(x, id_pe, -1);
            }
            ok = idx >= 0
                 && X509_EXTENSION_get_critical(X509_get_ext(x, idx));
        }

        X509_free(x);
        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(data);

        if (!ok) {
            ngx_log_error(level, log, 0,
                          "autocert: MTC CA anchor \"%V\" block %ui is not "
                          "an MTC CA certificate", path, n + 1);
            break;
        }
    }

done:
    ASN1_OBJECT_free(id_pe);
    ASN1_OBJECT_free(oid);
    BIO_free(bio);
    ERR_clear_error();
    return rc;
}


#if (NGX_AUTOCERT_TLS_HAVE_PROOF)

static void
ngx_autocert_order_mtc_trust_free(X509_STORE *store,
    STACK_OF(OSSL_MTC_CA) *cas)
{
    /* The store only borrows the CAs, so release it first. */
    X509_STORE_free(store);
    sk_OSSL_MTC_CA_pop_free(cas, OSSL_MTC_CA_free);
}


/*
 * Load every MTC CA of an anchor read by ngx_autocert_order_mtc_read()
 * into a fresh store. The caller frees the returned store and *cas with
 * ngx_autocert_order_mtc_trust_free().
 */
static X509_STORE *
ngx_autocert_order_mtc_trust(ngx_log_t *log, ngx_uint_t level,
    ngx_str_t *path, ngx_str_t *pem, STACK_OF(OSSL_MTC_CA) **cas)
{
    int          i, n;
    BIO         *bio;
    X509_STORE  *store;

    store = NULL;
    *cas = sk_OSSL_MTC_CA_new_null();

    bio = BIO_new_mem_buf(pem->data, (int) pem->len);
    if (bio == NULL || *cas == NULL) {
        ngx_log_error(level, log, 0,
                      "autocert: cannot read the MTC CA anchor \"%V\"", path);
        goto failed;
    }

    n = OSSL_MTC_CA_parse_certificates(NULL, NULL, bio, *cas) == 1
        ? sk_OSSL_MTC_CA_num(*cas) : 0;
    if (n <= 0) {
        ngx_log_error(level, log, 0,
                      "autocert: MTC CA anchor \"%V\" holds no valid MTC CA "
                      "certificate", path);
        goto failed;
    }

    store = X509_STORE_new();
    if (store == NULL) {
        goto failed;
    }

    for (i = 0; i < n; i++) {
        if (X509_STORE_trust_mtc_ca(store, sk_OSSL_MTC_CA_value(*cas, i))
            != 1)
        {
            ngx_log_error(level, log, 0,
                          "autocert: MTC CA anchor \"%V\" cannot trust CA "
                          "%d (duplicate CA ID or out of memory)", path,
                          i + 1);
            goto failed;
        }
    }

    BIO_free(bio);
    return store;

failed:

    BIO_free(bio);
    ngx_autocert_order_mtc_trust_free(store, *cas);
    *cas = NULL;
    ERR_clear_error();
    return NULL;
}


/* The subtree file names the CA by the suffix of its enterprise OID. */
static OSSL_MTC_CA *
ngx_autocert_order_mtc_landmark_ca(STACK_OF(OSSL_MTC_CA) *cas, ngx_str_t *id)
{
    static const char    prefix[] = "1.3.6.1.4.1.";
    static const u_char  prefix_der[] = { 0x2b, 6, 1, 4, 1 };
    int                  i;
    u_char               oid[512];
    OSSL_MTC_CA         *ca;
    ASN1_OBJECT         *obj;
    const u_char        *der, *ca_id;
    size_t               len, ca_id_len;

    if (id->len > sizeof(oid) - sizeof(prefix)) {
        return NULL;
    }

    (void) ngx_snprintf(oid, sizeof(oid), "%s%V%Z", prefix, id);
    obj = OBJ_txt2obj((char *) oid, 1);
    if (obj == NULL) {
        return NULL;
    }

    der = OBJ_get0_data(obj);
    len = OBJ_length(obj);
    ca = NULL;

    if (len > sizeof(prefix_der)
        && ngx_memcmp(der, prefix_der, sizeof(prefix_der)) == 0)
    {
        der += sizeof(prefix_der);
        len -= sizeof(prefix_der);

        for (i = 0; i < sk_OSSL_MTC_CA_num(cas); i++) {
            ca = sk_OSSL_MTC_CA_value(cas, i);
            if (OSSL_MTC_CA_get0_id(ca, &ca_id, &ca_id_len) == 1
                && ca_id_len == len
                && ngx_memcmp(ca_id, der, len) == 0)
            {
                break;
            }
            ca = NULL;
        }
    }

    ASN1_OBJECT_free(obj);
    return ca;
}


/* Bound the synchronous reads of operator-supplied landmark trust. */
#define NGX_AUTOCERT_MTC_TRUST_FILE_LIMIT  (1024 * 1024)

static ngx_int_t
ngx_autocert_order_mtc_load_landmarks(ngx_log_t *log, ngx_uint_t level,
    ngx_str_t *landmarks, ngx_str_t *subtrees, STACK_OF(OSSL_MTC_CA) *cas,
    ngx_autocert_pqc_validation_t *validation)
{
    BIO          *bio;
    off_t         number, log_number, start, end;
    u_char       *p, *last, *line, *field;
    u_char        decoded[ngx_base64_decoded_length(
                              ngx_base64_encoded_length(EVP_MAX_MD_SIZE))];
    u_char        encoded[ngx_base64_encoded_length(EVP_MAX_MD_SIZE)];
    ngx_int_t     rc;
    ngx_str_t     window, rows, ca_id, values[5], hash, base64;
    ngx_uint_t    i;
    OSSL_MTC_CA  *ca;

    if (ngx_autocert_order_mtc_read(log, level, "landmark file", landmarks,
                                   NGX_AUTOCERT_MTC_TRUST_FILE_LIMIT, &window)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    rc = NGX_ERROR;
    bio = NULL;
    rows.data = NULL;

    if (ngx_autocert_order_mtc_read(log, level, "subtree file", subtrees,
                                   NGX_AUTOCERT_MTC_TRUST_FILE_LIMIT, &rows)
        != NGX_OK)
    {
        goto done;
    }

    p = rows.data;
    last = p + rows.len;
    if (p == last || ngx_strlchr(p, last, '\0') != NULL) {
        goto invalid_subtree;
    }

    ca = NULL;
    log_number = 0;
    ngx_str_null(&ca_id);

    while (p < last) {
        line = ngx_strlchr(p, last, '\n');
        if (line == NULL) {
            goto invalid_subtree;
        }

        for (i = 0; i < 4; i++) {
            field = ngx_strlchr(p, line, ' ');
            if (field == NULL || field == p) {
                goto invalid_subtree;
            }
            values[i].data = p;
            values[i].len = field - p;
            p = field + 1;
        }
        values[4].data = p;
        values[4].len = line - p;
        p = line + 1;

        number = ngx_atoof(values[1].data, values[1].len);
        start = ngx_atoof(values[2].data, values[2].len);
        end = ngx_atoof(values[3].data, values[3].len);
        if (number <= 0 || number > UINT16_MAX || start < 0 || end <= start
            || (uint64_t) end >= (UINT64_C(1) << 48)
            || values[4].len == 0 || values[4].len > sizeof(encoded))
        {
            goto invalid_subtree;
        }

        hash.data = decoded;
        base64.data = encoded;
        if (ngx_decode_base64(&hash, &values[4]) != NGX_OK
            || hash.len > EVP_MAX_MD_SIZE)
        {
            goto invalid_subtree;
        }
        ngx_encode_base64(&base64, &hash);
        if (base64.len != values[4].len
            || ngx_memcmp(base64.data, values[4].data, base64.len) != 0)
        {
            goto invalid_subtree;
        }

        if (ca == NULL) {
            ca_id = values[0];
            log_number = number;
            ca = ngx_autocert_order_mtc_landmark_ca(cas, &ca_id);
            if (ca == NULL) {
                goto invalid_subtree;
            }

            bio = BIO_new_mem_buf(window.data, (int) window.len);
            if (bio == NULL
                || ngx_strlchr(window.data, window.data + window.len, '\0')
                   != NULL
                || OSSL_MTC_CA_load_landmarks(ca, (uint64_t) log_number, bio,
                                              (int64_t) ngx_time()) != 1)
            {
                ngx_log_error(level, log, 0,
                              "autocert: invalid MTC landmark file \"%V\"",
                              landmarks);
                goto done;
            }

        } else if (number != log_number || values[0].len != ca_id.len
                   || ngx_memcmp(values[0].data, ca_id.data, ca_id.len) != 0)
        {
            goto invalid_subtree;
        }

        if (OSSL_MTC_CA_add_subtree_hash(ca, (uint64_t) number,
                                        (uint64_t) start, (uint64_t) end,
                                        hash.data, hash.len) != 1)
        {
            goto invalid_subtree;
        }
    }

    if (validation != NULL) {
        validation->mtc_landmarks_loaded = 1;
        if (EVP_Digest(window.data, window.len, validation->landmarks, NULL,
                       EVP_sha256(), NULL) != 1
            || EVP_Digest(rows.data, rows.len, validation->subtrees, NULL,
                          EVP_sha256(), NULL) != 1)
        {
            validation->recordable = 0;
        }
    }

    rc = NGX_OK;
    goto done;

invalid_subtree:

    ngx_log_error(level, log, 0, "autocert: invalid MTC subtree file \"%V\"",
                  subtrees);

done:

    BIO_free(bio);
    ngx_free(rows.data);
    ngx_free(window.data);
    ERR_clear_error();
    return rc;
}


/*
 * Read the anchor once, check its shape and load its CAs from those same
 * bytes. Apply the same landmark checks at startup and when verifying.
 */
static X509_STORE *
ngx_autocert_order_mtc_load(ngx_log_t *log, ngx_uint_t level,
    ngx_str_t *path, ngx_str_t *landmarks, ngx_str_t *subtrees,
    STACK_OF(OSSL_MTC_CA) **cas, ngx_autocert_pqc_validation_t *validation)
{
    ngx_str_t    pem;
    X509_STORE  *store;

    *cas = NULL;

    /* BIO_new_mem_buf() takes an int length. */
    if (ngx_autocert_order_mtc_read(log, level, "CA anchor", path,
                                   NGX_MAX_INT32_VALUE, &pem) != NGX_OK)
    {
        return NULL;
    }

    store = NULL;
    if (ngx_autocert_order_mtc_ca_shape(log, level, path, &pem) == NGX_OK) {
        store = ngx_autocert_order_mtc_trust(log, level, path, &pem, cas);
        if (store != NULL && validation != NULL
            && EVP_Digest(pem.data, pem.len, validation->anchor, NULL,
                          EVP_sha256(), NULL) != 1)
        {
            validation->recordable = 0;
            ERR_clear_error();
        }
    }

    ngx_free(pem.data);

    if (store != NULL && landmarks->len != 0
        && ngx_autocert_order_mtc_load_landmarks(log, level, landmarks,
                                                subtrees, *cas, validation)
           != NGX_OK)
    {
        ngx_autocert_order_mtc_trust_free(store, *cas);
        *cas = NULL;
        return NULL;
    }

    return store;
}


/*
 * Verify an MTC proof against the configured CA and landmark trust. A
 * verified proof replaces the X.509 issuance-chain check: the certificate is
 * its own path, proved to the CA rather than signed by a certificate.
 */
static ngx_int_t
ngx_autocert_order_verify_mtc(ngx_autocert_order_t *order, X509 *leaf,
    ngx_autocert_pqc_validation_t *validation)
{
    int                     code;
    ngx_int_t               rc;
    X509_STORE             *store;
    OSSL_PROOF             *proof;
    OSSL_PROOF_TRUST       *trust;
    OSSL_PROOF_OUTPUT      *output;
    STACK_OF(OSSL_MTC_CA)  *cas;

    rc = NGX_ERROR;
    proof = NULL;
    trust = NULL;
    output = NULL;

    store = ngx_autocert_order_mtc_load(order->log, NGX_LOG_ERR,
                                        &order->pqc_mtc_ca,
                                        &order->pqc_mtc_landmarks,
                                        &order->pqc_mtc_subtrees, &cas,
                                        validation);
    if (store == NULL) {
        return NGX_ERROR;
    }

    trust = OSSL_PROOF_TRUST_new(NULL, NULL);
    proof = OSSL_PROOF_new_mtc(leaf);
    if (trust == NULL || proof == NULL
        || OSSL_PROOF_TRUST_set1_x509_store(trust, store) != 1)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: cannot set up MTC proof verification");
        goto done;
    }

    if (OSSL_PROOF_verify(trust, proof, NULL, &output) == 1) {
        ngx_log_error(NGX_LOG_INFO, order->log, 0,
                      "autocert: verified the MTC proof of the PQ "
                      "certificate for \"%V\" against \"%V\"",
                      &order->domain, &order->pqc_mtc_ca);
        rc = NGX_OK;
        goto done;
    }

    if (output == NULL || OSSL_PROOF_OUTPUT_get_x509_error(output, &code) != 1)
    {
        code = X509_V_ERR_UNSPECIFIED;
    }

    ngx_log_error(NGX_LOG_ERR, order->log, 0,
                  "autocert: MTC proof of the PQ certificate for \"%V\" "
                  "does not verify against \"%V\" (%d: %s)",
                  &order->domain, &order->pqc_mtc_ca, code,
                  X509_verify_cert_error_string(code));

done:
    OSSL_PROOF_OUTPUT_free(output);
    OSSL_PROOF_free(proof);
    OSSL_PROOF_TRUST_free(trust);
    ngx_autocert_order_mtc_trust_free(store, cas);
    ERR_clear_error();
    return rc;
}

#endif


ngx_int_t
ngx_autocert_order_mtc_ca_check(ngx_log_t *log, ngx_str_t *path,
    ngx_str_t *landmarks, ngx_str_t *subtrees)
{
    ngx_int_t               rc;
    ngx_str_t               pem;
#if (NGX_AUTOCERT_TLS_HAVE_PROOF)
    X509_STORE             *store;
    STACK_OF(OSSL_MTC_CA)  *cas;
    ngx_autocert_tls_caps_t  caps;

    ngx_autocert_tls_probe(NULL, NULL, &caps);
    if (ngx_autocert_tls_mtc_policy(caps.available_apis)
        == NGX_AUTOCERT_TLS_MTC_VERIFY
        && (landmarks->len == 0
            || (caps.available_apis & NGX_AUTOCERT_TLS_MTC_LANDMARKS)))
    {
        store = ngx_autocert_order_mtc_load(log, NGX_LOG_EMERG, path,
                                             landmarks, subtrees, &cas, NULL);
        if (store == NULL) {
            return NGX_ERROR;
        }

        ngx_autocert_order_mtc_trust_free(store, cas);
        return NGX_OK;
    }
#else
    (void) subtrees;
#endif

    if (landmarks->len != 0) {
        ngx_log_error(NGX_LOG_EMERG, log, 0,
                      "autocert: landmark-relative MTC proofs require a TLS "
                      "library with the MTC proof and landmark trust APIs");
        return NGX_ERROR;
    }

    if (ngx_autocert_order_mtc_read(log, NGX_LOG_EMERG, "CA anchor", path,
                                   NGX_MAX_INT32_VALUE, &pem) != NGX_OK)
    {
        return NGX_ERROR;
    }

    rc = ngx_autocert_order_mtc_ca_shape(log, NGX_LOG_EMERG, path, &pem);

    ngx_free(pem.data);
    return rc;
}


/* Read to a clean end of the data. Keep the chain for an anchor check, or
 * check the supplied links in PEM order for a warning. A missing root is
 * normal and a signature the TLS library cannot check is inconclusive. */
static ngx_int_t
ngx_autocert_order_read_chain(ngx_autocert_order_t *order, BIO *bio, X509 *leaf,
    STACK_OF(X509) *untrusted, ngx_uint_t *broken)
{
    int            cmp, rc;
    ngx_err_t      read_errno;
    unsigned long  err;
    EVP_PKEY      *key;
    X509          *x, *prev = leaf;

    while ((x = PEM_read_bio_X509(bio, NULL,
                                  ngx_http_autocert_no_passphrase_cb, NULL))
           != NULL)
    {
        if (untrusted != NULL) {
            if (sk_X509_push(untrusted, x) == 0) {
                X509_free(x);
                return NGX_ERROR;
            }
            continue;       /* owned by the stack now */
        }

        if (!*broken) {
            cmp = X509_NAME_cmp(X509_get_issuer_name(prev),
                                X509_get_subject_name(x));
            *broken = cmp != 0 && cmp != -2;
            if (cmp == 0) {
                ERR_clear_error();
                errno = 0;
                key = X509_get0_pubkey(x);
                rc = (key != NULL) ? X509_verify(prev, key) : -1;
                read_errno = errno == ENOMEM ? errno : 0;

                /* Read the specific mismatch before the resource check
                 * drains the verification error queue. */
                err = (rc < 0 && key != NULL) ? ERR_peek_last_error() : 0;
                *broken = rc <= 0
                          && !ngx_http_autocert_openssl_error_transient(
                                 read_errno)
                          && (rc == 0
                              || (ERR_GET_LIB(err) == ERR_LIB_ASN1
                                  && ERR_GET_REASON(err)
                                     == ASN1_R_WRONG_PUBLIC_KEY_TYPE));
            }
            ERR_clear_error();
            errno = 0;
        }

        if (prev != leaf) {
            X509_free(prev);
        }
        prev = x;
    }
    err = ERR_peek_last_error();
    if (prev != leaf) {
        X509_free(prev);
    }

    if (ERR_GET_LIB(err) != ERR_LIB_PEM
        || ERR_GET_REASON(err) != PEM_R_NO_START_LINE)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: downloaded chain has a malformed certificate");
        ERR_clear_error();
        return NGX_ERROR;
    }
    ERR_clear_error();

    return NGX_OK;
}


/* Check that a downloaded PQ chain holds only whole certificate blocks. */
static ngx_int_t
ngx_autocert_order_chain_text(ngx_autocert_order_t *order, ngx_str_t *chain)
{
    u_char           *p, *last, *eol, *end;
    size_t            len;
    ngx_uint_t        inside;
    static const char cert[] = "-----BEGIN CERTIFICATE-----";
    static const char prop[] = "-----BEGIN CERTIFICATE PROPERTIES-----";

    /* OpenSSL skips every line outside a PEM block, so it drops a certificate
     * whose BEGIN line is damaged. The PQ serve path refuses such a chain
     * (ngx_autocert_pq_chain_text in serve.c): apply the same rule here, so
     * it never replaces a good one. */
    p = chain->data;
    last = p + chain->len;

    for (inside = 0; p < last; p = eol < last ? eol + 1 : last) {
        eol = ngx_strlchr(p, last, '\n');
        if (eol == NULL) {
            eol = last;
        }

        if (inside) {
            inside = eol - p < 9 || ngx_memcmp(p, "-----END ", 9) != 0;
            continue;
        }

        end = eol;
        while (end > p
               && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
        {
            end--;
        }

        len = end - p;
        if (len == 0) {
            continue;
        }

        if ((len != sizeof(cert) - 1 || ngx_memcmp(p, cert, len) != 0)
            && (len != sizeof(prop) - 1 || ngx_memcmp(p, prop, len) != 0))
        {
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: downloaded chain has a malformed "
                          "certificate");
            return NGX_ERROR;
        }

        inside = 1;
    }

    return NGX_OK;
}


/*
 * Set *mtc and *mtc_verify for the leaf and refuse an MTC proof this library
 * or configuration cannot judge.
 *
 * Operator policy for a PQ Merkle Tree Certificate: a TLS library that can
 * verify MTC proofs must verify this one against the autocert_pqc_mtc_ca
 * anchor, so fail closed without one. An MTC-aware library without the
 * proof verifier fails closed too. A library without MTC support gets the
 * other checks below and an upgrade warning.
 */
static ngx_int_t
ngx_autocert_order_mtc_allowed(ngx_autocert_order_t *order, X509 *leaf,
    ngx_uint_t *mtc, ngx_uint_t *mtc_verify)
{
    unsigned  policy;

    *mtc = order->pqc && ngx_autocert_order_leaf_is_mtc(leaf);
    policy = *mtc ? ngx_autocert_order_mtc_policy()
                  : NGX_AUTOCERT_TLS_MTC_UNVERIFIED;
    if (policy == NGX_AUTOCERT_TLS_MTC_REJECT) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: PQ certificate for \"%V\" carries an "
                      "MTC proof, but %s supports MTC without the proof "
                      "verifier, so it cannot be verified",
                      &order->domain, OpenSSL_version(OPENSSL_VERSION));
        return NGX_ERROR;
    }
    *mtc_verify = policy == NGX_AUTOCERT_TLS_MTC_VERIFY;
    if (*mtc_verify) {
        if (order->pqc_mtc_ca.len == 0) {
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: PQ certificate for \"%V\" carries an "
                          "MTC proof that %s could verify, but no MTC CA "
                          "anchor is configured",
                          &order->domain, OpenSSL_version(OPENSSL_VERSION));
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/* Check that the leaf has the order's key, covers its name and is valid now. */
static ngx_int_t
ngx_autocert_order_check_leaf(ngx_autocert_order_t *order, X509 *leaf)
{
    BIO        *bio = NULL;
    EVP_PKEY   *key = NULL;
    ngx_int_t   rc = NGX_ERROR;

    /* Leaf public key must match the private key minted for this order. The
     * PQ key is checked in place, without a PEM copy of the secret. */
    if (order->pqc) {
        if (order->cert_key != NULL && EVP_PKEY_up_ref(order->cert_key) == 1) {
            key = order->cert_key;
        }

    } else {
        bio = BIO_new_mem_buf(order->cert_key_pem.data,
                              (int) order->cert_key_pem.len);
        if (bio == NULL) {
            goto done;
        }
        key = PEM_read_bio_PrivateKey(bio, NULL,
                                      ngx_http_autocert_no_passphrase_cb, NULL);
    }
    if (key == NULL) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: order private key did not parse");
        goto done;
    }
    if (X509_check_private_key(leaf, key) != 1) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: downloaded leaf does not match the order key");
        goto done;
    }

    /* A matching key alone is not sufficient: a trusted-but-buggy CA could
     * sign the CSR key into another DNS name, or return an unusable validity
     * window. Reject it before it can replace the last known-good certificate.
     *
     * A wildcard needs its wildcard SAN exactly: a concrete probe also
     * matches an ordinary x.rest SAN and could publish that certificate as
     * *.rest. The PQ snapshot is stored under the requested identifier, so
     * a concrete PQ identifier needs its SAN: the worker never accepts a CN
     * in its place, so a CN-only leaf must not replace the live snapshot.
     * Classical storage keeps the CN fallback for a concrete name. */
    if (!ngx_autocert_publish_covers(leaf, &order->domain, order->pqc)) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: downloaded leaf does not cover \"%V\"",
                      &order->domain);
        goto done;
    }
    /*
     * X509_cmp_current_time() returns 0 on a parse ERROR for the given time,
     * not "equal to now" — a >0/<0-only check would silently accept a
     * malformed notBefore/notAfter as valid. Reject that alongside an
     * out-of-window certificate.
     */
    if (X509_cmp_current_time(X509_get0_notBefore(leaf)) >= 0
        || X509_cmp_current_time(X509_get0_notAfter(leaf)) <= 0)
    {
        ngx_log_error(
            NGX_LOG_ERR, order->log, 0,
            "autocert: downloaded leaf for \"%V\" is not currently valid",
            &order->domain );
        goto done;
    }

    rc = NGX_OK;

done:
    if (key) {
        EVP_PKEY_free(key);
    }
    if (bio) {
        BIO_free(bio);
    }
    return rc;
}


/* Record the anchor and the common validity window of the verified chain. */
static void
ngx_autocert_order_record_path(X509_STORE_CTX *ctx,
    ngx_autocert_pqc_validation_t *validation)
{
    STACK_OF(X509)  *verified;
    const ASN1_TIME *before, *after;
    int              n, i, cmp;

    /* The verified chain ends at the certificate OpenSSL trusted,
     * including when a configured intermediate terminated the path. */
    verified = X509_STORE_CTX_get0_chain(ctx);
    n = sk_X509_num(verified);
    validation->x509_verified = 1;
    if (n <= 0
        || X509_digest(sk_X509_value(verified, n - 1), EVP_sha256(),
                       validation->anchor, NULL) != 1)
    {
        validation->recordable = 0;
        ERR_clear_error();
    }

    if (n > 0) {
        before = X509_get0_notBefore(sk_X509_value(verified, 0));
        after = X509_get0_notAfter(sk_X509_value(verified, 0));
        for (i = 1; i < n; i++) {
            const ASN1_TIME *candidate;

            candidate = X509_get0_notBefore(sk_X509_value(verified, i));
            cmp = ASN1_TIME_compare(candidate, before);
            if (cmp == -2) {
                validation->recordable = 0;
                ERR_clear_error();
                break;
            }
            if (cmp > 0) {
                before = candidate;
            }
            candidate = X509_get0_notAfter(sk_X509_value(verified, i));
            cmp = ASN1_TIME_compare(candidate, after);
            if (cmp == -2) {
                validation->recordable = 0;
                ERR_clear_error();
                break;
            }
            if (cmp < 0) {
                after = candidate;
            }
        }
        if (validation->recordable
            && (ASN1_TIME_to_tm(before,
                                 &validation->chain_not_before) != 1
                || ASN1_TIME_to_tm(after,
                                   &validation->chain_not_after) != 1))
        {
            validation->recordable = 0;
            ERR_clear_error();
        }
    }
}


/* Verify the leaf against the configured issuance anchor and, when
 * `validation` is not NULL, record the verified path. */
static ngx_int_t
ngx_autocert_order_verify_anchor(ngx_autocert_order_t *order, X509 *leaf,
    STACK_OF(X509) *untrusted, ngx_autocert_pqc_validation_t *validation)
{
    X509_STORE      *store;
    X509_STORE_CTX  *ctx = NULL;
    ngx_int_t        rc = NGX_ERROR;

    store = X509_STORE_new();
    if (store == NULL) {
        goto done;
    }

    /* NUL-terminated by ngx_conf_full_name/str_slot;
     * X509_STORE_load_locations takes a C string. */
    if (X509_STORE_load_locations(store,
                                  (char *) order->issuance_certificate.data,
                                  NULL) != 1)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: cannot load the issuance trust anchor "
                      "\"%V\"", &order->issuance_certificate);
        goto done;
    }

    ctx = X509_STORE_CTX_new();
    if (ctx == NULL) {
        goto done;
    }

    if (X509_STORE_CTX_init(ctx, store, leaf, untrusted) != 1) {
        goto done;
    }

    /* Let the anchor itself terminate the chain. Without PARTIAL_CHAIN,
     * OpenSSL insists on reaching a self-signed root that is IN the store,
     * so pinning the issuing (intermediate) CA — the natural reading of
     * this directive — fails with "unable to get issuer certificate" even
     * though the chain is valid. With it, verification succeeds at any
     * certificate present in the store, which is exactly the pin the
     * operator asked for. Anchoring on a root still works unchanged. */
    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_PARTIAL_CHAIN);

    if (X509_verify_cert(ctx) != 1) {
        int  err = X509_STORE_CTX_get_error(ctx);

        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: downloaded chain for \"%V\" does not "
                      "verify against \"%V\" (%d: %s)",
                      &order->domain, &order->issuance_certificate,
                      err, X509_verify_cert_error_string(err));
        goto done;
    }

    if (validation != NULL) {
        ngx_autocert_order_record_path(ctx, validation);
    }

    rc = NGX_OK;

done:
    if (ctx) {
        X509_STORE_CTX_free(ctx);
    }
    if (store) {
        X509_STORE_free(store);
    }
    return rc;
}


/*
 * Sanity-check the freshly-downloaded pair before it can overwrite the live
 * cert: the fullchain must parse to at least a leaf X509, any further certs
 * must be well-formed (no truncated/garbage intermediate), and the leaf's
 * public key must match the private key we generated for this order. This is
 * the same contract the serve path enforces at load time (serve.c), pulled
 * forward so a bad CA response is rejected before order_store() commits it.
 * Returns NGX_OK if usable, NGX_ABORT if not and NGX_ERROR when memory or
 * descriptors ran out, which says nothing about the certificate.
 */
static ngx_int_t
ngx_autocert_order_validate_cert(ngx_autocert_order_t *order, ngx_str_t *chain,
    const ngx_str_t *certificate_url, ngx_autocert_pqc_validation_t *validation)
{
    BIO              *bio;
    X509             *leaf;
    STACK_OF(X509)   *untrusted;
    ngx_int_t         rc = NGX_ERROR;
    ngx_uint_t        mtc, mtc_verify, broken = 0;

    leaf = NULL;
    untrusted = NULL;

    ERR_clear_error();
    errno = 0;

    bio = BIO_new_mem_buf(chain->data, (int) chain->len);
    if (bio == NULL) {
        ERR_clear_error();
        return NGX_ERROR;
    }

    leaf = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                             NULL);
    if (leaf == NULL) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: downloaded chain has no leaf certificate");
        goto done;
    }

    /* Drain the rest of the chain; only a clean end-of-data is acceptable, a
     * malformed intermediate must fail validation (mirrors serve.c). The
     * intermediates are retained (not freed) when an issuance anchor is
     * configured: X509_verify_cert needs them as untrusted chain-building
     * material to reach the root. */
    if (order->issuance_certificate.len != 0) {
        untrusted = sk_X509_new_null();
        if (untrusted == NULL) {
            goto done;
        }
    }

    if (ngx_autocert_order_read_chain(order, bio, leaf, untrusted, &broken)
        != NGX_OK
        || (order->pqc
            && ngx_autocert_order_chain_text(order, chain) != NGX_OK)
        || ngx_autocert_order_mtc_allowed(order, leaf, &mtc, &mtc_verify)
           != NGX_OK
        || ngx_autocert_order_check_leaf(order, leaf) != NGX_OK)
    {
        goto done;
    }

    /*
     * A verified MTC proof stands in for the issuance chain below. Only a
     * backend that reports the proof APIs sets mtc_verify.
     */
    if (validation != NULL) {
        ngx_memzero(validation, sizeof(*validation));
        validation->recordable = 1;
    }

    if (mtc_verify) {
#if (NGX_AUTOCERT_TLS_HAVE_PROOF)
        if (ngx_autocert_order_verify_mtc(order, leaf, validation) != NGX_OK) {
            goto done;
        }
#else
        goto done;
#endif
    }

    /*
     * Defence in depth against a buggy or compromised CA: verify the chain to
     * a configured trust anchor. With no issuance anchor, a broken link only
     * warrants a warning. The transport anchor
     * (autocert_ca_trusted_certificate) attests
     * the CA's TLS endpoint, and a CA may legitimately serve its API under one
     * root while signing end-entity certificates under another (Pebble does
     * exactly this), so anchoring issuance on it breaks real deployments.
     * An unverifiable MTC still meets this check and fails it.
     */
    if (!mtc_verify && order->issuance_certificate.len != 0
        && ngx_autocert_order_verify_anchor(order, leaf, untrusted, validation)
           != NGX_OK)
    {
        goto done;
    }

    if (broken && !mtc) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: downloaded chain for \"%V\" has a broken "
                      "issuer link; accepting it without an issuance anchor",
                      &order->domain);
    }

    if (validation != NULL) {
        validation->chain = *chain;
        validation->certificate_url = *certificate_url;
        validation->mtc = mtc;
        validation->mtc_verified = mtc_verify;
        if (ASN1_TIME_to_tm(X509_get0_notBefore(leaf),
                            &validation->not_before) != 1
            || ASN1_TIME_to_tm(X509_get0_notAfter(leaf),
                               &validation->not_after) != 1)
        {
            validation->recordable = 0;
            ERR_clear_error();
        }
    }

    if (mtc && !mtc_verify) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: %s cannot verify MTC proofs; accepting the "
                      "PQ certificate for \"%V\" without proof verification. "
                      "Upgrade to a TLS library that can verify MTC proofs",
                      OpenSSL_version(OPENSSL_VERSION), &order->domain);
    }

    rc = NGX_OK;

done:
    /* The helpers clear the error queue, and OpenSSL 3.5 queues nothing when
     * an allocation grows and fails, but errno keeps the reason. */
    if (rc != NGX_OK
        && errno != ENOMEM && errno != EMFILE && errno != ENFILE)
    {
        rc = NGX_ABORT;
    }

    /* The callers use only rc; leave no rejection reason queued. */
    ERR_clear_error();
    if (untrusted) {
        sk_X509_pop_free(untrusted, X509_free);
    }
    if (leaf) {
        X509_free(leaf);
    }
    if (bio) {
        BIO_free(bio);
    }
    return rc;
}


static void
ngx_autocert_order_download_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_order_t           *order;
    ngx_autocert_pqc_validation_t   validation;

    if (req == NULL) {
        return;
    }

    order = req->data;
    ngx_autocert_order_note_retry_after(order, req);

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: certificate download done rc:%i status:%ui "
                   "body:%uz", rc, req->status, req->body_out.len);

    if (rc != NGX_OK || req->status != 200 || req->body_out.len == 0) {
        /* A long hold ends any attempt, the retry below included. */
        if (!order->account->lost
            && (rc != NGX_OK || (req->status >= 400 && req->status != 404))
            && ngx_autocert_order_classic_hold_excessive(order))
        {
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: long certificate download hold for "
                          "\"%V\"; deferring classical retry",
                          &order->domain);
            ngx_destroy_pool(req->pool);
            ngx_autocert_order_finish(order, ngx_autocert_order_hold_rc(order));
            return;
        }

        /*
         * A transient download failure is recoverable: the cert URL stays valid
         * (the order is already "valid"), so a single nonce hiccup -- e.g. a
         * second badNonce landing on the account layer's one-shot retry, which
         * surfaces here as a terminal 4xx -- or a brief CA blip should not
         * throw away a fully issued order. Re-poll the order once:
         * poll_order_done sees "valid" and re-drives the download with a fresh
         * nonce. A 200 with an empty/garbage body, or a second failure, stays
         * terminal (the flag also gates against a CA that keeps failing the
         * download forever). A lost account is terminal at once.
         */
        if (!order->download_retried && !order->account->lost
            && (rc != NGX_OK || (req->status >= 400 && req->status != 404)))
        {
            order->download_retried = 1;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: certificate download got status %ui for "
                          "\"%V\"; re-polling order, then retrying once",
                          req->status, &order->domain);
            ngx_destroy_pool(req->pool);

            /* The order poll counter is shared with the finalize->valid poll
             * that already ran; reset it so the recovery gets the full poll
             * budget (an order that reached valid on the last allowed try would
             * otherwise time out on the very first recovery poll). */
            order->order_poll_tries = 0;

            ngx_memzero(&order->order_timer, sizeof(ngx_event_t));
            order->order_timer.handler = ngx_autocert_order_poll_order_timer;
            order->order_timer.data = order;
            order->order_timer.log = order->log;
            order->order_timer.cancelable = 1; /* don't pin exiting worker 0 */
            ngx_add_timer(&order->order_timer,
                          ngx_autocert_order_poll_delay(
                              order, NGX_AUTOCERT_ORDER_FIN_DELAY));
            ngx_autocert_order_pause(order);
            return;
        }

        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: certificate download failed, status %ui",
                      req->status);
        ngx_destroy_pool(req->pool);
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    /* Copy the PEM chain into the order pool (req pool is about to die). */
    if (ngx_autocert_order_dup(order, &order->cert_chain, &req->body_out)
        != NGX_OK)
    {
        ngx_destroy_pool(req->pool);
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    /*
     * Validate the downloaded pair BEFORE it can replace a good on-disk cert.
     * A buggy/malicious ACME server can return a 200 with a body that is not a
     * usable certificate; without this check order_store() would atomically
     * overwrite the live cert with garbage and order_finish(NGX_OK) would clear
     * the renewal backoff, so workers would fail to load on the next reload/
     * restart. Reject here instead: the live cert stays, renewal retries.
     */
    rc = ngx_autocert_order_validate_cert(order, &order->cert_chain,
                                          &order->cert_url,
                                          order->pqc ? &validation : NULL);
    if (rc == NGX_ERROR) {
        /* No verdict on the certificate, so no hold for a refused one. */
        ngx_destroy_pool(req->pool);
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: out of memory or file descriptors while "
                      "checking the downloaded certificate for \"%V\"; "
                      "keeping the existing cert and deferring renewal",
                      &order->domain);
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }
    if (rc != NGX_OK) {
        ngx_destroy_pool(req->pool);
        ngx_log_error(
            NGX_LOG_ERR, order->log, 0,
            "autocert: downloaded certificate for \"%V\" is not usable; "
            "keeping the existing cert and deferring renewal",
            &order->domain );
        order->cert_refused = 1;
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    /*
     * Report the validated standalone candidate before polling alternates.
     * Alternate polls release the driver's slot while waiting, so neither
     * standalone publication nor classical renewal depends on them.
     */
    if (order->pqc) {
        ngx_uint_t  i;

        if (ngx_autocert_order_alt_collect(order, req) != NGX_OK) {
            /* Alternates are optional; never lose the validated candidate. */
            order->alt_n = 0;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: could not collect PQ alternates for "
                          "\"%V\"; keeping the standalone candidate",
                          &order->domain);
        }
        ngx_destroy_pool(req->pool);

        if (order->on_candidate != NULL
            && order->on_candidate(order, 0, &validation) != NGX_OK)
        {
            ngx_autocert_order_finish(order, NGX_ERROR);
            return;
        }

        for (i = 0; i < order->alt_n; i++) {
            order->alt[i].due = ngx_current_msec
                                + ngx_autocert_order_alt_jitter(
                                      NGX_AUTOCERT_ORDER_FIN_DELAY);
        }
        ngx_autocert_order_alt_next(order);
        return;
    }

    ngx_destroy_pool(req->pool);

    if (order->on_store != NULL) {
        rc = order->on_store(order);

        if (rc != NGX_OK) {
            /* Only a refusal is final. Without an answer (out of memory, no
             * configuration) the next order may well succeed. */
            order->cert_refused = rc == NGX_DECLINED;
            ngx_autocert_order_finish(order, NGX_ERROR);
            return;
        }
    }

    /* M6b step 10: persist to disk. */
    if (ngx_autocert_order_store(order) != NGX_OK) {
        ngx_autocert_order_finish(order, NGX_ERROR);
        return;
    }

    ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                  "autocert: certificate issued and stored for \"%V\"",
                  &order->domain);
    ngx_autocert_order_finish(order, NGX_OK);
}


/*
 * PQC-08b: certificate alternates.
 *
 * RFC 8555 section 7.4.2 lets the certificate response name other variants
 * with `Link: <url>;rel="alternate"`. A landmark-relative MTC is one such
 * variant: it may not exist yet, so the CA answers 202 with a Retry-After
 * until it does. Each accepted alternate is polled on its own bounded,
 * jittered schedule over the same authenticated POST-as-GET path, validated
 * like the standalone certificate, and quarantined on any defect. A bad or
 * missing alternate never replaces or delays the standalone candidate.
 */

/* RFC 9110 tchar */
static ngx_uint_t
ngx_autocert_order_tchar(u_char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
           || (c >= 'a' && c <= 'z')
           || (c != '\0' && ngx_strchr("!#$%&'*+-.^_`|~", c) != NULL);
}


/*
 * A rel value is a space-separated list of relation types (RFC 8288 3.3).
 * The value may come from a quoted-string, so a quoted-pair ("\x") stands
 * for the character after the backslash. The caller checked that no value
 * ends in a lone backslash, and a token value cannot contain one.
 */
static ngx_uint_t
ngx_autocert_order_rel_alternate(u_char *p, u_char *last)
{
    static u_char  alternate[] = "alternate";
    u_char         c;
    size_t         n;
    ngx_uint_t     end, match;

    n = 0;
    match = 1;

    for ( ;; ) {
        end = (p == last);
        c = ' ';
        if (!end) {
            c = *p++;
            if (c == '\\' && p < last) {
                c = *p++;
            }
        }

        if (c == ' ' || c == '\t') {
            if (match && n == sizeof(alternate) - 1) {
                return 1;
            }
            if (end) {
                return 0;
            }
            n = 0;
            match = 1;
            continue;
        }

        if (n >= sizeof(alternate) - 1 || ngx_tolower(c) != alternate[n]) {
            match = 0;
        }
        n++;
    }
}


/* The end of an https URL's authority: its first '/' or '?', or its end. */
static u_char *
ngx_autocert_order_url_target(ngx_str_t *url)
{
    u_char  *p, *last;

    last = url->data + url->len;

    for (p = url->data + sizeof("https://") - 1; p < last; p++) {
        if (*p == '/' || *p == '?') {
            break;
        }
    }

    return p;
}


/*
 * Whether an https URL's target holds only path and query characters (RFC 3986
 * 3.3, 3.4), so no fragment, and no dot segment ("." or "..", in any escaped
 * spelling). Otherwise two spellings of one resource could compare unequal
 * (6.2.2). Dots in the query are not checked, nor is what follows a '%'.
 */
static ngx_uint_t
ngx_autocert_order_alt_url_normal(ngx_str_t *url)
{
    u_char      *p, *last;
    ngx_uint_t   dots, other;

    last = url->data + url->len;

    for (p = ngx_autocert_order_url_target(url); p < last; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')
              || (*p >= '0' && *p <= '9')
              || (*p != '\0' && ngx_strchr("-._~:/?@!$&'()*+,;=%", *p)
                                 != NULL)))
        {
            return 0;
        }
    }

    p = ngx_autocert_order_url_target(url);

    while (p < last && *p == '/') {
        dots = 0;
        other = 0;

        for (p++; p < last && *p != '/' && *p != '?'; p++) {
            if (*p == '.') {
                dots++;

            } else if (last - p >= 3 && p[0] == '%' && p[1] == '2'
                       && (p[2] == 'e' || p[2] == 'E'))
            {
                dots++;
                p += 2;

            } else {
                other = 1;
            }
        }

        if (!other && (dots == 1 || dots == 2)) {
            return 0;
        }
    }

    return 1;
}


/* Whether every '%' starts an escape. */
static ngx_uint_t
ngx_autocert_order_url_escapes(u_char *p, size_t len)
{
    size_t  i;

    for (i = 0; i < len; i++) {
        if (p[i] == '%'
            && (len - i < 3 || ngx_hextoi(&p[i + 1], 2) == NGX_ERROR))
        {
            return 0;
        }
    }

    return 1;
}


/* The finished order's certificate URL gets the byte checks of an alternate.
 * The ACME client still pins its origin when it is fetched. */
static ngx_uint_t
ngx_autocert_order_cert_url_usable(ngx_autocert_order_t *order, ngx_str_t *url)
{
    if (url->len > sizeof("https://") - 1
        && ngx_autocert_order_url_escapes(url->data, url->len)
        && ngx_autocert_order_alt_url_normal(url))
    {
        return 1;
    }

    ngx_log_error(NGX_LOG_WARN, order->log, 0,
                  "autocert: certificate URL for \"%V\" has a fragment, dot "
                  "segment or invalid character", &order->domain);
    return 0;
}


/*
 * Accept one alternate target if it is usable. An absolute-path reference
 * ("/path") resolves against the certificate URL's origin; every other
 * relative form is refused. The result must be an https URL in the CA
 * directory's origin, without a fragment, dot segment or non-URI character,
 * distinct from the certificate URL and earlier alternates, and within the
 * per-order limit. Returns NGX_ERROR only on allocation failure; a refused
 * target is logged and skipped.
 */
static ngx_int_t
ngx_autocert_order_alt_add(ngx_autocert_order_t *order, u_char *uri,
    size_t len, ngx_uint_t n)
{
    ngx_autocert_order_alt_t  *alt;
    ngx_str_t                  url;
    size_t                     authority;
    ngx_uint_t                 i;

    if (len == 0 || len > NGX_AUTOCERT_ALT_URL_MAX) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: PQ alternate link %ui for \"%V\" is empty "
                      "or too long; ignoring it", n, &order->domain);
        return NGX_OK;
    }

    /* A '%' must start an escape. The target is kept as written; only the
     * comparison below decodes escapes. */
    if (!ngx_autocert_order_url_escapes(uri, len)) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: PQ alternate link %ui for \"%V\" has an "
                      "invalid percent escape; ignoring it",
                      n, &order->domain);
        return NGX_OK;
    }

    authority = 0;
    if (uri[0] == '/' && (len == 1 || uri[1] != '/')) {
        /* cert_url passed the client's URL parser, so it is https://... */
        if (order->cert_url.len > sizeof("https://") - 1) {
            authority = ngx_autocert_order_url_target(&order->cert_url)
                        - order->cert_url.data;
        }
        if (authority == 0) {
            return NGX_OK;
        }
    }

    url.len = authority + len;
    url.data = ngx_pnalloc(order->pool, url.len);
    if (url.data == NULL || NGX_AUTOCERT_TEST_ALT_NOMEM(uri, len)) {
        return NGX_ERROR;
    }
    ngx_memcpy(url.data, order->cert_url.data, authority);
    ngx_memcpy(url.data + authority, uri, len);

    if (!ngx_autocert_acme_same_origin(order->pool, &order->directory_url,
                                       &url))
    {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: PQ alternate link %ui for \"%V\" is not an "
                      "https URL in the CA directory origin; ignoring it",
                      n, &order->domain);
        return NGX_OK;
    }

    if (!ngx_autocert_order_alt_url_normal(&url)) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: PQ alternate link %ui for \"%V\" has a "
                      "fragment or dot segment or an invalid character; "
                      "ignoring it",
                      n, &order->domain);
        return NGX_OK;
    }

    /* Compare parsed URLs, so another spelling cannot take a second slot. */
    if (ngx_autocert_acme_same_resource(order->pool, &url, &order->cert_url)) {
        return NGX_OK;
    }
    for (i = 0; i < order->alt_n; i++) {
        if (ngx_autocert_acme_same_resource(order->pool, &url,
                                            &order->alt[i].url))
        {
            return NGX_OK;
        }
    }

    if (order->alt_n == NGX_AUTOCERT_ORDER_ALT_MAX) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: PQ alternate link %ui for \"%V\" exceeds "
                      "the limit of %d alternates; ignoring it",
                      n, &order->domain, NGX_AUTOCERT_ORDER_ALT_MAX);
        return NGX_OK;
    }

    alt = &order->alt[order->alt_n++];
    ngx_memzero(alt, sizeof(ngx_autocert_order_alt_t));
    alt->url = url;
    alt->state = NGX_AUTOCERT_ALT_PENDING;

    return NGX_OK;
}


/*
 * Collect rel="alternate" targets from one Link field value (RFC 8288 3):
 *   link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )
 *   link-param = token BWS [ "=" BWS ( token / quoted-string ) ]
 * Only a link's first rel parameter counts. A link with an anchor parameter
 * describes some other context than this response (RFC 8288 3.2), so it is
 * skipped, as the RFC allows. Returns NGX_OK, NGX_DECLINED for
 * a malformed value (the caller discards the whole field), or NGX_ERROR on
 * allocation failure.
 */
static ngx_int_t
ngx_autocert_order_alt_field(ngx_autocert_order_t *order, ngx_str_t *value,
    ngx_uint_t *seen)
{
    u_char      *p, *last, *uri, *uri_end, *name, *name_end, *v, *v_end;
    ngx_uint_t   alternate, anchored, rel_seen;

    p = value->data;
    last = p + value->len;

    for ( ;; ) {
        while (p < last && (*p == ' ' || *p == '\t' || *p == ',')) {
            p++;
        }
        if (p == last) {
            return NGX_OK;
        }
        if (*p != '<') {
            return NGX_DECLINED;
        }

        uri = ++p;
        while (p < last && *p != '>') {
            p++;
        }
        if (p == last) {
            return NGX_DECLINED;
        }
        uri_end = p++;

        alternate = 0;
        anchored = 0;
        rel_seen = 0;

        for ( ;; ) {
            while (p < last && (*p == ' ' || *p == '\t')) {
                p++;
            }
            if (p == last || *p == ',') {
                break;
            }
            if (*p++ != ';') {
                return NGX_DECLINED;
            }
            while (p < last && (*p == ' ' || *p == '\t')) {
                p++;
            }

            name = p;
            while (p < last && ngx_autocert_order_tchar(*p)) {
                p++;
            }
            if (p == name) {
                return NGX_DECLINED;
            }
            name_end = p;

            while (p < last && (*p == ' ' || *p == '\t')) {
                p++;
            }

            v = NULL;
            v_end = NULL;
            if (p < last && *p == '=') {
                p++;
                while (p < last && (*p == ' ' || *p == '\t')) {
                    p++;
                }
                if (p < last && *p == '"') {
                    v = ++p;
                    while (p < last && *p != '"') {
                        if (*p == '\\' && ++p == last) {
                            return NGX_DECLINED;
                        }
                        p++;
                    }
                    if (p == last) {
                        return NGX_DECLINED;
                    }
                    v_end = p++;

                } else {
                    v = p;
                    while (p < last && ngx_autocert_order_tchar(*p)) {
                        p++;
                    }
                    if (p == v) {
                        return NGX_DECLINED;
                    }
                    v_end = p;
                }
            }

            if (!rel_seen && name_end - name == 3
                && ngx_strncasecmp(name, (u_char *) "rel", 3) == 0)
            {
                rel_seen = 1;
                alternate = v != NULL
                            && ngx_autocert_order_rel_alternate(v, v_end);

            } else if (name_end - name == 6
                       && ngx_strncasecmp(name, (u_char *) "anchor", 6) == 0)
            {
                anchored = 1;
            }
        }

        if (alternate && !anchored) {
            (*seen)++;
            if (ngx_autocert_order_alt_add(order, uri, uri_end - uri, *seen)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
        }
    }
}


static ngx_int_t
ngx_autocert_order_alt_collect(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req)
{
    ngx_autocert_acme_header_t  *h;
    ngx_uint_t                   i, n, seen;
    ngx_int_t                    rc;

    order->alt_n = 0;
    if (req->headers == NULL) {
        return NGX_OK;
    }

    seen = 0;
    h = req->headers->elts;
    for (i = 0; i < req->headers->nelts; i++) {
        if (h[i].name.len != sizeof("Link") - 1
            || ngx_strncasecmp(h[i].name.data, (u_char *) "Link",
                               sizeof("Link") - 1) != 0)
        {
            continue;
        }

        n = order->alt_n;
        rc = ngx_autocert_order_alt_field(order, &h[i].value, &seen);
        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }
        if (rc == NGX_DECLINED) {
            order->alt_n = n;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: malformed Link header in the PQ "
                          "certificate response for \"%V\"; ignoring it",
                          &order->domain);
        }
    }

    return NGX_OK;
}


/*
 * Match p..last against a date template: 'd' is a digit, '_' a digit or SP,
 * 'm' a month name, anything else itself.
 */
static ngx_uint_t
ngx_autocert_order_date_shape(u_char *p, u_char *last, const char *shape)
{
    static const char  months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    ngx_uint_t         m;

    for ( ; *shape != '\0'; shape++) {
        if (p == last) {
            return 0;
        }

        switch (*shape) {

        case 'd':
            if (*p < '0' || *p > '9') {
                return 0;
            }
            p++;
            break;

        case '_':
            if (*p != ' ' && (*p < '0' || *p > '9')) {
                return 0;
            }
            p++;
            break;

        case 'm':
            if (last - p < 3) {
                return 0;
            }
            for (m = 0; m < 12; m++) {
                if (ngx_strncmp(p, &months[m * 3], 3) == 0) {
                    break;
                }
            }
            if (m == 12) {
                return 0;
            }
            p += 3;
            break;

        default:
            if (*p != (u_char) *shape) {
                return 0;
            }
            p++;
        }
    }

    return p == last;
}


/*
 * Whether a value is exactly an HTTP-date (RFC 9110 5.6.7): an IMF-fixdate
 * "Sun, 06 Nov 1994 08:49:37 GMT", an rfc850-date
 * "Sunday, 06-Nov-94 08:49:37 GMT" or an asctime-date
 * "Sun Nov  6 08:49:37 1994". ngx_parse_http_time() reads the fields but not
 * the zone or anything after the seconds, so a value must pass this first.
 */
static ngx_uint_t
ngx_autocert_order_http_date(ngx_str_t *value)
{
    static const char  *days[] = {
        "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
        "Sunday"
    };
    u_char             *p, *last;
    size_t              n;
    ngx_uint_t          i;

    p = value->data;
    last = p + value->len;

    for (n = 0; p + n < last && p[n] != ',' && p[n] != ' '; n++) {
        /* the day name */
    }

    for (i = 0; i < sizeof(days) / sizeof(days[0]); i++) {
        if (n == 3 && ngx_strncmp(p, days[i], 3) == 0) {
            return ngx_autocert_order_date_shape(p + 3, last,
                                                 ", dd m dddd dd:dd:dd GMT")
                   || ngx_autocert_order_date_shape(p + 3, last,
                                                    " m _d dd:dd:dd dddd");
        }

        if (n > 3 && n == ngx_strlen(days[i])
            && ngx_strncmp(p, days[i], n) == 0)
        {
            return ngx_autocert_order_date_shape(p + n, last,
                                                 ", dd-m-dd dd:dd:dd GMT");
        }
    }

    return 0;
}


/*
 * The delay in seconds a Retry-After value asks for (RFC 9110 10.2.3), or
 * NGX_ERROR if it is neither delta-seconds nor a future HTTP-date. A day is
 * the most that is honoured: the value is untrusted, and no legitimate ACME
 * limit needs longer. A count too large to parse asks for that maximum too.
 */
ngx_int_t
ngx_autocert_order_retry_delay(ngx_str_t *value, time_t now)
{
    size_t     n;
    time_t     when;
    ngx_int_t  secs;

    enum { RETRY_AFTER_MAX = 24 * 60 * 60 };

    for (n = 0; n < value->len; n++) {
        if (value->data[n] < '0' || value->data[n] > '9') {
            break;
        }
    }

    if (n != 0 && n == value->len) {
        secs = ngx_atoi(value->data, value->len);
        return secs == NGX_ERROR || secs > RETRY_AFTER_MAX ? RETRY_AFTER_MAX
                                                           : secs;
    }

    if (!ngx_autocert_order_http_date(value)) {
        return NGX_ERROR;
    }

    when = ngx_parse_http_time(value->data, value->len);
    if (when == NGX_ERROR || when <= now) {
        return NGX_ERROR;
    }

    return when - now > RETRY_AFTER_MAX ? RETRY_AFTER_MAX
                                        : (ngx_int_t) (when - now);
}


/* Spread polls of several alternates and orders: add up to 10% of base. */
static ngx_msec_t
ngx_autocert_order_alt_jitter(ngx_msec_t base)
{
    return base + (ngx_msec_t) ngx_random() % (base / 10 + 1);
}


/* Schedule another poll of a pending alternate, or abandon it once its own
 * poll budget is spent. delay is a lower bound; jitter only adds to it. */
static void
ngx_autocert_order_alt_retry(ngx_autocert_order_t *order,
    ngx_autocert_order_alt_t *alt, ngx_msec_t delay)
{
    if (alt->tries >= NGX_AUTOCERT_ALT_POLL_MAX) {
        alt->state = NGX_AUTOCERT_ALT_ABANDONED;
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: PQ alternate %ui for \"%V\" not ready after "
                      "%ui polls; abandoned", (ngx_uint_t) (alt - order->alt)
                      + 1, &order->domain, alt->tries);
        return;
    }

    if (delay < NGX_AUTOCERT_ORDER_FIN_DELAY) {
        delay = NGX_AUTOCERT_ORDER_FIN_DELAY;
    }
    alt->due = ngx_current_msec + ngx_autocert_order_alt_jitter(delay);
}


/* Arm the timer for the earliest pending alternate, or finish the order. */
static void
ngx_autocert_order_alt_next(ngx_autocert_order_t *order)
{
    ngx_msec_int_t  wait, best;
    ngx_uint_t      i, found, valid;

    /* A lost account can fetch no alternate, so none is waited for. */
    if (order->account->lost) {
        for (i = 0; i < order->alt_n; i++) {
            if (order->alt[i].state != NGX_AUTOCERT_ALT_PENDING) {
                continue;
            }
            order->alt[i].state = NGX_AUTOCERT_ALT_ABANDONED;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: PQ alternate %ui for \"%V\": the CA no "
                          "longer knows the account; abandoned",
                          i + 1, &order->domain);
        }
    }

    /* The CA's hold covers every alternate. One longer than an alternate may
     * ask for itself is not waited out, as they are optional. The hold stays
     * on the order. */
    if (order->retry_after - ngx_time() > NGX_AUTOCERT_ALT_WAIT_MAX) {
        for (i = 0; i < order->alt_n; i++) {
            if (order->alt[i].state != NGX_AUTOCERT_ALT_PENDING) {
                continue;
            }
            order->alt[i].state = NGX_AUTOCERT_ALT_ABANDONED;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: PQ alternate %ui for \"%V\" held by the "
                          "CA longer than %d s; abandoned",
                          i + 1, &order->domain, NGX_AUTOCERT_ALT_WAIT_MAX);
        }
    }

    found = 0;
    valid = 0;
    best = 0;
    for (i = 0; i < order->alt_n; i++) {
        if (order->alt[i].state == NGX_AUTOCERT_ALT_VALID) {
            valid++;
        }
        if (order->alt[i].state != NGX_AUTOCERT_ALT_PENDING) {
            continue;
        }
        wait = (ngx_msec_int_t) (order->alt[i].due - ngx_current_msec);
        if (!found || wait < best) {
            best = wait;
            found = 1;
        }
    }

    if (!found) {
        if (order->alt_n != 0) {
            ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                          "autocert: PQ alternates for \"%V\" settled, %ui "
                          "of %ui valid", &order->domain, valid,
                          order->alt_n);
        }
        ngx_autocert_order_finish(order, NGX_OK);
        return;
    }

    ngx_memzero(&order->order_timer, sizeof(ngx_event_t));
    order->order_timer.handler = ngx_autocert_order_alt_timer;
    order->order_timer.data = order;
    order->order_timer.log = order->log;
    order->order_timer.cancelable = 1;
    ngx_add_timer(&order->order_timer,
                  ngx_autocert_order_poll_delay(
                      order, best > 0 ? (ngx_msec_t) best : 0));
    ngx_autocert_order_pause(order);
}


static void
ngx_autocert_order_alt_timer(ngx_event_t *ev)
{
    ngx_autocert_order_t      *order = ev->data;
    ngx_autocert_order_alt_t  *alt;
    ngx_msec_int_t             wait, best;
    ngx_uint_t                 i, pick;

    if (ngx_autocert_order_resume_timer(ev) != NGX_OK) {
        return;
    }

    pick = order->alt_n;
    best = 0;
    for (i = 0; i < order->alt_n; i++) {
        if (order->alt[i].state != NGX_AUTOCERT_ALT_PENDING) {
            continue;
        }
        wait = (ngx_msec_int_t) (order->alt[i].due - ngx_current_msec);
        if (pick == order->alt_n || wait < best) {
            best = wait;
            pick = i;
        }
    }

    if (pick == order->alt_n || best > 0) {
        ngx_autocert_order_alt_next(order);
        return;
    }

    order->alt_cur = pick;
    alt = &order->alt[pick];
    alt->tries++;

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: PQ alternate %ui poll %ui for \"%V\"",
                   pick + 1, alt->tries, &order->domain);

    if (ngx_autocert_account_post_chain(order->account, &alt->url,
                                        ngx_autocert_order_alt_done, order)
        != NGX_OK)
    {
        ngx_autocert_order_alt_retry(order, alt, NGX_AUTOCERT_ORDER_FIN_DELAY);
        ngx_autocert_order_alt_next(order);
    }
}


static void
ngx_autocert_order_alt_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_order_t           *order;
    ngx_autocert_order_alt_t       *alt;
    ngx_autocert_pqc_validation_t   validation;
    ngx_str_t                     *ra;
    ngx_uint_t                     status, variant;
    ngx_int_t                      secs;
    time_t                         when, now;

    if (req == NULL) {
        return;
    }

    order = req->data;
    ngx_autocert_order_note_retry_after(order, req);
    alt = &order->alt[order->alt_cur];
    variant = order->alt_cur + 1;
    status = req->status;

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: PQ alternate %ui done rc:%i status:%ui",
                   variant, rc, status);

    if (rc == NGX_OK && status == 200) {
        if (req->body_out.len == 0
            || ngx_autocert_order_validate_cert(order, &req->body_out,
                                                &alt->url, &validation)
               != NGX_OK)
        {
            alt->state = NGX_AUTOCERT_ALT_QUARANTINED;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: PQ alternate %ui for \"%V\" is not "
                          "usable; quarantined, the standalone candidate "
                          "stays", variant, &order->domain);

        } else {
            alt->state = NGX_AUTOCERT_ALT_VALID;
            ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                          "autocert: PQ alternate %ui for \"%V\" validated",
                          variant, &order->domain);
            if (order->on_candidate != NULL) {
                order->on_candidate(order, variant, &validation);
            }
        }
        ngx_destroy_pool(req->pool);
        ngx_autocert_order_alt_next(order);
        return;
    }

    if (rc == NGX_OK && status == 202) {
        /* Retry-After is delta-seconds or an HTTP-date. A value that is
         * neither is a defective response, not a hint to ignore. */
        secs = NGX_AUTOCERT_ALT_DEFAULT_DELAY;
        ra = ngx_autocert_acme_header(req, "Retry-After");
        if (ra != NULL) {
            secs = ngx_atoi(ra->data, ra->len);
            if (secs == NGX_ERROR && ngx_autocert_order_http_date(ra)) {
                now = ngx_time();
                when = ngx_parse_http_time(ra->data, ra->len);
                if (when != NGX_ERROR) {
                    secs = when - now > NGX_AUTOCERT_ALT_WAIT_MAX
                           ? NGX_AUTOCERT_ALT_WAIT_MAX + 1
                           : when > now ? (ngx_int_t) (when - now) : 0;
                }
            }
        }
        ngx_destroy_pool(req->pool);

        if (secs == NGX_ERROR) {
            alt->state = NGX_AUTOCERT_ALT_QUARANTINED;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: PQ alternate %ui for \"%V\" sent an "
                          "invalid Retry-After; quarantined",
                          variant, &order->domain);

        } else if (secs > NGX_AUTOCERT_ALT_WAIT_MAX) {
            alt->state = NGX_AUTOCERT_ALT_ABANDONED;
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: PQ alternate %ui for \"%V\" asks to wait "
                          "longer than %d s; abandoned",
                          variant, &order->domain, NGX_AUTOCERT_ALT_WAIT_MAX);

        } else {
            ngx_autocert_order_alt_retry(order, alt, (ngx_msec_t) secs * 1000);
        }

        ngx_autocert_order_alt_next(order);
        return;
    }

    ngx_destroy_pool(req->pool);

    if (rc == NGX_OK && status >= 400 && status < 500) {
        /* A 429 too: the alternate is optional, so it is not polled again.
         * The CA's hold still reaches other work through order->retry_after,
         * recorded above. */
        alt->state = NGX_AUTOCERT_ALT_QUARANTINED;
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: PQ alternate %ui for \"%V\" answered %ui; "
                      "quarantined", variant, &order->domain, status);

    } else {
        /* Transport failure, 5xx or an unexpected success status: retry
         * within this alternate's budget. */
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: PQ alternate %ui for \"%V\" got no usable "
                      "response (rc:%i status:%ui); re-polling",
                      variant, &order->domain, rc, status);
        ngx_autocert_order_alt_retry(order, alt, NGX_AUTOCERT_ORDER_FIN_DELAY);
    }

    ngx_autocert_order_alt_next(order);
}


/*
 * Reject any domain that could escape store_path when used as a path segment.
 * Upstream name collection already drops empty/leading-dot/wildcard names, but
 * not a configured name containing '/' or a "." / ".." segment, so guard here
 * before it becomes a filesystem path. Only NUL is otherwise unsafe.
 */
static ngx_int_t
ngx_autocert_order_domain_identifier_safe(ngx_str_t *domain)
{
    size_t  i, start = 0;
    u_char  c;

    if (domain->len == 0 || domain->len > 253) {
        return NGX_ERROR;
    }

    /*
     * An IP-address identifier (RFC 8738) is a legal ACME identifier but is not
     * a DNS name — the DNS charset check below rejects ':' (IPv6) and would
     * also reject an uppercase form. A validated IP literal can never escape
     * the store: an IPv4 literal is digits and dots only (no '/', no "."/".."
     * path segment — it is a real dotted-quad), and an IPv6 literal is mapped
     * to the safe "_ip6_..." segment by ngx_autocert_fs_segment before it
     * reaches disk.
     */
    if (ngx_autocert_str_is_ip(domain, NULL) != 0) {
        return NGX_OK;
    }

    /*
     * D4: a leading-label wildcard "*.rest" is a legal ACME dns identifier.
     * Accept the "*." prefix, then validate the remainder as an ordinary name
     * (no further '*'). The store writer maps "*." to "_wildcard_." so the
     * identifier never reaches the filesystem with a literal '*'.
     */
    if (domain->len >= 2 && domain->data[0] == '*' && domain->data[1] == '.') {
        start = 2;
    }

    if (start >= domain->len                    /* "*." with an empty base */
        || domain->data[start] == '.'           /* leading dot / empty label */
        || domain->data[domain->len - 1] == '.')
    {
        return NGX_ERROR;
    }

    for (i = start; i < domain->len; i++) {
        c = domain->data[i];

        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
            || c == '-' || c == '.')
        {
            continue;
        }

        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_autocert_order_domain_safe(ngx_str_t *domain)
{
    size_t  i;

    if (domain->len == 0) {
        return NGX_ERROR;
    }
    if ((domain->len == 1 && domain->data[0] == '.')
        || (domain->len == 2 && domain->data[0] == '.'
            && domain->data[1] == '.'))
    {
        return NGX_ERROR;
    }
    for (i = 0; i < domain->len; i++) {
        if (domain->data[i] == '/' || domain->data[i] == '\0') {
            return NGX_ERROR;
        }
    }
    return NGX_OK;
}

/*
 * M6b step 10: store the cert key + fullchain under store_path/<domain>/.
 * Secure layout: the per-domain directory is 0700, privkey.pem 0600,
 * fullchain.pem 0644.
 *
 * The key and chain are a matched PAIR: a reader (the serve path) that ever
 * sees a NEW key beside an OLD chain (or vice versa) gets a key/cert mismatch.
 * To keep the pair consistent across a crash, both PEMs are written + fsync'd
 * into a sibling staging dir "<domain>.tmp/", then committed atomically:
 *   - first issuance (no live dir): rename(2) the staging dir into place;
 *   - renewal (live dir exists): renameat2(RENAME_EXCHANGE) swaps the staging
 *     and live dirs in a single syscall, so the whole pair flips at once.
 * On a POSIX kernel/filesystem without RENAME_EXCHANGE we do NOT fall back to
 * a sequential rename: we defer and retry, keeping the live cert untouched.
 * win32 has no RENAME_EXCHANGE at all (NTFS cannot rename over an existing
 * directory), so there the pair is published file by file into the live dir,
 * each rename atomic on its own; see ngx_autocert_order_publish_files_at().
 * fsync of the parent dir makes the rename itself durable.
 */
/*
 * Split a fullchain PEM into the leaf (first certificate) and the rest of the
 * chain (intermediates), for the certbot cert.pem / chain.pem files. The leaf
 * is everything up to and including the first END-CERTIFICATE line + its
 * newline; the chain is whatever follows. Returns NGX_ERROR if no certificate
 * boundary is found. A single-cert fullchain yields an empty chain (valid:
 * certbot's chain.pem can be empty for a self-issued/0-intermediate leaf).
 */
static ngx_int_t ngx_autocert_order_split_chain( ngx_str_t *full,
                                                 ngx_str_t *leaf,
                                                 ngx_str_t *rest )
{
    static const u_char  marker[] = "-----END CERTIFICATE-----";
    size_t               mlen = sizeof(marker) - 1;
    size_t               i, off;
    ngx_uint_t           found = 0;

    /* find the first END-CERTIFICATE marker (no cross-TU helper: acme's
     * ngx_autocert_memmem is static to that .so). */
    off = 0;
    if (full->len >= mlen) {
        for (i = 0; i <= full->len - mlen; i++) {   /* len>=mlen: no wrap */
            if (ngx_memcmp(full->data + i, marker, mlen) == 0) {
                off = i + mlen;
                found = 1;
                break;
            }
        }
    }
    if (!found) {
        return NGX_ERROR;
    }

    /* include the trailing newline(s) after the marker in the leaf */
    while (off < full->len
           && (full->data[off] == '\r' || full->data[off] == '\n'))
    {
        off++;
    }

    leaf->data = full->data;
    leaf->len = off;
    rest->data = full->data + off;
    rest->len = full->len - off;
    return NGX_OK;
}


/*
 * Dual-cert storage (Phase B). Each keytype owns its own pair of files inside
 * the shared per-domain <seg> directory so an EC and an RSA cert can coexist:
 *   - EC  (legacy/back-compat names): privkey.pem / fullchain.pem
 *                          + certbot: cert.pem / chain.pem
 *   - RSA:                            privkey.rsa.pem / fullchain.rsa.pem
 *                          + certbot: cert.rsa.pem / chain.rsa.pem
 * The EC names are kept flat (no .ecdsa. suffix) so an existing single-cert
 * store keeps serving without a reissue.
 */
#define ngx_autocert_keytype_is_rsa(kt)  ngx_http_autocert_keytype_is_rsa(kt)

/*
 * PEM files either layout can leave in a <seg> dir, across BOTH keytypes.
 * Used to tell our own files from others and to sweep a staging dir clean.
 * Order is irrelevant.
 */
#define NGX_AUTOCERT_ARI_META_EC   ".autocert-ari"
#define NGX_AUTOCERT_ARI_META_RSA  ".autocert-ari.rsa"

static const char *ngx_autocert_store_files[] = {
    "privkey.pem",      "fullchain.pem",      "cert.pem",      "chain.pem",
    "privkey.rsa.pem",  "fullchain.rsa.pem",  "cert.rsa.pem",  "chain.rsa.pem",
    NGX_AUTOCERT_ARI_META_EC, NGX_AUTOCERT_ARI_META_RSA,
    NULL
};

/* Bound on the "<seg>.~N~" dirs kept per certificate; one digit only. */
#define NGX_AUTOCERT_STORE_ASIDE_MAX  9

#define NGX_AUTOCERT_PQ_DIR         ".pqc"
#define NGX_AUTOCERT_PQ_STANDALONE  "standalone"
#define NGX_AUTOCERT_PQ_ALT_PREFIX  "alternate-"

#define NGX_AUTOCERT_PQ_NAME_MAX                                             \
    (sizeof(NGX_AUTOCERT_PQ_ALT_PREFIX) + NGX_INT_T_LEN)
#define NGX_AUTOCERT_PQ_STAGE_MAX                                            \
    (NGX_AUTOCERT_PQ_NAME_MAX + sizeof(".tmp") - 1)


/* The live and staging names of one variant, both NUL-terminated. Returns
 * the length of the live name. */
static size_t
ngx_autocert_order_pq_names(ngx_uint_t variant, u_char *name, u_char *staging)
{
    u_char  *p;

    if (variant == 0) {
        p = ngx_snprintf(name, NGX_AUTOCERT_PQ_NAME_MAX,
                         NGX_AUTOCERT_PQ_STANDALONE "%Z");
    } else {
        p = ngx_snprintf(name, NGX_AUTOCERT_PQ_NAME_MAX,
                         NGX_AUTOCERT_PQ_ALT_PREFIX "%ui%Z", variant);
    }
    (void) ngx_snprintf(staging, NGX_AUTOCERT_PQ_STAGE_MAX, "%s.tmp%Z", name);

    return p - name - 1;
}


#if !(NGX_WIN32)
/* A crash between linkat and unlinkat in the no-replace fallback leaves two
 * names for the installed inode. Recover only that exact private pair; all
 * other multi-linked or reserved entries still fail the normal checks. */
static ngx_int_t
ngx_autocert_order_pq_recover_link(ngx_autocert_order_t *order, int dir,
    const char *name, const char *staging)
{
    ngx_autocert_stat_t  live, stage;

    if (ngx_autocert_fstatat(dir, staging, &stage, AT_SYMLINK_NOFOLLOW) == -1
        || !S_ISREG(stage.st_mode) || stage.st_nlink != 2
        || stage.st_uid != ngx_autocert_geteuid()
        || (stage.st_mode & (S_IRWXG | S_IRWXO)) != 0
        || ngx_autocert_fstatat(dir, name, &live, AT_SYMLINK_NOFOLLOW) == -1
        || !S_ISREG(live.st_mode) || live.st_nlink != 2
        || live.st_dev != stage.st_dev || live.st_ino != stage.st_ino)
    {
        return NGX_OK;
    }

    if (ngx_autocert_unlinkat(dir, staging, 0) == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: recover linked PQ staging file failed");
        return NGX_ERROR;
    }

    return ngx_autocert_order_fsync_dirfd(order, dir, NGX_AUTOCERT_PQ_DIR);
}


/* An alternate is published again only when a later order returns it, so
 * every publish recovers each variant's pair. Only a failure for the variant
 * being published stops that publication. */
static ngx_int_t
ngx_autocert_order_pq_recover_links(ngx_autocert_order_t *order, int dir,
    ngx_uint_t variant)
{
    u_char      name[NGX_AUTOCERT_PQ_NAME_MAX];
    u_char      staging[NGX_AUTOCERT_PQ_STAGE_MAX];
    ngx_uint_t  v;

    for (v = 0; v <= NGX_AUTOCERT_ORDER_ALT_MAX; v++) {
        (void) ngx_autocert_order_pq_names(v, name, staging);

        if (ngx_autocert_order_pq_recover_link(order, dir, (const char *) name,
                                               (const char *) staging)
            != NGX_OK
            && v == variant)
        {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}
#endif


static int
ngx_autocert_order_pq_dir(ngx_autocert_order_t *order, int parent,
    const char *name)
{
    int  fd;

    if (ngx_autocert_mkdirat(parent, name, 0700) == -1
        && ngx_errno != NGX_EEXIST)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: mkdir PQ directory \"%s\" failed", name);
        return -1;
    }

    fd = ngx_autocert_openat(parent, name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open PQ directory \"%s\" failed", name);
        return -1;
    }

    if (ngx_autocert_check_owner_mode(fd, order->log, name, 1) != NGX_OK) {
        (void) ngx_autocert_close(fd);
        return -1;
    }

    return fd;
}


/* Inspect reserved names without opening or following them. */
static ngx_int_t
ngx_autocert_order_pq_file(ngx_autocert_order_t *order, int dir,
    const char *name)
{
    ngx_uint_t           owned;
    ngx_autocert_stat_t  st;
#if (NGX_WIN32)
    int                  fd;

    fd = ngx_autocert_openat(dir, name,
                            O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd == -1) {
        if (ngx_errno == NGX_ENOENT) {
            return NGX_DECLINED;
        }
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open PQ file \"%s\" failed", name);
        return NGX_ERROR;
    }
    if (ngx_autocert_fstat(fd, &st) == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: stat PQ file \"%s\" failed", name);
        (void) ngx_autocert_close(fd);
        return NGX_ERROR;
    }
    owned = ngx_autocert_owner_check(fd, &st, order->log) == NGX_OK;
    (void) ngx_autocert_close(fd);
#else

    if (ngx_autocert_fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
        if (ngx_errno == NGX_ENOENT) {
            return NGX_DECLINED;
        }

        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: stat PQ file \"%s\" failed", name);
        return NGX_ERROR;
    }
    owned = ngx_autocert_owner_check(-1, &st, order->log) == NGX_OK;
#endif

    if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || !owned
        || (st.st_mode & (S_IRWXG | S_IRWXO)) != 0)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: refusing reserved PQ file \"%s\": "
                      "expected a private, single-linked regular file", name);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* An order that no longer offers an alternate never publishes it again, so
 * every publish removes the stage a crash left for another variant. The
 * driver's store singleton means no other publisher can own one. Anything
 * that is not our private file stays, and a failure is only logged. */
static void
ngx_autocert_order_pq_drop_stages(ngx_autocert_order_t *order, int dir,
    ngx_uint_t variant)
{
    u_char      name[NGX_AUTOCERT_PQ_NAME_MAX];
    u_char      staging[NGX_AUTOCERT_PQ_STAGE_MAX];
    ngx_uint_t  v;

    for (v = 0; v <= NGX_AUTOCERT_ORDER_ALT_MAX; v++) {
        if (v == variant) {
            continue;
        }

        (void) ngx_autocert_order_pq_names(v, name, staging);

        if (ngx_autocert_order_pq_file(order, dir, (const char *) staging)
            == NGX_OK
            && ngx_autocert_unlinkat(dir, (const char *) staging, 0) == -1)
        {
            ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                          "autocert: remove stale PQ staging file \"%s\" "
                          "failed", staging);
        }
    }
}


static ngx_str_t
ngx_autocert_order_pq_hex(u_char *buf, const u_char *digest)
{
    ngx_str_t  value;

    if (digest == NULL) {
        ngx_str_set(&value, "-");
    } else {
        value.data = buf;
        value.len = 2 * SHA256_DIGEST_LENGTH;
        (void) ngx_hex_dump(buf, (u_char *) digest, SHA256_DIGEST_LENGTH);
    }

    return value;
}


/* Compare UTC validity at the commit boundary using a fresh wall clock. */
static ngx_int_t
ngx_autocert_order_pq_still_valid(const struct tm *start, const struct tm *end)
{
    ngx_tm_t  now;
    time_t    wall;
    u_char    inception[14], expiry[14], current[14];

    wall = time(NULL);
    if (wall == (time_t) -1) {
        return NGX_ERROR;
    }
    ngx_gmtime(wall, &now);
    (void) ngx_snprintf(inception, sizeof(inception),
                        "%04d%02d%02d%02d%02d%02d",
                        start->tm_year + 1900, start->tm_mon + 1,
                        start->tm_mday, start->tm_hour, start->tm_min,
                        start->tm_sec);
    (void) ngx_snprintf(expiry, sizeof(expiry), "%04d%02d%02d%02d%02d%02d",
                        end->tm_year + 1900, end->tm_mon + 1, end->tm_mday,
                        end->tm_hour, end->tm_min, end->tm_sec);
    (void) ngx_snprintf(current, sizeof(current), "%04d%02d%02d%02d%02d%02d",
                        now.ngx_tm_year, now.ngx_tm_mon, now.ngx_tm_mday,
                        now.ngx_tm_hour, now.ngx_tm_min, now.ngx_tm_sec);

    return ngx_memcmp(inception, current, sizeof(current)) <= 0
           && ngx_memcmp(expiry, current, sizeof(current)) > 0
           ? NGX_OK : NGX_ERROR;
}


/* The latest notBefore and earliest notAfter of all certificates in the
 * response. The worker serves none of it outside that window. */
static ngx_int_t
ngx_autocert_order_pq_chain_window(const ngx_str_t *pem, struct tm *start,
    struct tm *expiry)
{
    int               i, n, cmp;
    BIO              *bio;
    ngx_int_t         rc = NGX_ERROR;
    const ASN1_TIME  *before, *after, *candidate;
    STACK_OF(X509)   *certs;

    bio = BIO_new_mem_buf(pem->data, (int) pem->len);
    certs = sk_X509_new_null();
    if (bio == NULL || certs == NULL
        || ngx_http_autocert_read_intermediates(bio, certs) != NGX_OK)
    {
        goto done;
    }

    n = sk_X509_num(certs);
    if (n <= 0) {
        goto done;
    }

    before = X509_get0_notBefore(sk_X509_value(certs, 0));
    after = X509_get0_notAfter(sk_X509_value(certs, 0));
    for (i = 1; i < n; i++) {
        candidate = X509_get0_notAfter(sk_X509_value(certs, i));
        cmp = ASN1_TIME_compare(candidate, after);
        if (cmp == -2) {
            goto done;
        }
        if (cmp < 0) {
            after = candidate;
        }
        candidate = X509_get0_notBefore(sk_X509_value(certs, i));
        cmp = ASN1_TIME_compare(candidate, before);
        if (cmp == -2) {
            goto done;
        }
        if (cmp > 0) {
            before = candidate;
        }
    }

    if (ASN1_TIME_to_tm(before, start) == 1
        && ASN1_TIME_to_tm(after, expiry) == 1)
    {
        rc = NGX_OK;
    }

done:

    sk_X509_pop_free(certs, X509_free);
    BIO_free(bio);
    ERR_clear_error();

    return rc;
}


/*
 * Version 2 is a line-oriented header followed by the exact certificate
 * response (including any embedded proof) and the matching PKCS#8 key.
 * Lengths delimit the two payloads, even if the response ends without LF.
 * Its second line is a random id, at a fixed offset, that tells two
 * snapshots apart when their file times and size are equal. Version 1 had
 * neither that line nor chain_not_after. Version 3 is version 2 with a last
 * line "validator", and only an order with a proven post-quantum validation
 * writes it.
 */
static ngx_int_t
ngx_autocert_order_pq_header(ngx_autocert_order_t *order,
    const ngx_autocert_pqc_validation_t *validation, const struct tm *expiry,
    ngx_str_t *name, ngx_str_t *header, size_t capacity, size_t key_len)
{
    const struct tm             *before, *after;
    const ngx_autocert_mldsa_t  *alg;
    u_char         *end;
    const char     *trust, *proof, *challenge;
    ngx_uint_t      i;
    ngx_str_t       hex[6], generation;
    u_char          random[NGX_AUTOCERT_PQ_GENERATION_LEN / 2];
    u_char          random_hex[NGX_AUTOCERT_PQ_GENERATION_LEN];
    u_char          encoded[6][2 * SHA256_DIGEST_LENGTH];
    u_char          digest[SHA256_DIGEST_LENGTH];
    const ngx_str_t *urls[] = { &order->directory_url, &order->order_url,
                               &validation->certificate_url };

    /* The header names the key it is stored with, not the configured one. */
    alg = ngx_autocert_mldsa_by_key(order->cert_key);
    if (alg == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
        if (urls[i]->len == 0
            || EVP_Digest(urls[i]->data, urls[i]->len, digest, NULL,
                          EVP_sha256(), NULL) != 1)
        {
            ERR_clear_error();
            return NGX_ERROR;
        }

        hex[i] = ngx_autocert_order_pq_hex(encoded[i], digest);
    }

    if (RAND_bytes(random, sizeof(random)) != 1) {
        ERR_clear_error();
        return NGX_ERROR;
    }
    (void) ngx_hex_dump(random_hex, random, sizeof(random));
    generation.data = random_hex;
    generation.len = sizeof(random_hex);

    trust = validation->mtc_verified ? "mtc"
            : validation->x509_verified ? "x509" : "acme-only";
    proof = validation->mtc_verified ? "verified"
            : validation->mtc ? "unverified" : "absent";
    hex[3] = ngx_autocert_order_pq_hex(encoded[3],
                (validation->mtc_verified || validation->x509_verified)
                ? validation->anchor : NULL);
    hex[4] = ngx_autocert_order_pq_hex(encoded[4],
                validation->mtc_landmarks_loaded
                ? validation->landmarks : NULL);
    hex[5] = ngx_autocert_order_pq_hex(encoded[5],
                validation->mtc_landmarks_loaded ? validation->subtrees : NULL);

    challenge = order->challenge == NGX_AUTOCERT_CHALLENGE_DNS_01 ? "dns-01"
                : order->challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01
                  ? "tls-alpn-01" : "http-01";
    before = &validation->not_before;
    after = &validation->not_after;

    end = ngx_snprintf(header->data, capacity,
        "autocert-pq %s\ngeneration=%V\nvariant=%V\nalgorithm=%s\n"
        "identifier=%V\nprofile=%V\nchallenge=%s\nauthorization=%s\n"
        "directory_sha256=%V\norder_sha256=%V\ncertificate_url_sha256=%V\n"
        "not_before=%04d-%02d-%02dT%02d:%02d:%02dZ\n"
        "not_after=%04d-%02d-%02dT%02d:%02d:%02dZ\n"
        "trust=%s\nproof=%s\nanchor_sha256=%V\n"
        "landmarks_sha256=%V\nsubtrees_sha256=%V\n"
        "chain_bytes=%uz\nkey_bytes=%uz\n"
        "chain_not_after=%04d-%02d-%02dT%02d:%02d:%02dZ\n%s\n",
        order->pqc_proven ? "3" : "2",
        &generation, name, alg->name, &order->domain, &order->profile,
        challenge,
        order->authz_uncertain ? "unknown"
        : order->authz_reused ? "reused" : "fresh",
        &hex[0], &hex[1], &hex[2],
        before->tm_year + 1900, before->tm_mon + 1, before->tm_mday,
        before->tm_hour, before->tm_min, before->tm_sec,
        after->tm_year + 1900, after->tm_mon + 1, after->tm_mday,
        after->tm_hour, after->tm_min, after->tm_sec,
        trust, proof, &hex[3], &hex[4], &hex[5], validation->chain.len,
        key_len,
        expiry->tm_year + 1900, expiry->tm_mon + 1, expiry->tm_mday,
        expiry->tm_hour, expiry->tm_min, expiry->tm_sec,
        order->pqc_proven
        ? "validator=" NGX_AUTOCERT_PQPOLICY_VALIDATOR "\n" : "");

    header->len = end - header->data;
    return header->len < capacity ? NGX_OK : NGX_ERROR;
}


/* Write the snapshot into the staging file and check that it is valid now. */
static ngx_int_t
ngx_autocert_order_pq_write_stage(ngx_autocert_order_t *order, int dfd,
    const char *staging, ngx_str_t *identity,
    const ngx_autocert_pqc_validation_t *validation)
{
    u_char     header[NGX_AUTOCERT_PQ_HEADER_MAX];
    ngx_int_t  rc;
    ngx_str_t  chunks[3];
    struct tm  start, expiry;

    rc = NGX_ERROR;
    ngx_str_null(&chunks[2]);

    if (ngx_autocert_order_pq_chain_window(&validation->chain, &start,
                                           &expiry)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: cannot read the validity of the PQ "
                      "certificate chain");
        goto done;
    }

    chunks[0].data = header;
    chunks[1] = validation->chain;
    if (ngx_http_autocert_key_to_pem(order->pool, order->cert_key, &chunks[2])
        != NGX_OK
        || ngx_autocert_order_pq_header(order, validation, &expiry,
                                        identity, &chunks[0],
                                        sizeof(header), chunks[2].len)
           != NGX_OK
        || ngx_autocert_order_write_chunks_at(order, dfd,
                  staging, chunks, 3, 0600, O_EXCL | O_NONBLOCK)
           != NGX_OK)
    {
        goto done;
    }

    /* The stored chain, and the verified path when there is one: a snapshot
     * with an expired or not yet valid intermediate is never served, so it
     * must not replace one that is. */
    if (ngx_autocert_order_pq_still_valid(&start, &expiry)
        != NGX_OK
        || (validation->x509_verified
            && ngx_autocert_order_pq_still_valid(
                   &validation->chain_not_before,
                   &validation->chain_not_after) != NGX_OK))
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: PQ candidate not currently valid "
                      "before publication");
        (void) ngx_autocert_unlinkat(dfd, staging, 0);
        goto done;
    }

    rc = NGX_OK;

done:

    ngx_http_autocert_cleanse(&chunks[2]);
    return rc;
}


/*
 * Move the staging file to the live name. NGX_DECLINED: installed, but the
 * staging name is still there and recovery may be needed.
 */
static ngx_int_t
ngx_autocert_order_pq_commit(ngx_autocert_order_t *order, int dfd,
    const char *staging, const char *name, ngx_int_t live)
{
    ngx_int_t  rc;

    if (live == NGX_DECLINED) {
        rc = ngx_autocert_renameat2(dfd, staging, dfd, name, RENAME_NOREPLACE);
#if !(NGX_WIN32)
        if (rc == NGX_DECLINED) {
            /* linkat creates the live name only if absent. The staged file
             * was already flushed; the caller's directory flush commits the
             * new name even when temporary-name removal fails. */
            if (ngx_autocert_linkat(dfd, staging, dfd, name, 0) == -1) {
                rc = NGX_ERROR;
            } else if (ngx_autocert_unlinkat(dfd, staging, 0) == -1) {
                ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                              "autocert: remove linked PQ staging file failed");
                return NGX_DECLINED;
            } else {
                rc = NGX_OK;
            }
        }
#endif
    } else {
#if (NGX_WIN32)
        rc = ngx_autocert_renameat2(dfd, staging, dfd, name, 0);
#else
        rc = renameat(dfd, staging, dfd, name) == 0 ? NGX_OK : NGX_ERROR;
#endif
    }

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: rename PQ snapshot \"%s\" failed", name);
        (void) ngx_autocert_unlinkat(dfd, staging, 0);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Publish one file so key, certificate and validation provenance have the
 * same visibility boundary on POSIX and NTFS. The driver's store singleton
 * serializes stale-stage cleanup and publication across process generations.
 */
ngx_int_t
ngx_autocert_order_publish_pq(ngx_autocert_order_t *order,
    ngx_uint_t variant, const ngx_autocert_pqc_validation_t *validation)
{
    u_char      *base, *p;
    u_char       segment[NGX_AUTOCERT_DOMAIN_SEG_MAX + 1];
    u_char       name_buf[NGX_AUTOCERT_PQ_NAME_MAX];
    u_char       stage_buf[NGX_AUTOCERT_PQ_STAGE_MAX];
    const char  *name, *staging;
    size_t       len;
    int          bfd, pfd, dfd;
    ngx_int_t    live, stage, rc;
    ngx_str_t    identity;

    if (variant > NGX_AUTOCERT_ORDER_ALT_MAX
        || validation == NULL || !validation->recordable
        || order->cert_key == NULL || validation->chain.len == 0
        || order->store_path.len == 0
        || ngx_autocert_order_domain_safe(&order->domain) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (order->pqc_strict && !order->pqc_proven) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: PQ certificate for \"%V\" not stored: its "
                      "post-quantum validation is not proven", &order->domain);
        return NGX_ERROR;
    }

    /* The CA can issue new URLs on every order. The accepted Link position
     * bounds retained snapshots without relying on prior file contents. */
    identity.data = name_buf;
    identity.len = ngx_autocert_order_pq_names(variant, name_buf, stage_buf);
    name = (const char *) identity.data;
    staging = (const char *) stage_buf;

    len = ngx_autocert_fs_segment(segment, sizeof(segment) - 1, &order->domain);
    if (len == 0) {
        return NGX_ERROR;
    }
    segment[len] = '\0';

    base = ngx_pnalloc(order->pool, order->store_path.len + 1);
    if (base == NULL) {
        return NGX_ERROR;
    }
    p = ngx_cpymem(base, order->store_path.data, order->store_path.len);
    *p = '\0';

    bfd = ngx_autocert_open_dir_path((char *) base, 0, 0);
    if (bfd == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open PQ store directory failed");
        return NGX_ERROR;
    }

    pfd = -1;
    dfd = -1;
    rc = NGX_ERROR;

    if (ngx_autocert_check_owner_mode(bfd, order->log, "store directory", 0)
        != NGX_OK)
    {
        goto done;
    }

    pfd = ngx_autocert_order_pq_dir(order, bfd, NGX_AUTOCERT_PQ_DIR);
    if (pfd == -1) {
        goto done;
    }

    dfd = ngx_autocert_order_pq_dir(order, pfd, (char *) segment);
    if (dfd == -1) {
        goto done;
    }

#if !(NGX_WIN32)
    if (ngx_autocert_order_pq_recover_links(order, dfd, variant) != NGX_OK) {
        goto done;
    }
#endif

    live = ngx_autocert_order_pq_file(order, dfd, name);
    stage = ngx_autocert_order_pq_file(order, dfd, staging);
    if (live == NGX_ERROR || stage == NGX_ERROR) {
        goto done;
    }

    if (stage == NGX_OK
        && ngx_autocert_unlinkat(dfd, staging, 0) == -1)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: remove stale PQ staging file failed");
        goto done;
    }

    ngx_autocert_order_pq_drop_stages(order, dfd, variant);

    /* Even an existing directory may be left over from an interrupted
     * first publish. Make its parent entry durable before publishing. */
    if (ngx_autocert_order_fsync_dirfd(order, bfd, (char *) base) != NGX_OK
        || ngx_autocert_order_fsync_dirfd(order, pfd, NGX_AUTOCERT_PQ_DIR)
           != NGX_OK)
    {
        goto done;
    }

    if (ngx_autocert_order_pq_write_stage(order, dfd, staging, &identity,
                                          validation)
        != NGX_OK)
    {
        goto done;
    }

    rc = ngx_autocert_order_pq_commit(order, dfd, staging, name, live);
    if (rc == NGX_ERROR) {
        goto done;
    }

    if (ngx_autocert_order_fsync_dirfd(order, dfd, (char *) segment)
        != NGX_OK)
    {
        rc = NGX_DECLINED; /* installed, but crash durability is unconfirmed */
    }

done:

    if (dfd != -1) {
        (void) ngx_autocert_close(dfd);
    }
    if (pfd != -1) {
        (void) ngx_autocert_close(pfd);
    }
    (void) ngx_autocert_close(bfd);
    return rc;
}


static const char *
ngx_autocert_order_provenance_name(ngx_uint_t key_type)
{
    return ngx_autocert_keytype_is_rsa(key_type) ? NGX_AUTOCERT_ARI_META_RSA
                                                : NGX_AUTOCERT_ARI_META_EC;
}


/* An optional record ties the exact published bytes to the ACME directory,
 * account URL, identifier and key family. URL and DNS/IP fields are NUL-free
 * by validation; their terminating separators make the tuple unambiguous. */
static ngx_int_t
ngx_autocert_order_provenance(ngx_autocert_order_t *order,
    const ngx_str_t *chain, u_char digest[SHA256_DIGEST_LENGTH])
{
    static const u_char  version[] = "autocert ARI 1";
    const ngx_str_t     *fields[] = {
        &order->directory_url, &order->account->kid, &order->domain
    };
    EVP_MD_CTX          *md;
    const char          *family;
    ngx_uint_t           i;
    ngx_int_t            rc = NGX_ERROR;

    family = ngx_autocert_order_provenance_name(order->key_type);
    md = EVP_MD_CTX_new();
    if (md == NULL) {
        return NGX_ERROR;
    }

    if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1
        || EVP_DigestUpdate(md, version, sizeof(version)) != 1
        || EVP_DigestUpdate(md, family, ngx_strlen(family) + 1) != 1)
    {
        goto done;
    }
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (EVP_DigestUpdate(md, fields[i]->data, fields[i]->len) != 1
            || EVP_DigestUpdate(md, "", 1) != 1)
        {
            goto done;
        }
    }
    if (EVP_DigestUpdate(md, chain->data, chain->len) == 1
        && EVP_DigestFinal_ex(md, digest, NULL) == 1)
    {
        rc = NGX_OK;
    }

done:

    EVP_MD_CTX_free(md);
    return rc;
}


/* Per-keytype PEM leaf names. priv/chain always; leaf/rest are certbot-only. */
static void
ngx_autocert_keytype_pem_names(ngx_uint_t kt, const char **priv,
    const char **chain, const char **leaf, const char **rest)
{
    if (ngx_autocert_keytype_is_rsa(kt)) {
        *priv  = "privkey.rsa.pem";
        *chain = "fullchain.rsa.pem";
        *leaf  = "cert.rsa.pem";
        *rest  = "chain.rsa.pem";
    } else {
        *priv  = "privkey.pem";
        *chain = "fullchain.pem";
        *leaf  = "cert.pem";
        *rest  = "chain.pem";
    }
}


/* Read provenance and chain under one pinned per-name directory. A missing,
 * inaccessible or stale record makes this a normal newOrder. */
static void
ngx_autocert_order_load_replaces(ngx_autocert_order_t *order,
    ngx_pool_t *scratch)
{
    int                  dfd, fd;
    u_char              *p;
    const char          *priv, *fullchain, *leaf_name, *rest;
    ngx_autocert_stat_t  st;
    ngx_str_t            chain, id;
    BIO                 *bio;
    X509                *leaf;
    size_t               n;
    u_char               seg[NGX_AUTOCERT_DOMAIN_SEG_MAX], path[NGX_MAX_PATH];
    u_char               recorded[SHA256_DIGEST_LENGTH];
    u_char               digest[SHA256_DIGEST_LENGTH];
    u_char               id_buf[NGX_AUTOCERT_ARI_CERTID_MAX];

    n = ngx_autocert_fs_segment(seg, sizeof(seg), &order->domain);
    if (n == 0 || order->store_path.len == 0
        || order->store_path.len + sizeof("/live/") + n > sizeof(path))
    {
        return;
    }
    p = ngx_cpymem(path, order->store_path.data, order->store_path.len);
    if (order->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT) {
        p = ngx_cpymem(p, "/live", sizeof("/live") - 1);
    }
    *p++ = '/';
    p = ngx_cpymem(p, seg, n);
    *p = '\0';

    dfd = ngx_autocert_open_dir_path((const char *) path, 0, 0);
    if (dfd == -1) {
        return;
    }

    fd = ngx_autocert_openat(dfd,
             ngx_autocert_order_provenance_name(order->key_type),
             O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        (void) ngx_autocert_close(dfd);
        return;
    }
    if (ngx_autocert_fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)
        || (st.st_mode & (S_IRWXG | S_IRWXO)) != 0
        || st.st_size != sizeof(recorded)
        || ngx_autocert_owner_check(fd, &st, order->log) != NGX_OK
        || ngx_autocert_read(fd, recorded, sizeof(recorded))
           != sizeof(recorded))
    {
        (void) ngx_autocert_close(fd);
        (void) ngx_autocert_close(dfd);
        return;
    }
    (void) ngx_autocert_close(fd);

    ngx_autocert_keytype_pem_names(order->key_type, &priv, &fullchain,
                                   &leaf_name, &rest);
    fd = ngx_autocert_openat(dfd, fullchain,
                             O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    (void) ngx_autocert_close(dfd);
    if (fd == -1) {
        return;
    }
    if (ngx_autocert_fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)
        || ngx_http_autocert_read_pem(scratch, fd, st.st_size, &chain)
           != NGX_OK)
    {
        (void) ngx_autocert_close(fd);
        return;
    }
    (void) ngx_autocert_close(fd);

    if (ngx_autocert_order_provenance(order, &chain, digest) != NGX_OK
        || ngx_memcmp(recorded, digest, sizeof(digest)) != 0)
    {
        return;
    }

    /* The exact chain passed the ordinary issuance validation before store. */
    bio = BIO_new_mem_buf(chain.data, (int) chain.len);
    if (bio == NULL) {
        return;
    }
    leaf = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                             NULL);
    BIO_free(bio);
    if (leaf == NULL) {
        ERR_clear_error();
        return;
    }

    id.data = id_buf;
    id.len = sizeof(id_buf);
    if (ngx_http_autocert_leaf_certid(leaf, &id) == NGX_OK) {
        order->replaces.data = ngx_pstrdup(order->pool, &id);
        if (order->replaces.data != NULL) {
            order->replaces.len = id.len;
        }
    }
    X509_free(leaf);
}


/*
 * Open the container directory `cdir` and return its fd, or -1.
 *
 * Pin the container inode. O_NOFOLLOW rejects a planted symlink at the
 * final component; O_DIRECTORY rejects a non-directory. Every later
 * store mutation is *at()-relative to this fd.
 *
 * certbot: <store_path>/live is created (0755) and pinned via
 * mkdirat/openat relative to a freshly-pinned <store_path> fd — never
 * path-based, so a swapped <store_path> component cannot redirect the live/
 * creation either.
 */
static int
ngx_autocert_order_open_container(ngx_autocert_order_t *order, u_char *cdir,
    ngx_uint_t certbot)
{
    int         bfd, cfd;
    u_char     *base, *p;
    ngx_err_t   err;

    if (!certbot) {
        cfd = ngx_autocert_open_dir_path((char *) cdir, 0, 0);
        if (cfd == -1) {
            ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                          "autocert: open store dir \"%s\" failed", cdir);
        }
        return cfd;
    }

    /* NUL-terminated <store_path> (store_path.data may not be). */
    base = ngx_pnalloc(order->pool, order->store_path.len + 1);
    if (base == NULL) {
        return -1;
    }
    p = ngx_cpymem(base, order->store_path.data, order->store_path.len);
    *p = '\0';

    bfd = ngx_autocert_open_dir_path((char *) base, 0, 0);
    if (bfd == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open store dir \"%V\" failed",
                      &order->store_path);
        return -1;
    }
    if ( ngx_autocert_mkdirat( bfd, "live", 0755 ) == -1 &&
         ngx_errno != NGX_EEXIST ) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: mkdir(\"%s\") failed", cdir);
        (void) ngx_autocert_close(bfd);
        return -1;
    }
    cfd = ngx_autocert_openat(bfd, "live",
                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    err = (cfd == -1) ? ngx_errno : 0;
    (void) ngx_autocert_close(bfd);
    if (cfd == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, err,
                      "autocert: open store dir \"%s\" failed", cdir);
    }
    return cfd;
}


/* Make an empty staging dir in the container and return its fd, or -1. */
static int
ngx_autocert_order_make_staging(ngx_autocert_order_t *order, int cfd,
    u_char *staging, u_char *dir, u_char *cdir)
{
    int                  sfd;
    ngx_autocert_stat_t  st;

    /*
     * A leftover staging dir can hold the old pair of a swap that never reached
     * the disk, because of a crash or a failed flush. Flush before clearing it,
     * and leave both dirs alone when that fails.
     */
    if ((ngx_autocert_fstatat(cfd, (char *) staging, &st, AT_SYMLINK_NOFOLLOW)
         == 0 || ngx_errno != NGX_ENOENT)
        && ngx_autocert_order_fsync_dirfd(order, cfd, (char *) cdir) != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: cannot flush the last update of \"%s\"; "
                      "keeping its old files in \"%s\" and deferring renewal",
                      dir, staging);
        return -1;
    }

    /* Clear any staging dir a previous crash left behind, then create a fresh
     * one we own (0700) relative to the pinned container. */
    ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                     (char *) dir);

    if (ngx_autocert_mkdirat(cfd, (char *) staging, 0700) == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: mkdir(\"%s\") failed", staging);
        return -1;
    }

    /* Re-open the staging dir we just made, NOFOLLOW, and verify it is a real
     * directory (defeats a swap of "<seg>.tmp" between mkdirat and this open).
     * All PEM writes go *at()-relative to this staging fd. */
    sfd = ngx_autocert_openat(cfd, (char *) staging,
                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open staging \"%s\" failed", staging);
        ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                         (char *) dir);
        return -1;
    }
    if (ngx_autocert_fstat(sfd, &st) == -1 || !S_ISDIR(st.st_mode)) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: staging \"%s\" is not a directory", staging);
        (void) ngx_autocert_close(sfd);
        ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                         (char *) dir);
        return -1;
    }

    return sfd;
}


/* Fill the staging dir with the live files to keep and the issued pair. */
static ngx_int_t
ngx_autocert_order_fill_staging(ngx_autocert_order_t *order, int cfd, int sfd,
    u_char *dir, ngx_uint_t *left_out)
{
    ngx_str_t    leaf, rest, provenance;
    u_char       digest[SHA256_DIGEST_LENGTH];
    const char  *metadata;
    const char  *priv_name, *chain_name, *leaf_name, *rest_name;

    /*
     * Dual-cert: seed staging from the live dir (hardlink) so the OTHER
     * keytype's files survive the whole-<seg> atomic swap below. Must run
     * BEFORE we write this keytype's pair so our writes overwrite the seeded
     * (stale) copy of our own files; the other keytype's files pass through.
     */
    if (ngx_autocert_order_seed_staging_at(order, cfd, (char *) dir, sfd,
                                           order->key_type, left_out)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    ngx_autocert_keytype_pem_names(order->key_type, &priv_name, &chain_name,
                                   &leaf_name, &rest_name);

    /* Write + fsync both PEMs into the staging dir (openat O_NOFOLLOW leaves).
     */
    if (ngx_autocert_order_write_tmp_at(order, sfd, priv_name,
                                        &order->cert_key_pem, 0600) != NGX_OK)
    {
        return NGX_ERROR;
    }
    if (ngx_autocert_order_write_tmp_at(order, sfd, chain_name,
                                        &order->cert_chain, 0644) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /*
     * certbot layout also ships cert.pem (the leaf alone) and chain.pem (the
     * intermediates alone) beside privkey.pem + fullchain.pem. Split the
     * downloaded fullchain at the end of the first certificate. (We only SERVE
     * fullchain+privkey; this is purely for certbot-tool compatibility.)
     */
    if (order->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT) {
        if (ngx_autocert_order_split_chain(&order->cert_chain, &leaf, &rest)
            != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, order->log, 0,
                          "autocert: cannot split fullchain for \"%V\"",
                          &order->domain);
            return NGX_ERROR;
        }

        if (ngx_autocert_order_write_tmp_at(order, sfd, leaf_name, &leaf,
                                            0644) != NGX_OK
            || ngx_autocert_order_write_tmp_at(order, sfd, rest_name, &rest,
                                               0644) != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    /* An imported certificate may be of another account: a CA may refuse an
     * order that names it as the predecessor. */
    if (!order->imported
        && order->account != NULL && order->account->renewal_info_url.len != 0
        && ngx_autocert_order_provenance(order, &order->cert_chain, digest)
           == NGX_OK)
    {
        metadata = ngx_autocert_order_provenance_name(order->key_type);
        provenance.data = digest;
        provenance.len = sizeof(digest);
        if (ngx_autocert_order_write_tmp_at(order, sfd, metadata, &provenance,
                                            0600) != NGX_OK)
        {
            (void) ngx_autocert_unlinkat(sfd, metadata, 0);
        }
    }

    return NGX_OK;
}


/* Move the staging dir into place when there is no live dir yet. */
static ngx_int_t
ngx_autocert_order_commit_first(ngx_autocert_order_t *order, int cfd,
    u_char *staging, u_char *dir, u_char *cdir)
{
    ngx_int_t  rc;

    /* First issuance: no live dir -> move staging into place atomically,
     * never replacing an existing entry that raced in (RENAME_NOREPLACE).
     * We do NOT fall back to a plain renameat() when the flag is
     * unsupported: without RENAME_NOREPLACE a destination that raced in
     * after the fstatat would be clobbered. On an old kernel/fs (renameat2
     * is Linux 3.15+) we defer and let renewal retry, same as the
     * RENAME_EXCHANGE-unsupported renewal path. A system without renameat2()
     * checks and renames under the store lock instead; there rename(2) could
     * replace at most an empty directory. */
    rc = ngx_autocert_rename_noreplace(cfd, (char *) staging, cfd,
                                       (char *) dir);
    if (rc == NGX_DECLINED) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: RENAME_NOREPLACE unsupported; cannot "
                      "atomically commit \"%s\" without risking a clobber; "
                      "deferring", dir);
        ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                         (char *) dir);
        return NGX_ERROR;
    }
    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: rename(\"%s\" -> \"%s\") failed",
                      staging, dir);
        ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                         (char *) dir);
        return NGX_ERROR;
    }
    /* The pair is live from here on, so a failed flush is not a failed
     * order. */
    if (ngx_autocert_order_fsync_dirfd(order, cfd, (char *) cdir)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: \"%s\" is published but not flushed to "
                      "disk", dir);
    }

    return NGX_OK;
}


/*
 * Commit the issued pair into the store. TOCTOU-hardened: a single container
 * directory fd (cfd) is pinned with O_DIRECTORY|O_NOFOLLOW and every mutation
 * (mkdirat / openat / renameat2 / fstatat / unlinkat) is performed relative to
 * it on single-component leaf names. Because the kernel resolves each leaf
 * against the already-opened container inode rather than re-walking the path,
 * an attacker who swaps a path component between two operations cannot redirect
 * a write outside the store. The container is <store_path> (secure layout) or
 * <store_path>/live (certbot layout); both are opened NOFOLLOW so the container
 * itself can never be a planted symlink.
 */
static ngx_int_t
ngx_autocert_order_store(ngx_autocert_order_t *order)
{
    u_char               *cdir, *p;
    u_char                dir[NGX_AUTOCERT_DOMAIN_SEG_MAX + 1];
    u_char                staging[NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp")];
    int                   cfd, sfd;
    size_t                content_len;
    ngx_autocert_stat_t   st;
    ngx_int_t             rc, swap;
    ngx_uint_t            certbot, left_out, flushed;
    ngx_str_t             seg;
    u_char                seg_buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];

    if (order->store_path.len == 0) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: no store path configured");
        return NGX_ERROR;
    }

    if (ngx_autocert_order_domain_safe(&order->domain) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: refusing unsafe domain \"%V\" as a path",
                      &order->domain);
        return NGX_ERROR;
    }

    /*
     * D4: the on-disk segment maps a wildcard "*.rest" to "_wildcard_.rest"
     * (the literal '*' is not a legal path segment). Non-wildcard names map to
     * themselves. The serve path + driver freshness check use the same mapping
     * (ngx_autocert_fs_segment), so all three agree on the directory.
     */
    seg.data = seg_buf;
    seg.len = ngx_autocert_fs_segment(seg_buf, sizeof(seg_buf), &order->domain);
    if (seg.len == 0) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: store segment too long for \"%V\"",
                      &order->domain);
        return NGX_ERROR;
    }

    /*
     * Container dir path. secure: <store_path>. certbot: <store_path>/live —
     * the per-domain live dirs sit flat under live/ (no archive/ + symlinks).
     * Either way the leaf is <seg> and the staging sibling is "<seg>.tmp".
     */
    certbot = (order->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT);

    content_len = order->store_path.len + (certbot ? sizeof("/live") - 1 : 0);
    cdir = ngx_pnalloc(order->pool, content_len + 1);
    if (cdir == NULL) {
        return NGX_ERROR;
    }
    p = ngx_cpymem(cdir, order->store_path.data, order->store_path.len);
    if (certbot) {
        p = ngx_cpymem(p, "/live", sizeof("/live") - 1);
    }
    *p = '\0';

    cfd = ngx_autocert_order_open_container(order, cdir, certbot);
    if (cfd == -1) {
        return NGX_ERROR;
    }

    /* A long legacy wildcard live name uses a short hashed staging sibling. */
    if (ngx_autocert_fs_staging_segment(staging, sizeof(staging),
                                        &order->domain) == 0)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: store segment too long for \"%V\"",
                      &order->domain);
        (void) ngx_autocert_close(cfd);
        return NGX_ERROR;
    }
    ngx_memcpy(dir, seg.data, seg.len);
    dir[seg.len] = '\0';

#if (NGX_AUTOCERT_NO_RENAMEAT2)
    if (ngx_autocert_order_recover_at(order, cfd, staging, (char *) dir,
                                      (char *) cdir) == NGX_ERROR)
    {
        (void) ngx_autocert_close(cfd);
        return NGX_ERROR;
    }
#endif

    sfd = ngx_autocert_order_make_staging(order, cfd, staging, dir, cdir);
    if (sfd == -1) {
        (void) ngx_autocert_close(cfd);
        return NGX_ERROR;
    }

    /* fsync the staging dir so its new entries are durable before the swap. */
    if (ngx_autocert_order_fill_staging(order, cfd, sfd, dir, &left_out)
        != NGX_OK
        || ngx_autocert_order_fsync_dirfd(order, sfd, (char *) staging)
           != NGX_OK)
    {
        (void) ngx_autocert_close(sfd);
        ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                         (char *) dir);
        (void) ngx_autocert_close(cfd);
        return NGX_ERROR;
    }
    (void) ngx_autocert_close(sfd);

    /* Commit, relative to the pinned container. fstatat NOFOLLOW so a planted
     * symlink at "<seg>" is detected, not followed. */
    if ( ngx_autocert_fstatat( cfd, (char *) dir, &st, AT_SYMLINK_NOFOLLOW ) ==
         -1 ) {

        if (ngx_errno != NGX_ENOENT) {
            ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                          "autocert: lstat(\"%s\") failed", dir);
            ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                             (char *) dir);
            (void) ngx_autocert_close(cfd);
            return NGX_ERROR;
        }

        rc = ngx_autocert_order_commit_first(order, cfd, staging, dir, cdir);
        (void) ngx_autocert_close(cfd);
        return rc;
    }

    /* Live path exists: it must be a real directory, not a file/symlink an
     * attacker planted to redirect writes. */
    if (!S_ISDIR(st.st_mode)) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: store path \"%s\" is not a directory", dir);
        ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                         (char *) dir);
        (void) ngx_autocert_close(cfd);
        return NGX_ERROR;
    }

#if (NGX_WIN32)
    left_out = 0;   /* no whole-dir swap: the live files stay in place */
#else
    if (left_out
        && ngx_autocert_order_set_aside_at(order, cfd, staging) != NGX_OK)
    {
        ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                         (char *) dir);
        (void) ngx_autocert_close(cfd);
        return NGX_ERROR;
    }
#endif

#if (NGX_AUTOCERT_NO_RENAMEAT2)
    swap = ngx_autocert_order_swap_by_rename(order, cfd, staging, (char *) dir,
                                             (char *) cdir);
#else
    swap = ngx_autocert_order_swap_dirs_at(order, cfd, (char *) staging,
                                           (char *) dir);
#endif

    if (swap == NGX_OK) {
        /* POSIX: staging now holds the OLD pair. win32: the per-file publish
         * left staging holding spent copies. Either way the known files are
         * garbage now, except those left out of the new dir; unknown files go
         * back to the live dir.
         *
         * Flush the swap first: a crash could otherwise keep the deletions
         * but not the swap, and leave the live name on the emptied old dir.
         * When the flush fails the new pair is live all the same, so the order
         * succeeds, but the old pair stays until a later store can flush. */
        flushed = (ngx_autocert_order_fsync_dirfd(order, cfd, (char *) cdir)
                   == NGX_OK);

        if (left_out || !flushed) {
            ngx_autocert_order_keep_old_at(order, cfd, (char *) staging,
                                           (char *) dir, flushed);
        } else {
            ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                             (char *) dir);
        }
        (void) ngx_autocert_close(cfd);
        return NGX_OK;
    }

    /*
     * NGX_ABORT (win32 partial publish) means some files already landed in
     * the live dir and the rest are still in staging. Keep staging so the
     * retry can finish; every other outcome leaves it disposable.
     */
    if (swap != NGX_ABORT) {
        ngx_autocert_order_rm_staging_at(order, cfd, (char *) staging,
                                         (char *) dir);
    }
    (void) ngx_autocert_close(cfd);

    if (swap == NGX_ERROR || swap == NGX_ABORT) {
        return NGX_ERROR;
    }

    /*
     * swap == NGX_DECLINED (POSIX only — the win32 arm never returns it).
     *
     * This filesystem has no RENAME_EXCHANGE, so the live pair cannot be
     * replaced in one atomic step. We defer rather than fall back to a
     * sequential two-file rename: the live cert is left untouched and renewal
     * retries under backoff. First issuance is unaffected -- it has no live
     * dir and commits with a single atomic rename above. This only blocks
     * renewal on exotic stores (network / fuse / overlay fs); a local cert
     * store always supports RENAME_EXCHANGE.
     *
     * Deferring is right here because POSIX HAS an atomic whole-dir swap to
     * fall back on later; win32 has no such swap at all (NTFS cannot rename
     * over an existing directory), so it cannot defer without failing every
     * renewal forever -- it publishes file by file instead, below.
     *
     * The crash window that argument gives up on win32 is bounded and
     * self-healing: a crash between the two renames leaves a mismatched but
     * PRESENT key/chain pair (never a missing one — staging is fully written
     * and fsync'd first), and the driver treats an unreadable or corrupt
     * stored cert as due for reissue, so the next sweep re-issues and
     * re-publishes instead of wedging on it.
     */
    ngx_log_error(NGX_LOG_ERR, order->log, 0,
                  "autocert: cannot atomically replace \"%s\" (filesystem "
                  "lacks RENAME_EXCHANGE); keeping the existing cert and "
                  "deferring renewal", dir);
    return NGX_ERROR;
}


ngx_int_t
ngx_autocert_order_import(ngx_autocert_order_t *order, ngx_str_t *key,
    ngx_str_t *chain)
{
    BIO         *bio = NULL;
    EVP_PKEY    *pkey = NULL;
    ngx_int_t    rc = NGX_ERROR;
    ngx_uint_t   own_pool;

    own_pool = (order->pool == NULL);
    ngx_str_null(&order->cert_key_pem);
    ngx_str_null(&order->cert_chain);

    if (own_pool) {
        order->pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, order->log);
        if (order->pool == NULL) {
            goto done;
        }
    }

    if (ngx_autocert_order_dup(order, &order->cert_key_pem, key) != NGX_OK
        || ngx_autocert_order_dup(order, &order->cert_chain, chain) != NGX_OK)
    {
        goto done;
    }

    bio = BIO_new_mem_buf(order->cert_key_pem.data,
                          (int) order->cert_key_pem.len);
    if (bio == NULL) {
        goto done;
    }

    rc = NGX_DECLINED;

    pkey = PEM_read_bio_PrivateKey(bio, NULL,
                                   ngx_http_autocert_no_passphrase_cb, NULL);
    if (pkey == NULL || order->pqc
        || !EVP_PKEY_is_a(pkey, ngx_autocert_keytype_is_rsa(order->key_type)
                                ? "RSA" : "EC"))
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: imported key for \"%V\" is not a key of this "
                      "certificate slot", &order->domain);
        goto done;
    }

    if (ngx_autocert_order_validate_cert(order, &order->cert_chain,
                                         &order->cert_url, NULL)
        != NGX_OK)
    {
        goto done;
    }

    if (order->on_store != NULL) {
        order->cert_key = pkey;                 /* borrowed */
        rc = order->on_store(order);
        order->cert_key = NULL;

        if (rc != NGX_OK) {
            goto done;
        }
    }

    /* Only for this call: the order can still be started afterwards. */
    order->imported = 1;
    rc = ngx_autocert_order_store(order) == NGX_OK ? NGX_OK : NGX_ERROR;
    order->imported = 0;

done:
    ERR_clear_error();
    EVP_PKEY_free(pkey);
    BIO_free(bio);

    ngx_http_autocert_cleanse(&order->cert_key_pem);
    ngx_http_autocert_cleanse(key);

    if (own_pool && order->pool != NULL) {
        ngx_destroy_pool(order->pool);
        order->pool = NULL;
        ngx_str_null(&order->cert_key_pem);
        ngx_str_null(&order->cert_chain);
    }

    return rc;
}


/*
 * fsync an open directory fd so a preceding rename/create in it is durable.
 * Does not close the fd (caller owns it). A failure before the commit rename
 * aborts the store. After it the new pair is already live: the order succeeds,
 * the log says that it is not flushed, and the old pair is not deleted.
 *
 * EINTR is retried in a bounded loop: a signal interrupting fsync(2) is not
 * a real failure, just an interruption, and POSIX.1-2001 leaves it
 * unspecified whether the fsync was still performed, so retrying is the
 * only way to know the directory entry is actually durable. The loop is
 * bounded so a signal storm cannot hang a renewal; a genuine I/O error
 * (e.g. EIO) still returns NGX_ERROR on the first non-EINTR failure.
 */
static ngx_int_t
ngx_autocert_order_fsync_dirfd(ngx_autocert_order_t *order, int fd,
    const char *label)
{
    int  tries;

    for (tries = 0; tries < 8; tries++) {
        if (ngx_autocert_fsync_dir(fd) != -1) {
            return NGX_OK;
        }
        if (!ngx_autocert_err_is_intr(ngx_errno)) {
            break;
        }
    }

    ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                  "autocert: fsync(\"%s\") failed", label);
    return NGX_ERROR;
}


/* A name the store itself writes into a <seg> dir. */
static ngx_uint_t
ngx_autocert_order_known_file(const char *name)
{
    ngx_uint_t  i;

    for (i = 0; ngx_autocert_store_files[i] != NULL; i++) {
        if (ngx_strcmp(name, ngx_autocert_store_files[i]) == 0) {
            return 1;
        }
    }

    return ngx_strcmp(name, NGX_AUTOCERT_RUNTIME_MARKER) == 0;
}


/*
 * Move entries the store does not know (a README, a subdirectory, a symlink)
 * from staging <leaf> back into the live <dir>, where they were before the
 * swap. Each move is one rename that never replaces a live entry and never
 * follows a symlink. Known names stay behind: moving one could mix key and
 * chain of two generations in the live dir.
 *
 * Returns NGX_OK when every entry was tried (some may still be in staging) and
 * NGX_ERROR when staging or live could not be read; staging must then stay as
 * it is, so that the next store can try again.
 */
static ngx_int_t
ngx_autocert_order_restore_unknown_at(ngx_autocert_order_t *order, int cfd,
    const char *leaf, const char *dir)
{
    int                     fd, lfd;
    ngx_err_t               err;
    ngx_uint_t              moved;
    ngx_autocert_dir_t     *dh;
    ngx_autocert_dirent_t  *de;

    lfd = ngx_autocert_openat(cfd, dir,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (lfd == -1) {
        if (ngx_errno == NGX_ENOENT || ngx_errno == NGX_ENOTDIR) {
            return NGX_OK;              /* no live dir to move them to */
        }
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open \"%s\" failed", dir);
        return NGX_ERROR;
    }

    fd = ngx_autocert_openat(cfd, leaf,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    dh = (fd == -1) ? NULL : ngx_autocert_fdopendir(fd);
    if (dh == NULL) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: read staging \"%s\" failed", leaf);
        if (fd != -1) {
            (void) ngx_autocert_close(fd);
        }
        (void) ngx_autocert_close(lfd);
        return NGX_ERROR;
    }

    moved = 0;

    while ((de = ngx_autocert_readdir(dh)) != NULL) {
        if (ngx_strcmp(de->d_name, ".") == 0
            || ngx_strcmp(de->d_name, "..") == 0
            || ngx_autocert_order_known_file(de->d_name))
        {
            continue;
        }

        if (ngx_autocert_rename_noreplace(fd, de->d_name, lfd, de->d_name)
            == NGX_OK)
        {
            moved = 1;
            continue;
        }

        ngx_log_error(NGX_LOG_WARN, order->log, ngx_errno,
                      "autocert: cannot move \"%s\" from \"%s\" back to \"%s\"",
                      de->d_name, leaf, dir);
    }

    err = ngx_autocert_readdir_err(dh);

    if (moved) {
        /* Logs its own failure; the entries are in the live dir either way. */
        (void) ngx_autocert_order_fsync_dirfd(order, lfd, dir);
    }

    (void) ngx_autocert_closedir(dh);   /* closes fd */
    (void) ngx_autocert_close(lfd);

    if (err != 0) {
        ngx_log_error(NGX_LOG_ERR, order->log, err,
                      "autocert: read staging \"%s\" failed", leaf);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Rename staging <leaf> to the first free "<seg>.~N~" and return that name in
 * <aside>, which has room for the longest staging name. On NGX_ERROR ngx_errno
 * is NGX_EEXIST when all names are taken.
 */
static ngx_int_t
ngx_autocert_order_rename_aside_at(int cfd, const char *leaf, u_char *aside)
{
    size_t      len;
    ngx_uint_t  n;

    len = ngx_strlen(leaf) - (sizeof(".tmp") - 1);

    for (n = 1; n <= NGX_AUTOCERT_STORE_ASIDE_MAX; n++) {
        (void) ngx_snprintf(aside, NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp"),
                            "%*s.~%ui~%Z", len, leaf, n);

        if (ngx_autocert_rename_noreplace(cfd, leaf, cfd, (char *) aside)
            == NGX_OK)
        {
            return NGX_OK;
        }

        if (ngx_errno != NGX_EEXIST) {
            break;
        }
    }

    return NGX_ERROR;
}


/*
 * Rename a staging dir that cannot be emptied to "<seg>.~N~", so it no longer
 * blocks the mkdirat of the next store. The suffix is as long as ".tmp", so the
 * name always fits, and '~' cannot occur in a domain. At most
 * NGX_AUTOCERT_STORE_ASIDE_MAX of these exist per certificate. When all are
 * taken the staging dir stays, and stores fail until an operator cleans up:
 * nothing here may delete a file the store did not write.
 */
static void
ngx_autocert_order_keep_staging_at(ngx_autocert_order_t *order, int cfd,
    const char *leaf, ngx_err_t err)
{
    u_char  aside[NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp")];
    size_t  len;

    if (ngx_autocert_order_rename_aside_at(cfd, leaf, aside) == NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, order->log, err,
                      "autocert: remove staging \"%s\" failed; kept "
                      "with its remaining files as \"%s\"", leaf, aside);
        return;
    }

    if (ngx_errno != NGX_EEXIST) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: remove staging \"%s\" failed and it could "
                      "not be renamed to keep its files", leaf);
        return;
    }

    len = ngx_strlen(leaf) - (sizeof(".tmp") - 1);

    ngx_log_error(NGX_LOG_ERR, order->log, err,
                  "autocert: remove staging \"%s\" failed and it cannot be "
                  "moved aside; certificate updates fail until it and old "
                  "\"%*s.~N~\" directories are cleaned up", leaf, len, leaf);
}


/*
 * Removal of the staging dir <leaf> and its known files, all relative to the
 * pinned container dir fd. The staging dir is opened O_NOFOLLOW via openat so a
 * planted symlink at "<leaf>" is never followed: children are unlinked relative
 * to the verified directory fd, and if the entry is itself a symlink /
 * non-directory it is unlinkat'd as a plain entry so the caller's mkdirat can
 * proceed.
 *
 * Unknown entries are never deleted. The swap carried them here with the old
 * live dir, so they go back to the live <dir>; what cannot go back is kept
 * together with the staging dir under another name.
 */
static void
ngx_autocert_order_rm_staging_at(ngx_autocert_order_t *order, int cfd,
    const char *leaf, const char *dir)
{
    int        fd, i;
    ngx_err_t  err;

    fd = ngx_autocert_openat( cfd, leaf,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC );
    if (fd == -1) {
        err = ngx_errno;
        if (err == NGX_ENOENT) {
            return;                     /* nothing there */
        }
        /* symlink (ELOOP), a file (ENOTDIR), etc. — remove the entry itself,
         * relative to the pinned dir, without following it. */
        if (ngx_autocert_unlinkat(cfd, leaf, 0) == -1) {
            /* A directory that did not open: the open error is the cause. */
            if (ngx_errno != NGX_EISDIR) {
                err = ngx_errno;
            }
            ngx_log_error(NGX_LOG_ERR, order->log, err,
                          "autocert: remove staging \"%s\" failed", leaf);
        }
        return;
    }

    /* Remove every file either layout / either keytype can leave here: secure
     * has privkey + fullchain; certbot adds cert + chain; RSA adds .rsa.
     * variants of all four. unlinkat on an absent name is a harmless ENOENT, so
     * always try them all. */
    for (i = 0; ngx_autocert_store_files[i] != NULL; i++) {
        (void) ngx_autocert_unlinkat(fd, ngx_autocert_store_files[i], 0);
    }
    /* After a whole-dir swap, staging also holds the old runtime marker.
     * Remove it here only: seeding it would publish a marker before the
     * success callback and hardlink it to the live marker. */
    (void) ngx_autocert_unlinkat(fd, NGX_AUTOCERT_RUNTIME_MARKER, 0);
    (void) ngx_autocert_close(fd);

    if (ngx_autocert_unlinkat(cfd, leaf, AT_REMOVEDIR) == 0) {
        return;
    }

    if (ngx_autocert_order_restore_unknown_at(order, cfd, leaf, dir)
        != NGX_OK)
    {
        return;
    }

    if (ngx_autocert_unlinkat(cfd, leaf, AT_REMOVEDIR) == -1) {
        ngx_autocert_order_keep_staging_at(order, cfd, leaf, ngx_errno);
    }
}


#if !(NGX_WIN32)
/*
 * Give the complete staging dir its "<seg>.~N~" name before the swap, for a
 * store that leaves files of the other keytype out. The swap then puts the old
 * live dir under that name in the same atomic step, so at no moment does a
 * crash leave the only copy of those files under the staging name, which the
 * next store empties. <staging> is updated to the new name.
 */
static ngx_int_t
ngx_autocert_order_set_aside_at(ngx_autocert_order_t *order, int cfd,
    u_char *staging)
{
    u_char  aside[NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp")];

    if (ngx_autocert_order_rename_aside_at(cfd, (char *) staging, aside)
        != NGX_OK)
    {
        if (ngx_errno != NGX_EEXIST) {
            ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                          "autocert: staging dir could not be renamed to "
                          "keep the old files of \"%V\"", &order->domain);
            return NGX_ERROR;
        }

        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: no name to keep the old files of \"%V\" "
                      "under; certificate updates fail until its old "
                      "\".~N~\" directories are cleaned up", &order->domain);
        return NGX_ERROR;
    }

    ngx_memcpy(staging, aside, ngx_strlen(aside) + 1);
    return NGX_OK;
}
#endif


/*
 * After the swap: <leaf> is the old live dir, which must stay because it holds
 * files left out of the new one, because the swap is not <flushed>, or both.
 * Remove the marker and, once the swap is flushed, the pair this order
 * replaced. Move unknown entries back to the live <dir> and keep the rest.
 */
static void
ngx_autocert_order_keep_old_at(ngx_autocert_order_t *order, int cfd,
    const char *leaf, const char *dir, ngx_uint_t flushed)
{
    int          fd, i;
    const char  *names[5];

    fd = ngx_autocert_openat(cfd, leaf,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd != -1) {
        ngx_autocert_keytype_pem_names(order->key_type, &names[0], &names[1],
                                       &names[2], &names[3]);
        names[4] = ngx_autocert_order_provenance_name(order->key_type);
        for (i = 0; flushed && i < 5; i++) {
            (void) ngx_autocert_unlinkat(fd, names[i], 0);
        }
        (void) ngx_autocert_unlinkat(fd, NGX_AUTOCERT_RUNTIME_MARKER, 0);
        (void) ngx_autocert_close(fd);
    }

    (void) ngx_autocert_order_restore_unknown_at(order, cfd, leaf, dir);

    if (!flushed) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: \"%s\" is published but not flushed to disk; "
                      "its old files are kept in \"%s\"", dir, leaf);
        return;
    }

    ngx_log_error(NGX_LOG_WARN, order->log, 0,
                  "autocert: the files left out of \"%s\" are kept in \"%s\"",
                  dir, leaf);
}


/*
 * Copy <name> from the live dir into staging, for a file that linkat() refuses
 * with EPERM: fs.protected_hardlinks does so for a file of another user, and
 * some filesystems have no hardlinks. A key is copied only when serving would
 * accept it. A copy gets our owner and mode 0600, which would put a refused key
 * back in service instead of having it renewed.
 *
 * NGX_DECLINED: this file must be left out, <why> says for what reason and
 * <err> holds the errno, if any. NGX_ERROR: a failure that a retry may cure;
 * it is logged.
 */
static ngx_int_t
ngx_autocert_order_copy_live_at(ngx_autocert_order_t *order, int lfd, int sfd,
    const char *name, ngx_uint_t is_key, const char **why, ngx_err_t *err)
{
    int                  fd;
    ngx_int_t            rc;
    ngx_str_t            data;
    ngx_autocert_stat_t  st;

    *err = 0;

    /* O_NONBLOCK: a FIFO that raced in must not stall the worker. */
    fd = ngx_autocert_openat(lfd, name,
                             O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) {
        if (ngx_errno == NGX_EACCES || ngx_errno == NGX_EPERM) {
            *err = ngx_errno;
            *why = "not readable";
            return NGX_DECLINED;
        }
        goto failed;
    }

    if (ngx_autocert_fstat(fd, &st) == -1) {
        goto failed;
    }

    rc = is_key && S_ISREG(st.st_mode)
         ? ngx_autocert_owner_check(fd, &st, order->log) : NGX_OK;
    if (rc == NGX_ERROR) {
        goto failed;            /* unknown owner: keep the live pair */
    }

    if (!S_ISREG(st.st_mode)) {
        *why = "not a regular file";
        rc = NGX_DECLINED;

    } else if (is_key && (rc != NGX_OK
                          || (st.st_mode & (S_IRWXG | S_IRWXO))))
    {
        *why = "key has another owner or group/other access";
        rc = NGX_DECLINED;

    } else if (st.st_size == 0) {
        ngx_str_null(&data);            /* chain.pem without intermediates */
        rc = NGX_OK;

    } else {
        rc = ngx_http_autocert_read_pem(order->pool, fd, st.st_size, &data);
        if (rc == NGX_ERROR) {
            goto failed;
        }
        if (rc == NGX_ABORT) {
            *why = "too large";
            rc = NGX_DECLINED;
        }
    }

    (void) ngx_autocert_close(fd);

    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_autocert_order_write_tmp_at(order, sfd, name, &data,
                                         is_key ? 0600 : 0644);
    OPENSSL_cleanse(data.data, data.len);
    return rc;

failed:

    ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                  "autocert: seed staging copy of \"%s\" failed; "
                  "aborting store to preserve the live cert", name);
    if (fd != -1) {
        (void) ngx_autocert_close(fd);
    }
    return NGX_ERROR;
}


/*
 * Dual-cert seed-from-live: hardlink every existing file in the live <dir> into
 * the fresh staging dir BEFORE this order overwrites its own keytype's pair.
 *
 * The commit swaps the WHOLE <seg> directory atomically (RENAME_NOREPLACE on
 * first issuance, RENAME_EXCHANGE on renewal). Without seeding, a second
 * keytype's commit would swap in a dir holding ONLY its own pair and destroy
 * the first keytype's cert. Seeding makes staging start as a copy (by hardlink,
 * so no data is rewritten) of the live dir; the caller then overwrites just the
 * two (or four, certbot) files for THIS keytype, leaving the other keytype's
 * files intact. Single-global-order serialization (order != NULL gate) means no
 * concurrent staging races this.
 *
 * CRITICAL: we MUST NOT seed the files THIS keytype is about to (over)write.
 * Seeding hardlinks the live inode into staging; the writer then opens that
 * staging name with O_TRUNC, which would truncate the SHARED inode — destroying
 * the live cert before the atomic swap. So skip_kt's four names are excluded;
 * only the OTHER keytype's files are carried forward (their inodes are never
 * touched by this order, so the hardlink is safe and the swap preserves them).
 *
 * A missing live dir (first ever issuance) or a missing individual file is fine
 * — there is simply nothing to carry forward. linkat is done relative to a
 * freshly-pinned live dir fd (O_DIRECTORY|O_NOFOLLOW) and the staging fd, so a
 * swapped <dir> component cannot redirect a link outside the store. A symlinked
 * or non-regular live file is skipped (we only carry forward real cert files).
 *
 * NOT best-effort on a PRESENT file. If an existing regular other-keytype file
 * cannot be linked into staging (cross-device, ENOSPC, …), seeding MUST fail:
 * the subsequent whole-<seg> RENAME_EXCHANGE would otherwise publish a live dir
 * missing that file and the cleanup of the old dir would then destroy the only
 * copy — i.e. the other keytype's live cert is lost. So this is a commit
 * precondition; the caller aborts the store on NGX_ERROR (the existing live dir
 * is left untouched).
 *
 * EPERM is the exception. It does not go away by itself, so failing here would
 * throw away every certificate the CA issues. The file is copied instead, and
 * what cannot be copied is left out with *left_out set: the caller then keeps
 * the old live dir. A key or chain takes its whole keytype with it, never half
 * a pair, so that the keytype becomes due; cert.pem and chain.pem only take
 * each other.
 *
 * Returns NGX_OK when staging holds every present other-keytype file, except
 * for those *left_out stands for.
 */
static ngx_int_t
ngx_autocert_order_seed_staging_at(ngx_autocert_order_t *order, int cfd,
    const char *dir, int sfd, ngx_uint_t skip_kt, ngx_uint_t *left_out)
{
    int                   lfd, i;
    ngx_err_t             err;
    ngx_int_t             rc;
    ngx_autocert_stat_t   st;
    const char           *name, *why = "";
    ngx_uint_t            other_type;
    const char           *names[4];     /* key, fullchain, cert, chain */

    *left_out = 0;

    /* Only the OTHER keytype's names; never our own (see CRITICAL above). */
    other_type = ngx_autocert_keytype_is_rsa(skip_kt)
                 ? NGX_HTTP_AUTOCERT_KEY_P256 : NGX_HTTP_AUTOCERT_KEY_RSA2048;
    ngx_autocert_keytype_pem_names(other_type, &names[0], &names[1], &names[2],
                                  &names[3]);

    lfd = ngx_autocert_openat(
        cfd, dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC );
    if (lfd == -1) {
        /* No live dir yet (first issuance) or it is not a real dir — nothing to
         * carry forward; the commit handles a non-dir live entry. ONLY ENOENT/
         * ENOTDIR mean "absent". Any other errno (EACCES, EMFILE, EINTR, …) is
         * a real failure: swallowing it would seed nothing, then the
         * whole-<seg> swap would publish a dir missing the OTHER keytype and
         * cleanup would destroy its only copy. Fail the seed so the caller
         * aborts the store. */
        if (ngx_errno == NGX_ENOENT || ngx_errno == NGX_ENOTDIR) {
            return NGX_OK;
        }
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: seed staging openat(\"%s\") failed; aborting "
                      "store to preserve the other keytype's live cert", dir);
        return NGX_ERROR;
    }

    for (i = 0; i < 4; i++) {
        name = names[i];

        /* Only hardlink real, regular files; skip symlinks/dirs/specials so a
         * planted non-regular entry can't be carried into staging. A missing
         * file (ENOENT) is fine — the other keytype simply has not issued it.
         * Any other fstatat errno is a real failure on a possibly-PRESENT file:
         * continuing would silently drop it from staging, so fail the seed. */
        if (ngx_autocert_fstatat(lfd, name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
            if (ngx_errno == NGX_ENOENT) {
                continue;
            }
            ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                          "autocert: seed staging fstatat(\"%s\") failed; "
                          "aborting store to preserve the live cert", name);
            (void) ngx_autocert_close(lfd);
            return NGX_ERROR;
        }
        if (!S_ISREG(st.st_mode)) {
            continue;
        }

        if (ngx_autocert_linkat(lfd, name, sfd, name, 0) == 0
            || ngx_errno == NGX_EEXIST)
        {
            continue;
        }

        if (ngx_errno != NGX_EPERM) {
            /* A PRESENT regular file we could not carry forward. Failing the
             * seed here keeps the live dir intact (caller aborts before any
             * swap) rather than publishing a dir that drops this file. */
            ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                          "autocert: seed staging linkat(\"%s\") failed; "
                          "aborting store to preserve the live cert", name);
            (void) ngx_autocert_close(lfd);
            return NGX_ERROR;
        }

        rc = ngx_autocert_order_copy_live_at(order, lfd, sfd, name, i == 0,
                                             &why, &err);
        if (rc == NGX_ERROR) {
            (void) ngx_autocert_close(lfd);
            return NGX_ERROR;
        }

        if (rc == NGX_DECLINED) {
            ngx_log_error(NGX_LOG_WARN, order->log, err,
                          "autocert: cannot link or copy \"%s\" of \"%s\" "
                          "(%s); storing the new certificate without %s",
                          name, dir, why,
                          i < 2 ? "the pair of that key type, which has to be "
                                  "issued again"
                                : "that file and its companion");

            for (i = (i < 2) ? 0 : 2; i < 4; i++) {
                (void) ngx_autocert_unlinkat(sfd, names[i], 0);
            }
            *left_out = 1;

        } else {
            ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                          "autocert: hard link refused for \"%s\" of \"%s\", "
                          "copied it", name, dir);
        }
    }

    /* Provenance is optional; inability to carry it forward does not
     * invalidate the other family's preserved certificate. */
    name = ngx_autocert_order_provenance_name(other_type);
    if (ngx_autocert_fstatat(lfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0
        && S_ISREG(st.st_mode))
    {
        (void) ngx_autocert_linkat(lfd, name, sfd, name, 0);
    }

    (void) ngx_autocert_close(lfd);
    return NGX_OK;
}


#if (NGX_AUTOCERT_NO_RENAMEAT2)
/*
 * The name the live dir has while an update without renameat2() is under way:
 * <staging> with its last four bytes (".tmp" or ".~N~") replaced by ".~0~".
 * '~' cannot occur in a domain and kept dirs count from 1. <old> has room for
 * the longest staging name.
 */
static void
ngx_autocert_order_old_name(u_char *old, const u_char *staging)
{
    size_t  len;

    len = ngx_strlen(staging) - (sizeof(".~0~") - 1);
    ngx_memcpy(old, staging, len);
    ngx_memcpy(old + len, ".~0~", sizeof(".~0~"));
}


/*
 * Swap <staging> with the live <dir> on a system without renameat2():
 *
 *   1. live    -> ".~0~"
 *   2. staging -> live
 *   3. flush the container
 *   4. ".~0~"  -> staging
 *
 * Between 1 and 2 there is no live dir. ngx_autocert_order_recover_at() repairs
 * a crash there. The flush keeps a filesystem from storing 4 without 2: the
 * next store would then empty the only old pair.
 *
 * NGX_OK: the new pair is live and <staging> is the name of the old one, which
 * is changed to ".~0~" when 3 or 4 failed. NGX_ERROR: not swapped and logged.
 */
static ngx_int_t
ngx_autocert_order_swap_by_rename(ngx_autocert_order_t *order, int cfd,
    u_char *staging, const char *dir, const char *cdir)
{
    u_char  old[NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp")];

    ngx_autocert_order_old_name(old, staging);

    if (ngx_autocert_rename_noreplace(cfd, dir, cfd, (char *) old) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: rename(\"%s\" -> \"%s\") failed", dir, old);
        return NGX_ERROR;
    }

    if (ngx_autocert_rename_noreplace(cfd, (char *) staging, cfd, dir)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: rename(\"%s\" -> \"%s\") failed",
                      staging, dir);

        if (ngx_autocert_rename_noreplace(cfd, (char *) old, cfd, dir)
            != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ALERT, order->log, ngx_errno,
                          "autocert: \"%s\" is missing and its files in \"%s\" "
                          "could not be put back; the next update tries again",
                          dir, old);
        }
        return NGX_ERROR;
    }

    if (ngx_autocert_order_fsync_dirfd(order, cfd, cdir) == NGX_OK) {
        if (ngx_autocert_rename_noreplace(cfd, (char *) old, cfd,
                                          (char *) staging) == NGX_OK)
        {
            return NGX_OK;
        }
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: rename(\"%s\" -> \"%s\") failed",
                      old, staging);
    }

    ngx_memcpy(staging, old, ngx_strlen(old) + 1);
    return NGX_OK;
}


/*
 * Both the live <dir> and <old> (".~0~") exist: the new pair is live and the
 * update stopped before it cleaned up. Remove <old>, but when it holds a file
 * that live lacks (the other keytype was left out), keep that as "<seg>.~N~".
 * NGX_ERROR: <old> could not be handled and nothing live is lost; logged.
 */
static ngx_int_t
ngx_autocert_order_finish_old_at(ngx_autocert_order_t *order, int cfd,
    const char *old, const char *dir, const char *cdir)
{
    int                  fd, lfd, i;
    u_char               aside[NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp")];
    ngx_uint_t           left_out;
    const char          *name;
    ngx_autocert_stat_t  st;
    u_char               both[sizeof(ngx_autocert_store_files)
                              / sizeof(ngx_autocert_store_files[0])];

    /* The swap may not be on disk yet. Do not delete anything before it is. */
    if (ngx_autocert_order_fsync_dirfd(order, cfd, cdir) != NGX_OK) {
        return NGX_ERROR;
    }

    left_out = 0;
    ngx_memzero(both, sizeof(both));

    lfd = -1;
    fd = ngx_autocert_openat(cfd, old,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        goto failed;
    }
    lfd = ngx_autocert_openat(cfd, dir,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (lfd == -1) {
        goto failed;
    }

    for (i = 0; (name = ngx_autocert_store_files[i]) != NULL; i++) {
        if (ngx_autocert_fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
            if (ngx_errno != NGX_ENOENT) {
                goto failed;
            }
            continue;
        }
        if (!S_ISREG(st.st_mode)) {
            continue;
        }

        if (ngx_autocert_fstatat(lfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            both[i] = S_ISREG(st.st_mode) ? 1 : 0;
        } else if (ngx_errno != NGX_ENOENT) {
            goto failed;
        }
        if (!both[i]) {
            left_out = 1;
        }
    }

    (void) ngx_autocert_close(lfd);

    if (!left_out) {
        (void) ngx_autocert_close(fd);
        ngx_autocert_order_rm_staging_at(order, cfd, old, dir);
        return NGX_OK;
    }

    for (i = 0; ngx_autocert_store_files[i] != NULL; i++) {
        if (both[i]) {
            (void) ngx_autocert_unlinkat(fd, ngx_autocert_store_files[i], 0);
        }
    }
    (void) ngx_autocert_unlinkat(fd, NGX_AUTOCERT_RUNTIME_MARKER, 0);
    (void) ngx_autocert_close(fd);

    (void) ngx_autocert_order_restore_unknown_at(order, cfd, old, dir);

    if (ngx_autocert_order_rename_aside_at(cfd, old, aside) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: \"%s\" holds files left out of \"%s\" and "
                      "could not be renamed to \".~N~\"; certificate updates "
                      "fail until old directories are cleaned up", old, dir);
        return NGX_ERROR;
    }

    /* The next update reuses the ".~0~" name, and this dir holds the only copy
     * of those files. */
    if (ngx_autocert_order_fsync_dirfd(order, cfd, cdir) != NGX_OK) {
        return NGX_ERROR;
    }

    ngx_log_error(NGX_LOG_WARN, order->log, 0,
                  "autocert: the files left out of \"%s\" are kept in \"%s\"",
                  dir, aside);
    return NGX_OK;

failed:

    ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                  "autocert: cannot compare \"%s\" with \"%s\"", old, dir);
    if (lfd != -1) {
        (void) ngx_autocert_close(lfd);
    }
    if (fd != -1) {
        (void) ngx_autocert_close(fd);
    }
    return NGX_ERROR;
}


/*
 * Repair an update that ngx_autocert_order_swap_by_rename() did not finish.
 * The caller holds the store lock.
 *
 * NGX_OK: the old pair is live again. NGX_DECLINED: there was nothing to put
 * back; leftovers of a finished swap are cleaned up. NGX_ERROR: logged, both
 * dirs are kept and a store must not go on.
 */
static ngx_int_t
ngx_autocert_order_recover_at(ngx_autocert_order_t *order, int cfd,
    const u_char *staging, const char *dir, const char *cdir)
{
    u_char               old[NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp")];
    ngx_autocert_stat_t  st;

    ngx_autocert_order_old_name(old, staging);

    if (ngx_autocert_fstatat(cfd, (char *) old, &st, AT_SYMLINK_NOFOLLOW)
        == -1)
    {
        if (ngx_errno == NGX_ENOENT) {
            return NGX_DECLINED;
        }
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: lstat(\"%s\") failed", old);
        return NGX_ERROR;
    }

    if (!S_ISDIR(st.st_mode)) {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: store path \"%s\" is not a directory", old);
        return NGX_ERROR;
    }

    /* Replaces an empty dir at most; anything else in the way is an error. */
    if (renameat(cfd, (char *) old, cfd, dir) == 0) {
        ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                      "autocert: put \"%s\" back as \"%s\" after an "
                      "interrupted update", old, dir);
        /* Logs its own failure; the pair is live either way. */
        (void) ngx_autocert_order_fsync_dirfd(order, cfd, cdir);
        return NGX_OK;
    }

    if (ngx_errno != ENOTEMPTY && ngx_errno != NGX_EEXIST) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: rename(\"%s\" -> \"%s\") failed", old, dir);
        return NGX_ERROR;
    }

    return ngx_autocert_order_finish_old_at(order, cfd, (char *) old, dir, cdir)
           == NGX_OK ? NGX_DECLINED : NGX_ERROR;
}


ngx_int_t
ngx_autocert_order_recover(ngx_log_t *log, int cfd, ngx_str_t *domain)
{
    size_t                len;
    u_char                dir[NGX_AUTOCERT_DOMAIN_SEG_MAX + 1];
    u_char                staging[NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp")];
    ngx_autocert_order_t  order;

    if (ngx_autocert_order_domain_safe(domain) != NGX_OK) {
        return NGX_DECLINED;            /* the store never writes this name */
    }

    len = ngx_autocert_fs_segment(dir, sizeof(dir) - 1, domain);
    if (len == 0
        || ngx_autocert_fs_staging_segment(staging, sizeof(staging), domain)
           == 0)
    {
        return NGX_DECLINED;
    }
    dir[len] = '\0';

    /* The functions below read nothing else from the order. */
    ngx_memzero(&order, sizeof(ngx_autocert_order_t));
    order.log = log;
    order.domain = *domain;

    return ngx_autocert_order_recover_at(&order, cfd, staging, (char *) dir,
                                         "store directory");
}

#else

/*
 * Atomically swap the staging leaf with the live leaf via
 * renameat2(RENAME_EXCHANGE), both relative to the pinned container dir fd.
 * Returns NGX_OK on success, NGX_DECLINED when the kernel/filesystem does not
 * support the flag (caller falls back), NGX_ERROR on any other failure.
 */
static ngx_int_t
ngx_autocert_order_swap_dirs_at(ngx_autocert_order_t *order, int cfd,
    const char *staging, const char *dir)
{
#if (NGX_WIN32)
    /*
     * NTFS cannot rename over an existing directory, so the atomic whole-dir
     * swap below is unreachable here and ngx_autocert_renameat2() would only
     * return NGX_DECLINED. Publish the pair file by file instead; each
     * individual file lands atomically. Rationale and the ordering argument
     * live on ngx_autocert_order_publish_files_at().
     */
    return ngx_autocert_order_publish_files_at(order, cfd, staging, dir);
#else
    ngx_int_t  rc;

    rc = ngx_autocert_renameat2(cfd, staging, cfd, dir, RENAME_EXCHANGE);

    if (rc == NGX_DECLINED) {
        ngx_log_debug0(NGX_LOG_DEBUG_CORE, order->log, 0,
                       "autocert: RENAME_EXCHANGE unsupported, "
                       "deferring renewal (live cert kept)");
        return NGX_DECLINED;
    }
    if (rc == NGX_ERROR) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: renameat2(RENAME_EXCHANGE \"%s\" <-> \"%s\") "
                      "failed", staging, dir);
    }
    return rc;
#endif
}
#endif


#if (NGX_WIN32)
/*
 * Windows has no RENAME_EXCHANGE, and NTFS cannot rename over an EXISTING
 * DIRECTORY at all: FILE_RENAME_INFORMATION with ReplaceIfExists=TRUE is
 * defined for files, not for a populated directory destination. So the
 * whole-<seg> directory swap the POSIX path performs is not expressible here
 * by any sequence of win32 primitives — see ngx_autocert_renameat2() in
 * ngx_autocert_win32.h, which returns NGX_DECLINED for RENAME_EXCHANGE.
 *
 * Instead we publish the pair FILE BY FILE into the live dir. Renaming one
 * file over an existing file IS atomic on NTFS (ReplaceIfExists=TRUE), so
 * every individual file a reader opens is always a complete, valid PEM: it
 * sees either the whole old file or the whole new one, never a partial write.
 * The staging pair was fully written AND fsync'd by the caller before we are
 * reached, so each rename below publishes already-durable bytes and the live
 * dir is never left missing a file.
 *
 * Only the ISSUING order's own key_type is published here: priv, chain, leaf,
 * rest, from ngx_autocert_keytype_pem_names(order->key_type, ...). The OTHER
 * keytype's files are never touched -- ngx_autocert_order_seed_staging_at()
 * already hardlinked them into staging and they are already correct in the
 * live dir, so renaming them again would be a no-op copy that still bumps
 * the live file's mtime. serve.c's per-slot reload is armed off that mtime
 * (ngx_autocert_slot_chain_name[] / sl->mtime), so touching the other slot's
 * files would spuriously arm a reload for a cert that never changed.
 *
 * ORDERING IS LOAD-BEARING within this one keytype: the private key must be
 * published before the chain. The serve path (ngx_http_autocert_cache_reload)
 * stats the SLOT's chain and returns early when that slot's cached mtime is
 * unchanged -- the chain is what triggers a reload for its slot. Publishing
 * the key first means that by the time the chain's mtime moves and a reload
 * is armed, the matching key is already in place. The reverse order would arm
 * a reload against the still-old key on every renewal, turning a rare race
 * into a guaranteed one. leaf/rest are certbot-only; nothing serves from them,
 * so they are published last, in either order.
 *
 * Residual window: between the two renames a reader can pair a NEW key with
 * an OLD chain. That is not a serving fault — serve.c's
 * X509_check_private_key() rejects the mismatch, logs it and keeps the
 * previously cached certificate, so the reload is retried rather than a
 * broken pair served. If the process CRASHES between the two renames the
 * mismatch is persistent rather than transient, which is still safe: the
 * driver treats an unreadable/corrupt stored cert as due for reissue, so the
 * next sweep re-issues and re-publishes rather than wedging on it.
 */
static ngx_int_t
ngx_autocert_order_publish_files_at(ngx_autocert_order_t *order, int cfd,
    const char *staging, const char *dir)
{
    int          sfd, lfd, i;
    int          landed = 0;
    const char  *name;
    const char  *failed = NULL;
    ngx_int_t    rc = NGX_OK;
    const char  *publish_order[6];
    const char  *priv_name, *chain_name, *leaf_name, *rest_name;

    ngx_autocert_keytype_pem_names(order->key_type, &priv_name, &chain_name,
                                    &leaf_name, &rest_name);
    publish_order[0] = priv_name;
    publish_order[1] = chain_name;
    publish_order[2] = leaf_name;
    publish_order[3] = rest_name;
    publish_order[4] = ngx_autocert_order_provenance_name(order->key_type);
    publish_order[5] = NULL;

    sfd = ngx_autocert_openat(cfd, staging,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open staging \"%s\" failed", staging);
        return NGX_ERROR;
    }

    lfd = ngx_autocert_openat(cfd, dir,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (lfd == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open live \"%s\" failed", dir);
        (void) ngx_autocert_close(sfd);
        return NGX_ERROR;
    }

    /*
     * Publish ONLY this order's own key_type: priv, chain, leaf, rest (see
     * ORDERING above). The other keytype's files are hardlink-seeded and
     * deliberately left alone. Priv and chain are MANDATORY for this keytype;
     * missing or non-regular errors terminate the loop and trigger PARTIAL
     * publish error handling. Leaf and rest are legitimately absent under
     * the secure store layout: a missing one is skipped silently, and a
     * non-regular one is logged at ERROR but still skipped, never fatal.
     */
    for (i = 0; (name = publish_order[i]) != NULL; i++) {
        ngx_autocert_stat_t  st;
        int                  is_mandatory = (name == priv_name ||
                                             name == chain_name);
        int                  provenance = (i == 4);

        if (ngx_autocert_fstatat(sfd, name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
            if (ngx_errno == NGX_ENOENT || provenance) {
                if (is_mandatory) {
                    ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                                  "autocert: publish \"%s\" missing from "
                                  "staging", name);
                    failed = name;
                    rc = NGX_ERROR;
                    break;
                }
                continue;
            }
            ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                          "autocert: publish fstatat(\"%s\") failed", name);
            failed = name;
            rc = NGX_ERROR;
            break;
        }
        if (!S_ISREG(st.st_mode)) {
            if (is_mandatory) {
                ngx_log_error(NGX_LOG_ERR, order->log, 0,
                              "autocert: publish \"%s\" not a regular file",
                              name);
                failed = name;
                rc = NGX_ERROR;
                break;
            }
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: publish \"%s\" not a regular file; "
                          "skipping", name);
            continue;
        }

        /* flags==0 => ReplaceIfExists=TRUE: atomic replace of the live file. */
        if (ngx_autocert_renameat2(sfd, name, lfd, name, 0) != NGX_OK) {
            ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                          "autocert: publish rename(\"%s/%s\" -> \"%s/%s\") "
                          "failed", staging, name, dir, name);
            if (provenance) {
                continue;
            }
            failed = name;
            rc = NGX_ERROR;
            break;
        }

        landed++;
    }

    /*
     * A failure AFTER at least one file landed has already mutated the live
     * dir, so this is NOT the POSIX situation where NGX_ERROR means the
     * commit simply did not happen and staging is disposable. Report it as
     * NGX_ABORT so the caller PRESERVES staging, as FORENSIC EVIDENCE of
     * which files did and did not land. It is deliberately not a resume
     * point: ngx_autocert_order_store() unconditionally rm's the staging dir
     * on entry (see the rm_staging_at above its mkdirat), so the next attempt
     * starts from a fresh ACME order regardless. Recovery is handled instead
     * by the freshness path -- ngx_autocert_name_due() pairs the stored key
     * against the stored leaf, so the torn pair reads as DUE and is reissued
     * on the next sweep rather than silently wedging the vhost.
     */
    if (rc == NGX_ERROR && landed > 0) {
        /* PARTIAL publish: some files already landed in the live dir, the
         * rest are still only in staging, and the live key/chain pair may be
         * mismatched. Staging is kept (dir, staging) for diagnosis; the
         * mismatched pair reads as stale and is reissued on the next sweep
         * rather than wedging the vhost. */
        ngx_log_error(NGX_LOG_ALERT, order->log, 0,
                      "autocert: PARTIAL publish of \"%s\": %d file(s) "
                      "replaced, then \"%s\" failed; staging \"%s\" kept",
                      dir, landed, failed != NULL ? failed : "?", staging);
        rc = NGX_ABORT;
    }

    if (rc == NGX_OK) {
        /*
         * Best-effort durability barrier for the renames. On win32
         * ngx_autocert_fsync_dir() is an unconditional no-op today, so a
         * failure here cannot happen yet -- but if that ever changes, every
         * file has ALREADY landed in the live dir at this point, so treat a
         * fsync failure as non-fatal: log it and keep NGX_OK rather than
         * returning NGX_ERROR after the commit already happened (every byte
         * was fsync'd in staging before publish, so nothing is lost).
         */
        if (ngx_autocert_order_fsync_dirfd(order, lfd, dir) != NGX_OK) {
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: fsync(\"%s\") failed after publish; "
                          "files already landed, continuing", dir);
        }
    }

    (void) ngx_autocert_close(lfd);
    (void) ngx_autocert_close(sfd);

    return rc;
}
#endif


/* Write data to <leaf> inside the pinned staging dir fd (mode), force perms,
 * fsync, close. Leaves the file in place for the caller; unlinks it on failure.
 * O_NOFOLLOW guards the leaf component; the dir fd guards the parent chain. */
static ngx_int_t
ngx_autocert_order_write_tmp_at(ngx_autocert_order_t *order, int sfd,
    const char *leaf, ngx_str_t *data, ngx_uint_t mode)
{
    return ngx_autocert_order_write_chunks_at(order, sfd, leaf, data, 1,
                                              mode, 0);
}


static ngx_int_t
ngx_autocert_order_write_chunks_at(ngx_autocert_order_t *order, int sfd,
    const char *leaf, ngx_str_t *chunks, ngx_uint_t count, ngx_uint_t mode,
    int flags)
{
    int                  fd;
    size_t               off;
    ssize_t              n;
    ngx_uint_t           i;
    ngx_autocert_stat_t  st;

    /*
     * O_TRUNC is DEFERRED, exactly as the runtime-marker writer defers it
     * (driver.c, "O_TRUNC is likewise deferred"): O_TRUNC acts BEFORE we can
     * fstat the fd, so opening with it would let a hostile leaf planted in the
     * staging dir be truncated before we ever established it is a regular
     * file. Open without it, verify the fd, then ftruncate the pinned fd.
     *
     * Classical writers do not use O_EXCL: their staging is
     * seeded from the live dir by hardlink, and while seeding excludes THIS
     * keytype's own four names (see the CRITICAL note on
     * ngx_autocert_order_seed_staging_at), a retried or resumed order can
     * legitimately find its own leaf already present. O_EXCL would fail those
     * with EEXIST. The nlink check below is what actually protects the shared
     * inode: a seeded other-keytype file has nlink > 1 and is refused, so this
     * writer can never truncate the live cert through a hardlink. The PQ
     * store always stages in a new file and requests O_EXCL explicitly.
     */
    fd = ngx_autocert_openat_mode(sfd, leaf,
                O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | flags,
                (ngx_autocert_mode_t) mode);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: open(\"%s\") failed", leaf);
        return NGX_ERROR;
    }

    /* Only ever write into a regular file, and only one with a single link —
     * a hard link to the live cert (or to someone else's file) must not be
     * truncated or overwritten through this fd. */
    if (ngx_autocert_fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)
        || st.st_nlink != 1)
    {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: refusing to write staging file \"%s\": "
                      "not a single-linked regular file", leaf);
        (void) ngx_autocert_close(fd);
        return NGX_ERROR;
    }

    /* now that the fd is known to be a plain, single-linked regular file */
    if (!(flags & O_EXCL) && ngx_autocert_ftruncate(fd, 0) == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: ftruncate(\"%s\") failed", leaf);
        (void) ngx_autocert_close(fd);
        return NGX_ERROR;
    }

    /* O_CREAT honours umask; force the intended perms regardless. On win32
     * this replaces the file's DACL outright (ngx_autocert_win32.h's W11
     * comment); there is no umask there to correct for, but the call still
     * matters — it strips whatever the parent directory's inherited ACEs
     * would otherwise grant. */
    if (ngx_autocert_fchmod(fd, mode) == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: fchmod(\"%s\") failed", leaf);
        (void) ngx_autocert_close(fd);
        (void) ngx_autocert_unlinkat(sfd, leaf, 0);
        return NGX_ERROR;
    }

    for (i = 0; i < count; i++) {
        for (off = 0; off < chunks[i].len; off += n) {
            n = ngx_autocert_write(fd, chunks[i].data + off,
                                   chunks[i].len - off);
            if (n == -1) {
                if (ngx_autocert_err_is_intr(ngx_errno)) {
                    n = 0;
                    continue;
                }
                ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                              "autocert: write(\"%s\") failed", leaf);
                goto write_failed;
            }
            if (n == 0) {
                /* No progress on a non-empty remainder. */
                ngx_log_error(NGX_LOG_ERR, order->log, 0,
                              "autocert: write(\"%s\") made no progress", leaf);
                goto write_failed;
            }
        }
    }

    if (ngx_autocert_fsync(fd) == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: fsync(\"%s\") failed", leaf);
        goto write_failed;
    }

    if (ngx_autocert_close(fd) == -1) {
        ngx_log_error(NGX_LOG_ERR, order->log, ngx_errno,
                      "autocert: close(\"%s\") failed", leaf);
        (void) ngx_autocert_unlinkat(sfd, leaf, 0);
        return NGX_ERROR;
    }

    return NGX_OK;

write_failed:

    (void) ngx_autocert_close(fd);
    (void) ngx_autocert_unlinkat(sfd, leaf, 0);
    return NGX_ERROR;
}


/*
 * Drop whatever challenge answer this order published, from whichever store.
 * Idempotent: clears the flags so repeat calls (finish then free) are no-ops.
 */
static void
ngx_autocert_order_unpublish(ngx_autocert_order_t *order)
{
    ngx_str_t  name;
    u_char     reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];

    if (order->challenge_set && order->challenge_zone != NULL
        && order->token.len != 0)
    {
        (void) ngx_autocert_challenge_remove(order->challenge_zone,
                                             &order->token);
        order->challenge_set = 0;
    }

    if (order->alpn_publication != 0 && order->alpn_zone != NULL
        && order->domain.len != 0)
    {
        name = ngx_autocert_alpn_name(&order->domain, reverse);
        (void) ngx_autocert_alpn_release(order->alpn_zone, &name,
                                         order->alpn_publication);
        order->alpn_publication = 0;
    }

    if (order->answer_shared) {
        order->answer_shared = 0;
        if (order->on_unpublish != NULL) {
            order->on_unpublish(order);
        }
    }

    /* The terminal path below owns asynchronous remove-hook launch and waits
     * for its callback before invoking the order handler.  This helper is also
     * called by order_free(), where launching work against a dying pool would
     * be unsafe, so it only drops the local dns state. */
    if (order->dns_set) {
        order->dns_set = 0;
    }
}


static void
ngx_autocert_order_finish(ngx_autocert_order_t *order, ngx_int_t rc)
{
    if (order->done) {
        return;
    }
    order->done = 1;

    if (order->poll_timer.timer_set) {
        ngx_del_timer(&order->poll_timer);
    }
    if (order->order_timer.timer_set) {
        ngx_del_timer(&order->order_timer);
    }
    if (order->dns_delay_timer.timer_set) {
        ngx_del_timer(&order->dns_delay_timer);
    }

    if (order->dns_set && order->dns_hook_remove.key.len != 0) {
        ngx_int_t  hook_rc;

        order->dns_hook_is_add = 0;
        order->dns_hook_cleanup = 1;
        order->finish_rc = rc;
        hook_rc = ngx_autocert_order_dns_hook(order, &order->dns_hook_remove,
                                              0);
        if (hook_rc == NGX_AGAIN) {
            return;
        }
        order->dns_hook_cleanup = 0;
        order->dns_set = 0;
    }

    /* Drop the published challenge answer now the authz is settled. It is no
     * longer needed once validation completed (or failed); keeping it serves no
     * purpose and leaks slab. */
    ngx_autocert_order_unpublish(order);

    if (order->handler) {
        order->handler(order, rc);
    }
}


#if !(NGX_WIN32)

/*
 * Orphan dns-01 hook reaping.
 *
 * ngx_autocert_order_free() SIGKILLs an outstanding dns-01 hook child, but a
 * child wedged in uninterruptible kernel I/O (a hung NFS/FUSE mount under the
 * operator's hook binary) does not die on SIGKILL. A blocking
 * waitpid(pid, &st, 0) there therefore parks the whole worker event loop and
 * wedges reload and shutdown.
 *
 * So the pid OUTLIVES its ngx_autocert_order_t: _free() hands the pid to this
 * module-scoped table and returns immediately. A standalone timer WNOHANG-reaps
 * the table on the same 20ms cadence the per-order hook timer uses (20ms is
 * already the module's "a child may have exited" poll interval; keeping one
 * cadence avoids a second tuning knob, and the table is empty in every normal
 * run so the timer is not armed at all).
 *
 * SIGCHLD stays blocked for as long as ANY entry is outstanding. It is blocked
 * for the lifetime of a raw hook child (see ngx_autocert_dns_hook_spawn()'s
 * comment above) precisely so nginx's generic reaper cannot consume the status
 * before our waitpid() sees it; unblocking while an orphan is still outstanding
 * would reopen exactly that race for it.
 *
 * No per-entry sigmask is stored, and none is replayed. The masks saved by
 * individual spawns are PRE-BLOCK snapshots and are not interchangeable across
 * concurrently-outstanding children: replaying one with SIG_SETMASK when its
 * own child is reaped can clobber the block a second, still-outstanding orphan
 * depends on. Instead the reaper unblocks exactly SIGCHLD, with SIG_UNBLOCK
 * (a per-signal operation that composes regardless of reap order), and only
 * once the table has fully drained.
 *
 * Storage is a fixed static array, not a pool allocation: order->pool is being
 * destroyed by the caller, and a cycle pool is freed by ngx_clean_old_cycles()
 * once the old cycle retires — either would leave the table dangling across a
 * reload. A static array has process lifetime, which is exactly how long the
 * pid needs to be tracked.
 * At most one dns-01 hook child is outstanding per in-flight order and there is
 * one in-flight order per worker, so the table only ever holds more than one
 * entry when a previous orphan is genuinely stuck; the bound caps the damage
 * from a pathological hook rather than sizing a normal workload.
 */

#define NGX_AUTOCERT_ORPHAN_MAX     8
#define NGX_AUTOCERT_ORPHAN_TICK    20


typedef struct {
    ngx_pid_t   pid;        /* NGX_INVALID_PID == free slot */
} ngx_autocert_orphan_t;


static ngx_autocert_orphan_t  ngx_autocert_orphans[NGX_AUTOCERT_ORPHAN_MAX];
static ngx_uint_t             ngx_autocert_orphans_init;


/*
 * Injectable waitpid so the table logic is unit-testable without forking a
 * process that can be made to hang. Production binds it to waitpid(2).
 */
typedef pid_t (*ngx_autocert_waitpid_pt)(pid_t pid, int *status, int options);

static pid_t
ngx_autocert_real_waitpid(pid_t pid, int *status, int options)
{
    return waitpid(pid, status, options);
}


static void
ngx_autocert_orphans_reset(void)
{
    ngx_uint_t  i;

    for (i = 0; i < NGX_AUTOCERT_ORPHAN_MAX; i++) {
        ngx_autocert_orphans[i].pid = NGX_INVALID_PID;
    }
    ngx_autocert_orphans_init = 1;
}


/*
 * Take ownership of pid. Returns NGX_OK when the entry was stored,
 * NGX_DECLINED when the table is full (the caller must then fall back to
 * reaping the pid itself — a full table means several children are already
 * wedged, which is a far rarer failure than the one this exists to avoid).
 */
static ngx_int_t
ngx_autocert_orphan_add(ngx_pid_t pid)
{
    ngx_uint_t  i;

    if (!ngx_autocert_orphans_init) {
        ngx_autocert_orphans_reset();
    }

    for (i = 0; i < NGX_AUTOCERT_ORPHAN_MAX; i++) {
        if (ngx_autocert_orphans[i].pid == NGX_INVALID_PID) {
            ngx_autocert_orphans[i].pid = pid;
            return NGX_OK;
        }
    }

    return NGX_DECLINED;
}


/*
 * One non-blocking reap sweep over the table. Returns the number of entries
 * still outstanding afterwards, so the caller knows whether to re-arm.
 *
 * An entry is dropped when waitpid() reports the child (w == pid) AND when it
 * fails with ECHILD — "no such child" means somebody already reaped it (or it
 * was never ours), and keeping the slot would leak it forever. EINTR retries.
 * w == 0 (still running) keeps the entry. SIGCHLD is unblocked only once the
 * whole table has drained: while any entry remains, nginx's generic reaper
 * must not be allowed to consume its status.
 */
static ngx_uint_t
ngx_autocert_orphan_reap(ngx_autocert_waitpid_pt wp)
{
    ngx_uint_t  i, live;
    pid_t       w;
    int         status;

    if (!ngx_autocert_orphans_init) {
        ngx_autocert_orphans_reset();
    }

    live = 0;

    for (i = 0; i < NGX_AUTOCERT_ORPHAN_MAX; i++) {
        if (ngx_autocert_orphans[i].pid == NGX_INVALID_PID) {
            continue;
        }

        do {
            w = wp(ngx_autocert_orphans[i].pid, &status, WNOHANG);
        } while (w == -1 && ngx_autocert_err_is_intr(ngx_errno));

        if (w == 0) {
            live++;
            continue;
        }

        if (w == -1 && ngx_errno != NGX_ECHILD) {
            /* Unexpected and not retryable: dropping the entry is the only
             * way out — retrying forever would keep the timer armed for the
             * life of the process. */
            ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, ngx_errno,
                          "autocert: dns-01 orphan waitpid() failed, pid %P",
                          ngx_autocert_orphans[i].pid);
        }

        ngx_autocert_orphans[i].pid = NGX_INVALID_PID;
    }

    if (live == 0) {
        sigset_t  chld;

        /* Table drained: no outstanding child's status can be stolen any
         * more, so release exactly the signal this module blocked. */
        sigemptyset(&chld);
        sigaddset(&chld, SIGCHLD);
        (void) sigprocmask(SIG_UNBLOCK, &chld, NULL);
    }

    return live;
}


/* ci/tests/unit/extract_orphan.sh slices from the table through the timer
 * handler below, so this region must compile without the rest of the file. */
static ngx_event_t  ngx_autocert_orphan_timer;

static void ngx_autocert_orphan_timer_handler(ngx_event_t *ev);


static void
ngx_autocert_orphan_arm(void)
{
    /* The event core's debug log reads data as a connection to print its fd,
     * so a timer without a connection needs a placeholder. */
    static ngx_connection_t  dumb;

    if (ngx_autocert_orphan_timer.timer_set) {
        return;
    }

    dumb.fd = (ngx_socket_t) -1;

    /* data/log are re-stamped on every arm: a reload replaces ngx_cycle, and
     * this timer must never point at a retired cycle's log. cancelable so a
     * pending reap never holds up shutdown — an unreaped pid at process exit
     * is reaped by init, which is acceptable; a dangling timer is not. */
    ngx_autocert_orphan_timer.handler = ngx_autocert_orphan_timer_handler;
    ngx_autocert_orphan_timer.data = &dumb;
    ngx_autocert_orphan_timer.log = ngx_cycle->log;
    ngx_autocert_orphan_timer.cancelable = 1;
    ngx_add_timer(&ngx_autocert_orphan_timer, NGX_AUTOCERT_ORPHAN_TICK);
}


static void
ngx_autocert_orphan_timer_handler(ngx_event_t *ev)
{
    (void) ev;

    if (ngx_autocert_orphan_reap(ngx_autocert_real_waitpid) > 0) {
        ngx_autocert_orphan_arm();
    }
}


/*
 * SIGKILL an outstanding dns-01 hook child and hand its pid to the orphan
 * table. Split out of ngx_autocert_order_free() so the free path stays one
 * flat sequence of teardowns.
 */
static void
ngx_autocert_order_orphan_hook(ngx_autocert_order_t *order)
{
    if (order->dns_hook_pid > 0) {
        if (kill(-order->dns_hook_pid, SIGKILL) != 0) {
            (void) kill(order->dns_hook_pid, SIGKILL);
        }

        /* Hand the pid to the module-scoped orphan table and return WITHOUT
         * blocking. ngx_autocert_order_free() deletes the hook timers right
         * after this call, so the async waitpid() in
         * ngx_autocert_order_dns_hook_timer() will never run again for this
         * pid, and `order` (which owns dns_hook_pid) is about to be freed —
         * but a blocking reap here parks the worker event loop for as long as
         * the child stays wedged in uninterruptible kernel I/O, where SIGKILL
         * does not land. The orphan reaper owns the pid from here on, and
         * SIGCHLD stays blocked until the table drains; do NOT restore a saved
         * mask on this path (see the table's comment above).
         *
         * A full table is the only case that still reaps inline, and even
         * then WNOHANG: several children are already wedged, so blocking is
         * exactly what must not happen. A survivor is left to init — and
         * because the table is non-empty in that case, SIGCHLD must stay
         * blocked here too. */
        if (ngx_autocert_orphan_add(order->dns_hook_pid) == NGX_OK) {
            ngx_autocert_orphan_arm();

        } else {
            pid_t  w;
            int    status;

            do {
                w = waitpid(order->dns_hook_pid, &status, WNOHANG);
            } while (w == -1 && ngx_autocert_err_is_intr(ngx_errno));
        }

        order->dns_hook_pid = NGX_INVALID_PID;
    }
}

#endif /* !NGX_WIN32 */


/*
 * Drop the orphan-reap timer. Called from ngx_autocert_driver_cancel_timers()
 * on reload and exit_process, alongside the driver's own module-scoped timers:
 * the timer lives in the cycle's timer rbtree, which the reload path tears
 * down, so leaving it set would leave a dangling node. The TABLE is
 * deliberately left populated — the pids are real and still ours, and the next
 * handoff re-arms the timer; at process exit init inherits anything unreaped.
 */
void
ngx_autocert_order_cancel_timers(void)
{
#if !(NGX_WIN32)
    if (ngx_autocert_orphan_timer.timer_set) {
        ngx_del_timer(&ngx_autocert_orphan_timer);
    }
#endif
}

void
ngx_autocert_order_free(ngx_autocert_order_t *order)
{
#if (NGX_WIN32)
    if (order->dns_hook_process != NULL) {
        if (order->dns_hook_job != NULL) {
            (void) TerminateJobObject(order->dns_hook_job, 1);
        } else {
            (void) TerminateProcess(order->dns_hook_process, 1);
        }
        CloseHandle(order->dns_hook_process);
        order->dns_hook_process = NULL;
    }
    if (order->dns_hook_job != NULL) {
        CloseHandle(order->dns_hook_job);
        order->dns_hook_job = NULL;
    }
#else
    ngx_autocert_order_orphan_hook(order);
#endif
    if (order->dns_hook_timer.timer_set) {
        ngx_del_timer(&order->dns_hook_timer);
    }
    if (order->dns_hook_deadline_timer.timer_set) {
        ngx_del_timer(&order->dns_hook_deadline_timer);
    }
    if (order->poll_timer.timer_set) {
        ngx_del_timer(&order->poll_timer);
    }
    if (order->order_timer.timer_set) {
        ngx_del_timer(&order->order_timer);
    }
    if (order->dns_delay_timer.timer_set) {
        ngx_del_timer(&order->dns_delay_timer);
    }
    ngx_autocert_order_unpublish(order);
#if (NGX_THREADS)
    /*
     * A posted keygen task cannot be cancelled and its completion handler runs
     * after this returns — possibly after order->pool and the order struct
     * itself are gone. Detach it here, while `order` is still a valid pointer
     * to compare against, so the completion frees the key instead of writing
     * into freed memory.
     */
    ngx_autocert_keygen_abandon(order);
#endif
    if (order->cert_key != NULL) {
        ngx_http_autocert_key_free(order->cert_key);
        order->cert_key = NULL;
    }
    if (order->pqc_csr_pool != NULL) {
        ngx_destroy_pool(order->pqc_csr_pool);
        order->pqc_csr_pool = NULL;
    }

    /*
     * cert_key_pem is the issued certificate's private key in PKCS#8 PEM,
     * allocated from order->pool. This teardown is the single funnel every
     * order passes through — success, CA error, abort — so wiping here covers
     * every exit path. It must be the LAST touch: the store path reads it, and
     * ngx_destroy_pool() below only returns the pages to the allocator without
     * clearing them, which would leave the key readable in reused pool memory
     * and in a core dump.
     */
    ngx_http_autocert_cleanse(&order->cert_key_pem);

    if (order->pool) {
        ngx_destroy_pool(order->pool);
        order->pool = NULL;
    }
}
