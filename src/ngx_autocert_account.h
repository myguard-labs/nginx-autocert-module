/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_account — ACME account bootstrap on the worker-0 driver (M4d-2).
 *
 * Drives the first three steps of the ACME protocol (RFC 8555) using the M4b
 * HTTPS client, the M4c JSON reader and the M3 JOSE/ECDSA crypto, all of which
 * are compiled into the CORE helper module:
 *
 *   1. GET  <directory>            — discover newNonce / newAccount URLs (M4c)
 *   2. GET  <newNonce>             — take the Replay-Nonce response header
 * (M4d-1)
 *   3. POST <newAccount> (JWS)     — register; the account URL ("kid") comes
 * back in the Location response header
 *
 * Use the operator's autocert_account_key if there is one; no key file is then
 * read or written here. Otherwise load the key from its account.key file.
 * Existing P-256, P-384, and
 * ML-DSA-65 keys select their own JWS algorithm. Generate and persist a P-384
 * key with mode 0600 when both key files are absent. When account.key.next
 * exists, recover via existing-account lookups before serving orders. An
 * opted-in bootstrap may publish a pending key and attempt ACME keyChange
 * before releasing the account to the driver.
 * The registered account holds
 * the key and kid used to sign subsequent ACME POST requests.
 *
 * Single in-flight account bootstrap per helper; the steps chain through the
 * client's completion callbacks on the helper event loop. The caller is
 * notified once via the handler with NGX_OK (acct->kid valid), NGX_DECLINED
 * (terminal rejection or unresolved recovery), or NGX_ERROR (other failures).
 */

#ifndef _NGX_AUTOCERT_ACCOUNT_H_INCLUDED_
#define _NGX_AUTOCERT_ACCOUNT_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>

#include <openssl/evp.h>

#include "ngx_autocert_acme.h"

#if (NGX_THREADS)
void ngx_autocert_account_pool_initialized(ngx_cycle_t *cycle);
/* Whether the thread pools of this cycle were started. */
ngx_uint_t ngx_autocert_account_pool_started(ngx_cycle_t *cycle);
#endif


#define NGX_AUTOCERT_ACCOUNT_KEY_NEXT  "account.key.next"


typedef struct ngx_autocert_account_s  ngx_autocert_account_t;
typedef struct ngx_autocert_account_recovery_s  ngx_autocert_account_recovery_t;

typedef void (*ngx_autocert_account_handler_pt)(ngx_autocert_account_t *acct,
    ngx_int_t rc);


struct ngx_autocert_account_s {
    /* inputs (caller fills before _register) */
    ngx_autocert_acme_client_t      *client;
    ngx_cycle_t                     *cycle;
    ngx_log_t                       *log;
    ngx_str_t                        directory_url;  /* ACME directory */
    ngx_str_t                        key_path;       /* <path>/account.key */
    ngx_str_t                        fixed_pem;      /* autocert_account_key
                                                      * (borrowed), or "":
                                                      * use account.key */
    ngx_uint_t                       key_type;       /* crypto curve enum */
    ngx_uint_t                       rollover;       /* qualified CA opt-in */
    ngx_uint_t                       rollover_new;   /* may make a new key */
    ngx_str_t                        email;          /* account contact, "" */
    ngx_str_t                        eab_kid; /* EAB key id, "" if none */
    ngx_str_t                        eab_hmac_key;   /* base64url EAB key, "" */

    ngx_autocert_account_handler_pt  handler;
    void                            *data;

    /* outputs (valid on handler NGX_OK) */
    EVP_PKEY                        *key;            /* account key (owned) */
    ngx_str_t                        kid;            /* account URL (pool) */
    ngx_uint_t                       rollover_attempted; /* keyChange sent */
    ngx_int_t                        retry_after;    /* seconds the CA asked to
                                                      * wait on a failure, 0 */
    ngx_uint_t                       answered;       /* the last request got an
                                                      * HTTP response */
    ngx_uint_t                       lost;           /* the CA does not know
                                                      * the account any more */
    ngx_uint_t                       profile_warned; /* classical directory */

    /* internals */
    ngx_pool_t                      *pool;           /* whole-bootstrap pool */
    ngx_str_t                        new_nonce_url;
    ngx_str_t                        new_account_url;
    ngx_str_t                        key_change_url;
    ngx_str_t                        renewal_info_url; /* RFC 9773, "" */
    ngx_str_t                        nonce;          /* current Replay-Nonce */
    ngx_pool_t                      *nonce_pool;      /* holds nonce; reset on
                                                       * each refresh (M6a) so
                                                       * nonces don't accumulate
                                                       * in the session pool */
    ngx_uint_t                       done;
    /* Required EAB absent, outside recovery. */
    ngx_uint_t                       lookup_only;

    /* in-flight kid-signed POST state (M6a). One signed POST per account at a
     * time; the order state machine chains them. */
    ngx_pool_t                      *post_pool;      /* per-POST pool */
    ngx_str_t                        post_url;       /* target (in post_pool) */
    ngx_str_t                        post_payload; /* raw body (in post_pool) */
    ngx_str_t                        post_accept;    /* static, "": JSON */
    ngx_autocert_acme_handler_pt     post_handler;   /* caller completion */
    void                            *post_data;      /* caller context */
    ngx_uint_t                       post_retried;   /* badNonce retry guard */
    ngx_uint_t register_retried; /* newAccount badNonce guard */
    ngx_uint_t lookup; /* newAccount asks for an existing account only */

    /* Last-resort failure request, reserved up front at submit so the terminal
     * failure path can ALWAYS hand the caller a non-NULL req even under OOM.
     * Without it an allocation failure on the failure path delivered a NULL
     * req, which the order handlers ignore -> the order never finishes and the
     * single-in-flight scheduler stalls forever. Consumed by post_fail (then
     * owned by the caller), or freed on the success terminal. */
    ngx_pool_t                      *post_fail_pool;
    ngx_autocert_acme_request_t     *post_fail_req;
    ngx_autocert_account_recovery_t *recovery;    /* pending rollover, if any */
};


/*
 * Allocate + start an account bootstrap. acct fields client/cycle/log/
 * directory_url/key_path/key_type/handler must be set; acct itself should be
 * allocated by the caller (e.g. from a pool the helper owns) and must outlive
 * the async flow until the handler fires. Returns NGX_OK once started (handler
 * fires later) or NGX_ERROR if it could not start (handler NOT called).
 *
 * On the terminal handler the account key (acct->key) is owned by the caller
 * and must be released with ngx_autocert_account_free().
 */
ngx_int_t ngx_autocert_account_register(ngx_autocert_account_t *acct);

void ngx_autocert_account_free(ngx_autocert_account_t *acct);


/*
 * Read an account key that the operator manages. The file must pass the checks
 * of account.key: a regular file of this process's user, no access for group
 * and others, no symlink in its path, and an unencrypted key of a supported
 * type. The path must be NUL-terminated.
 *
 * *pem gets the bytes of the file, not a parsed key: only the process that
 * signs may parse it, because OpenSSL leaves traces of a key in freed memory.
 * On NGX_OK the caller releases *pem with ngx_autocert_account_free_pem().
 * NGX_DECLINED: the file or its key cannot be used. NGX_ERROR: the key could
 * not be checked. The reason is logged.
 */
ngx_int_t ngx_autocert_account_read_file(ngx_str_t *path, ngx_str_t *pem,
    ngx_log_t *log);

/* Wipe and free what ngx_autocert_account_read_file() returned, if anything. */
void ngx_autocert_account_free_pem(ngx_str_t *pem);


/*
 * Kid-signed ACME POST (M6a) — the account owns the kid, key and current nonce,
 * so every authenticated request (newOrder, authz/order POST-as-GET, challenge
 * respond, finalize) goes through here. Builds the protected header
 *   {"alg":…,"kid":"<acct kid>","nonce":"<acct nonce>","url":"<url>"}
 * signs a flattened JWS over `payload` (pass an EMPTY payload for POST-as-GET),
 * and POSTs application/jose+json. On a 2xx the account nonce is refreshed from
 * the response Replay-Nonce header. On an ACME "badNonce" error the request is
 * retried ONCE after re-fetching newNonce.
 *
 * The completion handler is invoked exactly once with the finished request (so
 * the caller can read req->status / req->body_out / response headers) and rc
 * (NGX_OK if a response was received — inspect status — or NGX_ERROR on a
 * transport failure or if the retry was also exhausted). The request pool is
 * the caller's to destroy from inside the handler, as with the raw client; on
 * NGX_ERROR a reserved synthetic req is supplied when no HTTP response
 * survived: with status 0, or 429 when newNonce was answered so without a
 * usable Retry-After.
 *
 * acct must be a registered account (acct->kid set). Returns NGX_OK once the
 * request is started (handler fires later) or NGX_ERROR if it could not start
 * (handler NOT called).
 */
ngx_int_t ngx_autocert_account_post(ngx_autocert_account_t *acct,
    ngx_str_t *url, ngx_str_t *payload, ngx_autocert_acme_handler_pt handler,
    void *data);


/*
 * The same for the POST-as-GET of a certificate chain, which asks for
 * application/pem-certificate-chain (RFC 8555 s7.4.2) instead of JSON.
 */
ngx_int_t ngx_autocert_account_post_chain(ngx_autocert_account_t *acct,
    ngx_str_t *url, ngx_autocert_acme_handler_pt handler, void *data);


/*
 * Reject a byte that would break out of a JSON string when embedded verbatim
 * (control char < 0x20, '"', '\\'). Used internally on ACME response bytes
 * (kid/nonce/urls) before they land in a signed JWS payload; also called from
 * ngx_http_autocert_module.c at config-parse time on autocert_contact so a
 * JSON-unsafe email fails nginx -t instead of only the runtime newAccount
 * POST. Both call sites are compiled into the same ngx_http_autocert_module
 * .so (see this project's config script), so no ABI/versioning concern
 * applies (contrast ngx_autocert_requests.c's vendored-into-two-.so's helpers,
 * which must not gain new callers or new accepted shapes).
 */
ngx_uint_t ngx_autocert_account_json_safe(ngx_str_t *s);


#endif /* _NGX_AUTOCERT_ACCOUNT_H_INCLUDED_ */
