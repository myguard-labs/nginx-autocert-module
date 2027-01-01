/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_account — ACME account bootstrap (M4d-2). See the header for the
 * contract. Implemented as a small chained state machine over the M4b HTTPS
 * client: directory -> newNonce -> POST newAccount. Each step's completion
 * handler launches the next; any failure funnels to _fail() -> the caller's
 * handler(NGX_ERROR).
 */

#include <ngx_config.h>

#if (NGX_THREADS)
#include <ngx_thread_pool.h>
#endif

#include "ngx_autocert_shared.h"
#include "ngx_autocert_account.h"
#include "ngx_autocert_json.h"
#include "ngx_autocert_order.h"  /* ngx_autocert_order_retry_delay */
#include "ngx_http_autocert_crypto.h"

#include <openssl/pem.h>

#include <fcntl.h>

#if !(NGX_WIN32)
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif


#define NGX_AUTOCERT_ROLLOVER_TAG        "# nginx-autocert-keyChange "
#define NGX_AUTOCERT_ROLLOVER_VERSION    "1 "
#define NGX_AUTOCERT_ACCOUNT_KEY_LIMIT   (64 * 1024)
/* Every new key, the first one or a pending one, is written under this name. */
#define NGX_AUTOCERT_ACCOUNT_KEY_STAGE   "account.key.next.tmp"


struct ngx_autocert_account_recovery_s {
    EVP_PKEY         *next_key;
    ngx_str_t         rollover_kid; /* marker on a potentially submitted key */
    ngx_uint_t        from_disk;
    ngx_file_uniq_t   key_ino;
    ngx_file_uniq_t   next_ino;
    int               dfd;
    ngx_uint_t        probe_next;
};

#if (NGX_THREADS)
static ngx_cycle_t *ngx_autocert_rollover_pool_cycle;

void
ngx_autocert_account_pool_initialized(ngx_cycle_t *cycle)
{
    ngx_autocert_rollover_pool_cycle = cycle;
}


ngx_uint_t
ngx_autocert_account_pool_started(ngx_cycle_t *cycle)
{
    return cycle == ngx_autocert_rollover_pool_cycle;
}
#endif


static ngx_int_t ngx_autocert_account_load_key(ngx_autocert_account_t *acct);
static ngx_int_t ngx_autocert_account_save_key(ngx_autocert_account_t *acct,
    int dfd, const char *leaf, EVP_PKEY *key, ngx_file_uniq_t *pending_ino);
static ngx_int_t ngx_autocert_account_start(ngx_autocert_account_t *acct,
    ngx_str_t *method, ngx_str_t *url, ngx_str_t *body, ngx_str_t *ctype,
    ngx_autocert_acme_handler_pt handler);
static void ngx_autocert_account_note_reply(
    ngx_autocert_account_t *acct, ngx_autocert_acme_request_t *req);
static void ngx_autocert_account_directory_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static void ngx_autocert_account_nonce_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_account_post_account(
    ngx_autocert_account_t *acct);
static void ngx_autocert_account_register_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_account_parse_key(ngx_autocert_account_t *acct,
    const char *suffix, ngx_str_t *pem, EVP_PKEY **key);
static ngx_int_t ngx_autocert_account_read_key(ngx_autocert_account_t *acct,
    int fd, const char *suffix, EVP_PKEY **key, ngx_file_uniq_t *ino,
    ngx_str_t *rollover_kid);
static void ngx_autocert_account_recover_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_account_fetch_register_nonce(
    ngx_autocert_account_t *acct);
static void ngx_autocert_account_register_renonce_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_uint_t ngx_autocert_account_is_bad_nonce(
    ngx_autocert_acme_request_t *req);
static ngx_str_t ngx_autocert_account_problem_type(
    ngx_autocert_acme_request_t *req);
static ngx_uint_t ngx_autocert_account_url_comparable(ngx_str_t *url);
static ngx_int_t ngx_autocert_account_set_nonce(ngx_autocert_account_t *acct,
    ngx_str_t *nonce);
static ngx_str_t ngx_autocert_account_log_safe(ngx_str_t *src, u_char *buf,
    size_t buf_size);
static ngx_str_t ngx_autocert_account_kid_log_safe(ngx_str_t *src,
    u_char *buf, size_t buf_size);
static void ngx_autocert_account_log_problem_type(ngx_autocert_account_t *acct,
    ngx_str_t *type);
static ngx_int_t ngx_autocert_account_build_eab(ngx_autocert_account_t *acct,
    ngx_str_t *jwk, ngx_str_t *out);
static void ngx_autocert_account_finish(ngx_autocert_account_t *acct,
    ngx_int_t rc);
#if (NGX_THREADS)
static ngx_int_t ngx_autocert_account_rollover(ngx_autocert_account_t *acct,
    ngx_autocert_acme_request_t *req);
static ngx_int_t ngx_autocert_account_rollover_replay(
    ngx_autocert_account_t *acct);
#endif


/*
 * TOCTOU hardening: open the directory that contains key_path with
 * O_DIRECTORY|O_NOFOLLOW and return its fd plus a pointer to the leaf component
 * (the basename, no '/'). The caller does openat(dirfd, leaf, ...) so neither
 * the parent chain nor the final component can be redirected through a planted
 * symlink between operations — the kernel resolves the leaf against the pinned
 * directory inode. Returns -1 on failure (errno set). On success *leaf points
 * into norm, the caller's buffer of norm_cap bytes, which must outlive it.
 *
 * To close the full parent chain (not just the final parent component), the
 * directory is opened by walking it ONE component at a time from the root:
 * each intermediate is opened O_DIRECTORY|O_NOFOLLOW relative to the previously
 * pinned fd, so a symlink planted at ANY ancestor (e.g. swapping "accounts")
 * cannot redirect the descent. A single open() of the whole parent path would
 * only protect the last component.
 */
static int
ngx_autocert_account_open_keydir(ngx_autocert_account_t *acct,
    char *norm, size_t norm_cap, const char **leaf, ngx_uint_t sync_parents)
{
    u_char       *path;
    char         *slash, *comp;
    const char   *rest;
    int           dfd, nfd;

    path = acct->key_path.data;         /* NUL-terminated */

    /* Open the root and split it off the rest of the path via the shared
     * ngx_autocert_split_root(). Do NOT hand-roll a `path[0] == '/'` test
     * here: that spelling is only correct on POSIX, and on win32 it
     * misclassifies an ordinary absolute path like "D:/store" as relative,
     * so the walk starts at "." and dies trying to open a "D:" component --
     * surfacing as ERROR_GEN_FAILURE ("31: A device attached to the system
     * is not functioning"), which reads like hardware but means "no such
     * path". split_root's win32 arm classifies the drive/UNC root and opens
     * it with NtCreateFile; its POSIX arm is the byte-identical
     * open("/")/open(".") passthrough this code used to do inline.
     *
     * `comp` -- and the *leaf handed back to the caller -- point INTO `norm`,
     * which split_root fills. `norm` is therefore the CALLER's buffer, not a
     * local: a stack-local here would leave *leaf dangling the moment this
     * function returns, and the caller dereferences it immediately. */
    dfd = ngx_autocert_split_root((const char *) path, norm, norm_cap,
                                  &rest);
    if (dfd == -1) {
        ngx_err_t  err = ngx_errno;

        ngx_log_error(NGX_LOG_ERR, acct->log, err,
                      "autocert: open store root failed");
        ngx_set_errno(err);
        return -1;
    }
    comp = (char *) rest;

    /* Walk each "/"-separated directory component, pinning as we go. The final
     * component (after the last '/') is the leaf the caller opens itself. */
    for ( ;; ) {
        slash = strchr(comp, '/');
        if (slash == NULL) {
            /* comp is the leaf (the key filename). dfd is its pinned parent.
             * It points into `norm`, which the caller-visible *leaf now
             * aliases -- see the contract note on this function. */
            *leaf = comp;
            return dfd;
        }

        if (slash == comp) {            /* empty component ("//") — skip */
            comp = slash + 1;
            continue;
        }

        *slash = '\0';                  /* temporarily isolate this component */
        nfd = ngx_autocert_openat(dfd, comp,
                     O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        {
            ngx_err_t    err = ngx_errno;
            const char  *step = "open";

            *slash = '/';               /* restore `norm` before any return */
            if (nfd != -1 && sync_parents) {
                while (ngx_autocert_fsync_dir(dfd) != 0) {
                    if (ngx_autocert_err_is_intr(ngx_errno)) {
                        continue;
                    }
                    err = ngx_errno;
                    step = "sync of the parent";
                    (void) ngx_autocert_close(nfd);
                    nfd = -1;
                    break;
                }
            }
            (void) ngx_autocert_close(dfd);
            if (nfd == -1) {
                ngx_str_t  name;

                name.data = (u_char *) comp;
                name.len = slash - comp;
                ngx_log_error(NGX_LOG_ERR, acct->log, err,
                              "autocert: open or sync key dir component "
                              "failed: %s \"%V\"", step, &name);
                ngx_set_errno(err);
                return -1;
            }
        }
        dfd = nfd;
        comp = slash + 1;
    }
}


/* Copy an ngx_str_t value into the bootstrap pool (the source aliases a
 * per-request pool that is freed when that request completes). */
static ngx_int_t
ngx_autocert_account_dup(ngx_autocert_account_t *acct, ngx_str_t *dst,
    ngx_str_t *src)
{
    dst->data = ngx_pnalloc(acct->pool, src->len);
    if (dst->data == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(dst->data, src->data, src->len);
    dst->len = src->len;
    return NGX_OK;
}


ngx_int_t
ngx_autocert_account_register(ngx_autocert_account_t *acct)
{
    /* Reset run state so a reused acct struct can't suppress the terminal
     * handler or surface a stale kid. (The caller is expected to pcalloc it,
     * but don't depend on that.) */
    acct->done = 0;
    acct->register_retried = 0;
    /* Another host may have registered this key already. Ask first, so that
     * an EAB credential, which may be good for one use, is not spent. */
    acct->lookup = acct->fixed_pem.len != 0 && acct->eab_kid.len != 0;
    acct->rollover_attempted = 0;
    acct->retry_after = 0;
    acct->answered = 0;
    acct->lookup_only = 0;
    acct->profile_warned = 0;
    acct->key = NULL;
    acct->recovery = NULL;
    ngx_str_null(&acct->kid);
    ngx_str_null(&acct->new_nonce_url);
    ngx_str_null(&acct->new_account_url);
    ngx_str_null(&acct->key_change_url);
    ngx_str_null(&acct->renewal_info_url);
    ngx_str_null(&acct->nonce);

    acct->pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, acct->log);
    if (acct->pool == NULL) {
        return NGX_ERROR;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, acct->log, 0,
                   "autocert: account register start, directory \"%V\"",
                   &acct->directory_url);

    if (ngx_autocert_account_load_key(acct) != NGX_OK) {
        ngx_autocert_account_free(acct);
        return NGX_ERROR;
    }

    /* Step 1: fetch the directory to discover the endpoint URLs. */
    {
        ngx_str_t  get = ngx_string("GET");
        ngx_str_t  empty = ngx_null_string;

        if (ngx_autocert_account_start(acct, &get, &acct->directory_url,
                                       &empty, &empty,
                                       ngx_autocert_account_directory_done)
            != NGX_OK)
        {
            /* key was already loaded/generated above — free it too */
            ngx_autocert_account_free(acct);
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/*
 * With "autocert_account_key": parse the key read at configuration load
 * (fixed_pem) and touch no file. Otherwise load the account key from
 * <key_path>, or generate + persist one if the file is absent. Stored as
 * unencrypted PKCS#8 PEM with 0600 perms (helper is the only reader). On any
 * error returns NGX_ERROR.
 */
static ngx_int_t
ngx_autocert_account_load_key(ngx_autocert_account_t *acct)
{
    int                              dfd, fd, next_fd = -1;
    int                              flags = O_RDONLY | O_NOFOLLOW
                                            | O_NONBLOCK | O_CLOEXEC;
    const char                      *leaf;
    ngx_file_uniq_t                  key_ino = 0;
    ngx_int_t                        rc = NGX_ERROR;
    ngx_autocert_account_recovery_t  *recovery;
    char                             norm[NGX_MAX_PATH];

    if (acct->fixed_pem.len != 0) {
        if (ngx_autocert_account_parse_key(acct, "", &acct->fixed_pem,
                                           &acct->key)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
        ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                      "autocert: using account key \"%V\" from "
                      "\"autocert_account_key\"", &acct->key_path);
        return NGX_OK;
    }

    /* Pin the directory through lookup and creation, and keep it through
     * recovery if a pending key exists. Nonblocking opens let fstat reject
     * nonregular files without waiting on them. */
    dfd = ngx_autocert_account_open_keydir(acct, norm, sizeof(norm), &leaf, 0);
    if (dfd == -1) {
        return NGX_ERROR;
    }

    fd = ngx_autocert_openat(dfd, leaf, flags);
    if (fd == -1 && ngx_errno != NGX_ENOENT) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: open account key \"%V\" failed",
                      &acct->key_path);
        goto done;
    }

    next_fd = ngx_autocert_openat(dfd, NGX_AUTOCERT_ACCOUNT_KEY_NEXT,
                                  flags);
    if (next_fd == -1 && ngx_errno != NGX_ENOENT) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: open pending account key \"%V.next\" failed",
                      &acct->key_path);
        goto done;
    }

    /* A prior process may have stopped before it published a new key. The CA
     * never saw the staged one. Only the driver singleton reaches this path,
     * so no live writer can own it now. Its permissions do not matter: on
     * Windows they are open until fchmod, and a file left there would block
     * every new key. */
    {
        ngx_autocert_stat_t  stage;

        if (ngx_autocert_fstatat(dfd, NGX_AUTOCERT_ACCOUNT_KEY_STAGE, &stage,
                                AT_SYMLINK_NOFOLLOW) == 0
            && S_ISREG(stage.st_mode)
            && ngx_autocert_owner_check_at(dfd, NGX_AUTOCERT_ACCOUNT_KEY_STAGE,
                                           &stage, acct->log) == NGX_OK)
        {
            if (ngx_autocert_unlinkat(dfd, NGX_AUTOCERT_ACCOUNT_KEY_STAGE, 0)
                != 0)
            {
                ngx_log_error(NGX_LOG_WARN, acct->log, ngx_errno,
                              "autocert: remove leftover account key stage \""
                              NGX_AUTOCERT_ACCOUNT_KEY_STAGE "\" failed");
            }
        }
    }

    if (fd == -1) {
        if (next_fd != -1) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: pending account key has no account.key");
            goto done;
        }

        /* absent -> generate + persist into the SAME pinned dir fd. Runs
         * only when the key file is missing (once per CA key dir, not per
         * renewal), synchronously on the event loop; RSA can block the
         * worker noticeably, so make that stall attributable. The
         * terminal "generated + saved" NOTICE is logged by
         * ngx_autocert_account_save_key(). */
        ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                      "autocert: generating account key \"%V\" "
                      "(key_type %ui), this may block the worker briefly",
                      &acct->key_path, acct->key_type);
        acct->key = ngx_http_autocert_key_generate(acct->key_type);
        if (acct->key == NULL) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key generation failed");
            goto done;
        }
        if (ngx_autocert_account_save_key(acct, dfd, leaf, acct->key, NULL)
            != NGX_OK)
        {
            goto done;
        }
    } else {
        if (ngx_autocert_account_read_key(acct, fd, "", &acct->key, &key_ino,
                                          NULL) != NGX_OK)
        {
            goto done;
        }

        /*
         * L1: generated account keys are P-384. A parsed EC key on another
         * supported curve is grandfathered. ML-DSA-65 has no EC curve.
         */
        {
            const char  *curve = ngx_http_autocert_key_curve_name(acct->key);

            if (curve != NULL && ngx_strcmp(curve, "P-384") != 0) {
                ngx_log_error(
                    NGX_LOG_WARN, acct->log, 0,
                    "autocert: account key \"%V\" is %s, not the expected "
                    "P-384; grandfathered — rotate it to P-384",
                    &acct->key_path, curve);
            }
        }

        ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                      "autocert: loaded account key from \"%V\"",
                      &acct->key_path);
    }

    if (next_fd != -1) {
        recovery = ngx_pcalloc(acct->pool, sizeof(*recovery));
        if (recovery == NULL) {
            goto done;
        }
        if (ngx_autocert_account_read_key(acct, next_fd, ".next",
                                        &recovery->next_key,
                                        &recovery->next_ino,
                                        &recovery->rollover_kid) != NGX_OK)
        {
            goto done;
        }

        if (recovery->rollover_kid.len != 0
            && !EVP_PKEY_is_a(recovery->next_key, "ML-DSA-65"))
        {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: marked pending key is not ML-DSA-65");
            ngx_http_autocert_key_free(recovery->next_key);
            goto done;
        }

        recovery->dfd = dfd;
        recovery->key_ino = key_ino;
        recovery->from_disk = 1;
        acct->kid = recovery->rollover_kid;
        acct->recovery = recovery;
        dfd = -1;
    }

    rc = NGX_OK;

done:
    if (next_fd != -1) {
        (void) ngx_autocert_close(next_fd);
    }
    if (fd != -1) {
        (void) ngx_autocert_close(fd);
    }
    if (dfd != -1) {
        (void) ngx_autocert_close(dfd);
    }
    return rc;
}


/*
 * The pending PEM may carry the original public account URL. An old-key
 * match cannot disprove a delayed CA-side change after a request was sent.
 * Mark before sending, under the same durability boundary as the new key.
 * Unmarked files keep the existing recovery rules.
 */
static ngx_int_t
ngx_autocert_account_read_marker(ngx_autocert_account_t *acct, ngx_str_t *pem,
    ngx_str_t *kid)
{
    size_t    tag = sizeof(NGX_AUTOCERT_ROLLOVER_TAG) - 1;
    size_t    prefix = sizeof(NGX_AUTOCERT_ROLLOVER_TAG
                              NGX_AUTOCERT_ROLLOVER_VERSION) - 1;
    ngx_str_t url;
    u_char   *end;

    ngx_str_null(kid);
    if (pem->len < tag
        || ngx_memcmp(pem->data, NGX_AUTOCERT_ROLLOVER_TAG, tag) != 0)
    {
        return NGX_OK;
    }

    if (pem->len <= prefix
        || ngx_memcmp(pem->data + tag, NGX_AUTOCERT_ROLLOVER_VERSION,
                      prefix - tag) != 0)
    {
        return NGX_ERROR;
    }

    url.data = pem->data + prefix;
    end = ngx_strlchr(url.data, pem->data + pem->len, '\n');
    if (end == NULL) {
        return NGX_ERROR;
    }
    url.len = end - url.data;
    if (!ngx_autocert_account_json_safe(&url)
        || !ngx_autocert_acme_same_origin(acct->pool, &url,
                                          &acct->directory_url))
    {
        return NGX_ERROR;
    }

    return ngx_autocert_account_dup(acct, kid, &url);
}


/*
 * Check the open key file and read it into memory of its own, not from a pool.
 * The caller releases it with ngx_autocert_account_free_pem().
 */
static ngx_int_t
ngx_autocert_account_read_pem(ngx_autocert_account_t *acct, int fd,
    const char *suffix, ngx_str_t *pem, ngx_file_uniq_t *ino)
{
    ssize_t    n;
    size_t     off;
    ngx_int_t  owner;

    {
        ngx_autocert_stat_t  st;

        if (ngx_autocert_fstat(fd, &st) == -1) {
            ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                          "autocert: fstat account key \"%V%s\" failed",
                          &acct->key_path, suffix);
            return NGX_ERROR;
        }

        /* Account keys must be regular files without group/other access. */
        if (!S_ISREG(st.st_mode)) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key \"%V%s\" is not a regular "
                          "file",
                          &acct->key_path, suffix);
            return NGX_DECLINED;
        }
        /* After the type: the size of a FIFO or directory says nothing. */
        if (st.st_size <= 0 || st.st_size > NGX_AUTOCERT_ACCOUNT_KEY_LIMIT) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key \"%V%s\" bad size",
                          &acct->key_path, suffix);
            return NGX_DECLINED;
        }
        if (st.st_mode & (S_IRWXG | S_IRWXO)) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key \"%V%s\" has group/other "
                          "permissions (use 0600 or 0400)", &acct->key_path,
                          suffix);
            return NGX_DECLINED;
        }
        owner = ngx_autocert_owner_check(fd, &st, acct->log);
        if (owner != NGX_OK) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key \"%V%s\" %s",
                          &acct->key_path, suffix,
                          owner == NGX_DECLINED
                          ? "is not owned by the helper user"
                          : "refused: its owner could not be checked");
            return owner;
        }
        pem->len = (size_t) st.st_size;
        *ino = st.st_ino;
    }

    pem->data = ngx_alloc(pem->len, acct->log);
    if (pem->data == NULL) {
        return NGX_ERROR;
    }

    for (off = 0; off < pem->len; /* void */) {
        n = ngx_autocert_read(fd, pem->data + off, pem->len - off);

        if (n < 0) {
            if (ngx_autocert_err_is_intr(ngx_errno)) {
                continue;
            }
            ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                          "autocert: read account key \"%V%s\" failed",
                          &acct->key_path, suffix);
            ngx_autocert_account_free_pem(pem);
            return NGX_ERROR;
        }
        if (n == 0) {
            break;                    /* short read -> length mismatch below */
        }
        off += (size_t) n;
    }
    n = (ssize_t) off;

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, acct->log, 0,
                   "autocert: read account key PEM from \"%V%s\", %z bytes",
                   &acct->key_path, suffix, n);

    if (n != (ssize_t) pem->len) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: short read on account key \"%V%s\"",
                      &acct->key_path, suffix);
        /* pem->len still holds the allocation extent, not the partial fill
         * length, but the whole buffer was freshly allocated for this read
         * and never held anything else, so wiping the full extent covers
         * whatever bytes did land before the short read. */
        ngx_autocert_account_free_pem(pem);
        return NGX_ERROR;
    }

    return NGX_OK;
}


void
ngx_autocert_account_free_pem(ngx_str_t *pem)
{
    if (pem->data != NULL) {
        ngx_http_autocert_cleanse(pem);
        ngx_free(pem->data);
    }
    ngx_str_null(pem);
}


static ngx_int_t
ngx_autocert_account_parse_key(ngx_autocert_account_t *acct,
    const char *suffix, ngx_str_t *pem, EVP_PKEY **key)
{
    /* key_from_pem returns NGX_OK only after assigning a non-NULL *key;
     * the second guard is unreachable with that contract, but fails closed
     * if a future key parser violates it. */
    if (ngx_http_autocert_key_from_pem(pem, key) != NGX_OK || *key == NULL) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: parse account key \"%V%s\" failed",
                      &acct->key_path, suffix);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_autocert_account_read_key(ngx_autocert_account_t *acct, int fd,
    const char *suffix, EVP_PKEY **key, ngx_file_uniq_t *ino,
    ngx_str_t *rollover_kid)
{
    ngx_int_t  rc;
    ngx_str_t  pem;

    if (ngx_autocert_account_read_pem(acct, fd, suffix, &pem, ino) != NGX_OK) {
        return NGX_ERROR;
    }

    if (rollover_kid != NULL
        && ngx_autocert_account_read_marker(acct, &pem, rollover_kid) != NGX_OK)
    {
        ngx_autocert_account_free_pem(&pem);
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: invalid pending account rollover marker");
        return NGX_ERROR;
    }

    rc = ngx_autocert_account_parse_key(acct, suffix, &pem, key);
    ngx_autocert_account_free_pem(&pem);

    return rc;
}


static ngx_int_t
ngx_autocert_account_check_pem_inline(ngx_autocert_account_t *acct,
    ngx_str_t *pem)
{
    EVP_PKEY  *key = NULL;

    if (ngx_autocert_account_parse_key(acct, "", pem, &key) != NGX_OK) {
        return NGX_DECLINED;
    }

    ngx_http_autocert_key_free(key);
    return NGX_OK;
}


/*
 * Whether the key can be used. OpenSSL leaves the private number in freed
 * memory when it parses a key, and every worker gets a copy of the master's
 * memory. On Unix, initial configuration and master reloads parse the key in
 * a child process whose memory goes with it.
 * Returns NGX_DECLINED for a key that cannot be used, NGX_ERROR when that
 * could not be found out; the reason is logged. The parser does not tell a
 * lack of memory from a bad key, so the former is NGX_DECLINED too; the key
 * is refused either way.
 */
static ngx_int_t
ngx_autocert_account_check_pem(ngx_autocert_account_t *acct, ngx_str_t *pem)
{
#if (NGX_WIN32)

    /* Each Windows process reads the file as it loads the configuration. */
    return ngx_autocert_account_check_pem_inline(acct, pem);
#else
    int                status;
    pid_t              pid, rc;
    sigset_t           set, omask;
    ngx_err_t          err;
    ngx_flag_t         changed_action;
    const char        *failed;
    struct sigaction   sa, osa;
    EVP_PKEY          *key = NULL;

    /* A live single process can have threads and handles ACME signing itself.
     * nginx publishes its first configured cycle after startup checks. */
    if (ngx_process == NGX_PROCESS_SINGLE && ngx_cycle != NULL
        && !ngx_is_init_cycle(ngx_cycle))
    {
        return ngx_autocert_account_check_pem_inline(acct, pem);
    }

    /* A SIGCHLD handler can take the result on a reload. Blocking delivery
     * does not stop an ignored signal or SA_NOCLDWAIT from auto-reaping. */
    ngx_memzero(&sa, sizeof(struct sigaction));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    sigemptyset(&set);
    sigaddset(&set, SIGCHLD);

    if (sigaction(SIGCHLD, NULL, &osa) == -1
        || sigprocmask(SIG_BLOCK, &set, &omask) == -1)
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: blocking SIGCHLD failed, account key \"%V\" "
                      "is not checked", &acct->key_path);
        return NGX_ERROR;
    }
    status = 0;
    err = 0;
    failed = NULL;
    changed_action = osa.sa_handler == SIG_IGN;
#ifdef SA_NOCLDWAIT
    changed_action |= (osa.sa_flags & SA_NOCLDWAIT) != 0;
#endif
    if (changed_action && sigaction(SIGCHLD, &sa, NULL) == -1) {
        err = ngx_errno;
        failed = "setting SIGCHLD disposition";
        changed_action = 0;
        goto restore_signals;
    }

    pid = fork();

    if (pid == 0) {
        _exit(ngx_autocert_account_parse_key(acct, "", pem, &key) == NGX_OK
              ? 0 : 1);
    }

    if (pid == -1) {
        err = ngx_errno;
        failed = "fork()";

    } else {
        do {
            rc = waitpid(pid, &status, 0);
            err = ngx_errno;
        } while (rc == -1 && err == NGX_EINTR);

        if (rc == -1) {
            failed = "waitpid()";
        }
    }

restore_signals:

    if (changed_action && sigaction(SIGCHLD, &osa, NULL) == -1) {
        err = ngx_errno;
        failed = "restoring SIGCHLD disposition";
    }
    if (sigprocmask(SIG_SETMASK, &omask, NULL) == -1) {
        err = ngx_errno;
        failed = "restoring the signal mask";
    }

    if (failed != NULL) {
        ngx_log_error(NGX_LOG_ERR, acct->log, err,
                      "autocert: %s failed, account key \"%V\" is not checked",
                      failed, &acct->key_path);
        return NGX_ERROR;
    }

    if (WIFEXITED(status) && WEXITSTATUS(status) <= 1) {
        return WEXITSTATUS(status) == 0 ? NGX_OK : NGX_DECLINED;
    }

    ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                  "autocert: the process that checks account key \"%V\" "
                  "ended with %s %d", &acct->key_path,
                  WIFSIGNALED(status) ? "signal" : "code",
                  WIFSIGNALED(status) ? WTERMSIG(status)
                                      : WEXITSTATUS(status));
    return NGX_ERROR;
#endif
}


ngx_int_t
ngx_autocert_account_read_file(ngx_str_t *path, ngx_str_t *pem, ngx_log_t *log)
{
    int                     fd;
    ngx_int_t               rc;
    ngx_file_uniq_t         ino;
    ngx_autocert_account_t  acct;

    /* A nonblocking open lets fstat reject a FIFO without waiting on it. */
    fd = ngx_autocert_open_file_path((char *) path->data,
                                     O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "autocert: open account key \"%V\" failed", path);
        return NGX_DECLINED;
    }

    ngx_memzero(&acct, sizeof(ngx_autocert_account_t));
    acct.log = log;
    acct.key_path = *path;

    rc = ngx_autocert_account_read_pem(&acct, fd, "", pem, &ino);
    (void) ngx_autocert_close(fd);
    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_autocert_account_check_pem(&acct, pem);
    if (rc != NGX_OK) {
        ngx_autocert_account_free_pem(pem);
    }

    return rc;
}


static ngx_int_t
ngx_autocert_account_write(int fd, ngx_str_t *data)
{
    size_t   off;
    ssize_t  n;

    for (off = 0; off < data->len; /* void */) {
        n = ngx_autocert_write(fd, data->data + off, data->len - off);
        if (n <= 0) {
            if (n < 0 && ngx_autocert_err_is_intr(ngx_errno)) {
                continue;
            }

            if (n == 0) {
                /* no progress sets no error code: do not log a stale one */
                ngx_set_errno(0);
            }

            return NGX_ERROR;
        }

        off += (size_t) n;
    }

    return NGX_OK;
}


/*
 * Give the staged first key its final name, never replacing a key that is
 * there. The key is in place once that name exists: a leftover stage is
 * removed by the next load.
 */
static ngx_int_t
ngx_autocert_account_publish_key(ngx_autocert_account_t *acct, int dfd,
    const char *leaf)
{
    ngx_int_t  rc;

    rc = ngx_autocert_renameat2(dfd, NGX_AUTOCERT_ACCOUNT_KEY_STAGE, dfd, leaf,
                                RENAME_NOREPLACE);

    if (rc == NGX_DECLINED) {
        /* No such rename on this kernel or filesystem. */
        if (ngx_autocert_linkat(dfd, NGX_AUTOCERT_ACCOUNT_KEY_STAGE, dfd, leaf,
                                0) != 0)
        {
            rc = NGX_ERROR;

        } else {
            if (ngx_autocert_unlinkat(dfd, NGX_AUTOCERT_ACCOUNT_KEY_STAGE, 0)
                != 0)
            {
                ngx_log_error(NGX_LOG_WARN, acct->log, ngx_errno,
                              "autocert: remove account key stage failed");
            }
            rc = NGX_OK;
        }
    }

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: publish account key \"%V\" failed",
                      &acct->key_path);
        (void) ngx_autocert_unlinkat(dfd, NGX_AUTOCERT_ACCOUNT_KEY_STAGE, 0);
    }

    return rc;
}


/*
 * Persist the account key. dfd is the caller's pinned parent dir fd and leaf
 * the single-component filename relative to it. The key is written and flushed
 * under the staging name first, so a crash never leaves a partial file under
 * leaf. For a pending key, capture the created inode and require the directory
 * flush to succeed before the caller can submit keyChange. The caller retains
 * ownership of dfd.
 */
static ngx_int_t
ngx_autocert_account_save_key(ngx_autocert_account_t *acct, int dfd,
    const char *leaf, EVP_PKEY *key, ngx_file_uniq_t *pending_ino)
{
    ngx_str_t    pem, marker = ngx_null_string;
    int          fd;
    const char  *write_leaf = NGX_AUTOCERT_ACCOUNT_KEY_STAGE;

    if (pending_ino != NULL) {
        marker.len = sizeof(NGX_AUTOCERT_ROLLOVER_TAG
                            NGX_AUTOCERT_ROLLOVER_VERSION "\n") - 1
                     + acct->kid.len;
        marker.data = ngx_pnalloc(acct->pool, marker.len);
        if (marker.data == NULL) {
            return NGX_ERROR;
        }
        ngx_sprintf(marker.data, NGX_AUTOCERT_ROLLOVER_TAG
                    NGX_AUTOCERT_ROLLOVER_VERSION "%V\n", &acct->kid);
    }

    if (ngx_http_autocert_key_to_pem(acct->pool, key, &pem) != NGX_OK) {
        /* The only exit between the "generating account key" NOTICE and the
         * terminal "generated + saved" one that logged nothing at all. */
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: serialize account key \"%V\" to PEM failed",
                      &acct->key_path);
        return NGX_ERROR;
    }

    if (pending_ino != NULL
        && marker.len + pem.len > NGX_AUTOCERT_ACCOUNT_KEY_LIMIT)
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: pending account key \"%V\" with its "
                      "rollover marker exceeds %uz bytes", &acct->key_path,
                      (size_t) NGX_AUTOCERT_ACCOUNT_KEY_LIMIT);
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, acct->log, 0,
                   "autocert: persisting account key to \"%V\", %uz PEM bytes",
                   &acct->key_path, pem.len);

    /*
     * Exclusive create at 0600, no symlink follow: never world-readable, never
     * write into an existing file, never be redirected through a planted
     * symlink at the leaf (parent chain is pinned by dfd). The load removed a
     * stage left by a crash, so if the file exists now (race) we bail.
     */
    fd = ngx_autocert_openat_mode(dfd, write_leaf,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: create account key stage \""
                      NGX_AUTOCERT_ACCOUNT_KEY_STAGE "\" for \"%V\" failed",
                      &acct->key_path);
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    /*
     * Force the perms rather than trusting the create mode. On POSIX a umask
     * only removes bits: this restores owner bits under a restrictive one. On
     * win32 mode 0600 already creates the file with an owner-only DACL;
     * ngx_autocert_fchmod() sets the final one, whose rights follow the mode.
     * Same placement as ngx_autocert_order_write_tmp_at().
     */
    if (ngx_autocert_fchmod(fd, 0600) == -1) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: fchmod account key \"%V\" failed",
                      &acct->key_path);
        ngx_autocert_close(fd);
        (void) ngx_autocert_unlinkat(dfd, write_leaf, 0);
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    if (ngx_autocert_account_write(fd, &marker) != NGX_OK
        || ngx_autocert_account_write(fd, &pem) != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: write account key \"%V\" failed",
                      &acct->key_path);
        ngx_autocert_close(fd);
        (void) ngx_autocert_unlinkat(dfd, write_leaf, 0);
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    /* Last use of the key PEM: it is now on disk. Wipe the pool copy before
     * any of the exits below — the account pool is long-lived, so leaving it
     * there would keep the private key readable for the worker's lifetime.
     * Placed after the write loop rather than at each return so every exit
     * path from here on is covered by construction. */
    ngx_http_autocert_cleanse(&pem);

    /* Durably persist before the key gets its final name: the load path only
     * regenerates on ENOENT, so a zero/partial key there would be refused
     * forever. fsync the file (EINTR-retried). */
    while (ngx_autocert_fsync(fd) != 0) {
        if (ngx_autocert_err_is_intr(ngx_errno)) {
            continue;
        }
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: fsync account key \"%V\" failed",
                      &acct->key_path);
        ngx_autocert_close(fd);
        (void) ngx_autocert_unlinkat(dfd, write_leaf, 0);
        return NGX_ERROR;
    }

    if (pending_ino != NULL) {
        ngx_autocert_stat_t  st;

        if (ngx_autocert_fstat(fd, &st) == -1) {
            ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                          "autocert: stat pending account key failed: \"%V\"",
                          &acct->key_path);
            (void) ngx_autocert_close(fd);
            (void) ngx_autocert_unlinkat(dfd, write_leaf, 0);
            return NGX_ERROR;
        }

        *pending_ino = st.st_ino;
    }

    if (ngx_autocert_close(fd) == -1) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: close account key \"%V\" failed",
                      &acct->key_path);
        (void) ngx_autocert_unlinkat(dfd, write_leaf, 0);
        return NGX_ERROR;
    }

    if (pending_ino != NULL) {
        /* Hardlink publication is atomic and refuses an existing .next. The
         * CA cannot see an incomplete pending key through its final name. */
        if (ngx_autocert_linkat(dfd, write_leaf, dfd, leaf, 0) != 0) {
            ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                          "autocert: publish pending account key failed");
            (void) ngx_autocert_unlinkat(dfd, write_leaf, 0);
            return NGX_ERROR;
        }
        if (ngx_autocert_unlinkat(dfd, write_leaf, 0) != 0) {
            ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                          "autocert: remove pending key stage failed");
            (void) ngx_autocert_unlinkat(dfd, leaf, 0);
            return NGX_ERROR;
        }

    } else if (ngx_autocert_account_publish_key(acct, dfd, leaf) != NGX_OK) {
        return NGX_ERROR;
    }

    /* The initial key keeps its best-effort directory flush. A rollover
     * must have a durable pending name before the CA can switch keys. */
    while (ngx_autocert_fsync_dir(dfd) != 0) {
        if (ngx_autocert_err_is_intr(ngx_errno)) {
            continue;
        }
        if (pending_ino != NULL) {
            ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                          "autocert: fsync pending account key directory "
                          "failed");
            (void) ngx_autocert_unlinkat(dfd, leaf, 0);
            return NGX_ERROR;
        }

        ngx_log_error(NGX_LOG_WARN, acct->log, ngx_errno,
                      "autocert: fsync key dir failed (best-effort)");
        break;
    }

    if (pending_ino != NULL) {
        return NGX_OK;
    }

    ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                  "autocert: generated + saved account key \"%V\"",
                  &acct->key_path);
    return NGX_OK;
}


/*
 * Allocate a per-step request on its own pool and launch it. The pool is
 * req->pool, req->data is the account; the step handler destroys the pool
 * after copying out what it needs.
 */
static ngx_int_t
ngx_autocert_account_start(ngx_autocert_account_t *acct, ngx_str_t *method,
    ngx_str_t *url, ngx_str_t *body, ngx_str_t *ctype,
    ngx_autocert_acme_handler_pt handler)
{
    ngx_pool_t                   *pool;
    ngx_autocert_acme_request_t  *req;
    ngx_uint_t                    answered;

    pool = ngx_create_pool(NGX_MIN_POOL_SIZE, acct->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    req = ngx_pcalloc(pool, sizeof(ngx_autocert_acme_request_t));
    if (req == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    req->client = acct->client;
    req->pool = pool;
    req->log = acct->log;
    req->method = *method;
    req->url = *url;
    req->body = *body;
    req->content_type = *ctype;
    req->handler = handler;
    req->data = acct;

    /* Until this request gets a reply, the CA has not answered. One that is
     * not sent says nothing about the CA. */
    answered = acct->answered;
    acct->answered = 0;

    if (ngx_autocert_acme_request(req) != NGX_OK) {
        acct->answered = answered;
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* Note for the driver's retry delay whether the CA answered, and the longest
 * delay an error response asked for: of this bootstrap, or the one that said
 * that the account is lost. */
static void
ngx_autocert_account_note_reply(ngx_autocert_account_t *acct,
    ngx_autocert_acme_request_t *req)
{
    ngx_str_t  *ra;
    ngx_int_t   secs;

    /* The request that post_fail() makes up has no status, or the 429 of a
     * newNonce answer already noted here. It must not hide that answer. */
    if (req->status != 0) {
        acct->answered = 1;
    }

    if (req->status < 400) {
        return;
    }

    ra = ngx_autocert_acme_header(req, "Retry-After");
    if (ra == NULL) {
        return;
    }

    secs = ngx_autocert_order_retry_delay(ra, ngx_time());
    if (secs != NGX_ERROR && secs > acct->retry_after) {
        acct->retry_after = secs;
    }
}


static void
ngx_autocert_account_directory_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_uint_t                  status;
    ngx_autocert_account_t     *acct = req->data;
    ngx_autocert_json_value_t  *root, *meta, *required;
    ngx_str_t                   nn, na, kc, ri;
    ngx_str_t                   scheme = ngx_string("https://");
    ngx_int_t                   ok = NGX_ERROR;

    ngx_autocert_account_note_reply(acct, req);

    if (rc == NGX_OK && req->status == 200) {
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        if (root != NULL
            && ngx_autocert_json_object_str(root, "newNonce", &nn) == NGX_OK
            && ngx_autocert_json_object_str(root, "newAccount", &na) == NGX_OK
            && nn.len > scheme.len
            && na.len > scheme.len
            && ngx_strncasecmp(nn.data, scheme.data, scheme.len) == 0
            && ngx_strncasecmp(na.data, scheme.data, scheme.len) == 0
            && ngx_autocert_account_dup(acct, &acct->new_nonce_url, &nn)
               == NGX_OK
            && ngx_autocert_account_dup(acct, &acct->new_account_url, &na)
               == NGX_OK)
        {
            ok = NGX_OK;
            meta = ngx_autocert_json_object_get(root, "meta");
            required = ngx_autocert_json_object_get(meta,
                                                   "externalAccountRequired");
            if (acct->recovery == NULL && acct->eab_kid.len == 0
                && required != NULL && required->type == NGX_AUTOCERT_JSON_BOOL
                && required->u.boolean)
            {
                ngx_str_t  ca = ngx_autocert_acme_log_url(req->pool,
                                                        &acct->directory_url);

                acct->lookup_only = 1;
                ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                              "autocert: CA \"%V\" requires External Account "
                              "Binding (EAB) to register an account; "
                              "autocert_eab_kid and autocert_eab_hmac_key are "
                              "unset, checking for an existing account", &ca);
            }

            if (acct->rollover
                && ngx_autocert_json_object_str(root, "keyChange", &kc)
                   == NGX_OK
                && ngx_autocert_account_json_safe(&kc)
                && ngx_autocert_acme_same_origin(req->pool, &kc,
                                                 &acct->directory_url)
                /* The URL is sent as the request target and signed as is.
                 * An origin-form target has no fragment and only valid
                 * escapes (RFC 9112 3.2.1, RFC 3986 2.1), and a server may
                 * drop dot segments. Like a missing keyChange, any other
                 * URL leaves rollover off for this CA. */
                && ngx_autocert_account_url_comparable(&kc))
            {
                /* Without memory for it, fail and retry: the CA has the
                 * endpoint, so rollover is not off. */
                ok = ngx_autocert_account_dup(acct, &acct->key_change_url,
                                              &kc);
            }

            /* PQC-11c: RFC 9773 renewalInfo, optional. The CertID is
             * appended as a path segment and the GET goes through the
             * origin-pinned client, so the URL must use an allowed origin
             * and carry no query. Anything else leaves ARI off for this
             * CA; the local renewal window still applies. */
            if (ngx_autocert_json_object_str(root, "renewalInfo", &ri)
                   == NGX_OK
                && ngx_autocert_account_json_safe(&ri)
                && ngx_strlchr(ri.data, ri.data + ri.len, '?') == NULL
                && ngx_autocert_acme_url_allowed(acct->client, req->pool, &ri)
                && ngx_autocert_account_url_comparable(&ri))
            {
                /* As for keyChange: the CA has ARI, so do not run without. */
                if (ngx_autocert_account_dup(acct, &acct->renewal_info_url,
                                             &ri)
                    != NGX_OK)
                {
                    ok = NGX_ERROR;
                }
            }
        }
    }

    status = req->status;
    ngx_destroy_pool(req->pool);

    if (ok != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: ACME directory missing/invalid endpoints, "
                      "or out of memory (rc %i, status %ui)", rc, status);
        ngx_autocert_account_finish(acct, NGX_ERROR);
        return;
    }

    /* Step 2: GET newNonce; the value comes back as the Replay-Nonce header. */
    {
        ngx_str_t  get = ngx_string("GET");
        ngx_str_t  empty = ngx_null_string;

        if (ngx_autocert_account_start(acct, &get, &acct->new_nonce_url,
                                       &empty, &empty,
                                       ngx_autocert_account_nonce_done)
            != NGX_OK)
        {
            ngx_autocert_account_finish(acct, NGX_ERROR);
        }
    }
}


static void
ngx_autocert_account_nonce_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_uint_t               status;
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *nonce;
    ngx_int_t                ok = NGX_ERROR;

    ngx_autocert_account_note_reply(acct, req);

    /* newNonce replies 200 (HEAD) or 204 (GET); either way the nonce is in the
     * Replay-Nonce header. */
    if (rc == NGX_OK && (req->status == 200 || req->status == 204)) {
        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL && nonce->len > 0
            && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
        {
            ok = NGX_OK;
        }
    }

    status = req->status;
    ngx_destroy_pool(req->pool);

    if (ok != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: no Replay-Nonce from newNonce, or an "
                      "unusable one (rc %i, status %ui)", rc, status);
        ngx_autocert_account_finish(acct, NGX_ERROR);
        return;
    }

    /* Step 3: POST newAccount. */
    if (ngx_autocert_account_post_account(acct) != NGX_OK) {
        ngx_autocert_account_finish(acct, NGX_ERROR);
    }
}

/*
 * Build the External Account Binding object (RFC 8555 §7.3.4): a flattened-JSON
 * JWS whose protected header is
 * {"alg":"HS256","kid":<eab_kid>,"url":<newAccount URL>}, whose payload is the
 * account-key public JWK (the SAME `jwk` string the outer newAccount request
 * embeds), and whose signature is HMAC-SHA256 over
 * "<b64(protected)>.<b64(payload)>" keyed by the base64url-decoded CA HMAC key.
 * Emits the JWS JSON into *out (acct->pool). Caller splices it into the
 * newAccount payload as "externalAccountBinding".
 */
static ngx_int_t
ngx_autocert_account_build_eab(ngx_autocert_account_t *acct, ngx_str_t *jwk,
    ngx_str_t *out)
{
    ngx_str_t   protected, hmac_key, b64_protected, b64_payload, signing_input;
    ngx_str_t   mac, b64_sig;
    u_char     *p;
    size_t      size;
    ngx_int_t   rc = NGX_ERROR;

    ngx_str_null(&hmac_key);

    /* eab_kid is operator-supplied but lands inside the signed protected JSON;
     * new_account_url is server-supplied and already json_safe-checked by the
     * caller. Reject quote/backslash/control in the kid the same way. */
    if (!ngx_autocert_account_json_safe(&acct->eab_kid)) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: unsafe character in autocert_eab_kid");
        return NGX_ERROR;
    }

    /* decode the base64url HMAC key handed out by the CA. */
    if (ngx_http_autocert_base64url_decode(acct->pool, &acct->eab_hmac_key,
                                           &hmac_key)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: autocert_eab_hmac_key is not valid base64url");
        return NGX_ERROR;
    }
    if (hmac_key.len == 0) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: autocert_eab_hmac_key decodes to zero bytes");
        return NGX_ERROR;
    }

    /* From here on hmac_key holds the CA's raw EAB secret in pool memory that
     * is not freed until the account pool dies. Every exit below goes through
     * `done:` so the secret is cleansed on the error paths too, not only on
     * success. */

    /* protected = {"alg":"HS256","kid":"<kid>","url":"<newAccount url>"} */
    size = sizeof("{\"alg\":\"HS256\",\"kid\":\"\",\"url\":\"\"}") - 1
           + acct->eab_kid.len + acct->new_account_url.len;
    protected.data = ngx_pnalloc(acct->pool, size);
    if (protected.data == NULL) {
        goto done;
    }
    p = ngx_cpymem(protected.data, "{\"alg\":\"HS256\",\"kid\":\"",
                   sizeof("{\"alg\":\"HS256\",\"kid\":\"") - 1);
    p = ngx_cpymem(p, acct->eab_kid.data, acct->eab_kid.len);
    p = ngx_cpymem(p, "\",\"url\":\"", sizeof("\",\"url\":\"") - 1);
    p = ngx_cpymem(p, acct->new_account_url.data, acct->new_account_url.len);
    p = ngx_cpymem(p, "\"}", sizeof("\"}") - 1);
    protected.len = p - protected.data;

    if (ngx_http_autocert_base64url_encode(acct->pool, &protected,
                                           &b64_protected)
        != NGX_OK
        || ngx_http_autocert_base64url_encode(acct->pool, jwk, &b64_payload)
           != NGX_OK)
    {
        goto done;
    }

    /* signing input = b64(protected) "." b64(payload) */
    signing_input.len = b64_protected.len + 1 + b64_payload.len;
    signing_input.data = ngx_pnalloc(acct->pool, signing_input.len);
    if (signing_input.data == NULL) {
        goto done;
    }
    p = ngx_cpymem(signing_input.data, b64_protected.data, b64_protected.len);
    *p++ = '.';
    ngx_memcpy(p, b64_payload.data, b64_payload.len);

    if (ngx_http_autocert_hmac_sha256(acct->pool, &hmac_key, &signing_input,
                                      &mac)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: EAB HMAC-SHA256 failed");
        goto done;
    }

    if (ngx_http_autocert_base64url_encode(acct->pool, &mac, &b64_sig)
        != NGX_OK)
    {
        goto done;
    }

    /* {"protected":"<>","payload":"<>","signature":"<>"} */
    size =
        sizeof( "{\"protected\":\"\",\"payload\":\"\",\"signature\":\"\"}" ) -
        1 + b64_protected.len + b64_payload.len + b64_sig.len;
    out->data = ngx_pnalloc(acct->pool, size);
    if (out->data == NULL) {
        goto done;
    }
    p = ngx_cpymem(out->data, "{\"protected\":\"",
                   sizeof("{\"protected\":\"") - 1);
    p = ngx_cpymem(p, b64_protected.data, b64_protected.len);
    p = ngx_cpymem(p, "\",\"payload\":\"", sizeof("\",\"payload\":\"") - 1);
    p = ngx_cpymem(p, b64_payload.data, b64_payload.len);
    p = ngx_cpymem(p, "\",\"signature\":\"", sizeof("\",\"signature\":\"") - 1);
    p = ngx_cpymem(p, b64_sig.data, b64_sig.len);
    p = ngx_cpymem(p, "\"}", sizeof("\"}") - 1);
    out->len = p - out->data;

    rc = NGX_OK;

done:

    /* Last use of the decoded secret is the HMAC-SHA256 above. Wipe it before
     * the account pool outlives this call; `out` carries only the MAC. */
    ngx_http_autocert_cleanse(&hmac_key);

    return rc;
}


/*
 * Build and send the newAccount JWS POST. The protected header carries the
 * public JWK (newAccount is a JWK-signed request, not kid-signed), the alg, the
 * nonce and the target URL. The payload agrees to the ToS, or asks only for an
 * existing account (recovery and the lookup).
 */
static ngx_int_t
ngx_autocert_account_post_account(ngx_autocert_account_t *acct)
{
    ngx_str_t    jwk, protected, jws;
    ngx_str_t    payload = ngx_string("{\"termsOfServiceAgreed\":true}");
    ngx_str_t    ctype = ngx_string("application/jose+json");
    ngx_str_t    eab;
    ngx_str_t    post = ngx_string("POST");
    const char  *alg;
    u_char      *p;
    size_t       size;
    EVP_PKEY    *key = acct->key;

    if (acct->recovery != NULL && acct->recovery->probe_next) {
        key = acct->recovery->next_key;
    }

    alg = ngx_http_autocert_jws_alg(key);
    if (alg == NULL) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: unsupported account key curve");
        return NGX_ERROR;
    }

    if (ngx_http_autocert_jwk_public(acct->pool, key, &jwk) != NGX_OK) {
        return NGX_ERROR;
    }

    /* nonce (Replay-Nonce header) and new_account_url (directory JSON) are
     * server-controlled and spliced verbatim into the signed protected header
     * below; reject `"`/`\`/control bytes here exactly as the kid-signed path
     * does (ngx_autocert_account_send_post), so a hostile response can't break
     * out of or inject into the protected JSON. */
    if (!ngx_autocert_account_json_safe(&acct->nonce)
        || !ngx_autocert_account_json_safe(&acct->new_account_url))
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: unsafe character in ACME nonce or directory "
                      "newAccount URL");
        return NGX_ERROR;
    }

    /*
     * The newAccount payload is onlyReturnExisting for recovery, a fixed-key
     * lookup before registration, or a CA requiring EAB when none is set.
     * Registration sends ToS agreement plus two optional members:
     *  - contact:["mailto:<email>"] (audit LOW) when an account email is set;
     *  - externalAccountBinding:<JWS> (M15, RFC 8555 §7.3.4) when EAB is set.
     * EAB is sent ONLY on newAccount — kid-signed POSTs never carry it. Both
     * the email and new_account_url (json_safe above) land in signed JSON, so
     * the email is json_safe-checked too. Build the payload once with whichever
     * members are present:
     *   {"termsOfServiceAgreed":true[,"contact":[...]]
     *   [,"externalAccountBinding":...]}
     */
    if (acct->recovery != NULL || acct->lookup || acct->lookup_only) {
        ngx_str_set(&payload, "{\"onlyReturnExisting\":true}");

    } else if (acct->email.len != 0 || acct->eab_kid.len != 0) {
        ngx_str_t  contact = ngx_null_string;
        size_t     payload_size;

        if (acct->email.len != 0) {
            if (!ngx_autocert_account_json_safe(&acct->email)) {
                ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                              "autocert: unsafe character in account email");
                return NGX_ERROR;
            }
            contact.data = ngx_pnalloc(acct->pool,
                sizeof(",\"contact\":[\"mailto:\"]") - 1 + acct->email.len);
            if (contact.data == NULL) {
                return NGX_ERROR;
            }
            p = ngx_cpymem(contact.data, ",\"contact\":[\"mailto:",
                           sizeof(",\"contact\":[\"mailto:") - 1);
            p = ngx_cpymem(p, acct->email.data, acct->email.len);
            p = ngx_cpymem(p, "\"]", sizeof("\"]") - 1);
            contact.len = p - contact.data;
        }

        if (acct->eab_kid.len != 0) {
            if (ngx_autocert_account_build_eab(acct, &jwk, &eab) != NGX_OK) {
                return NGX_ERROR;
            }
        } else {
            ngx_str_null(&eab);
        }

        payload_size = sizeof("{\"termsOfServiceAgreed\":true}") - 1
                       + contact.len
                       + (eab.len ? sizeof(",\"externalAccountBinding\":") - 1
                                    + eab.len : 0);
        payload.data = ngx_pnalloc(acct->pool, payload_size);
        if (payload.data == NULL) {
            return NGX_ERROR;
        }
        p = ngx_cpymem(payload.data, "{\"termsOfServiceAgreed\":true",
                       sizeof("{\"termsOfServiceAgreed\":true") - 1);
        if (contact.len) {
            p = ngx_cpymem(p, contact.data, contact.len);
        }
        if (eab.len) {
            p = ngx_cpymem(p, ",\"externalAccountBinding\":",
                           sizeof(",\"externalAccountBinding\":") - 1);
            p = ngx_cpymem(p, eab.data, eab.len);
        }
        *p++ = '}';
        payload.len = p - payload.data;
    }

    /* protected = {"alg":"<alg>","jwk":<jwk>,"nonce":"<nonce>","url":"<url>"}
     */
    size = sizeof("{\"alg\":\"\",\"jwk\":,\"nonce\":\"\",\"url\":\"\"}") - 1
           + ngx_strlen(alg) + jwk.len + acct->nonce.len
           + acct->new_account_url.len;

    protected.data = ngx_pnalloc(acct->pool, size);
    if (protected.data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(protected.data, "{\"alg\":\"", sizeof("{\"alg\":\"") - 1);
    p = ngx_cpymem(p, alg, ngx_strlen(alg));
    p = ngx_cpymem(p, "\",\"jwk\":", sizeof("\",\"jwk\":") - 1);
    p = ngx_cpymem(p, jwk.data, jwk.len);
    p = ngx_cpymem(p, ",\"nonce\":\"", sizeof(",\"nonce\":\"") - 1);
    p = ngx_cpymem(p, acct->nonce.data, acct->nonce.len);
    p = ngx_cpymem(p, "\",\"url\":\"", sizeof("\",\"url\":\"") - 1);
    p = ngx_cpymem(p, acct->new_account_url.data, acct->new_account_url.len);
    p = ngx_cpymem(p, "\"}", sizeof("\"}") - 1);
    protected.len = p - protected.data;

    if (ngx_http_autocert_jws_sign(acct->pool, key, &protected, &payload,
                                   &jws)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: newAccount JWS signing failed");
        return NGX_ERROR;
    }

    return ngx_autocert_account_start(acct, &post, &acct->new_account_url,
                                      &jws, &ctype,
                                      ngx_autocert_account_register_done);
}


/* Check the names against the keys just probed before changing either name. */
static ngx_uint_t
ngx_autocert_account_key_unchanged(int dfd, const char *leaf,
    ngx_file_uniq_t ino, ngx_log_t *log)
{
    ngx_autocert_stat_t  st;

    if (ngx_autocert_fstatat(dfd, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "autocert: stat of \"%s\" failed", leaf);
        return 0;
    }

    return S_ISREG(st.st_mode) && st.st_ino == ino
           && (st.st_mode & (S_IRWXG | S_IRWXO)) == 0
           && ngx_autocert_owner_check_at(dfd, leaf, &st, log) == NGX_OK;
}


/* A same-inode rewrite can change either key without changing the metadata
 * above. Compare both loaded keys with their files before promotion or discard.
 * The .next writer publishes an immutable file; this check also rejects an
 * unexpected in-place edit during the CA lookup. */
static ngx_uint_t
ngx_autocert_account_key_contents_unchanged(ngx_autocert_account_t *acct,
    ngx_uint_t next)
{
    ngx_autocert_account_recovery_t  *recovery = acct->recovery;
    EVP_PKEY                         *key = NULL;
    EVP_PKEY                         *probed;
    ngx_file_uniq_t                   expected_ino;
    ngx_file_uniq_t                   ino;
    ngx_str_t                         kid;
    ngx_uint_t                        same = 0;
    const char                       *leaf, *suffix;
    EVP_PKEY_CTX                     *ctx;
    int                               fd;

    leaf = next ? NGX_AUTOCERT_ACCOUNT_KEY_NEXT : "account.key";
    suffix = next ? ".next" : "";
    expected_ino = next ? recovery->next_ino : recovery->key_ino;
    probed = next ? recovery->next_key : acct->key;
    fd = ngx_autocert_openat(recovery->dfd, leaf,
                            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: open account key \"%V%s\" failed",
                      &acct->key_path, suffix);
        return 0;
    }
    if (ngx_autocert_account_read_key(acct, fd, suffix, &key, &ino,
                                     next ? &kid : NULL) == NGX_OK
        && ino == expected_ino && EVP_PKEY_eq(key, probed) == 1
        && (!next
            || (kid.len == recovery->rollover_kid.len
                && (kid.len == 0
                    || ngx_memcmp(kid.data, recovery->rollover_kid.data,
                                  kid.len) == 0))))
    {
        ctx = EVP_PKEY_CTX_new(key, NULL);
        if (ctx != NULL) {
            same = EVP_PKEY_pairwise_check(ctx) == 1;
            EVP_PKEY_CTX_free(ctx);
        }
        if (!same) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: pairwise check of account key \"%V%s\" "
                          "failed", &acct->key_path, suffix);
        }
    }
    (void) ngx_autocert_close(fd);
    if (key != NULL) {
        ngx_http_autocert_key_free(key);
    }
    return same;
}


/* Keep the directory flush on the bootstrap path before publishing the key. */
static ngx_int_t
ngx_autocert_account_resolve_pending(ngx_autocert_account_t *acct,
    ngx_uint_t promote)
{
    ngx_autocert_account_recovery_t  *recovery = acct->recovery;
    int                              dfd = recovery->dfd;
    ngx_int_t                        rc;

    if (!ngx_autocert_account_key_unchanged(dfd, "account.key",
                                            recovery->key_ino, acct->log)
        || !ngx_autocert_account_key_unchanged(dfd,
                                     NGX_AUTOCERT_ACCOUNT_KEY_NEXT,
                                     recovery->next_ino, acct->log)
        || !ngx_autocert_account_key_contents_unchanged(acct, 0)
        || !ngx_autocert_account_key_contents_unchanged(acct, 1))
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: account key files changed during recovery");
        return NGX_ERROR;
    }

    if (promote) {
#if (NGX_WIN32)
        rc = ngx_autocert_renameat2(dfd, NGX_AUTOCERT_ACCOUNT_KEY_NEXT,
                                    dfd, "account.key", 0);
#else
        rc = renameat(dfd, NGX_AUTOCERT_ACCOUNT_KEY_NEXT, dfd, "account.key");
#endif
    } else {
        rc = ngx_autocert_unlinkat(dfd, NGX_AUTOCERT_ACCOUNT_KEY_NEXT, 0);
    }

    if (rc != 0) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: %s pending account key failed",
                      promote ? "promote" : "discard");
        return NGX_ERROR;
    }

    while (ngx_autocert_fsync_dir(dfd) != 0) {
        if (ngx_autocert_err_is_intr(ngx_errno)) {
            continue;
        }
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: fsync account key directory after recovery "
                      "failed");
        /* The rename/unlink has happened. Keep the CA out of service for
         * this worker so a retry cannot bypass the failed directory flush. */
        return NGX_DECLINED;
    }

    if (promote) {
        ngx_http_autocert_key_free(acct->key);
        acct->key = recovery->next_key;
        recovery->next_key = NULL;
    }

    return NGX_OK;
}


/* Recovery decisions require a single, unambiguous JSON member. The normal
 * registration path retains the shared parser's first-member semantics. */
static ngx_uint_t
ngx_autocert_account_recovery_member(ngx_autocert_json_value_t *root,
    const char *name, const char *value)
{
    ngx_autocert_json_member_t  *m;
    ngx_uint_t                  found = 0;
    size_t                      name_len = ngx_strlen(name);
    size_t                      value_len = ngx_strlen(value);

    if (root == NULL || root->type != NGX_AUTOCERT_JSON_OBJECT) {
        return 0;
    }

    for (m = root->u.members; m != NULL; m = m->next) {
        if (m->name.len != name_len
            || ngx_memcmp(m->name.data, name, name_len) != 0)
        {
            continue;
        }

        if (found || m->value->type != NGX_AUTOCERT_JSON_STRING
            || m->value->u.string.len != value_len
            || ngx_memcmp(m->value->u.string.data, value, value_len) != 0)
        {
            return 0;
        }

        found = 1;
    }

    return found;
}


/* The one header with this name: NGX_DECLINED if absent, NGX_ERROR if it is
 * repeated. */
static ngx_int_t
ngx_autocert_account_single_header(ngx_autocert_acme_request_t *req,
    const char *name, ngx_str_t **value)
{
    ngx_autocert_acme_header_t  *h;
    ngx_uint_t                  i;
    size_t                      len = ngx_strlen(name);

    /* A successful ACME response has an allocated header array: the parser
     * creates it before returning NGX_DONE. NULL is unreachable here after
     * rc == NGX_OK; retain this guard for a future parser contract change. */
    *value = NULL;
    if (req->headers == NULL) {
        return NGX_ERROR;
    }

    h = req->headers->elts;
    for (i = 0; i < req->headers->nelts; i++) {
        if (h[i].name.len == len
            && ngx_strncasecmp(h[i].name.data, (u_char *) name, len) == 0)
        {
            if (*value != NULL) {
                return NGX_ERROR;
            }
            *value = &h[i].value;
        }
    }

    return *value == NULL ? NGX_DECLINED : NGX_OK;
}


static ngx_int_t
ngx_autocert_account_location(ngx_autocert_acme_request_t *req,
    ngx_str_t **loc)
{
    return ngx_autocert_account_single_header(req, "Location", loc);
}


/*
 * Whether ngx_autocert_acme_same_resource() can show that a CA-supplied URL
 * names another resource: every byte is a URI character (RFC 3986 2.2-2.3,
 * '[' and ']' only in the authority), every '%' starts an escape, and there
 * is no fragment or dot segment ("." or "..", in any escaped spelling).
 * Other URLs are not valid URIs or may spell the same resource differently
 * (RFC 3986 3.5, 6.2.2.3), so they prove nothing. The escape, fragment and
 * dot segment rules match the order.c alternate-link guard. Callers check
 * both operands: the stored account URL came from the CA too.
 */
static ngx_uint_t
ngx_autocert_account_url_comparable(ngx_str_t *url)
{
    u_char      *p, *last, *path;
    ngx_uint_t   dots, other;

    last = url->data + url->len;

    for (p = url->data; p < last; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')
              || (*p >= '0' && *p <= '9')
              || (*p != '\0' && ngx_strchr("-._~:/?[]@!$&'()*+,;=%", *p)
                                 != NULL))
            || (*p == '%'
                && (last - p < 3 || ngx_hextoi(p + 1, 2) == NGX_ERROR)))
        {
            return 0;
        }
    }

    /* The caller checked the origin, so the URL starts with "https://". */
    for (path = url->data + sizeof("https://") - 1;
         path < last && *path != '/' && *path != '?';
         path++)
    {
        /* void */
    }

    for (p = path; p < last; p++) {
        if (*p == '[' || *p == ']') {
            return 0;
        }
    }

    p = path;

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


/*
 * An authenticated 200 for a marked pending key proves that the original
 * account already accepts it. An old-key 200 for a marked pair cannot rule
 * out delayed application. Keep both keys while trying to settle that case.
 */
static void
ngx_autocert_account_recover_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_account_t       *acct = req->data;
    ngx_autocert_json_value_t    *root;
    ngx_str_t                   *loc, *nonce;
    ngx_int_t                    result = NGX_ERROR;
    ngx_uint_t                   valid;

    if (rc == NGX_OK && (req->status == 200 || req->status == 400)
        && req->body_out.len != 0)
    {
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        if (req->status == 200) {
            valid = ngx_autocert_account_location(req, &loc) == NGX_OK
                    && ngx_autocert_account_json_safe(loc)
                    && ngx_autocert_acme_same_origin(req->pool, loc,
                                                     &acct->directory_url)
                    && ngx_autocert_account_recovery_member(root, "status",
                                                            "valid");
            /* Another spelling of the account URL names the same account
             * when same_resource can compare both URLs. The kid is
             * same-origin: the marker, the rollover start or the first
             * probe checked it. Signing keeps the stored kid. */
            if (valid
                && (acct->kid.len == 0
                    ? ngx_autocert_account_dup(acct, &acct->kid, loc) == NGX_OK
                    : (loc->len == acct->kid.len
                       && ngx_memcmp(loc->data, acct->kid.data, loc->len) == 0)
                      || (ngx_autocert_account_url_comparable(loc)
                          && ngx_autocert_account_url_comparable(&acct->kid)
                          && ngx_autocert_acme_same_resource(req->pool, loc,
                                                             &acct->kid))))
            {
                nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
                /* A missing nonce leaves the consumed probe nonce in acct;
                 * a later JWS would reuse it. Keep both files for retry. */
                if (nonce != NULL && nonce->len > 0
                    && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
                {
                    if (!acct->recovery->probe_next
                        && acct->recovery->rollover_kid.len != 0)
                    {
#if (NGX_THREADS)
                        if (ngx_autocert_account_rollover_replay(acct)
                            == NGX_OK)
                        {
                            ngx_destroy_pool(req->pool);
                            return;
                        }
#endif
                        result = NGX_AGAIN;

                    } else {
                        result = ngx_autocert_account_resolve_pending(acct,
                                                   acct->recovery->probe_next);
                    }
                }

            } else if (valid && !acct->recovery->probe_next
                       && acct->recovery->rollover_kid.len != 0)
            {
                /* The old key of a marked pair names another account URL,
                 * which cannot show that the change was not applied. Only
                 * the pending key's own probe settles it; never replay
                 * under another account. */
                ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                              "autocert: the old account key names another "
                              "ACME account URL; checking the pending key");
                result = NGX_AGAIN;
            }

        } else if (ngx_autocert_account_recovery_member(root, "type",
                   "urn:ietf:params:acme:error:accountDoesNotExist"))
        {
            if (!acct->recovery->probe_next) {
                result = NGX_AGAIN;

            } else if (acct->recovery->rollover_kid.len == 0) {
                ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                              "autocert: neither account key exists at the CA");
                result = NGX_DECLINED;

            } else {
                ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                              "autocert: pending account rollover unresolved");
            }

        } else if (!acct->register_retried
                   && ngx_autocert_account_recovery_member(root, "type",
                       "urn:ietf:params:acme:error:badNonce"))
        {
            acct->register_retried = 1;
            nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
            if (nonce != NULL
                && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
            {
                ngx_destroy_pool(req->pool);
                if (ngx_autocert_account_post_account(acct) != NGX_OK) {
                    ngx_autocert_account_finish(acct, NGX_ERROR);
                }

            } else {
                ngx_destroy_pool(req->pool);
                if (ngx_autocert_account_fetch_register_nonce(acct) != NGX_OK) {
                    ngx_autocert_account_finish(acct, NGX_ERROR);
                }
            }
            return;

        } else if (ngx_autocert_account_recovery_member(root, "type",
                       "urn:ietf:params:acme:error:badSignatureAlgorithm"))
        {
            if (EVP_PKEY_is_a(acct->recovery->probe_next
                    ? acct->recovery->next_key : acct->key, "ML-DSA-65"))
            {
                /* The CA refuses ML-DSA-65 signatures, so no retry in this
                 * worker can succeed: with a marker the pending key is
                 * ML-DSA-65 too. Both files stay; a reload checks again. */
                result = NGX_DECLINED;

            } else if (!acct->recovery->probe_next
                       && acct->recovery->rollover_kid.len != 0)
            {
                /* The CA may have applied the marked key and then stopped
                 * accepting the old algorithm. Only the pending key can
                 * still show which key the account uses. */
                result = NGX_AGAIN;
            }

        } else if (!acct->recovery->probe_next
                   && acct->recovery->rollover_kid.len != 0
                   && ngx_autocert_account_recovery_member(root, "type",
                       "urn:ietf:params:acme:error:badPublicKey"))
        {
            /* RFC 8555 6.2: the CA refuses the old public key itself,
             * as it may once the marked key replaced it. Only the
             * pending key's probe can show which key the account uses;
             * both files stay until a probe confirms one. */
            result = NGX_AGAIN;
        }
    }

    if (result == NGX_AGAIN) {
        acct->recovery->probe_next = 1;
        acct->register_retried = 0;
        ngx_destroy_pool(req->pool);
        if (ngx_autocert_account_fetch_register_nonce(acct) != NGX_OK) {
            ngx_autocert_account_finish(acct, NGX_ERROR);
        }
        return;
    }

    if (result != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: account key recovery failed, status %ui",
                      req->status);
    }
    ngx_destroy_pool(req->pool);
    ngx_autocert_account_finish(acct, result);
}


static void
ngx_autocert_account_register_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *loc, *nonce;
    ngx_int_t                result = NGX_ERROR;

    ngx_autocert_account_note_reply(acct, req);

    if (acct->recovery != NULL) {
        ngx_autocert_account_recover_done(req, rc);
        return;
    }

    /* The kid is the account URL in the Location header. If EAB is required
     * and none is configured, accept only an existing account (200). */
    if (rc == NGX_OK
        && (req->status == 200 || (req->status == 201 && !acct->lookup_only)))
    {
        loc = ngx_autocert_acme_header(req, "Location");
        if (loc != NULL && loc->len > 0
            && ngx_autocert_account_dup(acct, &acct->kid, loc) == NGX_OK)
        {
            /* Capture the fresh Replay-Nonce so the first kid-signed POST
             * (newOrder) doesn't reuse the spent registration nonce and burn
             * its only badNonce retry. A missing header isn't fatal — the
             * kid-path refetches on badNonce. */
            nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
            if (nonce != NULL && nonce->len > 0) {
                (void) ngx_autocert_account_set_nonce(acct, nonce);
            }

            result = NGX_OK;
        }
    }

    if (result != NGX_OK && rc == NGX_OK && acct->lookup
        && req->status >= 400 && req->status < 500)
    {
        ngx_str_t  type = ngx_autocert_account_problem_type(req);
        static const ngx_str_t  unknown =
            ngx_string("urn:ietf:params:acme:error:accountDoesNotExist");
        /* RFC 8555 7.3.4: the answer to a request without a binding. */
        static const ngx_str_t  unbound =
            ngx_string("urn:ietf:params:acme:error:externalAccountRequired");

        if ((type.len == unknown.len
             && ngx_memcmp(type.data, unknown.data, type.len) == 0)
            || (type.len == unbound.len
                && ngx_memcmp(type.data, unbound.data, type.len) == 0))
        {
            acct->lookup = 0;
            acct->register_retried = 0;

            ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                          "autocert: the CA names no account for \"%V\", "
                          "registering one", &acct->key_path);

            nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
            rc = nonce != NULL ? ngx_autocert_account_set_nonce(acct, nonce)
                               : NGX_DECLINED;
            ngx_destroy_pool(req->pool);

            rc = rc == NGX_OK ? ngx_autocert_account_post_account(acct)
                              : ngx_autocert_account_fetch_register_nonce(acct);
            if (rc != NGX_OK) {
                ngx_autocert_account_finish(acct, NGX_ERROR);
            }
            return;
        }
    }

    /*
     * newAccount is a one-shot POST (its own JWK-signed path, not the M6a
     * kid-signed primitive), so it didn't share that path's badNonce retry.
     * A fresh ACME server occasionally rejects the first nonce (badNonce) —
     * re-POST newAccount once with the nonce from the error (RFC 8555 s6.5),
     * or with one from newNonce if the error has none that is usable. (This is
     * why CI previously needed PEBBLE_WFE_NONCEREJECT=0.)
     */
    if (result != NGX_OK && !acct->register_retried
        && ngx_autocert_account_is_bad_nonce(req))
    {
        acct->register_retried = 1;

        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL
            && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
        {
            ngx_destroy_pool(req->pool);

            ngx_log_error(NGX_LOG_INFO, acct->log, 0,
                          "autocert: newAccount badNonce, retrying with the "
                          "nonce from the error");

            if (ngx_autocert_account_post_account(acct) != NGX_OK) {
                ngx_autocert_account_finish(acct, NGX_ERROR);
            }
            return;
        }

        ngx_destroy_pool(req->pool);

        ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                      "autocert: newAccount badNonce, re-fetching nonce and "
                      "retrying");

        if (ngx_autocert_account_fetch_register_nonce(acct) != NGX_OK) {
            ngx_autocert_account_finish(acct, NGX_ERROR);
        }
        return;
    }

    if (result != NGX_OK) {
        /* Surface the ACME problem document (RFC 8555 §6.7) so a CA-side
         * rejection — e.g. badNonce, malformed JWS, rejectedIdentifier — is
         * diagnosable from the log instead of an opaque status code. Bound
         * and escape it first: it is server-controlled and unbounded. */
        u_char     safe_buf[256];
        ngx_str_t  safe_body = ngx_autocert_account_log_safe(
                                    &req->body_out, safe_buf,
                                    sizeof(safe_buf));
        ngx_str_t  type = ngx_autocert_account_problem_type(req);
        static const ngx_str_t  bad_algorithm =
            ngx_string("urn:ietf:params:acme:error:badSignatureAlgorithm");

        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: newAccount failed, status %ui: %V",
                      req->status, &safe_body);
        ngx_autocert_account_log_problem_type(acct, &type);

        if (rc == NGX_OK && req->status >= 400 && req->status < 500
            && type.len == bad_algorithm.len
            && ngx_memcmp(type.data, bad_algorithm.data, type.len) == 0
            && EVP_PKEY_is_a(acct->key, "ML-DSA-65"))
        {
            result = NGX_DECLINED;
        }
    }

#if (NGX_THREADS)
    if (result == NGX_OK && acct->rollover && acct->rollover_new
        && ngx_http_autocert_key_curve_name(acct->key) != NULL)
    {
        if (acct->key_change_url.len == 0) {
            /* The CA offers no rollover, so there is none to wait for. */
            ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                          "autocert: no usable keyChange URL in the CA "
                          "directory, the account keeps its old key");

        } else {
            /* A rollover that cannot start holds the CA: no order runs with
             * the old key while the operator asked for the new one. */
            result = ngx_autocert_account_rollover(acct, req);
            if (result == NGX_OK) {
                ngx_destroy_pool(req->pool);
                return;
            }
        }
    }
#endif

    ngx_destroy_pool(req->pool);
    ngx_autocert_account_finish(acct, result);
}


static ngx_int_t
ngx_autocert_account_fetch_register_nonce(ngx_autocert_account_t *acct)
{
    ngx_str_t  get = ngx_string("GET");
    ngx_str_t  empty = ngx_null_string;

    return ngx_autocert_account_start(
        acct, &get, &acct->new_nonce_url, &empty, &empty,
        ngx_autocert_account_register_renonce_done);
}


/*
 * Completion of the newNonce GET issued for a newAccount badNonce retry: stash
 * the fresh Replay-Nonce and re-POST newAccount. Mirrors nonce_done but routes
 * back to the register POST instead of the first-time path.
 */
static void
ngx_autocert_account_register_renonce_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_uint_t               status;
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *nonce;
    ngx_int_t                ok = NGX_ERROR;

    ngx_autocert_account_note_reply(acct, req);

    if (rc == NGX_OK && (req->status == 200 || req->status == 204)) {
        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL && nonce->len > 0
            && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
        {
            ok = NGX_OK;
        }
    }

    status = req->status;
    ngx_destroy_pool(req->pool);

    if (ok != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: no Replay-Nonce on newAccount retry, or "
                      "an unusable one (rc %i, status %ui)", rc, status);
        ngx_autocert_account_finish(acct, NGX_ERROR);
        return;
    }

    if (ngx_autocert_account_post_account(acct) != NGX_OK) {
        ngx_autocert_account_finish(acct, NGX_ERROR);
    }
}


/* --- M6a: kid-signed POST primitive ------------------------------------- */

static ngx_int_t ngx_autocert_account_send_post(ngx_autocert_account_t *acct);
static void ngx_autocert_account_post_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_account_renonce_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static ngx_int_t ngx_autocert_account_fetch_post_nonce(
    ngx_autocert_account_t *acct);
static void ngx_autocert_account_post_fail(ngx_autocert_account_t *acct,
    ngx_uint_t bad_nonce_retry_not_sent);
static void ngx_autocert_account_note_lost(ngx_autocert_account_t *acct,
    ngx_autocert_acme_request_t *req);


/*
 * The kid/nonce/url bytes we embed verbatim in the protected JWS JSON come from
 * ACME responses (Location/Replay-Nonce headers, directory URLs). They must not
 * contain a JSON-string-breaking byte: a control char (< 0x20), a double quote,
 * or a backslash would corrupt the protected header or inject a field. ACME
 * tokens/URLs/nonces never legitimately contain these, so reject rather than
 * escape — a value with them is a malformed/hostile server response.
 *
 * Not static: ngx_http_autocert_contact() (ngx_http_autocert_module.c, same
 * .so — see this project's config script) calls this at config-parse time so
 * a JSON-unsafe autocert_contact value fails nginx -t instead of only
 * surfacing as a runtime newAccount POST error.
 */
ngx_uint_t
ngx_autocert_account_json_safe(ngx_str_t *s)
{
    size_t  i;

    for (i = 0; i < s->len; i++) {
        u_char c = s->data[i];
        if (c < 0x20 || c == '"' || c == '\\') {
            return 0;
        }
    }
    return 1;
}


/*
 * Bound and escape server-controlled bytes (an ACME problem-document body)
 * before they reach the error log: cap the input at buf_size / 6 (the worst
 * case ngx_escape_json expansion, "\uXXXX" per byte) so the escaped result
 * never overruns the caller's fixed buffer, then JSON-escape control bytes
 * and CR/LF so a hostile ACME server cannot forge log lines or flood the
 * log. Returns a str_t pointing into buf.
 */
static ngx_str_t
ngx_autocert_account_log_safe(ngx_str_t *src, u_char *buf, size_t buf_size)
{
    ngx_str_t  out;
    size_t     cap;

    cap = src->len;
    if (cap > buf_size / 6) {
        cap = buf_size / 6;
    }

    out.data = buf;
    out.len = (size_t) ((u_char *) ngx_escape_json(buf, src->data, cap)
                         - buf);
    return out;
}


/*
 * Preserve complete account identifiers when their escaped bytes fit. Stop
 * scanning once the output budget is exhausted; on truncation reserve room
 * for "..." and never split an escape sequence. One/two-byte buffers contain
 * only as many dots as fit; a zero-capacity buffer produces no output.
 */
static ngx_str_t
ngx_autocert_account_kid_log_safe(ngx_str_t *src, u_char *buf, size_t buf_size)
{
    ngx_str_t  out;
    size_t     i, cost, escaped, keep, dots, budget;

    out.data = buf;
    out.len = 0;
    if (buf_size == 0) {
        return out;
    }

    dots = buf_size < 3 ? buf_size : 3;
    budget = buf_size - dots;
    escaped = keep = 0;

    for (i = 0; i < src->len; i++) {
        cost = 1 + (size_t) ngx_escape_json(NULL, src->data + i, 1);
        if (cost > buf_size - escaped) {
            break;
        }
        escaped += cost;
        if (escaped <= budget) {
            keep = i + 1;
        }
    }

    if (i == src->len) {
        out.len = (size_t) ((u_char *) ngx_escape_json(buf, src->data, i)
                              - buf);
        return out;
    }

    out.len = (size_t) ((u_char *) ngx_escape_json(buf, src->data, keep) - buf);
    ngx_memset(buf + out.len, '.', dots);
    out.len += dots;
    return out;
}


/*
 * Replace the account's current nonce with `nonce`, copied into a dedicated
 * pool that is reset (not grown) on every refresh — so the long-lived session
 * pool doesn't accumulate one dead nonce per signed POST/poll/retry.
 */
static ngx_int_t
ngx_autocert_account_set_nonce(ngx_autocert_account_t *acct, ngx_str_t *nonce)
{
    size_t  i;
    u_char  c;

    /* RFC 8555 §6.5.1: Replay-Nonce is an unpadded base64url octet string.
     * Every current caller checks the header pointer before this call, so
     * NULL is unreachable; retain the guard for future callers. */
    if (nonce == NULL || nonce->len == 0 || nonce->len % 4 == 1) {
        return NGX_ERROR;
    }
    for (i = 0; i < nonce->len; i++) {
        c = nonce->data[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9') || c == '-' || c == '_'))
        {
            return NGX_ERROR;
        }
    }

    if (acct->nonce_pool == NULL) {
        acct->nonce_pool = ngx_create_pool(NGX_MIN_POOL_SIZE, acct->log);
        if (acct->nonce_pool == NULL) {
            return NGX_ERROR;
        }
    } else {
        ngx_reset_pool(acct->nonce_pool);
    }

    acct->nonce.data = ngx_pnalloc(acct->nonce_pool, nonce->len);
    if (acct->nonce.data == NULL) {
        ngx_str_null(&acct->nonce);
        return NGX_ERROR;
    }
    ngx_memcpy(acct->nonce.data, nonce->data, nonce->len);
    acct->nonce.len = nonce->len;
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_account_submit(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_str_t *payload, ngx_str_t *accept,
    ngx_autocert_acme_handler_pt handler, void *data)
{
    if (acct->kid.len == 0 || acct->key == NULL) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: kid-signed POST before account ready");
        return NGX_ERROR;
    }

    /* One in-flight kid-signed POST per account: the POST state lives on the
     * account struct, so a second concurrent call would clobber the first. The
     * order state machine is strictly sequential, so this is an invariant, not
     * a queue — reject a violation loudly rather than corrupt state. */
    if (acct->post_pool != NULL) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: concurrent kid-signed POST rejected");
        return NGX_ERROR;
    }

    /* Reject a URL that would break the protected JSON (the payload is opaque
     * and base64url-encoded by the JWS, so only the URL needs the check here;
     * kid/nonce are checked at sign time). */
    if (!ngx_autocert_account_json_safe(url)) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: unsafe bytes in POST url");
        return NGX_ERROR;
    }

    /* Each signed POST gets its own pool, freed in the internal completion
     * before the caller's handler runs. */
    acct->post_pool = ngx_create_pool(NGX_MIN_POOL_SIZE, acct->log);
    if (acct->post_pool == NULL) {
        return NGX_ERROR;
    }

    acct->post_url.data = ngx_pnalloc(acct->post_pool, url->len);
    acct->post_payload.data = ngx_pnalloc(acct->post_pool, payload->len);
    if (acct->post_url.data == NULL
        || (payload->len != 0 && acct->post_payload.data == NULL))
    {
        ngx_destroy_pool(acct->post_pool);
        acct->post_pool = NULL;
        return NGX_ERROR;
    }
    ngx_memcpy(acct->post_url.data, url->data, url->len);
    acct->post_url.len = url->len;
    if (payload->len != 0) {       /* POST-as-GET: data is NULL */
        ngx_memcpy(acct->post_payload.data, payload->data, payload->len);
    }
    acct->post_payload.len = payload->len;
    acct->post_accept = *accept;

    acct->post_handler = handler;
    acct->post_data = data;
    acct->post_retried = 0;

    /* Reserve the last-resort failure req/pool NOW, while we can still fail
     * synchronously (the caller handles a NGX_ERROR return without needing a
     * req). Once the POST is in flight, the only way to report failure is via
     * the handler, which must receive a non-NULL req — so this allocation must
     * not be deferred to the failure path where OOM could leave us with none.
     */
    acct->post_fail_pool = ngx_create_pool(NGX_MIN_POOL_SIZE, acct->log);
    if (acct->post_fail_pool == NULL) {
        ngx_destroy_pool(acct->post_pool);
        acct->post_pool = NULL;
        return NGX_ERROR;
    }
    acct->post_fail_req = ngx_pcalloc(acct->post_fail_pool,
                                      sizeof(ngx_autocert_acme_request_t));
    if (acct->post_fail_req == NULL) {
        ngx_destroy_pool(acct->post_fail_pool);
        acct->post_fail_pool = NULL;
        ngx_destroy_pool(acct->post_pool);
        acct->post_pool = NULL;
        return NGX_ERROR;
    }
    acct->post_fail_req->pool = acct->post_fail_pool;
    acct->post_fail_req->log = acct->log;

    /* No nonce is left when the last newNonce request for a POST failed. */
    if ((acct->nonce.len == 0
         ? ngx_autocert_account_fetch_post_nonce(acct)
         : ngx_autocert_account_send_post(acct))
        != NGX_OK)
    {
        ngx_destroy_pool(acct->post_fail_pool);
        acct->post_fail_pool = NULL;
        acct->post_fail_req = NULL;
        ngx_destroy_pool(acct->post_pool);
        acct->post_pool = NULL;
        return NGX_ERROR;
    }

    return NGX_OK;
}


ngx_int_t
ngx_autocert_account_post(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_str_t *payload, ngx_autocert_acme_handler_pt handler, void *data)
{
    ngx_str_t  accept = ngx_null_string;

    return ngx_autocert_account_submit(acct, url, payload, &accept, handler,
                                       data);
}


ngx_int_t
ngx_autocert_account_post_chain(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_autocert_acme_handler_pt handler, void *data)
{
    ngx_str_t  empty = ngx_null_string;
    ngx_str_t  accept = ngx_string("application/pem-certificate-chain");

    return ngx_autocert_account_submit(acct, url, &empty, &accept, handler,
                                       data);
}


/*
 * Build the kid-signed JWS for the pending post_url/post_payload with the
 * account's current nonce and send it. Reused for the badNonce retry.
 */
static ngx_int_t
ngx_autocert_account_send_post(ngx_autocert_account_t *acct)
{
    ngx_str_t    protected, jws;
    ngx_str_t    ctype = ngx_string("application/jose+json");
    ngx_str_t    post = ngx_string("POST");
    const char  *alg;
    u_char      *p;
    size_t       size;

    alg = ngx_http_autocert_jws_alg(acct->key);
    if (alg == NULL) {
        return NGX_ERROR;
    }

    /* kid and nonce are embedded verbatim in the protected JSON; reject any
     * value that could break the string (the url was checked at submit). */
    if (!ngx_autocert_account_json_safe(&acct->kid)
        || !ngx_autocert_account_json_safe(&acct->nonce))
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: unsafe bytes in kid/nonce");
        return NGX_ERROR;
    }

    /* protected = {"alg":"<alg>","kid":"<kid>","nonce":"<nonce>","url":"<url>"}
     */
    size = sizeof("{\"alg\":\"\",\"kid\":\"\",\"nonce\":\"\",\"url\":\"\"}") - 1
           + ngx_strlen(alg) + acct->kid.len + acct->nonce.len
           + acct->post_url.len;

    protected.data = ngx_pnalloc(acct->post_pool, size);
    if (protected.data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(protected.data, "{\"alg\":\"", sizeof("{\"alg\":\"") - 1);
    p = ngx_cpymem(p, alg, ngx_strlen(alg));
    p = ngx_cpymem(p, "\",\"kid\":\"", sizeof("\",\"kid\":\"") - 1);
    p = ngx_cpymem(p, acct->kid.data, acct->kid.len);
    p = ngx_cpymem(p, "\",\"nonce\":\"", sizeof("\",\"nonce\":\"") - 1);
    p = ngx_cpymem(p, acct->nonce.data, acct->nonce.len);
    p = ngx_cpymem(p, "\",\"url\":\"", sizeof("\",\"url\":\"") - 1);
    p = ngx_cpymem(p, acct->post_url.data, acct->post_url.len);
    p = ngx_cpymem(p, "\"}", sizeof("\"}") - 1);
    protected.len = p - protected.data;

    if (ngx_http_autocert_jws_sign(acct->post_pool, acct->key, &protected,
                                   &acct->post_payload, &jws)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: kid-signed JWS signing failed");
        return NGX_ERROR;
    }

    /* The signed POST request runs on its own request pool (child of nothing —
     * a fresh pool per request, as account_start does). */
    {
        ngx_pool_t                   *pool;
        ngx_autocert_acme_request_t  *req;
        ngx_uint_t                    answered;

        pool = ngx_create_pool(NGX_MIN_POOL_SIZE, acct->log);
        if (pool == NULL) {
            return NGX_ERROR;
        }

        req = ngx_pcalloc(pool, sizeof(ngx_autocert_acme_request_t));
        if (req == NULL) {
            ngx_destroy_pool(pool);
            return NGX_ERROR;
        }

        req->client = acct->client;
        req->pool = pool;
        req->log = acct->log;
        req->method = post;
        req->content_type = ctype;
        req->accept = acct->post_accept;
        req->handler = ngx_autocert_account_post_done;
        req->data = acct;

        /* Copy url + signed body into the REQUEST pool so the request (and the
         * req handed to the caller's completion handler) does not alias the
         * per-POST signing pool, which is destroyed before that handler runs.
         */
        req->url.data = ngx_pnalloc(pool, acct->post_url.len);
        req->body.data = ngx_pnalloc(pool, jws.len);
        if (req->url.data == NULL || (jws.len != 0 && req->body.data == NULL)) {
            ngx_destroy_pool(pool);
            return NGX_ERROR;
        }
        ngx_memcpy(req->url.data, acct->post_url.data, acct->post_url.len);
        req->url.len = acct->post_url.len;
        ngx_memcpy(req->body.data, jws.data, jws.len);
        req->body.len = jws.len;

        /* An answer to an earlier request does not count for this one. */
        answered = acct->answered;
        acct->answered = 0;

        if (ngx_autocert_acme_request(req) != NGX_OK) {
            acct->answered = answered;
            ngx_destroy_pool(pool);
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static ngx_str_t
ngx_autocert_account_problem_type(ngx_autocert_acme_request_t *req)
{
    ngx_autocert_json_value_t  *root;
    ngx_str_t                   type = ngx_null_string;

    if (req->status < 400 || req->body_out.len == 0) {
        return type;
    }

    root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                   req->body_out.len);
    if (root != NULL) {
        (void) ngx_autocert_json_object_str(root, "type", &type);
    }

    return type;
}


/* The single string "type" member of a problem document, or NULL. */
static ngx_str_t *
ngx_autocert_account_recovery_type(ngx_autocert_json_value_t *root)
{
    ngx_autocert_json_member_t  *m;
    ngx_str_t                   *type = NULL;

    if (root == NULL || root->type != NGX_AUTOCERT_JSON_OBJECT) {
        return NULL;
    }

    for (m = root->u.members; m != NULL; m = m->next) {
        if (m->name.len != 4 || ngx_memcmp(m->name.data, "type", 4) != 0) {
            continue;
        }

        if (type != NULL || m->value->type != NGX_AUTOCERT_JSON_STRING) {
            return NULL;
        }

        type = &m->value->u.string;
    }

    return type;
}


/* The type half of the POST layer's badNonce retry test (type ends with
 * ":badNonce"); that layer retries only a 400 with this type. */
static ngx_uint_t
ngx_autocert_account_bad_nonce_type(ngx_str_t *type)
{
    static const u_char  suffix[] = ":badNonce";

    return type->len >= sizeof(suffix) - 1
           && ngx_memcmp(type->data + type->len - (sizeof(suffix) - 1),
                         suffix, sizeof(suffix) - 1) == 0;
}


/* True if the response is an ACME badNonce error: status 400 (RFC 8555
 * s6.5) and a single string type ending with ":badNonce". Another status
 * with that type reaches the handler unretried, so a 408 or 5xx keyChange
 * reply keeps its uncertain outcome instead of being replaced by the
 * retry's reply. A problem with duplicate "type" members is ambiguous, as
 * in rollover_done, so it is not retried either. */
static ngx_uint_t
ngx_autocert_account_is_bad_nonce(ngx_autocert_acme_request_t *req)
{
    ngx_str_t  *type;

    if (req->status != 400 || req->body_out.len == 0) {
        return 0;
    }

    type = ngx_autocert_account_recovery_type(
               ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len));

    return type != NULL && ngx_autocert_account_bad_nonce_type(type);
}


/*
 * The capped body logged on a newAccount failure keeps only its first few
 * dozen bytes, which can cut the problem type short. Log the whole "type"
 * member (RFC 8555 s6.7) on its own line, escaped and bounded, so a
 * rejection such as badSignatureAlgorithm for the account key is
 * identifiable. Nothing is logged when the body has no string "type".
 */
static void
ngx_autocert_account_log_problem_type(ngx_autocert_account_t *acct,
    ngx_str_t *type)
{
    ngx_str_t  safe;
    u_char     buf[128];

    if (type->len == 0) {
        return;
    }

    safe = ngx_autocert_account_kid_log_safe(type, buf, sizeof(buf));
    ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                  "autocert: newAccount problem type \"%V\"", &safe);
}


/*
 * Deliver a terminal failure to the caller's post handler. The contract gives
 * the caller a non-NULL req carrying its own post_data (so its handler can read
 * req->data and finish its state machine); status 0 marks "no HTTP response",
 * 429 such an answer to newNonce without a usable delay.
 * The caller owns and destroys req->pool, as on the success path.
 */
static void
ngx_autocert_account_post_fail(ngx_autocert_account_t *acct,
    ngx_uint_t bad_nonce_retry_not_sent)
{
    ngx_autocert_acme_handler_pt  handler = acct->post_handler;
    void                         *data = acct->post_data;
    ngx_autocert_acme_request_t  *req;

    if (acct->post_pool) {
        ngx_destroy_pool(acct->post_pool);
        acct->post_pool = NULL;
    }

    /* Hand back the failure req reserved at submit. It is always present once a
     * POST is in flight, so the caller's handler never sees NULL (which it
     * ignores, stalling the order). The caller now owns req->pool and destroys
     * it, as on the success path — so drop our pointers to it here. */
    req = acct->post_fail_req;
    acct->post_fail_req = NULL;
    acct->post_fail_pool = NULL;

    if (handler == NULL) {
        if (req != NULL) {
            ngx_destroy_pool(req->pool);
        }
        return;
    }

    if (req == NULL) {
        /* Should not happen: a POST is in flight => the req was reserved. */
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: no reserved failure req");
        handler(NULL, NGX_ERROR);
        return;
    }

    req->data = data;
    req->bad_nonce_retry_not_sent = bad_nonce_retry_not_sent;

    handler(req, NGX_ERROR);
}


/* RFC 8555 s6.7: a CA that dropped the account answers every signed request
 * with this error. The driver acts on it when the order ends. During the
 * bootstrap only the recovery probes decide about the account. */
static void
ngx_autocert_account_note_lost(ngx_autocert_account_t *acct,
    ngx_autocert_acme_request_t *req)
{
    if (!acct->done) {
        return;
    }

    if (req->status >= 200 && req->status < 300) {
        acct->lost = 0;

    } else if (req->status >= 400 && req->status < 500
               && req->body_out.len != 0
               && ngx_autocert_account_recovery_member(
                      ngx_autocert_json_parse(req->pool, req->body_out.data,
                                              req->body_out.len),
                      "type",
                      "urn:ietf:params:acme:error:accountDoesNotExist"))
    {
        acct->lost = 1;
        acct->retry_after = 0;      /* drop a hint from the bootstrap */
        ngx_autocert_account_note_reply(acct, req);
    }
}


static void
ngx_autocert_account_post_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *nonce;
    ngx_uint_t               fresh = 0;

    /* Refresh the account nonce from any response that carries one (success or
     * error — ACME returns a fresh nonce on most replies). Stored in the
     * resettable nonce pool so nonces don't accumulate. A transport failure
     * after the full header block (e.g. a body over the receive cap) still
     * spent the old nonce at the CA, so take the fresh one from those headers
     * too instead of replaying the spent nonce on the next POST. */
    if (rc == NGX_OK || req->headers_done) {
        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL && nonce->len > 0) {
            fresh = ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK;
        }
    }

    /* badNonce: retry the same POST once with the nonce from the error (RFC
     * 8555 s6.5), or with one from newNonce if the error has none that is
     * usable. */
    if (rc == NGX_OK && !acct->post_retried
        && ngx_autocert_account_is_bad_nonce(req))
    {
        acct->post_retried = 1;
        acct->answered = 1;     /* holds if the retry cannot be sent */
        ngx_destroy_pool(req->pool);

        if (fresh) {
            ngx_log_error(NGX_LOG_INFO, acct->log, 0,
                          "autocert: badNonce, retrying POST with the nonce "
                          "from the error");

            if (ngx_autocert_account_send_post(acct) != NGX_OK) {
                ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                              "autocert: badNonce retry failed");
                ngx_autocert_account_post_fail(acct, 1);
            }
            return;
        }

        ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                      "autocert: badNonce, re-fetching nonce and retrying "
                      "POST");

        /* The CA refused this nonce. Keep none, so a failed newNonce request
         * leaves the next POST to fetch one. */
        ngx_str_null(&acct->nonce);

        if (ngx_autocert_account_fetch_post_nonce(acct) != NGX_OK) {
            ngx_autocert_account_post_fail(acct, 1);
        }
        return;
    }

    if (rc == NGX_OK) {
        ngx_autocert_account_note_lost(acct, req);
    }

    /* Terminal result, success or failure: hand the finished request to the
     * caller, then it owns req->pool (it must destroy it). Release the
     * per-POST signing pool and the unused reserved failure pool first. */
    if (acct->post_pool) {
        ngx_destroy_pool(acct->post_pool);
        acct->post_pool = NULL;
    }
    if (acct->post_fail_pool) {
        ngx_destroy_pool(acct->post_fail_pool);
        acct->post_fail_pool = NULL;
        acct->post_fail_req = NULL;
    }

    /* The request carried acct as its data (this handler reads it); hand the
     * caller's own context back through req->data so the caller's handler sees
     * what it passed to ngx_autocert_account_post(). That handler can end the
     * order and free a lost account: acct is not valid after it. */
    req->fresh_nonce = fresh;
    req->data = acct->post_data;

    if (acct->post_handler) {
        acct->post_handler(req, rc);
    } else {
        ngx_destroy_pool(req->pool);
    }
}


/* GET newNonce, then send the pending POST with the reply's nonce. */
static ngx_int_t
ngx_autocert_account_fetch_post_nonce(ngx_autocert_account_t *acct)
{
    ngx_str_t  get = ngx_string("GET");
    ngx_str_t  empty = ngx_null_string;

    return ngx_autocert_account_start(acct, &get, &acct->new_nonce_url,
                                      &empty, &empty,
                                      ngx_autocert_account_renonce_done);
}


static void
ngx_autocert_account_renonce_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *nonce, *ra;
    ngx_int_t                ok = NGX_ERROR, secs;

    ngx_autocert_account_note_reply(acct, req);

    /* RFC 8555 s6.6: the order must wait too, as after the same answer to its
     * POST. It only gets the reserved request. */
    if ((req->status == 429 || req->status == 503)
        && acct->post_fail_req != NULL)
    {
        ra = ngx_autocert_acme_header(req, "Retry-After");
        secs = ra != NULL ? ngx_autocert_order_retry_delay(ra, ngx_time())
                          : NGX_ERROR;

        if (secs != NGX_ERROR) {
            acct->post_fail_req->nonce_retry_after = secs;

        } else if (req->status == 429) {
            /* No usable delay: the order holds as after a 429 on its POST. */
            acct->post_fail_req->status = 429;
        }
    }

    if (rc == NGX_OK && (req->status == 200 || req->status == 204)) {
        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL && nonce->len > 0
            && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
        {
            ok = NGX_OK;
        }
    }

    ngx_destroy_pool(req->pool);

    if (ok == NGX_OK && ngx_autocert_account_send_post(acct) == NGX_OK) {
        return;
    }

    ngx_log_error(NGX_LOG_ERR, acct->log, 0, "autocert: %s%s failed",
                  ok == NGX_OK ? "sending a POST" : "nonce request for a POST",
                  acct->post_retried ? " (badNonce retry)" : "");
    ngx_autocert_account_post_fail(acct, 1);
}



#if (NGX_THREADS)

static ngx_uint_t
ngx_autocert_account_str_eq(ngx_str_t *s, const char *value)
{
    size_t  len = ngx_strlen(value);

    return s != NULL && s->len == len && ngx_memcmp(s->data, value, len) == 0;
}


/*
 * Only the driver holding the store singleton can bootstrap a CA. The event
 * loop owns the account and exchanges only a generated key with the thread.
 * The task storage survives reload; teardown detaches the old account so a
 * late completion cannot publish a file or send a request for a retired CA.
 *
 * Before POST, account.key remains authoritative and account.key.next must
 * be durable. A confirmed response lets the event loop rename or discard
 * .next. An uncertain response goes through the same existing-account probes
 * as a restart. No order runs until the driver gets the settled account.
 */
static ngx_thread_task_t        ngx_autocert_rollover_task;
static ngx_autocert_account_t  *ngx_autocert_rollover_account;
static EVP_PKEY                *ngx_autocert_rollover_key;

/* Test builds only: AUTOCERT_TEST_ROLLOVER selects a rollover fault. "jwk"
 * fails the inner JWS key conversion. "post" refuses the keygen task post.
 * "pool" hides the thread pool, "keygen" fails the key generation and
 * "memory" the pool of the request.
 * "compare" makes the 409 Location comparison fail as if out of memory.
 * "gate:<file>" creates <file>.started and holds the keygen thread until
 * <file> exists (at most 20 s), so the suite can retire the account
 * mid-keygen. The event loop copies the value only while no task is active;
 * the thread reads it only while its task runs. */
#if (NGX_AUTOCERT_TEST)
static char  ngx_autocert_rollover_test[512];

#define NGX_AUTOCERT_TEST_ROLLOVER_FAULT(name)                               \
    (ngx_strcmp(ngx_autocert_rollover_test, name) == 0)


static void
ngx_autocert_account_rollover_test_load(void)
{
    const char  *value = getenv("AUTOCERT_TEST_ROLLOVER");

    (void) ngx_cpystrn((u_char *) ngx_autocert_rollover_test,
                       (u_char *) (value != NULL ? value : ""),
                       sizeof(ngx_autocert_rollover_test));
}


static void
ngx_autocert_account_rollover_test_gate(void)
{
    u_char            started[sizeof(ngx_autocert_rollover_test)
                              + sizeof(".started")];
    const char       *gate = ngx_autocert_rollover_test + sizeof("gate:") - 1;
    int               fd;
    ngx_uint_t        i;
    ngx_file_info_t   fi;

    if (ngx_strncmp(ngx_autocert_rollover_test, "gate:", sizeof("gate:") - 1)
        != 0)
    {
        return;
    }

    *ngx_snprintf(started, sizeof(started) - 1, "%s.started", gate) = '\0';
    fd = open((const char *) started, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd != -1) {
        (void) close(fd);
    }

    for (i = 0; i < 2000 && ngx_file_info(gate, &fi) == NGX_FILE_ERROR; i++) {
        ngx_msleep(10);
    }
}

#else
#define NGX_AUTOCERT_TEST_ROLLOVER_FAULT(name)  0
#endif


/* The RFC 8555 §7.3.5 inner JWS has a public JWK and no nonce. */
static ngx_int_t
ngx_autocert_account_rollover_jws(ngx_autocert_account_t *acct,
    ngx_pool_t *pool, EVP_PKEY *key, ngx_str_t *jws)
{
    static const char  protected_fmt[] =
        "{\"alg\":\"ML-DSA-65\",\"jwk\":%V,\"url\":\"%V\"}";
    static const char  payload_fmt[] = "{\"account\":\"%V\",\"oldKey\":%V}";

    ngx_str_t  jwk, old, protected, payload;

    if (ngx_http_autocert_jwk_public(pool, key, &jwk) != NGX_OK
        || NGX_AUTOCERT_TEST_ROLLOVER_FAULT("jwk")
        || ngx_http_autocert_jwk_public(pool, acct->key, &old) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* Each format has two %V substitutions and no terminating NUL. */
    protected.data = ngx_pnalloc(pool, sizeof(protected_fmt) - 1 - 2 * 2
                                      + jwk.len + acct->key_change_url.len);
    payload.data = ngx_pnalloc(pool, sizeof(payload_fmt) - 1 - 2 * 2
                                    + acct->kid.len + old.len);
    if (protected.data == NULL || payload.data == NULL) {
        return NGX_ERROR;
    }

    protected.len = ngx_sprintf(protected.data, protected_fmt, &jwk,
                                &acct->key_change_url) - protected.data;
    payload.len = ngx_sprintf(payload.data, payload_fmt, &acct->kid, &old)
                  - payload.data;

    return ngx_http_autocert_jws_sign(pool, key, &protected, &payload, jws);
}


/* Takes ownership of key only after a durable pending file is published. */
static ngx_int_t
ngx_autocert_account_rollover_save(ngx_autocert_account_t *acct, EVP_PKEY *key)
{
    ngx_autocert_account_recovery_t  *recovery;
    ngx_autocert_stat_t               st;
    const char                       *leaf;
    char                              norm[NGX_MAX_PATH];

    recovery = ngx_pcalloc(acct->pool, sizeof(*recovery));
    if (recovery == NULL) {
        return NGX_ERROR;
    }

    recovery->dfd = ngx_autocert_account_open_keydir(acct, norm, sizeof(norm),
                                                     &leaf, 1);
    if (recovery->dfd == -1) {
        return NGX_ERROR;
    }

    acct->recovery = recovery;
    if (ngx_autocert_fstatat(recovery->dfd, leaf, &st, AT_SYMLINK_NOFOLLOW)
        == 0)
    {
        recovery->key_ino = st.st_ino;
        if (ngx_autocert_account_key_contents_unchanged(acct, 0)
            && ngx_autocert_account_save_key(acct, recovery->dfd,
                   NGX_AUTOCERT_ACCOUNT_KEY_NEXT, key, &recovery->next_ino)
               == NGX_OK)
        {
            recovery->next_key = key;
            recovery->rollover_kid = acct->kid;
            return NGX_OK;
        }
    }

    /* A pending name that appeared after bootstrap is not ours to discard.
     * The next bootstrap resolves it. */
    acct->recovery = NULL;
    (void) ngx_autocert_close(recovery->dfd);
    return NGX_ERROR;
}


/* Emit only bounded JOSE algorithm tokens from the CA-controlled array. */
static void
ngx_autocert_account_rollover_algorithms(ngx_autocert_account_t *acct,
    ngx_autocert_json_value_t *root)
{
    ngx_autocert_json_value_t    *list;
    ngx_autocert_json_element_t  *e;
    ngx_str_t                    *name, safe;
    u_char                        buf[128], *end = buf, c;
    size_t                        i;
    ngx_uint_t                    n = 0;

    list = ngx_autocert_json_object_get(root, "algorithms");
    if (list != NULL && list->type == NGX_AUTOCERT_JSON_ARRAY) {
        for (e = list->u.elements; e != NULL && n < 8; e = e->next, n++) {
            if (e->value->type != NGX_AUTOCERT_JSON_STRING) {
                continue;
            }

            name = &e->value->u.string;
            if (name->len == 0 || name->len > 32
                || name->len + 1 > (size_t) (buf + sizeof(buf) - end))
            {
                continue;
            }

            for (i = 0; i < name->len; i++) {
                c = name->data[i];
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                      || (c >= '0' && c <= '9') || c == '-' || c == '_'
                      || c == '+' || c == '.'))
                {
                    break;
                }
            }

            if (i == name->len) {
                if (end != buf) {
                    *end++ = ' ';
                }
                end = ngx_cpymem(end, name->data, name->len);
            }
        }
    }

    safe.data = buf;
    safe.len = end - buf;
    if (safe.len == 0) {
        ngx_str_set(&safe, "(none usable)");
    }

    ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                  "autocert: keyChange badSignatureAlgorithm, CA algorithms: "
                  "%V", &safe);
}


static const u_char *
ngx_autocert_account_media_skip_ows(const u_char *p, const u_char *last)
{
    while (p < last && (*p == ' ' || *p == '\t')) {
        p++;
    }

    return p;
}


/* Scan RFC 9110 tchar bytes. An empty token leaves p unchanged. */
static const u_char *
ngx_autocert_account_media_token_end(const u_char *p, const u_char *last)
{
    u_char  c;

    for ( ; p < last; p++) {
        c = *p;
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
              || (c >= 'a' && c <= 'z')
              || (c != '\0' && ngx_strchr("!#$%&'*+-.^_`|~", c) != NULL)))
        {
            break;
        }
    }

    return p;
}


/* Scan from after the opening quote to past the closing quote. */
static const u_char *
ngx_autocert_account_media_quoted_end(const u_char *p, const u_char *last)
{
    u_char  c;

    while (p < last && *p != '"') {
        c = *p++;
        if (c == '\\') {
            if (p == last) {
                return NULL;
            }
            c = *p++;
        }
        /* qdtext and quoted-pair both exclude controls except HTAB. */
        if ((c < ' ' && c != '\t') || c == 0x7f) {
            return NULL;
        }
    }

    return p < last ? p + 1 : NULL;
}


/* RFC 9110 s5.6.6 and s8.3.1. The HTTP parser trims field whitespace. */
static ngx_uint_t
ngx_autocert_account_problem_media_type(const ngx_str_t *type)
{
    static const u_char  media[] = "application/problem+json";
    const size_t         len = sizeof(media) - 1;
    const u_char        *p, *last, *start;

    if (type->len < len
        || ngx_strncasecmp(type->data, (u_char *) media, len) != 0)
    {
        return 0;
    }

    p = type->data + len;
    last = type->data + type->len;

    for ( ;; ) {
        p = ngx_autocert_account_media_skip_ows(p, last);
        if (p == last) {
            return 1;
        }
        if (*p++ != ';') {
            return 0;
        }
        p = ngx_autocert_account_media_skip_ows(p, last);
        if (p == last || *p == ';') {
            continue;
        }

        start = p;
        p = ngx_autocert_account_media_token_end(p, last);
        if (p == start || last - p < 2 || *p++ != '=') {
            return 0;
        }

        start = p;
        if (*p == '"') {
            p = ngx_autocert_account_media_quoted_end(p + 1, last);
        } else {
            p = ngx_autocert_account_media_token_end(p, last);
        }
        if (p == NULL || p == start) {
            return 0;
        }
    }
}


/* Whether the response has the media type of an ACME problem document (RFC
 * 8555 s6.7), with or without parameters. */
static ngx_uint_t
ngx_autocert_account_is_problem(ngx_autocert_acme_request_t *req)
{
    ngx_str_t  *type;

    return ngx_autocert_account_single_header(req, "Content-Type", &type)
               == NGX_OK
           && ngx_autocert_account_problem_media_type(type);
}


/* Whether this problem type can show that the CA refused a keyChange: an
 * ACME type (RFC 8555 s6.7) other than badNonce, which is transient, and
 * serverInternal, which may follow an applied change. Any other type can
 * come from something in front of the CA. */
static ngx_uint_t
ngx_autocert_account_is_refusal(ngx_str_t *type)
{
    static const u_char  prefix[] = "urn:ietf:params:acme:error:";
    const size_t         len = sizeof(prefix) - 1;

    return type->len > len
           && ngx_memcmp(type->data, prefix, len) == 0
           && !ngx_autocert_account_bad_nonce_type(type)
           && !ngx_autocert_account_str_eq(type,
                   "urn:ietf:params:acme:error:serverInternal");
}


static void
ngx_autocert_account_rollover_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_account_t     *acct = req->data;
    ngx_autocert_json_value_t  *root;
    ngx_str_t                  *loc, *type, safe;
    ngx_int_t                   location;
    ngx_uint_t                  promote = 0, reject = 0, uncertain = 0;
    u_char                      buf[128];

    ngx_autocert_account_note_reply(acct, req);

    if (rc == NGX_OK && (req->status == 200 || req->status == 409)) {
        if (req->status == 409 && req->body_out.len != 0) {
            /* RFC 8555 s6.5 sends badNonce with status 400, which the POST
             * layer retries. A 409 reporting badNonce is a nonce error,
             * not an answer to the change, any other type that shows no
             * refusal proves nothing, and one that is duplicated or not a
             * string is ambiguous, as in the 4xx branch. In each case the
             * Location neither promotes nor rejects, and the probes
             * decide. A 409 without a "type" member, or without a JSON
             * object body, is left to its Location. A body that could not
             * be parsed for lack of memory may hold any type, so it is
             * uncertain too. */
            uncertain = ngx_autocert_json_parse_status(req->pool,
                            req->body_out.data, req->body_out.len, &root)
                        == NGX_ERROR;
            type = ngx_autocert_account_recovery_type(root);
            if (type != NULL) {
                uncertain = !ngx_autocert_account_is_refusal(type);

            } else if (ngx_autocert_json_object_get(root, "type") != NULL) {
                uncertain = 1;
            }
        }

        location = ngx_autocert_account_location(req, &loc);
        if (location == NGX_DECLINED && req->status == 200) {
            promote = 1;

        } else if (!uncertain && location == NGX_OK
                   && ngx_autocert_account_json_safe(loc)
                   && ngx_autocert_acme_same_origin(req->pool, loc,
                                                    &acct->directory_url))
        {
            /* Only the exact account URL promotes. Another spelling of
             * that URL may follow an applied change, so a 409 naming it,
             * or one where either URL cannot be compared, stays uncertain,
             * like a 200 one, and the probes decide. */
            promote = loc->len == acct->kid.len
                      && ngx_memcmp(loc->data, acct->kid.data, loc->len) == 0;
            /* Only a comparison that shows two different URLs rejects.
             * A failed one, such as an allocation failure, proves
             * nothing. */
            reject = !promote && req->status == 409
                     && ngx_autocert_account_url_comparable(loc)
                     && ngx_autocert_account_url_comparable(&acct->kid)
                     && (NGX_AUTOCERT_TEST_ROLLOVER_FAULT("compare")
                         ? NGX_ERROR
                         : ngx_autocert_acme_compare_resource(req->pool, loc,
                                                              &acct->kid))
                        == NGX_DECLINED;
            if (reject) {
                ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                              "autocert: keyChange conflict names another "
                              "ACME account");
            }
        }

    } else if (rc == NGX_OK && req->status >= 400 && req->status < 500
               && req->status != 408 && req->status != 409
               && req->body_out.len != 0)
    {
        /* RFC 8555 s6.7: an ACME problem document means the CA did not
         * apply the change. 408 may follow processing, and 409 is handled
         * above. A badNonce stays uncertain, both the exhausted retry of
         * a 400 and another status the POST layer did not retry: it is
         * transient, and the replay settles it. JSON of another media type,
         * or a type that is not from ACME, may come from something in front
         * of the CA, and serverInternal may follow the change, so they
         * prove nothing. */
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        type = ngx_autocert_account_recovery_type(root);

        if (type != NULL && !ngx_autocert_account_is_problem(req)) {
            ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                          "autocert: keyChange error response is not "
                          "application/problem+json");
            type = NULL;
        }

        if (ngx_autocert_account_str_eq(type,
                "urn:ietf:params:acme:error:badSignatureAlgorithm"))
        {
            ngx_autocert_account_rollover_algorithms(acct, root);
            reject = 1;

        } else if (ngx_autocert_account_str_eq(type,
                       "urn:ietf:params:acme:error:badPublicKey"))
        {
            ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                          "autocert: keyChange badPublicKey, the CA refused "
                          "the ML-DSA-65 account key");
            reject = 1;

        } else if (type != NULL && ngx_autocert_account_is_refusal(type)) {
            safe = ngx_autocert_account_kid_log_safe(type, buf, sizeof(buf));
            ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                          "autocert: keyChange rejected, status %ui, "
                          "problem type \"%V\"", req->status, &safe);
            reject = 1;
        }
    }

    /* A rejection of a replay cannot settle the earlier submission. */
    if (promote || (reject && !acct->recovery->from_disk)) {
        ngx_destroy_pool(req->pool);
        rc = ngx_autocert_account_resolve_pending(acct, promote);
        if (!reject && rc == NGX_OK) {
            ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                          "autocert: ACME account key changed to ML-DSA-65");
        }
        ngx_autocert_account_finish(acct, rc);
        return;
    }

    ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                  "autocert: keyChange outcome is uncertain, status %ui; "
                  "checking which account key the CA accepts", req->status);
    ngx_destroy_pool(req->pool);

    /* Recovery sends onlyReturnExisting, preserving the original kid and
     * preventing account creation. Each probe starts with its own nonce. */
    acct->register_retried = 0;
    if (ngx_autocert_account_fetch_register_nonce(acct) != NGX_OK) {
        ngx_autocert_account_finish(acct, NGX_ERROR);
    }
}


/*
 * A new bootstrap with a confirmed old key and the same account URL can
 * replay the exact durable pending key while policy still permits rollover.
 * The current bootstrap's own ambiguous submission never re-enters here.
 */
static ngx_int_t
ngx_autocert_account_rollover_replay(ngx_autocert_account_t *acct)
{
    ngx_pool_t  *pool;
    ngx_str_t    jws;
    ngx_int_t    rc = NGX_ERROR;
    int          synced;

    if (!acct->recovery->from_disk || !acct->rollover
        || acct->rollover_attempted || acct->key_change_url.len == 0
        || ngx_http_autocert_key_curve_name(acct->key) == NULL)
    {
        return NGX_DECLINED;
    }

    /* A writer that stopped after publishing .next may not have flushed its
     * directory. Make the name durable before the CA can switch keys. */
    do {
        synced = ngx_autocert_fsync_dir(acct->recovery->dfd);
    } while (synced != 0 && ngx_autocert_err_is_intr(ngx_errno));

    if (synced != 0) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: fsync pending account key directory "
                      "before replay failed");
        return NGX_DECLINED;
    }

    acct->rollover_attempted = 1;
    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, acct->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    if (ngx_autocert_account_key_contents_unchanged(acct, 0)
        && ngx_autocert_account_key_contents_unchanged(acct, 1)
        && ngx_autocert_account_rollover_jws(acct, pool,
                                           acct->recovery->next_key, &jws)
           == NGX_OK)
    {
        rc = ngx_autocert_account_post(acct, &acct->key_change_url, &jws,
                                      ngx_autocert_account_rollover_done, acct);
    }

    ngx_destroy_pool(pool);
    return rc;
}


static void
ngx_autocert_account_rollover_thread(void *data, ngx_log_t *log)
{
    ngx_autocert_tls_caps_t  caps;

    (void) data;
    (void) log;

#if (NGX_AUTOCERT_TEST)
    ngx_autocert_account_rollover_test_gate();
#endif

    ngx_autocert_tls_probe(NULL, NULL, &caps);
    ngx_autocert_rollover_key =
        NGX_AUTOCERT_TEST_ROLLOVER_FAULT("keygen")
        ? NULL
        : ngx_http_autocert_mldsa_key_generate(NULL, NULL, &caps,
              ngx_autocert_mldsa_by_name((const u_char *) "ML-DSA-65",
                                         sizeof("ML-DSA-65") - 1));
}


static void
ngx_autocert_account_rollover_completion(ngx_event_t *ev)
{
    ngx_autocert_account_t  *acct = ngx_autocert_rollover_account;
    EVP_PKEY                *key = ngx_autocert_rollover_key;
    ngx_pool_t              *pool;
    ngx_str_t                jws;
    ngx_int_t                rc = NGX_ERROR;
    const char              *cause = "key generation failed";

    (void) ev;

    ngx_autocert_rollover_account = NULL;
    ngx_autocert_rollover_key = NULL;

    if (acct == NULL) {
        if (key != NULL) {
            ngx_http_autocert_key_free(key);
            ngx_log_debug0(NGX_LOG_DEBUG_CORE, ngx_cycle->log, 0,
                           "autocert: released rollover key of a retired "
                           "account");
        }
        return;
    }

    if (key != NULL) {
        cause = "no memory";
        pool = NGX_AUTOCERT_TEST_ROLLOVER_FAULT("memory")
               ? NULL : ngx_create_pool(NGX_DEFAULT_POOL_SIZE, acct->log);
        if (pool != NULL) {
            if (ngx_autocert_account_rollover_jws(acct, pool, key, &jws)
                != NGX_OK)
            {
                cause = "building the request failed";

            } else if (ngx_autocert_account_rollover_save(acct, key)
                       != NGX_OK)
            {
                cause = "saving the new key failed";

            } else {
                cause = "sending the request failed";
                key = NULL; /* owned by acct->recovery */
                /* Set it first: the handler may free acct in this call. */
                acct->rollover_attempted = 1;
                rc = ngx_autocert_account_post(acct, &acct->key_change_url,
                         &jws, ngx_autocert_account_rollover_done, acct);
                if (rc != NGX_OK) {
                    acct->rollover_attempted = 0;
                }
            }
            ngx_destroy_pool(pool);
        }
    }

    if (rc == NGX_OK) {
        return;
    }

    if (key != NULL) {
        ngx_http_autocert_key_free(key);
    }
    if (acct->recovery != NULL) {
        /* The outer POST failed to start, so the CA still has the old key.
         * A pending key that cannot be removed is for the next bootstrap. A
         * failed directory flush needs no hold until reload here: the CA
         * never saw this key, and the next one is flushed before its POST. */
        (void) ngx_autocert_account_resolve_pending(acct, 0);
    }
    ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                  "autocert: could not start ACME account keyChange: %s; "
                  "orders for this CA wait", cause);
    ngx_autocert_account_finish(acct, NGX_ERROR);
}


/*
 * NGX_OK: the key is being generated. NGX_ERROR: a later attempt may work.
 * NGX_DECLINED: this process has no thread pool, so no attempt can.
 */
static ngx_int_t
ngx_autocert_account_rollover(ngx_autocert_account_t *acct,
    ngx_autocert_acme_request_t *req)
{
    ngx_thread_pool_t  *tp;
    ngx_str_t           name = ngx_string("default");
    ngx_str_t          *loc;

    if (ngx_autocert_account_location(req, &loc) != NGX_OK
        || !ngx_autocert_account_json_safe(loc)
        || !ngx_autocert_acme_same_origin(req->pool, loc, &acct->directory_url))
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: cannot roll over an unverified account URL; "
                      "orders for this CA wait");
        return NGX_ERROR;
    }

    tp = ngx_thread_pool_get(acct->cycle, &name);
#if (NGX_AUTOCERT_TEST)
    if (!ngx_autocert_rollover_task.event.active) {
        ngx_autocert_account_rollover_test_load();
    }
#endif
    if (tp == NULL || !ngx_autocert_account_pool_started(acct->cycle)
        || NGX_AUTOCERT_TEST_ROLLOVER_FAULT("pool"))
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: account rollover needs the \"default\" thread "
                      "pool, which is not running; orders for this CA wait "
                      "until nginx is restarted");
        return NGX_DECLINED;
    }

    if (!ngx_autocert_rollover_task.event.active
        && !NGX_AUTOCERT_TEST_ROLLOVER_FAULT("post"))
    {
        ngx_autocert_rollover_task.handler =
            ngx_autocert_account_rollover_thread;
        ngx_autocert_rollover_task.event.handler =
            ngx_autocert_account_rollover_completion;
        if (ngx_thread_task_post(tp, &ngx_autocert_rollover_task) == NGX_OK) {
            ngx_autocert_rollover_account = acct;
            return NGX_OK;
        }
    }

    ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                  "autocert: account rollover keygen thread unavailable; "
                  "orders for this CA wait");
    return NGX_ERROR;
}

#endif /* NGX_THREADS */


static void
ngx_autocert_account_free_recovery(ngx_autocert_account_t *acct)
{
    if (acct->recovery != NULL) {
        (void) ngx_autocert_close(acct->recovery->dfd);
        if (acct->recovery->next_key != NULL) {
            ngx_http_autocert_key_free(acct->recovery->next_key);
        }
        acct->recovery = NULL;
    }
}


static void
ngx_autocert_account_finish(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    if (acct->done) {
        return;
    }
    acct->done = 1;
    ngx_autocert_account_free_recovery(acct);

    if (rc == NGX_OK) {
        u_char     safe_buf[256];
        ngx_str_t  safe_kid = ngx_autocert_account_kid_log_safe(
                                 &acct->kid, safe_buf, sizeof(safe_buf));

        ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                      "autocert: ACME account registered, kid \"%V\"%s",
                      &safe_kid, acct->fixed_pem.len == 0 ? ""
                      : "; use this URL for \"accounturi\" in a CAA record");
    }

    /*
     * The kid/nonce/url strings live in acct->pool; the caller still needs kid
     * after we return, so we do NOT destroy acct->pool here — it is released by
     * ngx_autocert_account_free() once the caller is done with the account.
     */
    if (acct->handler) {
        acct->handler(acct, rc);
    }
}


void
ngx_autocert_account_free(ngx_autocert_account_t *acct)
{
#if (NGX_THREADS)
    if (ngx_autocert_rollover_account == acct) {
        ngx_autocert_rollover_account = NULL;
    }
#endif

    ngx_autocert_account_free_recovery(acct);
    if (acct->key) {
        ngx_http_autocert_key_free(acct->key);
        acct->key = NULL;
    }
    if (acct->nonce_pool) {
        ngx_destroy_pool(acct->nonce_pool);
        acct->nonce_pool = NULL;
    }
    /* In-flight POST pools: normally NULL, set when the worker exits or
     * reloads during a POST. */
    if (acct->post_pool) {
        ngx_destroy_pool(acct->post_pool);
        acct->post_pool = NULL;
    }
    if (acct->post_fail_pool) {
        ngx_destroy_pool(acct->post_fail_pool);
        acct->post_fail_pool = NULL;
        acct->post_fail_req = NULL;
    }
    if (acct->pool) {
        ngx_destroy_pool(acct->pool);
        acct->pool = NULL;
    }
}
