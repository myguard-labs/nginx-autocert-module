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

#include "ngx_autocert_shared.h"
#include "ngx_autocert_account.h"
#include "ngx_autocert_json.h"
#include "ngx_http_autocert_crypto.h"

#include <openssl/pem.h>

#include <fcntl.h>

#if !(NGX_WIN32)
#include <unistd.h>
#endif


struct ngx_autocert_account_recovery_s {
    EVP_PKEY         *next_key;
    ngx_file_uniq_t   key_ino;
    ngx_file_uniq_t   next_ino;
    int               dfd;
    ngx_uint_t        probe_next;
};


static ngx_int_t ngx_autocert_account_load_key(ngx_autocert_account_t *acct);
static ngx_int_t ngx_autocert_account_save_key(ngx_autocert_account_t *acct,
    int dfd, const char *leaf);
static ngx_int_t ngx_autocert_account_start(ngx_autocert_account_t *acct,
    ngx_str_t *method, ngx_str_t *url, ngx_str_t *body, ngx_str_t *ctype,
    ngx_autocert_acme_handler_pt handler);
static void ngx_autocert_account_directory_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static void ngx_autocert_account_nonce_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_account_post_account(
    ngx_autocert_account_t *acct);
static void ngx_autocert_account_register_done(
    ngx_autocert_acme_request_t *req, ngx_int_t rc);
static ngx_int_t ngx_autocert_account_read_key(ngx_autocert_account_t *acct,
    int fd, const char *suffix, EVP_PKEY **key, ngx_file_uniq_t *ino);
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


/*
 * TOCTOU hardening: open the directory that contains key_path with
 * O_DIRECTORY|O_NOFOLLOW and return its fd plus a pointer to the leaf component
 * (the basename, no '/'). The caller does openat(dirfd, leaf, ...) so neither
 * the parent chain nor the final component can be redirected through a planted
 * symlink between operations — the kernel resolves the leaf against the pinned
 * directory inode. Returns -1 on failure (errno set). On success *leaf points
 * into key_path.data (NUL-terminated original; leaf is a suffix that is itself
 * NUL-terminated because key_path is).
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
    char *norm, size_t norm_cap, const char **leaf)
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
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: open store root failed");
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
            ngx_err_t  err = ngx_errno;
            *slash = '/';               /* restore `norm` before any return */
            (void) ngx_autocert_close(dfd);
            if (nfd == -1) {
                ngx_log_error(NGX_LOG_ERR, acct->log, err,
                              "autocert: open key dir component failed");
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
    acct->key = NULL;
    acct->recovery = NULL;
    ngx_str_null(&acct->kid);
    ngx_str_null(&acct->new_nonce_url);
    ngx_str_null(&acct->new_account_url);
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
 * Load the account key from <key_path>, or generate + persist one if the file
 * is absent. Stored as unencrypted PKCS#8 PEM with 0600 perms (helper is the
 * only reader). On any error returns NGX_ERROR.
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

    /* Pin the directory through lookup and creation, and keep it through
     * recovery if a pending key exists. Nonblocking opens let fstat reject
     * nonregular files without waiting on them. */
    dfd = ngx_autocert_account_open_keydir(acct, norm, sizeof(norm), &leaf);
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
        if (ngx_autocert_account_save_key(acct, dfd, leaf) != NGX_OK) {
            goto done;
        }
    } else {
        if (ngx_autocert_account_read_key(acct, fd, "", &acct->key, &key_ino)
            != NGX_OK)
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
                    &acct->key_path, curve );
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
                                        &recovery->next_ino) != NGX_OK)
        {
            goto done;
        }

        recovery->dfd = dfd;
        recovery->key_ino = key_ino;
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


static ngx_int_t
ngx_autocert_account_read_key(ngx_autocert_account_t *acct, int fd,
    const char *suffix, EVP_PKEY **key, ngx_file_uniq_t *ino)
{
    ngx_str_t    pem;
    ssize_t      n;
    size_t       off;
    ngx_int_t    rc;

    {
        ngx_autocert_stat_t  st;

        if (ngx_autocert_fstat(fd, &st) == -1
            || st.st_size <= 0
            || st.st_size > 64 * 1024)
        {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key \"%V%s\" bad size",
                          &acct->key_path, suffix);
            return NGX_ERROR;
        }

        /* Must be a plain file owned tightly: reject anything with group/other
         * permission bits set (the private key must stay 0600). */
        if (!S_ISREG(st.st_mode)) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key \"%V%s\" is not a regular "
                          "file",
                          &acct->key_path, suffix);
            return NGX_ERROR;
        }
        if (st.st_mode & (S_IRWXG | S_IRWXO)) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key \"%V%s\" has group/other "
                          "permissions (must be 0600)", &acct->key_path,
                          suffix);
            return NGX_ERROR;
        }
        if (st.st_uid != ngx_autocert_geteuid()) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: account key \"%V%s\" is not owned by "
                          "the helper user", &acct->key_path, suffix);
            return NGX_ERROR;
        }
        pem.len = (size_t) st.st_size;
        *ino = st.st_ino;
    }

    pem.data = ngx_pnalloc(acct->pool, pem.len);
    if (pem.data == NULL) {
        return NGX_ERROR;
    }

    for (off = 0; off < pem.len; /* void */) {
        n = ngx_autocert_read(fd, pem.data + off, pem.len - off);

        if (n < 0) {
            if (ngx_autocert_err_is_intr(ngx_errno)) {
                continue;
            }
            break;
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

    if (n != (ssize_t) pem.len) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: short read on account key \"%V%s\"",
                      &acct->key_path, suffix);
        /* pem.len still holds the allocation extent, not the partial fill
         * length, but the whole buffer was freshly allocated for this read
         * and never held anything else, so wiping the full extent covers
         * whatever bytes did land before the short read. */
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    rc = ngx_http_autocert_key_from_pem(&pem, key);

    /* Last read of the on-disk private key PEM: key_from_pem has parsed it
     * into an EVP_PKEY that owns its own copy, so the buffer is dead here on
     * BOTH the success and the parse-failure path. It lives in the account
     * pool, which is not freed until worker exit. */
    ngx_http_autocert_cleanse(&pem);

    /* key_from_pem returns NGX_OK only after assigning a non-NULL *key;
     * the second guard is unreachable with that contract, but fails closed
     * if a future key parser violates it. */
    if (rc != NGX_OK || *key == NULL) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: parse account key \"%V%s\" failed",
                      &acct->key_path, suffix);
        return NGX_ERROR;
    }

    return NGX_OK;
}

/*
 * Persist the account key. dfd is the caller's pinned parent dir fd and leaf
 * the single-component key filename relative to it; the SAME fd was used for
 * the load-time absence check, so there is no swap window between probe and
 * create, and the dir fsync below is provably of the inode we wrote into. The
 * caller owns dfd and closes it; this function never closes it.
 */
static ngx_int_t
ngx_autocert_account_save_key(ngx_autocert_account_t *acct, int dfd,
    const char *leaf)
{
    ngx_str_t    pem;
    int          fd;
    size_t       off;

    if (ngx_http_autocert_key_to_pem(acct->pool, acct->key, &pem) != NGX_OK) {
        /* The only exit between the "generating account key" NOTICE and the
         * terminal "generated + saved" one that logged nothing at all. */
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: serialize account key \"%V\" to PEM failed",
                      &acct->key_path);
        return NGX_ERROR;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, acct->log, 0,
                   "autocert: persisting account key to \"%V\", %uz PEM bytes",
                   &acct->key_path, pem.len);

    /*
     * Exclusive create at 0600, no symlink follow: never world-readable, never
     * clobber an existing key, never be redirected through a planted symlink at
     * the leaf (parent chain is pinned by dfd). O_EXCL is the point — this is
     * only reached when the load open returned ENOENT, so the file should not
     * exist; if it now does (race) we bail rather than overwrite.
     */
    fd = ngx_autocert_openat_mode(dfd, leaf,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: create account key \"%V\" failed",
                      &acct->key_path);
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    /*
     * Force the perms rather than trusting the create mode. On POSIX O_CREAT
     * honours umask, so a permissive umask would widen the key; on win32 the
     * mode argument is not applied at creation at all (NtCreateFile takes a
     * security descriptor, and the file lands with the parent directory's
     * inherited DACL) and ngx_autocert_fchmod() is the ONLY thing that
     * narrows it to the owner. Without this the account key would be readable
     * by whatever the store directory grants, and the load path's own
     * group/other guard would then reject the key this function just wrote.
     * Same reasoning and same placement as ngx_autocert_order_write_tmp_at().
     */
    if (ngx_autocert_fchmod(fd, 0600) == -1) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: fchmod account key \"%V\" failed",
                      &acct->key_path);
        ngx_autocert_close(fd);
        (void) ngx_autocert_unlinkat(dfd, leaf, 0);       /* no exposed key */
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    for (off = 0; off < pem.len; /* void */) {
        ssize_t  n = ngx_autocert_write(fd, pem.data + off, pem.len - off);

        if (n <= 0) {
            if (n < 0 && ngx_autocert_err_is_intr(ngx_errno)) {
                continue;
            }
            ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                          "autocert: write account key \"%V\" failed",
                          &acct->key_path);
            ngx_autocert_close(fd);
            (void) ngx_autocert_unlinkat( dfd, leaf, 0 ); /* no partial key */
            ngx_http_autocert_cleanse(&pem);
            return NGX_ERROR;
        }
        off += (size_t) n;
    }

    /* Last use of the key PEM: it is now on disk. Wipe the pool copy before
     * any of the exits below — the account pool is long-lived, so leaving it
     * there would keep the private key readable for the worker's lifetime.
     * Placed after the write loop rather than at each return so every exit
     * path from here on is covered by construction. */
    ngx_http_autocert_cleanse(&pem);

    /* Durably persist before close: the O_EXCL load path only regenerates on
     * ENOENT, so a crash that left a zero/partial key would be refused forever.
     * fsync the file (EINTR-retried). */
    while (ngx_autocert_fsync(fd) != 0) {
        if (ngx_autocert_err_is_intr(ngx_errno)) {
            continue;
        }
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: fsync account key \"%V\" failed",
                      &acct->key_path);
        ngx_autocert_close(fd);
        (void) ngx_autocert_unlinkat(dfd, leaf, 0);
        return NGX_ERROR;
    }

    if (ngx_autocert_close(fd) == -1) {
        ngx_log_error(NGX_LOG_ERR, acct->log, ngx_errno,
                      "autocert: close account key \"%V\" failed",
                      &acct->key_path);
        (void) ngx_autocert_unlinkat(dfd, leaf, 0);
        return NGX_ERROR;
    }

    /* Best-effort: fsync the containing directory (the pinned dfd) so the new
     * key's dentry is durable too. The key file itself is already fully
     * written + fsynced + closed, so a dir fsync failure (e.g. a filesystem
     * that rejects directory fsync) must NOT delete it or fail the save. */
    while (ngx_autocert_fsync_dir(dfd) != 0) {
        if (ngx_autocert_err_is_intr(ngx_errno)) {
            continue;
        }
        ngx_log_error(NGX_LOG_WARN, acct->log, ngx_errno,
                      "autocert: fsync key dir failed (best-effort)");
        break;
    }

    ngx_log_error(NGX_LOG_NOTICE, acct->log, 0,
                  "autocert: generated + saved account key \"%V\"",
                  &acct->key_path);
    return NGX_OK;
}


/*
 * Allocate a per-step request on its own pool and launch it. The request pool
 * is the request's `data` so the step handler can destroy it after copying out
 * what it needs.
 */
static ngx_int_t
ngx_autocert_account_start(ngx_autocert_account_t *acct, ngx_str_t *method,
    ngx_str_t *url, ngx_str_t *body, ngx_str_t *ctype,
    ngx_autocert_acme_handler_pt handler)
{
    ngx_pool_t                   *pool;
    ngx_autocert_acme_request_t  *req;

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

    if (ngx_autocert_acme_request(req) != NGX_OK) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_autocert_account_directory_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_account_t     *acct = req->data;
    ngx_autocert_json_value_t  *root;
    ngx_str_t                   nn, na;
    ngx_str_t                   scheme = ngx_string("https://");
    ngx_int_t                   ok = NGX_ERROR;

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
        }
    }

    ngx_destroy_pool(req->pool);

    if (ok != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: ACME directory missing/invalid endpoints");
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
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *nonce;
    ngx_int_t                ok = NGX_ERROR;

    /* newNonce replies 200 (GET) or 204 (HEAD); either way the nonce is in the
     * Replay-Nonce header. */
    if (rc == NGX_OK && (req->status == 200 || req->status == 204)) {
        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL && nonce->len > 0
            && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
        {
            ok = NGX_OK;
        }
    }

    ngx_destroy_pool(req->pool);

    if (ok != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: no Replay-Nonce from newNonce");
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
 * nonce and the target URL; the payload agrees to the ToS.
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
     * The newAccount payload carries ToS agreement plus two optional members:
     *  - contact:["mailto:<email>"] (audit LOW) when an account email is set;
     *  - externalAccountBinding:<JWS> (M15, RFC 8555 §7.3.4) when EAB is set.
     * EAB is sent ONLY on newAccount — kid-signed POSTs never carry it. Both
     * the email and new_account_url (json_safe above) land in signed JSON, so
     * the email is json_safe-checked too. Build the payload once with whichever
     * members are present:
     *   {"termsOfServiceAgreed":true[,"contact":[...]]
     *   [,"externalAccountBinding":...]}
     */
    if (acct->recovery != NULL) {
        ngx_str_set(&payload, "{\"onlyReturnExisting\":true}");

    } else if (acct->email.len != 0 || acct->eab_kid.len != 0) {
        ngx_str_t  contact = ngx_null_string;
        size_t     contact_size;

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

        contact_size =
            sizeof( "{\"termsOfServiceAgreed\":true}" ) - 1 + contact.len +
            ( eab.len ? sizeof( ",\"externalAccountBinding\":" ) - 1 + eab.len
                      : 0 );
        payload.data = ngx_pnalloc(acct->pool, contact_size);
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
    ngx_file_uniq_t ino)
{
    ngx_autocert_stat_t  st;

    return ngx_autocert_fstatat(dfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0
           && S_ISREG(st.st_mode) && st.st_ino == ino
           && (st.st_mode & (S_IRWXG | S_IRWXO)) == 0
           && st.st_uid == ngx_autocert_geteuid();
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
        return 0;
    }
    if (ngx_autocert_account_read_key(acct, fd, suffix, &key, &ino) == NGX_OK
        && ino == expected_ino && EVP_PKEY_eq(key, probed) == 1)
    {
        ctx = EVP_PKEY_CTX_new(key, NULL);
        if (ctx != NULL) {
            same = EVP_PKEY_pairwise_check(ctx) == 1;
            EVP_PKEY_CTX_free(ctx);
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
ngx_autocert_account_resolve_pending(ngx_autocert_account_t *acct)
{
    ngx_autocert_account_recovery_t  *recovery = acct->recovery;
    int                              dfd = recovery->dfd;
    ngx_int_t                        rc;

    if (!ngx_autocert_account_key_unchanged(dfd, "account.key",
                                            recovery->key_ino)
        || !ngx_autocert_account_key_unchanged(dfd,
                                     NGX_AUTOCERT_ACCOUNT_KEY_NEXT,
                                     recovery->next_ino)
        || !ngx_autocert_account_key_contents_unchanged(acct, 0)
        || !ngx_autocert_account_key_contents_unchanged(acct, 1))
    {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: account key files changed during recovery");
        return NGX_ERROR;
    }

    if (recovery->probe_next) {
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
                      recovery->probe_next ? "promote" : "discard");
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

    if (recovery->probe_next) {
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


static ngx_str_t *
ngx_autocert_account_recovery_location(ngx_autocert_acme_request_t *req)
{
    ngx_autocert_acme_header_t  *h;
    ngx_str_t                  *loc = NULL;
    ngx_uint_t                  i;
    const ngx_str_t             name = ngx_string("Location");

    /* A successful ACME response has an allocated header array: the parser
     * creates it before returning NGX_DONE. NULL is unreachable here after
     * rc == NGX_OK; retain this guard for a future parser contract change. */
    if (req->headers == NULL) {
        return NULL;
    }

    h = req->headers->elts;
    for (i = 0; i < req->headers->nelts; i++) {
        if (h[i].name.len == name.len
            && ngx_strncasecmp(h[i].name.data, name.data, name.len) == 0)
        {
            if (loc != NULL) {
                return NULL;
            }
            loc = &h[i].value;
        }
    }

    return loc;
}


/*
 * An authenticated 200 resolves recovery and supplies the existing kid.
 * RFC 8555 §7.3.1 allows switching probes only after the current key got a
 * 400 accountDoesNotExist. Every other outcome preserves both key files.
 */
static void
ngx_autocert_account_recover_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_account_t       *acct = req->data;
    ngx_autocert_json_value_t    *root;
    ngx_str_t                   *loc, *nonce;
    ngx_int_t                    result = NGX_ERROR;

    if (rc == NGX_OK && (req->status == 200 || req->status == 400)
        && req->body_out.len != 0)
    {
        root = ngx_autocert_json_parse(req->pool, req->body_out.data,
                                       req->body_out.len);
        if (req->status == 200) {
            loc = ngx_autocert_account_recovery_location(req);
            if (loc != NULL
                && ngx_autocert_account_json_safe(loc)
                && ngx_autocert_acme_same_origin(req->pool, loc,
                                                 &acct->directory_url)
                && ngx_autocert_account_recovery_member(root, "status", "valid")
                && ngx_autocert_account_dup(acct, &acct->kid, loc) == NGX_OK)
            {
                nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
                /* A missing nonce leaves the consumed probe nonce in acct;
                 * a later JWS would reuse it. Keep both files for retry. */
                if (nonce != NULL && nonce->len > 0
                    && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
                {
                    result = ngx_autocert_account_resolve_pending(acct);
                }
            }

        } else if (ngx_autocert_account_recovery_member(root, "type",
                   "urn:ietf:params:acme:error:accountDoesNotExist"))
        {
            if (!acct->recovery->probe_next) {
                acct->recovery->probe_next = 1;
                acct->register_retried = 0;
                ngx_destroy_pool(req->pool);
                if (ngx_autocert_account_fetch_register_nonce(acct) != NGX_OK) {
                    ngx_autocert_account_finish(acct, NGX_ERROR);
                }
                return;
            }

            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: neither account key exists at the CA");
            result = NGX_DECLINED;

        } else if (!acct->register_retried
                   && ngx_autocert_account_recovery_member(root, "type",
                       "urn:ietf:params:acme:error:badNonce"))
        {
            nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
            if (nonce != NULL
                && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
            {
                acct->register_retried = 1;
                ngx_destroy_pool(req->pool);
                if (ngx_autocert_account_post_account(acct) != NGX_OK) {
                    ngx_autocert_account_finish(acct, NGX_ERROR);
                }
                return;
            }

        } else if (ngx_autocert_account_recovery_member(root, "type",
                       "urn:ietf:params:acme:error:badSignatureAlgorithm")
                   && EVP_PKEY_is_a(acct->recovery->probe_next
                       ? acct->recovery->next_key : acct->key, "ML-DSA-65"))
        {
            result = NGX_DECLINED;
        }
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
    ngx_str_t               *loc;
    ngx_int_t                result = NGX_ERROR;

    if (acct->recovery != NULL) {
        ngx_autocert_account_recover_done(req, rc);
        return;
    }

    /* 201 Created (new) or 200 OK (existing account, returnExisting). The kid
     * is the account URL in the Location header. */
    if (rc == NGX_OK && (req->status == 201 || req->status == 200)) {
        loc = ngx_autocert_acme_header(req, "Location");
        if (loc != NULL && loc->len > 0
            && ngx_autocert_account_dup(acct, &acct->kid, loc) == NGX_OK)
        {
            ngx_str_t  *nonce;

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

    /*
     * newAccount is a one-shot POST (its own JWK-signed path, not the M6a
     * kid-signed primitive), so it didn't share that path's badNonce retry.
     * A fresh ACME server occasionally rejects the first nonce (badNonce) —
     * re-fetch newNonce and re-POST newAccount once. (This is why CI previously
     * needed PEBBLE_WFE_NONCEREJECT=0.)
     */
    if (result != NGX_OK && !acct->register_retried
        && ngx_autocert_account_is_bad_nonce(req))
    {
        acct->register_retried = 1;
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

        ngx_log_error( NGX_LOG_ERR, acct->log, 0,
                       "autocert: newAccount failed, status %ui: %V",
                       req->status, &safe_body );
        ngx_autocert_account_log_problem_type(acct, &type);

        if (rc == NGX_OK && req->status >= 400 && req->status < 500
            && type.len == bad_algorithm.len
            && ngx_memcmp(type.data, bad_algorithm.data, type.len) == 0
            && EVP_PKEY_is_a(acct->key, "ML-DSA-65"))
        {
            result = NGX_DECLINED;
        }
    }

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
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *nonce;
    ngx_int_t                ok = NGX_ERROR;

    if (rc == NGX_OK && (req->status == 200 || req->status == 204)) {
        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL && nonce->len > 0
            && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
        {
            ok = NGX_OK;
        }
    }

    ngx_destroy_pool(req->pool);

    if (ok != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: no Replay-Nonce on newAccount retry");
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
static ngx_uint_t ngx_autocert_account_is_bad_nonce(
    ngx_autocert_acme_request_t *req);
static void ngx_autocert_account_post_fail(ngx_autocert_account_t *acct,
    ngx_uint_t bad_nonce_retry_not_sent);
static ngx_int_t ngx_autocert_account_set_nonce(ngx_autocert_account_t *acct,
    ngx_str_t *nonce);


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


ngx_int_t
ngx_autocert_account_post(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_str_t *payload, ngx_autocert_acme_handler_pt handler, void *data)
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
    ngx_memcpy(acct->post_payload.data, payload->data, payload->len);
    acct->post_payload.len = payload->len;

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

    if (ngx_autocert_account_send_post(acct) != NGX_OK) {
        ngx_destroy_pool(acct->post_fail_pool);
        acct->post_fail_pool = NULL;
        acct->post_fail_req = NULL;
        ngx_destroy_pool(acct->post_pool);
        acct->post_pool = NULL;
        return NGX_ERROR;
    }

    return NGX_OK;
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

        if (ngx_autocert_acme_request(req) != NGX_OK) {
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


/* True if the response is an ACME badNonce error (type ends with
 * ":badNonce"). ACME errors are 4xx with a problem+json body. */
static ngx_uint_t
ngx_autocert_account_is_bad_nonce(ngx_autocert_acme_request_t *req)
{
    ngx_str_t             type = ngx_autocert_account_problem_type(req);
    static const u_char   suffix[] = ":badNonce";

    if (type.len < sizeof(suffix) - 1) {
        return 0;
    }

    return ngx_strncmp(type.data + type.len - (sizeof(suffix) - 1),
                       suffix, sizeof(suffix) - 1) == 0;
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
 * req->data and finish its state machine); status 0 marks "no HTTP response".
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
    req->status = 0;
    req->bad_nonce_retry_not_sent = bad_nonce_retry_not_sent;

    handler(req, NGX_ERROR);
}


static void
ngx_autocert_account_post_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *nonce;

    /* Refresh the account nonce from any response that carries one (success or
     * error — ACME returns a fresh nonce on most replies). Stored in the
     * resettable nonce pool so nonces don't accumulate. A transport failure
     * after the full header block (e.g. a body over the receive cap) still
     * spent the old nonce at the CA, so take the fresh one from those headers
     * too instead of replaying the spent nonce on the next POST. */
    if (rc == NGX_OK || req->headers_done) {
        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL && nonce->len > 0) {
            (void) ngx_autocert_account_set_nonce(acct, nonce);
        }
    }

    /* badNonce: re-fetch newNonce and retry the same POST once. */
    if (rc == NGX_OK && !acct->post_retried
        && ngx_autocert_account_is_bad_nonce(req))
    {
        acct->post_retried = 1;
        ngx_destroy_pool(req->pool);

        ngx_log_error(
            NGX_LOG_NOTICE, acct->log, 0,
            "autocert: badNonce, re-fetching nonce and retrying POST" );

        {
            ngx_pool_t                   *pool;
            ngx_autocert_acme_request_t  *nreq;
            ngx_str_t                     get = ngx_string("GET");

            pool = ngx_create_pool(NGX_MIN_POOL_SIZE, acct->log);
            if (pool == NULL) {
                ngx_autocert_account_post_fail(acct, 1);
                return;
            }
            nreq = ngx_pcalloc(pool, sizeof(ngx_autocert_acme_request_t));
            if (nreq == NULL) {
                ngx_destroy_pool(pool);
                ngx_autocert_account_post_fail(acct, 1);
                return;
            }
            nreq->client = acct->client;
            nreq->pool = pool;
            nreq->log = acct->log;
            nreq->method = get;
            nreq->url = acct->new_nonce_url;
            nreq->handler = ngx_autocert_account_renonce_done;
            nreq->data = acct;

            if (ngx_autocert_acme_request(nreq) != NGX_OK) {
                ngx_destroy_pool(pool);
                ngx_autocert_account_post_fail(acct, 1);
            }
        }
        return;
    }

    /* Terminal success: hand the finished request to the caller, then it owns
     * req->pool (it must destroy it). Release the per-POST signing pool and the
     * unused reserved failure pool first. */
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
     * what it passed to ngx_autocert_account_post(). */
    req->data = acct->post_data;

    if (acct->post_handler) {
        acct->post_handler(req, rc);
    } else {
        ngx_destroy_pool(req->pool);
    }
}


static void
ngx_autocert_account_renonce_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc)
{
    ngx_autocert_account_t  *acct = req->data;
    ngx_str_t               *nonce;
    ngx_int_t                ok = NGX_ERROR;

    if (rc == NGX_OK && (req->status == 200 || req->status == 204)) {
        nonce = ngx_autocert_acme_header(req, "Replay-Nonce");
        if (nonce != NULL && nonce->len > 0
            && ngx_autocert_account_set_nonce(acct, nonce) == NGX_OK)
        {
            ok = NGX_OK;
        }
    }

    ngx_destroy_pool(req->pool);

    if (ok != NGX_OK || ngx_autocert_account_send_post(acct) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                      "autocert: badNonce retry failed");
        ngx_autocert_account_post_fail(acct, 1);
    }
}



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
                      "autocert: ACME account registered, kid \"%V\"",
                      &safe_kid);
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
    ngx_autocert_account_free_recovery(acct);
    if (acct->key) {
        ngx_http_autocert_key_free(acct->key);
        acct->key = NULL;
    }
    if (acct->nonce_pool) {
        ngx_destroy_pool(acct->nonce_pool);
        acct->nonce_pool = NULL;
    }
    /* In-flight POST pools (normally NULL when the account is freed — it is
     * freed only on register failure, before any kid POST — but release them
     * defensively so a future caller can't leak them). */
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
