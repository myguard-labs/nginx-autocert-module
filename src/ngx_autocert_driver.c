/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_driver — the ACME engine driver, run on worker 0.
 *
 * The ACME state machine (account bootstrap, order flow, renewal scheduler) is
 * process-agnostic: it only needs an nginx event loop, a cycle->log, and the
 * outbound TLS client. Rather than run it in a privileged master-spawned helper
 * (the old M4a model, which alone caused the cold-crash problem and was the
 * outlier vs angie's native acme and the official Rust nginx-acme — both drive
 * ACME from worker 0), it is armed from the http module's init_process, gated
 * to worker 0 (or single-process mode). The store dir and account.key are
 * therefore written by the worker user.
 *
 *   - ngx_autocert_driver_init_process() arms the one-shot kick timer (which
 *     builds the client + bootstraps the account, then arms the renewal
 *     scheduler). It runs inside the worker's normal event loop, so no signal
 *     setup, listening-socket close, or channel plumbing is needed — the worker
 *     already did all of that.
 *   - ngx_autocert_driver_exit_process() tears the engine state down on worker
 *     exit (frees the account, in-flight order, and outbound client).
 *
 * Engine TUs (account.c / order.c / acme.c / json.c / challenge.c / alpn.c) are
 * reused unchanged; only the driving process moved.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#if !(NGX_WIN32)
#include <sys/stat.h>          /* mkdirat(2) — M3 per-CA account dirs */
#endif
#include <fcntl.h>             /* openat/AT_* — M3 atomic key migration */
#include <errno.h>             /* EINVAL/ENOTTY/EOPNOTSUPP for renameat2 */

#if !(NGX_WIN32)
#include <sys/file.h>          /* flock(2) — interprocess singleton gate */
#include <unistd.h>            /* close(2), renameat(2) */
#include <dirent.h>            /* A6: opendir/readdir the store container */
#endif

/*
 * M3: migrate the legacy account key with RENAME_NOREPLACE so it can never
 * clobber a key that appeared at the destination after our absence check
 * (renameat2 is Linux 3.15+; called via syscall() to avoid a glibc wrapper
 * dependency, with a plain rename() fallback on ENOSYS/EINVAL — mirrors the
 * RENAME_EXCHANGE use in ngx_autocert_order.c).
 */
#if defined(__linux__)
#include <sys/syscall.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#endif

#include "ngx_autocert_account.h"
#include "ngx_autocert_acme.h"
#include "ngx_autocert_alpn.h"
#include "ngx_autocert_ari.h"     /* PQC-11c: RFC 9773 hint pures */
#include "ngx_autocert_challenge.h"
#include "ngx_autocert_driver.h"
#include "ngx_autocert_metrics.h"  /* order results for autocert_metrics */
#include "ngx_autocert_order.h"
#include "ngx_autocert_pqdue.h"    /* PQC-11a: PQ renewal window pures */
#include "ngx_autocert_ratecap.h"  /* A3.4: rate-cap + wildcard-cover pures */
#include "ngx_autocert_requests.h" /* A3.3: runtime request drain/set_state */
#include "ngx_autocert_serve.h"    /* PQC-11a: stored PQ snapshot validity */
#include "ngx_autocert_shared.h"
#include "ngx_autocert_answers.h"
#include "ngx_autocert_shared_store.h" /* one order among several hosts */
#include "ngx_autocert_timeconv.h" /* seconds->ms clamp for resolver_timeout */
#include "ngx_http_autocert_conf.h" /* store-layout enum */
#include "ngx_http_autocert_crypto.h"

#define NGX_AUTOCERT_KICK         500     /* ms; defer first ACME fetch */
#define NGX_AUTOCERT_RELOCK                                                    \
    5000 /* ms; retry the singleton lock so the                                \
          * surviving worker 0 takes over after a                              \
          * reload/USR2 retires the prior holder */
/* Slower retry after an error taking the lock (EMFILE, EIO, ENOLCK), and how
 * often a lasting error is logged again. Shorter under NGX_AUTOCERT_TEST so
 * driver-idle-lock.py can observe both. */
#if (NGX_AUTOCERT_TEST)
#define NGX_AUTOCERT_RELOCK_ERROR 4000             /* 4s, ms (test) */
#define NGX_AUTOCERT_RELOCK_LOG   (10 * 1000)      /* 10s, ms (test) */
#else
#define NGX_AUTOCERT_RELOCK_ERROR 30000            /* 30s, ms */
#define NGX_AUTOCERT_RELOCK_LOG   (60 * 60 * 1000) /* 1h, ms */
#endif
#define NGX_AUTOCERT_KICK_RETRY   30000   /* ms; re-kick after a transient
                                           * bootstrap failure (client build /
                                           * OOM / register start) so the driver
                                           * doesn't sit idle until reload */
/* A CA that keeps failing its bootstrap is tried again after KICK_RETRY, then
 * twice as long each time up to a maximum. Its own Retry-After can ask for
 * more. The maximum is short while the CA sends no HTTP answer at all: that
 * is an outage, and the retry costs the CA little. */
#define NGX_AUTOCERT_KICK_RETRY_MAX  (60 * 60 * 1000) /* 1h, ms */
#define NGX_AUTOCERT_KICK_RETRY_DOWN (60 * 1000)      /* 1m, ms */
#define NGX_AUTOCERT_HTTP_TIMEOUT 30000   /* ms; per-request transport timeout \
                                           */

/*
 * A6: marker filename dropped beside a runtime cert's fullchain so the driver
 * can rebuild the requests shm zone from disk after a real process restart
 * (fresh shm, unlike a single-process reload which inherits the old segment).
 * Leading dot keeps it out of any directory listing a store tool might do.
 *
 * NGX_AUTOCERT_RUNTIME_MARKER and its open-flag contract
 * (NGX_AUTOCERT_MARKER_OPEN_WRITE / _READ) are defined once in
 * ngx_autocert_shared.h so ci/tests/unit/test_marker_open.c shares the exact
 * same flags this file uses, instead of keeping its own copy that could
 * silently drift from production.
 */


/*
 * M5 per-name failure backoff slot. Defined up here (was below the scheduler
 * section) because each CA's state now carries its own per-name backoff array.
 */
typedef struct {
    time_t      next_eligible;   /* don't retry before this (0 = ready) */
    ngx_uint_t  fails;           /* consecutive failures */
} ngx_autocert_backoff_t;


/*
 * PQC-11a: a name's PQ renewal state. The stored standalone snapshot decides
 * whether an order is due; next_due caches when it becomes due (0: unknown)
 * for the sweep wake. Worker memory only: a restarted worker reads the
 * snapshot again instead of re-ordering.
 */
typedef struct {
    ngx_autocert_backoff_t  backoff;
    time_t                 next_due;
    ngx_uint_t             notyet_logged;  /* future not_before reported */
    ngx_uint_t             unstorable_logged; /* unstorable name reported */
    /* PQC-11c: RFC 9773 renewal hint, worker memory only: it is advisory and
     * refetched, and a restart falls back to the local window. Bound to the
     * snapshot (ari_nb, ari_na) and the leaf (ari_id) it was fetched for. */
    time_t                 ari_at;     /* hinted renewal time, 0: none */
    time_t                 ari_nb;
    time_t                 ari_na;
    time_t                 ari_next;   /* no renewalInfo fetch before this */
    time_t                 ari_local;  /* 11a local renewal time */
    ngx_uint_t             ari_ok;     /* last check: valid, not-due snapshot */
    size_t                 ari_id_len;
    u_char                 ari_id[NGX_AUTOCERT_ARI_CERTID_MAX]; /* CertID */
} ngx_autocert_pqc_attempt_t;

/* ngx_autocert_pqc_due() verdicts (NGX_AUTOCERT_PQC_*): ngx_autocert_pqdue.h */


/*
 * M5 multi-engine driver: one ACME engine per distinct CA the instance issues
 * against (ngx_autocert_conf.ca_list, an ngx_autocert_ca_entry_t array grouped
 * by effective CA at postconfig). Each CA gets its own outbound client, its own
 * registered account (with that CA's directory URL + EAB), and its own per-name
 * backoff array. A SINGLE order is in flight across all CAs at any time
 * (ngx_autocert_order below) and the renewal scheduler walks CAs × names with a
 * (ca, name) cursor, so the ACME flows never overlap. Account bootstrap is
 * SEQUENTIAL: CA[i]'s registration terminal starts CA[i+1]'s; when the last
 * account is live (or skipped) the scheduler is armed.
 */
typedef struct {
    ngx_autocert_ca_entry_t *entry; /* &ca_list[i]: ca_conf,names,hash,key */
    ngx_str_t                    ca_log;        /* its CA URL, for logs */
    ngx_autocert_acme_client_t   client;       /* per-CA outbound client */
    ngx_uint_t                   client_ready;
    ngx_autocert_account_t      *account;      /* per-CA registered account */
    ngx_pool_t                  *account_pool;
    ngx_uint_t                   account_live;  /* registration succeeded */
    ngx_uint_t                   account_declined; /* until worker exit */
    ngx_uint_t                   account_pqc;   /* actual live signing key */
    ngx_uint_t                   rollover_attempted;
    ngx_uint_t                   migrate_flat_key;
    ngx_msec_t                   bootstrap_at;    /* no attempt before this */
    ngx_uint_t                   bootstrap_fails; /* until an order works */
    ngx_uint_t                   bootstrap_told;  /* retry logged */
    /* Dual-cert: one backoff slot per (name, keytype). Flat array sized
     * names*backoff_nkt; slot index = name_i*backoff_nkt + kt_i. */
    ngx_autocert_backoff_t      *backoff;
    ngx_uint_t                   backoff_n;     /* total slots (names*nkt) */
    ngx_uint_t                   backoff_nkt;   /* keytypes per name (stride) */
    ngx_autocert_ari_classic_t  *classic_ari;    /* same slots as backoff */
    ngx_autocert_pqc_attempt_t  *pqc;            /* one attempt slot per name */
    time_t                      pqc_retry_after;  /* CA-wide hold */
    time_t                      ari_hold;   /* no renewalInfo fetch
                                             * for this CA before this */
} ngx_autocert_ca_state_t;


/* Orders the CA accepted and then asked to wait for. A ticket has all that
 * ngx_autocert_order_resume() needs, and owns the key. */
#define NGX_AUTOCERT_PARKED_MAX       32
#define NGX_AUTOCERT_PARKED_AGAIN     (24 * 60 * 60) /* s: no new wait after */
#define NGX_AUTOCERT_PARKED_AGE       (48 * 60 * 60) /* s: dropped after */
#define NGX_AUTOCERT_PARKED_URL_MAX   2048
#define NGX_AUTOCERT_PARKED_NAME_MAX  253

typedef struct {
    ngx_autocert_ca_state_t     *state;     /* with name, key_type: lookup */
    ngx_uint_t                   key_type;
    ngx_str_t                    name;
    ngx_str_t                    kid;       /* the account of the order */
    ngx_str_t                    url;
    EVP_PKEY                    *key;
    time_t                       parked_at; /* first wait */
    time_t                       retry_after; /* the CA's wait ends */
} ngx_autocert_parked_t;


/* Only the runtime CA uses this bounded worker-local cache. Keep entries
 * with pending hints or checks; a full bucket uses the local deadline. */
#define NGX_AUTOCERT_RT_ARI_BUCKETS  256
#define NGX_AUTOCERT_RT_ARI_WAYS     4

typedef struct {
    ngx_uint_t                 key_type;
    ngx_autocert_ari_classic_t  hint;
} ngx_autocert_rt_ari_t;

static ngx_autocert_rt_ari_t  *ngx_autocert_rt_ari;

/* Keep one issued-name snapshot across runtime ARI completions. A second
 * pass restarts the snapshot only after the remaining names were checked. */
static struct {
    ngx_array_t  *names;
    ngx_uint_t    index;
} ngx_autocert_runtime_scan;


/* The renewalInfo GET in flight. Exactly one of pq and classic is set. */
typedef struct {
    ngx_cycle_t                 *cycle;
    ngx_autocert_ca_state_t     *state;
    ngx_autocert_pqc_attempt_t  *pq;
    ngx_autocert_ari_classic_t  *classic;
    ngx_str_t                    name;
    ngx_str_t                    certid;    /* the CertID in the URL */
    time_t                       not_before;
    time_t                       not_after;
} ngx_autocert_ari_ctx_t;


static void ngx_autocert_kick_handler(ngx_event_t *ev);
static ngx_int_t ngx_autocert_driver_trylock(ngx_cycle_t *cycle,
    ngx_log_t *log);
static void ngx_autocert_relock_handler(ngx_event_t *ev);
static void ngx_autocert_account_done(ngx_autocert_account_t *acct,
    ngx_int_t rc);
static void ngx_autocert_bootstrap_ca(ngx_cycle_t *cycle, ngx_uint_t ca_idx);
static ngx_uint_t ngx_autocert_bootstrap_inflight(void);
static void ngx_autocert_sched_ca_live(void);
static void ngx_autocert_start_order(ngx_cycle_t *cycle);
static void ngx_autocert_order_issued(ngx_autocert_order_t *order,
    ngx_int_t rc);
static void ngx_autocert_order_complete(ngx_autocert_order_t *order,
    ngx_int_t rc, ngx_uint_t due);
static void ngx_autocert_runtime_marker_remove(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *host);
static time_t ngx_autocert_refused_until(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *name, ngx_uint_t key_type,
    const ngx_autocert_mldsa_t *pqc_alg);
static time_t ngx_autocert_refused_record(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *name, ngx_uint_t key_type,
    const ngx_autocert_mldsa_t *pqc_alg);
static void ngx_autocert_refused_clear(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *name, ngx_uint_t key_type,
    const ngx_autocert_mldsa_t *pqc_alg);
static void ngx_autocert_runtime_marker_write(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *host);
static void ngx_autocert_runtime_seed(ngx_cycle_t *cycle);
static void ngx_autocert_runtime_seed_stop(void);


/*
 * The per-CA engines (clients + accounts + backoff), allocated once from the
 * cycle pool at the first kick, one entry per ca_list CA. NULL until the kick
 * builds them.
 */
static ngx_autocert_ca_state_t     *ngx_autocert_ca_states;
static ngx_uint_t                   ngx_autocert_ca_states_n;
static ngx_cycle_t                 *ngx_autocert_cycle; /* for account_done */

/*
 * A single ACME order is in flight at a time across every CA — serialised by
 * the scheduler's (ca, name) cursor. The order carries its CA's account +
 * directory URL, so one global order slot suffices.
 */
static ngx_autocert_order_t        *ngx_autocert_order;
static ngx_pool_t                  *ngx_autocert_order_pool;
static ngx_autocert_order_t        *ngx_autocert_pqc_paused;
static ngx_pool_t                  *ngx_autocert_pqc_paused_pool;
/* The account of a PQ order that was paused while the CA lost the account. The
 * CA state no longer has it; it lives until that order ends. */
static ngx_autocert_account_t      *ngx_autocert_pqc_account;
static ngx_pool_t                  *ngx_autocert_pqc_account_pool;
static ngx_autocert_parked_t  *ngx_autocert_parked[NGX_AUTOCERT_PARKED_MAX];
/*
 * The shared store: NULL without one, and also if it has no usable key, which
 * counts as down. The job belongs to the order in ngx_autocert_order and its
 * memory to ngx_autocert_order_pool, so it ends before that pool does.
 */
static ngx_autocert_shared_t       *ngx_autocert_shared;
static ngx_autocert_shared_job_t    ngx_autocert_order_job;
static ngx_uint_t                   ngx_autocert_order_claimed;

typedef struct {
    ngx_autocert_order_t  *order;
    ngx_uint_t             id;
} ngx_autocert_order_answer_t;

static ngx_autocert_answers_t      *ngx_autocert_answers;
/* A paused ML-DSA order can coexist with a running classical order. */
static ngx_autocert_order_answer_t  ngx_autocert_order_answers[2];
/* Set only during the synchronous finish of a refused HTTP/ALPN answer. */
static ngx_autocert_order_t        *ngx_autocert_answer_full;
/* When to log each kind of trouble with the shared store, or the refusal of a
 * runtime host, again. */
static struct {
    time_t                          order;      /* ordered without a claim */
    time_t                          wait;       /* no certificate, no order */
    time_t                          foreign;    /* a key we lack */
    time_t                          refused;    /* not presentable, kept here */
    time_t                          require;    /* host of a require group */
} ngx_autocert_shared_told;
/*
 * PQC-11c: a renewalInfo GET shares the scheduler cursors with the order:
 * while this pool is set no order starts, and its completion pumps the
 * scheduler again. An account bootstrap uses no cursor and another CA's
 * client, so it may run beside either. ari_starting marks a completion that
 * ran inline in ngx_autocert_acme_request(), which the launcher handles itself.
 */
static ngx_pool_t                  *ngx_autocert_ari_pool;
static ngx_uint_t                   ngx_autocert_ari_starting;
/* A renewalInfo GET ended: names the PQ cursor passed may have fallen due. */
static ngx_uint_t                   ngx_autocert_pqc_recheck;
/* The last wake armed below the floor for a renewal hint. */
static time_t                       ngx_autocert_sched_hint;
static ngx_uint_t                   ngx_autocert_test_seeded;
static ngx_uint_t                   ngx_autocert_test_alpn_seeded;
static ngx_uint_t                   ngx_autocert_test_runtime_seeded;
static ngx_event_t                  ngx_autocert_kick_timer;

/*
 * Interprocess singleton gate. The ACME engine must drive from EXACTLY ONE
 * process, but `ngx_worker == 0` alone only picks one worker PER GENERATION:
 * across a graceful reload or USR2 hot upgrade the retiring worker 0 and the
 * fresh worker 0 overlap, and both would otherwise arm the engine and race the
 * same account nonce / submit duplicate CA orders. An flock(LOCK_EX) on a lock
 * file in the store dir serializes them: only the lock holder arms the engine.
 * The kernel drops the lock when the holder exits (clean or crash), and the
 * loser retries on a slow timer so the survivor takes over with no gap.
 */
/*
 * A CRT/POSIX int fd, not ngx_fd_t: it is assigned from
 * ngx_autocert_openat_mode() (the int-returning pinned-open helper), passed
 * to flock(), and closed via ngx_autocert_close(). ngx_fd_t is HANDLE on
 * win32 (see os/win32/ngx_files.h); using it here would mean assigning a CRT
 * int into a HANDLE-typed variable and later CloseHandle()'ing it, both
 * wrong. int keeps this variable coherent with the shim family it is
 * actually built on.
 */
static int                          ngx_autocert_lock_fd = -1;

/*
 * On win32 a new lock file is for this account only until
 * ngx_autocert_win32_set_lock_dacl() adds the other accounts that may drive
 * the store, so no reader can open it in between.
 */
#define NGX_AUTOCERT_LOCK_MODE  0600

static ngx_event_t                  ngx_autocert_relock_timer;

#define NGX_AUTOCERT_LOCK_ERRORS  8

/* The step of taking the lock that failed; with its errno it names an error. */
typedef enum {
    NGX_AUTOCERT_LOCK_PATH,
    NGX_AUTOCERT_LOCK_DIR,
    NGX_AUTOCERT_LOCK_STAT,
    NGX_AUTOCERT_LOCK_DIR_MODE,
    NGX_AUTOCERT_LOCK_OWNER,
    NGX_AUTOCERT_LOCK_MUTEX_PATH,       /* win32 mutex, one per failure */
    NGX_AUTOCERT_LOCK_MUTEX_NAME,
    NGX_AUTOCERT_LOCK_MUTEX_UTF16,
    NGX_AUTOCERT_LOCK_MUTEX_CREATE,
    NGX_AUTOCERT_LOCK_MUTEX_WAIT,
    NGX_AUTOCERT_LOCK_OPEN,
    NGX_AUTOCERT_LOCK_FLOCK
} ngx_autocert_lock_step_e;

typedef struct {
    ngx_autocert_lock_step_e  step;
    ngx_err_t                 err;
    ngx_msec_t                at;       /* when it was last logged */
} ngx_autocert_lock_error_t;

/* The failure of this attempt, and the ones logged lately. */
static ngx_autocert_lock_error_t    ngx_autocert_lock_error;
static ngx_autocert_lock_error_t
    ngx_autocert_lock_errors[NGX_AUTOCERT_LOCK_ERRORS];
static ngx_uint_t                   ngx_autocert_lock_error_logged;

#if (NGX_WIN32)
/*
 * W9 — win32 named-mutex singleton handle. Process-lifetime: opened at most
 * once by ngx_autocert_win32_driver_trylock() below, closed only in
 * ngx_autocert_driver_exit_process(). NEVER closed/reopened per relock tick —
 * that would open a window where two workers could both hold it briefly.
 */
static HANDLE                       ngx_autocert_win32_mutex = NULL;

static ngx_log_t *ngx_autocert_lock_log(ngx_log_t *log,
    ngx_autocert_lock_step_e step, ngx_err_t err);
#endif



/* ngx_autocert_renameat2() is shared via ngx_autocert_shared.h — used by both
 * the account-key migration here and the store commit in order.c, so the two
 * security-sensitive fd-pinned renames can never drift. */


/*
 * M3 (TOCTOU-hardened): mkdir a 0700 sub-directory <leaf> inside the pinned
 * parent dir fd, tolerating an existing real directory (EEXIST) but rejecting a
 * planted symlink/non-dir. Returns an fd for the resulting directory (opened
 * NOFOLLOW so a swapped <leaf> cannot redirect it), or -1 on failure. The leaf
 * is a single path component, so it cannot itself traverse; pinning the parent
 * inode means a swap of an ancestor component cannot redirect the mkdir/open.
 */
static int
ngx_autocert_mkdirat_secure(ngx_cycle_t *cycle, int pfd, const char *leaf)
{
    int                   fd;
    ngx_autocert_stat_t   st;

    if ( ngx_autocert_mkdirat( pfd, leaf, 0700 ) == -1 &&
         ngx_errno != NGX_EEXIST ) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_errno,
                      "autocert: mkdir(\"%s\") failed", leaf);
        return -1;
    }

    fd = ngx_autocert_openat( pfd, leaf,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC );
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_errno,
                      "autocert: \"%s\" is not a directory", leaf);
        return -1;
    }
    if (ngx_autocert_fstat(fd, &st) == -1 || !S_ISDIR(st.st_mode)) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_errno,
                      "autocert: \"%s\" is not a directory", leaf);
        (void) ngx_autocert_close(fd);
        return -1;
    }
    return fd;
}

#if (NGX_AUTOCERT_NO_RENAMEAT2)

/* Flush the per-CA account directory and the two directories above it. */
static ngx_int_t
ngx_autocert_flush_account_dirs(int bfd, int cafd)
{
    int        accfd;
    ngx_err_t  err;

    if (ngx_autocert_fsync_dir(cafd) == -1) {
        return NGX_ERROR;
    }

    accfd = ngx_autocert_openat(bfd, "accounts",
                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (accfd == -1) {
        return NGX_ERROR;
    }
    if (ngx_autocert_fsync_dir(accfd) == -1) {
        err = ngx_errno;
        (void) ngx_autocert_close(accfd);
        ngx_set_errno(err);
        return NGX_ERROR;
    }
    (void) ngx_autocert_close(accfd);

    return ngx_autocert_fsync_dir(bfd) == -1 ? NGX_ERROR : NGX_OK;
}


/*
 * Move the legacy <path>/account.key to its CA directory on a system without
 * renameat2(): link, flush, unlink, flush. linkat() never replaces a key, and
 * the flush keeps a crash from losing the only copy. After a crash in between,
 * both names are the same file and the next start removes the legacy one.
 */
static void
ngx_autocert_move_account_key(ngx_cycle_t *cycle, int bfd, int cafd,
    const u_char *key_path)
{
    ngx_err_t            err;
    ngx_autocert_stat_t  st, flat;

    if (ngx_autocert_linkat(bfd, "account.key", cafd, "account.key", 0) == -1)
    {
        err = ngx_errno;

        if (ngx_autocert_fstatat(bfd, "account.key", &flat,
                                 AT_SYMLINK_NOFOLLOW) == -1
            && ngx_errno == NGX_ENOENT)
        {
            return;                     /* no legacy key */
        }

        if (err != NGX_EEXIST) {
            /* non-fatal: a fresh per-CA key is generated at key_path */
            ngx_log_error(NGX_LOG_WARN, cycle->log, err,
                          "autocert: account key migration link failed "
                          "(-> \"%s\")", key_path);
            return;
        }

        if (ngx_autocert_fstatat(bfd, "account.key", &flat,
                                 AT_SYMLINK_NOFOLLOW) == -1
            || ngx_autocert_fstatat(cafd, "account.key", &st,
                                    AT_SYMLINK_NOFOLLOW) == -1
            || st.st_dev != flat.st_dev || st.st_ino != flat.st_ino)
        {
            return;                     /* this CA has its own key */
        }
    }

    if (ngx_autocert_flush_account_dirs(bfd, cafd) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                      "autocert: flushing the migrated account key \"%s\" "
                      "failed; keeping the legacy name too", key_path);
        return;
    }

    if (ngx_autocert_unlinkat(bfd, "account.key", 0) == -1) {
        ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                      "autocert: removing the legacy name of account key "
                      "\"%s\" failed", key_path);
        return;
    }

    /* If this is lost, the next start removes the legacy name again. */
    (void) ngx_autocert_fsync_dir(bfd);

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "autocert: migrated account key -> \"%s\"", key_path);
}

#endif


/*
 * Ensure the CA group's account directory exists (0700)
 * and, when allowed, migrate the legacy flat <path>/account.key into it ONCE
 * (rename only if the new key is absent and the old one is present).
 * `ca` is the ca_list entry this engine drives. Returns the per-CA key path
 * (aliases the config-pool string ca->account_key_path), or NULL on failure.
 *
 * `migrate` selects the primary legacy CA, which alone can claim the flat key.
 */
static u_char *
ngx_autocert_prepare_account_key(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_entry_t *ca, ngx_uint_t migrate, ngx_pool_t *pool)
{
    u_char                   *key_path, *base, *p;
    int                       bfd, accfd, cafd;
    ngx_autocert_stat_t       st;

    key_path = ca->account_key_path.data; /* config pool; outlives worker */

    /* Pin the base store dir <path> (created during driver lock acquire).
     * NOFOLLOW: <path> itself must not be a planted symlink. All sub-dir
     * creation + the migration rename are *at()-relative to fds derived here.
     */
    base = ngx_pnalloc(pool, acf->path.len + 1);
    if (base == NULL) {
        return NULL;
    }
    p = ngx_cpymem(base, acf->path.data, acf->path.len);
    *p = '\0';

    bfd = ngx_autocert_open_dir_path((char *) base, 0, 0);
    if (bfd == -1) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_errno,
                      "autocert: open store dir \"%s\" failed", base);
        return NULL;
    }

    /* Open accounts and the group's subdirectory with NOFOLLOW. */
    accfd = ngx_autocert_mkdirat_secure(cycle, bfd, "accounts");
    if (accfd == -1) {
        (void) ngx_autocert_close(bfd);
        return NULL;
    }

    if (ngx_autocert_check_owner_mode(accfd, cycle->log,
                                      "accounts directory", 0) != NGX_OK)
    {
        (void) ngx_autocert_close(accfd);
        (void) ngx_autocert_close(bfd);
        return NULL;
    }

    cafd = ngx_autocert_mkdirat_secure(cycle, accfd, (char *) ca->account_dir);
    (void) ngx_autocert_close(accfd);
    if (cafd == -1) {
        (void) ngx_autocert_close(bfd);
        return NULL;
    }

    if (ngx_autocert_check_owner_mode(cafd, cycle->log,
                                      "per-CA account directory", 0) != NGX_OK)
    {
        (void) ngx_autocert_close(cafd);
        (void) ngx_autocert_close(bfd);
        return NULL;
    }

    /* Only the primary legacy CA can migrate <path>/account.key. */
    if (!migrate) {
        (void) ngx_autocert_close(cafd);
        (void) ngx_autocert_close(bfd);
        return key_path;
    }

    /*
     * A pending per-CA key makes recovery authoritative even if account.key
     * is missing. In that case bootstrap must fail rather than let an
     * unrelated legacy flat key fill the gap. A flat .next is never migrated.
     */
    if (ngx_autocert_fstatat(cafd, NGX_AUTOCERT_ACCOUNT_KEY_NEXT, &st,
                            AT_SYMLINK_NOFOLLOW) == 0) {
        (void) ngx_autocert_close(cafd);
        (void) ngx_autocert_close(bfd);
        return key_path;
    }
    if (ngx_errno != NGX_ENOENT) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_errno,
                      "autocert: stat pending account key failed; "
                      "refusing migration");
        (void) ngx_autocert_close(cafd);
        (void) ngx_autocert_close(bfd);
        return NULL;
    }

#if (NGX_AUTOCERT_NO_RENAMEAT2)
    ngx_autocert_move_account_key(cycle, bfd, cafd, key_path);
#else
    /* Migrate <path>/account.key to the group's account directory,
     * both relative to pinned dir fds. RENAME_NOREPLACE never clobbers a key
     * that raced into the destination after our absence check. */
    if ( ngx_autocert_fstatat( cafd, "account.key", &st,
                               AT_SYMLINK_NOFOLLOW ) == -1 ) {
        if (ngx_errno != NGX_ENOENT) {
            /* unknown error — do NOT treat as "absent" and migrate over it */
            ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                          "autocert: stat(\"%s\") failed; skipping account-key "
                          "migration", key_path);

        } else if ( ngx_autocert_fstatat( bfd, "account.key", &st,
                                          AT_SYMLINK_NOFOLLOW ) == 0 ) {
            /* new key absent + legacy key present: migrate atomically, once. */
            ngx_int_t  rc;

            rc = ngx_autocert_renameat2(bfd, "account.key", cafd, "account.key",
                                        RENAME_NOREPLACE);

            if (rc == NGX_OK) {
                ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                              "autocert: migrated account key -> \"%s\"",
                              key_path);

            } else if (rc == NGX_DECLINED) {
                /* No RENAME_NOREPLACE on this kernel/fs. We do NOT fall back to
                 * a plain renameat() — without the flag a destination that
                 * raced in after the fstatat would be clobbered. Skip the
                 * migration; a fresh per-CA key is generated at key_path
                 * instead (correct, and the legacy flat key is left untouched).
                 * renameat2 is Linux 3.15+ so this is effectively unreachable
                 * in practice. */
                ngx_log_error(
                    NGX_LOG_WARN, cycle->log, 0,
                    "autocert: RENAME_NOREPLACE unsupported; skipping "
                    "account-key migration (fresh key generated)" );

            } else if (ngx_errno == NGX_EEXIST) {
                /* a key raced into the destination — already migrated; fine */

            } else {
                /* non-fatal: a fresh per-CA key is generated at key_path */
                ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                              "autocert: account key migration rename failed "
                              "(-> \"%s\")", key_path);
            }
        }
    }
#endif

    (void) ngx_autocert_close(cafd);
    (void) ngx_autocert_close(bfd);
    return key_path;
}


/*
 * One-shot startup kick: build the outbound client (TLS trust + resolver from
 * the HTTP config) on first fire, then GET the CA directory to prove the
 * transport end to end. Failures are logged, not fatal -- the driver keeps
 * running so the ACME flow (M4c+) can retry.
 */
static void
ngx_autocert_kick_handler(ngx_event_t *ev)
{
    ngx_cycle_t              *cycle = ev->data;
    ngx_autocert_conf_t       acf;
    ngx_int_t                 ensure_rc;

    if (ngx_quit || ngx_terminate || ngx_exiting) {
        return;
    }

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK || !acf.configured) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: no http{} autocert config; driver idle");
        return;
    }

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                   "autocert: kick config CAs:%ui names:%ui challenge:%ui",
                   acf.ca_list ? acf.ca_list->nelts : 0,
                   acf.names ? acf.names->nelts : 0,
                   (ngx_uint_t) acf.challenge);

    /* TEST-ONLY: seed the configured challenge into the shared store once, so
     * the :80 serve path can be exercised before the order flow exists. */
    if (!ngx_autocert_test_seeded
        && acf.challenge_zone != NULL && acf.test_token.len != 0)
    {
        ngx_autocert_test_seeded = 1;
        if (ngx_autocert_challenge_set(acf.challenge_zone, &acf.test_token,
                                       &acf.test_keyauth)
            == NGX_OK)
        {
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: seeded test challenge token \"%V\"",
                          &acf.test_token);
        } else {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "autocert: failed to seed test challenge token");
        }
    }

    /* TEST-ONLY (M10b): build the tls-alpn-01 challenge cert for the configured
     * domain once and seed it into the ALPN store, so the worker's ALPN serve
     * path can be exercised before the order wiring (M10c) exists. */
    if (!ngx_autocert_test_alpn_seeded
        && acf.alpn_zone != NULL && acf.test_alpn_domain.len != 0)
    {
        EVP_PKEY    *akey;
        X509        *acert;
        ngx_pool_t  *atmp;
        ngx_str_t    acert_pem, akey_pem;

        ngx_autocert_test_alpn_seeded = 1;
        /* Cleansed below on every path that can have filled it: key_to_pem
         * only runs when atmp != NULL, which is the branch holding the wipe. */
        ngx_str_null(&akey_pem);

        atmp = ngx_create_pool(4096, cycle->log);
        /* Ephemeral tls-alpn-01 challenge cert: always EC, independent of the
         * configured certificate key type. */
        akey = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_KEY_P384);
        acert = NULL;

        if (atmp != NULL && akey != NULL) {
            acert = ngx_http_autocert_acme_tls_cert(akey,
                        &acf.test_alpn_domain, &acf.test_alpn_keyauth);
        }

        if (acert != NULL
            && ngx_http_autocert_cert_to_pem(atmp, acert, &acert_pem) == NGX_OK
            && ngx_http_autocert_key_to_pem(atmp, akey, &akey_pem) == NGX_OK
            && ngx_autocert_alpn_set(acf.alpn_zone, &acf.test_alpn_domain,
                                     &acert_pem, &akey_pem) == NGX_OK)
        {
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: seeded test tls-alpn-01 cert for \"%V\"",
                          &acf.test_alpn_domain);
        } else {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "autocert: failed to seed test tls-alpn-01 cert");
        }

        if (acert != NULL) {
            X509_free(acert);
        }
        if (akey != NULL) {
            ngx_http_autocert_key_free(akey);
        }
        if (atmp != NULL) {
            /* Wipe the challenge key PEM before the scratch pool goes back to
             * the allocator; the slab store holds its own copy. */
            ngx_http_autocert_cleanse(&akey_pem);
            ngx_destroy_pool(atmp);
        }
    }

    /* TEST-ONLY (autolabel C): seed a single host into requests_zone as
     * REQUESTED once, via the SAME ngx_autocert_requests_ensure() path a real
     * consumer module (label-autoconf) would use. Lets the Pebble e2e drive
     * the full runtime-issuance lifecycle (drain/order -> serve -> persist)
     * without a real consumer. set_state() forces REQUESTED even if ensure()
     * found an existing node (e.g. re-seeded from the A6 disk marker on a
     * fresh worker), so the fixture can exercise explicit re-queues too. */
    if (!ngx_autocert_test_runtime_seeded
        && acf.requests_zone != NULL && acf.test_runtime_host.len != 0)
    {
        ngx_autocert_test_runtime_seeded = 1;
        ensure_rc = ngx_autocert_requests_ensure(acf.requests_zone,
                                                  &acf.test_runtime_host);

        if (ensure_rc != NGX_AUTOCERT_REQ_UNKNOWN
            && ensure_rc != NGX_AUTOCERT_REQ_DENIED
            && ngx_autocert_requests_set_state(acf.requests_zone,
                                                &acf.test_runtime_host,
                                                NGX_AUTOCERT_REQ_REQUESTED, 0)
               == NGX_OK)
        {
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: seeded test runtime request \"%V\"",
                          &acf.test_runtime_host);
        } else {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "autocert: failed to seed test runtime request "
                          "\"%V\"", &acf.test_runtime_host);
        }
    }

    /*
     * M4 (Codex #4) / M5: nothing to issue under => do NOT build any ACME
     * client or bootstrap any account.
     *
     * The gate is ca_list ALONE (autolabel C). It used to also require
     * names->nelts != 0, which made a runtime-only deployment — a label-driven
     * gateway with regex/catch-all vhosts and zero config names — go
     * permanently idle: no account, so a runtime name drained from
     * requests_zone had nothing to order under. postconfig now materializes a
     * CA group for the effective CA of an enabled vhost even when it collected
     * no names, so an empty ca_list really does mean "autocert is enabled
     * nowhere".
     *
     * A CA group with an empty name list is fine here: the renewal scheduler
     * skips it (it iterates entry->names), while the runtime drain path orders
     * by drained host, not from the group's name list. The test seeds above are
     * intentionally exempt (they exercise the serve path without an order
     * flow).
     */
    if (acf.ca_list == NULL || acf.ca_list->nelts == 0) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: not enabled on any server; driver idle "
                      "(no account)");
        return;
    }

    /* Build the per-CA engine array once (idempotent across kick retries). */
    if (ngx_autocert_ca_states == NULL) {
        ngx_autocert_ca_entry_t  *entries = acf.ca_list->elts;
        ngx_uint_t                n = acf.ca_list->nelts;
        ngx_uint_t                i, migrate_flat_key;

        if (n > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_autocert_ca_state_t)) {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "autocert: implausible CA count");
            return;
        }

        ngx_autocert_ca_states = ngx_pcalloc(cycle->pool,
            n * sizeof(ngx_autocert_ca_state_t));
        if (ngx_autocert_ca_states == NULL) {
            ngx_add_timer(ev, NGX_AUTOCERT_KICK_RETRY);
            return;
        }
        /*
         * Ordinary-only configurations keep first-group migration. A flat key
         * carries no CA identity, so a group switching to the Magnolia preset
         * could otherwise leave its legacy key for a different group to claim.
         */
        migrate_flat_key = 1;
        for (i = 0; i < n; i++) {
            ngx_autocert_ca_states[i].entry = &entries[i];
            ngx_autocert_ca_states[i].ca_log =
                ngx_autocert_acme_log_url(cycle->pool, &entries[i].ca_conf.ca);
            ngx_autocert_ca_states[i].bootstrap_at = ngx_current_msec;
            if (entries[i].ca_conf.staging == NGX_AUTOCERT_STAGING_MAGNOLIA) {
                migrate_flat_key = 0;
            }
        }
        ngx_autocert_ca_states[0].migrate_flat_key = migrate_flat_key;
        ngx_autocert_ca_states_n = n;
        ngx_autocert_cycle = cycle;

        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: %ui CA engine(s) to bootstrap", n);
    }

    /* Kick the SEQUENTIAL account bootstrap from the first CA (idempotent: if
     * CA[0] is already live/in-flight, bootstrap_ca short-circuits). The chain
     * (account_done -> next CA -> ... -> arm scheduler) takes it from here. */
    ngx_autocert_bootstrap_ca(cycle, 0);
}

/*
 * M5: bootstrap (build client + register account) for one CA engine, then
 * chain. Skips a CA that is already live, already has an in-flight bootstrap
 * or is waiting out its own retry delay.
 * On a transient failure to START this CA's bootstrap, SKIPS to the next CA (a
 * single bad CA must not wedge the others); the scheduler is armed once the
 * chain reaches the end with at least one live account, else the kick is
 * re-armed.
 */
static void
ngx_autocert_bootstrap_ca(ngx_cycle_t *cycle, ngx_uint_t ca_idx)
{
    ngx_autocert_conf_t       acf;
    ngx_autocert_ca_state_t  *state;
    ngx_autocert_account_t   *acct;
    ngx_pool_t               *pool;
    ngx_uint_t                i, any_live, any_retry, any_new;
    ngx_msec_int_t            wait, left;

    if (ngx_quit || ngx_terminate || ngx_exiting) {
        return;
    }

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK || !acf.configured) {
        return;
    }

    while (ca_idx < ngx_autocert_ca_states_n) {
        state = &ngx_autocert_ca_states[ca_idx];

        /* Skip live, in-flight and definitively rejected accounts. */
        if (state->account != NULL || state->account_declined) {
            ca_idx++;
            continue;
        }

        if ((ngx_msec_int_t) (state->bootstrap_at - ngx_current_msec) > 0) {
            ca_idx++;
            continue;
        }

        /* An attempt that fails before it reaches the CA is repeated at this
         * fixed pace; account_done() sets the delay once the CA was asked. */
        state->bootstrap_at = ngx_current_msec + NGX_AUTOCERT_KICK_RETRY;
        state->bootstrap_told = 0;

        /* Build this CA's outbound client lazily. */
        if (!state->client_ready) {
            if (ngx_autocert_acme_client_create(&state->client, cycle,
                    &state->entry->ca_conf.ca_certificate, acf.resolver,
                    NGX_AUTOCERT_HTTP_TIMEOUT)
                != NGX_OK)
            {
                ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                              "autocert: failed to build ACME client for %V; "
                              "skipping this CA", &state->ca_log);
                ca_idx++;
                continue;
            }
            /* Clamp the seconds->ms conversion the same way
             * ngx_autocert_order_dns_delay_start() and the dns-01 hook
             * timeout do: an absurd configured value near the top of time_t's
             * range must not overflow the signed `time_t * 1000` multiply
             * (undefined behaviour, not a defined wrap), and a negative value
             * must not produce a bogus ngx_msec_t either. */
            state->client.resolver_timeout =
                ngx_autocert_sec_to_msec_clamped(acf.resolver_timeout);

            /*
             * Pin the directory origin and apply this group's preset and PQ
             * transport policy. cycle->pool owns the host copy for the
             * lifetime of the client.
             */
            if (ngx_autocert_acme_client_set_origin(&state->client, cycle->pool,
                    &state->entry->ca_conf.ca,
                    state->entry->ca_conf.staging
                    == NGX_AUTOCERT_STAGING_MAGNOLIA,
                    state->entry->pqc_modes & NGX_AUTOCERT_PQC_REQUIRE)
                != NGX_OK)
            {
                ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                              "autocert: cannot pin ACME origin for %V; "
                              "skipping this CA", &state->ca_log);
                ngx_autocert_acme_client_destroy(&state->client);
                ca_idx++;
                continue;
            }

            state->client_ready = 1;
        }

        pool = ngx_create_pool(NGX_MIN_POOL_SIZE, cycle->log);
        if (pool == NULL) {
            ca_idx++;
            continue;
        }

        acct = ngx_pcalloc(pool, sizeof(ngx_autocert_account_t));
        if (acct == NULL) {
            ngx_destroy_pool(pool);
            ca_idx++;
            continue;
        }

        acct->client = &state->client;
        acct->cycle = cycle;
        acct->log = cycle->log;
        acct->directory_url = state->entry->ca_conf.ca;
        /* P-384 for a missing account key, independent of certificate keys.
         * An existing key determines its own JWS algorithm. */
        acct->key_type = NGX_HTTP_AUTOCERT_KEY_P384;
        /* Every bootstrap may replay a durable pending key. A new key is
         * made until this process sent a keyChange to this CA. */
        acct->rollover = state->entry->pqc_account_rollover;
        acct->rollover_new = !state->rollover_attempted;
        /* Per-CA contact: this CA group's own email, or the legacy
         * first-overall email if the group set none. */
        acct->email = state->entry->email.len ? state->entry->email : acf.email;
        acct->eab_kid = state->entry->ca_conf.eab_kid;
        acct->eab_hmac_key = state->entry->ca_conf.eab_hmac_key;
        acct->handler = ngx_autocert_account_done;
        acct->data = state;             /* chain key: which CA engine this is */

        if (state->entry->account_pem.len != 0) {
            /* The operator's key. An older account.key stays as it is. */
            acct->fixed_pem = state->entry->account_pem;
            acct->key_path = state->entry->ca_conf.account_key;

        } else {
            acct->key_path.data = ngx_autocert_prepare_account_key(cycle, &acf,
                                      state->entry, state->migrate_flat_key,
                                      pool);
            if (acct->key_path.data == NULL) {
                ngx_destroy_pool(pool);
                ca_idx++;
                continue;
            }
            acct->key_path.len = ngx_strlen(acct->key_path.data);
        }

        state->account = acct;
        state->account_pool = pool;

        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: registering ACME account via %V",
                      &state->ca_log);

        if (ngx_autocert_account_register(acct) != NGX_OK) {
            ngx_log_error(
                NGX_LOG_ERR, cycle->log, 0,
                "autocert: could not start ACME account registration "
                "for %V; skipping this CA",
                &state->ca_log);
            ngx_destroy_pool(pool);
            state->account = NULL;
            state->account_pool = NULL;
            ca_idx++;
            continue;
        }

        /* Registration started; its terminal (account_done) resumes the chain.
         */
        return;
    }

    /*
     * Chain reached the end. Arm the renewal scheduler if at least one account
     * came up. Independently, re-arm the kick timer for any failed CA still
     * eligible to retry, even if another CA is live. The timer is set for the
     * CA that is due first, so one CA's long delay does not hold up another.
     */
    any_live = 0;
    any_retry = 0;
    any_new = 0;
    wait = 0;
    for (i = 0; i < ngx_autocert_ca_states_n; i++) {
        if (ngx_autocert_ca_states[i].account_live) {
            any_live = 1;
        } else if (!ngx_autocert_ca_states[i].account_declined) {
            left = (ngx_msec_int_t) (ngx_autocert_ca_states[i].bootstrap_at
                                     - ngx_current_msec);
            if (!any_retry || left < wait) {
                wait = left;
            }
            any_retry = 1;
            if (!ngx_autocert_ca_states[i].bootstrap_told) {
                ngx_autocert_ca_states[i].bootstrap_told = 1;
                any_new = 1;
            }
        }
    }

    if (any_live) {
        ngx_autocert_start_order(cycle);
    }

    if (any_retry && !ngx_quit && !ngx_terminate && !ngx_exiting
        && ngx_autocert_kick_timer.handler != NULL
        && !ngx_autocert_kick_timer.timer_set)
    {
        if (any_new) {
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: %s; retrying bootstrap for the dead CA(s)",
                          any_live ? "some ACME accounts did not come up"
                                   : "no ACME account came up");
        }
        ngx_add_timer(&ngx_autocert_kick_timer,
                      (ngx_msec_t) ngx_max(wait, NGX_AUTOCERT_KICK));
    }

#if (NGX_AUTOCERT_TEST)
    /* This emerg marker leaves lower-severity errors filtered.
     * Configured logs are at least NGX_LOG_EMERG; skip is unreachable. */
    if (getenv("AUTOCERT_TEST_BOOTSTRAP_COMPLETED") != NULL) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0,
                      "autocert: test bootstrap pass completed");
    }
#endif
}

/*
 * How long to leave a CA alone after a failed bootstrap. *fails counts the
 * failures in a row before this one and is updated: failures without an HTTP
 * answer do not add up, so the first error after a long outage is not met with
 * the longest delay. hint is the CA's own Retry-After in seconds, already
 * capped at a day; it can lengthen the delay, never shorten it.
 */
static ngx_msec_t
ngx_autocert_bootstrap_delay(ngx_uint_t *fails, ngx_uint_t answered,
    ngx_int_t hint)
{
    ngx_uint_t  n;
    ngx_msec_t  delay, max;

    delay = NGX_AUTOCERT_KICK_RETRY;
    max = answered ? NGX_AUTOCERT_KICK_RETRY_MAX
                   : NGX_AUTOCERT_KICK_RETRY_DOWN;

    for (n = *fails; n != 0 && delay < max; n--) {
        delay *= 2;
    }

    delay = ngx_min(delay, max);

    if (answered || *fails == 0) {
        (*fails)++;
    }

    return ngx_max(delay, (ngx_msec_t) hint * 1000);
}


/*
 * Terminal callback of a CA's account bootstrap (M5: data == that CA's engine
 * state). On failure the account is freed and the CA is left dead (account_live
 * stays 0). On success the account is kept ALIVE as the ACME session for that
 * CA (it owns the kid, key and current nonce that every later kid-signed POST
 * is signed with), until the CA says that it does not know it
 * (account_settle). Either way the SEQUENTIAL bootstrap chain resumes at the
 * NEXT CA (bootstrap_ca), which arms the renewal scheduler once the last CA is
 * handled with >=1 live account. The CI asserts on the success line emitted by
 * the account module.
 */
static void
ngx_autocert_account_done(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    ngx_autocert_ca_state_t  *state = acct->data;
    ngx_cycle_t              *cycle = ngx_autocert_cycle;
    ngx_uint_t                next;
    ngx_msec_t                delay;

    /* Recover this CA's index to resume the chain at the next one. */
    next = (ngx_uint_t) (state - ngx_autocert_ca_states) + 1;

    state->rollover_attempted |= acct->rollover_attempted;

    if (rc != NGX_OK) {
        state->account_declined = (rc == NGX_DECLINED);
        if (state->account_declined) {
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: ACME account registration failed for %V",
                          &state->ca_log);

        } else {
            delay = ngx_autocert_bootstrap_delay(&state->bootstrap_fails,
                                                 acct->answered,
                                                 acct->retry_after);
            state->bootstrap_at = ngx_current_msec + delay;
            ngx_log_error(NGX_LOG_ERR, acct->log, 0,
                          "autocert: ACME account registration failed for %V, "
                          "next attempt in %M s",
                          &state->ca_log, delay / 1000);
        }
        ngx_autocert_account_free(acct);            /* key + bootstrap pool */
        state->account = NULL;
        if (state->account_pool) {
            ngx_destroy_pool(state->account_pool);
            state->account_pool = NULL;
        }
        /* Leave this CA dead; the chain continues with the rest. */
        ngx_autocert_bootstrap_ca(cycle, next);
        return;
    }

    state->account_pqc = EVP_PKEY_is_a(acct->key, "ML-DSA-65");
    /* The count of failures stays until an order works, or a CA that accepts
     * the registration and then denies the account would be asked every 30 s.
     */
    state->account_live = 1;
    ngx_autocert_sched_ca_live();
    ngx_log_debug2(NGX_LOG_DEBUG_CORE, acct->log, 0,
                   "autocert: ACME account ready, kid \"%V\", PQ %ui",
                   &acct->kid, state->account_pqc);

    /* Account kept alive; resume the bootstrap chain at the next CA (the last
     * CA arms the renewal scheduler in bootstrap_ca). */
    ngx_autocert_bootstrap_ca(cycle, next);
}


/*
 * An order on acct ended and is freed. If the CA answered that it does not know
 * the account, drop it here and register again: with the key on disk, after
 * the same delays as a failed registration. The CA counts as dead until then,
 * so its other names are not tried with this account.
 */
static void
ngx_autocert_account_settle(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    ngx_autocert_ca_state_t  *state = acct->data;
    ngx_msec_t                delay;

    if (acct == ngx_autocert_pqc_account) {
        /* Dropped before, while the PQ order that just ended was paused. */
        ngx_autocert_account_free(acct);
        ngx_destroy_pool(ngx_autocert_pqc_account_pool);
        ngx_autocert_pqc_account = NULL;
        ngx_autocert_pqc_account_pool = NULL;
        return;
    }

    if (!acct->lost) {
        if (rc == NGX_OK) {
            state->bootstrap_fails = 0;
        }
        return;
    }

    delay = ngx_autocert_bootstrap_delay(&state->bootstrap_fails, 1,
                                         acct->retry_after);
    state->bootstrap_at = ngx_current_msec + delay;
    state->bootstrap_told = 1;

    ngx_log_error(NGX_LOG_WARN, acct->log, 0,
                  "autocert: %V does not know the ACME account any more, "
                  "registering again in %M s",
                  &state->ca_log, delay / 1000);

    if (ngx_autocert_pqc_paused != NULL
        && ngx_autocert_pqc_paused->account == acct)
    {
        ngx_autocert_pqc_account = acct;
        ngx_autocert_pqc_account_pool = state->account_pool;

    } else {
        ngx_autocert_account_free(acct);
        ngx_destroy_pool(state->account_pool);
    }

    state->account = NULL;
    state->account_pool = NULL;
    state->account_live = 0;

    if (ngx_quit || ngx_terminate || ngx_exiting
        || ngx_autocert_bootstrap_inflight())
    {
        return;                 /* the end of the chain arms the kick timer */
    }

    if (!ngx_autocert_kick_timer.timer_set
        || (ngx_msec_int_t) (ngx_autocert_kick_timer.timer.key
                             - state->bootstrap_at) > 0)
    {
        ngx_add_timer(&ngx_autocert_kick_timer, delay);
    }
}

/*
 * M8 renewal scheduler.
 *
 * Instead of ordering a single name once, the driver runs a periodic timer
 * (ngx_autocert_sched_timer). On each tick it walks the collected name set in
 * order; for each name it decides whether the stored certificate needs work
 * (no cert on disk yet, or inside its renewal window) and, if so, launches
 * exactly one ACME order. Orders are serialised through the single global
 * ngx_autocert_order: the order's terminal callback
 * (ngx_autocert_order_complete) pumps the scan forward to the next due name.
 * When the scan reaches the end with no order in flight, the periodic timer is
 * rearmed.
 *
 * Renewed certs land on disk via the M6b atomic store; the per-worker serve
 * path (M7) hot-reloads them on mtime change, so no config reload is needed.
 */

/* Periodic check interval, capped so we re-examine within a renew window. */
#define NGX_AUTOCERT_SCHED_INTERVAL                                            \
    ( 12 * 60 * 60 * 1000 ) /* 12h, ms ceiling */
/* Never sweep faster than this, even for a tiny renew_before (avoid busy-loop).
 * Under NGX_AUTOCERT_TEST this is 5s instead of 60s so the Pebble e2e suite's
 * polling loops (retry-after.sh / backoff.sh / runtime-ttl-gc.sh / renewal.sh)
 * don't have to sit through a real-world 60s floor; production keeps 60s. */
#if (NGX_AUTOCERT_TEST)
#define NGX_AUTOCERT_SCHED_FLOOR     (5 * 1000)              /* 5s, ms (test) */
#else
#define NGX_AUTOCERT_SCHED_FLOOR     (60 * 1000)             /* 60s, ms */
#endif
/* First scan shortly after startup (account is registered by then). */
#define NGX_AUTOCERT_SCHED_INITIAL   (1000)                  /* 1s, ms */
/* Check the runtime queue without accelerating full renewal/GC sweeps. */
#define NGX_AUTOCERT_RUNTIME_POLL    (5000)                  /* 5s, ms */

/*
 * Per-name failure backoff: after a failed order for a name, hold off
 * retrying it for BASE << min(fails-1, MAXSHIFT) seconds, capped at CAP, so a
 * persistently failing name (bad DNS, ACME rate limit) doesn't get hammered
 * every sweep. A success clears it. (ngx_autocert_backoff_t is defined near the
 * top; each CA engine owns its own per-name array in ngx_autocert_ca_state_t.)
 */
/* Under NGX_AUTOCERT_TEST the first hold is 5s instead of 60s so backoff.sh /
 * retry-after.sh don't wait a real minute per observed attempt; MAXSHIFT/CAP
 * keep their production semantics (only the base hold shrinks). */
#if (NGX_AUTOCERT_TEST)
#define NGX_AUTOCERT_BACKOFF_BASE 5 /* 5s first retry hold (test) */
#else
#define NGX_AUTOCERT_BACKOFF_BASE    60          /* 60s first retry hold */
#endif
#define NGX_AUTOCERT_BACKOFF_MAXSHIFT                                          \
    6 /* growth is BASE<<min(fails-1,MAXSHIFT):                                \
       * 60s..3840s in production (BASE=60),                                   \
       * 5s..320s under NGX_AUTOCERT_TEST (BASE=5) */
#define NGX_AUTOCERT_BACKOFF_CAP     (60 * 60)   /* 1h ceiling, seconds */
/* A name that another host may be ordering, or that cannot be claimed while the
 * shared store is down, is looked at again after this. */
#if (NGX_AUTOCERT_TEST)
#define NGX_AUTOCERT_SHARED_WAIT         5              /* 5s (test) */
#define NGX_AUTOCERT_SHARED_FOREIGN_WAIT 20             /* 20s (test) */
#else
#define NGX_AUTOCERT_SHARED_WAIT         30             /* seconds */
#define NGX_AUTOCERT_SHARED_FOREIGN_WAIT (10 * 60)      /* seconds */
#endif
#define NGX_AUTOCERT_SHARED_ANSWER_FULL_WAIT 90         /* seconds */
#define NGX_AUTOCERT_SHARED_PUBLISH_WAIT 1              /* s, for a publish */
#define NGX_AUTOCERT_SHARED_TELL         (60 * 60)      /* s between errors */
/* A CA that declined a PQ order (profile not advertised, invalidProfile) is
 * asked again at most this often, not on every backoff step. */
#define NGX_AUTOCERT_PQC_DECLINED_HOLD  (12 * 60 * 60)  /* seconds */
/* A transient snapshot read failure is read again this soon, well inside the
 * NGX_AUTOCERT_PQ_MARGIN floor, instead of at the next regular sweep. */
#define NGX_AUTOCERT_PQC_UNKNOWN_RETRY  60              /* seconds */
#define NGX_AUTOCERT_CHAIN_HOLD_TELL    (60 * 60)       /* s between warnings */

static ngx_event_t              ngx_autocert_sched_timer;
static ngx_event_t              ngx_autocert_runtime_timer;
static ngx_uint_t               ngx_autocert_runtime_poll_order;
static ngx_uint_t               ngx_autocert_sched_ca;     /* next CA to scan */
static ngx_uint_t ngx_autocert_sched_index;  /* next name in that CA */
static ngx_uint_t ngx_autocert_sched_kt;     /* next keytype for that name */
/* The sweep stopped at the cursor until a publish ends: the next tick goes on
 * there and does not read every certificate again. */
static ngx_uint_t ngx_autocert_sched_waiting;
/* Earliest time a classical rescan can find new work: the minimum, over the
 * (name, keytype) pairs the cursor passed since the last full scan began, of
 * the time each stops being "not due" (its renewal deadline, its backoff end
 * or its transient-read retry). 0 = unknown, rescan. NGX_MAX_TIME_T_VALUE =
 * nothing constrains it. It only ever falls between full scans, so a stale
 * value costs one extra rescan, never a missed renewal. */
static time_t               ngx_autocert_sched_classic_at;
static time_t               ngx_autocert_sched_classic_ari_wake;
static time_t               ngx_autocert_sched_classic_ari_hint;
/* Earliest renewal deadline, or transient-read retry time, of a certificate
 * the current classical scan found not due or renewed. One that passes sends
 * the cursor back before the next order (ngx_autocert_sched_recheck); one that
 * is still open when the scan ends rearms at the floor. */
static time_t               ngx_autocert_sched_due_at;
/* Where the cursor stood when the last recheck of passed deadlines went back
 * to the first name. */
static ngx_uint_t               ngx_autocert_sched_mark_ca;
static ngx_uint_t               ngx_autocert_sched_mark_index;
static ngx_uint_t               ngx_autocert_sched_mark_kt;
/* Orders repeated up to that point and not yet matched by an order beyond it.
 * The next recheck waits until this is 0 and the cursor is past the mark, or
 * for a runtime order: certificates that keep falling due at most triple the
 * orders before the last name. */
static ngx_uint_t               ngx_autocert_sched_replayed;
/* Smallest renewal window of any classical certificate read since the sweep
 * started, 0: none. The sweep interval is at most half of it. */
static time_t               ngx_autocert_sched_window;
/* The next time to log that the hold for an early chain end delays an order. */
static time_t               ngx_autocert_chain_hold_tell;
static ngx_uint_t ngx_autocert_sched_cur_ca; /* CA index in flight */
static ngx_uint_t ngx_autocert_sched_cur;    /* backoff slot in flight */
/*
 * A3.3: the order in flight may be for a RUNTIME host (drained from the
 * requests shm zone) rather than a config name. Runtime outcomes are recorded
 * on the shm node (set_state ISSUED/FAILED) — its backoff lives there — NOT in
 * a CA's per-config-name backoff array (which has no slot for it). This flag
 * tells order_complete which ledger to write.
 */
static ngx_uint_t ngx_autocert_sched_runtime; /* in-flight order is runtime */
static ngx_uint_t ngx_autocert_pqc_ca;         /* next CA in PQ sweep */
static ngx_uint_t ngx_autocert_pqc_index;      /* next name in that CA */
static ngx_uint_t ngx_autocert_pqc_revisit;    /* 1 + first name a due order
                                                  jumped over, 0: none */
static time_t     ngx_autocert_sched_sweep_start;

/*
 * A3.4: driver-local global rate cap on RUNTIME new-orders. The driver runs on
 * a single process (worker 0, interprocess-flock singleton), so a plain
 * in-process rolling window suffices — no shm. This guards Let's Encrypt
 * account limits so a hostile label flood (via the requests zone) cannot burn
 * the ACME budget:
 *   - a global rolling window of new runtime orders (default 300 / 3h), and
 *   - a per-host rolling window of runtime FAILURES (default 5 / 1h).
 * Config names are NOT counted (the operator's own set; the config sweep bounds
 * itself by name count + per-name backoff). Over either cap, the drained host
 * is released to REQUESTED with a hold until the window frees, so nothing is
 * lost.
 *
 * The windows are simple ring buffers of unix timestamps; "count in window" is
 * a scan of the ring dropping entries older than the window. Sizes are the
 * caps, so a full ring == at cap. Cheap: the rings are tiny and only touched on
 * the runtime order path (already rate-limited by the one-in-flight singleton).
 */
#define NGX_AUTOCERT_RT_ORDER_MAX 300 /* new runtime orders / window */
#define NGX_AUTOCERT_RT_ORDER_WINDOW                                           \
    ( 3 * 60 * 60 )                /* 3h, seconds (LE new-order) */
#define NGX_AUTOCERT_RT_FAIL_MAX 5 /* runtime fails / host / window */
#define NGX_AUTOCERT_RT_FAIL_WINDOW   (60 * 60)     /* 1h, seconds */

static time_t   ngx_autocert_rt_order_ring[NGX_AUTOCERT_RT_ORDER_MAX];
static ngx_uint_t ngx_autocert_rt_order_head; /* next write slot (wraps) */

typedef struct {
    u_char     host[256]; /* NUL-terminated drained host */
    size_t   len;
    time_t   ring[NGX_AUTOCERT_RT_FAIL_MAX];
    ngx_uint_t head;
} ngx_autocert_rt_fail_t;

/* Per-host fail windows for the hosts currently or recently failing. Small
 * fixed table (LRU-evict the oldest on overflow); a runtime flood is bounded by
 * the order cap above, so this need only be large enough for the concurrent
 * failing set, not every host ever seen. */
#define NGX_AUTOCERT_RT_FAIL_HOSTS    64
static ngx_autocert_rt_fail_t ngx_autocert_rt_fail[NGX_AUTOCERT_RT_FAIL_HOSTS];

static void ngx_autocert_sched_handler(ngx_event_t *ev);
static void ngx_autocert_sched_pump(ngx_cycle_t *cycle);
static void ngx_autocert_sched_classic_note(time_t at);
static void ngx_autocert_sched_rescan(void);
static ngx_uint_t ngx_autocert_sched_past_mark(void);
static void ngx_autocert_sched_recheck(void);
static ngx_uint_t ngx_autocert_pqc_due(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *name, ngx_autocert_ca_entry_t *entry,
    ngx_autocert_pqc_attempt_t *attempt);
static ngx_msec_t ngx_autocert_sweep_interval(ngx_msec_t ceiling,
    time_t window);
static void ngx_autocert_sched_tighten(void);
static ngx_int_t ngx_autocert_name_due(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *name, ngx_uint_t key_type,
    time_t *next_at);
static ngx_int_t ngx_autocert_classic_check(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_uint_t key_type, ngx_autocert_ari_classic_t *hint, ngx_uint_t runtime,
    time_t *next_at);
static ngx_int_t ngx_autocert_start_order_for(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_uint_t key_type, ngx_uint_t runtime, ngx_uint_t pqc);
static ngx_int_t ngx_autocert_order_launch(ngx_autocert_order_t *order);
static void ngx_autocert_shared_claimed(void *data,
    ngx_autocert_shared_rc_e rc);
static ngx_int_t ngx_autocert_parked_add(ngx_autocert_order_t *order);
static ngx_autocert_parked_t **ngx_autocert_parked_find(
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type);
static void ngx_autocert_parked_drop(time_t age);
static ngx_uint_t ngx_autocert_ari_enabled(ngx_autocert_ca_state_t *state,
    ngx_autocert_pqc_attempt_t *attempt);
static void ngx_autocert_sched_pump_pqc(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf);
static void ngx_autocert_pqc_complete(ngx_autocert_order_t *order,
    ngx_int_t rc);
static void ngx_autocert_pqc_pause(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_storable(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_pqc_candidate(ngx_autocert_order_t *order,
    ngx_uint_t variant, const ngx_autocert_pqc_validation_t *validation);
static ngx_int_t ngx_autocert_pqc_resume(ngx_autocert_order_t *order);
static void ngx_autocert_backoff_update(ngx_autocert_backoff_t *b,
    ngx_uint_t index, ngx_uint_t success);
static void ngx_autocert_sched_pump_runtime(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_uint_t maintenance);
static void ngx_autocert_runtime_poll(ngx_event_t *ev);
static ngx_uint_t ngx_autocert_rt_order_at_cap(time_t now);
static void ngx_autocert_rt_order_record(time_t now);
static void ngx_autocert_rt_order_accounted(ngx_autocert_order_t *order);
static ngx_uint_t ngx_autocert_rt_fail_at_cap(ngx_str_t *host, time_t now);
static void ngx_autocert_rt_fail_record(ngx_str_t *host, time_t now);
static ngx_int_t ngx_autocert_ca_backoff_ensure(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_autocert_ca_state_t *state);
static void ngx_autocert_backoff_record(ngx_autocert_ca_state_t *state,
    ngx_uint_t index, ngx_uint_t success);
static void ngx_autocert_backoff_hold(ngx_autocert_ca_state_t *state,
    ngx_uint_t index, time_t when);


/*
 * Arm the renewal scheduler once the account is live. Called from
 * account_done; the first scan fires NGX_AUTOCERT_SCHED_INITIAL later so the
 * worker is fully settled.
 */
static void
ngx_autocert_start_order(ngx_cycle_t *cycle)
{
    ngx_autocert_conf_t  acf;

    /* The primary issuer may recover after another CA armed renewal. */
    if (ngx_autocert_runtime_timer.handler == NULL
        && ngx_autocert_ca_states_n != 0
        && ngx_autocert_ca_states[0].account_live
        && ngx_autocert_get_conf(cycle, &acf) == NGX_OK
        && acf.requests_zone != NULL)
    {
        ngx_memzero(&ngx_autocert_runtime_timer, sizeof(ngx_event_t));
        ngx_autocert_runtime_timer.handler = ngx_autocert_runtime_poll;
        ngx_autocert_runtime_timer.data = cycle;
        ngx_autocert_runtime_timer.log = cycle->log;
        ngx_autocert_runtime_timer.cancelable = 1;
        ngx_add_timer(&ngx_autocert_runtime_timer, NGX_AUTOCERT_RUNTIME_POLL);
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: runtime scheduler armed in %M ms",
                       (ngx_msec_t) NGX_AUTOCERT_RUNTIME_POLL);
    }

    if (ngx_autocert_sched_timer.handler != NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: renewal scheduler already armed");
        return;                         /* already armed */
    }

    ngx_memzero(&ngx_autocert_sched_timer, sizeof(ngx_event_t));
    ngx_autocert_sched_timer.handler = ngx_autocert_sched_handler;
    ngx_autocert_sched_timer.data = cycle;
    ngx_autocert_sched_timer.log = cycle->log;
    /* Cancelable: the renewal interval is up to 12h, but a long pending timer
     * must NOT keep a gracefully-shutting-down worker alive (it would pin the
     * worker — and the singleton lock — open until the timer fires, so the next
     * generation's worker 0 can never take over). nginx skips cancelable timers
     * in ngx_event_no_timers_left(), so the worker exits promptly on reload. */
    ngx_autocert_sched_timer.cancelable = 1;

    ngx_add_timer(&ngx_autocert_sched_timer, NGX_AUTOCERT_SCHED_INITIAL);
    ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                   "autocert: renewal scheduler armed in %M ms",
                   (ngx_msec_t) NGX_AUTOCERT_SCHED_INITIAL);
}


/*
 * Timer tick: restart the scan from the first name and pump until either an
 * order is launched or the whole set is found up to date (which rearms us).
 */
static void
ngx_autocert_sched_handler(ngx_event_t *ev)
{
    ngx_cycle_t  *cycle = ev->data;

    if (ngx_quit || ngx_terminate || ngx_exiting) {
        return; /* retiring worker: don't start a sweep */
    }

    if (ngx_autocert_order != NULL || ngx_autocert_ari_pool != NULL) {
        if (ngx_autocert_runtime_poll_order) {
            /* The out-of-sweep order will run this now-due sweep on release. */
            return;
        }
        /* An order is still in flight from a previous tick; let its completion
         * drive the scan. Rearm so we don't lose the periodic beat. */
        ngx_log_debug0(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: scheduler tick while order in flight");
        ngx_add_timer(&ngx_autocert_sched_timer, NGX_AUTOCERT_SCHED_INTERVAL);
        return;
    }

    if (ngx_autocert_sched_waiting) {
        ngx_autocert_sched_waiting = 0;
        ngx_autocert_sched_pump(cycle);
        return;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                   "autocert: scheduler sweep starting");
    ngx_autocert_parked_drop(NGX_AUTOCERT_PARKED_AGE);
    ngx_autocert_sched_rescan();
    ngx_autocert_sched_window = 0;
    if (ngx_autocert_pqc_paused == NULL) {
        ngx_autocert_pqc_ca = 0;
        ngx_autocert_pqc_index = 0;
        ngx_autocert_pqc_revisit = 0;
    }
    ngx_autocert_sched_sweep_start = ngx_time();
    ngx_autocert_sched_pump(cycle);
}


static void
ngx_autocert_runtime_poll(ngx_event_t *ev)
{
    ngx_cycle_t          *cycle = ev->data;
    ngx_autocert_conf_t   acf;

    if (ngx_quit || ngx_terminate || ngx_exiting) {
        return;
    }

    /* A pending sweep timer means the serial sweep is idle. Leave both its
     * cursors and its deadline alone when servicing runtime work. */
    if (ngx_autocert_order == NULL && ngx_autocert_ari_pool == NULL
        && ngx_autocert_sched_timer.timer_set
        && ngx_autocert_get_conf(cycle, &acf) == NGX_OK)
    {
        /* Starting an order can run its completion inline. Publish its
         * origin first so even that path leaves the renewal deadline alone. */
        ngx_autocert_runtime_poll_order = 1;
        ngx_autocert_sched_pump_runtime(cycle, &acf, 0);
        if (ngx_autocert_order == NULL) {
            ngx_autocert_runtime_poll_order = 0;
        }
        /* A reused certificate needs no order but may have a short window. */
        ngx_autocert_sched_tighten();
    }

    ngx_add_timer(ev, NGX_AUTOCERT_RUNTIME_POLL);
}


/* Runtime polls and their orders leave the pending sweep timer in place: bring
 * it forward if a certificate read since the sweep needs it sooner. */
static void
ngx_autocert_sched_tighten(void)
{
    ngx_msec_t  interval;

    if (!ngx_autocert_sched_timer.timer_set) {
        return;
    }

    interval = ngx_autocert_sweep_interval(NGX_AUTOCERT_SCHED_INTERVAL,
                                           ngx_autocert_sched_window);
    interval = ngx_max(interval, NGX_AUTOCERT_SCHED_FLOOR);

    if ((ngx_msec_int_t) (ngx_autocert_sched_timer.timer.key
                          - ngx_current_msec)
        > (ngx_msec_int_t) interval)
    {
        ngx_add_timer(&ngx_autocert_sched_timer, interval);
    }
}


/* A CA got its account after the scheduler was armed. The last sweep skipped
 * its names, and so may have the running one: sweep again soon. */
static void
ngx_autocert_sched_ca_live(void)
{
    if (ngx_autocert_sched_timer.handler == NULL) {
        return;
    }

    if (!ngx_autocert_sched_timer.timer_set || ngx_autocert_sched_waiting) {
        ngx_autocert_sched_due_at = ngx_min(ngx_autocert_sched_due_at,
                                            ngx_time());

    } else if ((ngx_msec_int_t) (ngx_autocert_sched_timer.timer.key
                                 - ngx_current_msec)
               > NGX_AUTOCERT_SCHED_FLOOR)
    {
        ngx_add_timer(&ngx_autocert_sched_timer, NGX_AUTOCERT_SCHED_FLOOR);
    }
}


static void
ngx_autocert_sched_order_done(ngx_cycle_t *cycle)
{
    if (ngx_autocert_runtime_poll_order) {
        ngx_autocert_runtime_poll_order = 0;
        if (!ngx_autocert_sched_timer.timer_set) {
            ngx_autocert_sched_handler(&ngx_autocert_sched_timer);
        }
        return;
    }

    ngx_autocert_sched_pump(cycle);
}


/*
 * M5: lazily size a CA engine's per-name backoff array to its name count.
 * Allocated from the cycle pool; the name set is stable for the worker's life
 * (a reload spawns fresh workers), so a realloc-on-mismatch is enough. Returns
 * NGX_OK with state->backoff valid, or NGX_ERROR (skip this CA this sweep).
 */
static ngx_int_t
ngx_autocert_ca_backoff_ensure(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state)
{
    ngx_uint_t  names, nkt, n;

    names = (state->entry->names != NULL) ? state->entry->names->nelts : 0;
    nkt = (acf->cert_key_types != NULL) ? acf->cert_key_types->nelts : 1;

    if (names == 0 || nkt == 0) {
        return NGX_ERROR;
    }

    /* Guard both multiplies against wrap (both operator-controlled). */
    if (nkt > NGX_MAX_SIZE_T_VALUE / names) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: implausible name*keytype count");
        state->backoff_n = 0;
        return NGX_ERROR;
    }
    n = names * nkt;

    if (state->backoff != NULL && state->backoff_n == n
        && state->backoff_nkt == nkt)
    {
        goto ari;
    }

    if (n > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_autocert_backoff_t)) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: implausible server name count");
        state->backoff_n = 0;
        return NGX_ERROR;
    }

    state->backoff = ngx_pcalloc(cycle->pool,
                                 n * sizeof(ngx_autocert_backoff_t));
    if (state->backoff == NULL) {
        state->backoff_n = 0;
        return NGX_ERROR;
    }
    state->backoff_n = n;
    state->backoff_nkt = nkt;
    state->classic_ari = NULL;

ari:

    if (state->classic_ari == NULL && state->account->renewal_info_url.len != 0
        && n <= NGX_MAX_SIZE_T_VALUE / sizeof(ngx_autocert_ari_classic_t))
    {
        state->classic_ari = ngx_pcalloc(cycle->pool,
                                n * sizeof(ngx_autocert_ari_classic_t));
    }
    return NGX_OK;
}

static ngx_int_t
ngx_autocert_pqc_has_names(const ngx_autocert_ca_state_t *state)
{
    return state->account_live && state->entry->pqc_profile.len != 0
           && state->entry->names != NULL && state->entry->names->nelts != 0;
}


/* A paused order can keep its challenge published across authz polls. The
 * shared ALPN store holds only one pair for each wire SNI. */
static ngx_uint_t
ngx_autocert_pqc_alpn_busy(const ngx_autocert_conf_t *acf,
    const ngx_str_t *name)
{
    ngx_autocert_order_t  *paused = ngx_autocert_pqc_paused;

    return paused != NULL && paused->alpn_publication != 0
           && acf->challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01
           && acf->alpn_zone == paused->alpn_zone
           && ngx_autocert_alpn_name_equal(&paused->domain, name);
}


/* Lower the classical rescan deadline (see ngx_autocert_sched_classic_at). */
static void
ngx_autocert_sched_classic_note(time_t at)
{
    if (at < ngx_autocert_sched_classic_at) {
        ngx_autocert_sched_classic_at = at;
    }
}


/* Put the classical cursor back at the first name and forget what the previous
 * scan learned. */
static void
ngx_autocert_sched_rescan(void)
{
    ngx_autocert_sched_ca = 0;
    ngx_autocert_sched_index = 0;
    ngx_autocert_sched_kt = 0;
    ngx_autocert_sched_classic_at = NGX_MAX_TIME_T_VALUE;
    ngx_autocert_sched_classic_ari_wake = 0;
    ngx_autocert_sched_classic_ari_hint = 0;
    /* Rebuild the saved runtime prefix's contributions to these minima. */
    ngx_autocert_runtime_scan.index = 0;
    ngx_autocert_sched_due_at = NGX_MAX_TIME_T_VALUE;
    ngx_autocert_sched_mark_ca = 0;
    ngx_autocert_sched_mark_index = 0;
    ngx_autocert_sched_mark_kt = 0;
    ngx_autocert_sched_replayed = 0;
}


static ngx_uint_t
ngx_autocert_sched_past_mark(void)
{
    if (ngx_autocert_sched_ca != ngx_autocert_sched_mark_ca) {
        return ngx_autocert_sched_ca > ngx_autocert_sched_mark_ca;
    }
    if (ngx_autocert_sched_index != ngx_autocert_sched_mark_index) {
        return ngx_autocert_sched_index > ngx_autocert_sched_mark_index;
    }
    return ngx_autocert_sched_kt > ngx_autocert_sched_mark_kt;
}


/* A turn of a classical or runtime name has ended: see sched_recheck(). */
static void
ngx_autocert_sched_turn_done(void)
{
    if (ngx_autocert_sched_runtime) {
        /* Runtime work had its turn: allow another recheck. */
        ngx_autocert_sched_mark_ca = 0;
        ngx_autocert_sched_mark_index = 0;
        ngx_autocert_sched_mark_kt = 0;
        ngx_autocert_sched_replayed = 0;

    } else if (!ngx_autocert_sched_past_mark()) {
        ngx_autocert_sched_replayed++;

    } else if (ngx_autocert_sched_replayed > 0) {
        ngx_autocert_sched_replayed--;
    }
}


/* If a certificate the cursor passed has fallen due since, go back for it
 * before the next order. The names in between are read again, each is ordered
 * at most once, and the scan then goes on where it was. */
static void
ngx_autocert_sched_recheck(void)
{
    ngx_uint_t  ca = ngx_autocert_sched_ca;
    ngx_uint_t  index = ngx_autocert_sched_index;
    ngx_uint_t  kt = ngx_autocert_sched_kt;

    if (ngx_autocert_sched_due_at > ngx_time()
        || ngx_autocert_sched_replayed > 0
        || !ngx_autocert_sched_past_mark())
    {
        return;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_CORE, ngx_cycle->log, 0,
                   "autocert: renewal deadline passed during sweep; "
                   "rechecking");
    ngx_autocert_sched_rescan();
    ngx_autocert_sched_mark_ca = ca;
    ngx_autocert_sched_mark_index = index;
    ngx_autocert_sched_mark_kt = kt;
}


/* The sweep interval for a renewal window: half of it, at most `ceiling`.
 * The caller applies the floor. */
static ngx_msec_t
ngx_autocert_sweep_interval(ngx_msec_t ceiling, time_t window)
{
    uint64_t  half;

    if (window <= 0) {
        return ceiling;
    }

    /* Compute in 64-bit and compare before narrowing: a large window would
     * overflow a 32-bit ngx_msec_t. */
    half = (uint64_t) window * 1000 / 2;

    return half < (uint64_t) ceiling ? (ngx_msec_t) half : ceiling;
}


/* When to look again at a name that has to wait for other hosts. The hosts
 * should not all come back at once. */
static time_t
ngx_autocert_shared_later(time_t wait)
{
    return ngx_time() + wait
           + (time_t) (ngx_random() % (NGX_AUTOCERT_SHARED_WAIT / 3 + 1));
}


/* The shared store takes no claim until the last certificate is there. */
static ngx_uint_t
ngx_autocert_order_publishing(void)
{
    return ngx_autocert_shared != NULL
           && ngx_autocert_shared_publishing(ngx_autocert_shared);
}


/* Order one (name, keytype) variant if it is due and nothing holds it.
 * Returns 1 once its order is started or waits for its claim or for a publish,
 * 0 to go on with the next variant. */
static ngx_uint_t
ngx_autocert_sched_try_variant(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_uint_t i, ngx_uint_t k)
{
    ngx_str_t   *name = (ngx_str_t *) state->entry->names->elts + i;
    ngx_uint_t   key_type = ((ngx_uint_t *) acf->cert_key_types->elts)[k];
    ngx_uint_t   slot = i * state->backoff_nkt + k;
    time_t       until, next_at = NGX_MAX_TIME_T_VALUE;
    ngx_int_t    rc;

    /* No server presents a classical certificate for this name. */
    if (ngx_autocert_ca_only_require(state->entry, i)) {
        return 0;
    }

    /* Per-(name,keytype) failure backoff before any disk/clock
     * check. */
    if (state->backoff[slot].next_eligible > ngx_time()) {
        ngx_autocert_sched_classic_note(
            state->backoff[slot].next_eligible);
        ngx_log_debug2(
            NGX_LOG_DEBUG_CORE, cycle->log, 0,
            "autocert: name \"%V\" held by backoff until %T", name,
            state->backoff[slot].next_eligible );
        return 0;
    }

    rc = ngx_autocert_classic_check(cycle, acf, state, name, key_type,
                state->classic_ari != NULL ? &state->classic_ari[slot] : NULL,
                0, &next_at);
    if (rc == NGX_AGAIN) {
        ngx_autocert_sched_kt--;  /* revisit this leaf after the GET */
        return 1;
    }
    if (rc == 0) {
        ngx_autocert_sched_classic_note(next_at);
        ngx_autocert_sched_due_at =
            ngx_min(ngx_autocert_sched_due_at, next_at);
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: name \"%V\" not due", name);
        return 0;
    }

    /* After a restart only the store still knows this hold. */
    until = ngx_autocert_refused_until(cycle, acf, name, key_type, NULL);
    if (until != 0) {
        ngx_autocert_backoff_hold(state, slot, until);
        ngx_autocert_sched_classic_note(until);
        return 0;
    }

    if (ngx_autocert_pqc_alpn_busy(acf, name)) {
        ngx_autocert_sched_classic_note(0);
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: name \"%V\" awaits its PQ "
                       "ALPN challenge", name);
        return 0;
    }

    ngx_autocert_sched_cur_ca = ngx_autocert_sched_ca;
    ngx_autocert_sched_cur =
        slot; /* (CA, name, keytype) in flight */

    /* The cursor passes this name now; its new deadline is only
     * known after the order, so ask for a rescan soon. */
    ngx_autocert_sched_classic_note(
        ngx_time() + NGX_AUTOCERT_PQC_UNKNOWN_RETRY);

    rc = ngx_autocert_start_order_for(cycle, acf, state, name,
                                      key_type, 0, 0);
    if (rc == NGX_OK) {
        return 1;           /* order_complete will pump again */
    }
    if (rc == NGX_DECLINED && ngx_autocert_order_publishing()) {
        ngx_autocert_sched_kt = k;
        ngx_autocert_sched_waiting = 1;
        ngx_add_timer(&ngx_autocert_sched_timer,
                      NGX_AUTOCERT_SHARED_PUBLISH_WAIT * 1000);
        return 1;
    }
    if (rc == NGX_DECLINED) {
        /* A shared order is held before launch. */
        ngx_autocert_backoff_hold(state, slot,
            ngx_autocert_shared_later(NGX_AUTOCERT_SHARED_WAIT));

    } else {
        if (rc != NGX_BUSY) {
            ngx_autocert_metrics_order_done(cycle, name, key_type, rc);
        }
        /* The launch failed or another driver owns the key. Back off
         * this variant and try the next. */
        ngx_autocert_backoff_record(state, slot, 0);
    }
    ngx_autocert_sched_classic_note(
        state->backoff[slot].next_eligible);

    return 0;
}


/* Order one CA's first due variant from the cursor on; 1 if one started or
 * waits. */
static ngx_uint_t
ngx_autocert_sched_pump_ca(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state)
{
    ngx_uint_t  nkt;

    nkt = state->backoff_nkt;           /* == acf->cert_key_types->nelts */

    while (ngx_autocert_sched_index < state->entry->names->nelts) {
        ngx_uint_t  i = ngx_autocert_sched_index;

        while (ngx_autocert_sched_kt < nkt) {
            ngx_uint_t  k = ngx_autocert_sched_kt++;

            if (ngx_autocert_sched_try_variant(cycle, acf, state, i, k)) {
                return 1;
            }
        }

        /* This name's keytypes are exhausted; advance to the next name. */
        ngx_autocert_sched_index++;
        ngx_autocert_sched_kt = 0;
    }

    return 0;
}


/* The sweep interval without any hold: half the smallest renewal window, and
 * no more than the runtime TTL. */
static ngx_msec_t
ngx_autocert_sched_base_interval(ngx_autocert_conf_t *acf)
{
    ngx_msec_t  interval = NGX_AUTOCERT_SCHED_INTERVAL;

    if (acf->configured && acf->renew_before > 0) {
        time_t  window = acf->renew_before;

        if (ngx_autocert_sched_window > 0
            && ngx_autocert_sched_window < window)
        {
            window = ngx_autocert_sched_window;
        }
        interval = ngx_autocert_sweep_interval(interval, window);
    }

    /* Idle-TTL GC runs on this tick too: bound the interval to the TTL so
     * eviction lag never exceeds one TTL period (a 12h tick would let a
     * short TTL — e.g. the e2e's seconds-scale one — sit unevicted for
     * hours). Same 64-bit-then-narrow discipline as renew_before above;
     * the caller's FLOOR still applies, so a tiny TTL can't busy-loop. */
    if (acf->configured && acf->runtime_ttl > 0
        && acf->requests_zone != NULL)
    {
        uint64_t  ttl_ms = (uint64_t) acf->runtime_ttl * 1000;
        if (ttl_ms < (uint64_t) interval) {
            interval = (ngx_msec_t) ttl_ms;
        }
    }

    return interval;
}


/* Lower *soonest to the next wake one CA's PQ names need, and *hint to the
 * first renewal hint no hold delays. */
static void
ngx_autocert_sched_pqc_wake(ngx_autocert_ca_state_t *s, time_t now,
    time_t *soonest, time_t *hint)
{
    ngx_uint_t  i, n;

    if (!ngx_autocert_pqc_has_names(s)) {
        return;
    }

    /* A CA hold can prevent even allocating its attempt array. */
    n = s->pqc != NULL ? s->entry->names->nelts : 1;
    for (i = 0; i < n; i++) {
        time_t  e = s->pqc_retry_after;

        if (s->pqc != NULL) {
            if (s->pqc[i].backoff.next_eligible > e) {
                e = s->pqc[i].backoff.next_eligible;
            }
            /* PQC-11a: a stored snapshot entering its renewal
             * window wakes the sweep, so a short lifetime is
             * renewed before it expires. */
            if (s->pqc[i].next_due > e) {
                e = s->pqc[i].next_due;
            }

            /* PQC-11c: a renewalInfo fetch coming due wakes the
             * sweep too (next_due already holds an accepted hint). */
            if (ngx_autocert_ari_enabled(s, &s->pqc[i])) {
                time_t  f = ngx_max(s->pqc_retry_after,
                                    s->pqc[i].backoff.next_eligible);

                /* Never fetched (a first issuance behind the
                 * cursor): due as soon as the holds allow. */
                f = ngx_max(f, ngx_max(s->pqc[i].ari_next,
                                       s->ari_hold));
                if (s->pqc[i].ari_next == 0) {
                    f = ngx_max(f, now);
                }
                if ((s->pqc[i].ari_next == 0 || f > now
                     || f > ngx_autocert_sched_sweep_start)
                    && (*soonest == 0 || f < *soonest))
                {
                    *soonest = f;
                }
            }
        }

        /* A renewal hint that no hold delays. */
        if (s->pqc != NULL && e > now && s->pqc[i].ari_at == e
            && s->pqc[i].next_due == e && (*hint == 0 || e < *hint))
        {
            *hint = e;
        }

        /* The serial slot may have been occupied as a hold expired.
         * Include deadlines that could have held this sweep, not
         * those already elapsed when the cursor last reset. */
        if ((e > now || e > ngx_autocert_sched_sweep_start)
            && (*soonest == 0 || e < *soonest))
        {
            *soonest = e;
        }
    }
}


/* The first hold or deadline to wake for, 0 when there is none. */
static time_t
ngx_autocert_sched_soonest(time_t now, time_t *hint)
{
    time_t      soonest = ngx_autocert_sched_classic_ari_wake;
    ngx_uint_t  c, i;

    if (ngx_autocert_sched_classic_ari_hint > now) {
        *hint = ngx_autocert_sched_classic_ari_hint;
    }

    /* If any name under any CA is backing off, wake when the soonest hold
     * expires (so a 60s backoff isn't stuck behind a 12h sweep). */
    for (c = 0; c < ngx_autocert_ca_states_n; c++) {
        ngx_autocert_ca_state_t  *s = &ngx_autocert_ca_states[c];

        for (i = 0; i < s->backoff_n; i++) {
            time_t  e = s->backoff[i].next_eligible;
            if ((e > now || e > ngx_autocert_sched_sweep_start)
                && (soonest == 0 || e < soonest))
            {
                soonest = e;
            }
        }

        ngx_autocert_sched_pqc_wake(s, now, &soonest, hint);
    }

    /* A name the cursor passed as not due may have fallen due since. A
     * failed order is not counted here: its backoff decides. */
    if (ngx_autocert_sched_due_at <= now
        && (soonest == 0 || ngx_autocert_sched_due_at < soonest))
    {
        soonest = ngx_autocert_sched_due_at;
    }

    return soonest;
}


/* Arm the next sweep.
 *
 * Sweep again no later than half the smallest renewal window, capped at
 * the 12h ceiling and floored so a tiny window can't busy-loop. A fixed
 * 12h would miss windows shorter than 12h and let a cert expire between
 * sweeps.
 */
static void
ngx_autocert_sched_rearm(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf)
{
    ngx_msec_t  interval = ngx_autocert_sched_base_interval(acf);
    time_t      now = ngx_time();
    time_t      hint = 0;
    time_t      soonest = ngx_autocert_sched_soonest(now, &hint);

    if (soonest != 0 && soonest <= now) {
        ngx_log_debug0(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: retry eligibility elapsed "
                       "during sweep");
        interval = NGX_AUTOCERT_SCHED_FLOOR;

    } else if (soonest != 0) {
        /* 64-bit multiply BEFORE the ngx_msec_t narrow (mirrors the
         * renew_before math above). */
        uint64_t until = (uint64_t) ( soonest - now ) * 1000;
        /* Compare before the narrow: a PQ renewal time can be weeks
         * away, past a 32-bit ngx_msec_t. */
        if (until < (uint64_t) interval) {
            interval = (ngx_msec_t) until;
        }
    }

    if (interval < NGX_AUTOCERT_SCHED_FLOOR) {
        interval = NGX_AUTOCERT_SCHED_FLOOR;
    }

    /* A hint inside the floor gets one wake of its own, its window may
     * close first. At most one such wake per floor: a later hint needs
     * that distance, an earlier one replaces the pending wake. */
    if (hint != 0
        && (hint == ngx_autocert_sched_hint
            || hint >= ngx_autocert_sched_hint
                       + NGX_AUTOCERT_SCHED_FLOOR / 1000
            || (hint < ngx_autocert_sched_hint
                && ngx_autocert_sched_hint > now))
        && (uint64_t) (hint - now) * 1000 < (uint64_t) interval)
    {
        interval = (ngx_msec_t) (hint - now) * 1000;
        ngx_autocert_sched_hint = hint;
    }
    ngx_autocert_sched_waiting = 0;
    ngx_add_timer(&ngx_autocert_sched_timer, interval);
    ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                   "autocert: scheduler sweep completed; next in %M ms",
                   interval);
}


/*
 * Advance the (CA, name) cursor from (sched_ca, sched_index), launching an
 * order for the first due name under a live CA engine. One order in flight
 * across all CAs. If the whole CAs×names space is exhausted with nothing to do,
 * rearm the periodic timer.
 */
static void
ngx_autocert_sched_pump(ngx_cycle_t *cycle)
{
    ngx_autocert_conf_t       acf;
    ngx_autocert_ca_state_t  *state;

    ngx_memzero(&acf, sizeof(ngx_autocert_conf_t));

    /* Don't launch new orders once the worker is retiring (Codex M5 MED): a
     * graceful QUIT must let the order in flight finish and then STOP — pumping
     * the next due name here would keep issuing and pin the singleton lock
     * open, blocking the next generation's worker 0 from taking over. The sched
     * timer is cancelable, so simply not rearming lets the worker exit
     * promptly. */
    if (ngx_quit || ngx_terminate || ngx_exiting) {
        ngx_log_debug0(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: worker exiting; scheduler pump stops");
        return;
    }

    if (ngx_autocert_order != NULL || ngx_autocert_ari_pool != NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: scheduler pump paused, order in flight");
        return;                         /* one order at a time */
    }

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK || !acf.configured) {
        goto rearm;
    }
    if (acf.challenge_zone == NULL) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: no challenge zone; cannot run order");
        goto rearm;
    }

    ngx_autocert_sched_recheck();

    /*
     * Cursors: CA engine -> name within that CA -> keytype for that name. Each
     * (name, keytype) issues independently (its own ACME order + own backoff
     * slot + own on-disk pair), so an EC and an RSA cert for one name renew on
     * their own clocks. One order in flight across the whole space.
     */
    for ( ; ngx_autocert_sched_ca < ngx_autocert_ca_states_n;
         ngx_autocert_sched_ca++, ngx_autocert_sched_index = 0,
         ngx_autocert_sched_kt = 0)
    {
        state = &ngx_autocert_ca_states[ngx_autocert_sched_ca];

        /* A CA whose account never came up is skipped (its names can't issue).
         */
        if (!state->account_live || state->account == NULL) {
            ngx_autocert_sched_classic_note(0);
            continue;
        }
        if (state->entry->names == NULL || state->entry->names->nelts == 0) {
            continue;
        }
        if (ngx_autocert_ca_backoff_ensure(cycle, &acf, state) != NGX_OK) {
            ngx_autocert_sched_classic_note(0);
            continue;
        }

        if (ngx_autocert_sched_pump_ca(cycle, &acf, state)) {
            return;             /* order_complete or the tick pumps again */
        }
    }

    /*
     * A3.3: config names are all up to date this sweep. Now service runtime
     * requests (label-autoconf et al.) enqueued in the requests shm zone. This
     * runs only with no order in flight (the config loop above returns the
     * moment it launches one), so the one-order-at-a-time invariant holds. If a
     * runtime order launches, pump_runtime has set ngx_autocert_order and we
     * stop here; order_complete pumps again. Otherwise fall through to rearm.
     * PQC-11c: an order completing inline pumps again on this stack and can
     * leave a renewalInfo GET in flight; its completion pumps too.
     */
    ngx_autocert_sched_pump_runtime(cycle, &acf, 1);
    if (ngx_autocert_order != NULL || ngx_autocert_ari_pool != NULL) {
        return; /* runtime order launched; complete re-pumps */
    }

    ngx_autocert_sched_pump_pqc(cycle, &acf);
    if (ngx_autocert_order != NULL || ngx_autocert_ari_pool != NULL) {
        return;                         /* its completion pumps again */
    }

rearm:

    ngx_autocert_sched_rearm(cycle, &acf);
}


/*
 * Record the outcome of an order attempt for name `index` into its backoff
 * slot. Success clears the backoff; failure grows it exponentially
 * (BASE << min(fails-1, MAXSHIFT)), capped at CAP, so a persistently failing
 * name is retried with increasing delay instead of every sweep.
 */
static void
ngx_autocert_backoff_record(ngx_autocert_ca_state_t *state, ngx_uint_t index,
    ngx_uint_t success)
{
    if (state->backoff == NULL || index >= state->backoff_n) {
        return;
    }

    ngx_autocert_backoff_update(&state->backoff[index], index, success);
}


/* Seconds to wait after that many failures in a row. */
static time_t
ngx_autocert_backoff_delay(ngx_uint_t fails)
{
    time_t      delay;
    ngx_uint_t  shift;

    shift = fails > 0 ? fails - 1 : 0;
    if (shift > NGX_AUTOCERT_BACKOFF_MAXSHIFT) {
        shift = NGX_AUTOCERT_BACKOFF_MAXSHIFT;
    }

    delay = (time_t) NGX_AUTOCERT_BACKOFF_BASE << shift;

    return ngx_min(delay, NGX_AUTOCERT_BACKOFF_CAP);
}


static void
ngx_autocert_backoff_update(ngx_autocert_backoff_t *b, ngx_uint_t index,
    ngx_uint_t success)
{

    if (success) {
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, ngx_cycle->log, 0,
                       "autocert: clearing backoff for name index %ui", index);
        b->fails = 0;
        b->next_eligible = 0;
        return;
    }

    b->fails++;
    b->next_eligible = ngx_time() + ngx_autocert_backoff_delay(b->fails);
    ngx_log_debug3(NGX_LOG_DEBUG_CORE, ngx_cycle->log, 0,
                   "autocert: backoff for name index %ui fails:%ui until %T",
                   index, b->fails, b->next_eligible);
}


/*
 * Override a name's next-eligible time with a CA-supplied Retry-After deadline
 * (HTTP 429 rate limit). We push next_eligible no earlier than `when` — taking
 * the later of the exponential backoff already recorded and the CA's request —
 * so honouring the rate limit never shortens the hold. fails is left as the
 * failure path set it.
 */
static void
ngx_autocert_backoff_hold(ngx_autocert_ca_state_t *state, ngx_uint_t index,
    time_t when)
{
    ngx_autocert_backoff_t  *b;

    if (state->backoff == NULL || index >= state->backoff_n) {
        return;
    }

    b = &state->backoff[index];
    if (when > b->next_eligible) {
        b->next_eligible = when;
        ngx_log_debug2(NGX_LOG_DEBUG_CORE, ngx_cycle->log, 0,
                       "autocert: Retry-After holds name index %ui until %T",
                       index, when);
    }
}


/* Translate the certificate reader's four-way result into the scheduler's
 * due/not-due decision. Missing or invalid pairs need issuance; transient I/O
 * failures must not spend a CA order, and are retried by the next sweep. */
static ngx_int_t
ngx_autocert_cert_read_due(ngx_int_t rc)
{
    return rc == NGX_DECLINED || rc == NGX_ABORT;
}


#if (NGX_AUTOCERT_NO_RENAMEAT2)
/*
 * Put the old certificate of <name> back if its last store update was
 * interrupted. All callers run in the driver, which holds the store lock.
 * NGX_OK: read it again. NGX_DECLINED: nothing to put back. NGX_ERROR: failed,
 * logged; the store would refuse a new certificate too.
 */
static ngx_int_t
ngx_autocert_name_recover(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name)
{
    int         cfd;
    u_char      container[NGX_MAX_PATH + sizeof("/live")];
    u_char     *p;
    ngx_int_t   rc;

    /* The caller has checked that a longer path fits in NGX_MAX_PATH. */
    p = ngx_cpymem(container, acf->path.data, acf->path.len);
    if (acf->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT) {
        p = ngx_cpymem(p, "/live", sizeof("/live") - 1);
    }
    *p = '\0';

    cfd = ngx_autocert_open_dir_path((char *) container, 0, 0);
    if (cfd == -1) {
        if (ngx_errno == NGX_ENOENT) {
            return NGX_DECLINED;        /* nothing stored yet */
        }
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_errno,
                      "autocert: open store dir \"%s\" failed", container);
        return NGX_ERROR;
    }

    rc = ngx_autocert_order_recover(cycle->log, cfd, name);
    (void) ngx_autocert_close(cfd);

    return rc;
}
#endif


/*
 * The fullchain and key files of a name, in buffers of NGX_MAX_PATH bytes.
 * NGX_DECLINED: no path can be made for that name, logged.
 */
static ngx_int_t
ngx_autocert_name_paths(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, u_char *path, u_char *key_path)
{
    u_char     *p;
    size_t      base, key_base;
    ngx_uint_t  certbot;
    ngx_str_t   seg;
    ngx_str_t   chain;
    ngx_str_t   priv;
    u_char      seg_buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];

    /* Per-keytype fullchain leaf name: EC keeps the legacy flat name, RSA gets
     * the .rsa. variant — must match the store writer (order.c). */
    ngx_str_set(&chain, "/fullchain.pem");
    ngx_str_set(&priv, "/privkey.pem");
    if (ngx_http_autocert_keytype_is_rsa(key_type))
    {
        ngx_str_set(&chain, "/fullchain.rsa.pem");
        ngx_str_set(&priv, "/privkey.rsa.pem");
    }

    /*
     * The name is used as a path segment under the store dir; reject anything
     * that could escape it (mirrors the M6b store writer's guard). An unsafe
     * name is a config error: skip it (logged), do NOT mark it due — an order
     * for it would only fail in the store step and loop every sweep.
     */
    if (name->len == 0 || name->data[0] == '.') {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: refusing unsafe server name \"%V\"", name);
        return NGX_DECLINED;
    }
    for (p = name->data; p < name->data + name->len; p++) {
        if (*p == '/' || *p == '\0') {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "autocert: refusing unsafe server name \"%V\"", name);
            return NGX_DECLINED;
        }
    }

    /*
     * fullchain path for the freshness check. Must match where the store
     * writer + serve path put it, per layout:
     *   secure:  <path>/<name>/fullchain.pem
     *   certbot: <path>/live/<name>/fullchain.pem
     * (a mismatch here would make a certbot-mode name look perpetually
     * un-issued and reissue every sweep.)
     */
    certbot = (acf->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT);

    /* D4: a wildcard name "*.rest" is stored under "_wildcard_.rest"; map to
     * the same fs segment the store writer + serve path use so the freshness
     * check stats the file that was actually written (else it would look
     * perpetually un-issued and reorder every sweep). */
    seg.data = seg_buf;
    seg.len = ngx_autocert_fs_segment(seg_buf, sizeof(seg_buf), name);
    if (seg.len == 0) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: store segment too long for \"%V\"", name);
        return NGX_DECLINED;
    }

    base = acf->path.len + (certbot ? sizeof("/live") - 1 : 0)
           + 1 + seg.len + chain.len + 1 /* NUL */;
    if (base > NGX_MAX_PATH) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: store path too long for \"%V\"", name);
        return NGX_DECLINED;
    }

    p = ngx_cpymem(path, acf->path.data, acf->path.len);
    if (certbot) {
        p = ngx_cpymem(p, "/live", sizeof("/live") - 1);
    }
    *p++ = '/';
    p = ngx_cpymem(p, seg.data, seg.len);
    p = ngx_cpymem(p, chain.data, chain.len);
    *p = '\0';

    /*
     * Sibling privkey path for the pair check, derived EXACTLY like the chain
     * path above (same store root, same /live prefix in certbot mode, same fs
     * segment) but with this slot's key name -- privkey.pem for EC,
     * privkey.rsa.pem for RSA. Both must come from the same derivation or the
     * pair check would compare a leaf against another slot's key and report a
     * permanent false mismatch. Length is bounded separately: the key leaf is
     * not the same length as the chain leaf, so `base` does not cover it.
     */
    key_base = acf->path.len + (certbot ? sizeof("/live") - 1 : 0)
               + 1 + seg.len + priv.len + 1 /* NUL */;
    if (key_base > NGX_MAX_PATH) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: store key path too long for \"%V\"", name);
        return NGX_DECLINED;
    }

    p = ngx_cpymem(key_path, acf->path.data, acf->path.len);
    if (certbot) {
        p = ngx_cpymem(p, "/live", sizeof("/live") - 1);
    }
    *p++ = '/';
    p = ngx_cpymem(p, seg.data, seg.len);
    p = ngx_cpymem(p, priv.data, priv.len);
    *p = '\0';

    return NGX_OK;
}


/* The key types that share the hold for an early chain end. */
static ngx_uint_t
ngx_autocert_key_type_count(ngx_autocert_conf_t *acf)
{
    return acf->cert_key_types != NULL ? acf->cert_key_types->nelts : 1;
}


/*
 * Decide whether `name` needs an order now: true if no fullchain.pem is stored
 * yet, if it is invalid, or if it is inside its renewal window. Transient
 * read failures back off until a later sweep instead of launching a CA order.
 * If requested, availability is reported separately after pair/name/family
 * validation: a valid leaf remains available even when renewal is due.
 * A reuse pool additionally enables the whole-chain and serving-key checks.
 * If next_at is given and the answer is "not due", it receives the time that
 * answer ends (the renewal deadline, or a short retry after a transient read
 * failure); it is left alone for a refused unsafe name, which stays refused.
 * A new certificate whose chain alone is due waits: ngx_autocert_renew_at().
 */
static ngx_int_t
ngx_autocert_name_check(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, ngx_uint_t *available,
    ngx_pool_t *reuse_pool, const ngx_str_t *issuance_anchor,
    ngx_int_t *read_result, time_t *next_at, ngx_autocert_ari_leaf_t *leaf)
{
    u_char      path[NGX_MAX_PATH];
    u_char      key_path[NGX_MAX_PATH];
    time_t      not_after, now, window, renew_at;
    ngx_int_t   rc;
    ngx_str_t   certid = ngx_null_string;
    ngx_http_autocert_leaf_info_t  info;
#if (NGX_AUTOCERT_NO_RENAMEAT2)
    ngx_uint_t  recovered = 0;
#endif

    if (read_result != NULL) {
        *read_result = NGX_OK;
    }
    if (available != NULL) {
        *available = 0;
    }
    if (leaf != NULL) {
        leaf->len = 0;
    }

    if (acf->path.len == 0) {
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: name \"%V\" due because store path is unset",
                       name);
        return 1;                       /* store path unset; let order log it */
    }

    /* An unsafe name is a config error: skip it, do NOT mark it due. */
    if (ngx_autocert_name_paths(cycle, acf, name, key_type, path, key_path)
        != NGX_OK)
    {
        return 0;
    }

    /*
     * The stored leaf must cover the name by serving's rule, or a wrong-domain
     * (but right-family, unexpired) cert reads as fresh and the vhost wedges.
     * A wildcard needs its wildcard SAN.
     */
    {
        int  want_id = ngx_http_autocert_keytype_is_rsa(key_type)
                           ? EVP_PKEY_RSA : EVP_PKEY_EC;

#if (NGX_AUTOCERT_NO_RENAMEAT2)
    read_again:
#endif
        if (reuse_pool != NULL) {
            rc = ngx_http_autocert_reuse_cert_not_after(reuse_pool,
                     (char *) path, &not_after, &info, name,
                     (char *) key_path, issuance_anchor, cycle->log);
        } else if (leaf != NULL) {
            certid.data = leaf->id;
            certid.len = sizeof(leaf->id);
            rc = ngx_http_autocert_cert_renewal_info((char *) path, &not_after,
                     &info, name, (char *) key_path, &certid, cycle->log);
        } else {
            rc = ngx_http_autocert_cert_not_after((char *) path, &not_after,
                     &info, name, (char *) key_path, cycle->log);
        }

#if (NGX_AUTOCERT_NO_RENAMEAT2)
        if (rc == NGX_DECLINED && !recovered) {
            recovered = 1;
            rc = ngx_autocert_name_recover(cycle, acf, name);
            if (rc == NGX_OK) {
                goto read_again;
            }
        }
#endif

        if (rc != NGX_OK) {
            ngx_int_t  due = ngx_autocert_cert_read_due(rc);

            if (read_result != NULL) {
                *read_result = rc;
            }

            if (rc == NGX_DECLINED) {
                ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                               "autocert: name \"%V\" due because no cert "
                               "is stored", name);
            } else if (rc == NGX_ABORT) {
                ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                              "autocert: \"%V\" stored cert does not cover "
                              "this name, is malformed, does not match the "
                              "stored private key, or serving refuses its key "
                              "or chain file; reissuing", name);
            } else {
                ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                              "autocert: cannot read stored key/chain \"%s\"",
                              path);
                if (next_at != NULL) {
                    *next_at = ngx_time() + NGX_AUTOCERT_PQC_UNKNOWN_RETRY;
                }
            }
            return due;
        }

        /*
         * The fullchain filename selects the slot (EC = flat, RSA = .rsa.), but
         * its contents must match the slot's key family. A pre-dual-cert
         * single-RSA deployment wrote its RSA leaf to the flat fullchain.pem;
         * the EC slot would otherwise read it, see a valid notAfter, and skip
         * EC issuance until expiry. Treat a family mismatch as due so the
         * correct keytype gets issued (its commit seeds-from-live, preserving
         * the other).
         */
        if (info.key_id != want_id) {
            ngx_log_error(
                NGX_LOG_NOTICE, cycle->log, 0,
                "autocert: \"%V\" stored cert is the wrong key family "
                "for this keytype; reissuing",
                name );
            return 1;
        }
    }

    now = ngx_time();
    if (leaf != NULL && reuse_pool == NULL && info.started
        && info.not_before > 0 && info.not_before < info.not_after)
    {
        leaf->len = certid.len;
        leaf->not_before = info.not_before;
        leaf->not_after = info.not_after;
    }
    /* Serving still takes a leaf whose chain has ended if it has no other. */
    if (available != NULL && info.started && now < info.not_after) {
        *available = 1;
    }
    /* A new chain must come before the first certificate of this one ends. */
    window = ngx_autocert_renew_window(acf->renew_before, info.not_before,
                                       not_after);
    renew_at = ngx_autocert_renew_at(acf->renew_before, info.not_before,
                   info.not_after, not_after,
                   ngx_autocert_key_type_count(acf));
    if (renew_at > not_after - window) {
        if (now >= not_after - window && now < renew_at
            && now >= ngx_autocert_chain_hold_tell)
        {
            ngx_autocert_chain_hold_tell = now + NGX_AUTOCERT_CHAIN_HOLD_TELL;
            ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                          "autocert: the chain of the new certificate for "
                          "\"%V\" ends at %T, before the certificate; the "
                          "next order waits until %T to stay within the "
                          "limits of the CA. To repair the chain sooner, put "
                          "a valid issuer in \"%s\" and reload",
                          name, not_after, renew_at, path);
        }
        /* A short chain must not speed up the sweeps during the hold. */
        window = ngx_autocert_renew_window(acf->renew_before, info.not_before,
                                           info.not_after);
    }
    if (ngx_autocert_sched_window == 0 || window < ngx_autocert_sched_window) {
        ngx_autocert_sched_window = window;
    }
    if (now >= renew_at) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: \"%V\" within renew window (notAfter=%T)",
                      name, not_after);
        return 1;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                   "autocert: cert for \"%V\" fresh until %T",
                   name, not_after);
    if (next_at != NULL) {
        *next_at = renew_at;
    }
    return 0;                           /* still fresh */
}


static ngx_int_t
ngx_autocert_name_due(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, time_t *next_at)
{
    return ngx_autocert_name_check(cycle, acf, name, key_type, NULL, NULL,
                                   NULL, NULL, next_at, NULL);
}


/* One WARN per name per attempt record: the name cannot be stored, so no PQ
 * order can ever publish. */
static void
ngx_autocert_pqc_unstorable(ngx_cycle_t *cycle, ngx_str_t *name,
    const ngx_autocert_mldsa_t *alg, ngx_autocert_pqc_attempt_t *attempt,
    const char *reason)
{
    if (attempt->unstorable_logged) {
        return;
    }
    attempt->unstorable_logged = 1;
    ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                  "autocert: %s renewal disabled for \"%V\": %s; "
                  "no PQ order", alg->name, name, reason);
}


/*
 * PQC-11c: is the stored snapshot still the leaf the cached hint was fetched
 * for? A successor can share its predecessor's validity. NGX_OK: same leaf;
 * NGX_DECLINED: another leaf; NGX_ABORT: no CertID; NGX_ERROR: transient.
 */
static ngx_int_t
ngx_autocert_ari_same_cert(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *seg, ngx_autocert_pqc_attempt_t *attempt)
{
    time_t       nb, na;
    ngx_int_t    rc;
    ngx_str_t    certid;
    ngx_pool_t  *pool;

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cycle->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    rc = ngx_autocert_pq_snapshot_certid(&acf->path, seg, pool, &certid,
                                         &nb, &na, cycle->log);

#if (NGX_AUTOCERT_TEST)
    /* Fail this recheck once, as a transient read failure would. */
    {
        static ngx_uint_t  failed;

        if (!failed && getenv("AUTOCERT_TEST_ARI_RECHECK_FAIL") != NULL) {
            failed = 1;
            rc = NGX_ERROR;
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: test renewalInfo recheck failed");
        }
    }
#endif

    if (rc == NGX_DECLINED) {
        rc = NGX_ABORT;

    } else if (rc == NGX_OK
        && (nb != attempt->ari_nb || na != attempt->ari_na
            || !ngx_autocert_ari_same_certid(attempt->ari_id,
                                             attempt->ari_id_len,
                                             certid.data, certid.len)))
    {
        rc = NGX_DECLINED;
    }

    ngx_destroy_pool(pool);
    return rc;
}


/*
 * PQC-11a: is the stored standalone ML-DSA snapshot for `name` due? Due
 * when it is absent or unusable, holds a key of another algorithm than `alg`,
 * which the CA group orders, or is inside the local window on its real
 * lifetime (ngx_autocert_pqdue.h). The other algorithm stays served until the
 * order replaces it; a failed order leaves it due, held by the backoff. A
 * transient read failure is UNKNOWN: no order now, a sweep reads again within
 * NGX_AUTOCERT_PQC_UNKNOWN_RETRY, but a completed order must not take it as
 * proof of freshness. A name whose store path cannot be built can never
 * publish a snapshot, so it is never ordered and is reported once. Sets
 * attempt->next_due to when a not-due snapshot becomes due, or to the retry
 * time when unknown (0: due or unstorable).
 */
static ngx_uint_t
ngx_autocert_pqc_due(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_autocert_ca_entry_t *entry,
    ngx_autocert_pqc_attempt_t *attempt)
{
    time_t      now, not_before, not_after, next;
    ngx_int_t   rc;
    ngx_uint_t  due, proven;
    ngx_str_t   seg;
    u_char      seg_buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];
    const ngx_autocert_mldsa_t  *held, *alg = entry->pqc_alg;

    attempt->next_due = 0;
    attempt->ari_ok = 0;

    if (acf->path.len == 0) {
        return NGX_AUTOCERT_PQC_DUE;    /* store path unset; let order log it */
    }

    seg.data = seg_buf;
    seg.len = ngx_autocert_fs_segment(seg_buf, sizeof(seg_buf), name);
    if (seg.len == 0) {
        ngx_autocert_pqc_unstorable(cycle, name, alg, attempt,
                                    "store segment too long");
        return NGX_AUTOCERT_PQC_NOT_DUE;
    }

    rc = ngx_autocert_pq_snapshot_validity(&acf->path, &seg, &not_before,
                                           &not_after, &held, &proven,
                                           cycle->log);
    if (rc == NGX_DECLINED) {
        ngx_log_debug2(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: %s name \"%V\" due: no usable "
                       "stored snapshot", alg->name, name);
        attempt->notyet_logged = 0;
        return NGX_AUTOCERT_PQC_DUE;
    }
    if (rc == NGX_ABORT) {
        ngx_autocert_pqc_unstorable(cycle, name, alg, attempt,
                                    "unsafe store key or path too long");
        return NGX_AUTOCERT_PQC_NOT_DUE;
    }
    if (rc != NGX_OK) {
        /* Wake the sweep soon: a short lifetime cannot wait for the regular
         * interval, and a persistent error warns at most once a minute. */
        attempt->next_due = ngx_time() + NGX_AUTOCERT_PQC_UNKNOWN_RETRY;
        return NGX_AUTOCERT_PQC_UNKNOWN;
    }

    if (entry->pqc_strict && !proven) {
        ngx_log_debug2(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: %s name \"%V\" due: no proven PQ validation",
                       alg->name, name);
        attempt->notyet_logged = 0;
        return NGX_AUTOCERT_PQC_DUE;
    }

    if (held != alg) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: %s snapshot for \"%V\" is due: %s is "
                      "configured", held->name, name, alg->name);
        attempt->notyet_logged = 0;
        return NGX_AUTOCERT_PQC_DUE;
    }

    now = ngx_time();
    due = ngx_autocert_pq_due(now, not_before, not_after,
                              ngx_autocert_pq_jitter_seed(name->data,
                                                          name->len),
                              &next);

    if (due == NGX_AUTOCERT_PQ_NOT_YET) {
        if (!attempt->notyet_logged) {
            ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                          "autocert: %s snapshot for \"%V\" is not "
                          "valid before %T; renewal waits until %T",
                          alg->name, name, not_before, next);
            attempt->notyet_logged = 1;
        }
        attempt->next_due = next;
        return NGX_AUTOCERT_PQC_NOT_DUE;
    }

    attempt->notyet_logged = 0;

    if (due == NGX_AUTOCERT_PQ_DUE) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: %s snapshot for \"%V\" within renew "
                      "window (notAfter=%T)", alg->name, name, not_after);
        return NGX_AUTOCERT_PQC_DUE;
    }

    /* PQC-11c: a renewal hint for this exact snapshot can only bring the
     * renewal earlier than the local window, never later. A hint for another
     * snapshot is dropped; after an in-worker renewal the successor's first
     * fetch waits RETRY_MIN, so a CA window that always says "now" renews at
     * most once per RETRY_MIN. */
    attempt->ari_local = next;
    if (attempt->ari_nb != not_before || attempt->ari_na != not_after) {
        attempt->ari_next = (attempt->ari_nb != 0 || attempt->ari_na != 0)
                            ? ngx_min(now + NGX_AUTOCERT_ARI_RETRY_MIN, next)
                            : 0;
        attempt->ari_at = 0;
        attempt->ari_nb = not_before;
        attempt->ari_na = not_after;
        ngx_log_debug3(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                       "autocert: %s name \"%V\" renewalInfo not "
                       "before %T", alg->name, name, attempt->ari_next);
    }

    if (attempt->ari_at != 0 && attempt->ari_at < next) {
        if (now < attempt->ari_at) {
            next = attempt->ari_at;

        } else {
            /* Act on the hint only for the leaf it was fetched for. */
            rc = ngx_autocert_ari_same_cert(cycle, acf, &seg, attempt);
            if (rc == NGX_OK) {
                ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                              "autocert: %s snapshot for \"%V\" "
                              "within the CA renewal window (notAfter=%T)",
                              alg->name, name, not_after);
                return NGX_AUTOCERT_PQC_DUE;
            }
            if (rc == NGX_ERROR) {
                attempt->next_due = ngx_min(
                    now + NGX_AUTOCERT_PQC_UNKNOWN_RETRY, next);
                return NGX_AUTOCERT_PQC_UNKNOWN;
            }
            /* Another leaf with the same validity: drop the hint and fetch
             * for this leaf as for a renewed snapshot. */
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: %s renewal hint for \"%V\" %s; "
                          "dropped", alg->name, name,
                          rc == NGX_ABORT
                          ? "cannot be matched, the stored certificate has no "
                            "RFC 9773 CertID"
                          : "was for another certificate");
            attempt->ari_at = 0;
            /* The window was for the other leaf. */
            ngx_autocert_metrics_pq_window(cycle, name, 0, 0, 0, 0, NULL);
            attempt->ari_next = ngx_min(now + NGX_AUTOCERT_ARI_RETRY_MIN,
                                        next);
        }
    }

    attempt->ari_ok = 1;
    attempt->next_due = next;
    ngx_log_debug3(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                   "autocert: %s name \"%V\" not due until %T",
                   alg->name, name, next);
    return NGX_AUTOCERT_PQC_NOT_DUE;
}


static void
ngx_autocert_parked_free(ngx_autocert_parked_t **slot)
{
    ngx_http_autocert_key_free((*slot)->key);
    ngx_free(*slot);
    *slot = NULL;
}


/* Move the key and what identifies the order into a ticket. On NGX_ERROR the
 * order still has its key. An order takes the ticket of its name when it
 * starts, so there is never a second one for the same name. */
static ngx_int_t
ngx_autocert_parked_add(ngx_autocert_order_t *order)
{
    u_char                 *p;
    time_t                  now = ngx_time();
    ngx_str_t              *kid = &order->account->kid;
    ngx_uint_t              i;
    ngx_autocert_parked_t  *t;

    if (order->cert_key == NULL || order->order_url.len == 0
        || order->order_url.len > NGX_AUTOCERT_PARKED_URL_MAX
        || kid->len > NGX_AUTOCERT_PARKED_URL_MAX
        || order->domain.len > NGX_AUTOCERT_PARKED_NAME_MAX
        || (order->parked_at != 0
            && now - order->parked_at >= NGX_AUTOCERT_PARKED_AGAIN))
    {
        return NGX_ERROR;
    }

    for (i = 0; i < NGX_AUTOCERT_PARKED_MAX; i++) {
        if (ngx_autocert_parked[i] == NULL) {
            break;
        }
    }
    if (i == NGX_AUTOCERT_PARKED_MAX) {
        return NGX_ERROR;
    }

    t = ngx_alloc(sizeof(ngx_autocert_parked_t) + order->domain.len + kid->len
                  + order->order_url.len, order->log);
    if (t == NULL) {
        return NGX_ERROR;
    }

    p = (u_char *) (t + 1);
    t->name.len = order->domain.len;
    t->name.data = p;
    p = ngx_cpymem(p, order->domain.data, order->domain.len);
    t->kid.len = kid->len;
    t->kid.data = p;
    p = ngx_cpymem(p, kid->data, kid->len);
    t->url.len = order->order_url.len;
    t->url.data = p;
    ngx_memcpy(p, order->order_url.data, order->order_url.len);

    t->state = order->account->data;
    t->key_type = order->key_type;
    t->parked_at = order->parked_at != 0 ? order->parked_at : now;
    t->retry_after = order->retry_after;
    t->key = order->cert_key;
    order->cert_key = NULL;

    ngx_autocert_parked[i] = t;
    return NGX_OK;
}


/* The ticket an order for this name would continue, or NULL. One that is too
 * old or belongs to another account is dropped here: a caller that skips the
 * rate caps for a ticket must be sure that no new order follows. */
static ngx_autocert_parked_t **
ngx_autocert_parked_find(ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_uint_t key_type)
{
    ngx_str_t              *kid = &state->account->kid;
    ngx_uint_t              i;
    ngx_autocert_parked_t  *t;

    for (i = 0; i < NGX_AUTOCERT_PARKED_MAX; i++) {
        t = ngx_autocert_parked[i];

        if (t == NULL || t->state != state || t->key_type != key_type
            || t->name.len != name->len
            || ngx_memcmp(t->name.data, name->data, name->len) != 0)
        {
            continue;
        }

        if (ngx_time() - t->parked_at < NGX_AUTOCERT_PARKED_AGE
            && t->kid.len == kid->len
            && ngx_memcmp(t->kid.data, kid->data, kid->len) == 0)
        {
            return &ngx_autocert_parked[i];
        }

        ngx_autocert_parked_free(&ngx_autocert_parked[i]);
    }

    return NULL;
}


/* Drop the tickets of at least this age in seconds, or all of them for 0. */
static void
ngx_autocert_parked_drop(time_t age)
{
    ngx_uint_t  i;

    for (i = 0; i < NGX_AUTOCERT_PARKED_MAX; i++) {
        if (ngx_autocert_parked[i] != NULL
            && (age == 0
                || ngx_time() - ngx_autocert_parked[i]->parked_at >= age))
        {
            ngx_autocert_parked_free(&ngx_autocert_parked[i]);
        }
    }
}


/* Ask the shared store for the name of the order in the slot. Returns as
 * ngx_autocert_shared_claim(); without a session the store counts as down. */
static ngx_int_t
ngx_autocert_order_claim(ngx_autocert_order_t *order)
{
    ngx_autocert_shared_job_t  *job = &ngx_autocert_order_job;

    if (ngx_autocert_shared == NULL) {
        return NGX_DECLINED;
    }

    ngx_memzero(job, sizeof(ngx_autocert_shared_job_t));
    job->pool = ngx_autocert_order_pool;
    job->handler = ngx_autocert_shared_claimed;
    job->data = order;

    return ngx_autocert_shared_claim(ngx_autocert_shared, job,
               &order->directory_url,
               ngx_http_autocert_keytype_is_rsa(order->key_type),
               &order->domain);
}


/* Whether each step at the CA that commits to a new certificate may be taken:
 * another host may have the claim by now. */
static ngx_int_t
ngx_autocert_order_may_commit(ngx_autocert_order_t *order)
{
    if (ngx_autocert_order_claimed && ngx_autocert_shared != NULL
        && ngx_autocert_shared_held(ngx_autocert_shared))
    {
        return NGX_OK;
    }

    ngx_log_error(NGX_LOG_WARN, order->log, 0,
                  "autocert: lost the claim of \"%V\" in the shared store, "
                  "not ordering it", &order->domain);
    return NGX_ERROR;
}


static ngx_uint_t
ngx_autocert_own_token(ngx_str_t *token)
{
    ngx_uint_t             i;
    ngx_autocert_order_t  *order, *orders[2];

    orders[0] = ngx_autocert_order;
    orders[1] = ngx_autocert_pqc_paused;

    for (i = 0; i < 2; i++) {
        order = orders[i];
        if (order != NULL && order->challenge_set
            && order->token.len == token->len
            && ngx_memcmp(order->token.data, token->data, token->len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


static void
ngx_autocert_order_share_done(void *data, ngx_int_t rc)
{
    ngx_autocert_order_t         *order = data;
    ngx_autocert_order_answer_t  *answer;

    if (rc == NGX_OK) {
        ngx_autocert_order_answered(order, NGX_OK);
        return;
    }

    if (rc == NGX_BUSY || rc == NGX_DECLINED) {
        /* The store already retired this id. */
        answer = &ngx_autocert_order_answers[order->pqc != 0];
        answer->id = 0;

        if (rc == NGX_BUSY) {
            ngx_log_error(NGX_LOG_INFO, order->log, 0,
                          "autocert: another host is validating \"%V\", "
                          "looking again later", &order->domain);
        } else {
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: the shared store has no room for a "
                          "challenge answer");
            ngx_autocert_answer_full = order;
        }

        ngx_autocert_order_answered(order, NGX_DECLINED);
        ngx_autocert_answer_full = NULL;
        return;
    }

    /* A paused ML-DSA order never owns the running order's claim. */
    ngx_autocert_order_answered(order, order->may_commit != NULL
                                      ? NGX_DECLINED : NGX_DONE);
}


static ngx_int_t
ngx_autocert_order_share(ngx_autocert_order_t *order)
{
    ngx_autocert_shared_answer_t  answer;
    ngx_autocert_order_answer_t  *owner;

    if (ngx_autocert_shared != NULL) {
        answer.name = order->domain;
        answer.keyauth = order->keyauth;
        answer.challenge = order->challenge;
        answer.not_after = 0;

        owner = &ngx_autocert_order_answers[order->pqc != 0];
        if (ngx_autocert_shared_answer_add(ngx_autocert_shared, &answer,
                                           ngx_autocert_order_share_done,
                                           order, &owner->id)
            == NGX_OK)
        {
            owner->order = order;
            return NGX_AGAIN;
        }
    }

    return order->may_commit != NULL ? NGX_DECLINED : NGX_OK;
}


static void
ngx_autocert_order_share_confirmed(void *data, ngx_int_t rc)
{
    ngx_autocert_order_t  *order = data;

    if (rc == NGX_OK) {
        ngx_autocert_order_answered(order, NGX_DONE);
        return;
    }

    ngx_log_error(NGX_LOG_WARN, order->log, 0,
                  "autocert: shared challenge answer for \"%V\" could not be "
                  "confirmed, holding order", &order->domain);
    ngx_autocert_order_answered(order, NGX_DECLINED);
}


static void
ngx_autocert_order_share_ready(ngx_autocert_order_t *order)
{
    ngx_autocert_order_answer_t  *answer = &ngx_autocert_order_answers[0];

    if (answer->order != order
        || ngx_autocert_shared_answer_refresh(ngx_autocert_shared, answer->id,
                                      ngx_autocert_order_share_confirmed, order)
           != NGX_OK)
    {
        ngx_autocert_order_share_confirmed(order, NGX_DECLINED);
    }
}


static void
ngx_autocert_order_unshare(ngx_autocert_order_t *order)
{
    ngx_uint_t                    id;
    ngx_autocert_order_answer_t  *owner;

    owner = &ngx_autocert_order_answers[order->pqc != 0];
    if (owner->order != order) {
        return;
    }

    id = owner->id;
    owner->order = NULL;
    owner->id = 0;

    if (id != 0) {
        ngx_autocert_shared_answer_remove(ngx_autocert_shared, id);
    }
}


static time_t
ngx_autocert_order_refusal_wait(ngx_autocert_order_t *order)
{
    return ngx_autocert_answer_full == order
           ? NGX_AUTOCERT_SHARED_ANSWER_FULL_WAIT : NGX_AUTOCERT_SHARED_WAIT;
}


/* The validity that a shared record of this pair has: not_after is the first
 * end on the path of the leaf. */
static void
ngx_autocert_shared_dates(ngx_autocert_seal_header_t *header,
    ngx_http_autocert_leaf_info_t *info, time_t chain_ends)
{
    header->not_before = info->not_before;
    header->not_after = chain_ends;
    header->leaf_after = info->not_after > chain_ends ? info->not_after : 0;
}


/* The validity of the stored pair, expired or not. All zero without a pair that
 * can be served for this name. */
static void
ngx_autocert_shared_local(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, ngx_autocert_seal_header_t *local)
{
    u_char                         path[NGX_MAX_PATH];
    u_char                         key_path[NGX_MAX_PATH];
    time_t                         not_after;
    ngx_http_autocert_leaf_info_t  info;

    ngx_memzero(local, sizeof(ngx_autocert_seal_header_t));

    if (acf->path.len == 0
        || ngx_autocert_name_paths(cycle, acf, name, key_type, path, key_path)
           != NGX_OK
        || ngx_http_autocert_cert_not_after((char *) path, &not_after, &info,
                                            name, (char *) key_path,
                                            cycle->log)
           != NGX_OK
        || info.key_id != (ngx_http_autocert_keytype_is_rsa(key_type)
                           ? EVP_PKEY_RSA : EVP_PKEY_EC))
    {
        return;
    }

    ngx_autocert_shared_dates(local, &info, not_after);
}


/* Whether to log this kind of trouble now. */
static ngx_uint_t
ngx_autocert_shared_tell(time_t *next)
{
    if (ngx_time() < *next) {
        return 0;
    }

    *next = ngx_time() + NGX_AUTOCERT_SHARED_TELL;
    return 1;
}


/*
 * The claim was refused with `rc`: may this host order all the same? NGX_DONE:
 * yes, without a claim, because at most a quarter of the renewal window of its
 * certificate is left. NGX_DECLINED: look again at *until. A name that another
 * host has claimed always waits. So does one without a certificate, or a store
 * that is down would let every new host order at once.
 */
static ngx_int_t
ngx_autocert_shared_gate(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_order_t *order, ngx_autocert_shared_rc_e rc, ngx_msec_t wait,
    time_t *until)
{
    time_t                      window, seconds;
    ngx_autocert_seal_header_t  local;

    if (rc == NGX_AUTOCERT_SHARED_DOWN
        && ngx_autocert_parked_find(order->account->data, &order->domain,
                                    order->key_type) != NULL)
    {
        /* Poll/download needs no new commitment. A ready reply that asks for
         * another finalize must still pass the claim guard. */
        order->may_commit = ngx_autocert_order_may_commit;
        return NGX_DONE;
    }

    if (rc == NGX_AUTOCERT_SHARED_BUSY) {
        /* The other host may be done before its claim ends: do not wait for
         * all of a long one. */
        wait = ngx_min(wait, NGX_AUTOCERT_SHARED_WAIT * 1000);
        seconds = (time_t) ((wait + 999) / 1000);
        *until = ngx_autocert_shared_later(ngx_max(seconds, 1));

        ngx_log_error(NGX_LOG_INFO, cycle->log, 0,
                      "autocert: another host has the claim of \"%V\", "
                      "looking again at %T", &order->domain, *until);
        return NGX_DECLINED;
    }

    if (rc == NGX_AUTOCERT_SHARED_FOREIGN) {
        *until = ngx_autocert_shared_later(NGX_AUTOCERT_SHARED_FOREIGN_WAIT);

        if (ngx_autocert_shared_tell(&ngx_autocert_shared_told.foreign)) {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "autocert: cannot open the record of \"%V\" in the "
                          "shared store: it was sealed with another key or by "
                          "a later version", &order->domain);
        }

    } else {
        *until = ngx_autocert_shared_later(NGX_AUTOCERT_SHARED_WAIT);
    }

    ngx_autocert_shared_local(cycle, acf, &order->domain, order->key_type,
                              &local);

    if (local.not_after == 0) {
        if (ngx_autocert_shared_tell(&ngx_autocert_shared_told.wait)) {
            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "autocert: \"%V\" has no certificate and is not "
                          "ordered while the shared store cannot be used",
                          &order->domain);
        }
        return NGX_DECLINED;
    }

    /* Only a name that is due gets here, so ngx_autocert_renew_at() has passed
     * and a hold for an early chain end is over. */
    window = ngx_autocert_renew_window(acf->renew_before, local.not_before,
                                       local.not_after);

    if (local.not_after - ngx_time() > window / 4) {
        return NGX_DECLINED;
    }

    if (ngx_autocert_shared_tell(&ngx_autocert_shared_told.order)) {
        ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                      rc == NGX_AUTOCERT_SHARED_FOREIGN
                      ? "autocert: the record in the shared store cannot be "
                        "opened, ordering \"%V\" without a claim"
                      : "autocert: shared store is down, ordering \"%V\" "
                        "without a claim", &order->domain);
    }

    return NGX_DONE;
}


/*
 * Launch the M6a/M6b order flow for one name under a given CA engine, reusing
 * that CA's live account as the ACME session and its directory URL. Returns
 * NGX_OK if the order started (ngx_autocert_order set), NGX_BUSY if its ALPN
 * name already has a live publication, or NGX_ERROR on startup failure. EAB
 * is on the account (set at register), so the order needs none. A name whose
 * last order had to wait for the CA continues that order.
 *
 * With a shared store NGX_OK can also mean that the order waits for its claim,
 * and NGX_DECLINED that the name is held (ALPN answer, claim or certificate
 * publication).
 */
static ngx_int_t
ngx_autocert_start_order_for(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type,
    ngx_uint_t runtime, ngx_uint_t pqc)
{
    ngx_pool_t            *pool;
    ngx_autocert_order_t  *order;
    ngx_int_t              rc;
    time_t                 until;
    ngx_str_t              alpn_name;
    u_char                 reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];

    if (ngx_autocert_order != NULL) {
        return NGX_ERROR;               /* already running */
    }

    if (acf->challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01
        && acf->alpn_zone != NULL)
    {
        alpn_name = ngx_autocert_alpn_name(name, reverse);
        if (ngx_autocert_alpn_busy(acf->alpn_zone, &alpn_name)) {
            return acf->shared != NULL ? NGX_DECLINED : NGX_BUSY;
        }
    }

    pool = ngx_create_pool(NGX_MIN_POOL_SIZE, cycle->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    order = ngx_pcalloc(pool, sizeof(ngx_autocert_order_t));
    if (order == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }

    /* Copy the domain into the order pool. A config name aliases the HTTP
     * main-conf pool (outlives the order), but a runtime host (A3.3) aliases
     * the caller's short-lived drain pool, freed the moment pump_runtime
     * returns — before the order completes. Duplicating here makes
     * order->domain valid for the whole order lifetime regardless of the
     * caller's allocation. */
    order->account = state->account;
    order->log = cycle->log;
    order->directory_url = state->entry->ca_conf.ca;
    order->issuance_certificate = state->entry->ca_conf.issuance_certificate;
    order->domain.len = name->len;
    order->domain.data = ngx_pnalloc(pool, name->len);
    if (order->domain.data == NULL) {
        ngx_destroy_pool(pool);
        return NGX_ERROR;
    }
    ngx_memcpy(order->domain.data, name->data, name->len);
    order->challenge_zone = acf->challenge_zone;
    /*
     * A5 policy: runtime (label-autoconf) names must never use dns-01. ACME
     * validation IS the runtime allowlist (2026-07-10 design decision) — a
     * dns-01 challenge only proves control of DNS, not that the name points
     * here, so it would let anyone with DNS control on any zone mint a cert
     * served by this instance. Config-name orders keep the operator's chosen
     * challenge; runtime orders fall back to http-01 (challenge_zone is
     * always provisioned whenever acf->names is non-empty, independent of the
     * configured challenge mode, so it's always available as the fallback).
     */
    order->challenge =
        ( runtime && acf->challenge == NGX_AUTOCERT_CHALLENGE_DNS_01 )
            ? NGX_AUTOCERT_CHALLENGE_HTTP_01
            : acf->challenge;                   /* M10c/M16: http/alpn/dns */
    order->http01_fallback = acf->http01_fallback;
    order->alpn_zone = acf->alpn_zone;          /* M10b store, used when alpn */
    order->dns_hook_add = acf->dns_hook_add;            /* M16 dns-01 */
    order->dns_hook_remove = acf->dns_hook_remove;
    order->dns_propagation_delay = acf->dns_propagation_delay;
    order->dns_hook_timeout = acf->dns_hook_timeout;
    order->key_type = key_type; /* dual-cert: this variant's leaf key type */
    order->key_default = !pqc && acf->key_type_default;
    order->store = acf->store;
    order->store_path = acf->path;
    order->pqc = pqc;
    order->pqc_alg = pqc ? state->entry->pqc_alg : NULL;
    order->pqc_strict = pqc && state->entry->pqc_strict;
    order->profile = pqc ? state->entry->pqc_profile : acf->profile;
    if (pqc) {
        order->pqc_mtc_ca = state->entry->pqc_mtc_ca;
        order->pqc_mtc_landmarks = state->entry->pqc_mtc_landmarks;
        order->pqc_mtc_subtrees = state->entry->pqc_mtc_subtrees;
    } else {
        ngx_str_null(&order->pqc_mtc_ca);
        ngx_str_null(&order->pqc_mtc_landmarks);
        ngx_str_null(&order->pqc_mtc_subtrees);
    }
    order->handler = pqc ? ngx_autocert_pqc_complete
                         : ngx_autocert_order_issued;
    order->data = cycle;
    order->on_new_order = runtime ? ngx_autocert_rt_order_accounted : NULL;
    /* This order owns the serial slot through the replacement fallback.
     * With only one budget slot available, omit the advisory field up front. */
    order->allow_replaces = !pqc && order->account->renewal_info_url.len != 0
        && (!runtime || ngx_autocert_rt_window_count(ngx_autocert_rt_order_ring,
                   NGX_AUTOCERT_RT_ORDER_MAX, ngx_time(),
                   NGX_AUTOCERT_RT_ORDER_WINDOW)
            < NGX_AUTOCERT_RT_ORDER_MAX - 1);
    order->on_pause = pqc ? ngx_autocert_pqc_pause : NULL;
    order->on_resume = pqc ? ngx_autocert_pqc_resume : NULL;
    order->on_candidate = pqc ? ngx_autocert_pqc_candidate : NULL;
    order->on_store = pqc ? NULL : ngx_autocert_order_storable;
    if (acf->shared != NULL) {
        order->on_publish = ngx_autocert_order_share;
        order->on_unpublish = ngx_autocert_order_unshare;
    }

    ngx_autocert_order = order;
    ngx_autocert_order_pool = pool;
    ngx_autocert_sched_runtime =
        runtime; /* A3.3: which ledger completion writes */

    rc = NGX_DONE;

    if (!pqc && acf->shared != NULL) {
        rc = ngx_autocert_order_claim(order);
        if (rc == NGX_OK) {
            return NGX_OK;          /* ngx_autocert_shared_claimed goes on */
        }

        if (rc == NGX_BUSY) {
            rc = NGX_DECLINED;

        } else if (rc == NGX_DECLINED) {
            rc = ngx_autocert_shared_gate(cycle, acf, order,
                                          NGX_AUTOCERT_SHARED_DOWN, 0, &until);
        }
    }

    if (rc == NGX_DONE) {
        rc = ngx_autocert_order_launch(order);
    }

    if (rc != NGX_OK) {
        ngx_destroy_pool(pool);
        ngx_autocert_order = NULL;
        ngx_autocert_order_pool = NULL;
    }

    return rc;
}


/* Start the order in the slot, or go on with the one its name has waiting. It
 * may have ended when this returns NGX_OK. On NGX_ERROR it is still there. */
static ngx_int_t
ngx_autocert_order_launch(ngx_autocert_order_t *order)
{
    ngx_int_t                rc;
    ngx_log_t               *log = order->log;
    ngx_uint_t               runtime = ngx_autocert_sched_runtime;
    ngx_autocert_parked_t   *parked, **slot;

    slot = order->pqc ? NULL
                      : ngx_autocert_parked_find(order->account->data,
                                                 &order->domain,
                                                 order->key_type);

    ngx_log_error(NGX_LOG_NOTICE, log, 0,
                  "autocert: %s ACME order for \"%V\"%s%s%s",
                  slot != NULL ? "continuing" : "starting", &order->domain,
                  runtime || order->pqc ? " (" : "",
                  runtime ? "runtime" : order->pqc ? order->pqc_alg->name : "",
                  runtime || order->pqc ? ")" : "");

    if (slot != NULL) {
        /* The CA has its CSR already. Keep the guard for any fresh finalize
         * requested by a later ready response. */

        /* Out of the table first: the order may end within this call. */
        parked = *slot;
        *slot = NULL;
        rc = ngx_autocert_order_resume(order, &parked->url, parked->key,
                                       parked->parked_at);
        ngx_free(parked);

    } else {
        rc = ngx_autocert_order_start(order);
    }

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: could not start ACME order for \"%V\"",
                      &order->domain);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* A PQ order has already created its durable CA resource, but is idle on a
 * local timer. Move it out of the one-active-order slot and re-scan classical
 * names from the beginning. Its PQ cursor and pool remain owned here. */
static void
ngx_autocert_pqc_pause(ngx_autocert_order_t *order)
{
    ngx_cycle_t  *cycle = order->data;

    if (ngx_autocert_order != order || ngx_autocert_pqc_paused != NULL) {
        return;
    }

    ngx_autocert_pqc_paused = order;
    ngx_autocert_pqc_paused_pool = ngx_autocert_order_pool;
    ngx_autocert_order = NULL;
    ngx_autocert_order_pool = NULL;

    ngx_autocert_sched_rescan();
    ngx_autocert_sched_pump(cycle);
}


static ngx_int_t
ngx_autocert_pqc_resume(ngx_autocert_order_t *order)
{
    ngx_autocert_ca_state_t  *state;

    if (ngx_autocert_order == order) {
        return NGX_OK;
    }
    if (ngx_autocert_order != NULL || ngx_autocert_ari_pool != NULL) {
        return NGX_AGAIN;
    }
    if (ngx_autocert_pqc_paused != order
        || ngx_autocert_pqc_paused_pool == NULL)
    {
        return NGX_ERROR;
    }

    state = order->account->data;
    if (state->pqc_retry_after > ngx_time()) {
        if (state->pqc_retry_after > order->retry_after) {
            order->retry_after = state->pqc_retry_after;
        }
        return NGX_AGAIN;
    }

    ngx_autocert_order = order;
    ngx_autocert_order_pool = ngx_autocert_pqc_paused_pool;
    ngx_autocert_pqc_paused = NULL;
    ngx_autocert_pqc_paused_pool = NULL;
    return NGX_OK;
}


/* PQC-11c: may this name's renewal hint be fetched at all (time aside)? */
static ngx_uint_t
ngx_autocert_ari_enabled(ngx_autocert_ca_state_t *state,
    ngx_autocert_pqc_attempt_t *attempt)
{
    return attempt->ari_ok && state->account != NULL
           && state->account->renewal_info_url.len != 0;
}


/* The next fetch is never later than the local renewal time. */
static time_t
ngx_autocert_ari_next_at(ngx_autocert_pqc_attempt_t *attempt, time_t at)
{
    return attempt->ari_local > 0 && attempt->ari_local < at
           ? attempt->ari_local : at;
}


static void
ngx_autocert_ari_done(ngx_autocert_acme_request_t *req, ngx_int_t rc)
{
    ngx_autocert_ari_ctx_t      *ctx = req->data;
    ngx_autocert_pqc_attempt_t  *attempt = ctx->pq;
    ngx_cycle_t                 *cycle = ctx->cycle;
    ngx_uint_t                   status;
    const char                  *reason;
    time_t                       now, retry, start = 0, end = 0;

    now = ngx_time();
    status = rc == NGX_OK ? req->status : 0;
    retry = ngx_autocert_ari_retry(rc == NGX_OK
                                   ? ngx_autocert_acme_header(req,
                                                              "Retry-After")
                                   : NULL, now);

    if (rc != NGX_OK) {
        reason = "transport error";
    } else if (status != 200) {
        reason = "unexpected status";
    } else {
        reason = ngx_autocert_ari_window(req->pool, req->body_out.data,
                                         req->body_out.len, ctx->not_before,
                                         ctx->not_after, &start, &end);
    }

    /* RFC 9773 4.3.3: apart from 429 and 5xx, an unusable answer is a
     * long-term error, whatever its Retry-After says. */
    if (reason != NULL && status != 429 && status < 500) {
        retry = NGX_AUTOCERT_ARI_RETRY_DEFAULT;
    }

    if (ctx->classic != NULL) {
        ctx->classic->valid = (reason == NULL);
        ctx->classic->start = reason == NULL ? start : 0;
        ctx->classic->end = reason == NULL ? end : 0;
        ctx->classic->next = now + retry;
        if (reason == NULL) {
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: renewal hint for \"%V\": window %T..%T, "
                          "next check %T", &ctx->name, start, end,
                          ctx->classic->next);
        }

    } else {
        /* Any outcome but an accepted window falls back to the local window. */
        attempt->ari_at = 0;
        attempt->ari_next = ngx_autocert_ari_next_at(attempt, now + retry);

        ngx_autocert_metrics_pq_window(cycle, &ctx->name,
                                       reason == NULL ? start : 0,
                                       reason == NULL ? end : 0,
                                       ctx->not_before, ctx->not_after,
                                       &ctx->certid);

        if (reason == NULL) {
            /* The hint is for the leaf named in the request, not for whatever
             * shares its validity later: pqc_due checks the CertID before use.
             */
            ngx_memcpy(attempt->ari_id, ctx->certid.data, ctx->certid.len);
            attempt->ari_id_len = ctx->certid.len;
            attempt->ari_at = ngx_autocert_ari_pick(start, end, ctx->not_after,
                                  ngx_autocert_pq_jitter_seed(ctx->name.data,
                                                              ctx->name.len));
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: %s renewal hint for \"%V\": window "
                          "%T..%T, renew by %T; next check %T",
                          ctx->state->entry->pqc_alg->name, &ctx->name,
                          start, end, ngx_min(attempt->ari_at,
                                              attempt->ari_local),
                          attempt->ari_next);
        }
    }

    if (rc != NGX_OK || status == 429 || status >= 500) {
        ctx->state->ari_hold = now + retry;
    }

    if (reason != NULL) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: no usable renewal hint for \"%V\" "
                      "(status %ui, %s); local renewal window, next check %T",
                      &ctx->name, status, reason,
                      ctx->classic != NULL ? ctx->classic->next
                                           : attempt->ari_next);
    }

    ngx_autocert_ari_pool = NULL;
    ngx_destroy_pool(req->pool);
    ngx_autocert_pqc_recheck = 1;

    if (!ngx_autocert_ari_starting) {
        /* Revisit classical names passed by the cursor only when a deadline
         * has elapsed during the GET. Otherwise continue at the saved slot. */
        if (ngx_time() >= ngx_autocert_sched_classic_at) {
            ngx_autocert_sched_rescan();
        }
        ngx_autocert_sched_pump(cycle);
    }
}


/* An account registration or rollover is in flight for some CA. */
static ngx_uint_t
ngx_autocert_bootstrap_inflight(void)
{
    ngx_uint_t  i;

    for (i = 0; i < ngx_autocert_ca_states_n; i++) {
        if (ngx_autocert_ca_states[i].account != NULL
            && !ngx_autocert_ca_states[i].account_live)
        {
            return 1;
        }
    }

    return 0;
}


/* Both renewal paths use one origin-pinned, serialized GET. The pool owns
 * the URL, the context and the copied name (runtime scan storage can end). */
static ngx_int_t
ngx_autocert_ari_request(ngx_cycle_t *cycle, ngx_autocert_ca_state_t *state,
    ngx_pool_t *pool, ngx_str_t *name, ngx_str_t *certid, time_t nb, time_t na,
    ngx_autocert_pqc_attempt_t *pq, ngx_autocert_ari_classic_t *classic)
{
    u_char                       *p;
    ngx_str_t                    *base;
    ngx_int_t                     rc;
    ngx_autocert_ari_ctx_t        *ctx;
    ngx_autocert_acme_request_t   *req;

    base = &state->account->renewal_info_url;
    ctx = ngx_pcalloc(pool, sizeof(ngx_autocert_ari_ctx_t));
    req = ngx_pcalloc(pool, sizeof(ngx_autocert_acme_request_t));
    p = ngx_pnalloc(pool, base->len + 1 + certid->len);
    if (ctx == NULL || req == NULL || p == NULL) {
        ngx_destroy_pool(pool);
        return NGX_OK;
    }

    /* RFC 9773 4.1: renewalInfo "/" CertID; a directory URL that already
     * ends in "/" must not produce "//". */
    req->url.data = p;
    p = ngx_cpymem(p, base->data, base->len);
    if (base->len == 0 || base->data[base->len - 1] != '/') {
        *p++ = '/';
    }
    p = ngx_cpymem(p, certid->data, certid->len);
    req->url.len = p - req->url.data;

    ctx->name.len = name->len;
    ctx->name.data = ngx_pstrdup(pool, name);
    if (ctx->name.data == NULL) {
        ngx_destroy_pool(pool);
        return NGX_OK;
    }

    ctx->cycle = cycle;
    ctx->state = state;
    ctx->pq = pq;
    ctx->classic = classic;
    ctx->certid.len = certid->len;
    ctx->certid.data = p - certid->len;
    ctx->not_before = nb;
    ctx->not_after = na;

    req->client = &state->client;
    req->pool = pool;
    req->log = cycle->log;
    ngx_str_set(&req->method, "GET");
    req->handler = ngx_autocert_ari_done;
    req->data = ctx;

    ngx_autocert_ari_pool = pool;
    ngx_autocert_ari_starting = 1;
    rc = ngx_autocert_acme_request(req);
    ngx_autocert_ari_starting = 0;

    if (rc != NGX_OK) {
        /* The transport never called the handler: apply its CA-wide hold
         * for a transport error here, so the rest of the sweep skips ARI. */
        state->ari_hold = ngx_time() + NGX_AUTOCERT_ARI_RETRY_DEFAULT;
        ngx_autocert_ari_pool = NULL;
        ngx_destroy_pool(pool);
        return NGX_OK;
    }

    return ngx_autocert_ari_pool != NULL ? NGX_AGAIN : NGX_DONE;
}


/*
 * Start the renewalInfo GET for a name whose stored snapshot is valid and not
 * due. NGX_AGAIN: in flight (the completion pumps); NGX_DONE: completed
 * inline, re-evaluate the name; NGX_OK: nothing in flight. Every path leaves
 * attempt->ari_next ahead of now, so a re-evaluation cannot loop.
 */
static ngx_int_t
ngx_autocert_ari_fetch(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name,
    ngx_autocert_pqc_attempt_t *attempt)
{
    time_t                        now, nb, na;
    ngx_int_t                     rc;
    ngx_str_t                     seg, certid;
    ngx_pool_t                   *pool;
    u_char                        seg_buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];

    now = ngx_time();

    attempt->ari_next = ngx_autocert_ari_next_at(attempt,
                                       now + NGX_AUTOCERT_ARI_RETRY_DEFAULT);

    seg.data = seg_buf;
    seg.len = ngx_autocert_fs_segment(seg_buf, sizeof(seg_buf), name);
    if (seg.len == 0) {
        return NGX_OK;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cycle->log);
    if (pool == NULL) {
        return NGX_OK;
    }

    rc = ngx_autocert_pq_snapshot_certid(&acf->path, &seg, pool, &certid,
                                         &nb, &na, cycle->log);
    if (rc != NGX_OK || nb != attempt->ari_nb || na != attempt->ari_na) {
        if (rc == NGX_ERROR) {
            /* Transient: try again soon. */
            attempt->ari_next = ngx_autocert_ari_next_at(attempt,
                                           now + NGX_AUTOCERT_ARI_RETRY_MIN);

        } else if (rc == NGX_DECLINED) {
            /* No CertID: the local window applies. Look again after the
             * default interval, since another leaf with the same validity
             * can take this snapshot's place. */
            ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                          "autocert: %s snapshot for \"%V\" has no "
                          "RFC 9773 CertID; local renewal window",
                          state->entry->pqc_alg->name, name);
        }
        ngx_destroy_pool(pool);
        return NGX_OK;
    }

    return ngx_autocert_ari_request(cycle, state, pool, name, &certid, nb, na,
                                    attempt, NULL);
}


static ngx_autocert_ari_classic_t *
ngx_autocert_runtime_ari_slot(ngx_cycle_t *cycle, ngx_uint_t key_type,
    const ngx_autocert_ari_leaf_t *leaf, time_t now)
{
    ngx_autocert_rt_ari_t  *bucket, *free_slot = NULL;
    ngx_uint_t             i;

    if (ngx_autocert_rt_ari == NULL) {
        ngx_autocert_rt_ari = ngx_pcalloc(cycle->pool,
                  NGX_AUTOCERT_RT_ARI_BUCKETS * NGX_AUTOCERT_RT_ARI_WAYS
                  * sizeof(ngx_autocert_rt_ari_t));
        if (ngx_autocert_rt_ari == NULL) {
            return NULL;
        }
    }

    i = ngx_crc32_short((u_char *) leaf->id, leaf->len)
        % NGX_AUTOCERT_RT_ARI_BUCKETS;
    bucket = &ngx_autocert_rt_ari[i * NGX_AUTOCERT_RT_ARI_WAYS];
    for (i = 0; i < NGX_AUTOCERT_RT_ARI_WAYS; i++) {
        if (bucket[i].key_type == key_type
            && ngx_autocert_ari_same_leaf(&bucket[i].hint.leaf, leaf))
        {
            return &bucket[i].hint;
        }

        if (free_slot == NULL
            && (bucket[i].hint.leaf.len == 0
                || bucket[i].hint.leaf.not_after <= now
                || (!bucket[i].hint.valid && bucket[i].hint.next <= now)))
        {
            free_slot = &bucket[i];
        }
    }

    if (free_slot == NULL) {
        return NULL;
    }

    free_slot->key_type = key_type;
    free_slot->hint.leaf.len = 0;
    return &free_slot->hint;
}


/* 1 due, 0 local/hinted deadline still ahead, NGX_AGAIN while the GET runs. */
static ngx_int_t
ngx_autocert_classic_check(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type,
    ngx_autocert_ari_classic_t *hint, ngx_uint_t runtime, time_t *next_at)
{
    ngx_autocert_ari_leaf_t  leaf;
    ngx_pool_t             *pool;
    ngx_str_t               id;
    ngx_int_t               rc;
    time_t                  now, due, check;

    if ((hint == NULL && !runtime) || state->account->renewal_info_url.len == 0)
    {
        return ngx_autocert_name_due(cycle, acf, name, key_type, next_at);
    }

    rc = ngx_autocert_name_check(cycle, acf, name, key_type, NULL, NULL, NULL,
                                 NULL, next_at, &leaf);
    if (rc != 0 || leaf.len == 0) {
        return rc;
    }

    now = ngx_time();
    if (runtime) {
        hint = ngx_autocert_runtime_ari_slot(cycle, key_type, &leaf, now);
        if (hint == NULL) {
            return 0;
        }
    }

    if (!ngx_autocert_ari_same_leaf(&hint->leaf, &leaf)) {
        hint->valid = 0;
        hint->start = 0;
        hint->end = 0;
        hint->next = 0;
        hint->leaf.not_before = leaf.not_before;
        hint->leaf.not_after = leaf.not_after;
        hint->leaf.len = leaf.len;
        ngx_memcpy(hint->leaf.id, leaf.id, leaf.len);
    }

    due = ngx_autocert_ari_classic_at(hint, &leaf, *next_at,
                     ngx_autocert_pq_jitter_seed(name->data, name->len));
    if (due <= now) {
        return 1;
    }

    check = ngx_max(hint->next, state->ari_hold);
    if (check <= now && ngx_autocert_order == NULL
        && ngx_autocert_ari_pool == NULL)
    {
        hint->next = now + NGX_AUTOCERT_ARI_RETRY_DEFAULT;
        pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cycle->log);
        if (pool != NULL) {
            id.data = leaf.id;
            id.len = leaf.len;
            if (ngx_autocert_ari_request(cycle, state, pool, name, &id,
                                        leaf.not_before, leaf.not_after,
                                        NULL, hint) == NGX_AGAIN)
            {
                return NGX_AGAIN;
            }
        }

        due = ngx_autocert_ari_classic_at(hint, &leaf, *next_at,
                     ngx_autocert_pq_jitter_seed(name->data, name->len));
        if (due <= now) {
            return 1;
        }
        check = ngx_max(hint->next, state->ari_hold);
    }

    if (due < *next_at && (ngx_autocert_sched_classic_ari_hint == 0
                          || due < ngx_autocert_sched_classic_ari_hint))
    {
        ngx_autocert_sched_classic_ari_hint = due;
    }
    *next_at = due;
    check = ngx_min(ngx_max(check, now), due);
    if (ngx_autocert_sched_classic_ari_wake == 0
        || check < ngx_autocert_sched_classic_ari_wake)
    {
        ngx_autocert_sched_classic_ari_wake = check;
    }

    return 0;
}


/* PQC-11c: the first name of the CA, other than `skip`, that is eligible and
 * due for an order now, else the name count. A name judged not due keeps its
 * due time in next_due, so only one past it is read again: O(names) integer
 * compares per freed slot, a store read only for a name never judged or one
 * whose time has come. */
static ngx_uint_t
ngx_autocert_pqc_first_due(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_uint_t skip, time_t now)
{
    ngx_uint_t                   j, n = state->entry->names->nelts;
    ngx_str_t                   *names = state->entry->names->elts;
    ngx_autocert_pqc_attempt_t  *attempt;

    for (j = 0; j < n; j++) {
        attempt = &state->pqc[j];
        if (j == skip || attempt->backoff.next_eligible > now
            || attempt->next_due > now)
        {
            continue;
        }
        if (ngx_autocert_pqc_due(cycle, acf, &names[j], state->entry, attempt)
            == NGX_AUTOCERT_PQC_DUE)
        {
            return j;
        }
    }

    return n;
}


/* Low-priority, worker-local orders for explicit names only. Still only one
 * order or renewalInfo GET runs at a time in the whole worker. Completion
 * never uses the classical cursor or the shared runtime requests ledger. */
static void
ngx_autocert_sched_pump_pqc(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf)
{
    ngx_autocert_ca_state_t     *state;
    ngx_autocert_pqc_attempt_t  *attempt;
    ngx_str_t                   *names;
    ngx_uint_t                   i, j, n, verdict;
    ngx_int_t                    rc;
    time_t                       until, now = ngx_time();

    if (ngx_autocert_pqc_paused != NULL) {
        return;
    }

again:

    for ( ; ngx_autocert_pqc_ca < ngx_autocert_ca_states_n;
         ngx_autocert_pqc_ca++, ngx_autocert_pqc_index = 0,
         ngx_autocert_pqc_revisit = 0)
    {
        state = &ngx_autocert_ca_states[ngx_autocert_pqc_ca];
        if (!ngx_autocert_pqc_has_names(state)
            || state->pqc_retry_after > now)
        {
            continue;
        }

        n = state->entry->names->nelts;
        names = state->entry->names->elts;
        if (state->pqc == NULL) {
            if (n > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_autocert_pqc_attempt_t)) {
                continue;
            }
            state->pqc = ngx_pcalloc(cycle->pool,
                                     n * sizeof(ngx_autocert_pqc_attempt_t));
            if (state->pqc == NULL) {
                continue;
            }
        }

        while (ngx_autocert_pqc_index < n || ngx_autocert_pqc_revisit != 0) {
            if (ngx_autocert_pqc_index >= n) {
                /* End of the CA: return to the names a due order jumped
                 * over, so their optional GETs are not left to the next
                 * sweep. */
                ngx_autocert_pqc_index = ngx_autocert_pqc_revisit - 1;
                ngx_autocert_pqc_revisit = 0;
            }
            i = ngx_autocert_pqc_index++;
            attempt = &state->pqc[i];
            if (attempt->backoff.next_eligible > now) {
                ngx_log_debug3(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                               "autocert: %s name \"%V\" held by "
                               "backoff until %T",
                               state->entry->pqc_alg->name, &names[i],
                               attempt->backoff.next_eligible);
                continue;
            }
            verdict = ngx_autocert_pqc_due(cycle, acf, &names[i], state->entry,
                                           attempt);
            if (verdict != NGX_AUTOCERT_PQC_DUE) {
                /* A fresh snapshot ends the failure run: the next renewal
                 * starts at the first backoff step. UNKNOWN proves nothing. */
                if (verdict == NGX_AUTOCERT_PQC_NOT_DUE
                    && attempt->backoff.fails != 0)
                {
                    ngx_autocert_backoff_update(&attempt->backoff, i, 1);
                }

                /* PQC-11c: ask the CA for a renewal hint, one GET at a
                 * time, outside any CA hold; re-check the name after it. */
                if (ngx_autocert_ari_enabled(state, attempt)
                    && attempt->ari_next <= now && state->ari_hold <= now)
                {
                    /* Any name of the CA may be due: one the cursor passed
                     * became due during an earlier GET, one ahead of it
                     * reached its time while the slot was busy. A due order
                     * goes before any further optional GET. Move the cursor
                     * to it (the order's completion reads the name from the
                     * cursor), and after a jump forward come back to this
                     * name once the CA is done. A name that fails its start
                     * is held by its backoff, so this cannot loop. */
                    j = ngx_autocert_pqc_first_due(cycle, acf, state, i, now);
                    if (j < n) {
                        if (j > i && ngx_autocert_pqc_revisit == 0) {
                            ngx_autocert_pqc_revisit = i + 1;
                        }
                        ngx_autocert_pqc_index = j;
                        continue;
                    }

                    switch (ngx_autocert_ari_fetch(cycle, acf, state,
                                                   &names[i], attempt))
                    {
                    case NGX_AGAIN:
                        ngx_autocert_pqc_index = i;
                        return;
                    case NGX_DONE:
                        ngx_autocert_pqc_index = i;
                        break;
                    default:
                        break;
                    }
                }
                continue;
            }

            /* After a restart only the store still knows this hold. */
            until = ngx_autocert_refused_until(cycle, acf, &names[i], 0,
                                               state->entry->pqc_alg);
            if (until != 0) {
                attempt->backoff.next_eligible = until;
                continue;
            }

            rc = ngx_autocert_start_order_for(cycle, acf, state, &names[i],
                                              0, 0, 1);
            if (rc == NGX_OK) {
                return;
            }
            if (rc == NGX_DECLINED) {
                attempt->backoff.next_eligible =
                    ngx_time() + NGX_AUTOCERT_SHARED_WAIT;
                continue;
            }

            if (rc != NGX_BUSY) {
                ngx_autocert_metrics_pq_order_done(cycle, &names[i], rc);
            }
            ngx_autocert_backoff_update(&attempt->backoff, i, 0);
        }
    }

    /* A name passed before the last GET ended may be due by now. Each hit is
     * ordered, held by its backoff or found not due, so this ends. */
    if (ngx_autocert_pqc_recheck) {
        for (i = 0; i < ngx_autocert_ca_states_n; i++) {
            state = &ngx_autocert_ca_states[i];
            if (!ngx_autocert_pqc_has_names(state) || state->pqc == NULL
                || state->pqc_retry_after > now)
            {
                continue;
            }

            n = state->entry->names->nelts;
            j = ngx_autocert_pqc_first_due(cycle, acf, state, n, now);
            if (j < n) {
                ngx_autocert_pqc_ca = i;
                ngx_autocert_pqc_index = j;
                ngx_autocert_pqc_revisit = 0;
                goto again;
            }
        }
        ngx_autocert_pqc_recheck = 0;
    }
}

/*
 * A3.3: is `host` already a configured autocert name (under any CA)? Runtime
 * requests for names the operator already manages must NOT trigger a second
 * ACME order — the config sweep covers them. Case-insensitive: config names are
 * stored as written; drained runtime hosts are lowercased by the shm
 * normalizer.
 *
 * A3.4 MINOR (a): also matches a config WILDCARD covering the host, and — when
 * `covering` is non-NULL — outputs the matched CONFIG name (which may be the
 * wildcard "*.example.com", not the concrete host). The freshness check must
 * run against the config name so a wildcard's on-disk store key
 * ("_wildcard_.example.com") is found, not the concrete host's.
 */
static ngx_uint_t
ngx_autocert_name_is_config(ngx_str_t *host, ngx_str_t **covering)
{
    ngx_uint_t                c, i;
    ngx_autocert_ca_state_t  *state;
    ngx_str_t                *names;

    if (covering != NULL) {
        *covering = NULL;
    }

    for (c = 0; c < ngx_autocert_ca_states_n; c++) {
        state = &ngx_autocert_ca_states[c];
        if (state->entry->names == NULL) {
            continue;
        }
        names = state->entry->names->elts;
        for (i = 0; i < state->entry->names->nelts; i++) {
            /*
             * Exact match, or (A3.3 MINOR a) a config wildcard "*.example.com"
             * covering a runtime host one label deeper.
             * ngx_autocert_name_covers handles both and is unit-tested
             * (ngx_autocert_ratecap.h).
             */
            if (ngx_autocert_name_covers(names[i].data, names[i].len,
                                         host->data, host->len))
            {
                if (covering != NULL) {
                    *covering = &names[i];
                }
                return 1;
            }
        }
    }
    return 0;
}


/* A3.4: is the GLOBAL runtime new-order window at cap? */
static ngx_uint_t
ngx_autocert_rt_order_at_cap(time_t now)
{
    return ngx_autocert_rt_window_count(ngx_autocert_rt_order_ring,
               NGX_AUTOCERT_RT_ORDER_MAX, now, NGX_AUTOCERT_RT_ORDER_WINDOW)
           >= NGX_AUTOCERT_RT_ORDER_MAX;
}


/* A3.4: record one runtime new-order launch in the global window. */
static void
ngx_autocert_rt_order_record(time_t now)
{
    ngx_autocert_rt_ring_push(ngx_autocert_rt_order_ring,
        NGX_AUTOCERT_RT_ORDER_MAX, &ngx_autocert_rt_order_head, now);
}

/*
 * A3.4: count a runtime newOrder when accepted for sending. A replacement
 * fallback is a second newOrder and spends a second budget slot.
 */
static void
ngx_autocert_rt_order_accounted(ngx_autocert_order_t *order)
{
    ngx_autocert_rt_order_record(ngx_time());
    ngx_log_debug1(NGX_LOG_DEBUG_CORE, order->log, 0,
                   "autocert: counted runtime new-order for \"%V\"",
                   &order->domain);
}


/*
 * A3.4: find the per-host fail entry for `host`, or NULL. Match is on the exact
 * NUL-free bytes (drained hosts are already lowercased by the shm normalizer).
 */
static ngx_autocert_rt_fail_t *
ngx_autocert_rt_fail_find(ngx_str_t *host)
{
    ngx_uint_t               i;
    ngx_autocert_rt_fail_t  *e;

    if (host->len == 0 || host->len >= sizeof(e->host)) {
        return NULL;
    }
    for (i = 0; i < NGX_AUTOCERT_RT_FAIL_HOSTS; i++) {
        e = &ngx_autocert_rt_fail[i];
        if (e->len == host->len
            && ngx_memcmp(e->host, host->data, host->len) == 0)
        {
            return e;
        }
    }
    return NULL;
}


/* A3.4: is this host's runtime-FAILURE window at cap? Unknown host => not. */
static ngx_uint_t
ngx_autocert_rt_fail_at_cap(ngx_str_t *host, time_t now)
{
    ngx_autocert_rt_fail_t  *e;

    e = ngx_autocert_rt_fail_find(host);
    if (e == NULL) {
        return 0;
    }
    return ngx_autocert_rt_window_count(e->ring, NGX_AUTOCERT_RT_FAIL_MAX,
               now, NGX_AUTOCERT_RT_FAIL_WINDOW) >= NGX_AUTOCERT_RT_FAIL_MAX;
}

/*
 * A3.4: record one runtime FAILURE for `host`. Reuse its entry if present, else
 * claim a slot: a free one, else one whose failure window has fully EXPIRED
 * (window_count == 0). A slot that still holds in-window failures is NEVER
 * evicted — otherwise a host at its cap could be dropped and immediately fail
 * anew inside the same window, bypassing the cap (Codex A3.4 MAJOR). If every
 * slot holds active (in-window) failures, we simply don't track this host: that
 * requires >= NGX_AUTOCERT_RT_FAIL_HOSTS distinct hosts each failing within the
 * window — a flood already bounded by the GLOBAL new-order cap (each failure
 * was preceded by a counted order). Silently no-ops on an over-long host (can't
 * happen for a valid drained name — the normalizer caps at 253).
 */
static void
ngx_autocert_rt_fail_record(ngx_str_t *host, time_t now)
{
    ngx_uint_t               i;
    ngx_autocert_rt_fail_t  *e, *slot;

    if (host->len == 0 || host->len >= sizeof(e->host)) {
        return;
    }

    e = ngx_autocert_rt_fail_find(host);
    if (e == NULL) {
        slot = NULL;
        for (i = 0; i < NGX_AUTOCERT_RT_FAIL_HOSTS; i++) {
            e = &ngx_autocert_rt_fail[i];
            if (e->len == 0) {
                slot = e;                   /* free slot: take it */
                break;
            }
            if (slot == NULL
                && ngx_autocert_rt_window_count(e->ring,
                       NGX_AUTOCERT_RT_FAIL_MAX, now,
                       NGX_AUTOCERT_RT_FAIL_WINDOW) == 0)
            {
                slot = e;                   /* reusable: fully aged out */
            }
        }
        if (slot == NULL) {
            return; /* table full of active hosts; skip */
        }
        e = slot;
        ngx_memcpy(e->host, host->data, host->len);
        e->len = host->len;
        ngx_memzero(e->ring, sizeof(e->ring));
        e->head = 0;
    }

    ngx_autocert_rt_ring_push(e->ring, NGX_AUTOCERT_RT_FAIL_MAX, &e->head, now);
}


static ngx_int_t
ngx_autocert_runtime_reuse(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *host, ngx_uint_t key_type)
{
    ngx_pool_t             *pool;
    ngx_autocert_ca_entry_t *ca;
    ngx_int_t               due;
    ngx_int_t               read_result;
    ngx_uint_t              available;

    /* A request with availability already published is a renewal or retry.
     * Leave it on the existing order path. Only an unserved request can
     * recover a retained, usable pair outside the configured renewal window.
     * Not due alone is insufficient: a read error can also return not due. */
    if (ngx_autocert_requests_available(acf->requests_zone, host)) {
        return NGX_DECLINED;
    }
    if (acf->ca_list == NULL || acf->ca_list->nelts == 0) {
        return NGX_DECLINED;
    }
    ca = acf->ca_list->elts;

    pool = ngx_create_pool(4096, cycle->log);
    if (pool == NULL) {
        return NGX_AGAIN;
    }
    due = ngx_autocert_name_check(cycle, acf, host, key_type, &available,
                                 pool, &ca[0].ca_conf.issuance_certificate,
                                 &read_result, NULL, NULL);
    ngx_destroy_pool(pool);

    if (read_result == NGX_ERROR) {
        return NGX_AGAIN;
    }

    if (due || !available) {
        return NGX_DECLINED;
    }

    if (ngx_autocert_requests_set_state(acf->requests_zone, host,
                                       NGX_AUTOCERT_REQ_ISSUED, 0)
        != NGX_OK)
    {
        return NGX_DECLINED;
    }

    ngx_autocert_runtime_marker_write(cycle, acf, host);
    return NGX_OK;
}


/*
 * A3.3: claim eligible runtime certificate requests one at a time. The config
 * sweep owns config-covered names. For other names, a retained fresh pair
 * can satisfy an unserved request without starting an order.
 *
 * Only ca_list[0] issues runtime names (no per-name CA selection at runtime).
 * Leave requests untouched until its account is live. At most one order
 * launches per call. order_complete records ISSUED/FAILED and re-enters the
 * sched pump to service the rest.
 */
static void
ngx_autocert_sched_pump_runtime(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_uint_t maintenance)
{
    ngx_pool_t               *pool;
    ngx_array_t              *hosts;
    ngx_str_t                *h;
    ngx_autocert_ca_state_t  *state;
    ngx_int_t                 n, start_rc;
    ngx_uint_t                key_type, parked;
    ngx_autocert_parked_t   **slot;

    if (acf->requests_zone == NULL || ngx_autocert_ca_states_n == 0) {
        return;                         /* no runtime surface / no CA engines */
    }

    /* ca_list[0] is the runtime issuer. If its account is not live, leave every
     * REQUESTED node untouched (drain not run) and try again next tick. */
    state = &ngx_autocert_ca_states[0];
    if (!state->account_live || state->account == NULL) {
        return;
    }

    /* runtime cert key type: the first configured variant (dual-cert runtime
     * issuance is a later refinement — A3 issues one key type per runtime
     * name). */
    key_type = (acf->cert_key_types != NULL && acf->cert_key_types->nelts > 0)
             ? ((ngx_uint_t *) acf->cert_key_types->elts)[0]
             : NGX_HTTP_AUTOCERT_KEY_P256;

    /* Short-lived pool for the drained host copies (freed before we return). */
    pool = ngx_create_pool(NGX_MIN_POOL_SIZE, cycle->log);
    if (pool == NULL) {
        return;
    }

    /*
     * Idle-TTL GC: evict registry nodes whose last_seen is older than
     * autocert_runtime_ttl (0 = off). The registry is a bounded table
     * (NGX_AUTOCERT_REQUESTS_MAX); without eviction a gateway churning
     * distinct runtime hosts wedges at the cap (ensure() => REQ_DENIED).
     * Wanted hosts never age out: the consumer's ensure() and every recorded
     * ISSUED refresh last_seen; failed orders and re-queues do not.
     * GC also evicts PENDING nodes once their idle age exceeds the TTL.
     * The claim path leaves such nodes for GC instead of retrying them.
     * Run it before the claims below: a retry keeps its old age, and the node
     * of an order launched here must survive until its outcome is recorded.
     *
     * For each evicted host, remove its A6 marker — otherwise the next true
     * restart's runtime_seed() would resurrect the node the GC just removed.
     * The rearm clamp in the sched handler bounds the tick interval to the
     * TTL so eviction lag never exceeds one TTL period.
     */
    if (maintenance && acf->runtime_ttl > 0) {
        ngx_array_t  *evicted;
        ngx_str_t    *ev;
        ngx_int_t     n_ev;
        ngx_uint_t    j;

        evicted = ngx_array_create(pool, 4, sizeof(ngx_str_t));
        if (evicted != NULL) {
            n_ev = ngx_autocert_requests_gc(acf->requests_zone,
                                            acf->runtime_ttl, pool, evicted);
            ev = evicted->elts;

            for (j = 0; n_ev > 0 && j < (ngx_uint_t) n_ev; j++) {
                ngx_autocert_runtime_marker_remove(cycle, acf, &ev[j]);
            }
        }
    }

    /*
     * Drain ONE host at a time (max=1) and dispose of it before claiming the
     * next. This avoids claiming the whole REQUESTED backlog and then releasing
     * most of it back. Each drain claims at most one host; a pump can drain
     * multiple hosts. Each iteration terminally disposes the
     * claimed PENDING node (ISSUED / held-REQUESTED / FAILED / launched-order),
     * so a re-drain never re-sees it and the loop converges. The GLOBAL
     * new-order rate cap is A3.4; max=1 limits each drain.
     */
    for ( ;; ) {
        if (ngx_quit || ngx_terminate || ngx_exiting) {
            break;                      /* retiring: stop claiming new work */
        }

        /* Both pump callers enter with the serial order slot empty. Check
         * it at the claim too: this loop disposes of a claim before advancing,
         * and completion writes its outcome before the slot is cleared. */
        if (ngx_autocert_order != NULL) {
            break;
        }

        hosts = ngx_array_create(pool, 1, sizeof(ngx_str_t));
        if (hosts == NULL) {
            break;
        }

        n = ngx_autocert_requests_drain_idle_driver(acf->requests_zone, pool,
                                                   hosts, acf->runtime_ttl);
        if (n <= 0) {
            break;                      /* 0: nothing eligible. <0: bad zone. */
        }

        h = hosts->elts;                /* exactly one host (max=1) */

        {
        ngx_str_t   *cover;
        ngx_uint_t   available;

        if (ngx_autocert_name_is_config(h, &cover)) {
            /*
             * Operator already manages this name; the config sweep owns its
             * issuance+renewal. Mark ISSUED only when the check found a valid
             * pair, also while its renewal is due. "Not due" would not do: a
             * read error is not due either. Otherwise release to REQUESTED
             * with a short hold so the config sweep can run before the next
             * check, without spinning.
             *
             * A3.4 MINOR (a): the pair is checked for the COVERING config
             * name (`cover`), not the concrete host — a wildcard
             * "*.example.com" stores its cert under "_wildcard_.example.com",
             * so a check for the host would stat the wrong path and never see
             * the cert, spinning the host on the 300s re-check forever.
             */
            (void) ngx_autocert_name_check(cycle, acf, cover, key_type,
                                          &available, NULL, NULL, NULL, NULL,
                                          NULL);
            if (available) {
                (void) ngx_autocert_requests_set_state(acf->requests_zone, h,
                                                   NGX_AUTOCERT_REQ_ISSUED, 0);
                ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                               "autocert: runtime host \"%V\" covered by a "
                               "config cert already on disk", h);
            } else {
                (void) ngx_autocert_requests_set_state(
                    acf->requests_zone, h, NGX_AUTOCERT_REQ_REQUESTED,
                    ngx_time() + 300 /* s: re-check after config sweep */ );
                ngx_log_debug1(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                               "autocert: runtime host \"%V\" is a config name "
                               "without a usable cert; deferring to config "
                               "sweep", h);
            }
            continue;
        }
        }

        {
            ngx_int_t  reuse_rc;

            reuse_rc = ngx_autocert_runtime_reuse(cycle, acf, h, key_type);
            if (reuse_rc == NGX_OK) {
                continue;               /* no CA order or rate budget needed */
            }
            if (reuse_rc == NGX_AGAIN || ngx_autocert_pqc_alpn_busy(acf, h)) {
                /* Retry before launching another order if reuse could not be
                 * checked or the paused PQ order still owns the SNI key. */
                (void) ngx_autocert_requests_defer_reuse(acf->requests_zone,
                                                          h, ngx_time() + 5);
                continue;
            }
        }

        /* A runtime order is a classical one, and no server would present its
         * certificate. FAILED sets the backoff of the node. */
        if (ngx_autocert_ca_all_require(state->entry)) {
            if (ngx_autocert_shared_tell(&ngx_autocert_shared_told.require)) {
                ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                              "autocert: no certificate is ordered for the "
                              "runtime host \"%V\", as all servers of its CA "
                              "use autocert_pqc require", h);
            }
            (void) ngx_autocert_requests_set_state(acf->requests_zone, h,
                                                   NGX_AUTOCERT_REQ_FAILED, 0);
            continue;
        }

        /*
         * A3.4 global rate cap: refuse to launch a runtime order over the LE
         * budget. Over the GLOBAL new-order window, or this host's FAILURE
         * window, release the host to REQUESTED with a hold until the window
         * frees so it retries later without being lost or hammering the CA. The
         * config sweep is unaffected (it does not go through this cap), and so
         * is a waiting order: continuing it makes no new one.
         */
        slot = ngx_autocert_parked_find(state, h, key_type);
        if (slot != NULL && (*slot)->retry_after > ngx_time()) {
            /* The node that held the CA's wait may have been removed since:
             * the ticket still has the deadline. */
            (void) ngx_autocert_requests_set_state(acf->requests_zone, h,
                       NGX_AUTOCERT_REQ_REQUESTED, (*slot)->retry_after);
            continue;
        }
        parked = slot != NULL;
        {
            time_t  now = ngx_time();
            time_t  oldest, until;

            until = parked ? 0 : ngx_autocert_refused_until(cycle, acf, h,
                                                            key_type, NULL);
            if (until != 0) {
                (void) ngx_autocert_requests_set_state(acf->requests_zone, h,
                           NGX_AUTOCERT_REQ_REQUESTED, until);
                continue;
            }

            if (!parked && ngx_autocert_rt_order_at_cap(now)) {
                oldest = ngx_autocert_rt_window_oldest(
                             ngx_autocert_rt_order_ring,
                             NGX_AUTOCERT_RT_ORDER_MAX, now,
                             NGX_AUTOCERT_RT_ORDER_WINDOW);
                ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                    "autocert: runtime new-order rate cap reached (%d / %d s); "
                    "deferring \"%V\"", NGX_AUTOCERT_RT_ORDER_MAX,
                    NGX_AUTOCERT_RT_ORDER_WINDOW, h);
                /* hold only until the window actually frees: the oldest counted
                 * order ages out at oldest+window; +1 clears the strict-`>`
                 * edge. Fall back to a full window if oldest is somehow unset.
                 */
                (void) ngx_autocert_requests_set_state(acf->requests_zone, h,
                           NGX_AUTOCERT_REQ_REQUESTED,
                           oldest ? oldest + NGX_AUTOCERT_RT_ORDER_WINDOW + 1
                                  : now + NGX_AUTOCERT_RT_ORDER_WINDOW);
                continue;
            }

            if (!parked && ngx_autocert_rt_fail_at_cap(h, now)) {
                ngx_autocert_rt_fail_t  *fe = ngx_autocert_rt_fail_find(h);
                oldest = fe ? ngx_autocert_rt_window_oldest(fe->ring,
                                  NGX_AUTOCERT_RT_FAIL_MAX, now,
                                  NGX_AUTOCERT_RT_FAIL_WINDOW)
                            : 0;
                ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                    "autocert: runtime host \"%V\" over failure cap "
                    "(%d / %d s); deferring", h, NGX_AUTOCERT_RT_FAIL_MAX,
                    NGX_AUTOCERT_RT_FAIL_WINDOW);
                (void) ngx_autocert_requests_set_state(acf->requests_zone, h,
                           NGX_AUTOCERT_REQ_REQUESTED,
                           oldest ? oldest + NGX_AUTOCERT_RT_FAIL_WINDOW + 1
                                  : now + NGX_AUTOCERT_RT_FAIL_WINDOW);
                continue;
            }
        }

        /* Genuinely runtime: launch the order under ca_list[0]. The shm node is
         * already PENDING (drain set it); order_complete writes ISSUED/FAILED.
         * The GLOBAL new-order count is NOT bumped here — start_order_for only
         * launches directory discovery; the real ACME newOrder POST is counted
         * later via ngx_autocert_rt_order_account() from the order flow, so a
         * pre-newOrder failure never consumes budget (Codex A3.4 MAJOR). */
        start_rc = ngx_autocert_start_order_for(cycle, acf, state, h,
                                                 key_type, 1, 0);
        if (start_rc == NGX_OK) {
            break; /* singleton consumed; complete re-pumps */
        }
        if (start_rc == NGX_BUSY) {
            (void) ngx_autocert_requests_defer_reuse(acf->requests_zone,
                                                      h, ngx_time() + 5);
            continue;
        }
        if (start_rc == NGX_DECLINED) {
            /* A shared order is held before launch. */
            (void) ngx_autocert_requests_defer_reuse(acf->requests_zone, h,
                       ngx_autocert_order_publishing()
                       ? ngx_time() + NGX_AUTOCERT_SHARED_PUBLISH_WAIT
                       : ngx_autocert_shared_later(NGX_AUTOCERT_SHARED_WAIT));
            continue;
        }

        /*
         * Launch failed (transient pool/OOM, or a deterministic startup
         * reject). Mark FAILED so the shm node's own backoff advances —
         * releasing to REQUESTED,0 would retry it every sweep without
         * advancing failure backoff, spinning on a persistent failure.
         * set_state(FAILED,0) computes the exponential backoff on the node.
         */
        (void) ngx_autocert_requests_set_state(acf->requests_zone, h,
                                               NGX_AUTOCERT_REQ_FAILED, 0);
    }

    /* An inline order completion may already have resumed the issued scan
     * and launched its GET. Let its completion own the saved cursor. */
    if (!maintenance || ngx_autocert_ari_pool != NULL) {
        ngx_destroy_pool(pool);
        return;
    }

    /*
     * A3.5 renewal scan: a runtime cert already ISSUED must be re-ordered
     * before it expires. The drain loop above only ever sees REQUESTED nodes,
     * so an ISSUED node would sit forever. Walk the ISSUED nodes (read-only),
     * and for any whose on-disk cert is inside its renewal window, flip it
     * back to REQUESTED so the NEXT pump's drain re-orders it — through the
     * same A3.4 global rate cap and per-name backoff as a fresh request. We do
     * not launch the order here: routing renewals back through REQUESTED keeps
     * a single order-launch path and one rate-cap gate.
     *
     * Config-covered names are skipped: the config sweep owns their renewal, so
     * re-requesting here would only bounce the node back to a 300s defer.
     */
    {
        ngx_array_t  *issued = ngx_autocert_runtime_scan.names;
        ngx_str_t    *iv;
        ngx_uint_t    j;
        time_t        next_at;

        if (issued == NULL) {
            issued = ngx_array_create(pool, 4, sizeof(ngx_str_t));
            if (issued == NULL
                || ngx_autocert_requests_list_issued(acf->requests_zone, pool,
                                                      issued, 0) <= 0)
            {
                ngx_destroy_pool(pool);
                return;
            }
        }

        iv = issued->elts;
        for (j = ngx_autocert_runtime_scan.index; j < issued->nelts; j++) {
            if (ngx_autocert_name_is_config(&iv[j], NULL)) {
                continue; /* config sweep owns this name's renewal */
            }

            next_at = NGX_MAX_TIME_T_VALUE;
            n = ngx_autocert_classic_check(cycle, acf, state, &iv[j],
                                             key_type, NULL, 1, &next_at);
            if (n == NGX_AGAIN) {
                ngx_autocert_runtime_scan.names = issued;
                ngx_autocert_runtime_scan.index = j;
                if (issued->pool != pool) {
                    ngx_destroy_pool(pool);
                }
                return;
            }
            if (n == 1
                && ngx_autocert_requests_requeue_issued(acf->requests_zone,
                                                        &iv[j]) == NGX_OK)
            {
                ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                    "autocert: runtime cert \"%V\" is due for renewal; "
                    "re-queued", &iv[j]);
            }
        }

        if (issued->pool != pool) {
            ngx_destroy_pool(issued->pool);
        }
        ngx_autocert_runtime_scan.names = NULL;
        ngx_autocert_runtime_scan.index = 0;
    }

    ngx_destroy_pool(pool);             /* host copies no longer needed */
}


/* Free the order in the slot and go on with the next name. Its claim, if any,
 * has been ended: the job is in the same pool. */
static void
ngx_autocert_order_drop_slot(ngx_autocert_order_t *order, ngx_int_t rc)
{
    ngx_cycle_t             *cycle = order->data;
    ngx_autocert_account_t  *acct = order->account;

    ngx_autocert_order_claimed = 0;

    ngx_autocert_order_free(order);     /* drops token, frees order pool... */
    ngx_autocert_order = NULL;
    if (ngx_autocert_order_pool) {
        ngx_destroy_pool(ngx_autocert_order_pool);
        ngx_autocert_order_pool = NULL;
    }

    ngx_autocert_account_settle(acct, rc);
    ngx_autocert_sched_order_done(cycle);
}


/* Send the certificate that was just stored to the shared store, which ends the
 * claim. The key is sealed within the call, so the order may be freed next. */
static void
ngx_autocert_order_publish(ngx_autocert_order_t *order)
{
    ngx_int_t                   rc;
    ngx_cycle_t                *cycle = order->data;
    ngx_autocert_conf_t         acf;
    ngx_autocert_seal_header_t  local;

    ngx_memzero(&local, sizeof(ngx_autocert_seal_header_t));

    if (ngx_autocert_get_conf(cycle, &acf) == NGX_OK) {
        ngx_autocert_shared_local(cycle, &acf, &order->domain, order->key_type,
                                  &local);
    }

    /* Without a validity this fails, and still gives the claim back. */
    rc = ngx_autocert_shared_publish(ngx_autocert_shared,
                                     &ngx_autocert_order_job,
                                     &order->cert_key_pem, &order->cert_chain,
                                     &local);

    if (rc == NGX_DECLINED) {
        ngx_log_error(NGX_LOG_INFO, order->log, 0,
                      "autocert: certificate for \"%V\" is too large for the "
                      "shared store", &order->domain);

    } else if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: certificate for \"%V\" could not be published "
                      "to the shared store", &order->domain);
    }
}


/* End the claim: publish a new certificate, or hold the name for all hosts
 * after a failure. A certificate our TLS library refuses was only stored here,
 * as nothing here works. To the other hosts that is a failure. */
static void
ngx_autocert_order_end_claim(ngx_autocert_order_t *order, ngx_int_t rc,
    ngx_uint_t fails, time_t until)
{
    time_t  now = ngx_time();

    if (rc == NGX_OK && !order->unservable) {
        ngx_autocert_order_publish(order);
        return;
    }

    if (rc == NGX_OK) {
        fails = ngx_autocert_order_job.fails + 1;
        until = now + ngx_autocert_backoff_delay(fails);
        ngx_log_error(NGX_LOG_WARN, order->log, 0,
                      "autocert: certificate for \"%V\" is not published to "
                      "the shared store, as the TLS library refuses it",
                      &order->domain);
    }

    /* Not ngx_autocert_sec_to_msec_clamped(): a CA may ask for a day. */
    ngx_autocert_shared_hold(ngx_autocert_shared,
                             until > now ? (ngx_msec_t) (until - now) * 1000
                                         : 0,
                             fails);
}


/*
 * Terminal callback of the order flow. M6b runs the full issuance (finalize →
 * download → store), so NGX_OK here means the certificate is on disk. Whatever
 * the outcome, advance the renewal scan to the next due name (M8). `due`: the
 * new certificate must be renewed at once, because it or its chain ends too
 * soon. That holds the next order back like a failure, or it would repeat on
 * every sweep.
 */
static void
ngx_autocert_order_complete(ngx_autocert_order_t *order, ngx_int_t rc,
    ngx_uint_t due)
{
    ngx_cycle_t              *cycle = order->data;
    time_t                    until = 0, refused;
    ngx_uint_t                fails = 0;
    ngx_autocert_conf_t       acf;
    ngx_autocert_backoff_t   *b;
    ngx_autocert_ca_state_t  *state;

    /* A rate-limited classical order must not be followed by extra PQ work
     * on that account before the hold expires. Classical holds stay intact. */
    if (!ngx_autocert_sched_runtime) {
        state = &ngx_autocert_ca_states[ngx_autocert_sched_cur_ca];
    } else {
        state = order->account->data;
    }
    if (order->retry_after > state->pqc_retry_after) {
        state->pqc_retry_after = order->retry_after;
    }

    /* A certificate that cannot be used counts against the limits of the CA
     * like any other, so the next order waits as for an early chain end. Only
     * this name waits: this comes after the CA-wide hold above. */
    if ((rc == NGX_OK || order->cert_refused)
        && ngx_autocert_get_conf(cycle, &acf) == NGX_OK)
    {
        if (rc == NGX_OK) {
            ngx_autocert_refused_clear(cycle, &acf, &order->domain,
                                       order->key_type, NULL);
        } else {
            /* Not inside ngx_max(), which evaluates its arguments twice. */
            refused = ngx_autocert_refused_record(cycle, &acf, &order->domain,
                                                  order->key_type, NULL);
            order->retry_after = ngx_max(order->retry_after, refused);
        }
    }

    /* From here NGX_AGAIN means parked: held back like a failed name, but not
     * counted as a failure. */
    if (rc == NGX_AGAIN && ngx_autocert_parked_add(order) != NGX_OK) {
        rc = NGX_ERROR;
    }

    if (rc == NGX_OK) {
        ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                      "autocert: certificate provisioned for \"%V\"",
                      &order->domain);
        if (due) {
            ngx_log_error(NGX_LOG_WARN, order->log, 0,
                          "autocert: the new certificate for \"%V\", or its "
                          "chain, is already due for renewal; ordering it "
                          "again later", &order->domain);
        }
    } else if (rc == NGX_AGAIN) {
        ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                      "autocert: order for \"%V\" is waiting for the CA "
                      "until %T", &order->domain, order->retry_after);
    } else {
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: ACME order failed for \"%V\"", &order->domain);
    }

    /* The hosts count their failures together. */
    if (ngx_autocert_order_claimed && rc != NGX_OK) {
        fails = ngx_autocert_order_job.fails + (rc != NGX_AGAIN);
        until = ngx_max(order->retry_after,
                        ngx_time() + ngx_autocert_backoff_delay(fails));
    }

    if (ngx_autocert_sched_runtime) {
        /*
         * A3.3: this order was a runtime host drained from the requests shm
         * zone, not a config name. Its backoff lives on the shm node, so record
         * the outcome there, NOT in a CA's per-config-name backoff array
         * (no slot for it).
         */
        if (ngx_autocert_get_conf(cycle, &acf) == NGX_OK
            && acf.requests_zone != NULL)
        {
            time_t     hold = (rc != NGX_OK && order->retry_after > 0)
                            ? order->retry_after : 0;
            ngx_int_t  outcome;

            hold = ngx_max(hold, until);

            if (rc == NGX_OK) {
                /* A6: drop a marker beside the fullchain so a real process
                 * restart can rebuild the runtime node in fresh shm. */
                ngx_autocert_runtime_marker_write(cycle, &acf, &order->domain);
                if (due) {
                    ngx_autocert_rt_fail_record(&order->domain, ngx_time());
                }
                outcome = ngx_autocert_requests_record_issuance(
                            acf.requests_zone, &order->domain, 0);
            } else {
                /* A3.4: count a runtime failure against this host's fail
                 * window so repeated failures eventually defer the host. */
                if (rc != NGX_AGAIN) {
                    ngx_autocert_rt_fail_record(&order->domain, ngx_time());
                }
                outcome = ngx_autocert_requests_set_state(acf.requests_zone,
                            &order->domain, NGX_AUTOCERT_REQ_FAILED, hold);
            }

            /*
             * A3.3 MINOR (b): a failed update must not strand the node in
             * PENDING. Alert-log and release to REQUESTED on a best-effort
             * basis so a later tick retries it.
             */
            if (outcome != NGX_OK) {
                ngx_log_error(NGX_LOG_ALERT, cycle->log, 0,
                    "autocert: failed to record runtime outcome for \"%V\"; "
                    "releasing to REQUESTED to avoid a wedged PENDING node",
                    &order->domain);
                (void) ngx_autocert_requests_set_state(acf.requests_zone,
                           &order->domain, NGX_AUTOCERT_REQ_REQUESTED, hold);
            }
        }

    } else {
        if (rc != NGX_AGAIN) {
            ngx_autocert_metrics_order_done(cycle, &order->domain,
                                            order->key_type, rc);
        }

        /* The in-flight (CA, name) was recorded at launch. Record the outcome
         * into THAT CA's per-name backoff: success clears it, failure grows the
         * per-name retry delay (don't hammer a failing name). */
        state = &ngx_autocert_ca_states[ngx_autocert_sched_cur_ca];

        b = state->backoff != NULL
            && ngx_autocert_sched_cur < state->backoff_n
            ? &state->backoff[ngx_autocert_sched_cur] : NULL;

        if (until != 0 && b != NULL) {
            b->fails = ngx_max(b->fails, ngx_autocert_order_job.fails);
        }

        ngx_autocert_backoff_record( state, ngx_autocert_sched_cur,
                                     rc == NGX_OK && !due );

        /* If the CA rate-limited us (429, 503), honour its Retry-After:
         * hold this name at least until then, on top of the exponential
         * backoff just recorded. */
        if (rc != NGX_OK && order->retry_after > 0) {
            ngx_autocert_backoff_hold(state, ngx_autocert_sched_cur,
                                      order->retry_after);
        }

        if (until != 0 && b != NULL) {
            until = b->next_eligible;
        }
    }

    if (ngx_autocert_order_claimed) {
        ngx_autocert_order_end_claim(order, rc, fails, until);
    }

    ngx_autocert_order_drop_slot(order, rc);
}


/*
 * The order in the slot ends without a result of the CA. Its name is looked at
 * again at `until`; 0 counts a failure of this host.
 */
static void
ngx_autocert_order_held(ngx_autocert_order_t *order, time_t until)
{
    ngx_cycle_t              *cycle = order->data;
    ngx_uint_t                slot = ngx_autocert_sched_cur;
    ngx_autocert_conf_t       acf;
    ngx_autocert_ca_state_t  *state;

    if (ngx_autocert_order_claimed) {
        ngx_autocert_shared_release(ngx_autocert_shared);
    }

    if (ngx_autocert_sched_runtime) {
        if (ngx_autocert_get_conf(cycle, &acf) == NGX_OK
            && acf.requests_zone != NULL)
        {
            if (until == 0) {
                (void) ngx_autocert_requests_set_state(acf.requests_zone,
                           &order->domain, NGX_AUTOCERT_REQ_FAILED, 0);
            } else {
                (void) ngx_autocert_requests_defer_reuse(acf.requests_zone,
                           &order->domain, until);
            }
        }

    } else {
        state = &ngx_autocert_ca_states[ngx_autocert_sched_cur_ca];

        if (until == 0) {
            ngx_autocert_backoff_record(state, slot, 0);
        } else {
            ngx_autocert_backoff_hold(state, slot, until);
        }

        if (state->backoff != NULL && slot < state->backoff_n) {
            ngx_autocert_sched_classic_note(
                state->backoff[slot].next_eligible);
        }
    }

    ngx_autocert_sched_turn_done();

    /* An order that was refused may have lost its account. */
    ngx_autocert_order_drop_slot(order, NGX_ERROR);
}


/* The certificate of another host is in the store and due at next_at. */
static void
ngx_autocert_order_imported(ngx_autocert_order_t *order, time_t next_at)
{
    ngx_cycle_t          *cycle = order->data;
    ngx_autocert_conf_t   acf;

    ngx_log_error(NGX_LOG_NOTICE, order->log, 0,
                  "autocert: certificate for \"%V\" taken from the shared "
                  "store", &order->domain);

    ngx_autocert_shared_release(ngx_autocert_shared);

    if (ngx_autocert_sched_runtime) {
        if (ngx_autocert_get_conf(cycle, &acf) == NGX_OK
            && acf.requests_zone != NULL)
        {
            ngx_autocert_runtime_marker_write(cycle, &acf, &order->domain);

            if (ngx_autocert_requests_record_issuance(acf.requests_zone,
                                                      &order->domain, 0)
                != NGX_OK)
            {
                /* Do not leave the node in PENDING. */
                (void) ngx_autocert_requests_set_state(acf.requests_zone,
                           &order->domain, NGX_AUTOCERT_REQ_REQUESTED, 0);
            }
        }

    } else {
        ngx_autocert_backoff_record(
            &ngx_autocert_ca_states[ngx_autocert_sched_cur_ca],
            ngx_autocert_sched_cur, 1);
        ngx_autocert_sched_due_at = ngx_min(ngx_autocert_sched_due_at, next_at);
    }

    ngx_autocert_sched_tighten();
    ngx_autocert_sched_turn_done();

    /* Not NGX_OK: this says nothing about the account. */
    ngx_autocert_order_drop_slot(order, NGX_ERROR);
}


/* A classical order ended. The sweep cursor is already past its name, so
 * read a new certificate now: its window bounds the next sweep, and its
 * deadline may pass before this one ends. */
static void
ngx_autocert_order_issued(ngx_autocert_order_t *order, ngx_int_t rc)
{
    ngx_uint_t            due = 0;
    ngx_cycle_t          *cycle = order->data;
    ngx_autocert_conf_t   acf;
    time_t                next_at = NGX_MAX_TIME_T_VALUE;

    if (order->refused) {
        ngx_autocert_order_held(order,
            ngx_autocert_shared_later(ngx_autocert_order_refusal_wait(order)));
        return;
    }

    if (rc == NGX_OK && ngx_autocert_get_conf(cycle, &acf) == NGX_OK) {
        /* Report a hold for each new certificate. */
        ngx_autocert_chain_hold_tell = 0;
        due = ngx_autocert_name_due(cycle, &acf, &order->domain,
                                    order->key_type, &next_at) != 0;
        if (!ngx_autocert_sched_runtime) {
            ngx_autocert_sched_due_at = ngx_min(ngx_autocert_sched_due_at,
                                                next_at);
        }
        ngx_autocert_sched_tighten();
    }

    ngx_autocert_sched_turn_done();
    ngx_autocert_order_complete(order, rc, due);
}


/*
 * Take over the certificate in job->rec if it is better than ours. NGX_OK: it
 * is stored and not due before *next_at. NGX_DECLINED: order one. NGX_ERROR: it
 * could not be stored, and a new one could not either.
 */
static ngx_int_t
ngx_autocert_shared_import(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_order_t *order, ngx_autocert_shared_job_t *job,
    time_t *next_at)
{
    ngx_int_t                   rc;
    ngx_autocert_seal_header_t  local;
    ngx_autocert_seal_record_t *rec = &job->rec;

    ngx_autocert_shared_local(cycle, acf, &order->domain, order->key_type,
                              &local);

    if (!ngx_autocert_shared_take(acf->renew_before,
                                  ngx_autocert_key_type_count(acf),
                                  &rec->header, &local))
    {
        ngx_autocert_seal_wipe(rec);
        return NGX_DECLINED;
    }

    rc = ngx_autocert_order_import(order, &rec->key, &rec->chain);
    ngx_autocert_seal_wipe(rec);

    if (rc == NGX_DECLINED) {
        job->seen_usable = 0;
        ngx_log_error(NGX_LOG_ERR, order->log, 0,
                      "autocert: the certificate for \"%V\" in the shared "
                      "store cannot be used, ordering another",
                      &order->domain);
    }

    if (rc != NGX_OK) {
        return rc;
    }

    return ngx_autocert_name_due(cycle, acf, &order->domain, order->key_type,
                                 next_at)
           ? NGX_DECLINED : NGX_OK;
}


/* The shared store has answered for the order in the slot. */
static void
ngx_autocert_shared_claimed(void *data, ngx_autocert_shared_rc_e rc)
{
    ngx_autocert_order_t  *order = data;

    ngx_int_t              imported;
    time_t                 until = NGX_MAX_TIME_T_VALUE;
    ngx_cycle_t           *cycle = order->data;
    ngx_autocert_conf_t    acf;

    ngx_autocert_order_claimed = rc == NGX_AUTOCERT_SHARED_ORDER
                                 || rc == NGX_AUTOCERT_SHARED_RECORD;

    /* A worker that shuts down would keep the claim from the other hosts for as
     * long as it has connections. */
    if (ngx_quit || ngx_terminate || ngx_exiting
        || ngx_autocert_get_conf(cycle, &acf) != NGX_OK)
    {
        ngx_autocert_order_held(order, ngx_time());
        return;
    }

    if (!ngx_autocert_order_claimed) {
        if (ngx_autocert_shared_gate(cycle, &acf, order, rc,
                                     ngx_autocert_order_job.wait, &until)
            != NGX_DONE)
        {
            ngx_autocert_order_held(order, until);
            return;
        }

    } else {
        if (rc == NGX_AUTOCERT_SHARED_RECORD) {
            imported = ngx_autocert_shared_import(cycle, &acf, order,
                           &ngx_autocert_order_job, &until);

            if (imported == NGX_OK) {
                ngx_autocert_order_imported(order, until);
                return;
            }

            if (imported == NGX_ERROR) {
                ngx_autocert_order_held(order, 0);
                return;
            }
        }

        order->may_commit = ngx_autocert_order_may_commit;
        order->on_share_ready = ngx_autocert_order_share_ready;
    }

    if (ngx_autocert_order_launch(order) != NGX_OK) {
        ngx_autocert_order_issued(order, NGX_ERROR);
    }
}


/* What a name of the walk through the shared store is for. */
typedef struct {
    ngx_autocert_ca_entry_t  *ca;
    ngx_uint_t                ca_index;
    ngx_uint_t                key_type;
    ngx_uint_t                slot;     /* in the backoff array of the CA */
    ngx_uint_t                runtime;
} ngx_autocert_walk_name_t;


/* Classical names with each configured key type, then the issued runtime
 * names that no configured one covers and whose group uses classical certs. */
static ngx_int_t
ngx_autocert_walk_names(void *data, ngx_pool_t *pool,
    ngx_autocert_shared_item_t **items, ngx_uint_t *n)
{
    ngx_cycle_t                 *cycle = data;

    ngx_str_t                   *names;
    ngx_uint_t                   c, i, j, k, nkt, configured, first, *key_types;
    ngx_array_t                  issued;
    ngx_autocert_conf_t          acf;
    ngx_autocert_ca_entry_t     *ca;
    ngx_autocert_walk_name_t    *wn;
    ngx_autocert_shared_item_t  *item, *src, *eligible;

    *items = NULL;
    *n = 0;

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK
        || ngx_array_init(&issued, pool, 4, sizeof(ngx_str_t)) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (acf.ca_list == NULL || acf.ca_list->nelts == 0) {
        return NGX_OK;
    }

    first = NGX_HTTP_AUTOCERT_KEY_P256;
    key_types = &first;
    nkt = 1;

    if (acf.cert_key_types != NULL && acf.cert_key_types->nelts > 0) {
        key_types = acf.cert_key_types->elts;
        nkt = acf.cert_key_types->nelts;
    }

    ca = acf.ca_list->elts;
    if (acf.requests_zone != NULL && !ngx_autocert_ca_all_require(&ca[0])) {
        /* What it cannot list waits for the next walk. */
        (void) ngx_autocert_requests_list_issued(acf.requests_zone, pool,
                                                 &issued, 0);
    }

    configured = 0;

    for (c = 0; c < acf.ca_list->nelts; c++) {
        configured += ca[c].names != NULL ? ca[c].names->nelts : 0;
    }

    configured *= nkt;

    if (configured + issued.nelts == 0) {
        return NGX_OK;
    }

    item = ngx_pcalloc(pool, (configured + issued.nelts)
                             * sizeof(ngx_autocert_shared_item_t));
    wn = ngx_pcalloc(pool, (configured + issued.nelts)
                           * sizeof(ngx_autocert_walk_name_t));
    if (item == NULL || wn == NULL) {
        return NGX_ERROR;
    }

    *items = item;

    for (c = 0; c < acf.ca_list->nelts; c++) {
        if (ca[c].names == NULL) {
            continue;
        }

        names = ca[c].names->elts;

        for (i = 0; i < ca[c].names->nelts; i++) {
            for (k = 0; k < nkt; k++) {
                wn->ca = &ca[c];
                wn->ca_index = c;
                wn->key_type = key_types[k];
                wn->slot = i * nkt + k;
                item->name = names[i];
                item->data = wn++;
                item++;
            }
        }
    }

    names = issued.elts;

    for (i = 0; i < issued.nelts; i++) {
        for (j = 0; j < configured; j++) {
            if (ngx_autocert_name_covers((*items)[j].name.data,
                                         (*items)[j].name.len,
                                         names[i].data, names[i].len))
            {
                break;
            }
        }

        if (j < configured) {
            continue;
        }

        wn->ca = &ca[0];                /* the issuer of runtime names */
        wn->key_type = key_types[0];
        wn->runtime = 1;
        item->name = names[i];
        item->data = wn++;
        item++;
    }

    /* Keep all configured names for the runtime coverage check above. An
     * old runtime entry covered by an only-require name must also stay out. */
    for (src = *items, eligible = *items; src < item; src++) {
        wn = src->data;
        if (!wn->runtime
            && ngx_autocert_ca_only_require(wn->ca, wn->slot / nkt))
        {
            continue;
        }

        *eligible = *src;
        eligible->ca = wn->ca->ca_conf.ca;
        eligible->rsa = ngx_http_autocert_keytype_is_rsa(wn->key_type);
        eligible++;
    }

    *n = eligible - *items;

    return NGX_OK;
}


/*
 * Whether the walk may touch the files of a name now. An order compares with
 * the store itself: a certificate that comes in under it would look like the
 * one it has to replace. The same goes for a runtime name that waits for its
 * order. One that was evicted since the walk began must not come back.
 */
static ngx_uint_t
ngx_autocert_walk_may(ngx_autocert_conf_t *acf,
    ngx_autocert_shared_item_t *item)
{
    ngx_autocert_order_t      *order = ngx_autocert_order;
    ngx_autocert_walk_name_t  *wn = item->data;

    if (order != NULL && !order->pqc && order->domain.len == item->name.len
        && ngx_strncasecmp(order->domain.data, item->name.data,
                           item->name.len)
           == 0)
    {
        return 0;
    }

    return !wn->runtime
           || ngx_autocert_requests_state(acf->requests_zone, &item->name)
              == NGX_AUTOCERT_REQ_ISSUED;
}


/* Judge the stored pair as serving does, which still uses a leaf whose chain
 * has ended. NGX_OK sets the validity. NGX_DECLINED: it cannot be used.
 * NGX_ERROR: it could not be read. */
static ngx_int_t
ngx_autocert_walk_check(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_shared_item_t *item, u_char *path, u_char *key_path,
    ngx_autocert_seal_header_t *local)
{
    time_t                         not_after;
    ngx_int_t                      rc;
    ngx_pool_t                    *pool;
    ngx_autocert_walk_name_t      *wn = item->data;
    ngx_http_autocert_leaf_info_t  info;

    if (acf->path.len == 0
        || ngx_autocert_name_paths(cycle, acf, &item->name, wn->key_type, path,
                                   key_path)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cycle->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    rc = ngx_http_autocert_reuse_cert_not_after(pool, (char *) path, &not_after,
             &info, &item->name, (char *) key_path,
             &wn->ca->ca_conf.issuance_certificate, cycle->log);

    ngx_destroy_pool(pool);

    if (rc != NGX_OK) {
        return rc == NGX_ABORT ? NGX_DECLINED : rc;
    }

    if (info.key_id != (item->rsa ? EVP_PKEY_RSA : EVP_PKEY_EC)
        || !info.started || info.not_before <= 0
        || info.not_after <= ngx_time())
    {
        return NGX_DECLINED;
    }

    ngx_autocert_shared_dates(local, &info, not_after);
    return NGX_OK;
}


/* What the servers say about a pair, as ngx_autocert_serve_replaceable(). */
static ngx_int_t
ngx_autocert_walk_ask(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_shared_item_t *item, ngx_autocert_seal_record_t *rec)
{
    BIO                       *bio;
    EVP_PKEY                  *key;
    ngx_int_t                  rc = NGX_ERROR;
    ngx_log_t                  quiet = *cycle->log;
    ngx_autocert_walk_name_t  *wn = item->data;

    bio = BIO_new_mem_buf(rec->key.data, (int) rec->key.len);
    key = bio == NULL ? NULL
          : PEM_read_bio_PrivateKey(bio, NULL,
                                    ngx_http_autocert_no_passphrase_cb, NULL);

    if (key != NULL) {
        /* Its messages are about a pair that is not stored yet. */
        quiet.log_level = 0;
        rc = ngx_autocert_serve_replaceable(acf->serve, &item->name,
                                            wn->key_type, 0, &rec->chain, key,
                                            &quiet);
    }

    EVP_PKEY_free(key);
    BIO_free(bio);
    ERR_clear_error();

    return rc;
}


/* Whether the servers can present our own pair. One the TLS library refuses is
 * stored when nothing else works, but is of no use, here or to other hosts.
 * NGX_DECLINED: refused. NGX_ERROR: no answer. */
static ngx_int_t
ngx_autocert_walk_presentable(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_shared_item_t *item, ngx_autocert_seal_record_t *rec)
{
    ngx_int_t  rc;

    rc = ngx_autocert_walk_ask(cycle, acf, item, rec);

    if (rc == NGX_DECLINED) {
        /* The stored pair works, so it is not the one that we have read. */
        return NGX_ERROR;
    }

    if (rc != NGX_DONE) {
        return rc;
    }

    if (ngx_autocert_shared_tell(&ngx_autocert_shared_told.refused)) {
        ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                      "autocert: certificate for \"%V\" is not published to "
                      "the shared store, as the TLS library refuses it",
                      &item->name);
    }

    return NGX_DECLINED;
}


/* Read our own chain and key. NGX_DECLINED: the chain does not have the dates
 * in `judged`, so it was replaced after that check. After an error the pool
 * holds no key. */
static ngx_int_t
ngx_autocert_walk_read(ngx_pool_t *pool, u_char *path, u_char *key_path,
    ngx_autocert_seal_header_t *judged, ngx_autocert_seal_record_t *rec,
    ngx_log_t *log)
{
    int                             fd;
    time_t                          not_after;
    ngx_int_t                       rc = NGX_ERROR;
    ngx_autocert_stat_t             st;
    ngx_autocert_seal_header_t      now;
    ngx_http_autocert_leaf_info_t   info;

    fd = ngx_autocert_open_file_path((char *) path, O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        return NGX_ERROR;
    }

    if (ngx_autocert_fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        rc = ngx_http_autocert_read_pem(pool, fd, st.st_size, &rec->chain);
    }

    (void) ngx_autocert_close(fd);

    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_http_autocert_chain_not_after(&rec->chain, &not_after, &info);
    if (rc != NGX_OK) {
        return rc;
    }

    ngx_autocert_shared_dates(&now, &info, not_after);

    if (!ngx_autocert_shared_same(judged, &now)) {
        return NGX_DECLINED;
    }

    return ngx_http_autocert_read_key(pool, (char *) key_path, &rec->key, log);
}


/* Ask the servers about the stored pair, which walk_check() has accepted with
 * the dates in `local`. NGX_DECLINED: they refuse it. NGX_ERROR: no answer, or
 * the pair was replaced in between. */
static ngx_int_t
ngx_autocert_walk_servable(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_shared_item_t *item, u_char *path, u_char *key_path,
    ngx_autocert_seal_header_t *local)
{
    ngx_int_t                    rc = NGX_ERROR;
    ngx_pool_t                  *pool;
    ngx_autocert_seal_record_t   rec;

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cycle->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    ngx_memzero(&rec, sizeof(ngx_autocert_seal_record_t));

    if (ngx_autocert_walk_read(pool, path, key_path, local, &rec, cycle->log)
        == NGX_OK)
    {
        rc = ngx_autocert_walk_presentable(cycle, acf, item, &rec);
        ngx_http_autocert_cleanse(&rec.key);
    }

    ngx_destroy_pool(pool);

    return rc;
}


static ngx_int_t
ngx_autocert_walk_local(void *data, ngx_autocert_shared_item_t *item)
{
    u_char                      path[NGX_MAX_PATH];
    u_char                      key_path[NGX_MAX_PATH];
    ngx_int_t                   rc;
    ngx_cycle_t                *cycle = data;
    ngx_autocert_conf_t         acf;
    ngx_autocert_seal_header_t  local;

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK
        || !ngx_autocert_walk_may(&acf, item))
    {
        return NGX_BUSY;
    }

    rc = ngx_autocert_walk_check(cycle, &acf, item, path, key_path, &local);

    if (rc == NGX_OK) {
        /* A pair that no client gets must not keep out one that works. */
        rc = ngx_autocert_walk_servable(cycle, &acf, item, path, key_path,
                                        &local);
    }

    if (rc == NGX_OK) {
        item->not_before = local.not_before;
        item->not_after = local.not_after;
        item->leaf_after = local.leaf_after;
    }

    return rc;
}


/* Store the certificate of another host. Without an order: the account may not
 * exist yet, and the slot may be in use for another name. */
static void
ngx_autocert_walk_import(void *data, ngx_autocert_shared_item_t *item,
    ngx_autocert_seal_record_t *rec)
{
    u_char                       path[NGX_MAX_PATH];
    u_char                       key_path[NGX_MAX_PATH];
    time_t                       next_at = NGX_MAX_TIME_T_VALUE;
    ngx_int_t                    rc;
    ngx_uint_t                   take, refused = 0;
    ngx_pool_t                  *pool;
    ngx_cycle_t                 *cycle = data;
    ngx_autocert_conf_t          acf;
    ngx_autocert_order_t        *order;
    ngx_autocert_walk_name_t    *wn = item->data;
    ngx_autocert_seal_header_t   local;

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK
        || !ngx_autocert_walk_may(&acf, item))
    {
        return;
    }

    ngx_memzero(&local, sizeof(ngx_autocert_seal_header_t));

    rc = ngx_autocert_walk_check(cycle, &acf, item, path, key_path, &local);

    if (rc == NGX_OK) {
        rc = ngx_autocert_walk_servable(cycle, &acf, item, path, key_path,
                                        &local);
        refused = (rc == NGX_DECLINED);
    }

    if (rc == NGX_OK) {
        take = ngx_autocert_shared_take(acf.renew_before,
                                        ngx_autocert_key_type_count(&acf),
                                        &rec->header, &local);

    } else if (refused) {
        /* Whatever its dates, but not another one that they refuse: the next
         * order would only bring ours back. */
        take = ngx_autocert_walk_ask(cycle, &acf, item, rec) == NGX_OK;

    } else if (rc == NGX_DECLINED) {
        /* Any certificate that passes the checks of the import can replace an
         * unusable pair, but not the same one again. */
        ngx_autocert_shared_local(cycle, &acf, &item->name, wn->key_type,
                                  &local);
        take = !ngx_autocert_shared_same(&rec->header, &local);

    } else {
        return;
    }

    if (!take) {
        return;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cycle->log);
    if (pool == NULL) {
        return;
    }

    /* Only what the checks and the store step read. */
    order = ngx_pcalloc(pool, sizeof(ngx_autocert_order_t));
    if (order == NULL) {
        ngx_destroy_pool(pool);
        return;
    }

    order->data = cycle;
    order->log = cycle->log;
    order->domain = item->name;
    order->key_type = wn->key_type;
    order->issuance_certificate = wn->ca->ca_conf.issuance_certificate;
    order->store = acf.store;
    order->store_path = acf.path;
    order->on_store = ngx_autocert_order_storable;

    rc = ngx_autocert_order_import(order, &rec->key, &rec->chain);

    ngx_destroy_pool(pool);

    if (rc == NGX_DECLINED) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: the certificate for \"%V\" in the shared "
                      "store cannot be used", &item->name);
    }

    if (rc != NGX_OK) {
        return;
    }

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "autocert: certificate for \"%V\" taken from the shared "
                  "store", &item->name);

    if (wn->runtime) {
        /* The new directory has no marker. The node stays as it is: this does
         * not show that anyone here still wants the name. */
        ngx_autocert_runtime_marker_write(cycle, &acf, &item->name);
    }

    if (!ngx_autocert_name_due(cycle, &acf, &item->name, wn->key_type,
                               &next_at)
        && !wn->runtime)
    {
        if (wn->ca_index < ngx_autocert_ca_states_n) {
            ngx_autocert_backoff_record(&ngx_autocert_ca_states[wn->ca_index],
                                        wn->slot, 1);
        }

        ngx_autocert_sched_due_at = ngx_min(ngx_autocert_sched_due_at, next_at);
    }

    ngx_autocert_sched_tighten();
}


/* Read our own pair for an upload. The files can be replaced at any moment, so
 * they are judged before and after, and the chain that was read is compared as
 * well: with another validity, or a key and a chain that do not belong
 * together, this round is skipped. */
static ngx_int_t
ngx_autocert_walk_load(void *data, ngx_autocert_shared_item_t *item,
    ngx_pool_t *pool, ngx_autocert_seal_record_t *rec)
{
    u_char                       path[NGX_MAX_PATH];
    u_char                       key_path[NGX_MAX_PATH];
    ngx_int_t                    rc;
    ngx_cycle_t                 *cycle = data;
    ngx_autocert_conf_t          acf;
    ngx_autocert_seal_header_t   now;

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK
        || !ngx_autocert_walk_may(&acf, item))
    {
        return NGX_DECLINED;
    }

    rc = ngx_autocert_walk_check(cycle, &acf, item, path, key_path,
                                 &rec->header);
    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_autocert_walk_read(pool, path, key_path, &rec->header, rec,
                                cycle->log);
    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_autocert_walk_check(cycle, &acf, item, path, key_path, &now);

    if (rc == NGX_OK && !ngx_autocert_shared_same(&rec->header, &now)) {
        rc = NGX_DECLINED;
    }

    if (rc == NGX_OK) {
        rc = ngx_autocert_walk_presentable(cycle, &acf, item, rec);
    }

    if (rc != NGX_OK) {
        /* Nobody else wipes it after an error. */
        ngx_http_autocert_cleanse(&rec->key);
    }

    return rc;
}


static ngx_autocert_shared_walk_cb_t  ngx_autocert_walk_callbacks = {
    ngx_autocert_walk_names,
    ngx_autocert_walk_local,
    ngx_autocert_walk_import,
    ngx_autocert_walk_load
};


/* A pair the TLS library refuses must not replace a stored one that works, nor
 * enter the shared store. Asks about cert_chain, which is also the PQ
 * standalone candidate. */
static ngx_int_t
ngx_autocert_order_storable(ngx_autocert_order_t *order)
{
    ngx_int_t            rc;
    ngx_autocert_conf_t  acf;

    if (ngx_autocert_get_conf(order->data, &acf) != NGX_OK) {
        return NGX_ERROR;
    }

    rc = ngx_autocert_serve_replaceable(acf.serve, &order->domain,
                                        order->key_type, order->pqc,
                                        &order->cert_chain, order->cert_key,
                                        order->log);

    /* Set each time: an imported pair may be followed by an order. */
    order->unservable = rc == NGX_DONE;

    return rc == NGX_DONE ? NGX_OK : rc;
}


/* Publish standalone before polling alternates. An alternate's publication
 * result does not affect the completed standalone transaction. */
static ngx_int_t
ngx_autocert_pqc_candidate(ngx_autocert_order_t *order, ngx_uint_t variant,
    const ngx_autocert_pqc_validation_t *validation)
{
    ngx_int_t    rc;
    ngx_uint_t   level;
    const char  *result;

    /* The answer is logged. Alternates are served as credentials only. */
    if (variant == 0) {
        rc = ngx_autocert_order_storable(order);
        if (rc != NGX_OK) {
            order->cert_refused = rc == NGX_DECLINED;
            return NGX_ERROR;
        }
    }

    rc = ngx_autocert_order_publish_pq(order, variant, validation);
    level = rc == NGX_OK ? NGX_LOG_NOTICE : NGX_LOG_ERR;
    result = rc == NGX_OK ? "published"
             : rc == NGX_DECLINED ? "installed; durability uncertain"
             : "publication failed";
    if (variant == 0) {
        ngx_log_error(level, order->log, 0,
                      "autocert: %s standalone candidate ready for "
                      "\"%V\" (%s)", order->pqc_alg->name, &order->domain,
                      result);
    } else {
        ngx_log_error(level, order->log, 0,
                      "autocert: %s alternate %ui candidate ready for "
                      "\"%V\" (%s)", order->pqc_alg->name, variant,
                      &order->domain, result);
    }
    return rc;
}


static void
ngx_autocert_pqc_complete(ngx_autocert_order_t *order, ngx_int_t rc)
{
    ngx_cycle_t                *cycle = order->data;
    ngx_autocert_account_t     *acct = order->account;
    ngx_autocert_ca_state_t    *state;
    ngx_autocert_pqc_attempt_t *attempt;
    ngx_pool_t                 *pool;
    ngx_uint_t                  i = ngx_autocert_pqc_index - 1;
    ngx_uint_t                  due, verdict, action;
    time_t                      hold;
    ngx_autocert_conf_t         acf;

    state = &ngx_autocert_ca_states[ngx_autocert_pqc_ca];
    attempt = &state->pqc[i];

    if (order->refused) {
        attempt->backoff.next_eligible =
            ngx_time() + ngx_autocert_order_refusal_wait(order);
        goto done;
    }

    ngx_autocert_metrics_pq_order_done(cycle, &order->domain, rc);

    if (order->retry_after > state->pqc_retry_after) {
        state->pqc_retry_after = order->retry_after;
    }

    if (rc == NGX_ERROR && !order->pqc_created) {
        ngx_autocert_backoff_update(&attempt->backoff, i, 0);

    } else {
        /* PQC-11a: the stored snapshot, not this order's outcome, sets the
         * next check. A name still due afterwards (failed after creation,
         * not eligible, or issued inside its own window) takes a backoff
         * step, so neither a failing CA nor a tiny lifetime loops. */
        ngx_memzero(&acf, sizeof(ngx_autocert_conf_t));
        /* A failed conf read must not leave a stale due time. */
        attempt->next_due = 0;
        if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK) {
            verdict = NGX_AUTOCERT_PQC_DUE;
        } else {
            verdict = ngx_autocert_pqc_due(cycle, &acf,
                                           &((ngx_str_t *)
                                             state->entry->names->elts)[i],
                                           state->entry, attempt);
        }
        due = verdict != NGX_AUTOCERT_PQC_NOT_DUE;
        /* UNKNOWN after a successful order (transient snapshot read error)
         * is a HOLD: the retry is the UNKNOWN retry (next_due), not a
         * backoff step, so fails stays and next_eligible is only raised to
         * next_due (the pump gates on next_eligible alone). The pump orders
         * only on DUE, never on UNKNOWN, so no order loop is possible. Only
         * a recheck that proves the snapshot not due clears backoff;
         * everything else steps it. */
        action = ngx_autocert_pqc_backoff_action(rc == NGX_OK, verdict);
        if (action == NGX_AUTOCERT_PQC_BACKOFF_CLEAR) {
            ngx_autocert_backoff_update(&attempt->backoff, i, 1);
        } else if (action == NGX_AUTOCERT_PQC_BACKOFF_STEP) {
            ngx_autocert_backoff_update(&attempt->backoff, i, 0);
        } else {
            attempt->backoff.next_eligible =
                ngx_autocert_pqc_hold_eligible(attempt->backoff.next_eligible,
                                               attempt->next_due);
        }

        if (rc == NGX_DECLINED && due) {
            hold = ngx_time() + NGX_AUTOCERT_PQC_DECLINED_HOLD;
            if (hold > attempt->backoff.next_eligible) {
                attempt->backoff.next_eligible = hold;
            }
        }
    }

    /* As for a classical order, but the hold and its record are for this
     * algorithm only: the classical certificates of the name do not wait. */
    if ((rc == NGX_OK || order->cert_refused)
        && ngx_autocert_get_conf(cycle, &acf) == NGX_OK)
    {
        if (rc == NGX_OK) {
            ngx_autocert_refused_clear(cycle, &acf, &order->domain, 0,
                                       order->pqc_alg);
        } else {
            hold = ngx_autocert_refused_record(cycle, &acf, &order->domain, 0,
                                               order->pqc_alg);
            attempt->backoff.next_eligible =
                ngx_max(attempt->backoff.next_eligible, hold);
        }
    }

    ngx_log_error((rc == NGX_ERROR ? NGX_LOG_WARN : NGX_LOG_NOTICE),
                  order->log, 0, "autocert: %s order %s for \"%V\"",
                  order->pqc_alg->name,
                  rc == NGX_OK ? "validated"
                  : rc == NGX_DECLINED ? "not eligible" : "failed",
                  &order->domain);

done:

    ngx_autocert_order_free(order);

    if (ngx_autocert_pqc_paused == order) {
        pool = ngx_autocert_pqc_paused_pool;
        ngx_autocert_pqc_paused = NULL;
        ngx_autocert_pqc_paused_pool = NULL;

    } else {
        pool = ngx_autocert_order_pool;
        ngx_autocert_order = NULL;
        ngx_autocert_order_pool = NULL;
    }

    if (pool != NULL) {
        ngx_destroy_pool(pool);
    }

    ngx_autocert_account_settle(acct, rc);

    /* A certificate may have entered its renewal window while this lab order
     * ran. Classical work gets a fresh scan before the next PQ name. */
    ngx_autocert_sched_rescan();
    ngx_autocert_sched_pump(cycle);
}

/*
 * A6: build "<container>/<seg>" (the same directory the store writer /
 * freshness check / serve path already agree on) into `buf`, NUL-terminated.
 * `container` is store_path, or store_path "/live" in certbot mode (order.c
 * convention). Returns the length written, or 0 if it would not fit / the
 * segment is invalid.
 */
static size_t
ngx_autocert_runtime_dir(ngx_autocert_conf_t *acf, ngx_str_t *host,
    u_char *buf, size_t cap)
{
    u_char    seg_buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];
    ngx_str_t seg;
    size_t    need;
    u_char   *p;

    seg.data = seg_buf;
    seg.len = ngx_autocert_fs_segment(seg_buf, sizeof(seg_buf), host);
    if (seg.len == 0 || acf->path.len == 0) {
        return 0;
    }

    need = acf->path.len
         + (acf->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT
            ? sizeof("/live") - 1 : 0)
         + 1 /* "/" */ + seg.len;
    if (need >= cap) {
        return 0;
    }

    p = ngx_cpymem(buf, acf->path.data, acf->path.len);
    if (acf->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT) {
        p = ngx_cpymem(p, "/live", sizeof("/live") - 1);
    }
    *p++ = '/';
    p = ngx_cpymem(p, seg.data, seg.len);
    *p = '\0';

    return need;
}


/*
 * A refused certificate leaves nothing in the store that could date the hold
 * for an early chain end (ngx_autocert_renew_at()). These directories of the
 * store root have a file per name instead, with the time of the refusal. They
 * are not in the directory of the name: a first order has none, and an update
 * of the other key type would replace it. An ML-DSA algorithm has its own
 * directory, with its name after a dot.
 */
#define NGX_AUTOCERT_REFUSED_DIR      ".autocert-refused"
#define NGX_AUTOCERT_REFUSED_DIR_RSA  ".autocert-refused.rsa"
#define NGX_AUTOCERT_REFUSED_DIR_MAX  64
/* A new record until it is complete. No domain has a file name that starts with
 * a dot. */
#define NGX_AUTOCERT_REFUSED_TMP      ".tmp"


/* Open that directory, whose name goes in `dir`, and put the file name of
 * `name` in `seg`; -1 if there is none. */
static int
ngx_autocert_refused_dir(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg,
    u_char *dir, u_char *seg, ngx_uint_t create)
{
    int     pfd, dfd;
    size_t  len;
    u_char  path[NGX_MAX_PATH], *p;

    if (pqc_alg != NULL) {
        p = ngx_snprintf(dir, NGX_AUTOCERT_REFUSED_DIR_MAX - 1, "%s.%s",
                         NGX_AUTOCERT_REFUSED_DIR, pqc_alg->name);
    } else {
        p = ngx_snprintf(dir, NGX_AUTOCERT_REFUSED_DIR_MAX - 1, "%s",
                         ngx_http_autocert_keytype_is_rsa(key_type)
                         ? NGX_AUTOCERT_REFUSED_DIR_RSA
                         : NGX_AUTOCERT_REFUSED_DIR);
    }
    *p = '\0';

    len = ngx_autocert_fs_segment(seg, NGX_AUTOCERT_DOMAIN_SEG_MAX, name);
    if (len == 0 || acf->path.len == 0 || acf->path.len >= sizeof(path)) {
        return -1;
    }
    seg[len] = '\0';

    p = ngx_cpymem(path, acf->path.data, acf->path.len);
    *p = '\0';

    pfd = ngx_autocert_open_dir_path((const char *) path, 0, 0);
    if (pfd == -1) {
        return -1;
    }

    dfd = create
          ? ngx_autocert_mkdirat_secure(cycle, pfd, (char *) dir)
          : ngx_autocert_openat(pfd, (char *) dir,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

    /* Also a directory from an earlier start, which may not be flushed yet. */
    if (create && dfd != -1 && ngx_autocert_sync_dir(pfd) == -1) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_errno,
                      "autocert: flushing \"%V\" for \"%s\" failed",
                      &acf->path, dir);
    }
    (void) ngx_autocert_close(pfd);

    return dfd;
}


/* The end of the hold for a refusal at `at`: the same time, for the same
 * reason, as for a stored certificate whose chain ends early. */
static time_t
ngx_autocert_refused_end(ngx_autocert_conf_t *acf, time_t at)
{
    return at + NGX_AUTOCERT_CHAIN_HOLD
                * (time_t) (acf->cert_key_types != NULL
                            ? acf->cert_key_types->nelts : 1);
}


/* When the hold after a refused certificate ends, 0 if there is none. A file
 * that cannot be read or has a time in the future holds nothing. */
static time_t
ngx_autocert_refused_until(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    int                  dfd, fd;
    u_char               dir[NGX_AUTOCERT_REFUSED_DIR_MAX];
    u_char               seg[NGX_AUTOCERT_DOMAIN_SEG_MAX + 1];
    u_char               buf[NGX_TIME_T_LEN];
    time_t               at, until, now = ngx_time();
    ssize_t              n = -1;
    ngx_autocert_stat_t  st;

    dfd = ngx_autocert_refused_dir(cycle, acf, name, key_type, pqc_alg, dir,
                                   seg, 0);
    if (dfd == -1) {
        return 0;
    }

    fd = ngx_autocert_openat(dfd, (char *) seg, NGX_AUTOCERT_MARKER_OPEN_READ);
    (void) ngx_autocert_close(dfd);
    if (fd == -1) {
        return 0;
    }

    if (ngx_autocert_fstat(fd, &st) == 0 && S_ISREG(st.st_mode)
        && st.st_size > 0 && st.st_size <= (off_t) sizeof(buf))
    {
        n = ngx_autocert_read(fd, buf, sizeof(buf));
    }
    (void) ngx_autocert_close(fd);

    at = n > 0 ? ngx_atotm(buf, (size_t) n) : NGX_ERROR;
    if (at <= 0 || at > now) {
        return 0;
    }

    until = ngx_autocert_refused_end(acf, at);
    if (until <= now) {
        return 0;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, cycle->log, 0,
                   "autocert: \"%V\" waits until %T after a refused "
                   "certificate", name, until);
    return until;
}


/* Write the time `at` to the record `name`; 0 on failure, which keeps the
 * record that is there. The new one is flushed before the rename, so after a
 * crash the name has the old record or the whole new one, and the directory
 * after it. If only that last flush fails, a power loss may bring the old one
 * back; the record in place counts. Windows has no directory flush. */
static ngx_uint_t
ngx_autocert_refused_write(ngx_log_t *log, int dfd, const char *name,
    time_t at)
{
    int                  fd;
    u_char               buf[NGX_TIME_T_LEN], *p;
    ngx_uint_t           ok;
    ngx_autocert_stat_t  st;

    /* As for the runtime marker: only a plain file with one link. */
    if (ngx_autocert_fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
            return 0;
        }

    } else if (ngx_errno != NGX_ENOENT) {
        return 0;
    }

    /* A crash may have left one. */
    (void) ngx_autocert_unlinkat(dfd, NGX_AUTOCERT_REFUSED_TMP, 0);

    fd = ngx_autocert_openat_mode(dfd, NGX_AUTOCERT_REFUSED_TMP,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) {
        return 0;
    }

    p = ngx_snprintf(buf, sizeof(buf), "%T", at);
    ok = ngx_autocert_write(fd, buf, p - buf) == p - buf
         && ngx_autocert_fsync(fd) == 0;
    if (ngx_autocert_close(fd) != 0) {
        ok = 0;
    }

    if (ok) {
#if (NGX_WIN32)
        ok = ngx_autocert_renameat2(dfd, NGX_AUTOCERT_REFUSED_TMP, dfd, name, 0)
             == NGX_OK;
#else
        ok = renameat(dfd, NGX_AUTOCERT_REFUSED_TMP, dfd, name) == 0;
#endif
    }

    if (!ok) {
        (void) ngx_autocert_unlinkat(dfd, NGX_AUTOCERT_REFUSED_TMP, 0);

    } else if (ngx_autocert_sync_dir(dfd) == -1) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "autocert: flushing the directory of the refusal record "
                      "\"%s\" failed", name);
    }

    return ok;
}


/* Record that the certificate for `name` was refused now. Returns the end of
 * the hold; without the file only this process knows it. */
static time_t
ngx_autocert_refused_record(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    int         dfd;
    u_char      dir[NGX_AUTOCERT_REFUSED_DIR_MAX];
    u_char      seg[NGX_AUTOCERT_DOMAIN_SEG_MAX + 1];
    time_t      now = ngx_time();
    time_t      until = ngx_autocert_refused_end(acf, now);
    ngx_uint_t  ok = 0;

    dfd = ngx_autocert_refused_dir(cycle, acf, name, key_type, pqc_alg, dir,
                                   seg, 1);
    if (dfd != -1) {
        ok = ngx_autocert_refused_write(cycle->log, dfd, (char *) seg, now);
        (void) ngx_autocert_close(dfd);
    }

    if (ok) {
        ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                      "autocert: the CA issued a certificate for \"%V\" that "
                      "was refused; the next order waits until %T to stay "
                      "within the limits of the CA. To order sooner, repair "
                      "the cause, remove \"%V/%s/%s\"%s and restart",
                      name, until, &acf->path, dir, seg,
                      pqc_alg == NULL && acf->shared != NULL
                      ? " and the retry hold in the shared store" : "");
    } else {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: the CA issued a certificate for \"%V\" that "
                      "was refused; the next order waits until %T, but that "
                      "cannot be stored and a restart will order again",
                      name, until);
    }

    return until;
}


/* A usable certificate has come: forget the last refusal. */
static void
ngx_autocert_refused_clear(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    int     dfd;
    u_char  dir[NGX_AUTOCERT_REFUSED_DIR_MAX];
    u_char  seg[NGX_AUTOCERT_DOMAIN_SEG_MAX + 1];

    dfd = ngx_autocert_refused_dir(cycle, acf, name, key_type, pqc_alg, dir,
                                   seg, 0);
    if (dfd == -1) {
        return;
    }

    if (ngx_autocert_unlinkat(dfd, (char *) seg, 0) == -1
        && ngx_errno != NGX_ENOENT)
    {
        ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                      "autocert: cannot remove the record of a refused "
                      "certificate for \"%V\"", name);
    }

    (void) ngx_autocert_close(dfd);
}


/*
 * A6 persist (write side): after a runtime host is successfully issued, drop a
 * small marker file <container>/<seg>/.autocert-runtime containing the literal
 * (pre fs-segment-mangling) host bytes. On a real process restart the shm zone
 * is fresh/empty (unlike a single-process reload, which inherits the old
 * segment) — ngx_autocert_runtime_seed() reads these markers back at boot to
 * reconstruct ISSUED nodes so the scheduler's renewal walk and the A4 serve
 * gate keep working for a name the shm zone would otherwise have forgotten.
 * Best-effort: a write failure only means a slower re-request via label
 * re-discovery, not data loss (the cert itself is safely on disk already).
 */
static void
ngx_autocert_runtime_marker_write(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *host)
{
    u_char                dir[NGX_MAX_PATH];
    size_t                dlen;
    int                   dfd, fd;
    ssize_t               n;
    ngx_err_t             err;
    ngx_autocert_stat_t   st;

    dlen = ngx_autocert_runtime_dir(acf, host, dir, sizeof(dir));
    if (dlen == 0) {
        return;
    }
    dir[dlen] = '\0';

    /*
     * Pin the per-host cert directory itself (every ancestor component walked
     * with O_NOFOLLOW|O_DIRECTORY by ngx_autocert_open_dir_path — same fd-pin
     * discipline as the store writer), then create/open the marker leaf
     * relative to that pinned fd with an explicit mode and O_NOFOLLOW so a
     * pre-planted symlink/FIFO/device at the leaf can't be followed or opened
     * in a mode that blocks (Codex A6 audit: the shared open-file helper takes
     * no mode arg, so O_CREAT through it left permissions undefined pending a
     * later fchmod race).
     */
    dfd = ngx_autocert_open_dir_path((const char *) dir, 0, 0);
    if (dfd == -1) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, ngx_errno,
                      "autocert: A6 failed to pin store dir for \"%V\" "
                      "(restart will not remember this name)", host);
        return;
    }

    /*
     * O_NONBLOCK is REQUIRED, and O_TRUNC must NOT be set here.
     *
     * O_NOFOLLOW rejects a symlink at the leaf, but it does NOT stop us opening
     * a FIFO that was planted there directly. Opening a FIFO O_WRONLY blocks in
     * openat() until a reader appears (POSIX), so the S_ISREG check below would
     * never be reached: the sole ACME driver event loop — and this nginx worker
     * — would wedge indefinitely after a successful runtime issuance.
     * O_NONBLOCK makes that open fail fast with ENXIO instead (and is harmless
     * on a regular file, where it has no effect on the write path).
     *
     * O_TRUNC is likewise deferred: it acts BEFORE we can fstat the fd, so it
     * would let a hostile leaf be truncated before we established it is a
     * regular file. We open, verify the type, and only then ftruncate the
     * pinned fd.
     */
    fd = ngx_autocert_openat_mode(dfd, NGX_AUTOCERT_RUNTIME_MARKER,
                NGX_AUTOCERT_MARKER_OPEN_WRITE, 0644);
    err = (fd == -1) ? ngx_errno : 0;
    (void) ngx_autocert_close(dfd);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, err,
                      "autocert: A6 failed to write runtime marker for \"%V\" "
                      "(restart will not remember this name)", host);
        return;
    }

    /* Only ever write into a regular file, and only one with a single link — a
     * hard link to someone else's file must not be truncated through this fd.
     */
    if (ngx_autocert_fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)
        || st.st_nlink != 1)
    {
        (void) ngx_autocert_close(fd);
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                      "autocert: A6 refusing non-regular runtime marker path "
                      "for \"%V\"", host);
        return;
    }

    /* now that the fd is known to be a plain, single-linked regular file */
    if (ngx_autocert_ftruncate(fd, 0) == -1) {
        err = ngx_errno;
        (void) ngx_autocert_close(fd);
        ngx_log_error(
            NGX_LOG_ERR, cycle->log, err,
            "autocert: A6 failed to truncate runtime marker for \"%V\"", host );
        return;
    }

    n = ngx_autocert_write(fd, host->data, host->len);
    if (n != (ssize_t) host->len) {
        /* a short write sets no error code */
        ngx_log_error(NGX_LOG_ERR, cycle->log, n == -1 ? ngx_errno : 0,
                      "autocert: A6 short/failed write of runtime marker "
                      "for \"%V\"", host);
    }

    (void) ngx_autocert_close(fd);
}


/*
 * A6 persist (GC side): remove the runtime marker of a host the idle-TTL GC
 * just evicted from the requests shm zone. Leaving the marker behind would
 * resurrect the evicted node as ISSUED on the next true restart
 * (ngx_autocert_runtime_seed reads markers back at boot), un-doing the
 * eviction. The cert files themselves are NOT touched — they are harmless
 * without a registry node (the A4 serve gate no longer admits the SNI) and
 * a re-learned host reuses them via the freshness check.
 *
 * Best-effort: same fd-pin discipline as the writer (every ancestor walked
 * O_NOFOLLOW|O_DIRECTORY), unlinkat() relative to the pinned dir fd. ENOENT
 * is silent (nothing to clean); other failures are logged and the marker is
 * re-seen by the next GC pass's eviction of the re-seeded node.
 */
static void
ngx_autocert_runtime_marker_remove(ngx_cycle_t *cycle,
    ngx_autocert_conf_t *acf, ngx_str_t *host)
{
    u_char  dir[NGX_MAX_PATH];
    size_t  dlen;
    int     dfd;

    dlen = ngx_autocert_runtime_dir(acf, host, dir, sizeof(dir));
    if (dlen == 0) {
        return;
    }
    dir[dlen] = '\0';

    dfd = ngx_autocert_open_dir_path((const char *) dir, 0, 0);
    if (dfd == -1) {
        return;                 /* no per-host dir => no marker to remove */
    }

    if (ngx_autocert_unlinkat(dfd, NGX_AUTOCERT_RUNTIME_MARKER, 0) == -1
        && ngx_errno != NGX_ENOENT)
    {
        ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                      "autocert: failed to remove runtime marker for evicted "
                      "\"%V\" (restart may resurrect it)", host);
    }

    (void) ngx_autocert_close(dfd);
}


static void
ngx_autocert_runtime_seed_step(ngx_event_t *ev);


/*
 * Chunk size: entries processed per event-loop tick before yielding.
 *
 * Each entry costs a handful of syscalls (openat x2, fstat, read, close x2)
 * plus an shm rbtree lookup. 64 keeps a tick's worst case bounded on a worker
 * that is simultaneously serving requests, while still amortising the
 * timer-dispatch overhead over enough entries that a large store does not
 * cost one tick per name.
 */
#define NGX_AUTOCERT_SEED_CHUNK   64


/*
 * Read one store entry's runtime marker. Pure syscall contract, factored out
 * of the chunk loop so the resumable walk's per-entry decision can be unit
 * tested against a real on-disk store without standing up a cycle, an shm
 * zone or the event loop (ci/tests/unit/test_seed_chunk.c slices exactly this
 * function plus NGX_AUTOCERT_SEED_CHUNK).
 *
 * `cfd` is the pinned store-container fd; `name` is a readdir entry name.
 * On success fills *host from `buf` (caller-owned,
 * NGX_AUTOCERT_REQUEST_NAME_MAX bytes) and returns NGX_OK. Returns
 * NGX_DECLINED for every "not a runtime entry" case — dotfile,
 * non-directory, missing/!regular/mis-sized marker, short read. These are
 * skips, not errors: A6 is best-effort.
 */
static ngx_int_t
ngx_autocert_seed_read_marker(int cfd, const char *name, u_char *buf,
    ngx_str_t *host)
{
    int                  dfd, mfd;
    ssize_t              n;
    ngx_autocert_stat_t  mst;

    if (name[0] == '.') {
        return NGX_DECLINED;             /* ".", "..", any dotfile entry */
    }

    /* O_NOFOLLOW: a symlinked entry can't be used to read a marker from
     * outside the pinned store dir. Non-directory entries fail harmlessly.
     */
    dfd = ngx_autocert_openat(cfd, name,
                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd == -1) {
        return NGX_DECLINED;
    }

    /*
     * O_NONBLOCK so a planted FIFO can't block worker-0 init while it
     * holds the driver singleton lock (Codex A6 audit); the immediate
     * fstat()+S_ISREG check below then refuses anything that isn't a
     * plain file before reading (a FIFO opened O_NONBLOCK|O_RDONLY with
     * no writer would otherwise return EOF/short-read, not hang — the
     * type check is the actual gate, O_NONBLOCK just removes the hang
     * as a possibility even before that check runs).
     */
    mfd = ngx_autocert_openat(dfd, NGX_AUTOCERT_RUNTIME_MARKER,
                 NGX_AUTOCERT_MARKER_OPEN_READ);
    if (mfd == -1) {
        (void) ngx_autocert_close(dfd);
        return NGX_DECLINED;  /* not a runtime dir (or config-only) */
    }

    if (ngx_autocert_fstat(mfd, &mst) == -1 || !S_ISREG(mst.st_mode)
        || mst.st_size <= 0
        || (size_t) mst.st_size > NGX_AUTOCERT_REQUEST_NAME_MAX)
    {
        (void) ngx_autocert_close(mfd);
        (void) ngx_autocert_close(dfd);
        return NGX_DECLINED;             /* not a plain, right-sized marker */
    }

    n = ngx_autocert_read(mfd, buf, NGX_AUTOCERT_REQUEST_NAME_MAX);
    (void) ngx_autocert_close(mfd);
    (void) ngx_autocert_close(dfd);

    if (n <= 0 || (size_t) n != (size_t) mst.st_size) {
        return NGX_DECLINED;   /* short read / raced truncate: ignore */
    }

    host->data = buf;
    host->len = (size_t) n;

    return NGX_OK;
}


/*
 * Per-entry sink for the chunk walk. Returns NGX_OK when the entry was
 * consumed and NGX_DECLINED when it was skipped; the walk treats both the
 * same (it only advances), so the distinction exists for the caller's own
 * bookkeeping and for tests that need to observe which entries reached the
 * sink. `ctx` is the caller's opaque state.
 */
typedef ngx_int_t (*ngx_autocert_seed_entry_pt)(void *ctx, ngx_str_t *host);


/*
 * Advance the seed walk's readdir cursor by at most `budget` entries,
 * handing every entry that carries a valid runtime marker to `handler`.
 *
 * THIS IS THE CHUNK LOOP ITSELF — the cursor discipline whose failure modes
 * (an entry dropped at a chunk boundary, an exhaustion check that eats the
 * last entry of a chunk, a cursor that fails to resume) are the correctness
 * risk chunking introduces. It is factored out of
 * ngx_autocert_runtime_seed_step() precisely so it can be sliced into
 * ci/tests/unit/test_seed_chunk.c and executed by the unit suite: everything
 * here depends only on syscalls, ngx_str and ngx_autocert_seed_read_marker(),
 * with the cycle-bound per-entry decisions (name_is_config / name_due /
 * requests_ensure / set_state) living behind `handler` in the caller.
 *
 * `dh` is the live DIR* carrying the resume cursor and `cfd` the pinned
 * store-container fd it was opened over; neither is closed here — release is
 * ngx_autocert_runtime_seed_stop()'s job on every exit path.
 *
 * Returns NGX_DONE when readdir() exhausted the enumeration cleanly (the
 * caller must stop and release the walk), NGX_ERROR when readdir() failed
 * mid-walk (same release obligation, but the caller should LOG first — a
 * failed enumeration otherwise truncates the seed with no operator-visible
 * signal), and NGX_AGAIN when the budget was spent with entries still
 * pending (the caller must yield and resume from this cursor).
 *
 * ngx_autocert_readdir() returns NULL for BOTH clean exhaustion and a genuine
 * enumeration error on both platform arms; the two are told apart by
 * ngx_autocert_readdir_err(dh), the shim's EXPLICIT per-handle error channel
 * (0 = clean end-of-directory, nonzero = genuine failure), read immediately
 * after a NULL return.
 *
 * That channel exists instead of an ambient-global check because the ambient
 * state cannot answer the question portably. On win32 ngx_errno is
 * GetLastError(), and the shim's own entry loop skips malformed and
 * unrepresentable names with `continue` after WideCharToMultiByte() has
 * already set LastError — so a clean end-of-directory arrives with a nonzero
 * global, and no amount of clearing at THIS call site can help, because the
 * clobber happens inside ngx_autocert_readdir() after the clear. Each arm
 * instead reports its own verdict: win32 latches it in dh->err on every
 * NULL-returning path, POSIX clears errno inside the shim immediately before
 * readdir(3) (whose "untouched at EOF, set on failure" contract is real) so
 * the value can only have come from that call. Either way the marker read's
 * openat/fstat/read/close can no longer be mistaken for this readdir()'s
 * failure. See ngx_autocert_win32.h § ngx_autocert_readdir_err().
 *
 * `buf` is caller-owned scratch of NGX_AUTOCERT_REQUEST_NAME_MAX bytes that
 * backs the ngx_str_t handed to `handler`; it is not retained past the call.
 */
static ngx_int_t
ngx_autocert_seed_walk_chunk(ngx_autocert_dir_t *dh, int cfd,
    ngx_uint_t budget, u_char *buf, ngx_autocert_seed_entry_pt handler,
    void *ctx)
{
    ngx_str_t              host;
    ngx_uint_t             processed;
    ngx_autocert_dirent_t *de;

    for (processed = 0; processed < budget; processed++) {

        de = ngx_autocert_readdir(dh);
        if (de == NULL) {
            /* Explicit channel, never the ambient global: see above. */
            return (ngx_autocert_readdir_err(dh) == 0) ? NGX_DONE : NGX_ERROR;
        }

        if (ngx_autocert_seed_read_marker(cfd, de->d_name, buf, &host)
            != NGX_OK)
        {
            continue;                    /* not a runtime entry: skip */
        }

        (void) handler(ctx, &host);
    }

    return NGX_AGAIN;                    /* budget spent, entries pending */
}


/*
 * A6 seed walk state, module-scoped because it must survive across ticks.
 *
 * `dh` is the live DIR* mid-walk and is the ONLY owner of the store-container
 * fd (ngx_autocert_closedir closes the fd handed to ngx_autocert_fdopendir —
 * ngx_autocert_shared.h § Store-scan directory enumeration). `dh != NULL` is
 * therefore exactly the "a walk is in flight" predicate, and every exit path
 * — completion, shutdown, error, re-entry and process teardown — routes
 * through ngx_autocert_runtime_seed_stop() so the fd cannot leak.
 */
static ngx_autocert_dir_t          *ngx_autocert_seed_dh;
static int                          ngx_autocert_seed_cfd = -1;
static ngx_event_t                  ngx_autocert_seed_event;
static ngx_uint_t                   ngx_autocert_seed_key_type;


/*
 * Release the walk. Idempotent, and safe to call when no walk is in flight.
 * Removes the posted resume event first so a stop from inside teardown cannot
 * leave an event pointing at a freed cycle, then drops the DIR* (which closes
 * cfd).
 */
static void
ngx_autocert_runtime_seed_stop(void)
{
    if (ngx_autocert_seed_event.posted) {
        ngx_delete_posted_event(&ngx_autocert_seed_event);
    }

    if (ngx_autocert_seed_dh != NULL) {
        (void) ngx_autocert_closedir(ngx_autocert_seed_dh);
        ngx_autocert_seed_dh = NULL;
        ngx_autocert_seed_cfd = -1;      /* closedir() already closed it */
    }
}


/*
 * A6 persist (read side): rebuild of the requests shm zone from on-disk
 * markers. Called from ngx_autocert_driver_init_process() on every
 * init_process (boot, and on every master+workers reload that spawns a new
 * worker), and from ngx_autocert_relock_handler() after a worker-0 handoff or
 * graceful reload (USR2 upgrade) takes the lock. On a SIGHUP reload this
 * process has already inherited the live shm segment, so the seed is a no-op
 * for names still present in config but re-inserts any markers whose hosts
 * were dropped from config and then auto-restored by new label events. After a
 * USR2 upgrade the new master maps a fresh shm zone, so the seed is a full
 * rebuild there.
 *
 * WHY THIS IS NOT GATED TO FIRST BOOT. The obvious "optimisation" — run the
 * scan only on true first boot and skip it on the relock/reload paths — is
 * WRONG, for the reason the paragraph above states: after a USR2 binary
 * upgrade the new master maps a FRESH shm zone, so the seed reached via
 * ngx_autocert_relock_handler() is a full rebuild, not a redundant repeat of
 * a boot scan. Gating it would silently drop the entire requests-zone state
 * across every USR2 upgrade. The cost is addressed by bounding the walk
 * instead (below), which is free of that correctness risk.
 *
 * For each top-level directory entry in the store container that carries the
 * marker: read the literal host, skip it if a config name now covers it (the
 * config sweep owns it), otherwise re-insert it as ISSUED if a valid fullchain
 * is still on disk (even when renewal is due), or drop the stale marker
 * (cert expired/missing while the process was down — a fresh label event will
 * re-request it; there is nothing safe to seed for a nonexistent cert).
 *
 * Failure anywhere (open/read/enumerate) is logged and skipped per-entry —
 * A6 is a best-effort warm start, never a hard boot dependency.
 *
 * CHUNKED (audit MINOR/Performance). This used to run the whole readdir walk
 * synchronously, inline on worker 0's event loop, from BOTH callers. On a
 * large multi-tenant store that stalls worker 0 at exactly the moment an
 * operator reloads. It now processes at most NGX_AUTOCERT_SEED_CHUNK entries
 * per event-loop iteration and yields with a posted-next event, resuming from
 * the live DIR* cursor. A 0 ms timer does not yield: a handler that re-adds one
 * is expired again in the same ngx_event_expire_timers() pass. The posted-next
 * queue runs after the next poll, without the delay a 1 ms timer would add to
 * every chunk and without depending on the cached clock. A posted event does
 * not keep an exiting worker alive; the teardown paths remove it.
 * Per-entry decisions, their ordering-independence and their logging are
 * byte-identical to the one-shot walk — only WHEN each entry is visited
 * changes.
 *
 * RE-ENTRANCY POLICY: RESTART. A second seed request while one is in flight
 * (init_process then a relock, or a master_process-off reload) aborts and
 * releases the in-flight walk and starts a fresh one. Restart, not ignore:
 * the second request may be a post-USR2 fresh-zone map whose rebuild the
 * first walk's older cursor would only partially cover, and the seed is
 * idempotent (ensure()+set_state() only fill or confirm gaps), so re-walking
 * from the top is always safe and never double-counts. Ignoring would risk an
 * incomplete zone; queueing would buy nothing a restart does not.
 *
 * ARM ORDERING POLICY. Callers seed then immediately arm, and MUST NOT chain
 * the arm behind the seed's completion. The seed is a best-effort warm start,
 * never a hard boot dependency, so delaying the driver's arm until a large
 * store finishes enumerating would convert a performance fix into a behaviour
 * regression — converting the stall from the event loop to the driver's start
 * time (which this change exists to remove). The seed continues in the
 * background across ticks; the driver's arm and kick timer work independent
 * of it.
 */
static void
ngx_autocert_runtime_seed(ngx_cycle_t *cycle)
{
    ngx_autocert_conf_t   acf;
    u_char                container[NGX_MAX_PATH];
    u_char                *p;
    size_t                content_len;
    int                   cfd;

    /* Re-entrancy: drop any walk still in flight before starting a new one
     * (policy + rationale in the docblock above). This also releases the old
     * DIR* + fd, so the restart cannot leak the first walk's descriptor. */
    ngx_autocert_runtime_seed_stop();

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK
        || acf.requests_zone == NULL
        || acf.path.len == 0)
    {
        return;
    }

    content_len = acf.path.len
         + (acf.store == NGX_HTTP_AUTOCERT_STORE_CERTBOT
            ? sizeof("/live") - 1 : 0);
    if (content_len >= sizeof(container)) {
        return;
    }
    p = ngx_cpymem(container, acf.path.data, acf.path.len);
    if (acf.store == NGX_HTTP_AUTOCERT_STORE_CERTBOT) {
        p = ngx_cpymem(p, "/live", sizeof("/live") - 1);
    }
    *p = '\0';

    cfd = ngx_autocert_open_dir_path((const char *) container, 0, 0);
    if (cfd == -1) {
        return;                          /* no store yet: nothing to seed */
    }

    ngx_autocert_seed_dh = ngx_autocert_fdopendir(cfd);
    if (ngx_autocert_seed_dh == NULL) {
        /* fdopendir() failure does NOT transfer ownership (shared.h contract):
         * we still own cfd and must close it ourselves. */
        (void) ngx_autocert_close(cfd);
        return;
    }
    ngx_autocert_seed_cfd = cfd;

    /*
     * The key type is read once, here, rather than per tick: it selects which
     * key's fullchain ngx_autocert_name_due() consults, and re-deriving it
     * mid-walk from a config that changed under us would make the walk's
     * decisions depend on WHERE the reload landed in the enumeration. Pinning
     * it keeps the chunked walk's outcome ordering-independent, which is the
     * invariant the one-shot walk had for free.
     */
    ngx_autocert_seed_key_type =
        (acf.cert_key_types != NULL && acf.cert_key_types->nelts > 0)
      ? ((ngx_uint_t *) acf.cert_key_types->elts)[0]
      : NGX_HTTP_AUTOCERT_KEY_P256;

    ngx_memzero(&ngx_autocert_seed_event, sizeof(ngx_event_t));
    ngx_autocert_seed_event.handler = ngx_autocert_runtime_seed_step;
    ngx_autocert_seed_event.data = cycle;
    ngx_autocert_seed_event.log = cycle->log;

    /*
     * Run the first chunk inline rather than only posting the event. On a small
     * store (the overwhelmingly common case) the whole walk then completes
     * before this function returns, exactly as the one-shot version did — no
     * behavioural change and no wasted event dispatch. Only a store larger
     * than one chunk pays for a yield.
     */
    ngx_autocert_runtime_seed_step(&ngx_autocert_seed_event);
}


/*
 * Per-entry seed decision: the cycle-bound half of the old inline chunk loop,
 * now reached through ngx_autocert_seed_walk_chunk()'s handler hook. Every
 * decision, its ordering and its logging are byte-identical to the inline
 * version — only the call path changed.
 */
typedef struct {
    ngx_cycle_t          *cycle;
    ngx_autocert_conf_t  *acf;
} ngx_autocert_seed_ctx_t;


static ngx_int_t
ngx_autocert_seed_restore_entry(void *data, ngx_str_t *host)
{
    ngx_autocert_seed_ctx_t  *ctx = data;

    ngx_cycle_t          *cycle = ctx->cycle;
    ngx_autocert_conf_t  *acf = ctx->acf;
    ngx_int_t             rc;
    ngx_uint_t            available;

    if (ngx_autocert_name_is_config(host, NULL)) {
        return NGX_DECLINED;             /* config sweep owns it now */
    }

    (void) ngx_autocert_name_check(cycle, acf, host,
                                  ngx_autocert_seed_key_type, &available,
                                  NULL, NULL, NULL, NULL, NULL);
    if (!available) {
        /* Cert missing/invalid/expired while the process was down. A valid
         * leaf inside the renewal window remains available. Nothing valid to
         * seed; do not fabricate an ISSUED state. Next label-autoconf
         * discovery re-enqueues it via a fresh ensure(). */
        return NGX_DECLINED;
    }

    /* REQ_UNKNOWN means the insert did not happen (bad zone/host), and
     * REQ_DENIED is terminal — in neither case is there a node to move to
     * ISSUED, so claiming a restore would be fail-open. Only log the
     * restore once set_state() has actually committed it. */
    rc = ngx_autocert_requests_ensure(acf->requests_zone, host);
    if (rc == NGX_AUTOCERT_REQ_UNKNOWN || rc == NGX_AUTOCERT_REQ_DENIED) {
        return NGX_DECLINED;
    }

    /* The zone outlives a reload: a host it already serves needs no restore,
     * which would end the retry hold of a failed renewal. */
    if (ngx_autocert_requests_available(acf->requests_zone, host)) {
        return NGX_DECLINED;
    }

    if (ngx_autocert_requests_set_state(acf->requests_zone, host,
                                        NGX_AUTOCERT_REQ_ISSUED, 0)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                      "autocert: A6 could not restore runtime name \"%V\"",
                      host);
        return NGX_DECLINED;
    }

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "autocert: A6 restored runtime name \"%V\" from disk",
                  host);

    return NGX_OK;
}


/*
 * One chunk of the A6 seed walk. Processes up to NGX_AUTOCERT_SEED_CHUNK
 * entries from the live DIR* cursor, then either posts itself for the next
 * event-loop iteration (more entries pending) or stops and releases the walk
 * (enumeration exhausted).
 */
static void
ngx_autocert_runtime_seed_step(ngx_event_t *ev)
{
    ngx_cycle_t             *cycle = ev->data;
    ngx_autocert_conf_t      acf;
    ngx_autocert_seed_ctx_t  ctx;
    u_char                   hostbuf[NGX_AUTOCERT_REQUEST_NAME_MAX];

    if (ngx_autocert_seed_dh == NULL) {
        return;                          /* no walk in flight (stale event) */
    }

    /*
     * Shutdown aborts the walk and releases the DIR* + fd. The seed is a
     * best-effort warm start, so there is nothing to finish on the way out —
     * and holding a descriptor open while the worker exits is the leak this
     * guard exists to prevent. Mirrors ngx_autocert_relock_handler's guard.
     */
    if (ngx_quit || ngx_terminate || ngx_exiting) {
        ngx_autocert_runtime_seed_stop();
        return;
    }

    /*
     * Re-fetch the config every tick instead of carrying the stack copy the
     * one-shot walk used: acf.path / acf.requests_zone point into cycle-owned
     * memory, and a cycle that retires between ticks would leave a stale copy
     * dangling. A conf that has gone away (or lost its zone) means there is
     * nothing left to seed into — abort rather than write through a pointer
     * whose backing may already be freed.
     */
    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK
        || acf.requests_zone == NULL
        || acf.path.len == 0)
    {
        ngx_autocert_runtime_seed_stop();
        return;
    }

    ctx.cycle = cycle;
    ctx.acf = &acf;

    {
        ngx_int_t  wrc;

        wrc = ngx_autocert_seed_walk_chunk(ngx_autocert_seed_dh,
                                            ngx_autocert_seed_cfd,
                                            NGX_AUTOCERT_SEED_CHUNK, hostbuf,
                                            ngx_autocert_seed_restore_entry,
                                            &ctx);
        if (wrc == NGX_ERROR) {
            /* Genuine enumeration failure, distinct from clean exhaustion
             * (see ngx_autocert_seed_walk_chunk()'s comment). A6 is
             * best-effort, so this stops the walk rather than aborting
             * issuance -- but it must be operator-visible: a silent NGX_DONE
             * here would truncate the seed with no signal that anything went
             * wrong. */
            ngx_log_error(NGX_LOG_ERR, cycle->log,
                          ngx_autocert_readdir_err(ngx_autocert_seed_dh),
                          "autocert: A6 store enumeration failed mid-walk, "
                          "seed stopped early");
            ngx_autocert_runtime_seed_stop();
            return;
        }

        if (wrc == NGX_DONE) {
            ngx_autocert_runtime_seed_stop();   /* enumeration exhausted */
            return;
        }
    }

    /*
     * Chunk budget spent with entries still pending: yield to the event loop
     * and resume from the DIR* cursor on the next loop iteration, after I/O
     * has been polled and timers expired.
     */
    ngx_post_event(&ngx_autocert_seed_event, &ngx_posted_next_events);
}


#if (NGX_WIN32)
/*
 * W9/B2 — win32 named-mutex singleton gate, DESIGN-win32-store-io.md § W2.
 * `dfd` is the already-open store dir fd (still owned by the caller — this
 * function neither closes nor duplicates it). Returns NGX_OK if this process
 * now holds (or already held) the singleton, NGX_AGAIN if another process
 * holds it (caller falls back to the existing relock-timer retry, same as
 * the POSIX EAGAIN path), NGX_ERROR on a hard failure.
 *
 * The wait-result -> verdict mapping (including the WAIT_ABANDONED ==
 * success rule) lives in ngx_autocert_shared.h's
 * ngx_autocert_win32_mutex_wait_verdict() so it has a Linux unit test; this
 * function is the thin orchestration around it that only compiles on win32
 * (CreateMutexW / WaitForSingleObject / GetFinalPathNameByHandleW are not
 * available to unit-test directly on Linux).
 */
static ngx_int_t
ngx_autocert_win32_driver_trylock(int dfd, ngx_log_t *log)
{
    char       *canon;
    char        name[64];
    wchar_t     wname[64];
    ngx_int_t   verdict;
    DWORD       wait_rc;
    HANDLE      h;
    ngx_err_t   err;
    int         n, rc;

    if (ngx_autocert_win32_mutex != NULL) {
        return NGX_OK;                      /* already held by this process */
    }

    canon = ngx_autocert_win32_canon_store_path(dfd, log);
    if (canon == NULL) {
        err = ngx_errno;
        ngx_log_error(NGX_LOG_ERR,
                      ngx_autocert_lock_log(log,
                          NGX_AUTOCERT_LOCK_MUTEX_PATH, err), err,
                      "autocert: could not canonicalize store dir path "
                      "for singleton mutex name");
        return NGX_ERROR;
    }

    rc = ngx_autocert_win32_singleton_name(canon, name, sizeof(name));
    err = ngx_errno;                        /* ngx_free() can change it */
    ngx_free(canon);

    if (rc != 0) {
        ngx_log_error(NGX_LOG_ERR,
                      ngx_autocert_lock_log(log,
                          NGX_AUTOCERT_LOCK_MUTEX_NAME, err), err,
                      "autocert: could not build singleton mutex name");
        return NGX_ERROR;
    }

    n = MultiByteToWideChar(CP_UTF8, 0, name, -1, wname,
                             (int) (sizeof(wname) / sizeof(wname[0])));
    if (n <= 0) {
        err = GetLastError();
        ngx_log_error(NGX_LOG_ERR,
                      ngx_autocert_lock_log(log,
                          NGX_AUTOCERT_LOCK_MUTEX_UTF16, err), 0,
                      "autocert: could not convert singleton mutex name "
                      "\"%s\" to UTF-16, GetLastError=%ui",
                      name, (ngx_uint_t) err);
        return NGX_ERROR;
    }

    h = ngx_autocert_win32_mutex_open_and_wait(wname, &wait_rc);
    if (h == NULL) {
        err = ngx_errno;
        ngx_log_error(NGX_LOG_ERR,
                      ngx_autocert_lock_log(log,
                          NGX_AUTOCERT_LOCK_MUTEX_CREATE, err), err,
                      "autocert: CreateMutexW(\"%s\") failed", name);
        return NGX_ERROR;
    }

    verdict = ngx_autocert_win32_mutex_wait_verdict((uint32_t) wait_rc);

    if (verdict == NGX_AGAIN) {
        /* Not acquired: close now — the static must reflect actual
         * ownership, and a not-owned handle must not linger. */
        CloseHandle(h);
        return NGX_AGAIN;
    }

    if (verdict == NGX_ERROR) {
        err = GetLastError(); /* save BEFORE CloseHandle, which can
                               * overwrite the thread's last-error */

        CloseHandle(h);
        ngx_log_error(NGX_LOG_ERR,
                      ngx_autocert_lock_log(log,
                          NGX_AUTOCERT_LOCK_MUTEX_WAIT, err), 0,
                      "autocert: WaitForSingleObject on singleton mutex "
                      "\"%s\" failed, GetLastError=%ui",
                      name, (ngx_uint_t) err);
        return NGX_ERROR;
    }

    /* verdict == NGX_OK: WAIT_OBJECT_0 (clean acquire) or WAIT_ABANDONED
     * (prior holder exited without releasing; ownership transferred to us —
     * treated as success, never as an error: getting this backwards means
     * issuance stops forever after one worker crash).
     *
     * WAIT_ABANDONED is the EXPECTED outcome on every graceful reload, not
     * just a crash indicator: ngx_worker_thread() (nginx-1.31.3
     * src/os/win32/ngx_process_cycle.c:763) is a separate thread from the
     * one that runs ngx_worker_process_exit() (same file, line 754, called
     * from the main worker-process thread's WaitForMultipleObjects loop).
     * This module's init_process/relock timer -- and so the CreateMutexW
     * acquire above -- runs on ngx_worker_thread; exit_process's ReleaseMutex
     * below runs on the other thread. A win32 mutex is thread-affine, so
     * that ReleaseMutex always fails with ERROR_NOT_OWNER and never actually
     * releases; the mutex is only freed when the process exits and the
     * kernel closes the handle, which marks it abandoned. The successor
     * worker therefore takes this branch on every ordinary reload, not only
     * after a crash. */
    if (wait_rc == NGX_AUTOCERT_WAIT_ABANDONED) {
        ngx_log_error(NGX_LOG_NOTICE, log, 0,
                      "autocert: singleton mutex \"%s\" ownership transferred "
                      "from a prior holder that exited without an explicit "
                      "release (crash or normal shutdown -- see comment above)",
                      name);
    }

    ngx_autocert_win32_mutex = h;
    return NGX_OK;
}

/*
 * W9 — release + close the win32 singleton mutex and NULL the static. The
 * ONE place this happens; every caller (both the post-gate hard-error paths
 * in ngx_autocert_driver_trylock() below and
 * ngx_autocert_driver_exit_process()) shares this so the release logic cannot
 * drift between them.
 *
 * ReleaseMutex is EXPECTED to fail here with ERROR_NOT_OWNER when called from
 * ngx_autocert_driver_exit_process(): a win32 mutex is thread-affine (only
 * the acquiring thread may release it), and exit_process runs from
 * ngx_worker_process_exit() (nginx-1.31.3 src/os/win32/ngx_process_cycle.c:824,
 * called from the main worker-process thread's WaitForMultipleObjects loop at
 * line 754) -- a different thread than ngx_worker_thread() (line 763), which
 * is what runs ngx_autocert_win32_driver_trylock() (via init_process/the
 * relock timer) and therefore actually acquired the mutex. Called from the
 * trylock error paths, by contrast, this runs on ngx_worker_thread -- the
 * SAME thread that just acquired it -- so ReleaseMutex genuinely succeeds
 * there.
 *
 * Correctness never depends on ReleaseMutex succeeding: CloseHandle below
 * still surrenders this process's reference on any outcome, and once the
 * process exits the kernel marks the mutex abandoned, which the successor's
 * WAIT_ABANDONED branch above already treats as a successful acquisition.
 * So a failed ReleaseMutex here is a log-accuracy matter, not a correctness
 * one: report what actually happened instead of unconditionally claiming
 * "released".
 */
static void
ngx_autocert_win32_driver_unlock(ngx_log_t *log)
{
    if (ngx_autocert_win32_mutex == NULL) {
        return;
    }

    if (ReleaseMutex(ngx_autocert_win32_mutex)) {
        ngx_log_error(NGX_LOG_NOTICE, log, 0,
                      "autocert: released win32 singleton mutex, pid %P",
                      ngx_pid);
    } else {
        DWORD  err = GetLastError();

        if (err == ERROR_NOT_OWNER) {
            /* Expected on exit_process's thread (see comment above); not an
             * ERR — it fires on every clean win32 shutdown and would
             * otherwise be mistaken for a fault. */
            ngx_log_error(NGX_LOG_NOTICE, log, 0,
                          "autocert: ReleaseMutex on singleton mutex "
                          "skipped (ERROR_NOT_OWNER — released on a "
                          "different thread than it was acquired on, "
                          "expected on win32; ownership surrenders via "
                          "CloseHandle instead), pid %P", ngx_pid);
        } else {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "autocert: ReleaseMutex on singleton mutex "
                          "failed unexpectedly, GetLastError=%ui, pid %P",
                          (ngx_uint_t) err, ngx_pid);
        }
    }

    /* Unconditional regardless of ReleaseMutex's outcome: closing the handle
     * is what actually surrenders this process's ownership here, and it
     * must not be skipped on the failure path. */
    CloseHandle(ngx_autocert_win32_mutex);
    ngx_autocert_win32_mutex = NULL;
}
#endif /* NGX_WIN32 */

/*
 * The slot of the logged errors that matches the failure of this attempt, or
 * NULL. *mute is set while that slot is younger than NGX_AUTOCERT_RELOCK_LOG.
 */
static ngx_autocert_lock_error_t *
ngx_autocert_lock_error_find(ngx_uint_t *mute)
{
    ngx_uint_t                  i;
    ngx_autocert_lock_error_t  *e;

    *mute = 0;

    for (i = 0; i < ngx_autocert_lock_error_logged; i++) {
        e = &ngx_autocert_lock_errors[i];

        if (e->step == ngx_autocert_lock_error.step
            && e->err == ngx_autocert_lock_error.err)
        {
            *mute = ngx_current_msec - e->at < NGX_AUTOCERT_RELOCK_LOG;
            return e;
        }
    }

    return NULL;
}


/*
 * Record the step and errno of a failure where it is logged. Returns the log
 * to write it to: a muted copy of `log` if the same error was logged lately.
 */
static ngx_log_t *
ngx_autocert_lock_log(ngx_log_t *log, ngx_autocert_lock_step_e step,
    ngx_err_t err)
{
    static ngx_log_t  muted;
    ngx_uint_t        mute;

    ngx_autocert_lock_error.step = step;
    ngx_autocert_lock_error.err = err;

    (void) ngx_autocert_lock_error_find(&mute);

    if (!mute) {
        return log;
    }

    muted = *log;
    muted.log_level = NGX_LOG_STDERR;

    return &muted;
}


/*
 * Try to acquire the interprocess singleton lock: open (creating) the lock file
 * in the store dir and take a non-blocking exclusive flock. Returns NGX_OK if
 * this process now holds it, NGX_AGAIN if another process holds it (retry
 * later), NGX_DECLINED if nothing is configured, NGX_ERROR on any other failure
 * (can't build path / open failed for a reason other than contention; retry
 * later, more slowly). Failures go to `log` through ngx_autocert_lock_log().
 *
 * The fd is kept open for the driver's lifetime (the lock lives as long as an
 * open fd holding it); exit_process / a crash closes it and the kernel
 * releases. win32: the named-mutex gate above
 * (ngx_autocert_win32_driver_trylock) is acquired FIRST, in front of this
 * flock-based serializer — see its comment.
 */
static ngx_int_t
ngx_autocert_driver_trylock(ngx_cycle_t *cycle, ngx_log_t *log)
{
    ngx_autocert_conf_t  acf;
    u_char               path[NGX_MAX_PATH];
    int                  bfd;
    ngx_err_t            err;
    ngx_autocert_stat_t  st;

    ngx_autocert_lock_step_e  step;

    if (ngx_autocert_lock_fd != -1) {
        return NGX_OK;                      /* already held */
    }

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK || !acf.configured) {
        return NGX_DECLINED; /* nothing configured; nothing to do */
    }

    if (acf.path.len >= NGX_MAX_PATH) {
        ngx_log_error(NGX_LOG_ERR,
                      ngx_autocert_lock_log(log, NGX_AUTOCERT_LOCK_PATH, 0), 0,
                      "autocert: store path too long");
        return NGX_ERROR;
    }

    /* Create every missing store-path component relative to its already-pinned
     * parent. A path-based mkdir/open would follow an attacker-planted ancestor
     * symlink before the later fd-pinned store operations get a chance to help.
     */
    ngx_memcpy(path, acf.path.data, acf.path.len);
    path[acf.path.len] = '\0';

    bfd = ngx_autocert_open_dir_path((char *) path, 1, 0700);
    if (bfd == -1) {
        err = ngx_errno;
        ngx_log_error(NGX_LOG_ERR,
                      ngx_autocert_lock_log(log, NGX_AUTOCERT_LOCK_DIR, err),
                      err, "autocert: cannot open/create store dir \"%s\"",
                      path);
        return NGX_ERROR;
    }

    /*
     * open_dir_path() creates missing path components at 0700, but adopts an
     * ALREADY EXISTING store directory whatever its owner or mode — a store
     * pre-created (or substituted) by another local user under e.g. /var/tmp
     * would otherwise be adopted silently, letting that user plant or swap
     * certificate material underneath us. Refuse before taking the lock.
     */
    /* The check logs its own refusal, so tell which one it can be first. */
    err = 0;
    if (ngx_autocert_fstat(bfd, &st) == -1) {
        err = ngx_errno;
        step = NGX_AUTOCERT_LOCK_STAT;

    } else {
        step = (st.st_mode & (S_IWGRP | S_IWOTH)) ? NGX_AUTOCERT_LOCK_DIR_MODE
                                                  : NGX_AUTOCERT_LOCK_OWNER;
    }

    if (ngx_autocert_check_owner_mode(bfd,
                                      ngx_autocert_lock_log(log, step, err),
                                      "store directory", 0)
        != NGX_OK)
    {
        (void) ngx_autocert_close(bfd);
        return NGX_ERROR;
    }

#if (NGX_WIN32)
    /* W9/B2: gate IN FRONT OF the flock-based serializer below, which is
     * POSIX-only (LockFileEx contention maps to EAGAIN, but the worker-0
     * gate in ngx_http_autocert_module.c fails open on win32 because
     * ngx_worker is declared but never assigned there — every win32 worker
     * reaches this function). Canonicalize via the already-open store dir
     * handle, not the configured string (case/trailing-slash/8.3 form would
     * otherwise let two spellings of the same store both arm). */
    switch (ngx_autocert_win32_driver_trylock(bfd, log)) {

    case NGX_OK:
        break;                               /* fall through to flock below */

    case NGX_AGAIN:
        (void) ngx_autocert_close(bfd);
        return NGX_AGAIN;

    default:
        (void) ngx_autocert_close(bfd);
        return NGX_ERROR;
    }
#endif

    ngx_autocert_lock_fd = ngx_autocert_openat_mode(bfd, ".driver.lock",
                                  O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
                                  NGX_AUTOCERT_LOCK_MODE);
    err = (ngx_autocert_lock_fd == -1) ? ngx_errno : 0;
#if (NGX_WIN32)
    /* Also on a lock file that is there already: it may have inherited rights
     * that let a reader hold the lock. */
    if (ngx_autocert_lock_fd != -1) {
        err = ngx_autocert_win32_set_lock_dacl(
                  ngx_autocert_fd_handle(ngx_autocert_lock_fd),
                  ngx_autocert_fd_handle(bfd));
        if (err != ERROR_SUCCESS) {
            (void) ngx_autocert_close(ngx_autocert_lock_fd);
            ngx_autocert_lock_fd = -1;
        }
    }
#endif
    (void) ngx_autocert_close(bfd);
    if (ngx_autocert_lock_fd == -1) {
        log = ngx_autocert_lock_log(log, NGX_AUTOCERT_LOCK_OPEN, err);
        ngx_log_error(NGX_LOG_ERR, log, err,
                      "autocert: open lock file in store \"%s\" failed", path);
#if (NGX_WIN32)
        /* The mutex gate above already succeeded (NGX_OK fell through to
         * here); an NGX_ERROR return must give it back, or this process
         * holds the Global\ singleton while not arming — locking out every
         * OTHER worker/instance on this store until a retry succeeds.
         * Deliberately NOT done on the NGX_AGAIN path above: the relock timer
         * retries and reuses the already-owned handle. */
        ngx_autocert_win32_driver_unlock(log);
#endif
        return NGX_ERROR;
    }

    for ( ;; ) {
        if (ngx_autocert_flock_ex_nb(ngx_autocert_lock_fd) == 0) {
            break;
        }
        if (ngx_autocert_err_is_intr(ngx_errno)) {
            continue;                       /* interrupted by a signal; retry */
        }
        if (ngx_errno == NGX_EAGAIN || ngx_errno == EWOULDBLOCK) {
            /* Another process (the prior generation's worker 0) holds it. */
            (void) ngx_autocert_close(ngx_autocert_lock_fd);
            ngx_autocert_lock_fd = -1;
            return NGX_AGAIN;
        }
        err = ngx_errno;
        log = ngx_autocert_lock_log(log, NGX_AUTOCERT_LOCK_FLOCK, err);
        ngx_log_error(NGX_LOG_ERR, log, err,
                      "autocert: flock() lock file \"%s\" failed", path);
        (void) ngx_autocert_close(ngx_autocert_lock_fd);
        ngx_autocert_lock_fd = -1;
#if (NGX_WIN32)
        /* Same reasoning as the open-lock-file failure above: give back the
         * already-acquired mutex on this NGX_ERROR path so a later attempt
         * (this process or another) can still acquire it. */
        ngx_autocert_win32_driver_unlock(log);
#endif
        return NGX_ERROR;
    }

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "autocert: acquired driver lock, pid %P", ngx_pid);

    return NGX_OK;                          /* we are now the sole driver */
}


/* Arm the kick timer (one-shot ACME bootstrap → renewal scheduler). */
static void
ngx_autocert_driver_arm(ngx_cycle_t *cycle)
{
    ngx_autocert_conf_t  acf;

    /* The singleton is held and cycle is live: no other driver writes. */
    ngx_autocert_metrics_sync(cycle);

    ngx_memzero(&ngx_autocert_shared_told, sizeof(ngx_autocert_shared_told));
    if (ngx_autocert_get_conf(cycle, &acf) == NGX_OK && acf.shared != NULL) {
        ngx_autocert_shared = ngx_autocert_shared_create(cycle, acf.shared,
                                                         acf.resolver,
                                                         acf.renew_before,
                                          ngx_autocert_key_type_count(&acf));
        /* Runtime names can fall back to HTTP-01 even under DNS-01. The
         * copier needs neither a live CA account nor a scheduled order. */
        if (ngx_autocert_shared != NULL
            && (acf.challenge != NGX_AUTOCERT_CHALLENGE_DNS_01
                || acf.requests_zone != NULL))
        {
            ngx_autocert_answers = ngx_autocert_answers_create(cycle->log,
                                    acf.challenge_zone, acf.alpn_zone,
                                    ngx_autocert_own_token);
            if (ngx_autocert_answers != NULL) {
                ngx_autocert_shared_watch(ngx_autocert_shared,
                                           ngx_autocert_answers_apply,
                                           ngx_autocert_answers);
            }
        }

        if (ngx_autocert_shared != NULL) {
            ngx_autocert_shared_walk(ngx_autocert_shared,
                                     &ngx_autocert_walk_callbacks, cycle);
        }
    }

    ngx_memzero(&ngx_autocert_kick_timer, sizeof(ngx_event_t));
    ngx_autocert_kick_timer.handler = ngx_autocert_kick_handler;
    ngx_autocert_kick_timer.data = cycle;
    ngx_autocert_kick_timer.log = cycle->log;
    ngx_autocert_kick_timer.cancelable =
        1; /* don't pin a shutting-down worker */
    ngx_add_timer(&ngx_autocert_kick_timer, NGX_AUTOCERT_KICK);

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "autocert: ACME driver armed on worker 0, pid %P", ngx_pid);
}


/*
 * Take the singleton lock and arm the driver, or schedule the next try. A
 * lasting error is logged once per NGX_AUTOCERT_RELOCK_LOG, not on every try;
 * a different step or errno is logged at once.
 */
static ngx_int_t
ngx_autocert_driver_start(ngx_cycle_t *cycle)
{
    ngx_int_t                   rc;
    ngx_uint_t                  i, mute;
    ngx_autocert_lock_error_t  *e;

    rc = ngx_autocert_driver_trylock(cycle, cycle->log);

    switch (rc) {

    case NGX_OK:
        /* A6: rebuild requests-zone ISSUED nodes from on-disk markers before
         * arming: this worker's shm view may still miss markers a prior
         * generation never got to (or a fresh restart never had). Idempotent
         * (ensure()+set_state() only fill/confirm gaps), so running it on true
         * boot, on every reload and after a relock is safe and cheap (skipped
         * by ngx_autocert_name_is_config/name_due for anything already
         * settled).
         */
        ngx_autocert_runtime_seed(cycle);
        /* ARM ORDERING POLICY — see ngx_autocert_runtime_seed() docblock. */
        ngx_autocert_driver_arm(cycle);
        break;

    case NGX_AGAIN:
        ngx_add_timer(&ngx_autocert_relock_timer, NGX_AUTOCERT_RELOCK);
        break;

    case NGX_ERROR:
        e = ngx_autocert_lock_error_find(&mute);

        if (!mute) {
            if (e == NULL) {
                if (ngx_autocert_lock_error_logged < NGX_AUTOCERT_LOCK_ERRORS) {
                    e = &ngx_autocert_lock_errors[
                             ngx_autocert_lock_error_logged++];

                } else {
                    /* full: replace the one logged longest ago */
                    e = &ngx_autocert_lock_errors[0];

                    for (i = 1; i < NGX_AUTOCERT_LOCK_ERRORS; i++) {
                        if (ngx_current_msec - ngx_autocert_lock_errors[i].at
                            > ngx_current_msec - e->at)
                        {
                            e = &ngx_autocert_lock_errors[i];
                        }
                    }
                }
            }

            *e = ngx_autocert_lock_error;
            e->at = ngx_current_msec;

            ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                          "autocert: ACME driver not started, retrying every "
                          "%M ms", (ngx_msec_t) NGX_AUTOCERT_RELOCK_ERROR);
        }

        ngx_add_timer(&ngx_autocert_relock_timer, NGX_AUTOCERT_RELOCK_ERROR);
        break;

    default:
        break;                              /* nothing configured; idle */
    }

    return rc;
}


/*
 * Relock retry. The previous holder (a retiring worker 0) has not released yet,
 * or taking the lock failed; keep retrying on a slow timer so this survivor
 * takes over once the lock is available.
 */
static void
ngx_autocert_relock_handler(ngx_event_t *ev)
{
    ngx_cycle_t  *cycle = ev->data;

    if (ngx_quit || ngx_terminate || ngx_exiting) {
        return;
    }

    if (ngx_autocert_driver_start(cycle) == NGX_AGAIN) {
#if (NGX_AUTOCERT_TEST)
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: ACME driver relock still held");
#endif
    }
}

/*
 * Worker-0 entry point. Called from the http module's init_process, already
 * gated to worker 0 (or single-process mode), inside the worker's running
 * event loop. If there is driver work, take the interprocess singleton lock;
 * if held by a retiring prior-generation worker, or on an error, retry on a
 * timer. Once held, arm the kick timer; client build, account bootstrap and
 * renewal scheduling chain from there. The worker already installed signal
 * handlers, set up the event engine, and kept its listening sockets (it serves
 * the :80 / tls-alpn challenge), so no helper-style process init is needed
 * here.
 */
void
ngx_autocert_driver_init_process(ngx_cycle_t *cycle)
{
    ngx_autocert_conf_t  acf;

    if (ngx_autocert_get_conf(cycle, &acf) != NGX_OK || !acf.configured) {
        return;
    }

    /*
     * The kick handler uses CA groups, not static names, for issuance:
     * runtime-only vhosts have a CA group even with no static names.
     * Fixture seeds also need the driver when their zone exists.
     */
    if ((acf.ca_list == NULL || acf.ca_list->nelts == 0)
        && (acf.challenge_zone == NULL || acf.test_token.len == 0)
        && (acf.alpn_zone == NULL || acf.test_alpn_domain.len == 0)
        && (acf.requests_zone == NULL || acf.test_runtime_host.len == 0))
    {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: not enabled on any server; driver idle "
                      "(no account)");
        return;
    }

    ngx_memzero(&ngx_autocert_relock_timer, sizeof(ngx_event_t));
    ngx_autocert_relock_timer.handler = ngx_autocert_relock_handler;
    ngx_autocert_relock_timer.data = cycle;
    ngx_autocert_relock_timer.log = cycle->log;
    ngx_autocert_relock_timer.cancelable =
        1; /* don't pin a shutting-down worker */

    ngx_autocert_lock_error_logged = 0;

    if (ngx_autocert_driver_start(cycle) == NGX_AGAIN) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: ACME driver lock held by prior generation; "
                      "worker 0 (pid %P) waiting to take over", ngx_pid);
    }
}


/*
 * Shared teardown primitives, used by BOTH exit_process and the
 * master_process-off reload path so the two can never drift (a field freed in
 * one but not the other would be a latent leak on whichever path was missed).
 */

/* Cancel every driver timer bound to the (old) cycle. */
static void
ngx_autocert_driver_cancel_timers(void)
{
    if (ngx_autocert_kick_timer.timer_set) {
        ngx_del_timer(&ngx_autocert_kick_timer);
    }
    if (ngx_autocert_sched_timer.timer_set) {
        ngx_del_timer(&ngx_autocert_sched_timer);
    }
    if (ngx_autocert_runtime_timer.timer_set) {
        ngx_del_timer(&ngx_autocert_runtime_timer);
    }
    if (ngx_autocert_relock_timer.timer_set) {
        ngx_del_timer(&ngx_autocert_relock_timer);
    }

    /* The A6 seed walk has a posted event, and it additionally owns a live DIR*
     * (and the store-container fd inside it) between steps. Deleting the event
     * alone would leak that descriptor for the life of the process, so route
     * through the stop helper, which removes the event AND releases. Covers
     * both callers of this function: exit_process and the master_process-off
     * reload. */
    ngx_autocert_runtime_seed_stop();

    /* The dns-01 orphan reaper is module-scoped inside order.c but lives in
     * this cycle's timer tree like the three above, so it is cancelled with
     * them. Its pid table is process-lifetime and deliberately survives. */
    ngx_autocert_order_cancel_timers();
}

/* Withdraw copies while the driver still owns the token zone. The session
 * cancels answer completions and gives back the claim before we free orders. */
static void
ngx_autocert_driver_drop_shared(void)
{
    if (ngx_autocert_answers != NULL) {
        ngx_autocert_shared_watch(ngx_autocert_shared, NULL, NULL);
        ngx_autocert_answers_destroy(ngx_autocert_answers);
        ngx_autocert_answers = NULL;
    }

    ngx_autocert_shared_destroy(ngx_autocert_shared);
    ngx_autocert_shared = NULL;
    ngx_memzero(ngx_autocert_order_answers, sizeof(ngx_autocert_order_answers));
    ngx_autocert_order_claimed = 0;
}


/* Free the in-flight order and its (cycle-independent) pool, and the orders
 * that wait for their CA. */
static void
ngx_autocert_driver_drop_order(void)
{
    if (ngx_autocert_order != NULL) {
        /*
         * A3.3 BLOCKER: if the order in flight is for a RUNTIME host, its shm
         * node was flipped to PENDING by the drain and its completion callback
         * will now never run (we free the order here on exit /
         * master_process-off reload). Release it back to REQUESTED promptly:
         * it is already known to be abandoned, including on a single-process
         * reload where this owner stays alive. Best-effort: if the zone is gone
         * the module is being torn down and nothing reads it.
         */
        if (ngx_autocert_sched_runtime && ngx_cycle != NULL) {
            ngx_autocert_conf_t  acf;

            if (ngx_autocert_get_conf((ngx_cycle_t *) ngx_cycle, &acf) == NGX_OK
                && acf.requests_zone != NULL)
            {
                (void) ngx_autocert_requests_set_state(acf.requests_zone,
                           &ngx_autocert_order->domain,
                           NGX_AUTOCERT_REQ_REQUESTED, 0);
            }
        }
        ngx_autocert_sched_runtime = 0;

        ngx_autocert_order_free(ngx_autocert_order);
        ngx_autocert_order = NULL;
    }
    if (ngx_autocert_order_pool != NULL) {
        ngx_destroy_pool(ngx_autocert_order_pool);
        ngx_autocert_order_pool = NULL;
    }

    ngx_autocert_parked_drop(0);

    if (ngx_autocert_pqc_paused != NULL) {
        ngx_autocert_order_free(ngx_autocert_pqc_paused);
        ngx_autocert_pqc_paused = NULL;
    }
    if (ngx_autocert_pqc_paused_pool != NULL) {
        ngx_destroy_pool(ngx_autocert_pqc_paused_pool);
        ngx_autocert_pqc_paused_pool = NULL;
    }
    if (ngx_autocert_pqc_account != NULL) {
        ngx_autocert_account_free(ngx_autocert_pqc_account);
        ngx_destroy_pool(ngx_autocert_pqc_account_pool);
        ngx_autocert_pqc_account = NULL;
        ngx_autocert_pqc_account_pool = NULL;
    }

    /* PQC-11c: the caller cancelled the renewalInfo GET first, and
     * ngx_autocert_acme_cancel_inflight() destroyed its pool: it is the
     * request pool. Destroying it here again would be a double free. */
    ngx_autocert_ari_pool = NULL;
    ngx_autocert_ari_starting = 0;
    ngx_autocert_rt_ari = NULL;
    if (ngx_autocert_runtime_scan.names != NULL) {
        ngx_destroy_pool(ngx_autocert_runtime_scan.names->pool);
        ngx_autocert_runtime_scan.names = NULL;
        ngx_autocert_runtime_scan.index = 0;
    }
}

/* Tear down every per-CA engine (account + bootstrap pool + client). The
 * ca_states array itself lives in the cycle pool (freed by nginx), so just drop
 * the pointer after releasing each engine's owned resources. */
static void
ngx_autocert_driver_drop_ca_states(void)
{
    ngx_uint_t  i;

    if (ngx_autocert_ca_states == NULL) {
        return;
    }

    for (i = 0; i < ngx_autocert_ca_states_n; i++) {
        ngx_autocert_ca_state_t  *state = &ngx_autocert_ca_states[i];

        if (state->account != NULL) {
            ngx_autocert_account_free(state->account);
            state->account = NULL;
        }
        if (state->account_pool != NULL) {
            ngx_destroy_pool(state->account_pool);
            state->account_pool = NULL;
        }
        if (state->client_ready) {
            ngx_autocert_acme_client_destroy(&state->client);
            state->client_ready = 0;
        }
    }

    ngx_autocert_ca_states = NULL;
    ngx_autocert_ca_states_n = 0;
}


/*
 * Worker-0 teardown on exit_process. Best-effort: free the in-flight order, the
 * live account (account key + bootstrap pool), and the outbound client. The
 * kernel would reclaim everything on exit anyway, but freeing explicitly keeps
 * leak checkers (valgrind/asan CI) quiet and mirrors a clean worker shutdown.
 */
void
ngx_autocert_driver_exit_process(ngx_cycle_t *cycle)
{
    (void) cycle;

    /*
     * Detach any pending ACME resolver/socket event before the pools below
     * are freed, exactly as the reload path does: an event left live across
     * drop_order()/drop_ca_states() would fire its handler against state this
     * function is about to tear down. The process is exiting here, so the
     * handler's dead-cycle risk that motivates this on reload does not apply
     * yet -- but making the call unconditionally keeps the two teardown
     * paths from drifting, and ngx_autocert_acme_cancel_inflight() is
     * documented safe/no-op when nothing is in flight. Order matters:
     * drop_order() -> ngx_autocert_order_free() re-arms the dns-01 orphan
     * reap timer when a hook child was still outstanding, so cancelling
     * timers first would leave that timer in the retiring cycle's rbtree.
     * Cancelling LAST leaves no driver timer behind. Neither drop_order() nor
     * drop_ca_states() yields to the event loop, so no handler can fire in
     * between. (The reload path deliberately keeps the opposite order: there
     * the re-arm is against the new cycle and is wanted.)
     */
    ngx_autocert_acme_cancel_inflight();
    ngx_autocert_driver_drop_shared();
    ngx_autocert_driver_drop_order();
    ngx_autocert_driver_drop_ca_states();
    ngx_autocert_driver_cancel_timers();

    /* Release the singleton lock (kernel drops it on close) so the next
     * generation's worker 0 can take over immediately. */
    if (ngx_autocert_lock_fd != -1) {
        (void) ngx_autocert_close(ngx_autocert_lock_fd);
        ngx_autocert_lock_fd = -1;
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: released driver lock, pid %P", ngx_pid);
    }

#if (NGX_WIN32)
    /* W9: release + close the win32 singleton mutex here — process-lifetime
     * handle, never closed/reopened per relock tick (that would open a
     * window where two workers could both hold it briefly). See
     * ngx_autocert_win32_driver_unlock()'s comment for why ReleaseMutex is
     * EXPECTED to fail here specifically (thread affinity: this function
     * runs on a different thread than the one that acquired the mutex). */
    ngx_autocert_win32_driver_unlock(cycle->log);
#endif
}

/*
 * `master_process off` reload. In single-process mode the same process survives
 * a SIGHUP: ngx_single_process_cycle() runs ngx_init_cycle() (which re-reads
 * the config and re-runs every module's init_module) but never calls
 * exit_process / init_process again. Without this, the driver keeps timers,
 * per-CA engines, the in-flight order, and the test-seed latches all bound to
 * the dead cycle and its pool, so a reload silently ignores new autocert config
 * and can touch freed cycle memory. init_module calls this on the
 * single-process path to tear the engine state down and re-arm it against the
 * NEW cycle. The POSIX interprocess lock is released and re-acquired: the lock
 * file lives in the store dir, so a reload that changes autocert_path must pick
 * up the correct lock file location from the new cycle's config.
 *
 * There is no matching Win32 arm here, because this function is POSIX-only by
 * REACHABILITY (not by #ifdef). Its single caller is
 * ngx_http_autocert_init_module(), gated on `ngx_process == NGX_PROCESS_SINGLE
 * && ngx_http_autocert_single_started`, so reaching it needs a SECOND
 * ngx_init_cycle() inside a process that is already running single-process.
 * Win32 nginx has no such path (verified against nginx-1.31.4):
 *
 *   - ngx_init_cycle() is re-run at exactly one site in
 *     src/os/win32/ngx_process_cycle.c — line 203, inside
 *     ngx_master_process_cycle()'s "reconfiguring" branch (line 195). That
 *     branch runs only when ngx_process == NGX_PROCESS_MASTER, which
 *     src/core/nginx.c:339-341 and :379-384 make mutually exclusive with
 *     NGX_PROCESS_SINGLE.
 *   - win32 ngx_single_process_cycle() (same file, :986-1003) spawns
 *     ngx_worker_thread() (:996) and then parks the calling thread in
 *     WaitForSingleObject(ngx_stop_event, INFINITE) (:1002). It waits on the
 *     STOP event only — never on ngx_reload_event — and never calls
 *     ngx_init_cycle() itself.
 *   - ngx_worker_thread() (:763-820), which runs init_process and the event
 *     loop, handles only ngx_quit / ngx_terminate / ngx_reopen (:811). It
 *     never inspects ngx_reconfigure and never re-enters ngx_init_cycle().
 *
 * So `nginx -s reload` under `master_process off` on Windows sets
 * ngx_reload_event and nothing consumes it: the config is not re-read, no
 * init_module re-runs, and this function does not execute. Releasing
 * ngx_autocert_win32_mutex here would therefore be dead code no test can
 * reach — and it would not be safe by default if a win32 reload path ever
 * appeared. The mutex is thread-affine and is acquired on ngx_worker_thread
 * (via init_process / the relock timer); a release from any other thread hits
 * the ERROR_NOT_OWNER path in ngx_autocert_win32_driver_unlock() and then
 * CloseHandle()s our only reference while the named object stays owned by a
 * still-live thread. The zero-timeout reacquire in
 * ngx_autocert_win32_mutex_open_and_wait() would return WAIT_TIMEOUT forever
 * and the driver would never re-arm — strictly worse than holding the old
 * store's mutex. If win32 ever grows an in-process reload, settle which
 * thread performs the release BEFORE adding one here.
 *
 * Must run inside the worker event loop (true on reload — init_module fires
 * from ngx_init_cycle() while the loop is live), since it re-arms a timer.
 */
void
ngx_autocert_driver_reload(ngx_cycle_t *cycle)
{
    /* Cancel every driver timer bound to the old cycle. The handlers carry the
     * old cycle in ev->data, so they must not fire after the cycle is gone. */
    ngx_autocert_driver_cancel_timers();

    /* Detach any pending ACME resolver/socket event BEFORE freeing the pools
     * its request lives in: the process keeps running across this reload, so a
     * live event would otherwise fire on freed memory (and its handler would
     * touch the dead-cycle driver state we are about to drop). */
    ngx_autocert_acme_cancel_inflight();

    /* Drop the in-flight order (pool is cycle-independent) and every per-CA
     * engine. ca_states was allocated from the OLD cycle pool (freed by
     * ngx_clean_old_cycles when the old cycle retires); the helper drops the
     * pointer and the kick rebuilds it from the new cycle's ca_list. Same free
     * set as exit_process — shared so the two paths cannot drift. */
    ngx_autocert_driver_drop_shared();
    ngx_autocert_driver_drop_order();
    ngx_autocert_driver_drop_ca_states();

    /* Reset the scheduler cursor and the one-shot test-seed latches so the new
     * config is scanned and (re)seeded from scratch. */
    ngx_autocert_sched_ca = 0;
    ngx_autocert_sched_index = 0;
    ngx_autocert_sched_waiting = 0;
    ngx_autocert_sched_classic_at = 0;
    ngx_autocert_sched_window = 0;
    ngx_autocert_sched_cur_ca = 0;
    ngx_autocert_sched_cur = 0;
    ngx_autocert_runtime_poll_order = 0;
    ngx_memzero(&ngx_autocert_sched_timer, sizeof(ngx_event_t));
    ngx_memzero(&ngx_autocert_runtime_timer, sizeof(ngx_event_t));
    ngx_autocert_test_seeded = 0;
    ngx_autocert_test_alpn_seeded = 0;
    ngx_autocert_test_runtime_seeded = 0;

    ngx_autocert_cycle = cycle;

    /*
     * Release the old lock and re-acquire from scratch. The lock file lives in
     * the store dir, so a reload that changes autocert_path (or disables
     * autocert entirely) would otherwise leave us holding the OLD store's lock
     * while the new store runs unlocked. Closing here + going back through
     * init_process makes trylock() derive the lock path from the NEW cycle's
     * config: it re-locks the same path when unchanged, moves to the new path
     * when changed, and stays unlocked (idle) when the new config has no
     * issuable names. */
    if (ngx_autocert_lock_fd != -1) {
        (void) ngx_autocert_close(ngx_autocert_lock_fd);
        ngx_autocert_lock_fd = -1;
    }

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "autocert: reload (master_process off) — re-arming driver "
                  "against new cycle, pid %P", ngx_pid);

    ngx_autocert_driver_init_process(cycle);
}
