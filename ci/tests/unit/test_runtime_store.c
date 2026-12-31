/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped store, cleanup and completion helpers on
 * real files. Synthetic PEM text tests filesystem publication, not TLS/ACME.
 * Allocation, logging, scheduler/backoff and shared requests are isolated;
 * path pinning, seeding, writes, fsync, rename and marker I/O stay production.
 *
 * Built a second time with -DNGX_AUTOCERT_TEST_NO_RENAMEAT2=1 for the publish
 * path without renameat2(), with the cases of test_runtime_store_rename.inc.c.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
/* shared.h and the recovery call renameat() itself: the seam goes first. */
static int (*const real_renameat)(int, const char *, int, const char *)
    = renameat;
static int test_renameat(int, const char *, int, const char *);
#define renameat test_renameat
#endif
#include "ngx_autocert_order.h"
#include "ngx_autocert_ari.h"
#include "ngx_http_autocert_crypto.h"
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_requests.h"
#include "ngx_autocert_shared_store.h"
#include "ngx_autocert_metrics.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509v3.h>
#include <assert.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

#ifdef NDEBUG
#error "runtime store tests require assertions"
#endif

static void *allocations[64];
static size_t allocation_count;
static unsigned marker_calls, state_calls, issuance_calls, failures;
static ngx_uint_t last_state;
static const char *fail_leaf;
static unsigned write_faults, swap_faults;
static int decline_swap;
static int fail_move, fail_readdir;
static unsigned fail_read_after;    /* 1: reads fail; N: after N - 1 files */
static unsigned kept_logs, stuck_logs, read_logs;
static int fail_unlink, last_log_err, fail_aside, read_errno;
static unsigned aside_err_logs;
static int aside_errno;
static unsigned left_logs, left_out_kept_logs, file_syncs;

/* Files that stand for another user's. As root the test uses real ones. */
static struct stat foreign[8];
static unsigned foreign_count;
static int no_links, fail_link, fail_open, crash_after_swap, real_owner;
static const char *race_leaf;
static mode_t race_type;

/* Container flushes that fail (-1: all), and the order of the store's calls. */
static int flush_errno, flush_faults;
static unsigned unflushed_logs, refused_logs, copy_logs;
static char trace[256];

#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
/* Die after the Nth traced call; fail the Nth rename or directory flush. */
static unsigned crash_at, crash_ops, rename_calls, flush_calls, faults;
static unsigned fail_rename[2], fail_flush_at, alert_logs;
static int fault_errno;
#endif

static void
trace_call(char call)
{
    size_t len = strlen(trace);
    if (len < sizeof(trace) - 1) {
        trace[len] = call;
        trace[len + 1] = '\0';
    }
#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
    if (crash_at != 0 && ++crash_ops == crash_at) {
        _exit(42);
    }
#endif
}

static void
test_log(int err, const char *fmt, ...)
{
    last_log_err = err;
    kept_logs += strstr(fmt, "kept with its remaining files") != NULL;
    stuck_logs += strstr(fmt, "cannot be moved aside") != NULL;
    if (strstr(fmt, "read staging") != NULL) {
        read_logs++;
        read_errno = err;
    }
    left_logs += strstr(fmt, "cannot link or copy") != NULL;
    copy_logs += strstr(fmt, "hard link refused") != NULL;
    left_out_kept_logs += strstr(fmt, "files left out of") != NULL;
    unflushed_logs += strstr(fmt, "published but not flushed") != NULL;
    refused_logs += strstr(fmt, "cannot flush the last update") != NULL;
#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
    alert_logs += strstr(fmt, "could not be put back") != NULL;
#endif
    if (strstr(fmt, "could not be renamed to keep") != NULL) {
        aside_err_logs++;
        aside_errno = err;
    }
}

#define CHECK(cond, message) do {                                           \
    if (!(cond)) {                                                        \
        fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);          \
        failures++;                                                       \
    }                                                                     \
} while (0)

static void *
test_alloc(ngx_pool_t *pool, size_t size)
{
    (void) pool;
    assert(allocation_count < 64);
    void *p = malloc(size);
    assert(p != NULL);
    allocations[allocation_count++] = p;
    return p;
}

/* Fail one staging write after privkey.pem has actually been written. */
static int
test_openat_mode(int fd, const char *leaf, int flags, ngx_autocert_mode_t mode)
{
    if (fail_leaf != NULL && strcmp(leaf, fail_leaf) == 0) {
        write_faults++;
        errno = ENOSPC;
        return -1;
    }
    return ngx_autocert_openat_mode(fd, leaf, flags, mode);
}

#if NGX_AUTOCERT_TEST_NO_RENAMEAT2

static int
test_renameat(int oldfd, const char *old, int newfd, const char *new)
{
    rename_calls++;
    if (rename_calls == fail_rename[0] || rename_calls == fail_rename[1]) {
        faults++;
        errno = fault_errno;
        return -1;
    }
    int rc = real_renameat(oldfd, old, newfd, new);
    if (rc == 0) {
        trace_call('m');
    }
    return rc;
}

/* The same seams as test_renameat2 has, on the no-replace rename. */
static ngx_int_t
test_rename_noreplace(int oldfd, const char *old, int newfd, const char *new)
{
    /* The second rename of a swap: the staging dir takes the live name. */
    int publish = strcmp(new, "marker.example") == 0
                  && strstr(old, ".~0~") == NULL;
    int aside = strstr(new, ".~") != NULL && strstr(new, ".~0~") == NULL;

    if (decline_swap && publish) {
        swap_faults++;
        errno = EIO;
        return NGX_ERROR;
    }
    if (fail_aside && (aside || oldfd != newfd)) {
        errno = fail_aside;
        return NGX_ERROR;
    }
    if (fail_move && oldfd != newfd) {
        errno = EACCES;
        return NGX_ERROR;
    }
    ngx_int_t rc = ngx_autocert_rename_noreplace(oldfd, old, newfd, new);
    if (crash_after_swap && publish) {
        _exit(rc == NGX_OK ? 0 : 1);
    }
    return rc;
}

#else

static ngx_int_t
test_renameat2(int oldfd, const char *old, int newfd, const char *new,
    unsigned flags)
{
    if (decline_swap && flags == RENAME_EXCHANGE) {
        swap_faults++;
        return NGX_DECLINED;
    }
    /* What rename(2) reports for a subdirectory owned by another user. */
    /* A rename that fails for another reason than a taken name. */
    if (fail_aside && flags == RENAME_NOREPLACE) {
        errno = fail_aside;
        return NGX_ERROR;
    }
    if (fail_move && oldfd != newfd) {
        errno = EACCES;
        return NGX_ERROR;
    }
    ngx_int_t rc = ngx_autocert_renameat2(oldfd, old, newfd, new, flags);
    trace_call(flags == RENAME_EXCHANGE ? 'x' : 'r');
    if (crash_after_swap && flags == RENAME_EXCHANGE) {
        _exit(rc == NGX_OK ? 0 : 1);
    }
    return rc;
}

#endif

static int
is_foreign(const struct stat *st)
{
    for (unsigned i = 0; i < foreign_count; i++) {
        if (foreign[i].st_ino == st->st_ino && foreign[i].st_dev == st->st_dev) {
            return 1;
        }
    }
    return 0;
}

/* linkat(2) with fs.protected_hardlinks=1: not without read/write access. */
static int
test_linkat(int oldfd, const char *old, int newfd, const char *new, int flags)
{
    struct stat st;

    if (fail_link || no_links) {
        errno = no_links ? EPERM : fail_link;
        return -1;
    }
    if (fstatat(oldfd, old, &st, AT_SYMLINK_NOFOLLOW) == 0 && is_foreign(&st)
        && (st.st_mode & 06) != 06)
    {
        errno = EPERM;
        return -1;
    }
    return ngx_autocert_linkat(oldfd, old, newfd, new, flags);
}

static int
test_openat(int fd, const char *leaf, int flags)
{
    struct stat st;

    if (strstr(leaf, ".pem") != NULL) {
        if (fail_open) {
            errno = fail_open;
            return -1;
        }
        if (race_leaf != NULL && strcmp(leaf, race_leaf) == 0) {
            race_leaf = NULL;
            assert(unlinkat(fd, leaf, 0) == 0);
            assert((race_type == S_IFLNK ? symlinkat("../outside", fd, leaf)
                                         : mkfifoat(fd, leaf, 0600)) == 0);
        }
    }
    if (fstatat(fd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 && is_foreign(&st)
        && !(st.st_mode & 04))
    {
        errno = EACCES;
        return -1;
    }
    return ngx_autocert_openat(fd, leaf, flags);
}

static int
test_fstat(int fd, ngx_autocert_stat_t *st)
{
    int rc = ngx_autocert_fstat(fd, st);
    if (rc == 0 && is_foreign(st)) {
        st->st_uid = geteuid() + 1;
    }
    return rc;
}

static int
test_fsync(int fd)
{
    file_syncs++;
    return fsync(fd);
}

/* 'c' is a flush of the container, 'd' one of a certificate directory. */
static int
test_fsync_dir(int fd)
{
    struct stat st;

#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
    if (++flush_calls == fail_flush_at) {
        faults++;
        errno = fault_errno;
        return -1;
    }
#endif
    if (fstatat(fd, "marker.example", &st, AT_SYMLINK_NOFOLLOW) != 0) {
        trace_call('d');
        return fsync(fd);
    }
    trace_call('c');
    if (flush_faults != 0) {
        flush_faults -= flush_faults > 0;
        errno = flush_errno;
        return -1;
    }
    return fsync(fd);
}

static int
test_unlinkat(int fd, const char *leaf, int flags)
{
    trace_call('u');
    if (fail_unlink) {
        errno = fail_unlink;
        return -1;
    }
    return ngx_autocert_unlinkat(fd, leaf, flags);
}

static ngx_autocert_dir_t *
test_fdopendir(int fd)
{
    if (fail_readdir) {
        errno = ENOMEM;
        return NULL;
    }
    return ngx_autocert_fdopendir(fd);
}

static ngx_autocert_dirent_t *
test_readdir(ngx_autocert_dir_t *dh)
{
    ngx_autocert_dirent_t  *de;

    if (fail_read_after == 1) {
        errno = EIO;
        return NULL;
    }
    de = ngx_autocert_readdir(dh);
    if (fail_read_after > 1 && de != NULL && de->d_name[0] != '.') {
        fail_read_after--;
    }
    return de;
}

#undef ngx_pnalloc
#define ngx_pnalloc(pool, size) test_alloc(pool, size)
#undef ngx_log_error
#define ngx_log_error(level, log, err, ...) \
    ((void)(level), (void)(log), test_log(err, __VA_ARGS__))
#undef ngx_log_debug0
#define ngx_log_debug0(level, log, err, fmt) ((void)(log))
#undef ngx_time
#define ngx_time() ((time_t)0)
#define ngx_autocert_openat_mode test_openat_mode
#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
#undef ngx_autocert_rename_noreplace
#define ngx_autocert_rename_noreplace test_rename_noreplace
#else
#define ngx_autocert_renameat2 test_renameat2
#endif
#define ngx_autocert_fdopendir test_fdopendir
#define ngx_autocert_readdir test_readdir
#define ngx_autocert_unlinkat test_unlinkat
#define ngx_autocert_linkat test_linkat
#define ngx_autocert_openat test_openat
#define ngx_autocert_fstat test_fstat
#undef ngx_autocert_fsync
#define ngx_autocert_fsync test_fsync
#undef ngx_autocert_fsync_dir
#define ngx_autocert_fsync_dir test_fsync_dir
#define ngx_autocert_rt_fail_record(host, now) ((void)(host), (void)(now))
/* An order that waits for its CA is in test_parked.c. */
#define ngx_autocert_parked_add(order) ((void)(order), NGX_ERROR)
#define ngx_autocert_backoff_record(state, name, ok) \
    ((void)(state), (void)(name), (void)(ok))
#define ngx_autocert_backoff_hold(state, name, hold) \
    ((void)(state), (void)(name), (void)(hold))
#define ngx_autocert_order_free(order) ((void)(order))
#define ngx_destroy_pool(pool) ((void)(pool))
#undef ngx_add_timer
#define ngx_add_timer(ev, delay) test_add_timer(ev, delay)
#define ngx_quit 0
#define ngx_terminate 0
#define ngx_exiting 0
/* The end of an order with a claim is in test_shared_gate.c. */
#define ngx_autocert_backoff_delay(fails) ((void)(fails), 0)
#define ngx_autocert_order_publish(order) ((void)(order))
#define ngx_autocert_shared_hold(sh, ms, fails) \
    ((void)(sh), (void)(ms), (void)(fails))
typedef struct {
    time_t      next_eligible;
    ngx_uint_t  fails;
} ngx_autocert_backoff_t;
typedef struct {
    time_t                   pqc_retry_after;
    ngx_autocert_backoff_t  *backoff;
    ngx_uint_t               backoff_n;
} ngx_autocert_ca_state_t;
static ngx_uint_t ngx_autocert_order_claimed;
static ngx_autocert_shared_t *ngx_autocert_shared;
static ngx_autocert_shared_job_t ngx_autocert_order_job;
static ngx_autocert_ca_state_t ca_state;
static ngx_autocert_account_t account;
static ngx_autocert_ca_state_t *ngx_autocert_ca_states = &ca_state;
static ngx_uint_t ngx_autocert_sched_runtime, ngx_autocert_sched_cur_ca;
static ngx_uint_t ngx_autocert_sched_cur;
static ngx_autocert_order_t *ngx_autocert_order;
static ngx_pool_t *ngx_autocert_order_pool;
static ngx_pool_t *ngx_autocert_ari_pool;
static ngx_autocert_conf_t test_conf;
static ngx_event_t ngx_autocert_sched_timer;
static ngx_uint_t ngx_autocert_runtime_poll_order;
static ngx_autocert_order_t poll_order;
static unsigned poll_launches, poll_rearms, sweep_pumps, sweep_starts;
static unsigned poll_mode;
static time_t ngx_autocert_sched_window, poll_window;
static unsigned sweep_rearms;
static ngx_msec_t sweep_delay;
volatile ngx_msec_t ngx_current_msec = 1000;

static void ngx_autocert_sched_order_done(ngx_cycle_t *cycle);


/* The end of an order on a lost account is in test_bootstrap_delay.c. */
static void
ngx_autocert_account_settle(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    (void) acct;
    (void) rc;
}


static void
test_add_timer(ngx_event_t *ev, ngx_msec_t delay)
{
    if (ev == &ngx_autocert_sched_timer) {
        sweep_rearms++;
        sweep_delay = delay;
        ev->timer.key = ngx_current_msec + delay;
        return;
    }
    poll_rearms++;
}

static void
ngx_autocert_sched_handler(ngx_event_t *ev)
{
    (void) ev;
    sweep_starts++;
}

static void
ngx_autocert_sched_pump(ngx_cycle_t *cycle)
{
    (void) cycle;
    sweep_pumps++;
}

static void
ngx_autocert_sched_pump_runtime(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_uint_t maintenance)
{
    (void) acf;
    CHECK(maintenance == 0, "poll launches runtime work without maintenance");
    poll_launches++;
    if (poll_window != 0) {
        /* A certificate read, as runtime reuse does. */
        ngx_autocert_sched_window = poll_window;
    }
    if (poll_mode != 0) {
        ngx_autocert_order = &poll_order;
    }
    if (poll_mode == 1) {
        ngx_autocert_order = NULL;
        ngx_autocert_sched_order_done(cycle);
    }
}

ngx_int_t
ngx_autocert_get_conf(ngx_cycle_t *cycle, ngx_autocert_conf_t *out)
{
    (void) cycle;
    *out = test_conf;
    return NGX_OK;
}

ngx_int_t
ngx_autocert_requests_set_state(ngx_shm_zone_t *zone, ngx_str_t *host,
    ngx_uint_t state, time_t hold)
{
    (void) zone;
    (void) host;
    (void) hold;
    state_calls++;
    last_state = state;
    return NGX_OK;
}

ngx_int_t
ngx_autocert_requests_record_issuance(ngx_shm_zone_t *zone, ngx_str_t *host,
    time_t hold)
{
    (void) zone;
    (void) host;
    (void) hold;
    issuance_calls++;
    last_state = NGX_AUTOCERT_REQ_ISSUED;
    return NGX_OK;
}

static unsigned metrics_calls;

void
ngx_autocert_metrics_order_done(ngx_cycle_t *cycle, ngx_str_t *name,
    ngx_uint_t key_type, ngx_int_t rc)
{
    (void) cycle;
    (void) name;
    (void) key_type;
    (void) rc;
    metrics_calls++;
}

static ngx_int_t ngx_autocert_order_fsync_dirfd(ngx_autocert_order_t *, int,
    const char *);
static void ngx_autocert_order_rm_staging_at(ngx_autocert_order_t *, int,
    const char *, const char *);
static ngx_int_t ngx_autocert_order_seed_staging_at(ngx_autocert_order_t *,
    int, const char *, int, ngx_uint_t, ngx_uint_t *);
static ngx_int_t ngx_autocert_order_set_aside_at(ngx_autocert_order_t *, int,
    u_char *);
static void ngx_autocert_order_keep_old_at(ngx_autocert_order_t *, int,
    const char *, const char *, ngx_uint_t);
#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
static ngx_int_t ngx_autocert_order_swap_by_rename(ngx_autocert_order_t *, int,
    u_char *, const char *, const char *);
static ngx_int_t ngx_autocert_order_recover_at(ngx_autocert_order_t *, int,
    const u_char *, const char *, const char *);
#else
static ngx_int_t ngx_autocert_order_swap_dirs_at(ngx_autocert_order_t *, int,
    const char *, const char *);
#endif
static ngx_int_t ngx_autocert_order_write_tmp_at(ngx_autocert_order_t *, int,
    const char *, ngx_str_t *, ngx_uint_t);

/* The file whose owner cannot be read (win32 only), by inode. */
static ino_t owner_unknown;
#undef ngx_autocert_owner_check
#define ngx_autocert_owner_check(fd, st, log)                                 \
    ((void) (fd), (void) (log),                                               \
     owner_unknown != 0 && (st)->st_ino == owner_unknown ? NGX_ERROR          \
     : (st)->st_uid == geteuid() ? NGX_OK : NGX_DECLINED)

static u_char *
test_pstrdup(ngx_pool_t *pool, ngx_str_t *value)
{
    u_char  *copy = test_alloc(pool, value->len);

    ngx_memcpy(copy, value->data, value->len);
    return copy;
}


int
ngx_http_autocert_no_passphrase_cb(char *buf, int size, int rwflag, void *u)
{
    (void) buf; (void) size; (void) rwflag; (void) u;
    return 0;
}


ngx_int_t
ngx_http_autocert_openssl_error_transient(ngx_err_t err)
{
    return err == ENOMEM;
}


#define ngx_pstrdup test_pstrdup
/* A certificate that is refused or replaces one is in test_shared_gate.c. */
static time_t
ngx_autocert_refused_record(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle; (void) acf; (void) name; (void) key_type;
    (void) pqc_alg;
    abort();
}


static void
ngx_autocert_refused_clear(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, const ngx_autocert_mldsa_t *pqc_alg)
{
    (void) cycle; (void) acf; (void) name; (void) key_type;
    (void) pqc_alg;
}


#include "runtime_store.inc"

static void
test_poll_completion(ngx_cycle_t *cycle)
{
    ngx_event_t event = {0};
    unsigned before = failures;

    event.data = cycle;
    ngx_autocert_sched_timer.timer_set = 1;

    ngx_autocert_runtime_poll(&event);
    CHECK(poll_launches == 1 && ngx_autocert_order == NULL
          && !ngx_autocert_runtime_poll_order, "empty poll retains no owner");

    poll_mode = 1;
    ngx_autocert_runtime_poll(&event);
    CHECK(poll_launches == 2 && ngx_autocert_order == NULL
          && !ngx_autocert_runtime_poll_order, "inline completion releases owner");
    CHECK(sweep_pumps == 0 && sweep_starts == 0,
          "inline poll completion leaves the renewal sweep alone");

    sweep_pumps = 0;
    poll_mode = 2;
    ngx_autocert_runtime_poll(&event);
    CHECK(poll_launches == 3 && ngx_autocert_order == &poll_order
          && ngx_autocert_runtime_poll_order, "async order retains poll owner");
    ngx_autocert_runtime_poll(&event);
    CHECK(poll_launches == 3 && poll_rearms == 4,
          "busy tick rearms without starting another order");

    ngx_autocert_order = NULL;
    ngx_autocert_sched_timer.timer_set = 0;
    ngx_autocert_sched_order_done(cycle);
    CHECK(sweep_pumps == 0 && sweep_starts == 1 && !ngx_autocert_runtime_poll_order,
          "async poll completion resumes the due sweep once");
    ngx_autocert_sched_order_done(cycle);
    CHECK(sweep_pumps == 1 && sweep_starts == 1,
          "ordinary completion still resumes the regular pump");
    printf("TEST runtime-poll-completion: %s\n", failures == before ? "PASS" : "FAIL");
}

static void
test_poll_tighten(ngx_cycle_t *cycle)
{
    ngx_event_t event = {0};
    unsigned before = failures;
    ngx_msec_t ceiling = 12 * 60 * 60 * 1000;

    event.data = cycle;
    ngx_autocert_sched_timer.timer_set = 1;
    ngx_autocert_sched_timer.timer.key = ngx_current_msec + ceiling;
    ngx_autocert_order = NULL;
    ngx_autocert_runtime_poll_order = 0;

    poll_mode = 0;
    poll_window = 0;
    ngx_autocert_runtime_poll(&event);
    CHECK(sweep_rearms == 0, "poll without a certificate read keeps the sweep");

    poll_window = 7 * 24 * 60 * 60;
    ngx_autocert_runtime_poll(&event);
    CHECK(sweep_rearms == 0, "a long window keeps the sweep");

    poll_window = 60 * 60;
    ngx_autocert_runtime_poll(&event);
    CHECK(sweep_rearms == 1 && sweep_delay == 30 * 60 * 1000,
          "reuse without an order brings the sweep to half the window");
    ngx_autocert_runtime_poll(&event);
    CHECK(sweep_rearms == 1, "a later poll does not postpone the sweep");

    poll_mode = 2;
    poll_window = 10;
    ngx_autocert_runtime_poll(&event);
    CHECK(sweep_rearms == 2 && sweep_delay == NGX_AUTOCERT_SCHED_FLOOR,
          "reuse before an async order tightens, down to the floor");

    ngx_autocert_order = NULL;
    ngx_autocert_runtime_poll_order = 0;
    ngx_autocert_sched_timer.timer_set = 0;
    ngx_autocert_sched_window = 0;
    poll_mode = 0;
    poll_window = 0;
    printf("TEST runtime-poll-tighten: %s\n",
           failures == before ? "PASS" : "FAIL");
}

static int
exists(int fd, const char *leaf)
{
    struct stat st;
    return fstatat(fd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0;
}

static void
write_text(int fd, const char *leaf, const char *text)
{
    int f = openat(fd, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    assert(f >= 0);
    assert(write(f, text, strlen(text)) == (ssize_t) strlen(text));
    assert(close(f) == 0);
}

static void
check_text(int fd, const char *leaf, const char *text)
{
    char body[512] = {0};
    int f = openat(fd, leaf, O_RDONLY | O_NOFOLLOW);
    assert(f >= 0);
    ssize_t count = read(f, body, sizeof(body));
    CHECK(count == (ssize_t) strlen(text), "published file length");
    CHECK(count >= 0 && count < (ssize_t) sizeof(body)
          && memcmp(body, text, strlen(text)) == 0, "published file bytes");
    assert(close(f) == 0);
}

static void
complete(ngx_autocert_order_t *order, ngx_int_t rc)
{
    unsigned before = marker_calls, states = state_calls;
    unsigned issuances = issuance_calls, metrics = metrics_calls;
    time_t hold = ca_state.pqc_retry_after;
    time_t expected = order->retry_after > hold ? order->retry_after : hold;
    ngx_autocert_order_complete(order, rc, 0);
    CHECK(ca_state.pqc_retry_after == expected,
          "completion retains the longest CA Retry-After hold");
    CHECK(marker_calls - before
          == (unsigned) (ngx_autocert_sched_runtime && rc == NGX_OK),
          "only successful runtime callback writes marker");
    CHECK(issuance_calls - issuances
          == (unsigned) (ngx_autocert_sched_runtime && rc == NGX_OK),
          "only successful runtime callback records issuance");
    CHECK(metrics_calls - metrics == (unsigned) !ngx_autocert_sched_runtime,
          "only a configured name's order is counted in the metrics");
    CHECK(state_calls - states
          == (unsigned) (ngx_autocert_sched_runtime && rc != NGX_OK),
          "only failed runtime callback records a generic transition");
    if (ngx_autocert_sched_runtime) {
        CHECK(last_state == (rc == NGX_OK ? NGX_AUTOCERT_REQ_ISSUED
                                         : NGX_AUTOCERT_REQ_FAILED),
              "callback records store success or failure");
    }
    while (allocation_count) {
        free(allocations[--allocation_count]);
    }
}

static void
init_order(ngx_autocert_order_t *order, ngx_cycle_t *cycle, char *path,
    int certbot, int runtime)
{
    memset(order, 0, sizeof(*order));
    order->log = cycle->log;
    order->data = cycle;
    order->domain = (ngx_str_t) ngx_string("marker.example");
    order->store_path = (ngx_str_t) {strlen(path), (u_char *) path};
    order->store = certbot ? NGX_HTTP_AUTOCERT_STORE_CERTBOT
                          : NGX_HTTP_AUTOCERT_STORE_SECURE;
    order->key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    order->pool = (ngx_pool_t *) order;
    account.data = &ca_state;
    order->account = &account;
    test_conf.path = order->store_path;
    test_conf.store = order->store;
    test_conf.requests_zone = (ngx_shm_zone_t *) order;
    ngx_autocert_sched_runtime = runtime;
}


static void
test_retry_after_holds(ngx_cycle_t *cycle)
{
    ngx_autocert_order_t order;
    unsigned before = failures;

    for (unsigned runtime = 0; runtime < 2; runtime++) {
        init_order(&order, cycle, "/unused", 0, runtime);
        ca_state.pqc_retry_after = 200;
        order.retry_after = 100;
        complete(&order, NGX_ERROR);
        CHECK(ca_state.pqc_retry_after == 200,
              "completion keeps a later existing CA hold");

        init_order(&order, cycle, "/unused", 0, runtime);
        ca_state.pqc_retry_after = 100;
        order.retry_after = 200;
        complete(&order, NGX_ERROR);
        CHECK(ca_state.pqc_retry_after == 200,
              "completion promotes a later order deadline");

        init_order(&order, cycle, "/unused", 0, runtime);
        ca_state.pqc_retry_after = 200;
        order.retry_after = 0;
        complete(&order, NGX_ERROR);
        CHECK(ca_state.pqc_retry_after == 200,
              "completion without a hint retains the CA hold");
    }

    printf("TEST retry-after-hold-completion-paths: %s\n",
           failures == before ? "PASS" : "FAIL");
}

static void
generation(ngx_autocert_order_t *order, unsigned n, char *key, char *chain)
{
    int len = snprintf(key, 64, "fixture-key-generation-%u", n);
    assert(len >= 0 && len < 64);
    len = snprintf(chain, 256, "-----BEGIN CERTIFICATE-----\n"
                   "fixture-generation-%u\n-----END CERTIFICATE-----\n", n);
    assert(len >= 0 && len < 256);
    order->cert_key_pem = (ngx_str_t) {strlen(key), (u_char *) key};
    order->cert_chain = (ngx_str_t) {strlen(chain), (u_char *) chain};
}

static int
container_fd(const char *path, int certbot)
{
    int fd = ngx_autocert_open_dir_path(path, 0, 0);
    assert(fd >= 0);
    if (certbot) {
        int live = openat(fd, "live", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        assert(live >= 0);
        assert(close(fd) == 0);
        fd = live;
    }
    return fd;
}

static void
test_renewals(char *path, int certbot, unsigned mode, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t order;
    char key[64], chain[256];
    int cfd = -1;
    unsigned before = failures;
    assert(mkdir(path, 0700) == 0);
    init_order(&order, cycle, path, certbot, mode != 0);
    for (unsigned n = 0; n < 3; n++) {
        if (mode == 2 && n > 0) {
            assert(unlinkat(cfd, "marker.example/.autocert-runtime", 0) == 0);
        }
        generation(&order, n, key, chain);
        errno = 0;
        ngx_int_t rc = ngx_autocert_order_store(&order);
        int store_errno = errno;
        printf("renewal layout=%s mode=%u generation=%u rc=%ld errno=%d\n",
               certbot ? "certbot" : "secure", mode, n, (long) rc, store_errno);
        if (cfd == -1) {
            cfd = container_fd(path, certbot);
        }
        CHECK(rc == NGX_OK, "two consecutive renewals succeed");
        CHECK(!exists(cfd, "marker.example.tmp"), "renewal removes staging");
        if (rc == NGX_OK) {
            CHECK(!exists(cfd, "marker.example/.autocert-runtime"),
                  "store does not seed/publish marker before callback");
            check_text(cfd, "marker.example/privkey.pem", key);
            check_text(cfd, "marker.example/fullchain.pem", chain);
        }
        complete(&order, rc);
        if (mode != 0) {
            check_text(cfd, "marker.example/.autocert-runtime", "marker.example");
        } else {
            CHECK(!exists(cfd, "marker.example/.autocert-runtime"),
                  "configured certificate stays marker-free");
        }
    }
    assert(close(cfd) == 0);
    printf("TEST consecutive-renewals-%s-mode-%u: %s\n",
           certbot ? "certbot" : "secure", mode,
           failures == before ? "PASS" : "FAIL");
}

static void
test_errors(char *path, int certbot, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t order;
    char key[64], chain[256];
    unsigned before = failures;
    assert(mkdir(path, 0700) == 0);
    init_order(&order, cycle, path, certbot, 1);
    generation(&order, 0, key, chain);
    ngx_int_t rc = ngx_autocert_order_store(&order);
    assert(rc == NGX_OK);
    complete(&order, rc);
    int cfd = container_fd(path, certbot);

    /* Publish the other keytype, then prove failing EC renewals preserve both. */
    order.key_type = NGX_HTTP_AUTOCERT_KEY_RSA2048;
    rc = ngx_autocert_order_store(&order);
    CHECK(rc == NGX_OK, "dual-cert publication succeeds");
    complete(&order, rc);
    order.key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    generation(&order, 1, key, chain);
    for (unsigned fault = 0; fault < 2; fault++) {
        struct stat old_marker, marker;
        assert(fstatat(cfd, "marker.example/.autocert-runtime", &old_marker, 0) == 0);
        fail_leaf = fault == 0 ? "fullchain.pem" : NULL;
        decline_swap = fault == 1;
        rc = ngx_autocert_order_store(&order);
        CHECK(rc == NGX_ERROR, "failed write/swap aborts transaction");
        complete(&order, rc);
        CHECK(!exists(cfd, "marker.example.tmp"), "failed store removes staging");
        assert(fstatat(cfd, "marker.example/.autocert-runtime", &marker, 0) == 0);
        CHECK(marker.st_ino == old_marker.st_ino && marker.st_nlink == 1,
              "failed store keeps live marker inode and link count");
        check_text(cfd, "marker.example/privkey.pem", "fixture-key-generation-0");
        check_text(cfd, "marker.example/privkey.rsa.pem", "fixture-key-generation-0");
        check_text(cfd, "marker.example/fullchain.pem",
                   "-----BEGIN CERTIFICATE-----\nfixture-generation-0\n"
                   "-----END CERTIFICATE-----\n");
        check_text(cfd, "marker.example/fullchain.rsa.pem",
                   "-----BEGIN CERTIFICATE-----\nfixture-generation-0\n"
                   "-----END CERTIFICATE-----\n");
        check_text(cfd, "marker.example/.autocert-runtime", "marker.example");
    }
    CHECK(write_faults == 1 && swap_faults == 1, "both fault seams executed once");
    fail_leaf = NULL;
    decline_swap = 0;
    write_faults = swap_faults = 0;
    rc = ngx_autocert_order_store(&order);
    CHECK(rc == NGX_OK, "retry after failed transactions succeeds");
    complete(&order, rc);
    CHECK(!exists(cfd, "marker.example.tmp"), "retry removes staging");
    check_text(cfd, "marker.example/privkey.pem", key);
    check_text(cfd, "marker.example/fullchain.pem", chain);
    check_text(cfd, "marker.example/privkey.rsa.pem", "fixture-key-generation-0");
    check_text(cfd, "marker.example/.autocert-runtime", "marker.example");
    assert(close(cfd) == 0);
    printf("TEST rollback-and-retry-%s: %s\n", certbot ? "certbot" : "secure",
           failures == before ? "PASS" : "FAIL");
}

static void
test_cleanup(char *path, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t order;
    unsigned before = failures;
    assert(mkdir(path, 0700) == 0);
    int fd = ngx_autocert_open_dir_path(path, 0, 0);
    assert(fd >= 0);
    init_order(&order, cycle, path, 0, 0);
    write_text(fd, "sentinel", "keep");
    ngx_autocert_order_rm_staging_at(&order, fd, "absent", "live");
    assert(mkdirat(fd, "stage", 0700) == 0);
    int sfd = openat(fd, "stage", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);

    /* Crash residue: only the marker remains. Repeated cleanup is harmless. */
    write_text(sfd, NGX_AUTOCERT_RUNTIME_MARKER, "marker.example");
    ngx_autocert_order_rm_staging_at(&order, fd, "stage", "live");
    CHECK(!exists(fd, "stage"), "marker-only crash residue is removed");
    assert(close(sfd) == 0);
    ngx_autocert_order_rm_staging_at(&order, fd, "stage", "live");

    assert(mkdirat(fd, "links", 0700) == 0);
    sfd = openat(fd, "links", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);
    assert(symlinkat("../sentinel", sfd, NGX_AUTOCERT_RUNTIME_MARKER) == 0);
    ngx_autocert_order_rm_staging_at(&order, fd, "links", "live");
    CHECK(!exists(fd, "links"), "symlink marker is unlinked");
    check_text(fd, "sentinel", "keep");
    assert(close(sfd) == 0);

    assert(mkdirat(fd, "hardlink", 0700) == 0);
    sfd = openat(fd, "hardlink", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);
    assert(linkat(fd, "sentinel", sfd, NGX_AUTOCERT_RUNTIME_MARKER, 0) == 0);
    ngx_autocert_order_rm_staging_at(&order, fd, "hardlink", "live");
    CHECK(!exists(fd, "hardlink"), "hardlink marker entry is unlinked");
    struct stat st;
    assert(fstatat(fd, "sentinel", &st, 0) == 0);
    CHECK(st.st_nlink == 1, "marker unlink preserves target with one link");
    check_text(fd, "sentinel", "keep");
    assert(close(sfd) == 0);

    assert(mkdirat(fd, "outside", 0700) == 0);
    sfd = openat(fd, "outside", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);
    write_text(sfd, NGX_AUTOCERT_RUNTIME_MARKER, "keep");
    assert(symlinkat("outside", fd, "redirect") == 0);
    fail_unlink = EACCES;
    ngx_autocert_order_rm_staging_at(&order, fd, "redirect", "live");
    CHECK(last_log_err == EACCES, "failed unlink logs its own error");
    fail_unlink = EISDIR;
    ngx_autocert_order_rm_staging_at(&order, fd, "redirect", "live");
    CHECK(last_log_err == ELOOP || last_log_err == ENOTDIR,
          "unopened directory logs the open error");
    fail_unlink = 0;
    ngx_autocert_order_rm_staging_at(&order, fd, "redirect", "live");
    CHECK(!exists(fd, "redirect"), "staging symlink removed without following");
    check_text(sfd, NGX_AUTOCERT_RUNTIME_MARKER, "keep");
    assert(close(sfd) == 0);

    assert(mkdirat(fd, "unknown.tmp", 0700) == 0);
    sfd = openat(fd, "unknown.tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);
    write_text(sfd, "foreign", "keep");
    write_text(sfd, NGX_AUTOCERT_RUNTIME_MARKER, "marker.example");
    ngx_autocert_order_rm_staging_at(&order, fd, "unknown.tmp", "live");
    CHECK(!exists(fd, "unknown.tmp"), "unknown entries do not block staging");
    CHECK(!exists(sfd, NGX_AUTOCERT_RUNTIME_MARKER), "known marker removed");
    check_text(fd, "unknown.~1~/foreign", "keep");
    assert(close(sfd) == 0);

    /* A live symlink is not a live dir: nothing may be moved through it. */
    assert(mkdirat(fd, "target", 0700) == 0);
    assert(symlinkat("target", fd, "live") == 0);
    assert(mkdirat(fd, "planted.tmp", 0700) == 0);
    write_text(fd, "planted.tmp/foreign", "keep");
    ngx_autocert_order_rm_staging_at(&order, fd, "planted.tmp", "live");
    CHECK(!exists(fd, "target/foreign"), "live symlink is not followed");
    check_text(fd, "planted.~1~/foreign", "keep");
    assert(close(fd) == 0);
    printf("TEST staging-cleanup-trust-controls: %s\n",
           failures == before ? "PASS" : "FAIL");
}

#define LIVE   "marker.example"
#define STAGE  LIVE ".tmp"
#define ASIDE  LIVE ".~1~"
#define OLD    LIVE ".~0~"

/*
 * Where a failed flush leaves the old files, and the order of calls: 'd' and
 * 'c' flushes, 'x' an exchange, 'r' or 'm' a rename, 'u' an unlink.
 */
#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
#define UNFLUSHED        OLD
#define UNFLUSHED_LEFT   OLD
#define TRACE_FIRST      "dmc"
#define TRACE_RENEW      "dmmcmcu"
#define TRACE_RENEW_INT  "dmmcccmcu"
#define TRACE_UNFLUSHED  "dmmccumd"
#define REFUSED_LOGS     0      /* the recovery refuses, with its fsync log */
#else
#define UNFLUSHED        STAGE
#define UNFLUSHED_LEFT   ASIDE
#define TRACE_FIRST      "drc"
#define TRACE_RENEW      "dxcu"
#define TRACE_RENEW_INT  "dxcccu"
#define TRACE_UNFLUSHED  "dxcurd"
#define REFUSED_LOGS     1
#endif

/* Store one generation for an EC (0) or RSA (1) key and check the live pair. */
static void
store_pair(ngx_autocert_order_t *order, int cfd, int rsa, unsigned n)
{
    char         key[64], chain[256];
    const char  *files[2] = {
        rsa ? LIVE "/privkey.rsa.pem" : LIVE "/privkey.pem",
        rsa ? LIVE "/fullchain.rsa.pem" : LIVE "/fullchain.pem"
    };
    struct stat  st;

    order->key_type = rsa ? NGX_HTTP_AUTOCERT_KEY_RSA2048
                          : NGX_HTTP_AUTOCERT_KEY_P256;
    generation(order, n, key, chain);
    errno = 0;
    ngx_int_t rc = ngx_autocert_order_store(order);
    int err = errno;
    complete(order, rc);
    CHECK(rc == NGX_OK, "store succeeds");
    if (rc != NGX_OK) {
        fprintf(stderr, "  %s store generation %u: errno %d (%s)\n",
                rsa ? "RSA" : "EC", n, err, strerror(err));
        return;
    }
    check_text(cfd, files[0], key);
    check_text(cfd, files[1], chain);
    assert(fstatat(cfd, files[0], &st, AT_SYMLINK_NOFOLLOW) == 0);
    CHECK((st.st_mode & 07777) == 0600, "private key mode");
    assert(fstatat(cfd, files[1], &st, AT_SYMLINK_NOFOLLOW) == 0);
    CHECK((st.st_mode & 07777) == 0644, "chain mode");
    assert(fstatat(cfd, LIVE, &st, AT_SYMLINK_NOFOLLOW) == 0);
    CHECK(S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0700, "live dir mode");
}

static int
start_store(ngx_autocert_order_t *order, ngx_cycle_t *cycle, char *path,
    int certbot)
{
    assert(mkdir(path, 0700) == 0);
    if (certbot) {
        char live[1024];
        int len = snprintf(live, sizeof(live), "%s/live", path);
        assert(len >= 0 && len < (int) sizeof(live));
        assert(mkdir(live, 0755) == 0);
    }
    init_order(order, cycle, path, certbot, 0);
    kept_logs = stuck_logs = read_logs = 0;
    read_errno = 0;
    left_logs = left_out_kept_logs = foreign_count = 0;
    return container_fd(path, certbot);
}

/* Files, a subdirectory and symlinks that an operator put in the live dir. */
static void
test_unknown_entries(char *path, int certbot, unsigned keys, int extra,
    ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    char                  target[64];
    struct stat           before_st, st;
    unsigned              before = failures;
    int                   cfd = start_store(&order, cycle, path, certbot);

    for (int rsa = 0; rsa < 2; rsa++) {
        if (keys & (1u << rsa)) {
            store_pair(&order, cfd, rsa, 0);
        }
    }
    if (extra) {
        write_text(cfd, LIVE "/README", "keep");
        assert(mkdirat(cfd, LIVE "/notes", 0750) == 0);
        write_text(cfd, LIVE "/notes/inner", "inner");
        write_text(cfd, "outside", "outside");
        assert(symlinkat("../outside", cfd, LIVE "/link") == 0);
        assert(symlinkat("nowhere", cfd, LIVE "/dangling") == 0);
        assert(fstatat(cfd, LIVE "/README", &before_st, 0) == 0);
    }

    for (unsigned n = 1; n < 4; n++) {
        for (int rsa = 0; rsa < 2; rsa++) {
            if (!(keys & (1u << rsa))) {
                continue;
            }
            store_pair(&order, cfd, rsa, n);
            CHECK(!exists(cfd, STAGE), "store leaves no staging dir");
            CHECK(!exists(cfd, ASIDE), "store moves nothing aside");
            CHECK(exists(cfd, LIVE "/README") == extra, "README in live dir");
            if (!extra || !exists(cfd, LIVE "/README")) {
                continue;
            }
            check_text(cfd, LIVE "/README", "keep");
            assert(fstatat(cfd, LIVE "/README", &st, 0) == 0);
            CHECK(st.st_ino == before_st.st_ino && st.st_nlink == 1
                  && st.st_mode == before_st.st_mode, "README is the same file");
            check_text(cfd, LIVE "/notes/inner", "inner");
            ssize_t len = readlinkat(cfd, LIVE "/link", target, sizeof(target));
            CHECK(len == 10 && memcmp(target, "../outside", 10) == 0,
                  "symlink moved, not followed");
            CHECK(exists(cfd, LIVE "/dangling"), "dangling symlink kept");
            check_text(cfd, "outside", "outside");
        }
    }

    /* A store that fails before the swap leaves the live dir alone. */
    if (extra && failures == before && (keys & 1)) {
        char key[64], chain[256];
        order.key_type = NGX_HTTP_AUTOCERT_KEY_P256;
        generation(&order, 9, key, chain);
        fail_leaf = "fullchain.pem";
        ngx_int_t rc = ngx_autocert_order_store(&order);
        fail_leaf = NULL;
        write_faults = 0;
        complete(&order, rc);
        CHECK(rc == NGX_ERROR, "failed write aborts the store");
        check_text(cfd, LIVE "/privkey.pem", "fixture-key-generation-3");
        check_text(cfd, LIVE "/README", "keep");
        CHECK(!exists(cfd, STAGE), "failed store leaves no staging dir");
    }
    CHECK(kept_logs == 0 && stuck_logs == 0, "nothing to report");
    assert(close(cfd) == 0);
    printf("TEST unknown-entries-%s-keys-%u-extra-%d: %s\n",
           certbot ? "certbot" : "secure", keys, extra,
           failures == before ? "PASS" : "FAIL");
}

/* Staging dirs left by a crash: before the swap (partial) or after (full). */
static void
test_crash_leftovers(char *path, int certbot, int full, int extra, int live,
    ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    unsigned              before = failures;
    int                   cfd = start_store(&order, cycle, path, certbot);

    if (live) {
        store_pair(&order, cfd, 0, 0);
        store_pair(&order, cfd, 1, 0);
    }
    assert(mkdirat(cfd, STAGE, 0700) == 0);
    int sfd = openat(cfd, STAGE, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);
    write_text(sfd, "privkey.pem", "stale");
    if (full) {
        for (int i = 0; ngx_autocert_store_files[i] != NULL; i++) {
            if (!exists(sfd, ngx_autocert_store_files[i])) {
                write_text(sfd, ngx_autocert_store_files[i], "stale");
            }
        }
        write_text(sfd, NGX_AUTOCERT_RUNTIME_MARKER, "marker.example");
    }
    if (extra) {
        write_text(sfd, "README", "keep");
    }
    assert(close(sfd) == 0);

    for (unsigned n = 1; n < 3; n++) {
        store_pair(&order, cfd, 0, n);
        CHECK(!exists(cfd, STAGE), "crash leftover is cleared");
        CHECK(!exists(cfd, LIVE "/.autocert-runtime"),
              "stale marker does not reach the live dir");
        if (live) {
            check_text(cfd, LIVE "/privkey.rsa.pem", "fixture-key-generation-0");
        } else {
            CHECK(!exists(cfd, LIVE "/privkey.rsa.pem"),
                  "stale key does not reach the live dir");
        }
        CHECK(exists(cfd, LIVE "/README") == (extra && live)
              && exists(cfd, ASIDE) == (extra && !live),
              "unknown file goes to the live dir, or aside without one");
        if (extra && failures == before) {
            check_text(cfd, live ? LIVE "/README" : ASIDE "/README", "keep");
        }
    }
    CHECK(!exists(cfd, ASIDE "/privkey.pem"), "no stale key is kept");
    CHECK(kept_logs == (unsigned) (extra && !live), "kept leftover is logged");
    assert(close(cfd) == 0);
    printf("TEST crash-leftover-%s-full-%d-extra-%d-live-%d: %s\n",
           certbot ? "certbot" : "secure", full, extra, live,
           failures == before ? "PASS" : "FAIL");
}

/* Entries that cannot go back: kept aside, logged, bounded, never deleted. */
static void
test_kept_aside(char *path, int certbot, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    char                  name[64], key[64], chain[256];
    unsigned              before = failures;
    int                   cfd = start_store(&order, cycle, path, certbot);

    store_pair(&order, cfd, 0, 0);

    /* A failed read keeps staging, and the next store puts the file back. */
    write_text(cfd, LIVE "/README", "keep");
    fail_readdir = 1;
    store_pair(&order, cfd, 0, 1);
    fail_readdir = 0;
    CHECK(read_logs == 1, "failed read is logged");
    check_text(cfd, STAGE "/README", "keep");
    store_pair(&order, cfd, 0, 2);
    CHECK(!exists(cfd, STAGE) && !exists(cfd, ASIDE), "nothing left over");
    check_text(cfd, LIVE "/README", "keep");
    assert(unlinkat(cfd, LIVE "/README", 0) == 0);

    /* A leftover under a certificate file name must not enter the live dir. */
    assert(mkdirat(cfd, STAGE, 0700) == 0);
    assert(mkdirat(cfd, STAGE "/privkey.rsa.pem", 0700) == 0);
    write_text(cfd, STAGE "/privkey.rsa.pem/inner", "inner");
    store_pair(&order, cfd, 0, 3);
    CHECK(!exists(cfd, LIVE "/privkey.rsa.pem"), "known name stays out of live");
    check_text(cfd, ASIDE "/privkey.rsa.pem/inner", "inner");
    assert(unlinkat(cfd, ASIDE "/privkey.rsa.pem/inner", 0) == 0);
    assert(unlinkat(cfd, ASIDE "/privkey.rsa.pem", AT_REMOVEDIR) == 0);
    assert(unlinkat(cfd, ASIDE, AT_REMOVEDIR) == 0);
    kept_logs = 0;

    /* The file cannot be moved back: one numbered directory per store. */
    for (unsigned n = 1; n <= NGX_AUTOCERT_STORE_ASIDE_MAX; n++) {
        write_text(cfd, LIVE "/README", "keep");
        fail_move = 1;
        store_pair(&order, cfd, 0, n);
        fail_move = 0;
        CHECK(!exists(cfd, STAGE), "staging name is free again");
        CHECK(kept_logs == n && stuck_logs == 0, "kept directory is logged");
        snprintf(name, sizeof(name), LIVE ".~%u~/README", n);
        check_text(cfd, name, "keep");
    }

    /* All names taken: the swap still commits, then stores fail loudly. */
    write_text(cfd, LIVE "/README", "last");
    fail_move = 1;
    store_pair(&order, cfd, 0, 20);
    CHECK(stuck_logs == 1, "failed removal is logged");
    check_text(cfd, STAGE "/README", "last");
    order.key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    generation(&order, 21, key, chain);
    ngx_int_t rc = ngx_autocert_order_store(&order);
    complete(&order, rc);
    CHECK(rc == NGX_ERROR && stuck_logs == 2, "full bound fails the store");
    check_text(cfd, LIVE "/privkey.pem", "fixture-key-generation-20");
    check_text(cfd, STAGE "/README", "last");
    for (unsigned n = 1; n <= NGX_AUTOCERT_STORE_ASIDE_MAX; n++) {
        snprintf(name, sizeof(name), LIVE ".~%u~/README", n);
        check_text(cfd, name, "keep");
    }

    /* Freeing one name is enough to recover. */
    assert(unlinkat(cfd, LIVE ".~5~/README", 0) == 0);
    assert(unlinkat(cfd, LIVE ".~5~", AT_REMOVEDIR) == 0);
    store_pair(&order, cfd, 0, 22);
    fail_move = 0;
    check_text(cfd, LIVE ".~5~/README", "last");

    /* A live file with the same name wins; the older one is kept aside. */
    assert(unlinkat(cfd, ASIDE "/README", 0) == 0);
    assert(unlinkat(cfd, ASIDE, AT_REMOVEDIR) == 0);
    write_text(cfd, LIVE "/README", "new");
    assert(mkdirat(cfd, STAGE, 0700) == 0);
    write_text(cfd, STAGE "/README", "old");
    write_text(cfd, STAGE "/other", "other");
    store_pair(&order, cfd, 0, 23);
    check_text(cfd, LIVE "/README", "new");
    check_text(cfd, LIVE "/other", "other");
    check_text(cfd, ASIDE "/README", "old");
    CHECK(!exists(cfd, ASIDE "/other"), "only the clash is kept aside");
    assert(close(cfd) == 0);
    printf("TEST kept-aside-%s: %s\n", certbot ? "certbot" : "secure",
           failures == before ? "PASS" : "FAIL");
}

/* A rename error other than a taken name is logged with its own errno. */
static void
test_aside_errors(char *path, int certbot, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    char                  key[64], chain[256];
    unsigned              before = failures;
    int                   cfd = start_store(&order, cycle, path, certbot);

    store_pair(&order, cfd, 0, 31);
    aside_err_logs = 0;
    write_text(cfd, LIVE "/README", "keep");
    fail_move = 1;
    fail_aside = EACCES;
    generation(&order, 30, key, chain);
    {
        ngx_int_t rc = ngx_autocert_order_store(&order);

        complete(&order, rc);
        CHECK(rc == NGX_OK && aside_err_logs == 1 && aside_errno == EACCES,
              "other rename error is logged with its errno");
    }
    fail_move = 0;
    fail_aside = 0;
    if (exists(cfd, STAGE "/README")) {
        assert(unlinkat(cfd, STAGE "/README", 0) == 0);
    }
    if (exists(cfd, STAGE)) {
        assert(unlinkat(cfd, STAGE, AT_REMOVEDIR) == 0);
    }
    assert(close(cfd) == 0);
    printf("TEST aside-errors-%s: %s\n", certbot ? "certbot" : "secure",
           failures == before ? "PASS" : "FAIL");
}

#define TEST_UID  33

/* Give a stored file to another user; mode as that user left it. */
static void
make_foreign(int cfd, const char *name, mode_t mode)
{
    if (real_owner) {
        assert(seteuid(0) == 0);
        assert(fchownat(cfd, name, 0, 0, AT_SYMLINK_NOFOLLOW) == 0);
        assert(fchmodat(cfd, name, mode, 0) == 0);
        assert(seteuid(TEST_UID) == 0);
        return;
    }
    assert(fchmodat(cfd, name, mode, 0) == 0);
    assert(foreign_count < 8);
    assert(fstatat(cfd, name, &foreign[foreign_count++], 0) == 0);
}

/* A file set aside may still be unreadable for the test user. */
static void
check_kept(int cfd, const char *name, const char *text)
{
    if (real_owner) {
        assert(seteuid(0) == 0);
    }
    CHECK(exists(cfd, name), name);
    if (exists(cfd, name)) {
        check_text(cfd, name, text);
    }
    if (real_owner) {
        assert(seteuid(TEST_UID) == 0);
    }
}

static const char *const pair_name[2][4] = {
    { "privkey.pem", "fullchain.pem", "cert.pem", "chain.pem" },
    { "privkey.rsa.pem", "fullchain.rsa.pem", "cert.rsa.pem", "chain.rsa.pem" }
};

static const char *
in_dir(const char *dir, const char *name)
{
    static char  buf[4][96];
    static int   n;

    n = (n + 1) % 4;
    assert(snprintf(buf[n], sizeof(buf[n]), "%s/%s", dir, name)
           < (int) sizeof(buf[n]));
    return buf[n];
}

static void
seed_both(ngx_autocert_order_t *order, int cfd)
{
    store_pair(order, cfd, 0, 0);
    store_pair(order, cfd, 1, 0);
    write_text(cfd, LIVE "/README", "keep");
    write_text(cfd, LIVE "/.autocert-runtime", LIVE);
}

static void
drop_dir(int cfd, const char *dir)
{
    static const char *const other[] = { "README", ".autocert-runtime" };

    if (!exists(cfd, dir)) {
        return;
    }
    if (real_owner) {
        assert(seteuid(0) == 0);
    }
    for (int i = 0; i < 8; i++) {
        (void) unlinkat(cfd, in_dir(dir, pair_name[i / 4][i % 4]), 0);
    }
    (void) unlinkat(cfd, in_dir(dir, other[0]), 0);
    (void) unlinkat(cfd, in_dir(dir, other[1]), 0);
    assert(unlinkat(cfd, dir, AT_REMOVEDIR) == 0);
    if (real_owner) {
        assert(seteuid(TEST_UID) == 0);
    }
}

enum { LINKED, COPIED, LEFT_OUT };

/*
 * Renew one keytype while files of the other one have another owner, or while
 * the filesystem has no hardlinks. mode[] is per key, fullchain, cert, chain:
 * 0 leaves the file ours. expect[] is for the key, the fullchain and the
 * certbot files.
 */
static void
test_other_owner(ngx_autocert_order_t *order, int cfd, int certbot)
{
    static const struct {
        const char  *name;
        int          own;           /* change our own file, no hardlinks */
        mode_t       mode[4];
        int          expect[3];
        int          both;          /* the renewed keytype is foreign too */
    } t[] = {
        { "own files", 0, {0, 0, 0, 0}, {LINKED, LINKED, LINKED}, 0 },
        { "all foreign", 0, {0600, 0644, 0644, 0644},
          {LEFT_OUT, LEFT_OUT, LEFT_OUT}, 0 },
        { "both keytypes foreign", 0, {0600, 0644, 0644, 0644},
          {LEFT_OUT, LEFT_OUT, LEFT_OUT}, 1 },
        { "foreign key", 0, {0600, 0, 0, 0},
          {LEFT_OUT, LEFT_OUT, LEFT_OUT}, 0 },
        { "foreign readable key", 0, {0644, 0, 0, 0},
          {LEFT_OUT, LEFT_OUT, LEFT_OUT}, 0 },
        { "foreign chains", 0, {0, 0644, 0644, 0644},
          {LINKED, COPIED, COPIED}, 0 },
        { "foreign unreadable chain", 0, {0, 0600, 0, 0},
          {LEFT_OUT, LEFT_OUT, LEFT_OUT}, 0 },
        { "foreign unreadable cert.pem", 0, {0, 0, 0600, 0},
          {LINKED, LINKED, LEFT_OUT}, 0 },
        { "no hardlinks", 1, {0, 0, 0, 0}, {COPIED, COPIED, COPIED}, 0 },
        { "no hardlinks, open key", 1, {0644, 0, 0, 0},
          {LEFT_OUT, LEFT_OUT, LEFT_OUT}, 0 },
    };

    for (unsigned n = 0; n < sizeof(t) / sizeof(t[0]) * 2; n++) {
        unsigned     c = n / 2, before = failures, left = 0, copied = 0;
        int          rsa = n % 2, other = !rsa, files = certbot ? 4 : 2;
        char         key[64], chain[256];
        const char  *text[4] = { key, chain, chain, "" };
        struct stat  old[4], st;

        if ((!certbot && strstr(t[c].name, "cert.pem") != NULL)
            || (real_owner && t[c].own))
        {
            continue;
        }

        foreign_count = 0;
        seed_both(order, cfd);
        generation(order, 0, key, chain);
        for (int i = 0; i < files; i++) {
            const char *name = in_dir(LIVE, pair_name[other][i]);
            if (t[c].mode[i] != 0 && t[c].own) {
                assert(fchmodat(cfd, name, t[c].mode[i], 0) == 0);
            } else if (t[c].mode[i] != 0) {
                make_foreign(cfd, name, t[c].mode[i]);
                if (t[c].both) {
                    make_foreign(cfd, in_dir(LIVE, pair_name[rsa][i]),
                                 t[c].mode[i]);
                }
            }
            assert(fstatat(cfd, name, &old[i], AT_SYMLINK_NOFOLLOW) == 0);
            left += t[c].expect[i < 2 ? i : 2] == LEFT_OUT;
            copied += t[c].expect[i < 2 ? i : 2] == COPIED;
        }

        left_logs = left_out_kept_logs = file_syncs = copy_logs = 0;
        no_links = t[c].own;
        store_pair(order, cfd, rsa, 1);
        no_links = 0;

        for (int i = 0; i < files; i++) {
            const char *live = in_dir(LIVE, pair_name[other][i]);
            int want = t[c].expect[i < 2 ? i : 2];

            if (want == LEFT_OUT) {
                CHECK(!exists(cfd, live), "file is left out");
                check_kept(cfd, in_dir(ASIDE, pair_name[other][i]), text[i]);
                continue;
            }
            CHECK(exists(cfd, live), "file is carried over");
            if (!exists(cfd, live)) {
                continue;
            }
            check_text(cfd, live, text[i]);
            assert(fstatat(cfd, live, &st, AT_SYMLINK_NOFOLLOW) == 0);
            CHECK((st.st_ino == old[i].st_ino) == (want == LINKED),
                  "linked or copied as expected");
            CHECK(st.st_uid == geteuid()
                  && (st.st_mode & 07777) == (i == 0 ? 0600 : 0644),
                  "owner and mode of the carried file");
        }
        CHECK(file_syncs == (unsigned) files + copied, "every copy is flushed");
        CHECK(copy_logs == copied, "every copy is logged");
        CHECK(left_logs == (left != 0) && left_out_kept_logs == (left != 0),
              "one reason and one place are logged");
        CHECK(exists(cfd, ASIDE) == (left != 0), "old dir kept only if needed");
        CHECK(!exists(cfd, in_dir(ASIDE, pair_name[rsa][0]))
              && !exists(cfd, in_dir(ASIDE, pair_name[rsa][1]))
              && !exists(cfd, ASIDE "/.autocert-runtime"),
              "the replaced pair and marker are not kept");
        CHECK(!exists(cfd, STAGE) && !exists(cfd, LIVE ".~2~"),
              "nothing else is left over");
        check_text(cfd, LIVE "/README", "keep");

        /*
         * The other keytype is issued next; both pairs are then ours. Forget
         * the stand-ins: ext4 gives a removed file's inode to a new one.
         */
        foreign_count = 0;
        if (failures == before) {
            store_pair(order, cfd, other, 2);
            generation(order, 1, key, chain);
            check_text(cfd, in_dir(LIVE, pair_name[rsa][0]), key);
            check_text(cfd, in_dir(LIVE, pair_name[rsa][1]), chain);
            CHECK(!exists(cfd, LIVE ".~2~"), "second store keeps nothing");
        }
        if (failures != before) {
            fprintf(stderr, "  in case \"%s\", %s renewed, certbot %d, %s\n",
                    t[c].name, rsa ? "RSA" : "EC", certbot,
                    real_owner ? "real owner" : "simulated owner");
        }
        drop_dir(cfd, ASIDE);
        drop_dir(cfd, STAGE);
        drop_dir(cfd, LIVE ".~2~");
        drop_dir(cfd, LIVE);
    }
    foreign_count = 0;
}

/* The new EC pair is refused; both live pairs stay as they were. */
static void
check_refused(ngx_autocert_order_t *order, int cfd, const char *what)
{
    char      key[64], chain[256];
    unsigned  before = failures;

    order->key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    generation(order, 1, key, chain);
    ngx_int_t rc = ngx_autocert_order_store(order);
    complete(order, rc);
    CHECK(rc == NGX_ERROR, "store is refused");
    generation(order, 0, key, chain);
    check_kept(cfd, LIVE "/privkey.pem", key);
    check_kept(cfd, LIVE "/fullchain.pem", chain);
    check_kept(cfd, LIVE "/privkey.rsa.pem", key);
    CHECK(!exists(cfd, STAGE), "no staging dir is left");
    if (failures != before) {
        fprintf(stderr, "  in \"%s\"\n", what);
    }
}

static void
test_other_owner_errors(ngx_autocert_order_t *order, int cfd)
{
    char  name[64], key[64], chain[256];
    int   status;

    left_logs = 0;

    /* Failures that may pass by themselves cost one store, not a pair. */
    seed_both(order, cfd);
    generation(order, 0, key, chain);
    fail_link = ENOSPC;
    check_refused(order, cfd, "no space for a link");
    fail_link = 0;
    no_links = 1;
    fail_open = EMFILE;
    check_refused(order, cfd, "no descriptor for the copy");
    fail_open = 0;
    fail_leaf = "fullchain.rsa.pem";
    check_refused(order, cfd, "failed write of the copy");
    fail_leaf = NULL;
    write_faults = 0;
    check_text(cfd, LIVE "/fullchain.rsa.pem", chain);
    CHECK(!exists(cfd, ASIDE) && left_logs == 0, "nothing was left out");

    /* An owner that cannot be read says nothing about the file. */
    struct stat  key_st;
    assert(fstatat(cfd, LIVE "/privkey.rsa.pem", &key_st, 0) == 0);
    owner_unknown = key_st.st_ino;
    check_refused(order, cfd, "key owner not readable");
    owner_unknown = 0;
    CHECK(!exists(cfd, ASIDE) && left_logs == 0, "unknown owner left out");

    /* No name for the old files, for another reason than taken names. */
    make_foreign(cfd, in_dir(LIVE, pair_name[1][0]), 0600);
    aside_err_logs = 0;
    fail_aside = EACCES;
    check_refused(order, cfd, "rename for the old files fails");
    fail_aside = 0;
    CHECK(aside_err_logs == 1 && aside_errno == EACCES,
          "set-aside error is logged with its errno");
    CHECK(!exists(cfd, ASIDE), "failed rename keeps nothing aside");
    foreign_count = 0;
    generation(order, 0, key, chain);

    /* A symlink that races in is not followed. */
    write_text(cfd, "outside", "outside");
    race_leaf = "fullchain.rsa.pem";
    race_type = S_IFLNK;
    check_refused(order, cfd, "symlink race");
    CHECK(race_leaf == NULL, "symlink race ran");
    assert(unlinkat(cfd, LIVE "/fullchain.rsa.pem", 0) == 0);
    write_text(cfd, LIVE "/fullchain.rsa.pem", chain);

    /* Nor does a FIFO stall the store. */
    race_leaf = "fullchain.rsa.pem";
    race_type = S_IFIFO;
    alarm(20);
    store_pair(order, cfd, 0, 1);
    alarm(0);
    CHECK(!exists(cfd, LIVE "/privkey.rsa.pem"), "FIFO takes its pair along");
    check_kept(cfd, ASIDE "/privkey.rsa.pem", "fixture-key-generation-0");
    drop_dir(cfd, ASIDE);
    drop_dir(cfd, LIVE);

    /* Serving refuses a larger file. */
    seed_both(order, cfd);
    int fd = openat(cfd, LIVE "/fullchain.rsa.pem", O_WRONLY);
    assert(fd >= 0 && ftruncate(fd, 1024 * 1024 + 1) == 0);
    assert(close(fd) == 0);
    store_pair(order, cfd, 0, 1);
    CHECK(!exists(cfd, LIVE "/privkey.rsa.pem"), "large file is left out");
    check_kept(cfd, ASIDE "/privkey.rsa.pem", "fixture-key-generation-0");
    drop_dir(cfd, ASIDE);
    drop_dir(cfd, LIVE);
    no_links = 0;

    /* No swap: the new dir gives its name back. */
    seed_both(order, cfd);
    make_foreign(cfd, LIVE "/privkey.rsa.pem", 0600);
    decline_swap = 1;
    check_refused(order, cfd, "swap not supported");
    decline_swap = 0;
    swap_faults = 0;
    CHECK(!exists(cfd, ASIDE), "failed swap keeps nothing aside");

    /* No name to keep the pair under: refuse rather than delete it. */
    for (unsigned n = 1; n <= NGX_AUTOCERT_STORE_ASIDE_MAX; n++) {
        snprintf(name, sizeof(name), LIVE ".~%u~", n);
        assert(mkdirat(cfd, name, 0700) == 0);
    }
    check_refused(order, cfd, "all names taken");
    for (unsigned n = 1; n <= NGX_AUTOCERT_STORE_ASIDE_MAX; n++) {
        snprintf(name, sizeof(name), LIVE ".~%u~", n);
        assert(unlinkat(cfd, name, AT_REMOVEDIR) == 0);
    }

    /* A crash right after the swap: the next store must not delete the pair. */
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        crash_after_swap = 1;
        order->key_type = NGX_HTTP_AUTOCERT_KEY_P256;
        generation(order, 1, key, chain);
        (void) ngx_autocert_order_store(order);
        _exit(2);
    }
    assert(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "crashed in the swap");
    check_text(cfd, LIVE "/privkey.pem", "fixture-key-generation-1");
    store_pair(order, cfd, 0, 2);
    store_pair(order, cfd, 1, 2);
    check_kept(cfd, ASIDE "/privkey.rsa.pem", "fixture-key-generation-0");
    check_kept(cfd, ASIDE "/fullchain.rsa.pem",
               "-----BEGIN CERTIFICATE-----\nfixture-generation-0\n"
               "-----END CERTIFICATE-----\n");
    foreign_count = 0;
}

/* The generation n pair of one keytype is complete in <dir>. */
static void
check_pair(int cfd, const char *dir, int rsa, unsigned n)
{
    ngx_autocert_order_t  pair;
    char                  key[64], chain[256];

    generation(&pair, n, key, chain);
    check_kept(cfd, in_dir(dir, pair_name[rsa][0]), key);
    check_kept(cfd, in_dir(dir, pair_name[rsa][1]), chain);
}

/* A read error after one of two files has moved: neither file is lost, the new
 * pair stays live, and the next store moves the other file. */
static void
test_read_error(char *path, int certbot, ngx_cycle_t *cycle)
{
    static const char    *files[] = {"README", "NOTES"};
    ngx_autocert_order_t  order;
    unsigned              before = failures;
    int                   cfd = start_store(&order, cycle, path, certbot);
    int                   live[2], i;

    store_pair(&order, cfd, 1, 0);
    store_pair(&order, cfd, 0, 0);
    write_text(cfd, LIVE "/README", "README");
    write_text(cfd, LIVE "/NOTES", "NOTES");

    fail_read_after = 2;
    store_pair(&order, cfd, 0, 1);      /* checks the live pair */
    CHECK(fail_read_after == 1, "one file was listed before the error");
    fail_read_after = 0;

    CHECK(read_logs == 1 && read_errno == EIO, "read error is logged");
    CHECK(kept_logs == 0 && !exists(cfd, ASIDE), "staging is not set aside");
    for (i = 0; i < 2; i++) {
        live[i] = exists(cfd, in_dir(LIVE, files[i]));
        CHECK(exists(cfd, in_dir(STAGE, files[i])) == !live[i],
              "file is in one place");
        if (live[i] || exists(cfd, in_dir(STAGE, files[i]))) {
            check_text(cfd, in_dir(live[i] ? LIVE : STAGE, files[i]),
                       files[i]);
        }
    }
    CHECK(live[0] + live[1] == 1, "exactly one file has moved");
    check_pair(cfd, LIVE, 1, 0);

    store_pair(&order, cfd, 0, 2);
    CHECK(!exists(cfd, STAGE) && !exists(cfd, ASIDE), "nothing left over");
    for (i = 0; i < 2; i++) {
        check_text(cfd, in_dir(LIVE, files[i]), files[i]);
    }
    check_pair(cfd, LIVE, 1, 0);
    assert(close(cfd) == 0);
    printf("TEST read-error-after-move-%s: %s\n",
           certbot ? "certbot" : "secure",
           failures == before ? "PASS" : "FAIL");
}

/* The swap is flushed before any old file goes, and a failed flush keeps them. */
static void
test_flush(char *path, int certbot, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    char                  key[64], chain[256];
    unsigned              before = failures;
    int                   cfd = start_store(&order, cycle, path, certbot);

    unflushed_logs = refused_logs = 0;
    flush_errno = EIO;

    /* First issuance: the pair is live although the flush failed. */
    flush_faults = -1;
    trace[0] = '\0';
    store_pair(&order, cfd, 0, 0);
    CHECK(strcmp(trace, TRACE_FIRST) == 0, "first issuance: rename, then flush");
    CHECK(unflushed_logs == 1, "unflushed first issuance is logged");
    CHECK(!exists(cfd, STAGE), "first issuance leaves no staging dir");

    /* Good renewal; an interrupted flush is repeated, not a failure. */
    flush_errno = EINTR;
    for (int intr = 0; intr < 3; intr += 2) {
        flush_faults = intr;
        trace[0] = '\0';
        store_pair(&order, cfd, 0, 1);
        const char *want = intr ? TRACE_RENEW_INT : TRACE_RENEW;
        CHECK(strncmp(trace, want, strlen(want)) == 0,
              "renewal: swap, flush, then delete");
        CHECK(!exists(cfd, STAGE) && unflushed_logs == 1,
              "flushed renewal cleans up");
    }
    flush_errno = EIO;

    /* Failed flush: both pairs are complete, only the marker goes. */
    store_pair(&order, cfd, 1, 1);
    write_text(cfd, LIVE "/README", "keep");
    write_text(cfd, LIVE "/" NGX_AUTOCERT_RUNTIME_MARKER, LIVE);
    flush_faults = -1;
    trace[0] = '\0';
    store_pair(&order, cfd, 0, 2);
    CHECK(strcmp(trace, TRACE_UNFLUSHED) == 0,
          "failed flush: marker removed, README moved back, nothing else");
    CHECK(unflushed_logs == 2, "unflushed renewal is logged");
    check_pair(cfd, UNFLUSHED, 0, 1);
    check_pair(cfd, UNFLUSHED, 1, 1);
    check_pair(cfd, LIVE, 1, 1);
    CHECK(!exists(cfd, UNFLUSHED "/" NGX_AUTOCERT_RUNTIME_MARKER),
          "old marker is not kept");
    check_text(cfd, LIVE "/README", "keep");

    /* Still no flush: the next store must not touch either directory. */
    trace[0] = '\0';
    order.key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    generation(&order, 3, key, chain);
    ngx_int_t rc = ngx_autocert_order_store(&order);
    complete(&order, rc);
    CHECK(rc == NGX_ERROR && refused_logs == REFUSED_LOGS,
          "store is refused and logged");
    CHECK(strcmp(trace, "c") == 0, "refused store changes nothing");
    check_pair(cfd, LIVE, 0, 2);
    check_pair(cfd, UNFLUSHED, 0, 1);

    /* The flush works again: first flush, then clear the old files. */
    flush_faults = 0;
    trace[0] = '\0';
    store_pair(&order, cfd, 0, 4);
    CHECK(strncmp(trace, "cu", 2) == 0, "leftover is flushed before deletion");
    CHECK(!exists(cfd, UNFLUSHED) && !exists(cfd, ASIDE),
          "old files are cleared");
    check_pair(cfd, LIVE, 1, 1);
    check_text(cfd, LIVE "/README", "keep");

    /* Files left out of the new dir: the whole old dir stays aside. */
    make_foreign(cfd, LIVE "/privkey.rsa.pem", 0600);
    flush_faults = -1;
    store_pair(&order, cfd, 0, 5);
    flush_faults = 0;
    foreign_count = 0;
    CHECK(unflushed_logs == 3, "unflushed left-out renewal is logged");
    CHECK(!exists(cfd, STAGE) && !exists(cfd, LIVE "/privkey.rsa.pem"),
          "foreign pair is left out");
    check_pair(cfd, UNFLUSHED_LEFT, 0, 4);
    check_pair(cfd, UNFLUSHED_LEFT, 1, 1);
    store_pair(&order, cfd, 0, 6);
#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
    /* The recovery drops from ".~0~" what the live dir has, too. */
    check_pair(cfd, ASIDE, 1, 1);
    CHECK(!exists(cfd, OLD), "no .~0~ is left");
#else
    check_pair(cfd, ASIDE, 0, 4);
#endif

    assert(close(cfd) == 0);
    printf("TEST flush-order-%s: %s\n", certbot ? "certbot" : "secure",
           failures == before ? "PASS" : "FAIL");
}

#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
#include "test_runtime_store_rename.inc.c"
#endif

static void
test_foreign(char *path, int certbot, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order;
    unsigned              before = failures;
    int                   cfd = start_store(&order, cycle, path, certbot);

    test_other_owner(&order, cfd, certbot);
    if (!real_owner) {
        test_other_owner_errors(&order, cfd);
    }
    assert(close(cfd) == 0);
    printf("TEST other-owner-%s-%s: %s\n", certbot ? "certbot" : "secure",
           real_owner ? "real" : "simulated",
           failures == before ? "PASS" : "FAIL");
}

/* As root: the same with files of root, as another uid and without seams. */
static void
test_foreign_real(const char *base, ngx_cycle_t *cycle)
{
    char   path[1024], dir[1024], flag = '0';
    int    fd = open("/proc/sys/fs/protected_hardlinks", O_RDONLY);
    gid_t  gid = getegid();

    if (fd != -1) {
        assert(read(fd, &flag, 1) == 1);
        assert(close(fd) == 0);
    }
    if (geteuid() != 0 || flag != '1') {
        printf("TEST other-owner-real: SKIP (needs root and "
               "fs.protected_hardlinks=1)\n");
        return;
    }

    assert(snprintf(dir, sizeof(dir), "%s/real", base) < (int) sizeof(dir));
    assert(mkdir(dir, 0700) == 0 && chown(dir, TEST_UID, TEST_UID) == 0);
    assert(chmod(base, 0755) == 0);
    assert(setgroups(0, NULL) == 0 && setegid(TEST_UID) == 0);
    assert(seteuid(TEST_UID) == 0);
    if ((fd = ngx_autocert_open_dir_path(dir, 0, 0)) == -1) {
        printf("TEST other-owner-real: SKIP (uid %d cannot reach %s)\n",
               TEST_UID, dir);
    } else {
        assert(close(fd) == 0);
        real_owner = 1;
        for (int certbot = 0; certbot < 2; certbot++) {
            assert(snprintf(path, sizeof(path), "%s/%d", dir, certbot)
                   < (int) sizeof(path));
            test_foreign(path, certbot, cycle);
        }
        real_owner = 0;
    }
    assert(seteuid(0) == 0 && setegid(gid) == 0);
}

/* A real X.509 leaf with a synthetic issuer identifier and serial. */
static BIO *
test_ari_chain(ngx_uint_t rsa, long serial)
{
    static const u_char  aki_bytes[] = {1, 2, 3};
    BIO                 *pem;
    EVP_PKEY            *key;
    X509                *leaf;
    X509_NAME           *subject;
    AUTHORITY_KEYID     *aki;

    key = rsa ? EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t) 2048)
              : EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    leaf = X509_new();
    aki = AUTHORITY_KEYID_new();
    pem = BIO_new(BIO_s_mem());
    assert(key != NULL && leaf != NULL && aki != NULL && pem != NULL);
    subject = X509_get_subject_name(leaf);
    assert(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                    (const u_char *) "marker.example", -1, -1, 0) == 1);
    assert(X509_set_version(leaf, 2) == 1);
    assert(X509_set_issuer_name(leaf, subject) == 1);
    assert(X509_set_pubkey(leaf, key) == 1);
    assert(ASN1_INTEGER_set(X509_get_serialNumber(leaf), serial) == 1);
    assert(X509_gmtime_adj(X509_getm_notBefore(leaf), -60) != NULL);
    assert(X509_gmtime_adj(X509_getm_notAfter(leaf), 86400) != NULL);
    aki->keyid = ASN1_OCTET_STRING_new();
    assert(aki->keyid != NULL);
    assert(ASN1_OCTET_STRING_set(aki->keyid, aki_bytes, sizeof(aki_bytes)) == 1);
    assert(X509_add1_ext_i2d(leaf, NID_authority_key_identifier, aki, 0,
                            X509V3_ADD_DEFAULT) == 1);
    assert(X509_sign(leaf, key, EVP_sha256()) > 0);
    assert(PEM_write_bio_X509(pem, leaf) == 1);

    AUTHORITY_KEYID_free(aki);
    X509_free(leaf);
    EVP_PKEY_free(key);
    return pem;
}


static void
test_ari_use_chain(ngx_autocert_order_t *order, BIO *pem)
{
    char  *bytes;

    order->cert_chain.len = (size_t) BIO_get_mem_data(pem, &bytes);
    order->cert_chain.data = (u_char *) bytes;
}


static int
has_predecessor(ngx_autocert_order_t *order, const char *want)
{
    ngx_str_null(&order->replaces);
    ngx_autocert_order_load_replaces(order, order->pool);
    if (want == NULL) {
        return order->replaces.len == 0;
    }
    return order->replaces.len == strlen(want)
           && memcmp(order->replaces.data, want, order->replaces.len) == 0;
}


static void
test_ari_provenance(char *path, int certbot, ngx_cycle_t *cycle)
{
    ngx_autocert_order_t  order, renew;
    const ngx_str_t       dir = ngx_string("https://ca.example/directory");
    const ngx_str_t       kid = ngx_string("https://ca.example/account/1");
    BIO                  *ec, *rsa, *other;
    int                   cfd, fd;

    assert(mkdir(path, 0700) == 0);
    init_order(&order, cycle, path, certbot, 0);
    renew = order;  /* a new order context reads the durable record */
    order.directory_url = renew.directory_url = dir;
    order.account->kid = kid;
    ngx_str_set(&order.cert_key_pem, "fixture only\n");

    CHECK(has_predecessor(&renew, NULL), "first issuance has no predecessor");
    ec = test_ari_chain(0, 129);
    test_ari_use_chain(&order, ec);
    CHECK(ngx_autocert_order_store(&order) == NGX_OK, "publish untracked EC leaf");
    CHECK(has_predecessor(&renew, NULL), "bare imported leaf has no provenance");

    ngx_str_set(&order.account->renewal_info_url, "https://ca.example/ari");
    CHECK(ngx_autocert_order_store(&order) == NGX_OK, "publish EC with provenance");
    CHECK(has_predecessor(&renew, "AQID.AIE"), "EC predecessor retains DER sign octet");

    order.key_type = renew.key_type = NGX_HTTP_AUTOCERT_KEY_RSA2048;
    rsa = test_ari_chain(1, 42);
    test_ari_use_chain(&order, rsa);
    CHECK(ngx_autocert_order_store(&order) == NGX_OK, "publish RSA with provenance");
    CHECK(has_predecessor(&renew, "AQID.Kg"), "RSA predecessor uses RSA leaf");
    renew.key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    CHECK(has_predecessor(&renew, "AQID.AIE"), "RSA renewal preserves EC provenance");

    /* A certificate of another host may be of another account. */
    order.key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    other = test_ari_chain(0, 130);
    test_ari_use_chain(&order, other);
    order.imported = 1;
    CHECK(ngx_autocert_order_store(&order) == NGX_OK, "publish imported EC leaf");
    CHECK(has_predecessor(&renew, NULL), "imported leaf is no predecessor");
    renew.key_type = NGX_HTTP_AUTOCERT_KEY_RSA2048;
    CHECK(has_predecessor(&renew, "AQID.Kg"), "EC import preserves RSA provenance");
    renew.key_type = NGX_HTTP_AUTOCERT_KEY_P256;
    order.imported = 0;
    CHECK(ngx_autocert_order_store(&order) == NGX_OK, "publish own EC leaf");
    CHECK(has_predecessor(&renew, "AQID.AII"), "own leaf after an import");
    BIO_free(other);
    test_ari_use_chain(&order, ec);
    CHECK(ngx_autocert_order_store(&order) == NGX_OK, "publish first EC leaf");
    CHECK(has_predecessor(&renew, "AQID.AIE"), "first EC leaf is back");

    ngx_str_set(&renew.directory_url, "https://other.example/directory");
    CHECK(has_predecessor(&renew, NULL), "another CA cannot use EC provenance");
    renew.directory_url = dir;
    ngx_str_set(&order.account->kid, "https://ca.example/account/2");
    CHECK(has_predecessor(&renew, NULL), "another account cannot use EC provenance");
    order.account->kid = kid;

    BIO_free(ec);
    ec = test_ari_chain(0, 129);
    test_ari_use_chain(&order, ec);
    cfd = container_fd(path, certbot);
    fd = openat(cfd, "marker.example/fullchain.pem",
                 O_WRONLY | O_TRUNC | O_NOFOLLOW);
    assert(fd >= 0);
    assert(write(fd, order.cert_chain.data, order.cert_chain.len)
           == (ssize_t) order.cert_chain.len);
    assert(close(fd) == 0);
    assert(close(cfd) == 0);
    CHECK(has_predecessor(&renew, NULL), "stale provenance cannot name changed leaf bytes");
    ngx_str_null(&order.account->renewal_info_url);
    BIO_free(ec);
    BIO_free(rsa);
    while (allocation_count) {
        free(allocations[--allocation_count]);
    }
}


int
main(int argc, char **argv)
{
    assert(argc == 2 || (argc == 3 && strcmp(argv[2], "--ari") == 0));
    setvbuf(stdout, NULL, _IONBF, 0);
    ngx_log_t log = {0};
    ngx_cycle_t cycle = {0};
    cycle.log = &log;
    char path[1024];
    int len;
    for (int certbot = 0; certbot < 2; certbot++) {
        len = snprintf(path, sizeof(path), "%s/ari-%d", argv[1], certbot);
        assert(len >= 0 && len < (int) sizeof(path));
        test_ari_provenance(path, certbot, &cycle);
    }
    if (argc == 3) {
        printf("ARI provenance: %u failures\n", failures);
        return failures ? 1 : 0;
    }
    test_poll_completion(&cycle);
    test_poll_tighten(&cycle);
    test_retry_after_holds(&cycle);
    for (int certbot = 0; certbot < 2; certbot++) {
        for (unsigned mode = 0; mode < 3; mode++) {
            len = snprintf(path, sizeof(path), "%s/renew-%d-%u", argv[1],
                           certbot, mode);
            assert(len >= 0 && len < (int) sizeof(path));
            test_renewals(path, certbot, mode, &cycle);
        }
        len = snprintf(path, sizeof(path), "%s/errors-%d", argv[1], certbot);
        assert(len >= 0 && len < (int) sizeof(path));
        test_errors(path, certbot, &cycle);
        for (unsigned keys = 1; keys < 4; keys++) {
            for (int extra = 0; extra < 2; extra++) {
                len = snprintf(path, sizeof(path), "%s/unknown-%d-%u-%d",
                               argv[1], certbot, keys, extra);
                assert(len >= 0 && len < (int) sizeof(path));
                test_unknown_entries(path, certbot, keys, extra, &cycle);
            }
        }
        for (int bits = 0; bits < 8; bits++) {
            len = snprintf(path, sizeof(path), "%s/crash-%d-%d", argv[1],
                           certbot, bits);
            assert(len >= 0 && len < (int) sizeof(path));
            test_crash_leftovers(path, certbot, bits & 1, (bits >> 1) & 1,
                                 (bits >> 2) & 1, &cycle);
        }
        len = snprintf(path, sizeof(path), "%s/aside-%d", argv[1], certbot);
        assert(len >= 0 && len < (int) sizeof(path));
        test_kept_aside(path, certbot, &cycle);
        len = snprintf(path, sizeof(path), "%s/read-error-%d", argv[1],
                       certbot);
        assert(len >= 0 && len < (int) sizeof(path));
        test_read_error(path, certbot, &cycle);
        len = snprintf(path, sizeof(path), "%s/aside-err-%d", argv[1],
                       certbot);
        assert(len >= 0 && len < (int) sizeof(path));
        test_aside_errors(path, certbot, &cycle);
        len = snprintf(path, sizeof(path), "%s/foreign-%d", argv[1], certbot);
        assert(len >= 0 && len < (int) sizeof(path));
        test_foreign(path, certbot, &cycle);
        len = snprintf(path, sizeof(path), "%s/flush-%d", argv[1], certbot);
        assert(len >= 0 && len < (int) sizeof(path));
        test_flush(path, certbot, &cycle);
    }
#if NGX_AUTOCERT_TEST_NO_RENAMEAT2
    test_rename(argv[1], &cycle);
#endif
    len = snprintf(path, sizeof(path), "%s/cleanup", argv[1]);
    assert(len >= 0 && len < (int) sizeof(path));
    test_cleanup(path, &cycle);
    test_foreign_real(argv[1], &cycle);
    printf("runtime-store: %u failures\n", failures);
    return failures ? 1 : 0;
}
