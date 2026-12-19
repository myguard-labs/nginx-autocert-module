/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped store, cleanup and completion helpers on
 * real files. Synthetic PEM text tests filesystem publication, not TLS/ACME.
 * Allocation, logging, scheduler/backoff and shared requests are isolated;
 * path pinning, seeding, writes, fsync, rename and marker I/O stay production.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_autocert_order.h"
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_requests.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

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

static void
test_log(int err, const char *fmt, ...)
{
    (void) err;
    (void) fmt;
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

static ngx_int_t
test_renameat2(int oldfd, const char *old, int newfd, const char *new,
    unsigned flags)
{
    if (decline_swap && flags == RENAME_EXCHANGE) {
        swap_faults++;
        return NGX_DECLINED;
    }
    return ngx_autocert_renameat2(oldfd, old, newfd, new, flags);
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
#define ngx_autocert_renameat2 test_renameat2
#define ngx_autocert_rt_fail_record(host, now) ((void)(host), (void)(now))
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
typedef struct { time_t pqc_retry_after; } ngx_autocert_ca_state_t;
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

static void ngx_autocert_sched_order_done(ngx_cycle_t *cycle);

static void
test_add_timer(ngx_event_t *ev, ngx_msec_t delay)
{
    (void) ev;
    (void) delay;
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

static ngx_int_t ngx_autocert_order_fsync_dirfd(ngx_autocert_order_t *, int,
    const char *);
static void ngx_autocert_order_rm_staging_at(int, const char *);
static ngx_int_t ngx_autocert_order_seed_staging_at(ngx_autocert_order_t *,
    int, const char *, int, ngx_uint_t);
static ngx_int_t ngx_autocert_order_swap_dirs_at(ngx_autocert_order_t *, int,
    const char *, const char *);
static ngx_int_t ngx_autocert_order_write_tmp_at(ngx_autocert_order_t *, int,
    const char *, ngx_str_t *, ngx_uint_t);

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
    unsigned issuances = issuance_calls;
    time_t hold = ca_state.pqc_retry_after;
    time_t expected = order->retry_after > hold ? order->retry_after : hold;
    ngx_autocert_order_complete(order, rc);
    CHECK(ca_state.pqc_retry_after == expected,
          "completion retains the longest CA Retry-After hold");
    CHECK(marker_calls - before
          == (unsigned) (ngx_autocert_sched_runtime && rc == NGX_OK),
          "only successful runtime callback writes marker");
    CHECK(issuance_calls - issuances
          == (unsigned) (ngx_autocert_sched_runtime && rc == NGX_OK),
          "only successful runtime callback records issuance");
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
test_cleanup(char *path)
{
    unsigned before = failures;
    assert(mkdir(path, 0700) == 0);
    int fd = ngx_autocert_open_dir_path(path, 0, 0);
    assert(fd >= 0);
    write_text(fd, "sentinel", "keep");
    ngx_autocert_order_rm_staging_at(fd, "absent");
    assert(mkdirat(fd, "stage", 0700) == 0);
    int sfd = openat(fd, "stage", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);

    /* Crash residue: only the marker remains. Repeated cleanup is harmless. */
    write_text(sfd, NGX_AUTOCERT_RUNTIME_MARKER, "marker.example");
    ngx_autocert_order_rm_staging_at(fd, "stage");
    CHECK(!exists(fd, "stage"), "marker-only crash residue is removed");
    assert(close(sfd) == 0);
    ngx_autocert_order_rm_staging_at(fd, "stage");

    assert(mkdirat(fd, "links", 0700) == 0);
    sfd = openat(fd, "links", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);
    assert(symlinkat("../sentinel", sfd, NGX_AUTOCERT_RUNTIME_MARKER) == 0);
    ngx_autocert_order_rm_staging_at(fd, "links");
    CHECK(!exists(fd, "links"), "symlink marker is unlinked");
    check_text(fd, "sentinel", "keep");
    assert(close(sfd) == 0);

    assert(mkdirat(fd, "hardlink", 0700) == 0);
    sfd = openat(fd, "hardlink", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);
    assert(linkat(fd, "sentinel", sfd, NGX_AUTOCERT_RUNTIME_MARKER, 0) == 0);
    ngx_autocert_order_rm_staging_at(fd, "hardlink");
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
    ngx_autocert_order_rm_staging_at(fd, "redirect");
    CHECK(!exists(fd, "redirect"), "staging symlink removed without following");
    check_text(sfd, NGX_AUTOCERT_RUNTIME_MARKER, "keep");
    assert(close(sfd) == 0);

    assert(mkdirat(fd, "unknown", 0700) == 0);
    sfd = openat(fd, "unknown", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert(sfd >= 0);
    write_text(sfd, "foreign", "keep");
    write_text(sfd, NGX_AUTOCERT_RUNTIME_MARKER, "marker.example");
    ngx_autocert_order_rm_staging_at(fd, "unknown");
    CHECK(exists(fd, "unknown"), "unknown entries are not recursively removed");
    CHECK(!exists(sfd, NGX_AUTOCERT_RUNTIME_MARKER), "known marker removed");
    check_text(sfd, "foreign", "keep");
    assert(unlinkat(sfd, "foreign", 0) == 0);
    assert(close(sfd) == 0);
    ngx_autocert_order_rm_staging_at(fd, "unknown");
    CHECK(!exists(fd, "unknown"), "marker-removal control permits rmdir");
    assert(close(fd) == 0);
    printf("TEST staging-cleanup-trust-controls: %s\n",
           failures == before ? "PASS" : "FAIL");
}

int
main(int argc, char **argv)
{
    assert(argc == 2);
    setvbuf(stdout, NULL, _IONBF, 0);
    ngx_log_t log = {0};
    ngx_cycle_t cycle = {0};
    cycle.log = &log;
    test_poll_completion(&cycle);
    test_retry_after_holds(&cycle);
    char path[1024];
    int len;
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
    }
    len = snprintf(path, sizeof(path), "%s/cleanup", argv[1]);
    assert(len >= 0 && len < (int) sizeof(path));
    test_cleanup(path);
    printf("runtime-store: 11 cases, %u failures\n", failures);
    return failures ? 1 : 0;
}
