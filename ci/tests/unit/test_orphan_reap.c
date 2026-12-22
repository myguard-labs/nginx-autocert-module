/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the dns-01 orphan-reap table (ngx_autocert_order.c,
 * audit MAJOR/Robustness).
 *
 * ngx_autocert_order_free() used to SIGKILL an outstanding dns-01 hook child
 * and then reap it with a BLOCKING waitpid(pid, &status, 0). A child wedged in
 * uninterruptible kernel I/O (a hung NFS/FUSE mount under the operator's hook
 * binary) does not die on SIGKILL, so that reap parked the worker event loop
 * and wedged reload and shutdown. The fix hands the pid to a module-scoped
 * table whose standalone timer WNOHANG-reaps it, so the pid outlives
 * ngx_autocert_order_t and _free() never blocks.
 *
 * WHAT THIS COVERS: the table logic — add stores an entry, a still-running
 * child (waitpid -> 0) keeps its entry and reports work outstanding, a reaped
 * child (waitpid -> pid) drops its entry, SIGCHLD stays blocked while ANY
 * entry is outstanding and is unblocked exactly once the table drains (no
 * per-entry mask is stored or replayed: a PRE-BLOCK snapshot replayed with
 * SIG_SETMASK would clobber the block a second, still-outstanding orphan
 * depends on), ECHILD also drops the entry (already reaped elsewhere: keeping
 * it would leak the slot forever), a permanently-stuck child is polled and
 * never blocks, EINTR retries, and add reports NGX_DECLINED once the table is
 * full.
 * waitpid is injected (ngx_autocert_waitpid_pt), so a "stuck" child is modelled
 * exactly — no real process needs to be hung to test it.
 *
 * It also covers ngx_autocert_orphan_arm() and the timer handler: the timer
 * carries a connection the event core's debug log can read, re-arms while a
 * child is outstanding and stops once the table drains.
 *
 * WHAT THIS DOES NOT COVER: ngx_autocert_order_cancel_timers() being called
 * from ngx_autocert_driver_cancel_timers(), and expiry by a live event loop.
 * The timer tree here is a stub that only counts insertions.
 *
 * The table is static in ngx_autocert_order.c, so this TU slices JUST it via
 * ci/tests/unit/extract_orphan.sh — the whole .c is the ACME order state
 * machine (account POST, JSON, challenge/ALPN shm, OpenSSL, the event loop)
 * and would drag all of that in to reach one pid array. Locked to production
 * code, no copy drift.
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "src/ngx_autocert_shared.h"    /* ngx_autocert_err_is_intr */

#include "generated_orphan.inc"


/* The reap loop logs an unexpected waitpid errno through ngx_cycle->log, and
 * ngx_log_error() reads log->log_level BEFORE reaching the stub below. A NULL
 * ngx_cycle therefore turns any such errno into a segfault that MASKS whatever
 * assertion was being proven -- observed while mutation-testing this file.
 * Give the slice a real cycle and log so that branch is survivable. */
static ngx_log_t    test_log;
static ngx_cycle_t  test_cycle;

volatile ngx_cycle_t  *ngx_cycle = &test_cycle;

void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...);
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{ (void) level; (void) log; (void) err; (void) fmt; }


/* ngx_add_timer() is inline over these; the test fires the handler itself. */
ngx_rbtree_t           ngx_event_timer_rbtree;
volatile ngx_msec_t    ngx_current_msec;
static ngx_uint_t      timer_inserts;

void
ngx_rbtree_insert(ngx_rbtree_t *tree, ngx_rbtree_node_t *node)
{
    (void) tree;
    (void) node;
    timer_inserts++;
}

void
ngx_rbtree_delete(ngx_rbtree_t *tree, ngx_rbtree_node_t *node)
{
    (void) tree;
    (void) node;
}


static int  failures;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            fprintf(stderr, "  ok   %s\n", (msg));                            \
        } else {                                                              \
            fprintf(stderr, "  FAIL %s (%s:%d)\n", (msg), __FILE__,           \
                    __LINE__);                                                \
            failures++;                                                       \
        }                                                                     \
    } while (0)


/* --- injectable waitpid: a scripted child ---------------------------------
 *
 * fake_state[pid] decides what waitpid() reports for that pid. The whole point
 * of the fix is that a child which NEVER exits must not stall anything, and a
 * real hung process cannot be created portably in a unit test.
 */

#define FAKE_RUNNING    0       /* -> returns 0: still alive, forever */
#define FAKE_EXITED     1       /* -> returns pid once, then ECHILD */
#define FAKE_ECHILD     2       /* -> returns -1/ECHILD: already reaped */
#define FAKE_EINTR_ONCE 3       /* -> -1/EINTR once, then behaves as EXITED */

static int  fake_state[64];
static int  fake_calls[64];


static pid_t
fake_waitpid(pid_t pid, int *status, int options)
{
    if (pid < 0 || pid >= 64) {
        errno = ECHILD;
        return -1;
    }

    fake_calls[pid]++;

    if (status != NULL) {
        *status = 0;
    }

    /* Every call from the reaper must be non-blocking. If it ever asks for a
     * blocking wait, that is the regression this whole change exists to
     * prevent — fail loudly rather than quietly passing. */
    if (!(options & WNOHANG)) {
        fprintf(stderr, "  FAIL waitpid() called WITHOUT WNOHANG for pid %d "
                        "-- the reap would block the event loop\n", (int) pid);
        failures++;
        /* ECHILD, not a bare -1: the reaper logs any other errno through
         * ngx_cycle->log, and reporting this failure must not also crash the
         * run in a way that hides it. */
        errno = ECHILD;
        return -1;
    }

    switch (fake_state[pid]) {

    case FAKE_RUNNING:
        return 0;

    case FAKE_EXITED:
        fake_state[pid] = FAKE_ECHILD;
        return pid;

    case FAKE_EINTR_ONCE:
        fake_state[pid] = FAKE_EXITED;
        errno = EINTR;
        return -1;

    case FAKE_ECHILD:
    default:
        errno = ECHILD;
        return -1;
    }
}


static void
reset_all(void)
{
    memset(fake_state, 0, sizeof(fake_state));
    memset(fake_calls, 0, sizeof(fake_calls));
    ngx_autocert_orphans_reset();
}


static ngx_uint_t
table_len(void)
{
    ngx_uint_t  i, n = 0;

    for (i = 0; i < NGX_AUTOCERT_ORPHAN_MAX; i++) {
        if (ngx_autocert_orphans[i].pid != NGX_INVALID_PID) {
            n++;
        }
    }
    return n;
}


int
main(void)
{
    test_log.log_level = NGX_LOG_ERR;
    test_cycle.log = &test_log;

    sigset_t    empty, blocked, now;
    ngx_uint_t  i, live;

    /* The production binding must satisfy the injection point's type: if
     * ngx_autocert_orphan_reap() ever stops taking an injectable waitpid, or
     * the real one stops matching it, this stops compiling. */
    {
        ngx_autocert_waitpid_pt  real = ngx_autocert_real_waitpid;
        CHECK(real != NULL && real != fake_waitpid,
              "production binds a real waitpid through the same injection point");
    }

    sigemptyset(&empty);
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGCHLD);

    /* --- 1. handoff stores the entry; it is NOT reaped at add time ------- */
    reset_all();
    CHECK(ngx_autocert_orphan_add(11) == NGX_OK,
          "add() accepts a pid into an empty table");
    CHECK(table_len() == 1, "the handed-off pid is held in the table");
    CHECK(fake_calls[11] == 0, "add() does not wait on the child at all");

    /* --- 2. a permanently-stuck child never blocks and stays held -------- */
    reset_all();
    fake_state[12] = FAKE_RUNNING;
    (void) ngx_autocert_orphan_add(12);
    for (i = 0; i < 5; i++) {
        live = ngx_autocert_orphan_reap(fake_waitpid);
        CHECK(live == 1, "a stuck child keeps the reaper armed");
    }
    CHECK(table_len() == 1, "a stuck child is retained across sweeps");
    CHECK(fake_calls[12] == 5, "the stuck child is polled once per sweep");

    /* --- 3. an exited child is dropped ---------------------------------- */
    reset_all();
    fake_state[13] = FAKE_EXITED;
    (void) ngx_autocert_orphan_add(13);
    CHECK(ngx_autocert_orphan_reap(fake_waitpid) == 0,
          "reaping the last child leaves nothing outstanding");
    CHECK(table_len() == 0, "the reaped entry is removed from the table");

    /* --- 4. ECHILD drops the entry (no forever-leak on that path) -------- */
    reset_all();
    fake_state[14] = FAKE_ECHILD;
    (void) ngx_autocert_orphan_add(14);
    CHECK(ngx_autocert_orphan_reap(fake_waitpid) == 0,
          "ECHILD counts as done, not as outstanding work");
    CHECK(table_len() == 0, "an ECHILD entry is dropped, never leaked");

    /* --- 5. EINTR is retried inside one sweep --------------------------- */
    reset_all();
    fake_state[15] = FAKE_EINTR_ONCE;
    (void) ngx_autocert_orphan_add(15);
    CHECK(ngx_autocert_orphan_reap(fake_waitpid) == 0,
          "an EINTR is retried and the child still reaped in one sweep");
    CHECK(fake_calls[15] == 2, "EINTR caused exactly one retry");

    /* --- 6. SIGCHLD is unblocked only once the table has DRAINED --------
     * Two orphans with the block established between their handoffs, reaped
     * OUT OF SPAWN ORDER. Restoring any per-entry PRE-BLOCK snapshot with
     * SIG_SETMASK when the first one is reaped unblocks SIGCHLD process-wide
     * while the second is still outstanding, letting nginx's generic reaper
     * steal its status. This must not happen. */
    reset_all();
    CHECK(sigprocmask(SIG_SETMASK, &empty, NULL) == 0,
          "test starts from an empty signal mask (SIGCHLD unblocked)");
    fake_state[16] = FAKE_EXITED;    /* A: handed off first, exits first */
    fake_state[17] = FAKE_RUNNING;   /* B: handed off second, still wedged */
    (void) ngx_autocert_orphan_add(16);
    (void) ngx_autocert_orphan_add(17);
    /* Model what the spawn path leaves in place: SIGCHLD blocked while a
     * child is outstanding, so nginx's generic reaper cannot steal a status. */
    CHECK(sigprocmask(SIG_BLOCK, &blocked, NULL) == 0, "block SIGCHLD");
    CHECK(ngx_autocert_orphan_reap(fake_waitpid) == 1,
          "reaping A leaves B outstanding");
    CHECK(sigprocmask(SIG_BLOCK, NULL, &now) == 0, "read mask back");
    CHECK(sigismember(&now, SIGCHLD) == 1,
          "SIGCHLD stays blocked while another orphan is still outstanding");

    /* Positive control for the drain-time unblock: once B goes too, the block
     * this module installed is released. */
    fake_state[17] = FAKE_EXITED;
    CHECK(ngx_autocert_orphan_reap(fake_waitpid) == 0,
          "reaping B drains the table");
    CHECK(sigprocmask(SIG_BLOCK, NULL, &now) == 0, "read mask back after drain");
    CHECK(sigismember(&now, SIGCHLD) == 0,
          "SIGCHLD is unblocked once the table has fully drained");

    /* --- 7. a full table declines rather than overwriting --------------- */
    reset_all();
    for (i = 0; i < NGX_AUTOCERT_ORPHAN_MAX; i++) {
        fake_state[20 + i] = FAKE_RUNNING;
        CHECK(ngx_autocert_orphan_add((ngx_pid_t) (20 + i)) == NGX_OK,
              "add() fills every slot");
    }
    CHECK(ngx_autocert_orphan_add(99) == NGX_DECLINED,
          "add() declines once the table is full");
    CHECK(table_len() == NGX_AUTOCERT_ORPHAN_MAX,
          "a declined add does not evict a held pid");

    /* --- 8. mixed table: only the exited entries drain ------------------ */
    reset_all();
    fake_state[30] = FAKE_RUNNING;
    fake_state[31] = FAKE_EXITED;
    fake_state[32] = FAKE_RUNNING;
    (void) ngx_autocert_orphan_add(30);
    (void) ngx_autocert_orphan_add(31);
    (void) ngx_autocert_orphan_add(32);
    CHECK(ngx_autocert_orphan_reap(fake_waitpid) == 2,
          "a mixed sweep reports exactly the still-running entries");
    CHECK(table_len() == 2, "only the exited entry was dropped");

    /* --- 9. the reap timer is safe to log and follows the table ----------
     * nginx's event debug log reads ev->data as a connection, so a NULL there
     * crashes a --with-debug build at error_log debug. A real child is used
     * because the handler binds the real waitpid(). */
    {
        pid_t      child;
        siginfo_t  info;

        reset_all();
        test_log.log_level = NGX_LOG_DEBUG_ALL;

        child = fork();
        if (child == 0) {
            alarm(60);    /* do not outlive a crashed test run */
            for ( ;; ) {
                pause();
            }
        }
        CHECK(child > 0, "fork a child that stays alive");
        if (child <= 0) {
            return 1;
        }

        CHECK(ngx_autocert_orphan_add(child) == NGX_OK, "hand off the child");

        ngx_autocert_orphan_arm();
        CHECK(ngx_autocert_orphan_timer.timer_set && timer_inserts == 1,
              "arm() schedules the reap timer");
        CHECK(ngx_autocert_orphan_timer.data != NULL
              && ngx_event_ident(ngx_autocert_orphan_timer.data) == -1,
              "the timer carries a placeholder connection with fd -1");

        ngx_autocert_orphan_arm();
        CHECK(timer_inserts == 1, "arming a pending timer is a no-op");

        ngx_autocert_orphan_timer.timer_set = 0;
        ngx_autocert_orphan_timer.handler(&ngx_autocert_orphan_timer);
        CHECK(ngx_autocert_orphan_timer.timer_set && timer_inserts == 2,
              "the handler re-arms while the child is alive");

        CHECK(kill(child, SIGKILL) == 0, "kill the child");
        CHECK(waitid(P_PID, (id_t) child, &info, WEXITED | WNOWAIT) == 0,
              "the child has exited and is still unreaped");

        ngx_autocert_orphan_timer.timer_set = 0;
        ngx_autocert_orphan_timer.handler(&ngx_autocert_orphan_timer);
        CHECK(!ngx_autocert_orphan_timer.timer_set && timer_inserts == 2,
              "the handler stops once the table drains");
        CHECK(table_len() == 0, "the exited child was reaped");
        CHECK(waitpid(child, NULL, WNOHANG) == -1 && errno == ECHILD,
              "no zombie is left behind");

        test_log.log_level = NGX_LOG_ERR;
    }

    (void) sigprocmask(SIG_SETMASK, &empty, NULL);

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
    return 0;
}
