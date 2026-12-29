/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Scheduling of the A6 seed walk: ngx_autocert_runtime_seed(), _seed_step()
 * and _seed_stop(), sliced from ngx_autocert_driver.c by extract_seedchunk.sh
 * and run on nginx's own timer and posted-event objects.
 *
 * loop_once() keeps the order of ngx_process_events_and_timers(): move the
 * posted-next queue, poll (an I/O event arrives), expire timers, run the
 * posted events. The I/O event must see at most one chunk of progress since
 * its last run. A walk that re-adds a 0 ms timer from its own handler fails:
 * one ngx_event_expire_timers() pass then visits the whole store.
 *
 * Exit 0 = all pass.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "src/ngx_autocert_shared.h"
#include "src/ngx_autocert_requests.h"

/* From the http module's enum, which needs the http headers. */
#define NGX_HTTP_AUTOCERT_STORE_CERTBOT  1
#define NGX_HTTP_AUTOCERT_KEY_P256       0

static ngx_int_t ngx_autocert_seed_restore_entry(void *data, ngx_str_t *host);

#include "generated_seedchunk.inc"
#include "generated_seedstep.inc"


volatile ngx_cycle_t  *ngx_cycle;
volatile ngx_msec_t    ngx_current_msec = 1000;
sig_atomic_t           ngx_quit;
sig_atomic_t           ngx_terminate;
ngx_uint_t             ngx_exiting;

static char    root[] = "/tmp/ac-seedpass-XXXXXX";
static size_t  visited;
static size_t  seen_by_io;
static size_t  largest_step;
static int     failures;


void *ngx_alloc(size_t size, ngx_log_t *log);
void *
ngx_alloc(size_t size, ngx_log_t *log)
{
    (void) size; (void) log;
    abort();
}

void *ngx_pnalloc(ngx_pool_t *pool, size_t size);
void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    (void) pool; (void) size;
    abort();
}

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) err;
    fprintf(stderr, "unexpected log: %s\n", fmt);
    abort();
}


ngx_int_t
ngx_autocert_get_conf(ngx_cycle_t *cycle, ngx_autocert_conf_t *out)
{
    (void) cycle;

    ngx_memzero(out, sizeof(*out));
    out->requests_zone = (ngx_shm_zone_t *) out;   /* only tested for NULL */
    out->path.data = (u_char *) root;
    out->path.len = strlen(root);

    return NGX_OK;
}


static ngx_int_t
ngx_autocert_seed_restore_entry(void *data, ngx_str_t *host)
{
    (void) data; (void) host;
    visited++;
    return NGX_OK;
}


static void
ok(int cond, const char *what)
{
    printf("%s %s\n", cond ? "ok:  " : "FAIL:", what);
    failures += !cond;
}


static void
io_handler(ngx_event_t *ev)
{
    (void) ev;

    if (visited - seen_by_io > largest_step) {
        largest_step = visited - seen_by_io;
    }
    seen_by_io = visited;
}


static int
timers_armed(void)
{
    return ngx_event_timer_rbtree.root != ngx_event_timer_rbtree.sentinel;
}


static int
pending(void)
{
    return !ngx_queue_empty(&ngx_posted_next_events)
           || !ngx_queue_empty(&ngx_posted_events)
           || timers_armed();
}


static void
loop_once(ngx_cycle_t *cycle)
{
    static ngx_event_t  io;
    static ngx_log_t    log;

    io.handler = io_handler;
    io.log = &log;

    if (!ngx_queue_empty(&ngx_posted_next_events)) {
        ngx_event_move_posted_next(cycle);
    }

    ngx_post_event(&io, &ngx_posted_events);       /* the poll */

    ngx_event_expire_timers();
    ngx_event_process_posted(cycle, &ngx_posted_events);
}


static size_t
open_fds(void)
{
    DIR     *d = opendir("/proc/self/fd");
    size_t   n = 0;

    if (d == NULL) {
        abort();
    }
    while (readdir(d) != NULL) {
        n++;
    }
    closedir(d);
    return n;
}


static void
reset_counts(void)
{
    visited = 0;
    seen_by_io = 0;
    largest_step = 0;
}


static void
run(ngx_cycle_t *cycle)
{
    size_t  i;

    for (i = 0; i < 1000 && pending(); i++) {
        loop_once(cycle);
    }
}


static void
plant(size_t from, size_t to)
{
    char    path[512];
    size_t  i;
    int     fd, len;

    for (i = from; i < to; i++) {
        snprintf(path, sizeof(path), "%s/h%zu.test", root, i);
        if (mkdir(path, 0700) == -1) {
            abort();
        }
        len = (int) strlen(path);
        snprintf(path + len, sizeof(path) - len, "/%s",
                 NGX_AUTOCERT_RUNTIME_MARKER);
        fd = open(path, O_WRONLY | O_CREAT, 0600);
        if (fd == -1 || write(fd, "h.test", 6) != 6 || close(fd) == -1) {
            abort();
        }
    }
}


static void
remove_store(size_t n)
{
    char    path[512];
    size_t  i;

    for (i = 0; i < n; i++) {
        snprintf(path, sizeof(path), "%s/h%zu.test/%s", root, i,
                 NGX_AUTOCERT_RUNTIME_MARKER);
        (void) unlink(path);
        snprintf(path, sizeof(path), "%s/h%zu.test", root, i);
        (void) rmdir(path);
    }
    (void) rmdir(root);
}


int
main(void)
{
    static ngx_log_t    log;
    static ngx_cycle_t  cycle;
    const size_t        small = 3;
    const size_t        large = 3 * NGX_AUTOCERT_SEED_CHUNK + 7;
    size_t              fds;

    cycle.log = &log;
    ngx_queue_init(&ngx_posted_events);
    ngx_queue_init(&ngx_posted_next_events);
    if (ngx_event_timer_init(&log) != NGX_OK || mkdtemp(root) == NULL) {
        return 1;
    }
    fds = open_fds();

    plant(0, small);
    reset_counts();
    ngx_autocert_runtime_seed(&cycle);
    ok(visited == small && !pending() && open_fds() == fds,
       "a store within one chunk is seeded inline, nothing left behind");

    plant(small, large);
    reset_counts();
    ngx_autocert_runtime_seed(&cycle);
    ok(visited <= NGX_AUTOCERT_SEED_CHUNK && pending() && !timers_armed(),
       "a large store is left after one chunk, with no timer");
    seen_by_io = visited;
    run(&cycle);
    printf("      largest progress between two I/O events: %zu (chunk %d)\n",
           largest_step, NGX_AUTOCERT_SEED_CHUNK);
    ok(largest_step <= NGX_AUTOCERT_SEED_CHUNK,
       "an I/O event runs between two chunks");
    ok(visited == large, "every host is seeded");
    ok(!pending() && open_fds() == fds, "the finished walk holds nothing");

    ngx_autocert_runtime_seed(&cycle);
    loop_once(&cycle);
    ngx_autocert_runtime_seed_stop();
    ngx_autocert_runtime_seed_stop();
    ok(!pending() && open_fds() == fds,
       "stop mid-walk (reload, exit) leaves no event, DIR or descriptor");

    ngx_autocert_runtime_seed(&cycle);
    loop_once(&cycle);
    reset_counts();
    ngx_autocert_runtime_seed(&cycle);
    seen_by_io = visited;
    run(&cycle);
    ok(visited == large && largest_step <= NGX_AUTOCERT_SEED_CHUNK
       && !pending() && open_fds() == fds,
       "restart mid-walk seeds every host once, in chunks");

    reset_counts();
    ngx_autocert_runtime_seed(&cycle);
    ngx_exiting = 1;
    ok(ngx_event_no_timers_left() == NGX_OK,
       "a walk in flight does not keep an exiting worker alive");
    run(&cycle);
    ok(visited <= NGX_AUTOCERT_SEED_CHUNK && !pending() && open_fds() == fds,
       "an exiting worker ends the walk");
    ngx_exiting = 0;

    reset_counts();
    ngx_autocert_runtime_seed(&cycle);
    ngx_quit = 1;
    run(&cycle);
    ok(visited <= NGX_AUTOCERT_SEED_CHUNK && !pending() && open_fds() == fds,
       "quit ends the walk");
    ngx_quit = 0;

    reset_counts();
    ngx_autocert_runtime_seed(&cycle);
    ngx_terminate = 1;
    run(&cycle);
    ok(visited <= NGX_AUTOCERT_SEED_CHUNK && !pending() && open_fds() == fds,
       "terminate ends the walk");

    remove_store(large);

    printf("%s\n", failures ? "seed walk scheduling: FAILED"
                            : "seed walk scheduling: all passed");
    return failures != 0;
}
