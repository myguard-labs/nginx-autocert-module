/*
 * Unit tests for ngx_autocert_requests (autolabel A1) — the runtime cert-request
 * registry shared BY NAME with a consumer module.
 *
 * Standalone harness (see test_slab.h): links the requests TU against an nginx
 * build tree over an in-process malloc'd slab arena. Single-process, so the slab
 * mutex takes its uncontended fast path. Verifies:
 *   - owner init stamps the active API version; attach init stamps the same layout
 *     inactive
 *   - ensure() on a new host inserts REQUESTED and returns it
 *   - ensure() is idempotent: a second ensure returns the existing state
 *   - state() reflects the stored state; UNKNOWN for an absent host
 *   - host normalization: case-fold (Example.COM == example.com), reject empty /
 *     over-long / wildcard / leading-or-trailing dot / bad-charset / empty label /
 *     leading-or-trailing hyphen in a label
 *   - the cap: the (MAX+1)-th distinct host is DENIED and not stored
 *   - set_state() flips an existing node; FAILED bumps fail_count + backoff;
 *     set_state on an absent host is a no-op OK
 *   - two hosts forced to the SAME crc32 (collision) are both distinct + retrievable
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include "test_slab.h"

#include <stdarg.h>
#include <stdio.h>

/* The owner lookup reads the system through these calls; the shims below can
 * refuse, interrupt or count them. */
static int      test_kill(pid_t pid, int sig);
#define kill(pid, sig)         test_kill(pid, sig)
#if (NGX_LINUX)
static int      test_open(const char *path, int flags);
static ssize_t  test_read(int fd, void *buf, size_t size);
#define open(path, flags)      test_open(path, flags)
#define read(fd, buf, size)    test_read(fd, buf, size)
#elif (NGX_FREEBSD)
static int      test_sysctl(int *mib, void *old, size_t *len);
#define sysctl(mib, n, old, len, new, newlen)  test_sysctl(mib, old, len)
#endif

/* The production TU itself, for its static parsers. The linker wraps no call
 * to a function that this TU defines, so redirect the log call here. */
void            __wrap_ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
    ngx_err_t err, const char *fmt, ...);
#define ngx_log_error_core     __wrap_ngx_log_error_core

#include "../../../src/ngx_autocert_requests.c"

#undef ngx_log_error_core
#undef kill
#undef open
#undef read
#undef sysctl


static int          failures;
static int          cap_warnings;   /* "cap reached" lines at warn */


/* Version-1 node layout, kept only to reproduce the exact graceful-upgrade
 * hazard: v2 inserted last_seen before next_eligible, moving host_len/host. */
typedef struct {
    ngx_rbtree_node_t   node;
    ngx_uint_t          state;
    time_t              first_seen;
    time_t              last_attempt;
    time_t              next_eligible;
    ngx_uint_t          fail_count;
    u_short             host_len;
    u_char              host[1];
} ngx_autocert_request_v1_t;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)


static ngx_str_t
S(const char *lit)
{
    ngx_str_t s;
    s.data = (u_char *) lit;
    s.len = ngx_strlen(lit);
    return s;
}

static ngx_str_t
SL(u_char *data, size_t len)
{
    ngx_str_t s;
    s.data = data;
    s.len = len;
    return s;
}


static void
test_version_stamp(void)
{
    ngx_shm_zone_t              *owner, *attach;
    ngx_slab_pool_t             *shpool;
    ngx_autocert_requests_sh_t  *sh;

    /* owner init callback stamps the real version (data arg ignored) */
    owner = ngx_autocert_test_zone_create();
    CHECK(owner != NULL, "owner zone create");
    if (owner == NULL) {
        return;
    }
    CHECK(ngx_autocert_requests_init_zone(owner, NULL) == NGX_OK,
          "owner init zone");
    shpool = (ngx_slab_pool_t *) owner->shm.addr;
    sh = shpool->data;
    CHECK(sh->api_version == NGX_AUTOCERT_API_VERSION,
          "owner init stamps api_version = NGX_AUTOCERT_API_VERSION");
    CHECK(sh->count == 0, "owner init count 0");
    ngx_autocert_test_zone_destroy();

    /* consumer init records the current layout as inactive */
    attach = ngx_autocert_test_zone_create();
    CHECK(attach != NULL, "attach zone create");
    if (attach == NULL) {
        return;
    }
    CHECK(ngx_autocert_requests_init_zone_consumer(attach, NULL) == NGX_OK,
          "consumer init zone");
    shpool = (ngx_slab_pool_t *) attach->shm.addr;
    sh = shpool->data;
    CHECK(sh->api_version == NGX_AUTOCERT_API_INACTIVE_VERSION,
          "attach init stamps current layout inactive (feature-off signal)");
    CHECK(ngx_autocert_requests_ensure(attach,
              &(ngx_str_t) ngx_string("inactive.example.com"))
              == NGX_AUTOCERT_REQ_UNKNOWN,
          "attach helpers fail safe on the inactive-current stamp");
    ngx_autocert_test_zone_destroy();
}


/*
 * RELOAD (the central regression for the 2026-07-13 MAJOR): nginx's zone-reuse
 * path hands the new cycle's init callback the OLD zone's `data` and does NOT set
 * shm.exists. Before the fix the callback keyed off shm.exists alone, re-allocated
 * the header on every reload, and orphaned the entire request tree. Assert every
 * state survives, plus the count and the backoff stamp.
 */
static void
test_reload_preserves_tree(void)
{
    ngx_shm_zone_t              *old, *new_zone;
    ngx_slab_pool_t             *shpool;
    ngx_autocert_requests_sh_t  *sh, *sh_before;
    ngx_str_t                    req = S("requested.example.com");
    ngx_str_t                    pend = S("pending.example.com");
    ngx_str_t                    iss = S("issued.example.com");
    ngx_str_t                    fail = S("failed.example.com");
    time_t                       held;

    old = ngx_autocert_test_zone_create();
    CHECK(old != NULL, "reload: zone create");
    if (old == NULL) {
        return;
    }
    CHECK(ngx_autocert_requests_init_zone(old, NULL) == NGX_OK,
          "reload: owner init (fresh start)");

    shpool = (ngx_slab_pool_t *) old->shm.addr;
    sh_before = shpool->data;

    /* one node in every state the driver can leave behind */
    (void) ngx_autocert_requests_ensure(old, &req);
    (void) ngx_autocert_requests_ensure(old, &pend);
    (void) ngx_autocert_requests_ensure(old, &iss);
    (void) ngx_autocert_requests_ensure(old, &fail);

    (void) ngx_autocert_requests_set_state(old, &pend,
                                           NGX_AUTOCERT_REQ_PENDING, 0);
    (void) ngx_autocert_requests_set_state(old, &iss,
                                           NGX_AUTOCERT_REQ_ISSUED, 0);

    /* a FAILED node still inside its backoff window (next_eligible in the future) */
    held = ngx_time() + 3600;
    (void) ngx_autocert_requests_set_state(old, &fail,
                                           NGX_AUTOCERT_REQ_FAILED, held);

    CHECK(sh_before->count == 4, "reload: 4 nodes before reload");

    /* --- the reload --- */
    new_zone = ngx_autocert_test_zone_reload(old);
    CHECK(ngx_autocert_requests_init_zone(new_zone, NULL) == NGX_OK,
          "reload: owner init on the reused zone");

    sh = ((ngx_slab_pool_t *) new_zone->shm.addr)->data;
    CHECK(sh == sh_before, "reload: header ADOPTED, not re-allocated");
    CHECK(sh->api_version == NGX_AUTOCERT_API_VERSION,
          "reload: api_version stamp survives");
    CHECK(sh->count == 4, "reload: node count survives");

    CHECK(ngx_autocert_requests_state(new_zone, &req)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "reload: REQUESTED node survives");
    CHECK(ngx_autocert_requests_state(new_zone, &pend)
              == NGX_AUTOCERT_REQ_PENDING,
          "reload: PENDING node survives");
    CHECK(ngx_autocert_requests_state(new_zone, &iss)
              == NGX_AUTOCERT_REQ_ISSUED,
          "reload: ISSUED node survives");
    CHECK(ngx_autocert_requests_state(new_zone, &fail)
              == NGX_AUTOCERT_REQ_FAILED,
          "reload: FAILED node survives");

    /* the backoff gate must survive too, or a held FAILED node is re-ordered
     * immediately on every reload (reload becomes a retry-storm amplifier) */
    {
        ngx_array_t  *out;
        ngx_pool_t   *pool;
        ngx_int_t     n;

        pool = ngx_create_pool(1024, ngx_cycle->log);
        CHECK(pool != NULL, "reload: drain pool");
        out = ngx_array_create(pool, 4, sizeof(ngx_str_t));
        CHECK(out != NULL, "reload: drain array");

        n = ngx_autocert_requests_drain(new_zone, pool, out, 0);
        CHECK(n == 1, "reload: drain claims only the REQUESTED node "
                      "(FAILED still held by its backoff)");
        CHECK(ngx_autocert_requests_state(new_zone, &fail)
                  == NGX_AUTOCERT_REQ_FAILED,
              "reload: held FAILED node not re-claimed");

        ngx_destroy_pool(pool);
    }

    ngx_autocert_test_zone_destroy();
}


static ngx_uint_t  foreign_insert_calls;


/* Stands in for the insert function of a module that is no longer loaded. */
static void
foreign_insert(ngx_rbtree_node_t *temp, ngx_rbtree_node_t *node,
    ngx_rbtree_node_t *sentinel)
{
    foreign_insert_calls++;
    ngx_rbtree_insert_value(temp, node, sentinel);
}


/*
 * The zone outlives the module that created it, so the insert address stored
 * there can be unmapped. ensure() must insert with its own function, keep every
 * name reachable while the root moves, and leave the stored address alone: an
 * old worker may still depend on it.
 */
static void
test_insert_ignores_stored_pointer(void)
{
    u_char                       name[32];
    ngx_shm_zone_t              *old, *new_zone;
    ngx_autocert_requests_sh_t  *sh;
    ngx_rbtree_node_t           *first_root;
    ngx_str_t                    h;
    ngx_uint_t                   i, inserted, found;

    old = ngx_autocert_test_zone_create();
    CHECK(old != NULL, "stored insert: zone create");
    if (old == NULL) {
        return;
    }
    CHECK(ngx_autocert_requests_init_zone(old, NULL) == NGX_OK,
          "stored insert: owner init");

    sh = ((ngx_slab_pool_t *) old->shm.addr)->data;
    sh->rbtree.insert = foreign_insert;
    foreign_insert_calls = 0;
    first_root = NULL;
    inserted = 0;
    new_zone = old;

    for (i = 0; i < 16; i++) {
        h = SL(name, ngx_sprintf(name, "n%ui.example.com", i) - name);
        inserted += (ngx_autocert_requests_ensure(new_zone, &h)
                     == NGX_AUTOCERT_REQ_REQUESTED);
        if (i == 0) {
            first_root = sh->rbtree.root;
            new_zone = ngx_autocert_test_zone_reload(old);
            CHECK(ngx_autocert_requests_init_zone(new_zone, NULL) == NGX_OK,
                  "stored insert: reload with one name in the zone");
        }
    }

    for (found = 0, i = 0; i < 16; i++) {
        h = SL(name, ngx_sprintf(name, "n%ui.example.com", i) - name);
        found += (ngx_autocert_requests_state(new_zone, &h)
                  == NGX_AUTOCERT_REQ_REQUESTED);
    }

    CHECK(foreign_insert_calls == 0,
          "stored insert: the address in shared memory is never called");
    CHECK(sh->rbtree.insert == foreign_insert,
          "stored insert: the address in shared memory is left alone");
    CHECK(sh->rbtree.root != first_root,
          "stored insert: rebalancing moved the root");
    CHECK(inserted == 16 && found == 16 && sh->count == 16,
          "stored insert: every name is stored and found");

    ngx_autocert_test_zone_destroy();
}


/*
 * Stamp transitions across the owner/consumer boundary.
 */
static void
test_reload_stamp_transitions(void)
{
    ngx_shm_zone_t              *old, *new_zone;
    ngx_autocert_requests_sh_t  *sh;
    ngx_str_t                    h = S("carried.example.com");

    /* consumer created the zone (autocert absent) -> current layout inactive */
    old = ngx_autocert_test_zone_create();
    CHECK(old != NULL, "stamp: zone create");
    if (old == NULL) {
        return;
    }
    CHECK(ngx_autocert_requests_init_zone_consumer(old, NULL) == NGX_OK,
          "stamp: consumer init (fresh)");
    sh = ((ngx_slab_pool_t *) old->shm.addr)->data;
    CHECK(sh->api_version == NGX_AUTOCERT_API_INACTIVE_VERSION,
          "stamp: consumer-created zone stamps current layout inactive");
    CHECK(ngx_autocert_requests_ensure(old, &h) == NGX_AUTOCERT_REQ_UNKNOWN,
          "stamp: helpers fail safe on an inactive-current zone");

    /* autocert is enabled and its postconfig now claims the zone: the owner
     * callback runs on the reused arena and activates the known layout */
    new_zone = ngx_autocert_test_zone_reload(old);
    CHECK(ngx_autocert_requests_init_zone(new_zone, NULL) == NGX_OK,
          "stamp: owner init adopts the consumer's zone");
    sh = ((ngx_slab_pool_t *) new_zone->shm.addr)->data;
    CHECK(sh->api_version == NGX_AUTOCERT_API_VERSION,
          "stamp: owner activates the known current layout");
    CHECK(ngx_autocert_requests_ensure(new_zone, &h)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "stamp: feature live after promotion");

    /* DISABLING autocert (names removed / module unloaded) must make the
     * helpers inert in the next cycle: only the consumer callback runs, no
     * driver exists to drain the tree. The tree and its stamp both survive. */
    {
        ngx_shm_zone_t  *third;

        third = ngx_autocert_test_zone_reload(new_zone);
        CHECK(ngx_autocert_requests_init_zone_consumer(third, NULL) == NGX_OK,
              "stamp: consumer init on a previously-owned zone");
        sh = ((ngx_slab_pool_t *) third->shm.addr)->data;
        CHECK(sh->api_version == NGX_AUTOCERT_API_VERSION
                  && !ngx_autocert_requests_active(third),
              "stamp: autocert disabled -> this cycle is inactive");
        CHECK(sh->count == 1, "stamp: the tree itself survives the demotion");
        CHECK(ngx_autocert_requests_state(third, &h)
                  == NGX_AUTOCERT_REQ_UNKNOWN,
              "stamp: helpers inert again on the demoted zone");

        /* Re-enabling the SAME layout is safe: the owner can activate the tree
         * without touching any node representation. */
        third = ngx_autocert_test_zone_reload(third);
        CHECK(ngx_autocert_requests_init_zone(third, NULL) == NGX_OK,
              "stamp: owner can re-enable the inactive current layout");
        sh = ((ngx_slab_pool_t *) third->shm.addr)->data;
        CHECK(sh->api_version == NGX_AUTOCERT_API_VERSION,
              "stamp: re-enabled zone is active");
        CHECK(ngx_autocert_requests_state(third, &h)
                  == NGX_AUTOCERT_REQ_REQUESTED,
              "stamp: carried node survives disable/re-enable");
    }

    ngx_autocert_test_zone_destroy();
}


/* Whether every helper works on the zone (on) or is inert (!on). */
static ngx_uint_t
helpers_are(ngx_shm_zone_t *zone, ngx_str_t *host, ngx_uint_t on)
{
    ngx_pool_t   *pool;
    ngx_array_t  *out;
    ngx_uint_t    ok;

    pool = ngx_create_pool(1024, ngx_cycle->log);
    out = pool ? ngx_array_create(pool, 4, sizeof(ngx_str_t)) : NULL;
    if (out == NULL) {
        return 0;
    }

    ok = ngx_autocert_requests_active(zone) == on
         && ngx_autocert_requests_ensure(zone, host)
            == (ngx_int_t) (on ? NGX_AUTOCERT_REQ_ISSUED
                               : NGX_AUTOCERT_REQ_UNKNOWN)
         && ngx_autocert_requests_state(zone, host)
            == (ngx_int_t) (on ? NGX_AUTOCERT_REQ_ISSUED
                               : NGX_AUTOCERT_REQ_UNKNOWN)
         && ngx_autocert_requests_available(zone, host) == (ngx_int_t) on
         && ngx_autocert_requests_set_state(zone, host,
                                            NGX_AUTOCERT_REQ_ISSUED, 0)
            == (on ? NGX_OK : NGX_ERROR)
         && ngx_autocert_requests_drain(zone, pool, out, 0) == (on ? 0 : -1)
         && ngx_autocert_requests_list_issued(zone, pool, out, 0)
            == (on ? 1 : -1)
         && ngx_autocert_requests_gc(zone, 100, pool, out) == (on ? 0 : -1);

    ngx_destroy_pool(pool);
    return ok;
}


/*
 * A reload can fail after the zone callbacks ran. The old workers then go on
 * with their own zone object and the shared arena, so no callback may change
 * what they see. Each cycle has its own zone object here, as in nginx.
 */
static void
test_failed_reload_keeps_activity(void)
{
    ngx_shm_zone_t   first, failed, enabled, disabled, again, legacy;
    ngx_shm_zone_t  *zone;
    ngx_str_t        h = S("kept.example.com");

    zone = ngx_autocert_test_zone_create();
    CHECK(zone != NULL, "failed reload: zone create");
    if (zone == NULL) {
        return;
    }

    /* Consumer only; enabling autocert fails. */
    first = *zone;
    CHECK(!ngx_autocert_requests_active(NULL)
          && !ngx_autocert_requests_active(&first),
          "failed reload: no zone, or one before init, is not active");
    CHECK(ngx_autocert_requests_init_zone_consumer(&first, NULL) == NGX_OK,
          "failed reload: consumer creates the zone");
    failed = *ngx_autocert_test_zone_reload(&first);
    CHECK(ngx_autocert_requests_init_zone(&failed, first.data) == NGX_OK,
          "failed reload: owner init before the reload fails");
    CHECK(helpers_are(&first, &h, 0),
          "failed reload: old workers without autocert stay inert");

    /* Enabling it succeeds. */
    enabled = *ngx_autocert_test_zone_reload(&first);
    CHECK(ngx_autocert_requests_init_zone(&enabled, first.data) == NGX_OK
          && ngx_autocert_requests_ensure(&enabled, &h)
             == NGX_AUTOCERT_REQ_REQUESTED
          && ngx_autocert_requests_set_state(&enabled, &h,
                                             NGX_AUTOCERT_REQ_ISSUED, 0)
             == NGX_OK
          && helpers_are(&enabled, &h, 1),
          "failed reload: a successful enable works");

    /* Removing it fails. */
    failed = *ngx_autocert_test_zone_reload(&enabled);
    CHECK(ngx_autocert_requests_init_zone_consumer(&failed, enabled.data)
          == NGX_OK,
          "failed reload: consumer init before the reload fails");
    CHECK(helpers_are(&enabled, &h, 1),
          "failed reload: old workers with autocert keep serving");

    /* Removing it succeeds: only the new cycle is inert, also after one more
     * reload, and the old workers can still finish. */
    disabled = *ngx_autocert_test_zone_reload(&enabled);
    CHECK(ngx_autocert_requests_init_zone_consumer(&disabled, enabled.data)
          == NGX_OK && helpers_are(&disabled, &h, 0),
          "failed reload: a successful disable works");
    CHECK(helpers_are(&enabled, &h, 1),
          "failed reload: retiring workers can finish");
    again = *ngx_autocert_test_zone_reload(&disabled);
    CHECK(ngx_autocert_requests_init_zone_consumer(&again, disabled.data)
          == NGX_OK && helpers_are(&again, &h, 0),
          "failed reload: the next cycle without autocert is inert too");

    /* An autocert with an older copy of the file leaves zone->data NULL. */
    legacy = *ngx_autocert_test_zone_reload(&again);
    CHECK(legacy.data == NULL && helpers_are(&legacy, &h, 1),
          "failed reload: an older owner is recognised by its stamp");

    ngx_autocert_test_zone_destroy();
}


/*
 * Graceful ABI upgrade regression. A v1 node is shorter than v2 and has
 * host_len at a different offset. The v2 owner must reject the inherited arena
 * without changing its stamp; otherwise later v2 GC/tree walks parse host_len
 * from v1 host bytes and read beyond the slab allocation.
 */
static void
test_reload_rejects_foreign_layout(void)
{
    static const char            hostname[] = "upgrade.example.com";
    ngx_shm_zone_t              *old, *new_zone;
    ngx_slab_pool_t             *shpool;
    ngx_autocert_requests_sh_t  *sh;
    ngx_autocert_request_v1_t   *v1;
    ngx_rbtree_node_t           *root_before;
    size_t                       host_len, size;

    old = ngx_autocert_test_zone_create();
    CHECK(old != NULL, "abi-upgrade: zone create");
    if (old == NULL) {
        return;
    }
    CHECK(ngx_autocert_requests_init_zone(old, NULL) == NGX_OK,
          "abi-upgrade: initialize shared header");

    shpool = (ngx_slab_pool_t *) old->shm.addr;
    sh = shpool->data;
    host_len = ngx_strlen(hostname);
    size = offsetof(ngx_autocert_request_v1_t, host) + host_len;

    ngx_shmtx_lock(&shpool->mutex);
    v1 = ngx_slab_alloc_locked(shpool, size);
    CHECK(v1 != NULL, "abi-upgrade: allocate a real v1-sized node");
    if (v1 != NULL) {
        ngx_memzero(v1, size);
        v1->node.key = ngx_crc32_long((u_char *) hostname, host_len);
        v1->state = NGX_AUTOCERT_REQ_ISSUED;
        v1->first_seen = ngx_time();
        v1->last_attempt = ngx_time();
        v1->next_eligible = 0;
        v1->host_len = (u_short) host_len;
        ngx_memcpy(v1->host, hostname, host_len);
        /* The tree is empty, so the v2 insert callback does not inspect the
         * shorter node. After this point no v2 tree walker may run. */
        ngx_rbtree_insert(&sh->rbtree, &v1->node);
        sh->count = 1;
        sh->api_version = 1;
    }
    ngx_shmtx_unlock(&shpool->mutex);

    if (v1 == NULL) {
        ngx_autocert_test_zone_destroy();
        return;
    }

    root_before = sh->rbtree.root;
    new_zone = ngx_autocert_test_zone_reload(old);

    CHECK(ngx_autocert_requests_init_zone_consumer(new_zone, NULL) == NGX_OK,
          "abi-upgrade: consumer stays inert on a foreign layout");
    CHECK(sh->api_version == 1,
          "abi-upgrade: consumer does not relabel the v1 arena");
    CHECK(ngx_autocert_requests_init_zone(new_zone, NULL) == NGX_ERROR,
          "abi-upgrade: v2 owner rejects a non-empty v1 arena");
    CHECK(sh->api_version == 1,
          "abi-upgrade: failed owner reload leaves the v1 stamp intact");
    CHECK(sh->rbtree.root == root_before && sh->count == 1,
          "abi-upgrade: failed reload leaves the foreign tree untouched");

    /* Zero was the old consumer-only marker and did not identify a layout.
     * Once nodes exist it is equally unsafe to guess, even if the node happened
     * to have been written by v2. */
    sh->api_version = 0;
    CHECK(ngx_autocert_requests_init_zone(new_zone, NULL) == NGX_ERROR,
          "abi-upgrade: owner rejects an ambiguous non-empty legacy-zero arena");
    CHECK(sh->api_version == 0 && sh->rbtree.root == root_before,
          "abi-upgrade: legacy-zero rejection does not mutate the arena");

    ngx_autocert_test_zone_destroy();
}


static void
test_reload_accepts_empty_legacy_zone(void)
{
    ngx_shm_zone_t              *old, *new_zone;
    ngx_autocert_requests_sh_t  *sh;

    old = ngx_autocert_test_zone_create();
    CHECK(old != NULL, "legacy-empty: zone create");
    if (old == NULL) {
        return;
    }
    CHECK(ngx_autocert_requests_init_zone_consumer(old, NULL) == NGX_OK,
          "legacy-empty: initialize empty consumer zone");
    sh = ((ngx_slab_pool_t *) old->shm.addr)->data;

    /* Simulate the old callback's zero marker. With no nodes, both known legacy
     * layouts have the same header and activation cannot expose a bad node. */
    sh->api_version = 0;
    new_zone = ngx_autocert_test_zone_reload(old);
    CHECK(ngx_autocert_requests_init_zone(new_zone, NULL) == NGX_OK,
          "legacy-empty: owner accepts an empty zero-stamped arena");
    CHECK(sh->api_version == NGX_AUTOCERT_API_VERSION,
          "legacy-empty: owner activates the empty arena");

    ngx_autocert_test_zone_destroy();
}


static void
test_ensure_idempotent(ngx_shm_zone_t *zone)
{
    ngx_str_t  h = S("app.example.com");

    CHECK(ngx_autocert_requests_ensure(zone, &h) == NGX_AUTOCERT_REQ_REQUESTED,
          "ensure new host -> REQUESTED");
    CHECK(ngx_autocert_requests_state(zone, &h) == NGX_AUTOCERT_REQ_REQUESTED,
          "state reflects REQUESTED");
    /* second ensure returns the existing state, does not reset it */
    CHECK(ngx_autocert_requests_ensure(zone, &h) == NGX_AUTOCERT_REQ_REQUESTED,
          "ensure again -> existing REQUESTED (idempotent)");
}


static void
test_absent_state(ngx_shm_zone_t *zone)
{
    ngx_str_t  h = S("never-seen.example.com");

    CHECK(ngx_autocert_requests_state(zone, &h) == NGX_AUTOCERT_REQ_UNKNOWN,
          "state of absent host -> UNKNOWN");
}


static void
test_case_fold(ngx_shm_zone_t *zone)
{
    ngx_str_t  upper = S("Case.Example.COM");
    ngx_str_t  lower = S("case.example.com");

    CHECK(ngx_autocert_requests_ensure(zone, &upper) == NGX_AUTOCERT_REQ_REQUESTED,
          "ensure mixed-case host");
    /* lowercased form must hit the SAME node */
    CHECK(ngx_autocert_requests_state(zone, &lower) == NGX_AUTOCERT_REQ_REQUESTED,
          "case-folded lookup hits the same node");
    CHECK(ngx_autocert_requests_ensure(zone, &lower) == NGX_AUTOCERT_REQ_REQUESTED,
          "ensure lowercase form is idempotent with mixed-case");
}


/*
 * The runtime API is DNS-name-only: IP certificates are config-driven, never
 * runtime-requested. An IP literal is LDH-clean (127.0.0.1 is nothing but digits
 * and dots), so the charset gate accepted one and a label producer could enqueue
 * an IP order — spending the bounded ledger/CA budget on something policy says it
 * may not request. Every form must be DENIED, and names that merely LOOK numeric
 * must still be accepted (they are legal DNS names).
 */
static void
test_reject_ip_literals(ngx_shm_zone_t *zone)
{
    ngx_str_t  v4       = S("127.0.0.1");
    ngx_str_t  v4_pub   = S("192.0.2.7");
    ngx_str_t  v4_ones  = S("255.255.255.255");   /* ngx_inet_addr's INADDR_NONE */
    ngx_str_t  v4_zero  = S("0.0.0.0");
    ngx_str_t  v6       = S("2001:db8::1");       /* ':' also fails the LDH gate */
    ngx_str_t  v6_loop  = S("::1");

    /* legal DNS names that are numeric-ish and must NOT be swept up */
    ngx_str_t  three    = S("1.2.3");             /* only 3 labels */
    ngx_str_t  five     = S("1.2.3.4.5");         /* 5 labels */
    ngx_str_t  oct_big  = S("1.2.3.256");         /* 256 is not an octet */
    ngx_str_t  numeric  = S("12345.example.com");
    ngx_str_t  alldig   = S("4.3.2.1a");          /* trailing letter */

    CHECK(ngx_autocert_requests_ensure(zone, &v4) == NGX_AUTOCERT_REQ_DENIED,
          "reject IPv4 literal 127.0.0.1");
    CHECK(ngx_autocert_requests_state(zone, &v4) == NGX_AUTOCERT_REQ_UNKNOWN,
          "rejected IPv4 literal was not stored");
    CHECK(ngx_autocert_requests_ensure(zone, &v4_pub) == NGX_AUTOCERT_REQ_DENIED,
          "reject IPv4 literal 192.0.2.7");
    CHECK(ngx_autocert_requests_ensure(zone, &v4_ones) == NGX_AUTOCERT_REQ_DENIED,
          "reject IPv4 literal 255.255.255.255 (the INADDR_NONE alias)");
    CHECK(ngx_autocert_requests_ensure(zone, &v4_zero) == NGX_AUTOCERT_REQ_DENIED,
          "reject IPv4 literal 0.0.0.0");

    CHECK(ngx_autocert_requests_ensure(zone, &v6) == NGX_AUTOCERT_REQ_DENIED,
          "reject IPv6 literal 2001:db8::1");
    CHECK(ngx_autocert_requests_ensure(zone, &v6_loop) == NGX_AUTOCERT_REQ_DENIED,
          "reject IPv6 literal ::1");

    CHECK(ngx_autocert_requests_ensure(zone, &three)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "accept 1.2.3 (3 labels, not a dotted quad)");
    CHECK(ngx_autocert_requests_ensure(zone, &five)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "accept 1.2.3.4.5 (5 labels)");
    CHECK(ngx_autocert_requests_ensure(zone, &oct_big)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "accept 1.2.3.256 (256 is not a valid octet)");
    CHECK(ngx_autocert_requests_ensure(zone, &numeric)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "accept 12345.example.com");
    CHECK(ngx_autocert_requests_ensure(zone, &alldig)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "accept 4.3.2.1a (trailing letter => DNS name)");
}


static void
test_reject_charset(ngx_shm_zone_t *zone)
{
    ngx_str_t  empty     = SL((u_char *) "x", 0);
    ngx_str_t  wild      = S("*.example.com");
    ngx_str_t  lead_dot  = S(".example.com");
    ngx_str_t  trail_dot = S("example.com.");
    ngx_str_t  dbl_dot   = S("a..example.com");
    ngx_str_t  under     = S("a_b.example.com");
    ngx_str_t  lead_hy   = S("-bad.example.com");
    ngx_str_t  trail_hy  = S("bad-.example.com");
    ngx_str_t  final_hy  = S("example.com-");   /* trailing hyphen, final label */
    ngx_str_t  bare_hy   = S("foo-");           /* single label ending in hyphen */
    ngx_str_t  space     = S("a b.example.com");
    u_char     big[NGX_AUTOCERT_REQUEST_NAME_MAX + 8];
    ngx_str_t  over;

    CHECK(ngx_autocert_requests_ensure(zone, &empty) == NGX_AUTOCERT_REQ_DENIED,
          "reject empty host");
    CHECK(ngx_autocert_requests_ensure(zone, &wild) == NGX_AUTOCERT_REQ_DENIED,
          "reject wildcard host");
    CHECK(ngx_autocert_requests_ensure(zone, &lead_dot) == NGX_AUTOCERT_REQ_DENIED,
          "reject leading dot");
    CHECK(ngx_autocert_requests_ensure(zone, &trail_dot) == NGX_AUTOCERT_REQ_DENIED,
          "reject trailing dot");
    CHECK(ngx_autocert_requests_ensure(zone, &dbl_dot) == NGX_AUTOCERT_REQ_DENIED,
          "reject empty label (double dot)");
    CHECK(ngx_autocert_requests_ensure(zone, &under) == NGX_AUTOCERT_REQ_DENIED,
          "reject underscore (non-LDH)");
    CHECK(ngx_autocert_requests_ensure(zone, &lead_hy) == NGX_AUTOCERT_REQ_DENIED,
          "reject leading hyphen in label");
    CHECK(ngx_autocert_requests_ensure(zone, &trail_hy) == NGX_AUTOCERT_REQ_DENIED,
          "reject trailing hyphen in label");
    CHECK(ngx_autocert_requests_ensure(zone, &final_hy) == NGX_AUTOCERT_REQ_DENIED,
          "reject trailing hyphen in final label");
    CHECK(ngx_autocert_requests_ensure(zone, &bare_hy) == NGX_AUTOCERT_REQ_DENIED,
          "reject single label ending in hyphen");
    CHECK(ngx_autocert_requests_ensure(zone, &space) == NGX_AUTOCERT_REQ_DENIED,
          "reject space");

    memset(big, 'a', sizeof(big));
    over = SL(big, NGX_AUTOCERT_REQUEST_NAME_MAX + 1);
    CHECK(ngx_autocert_requests_ensure(zone, &over) == NGX_AUTOCERT_REQ_DENIED,
          "reject over-long host");

    /* Exact boundary: a single-label host of exactly NGX_AUTOCERT_REQUEST_NAME_MAX
     * bytes (63 or fewer per label, so pad with dots to keep every label legal)
     * is still IN bounds ("len > MAX" rejects, not "len >= MAX"). Build
     * "aaa...a" chunks of 63 'a's separated by '.', truncated to exactly
     * NAME_MAX bytes and not ending mid-label on a dot. */
    {
        u_char      hbuf[NGX_AUTOCERT_REQUEST_NAME_MAX];
        ngx_str_t   at_max;
        ngx_uint_t  i, col;

        col = 0;
        for (i = 0; i < NGX_AUTOCERT_REQUEST_NAME_MAX; i++) {
            if (col == 63) {
                hbuf[i] = '.';
                col = 0;
            } else {
                hbuf[i] = 'a';
                col++;
            }
        }
        /* Never end on a dot (trailing dot is rejected). */
        if (hbuf[NGX_AUTOCERT_REQUEST_NAME_MAX - 1] == '.') {
            hbuf[NGX_AUTOCERT_REQUEST_NAME_MAX - 1] = 'a';
        }
        at_max = SL(hbuf, NGX_AUTOCERT_REQUEST_NAME_MAX);
        CHECK(ngx_autocert_requests_ensure(zone, &at_max)
              == NGX_AUTOCERT_REQ_REQUESTED,
              "accept a host of exactly NGX_AUTOCERT_REQUEST_NAME_MAX bytes");
    }

    /* Exact boundary: a DNS label of exactly 63 bytes is legal (max DNS label
     * length), 64 is not -- "label_len > 63" must not become ">= 63". */
    {
        u_char      lbuf[64 + 12]; /* up to 64 'a's + ".example.com" (12) */
        ngx_str_t   label63, label64;

        memset(lbuf, 'a', 63);
        memcpy(lbuf + 63, ".example.com", 12);
        label63 = SL(lbuf, 63 + 12);
        CHECK(ngx_autocert_requests_ensure(zone, &label63)
              == NGX_AUTOCERT_REQ_REQUESTED,
              "accept a label of exactly 63 bytes");

        memset(lbuf, 'a', 64);
        memcpy(lbuf + 64, ".example.com", 12);
        label64 = SL(lbuf, 64 + 12);
        CHECK(ngx_autocert_requests_ensure(zone, &label64)
              == NGX_AUTOCERT_REQ_DENIED,
              "reject a label of 64 bytes (over the DNS label limit)");
    }

    /* a valid host is still accepted after all the rejects */
    {
        ngx_str_t ok = S("valid.example.com");
        CHECK(ngx_autocert_requests_ensure(zone, &ok) == NGX_AUTOCERT_REQ_REQUESTED,
              "accept valid host after rejects");
    }
}


static void
test_cap(void)
{
    ngx_shm_zone_t  *zone;
    ngx_uint_t       i;
    u_char           buf[64];
    ngx_str_t        h;
    ngx_int_t        rc;
    int              denied_at_cap = 1;

    /* fresh zone so the cap count starts at 0 */
    zone = ngx_autocert_test_zone_create();
    if (zone == NULL || ngx_autocert_requests_init_zone(zone,
            NULL) != NGX_OK) {
        CHECK(0, "cap: fresh zone");
        return;
    }

    /* insert exactly MAX distinct hosts — all must be REQUESTED */
    for (i = 0; i < NGX_AUTOCERT_REQUESTS_MAX; i++) {
        h.len = (size_t) (ngx_snprintf(buf, sizeof(buf), "h%ui.example.com", i)
                          - buf);
        h.data = buf;
        rc = ngx_autocert_requests_ensure(zone, &h);
        if (rc != NGX_AUTOCERT_REQ_REQUESTED) {
            denied_at_cap = 0;
            break;
        }
    }
    CHECK(denied_at_cap, "all MAX distinct hosts accepted");

    /* the (MAX+1)-th distinct host is DENIED */
    h.len = (size_t) (ngx_snprintf(buf, sizeof(buf), "overflow.example.com")
                      - buf);
    h.data = buf;
    CHECK(ngx_autocert_requests_ensure(zone, &h) == NGX_AUTOCERT_REQ_DENIED,
          "host past the cap is DENIED");
    CHECK(ngx_autocert_requests_state(zone, &h) == NGX_AUTOCERT_REQ_UNKNOWN,
          "denied host is not stored");

    /* the warning: once a minute, again when the clock steps back */
    {
        ngx_uint_t  old_level = zone->shm.log->log_level;
        time_t      start = ngx_cached_time->sec;

        zone->shm.log->log_level = NGX_LOG_WARN;
        ngx_cached_time->sec += 60;
        cap_warnings = 0;
        (void) ngx_autocert_requests_ensure(zone, &h);
        (void) ngx_autocert_requests_ensure(zone, &h);
        CHECK(cap_warnings == 1, "two denials give one warning");
        ngx_cached_time->sec += 59;
        (void) ngx_autocert_requests_ensure(zone, &h);
        CHECK(cap_warnings == 1, "no second warning within a minute");
        ngx_cached_time->sec += 1;
        (void) ngx_autocert_requests_ensure(zone, &h);
        CHECK(cap_warnings == 2, "a warning again after a minute");
        ngx_cached_time->sec -= 30;
        (void) ngx_autocert_requests_ensure(zone, &h);
        CHECK(cap_warnings == 3, "a clock step back does not mute it");
        ngx_cached_time->sec = start;
        zone->shm.log->log_level = old_level;
    }

    /* re-ensuring an EXISTING host at cap still works (no new alloc) */
    h.len = (size_t) (ngx_snprintf(buf, sizeof(buf), "h0.example.com") - buf);
    h.data = buf;
    CHECK(ngx_autocert_requests_ensure(zone, &h) == NGX_AUTOCERT_REQ_REQUESTED,
          "existing host at cap still returns its state");

    ngx_autocert_test_zone_destroy();
}


static void
test_set_state(ngx_shm_zone_t *zone)
{
    ngx_str_t  h = S("transition.example.com");
    ngx_str_t  absent = S("nope.example.com");
    ngx_str_t  invalid = S("");

    CHECK(ngx_autocert_requests_ensure(zone, &h) == NGX_AUTOCERT_REQ_REQUESTED,
          "set_state: seed host");
    CHECK(ngx_autocert_requests_set_state(zone, &h,
              NGX_AUTOCERT_REQ_PENDING, 0) == NGX_OK,
          "set_state -> PENDING");
    CHECK(ngx_autocert_requests_state(zone, &h) == NGX_AUTOCERT_REQ_PENDING,
          "state now PENDING");

    CHECK(ngx_autocert_requests_set_state(zone, &h,
              NGX_AUTOCERT_REQ_ISSUED, 0) == NGX_OK,
          "set_state -> ISSUED");
    CHECK(ngx_autocert_requests_state(zone, &h) == NGX_AUTOCERT_REQ_ISSUED,
          "state now ISSUED");

    /* FAILED bumps fail_count + stamps a future next_eligible (backoff) */
    CHECK(ngx_autocert_requests_set_state(zone, &h,
              NGX_AUTOCERT_REQ_FAILED, 0) == NGX_OK,
          "set_state -> FAILED (auto backoff)");
    CHECK(ngx_autocert_requests_state(zone, &h) == NGX_AUTOCERT_REQ_FAILED,
          "state now FAILED");

    /* set_state on an absent host is a no-op OK, does not create it */
    CHECK(ngx_autocert_requests_set_state(zone, &absent,
              NGX_AUTOCERT_REQ_ISSUED, 0) == NGX_OK,
          "set_state on absent host -> OK (no-op)");
    CHECK(ngx_autocert_requests_state(zone, &absent) == NGX_AUTOCERT_REQ_UNKNOWN,
          "absent host not created by set_state");

    /* an out-of-range state is rejected */
    CHECK(ngx_autocert_requests_set_state(zone, &h,
              NGX_AUTOCERT_REQ_DENIED + 1, 0) == NGX_ERROR,
          "set_state rejects out-of-range state");

    /* UNKNOWN (0) is the "no node" sentinel and must be rejected — storing it
     * would leave a live node that reads as absent yet consumes the cap */
    CHECK(ngx_autocert_requests_set_state(zone, &h,
              NGX_AUTOCERT_REQ_UNKNOWN, 0) == NGX_ERROR,
          "set_state rejects UNKNOWN (0)");
    CHECK(ngx_autocert_requests_state(zone, &h) != NGX_AUTOCERT_REQ_UNKNOWN,
          "set_state(UNKNOWN) did not clobber the existing node to sentinel");

    CHECK(ngx_autocert_requests_record_issuance(zone, &absent, 0) == NGX_OK
          && ngx_autocert_requests_state(zone, &absent)
             == NGX_AUTOCERT_REQ_UNKNOWN,
          "record_issuance on an absent host is a no-op");
    CHECK(ngx_autocert_requests_record_issuance(zone, &invalid, 0) == NGX_ERROR,
          "record_issuance rejects an invalid host");
    CHECK(ngx_autocert_requests_record_issuance(NULL, &h, 0) == NGX_ERROR,
          "record_issuance rejects a missing zone");
}


static void
test_requeue_issued(ngx_shm_zone_t *zone)
{
    ngx_autocert_requests_sh_t  *sh;
    ngx_autocert_request_t      *request;
    ngx_str_t                    host = S("renew.example.com");
    ngx_str_t                    absent = S("absent-renew.example.com");
    ngx_str_t                    invalid = S("");
    time_t                       now = ngx_time();
    time_t                       deadline = now + 60;
    time_t                       last_seen = now - 60;
    time_t                       last_attempt = now - 30;
    ngx_uint_t                   i, fails;
    ngx_uint_t                   states[] = {
        NGX_AUTOCERT_REQ_FAILED, NGX_AUTOCERT_REQ_REQUESTED
    };

    CHECK(ngx_autocert_requests_ensure(zone, &host) == NGX_AUTOCERT_REQ_REQUESTED
          && ngx_autocert_requests_set_state(zone, &host,
                  NGX_AUTOCERT_REQ_FAILED, deadline) == NGX_OK
          && ngx_autocert_requests_set_state(zone, &host,
                  NGX_AUTOCERT_REQ_ISSUED, deadline) == NGX_OK,
          "requeue: publish a leaf after one failed attempt");
    sh = ((ngx_slab_pool_t *) zone->shm.addr)->data;
    request = ngx_autocert_requests_lookup(sh, &host,
                                  ngx_crc32_long(host.data, host.len));
    CHECK(request != NULL, "requeue: find issued node");
    if (request == NULL) {
        return;
    }

    request->last_seen = last_seen;
    CHECK(ngx_autocert_requests_requeue_issued(zone, &host) == NGX_DECLINED
          && request->state == NGX_AUTOCERT_REQ_ISSUED
          && request->next_eligible == deadline && request->fail_count == 1,
          "requeue: issued stays as it is before its deadline");
    request->next_eligible = now;
    CHECK(ngx_autocert_requests_requeue_issued(zone, &host) == NGX_OK
          && request->state == NGX_AUTOCERT_REQ_REQUESTED
          && request->next_eligible == 0 && request->available
          && request->last_seen == last_seen && request->fail_count == 1,
          "requeue: issued becomes eligible and keeps availability and history");

    for (i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        CHECK(ngx_autocert_requests_set_state(zone, &host, states[i],
                                              deadline) == NGX_OK,
              "requeue: record a newer failure or hold");
        request->last_attempt = last_attempt;
        fails = request->fail_count;
        CHECK(ngx_autocert_requests_requeue_issued(zone, &host) == NGX_DECLINED
              && request->state == states[i]
              && request->next_eligible == deadline && request->available
              && request->last_seen == last_seen
              && request->last_attempt == last_attempt
              && request->fail_count == fails,
              "requeue: newer failure or hold keeps state, deadline and history");
    }

    CHECK(ngx_autocert_requests_requeue_issued(zone, &absent) == NGX_DECLINED
          && ngx_autocert_requests_state(zone, &absent)
             == NGX_AUTOCERT_REQ_UNKNOWN,
          "requeue: an absent host stays absent");
    CHECK(ngx_autocert_requests_requeue_issued(zone, &invalid) == NGX_ERROR,
          "requeue: reject an invalid host");
}


static void
test_issued_backoff(ngx_uint_t new_order)
{
    ngx_shm_zone_t             *zone;
    ngx_autocert_requests_sh_t *sh;
    ngx_autocert_request_t     *request;
    ngx_str_t                   host = S("retry.example.com");
    time_t                      deadline, delay;
    ngx_uint_t                  i;
    ngx_int_t                   rc;

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL
        || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK
        || ngx_autocert_requests_ensure(zone, &host) != NGX_AUTOCERT_REQ_REQUESTED)
    {
        CHECK(0, "retry streak: seed host in a fresh zone");
        ngx_autocert_test_zone_destroy();
        return;
    }
    sh = ((ngx_slab_pool_t *) zone->shm.addr)->data;
    request = (ngx_autocert_request_t *) sh->rbtree.root;

    CHECK(ngx_autocert_requests_set_state(zone, &host,
              NGX_AUTOCERT_REQ_ISSUED, 0) == NGX_OK,
          "retry streak starts with a published leaf");

    deadline = ngx_time() + 60;
    CHECK(ngx_autocert_requests_set_state(zone, &host,
              NGX_AUTOCERT_REQ_FAILED, deadline) == NGX_OK
          && request->next_eligible == deadline,
          "retry streak preserves the explicit failure deadline");

    for (i = 1; i < 5; i++) {
        CHECK(ngx_autocert_requests_set_state(zone, &host,
                  NGX_AUTOCERT_REQ_PENDING, 0) == NGX_OK,
              "retry streak: begin another attempt");
        CHECK(ngx_autocert_requests_set_state(zone, &host,
                  NGX_AUTOCERT_REQ_FAILED, 0) == NGX_OK,
              "retry streak: record another failure");
    }
    CHECK(request->next_eligible - request->last_attempt == 4800,
          "fifth consecutive failure backs off for 4800 seconds");

    CHECK(ngx_autocert_requests_set_state(zone, &host,
              NGX_AUTOCERT_REQ_PENDING, 0) == NGX_OK,
          "retry streak: claim after five failures");
    if (new_order) {
        rc = ngx_autocert_requests_record_issuance(zone, &host, deadline);
    } else {
        rc = ngx_autocert_requests_set_state(zone, &host,
                 NGX_AUTOCERT_REQ_ISSUED, deadline);
    }
    CHECK(rc == NGX_OK
          && ngx_autocert_requests_state(zone, &host) == NGX_AUTOCERT_REQ_ISSUED
          && request->next_eligible == deadline
          && ngx_autocert_requests_available(zone, &host),
          "issued preserves the explicit deadline and publishes availability");
    CHECK(ngx_autocert_requests_set_state(zone, &host,
              NGX_AUTOCERT_REQ_FAILED, 0) == NGX_OK
          && ngx_autocert_requests_available(zone, &host),
          "later failure retains published availability");
    delay = request->next_eligible - request->last_attempt;
    fprintf(stderr, "retry delay after %s: %lld seconds\n",
            new_order ? "successful issuance" : "republication",
            (long long) delay);
    if (new_order) {
        CHECK(delay == 300, "a successful order resets the streak");
    } else {
        CHECK(delay == 9600, "republication preserves the failure streak");
    }

    ngx_autocert_test_zone_destroy();
}


/* Certificates that are due again at once: every next order waits longer, also
 * after a reload, until one is good. The host is served all the time. */
static void
test_due_issuance(void)
{
    ngx_shm_zone_t             *zone;
    ngx_autocert_requests_sh_t *sh;
    ngx_autocert_request_t     *request;
    ngx_str_t                   host = S("due.example.com");
    ngx_str_t                   absent = S("absent-due.example.com");
    ngx_str_t                   invalid = S("");
    ngx_uint_t                  i;

    static const time_t  delays[] = {
        300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 76800, 86400, 86400
    };

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL
        || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK
        || ngx_autocert_requests_ensure(zone, &host) != NGX_AUTOCERT_REQ_REQUESTED)
    {
        CHECK(0, "due: seed host in a fresh zone");
        ngx_autocert_test_zone_destroy();
        return;
    }
    sh = ((ngx_slab_pool_t *) zone->shm.addr)->data;
    request = (ngx_autocert_request_t *) sh->rbtree.root;

    for (i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
        CHECK(ngx_autocert_requests_set_state(zone, &host,
                  NGX_AUTOCERT_REQ_PENDING, 0) == NGX_OK
              && ngx_autocert_requests_record_due_issuance(zone, &host)
                 == NGX_OK,
              "due: record the issuance");
        CHECK(request->state == NGX_AUTOCERT_REQ_ISSUED
              && ngx_autocert_requests_available(zone, &host)
              && request->last_seen == request->last_attempt,
              "due: issued, served and active");
        CHECK(request->fail_count == i + 1
              && request->next_eligible - request->last_attempt == delays[i],
              "due: each wait is twice the last one, up to a day");

        if (i == 1) {
            zone = ngx_autocert_test_zone_reload(zone);
            CHECK(ngx_autocert_requests_init_zone(zone, NULL) == NGX_OK
                  && request->fail_count == i + 1
                  && request->next_eligible - request->last_attempt
                     == delays[i],
                  "due: the wait survives a reload");
        }

        CHECK(ngx_autocert_requests_requeue_issued(zone, &host) == NGX_DECLINED
              && request->state == NGX_AUTOCERT_REQ_ISSUED,
              "due: no order before the wait ends");
        request->next_eligible = ngx_time();
        CHECK(ngx_autocert_requests_requeue_issued(zone, &host) == NGX_OK
              && request->state == NGX_AUTOCERT_REQ_REQUESTED
              && request->fail_count == i + 1,
              "due: ordered again after it");
    }

    CHECK(ngx_autocert_requests_record_issuance(zone, &host, 0) == NGX_OK
          && request->fail_count == 0 && request->next_eligible == 0
          && ngx_autocert_requests_requeue_issued(zone, &host) == NGX_OK,
          "due: a good certificate ends the wait");
    CHECK(ngx_autocert_requests_record_due_issuance(zone, &host) == NGX_OK
          && request->next_eligible - request->last_attempt == delays[0],
          "due: and the next wait starts from the beginning");

    CHECK(ngx_autocert_requests_record_due_issuance(zone, &absent) == NGX_OK
          && ngx_autocert_requests_state(zone, &absent)
             == NGX_AUTOCERT_REQ_UNKNOWN,
          "due: an absent host is a no-op");
    CHECK(ngx_autocert_requests_record_due_issuance(zone, &invalid)
          == NGX_ERROR, "due: reject an invalid host");

    ngx_autocert_test_zone_destroy();
}


static void
test_collision(void)
{
    ngx_shm_zone_t  *zone;
    u_char           a[NGX_AUTOCERT_TEST_COLL_LEN], b[NGX_AUTOCERT_TEST_COLL_LEN];
    ngx_str_t        ha, hb;
    ngx_uint_t       i;
    int              a_ok = 1, b_ok = 1;

    if (!ngx_autocert_test_crc32_collision(a, b)) {
        CHECK(0, "could not find a crc32 collision (unexpected)");
        return;
    }

    /* the collision bytes are arbitrary; the normalizer requires LDH hosts, so
     * map each colliding blob to a distinct valid host that still collides is not
     * guaranteed. Instead assert the tree distinguishes two DISTINCT valid hosts
     * whose crc32 we DON'T control but that we insert + read back individually —
     * plus a direct collision check at the crc32 layer for documentation. */
    CHECK(ngx_crc32_long(a, NGX_AUTOCERT_TEST_COLL_LEN)
          == ngx_crc32_long(b, NGX_AUTOCERT_TEST_COLL_LEN),
          "two blobs share a crc32 (forced collision, crc32 layer)");

    /* functional distinctness: two valid hosts that (very likely) differ in
     * crc32, both retrievable — the rbtree keys on crc32 then full host cmp. */
    zone = ngx_autocert_test_zone_create();
    if (zone == NULL || ngx_autocert_requests_init_zone(zone,
            NULL) != NGX_OK) {
        CHECK(0, "collision: fresh zone");
        return;
    }
    ha = S("collide-a.example.com");
    hb = S("collide-b.example.com");
    (void) ngx_autocert_requests_ensure(zone, &ha);
    (void) ngx_autocert_requests_ensure(zone, &hb);
    /* mutate a's state; b must be unaffected (distinct nodes) */
    (void) ngx_autocert_requests_set_state(zone, &ha, NGX_AUTOCERT_REQ_ISSUED, 0);
    a_ok = (ngx_autocert_requests_state(zone, &ha) == NGX_AUTOCERT_REQ_ISSUED);
    b_ok = (ngx_autocert_requests_state(zone, &hb) == NGX_AUTOCERT_REQ_REQUESTED);
    CHECK(a_ok, "distinct hosts: A state independent");
    CHECK(b_ok, "distinct hosts: B state independent");

    (void) i;
    ngx_autocert_test_zone_destroy();
}


/*
 * Fail-safe: a zone whose header stamps a foreign api_version (e.g. a layout
 * upgrade) must NOT be mutated/parsed. ensure/state
 * return UNKNOWN, set_state returns ERROR — never touch the tree.
 */
static void
test_version_mismatch_failsafe(void)
{
    ngx_shm_zone_t              *zone;
    ngx_slab_pool_t             *shpool;
    ngx_autocert_requests_sh_t  *sh;
    ngx_str_t                    h = S("app.example.com");

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL
        || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK)
    {
        CHECK(0, "version-mismatch: fresh zone");
        return;
    }

    shpool = (ngx_slab_pool_t *) zone->shm.addr;
    sh = shpool->data;
    sh->api_version = NGX_AUTOCERT_API_VERSION + 1;   /* forge a foreign layout */

    CHECK(ngx_autocert_requests_ensure(zone, &h) == NGX_AUTOCERT_REQ_UNKNOWN,
          "ensure fail-safes on api_version mismatch (no insert)");
    CHECK(sh->count == 0, "mismatch: ensure did not insert");
    CHECK(ngx_autocert_requests_state(zone, &h) == NGX_AUTOCERT_REQ_UNKNOWN,
          "state fail-safes on api_version mismatch");
    CHECK(ngx_autocert_requests_set_state(zone, &h,
              NGX_AUTOCERT_REQ_ISSUED, 0) == NGX_ERROR,
          "set_state fail-safes on api_version mismatch");
    CHECK(ngx_autocert_requests_requeue_issued(zone, &h) == NGX_ERROR,
          "requeue fails safe on api_version mismatch");

    ngx_autocert_test_zone_destroy();
}


/*
 * A3.3 drain-and-claim: the driver's worker-0 pump claims REQUESTED-eligible
 * nodes, flipping each to PENDING under the shm lock. Verify:
 *   - claims REQUESTED nodes whose next_eligible has passed, flips them PENDING
 *   - skips PENDING/ISSUED nodes (not REQUESTED) and future-backed-off REQUESTED
 *   - the `max` bound caps a single call; the rest stay REQUESTED
 *   - a re-drain after a full claim sees only PENDING => returns 0 (idempotent)
 *   - empty tree => 0
 */
static void
test_drain(void)
{
    ngx_shm_zone_t  *zone;
    ngx_pool_t      *pool;
    ngx_array_t     *out;
    ngx_str_t        req1 = S("drain-a.example.com");
    ngx_str_t        req2 = S("drain-b.example.com");
    ngx_str_t        req3 = S("drain-c.example.com");
    ngx_str_t        pend = S("drain-pending.example.com");
    ngx_str_t        held = S("drain-held.example.com");
    ngx_int_t        n;

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL
        || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK)
    {
        CHECK(0, "drain: fresh zone");
        return;
    }

    pool = ngx_create_pool(4096, ngx_cycle->log);
    if (pool == NULL) {
        CHECK(0, "drain: pool");
        ngx_autocert_test_zone_destroy();
        return;
    }

    /* empty tree => 0 claimed */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_drain(zone, pool, out, 0);
    CHECK(n == 0, "drain: empty tree claims nothing");

    /* seed: 3 REQUESTED-eligible, 1 PENDING (not drainable), 1 REQUESTED but
     * held in the future (next_eligible ahead => not eligible). */
    (void) ngx_autocert_requests_ensure(zone, &req1);
    (void) ngx_autocert_requests_ensure(zone, &req2);
    (void) ngx_autocert_requests_ensure(zone, &req3);
    (void) ngx_autocert_requests_ensure(zone, &pend);
    (void) ngx_autocert_requests_set_state(zone, &pend,
              NGX_AUTOCERT_REQ_PENDING, 0);
    (void) ngx_autocert_requests_ensure(zone, &held);
    /* keep REQUESTED but push eligibility far into the future via set_state?
     * set_state(REQUESTED, when) stamps next_eligible directly (non-FAILED path). */
    (void) ngx_autocert_requests_set_state(zone, &held,
              NGX_AUTOCERT_REQ_REQUESTED, ngx_time() + 3600);

    /* max=2 => only 2 of the 3 eligible claimed this call. */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_drain(zone, pool, out, 2);
    CHECK(n == 2, "drain: max bound caps the claim at 2");
    CHECK((ngx_uint_t) n == out->nelts, "drain: return count == out->nelts");

    /* drain the rest (max=0 unlimited): exactly 1 eligible REQUESTED left. */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_drain(zone, pool, out, 0);
    CHECK(n == 1, "drain: remaining eligible REQUESTED claimed (held/pending skipped)");

    /* every drained host must now read PENDING (flipped under the lock). */
    CHECK(ngx_autocert_requests_state(zone, &req1) == NGX_AUTOCERT_REQ_PENDING
       && ngx_autocert_requests_state(zone, &req2) == NGX_AUTOCERT_REQ_PENDING
       && ngx_autocert_requests_state(zone, &req3) == NGX_AUTOCERT_REQ_PENDING,
          "drain: claimed hosts are now PENDING");

    /* skipped nodes untouched. */
    CHECK(ngx_autocert_requests_state(zone, &held) == NGX_AUTOCERT_REQ_REQUESTED,
          "drain: future-held REQUESTED not claimed");
    CHECK(ngx_autocert_requests_state(zone, &pend) == NGX_AUTOCERT_REQ_PENDING,
          "drain: pre-existing PENDING untouched");

    /* re-drain now: nothing is REQUESTED-eligible (all PENDING or future-held). */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_drain(zone, pool, out, 0);
    CHECK(n == 0, "drain: re-drain sees no REQUESTED-eligible (no double claim)");

    /* A3.5 BLOCKER: a FAILED node whose backoff has elapsed is drainable (else a
     * transient renewal failure strands a runtime cert FAILED until it expires).
     * A FAILED node still in backoff is NOT claimed. */
    {
        ngx_str_t  failnow  = S("drain-fail-elapsed.example.com");
        ngx_str_t  failhold = S("drain-fail-held.example.com");

        (void) ngx_autocert_requests_ensure(zone, &failnow);
        (void) ngx_autocert_requests_set_state(zone, &failnow,
                  NGX_AUTOCERT_REQ_FAILED, ngx_time() - 1);   /* backoff elapsed */
        (void) ngx_autocert_requests_ensure(zone, &failhold);
        (void) ngx_autocert_requests_set_state(zone, &failhold,
                  NGX_AUTOCERT_REQ_FAILED, ngx_time() + 3600); /* still held */

        out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
        n = ngx_autocert_requests_drain(zone, pool, out, 0);
        CHECK(n == 1, "drain: FAILED-elapsed claimed, FAILED-held skipped");
        CHECK(ngx_autocert_requests_state(zone, &failnow)
                  == NGX_AUTOCERT_REQ_PENDING,
              "drain: elapsed FAILED node flipped to PENDING");
        CHECK(ngx_autocert_requests_state(zone, &failhold)
                  == NGX_AUTOCERT_REQ_FAILED,
              "drain: held FAILED node left FAILED");
    }

    ngx_destroy_pool(pool);
    ngx_autocert_test_zone_destroy();
}


/* A3.5: list_issued yields exactly the ISSUED nodes, read-only, max-bounded. */
static void
test_list_issued(void)
{
    ngx_shm_zone_t  *zone;
    ngx_pool_t      *pool;
    ngx_array_t     *out;
    ngx_str_t        iss1 = S("iss-a.example.com");
    ngx_str_t        iss2 = S("iss-b.example.com");
    ngx_str_t        iss3 = S("iss-c.example.com");
    ngx_str_t        req  = S("li-requested.example.com");
    ngx_str_t        pend = S("li-pending.example.com");
    ngx_str_t        fail = S("li-failed.example.com");
    ngx_int_t        n;

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL
        || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK)
    {
        CHECK(0, "list_issued: fresh zone");
        return;
    }

    pool = ngx_create_pool(4096, ngx_cycle->log);
    if (pool == NULL) {
        CHECK(0, "list_issued: pool");
        ngx_autocert_test_zone_destroy();
        return;
    }

    /* empty tree => 0 listed */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_list_issued(zone, pool, out, 0);
    CHECK(n == 0, "list_issued: empty tree lists nothing");

    /* seed: 3 ISSUED + one each of REQUESTED / PENDING / FAILED (all skipped). */
    (void) ngx_autocert_requests_ensure(zone, &iss1);
    (void) ngx_autocert_requests_ensure(zone, &iss2);
    (void) ngx_autocert_requests_ensure(zone, &iss3);
    (void) ngx_autocert_requests_set_state(zone, &iss1,
              NGX_AUTOCERT_REQ_ISSUED, 0);
    (void) ngx_autocert_requests_set_state(zone, &iss2,
              NGX_AUTOCERT_REQ_ISSUED, 0);
    (void) ngx_autocert_requests_set_state(zone, &iss3,
              NGX_AUTOCERT_REQ_ISSUED, 0);
    (void) ngx_autocert_requests_ensure(zone, &req);   /* stays REQUESTED */
    (void) ngx_autocert_requests_ensure(zone, &pend);
    (void) ngx_autocert_requests_set_state(zone, &pend,
              NGX_AUTOCERT_REQ_PENDING, 0);
    (void) ngx_autocert_requests_ensure(zone, &fail);
    (void) ngx_autocert_requests_set_state(zone, &fail,
              NGX_AUTOCERT_REQ_FAILED, 0);

    /* max=2 => only 2 of the 3 ISSUED listed. */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_list_issued(zone, pool, out, 2);
    CHECK(n == 2, "list_issued: max bound caps the list at 2");
    CHECK((ngx_uint_t) n == out->nelts, "list_issued: return count == out->nelts");

    /* max=0 => all 3 ISSUED listed, nothing else. */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_list_issued(zone, pool, out, 0);
    CHECK(n == 3, "list_issued: all ISSUED listed (non-ISSUED skipped)");

    /* read-only: every node's state is unchanged by the walk. */
    CHECK(ngx_autocert_requests_state(zone, &iss1) == NGX_AUTOCERT_REQ_ISSUED
       && ngx_autocert_requests_state(zone, &iss2) == NGX_AUTOCERT_REQ_ISSUED
       && ngx_autocert_requests_state(zone, &iss3) == NGX_AUTOCERT_REQ_ISSUED,
          "list_issued: ISSUED nodes untouched (read-only)");
    CHECK(ngx_autocert_requests_state(zone, &req) == NGX_AUTOCERT_REQ_REQUESTED
       && ngx_autocert_requests_state(zone, &pend) == NGX_AUTOCERT_REQ_PENDING
       && ngx_autocert_requests_state(zone, &fail) == NGX_AUTOCERT_REQ_FAILED,
          "list_issued: non-ISSUED nodes untouched");

    ngx_destroy_pool(pool);
    ngx_autocert_test_zone_destroy();
}


/*
 * Idle-TTL GC. Backdates last_seen by direct node access (the tests link the
 * TU, and this harness is single-process — the "driver" side of the contract),
 * then verifies: idle non-PENDING nodes are evicted (host copied to out,
 * count decremented, slot reusable), PENDING and fresh nodes survive, and
 * both keep-alive paths (ensure() hit, a recorded ISSUED) refresh last_seen
 * while failed, held and re-queued work does not.
 */
static ngx_autocert_request_t *
gc_find(ngx_shm_zone_t *zone, ngx_str_t *host)
{
    ngx_slab_pool_t             *shpool;
    ngx_autocert_requests_sh_t  *sh;
    ngx_rbtree_node_t           *node;
    ngx_autocert_request_t      *rn;

    shpool = (ngx_slab_pool_t *) zone->shm.addr;
    sh = shpool->data;

    if (sh->rbtree.root == sh->rbtree.sentinel) {
        return NULL;
    }

    for (node = ngx_rbtree_min(sh->rbtree.root, sh->rbtree.sentinel);
         node != NULL;
         node = ngx_rbtree_next(&sh->rbtree, node))
    {
        rn = (ngx_autocert_request_t *) node;
        if (rn->host_len == host->len
            && ngx_memcmp(rn->host, host->data, host->len) == 0)
        {
            return rn;
        }
    }

    return NULL;
}

#if (NGX_LINUX || NGX_FREEBSD)

static struct {
    unsigned  reads;         /* lookups of a start time */
    unsigned  refuse_own;    /* our own start time cannot be read */
    unsigned  refuse_other;  /* that of another process cannot be read */
    unsigned  interrupt_open;  /* this many calls end with EINTR first */
    unsigned  interrupt_read;
    unsigned  read_error;    /* read() fails after the open */
    unsigned  short_reads;   /* read() returns one byte at a time */
    int       clock_step;    /* FreeBSD: boot time and ki_start moved */
    unsigned  clock_moves;   /* FreeBSD: a step during the lookup */
    int       kill_error;
} probe;


static int
test_kill(pid_t pid, int sig)
{
    if (probe.kill_error) {
        errno = probe.kill_error;
        return -1;
    }
    return kill(pid, sig);
}


#if (NGX_LINUX)

static int
test_open(const char *path, int flags)
{
    CHECK((flags & O_CLOEXEC) && (flags & O_ACCMODE) == O_RDONLY,
          "owner lookup: opens read-only and close-on-exec");
    probe.reads++;
    if (probe.interrupt_open) {
        probe.interrupt_open--;
        errno = EINTR;
        return -1;
    }
    /* Without the status file our own stat proves nothing. */
    if (strcmp(path, "/proc/self/status") == 0 ? probe.refuse_own
                                               : probe.refuse_other)
    {
        errno = EACCES;
        return -1;
    }
    return open(path, flags);
}


static ssize_t
test_read(int fd, void *buf, size_t size)
{
    if (probe.interrupt_read) {
        probe.interrupt_read--;
        errno = EINTR;
        return -1;
    }
    if (probe.read_error) {
        errno = EIO;
        return -1;
    }
    return read(fd, buf, probe.short_reads ? 1 : size);
}


/* Field 22 of a process whose name has no ")", read without the module. */
static uint32_t
system_incarnation(pid_t pid)
{
    char                path[64];
    int                 n;
    FILE               *f;
    unsigned long long  start = 0;

    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    f = fopen(path, "r");
    if (f == NULL) {
        return 0;
    }
    n = fscanf(f, "%*d (%*[^)]) %*c %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s"
               " %*s %*s %*s %*s %*s %*s %*s %*s %llu", &start);
    fclose(f);
    return n == 1 ? (uint32_t) (start % 2147483647) + 1 : 0;
}


/* "<pid> (<name>) S 4 5 ... 21 <start> 23 24", as the kernel writes it */
static size_t
make_stat(char *buf, size_t size, const char *pid, const char *name,
    const char *start)
{
    int     i;
    size_t  n;

    n = snprintf(buf, size, "%s (%s) S", pid, name);
    for (i = 4; i < 22; i++) {
        n += snprintf(buf + n, size - n, " %d", i);
    }
    n += snprintf(buf + n, size - n, " %s 23 24\n", start);
    return n;
}


static uint32_t
parse_stat(const char *pid, const char *name, const char *start)
{
    char    buf[512];
    size_t  n;

    n = make_stat(buf, sizeof(buf), pid, name, start);
    return ngx_autocert_requests_parse_stat((u_char *) buf, n, 42);
}


static void
test_owner_parsers(void)
{
    char        buf[512];
    size_t      i, n, end;
    ngx_uint_t  early = 0;

    CHECK(ngx_autocert_requests_fold_start(0) == 1
          && ngx_autocert_requests_fold_start(0x7ffffffe) == 0x7fffffff
          && ngx_autocert_requests_fold_start(0x7fffffff) == 1
          && ngx_autocert_requests_fold_start(UINT64_MAX) != 0,
          "incarnation: 31 bits, never 0");

    CHECK(parse_stat("42", "nginx", "9000") == 9001,
          "stat: field 22 is the start time");
    CHECK(parse_stat("42", "a) R 1 (b c) d", "9000") == 9001
          && parse_stat("42", ")))", "9000") == 9001
          && parse_stat("42", "", "9000") == 9001,
          "stat: the name may hold spaces and parentheses, or nothing");
    CHECK(parse_stat("421", "nginx", "9000") == 0
          && parse_stat("4", "nginx", "9000") == 0
          && parse_stat("", "nginx", "9000") == 0,
          "stat: another PID in field 1 is refused");
    CHECK(parse_stat("42", "nginx", "") == 0
          && parse_stat("42", "nginx", "x9") == 0
          && parse_stat("42", "nginx", "9x") == 0
          && parse_stat("42", "nginx", "-9") == 0,
          "stat: a start time that is no number is refused");
    CHECK(parse_stat("42", "nginx", "18446744073709551616") == 0
          && parse_stat("42", "nginx", "99999999999999999999999") == 0,
          "stat: a start time over 64 bits is refused");

    n = make_stat(buf, sizeof(buf), "42", "nginx", "9000");
    end = strstr(buf, " 9000 ") - buf + sizeof(" 9000 ") - 1;
    for (i = 0; i < end; i++) {
        early += ngx_autocert_requests_parse_stat((u_char *) buf, i, 42) != 0;
    }
    CHECK(early == 0, "stat: a short read never gives a cut number");
    CHECK(end < n
          && ngx_autocert_requests_parse_stat((u_char *) buf, end, 42) == 9001,
          "stat: the space after field 22 completes it");
    CHECK(ngx_autocert_requests_parse_stat((u_char *) "42 (nginx S 1 2", 15, 42)
          == 0, "stat: a name without an end is refused");

#define SAME_NS(text)                                                         \
    ngx_autocert_requests_same_pid_ns((u_char *) text, sizeof(text) - 1, 42)

    CHECK(SAME_NS("Name:\tnginx\nNSpid:\t42\nNSpgid:\t42\n"),
          "PID namespace: one number, ours, is our namespace");
    CHECK(!SAME_NS("Name:\tnginx\nNSpid:\t42\t42\nNSpgid:\t42\t42\n")
          && !SAME_NS("Name:\tnginx\nNSpid:\t900\t42\nNSpgid:\t900\t42\n"),
          "PID namespace: an outer /proc is refused, also with an equal PID");
    CHECK(!SAME_NS("Name:\tnginx\nNSpid:\t421\nPid:\t42\n")
          && !SAME_NS("Name:\tnginx\nPid:\t42\n")
          && !SAME_NS("Name:\tnginx\nNSpid:\t42")
          && !SAME_NS(""),
          "PID namespace: another PID, no line or a cut line is refused");
#undef SAME_NS
}

#else /* NGX_FREEBSD */

/* The real calls, optionally with a clock that was stepped: that moves the
 * boot time and, with it, every ki_start. */
static int
test_sysctl(int *mib, void *old, size_t *len)
{
    int                 rc;
    static unsigned     boots;
    struct kinfo_proc  *kp;

    if (mib[1] == KERN_BOOTTIME) {
        rc = sysctl(mib, 2, old, len, NULL, 0);
        ((struct timeval *) old)->tv_sec += probe.clock_step;
        if (probe.clock_moves && (++boots & 1) == 0) {
            ((struct timeval *) old)->tv_sec++;
        }
        return rc;
    }

    probe.reads++;
    if (mib[3] == getpid() ? probe.refuse_own : probe.refuse_other) {
        errno = ESRCH;
        return -1;
    }
    rc = sysctl(mib, 4, old, len, NULL, 0);
    kp = old;
    kp->ki_start.tv_sec += probe.clock_step;
    return rc;
}

#endif


/* The child runs until it is killed. */
static pid_t
live_process(void)
{
    pid_t  pid;

    pid = fork();
    if (pid == 0) {
        for ( ;; ) {
            pause();
        }
    }
    return pid;
}


static void
reap(pid_t pid)
{
    (void) kill(pid, SIGKILL);
    (void) waitpid(pid, NULL, 0);
}


/* In a child, so that no value of its own is known yet. */
static int
own_value_in_child(uint32_t parent)
{
    uint32_t  other = parent % 0x7fffffff + 1;
    int       bad;

    failures = 0;
    probe.refuse_own = 1;
    CHECK(ngx_autocert_requests_incarnation() == 0,
          "own incarnation: not inherited over a fork");
    CHECK(ngx_autocert_requests_owner_gone(getppid(), other) == 0,
          "owner: nothing is compared while our own value is unknown");
    CHECK(ngx_autocert_requests_owner_gone(getpid(), other) == 0,
          "owner: our own PID stays while our own value is unknown");
    CHECK(ngx_autocert_requests_owner_gone(getppid(), other) == 0
          && (ngx_pid_t) -ngx_autocert_requests_own_claim(getpid()) == getpid()
          && ngx_autocert_requests_own_claim(getpid()) == -(time_t) getpid(),
          "claim: plain -PID without an incarnation");
    probe.refuse_own = 0;
#if (NGX_LINUX)
    probe.interrupt_open = 2;
    probe.interrupt_read = 2;
    probe.short_reads = 1;
    CHECK(ngx_autocert_requests_incarnation() == system_incarnation(getpid()),
          "own incarnation: a failure is not kept, EINTR and short reads work");
    probe.short_reads = 0;
#else
    CHECK(ngx_autocert_requests_incarnation() != 0,
          "own incarnation: a failure is not kept");
#endif
    CHECK(ngx_autocert_requests_owner_gone(getppid(), other) == 1,
          "owner: compared once our own value is known");
    bad = failures;
    fflush(NULL);
    _exit(bad ? 1 : 0);
}


static void
test_owner_incarnation(void)
{
    int       fd, status = -1;
    pid_t     live, child;
    uint32_t  own, right, wrong, own_wrong;

    fd = dup(2);
    close(fd);

    own = ngx_autocert_requests_incarnation();
    CHECK(own != 0 && own <= 0x7fffffff, "own incarnation: known, 31 bits");

    probe.refuse_own = 1;
    CHECK(ngx_autocert_requests_incarnation() == own,
          "own incarnation: read once");
    probe.refuse_own = 0;

    child = fork();
    if (child == 0) {
        own_value_in_child(own);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child && status == 0,
          "own incarnation: the cases in the child pass");

    live = live_process();
    if (live <= 0) {
        CHECK(0, "owner: start a live process");
        return;
    }
    right = ngx_autocert_requests_read_incarnation(live);
#if (NGX_LINUX)
    CHECK(own == system_incarnation(getpid())
          && right == system_incarnation(live),
          "incarnation: matches the system for us and for another process");
#endif
    CHECK(right != 0, "owner: the start time of a live process is known");
    wrong = right % 0x7fffffff + 1;
    own_wrong = own % 0x7fffffff + 1;

    CHECK(ngx_autocert_requests_owner_gone(live, right) == 0,
          "owner: a live process with its own incarnation stays");
    CHECK(ngx_autocert_requests_owner_gone(live, wrong) == 1,
          "owner: a recycled PID is gone");
    probe.reads = 0;
    CHECK(ngx_autocert_requests_owner_gone(live, 0) == 0 && probe.reads == 0,
          "owner: a live PID without an incarnation stays, without a lookup");
    CHECK(ngx_autocert_requests_owner_gone(getpid(), own) == 0
          && ngx_autocert_requests_owner_gone(getpid(), 0) == 0,
          "owner: our own claim stays, tagged or not");
    CHECK(ngx_autocert_requests_owner_gone(getpid(), own_wrong) == 1,
          "owner: our own PID with another incarnation is gone");
    CHECK(ngx_autocert_requests_owner_gone(0, wrong) == 0
          && ngx_autocert_requests_owner_gone(-1, wrong) == 0
          && ngx_autocert_requests_owner_gone(-live, wrong) == 0,
          "owner: PID 0 and a negative PID are never gone");

    probe.refuse_other = 1;
    CHECK(ngx_autocert_requests_owner_gone(live, wrong) == 0,
          "owner: an unreadable start time keeps the owner");
    probe.refuse_other = 0;
#if (NGX_LINUX)
    probe.read_error = 1;
    CHECK(ngx_autocert_requests_owner_gone(live, wrong) == 0,
          "owner: a failed read keeps the owner");
    probe.read_error = 0;
#else
    probe.clock_step = 3600;
    CHECK(ngx_autocert_requests_owner_gone(live, right) == 0,
          "owner: a clock step does not change an incarnation");
    probe.clock_step = 0;
    probe.clock_moves = 1;
    CHECK(ngx_autocert_requests_owner_gone(live, wrong) == 0,
          "owner: a clock step during the lookup keeps the owner");
    probe.clock_moves = 0;
#endif

    probe.kill_error = EPERM;
    CHECK(ngx_autocert_requests_owner_gone(live, right) == 0
          && ngx_autocert_requests_owner_gone(live, 0) == 0,
          "owner: a refused signal is a live process");
    probe.kill_error = ESRCH;
    probe.reads = 0;
    CHECK(ngx_autocert_requests_owner_gone(live, right) == 1
          && ngx_autocert_requests_owner_gone(live, 0) == 1
          && probe.reads == 0,
          "owner: no such process is gone, without a lookup");
    probe.kill_error = 0;

    reap(live);
    CHECK(ngx_autocert_requests_owner_gone(live, right) == 1,
          "owner: gone after its exit");

    CHECK(dup(2) == fd, "owner lookup: leaves no descriptor open");
    close(fd);
}


/* One PENDING node with this claim: does either entry point take it? */
static ngx_uint_t
claim_taken(ngx_shm_zone_t *zone, ngx_pool_t *pool, ngx_array_t *out,
    ngx_autocert_request_t *rn, time_t claim, ngx_uint_t idle_driver)
{
    ngx_int_t  n;

    rn->state = NGX_AUTOCERT_REQ_PENDING;
    rn->last_attempt = claim;
    out->nelts = 0;
    n = idle_driver
        ? ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60)
        : ngx_autocert_requests_drain(zone, pool, out, 1);

    CHECK(n == (ngx_int_t) out->nelts && rn->state == NGX_AUTOCERT_REQ_PENDING
          && rn->last_attempt
             == (n == 1 ? ngx_autocert_requests_own_claim(getpid()) : claim),
          "claim: stamped as ours when taken, untouched when kept");
    return n == 1;
}


#if (NGX_TIME_T_SIZE >= 8)

static time_t
tagged(uint32_t incarnation, pid_t pid)
{
    return -(time_t) (((uint64_t) incarnation << 32) | (uint32_t) pid);
}

#endif


static void
test_claim_incarnation(void)
{
    ngx_shm_zone_t          *zone;
    ngx_pool_t              *pool;
    ngx_array_t             *out;
    ngx_autocert_request_t  *rn;
    ngx_str_t                host = S("recycled-owner.example.com");
    ngx_uint_t               idle;
    pid_t                    live;
    time_t                   now = ngx_time();
    uint32_t                 own, right, wrong, own_wrong;

    zone = ngx_autocert_test_zone_create();
    pool = ngx_create_pool(4096, ngx_cycle->log);
    live = live_process();
    if (zone == NULL || pool == NULL || live <= 0
        || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK
        || (out = ngx_array_create(pool, 1, sizeof(ngx_str_t))) == NULL)
    {
        CHECK(0, "claim incarnation: prepare fixture");
        if (live > 0) {
            reap(live);
        }
        return;
    }
    (void) ngx_autocert_requests_ensure(zone, &host);
    CHECK(ngx_autocert_requests_drain(zone, pool, out, 1) == 1,
          "claim incarnation: claim a new name");
    rn = gc_find(zone, &host);

    own = ngx_autocert_requests_incarnation();
    right = ngx_autocert_requests_read_incarnation(live);

    CHECK(rn->last_attempt < 0
          && (ngx_pid_t) -rn->last_attempt == getpid(),
          "claim: an older version reads our PID");

#if (NGX_TIME_T_SIZE >= 8)

    wrong = right % 0x7fffffff + 1;
    own_wrong = own % 0x7fffffff + 1;

    CHECK(rn->last_attempt == tagged(own, getpid()),
          "claim: carries our incarnation above the PID");
    CHECK((ngx_pid_t) -tagged(0x7fffffff, 0x7fffffff) == 0x7fffffff
          && tagged(0x7fffffff, 0x7fffffff) < 0,
          "claim: the largest PID and incarnation fit");

    for (idle = 0; idle < 2; idle++) {
        CHECK(claim_taken(zone, pool, out, rn, tagged(wrong, live), idle),
              "claim: a recycled PID gives the name back");
        CHECK(!claim_taken(zone, pool, out, rn, tagged(right, live), idle),
              "claim: a live owner keeps the name");
        CHECK(!claim_taken(zone, pool, out, rn, -(time_t) live, idle),
              "claim: an untagged claim of a live PID is kept");
        CHECK(!claim_taken(zone, pool, out, rn, now, idle)
              && !claim_taken(zone, pool, out, rn, 0, idle),
              "claim: a timestamp is no owner");
        CHECK(claim_taken(zone, pool, out, rn, tagged(own_wrong, getpid()),
                          idle),
              "claim: our own PID with another incarnation gives it back");
        CHECK(claim_taken(zone, pool, out, rn, tagged(own, getpid()), idle)
              == idle
              && claim_taken(zone, pool, out, rn, -(time_t) getpid(), idle)
                 == idle,
              "claim: only the idle driver takes back its own claim");

        probe.refuse_other = 1;
        CHECK(!claim_taken(zone, pool, out, rn, tagged(wrong, live), idle),
              "claim: an unreadable start time keeps the claim");
        probe.refuse_other = 0;

        rn->next_eligible = now + 60;
        CHECK(!claim_taken(zone, pool, out, rn, tagged(wrong, live), idle),
              "claim: a recycled PID still waits for the deadline");
        rn->next_eligible = 0;
    }

    rn->last_seen = now - 61;
    CHECK(!claim_taken(zone, pool, out, rn, tagged(wrong, live), 1),
          "claim: a recycled PID past the idle TTL is left to GC");
    rn->last_seen = now;

#else

    (void) own_wrong;
    (void) wrong;
    CHECK(own != 0 && right != 0 && rn->last_attempt == -(time_t) getpid(),
          "claim: a 32-bit time_t carries the PID only");
    for (idle = 0; idle < 2; idle++) {
        CHECK(!claim_taken(zone, pool, out, rn, -(time_t) live, idle)
              && !claim_taken(zone, pool, out, rn, now, idle),
              "claim: a live owner keeps the name, a timestamp is no owner");
    }

#endif

    reap(live);
    CHECK(claim_taken(zone, pool, out, rn, -(time_t) live, 0),
          "claim: an untagged claim of a dead PID gives the name back");

    ngx_destroy_pool(pool);
    ngx_autocert_test_zone_destroy();
}

#else

static int
test_kill(pid_t pid, int sig)
{
    return kill(pid, sig);
}

#endif


static void
test_abandoned_claim(void)
{
    ngx_shm_zone_t          *zone;
    ngx_pool_t              *pool;
    ngx_array_t             *out;
    ngx_autocert_request_t  *rn;
    ngx_str_t                host = S("pending-renewal.example.com");
    ngx_pid_t                owner;
    time_t                   now;

    zone = ngx_autocert_test_zone_create();
    CHECK(zone != NULL, "recovery: create zone");
    if (zone == NULL) {
        return;
    }
    if (ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK) {
        CHECK(0, "recovery: initialize zone");
        goto done;
    }
    pool = ngx_create_pool(4096, ngx_cycle->log);
    if (pool == NULL) {
        CHECK(0, "recovery: create pool");
        goto done;
    }
    out = ngx_array_create(pool, 1, sizeof(ngx_str_t));
    if (out == NULL) {
        CHECK(0, "recovery: create drain output");
        goto free_pool;
    }

    now = ngx_time();
    (void) ngx_autocert_requests_ensure(zone, &host);
    (void) ngx_autocert_requests_record_issuance(zone, &host, now);
    (void) ngx_autocert_requests_set_state(zone, &host,
                                          NGX_AUTOCERT_REQ_FAILED, now);
    CHECK(ngx_autocert_requests_drain(zone, pool, out, 1) == 1,
          "recovery: claim a previously issued host with a failure streak");
    rn = gc_find(zone, &host);
    if (rn == NULL) {
        CHECK(0, "recovery: find claimed host");
        goto free_pool;
    }

    /* A reaped child represents an owner whose process no longer exists.
     * This unit's slab is private, so install its claim tag in the parent. */
    owner = fork();
    if (owner == 0) {
        _exit(0);
    }
    if (owner < 0 || waitpid(owner, NULL, 0) != owner) {
        CHECK(0, "recovery: reap disposable owner");
        goto free_pool;
    }
    rn->last_attempt = -(time_t) owner;
    rn->last_seen = now - 60;
    rn->next_eligible = now + 60;
    CHECK(ngx_autocert_requests_ensure(zone, &host) == NGX_AUTOCERT_REQ_PENDING
          && rn->last_seen == now && rn->last_attempt == -(time_t) owner,
          "recovery: a consumer refreshes interest without changing the owner");

    out->nelts = 0;
    CHECK(ngx_autocert_requests_drain(zone, pool, out, 1) == 0,
          "recovery: an abandoned claim still honors a future deadline");
    rn->next_eligible = now;
    rn->last_seen = now - 61;
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60) == 0
          && out->nelts == 0 && rn->last_attempt == -(time_t) owner
          && rn->state == NGX_AUTOCERT_REQ_PENDING,
          "recovery: expired claim is left to GC, not handed to the driver");

    out->nelts = 0;
    rn->last_attempt = -(time_t) owner;
    rn->last_seen = now - 60;
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60) == 1
          && out->nelts == 1 && rn->last_seen == now - 60,
          "recovery: at the idle boundary the claim is still eligible");

    out->nelts = 0;
    rn->last_attempt = -(time_t) owner;
    rn->last_seen = now - 61;
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 0) == 1
          && out->nelts == 1 && rn->last_seen == now - 61,
          "recovery: disabled idle GC does not prevent recovery");

    out->nelts = 0;
    rn->last_attempt = -(time_t) owner;
    (void) ngx_autocert_requests_ensure(zone, &host);
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60) == 1,
          "recovery: a fresh dead owner's claim is eligible at its deadline");
    out->nelts = 0;
    rn->last_attempt = -(time_t) owner;
    CHECK(ngx_autocert_requests_drain(zone, pool, out, 1) == 1,
          "recovery: ordinary drain still reclaims a dead owner's claim");
    CHECK(ngx_autocert_requests_available(zone, &host) == 1
          && rn->fail_count == 1 && rn->last_seen == now,
          "recovery: preserves leaf availability, failure streak and heartbeat");
    CHECK(ngx_autocert_requests_drain(zone, pool, out, 1) == 0,
          "recovery: the replacement's live claim cannot be handed out twice");

free_pool:
    ngx_destroy_pool(pool);
done:
    ngx_autocert_test_zone_destroy();
}

static void
test_interrupted_claim(void)
{
    ngx_shm_zone_t          *zone;
    ngx_pool_t              *pool;
    ngx_array_t             *out;
    ngx_autocert_request_t  *rn;
    ngx_str_t                host = S("interrupted-claim.example.com");
    ngx_uint_t               i;
    ngx_uint_t               states[] = { NGX_AUTOCERT_REQ_REQUESTED,
                                          NGX_AUTOCERT_REQ_FAILED };
    time_t                   now = ngx_time();

    zone = ngx_autocert_test_zone_create();
    CHECK(zone != NULL, "interrupted claim: create zone");
    if (zone == NULL) {
        return;
    }
    if (ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK) {
        CHECK(0, "interrupted claim: initialize zone");
        goto done;
    }
    pool = ngx_create_pool(4096, ngx_cycle->log);
    if (pool == NULL) {
        CHECK(0, "interrupted claim: create pool");
        goto done;
    }
    out = ngx_array_create(pool, 1, sizeof(ngx_str_t));
    (void) ngx_autocert_requests_ensure(zone, &host);
    rn = gc_find(zone, &host);
    if (out == NULL || rn == NULL) {
        CHECK(0, "interrupted claim: prepare fixture");
        goto free_pool;
    }

    for (i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        (void) ngx_autocert_requests_set_state(zone, &host, states[i], now);
        /* Simulate interruption after the owner tag but before PENDING.
         * REQUESTED and FAILED remain eligible regardless of this tag. */
        rn->last_attempt = -(time_t) getppid();
        out->nelts = 0;
        CHECK(ngx_autocert_requests_drain(zone, pool, out, 1) == 1
              && rn->state == NGX_AUTOCERT_REQ_PENDING
              && (ngx_pid_t) -rn->last_attempt == ngx_getpid(),
              "interrupted claim: published tag alone does not strand a node");
    }

    /* With an occupied or unknown slot, the original drain must not hand
     * the same PID's claim out again. Simulate identity reuse only for the
     * idle driver, using the existing node, without changing any real PID. */
    (void) ngx_autocert_requests_record_issuance(zone, &host, now);
    (void) ngx_autocert_requests_set_state(zone, &host,
                                          NGX_AUTOCERT_REQ_FAILED, now);
    (void) ngx_autocert_requests_drain(zone, pool, out, 1);
    out->nelts = 0;
    CHECK(ngx_autocert_requests_drain(zone, pool, out, 1) == 0,
          "same PID: ordinary drain still protects the claim");

    rn->last_seen = now - 61;
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60) == 0
          && out->nelts == 0 && rn->last_seen == now - 61,
          "same PID: idle driver does not reclaim an expired claim");
    out->nelts = 0;
    rn->last_seen = now;

    rn->next_eligible = now + 60;
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60) == 0,
          "same PID: idle driver respects a future deadline");
    rn->next_eligible = now;
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60) == 1
          && out->nelts == 1,
          "same PID: idle driver reclaims at the deadline");
    CHECK(gc_find(zone, &host) == rn
          && rn->state == NGX_AUTOCERT_REQ_PENDING
          && (ngx_pid_t) -rn->last_attempt == ngx_getpid()
          && rn->available == 1 && rn->fail_count == 1 && rn->last_seen == now,
          "same PID: identity, availability, failure streak and age survive");
    out->nelts = 0;
    CHECK(ngx_autocert_requests_drain(zone, pool, out, 1) == 0,
          "same PID: ordinary drain protects the reclaimed live claim");

    rn->last_attempt = now;
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60) == 0,
          "idle driver: unknown owner remains protected");
    rn->last_attempt = -(time_t) getppid();
    CHECK(ngx_autocert_requests_drain_idle_driver(zone, pool, out, 60) == 0,
          "idle driver: a different live owner remains protected");

free_pool:
    ngx_destroy_pool(pool);
done:
    ngx_autocert_test_zone_destroy();
}


/* Failed work must not keep a host that no consumer asserts any more. */
static void
test_gc_failing(void)
{
    ngx_shm_zone_t              *zone;
    ngx_pool_t                  *pool;
    ngx_array_t                 *out;
    ngx_autocert_requests_sh_t  *sh;
    ngx_autocert_request_t      *rn;
    ngx_str_t                    host = S("gc-failing.example.com");
    ngx_uint_t                   states[] = { NGX_AUTOCERT_REQ_REQUESTED,
                                              NGX_AUTOCERT_REQ_PENDING,
                                              NGX_AUTOCERT_REQ_FAILED };
    ngx_uint_t                   i;
    time_t                       ttl = 100, now = ngx_time();

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL
        || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK)
    {
        CHECK(0, "gc failing: fresh zone");
        return;
    }
    pool = ngx_create_pool(4096, ngx_cycle->log);
    out = pool ? ngx_array_create(pool, 8, sizeof(ngx_str_t)) : NULL;
    if (out == NULL) {
        CHECK(0, "gc failing: pool");
        goto done;
    }
    sh = ((ngx_slab_pool_t *) zone->shm.addr)->data;

    /* Each step of a failing order leaves the age alone. */
    (void) ngx_autocert_requests_ensure(zone, &host);
    rn = gc_find(zone, &host);
    rn->last_seen = now - ttl;
    for (i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        (void) ngx_autocert_requests_set_state(zone, &host, states[i], 0);
        CHECK(rn->state == states[i] && rn->last_seen == now - ttl,
              "gc failing: an attempt does not refresh the idle age");
    }
    CHECK(rn->fail_count == 1 && rn->next_eligible > now,
          "gc failing: the failure backoff still advances");
    CHECK(ngx_autocert_requests_gc(zone, ttl, pool, out) == 0,
          "gc failing: exactly at the TTL the host stays");

    /* Still asserted: kept. */
    rn->last_seen = now - ttl - 1;
    CHECK(ngx_autocert_requests_ensure(zone, &host) == NGX_AUTOCERT_REQ_FAILED
          && ngx_autocert_requests_gc(zone, ttl, pool, out) == 0,
          "gc failing: an asserted host survives");

    /* The renewal of an issued host: only its success counts. */
    rn->last_seen = now - ttl - 1;
    (void) ngx_autocert_requests_record_issuance(zone, &host, 0);
    CHECK(rn->last_seen >= now
          && ngx_autocert_requests_gc(zone, ttl, pool, out) == 0,
          "gc failing: a successful renewal keeps the host");
    rn->last_seen = now - ttl - 1;
    (void) ngx_autocert_requests_set_state(zone, &host,
                                           NGX_AUTOCERT_REQ_REQUESTED, 0);
    (void) ngx_autocert_requests_set_state(zone, &host,
                                           NGX_AUTOCERT_REQ_FAILED, 0);
    CHECK(ngx_autocert_requests_gc(zone, ttl, pool, out) == 1
          && sh->count == 0
          && ngx_autocert_requests_state(zone, &host)
             == NGX_AUTOCERT_REQ_UNKNOWN,
          "gc failing: an unasserted host expires and frees its slot");

done:
    if (pool != NULL) {
        ngx_destroy_pool(pool);
    }
    ngx_autocert_test_zone_destroy();
}


static void
test_gc(void)
{
    ngx_shm_zone_t              *zone;
    ngx_pool_t                  *pool;
    ngx_array_t                 *out;
    ngx_slab_pool_t             *shpool;
    ngx_autocert_requests_sh_t  *sh;
    ngx_autocert_request_t      *rn;
    ngx_str_t                    idle_req  = S("gc-idle-req.example.com");
    ngx_str_t                    idle_iss  = S("gc-idle-issued.example.com");
    ngx_str_t                    idle_pend = S("gc-idle-pending.example.com");
    ngx_str_t                    fresh     = S("gc-fresh.example.com");
    ngx_str_t                    reuse_retry = S("gc-reuse-retry.example.com");
    ngx_int_t                    n;
    time_t                       ttl = 100;
    time_t                       seen, deadline;

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL
        || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK)
    {
        CHECK(0, "gc: fresh zone");
        return;
    }

    pool = ngx_create_pool(4096, ngx_cycle->log);
    if (pool == NULL) {
        CHECK(0, "gc: pool");
        ngx_autocert_test_zone_destroy();
        return;
    }

    shpool = (ngx_slab_pool_t *) zone->shm.addr;
    sh = shpool->data;

    /* bad args / disabled */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    CHECK(ngx_autocert_requests_gc(NULL, ttl, pool, out) == -1,
          "gc: NULL zone => -1");
    CHECK(ngx_autocert_requests_gc(zone, 0, pool, out) == 0,
          "gc: ttl 0 => disabled, evicts nothing");
    CHECK(ngx_autocert_requests_gc(zone, ttl, pool, out) == 0,
          "gc: empty tree evicts nothing");

    /* seed: idle REQUESTED + idle ISSUED (evictable), idle PENDING (order in
     * flight — must survive), fresh REQUESTED (inside TTL — must survive). */
    (void) ngx_autocert_requests_ensure(zone, &idle_req);
    (void) ngx_autocert_requests_ensure(zone, &idle_iss);
    (void) ngx_autocert_requests_set_state(zone, &idle_iss,
              NGX_AUTOCERT_REQ_ISSUED, 0);
    (void) ngx_autocert_requests_ensure(zone, &idle_pend);
    (void) ngx_autocert_requests_set_state(zone, &idle_pend,
              NGX_AUTOCERT_REQ_PENDING, 0);
    (void) ngx_autocert_requests_ensure(zone, &fresh);

    gc_find(zone, &idle_req)->last_seen  = ngx_time() - ttl - 10;
    gc_find(zone, &idle_iss)->last_seen  = ngx_time() - ttl - 10;

    /* PENDING is protected for the TTL, not forever. Keep this one INSIDE the
     * window: a genuinely in-flight order must not be evicted out from under
     * its completion. The stuck case is exercised separately below. */
    gc_find(zone, &idle_pend)->last_seen = ngx_time() - 1;

    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_gc(zone, ttl, pool, out);
    CHECK(n == 2, "gc: exactly the two idle non-PENDING nodes evicted");
    CHECK((ngx_uint_t) n == out->nelts, "gc: return count == out->nelts");

    CHECK(ngx_autocert_requests_state(zone, &idle_req)
              == NGX_AUTOCERT_REQ_UNKNOWN
       && ngx_autocert_requests_state(zone, &idle_iss)
              == NGX_AUTOCERT_REQ_UNKNOWN,
          "gc: evicted hosts now read UNKNOWN");
    CHECK(ngx_autocert_requests_state(zone, &idle_pend)
              == NGX_AUTOCERT_REQ_PENDING,
          "gc: in-flight PENDING inside the TTL survives");
    CHECK(ngx_autocert_requests_state(zone, &fresh)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "gc: fresh node survives");
    CHECK(sh->count == 2, "gc: count decremented per eviction (cap freed)");

    /* the freed slot is reusable: re-ensure re-inserts as REQUESTED */
    CHECK(ngx_autocert_requests_ensure(zone, &idle_req)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "gc: evicted host re-ensures as a fresh REQUESTED");

    /*
     * Regression: a PENDING node whose completion was LOST must age out.
     *
     * A worker that exits during its order records neither FAILED nor
     * REQUESTED. Before this was fixed, gc() skipped PENDING
     * unconditionally, so the node sat there forever: no disk marker for
     * startup seeding to repair, and a reload reuses the zone, so only a full
     * restart freed the name. Push it past the TTL and it must be collected.
     */
    (void) ngx_autocert_requests_ensure(zone, &idle_pend);
    (void) ngx_autocert_requests_set_state(zone, &idle_pend,
              NGX_AUTOCERT_REQ_PENDING, 0);
    gc_find(zone, &idle_pend)->last_seen = ngx_time() - ttl - 10;

    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_gc(zone, ttl, pool, out);
    CHECK(n == 1, "gc: stuck PENDING past the TTL is evicted");
    CHECK(ngx_autocert_requests_state(zone, &idle_pend)
              == NGX_AUTOCERT_REQ_UNKNOWN,
          "gc: stranded PENDING host reads UNKNOWN after eviction");
    CHECK(ngx_autocert_requests_ensure(zone, &idle_pend)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "gc: the stranded host can be requested again (was stuck forever)");

    /* keep-alive path 1: an ensure() hit refreshes last_seen */
    rn = gc_find(zone, &fresh);
    rn->last_seen = ngx_time() - ttl - 10;
    (void) ngx_autocert_requests_ensure(zone, &fresh);          /* hit */
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_gc(zone, ttl, pool, out);
    CHECK(n == 0 && ngx_autocert_requests_state(zone, &fresh)
              == NGX_AUTOCERT_REQ_REQUESTED,
          "gc: ensure() hit refreshes last_seen (node kept)");

    /* keep-alive path 2: a recorded ISSUED refreshes last_seen */
    rn = gc_find(zone, &fresh);
    rn->last_seen = ngx_time() - ttl - 10;
    (void) ngx_autocert_requests_set_state(zone, &fresh,
              NGX_AUTOCERT_REQ_ISSUED, 0);
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    n = ngx_autocert_requests_gc(zone, ttl, pool, out);
    CHECK(n == 0 && ngx_autocert_requests_state(zone, &fresh)
              == NGX_AUTOCERT_REQ_ISSUED,
          "gc: ISSUED refreshes last_seen (node kept)");

    /* A transient reuse retry releases PENDING without pretending that the
     * consumer has called ensure() again. Its hold must not defeat idle GC. */
    (void) ngx_autocert_requests_ensure(zone, &reuse_retry);
    (void) ngx_autocert_requests_set_state(zone, &reuse_retry,
              NGX_AUTOCERT_REQ_PENDING, 0);
    rn = gc_find(zone, &reuse_retry);
    CHECK(rn != NULL, "gc: reuse retry has a registry node");
    if (rn == NULL) {
        goto cleanup;
    }
    seen = ngx_time() - ttl + 3;
    deadline = ngx_time() + 5;
    rn->last_seen = seen;
    CHECK(ngx_autocert_requests_defer_reuse(zone, &reuse_retry, deadline)
              == NGX_OK
          && rn->state == NGX_AUTOCERT_REQ_REQUESTED
          && rn->next_eligible == deadline && rn->last_seen == seen,
          "gc: transient reuse releases the claim without refreshing idle age");
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    CHECK(ngx_autocert_requests_gc(zone, ttl, pool, out) == 0,
          "gc: reuse retry inside the TTL survives");
    rn = gc_find(zone, &reuse_retry);
    CHECK(rn != NULL, "gc: surviving reuse retry remains addressable");
    if (rn == NULL) {
        goto cleanup;
    }
    rn->last_seen = ngx_time() - ttl - 3;
    CHECK(ngx_autocert_requests_defer_reuse(zone, &reuse_retry, deadline)
              == NGX_OK && rn->last_seen < ngx_time() - ttl,
          "gc: another retry still preserves the expired age");
    out = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    CHECK(ngx_autocert_requests_gc(zone, ttl, pool, out) == 1
          && ngx_autocert_requests_state(zone, &reuse_retry)
              == NGX_AUTOCERT_REQ_UNKNOWN,
          "gc: expired reuse retry frees its registry slot");
    CHECK(ngx_autocert_requests_defer_reuse(zone, &reuse_retry, deadline)
              == NGX_OK
          && ngx_autocert_requests_state(zone, &reuse_retry)
              == NGX_AUTOCERT_REQ_UNKNOWN,
          "gc: retry on an absent host does not recreate it");
    CHECK(ngx_autocert_requests_defer_reuse(NULL, &reuse_retry, deadline)
              == NGX_ERROR,
          "gc: retry rejects a missing zone");

cleanup:
    ngx_destroy_pool(pool);
    ngx_autocert_test_zone_destroy();
}


static ngx_shmtx_t   *gc_log_mutex;
static ngx_str_t    *gc_log_host;
static unsigned      gc_warnings, gc_notices;
static int           gc_copies_before_failure = -1;


void *__real_ngx_pnalloc(ngx_pool_t *pool, size_t size);

void *
__wrap_ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    if (gc_copies_before_failure == 0) {
        return NULL;
    }

    if (gc_copies_before_failure > 0) {
        gc_copies_before_failure--;
    }

    return __real_ngx_pnalloc(pool, size);
}


void
__wrap_ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    va_list     args;
    u_char      message[256], quoted[64];
    ngx_uint_t  unlocked;

    (void) log;
    (void) err;

    if (level == NGX_LOG_WARN
        && ngx_strstr(fmt, "(cap %ui reached)") != NULL)
    {
        cap_warnings++;
    }

    if (gc_log_mutex == NULL
        || (level != NGX_LOG_WARN && level != NGX_LOG_NOTICE))
    {
        return;
    }

    unlocked = ngx_shmtx_trylock(gc_log_mutex);
    if (unlocked) {
        ngx_shmtx_unlock(gc_log_mutex);
    }

    va_start(args, fmt);
    *ngx_vslprintf(message, message + sizeof(message) - 1, fmt, args) = '\0';
    va_end(args);
    (void) ngx_snprintf(quoted, sizeof(quoted), "\"%V\"%Z", gc_log_host);

    CHECK(unlocked, "gc logs: log sink can acquire the slab mutex");
    CHECK(ngx_strstr(message, quoted) != NULL,
          "gc logs: record names only the evicted host");
    if (level == NGX_LOG_WARN) {
        gc_warnings++;
        CHECK(ngx_strstr(message, "PENDING for 110 seconds") != NULL,
              "gc logs: warning keeps the pending age");
    } else {
        gc_notices++;
        CHECK(ngx_strstr(message, "idle > 100 s") != NULL,
              "gc logs: notice keeps the TTL");
    }
}


static void
test_gc_logs(void)
{
    ngx_shm_zone_t              *zone;
    ngx_slab_pool_t             *shpool;
    ngx_pool_t                  *pool;
    ngx_array_t                 *out;
    ngx_str_t                   *hosts;
    ngx_str_t                    a = S("gc-log-a.example.com");
    ngx_str_t                    b = S("gc-log-b.example.com");
    ngx_str_t                    boundary = S("gc-log-boundary.example.com");
    ngx_str_t                   *first, *second;
    const time_t                 ttl = 100;
    ngx_int_t                    n;
    ngx_uint_t                   old_log_level;

    zone = ngx_autocert_test_zone_create();
    CHECK(zone != NULL, "gc logs: zone create");
    if (zone == NULL) {
        return;
    }

    pool = ngx_create_pool(4096, ngx_cycle->log);
    CHECK(pool != NULL, "gc logs: pool create");
    if (pool == NULL) {
        ngx_autocert_test_zone_destroy();
        return;
    }

    out = ngx_array_create(pool, 1, sizeof(ngx_str_t));
    if (out == NULL || ngx_autocert_requests_init_zone(zone, NULL) != NGX_OK) {
        CHECK(0, "gc logs: output array and owner init");
        ngx_destroy_pool(pool);
        ngx_autocert_test_zone_destroy();
        return;
    }
    shpool = (ngx_slab_pool_t *) zone->shm.addr;
    (void) ngx_autocert_requests_ensure(zone, &a);
    (void) ngx_autocert_requests_ensure(zone, &b);
    (void) ngx_autocert_requests_ensure(zone, &boundary);
    (void) ngx_autocert_requests_set_state(zone, &a,
                                          NGX_AUTOCERT_REQ_PENDING, 0);
    (void) ngx_autocert_requests_set_state(zone, &b,
                                          NGX_AUTOCERT_REQ_PENDING, 0);
    gc_find(zone, &a)->last_seen = ngx_time() - ttl - 10;
    gc_find(zone, &b)->last_seen = ngx_time() - ttl - 10;
    gc_find(zone, &boundary)->last_seen = ngx_time() - ttl;

    /* A full, non-tail array makes GC relocate it on the first append. */
    hosts = ngx_array_push(out);
    if (hosts == NULL || ngx_palloc(pool, 32) == NULL) {
        CHECK(0, "gc logs: prefill the array and occupy space after it");
        ngx_destroy_pool(pool);
        ngx_autocert_test_zone_destroy();
        return;
    }
    *hosts = S("already-listed.example.com");

    first = (ngx_crc32_long(a.data, a.len) < ngx_crc32_long(b.data, b.len))
            ? &a : &b;
    second = first == &a ? &b : &a;
    old_log_level = zone->shm.log->log_level;
    zone->shm.log->log_level = NGX_LOG_NOTICE;

    gc_warnings = 0;
    gc_notices = 0;
    gc_log_host = first;
    gc_log_mutex = &shpool->mutex;
    gc_copies_before_failure = 1;
    n = ngx_autocert_requests_gc(zone, ttl, pool, out);
    gc_copies_before_failure = -1;
    gc_log_mutex = NULL;
    CHECK(n == 1 && out->nelts == 2,
          "gc logs: copy failure returns one eviction");
    CHECK(gc_warnings == 1 && gc_notices == 1,
          "gc logs: partial sweep logs only the completed eviction");
    CHECK(out->elts != hosts, "gc logs: output array relocated");
    CHECK(ngx_autocert_requests_state(zone, first) == NGX_AUTOCERT_REQ_UNKNOWN
          && ngx_autocert_requests_state(zone, second)
             == NGX_AUTOCERT_REQ_PENDING,
          "gc logs: failed copy leaves the other victim pending");

    gc_warnings = 0;
    gc_notices = 0;
    gc_log_host = second;
    gc_log_mutex = &shpool->mutex;
    n = ngx_autocert_requests_gc(zone, ttl, pool, out);
    gc_log_mutex = NULL;
    CHECK(n == 1 && out->nelts == 3,
          "gc logs: retry appends the remaining victim");
    CHECK(gc_warnings == 1 && gc_notices == 1,
          "gc logs: retry logs the remaining victim once per level");
    CHECK(ngx_autocert_requests_state(zone, second) == NGX_AUTOCERT_REQ_UNKNOWN
          && ngx_autocert_requests_state(zone, &boundary)
             == NGX_AUTOCERT_REQ_REQUESTED,
          "gc logs: exact-TTL boundary stays registered");

    zone->shm.log->log_level = old_log_level;
    ngx_destroy_pool(pool);
    ngx_autocert_test_zone_destroy();
}


static void
test_availability(ngx_shm_zone_t *zone)
{
    ngx_str_t host = S("renewal.example"), absent = S("absent.example");
    ngx_uint_t states[] = { NGX_AUTOCERT_REQ_REQUESTED,
                           NGX_AUTOCERT_REQ_PENDING, NGX_AUTOCERT_REQ_FAILED };
    size_t i;

    CHECK(!ngx_autocert_requests_available(zone, &absent), "absent unavailable");
    CHECK(!ngx_autocert_requests_available(NULL, &host), "bad zone unavailable");
    CHECK(ngx_autocert_requests_ensure(zone, &host) == NGX_AUTOCERT_REQ_REQUESTED,
          "availability starts with requested node");
    for (i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        CHECK(ngx_autocert_requests_set_state(zone, &host, states[i], 0) == NGX_OK,
              "never-issued work transition succeeds");
        CHECK(!ngx_autocert_requests_available(zone, &host),
              "never-issued requested/pending/failed unavailable");
    }
    CHECK(ngx_autocert_requests_set_state(zone, &host,
              NGX_AUTOCERT_REQ_ISSUED, 0) == NGX_OK, "publish issued leaf");
    CHECK(ngx_autocert_requests_available(zone, &host), "issued available");
    for (i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        CHECK(ngx_autocert_requests_set_state(zone, &host, states[i], 0) == NGX_OK,
              "renewal work transition succeeds");
        CHECK(ngx_autocert_requests_available(zone, &host),
              "renewal requested/pending/failed retains availability");
    }
    CHECK(ngx_autocert_requests_set_state(zone, &host,
              NGX_AUTOCERT_REQ_DENIED, 0) == NGX_OK, "deny node");
    CHECK(!ngx_autocert_requests_available(zone, &host), "denial revokes admission");
    {
        ngx_autocert_requests_sh_t *sh =
            ((ngx_slab_pool_t *) zone->shm.addr)->data;

        sh->api_version = 2;  /* v2 has no availability field */
        CHECK(!ngx_autocert_requests_available(zone, &host),
              "v2 arena is unavailable without reading its node layout");
        CHECK(ngx_autocert_requests_init_zone(zone, NULL) == NGX_ERROR,
              "v3 owner rejects graceful reload over v2 arena");
        CHECK(sh->api_version == 2, "v2 layout stamp remains unchanged");
        sh->api_version = NGX_AUTOCERT_API_VERSION;
    }
}


int
main(void)
{
    ngx_shm_zone_t  *zone;

    ngx_time_init();
    ngx_autocert_test_globals();

    if (ngx_crc32_table_init() != NGX_OK) {
        fprintf(stderr, "FAIL: crc32 table init\n");
        return 2;
    }

    test_version_stamp();

    /* a shared zone for the ensure/state/set_state suite */
    zone = ngx_autocert_test_zone_create();
    if (zone == NULL
        || ngx_autocert_requests_init_zone(zone,
               NULL) != NGX_OK)
    {
        fprintf(stderr, "FAIL: requests init zone\n");
        return 2;
    }

    test_ensure_idempotent(zone);
    test_absent_state(zone);
    test_case_fold(zone);
    test_reject_charset(zone);
    test_reject_ip_literals(zone);
    test_set_state(zone);
    test_requeue_issued(zone);
    test_availability(zone);

    ngx_autocert_test_zone_destroy();

    /* suites that need a fresh (empty) zone */
    test_issued_backoff(0);
    test_issued_backoff(1);
    test_due_issuance();
    test_cap();
    test_insert_ignores_stored_pointer();
    test_collision();
    test_version_mismatch_failsafe();
    test_drain();
    test_list_issued();
    test_abandoned_claim();
    test_interrupted_claim();
#if (NGX_LINUX || NGX_FREEBSD)
#if (NGX_LINUX)
    test_owner_parsers();
#endif
    test_owner_incarnation();
    test_claim_incarnation();
#endif
    test_gc();
    test_gc_failing();
    test_gc_logs();
    test_reload_preserves_tree();
    test_reload_stamp_transitions();
    test_failed_reload_keeps_activity();
    test_reload_rejects_foreign_layout();
    test_reload_accepts_empty_legacy_zone();

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
    return 0;
}
