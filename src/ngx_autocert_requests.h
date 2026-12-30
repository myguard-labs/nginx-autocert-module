/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_requests — shared-memory runtime cert-request registry
 * (autolabel A1).
 *
 * The autolabel integration lets a SEPARATE module
 * (nginx-label-autoconf-module) ask autocert to obtain a certificate for a host
 * discovered at runtime (from a Docker label `nda.tls.auto=true`), without
 * either module linking the other.
 *
 * The two modules ship as distinct dlopen()ed .so files. nginx opens them with
 * RTLD_NOW|RTLD_GLOBAL (src/os/unix/ngx_dlopen.h), so a plain code-copy of the
 * helpers below would export the SAME global symbol names from both .so files
 * and ELF interposition would bind BOTH modules to whichever .so loaded first —
 * one version's layout parsing another version's shm, defeating the api_version
 * fail-safe on a skewed upgrade. Every definition in ngx_autocert_requests.c is
 * therefore compiled with NGX_AUTOCERT_REQUESTS_API (hidden visibility): each
 * .so binds its OWN copy, load order is irrelevant, and autocert being absent
 * is not a link-time problem for the consumer. Consumers vendor BOTH the .h and
 * the .c.
 *
 * The integration surface is thus not an exported function API but a NAMED
 * shared-memory zone plus a versioned on-shm layout both sides agree on.
 *
 * Contract:
 *   - Zone name = NGX_AUTOCERT_REQUESTS_ZONE, size =
 * NGX_AUTOCERT_REQUESTS_ZONE_SIZE, tag = NULL. The tag MUST be NULL on both
 * sides: each .so has its own address for any global, so a per-module tag
 * pointer would make ngx_shared_memory_add() reject the second module's attach
 * as a different use of the same name. Both modules must also pass the SAME
 * size (this macro) or nginx errors on mismatch.
 *   - Whichever module's postconfig runs first ngx_shared_memory_add()s it; the
 *     other attaches the same name (nginx dedups on name+tag). autocert
 * registers ngx_autocert_requests_init_zone (owner: stamps `api_version`). A
 * consumer registers ngx_autocert_requests_init_zone_consumer, but ONLY when
 * `zone->init == NULL` — an already-set init means autocert claimed the zone
 * and must not be overwritten. (`zone->data` is NOT the claim test: nginx
 * leaves it NULL at config time, so the old docs' `zone->data == NULL` check
 * matched even when autocert HAD claimed the zone, and the consumer then
 * silently disabled it.) A consumer calls ngx_autocert_requests_active() to see
 * whether autocert is active in its own cycle. The `api_version` stamp alone
 * does not tell: it stays active after a reload that disables autocert.
 *   - RELOAD: nginx reuses the old mapping — it copies the old shm.addr onto
 * the new cycle's zone and calls init() WITHOUT setting shm.exists
 * (ngx_cycle.c; that flag only covers the platform/named-shm case and is always
 * 0 on Linux). Since the header lives IN the arena at `shpool->data`, which the
 * reuse path carries over untouched, a non-NULL `shpool->data` is the reuse
 * signal and every REQUESTED/PENDING/ISSUED/FAILED node survives a reconfigure.
 * Keying off `shm.exists` instead re-allocated a fresh header on every reload
 * and orphaned the whole tree. The init callback's `data` argument is unused.
 *   - LAYOUT IS STAMPED IN THE ARENA, ACTIVITY IS PER CYCLE. Old and new
 * workers share the arena, and a reload can still fail after init() ran, so
 * init() must not switch the old workers on or off. The consumer callback
 * therefore marks only its own cycle's zone (`zone->data == zone`) and leaves
 * an inherited active stamp alone; the owner callback raises the stamp to the
 * exact current API version. NGX_AUTOCERT_API_INACTIVE_VERSION is the stamp of
 * a zone that a consumer created and no owner has used yet. Both stamps
 * identify the SAME layout. After init(), `zone->data` belongs to this file. An
 * inherited arena with any other nonzero stamp is never relabelled: the owner
 * rejects the reload, because old workers may still populate or traverse that
 * foreign layout. A true stop/start supplies a fresh arena for an incompatible
 * upgrade.
 *   - The consumer inserts REQUESTED nodes itself via
 * ngx_autocert_requests_ensure() (a shared helper compiled into both modules,
 * operating on the same slab under the slab mutex). autocert's worker-0 driver
 * polls REQUESTED nodes, orders, and flips state to PENDING/ISSUED/FAILED.
 *   - LOCKING: every access to the rbtree — including a consumer walking it
 *     directly — MUST hold ((ngx_slab_pool_t *) zone->shm.addr)->mutex for the
 *     whole traversal. Nodes are inserted/rotated under that mutex, so an
 * unlocked walk can observe a relinked tree. The ensure/state/set_state helpers
 * below take the mutex themselves; a consumer doing its own walk must lock too.
 *
 * All state values are ABI: the consumer compiles against these enum ints, so a
 * layout/enum change MUST bump NGX_AUTOCERT_API_VERSION.
 */

#ifndef _NGX_AUTOCERT_REQUESTS_H_INCLUDED_
#define _NGX_AUTOCERT_REQUESTS_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>

/*
 * Visibility of the vendored helpers. nginx dlopen()s modules with RTLD_GLOBAL,
 * so two .so files each carrying a copy of ngx_autocert_requests.c would export
 * the same names and interpose on each other (first .so loaded wins for BOTH).
 * Hiding them gives every module its own private copy: no interposition, no
 * load-order dependency, no unresolved symbol when the other module is absent,
 * and an N/N+1 version skew degrades through the api_version check instead of
 * silently parsing a foreign layout. Falls back to plain extern where the
 * attribute is unsupported.
 *
 * ELF visibility is a property of the TARGET/binary format, not the compiler,
 * so the guard must also exclude PE/COFF targets: MinGW-GCC defines __GNUC__
 * but targets PE/COFF, which has no visibility concept, so the attribute is
 * rejected under -Werror=attributes. This is safe to fall back on, not just
 * quiet: the RTLD_GLOBAL interposition hazard above is a dlopen()/ELF concern
 * that does not arise on Windows, where each DLL already has its own private
 * symbol namespace.
 */
#if (defined(__GNUC__) || defined(__clang__)) \
    && !defined(_WIN32) && !defined(__CYGWIN__)
#define NGX_AUTOCERT_REQUESTS_API  __attribute__((visibility("hidden")))
#else
#define NGX_AUTOCERT_REQUESTS_API
#endif

/* Bump on ANY change to the on-shm layout below or the state enum. Consumer
 * helpers compare the zone-header `api_version` against their compiled value
 * and disable the feature on mismatch (fail safe, never mis-parse a foreign
 * layout). */
#define NGX_AUTOCERT_API_VERSION   3

/* Reserve the high bit as the inactive marker: no autocert owner has used this
 * zone yet. The low bits still identify the immutable on-shm layout. Consumers
 * require exact equality with NGX_AUTOCERT_API_VERSION, so the inactive form
 * fails safe. */
#define NGX_AUTOCERT_API_INACTIVE_FLAG                              \
    ((ngx_uint_t) 1 << (sizeof(ngx_uint_t) * 8 - 1))
#define NGX_AUTOCERT_API_INACTIVE_VERSION                           \
    (NGX_AUTOCERT_API_INACTIVE_FLAG | NGX_AUTOCERT_API_VERSION)

typedef char ngx_autocert_api_version_fits_activity_stamp[
    (NGX_AUTOCERT_API_VERSION & NGX_AUTOCERT_API_INACTIVE_FLAG) == 0 ? 1 : -1];

/* The shared zone's name. Both modules add/attach by this exact string. */
#define NGX_AUTOCERT_REQUESTS_ZONE  "autocert_requests"

/* The shared zone's size — part of the ABI: both modules MUST pass this to
 * ngx_shared_memory_add() or nginx rejects the mismatch. Holds the header plus
 * up to NGX_AUTOCERT_REQUESTS_MAX inline-host nodes with slab overhead. */
#define NGX_AUTOCERT_REQUESTS_ZONE_SIZE  (128 * 1024)

/* Defensive caps. A DNS name is <= 253 chars (RFC 1035); the label producer is
 * hostile input, so bound everything. host_len is stored u_short, guarded
 * below. */
#define NGX_AUTOCERT_REQUEST_NAME_MAX   253
#define NGX_AUTOCERT_REQUESTS_MAX                                              \
    64 /* max runtime names (over-cap => DENIED) */

typedef char ngx_autocert_request_name_fits_ushort[
    (NGX_AUTOCERT_REQUEST_NAME_MAX <= 65535) ? 1 : -1];

/* Request lifecycle. ABI-stable ints (see version note). UNKNOWN is never
 * stored (it means "no node") — it is the return value for a name absent from
 * the tree. */
typedef enum {
    NGX_AUTOCERT_REQ_UNKNOWN = 0, /* not in registry */
    NGX_AUTOCERT_REQ_REQUESTED =
        1, /* enqueued by consumer, driver not yet acted */
    NGX_AUTOCERT_REQ_PENDING = 2, /* driver has an ACME order in flight */
    NGX_AUTOCERT_REQ_ISSUED = 3,  /* cert obtained + on disk */
    NGX_AUTOCERT_REQ_FAILED =
        4,                      /* order failed; retry gated by next_eligible */
    NGX_AUTOCERT_REQ_DENIED = 5 /* bad name: final; over the cap: not stored,
                                 * a later ensure() may succeed */
} ngx_autocert_request_state_e;

/* One runtime request. host bytes follow the node inline (str-rbtree
 * convention). node.key = ngx_crc32_long(host); full host compared on
 * collision. */
typedef struct {
    ngx_rbtree_node_t   node;
    ngx_uint_t          state;         /* ngx_autocert_request_state_e */
    /* Protected with state by the slab mutex. Starts false; only ISSUED
     * publishes availability. REQUESTED/PENDING/FAILED retain it during
     * renewal; DENIED revokes it. Removal/reinsert starts false again.
     * This is admission only: serve.c still validates the actual leaf's
     * identity, time and key before binding it. ABI: added in version 3. */
    ngx_uint_t          available;
    time_t              first_seen;
    time_t              last_attempt; /* negative for a driver claim, see
                                        ngx_autocert_requests_drain(), else
                                        a driver activity timestamp */
    time_t              last_seen; /* idle-TTL marker: stamped on insert, on
                                      every ensure() hit (the consumer re-
                                      asserting the host is still wanted) and
                                      when the driver records ISSUED. Failed,
                                      held and re-queued work keeps this age.
                                      gc() evicts nodes idle past the TTL.
                                      Independent of the pending owner tag.
                                      ABI: added in version 2. */
    time_t next_eligible; /* backoff gate: driver skips until now >= this */
    ngx_uint_t          fail_count;
    u_short             host_len;
    u_char              host[1]; /* host_len bytes, inline (lowercased) */
} ngx_autocert_request_t;

/* Zone-wide shared header (lives at shpool->data). `api_version` carries the
 * immutable layout identity and whether an owner ever used the zone; `count`
 * bounds insertion. */
typedef struct {
    ngx_uint_t api_version; /* layout stamp, see ngx_autocert_requests_active */
    ngx_uint_t          count;         /* live node count, for the cap */
    ngx_rbtree_t        rbtree;
    ngx_rbtree_node_t   sentinel;
} ngx_autocert_requests_sh_t;

/*
 * OWNER zone init callback (autocert side). autocert always registers this as
 * shm_zone->init, overriding a consumer's callback if the consumer's postconfig
 * ran first (the owner deliberately claims the zone).
 *
 * Fresh start: allocates the header at `shpool->data` and stamps
 * `api_version = NGX_AUTOCERT_API_VERSION`.
 * Reload: adopts the header already in the arena (see the RELOAD note at the
 * top) — tree and all — and activates it only when its stamp proves the layout
 * is current. A legacy zero-stamped EMPTY arena is also safe to activate. A
 * non-empty zero-stamped or any foreign-version arena rejects the reload rather
 * than risking a foreign node-layout parse. Owner/consumer is decided by WHICH
 * callback runs; the `data` argument is unused.
 */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_init_zone(ngx_shm_zone_t *shm_zone, void *data);

/*
 * CONSUMER zone init callback. A consumer registers this ONLY when
 * `shm_zone->init == NULL` (i.e. autocert has not already claimed the zone); it
 * builds the same layout but stamps NGX_AUTOCERT_API_INACTIVE_VERSION, so the
 * exact-version check reports "not managed" while retaining the layout
 * identity. On reload it adopts the arena's existing header exactly like the
 * owner callback (the tree survives) and keeps an inherited active stamp, which
 * the old workers still need: they serve until the reload succeeds and finish
 * their connections after it.
 *
 * It always sets `shm_zone->data = shm_zone`. This callback runs only when
 * autocert did NOT install its owner callback in this cycle, i.e. autocert is
 * absent or disabled. Without that mark ensure() would keep accepting REQUESTED
 * nodes up to the cap with no driver to drain them. The mark makes every helper
 * inert in this cycle only.
 */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_init_zone_consumer(ngx_shm_zone_t *shm_zone,
    void *data);

/*
 * Whether autocert manages the zone in the caller's own cycle and the stored
 * layout is the compiled one. 0 before init, in a consumer-only cycle and on a
 * foreign layout. Every helper below checks this itself. Takes no lock.
 */
NGX_AUTOCERT_REQUESTS_API ngx_uint_t
ngx_autocert_requests_active(ngx_shm_zone_t *shm_zone);

/*
 * Idempotent enqueue. Validates host (non-empty, <=
 * NGX_AUTOCERT_REQUEST_NAME_MAX, LDH charset, no wildcard, no trailing dot),
 * lowercases it, and under the slab mutex either returns the existing node's
 * state or inserts a fresh REQUESTED node. Over the NGX_AUTOCERT_REQUESTS_MAX
 * cap => returns REQ_DENIED without allocating. Returns the resulting
 * ngx_autocert_request_state_e as an ngx_int_t. Callable from any worker (shm
 * is mapped everywhere). Bad zone => REQ_UNKNOWN.
 */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_ensure(ngx_shm_zone_t *shm_zone,
    ngx_str_t *host);


/*
 * Look up a host's current state without inserting (serve/consumer read path).
 * Returns the ngx_autocert_request_state_e; REQ_UNKNOWN if absent or bad input.
 * Lowercases + validates the same way as ensure so a hit is charset-consistent.
 */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_state(ngx_shm_zone_t *shm_zone,
    ngx_str_t *host);

/* Certificate admission independent of order progress. Returns 0 for a
 * never-issued, denied, absent or incompatible node. Takes the slab mutex. */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_available(ngx_shm_zone_t *shm_zone, ngx_str_t *host);

/*
 * Driver-side state transition (autocert only). Sets an existing node's state
 * and, for FAILED, bumps fail_count + stamps next_eligible = now + backoff.
 * ISSUED publishes availability without clearing the failure streak and
 * refreshes the idle-TTL age; every other state keeps that age.
 * No-op if the host is absent. Under the slab mutex. Returns NGX_OK / NGX_ERROR
 * (bad arg).
 */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_set_state(ngx_shm_zone_t *shm_zone,
    ngx_str_t *host, ngx_uint_t state, time_t next_eligible);

/* Under the slab mutex, requeue a still-ISSUED host for immediate renewal,
 * preserving availability, idle age and failure history. Returns NGX_OK if
 * requeued, NGX_DECLINED if absent, not ISSUED or before its deadline,
 * NGX_ERROR on bad input. */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_requeue_issued(ngx_shm_zone_t *shm_zone, ngx_str_t *host);

/* Release a claimed host after transient stored-pair validation failure.
 * It becomes REQUESTED with a retry deadline, but keeps its idle-TTL age.
 * An absent host is a no-op, as with set_state(). */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_defer_reuse(ngx_shm_zone_t *shm_zone,
    ngx_str_t *host, time_t next_eligible);

/* Successful runtime order only. Publishes ISSUED and clears the failure
 * streak in one locked update. Uses the same deadline and return contract. */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_record_issuance(ngx_shm_zone_t *shm_zone,
    ngx_str_t *host, time_t next_eligible);

/* Successful runtime order whose certificate must be renewed at once. The host
 * is ISSUED and served, but the streak and its delay grow as for a failure:
 * requeue_issued() declines until that has passed. */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_record_due_issuance(ngx_shm_zone_t *shm_zone,
    ngx_str_t *host);

/*
 * Private owner identity, shared with the TLS-ALPN store. A PID alone does not
 * name an owner: the system can give it to another process later.
 *
 * The incarnation is a 31-bit value from the start time of a process, 0 when
 * it is unknown. Two different values prove two different processes; equal
 * values prove nothing. The first call that can read it caches our own value.
 * Call both only from the event thread of a worker.
 */
NGX_AUTOCERT_REQUESTS_API uint32_t
ngx_autocert_requests_incarnation(void);

/* Whether the process that recorded this PID and incarnation is certainly
 * gone: there is no such process, or the PID now has another incarnation.
 * Everything else, such as an unknown incarnation on either side or a refused
 * lookup, returns 0. Safe under the slab mutex: no allocation, no logging. */
NGX_AUTOCERT_REQUESTS_API ngx_uint_t
ngx_autocert_requests_owner_gone(ngx_pid_t pid, uint32_t incarnation);

/*
 * Driver-side drain-and-claim (autocert worker-0 only). Under the slab mutex,
 * claims eligible REQUESTED/FAILED nodes and PENDING nodes whose recorded
 * owner has exited. It stamps PENDING with the claiming worker and appends a
 * COPY of the host (allocated from `pool`) to `out`. A live or unknown owner
 * is never reclaimed here. Every claim honors next_eligible.
 *
 * The owner tag uses the existing last_attempt slot without changing layout:
 * -((incarnation << 32) | PID), see ngx_autocert_requests_incarnation(). It
 * is plain -PID when the incarnation is unknown, when time_t has 32 bits, and
 * in claims of older versions. A cast of the negated value to ngx_pid_t gives
 * the PID in every form.
 *
 * At most `max` hosts are claimed per call (0 = no limit); the rest stay
 * REQUESTED for the next tick. The caller MUST, for each returned host, either
 * record successful issuance or set FAILED on order completion. If it cannot
 * launch (e.g. global rate cap), it must release the node with
 * set_state(host, REQ_REQUESTED, 0) so it is retried — while the owner lives
 * the node cannot be claimed again.
 *
 * Returns the number of hosts claimed (appended to `out`), or -1 on bad
 * zone/version or an allocation failure mid-walk (partial claims already in
 * `out` are valid and still owned by the caller). Host strings in `out` are
 * ngx_str_t with pool-owned data; safe to use after the lock is dropped.
 */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_drain(ngx_shm_zone_t *shm_zone, ngx_pool_t *pool,
    ngx_array_t *out, ngx_uint_t max);

/* Private serial-driver entry point. Claims at most one node. The caller must
 * have no live order or undisposed claim of its own. Only with that invariant
 * can a PENDING node tagged with this PID be treated as abandoned, whatever
 * its incarnation.
 * When ttl > 0, leave idle-expired PENDING nodes for GC. */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_drain_idle_driver(ngx_shm_zone_t *shm_zone,
    ngx_pool_t *pool, ngx_array_t *out, time_t ttl);

/*
 * Driver-side renewal scan (autocert worker-0 only, A3.5). Under the slab
 * mutex, walks the tree and appends a COPY of the host (allocated from `pool`)
 * of every ISSUED node to `out`. This is a READ-ONLY walk: it does NOT change
 * any node's state — unlike drain, it makes no claim. The caller decides, per
 * host, whether the on-disk cert is inside its renew window
 * and uses requeue_issued to flip a still-ISSUED node back to REQUESTED, so the
 * next drain re-orders it through the SAME global rate cap as a fresh request.
 * The walk leaves each not-yet-due ISSUED node untouched, making a re-scan
 * idempotent.
 *
 * At most `max` hosts are copied per call (0 = no limit); the rest are seen on
 * the next scan. Returns the number of hosts appended to `out`, or -1 on bad
 * zone/version. An allocation failure MID-WALK returns the positive count
 * copied so far (partial list, all valid) — same convention as drain(); only a
 * failure on the very first copy returns -1. The renewal scan is idempotent, so
 * a truncated list just re-lists the rest next scan. Host strings in `out` are
 * pool-owned ngx_str_t, safe after unlock.
 */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_list_issued(ngx_shm_zone_t *shm_zone,
    ngx_pool_t *pool, ngx_array_t *out, ngx_uint_t max);


/*
 * Driver-side idle-TTL garbage collection (autocert worker-0 only). The
 * registry is a bounded table (NGX_AUTOCERT_REQUESTS_MAX): without eviction a
 * long-lived gateway churning distinct runtime hosts wedges at the cap
 * (ensure() => REQ_DENIED forever). Eviction must be autocert-side — a
 * consumer has no write path beyond ensure().
 *
 * Under the slab mutex, walks the tree and evicts every node whose
 * `last_seen` is more than `ttl` seconds in the past, PENDING included. The
 * driver must therefore call this only while its order slot is empty, and
 * before it claims new work: evicting the node of a running order would turn
 * its outcome into a no-op. A node is kept alive by ensure() hits (the consumer
 * re-asserting the host) and by a recorded ISSUED, so a wanted host never ages
 * out while a de-labelled one does, also when its orders keep failing.
 *
 * For each evicted node a COPY of its host (allocated from `pool`) is
 * appended to `out` so the caller can clean up per-host residue (the A6
 * on-disk runtime marker — leaving it would resurrect the evicted node on
 * the next true restart). `sh->count` is decremented per eviction, freeing
 * cap slots. An allocation failure mid-walk stops the sweep and returns the
 * evictions performed so far (all valid; the rest age out again next sweep).
 * If the copy for a node cannot be allocated, that node is NOT evicted (the
 * caller could never clean its marker).
 *
 * ttl <= 0 disables (returns 0, touches nothing). Returns the number of
 * nodes evicted (== hosts appended to `out`), or -1 on bad zone/version/args.
 */
NGX_AUTOCERT_REQUESTS_API ngx_int_t
ngx_autocert_requests_gc(ngx_shm_zone_t *shm_zone, time_t ttl,
    ngx_pool_t *pool, ngx_array_t *out);


#endif /* _NGX_AUTOCERT_REQUESTS_H_INCLUDED_ */
