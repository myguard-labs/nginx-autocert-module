/*
 * Unit tests for ngx_autocert_alpn (M10b) — the tls-alpn-01 challenge cert
 * store. Sibling of test_challenge: same in-process slab arena, same forced
 * crc32 collision (see test_slab.h), but a two-part {cert,key} value.
 *
 * Verifies:
 *   - set -> get round-trips both cert and key
 *   - IPv4/IPv6 reverse SNI retrieves and removes the published pair
 *   - set on an existing domain replaces both values
 *   - remove -> get returns NGX_DECLINED; remove of an absent domain is OK
 *   - result allocation runs unlocked and rechecks the current pair
 *   - order publication and removal honor ownership across zone reuse
 *   - the strict mark follows one publication and never outlives it
 *   - bounds: domain / cert / key each rejected at len 0 and len > MAX
 *   - three domains incl. a forced crc32 collision pair, all retrievable
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include "test_slab.h"

#include "../../../src/ngx_autocert_alpn.h"
#include "../../../src/ngx_autocert_requests.h"

#include <stdio.h>
#include <string.h>


static int          failures;
static ngx_pool_t  *pool;
/* Pass a zero-initialised log (log_level 0) so ngx_log_debug*() stay no-ops
 * in --with-debug builds instead of dereferencing a NULL log (segfault). */
static ngx_log_t   test_log;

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

static int
eq(ngx_str_t *s, ngx_str_t *lit)
{
    return s->len == lit->len && ngx_memcmp(s->data, lit->data, s->len) == 0;
}


static struct {
    ngx_shm_zone_t  *zone;
    ngx_str_t       *domain;
    ngx_str_t        cert[2];
    ngx_str_t        key[2];
    size_t           requested[2];
    unsigned         replacements;
    unsigned         fail_on;
    unsigned         allocations;
    unsigned         locks;
    unsigned         remove;
    unsigned         in_allocator;
} alloc_probe;

static ngx_pid_t  owner_probe_pid;
static int        owner_probe_error;
static unsigned   owner_probe_calls;

void *__real_ngx_pnalloc(ngx_pool_t *p, size_t size);
void __real_ngx_shmtx_lock(ngx_shmtx_t *mtx);
int __real_kill(pid_t pid, int sig);


int
__wrap_kill(pid_t pid, int sig)
{
    owner_probe_calls++;
    CHECK(pid == owner_probe_pid && sig == 0,
          "liveness probe names the synthetic owner and uses signal zero");
    if (pid != owner_probe_pid || sig != 0) {
        ngx_set_errno(NGX_EPERM);
        return -1;
    }
    if (owner_probe_error == 0) {
        return 0;
    }
    ngx_set_errno(owner_probe_error);
    return -1;
}


void
__wrap_ngx_shmtx_lock(ngx_shmtx_t *mtx)
{
    if (alloc_probe.zone != NULL && !alloc_probe.in_allocator
        && mtx == &((ngx_slab_pool_t *) alloc_probe.zone->shm.addr)->mutex)
    {
        alloc_probe.locks++;
    }
    __real_ngx_shmtx_lock(mtx);
}


void *
__wrap_ngx_pnalloc(ngx_pool_t *p, size_t size)
{
    ngx_slab_pool_t  *shpool;
    ngx_uint_t        unlocked;
    unsigned         call;

    if (alloc_probe.zone == NULL) {
        return __real_ngx_pnalloc(p, size);
    }

    call = ++alloc_probe.allocations;
    if (call <= 2) {
        alloc_probe.requested[call - 1] = size;
    }
    shpool = (ngx_slab_pool_t *) alloc_probe.zone->shm.addr;
    unlocked = ngx_shmtx_trylock(&shpool->mutex);
    CHECK(unlocked, "pool allocation runs with the slab mutex free");
    if (!unlocked) {
        return NULL;  /* Do not reenter the store if the baseline holds it. */
    }
    ngx_shmtx_unlock(&shpool->mutex);

    /* Substitute a writer at the allocation boundary without timing a race. */
    alloc_probe.in_allocator = 1;
    if (alloc_probe.remove && call == 1) {
        CHECK(ngx_autocert_alpn_remove(alloc_probe.zone, alloc_probe.domain)
              == NGX_OK, "remove during pool allocation");
    } else if (call <= alloc_probe.replacements) {
        CHECK(ngx_autocert_alpn_set(alloc_probe.zone, alloc_probe.domain,
                                  &alloc_probe.cert[call - 1],
                                  &alloc_probe.key[call - 1]) == NGX_OK,
              "replace during pool allocation");
    }
    alloc_probe.in_allocator = 0;

    return call == alloc_probe.fail_on ? NULL : __real_ngx_pnalloc(p, size);
}


static void
test_allocation_boundary(ngx_shm_zone_t *zone, unsigned replacements,
    unsigned remove, unsigned fail_on, unsigned allocations, ngx_int_t rc,
    const char *name)
{
    static u_char  max_cert[NGX_AUTOCERT_ALPN_CERT_MAX];
    static u_char  max_key[NGX_AUTOCERT_ALPN_KEY_MAX];
    ngx_str_t  dom = S("allocation.example.com");
    ngx_str_t  cert = S("old-cert"), key = S("old-key");
    ngx_str_t  unset_cert = S("unchanged cert"), unset_key = S("unchanged key");
    ngx_str_t  oc = unset_cert, ok = unset_key;
    size_t     first_size = cert.len + key.len;

    fprintf(stderr, "case: %s\n", name);
    CHECK(ngx_autocert_alpn_set(zone, &dom, &cert, &key) == NGX_OK,
          "seed the allocation fixture");
    ngx_memzero(&alloc_probe, sizeof(alloc_probe));
    alloc_probe.zone = zone;
    alloc_probe.domain = &dom;
    alloc_probe.replacements = replacements;
    alloc_probe.remove = remove;
    alloc_probe.fail_on = fail_on;
    /* The one-replacement case changes the split without growing the sum. */
    alloc_probe.cert[0] = S(replacements == 1 ? "cert" : "new cert, longer");
    alloc_probe.key[0] = S(replacements == 1 ? "newer-key!!" : "new key");
    if (replacements == 2) {
        /* The fallback allocation must fit both maxima with the right split. */
        ngx_memset(max_cert, 'c', sizeof(max_cert));
        ngx_memset(max_key, 'k', sizeof(max_key));
        alloc_probe.cert[1] = SL(max_cert, sizeof(max_cert));
        alloc_probe.key[1] = SL(max_key, sizeof(max_key));
    }

    CHECK(ngx_autocert_alpn_get(zone, &dom, pool, &oc, &ok) == rc,
          "get returns the expected status after allocation");
    alloc_probe.zone = NULL;
    CHECK(alloc_probe.allocations == allocations, "bounded allocation count");
    CHECK(alloc_probe.requested[0] == first_size,
          "first allocation requests exactly the original pair size");
    if (allocations == 2) {
        CHECK(alloc_probe.requested[1] == sizeof(max_cert) + sizeof(max_key),
              "fallback allocation requests exactly the maximum pair size");
    }
    CHECK(alloc_probe.locks == allocations + 1U - (fail_on != 0),
          "get takes a fresh slab lock after each successful allocation");

    if (rc == NGX_OK) {
        cert = alloc_probe.cert[replacements - 1];
        key = alloc_probe.key[replacements - 1];
        CHECK(eq(&oc, &cert) && eq(&ok, &key), "get copies the current pair");
        CHECK(ok.data == oc.data + oc.len, "key follows the cert in the pool");
    } else {
        CHECK(oc.data == unset_cert.data && oc.len == unset_cert.len
              && ok.data == unset_key.data && ok.len == unset_key.len,
              "get leaves both outputs untouched on non-success");
    }
    CHECK(ngx_autocert_alpn_remove(zone, &dom) == NGX_OK,
          "clear the allocation fixture");
}


static void
test_identifier_keys(ngx_shm_zone_t *zone)
{
    static const struct {
        const char  *id;
        const char  *sni;
        const char  *cleanup_id;
    } cases[] = {
        { "challenge.example.com", "challenge.example.com",
          "challenge.example.com" },
        { "192.0.2.1", "1.2.0.192.in-addr.arpa", "192.0.2.1" },
        { "255.255.255.255", "255.255.255.255.in-addr.arpa", "255.255.255.255" },
#if (NGX_HAVE_INET6)
        { "2001:db8::1",
          "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0."
          "0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
          "2001:0DB8:0000:0000:0000:0000:0000:0001" },
#endif
    };

    size_t     i;
    uint64_t   publication;
    u_char     reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];
    ngx_str_t  id, sni, cleanup_id, name, oc, ok;
    ngx_str_t  cert = S("challenge cert"), key = S("challenge key");
    ngx_str_t  unrelated = S("different.example.com");

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        fprintf(stderr, "case: challenge SNI for %s\n", cases[i].id);
        id = S(cases[i].id);
        sni = S(cases[i].sni);
        name = ngx_autocert_alpn_name(&id, reverse);
        CHECK(eq(&name, &sni), "publication uses the expected wire SNI");
        CHECK(ngx_autocert_alpn_name_equal(&id, &sni),
              "identifier and wire name use the same key");
        CHECK(!ngx_autocert_alpn_name_equal(&id, &unrelated),
              "an unrelated identifier uses a different key");
        publication = 0;
        CHECK(ngx_autocert_alpn_publish(zone, &name, &cert, &key, &publication)
              == NGX_OK && publication != 0,
              "publish challenge under the identifier's SNI key");
        CHECK(ngx_autocert_alpn_get(zone, &sni, pool, &oc, &ok) == NGX_OK
              && eq(&oc, &cert) && eq(&ok, &key), "SNI retrieves the pair");
        CHECK(ngx_autocert_alpn_get(zone, &unrelated, pool, &oc, &ok)
              == NGX_DECLINED, "unrelated name has no challenge");

        cleanup_id = S(cases[i].cleanup_id);
        CHECK(ngx_autocert_alpn_name_equal(&id, &cleanup_id),
              "equivalent identifier uses the same key");
        name = ngx_autocert_alpn_name(&cleanup_id, reverse);
        CHECK(eq(&name, &sni), "cleanup derives the same key");
        CHECK(ngx_autocert_alpn_release(zone, &name, publication) == NGX_OK,
              "remove the published challenge");
        CHECK(ngx_autocert_alpn_get(zone, &sni, pool, &oc, &ok) == NGX_DECLINED,
              "SNI has no challenge after removal");
    }
}


static void
test_roundtrip(ngx_shm_zone_t *zone)
{
    ngx_str_t  dom  = S("le.example.com");
    ngx_str_t  cert = S("-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----\n");
    ngx_str_t  key  = S("-----BEGIN PRIVATE KEY-----\nMIGH...\n-----END PRIVATE KEY-----\n");
    ngx_str_t  oc, ok;

    CHECK(ngx_autocert_alpn_set(zone, &dom, &cert, &key) == NGX_OK, "set domain");

    oc.len = 0; oc.data = NULL; ok.len = 0; ok.data = NULL;
    CHECK(ngx_autocert_alpn_get(zone, &dom, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &cert) && eq(&ok, &key),
          "get returns the stored cert + key");
}


static void
test_replace(ngx_shm_zone_t *zone)
{
    ngx_str_t  dom = S("replace.example.org");
    ngx_str_t  c1 = S("cert-v1");
    ngx_str_t  k1 = S("key-v1");
    ngx_str_t  c2 = S("cert-version-two-longer");
    ngx_str_t  k2 = S("key-version-two-longer");
    ngx_str_t  oc, ok;

    CHECK(ngx_autocert_alpn_set(zone, &dom, &c1, &k1) == NGX_OK, "set v1");
    CHECK(ngx_autocert_alpn_set(zone, &dom, &c2, &k2) == NGX_OK,
          "set v2 (replace)");

    oc.len = 0; oc.data = NULL; ok.len = 0; ok.data = NULL;
    CHECK(ngx_autocert_alpn_get(zone, &dom, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &c2) && eq(&ok, &k2),
          "get returns the replacement cert + key");
}


static void
test_remove(ngx_shm_zone_t *zone)
{
    ngx_str_t  dom = S("remove.example.net");
    ngx_str_t  c = S("c");
    ngx_str_t  k = S("k");
    ngx_str_t  oc, ok;

    CHECK(ngx_autocert_alpn_set(zone, &dom, &c, &k) == NGX_OK, "set");
    CHECK(ngx_autocert_alpn_remove(zone, &dom) == NGX_OK, "remove present");
    CHECK(ngx_autocert_alpn_get(zone, &dom, pool, &oc, &ok) == NGX_DECLINED,
          "get after remove -> DECLINED");

    {
        ngx_str_t absent = S("never.example");
        CHECK(ngx_autocert_alpn_remove(zone, &absent) == NGX_OK,
              "remove absent -> OK");
    }
}


static void
test_bounds(ngx_shm_zone_t *zone)
{
    ngx_str_t  dom = S("bounds.example");
    ngx_str_t  c = S("c");
    ngx_str_t  k = S("k");
    ngx_str_t  empty = SL((u_char *) "x", 0);
    ngx_str_t  oc, ok;
    u_char     dbuf[NGX_AUTOCERT_ALPN_DOMAIN_MAX + 8];
    u_char     cbuf[NGX_AUTOCERT_ALPN_CERT_MAX + 8];
    u_char     kbuf[NGX_AUTOCERT_ALPN_KEY_MAX + 8];
    ngx_str_t  overd, overc, overk;

    CHECK(ngx_autocert_alpn_set(zone, &empty, &c, &k) == NGX_ERROR,
          "set rejects empty domain");
    CHECK(ngx_autocert_alpn_set(zone, &dom, &empty, &k) == NGX_ERROR,
          "set rejects empty cert");
    CHECK(ngx_autocert_alpn_set(zone, &dom, &c, &empty) == NGX_ERROR,
          "set rejects empty key");

    memset(dbuf, 'd', sizeof(dbuf));
    memset(cbuf, 'c', sizeof(cbuf));
    memset(kbuf, 'k', sizeof(kbuf));
    overd = SL(dbuf, NGX_AUTOCERT_ALPN_DOMAIN_MAX + 1);
    overc = SL(cbuf, NGX_AUTOCERT_ALPN_CERT_MAX + 1);
    overk = SL(kbuf, NGX_AUTOCERT_ALPN_KEY_MAX + 1);

    CHECK(ngx_autocert_alpn_set(zone, &overd, &c, &k) == NGX_ERROR,
          "set rejects over-long domain");
    CHECK(ngx_autocert_alpn_set(zone, &dom, &overc, &k) == NGX_ERROR,
          "set rejects over-long cert");
    CHECK(ngx_autocert_alpn_set(zone, &dom, &c, &overk) == NGX_ERROR,
          "set rejects over-long key");

    /* get/remove of an over-long domain bounce too */
    CHECK(ngx_autocert_alpn_get(zone, &overd, pool, &oc, &ok) == NGX_DECLINED,
          "get rejects over-long domain");
    CHECK(ngx_autocert_alpn_remove(zone, &overd) == NGX_OK,
          "remove of over-long domain -> OK (no-op)");

    /* Exact boundary: a domain of exactly NGX_AUTOCERT_ALPN_DOMAIN_MAX bytes
     * is still IN bounds ("len > MAX" rejects, not "len >= MAX"). */
    {
        ngx_str_t  at_max = SL(dbuf, NGX_AUTOCERT_ALPN_DOMAIN_MAX);

        CHECK(ngx_autocert_alpn_set(zone, &at_max, &c, &k) == NGX_OK,
              "set accepts a domain of exactly NGX_AUTOCERT_ALPN_DOMAIN_MAX bytes");
        CHECK(ngx_autocert_alpn_remove(zone, &at_max) == NGX_OK,
              "cleanup: remove the exact-max domain");
    }
}


static void
test_three_and_collision(ngx_shm_zone_t *zone)
{
    u_char     a[NGX_AUTOCERT_TEST_COLL_LEN], b[NGX_AUTOCERT_TEST_COLL_LEN];
    ngx_str_t  d1 = S("first.example");
    ngx_str_t  c1 = S("cert-1");
    ngx_str_t  k1 = S("key-1");
    ngx_str_t  da, db, ca, ka, cb, kb, oc, ok;

    /* A plain third domain plus the two colliding ones => >= 3 entries. */
    CHECK(ngx_autocert_alpn_set(zone, &d1, &c1, &k1) == NGX_OK, "set domain 1");

    if (!ngx_autocert_test_crc32_collision(a, b)) {
        CHECK(0, "could not find a crc32 collision (unexpected)");
        return;
    }

    da = SL(a, NGX_AUTOCERT_TEST_COLL_LEN);
    db = SL(b, NGX_AUTOCERT_TEST_COLL_LEN);
    ca = S("cert-A"); ka = S("key-A");
    cb = S("cert-B-different"); kb = S("key-B-different");

    CHECK(ngx_crc32_long(a, NGX_AUTOCERT_TEST_COLL_LEN)
          == ngx_crc32_long(b, NGX_AUTOCERT_TEST_COLL_LEN),
          "two domains share a crc32 (forced collision)");

    CHECK(ngx_autocert_alpn_set(zone, &da, &ca, &ka) == NGX_OK,
          "collision: set domain A");
    CHECK(ngx_autocert_alpn_set(zone, &db, &cb, &kb) == NGX_OK,
          "collision: set domain B");

    oc.len = 0; oc.data = NULL; ok.len = 0; ok.data = NULL;
    CHECK(ngx_autocert_alpn_get(zone, &da, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &ca) && eq(&ok, &ka),
          "collision: A retrievable with its own cert/key");

    oc.len = 0; oc.data = NULL; ok.len = 0; ok.data = NULL;
    CHECK(ngx_autocert_alpn_get(zone, &db, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &cb) && eq(&ok, &kb),
          "collision: B retrievable with its own cert/key");

    /* first domain still intact alongside the collision pair */
    oc.len = 0; oc.data = NULL; ok.len = 0; ok.data = NULL;
    CHECK(ngx_autocert_alpn_get(zone, &d1, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &c1) && eq(&ok, &k1),
          "third domain unaffected by the collision pair");
}


/*
 * RELOAD. nginx's zone-REUSE path copies the old arena onto the new cycle's zone
 * and calls init() WITHOUT setting shm.exists (that flag only covers the
 * platform/named-shm case, and is always 0 on Linux). init_zone used to key off
 * shm.exists, so EVERY reload re-allocated the header and orphaned the tree: an
 * `nginx -s reload` during an in-flight order dropped the tls-alpn-01 challenge
 * cert, the CA's validation handshake then found nothing, and the order failed.
 */
/* Portable substring search over a possibly non-terminated buffer; avoids
 * needing _GNU_SOURCE for memmem() in this standalone harness. */
static int
buf_has(const u_char *buf, size_t len, const char *needle)
{
    size_t  n = strlen(needle);
    size_t  i;

    if (n > len) {
        return 0;
    }
    for (i = 0; i + n <= len; i++) {
        if (memcmp(buf + i, needle, n) == 0) {
            return 1;
        }
    }
    return 0;
}


/*
 * Local mirror of the static ngx_autocert_alpn_lookup() in ngx_autocert_alpn.c
 * (same hash-then-domain-compare walk) -- the only way to reach the node's
 * slab-allocated an->key.data pointer from outside the TU, needed below to
 * check what the freed key block contains after remove.
 */
static ngx_autocert_alpn_node_t *
test_alpn_lookup(ngx_autocert_alpn_sh_t *sh, ngx_str_t *domain, uint32_t hash)
{
    ngx_rbtree_node_t         *node, *sentinel;
    ngx_autocert_alpn_node_t  *an;
    ngx_int_t                  rc;

    node = sh->rbtree.root;
    sentinel = sh->rbtree.sentinel;

    while (node != sentinel) {
        if (hash < node->key) {
            node = node->left;
            continue;
        }
        if (hash > node->key) {
            node = node->right;
            continue;
        }

        an = (ngx_autocert_alpn_node_t *) node;

        if (domain->len != an->domain_len) {
            node = (domain->len < an->domain_len) ? node->left : node->right;
            continue;
        }

        rc = ngx_memcmp(domain->data, an->domain, domain->len);
        if (rc == 0) {
            return an;
        }
        node = (rc < 0) ? node->left : node->right;
    }

    return NULL;
}


/*
 * Coverage for the wipe-at-call-sites fix (issues.md Security): set() and
 * remove() must cleanse an->key.data before it goes back to the slab, or the
 * next allocation of that size reads the challenge private key back. The
 * primitive (ngx_http_autocert_cleanse) already has unit coverage in
 * test_crypto.c; this asserts the CALL SITE actually invokes it, which a
 * primitive-only test cannot -- reverting either wipe call left the primitive
 * test green.
 *
 * Strategy: stash the key block's address and length under the lock (private
 * API mirror above), remove the node (frees that block back to the slab
 * WITHOUT reallocating it), then read the same address directly and assert
 * the key PEM marker is gone. Nothing else touches the arena between remove
 * and the check, so the block's content at that address is exactly what
 * remove() left behind.
 */
static void
test_remove_wipes_key(ngx_shm_zone_t *zone)
{
    ngx_slab_pool_t           *shpool;
    ngx_autocert_alpn_sh_t    *sh;
    ngx_autocert_alpn_node_t  *an;
    ngx_str_t   dom = S("wipe.example.com");
    ngx_str_t   c = S("-----BEGIN CERTIFICATE-----wipeme");
    ngx_str_t   k = S("-----BEGIN PRIVATE KEY-----wipeme-secret");
    u_char     *key_data;
    size_t      key_len;
    uint32_t    hash;

    CHECK(ngx_autocert_alpn_set(zone, &dom, &c, &k) == NGX_OK,
          "wipe: set");

    shpool = (ngx_slab_pool_t *) zone->shm.addr;
    sh = shpool->data;
    hash = ngx_crc32_long(dom.data, dom.len);

    an = test_alpn_lookup(sh, &dom, hash);
    CHECK(an != NULL, "wipe: node present before remove");
    if (an == NULL) {
        return;
    }

    key_data = an->key.data;
    key_len = an->key.len;
    CHECK(buf_has(key_data, key_len, "BEGIN PRIVATE KEY"),
          "wipe: key block holds the PEM before remove (sanity)");

    CHECK(ngx_autocert_alpn_remove(zone, &dom) == NGX_OK, "wipe: remove");

    /* The block was freed, not reallocated -- nothing ran in between that
     * would touch this address, so reading it directly observes exactly what
     * remove() left there. Assert ALL-ZERO rather than merely "lacks the PEM
     * marker": under NGX_DEBUG_MALLOC ngx_slab_junk() fills a freed block with
     * 0xA5, which would satisfy a marker-absence check whether or not the
     * cleanse ran, silently turning this detector into a tautology. */
    {
        size_t  i, nonzero = 0;

        for (i = 0; i < key_len; i++) {
            if (key_data[i] != 0) {
                nonzero++;
            }
        }
        CHECK(nonzero == 0,
              "wipe: freed key block is all-zero after remove");
    }
    CHECK(!buf_has(key_data, key_len, "BEGIN PRIVATE KEY"),
          "wipe: freed key block no longer contains the PEM after remove");
}


static void
test_reload_preserves_certs(void)
{
    ngx_shm_zone_t          *old, *new_zone;
    ngx_autocert_alpn_sh_t  *sh_before, *sh_after;
    ngx_autocert_alpn_node_t *node;
    ngx_str_t                d = S("inflight.example.com");
    ngx_str_t                c = S("original cert"), k = S("original key");
    ngx_str_t                replacement = S("replacement cert");
    ngx_str_t                new_key = S("replacement key");
    ngx_str_t                other = S("other.example.com"), empty = S("");
    ngx_str_t                oc, ok;
    uint64_t                 original = 0, current = 0;

    old = ngx_autocert_test_zone_create();
    if (old == NULL || ngx_autocert_alpn_init_zone(old, NULL) != NGX_OK) {
        CHECK(0, "reload: create and initialize the slab");
        ngx_autocert_test_zone_destroy();
        return;
    }

    sh_before = ((ngx_slab_pool_t *) old->shm.addr)->data;
    CHECK(sh_before != NULL, "reload: fresh init allocates the header");

    CHECK(ngx_autocert_alpn_publish(old, &d, &c, &k, &original) == NGX_OK
          && original != 0,
          "reload: challenge cert stored before the reload");

    /* --- the reload --- */
    new_zone = ngx_autocert_test_zone_reload(old);
    CHECK(ngx_autocert_alpn_init_zone(new_zone, NULL) == NGX_OK,
          "reload: init on the reused zone");

    sh_after = ((ngx_slab_pool_t *) new_zone->shm.addr)->data;
    CHECK(sh_after == sh_before,
          "reload: header ADOPTED, not re-allocated (no orphaned tree, no leak)");

    oc.len = 0; oc.data = NULL; ok.len = 0; ok.data = NULL;
    CHECK(ngx_autocert_alpn_get(new_zone, &d, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &c) && eq(&ok, &k),
          "reload: in-flight tls-alpn-01 cert still served after reload");

    CHECK(ngx_autocert_alpn_busy(new_zone, &d),
          "reload: a publication owned by this process is busy");
    CHECK(!ngx_autocert_alpn_busy(new_zone, &other),
          "reload: an unrelated key is available");
    CHECK(ngx_autocert_alpn_remove(new_zone, &d) == NGX_OK,
          "reload: unowned removal is idempotent on an owned pair");
    CHECK(ngx_autocert_alpn_set(new_zone, &d, &replacement, &new_key) == NGX_BUSY,
          "reload: test seeding respects a live owner");

    /* A synthetic writer from another process owns the inherited pair.
     * The link-time wrapper above supplies every liveness result locally. */
    node = test_alpn_lookup(sh_after, &d, ngx_crc32_long(d.data, d.len));
    if (node == NULL) {
        CHECK(0, "reload: live node retained for the owner checks");
        ngx_autocert_test_zone_destroy();
        return;
    }
    owner_probe_pid = ngx_pid == 2 ? 3 : 2;
    node->owner_pid = owner_probe_pid;
    /* No incarnation, as an older version published it: only the probe counts. */
    original = (uint32_t) original;
    node->publication = original;
    CHECK(ngx_autocert_alpn_busy(new_zone, &d) && owner_probe_calls == 1,
          "reload: a known live owner holds its key");
    CHECK(ngx_autocert_alpn_release(new_zone, &d, original) == NGX_DECLINED,
          "reload: the right ID from the wrong process cannot remove a pair");

    owner_probe_error = NGX_EPERM;
    CHECK(ngx_autocert_alpn_publish(new_zone, &d, &replacement, &new_key,
                                  &current) == NGX_BUSY && current == 0,
          "reload: inconclusive liveness refuses publication without an ID");
    CHECK(ngx_autocert_alpn_get(new_zone, &d, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &c) && eq(&ok, &k),
          "reload: refusal keeps the original cert and key");

    owner_probe_error = NGX_ESRCH;
    CHECK(!ngx_autocert_alpn_busy(new_zone, &d),
          "reload: a confirmed dead owner leaves its key available");
    CHECK(ngx_autocert_alpn_publish(new_zone, &d, &replacement, &new_key,
                                  &current) == NGX_OK && current != original,
          "reload: recovery publishes the new pair with a different ID");
    CHECK(ngx_autocert_alpn_release(old, &d, original) == NGX_DECLINED,
          "reload: a stale publication ID cannot remove the current pair");
    CHECK(ngx_autocert_alpn_get(new_zone, &d, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &replacement) && eq(&ok, &new_key),
          "reload: the replacement cert and key remain available");
    CHECK(ngx_autocert_alpn_release(new_zone, &d, 0) == NGX_ERROR,
          "reload: zero is an invalid publication ID");
    CHECK(ngx_autocert_alpn_release(new_zone, &d, current) == NGX_OK,
          "reload: matching process and ID release the pair");
    CHECK(ngx_autocert_alpn_release(new_zone, &d, current) == NGX_DECLINED,
          "reload: releasing an absent publication has no effect");
    CHECK(ngx_autocert_alpn_get(new_zone, &d, pool, &oc, &ok) == NGX_DECLINED,
          "reload: successful release removes the current pair");
    current = 0;
    CHECK(ngx_autocert_alpn_publish(new_zone, &d, &empty, &new_key, &current)
          == NGX_ERROR && current == 0,
          "reload: a malformed pair does not return a publication ID");

    sh_after->last_publication = 0xfffffffe;
    CHECK(ngx_autocert_alpn_publish(new_zone, &d, &c, &k, &current) == NGX_OK
          && (uint32_t) current == 0xffffffff,
          "reload: final representable ID succeeds");
    CHECK(ngx_autocert_alpn_release(new_zone, &d, current) == NGX_OK,
          "reload: final representable ID can be released");
    original = current;
    CHECK(ngx_autocert_alpn_publish(new_zone, &d, &c, &k, &current) == NGX_ERROR
          && current == original && sh_after->last_publication == 0xffffffff,
          "reload: publication IDs never wrap");
    CHECK(ngx_autocert_alpn_set(new_zone, &d, &c, &k) == NGX_OK,
          "reload: test seeding needs no publication ID");

    ngx_autocert_test_zone_destroy();
}


/* A live process, and the incarnation it reads for itself. */
static pid_t
live_process(uint32_t *incarnation)
{
    int    fd[2];
    pid_t  pid;

    if (pipe(fd) == -1) {
        return -1;
    }
    pid = fork();
    if (pid == 0) {
        *incarnation = ngx_autocert_requests_incarnation();
        if (write(fd[1], incarnation, sizeof(*incarnation)) == -1) {
            _exit(1);
        }
        for ( ;; ) {
            pause();
        }
    }
    close(fd[1]);
    if (pid > 0
        && read(fd[0], incarnation, sizeof(*incarnation))
           != (ssize_t) sizeof(*incarnation))
    {
        *incarnation = 0;
    }
    close(fd[0]);
    return pid;
}


static void
test_owner_incarnation(void)
{
    ngx_shm_zone_t            *zone;
    ngx_autocert_alpn_node_t  *node;
    ngx_autocert_alpn_sh_t    *sh;
    ngx_str_t                  d = S("recycled.example.com");
    ngx_str_t                  c = S("first cert"), k = S("first key");
    ngx_str_t                  c2 = S("second cert"), k2 = S("second key");
    ngx_str_t                  oc, ok;
    uint32_t                   own, right = 0, other;
    uint64_t                   id = 0, next = 0;
    pid_t                      live;

    zone = ngx_autocert_test_zone_create();
    live = live_process(&right);
    if (zone == NULL || live <= 0
        || ngx_autocert_alpn_init_zone(zone, NULL) != NGX_OK
        || ngx_autocert_alpn_publish(zone, &d, &c, &k, &id) != NGX_OK)
    {
        CHECK(0, "incarnation: prepare fixture");
        if (live > 0) {
            (void) __real_kill(live, SIGKILL);
            (void) waitpid(live, NULL, 0);
        }
        return;
    }
    sh = ((ngx_slab_pool_t *) zone->shm.addr)->data;
    node = test_alpn_lookup(sh, &d, ngx_crc32_long(d.data, d.len));
    own = ngx_autocert_requests_incarnation();

    CHECK(own != 0 && right != 0,
          "incarnation: known for us and for the live process");
    CHECK(id == (((uint64_t) own << 32) | 1) && node->publication == id
          && sh->last_publication == 1,
          "incarnation: high half of the ID, over a plain counter");

    /* The same PID, published by an earlier process. */
    other = own % 0x7fffffff + 1;
    CHECK(ngx_autocert_alpn_busy(zone, &d),
          "incarnation: our own pair is busy");
    node->publication = 1;
    CHECK(ngx_autocert_alpn_busy(zone, &d),
          "incarnation: an untagged pair with our PID is busy");
    node->publication = ((uint64_t) other << 32) | 1;
    CHECK(!ngx_autocert_alpn_busy(zone, &d),
          "incarnation: our PID with another incarnation is not busy");

    owner_probe_pid = live;
    owner_probe_error = 0;
    node->owner_pid = live;
    node->publication = ((uint64_t) right << 32) | 1;
    CHECK(ngx_autocert_alpn_busy(zone, &d)
          && ngx_autocert_alpn_publish(zone, &d, &c2, &k2, &next) == NGX_BUSY,
          "incarnation: a live owner keeps its pair");
    owner_probe_error = NGX_EPERM;
    CHECK(ngx_autocert_alpn_busy(zone, &d),
          "incarnation: a live owner of another user keeps its pair");
    owner_probe_error = 0;
    node->publication = 1;
    CHECK(ngx_autocert_alpn_busy(zone, &d)
          && ngx_autocert_alpn_publish(zone, &d, &c2, &k2, &next) == NGX_BUSY
          && next == 0,
          "incarnation: an untagged pair of a live PID is kept");

    other = right % 0x7fffffff + 1;
    node->publication = ((uint64_t) other << 32) | 1;
    CHECK(!ngx_autocert_alpn_busy(zone, &d),
          "incarnation: a recycled PID leaves the key available");
    CHECK(ngx_autocert_alpn_publish(zone, &d, &c2, &k2, &next) == NGX_OK
          && next == (((uint64_t) own << 32) | 2) && node->owner_pid == ngx_pid,
          "incarnation: the pair of a recycled PID is replaced");
    oc.len = 0; oc.data = NULL; ok.len = 0; ok.data = NULL;
    CHECK(ngx_autocert_alpn_get(zone, &d, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &c2) && eq(&ok, &k2),
          "incarnation: the new pair is served");
    CHECK(ngx_autocert_alpn_release(zone, &d, 2) == NGX_DECLINED
          && ngx_autocert_alpn_release(zone, &d, next) == NGX_OK,
          "incarnation: release needs the whole ID");

    (void) __real_kill(live, SIGKILL);
    (void) waitpid(live, NULL, 0);
    ngx_autocert_test_zone_destroy();
}


/* The mark of a strict order belongs to one publication: only its owner sets
 * it, and every way of replacing or removing the pair drops it. */
static void
test_strict(void)
{
    ngx_shm_zone_t            *zone;
    ngx_autocert_alpn_node_t  *node;
    ngx_str_t                  d = S("strict.example.com");
    ngx_str_t                  other = S("other.example.com");
    ngx_str_t                  c = S("first cert"), k = S("first key");
    ngx_str_t                  c2 = S("second cert"), k2 = S("second key");
    ngx_str_t                  empty = ngx_null_string, oc, ok, longest;
    u_char                     big[NGX_AUTOCERT_ALPN_DOMAIN_MAX + 1];
    uint64_t                   id = 0, next = 0, seen;

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL || ngx_autocert_alpn_init_zone(zone, NULL) != NGX_OK
        || ngx_autocert_alpn_publish(zone, &other, &c, &k, &next) != NGX_OK
        || ngx_autocert_alpn_publish(zone, &d, &c, &k, &id) != NGX_OK)
    {
        CHECK(0, "strict: prepare fixture");
        return;
    }
    node = test_alpn_lookup(((ngx_slab_pool_t *) zone->shm.addr)->data, &d,
                            ngx_crc32_long(d.data, d.len));

    CHECK(!ngx_autocert_alpn_strict(zone, &d),
          "strict: a published pair is not strict");
    CHECK(ngx_autocert_alpn_restrict(zone, &d, id + 1) == NGX_DECLINED
          && ngx_autocert_alpn_restrict(zone, &d, next) == NGX_DECLINED
          && !ngx_autocert_alpn_strict(zone, &d),
          "strict: a wrong publication changes nothing");
    node->owner_pid = ngx_pid + 1;
    CHECK(ngx_autocert_alpn_restrict(zone, &d, id) == NGX_DECLINED
          && !ngx_autocert_alpn_strict(zone, &d),
          "strict: the pair of another process is left alone");
    node->owner_pid = ngx_pid;

    seen = node->publication;
    CHECK(ngx_autocert_alpn_restrict(zone, &d, id) == NGX_OK
          && ngx_autocert_alpn_strict(zone, &d),
          "strict: the owner restricts its pair");
    CHECK(ngx_autocert_alpn_restrict(zone, &d, id) == NGX_OK
          && ngx_autocert_alpn_strict(zone, &d) && node->publication == seen,
          "strict: restricting twice is harmless");
    CHECK(!ngx_autocert_alpn_strict(zone, &other),
          "strict: another domain is not affected");
    oc = empty;
    ok = empty;
    CHECK(ngx_autocert_alpn_get(zone, &d, pool, &oc, &ok) == NGX_OK
          && eq(&oc, &c) && eq(&ok, &k),
          "strict: the pair can still be read");

    /* Replaced in place: the old owner is gone. */
    node->owner_pid = 0;
    CHECK(ngx_autocert_alpn_publish(zone, &d, &c2, &k2, &next) == NGX_OK
          && next != id && !ngx_autocert_alpn_strict(zone, &d),
          "strict: a replaced entry is not strict");
    CHECK(ngx_autocert_alpn_restrict(zone, &d, id) == NGX_DECLINED
          && !ngx_autocert_alpn_strict(zone, &d),
          "strict: the replaced publication cannot restrict the new pair");

    /* Released and published again, in a block that held a strict entry. */
    CHECK(ngx_autocert_alpn_restrict(zone, &d, next) == NGX_OK
          && ngx_autocert_alpn_release(zone, &d, next) == NGX_OK
          && !ngx_autocert_alpn_strict(zone, &d)
          && ngx_autocert_alpn_restrict(zone, &d, next) == NGX_DECLINED,
          "strict: a released entry is absent");
    CHECK(ngx_autocert_alpn_publish(zone, &d, &c, &k, &id) == NGX_OK
          && !ngx_autocert_alpn_strict(zone, &d),
          "strict: a new entry is not strict");

    /* A pair seeded without an owner has publication 0. */
    CHECK(ngx_autocert_alpn_release(zone, &d, id) == NGX_OK
          && ngx_autocert_alpn_set(zone, &d, &c, &k) == NGX_OK
          && ngx_autocert_alpn_restrict(zone, &d, 0) == NGX_ERROR
          && !ngx_autocert_alpn_strict(zone, &d),
          "strict: an unowned pair cannot be restricted");

    ngx_memset(big, 'a', sizeof(big));
    longest = SL(big, sizeof(big));
    CHECK(ngx_autocert_alpn_restrict(zone, &empty, id) == NGX_ERROR
          && ngx_autocert_alpn_restrict(zone, &longest, id) == NGX_ERROR
          && !ngx_autocert_alpn_strict(zone, &empty)
          && !ngx_autocert_alpn_strict(zone, &longest),
          "strict: bounds");

    ngx_autocert_test_zone_destroy();
}


int
main(void)
{
    ngx_shm_zone_t  *zone;

    ngx_time_init();
    ngx_autocert_test_globals();   /* pid + pagesize + cacheline + slab sizes */

    if (ngx_crc32_table_init() != NGX_OK) {
        fprintf(stderr, "FAIL: crc32 table init\n");
        return 2;
    }

    pool = ngx_create_pool(16 * 1024, &test_log);
    if (pool == NULL) {
        fprintf(stderr, "FAIL: pool\n");
        return 2;
    }

    zone = ngx_autocert_test_zone_create();
    if (zone == NULL) {
        fprintf(stderr, "FAIL: slab zone create\n");
        return 2;
    }

    if (ngx_autocert_alpn_init_zone(zone, NULL) != NGX_OK) {
        fprintf(stderr, "FAIL: alpn init zone\n");
        return 2;
    }

    test_roundtrip(zone);
    test_identifier_keys(zone);
    test_replace(zone);
    test_remove(zone);
    test_allocation_boundary(zone, 0, 0, 1, 1, NGX_ERROR,
                             "first allocation fails");
    test_allocation_boundary(zone, 1, 0, 0, 1, NGX_OK, "replacement fits");
    test_allocation_boundary(zone, 2, 0, 0, 2, NGX_OK,
                             "replacement grows twice to the size limits");
    test_allocation_boundary(zone, 2, 0, 2, 2, NGX_ERROR,
                             "growth allocation fails");
    test_allocation_boundary(zone, 0, 1, 0, 1, NGX_DECLINED, "removal");
    test_bounds(zone);
    test_three_and_collision(zone);
    test_remove_wipes_key(zone);

    ngx_autocert_test_zone_destroy();

    test_reload_preserves_certs();   /* owns its own zone */
    test_owner_incarnation();        /* likewise */
    test_strict();                   /* likewise */

    ngx_destroy_pool(pool);

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
    return 0;
}
