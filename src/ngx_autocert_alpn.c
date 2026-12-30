/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_alpn — shared-memory tls-alpn-01 challenge certificate store
 * (M10b). See the header for the contract. An rbtree of domain->{cert,key} PEM
 * in a slab zone, keyed by crc32(domain) with the full domain compared on
 * collision. Structurally a sibling of ngx_autocert_challenge with a two-part
 * value instead of one.
 *
 * Key contract: the domain is matched byte-exact and case-SENSITIVELY (set /
 * remove / get all crc32 + ngx_memcmp the raw bytes). Callers must pass an
 * already-normalised name — the serve path lower-cases the SNI before lookup
 * and issuance lower-cases the configured names, so a stored lower-case key is
 * always found. A caller that keyed on a mixed-case name would silently miss.
 */

#include <ngx_config.h>

#include "ngx_autocert_alpn.h"
#include "ngx_autocert_ident.h"
#include "ngx_autocert_requests.h"
#include "ngx_http_autocert_crypto.h"


static ngx_autocert_alpn_node_t *ngx_autocert_alpn_lookup(
    ngx_autocert_alpn_sh_t *sh, ngx_str_t *domain, uint32_t hash);


ngx_str_t
ngx_autocert_alpn_name(const ngx_str_t *identifier, u_char *buf)
{
    static const u_char  hex[] = "0123456789abcdef";

    struct in6_addr  v6;
    uint32_t         v4;
    ngx_uint_t       i;
    u_char          *p, byte;
    ngx_str_t        name;

    switch (ngx_autocert_str_is_ip(identifier, &v6)) {
    case AF_INET:
        v4 = ntohl(ngx_inet_addr(identifier->data, identifier->len));
        p = ngx_sprintf(buf, "%ud.%ud.%ud.%ud.in-addr.arpa", v4 & 0xff,
                        (v4 >> 8) & 0xff, (v4 >> 16) & 0xff, v4 >> 24);
        break;

    case AF_INET6:
        p = buf;
        for (i = sizeof(v6.s6_addr); i > 0; i--) {
            byte = v6.s6_addr[i - 1];
            *p++ = hex[byte & 0x0f];
            *p++ = '.';
            *p++ = hex[byte >> 4];
            *p++ = '.';
        }
        p = ngx_cpymem(p, "ip6.arpa", sizeof("ip6.arpa") - 1);
        break;

    default:
        return *identifier;
    }

    name.data = buf;
    name.len = p - buf;
    return name;
}


ngx_uint_t
ngx_autocert_alpn_name_equal(const ngx_str_t *a, const ngx_str_t *b)
{
    ngx_str_t  a_name, b_name;
    u_char     a_reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];
    u_char     b_reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];

    a_name = ngx_autocert_alpn_name(a, a_reverse);
    b_name = ngx_autocert_alpn_name(b, b_reverse);

    return a_name.len == b_name.len
           && ngx_memcmp(a_name.data, b_name.data, a_name.len) == 0;
}


/*
 * rbtree insert ordering: by node->key (crc32) then domain length then the
 * domain bytes — matching ngx_autocert_alpn_lookup() exactly. A custom insert
 * is required because the node is NOT an ngx_str_node_t (the domain is stored
 * inline, not as an ngx_str_t member), so ngx_str_rbtree_insert_value would
 * misread it.
 */
static void
ngx_autocert_alpn_insert_value(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_rbtree_node_t         **p;
    ngx_autocert_alpn_node_t   *an, *ant;

    for ( ;; ) {
        if (node->key != temp->key) {
            p = (node->key < temp->key) ? &temp->left : &temp->right;

        } else {
            an = (ngx_autocert_alpn_node_t *) node;
            ant = (ngx_autocert_alpn_node_t *) temp;

            if (an->domain_len != ant->domain_len) {
                p = (an->domain_len < ant->domain_len) ? &temp->left
                                                       : &temp->right;
            } else {
                p = (ngx_memcmp(an->domain, ant->domain, an->domain_len) < 0)
                    ? &temp->left : &temp->right;
            }
        }

        if (*p == sentinel) {
            break;
        }
        temp = *p;
    }

    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


ngx_int_t
ngx_autocert_alpn_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_slab_pool_t         *shpool;
    ngx_autocert_alpn_sh_t  *sh;

    (void)
        data; /* unused: the inherited header lives in the arena, see below */

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    /*
     * Inherit the previous incarnation's tree across reload (noreuse off).
     *
     * The test is `shpool->data`, NOT `shm.exists`: nginx's zone-REUSE path
     * (ngx_cycle.c) copies the old mapping's shm.addr onto the new cycle's zone
     * and calls init() WITHOUT setting shm.exists — that flag only covers the
     * platform/named-shm case and is always 0 here on Linux. Keying off it
     * re-allocated a fresh header on EVERY reload, orphaning the whole tree
     * (and leaking the old header into the slab). The arena itself is never
     * re-inited on that path, so a non-NULL shpool->data is the reliable reuse
     * signal.
     *
     * Concretely: without this, an `nginx -s reload` (logrotate, any config
     * change) during an in-flight order dropped the tls-alpn-01 challenge cert,
     * the CA's validation handshake then found nothing, and the order failed.
     * `data` (the old zone's) is unused: this header lives at shpool->data,
     * while shm_zone->data carries amcf for the module's own use.
     */
    if (shpool->data != NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                       "autocert: alpn zone inherited from old cycle");
        return NGX_OK;
    }

    sh = ngx_slab_alloc(shpool, sizeof(ngx_autocert_alpn_sh_t));
    if (sh == NULL) {
        return NGX_ERROR;
    }

    shpool->data = sh;
    sh->last_publication = 0;

    ngx_rbtree_init(&sh->rbtree, &sh->sentinel,
                    ngx_autocert_alpn_insert_value);

    ngx_log_debug0(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                   "autocert: alpn zone initialized");

    return NGX_OK;
}


static ngx_autocert_alpn_node_t *
ngx_autocert_alpn_lookup(ngx_autocert_alpn_sh_t *sh, ngx_str_t *domain,
    uint32_t hash)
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

        /* hash == node->key: compare the full domain (length then bytes). */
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


/* A different certificate store lock on reload can let two drivers share
 * this zone. Keep a published pair whenever its owner might still need it. */
static ngx_uint_t
ngx_autocert_alpn_owner_busy(ngx_pid_t owner, uint64_t publication)
{
    /* The high half is the owner's incarnation, 0 in a pair that an older
     * version published. */
    return owner != 0
           && !ngx_autocert_requests_owner_gone(owner,
                                                (uint32_t) (publication >> 32));
}


ngx_uint_t
ngx_autocert_alpn_busy(ngx_shm_zone_t *shm_zone, ngx_str_t *domain)
{
    ngx_slab_pool_t          *shpool;
    ngx_autocert_alpn_node_t  *an;
    ngx_pid_t                owner;
    uint32_t                 hash;
    uint64_t                 publication;

    if (domain->len == 0 || domain->len > NGX_AUTOCERT_ALPN_DOMAIN_MAX) {
        return 0;
    }

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    hash = ngx_crc32_long(domain->data, domain->len);

    ngx_shmtx_lock(&shpool->mutex);
    an = ngx_autocert_alpn_lookup(shpool->data, domain, hash);
    owner = an == NULL ? 0 : an->owner_pid;
    publication = an == NULL ? 0 : an->publication;
    ngx_shmtx_unlock(&shpool->mutex);

    return ngx_autocert_alpn_owner_busy(owner, publication);
}


static ngx_int_t
ngx_autocert_alpn_store(ngx_shm_zone_t *shm_zone, ngx_str_t *domain,
    ngx_str_t *cert, ngx_str_t *key, uint64_t *publication)
{
    ngx_slab_pool_t           *shpool;
    ngx_autocert_alpn_sh_t    *sh;
    ngx_autocert_alpn_node_t  *an;
    uint32_t                   hash, incarnation;
    u_char                    *cp, *kp;

    if (domain->len == 0 || domain->len > NGX_AUTOCERT_ALPN_DOMAIN_MAX
        || cert->len == 0 || cert->len > NGX_AUTOCERT_ALPN_CERT_MAX
        || key->len == 0 || key->len > NGX_AUTOCERT_ALPN_KEY_MAX)
    {
        ngx_log_debug3(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                       "autocert: alpn set rejected bounds domain len %uz "
                       "cert len %uz key len %uz",
                       domain->len, cert->len, key->len);
        return NGX_ERROR;
    }

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    sh = shpool->data;
    hash = ngx_crc32_long(domain->data, domain->len);

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                   "autocert: alpn set \"%V\" cert %uz bytes key %uz bytes",
                   domain, cert->len, key->len);

    incarnation = publication != NULL ? ngx_autocert_requests_incarnation() : 0;

    ngx_shmtx_lock(&shpool->mutex);

    an = ngx_autocert_alpn_lookup(sh, domain, hash);
    if (an != NULL
        && ngx_autocert_alpn_owner_busy(an->owner_pid, an->publication))
    {
        ngx_shmtx_unlock(&shpool->mutex);
        return NGX_BUSY;
    }
    if (publication != NULL && sh->last_publication >= 0xffffffff) {
        ngx_shmtx_unlock(&shpool->mutex);
        return NGX_ERROR;
    }

    if (an != NULL) {
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                       "autocert: alpn set \"%V\" replacing existing node",
                       domain);

        /* Replace the value in place. Allocate both new blobs before freeing
         * the old ones so a mid-way OOM leaves the existing pair intact. */
        cp = ngx_slab_alloc_locked(shpool, cert->len);
        if (cp == NULL) {
            ngx_shmtx_unlock(&shpool->mutex);
            return NGX_ERROR;
        }
        kp = ngx_slab_alloc_locked(shpool, key->len);
        if (kp == NULL) {
            ngx_slab_free_locked(shpool, cp);
            ngx_shmtx_unlock(&shpool->mutex);
            return NGX_ERROR;
        }
        ngx_memcpy(cp, cert->data, cert->len);
        ngx_memcpy(kp, key->data, key->len);
        ngx_slab_free_locked(shpool, an->cert.data);
        /* The superseded challenge key returns to the slab arena, where the
         * next allocation of that size would read it back. Wipe before free;
         * an->key is reassigned immediately below. */
        ngx_http_autocert_cleanse(&an->key);
        ngx_slab_free_locked(shpool, an->key.data);
        an->cert.data = cp;
        an->cert.len = cert->len;
        an->key.data = kp;
        an->key.len = key->len;
        goto published;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                   "autocert: alpn set \"%V\" inserting new node", domain);

    /* New node: header + inline domain bytes, plus the two value blobs. */
    an = ngx_slab_alloc_locked(shpool,
             offsetof(ngx_autocert_alpn_node_t, domain) + domain->len);
    if (an == NULL) {
        ngx_shmtx_unlock(&shpool->mutex);
        return NGX_ERROR;
    }

    cp = ngx_slab_alloc_locked(shpool, cert->len);
    if (cp == NULL) {
        ngx_slab_free_locked(shpool, an);
        ngx_shmtx_unlock(&shpool->mutex);
        return NGX_ERROR;
    }

    kp = ngx_slab_alloc_locked(shpool, key->len);
    if (kp == NULL) {
        ngx_slab_free_locked(shpool, cp);
        ngx_slab_free_locked(shpool, an);
        ngx_shmtx_unlock(&shpool->mutex);
        return NGX_ERROR;
    }

    an->node.key = hash;
    an->domain_len = (u_short) domain->len;
    ngx_memcpy(an->domain, domain->data, domain->len);
    ngx_memcpy(cp, cert->data, cert->len);
    ngx_memcpy(kp, key->data, key->len);
    an->cert.data = cp;
    an->cert.len = cert->len;
    an->key.data = kp;
    an->key.len = key->len;

    ngx_rbtree_insert(&sh->rbtree, &an->node);

published:

    an->strict = 0;

    if (publication == NULL) {
        an->owner_pid = 0;
        an->publication = 0;
    } else {
        an->owner_pid = ngx_pid;
        an->publication = ((uint64_t) incarnation << 32)
                          | ++sh->last_publication;
        *publication = an->publication;
    }

    ngx_shmtx_unlock(&shpool->mutex);
    return NGX_OK;
}


ngx_int_t
ngx_autocert_alpn_set(ngx_shm_zone_t *shm_zone, ngx_str_t *domain,
    ngx_str_t *cert, ngx_str_t *key)
{
    return ngx_autocert_alpn_store(shm_zone, domain, cert, key, NULL);
}


ngx_int_t
ngx_autocert_alpn_publish(ngx_shm_zone_t *shm_zone, ngx_str_t *domain,
    ngx_str_t *cert, ngx_str_t *key, uint64_t *publication)
{
    if (publication == NULL) {
        return NGX_ERROR;
    }

    return ngx_autocert_alpn_store(shm_zone, domain, cert, key, publication);
}


ngx_int_t
ngx_autocert_alpn_publish_answer(ngx_shm_zone_t *zone, ngx_str_t *identifier,
    ngx_str_t *keyauth, ngx_log_t *log, uint64_t *publication)
{
    EVP_PKEY    *key;
    X509        *cert;
    ngx_pool_t  *tmp;
    ngx_str_t    name, cert_pem, key_pem;
    ngx_int_t    rc = NGX_ERROR;
    u_char       reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];

    /* Null so the cleanse at `done:` is safe on the paths that jump there
     * before key_to_pem has filled it in. */
    ngx_str_null(&key_pem);

    if (zone == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: tls-alpn-01 selected but no ALPN store");
        return NGX_ERROR;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, log, 0,
                   "autocert: publishing tls-alpn-01 challenge for \"%V\"",
                   identifier);

    tmp = ngx_create_pool(4096, log);
    if (tmp == NULL) {
        return NGX_ERROR;
    }

    /* Ephemeral tls-alpn-01 challenge cert: always EC, independent of the
     * certificate key type the order will request. */
    key = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P384);
    if (key == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: tls-alpn-01 challenge key generation failed");
        goto done;
    }

    cert = ngx_http_autocert_acme_tls_cert(key, identifier, keyauth);
    if (cert == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: tls-alpn-01 challenge cert build failed");
        goto done_key;
    }

    if (ngx_http_autocert_cert_to_pem(tmp, cert, &cert_pem) != NGX_OK
        || ngx_http_autocert_key_to_pem(tmp, key, &key_pem) != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: could not encode tls-alpn-01 challenge cert");
        X509_free(cert);
        goto done_key;
    }

    name = ngx_autocert_alpn_name(identifier, reverse);
    rc = ngx_autocert_alpn_publish(zone, &name, &cert_pem, &key_pem,
                                   publication);
    if (rc == NGX_OK) {
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, log, 0,
                       "autocert: published tls-alpn-01 challenge for \"%V\"",
                       identifier);
    } else if (rc == NGX_BUSY) {
        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "autocert: tls-alpn-01 challenge for \"%V\" already live",
                      identifier);
    } else {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: could not publish tls-alpn-01 challenge cert");
    }

    X509_free(cert);

done_key:

    ngx_http_autocert_key_free(key);

done:

    /* The throwaway challenge key PEM: the slab store now owns its own copy
     * (or publication failed), so this scratch copy is dead on every path.
     * ngx_destroy_pool() would return it unwiped. cert_pem is public. */
    ngx_http_autocert_cleanse(&key_pem);

    ngx_destroy_pool(tmp);
    return rc;
}

static ngx_int_t
ngx_autocert_alpn_delete(ngx_shm_zone_t *shm_zone, ngx_str_t *domain,
    uint64_t publication)
{
    ngx_slab_pool_t           *shpool;
    ngx_autocert_alpn_sh_t    *sh;
    ngx_autocert_alpn_node_t  *an;
    uint32_t                   hash;

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    sh = shpool->data;
    hash = ngx_crc32_long(domain->data, domain->len);

    ngx_shmtx_lock(&shpool->mutex);

    an = ngx_autocert_alpn_lookup(sh, domain, hash);
    if (an == NULL || an->publication != publication
        || (publication != 0 && an->owner_pid != ngx_pid))
    {
        ngx_shmtx_unlock(&shpool->mutex);
        return NGX_DECLINED;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                   "autocert: alpn remove \"%V\" found, deleting", domain);
    ngx_rbtree_delete(&sh->rbtree, &an->node);
    ngx_slab_free_locked(shpool, an->cert.data);
    /* The challenge key must not go back to the slab readable. */
    ngx_http_autocert_cleanse(&an->key);
    ngx_slab_free_locked(shpool, an->key.data);
    ngx_slab_free_locked(shpool, an);

    ngx_shmtx_unlock(&shpool->mutex);
    return NGX_OK;
}


ngx_int_t
ngx_autocert_alpn_remove(ngx_shm_zone_t *shm_zone, ngx_str_t *domain)
{
    if (domain->len != 0 && domain->len <= NGX_AUTOCERT_ALPN_DOMAIN_MAX) {
        (void) ngx_autocert_alpn_delete(shm_zone, domain, 0);
    }

    return NGX_OK;
}


ngx_int_t
ngx_autocert_alpn_release(ngx_shm_zone_t *shm_zone, ngx_str_t *domain,
    uint64_t publication)
{
    if (domain->len == 0 || domain->len > NGX_AUTOCERT_ALPN_DOMAIN_MAX
        || publication == 0)
    {
        return NGX_ERROR;
    }

    return ngx_autocert_alpn_delete(shm_zone, domain, publication);
}


ngx_int_t
ngx_autocert_alpn_restrict(ngx_shm_zone_t *shm_zone, ngx_str_t *domain,
    uint64_t publication)
{
    ngx_slab_pool_t           *shpool;
    ngx_autocert_alpn_node_t  *an;
    uint32_t                   hash;
    ngx_int_t                  rc;

    if (domain->len == 0 || domain->len > NGX_AUTOCERT_ALPN_DOMAIN_MAX
        || publication == 0)
    {
        return NGX_ERROR;
    }

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    hash = ngx_crc32_long(domain->data, domain->len);
    rc = NGX_DECLINED;

    ngx_shmtx_lock(&shpool->mutex);

    an = ngx_autocert_alpn_lookup(shpool->data, domain, hash);
    if (an != NULL && an->publication == publication
        && an->owner_pid == ngx_pid)
    {
        an->strict = 1;
        rc = NGX_OK;
    }

    ngx_shmtx_unlock(&shpool->mutex);

    return rc;
}


ngx_uint_t
ngx_autocert_alpn_strict(ngx_shm_zone_t *shm_zone, ngx_str_t *domain)
{
    ngx_slab_pool_t           *shpool;
    ngx_autocert_alpn_node_t  *an;
    uint32_t                   hash;
    ngx_uint_t                 strict;

    if (domain->len == 0 || domain->len > NGX_AUTOCERT_ALPN_DOMAIN_MAX) {
        return 0;
    }

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    hash = ngx_crc32_long(domain->data, domain->len);

    ngx_shmtx_lock(&shpool->mutex);
    an = ngx_autocert_alpn_lookup(shpool->data, domain, hash);
    strict = an != NULL && an->strict;
    ngx_shmtx_unlock(&shpool->mutex);

    return strict;
}


ngx_int_t
ngx_autocert_alpn_get(ngx_shm_zone_t *shm_zone, ngx_str_t *domain,
    ngx_pool_t *pool, ngx_str_t *cert, ngx_str_t *key)
{
    ngx_slab_pool_t  *shpool;
    uint32_t          hash;
    ngx_uint_t        pass;
    size_t            capacity, size, cert_len;
    u_char           *cp;

    if (domain->len == 0 || domain->len > NGX_AUTOCERT_ALPN_DOMAIN_MAX) {
        ngx_log_debug1(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                       "autocert: alpn get rejected bounds domain len %uz",
                       domain->len);
        return NGX_DECLINED;
    }

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    hash = ngx_crc32_long(domain->data, domain->len);
    capacity = 0;
    size = 0;
    cert_len = 0;
    cp = NULL;

    /* Size the first allocation to the stored pair. If it grows before
     * the copy, the store's size limits bound the second allocation even
     * if it grows again. Each allocation is followed by a fresh lookup. */
    for (pass = 0; pass < 3; pass++) {
        if (pass != 0) {
            capacity = (pass == 1) ? size
                       : NGX_AUTOCERT_ALPN_CERT_MAX + NGX_AUTOCERT_ALPN_KEY_MAX;
            cp = ngx_pnalloc(pool, capacity);
            if (cp == NULL) {
                return NGX_ERROR;
            }
        }

        ngx_shmtx_lock(&shpool->mutex);
        {
            ngx_autocert_alpn_node_t  *an;

            an = ngx_autocert_alpn_lookup(shpool->data, domain, hash);
            size = 0;
            if (an != NULL) {
                cert_len = an->cert.len;
                size = cert_len + an->key.len;
                if (cp != NULL && size <= capacity) {
                    ngx_memcpy(cp, an->cert.data, cert_len);
                    ngx_memcpy(cp + cert_len, an->key.data, an->key.len);
                }
            }
        }
        ngx_shmtx_unlock(&shpool->mutex);

        if (size == 0) {
            ngx_log_debug1(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                           "autocert: alpn get \"%V\" miss", domain);
            return NGX_DECLINED;
        }

        if (pass == 0) {
            ngx_log_debug2(NGX_LOG_DEBUG_CORE, shm_zone->shm.log, 0,
                           "autocert: alpn get \"%V\" hit, cert %uz bytes",
                           domain, cert_len);
        }

        if (size <= capacity) {
            cert->data = cp;
            cert->len = cert_len;
            key->data = cp + cert_len;
            key->len = size - cert_len;
            return NGX_OK;
        }
    }

    return NGX_ERROR;
}
