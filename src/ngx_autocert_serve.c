/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_serve — per-SNI certificate serving (M7).
 * See ngx_autocert_serve.h for the contract.
 */

#include <ngx_config.h>

#include "ngx_autocert_serve.h"
#include "ngx_autocert_alpn.h"
#include "ngx_http_autocert_crypto.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_requests.h"
#include "ngx_autocert_tls_caps.h"
/* per-worker per-second handshake cert-load cap */
#include "ngx_autocert_loadcap.h"
#include "ngx_autocert_pqdue.h"
#include "ngx_autocert_pqpolicy.h"
#include "ngx_autocert_ari.h"
#include "ngx_autocert_order.h"     /* NGX_AUTOCERT_ORDER_ALT_MAX */
#include "ngx_autocert_metrics.h"

#include <ngx_http_ssl_module.h>
#if (NGX_HTTP_V2)
#include <ngx_http_v2_module.h>
#endif
#if (NGX_HTTP_V3)
#include <ngx_http_v3.h>
#endif

#include <openssl/ec.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <fcntl.h>
#include <limits.h>
#if !(NGX_WIN32)
#include <sys/stat.h>
#endif


/* ALPN must preserve Angie's native ClientHello dispatcher from 1.11.
 * The separate early SNI gate still controls per-vhost PQC group policy. */
#if (NGX_AUTOCERT_HAVE_EARLY_SNI)                                            \
    || (defined(SSL_CLIENT_HELLO_SUCCESS) && defined(angie_version)          \
        && angie_version >= 1011000)
#define NGX_AUTOCERT_HAVE_NATIVE_CLIENT_HELLO  1
#endif


/*
 * The RFC 8737 application protocol the ACME validation client negotiates. We
 * select it (in the ALPN callback) and detect it (in the cert callback) to
 * decide whether to serve the challenge certificate instead of the real one.
 */
#define NGX_AUTOCERT_ACME_TLS_ALPN      "acme-tls/1"
#define NGX_AUTOCERT_ACME_TLS_ALPN_LEN  (sizeof(NGX_AUTOCERT_ACME_TLS_ALPN) - 1)

/*
 * VENDORED from src/http/modules/ngx_http_ssl_module.c (a private #define
 * there). Our ALPN callback replaces nginx's on autocert-enabled SSL_CTXs
 * (OpenSSL exposes no getter to chain to the original), so the normal-path
 * negotiation below must mirror nginx's advertised protocol set.
 * KEEP IN SYNC with nginx/angie.
 */
#define NGX_AUTOCERT_HTTP_ALPN_PROTOS   "\x08http/1.1\x08http/1.0\x08http/0.9"


/*
 * One cached certificate, keyed by SNI host. Configured names live for the
 * worker's life; runtime names have a bounded LRU. Refcounted OpenSSL objects
 * are handed to each connection's SSL via SSL_use_*. mtime/size/uniq are the
 * fullchain.pem mtime, size and inode/file-id observed at load, plus the
 * sub-second mtime and change time where stat reports them; a renewal
 * rewrites the files (M6b stores atomically), so a change in ANY of these
 * triggers a reload on the next handshake -- mtime alone is whole-second
 * resolution and blind to an atomic rename landing a same-second,
 * same-mtime file.
 */
/*
 * A log line that can repeat on every handshake or once a second is shown at
 * its level once per NGX_AUTOCERT_LOG_EVERY seconds, and at debug in between.
 * One stamp per message site; a cache slot has one for all its sites, so
 * `kind` keeps one failure from hiding another.
 */
#define NGX_AUTOCERT_LOG_EVERY  60

typedef struct {
    time_t      at;    /* when the line was last shown; 0: never */
    ngx_uint_t  kind;
} ngx_autocert_log_stamp_t;


/*
 * Dual-cert (Phase B): a name can have an EC and an RSA cert on disk at once
 * (different files in the same dir — see order.c). Each is loaded into its own
 * slot here and ALL present slots are installed on the SSL, so OpenSSL picks
 * the leaf matching the client's offered sigalgs/ciphers. Slot 0 = EC (legacy
 * flat files), slot 1 = RSA (.rsa. files). A slot with cert==NULL is simply
 * absent.
 */
#define NGX_AUTOCERT_SLOT_EC    0
#define NGX_AUTOCERT_SLOT_RSA   1
#define NGX_AUTOCERT_NSLOTS     2

typedef struct {
    X509 *cert; /* leaf; NULL when this variant not on disk */
    STACK_OF(X509)     *chain;       /* intermediates (may be empty) */
    EVP_PKEY           *key;
    time_t              mtime; /* this variant's fullchain mtime at load */
    off_t               size;  /* this variant's fullchain size at load */
    ngx_file_uniq_t      uniq; /* this variant's fullchain inode/file-id at
                                * load: mtime alone is
                                * whole-second resolution and unchanged by an
                                * atomic rename that happens to land a
                                * same-second, same-mtime file, so two
                                * renewals inside one second, or a rename that
                                * swaps in a different inode with a
                                * coincidentally equal mtime, left a stale
                                * cert served until the NEXT unrelated write
                                * nudged mtime. size+uniq widen the key so
                                * either change alone forces a reload; all
                                * three must match for "unchanged". */
#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
    long mtime_ns;                 /* its sub-second mtime and change time: */
    struct timespec ctim;          /* two writes within one second */
#endif
    /* Validity of this generation in seconds since 1970, parsed once at load
     * (ngx_autocert_slot_validity). not_after 0: never usable. */
    time_t              not_before;      /* the leaf */
    time_t              not_after;
    time_t              path_not_before; /* PQ: the leaf and every */
    time_t              path_not_after;  /* intermediate; classical: those a
                                          * client needs (slot_path) */
    ngx_uint_t          path_logged;     /* served with an ended path */
    unsigned            proof:1;         /* the leaf carries a verified MTC
                                          * proof instead of a signature */
} ngx_autocert_slot_t;

/*
 * Sentinel value for slot->uniq meaning "never loaded" (mirrors mtime's -1
 * sentinel below). ngx_file_uniq_t is unsigned on both platforms (ino_t is
 * unsigned in practice, uint64_t on win32), so no valid inode/file-id can
 * equal (ngx_file_uniq_t) -1 -- wrap-to-all-ones is exactly ~(uniq_t) 0. Used
 * together with mtime == -1, never alone, so a genuine file whose real uniq
 * happened to collide (impossible here, but see the comment above) still
 * reloads because the paired mtime sentinel does not match either.
 */
#define NGX_AUTOCERT_UNIQ_NEVER_LOADED   ((ngx_file_uniq_t) -1)

/*
 * PQC-10c: the PQ snapshot variants a name can hold, one per publisher file
 * name: index 0 is `standalone`, index n is `alternate-<n>` for n = 1 ..
 * NGX_AUTOCERT_ORDER_ALT_MAX (ngx_autocert_order_publish_pq()). No other
 * snapshot path is ever opened.
 */
#define NGX_AUTOCERT_PQ_NVARIANTS   (1 + NGX_AUTOCERT_ORDER_ALT_MAX)

typedef char ngx_autocert_variant_metrics_count[
    (NGX_AUTOCERT_HS_CERT_STANDALONE + NGX_AUTOCERT_PQ_NVARIANTS
     == NGX_AUTOCERT_HS_NCERTS) ? 1 : -1];

/* One PQ snapshot variant. Each is validated, adopted, kept, removed, purged
 * and backed off on its own: one variant's state never changes another's. */
typedef struct {
    ngx_autocert_slot_t slot;    /* ML-DSA generation and file identity */
    const ngx_autocert_mldsa_t *alg; /* of this generation's leaf key */
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    SSL_CREDENTIAL     *credential; /* same generation, with TAI properties */
#endif
    ngx_uint_t          cert_schemes; /* signature schemes: the whole path of
                                       * an annotated one, else the leaf */
    unsigned            mtc:1;   /* the leaf carries a proof, no signature */
    unsigned            proven:1;   /* fresh validation over hybrid TLS */
    time_t              seen_mtime; /* PQC-10b: identity of the last */
    off_t               seen_size;  /* snapshot file given a final */
    ngx_file_uniq_t     seen_uniq;  /* verdict (adopted or rejected) */
#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
    long                seen_mtime_ns; /* its sub-second mtime and */
    struct timespec     seen_ctime;    /* change time */
#endif
    /* its generation id; zeros: a file without one (version 1, malformed) */
    u_char              seen_generation[NGX_AUTOCERT_PQ_GENERATION_LEN];
    time_t              retry;   /* no file work before this time after a
                                  * transient failure */
    unsigned            backoff:3;  /* transient retry delay is
                                     * 2^backoff seconds */
} ngx_autocert_pq_variant_t;

typedef struct {
    ngx_str_node_t      sn;          /* {node (key=crc32), str=host}; first! */
    ngx_queue_t         queue;       /* runtime LRU; configured names pinned */
    ngx_queue_t         pq_queue;    /* sweep queue link while pq_queued */
    ngx_autocert_slot_t slots[NGX_AUTOCERT_NSLOTS];   /* EC, RSA */
    ngx_autocert_slot_t refused[NGX_AUTOCERT_NSLOTS];
                                 /* file identity only: the stored pair the
                                  * TLS library refused while slots[] worked */
    ngx_autocert_pq_variant_t  pq[NGX_AUTOCERT_PQ_NVARIANTS];  /* PQC-10c */
    u_char              pq_order[NGX_AUTOCERT_PQ_NVARIANTS];
                                 /* order of the next PQ scan: denied
                                  * variants first, the longest denied in
                                  * front (ngx_autocert_cache_pq_refresh) */
    time_t              checked; /* last time we stat()'d, coarse (all slots) */
    time_t              denied;  /* the second that set `deferred` */
    ngx_autocert_log_stamp_t  logged[NGX_AUTOCERT_NSLOTS];
                                 /* why the stored pair was last rejected */
    unsigned            runtime:1;
    unsigned            pq_checked:1; /* an admitted refresh under a PQ policy
                                       * paid the cold load; later refreshes
                                       * stat and reload the snapshots warm */
    unsigned            pq_owed:1; /* the load budget denied a read of a new
                                    * or changed snapshot variant; a later
                                    * admission pays a read
                                    * (ngx_autocert_cache_admit) */
    unsigned            pq_queued:1; /* linked for the expiry sweep
                                      * (ngx_autocert_cache_pq_sweep) */
    unsigned            pq_only:1; /* the last refresh was a PQ-only second,
                                    * so the next one is classical
                                    * (ngx_autocert_cache_admit) */
    unsigned            deferred:1; /* the handshake load budget denied this
                                     * name and it has not refreshed since. Set
                                     * on denial, cleared on a refresh; while
                                     * set, and from the second after `denied`
                                     * on, the name draws on the loadcap's
                                     * retry reserve, which a flood of
                                     * first-attempt names cannot touch. See
                                     * ngx_autocert_loadcap.h (FAIRNESS). */
    unsigned            no_answer:1; /* a stored pair could not be judged: a
                                      * read or an allocation failed. Never
                                      * cleared, for a one-time load. */
} ngx_autocert_cert_t;


/* Per-slot on-disk leaf names. Must match the store writer in order.c. */
static const char *ngx_autocert_slot_chain_name[NGX_AUTOCERT_NSLOTS] = {
    "/fullchain.pem", "/fullchain.rsa.pem"
};
static const char *ngx_autocert_slot_key_name[NGX_AUTOCERT_NSLOTS] = {
    "/privkey.pem", "/privkey.rsa.pem"
};


/* A managed server: the context it serves with and the names it answers to. */
typedef struct {
    SSL_CTX            *ctx;
    ngx_array_t         names;       /* ngx_str_t, no regex names */
} ngx_autocert_serve_context_t;


/* cert_cb argument: the store config the worker reads certs from. */
typedef struct {
    ngx_str_t           path;        /* absolute store dir */
    ngx_uint_t          store;       /* ngx_http_autocert_store_e */
    ngx_array_t        *names;       /* ngx_str_t: the issuable name set */
    ngx_shm_zone_t     *alpn_zone;   /* M10b tls-alpn-01 cert store; NULL=off */
    ngx_shm_zone_t     *requests_zone; /* A4: runtime-issued names; NULL=off */
    ngx_uint_t          tag_keys;   /* handshake variant metrics enabled */
    ngx_uint_t          load_limit; /* max synchronous cert loads per worker per
                                     * second on the handshake path; 0 = off.
                                     * autocert_handshake_load_limit. */
    ngx_uint_t          slot_mask; /* bit s set => slot s (EC/RSA) is config-
                                    * enabled; only enabled slots are reloaded
                                    * + installed, so a stale opposite-keytype
                                    * file left after a dual->single rollback is
                                    * never served. */
    ngx_uint_t          slot_count; /* popcount(slot_mask), cached at config
                                     * time: the number of slots the handshake
                                     * reload loop will actually touch disk
                                     * for. This is the unit the loadcap must
                                     * charge -- NOT NGX_AUTOCERT_NSLOTS --
                                     * since disabled slots take the free
                                     * "drop cached material" path below and
                                     * never call
                                     * ngx_http_autocert_cache_reload. */
    ngx_array_t        *contexts;   /* ngx_autocert_serve_context_t: every
                                     * managed server; asked whether it can
                                     * serve a changed certificate */
} ngx_autocert_serve_ctx_t;


typedef struct {
    ngx_str_node_t  node;
    ngx_str_t       name;
    u_char          address[sizeof(struct in6_addr)];
} ngx_autocert_serve_ip_t;


enum {
    NGX_AUTOCERT_PQ_SERVE_OFF,
    NGX_AUTOCERT_PQ_SERVE_AUTO,
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    NGX_AUTOCERT_PQ_SERVE_REQUIRE,
#endif
    NGX_AUTOCERT_PQ_SERVE_POLICIES
};


typedef struct {
    ngx_autocert_serve_ctx_t   *serve;
    ngx_http_core_srv_conf_t   *owner;
    ngx_rbtree_t                ips;
    ngx_rbtree_node_t           sentinel;
    ngx_uint_t                  pq_load; /* nonzero permits PQ snapshot I/O */
} ngx_autocert_serve_vhost_t;


/*
 * SSL-connection ex_data slot: record the acme-tls/1 offer at ClientHello so
 * both the certificate and ALPN callbacks can use it in either order.
 */
static int  ngx_autocert_alpn_conn_index = -1;

/*
 * SSL_CTX ex_data slot: the server has DH parameters. OpenSSL cannot be asked
 * for them. SSL_set_SSL_CTX() takes them from the server that SNI selects, and
 * SSL_get_SSL_CTX() then reads this flag from the same one.
 */
static int  ngx_autocert_dh_index = -1;


/*
 * Per-worker cache. Static (process-global): one tree shared by every autocert
 * server in the worker, since a name is unique across the instance. Guarded by
 * nothing — nginx workers are single-threaded for the SSL handshake path, and
 * the cache is touched only from cert_cb on that thread.
 */
static ngx_rbtree_t         ngx_autocert_cache_rbtree;
static ngx_rbtree_node_t    ngx_autocert_cache_sentinel;
static ngx_pool_t          *ngx_autocert_cache_pool; /* NULL until first use */
static ngx_queue_t          ngx_autocert_cache_lru;
static ngx_uint_t           ngx_autocert_cache_runtime_count;
/*
 * Snapshot bytes held by PQ variants in this worker, never more than
 * NGX_AUTOCERT_PQ_CACHE_BYTES_MAX: a snapshot that would push the tally past
 * the cap is refused and retried, never made room for by evicting another
 * name's valid generations (ngx_autocert_cache_pq_load()). The queue holds
 * every entry with a PQ generation; the sweep releases expired ones.
 */
static off_t                ngx_autocert_cache_pq_bytes;
static ngx_queue_t          ngx_autocert_cache_pq_queue;

/*
 * Per-worker budget for synchronous certificate loads on the handshake path.
 * The per-name `checked` throttle below bounds reloads per NAME per second,
 * which does nothing against a flood of DISTINCT SNIs — each one is a fresh
 * cache entry and therefore a fresh open+read+PEM-parse on the event loop, with
 * the attacker choosing how many. This is the missing global bound. Rationale
 * and the exhausted-budget contract: ngx_autocert_loadcap.h.
 */
static ngx_autocert_loadcap_t  ngx_autocert_cache_loadcap;

/*
 * Per-worker lookup index of the configured issuance names, built once from
 * sctx->names on the first handshake. Replaces the former O(n) linear scan of
 * the name array on every handshake with an O(log n) rbtree lookup — the gate
 * runs on every TLS handshake (including an SNI flood), so it must not be
 * linear in the configured-name count. Nodes live in the cache pool; the set
 * is config-fixed for the worker's life. ngx_autocert_names_built guards the
 * one-time build (and the "no gate" case when sctx->names is NULL/empty).
 */
static ngx_rbtree_t         ngx_autocert_names_rbtree;
static ngx_rbtree_node_t    ngx_autocert_names_sentinel;
static ngx_uint_t           ngx_autocert_names_built; /* 0 until first build */
static ngx_uint_t           ngx_autocert_names_failed;    /* give up building */

/*
 * cert_cb delegation slot (autolabel B3). A consumer module — which must NOT
 * install its own cert_cb, because OpenSSL would silently replace ours — calls
 * ngx_autocert_cert_cb_register() and we invoke it FIRST on every handshake,
 * falling back to our store lookup when it declines. Full contract in the
 * header.
 *
 * Registration is transactional because postconfiguration still runs against
 * the old global ngx_cycle. preconfiguration opens one candidate transaction;
 * register() writes only its pending callback and argument; init_module commits
 * them with the successfully installed cycle as the final publication gate.
 * Candidate-pool cleanup aborts a rejected transaction. A successful commit
 * with no registration clears the live slot, covering a removed or inactive
 * consumer. Old workers keep their forked live slot while they drain.
 *
 * The master and single-process event loop serialize these transitions; no
 * handshake can observe a partially published tuple. Callback and argument
 * remain owned by the same cycle pool named by the live cycle stamp.
 */
static ngx_int_t ( *ngx_autocert_cert_cb_next )( SSL *ssl_conn, void *arg );
static void                *ngx_autocert_cert_cb_next_arg;
static ngx_cycle_t         *ngx_autocert_cert_cb_next_cycle;
static ngx_int_t ( *ngx_autocert_cert_cb_pending )( SSL *ssl_conn, void *arg );
static void                *ngx_autocert_cert_cb_pending_arg;
static ngx_cycle_t         *ngx_autocert_cert_cb_pending_cycle;
static ngx_uint_t           ngx_autocert_cert_cb_garbage; /* reported once */


/* The level for this occurrence; a clock that stepped back shows it again. */
static ngx_uint_t
ngx_autocert_log_level(ngx_autocert_log_stamp_t *stamp, ngx_uint_t kind,
    ngx_uint_t level)
{
    time_t  now = ngx_time();

    if (stamp->at != 0 && stamp->kind == kind
        && now >= stamp->at && now - stamp->at < NGX_AUTOCERT_LOG_EVERY)
    {
        return NGX_LOG_DEBUG;
    }

    stamp->at = now;
    stamp->kind = kind;

    return level;
}


static int ngx_http_autocert_cert_cb(SSL *ssl_conn, void *arg);
static ngx_int_t ngx_autocert_slot_usable(ngx_autocert_slot_t *sl, time_t now);
static ngx_int_t ngx_autocert_slot_validity(ngx_autocert_slot_t *sl);
static ngx_int_t ngx_autocert_slot_path(ngx_autocert_slot_t *sl);
static ngx_uint_t ngx_autocert_prefer_valid_path(SSL *ssl_conn,
    ngx_autocert_cert_t *cert, ngx_uint_t usable, ngx_str_t *host, time_t now,
    ngx_log_t *log);
static const char *ngx_autocert_pq_keyless_leaf(X509 *leaf, EVP_PKEY *key,
    ngx_uint_t *final);
static ngx_uint_t ngx_autocert_pq_client_shares(SSL *ssl_conn,
    const ngx_autocert_mldsa_t *alg);
static ngx_uint_t ngx_autocert_pq_client_trusts(SSL *ssl_conn,
    ngx_autocert_slot_t *sl);
static ngx_uint_t ngx_autocert_pq_selectable(ngx_autocert_slot_t *sl,
    ngx_str_t *host, ngx_uint_t sni, time_t now);
static ngx_uint_t ngx_autocert_pq_chain_ok(SSL *ssl_conn,
    ngx_autocert_pq_variant_t *pv, ngx_log_t *log);
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
static ngx_autocert_tls_credential_api_t  ngx_autocert_credential_api;
#endif
static int  ngx_autocert_sigalgs_conn_index = -1;

/* TLS 1.3 signature schemes supported in PQ certificate paths. */
static const struct {
    int       key;
    int       curve;
    int       hash;
    unsigned  wire;
} ngx_autocert_cert_schemes[] = {
    { EVP_PKEY_EC, NID_X9_62_prime256v1, NID_sha256, 0x0403 },
    { EVP_PKEY_EC, NID_secp384r1, NID_sha384, 0x0503 },
    { EVP_PKEY_EC, NID_secp521r1, NID_sha512, 0x0603 },
    { EVP_PKEY_EC, NID_brainpoolP256r1, NID_sha256, 0x081a },
    { EVP_PKEY_EC, NID_brainpoolP384r1, NID_sha384, 0x081b },
    { EVP_PKEY_EC, NID_brainpoolP512r1, NID_sha512, 0x081c },
    { EVP_PKEY_RSA, NID_undef, NID_sha256, 0x0401 },
    { EVP_PKEY_RSA, NID_undef, NID_sha384, 0x0501 },
    { EVP_PKEY_RSA, NID_undef, NID_sha512, 0x0601 },
    { EVP_PKEY_ED25519, NID_undef, NID_undef, 0x0807 },
    { EVP_PKEY_ED448, NID_undef, NID_undef, 0x0808 }
#ifdef NID_ML_DSA_65   /* OpenSSL 3.5 */
    ,
    { NID_ML_DSA_44, NID_undef, NID_undef, 0x0904 },
    { NID_ML_DSA_65, NID_undef, NID_undef, 0x0905 },
    { NID_ML_DSA_87, NID_undef, NID_undef, 0x0906 }
#endif
};

#define NGX_AUTOCERT_CERT_SCHEMES (sizeof(ngx_autocert_cert_schemes) \
                                  / sizeof(ngx_autocert_cert_schemes[0]))
#define NGX_AUTOCERT_CERT_SIGALGS_PRESENT      1u
#define NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED  2u
#define ngx_autocert_cert_scheme_bit(i)        ((ngx_uint_t) 1 << ((i) + 2))

typedef char ngx_autocert_cert_schemes_fit[
    (NGX_AUTOCERT_CERT_SCHEMES + 2 <= sizeof(ngx_uint_t) * CHAR_BIT) ? 1 : -1];

#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
static ngx_uint_t ngx_autocert_pq_offer_tai(SSL *ssl_conn,
    ngx_autocert_cert_t *cert, ngx_str_t *host, ngx_uint_t sni, time_t now,
    ngx_uint_t require_proven, const ngx_autocert_mldsa_t *legacy_alg,
    ngx_log_t *log);
#endif
static ngx_int_t ngx_http_autocert_cache_reload(ngx_autocert_cert_t *c,
    ngx_uint_t slot, ngx_str_t *host, ngx_str_t *verify,
    ngx_autocert_serve_ctx_t *sctx, ngx_log_t *log);
static ngx_int_t ngx_autocert_mark_dh(SSL_CTX *ctx,
    ngx_http_ssl_srv_conf_t *sscf);
static ngx_int_t ngx_http_autocert_install_dummy(SSL_CTX *ctx, ngx_log_t *log);
/* What ngx_autocert_cache_admit() charged for PQ work (its *pq). */
#define NGX_AUTOCERT_PQ_UNPAID   0   /* nothing: a warm read pays its own */
#define NGX_AUTOCERT_PQ_PAID     1   /* one unit beside the classical batch */
#define NGX_AUTOCERT_PQ_ONLY     2   /* one unit, PQ read only this second */
static ngx_uint_t ngx_autocert_cache_admit(ngx_autocert_cert_t *c,
    ngx_autocert_serve_vhost_t *vhost, ngx_autocert_serve_ctx_t *sctx,
    time_t now, ngx_uint_t *pq);
static void ngx_autocert_cache_pq_drop(ngx_autocert_pq_variant_t *pv);
static void ngx_autocert_cache_pq_release(ngx_autocert_cert_t *c);
static void ngx_autocert_cache_pq_purge(ngx_autocert_cert_t *c,
    ngx_str_t *store, time_t now, ngx_log_t *log);
static void ngx_autocert_cache_pq_sweep(time_t now);
static void ngx_autocert_cache_pq_refresh(ngx_autocert_cert_t *c,
    ngx_str_t *store, ngx_autocert_serve_ctx_t *sctx, time_t now,
    ngx_uint_t paid, ngx_log_t *log);
static int ngx_http_autocert_alpn_select(ngx_ssl_conn_t *ssl_conn,
    const unsigned char **out, unsigned char *outlen, const unsigned char *in,
    unsigned int inlen, void *arg);
static int ngx_http_autocert_alpn_default(ngx_ssl_conn_t *ssl_conn,
    const unsigned char **out, unsigned char *outlen, const unsigned char *in,
    unsigned int inlen);
static int ngx_http_autocert_serve_alpn_cert(ngx_connection_t *c,
    SSL *ssl_conn, ngx_autocert_serve_ctx_t *sctx, ngx_str_t *host,
    ngx_uint_t strict_vhost);


static ngx_uint_t
ngx_autocert_cert_scheme(unsigned wire)
{
    size_t  i;

    for (i = 0; i < NGX_AUTOCERT_CERT_SCHEMES; i++) {
        if (wire == ngx_autocert_cert_schemes[i].wire) {
            return ngx_autocert_cert_scheme_bit(i);
        }
    }

    return 0;
}


/*
 * OpenSSL validates signature_algorithms_cert. Keep a compact set of its
 * offers for the exact path check in cert_cb.
 */
static ngx_uint_t
ngx_autocert_pq_cert_sigalgs(const u_char *p, size_t len)
{
    ngx_uint_t  flags = NGX_AUTOCERT_CERT_SIGALGS_PRESENT;
    size_t      i;

    if (len < 2 || (len & 1) != 0 || ((size_t) p[0] << 8) + p[1] != len - 2) {
        return flags;
    }

    for (i = 2; i < len; i += 2) {
        flags |= ngx_autocert_cert_scheme(((unsigned) p[i] << 8) | p[i + 1]);
    }

    return flags;
}


static int
ngx_http_autocert_record_client_hello(SSL *ssl_conn, int *ad, void *arg)
{
    static u_char         acme_tls_offered; /* its address is the set flag */
    const unsigned char  *p;
    size_t                len, i, n;
    void                 *flag = NULL;

    if (ngx_autocert_sigalgs_conn_index != -1) {
        /* cert_cb cannot read raw ClientHello extensions. */
        if (SSL_client_hello_get0_ext(ssl_conn,
                                      TLSEXT_TYPE_signature_algorithms_cert,
                                      &p, &len))
        {
            flag = (void *) (uintptr_t) ngx_autocert_pq_cert_sigalgs(p, len);
        }

        if (flag != SSL_get_ex_data(ssl_conn, ngx_autocert_sigalgs_conn_index)
            && SSL_set_ex_data(ssl_conn, ngx_autocert_sigalgs_conn_index, flag)
               != 1)
        {
            *ad = SSL_AD_INTERNAL_ERROR;
            return SSL_CLIENT_HELLO_ERROR;
        }
        flag = NULL;
    }

    if (arg == NULL) {
        return SSL_CLIENT_HELLO_SUCCESS;
    }

    /* OpenSSL asks for a certificate before selecting ALPN in TLS 1.2.
     * Read the length-prefixed ALPN extension before either callback runs.
     * Leave malformed extension handling to OpenSSL. */
    if (SSL_client_hello_get0_ext(
            ssl_conn, TLSEXT_TYPE_application_layer_protocol_negotiation,
            &p, &len)
        && len > 2 && ((size_t) p[0] << 8) + p[1] == len - 2)
    {
        for (i = 2; i < len; i += n + 1) {
            n = p[i];
            if (n == 0 || n > len - i - 1) {
                flag = NULL;
                break;
            }
            if (n == NGX_AUTOCERT_ACME_TLS_ALPN_LEN
                && ngx_memcmp(&p[i + 1], NGX_AUTOCERT_ACME_TLS_ALPN, n) == 0)
            {
                flag = &acme_tls_offered;
            }
        }
    }

    /* Avoid allocating ex_data for ordinary handshakes, but clear any flag
     * left by a previous ClientHello on this connection. */
    if (flag != SSL_get_ex_data(ssl_conn, ngx_autocert_alpn_conn_index)
        && SSL_set_ex_data(ssl_conn, ngx_autocert_alpn_conn_index, flag) != 1)
    {
        *ad = SSL_AD_INTERNAL_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }

    return SSL_CLIENT_HELLO_SUCCESS;
}


#if (NGX_AUTOCERT_HAVE_NATIVE_CLIENT_HELLO)

typedef struct {
    ngx_ssl_client_hello_arg  arg;
    ngx_ssl_servername_pt     next;
    ngx_flag_t                alpn;
    ngx_uint_t                pqc;
    ngx_flag_t                require;
} ngx_autocert_client_hello_arg_t;


#if (NGX_AUTOCERT_HAVE_EARLY_SNI)

#include "ngx_autocert_strict_session.h"

static ngx_flag_t
ngx_http_autocert_offers_tls13(SSL *ssl_conn)
{
    const unsigned char  *p;
    size_t                len, i;

    if (!SSL_client_hello_get0_ext(ssl_conn, TLSEXT_TYPE_supported_versions,
                                   &p, &len)
        || len < 3 || p[0] != len - 1 || (p[0] & 1) != 0)
    {
        return 0;
    }

    for (i = 1; i < len; i += 2) {
        if (((p[i] << 8) | p[i + 1]) == TLS1_3_VERSION) {
            return 1;
        }
    }

    return 0;
}

#endif


static int
ngx_http_autocert_client_hello(SSL *ssl_conn, int *ad, void *host)
{
    ngx_connection_t                 *c;
    ngx_autocert_client_hello_arg_t   *cb;
#if (NGX_AUTOCERT_HAVE_EARLY_SNI)
    ngx_http_connection_t            *hc;
    ngx_http_autocert_srv_conf_t      *ascf;
    long                              min_version, max_version;
    int                               rc;
#endif

    c = ngx_ssl_get_connection(ssl_conn);
    cb = SSL_CTX_get_ex_data(c->ssl->session_ctx,
                             ngx_ssl_client_hello_arg_index);
    if (ngx_http_autocert_record_client_hello(ssl_conn, ad,
                                               cb->alpn ? cb : NULL)
        != SSL_CLIENT_HELLO_SUCCESS)
    {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

#if (NGX_AUTOCERT_HAVE_EARLY_SNI)
    rc = cb->next(ssl_conn, ad, host);
    if (rc != SSL_TLSEXT_ERR_OK || !(cb->pqc || cb->require)) {
        return rc;
    }

    /* The native callback has selected the vhost, even if it did not switch
     * SSL_CTX. SSL_new() copied group settings from the listener context,
     * and SSL_set_SSL_CTX() cannot replace that per-SSL list. Read policy
     * from the routed HTTP config and change only this SSL connection. */
    hc = c->data;
    ascf = ngx_http_get_module_srv_conf(hc->conf_ctx,
                                       ngx_http_autocert_module);

    if (ascf->pqc_tls == NGX_AUTOCERT_PQC_REQUIRE_GROUPS) {
        /* Fail closed: refuse TLS 1.2 and classical-only key shares. A
         * client offering a listed hybrid without its share gets an HRR. */
        if (!ngx_http_autocert_offers_tls13(ssl_conn)) {
            *ad = SSL_AD_PROTOCOL_VERSION;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }

        /* The routed vhost resolved with TLS 1.3, but a listener-level cap
         * can still exclude it from this connection. */
        max_version = SSL_get_max_proto_version(ssl_conn);
        if ((SSL_get_options(ssl_conn) & SSL_OP_NO_TLSv1_3) != 0
            || (max_version != 0 && max_version < TLS1_3_VERSION))
        {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "autocert: strict PQ key exchange needs TLS 1.3, "
                          "which this connection excludes");
            *ad = SSL_AD_PROTOCOL_VERSION;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }

        /* nginx keeps the initial listener's session context after SNI.
         * Isolate session lookup on this SSL before OpenSSL checks for
         * resumption. With no TLS 1.3 tickets, no resumable state is cached.
         * Leave the listener's shared cache and ticket settings intact. */
        SSL_clear_options(ssl_conn, SSL_OP_ALLOW_NO_DHE_KEX);
        if (!ngx_autocert_strict_session_settings(ssl_conn))
        {
            ngx_ssl_error(NGX_LOG_INFO, c->log, 0,
                          "autocert: failed to disable strict TLS sessions");
            *ad = SSL_AD_INTERNAL_ERROR;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }

        if (SSL_set_min_proto_version(ssl_conn, TLS1_3_VERSION) != 1
            || SSL_set1_groups_list(ssl_conn, NGX_AUTOCERT_REQUIRE_GROUPS)
               != 1)
        {
            ngx_ssl_error(NGX_LOG_INFO, c->log, 0,
                          "autocert: failed to set strict PQ key exchange");
            *ad = SSL_AD_INTERNAL_ERROR;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }

        return rc;
    }

    if (!(cb->pqc & ascf->pqc_mode)
        || ascf->pqc_tls != NGX_AUTOCERT_PQC_HYBRID_GROUPS
        || !ngx_http_autocert_offers_tls13(ssl_conn))
    {
        return rc;
    }

    /* Version selection has not run yet. Leave TLS 1.2 group preferences
     * alone, including when a TLS 1.3 client reaches a TLS 1.2-only socket. */
    min_version = SSL_get_min_proto_version(ssl_conn);
    max_version = SSL_get_max_proto_version(ssl_conn);
    if ((SSL_get_options(ssl_conn) & SSL_OP_NO_TLSv1_3) != 0
        || min_version > TLS1_3_VERSION
        || (max_version != 0 && max_version < TLS1_3_VERSION))
    {
        return rc;
    }

    if (SSL_set1_groups_list(ssl_conn, NGX_AUTOCERT_HYBRID_GROUPS) != 1) {
        ngx_ssl_error(NGX_LOG_INFO, c->log, 0,
                      "autocert: failed to set per-connection hybrid groups");
        *ad = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

    return rc;
#else
    return cb->next(ssl_conn, ad, host);
#endif
}


static ngx_int_t
ngx_http_autocert_chain_client_hello(ngx_conf_t *cf, SSL_CTX *ctx,
    ngx_flag_t alpn, ngx_uint_t pqc, ngx_flag_t require)
{
    ngx_ssl_client_hello_arg         *original;
    ngx_autocert_client_hello_arg_t  *cb;

    original = SSL_CTX_get_ex_data(ctx, ngx_ssl_client_hello_arg_index);
    if (original == NULL || original->servername == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "autocert: missing early HTTP SNI callback");
        return NGX_ERROR;
    }

    if (original->servername == ngx_http_autocert_client_hello) {
        return NGX_OK;
    }

    /* Change only the dispatcher argument. Leave the native shared argument
     * and OpenSSL's ClientHello, SNI, ALPN and cert callbacks intact. */
    cb = ngx_palloc(cf->pool, sizeof(ngx_autocert_client_hello_arg_t));
    if (cb == NULL) {
        return NGX_ERROR;
    }
    cb->arg.servername = ngx_http_autocert_client_hello;
    cb->next = original->servername;
    cb->alpn = alpn;
    cb->pqc = pqc;
    cb->require = require;

    if (SSL_CTX_set_ex_data(ctx, ngx_ssl_client_hello_arg_index, &cb->arg) != 1)
    {
        ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert: could not chain early HTTP SNI callback");
        return NGX_ERROR;
    }

    return NGX_OK;
}

#endif


/*
 * Flag a server whose configuration sets DH parameters: ssl_dhparam, or
 * ssl_conf_command DHParameters. Without them OpenSSL picks no DHE cipher.
 */
static ngx_int_t
ngx_autocert_mark_dh(SSL_CTX *ctx, ngx_http_ssl_srv_conf_t *sscf)
{
    ngx_uint_t     i, dh;
    ngx_keyval_t  *cmd;

    dh = sscf->dhparam.len != 0;

    if (sscf->conf_commands != NULL) {
        cmd = sscf->conf_commands->elts;
        for (i = 0; i < sscf->conf_commands->nelts; i++) {
            if (ngx_strcasecmp(cmd[i].key.data, (u_char *) "DHParameters")
                == 0)
            {
                dh = 1;
            }
        }
    }

    if (!dh) {
        return NGX_OK;
    }

    if (ngx_autocert_dh_index == -1) {
        ngx_autocert_dh_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL,
                                                         NULL);
        if (ngx_autocert_dh_index == -1) {
            return NGX_ERROR;
        }
    }

    return SSL_CTX_set_ex_data(ctx, ngx_autocert_dh_index, sscf) == 1
           ? NGX_OK : NGX_ERROR;
}


/*
 * Index only the IP literals declared on this vhost. The binary key matches
 * equivalent IPv6 spellings, and the original name follows the existing
 * configured-name, store layout and certificate identity checks.
 */
static ngx_autocert_serve_vhost_t *
ngx_http_autocert_serve_vhost(ngx_conf_t *cf, ngx_http_core_srv_conf_t *cscf,
    ngx_autocert_serve_vhost_t *shared)
{
    ngx_int_t                   family;
    ngx_uint_t                  i;
    ngx_str_t                  *name, address;
    in_addr_t                   v4;
    struct in6_addr             v6;
    ngx_http_server_name_t     *names;
    ngx_autocert_serve_ip_t     *ip;
    ngx_autocert_serve_vhost_t  *vhost;

    vhost = shared;
    names = cscf->server_names.elts;

    for (i = 0; i < cscf->server_names.nelts; i++) {
#if (NGX_PCRE)
        if (names[i].regex != NULL) {
            continue;
        }
#endif
        name = &names[i].name;
        family = ngx_autocert_str_is_ip(name, &v6);
        if (family == 0) {
            continue;
        }

        if (family == AF_INET) {
            v4 = ngx_inet_addr(name->data, name->len);
            address.data = (u_char *) &v4;
            address.len = sizeof(v4);
        } else {
            address.data = v6.s6_addr;
            address.len = sizeof(v6.s6_addr);
        }

        if (vhost == shared) {
            vhost = ngx_palloc(cf->pool, sizeof(ngx_autocert_serve_vhost_t));
            if (vhost == NULL) {
                return NULL;
            }
            vhost->serve = shared->serve;
            vhost->owner = cscf;
            vhost->pq_load = shared->pq_load;
            ngx_rbtree_init(&vhost->ips, &vhost->sentinel,
                            ngx_str_rbtree_insert_value);
        }

        ip = ngx_palloc(cf->pool, sizeof(ngx_autocert_serve_ip_t));
        if (ip == NULL) {
            return NULL;
        }

        ip->name = *name;
        ip->node.str.data = ip->address;
        ip->node.str.len = address.len;
        ngx_memcpy(ip->address, address.data, address.len);
        ip->node.node.key = ngx_crc32_short(ip->address, address.len);
        ngx_rbtree_insert(&vhost->ips, &ip->node.node);
    }

    return vhost;
}


/* Remember a managed server's context and names: the core module keeps the
 * server_name array in the temporary configuration pool. */
static ngx_int_t
ngx_http_autocert_serve_context(ngx_conf_t *cf, ngx_autocert_serve_ctx_t *sctx,
    ngx_http_core_srv_conf_t *cscf, SSL_CTX *ctx)
{
    ngx_str_t                     *name;
    ngx_uint_t                     i;
    ngx_http_server_name_t        *names;
    ngx_autocert_serve_context_t  *sc;

    sc = ngx_array_push(sctx->contexts);
    if (sc == NULL) {
        return NGX_ERROR;
    }

    sc->ctx = ctx;
    if (ngx_array_init(&sc->names, cf->pool,
                       ngx_max(cscf->server_names.nelts, 1), sizeof(ngx_str_t))
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    names = cscf->server_names.elts;
    for (i = 0; i < cscf->server_names.nelts; i++) {
#if (NGX_PCRE)
        if (names[i].regex != NULL) {
            continue;
        }
#endif
        name = ngx_array_push(&sc->names);
        if (name == NULL) {
            return NGX_ERROR;
        }
        *name = names[i].name;
    }

    return NGX_OK;
}


/*
 * Whether to record signature_algorithms_cert on a build without the native
 * dispatcher. SSL_CTX_set_client_hello_cb() replaces a callback another module
 * may have set, so set one for this only where the credential API needs the
 * list or tls-alpn-01 makes the module set its callback anyway.
 */
static ngx_flag_t
ngx_autocert_observe_sigalgs(ngx_flag_t credentials, ngx_shm_zone_t *alpn_zone)
{
    return credentials || alpn_zone != NULL;
}


ngx_int_t
ngx_http_autocert_serve_init(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf)
{
    ngx_uint_t                     s, policy;
    ngx_http_core_srv_conf_t     **cscfp, *cscf;
    ngx_http_core_main_conf_t     *cmcf;
    ngx_http_autocert_srv_conf_t  *ascf;
    ngx_http_ssl_srv_conf_t       *sscf;
    ngx_autocert_serve_ctx_t      *sctx;
    ngx_autocert_serve_vhost_t    *shared, *vhost;
    ngx_flag_t                     credentials = 0, observe_sigalgs;
#if (NGX_AUTOCERT_HAVE_NATIVE_CLIENT_HELLO)
    ngx_uint_t                     pqc;
    ngx_flag_t                     require;
#endif

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    /* Shared cert_cb argument: store path + layout, in the cycle pool. */
    sctx = ngx_palloc(cf->pool, sizeof(ngx_autocert_serve_ctx_t));
    if (sctx == NULL) {
        return NGX_ERROR;
    }
    sctx->path = amcf->path;
    sctx->store = amcf->store;
    sctx->names = amcf->names;       /* bounds the per-worker cache */
    sctx->alpn_zone = amcf->alpn_zone; /* M10b: NULL unless tls-alpn-01 wired */
    sctx->requests_zone =
        amcf->requests_zone; /* A4: NULL unless autolabel wired */
    sctx->tag_keys = amcf->metrics_cert_zone != NULL;
    sctx->load_limit = amcf->handshake_load_limit;
    amcf->serve = sctx;
    sctx->contexts = ngx_array_create(cf->pool, 4,
                                      sizeof(ngx_autocert_serve_context_t));
    if (sctx->contexts == NULL) {
        return NGX_ERROR;
    }

#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    ngx_autocert_tls_credential_api(&ngx_autocert_credential_api);
    credentials = ngx_autocert_credential_api.add != NULL;
#endif

    /* Without the list, cert_cb checks signature_algorithms only. The native
     * dispatcher chains callbacks, so it can always record. */
    observe_sigalgs = ngx_autocert_observe_sigalgs(credentials,
                                                   sctx->alpn_zone);
#if (NGX_AUTOCERT_HAVE_NATIVE_CLIENT_HELLO)
    observe_sigalgs = 1;
#endif
    if (observe_sigalgs && ngx_autocert_sigalgs_conn_index == -1) {
        ngx_autocert_sigalgs_conn_index =
            SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        if (ngx_autocert_sigalgs_conn_index == -1) {
            ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0,
                          "autocert: SSL_get_ex_new_index() failed");
            return NGX_ERROR;
        }
    }

#if (NGX_AUTOCERT_REQUIRE_LANDMARK_TEST)
    if (amcf->pqc_require && !credentials) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "autocert: landmark require test needs a shared "
                           "TLS backend with per-connection credentials");
        return NGX_ERROR;
    }
#endif

    /*
     * Share one cert_cb argument per policy. OpenSSL switches the cert_cb
     * argument with the SNI-selected server's SSL_CTX, so the server that
     * handles the handshake decides.
     */
    shared = ngx_pcalloc(cf->pool, NGX_AUTOCERT_PQ_SERVE_POLICIES
                                  * sizeof(ngx_autocert_serve_vhost_t));
    if (shared == NULL) {
        return NGX_ERROR;
    }
    for (policy = 0; policy < NGX_AUTOCERT_PQ_SERVE_POLICIES; policy++) {
        shared[policy].serve = sctx;
        shared[policy].pq_load = policy;
    }

    /*
     * Build the enabled-slot mask from the configured key_type list so serving
     * only ever installs a keytype the operator actually asked for. After a
     * dual-cert -> single rollback the dropped keytype's files may linger in
     * the store; without this mask OpenSSL could still pick that stale leaf.
     */
    sctx->slot_mask = 0;
    {
        ngx_uint_t   i, kt, *ktp;
        ngx_array_t *kts = amcf->key_types;

        if (kts != NULL && kts->nelts > 0) {
            ktp = kts->elts;
            for (i = 0; i < kts->nelts; i++) {
                kt = ktp[i];
                if (ngx_http_autocert_keytype_is_rsa(kt))
                {
                    sctx->slot_mask |= (1u << NGX_AUTOCERT_SLOT_RSA);
                } else {
                    sctx->slot_mask |= (1u << NGX_AUTOCERT_SLOT_EC);
                }
            }
        } else {
            /* No explicit list: the default keytype is EC (p384). */
            sctx->slot_mask = (1u << NGX_AUTOCERT_SLOT_EC);
        }
    }

    /*
     * Cache the enabled-slot count once, at config time, off the TLS
     * handshake hot path. This is the number of synchronous disk loads one
     * admitted refresh actually performs, and therefore the unit the
     * per-worker loadcap below must charge (see ngx_autocert_loadcap.h).
     */
    {
        ngx_uint_t  sl, mask = sctx->slot_mask, count = 0;

        for (sl = 0; sl < NGX_AUTOCERT_NSLOTS; sl++) {
            if (mask & ((ngx_uint_t) 1 << sl)) {
                count++;
            }
        }
        sctx->slot_count = count;
    }

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                   "autocert: serve init path \"%V\" names:%ui alpn:%ui",
                   &sctx->path,
                   sctx->names ? sctx->names->nelts : 0,
                   sctx->alpn_zone != NULL);

    /*
     * Allocate the per-connection ClientHello flag once per process, only
     * when the tls-alpn-01 path is active.
     */
    if (sctx->alpn_zone != NULL && ngx_autocert_alpn_conn_index == -1) {
        ngx_autocert_alpn_conn_index =
            SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        if (ngx_autocert_alpn_conn_index == -1) {
            ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                          "autocert: SSL_get_ex_new_index() failed");
            return NGX_ERROR;
        }
    }

    cscfp = cmcf->servers.elts;

    for (s = 0; s < cmcf->servers.nelts; s++) {
        cscf = cscfp[s];

        ascf = cscf->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
        sscf = cscf->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

        /* ClientHello runs on the initial context, which may be an unmanaged
         * listener default for a managed SNI vhost. */
        if (sscf->ssl.ctx != NULL) {
#if (NGX_AUTOCERT_HAVE_NATIVE_CLIENT_HELLO)
#if (NGX_AUTOCERT_HAVE_EARLY_SNI)
            /* Only AUTO takes precedence over explicit listener groups. */
            pqc = amcf->pqc_groups;
            if (pqc != 0 && ngx_http_autocert_pqc_operator_groups(
                                &sscf->ecdh_curve, sscf->conf_commands))
            {
                pqc &= NGX_AUTOCERT_PQC_AUTO;
            }
            /* A strict vhost is enforced on every initial listener context,
             * including one whose default server sets operator groups. */
            require = amcf->pqc_require;
#else
            pqc = 0;
            require = 0;
#endif
            if ((sctx->alpn_zone != NULL || pqc || require || observe_sigalgs)
                && ngx_http_autocert_chain_client_hello(cf, sscf->ssl.ctx,
                                                        sctx->alpn_zone != NULL,
                                                        pqc, require)
                   != NGX_OK)
            {
                return NGX_ERROR;
            }
#else
            if (sctx->alpn_zone != NULL || observe_sigalgs) {
                SSL_CTX_set_client_hello_cb(sscf->ssl.ctx,
                                         ngx_http_autocert_record_client_hello,
                                         sctx->alpn_zone);
            }
#endif
        }

        if (ascf->enable != 1) {
            /*
             * Disabled server: nothing to install. Seeding never touches the
             * http{} template, only autocert-enabled servers, so a disabled
             * one inherits no empty cert arrays and nginx itself rejects a
             * cert-less `listen ... ssl`. This check is defence in depth: a
             * ctx with no cert and no cert_cb must never serve a handshake.
             */
            if (sscf->ssl.ctx != NULL
                && sscf->certificates != NULL
                && sscf->certificates->nelts == 0
                && sscf->certificate_values == NULL)
            {
                ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                              "autocert: server with \"autocert off\" and a "
                              "\"listen ... ssl\" listener has no "
                              "\"ssl_certificate\"");
                return NGX_ERROR;
            }
            continue;
        }

        if (!ascf->tls_managed) {
            continue;
        }

        /* Fail closed if a certificate source outside the native directive
         * merge has already populated the managed context. */
        if (sscf->ssl.ctx == NULL || sscf->certificate_values != NULL
            || SSL_CTX_get0_certificate(sscf->ssl.ctx) != NULL)
        {
            ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                          "autocert: unexpected SSL identity context for "
                          "server \"%V\"", &cscf->server_name);
            return NGX_ERROR;
        }

        if (ngx_http_autocert_install_dummy(sscf->ssl.ctx, cf->log)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                       "autocert: installed bootstrap cert for \"%V\"",
                       &cscf->server_name);

        policy = ascf->pqc_mode == NGX_AUTOCERT_PQC_OFF
                 ? NGX_AUTOCERT_PQ_SERVE_OFF : NGX_AUTOCERT_PQ_SERVE_AUTO;
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
        if (ascf->pqc_tls == NGX_AUTOCERT_PQC_REQUIRE_GROUPS) {
            policy = NGX_AUTOCERT_PQ_SERVE_REQUIRE;
        }
#endif
        vhost = ngx_http_autocert_serve_vhost(cf, cscf, &shared[policy]);
        if (vhost == NULL
            || ngx_http_autocert_serve_context(cf, sctx, cscf, sscf->ssl.ctx)
               != NGX_OK)
        {
            return NGX_ERROR;
        }

        if (ngx_autocert_mark_dh(sscf->ssl.ctx, sscf) != NGX_OK) {
            ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0,
                          "autocert: SSL_CTX ex_data failed");
            return NGX_ERROR;
        }

        SSL_CTX_set_cert_cb(sscf->ssl.ctx, ngx_http_autocert_cert_cb, vhost);

        if (amcf->metrics_zone != NULL
            && ngx_autocert_metrics_watch_handshakes(cf, amcf->metrics_zone,
                                      amcf->metrics_cert_zone, sscf->ssl.ctx)
               != NGX_OK)
        {
            return NGX_ERROR;
        }
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                       "autocert: installed cert_cb for \"%V\"",
                       &cscf->server_name);

        /*
         * M10b: when tls-alpn-01 is active, replace nginx's ALPN selection
         * callback with ours so the CA's "acme-tls/1" validation handshake is
         * accepted; ours reproduces nginx's h2/http negotiation for every other
         * client (see ngx_http_autocert_alpn_select). Only when alpn_zone is
         * set, so an http-01-only deployment keeps nginx's callback untouched.
         */
        if (sctx->alpn_zone != NULL) {
            SSL_CTX_set_alpn_select_cb(sscf->ssl.ctx,
                                       ngx_http_autocert_alpn_select, sctx);
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                           "autocert: installed ALPN callback for \"%V\"",
                           &cscf->server_name);
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_autocert_install_dummy(SSL_CTX *ctx, ngx_log_t *log)
{
    EVP_PKEY  *key;
    X509      *cert;
    ngx_int_t  rc = NGX_ERROR;

    /* P-256 throwaway key is plenty for a cert no client ever validates. */
    key = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_KEY_P256);
    if (key == NULL) {
        ngx_log_error(NGX_LOG_EMERG, log, 0,
                      "autocert: bootstrap key generation failed");
        return NGX_ERROR;
    }

    cert = ngx_http_autocert_dummy_cert(key);
    if (cert == NULL) {
        ngx_log_error(NGX_LOG_EMERG, log, 0,
                      "autocert: bootstrap certificate generation failed");
        goto done;
    }

    if (SSL_CTX_use_certificate(ctx, cert) != 1
        || SSL_CTX_use_PrivateKey(ctx, key) != 1)
    {
        ngx_log_error(NGX_LOG_EMERG, log, 0,
                      "autocert: installing bootstrap certificate failed");
        goto done;
    }

    rc = NGX_OK;

done:

    /* SSL_CTX_use_* up-ref on success; drop our refs either way. */
    if (cert != NULL) {
        X509_free(cert);
    }
    ngx_http_autocert_key_free(key);

    return rc;
}


/*
 * Put one certificate, its key and its chain on `ssl`. The order matters:
 * SSL_set1_chain() acts on the certificate SSL_use_certificate() just set.
 * On 0 the SSL may be half set, and the reason is in the error queue.
 */
static ngx_uint_t
ngx_autocert_slot_install(SSL *ssl, ngx_autocert_slot_t *sl)
{
    return SSL_use_certificate(ssl, sl->cert) == 1
           && SSL_use_PrivateKey(ssl, sl->key) == 1
           && SSL_set1_chain(ssl, sl->chain) == 1;
}


/* The library's reason for a failed call; the error queue stays as it is. */
static const char *
ngx_autocert_ssl_reason(void)
{
    const char  *reason = ERR_reason_error_string(ERR_peek_error());

    return reason != NULL ? reason : "no reason given";
}


/*
 * OpenSSL certificate callback, run once per handshake after ClientHello.
 * Resolve the SNI host, ensure a fresh cert is cached, and bind it to this
 * connection's SSL. Returning 1 = proceed (with whatever cert is on the SSL,
 * which is the ctx's bootstrap cert when we have nothing better); 0 = fail the
 * handshake; <0 = retry (unused). We never fail the handshake just because an
 * SNI has no issued cert — the bootstrap cert lets the connection complete and
 * the client sees a name mismatch, which is the honest state pre-issuance.
 */

/*
 * Is `name` (hash = crc32(name)) one of the configured issuable names? O(log n)
 * via the rbtree index when built, else the O(n) linear fallback. Caller must
 * have confirmed sctx->names != NULL. Mirrors the gate that bounds the
 * per-worker cache to the configured set.
 */
static ngx_int_t
ngx_autocert_serve_name_match(ngx_autocert_serve_ctx_t *sctx, ngx_str_t *name,
    uint32_t hash)
{
    ngx_str_t   *nm;
    ngx_uint_t   i;

    if (ngx_autocert_names_built) {
        return ngx_str_rbtree_lookup(&ngx_autocert_names_rbtree, name, hash)
               != NULL;
    }

    nm = sctx->names->elts;
    for (i = 0; i < sctx->names->nelts; i++) {
        if (nm[i].len == name->len
            && ngx_strncmp(nm[i].data, name->data, name->len) == 0)
        {
            return 1;
        }
    }
    return 0;
}


static void
ngx_autocert_slot_release(ngx_autocert_slot_t *sl)
{
    if (sl->cert != NULL) {
        X509_free(sl->cert);
        sl->cert = NULL;
    }
    if (sl->chain != NULL) {
        sk_X509_pop_free(sl->chain, X509_free);
        sl->chain = NULL;
    }
    if (sl->key != NULL) {
        EVP_PKEY_free(sl->key);
        sl->key = NULL;
    }
}


/* Cache owns one reference; SSL_use_* gives each live SSL its own reference. */
static void
ngx_autocert_cache_free(ngx_autocert_cert_t *c)
{
    ngx_uint_t  s;

    for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
        ngx_autocert_slot_release(&c->slots[s]);
    }
    ngx_autocert_cache_pq_release(c);
    ngx_free(c);
}


/*
 * Release one held PQ generation and its byte charge. The cache owns one
 * reference per object; a connection that installed them holds its own, so a
 * swap, removal, purge or eviction never frees live material.
 */
static void
ngx_autocert_cache_pq_drop(ngx_autocert_pq_variant_t *pv)
{
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    if (pv->credential != NULL) {
        ngx_autocert_credential_api.release(pv->credential);
        pv->credential = NULL;
    }
#endif
    if (pv->slot.cert != NULL) {
        ngx_autocert_cache_pq_bytes -= pv->slot.size;
    }
    ngx_autocert_slot_release(&pv->slot);
    pv->alg = NULL;
    pv->proven = 0;
    pv->slot.mtime = -1;
    pv->slot.size = 0;
    pv->slot.uniq = NGX_AUTOCERT_UNIQ_NEVER_LOADED;
}


/* Every variant of an entry the cache frees: eviction, free and reload. */
static void
ngx_autocert_cache_pq_release(ngx_autocert_cert_t *c)
{
    ngx_uint_t  v;

    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        ngx_autocert_cache_pq_drop(&c->pq[v]);
    }

    if (c->pq_queued) {
        ngx_queue_remove(&c->pq_queue);
        c->pq_queued = 0;
    }
}


/* Nothing loaded yet: no file matches any recorded identity. */
static void
ngx_autocert_cert_unloaded(ngx_autocert_cert_t *c)
{
    ngx_uint_t  s, v;

    for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
        c->slots[s].mtime = -1;
        c->slots[s].uniq = NGX_AUTOCERT_UNIQ_NEVER_LOADED;
        c->refused[s].mtime = -1;
        c->refused[s].uniq = NGX_AUTOCERT_UNIQ_NEVER_LOADED;
    }

    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        c->pq[v].slot.mtime = -1;
        c->pq[v].slot.uniq = NGX_AUTOCERT_UNIQ_NEVER_LOADED;
        c->pq[v].seen_mtime = -1;
        c->pq[v].seen_uniq = NGX_AUTOCERT_UNIQ_NEVER_LOADED;
        c->pq_order[v] = (u_char) v;
    }
}


/*
 * Runtime registry GC does not notify workers. Bound cumulative churn here,
 * independent of registry membership, using O(1) LRU maintenance and one
 * O(log n) tree deletion on a miss at capacity. Configured exact/wildcard
 * names are pinned outside the runtime limit. Nodes use individually freed
 * allocations: removing a pool node would otherwise retain all its bytes.
 * Allocate before eviction so a failed allocation keeps every last-good slot.
 */
static ngx_autocert_cert_t *
ngx_autocert_cache_get(ngx_str_t *store, uint32_t hash, ngx_uint_t runtime)
{
    ngx_autocert_cert_t  *c, *old;

    c = (ngx_autocert_cert_t *)
            ngx_str_rbtree_lookup(&ngx_autocert_cache_rbtree, store, hash);
    if (c != NULL) {
        if (c->runtime) {
            ngx_queue_remove(&c->queue);
            if (runtime) {
                ngx_queue_insert_head(&ngx_autocert_cache_lru, &c->queue);
            } else {
                c->runtime = 0;
                ngx_autocert_cache_runtime_count--;
            }
        }
        return c;
    }

    c = ngx_calloc(sizeof(ngx_autocert_cert_t) + store->len, ngx_cycle->log);
    if (c == NULL) {
        return NULL;
    }
    c->sn.str.data = (u_char *) c + sizeof(ngx_autocert_cert_t);
    ngx_memcpy(c->sn.str.data, store->data, store->len);
    c->sn.str.len = store->len;
    c->sn.node.key = hash;
    ngx_autocert_cert_unloaded(c);

    if (runtime) {
        if (ngx_autocert_cache_runtime_count >= NGX_AUTOCERT_REQUESTS_MAX) {
            old = ngx_queue_data(ngx_queue_last(&ngx_autocert_cache_lru),
                                  ngx_autocert_cert_t, queue);
            ngx_queue_remove(&old->queue);
            ngx_rbtree_delete(&ngx_autocert_cache_rbtree, &old->sn.node);
            ngx_autocert_cache_free(old);
            ngx_autocert_cache_runtime_count--;
        }
        c->runtime = 1;
        ngx_queue_insert_head(&ngx_autocert_cache_lru, &c->queue);
        ngx_autocert_cache_runtime_count++;
    }
    ngx_rbtree_insert(&ngx_autocert_cache_rbtree, &c->sn.node);
    return c;
}


/* Free individually owned cert nodes at reload; recursion is O(log n). */
static void
ngx_autocert_serve_free_cache_certs(ngx_rbtree_node_t *node,
    ngx_rbtree_node_t *sentinel)
{
    ngx_autocert_cert_t  *c;

    if (node == sentinel) {
        return;
    }

    ngx_autocert_serve_free_cache_certs(node->left, sentinel);
    ngx_autocert_serve_free_cache_certs(node->right, sentinel);

    c = (ngx_autocert_cert_t *) node;     /* sn.node is first member */
    ngx_autocert_cache_free(c);
}


/*
 * `master_process off` reload of the per-worker serve state. In single-process
 * mode the worker survives a SIGHUP, so the lazily-built configured-name gate
 * and the cert cache stay bound to the old config — a removed name would remain
 * servable, and stale cert nodes would linger. Free the cert nodes and drop
 * the configured-name pool, then clear the build latches so the next handshake
 * rebuilds the gate and cache from the new config. Called from init_module on
 * the single-process path only.
 */
void
ngx_autocert_serve_reload(void)
{
    ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                  "autocert: reload (master_process off) — dropping per-worker "
                  "cert cache and name gate for rebuild");

    if (ngx_autocert_cache_pool != NULL) {
        ngx_autocert_serve_free_cache_certs(ngx_autocert_cache_rbtree.root,
                                            &ngx_autocert_cache_sentinel);
        ngx_destroy_pool(ngx_autocert_cache_pool);
        ngx_autocert_cache_pool = NULL;
    }

    ngx_queue_init(&ngx_autocert_cache_lru);
    ngx_autocert_cache_runtime_count = 0;
    ngx_autocert_cache_pq_bytes = 0;

    /* Both rbtrees are now freed; drop the dangling roots. The
     * lazy rebuild re-inits them into a fresh pool on the next handshake. */
    ngx_memzero(&ngx_autocert_cache_rbtree, sizeof(ngx_rbtree_t));
    ngx_memzero(&ngx_autocert_names_rbtree, sizeof(ngx_rbtree_t));
    ngx_autocert_names_built = 0;
    ngx_autocert_names_failed = 0;
}


static void
ngx_autocert_cert_cb_cycle_abort(void *data)
{
    ngx_cycle_t  *cycle = data;

    if (ngx_autocert_cert_cb_pending_cycle != cycle) {
        return;
    }

    ngx_autocert_cert_cb_pending = NULL;
    ngx_autocert_cert_cb_pending_arg = NULL;
    ngx_autocert_cert_cb_pending_cycle = NULL;
}


/* Start the cycle registration transaction before postconfiguration. */
ngx_int_t
ngx_autocert_cert_cb_cycle_begin(ngx_conf_t *cf)
{
    ngx_pool_cleanup_t  *cln;

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        return NGX_ERROR;
    }

    ngx_autocert_cert_cb_pending = NULL;
    ngx_autocert_cert_cb_pending_arg = NULL;
    ngx_autocert_cert_cb_pending_cycle = cf->cycle;

    cln->handler = ngx_autocert_cert_cb_cycle_abort;
    cln->data = cf->cycle;

    return NGX_OK;
}


/* Commit only the registration staged by the successfully installed cycle. */
void
ngx_autocert_cert_cb_cycle_publish(ngx_cycle_t *cycle)
{
    if (ngx_autocert_cert_cb_pending_cycle == cycle) {
        ngx_autocert_cert_cb_next = ngx_autocert_cert_cb_pending;
        ngx_autocert_cert_cb_next_arg = ngx_autocert_cert_cb_pending_arg;
    } else {
        ngx_autocert_cert_cb_next = NULL;
        ngx_autocert_cert_cb_next_arg = NULL;
    }

    /* Publish the tuple only after its callback and argument are complete. */
    ngx_autocert_cert_cb_next_cycle = cycle;

    ngx_autocert_cert_cb_pending = NULL;
    ngx_autocert_cert_cb_pending_arg = NULL;
    ngx_autocert_cert_cb_pending_cycle = NULL;
}

/*
 * Register a consumer's cert callback. See the contract in
 * ngx_autocert_serve.h. Exported (default visibility) — the only symbol this
 * module exports; a consumer resolves it with dlsym(RTLD_DEFAULT, ...) so that
 * autocert being absent is a NULL lookup rather than an unresolved symbol that
 * would stop nginx booting.
 *
 * Called from the consumer's postconfiguration, once per cycle. The callback
 * is staged until init_module publishes the successfully installed cycle.
 */
ngx_int_t
ngx_autocert_cert_cb_register(ngx_int_t (*next)(SSL *ssl_conn, void *arg),
    void *arg)
{
    if (next == NULL || ngx_autocert_cert_cb_pending_cycle == NULL) {
        return NGX_ERROR;
    }

    ngx_autocert_cert_cb_pending = next;
    ngx_autocert_cert_cb_pending_arg = arg;

    return NGX_OK;
}


/*
 * Invoke a registered consumer, if one registered for THIS cycle. Returns the
 * consumer's verdict (NGX_OK = it installed a cert, NGX_DECLINED = we proceed,
 * NGX_ERROR = fail the handshake), or NGX_DECLINED when no consumer is live.
 */
static ngx_int_t
ngx_http_autocert_cert_cb_delegate(SSL *ssl_conn, ngx_connection_t *c)
{
    ngx_int_t   rc;
    ngx_uint_t  level;

    if (ngx_autocert_cert_cb_next == NULL
        || ngx_autocert_cert_cb_next_cycle != (ngx_cycle_t *) ngx_cycle)
    {
        return NGX_DECLINED; /* no consumer registered this cycle */
    }

    rc = ngx_autocert_cert_cb_next(ssl_conn, ngx_autocert_cert_cb_next_arg);

    if (rc != NGX_OK && rc != NGX_DECLINED && rc != NGX_ERROR) {
        /* A consumer that returns garbage must not be able to smuggle an
         * unvetted certificate onto the connection, nor silently suppress our
         * own lookup. Treat anything off-contract as "declined" and say so. */
        level = ngx_autocert_cert_cb_garbage ? NGX_LOG_DEBUG : NGX_LOG_ERR;
        ngx_autocert_cert_cb_garbage = 1;   /* once per worker */
        ngx_log_error(level, c->log, 0,
                      "autocert: cert_cb consumer returned %i, expected "
                      "NGX_OK/NGX_DECLINED/NGX_ERROR; ignoring it", rc);
        return NGX_DECLINED;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "autocert: cert_cb consumer returned %i", rc);

    return rc;
}


static ngx_int_t
ngx_http_autocert_local_ip(ngx_connection_t *c,
    ngx_autocert_serve_vhost_t *vhost, ngx_str_t *host)
{
    ngx_str_t                 address;
    struct sockaddr          *sa;
    struct sockaddr_in       *sin;
#if (NGX_HAVE_INET6)
    struct in6_addr          *v6;
#endif
    ngx_str_node_t           *node;
    ngx_http_connection_t    *hc;

    if (vhost->owner == NULL || c->listening->type != SOCK_STREAM) {
        return NGX_DECLINED;
    }

    /* Core chooses this default from the accepted socket's address and port.
     * The cert callback must belong to that same server. */
    hc = c->data;
    if (hc == NULL || hc->addr_conf->default_server != vhost->owner
        || hc->conf_ctx != vhost->owner->ctx
        || ngx_connection_local_sockaddr(c, NULL, 0) != NGX_OK)
    {
        return NGX_DECLINED;
    }

    sa = c->local_sockaddr;
    switch (sa->sa_family) {

    case AF_INET:
        sin = (struct sockaddr_in *) sa;
        address.data = (u_char *) &sin->sin_addr.s_addr;
        address.len = sizeof(sin->sin_addr.s_addr);
        break;

#if (NGX_HAVE_INET6)
    case AF_INET6:
        v6 = &((struct sockaddr_in6 *) sa)->sin6_addr;
        address.data = v6->s6_addr;
        address.len = sizeof(v6->s6_addr);

        /* An IPv4 connection accepted on a dual-stack socket needs an
         * IPv4 SAN. Keep the listener identity core selected above. */
        if (IN6_IS_ADDR_V4MAPPED(v6)) {
            address.len = sizeof(in_addr_t);
            address.data += sizeof(v6->s6_addr) - address.len;
        }
        break;
#endif

    default:
        return NGX_DECLINED;
    }

    node = ngx_str_rbtree_lookup(&vhost->ips, &address,
                                ngx_crc32_short(address.data, address.len));
    if (node == NULL) {
        return NGX_DECLINED;
    }

    *host = ((ngx_autocert_serve_ip_t *) node)->name;
    return NGX_OK;
}


static int
ngx_http_autocert_cert_cb(SSL *ssl_conn, void *arg)
{
    static ngx_autocert_log_stamp_t  pq_install_logged, pq_no_cert_logged,
                                     slot_install_logged, no_installable_logged;
    ngx_uint_t                       level;
    ngx_autocert_serve_vhost_t *vhost = arg;
    ngx_autocert_serve_ctx_t   *sctx = vhost->serve;
    ngx_connection_t          *c;
    ngx_autocert_cert_t       *cert;
    ngx_str_t                  host, store, identity;
    u_char                     host_buf[256];
    u_char                     wc_buf[256];
    u_char                     key_buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];
    const char                *servername;
    uint32_t                   hash, store_hash;
    ngx_uint_t                 runtime = 0;
    ngx_uint_t                 require_pq = 0, strict_vhost = 0;
#if (NGX_AUTOCERT_REQUIRE_LANDMARK_TEST \
     && NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    ngx_uint_t                 tai_attached = 0;
#endif

    c = ngx_ssl_get_connection(ssl_conn);
    if (c == NULL) {
        return 1;
    }

#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    strict_vhost = vhost->pq_load == NGX_AUTOCERT_PQ_SERVE_REQUIRE;
#endif

    servername = SSL_get_servername(ssl_conn, TLSEXT_NAMETYPE_host_name);
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "autocert: cert_cb sni=\"%s\"",
                   servername ? servername : (const char *) "");

    /*
     * M10b tls-alpn-01: the ClientHello flagged this handshake as the CA's
     * "acme-tls/1" validation connection. Serve the challenge certificate for
     * the SNI instead of the real/bootstrap one. acme-tls/1 mandates SNI; a
     * missing or unknown name leaves nothing valid to present, so fail the
     * handshake rather than leak the bootstrap cert under acme-tls/1.
     */
    if (sctx->alpn_zone != NULL
        && ngx_autocert_alpn_conn_index != -1
        && SSL_get_ex_data(ssl_conn, ngx_autocert_alpn_conn_index) != NULL)
    {
        if (servername == NULL) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "autocert: acme-tls/1 handshake without SNI, "
                           "failing");
            return 0;
        }

        host.data = (u_char *) servername;
        host.len = ngx_strlen(servername);

        if (host.len == 0 || host.len > NGX_AUTOCERT_ALPN_DOMAIN_MAX) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "autocert: acme-tls/1 SNI length %uz out of range, "
                           "failing", host.len);
            return 0;
        }
        ngx_strlow(host_buf, host.data, host.len);
        host.data = host_buf;

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "autocert: acme-tls/1 challenge for \"%V\"", &host);

        return ngx_http_autocert_serve_alpn_cert(c, ssl_conn, sctx, &host,
                                                 strict_vhost);
    }

#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    /* Scope this test policy to full HTTP handshakes over TCP.
     * The challenge branch above retains its own credential policy. */
    require_pq = strict_vhost
                 && !SSL_session_reused(ssl_conn)
                 && c->listening->type == SOCK_STREAM
                 && (c->sockaddr->sa_family == AF_INET
#if (NGX_HAVE_INET6)
                     || c->sockaddr->sa_family == AF_INET6
#endif
                    );
#endif

    /*
     * Consumer delegation (autolabel B3), BEFORE our own lookup but AFTER the
     * acme-tls/1 branch above: an ACME validation handshake must present the
     * challenge cert and nothing else, so a consumer never gets to answer it.
     *
     * A consumer installs no cert_cb of its own (OpenSSL would replace ours),
     * so this call is the only way its per-container certs reach the handshake.
     * It also runs when there is no SNI, before looking for a local IP leaf.
     * A consumer can still reject a PQ-required connection. Serving
     * it requires the managed snapshot below.
     */
    switch (ngx_http_autocert_cert_cb_delegate(ssl_conn, c)) {

    case NGX_OK:
        return !require_pq;

    case NGX_ERROR:
        return 0;

    default:                              /* NGX_DECLINED: our turn */
        break;
    }

    if (servername == NULL) {
        if (sctx->names == NULL
            || ngx_http_autocert_local_ip(c, vhost, &host) != NGX_OK)
        {
            return !require_pq;   /* no configured local identity */
        }

    } else {
        host.data = (u_char *) servername;
        host.len = ngx_strlen(servername);

        if (host.len == 0 || host.len > 255) {
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "autocert: SNI length %uz out of range%s", host.len,
                           require_pq ? "" : ", keeping bootstrap cert");
            return !require_pq;
        }
        ngx_strlow(host_buf, host.data, host.len);
        host.data = host_buf;
    }

    /*
     * Lazily create the per-worker cache pool on first handshake. Done here
     * (not init_process) so it lands in the worker, and only when an autocert
     * server actually receives a connection. The configured-name lookup index
     * (gate, below) is built into the same pool on the same first pass.
     */
    if (ngx_autocert_cache_pool == NULL) {
        /* A connection log dies on disconnect, before this pool's reload. */
        ngx_autocert_cache_pool = ngx_create_pool(4096, ngx_cycle->log);
        if (ngx_autocert_cache_pool == NULL) {
            return !require_pq;
        }
        ngx_rbtree_init(&ngx_autocert_cache_rbtree,
                        &ngx_autocert_cache_sentinel,
                        ngx_str_rbtree_insert_value);
        ngx_queue_init(&ngx_autocert_cache_lru);
        ngx_queue_init(&ngx_autocert_cache_pq_queue);
        ngx_autocert_cache_runtime_count = 0;
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "autocert: initialized worker cert cache");
    }

    /*
     * Build the configured-name lookup index once. Each node is an
     * ngx_str_node_t keyed by crc32(name); the gate below does an O(log n)
     * lookup instead of an O(n) scan of sctx->names on every handshake. If a
     * node alloc fails we leave the index unbuilt and fall back to the linear
     * scan for safety. ngx_autocert_names_built marks completion (and the
     * "no gate configured" case where sctx->names is NULL/empty);
     * ngx_autocert_names_failed makes an alloc failure permanent so we don't
     * re-attempt (and re-leak a partial tree) on every later handshake.
     */
    if (!ngx_autocert_names_built && !ngx_autocert_names_failed) {
        ngx_rbtree_init(&ngx_autocert_names_rbtree,
                        &ngx_autocert_names_sentinel,
                        ngx_str_rbtree_insert_value);

        if (sctx->names != NULL) {
            ngx_str_t       *nm = sctx->names->elts;
            ngx_uint_t       i;
            ngx_str_node_t  *sn;

            for (i = 0; i < sctx->names->nelts; i++) {
                sn = ngx_palloc(ngx_autocert_cache_pool,
                                sizeof(ngx_str_node_t) + nm[i].len);
                if (sn == NULL) {
                    /* Partially-built nodes are unreachable but harmless (they
                     * stay in the cache pool for the worker's life). Mark the
                     * build permanently failed so we use the linear-scan gate
                     * from now on instead of rebuilding + re-leaking. */
                    ngx_autocert_names_failed = 1;
                    break;
                }
                sn->str.data = (u_char *) sn + sizeof(ngx_str_node_t);
                ngx_memcpy(sn->str.data, nm[i].data, nm[i].len);
                sn->str.len = nm[i].len;
                sn->node.key = ngx_crc32_short(nm[i].data, nm[i].len);
                ngx_rbtree_insert(&ngx_autocert_names_rbtree, &sn->node);
            }

            if (i == sctx->names->nelts) {
                ngx_autocert_names_built = 1;
            }
        } else {
            ngx_autocert_names_built = 1;    /* no gate: serve any SNI */
        }
    }

    hash = ngx_crc32_short(host.data, host.len);

    /*
     * Resolve the selected identifier to a store key.
     *
     * Gate: only serve names this instance is configured to issue for. Bounds
     * the per-worker cache to the config-sized name set, so an SNI flood cannot
     * grow worker memory or create cache entries.
     *
     * D4 wildcard: if the SNI is not an exact configured name, try the
     * leading-label wildcard parent "*.<rest>" (RFC 6125 — exactly one label).
     * On a match the cache + store are keyed by the SHARED wildcard segment
     * "_wildcard_.<rest>", NOT the SNI: every subdomain under one wildcard maps
     * to a single cache entry + a single cert dir, so the cache stays bounded
     * by the configured wildcard count (an SNI flood under "*.example.com"
     * cannot create unbounded entries).
     */
    store = host;
    store_hash = hash;
    identity = host;            /* the name the stored leaf must cover */

    /*
     * By default the store key is the name verbatim — an identity map for a dns
     * name. An IP identifier, however, is stored under its fs_segment form
     * (IPv6 -> "_ip6_..." since ':' is not a legal path segment), so an IP SNI
     * must be mapped the same way the driver mapped it at issuance or the store
     * lookup misses. IPv4 maps to itself; only IPv6 actually changes.
     */
    if (ngx_autocert_str_is_ip(&host, NULL) != 0) {
        size_t  seg_len = ngx_autocert_fs_segment(key_buf, sizeof(key_buf),
                                                  &host);
        if (seg_len != 0) {
            store.data = key_buf;
            store.len = seg_len;
            store_hash = ngx_crc32_short(store.data, store.len);
        }
    }

    if ( sctx->names != NULL &&
         !ngx_autocert_serve_name_match( sctx, &host, hash ) ) {
        ngx_int_t   matched = 0;
        u_char     *dot;

        if (servername == NULL) {
            return !require_pq;   /* local IP needs an exact name */
        }

        dot = ngx_strlchr(host.data, host.data + host.len, '.');

        /* require a non-empty left label (dot > host.data) and a non-empty
         * remainder: "*.rest" replaces exactly one label (RFC 6125), so a
         * leading-dot SNI like ".example.com" must not match. */
        if (dot != NULL && dot > host.data && dot + 1 < host.data + host.len) {
            ngx_str_t  wc;
            size_t     rest = (size_t) (host.data + host.len - (dot + 1));

            wc.len = 2 + rest;
            if (wc.len <= sizeof(wc_buf)) {
                wc_buf[0] = '*';
                wc_buf[1] = '.';
                ngx_memcpy(wc_buf + 2, dot + 1, rest);
                wc.data = wc_buf;

                if (ngx_autocert_serve_name_match(sctx, &wc,
                        ngx_crc32_short(wc.data, wc.len)))
                {
                    store.len = ngx_autocert_fs_segment(key_buf,
                                                        sizeof(key_buf), &wc);
                    if (store.len != 0) {
                        store.data = key_buf;
                        store_hash = ngx_crc32_short(store.data, store.len);
                        identity = wc;
                        matched = 1;
                    }
                }
            }
        }

        /*
         * A4 runtime fallback: not a configured (or wildcard-configured) name,
         * but a previously issued leaf may still be available during renewal
         * (see ngx_autocert_requests.h). Runtime certs are stored under the
         * concrete host (no wildcard cover — driver.c A3.5 comment), so on a
         * hit `store`/`store_hash` stay the plain SNI (already set above).
         */
        if (!matched && sctx->requests_zone != NULL
            && ngx_autocert_requests_available(sctx->requests_zone, &host))
        {
            matched = 1;
            runtime = 1;
        }

        if (!matched) {
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "autocert: SNI \"%V\" not configured%s", &host,
                           require_pq ? "" : ", keeping bootstrap cert");
            return !require_pq;
        }
    }

    /* No configured-name gate also means no finite configured set to pin. */
    cert = ngx_autocert_cache_get(&store, store_hash,
                                   runtime || sctx->names == NULL);
    if (cert == NULL) {
        return !require_pq;
    }

    /*
     * Reload if the files changed. A transient failure (missing/unreadable/
     * malformed) leaves the previously cached cert intact — we keep serving the
     * last-good cert rather than dropping to the bootstrap one, so a renewal
     * race or a momentary read error doesn't break live TLS. The store key is
     * the wildcard segment for a wildcard match, so it reads the shared dir.
     * The identity check then uses the wildcard name, not the SNI: the entry
     * is shared, so the verdict must not depend on which subdomain asked
     * first.
     */
    {
        ngx_uint_t  s, pq = 0, usable = 0, installed = 0, pq_failed = 0;
        ngx_uint_t  rest, pq_installed = 0;
        time_t      now = ngx_time();

        /*
         * Two independent bounds, both required. The first throttles the disk
         * stat/reload of ALL slots to at most once per second per name
         * (including the never-loaded case, so a connection storm against a
         * not-yet-issued name doesn't stat() every handshake); checked starts
         * at 0, so the first handshake always loads.
         *
         *   now != cert->checked        per-NAME: at most one disk refresh per
         *                               second for this cache entry.
         *   loadcap_admit(...)          per-WORKER: at most `load_limit` disk
         *                               refreshes per second across ALL names.
         *
         * The per-name one alone is useless against an SNI flood, since every
         * distinct name is a distinct entry (see ngx_autocert_loadcap.h). The
         * per-name test comes first deliberately: it is free and it is the
         * common case, so a busy server serving cached certs never charges the
         * global budget and can never starve a genuinely new name.
         *
         * When the budget is exhausted we fall through with `cert->checked`
         * DELIBERATELY NOT updated. That does two things: this handshake
         * installs whatever the slots already hold (the last-good certificate
         * for this exact name, or nothing at all — in which case the code below
         * returns 1 and nginx serves its configured/bootstrap certificate, as
         * it does pre-issuance), and the load is retried on the very next
         * handshake once the second rolls over. Leaving `checked` alone is what
         * makes this a DEFERRAL rather than a drop; setting it here would
         * suppress the retry for the rest of the second. No path here can serve
         * another name's certificate or fail the handshake.
         *
         * A deferral also sets cert->deferred, which is passed back to the cap
         * from the next second on, so that the name may draw on the retry
         * reserve. EVERY denial is marked, unfiltered: that keeps cache
         * warm-up at full throughput after a reload. The deferred set stays
         * bounded because of the `matched` gate above: a cache entry exists
         * only for a configured, wildcard-covered or runtime-issued name,
         * never for an attacker-chosen SNI. The resulting fairness property
         * and its threshold are in ngx_autocert_loadcap.h (FAIRNESS).
         */
        if (now != cert->checked
            && ngx_autocert_cache_admit(cert, vhost, sctx, now, &pq))
        {
            cert->checked = now;
            cert->deferred = 0;         /* refreshed: no longer owed a retry */
            /* A PQ-only second is always followed by a classical one. */
            cert->pq_only = (pq == NGX_AUTOCERT_PQ_ONLY);

            /* A PQ-only window reads the owed snapshots alone; the classical
             * slots refresh in the next second (ngx_autocert_cache_admit). */
            for (s = 0;
                 pq != NGX_AUTOCERT_PQ_ONLY && s < NGX_AUTOCERT_NSLOTS;
                 s++)
            {
                if (!(sctx->slot_mask & ((ngx_uint_t) 1 << s))) {
                    /* Slot not config-enabled (e.g. dropped in a dual->single
                     * rollback): never load it, and drop anything we cached for
                     * it earlier so it can't keep being served. */
                    ngx_autocert_slot_t  *sl = &cert->slots[s];

                    if (sl->cert != NULL) {
                        X509_free(sl->cert);
                        sl->cert = NULL;
                    }
                    if (sl->chain != NULL) {
                        sk_X509_pop_free(sl->chain, X509_free);
                        sl->chain = NULL;
                    }
                    if (sl->key != NULL) {
                        EVP_PKEY_free(sl->key);
                        sl->key = NULL;
                    }
                    sl->mtime = -1;
                    sl->uniq = NGX_AUTOCERT_UNIQ_NEVER_LOADED;
                    continue;
                }
                (void) ngx_http_autocert_cache_reload(cert, s, &store,
                                                      &identity, sctx,
                                                      c->log);
            }

            /* Before the refresh below, which may need the bytes. */
            ngx_autocert_cache_pq_sweep(now);

            /* The private PQ variants: the admission paid for a cold load
             * or an owed warm read. Warm refreshes charge only actual reads. */
            if (pq != NGX_AUTOCERT_PQ_UNPAID
                || (vhost->pq_load && cert->pq_checked))
            {
                ngx_autocert_cache_pq_refresh(cert, &store, sctx, now,
                                              pq != NGX_AUTOCERT_PQ_UNPAID,
                                              c->log);

            } else {
                /* No PQ file work here (a policy-off server, or an unpaid
                 * cold load), but a generation an earlier PQ server loaded
                 * must not outlive its certificate: purge it in memory.
                 * The selection below still gates any install on
                 * the SNI server's policy and the generation's validity. */
                ngx_autocert_cache_pq_purge(cert, &store, now, c->log);
            }

        } else if (now != cert->checked) {
            /* Denied. Remember it, so this name presents as a retry in a later
             * window and may draw on the reserve the flood cannot reach. The
             * first denial counts: a denied retry keeps its standing. */
            if (!cert->deferred) {
                cert->deferred = 1;
                cert->denied = now;
            }
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "autocert: handshake load budget exhausted, "
                           "serving cached cert for \"%V\"", &host);
        }

#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
#if (NGX_AUTOCERT_REQUIRE_LANDMARK_TEST)
        if (require_pq) {
            tai_attached = ngx_autocert_pq_offer_tai(ssl_conn, cert, &host,
                                    servername != NULL, now, 1, NULL, c->log);
        }
#endif
#endif

        /*
         * PQC-13a: the held standalone chain replaces every classical slot
         * only for a TLS 1.3 client that shares its leaf's ML-DSA parameter
         * set AND names an issuer of that chain in certificate_authorities. An
         * offer alone is not trust: a client with no such CA name may not
         * anchor the PQ chain, so it cannot use the standalone. The generation
         * must be valid and its leaf cover the concrete name, as the classical
         * slots are checked.
         * A policy-off server or a name with no standalone pays the first
         * test alone, before any OpenSSL query.
         */
        if (vhost->pq_load && cert->pq[0].slot.cert != NULL
            && (!strict_vhost || cert->pq[0].proven)
            && ngx_autocert_pq_client_shares(ssl_conn, cert->pq[0].alg)
            && ngx_autocert_pq_client_trusts(ssl_conn, &cert->pq[0].slot)
            && ngx_autocert_pq_selectable(&cert->pq[0].slot, &host,
                                          servername != NULL, now)
            && ngx_autocert_pq_chain_ok(ssl_conn, &cert->pq[0], c->log))
        {
            ngx_autocert_slot_t  *sl = &cert->pq[0].slot;

            /* Exclusive, and in the classical loop's order: the chain binds
             * to the certificate the preceding use_certificate set. A failed
             * install leaves the SSL half set, so it is cleared again and
             * logged. Only a fallback-eligible connection can install EC/RSA.
             */
            SSL_certs_clear(ssl_conn);

            if (ngx_autocert_slot_install(ssl_conn, sl)) {
                pq_installed = 1;
                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                               "autocert: PQ standalone certificate for "
                               "\"%V\"", &host);

            } else {
                SSL_certs_clear(ssl_conn);
                pq_failed = 1;
                level = ngx_autocert_log_level(&pq_install_logged, 0,
                                               NGX_LOG_ERR);
                ngx_ssl_error(level, c->log, 0,
                              "autocert: installing PQ standalone certificate "
                              "for \"%V\" failed%s", &host,
                              require_pq ? "" : ", serving EC/RSA");
            }
        }

#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
        if (vhost->pq_load == NGX_AUTOCERT_PQ_SERVE_AUTO) {
            ngx_autocert_pq_offer_tai(ssl_conn, cert, &host,
                                      servername != NULL, now, 0,
                                      pq_installed ? cert->pq[0].alg : NULL,
                                      c->log);
        }
#endif

        if (pq_installed) {
            return 1;
        }

        if (require_pq) {
#if (NGX_AUTOCERT_REQUIRE_LANDMARK_TEST \
     && NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
            if (tai_attached) {
                /* Let libssl select a matching attached credential. With
                 * legacy slots cleared, an unmatched offer fails TLS. */
                SSL_certs_clear(ssl_conn);
                return 1;
            }
#endif
            return 0;
        }

        /* Reload failures retain the last-good slot, but time still advances.
         * Select currently valid slots before clearing the inherited bootstrap,
         * using the same time for selection and binding on this handshake. */
        for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
            if (ngx_autocert_slot_usable(&cert->slots[s], now)) {
                usable |= ((ngx_uint_t) 1U << s);
            }
        }
        if (usable == 0) {
            if (pq_failed) {
                /* The failed PQ install already dropped the inherited
                 * bootstrap cert, and there is no classical slot to present:
                 * fail closed rather than hand out an empty SSL. */
                level = ngx_autocert_log_level(&pq_no_cert_logged, 0,
                                               NGX_LOG_ERR);
                ngx_log_error(level, c->log, 0,
                              "autocert: no usable cert for \"%V\" after a "
                              "failed PQ install", &host);
                return 0;
            }
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "autocert: no usable cert for \"%V\", keeping "
                           "bootstrap cert", &host);
            return 1;                     /* no usable leaf -> bootstrap */
        }

        rest = usable;
        usable = ngx_autocert_prefer_valid_path(ssl_conn, cert, usable, &host,
                                                now, c->log);
        rest &= ~usable;

        /*
         * Install EVERY selected slot (EC and/or RSA) on this connection so the
         * handshake selects by the client's offered sigalgs/ciphers.
         *
         * set1_chain acts on the SSL's "current" certificate, which is the one
         * the immediately preceding use_certificate set. So per slot we MUST
         * call use_certificate -> use_PrivateKey -> set1_chain in that order,
         * before moving to the next slot — otherwise the second slot's chain
         * would overwrite the first slot's. A partial bind would hand the
         * client a key not matching its cert, so after a failure the SSL is
         * cleared and the other slot installed alone, also one that was left
         * out for its path (`rest`); with no other slot the handshake fails.
         * The empty chain is set explicitly so a stale ctx intermediate never
         * ships with a fresh leaf.
         *
         * Clear the inherited certs first: nginx seeds the listener's SSL_CTX
         * with a bootstrap self-signed (EC) cert so the socket can come up
         * pre-issuance, and that cert is inherited onto this SSL. If we install
         * only an RSA leaf (EC slot empty — e.g. a single `autocert_key_type
         * rsa3072;` config, or before the EC variant issues), the bootstrap EC
         * cert would LINGER in the SSL's EC slot and an ECDSA-preferring client
         * would be handed the bootstrap cert instead of our RSA one. Dropping
         * all inherited certs here means only the slots we install below are
         * presented. (SSL_certs_clear is per-SSL; the CTX bootstrap is intact
         * for the next connection that installs nothing and returns 1.)
         */
        SSL_certs_clear(ssl_conn);

        for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
            ngx_autocert_slot_t  *sl = &cert->slots[s];

            if (!(usable & ((ngx_uint_t) 1U << s))) {
                continue;
            }

            if (!ngx_autocert_slot_install(ssl_conn, sl)) {
                usable &= ~((ngx_uint_t) 1U << s);
                level = ngx_autocert_log_level(&slot_install_logged, 0,
                                               NGX_LOG_ERR);
                ngx_log_error(level, c->log, 0,
                              "autocert: installing certificate for \"%V\" "
                              "(slot %ui) failed: %s%s", &host, s,
                              ngx_autocert_ssl_reason(),
                              (usable | rest) ? "; serving the other key type"
                                              : "");
                if ((usable | rest) == 0) {
                    return 0;       /* nginx logs the queued reason */
                }

                /* A queued error would fail the handshake that continues. */
                ERR_clear_error();

                if (usable == 0) {
                    /* Asked again, so that an ended path is logged. */
                    usable = ngx_autocert_prefer_valid_path(ssl_conn, cert,
                                                            rest, &host, now,
                                                            c->log);
                    rest &= ~usable;
                }

                SSL_certs_clear(ssl_conn);
                installed = 0;
                s = (ngx_uint_t) -1;    /* start again without this slot */
                continue;
            }
            installed++;
        }

        if (installed == 0) {
            /* Defensive if selection and binding ever diverge: we already
             * cleared the inherited bootstrap cert, so returning 1 would hand
             * the client a certificate-less SSL. Fail the handshake. */
            level = ngx_autocert_log_level(&no_installable_logged, 0,
                                           NGX_LOG_ERR);
            ngx_log_error(level, c->log, 0,
                          "autocert: no installable cert for \"%V\" after "
                          "clearing inherited certs", &host);
            return 0;
        }
    }

    return 1;
}


/*
 * Whether the OpenSSL call that just failed may succeed on a retry. A failed
 * realloc inside OpenSSL 3.5 queues nothing and only sets errno, so `err` is
 * the errno the call left. The caller sets errno to 0 right before the call:
 * an older ENOMEM must not turn a bad certificate into an endless retry.
 */
static ngx_inline ngx_int_t
ngx_autocert_openssl_transient(ngx_err_t err)
{
    return ngx_http_autocert_openssl_error_transient(err == ENOMEM ? err : 0);
}


/* A successful comparison can leave errno set. Attribute a resource failure
 * only to the bound that returned 0, using that call's own error state. */
static int
ngx_autocert_leaf_bound_cmp(const ASN1_TIME *bound, time_t *now,
    ngx_uint_t *retry)
{
    int  cmp;

    ERR_clear_error();
    errno = 0;
    cmp = X509_cmp_time(bound, now);
    *retry = cmp == 0 && ngx_autocert_openssl_transient(errno);
    return cmp;
}


/*
 * One validity bound as seconds since 1970, clamped to 0 ..
 * NGX_MAX_TIME_T_VALUE. X509_cmp_time() keeps its strict format rules.
 * NGX_DECLINED: the time does not parse; NGX_AGAIN: out of memory.
 */
static ngx_int_t
ngx_autocert_time_parse(const ASN1_TIME *t, time_t *out)
{
    int        days, secs;
    time_t     zero = 0;
    int64_t    value;
    struct tm  epoch, tm;

    ERR_clear_error();
    errno = 0;

    /* 0 is an error, not "equal"; only an allocation failure is transient. */
    if (X509_cmp_time(t, &zero) == 0) {
        return ngx_autocert_openssl_transient(errno) ? NGX_AGAIN : NGX_DECLINED;
    }

    ngx_memzero(&epoch, sizeof(struct tm));
    epoch.tm_year = 70;
    epoch.tm_mday = 1;

    if (ASN1_TIME_to_tm(t, &tm) != 1
        || OPENSSL_gmtime_diff(&days, &secs, &epoch, &tm) != 1)
    {
        return NGX_DECLINED;
    }

    value = (int64_t) days * 86400 + secs;

    if (value < 0) {
        value = 0;

    } else if (value > (int64_t) NGX_MAX_TIME_T_VALUE) {
        value = (int64_t) NGX_MAX_TIME_T_VALUE;
    }

    *out = (time_t) value;

    return NGX_OK;
}


/* Both bounds of one certificate. A time that does not parse leaves 0, 0:
 * never usable. NGX_AGAIN: out of memory. */
static ngx_int_t
ngx_autocert_cert_window(X509 *cert, time_t *not_before, time_t *not_after)
{
    ngx_int_t  rc;

    rc = ngx_autocert_time_parse(X509_get0_notBefore(cert), not_before);

    if (rc == NGX_OK) {
        rc = ngx_autocert_time_parse(X509_get0_notAfter(cert), not_after);
    }

    if (rc != NGX_OK) {
        *not_before = 0;
        *not_after = 0;
    }

    return rc == NGX_AGAIN ? NGX_AGAIN : NGX_OK;
}


/*
 * Parse the validity of a newly loaded generation, so that a handshake only
 * compares numbers. NGX_AGAIN: out of memory, the load failed and is retried.
 */
static ngx_int_t
ngx_autocert_slot_validity(ngx_autocert_slot_t *sl)
{
    int     i, n;
    time_t  not_before, not_after;

    if (ngx_autocert_cert_window(sl->cert, &sl->not_before, &sl->not_after)
        != NGX_OK)
    {
        return NGX_AGAIN;
    }

    sl->path_not_before = sl->not_before;
    sl->path_not_after = sl->not_after;

    n = (sl->chain != NULL) ? sk_X509_num(sl->chain) : 0;

    for (i = 0; i < n; i++) {
        if (ngx_autocert_cert_window(sk_X509_value(sl->chain, i), &not_before,
                                     &not_after)
            != NGX_OK)
        {
            return NGX_AGAIN;
        }

        sl->path_not_before = ngx_max(sl->path_not_before, not_before);
        sl->path_not_after = ngx_min(sl->path_not_after, not_after);
    }

    return NGX_OK;
}


/*
 * Narrow the path bounds of a classical slot to the certificates a client needs
 * to verify the leaf: a stored root or an unrelated certificate does not count.
 * A malformed time leaves a path that is never valid. NGX_AGAIN: out of memory.
 */
static ngx_int_t
ngx_autocert_slot_path(ngx_autocert_slot_t *sl)
{
    time_t            not_before = 0, not_after = 0;
    ngx_int_t         rc;
    const ASN1_TIME  *before, *after;

    sl->path_not_before = 0;
    sl->path_not_after = 0;

    rc = ngx_http_autocert_path_validity(sl->cert, sl->chain, &before, &after);
    if (rc != NGX_OK) {
        return rc == NGX_ERROR ? NGX_AGAIN : NGX_OK;
    }

    rc = ngx_autocert_time_parse(before, &not_before);
    if (rc == NGX_OK) {
        rc = ngx_autocert_time_parse(after, &not_after);
    }
    if (rc != NGX_OK) {
        return rc == NGX_AGAIN ? NGX_AGAIN : NGX_OK;
    }

    sl->path_not_before = not_before;
    sl->path_not_after = not_after;

    return NGX_OK;
}


/* Do both sides have a cipher that a key of this type authenticates, with a
 * key exchange that the server can do? */
static ngx_uint_t
ngx_autocert_client_auth(SSL *ssl_conn, int auth)
{
    int                    i, j, dhe;
    uint32_t               id;
    const SSL_CIPHER      *cipher;
    STACK_OF(SSL_CIPHER)  *server, *client;

    server = SSL_get_ciphers(ssl_conn);
    client = SSL_get_client_ciphers(ssl_conn);
    dhe = SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl_conn),
                              ngx_autocert_dh_index) != NULL;

    for (i = 0; i < sk_SSL_CIPHER_num(server); i++) {
        cipher = sk_SSL_CIPHER_value(server, i);

        if (SSL_CIPHER_get_auth_nid(cipher) != auth
            || (!dhe && SSL_CIPHER_get_kx_nid(cipher) == NID_kx_dhe))
        {
            continue;
        }

        id = SSL_CIPHER_get_id(cipher);

        for (j = 0; j < sk_SSL_CIPHER_num(client); j++) {
            if (SSL_CIPHER_get_id(sk_SSL_CIPHER_value(client, j)) == id) {
                return 1;
            }
        }
    }

    return 0;
}


/*
 * Of `slots`, those that OpenSSL can select for this client. SSL_check_chain()
 * reports what its own choice depends on. TLS 1.3 needs a shared signature
 * scheme for the key (EE_SIGNATURE). TLS 1.2 and older need a shared signature
 * algorithm (SIGN), the curve of an EC key (EE_PARAM) and a cipher for the key;
 * there EE_SIGNATURE is about the signature on the leaf, which decides only for
 * a client that sends signature_algorithms_cert. That case is not looked at.
 */
static ngx_uint_t
ngx_autocert_client_slots(SSL *ssl_conn, ngx_autocert_cert_t *cert,
    ngx_uint_t slots)
{
    int                   rv, need;
    ngx_uint_t            s, tls13, found;
    ngx_autocert_slot_t  *sl;

    tls13 = SSL_version(ssl_conn) == TLS1_3_VERSION;
    need = tls13 ? CERT_PKEY_EE_SIGNATURE
                 : CERT_PKEY_SIGN | CERT_PKEY_EE_PARAM;
    found = 0;

    for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
        if (!(slots & ((ngx_uint_t) 1U << s))) {
            continue;
        }

        sl = &cert->slots[s];

        /* The probe leaves the error queue as it found it. */
        ERR_set_mark();
        rv = SSL_check_chain(ssl_conn, sl->cert, sl->key, sl->chain);
        ERR_pop_to_mark();

        if ((rv & need) == need
            && (tls13
                || ngx_autocert_client_auth(ssl_conn,
                                            s == NGX_AUTOCERT_SLOT_RSA
                                            ? NID_auth_rsa : NID_auth_ecdsa)))
        {
            found |= (ngx_uint_t) 1U << s;
        }
    }

    return found;
}


/*
 * Of the usable classical slots, keep those whose whole path is valid now. A
 * client that can use none of them gets the others that it can use, and if no
 * path is valid, all are kept: a client that has the newer root does not need
 * an ended cross-signed certificate, and the alternative is a failed handshake
 * or the self-signed bootstrap certificate. That is logged once per loaded
 * certificate.
 */
static ngx_uint_t
ngx_autocert_prefer_valid_path(SSL *ssl_conn, ngx_autocert_cert_t *cert,
    ngx_uint_t usable, ngx_str_t *host, time_t now, ngx_log_t *log)
{
    ngx_uint_t            s, valid, ended;
    ngx_autocert_slot_t  *sl;

    valid = 0;

    for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
        sl = &cert->slots[s];

        if (sl->path_not_before <= now && sl->path_not_after > now) {
            valid |= usable & ((ngx_uint_t) 1U << s);
        }
    }

    ended = usable & ~valid;

    if (ended == 0) {
        return valid;
    }

    if (valid != 0) {
        if (ngx_autocert_client_slots(ssl_conn, cert, valid) != 0) {
            return valid;
        }

        ended = ngx_autocert_client_slots(ssl_conn, cert, ended);

        if (ended == 0) {
            return valid;
        }

        /* Not next to the valid ones: for TLS 1.2 OpenSSL can pick an RSA
         * cipher for a client that accepts no RSA signature, and then fail. */
    }

    for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
        sl = &cert->slots[s];

        if (!(ended & ((ngx_uint_t) 1U << s)) || sl->path_logged) {
            continue;
        }

        sl->path_logged = 1;
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: the chain of the certificate for \"%V\" "
                      "(slot %ui) has expired or is not valid yet; serving it, "
                      "no certificate with a valid chain is available",
                      host, s);
    }

    return ended;
}


/* Availability survives renewal failures; the leaf's validity does not. The
 * bounds are X509_cmp_time()'s: usable from notBefore, not at notAfter. */
static ngx_int_t
ngx_autocert_slot_usable(ngx_autocert_slot_t *sl, time_t now)
{
    return sl->cert != NULL && sl->key != NULL
           && sl->not_before <= now && sl->not_after > now;
}


/*
 * PQC-13a: does this TLS 1.3 handshake share the signature scheme of a leaf
 * with algorithm `alg`? A snapshot can hold another parameter set than its
 * neighbours or the configured one, so each is asked for its own.
 * SSL_get_shared_sigalgs() reports a scheme as rhash << 8 | rsig. OpenSSL fills
 * the shared list from the ClientHello before cert_cb runs
 * (tls1_set_server_sigalgs() in tls_early_post_process_client_hello()). An
 * index past the list returns 0, which ends the scan.
 */
static ngx_uint_t
ngx_autocert_pq_client_shares(SSL *ssl_conn, const ngx_autocert_mldsa_t *alg)
{
    int            i;
    unsigned char  rsig, rhash;

    if (alg == NULL || SSL_version(ssl_conn) != TLS1_3_VERSION) {
        return 0;
    }

    for (i = 0;
         i < SSL_get_shared_sigalgs(ssl_conn, i, NULL, NULL, NULL, &rsig,
                                    &rhash);
         i++)
    {
        if ((((unsigned) rhash << 8) | rsig) == alg->scheme) {
            return 1;
        }
    }

    return 0;
}


/*
 * PQC-13a trust signal: a TLS 1.3 client names the CAs it can anchor in its
 * ClientHello certificate_authorities extension, which OpenSSL parses before
 * cert_cb runs (tls_parse_all_extensions() in
 * tls_early_post_process_client_hello()). The held chain qualifies when one
 * of those names equals the issuer of its leaf or of any certificate in its
 * chain. An empty issuer names no CA, so it never matches. No list, or no
 * match, keeps the classical slots.
 */
static ngx_uint_t
ngx_autocert_pq_client_trusts(SSL *ssl_conn, ngx_autocert_slot_t *sl)
{
    int                         i, j, n, ncas;
    ngx_uint_t                  trusted;
    X509                       *x;
    const X509_NAME            *issuer;
    const STACK_OF(X509_NAME)  *cas;

    cas = SSL_get0_peer_CA_list(ssl_conn);
    ncas = (cas != NULL) ? sk_X509_NAME_num(cas) : 0;
    if (ncas <= 0) {
        return 0;
    }

    n = (sl->chain != NULL) ? sk_X509_num(sl->chain) : 0;
    trusted = 0;

    /* X509_NAME_cmp() returns -2 and queues an error when it cannot encode
     * a name; that is no match. */
    ERR_set_mark();

    for (j = -1; j < n && !trusted; j++) {
        x = (j < 0) ? sl->cert : sk_X509_value(sl->chain, j);
        issuer = X509_get_issuer_name(x);

        if (X509_NAME_entry_count(issuer) == 0) {
            continue;
        }

        for (i = 0; i < ncas && !trusted; i++) {
            trusted = X509_NAME_cmp(sk_X509_NAME_value(cas, i), issuer) == 0;
        }
    }

    ERR_pop_to_mark();

    return trusted;
}


/*
 * Without signature_algorithms_cert, TLS 1.3 uses signature_algorithms for
 * certificate signatures too. Compare the cached schemes with the applicable
 * peer list, independently of the CertificateVerify offer.
 */
static ngx_uint_t
ngx_autocert_pq_path_sigalgs(SSL *ssl_conn, ngx_uint_t required)
{
    int            i;
    unsigned char  raw_sign, raw_hash;
    ngx_uint_t     offered = 0;

    if (required & NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED) {
        return 0;
    }

    if (ngx_autocert_sigalgs_conn_index != -1) {
        offered = (ngx_uint_t) (uintptr_t) SSL_get_ex_data(ssl_conn,
                                              ngx_autocert_sigalgs_conn_index);
    }
    if (offered != 0) {
        return (offered & required) == required;
    }

    for (i = 0;
         required != 0
         && SSL_get_sigalgs(ssl_conn, i, NULL, NULL, NULL, &raw_sign, &raw_hash)
            > 0;
         i++)
    {
        required &= ~ngx_autocert_cert_scheme(((unsigned) raw_hash << 8)
                                               | raw_sign);
    }

    return required == 0;
}


/*
 * PQC-13a: does this peer accept the held chain? SSL_check_chain() is the
 * public cert_cb-time check (tls1_check_chain(), idx -1, ssl/t1_lib.c): with
 * the ClientHello parsed it sets CERT_PKEY_EE_SIGNATURE when the leaf's key
 * has a shared handshake signature algorithm and the leaf's own certificate
 * signature satisfies signature_algorithms_cert (find_sig_alg() ->
 * check_cert_usable()), CERT_PKEY_CA_SIGNATURE when every chain certificate's
 * signature does (tls1_check_sig_alg(); a client with no _cert list is held to
 * signature_algorithms), and CERT_PKEY_VALID once the leaf's signature and
 * parameter flags hold. It does not judge the leaf's own signature for a
 * client without a _cert list, so the cached schemes are checked as well,
 * except for a leaf that carries a proof. For annotated paths they cover the
 * whole path and replace the CA_SIGNATURE predicate, which misses issuer
 * curves and can reject pure signatures without a combined NID.
 */
static ngx_uint_t
ngx_autocert_pq_chain_ok(SSL *ssl_conn, ngx_autocert_pq_variant_t *pv,
    ngx_log_t *log)
{
    int                  rv;
    ngx_uint_t           sigalgs_ok;
    ngx_autocert_slot_t  *sl = &pv->slot;

    /* The probe leaves the error queue as it found it. */
    ERR_set_mark();
    rv = SSL_check_chain(ssl_conn, sl->cert, sl->key, sl->chain);
    ERR_pop_to_mark();

    sigalgs_ok = sk_X509_num(sl->chain) <= 0 || (rv & CERT_PKEY_CA_SIGNATURE);
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    if (pv->credential != NULL && !pv->mtc) {
        sigalgs_ok = 1;
    }
#endif
    if (sigalgs_ok && !pv->mtc && (rv & CERT_PKEY_VALID)) {
        sigalgs_ok = ngx_autocert_pq_path_sigalgs(ssl_conn, pv->cert_schemes);
    }

    if (!sigalgs_ok || !(rv & CERT_PKEY_VALID)
        || !(rv & CERT_PKEY_EE_SIGNATURE))
    {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                       "autocert: PQ chain not acceptable to the peer "
                       "(check_chain 0x%xd)", rv);
        return 0;
    }

    return 1;
}


/*
 * PQC-13a: is the held standalone generation valid now, and does its leaf
 * cover the concrete name? An SNI names a DNS host (RFC 6066 rules out IP
 * literals), so an IP-literal SNI never selects it; a connection without SNI
 * is named by its configured local IP and needs an iPAddress SAN. The check
 * reads the SANs alone (ngx_autocert_pq_name_check()), and a wildcard SAN
 * covers one label. A leaf whose Key Usage lacks digitalSignature cannot sign
 * the handshake (RFC 8446, 4.4.2.2). A failed check queues no error past this
 * call.
 */
static ngx_uint_t
ngx_autocert_pq_selectable(ngx_autocert_slot_t *sl, ngx_str_t *host,
    ngx_uint_t sni, time_t now)
{
    int  rc;

    /* The name check can queue an error; one mark covers every exit below. */
    ERR_set_mark();
    rc = 0;

    /* A client verifies every intermediate's window too. */
    if (!ngx_autocert_slot_usable(sl, now)
        || sl->path_not_before > now || sl->path_not_after <= now)
    {
        goto done;
    }

    if ((ngx_autocert_str_is_ip(host, NULL) != 0) == (sni != 0)) {
        goto done;
    }

    /* All bits are set without the extension, none when it is malformed. */
    if (!(X509_get_key_usage(sl->cert) & KU_DIGITAL_SIGNATURE)) {
        goto done;
    }

    rc = ngx_autocert_pq_name_check(sl->cert, host) == 1;

done:

    ERR_pop_to_mark();

    return rc;
}


#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
/*
 * libssl compares the ClientHello's requested anchors with the credential's
 * properties and checks its signing key when it chooses a CertificateVerify
 * algorithm. An unmatched request still uses the legacy slots below cert_cb.
 * SSL_certs_clear() only clears those legacy slots. The SSL keeps a reference
 * to every attached credential, so a later cache refresh can release its own.
 */
static ngx_uint_t
ngx_autocert_pq_offer_tai(SSL *ssl_conn, ngx_autocert_cert_t *cert,
    ngx_str_t *host, ngx_uint_t sni, time_t now, ngx_uint_t require_proven,
    const ngx_autocert_mldsa_t *legacy_alg, ngx_log_t *log)
{
    unsigned                    mask, weaker;
    ngx_uint_t                  i, v, attached = 0;
    ngx_autocert_pq_variant_t  *pv;

    /* libssl tries attached credentials in order before the legacy slots.
     * Auto offers ML-DSA-65 first, and a successfully installed standalone
     * of that strength must not be displaced by ML-DSA-44. Require retains
     * its original order, as does auto within each parameter set. */
    mask = NGX_AUTOCERT_MLDSA_65;
    weaker = NGX_AUTOCERT_MLDSA_44;

    if (require_proven) {
        mask |= weaker;
        weaker = 0;

    } else if (legacy_alg != NULL && legacy_alg->bit == NGX_AUTOCERT_MLDSA_65) {
        weaker = 0;
    }

    for ( ; mask != 0; mask = weaker, weaker = 0) {
        /* Within this pass, alternates take precedence over standalone. */
        for (i = 1; i <= NGX_AUTOCERT_PQ_NVARIANTS; i++) {
            v = (i == NGX_AUTOCERT_PQ_NVARIANTS) ? 0 : i;
            pv = &cert->pq[v];

            if (pv->credential == NULL || pv->alg == NULL
                || !(pv->alg->bit & mask) || (require_proven && !pv->proven)
                || !ngx_autocert_pq_client_shares(ssl_conn, pv->alg))
            {
                continue;
            }

            if (!ngx_autocert_pq_selectable(&pv->slot, host, sni, now)
                || (!pv->mtc && !ngx_autocert_pq_chain_ok(ssl_conn, pv, log)))
            {
                continue;
            }

            if (ngx_autocert_credential_api.add(ssl_conn, pv->credential)
                != 1)
            {
                ngx_ssl_error(NGX_LOG_ERR, log, 0,
                              "autocert: attaching PQ credential "
                              "for \"%V\" failed",
                              host);

            } else {
                attached = 1;
            }
        }
    }

    return attached;
}
#endif


/*
 * Is slot `sl`'s cached freshness key still current against `st`? All three
 * of mtime, size and inode/file-id must match for
 * "unchanged" -- mtime alone is whole-second resolution and blind to an
 * atomic rename that lands a different file with a coincidentally equal
 * mtime (or two renewals inside the same second), which previously left a
 * STALE cert served until some later, unrelated write nudged mtime. Where
 * stat reports them, the sub-second mtime and the change time must match too:
 * a rewrite within one second can keep the other three.
 * NGX_AUTOCERT_UNIQ_NEVER_LOADED can never equal a real fstat'd st_ino
 * (unsigned wraparound of -1 is the all-ones value, never a legal
 * inode/file-id), so the paired sl->mtime == -1 "never loaded" sentinel set
 * at cache-entry creation still forces the first load through this same
 * comparison rather than needing a separate check.
 *
 * Split out of ngx_http_autocert_cache_reload so it is independently
 * unit-testable (ci/tests/unit/test_slot_fresh.c slices it out exactly like
 * ngx_autocert_account_json_safe) without linking the whole SSL/OpenSSL
 * cert-parsing reload path.
 */
static ngx_int_t
ngx_autocert_slot_fresh(ngx_autocert_slot_t *sl, ngx_autocert_stat_t *st)
{
    return sl->mtime == st->st_mtime
           && sl->size == st->st_size
           && sl->uniq == st->st_ino
#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
           && sl->mtime_ns == st->st_mtim.tv_nsec
           && sl->ctim.tv_sec == st->st_ctim.tv_sec
           && sl->ctim.tv_nsec == st->st_ctim.tv_nsec
#endif
           ;
}


/* Record the file identity ngx_autocert_slot_fresh() compares. */
static void
ngx_autocert_slot_stamp(ngx_autocert_slot_t *sl, ngx_autocert_stat_t *st)
{
    sl->mtime = st->st_mtime;
    sl->size = st->st_size;
    sl->uniq = st->st_ino;
#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
    sl->mtime_ns = st->st_mtim.tv_nsec;
    sl->ctim = st->st_ctim;
#endif
}


/* Whether server `sc` answers to the identifier `id`: the same name, ".rest"
 * for "rest", or a name one label under "rest" for "*.rest". A server named
 * ".b.rest" also takes "b.rest", and one named ".rest" every such name. */
static ngx_uint_t
ngx_autocert_context_serves(ngx_autocert_serve_context_t *sc, ngx_str_t *id)
{
    u_char      *p, *last;
    ngx_str_t   *name = sc->names.elts;
    ngx_uint_t   i;

    for (i = 0; i < sc->names.nelts; i++) {
        if (name[i].len == id->len
            && ngx_memcmp(name[i].data, id->data, id->len) == 0)
        {
            return 1;
        }

        if (name[i].len == id->len + 1 && name[i].data[0] == '.'
            && ngx_memcmp(name[i].data + 1, id->data, id->len) == 0)
        {
            return 1;
        }

        if (id->data[0] == '*' && name[i].len >= id->len - 1
            && ngx_memcmp(name[i].data + name[i].len - (id->len - 1),
                          id->data + 1, id->len - 1) == 0)
        {
            p = name[i].data;
            last = p + name[i].len - (id->len - 1);

            if (p == last) {
                return 1;
            }

            if (*p == '.') {
                p++;
            }

            if (p < last && ngx_strlchr(p, last, '.') == NULL) {
                return 1;
            }
        }
    }

    return 0;
}


/*
 * Whether the security level of `ssl` rules out the algorithm `cert` is signed
 * with. An algorithm the library does not know has no strength, so every level
 * above 0 does. A self-signed certificate is exempt: no client checks that
 * signature.
 */
static ngx_uint_t
ngx_autocert_signature_weak(SSL *ssl, X509 *cert)
{
    int  bits = -1, hash = NID_undef, sign = NID_undef;

    if (X509_get_extension_flags(cert) & EXFLAG_SS) {
        return 0;
    }

    if (!X509_get_signature_info(cert, &hash, &sign, &bits, NULL)) {
        bits = -1;
    }

    return !SSL_get_security_callback(ssl)(ssl, NULL, SSL_SECOP_CA_MD, bits,
                                           hash != NID_undef ? hash : sign,
                                           cert,
                                           SSL_get0_security_ex_data(ssl));
}


/*
 * OpenSSL up to 3.5 judges the signatures of a certificate and its chain when
 * they are put on a connection; 4.2 only judges their keys. Judge them here as
 * 3.5 does, so the choice does not depend on the library: no client can verify
 * such a certificate. A leaf with a verified MTC proof has no signature.
 */
static ngx_uint_t
ngx_autocert_slot_signatures_weak(SSL *ssl, ngx_autocert_slot_t *sl)
{
    int  i;

    if (!sl->proof && ngx_autocert_signature_weak(ssl, sl->cert)) {
        return 1;
    }

    for (i = 0; i < sk_X509_num(sl->chain); i++) {
        if (ngx_autocert_signature_weak(ssl, sk_X509_value(sl->chain, i))) {
            return 1;
        }
    }

    return 0;
}


/*
 * Ask the TLS library whether a connection of `ctx` takes this certificate,
 * and judge its signatures by the same security level. SSL_new() copies the
 * context's own level, so the library's answer is the one a handshake gets.
 * NGX_DECLINED: refused, *reason says why; NGX_ERROR: out of memory, no
 * answer.
 */
static ngx_int_t
ngx_autocert_context_accepts(SSL_CTX *ctx, ngx_autocert_slot_t *sl,
    const char **reason)
{
    SSL        *ssl;
    ngx_int_t   rc = NGX_ERROR;

    ERR_clear_error();

    ssl = SSL_new(ctx);
    if (ssl != NULL) {
        SSL_certs_clear(ssl);

        if (!ngx_autocert_slot_install(ssl, sl)) {
            *reason = ngx_autocert_ssl_reason();
            rc = ngx_http_autocert_openssl_error_transient(0) ? NGX_ERROR
                                                              : NGX_DECLINED;

        } else {
            ERR_clear_error();
            errno = 0;
            rc = NGX_OK;

            if (ngx_autocert_slot_signatures_weak(ssl, sl)) {
                *reason = "ca md too weak";    /* as OpenSSL 3.5 names it */
                rc = ngx_autocert_openssl_transient(errno) ? NGX_ERROR
                                                           : NGX_DECLINED;
            }
        }

        SSL_free(ssl);
    }

    ERR_clear_error();

    return rc;
}


/*
 * Whether ngx_autocert_slot_refused() speaks for a PQ standalone pair. With
 * per-connection credentials such a pair can also be served as a credential,
 * which that check does not try.
 */
static ngx_uint_t
ngx_autocert_pq_judged(void)
{
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    return ngx_autocert_credential_api.add == NULL;
#else
    return 1;
#endif
}


/*
 * Whether replacing `old` by `new` breaks a server: NGX_DECLINED when a
 * context that takes the old certificate refuses the new one, or, with no
 * `old`, when any context refuses it. *reason is set only then. Only the
 * servers of this identifier count, or a strict server for other names could
 * hold up its renewal; an identifier no server_name lists (issued at run
 * time) may reach any of them. NGX_ERROR: out of memory, no answer.
 */
static ngx_int_t
ngx_autocert_slot_refused(ngx_autocert_serve_ctx_t *sctx, ngx_str_t *id,
    ngx_autocert_slot_t *old, ngx_autocert_slot_t *new, const char **reason)
{
    ngx_int_t                      rc;
    ngx_uint_t                     i, any, found = 0;
    const char                    *why, *ignored;
    ngx_autocert_serve_context_t  *sc;

    if (sctx->contexts == NULL) {
        return NGX_OK;
    }

    sc = sctx->contexts->elts;

    for (any = 0; any < 2 && !found; any++) {
        for (i = 0; i < sctx->contexts->nelts; i++) {
            if (!any && !ngx_autocert_context_serves(&sc[i], id)) {
                continue;
            }
            found = 1;

            rc = ngx_autocert_context_accepts(sc[i].ctx, new, &why);
            if (rc == NGX_DECLINED) {
                rc = old == NULL ? NGX_OK
                     : ngx_autocert_context_accepts(sc[i].ctx, old, &ignored);
                if (rc == NGX_OK) {
                    *reason = why;
                    return NGX_DECLINED;
                }
            }
            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }
        }
    }

    return NGX_OK;
}


/*
 * Reload the cert files for `host` into `c` when the fullchain mtime, size,
 * or inode/file-id changes. The stat is cheap; we do it at most once per second
 * per name (the `checked` coarse throttle) to avoid stat()ing on every
 * handshake during a connection storm.
 * On any error the previously cached cert (if any) is left intact.
 */
static ngx_int_t
ngx_http_autocert_cache_reload(ngx_autocert_cert_t *c, ngx_uint_t slot,
    ngx_str_t *host, ngx_str_t *verify, ngx_autocert_serve_ctx_t *sctx,
    ngx_log_t *log)
{
    u_char              chain_path[NGX_MAX_PATH], key_path[NGX_MAX_PATH];
    u_char             *p;
    size_t              base;
    ngx_autocert_slot_t *sl = &c->slots[slot];
    const char         *chain_leaf = ngx_autocert_slot_chain_name[slot];
    const char         *key_leaf = ngx_autocert_slot_key_name[slot];
    size_t              chain_leaf_len = ngx_strlen(chain_leaf);
    size_t              key_leaf_len = ngx_strlen(key_leaf);
    ngx_str_t           chain_pem, key_pem, seg;
    ngx_autocert_stat_t st;
    int                 fd;
    BIO                *bio = NULL;
    X509               *leaf = NULL;
    STACK_OF(X509)     *chain = NULL;
    EVP_PKEY           *key = NULL;
    ngx_autocert_slot_t next;
    ngx_int_t           chain_rc;
    ngx_int_t           rc = NGX_ERROR;
    ngx_pool_t         *tmp;
    ngx_uint_t          level, said, retry;
    const char         *reason = "";
    ngx_autocert_log_stamp_t  stamp;

    /* Null so the cleanse at `done:` is safe if a PEM read fails. */
    ngx_str_null(&key_pem);

    /* Reject a host that could escape the store as a path segment. */
    if (host->len == 0
        || host->data[0] == '.'
        || ngx_strlchr(host->data, host->data + host->len, '/') != NULL)
    {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                       "autocert: unsafe SNI \"%V\" for store lookup", host);
        return NGX_ERROR;
    }

    /* The once-per-second stat throttle is applied by the caller (cert_cb)
     * across ALL slots, so we don't gate per-slot here (that would let the
     * first slot's stat starve the second). */

    /*
     * secure:  <path>/<host>/{fullchain,privkey}[.rsa].pem
     * certbot: <path>/live/<host>/{fullchain,privkey}[.rsa].pem
     * (serving needs only fullchain + privkey; certbot's extra cert.pem /
     * chain.pem are written for tool compat but not read here.) Paths are
     * bounded by the configured name set; cap to NGX_MAX_PATH defensively.
     */
    if (sctx->store == NGX_HTTP_AUTOCERT_STORE_CERTBOT) {
        seg.data = (u_char *) "/live";
        seg.len = sizeof("/live") - 1;
    } else {
        ngx_str_null(&seg);
    }

    base = sctx->path.len + seg.len + 1 + host->len;
    if (base + chain_leaf_len + 1 > NGX_MAX_PATH
        || base + key_leaf_len + 1 > NGX_MAX_PATH)
    {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: store path too long for \"%V\"", host);
        return NGX_ERROR;
    }

    p = ngx_cpymem(chain_path, sctx->path.data, sctx->path.len);
    if (seg.len) {
        p = ngx_cpymem(p, seg.data, seg.len);
    }
    *p++ = '/';
    p = ngx_cpymem(p, host->data, host->len);
    ngx_memcpy(p, chain_leaf, chain_leaf_len + 1);   /* incl NUL */

    p = ngx_cpymem(key_path, sctx->path.data, sctx->path.len);
    if (seg.len) {
        p = ngx_cpymem(p, seg.data, seg.len);
    }
    *p++ = '/';
    p = ngx_cpymem(p, host->data, host->len);
    ngx_memcpy(p, key_leaf, key_leaf_len + 1);       /* incl NUL */

    /* Pin the store path once so freshness and PEM bytes describe the same
     * file even when a renewal replaces the directory entry. O_NONBLOCK keeps
     * a planted FIFO from stalling the worker. */
    fd = ngx_autocert_open_file_path((const char *) chain_path,
                                     O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        c->no_answer |= errno != ENOENT && errno != ENOTDIR;
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, ngx_errno,
                       "autocert: no stored fullchain for \"%V\" (slot %ui)",
                       host, slot);
        return NGX_ERROR;                 /* this variant not on disk -> skip */
    }
    if (ngx_autocert_fstat(fd, &st) == -1) {
        c->no_answer = 1;
        ngx_autocert_close(fd);
        return NGX_ERROR;
    }
    if (!S_ISREG(st.st_mode)) {
        ngx_autocert_close(fd);
        level = ngx_autocert_log_level(&c->logged[slot], 1, NGX_LOG_ERR);
        ngx_log_error(level, log, 0,
                      "autocert: stored fullchain \"%s\" is not a regular file",
                      chain_path);
        return NGX_ERROR;
    }
    /*
     * st_ino/st_mtime/st_size are read via ngx_autocert_slot_fresh() rather
     * than through the ngx_file_uniq()/ngx_file_mtime() macros directly:
     * those are defined against BY_HANDLE_FILE_INFORMATION on win32, not
     * against ngx_autocert_stat_t (see ngx_autocert_win32.h), so they don't
     * apply to `st` here on either platform's shim -- the struct's own
     * fields (already populated from those exact macros inside
     * ngx_autocert_fstat) are the portable accessor for this call site.
     */
    if (ngx_autocert_slot_fresh(sl, &st)) {
        ngx_autocert_close(fd);
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                       "autocert: stored cert for \"%V\" unchanged", host);
        return NGX_OK;                    /* unchanged */
    }

    /* Refused before: asked once per file, until the kept one expires. */
    if (ngx_autocert_slot_fresh(&c->refused[slot], &st)
        && ngx_autocert_slot_usable(sl, ngx_time()))
    {
        ngx_autocert_close(fd);
        return NGX_OK;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                   "autocert: reloading stored cert for \"%V\" mtime:%T",
                   host, st.st_mtime);

    /* Read both PEMs into a scratch pool we destroy before returning. */
    tmp = ngx_create_pool(4096, log);
    if (tmp == NULL) {
        c->no_answer = 1;
        ngx_autocert_close(fd);
        return NGX_ERROR;
    }

    chain_rc = ngx_http_autocert_read_pem(tmp, fd, st.st_size, &chain_pem);
    ngx_autocert_close(fd);

    if (chain_rc != NGX_OK) {
        c->no_answer |= chain_rc == NGX_ERROR;
        goto done;
    }

    /* A refused key is read again on every reload: limit its line, and give
     * the minute back when the read wrote none. */
    stamp = c->logged[slot];
    level = ngx_autocert_log_level(&c->logged[slot], 10, NGX_LOG_ERR);
    chain_rc = ngx_http_autocert_read_key_at(tmp, (const char *) key_path,
                                             &key_pem, log, level, &said);
    if (!said) {
        c->logged[slot] = stamp;
    }
    if (chain_rc != NGX_OK) {
        c->no_answer |= chain_rc == NGX_ERROR;
        goto done;
    }

    /* Parse the chain: first cert = leaf, rest = intermediates. */
    bio = BIO_new_mem_buf(chain_pem.data, (int) chain_pem.len);
    if (bio == NULL) {
        goto done;
    }

    /* A failed realloc leaves only errno: read it before anything else. */
    errno = 0;
    leaf = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                             NULL);
    if (leaf == NULL) {
        c->no_answer |= errno == ENOMEM;
        level = ngx_autocert_log_level(&c->logged[slot], 2, NGX_LOG_ERR);
        ngx_log_error(level, log, 0,
                      "autocert: no leaf cert in \"%s\"", chain_path);
        goto done;
    }

    chain = sk_X509_new_null();
    if (chain == NULL) {
        goto done;
    }

    chain_rc = ngx_http_autocert_read_intermediates(bio, chain);
    if (chain_rc != NGX_OK) {
        if (chain_rc == NGX_ABORT) {
            level = ngx_autocert_log_level(&c->logged[slot], 3, NGX_LOG_ERR);
            ngx_log_error(level, log, 0,
                          "autocert: malformed certificate chain in \"%s\"",
                          chain_path);
        }
        c->no_answer |= chain_rc == NGX_ERROR;
        goto done;
    }

    BIO_free(bio);
    bio = BIO_new_mem_buf(key_pem.data, (int) key_pem.len);
    if (bio == NULL) {
        goto done;
    }

    errno = 0;
    key = PEM_read_bio_PrivateKey(bio, NULL,
                                   ngx_http_autocert_no_passphrase_cb, NULL);
    if (key == NULL) {
        c->no_answer |= errno == ENOMEM;
        level = ngx_autocert_log_level(&c->logged[slot], 4, NGX_LOG_ERR);
        ngx_log_error(level, log, 0,
                      "autocert: bad private key in \"%s\"", key_path);
        goto done;
    }

    /* A public key OpenSSL did not decode may be an allocation failure, not
     * a mismatch: judge it by its stored bytes, as the PQ loader does. */
    if (X509_get0_pubkey(leaf) == NULL) {
        ngx_uint_t  final = 1;

        reason = ngx_autocert_pq_keyless_leaf(leaf, key, &final);
        if (!final) {
            c->no_answer = 1;
            level = ngx_autocert_log_level(&c->logged[slot], 5, NGX_LOG_ERR);
            ngx_log_error(level, log, 0, "autocert: %s for \"%V\"",
                          reason, host);
            goto done;
        }
    }

    if (X509_check_private_key(leaf, key) != 1) {
        level = ngx_autocert_log_level(&c->logged[slot], 6, NGX_LOG_ERR);
        ngx_log_error(level, log, 0,
                      "autocert: key/cert mismatch for \"%V\"", host);
        goto done;
    }

    /*
     * The slot is selected by FILENAME (EC = flat, RSA = .rsa.), but a file's
     * contents must match the slot's key family or we would install the wrong
     * algorithm into a slot. A pre-dual-cert single-RSA deployment wrote its
     * RSA leaf to the flat fullchain.pem (the EC slot's name); reject it here
     * so the EC slot stays empty (and the scheduler keeps the EC variant due)
     * instead of serving an RSA leaf as the "EC" cert.
     */
    {
        int           want = (slot == NGX_AUTOCERT_SLOT_RSA)
                                 ? EVP_PKEY_RSA : EVP_PKEY_EC;
        EVP_PKEY     *lpk = X509_get0_pubkey(leaf);

        if (lpk == NULL || EVP_PKEY_base_id(lpk) != want) {
            level = ngx_autocert_log_level(&c->logged[slot], 7, NGX_LOG_WARN);
            ngx_log_error(
                level, log, 0,
                "autocert: stored leaf for \"%V\" is not the expected "
                "key family for slot %ui; ignoring",
                host, slot );
            goto done;
        }
    }

    /* Verify against the identifier (verify), not the store key (host), which
     * can be an fs segment. For a wildcard match that is "*.<rest>": OpenSSL
     * refuses to match some SNIs (a_b.<rest>) to a wildcard SAN, and a leaf
     * for one subdomain must not be served to all. An IP identifier is
     * carried in an iPAddress SAN; ngx_autocert_cert_covers dispatches by
     * identifier type. */
    errno = 0;
    if (!ngx_autocert_cert_covers(leaf, verify)) {
        c->no_answer |= errno == ENOMEM;
        level = ngx_autocert_log_level(&c->logged[slot], 8, NGX_LOG_ERR);
        ngx_log_error(level, log, 0,
                      "autocert: certificate identity mismatch for \"%V\" "
                      "(store \"%V\")", verify, host);
        goto done;
    }
    /*
     * X509_cmp_time() returns 0 on a parse ERROR for the given time,
     * not "equal to now" — a >0/<0-only check would silently accept a
     * malformed notBefore/notAfter as valid. Reject that alongside an
     * out-of-window certificate.
     */
    if (ngx_autocert_leaf_bound_cmp(X509_get0_notBefore(leaf), NULL, &retry)
        >= 0
        || ngx_autocert_leaf_bound_cmp(X509_get0_notAfter(leaf), NULL, &retry)
           <= 0)
    {
        c->no_answer |= retry;
        level = ngx_autocert_log_level(&c->logged[slot], 9, NGX_LOG_ERR);
        ngx_log_error(level, log, 0,
                      "autocert: certificate for \"%V\" is not currently valid",
                      host);
        goto done;
    }

    ngx_memzero(&next, sizeof(ngx_autocert_slot_t));
    next.cert = leaf;
    next.chain = chain;
    next.key = key;

    if (ngx_autocert_slot_validity(&next) != NGX_OK
        || ngx_autocert_slot_path(&next) != NGX_OK)
    {
        c->no_answer = 1;
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: out of memory reading the validity period "
                      "for \"%V\"", host);
        goto done;
    }

    /* Never replace a working certificate by one the TLS library will not
     * present. Without a working one the new one is adopted: its handshake
     * fails with the reason, where an empty slot would serve the bootstrap
     * certificate and hide it. */
    if (ngx_autocert_slot_usable(sl, ngx_time())) {
        chain_rc = ngx_autocert_slot_refused(sctx, verify, sl, &next, &reason);
        if (chain_rc == NGX_DECLINED) {
            ngx_autocert_slot_stamp(&c->refused[slot], &st);
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "autocert: the TLS library refuses the new "
                          "certificate for \"%V\" (slot %ui): %s; keeping the "
                          "working one", host, slot, reason);
        }
        if (chain_rc != NGX_OK) {
            goto done;
        }
    }

    if (sctx->tag_keys) {
        ngx_autocert_metrics_tag_key(key, NGX_AUTOCERT_HS_CERT_CLASSICAL);
    }

    /* Commit: free this slot's previous generation, adopt the new one. */
    if (sl->cert != NULL) {
        X509_free(sl->cert);
    }
    if (sl->chain != NULL) {
        sk_X509_pop_free(sl->chain, X509_free);
    }
    if (sl->key != NULL) {
        EVP_PKEY_free(sl->key);
    }

    sl->cert = leaf;
    sl->chain = chain;
    sl->key = key;
    sl->not_before = next.not_before;
    sl->not_after = next.not_after;
    sl->path_not_before = next.path_not_before;
    sl->path_not_after = next.path_not_after;
    sl->path_logged = 0;
    ngx_autocert_slot_stamp(sl, &st);

    c->logged[slot].at = 0;   /* the next rejection is news again */

    leaf = NULL;                          /* ownership transferred */
    chain = NULL;
    key = NULL;
    rc = NGX_OK;

    ngx_log_error(NGX_LOG_NOTICE, log, 0,
                  "autocert: loaded certificate for \"%V\"", host);

done:

    /* A rejected pair leaves its reason queued. The certificate callback still
     * succeeds, and SSL_get_error() would then fail the handshake. No caller
     * reads the queue. */
    c->no_answer |= ngx_http_autocert_openssl_error_transient(0) != 0;

    if (bio != NULL) {
        BIO_free(bio);
    }
    if (leaf != NULL) {
        X509_free(leaf);
    }
    if (chain != NULL) {
        sk_X509_pop_free(chain, X509_free);
    }
    if (key != NULL) {
        EVP_PKEY_free(key);
    }

    /*
     * The serving private key PEM read off disk into `tmp`. Its last read is
     * PEM_read_bio_PrivateKey above; the EVP_PKEY (installed or freed) owns
     * its own copy. ngx_destroy_pool() hands the pages back unwiped, so a
     * later allocation from the same arena would expose the key — wipe first.
     * chain_pem is public and left alone.
     */
    ngx_http_autocert_cleanse(&key_pem);

    ngx_destroy_pool(tmp);

    return rc;
}


/*
 * PQC-10a: the private snapshots written by ngx_autocert_order_publish_pq() at
 * <store>/.pqc/<segment>/<variant>. A header in the fixed field order of
 * ngx_autocert_order_pq_header(), at most NGX_AUTOCERT_PQ_HEADER_MAX bytes, is
 * followed by exactly chain_bytes of the CA certificate response and key_bytes
 * of PKCS#8 PEM. Version 1, from before the generation id, is still read. The
 * response is bounded by the ACME receive cap (256 KiB); 16 KiB covers the key
 * PEM.
 */
#define NGX_AUTOCERT_PQ_SNAPSHOT_MAX                                         \
    (NGX_AUTOCERT_PQ_HEADER_MAX + 256 * 1024 + 16 * 1024)
#define NGX_AUTOCERT_PQ_COUNT_DIGITS  7
#define NGX_AUTOCERT_PQ_BACKOFF_MAX   6     /* 2^6 = 64 s transient retry cap */

/* PQC-10c: per-worker cap on held snapshot bytes. One name can always hold a
 * full set of the largest snapshots. */
#define NGX_AUTOCERT_PQ_CACHE_BYTES_MAX  (32 * 1024 * 1024)

typedef char ngx_autocert_pq_cache_holds_one_name[
    (NGX_AUTOCERT_PQ_CACHE_BYTES_MAX
     >= NGX_AUTOCERT_PQ_NVARIANTS * NGX_AUTOCERT_PQ_SNAPSHOT_MAX) ? 1 : -1];

/* Entries one expiry sweep visits. */
#define NGX_AUTOCERT_PQ_SWEEP_MAX  16

/* Each variant's file name, which its header's variant= value must equal. */
static const ngx_str_t  ngx_autocert_pq_variants[] = {
    ngx_string("standalone"), ngx_string("alternate-1"),
    ngx_string("alternate-2")
};

typedef char ngx_autocert_pq_variants_match_alt_max[
    (sizeof(ngx_autocert_pq_variants) / sizeof(ngx_str_t)
     == NGX_AUTOCERT_PQ_NVARIANTS) ? 1 : -1];

#define NGX_AUTOCERT_PQ_F_VARIANT     0
#define NGX_AUTOCERT_PQ_F_ALGORITHM   1
#define NGX_AUTOCERT_PQ_F_IDENTIFIER  2
#define NGX_AUTOCERT_PQ_F_CHALLENGE   4
#define NGX_AUTOCERT_PQ_F_AUTHZ       5
#define NGX_AUTOCERT_PQ_F_NOT_BEFORE  9
#define NGX_AUTOCERT_PQ_F_NOT_AFTER   10
#define NGX_AUTOCERT_PQ_F_TRUST       11
#define NGX_AUTOCERT_PQ_F_PROOF       12
#define NGX_AUTOCERT_PQ_F_CHAIN       16
#define NGX_AUTOCERT_PQ_F_KEY         17
#define NGX_AUTOCERT_PQ_F_CHAIN_EXPIRY  18    /* version 2 onward */
#define NGX_AUTOCERT_PQ_F_VALIDATOR   19      /* version 3 only */
#define NGX_AUTOCERT_PQ_NFIELDS       20

static const ngx_str_t  ngx_autocert_pq_fields[NGX_AUTOCERT_PQ_NFIELDS] = {
    ngx_string("variant"), ngx_string("algorithm"), ngx_string("identifier"),
    ngx_string("profile"), ngx_string("challenge"),
    ngx_string("authorization"), ngx_string("directory_sha256"),
    ngx_string("order_sha256"), ngx_string("certificate_url_sha256"),
    ngx_string("not_before"), ngx_string("not_after"), ngx_string("trust"),
    ngx_string("proof"), ngx_string("anchor_sha256"),
    ngx_string("landmarks_sha256"), ngx_string("subtrees_sha256"),
    ngx_string("chain_bytes"), ngx_string("key_bytes"),
    ngx_string("chain_not_after"), ngx_string("validator")
};

/* Versions 2 and 3 share the generation line and its offset. */
static const ngx_str_t  ngx_autocert_pq_v2 =
    ngx_string("autocert-pq 2\ngeneration=");
static const ngx_str_t  ngx_autocert_pq_v3 =
    ngx_string("autocert-pq 3\ngeneration=");

#define NGX_AUTOCERT_PQ_PREFIX_LEN                                           \
    (sizeof("autocert-pq 2\ngeneration=") - 1                                \
     + NGX_AUTOCERT_PQ_GENERATION_LEN + 1)

typedef struct {
    ngx_str_t   identifier;
    ngx_str_t   not_before;   /* raw header values, see ngx_autocert_pqdue.h */
    ngx_str_t   not_after;
    ngx_str_t   chain_not_after;   /* empty in version 1 */
    size_t      header_len;   /* including the blank terminator line */
    size_t      chain_bytes;
    size_t      key_bytes;
    ngx_uint_t  mtc;
    ngx_uint_t  proven;
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    ngx_uint_t  x509;
#endif
    const ngx_autocert_mldsa_t  *alg;   /* never NULL once parsed */
} ngx_autocert_pq_header_t;


/*
 * One "name=value" line; the value is at least one byte of printable
 * non-space ASCII (the writer emits "-" for an absent digest, never "").
 */
static ngx_int_t
ngx_autocert_pq_field(u_char *p, u_char *eol, const ngx_str_t *name,
    ngx_str_t *value)
{
    u_char  *v;

    if ((size_t) (eol - p) <= name->len + 1
        || ngx_memcmp(p, name->data, name->len) != 0
        || p[name->len] != '=')
    {
        return NGX_ERROR;
    }

    value->data = p + name->len + 1;
    value->len = (size_t) (eol - value->data);

    for (v = value->data; v < eol; v++) {
        if (*v < 0x21 || *v > 0x7e) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/* A byte count: 1-7 decimal digits, no leading zero, so always > 0. */
static ngx_int_t
ngx_autocert_pq_count(ngx_str_t *value, size_t *out)
{
    size_t      n = 0;
    ngx_uint_t  i;

    if (value->len == 0 || value->len > NGX_AUTOCERT_PQ_COUNT_DIGITS
        || value->data[0] == '0')
    {
        return NGX_ERROR;
    }

    for (i = 0; i < value->len; i++) {
        if (value->data[i] < '0' || value->data[i] > '9') {
            return NGX_ERROR;
        }
        n = n * 10 + (size_t) (value->data[i] - '0');
    }

    *out = n;
    return NGX_OK;
}


static ngx_int_t
ngx_autocert_pq_value_is(ngx_str_t *value, const char *want)
{
    size_t  len = ngx_strlen(want);

    return value->len == len && ngx_memcmp(value->data, want, len) == 0;
}


/* The generation id in the first bytes of a version 2 or 3 file. */
static u_char *
ngx_autocert_pq_generation(u_char *data, size_t len)
{
    u_char      *id;
    ngx_uint_t   i;

    if (len < NGX_AUTOCERT_PQ_PREFIX_LEN
        || (ngx_memcmp(data, ngx_autocert_pq_v2.data, ngx_autocert_pq_v2.len)
            != 0
            && ngx_memcmp(data, ngx_autocert_pq_v3.data, ngx_autocert_pq_v3.len)
               != 0))
    {
        return NULL;
    }

    id = data + ngx_autocert_pq_v2.len;

    for (i = 0; i < NGX_AUTOCERT_PQ_GENERATION_LEN; i++) {
        if ((id[i] < '0' || id[i] > '9') && (id[i] < 'a' || id[i] > 'f')) {
            return NULL;
        }
    }

    return id[i] == '\n' ? id : NULL;
}


/*
 * The header's validity for renewal: from the leaf's notBefore to the
 * earliest expiry of the stored chain. Version 1 has only the leaf's.
 */
static const char *
ngx_autocert_pq_header_validity(ngx_autocert_pq_header_t *h,
    time_t *not_before, time_t *not_after)
{
    time_t  leaf;

    if (ngx_autocert_pq_time_parse(h->not_before.data, h->not_before.len,
                                   not_before) != NGX_OK
        || ngx_autocert_pq_time_parse(h->not_after.data, h->not_after.len,
                                      &leaf) != NGX_OK)
    {
        return "malformed validity";
    }

    *not_after = leaf;

    if (h->chain_not_after.len != 0
        && (ngx_autocert_pq_time_parse(h->chain_not_after.data,
                                       h->chain_not_after.len, not_after)
            != NGX_OK
            || *not_after > leaf))
    {
        return "malformed validity";
    }

    return NULL;
}


/*
 * Field semantics, after ngx_autocert_pq_parse_header() fixed the layout. The
 * variant must be the one whose file name was opened: a snapshot copied or
 * renamed into another variant's path is refused.
 */
static const char *
ngx_autocert_pq_check_header(ngx_str_t *value, size_t len,
    const ngx_str_t *variant, ngx_autocert_pq_header_t *h)
{
    if (value[NGX_AUTOCERT_PQ_F_VARIANT].len != variant->len
        || ngx_memcmp(value[NGX_AUTOCERT_PQ_F_VARIANT].data, variant->data,
                      variant->len)
           != 0)
    {
        return "variant does not match the file name";
    }

    h->alg = ngx_autocert_mldsa_by_name(
                 value[NGX_AUTOCERT_PQ_F_ALGORITHM].data,
                 value[NGX_AUTOCERT_PQ_F_ALGORITHM].len);
    if (h->alg == NULL) {
        return "unsupported algorithm";
    }

    if (value[NGX_AUTOCERT_PQ_F_IDENTIFIER].len == 0) {
        return "empty identifier";
    }

    if (ngx_autocert_pq_count(&value[NGX_AUTOCERT_PQ_F_CHAIN], &h->chain_bytes)
        != NGX_OK
        || ngx_autocert_pq_count(&value[NGX_AUTOCERT_PQ_F_KEY], &h->key_bytes)
           != NGX_OK)
    {
        return "malformed byte count";
    }

    /* Each count has at most seven digits: the sum cannot wrap. */
    if (h->header_len + h->chain_bytes + h->key_bytes != len) {
        return "byte counts do not match the file size";
    }

    h->identifier = value[NGX_AUTOCERT_PQ_F_IDENTIFIER];
    h->not_before = value[NGX_AUTOCERT_PQ_F_NOT_BEFORE];
    h->not_after = value[NGX_AUTOCERT_PQ_F_NOT_AFTER];
    h->chain_not_after = value[NGX_AUTOCERT_PQ_F_CHAIN_EXPIRY];
    h->mtc = ngx_autocert_pq_value_is(&value[NGX_AUTOCERT_PQ_F_TRUST], "mtc")
             && ngx_autocert_pq_value_is(&value[NGX_AUTOCERT_PQ_F_PROOF],
                                         "verified");
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    h->x509 = ngx_autocert_pq_value_is(&value[NGX_AUTOCERT_PQ_F_TRUST], "x509")
              && ngx_autocert_pq_value_is(&value[NGX_AUTOCERT_PQ_F_PROOF],
                                          "absent");
#endif
    return NULL;
}


/*
 * Strict layout: the exact first line, every field of that version once in
 * writer order, and the blank terminator line inside the header cap.
 */
static const char *
ngx_autocert_pq_parse_header(u_char *data, size_t len,
    const ngx_str_t *variant, ngx_autocert_pq_header_t *h)
{
    u_char       *p, *end, *eol;
    ngx_uint_t    i, nfields;
    ngx_str_t     value[NGX_AUTOCERT_PQ_NFIELDS];
    static const  ngx_str_t  magic = ngx_string("autocert-pq 1\n");

    end = data + ngx_min(len, NGX_AUTOCERT_PQ_HEADER_MAX);

    if (ngx_autocert_pq_generation(data, end - data) != NULL) {
        p = data + NGX_AUTOCERT_PQ_PREFIX_LEN;
        nfields = ngx_memcmp(data, ngx_autocert_pq_v3.data,
                              ngx_autocert_pq_v3.len) == 0
                  ? NGX_AUTOCERT_PQ_NFIELDS : NGX_AUTOCERT_PQ_F_VALIDATOR;

    } else if ((size_t) (end - data) >= magic.len
               && ngx_memcmp(data, magic.data, magic.len) == 0)
    {
        p = data + magic.len;
        nfields = NGX_AUTOCERT_PQ_F_CHAIN_EXPIRY;
        ngx_str_null(&value[NGX_AUTOCERT_PQ_F_CHAIN_EXPIRY]);

    } else {
        return "unsupported header version";
    }

    for (i = 0; i < nfields; i++) {
        eol = ngx_strlchr(p, end, '\n');
        if (eol == NULL) {
            return "unterminated header";
        }

        if (ngx_autocert_pq_field(p, eol, &ngx_autocert_pq_fields[i],
                                  &value[i])
            != NGX_OK)
        {
            return "malformed header field";
        }

        p = eol + 1;
    }

    if (p == end || *p != '\n') {
        return "unterminated header";
    }

    h->header_len = (size_t) (p + 1 - data);
    h->proven = nfields == NGX_AUTOCERT_PQ_NFIELDS
                && ngx_autocert_pq_value_is(&value[NGX_AUTOCERT_PQ_F_VALIDATOR],
                                           NGX_AUTOCERT_PQPOLICY_VALIDATOR)
                && ngx_autocert_pq_value_is(&value[NGX_AUTOCERT_PQ_F_CHALLENGE],
                                           "tls-alpn-01")
                && ngx_autocert_pq_value_is(&value[NGX_AUTOCERT_PQ_F_AUTHZ],
                                           "fresh");

    return ngx_autocert_pq_check_header(value, len, variant, h);
}


/* The snapshot must name the identifier whose store entry it sits in. */
static const char *
ngx_autocert_pq_identifier(ngx_str_t *identifier, ngx_str_t *store)
{
    size_t  len;
    u_char  seg[NGX_AUTOCERT_DOMAIN_SEG_MAX];

    len = ngx_autocert_fs_segment(seg, sizeof(seg), identifier);
    if (len == 0 || len != store->len
        || ngx_memcmp(seg, store->data, len) != 0)
    {
        return "identifier mismatch";
    }

    return NULL;
}


/*
 * A leaf whose public key OpenSSL did not decode. OpenSSL decodes it
 * opportunistically while parsing the certificate and discards a failed
 * decode, so the leaf alone cannot tell undecodable key bytes (final) from a
 * decode that ran out of memory (transient). Compare the leaf's stored
 * SubjectPublicKeyInfo with the private key's own encoding instead: other
 * bytes never match, a final mismatch; the exact bytes leave only an
 * environmental failure, transient. A failed encoding is an allocation
 * failure, transient. Both encodings are freed on every path. A matching key
 * stored in another valid encoding is final too; PQ leaves carry ML-DSA's
 * single canonical encoding.
 */
static const char *
ngx_autocert_pq_keyless_leaf(X509 *leaf, EVP_PKEY *key, ngx_uint_t *final)
{
    int         spki_len, key_len;
    u_char     *spki = NULL, *der = NULL;
    ngx_uint_t  same;

    spki_len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(leaf), &spki);
    key_len = i2d_PUBKEY(key, &der);

    same = spki_len > 0 && spki_len == key_len
           && ngx_memcmp(spki, der, (size_t) spki_len) == 0;

    OPENSSL_free(spki);
    OPENSSL_free(der);

    if (spki_len <= 0 || key_len <= 0) {
        *final = 0;
        return "out of memory";
    }

    if (!same) {
        return "private key does not match the leaf";
    }

    *final = 0;
    return "leaf public key could not be decoded";
}


/* Compared by address: ngx_autocert_pq_snapshot_content(). */
static const char  ngx_autocert_pq_not_yet_valid[] = "leaf is not yet valid";


/*
 * Every SNI that maps to this store entry shares the PQ slot, so bind the leaf
 * to the recorded identifier, never to whichever SNI missed first: a wildcard
 * needs its exact SAN, as the publisher requires. Matching the concrete SNI
 * belongs to selection (PQC-13), before the slot is ever installed.
 * A leaf before its notBefore clears *final: only time changes that verdict,
 * so the unchanged file is read again once the backoff lets it.
 * A leaf without a decoded public key is classified by its stored key bytes
 * (ngx_autocert_pq_keyless_leaf). A decoded key that differs from the private
 * key is a final mismatch, unless the error queue shows that the comparison
 * itself ran out of memory: that clears *final.
 * The name check decodes the leaf's SANs again, so an allocation failure
 * there reports no match: the OpenSSL error queue is cleared first and a
 * transient entry after a failed check clears *final. A real mismatch queues
 * nothing and stays final. A match with an entry queued is a failure too:
 * OpenSSL 3.5 falls back to the subject CN when the SAN does not decode.
 * The check never consults the CN (ngx_autocert_pq_name_check), so a leaf
 * without a dNSName SAN, or with duplicate SAN extensions, is a final
 * mismatch. An undecodable SAN stays final.
 */
static const char *
ngx_autocert_pq_leaf_check(X509 *leaf, EVP_PKEY *key, ngx_str_t *identifier,
    time_t now, ngx_uint_t *final)
{
    int           cmp, wildcard;
    ngx_uint_t    retry;
    const char   *reason;

    if (X509_get0_pubkey(leaf) == NULL) {
        return ngx_autocert_pq_keyless_leaf(leaf, key, final);
    }

    ERR_clear_error();
    if (X509_check_private_key(leaf, key) != 1) {
        if (ngx_http_autocert_openssl_error_transient(0)) {
            *final = 0;
            return "leaf key check failed";
        }

        return "private key does not match the leaf";
    }

    wildcard = identifier->len > 2 && identifier->data[0] == '*';

    ERR_clear_error();
    errno = 0;
    cmp = wildcard ? ngx_autocert_wildcard_check(leaf, identifier)
                   : ngx_autocert_pq_name_check(leaf, identifier);
    if (cmp != 1 || ERR_peek_error() != 0) {
        reason = wildcard ? "leaf does not carry the wildcard identifier"
                          : "leaf does not cover the identifier";

        if (ngx_autocert_openssl_transient(errno)) {
            *final = 0;
            reason = "leaf identifier check failed";
        }

        return reason;
    }

    /* A malformed bound or expiry is final. Check notAfter before returning
     * a retry for a future notBefore, since waiting cannot fix either. */
    cmp = ngx_autocert_leaf_bound_cmp(X509_get0_notBefore(leaf), &now, &retry);
    if (cmp == 0
        || ngx_autocert_leaf_bound_cmp(X509_get0_notAfter(leaf), &now, &retry)
           <= 0)
    {
        if (retry) {
            *final = 0;
            return "leaf validity check failed";
        }

        return "leaf is not currently valid";
    }

    if (cmp > 0) {
        *final = 0;
        return ngx_autocert_pq_not_yet_valid;
    }

    return NULL;
}


/*
 * OpenSSL skips every line outside a PEM block, so a certificate whose BEGIN
 * line is damaged would just be missing from the parsed chain. RFC 8555
 * section 9.1 allows no text there: accept only blank lines and the BEGIN
 * lines of the blocks a CA sends. The PEM reads check what is inside a block.
 */
static ngx_int_t
ngx_autocert_pq_chain_text(u_char *p, size_t len)
{
    u_char            *last, *eol, *end;
    size_t             n;
    ngx_uint_t         inside;
    static const char  cert[] = "-----BEGIN CERTIFICATE-----";
    static const char  prop[] = "-----BEGIN CERTIFICATE PROPERTIES-----";

    last = p + len;

    for (inside = 0; p < last; p = eol < last ? eol + 1 : last) {
        eol = ngx_strlchr(p, last, '\n');
        if (eol == NULL) {
            eol = last;
        }

        if (inside) {
            inside = eol - p < 9 || ngx_memcmp(p, "-----END ", 9) != 0;
            continue;
        }

        end = eol;
        while (end > p
               && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
        {
            end--;
        }

        n = end - p;
        if (n == 0) {
            continue;
        }

        if ((n != sizeof(cert) - 1 || ngx_memcmp(p, cert, n) != 0)
            && (n != sizeof(prop) - 1 || ngx_memcmp(p, prop, n) != 0))
        {
            return NGX_DECLINED;
        }

        inside = 1;
    }

    return NGX_OK;
}


/*
 * Parse the two payloads split by the recorded counts into `out`. An
 * allocation failure clears *final, like a leaf before its notBefore: the
 * same bytes may parse once memory recovers. Malformed content stays final.
 * The OpenSSL error queue is cleared before each PEM read, so only that
 * read's own entries classify its failure.
 */
static const char *
ngx_autocert_pq_payload(u_char *data, ngx_autocert_pq_header_t *h,
    time_t now, ngx_autocert_slot_t *out, ngx_uint_t *final)
{
    BIO             *bio;
    X509            *leaf = NULL;
    STACK_OF(X509)  *chain = NULL;
    EVP_PKEY        *key = NULL;
    ngx_int_t        rc;
    const char      *reason = "out of memory";

    bio = BIO_new_mem_buf(data + h->header_len, (int) h->chain_bytes);
    chain = sk_X509_new_null();
    if (bio == NULL || chain == NULL) {
        goto oom;
    }

    ERR_clear_error();
    errno = 0;
    leaf = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                             NULL);
    rc = leaf == NULL ? (ngx_autocert_openssl_transient(errno)
                         ? NGX_ERROR : NGX_ABORT)
                      : ngx_http_autocert_read_intermediates(bio, chain);
    if (rc != NGX_OK) {
        if (rc == NGX_ERROR) {
            goto oom;
        }
        reason = "malformed certificate chain";
        goto done;
    }

    if (ngx_autocert_pq_chain_text(data + h->header_len, h->chain_bytes)
        != NGX_OK)
    {
        reason = "malformed certificate chain";
        goto done;
    }

    BIO_free(bio);
    bio = BIO_new_mem_buf(data + h->header_len + h->chain_bytes,
                          (int) h->key_bytes);
    if (bio == NULL) {
        goto oom;
    }

    ERR_clear_error();
    errno = 0;
    key = PEM_read_bio_PrivateKey(bio, NULL,
                                  ngx_http_autocert_no_passphrase_cb, NULL);
    if (key == NULL) {
        if (ngx_autocert_openssl_transient(errno)) {
            goto oom;
        }
        reason = "malformed private key";
        goto done;
    }

    /* The leaf is held to this key below: header, key and leaf agree. */
    if (ngx_autocert_mldsa_by_key(key) != h->alg) {
        reason = "private key does not match the header algorithm";
        goto done;
    }

    reason = ngx_autocert_pq_leaf_check(leaf, key, &h->identifier, now,
                                        final);
    if (reason == NULL) {
        out->cert = leaf;
        out->chain = chain;
        out->key = key;
        leaf = NULL;                      /* ownership transferred */
        chain = NULL;
        key = NULL;
    }

    goto done;

oom:

    *final = 0;

done:

    if (bio != NULL) {
        BIO_free(bio);
    }
    if (leaf != NULL) {
        X509_free(leaf);
    }
    if (chain != NULL) {
        sk_X509_pop_free(chain, X509_free);
    }
    if (key != NULL) {
        EVP_PKEY_free(key);
    }

    return reason;
}


/* A pointer of its own: the one reason that says nothing about the file. */
static const char  ngx_autocert_pq_owner_unknown[] = "owner could not be read";


/* The same ownership and mode policy as a serving key, plus a single link. */
static const char *
ngx_autocert_pq_stat_check(int fd, ngx_autocert_stat_t *st, ngx_log_t *log)
{
    ngx_int_t  owner;

    if (!S_ISREG(st->st_mode) || st->st_nlink != 1) {
        return "not a single-link regular file";
    }

    if (st->st_mode & (S_IRWXG | S_IRWXO)) {
        return "accessible by group/other";
    }

    owner = ngx_autocert_owner_check(fd, st, log);
    if (owner != NGX_OK) {
        return owner == NGX_DECLINED ? "not owned by the worker euid"
                                     : ngx_autocert_pq_owner_unknown;
    }

    if (st->st_size <= 0 || st->st_size > NGX_AUTOCERT_PQ_SNAPSHOT_MAX) {
        return "file size out of range";
    }

    return NULL;
}


#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
/*
 * Permit one annotated path, with the same CERTIFICATE blocks the slot
 * parsed, and only the slot's validated private key. The backend's PEM
 * parser also accepts multiple paths and inline keys. Keep those out so the
 * cached credential cannot differ from the leaf and chain checked above.
 */
static ngx_int_t
ngx_autocert_pq_tai_path(BIO *bio, int blocks)
{
    int            i, ok;
    char          *name, *header;
    u_char        *der;
    long           len;
    unsigned long  err;

    for (i = 0; i <= blocks; i++) {
        ERR_clear_error();
        if (PEM_read_bio(bio, &name, &header, &der, &len) != 1) {
            err = ERR_peek_last_error();
            if (i == blocks && ERR_GET_LIB(err) == ERR_LIB_PEM
                && ERR_GET_REASON(err) == PEM_R_NO_START_LINE)
            {
                return NGX_OK;
            }

            return ngx_http_autocert_openssl_error_transient(0)
                   ? NGX_ERROR : NGX_DECLINED;
        }

        ok = header[0] == '\0'
             && ngx_strcmp(name, (i == 0 ? "CERTIFICATE PROPERTIES"
                                         : "CERTIFICATE")) == 0;
        OPENSSL_clear_free(der, (size_t) len);
        OPENSSL_free(header);
        OPENSSL_free(name);

        if (!ok) {
            return NGX_DECLINED;
        }
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_autocert_pq_tai_credential(u_char *data, ngx_autocert_pq_header_t *h,
    ngx_autocert_slot_t *sl, ngx_uint_t variant, SSL_CREDENTIAL **credential)
{
    BIO                        *bio;
    STACK_OF(EVP_PKEY)         *keys = NULL;
    STACK_OF(SSL_CREDENTIAL)   *creds = NULL;
    int                         certs;
    ngx_int_t                   rc;
    static const char           start[] =
        "-----BEGIN CERTIFICATE PROPERTIES-----";

    *credential = NULL;
    if (ngx_autocert_credential_api.add == NULL
        || h->chain_bytes < sizeof(start) - 1
        || ngx_memcmp(data, start, sizeof(start) - 1) != 0)
    {
        return NGX_DECLINED;
    }

    /* A landmark proves the MTC leaf directly against the client's MTC CA. */
    certs = sk_X509_num(sl->chain);
    if (h->mtc) {
        if (certs != 0 || !ngx_autocert_order_leaf_is_mtc(sl->cert)) {
            return NGX_DECLINED;
        }

    } else if (variant != 0 || !h->x509) {
        return NGX_DECLINED;
    }

    bio = BIO_new_mem_buf(data, (int) h->chain_bytes);
    if (bio == NULL) {
        ERR_clear_error();
        return NGX_ERROR;
    }

    rc = ngx_autocert_pq_tai_path(bio, 2 + certs);
    if (rc != NGX_OK) {
        goto done;
    }

    rc = NGX_ERROR;
    ERR_clear_error();
    keys = sk_EVP_PKEY_new_null();
    creds = sk_SSL_CREDENTIAL_new_null();
    if (keys == NULL || creds == NULL || sk_EVP_PKEY_push(keys, sl->key) <= 0
        || BIO_reset(bio) != 1)
    {
        goto done;
    }

    if (ngx_autocert_credential_api.parse(bio, keys, creds) != 1) {
        rc = ngx_http_autocert_openssl_error_transient(0)
             ? NGX_ERROR : NGX_DECLINED;

    } else if (sk_SSL_CREDENTIAL_num(creds) == 1) {
        *credential = sk_SSL_CREDENTIAL_pop(creds);
        rc = NGX_OK;

    } else {
        rc = NGX_DECLINED;
    }

done:

    sk_SSL_CREDENTIAL_pop_free(creds, ngx_autocert_credential_api.release);
    sk_EVP_PKEY_free(keys);
    BIO_free(bio);
    ERR_clear_error();

    return rc;
}
#endif


/*
 * Bind ECDSA to the authenticated issuer key's curve as well as the digest
 * in the certificate. If the issuer is absent or the scheme cannot be
 * established, the path is ineligible. This includes RSA-PSS,
 * which needs both the issuer SPKI form and the signature parameters.
 */
static ngx_uint_t
ngx_autocert_pq_read_cert_scheme(X509 *cert, X509 *issuer)
{
    int        hash, sign, curve = NID_undef;
    size_t     i;
    EVP_PKEY  *key = NULL;
    char       group[80];

    if (X509_self_signed(cert, 1) == 1) {
        return 0;
    }

    if (!X509_get_signature_info(cert, &hash, &sign, NULL, NULL)) {
        return NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED;
    }

    if (sign == EVP_PKEY_EC) {
        if (issuer == NULL || X509_check_issued(issuer, cert) != X509_V_OK) {
            return NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED;
        }

        key = X509_get0_pubkey(issuer);
        if (key == NULL || !EVP_PKEY_is_a(key, "EC")
            || EVP_PKEY_get_group_name(key, group, sizeof(group), NULL) != 1)
        {
            return NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED;
        }

        curve = OBJ_txt2nid(group);
        if (curve == NID_undef) {
            curve = EC_curve_nist2nid(group);
        }
    }

    for (i = 0; i < NGX_AUTOCERT_CERT_SCHEMES; i++) {
        if (sign == ngx_autocert_cert_schemes[i].key
            && hash == ngx_autocert_cert_schemes[i].hash
            && curve == ngx_autocert_cert_schemes[i].curve)
        {
            return key == NULL || X509_verify(cert, key) == 1
                   ? ngx_autocert_cert_scheme_bit(i)
                   : NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED;
        }
    }

    return NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED;
}


#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
/* The backend sends the same leaf-first path that was parsed and cached. */
static ngx_uint_t
ngx_autocert_pq_read_path_schemes(ngx_autocert_slot_t *sl)
{
    int         i, n;
    X509       *cert = sl->cert, *issuer;
    ngx_uint_t  schemes = 0;

    n = sk_X509_num(sl->chain);
    for (i = 0; cert != NULL; i++) {
        issuer = (i < n) ? sk_X509_value(sl->chain, i) : NULL;
        schemes |= ngx_autocert_pq_read_cert_scheme(cert, issuer);
        if (schemes & NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED) {
            break;
        }
        cert = issuer;
    }

    return schemes;
}
#endif


/*
 * Read, verify and adopt the snapshot open on `fd` (described by `st`) into
 * variant `v`, reading into the caller's st_size buffer `buf`. Returns NULL on
 * adoption, else the reject reason; *final is set when the reason is a
 * verdict on the complete file content, which re-reading the same file cannot
 * change. A read or allocation failure, a leaf before its notBefore at `now`
 * and an undecoded leaf public key whose stored bytes equal the private key's
 * encoding are not final. The held generation is replaced only on success, so
 * a rejected replacement keeps the last good one. The whole read buffer holds
 * a private key: it is cleansed on every path, before the caller frees it.
 * Its first `have` bytes were already read from fd.
 */
static const char *
ngx_autocert_cache_pq_read(ngx_autocert_pq_variant_t *pv, ngx_uint_t v,
    int fd, ngx_autocert_stat_t *st, ngx_str_t *store,
    ngx_autocert_serve_ctx_t *sctx, time_t now, ngx_uint_t *final, u_char *buf,
    size_t have, ngx_log_t *log)
{
    ngx_int_t                 rc;
    u_char                   *generation;
    const char               *reason;
    ngx_str_t                 data;
    ngx_autocert_slot_t       sl;
    ngx_autocert_pq_header_t  h;
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    ngx_int_t                  tai;
    SSL_CREDENTIAL            *credential = NULL;
#endif
    ngx_uint_t                 cert_schemes = 0;

    *final = 0;

    data.data = buf;
    data.len = (size_t) st->st_size;
    ngx_memzero(&sl, sizeof(ngx_autocert_slot_t));
    ngx_memzero(&h, sizeof(ngx_autocert_pq_header_t));

    /* A short read may hold part of the key: cleansed below like the rest. */
    if (ngx_autocert_read(fd, buf + have, data.len - have)
        != (ssize_t) (data.len - have))
    {
        reason = "read failed";

    } else {
        *final = 1;

        generation = ngx_autocert_pq_generation(buf, data.len);
        if (generation != NULL) {
            ngx_memcpy(pv->seen_generation, generation,
                       NGX_AUTOCERT_PQ_GENERATION_LEN);
        } else {
            ngx_memzero(pv->seen_generation, NGX_AUTOCERT_PQ_GENERATION_LEN);
        }

        reason = ngx_autocert_pq_parse_header(data.data, data.len,
                                              &ngx_autocert_pq_variants[v],
                                              &h);

        if (reason == NULL) {
            reason = ngx_autocert_pq_identifier(&h.identifier, store);
        }

        if (reason == NULL) {
            reason = ngx_autocert_pq_payload(data.data, &h, now, &sl,
                                             final);
        }
    }

    if (reason == NULL && ngx_autocert_slot_validity(&sl) != NGX_OK) {
        ngx_autocert_slot_release(&sl);
        *final = 0;
        reason = "could not read the validity period";
    }

#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
    if (reason == NULL) {
        tai = ngx_autocert_pq_tai_credential(data.data + h.header_len,
                                             &h, &sl, v, &credential);
        if (tai == NGX_ERROR) {
            ngx_autocert_slot_release(&sl);
            *final = 0;
            reason = "could not prepare PQ credential";
        }
    }
#endif

    /* A proof has no signature scheme. */
    if (reason == NULL && !h.mtc) {
        ERR_clear_error();
        errno = 0;
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
        if (credential != NULL) {
            cert_schemes = ngx_autocert_pq_read_path_schemes(&sl);
        } else
#endif
        {
            cert_schemes = ngx_autocert_pq_read_cert_scheme(sl.cert,
                                                sk_X509_value(sl.chain, 0));
        }

        if (ngx_autocert_openssl_transient(errno)) {
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
            if (credential != NULL) {
                ngx_autocert_credential_api.release(credential);
            }
#endif
            ngx_autocert_slot_release(&sl);
            *final = 0;
            reason = "could not read the leaf signature scheme";
        }
    }

    sl.proof = h.mtc != 0;

    /* A working generation stays when a server's TLS library refuses the new
     * one. That verdict is final for the file, so it is not read again. */
    if (reason == NULL && v == 0 && ngx_autocert_pq_judged()
        && ngx_autocert_slot_usable(&pv->slot, now))
    {
        rc = ngx_autocert_slot_refused(sctx, &h.identifier, &pv->slot, &sl,
                                       &reason);
        if (rc != NGX_OK) {
            ngx_autocert_slot_release(&sl);
        }
        if (rc == NGX_ERROR) {
            *final = 0;
            reason = "out of memory";
        }
    }

    if (reason == NULL) {
        /* Each snapshot decodes its own key object. The attached credential
         * holds a reference to that object through handshake completion. */
        if (sctx->tag_keys) {
            ngx_autocert_metrics_tag_key(sl.key,
                                         NGX_AUTOCERT_HS_CERT_STANDALONE + v);
        }

        /* Generation swap: the previous one is released only now. */
        ngx_autocert_cache_pq_drop(pv);
        sl.mtime = st->st_mtime;
        sl.size = st->st_size;
        sl.uniq = st->st_ino;
        pv->slot = sl;
#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
        pv->credential = credential;
#endif
        pv->alg = ngx_autocert_mldsa_by_key(sl.key);
        pv->cert_schemes = cert_schemes;
        pv->mtc = h.mtc != 0;
        pv->proven = h.proven != 0;
        ngx_autocert_cache_pq_bytes += st->st_size;

        ngx_log_error(NGX_LOG_NOTICE, log, 0,
                      "autocert: loaded PQ %V snapshot for \"%V\" (%O bytes)",
                      &ngx_autocert_pq_variants[v], store, st->st_size);
    }

    ngx_http_autocert_cleanse(&data);

    return reason;
}


/* Forget the file the last verdict was given on: no file matches it. */
static ngx_inline void
ngx_autocert_cache_pq_forget(ngx_autocert_pq_variant_t *pv)
{
    pv->seen_mtime = -1;
    pv->seen_size = 0;
    pv->seen_uniq = NGX_AUTOCERT_UNIQ_NEVER_LOADED;
}


/* The snapshot is gone: drop the held generation and forget the file. */
static void
ngx_autocert_cache_pq_absent(ngx_autocert_pq_variant_t *pv, ngx_uint_t v,
    ngx_str_t *store, ngx_log_t *log)
{
    if (pv->slot.cert != NULL) {
        ngx_autocert_cache_pq_drop(pv);
        ngx_log_error(NGX_LOG_NOTICE, log, 0,
                      "autocert: dropped PQ %V snapshot for \"%V\": "
                      "file removed", &ngx_autocert_pq_variants[v], store);

    } else {
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "autocert: no PQ %V snapshot for \"%V\"",
                       &ngx_autocert_pq_variants[v], store);
    }

    ngx_autocert_cache_pq_forget(pv);
}


/*
 * The open snapshot is the file the last verdict was given on: the same
 * mtime, size and inode, and where stat reports them the same sub-second
 * mtime and change time. Two publishes between scans can leave a file on a
 * reused inode with the recorded size and mtime second; the finer times
 * tell it apart unless they collide too. The caller then compares the
 * generation id, which makes the check exact for version 2 files.
 */
static ngx_inline ngx_uint_t
ngx_autocert_cache_pq_seen(ngx_autocert_pq_variant_t *pv,
    ngx_autocert_stat_t *st)
{
    return pv->seen_mtime == st->st_mtime
           && pv->seen_size == st->st_size
           && pv->seen_uniq == st->st_ino
#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
           && pv->seen_mtime_ns == st->st_mtim.tv_nsec
           && pv->seen_ctime.tv_sec == st->st_ctim.tv_sec
           && pv->seen_ctime.tv_nsec == st->st_ctim.tv_nsec
#endif
           ;
}


/* Do the first bytes of a file carry the id of the last verdict's file? */
static ngx_uint_t
ngx_autocert_cache_pq_same(ngx_autocert_pq_variant_t *pv, u_char *head,
    size_t len)
{
    u_char  *generation;

    generation = ngx_autocert_pq_generation(head, len);
    if (generation == NULL) {
        return pv->seen_generation[0] == '\0';
    }

    return ngx_memcmp(pv->seen_generation, generation,
                      NGX_AUTOCERT_PQ_GENERATION_LEN) == 0;
}


/*
 * Build <store path>/.pqc/<segment>/<variant v> into `path` (NGX_MAX_PATH).
 * NGX_DECLINED: the store key cannot name a snapshot segment (nothing to
 * look up); NGX_AGAIN: the path does not fit.
 */
static ngx_int_t
ngx_autocert_cache_pq_path(u_char *path, ngx_str_t *root, ngx_str_t *store,
    ngx_uint_t v, ngx_log_t *log)
{
    u_char           *p;
    const ngx_str_t  *name = &ngx_autocert_pq_variants[v];

    if (store->len == 0
        || store->data[0] == '.'
        || ngx_strlchr(store->data, store->data + store->len, '/') != NULL)
    {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                       "autocert: unsafe store key \"%V\" for PQ lookup",
                       store);
        return NGX_DECLINED;
    }

    if (root->len + sizeof("/.pqc/") - 1 + store->len + 1 + name->len
        + 1 > NGX_MAX_PATH)
    {
        return NGX_AGAIN;
    }

    p = ngx_cpymem(path, root->data, root->len);
    p = ngx_cpymem(p, "/.pqc/", sizeof("/.pqc/") - 1);
    p = ngx_cpymem(p, store->data, store->len);
    *p++ = '/';
    p = ngx_cpymem(p, name->data, name->len);
    *p = '\0';

    return NGX_OK;
}


/*
 * Open the snapshot at `path` and fstat the pinned file. NGX_OK leaves it
 * open on *fd with *st filled; NGX_DONE means there is nothing to read (the
 * file is absent, so the variant was dropped, or it was replaced while
 * opening); NGX_AGAIN is a transient failure with *reason set.
 *
 * Owner, mode and link count can change without the triple changing, so a
 * policy reject is retried like an I/O failure. No link at all means a
 * publisher renamed a new snapshot over the opened one (or removed it) since
 * the open: an atomic publish, not a fault, so it is neither a warning nor a
 * backoff step. The next refresh window opens whatever the path names then.
 * An unlinked file, and a policy reject of a file other than the one the
 * verdict on record was given on, forget that verdict but keep the held
 * generation: otherwise a later file reusing that file's inode, size and
 * mtime second would pass as unchanged and never be read.
 */
static ngx_int_t
ngx_autocert_cache_pq_open(ngx_autocert_pq_variant_t *pv, ngx_uint_t v,
    u_char *path, ngx_str_t *store, int *fd, ngx_autocert_stat_t *st,
    const char **reason, ngx_log_t *log)
{
    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                   "autocert: reading PQ %V snapshot for \"%V\"",
                   &ngx_autocert_pq_variants[v], store);

    *fd = ngx_autocert_open_file_path((const char *) path,
                                      O_RDONLY | O_NONBLOCK);
    if (*fd == -1) {
        if (errno == ENOENT || errno == ENOTDIR) {
            ngx_autocert_cache_pq_absent(pv, v, store, log);
            return NGX_DONE;
        }
        *reason = "open failed";
        return NGX_AGAIN;
    }

    if (ngx_autocert_fstat(*fd, st) == -1) {
        *reason = "fstat failed";

    } else if (st->st_nlink == 0) {
        ngx_autocert_cache_pq_forget(pv);
        ngx_autocert_close(*fd);
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "autocert: PQ %V snapshot for \"%V\" replaced while "
                       "opening", &ngx_autocert_pq_variants[v], store);
        return NGX_DONE;

    } else {
        *reason = ngx_autocert_pq_stat_check(*fd, st, log);

        if (*reason != NULL && !ngx_autocert_cache_pq_seen(pv, st)) {
            ngx_autocert_cache_pq_forget(pv);
        }
    }

    if (*reason != NULL) {
        ngx_autocert_close(*fd);
        return NGX_AGAIN;
    }

    return NGX_OK;
}


/*
 * Files whose content worker 0 already checked for renewal, so a sweep reads
 * an unchanged one no further than its header. Keyed by the path's hash; a
 * hash collision only repeats a check, as the file identity must match too.
 */
#define NGX_AUTOCERT_PQ_CHECKED_MAX    2048
#define NGX_AUTOCERT_PQ_CHECKED_PROBE  8
#define NGX_AUTOCERT_PQ_CHECKED_IDLE   86400

typedef struct {
    uint32_t     key;
    time_t       used;
    uint64_t     file[6];       /* size (0: free entry), mtime, inode and,
                                 * where stat has them, the finer times */
    u_char       generation[NGX_AUTOCERT_PQ_GENERATION_LEN];
    const char  *reason;        /* static string; NULL: usable */
} ngx_autocert_pq_checked_t;

static ngx_autocert_pq_checked_t
    ngx_autocert_pq_checked[NGX_AUTOCERT_PQ_CHECKED_MAX];


/*
 * The entry for `key`, else a free one, else one of a name not seen for a
 * day. NULL when all are in use: evicting a live name would make every sweep
 * read every file again.
 */
static ngx_autocert_pq_checked_t *
ngx_autocert_pq_checked_entry(uint32_t key, time_t now)
{
    ngx_uint_t                  i;
    ngx_autocert_pq_checked_t  *e, *unused = NULL, *idle = NULL;

    for (i = 0; i < NGX_AUTOCERT_PQ_CHECKED_PROBE; i++) {
        e = &ngx_autocert_pq_checked[(key % NGX_AUTOCERT_PQ_CHECKED_MAX + i)
                                     % NGX_AUTOCERT_PQ_CHECKED_MAX];

        if (e->file[0] == 0) {
            if (unused == NULL) {
                unused = e;
            }

        } else if (e->key == key) {
            return e;

        } else if (idle == NULL
                   && now - e->used > NGX_AUTOCERT_PQ_CHECKED_IDLE)
        {
            idle = e;
        }
    }

    return unused != NULL ? unused : idle;
}


/*
 * Would the chain and key of the snapshot open on `fd` load? Its header is
 * accepted and its first `want` bytes are in `buf`. NGX_OK also when no
 * entry is free to remember the answer; NGX_DECLINED sets *reason, a verdict
 * on the complete content; NGX_AGAIN is a read or allocation failure, logged
 * here and not remembered. The leaf is judged one second before the header's
 * notAfter, not now: a header date later than the leaf's is damage that would
 * postpone the renewal.
 */
static ngx_int_t
ngx_autocert_pq_snapshot_content(u_char *path, int fd,
    ngx_autocert_stat_t *st, u_char *buf, size_t want, const char **reason,
    ngx_log_t *log)
{
    time_t                      now = ngx_time(), leaf_na = 0;
    uint32_t                    key;
    uint64_t                    file[6];
    ngx_str_t                   data;
    ngx_uint_t                  final = 1;
    u_char                     *id;
    u_char                      generation[NGX_AUTOCERT_PQ_GENERATION_LEN];
    ngx_autocert_slot_t         sl;
    ngx_autocert_pq_header_t    h;
    ngx_autocert_pq_checked_t  *e;

    ngx_memzero(file, sizeof(file));
    file[0] = (uint64_t) st->st_size;
    file[1] = (uint64_t) st->st_mtime;
    file[2] = (uint64_t) st->st_ino;
#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
    file[3] = (uint64_t) st->st_mtim.tv_nsec;
    file[4] = (uint64_t) st->st_ctim.tv_sec;
    file[5] = (uint64_t) st->st_ctim.tv_nsec;
#endif

    ngx_memzero(generation, sizeof(generation));
    id = ngx_autocert_pq_generation(buf, want);
    if (id != NULL) {
        ngx_memcpy(generation, id, sizeof(generation));
    }

    key = ngx_autocert_pq_jitter_seed(path, ngx_strlen(path));
    e = ngx_autocert_pq_checked_entry(key, now);
    if (e == NULL) {
        return NGX_OK;
    }

    if (e->key == key
        && ngx_memcmp(e->file, file, sizeof(file)) == 0
        && ngx_memcmp(e->generation, generation, sizeof(generation)) == 0)
    {
        e->used = now;
        *reason = e->reason;
        return *reason == NULL ? NGX_OK : NGX_DECLINED;
    }

    ngx_memzero(&sl, sizeof(ngx_autocert_slot_t));
    ngx_memzero(&h, sizeof(ngx_autocert_pq_header_t));

    data.len = (size_t) st->st_size;
    data.data = ngx_alloc(data.len, log);
    if (data.data == NULL) {
        return NGX_AGAIN;
    }

    ngx_memcpy(data.data, buf, want);

    if (data.len > want
        && ngx_autocert_read(fd, data.data + want, data.len - want)
           != (ssize_t) (data.len - want))
    {
        *reason = "read failed";
        final = 0;

    } else {
        *reason = ngx_autocert_pq_parse_header(data.data, data.len,
                                               &ngx_autocert_pq_variants[0],
                                               &h);
        if (*reason == NULL
            && ngx_autocert_pq_time_parse(h.not_after.data, h.not_after.len,
                                          &leaf_na) != NGX_OK)
        {
            *reason = "malformed validity";
        }

        if (*reason == NULL) {
            *reason = ngx_autocert_pq_payload(data.data, &h, leaf_na - 1,
                                              &sl, &final);
            if (*reason == ngx_autocert_pq_not_yet_valid) {
                final = 1;          /* the dates contradict each other */
            }
        }

        if (*reason == NULL) {
            ngx_autocert_slot_release(&sl);
        }
    }

    ngx_http_autocert_cleanse(&data);
    ngx_free(data.data);
    ERR_clear_error();

    if (!final) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "autocert: cannot check PQ standalone snapshot \"%s\" "
                      "(%s)", path, *reason);
        return NGX_AGAIN;
    }

    e->key = key;
    e->used = now;
    ngx_memcpy(e->file, file, sizeof(file));
    ngx_memcpy(e->generation, generation, sizeof(generation));
    e->reason = *reason;

    return *reason == NULL ? NGX_OK : NGX_DECLINED;
}


/*
 * PQC-11a: the stored standalone snapshot's validity for the renewal
 * scheduler, read like a cold cache load but only up to the header cap: the
 * same open, file policy, strict header parser and identifier check. Worker
 * 0, which runs the scheduler, also checks once per file that the chain and
 * key would load, unless the dates alone make the name due: a read error must
 * not hold up that renewal. NGX_OK fills *not_before, *not_after, the
 * earliest expiry in the stored chain, and, unless NULL, *alg, the algorithm
 * that the header names; NGX_DECLINED
 * means there is no usable snapshot (absent, refused by policy including a
 * leaf symlink, a socket or EACCES/EPERM open, malformed, damaged), so an
 * order is due, bounded by the order backoff; NGX_AGAIN is a transient failure
 * (other open errors, stat, unreadable owner, short read, no memory) the
 * scheduler retries on a later sweep without ordering; NGX_ABORT means the
 * store key cannot name a snapshot path (unsafe key, path too long), which no
 * retry fixes.
 */
ngx_int_t
ngx_autocert_pq_snapshot_validity(ngx_str_t *root, ngx_str_t *store,
    time_t *not_before, time_t *not_after, const ngx_autocert_mldsa_t **alg,
    ngx_uint_t *proven, ngx_log_t *log)
{
    int                        fd, err;
    size_t                     want;
    ssize_t                    n;
    ngx_int_t                  rc;
    const char                *reason;
    ngx_autocert_stat_t        st;
    ngx_autocert_pq_header_t   h;
    u_char                     path[NGX_MAX_PATH];
    u_char                     buf[NGX_AUTOCERT_PQ_HEADER_MAX];

    if (ngx_autocert_cache_pq_path(path, root, store, 0, log) != NGX_OK) {
        return NGX_ABORT;
    }

    fd = ngx_autocert_open_file_path((const char *) path,
                                     O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        /* The open helper reports through the CRT errno on every platform
         * (crypto.c compares it the same way); ngx_errno is the OS code. */
        err = errno;
        if (err == ENOENT || err == ENOTDIR) {
            return NGX_DECLINED;
        }
        if (err == ELOOP || err == ENXIO || err == EACCES || err == EPERM) {
            /* Persistent store-policy refusal (leaf symlink, UNIX socket,
             * unreadable): retrying cannot fix it, so the name is ordered and
             * the order backoff bounds the retries. */
            reason = err == ELOOP ? "symlink refused"
                     : err == ENXIO ? "not a single-link regular file"
                     : "permission denied";
            goto invalid;
        }
        ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                      "autocert: cannot open PQ standalone snapshot \"%s\"",
                      path);
        return NGX_AGAIN;
    }

    if (ngx_autocert_fstat(fd, &st) == -1) {
        ngx_log_error(NGX_LOG_WARN, log, ngx_errno,
                      "autocert: cannot stat PQ standalone snapshot \"%s\"",
                      path);
        ngx_autocert_close(fd);
        return NGX_AGAIN;
    }

    if (st.st_nlink == 0) {
        /* Replaced while opening: the next sweep reads the new file. */
        ngx_autocert_close(fd);
        return NGX_AGAIN;
    }

    reason = ngx_autocert_pq_stat_check(fd, &st, log);
    if (reason != NULL) {
        ngx_autocert_close(fd);
        if (reason == ngx_autocert_pq_owner_unknown) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "autocert: cannot check the owner of PQ standalone "
                          "snapshot \"%s\"", path);
            return NGX_AGAIN;
        }
        goto invalid;
    }

    want = ngx_min((size_t) st.st_size, sizeof(buf));
    n = ngx_autocert_read(fd, buf, want);

    if (n != (ssize_t) want) {
        ngx_autocert_close(fd);
        ngx_explicit_memzero(buf, sizeof(buf));
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "autocert: cannot read PQ standalone snapshot \"%s\"",
                      path);
        return NGX_AGAIN;
    }

    /* The full file size checks the byte counts; only `want` bytes are
     * examined, since the header must end inside the cap. */
    ngx_memzero(&h, sizeof(ngx_autocert_pq_header_t));
    reason = ngx_autocert_pq_parse_header(buf, (size_t) st.st_size,
                                          &ngx_autocert_pq_variants[0], &h);
    if (reason == NULL) {
        reason = ngx_autocert_pq_identifier(&h.identifier, store);
    }
    if (reason == NULL) {
        reason = ngx_autocert_pq_header_validity(&h, not_before, not_after);
    }
    if (reason == NULL && alg != NULL) {
        *alg = h.alg;
    }

    rc = reason == NULL ? NGX_OK : NGX_DECLINED;

    if (rc == NGX_OK
        && ngx_worker == 0
        && *not_after > *not_before
        && ngx_time() < ngx_autocert_pq_renew_at(*not_before, *not_after, 0))
    {
        rc = ngx_autocert_pq_snapshot_content(path, fd, &st, buf, want,
                                              &reason, log);

        /* The driver's jitter can make the name due already: a read that
         * failed for now must not delay that order. */
        if (rc == NGX_AGAIN
            && ngx_time() >= ngx_autocert_pq_renew_at(*not_before, *not_after,
                                                      1000))
        {
            rc = NGX_OK;
        }
    }

    ngx_autocert_close(fd);

    /* A short header leaves part of the payload, possibly key bytes, here. */
    ngx_explicit_memzero(buf, sizeof(buf));

    if (rc == NGX_OK && proven != NULL) {
        *proven = h.proven;
    }

    if (rc != NGX_DECLINED) {
        return rc;
    }

invalid:

    ngx_log_error(NGX_LOG_WARN, log, 0,
                  "autocert: PQ standalone snapshot for \"%V\" is not usable "
                  "for renewal (%s); ordering", store, reason);
    return NGX_DECLINED;
}


/*
 * PQC-11c: the RFC 9773 CertID of the stored standalone snapshot's leaf, with
 * the validity it was read from so the caller binds a renewal hint to this
 * exact snapshot. Same open, file policy, strict header parser and identifier
 * check as ngx_autocert_pq_snapshot_validity(); reads the header and the
 * chain only. Malformed counts can still place key bytes in the copy, so the
 * header buffer and the copy are cleansed on every path. NGX_OK
 * fills *certid (from pool) and both times; NGX_DECLINED when the snapshot
 * cannot name a CertID (unsafe store key, malformed header, identifier or
 * validity, no leaf, no AKI keyIdentifier, serial or key identifier out of
 * range); NGX_ERROR for a transient failure, including a snapshot that
 * cannot be opened or fails the stat policy: the caller read it moments ago,
 * so it is being replaced and the next sweep judges the new file.
 */
ngx_int_t
ngx_autocert_pq_snapshot_certid(ngx_str_t *root, ngx_str_t *store,
    ngx_pool_t *pool, ngx_str_t *certid, time_t *not_before,
    time_t *not_after, ngx_log_t *log)
{
    int                         fd;
    BIO                        *bio = NULL;
    X509                       *leaf = NULL;
    size_t                      want, need, off;
    ssize_t                     n;
    u_char                     *data;
    ngx_int_t                   rc;
    const char                 *reason;
    ngx_autocert_stat_t         st;
    ngx_autocert_pq_header_t    h;
    u_char                      path[NGX_MAX_PATH];
    u_char                      buf[NGX_AUTOCERT_PQ_HEADER_MAX];
    u_char                      id[NGX_AUTOCERT_ARI_CERTID_MAX];
    ngx_str_t                   encoded = { sizeof(id), id };

    if (ngx_autocert_cache_pq_path(path, root, store, 0, log) != NGX_OK) {
        return NGX_DECLINED;
    }

    fd = ngx_autocert_open_file_path((const char *) path,
                                     O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        return NGX_ERROR;
    }

    if (ngx_autocert_fstat(fd, &st) == -1 || st.st_nlink == 0
        || ngx_autocert_pq_stat_check(fd, &st, log) != NULL)
    {
        ngx_autocert_close(fd);
        return NGX_ERROR;
    }

    want = ngx_min((size_t) st.st_size, sizeof(buf));
    n = ngx_autocert_read(fd, buf, want);

    ngx_memzero(&h, sizeof(ngx_autocert_pq_header_t));
    rc = n == (ssize_t) want ? NGX_OK : NGX_ERROR;
    reason = NULL;

    if (rc == NGX_OK) {
        reason = ngx_autocert_pq_parse_header(buf, (size_t) st.st_size,
                                              &ngx_autocert_pq_variants[0],
                                              &h);
    }
    if (rc == NGX_OK && reason == NULL) {
        reason = ngx_autocert_pq_identifier(&h.identifier, store);
    }
    if (rc == NGX_OK && reason == NULL) {
        reason = ngx_autocert_pq_header_validity(&h, not_before, not_after);
    }

    data = NULL;
    need = h.header_len + h.chain_bytes;

    if (rc == NGX_OK && reason == NULL) {
        /* Header and chain only: a short header leaves key bytes in buf,
         * which are cleansed below and never copied. */
        data = ngx_pnalloc(pool, need);
        if (data == NULL) {
            rc = NGX_ERROR;

        } else {
            off = ngx_min(want, need);
            ngx_memcpy(data, buf, off);
            if (need > off
                && ngx_autocert_read(fd, data + off, need - off)
                   != (ssize_t) (need - off))
            {
                rc = NGX_ERROR;
            }
        }
    }

    ngx_explicit_memzero(buf, sizeof(buf));
    ngx_autocert_close(fd);

    if (rc != NGX_OK) {
        if (data != NULL) {
            /* Malformed counts can place key bytes in the copy. */
            ngx_explicit_memzero(data, need);
        }
        return NGX_ERROR;               /* short read or out of memory */
    }
    if (reason != NULL) {
        ngx_log_debug2(NGX_LOG_DEBUG_CORE, log, 0,
                       "autocert: no ARI CertID for \"%V\": %s", store,
                       reason);
        return NGX_DECLINED;
    }

    rc = NGX_ERROR;

    bio = BIO_new_mem_buf(data + h.header_len, (int) h.chain_bytes);
    if (bio == NULL) {
        goto done;
    }

    ERR_clear_error();
    errno = 0;
    leaf = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                             NULL);
    if (leaf == NULL) {
        rc = ngx_autocert_openssl_transient(errno) ? NGX_ERROR
                                                   : NGX_DECLINED;
        goto done;
    }

    rc = ngx_http_autocert_leaf_certid(leaf, &encoded);
    if (rc == NGX_OK) {
        certid->data = ngx_pstrdup(pool, &encoded);
        if (certid->data == NULL) {
            rc = NGX_ERROR;
        } else {
            certid->len = encoded.len;
        }
    }

done:

    X509_free(leaf);
    BIO_free(bio);
    ngx_explicit_memzero(data, need);
    ERR_clear_error();

    return rc;
}


/*
 * Open variant `v` and compare the pinned file with the last one given a
 * verdict, by the identity ngx_autocert_cache_pq_seen() compares and, when
 * that matches, by the generation id in the file's first bytes. Returns
 * NGX_OK when there is nothing to report (adopted, unchanged, absent or
 * replaced while opening), NGX_DECLINED for a final reject and NGX_AGAIN for a
 * transient failure, both with *reason set, and NGX_BUSY when the load budget
 * denied the read (the caller marks it owed). An unchanged or absent file
 * costs one open, fstat and a read of those bytes, and no charge; when they
 * cannot be read, the failure is transient. Every full read costs one load
 * unit: *paid, when set, is the unit the admission already charged, spent on
 * the first read and then cleared. An unpaid read asks the budget before
 * any allocation, on a copy of its state, so a denied read is owed, never
 * backed off for an allocation failure. The charge is taken at the read
 * boundary, after the read's scratch pool and buffer exist: an allocation
 * failure before any I/O is transient and spends no unit, and leaves *paid
 * for a later read of this refresh (never refunded to the budget). A read
 * that starts costs its unit whatever its outcome.
 */
static ngx_int_t
ngx_autocert_cache_pq_load(ngx_autocert_pq_variant_t *pv, ngx_uint_t v,
    ngx_str_t *store, ngx_autocert_serve_ctx_t *sctx, time_t now,
    ngx_uint_t *paid, const char **reason, ngx_log_t *log)
{
    int                  fd;
    u_char               path[NGX_MAX_PATH];
    u_char               head[NGX_AUTOCERT_PQ_PREFIX_LEN];
    size_t               have = 0;
    ngx_int_t            rc;
    ngx_uint_t              final;
    u_char                 *buf;
    ngx_pool_t             *tmp;
    ngx_autocert_stat_t     st;
    ngx_autocert_loadcap_t  cap;

    rc = ngx_autocert_cache_pq_path(path, &sctx->path, store, v, log);
    if (rc == NGX_DECLINED) {
        return NGX_OK;
    }

    if (rc == NGX_AGAIN) {
        *reason = "path too long";
        return NGX_AGAIN;
    }

    rc = ngx_autocert_cache_pq_open(pv, v, path, store, &fd, &st, reason,
                                    log);
    if (rc != NGX_OK) {
        return rc == NGX_DONE ? NGX_OK : rc;
    }

    if (ngx_autocert_cache_pq_seen(pv, &st)) {
        /* Shorter than any valid header, so never key bytes. */
        have = ngx_min((size_t) st.st_size, sizeof(head));

        if (ngx_autocert_read(fd, head, have) != (ssize_t) have) {
            ngx_autocert_close(fd);
            *reason = "read failed";
            return NGX_AGAIN;
        }

        if (ngx_autocert_cache_pq_same(pv, head, have)) {
            ngx_autocert_close(fd);
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                           "autocert: PQ %V snapshot for \"%V\" unchanged",
                           &ngx_autocert_pq_variants[v], store);
            return NGX_OK;
        }
    }

    /* The file differs from the verdict on record, so forget that verdict
     * until a read records a new one. Otherwise a later file reusing its
     * inode, size and mtime second, after this read is refused, denied or
     * fails, would pass as unchanged and never be read. Only such a file is
     * read where it was skipped before; the held generation stays. */
    ngx_autocert_cache_pq_forget(pv);

    /* The per-worker byte cap, before any charge or read. Adoption replaces
     * only this variant's own generation, so only the net change counts. A
     * refusal is transient and keeps the last good generation; no other
     * name's generations are evicted to make room. */
    if (ngx_autocert_cache_pq_bytes - pv->slot.size + st.st_size
        > NGX_AUTOCERT_PQ_CACHE_BYTES_MAX)
    {
        ngx_autocert_close(fd);
        *reason = "PQ cache byte budget full";
        return NGX_AGAIN;
    }

    /* A read the admission did not pay costs one unit from the general pool.
     * A first attempt never reaches the retry reserve, and one unit always
     * fits the general pool, so it never takes the wedge guard either. A
     * denied read leaves the read owed: ngx_autocert_cache_admit() pays it in
     * a later window. The copy is committed once the read can start. */
    cap = ngx_autocert_cache_loadcap;

    if (!*paid
        && !ngx_autocert_loadcap_admit_retry_n(&cap, now, sctx->load_limit,
                                               1, 0))
    {
        ngx_autocert_close(fd);
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, log, 0,
                       "autocert: handshake load budget exhausted, PQ %V "
                       "snapshot for \"%V\" deferred",
                       &ngx_autocert_pq_variants[v], store);
        return NGX_BUSY;
    }

    /* The stat policy bounds st_size to (0, NGX_AUTOCERT_PQ_SNAPSHOT_MAX]. */
    tmp = ngx_create_pool(4096, log);
    buf = tmp != NULL ? ngx_pnalloc(tmp, (size_t) st.st_size) : NULL;
    if (buf == NULL) {
        if (tmp != NULL) {
            ngx_destroy_pool(tmp);
        }
        ngx_autocert_close(fd);
        *reason = "out of memory";
        return NGX_AGAIN;
    }

    if (*paid) {
        *paid = 0;

    } else {
        ngx_autocert_cache_loadcap = cap;
    }

    ngx_memcpy(buf, head, have);

    /* Read the pinned fd: the recorded identity and the bytes describe one
     * file even while a publisher renames a new one into place. */
    *reason = ngx_autocert_cache_pq_read(pv, v, fd, &st, store, sctx, now,
                                         &final, buf, have, log);
    ngx_destroy_pool(tmp);
    ngx_autocert_close(fd);

    if (*reason != NULL && !final) {
        return NGX_AGAIN;
    }

    pv->seen_mtime = st.st_mtime;
    pv->seen_size = st.st_size;
    pv->seen_uniq = st.st_ino;
#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
    pv->seen_mtime_ns = st.st_mtim.tv_nsec;
    pv->seen_ctime = st.st_ctim;
#endif

    return *reason == NULL ? NGX_OK : NGX_DECLINED;
}


/*
 * Does `c` hold a certificate a handshake can install now, in a
 * config-enabled slot? A failed, absent or expired classical load leaves
 * none, and the handshake then serves the bootstrap certificate.
 */
static ngx_uint_t
ngx_autocert_cache_serving(ngx_autocert_cert_t *c,
    ngx_autocert_serve_ctx_t *sctx, time_t now)
{
    ngx_uint_t  s, serving;

    serving = 0;

    for (s = 0; s < NGX_AUTOCERT_NSLOTS && !serving; s++) {
        serving = (sctx->slot_mask & ((ngx_uint_t) 1 << s))
                  && ngx_autocert_slot_usable(&c->slots[s], now);
    }

    return serving;
}


/*
 * Charge one refresh of `c` to the handshake load cap. PQ work is owed under
 * a policy that is not off while the cold load is unpaid or a read of a new
 * or changed snapshot variant was denied (pq_owed). Owed work costs one extra
 * unit, from the general pool only, so it never spends the retry reserve; it
 * pays the first read of the window, taken first by the variant whose read
 * was denied longest ago (ngx_autocert_cache_pq_refresh()), and every further
 * read charges its own unit (ngx_autocert_cache_pq_load()):
 *
 *   - Off the threshold below, the extra unit rides the classical batch as one
 *     first-attempt request, admitted from the general pool or in an idle
 *     window whose batch would close the window anyway (batch > general, or no
 *     reserve). When it does not fit, the classical refresh is admitted alone
 *     at its usual cost and retry standing, and the PQ work stays owed.
 *
 *   - At the threshold (a reserve, and a batch that fills the general pool
 *     exactly) the combined request would take the loadcap wedge guard's
 *     both-pools charge, so it is never tried. Instead a name that is not
 *     deferred, already serves a usable classical certificate and did not
 *     have a PQ-only second as its last refresh first asks for a PQ-only
 *     window: one general unit, no retry standing. If admitted, this second
 *     pays the PQ reads alone and the classical refresh runs in the next
 *     second (*pq is NGX_AUTOCERT_PQ_ONLY). Several changed variants can
 *     leave reads owed after a PQ-only second, so the alternation is strict:
 *     a PQ-only second is always followed by a classical refresh of that
 *     name before another PQ-only one, and a snapshot change postpones the
 *     classical refresh by one second at a time. A deferred name always gets
 *     its classical retry first, and so does a name whose classical load has
 *     not yet produced a usable certificate (it would otherwise keep serving
 *     the bootstrap certificate for another second). A denied PQ-only request
 *     falls through to the ordinary classical admission.
 *
 * *pq is NGX_AUTOCERT_PQ_PAID or NGX_AUTOCERT_PQ_ONLY when the PQ work was
 * paid for; a policy-off server never sets it, so it performs no PQ path
 * build, open or stat.
 */
static ngx_uint_t
ngx_autocert_cache_admit(ngx_autocert_cert_t *c,
    ngx_autocert_serve_vhost_t *vhost, ngx_autocert_serve_ctx_t *sctx,
    time_t now, ngx_uint_t *pq)
{
    ngx_uint_t  reserve, owed;

    reserve = ngx_autocert_loadcap_reserve(sctx->load_limit);
    owed = vhost->pq_load && (!c->pq_checked || c->pq_owed);
    *pq = NGX_AUTOCERT_PQ_UNPAID;

    if (owed
        && reserve != 0
        && sctx->slot_count == sctx->load_limit - reserve)
    {
        if (!c->deferred
            && !c->pq_only
            && ngx_autocert_cache_serving(c, sctx, now)
            && ngx_autocert_loadcap_admit_retry_n(&ngx_autocert_cache_loadcap,
                   now, sctx->load_limit, 1, 0))
        {
            *pq = NGX_AUTOCERT_PQ_ONLY;
            return 1;
        }

    } else if (owed
               && ngx_autocert_loadcap_admit_retry_n(
                      &ngx_autocert_cache_loadcap, now, sctx->load_limit,
                      sctx->slot_count + 1, 0))
    {
        *pq = NGX_AUTOCERT_PQ_PAID;
        return 1;
    }

    return ngx_autocert_loadcap_admit_retry_n(&ngx_autocert_cache_loadcap,
               now, sctx->load_limit, sctx->slot_count,
               c->deferred && c->denied != now);
}


/*
 * Purge every held PQ generation past its not_after, in memory: no path
 * build, open or stat, so it also runs on a refresh under a policy-off server.
 * Valid generations stay held and charged. A comparison whose own allocation
 * failed decides nothing: that generation stays, compared again next refresh.
 */
static void
ngx_autocert_cache_pq_purge(ngx_autocert_cert_t *c, ngx_str_t *store,
    time_t now, ngx_log_t *log)
{
    int                         cmp;
    ngx_uint_t                  v;
    ngx_autocert_pq_variant_t  *pv;

    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        pv = &c->pq[v];

        if (pv->slot.cert == NULL) {
            continue;
        }

        ERR_clear_error();
        errno = 0;
        cmp = X509_cmp_time(X509_get0_notAfter(pv->slot.cert), &now);

        /* 0 is a time parse error, not "now": the purge fails closed too,
         * unless the comparison ran out of memory. */
        if (cmp < 0
            || (cmp == 0 && !ngx_autocert_openssl_transient(errno)))
        {
            ngx_autocert_cache_pq_drop(pv);
            ngx_log_error(NGX_LOG_NOTICE, log, 0,
                          "autocert: purged expired PQ %V snapshot for "
                          "\"%V\"", &ngx_autocert_pq_variants[v], store);
        }
    }
}


/*
 * An entry is otherwise purged only when its own name refreshes, so expired
 * generations of idle names would keep their bytes under the cap. At most
 * once a second, visit the next NGX_AUTOCERT_PQ_SWEEP_MAX entries that hold
 * PQ generations, in turn, and purge them in memory. It runs in an admitted
 * refresh: without handshakes nothing needs the room.
 */
static void
ngx_autocert_cache_pq_sweep(time_t now)
{
    ngx_uint_t            n, v;
    ngx_queue_t          *q, *last;
    ngx_autocert_cert_t  *c;
    static time_t         swept;

    if (now == swept || ngx_queue_empty(&ngx_autocert_cache_pq_queue)) {
        return;
    }

    swept = now;
    last = ngx_queue_last(&ngx_autocert_cache_pq_queue);

    for (n = 0; n < NGX_AUTOCERT_PQ_SWEEP_MAX; n++) {
        q = ngx_queue_head(&ngx_autocert_cache_pq_queue);
        c = ngx_queue_data(q, ngx_autocert_cert_t, pq_queue);

        ngx_autocert_cache_pq_purge(c, &c->sn.str, now, ngx_cycle->log);

        ngx_queue_remove(q);
        c->pq_queued = 0;

        for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
            if (c->pq[v].slot.cert != NULL) {
                ngx_queue_insert_tail(&ngx_autocert_cache_pq_queue, q);
                c->pq_queued = 1;
                break;
            }
        }

        if (q == last) {
            break;
        }
    }
}


/*
 * PQC-10b/10c: refresh the private PQ variants inside an admitted refresh
 * window, so at most once per second per name. `paid` is set when
 * ngx_autocert_cache_admit() charged the cold load or an owed read; it covers
 * the first variant that actually needs a read, and every other read charges
 * one unit of its own. A read the budget denies is owed to a later window.
 * The scan follows pq_order. Afterwards the variants the budget denied move
 * to its front, in the order they were scanned, and the others follow in
 * index order. Earlier denials were already in front, so the paid unit goes
 * to the variant denied longest ago; a read or a backoff ends its denial. A
 * denied read therefore waits for at most NGX_AUTOCERT_PQ_NVARIANTS - 1 reads
 * of other variants, and a variant that changes before every refresh cannot
 * keep the paid unit from another owed one. An unchanged or absent variant
 * ahead of it still costs only an open (and fstat).
 * Generations past not_after are purged without I/O. A final reject is not
 * re-read until that file changes. A transient failure (including an
 * allocation failure or a leaf before its notBefore) keeps that variant's
 * last good generation and is retried after 1, 2, 4 ... 64 seconds, so a
 * persistently unreadable file is never re-read on every refresh. A snapshot
 * replaced between open and fstat is no failure: the next window opens the
 * new one. Every variant keeps its own verdict, generation and backoff.
 */
static void
ngx_autocert_cache_pq_refresh(ngx_autocert_cert_t *c, ngx_str_t *store,
    ngx_autocert_serve_ctx_t *sctx, time_t now, ngx_uint_t paid,
    ngx_log_t *log)
{
    ngx_int_t                   rc;
    ngx_uint_t                  i, v, denied = 0, owed = 0;
    const char                 *reason;
    u_char                      order[NGX_AUTOCERT_PQ_NVARIANTS];
    ngx_autocert_pq_variant_t  *pv;

    c->pq_checked = 1;
    ngx_autocert_cache_pq_purge(c, store, now, log);

    for (i = 0; i < NGX_AUTOCERT_PQ_NVARIANTS; i++) {
        v = c->pq_order[i];
        pv = &c->pq[v];

        if (now < pv->retry) {
            continue;
        }

        reason = NULL;
        rc = ngx_autocert_cache_pq_load(pv, v, store, sctx, now, &paid,
                                        &reason, log);

        if (rc == NGX_BUSY) {
            order[owed++] = (u_char) v;
            denied |= (ngx_uint_t) 1 << v;

        } else if (rc == NGX_AGAIN) {
            pv->retry = now + ((time_t) 1 << pv->backoff);
            if (pv->backoff < NGX_AUTOCERT_PQ_BACKOFF_MAX) {
                pv->backoff++;
            }

        } else {
            pv->retry = 0;
            pv->backoff = 0;
        }

        if (reason != NULL) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "autocert: ignoring PQ %V snapshot for \"%V\": %s",
                          &ngx_autocert_pq_variants[v], store, reason);
            ERR_clear_error();
        }

        if (pv->slot.cert != NULL && !c->pq_queued) {
            ngx_queue_insert_tail(&ngx_autocert_cache_pq_queue, &c->pq_queue);
            c->pq_queued = 1;
        }
    }

    /* A BUSY variant keeps retry <= now, so the next admitted refresh tries
     * it again: owed always names a read some later window can perform. */
    c->pq_owed = owed != 0;

    /* pq_order holds every variant exactly once, so the denied ones above and
     * the rest here fill order exactly: the owed bound only states that. */
    for (v = 0;
         v < NGX_AUTOCERT_PQ_NVARIANTS && owed < NGX_AUTOCERT_PQ_NVARIANTS;
         v++)
    {
        if (!(denied & ((ngx_uint_t) 1 << v))) {
            order[owed++] = (u_char) v;
        }
    }
    ngx_memcpy(c->pq_order, order, sizeof(order));
}


/* Whether the order that issued the PQ leaf `cert` verified an MTC proof in
 * it: without a verifier it takes such a leaf unverified. */
static ngx_uint_t
ngx_autocert_leaf_proven(X509 *cert)
{
    ngx_autocert_tls_caps_t  caps;

    if (!ngx_autocert_order_leaf_is_mtc(cert)) {
        return 0;
    }

    ngx_autocert_tls_probe(NULL, NULL, &caps);

    return ngx_autocert_tls_mtc_policy(caps.available_apis)
           == NGX_AUTOCERT_TLS_MTC_VERIFY;
}


/*
 * An issued pair is about to replace the stored one of `id`. After a restart
 * only the store is left, so ask first whether the servers can present it.
 * NGX_DECLINED: the TLS library refuses the new pair and takes the stored one,
 * which has to stay; NGX_ERROR: no answer. NGX_DONE: refused, but no stored one
 * works either, so store it: its handshake then shows the reason. All three are
 * logged.
 * Uses the servers' SSL contexts: event loop thread of a worker only.
 */
ngx_int_t
ngx_autocert_serve_replaceable(void *serve, ngx_str_t *id, ngx_uint_t key_type,
    ngx_uint_t pqc, const ngx_str_t *chain_pem, EVP_PKEY *key, ngx_log_t *log)
{
    BIO                       *bio;
    ngx_int_t                  rc = NGX_ERROR;
    ngx_str_t                  seg;
    ngx_uint_t                 slot, paid = 1;
    const char                *reason = NULL, *failed = "out of memory";
    const char                *kind = pqc ? "PQ standalone " : "";
    ngx_log_t                  quiet = *log;
    ngx_autocert_cert_t        held;
    ngx_autocert_slot_t        new, *old;
    ngx_autocert_serve_ctx_t  *sctx = serve;
    u_char                     buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];

    if (sctx == NULL || (pqc && !ngx_autocert_pq_judged())) {
        return NGX_OK;
    }

    ngx_memzero(&held, sizeof(ngx_autocert_cert_t));
    ngx_autocert_cert_unloaded(&held);
    slot = ngx_http_autocert_keytype_is_rsa(key_type) ? NGX_AUTOCERT_SLOT_RSA
                                                      : NGX_AUTOCERT_SLOT_EC;
    old = pqc ? &held.pq[0].slot : &held.slots[slot];

    ngx_memzero(&new, sizeof(ngx_autocert_slot_t));
    ERR_clear_error();

    bio = BIO_new_mem_buf(chain_pem->data, (int) chain_pem->len);
    if (bio == NULL) {
        goto done;
    }

    new.cert = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                                 NULL);
    new.chain = sk_X509_new_null();

    /* The order validated the chain already: only memory can fail here. */
    if (new.cert == NULL || new.chain == NULL
        || ngx_http_autocert_read_intermediates(bio, new.chain) != NGX_OK)
    {
        goto done;
    }

    new.key = key;                        /* borrowed */
    new.proof = pqc && ngx_autocert_leaf_proven(new.cert);

    rc = ngx_autocert_slot_refused(sctx, id, NULL, &new, &reason);
    if (rc != NGX_DECLINED) {
        goto done;
    }

    /* Load the stored pair as a restarted worker does, but without its notice
     * and its load budget. */
    quiet.log_level = ngx_min(quiet.log_level, NGX_LOG_WARN);
    rc = NGX_OK;

    seg.data = buf;
    seg.len = ngx_autocert_fs_segment(buf, sizeof(buf), id);

    if (seg.len != 0 && pqc) {
        failed = NULL;
        rc = ngx_autocert_cache_pq_load(&held.pq[0], 0, &seg, sctx, ngx_time(),
                                        &paid, &failed, &quiet);
        if (rc == NGX_OK && old->cert == NULL) {
            /* Absent, or replaced while it was opened: look once more. */
            rc = ngx_autocert_cache_pq_load(&held.pq[0], 0, &seg, sctx,
                                            ngx_time(), &paid, &failed,
                                            &quiet);
        }
        if (rc == NGX_AGAIN) {
            rc = NGX_ERROR;
            goto done;
        }
        rc = NGX_OK;
        failed = "out of memory";

    } else if (seg.len != 0) {
        (void) ngx_http_autocert_cache_reload(&held, slot, &seg, id, sctx,
                                              &quiet);
        if (old->cert == NULL && held.no_answer) {
            rc = NGX_ERROR;
            failed = "the stored one could not be read";
            goto done;
        }
    }

    if (ngx_autocert_slot_usable(old, ngx_time())) {
        rc = ngx_autocert_slot_refused(sctx, id, old, &new, &reason);
    }

    if (rc == NGX_OK) {
        rc = NGX_DONE;
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "autocert: the TLS library refuses the new %scertificate "
                      "for \"%V\" (%s); storing it, as no stored one works",
                      kind, id, reason);

    } else if (rc == NGX_DECLINED) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: the TLS library refuses the new %scertificate "
                      "for \"%V\" (%s); not storing it, the stored one works",
                      kind, id, reason);
    }

done:

    if (rc == NGX_ERROR) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "autocert: cannot check whether the new %scertificate "
                      "for \"%V\" can replace the stored one (%s); not storing "
                      "it", kind, id, failed);
    }

    new.key = NULL;
    ngx_autocert_slot_release(&new);
    ngx_autocert_slot_release(&held.slots[slot]);
    ngx_autocert_cache_pq_drop(&held.pq[0]);
    BIO_free(bio);
    ERR_clear_error();

    return rc;
}


/*
 * ALPN selection callback (M10b). Installed on autocert-enabled SSL_CTXs in
 * place of nginx's. Use the same ClientHello decision as the cert callback.
 * Otherwise delegate to a vendored copy of nginx's normal h2/http negotiation.
 */
static int
ngx_http_autocert_alpn_select(ngx_ssl_conn_t *ssl_conn,
    const unsigned char **out, unsigned char *outlen, const unsigned char *in,
    unsigned int inlen, void *arg)
{
    ngx_connection_t  *c;

    (void) arg;

    if (SSL_get_ex_data(ssl_conn, ngx_autocert_alpn_conn_index) != NULL) {
        *out = (const unsigned char *) NGX_AUTOCERT_ACME_TLS_ALPN;
        *outlen = NGX_AUTOCERT_ACME_TLS_ALPN_LEN;

        c = ngx_ssl_get_connection(ssl_conn);
        if (c != NULL) {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "autocert: tls-alpn-01 validation handshake");
        }

        return SSL_TLSEXT_ERR_OK;
    }

    return ngx_http_autocert_alpn_default(ssl_conn, out, outlen, in, inlen);
}


/*
 * Normal-path ALPN negotiation, VENDORED from nginx's ngx_http_ssl_alpn_select
 * (src/http/modules/ngx_http_ssl_module.c). We own the only ALPN callback slot
 * on an autocert ctx, so non-acme clients must still get nginx's exact h2 / h3
 * / http advertise-and-select behaviour. KEEP IN SYNC with nginx/angie.
 */
static int
ngx_http_autocert_alpn_default(ngx_ssl_conn_t *ssl_conn,
    const unsigned char **out, unsigned char *outlen, const unsigned char *in,
    unsigned int inlen)
{
    unsigned int             srvlen;
    unsigned char           *srv;
#if (NGX_HTTP_V2 || NGX_HTTP_V3)
    ngx_http_connection_t   *hc;
#endif
#if (NGX_HTTP_V2)
    ngx_http_v2_srv_conf_t  *h2scf;
#endif
#if (NGX_HTTP_V3)
    ngx_http_v3_srv_conf_t  *h3scf;
#endif
#if (NGX_HTTP_V2 || NGX_HTTP_V3)
    ngx_connection_t        *c;

    c = ngx_ssl_get_connection(ssl_conn);
    hc = c->data;
#endif

#if (NGX_HTTP_V3)
    if (hc->addr_conf->quic) {

        h3scf = ngx_http_get_module_srv_conf(hc->conf_ctx, ngx_http_v3_module);

        if (h3scf->enable && h3scf->enable_hq) {
            srv = (unsigned char *) NGX_HTTP_V3_ALPN_PROTO
                                    NGX_HTTP_V3_HQ_ALPN_PROTO;
            srvlen = sizeof(NGX_HTTP_V3_ALPN_PROTO NGX_HTTP_V3_HQ_ALPN_PROTO)
                     - 1;

        } else if (h3scf->enable_hq) {
            srv = (unsigned char *) NGX_HTTP_V3_HQ_ALPN_PROTO;
            srvlen = sizeof(NGX_HTTP_V3_HQ_ALPN_PROTO) - 1;

        } else if (h3scf->enable) {
            srv = (unsigned char *) NGX_HTTP_V3_ALPN_PROTO;
            srvlen = sizeof(NGX_HTTP_V3_ALPN_PROTO) - 1;

        } else {
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }

    } else
#endif
    {
#if (NGX_HTTP_V2)
        h2scf = ngx_http_get_module_srv_conf(hc->conf_ctx, ngx_http_v2_module);

        if (h2scf->enable || hc->addr_conf->http2) {
            srv = (unsigned char *) NGX_HTTP_V2_ALPN_PROTO
                                    NGX_AUTOCERT_HTTP_ALPN_PROTOS;
            srvlen = sizeof(NGX_HTTP_V2_ALPN_PROTO
                            NGX_AUTOCERT_HTTP_ALPN_PROTOS) - 1;

        } else
#endif
        {
            srv = (unsigned char *) NGX_AUTOCERT_HTTP_ALPN_PROTOS;
            srvlen = sizeof(NGX_AUTOCERT_HTTP_ALPN_PROTOS) - 1;
        }
    }

    if (SSL_select_next_proto((unsigned char **) out, outlen, srv, srvlen,
                              in, inlen)
        != OPENSSL_NPN_NEGOTIATED)
    {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

    return SSL_TLSEXT_ERR_OK;
}

/*
 * Serve the tls-alpn-01 challenge certificate for `host` on this connection.
 * Look the {cert,key} PEM up in the shared store (filled by the helper), parse
 * them, and bind them to the SSL. Returns 1 to proceed (challenge cert served),
 * 0 to fail the handshake — under acme-tls/1 there is no honest fallback, so
 * any miss or parse/install error fails closed.
 */
static int
ngx_http_autocert_serve_alpn_cert(ngx_connection_t *c, SSL *ssl_conn,
    ngx_autocert_serve_ctx_t *sctx, ngx_str_t *host, ngx_uint_t strict_vhost)
{
    static ngx_autocert_log_stamp_t  bad_cert_logged, bad_key_logged,
                                     bad_install_logged;
    ngx_uint_t                       level, strict;
    ngx_str_t   cert_pem, key_pem;
    ngx_int_t   rc;
    BIO        *bio = NULL;
    X509       *cert = NULL;
    EVP_PKEY   *key = NULL;
    int         ret = 0;

    ngx_str_null(&key_pem);

    rc = ngx_autocert_alpn_get(sctx->alpn_zone, host, c->pool,
                               &cert_pem, &key_pem, &strict);
    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "autocert: no tls-alpn-01 challenge cert for \"%V\"",
                      host);
        return 0;
    }

    if (strict && !strict_vhost) {
        goto done;
    }

    bio = BIO_new_mem_buf(cert_pem.data, (int) cert_pem.len);
    if (bio == NULL) {
        goto done;
    }

    cert = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                             NULL);
    if (cert == NULL) {
        level = ngx_autocert_log_level(&bad_cert_logged, 0, NGX_LOG_ERR);
        ngx_log_error(level, c->log, 0,
                      "autocert: malformed tls-alpn-01 cert for \"%V\"", host);
        goto done;
    }

    BIO_free(bio);
    bio = BIO_new_mem_buf(key_pem.data, (int) key_pem.len);
    if (bio == NULL) {
        goto done;
    }

    key = PEM_read_bio_PrivateKey(bio, NULL,
                                   ngx_http_autocert_no_passphrase_cb, NULL);
    if (key == NULL) {
        level = ngx_autocert_log_level(&bad_key_logged, 0, NGX_LOG_ERR);
        ngx_log_error(level, c->log, 0,
                      "autocert: bad tls-alpn-01 key for \"%V\"", host);
        goto done;
    }

    /*
     * Bind the challenge cert/key (self-signed: no chain). A partial bind would
     * present a mismatched pair, so any failure fails the handshake.
     *
     * SSL_certs_clear() drops every cert already installed on this SSL (the
     * inherited per-vhost leaves — one EC and, since dual-cert, one RSA slot).
     * Without it SSL_use_certificate only replaces the slot matching the
     * challenge key's type, leaving the other-type vhost leaf negotiable: a
     * client/CA offering that sigalg would get the real leaf (no
     * acmeIdentifier) instead of the challenge cert and tls-alpn-01 would fail.
     * set1_chain(NULL) then strips any inherited chain so a stale intermediate
     * never ships.
     */
    SSL_certs_clear(ssl_conn);

    if (SSL_use_certificate(ssl_conn, cert) != 1
        || SSL_use_PrivateKey(ssl_conn, key) != 1
        || SSL_set1_chain(ssl_conn, NULL) != 1)
    {
        level = ngx_autocert_log_level(&bad_install_logged, 0, NGX_LOG_ERR);
        ngx_log_error(level, c->log, 0,
                      "autocert: installing tls-alpn-01 cert for \"%V\" failed",
                      host);
        goto done;
    }

    ngx_log_error(NGX_LOG_INFO, c->log, 0,
                  "autocert: served tls-alpn-01 challenge cert for \"%V\"",
                  host);
    ret = 1;

done:

    if (bio != NULL) {
        BIO_free(bio);
    }
    if (cert != NULL) {
        X509_free(cert);          /* SSL_use_certificate up-refs on success */
    }
    if (key != NULL) {
        EVP_PKEY_free(key);
    }

    /*
     * key_pem is the challenge key copied out of the slab into c->pool by
     * ngx_autocert_alpn_get(). Its last read is the PEM_read_bio_PrivateKey
     * above (the EVP_PKEY owns its own copy), and c->pool is not destroyed
     * until the connection closes — so wipe it here, on every exit path from
     * this handshake callback. cert_pem is public and left alone.
     */
    ngx_http_autocert_cleanse(&key_pem);

    return ret;
}
