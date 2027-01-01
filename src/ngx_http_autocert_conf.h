/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_http_autocert_conf — the autocert HTTP module's config struct
 * definitions, shared between the HTTP module itself and the small accessor TU
 * (ngx_autocert_conf.c) that the CORE helper module links in.
 *
 * Why a shared header instead of a cross-.so symbol: the addon ships two
 * separate .so files (CORE process module, HTTP module) and nginx does not
 * guarantee their load order, so the CORE module must not depend on a symbol
 * defined in the HTTP module's .so (an unresolved direct call would make the
 * CORE .so fail to dlopen when it is loaded first, or the HTTP module absent).
 * The accessor is therefore compiled INTO the CORE module and reads the HTTP
 * main conf out of the shared cycle; both TUs must agree on the struct layout,
 * which lives here.
 */

#ifndef _NGX_HTTP_AUTOCERT_CONF_H_INCLUDED_
#define _NGX_HTTP_AUTOCERT_CONF_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <nginx.h>

/* http-free identifier + store-segment helpers (ngx_autocert_str_is_ip,
 * ngx_autocert_cert_covers, ngx_autocert_fs_segment) and their constants.
 * Split out so the crypto/cert-expiry unit builds can reach them without
 * pulling <ngx_http.h>. */
#include "ngx_autocert_ident.h"
#include "ngx_autocert_tls_caps.h"

/* ngx_autocert_shared_store.h */
struct ngx_autocert_shared_conf_s;

/* Use the native early SNI dispatcher on versions with its delegate slot.
 * Earlier cores retain their original TLS settings. */
#if defined(SSL_CLIENT_HELLO_SUCCESS)                                         \
    && ((defined(angie_version) && angie_version >= 1012000)                   \
        || (!defined(angie_version) && nginx_version >= 1029002))
#define NGX_AUTOCERT_HAVE_EARLY_SNI  1
#endif

/* A separate TLS 1.3 tuple prefers the hybrid even when the peer sends
 * a classical key share. */
#define NGX_AUTOCERT_HYBRID_GROUPS  "X25519MLKEM768/DEFAULT"

/* Strict key exchange admits only the RFC 10024 hybrids. Each optional
 * entry is skipped when the backend lacks it; X25519MLKEM768 is mandatory. */
#define NGX_AUTOCERT_REQUIRE_GROUPS                                            \
    "X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024"

/* Accept "autocert_pqc require" in test builds for key exchange and, with
 * a separate opt-in, scoped PQ authentication. */
#if (NGX_AUTOCERT_TEST && NGX_AUTOCERT_TEST_PQC_REQUIRE)
#define NGX_AUTOCERT_REQUIRE_TEST  1
#if (NGX_AUTOCERT_TEST_PQC_REQUIRE_LANDMARK)
#define NGX_AUTOCERT_REQUIRE_LANDMARK_TEST  1
#endif
#if (NGX_AUTOCERT_TEST_PQC_REQUIRE_STANDALONE                                  \
     || NGX_AUTOCERT_REQUIRE_LANDMARK_TEST)
#define NGX_AUTOCERT_REQUIRE_AUTH_TEST  1
#endif
#endif


/* Inspect the merged SSL settings, including any inherited HTTP policy. */
static ngx_inline ngx_flag_t
ngx_http_autocert_pqc_operator_groups(const ngx_str_t *curve,
    const ngx_array_t *commands)
{
    ngx_keyval_t  *cmd;
    ngx_uint_t     i;

    if (curve->len != sizeof("auto") - 1
        || ngx_strncmp(curve->data, "auto", sizeof("auto") - 1) != 0)
    {
        return 1;
    }

    if (commands != NULL) {
        cmd = commands->elts;
        for (i = 0; i < commands->nelts; i++) {
            if (ngx_strcasecmp(cmd[i].key.data, (u_char *) "Groups") == 0
                || ngx_strcasecmp(cmd[i].key.data, (u_char *) "Curves") == 0)
            {
                return 1;
            }

            /* The old name sets one group. "automatic" sets nothing. */
            if (ngx_strcasecmp(cmd[i].key.data,
                               (u_char *) "ECDHParameters") == 0
                && ngx_strcasecmp(cmd[i].value.data,
                                  (u_char *) "automatic") != 0
                && ngx_strcasecmp(cmd[i].value.data,
                                  (u_char *) "+automatic") != 0)
            {
                return 1;
            }
        }
    }

    return 0;
}


typedef enum {
    NGX_HTTP_AUTOCERT_KEY_P256 = 0,
    NGX_HTTP_AUTOCERT_KEY_P384,
    NGX_HTTP_AUTOCERT_KEY_RSA2048,
    NGX_HTTP_AUTOCERT_KEY_RSA3072,
    NGX_HTTP_AUTOCERT_KEY_RSA4096
} ngx_http_autocert_key_type_e;

/* The one list of the RSA key types; every other type is EC. */
#define ngx_http_autocert_keytype_is_rsa(kt)                                  \
    ((kt) == NGX_HTTP_AUTOCERT_KEY_RSA2048                                     \
     || (kt) == NGX_HTTP_AUTOCERT_KEY_RSA3072                                  \
     || (kt) == NGX_HTTP_AUTOCERT_KEY_RSA4096)

typedef enum {
    NGX_HTTP_AUTOCERT_STORE_SECURE = 0,
    NGX_HTTP_AUTOCERT_STORE_CERTBOT
} ngx_http_autocert_store_e;

typedef enum {
    NGX_HTTP_AUTOCERT_CHALLENGE_HTTP_01 = 0,
    NGX_HTTP_AUTOCERT_CHALLENGE_TLS_ALPN_01,
    NGX_HTTP_AUTOCERT_CHALLENGE_DNS_01
} ngx_http_autocert_challenge_e;

/* A CA group records which of its vhosts enable or disable PQC. */
typedef enum {
    NGX_AUTOCERT_PQC_AUTO = 1,
    NGX_AUTOCERT_PQC_OFF = 2,
    NGX_AUTOCERT_PQC_REQUIRE = 4,
    NGX_AUTOCERT_PQC_HYBRID = 8   /* counts as AUTO in a CA group */
} ngx_autocert_pqc_mode_e;

/* Config-time disposition, not a measured handshake or issuance result. */
typedef enum {
    NGX_AUTOCERT_PQC_DISABLED = 0,
    NGX_AUTOCERT_PQC_NO_TLS_CONTEXT,
    NGX_AUTOCERT_PQC_OPERATOR_GROUPS,
    NGX_AUTOCERT_PQC_TLS13_DISABLED,
    NGX_AUTOCERT_PQC_NO_ALGORITHMS,
    NGX_AUTOCERT_PQC_NO_EARLY_SNI,
    NGX_AUTOCERT_PQC_CUSTOM_CA,
    NGX_AUTOCERT_PQC_CLASSIC_PROFILE,
    NGX_AUTOCERT_PQC_NOT_IMPLEMENTED,
    NGX_AUTOCERT_PQC_ORDER_CONFIGURED,
    NGX_AUTOCERT_PQC_HYBRID_GROUPS,
    NGX_AUTOCERT_PQC_OPENSSL_CONF_GROUPS,
    NGX_AUTOCERT_PQC_REQUIRE_GROUPS,
    NGX_AUTOCERT_PQC_NO_THREADS
} ngx_autocert_pqc_status_e;

/* ca_conf.staging of a CA selected by the name "magnolia", else 0. */
#define NGX_AUTOCERT_STAGING_MAGNOLIA     1

/*
 * multi-CA M1 (#15 residual): the CA-identifying knobs grouped into one struct
 * so they live per-server (autocert_ca / _ca_certificate / _eab_kid /
 * _eab_hmac_key). M4 gives srv_conf its own ca_conf and merges global→server;
 * M2 groups names by effective CA into main_conf.ca_list; M5's driver iterates
 * ca_list and drives one ACME engine per CA from each entry's ca_conf.
 */
typedef struct {
    ngx_str_t    ca;                /* ACME directory URL */
    ngx_uint_t   staging;           /* 0 or NGX_AUTOCERT_STAGING_MAGNOLIA */
    ngx_str_t    ca_certificate;    /* PEM trust bundle to verify the CA, "" */
    ngx_str_t    issuance_certificate;
                                    /* PEM trust anchor for the ISSUED chain,
                                     * "" = no chain verification. Distinct
                                     * from ca_certificate, which anchors the
                                     * CA's TLS endpoint: a CA may serve its
                                     * API under one root and sign end-entity
                                     * certificates under another. */
    ngx_str_t    eab_kid;           /* EAB key id (RFC 8555 §7.3.4), "" */
    ngx_str_t    eab_hmac_key;      /* base64url EAB HMAC key, "" */
    ngx_str_t    account_key;       /* operator's account key file, "" */
} ngx_autocert_ca_conf_t;

/*
 * One entry per CA group, keyed by directory URL and whether the Magnolia
 * preset selected it. account_dir is the leading 64 bits of SHA-256 of the
 * URL (16 lowercase hex digits), prefixed with "magnolia-" for the preset.
 */
#define NGX_AUTOCERT_CA_HASH_HEX  16
#define NGX_AUTOCERT_CA_MAGNOLIA_PREFIX  "magnolia-"
typedef struct {
    ngx_autocert_ca_conf_t  ca_conf;          /* resolved CA config */
    ngx_array_t            *names;             /* ngx_str_t under this CA */
    u_char                  account_dir[NGX_AUTOCERT_CA_HASH_HEX
                                + sizeof(NGX_AUTOCERT_CA_MAGNOLIA_PREFIX)];
    ngx_str_t               account_key_path;  /* M3 fills; "" in M2 */
    /* Validated bytes of ca_conf.account_key, or "" without the directive.
     * In master-worker mode the master retains them for future workers. POSIX
     * non-signing workers wipe their copies at startup; on Windows every
     * worker retains its copy. */
    ngx_str_t               account_pem;
    /*
     * Per-CA account contact. Each CA has its own ACME account, so each gets
     * its own newAccount contact: the FIRST enabled vhost in this CA group with
     * a non-empty `autocert_contact` supplies it; a second vhost in the same
     * group with a DIFFERENT non-empty email is rejected at postconfig (one CA
     * = one account = one contact). "" if no vhost in the group set an email.
     */
    ngx_str_t               email;
    ngx_uint_t              pqc_modes; /* bitwise union of AUTO, OFF and
                                        * REQUIRE */
    ngx_autocert_pqc_status_e pqc_acme;
    /* Every server uses "require" and its orders can prove a post-quantum
     * validation (ngx_autocert_pqpolicy.h). Always 0 in a build that does
     * not enforce PQ authentication. */
    ngx_flag_t              pqc_strict;
    /* Per name, the explicit PQC modes plus ordinary managed TLS use:
     * an exact route for literal SNI or possible use of a wildcard SAN.
     * NULL in builds without strict authentication. */
    ngx_array_t            *pqc_name_modes;
    ngx_str_t               pqc_profile; /* qualified ML-DSA order profile */
    const ngx_autocert_mldsa_t  *pqc_alg; /* leaf algorithm of that profile */
    ngx_flag_t              pqc_account_rollover;
    ngx_str_t               pqc_mtc_ca;  /* MTC CA anchor file, "" = none */
    ngx_str_t               pqc_mtc_landmarks;
    ngx_str_t               pqc_mtc_subtrees;
} ngx_autocert_ca_entry_t;


/* Whether names[i] belongs to a require server and has no ordinary use. */
static ngx_inline ngx_uint_t
ngx_autocert_ca_only_require(const ngx_autocert_ca_entry_t *entry, ngx_uint_t i)
{
    const ngx_uint_t  *modes;

    if (entry->pqc_name_modes == NULL || i >= entry->pqc_name_modes->nelts) {
        return 0;
    }

    modes = entry->pqc_name_modes->elts;
    return modes[i] == NGX_AUTOCERT_PQC_REQUIRE;
}


/* Whether every server of this group uses "autocert_pqc require". A name that
 * is not in the configuration then has no use for a classical certificate.
 * Always 0 in a build that does not enforce PQ authentication. */
static ngx_inline ngx_uint_t
ngx_autocert_ca_all_require(const ngx_autocert_ca_entry_t *entry)
{
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    return entry->pqc_modes == NGX_AUTOCERT_PQC_REQUIRE;
#else
    (void) entry;
    return 0;
#endif
}


/* Per-server config: the on/off switch + optional contact (M0). */
typedef struct {
    ngx_flag_t   enable;    /* autocert on|off; NGX_CONF_UNSET until set */
    /* "autocert on" appeared in this very block. Never merged, so on a
     * server{} it tells a local enable from one inherited from http{}. */
    unsigned     enable_local:1;
    unsigned     tls_managed:1; /* enabled on an SSL or QUIC listener */
    unsigned     tls_policy_reported:1; /* deduplicate shared defaults */
    ngx_str_t    ssl_password_file; /* deferred native password-file argument */
    ngx_str_t    email;    /* optional ACME account contact, "" if absent */
    ngx_uint_t   pqc_mode;  /* ngx_autocert_pqc_mode_e */
    ngx_autocert_pqc_status_e pqc_tls;
    ngx_autocert_pqc_status_e pqc_acme;

    /* M4: per-server CA knobs. The CA directives are MAIN+SRV scope and write
     * here via SRV_CONF_OFFSET; merge_srv_conf folds the http{} default into
     * each server, postconfig resolves + validates each effective ca_conf and
     * groups names by CA URL and Magnolia preset selection into
     * main_conf.ca_list. */
    ngx_autocert_ca_conf_t  ca_conf;
    ngx_flag_t   old_staging;   /* deprecated autocert_staging on|off */

    /* D5 (#16): explicit wildcard SANs (autocert_wildcard *.example.com ...).
     * MAIN+SRV scope, stored here via SRV_CONF_OFFSET; merge_srv_conf folds the
     * http{} default into each server (http-level = inherited by all vhosts,
     * server-level = appended). Each is a sole-leading-label wildcard. At
     * postconfig they join the names/ca_list pipeline like any issuable name,
     * and a concrete server_name they cover is suppressed (served from the
     * wildcard cert, not issued separately). NGX_CONF_UNSET_PTR until set. Only
     * valid under autocert_challenge dns-01 (enforced at postconfig). */
    ngx_array_t            *wildcards;        /* ngx_str_t "*.rest" */
} ngx_http_autocert_srv_conf_t;


/*
 * Main (http{}-global) config: the autocert_* tuning knobs plus the shared
 * zone handle and the collected name set. Populated once, in the http{}
 * occurrence of create_main_conf, read by every server.
 */
typedef struct {
    ngx_str_t    email; /* account contact (1st enabled vhost), "" */
    time_t       renew_before;      /* seconds before notAfter to renew */
    ngx_uint_t   key_type;          /* ngx_http_autocert_key_type_e */
    ngx_array_t *key_types;         /* ngx_uint_t list (dual-cert, Phase B);
                                       key_type above == key_types[0] for the
                                       not-yet-array-aware consumers. */
    ngx_uint_t   key_type_default;  /* autocert_key_type is not set */
    ngx_uint_t   store;             /* ngx_http_autocert_store_e */
    ngx_str_t    path;              /* cert store directory */
    ngx_uint_t   path_default;      /* autocert_store_path is not set */

    /* autocert_shared_store and its options as written; data is NULL for
     * a directive that is not set. */
    ngx_str_t    shared_url;
    ngx_str_t    shared_key_file;
    ngx_str_t    shared_password_file;
    ngx_str_t    shared_client_cert;
    ngx_str_t    shared_client_key;
    ngx_str_t    shared_ca;
    ngx_str_t    shared_prefix;
    struct ngx_autocert_shared_conf_s  *shared; /* NULL: no shared store */
    ngx_uint_t   challenge;         /* ngx_http_autocert_challenge_e */
    ngx_uint_t   http01_fallback;   /* NGX_AUTOCERT_HTTP01_* */

    /* ACME Profiles (draft-aaron-acme-profiles): the CA-defined issuance
     * profile requested in newOrder. Let's Encrypt requires the "shortlived"
     * profile for IP-address certs. "" = omit the field (CA default profile).
     * Not set (data NULL): IP names use "shortlived" if the CA lists it. */
    ngx_str_t    profile;
    ngx_str_t    pqc_directory;
    ngx_array_t *pqc_notices;   /* ngx_str_t, start-up lines already logged */
    ngx_str_t    pqc_profile;
    const ngx_autocert_mldsa_t  *pqc_alg;  /* set with pqc_profile */
    ngx_flag_t   pqc_account_rollover;
    /* autocert_pqc_mtc_ca: PEM MTC CA anchors that verify the MTC proof of
     * a PQ certificate. "" = none (fail closed on a verifying backend). */
    ngx_str_t    pqc_mtc_ca;
    ngx_str_t    pqc_mtc_landmarks;
    ngx_str_t    pqc_mtc_subtrees;

    /* M4b outbound-client knobs, read by the worker-0 ACME driver. */
    ngx_resolver_t  *resolver;      /* autocert_resolver, else resolv.conf when
                                       http{} has none either; may be NULL */
    time_t       resolver_timeout;  /* seconds */

    /* M16: dns-01 challenge. The driver publishes a TXT record by exec'ing an
     * operator hook (D3), waits dns_propagation_delay, then asks the CA to
     * validate. Hooks "" until set; delay defaults at init_main_conf. */
    ngx_keyval_t dns_hook_add;      /* exec to publish the TXT, "" if unset */
    ngx_keyval_t dns_hook_remove;   /* exec to remove the TXT, "" if unset */
                                    /* key: path; value: "end_of_options" to
                                     * pass "--" as argv[1], else "" */
    time_t       dns_propagation_delay;  /* seconds to wait after publish */
    time_t       dns_hook_timeout;  /* seconds to wait for a hook exec */

    ngx_array_t     *names;         /* ngx_str_t, collected at postconfig */

    /*
     * autolabel C: count of vhosts with `autocert on;`, regardless of whether
     * any of them contributed an issuable server_name. This — NOT names->nelts
     * — is the "autocert is in use" signal that provisions the runtime
     * registry, the challenge surfaces and the ACME account.
     *
     * A label-driven gateway matches its hosts with a regex/catch-all
     * server_name and learns every real hostname at runtime, so it legitimately
     * has zero config names. Gating on names->nelts left such a deployment with
     * no requests_zone to attach and no challenge surface to answer on, so
     * runtime issuance could never activate (it failed silently: the consumer's
     * init marked the current API layout inactive and every helper fail-safed
     * to inert).
     */
    ngx_uint_t       enabled_servers;

    /* M2: enabled names grouped by CA. ngx_autocert_ca_entry_t array; one entry
     * until M4 introduces per-vhost CAs. The flat `names` above stays the serve
     * gate; ca_list is what the driver (M5) iterates to order per CA. */
    ngx_array_t     *ca_list;       /* ngx_autocert_ca_entry_t */

    /* M5 HTTP-01 challenge token store (token -> keyauth), written by the
     * helper, read by the :80 worker handler. */
    ngx_shm_zone_t  *challenge_zone;

    /* M5 test-only seed: autocert_test_challenge <token> <keyauth>; the helper
     * inserts it at startup so the serve path can be exercised without a full
     * order flow. token.len == 0 when unset. */
    ngx_str_t        test_token;
    ngx_str_t        test_keyauth;

    /* M10b tls-alpn-01 challenge cert store (domain -> {cert,key} PEM), written
     * by the helper, read by the worker handshake (cert_cb). */
    ngx_shm_zone_t  *alpn_zone;

    /* autolabel A1: runtime cert-request registry shared with a consumer module
     * (nginx-label-autoconf) by NAME. autocert owns it (stamps api_version);
     * the consumer attaches the same-named zone and walks it. NULL until
     * postconfig adds it (only when autocert is enabled). Layout:
     * ngx_autocert_requests.h. */
    ngx_shm_zone_t  *requests_zone;

    /* Order results and ARI windows for autocert_metrics, written by the
     * driver. NULL unless autocert is enabled and a location uses the
     * directive. */
    ngx_shm_zone_t  *metrics_zone;
    ngx_shm_zone_t  *metrics_cert_zone; /* completed handshake variants */
    ngx_uint_t       metrics;       /* a location has autocert_metrics */

    /* M10b test-only seed: autocert_test_alpn <domain> <keyauth>; the helper
     * builds the challenge cert at startup and inserts it into alpn_zone so the
     * ALPN serve path can be exercised without a full order flow. domain.len ==
     * 0 when unset. */
    ngx_str_t        test_alpn_domain;
    ngx_str_t        test_alpn_keyauth;

    /* autolabel C test-only seed: autocert_test_runtime_request <host>; the
     * driver's kick handler inserts it into requests_zone as REQUESTED once,
     * so the Pebble e2e can exercise the full runtime-issuance lifecycle
     * (A3 drain/order -> A4 serve -> A6 persist) without a real consumer
     * module. host.len == 0 when unset. */
    ngx_str_t        test_runtime_host;

    /* test-only: autocert_test_resolv_conf <path>, read instead of
     * /etc/resolv.conf. len == 0 when unset. */
    ngx_str_t        test_resolv_conf;

#if (NGX_AUTOCERT_TEST)
    struct ngx_http_autocert_test_kv_conf_s  *test_kv;
#endif

    /* autolabel GC: idle TTL for runtime registry nodes. The registry is a
     * bounded table (NGX_AUTOCERT_REQUESTS_MAX); without eviction a gateway
     * churning distinct runtime hosts wedges at the cap. A node's last_seen is
     * refreshed on every consumer ensure() and driver set_state(); the sched
     * tick evicts nodes idle past this TTL (+ removes their A6 marker).
     * 7d; only test builds can change it (0 = GC off). */
    time_t           runtime_ttl;

    /* Max synchronous certificate loads (open + read + PEM parse) a worker will
     * perform on the TLS handshake path in any one second, across all names.
     * The per-name once-per-second throttle in serve.c cannot bound this: a
     * flood of DISTINCT SNIs makes a fresh cache entry per name and so a fresh
     * load per name, with the attacker picking how many. Exceeding the budget
     * defers the load to the next second and serves the cached certificate
     * (autocert_handshake_load_limit; 0 = unlimited). See
     * ngx_autocert_loadcap.h. */
    ngx_uint_t       handshake_load_limit;

    void            *serve;         /* serve.c's context, set by serve_init;
                                     * the order asks it before it stores */

    ngx_uint_t       pqc_groups;    /* AUTO/HYBRID modes with hybrid TLS */
    ngx_flag_t       pqc_require;   /* any vhost enforces PQ key exchange */

#if (NGX_THREADS)
    ngx_uint_t       keygen_pool_flags;  /* parse-time enable and key type */
#endif
} ngx_http_autocert_main_conf_t;


/* The HTTP module instance, referenced by the accessor for its ctx_index. */
extern ngx_module_t  ngx_http_autocert_module;


#endif /* _NGX_HTTP_AUTOCERT_CONF_H_INCLUDED_ */
