/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_http_autocert_module — automatic ACME certificate provisioning.
 *
 * M0: module skeleton plus `autocert on|off;` (http{} global or
 *     server{} per-vhost; per-vhost overrides global). The contact is set by
 *     `autocert_contact`.
 * M2: the global tuning directives (`autocert_ca`, `autocert_renew_before`,
 *     `autocert_key_type`, `autocert_store`, `autocert_path`,
 *     `autocert_challenge`) and the config-model walk that, at the end of
 *     configuration, collects the server_name set of every autocert-enabled
 *     vhost into a shared-memory zone. That zone seeds the worker-0 ACME
 *     driver (M4); no ACME logic runs during configuration.
 *
 * Builds and loads on both nginx and angie.
 */

#include <ngx_config.h>

#if (NGX_THREADS)
#include <ngx_thread_pool.h>
#endif

#include <ngx_core.h>
#include <ngx_http.h>

#include <ngx_http_ssl_module.h>
#include <openssl/sha.h> /* SHA256() for the per-CA account-dir hash */

#include "ngx_http_autocert_conf.h"
#include "ngx_http_autocert_crypto.h" /* base64url decode, cleanse */
#include "ngx_autocert_challenge.h"
#include "ngx_autocert_alpn.h"
#include "ngx_autocert_kv.h"
#include "ngx_autocert_shared_store.h"
#include "ngx_autocert_requests.h"
#include "ngx_autocert_serve.h"
#include "ngx_autocert_driver.h"
#if (NGX_AUTOCERT_EXPERIMENTAL)
#include "ngx_autocert_order.h" /* ngx_autocert_order_mtc_ca_check */
#endif
#include "ngx_autocert_shared.h"
#include "ngx_autocert_pqc_status.h"
#include "ngx_autocert_pqpolicy.h"
#include "ngx_autocert_account.h" /* ngx_autocert_account_json_safe */
#include "ngx_autocert_acme.h"    /* ngx_autocert_acme_log_url */
#include "ngx_autocert_tls_caps.h"
#include "ngx_autocert_tls_policy.h"
#include "ngx_autocert_timeconv.h" /* NGX_AUTOCERT_TIMECONV_CAP_SEC */
#include "ngx_autocert_metrics.h"
#include "ngx_autocert_resolvconf.h"


#define NGX_HTTP_AUTOCERT_DEFAULT_CA \
    "https://acme-v02.api.letsencrypt.org/directory"

#define NGX_HTTP_AUTOCERT_STAGING_CA \
    "https://acme-staging-v02.api.letsencrypt.org/directory"

/* Magnolia "Insecure" experimental MTC CA (Geomys): no domain validation,
 * challenges succeed at once, issues untrusted Merkle Tree Certificates. CI
 * and client testing only; best effort, no availability promise. */
#define NGX_HTTP_AUTOCERT_MAGNOLIA_CA \
    "https://acme.insecure.exp.magnolia-ca.dev/directory"

/* Google Trust Services. Both directories require EAB. */
#define NGX_HTTP_AUTOCERT_GOOGLE_CA \
    "https://dv.acme-v02.api.pki.goog/directory"

#define NGX_HTTP_AUTOCERT_STAGING_GOOGLE_CA \
    "https://dv.acme-v02.test-api.pki.goog/directory"

#define NGX_HTTP_AUTOCERT_WK_PREFIX  "/.well-known/acme-challenge/"

/* Store directory beside nginx.conf when autocert_store_path is not set. */
#define NGX_HTTP_AUTOCERT_DEFAULT_PATH  "autocert"

/* autocert_shared_store_password_file */
#define NGX_HTTP_AUTOCERT_PASSWORD_FILE_MAX  1024

/* Name servers for the CA lookup when no resolver is configured. */
#define NGX_HTTP_AUTOCERT_RESOLV_CONF  "/etc/resolv.conf"
#define NGX_HTTP_AUTOCERT_RESOLV_CONF_MAX  (64 * 1024)

/* Angie 1.12.0 made "resolver conf" the http{} default, so it reads resolv.conf
 * itself and no resolver there means "resolver off". Windows has no file. */
#if (NGX_WIN32)                                                               \
    || (defined(angie_version) && angie_version >= 1012000)
#define NGX_HTTP_AUTOCERT_READ_RESOLV  0
#else
#define NGX_HTTP_AUTOCERT_READ_RESOLV  1
#endif

/* Challenge token store zone: small; one node per in-flight authorization. */
#define NGX_HTTP_AUTOCERT_CHALLENGE_ZONE_SIZE  (128 * 1024)

/* tls-alpn-01 challenge-cert store zone (M10b): a cert+key PEM per in-flight
 * authorization — larger entries than the token store, still few of them. */
#define NGX_HTTP_AUTOCERT_ALPN_ZONE_SIZE  (256 * 1024)

/* autolabel A1 runtime-request registry: capped at NGX_AUTOCERT_REQUESTS_MAX
 * (64) short host strings + rbtree nodes; a small zone with slab headroom is
 * plenty. */
#define NGX_HTTP_AUTOCERT_REQUESTS_ZONE_SIZE  NGX_AUTOCERT_REQUESTS_ZONE_SIZE


/* Config struct + enum defs are shared via ngx_http_autocert_conf.h so the
 * CORE helper's accessor TU agrees on the layout. */


static void *ngx_http_autocert_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_autocert_init_main_conf(ngx_conf_t *cf, void *conf);
static char *ngx_http_autocert_seed_ssl(ngx_conf_t *cf);
static ngx_uint_t ngx_http_autocert_tls_listens(ngx_http_core_main_conf_t *cmcf,
    ngx_http_core_srv_conf_t *cscf);
static void *ngx_http_autocert_create_srv_conf(ngx_conf_t *cf);
static char *ngx_http_autocert_merge_srv_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_autocert_preconfig(ngx_conf_t *cf);
static ngx_int_t ngx_http_autocert_postconfig(ngx_conf_t *cf);
static ngx_int_t ngx_http_autocert_default_resolver(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf);
static ngx_int_t ngx_http_autocert_default_challenge(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_http_core_main_conf_t *cmcf);
static void ngx_http_autocert_free_account_keys(void *data);
static ngx_int_t ngx_http_autocert_challenge_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_autocert_challenge_serve(ngx_http_request_t *r);
#if (NGX_AUTOCERT_TEST)
static char *ngx_http_autocert_test_challenge(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_autocert_test_alpn(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_autocert_test_runtime_request(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static ngx_int_t ngx_http_autocert_test_runtime_ensure(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static char *ngx_http_autocert_test_kv_directive(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
#endif

static char *ngx_http_autocert(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_autocert_contact(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_autocert_key_type(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_autocert_store(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_autocert_shared_certificate(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_autocert_uint_slot(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_autocert_challenge(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
#if (NGX_AUTOCERT_EXPERIMENTAL)
static char *ngx_http_autocert_pqc_profile(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_autocert_pqc_mtc_ca(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
#else
static char *ngx_http_autocert_experimental(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
#endif
#if !(NGX_AUTOCERT_TEST)
static char *ngx_http_autocert_ignored(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
#endif
static char *ngx_http_autocert_pqc_prefer_hybrid(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_autocert_resolver(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_autocert_dns_hook(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_autocert_wildcard(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);

/* D5 (#16) autocert_wildcard helpers. */
static ngx_int_t ngx_http_autocert_is_wildcard(ngx_str_t *name);
static ngx_int_t ngx_http_autocert_name_covered(ngx_str_t *name,
    ngx_array_t *wildcards);
static ngx_int_t ngx_http_autocert_add_name(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_ca_conf_t *cac,
    ngx_http_core_srv_conf_t *cscf, ngx_str_t name);
static ngx_flag_t ngx_http_autocert_placeholder(ngx_str_t *name);
static ngx_int_t ngx_http_autocert_catchall(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf, ngx_http_core_srv_conf_t *cscf,
    ngx_http_autocert_srv_conf_t *ascf, ngx_uint_t placeholders,
    ngx_uint_t underscores, ngx_uint_t issued);

static ngx_conf_enum_t ngx_http_autocert_pqc_modes[] = {
    { ngx_string("auto"), NGX_AUTOCERT_PQC_AUTO },
    { ngx_string("hybrid"), NGX_AUTOCERT_PQC_HYBRID },
    { ngx_string("off"), NGX_AUTOCERT_PQC_OFF },
    { ngx_string("require"), NGX_AUTOCERT_PQC_REQUIRE },
    { ngx_null_string, 0 }
};

/* In the order of ngx_http_autocert_key_type_e. */
static const char *const ngx_http_autocert_key_type_names[] = {
    "p256", "p384", "rsa2048", "rsa3072", "rsa4096"
};

/* CA names accepted by autocert_ca. */
typedef struct {
    ngx_str_t   name;
    ngx_str_t   url;
    unsigned    eab:1;               /* the CA requires EAB */
    unsigned    magnolia:1;
} ngx_http_autocert_ca_preset_t;

static ngx_http_autocert_ca_preset_t ngx_http_autocert_ca_presets[] = {
    { ngx_string("letsencrypt"),
      ngx_string(NGX_HTTP_AUTOCERT_DEFAULT_CA), 0, 0 },
    { ngx_string("letsencrypt-staging"),
      ngx_string(NGX_HTTP_AUTOCERT_STAGING_CA), 0, 0 },
    { ngx_string("google"),
      ngx_string(NGX_HTTP_AUTOCERT_GOOGLE_CA), 1, 0 },
    { ngx_string("google-staging"),
      ngx_string(NGX_HTTP_AUTOCERT_STAGING_GOOGLE_CA), 1, 0 },
    { ngx_string("magnolia"),
      ngx_string(NGX_HTTP_AUTOCERT_MAGNOLIA_CA), 0, 1 },
    { ngx_null_string, ngx_null_string, 0, 0 }
};

static char *ngx_http_autocert_warn_staging(ngx_conf_t *cf, void *post,
    void *data);
static ngx_int_t ngx_http_autocert_apply_staging(ngx_conf_t *cf,
    ngx_http_autocert_srv_conf_t *ascf);

static ngx_conf_post_t ngx_http_autocert_staging_post = {
    ngx_http_autocert_warn_staging
};

static ngx_command_t ngx_http_autocert_commands[] = {

    /*
     * Valid in http{} and server{}. gzip-style: a single SRV-level conf with
     * SRV_CONF_OFFSET; the http{} occurrence writes the main-level srv_conf
     * slot, which ngx_http_merge_servers() then folds into every server,
     * giving a global default plus per-vhost override.
     */
    { ngx_string( "autocert" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_http_autocert, NGX_HTTP_SRV_CONF_OFFSET, 0, NULL },

    /* Native SSL opens this file during parsing. Wait until all server and
     * http directives are known, using the same scope and duplicate check. */
    { ngx_string( "ssl_password_file" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, ssl_password_file ), NULL },

    { ngx_string( "autocert_pqc" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, pqc_mode ),
      ngx_http_autocert_pqc_modes },

    /* Never released; fails with the name of its replacement. */
    { ngx_string( "autocert_pqc_prefer_hybrid" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_ANY,
      ngx_http_autocert_pqc_prefer_hybrid, 0, 0, NULL },

    /* ACME account contact email (was the optional 2nd arg of `autocert on`;
     * split out for clarity so `autocert on|off` is a plain switch). MAIN+SRV,
     * per-CA: the first non-empty contact in a CA group supplies that CA's
     * newAccount email (same resolution as before). */
    { ngx_string( "autocert_contact" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_http_autocert_contact, NGX_HTTP_SRV_CONF_OFFSET, 0, NULL },

    /*
     * M4 (per-vhost multi-CA, #15): the CA-identifying knobs are MAIN+SRV
     * scope. The http{} occurrence sets the instance-wide default (written into
     * the main-level srv_conf via SRV_CONF_OFFSET); a server{} occurrence
     * overrides it for that vhost. merge_srv_conf folds default->server, then
     * postconfig resolves+validates each server's effective ca_conf and groups
     * names by CA into ca_list. (Other tuning knobs below stay http{}-global —
     * one ACME policy.)
     */

    { ngx_string( "autocert_ca" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, ca_conf.ca ), NULL },

    /* Deprecated: "on" is "autocert_ca letsencrypt-staging". */
    { ngx_string( "autocert_staging" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
      ngx_conf_set_flag_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, old_staging ),
      &ngx_http_autocert_staging_post },

    /*
     * D5 (#16): declare wildcard SAN(s) for this scope without putting a
     * wildcard in server_name (which would also make the vhost a subdomain
     * catch-all). MAIN+SRV: http{} sets an instance-wide wildcard inherited by
     * every vhost; a server{} occurrence appends its own. Repeatable / 1+ args.
     * dns-01 only (enforced at postconfig). A concrete server_name covered by a
     * declared wildcard is served from the wildcard cert, not issued
     * separately.
     */
    { ngx_string( "autocert_wildcard" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_1MORE,
      ngx_http_autocert_wildcard, NGX_HTTP_SRV_CONF_OFFSET, 0, NULL },

    { ngx_string( "autocert_renew_before" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_sec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, renew_before ), NULL },

    /* autolabel GC: evict runtime registry nodes idle longer than this (the
     * consumer's ensure() and the driver's set_state() both refresh a node's
     * last_seen). Fixed at 7d (init_main_conf); only test builds can set it.
     * 1.3.0 released the directive, so it is still accepted. */
    { ngx_string( "autocert_runtime_ttl" ), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
#if (NGX_AUTOCERT_TEST)
      ngx_conf_set_sec_slot, NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, runtime_ttl ), NULL },
#else
      ngx_http_autocert_ignored, 0, 0, NULL },
#endif

    /* Per-worker, per-second ceiling on synchronous cert loads done on the TLS
     * handshake path. Bounds the SNI-flood amplification the per-name throttle
     * cannot (ngx_autocert_loadcap.h). 0 = unlimited (pre-1.x behaviour). */
    { ngx_string( "autocert_handshake_load_limit" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_http_autocert_uint_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, handshake_load_limit ), NULL },

    { ngx_string( "autocert_key_type" ), NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE,
      ngx_http_autocert_key_type, NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },

    { ngx_string( "autocert_store_layout" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_http_autocert_store,
      NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },

    { ngx_string( "autocert_store_path" ), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, path ), NULL },

    { ngx_string( "autocert_shared_store" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_str_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, shared_url ), NULL },

    { ngx_string( "autocert_shared_store_key_file" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_str_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, shared_key_file ), NULL },

    { ngx_string( "autocert_shared_store_password_file" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_str_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, shared_password_file ), NULL },

    { ngx_string( "autocert_shared_store_certificate" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE2, ngx_http_autocert_shared_certificate,
      NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },

    { ngx_string( "autocert_shared_store_trusted_certificate" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_str_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, shared_ca ), NULL },

    { ngx_string( "autocert_shared_store_prefix" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_str_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, shared_prefix ), NULL },

    { ngx_string( "autocert_challenge" ), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_http_autocert_challenge, NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },

    { ngx_string( "autocert_profile" ), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, profile ), NULL },

#if (NGX_AUTOCERT_EXPERIMENTAL)
    { ngx_string( "autocert_pqc_profile" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE3, ngx_http_autocert_pqc_profile,
      NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },

    { ngx_string( "autocert_pqc_account_rollover" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG, ngx_conf_set_flag_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, pqc_account_rollover ), NULL },

    { ngx_string( "autocert_pqc_mtc_ca" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE, ngx_http_autocert_pqc_mtc_ca,
      NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },
#else
    /* Lab directives; a build without them says how to get them. */
    { ngx_string( "autocert_pqc_profile" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_ANY, ngx_http_autocert_experimental,
      0, 0, NULL },

    { ngx_string( "autocert_pqc_account_rollover" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_ANY, ngx_http_autocert_experimental,
      0, 0, NULL },

    { ngx_string( "autocert_pqc_mtc_ca" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_ANY, ngx_http_autocert_experimental,
      0, 0, NULL },
#endif

    /* M4b: outbound ACME client transport knobs (http{}-global). */

    { ngx_string( "autocert_resolver" ), NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE,
      ngx_http_autocert_resolver, NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },

    { ngx_string( "autocert_resolver_timeout" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_sec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, resolver_timeout ), NULL },

    { ngx_string( "autocert_ca_trusted_certificate" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, ca_conf.ca_certificate ), NULL },

    /* Trust anchor for the ISSUED chain, checked in order_validate_cert().
     * Deliberately separate from autocert_ca_trusted_certificate: that one
     * anchors the CA's TLS endpoint, and a CA may serve its API under a
     * different root than it signs certificates with. Unset = chain
     * verification is skipped, preserving pre-1.3.0 behaviour. */

    { ngx_string( "autocert_ca_issuance_certificate" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, ca_conf.issuance_certificate ),
      NULL },

    /* M15: External Account Binding (RFC 8555 §7.3.4) for commercial CAs
     * (ZeroSSL, Sectigo, Google) that gate newAccount behind a CA-issued
     * key-id + HMAC key. Both-or-neither — enforced in init_main_conf. */

    { ngx_string( "autocert_eab_kid" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, ca_conf.eab_kid ), NULL },

    { ngx_string( "autocert_eab_hmac_key" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, ca_conf.eab_hmac_key ), NULL },

    /* An account key that the operator keeps, so several hosts can use one
     * account. autocert only reads the file. */

    { ngx_string( "autocert_account_key" ),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof( ngx_http_autocert_srv_conf_t, ca_conf.account_key ), NULL },

    /* M16: dns-01 operator exec hooks (D3). Both required when
     * autocert_challenge dns-01 (enforced in init_main_conf). Each is run
     * fork+execve with argv {hook, _acme-challenge.<domain>, <txt>} to publish
     * (add) / remove the TXT record; "end_of_options" puts "--" before the
     * name. Paths must be absolute. http{}-global. */

    { ngx_string( "autocert_dns_hook_add" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE12, ngx_http_autocert_dns_hook,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, dns_hook_add ), NULL },

    { ngx_string( "autocert_dns_hook_remove" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE12, ngx_http_autocert_dns_hook,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, dns_hook_remove ), NULL },

    { ngx_string( "autocert_dns_propagation_delay" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_sec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, dns_propagation_delay ), NULL },

    { ngx_string( "autocert_dns_hook_timeout" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_sec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, dns_hook_timeout ), NULL },

    /* Prometheus text status for the certificate store and runtime registry
     * (ngx_autocert_metrics.c). Location-only, off unless configured. */
    { ngx_string( "autocert_metrics" ), NGX_HTTP_LOC_CONF | NGX_CONF_NOARGS,
      ngx_http_autocert_metrics, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL },

#if (NGX_AUTOCERT_TEST)
    /* TEST-ONLY: seed one token->keyauth into the challenge store at startup so
     * the HTTP-01 serve path can be tested before the order flow (M6) exists.
     * Compiled in ONLY under -DNGX_AUTOCERT_TEST (CI); never in a production
     * build, so a stray directive cannot seed a forged key authorization. */
    { ngx_string( "autocert_test_challenge" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE2, ngx_http_autocert_test_challenge,
      NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },

    /* TEST-ONLY: seed one domain's tls-alpn-01 challenge cert into the ALPN
     * store at startup (M10b) so the ALPN serve path can be tested before the
     * order wiring (M10c) exists. Compiled in ONLY under -DNGX_AUTOCERT_TEST.
     */
    { ngx_string( "autocert_test_alpn" ), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE2,
      ngx_http_autocert_test_alpn, NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },

    /* TEST-ONLY (autolabel C): seed a single host into the requests_zone as
     * REQUESTED at startup, exercising the SAME insertion path a real
     * consumer module (label-autoconf) would use, so the Pebble e2e can drive
     * the full runtime-issuance lifecycle (A3 drain/order -> A4 serve ->
     * A6 persist) end to end. Compiled in ONLY under -DNGX_AUTOCERT_TEST. */
    { ngx_string( "autocert_test_runtime_request" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_http_autocert_test_runtime_request, NGX_HTTP_MAIN_CONF_OFFSET, 0,
      NULL },

    /* TEST-ONLY: read this file instead of /etc/resolv.conf. Compiled in ONLY
     * under -DNGX_AUTOCERT_TEST. */
    { ngx_string( "autocert_test_resolv_conf" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, ngx_conf_set_str_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof( ngx_http_autocert_main_conf_t, test_resolv_conf ), NULL },

    /* TEST-ONLY: drive the client of the shared store. Compiled in ONLY under
     * -DNGX_AUTOCERT_TEST. */
    { ngx_string( "autocert_test_kv" ),
      NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE,
      ngx_http_autocert_test_kv_directive, NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },
#endif

    ngx_null_command };

/*
 * Single-process (`master_process off`) reload tracker. In single-process mode
 * the process survives a SIGHUP and nginx re-runs every module's init_module
 * (with the new cycle) but NEVER calls exit_process/init_process again. We use
 * init_module as the reload hook there: the FIRST init_module is the initial
 * boot (init_process still does the arming), every later one is a reload and
 * must rebind the driver + serve state to the new cycle. The flag is set in
 * init_process so init_module can tell boot from reload. Irrelevant in
 * master+workers mode (init_module runs in the master, which holds no
 * per-worker driver/serve state; fresh workers re-init via fork each
 * generation).
 */
static ngx_uint_t  ngx_http_autocert_single_started;


#if (NGX_THREADS)
#define NGX_AUTOCERT_POOL_ENABLED  1
#define NGX_AUTOCERT_POOL_NEEDED   2


/*
 * nginx starts thread pools only in init_process, so none works in a cycle
 * created by a single-process reload.
 */
static void
ngx_http_autocert_reload_pool(ngx_cycle_t *cycle)
{
    ngx_http_autocert_main_conf_t  *amcf;

    /* The old cycle's address may be reused by a later cycle. */
    ngx_autocert_account_pool_initialized(NULL);

    amcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_autocert_module);

    if (amcf != NULL
        && amcf->keygen_pool_flags
           == (NGX_AUTOCERT_POOL_ENABLED | NGX_AUTOCERT_POOL_NEEDED))
    {
        ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                      "autocert: reload (master_process off) turned off "
                      "background key generation; restart nginx to use it");
    }
}
#endif


#if !(NGX_WIN32)

/*
 * A root master makes files for workers of another user. Without a master the
 * ACME driver keeps running as root and refuses a store owned by the worker
 * user. ngx_process is still "single" at the first start with a master,
 * and a running master stays one whatever the new configuration says.
 */
static ngx_uint_t
ngx_http_autocert_root_master(ngx_core_conf_t *ccf)
{
    return geteuid() == 0
           && (ccf->master || ngx_process == NGX_PROCESS_MASTER)
           && !ngx_http_autocert_single_started;
}


/*
 * As root, create the last component of the store path `path` and give it to
 * `owner`. NGX_DECLINED: something has that name; it is not touched.
 * NGX_ERROR: not created. That is logged, unless the parent is the reason.
 */
static ngx_int_t
ngx_http_autocert_make_store_leaf(ngx_cycle_t *cycle, ngx_str_t *path,
    ngx_uid_t owner)
{
    int                   dfd, fd;
    size_t                len, end;
    u_char                parent[NGX_MAX_PATH], leaf[NGX_MAX_PATH];
    ngx_int_t             rc;
    ngx_autocert_stat_t   st;

    for (end = path->len; end > 1 && path->data[end - 1] == '/'; end--) {
        /* void */
    }

    for (len = end; len > 0 && path->data[len - 1] != '/'; len--) {
        /* void */
    }

    if (len >= sizeof(parent) || end - len >= sizeof(leaf)) {
        return NGX_ERROR;
    }

    ngx_memcpy(parent, path->data, len);
    parent[len] = '\0';

    ngx_memcpy(leaf, path->data + len, end - len);
    leaf[end - len] = '\0';

    dfd = ngx_autocert_open_dir_path((char *) parent, 0, 0);
    if (dfd == -1) {
        return NGX_ERROR;
    }

    rc = NGX_ERROR;

    /* Anyone else who can write to the parent could swap another root-owned
     * directory in before the chown. */
    if (ngx_autocert_fstat(dfd, &st) == -1
        || st.st_uid != 0
        || (st.st_mode & (S_IWGRP | S_IWOTH)))
    {
        goto done;
    }

    if (ngx_autocert_fstatat(dfd, (char *) leaf, &st, AT_SYMLINK_NOFOLLOW)
        == 0)
    {
        rc = NGX_DECLINED;
        goto done;
    }

    if (ngx_errno != NGX_ENOENT) {
        goto done;
    }

    if (ngx_autocert_mkdirat(dfd, (char *) leaf, 0700) == -1) {
        /* Another start may have been first. */
        rc = (ngx_errno == NGX_EEXIST) ? NGX_DECLINED : NGX_ERROR;
        ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                      "autocert: cannot create store directory \"%V\"", path);
        goto done;
    }

    fd = ngx_autocert_openat(dfd, (char *) leaf,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

    if (fd == -1 || ngx_autocert_fchmod(fd, 0700) == -1
        || fchown(fd, owner, (gid_t) -1) == -1)
    {
        ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                      "autocert: cannot give store directory \"%V\" to the "
                      "worker user, removing it", path);

        /* A directory left here stops every later start and reload above. */
        if (ngx_autocert_unlinkat(dfd, (char *) leaf, AT_REMOVEDIR) == -1) {
            ngx_log_error(NGX_LOG_WARN, cycle->log, ngx_errno,
                          "autocert: cannot remove store directory \"%V\", "
                          "remove it or give it to the worker user",
                          path);
        }

    } else {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                      "autocert: created store directory \"%V\"", path);
        rc = NGX_OK;
    }

    if (fd != -1) {
        (void) ngx_autocert_close(fd);
    }

done:

    (void) ngx_autocert_close(dfd);

    return rc;
}


/*
 * Create the default store directory for the worker user, who usually cannot
 * write to the directory of nginx.conf. Runs in the root master at start and
 * reload. An existing entry is never touched, and a failure is not fatal:
 * the worker then tries by itself and logs the result.
 */
static void
ngx_http_autocert_create_store(ngx_cycle_t *cycle)
{
    ngx_core_conf_t                *ccf;
    ngx_http_autocert_main_conf_t  *amcf;

    amcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_autocert_module);

    if (ngx_test_config
        || amcf == NULL
        || !amcf->path_default
        || amcf->enabled_servers == 0)
    {
        return;
    }

    ccf = (ngx_core_conf_t *) ngx_get_conf(cycle->conf_ctx, ngx_core_module);

    if (ngx_http_autocert_root_master(ccf)) {
        (void) ngx_http_autocert_make_store_leaf(cycle, &amcf->path,
                                                 ccf->user);
    }
}

#endif


/*
 * Make sure that the directory of the default key file is there. The key is
 * made before the ACME driver starts, which otherwise creates the store.
 */
static ngx_int_t
ngx_http_autocert_shared_dir(ngx_cycle_t *cycle, ngx_str_t *path)
{
    int               dfd, sync_error;
    char             *dir = (char *) path->data;
#if !(NGX_WIN32)
    ngx_core_conf_t  *ccf;
#endif

    dfd = ngx_autocert_walk_dir_path(dir, 0, 0, &sync_error);

    if (dfd == -1 && errno == ENOENT && sync_error == 0) {
#if !(NGX_WIN32)
        ccf = (ngx_core_conf_t *) ngx_get_conf(cycle->conf_ctx,
                                               ngx_core_module);

        if (ngx_http_autocert_root_master(ccf)) {
            if (ngx_http_autocert_make_store_leaf(cycle, path, ccf->user)
                == NGX_ERROR)
            {
                ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                              "autocert: make store directory \"%V\" for the "
                              "worker user first", path);
                return NGX_ERROR;
            }

            dfd = ngx_autocert_walk_dir_path(dir, 0, 0, &sync_error);

        } else
#endif
        {
            dfd = ngx_autocert_walk_dir_path(dir, 1, 0700, &sync_error);
        }
    }

    if (dfd == -1 && sync_error == 0) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, errno,
                      "autocert: cannot open store directory \"%V\"", path);
        return NGX_ERROR;
    }

    if (dfd != -1) {
        (void) ngx_autocert_close(dfd);
    }

    if (sync_error != 0) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, sync_error,
                      "autocert: cannot flush a parent of store directory "
                      "\"%V\"", path);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Make the default key file of the shared store and read it. It belongs to the
 * user that loads the configuration, so the workers get the key by fork and
 * cannot read the file. A failure never stops nginx: without a key the shared
 * store counts as down until the next reload.
 */
static void
ngx_http_autocert_shared_make_key(ngx_cycle_t *cycle)
{
    char                           *path;
    ngx_int_t                       rc;
    ngx_autocert_shared_conf_t     *sh;
    ngx_http_autocert_main_conf_t  *amcf;

    amcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_autocert_module);

    if (ngx_test_config
        || amcf == NULL
        || amcf->shared == NULL
        || amcf->enabled_servers == 0)
    {
        return;
    }

    sh = amcf->shared;

    if (!sh->key_default) {
        return;
    }

    path = (char *) sh->key_file.data;

    if (sh->keys.n != 0) {
        (void) ngx_autocert_seal_make_key_file(path, cycle->log, 0);
        return;
    }

    if (ngx_http_autocert_shared_dir(cycle, &amcf->path) == NGX_OK) {
        rc = ngx_autocert_seal_make_key_file(path, cycle->log, 1);

        if (rc == NGX_ERROR) {
            ngx_log_error(NGX_LOG_ERR, cycle->log, errno,
                          "autocert: cannot make shared store key file \"%s\"",
                          path);

        } else {
            if (rc == NGX_OK) {
                ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                              "autocert: made shared store key file \"%s\"; "
                              "copy it to every host that uses this store",
                              path);
            }

            if (ngx_autocert_seal_read_keys(path, &sh->keys, cycle->log)
                == NGX_OK)
            {
                return;
            }
        }
    }

    ngx_log_error(NGX_LOG_ERR, cycle->log, 0,
                  "autocert: the shared store cannot be used until this is "
                  "fixed and nginx is reloaded");
}


/* Forget the secrets of the shared store. */
static void
ngx_http_autocert_shared_wipe(void *data)
{
    ngx_autocert_shared_conf_t  *sh = data;

    ngx_autocert_seal_wipe_keys(&sh->keys);
    ngx_http_autocert_cleanse(&sh->kv.password);
    X509_free(sh->kv.client_cert);
    sk_X509_pop_free(sh->kv.client_chain, X509_free);
    EVP_PKEY_free(sh->kv.client_key);
    sh->kv.client_cert = NULL;
    sh->kv.client_chain = NULL;
    sh->kv.client_key = NULL;
}


#if (NGX_AUTOCERT_TEST)

#define NGX_HTTP_AUTOCERT_TEST_KV_MAX  4096     /* regular requests */
#define NGX_HTTP_AUTOCERT_TEST_KV_BIG  200000

typedef struct {
    ngx_uint_t               calls;
    ngx_str_t                name;
} ngx_http_autocert_test_kv_req_t;

typedef struct ngx_http_autocert_test_kv_conf_s {
    ngx_autocert_kv_conf_t   kv;
    ngx_str_t                mode;
    ngx_int_t                count;     /* requests at a time */
    ngx_int_t                period;    /* ms until the next ones */
    ngx_int_t                stop;      /* ms until the client is destroyed */
    ngx_int_t                at;        /* or in the handler of this request */
} ngx_http_autocert_test_kv_conf_t;

static struct {
    ngx_autocert_kv_t                *kv;
    ngx_http_autocert_test_kv_conf_t  conf;
    ngx_log_t                        *log;
    ngx_event_t                       timer;
    ngx_event_t                       stopper;
    ngx_uint_t                        inside;
    ngx_uint_t                        ending;
    ngx_uint_t                        nreqs;
    ngx_uint_t                        calls;
    ngx_uint_t                        declined;
    ngx_uint_t                        refused;
    ngx_http_autocert_test_kv_req_t   reqs[NGX_HTTP_AUTOCERT_TEST_KV_MAX + 1];
    u_char                            big[NGX_HTTP_AUTOCERT_TEST_KV_BIG];
} ngx_http_autocert_test_kv;


/*
 * autocert_test_kv <name>=<value> ...;  (TEST-ONLY)
 *
 * Drives the client of the shared store in worker 0. Nothing else uses that
 * client yet. The log shows each answer, and at the end how many requests got
 * exactly one.
 */
static char *
ngx_http_autocert_test_kv_directive(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    size_t                             len;
    ngx_int_t                          n;
    ngx_str_t                         *value = cf->args->elts, v;
    ngx_uint_t                         i, k;
    ngx_http_autocert_test_kv_conf_t  *tc;
    ngx_http_autocert_main_conf_t     *amcf = conf;

    static ngx_str_t  names[] = {
        ngx_string("host="), ngx_string("user="), ngx_string("password="),
        ngx_string("ca="), ngx_string("mode="),
        ngx_string("port="), ngx_string("db="), ngx_string("tls="),
        ngx_string("unix="), ngx_string("count="), ngx_string("period="),
        ngx_string("stop="), ngx_string("at=")
    };

    tc = ngx_pcalloc(cf->pool, sizeof(ngx_http_autocert_test_kv_conf_t));
    if (tc == NULL) {
        return NGX_CONF_ERROR;
    }

    tc->count = 1;
    tc->at = NGX_CONF_UNSET;

    for (i = 1; i < cf->args->nelts; i++) {

        for (k = 0; k < sizeof(names) / sizeof(names[0]); k++) {
            len = names[k].len;
            if (value[i].len >= len
                && ngx_strncmp(value[i].data, names[k].data, len) == 0)
            {
                break;
            }
        }

        if (k == sizeof(names) / sizeof(names[0])) {
            return "has an unknown parameter";
        }

        v.data = value[i].data + names[k].len;
        v.len = value[i].len - names[k].len;
        n = 0;

        if (k >= 5) {
            n = ngx_atoi(v.data, v.len);
            if (n == NGX_ERROR) {
                return "has an invalid number";
            }
        }

        switch (k) {
        case 0: tc->kv.host = v; break;
        case 1: tc->kv.user = v; break;
        case 2: tc->kv.password = v; break;
        case 3: tc->kv.trusted_certificate = v; break;
        case 4: tc->mode = v; break;
        case 5:
            if (n < 1 || n > 65535) {
                return "requires a port from 1 to 65535";
            }
            tc->kv.port = (in_port_t) n;
            break;
        case 6: tc->kv.db = n; break;
        case 7: tc->kv.tls = n != 0; break;
        case 8: tc->kv.unix_socket = n != 0; break;
        case 9:
            if (n > NGX_HTTP_AUTOCERT_TEST_KV_MAX + 1) {
                return "count exceeds the request limit";
            }
            tc->count = n;
            break;
        case 10: tc->period = n; break;
        case 11: tc->stop = n; break;
        default: tc->at = n; break;
        }
    }

    amcf->test_kv = tc;

    return NGX_CONF_OK;
}


static ngx_uint_t
ngx_http_autocert_test_kv_mode(const char *mode)
{
    ngx_str_t  *m = &ngx_http_autocert_test_kv.conf.mode;

    return m->len == ngx_strlen(mode)
           && ngx_strncmp(m->data, mode, m->len) == 0;
}


static void ngx_http_autocert_test_kv_send(const char *name, const char *key,
    ngx_str_t *arg);


static void
ngx_http_autocert_test_kv_destroy(void)
{
    ngx_autocert_kv_t  *kv = ngx_http_autocert_test_kv.kv;

    ngx_http_autocert_test_kv.kv = NULL;
    ngx_autocert_kv_destroy(kv);
}


static void
ngx_http_autocert_test_kv_done(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    size_t                            i;
    ngx_str_t                         code = ngx_string("-");
    ngx_uint_t                        id, sum;
    ngx_log_t                        *log = ngx_http_autocert_test_kv.log;
    ngx_autocert_kv_reply_t           none;
    ngx_http_autocert_test_kv_req_t  *req = data;

    id = req - ngx_http_autocert_test_kv.reqs;
    req->calls++;
    ngx_http_autocert_test_kv.calls++;

    if (ngx_http_autocert_test_kv.inside || (rc == NGX_OK) != (reply != NULL)) {
        ngx_log_error(NGX_LOG_ALERT, log, 0, "kvtest: bad call of a handler");
    }

    ngx_memzero(&none, sizeof(ngx_autocert_kv_reply_t));
    none.value.type = '?';

    if (reply == NULL) {
        reply = &none;

    } else if (reply->value.type == NGX_AUTOCERT_KV_ERROR) {
        code = ngx_autocert_kv_error_code(&reply->value);
    }

    ngx_log_error(NGX_LOG_NOTICE, log, 0,
                  "kvtest: #%ui %V rc=%i type=%c nil=%ui len=%uz num=%L n=%ui "
                  "code=%V.", id, &req->name, rc, (int) reply->value.type,
                  reply->value.nil, reply->value.str.len, reply->value.num,
                  reply->nelts, &code);

    if (ngx_http_autocert_test_kv.conf.at == (ngx_int_t) id) {
        ngx_http_autocert_test_kv_destroy();

    } else if (ngx_http_autocert_test_kv_mode("again") && id < 200) {
        ngx_http_autocert_test_kv_send("PING", NULL, NULL);
    }

    /* The reply is still there, also after the end of the client. */
    sum = 0;
    for (i = 0; i < reply->value.str.len; i++) {
        sum += reply->value.str.data[i];
    }
    for (i = 0; i < reply->nelts; i++) {
        sum += reply->elts[i].str.len != 0 ? reply->elts[i].str.data[0] : 1;
    }

    ngx_log_error(NGX_LOG_INFO, log, 0, "kvtest: #%ui sum=%ui", id, sum);
}


static void
ngx_http_autocert_test_kv_argv(ngx_uint_t argc, ngx_str_t *argv,
    ngx_autocert_kv_handler_pt handler)
{
    ngx_int_t                         rc;
    ngx_http_autocert_test_kv_req_t  *req;

    /* Reserve the last slot for shutdown so its callback is counted too. */
    if (ngx_http_autocert_test_kv.nreqs
        >= NGX_HTTP_AUTOCERT_TEST_KV_MAX + ngx_http_autocert_test_kv.ending)
    {
        return;
    }

    req = &ngx_http_autocert_test_kv.reqs[ngx_http_autocert_test_kv.nreqs];
    if (argc != 0) {
        req->name = argv[0];
    }

    ngx_http_autocert_test_kv.inside = 1;
    rc = ngx_autocert_kv_request(ngx_http_autocert_test_kv.kv, argc, argv,
                                 handler, req);
    ngx_http_autocert_test_kv.inside = 0;

    if (rc == NGX_OK) {
        ngx_http_autocert_test_kv.nreqs++;

    } else if (rc == NGX_DECLINED) {
        ngx_http_autocert_test_kv.declined++;

    } else {
        ngx_http_autocert_test_kv.refused++;
    }
}


/* The arguments are in a buffer that is overwritten, as the client copies. */
static void
ngx_http_autocert_test_kv_send(const char *name, const char *key,
    ngx_str_t *arg)
{
    u_char      copy[64];
    ngx_str_t   argv[3];
    ngx_uint_t  n = 0;

    if (ngx_http_autocert_test_kv.kv == NULL) {
        return;
    }

    argv[n].data = (u_char *) name;
    argv[n++].len = ngx_strlen(name);

    if (key != NULL) {
        argv[n].data = copy;
        argv[n++].len = ngx_cpystrn(copy, (u_char *) key, sizeof(copy)) - copy;
    }

    if (arg != NULL) {
        argv[n++] = *arg;
    }

    ngx_http_autocert_test_kv_argv(n, argv, ngx_http_autocert_test_kv_done);
    ngx_memset(copy, 'x', sizeof(copy));
}


static void
ngx_http_autocert_test_kv_ops(void)
{
    ngx_str_t  hello = ngx_string("hello"), empty = ngx_string(""), big, huge;
    ngx_str_t  zadd[] = {
        ngx_string("ZADD"), ngx_string("t:z"), ngx_string("1"), ngx_string("m")
    };
    ngx_str_t  zrange[] = {
        ngx_string("ZRANGE"), ngx_string("t:z"), ngx_string("0"),
        ngx_string("-1")
    };
    ngx_str_t  eval[] = {
        ngx_string("EVAL"),
        ngx_string("return {7,'two',false,{err='BAD x'}}"), ngx_string("0")
    };

    big.data = ngx_http_autocert_test_kv.big;
    big.len = NGX_HTTP_AUTOCERT_TEST_KV_BIG;
    huge.data = big.data;
    huge.len = 256 * 1024;      /* refused before a byte of it is read */

    ngx_http_autocert_test_kv_send("SET", "t:a", &hello);
    ngx_http_autocert_test_kv_send("GET", "t:a", NULL);
    ngx_http_autocert_test_kv_send("GET", "t:none", NULL);
    ngx_http_autocert_test_kv_send("SET", "t:big", &big);
    ngx_http_autocert_test_kv_send("GET", "t:big", NULL);
    ngx_http_autocert_test_kv_send("TIME", NULL, NULL);
    ngx_http_autocert_test_kv_argv(4, zadd, ngx_http_autocert_test_kv_done);
    ngx_http_autocert_test_kv_argv(4, zrange, ngx_http_autocert_test_kv_done);
    ngx_http_autocert_test_kv_argv(3, eval, ngx_http_autocert_test_kv_done);
    ngx_http_autocert_test_kv_send("SET", "t:a", &empty);
    ngx_http_autocert_test_kv_send("GET", "t:a", NULL);
    ngx_http_autocert_test_kv_send("NOSUCH", "t:a", NULL);

    /* refused: no name, no handler, too large */
    ngx_http_autocert_test_kv_argv(0, NULL, ngx_http_autocert_test_kv_done);
    ngx_http_autocert_test_kv_argv(4, zadd, NULL);
    ngx_http_autocert_test_kv_send("SET", "t:huge", &huge);
}


static void
ngx_http_autocert_test_kv_tick(ngx_event_t *ev)
{
    ngx_int_t   i;
    ngx_str_t   big;

    if (ngx_http_autocert_test_kv.kv == NULL) {
        return;
    }

    big.data = ngx_http_autocert_test_kv.big;
    big.len = NGX_HTTP_AUTOCERT_TEST_KV_BIG;

    if (ngx_http_autocert_test_kv_mode("ops")) {
        ngx_http_autocert_test_kv_ops();

    } else {
        for (i = 0; i < ngx_http_autocert_test_kv.conf.count; i++) {
            if (ngx_http_autocert_test_kv_mode("big")) {
                ngx_http_autocert_test_kv_send("SET", "t:big", &big);
            } else {
                ngx_http_autocert_test_kv_send("GET", "t:a", NULL);
            }
        }
    }

    if (ngx_http_autocert_test_kv.conf.period != 0) {
        ngx_add_timer(ev, (ngx_msec_t) ngx_http_autocert_test_kv.conf.period);
    }
}


static void
ngx_http_autocert_test_kv_stopper(ngx_event_t *ev)
{
    ngx_log_error(NGX_LOG_NOTICE, ev->log, 0, "kvtest: stop");
    ngx_http_autocert_test_kv_destroy();
}


static void
ngx_http_autocert_test_kv_end(void)
{
    if (ngx_http_autocert_test_kv.timer.timer_set) {
        ngx_del_timer(&ngx_http_autocert_test_kv.timer);
    }
    if (ngx_http_autocert_test_kv.stopper.timer_set) {
        ngx_del_timer(&ngx_http_autocert_test_kv.stopper);
    }

    if (ngx_http_autocert_test_kv.kv != NULL) {
        /* The last request must reach the server, as for a held claim. */
        ngx_http_autocert_test_kv.ending = 1;
        ngx_http_autocert_test_kv_send("DEL", "t:claim", NULL);
        ngx_http_autocert_test_kv_destroy();
    }
}


static void
ngx_http_autocert_test_kv_start(ngx_cycle_t *cycle)
{
    ngx_event_t                       *ev;
    ngx_http_core_srv_conf_t         **cscf;
    ngx_http_core_loc_conf_t          *clcf;
    ngx_http_core_main_conf_t         *cmcf;
    ngx_http_autocert_main_conf_t     *amcf;
    ngx_http_autocert_test_kv_conf_t  *tc;

    /* The old client's timers and callbacks have drained before a reload.
     * Clear its observer even when the new cycle disables the test client. */
    ngx_memzero(&ngx_http_autocert_test_kv, sizeof(ngx_http_autocert_test_kv));

    amcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_autocert_module);
    if (amcf == NULL || amcf->test_kv == NULL) {
        return;
    }

    tc = &ngx_http_autocert_test_kv.conf;
    *tc = *amcf->test_kv;

    /* A configured store drives requests through the real Redis options. */
    if (amcf->shared != NULL) {
        tc->kv = amcf->shared->kv;
    }

    /* Literal addresses and Unix sockets work without a server or resolver. */
    cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
    if (cmcf->servers.nelts != 0) {
        cscf = cmcf->servers.elts;
        clcf = cscf[0]->ctx->loc_conf[ngx_http_core_module.ctx_index];
        tc->kv.resolver = clcf->resolver;
    }

    /* The driver looks up a configured store with autocert_resolver first. */
    if (amcf->shared != NULL && amcf->resolver != NULL) {
        tc->kv.resolver = amcf->resolver;
    }

    ngx_memset(ngx_http_autocert_test_kv.big, 'B',
               NGX_HTTP_AUTOCERT_TEST_KV_BIG);
    ngx_http_autocert_test_kv.log = cycle->log;
    ngx_http_autocert_test_kv.kv = ngx_autocert_kv_create(cycle, &tc->kv);

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0, "kvtest: %s, pid %P",
                  ngx_http_autocert_test_kv.kv != NULL ? "start" : "no client",
                  ngx_pid);

    ev = &ngx_http_autocert_test_kv.timer;
    ev->handler = ngx_http_autocert_test_kv_tick;
    ev->data = ev;
    ev->log = cycle->log;
    ev->cancelable = 1;
    ngx_add_timer(ev, 1);

    if (tc->stop != 0) {
        ev = &ngx_http_autocert_test_kv.stopper;
        ev->handler = ngx_http_autocert_test_kv_stopper;
        ev->data = ev;
        ev->log = cycle->log;
        ev->cancelable = 1;
        ngx_add_timer(ev, (ngx_msec_t) tc->stop);
    }
}


static void
ngx_http_autocert_test_kv_exit(ngx_cycle_t *cycle)
{
    ngx_uint_t  i, wrong = 0;

    if (ngx_http_autocert_test_kv.log == NULL) {
        return;
    }

    ngx_http_autocert_test_kv_end();

    for (i = 0; i < ngx_http_autocert_test_kv.nreqs; i++) {
        if (ngx_http_autocert_test_kv.reqs[i].calls != 1) {
            wrong++;
        }
    }

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "kvtest: end, pid %P accepted=%ui calls=%ui declined=%ui "
                  "refused=%ui not-once=%ui.", ngx_pid,
                  ngx_http_autocert_test_kv.nreqs,
                  ngx_http_autocert_test_kv.calls,
                  ngx_http_autocert_test_kv.declined,
                  ngx_http_autocert_test_kv.refused, wrong);
}

#endif


/* What the probe found, kept from postconfiguration for the start-up line
 * of the same configuration load. */
static ngx_autocert_tls_caps_t  ngx_http_autocert_tls_report;


/* One line per load saying what the linked OpenSSL can do, if any server has
 * autocert on. */
static void
ngx_http_autocert_log_tls_report(ngx_cycle_t *cycle)
{
    int                             differs;
    ngx_autocert_tls_caps_t        *caps = &ngx_http_autocert_tls_report;
    ngx_http_autocert_main_conf_t  *amcf;

    amcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_autocert_module);
    if (amcf == NULL || amcf->enabled_servers == 0) {
        return;
    }

    differs = OpenSSL_version_num() != OPENSSL_VERSION_NUMBER;

    ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                  "autocert: %s%s%s%s: X25519MLKEM768 %s, ML-DSA-65 %s, "
                  "P-384 %s", OpenSSL_version(OPENSSL_VERSION),
                  differs ? " (built with " : "",
                  differs ? OPENSSL_VERSION_TEXT : "", differs ? ")" : "",
                  caps->hybrid ? "available" : "not available",
                  (caps->mldsa & NGX_AUTOCERT_MLDSA_65)
                  ? "available" : "not available",
                  caps->p384 ? "available" : "not available");
}



/* Say once per load that an explicit autocert_key_type replaces the default,
 * if any server has autocert on. Done here and not in the parser: the
 * configured error log is open now. */
static void
ngx_http_autocert_log_key_override(ngx_cycle_t *cycle)
{
    ngx_http_autocert_main_conf_t  *amcf;
    ngx_uint_t                     *kt, i, n;

    amcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_autocert_module);
    if (amcf == NULL || amcf->enabled_servers == 0) {
        return;
    }

    kt = amcf->key_types->elts;
    n = amcf->key_types->nelts;         /* one, or one EC and one RSA */

    for (i = 0; i < n; i++) {
        if (kt[i] == NGX_HTTP_AUTOCERT_KEY_P384) {
            return;
        }
    }

    ngx_log_error(NGX_LOG_INFO, cycle->log, 0,
                  "autocert_key_type \"%s%s%s\" is used instead of the "
                  "default p384", ngx_http_autocert_key_type_names[kt[0]],
                  n > 1 ? " " : "",
                  n > 1 ? ngx_http_autocert_key_type_names[kt[1]] : "");
}


static ngx_int_t
ngx_http_autocert_init_module(ngx_cycle_t *cycle)
{
    ngx_autocert_cert_cb_cycle_publish(cycle);
    ngx_http_autocert_log_key_override(cycle);
    ngx_http_autocert_log_tls_report(cycle);

#if !(NGX_WIN32)
    ngx_http_autocert_create_store(cycle);
#endif
    ngx_http_autocert_shared_make_key(cycle);

    if (ngx_process == NGX_PROCESS_SINGLE
        && ngx_worker == 0
        && ngx_http_autocert_single_started)
    {
        /* A reload in `master_process off`: rebuild against the new cycle. */
#if (NGX_THREADS)
        ngx_http_autocert_reload_pool(cycle);
#endif
        ngx_autocert_serve_reload();
        ngx_autocert_driver_reload(cycle);
#if (NGX_AUTOCERT_TEST)
        ngx_http_autocert_test_kv_end();
        ngx_http_autocert_test_kv_start(cycle);
#endif
    }

    return NGX_OK;
}


/*
 * Worker-0 ACME driver gate. The ACME engine must run in exactly ONE process,
 * so arm it only on worker 0 of a normal (master+workers) run, or in the single
 * process of `master_process off`. ngx_worker is the 0-based worker index; the
 * NGX_PROCESS_SINGLE case (single-process mode) has ngx_worker == 0 too, so the
 * single gate covers both. Other workers (and the master / cache procs /
 * signaller) return without arming — they only serve challenges from the shared
 * zone.
 */
static ngx_int_t
ngx_http_autocert_init_process(ngx_cycle_t *cycle)
{
    ngx_http_autocert_main_conf_t  *amcf;

    if ((ngx_process == NGX_PROCESS_WORKER
         || ngx_process == NGX_PROCESS_SINGLE)
        && ngx_worker == 0)
    {
        if (ngx_process == NGX_PROCESS_SINGLE) {
            ngx_http_autocert_single_started = 1;
        }
#if (NGX_THREADS)
        /* nginx initializes its thread pools earlier in this process hook.
         * A single-process reload does not rerun that hook; init_module
         * clears this record there. */
        ngx_autocert_account_pool_initialized(cycle);
#endif
        ngx_autocert_driver_init_process(cycle);
#if (NGX_AUTOCERT_TEST)
        ngx_http_autocert_test_kv_start(cycle);
#endif

        return NGX_OK;
    }

    /* Only the ACME driver uses the shared store. The master keeps the secrets
     * for the next worker 0. */
    amcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_autocert_module);

    if (amcf != NULL) {
        if (amcf->shared != NULL) {
            ngx_http_autocert_shared_wipe(amcf->shared);
        }

        if (amcf->ca_list != NULL) {
            ngx_http_autocert_free_account_keys(amcf->ca_list);
        }
    }

    return NGX_OK;
}


static void
ngx_http_autocert_exit_process(ngx_cycle_t *cycle)
{
    if ((ngx_process == NGX_PROCESS_WORKER
         || ngx_process == NGX_PROCESS_SINGLE)
        && ngx_worker == 0)
    {
        ngx_autocert_driver_exit_process(cycle);
#if (NGX_AUTOCERT_TEST)
        ngx_http_autocert_test_kv_exit(cycle);
#endif
    }
}


static ngx_http_module_t  ngx_http_autocert_module_ctx = {
    ngx_http_autocert_preconfig,           /* preconfiguration */
    ngx_http_autocert_postconfig,          /* postconfiguration */

    ngx_http_autocert_create_main_conf,    /* create main configuration */
    ngx_http_autocert_init_main_conf,      /* init main configuration */

    ngx_http_autocert_create_srv_conf,     /* create server configuration */
    ngx_http_autocert_merge_srv_conf,      /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};

ngx_module_t ngx_http_autocert_module = {
    NGX_MODULE_V1,
    &ngx_http_autocert_module_ctx,  /* module context */
    ngx_http_autocert_commands,     /* module directives */
    NGX_HTTP_MODULE,                /* module type */
    NULL,                           /* init master */
    ngx_http_autocert_init_module,  /* init module (cycle setup, 1-proc reload)
                                     */
    ngx_http_autocert_init_process, /* init process (arms ACME on worker 0) */
    NULL,                           /* init thread */
    NULL,                           /* exit thread */
    ngx_http_autocert_exit_process, /* exit process (tears ACME down) */
    NULL,                           /* exit master */
    NGX_MODULE_V1_PADDING };

/*
 * Compare with the running SSL module's directive table before parsing any
 * autocert directive: we seed certificate arrays and inspect group settings
 * in its srv_conf.
 * Package builds may pin NGX_MODULE_SIGNATURE even when ngx_ssl_t grows, so
 * the loader signature alone does not protect these embedded field offsets.
 * Pointer plausibility cannot detect drift onto another valid pointer.
 * This checks the directive-backed fields, not arbitrary core ABI changes;
 * modules must still be built against the binary's exact source tree.
 */
static ngx_int_t
ngx_http_autocert_preconfig(ngx_conf_t *cf)
{
    static const struct {
        ngx_str_t  name;
        size_t     offset;
    } ssl_fields[] = {
        { ngx_string("ssl_certificate"),
          offsetof(ngx_http_ssl_srv_conf_t, certificates) },
        { ngx_string("ssl_certificate_key"),
          offsetof(ngx_http_ssl_srv_conf_t, certificate_keys) },
        { ngx_string("ssl_ecdh_curve"),
          offsetof(ngx_http_ssl_srv_conf_t, ecdh_curve) },
        { ngx_string("ssl_conf_command"),
          offsetof(ngx_http_ssl_srv_conf_t, conf_commands) },
        { ngx_string("ssl_protocols"),
          offsetof(ngx_http_ssl_srv_conf_t, protocols) },
        { ngx_string("ssl_ciphers"),
          offsetof(ngx_http_ssl_srv_conf_t, ciphers) },
        { ngx_string("ssl_stapling"),
          offsetof(ngx_http_ssl_srv_conf_t, stapling) },
        { ngx_string("ssl_stapling_verify"),
          offsetof(ngx_http_ssl_srv_conf_t, stapling_verify) },
        { ngx_string("ssl_stapling_file"),
          offsetof(ngx_http_ssl_srv_conf_t, stapling_file) },
        { ngx_string("ssl_stapling_responder"),
          offsetof(ngx_http_ssl_srv_conf_t, stapling_responder) }
    };

    ngx_command_t  *cmd;
    ngx_uint_t      found = 0, field;
#if (NGX_AUTOCERT_TEST)
    ngx_str_t             name = ngx_string("autocert_test_runtime_ensure");
    ngx_http_variable_t  *var;

    var = ngx_http_add_variable(cf, &name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_autocert_test_runtime_ensure;
#endif

    if (ngx_autocert_cert_cb_cycle_begin(cf) != NGX_OK) {
        return NGX_ERROR;
    }

    cmd = ngx_http_ssl_module.commands;
    if (cmd == NULL) {
        goto mismatch;
    }

    for ( ; cmd->name.len; cmd++) {
        for (field = 0; field < sizeof(ssl_fields) / sizeof(ssl_fields[0]);
             field++)
        {
            if (cmd->name.len != ssl_fields[field].name.len
                || ngx_strncmp(cmd->name.data, ssl_fields[field].name.data,
                               cmd->name.len) != 0)
            {
                continue;
            }

            if (cmd->conf != NGX_HTTP_SRV_CONF_OFFSET
                || !(cmd->type & NGX_HTTP_SRV_CONF)
                || cmd->offset != ssl_fields[field].offset)
            {
                goto mismatch;
            }
            found |= (ngx_uint_t) 1 << field;
            break;
        }
    }

    if (found == ((ngx_uint_t) 1
                  << (sizeof(ssl_fields) / sizeof(ssl_fields[0]))) - 1)
    {
        return NGX_OK;
    }

mismatch:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                      "autocert: ngx_http_ssl_srv_conf_t ABI mismatch — "
                      "rebuild the module against this exact nginx/angie "
                      "source tree");
    return NGX_ERROR;
}


static void *
ngx_http_autocert_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_autocert_main_conf_t  *amcf;

    amcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_autocert_main_conf_t));
    if (amcf == NULL) {
        return NULL;
    }

    /* path zeroed by pcalloc; set in init_main_conf. The CA knobs are SRV scope
     * (srv_conf.ca_conf); postconfig groups names by effective CA into ca_list,
     * which the worker-0 driver iterates per CA (M5). No flat amcf->ca_conf. */
    amcf->renew_before = NGX_CONF_UNSET;
    amcf->key_type = NGX_CONF_UNSET_UINT;
    amcf->key_types = NGX_CONF_UNSET_PTR;
    amcf->store = NGX_CONF_UNSET_UINT;
    amcf->challenge = NGX_CONF_UNSET_UINT;

    /* resolver pointer + ca_certificate zeroed by pcalloc */
    amcf->resolver_timeout = NGX_CONF_UNSET;

    /* dns_hook_add/remove zeroed by pcalloc; delay+timeout defaulted in init.
     */
    amcf->dns_propagation_delay = NGX_CONF_UNSET;
    amcf->dns_hook_timeout = NGX_CONF_UNSET;

    amcf->pqc_account_rollover = NGX_CONF_UNSET;

    amcf->runtime_ttl = NGX_CONF_UNSET;
    amcf->handshake_load_limit = NGX_CONF_UNSET_UINT;

    return amcf;
}


#if (NGX_AUTOCERT_EXPERIMENTAL)

/* The experimental PQC directives must agree with each other. */
static ngx_int_t
ngx_http_autocert_check_pqc_opts(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf)
{
    ngx_autocert_tls_caps_t  caps;

    if (amcf->pqc_account_rollover && amcf->pqc_profile.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "autocert_pqc_account_rollover requires "
                           "autocert_pqc_profile");
        return NGX_ERROR;
    }

#if !(NGX_THREADS)
    if (amcf->pqc_account_rollover) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "autocert_pqc_account_rollover needs nginx threads "
                           "to generate a replacement key");
    }
#endif

    if (amcf->pqc_profile.len != 0
        && amcf->profile.len == amcf->pqc_profile.len
        && ngx_memcmp(amcf->profile.data, amcf->pqc_profile.data,
                      amcf->profile.len) == 0)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "autocert_pqc_profile must differ from "
                           "autocert_profile");
        return NGX_ERROR;
    }

    /*
     * The MTC CA anchor verifies the proof of a PQ Merkle Tree Certificate,
     * so it means nothing without a PQ order profile. Check the file now so
     * a bad anchor fails the load instead of every renewal.
     */
    if (amcf->pqc_mtc_ca.len != 0) {
        if (amcf->pqc_profile.len == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "autocert_pqc_mtc_ca requires "
                               "autocert_pqc_profile");
            return NGX_ERROR;
        }

        if (ngx_conf_full_name(cf->cycle, &amcf->pqc_mtc_ca, 1) != NGX_OK
            || (amcf->pqc_mtc_landmarks.len != 0
                && (ngx_conf_full_name(cf->cycle, &amcf->pqc_mtc_landmarks, 1)
                    != NGX_OK
                    || ngx_conf_full_name(cf->cycle, &amcf->pqc_mtc_subtrees, 1)
                       != NGX_OK)))
        {
            return NGX_ERROR;
        }

        if (amcf->pqc_mtc_landmarks.len != 0) {
            ngx_autocert_tls_probe(NULL, NULL, &caps);
            if (ngx_autocert_tls_mtc_policy(caps.available_apis)
                != NGX_AUTOCERT_TLS_MTC_VERIFY
                || !(caps.available_apis & NGX_AUTOCERT_TLS_MTC_LANDMARKS))
            {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "landmark-relative MTC proofs require a TLS library with "
                    "the MTC proof and landmark trust APIs, which %s does not "
                    "offer for \"autocert_pqc_mtc_ca\" landmarks=",
                    OpenSSL_version(OPENSSL_VERSION));
                return NGX_ERROR;
            }
        }

        if (ngx_autocert_order_mtc_ca_check(cf->log, &amcf->pqc_mtc_ca,
                                           &amcf->pqc_mtc_landmarks,
                                           &amcf->pqc_mtc_subtrees)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}

#endif


/* autocert_dns_hook_add|remove <path> [end_of_options]; */
static char *
ngx_http_autocert_dns_hook(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char          *p = conf;

    char          *rv;
    ngx_str_t     *value;
    ngx_keyval_t  *hook;

    /* the path is the first member, so this also catches a duplicate */
    rv = ngx_conf_set_str_slot(cf, cmd, conf);
    if (rv != NGX_CONF_OK || cf->args->nelts == 2) {
        return rv;
    }

    value = cf->args->elts;

    if (ngx_strcmp(value[2].data, "end_of_options") != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\" in \"%V\" directive, "
                           "expected \"end_of_options\"", &value[2], &value[0]);
        return NGX_CONF_ERROR;
    }

    hook = (ngx_keyval_t *) (p + cmd->offset);
    hook->value = value[2];

    return NGX_CONF_OK;
}


/* The dns-01 hook settings, checked after every default is in place. */
static ngx_int_t
ngx_http_autocert_check_dns_hooks(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf)
{
    /*
     * A non-positive dns_hook_timeout reaches the driver as 0, which makes the
     * wait loop SIGKILL the hook on the first poll tick — silently breaking ALL
     * dns-01 issuance. Reject it at config time rather than fail mysteriously
     * at runtime. (resolver_timeout / dns_propagation_delay tolerate 0 = "no
     * wait", but a 0 hook timeout is never meaningful.)
     */
    if (amcf->dns_hook_timeout <= 0) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert_dns_hook_timeout must be greater than 0");
        return NGX_ERROR;
    }

    /*
     * M16 dns-01: the publish/remove hooks are exec'd by the driver. A hook
     * path must be absolute — the driver's CWD is undefined, so a relative path
     * would resolve unpredictably (mirrors autocert_path in init_main_conf).
     * Reject a given-but-empty value too.
     */
    if (amcf->dns_hook_add.key.data != NULL
        && !ngx_autocert_dns_hook_path_is_absolute(&amcf->dns_hook_add.key))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "\"autocert_dns_hook_add\" must be a non-empty absolute path");
        return NGX_ERROR;
    }
    if (amcf->dns_hook_remove.key.data != NULL
        && !ngx_autocert_dns_hook_path_is_absolute(&amcf->dns_hook_remove.key))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "\"autocert_dns_hook_remove\" must be a non-empty absolute path");
        return NGX_ERROR;
    }

    /*
     * When dns-01 is the active challenge, both hooks are mandatory: without
     * them the driver computes a TXT value it cannot publish, so every order
     * would stall at the propagation wait and then fail validation. Fail fast
     * at config rather than at first issuance.
     */
    if (amcf->challenge == NGX_HTTP_AUTOCERT_CHALLENGE_DNS_01
        && (amcf->dns_hook_add.key.data == NULL
            || amcf->dns_hook_remove.key.data == NULL))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "\"autocert_challenge dns-01\" requires both "
            "\"autocert_dns_hook_add\" and \"autocert_dns_hook_remove\"");
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Split the address of a shared store: rediss://host[:port][/db], the same
 * with redis://, or unix:/path. *err never quotes the address.
 */
static ngx_int_t
ngx_http_autocert_shared_url(ngx_str_t *url, ngx_autocert_kv_conf_t *kv,
    const char **err)
{
    u_char      c, *p, *last, *host;
    ngx_int_t   n;
#if (NGX_HAVE_INET6)
    u_char      addr[16];
#endif

    p = url->data;
    last = p + url->len;

    /* first: such an address holds a password, which no message may repeat */
    if (ngx_strlchr(p, last, '@') != NULL) {
        *err = "\"@\" is not allowed, the password belongs in "
               "\"autocert_shared_store_password_file\"";
        return NGX_ERROR;
    }

    if (ngx_strlchr(p, last, '?') != NULL
        || ngx_strlchr(p, last, '#') != NULL)
    {
        *err = "\"?\" and \"#\" are not allowed";
        return NGX_ERROR;
    }

    if (url->len >= 5 && ngx_strncmp(p, "unix:", 5) == 0) {
#if (NGX_HAVE_UNIX_DOMAIN && !(NGX_WIN32))
        p += 5;

        if (p == last || *p != '/') {
            *err = "expected unix:/path";
            return NGX_ERROR;
        }

        if ((size_t) (last - p)
            >= sizeof(((struct sockaddr_un *) 0)->sun_path))
        {
            *err = "the socket path is too long";
            return NGX_ERROR;
        }

        kv->unix_socket = 1;
        kv->host.data = p;
        kv->host.len = last - p;

        return NGX_OK;
#else
        *err = "unix: is not supported on this system";
        return NGX_ERROR;
#endif
    }

    if (url->len >= 9 && ngx_strncmp(p, "rediss://", 9) == 0) {
        kv->tls = 1;
        p += 9;

    } else if (url->len >= 8 && ngx_strncmp(p, "redis://", 8) == 0) {
        p += 8;

    } else if ((url->len >= 12 && ngx_strncmp(p, "memcached://", 12) == 0)
               || (url->len >= 13
                   && ngx_strncmp(p, "memcacheds://", 13) == 0))
    {
        *err = "memcached is not supported";
        return NGX_ERROR;

    } else {
        *err = "expected rediss://, redis:// or unix:/path";
        return NGX_ERROR;
    }

    if (p < last && *p == '[') {
        host = ++p;

        p = ngx_strlchr(p, last, ']');

#if (NGX_HAVE_INET6)
        if (p == NULL || ngx_inet6_addr(host, p - host, addr) != NGX_OK) {
            *err = "invalid IPv6 address";
            return NGX_ERROR;
        }
#else
        *err = "IPv6 is not supported";
        return NGX_ERROR;
#endif

        kv->host.data = host;
        kv->host.len = p - host;
        p++;

    } else {
        host = p;

        while (p < last) {
            c = (u_char) (*p | 0x20);

            if (!(c >= 'a' && c <= 'z') && !(*p >= '0' && *p <= '9')
                && *p != '.' && *p != '-' && *p != '_')
            {
                break;
            }

            p++;
        }

        kv->host.data = host;
        kv->host.len = p - host;
    }

    if (kv->host.len == 0) {
        *err = "no host";
        return NGX_ERROR;
    }

    kv->port = 6379;

    if (p < last && *p == ':') {
        host = ++p;

        while (p < last && *p != '/') {
            p++;
        }

        n = ngx_atoi(host, p - host);
        if (n < 1 || n > 65535) {
            *err = "invalid port";
            return NGX_ERROR;
        }

        kv->port = (in_port_t) n;
    }

    if (p < last && *p == '/') {
        p++;

        n = ngx_atoi(p, last - p);
        if (n == NGX_ERROR || n > 65535) {
            *err = "invalid database number";
            return NGX_ERROR;
        }

        kv->db = n;
        p = last;
    }

    if (p != last) {
        *err = "unexpected text after the host";
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* A literal address of this host; a name such as localhost does not count. */
static ngx_uint_t
ngx_http_autocert_is_loopback(ngx_str_t *host)
{
    struct in6_addr      v6;
#if (NGX_HAVE_INET6)
    static const u_char  loopback6[16] = { 0, 0, 0, 0, 0, 0, 0, 0,
                                           0, 0, 0, 0, 0, 0, 0, 1 };
#endif

    switch (ngx_autocert_str_is_ip(host, &v6)) {

    case AF_INET:
        return (ntohl(ngx_inet_addr(host->data, host->len)) >> 24) == 127;

#if (NGX_HAVE_INET6)
    case AF_INET6:
        return ngx_memcmp(v6.s6_addr, loopback6, 16) == 0;
#endif

    default:
        return 0;
    }
}


/*
 * Check the autocert_shared_store directives and build amcf->shared. Nothing is
 * opened or contacted. amcf->path is already a full path.
 */
static ngx_int_t
ngx_http_autocert_shared_check(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf)
{
    u_char                      *p;
    ngx_str_t                   *value;
    ngx_uint_t                   i, j;
    const char                  *err;
    ngx_autocert_shared_conf_t  *sh;

    /* the first three name files */
    static const struct {
        const char  *name;
        size_t       offset;
    } options[] = {
        { "autocert_shared_store_key_file",
          offsetof(ngx_http_autocert_main_conf_t, shared_key_file) },
        { "autocert_shared_store_password_file",
          offsetof(ngx_http_autocert_main_conf_t, shared_password_file) },
        { "autocert_shared_store_trusted_certificate",
          offsetof(ngx_http_autocert_main_conf_t, shared_ca) },
        { "autocert_shared_store_prefix",
          offsetof(ngx_http_autocert_main_conf_t, shared_prefix) }
    };

    for (i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
        value = (ngx_str_t *) ((u_char *) amcf + options[i].offset);

        if (value->data == NULL) {
            continue;
        }

        if (amcf->shared_url.data == NULL) {
            ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                          "\"%s\" needs \"autocert_shared_store\"",
                          options[i].name);
            return NGX_ERROR;
        }

        if (i == 3) {
            continue;
        }

        if (value->len == 0) {
            ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                          "\"%s\" must not be empty", options[i].name);
            return NGX_ERROR;
        }

        if (ngx_conf_full_name(cf->cycle, value, 1) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    if (amcf->shared_key_file.data != NULL
        && ngx_autocert_seal_stage_path(&amcf->shared_key_file))
    {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert: the shared store key staging directory "
                      "is reserved");
        return NGX_ERROR;
    }

    if (amcf->shared_url.data == NULL) {
        if (amcf->shared_client_cert.data != NULL) {
            ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                          "\"autocert_shared_store_certificate\" needs "
                          "\"autocert_shared_store\"");
            return NGX_ERROR;
        }

        return NGX_OK;
    }

    sh = ngx_pcalloc(cf->pool, sizeof(ngx_autocert_shared_conf_t));
    if (sh == NULL) {
        return NGX_ERROR;
    }

    err = NULL;

    if (ngx_http_autocert_shared_url(&amcf->shared_url, &sh->kv, &err)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"autocert_shared_store\" has an invalid address: %s",
                      err);
        return NGX_ERROR;
    }

    sh->url = amcf->shared_url;
    sh->prefix = amcf->shared_prefix;

    if (sh->prefix.data == NULL) {
        ngx_str_set(&sh->prefix, "autocert");
    }

    for (j = 0; j < sh->prefix.len; j++) {
        p = &sh->prefix.data[j];

        if (!(*p >= 'a' && *p <= 'z') && !(*p >= 'A' && *p <= 'Z')
            && !(*p >= '0' && *p <= '9') && *p != '_' && *p != '-')
        {
            break;
        }
    }

    if (sh->prefix.len == 0 || sh->prefix.len > NGX_AUTOCERT_SEAL_PREFIX_MAX
        || j != sh->prefix.len)
    {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"autocert_shared_store_prefix\" must be 1 to 32 of "
                      "A-Z, a-z, 0-9, \"_\" and \"-\"");
        return NGX_ERROR;
    }

    /* plain text stays on this host */
    if (!sh->kv.tls && !sh->kv.unix_socket
        && !ngx_http_autocert_is_loopback(&sh->kv.host))
    {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"autocert_shared_store\" must use rediss:// for a "
                      "remote host");
        return NGX_ERROR;
    }

    if (!sh->kv.tls && amcf->shared_client_cert.data != NULL) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"autocert_shared_store_certificate\" requires "
                      "rediss://");
        return NGX_ERROR;
    }

    if (!sh->kv.tls && amcf->shared_ca.data != NULL) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"autocert_shared_store_trusted_certificate\" requires "
                      "rediss://");
        return NGX_ERROR;
    }

    if (sh->kv.tls && amcf->shared_password_file.data == NULL
        && amcf->shared_client_cert.data == NULL)
    {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"autocert_shared_store\" with rediss:// needs "
                      "\"autocert_shared_store_password_file\" or "
                      "\"autocert_shared_store_certificate\"");
        return NGX_ERROR;
    }

    sh->kv.trusted_certificate = amcf->shared_ca;
    sh->key_file = amcf->shared_key_file;

    if (sh->key_file.data == NULL) {
        p = ngx_pnalloc(cf->pool,
                        amcf->path.len + sizeof("/shared-store.key"));
        if (p == NULL) {
            return NGX_ERROR;
        }

        sh->key_file.data = p;
        sh->key_file.len = ngx_sprintf(p, "%V/shared-store.key%Z", &amcf->path)
                           - p - 1;
        sh->key_default = 1;
    }

    amcf->shared = sh;

    return NGX_OK;
}


/*
 * Split the text of a password file, one line "password" or "user:password".
 * On NGX_ERROR *err says what is wrong, without quoting the file.
 */
static ngx_int_t
ngx_http_autocert_shared_parse_password(u_char *data, size_t len,
    ngx_str_t *user, ngx_str_t *password, const char **err)
{
    u_char  *p;

    if (len != 0 && data[len - 1] == '\n') {
        len--;

        if (len != 0 && data[len - 1] == '\r') {
            len--;
        }
    }

    if (ngx_strlchr(data, data + len, '\n') != NULL) {
        *err = "more than one line";
        return NGX_ERROR;
    }

    ngx_str_null(user);

    p = ngx_strlchr(data, data + len, ':');
    if (p != NULL) {
        user->data = data;
        user->len = (size_t) (p - data);

        len -= user->len + 1;
        data = p + 1;
    }

    if (len == 0) {
        *err = "the password is empty";
        return NGX_ERROR;
    }

    password->data = data;
    password->len = len;

    return NGX_OK;
}


/* Read the password file under the rules for private keys. */
static ngx_int_t
ngx_http_autocert_shared_read_password(ngx_conf_t *cf, ngx_str_t *path,
    ngx_autocert_kv_conf_t *kv)
{
    int                   fd;
    u_char                buf[NGX_HTTP_AUTOCERT_PASSWORD_FILE_MAX + 1], *p;
    size_t                len;
    ssize_t               n;
    ngx_int_t             rc;
    ngx_str_t             user, password;
    const char           *err;
    ngx_autocert_stat_t   st;

    /* O_NONBLOCK: a FIFO in its place must not stall the start. */
    fd = ngx_autocert_open_file_path((char *) path->data,
                                     O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_ERR, cf->log, errno,
                      "autocert: cannot open shared store password file "
                      "\"%V\"", path);
        return NGX_ERROR;
    }

    rc = NGX_ERROR;

    if (ngx_autocert_fstat(fd, &st) == -1) {
        ngx_log_error(NGX_LOG_ERR, cf->log, errno,
                      "autocert: cannot examine shared store password file "
                      "\"%V\"", path);
        goto done;
    }

    if (!S_ISREG(st.st_mode)) {
        ngx_log_error(NGX_LOG_ERR, cf->log, 0,
                      "autocert: shared store password file \"%V\" is not a "
                      "regular file", path);
        goto done;
    }

    if (ngx_autocert_check_owner_mode(fd, cf->log, "shared store password file",
                                      1)
        != NGX_OK)
    {
        goto done;
    }

    if (st.st_size > NGX_HTTP_AUTOCERT_PASSWORD_FILE_MAX) {
        goto too_long;
    }

    /* Read to EOF even if the file changed size since the stat. */
    len = 0;
    while (len < sizeof(buf)) {
        n = ngx_autocert_read(fd, buf + len, sizeof(buf) - len);

        if (n == -1) {
            if (ngx_autocert_err_is_intr(errno)) {
                continue;
            }

            ngx_log_error(NGX_LOG_ERR, cf->log, errno,
                          "autocert: cannot read shared store password file "
                          "\"%V\"", path);
            goto done;
        }

        if (n == 0) {
            break;
        }

        len += (size_t) n;
    }

    /* len never exceeds sizeof(buf); ">=" states that bound for analyzers */
    if (len >= sizeof(buf)) {
        goto too_long;
    }

    if (ngx_http_autocert_shared_parse_password(buf, len, &user,
                                                &password, &err)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, cf->log, 0,
                      "autocert: shared store password file \"%V\" is not "
                      "valid: %s", path, err);

    } else {
        p = ngx_pnalloc(cf->pool, user.len + password.len);

        if (p != NULL) {
            if (user.len != 0) {
                kv->user.data = p;
                kv->user.len = user.len;
                p = ngx_cpymem(p, user.data, user.len);
            }

            kv->password.data = p;
            kv->password.len = password.len;
            ngx_memcpy(p, password.data, password.len);

            rc = NGX_OK;
        }
    }

    goto done;

too_long:

    ngx_log_error(NGX_LOG_ERR, cf->log, 0,
                  "autocert: shared store password file \"%V\" is longer "
                  "than %d bytes", path, NGX_HTTP_AUTOCERT_PASSWORD_FILE_MAX);

done:

    OPENSSL_cleanse(buf, sizeof(buf));
    (void) ngx_autocert_close(fd);

    return rc;
}


/*
 * Look up the default key and, before loading or inheriting it, make its
 * directory entry durable. Its creator may not have finished that step.
 * NGX_DECLINED means only that the directory or key does not exist.
 */
static ngx_int_t
ngx_http_autocert_shared_find_key(ngx_conf_t *cf, ngx_str_t *dir,
    ngx_str_t *file)
{
    int                   dfd, err, sync_error;
    const char           *leaf, *what;
    ngx_int_t             rc;
    ngx_uint_t            load;
    ngx_autocert_stat_t   st;

    rc = NGX_OK;
    err = 0;
    sync_error = 0;
    what = "examine";
    leaf = strrchr((char *) file->data, '/') + 1;
    load = !ngx_test_config && ngx_process != NGX_PROCESS_SIGNALLER;

    dfd = ngx_autocert_walk_dir_path((char *) dir->data, 0, 0,
                                     load ? &sync_error : NULL);

    if (dfd == -1
        || ngx_autocert_fstatat(dfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == -1)
    {
        err = errno;
        rc = (err == ENOENT) ? NGX_DECLINED : NGX_ERROR;

    } else if (sync_error != 0) {
        err = sync_error;
        what = "flush a parent of the directory of";
        rc = NGX_ERROR;

    } else if (load && ngx_autocert_sync_dir(dfd) == -1) {
        err = errno;
        what = "flush the directory of";
        rc = NGX_ERROR;
    }

    if (dfd != -1) {
        (void) ngx_autocert_close(dfd);
    }

    if (rc == NGX_ERROR) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, err,
                      "autocert: cannot %s shared store key file \"%V\"",
                      what, file);
    }

    return rc;
}


/*
 * One spelling for the paths that open the same file:
 * ngx_autocert_walk_dir_path() skips empty and "." components, refuses ".."
 * and follows no symlink.
 */
static ngx_int_t
ngx_http_autocert_path_spelling(ngx_str_t *path, char *out, size_t cap)
{
    char  *r, *w;

    /* path->data is NUL terminated */
    if (ngx_autocert_normalize_seps((char *) path->data, out, cap) != 0) {
        return NGX_ERROR;
    }

    for (r = w = out; *r != '\0'; r++) {
        if (*r == '/' && r[1] == '/') {
            continue;
        }

        if (*r == '/' && r[1] == '.' && r[2] == '/') {
            r++;
            continue;
        }

        *w++ = *r;
    }

    *w = '\0';

    return NGX_OK;
}


/* A same-path reload must keep using the default key it already loaded. */
static ngx_uint_t
ngx_http_autocert_shared_has_old_key(ngx_cycle_t *cycle, ngx_str_t *file)
{
    char                            was[NGX_MAX_PATH], now[NGX_MAX_PATH];
    ngx_uint_t                      i;
    ngx_autocert_shared_conf_t     *old;
    ngx_http_autocert_main_conf_t  *amcf;

    cycle = cycle->old_cycle;
    if (cycle == NULL || ngx_is_init_cycle(cycle)) {
        return 0;
    }

    for (i = 0; cycle->modules[i] != NULL; i++) {
        if (cycle->modules[i] == &ngx_http_autocert_module) {
            amcf = ngx_http_cycle_get_module_main_conf(
                       cycle, ngx_http_autocert_module);
            if (amcf == NULL || amcf->shared == NULL) {
                return 0;
            }

            old = amcf->shared;
            return old->key_default && old->keys.n != 0
                   && ngx_http_autocert_path_spelling(&old->key_file, was,
                                                      sizeof(was)) == NGX_OK
                   && ngx_http_autocert_path_spelling(file, now, sizeof(now))
                      == NGX_OK
                   && ngx_strcmp(was, now) == 0;
        }
    }

    return 0;
}


/* Read the PEM chain and the private key while still running as the loader. */
static ngx_int_t
ngx_http_autocert_shared_read_certificate(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_kv_conf_t *kv)
{
    int                  fd;
    BIO                 *bio;
    ngx_int_t            rc;
    ngx_str_t            pem, key;
    ngx_autocert_stat_t  st;

    fd = ngx_autocert_open_file_path((char *) amcf->shared_client_cert.data,
                                    O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, ngx_errno,
                      "autocert: cannot open shared store client "
                      "certificate \"%V\"", &amcf->shared_client_cert);
        return NGX_ERROR;
    }

    ngx_str_null(&pem);  /* set below only on NGX_OK; MSVC C4701 */
    rc = NGX_ERROR;
    if (ngx_autocert_fstat(fd, &st) != -1 && S_ISREG(st.st_mode)) {
        rc = ngx_http_autocert_read_pem(cf->temp_pool, fd, st.st_size, &pem);
    }
    (void) ngx_autocert_close(fd);

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert: cannot read shared store client "
                      "certificate \"%V\"", &amcf->shared_client_cert);
        return NGX_ERROR;
    }

    bio = BIO_new_mem_buf(pem.data, (int) pem.len);
    if (bio == NULL) {
        /* The file may hold the private key as well. */
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    ERR_clear_error();
    kv->client_cert = PEM_read_bio_X509_AUX(bio, NULL,
                                         ngx_http_autocert_no_passphrase_cb,
                                         NULL);
    kv->client_chain = sk_X509_new_null();
    rc = NGX_ERROR;
    if (kv->client_cert != NULL && kv->client_chain != NULL) {
        rc = ngx_http_autocert_read_intermediates(bio, kv->client_chain);
    }
    BIO_free(bio);
    ngx_http_autocert_cleanse(&pem);
    ERR_clear_error();

    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert: invalid shared store client certificate "
                      "chain \"%V\"", &amcf->shared_client_cert);
        return NGX_ERROR;
    }

    if (ngx_http_autocert_read_key(cf->temp_pool,
                                  (char *) amcf->shared_client_key.data,
                                  &key, cf->log)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert: cannot read shared store client key \"%V\"",
                      &amcf->shared_client_key);
        return NGX_ERROR;
    }

    bio = BIO_new_mem_buf(key.data, (int) key.len);
    if (bio != NULL) {
        kv->client_key =
            PEM_read_bio_PrivateKey(bio, NULL,
                                   ngx_http_autocert_no_passphrase_cb, NULL);
        BIO_free(bio);
    }
    ngx_http_autocert_cleanse(&key);
    ERR_clear_error();

    if (kv->client_key == NULL) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert: invalid shared store client key \"%V\"",
                      &amcf->shared_client_key);
        return NGX_ERROR;
    }

    if (X509_check_private_key(kv->client_cert, kv->client_key) != 1) {
        ERR_clear_error();
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert: shared store client key \"%V\" does not "
                      "match the client certificate", &amcf->shared_client_key);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Read the shared store credentials and encryption key. An invalid file
 * refuses the configuration, so that a reload keeps the old one.
 * ngx_http_autocert_shared_make_key() makes a missing default encryption key.
 */
static ngx_int_t
ngx_http_autocert_shared_load(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf)
{
    char                        *path;
    ngx_int_t                    rc;
    ngx_uint_t                   password;
    ngx_pool_cleanup_t          *cln;
    ngx_autocert_shared_conf_t  *sh;

    sh = amcf->shared;
    password = amcf->enabled_servers != 0;
#if (NGX_AUTOCERT_TEST)
    password = password || amcf->test_kv != NULL;
#endif
    password = password && amcf->shared_password_file.data != NULL;

    if (sh == NULL
        || (amcf->enabled_servers == 0 && !password
            && amcf->shared_client_cert.data == NULL))
    {
        return NGX_OK;
    }

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        return NGX_ERROR;
    }

    cln->handler = ngx_http_autocert_shared_wipe;
    cln->data = sh;

    if (amcf->shared_client_cert.data != NULL
        && ngx_http_autocert_shared_read_certificate(cf, amcf, &sh->kv)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (password
        && ngx_http_autocert_shared_read_password(cf,
                                                  &amcf->shared_password_file,
                                                  &sh->kv)
           != NGX_OK)
    {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "cannot use the \"autocert_shared_store_password_file\"");
        return NGX_ERROR;
    }

    if (amcf->enabled_servers == 0) {
        return NGX_OK;
    }

    path = (char *) sh->key_file.data;

    if (sh->key_default) {
        rc = ngx_http_autocert_shared_find_key(cf, &amcf->path, &sh->key_file);

        if (rc == NGX_DECLINED) {
            if (ngx_test_config) {
                ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                              "autocert: shared store key file \"%s\" does not "
                              "exist yet and will be made at start", path);

            } else if (ngx_http_autocert_shared_has_old_key(cf->cycle,
                                                            &sh->key_file))
            {
                ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                              "autocert: loaded default shared store key file "
                              "\"%s\" is missing; restore it before reloading",
                              path);
                return NGX_ERROR;
            }

            return NGX_OK;
        }

        if (rc != NGX_OK) {
            return NGX_ERROR;
        }
    }

    if (ngx_autocert_seal_read_keys(path, &sh->keys, cf->log) != NGX_OK) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "cannot use the key file of \"autocert_shared_store\"");
        return NGX_ERROR;
    }

    return NGX_OK;
}


static char *
ngx_http_autocert_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;
    ngx_http_autocert_srv_conf_t   *amain;

    /*
     * M4: the CA knobs (ca/ca_certificate/eab_*) are now MAIN+SRV scope and
     * live in srv_conf.ca_conf. Their defaulting + validation (default CA,
     * ca_certificate abspath, EAB both-or-neither) moved to
     * ngx_http_autocert_resolve_ca_conf(), run per effective server ca_conf in
     * postconfig. init_main_conf keeps only the genuinely instance-wide knobs
     * below, and applies an http{} autocert_staging before servers inherit it.
     */
    amain = ngx_http_conf_get_module_srv_conf(cf, ngx_http_autocert_module);
    if (ngx_http_autocert_apply_staging(cf, amain) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    /* User spec: 7d default (industry-safer 30d noted but honoring request). */
    ngx_conf_init_value(amcf->renew_before, 7 * 24 * 60 * 60);

    /*
     * Clamp renew_before to a sane upper bound. The renewal window is also at
     * most a third of each certificate's lifetime, but a stored certificate
     * with unusable dates keeps renew_before as is. No real deployment renews
     * more than ~89d ahead (Let's Encrypt certs live 90d). Reject rather than
     * silently clamp so a fat-fingered value is obvious.
     */
    if (amcf->renew_before <= 0 || amcf->renew_before > 89 * 24 * 60 * 60) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert_renew_before must be > 0 and <= 89d");
        return NGX_CONF_ERROR;
    }

    /*
     * autolabel GC: default 7d idle TTL for runtime registry nodes. Live hosts
     * are refreshed by the consumer's periodic ensure() (label re-discovery
     * sweeps run at container-event cadence, far under 7d) and by the driver's
     * own set_state() on renewal, so only genuinely de-labelled hosts age out.
     * 0 = off (learned hosts persist forever — the pre-TTL behavior; the cap
     * wedge is then back on the table, so it is opt-out, not the default).
     * No lower clamp: sub-minute values are meaningless in production but the
     * e2e suite needs them to exercise eviction without waiting days.
     */
    ngx_conf_init_value(amcf->runtime_ttl, 7 * 24 * 60 * 60);

    /*
     * Default 64 loads/worker/second. A load is one slot (one key type) of a
     * cache entry: open + fstat + up to 1 MB read + PEM parse, order-of-100us
     * each. 64 bounds the handshake-path disk work a worker can be made to do
     * to a small fraction of a second. The budget is only ever charged by a
     * name whose entry has NOT been refreshed this second, so serving a cached
     * cert again within the same second charges nothing; a refresh costs one
     * unit per enabled key type, so a cold start clears in one second only
     * when names x key types fit the general share (3/4 of the limit: 48
     * names with one key type, 24 with two).
     * A worker with more configured names than one second's budget can
     * refresh serves the bootstrap certificate for not-yet-warmed names after
     * start or reload (a fresh worker's cache is empty, same as cold start)
     * until each name's first load is admitted. Under sustained traffic above
     * the budget the names warmed first spend the general share again every
     * second, so a late name can stay deferred while that traffic lasts. The
     * README row of autocert_handshake_load_limit says when to raise it.
     */
    ngx_conf_init_uint_value(amcf->handshake_load_limit, 64);

    /*
     * autocert_profile is emitted verbatim into the newOrder JSON, so restrict
     * it to the safe token charset [A-Za-z0-9._-] at config load. This both
     * guarantees no JSON-injection into the order payload and matches the shape
     * of CA-defined profile names (e.g. Let's Encrypt "shortlived", "classic").
     * "" is fine: the field is then omitted entirely. Unset (data NULL) also
     * lets the order flow choose "shortlived" for an IP name.
     */
    if (!ngx_autocert_profile_token_valid(&amcf->profile)) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert_profile \"%V\" contains an invalid "
                      "character (allowed: A-Z a-z 0-9 . _ -)",
                      &amcf->profile);
        return NGX_CONF_ERROR;
    }

    ngx_conf_init_value(amcf->pqc_account_rollover, 0);
#if (NGX_AUTOCERT_EXPERIMENTAL)
    if (ngx_http_autocert_check_pqc_opts(cf, amcf) != NGX_OK) {
        return NGX_CONF_ERROR;
    }
#endif

    if (amcf->key_types == NGX_CONF_UNSET_PTR) {
        ngx_uint_t  *kt;

        amcf->key_types = ngx_array_create(cf->pool, 1, sizeof(ngx_uint_t));
        if (amcf->key_types == NULL) {
            return NGX_CONF_ERROR;
        }
        kt = ngx_array_push(amcf->key_types);
        if (kt == NULL) {
            return NGX_CONF_ERROR;
        }
        *kt = NGX_HTTP_AUTOCERT_KEY_P384;
        amcf->key_type_default = 1;
    }
    amcf->key_type = *(ngx_uint_t *) amcf->key_types->elts;   /* element 0 */
    ngx_conf_init_uint_value(amcf->store, NGX_HTTP_AUTOCERT_STORE_SECURE);
    /* An unset challenge depends on the listeners: see postconfig. */

    if (amcf->path.data == NULL) {
        ngx_str_set(&amcf->path, NGX_HTTP_AUTOCERT_DEFAULT_PATH);
        amcf->path_default = 1;
    }

    /*
     * M7: make the store path absolute relative to the directory of
     * nginx.conf, NOT the process CWD. The helper (account.key) and the serve
     * path (cert store) both read it; the helper's CWD is undefined, so a
     * relative path would resolve differently between config-time and the
     * helper. ngx_conf_full_name prepends that directory when the path is not
     * already absolute. (Folds the M6b residual.)
     */
    if (ngx_conf_full_name(cf->cycle, &amcf->path, 1) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    ngx_conf_init_value(amcf->resolver_timeout, 30);
    ngx_conf_init_value(amcf->dns_propagation_delay, 10);   /* M16 dns-01 */
    ngx_conf_init_value(amcf->dns_hook_timeout, 30);        /* M16 hook exec */

    /*
     * ngx_autocert_sec_to_msec_clamped() silently caps any resolver_timeout
     * over 3600s to 3600000ms at runtime, so a value beyond that is never
     * unsafe -- just nonsensical (a DNS lookup to reach the CA does not need
     * an hour). Unlike dns_hook_timeout (a silently-broken 0 timeout) this
     * has no runtime failure mode, only a confusing gap between the
     * configured and effective value, so reject at config load rather than
     * runtime-warn: matches autocert_renew_before's severity for the same
     * "fat-fingered value, make it obvious now" reasoning above.
     */
    if (amcf->resolver_timeout > NGX_AUTOCERT_TIMECONV_CAP_SEC) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "autocert_resolver_timeout must be <= 3600s");
        return NGX_CONF_ERROR;
    }

    if (ngx_http_autocert_check_dns_hooks(cf, amcf) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    if (ngx_http_autocert_shared_check(cf, amcf) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    return ngx_http_autocert_seed_ssl(cf);
}


/*
 * config orders us before ngx_http_ssl_module. Parsing has finished but native
 * server configs have not merged. Seed both arrays together to create a TLS
 * context without loading native identities, including inherited identities.
 * The http template is still available to native TLS servers.
 */
static char *
ngx_http_autocert_seed_ssl(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t    *cmcf;
    ngx_http_core_srv_conf_t    **cscfp;
    ngx_http_ssl_srv_conf_t      *parent, *sscf;
    ngx_http_autocert_srv_conf_t *ascf, *amain;
    ngx_array_t                  *empty = NULL;
    ngx_flag_t                    load_parent_password = 0;
    ngx_flag_t                    enabled;
    ngx_uint_t                   s;

    amain = ngx_http_conf_get_module_srv_conf(cf, ngx_http_autocert_module);
    parent = ngx_http_conf_get_module_srv_conf(cf, ngx_http_ssl_module);
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;

    for (s = 0; s < cmcf->servers.nelts; s++) {
        ascf = cscfp[s]->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
        sscf = cscfp[s]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

        enabled = ascf->enable == NGX_CONF_UNSET ? amain->enable : ascf->enable;
        ascf->tls_managed = enabled == 1
                           && ngx_http_autocert_tls_listens(cmcf, cscfp[s]);

        if (!ascf->tls_managed) {
            /* Native configuration validates the parent even if shadowed. */
            load_parent_password = 1;
            if (ascf->ssl_password_file.data != NULL) {
                sscf->passwords = ngx_ssl_read_password_file(
                    cf, &ascf->ssl_password_file);
                if (sscf->passwords == NULL) {
                    return NGX_CONF_ERROR;
                }
            }
            continue;
        }

        if (empty == NULL) {
            empty = ngx_array_create(cf->pool, 1, sizeof(ngx_str_t));
            if (empty == NULL) {
                return NGX_CONF_ERROR;
            }
        }

        if (ngx_autocert_ssl_precedence(cf, cscfp[s], sscf, parent,
                                      ascf, amain, empty) != NGX_OK)
        {
            return NGX_CONF_ERROR;
        }
    }

    if ((load_parent_password || empty == NULL)
        && amain->ssl_password_file.data != NULL)
    {
        parent->passwords = ngx_ssl_read_password_file(cf,
                                                    &amain->ssl_password_file);
        if (parent->passwords == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    return NGX_CONF_OK;
}


/* Whether nginx's ssl module will want a certificate from this server. */
static ngx_uint_t
ngx_http_autocert_tls_listens(ngx_http_core_main_conf_t *cmcf,
    ngx_http_core_srv_conf_t *cscf)
{
    ngx_uint_t                  p, a, s;
    ngx_http_conf_port_t       *port;
    ngx_http_conf_addr_t       *addr;
    ngx_http_core_srv_conf_t  **cscfp;

    if (cmcf->ports == NULL) {
        return 0;
    }

    port = cmcf->ports->elts;
    for (p = 0; p < cmcf->ports->nelts; p++) {
        addr = port[p].addrs.elts;
        for (a = 0; a < port[p].addrs.nelts; a++) {
            if (!addr[a].opt.ssl && !addr[a].opt.quic) {
                continue;
            }

            cscfp = addr[a].servers.elts;
            for (s = 0; s < addr[a].servers.nelts; s++) {
                if (cscfp[s] == cscf) {
                    return 1;
                }
            }
        }
    }

    return 0;
}


static void *
ngx_http_autocert_create_srv_conf(ngx_conf_t *cf)
{
    ngx_http_autocert_srv_conf_t  *ascf;

    ascf = ngx_pcalloc(cf->pool, sizeof(ngx_http_autocert_srv_conf_t));
    if (ascf == NULL) {
        return NULL;
    }

    /* ascf->email is zeroed by pcalloc */
    ascf->enable = NGX_CONF_UNSET;
    ascf->pqc_mode = NGX_CONF_UNSET_UINT;

    /* pcalloc leaves the CA strings unset. */
    ascf->old_staging = NGX_CONF_UNSET;

    /* D5: UNSET_PTR so merge can tell "no autocert_wildcard here" from "empty".
     */
    ascf->wildcards = NGX_CONF_UNSET_PTR;

    return ascf;
}


static char *
ngx_http_autocert_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_autocert_srv_conf_t  *prev = parent;
    ngx_http_autocert_srv_conf_t  *conf = child;

    /* A server{} setting overrides the http{} global; otherwise inherit. */
    ngx_conf_merge_value(conf->enable, prev->enable, 0);
    ngx_conf_merge_str_value(conf->email, prev->email, "");
    ngx_conf_merge_uint_value(conf->pqc_mode, prev->pqc_mode,
                              NGX_AUTOCERT_PQC_AUTO);

    /* An autocert_staging of this server counts as its autocert_ca below. A
     * server without autocert is not checked. */
    if (conf->enable == 1
        && ngx_http_autocert_apply_staging(cf, conf) != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    /*
     * M4 CA-config inheritance. The trust bundles (ca_certificate and
     * issuance_certificate), the EAB key-id + HMAC and the account key are
     * CA-BOUND: they inherit from the http{} default ONLY when the server does
     * not set autocert_ca. Setting it suppresses inheritance even if the
     * effective CA is unchanged. Such a server must set its trust, EAB and
     * account key values explicitly.
     *
     * Strings use a raw data==NULL inherit (NOT ngx_conf_merge_str_value) so
     * the "unset" signal survives into postconfig's resolve step.
     */
    if (conf->ca_conf.ca.data == NULL) {
        conf->ca_conf.ca = prev->ca_conf.ca;

        if (conf->ca_conf.ca_certificate.data == NULL) {
            conf->ca_conf.ca_certificate = prev->ca_conf.ca_certificate;
        }
        if (conf->ca_conf.issuance_certificate.data == NULL) {
            conf->ca_conf.issuance_certificate =
                prev->ca_conf.issuance_certificate;
        }
        if (conf->ca_conf.eab_kid.data == NULL) {
            conf->ca_conf.eab_kid = prev->ca_conf.eab_kid;
        }
        if (conf->ca_conf.eab_hmac_key.data == NULL) {
            conf->ca_conf.eab_hmac_key = prev->ca_conf.eab_hmac_key;
        }
        if (conf->ca_conf.account_key.data == NULL) {
            conf->ca_conf.account_key = prev->ca_conf.account_key;
        }
    }

    /*
     * D5 wildcard inheritance: http{}-level autocert_wildcard is inherited by
     * every vhost; a server{} that declares its own gets the http{} set too
     * (concatenated). A server with none simply inherits the http{} pointer
     * (read-only). Duplicates across the two scopes are harmless — postconfig
     * dedups by name when adding to the issuance set.
     */
    if (conf->wildcards == NGX_CONF_UNSET_PTR) {
        conf->wildcards = prev->wildcards;

    } else if (prev->wildcards != NGX_CONF_UNSET_PTR) {
        ngx_str_t   *pw = prev->wildcards->elts;
        ngx_str_t   *w;
        ngx_uint_t   i;

        for (i = 0; i < prev->wildcards->nelts; i++) {
            w = ngx_array_push(conf->wildcards);
            if (w == NULL) {
                return NGX_CONF_ERROR;
            }
            *w = pw[i];
        }
    }

    return NGX_CONF_OK;
}


static ngx_http_autocert_ca_preset_t *
ngx_http_autocert_find_ca(ngx_str_t *name)
{
    ngx_http_autocert_ca_preset_t  *p;

    for (p = ngx_http_autocert_ca_presets; p->name.len != 0; p++) {
        if (name->len == p->name.len
            && ngx_strncmp(name->data, p->name.data, name->len) == 0)
        {
            return p;
        }
    }

    return NULL;
}


static char *
ngx_http_autocert_warn_staging(ngx_conf_t *cf, void *post, void *data)
{
    ngx_flag_t  *on = data;

    if (*on) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
            "the \"autocert_staging\" directive is deprecated, use "
            "\"autocert_ca letsencrypt-staging;\" instead");

    } else {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
            "the \"autocert_staging\" directive is deprecated, remove it, or "
            "use \"autocert_ca letsencrypt;\" to override a CA set in http");
    }

    return NGX_CONF_OK;
}


/* Turn the deprecated autocert_staging of one block into its autocert_ca. */
static ngx_int_t
ngx_http_autocert_apply_staging(ngx_conf_t *cf,
    ngx_http_autocert_srv_conf_t *ascf)
{
    if (ascf->old_staging == NGX_CONF_UNSET) {
        return NGX_OK;
    }

    if (ascf->ca_conf.ca.data != NULL) {
        if (ascf->old_staging) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "\"autocert_staging\" and \"autocert_ca\" are mutually "
                "exclusive");
            return NGX_ERROR;
        }

        return NGX_OK;
    }

    if (ascf->old_staging) {
        ngx_str_set(&ascf->ca_conf.ca, "letsencrypt-staging");

    } else {
        ngx_str_set(&ascf->ca_conf.ca, "letsencrypt");
    }

    return NGX_OK;
}


/*
 * Turn autocert_ca (URL, CA name or unset) into the directory URL.
 * require_eab is off for the http{} default, because a server may add the EAB
 * credentials there.
 */
static ngx_int_t
ngx_http_autocert_select_ca(ngx_conf_t *cf, ngx_autocert_ca_conf_t *cac,
    ngx_uint_t require_eab)
{
    ngx_http_autocert_ca_preset_t  *preset;

    if (cac->ca.data == NULL) {
        ngx_str_set(&cac->ca, NGX_HTTP_AUTOCERT_DEFAULT_CA);
        return NGX_OK;
    }

    preset = ngx_http_autocert_find_ca(&cac->ca);

    if (preset == NULL) {
        if (ngx_strnstr(cac->ca.data, "://", cac->ca.len) == NULL) {
            ngx_str_t  url = ngx_autocert_acme_log_url(cf->pool, &cac->ca);

            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "unknown CA \"%V\" in \"autocert_ca\": use a directory "
                "URL, \"letsencrypt\", \"letsencrypt-staging\", "
                "\"google\", \"google-staging\" or \"magnolia\"",
                &url);
            return NGX_ERROR;
        }

        return NGX_OK;
    }

    if (require_eab && preset->eab
        && (cac->eab_kid.data == NULL || cac->eab_hmac_key.data == NULL))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "CA \"%V\" requires External Account Binding: set "
            "\"autocert_eab_kid\" and \"autocert_eab_hmac_key\"",
            &preset->name);
        return NGX_ERROR;
    }

    cac->ca = preset->url;

    /* The name, not the URL, selects Magnolia's origin policy and account. */
    if (preset->magnolia) {
        cac->staging = NGX_AUTOCERT_STAGING_MAGNOLIA;
    }

    return NGX_OK;
}


/*
 * M4: default + validate one server's effective CA config, in place. Mirrors
 * the logic that lived in init_main_conf when the CA knobs were http{}-global:
 * CA selection (see above), ca_certificate made absolute (the worker-0 driver
 * loads it with a plain OpenSSL call from an undefined CWD), and EAB
 * key-id<->HMAC both-or-neither. Run per distinct effective server ca_conf in
 * postconfig, before grouping names.
 */
static ngx_int_t
ngx_http_autocert_resolve_ca_conf(ngx_conf_t *cf, ngx_autocert_ca_conf_t *cac,
    ngx_uint_t require_eab)
{
    if (ngx_http_autocert_select_ca(cf, cac, require_eab) != NGX_OK) {
        return NGX_ERROR;
    }

    if (cac->ca_certificate.len != 0
        && ngx_conf_full_name(cf->cycle, &cac->ca_certificate, 1) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (cac->issuance_certificate.len != 0
        && ngx_conf_full_name(cf->cycle, &cac->issuance_certificate, 1)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* EAB: a key-id without an HMAC key (or vice versa) is meaningless and
     * would silently fall back to an unbound newAccount the CA rejects, so
     * fail config rather than surprise the operator at registration time.
     * Presence is "directive given" (data != NULL after str_slot); an explicit
     * empty value ("") is given-but-useless and must also fail. */
    if ((cac->eab_kid.data != NULL) != (cac->eab_hmac_key.data != NULL)
        || (cac->eab_kid.data != NULL
            && (cac->eab_kid.len == 0 || cac->eab_hmac_key.len == 0)))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "\"autocert_eab_kid\" and \"autocert_eab_hmac_key\" must both be "
            "set (non-empty) or both absent");
        return NGX_ERROR;
    }

    if (cac->account_key.data != NULL) {
        if (cac->account_key.len == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"autocert_account_key\" must not be empty");
            return NGX_ERROR;
        }

        if (ngx_conf_full_name(cf->cycle, &cac->account_key, 1) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


/*
 * M4: the CA a given server issues against — its own merged ca_conf. Each
 * server's ca_conf was folded from the http{} default in merge_srv_conf and
 * resolved (defaulted + validated) by the caller before this is used to key the
 * ca_list group. This is the single seam that turns one CA group into many:
 * servers with distinct effective CA URLs now land in distinct ca_list entries.
 */
static ngx_autocert_ca_conf_t *
ngx_http_autocert_effective_ca(ngx_http_autocert_main_conf_t *amcf,
    ngx_http_autocert_srv_conf_t *ascf)
{
    (void) amcf;
    return &ascf->ca_conf;
}


static const char *
ngx_http_autocert_pqc_reason(ngx_autocert_pqc_status_e status)
{
    /* The name list must cover every status. */
    typedef char  covered[NGX_AUTOCERT_PQC_NO_THREADS + 1
                          == NGX_AUTOCERT_PQC_NREASONS ? 1 : -1];
    (void) sizeof(covered);

    return ngx_autocert_pqc_reason_name(status);
}


/* The key exchange part of a start-up notice. */
static const char *
ngx_http_autocert_pqc_key_text(ngx_autocert_pqc_status_e status)
{
    switch (status) {

    case NGX_AUTOCERT_PQC_HYBRID_GROUPS:
        return "TLS 1.3 prefers the post-quantum hybrid key exchange "
               "X25519MLKEM768";

    case NGX_AUTOCERT_PQC_DISABLED:
        return "key exchange unchanged";

    case NGX_AUTOCERT_PQC_OPERATOR_GROUPS:
        return "key exchange unchanged, as ssl_ecdh_curve or "
               "ssl_conf_command sets the groups";

    case NGX_AUTOCERT_PQC_OPENSSL_CONF_GROUPS:
        return "key exchange unchanged, as openssl.cnf sets the groups "
               "(\"autocert_pqc hybrid\" replaces them)";

    case NGX_AUTOCERT_PQC_TLS13_DISABLED:
        return "key exchange unchanged, as TLS 1.3 is disabled and "
               "X25519MLKEM768 needs it";

    case NGX_AUTOCERT_PQC_NO_ALGORITHMS:
        return "key exchange unchanged, as the OpenSSL library offers no "
               "X25519MLKEM768";

    case NGX_AUTOCERT_PQC_NO_EARLY_SNI:
        return "key exchange unchanged, as this server lacks the "
               "ClientHello hook (nginx 1.29.2+ or Angie 1.12.0+)";

    default:
        return "key exchange unchanged, as there is no TLS context";
    }
}


/* The certificate part of a start-up notice: what is ordered and why. */
static const char *
ngx_http_autocert_pqc_cert_text(ngx_autocert_pqc_status_e status)
{
    switch (status) {

    case NGX_AUTOCERT_PQC_ORDER_CONFIGURED:
        return "autocert_pqc_profile names this CA, so ML-DSA "
               "(post-quantum) certificates can be ordered besides classical "
               "ones (see the CA group line)";

    case NGX_AUTOCERT_PQC_NOT_IMPLEMENTED:
        return "classical (RSA or ECDSA) certificates are ordered, as the "
               "module orders no post-quantum certificates from "
               "Let's Encrypt";

    case NGX_AUTOCERT_PQC_NO_THREADS:
        return "classical (RSA or ECDSA) certificates are ordered, as "
               "post-quantum orders need a server built with threads";

    case NGX_AUTOCERT_PQC_NO_ALGORITHMS:
        return "classical (RSA or ECDSA) certificates are ordered, as the "
               "OpenSSL library lacks ML-KEM or ML-DSA";

    case NGX_AUTOCERT_PQC_CUSTOM_CA:
        return "classical (RSA or ECDSA) certificates are ordered, as this "
               "CA is not set up for post-quantum orders";

    case NGX_AUTOCERT_PQC_CLASSIC_PROFILE:
        return "classical (RSA or ECDSA) certificates are ordered, as "
               "autocert_profile is set";

    default:
        return "classical (RSA or ECDSA) certificates are ordered, as "
               "autocert_pqc is off or require";
    }
}


#if (NGX_THREADS)
static ngx_int_t
ngx_http_autocert_reserve_keygen_pool(ngx_conf_t *cf, ngx_uint_t flag)
{
    ngx_http_autocert_main_conf_t  *amcf;

    amcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_autocert_module);

    if (amcf->keygen_pool_flags & flag) {
        return NGX_OK;
    }

    /*
     * Angie initializes core thread pools before HTTP postconfiguration.
     * Reserve the pool once parsing has seen both autocert on and a keygen
     * option that uses it. Effective policy is resolved later. Core supplies
     * the sizing or uses a thread_pool directive on either side of http{}.
     *
     * A single-process reload must not add the pool: nginx would not start
     * it, but would still destroy it on exit and crash.
     */
    amcf->keygen_pool_flags |= flag;
    if (amcf->keygen_pool_flags
        == (NGX_AUTOCERT_POOL_ENABLED | NGX_AUTOCERT_POOL_NEEDED)
        && !(ngx_process == NGX_PROCESS_SINGLE
             && ngx_http_autocert_single_started)
        && ngx_thread_pool_add(cf, NULL) == NULL)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}
#endif


static char *
ngx_http_autocert_pqc_prefer_hybrid(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    return "is replaced by \"autocert_pqc hybrid;\"";
}


#if !(NGX_AUTOCERT_EXPERIMENTAL)
static char *
ngx_http_autocert_experimental(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    return "is experimental: build the module with AUTOCERT_EXPERIMENTAL=1 "
           "to use it";
}
#else
static char *
ngx_http_autocert_pqc_profile(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;
    ngx_str_t                    *value = cf->args->elts;
    const ngx_autocert_mldsa_t   *alg;
    ngx_url_t                     url;
    ngx_int_t                     port;
    size_t                        n;
    u_char                        ch, *p, *host, *last;

    (void) cmd;

    if (amcf->pqc_directory.data != NULL) {
        return "is duplicate";
    }

    if (value[1].len <= sizeof("https://") - 1
        || ngx_memcmp(value[1].data, "https://", sizeof("https://") - 1) != 0)
    {
        return "requires an exact HTTPS directory URL";
    }

    ngx_memzero(&url, sizeof(ngx_url_t));
    url.url.data = value[1].data + sizeof("https://") - 1;
    url.url.len = value[1].len - (sizeof("https://") - 1);
    url.default_port = 443;
    url.uri_part = 1;
    url.no_resolve = 1;

    /*
     * ngx_parse_url() reads "unix:PORT/path" as a socket path and refuses a
     * long one, although "unix" is a host name here. Only the port and URI
     * are used, so parse it with the first byte of the host removed.
     */
    if (url.url.len > 5
        && ngx_strncasecmp(url.url.data, (u_char *) "unix:", 5) == 0)
    {
        for (n = 5; n < url.url.len && url.url.data[n] != '/'; n++) {
            /* void */
        }

        port = ngx_atoi(url.url.data + 5, n - 5);
        if (port >= 1 && port <= 65535) {
            url.url.data++;
            url.url.len--;
        }
    }

    if (ngx_parse_url(cf->pool, &url) != NGX_OK
        || (url.uri.len != 0 && url.uri.data[0] != '/'))
    {
        return "requires an exact HTTPS directory URL";
    }

    for (n = 0; n < value[1].len; n++) {
        ch = value[1].data[n];
        if (ch < 0x21 || ch == 0x7f) {
            return "requires an exact HTTPS directory URL";
        }
    }

    /*
     * ngx_parse_url() also takes a unix socket and a user name, which the
     * ACME client cannot use; a fragment is no part of a request. "unix:443"
     * is a host with that name.
     */
    host = value[1].data + sizeof("https://") - 1;
    last = value[1].data + value[1].len;

    for (p = host; p < last && *p != '/' && *p != '?' && *p != '@'; p++) {
        /* void */
    }

    port = url.family == AF_UNIX ? ngx_atoi(host + 5, p - host - 5) : 0;

    if ((p < last && *p == '@')
        || ngx_strlchr(host, last, '#') != NULL
        || (url.family == AF_UNIX && (port < 1 || port > 65535)))
    {
        return "requires a directory URL without \"unix:\" socket, "
               "user name or fragment";
    }

    if (value[2].len == 0 || value[2].len > 64) {
        return "requires a nonempty profile token of at most 64 bytes";
    }

    if (!ngx_autocert_profile_token_valid(&value[2])) {
        return "contains an invalid profile character";
    }

    alg = ngx_autocert_mldsa_by_name(value[3].data, value[3].len);
    if (alg == NULL) {
        return "supports only ML-DSA-44 and ML-DSA-65";
    }

#if (NGX_THREADS)
    if (ngx_http_autocert_reserve_keygen_pool(cf, NGX_AUTOCERT_POOL_NEEDED)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }
#endif

    amcf->pqc_directory = value[1];
    amcf->pqc_profile = value[2];
    amcf->pqc_alg = alg;
    return NGX_CONF_OK;
}


/*
 * autocert_pqc_mtc_ca <file> [landmarks=<file> subtrees=<file>]:
 * MTC CA anchors and optional landmark trust for a PQ Merkle Tree Certificate.
 */
static char *
ngx_http_autocert_pqc_mtc_ca(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;
    ngx_str_t                    *value = cf->args->elts;
    ngx_str_t                    *path;
    size_t                        prefix;
    ngx_uint_t                    i;

    (void) cmd;

    if (amcf->pqc_mtc_ca.data != NULL) {
        return "is duplicate";
    }

    if (value[1].len == 0) {
        return "requires a nonempty file name";
    }

    for (i = 2; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "landmarks=",
                        sizeof("landmarks=") - 1) == 0)
        {
            path = &amcf->pqc_mtc_landmarks;
            prefix = sizeof("landmarks=") - 1;

        } else if (ngx_strncmp(value[i].data, "subtrees=",
                               sizeof("subtrees=") - 1) == 0)
        {
            path = &amcf->pqc_mtc_subtrees;
            prefix = sizeof("subtrees=") - 1;

        } else {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid parameter \"%V\"", &value[i]);
            return NGX_CONF_ERROR;
        }

        if (path->data != NULL || value[i].len == prefix) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "duplicate or empty parameter \"%V\"",
                               &value[i]);
            return NGX_CONF_ERROR;
        }

        path->data = value[i].data + prefix;
        path->len = value[i].len - prefix;
    }

    if ((amcf->pqc_mtc_landmarks.len == 0)
        != (amcf->pqc_mtc_subtrees.len == 0))
    {
        return "requires landmarks= and subtrees= together";
    }

    amcf->pqc_mtc_ca = value[1];
    return NGX_CONF_OK;
}
#endif


/* Probe the actual HTTP context without changing it. The standalone
 * capability probe is also linked without libssl by the Windows tests. */
static int
ngx_http_autocert_has_groups(SSL_CTX *ctx, const char *groups)
{
    SSL         *ssl;
    int          marked, supported;
    const char  *reason;

    marked = ERR_set_mark();

    ssl = SSL_new(ctx);
    if (ssl == NULL) {
        reason = ERR_reason_error_string(ERR_peek_last_error());
        ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                      "autocert: SSL_new() failed (%s), TLS groups \"%s\" not "
                      "probed, taken as not offered",
                      reason != NULL ? reason : "no reason", groups);
    }

    supported = ssl != NULL
                && SSL_set1_groups_list(ssl, groups) == 1;
    SSL_free(ssl);

    if (marked) {
        ERR_pop_to_mark();
    } else {
        ERR_clear_error();
    }

    return supported;
}


/* What a ClientHello says about the groups of its SSL_CTX. */
typedef struct {
    u_char    groups[512];
    size_t    groups_len;
    size_t    key_share_len;
} ngx_http_autocert_hello_groups_t;


static void
ngx_http_autocert_read_hello(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    ngx_http_autocert_hello_groups_t  *hello = arg;

    size_t         n;
    ngx_uint_t     type;
    const u_char  *p, *last;

    (void) version;
    (void) ssl;

    p = buf;

    if (!write_p || content_type != SSL3_RT_HANDSHAKE || len < 39
        || p[0] != SSL3_MT_CLIENT_HELLO)
    {
        return;
    }

    /* Skip the header, version, random, session ID, ciphers, compression
     * and the length of the extension block. OpenSSL just wrote these. */
    last = p + len;
    p += 38;
    p += 1 + p[0];

    if (last - p < 2) {
        return;
    }

    p += 2 + ((size_t) p[0] << 8 | p[1]);

    if (last - p < 1) {
        return;
    }

    p += 1 + p[0] + 2;

    while (last - p >= 4) {
        type = (ngx_uint_t) p[0] << 8 | p[1];
        n = (size_t) p[2] << 8 | p[3];
        p += 4;

        if (n > (size_t) (last - p)) {
            return;
        }

        if (type == TLSEXT_TYPE_supported_groups
            && n <= sizeof(hello->groups))
        {
            ngx_memcpy(hello->groups, p, n);
            hello->groups_len = n;

        } else if (type == TLSEXT_TYPE_key_share) {
            hello->key_share_len = n;
        }

        p += n;
    }
}


/* Write a ClientHello to memory with the groups of ctx, or with "groups". */
static ngx_int_t
ngx_http_autocert_probe_hello(SSL_CTX *ctx, const char *groups,
    ngx_http_autocert_hello_groups_t *hello)
{
    BIO  *rbio, *wbio;
    SSL  *ssl;

    ngx_memzero(hello, sizeof(ngx_http_autocert_hello_groups_t));

    ssl = SSL_new(ctx);
    if (ssl == NULL) {
        return NGX_ERROR;
    }

    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());

    if (rbio == NULL || wbio == NULL) {
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        return NGX_ERROR;
    }

    SSL_set_bio(ssl, rbio, wbio);

    if (groups == NULL || SSL_set1_groups_list(ssl, groups) == 1) {
        SSL_set_msg_callback(ssl, ngx_http_autocert_read_hello);
        SSL_set_msg_callback_arg(ssl, hello);

        /* No peer answers, so this always stops after the ClientHello. */
        (void) SSL_connect(ssl);
    }

    SSL_free(ssl);

    return hello->groups_len != 0 && hello->key_share_len != 0
           ? NGX_OK : NGX_ERROR;
}


/* OpenSSL has no getter for configured groups. A new context has the groups
 * of openssl.cnf, if any: compare its ClientHello with one for the built-in
 * list. Returns 1 as well if that fails, as replacing them would lose them. */
static ngx_flag_t
ngx_http_autocert_openssl_conf_groups(void)
{
    int                                marked;
    SSL_CTX                           *ctx;
    ngx_flag_t                         changed;
    ngx_http_autocert_hello_groups_t   own, builtin;

    marked = ERR_set_mark();
    changed = 1;

    ctx = SSL_CTX_new(TLS_method());

    if (ctx != NULL) {
        /* Other openssl.cnf settings must not hide a group. */
        SSL_CTX_set_security_level(ctx, 0);
        SSL_CTX_clear_options(ctx, SSL_OP_NO_TLSv1_2|SSL_OP_NO_TLSv1_3);

        if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1
            && SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1
            && ngx_http_autocert_probe_hello(ctx, NULL, &own) == NGX_OK
            && ngx_http_autocert_probe_hello(ctx, "DEFAULT", &builtin)
               == NGX_OK)
        {
            changed = own.groups_len != builtin.groups_len
                      || own.key_share_len != builtin.key_share_len
                      || ngx_memcmp(own.groups, builtin.groups,
                                    own.groups_len) != 0;
        }

        SSL_CTX_free(ctx);
    }

    if (marked) {
        ERR_pop_to_mark();
    } else {
        ERR_clear_error();
    }

    return changed;
}


static ngx_autocert_pqc_status_e
ngx_http_autocert_pqc_tls(ngx_http_ssl_srv_conf_t *sscf, ngx_uint_t mode)
{
    SSL_CTX     *ctx;
    long         min_version, max_version;
    const char  *groups;

    ctx = sscf->ssl.ctx;
    if (ctx == NULL) {
        return NGX_AUTOCERT_PQC_NO_TLS_CONTEXT;
    }

    if (mode != NGX_AUTOCERT_PQC_AUTO
        && ngx_http_autocert_pqc_operator_groups(&sscf->ecdh_curve,
                                                 sscf->conf_commands))
    {
        return NGX_AUTOCERT_PQC_OPERATOR_GROUPS;
    }

    min_version = SSL_CTX_get_min_proto_version(ctx);
    max_version = SSL_CTX_get_max_proto_version(ctx);

    if ((SSL_CTX_get_options(ctx) & SSL_OP_NO_TLSv1_3) != 0
        || min_version > TLS1_3_VERSION
        || (max_version != 0 && max_version < TLS1_3_VERSION))
    {
        return NGX_AUTOCERT_PQC_TLS13_DISABLED;
    }

    groups = mode == NGX_AUTOCERT_PQC_REQUIRE
             ? NGX_AUTOCERT_REQUIRE_GROUPS : NGX_AUTOCERT_HYBRID_GROUPS;

    if (!ngx_http_autocert_has_groups(ctx, groups)) {
        return NGX_AUTOCERT_PQC_NO_ALGORITHMS;
    }

#if (NGX_AUTOCERT_HAVE_EARLY_SNI)
    return NGX_AUTOCERT_PQC_HYBRID_GROUPS;
#else
    return NGX_AUTOCERT_PQC_NO_EARLY_SNI;
#endif
}


static ngx_autocert_pqc_status_e
ngx_http_autocert_pqc_acme(ngx_http_autocert_main_conf_t *amcf,
    ngx_autocert_ca_conf_t *cac, const ngx_autocert_tls_caps_t *caps)
{
    static const ngx_str_t  known[] = {
        ngx_string(NGX_HTTP_AUTOCERT_DEFAULT_CA),
        ngx_string(NGX_HTTP_AUTOCERT_STAGING_CA)
    };
    ngx_uint_t              i;

    if (amcf->pqc_directory.len != 0 && amcf->pqc_directory.len == cac->ca.len
        && ngx_memcmp(amcf->pqc_directory.data, cac->ca.data, cac->ca.len) == 0)
    {
#if (NGX_THREADS)
        return (caps->mldsa & amcf->pqc_alg->bit) != 0
               ? NGX_AUTOCERT_PQC_ORDER_CONFIGURED
               : NGX_AUTOCERT_PQC_NO_ALGORITHMS;
#else
        return NGX_AUTOCERT_PQC_NO_THREADS;
#endif
    }

    if (amcf->profile.len != 0) {
        return NGX_AUTOCERT_PQC_CLASSIC_PROFILE;
    }

    for (i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
        if (cac->ca.len == known[i].len
            && ngx_strncmp(cac->ca.data, known[i].data, known[i].len) == 0)
        {
            /* A familiar directory is not proof of PQ-capable issuance. */
            return (caps->mlkem == 0 || caps->mldsa == 0)
                   ? NGX_AUTOCERT_PQC_NO_ALGORITHMS
                   : NGX_AUTOCERT_PQC_NOT_IMPLEMENTED;
        }
    }

    return NGX_AUTOCERT_PQC_CUSTOM_CA;
}


static ngx_int_t ngx_http_autocert_listen_text(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf, ngx_http_core_srv_conf_t *cscf,
    ngx_str_t *text);


/*
 * One notice per server block, at notice level.  Blocks with the same name,
 * listen addresses and result log once.
 */
static ngx_int_t
ngx_http_autocert_pqc_notice(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_http_autocert_srv_conf_t *ascf,
    ngx_http_core_srv_conf_t *cscf)
{
    static const char  prefix[] =
        "autocert: pqc server \"%V\" (autocert_pqc %s): %s; %s; "
        "associated CA: \"%V\"; certificate choice: %s; "
        "configured certificate types: ";
    static const char  suffix[] =
        "; runtime certificate availability: not observed; "
        "active certificate: not observed; listens on %V";

    size_t                      len;
    u_char                     *p;
    ngx_str_t                   ca, listen, text, *seen;
    const char                 *key, *cert, *mode, *choice, *pq_type;
    ngx_uint_t                 *kt, i;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    if (ngx_http_autocert_listen_text(cf, cmcf, cscf, &listen) != NGX_OK) {
        return NGX_ERROR;
    }

    mode = ngx_autocert_pqc_mode_name(
               ngx_autocert_pqc_mode_index(ascf->pqc_mode));

    if (ascf->pqc_mode == NGX_AUTOCERT_PQC_OFF) {
        key = ngx_http_autocert_pqc_key_text(NGX_AUTOCERT_PQC_DISABLED);
        cert = ngx_http_autocert_pqc_cert_text(NGX_AUTOCERT_PQC_DISABLED);
        choice = "compatible classical certificate";

    } else {
        key = ngx_http_autocert_pqc_key_text(ascf->pqc_tls);
        cert = ngx_http_autocert_pqc_cert_text(ascf->pqc_acme);
        choice = "strongest compatible available post-quantum certificate, "
                 "with classical fallback";
    }

    ca = ngx_autocert_acme_log_url(cf->pool, &ascf->ca_conf.ca);
    pq_type = ascf->pqc_acme == NGX_AUTOCERT_PQC_ORDER_CONFIGURED
              ? amcf->pqc_alg->name : NULL;
    kt = amcf->key_types->elts;
    len = sizeof(prefix) + sizeof(suffix) + cscf->server_name.len + listen.len
          + ca.len + ngx_strlen(mode) + ngx_strlen(key) + ngx_strlen(cert)
          + ngx_strlen(choice);

    for (i = 0; i < amcf->key_types->nelts; i++) {
        len += sizeof(", ECDSA ()")
               + ngx_strlen(ngx_http_autocert_key_type_names[kt[i]]);
    }

    if (pq_type != NULL) {
        len += ngx_strlen(pq_type) + sizeof(",  (CA profile)");
    }

    text.data = ngx_pnalloc(cf->pool, len);
    if (text.data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_snprintf(text.data, len, prefix, &cscf->server_name, mode, key,
                     cert, &ca, choice);
    for (i = 0; i < amcf->key_types->nelts; i++) {
        p = ngx_slprintf(p, text.data + len, "%s%s (%s)",
                         i == 0 ? "" : ", ",
                         ngx_http_autocert_keytype_is_rsa(kt[i])
                         ? "RSA" : "ECDSA",
                         ngx_http_autocert_key_type_names[kt[i]]);
    }

    if (pq_type != NULL) {
        p = ngx_slprintf(p, text.data + len, ", %s (CA profile)", pq_type);
    }

    p = ngx_slprintf(p, text.data + len, suffix, &listen);
    text.len = p - text.data;

    if (amcf->pqc_notices == NULL) {
        amcf->pqc_notices = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
        if (amcf->pqc_notices == NULL) {
            return NGX_ERROR;
        }
    }

    seen = amcf->pqc_notices->elts;
    for (i = 0; i < amcf->pqc_notices->nelts; i++) {
        if (seen[i].len == text.len
            && ngx_memcmp(seen[i].data, text.data, text.len) == 0)
        {
            return NGX_OK;
        }
    }

    seen = ngx_array_push(amcf->pqc_notices);
    if (seen == NULL) {
        return NGX_ERROR;
    }
    *seen = text;

    ngx_log_error(NGX_LOG_NOTICE, cf->log, 0, "%V, server at %s:%ui", &text,
                  cscf->file_name ? cscf->file_name : (u_char *) "(unknown)",
                  cscf->line);

    return NGX_OK;
}


static ngx_int_t
ngx_http_autocert_resolve_pqc(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_http_autocert_srv_conf_t *ascf,
    ngx_http_core_srv_conf_t *cscf, ngx_autocert_tls_caps_t *caps,
    ngx_flag_t *probed, ngx_flag_t *conf_groups)
{
    ngx_uint_t                missing;
    ngx_http_ssl_srv_conf_t  *sscf;

    if (ascf->pqc_mode == NGX_AUTOCERT_PQC_OFF) {
        return ngx_http_autocert_pqc_notice(cf, amcf, ascf, cscf);
    }

    if (!*probed) {
        /* nginx and autocert use the default OpenSSL library context. Fetch
         * using its existing provider policy without changing it. */
        ngx_autocert_tls_probe(NULL, NULL, caps);
        *probed = 1;
    }

    sscf = cscf->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
    ascf->pqc_tls = ngx_http_autocert_pqc_tls(sscf, ascf->pqc_mode);

    /* The default keeps groups set in openssl.cnf, "hybrid" replaces them. */
    if (ascf->pqc_mode == NGX_AUTOCERT_PQC_AUTO
        && ascf->pqc_tls == NGX_AUTOCERT_PQC_HYBRID_GROUPS)
    {
        if (*conf_groups == NGX_CONF_UNSET) {
            *conf_groups = ngx_http_autocert_openssl_conf_groups();
        }

        if (*conf_groups) {
            ascf->pqc_tls = NGX_AUTOCERT_PQC_OPENSSL_CONF_GROUPS;
        }
    }

    ascf->pqc_acme = ngx_http_autocert_pqc_acme(amcf, &ascf->ca_conf, caps);

    /* The PQ order profile of this CA cannot work without its algorithm, and
     * account rollover always makes an ML-DSA-65 key. */
    if (amcf->pqc_directory.len != 0
        && amcf->pqc_directory.len == ascf->ca_conf.ca.len
        && ngx_memcmp(amcf->pqc_directory.data, ascf->ca_conf.ca.data,
                      ascf->ca_conf.ca.len) == 0
        && (!(caps->mldsa & amcf->pqc_alg->bit)
            || (amcf->pqc_account_rollover
                && !(caps->mldsa & NGX_AUTOCERT_MLDSA_65))))
    {
        missing = !(caps->mldsa & amcf->pqc_alg->bit);
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%s\" needs %s, which %s does not offer",
                           missing ? "autocert_pqc_profile"
                                   : "autocert_pqc_account_rollover",
                           missing ? amcf->pqc_alg->name : "ML-DSA-65",
                           OpenSSL_version(OPENSSL_VERSION));
        return NGX_ERROR;
    }

    if (ascf->pqc_mode == NGX_AUTOCERT_PQC_REQUIRE) {
#if (NGX_AUTOCERT_REQUIRE_TEST)
        if (ascf->pqc_tls == NGX_AUTOCERT_PQC_HYBRID_GROUPS) {
#if (NGX_AUTOCERT_REQUIRE_LANDMARK_TEST)
            const char *test_policy = "key exchange and landmark or standalone "
                "authentication for full managed HTTP TLS handshakes over TCP";
#elif (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
            const char *test_policy = "key exchange and standalone "
                "authentication for full managed HTTP TLS handshakes over TCP";
#else
            const char *test_policy = "key exchange only";
#endif

            /* The ClientHello callback limits each connection routed here
             * to TLS 1.3 and the strict hybrid groups. */
            ascf->pqc_tls = NGX_AUTOCERT_PQC_REQUIRE_GROUPS;
            amcf->pqc_require = 1;
            ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                          "autocert: pqc server \"%V\" mode=require tls=%s "
                          "acme=%s(%s): test build enforces %s",
                          &cscf->server_name,
                          ngx_http_autocert_pqc_reason(ascf->pqc_tls),
                          ascf->pqc_acme == NGX_AUTOCERT_PQC_ORDER_CONFIGURED
                          ? "candidate" : "classic",
                          ngx_http_autocert_pqc_reason(ascf->pqc_acme),
                          test_policy);
            return NGX_OK;
        }
#endif
        /* Detecting algorithms and APIs cannot enforce either peer policy.
         * In particular, do not let an inherited or shared TLS context, a
         * static credential, or an ACME account admit a classical fallback. */
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "\"autocert_pqc require\" cannot be enforced for server \"%V\" "
            "(TLS: %s, ACME: %s): strict PQC is not implemented",
            &cscf->server_name, ngx_http_autocert_pqc_reason(ascf->pqc_tls),
            ngx_http_autocert_pqc_reason(ascf->pqc_acme));
        return NGX_ERROR;
    }

    if (ascf->pqc_tls == NGX_AUTOCERT_PQC_HYBRID_GROUPS) {
        amcf->pqc_groups |= ascf->pqc_mode;
    }

    /* Not an error: a backend without the group keeps its own groups. */
    if (ascf->pqc_mode == NGX_AUTOCERT_PQC_HYBRID
        && ascf->pqc_tls == NGX_AUTOCERT_PQC_NO_ALGORITHMS)
    {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "\"autocert_pqc hybrid\" has no effect for server "
                           "\"%V\": %s does not offer X25519MLKEM768",
                           &cscf->server_name,
                           OpenSSL_version(OPENSSL_VERSION));
    }

    return ngx_http_autocert_pqc_notice(cf, amcf, ascf, cscf);
}


/* Only the Magnolia preset changes the origin policy for a given URL. */
static ngx_uint_t
ngx_http_autocert_same_ca_group(ngx_autocert_ca_conf_t *a,
    ngx_autocert_ca_conf_t *b)
{
    return (a->staging == NGX_AUTOCERT_STAGING_MAGNOLIA)
           == (b->staging == NGX_AUTOCERT_STAGING_MAGNOLIA)
           && a->ca.len == b->ca.len
           && ngx_strncmp(a->ca.data, b->ca.data, a->ca.len) == 0;
}


static void
ngx_http_autocert_pqc_group_policy(ngx_array_t *groups, ngx_array_t *servers)
{
    ngx_http_core_srv_conf_t     **cscfp = servers->elts;
    ngx_autocert_ca_entry_t       *entries = groups->elts;
    ngx_http_autocert_srv_conf_t  *ascf;
    ngx_uint_t                     s, n, mode;

    /* Managed TLS vhosts may add no name but still contribute policy to an
     * existing group. Do not create a group or revalidate its account here. */
    for (s = 0; s < servers->nelts; s++) {
        ascf = cscfp[s]->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
        if (!ascf->tls_managed) {
            continue;
        }

        for (n = 0; n < groups->nelts; n++) {
            if (!ngx_http_autocert_same_ca_group(&entries[n].ca_conf,
                                                &ascf->ca_conf))
            {
                continue;
            }

            /* HYBRID differs from AUTO only in the served TLS groups. */
            mode = ascf->pqc_mode == NGX_AUTOCERT_PQC_HYBRID
                   ? NGX_AUTOCERT_PQC_AUTO : ascf->pqc_mode;

            /* An off vhost must not hide the shared auto fallback reason. */
            entries[n].pqc_modes |= mode;
            if (mode == NGX_AUTOCERT_PQC_AUTO) {
                entries[n].pqc_acme = ascf->pqc_acme;
            }
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
            if (mode == NGX_AUTOCERT_PQC_REQUIRE
                && entries[n].pqc_acme == NGX_AUTOCERT_PQC_DISABLED)
            {
                entries[n].pqc_acme = ascf->pqc_acme;
            }
#endif
            break;
        }
    }
}


/* Load a PEM trust file the way the ACME client and the order do later. */
static ngx_int_t
ngx_http_autocert_check_trust(ngx_conf_t *cf, const char *directive,
    ngx_str_t *file)
{
    X509_STORE  *store;

    if (file->len == 0) {
        return NGX_OK;
    }

    store = X509_STORE_new();
    if (store == NULL) {
        ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0, "X509_STORE_new() failed");
        return NGX_ERROR;
    }

    if (X509_STORE_load_locations(store, (char *) file->data, NULL) != 1) {
        ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0,
                      "cannot load \"%V\" from \"%s\"", file, directive);
        X509_STORE_free(store);
        return NGX_ERROR;
    }

    /* A successful load may leave entries in the error queue. */
    ERR_clear_error();
    X509_STORE_free(store);
    return NGX_OK;
}


/* Reject at load what the ACME client would refuse on every attempt. */
static ngx_int_t
ngx_http_autocert_check_ca(ngx_conf_t *cf, ngx_autocert_ca_conf_t *cac)
{
    ngx_int_t  rc;
    ngx_str_t  key, scheme = ngx_string("https://");

    if (cac->ca.len <= scheme.len
        || ngx_strncasecmp(cac->ca.data, scheme.data, scheme.len) != 0)
    {
        ngx_str_t  url = ngx_autocert_acme_log_url(cf->pool, &cac->ca);

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"autocert_ca\" requires an https:// URL, not "
                           "\"%V\"", &url);
        return NGX_ERROR;
    }

    if (cac->eab_hmac_key.len != 0) {
        rc = ngx_http_autocert_base64url_decode(cf->temp_pool,
                                                &cac->eab_hmac_key, &key);
        if (rc != NGX_OK) {
            /* Never log the value: it is a secret. */
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"autocert_eab_hmac_key\" is not valid "
                               "base64url without padding");
            return NGX_ERROR;
        }

        ngx_http_autocert_cleanse(&key);
    }

    if (ngx_http_autocert_check_trust(cf, "autocert_ca_trusted_certificate",
                                      &cac->ca_certificate)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    return ngx_http_autocert_check_trust(cf,
                                         "autocert_ca_issuance_certificate",
                                         &cac->issuance_certificate);
}


/* Drop the account keys that ngx_http_autocert_load_account_key() read. */
static void
ngx_http_autocert_free_account_keys(void *data)
{
    ngx_array_t              *ca_list = data;
    ngx_autocert_ca_entry_t  *e;
    ngx_uint_t                i;

    e = ca_list->elts;
    for (i = 0; i < ca_list->nelts; i++) {
        ngx_autocert_account_free_pem(&e[i].account_pem);
    }
}


/* Read the operator's account key now: the worker user may not read it. */
static ngx_int_t
ngx_http_autocert_load_account_key(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_ca_entry_t *e)
{
    ngx_int_t   rc;
    ngx_str_t  *path = &e->ca_conf.account_key;

    if (path->len == 0) {
        return NGX_OK;
    }

    if (amcf->pqc_account_rollover) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"autocert_account_key\" cannot be used with "
                           "\"autocert_pqc_account_rollover\", which replaces "
                           "the account key");
        return NGX_ERROR;
    }

    rc = ngx_autocert_account_read_file(path, &e->account_pem, cf->log);
    if (rc == NGX_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "cannot check \"%V\" from \"autocert_account_key\"",
                           path);
        return NGX_ERROR;
    }
    if (rc != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "cannot use \"%V\" from \"autocert_account_key\": "
                           "it must be an unencrypted P-256, P-384 or "
                           "ML-DSA-65 private key readable by and owned by "
                           "the user that starts nginx, with no group or "
                           "other permissions and no symlinks in its path",
                           path);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Find or create the entry for a CA group. Returns NULL on allocation failure,
 * unusable CA settings or conflicting settings within a group.
 */
static ngx_autocert_ca_entry_t *
ngx_http_autocert_ca_entry(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_ca_conf_t *cac)
{
    static const u_char       hex[] = "0123456789abcdef";
    ngx_autocert_ca_entry_t  *e;
    ngx_uint_t                i;
    size_t                    dir_len;
    u_char                   *dir;
    u_char                    md[SHA256_DIGEST_LENGTH];

    e = amcf->ca_list->elts;
    for (i = 0; i < amcf->ca_list->nelts; i++) {
        if (!ngx_http_autocert_same_ca_group(&e[i].ca_conf, cac)) {
            continue;
        }

        /*
         * Each group uses a single account, trust bundle, issuance anchor,
         * EAB credential and account key. Reject conflicting settings in the
         * same group.
         */
        /*
         * Compare lengths first, and only ngx_strncmp() when the shared length
         * is non-zero: an absent trust bundle / EAB field has data == NULL, and
         * ngx_strncmp(NULL, NULL, 0) is undefined C (strncmp with NULL args),
         * even though glibc happens to tolerate it.
         */
        if (e[i].ca_conf.ca_certificate.len != cac->ca_certificate.len
            || (cac->ca_certificate.len != 0
                && ngx_strncmp(e[i].ca_conf.ca_certificate.data,
                               cac->ca_certificate.data,
                               cac->ca_certificate.len) != 0)
            || e[i].ca_conf.issuance_certificate.len
               != cac->issuance_certificate.len
            || (cac->issuance_certificate.len != 0
                && ngx_strncmp(e[i].ca_conf.issuance_certificate.data,
                               cac->issuance_certificate.data,
                               cac->issuance_certificate.len) != 0)
            || e[i].ca_conf.eab_kid.len != cac->eab_kid.len
            || (cac->eab_kid.len != 0
                && ngx_strncmp(e[i].ca_conf.eab_kid.data, cac->eab_kid.data,
                               cac->eab_kid.len) != 0)
            || e[i].ca_conf.eab_hmac_key.len != cac->eab_hmac_key.len
            || (cac->eab_hmac_key.len != 0
                && ngx_strncmp(e[i].ca_conf.eab_hmac_key.data,
                               cac->eab_hmac_key.data,
                               cac->eab_hmac_key.len) != 0)
            || e[i].ca_conf.account_key.len != cac->account_key.len
            || (cac->account_key.len != 0
                && ngx_strncmp(e[i].ca_conf.account_key.data,
                               cac->account_key.data,
                               cac->account_key.len) != 0))
        {
            ngx_str_t  url = ngx_autocert_acme_log_url(cf->pool, &cac->ca);

            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "autocert: CA \"%V\" is configured with conflicting "
                "\"autocert_ca_trusted_certificate\" / "
                "\"autocert_ca_issuance_certificate\" / \"autocert_eab_*\" / "
                "\"autocert_account_key\" across servers; one CA group must "
                "use one trust bundle, one issuance anchor, one EAB credential "
                "and one account key", &url);
            return NULL;
        }

        return &e[i];
    }

    if (ngx_http_autocert_check_ca(cf, cac) != NGX_OK) {
        return NULL;
    }

    e = ngx_array_push(amcf->ca_list);
    if (e == NULL) {
        return NULL;
    }
    ngx_memzero(e, sizeof(ngx_autocert_ca_entry_t));
    e->ca_conf = *cac;
    e->names = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
    if (e->names == NULL) {
        return NULL;
    }

    if (ngx_http_autocert_load_account_key(cf, amcf, e) != NGX_OK) {
        return NULL;
    }

    /* Prefix only the new preset's account directory so explicit URLs keep
     * their existing paths and never share rollover state with the preset. */
    if (SHA256(cac->ca.data, cac->ca.len, md) == NULL) {
        ngx_str_t  url = ngx_autocert_acme_log_url(cf->pool, &cac->ca);

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "autocert: SHA256() failed hashing CA URL \"%V\"",
                           &url);
        return NULL;
    }
    dir = e->account_dir;
    if (cac->staging == NGX_AUTOCERT_STAGING_MAGNOLIA) {
        dir = ngx_cpymem(dir, NGX_AUTOCERT_CA_MAGNOLIA_PREFIX,
                         sizeof(NGX_AUTOCERT_CA_MAGNOLIA_PREFIX) - 1);
    }

    for (i = 0; i < NGX_AUTOCERT_CA_HASH_HEX / 2; i++) {
        *dir++ = hex[md[i] >> 4];
        *dir++ = hex[md[i] & 0xf];
    }
    *dir = '\0';
    dir_len = dir - e->account_dir;

    /*
     * Per-group account key: <path>/accounts/<account_dir>/account.key.
     * amcf->path is already absolute here (init_main_conf ran first). The
     * driver mkdir's the dirs + migrates the old flat <path>/account.key at
     * runtime.
     */
    {
        u_char  *p;
        size_t   len;

        len = amcf->path.len + sizeof("/accounts/") - 1
              + dir_len + sizeof("/account.key") - 1;
        p = ngx_pnalloc(cf->pool, len + 1);
        if (p == NULL) {
            return NULL;
        }
        e->account_key_path.data = p;
        e->account_key_path.len = len;
        p = ngx_cpymem(p, amcf->path.data, amcf->path.len);
        p = ngx_cpymem(p, "/accounts/", sizeof("/accounts/") - 1);
        p = ngx_cpymem(p, e->account_dir, dir_len);
        p = ngx_cpymem(p, "/account.key", sizeof("/account.key") - 1);
        *p = '\0';
    }

    return e;
}

/*
 * Bind a vhost's account contact to its CA group. First non-empty email in the
 * group wins (becomes the CA's newAccount contact); a second, DIFFERENT
 * non-empty email for the SAME CA is a config error — one CA has one account,
 * so one contact. An empty vhost email never overrides an already-set group
 * contact.
 */
static ngx_int_t
ngx_http_autocert_bind_ca_email(ngx_conf_t *cf, ngx_autocert_ca_entry_t *ce,
    ngx_str_t *email)
{
    if (email->len == 0) {
        return NGX_OK;
    }

    if (ce->email.len == 0) {
        ce->email = *email;
        return NGX_OK;
    }

    if (ce->email.len != email->len
        || ngx_strncmp(ce->email.data, email->data, email->len) != 0)
    {
        ngx_str_t  url = ngx_autocert_acme_log_url(cf->pool, &ce->ca_conf.ca);

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "autocert: CA \"%V\" is configured with conflicting account "
            "contacts across servers (\"%V\" vs \"%V\"); one CA uses one "
            "account and one contact", &url, &ce->email, email);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * D5: autocert_wildcard setter. Validates each arg is a sole-leading-label
 * wildcard ("*.example.com") and accumulates them on the scope's srv_conf
 * (lazily creating the array), so repeated directives and the MAIN+SRV merge
 * both append. dns-01-only is checked at postconfig (challenge isn't known
 * yet).
 */
static char *
ngx_http_autocert_wildcard(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_srv_conf_t  *ascf = conf;
    ngx_str_t                     *value = cf->args->elts;
    ngx_str_t                     *w;
    ngx_uint_t                      i;

    if (ascf->wildcards == NGX_CONF_UNSET_PTR) {
        ascf->wildcards = ngx_array_create(cf->pool, 2, sizeof(ngx_str_t));
        if (ascf->wildcards == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    for (i = 1; i < cf->args->nelts; i++) {
        if (!ngx_http_autocert_is_wildcard(&value[i])) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "autocert_wildcard: \"%V\" is not a leading-label wildcard "
                "(expected the form \"*.example.com\")", &value[i]);
            return NGX_CONF_ERROR;
        }

        w = ngx_array_push(ascf->wildcards);
        if (w == NULL) {
            return NGX_CONF_ERROR;
        }

        /* Store a lowercased copy. DNS names are case-insensitive, the SNI is
         * lowercased before the serve-path lookup, and the wildcard's on-disk
         * "_wildcard_.<rest>" segment must agree with that lookup — so a
         * mixed-case "*.Example.com" has to be normalized here or the issued
         * cert would never be found at handshake time. */
        w->len = value[i].len;
        w->data = ngx_pnalloc(cf->pool, value[i].len);
        if (w->data == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_strlow(w->data, value[i].data, value[i].len);
    }

    return NGX_CONF_OK;
}


/* D5: a sole, leading-label wildcard "*.rest" (the only wildcard ACME issues).
 * Beyond the shape gate, reject a malformed "rest" — empty labels (".."), a
 * leading or trailing dot, or any other '*'. Without this, garbage like
 * "*..example.com" would pass config, suppress a concrete name, and only fail
 * later at issuance, leaving that name with no certificate. (Codex LOW.)
 * The characters of "rest" are checked by ngx_autocert_dns_name_valid() in
 * ngx_http_autocert_add_name(). */
static ngx_int_t
ngx_http_autocert_is_wildcard(ngx_str_t *name)
{
    u_char  *p, *end;

    if (name->len < 3 || name->data[0] != '*' || name->data[1] != '.') {
        return 0;
    }

    end = name->data + name->len;

    /* "rest" starts at data+2; must be a non-empty name with no empty label
     * and no further '*'. One label is allowed: a private CA may issue
     * "*.lan". data[1] is the separating '.', so the byte at data+2 must not
     * be another '.' (that would be a leading empty label). */
    if (name->data[2] == '.' || end[-1] == '.') {
        return 0; /* leading/trailing empty label */
    }

    for (p = name->data + 2; p < end; p++) {
        if (*p == '*') {
            return 0; /* only the leading-label '*' */
        }
        if (*p == '.' && p[1] == '.') {
            return 0; /* consecutive dots = empty label */
        }
    }

    return 1;
}


/*
 * D5: is `name` a single-label subdomain of one of the wildcards? i.e. exactly
 * "<label>.<rest>" (one non-empty leading label, no embedded dot) where
 * "*.<rest>" is declared. Mirrors the RFC 6125 one-label fold the serve path
 * uses, so a name suppressed here is exactly one the wildcard cert will serve.
 * The apex (rest itself) and multi-label names are NOT covered.
 */
static ngx_int_t
ngx_http_autocert_name_covered(ngx_str_t *name, ngx_array_t *wildcards)
{
    ngx_str_t   *wc = wildcards->elts;
    ngx_uint_t   i;
    u_char      *dot;
    size_t       rest_len;
    u_char      *rest;

    /* A wildcard name is never "covered" by a wildcard — only concrete names
     * are suppressed. (Without this, "*.example.com" would match the wildcard
     * "*.example.com" via the rest-compare below and get routed through the
     * wrong path; a wildcard server_name must keep its own server_name flow.)
     */
    if (name->len != 0 && name->data[0] == '*') {
        return 0;
    }

    dot = ngx_strlchr(name->data, name->data + name->len, '.');
    if (dot == NULL || dot == name->data || dot + 1 >= name->data + name->len) {
        return 0; /* no label, empty label, or trailing dot */
    }

    rest = dot + 1;
    rest_len = (size_t) (name->data + name->len - rest);

    for (i = 0; i < wildcards->nelts; i++) {
        /* wc[i] is "*.X" (validated, lowercased); compare X to the part after
         * the 1st dot, case-insensitively (server_name may be mixed case). */
        if (wc[i].len - 2 == rest_len
            && ngx_strncasecmp(wc[i].data + 2, rest, rest_len) == 0)
        {
            return 1;
        }
    }

    return 0;
}

#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)

/* Add the PQC mode of a server that uses names[i] of this CA group. The new
 * name of a group is always the last one. */
static ngx_int_t
ngx_http_autocert_add_name_mode(ngx_conf_t *cf, ngx_autocert_ca_entry_t *ce,
    ngx_uint_t i, ngx_uint_t mode)
{
    ngx_uint_t  *modes;

    if (ce->pqc_name_modes == NULL) {
        ce->pqc_name_modes = ngx_array_create(cf->pool, 4, sizeof(ngx_uint_t));
        if (ce->pqc_name_modes == NULL) {
            return NGX_ERROR;
        }
    }

    if (i == ce->pqc_name_modes->nelts) {
        modes = ngx_array_push(ce->pqc_name_modes);
        if (modes == NULL) {
            return NGX_ERROR;
        }
        *modes = 0;
    }

    modes = ce->pqc_name_modes->elts;
    modes[i] |= mode;

    return NGX_OK;
}

#endif


/*
 * D5: add one issuable name to the global set + its CA group (the per-name body
 * lifted out of postconfig so both the server_name loop and the
 * autocert_wildcard loop share it). Dedups against amcf->names; a name already
 * claimed by a different CA is an emerg (one name = one cert = one CA); a
 * same-CA dup still routes through ca_entry so its trust/EAB-conflict gate +
 * email bind run.
 */
static ngx_int_t
ngx_http_autocert_add_name(ngx_conf_t *cf, ngx_http_autocert_main_conf_t *amcf,
    ngx_autocert_ca_conf_t *cac, ngx_http_core_srv_conf_t *cscf,
    ngx_str_t name)
{
    ngx_uint_t                    i;
    ngx_autocert_ca_entry_t      *ce;
    ngx_str_t                    *slot;
    ngx_http_autocert_srv_conf_t *ascf;
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    ngx_uint_t                    mode;
    ngx_http_ssl_srv_conf_t      *sscf;
#endif

    ascf = cscf->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    sscf = cscf->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
    mode = ascf->pqc_mode;
    if (!ascf->tls_managed
        || (sscf->reject_handshake && mode != NGX_AUTOCERT_PQC_REQUIRE))
    {
        mode = 0;
    }
#endif

    /*
     * Config-time LDH gate (audit MINOR): server_name/autocert_wildcard values
     * land verbatim, unescaped, in the ACME newOrder JSON
     * (ngx_autocert_order_new_order) and as a filesystem path segment
     * (ngx_autocert_fs_segment / the serve-path lookup). Reject anything that
     * is neither a valid IP identifier nor a legal LDH hostname (or the sole
     * leading-label wildcard already shape-checked above) HERE, at parse time,
     * so nginx -t catches it instead of the malformed value only surfacing
     * later as a rejected/garbled ACME order. A punycode label ("xn--...") is
     * plain LDH and is accepted unchanged; not decoded or IDNA-validated here.
     */
    if (ngx_autocert_str_is_ip(&name, NULL) == 0
        && !ngx_autocert_dns_name_valid(&name))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "autocert: \"%V\" is not a valid DNS name or IP address "
            "(bad or oversized LDH label, illegal character, or leading/"
            "trailing hyphen)", &name);
        return NGX_ERROR;
    }

    /* Dedup: the same name may appear across vhosts. */
    for (i = 0; i < amcf->names->nelts; i++) {
        ngx_str_t  *e = &((ngx_str_t *) amcf->names->elts)[i];

        if (e->len == name.len
            && ngx_strncmp(e->data, name.data, name.len) == 0)
        {
            break;
        }
    }

    if (i < amcf->names->nelts) {
        /*
         * The name is already claimed by an earlier vhost. There is ONE stored
         * certificate per name, so it must resolve to ONE CA. If this vhost
         * pins it to a DIFFERENT CA than the one that first claimed it, that is
         * an ambiguous config (which CA signs the single cert?) — reject at
         * parse rather than silently keeping the first CA (Codex M5 LOW). Same
         * CA = the harmless dup we skip.
         */
        ngx_autocert_ca_entry_t  *owner = NULL;
        ngx_uint_t                k, m;
        ngx_str_t                 a, b;

        ce = amcf->ca_list->elts;
        for (k = 0; k < amcf->ca_list->nelts && owner == NULL; k++) {
            ngx_str_t  *gn = ce[k].names->elts;
            for (m = 0; m < ce[k].names->nelts; m++) {
                if (gn[m].len == name.len
                    && ngx_strncmp(gn[m].data, name.data, name.len) == 0)
                {
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
                    if (ngx_http_autocert_add_name_mode(cf, &ce[k], m, mode)
                        != NGX_OK)
                    {
                        return NGX_ERROR;
                    }
#endif
                    owner = &ce[k];
                    break;
                }
            }
        }

        if (owner != NULL
            && !ngx_http_autocert_same_ca_group(&owner->ca_conf, cac))
        {
            if (owner->ca_conf.ca.len == cac->ca.len
                && ngx_strncmp(owner->ca_conf.ca.data, cac->ca.data,
                               cac->ca.len) == 0)
            {
                a = ngx_autocert_acme_log_url(cf->pool, &cac->ca);

                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "autocert: server name \"%V\" is claimed by two vhosts "
                    "with different origin policies for CA \"%V\"",
                    &name, &a);
                return NGX_ERROR;
            }

            a = ngx_autocert_acme_log_url(cf->pool, &owner->ca_conf.ca);
            b = ngx_autocert_acme_log_url(cf->pool, &cac->ca);

            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "autocert: server name \"%V\" is claimed by two vhosts "
                "with different CAs (\"%V\" vs \"%V\"); one name issues "
                "one certificate from one CA — pin it to a single CA",
                &name, &a, &b);
            return NGX_ERROR;
        }

        /* Dup name, same CA URL: this vhost adds no new name, but it must still
         * pass the SAME trust/EAB-conflict gate a name-contributing vhost does
         * (ngx_http_autocert_ca_entry rejects a same-URL group reconfigured
         * with a different ca_certificate/EAB), and its `autocert_contact`
         * binds to the CA group's contact. Route through ca_entry so the dup
         * path can't bypass that validation; the entry already exists so no
         * group grows. */
        if (owner != NULL) {
            ngx_autocert_ca_entry_t  *grp;

            grp = ngx_http_autocert_ca_entry(cf, amcf, cac);
            if (grp == NULL) {
                return NGX_ERROR;
            }
            if (ngx_http_autocert_bind_ca_email(cf, grp, &ascf->email)
                != NGX_OK)
            {
                return NGX_ERROR;
            }
        }

        return NGX_OK;
    }

    slot = ngx_array_push(amcf->names);
    if (slot == NULL) {
        return NGX_ERROR;
    }

    *slot = name;

    /* M2: first-wins by CA — a new global name also joins the group of the CA
     * of the server that introduced it. Create the group lazily here (only now
     * is there a name for it) so no empty entry appears. ca_entry may grow
     * ca_list (realloc), so use the fresh `ce` at once — nothing else touches
     * ca_list before the push below. */
    ce = ngx_http_autocert_ca_entry(cf, amcf, cac);
    if (ce == NULL) {
        return NGX_ERROR;
    }
    if (ngx_http_autocert_bind_ca_email(cf, ce, &ascf->email) != NGX_OK) {
        return NGX_ERROR;
    }
    slot = ngx_array_push(ce->names);
    if (slot == NULL) {
        return NGX_ERROR;
    }
    *slot = name;

#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    return ngx_http_autocert_add_name_mode(cf, ce, ce->names->nelts - 1, mode);
#else
    return NGX_OK;
#endif
}


/* Does this listen address route to server cscf? */
static ngx_flag_t
ngx_http_autocert_addr_serves(ngx_http_conf_addr_t *addr,
    ngx_http_core_srv_conf_t *cscf)
{
    ngx_uint_t                  k;
    ngx_http_core_srv_conf_t  **srv;

    srv = addr->servers.elts;

    for (k = 0; k < addr->servers.nelts; k++) {
        if (srv[k] == cscf) {
            return 1;
        }
    }

    return 0;
}


/*
 * Join the listen addresses of server cscf, marking the ones it is the default
 * server for, from the http{} listen table (still unoptimized at postconfig).
 * Two passes: size, then copy into cf->temp_pool.
 */
static ngx_int_t
ngx_http_autocert_listen_text(ngx_conf_t *cf, ngx_http_core_main_conf_t *cmcf,
    ngx_http_core_srv_conf_t *cscf, ngx_str_t *text)
{
    size_t                 len;
    u_char                *p;
    ngx_uint_t             i, j, pass;
    ngx_http_conf_port_t  *port;
    ngx_http_conf_addr_t  *addr;

    len = 0;
    p = NULL;
    text->data = NULL;
    port = cmcf->ports ? cmcf->ports->elts : NULL;

    for (pass = 0; pass < 2 && port != NULL; pass++) {

        for (i = 0; i < cmcf->ports->nelts; i++) {
            addr = port[i].addrs.elts;

            for (j = 0; j < port[i].addrs.nelts; j++) {
                if (!ngx_http_autocert_addr_serves(&addr[j], cscf)) {
                    continue;
                }

                if (pass == 0) {
                    len += sizeof(", ") - 1 + addr[j].opt.addr_text.len
                           + sizeof(" default_server") - 1;
                    continue;
                }

                if (p != text->data) {
                    p = ngx_cpymem(p, ", ", 2);
                }

                p = ngx_cpymem(p, addr[j].opt.addr_text.data,
                               addr[j].opt.addr_text.len);

                if (addr[j].default_server == cscf) {
                    p = ngx_cpymem(p, " default_server",
                                   sizeof(" default_server") - 1);
                }
            }
        }

        if (pass == 0) {
            if (len == 0) {
                break;      /* serves no listen address: nothing to copy */
            }

            text->data = ngx_pnalloc(cf->temp_pool, len);
            if (text->data == NULL) {
                return NGX_ERROR;
            }

            p = text->data;
        }
    }

    if (text->data == NULL) {
        ngx_str_set(text, "(none)");

    } else {
        text->len = p - text->data;
    }

    return NGX_OK;
}


/* "_" and "" are nginx's catch-all placeholders, never certificate names. */
static ngx_flag_t
ngx_http_autocert_placeholder(ngx_str_t *name)
{
    return name->len == 0 || (name->len == 1 && name->data[0] == '_');
}


/*
 * The name loop skips the placeholders instead of failing the LDH gate and
 * counts them here (placeholders, of which underscores are "_"). Log one
 * NOTICE per server naming its listen addresses. A server that says
 * "autocert on" itself, whose server_name has at least one "_" but no name
 * that reaches add_name (issued == 0: only placeholders, regex, leading-dot
 * or non-dns-01 wildcard names), and that declares no autocert_wildcard is an
 * emerg: the operator asked for a certificate it cannot get, and "_" failed
 * the LDH gate before, so no config that loaded is broken. Only "" (also
 * nginx's default when server_name is absent) stays accepted there, as does
 * an inherited http{} enable, so runtime issuance for a catch-all gateway
 * keeps working.
 */
static ngx_int_t
ngx_http_autocert_catchall(ngx_conf_t *cf, ngx_http_core_main_conf_t *cmcf,
    ngx_http_core_srv_conf_t *cscf, ngx_http_autocert_srv_conf_t *ascf,
    ngx_uint_t placeholders, ngx_uint_t underscores, ngx_uint_t issued)
{
    u_char       *file;
    ngx_str_t     listen;
    ngx_array_t  *wc;

    if (placeholders == 0) {
        return NGX_OK;
    }

    file = cscf->file_name ? cscf->file_name : (u_char *) "(unknown)";
    wc = (ascf->wildcards == NGX_CONF_UNSET_PTR) ? NULL : ascf->wildcards;

    if (ascf->enable_local && underscores != 0
        && issued == 0
        && (wc == NULL || wc->nelts == 0))
    {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
            "autocert: \"autocert on\" is set in a server whose server_name "
            "includes \"_\" but has no name to issue (only placeholders, "
            "regex, leading-dot or non-dns-01 wildcard names); add a "
            "hostname or the listen IP address to server_name in %s:%ui",
            file, cscf->line);
        return NGX_ERROR;
    }

    if (ngx_http_autocert_listen_text(cf, cmcf, cscf, &listen) != NGX_OK) {
        return NGX_ERROR;
    }

    if (issued != 0) {
        ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
            "autocert: catch-all server_name \"_\" or \"\" gets no "
            "certificate (listen %V); the other names of this server are "
            "issued as usual in %s:%ui",
            &listen, file, cscf->line);
        return NGX_OK;
    }

    ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
        "autocert: catch-all server_name \"_\" or \"\" gets no certificate "
        "(listen %V); catch-all matching comes from \"listen ... "
        "default_server\", not from \"_\": add the listen IP address to "
        "server_name to issue an IP certificate for direct-IP clients "
        "without SNI, or a hostname for clients that send it in %s:%ui",
        &listen, file, cscf->line);

    return NGX_OK;
}


#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST && NGX_HTTP_V3)

static ngx_int_t
ngx_http_autocert_check_quic_policy(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf)
{
    ngx_uint_t                     i, j, k;
    ngx_http_conf_port_t          *port;
    ngx_http_conf_addr_t          *addr;
    ngx_http_core_srv_conf_t     **servers, *cscf;
    ngx_http_autocert_srv_conf_t  *ascf;

    if (cmcf->ports == NULL) {
        return NGX_OK;
    }

    /*
     * The unoptimized listen table separates TCP and UDP even on the same
     * port. Each QUIC address has its own vhosts, including shared listeners
     * whose default server may use a different policy.
     */
    port = cmcf->ports->elts;
    for (i = 0; i < cmcf->ports->nelts; i++) {
        addr = port[i].addrs.elts;
        for (j = 0; j < port[i].addrs.nelts; j++) {
            if (!addr[j].opt.quic) {
                continue;
            }

            servers = addr[j].servers.elts;
            for (k = 0; k < addr[j].servers.nelts; k++) {
                cscf = servers[k];
                ascf = cscf->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
                if (ascf->enable == 1
                    && ascf->pqc_mode == NGX_AUTOCERT_PQC_REQUIRE)
                {
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                        "\"autocert_pqc require\" cannot be enforced for "
                        "server \"%V\" on QUIC listener \"%V\"",
                        &cscf->server_name, &addr[j].opt.addr_text);
                    return NGX_ERROR;
                }
            }
        }
    }

    return NGX_OK;
}

#endif


/* Whether reaching some configured CA takes a DNS lookup. */
static ngx_uint_t
ngx_http_autocert_ca_needs_dns(ngx_array_t *ca_list)
{
    u_char                   *p, *last;
    ngx_str_t                 host, *url;
    ngx_uint_t                n;
    ngx_autocert_ca_entry_t  *entries;

    entries = ca_list->elts;

    for (n = 0; n < ca_list->nelts; n++) {
        url = &entries[n].ca_conf.ca;       /* validated https:// URL */

        p = url->data + sizeof("https://") - 1;
        last = url->data + url->len;

        if (p < last && *p == '[') {
            continue;                       /* IPv6 literal */
        }

        host.data = p;
        while (p < last && *p != ':' && *p != '/' && *p != '?') {
            p++;
        }
        host.len = p - host.data;

        if (ngx_autocert_str_is_ip(&host, NULL) == 0) {
            return 1;
        }
    }

    return 0;
}


#if (NGX_HTTP_AUTOCERT_READ_RESOLV)

/*
 * Collect up to NGX_AUTOCERT_RESOLVCONF_MAX_NS usable name servers from the
 * file at path into ns, in the form ngx_resolver_create() takes. *n stays 0
 * when the file is missing, unreadable or names none.
 */
static ngx_int_t
ngx_http_autocert_read_resolv_conf(ngx_conf_t *cf, ngx_str_t *path,
    ngx_str_t *ns, ngx_uint_t *n)
{
    int         family;
    u_char     *buf, *p, *last;
    size_t      size;
    ssize_t     rc;
    ngx_fd_t    fd;
    ngx_err_t   err;
    ngx_str_t   value;

    *n = 0;

    buf = ngx_palloc(cf->temp_pool, NGX_HTTP_AUTOCERT_RESOLV_CONF_MAX);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    /* nonblocking: opening a FIFO must not hang the config load */
    fd = ngx_open_file(path->data, NGX_FILE_RDONLY|NGX_FILE_NONBLOCK,
                       NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        ngx_log_error(NGX_LOG_WARN, cf->log, ngx_errno,
                      "autocert: no resolver is configured and \"%V\" cannot "
                      "be opened; set \"autocert_resolver\" or \"resolver\" "
                      "to reach the CA", path);
        return NGX_OK;
    }

    size = 0;
    err = 0;

    while (size < NGX_HTTP_AUTOCERT_RESOLV_CONF_MAX) {
        rc = ngx_read_fd(fd, buf + size,
                         NGX_HTTP_AUTOCERT_RESOLV_CONF_MAX - size);
        if (rc == -1) {
            err = ngx_errno;
            if (err == NGX_EINTR) {
                err = 0;
                continue;
            }
            break;
        }
        if (rc == 0) {
            break;
        }
        size += rc;
    }

    if (ngx_close_file(fd) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ALERT, cf->log, ngx_errno,
                      ngx_close_file_n " \"%V\" failed", path);
    }

    p = buf;
    last = buf + ((err == 0) ? size : 0);

    if (size == NGX_HTTP_AUTOCERT_RESOLV_CONF_MAX) {
        /* the last line may be cut off */
        while (last > buf && last[-1] != '\n') {
            last--;
        }
    }

    while (*n < NGX_AUTOCERT_RESOLVCONF_MAX_NS
           && ngx_autocert_resolvconf_next(&p, last, &value) == NGX_OK)
    {
        family = ngx_autocert_resolvconf_family(&value);

        if (family == 0) {
            ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                          "autocert: skipping unusable nameserver \"%V\" in "
                          "\"%V\"", &value, path);
            continue;
        }

        ns[*n].data = ngx_pnalloc(cf->pool, value.len + 3);
        if (ns[*n].data == NULL) {
            return NGX_ERROR;
        }
        ns[*n].len = ngx_sprintf(ns[*n].data,
                                 (family == AF_INET) ? "%V%Z" : "[%V]%Z",
                                 &value)
                     - ns[*n].data - 1;
        (*n)++;
    }

    if (*n == 0) {
        ngx_log_error(NGX_LOG_WARN, cf->log, err,
                      "autocert: no resolver is configured and \"%V\" has no "
                      "usable nameserver; set \"autocert_resolver\" or "
                      "\"resolver\" to reach the CA", path);
    }

    return NGX_OK;
}

#endif


/*
 * Without autocert_resolver and an http-level resolver, use the system's name
 * servers to look up the CA. Not finding any is a warning: the config still
 * loads and serves the certificates already in the store. On Angie 1.12 and
 * later the core does this, and "resolver off" is kept with the same warning.
 */
static ngx_int_t
ngx_http_autocert_default_resolver(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf)
{
#if (NGX_HTTP_AUTOCERT_READ_RESOLV)
    ngx_str_t            path, ns[NGX_AUTOCERT_RESOLVCONF_MAX_NS];
    ngx_uint_t           n;
#endif
    ngx_uint_t           ca_dns, store_dns;
    ngx_autocert_conf_t  acf;

    if (amcf->enabled_servers == 0) {
        return NGX_OK;
    }

    ca_dns = ngx_http_autocert_ca_needs_dns(amcf->ca_list);
    store_dns = amcf->shared != NULL && !amcf->shared->kv.unix_socket
                && ngx_autocert_str_is_ip(&amcf->shared->kv.host, NULL) == 0;

    if (!ca_dns && !store_dns) {
        return NGX_OK;
    }

    /* Applies the http-level resolver fallback the driver uses. */
    if (ngx_autocert_get_conf(cf->cycle, &acf) != NGX_OK) {
        return NGX_ERROR;
    }
    if (acf.resolver != NULL) {
        return NGX_OK;
    }

#if !(NGX_HTTP_AUTOCERT_READ_RESOLV)

    if (!store_dns) {
        ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                      "autocert: no resolver is configured; set "
                      "\"autocert_resolver\" or \"resolver\" to reach the CA");
    }

#else

    ngx_str_set(&path, NGX_HTTP_AUTOCERT_RESOLV_CONF);
    if (amcf->test_resolv_conf.len != 0) {
        path = amcf->test_resolv_conf;
    }

    if (ngx_http_autocert_read_resolv_conf(cf, &path, ns, &n) != NGX_OK) {
        return NGX_ERROR;
    }
    if (n != 0) {
        amcf->resolver = ngx_resolver_create(cf, ns, n);
        if (amcf->resolver == NULL) {
            return NGX_ERROR;
        }

        ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                      "autocert: no resolver is configured, using %ui "
                      "nameserver(s) from \"%V\"", n, &path);

        return NGX_OK;
    }

#endif

    /* unlike the CA, the store cannot be reached later without one */
    if (store_dns) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "no resolver for the shared store host \"%V\"",
                      &amcf->shared->kv.host);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* A server_name, for matching one name across several server blocks. */
typedef struct {
    ngx_str_t   name;
    ngx_uint_t  regex;
} ngx_http_autocert_sn_t;


/* A literal server_name of one listener, ".name" stored as "name". */
typedef struct {
    ngx_str_t                  name;
    ngx_uint_t                 order;
    /* the server the name hash gives it to; NULL if every entry conflicts */
    ngx_http_core_srv_conf_t  *server;
    /* listed as ".name" */
    ngx_uint_t                 dot;
} ngx_http_autocert_route_t;


#if (NGX_PCRE)
/* A regex server_name of one listener. */
typedef struct {
    ngx_regex_t               *regex;
    ngx_http_core_srv_conf_t  *server;
} ngx_http_autocert_route_re_t;
#endif


/*
 * The names of one listener. names and wild are sorted and unique; wild holds
 * the accepted wildcards as ".suffix" (leading) and "prefix." (trailing).
 */
typedef struct {
    ngx_http_autocert_route_t  *names;
    ngx_uint_t                  n;
    ngx_http_autocert_route_t  *wild;
    ngx_uint_t                  nwild;
#if (NGX_PCRE)
    ngx_array_t                 regex;
#endif
} ngx_http_autocert_routes_t;


static ngx_http_autocert_sn_t
ngx_http_autocert_sn(ngx_http_server_name_t *sn)
{
    ngx_http_autocert_sn_t  key;

    key.name = sn->name;
#if (NGX_PCRE)
    key.regex = (sn->regex != NULL);
#else
    key.regex = 0;
#endif

    return key;
}


static int ngx_libc_cdecl
ngx_http_autocert_sn_cmp(const void *one, const void *two)
{
    const ngx_http_autocert_sn_t  *a = one, *b = two;

    if (a->regex != b->regex) {
        return a->regex ? 1 : -1;
    }

    return (int) ngx_memn2cmp(a->name.data, b->name.data,
                              a->name.len, b->name.len);
}


/* An empty pool for one build of the core key tables. */
static ngx_int_t
ngx_http_autocert_scratch(ngx_conf_t *cf, ngx_pool_t **scratch)
{
    if (*scratch == NULL) {
        *scratch = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cf->log);
        return *scratch != NULL ? NGX_OK : NGX_ERROR;
    }

    ngx_reset_pool(*scratch);

    return NGX_OK;
}


#if (NGX_PCRE)
/* NGX_DECLINED is no match; NGX_ABORT an execution error, which is logged. */
static ngx_int_t
ngx_http_autocert_regex_match(ngx_conf_t *cf, ngx_regex_t *regex,
    ngx_str_t *host)
{
    ngx_int_t  rc;

    rc = ngx_regex_exec(regex, host, NULL, 0);
    if (rc >= 0) {
        return NGX_OK;
    }

    if (rc == NGX_REGEX_NO_MATCHED) {
        return NGX_DECLINED;
    }

    ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
        "autocert: " ngx_regex_exec_n " failed (%i) "
        "while selecting a server for reverse SNI \"%V\"", rc, host);

    return NGX_ABORT;
}
#endif


/*
 * The server of a listener that gets the handshake for this SNI, chosen as
 * nginx does it: the exact name, the longest leading wildcard, the longest
 * trailing one, the first matching regex, else the default server. The name
 * hashes are not built yet at configuration time. Register names with the core
 * key builder first: a conflict can discard an entire dot wildcard.
 * Return NGX_DECLINED if a regex execution error would abort the handshake.
 */
static ngx_int_t
ngx_http_autocert_sni_server(ngx_conf_t *cf, ngx_http_conf_addr_t *addr,
    ngx_str_t *host, ngx_pool_t **scratch, ngx_http_core_srv_conf_t **server)
{
    size_t                      len, head_len, tail_len;
    u_char                     *name;
    ngx_uint_t                  s, n;
    ngx_int_t                   rc;
    ngx_hash_keys_arrays_t      ha;
    ngx_http_server_name_t     *sn;
    ngx_http_core_srv_conf_t  **cscfp, *head, *tail;
#if (NGX_PCRE)
    ngx_flag_t                  has_regex = 0;
#endif

    /* The core builds virtual names only for shared listeners or captures. */
    if (addr->servers.nelts <= 1
#if (NGX_PCRE)
        && !addr->default_server->captures
#endif
       )
    {
        *server = addr->default_server;
        return NGX_OK;
    }

    /* The hash builder's allocations never leave this lookup. */
    if (ngx_http_autocert_scratch(cf, scratch) != NGX_OK) {
        return NGX_ERROR;
    }

    ngx_memzero(&ha, sizeof(ngx_hash_keys_arrays_t));
    ha.pool = *scratch;
    ha.temp_pool = *scratch;

    if (ngx_hash_keys_array_init(&ha, NGX_HASH_SMALL) != NGX_OK) {
        return NGX_ERROR;
    }

    head = NULL;
    tail = NULL;
    head_len = 0;
    tail_len = 0;

    cscfp = addr->servers.elts;
    for (s = 0; s < addr->servers.nelts; s++) {
        sn = cscfp[s]->server_names.elts;
        for (n = 0; n < cscfp[s]->server_names.nelts; n++) {

#if (NGX_PCRE)
            if (sn[n].regex != NULL) {
                has_regex = 1;
                continue;
            }
#endif

            rc = ngx_hash_add_key(&ha, &sn[n].name, sn[n].server,
                                  NGX_HASH_WILDCARD_KEY);
            if (rc == NGX_BUSY) {
                continue;
            }
            if (rc != NGX_OK) {
                return NGX_ERROR;
            }

            name = sn[n].name.data;
            len = sn[n].name.len;

            if (len == host->len
                && ngx_strncasecmp(name, host->data, len) == 0)
            {
                *server = cscfp[s];
                return NGX_OK;
            }

            /* ".name" is also the bare name. Of it and the exact name, nginx
             * keeps the first and ignores the other as conflicting. */
            if (len == host->len + 1 && name[0] == '.'
                && ngx_strncasecmp(name + 1, host->data, host->len) == 0)
            {
                *server = cscfp[s];
                return NGX_OK;
            }

            if (len > 2 && name[0] == '*' && name[1] == '.') {
                name++;
                len--;
            }

            if (len > 1 && name[0] == '.') {
                if (len > head_len && len < host->len
                    && ngx_strncasecmp(name, host->data + host->len - len, len)
                       == 0)
                {
                    head = cscfp[s];
                    head_len = len;
                }

            } else if (len > 2 && name[len - 1] == '*'
                       && name[len - 2] == '.')
            {
                len--;

                if (len > tail_len && len < host->len
                    && ngx_strncasecmp(name, host->data, len) == 0)
                {
                    tail = cscfp[s];
                    tail_len = len;
                }
            }
        }
    }

    if (head != NULL || tail != NULL) {
        *server = head != NULL ? head : tail;
        return NGX_OK;
    }

#if (NGX_PCRE)
    if (has_regex) {
        for (s = 0; s < addr->servers.nelts; s++) {
            sn = cscfp[s]->server_names.elts;
            for (n = 0; n < cscfp[s]->server_names.nelts; n++) {
                if (sn[n].regex == NULL) {
                    continue;
                }

                rc = ngx_http_autocert_regex_match(cf, sn[n].regex->regex,
                                                   host);
                if (rc == NGX_OK) {
                    *server = cscfp[s];
                    return NGX_OK;
                }

                if (rc == NGX_ABORT) {
                    return NGX_DECLINED;
                }
            }
        }
    }
#endif

    *server = addr->default_server;
    return NGX_OK;
}


/* Can this server answer a tls-alpn-01 handshake? */
static ngx_int_t
ngx_http_autocert_server_answers(ngx_http_core_srv_conf_t *cscf)
{
    ngx_http_ssl_srv_conf_t       *sscf;
    ngx_http_autocert_srv_conf_t  *ascf;

    ascf = cscf->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
    sscf = cscf->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

    return ascf->enable == 1 && !sscf->reject_handshake;
}


#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)

/* A managed TLS context can serve any known name routed to it, even when
 * that server added no name or uses a different CA. */
static ngx_int_t
ngx_http_autocert_pqc_classical_route(ngx_conf_t *cf, ngx_array_t *ports,
    ngx_str_t *name, ngx_pool_t **scratch)
{
    ngx_int_t                      rc;
    ngx_uint_t                     p, a;
    ngx_http_conf_port_t          *port;
    ngx_http_conf_addr_t          *addr;
    ngx_http_core_srv_conf_t      *server;
    ngx_http_autocert_srv_conf_t  *ascf;

    port = ports->elts;
    for (p = 0; p < ports->nelts; p++) {
        addr = port[p].addrs.elts;
        for (a = 0; a < port[p].addrs.nelts; a++) {
            if (!addr[a].opt.ssl && !addr[a].opt.quic) {
                continue;
            }

            rc = ngx_http_autocert_sni_server(cf, &addr[a], name, scratch,
                                              &server);
            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }
            if (rc != NGX_OK || !ngx_http_autocert_server_answers(server)) {
                continue;
            }

            ascf = server->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
            if (ascf->pqc_mode != NGX_AUTOCERT_PQC_REQUIRE) {
                return (ngx_int_t) ascf->pqc_mode;
            }
        }
    }

    return 0;
}


/*
 * A literal lookup cannot rule out an ordinary route for an entire wildcard
 * suffix. Keep the SAN eligible if any ordinary managed TLS server can
 * accept a handshake. The configured wildcard set is shared across servers.
 */
static ngx_int_t
ngx_http_autocert_pqc_classical_wildcard_mode(ngx_http_core_main_conf_t *cmcf)
{
    ngx_uint_t                     s;
    ngx_http_core_srv_conf_t      **servers;
    ngx_http_autocert_srv_conf_t   *ascf;

    servers = cmcf->servers.elts;
    for (s = 0; s < cmcf->servers.nelts; s++) {
        ascf = servers[s]->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
        if (ascf->tls_managed && ascf->pqc_mode != NGX_AUTOCERT_PQC_REQUIRE
            && ngx_http_autocert_server_answers(servers[s]))
        {
            return (ngx_int_t) ascf->pqc_mode;
        }
    }

    return 0;
}


/* Check serving routes before suppressing classical scheduling. */
static ngx_int_t
ngx_http_autocert_pqc_name_routes(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_http_core_main_conf_t *cmcf)
{
    ngx_int_t                 mode, rc, wildcard_mode = NGX_DECLINED;
    ngx_uint_t                g, n, *modes;
    ngx_str_t                *names;
    ngx_pool_t               *scratch = NULL;
    ngx_autocert_ca_entry_t  *entry;

    if (!amcf->pqc_require || cmcf->ports == NULL) {
        return NGX_OK;
    }

    rc = NGX_OK;
    entry = amcf->ca_list->elts;
    for (g = 0; g < amcf->ca_list->nelts; g++) {
        names = entry[g].names->elts;
        for (n = 0; n < entry[g].names->nelts; n++) {
            if (!ngx_autocert_ca_only_require(&entry[g], n)) {
                continue;
            }

            if (ngx_http_autocert_is_wildcard(&names[n])) {
                if (wildcard_mode == NGX_DECLINED) {
                    wildcard_mode =
                        ngx_http_autocert_pqc_classical_wildcard_mode(cmcf);
                }
                mode = wildcard_mode;

            } else {
                mode = ngx_http_autocert_pqc_classical_route(cf, cmcf->ports,
                                                       &names[n], &scratch);
                if (mode == NGX_ERROR) {
                    rc = NGX_ERROR;
                    goto done;
                }
            }

            modes = entry[g].pqc_name_modes->elts;
            modes[n] |= (ngx_uint_t) mode;
        }
    }

done:
    if (scratch != NULL) {
        ngx_destroy_pool(scratch);
    }
    return rc;
}

#endif


static ngx_int_t
ngx_http_autocert_listener_answers(ngx_conf_t *cf, ngx_http_conf_addr_t *addr,
    ngx_str_t *sni, ngx_pool_t **scratch)
{
    ngx_int_t                  rc;
    ngx_http_core_srv_conf_t  *cscf;

    if (!addr->opt.ssl) {
        return 0;
    }

    rc = ngx_http_autocert_sni_server(cf, addr, sni, scratch, &cscf);
    if (rc != NGX_OK) {
        return rc == NGX_DECLINED ? 0 : NGX_ERROR;
    }

    return ngx_http_autocert_server_answers(cscf);
}


/*
 * Can the server that gets the tls-alpn-01 handshake for this IP address answer
 * it? The CA sends the reverse name as SNI, so on the listener (the one on the
 * exact address, else the wildcard of its family, else a dual-stack [::] for
 * IPv4) that is the server with a server_name matching it, else the default
 * server. With no such listener (NAT) the address is unknown, and every
 * "443 ssl" listener must be able to answer.
 */
static ngx_int_t
ngx_http_autocert_ip_tls443(ngx_conf_t *cf, ngx_http_core_main_conf_t *cmcf,
    ngx_str_t *name, int family, struct in6_addr *v6, ngx_pool_t **scratch)
{
    ngx_uint_t            p, a, rank, best, all, any;
    ngx_int_t             ok;
    in_addr_t             ip4;
    u_char                reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];
    ngx_str_t             sni;
    struct sockaddr      *sa;
    ngx_http_conf_port_t  *port;
    ngx_http_conf_addr_t  *addr, *listener;

    if (cmcf->ports == NULL) {
        return 0;
    }

    sni = ngx_autocert_alpn_name(name, reverse);
    ip4 = (family == AF_INET) ? ngx_inet_addr(name->data, name->len) : 0;
    listener = NULL;
    best = 0;

    /* Select the listener before evaluating any of its server names. */
    port = cmcf->ports->elts;
    for (p = 0; p < cmcf->ports->nelts; p++) {
        if (port[p].port != 443) {
            continue;
        }

        addr = port[p].addrs.elts;
        for (a = 0; a < port[p].addrs.nelts; a++) {
            if (addr[a].opt.quic) {
                continue;
            }

            rank = 0;
            sa = addr[a].opt.sockaddr;

            if (sa->sa_family == family) {
                if (addr[a].opt.wildcard) {
                    rank = 2;

                } else if (family == AF_INET) {
                    if (((struct sockaddr_in *) sa)->sin_addr.s_addr == ip4) {
                        rank = 3;
                    }

#if (NGX_HAVE_INET6)
                } else if (ngx_memcmp(&((struct sockaddr_in6 *) sa)->sin6_addr,
                                      v6, sizeof(struct in6_addr))
                           == 0)
                {
                    rank = 3;
#endif
                }

#if (NGX_HAVE_INET6)
            } else if (family == AF_INET && sa->sa_family == AF_INET6
                       && addr[a].opt.wildcard && !addr[a].opt.ipv6only)
            {
                rank = 1;
#endif
            }

            if (rank > best) {
                best = rank;
                listener = &addr[a];
            }
        }
    }

    if (listener != NULL) {
        return ngx_http_autocert_listener_answers(cf, listener, &sni, scratch);
    }

    all = 1;
    any = 0;

    for (p = 0; p < cmcf->ports->nelts; p++) {
        if (port[p].port != 443) {
            continue;
        }

        addr = port[p].addrs.elts;
        for (a = 0; a < port[p].addrs.nelts; a++) {
            if (addr[a].opt.quic || !addr[a].opt.ssl) {
                continue;
            }

            ok = ngx_http_autocert_listener_answers(cf, &addr[a], &sni,
                                                     scratch);
            if (ok == NGX_ERROR) {
                return NGX_ERROR;
            }

            any = 1;
            all &= ok;
        }
    }

    return any && all;
}


static int
ngx_http_autocert_route_name_cmp(const void *one, const void *two)
{
    const ngx_http_autocert_route_t  *a = one, *b = two;
    ngx_int_t                         rc;

    rc = ngx_strncasecmp(a->name.data, b->name.data,
                         ngx_min(a->name.len, b->name.len));
    if (rc != 0) {
        return (int) rc;
    }

    return (a->name.len > b->name.len) - (a->name.len < b->name.len);
}


static int ngx_libc_cdecl
ngx_http_autocert_route_cmp(const void *one, const void *two)
{
    const ngx_http_autocert_route_t  *a = one, *b = two;
    int                               rc;

    rc = ngx_http_autocert_route_name_cmp(a, b);
    if (rc != 0) {
        return rc;
    }

    return (a->order > b->order) - (a->order < b->order);
}


/*
 * Sort a route table and merge equal names: the first accepted one has the
 * server.  Return the number of names left.
 */
static ngx_uint_t
ngx_http_autocert_route_unique(ngx_http_autocert_route_t *r, ngx_uint_t n)
{
    ngx_uint_t  i, last;

    if (n == 0) {
        return 0;
    }

    ngx_qsort(r, n, sizeof(ngx_http_autocert_route_t),
              ngx_http_autocert_route_cmp);

    last = 0;
    for (i = 1; i < n; i++) {
        if (ngx_http_autocert_route_name_cmp(&r[last], &r[i]) != 0) {
            r[++last] = r[i];
            continue;
        }

        if (r[last].server == NULL) {
            r[last].server = r[i].server;
        }
        r[last].dot |= r[i].dot;
    }

    return last + 1;
}


/*
 * Tabulate once, for one listener, which literal names it lists and which
 * server the name hash gives each of them to, so that looking a name up does
 * not register every name of the listener again.
 */
static ngx_int_t
ngx_http_autocert_routes(ngx_conf_t *cf, ngx_http_conf_addr_t *addr,
    ngx_pool_t **scratch, ngx_http_autocert_routes_t *routes)
{
    size_t                         len;
    u_char                        *name;
    ngx_int_t                      rc;
    ngx_uint_t                     s, n, total, i, w;
    ngx_hash_keys_arrays_t         ha;
    ngx_http_server_name_t        *sn;
    ngx_http_core_srv_conf_t     **cscfp;
    ngx_http_autocert_route_t     *r, *wild;
#if (NGX_PCRE)
    ngx_http_autocert_route_re_t  *re;
#endif

    cscfp = addr->servers.elts;
    total = 0;
    for (s = 0; s < addr->servers.nelts; s++) {
        total += cscfp[s]->server_names.nelts;
    }

    r = ngx_palloc(cf->temp_pool,
                   ngx_max(total, 1) * sizeof(ngx_http_autocert_route_t));
    wild = ngx_palloc(cf->temp_pool,
                      ngx_max(total, 1) * sizeof(ngx_http_autocert_route_t));
    if (r == NULL || wild == NULL
        || ngx_http_autocert_scratch(cf, scratch) != NGX_OK)
    {
        return NGX_ERROR;
    }

#if (NGX_PCRE)
    if (ngx_array_init(&routes->regex, cf->temp_pool, 1,
                       sizeof(ngx_http_autocert_route_re_t))
        != NGX_OK)
    {
        return NGX_ERROR;
    }
#endif

    ngx_memzero(&ha, sizeof(ngx_hash_keys_arrays_t));
    ha.pool = *scratch;
    ha.temp_pool = *scratch;

    if (ngx_hash_keys_array_init(&ha, total > 1000 ? NGX_HASH_LARGE
                                                   : NGX_HASH_SMALL)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    i = 0;
    w = 0;
    for (s = 0; s < addr->servers.nelts; s++) {
        sn = cscfp[s]->server_names.elts;
        for (n = 0; n < cscfp[s]->server_names.nelts; n++) {
#if (NGX_PCRE)
            if (sn[n].regex != NULL) {
                re = ngx_array_push(&routes->regex);
                if (re == NULL) {
                    return NGX_ERROR;
                }
                re->regex = sn[n].regex->regex;
                re->server = cscfp[s];
                continue;
            }
#endif
            /* NGX_DECLINED, an invalid name, is left for the core to report */
            rc = ngx_hash_add_key(&ha, &sn[n].name, sn[n].server,
                                  NGX_HASH_WILDCARD_KEY);
            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            r[i].name = sn[n].name;
            r[i].order = i;
            r[i].server = (rc == NGX_OK) ? cscfp[s] : NULL;
            r[i].dot = 0;

            /* ".name" lists the bare name too */
            if (r[i].name.len != 0 && r[i].name.data[0] == '.') {
                r[i].name.data++;
                r[i].name.len--;
                r[i].dot = 1;
            }

            i++;

            if (rc != NGX_OK) {
                continue;
            }

            /* the wildcard forms, as in ngx_http_autocert_sni_server() */
            name = sn[n].name.data;
            len = sn[n].name.len;

            if (len > 2 && name[0] == '*' && name[1] == '.') {
                name++;
                len--;
            }

            if (len > 1 && name[0] == '.') {
                /* kept as is */
            } else if (len > 2 && name[len - 1] == '*' && name[len - 2] == '.')
            {
                len--;

            } else {
                continue;
            }

            wild[w].name.data = name;
            wild[w].name.len = len;
            wild[w].order = w;
            wild[w].server = cscfp[s];
            wild[w].dot = 0;
            w++;
        }
    }

    routes->names = r;
    routes->n = ngx_http_autocert_route_unique(r, i);
    routes->wild = wild;
    routes->nwild = ngx_http_autocert_route_unique(wild, w);

    return NGX_OK;
}


static ngx_http_autocert_route_t *
ngx_http_autocert_route_find(ngx_http_autocert_route_t *r, ngx_uint_t n,
    u_char *data, size_t len)
{
    ngx_http_autocert_route_t  key;

    ngx_memzero(&key, sizeof(ngx_http_autocert_route_t));
    key.name.data = data;
    key.name.len = len;

    return bsearch(&key, r, n, sizeof(ngx_http_autocert_route_t),
                   ngx_http_autocert_route_name_cmp);
}


/* The longest leading wildcard of a listener that matches host, or NULL. */
static ngx_http_autocert_route_t *
ngx_http_autocert_route_head(ngx_http_autocert_routes_t *routes,
    ngx_str_t *host)
{
    size_t                      i;
    ngx_http_autocert_route_t  *found;

    for (i = 1; i + 1 < host->len; i++) {
        if (host->data[i] != '.') {
            continue;
        }

        found = ngx_http_autocert_route_find(routes->wild, routes->nwild,
                                             host->data + i, host->len - i);
        if (found != NULL) {
            return found;
        }
    }

    return NULL;
}


/*
 * ngx_http_autocert_sni_server() for a literal host that no accepted entry
 * names: wildcard, regex or default server, from the tables of the listener.
 */
static ngx_int_t
ngx_http_autocert_route_other(ngx_conf_t *cf, ngx_http_conf_addr_t *addr,
    ngx_http_autocert_routes_t *routes, ngx_str_t *host,
    ngx_http_core_srv_conf_t **server)
{
    size_t                         i;
    ngx_http_autocert_route_t     *found;
#if (NGX_PCRE)
    ngx_int_t                      rc;
    ngx_uint_t                     n;
    ngx_http_autocert_route_re_t  *re;
#endif

    found = ngx_http_autocert_route_head(routes, host);

    for (i = host->len; found == NULL && i > 2; i--) {
        /* a trailing wildcard: the prefix of i - 1 bytes ends in a dot */
        if (host->data[i - 2] != '.') {
            continue;
        }

        found = ngx_http_autocert_route_find(routes->wild, routes->nwild,
                                             host->data, i - 1);
    }

    if (found != NULL) {
        *server = found->server;
        return NGX_OK;
    }

#if (NGX_PCRE)
    re = routes->regex.elts;
    for (n = 0; n < routes->regex.nelts; n++) {
        rc = ngx_http_autocert_regex_match(cf, re[n].regex, host);
        if (rc == NGX_OK) {
            *server = re[n].server;
            return NGX_OK;
        }

        if (rc == NGX_ABORT) {
            return NGX_DECLINED;
        }
    }
#endif

    *server = addr->default_server;
    return NGX_OK;
}


/* Does the listener list a ".suffix" or "*.suffix" that covers host? */
static ngx_uint_t
ngx_http_autocert_route_suffix(ngx_http_autocert_routes_t *routes,
    ngx_str_t *host)
{
    size_t                      i;
    ngx_http_autocert_route_t  *found;

    for (i = 0; i + 1 < host->len; i++) {
        if (host->data[i] != '.') {
            continue;
        }

        /* also a ".suffix" that nginx ignores as conflicting */
        found = ngx_http_autocert_route_find(routes->names, routes->n,
                                             host->data + i + 1,
                                             host->len - i - 1);
        if (found != NULL && found->dot) {
            return 1;
        }
    }

    return ngx_http_autocert_route_head(routes, host) != NULL;
}


/*
 * Does every "443 ssl" listener that lists this literal DNS name route it to a
 * server that can answer?  nginx gives a name listed by several servers to one
 * of them only.  The address that a CA connects to is not known here, so one
 * listener that routes the name elsewhere is enough to say no.  A name that is
 * dotted, covered by a ".name" of an enabled server, is also checked on the
 * listeners that reach it by a suffix only.  The tables of the listeners are
 * built on first use and kept in cache, in listener order.
 */
static ngx_int_t
ngx_http_autocert_name_routed443(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf, ngx_str_t *name, ngx_uint_t dotted,
    ngx_array_t *cache, ngx_pool_t **scratch)
{
    ngx_int_t                    ok;
    ngx_uint_t                   p, a, i;
    ngx_http_conf_port_t        *port;
    ngx_http_conf_addr_t        *addr;
    ngx_http_core_srv_conf_t    *server;
    ngx_http_autocert_route_t   *found;
    ngx_http_autocert_routes_t  *routes;

    i = 0;

    port = cmcf->ports->elts;
    for (p = 0; p < cmcf->ports->nelts; p++) {
        if (port[p].port != 443) {
            continue;
        }

        addr = port[p].addrs.elts;
        for (a = 0; a < port[p].addrs.nelts; a++) {
            if (addr[a].opt.quic || !addr[a].opt.ssl) {
                continue;
            }

            if (i == cache->nelts) {
                routes = ngx_array_push(cache);
                if (routes == NULL
                    || ngx_http_autocert_routes(cf, &addr[a], scratch, routes)
                       != NGX_OK)
                {
                    return NGX_ERROR;
                }
            }

            routes = (ngx_http_autocert_routes_t *) cache->elts + i++;

            found = ngx_http_autocert_route_find(routes->names, routes->n,
                                                 name->data, name->len);
            if (found == NULL
                && !(dotted && ngx_http_autocert_route_suffix(routes, name)))
            {
                continue;
            }

            /* one server takes all, as in ngx_http_autocert_sni_server() */
            if (addr[a].servers.nelts <= 1
#if (NGX_PCRE)
                && !addr[a].default_server->captures
#endif
               )
            {
                ok = ngx_http_autocert_server_answers(addr[a].default_server);

            } else if (found != NULL && found->server != NULL) {
                ok = ngx_http_autocert_server_answers(found->server);

            } else {
                /* no accepted entry: wildcard, regex or default decide */
                ok = (ngx_http_autocert_route_other(cf, &addr[a], routes, name,
                                                    &server)
                      == NGX_OK)
                     && ngx_http_autocert_server_answers(server);
            }

            if (ok != 1) {
                return 0;
            }
        }
    }

    return 1;
}


/* Does a ".name" in dots, stored without the dot, cover this literal name? */
static ngx_uint_t
ngx_http_autocert_dot_covered(ngx_array_t *dots, ngx_str_t *host)
{
    size_t                  i;
    ngx_http_autocert_sn_t  key;

    if (dots->nelts == 0) {
        return 0;
    }

    key.regex = 0;
    key.name = *host;

    for (i = 0; i < host->len; i++) {
        if (i != 0) {
            if (host->data[i - 1] != '.') {
                continue;
            }
            key.name.data = host->data + i;
            key.name.len = host->len - i;
        }

        if (bsearch(&key, dots->elts, dots->nelts, dots->size,
                    ngx_http_autocert_sn_cmp)
            != NULL)
        {
            return 1;
        }
    }

    return 0;
}


/*
 * Find the first name of an enabled server that tls-alpn-01 cannot validate. A
 * DNS name needs an enabled server with a "443 ssl" listener that also has it
 * (the names in tls, or a ".name" in dots that covers it). A name may be split
 * over several server blocks, so this is decided per name. ".name" stands for
 * the name and its subdomains, as in nginx. A literal name that a server which
 * cannot answer also lists on "443 ssl" (the names in mute), or that only a
 * ".name" covers, must be routed to a server that can (*shadowed is set if
 * not); wildcard and regex names are not routed. An IP address (*ip is set)
 * depends on the server that gets its reverse name instead. The catch-all "_"
 * and "" get no certificate and are ignored.
 */
static ngx_int_t
ngx_http_autocert_name_without_tls443(ngx_conf_t *cf,
    ngx_http_core_main_conf_t *cmcf, ngx_array_t *tls, ngx_array_t *dots,
    ngx_array_t *mute, ngx_http_server_name_t **lacking,
    ngx_http_core_srv_conf_t **server, int *ip, ngx_uint_t *shadowed,
    ngx_pool_t **scratch)
{
    ngx_str_t                       host;
    ngx_uint_t                      n, s, literal, dotted;
    ngx_int_t                       covered;
    ngx_array_t                    *cache;
    struct in6_addr                 v6;
    ngx_http_server_name_t         *sn;
    ngx_http_autocert_sn_t          key;
    ngx_http_core_srv_conf_t      **cscfp;
    ngx_http_autocert_srv_conf_t   *ascf;

    *lacking = NULL;
    *shadowed = 0;
    ngx_qsort(tls->elts, tls->nelts, tls->size, ngx_http_autocert_sn_cmp);
    ngx_qsort(dots->elts, dots->nelts, dots->size, ngx_http_autocert_sn_cmp);
    ngx_qsort(mute->elts, mute->nelts, mute->size, ngx_http_autocert_sn_cmp);

    cache = ngx_array_create(cf->temp_pool, 4,
                             sizeof(ngx_http_autocert_routes_t));
    if (cache == NULL) {
        return NGX_ERROR;
    }

    cscfp = cmcf->servers.elts;
    for (s = 0; s < cmcf->servers.nelts; s++) {
        ascf = cscfp[s]->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
        if (ascf->enable != 1) {
            continue;
        }

        sn = cscfp[s]->server_names.elts;
        for (n = 0; n < cscfp[s]->server_names.nelts; n++) {
            key = ngx_http_autocert_sn(&sn[n]);

            if (!key.regex && ngx_http_autocert_placeholder(&key.name)) {
                continue;
            }

            *ip = key.regex ? 0 : ngx_autocert_str_is_ip(&key.name, &v6);

            if (*ip) {
                covered = ngx_http_autocert_ip_tls443(cf, cmcf, &key.name,
                                                     *ip, &v6, scratch);
                if (covered == NGX_ERROR) {
                    return NGX_ERROR;
                }
            } else {
                covered = tls->nelts != 0
                          && bsearch(&key, tls->elts, tls->nelts, tls->size,
                                     ngx_http_autocert_sn_cmp)
                             != NULL;

                if (!key.regex
                    && ngx_strlchr(key.name.data,
                                   key.name.data + key.name.len, '*')
                       == NULL)
                {
                    literal = covered;
                    host = key.name;
                    if (host.len > 1 && host.data[0] == '.') {
                        host.data++;
                        host.len--;
                        literal = 0;
                    }

                    dotted = !literal
                             && ngx_http_autocert_dot_covered(dots, &host);
                    covered = literal || dotted;
                    key.name = host;

                    if (dotted
                        || (literal && mute->nelts != 0
                            && bsearch(&key, mute->elts, mute->nelts,
                                       mute->size, ngx_http_autocert_sn_cmp)
                               != NULL))
                    {
                        covered = ngx_http_autocert_name_routed443(cf, cmcf,
                                          &host, dotted, cache, scratch);
                        if (covered == NGX_ERROR) {
                            return NGX_ERROR;
                        }
                        *shadowed = !covered;
                    }
                }
            }

            if (!covered) {
                *server = cscfp[s];
                *lacking = &sn[n];
                return NGX_OK;
            }
        }
    }

    return NGX_OK;
}


/*
 * What the enabled servers ask of the default challenge: whether there is one,
 * whether one has a wildcard, and one on the Magnolia CA (or NULL).
 */
static void
ngx_http_autocert_challenge_servers(ngx_http_core_main_conf_t *cmcf,
    ngx_uint_t *enabled, ngx_uint_t *wildcard,
    ngx_http_core_srv_conf_t **magnolia)
{
    ngx_uint_t                      s;
    ngx_http_core_srv_conf_t      **cscfp;
    ngx_http_autocert_srv_conf_t   *ascf;
    ngx_http_autocert_ca_preset_t  *preset;

    *enabled = 0;
    *wildcard = 0;
    *magnolia = NULL;

    cscfp = cmcf->servers.elts;
    for (s = 0; s < cmcf->servers.nelts; s++) {
        ascf = cscfp[s]->ctx->srv_conf[ngx_http_autocert_module.ctx_index];

        if (ascf->enable == 1) {
            *enabled = 1;

            if (ascf->wildcards != NGX_CONF_UNSET_PTR
                && ascf->wildcards != NULL && ascf->wildcards->nelts != 0)
            {
                *wildcard = 1;
            }

            /* Merged, not yet resolved: still a CA name. */
            preset = ngx_http_autocert_find_ca(&ascf->ca_conf.ca);

            if (preset != NULL && preset->magnolia) {
                *magnolia = cscfp[s];
            }
        }
    }
}


/* Add the names of one server to names; with bare, ".name" adds "name" too. */
static ngx_int_t
ngx_http_autocert_push_names(ngx_array_t *names,
    ngx_http_core_srv_conf_t *cscf, ngx_uint_t bare, ngx_array_t *dots)
{
    ngx_uint_t               n;
    ngx_http_server_name_t  *sn;
    ngx_http_autocert_sn_t  *key;

    sn = cscf->server_names.elts;
    for (n = 0; n < cscf->server_names.nelts; n++) {
        key = ngx_array_push(names);
        if (key == NULL) {
            return NGX_ERROR;
        }
        *key = ngx_http_autocert_sn(&sn[n]);

        if ((bare || dots != NULL) && !key->regex && key->name.len > 1
            && key->name.data[0] == '.')
        {
            key = ngx_array_push(bare ? names : dots);
            if (key == NULL) {
                return NGX_ERROR;
            }
            *key = ngx_http_autocert_sn(&sn[n]);
            key->name.data++;
            key->name.len--;
        }
    }

    return NGX_OK;
}


/*
 * What the listeners offer: any plain port 80, one of an enabled server, and
 * a TLS port 443 of one.  The names of those 443 servers go to tls (the bare
 * name of each ".name" also to dots), and the names of 443 servers that cannot
 * answer a handshake to mute.
 */
static ngx_int_t
ngx_http_autocert_challenge_listens(ngx_http_core_main_conf_t *cmcf,
    ngx_array_t *tls, ngx_array_t *dots, ngx_array_t *mute,
    ngx_uint_t *port80, ngx_uint_t *enabled80, ngx_uint_t *tls443)
{
    ngx_uint_t                      p, a, s, plain;
    ngx_http_conf_port_t           *port;
    ngx_http_conf_addr_t           *addr;
    ngx_http_ssl_srv_conf_t        *sscf;
    ngx_http_core_srv_conf_t      **cscfp;
    ngx_http_autocert_srv_conf_t   *ascf;

    *port80 = 0;
    *enabled80 = 0;
    *tls443 = 0;

    port = (cmcf->ports != NULL) ? cmcf->ports->elts : NULL;
    for (p = 0; port != NULL && p < cmcf->ports->nelts; p++) {
        addr = port[p].addrs.elts;

        for (a = 0; a < port[p].addrs.nelts; a++) {
            plain = !addr[a].opt.ssl && !addr[a].opt.quic;

            if (plain && port[p].port == 80) {
                *port80 = 1;
            }

            cscfp = addr[a].servers.elts;
            for (s = 0; s < addr[a].servers.nelts; s++) {
                ascf = cscfp[s]->ctx->srv_conf[
                                           ngx_http_autocert_module.ctx_index];
                sscf = cscfp[s]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

                if (addr[a].opt.ssl && port[p].port == 443
                    && (ascf->enable != 1 || sscf->reject_handshake)
                    && ngx_http_autocert_push_names(mute, cscfp[s], 1, NULL)
                       != NGX_OK)
                {
                    return NGX_ERROR;
                }

                if (ascf->enable != 1) {
                    continue;
                }

                if (plain) {
                    if (port[p].port == 80) {
                        *enabled80 = 1;
                    }

                } else if (addr[a].opt.ssl && port[p].port == 443) {
                    *tls443 = 1;

                    if (ngx_http_autocert_push_names(tls, cscfp[s], 0, dots)
                        != NGX_OK)
                    {
                        return NGX_ERROR;
                    }
                }
            }
        }
    }

    return NGX_OK;
}


/*
 * When autocert_challenge is not set, use tls-alpn-01 if every name of an
 * enabled server has a TLS listener on port 443 in an enabled server (for an IP
 * address: in the server that gets its reverse name) and no enabled server is
 * on the Magnolia CA, which offers no tls-alpn-01; else http-01 for the
 * instance with a notice. A default of tls-alpn-01 is not final: an order
 * answers http-01 if its CA offers no tls-alpn-01. Report http-01 when no
 * enabled server has a plain listener on port 80. An explicit tls-alpn-01 is
 * not reported: port 443 may be forwarded to another port. autocert_wildcard
 * needs dns-01 either way and keeps its existing error.
 */
static ngx_int_t
ngx_http_autocert_default_challenge(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_http_core_main_conf_t *cmcf)
{
    ngx_uint_t                      enabled, wildcard;
    ngx_uint_t                      port80, enabled80, tls443, http01;
    ngx_uint_t                      shadowed;
    ngx_int_t                       rc;
    int                             ip;
    ngx_pool_t                     *scratch = NULL;
    ngx_array_t                    *tls, *dots, *mute;
    ngx_http_server_name_t         *lacking;
    ngx_http_core_srv_conf_t       *server, *magnolia;

    tls = ngx_array_create(cf->temp_pool, 8, sizeof(ngx_http_autocert_sn_t));
    dots = ngx_array_create(cf->temp_pool, 1, sizeof(ngx_http_autocert_sn_t));
    mute = ngx_array_create(cf->temp_pool, 8, sizeof(ngx_http_autocert_sn_t));
    if (tls == NULL || dots == NULL || mute == NULL) {
        return NGX_ERROR;
    }

    ip = 0;

    ngx_http_autocert_challenge_servers(cmcf, &enabled, &wildcard, &magnolia);

    if (ngx_http_autocert_challenge_listens(cmcf, tls, dots, mute, &port80,
                                            &enabled80, &tls443)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    http01 = enabled80 ? NGX_AUTOCERT_HTTP01_PORT80
             : port80 ? NGX_AUTOCERT_HTTP01_PORT80_OTHER
             : NGX_AUTOCERT_HTTP01_PORT80_NONE;

    if (amcf->challenge == NGX_CONF_UNSET_UINT) {
        rc = ngx_http_autocert_name_without_tls443(cf, cmcf, tls, dots,
                                                  mute, &lacking, &server, &ip,
                                                  &shadowed, &scratch);
        if (scratch != NULL) {
            ngx_destroy_pool(scratch);
        }

        if (rc != NGX_OK) {
            return NGX_ERROR;
        }

        if (tls443 && lacking == NULL && magnolia == NULL) {
            amcf->challenge = NGX_HTTP_AUTOCERT_CHALLENGE_TLS_ALPN_01;
            amcf->http01_fallback = http01;
            return NGX_OK;
        }

        amcf->challenge = NGX_HTTP_AUTOCERT_CHALLENGE_HTTP_01;

        if (enabled && !wildcard) {
            if (magnolia != NULL) {
                ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                    "autocert: using http-01 because CA \"magnolia\" offers no "
                    "tls-alpn-01; set \"autocert_challenge\" to choose another "
                    "challenge (server in %s:%ui)",
                    magnolia->file_name ? magnolia->file_name
                                        : (u_char *) "(unknown)",
                    magnolia->line);

            } else if (lacking != NULL && ip) {
                ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                    "autocert: using http-01 because the server that answers "
                    "on port 443 for IP address \"%V\" is not known to have "
                    "\"listen 443 ssl\" and autocert on without "
                    "\"ssl_reject_handshake on\"; set \"autocert_challenge\" "
                    "to choose another challenge (server in %s:%ui)",
                    &lacking->name,
                    server->file_name ? server->file_name
                                      : (u_char *) "(unknown)",
                    server->line);

            } else if (lacking != NULL && shadowed) {
                ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                    "autocert: using http-01 because server name \"%V\" is "
                    "routed on port 443 to a server with autocert off or "
                    "\"ssl_reject_handshake on\"; set \"autocert_challenge\" "
                    "to choose another challenge (server in %s:%ui)",
                    &lacking->name,
                    server->file_name ? server->file_name
                                      : (u_char *) "(unknown)",
                    server->line);

            } else if (lacking != NULL) {
                ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                    "autocert: using http-01 because server name \"%V\" has no "
                    "\"listen 443 ssl\" in a server with autocert on; set "
                    "\"autocert_challenge\" to choose another challenge "
                    "(server in %s:%ui)", &lacking->name,
                    server->file_name ? server->file_name
                                      : (u_char *) "(unknown)",
                    server->line);

            } else {
                ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                    "autocert: using http-01 because no server with autocert "
                    "on has \"listen 443 ssl\"; set \"autocert_challenge\" to "
                    "choose another challenge");
            }
        }
    }

    if (amcf->challenge == NGX_HTTP_AUTOCERT_CHALLENGE_HTTP_01
        && enabled && !wildcard)
    {
        ngx_autocert_http01_port80_log(cf->log, http01);
    }

    return NGX_OK;
}


/*
 * Add the issuable server_name entries of one server to its CA group.  Count
 * the ones added and the "" and "_" placeholders for the catch-all notice.
 */
static ngx_int_t
ngx_http_autocert_add_server_names(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_ca_conf_t *cac,
    ngx_http_core_srv_conf_t *cscf, ngx_array_t *wc, ngx_uint_t *placeholders,
    ngx_uint_t *underscores, ngx_uint_t *issued)
{
    ngx_str_t                name;
    ngx_uint_t               n;
    ngx_http_server_name_t  *sn;

    sn = cscf->server_names.elts;
    *placeholders = 0;
    *underscores = 0;
    *issued = 0;

    for (n = 0; n < cscf->server_names.nelts; n++) {
        name = sn[n].name;

        /*
         * Only concrete FQDNs are issuable. Skip:
         *  - regex names — nginx strips the leading '~' from sn->name, so
         *    test sn->regex, not the first byte (which is then '^', etc.).
         *  - wildcard forms — only a leading-label wildcard "*.rest" is
         *    issuable, and only via dns-01 (CA policy, CA/Browser Forum BR: no
         *    http-01 / tls-alpn-01 for a wildcard). Any other '*' (suffix
         *    ".*", embedded, or a leading wildcard under a non-dns-01
         *    challenge) is rejected. A leading '.' (".rest") is never a
         *    concrete name.
         *  - the catch-all placeholders "" and "_" (counted for the
         *    catch-all notice, never sent to the LDH gate in add_name).
         */
#if (NGX_PCRE)
        if (sn[n].regex != NULL) {
            continue;
        }
#endif
        if (ngx_http_autocert_placeholder(&name)) {
            (*placeholders)++;
            *underscores += name.len;    /* "_" is the 1-byte one */
            continue;
        }
        if (name.data[0] == '.') {
            continue;
        }
        if (ngx_strlchr(name.data, name.data + name.len, '*') != NULL) {
            /* D4: keep "*.rest" only under dns-01 and only if it is the
             * sole, leading-label wildcard. The order flow sends "*.rest"
             * as the ACME identifier and stores it under "_wildcard_.rest".
             */
            if (amcf->challenge != NGX_HTTP_AUTOCERT_CHALLENGE_DNS_01
                || !ngx_http_autocert_is_wildcard(&name))
            {
                continue;
            }
        }

        /* IP-address identifier (LE IP certs, RFC 8738). Only HTTP-01 and
         * TLS-ALPN-01 can validate an IP — DNS-01 is meaningless for an
         * address (no name to place a TXT record under, no CAA), and the CA
         * rejects it. Fail the config explicitly rather than order an
         * identifier the CA will refuse. */
        if (ngx_autocert_str_is_ip(&name, NULL) != 0
            && amcf->challenge == NGX_HTTP_AUTOCERT_CHALLENGE_DNS_01)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "autocert cannot issue a certificate for IP address "
                "\"%V\" over dns-01 (use http-01 or tls-alpn-01)", &name);
            return NGX_ERROR;
        }

        /* D5: a concrete subdomain covered by one of this vhost's
         * autocert_wildcard entries is served from the wildcard cert, so do
         * not also issue a separate certificate for it. */
        if (wc != NULL && wc->nelts != 0
            && ngx_http_autocert_name_covered(&name, wc))
        {
            continue;
        }

        if (ngx_http_autocert_add_name(cf, amcf, cac, cscf, name)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
        (*issued)++;
    }

    return NGX_OK;
}


/*
 * One server with autocert on: resolve its CA and PQC settings and collect its
 * names.  pqc_caps, pqc_probed and conf_groups cache the TLS probes across
 * servers.
 */
static ngx_int_t
ngx_http_autocert_add_server(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_http_core_main_conf_t *cmcf,
    ngx_http_core_srv_conf_t *cscf, ngx_http_autocert_srv_conf_t *ascf,
    ngx_autocert_tls_caps_t *pqc_caps, ngx_flag_t *pqc_probed,
    ngx_flag_t *conf_groups)
{
    ngx_uint_t               n, placeholders, underscores, issued;
    ngx_array_t             *wc;
    ngx_autocert_ca_conf_t  *cac;

    /* autolabel C: "autocert is in use" — counted even if this vhost's
     * server_names are all regex/catch-all and contribute nothing issuable,
     * because runtime issuance is exactly the case where they do. */
    amcf->enabled_servers++;

    /*
     * Account contact is per-CA: each CA's newAccount gets the first email
     * configured by a vhost in that CA group (bound below via
     * ngx_http_autocert_bind_ca_email, conflicts rejected). amcf->email
     * keeps the first-overall email only as a legacy fallback for a CA
     * group whose own vhosts set none.
     */
    if (amcf->email.len == 0 && ascf->email.len != 0) {
        amcf->email = ascf->email;
    }

    /* M4: this server's effective (merged) CA config, resolved + validated
     * in place — defaults the CA URL, applies the CA selection rules, makes
     * ca_certificate absolute, enforces EAB both-or-neither. Must run
     * before looking up the CA group.
     * The ca_list entry itself is created LAZILY below, only when a
     * globally-new name actually joins it, so a skip-only / duplicate-only
     * server never makes an empty CA group (the invariant M5 relies on). */
    cac = ngx_http_autocert_effective_ca(amcf, ascf);

    if (ngx_http_autocert_resolve_ca_conf(cf, cac, 1) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ascf->tls_managed
        && ngx_http_autocert_resolve_pqc(cf, amcf, ascf, cscf, pqc_caps,
                                         pqc_probed, conf_groups)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* D5: this vhost's effective wildcard set (http{} default folded in by
     * merge_srv_conf). A declared wildcard is issuable only over dns-01 —
     * CA policy (CA/Browser Forum BR) forbids a wildcard under http-01 and
     * tls-alpn-01. */
    wc = (ascf->wildcards == NGX_CONF_UNSET_PTR) ? NULL : ascf->wildcards;

    if (wc != NULL && wc->nelts != 0
        && amcf->challenge != NGX_HTTP_AUTOCERT_CHALLENGE_DNS_01)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "autocert_wildcard requires \"autocert_challenge dns-01\" "
            "(a wildcard certificate can only be issued over dns-01)");
        return NGX_ERROR;
    }

    if (ngx_http_autocert_add_server_names(cf, amcf, cac, cscf, wc,
            &placeholders, &underscores, &issued)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (ngx_http_autocert_catchall(cf, cmcf, cscf, ascf, placeholders,
                                   underscores, issued)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* D5: add the wildcard SAN(s) declared via autocert_wildcard. They run
     * through the same dedup / one-name-one-CA / email-bind path as a
     * server_name-derived name. */
    if (wc != NULL) {
        ngx_str_t  *wn = wc->elts;

        for (n = 0; n < wc->nelts; n++) {
            if (ngx_http_autocert_add_name(cf, amcf, cac, cscf, wn[n])
                != NGX_OK)
            {
                return NGX_ERROR;
            }
        }
    }

    return NGX_OK;
}


/*
 * autolabel C: runtime-only deployment (a label-driven gateway whose vhosts
 * all match by regex/catch-all, so nothing issuable was collected above).
 *
 * ca_list entries are created lazily, per added name, so with zero config
 * names ca_list is empty too — and the driver treats an empty ca_list as
 * "nothing to do", never registering an ACME account. A runtime name
 * drained later would then have no account to order under. Materialize the
 * group for the effective CA of the FIRST enabled vhost so the account
 * bootstraps.
 *
 * Deliberately only when names->nelts == 0: doing it for every enabled
 * vhost would also mint an empty group for a skip-only vhost in an
 * otherwise static config, bootstrapping an account for a CA nothing ever
 * issues under. An empty group is inert for the config-name scheduler
 * either way (it skips groups with no names) — the runtime drain path
 * orders by host, not from the group's name list, so it only needs the
 * account to exist.
 */
static ngx_int_t
ngx_http_autocert_runtime_ca(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_http_core_main_conf_t *cmcf)
{
    ngx_uint_t                      s;
    ngx_autocert_ca_conf_t         *cac;
    ngx_http_core_srv_conf_t      **cscfp, *cscf;
    ngx_http_autocert_srv_conf_t   *ascf;

    cscfp = cmcf->servers.elts;

    if (amcf->names->nelts == 0 && amcf->enabled_servers != 0) {
        ngx_str_t  url;

        for (s = 0; s < cmcf->servers.nelts; s++) {
            cscf = cscfp[s];
            ascf = cscf->ctx->srv_conf[ngx_http_autocert_module.ctx_index];

            if (ascf->enable != 1) {
                continue;
            }

            cac = ngx_http_autocert_effective_ca(amcf, ascf);

            if (ngx_http_autocert_ca_entry(cf, amcf, cac) == NULL) {
                return NGX_ERROR;
            }

            url = ngx_autocert_acme_log_url(cf->pool, &cac->ca);

            ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                          "autocert: no config names; provisioning CA \"%V\" "
                          "for runtime-only issuance", &url);
            break;
        }
    }

    return NGX_OK;
}


/* Order post-quantum certificates for this CA group. */
static void
ngx_http_autocert_set_pqc_order(ngx_autocert_ca_entry_t *entry,
    ngx_http_autocert_main_conf_t *amcf)
{
    entry->pqc_profile = amcf->pqc_profile;
    entry->pqc_alg = amcf->pqc_alg;
    entry->pqc_account_rollover = amcf->pqc_account_rollover;
    entry->pqc_mtc_ca = amcf->pqc_mtc_ca;
    entry->pqc_mtc_landmarks = amcf->pqc_mtc_landmarks;
    entry->pqc_mtc_subtrees = amcf->pqc_mtc_subtrees;
}


/* Decide the PQC policy of each CA group and report it. */
static void
ngx_http_autocert_apply_pqc_groups(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_http_core_main_conf_t *cmcf)
{
    ngx_uint_t                n;
    ngx_str_t                 url;
    ngx_autocert_ca_entry_t  *entries;
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    const char               *refusal;
#endif

    ngx_http_autocert_pqc_group_policy(amcf->ca_list, &cmcf->servers);
    entries = amcf->ca_list->elts;
    for (n = 0; n < amcf->ca_list->nelts; n++) {
        if (entries[n].pqc_modes == 0) {
            continue;
        }

        url = ngx_autocert_acme_log_url(cf->pool, &entries[n].ca_conf.ca);

#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
        if (entries[n].pqc_modes & NGX_AUTOCERT_PQC_REQUIRE) {
            refusal = ngx_autocert_pqpolicy_refusal(
                          entries[n].pqc_modes == NGX_AUTOCERT_PQC_REQUIRE,
                          entries[n].pqc_acme
                          == NGX_AUTOCERT_PQC_ORDER_CONFIGURED,
                          amcf->challenge, amcf->shared != NULL);
            if (refusal != NULL) {
                ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                              "autocert: pqc CA group %ui (\"%V\"): no "
                              "post-quantum certificates are ordered, as %s; "
                              "names that only servers with autocert_pqc "
                              "require use get no certificate, other names "
                              "get a classical (RSA or ECDSA) one",
                              n + 1, &url, refusal);
                continue;
            }

            entries[n].pqc_strict = 1;
            ngx_http_autocert_set_pqc_order(&entries[n], amcf);
            ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                          "autocert: pqc CA group %ui (\"%V\"): only %s "
                          "(post-quantum) certificates are ordered, with a "
                          "post-quantum tls-alpn-01 validation",
                          n + 1, &url, amcf->pqc_alg->name);
            continue;
        }
#endif

        if (entries[n].pqc_acme == NGX_AUTOCERT_PQC_ORDER_CONFIGURED
            && entries[n].pqc_modes == NGX_AUTOCERT_PQC_AUTO)
        {
            ngx_http_autocert_set_pqc_order(&entries[n], amcf);
            ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                          "autocert: pqc CA group %ui (\"%V\"): classical and "
                          "%s (post-quantum) certificates are ordered, "
                          "as autocert_pqc_profile names this CA",
                          n + 1, &url, amcf->pqc_alg->name);

        } else if (entries[n].pqc_modes == NGX_AUTOCERT_PQC_OFF) {
            ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                          "autocert: pqc CA group %ui (\"%V\"): classical "
                          "(RSA or ECDSA) certificates are ordered, as "
                          "autocert_pqc is off", n + 1, &url);

        } else {
            ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                          "autocert: pqc CA group %ui (\"%V\"): %s",
                          n + 1, &url,
                          entries[n].pqc_acme
                          == NGX_AUTOCERT_PQC_ORDER_CONFIGURED
                          ? "classical (RSA or ECDSA) certificates are "
                            "ordered, as the servers of this CA group do not "
                            "all use autocert_pqc auto or hybrid"
                          : ngx_http_autocert_pqc_cert_text(
                                entries[n].pqc_acme));
        }
    }
}


/*
 * The request, metrics and tls-alpn-01 zones.  All exist before serve_init,
 * which looks at amcf->alpn_zone.
 */
static ngx_int_t
ngx_http_autocert_add_zones(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf)
{
    ngx_str_t  name;

    /*
     * autolabel A1: the runtime cert-request registry, shared BY NAME with a
     * consumer module. Added whenever autocert is ENABLED ON ANY VHOST — not
     * when it happens to have collected an issuable config name — so a consumer
     * can attach it and read the stamped api_version. A label-driven gateway
     * matches by regex/catch-all and has zero config names by construction;
     * gating this on names->nelts left it with no zone to attach, so the
     * consumer's init marked the current layout inactive and runtime issuance
     * was silently inert (autolabel C).
     * autocert is the owner => init stamps NGX_AUTOCERT_API_VERSION. Reuses its
     * tree across reload (noreuse off) so pending runtime requests survive a
     * reconfigure. A3 (driver pump) consumes REQUESTED nodes.
     */
    if (amcf->enabled_servers != 0) {
        ngx_str_set(&name, NGX_AUTOCERT_REQUESTS_ZONE);

        /* Tag = NULL, NOT a per-module address: this zone is shared by NAME
         * across two separately-dlopen()ed .so files, and each .so has its own
         * address for any global, so a non-NULL tag would make
         * ngx_shared_memory_add() reject the second module's attach as a
         * different use of the same name. Both sides pass NULL; the on-shm
         * api_version stamp (checked in every helper) is the real compat gate.
         */
        amcf->requests_zone = ngx_shared_memory_add(cf, &name,
                                  NGX_HTTP_AUTOCERT_REQUESTS_ZONE_SIZE, NULL);
        if (amcf->requests_zone == NULL) {
            return NGX_ERROR;
        }
        /* OWNER init, installed UNCONDITIONALLY: autocert deliberately claims
         * the zone even if a consumer's postconfig ran first and installed its
         * own inactive callback — the owner's callback activates the
         * proven-current layout. A consumer, conversely, may only install its
         * callback when zone->init is still NULL. Owner/consumer is decided by
         * WHICH init callback runs, never by zone->data; the requests header is
         * in the slab arena at shpool->data. */
        amcf->requests_zone->init = ngx_autocert_requests_init_zone;
    }

    /* Order results for autocert_metrics; no zone unless a location uses it. */
    if (amcf->enabled_servers != 0 && amcf->metrics) {
        ngx_str_set(&name, NGX_AUTOCERT_METRICS_ZONE);

        amcf->metrics_zone = ngx_shared_memory_add(cf, &name,
                                 NGX_AUTOCERT_METRICS_ZONE_SIZE,
                                 &ngx_http_autocert_module);
        if (amcf->metrics_zone == NULL) {
            return NGX_ERROR;
        }
        amcf->metrics_zone->init = ngx_autocert_metrics_init_zone;
        if (ngx_autocert_metrics_cert_zone(cf, &amcf->metrics_cert_zone)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    /*
     * M10b: when tls-alpn-01 is the configured challenge (or a test seed is
     * present), set up the challenge-cert store the helper writes and the
     * cert_cb reads. Created BEFORE serve_init so the latter sees
     * amcf->alpn_zone and installs the ALPN selection callback. Reuses its tree
     * across reload (noreuse off) so an in-flight challenge survives a
     * reconfigure.
     */
    if ((amcf->challenge == NGX_HTTP_AUTOCERT_CHALLENGE_TLS_ALPN_01
         && amcf->enabled_servers != 0)
        || amcf->test_alpn_domain.len != 0)
    {
        ngx_str_set(&name, "autocert_tls_alpn");

        amcf->alpn_zone = ngx_shared_memory_add(cf, &name,
                              NGX_HTTP_AUTOCERT_ALPN_ZONE_SIZE,
                              &ngx_http_autocert_module);
        if (amcf->alpn_zone == NULL) {
            return NGX_ERROR;
        }
        amcf->alpn_zone->init = ngx_autocert_alpn_init_zone;
        amcf->alpn_zone->data = amcf;
    }

    return NGX_OK;
}


/*
 * Challenge token store + the :80 serving handler. Set up whenever autocert
 * is enabled on any vhost (or a test seed is present) — a runtime-only
 * deployment has no config names but MUST still be able to answer the
 * http-01 validation GET for a name it learns at runtime (autolabel C).
 * The zone reuses its tree across reload (noreuse off) so in-flight
 * challenges survive a reconfigure.
 */
static ngx_int_t
ngx_http_autocert_add_challenge(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf)
{
    ngx_str_t                   name;
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    ngx_str_set(&name, "autocert_challenges");

    amcf->challenge_zone = ngx_shared_memory_add(cf, &name,
                               NGX_HTTP_AUTOCERT_CHALLENGE_ZONE_SIZE,
                               &ngx_http_autocert_module);
    if (amcf->challenge_zone == NULL) {
        return NGX_ERROR;
    }
    amcf->challenge_zone->init = ngx_autocert_challenge_init_zone;
    amcf->challenge_zone->data = amcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    /*
     * POST_READ, not CONTENT. Two distinct ways a vhost's own config
     * shadows an HTTP-01 challenge served from a later phase:
     *
     *  - ngx_http_core_content_phase() short-circuits to
     *    r->content_handler before running ANY content-phase handler, so a
     *    matched location with proxy_pass / fastcgi_pass / uwsgi_pass never
     *    reaches a content-phase challenge handler at all;
     *  - `return 301 https://...;` (and `rewrite ... redirect`) is
     *    ngx_http_rewrite_module running in the REWRITE phase, which
     *    finalizes the request even earlier — before PRECONTENT.
     *
     * A catch-all `location / { return 301 https://...; }` is extremely
     * common, so PRECONTENT is not early enough. POST_READ is the first
     * phase of every request; the server (and therefore the autocert srv
     * conf) is already chosen there, as ngx_http_realip_module relies on.
     * The handler prefix-checks the URI and returns NGX_DECLINED for
     * everything outside /.well-known/acme-challenge/, so no other request
     * changes behaviour.
     *
     * Limitation of serving this early: at POST_READ no location has
     * matched yet, so location and limit_except selection are skipped and
     * ngx_http_update_location_config() never runs for a challenge
     * request. Location-level directives therefore do not apply, and on a
     * reused connection r->connection->sendfile can retain its value from
     * the prior request. That is harmless for this fixed, tiny in-memory
     * response. r->keepalive is initially derived from the HTTP version
     * and Connection header. Skipping the update function omits its
     * keepalive_requests and keepalive_time counter checks, so those two
     * limits do not apply to challenge requests. For HTTP/1.x, final request
     * handling still reads keepalive_timeout from the server/default location
     * config both to decide whether to keep the connection open and to set
     * the idle timer.
     */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_POST_READ_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_autocert_challenge_handler;

    return NGX_OK;
}


/*
 * Run after the whole http{} config is parsed and merged. Walk every server,
 * and for each one with autocert enabled, copy its server_name strings into
 * the main-conf name array (deduplicated) AND into its CA's ca_list group. Then
 * size and register the shared zone that publishes that set to the helper.
 */
static ngx_int_t
ngx_http_autocert_postconfig(ngx_conf_t *cf)
{
    ngx_uint_t                      s;
    ngx_flag_t                      pqc_probed = 0;
    ngx_flag_t                      conf_groups = NGX_CONF_UNSET;
    ngx_pool_cleanup_t             *cln;
    ngx_autocert_tls_caps_t          pqc_caps;
    ngx_http_autocert_srv_conf_t   *ascf;
    ngx_http_autocert_main_conf_t  *amcf;
    ngx_http_core_srv_conf_t      **cscfp, *cscf;
    ngx_http_core_main_conf_t      *cmcf;

    amcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_autocert_module);
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    ngx_memzero(&pqc_caps, sizeof(pqc_caps));

#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST && NGX_HTTP_V3)
    if (ngx_http_autocert_check_quic_policy(cf, cmcf) != NGX_OK) {
        return NGX_ERROR;
    }
#endif

    if (ngx_http_autocert_default_challenge(cf, amcf, cmcf) != NGX_OK) {
        return NGX_ERROR;
    }

    amcf->names = ngx_array_create(cf->pool, 8, sizeof(ngx_str_t));
    if (amcf->names == NULL) {
        return NGX_ERROR;
    }

    /* M2: per-CA name groups. One entry in the M1/M2 single-CA world. */
    amcf->ca_list = ngx_array_create(cf->pool, 2,
                                     sizeof(ngx_autocert_ca_entry_t));
    if (amcf->ca_list == NULL) {
        return NGX_ERROR;
    }

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        return NGX_ERROR;
    }
    cln->handler = ngx_http_autocert_free_account_keys;
    cln->data = amcf->ca_list;

    /*
     * M4 (Codex #5): validate the http{}-level CA default even when no enabled
     * server reaches resolve_ca_conf() below. Before M4 the CA knobs were
     * http{}-global and init_main_conf validated them unconditionally; now the
     * per-server resolve is the only validation, so an unknown CA name with no
     * `autocert on` anywhere would slip through. Resolve a COPY of the
     * main-level srv default (merge has already run, so mutating the real one
     * would be harmless, but a copy avoids a needless second ca_certificate
     * abspath pass on a value a server may also resolve).
     */
    {
        ngx_http_autocert_srv_conf_t  *amain;
        ngx_autocert_ca_conf_t         dflt;

        amain = ngx_http_conf_get_module_srv_conf(cf, ngx_http_autocert_module);
        dflt = amain->ca_conf;
        if (ngx_http_autocert_resolve_ca_conf(cf, &dflt, 0) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    cscfp = cmcf->servers.elts;

    for (s = 0; s < cmcf->servers.nelts; s++) {
        cscf = cscfp[s];

        ascf = cscf->ctx->srv_conf[ngx_http_autocert_module.ctx_index];

        if (ascf->enable != 1) {
            continue;
        }

        if (ngx_http_autocert_add_server(cf, amcf, cmcf, cscf, ascf,
                                         &pqc_caps, &pqc_probed,
                                         &conf_groups)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    if (ngx_http_autocert_runtime_ca(cf, amcf, cmcf) != NGX_OK) {
        return NGX_ERROR;
    }

    /* For the start-up line: probe here if no server's PQ mode needed it. */
    if (amcf->enabled_servers != 0) {
        if (!pqc_probed) {
            ngx_autocert_tls_probe(NULL, NULL, &pqc_caps);
        }
        ngx_http_autocert_tls_report = pqc_caps;
    }

    if (ngx_http_autocert_default_resolver(cf, amcf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_autocert_shared_load(cf, amcf) != NGX_OK) {
        return NGX_ERROR;
    }

#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    if (ngx_http_autocert_pqc_name_routes(cf, amcf, cmcf) != NGX_OK) {
        return NGX_ERROR;
    }
#endif

    ngx_http_autocert_apply_pqc_groups(cf, amcf, cmcf);

    ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                  "autocert: %ui name(s) enabled for issuance across %ui CA(s)",
                  amcf->names->nelts, amcf->ca_list->nelts);

    if (ngx_http_autocert_add_zones(cf, amcf) != NGX_OK) {
        return NGX_ERROR;
    }

    ngx_autocert_ssl_warn(cf, cmcf);

    /* Install the bootstrap and per-SNI certificate callback on the native
     * SSL contexts, including listeners without a concrete issuance name. */
    if (ngx_http_autocert_serve_init(cf, amcf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (amcf->enabled_servers == 0 && amcf->test_token.len == 0) {
        /* autocert not enabled anywhere and no test seed; skip both zones. */
        return NGX_OK;
    }

    return ngx_http_autocert_add_challenge(cf, amcf);
}


/*
 * Phase-handler wrapper around ngx_http_autocert_challenge_serve().
 *
 * The post-read phase uses ngx_http_core_generic_phase(), whose return-code
 * contract differs from the content phase: NGX_DECLINED falls through to the
 * next handler (what we want for every non-challenge URI), but NGX_OK means
 * "skip to the next phase" rather than "response complete". A handler that has
 * already emitted a response must therefore finalize the request itself and
 * return NGX_DONE, otherwise the later phases would run afterwards and
 * respond a second time. ngx_http_autocert_challenge_serve() keeps the plain
 * content-handler return convention and this wrapper translates it.
 */
static ngx_int_t
ngx_http_autocert_challenge_handler(ngx_http_request_t *r)
{
    ngx_int_t  rc;

    rc = ngx_http_autocert_challenge_serve(r);

    if (rc == NGX_DECLINED) {
        /* not ours: let the remaining post-read handlers and every later
         * phase proceed exactly as before this handler existed. */
        return NGX_DECLINED;
    }

    if (rc == NGX_DONE) {
        return rc;
    }

    /*
     * NGX_OK (response fully sent), NGX_AGAIN (ngx_http_output_filter did not
     * drain the whole body), NGX_ERROR or an NGX_HTTP_* status: the request is
     * ours and terminates here. ngx_http_finalize_request() is what
     * ngx_http_core_content_phase() does with exactly these values -- it sets
     * the write event handler for NGX_AGAIN, whereas returning NGX_AGAIN to
     * ngx_http_core_generic_phase() would stop the phase loop with neither a
     * finalize nor a write handler and stall the response until the client
     * times out.
     */
    ngx_http_finalize_request(r, rc);

    return NGX_DONE;
}


static ngx_int_t
ngx_http_autocert_challenge_serve(ngx_http_request_t *r)
{
    ngx_http_autocert_main_conf_t  *amcf;
    ngx_http_autocert_srv_conf_t   *ascf;
    ngx_str_t                       token, keyauth;
    ngx_buf_t                      *b;
    ngx_chain_t                     out;
    ngx_int_t                       rc;
    static const size_t             pfxlen =
                                        sizeof(NGX_HTTP_AUTOCERT_WK_PREFIX) - 1;

    /*
     * r->uri is already normalized here: ngx_http_process_request_uri() runs
     * during request-line parsing, before ANY phase, and resolves %xx escapes
     * and "." / ".." segments. Duplicate slashes are merged by default; with
     * merge_slashes off they can only make this literal prefix comparison miss
     * a challenge URI (a false negative), not bypass the token checks. A future
     * phase move must preserve that ordering or this argument no longer holds.
     */
    if (r->uri.len < pfxlen
        || ngx_strncmp(r->uri.data, NGX_HTTP_AUTOCERT_WK_PREFIX, pfxlen) != 0)
    {
        return NGX_DECLINED; /* not our path — let others handle it */
    }

    ascf = ngx_http_get_module_srv_conf(r, ngx_http_autocert_module);
    if (ascf == NULL || ascf->enable != 1) {
        return NGX_DECLINED;
    }

    /*
     * From here the request is under /.well-known/acme-challenge/ — it is ours.
     * Never NGX_DECLINED past this point, or a static/user handler could serve
     * a bogus challenge response. Anything malformed is a 4xx.
     */
    amcf = ngx_http_get_module_main_conf(r, ngx_http_autocert_module);
    if (amcf->challenge_zone == NULL) {
        return NGX_HTTP_NOT_FOUND;
    }

    if (!(r->method & (NGX_HTTP_GET | NGX_HTTP_HEAD))) {
        /* RFC 9110 §15.5.6: a 405 MUST carry an Allow header. */
        ngx_table_elt_t  *allow;

        allow = ngx_list_push(&r->headers_out.headers);
        if (allow != NULL) {
            allow->hash = 1;
            ngx_str_set(&allow->key, "Allow");
            ngx_str_set(&allow->value, "GET, HEAD");
        }
        return NGX_HTTP_NOT_ALLOWED;
    }

    /*
     * Drain any request body before producing our own response. A GET/HEAD may
     * still carry a Content-Length / chunked body; a post-read-phase handler
     * that emits output without discarding it leaves those bytes in the
     * connection buffer, desyncing keepalive framing (the next pipelined
     * request mis-parses the leftover as its start line). Mirrors
     * ngx_http_stub_status_module.
     *
     * Note the body-size cap does not apply to challenge URIs: this handler
     * finalizes the request in POST_READ, so ngx_http_core_find_config_phase()
     * -- which is where client_max_body_size is enforced -- never runs. (For a
     * body that does not drain synchronously the discard also sets
     * r->discard_body, which that check honours, but the phase is unreached
     * either way.) The discard is streaming, so an oversized body costs
     * bandwidth, not memory.
     */
    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    /* the token is the single path segment after the prefix */
    token.data = r->uri.data + pfxlen;
    token.len = r->uri.len - pfxlen;
    if (token.len == 0
        || ngx_strlchr(token.data, token.data + token.len, '/') != NULL)
    {
        return NGX_HTTP_NOT_FOUND;
    }

    rc = ngx_autocert_challenge_get(amcf->challenge_zone, &token, r->pool,
                                    &keyauth);
    if (rc == NGX_DECLINED) {
        return NGX_HTTP_NOT_FOUND;
    }
    if (rc != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = keyauth.len;
    ngx_str_set(&r->headers_out.content_type, "text/plain");
    r->headers_out.content_type_len = r->headers_out.content_type.len;

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    b = ngx_create_temp_buf(r->pool, keyauth.len);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    b->last = ngx_cpymem(b->pos, keyauth.data, keyauth.len);
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


/*
 * autocert_resolver <addr> [addr...];
 *
 * Build the ngx_resolver the helper uses for outbound ACME DNS. Created at
 * config time so it lives in the cycle pool and is reachable from the helper
 * process (same cycle); the helper has no ngx_conf_t to build one itself.
 */
static char *
ngx_http_autocert_resolver(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;

    ngx_str_t  *value = cf->args->elts;

    if (amcf->resolver != NULL) {
        return "is duplicate";
    }

    amcf->resolver = ngx_resolver_create(cf, &value[1], cf->args->nelts - 1);
    if (amcf->resolver == NULL) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/*
 * autocert on|off;
 *
 * arg[1] is the on/off flag. The ACME account email is set by autocert_contact.
 */
static char *
ngx_http_autocert(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_srv_conf_t  *ascf = conf;

    ngx_str_t  *value;

    if (ascf->enable != NGX_CONF_UNSET) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_strcasecmp(value[1].data, (u_char *) "on") == 0) {
        ascf->enable = 1;
        ascf->enable_local = 1;

#if (NGX_THREADS)
        if (ngx_http_autocert_reserve_keygen_pool(cf, NGX_AUTOCERT_POOL_ENABLED)
            != NGX_OK)
        {
            return NGX_CONF_ERROR;
        }
#endif

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                       "autocert: directive parsed: on (cmd_type %xi)",
                       cf->cmd_type);


    } else if (ngx_strcasecmp(value[1].data, (u_char *) "off") == 0) {
        ascf->enable = 0;

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                       "autocert: directive parsed: off");

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid value \"%V\" in \"autocert\" directive, "
                           "expected \"on\" or \"off\"", &value[1]);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/* ACME account contact email (autocert_contact <email>). Split out of the old
 * `autocert on <email>` positional arg for config clarity; per-CA resolution
 * (first non-empty contact in a CA group) is unchanged. */
static char *
ngx_http_autocert_contact(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_srv_conf_t  *ascf = conf;
    ngx_str_t                     *value = cf->args->elts;
    u_char                        *at;

    if (ascf->email.len != 0) {
        return "is duplicate";
    }

    /*
     * Minimal validation: an ACME contact must look like an email (a single
     * '@' with text either side). Full RFC validation is the CA's job; this
     * only catches obvious config typos.
     */
    at = ngx_strlchr(value[1].data, value[1].data + value[1].len, '@');

    if (at == NULL
        || at == value[1].data
        || at == value[1].data + value[1].len - 1
        || ngx_strlchr(at + 1, value[1].data + value[1].len, '@') != NULL)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid email \"%V\" in \"autocert_contact\"",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    /*
     * Audit MINOR: the account email is embedded verbatim in the newAccount
     * JWS payload (ngx_autocert_account.c's "contact":["mailto:<email>"]).
     * That path already runs ngx_autocert_account_json_safe() before POSTing,
     * but only at ACME-bootstrap time — a JSON-unsafe contact previously
     * passed `nginx -t` and failed only later, as an opaque account-bootstrap
     * error. Run the same check here so it fails config parse instead.
     */
    if (!ngx_autocert_account_json_safe(&value[1])) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "autocert_contact: \"%V\" contains a control "
                           "character, '\"', or '\\' and cannot be embedded "
                           "in the ACME account request", &value[1]);
        return NGX_CONF_ERROR;
    }

    ascf->email = value[1];

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                   "autocert: account contact \"%V\"", &ascf->email);

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_autocert_map_key_type(ngx_str_t *s, ngx_uint_t *out)
{
    if (ngx_strcasecmp(s->data, (u_char *) "secp384r1") == 0
        || ngx_strcasecmp(s->data, (u_char *) "p384") == 0
        || ngx_strcasecmp(s->data, (u_char *) "p-384") == 0
        || ngx_strcasecmp(s->data, (u_char *) "ecdsa-p384") == 0)
    {
        *out = NGX_HTTP_AUTOCERT_KEY_P384;  return NGX_OK;
    }
    if (ngx_strcasecmp(s->data, (u_char *) "secp256r1") == 0
        || ngx_strcasecmp(s->data, (u_char *) "prime256v1") == 0
        || ngx_strcasecmp(s->data, (u_char *) "p256") == 0
        || ngx_strcasecmp(s->data, (u_char *) "p-256") == 0
        || ngx_strcasecmp(s->data, (u_char *) "ecdsa-p256") == 0)
    {
        *out = NGX_HTTP_AUTOCERT_KEY_P256;  return NGX_OK;
    }
    if (ngx_strcasecmp(s->data, (u_char *) "rsa2048") == 0
        || ngx_strcasecmp(s->data, (u_char *) "rsa-2048") == 0)
    {
        *out = NGX_HTTP_AUTOCERT_KEY_RSA2048;  return NGX_OK;
    }
    if (ngx_strcasecmp(s->data, (u_char *) "rsa3072") == 0
        || ngx_strcasecmp(s->data, (u_char *) "rsa-3072") == 0
        || ngx_strcasecmp(s->data, (u_char *) "rsa") == 0)
    {
        *out = NGX_HTTP_AUTOCERT_KEY_RSA3072;  return NGX_OK;
    }
    if (ngx_strcasecmp(s->data, (u_char *) "rsa4096") == 0
        || ngx_strcasecmp(s->data, (u_char *) "rsa-4096") == 0)
    {
        *out = NGX_HTTP_AUTOCERT_KEY_RSA4096;  return NGX_OK;
    }
    return NGX_ERROR;
}

static char *
ngx_http_autocert_key_type(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;

    ngx_str_t   *value = cf->args->elts;
    ngx_uint_t  *kt, kv, i, j;
    ngx_uint_t   have_ec = 0, have_rsa = 0;
    ngx_autocert_tls_caps_t  caps;

    if (amcf->key_types != NGX_CONF_UNSET_PTR) {
        return "is duplicate";
    }

    if (cf->args->nelts - 1 > 4) {
        return "accepts at most 4 key types";
    }

    amcf->key_types = ngx_array_create(cf->pool, cf->args->nelts - 1,
                                       sizeof(ngx_uint_t));
    if (amcf->key_types == NULL) {
        return NGX_CONF_ERROR;
    }

    for (i = 1; i < cf->args->nelts; i++) {
        if (ngx_http_autocert_map_key_type(&value[i], &kv) != NGX_OK) {
            ngx_conf_log_error(
                NGX_LOG_EMERG, cf, 0,
                "invalid key type \"%V\" in \"autocert_key_type\", "
                "expected p256, p384, rsa2048, rsa3072 (rsa) "
                "or rsa4096",
                &value[i] );
            return NGX_CONF_ERROR;
        }

        kt = amcf->key_types->elts;
        for (j = 0; j < amcf->key_types->nelts; j++) {
            if (kt[j] == kv) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "duplicate key type \"%V\" in "
                                   "\"autocert_key_type\"", &value[i]);
                return NGX_CONF_ERROR;
            }
        }

        if (ngx_http_autocert_keytype_is_rsa(kv)) {
            if (have_rsa) {
                return "lists more than one RSA key type "
                       "(at most one RSA + one ECDSA allowed)";
            }
            have_rsa = 1;
        } else {
            if (have_ec) {
                return "lists more than one ECDSA key type "
                       "(at most one RSA + one ECDSA allowed)";
            }
            have_ec = 1;
        }

        kt = ngx_array_push(amcf->key_types);
        if (kt == NULL) {
            return NGX_CONF_ERROR;
        }
        *kt = kv;
    }

#if (NGX_THREADS)
    /* RSA leaf keygen also needs the pool reserved before core init. */
    if (have_rsa
        && ngx_http_autocert_reserve_keygen_pool(cf, NGX_AUTOCERT_POOL_NEEDED)
           != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }
#endif

    /* keep the scalar in sync for the not-yet-array-aware consumers */
    amcf->key_type = *(ngx_uint_t *) amcf->key_types->elts;

    kt = amcf->key_types->elts;
    for (i = 0; i < amcf->key_types->nelts; i++) {
        if (kt[i] == NGX_HTTP_AUTOCERT_KEY_P384) {
            ngx_autocert_tls_probe(NULL, NULL, &caps);
            if (!caps.p384) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "\"autocert_key_type p384\" needs P-384 "
                                   "ECDSA, which %s does not offer",
                                   OpenSSL_version(OPENSSL_VERSION));
                return NGX_CONF_ERROR;
            }
            break;
        }
    }

    return NGX_CONF_OK;
}


/*
 * Like ngx_conf_set_num_slot, but writes through an ngx_uint_t * instead of
 * an ngx_int_t *. ngx_conf_set_num_slot would write a signed value into this
 * unsigned field via NGX_CONF_UNSET's bit pattern happening to match
 * NGX_CONF_UNSET_UINT at this width; this setter keeps the field's type and
 * its duplicate/negative checks explicit instead of relying on that.
 */
static char *
ngx_http_autocert_uint_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char        *p = conf;
    ngx_str_t   *value;
    ngx_int_t    n;
    ngx_uint_t  *field;

    field = (ngx_uint_t *) (p + cmd->offset);

    if (*field != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    value = cf->args->elts;

    n = ngx_atoi(value[1].data, value[1].len);
    if (n == NGX_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid number \"%V\"", &value[1]);
        return NGX_CONF_ERROR;
    }

    *field = (ngx_uint_t) n;

    return NGX_CONF_OK;
}


#if !(NGX_AUTOCERT_TEST)
static char *
ngx_http_autocert_ignored(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                       "\"%V\" has no effect and can be removed", &cmd->name);
    return NGX_CONF_OK;
}
#endif


static char *
ngx_http_autocert_store(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;

    ngx_str_t  *value = cf->args->elts;

    if (amcf->store != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    /* "default" is the module's own hardened layout (was "secure" — renamed so
     * it doesn't imply the certbot layout is insecure). "secure" still
     * accepted, with a warning. */
    if (ngx_strcmp(value[1].data, "secure") == 0) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "\"autocert_store_layout secure\" is deprecated, "
                           "use \"default\"");
        amcf->store = NGX_HTTP_AUTOCERT_STORE_SECURE;

    } else if (ngx_strcmp(value[1].data, "default") == 0) {
        amcf->store = NGX_HTTP_AUTOCERT_STORE_SECURE;

    } else if (ngx_strcmp(value[1].data, "certbot") == 0) {
        amcf->store = NGX_HTTP_AUTOCERT_STORE_CERTBOT;

    } else {
        ngx_conf_log_error(
            NGX_LOG_EMERG, cf, 0,
            "invalid layout \"%V\" in \"autocert_store_layout\", "
            "expected \"default\" or \"certbot\"",
            &value[1] );
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_autocert_shared_certificate(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;
    ngx_str_t                     *value = cf->args->elts;

    if (amcf->shared_client_cert.data != NULL) {
        return "is duplicate";
    }

    if (value[1].len == 0 || value[2].len == 0) {
        return "requires non-empty certificate and key paths";
    }

    amcf->shared_client_cert = value[1];
    amcf->shared_client_key = value[2];

    if (ngx_conf_full_name(cf->cycle, &amcf->shared_client_cert, 1) != NGX_OK
        || ngx_conf_full_name(cf->cycle, &amcf->shared_client_key, 1) != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_autocert_challenge(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;

    ngx_str_t  *value = cf->args->elts;

    if (amcf->challenge != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    if (ngx_strcmp(value[1].data, "http-01") == 0) {
        amcf->challenge = NGX_HTTP_AUTOCERT_CHALLENGE_HTTP_01;

    } else if (ngx_strcmp(value[1].data, "tls-alpn-01") == 0) {
        amcf->challenge = NGX_HTTP_AUTOCERT_CHALLENGE_TLS_ALPN_01;

    } else if (ngx_strcmp(value[1].data, "dns-01") == 0) {
        amcf->challenge = NGX_HTTP_AUTOCERT_CHALLENGE_DNS_01;

    } else {
        ngx_conf_log_error(
            NGX_LOG_EMERG, cf, 0,
            "invalid challenge \"%V\" in \"autocert_challenge\", "
            "expected \"http-01\", \"tls-alpn-01\" or \"dns-01\"",
            &value[1] );
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


#if (NGX_AUTOCERT_TEST)

/*
 * autocert_test_challenge <token> <keyauth>;  (TEST-ONLY)
 *
 * Records a single token/keyauth pair in the main conf; the helper inserts it
 * into the challenge store at startup. Lets CI fetch
 * /.well-known/acme-challenge/<token> and assert <keyauth> without running a
 * real ACME order. Bounded to the same limits the store enforces.
 */
static char *
ngx_http_autocert_test_challenge(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;
    ngx_str_t                      *value = cf->args->elts;

    if (amcf->test_token.len != 0) {
        return "is duplicate";
    }

    if (value[1].len == 0 || value[1].len > NGX_AUTOCERT_TOKEN_MAX
        || value[2].len == 0 || value[2].len > NGX_AUTOCERT_KEYAUTH_MAX)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid token/keyauth length in "
                           "\"autocert_test_challenge\"");
        return NGX_CONF_ERROR;
    }

    if (ngx_strlchr(value[1].data, value[1].data + value[1].len, '/')
        != NULL)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "token must not contain '/' in "
                           "\"autocert_test_challenge\"");
        return NGX_CONF_ERROR;
    }

    amcf->test_token = value[1];
    amcf->test_keyauth = value[2];

    ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                       "\"autocert_test_challenge\" is test-only and should "
                       "not be used in production configs");

    return NGX_CONF_OK;
}


/*
 * autocert_test_alpn <domain> <keyauth>;  (TEST-ONLY)
 *
 * Records a single domain/keyauth pair in the main conf; the helper builds the
 * RFC 8737 challenge certificate for it at startup and inserts it into the ALPN
 * store. Lets CI negotiate ALPN "acme-tls/1" + SNI=<domain> and assert the
 * acmeIdentifier cert is served, without running a real ACME order. Bounded to
 * the same limits the store enforces.
 */
static char *
ngx_http_autocert_test_alpn(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;
    ngx_str_t                      *value = cf->args->elts;

    if (amcf->test_alpn_domain.len != 0) {
        return "is duplicate";
    }

    if (value[1].len == 0 || value[1].len > NGX_AUTOCERT_ALPN_DOMAIN_MAX
        || value[2].len == 0 || value[2].len > NGX_AUTOCERT_KEYAUTH_MAX)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid domain/keyauth length in "
                           "\"autocert_test_alpn\"");
        return NGX_CONF_ERROR;
    }

    if (value[1].data[0] == '.'
        || ngx_strlchr(value[1].data, value[1].data + value[1].len, '/')
           != NULL)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid domain in \"autocert_test_alpn\"");
        return NGX_CONF_ERROR;
    }

    amcf->test_alpn_domain = value[1];
    amcf->test_alpn_keyauth = value[2];

    ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                       "\"autocert_test_alpn\" is test-only and should "
                       "not be used in production configs");

    return NGX_CONF_OK;
}


/*
 * autocert_test_runtime_request <host>;  (TEST-ONLY)
 *
 * Records a single host in the main conf; the driver's kick handler inserts
 * it into requests_zone as REQUESTED once, via ngx_autocert_requests_ensure()
 * -- the SAME path a real consumer module (label-autoconf) would use. This
 * host is deliberately NOT added to amcf->names, so it dedupes as genuinely
 * runtime (not a config name) and exercises the full A3 drain/order -> A4
 * serve -> A6 persist lifecycle end to end (autolabel C). Bounded to the same
 * length cap the requests_zone insert enforces; the LDH/charset gate itself
 * lives in ngx_autocert_requests_ensure() and is applied at seed time.
 */
static char *
ngx_http_autocert_test_runtime_request(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_autocert_main_conf_t  *amcf = conf;
    ngx_str_t                      *value = cf->args->elts;

    if (amcf->test_runtime_host.len != 0) {
        return "is duplicate";
    }

    if (value[1].len == 0 || value[1].len > NGX_AUTOCERT_REQUEST_NAME_MAX) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid host length in "
                           "\"autocert_test_runtime_request\"");
        return NGX_CONF_ERROR;
    }

    amcf->test_runtime_host = value[1];

    ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                       "\"autocert_test_runtime_request\" is test-only and "
                       "should not be used in production configs");

    return NGX_CONF_OK;
}

/* A request to a fixture location can act as an independent consumer. */
static ngx_int_t
ngx_http_autocert_test_runtime_ensure(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_autocert_main_conf_t  *amcf;
    ngx_uint_t                     state;

    (void) data;
    amcf = ngx_http_get_module_main_conf(r, ngx_http_autocert_module);
    state = ngx_autocert_requests_ensure(amcf->requests_zone,
                                        &r->headers_in.server);
    if (state > NGX_AUTOCERT_REQ_DENIED) {
        return NGX_ERROR;
    }
    v->data = (u_char *) "012345" + state;
    v->len = 1;
    v->valid = 1;
    v->not_found = 0;
    v->no_cacheable = 1;
    return NGX_OK;
}

#endif /* NGX_AUTOCERT_TEST */
