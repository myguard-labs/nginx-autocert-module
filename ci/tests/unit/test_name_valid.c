/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the config-time name/contact validators (audit MINOR):
 *   - ngx_autocert_dns_name_valid() (ngx_autocert_ident.h) — LDH/length shape
 *     check for an issuable server_name/autocert_wildcard value, called from
 *     ngx_http_autocert_add_name() (ngx_http_autocert_module.c) before the
 *     name is embedded verbatim, unescaped, in the ACME newOrder JSON
 *     (ngx_autocert_order_new_order) and used as a filesystem path segment.
 *   - ngx_autocert_account_json_safe() (ngx_autocert_account.c, exposed via
 *     ngx_autocert_account.h) — reused here for the SAME config-time gate on
 *     autocert_contact, so a JSON-unsafe contact email fails `nginx -t`
 *     instead of surfacing only as a runtime newAccount POST error.
 *
 * Both a wildcard name ("*.example.com") and a punycode/IDNA label
 * ("xn--...") MUST still be accepted — that negative-space case is the one
 * an over-strict validator here would break, taking a working config down.
 *
 * ngx_autocert_dns_name_valid is `static ngx_inline` in a header shared
 * across the CORE/HTTP modules and the standalone crypto unit tests (same
 * file ngx_autocert_str_is_ip lives in, exercised by test_ipident.c) — no
 * extraction needed, this TU just includes it. ngx_autocert_account_json_safe
 * is declared non-static in ngx_autocert_account.h; this TU links its
 * definition via the same slice extract_jsonsafe.sh produces for
 * test_account_jsonsafe.c, rather than the whole account state machine.
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include <ngx_config.h>
#include <ngx_core.h>

/* Log + cycle stubs referenced by the linked nginx string/inet objects and
 * by ngx_autocert_account.c's error paths (never exercised for real here). */
volatile ngx_cycle_t  *ngx_cycle;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) err; (void) fmt;
}

#include "src/ngx_http_autocert_conf.h"  /* ngx_autocert_ident.h */
#include <ngx_http_ssl_module.h>
#include "src/ngx_autocert_alpn.h"

/*
 * Only json_safe is used here. log_safe is `static` in production, so pulling
 * its slice in unused would trip -Werror=unused-function.
 */
#define NGX_AUTOCERT_SLICE_SKIP_ngx_autocert_account_log_safe

#include "generated_jsonsafe.inc" /* ngx_autocert_account_json_safe */

#include <stdio.h>
#include <string.h>


static int  failures;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)


#define STR(s)  { sizeof(s) - 1, (u_char *) (s) }


static int
name_ok(const char *lit)
{
    ngx_str_t  s;
    s.data = (u_char *) lit;
    s.len = ngx_strlen(lit);
    return (int) ngx_autocert_dns_name_valid(&s);
}

static int
email_ok(const char *lit)
{
    ngx_str_t  s;
    s.data = (u_char *) lit;
    s.len = ngx_strlen(lit);
    return (int) ngx_autocert_account_json_safe(&s);
}


#if (NGX_PCRE)

/* Model the regex engine's return values without running any regex. The e2e
 * suite separately exercises native name registration and handshake routing. */
static ngx_int_t   regex_result[2];
static ngx_flag_t  hash_init_failed;
static ngx_uint_t  regex_log_level;
static void       *hash_scratch;
static unsigned    regex_calls, regex_errors, hash_inits;

ngx_module_t  ngx_http_autocert_module = { .ctx_index = 0 };
ngx_module_t  ngx_http_ssl_module = { .ctx_index = 1 };

ngx_str_t
ngx_autocert_alpn_name(const ngx_str_t *identifier, u_char *buf)
{
    ngx_str_t  reverse = ngx_string("10.2.0.192.in-addr.arpa");

    (void) identifier; (void) buf;
    return reverse;
}

ngx_int_t
ngx_regex_exec(ngx_regex_t *re, ngx_str_t *s, int *captures, ngx_uint_t size)
{
    (void) re; (void) s; (void) captures; (void) size;
    return regex_result[regex_calls++ % 2];
}

ngx_int_t
ngx_hash_keys_array_init(ngx_hash_keys_arrays_t *ha, ngx_uint_t type)
{
    (void) type;
    hash_inits++;
    if (hash_init_failed) {
        return NGX_ERROR;
    }
    hash_scratch = ngx_palloc(ha->temp_pool, 64);
    return hash_scratch != NULL ? NGX_OK : NGX_ERROR;
}

ngx_int_t
ngx_hash_add_key(ngx_hash_keys_arrays_t *ha, ngx_str_t *key, void *value,
    ngx_uint_t flags)
{
    (void) ha; (void) key; (void) value; (void) flags;
    return NGX_OK;
}

void
ngx_conf_log_error(ngx_uint_t level, ngx_conf_t *cf, ngx_err_t err,
    const char *fmt, ...)
{
    (void) cf; (void) err; (void) fmt;
    regex_log_level = level;
    regex_errors++;
}

#include "generated_reverse_sni.inc"

static void
test_reverse_sni(void)
{
    ngx_log_t                  log = { 0 };
    ngx_conf_t                 cf = { .log = &log };
    ngx_pool_t                *scratch = NULL;
    void                      *slot;
    u_char                    *temp_last;
    ngx_http_conf_addr_t       addr = { 0 };
    ngx_http_core_srv_conf_t   servers[3] = { 0 };
    ngx_http_core_srv_conf_t  *order[] = { &servers[0], &servers[1], &servers[2] };
    ngx_http_core_srv_conf_t  *selected;
    ngx_http_regex_t           regex = { 0 };
    ngx_http_server_name_t     names[] = {
        { .regex = &regex }, { .regex = &regex },
        { .name = STR("*.example.test") }
    };
    ngx_str_t                  host = ngx_string("ip.example.test");
    unsigned                   i;

    cf.temp_pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, &log);
    CHECK(cf.temp_pool != NULL, "create the config temp pool");
    if (cf.temp_pool == NULL) {
        return;
    }
    temp_last = cf.temp_pool->d.last;

    addr.servers.elts = order;
    addr.servers.nelts = 1;
    addr.default_server = &servers[0];
    for (i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
        servers[i].server_names.elts = &names[i];
        servers[i].server_names.nelts = 1;
    }

    regex_result[0] = NGX_REGEX_NO_MATCHED - 1;
    regex_result[1] = 0;
    CHECK(ngx_http_autocert_sni_server(&cf, &addr, &host, &scratch, &selected)
          == NGX_OK && selected == &servers[0]
          && scratch == NULL && hash_inits == 0
          && regex_calls == 0 && regex_errors == 0,
          "sole noncapturing server skips name tables and regex evaluation");

    servers[0].captures = 1;
    CHECK(ngx_http_autocert_sni_server(&cf, &addr, &host, &scratch, &selected)
          == NGX_DECLINED && hash_inits == 1 && regex_calls == 1
          && regex_errors == 1 && regex_log_level == NGX_LOG_WARN,
          "sole capturing server is unanswerable and logs a warning on regex error");

    servers[0].captures = 0;
    addr.servers.nelts = sizeof(order) / sizeof(order[0]);
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_sni_server(&cf, &addr, &host, &scratch, &selected)
          == NGX_OK && selected == &servers[2]
          && regex_calls == 0 && regex_errors == 0,
          "wildcard beats the default without calling the regex engine");

    slot = hash_scratch;
    for (i = 0; i < 3; i++) {
        CHECK(ngx_http_autocert_sni_server(&cf, &addr, &host, &scratch, &selected)
              == NGX_OK && selected == &servers[2] && hash_scratch == slot,
              "repeated shared-listener lookups reuse scratch space");
    }
    CHECK(cf.temp_pool->d.last == temp_last,
          "reverse SNI leaves the config temp pool untouched");

    servers[2].server_names.nelts = 0;
    regex_calls = 0;
    CHECK(ngx_http_autocert_sni_server(&cf, &addr, &host, &scratch, &selected)
          == NGX_DECLINED && regex_calls == 1 && regex_errors == 1,
          "regex engine error ends reverse SNI selection");

    regex_calls = 0;
    regex_errors = 0;
    regex_result[0] = NGX_REGEX_NO_MATCHED;
    CHECK(ngx_http_autocert_sni_server(&cf, &addr, &host, &scratch, &selected)
          == NGX_OK && selected == &servers[1]
          && regex_calls == 2 && regex_errors == 0,
          "regex non-match allows a later match");

    regex_calls = 0;
    regex_result[1] = NGX_REGEX_NO_MATCHED;
    CHECK(ngx_http_autocert_sni_server(&cf, &addr, &host, &scratch, &selected)
          == NGX_OK && selected == &servers[0]
          && regex_calls == 2 && regex_errors == 0,
          "regex non-matches leave the configured default available");

    if (scratch != NULL) {
        ngx_destroy_pool(scratch);
    }
    ngx_destroy_pool(cf.temp_pool);
}

static void
test_reverse_sni_listener(void)
{
    ngx_log_t                     log = { 0 };
    ngx_conf_t                    cf = { .log = &log };
    ngx_pool_t                   *scratch = NULL;
    ngx_http_autocert_srv_conf_t  ac = { .enable = 1 };
    ngx_http_ssl_srv_conf_t       ssl = { 0 };
    void                        *srv_conf[] = { &ac, &ssl };
    ngx_http_conf_ctx_t           ctx = { .srv_conf = srv_conf };
    ngx_http_core_srv_conf_t     servers[] = { { .ctx = &ctx }, { .ctx = &ctx } };
    ngx_http_core_srv_conf_t    *first = &servers[0], *second = &servers[1];
    ngx_http_regex_t              regex = { 0 };
    ngx_http_server_name_t        regex_name = { .regex = &regex };
    struct sockaddr_in           addrs[] = {
        { .sin_family = AF_INET }, { .sin_family = AF_INET }
    };
    ngx_http_conf_addr_t          listeners[] = {
        { .opt = { .sockaddr = (struct sockaddr *) &addrs[0], .ssl = 1,
                   .wildcard = 1 },
          .default_server = &servers[0], .servers = { .elts = &first, .nelts = 1 } },
        { .opt = { .sockaddr = (struct sockaddr *) &addrs[1], .ssl = 1 },
          .default_server = &servers[1], .servers = { .elts = &second, .nelts = 1 } }
    };
    ngx_http_conf_port_t          port = {
        .port = 443, .addrs = { .elts = listeners, .nelts = 2 }
    };
    ngx_array_t                   ports = { .elts = &port, .nelts = 1 };
    ngx_http_core_main_conf_t     cmcf = { .ports = &ports };
    ngx_str_t                     ip = ngx_string("192.0.2.10");

    cf.temp_pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, &log);
    CHECK(cf.temp_pool != NULL, "create the listener test config temp pool");
    if (cf.temp_pool == NULL) {
        return;
    }

    addrs[1].sin_addr.s_addr = htonl(0xc000020a);
    servers[0].captures = 1;
    servers[0].server_names.elts = &regex_name;
    servers[0].server_names.nelts = 1;
    regex_result[0] = NGX_REGEX_NO_MATCHED - 1;
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_ip_tls443(&cf, &cmcf, &ip, AF_INET, NULL, &scratch)
          == 1
          && scratch == NULL && regex_calls == 0 && regex_errors == 0,
          "an exact TLS listener bypasses a lower-ranked listener's regex");

    listeners[1].opt.ssl = 0;
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_ip_tls443(&cf, &cmcf, &ip, AF_INET, NULL, &scratch)
          == 0
          && scratch == NULL && regex_calls == 0 && regex_errors == 0,
          "an exact plaintext listener still rules out a TLS wildcard");

    listeners[0].opt.ssl = 0;
    listeners[1].opt.ssl = 1;
    listeners[0].opt.wildcard = 0;
    addrs[1].sin_addr.s_addr = htonl(0xc000020b);
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_ip_tls443(&cf, &cmcf, &ip, AF_INET, NULL, &scratch)
          == 1
          && scratch == NULL && regex_calls == 0 && regex_errors == 0,
          "unknown address fallback skips plaintext listeners");

    listeners[0].opt.ssl = 1;
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_ip_tls443(&cf, &cmcf, &ip, AF_INET, NULL, &scratch)
          == 0
          && regex_calls == 1 && regex_errors == 1,
          "unknown address cannot answer TLS after an eligible regex error");

    regex_result[0] = NGX_REGEX_NO_MATCHED;
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_ip_tls443(&cf, &cmcf, &ip, AF_INET, NULL, &scratch)
          == 1 && regex_calls == 1 && regex_errors == 0,
          "unknown address can answer TLS through the non-matching listener's default");

    hash_init_failed = 1;
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_ip_tls443(&cf, &cmcf, &ip, AF_INET, NULL, &scratch)
          == NGX_ERROR && regex_calls == 0 && regex_errors == 0,
          "unknown address propagates a fatal TLS name table initialization failure");
    hash_init_failed = 0;

    listeners[0].opt.wildcard = 1;
    regex_result[0] = NGX_REGEX_NO_MATCHED - 1;
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_ip_tls443(&cf, &cmcf, &ip, AF_INET, NULL, &scratch)
          == 0
          && regex_calls == 1 && regex_errors == 1,
          "the selected listener cannot answer TLS after a regex error");

    hash_init_failed = 1;
    regex_calls = regex_errors = 0;
    CHECK(ngx_http_autocert_ip_tls443(&cf, &cmcf, &ip, AF_INET, NULL, &scratch)
          == NGX_ERROR && regex_calls == 0 && regex_errors == 0,
          "the selected listener propagates a fatal TLS name table initialization failure");
    hash_init_failed = 0;

    if (scratch != NULL) {
        ngx_destroy_pool(scratch);
    }
    ngx_destroy_pool(cf.temp_pool);
}

#endif


int
main(void)
{
    /* --- accepted: ordinary concrete names --- */
    CHECK(name_ok("example.com") == 1, "accepts a plain domain");
    CHECK(name_ok("a.b.example.com") == 1, "accepts a multi-label domain");
    CHECK(name_ok("ex-ample.com") == 1, "accepts an internal hyphen");
    CHECK(name_ok("a.co") == 1, "accepts a short single-char label");

    /* --- accepted: the negative-space case the fix must NOT break --- */
    CHECK(name_ok("*.example.com") == 1,
          "REQUIRED: accepts a leading-label wildcard");
    CHECK(name_ok("*.a.example.com") == 1,
          "REQUIRED: accepts a wildcard over a multi-label rest");
    CHECK(name_ok("xn--fsq.example.com") == 1,
          "REQUIRED: accepts a punycode/IDNA label (plain LDH, not decoded)");
    CHECK(name_ok("*.xn--fsq.example.com") == 1,
          "REQUIRED: accepts a wildcard over a punycode rest");
    CHECK(name_ok("xn--80akhbyknj4f.xn--p1ai") == 1,
          "REQUIRED: accepts an all-punycode domain (both labels xn--)");

    /* --- rejected: would corrupt the ACME order JSON or the path segment --- */
    CHECK(name_ok("") == 0, "rejects the empty name");
    CHECK(name_ok(".example.com") == 0, "rejects a leading dot");
    CHECK(name_ok("example.com.") == 0, "rejects a trailing dot");
    CHECK(name_ok("example..com") == 0, "rejects an empty label");
    CHECK(name_ok("-example.com") == 0, "rejects a label starting with '-'");
    CHECK(name_ok("example-.com") == 0, "rejects a label ending with '-'");
    CHECK(name_ok("exa\"mple.com") == 0,
          "rejects a JSON-breaking double quote");
    CHECK(name_ok("exa\\mple.com") == 0, "rejects a JSON-breaking backslash");
    CHECK(name_ok("example.com\n") == 0,
          "rejects an embedded control byte (newline)");
    CHECK(name_ok("exa mple.com") == 0, "rejects an embedded space");
    CHECK(name_ok("exam*ple.com") == 0,
          "rejects a non-leading '*' (only the sole leading wildcard form "
          "reaches this check with a '*' at all)");

    /* label-length and total-length boundaries (RFC 1035/1123) */
    {
        char    label64[65];
        char    buf[300];
        size_t  i;

        memset(label64, 'a', 64);
        label64[64] = '\0';
        {
            char  name[80];
            snprintf(name, sizeof(name), "%s.com", label64);
            CHECK(name_ok(name) == 0, "rejects a 64-byte label (max is 63)");
        }
        {
            char  label63[64];
            char  name[80];
            memset(label63, 'a', 63);
            label63[63] = '\0';
            snprintf(name, sizeof(name), "%s.com", label63);
            CHECK(name_ok(name) == 1, "accepts a 63-byte label (boundary)");
        }

        /* 254 total bytes (one over the 253 RFC 1035 cap): a run of "a."
         * labels padded to exactly 254 chars. */
        for (i = 0; i < sizeof(buf) - 1; i++) {
            buf[i] = (i % 2 == 0) ? 'a' : '.';
        }
        buf[253] = '\0'; /* exactly 253 -- must still be accepted */
        CHECK(buf[252] != '.', "253-byte fixture does not end mid-label");
        CHECK(name_ok(buf) == 1, "accepts a name of exactly 253 bytes");

        buf[253] = 'a';
        buf[254] = '\0'; /* 254 bytes -- must be rejected */
        CHECK(name_ok(buf) == 0, "rejects a name of 254 bytes (over cap)");

        /*
         * The cap is on the WHOLE name, so a wildcard does not buy two extra
         * bytes: "*." plus a 253-byte suffix is 255 total and must be
         * rejected. Measuring only the post-"*." remainder accepted it.
         */
        {
            char  wild[sizeof(buf) + 2];

            buf[253] = '\0';                    /* back to a 253-byte name */
            snprintf(wild, sizeof(wild), "*.%s", buf);
            CHECK(strlen(wild) == 255, "wildcard fixture is 255 bytes total");
            CHECK(name_ok(wild) == 0,
                  "rejects a wildcard whose FULL length exceeds 253 "
                  "(the '*.' prefix buys no extra bytes)");
        }

        /* A wildcard at exactly the cap is still accepted -- the fix must not
         * over-tighten into rejecting a legal name. */
        {
            char  wild[sizeof(buf) + 2];

            buf[251] = '\0';                    /* 251 + "*." == 253 */
            snprintf(wild, sizeof(wild), "*.%s", buf);
            CHECK(strlen(wild) == 253, "wildcard boundary fixture is 253 bytes");
            CHECK(buf[250] != '.', "wildcard boundary fixture ends a label");
            CHECK(name_ok(wild) == 1,
                  "accepts a wildcard of exactly 253 bytes (boundary)");
        }
    }

    /* --- autocert_contact: reuse of ngx_autocert_account_json_safe --- */
    CHECK(email_ok("ops@example.com") == 1, "accepts an ordinary email");
    CHECK(email_ok("ops+tag@example.com") == 1,
          "accepts an email with a '+' tag");
    CHECK(email_ok("exa\"mple@example.com") == 0,
          "rejects a JSON-breaking double quote in the contact");
    CHECK(email_ok("exa\\mple@example.com") == 0,
          "rejects a JSON-breaking backslash in the contact");

#if (NGX_PCRE)
    test_reverse_sni();
    test_reverse_sni_listener();
#endif

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
    return 0;
}
