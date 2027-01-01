/*
 * Which CA group and which name get post-quantum orders. add_name(),
 * pqc_group_policy() and apply_pqc_groups() are cut from
 * src/ngx_http_autocert_module.c by test_pqc_groups.sh; the lookup of the CA
 * group is a small stand-in without its account and trust file checks.
 *
 * The same cases run in three builds. Only the one that enforces post-quantum
 * authentication may set pqc_strict, a profile for a "require" group, or
 * names without a classical order.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_alpn.h"
#include "ngx_autocert_pqpolicy.h"

#include <stdio.h>
#include <string.h>


#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
#define ENFORCED  1
#else
#define ENFORCED  0
#endif

#define NSERVERS  4
#define URL       "https://ca.example.test/directory"


static int          failures;
static ngx_pool_t  *pool;
static ngx_log_t    test_log;
static ngx_uint_t   notices;
static char         notice[1024];

volatile ngx_cycle_t  *ngx_cycle;
ngx_module_t           ngx_http_autocert_module = { .ctx_index = 0 };
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
ngx_module_t           ngx_http_ssl_module = { .ctx_index = 1 };
#endif

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    va_list  args;
    u_char  *p;

    (void) log; (void) err;

    if (level != NGX_LOG_NOTICE) {
        return;
    }

    va_start(args, fmt);
    p = ngx_vslprintf((u_char *) notice, (u_char *) notice + sizeof(notice) - 1,
                      fmt, args);
    va_end(args);
    *p = '\0';
    notices++;
}


void
ngx_conf_log_error(ngx_uint_t level, ngx_conf_t *cf, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) cf; (void) err; (void) fmt;
}


ngx_str_t
ngx_autocert_acme_log_url(ngx_pool_t *p, const ngx_str_t *url)
{
    (void) p;
    return *url;
}


static ngx_autocert_ca_entry_t *ngx_http_autocert_ca_entry(ngx_conf_t *cf,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_ca_conf_t *cac);
static ngx_int_t ngx_http_autocert_bind_ca_email(ngx_conf_t *cf,
    ngx_autocert_ca_entry_t *entry, ngx_str_t *email);

#include "pqc_groups.inc"


static ngx_autocert_ca_entry_t *
ngx_http_autocert_ca_entry(ngx_conf_t *cf, ngx_http_autocert_main_conf_t *amcf,
    ngx_autocert_ca_conf_t *cac)
{
    ngx_uint_t                i;
    ngx_autocert_ca_entry_t  *e = amcf->ca_list->elts;

    for (i = 0; i < amcf->ca_list->nelts; i++) {
        if (ngx_http_autocert_same_ca_group(&e[i].ca_conf, cac)) {
            return &e[i];
        }
    }

    e = ngx_array_push(amcf->ca_list);
    if (e == NULL) {
        return NULL;
    }
    ngx_memzero(e, sizeof(ngx_autocert_ca_entry_t));
    e->ca_conf = *cac;
    e->names = ngx_array_create(cf->pool, 1, sizeof(ngx_str_t));

    return e->names == NULL ? NULL : e;
}


static ngx_int_t
ngx_http_autocert_bind_ca_email(ngx_conf_t *cf, ngx_autocert_ca_entry_t *entry,
    ngx_str_t *email)
{
    (void) cf; (void) entry; (void) email;
    return NGX_OK;
}


/* One configuration: servers of one CA, each with a mode and some names. */
static ngx_conf_t                     cf;
static ngx_http_autocert_main_conf_t  amcf;
static ngx_http_core_main_conf_t      cmcf;
static ngx_http_core_srv_conf_t       cscf[NSERVERS];
static ngx_http_conf_ctx_t            ctx[NSERVERS];
static ngx_http_autocert_srv_conf_t   ascf[NSERVERS];
static void                          *srv_conf[NSERVERS][2];
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
static ngx_http_ssl_srv_conf_t        sslcf[NSERVERS];
#endif
static ngx_autocert_mldsa_t           alg;
static struct ngx_autocert_shared_conf_s  *shared_store = (void *) &alg;


static void
begin(ngx_uint_t challenge)
{
    ngx_memzero(&amcf, sizeof(amcf));
    ngx_memzero(&cmcf, sizeof(cmcf));
    ngx_memzero(ascf, sizeof(ascf));
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    ngx_memzero(sslcf, sizeof(sslcf));
#endif
    ngx_memzero(&cf, sizeof(cf));
    cf.pool = pool;
    cf.log = &test_log;
    alg.name = "ML-DSA-65";
    amcf.challenge = challenge;
    ngx_str_set(&amcf.pqc_profile, "pq-profile");
    amcf.pqc_alg = &alg;
    amcf.names = ngx_array_create(pool, 1, sizeof(ngx_str_t));
    amcf.ca_list = ngx_array_create(pool, 1, sizeof(ngx_autocert_ca_entry_t));
    if (amcf.names == NULL || amcf.ca_list == NULL
        || ngx_array_init(&cmcf.servers, pool, NSERVERS,
                          sizeof(ngx_http_core_srv_conf_t *))
           != NGX_OK)
    {
        fprintf(stderr, "FAIL: allocation\n");
        exit(2);
    }
    notices = 0;
    notice[0] = '\0';
}


static void
server(ngx_uint_t mode, ngx_autocert_pqc_status_e acme, const char *name)
{
    ngx_str_t                  s;
    ngx_uint_t                 i = cmcf.servers.nelts;
    ngx_http_core_srv_conf_t **p = ngx_array_push(&cmcf.servers);

    ascf[i].enable = 1;
    ascf[i].tls_managed = 1;
    ascf[i].pqc_mode = mode;
    ascf[i].pqc_acme = acme;
    ngx_str_set(&ascf[i].ca_conf.ca, URL);
    srv_conf[i][0] = &ascf[i];
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    srv_conf[i][1] = &sslcf[i];
#endif
    ctx[i].srv_conf = srv_conf[i];
    cscf[i].ctx = &ctx[i];
    *p = &cscf[i];

    if (name != NULL) {
        s.data = (u_char *) name;
        s.len = strlen(name);
        if (ngx_http_autocert_add_name(&cf, &amcf, &ascf[i].ca_conf, &cscf[i],
                                       s)
            != NGX_OK)
        {
            CHECK(0, "add a name");
        }
    }
}


static ngx_autocert_ca_entry_t *
end(void)
{
    ngx_http_autocert_apply_pqc_groups(&cf, &amcf, &cmcf);
    CHECK(amcf.ca_list->nelts == 1 && notices == 1,
          "one CA group, one notice");
    return amcf.ca_list->elts;
}


static int
has_order(ngx_autocert_ca_entry_t *e)
{
    return e->pqc_profile.len != 0 && e->pqc_alg == &alg;
}


static int
said(const char *text)
{
    return strstr(notice, text) != NULL;
}


#define ALPN     NGX_HTTP_AUTOCERT_CHALLENGE_TLS_ALPN_01
#define REQUIRE  NGX_AUTOCERT_PQC_REQUIRE
#define ORDER    NGX_AUTOCERT_PQC_ORDER_CONFIGURED


static void
test_other_modes(void)
{
    ngx_autocert_ca_entry_t  *e;

    fprintf(stderr, "auto and hybrid\n");
    begin(NGX_HTTP_AUTOCERT_CHALLENGE_HTTP_01);
    server(NGX_AUTOCERT_PQC_AUTO, ORDER, "a.example.test");
    server(NGX_AUTOCERT_PQC_HYBRID, ORDER, "b.example.test");
    amcf.shared = shared_store;
    e = end();
    CHECK(has_order(e) && !e->pqc_strict
          && said("classical and ML-DSA-65 (post-quantum) certificates"),
          "both kinds are ordered, whatever the challenge and store");
    CHECK(!ngx_autocert_ca_only_require(e, 0)
          && !ngx_autocert_ca_only_require(e, 1),
          "no name is without a classical order");

    fprintf(stderr, "off\n");
    begin(ALPN);
    server(NGX_AUTOCERT_PQC_OFF, NGX_AUTOCERT_PQC_DISABLED, "a.example.test");
    e = end();
    CHECK(!has_order(e) && !e->pqc_strict && said("autocert_pqc is off")
          && !ngx_autocert_ca_only_require(e, 0),
          "classical orders only");

    fprintf(stderr, "auto and off\n");
    begin(ALPN);
    server(NGX_AUTOCERT_PQC_AUTO, ORDER, "a.example.test");
    server(NGX_AUTOCERT_PQC_OFF, NGX_AUTOCERT_PQC_DISABLED, NULL);
    e = end();
    CHECK(!has_order(e) && !e->pqc_strict && said("do not all use"),
          "classical orders only");
}


static void
test_strict(void)
{
    ngx_autocert_ca_entry_t  *e;

    fprintf(stderr, "require on every server\n");
    begin(ALPN);
    server(REQUIRE, ORDER, "a.example.test");
    server(REQUIRE, ORDER, "b.example.test");
    server(REQUIRE, ORDER, "a.example.test");
    server(REQUIRE, ORDER, NULL);
    e = end();
    CHECK(e->names->nelts == 2, "two names");
    CHECK(e->pqc_strict == ENFORCED && has_order(e) == ENFORCED,
          "strict orders only where authentication is enforced");
    CHECK(ngx_autocert_ca_only_require(e, 0) == ENFORCED
          && ngx_autocert_ca_only_require(e, 1) == ENFORCED,
          "no classical order for these names");
    CHECK(!ngx_autocert_ca_only_require(e, 2), "a name past the end");
#if (ENFORCED)
    CHECK(said("only ML-DSA-65 (post-quantum) certificates are ordered"),
          "the notice names the strict order");
#else
    CHECK(said("classical (RSA or ECDSA)"),
          "the notice names the classical order");
#endif
}


/* The group is refused: no strict order, no profile, one notice. */
static void
check_refused(ngx_autocert_ca_entry_t *e, const char *reason)
{
    CHECK(!e->pqc_strict && !has_order(e), "no post-quantum order");
#if (ENFORCED)
    CHECK(said(reason) && said("get no certificate"),
          "the notice gives the reason");
#else
    (void) reason;
    CHECK(said("classical (RSA or ECDSA)"),
          "the notice names the classical order");
#endif
}


static void
test_refused(void)
{
    ngx_autocert_ca_entry_t  *e;

    fprintf(stderr, "require with http-01\n");
    begin(NGX_HTTP_AUTOCERT_CHALLENGE_HTTP_01);
    server(REQUIRE, ORDER, "a.example.test");
    e = end();
    check_refused(e, "only autocert_challenge tls-alpn-01");
    CHECK(ngx_autocert_ca_only_require(e, 0) == ENFORCED,
          "and no classical order either");

    fprintf(stderr, "require with dns-01\n");
    begin(NGX_HTTP_AUTOCERT_CHALLENGE_DNS_01);
    server(REQUIRE, ORDER, "a.example.test");
    check_refused(end(), "only autocert_challenge tls-alpn-01");

    fprintf(stderr, "require with a shared store\n");
    begin(ALPN);
    amcf.shared = shared_store;
    server(REQUIRE, ORDER, "a.example.test");
    check_refused(end(), "autocert_shared_store");

    fprintf(stderr, "require without a profile for the CA\n");
    begin(ALPN);
    server(REQUIRE, NGX_AUTOCERT_PQC_CUSTOM_CA, "a.example.test");
    check_refused(end(), "not set up for this CA");
}


static void
test_shared_names(void)
{
    ngx_uint_t                other;
    ngx_autocert_ca_entry_t  *e;
    static const ngx_uint_t   modes[] = {
        NGX_AUTOCERT_PQC_AUTO, NGX_AUTOCERT_PQC_OFF, NGX_AUTOCERT_PQC_HYBRID
    };

    for (other = 0; other < sizeof(modes) / sizeof(modes[0]); other++) {
        fprintf(stderr, "require next to mode %u\n", (unsigned) modes[other]);
        begin(ALPN);
        server(REQUIRE, ORDER, "first.example.test");
        server(modes[other], ORDER, "first.example.test");
        server(modes[other], ORDER, "last.example.test");
        server(REQUIRE, ORDER, "only.example.test");
        /* The mode of the last server for a name that is already there. */
        if (ngx_http_autocert_add_name(&cf, &amcf, &ascf[3].ca_conf, &cscf[3],
                *((ngx_str_t *) amcf.names->elts + 1))
            != NGX_OK)
        {
            CHECK(0, "add a name again");
        }
        e = end();
        check_refused(e, "not all servers of this CA group");
        CHECK(!ngx_autocert_ca_only_require(e, 0),
              "a name first used by require keeps its classical order");
        CHECK(!ngx_autocert_ca_only_require(e, 1),
              "a name later used by require keeps its classical order");
        CHECK(ngx_autocert_ca_only_require(e, 2) == ENFORCED,
              "a name only require uses has none");
    }
}


int
main(void)
{
    test_log.log_level = NGX_LOG_NOTICE;
    ngx_pagesize = 4096;
    pool = ngx_create_pool(16 * 1024, &test_log);
    if (pool == NULL) {
        fprintf(stderr, "FAIL: pool\n");
        return 2;
    }

    test_other_modes();
    test_strict();
    test_refused();
    test_shared_names();

    ngx_destroy_pool(pool);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    fprintf(stderr, "all PQC group checks passed\n");
    return 0;
}
