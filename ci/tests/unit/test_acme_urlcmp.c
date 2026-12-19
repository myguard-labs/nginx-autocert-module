/*
 * Unit tests for the client origin pin and the URL comparison behind the
 * 409 keyChange decision:
 *   ngx_autocert_acme_compare_resource()  same / different / unknown
 *   ngx_autocert_account_url_comparable() refuses URLs that prove nothing
 *
 * A 409 to the first keyChange discards account.key.next only when its
 * Location is shown to name another account. A failed comparison (parse or
 * allocation failure) or a Location outside the RFC 3986 URI grammar must
 * stay unknown, because the CA may already have applied the change.
 *
 * The helpers are static or pull in the ACME client, so
 * extract_acme_urlcmp.sh slices them from the shipped sources. ngx_pnalloc is
 * wrapped so the test can fail one allocation.
 *
 * Exit 0 = all pass; non-zero on any failure.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "../../../src/ngx_autocert_acme.h"

#include <stdio.h>
#include <string.h>


static ngx_uint_t  alloc_calls, alloc_fail_at;


static void *
urlcmp_pnalloc(ngx_pool_t *pool, size_t size)
{
    if (++alloc_calls == alloc_fail_at) {
        return NULL;
    }

    return ngx_pnalloc(pool, size);
}

#define ngx_pnalloc  urlcmp_pnalloc
#include "generated_acme_urlcmp.inc"
#undef ngx_pnalloc


static int         failures;
static ngx_pool_t *pool;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)

#define SAME       1
#define DIFFERENT  2
#define UNKNOWN    3


static ngx_str_t
str(const char *s)
{
    ngx_str_t  v;

    v.data = (u_char *) s;
    v.len = strlen(s);

    return v;
}


static ngx_int_t
compare(const char *a, const char *b)
{
    ngx_str_t  sa = str(a), sb = str(b);

    return ngx_autocert_acme_compare_resource(pool, &sa, &sb);
}


static ngx_uint_t
comparable(const char *url)
{
    ngx_str_t  s = str(url);

    return ngx_autocert_account_url_comparable(&s);
}


static ngx_int_t
check_origin(ngx_autocert_acme_client_t *client, const char *url)
{
    ngx_autocert_acme_request_t  req;

    ngx_memzero(&req, sizeof(req));
    req.client = client;
    req.pool = pool;
    req.log = pool->log;
    req.url = str(url);

    if (ngx_autocert_acme_parse_url(&req) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_autocert_acme_check_origin(&req);
}


static void
test_magnolia_origins(void)
{
    ngx_autocert_acme_client_t  preset, explicit, le;
    ngx_str_t                   directory, le_directory, renewal;
    const char                 *resource =
        "https://insecure.exp.magnolia-ca.dev/cert/1";

    ngx_memzero(&preset, sizeof(preset));
    ngx_memzero(&explicit, sizeof(explicit));
    ngx_memzero(&le, sizeof(le));
    directory = str("https://acme.insecure.exp.magnolia-ca.dev/directory");
    le_directory = str("https://acme-staging-v02.api.letsencrypt.org/directory");
    renewal = str("https://insecure.exp.magnolia-ca.dev/renewal-info");

    CHECK(!ngx_autocert_acme_url_allowed(&preset, pool, &renewal),
          "renewalInfo: rejects the resource URL before the client is pinned");
    CHECK(ngx_autocert_acme_client_set_origin(&preset, pool, &directory, 1, 0)
          == NGX_OK, "Magnolia preset: set the directory origin");
    CHECK(ngx_autocert_acme_client_set_origin(&explicit, pool, &directory, 0, 0)
          == NGX_OK, "explicit Magnolia URL: set the same directory origin");
    CHECK(ngx_autocert_acme_client_set_origin(&le, pool, &le_directory, 0, 0)
          == NGX_OK, "LE staging: set the directory origin");
    CHECK(check_origin(&preset, "https://acme.insecure.exp.magnolia-ca.dev/nonce")
          == NGX_OK, "Magnolia preset: accepts the directory origin");
    CHECK(check_origin(&preset, resource) == NGX_OK,
          "Magnolia preset: accepts certificate URL on the resource origin");
    CHECK(check_origin(&preset, "https://INSECURE.exp.magnolia-ca.dev:443/cert/1")
          == NGX_OK, "Magnolia preset: accepts host case and explicit port 443");
    CHECK(ngx_autocert_acme_url_allowed(&preset, pool, &renewal),
          "Magnolia preset: accepts renewalInfo on the resource origin");
    CHECK(check_origin(&explicit, "https://acme.insecure.exp.magnolia-ca.dev/nonce")
          == NGX_OK, "explicit Magnolia URL: accepts the directory origin");
    CHECK(check_origin(&explicit, resource) == NGX_ERROR,
          "explicit Magnolia URL: rejects the preset resource origin");
    CHECK(!ngx_autocert_acme_url_allowed(&explicit, pool, &renewal),
          "explicit Magnolia URL: rejects renewalInfo on the resource origin");
    CHECK(check_origin(&le, "https://acme-staging-v02.api.letsencrypt.org/nonce")
          == NGX_OK, "LE staging: accepts the directory origin");
    CHECK(check_origin(&le, resource) == NGX_ERROR,
          "LE staging: rejects the Magnolia resource origin");
    CHECK(check_origin(&preset, "https://third.example/cert/1") == NGX_ERROR,
          "Magnolia preset: rejects a third origin");
    CHECK(check_origin(&preset, "http://insecure.exp.magnolia-ca.dev/cert/1")
          == NGX_ERROR, "Magnolia preset: rejects HTTP on the resource host");
    CHECK(check_origin(&preset, "https://insecure.exp.magnolia-ca.dev:444/cert/1")
          == NGX_ERROR, "Magnolia preset: rejects a different resource port");
}


/* The 409 decision in rollover_done: a Location outside the account's
 * origin stays unknown (kid already passed that check against the directory
 * URL), only a byte-identical Location promotes, and only a comparison of
 * two comparable URLs that returns NGX_DECLINED is a definitive rejection.
 * Another spelling of the account URL stays unknown; the probes decide. */
static int
classify(const char *loc, const char *kid)
{
    ngx_int_t  rc;
    ngx_str_t  l = str(loc), k = str(kid);

    if (!ngx_autocert_acme_same_origin(pool, &l, &k)) {
        return UNKNOWN;
    }

    if (l.len == k.len && ngx_memcmp(l.data, k.data, l.len) == 0) {
        return SAME;
    }

    if (!comparable(loc) || !comparable(kid)) {
        return UNKNOWN;
    }

    rc = compare(loc, kid);

    return rc == NGX_DECLINED ? DIFFERENT : UNKNOWN;
}


int
main(void)
{
    ngx_log_t   log;
    ngx_str_t   a, b;
    ngx_uint_t  i;

    static const char  *kid = "https://ca.example/acme/acct/1";
    static const char  *invalid[] = {
        "https://ca.example/acme/acct/1|x",
        "https://ca.example/acme/acct/\"1\"",
        "https://ca.example/acme/acct/<1>",
        "https://ca.example/acme/acct\\1",
        "https://ca.example/acme/acct/^1",
        "https://ca.example/acme/acct/`1",
        "https://ca.example/acme/acct/{1}",
        "https://ca.example/acme/acct/\x80",
        "https://ca.example/acme/acct/[1]",
        "https://ca.example/acme/acct/1?q=[x]",
        "https://ca.example/acme/acct/1#f",
        "https://ca.example/acme/acct/1%ZZ",
        "https://ca.example/acme/acct/1%4",
        "https://ca.example/acme/./acct/1",
        "https://ca.example/acme/%2E%2e/acct/1",
    };

    ngx_memzero(&log, sizeof(log));
    log.log_level = NGX_LOG_EMERG;

    pool = ngx_create_pool(4096, &log);
    if (pool == NULL) {
        fprintf(stderr, "FAIL: could not create pool\n");
        return 1;
    }

    test_magnolia_origins();

    /* compare_resource: three states. */
    CHECK(compare(kid, kid) == NGX_OK, "compare: identical URLs are the same");
    CHECK(compare("https://ca.example/acme/%61cct/1", kid) == NGX_OK,
          "compare: an escaped unreserved character is the same");
    CHECK(compare("https://CA.Example:443/acme/acct/1", kid) == NGX_OK,
          "compare: host case and the default port are the same");
    CHECK(compare("https://ca.example/acme/acct/2", kid) == NGX_DECLINED,
          "compare: another path is different");
    CHECK(compare("https://ca.example:8443/acme/acct/1", kid) == NGX_DECLINED,
          "compare: another port is different");
    CHECK(compare("https://other.example/acme/acct/1", kid) == NGX_DECLINED,
          "compare: another host is different");
    CHECK(compare("http://ca.example/acme/acct/2", kid) == NGX_ERROR,
          "compare: a URL that does not parse is unknown");
    CHECK(compare(kid, "https://ca.example:0/acme/acct/2") == NGX_ERROR,
          "compare: a second operand that does not parse is unknown");

    /* Each operand's parse copies its host; fail each copy in turn. */
    for (i = 1; i <= 2; i++) {
        alloc_calls = 0;
        alloc_fail_at = i;
        CHECK(compare("https://ca.example/acme/acct/2", kid) == NGX_ERROR,
              i == 1 ? "compare: a failed first host copy is unknown"
                     : "compare: a failed second host copy is unknown");
        CHECK(alloc_calls >= i, "compare: the failed allocation was reached");
        alloc_calls = 0;
        a = str("https://ca.example/acme/acct/1");
        b = str(kid);
        CHECK(!ngx_autocert_acme_same_resource(pool, &a, &b),
              "same_resource: a failed allocation is not a match");
    }
    alloc_fail_at = 0;
    a = str(kid);
    b = str(kid);
    CHECK(ngx_autocert_acme_same_resource(pool, &a, &b),
          "same_resource: identical URLs still match");

    /* url_comparable: the RFC 3986 URI grammar. */
    CHECK(comparable(kid), "comparable: an ordinary account URL");
    CHECK(comparable("https://ca.example/a;b=c/d@e:f!$&'()*+,-._~/%7E?x=/y?z"),
          "comparable: sub-delims, ':', '@', escapes and a query");
    CHECK(comparable("https://[::1]:8443/acme/acct/1"),
          "comparable: an IPv6 literal authority");
    /* Invalid bytes, '[' or ']' after the authority, a fragment, a bad
     * escape and dot segments. */
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        CHECK(!comparable(invalid[i]), invalid[i]);
    }

    /* The 409 decision. */
    CHECK(classify("https://ca.example/acme/acct/1|x", kid) == UNKNOWN,
          "409: a Location with an invalid byte is unknown, keys kept");
    CHECK(classify(kid, "https://ca.example/acme/acct/1|x") == UNKNOWN,
          "409: an account URL with an invalid byte is unknown");
    CHECK(classify("https://ca.example/acme/acct/2", kid) == DIFFERENT,
          "409: a valid distinct URL is different");
    CHECK(classify(kid, kid) == SAME,
          "409: the exact account URL is the same, the key is promoted");
    CHECK(classify("https://ca.example/acme/%61cct/1", kid) == UNKNOWN,
          "409: an equivalent spelling is unknown, the probes decide");
    CHECK(classify("https://other.example/acme/acct/1", kid) == UNKNOWN,
          "409: a Location of another origin is unknown, keys kept");
    /* same_origin parses both URLs (allocations 1 and 2); the comparison
     * that follows parses them again (3 and 4). Fail one in each stage. */
    alloc_calls = 0;
    alloc_fail_at = 1;
    CHECK(classify("https://ca.example/acme/acct/2", kid) == UNKNOWN,
          "409: an origin check that cannot allocate is unknown, keys kept");
    CHECK(alloc_calls == 1, "409: the failure landed in the origin check");
    alloc_calls = 0;
    alloc_fail_at = 3;
    CHECK(classify("https://ca.example/acme/acct/2", kid) == UNKNOWN,
          "409: a comparison that cannot allocate is unknown, keys kept");
    CHECK(alloc_calls == 3,
          "409: the failure landed in the comparison, after the origin check");
    alloc_fail_at = 0;

    ngx_destroy_pool(pool);

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
    return 0;
}


/* ngx_string.o and ngx_palloc.o link whole and reference these from
 * functions this test never calls. Same idiom as test_acme_logsafe.c. */
volatile ngx_cycle_t  *ngx_cycle;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) err; (void) fmt;
}
