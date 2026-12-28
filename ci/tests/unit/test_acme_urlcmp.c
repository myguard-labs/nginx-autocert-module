/*
 * Unit tests for the client origin pin, the alternate certificate link guard
 * and the URL comparison behind the 409 keyChange decision:
 *   ngx_autocert_acme_compare_resource()  same / different / unknown
 *   ngx_autocert_account_url_comparable() refuses URLs that prove nothing
 *   ngx_autocert_order_alt_add()          takes a slot only for a usable URL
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
#include "../../../src/ngx_autocert_order.h"

#include <arpa/inet.h>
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

    if (ngx_autocert_acme_read_url(&req) != NGX_OK) {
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


/* The parsed port and request target, or port 0 when the URL is refused. */
static ngx_uint_t
parses_to(const char *url, ngx_uint_t port, const char *uri)
{
    ngx_autocert_acme_request_t  req;

    ngx_memzero(&req, sizeof(req));
    req.pool = pool;
    req.url = str(url);

    if (ngx_autocert_acme_read_url(&req) != NGX_OK) {
        return port == 0;
    }

    return req.port == port && req.uri.len == strlen(uri)
           && ngx_memcmp(req.uri.data, uri, req.uri.len) == 0
           && req.url.len == strlen(url);
}


/* An empty port is the scheme's default port (RFC 3986 3.2.3, 6.2.3). */
static void
test_empty_port(void)
{
    ngx_autocert_acme_client_t  client;
    ngx_str_t                   directory;
    ngx_uint_t                  i;

    static const char  *refused[] = {
        "https://ca.example:0/p", "https://ca.example:65536/p",
        "https://ca.example:x/p", "https://ca.example:443x/p",
        "https://ca.example:-1/p", "https://ca.example::/p",
        "https://ca.example:#f", "https://ca.example:@evil.example/p",
        "https://:/p", "https://:443/p", "https://[]:/p",
    };

    CHECK(parses_to("https://ca.example:", 443, "/"),
          "empty port: at the end of the URL");
    CHECK(parses_to("https://ca.example:/p", 443, "/p"),
          "empty port: before a path");
    CHECK(parses_to("https://ca.example:?q", 443, "/?q"),
          "empty port: before a query");
    CHECK(parses_to("https://[::1]:", 443, "/"),
          "empty port: after an IPv6 literal");
    CHECK(parses_to("https://[::1]:/p", 443, "/p"),
          "empty port: after an IPv6 literal, before a path");
    CHECK(parses_to("https://ca.example:65535/p", 65535, "/p"),
          "port: the highest port still parses");

    for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        CHECK(parses_to(refused[i], 0, NULL), refused[i]);
    }

    CHECK(compare("https://ca.example:/p", "https://ca.example/p") == NGX_OK,
          "empty port: same resource as no port");
    CHECK(compare("https://ca.example:/p", "https://ca.example:443/p")
          == NGX_OK, "empty port: same resource as port 443");
    CHECK(compare("https://ca.example:/p", "https://ca.example:8443/p")
          == NGX_DECLINED, "empty port: another port still differs");

    ngx_memzero(&client, sizeof(client));
    directory = str("https://ca.example/directory");
    CHECK(ngx_autocert_acme_client_set_origin(&client, pool, &directory, 0, 0)
          == NGX_OK, "empty port: set the directory origin");
    CHECK(check_origin(&client, "https://ca.example:/p") == NGX_OK,
          "empty port: inside the pinned origin");
    CHECK(check_origin(&client, "https://other.example:/p") == NGX_ERROR,
          "empty port: another host stays outside the pinned origin");

    directory = str("https://ca.example:8443/directory");
    CHECK(ngx_autocert_acme_client_set_origin(&client, pool, &directory, 0, 0)
          == NGX_OK, "empty port: set a directory origin on port 8443");
    CHECK(check_origin(&client, "https://ca.example:/p") == NGX_ERROR,
          "empty port: outside a pinned origin on another port");
}


/* Two IPv6 literals are one host when their addresses are equal. */
static void
test_ipv6_literal(void)
{
    char                        url[128];
    ngx_autocert_acme_client_t  client;
    ngx_str_t                   directory;
    ngx_uint_t                  i;

    static const struct {
        const char  *a;
        const char  *b;
        ngx_int_t    rc;
    } pair[] = {
        { "https://[::1]/p", "https://[0:0:0:0:0:0:0:1]/p", NGX_OK },
        { "https://[::1]/p", "https://[0000:0::0001]:443/p", NGX_OK },
        { "https://[2001:DB8::A]/p", "https://[2001:db8:0::a]/p", NGX_OK },
        { "https://[::]/p", "https://[0::0]/p", NGX_OK },
        { "https://[1::]/p", "https://[1:0:0:0:0:0:0:0]/p", NGX_OK },
        { "https://[::ffff:127.0.0.1]/p", "https://[::ffff:7f00:1]/p",
          NGX_OK },
        { "https://[::1]/p", "https://[::2]/p", NGX_DECLINED },
        { "https://[1::]/p", "https://[::1]/p", NGX_DECLINED },
        { "https://[::1]:1/p", "https://[0::1]:2/p", NGX_DECLINED },
        { "https://[::1]/p", "https://[0::1]/q", NGX_DECLINED },
        { "https://[::ffff:127.0.0.1]/p", "https://127.0.0.1/p",
          NGX_DECLINED },
        { "https://[::1]/p", "https://ca.example/p", NGX_DECLINED },
    };

    static const char  *malformed[] = {
        ":", ":1", "1:", "1", "::1::", ":::", ":1:2:3:4:5:6:7:8", "1::2:",
        "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "12345::", "::g",
        "::1.2.3", "::1.2.3.4.5", "::1..2.3", "::1.2.3.", "::.1.2.3",
        "::01.2.3.4", "::1.2.3.00", "::1.2.3.256", "::1.2.3.4:5",
        "1.2.3.4", "ca.example", "v1.x", "fe80::1%25eth0", "fe80::1%lo",
        "::1 ", " ::1", "[::1",
    };

    for (i = 0; i < sizeof(pair) / sizeof(pair[0]); i++) {
        snprintf(url, sizeof(url), "IPv6: %s and %s", pair[i].a, pair[i].b);
        CHECK(compare(pair[i].a, pair[i].b) == pair[i].rc
              && compare(pair[i].b, pair[i].a) == pair[i].rc, url);
    }

    for (i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
        snprintf(url, sizeof(url), "https://[%s]/p", malformed[i]);
        CHECK(compare(url, url) == NGX_ERROR
              && compare(url, "https://[::1]/p") == NGX_ERROR, url);
    }

    ngx_memzero(&client, sizeof(client));
    directory = str("https://[::1]:8443/directory");
    CHECK(ngx_autocert_acme_client_set_origin(&client, pool, &directory, 0, 0)
          == NGX_OK, "IPv6: set the directory origin");
    CHECK(check_origin(&client, "https://[0:0:0:0:0:0:0:1]:8443/p") == NGX_OK,
          "IPv6: another spelling is inside the pinned origin");
    CHECK(check_origin(&client, "https://[::2]:8443/p") == NGX_ERROR,
          "IPv6: another address is outside the pinned origin");
    CHECK(check_origin(&client, "https://[0::1]/p") == NGX_ERROR,
          "IPv6: another port is outside the pinned origin");
    CHECK(check_origin(&client, "https://0.0.0.1:8443/p") == NGX_ERROR,
          "IPv6: an IPv4 host is outside the pinned origin");

    directory = str("https://[ca.example]/directory");
    CHECK(ngx_autocert_acme_client_set_origin(&client, pool, &directory, 0, 0)
          == NGX_ERROR, "IPv6: a name in brackets cannot be the origin");
}


/* The only valid literals nginx's parser refuses, so the module does too:
 * seven groups followed by "::", and a 255.255.255.255 tail. */
static ngx_uint_t
unsupported_form(const char *h)
{
    static const char  tail[] = ":255.255.255.255";
    size_t             i, len, colons;

    len = strlen(h);
    if (len >= sizeof(tail) - 1
        && strcmp(h + len - (sizeof(tail) - 1), tail) == 0)
    {
        return 1;
    }

    for (colons = 0, i = 0; i < len; i++) {
        colons += (h[i] == ':');
    }

    return colons == 8 && h[0] != ':' && strcmp(h + len - 2, "::") == 0;
}


/* Valid literals in every shape: up to eight groups, an optional IPv4 tail
 * and an optional "::" anywhere. Only the two forms above may be refused. */
static void
test_ipv6_valid_forms(void)
{
    char        host[96], url[128];
    u_char      addr[16];
    uint32_t    x;
    ngx_uint_t  i, k, n, gap, total, valid, other, seven, broadcast;

    static const char  *group[] = { "0", "1", "ff", "0db8", "FFFF" };
    static const char  *v4[] = {
        "1.2.3.4", "0.0.0.0", "255.255.255.255", "255.255.255.254",
    };
    const char         *part[10];

    x = 7;
    valid = 0;
    other = 0;
    seven = 0;
    broadcast = 0;

    for (i = 0; i < 200000; i++) {
        x = x * 1664525 + 1013904223;
        n = (x >> 16) % 9;
        for (k = 0; k < n; k++) {
            x = x * 1664525 + 1013904223;
            part[k] = group[(x >> 16) % 5];
        }
        x = x * 1664525 + 1013904223;
        if ((x >> 16) % 3 == 0) {
            part[n++] = v4[(x >> 20) % 4];
        }
        x = x * 1664525 + 1013904223;
        total = n;
        gap = (x >> 16) % 3 == 0 ? total + 1 : (x >> 20) % (total + 1);

        host[0] = '\0';
        for (k = 0; k <= total; k++) {
            if (k == gap) {
                strcat(host, "::");
            }
            if (k < total) {
                if (k != 0 && k != gap) {
                    strcat(host, ":");
                }
                strcat(host, part[k]);
            }
        }

        if (inet_pton(AF_INET6, host, addr) != 1) {
            continue;
        }
        valid++;
        snprintf(url, sizeof(url), "https://[%s]/", host);

        if (parses_to(url, 443, "/")) {
            ngx_reset_pool(pool);
            continue;
        }

        if (!unsupported_form(host)) {
            if (other++ == 0) {
                fprintf(stderr, "IPv6: refused valid \"%s\"\n", host);
            }
        } else if (strstr(host, "255.255.255.255") != NULL) {
            broadcast++;
        } else {
            seven++;
        }
    }

    CHECK(valid > 1000, "IPv6: generated hosts are valid literals");
    CHECK(other == 0, "IPv6: only the two unsupported forms are refused");
    CHECK(seven > 0 && broadcast > 0,
          "IPv6: both unsupported forms are generated and refused");
}


/* Random near-literals: whatever parses as IPv6 must be a literal inet_pton()
 * accepts too, and must equal the full spelling of its address. */
static void
test_ipv6_oracle(void)
{
    char        host[64], url[128], canon[128];
    u_char      addr[16];
    uint32_t    x;
    ngx_uint_t  i, k, n, valid, accepted, refused, wrong;

    static const char  *part[] = {
        ":", ":", ":", "::", "::", "0", "1", "00", "ff", "A", "0db8", "12345",
        ".", "1.2.3.4", "255", "01", ".0", "%", "g",
    };

    x = 1;
    accepted = 0;
    refused = 0;
    wrong = 0;

    for (i = 0; i < 200000; i++) {
        host[0] = '\0';
        x = x * 1664525 + 1013904223;
        n = 1 + (x >> 16) % 9;

        for (k = 0; k < n; k++) {
            x = x * 1664525 + 1013904223;
            strcat(host, part[(x >> 16) % (sizeof(part) / sizeof(part[0]))]);
        }

        snprintf(url, sizeof(url), "https://[%s]/", host);
        valid = inet_pton(AF_INET6, host, addr) == 1;

        if (!parses_to(url, 443, "/")) {
            if (valid && !unsupported_form(host)) {
                wrong++;
            }
            refused++;
            continue;
        }

        accepted++;
        if (!valid) {
            wrong++;
            continue;
        }

        snprintf(canon, sizeof(canon),
                 "https://[%02x%02x:%02x%02x:%02x%02x:%02x%02x"
                 ":%02x%02x:%02x%02x:%02x%02x:%02x%02x]/",
                 addr[0], addr[1], addr[2], addr[3], addr[4], addr[5],
                 addr[6], addr[7], addr[8], addr[9], addr[10], addr[11],
                 addr[12], addr[13], addr[14], addr[15]);
        if (compare(url, canon) != NGX_OK) {
            wrong++;
        }
        ngx_reset_pool(pool);
    }

    CHECK(accepted > 1000 && refused > 1000,
          "IPv6: random hosts reach both outcomes");
    CHECK(wrong == 0, "IPv6: random hosts agree with inet_pton()");
}


/* Offer one alternate link to a fresh order: 1 when it takes a slot. */
static ngx_uint_t
alt_taken(const char *target)
{
    ngx_autocert_order_t  order;

    ngx_memzero(&order, sizeof(order));
    order.pool = pool;
    order.log = pool->log;
    order.directory_url = str("https://ca.example/directory");
    order.cert_url = str("https://ca.example/cert/1");

    if (ngx_autocert_order_alt_add(&order, (u_char *) target, strlen(target),
                                   1)
        != NGX_OK)
    {
        return 0;
    }

    return order.alt_n == 1;
}


/* A link target outside the URI grammar is not usable. It must not hold one
 * of the two slots, where it would push out a later valid alternate. */
static void
test_alternate_links(void)
{
    char                  target[32], msg[64];
    ngx_autocert_order_t  order;
    ngx_uint_t            c, valid, wrong;

    static const char  *link[] = { "/a|b", "/a%7Cb", "/alt\"1", "/alt/2" };

    ngx_memzero(&order, sizeof(order));
    order.pool = pool;
    order.log = pool->log;
    order.directory_url = str("https://ca.example/directory");
    order.cert_url = str("https://ca.example/cert/1");

    for (c = 0; c < sizeof(link) / sizeof(link[0]); c++) {
        CHECK(ngx_autocert_order_alt_add(&order, (u_char *) link[c],
                                         strlen(link[c]), c + 1)
              == NGX_OK, link[c]);
    }
    CHECK(order.alt_n == 2
          && order.alt[0].url.len == strlen("https://ca.example/a%7Cb")
          && ngx_memcmp(order.alt[0].url.data, "https://ca.example/a%7Cb",
                        order.alt[0].url.len) == 0
          && order.alt[1].url.len == strlen("https://ca.example/alt/2")
          && ngx_memcmp(order.alt[1].url.data, "https://ca.example/alt/2",
                        order.alt[1].url.len) == 0,
          "alternate: invalid targets leave both slots to the valid ones");

    /* Every byte, in the path and in the query (RFC 3986 3.3, 3.4). */
    wrong = 0;
    for (c = 1; c < 256; c++) {
        valid = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || strchr("-._~!$&'()*+,;=:@/?", (int) c) != NULL;

        snprintf(target, sizeof(target), "/p%cx", (int) c);
        if (alt_taken(target) != valid) {
            snprintf(msg, sizeof(msg), "alternate: path byte 0x%02x",
                     (unsigned) c);
            CHECK(0, msg);
            wrong++;
        }

        snprintf(target, sizeof(target), "/p?q%cx", (int) c);
        if (alt_taken(target) != valid) {
            snprintf(msg, sizeof(msg), "alternate: query byte 0x%02x",
                     (unsigned) c);
            CHECK(0, msg);
            wrong++;
        }
    }
    CHECK(wrong == 0, "alternate: only URI characters are accepted");

    CHECK(alt_taken("https://ca.example/alt/%7C%22?x=%5B/../y"),
          "alternate: escapes and dots in the query are accepted");
    CHECK(alt_taken("https://ca.example:/alt/1"),
          "alternate: an empty port is in the CA origin");
    CHECK(!alt_taken("/alt/%2"), "alternate: a cut escape is refused");
    CHECK(!alt_taken("/alt/../1"), "alternate: a dot segment is refused");
    CHECK(!alt_taken("/alt/1#f"), "alternate: a fragment is refused");
    CHECK(!alt_taken("https://other.example/alt/1"),
          "alternate: another origin is refused");
    CHECK(!alt_taken("https://ca.example:443/c%65rt/1"),
          "alternate: another spelling of the certificate URL takes no slot");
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
    test_empty_port();
    test_ipv6_literal();
    test_ipv6_oracle();
    test_ipv6_valid_forms();
    test_alternate_links();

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
    CHECK(classify("https://[0::1]/acct/1", "https://[::1]/acct/1") == UNKNOWN,
          "409: another spelling of the IPv6 host is unknown, keys kept");
    CHECK(classify("https://[1::2:]/acct/2", "https://[1::2]/acct/1")
          == UNKNOWN, "409: a malformed IPv6 host is unknown, keys kept");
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
