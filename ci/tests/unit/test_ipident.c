/*
 * Unit tests for the IP-identifier helpers in ngx_http_autocert_conf.h:
 *   - ngx_autocert_str_is_ip(name, &out6) — classify an identifier as IPv4
 *     (AF_INET), IPv6 (AF_INET6, address written to out6), or a dns name (0).
 *   - ngx_autocert_fs_segment(buf, cap, name) — map an identifier to its
 *     on-disk store segment. Exercises the three branches: wildcard
 *     ("*.rest" -> "_wildcard_.rest"), IPv6 (normalized "_ip6_" + 8 hex groups
 *     joined by '-'), and the verbatim path (dns names AND IPv4 literals).
 *
 * Both helpers are `static ngx_inline` in the shared header, so this TU just
 * includes it and links the nginx string/inet objects the inlines call
 * (ngx_inet_addr / ngx_inet6_addr / ngx_sprintf).
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include <ngx_config.h>
#include <ngx_core.h>

/* Log + cycle stubs referenced by the linked nginx string/inet objects. */
volatile ngx_cycle_t  *ngx_cycle;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) err; (void) fmt;
}

#include "../../../src/ngx_http_autocert_conf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>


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


static int
seg_is(ngx_str_t *name, const char *want)
{
    u_char  buf[NGX_AUTOCERT_DOMAIN_SEG_MAX];
    size_t  n;

    n = ngx_autocert_fs_segment(buf, sizeof(buf), name);
    return n == strlen(want) && ngx_memcmp(buf, want, n) == 0;
}


static ngx_str_t
long_wildcard(u_char *buf, size_t len)
{
    ngx_str_t  name;

    memset(buf, 'a', len);
    buf[0] = '*';
    buf[1] = '.';
    buf[62] = '.';
    buf[123] = '.';
    buf[184] = '.';
    name.data = buf;
    name.len = len;
    return name;
}


static X509 *
leaf_with_dns_san(const char *san)
{
    X509            *leaf;
    X509_EXTENSION  *ext;
    char             spec[256];

    leaf = X509_new();
    if (leaf == NULL || snprintf(spec, sizeof(spec), "DNS:%s", san)
                        >= (int) sizeof(spec))
    {
        X509_free(leaf);
        return NULL;
    }
    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, spec);
    if (ext == NULL || X509_add_ext(leaf, ext, -1) != 1) {
        X509_EXTENSION_free(ext);
        X509_free(leaf);
        return NULL;
    }
    X509_EXTENSION_free(ext);
    return leaf;
}


/* A leaf whose subject CN is `cn`, with no SAN, or (dup) with two SAN
 * extensions naming another host: OpenSSL then finds no SAN at all and,
 * without NEVER_CHECK_SUBJECT, falls back to the CN. */
static X509 *
leaf_with_cn(const char *cn, int dup)
{
    X509            *leaf;
    X509_EXTENSION  *ext;
    int              n;

    leaf = X509_new();
    if (leaf == NULL
        || X509_NAME_add_entry_by_txt(X509_get_subject_name(leaf), "CN",
                                      MBSTRING_ASC, (const u_char *) cn, -1,
                                      -1, 0) != 1)
    {
        X509_free(leaf);
        return NULL;
    }
    for (n = 0; n < (dup ? 2 : 0); n++) {
        ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                                  "DNS:other.example.org");
        if (ext == NULL || X509_add_ext(leaf, ext, -1) != 1) {
            X509_EXTENSION_free(ext);
            X509_free(leaf);
            return NULL;
        }
        X509_EXTENSION_free(ext);
    }
    return leaf;
}


#define STR(s)  { sizeof(s) - 1, (u_char *) (s) }


int
main(void)
{
    ngx_str_t  v4      = STR("192.0.2.1");
    ngx_str_t  v4_max  = STR("255.255.255.255");
    ngx_str_t  v6      = STR("2001:db8::1");
    ngx_str_t  v6_loop = STR("::1");
    ngx_str_t  v6_full = STR("fe80:0:0:0:0:0:0:1");
    ngx_str_t  dns     = STR("example.com");
    ngx_str_t  wild    = STR("*.example.com");
    ngx_str_t  notip   = STR("999.1.1.1");

    /* --- classification --- */
    CHECK(ngx_autocert_str_is_ip(&v4_max, NULL) == AF_INET,  "255.255.255.255 -> AF_INET");
    CHECK(ngx_autocert_str_is_ip(&v4, NULL) == AF_INET,      "v4 -> AF_INET");
    CHECK(ngx_autocert_str_is_ip(&v6, NULL) == AF_INET6,     "v6 -> AF_INET6");
    CHECK(ngx_autocert_str_is_ip(&v6_loop, NULL) == AF_INET6, "::1 -> AF_INET6");
    CHECK(ngx_autocert_str_is_ip(&dns, NULL) == 0,           "dns -> 0");
    CHECK(ngx_autocert_str_is_ip(&wild, NULL) == 0,          "wildcard -> 0");
    CHECK(ngx_autocert_str_is_ip(&notip, NULL) == 0,         "999.1.1.1 -> 0");

    /* --- fs_segment: dns + IPv4 stored verbatim --- */
    CHECK(seg_is(&dns, "example.com"),      "dns verbatim");
    CHECK(seg_is(&v4, "192.0.2.1"),         "v4 verbatim");
    CHECK(seg_is(&v4_max, "255.255.255.255"), "v4 max verbatim");

    /* --- fs_segment: wildcard map --- */
    CHECK(seg_is(&wild, "_wildcard_.example.com"), "wildcard map");

    /* A 242-byte wildcard keeps its live and staging names. At 243 bytes
     * only the staging sibling needs hashing; at 247 both names do. */
    {
        u_char     namebuf[247], segment[NGX_AUTOCERT_DOMAIN_SEG_MAX];
        u_char     first_hash[NGX_AUTOCERT_DOMAIN_SEG_MAX];
        u_char     stage[NGX_AUTOCERT_DOMAIN_SEG_MAX + sizeof(".tmp")];
        char       old_segment[261];
        ngx_str_t  name;
        size_t     n, first_len;
        int        dirfd;
        char       root[] = "/tmp/autocert-ipident-XXXXXX";

        name = long_wildcard(namebuf, 242);
        CHECK(ngx_autocert_dns_name_valid(&name),
              "242-byte wildcard passes identifier validation");
        n = ngx_autocert_fs_segment(segment, sizeof(segment), &name);
        CHECK(n == 251 && memcmp(segment, "_wildcard_.", 11) == 0,
              "242-byte wildcard retains usable legacy directory");
        CHECK(ngx_autocert_fs_segment(segment, 250, &name) == 0,
              "legacy wildcard rejects short output buffer");
        n = ngx_autocert_fs_staging_segment(stage, sizeof(stage), &name);
        CHECK(n == 255 && memcmp(stage, "_wildcard_.", 11) == 0,
              "242-byte wildcard retains legacy staging name");
        CHECK(ngx_autocert_fs_staging_segment(stage, 255, &name) == 0,
              "staging mapping reserves the NUL byte");

        name = long_wildcard(namebuf, 243);
        CHECK(ngx_autocert_dns_name_valid(&name),
              "243-byte wildcard passes identifier validation");
        n = ngx_autocert_fs_segment(segment, sizeof(segment), &name);
        CHECK(n == 252 && memcmp(segment, "_wildcard_.", 11) == 0,
              "243-byte wildcard keeps legacy live directory");
        first_len = ngx_autocert_fs_staging_segment(first_hash,
                                                    sizeof(first_hash), &name);
        CHECK(first_len == sizeof(NGX_AUTOCERT_WILDCARD_HASH_SEG) - 1 + 68
              && memcmp(first_hash, NGX_AUTOCERT_WILDCARD_HASH_SEG,
                        sizeof(NGX_AUTOCERT_WILDCARD_HASH_SEG) - 1) == 0,
              "243-byte wildcard uses bounded hashed staging directory");

        name = long_wildcard(namebuf, 246);
        n = ngx_autocert_fs_segment(segment, sizeof(segment), &name);
        CHECK(n == 255 && memcmp(segment, "_wildcard_.", 11) == 0,
              "246-byte wildcard retains legacy live directory");
        n = ngx_autocert_fs_staging_segment(stage, sizeof(stage), &name);
        CHECK(n == first_len && memcmp(stage, first_hash, n) != 0,
              "246-byte wildcard uses distinct bounded staging directory");
        name = long_wildcard(namebuf, 247);
        CHECK(ngx_autocert_dns_name_valid(&name),
              "247-byte wildcard passes identifier validation");
        n = ngx_autocert_fs_segment(segment, sizeof(segment), &name);
        CHECK(n == first_len - 4
              && memcmp(segment, NGX_AUTOCERT_WILDCARD_HASH_SEG,
                        sizeof(NGX_AUTOCERT_WILDCARD_HASH_SEG) - 1) == 0,
              "247-byte wildcard uses bounded hashed live directory");
        CHECK(ngx_autocert_fs_segment(stage, n - 1, &name) == 0,
              "hashed wildcard rejects short output buffer");
        CHECK(ngx_autocert_fs_staging_segment(stage, sizeof(stage), &name)
              == first_len, "247-byte wildcard staging directory fits");

        CHECK(mkdtemp(root) != NULL, "create filesystem boundary fixture");
        dirfd = open(root, O_RDONLY | O_DIRECTORY);
        CHECK(dirfd >= 0, "open filesystem boundary fixture");
        if (dirfd >= 0) {
            CHECK(fpathconf(dirfd, _PC_NAME_MAX) == 255,
                  "fixture filesystem has 255-byte components");
            name = long_wildcard(namebuf, 246);
            memcpy(old_segment, "_wildcard_.", 11);
            memcpy(old_segment + 11, name.data + 2, name.len - 2);
            old_segment[255] = '\0';
            CHECK(mkdirat(dirfd, old_segment, 0700) == 0,
                  "old 246-byte wildcard live directory fits on disk");
            CHECK(unlinkat(dirfd, old_segment, AT_REMOVEDIR) == 0,
                  "remove old boundary directory fixture");
            memcpy(old_segment + 255, ".tmp", sizeof(".tmp"));
            errno = 0;
            CHECK(mkdirat(dirfd, old_segment, 0700) == -1
                  && errno == ENAMETOOLONG,
                  "old 246-byte wildcard staging sibling overflows component");
            n = ngx_autocert_fs_staging_segment(stage, sizeof(stage), &name);
            stage[n] = '\0';
            CHECK(mkdirat(dirfd, (char *) stage, 0700) == 0,
                  "246-byte wildcard hashed staging directory creates");
            CHECK(unlinkat(dirfd, (char *) stage, AT_REMOVEDIR) == 0,
                  "remove hashed staging directory fixture");
            name = long_wildcard(namebuf, 247);
            memcpy(old_segment + 11, name.data + 2, name.len - 2);
            old_segment[256] = '\0';
            errno = 0;
            CHECK(mkdirat(dirfd, old_segment, 0700) == -1
                  && errno == ENAMETOOLONG,
                  "old 247-byte wildcard directory overflows component");
            n = ngx_autocert_fs_segment(segment, sizeof(segment), &name);
            segment[n] = '\0';
            CHECK(mkdirat(dirfd, (char *) segment, 0700) == 0,
                  "247-byte wildcard mapped directory creates on disk");
            CHECK(unlinkat(dirfd, (char *) segment, AT_REMOVEDIR) == 0,
                  "remove mapped directory fixture");
            n = ngx_autocert_fs_staging_segment(stage, sizeof(stage), &name);
            stage[n] = '\0';
            CHECK(mkdirat(dirfd, (char *) stage, 0700) == 0,
                  "247-byte wildcard staging directory creates");
            CHECK(unlinkat(dirfd, (char *) stage, AT_REMOVEDIR) == 0,
                  "remove hashed staging directory fixture");
            close(dirfd);
        }
        CHECK(rmdir(root) == 0, "remove filesystem boundary fixture");
    }

    /* A PQ wildcard snapshot needs its literal dNSName SAN. An ordinary
     * x.example.com SAN must never pass through the concrete-name probe. */
    {
        ngx_str_t  exact = STR("*.example.com");
        ngx_str_t  upper = STR("*.EXAMPLE.COM");
        ngx_str_t  wrong_shape = STR("x.example.com");
        X509      *leaf;
        X509_NAME *subject;

        leaf = leaf_with_dns_san("*.example.com");
        CHECK(leaf != NULL, "wildcard SAN fixture parses");
        if (leaf != NULL) {
            CHECK(ngx_autocert_pq_wildcard_covers(leaf, &exact),
                  "PQ wildcard SAN covers the exact wildcard");
            CHECK(ngx_autocert_pq_wildcard_covers(leaf, &upper),
                  "PQ wildcard SAN comparison ignores DNS case");
            CHECK(!ngx_autocert_pq_wildcard_covers(leaf, &wrong_shape),
                  "PQ wildcard matcher rejects a non-wildcard reference");
            X509_free(leaf);
        }

        leaf = leaf_with_dns_san("x.example.com");
        CHECK(leaf != NULL, "concrete SAN fixture parses");
        if (leaf != NULL) {
            CHECK(!ngx_autocert_pq_wildcard_covers(leaf, &exact),
                  "concrete SAN cannot replace a wildcard snapshot");
            X509_free(leaf);
        }

        leaf = leaf_with_dns_san("*.other.com");
        CHECK(leaf != NULL, "other wildcard SAN fixture parses");
        if (leaf != NULL) {
            CHECK(!ngx_autocert_pq_wildcard_covers(leaf, &exact),
                  "different wildcard SAN cannot replace the snapshot");
            X509_free(leaf);
        }

        leaf = X509_new();
        subject = X509_NAME_new();
        CHECK(leaf != NULL && subject != NULL, "CN-only fixture allocates");
        if (leaf != NULL && subject != NULL) {
            CHECK(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                  (u_char *) "*.example.com", -1, -1, 0)
                  && X509_set_subject_name(leaf, subject),
                  "CN-only fixture names the wildcard");
            CHECK(!ngx_autocert_pq_wildcard_covers(leaf, &exact),
                  "CN without wildcard SAN cannot replace the snapshot");
        }
        X509_NAME_free(subject);
        X509_free(leaf);
    }

    /* The publisher's name check: a concrete PQ identifier needs its SAN,
     * as the worker reads the snapshot back without the CN fallback; the
     * classical check keeps accepting a CN-only leaf. A wildcard needs its
     * wildcard SAN on both paths. */
    {
        ngx_str_t  name = STR("order.example.test");
        ngx_str_t  wildcard = STR("*.example.com");
        ngx_str_t  concrete = STR("x.example.com");
        ngx_str_t  ip = STR("192.0.2.1");
        X509      *leaf;

        leaf = leaf_with_dns_san("order.example.test");
        CHECK(leaf != NULL, "publish: SAN fixture parses");
        if (leaf != NULL) {
            CHECK(ngx_autocert_publish_covers(leaf, &name, 1),
                  "publish: PQ leaf with the identifier SAN is published");
            CHECK(ngx_autocert_publish_covers(leaf, &name, 0),
                  "publish: classical leaf with the identifier SAN passes");
            X509_free(leaf);
        }

        leaf = leaf_with_cn("order.example.test", 0);
        CHECK(leaf != NULL, "publish: CN-only fixture builds");
        if (leaf != NULL) {
            CHECK(!ngx_autocert_publish_covers(leaf, &name, 1),
                  "publish: CN-only PQ leaf is refused before publish");
            CHECK(ngx_autocert_publish_covers(leaf, &name, 0),
                  "publish: classical CN-only acceptance is unchanged");
            X509_free(leaf);
        }

        leaf = leaf_with_cn("order.example.test", 1);
        CHECK(leaf != NULL && X509_get_ext_count(leaf) == 2,
              "publish: duplicate-SAN fixture carries two SAN extensions");
        if (leaf != NULL) {
            CHECK(!ngx_autocert_publish_covers(leaf, &name, 1),
                  "publish: duplicate-SAN PQ leaf is refused before publish");
            X509_free(leaf);
        }

        leaf = leaf_with_dns_san("x.example.com");
        CHECK(leaf != NULL, "publish: concrete SAN fixture parses");
        if (leaf != NULL) {
            CHECK(!ngx_autocert_publish_covers(leaf, &wildcard, 1),
                  "publish: PQ wildcard still needs the wildcard SAN");
            CHECK(!ngx_autocert_publish_covers(leaf, &wildcard, 0),
                  "publish: classical wildcard needs the wildcard SAN too");
            CHECK(ngx_autocert_publish_covers(leaf, &concrete, 0),
                  "publish: the same leaf passes for its own name");
            X509_free(leaf);
        }

        leaf = leaf_with_dns_san("*.example.com");
        CHECK(leaf != NULL, "publish: wildcard SAN fixture parses");
        if (leaf != NULL) {
            CHECK(ngx_autocert_publish_covers(leaf, &wildcard, 1)
                  && ngx_autocert_publish_covers(leaf, &wildcard, 0),
                  "publish: wildcard SAN passes PQ and classical checks");
            CHECK(ngx_autocert_publish_covers(leaf, &concrete, 0),
                  "publish: wildcard SAN covers a concrete name");
            X509_free(leaf);
        }

        leaf = leaf_with_dns_san("*.other.com");
        CHECK(leaf != NULL, "publish: other wildcard SAN fixture parses");
        if (leaf != NULL) {
            CHECK(!ngx_autocert_publish_covers(leaf, &wildcard, 0),
                  "publish: classical wildcard refuses an unrelated SAN");
            X509_free(leaf);
        }

        leaf = leaf_with_cn("*.example.com", 0);
        CHECK(leaf != NULL, "publish: wildcard CN-only fixture builds");
        if (leaf != NULL) {
            CHECK(!ngx_autocert_publish_covers(leaf, &wildcard, 0),
                  "publish: a wildcard CN does not stand in for the SAN");
            X509_free(leaf);
        }

        /* A wildcard SAN covers a host as a full label only. */
        leaf = leaf_with_dns_san("x*.example.com");
        CHECK(leaf != NULL, "publish: partial wildcard SAN fixture parses");
        if (leaf != NULL) {
            ngx_str_t  longer = STR("xyz.example.com");

            CHECK(!ngx_autocert_publish_covers(leaf, &longer, 0)
                  && !ngx_autocert_publish_covers(leaf, &longer, 1),
                  "publish: a partial wildcard SAN covers no host");
            CHECK(!ngx_autocert_publish_covers(leaf, &wildcard, 0),
                  "publish: a partial wildcard SAN is not the wildcard");
            X509_free(leaf);
        }

        leaf = leaf_with_cn("x*.example.com", 0);
        CHECK(leaf != NULL, "publish: partial wildcard CN fixture builds");
        if (leaf != NULL) {
            ngx_str_t  longer = STR("xyz.example.com");

            CHECK(!ngx_autocert_publish_covers(leaf, &longer, 0),
                  "publish: a partial wildcard CN covers no host");
            X509_free(leaf);
        }

        leaf = leaf_with_cn("192.0.2.1", 0);
        CHECK(leaf != NULL, "publish: IP CN-only fixture builds");
        if (leaf != NULL) {
            CHECK(!ngx_autocert_publish_covers(leaf, &ip, 1)
                  && !ngx_autocert_publish_covers(leaf, &ip, 0),
                  "publish: an IP identifier never matches a CN");
            X509_free(leaf);
        }
    }

    /* --- fs_segment: IPv6 normalized full-hex --- */
    CHECK(seg_is(&v6,
                 "_ip6_2001-0db8-0000-0000-0000-0000-0000-0001"),
          "v6 2001:db8::1 normalized");
    CHECK(seg_is(&v6_loop,
                 "_ip6_0000-0000-0000-0000-0000-0000-0000-0001"),
          "v6 ::1 normalized");
    /* compressed and fully-written forms of the same address collapse to the
     * same segment (no aliasing of one cert across two store keys). */
    CHECK(seg_is(&v6_full,
                 "_ip6_fe80-0000-0000-0000-0000-0000-0000-0001"),
          "v6 fe80:0:...:1 normalized");

    /* --- fs_segment: exact-capacity boundary ---
     * "need > cap" must reject only when the buffer is strictly too small;
     * a buffer of EXACTLY the required size ("_wildcard_." + "example.com")
     * must still succeed ("need > cap", not "need >= cap"). */
    {
        u_char      exact[sizeof("_wildcard_.example.com") - 1];
        u_char      one_short[sizeof("_wildcard_.example.com") - 2];
        size_t      n;

        n = ngx_autocert_fs_segment(exact, sizeof(exact), &wild);
        CHECK(n == sizeof(exact)
              && ngx_memcmp(exact, "_wildcard_.example.com", n) == 0,
              "fs_segment: wildcard fits a buffer of exactly the needed size");

        n = ngx_autocert_fs_segment(one_short, sizeof(one_short), &wild);
        CHECK(n == 0, "fs_segment: wildcard rejects a buffer one byte short");
    }

    if (failures) {
        fprintf(stderr, "\n%d FAILURE(S)\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall passed\n");
    return 0;
}
