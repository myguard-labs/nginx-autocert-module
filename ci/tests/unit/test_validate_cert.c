/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ngx_autocert_order_validate_cert(), sliced from the shipped order source:
 * a downloaded leaf that does not cover the ordered identifier must be
 * refused before it can replace the live certificate, for classical and PQ
 * orders alike. A PQ chain with a damaged BEGIN line is refused too, as is a
 * malformed later certificate and a chain outside the issuance anchor.
 *
 * ngx_autocert_order_import() runs on the same checks: what they refuse must
 * not reach the store, and the imported key is wiped on every path.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "../../../src/ngx_autocert_ident.h"
#include "../../../src/ngx_autocert_order.h"
#include "../../../src/ngx_autocert_tls_caps.h"
#include "../../../src/ngx_http_autocert_conf.h"
#include "../../../src/ngx_http_autocert_crypto.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static int  failures;
static char last_log[512];
static ngx_uint_t last_log_level;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            printf("  PASS %s\n", msg);                                       \
        } else {                                                              \
            printf("  FAIL %s (last log: %s)\n", msg, last_log);              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* Keep the last diagnostic's format and level for assertions. */
void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) log;
    (void) err;
    last_log_level = level;
    snprintf(last_log, sizeof(last_log), "%s", fmt);
}

/* Referenced by ngx_string.o. */
volatile ngx_cycle_t  *ngx_cycle;

int
ngx_http_autocert_no_passphrase_cb(char *buf, int size, int rwflag, void *u)
{
    (void) buf;
    (void) size;
    (void) rwflag;
    (void) u;
    return 0;
}

ngx_uint_t
ngx_autocert_order_leaf_is_mtc(X509 *leaf)
{
    (void) leaf;
    return 0;
}

static unsigned
ngx_autocert_order_mtc_policy(void)
{
    return NGX_AUTOCERT_TLS_MTC_UNVERIFIED;
}

#if (NGX_AUTOCERT_TLS_HAVE_PROOF)
static ngx_int_t
ngx_autocert_order_verify_mtc(ngx_autocert_order_t *order, X509 *leaf,
    ngx_autocert_pqc_validation_t *validation)
{
    (void) order;
    (void) leaf;
    (void) validation;
    return NGX_ERROR;
}
#endif

/* The store of the import tests: two files, so a refused import can be seen
 * to have left them alone. */
static char        store_dir[] = "/tmp/autocert-import-XXXXXX";
static ngx_uint_t  store_calls;
static ngx_int_t   store_rc;
static ngx_uint_t  stored_imported;
static char        stored_key[4096];
static char        stored_chain[16384];

static int
put_file(const char *name, const void *data, size_t len)
{
    char   path[sizeof(store_dir) + 16];
    FILE  *f;
    int    ok;

    snprintf(path, sizeof(path), "%s/%s", store_dir, name);
    f = fopen(path, "w");
    if (f == NULL) {
        return 0;
    }
    ok = fwrite(data, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

static int
file_is(const char *name, const char *want)
{
    char    path[sizeof(store_dir) + 16], got[16384];
    FILE   *f;
    size_t  n;

    snprintf(path, sizeof(path), "%s/%s", store_dir, name);
    f = fopen(path, "r");
    if (f == NULL) {
        return 0;
    }
    n = fread(got, 1, sizeof(got), f);
    fclose(f);
    return n == strlen(want) && memcmp(got, want, n) == 0;
}

static ngx_int_t
ngx_autocert_order_store(ngx_autocert_order_t *order)
{
    store_calls++;
    stored_imported = order->imported;
    snprintf(stored_key, sizeof(stored_key), "%.*s",
             (int) order->cert_key_pem.len, order->cert_key_pem.data);
    snprintf(stored_chain, sizeof(stored_chain), "%.*s",
             (int) order->cert_chain.len, order->cert_chain.data);
    if (store_rc != NGX_OK
        || !put_file("key", order->cert_key_pem.data, order->cert_key_pem.len)
        || !put_file("chain", order->cert_chain.data, order->cert_chain.len))
    {
        return NGX_ERROR;
    }
    return NGX_OK;
}

/* The private extraction checks each loop cursor, including its final update.
 * Sanitizers alone need not diagnose a pointer formed but never dereferenced. */
static int
chain_cursor_in_bounds(const u_char *p, const u_char *last)
{
    if ((uintptr_t) p > (uintptr_t) last) {
        fputs("chain cursor advanced past end\n", stderr);
        exit(2);
    }
    return 1;
}

#include "generated_validate_cert.inc"

/* A self-signed, currently valid leaf carrying one DNS SAN. */
static int
make_leaf(EVP_PKEY *key, const char *san, char *pem, size_t cap)
{
    X509            *x;
    X509_EXTENSION  *ext;
    X509_NAME       *name;
    BIO             *bio;
    char             value[300];
    int              n, ok = 0;

    x = X509_new();
    bio = BIO_new(BIO_s_mem());
    if (x == NULL || bio == NULL) {
        goto done;
    }
    snprintf(value, sizeof(value), "DNS:%s", san);
    name = X509_get_subject_name(x);
    if (!X509_set_version(x, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), 1)
        || !X509_gmtime_adj(X509_getm_notBefore(x), -60)
        || !X509_gmtime_adj(X509_getm_notAfter(x), 3600)
        || !X509_set_pubkey(x, key)
        || !X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                                       (const unsigned char *) "t", -1, -1, 0)
        || !X509_set_issuer_name(x, name))
    {
        goto done;
    }
    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, value);
    if (ext == NULL || !X509_add_ext(x, ext, -1)) {
        X509_EXTENSION_free(ext);
        goto done;
    }
    X509_EXTENSION_free(ext);
    if (!X509_sign(x, key, EVP_sha256()) || !PEM_write_bio_X509(bio, x)) {
        goto done;
    }
    n = BIO_read(bio, pem, (int) cap - 1);
    if (n > 0) {
        pem[n] = '\0';
        ok = 1;
    }

done:
    BIO_free(bio);
    X509_free(x);
    return ok;
}

static void
check_case(EVP_PKEY *key, ngx_str_t *key_pem, ngx_uint_t pqc,
    const char *domain, const char *san, ngx_int_t want, const char *msg)
{
    ngx_autocert_order_t  order;
    ngx_log_t             log;
    ngx_str_t             chain, url;
    char                  pem[4096];
    ngx_int_t             rc;

    ngx_memzero(&order, sizeof(order));
    ngx_memzero(&log, sizeof(log));
    log.log_level = NGX_LOG_DEBUG;
    order.log = &log;
    order.domain.data = (u_char *) domain;
    order.domain.len = strlen(domain);
    order.pqc = pqc;
    if (pqc) {
        order.cert_key = key;
    } else {
        order.cert_key_pem = *key_pem;
    }

    if (!make_leaf(key, san, pem, sizeof(pem))) {
        CHECK(0, msg);
        return;
    }
    chain.data = (u_char *) pem;
    chain.len = strlen(pem);
    ngx_str_set(&url, "https://ca.test/cert/1");
    last_log[0] = '\0';

    rc = ngx_autocert_order_validate_cert(&order, &chain, &url, NULL);

    CHECK(rc == want
          && (want == NGX_OK
              || strstr(last_log, "does not cover") != NULL), msg);
}

/* Exact-sized inputs keep the scanner's one-past-end boundary observable. */
static void
check_chain_text(const char *text, size_t len, ngx_int_t want, const char *msg)
{
    ngx_autocert_order_t  order;
    ngx_log_t             log;
    ngx_str_t             chain;

    ngx_memzero(&order, sizeof(order));
    ngx_memzero(&log, sizeof(log));
    order.log = &log;
    chain.len = len;
    chain.data = malloc(len != 0 ? len : 1);
    if (chain.data == NULL) {
        CHECK(0, "chain text allocation");
        return;
    }
    memcpy(chain.data, text, len);
    CHECK(ngx_autocert_order_chain_text(&order, &chain) == want, msg);
    CHECK(ngx_autocert_pq_chain_text(chain.data, len)
          == (want == NGX_OK ? NGX_OK : NGX_DECLINED), msg);
    free(chain.data);
}

/* A covering leaf, then `mid` and `tail` around a second certificate whose
 * first byte is replaced by `first`. */
static void
check_chain(EVP_PKEY *key, ngx_str_t *key_pem, ngx_uint_t pqc,
    const char *mid, char first, const char *tail, ngx_int_t want,
    const char *msg)
{
    ngx_autocert_order_t  order;
    ngx_log_t             log;
    ngx_str_t             chain, url;
    char                  leaf[4096], inter[4096], pem[8300];
    ngx_int_t             rc;

    ngx_memzero(&order, sizeof(order));
    ngx_memzero(&log, sizeof(log));
    log.log_level = NGX_LOG_DEBUG;
    order.log = &log;
    ngx_str_set(&order.domain, "host.example.com");
    order.pqc = pqc;
    if (pqc) {
        order.cert_key = key;
    } else {
        order.cert_key_pem = *key_pem;
    }

    if (!make_leaf(key, "host.example.com", leaf, sizeof(leaf))
        || !make_leaf(key, "ca.example.com", inter, sizeof(inter)))
    {
        CHECK(0, msg);
        return;
    }
    inter[0] = first;
    chain.data = (u_char *) pem;
    chain.len = (size_t) snprintf(pem, sizeof(pem), "%s%s%s%s", leaf, mid,
                                  inter, tail);
    ngx_str_set(&url, "https://ca.test/cert/1");
    last_log[0] = '\0';

    rc = ngx_autocert_order_validate_cert(&order, &chain, &url, NULL);

    CHECK(chain.len < sizeof(pem) && rc == want
          && (want == NGX_OK
              || strstr(last_log, "malformed certificate") != NULL), msg);

    if (pqc && want == NGX_OK && chain.len < sizeof(pem)
        && chain.len != 0 && pem[chain.len - 1] == '\n')
    {
        chain.len--;
        rc = ngx_autocert_order_validate_cert(&order, &chain, &url, NULL);
        CHECK(rc == NGX_OK, "PQ order: valid chain without final LF accepted");
        check_chain_text(pem, chain.len, NGX_OK,
                         "both scanners: valid chain without final LF accepted");
    }
}

/* A certificate for `cn`, valid from `from` to `to` seconds from now, signed
 * by `issuer` or by itself. `san` NULL makes it a CA certificate. */
static X509 *
make_cert(EVP_PKEY *key, const char *cn, const char *san, X509 *issuer,
    EVP_PKEY *issuer_key, long from, long to)
{
    X509            *x;
    X509_EXTENSION  *ext;
    char             value[300];

    x = X509_new();
    if (x == NULL) {
        return NULL;
    }
    snprintf(value, sizeof(value), "DNS:%s", san != NULL ? san : "");
    ext = san != NULL
          ? X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, value)
          : X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                "critical,CA:TRUE");
    if (ext == NULL
        || !X509_set_version(x, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), 1)
        || !X509_gmtime_adj(X509_getm_notBefore(x), from)
        || !X509_gmtime_adj(X509_getm_notAfter(x), to)
        || !X509_set_pubkey(x, key)
        || !X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN",
                                       MBSTRING_ASC,
                                       (const unsigned char *) cn, -1, -1, 0)
        || !X509_set_issuer_name(x, X509_get_subject_name(issuer != NULL
                                                          ? issuer : x))
        || !X509_add_ext(x, ext, -1)
        || !X509_sign(x, issuer != NULL ? issuer_key : key, EVP_sha256()))
    {
        X509_free(x);
        x = NULL;
    }
    X509_EXTENSION_free(ext);
    return x;
}

static int
write_anchor(char *path, X509 *x, int *created)
{
    FILE  *f;
    int    fd, ok;

    fd = mkstemp(path);
    if (fd == -1) {
        return 0;
    }
    *created = 1;
    f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        return 0;
    }
    ok = PEM_write_X509(f, x);
    return fclose(f) == 0 && ok;
}

static int
tm_is(const struct tm *got, const ASN1_TIME *want)
{
    struct tm  t;

    return ASN1_TIME_to_tm(want, &t) == 1
           && got->tm_year == t.tm_year && got->tm_mon == t.tm_mon
           && got->tm_mday == t.tm_mday && got->tm_hour == t.tm_hour
           && got->tm_min == t.tm_min && got->tm_sec == t.tm_sec;
}

static ngx_int_t
run_order(ngx_str_t *key_pem, const char *anchor, ngx_str_t *chain,
    ngx_autocert_pqc_validation_t *validation)
{
    ngx_autocert_order_t  order;
    ngx_log_t             log;
    ngx_str_t             url;

    ngx_memzero(&order, sizeof(order));
    ngx_memzero(&log, sizeof(log));
    log.log_level = NGX_LOG_DEBUG;
    order.log = &log;
    ngx_str_set(&order.domain, "host.example.com");
    order.cert_key_pem = *key_pem;
    if (anchor != NULL) {
        order.issuance_certificate.data = (u_char *) anchor;
        order.issuance_certificate.len = strlen(anchor);
    }
    ngx_str_set(&url, "https://ca.test/cert/1");
    last_log[0] = '\0';

    return ngx_autocert_order_validate_cert(&order, chain, &url, validation);
}

/* The OpenSSL allocation to fail, counted down, and whether it was reached.
 * It leaves only errno, as realloc() does in OpenSSL 3.5. */
static int  alloc_fail_at;
static int  alloc_failed;

static int
alloc_fails(void)
{
    if (alloc_fail_at == 0 || --alloc_fail_at != 0) {
        return 0;
    }
    alloc_failed = 1;
    errno = ENOMEM;
    return 1;
}

static void *
test_malloc(size_t size, const char *file, int line)
{
    (void) file;
    (void) line;
    return alloc_fails() ? NULL : malloc(size);
}

static void *
test_realloc(void *ptr, size_t size, const char *file, int line)
{
    (void) file;
    (void) line;
    return alloc_fails() ? NULL : realloc(ptr, size);
}

static void
test_free(void *ptr, const char *file, int line)
{
    (void) file;
    (void) line;
    free(ptr);
}

/* A check that runs out of memory or descriptors is no verdict on the
 * certificate: a refused one holds the name back for days. */
static void
check_no_resources(ngx_str_t *key_pem, const char *good, ngx_str_t *chain)
{
    int            n, first = NGX_OK, errors = 0, wrong = 0;
    ngx_int_t      rc = NGX_ABORT;
    struct rlimit  old, none;

    for (n = 1; n < 100000; n++) {
        alloc_failed = 0;
        alloc_fail_at = n;
        rc = run_order(key_pem, good, chain, NULL);
        alloc_fail_at = 0;
        if (!alloc_failed) {
            break;                      /* the check makes fewer than n */
        }
        if (n == 1) {
            first = rc;
        }
        errors += (rc == NGX_ERROR);
        if (rc != NGX_ERROR && rc != NGX_OK && wrong++ == 0) {
            printf("allocation %d: rc %ld, %s\n", n, (long) rc, last_log);
        }
    }
    printf("%d allocations, %d errors, %d called refused\n", n - 1, errors,
           wrong);
    CHECK(first == NGX_ERROR, "no memory to read the chain is an error");
    CHECK(rc == NGX_OK && errors > 0 && wrong == 0,
          "no allocation failure refuses a good certificate");

    if (getrlimit(RLIMIT_NOFILE, &old) != 0) {
        CHECK(0, "read the descriptor limit");
        return;
    }
    none = old;
    none.rlim_cur = 0;
    CHECK(setrlimit(RLIMIT_NOFILE, &none) == 0, "set the descriptor limit");
    rc = run_order(key_pem, good, chain, NULL);
    CHECK(setrlimit(RLIMIT_NOFILE, &old) == 0, "restored the descriptor limit");
    CHECK(rc == NGX_ERROR, "no descriptor for the anchor is an error");

    errno = ENOMEM;
    CHECK(run_order(key_pem, good, chain, NULL) == NGX_OK,
          "an old errno does not matter");
}

/* A leaf under an intermediate under a root, against the issuance anchor. */
static void
check_anchor(EVP_PKEY *key, ngx_str_t *key_pem)
{
    ngx_autocert_pqc_validation_t  v;
    EVP_PKEY                      *ca_key, *rsa;
    X509                          *root, *other, *inter, *wrong_issuer, *leaf;
    X509                          *rsa_issuer;
    BIO                           *bio;
    BUF_MEM                       *mem;
    ngx_str_t                      chain;
    ngx_int_t                      rc;
    u_char                         digest[SHA256_DIGEST_LENGTH];
    char                           good[] = "/tmp/autocert-anchor-XXXXXX";
    char                           bad[] = "/tmp/autocert-anchor-XXXXXX";
    int                            good_created = 0, bad_created = 0;

    ca_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t) 2048);
    bio = BIO_new(BIO_s_mem());
    root = make_cert(ca_key, "root", NULL, NULL, NULL, -600, 86400);
    other = make_cert(ca_key, "other root", NULL, NULL, NULL, -600, 86400);
    /* The intermediate starts last and ends first. */
    inter = make_cert(ca_key, "intermediate", NULL, root, ca_key, -30, 3600);
    wrong_issuer = make_cert(key, "intermediate", NULL, root, ca_key, -30,
                             3600);
    rsa_issuer = make_cert(rsa, "intermediate", NULL, root, ca_key, -30, 3600);
    leaf = make_cert(key, "leaf", "host.example.com", inter, ca_key, -60,
                     7200);
    if (ca_key == NULL || bio == NULL || root == NULL || other == NULL
        || inter == NULL || wrong_issuer == NULL || rsa_issuer == NULL
        || leaf == NULL
        || !PEM_write_bio_X509(bio, leaf) || !PEM_write_bio_X509(bio, inter)
        || !write_anchor(good, root, &good_created)
        || !write_anchor(bad, other, &bad_created))
    {
        CHECK(0, "issuance anchor setup");
        goto done;
    }
    BIO_get_mem_ptr(bio, &mem);
    chain.data = (u_char *) mem->data;
    chain.len = mem->length;

    CHECK(run_order(key_pem, good, &chain, NULL) == NGX_OK,
          "a chain under the issuance anchor accepted");
    CHECK(run_order(key_pem, bad, &chain, NULL) == NGX_ABORT
          && strstr(last_log, "does not verify against") != NULL,
          "a chain under another root refused");
    CHECK(run_order(key_pem, "/nonexistent/anchor.pem", &chain, NULL)
          == NGX_ABORT
          && strstr(last_log, "cannot load the issuance trust anchor") != NULL,
          "an unreadable anchor file refused");

    errno = ENOMEM;
    CHECK(run_order(key_pem, bad, &chain, NULL) == NGX_ABORT,
          "an old errno does not turn a refusal into an error");
    check_no_resources(key_pem, good, &chain);

    rc = run_order(key_pem, good, &chain, &v);
    CHECK(rc == NGX_OK && v.recordable && v.x509_verified,
          "the verified path is recorded");
    if (rc != NGX_OK) {
        goto done;
    }
    CHECK(X509_digest(root, EVP_sha256(), digest, NULL) == 1
          && memcmp(v.anchor, digest, sizeof(digest)) == 0,
          "the recorded anchor is the root");
    CHECK(tm_is(&v.chain_not_after, X509_get0_notAfter(inter)),
          "the earliest expiry of the path is recorded");
    CHECK(tm_is(&v.chain_not_before, X509_get0_notBefore(inter)),
          "the latest start of the path is recorded");
    CHECK(tm_is(&v.not_after, X509_get0_notAfter(leaf)),
          "the leaf keeps its own expiry");

    CHECK(run_order(key_pem, NULL, &chain, &v) == NGX_OK
          && v.recordable && !v.x509_verified && last_log[0] == '\0',
          "without an anchor a valid partial chain needs no warning");

    if (BIO_reset(bio) != 1 || !PEM_write_bio_X509(bio, leaf)
        || !PEM_write_bio_X509(bio, wrong_issuer)
        || !PEM_write_bio_X509(bio, root))
    {
        CHECK(0, "broken issuer link setup");
        goto done;
    }
    BIO_get_mem_ptr(bio, &mem);
    chain.data = (u_char *) mem->data;
    chain.len = mem->length;

    CHECK(run_order(key_pem, NULL, &chain, &v) == NGX_OK
          && v.recordable && !v.x509_verified
          && v.chain.data == chain.data && v.chain.len == chain.len
          && last_log_level == NGX_LOG_WARN
          && strstr(last_log, "has a broken issuer link") != NULL,
          "without an anchor a broken issuer link is accepted with a warning");
    CHECK(run_order(key_pem, good, &chain, NULL) == NGX_ABORT
          && strstr(last_log, "does not verify against") != NULL,
          "an explicit anchor still refuses a broken issuer link");

    if (BIO_reset(bio) != 1 || !PEM_write_bio_X509(bio, leaf)
        || !PEM_write_bio_X509(bio, rsa_issuer))
    {
        CHECK(0, "incompatible issuer key setup");
        goto done;
    }
    BIO_get_mem_ptr(bio, &mem);
    chain.data = (u_char *) mem->data;
    chain.len = mem->length;
    rc = run_order(key_pem, NULL, &chain, &v);
    CHECK(rc == NGX_OK && v.recordable && !v.x509_verified
          && v.chain.data == chain.data && v.chain.len == chain.len,
          "without an anchor an incompatible issuer key is admissible");
    CHECK(last_log_level == NGX_LOG_WARN
          && strstr(last_log, "has a broken issuer link") != NULL,
          "without an anchor an incompatible issuer key warns");

    /* A digest OID in SubjectPublicKeyInfo makes the issuer key undecodable. */
    if (!X509_PUBKEY_set0_param(X509_get_X509_PUBKEY(rsa_issuer),
                                OBJ_nid2obj(NID_sha256), V_ASN1_UNDEF, NULL,
                                NULL, 0)
        || !X509_sign(rsa_issuer, ca_key, EVP_sha256())
        || BIO_reset(bio) != 1 || !PEM_write_bio_X509(bio, leaf)
        || !PEM_write_bio_X509(bio, rsa_issuer))
    {
        CHECK(0, "undecodable issuer key setup");
        goto done;
    }
    BIO_get_mem_ptr(bio, &mem);
    chain.data = (u_char *) mem->data;
    chain.len = mem->length;
    CHECK(run_order(key_pem, NULL, &chain, &v) == NGX_OK
          && v.recordable && !v.x509_verified && last_log[0] == '\0',
          "without an anchor an undecodable issuer key is inconclusive");

done:
    if (good_created) {
        unlink(good);
    }
    if (bad_created) {
        unlink(bad);
    }
    BIO_free(bio);
    X509_free(leaf);
    X509_free(rsa_issuer);
    X509_free(wrong_issuer);
    X509_free(inter);
    X509_free(other);
    X509_free(root);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ca_key);
}

static int
all_zero(const u_char *p, size_t len)
{
    while (len-- > 0) {
        if (*p++ != 0) {
            return 0;
        }
    }
    return 1;
}

/* The driver's answer about an imported pair. NULL: nobody asks. */
static const ngx_int_t  *import_answer;
static ngx_uint_t        import_asked;

static ngx_int_t
import_storable(ngx_autocert_order_t *order)
{
    import_asked++;
    CHECK(store_calls == 0 && order->cert_key != NULL
          && order->cert_chain.len != 0, "asked with the pair, before a store");
    return *import_answer;
}

/* Import `key` with `chain` into a slot of `key_type`, once into an order with
 * no pool and once into one that has a pool. */
static void
check_import(ngx_uint_t key_type, ngx_uint_t pqc, const char *key,
    const char *chain, const char *anchor, ngx_int_t fail_store,
    ngx_int_t want, const char *msg)
{
    ngx_autocert_order_t  order;
    ngx_log_t             log;
    ngx_str_t             key_str, chain_str;
    ngx_pool_t           *pool;
    u_char               *copy;
    char                  key_buf[4096], chain_buf[16384], what[200];
    size_t                key_len;
    ngx_uint_t            pooled, stores;
    ngx_int_t             rc;
    int                   ok;

    stores = (want == NGX_OK || want == NGX_ERROR)
             && (import_answer == NULL || *import_answer == NGX_OK);
    key_len = strlen(key);
    assert(key_len < sizeof(key_buf) && strlen(chain) < sizeof(chain_buf));

    for (pooled = 0; pooled < 2; pooled++) {
        ngx_memzero(&order, sizeof(order));
        ngx_memzero(&log, sizeof(log));
        log.log_level = NGX_LOG_DEBUG;
        order.log = &log;
        ngx_str_set(&order.domain, "host.example.com");
        order.key_type = key_type;
        order.pqc = pqc;
        order.on_store = import_answer != NULL ? import_storable : NULL;
        import_asked = 0;
        if (anchor != NULL) {
            order.issuance_certificate.data = (u_char *) anchor;
            order.issuance_certificate.len = strlen(anchor);
        }

        pool = NULL;
        copy = NULL;
        if (pooled) {
            pool = ngx_create_pool(16384, &log);
            assert(pool != NULL);
            order.pool = pool;
            copy = pool->d.last;    /* the key copy is the first allocation */
        }

        strcpy(key_buf, key);
        strcpy(chain_buf, chain);
        key_str.data = (u_char *) key_buf;
        key_str.len = key_len;
        chain_str.data = (u_char *) chain_buf;
        chain_str.len = strlen(chain);

        store_calls = 0;
        stored_imported = 0;
        store_rc = fail_store;
        stored_key[0] = stored_chain[0] = '\0';
        assert(put_file("key", "old key", 7)
               && put_file("chain", "old chain", 9));
        last_log[0] = '\0';

        rc = ngx_autocert_order_import(&order, &key_str, &chain_str);

        ok = rc == want && store_calls == stores
             && import_asked == (import_answer != NULL)
             && order.cert_key == NULL
             && order.cert_refused == 0     /* it cost no order at the CA */
             && order.pool == pool
             && order.cert_key_pem.len == 0
             && all_zero((u_char *) key_buf, key_len)
             && (copy == NULL || all_zero(copy, key_len))
             && ERR_peek_error() == 0;
        if (want == NGX_OK) {
            ok = ok && strcmp(stored_key, key) == 0
                 && strcmp(stored_chain, chain) == 0
                 && file_is("key", key) && file_is("chain", chain);
        } else {
            ok = ok && file_is("key", "old key")
                 && file_is("chain", "old chain");
        }

        snprintf(what, sizeof(what),
                 "import%s: %s (rc=%ld stores=%lu, files %s)",
                 pooled ? " with a pool" : "", msg, (long) rc,
                 (unsigned long) store_calls,
                 file_is("key", "old key") ? "old" : "replaced");
        CHECK(ok, what);

        /* The order may still be started, and is then our own. */
        snprintf(what, sizeof(what),
                 "import%s: %s, marked for the store only (%lu, then %lu)",
                 pooled ? " with a pool" : "", msg,
                 (unsigned long) stored_imported,
                 (unsigned long) order.imported);
        CHECK(stored_imported == stores && order.imported == 0, what);

        if (pool != NULL) {
            ngx_destroy_pool(pool);
        }
    }
}

static int
pem_key(EVP_PKEY *key, char *out, size_t cap)
{
    BIO  *bio;
    int   n = 0;

    bio = BIO_new(BIO_s_mem());
    if (bio != NULL
        && PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL))
    {
        n = BIO_read(bio, out, (int) cap - 1);
    }
    BIO_free(bio);
    out[n > 0 ? n : 0] = '\0';
    return n > 0;
}

/* A PEM chain of the leaf for `san` under `issuer`, followed by `tail`. */
static int
pem_chain(EVP_PKEY *key, const char *san, X509 *issuer, EVP_PKEY *issuer_key,
    long from, long to, const char *tail, char *out, size_t cap)
{
    X509  *leaf;
    BIO   *bio;
    int    n = 0;

    leaf = make_cert(key, "leaf", san, issuer, issuer_key, from, to);
    bio = BIO_new(BIO_s_mem());
    if (leaf != NULL && bio != NULL && PEM_write_bio_X509(bio, leaf)
        && (issuer == NULL || PEM_write_bio_X509(bio, issuer))
        && BIO_puts(bio, tail) >= 0)
    {
        n = BIO_read(bio, out, (int) cap - 1);
    }
    BIO_free(bio);
    X509_free(leaf);
    out[n > 0 ? n : 0] = '\0';
    return n > 0;
}

#define EC_SLOT   NGX_HTTP_AUTOCERT_KEY_P384
#define RSA_SLOT  NGX_HTTP_AUTOCERT_KEY_RSA2048
#define HOST      "host.example.com"

static void
check_imports(void)
{
    EVP_PKEY  *ec, *other_ec, *rsa, *ca_key;
    X509      *root, *stray;
    char       ec_pem[4096], rsa_pem[4096];
    char       good[8192], other_key[8192], other_name[8192], expired[8192];
    char       early[8192], rsa_leaf[8192], broken[8192], under[8192];
    char       wrong_signature[8192];
    char       anchor[] = "/tmp/autocert-anchor-XXXXXX";
    char       wrong[] = "/tmp/autocert-anchor-XXXXXX";
    char       path[sizeof(store_dir) + 16];
    int        store_created = 0, anchor_created = 0, wrong_created = 0;
    size_t     i;

    static const struct {
        ngx_int_t    rc;
        const char  *msg;
    } answers[] = {
        { NGX_OK, "a pair the driver accepts" },
        { NGX_DECLINED, "a refused pair does not replace a working one" },
        { NGX_ERROR, "no answer about the pair, so it is not stored" }
    };

    ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    other_ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t) 2048);
    ca_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    root = make_cert(ca_key, "root", NULL, NULL, NULL, -600, 86400);
    stray = make_cert(ca_key, "other root", NULL, NULL, NULL, -600, 86400);

    if (ec == NULL || other_ec == NULL || rsa == NULL || root == NULL
        || stray == NULL
        || !(store_created = (mkdtemp(store_dir) != NULL))
        || !write_anchor(anchor, root, &anchor_created)
        || !write_anchor(wrong, stray, &wrong_created)
        || !pem_key(ec, ec_pem, sizeof(ec_pem))
        || !pem_key(rsa, rsa_pem, sizeof(rsa_pem))
        || !pem_chain(ec, HOST, NULL, NULL, -60, 3600, "", good,
                      sizeof(good))
        || !pem_chain(other_ec, HOST, NULL, NULL, -60, 3600, "", other_key,
                      sizeof(other_key))
        || !pem_chain(ec, "other.example.com", NULL, NULL, -60, 3600, "",
                      other_name, sizeof(other_name))
        || !pem_chain(ec, HOST, NULL, NULL, -7200, -60, "", expired,
                      sizeof(expired))
        || !pem_chain(ec, HOST, NULL, NULL, 600, 7200, "", early,
                      sizeof(early))
        || !pem_chain(rsa, HOST, NULL, NULL, -60, 3600, "", rsa_leaf,
                      sizeof(rsa_leaf))
        || !pem_chain(ec, HOST, NULL, NULL, -60, 3600,
                      "-----BEGIN CERTIFICATE-----\nAAAA\n"
                      "-----END CERTIFICATE-----\n", broken, sizeof(broken))
        || !pem_chain(ec, HOST, root, ca_key, -60, 3600, "", under,
                      sizeof(under))
        || !pem_chain(ec, HOST, root, other_ec, -60, 3600, "",
                      wrong_signature, sizeof(wrong_signature)))
    {
        CHECK(0, "import setup");
        goto done;
    }

    check_import(EC_SLOT, 0, ec_pem, good, NULL, NGX_OK, NGX_OK,
                 "a good record stored");
    check_import(RSA_SLOT, 0, rsa_pem, rsa_leaf, NULL, NGX_OK, NGX_OK,
                 "an RSA record in the RSA slot stored");
    check_import(EC_SLOT, 0, ec_pem, under, anchor, NGX_OK, NGX_OK,
                 "a chain under the issuance anchor stored");
    check_import(EC_SLOT, 0, ec_pem, under, wrong, NGX_OK, NGX_DECLINED,
                 "a chain under another root refused");
    check_import(EC_SLOT, 0, ec_pem, wrong_signature, NULL, NGX_OK, NGX_OK,
                 "a chain with a refuted issuer is still stored without a pin");
    check_import(EC_SLOT, 0, ec_pem, other_key, NULL, NGX_OK, NGX_DECLINED,
                 "a leaf of another key refused");
    check_import(EC_SLOT, 0, ec_pem, other_name, NULL, NGX_OK, NGX_DECLINED,
                 "a leaf for another name refused");
    check_import(EC_SLOT, 0, ec_pem, expired, NULL, NGX_OK, NGX_DECLINED,
                 "an expired leaf refused");
    check_import(EC_SLOT, 0, ec_pem, early, NULL, NGX_OK, NGX_DECLINED,
                 "a leaf not yet valid refused");
    check_import(EC_SLOT, 0, ec_pem, broken, NULL, NGX_OK, NGX_DECLINED,
                 "a broken intermediate refused");
    check_import(EC_SLOT, 0, rsa_pem, rsa_leaf, NULL, NGX_OK, NGX_DECLINED,
                 "an RSA key in the EC slot refused");
    check_import(RSA_SLOT, 0, ec_pem, good, NULL, NGX_OK, NGX_DECLINED,
                 "an EC key in the RSA slot refused");
    check_import(EC_SLOT, 0, "not a key\n", good, NULL, NGX_OK, NGX_DECLINED,
                 "a key that does not parse refused");
    check_import(EC_SLOT, 0, ec_pem, "", NULL, NGX_OK, NGX_DECLINED,
                 "an empty chain refused");
    check_import(EC_SLOT, 1, ec_pem, good, NULL, NGX_OK, NGX_DECLINED,
                 "a PQ order refused");
    check_import(EC_SLOT, 0, ec_pem, good, NULL, NGX_ERROR, NGX_ERROR,
                 "a store failure reported");

    /* The TLS library may refuse a pair another host published. */
    for (i = 0; i < sizeof(answers) / sizeof(answers[0]); i++) {
        import_answer = &answers[i].rc;
        check_import(EC_SLOT, 0, ec_pem, good, NULL, NGX_OK, answers[i].rc,
                     answers[i].msg);
    }
    import_answer = NULL;

done:
    if (store_created) {
        snprintf(path, sizeof(path), "%s/key", store_dir);
        unlink(path);
        snprintf(path, sizeof(path), "%s/chain", store_dir);
        unlink(path);
        rmdir(store_dir);
    }
    if (anchor_created) {
        unlink(anchor);
    }
    if (wrong_created) {
        unlink(wrong);
    }
    X509_free(stray);
    X509_free(root);
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(other_ec);
    EVP_PKEY_free(ec);
}

int
main(void)
{
    EVP_PKEY   *key;
    BIO        *bio;
    BUF_MEM    *mem;
    ngx_str_t   key_pem;
    ngx_uint_t  pqc;

    if (CRYPTO_set_mem_functions(test_malloc, test_realloc, test_free) != 1) {
        printf("test_validate_cert: no allocator hooks\n");
        return 1;
    }

    check_chain_text("", 0, NGX_OK, "empty text boundary");
    check_chain_text("\n", 1, NGX_OK, "one LF boundary");
    check_chain_text(" ", 1, NGX_OK, "one byte without LF boundary");
    check_chain_text(" \t\r", 3, NGX_OK, "blank final line without LF");
    check_chain_text("\n \t\r", 4, NGX_OK, "blank unterminated second line");
    check_chain_text("x", 1, NGX_ERROR, "stray final text refused");
    check_chain_text("-----BEGIN CERTIFICATE----", 26, NGX_ERROR,
                     "damaged BEGIN without LF refused");

    key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    bio = BIO_new(BIO_s_mem());
    if (key == NULL || bio == NULL
        || !PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL))
    {
        fprintf(stderr, "test_validate_cert: key setup failed\n");
        return 1;
    }
    BIO_get_mem_ptr(bio, &mem);
    key_pem.data = (u_char *) mem->data;
    key_pem.len = mem->length;

    /* pqc selects the publisher's name rule; an EC key pairs either way. */
    for (pqc = 0; pqc < 2; pqc++) {
        check_case(key, &key_pem, pqc, "host.example.com",
                   "host.example.com", NGX_OK,
                   pqc ? "PQ order: covering leaf accepted"
                       : "classical order: covering leaf accepted");
        check_case(key, &key_pem, pqc, "host.example.com",
                   "other.example.com", NGX_ABORT,
                   pqc ? "PQ order: leaf for another name refused"
                       : "classical order: leaf for another name refused");
        check_case(key, &key_pem, pqc, "*.example.com",
                   "x.example.com", NGX_ABORT,
                   pqc ? "PQ wildcard order: x.example.com SAN refused"
                       : "classical wildcard order: x.example.com SAN refused");
        check_case(key, &key_pem, pqc, "*.example.com",
                   "*.example.com", NGX_OK,
                   pqc ? "PQ wildcard order: wildcard SAN accepted"
                       : "classical wildcard order: wildcard SAN accepted");
    }

    check_chain(key, &key_pem, 1, "", '-', "", NGX_OK,
                "PQ order: two certificates accepted");
    check_chain(key, &key_pem, 1, "\r\n", '-', "\n \t\r\n\n", NGX_OK,
                "PQ order: blank lines accepted");
    check_chain(key, &key_pem, 1,
                "-----BEGIN CERTIFICATE PROPERTIES-----\nAAAA\n"
                "-----END CERTIFICATE PROPERTIES-----\n", '-', "", NGX_OK,
                "PQ order: a properties block accepted");
    check_chain(key, &key_pem, 1, "", 'X', "", NGX_ABORT,
                "PQ order: damaged BEGIN line refused");
    check_chain(key, &key_pem, 1, "", '-', "x", NGX_ABORT,
                "PQ order: text after the last certificate refused");
    check_chain(key, &key_pem, 0, "", 'X', "", NGX_OK,
                "classical order: text between certificates still skipped");
    /* A whole BEGIN/END block that is no certificate, and a cut off one. No
     * PQ text check here: reading the chain has to refuse it. */
    check_chain(key, &key_pem, 0,
                "-----BEGIN CERTIFICATE-----\nAAAA\n"
                "-----END CERTIFICATE-----\n", '-', "", NGX_ABORT,
                "classical order: undecodable later certificate refused");
    check_chain(key, &key_pem, 0, "", '-',
                "-----BEGIN CERTIFICATE-----\nAAAA\n", NGX_ABORT,
                "classical order: truncated later certificate refused");

    check_chain(key, &key_pem, 1, "", '-',
                "-----BEGIN CERTIFICATE-----\nAAAA", NGX_ABORT,
                "PQ order: truncated block without LF refused");
    check_chain(key, &key_pem, 1, "", '-',
                "-----BEGIN CERTIFICATE-----\nAAAA\n"
                "-----END CERTIFICATE-----", NGX_ABORT,
                "PQ order: undecodable block without LF refused");

    check_anchor(key, &key_pem);
    check_imports();

    BIO_free(bio);
    EVP_PKEY_free(key);

    if (failures) {
        printf("test_validate_cert: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_validate_cert: all checks passed\n");
    return 0;
}
