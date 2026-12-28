/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ngx_autocert_order_validate_cert(), sliced from the shipped order source:
 * a downloaded leaf that does not cover the ordered identifier must be
 * refused before it can replace the live certificate, for classical and PQ
 * orders alike. A PQ chain with a damaged BEGIN line is refused too, as is a
 * malformed later certificate and a chain outside the issuance anchor.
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int  failures;
static char last_log[512];

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            printf("  PASS %s\n", msg);                                       \
        } else {                                                              \
            printf("  FAIL %s (last log: %s)\n", msg, last_log);              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* Keep the format of the last rejection so each case can name its reason. */
void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level;
    (void) log;
    (void) err;
    snprintf(last_log, sizeof(last_log), "%s", fmt);
}

/* Referenced by ngx_string.o. */
volatile ngx_cycle_t  *ngx_cycle;

static int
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
write_anchor(char *path, X509 *x)
{
    FILE  *f;
    int    fd, ok;

    fd = mkstemp(path);
    if (fd == -1) {
        return 0;
    }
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

/* A leaf under an intermediate under a root, against the issuance anchor. */
static void
check_anchor(EVP_PKEY *key, ngx_str_t *key_pem)
{
    ngx_autocert_pqc_validation_t  v;
    EVP_PKEY                      *ca_key;
    X509                          *root, *other, *inter, *leaf;
    BIO                           *bio;
    BUF_MEM                       *mem;
    ngx_str_t                      chain;
    u_char                         digest[SHA256_DIGEST_LENGTH];
    char                           good[] = "/tmp/autocert-anchor-XXXXXX";
    char                           bad[] = "/tmp/autocert-anchor-XXXXXX";

    ca_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    bio = BIO_new(BIO_s_mem());
    root = make_cert(ca_key, "root", NULL, NULL, NULL, -600, 86400);
    other = make_cert(ca_key, "other root", NULL, NULL, NULL, -600, 86400);
    /* The intermediate starts last and ends first. */
    inter = make_cert(ca_key, "intermediate", NULL, root, ca_key, -30, 3600);
    leaf = make_cert(key, "leaf", "host.example.com", inter, ca_key, -60,
                     7200);
    if (ca_key == NULL || bio == NULL || root == NULL || other == NULL
        || inter == NULL || leaf == NULL
        || !PEM_write_bio_X509(bio, leaf) || !PEM_write_bio_X509(bio, inter)
        || !write_anchor(good, root) || !write_anchor(bad, other))
    {
        CHECK(0, "issuance anchor setup");
        goto done;
    }
    BIO_get_mem_ptr(bio, &mem);
    chain.data = (u_char *) mem->data;
    chain.len = mem->length;

    CHECK(run_order(key_pem, good, &chain, NULL) == NGX_OK,
          "a chain under the issuance anchor accepted");
    CHECK(run_order(key_pem, bad, &chain, NULL) == NGX_ERROR
          && strstr(last_log, "does not verify against") != NULL,
          "a chain under another root refused");
    CHECK(run_order(key_pem, "/nonexistent/anchor.pem", &chain, NULL)
          == NGX_ERROR
          && strstr(last_log, "cannot load the issuance trust anchor") != NULL,
          "an unreadable anchor file refused");

    CHECK(run_order(key_pem, good, &chain, &v) == NGX_OK
          && v.recordable && v.x509_verified,
          "the verified path is recorded");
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
          && v.recordable && !v.x509_verified,
          "without an anchor no path is recorded");

done:
    unlink(good);
    unlink(bad);
    BIO_free(bio);
    X509_free(leaf);
    X509_free(inter);
    X509_free(other);
    X509_free(root);
    EVP_PKEY_free(ca_key);
}

int
main(void)
{
    EVP_PKEY   *key;
    BIO        *bio;
    BUF_MEM    *mem;
    ngx_str_t   key_pem;
    ngx_uint_t  pqc;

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
                   "other.example.com", NGX_ERROR,
                   pqc ? "PQ order: leaf for another name refused"
                       : "classical order: leaf for another name refused");
        check_case(key, &key_pem, pqc, "*.example.com",
                   "x.example.com", NGX_ERROR,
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
    check_chain(key, &key_pem, 1, "", 'X', "", NGX_ERROR,
                "PQ order: damaged BEGIN line refused");
    check_chain(key, &key_pem, 1, "", '-', "x", NGX_ERROR,
                "PQ order: text after the last certificate refused");
    check_chain(key, &key_pem, 0, "", 'X', "", NGX_OK,
                "classical order: text between certificates still skipped");
    /* A whole BEGIN/END block that is no certificate, and a cut off one. No
     * PQ text check here: reading the chain has to refuse it. */
    check_chain(key, &key_pem, 0,
                "-----BEGIN CERTIFICATE-----\nAAAA\n"
                "-----END CERTIFICATE-----\n", '-', "", NGX_ERROR,
                "classical order: undecodable later certificate refused");
    check_chain(key, &key_pem, 0, "", '-',
                "-----BEGIN CERTIFICATE-----\nAAAA\n", NGX_ERROR,
                "classical order: truncated later certificate refused");

    check_anchor(key, &key_pem);

    BIO_free(bio);
    EVP_PKEY_free(key);

    if (failures) {
        printf("test_validate_cert: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_validate_cert: all checks passed\n");
    return 0;
}
