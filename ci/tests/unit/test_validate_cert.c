/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ngx_autocert_order_validate_cert(), sliced from the shipped order source:
 * a downloaded leaf that does not cover the ordered identifier must be
 * refused before it can replace the live certificate, for classical and PQ
 * orders alike. A PQ chain with a damaged BEGIN line is refused too.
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
#include <string.h>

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

    BIO_free(bio);
    EVP_PKEY_free(key);

    if (failures) {
        printf("test_validate_cert: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_validate_cert: all checks passed\n");
    return 0;
}
