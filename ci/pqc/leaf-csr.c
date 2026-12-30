/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "ngx_http_autocert_crypto.h"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evperr.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <stdio.h>


static ngx_log_t  log_stub;
static size_t     allocation;
static int        fail_allocation;
volatile ngx_cycle_t  *ngx_cycle;


#define REQUIRE(condition, message)                                           \
    do {                                                                     \
        if (!(condition)) {                                                  \
            (void) fprintf(stderr, "FAIL: %s\n", message);                    \
            exit(EXIT_FAILURE);                                              \
        }                                                                    \
    } while (0)


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level;
    (void) log;
    (void) err;
    (void) fmt;
}


/* GNU ld --wrap requires these two symbol names. */
void *real_pnalloc(ngx_pool_t *pool, size_t size) __asm__("__real_ngx_pnalloc");
void *wrap_pnalloc(ngx_pool_t *pool, size_t size) __asm__("__wrap_ngx_pnalloc");

void *
wrap_pnalloc(ngx_pool_t *pool, size_t size)
{
    allocation = size;
    return fail_allocation ? NULL : real_pnalloc(pool, size);
}


static void
check_failures(ngx_pool_t *pool, OSSL_LIB_CTX *ctx,
    const ngx_autocert_tls_caps_t *caps, const ngx_autocert_mldsa_t *alg,
    EVP_PKEY *key)
{
    static const char absent[] = "provider=autocert_fixture_absent";
    ngx_autocert_tls_caps_t  unavailable = { 0 };
    ngx_str_t               domain = ngx_string("fixture.example");
    ngx_str_t               sentinel = ngx_string("unpublished");
    ngx_str_t               empty = ngx_null_string;
    ngx_str_t               too_long = { 254, domain.data };
    ngx_str_t               out = sentinel;
    EVP_PKEY               *wrong_key, *rng_key;
    OSSL_LIB_CTX           *broken_rng;
    EVP_RAND_CTX           *private_rng;
    unsigned long           error;
    unsigned char           one_seed[32] = { 0 };
    OSSL_PARAM              entropy[] = {
        OSSL_PARAM_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, one_seed,
                                sizeof(one_seed)),
        OSSL_PARAM_END
    };
    size_t                  der_size;

    REQUIRE(ngx_http_autocert_mldsa_key_generate(ctx, NULL, &unavailable, alg)
            == NULL, "missing ML-DSA capability must reject keygen");
    ERR_clear_error();
    REQUIRE(ngx_http_autocert_mldsa_key_generate(ctx, absent, caps, alg) == NULL
            && ERR_peek_error() != 0, "live provider keygen failure");
    ERR_clear_error();
    REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, ctx, absent, key,
                &domain, &out) == NGX_ERROR && ERR_peek_error() != 0,
            "live provider CSR failure");
    REQUIRE(out.data == sentinel.data && out.len == sentinel.len,
            "provider failure must not publish output");
    ERR_clear_error();

    wrong_key = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P256);
    REQUIRE(wrong_key != NULL, "generate a classical leaf key");
    REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, ctx, NULL, wrong_key,
                &domain, &out) == NGX_ERROR, "reject a classical CSR key");
    ngx_http_autocert_key_free(wrong_key);
    wrong_key = EVP_PKEY_Q_keygen(ctx, NULL, "ML-DSA-87");
    REQUIRE(wrong_key != NULL, "generate an ML-DSA-87 control key");
    REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, ctx, NULL, wrong_key,
                &domain, &out) == NGX_ERROR, "reject the wrong ML-DSA variant");
    EVP_PKEY_free(wrong_key);
    REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, ctx, NULL, key,
                &empty, &out) == NGX_ERROR, "reject an empty SAN");
    REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, ctx, NULL, key,
                &too_long, &out) == NGX_ERROR, "reject 254-byte SAN before read");
    REQUIRE(out.data == sentinel.data && out.len == sentinel.len,
            "invalid input must not publish output");

    REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, ctx, NULL, key,
                &domain, &out) == NGX_OK, "build a pool-owned DER CSR");
    der_size = out.len;
    REQUIRE(der_size > pool->max && pool->large != NULL
            && pool->large->alloc == out.data && allocation == der_size,
            "DER output must be an exact-sized allocation owned by the pool");
    fail_allocation = 1;
    allocation = 0;
    out = sentinel;
    REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, ctx, NULL, key,
                &domain, &out) == NGX_ERROR && allocation == der_size,
            "DER output allocation failure must return NGX_ERROR");
    REQUIRE(out.data == sentinel.data && out.len == sentinel.len,
            "allocation failure must not publish output");
    fail_allocation = 0;

    /* A real ML-DSA provider and key manager, but no bytes in their private
     * DRBG. The test-only RNG is confined to this standalone library context. */
    broken_rng = OSSL_LIB_CTX_new();
    REQUIRE(broken_rng != NULL, "create a separate RNG-failure context");
    REQUIRE(RAND_set_DRBG_type(broken_rng, "TEST-RAND", NULL, NULL, NULL) == 1,
            "configure the fixture private DRBG");
    ngx_autocert_tls_probe(broken_rng, NULL, &unavailable);
    REQUIRE(unavailable.mldsa & NGX_AUTOCERT_MLDSA_65,
            "ML-DSA still fetches in the RNG-failure context");
    ERR_clear_error();
    REQUIRE(ngx_http_autocert_mldsa_key_generate(broken_rng, NULL,
                &unavailable, alg) == NULL,
            "real ML-DSA keygen must fail with an empty private DRBG");
    error = ERR_get_error();
    REQUIRE(ERR_GET_LIB(error) == ERR_LIB_EVP
            && ERR_GET_REASON(error) == EVP_R_GENERATE_ERROR,
            "keygen returned the private DRBG generate error");
    ERR_clear_error();

    /* Supply exactly enough bytes for keygen, leaving none for signing. */
    private_rng = RAND_get0_private(broken_rng);
    REQUIRE(private_rng != NULL
            && EVP_RAND_CTX_set_params(private_rng, entropy) == 1,
            "supply one seed to the fixture private DRBG");
    rng_key = ngx_http_autocert_mldsa_key_generate(broken_rng, NULL,
                                                   &unavailable, alg);
    REQUIRE(rng_key != NULL, "ML-DSA keygen succeeds with exactly one seed");
    REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, broken_rng, NULL, rng_key,
                &domain, &out) == NGX_ERROR,
            "CSR signing must fail after the private DRBG is exhausted");
    error = ERR_get_error();
    REQUIRE(ERR_GET_LIB(error) == ERR_LIB_EVP
            && ERR_GET_REASON(error) == EVP_R_GENERATE_ERROR,
            "signing returned the private DRBG generate error");
    REQUIRE(out.data == sentinel.data && out.len == sentinel.len,
            "RNG failure must not publish output");
    ngx_http_autocert_key_free(rng_key);
    OSSL_LIB_CTX_free(broken_rng);
    ERR_clear_error();
    (void) fputs("PASS module ML-DSA provider, RNG and output failures\n", stderr);
}


int
main(int argc, char **argv)
{
    ngx_autocert_tls_caps_t  caps;
    const ngx_autocert_mldsa_t  *alg;
    OSSL_LIB_CTX            *ctx;
    EVP_PKEY                *key;
    ngx_pool_t              *pool;
    ngx_str_t                domain, out;

    REQUIRE(argc <= 2, "usage: leaf-csr [identifier | --legacy]");
    alg = ngx_autocert_mldsa_by_name((const u_char *) "ML-DSA-65",
                                     sizeof("ML-DSA-65") - 1);
    REQUIRE(alg != NULL, "ML-DSA-65 is a leaf algorithm");
    ctx = OSSL_LIB_CTX_new();
    REQUIRE(ctx != NULL, "create a fixture library context");
    ngx_autocert_tls_probe(ctx, NULL, &caps);
    if (argc == 2 && strcmp(argv[1], "--legacy") == 0) {
        REQUIRE(!(caps.mldsa & NGX_AUTOCERT_MLDSA_65),
                "legacy backend must not advertise ML-DSA-65");
        REQUIRE(ngx_http_autocert_mldsa_key_generate(ctx, NULL, &caps, alg)
                == NULL,
                "legacy backend must not generate an ML-DSA leaf");
        OSSL_LIB_CTX_free(ctx);
        (void) fputs("PASS old OpenSSL fails closed for PQ leaves\n", stderr);
        return EXIT_SUCCESS;
    }

    ngx_pagesize = 4096;
    pool = ngx_create_pool(4096, &log_stub);
    REQUIRE(pool != NULL, "allocate fixture output pool");
    key = ngx_http_autocert_mldsa_key_generate(ctx, NULL, &caps, alg);
    REQUIRE(key != NULL, "module ML-DSA-65 key generation");
    {
        const char *jws_alg = ngx_http_autocert_jws_alg(key);

        REQUIRE(jws_alg != NULL && strcmp(jws_alg, "ML-DSA-65") == 0,
                "ML-DSA-65 key must map to the RFC 9964 JWS alg ML-DSA-65, "
                "never a classical ES256/ES384 signer");
    }

    if (argc == 1) {
        check_failures(pool, ctx, &caps, alg, key);
        ngx_http_autocert_key_free(key);
    } else {
        domain.data = (u_char *) argv[1];
        domain.len = strlen(argv[1]);
        REQUIRE(ngx_http_autocert_mldsa_csr_der(pool, ctx, NULL, key,
                    &domain, &out) == NGX_OK, "generate a module PKCS#10 CSR");
        ngx_http_autocert_key_free(key);
        REQUIRE(fwrite(out.data, 1, out.len, stdout) == out.len
                && fflush(stdout) == 0, "emit public DER CSR after key release");
    }

    ngx_destroy_pool(pool);
    OSSL_LIB_CTX_free(ctx);
    return EXIT_SUCCESS;
}
