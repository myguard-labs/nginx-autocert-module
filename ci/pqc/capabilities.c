/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>

#include "ngx_autocert_tls_caps.h"

static void
expect(const char *test, unsigned actual, unsigned expected)
{
    if (actual != expected) {
        (void) fprintf(stderr, "%s: expected 0x%x, got 0x%x\n", test, expected,
                       actual);
        exit(EXIT_FAILURE);
    }
}


int
main(int argc, char **argv)
{
    static const unsigned classic = NGX_AUTOCERT_TLS_OBS_GROUP
                                   | NGX_AUTOCERT_TLS_OBS_CHAIN;
    static const unsigned fixture = NGX_AUTOCERT_TLS_MTC_CREDENTIALS
                                    | NGX_AUTOCERT_TLS_MTC_TRUST
                                    | NGX_AUTOCERT_TLS_MTC_LANDMARKS
                                    | NGX_AUTOCERT_TLS_MTC_PROOF
                                    | NGX_AUTOCERT_TLS_TAI
                                    | NGX_AUTOCERT_TLS_OBS_GROUP
                                    | NGX_AUTOCERT_TLS_OBS_SIGNATURE
                                    | NGX_AUTOCERT_TLS_OBS_CHAIN
                                    | NGX_AUTOCERT_TLS_OBS_TAI;
    static const unsigned kems = NGX_AUTOCERT_MLKEM_512 | NGX_AUTOCERT_MLKEM_768
                                | NGX_AUTOCERT_MLKEM_1024;
    static const unsigned sigs = NGX_AUTOCERT_MLDSA_44 | NGX_AUTOCERT_MLDSA_65
                                | NGX_AUTOCERT_MLDSA_87;
    static const unsigned trust = NGX_AUTOCERT_TLS_MTC_TRUST;
    static const unsigned proof = NGX_AUTOCERT_TLS_MTC_PROOF;
    unsigned                 compiled, available, kem, sig, policy;
    unsigned long            original_error;
    ngx_autocert_tls_caps_t  caps;
    OSSL_LIB_CTX            *libctx;
    OSSL_PROVIDER           *default_provider, *null_provider;

    if (argc != 2) {
        (void) fprintf(stderr, "expected a capability control name\n");
        return EXIT_FAILURE;
    }

    kem = kems;
    sig = sigs;
    policy = NGX_AUTOCERT_TLS_MTC_UNVERIFIED;

    /* An MTC-aware backend without both APIs must reject an MTC leaf. */
    expect("MTC policy: trust and proof",
           ngx_autocert_tls_mtc_policy(classic | trust | proof),
           NGX_AUTOCERT_TLS_MTC_VERIFY);
    expect("MTC policy: trust without proof",
           ngx_autocert_tls_mtc_policy(classic | trust),
           NGX_AUTOCERT_TLS_MTC_REJECT);
    expect("MTC policy: proof without trust",
           ngx_autocert_tls_mtc_policy(classic | proof),
           NGX_AUTOCERT_TLS_MTC_REJECT);
    expect("MTC policy: neither", ngx_autocert_tls_mtc_policy(classic),
           NGX_AUTOCERT_TLS_MTC_UNVERIFIED);

    if (strcmp(argv[1], "fixture") == 0) {
        compiled = available = fixture;
        policy = NGX_AUTOCERT_TLS_MTC_VERIFY;
    } else if (strcmp(argv[1], "missing-landmark") == 0) {
        compiled = fixture;
        available = fixture & ~NGX_AUTOCERT_TLS_MTC_LANDMARKS;
        policy = NGX_AUTOCERT_TLS_MTC_VERIFY;
    } else if (strcmp(argv[1], "missing-proof") == 0) {
        compiled = fixture;
        available = fixture & ~NGX_AUTOCERT_TLS_MTC_PROOF;
        policy = NGX_AUTOCERT_TLS_MTC_REJECT;
    } else if (strcmp(argv[1], "partial") == 0) {
        compiled = available = classic | NGX_AUTOCERT_TLS_OBS_SIGNATURE;
    } else if (strcmp(argv[1], "older") == 0) {
        compiled = available = classic;
        kem = sig = 0;
    } else if (strcmp(argv[1], "new-headers-old-runtime") == 0) {
        compiled = fixture;
        available = classic;
        kem = sig = 0;
    } else {
        (void) fprintf(stderr, "unknown capability control: %s\n", argv[1]);
        return EXIT_FAILURE;
    }

    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL) {
        (void) fprintf(stderr, "could not allocate the default-provider context\n");
        return EXIT_FAILURE;
    }

    default_provider = OSSL_PROVIDER_load(libctx, "default");
    if (default_provider == NULL) {
        (void) fprintf(stderr, "could not load default provider\n");
        OSSL_LIB_CTX_free(libctx);
        return EXIT_FAILURE;
    }

    ngx_autocert_tls_probe(libctx, "provider=default", &caps);
    expect("default-provider ML-KEM variants", caps.mlkem, kem);
    expect("default-provider ML-DSA variants", caps.mldsa, sig);
    expect("compiled APIs", caps.compiled_apis, compiled);
    expect("available APIs", caps.available_apis, available);
    expect("MTC leaf policy", ngx_autocert_tls_mtc_policy(caps.available_apis),
           policy);
    if (ERR_peek_error() != 0) {
        (void) fprintf(stderr, "algorithm discovery leaked an OpenSSL error\n");
        return EXIT_FAILURE;
    }

    ERR_raise(ERR_LIB_USER, 1);
    original_error = ERR_peek_error();
    ngx_autocert_tls_probe(libctx, "provider=pqc-provider-does-not-exist", &caps);
    expect("unavailable-provider ML-KEM variants", caps.mlkem, 0);
    expect("unavailable-provider ML-DSA variants", caps.mldsa, 0);
    expect("unavailable-provider backend APIs", caps.available_apis, available);
    if (original_error == 0 || ERR_get_error() != original_error
        || ERR_peek_error() != 0)
    {
        (void) fprintf(stderr,
                       "algorithm discovery did not preserve the caller error\n");
        return EXIT_FAILURE;
    }

    OSSL_PROVIDER_unload(default_provider);
    OSSL_LIB_CTX_free(libctx);

    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL) {
        (void) fprintf(stderr, "could not allocate the null-provider context\n");
        return EXIT_FAILURE;
    }

    null_provider = OSSL_PROVIDER_load(libctx, "null");
    if (null_provider == NULL) {
        (void) fprintf(stderr, "could not load null provider\n");
        OSSL_LIB_CTX_free(libctx);
        return EXIT_FAILURE;
    }

    ngx_autocert_tls_probe(libctx, NULL, &caps);
    expect("null-provider ML-KEM variants", caps.mlkem, 0);
    expect("null-provider ML-DSA variants", caps.mldsa, 0);
    expect("null-provider backend APIs", caps.available_apis, available);
    if (ERR_peek_error() != 0) {
        (void) fprintf(stderr, "algorithm discovery leaked a null-provider error\n");
        return EXIT_FAILURE;
    }

    OSSL_PROVIDER_unload(null_provider);
    OSSL_LIB_CTX_free(libctx);

    printf("%s: %s, ML-KEM=0x%x ML-DSA=0x%x compiled=0x%x available=0x%x "
           "mtc-policy=%u\n", argv[1], OpenSSL_version(OPENSSL_VERSION), kem,
           sig, compiled, available, policy);
    return EXIT_SUCCESS;
}
