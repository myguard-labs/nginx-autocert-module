/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <ngx_config.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "ngx_autocert_tls_caps.h"

#if defined(FIXTURE_SSL)

SSL_CTX *
SSL_CTX_new(const SSL_METHOD *method)
{
    (void) method;
    return NULL;
}

#elif defined(FIXTURE_CRYPTO)

X509_STORE *X509_STORE_new(void) { return NULL; }
unsigned long OpenSSL_version_num(void) { return 0x30500000UL; }
int ERR_set_mark(void) { return 0; }
int ERR_pop_to_mark(void) { return 0; }
void ERR_clear_error(void) { }

EVP_KEM *
EVP_KEM_fetch(OSSL_LIB_CTX *ctx, const char *name, const char *propq)
{
    (void) ctx;
    (void) name;
    (void) propq;
    return NULL;
}

EVP_SIGNATURE *
EVP_SIGNATURE_fetch(OSSL_LIB_CTX *ctx, const char *name, const char *propq)
{
    (void) ctx;
    (void) name;
    (void) propq;
    return NULL;
}

void EVP_KEM_free(EVP_KEM *kem) { (void) kem; }
void EVP_SIGNATURE_free(EVP_SIGNATURE *sig) { (void) sig; }

EVP_PKEY_CTX *
EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *ctx, const char *name,
    const char *propq)
{
    (void) ctx;
    (void) name;
    (void) propq;
    return NULL;
}

int EVP_PKEY_paramgen_init(EVP_PKEY_CTX *ctx) { (void) ctx; return 0; }

int
EVP_PKEY_CTX_set_group_name(EVP_PKEY_CTX *ctx, const char *name)
{
    (void) ctx;
    (void) name;
    return 0;
}

int
EVP_PKEY_paramgen(EVP_PKEY_CTX *ctx, EVP_PKEY **pkey)
{
    (void) ctx;
    (void) pkey;
    return 0;
}

int
EVP_PKEY_is_a(const EVP_PKEY *pkey, const char *name)
{
    (void) pkey;
    (void) name;
    return 0;
}

void EVP_PKEY_free(EVP_PKEY *pkey) { (void) pkey; }
void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx) { (void) ctx; }

#elif !defined(FIXTURE_OTHER)

#include <stdio.h>
#include <string.h>

static int
check_case(const char *dll, const char *symbol, const char *mode,
    unsigned available, unsigned full, unsigned degraded)
{
    FARPROC  address;
    HMODULE  backend, owner, expected_owner;
    unsigned expected;

    backend = GetModuleHandleA(dll);
    if (backend == NULL) {
        fprintf(stderr, "%s fixture was not loaded\n", dll);
        return 0;
    }

    address = GetProcAddress(backend, symbol);
    expected = degraded;
    if (strcmp(mode, "missing") == 0) {
        if (address != NULL) {
            fprintf(stderr, "%s fixture still exports %s\n", dll, symbol);
            return 0;
        }
    } else {
        expected_owner = backend;
        if (strcmp(mode, "forwarded") == 0) {
            expected_owner = GetModuleHandleA("caps_other.dll");
            if (expected_owner == backend) {
                return 0;
            }
        } else {
            expected = full;
        }

        if (address == NULL || expected_owner == NULL
            || !GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                                   | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                   (LPCSTR) (uintptr_t) address, &owner)
            || owner != expected_owner)
        {
            fprintf(stderr, "%s %s fixture has wrong export ownership\n",
                    dll, mode);
            return 0;
        }
    }

    fprintf(stderr, "%s %s: expected API mask 0x%x, got 0x%x\n",
            dll, mode, expected, available & full);
    return (available & full) == expected;
}

int
main(int argc, char **argv)
{
    const unsigned ssl = NGX_AUTOCERT_TLS_TAI | NGX_AUTOCERT_TLS_OBS_TAI;
    const unsigned crypto = NGX_AUTOCERT_TLS_MTC_TRUST
                            | NGX_AUTOCERT_TLS_MTC_LANDMARKS;
    ngx_autocert_tls_caps_t  caps;
    int                    ssl_ok, crypto_ok;

    if (argc != 3) {
        return 2;
    }

    ngx_autocert_tls_probe(NULL, NULL, &caps);
    if ((caps.compiled_apis & (ssl | crypto)) != (ssl | crypto)) {
        fprintf(stderr, "test did not compile the SSL and crypto API probes\n");
        return 2;
    }

    ssl_ok = check_case("caps_ssl.dll", "SSL_CTX_set1_requested_trust_anchors",
                        argv[1], caps.available_apis, ssl, NGX_AUTOCERT_TLS_OBS_TAI);
    crypto_ok = check_case("caps_crypto.dll", "OSSL_MTC_CA_parse_certificates",
                           argv[2], caps.available_apis, crypto, 0);
    return !(ssl_ok && crypto_ok);
}

#endif

#if defined(FIXTURE_SSL) || defined(FIXTURE_CRYPTO) || defined(FIXTURE_OTHER)
/* Fixture .def files export this address under the optional API names. */
int fixture_optional(void) { return 0; }
#endif
