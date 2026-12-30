/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <ngx_config.h>

#if (NGX_WIN32 && !NGX_AUTOCERT_STATIC_OPENSSL)
/*
 * These OpenSSL declarations lack dllimport. Keep the unqualified prototypes
 * out of the way so MSVC does not see contradictory linkage declarations.
 */
#define SSL_CTX_new     ngx_autocert_unqualified_SSL_CTX_new
#define X509_STORE_new  ngx_autocert_unqualified_X509_STORE_new
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

#if (NGX_WIN32 && !NGX_AUTOCERT_STATIC_OPENSSL)
#undef SSL_CTX_new
#undef X509_STORE_new

/* Read the resolved DLL addresses from the IAT, not local linker thunks. */
__declspec(dllimport) SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth);
__declspec(dllimport) X509_STORE *X509_STORE_new(void);
#endif

#include "ngx_autocert_tls_caps.h"

#if defined(NID_mtcProof_draft_experimental)
#include <openssl/mtc.h>
#endif

#if (NGX_AUTOCERT_TLS_HAVE_PROOF)
#include <openssl/proof.h>
#endif

#if defined(TLSEXT_TYPE_trust_anchors)                                         \
    || defined(NID_mtcProof_draft_experimental)                                \
    || defined(sk_SSL_CREDENTIAL_new_null)

#if (NGX_AUTOCERT_STATIC_OPENSSL)

/* Retain the checked references when linking the matching static archive. */
typedef void (*ngx_autocert_tls_symbol_pt)(void);

static int
ngx_autocert_tls_linked_symbol(ngx_autocert_tls_symbol_pt volatile symbol)
{
    return symbol != NULL;
}

#define ngx_autocert_tls_ssl_symbol(symbol)                                    \
    ngx_autocert_tls_linked_symbol((ngx_autocert_tls_symbol_pt) symbol)
#define ngx_autocert_tls_crypto_symbol(symbol)                                \
    ngx_autocert_tls_ssl_symbol(symbol)

#elif (NGX_WIN32)

static HMODULE
ngx_autocert_tls_symbol_owner(uintptr_t address)
{
    HMODULE  owner;

    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                            | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCSTR) address, &owner))
    {
        return NULL;
    }

    return owner;
}

static uintptr_t
ngx_autocert_tls_backend_symbol(uintptr_t anchor, const char *name)
{
    FARPROC  symbol;
    HMODULE  backend;

    backend = ngx_autocert_tls_symbol_owner(anchor);
    if (backend == NULL) {
        return 0;
    }

    /* A PE export can forward to a different DLL. */
    symbol = GetProcAddress(backend, name);
    return symbol != NULL
           && ngx_autocert_tls_symbol_owner((uintptr_t) symbol) == backend
           ? (uintptr_t) symbol : 0;
}

#define ngx_autocert_tls_ssl_symbol(symbol)                                    \
    ngx_autocert_tls_backend_symbol((uintptr_t) SSL_CTX_new, #symbol)
#define ngx_autocert_tls_crypto_symbol(symbol)                                 \
    ngx_autocert_tls_backend_symbol((uintptr_t) X509_STORE_new, #symbol)

#elif (NGX_AUTOCERT_HAVE_DLADDR)

static uintptr_t
ngx_autocert_tls_backend_symbol(const char *anchor, const char *name)
{
    int      available;
    Dl_info  backend, owner;
    void    *address, *handle, *symbol;

    /* A direct function address can refer to an executable's PLT entry. */
    address = dlsym(RTLD_DEFAULT, anchor);
    if (address == NULL || dladdr(address, &backend) == 0) {
        return 0;
    }

    /* The main executable may supply the backend through static linking. */
    handle = RTLD_DEFAULT;

#if defined(RTLD_NOLOAD)
    if (backend.dli_fname != NULL && backend.dli_fname[0] != '\0') {
        handle = dlopen(backend.dli_fname, RTLD_NOLOAD | RTLD_LAZY);
        if (handle == NULL) {
            handle = RTLD_DEFAULT;
        }
    }
#endif

    symbol = dlsym(handle, name);
    available = symbol != NULL && dladdr(symbol, &owner) != 0
                && owner.dli_fbase == backend.dli_fbase;

    if (handle != RTLD_DEFAULT) {
        (void) dlclose(handle);
    }

    return available ? (uintptr_t) symbol : 0;
}

/* Look only in the images supplying the baseline SSL and crypto APIs. */
#define ngx_autocert_tls_ssl_symbol(symbol)                                    \
    ngx_autocert_tls_backend_symbol("SSL_CTX_new", #symbol)
#define ngx_autocert_tls_crypto_symbol(symbol)                                 \
    ngx_autocert_tls_backend_symbol("X509_STORE_new", #symbol)

#else
#define ngx_autocert_tls_ssl_symbol(symbol)     0
#define ngx_autocert_tls_crypto_symbol(symbol)  0
#endif
#endif


#if (NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS)
void
ngx_autocert_tls_credential_api(ngx_autocert_tls_credential_api_t *api)
{
    memset(api, 0, sizeof(*api));

    if (!ngx_autocert_tls_ssl_symbol(SSL_set1_requested_trust_anchors)
        || !ngx_autocert_tls_ssl_symbol(SSL_CTX_set1_requested_trust_anchors))
    {
        return;
    }

    api->parse = (int (*)(BIO *, STACK_OF(EVP_PKEY) *,
                          STACK_OF(SSL_CREDENTIAL) *))
                 ngx_autocert_tls_ssl_symbol(
                     SSL_parse_certificates_with_properties);
    api->release = (void (*)(SSL_CREDENTIAL *))
                   ngx_autocert_tls_ssl_symbol(SSL_CREDENTIAL_free);

    if (api->parse != NULL && api->release != NULL) {
        api->add = (int (*)(SSL *, const SSL_CREDENTIAL *))
                   ngx_autocert_tls_ssl_symbol(SSL_add1_credential);
    }
}
#endif


static void
ngx_autocert_tls_probe_apis(ngx_autocert_tls_caps_t *caps)
{
    /* OpenSSL 3.0 already exposes the group ID/name and peer/chain APIs. */
    caps->compiled_apis = NGX_AUTOCERT_TLS_OBS_GROUP
                          | NGX_AUTOCERT_TLS_OBS_CHAIN;
    caps->available_apis = caps->compiled_apis;

#if defined(SSL_get0_peer_signature_name) && defined(SSL_get0_signature_name)
    caps->compiled_apis |= NGX_AUTOCERT_TLS_OBS_SIGNATURE;
    /* These 3.5 getters are SSL_ctrl macros with no symbol of their own. */
    if (OpenSSL_version_num() >= 0x30500000UL) {
        caps->available_apis |= NGX_AUTOCERT_TLS_OBS_SIGNATURE;
    }
#endif

#if defined(sk_SSL_CREDENTIAL_new_null)
    caps->compiled_apis |= NGX_AUTOCERT_TLS_MTC_CREDENTIALS;
    if (ngx_autocert_tls_ssl_symbol(SSL_parse_private_keys)
        && ngx_autocert_tls_ssl_symbol(SSL_parse_certificates_with_properties)
        && ngx_autocert_tls_ssl_symbol(SSL_CTX_add1_credential)
        && ngx_autocert_tls_ssl_symbol(SSL_CREDENTIAL_free))
    {
        caps->available_apis |= NGX_AUTOCERT_TLS_MTC_CREDENTIALS;
    }
#endif

#if defined(NID_mtcProof_draft_experimental)
    caps->compiled_apis |= NGX_AUTOCERT_TLS_MTC_TRUST
                           | NGX_AUTOCERT_TLS_MTC_LANDMARKS;
    if (ngx_autocert_tls_crypto_symbol(OSSL_MTC_CA_parse_certificates)
        && ngx_autocert_tls_crypto_symbol(OSSL_MTC_CA_get0_id)
        && ngx_autocert_tls_crypto_symbol(X509_STORE_trust_mtc_ca)
        && ngx_autocert_tls_crypto_symbol(OSSL_MTC_CA_free))
    {
        caps->available_apis |= NGX_AUTOCERT_TLS_MTC_TRUST;
        if (ngx_autocert_tls_crypto_symbol(OSSL_MTC_CA_load_landmarks)
            && ngx_autocert_tls_crypto_symbol(OSSL_MTC_CA_add_subtree_hash))
        {
            caps->available_apis |= NGX_AUTOCERT_TLS_MTC_LANDMARKS;
        }
    }
#endif

#if (NGX_AUTOCERT_TLS_HAVE_PROOF)
    caps->compiled_apis |= NGX_AUTOCERT_TLS_MTC_PROOF;
    if (ngx_autocert_tls_crypto_symbol(OSSL_PROOF_TRUST_new)
        && ngx_autocert_tls_crypto_symbol(OSSL_PROOF_TRUST_set1_x509_store)
        && ngx_autocert_tls_crypto_symbol(OSSL_PROOF_TRUST_free)
        && ngx_autocert_tls_crypto_symbol(OSSL_PROOF_new_mtc)
        && ngx_autocert_tls_crypto_symbol(OSSL_PROOF_free)
        && ngx_autocert_tls_crypto_symbol(OSSL_PROOF_verify)
        && ngx_autocert_tls_crypto_symbol(OSSL_PROOF_OUTPUT_get_x509_error)
        && ngx_autocert_tls_crypto_symbol(OSSL_PROOF_OUTPUT_free))
    {
        caps->available_apis |= NGX_AUTOCERT_TLS_MTC_PROOF;
    }
#endif

#if defined(TLSEXT_TYPE_trust_anchors)
    caps->compiled_apis |= NGX_AUTOCERT_TLS_TAI | NGX_AUTOCERT_TLS_OBS_TAI;
    if (ngx_autocert_tls_ssl_symbol(SSL_CTX_set1_requested_trust_anchors)
        && ngx_autocert_tls_ssl_symbol(SSL_set1_requested_trust_anchors))
    {
        caps->available_apis |= NGX_AUTOCERT_TLS_TAI;
    }
    if (ngx_autocert_tls_ssl_symbol(SSL_peer_matched_trust_anchor)
        && ngx_autocert_tls_ssl_symbol(SSL_get0_peer_available_trust_anchors))
    {
        caps->available_apis |= NGX_AUTOCERT_TLS_OBS_TAI;
    }
#endif
}


unsigned
ngx_autocert_tls_mtc_policy(unsigned available_apis)
{
    unsigned  mtc;

    mtc = available_apis
          & (NGX_AUTOCERT_TLS_MTC_TRUST | NGX_AUTOCERT_TLS_MTC_PROOF);

    if (mtc == (NGX_AUTOCERT_TLS_MTC_TRUST | NGX_AUTOCERT_TLS_MTC_PROOF)) {
        return NGX_AUTOCERT_TLS_MTC_VERIFY;
    }

    return mtc ? NGX_AUTOCERT_TLS_MTC_REJECT : NGX_AUTOCERT_TLS_MTC_UNVERIFIED;
}


/* Whether the EC implementation chosen by libctx and propq knows the group. */
static unsigned
ngx_autocert_tls_probe_group(OSSL_LIB_CTX *libctx, const char *propq,
    const char *group)
{
    unsigned       found;
    EVP_PKEY      *params;
    EVP_PKEY_CTX  *ctx;

    params = NULL;
    ctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", propq);
    found = ctx != NULL
            && EVP_PKEY_paramgen_init(ctx) > 0
            && EVP_PKEY_CTX_set_group_name(ctx, group) > 0
            && EVP_PKEY_paramgen(ctx, &params) > 0;

    EVP_PKEY_free(params);
    EVP_PKEY_CTX_free(ctx);

    return found;
}


void
ngx_autocert_tls_probe(OSSL_LIB_CTX *libctx, const char *propq,
    ngx_autocert_tls_caps_t *caps)
{
    static const struct {
        const char  *name;
        unsigned    bit;
    } kems[] = {
        { "ML-KEM-512", NGX_AUTOCERT_MLKEM_512 },
        { "ML-KEM-768", NGX_AUTOCERT_MLKEM_768 },
        { "ML-KEM-1024", NGX_AUTOCERT_MLKEM_1024 }
    }, sigs[] = {
        { "ML-DSA-44", NGX_AUTOCERT_MLDSA_44 },
        { "ML-DSA-65", NGX_AUTOCERT_MLDSA_65 },
        { "ML-DSA-87", NGX_AUTOCERT_MLDSA_87 }
    };
    size_t          i;
    int             marked;
    EVP_KEM        *kem;
    EVP_SIGNATURE  *sig;

    caps->mlkem = 0;
    caps->mldsa = 0;
    caps->hybrid = 0;
    caps->p384 = 0;

    marked = ERR_set_mark();

    for (i = 0; i < sizeof(kems) / sizeof(kems[0]); i++) {
        kem = EVP_KEM_fetch(libctx, kems[i].name, propq);
        if (kem != NULL) {
            caps->mlkem |= kems[i].bit;
            EVP_KEM_free(kem);
        }
    }

    for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        sig = EVP_SIGNATURE_fetch(libctx, sigs[i].name, propq);
        if (sig != NULL) {
            caps->mldsa |= sigs[i].bit;
            EVP_SIGNATURE_free(sig);
        }
    }

    kem = EVP_KEM_fetch(libctx, "X25519MLKEM768", propq);
    if (kem != NULL) {
        caps->hybrid = 1;
        EVP_KEM_free(kem);
    }

    /* A P-384 key needs both ECDSA and the curve itself. */
    sig = EVP_SIGNATURE_fetch(libctx, "ECDSA", propq);
    if (sig != NULL) {
        caps->p384 = ngx_autocert_tls_probe_group(libctx, propq, "secp384r1");
        EVP_SIGNATURE_free(sig);
    }

    ngx_autocert_tls_probe_apis(caps);

    if (marked) {
        ERR_pop_to_mark();
    } else {
        ERR_clear_error();
    }
}


static const ngx_autocert_mldsa_t  ngx_autocert_mldsa_table[] = {
    { "ML-DSA-44", NGX_AUTOCERT_MLDSA_44, 0x0904 },
    { "ML-DSA-65", NGX_AUTOCERT_MLDSA_65, 0x0905 }
};

#define NGX_AUTOCERT_MLDSA_ROWS                                               \
    (sizeof(ngx_autocert_mldsa_table) / sizeof(ngx_autocert_mldsa_table[0]))


const ngx_autocert_mldsa_t *
ngx_autocert_mldsa_by_name(const unsigned char *name, size_t len)
{
    size_t                       i;
    const ngx_autocert_mldsa_t  *row;

    for (i = 0; i < NGX_AUTOCERT_MLDSA_ROWS; i++) {
        row = &ngx_autocert_mldsa_table[i];
        if (strlen(row->name) == len && memcmp(row->name, name, len) == 0) {
            return row;
        }
    }

    return NULL;
}


const ngx_autocert_mldsa_t *
ngx_autocert_mldsa_by_key(const EVP_PKEY *key)
{
    size_t  i;

    if (key == NULL) {
        return NULL;
    }

    for (i = 0; i < NGX_AUTOCERT_MLDSA_ROWS; i++) {
        if (EVP_PKEY_is_a(key, ngx_autocert_mldsa_table[i].name)) {
            return &ngx_autocert_mldsa_table[i];
        }
    }

    return NULL;
}
