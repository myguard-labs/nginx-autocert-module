/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _NGX_AUTOCERT_TLS_CAPS_H_INCLUDED_
#define _NGX_AUTOCERT_TLS_CAPS_H_INCLUDED_

#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/types.h>
#include <openssl/x509_vfy.h>

/*
 * The experimental MTC backend verifies proofs through
 * <openssl/proof.h>; the same branch adds the MTC proof verify errors. A
 * backend that names the MTC NID without them cannot verify proofs, so it
 * takes the unverified (fail-open) path.
 */
#if defined(NID_mtcProof_draft_experimental)                                   \
    && defined(X509_V_ERR_MTC_BAD_PROOF)
#define NGX_AUTOCERT_TLS_HAVE_PROOF       1
#endif

#if defined(sk_SSL_CREDENTIAL_new_null) && defined(TLSEXT_TYPE_trust_anchors) \
    && defined(NID_mtcProof_draft_experimental) \
    && !NGX_AUTOCERT_STATIC_OPENSSL
#define NGX_AUTOCERT_TLS_HAVE_CONN_CREDENTIALS  1

typedef struct {
    int   (*add)(SSL *ssl, const SSL_CREDENTIAL *cred);
    int   (*parse)(BIO *in, STACK_OF(EVP_PKEY) *keys,
                   STACK_OF(SSL_CREDENTIAL) *out);
    void  (*release)(SSL_CREDENTIAL *cred);
} ngx_autocert_tls_credential_api_t;

/* Bind to the shared libssl already in use, or leave the API empty. */
void ngx_autocert_tls_credential_api(ngx_autocert_tls_credential_api_t *api);
#endif

#define NGX_AUTOCERT_MLKEM_512            0x01u
#define NGX_AUTOCERT_MLKEM_768            0x02u
#define NGX_AUTOCERT_MLKEM_1024           0x04u
#define NGX_AUTOCERT_MLDSA_44             0x01u
#define NGX_AUTOCERT_MLDSA_65             0x02u
#define NGX_AUTOCERT_MLDSA_87             0x04u

#define NGX_AUTOCERT_TLS_MTC_CREDENTIALS  0x001u
#define NGX_AUTOCERT_TLS_MTC_TRUST        0x002u
#define NGX_AUTOCERT_TLS_MTC_LANDMARKS    0x004u
#define NGX_AUTOCERT_TLS_TAI              0x008u
#define NGX_AUTOCERT_TLS_OBS_GROUP        0x010u
#define NGX_AUTOCERT_TLS_OBS_SIGNATURE    0x020u
#define NGX_AUTOCERT_TLS_OBS_CHAIN        0x040u
#define NGX_AUTOCERT_TLS_OBS_TAI          0x080u
/* OSSL_PROOF_verify and its trust/output helpers. */
#define NGX_AUTOCERT_TLS_MTC_PROOF        0x100u

typedef struct {
    unsigned  mlkem;          /* Fetchable EVP_KEM variants */
    unsigned  mldsa;          /* Fetchable EVP_SIGNATURE variants */
    unsigned  hybrid;         /* X25519MLKEM768 is fetchable */
    unsigned  p384;           /* ECDSA and the group secp384r1 */
    unsigned  compiled_apis;  /* Public header surface */
    unsigned  available_apis; /* Compiled APIs the live backend provides */
} ngx_autocert_tls_caps_t;

/* An ML-DSA parameter set that a leaf certificate may use. */
typedef struct {
    const char  *name;        /* OpenSSL name, configuration and snapshot */
    unsigned     bit;         /* in ngx_autocert_tls_caps_t.mldsa */
    unsigned     scheme;      /* TLS SignatureScheme, draft-ietf-tls-mldsa */
} ngx_autocert_mldsa_t;

/*
 * The one list of leaf parameter sets: ML-DSA-44 and ML-DSA-65. The lookups
 * return a row with static lifetime, or NULL for ML-DSA-87 and all others.
 * Names are compared byte for byte. Both are safe on a thread-pool thread.
 */
const ngx_autocert_mldsa_t *ngx_autocert_mldsa_by_name(
    const unsigned char *name, size_t len);
const ngx_autocert_mldsa_t *ngx_autocert_mldsa_by_key(const EVP_PKEY *key);

/*
 * Use the caller's library context and property query (NULL means OpenSSL's
 * defaults). Recompute on demand using the existing provider configuration.
 * Probe during initialization with a clear OpenSSL thread error queue.
 * Failed fetches can evict prior entries from a full queue despite mark/pop.
 * The caller supplies caps. Algorithm discovery and API availability convey
 * no handshake, certificate, trust anchor or wire-draft qualification.
 */
void ngx_autocert_tls_probe(OSSL_LIB_CTX *libctx, const char *propq,
    ngx_autocert_tls_caps_t *caps);

/*
 * How a PQ order treats a Merkle Tree Certificate leaf, given a backend's
 * available APIs: verify its proof (both the MTC CA trust and the proof APIs),
 * reject it (an MTC-aware backend that lacks one of them fails closed), or
 * accept it unverified with a warning (a backend without either).
 */
#define NGX_AUTOCERT_TLS_MTC_UNVERIFIED   0u
#define NGX_AUTOCERT_TLS_MTC_VERIFY       1u
#define NGX_AUTOCERT_TLS_MTC_REJECT       2u

unsigned ngx_autocert_tls_mtc_policy(unsigned available_apis);

#endif /* _NGX_AUTOCERT_TLS_CAPS_H_INCLUDED_ */
