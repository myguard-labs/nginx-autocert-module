/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _NGX_AUTOCERT_TLS_CAPS_H_INCLUDED_
#define _NGX_AUTOCERT_TLS_CAPS_H_INCLUDED_

#include <openssl/types.h>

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

/* Separate the hybrid into its own TLS 1.3 preference tuple. A single
 * colon-separated list may prefer a classical key share sent by the peer. */
#define NGX_AUTOCERT_HYBRID_GROUPS        "X25519MLKEM768/DEFAULT"

typedef struct {
    unsigned  mlkem;          /* Fetchable EVP_KEM variants */
    unsigned  mldsa;          /* Fetchable EVP_SIGNATURE variants */
    unsigned  compiled_apis;  /* Public header surface */
    unsigned  available_apis; /* Compiled APIs the live backend provides */
} ngx_autocert_tls_caps_t;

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

/* Test the actual HTTP server context's backend, without modifying it. */
int ngx_autocert_tls_has_hybrid_groups(SSL_CTX *ctx);

#endif /* _NGX_AUTOCERT_TLS_CAPS_H_INCLUDED_ */
