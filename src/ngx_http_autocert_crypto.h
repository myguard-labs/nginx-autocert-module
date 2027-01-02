/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_http_autocert_crypto — JOSE/ACME crypto primitives (M3).
 *
 * Self-contained on top of OpenSSL: ECDSA account-key generation (P-256 /
 * P-384), PEM (de)serialisation, base64url, the public JWK and its RFC 7638
 * thumbprint, and ES256/ES384 JWS flattened-JSON signing. The JWK, thumbprint
 * and JWS primitives also accept an ML-DSA-65 key (RFC 9964). No nginx HTTP
 * dependency — only <ngx_core.h> for the pool/str/log types — so it can be
 * unit-tested against known vectors outside a running server.
 *
 * All output buffers are allocated from the ngx_pool_t passed in; callers do
 * not free individually. EVP_PKEY handles are reference-counted OpenSSL
 * objects and MUST be released with ngx_http_autocert_key_free().
 */

#ifndef _NGX_HTTP_AUTOCERT_CRYPTO_H_INCLUDED_
#define _NGX_HTTP_AUTOCERT_CRYPTO_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "ngx_autocert_tls_caps.h"


/* Curve selector — values match ngx_http_autocert_key_type_e in the module. */
typedef enum {
    NGX_HTTP_AUTOCERT_CRYPTO_P256 = 0,
    NGX_HTTP_AUTOCERT_CRYPTO_P384,
    NGX_HTTP_AUTOCERT_CRYPTO_RSA2048,
    NGX_HTTP_AUTOCERT_CRYPTO_RSA3072,
    NGX_HTTP_AUTOCERT_CRYPTO_RSA4096
} ngx_http_autocert_crypto_curve_e;


/*
 * Generate a fresh ECDSA key on the given curve. Returns an EVP_PKEY* on
 * success (free with ngx_http_autocert_key_free), NULL on failure.
 */
EVP_PKEY *ngx_http_autocert_key_generate(ngx_uint_t curve);

void ngx_http_autocert_key_free(EVP_PKEY *pkey);


/*
 * PEM passphrase callback for unattended PEM key and certificate reads (a
 * certificate block can carry an encryption header too). A NULL callback makes
 * OpenSSL fall back to its default console prompt; on an nginx worker with no
 * controlling tty that blocks forever on a read that will never be answered.
 * This callback always returns 0 (no passphrase available), so an encrypted
 * block fails to load cleanly instead of hanging the worker.
 */
int ngx_http_autocert_no_passphrase_cb(char *buf, int size, int rwflag,
    void *u);


/*
 * PEM round-trip for persisting the account key. _to_pem writes an unencrypted
 * PKCS#8 private key into *out (pool-allocated). _from_pem parses one back.
 * Both return NGX_OK / NGX_ERROR; _from_pem stores the key in *out (caller
 * frees with ngx_http_autocert_key_free).
 */
/*
 * PEM-encode an X509 certificate into *out (pool-allocated). Used to persist a
 * locally built self-signed cert (e.g. the tls-alpn-01 challenge cert, M10b)
 * into the shared store. Returns NGX_OK / NGX_ERROR.
 */
ngx_int_t ngx_http_autocert_cert_to_pem(ngx_pool_t *pool, X509 *cert,
    ngx_str_t *out);

ngx_int_t ngx_http_autocert_key_to_pem(ngx_pool_t *pool, EVP_PKEY *pkey,
    ngx_str_t *out);

/*
 * Parse an unencrypted PEM private key. Only P-256, P-384 and ML-DSA-65 keys
 * are accepted; every other type, curve or ML-DSA parameter set fails with
 * NGX_ERROR and *out unchanged.
 */
ngx_int_t ngx_http_autocert_key_from_pem(ngx_str_t *pem, EVP_PKEY **out);


/*
 * Wipe a buffer that held private key material (a key PEM, a decoded HMAC
 * secret) at its last use, before the owning pool/slab is released. This is
 * NOT a free: nginx pool and slab memory is reclaimed by its arena, so the
 * bytes would otherwise stay readable in reused allocations and in a core
 * dump. OPENSSL_cleanse is used rather than ngx_memzero because it is not
 * elided as a dead store.
 *
 * Tolerates a NULL/zero-length ngx_str_t so it can be called unconditionally
 * on error paths where the buffer was never allocated. The ngx_str_t's len is
 * cleared afterwards, so a second call is a no-op and a stale read is empty.
 */
void ngx_http_autocert_cleanse(ngx_str_t *s);


/*
 * base64url (RFC 4648 §5, no padding). _encode never fails for a valid input;
 * _decode returns NGX_ERROR on a malformed alphabet/length. Both allocate
 * *out from the pool.
 */
ngx_int_t ngx_http_autocert_base64url_encode(ngx_pool_t *pool, ngx_str_t *in,
    ngx_str_t *out);
ngx_int_t ngx_http_autocert_base64url_decode(ngx_pool_t *pool, ngx_str_t *in,
    ngx_str_t *out);


/*
 * Build the public JWK JSON for an EC or ML-DSA-65 key:
 *   {"crv":"P-256","kty":"EC","x":"…","y":"…"}
 *   {"alg":"ML-DSA-65","kty":"AKP","pub":"…"}      (RFC 9964, no "priv")
 * The member order is the RFC 7638 canonical order (lexicographic keys), so
 * this same string is what the thumbprint hashes — see below. *out is
 * pool-allocated.
 */
ngx_int_t ngx_http_autocert_jwk_public(ngx_pool_t *pool, EVP_PKEY *pkey,
    ngx_str_t *out);


/*
 * RFC 7638 JWK thumbprint: SHA-256 over the canonical JWK, base64url-encoded.
 * This is the value used to form the key authorization in HTTP-01 challenges.
 */
ngx_int_t ngx_http_autocert_jwk_thumbprint(ngx_pool_t *pool, EVP_PKEY *pkey,
    ngx_str_t *out);


/*
 * DNS-01 TXT record value (RFC 8555 §8.4): base64url(SHA-256(keyauth)), where
 * keyauth is the ACME key authorization (token "." base64url(JWK thumbprint)).
 * This is the string published as the _acme-challenge.<domain> TXT record.
 * *out is pool-allocated. Returns NGX_OK / NGX_ERROR.
 */
ngx_int_t ngx_http_autocert_dns01_txt(ngx_pool_t *pool, ngx_str_t *keyauth,
    ngx_str_t *out);


/*
 * HMAC-SHA256 over `msg` with raw key `key`, emitting the 32-byte MAC into
 * *out (pool-allocated). Used to build the EAB (External Account Binding) outer
 * JWS signature (RFC 8555 §7.3.4 / RFC 7515 §3.5, "HS256"). Returns NGX_OK /
 * NGX_ERROR. No nginx HTTP dependency — unit-testable against RFC 4231 vectors.
 */
ngx_int_t ngx_http_autocert_hmac_sha256(ngx_pool_t *pool, ngx_str_t *key,
    ngx_str_t *msg, ngx_str_t *out);


/*
 * Produce a flattened-JSON JWS (RFC 7515 §7.2.2) over the given payload,
 * signed with the account key:
 *   {"protected":"…","payload":"…","signature":"…"}
 *
 * `protected_json` is the raw protected-header JSON (caller builds it with the
 * right "alg"/"nonce"/"url"/"jwk"|"kid"); this function base64url-encodes it.
 * `payload` is the raw request body (already JSON, or empty for POST-as-GET).
 * The ECDSA signature is emitted as the fixed-width R||S concatenation that
 * JOSE requires (RFC 7518 §3.4), NOT the DER form OpenSSL signs natively.
 * An ML-DSA-65 key signs pure ML-DSA (no pre-hash, empty context) and emits
 * the raw 3309-byte signature (RFC 9964 §5).
 * The JWS "alg" must match the key (ES256↔P-256, ES384↔P-384,
 * ML-DSA-65↔ML-DSA-65); the caller is responsible for putting the matching
 * alg in protected_json.
 *
 * *out is the pool-allocated flattened-JSON string.
 */
ngx_int_t ngx_http_autocert_jws_sign(ngx_pool_t *pool, EVP_PKEY *pkey,
    ngx_str_t *protected_json, ngx_str_t *payload, ngx_str_t *out);


/*
 * Helper exposed for the JWS caller and tests: the JOSE "alg" string
 * ("ES256"/"ES384"/"ML-DSA-65") for a key, or NULL if unsupported.
 */
const char *ngx_http_autocert_jws_alg(EVP_PKEY *pkey);


/*
 * Build a PKCS#10 certificate-signing request for `domain`, signed with the
 * certificate key `pkey`, and emit its DER bytes into *out (pool-allocated).
 * The subject is empty; the name lives in a critical subjectAltName (RFC 8555
 * §7.4 / RFC 5280 §4.2.1.6). Caller base64url-encodes *out for the ACME
 * finalize request. Returns NGX_OK / NGX_ERROR.
 */
ngx_int_t ngx_http_autocert_csr_der(ngx_pool_t *pool, EVP_PKEY *pkey,
    ngx_str_t *domain, ngx_str_t *out);

/*
 * ML-DSA leaf operations for the parameter sets of ngx_autocert_mldsa_t. The
 * CSR call does not make account keys; the JWK and JWS primitives above only
 * sign with an ML-DSA-65 key the caller already holds, and account rollover
 * generates that key with the ML-DSA-65 row. Run off the event loop. Key
 * generation requires the signature capability of the row from
 * ngx_autocert_tls_probe() for this libctx/propq. Both
 * operations can still fail if the backend cannot perform the operation.
 * The caller keeps libctx alive until it frees the returned key with
 * ngx_http_autocert_key_free(). NULL libctx/propq select OpenSSL's defaults.
 *
 * The CSR uses the same key for the public key and signature. It accepts a
 * normalized DNS (optionally wildcard) or IP identifier and rejects other
 * key types. On NGX_OK, out holds pool-owned DER. On NGX_ERROR, out is
 * unchanged. No private-key serialization occurs in either operation.
 */
EVP_PKEY *ngx_http_autocert_mldsa_key_generate(OSSL_LIB_CTX *libctx,
    const char *propq, const ngx_autocert_tls_caps_t *caps,
    const ngx_autocert_mldsa_t *alg);

ngx_int_t ngx_http_autocert_mldsa_csr_der(ngx_pool_t *pool,
    OSSL_LIB_CTX *libctx, const char *propq, EVP_PKEY *pkey, ngx_str_t *domain,
    ngx_str_t *out);


/*
 * Generate a throwaway self-signed certificate for `pkey` (M7 bootstrap): the
 * SSL_CTX of an `autocert on;` server needs *a* valid cert/key pair so the
 * listener comes up before the real cert is issued; cert_cb swaps the real
 * per-SNI cert in at handshake. Subject/issuer CN = "localhost", serial 1,
 * notBefore now, notAfter +1 day (long enough for the bootstrap window; the
 * dummy never reaches a client — cert_cb replaces it). Returns an X509* (caller
 * frees with X509_free) or NULL. No nginx/pool dependency.
 */
X509 *ngx_http_autocert_dummy_cert(EVP_PKEY *pkey);


/*
 * Build the RFC 8737 tls-alpn-01 challenge certificate (M10): a self-signed
 * cert for `domain` carrying
 *   - a subjectAltName dNSName == domain, and
 *   - a CRITICAL id-pe-acmeIdentifier extension (OID 1.3.6.1.5.5.7.1.31) whose
 *     value is the DER encoding of an OCTET STRING containing SHA-256(keyauth).
 * `pkey` is the (throwaway) cert key. `keyauth` is the ACME key authorization
 * (token "." base64url(JWK thumbprint)). The CA validates domain control by
 * connecting with ALPN "acme-tls/1" + SNI=domain and checking this extension —
 * no port 80 needed. Returns a new X509* (free with X509_free) or NULL. No
 * nginx/pool dependency.
 */
X509 *ngx_http_autocert_acme_tls_cert(EVP_PKEY *pkey, ngx_str_t *domain,
    ngx_str_t *keyauth);


typedef struct {
    int         key_id;
    ngx_uint_t  started;
    time_t      not_before;   /* 0: unreadable */
    time_t      not_after;
} ngx_http_autocert_leaf_info_t;


/*
 * The time in which every certificate on the path of the leaf is valid: the
 * leaf, its issuer in `chain` (nullable), the issuer of that one, and so on. Of
 * several paths, one that is valid now, and among those or with none the one
 * that lasts longest. A self-signed certificate that signed the preceding
 * certificate ends the path below it. Issuers are matched as OpenSSL does
 * when it builds a chain. The signature is checked for
 * a self-signed issuer, and to rank several issuers of one certificate: one
 * that signed it goes first. A lone issuer is taken without that check. When
 * the path cannot be told, because the walk reaches a limit or a circle or a
 * signature cannot be checked, it is the time in which every certificate that
 * could be in the path is valid. If every checked issuer failed to sign, their
 * dates still bound the broken path. The times belong to the certificates.
 * NGX_ABORT: a malformed time; NGX_ERROR: out of memory.
 */
ngx_int_t ngx_http_autocert_path_validity(X509 *leaf, STACK_OF(X509) *chain,
    const ASN1_TIME **before, const ASN1_TIME **after);

/* NGX_ABORT for a time that is malformed or does not fit. */
ngx_int_t ngx_http_autocert_asn1_time(const ASN1_TIME *in, time_t *out);

/* As cert_not_after(), of a PEM chain in memory, and only its dates and key
 * family: neither the name nor the private key is compared. */
ngx_int_t ngx_http_autocert_chain_not_after(const ngx_str_t *pem, time_t *out,
    ngx_http_autocert_leaf_info_t *info);


/*
 * Read the time at which the first certificate on the leaf's path ends (see
 * path_validity) from a PEM fullchain file at `path` (NUL-terminated C string)
 * and convert it to a Unix `time_t` in *out. The leaf is the FIRST certificate
 * in the file (per the store layout), and its own notAfter is in *info. Returns
 * NGX_OK on success; NGX_DECLINED if the file is absent (ENOENT/ENOTDIR);
 * NGX_ABORT if the stored chain is persistently invalid (including malformed
 * PEM, malformed notAfter, or an entry that is a symlink, not a regular file,
 * or not readable to us in a directory that is); NGX_ERROR on a transient open,
 * BIO/system read, or allocation failure. Used by the renewal scheduler (M8) to
 * decide whether a stored cert is inside its renew window.
 *
 * info (nullable): on success, returns the leaf public key's EVP_PKEY family
 * (EVP_PKEY_NONE if unreadable), its validity period and whether that has
 * started.
 *
 * verify_name (nullable): when non-NULL and non-empty, the stored leaf must
 * cover this host (X509_check_host) or the call returns NGX_ABORT — used by the
 * scheduler to treat a wrong-domain stored cert as due (M2). Pass a wildcard
 * name as "*.rest": the leaf must then carry that wildcard SAN.
 *
 * key_path (nullable): when non-NULL, the private key stored at this path must
 * pair with the leaf (X509_check_private_key) or the call returns NGX_ABORT.
 * The store writes the key and the chain as two separate files, so a crash
 * mid-commit or a partially restored backup can leave a new key beside an old
 * but otherwise perfectly valid chain; without this the chain reads as fresh
 * forever while the serve path refuses the mismatched pair on every handshake.
 * A missing, unparsable or mismatched key all report NGX_ABORT (=> reissue),
 * and so does a key serving refuses: not readable (EACCES/EPERM), not a regular
 * file, accessible by group/other, not owned by our euid, or over 1 MiB. The
 * whole chain is always held to serving's rules too: at most 1 MiB, and every
 * certificate after the leaf must parse. Transient open, BIO/system read, or
 * allocation errors report NGX_ERROR, as for the chain. The scheduler backs off
 * rather than letting the chain's age force an ACME reissue. `log` is used to
 * report that failure; pass the caller's cycle/request log.
 */
ngx_int_t ngx_http_autocert_cert_not_after(const char *path, time_t *out,
    ngx_http_autocert_leaf_info_t *info, const ngx_str_t *verify_name,
    const char *key_path, ngx_log_t *log);

/* Extract the CertID into a caller buffer (len is capacity on entry).
 * On failure, returns NGX_DECLINED/NGX_ERROR and sets len to zero. */
ngx_int_t ngx_http_autocert_leaf_certid(X509 *leaf, ngx_str_t *out);

/* As cert_not_after, with an optional CertID from the same parsed leaf.
 * CertID extraction failure leaves len zero and preserves the local verdict. */
ngx_int_t ngx_http_autocert_cert_renewal_info(const char *path, time_t *out,
    ngx_http_autocert_leaf_info_t *info, const ngx_str_t *verify_name,
    const char *key_path, ngx_str_t *certid, ngx_log_t *log);

/* As above, but also check the full PEM chain, the PEM size limits, and the
 * optional issuance anchor used when this CA originally accepted the order.
 * A chain that is not readable reports NGX_ERROR here.
 * The caller owns the scratch pool. Only for releasing retained certs. */
ngx_int_t ngx_http_autocert_reuse_cert_not_after(ngx_pool_t *pool,
    const char *path, time_t *out, ngx_http_autocert_leaf_info_t *info,
    const ngx_str_t *verify_name, const char *key_path,
    const ngx_str_t *anchor, ngx_log_t *log);

/* Bounded PEM reads for serving and reuse. The caller owns the chain fd
 * and must cleanse a successfully read private key buffer. */
ngx_int_t ngx_http_autocert_read_pem(ngx_pool_t *pool, int fd, off_t fsize,
    ngx_str_t *out);
ngx_int_t ngx_http_autocert_read_key(ngx_pool_t *pool, const char *path,
    ngx_str_t *out, ngx_log_t *log);
/* As above, with the level of the refusal lines; *said: one was written. */
ngx_int_t ngx_http_autocert_read_key_at(ngx_pool_t *pool, const char *path,
    ngx_str_t *out, ngx_log_t *log, ngx_uint_t level, ngx_uint_t *said);

/* Check the PEM after the leaf; optionally retain intermediates in chain.
 * The caller owns the BIO and any certificates added to the stack. */
ngx_int_t ngx_http_autocert_read_intermediates(BIO *bio,
    STACK_OF(X509) *chain);

/* Verify a certificate signature with the supplied issuer's key.
 * NGX_OK: verified; NGX_ABORT: refuted; NGX_DECLINED: cannot be checked;
 * NGX_ERROR: transient SSL failure. */
ngx_int_t ngx_http_autocert_cert_signed_by(X509 *cert, X509 *issuer);

/* Consume the OpenSSL error queue: 1 when it (or a nonzero read_errno) shows
 * a system, BIO or allocation failure a retry may cure, 0 for format-only
 * errors on persistently invalid bytes. */
ngx_int_t ngx_http_autocert_openssl_error_transient(ngx_err_t read_errno);


/*
 * EC curve display name of a key ("P-256" / "P-384"), or NULL for a non-EC or
 * unsupported-curve key. The account loader uses it to enforce the P-384
 * account-key invariant (a legacy P-256 key is grandfathered with a warning).
 */
const char *ngx_http_autocert_key_curve_name(EVP_PKEY *pkey);


#endif /* _NGX_HTTP_AUTOCERT_CRYPTO_H_INCLUDED_ */
