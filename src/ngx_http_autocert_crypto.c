/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_http_autocert_crypto — JOSE/ACME crypto primitives (M3).
 * See ngx_http_autocert_crypto.h for the contract.
 */

#include <ngx_config.h>

#include "ngx_autocert_ari.h"
#include "ngx_autocert_ident.h" /* ngx_autocert_str_is_ip, _cert_covers */
#include "ngx_autocert_shared.h"
#include "ngx_http_autocert_crypto.h"

#include <limits.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <stdint.h>

#if !(NGX_WIN32)
#include <unistd.h>
#endif

#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/ecdsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

#if (OPENSSL_VERSION_NUMBER < 0x30000000L)
// cppcheck-suppress preprocessorErrorDirective -- intentional OpenSSL 3.0 floor
// guard
#error "nginx-autocert-module requires OpenSSL 3.0.0 or newer"
#endif

#if (NGX_AUTOCERT_TEST_FAULTS)
ngx_uint_t  ngx_http_autocert_test_fail_pnalloc;
ngx_uint_t  ngx_http_autocert_test_fail_md_ctx_new;
ngx_uint_t  ngx_http_autocert_test_short_mldsa_pub;
#endif

#define NGX_HTTP_AUTOCERT_MLDSA65_NAME  "ML-DSA-65"
/* FIPS 204 Table 2 / RFC 9964 s5: ML-DSA-65 public key and signature sizes. */
#define NGX_HTTP_AUTOCERT_MLDSA65_PUB_LEN  1952
#define NGX_HTTP_AUTOCERT_MLDSA65_SIG_LEN  3309


/* Per-curve facts: OpenSSL group NID, coordinate width, JOSE crv/alg names. */
typedef struct {
    int          nid;
    size_t       coord_len; /* ceil(field_bits/8): 32 for P-256, 48 for P-384 */
    const char  *jwk_crv;     /* "P-256" / "P-384" */
    const char  *jws_alg;     /* "ES256" / "ES384" */
    const EVP_MD *(*md)(void);
} ngx_http_autocert_curve_t;


static const ngx_http_autocert_curve_t *
ngx_http_autocert_curve_by_id(ngx_uint_t curve)
{
    static const ngx_http_autocert_curve_t  p256 = {
        NID_X9_62_prime256v1, 32, "P-256", "ES256", EVP_sha256
    };
    static const ngx_http_autocert_curve_t  p384 = {
        NID_secp384r1, 48, "P-384", "ES384", EVP_sha384
    };

    switch (curve) {
    case NGX_HTTP_AUTOCERT_CRYPTO_P256:
        return &p256;
    case NGX_HTTP_AUTOCERT_CRYPTO_P384:
        return &p384;
    default:
        return NULL;
    }
}


/* Map a live EVP_PKEY back to its curve table by group NID. */
static const ngx_http_autocert_curve_t *
ngx_http_autocert_curve_of(EVP_PKEY *pkey)
{
    int  nid = NID_undef;

    if (pkey == NULL || EVP_PKEY_base_id(pkey) != EVP_PKEY_EC) {
        return NULL;
    }

    {
        char    gname[64];
        size_t  glen = 0;

        if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                           gname, sizeof(gname), &glen) == 1)
        {
            nid = OBJ_sn2nid(gname);
            if (nid == NID_undef) {
                nid = OBJ_ln2nid(gname);
            }
        }
    }

    if (nid == NID_X9_62_prime256v1) {
        return ngx_http_autocert_curve_by_id(NGX_HTTP_AUTOCERT_CRYPTO_P256);
    }
    if (nid == NID_secp384r1) {
        return ngx_http_autocert_curve_by_id(NGX_HTTP_AUTOCERT_CRYPTO_P384);
    }

    return NULL;
}


/* Public: EC curve display name of a key ("P-256"/"P-384"), or NULL for a
 * non-EC / unsupported-curve key. Used by the account loader to enforce the
 * "account key stays P-384" invariant (L1). */
const char *
ngx_http_autocert_key_curve_name(EVP_PKEY *pkey)
{
    const ngx_http_autocert_curve_t  *c;

    c = ngx_http_autocert_curve_of(pkey);
    return (c != NULL) ? c->jwk_crv : NULL;
}


/* ML-DSA-65 is the only ML-DSA parameter set the JOSE primitives accept. */
static ngx_uint_t
ngx_http_autocert_is_mldsa65(EVP_PKEY *pkey)
{
    return pkey != NULL && EVP_PKEY_is_a(pkey, NGX_HTTP_AUTOCERT_MLDSA65_NAME);
}


/*
 * Copy the raw ML-DSA-65 public key into pub, which holds exactly
 * NGX_HTTP_AUTOCERT_MLDSA65_PUB_LEN bytes. A longer key does not fit and
 * fails in OpenSSL; a shorter one is rejected here.
 */
static ngx_int_t
ngx_http_autocert_mldsa65_pub(EVP_PKEY *pkey, u_char *pub)
{
    size_t  len = 0;

    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pub,
                                        NGX_HTTP_AUTOCERT_MLDSA65_PUB_LEN,
                                        &len) != 1)
    {
        return NGX_ERROR;
    }

#if (NGX_AUTOCERT_TEST_FAULTS)
    if (ngx_http_autocert_test_short_mldsa_pub && len > 0) {
        len--;
    }
#endif

    return (len == NGX_HTTP_AUTOCERT_MLDSA65_PUB_LEN) ? NGX_OK : NGX_ERROR;
}


/*
 * Signing digest for a key. EC keys use the curve table (P-256 -> SHA-256,
 * P-384 -> SHA-384). RSA keys fall through to the bits heuristic: RSA key
 * sizes are always > 256 bits so they pick SHA-384, which is acceptable.
 * The bits fallback also covers any non-EC / unknown-curve key.
 */
static const EVP_MD *
ngx_http_autocert_sign_md(EVP_PKEY *pkey)
{
    const ngx_http_autocert_curve_t  *c;

    c = ngx_http_autocert_curve_of(pkey);
    if (c != NULL) {
        return c->md();
    }

    return (EVP_PKEY_bits(pkey) > 256) ? EVP_sha384() : EVP_sha256();
}


EVP_PKEY *
ngx_http_autocert_mldsa_key_generate(OSSL_LIB_CTX *libctx, const char *propq,
    const ngx_autocert_tls_caps_t *caps, const ngx_autocert_mldsa_t *alg)
{
    EVP_PKEY      *pkey = NULL;
    EVP_PKEY_CTX  *ctx;

    if (caps == NULL || alg == NULL || !(caps->mldsa & alg->bit)) {
        return NULL;
    }

    ctx = EVP_PKEY_CTX_new_from_name(libctx, alg->name, propq);
    if (ctx == NULL) {
        return NULL;
    }

    if (EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &pkey) != 1) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }

    EVP_PKEY_CTX_free(ctx);
    return pkey;
}


EVP_PKEY *
ngx_http_autocert_key_generate(ngx_uint_t curve)
{
    const ngx_http_autocert_curve_t  *c;
    EVP_PKEY                         *pkey = NULL;
    EVP_PKEY_CTX                     *ctx;

    if (curve == NGX_HTTP_AUTOCERT_CRYPTO_RSA2048
        || curve == NGX_HTTP_AUTOCERT_CRYPTO_RSA3072
        || curve == NGX_HTTP_AUTOCERT_CRYPTO_RSA4096)
    {
        int  bits = (curve == NGX_HTTP_AUTOCERT_CRYPTO_RSA2048) ? 2048
                  : (curve == NGX_HTTP_AUTOCERT_CRYPTO_RSA4096) ? 4096
                  : 3072;

        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
        if (ctx == NULL) {
            return NULL;
        }

        if (EVP_PKEY_keygen_init(ctx) != 1
            || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) != 1
            || EVP_PKEY_keygen(ctx, &pkey) != 1)
        {
            EVP_PKEY_free(pkey);
            EVP_PKEY_CTX_free(ctx);
            return NULL;
        }

        EVP_PKEY_CTX_free(ctx);
        return pkey;
    }

    c = ngx_http_autocert_curve_by_id(curve);
    if (c == NULL) {
        return NULL;
    }

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (ctx == NULL) {
        return NULL;
    }

    if (EVP_PKEY_keygen_init(ctx) != 1
        || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, c->nid) != 1
        || EVP_PKEY_keygen(ctx, &pkey) != 1)
    {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }

    EVP_PKEY_CTX_free(ctx);
    return pkey;
}


void
ngx_http_autocert_key_free(EVP_PKEY *pkey)
{
    EVP_PKEY_free(pkey);
}


void
ngx_http_autocert_cleanse(ngx_str_t *s)
{
    if (s == NULL || s->data == NULL || s->len == 0) {
        return;
    }

    OPENSSL_cleanse(s->data, s->len);
    s->len = 0;
}


ngx_int_t
ngx_http_autocert_key_to_pem(ngx_pool_t *pool, EVP_PKEY *pkey, ngx_str_t *out)
{
    BIO       *bio;
    char      *data;
    long       len;
    u_char    *buf;
    ngx_int_t  rc;

    data = NULL;
    len = 0;
    rc = NGX_ERROR;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return NGX_ERROR;
    }

    if (PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL)
        != 1)
    {
        /* A failed write can still have emitted a partial key; fall through to
         * the cleanse rather than freeing the BIO with plaintext in it. */
        len = BIO_get_mem_data(bio, &data);
        goto done;
    }

    len = BIO_get_mem_data(bio, &data);
    if (len <= 0) {
        goto done;
    }

    buf = ngx_pnalloc(pool, len);
    if (buf == NULL) {
        /* Pool OOM: the BIO provably holds a COMPLETE key PEM here, so this is
         * the exit that most needs the wipe below. */
        goto done;
    }

    ngx_memcpy(buf, data, len);
    out->data = buf;
    out->len = len;
    rc = NGX_OK;

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, pool->log, 0,
                   "autocert: key PEM encoded, %O bytes", (off_t) len);

done:

    /* The memory BIO holds a second plaintext copy of the PKCS#8 key. BIO_free
     * releases it to the malloc arena without wiping, so cleanse it on EVERY
     * exit — the caller's copy in `out` is wiped by the caller at ITS last
     * use. */
    if (data != NULL && len > 0) {
        OPENSSL_cleanse(data, (size_t) len);
    }

    BIO_free(bio);
    return rc;
}


ngx_int_t
ngx_http_autocert_cert_to_pem(ngx_pool_t *pool, X509 *cert, ngx_str_t *out)
{
    BIO      *bio;
    char     *data;
    long      len;
    u_char   *buf;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return NGX_ERROR;
    }

    if (PEM_write_bio_X509(bio, cert) != 1) {
        BIO_free(bio);
        return NGX_ERROR;
    }

    len = BIO_get_mem_data(bio, &data);
    if (len <= 0) {
        BIO_free(bio);
        return NGX_ERROR;
    }

    buf = ngx_pnalloc(pool, len);
    if (buf == NULL) {
        BIO_free(bio);
        return NGX_ERROR;
    }

    ngx_memcpy(buf, data, len);
    out->data = buf;
    out->len = len;

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, pool->log, 0,
                   "autocert: cert PEM encoded, %O bytes", (off_t) len);

    BIO_free(bio);
    return NGX_OK;
}


/*
 * PEM passphrase callback shared by every unattended PEM key and certificate
 * read. See the declaration in ngx_http_autocert_crypto.h: a NULL
 * callback would otherwise make OpenSSL block on a console prompt an nginx
 * worker can never answer, so this always fails the passphrase request.
 */
int
ngx_http_autocert_no_passphrase_cb(char *buf, int size, int rwflag, void *u)
{
    (void) buf;
    (void) size;
    (void) rwflag;
    (void) u;

    return 0;
}


ngx_int_t
ngx_http_autocert_key_from_pem(ngx_str_t *pem, EVP_PKEY **out)
{
    BIO       *bio;
    EVP_PKEY  *pkey;

    /* BIO_new_mem_buf takes an int length; reject anything that would wrap. */
    if (pem->len > INT_MAX) {
        return NGX_ERROR;
    }

    bio = BIO_new_mem_buf(pem->data, (int) pem->len);
    if (bio == NULL) {
        return NGX_ERROR;
    }

    pkey = PEM_read_bio_PrivateKey(bio, NULL,
                                    ngx_http_autocert_no_passphrase_cb, NULL);
    BIO_free(bio);

    if (pkey == NULL) {
        ERR_clear_error();
        return NGX_ERROR;
    }

    if (ngx_http_autocert_is_mldsa65(pkey)) {
        u_char  pub[NGX_HTTP_AUTOCERT_MLDSA65_PUB_LEN];

        if (ngx_http_autocert_mldsa65_pub(pkey, pub) != NGX_OK) {
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return NGX_ERROR;
        }

    } else if (ngx_http_autocert_curve_of(pkey) == NULL) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return NGX_ERROR;
    }

    *out = pkey;
    return NGX_OK;
}


ngx_int_t
ngx_http_autocert_base64url_encode(ngx_pool_t *pool, ngx_str_t *in,
    ngx_str_t *out)
{
    ngx_str_t  std;

    /*
     * ngx_base64_encoded_length is ((n+2)/3)*4; guard the input so that the
     * size_t arithmetic cannot wrap and under-allocate. The bound is generous
     * (all real inputs are tiny: keys, headers, payloads) — it only rejects
     * pathological lengths.
     */
    if (in->len > (size_t) NGX_MAX_SIZE_T_VALUE / 4 * 3 - 2) {
        return NGX_ERROR;
    }

    /* Standard base64 (with padding) sizing, then translate the alphabet. */
    std.len = ngx_base64_encoded_length(in->len);
#if (NGX_AUTOCERT_TEST_FAULTS)
    if (ngx_http_autocert_test_fail_pnalloc) {
        std.data = NULL;
    } else
#endif
    std.data = ngx_pnalloc(pool, std.len);
    if (std.data == NULL) {
        return NGX_ERROR;
    }

    ngx_encode_base64url(&std, in);

    *out = std;
    return NGX_OK;
}


ngx_int_t
ngx_http_autocert_base64url_decode(ngx_pool_t *pool, ngx_str_t *in,
    ngx_str_t *out)
{
    ngx_str_t   dst;
    ngx_uint_t  i;
    u_char      ch;

    /*
     * Enforce the strict, no-padding base64url contract here: nginx's decoder
     * is permissive (accepts '=' padding and stops at the first non-alphabet
     * byte), which would silently truncate malformed CA input. Reject any byte
     * that is not in the RFC 4648 §5 URL-safe alphabet — in particular '='.
     */
    for (i = 0; i < in->len; i++) {
        ch = in->data[i];
        if (!((ch >= 'A' && ch <= 'Z')
              || (ch >= 'a' && ch <= 'z')
              || (ch >= '0' && ch <= '9')
              || ch == '-' || ch == '_'))
        {
            return NGX_ERROR;
        }
    }

    /* ngx_base64_decoded_length is ((n+3)/4)*3; guard against size_t wrap. */
    if (in->len > (size_t) NGX_MAX_SIZE_T_VALUE / 3 * 4 - 3) {
        return NGX_ERROR;
    }

    dst.len = ngx_base64_decoded_length(in->len);
    dst.data = ngx_pnalloc(pool, dst.len);
    if (dst.data == NULL) {
        return NGX_ERROR;
    }

    if (ngx_decode_base64url(&dst, in) != NGX_OK) {
        return NGX_ERROR;
    }

    *out = dst;
    return NGX_OK;
}


/*
 * Extract the affine public coordinates X and Y as fixed-width big-endian
 * buffers of exactly c->coord_len bytes (left-padded with zeros).
 */
static ngx_int_t
ngx_http_autocert_ec_xy(ngx_pool_t *pool,
    const ngx_http_autocert_curve_t *c, EVP_PKEY *pkey,
    ngx_str_t *x, ngx_str_t *y)
{
    BIGNUM   *bx = NULL, *by = NULL;
    u_char   *xb, *yb;
    ngx_int_t rc = NGX_ERROR;

    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &bx) != 1
        || EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &by) != 1)
    {
        goto done;
    }

    xb = ngx_pnalloc(pool, c->coord_len);
    yb = ngx_pnalloc(pool, c->coord_len);
    if (xb == NULL || yb == NULL) {
        goto done;
    }

    /* BN_bn2binpad emits a fixed-width, left-zero-padded big-endian buffer. */
    if (BN_bn2binpad(bx, xb, c->coord_len) != (int) c->coord_len
        || BN_bn2binpad(by, yb, c->coord_len) != (int) c->coord_len)
    {
        goto done;
    }

    x->data = xb; x->len = c->coord_len;
    y->data = yb; y->len = c->coord_len;
    rc = NGX_OK;

done:
    BN_free(bx);
    BN_free(by);
    return rc;
}


/*
 * RFC 9964 s3/s6 AKP public JWK for an ML-DSA-65 key. The members alg, kty
 * and pub are emitted in lexicographic order with no whitespace, so the same
 * string is the RFC 7638 thumbprint input. priv is never emitted.
 */
static ngx_int_t
ngx_http_autocert_jwk_akp(ngx_pool_t *pool, EVP_PKEY *pkey, ngx_str_t *out)
{
    u_char     pub[NGX_HTTP_AUTOCERT_MLDSA65_PUB_LEN];
    u_char    *p;
    size_t     size;
    ngx_str_t  raw, b64;

    if (ngx_http_autocert_mldsa65_pub(pkey, pub) != NGX_OK) {
        return NGX_ERROR;
    }

    raw.data = pub;
    raw.len = sizeof(pub);
    if (ngx_http_autocert_base64url_encode(pool, &raw, &b64) != NGX_OK) {
        return NGX_ERROR;
    }

    /* {"alg":"ML-DSA-65","kty":"AKP","pub":"…"} */
    size = sizeof("{\"alg\":\"" NGX_HTTP_AUTOCERT_MLDSA65_NAME
                  "\",\"kty\":\"AKP\",\"pub\":\"\"}") - 1
           + b64.len;

    p = ngx_pnalloc(pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    out->data = p;
    p = ngx_cpymem(p, "{\"alg\":\"" NGX_HTTP_AUTOCERT_MLDSA65_NAME
                   "\",\"kty\":\"AKP\",\"pub\":\"",
                   sizeof("{\"alg\":\"" NGX_HTTP_AUTOCERT_MLDSA65_NAME
                          "\",\"kty\":\"AKP\",\"pub\":\"") - 1);
    p = ngx_cpymem(p, b64.data, b64.len);
    *p++ = '"';
    *p++ = '}';

    out->len = p - out->data;

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, pool->log, 0,
                   "autocert: public AKP JWK built, %uz bytes", out->len);
    return NGX_OK;
}


/*
 * Build the canonical public JWK string. RFC 7638 §3.3 requires, for an EC
 * key, exactly the members crv, kty, x, y in lexicographic order with no
 * whitespace — which is what the thumbprint hashes, so we always emit that
 * exact form (it is also a valid JWK for the JWS header).
 */
ngx_int_t
ngx_http_autocert_jwk_public(ngx_pool_t *pool, EVP_PKEY *pkey, ngx_str_t *out)
{
    const ngx_http_autocert_curve_t  *c;
    ngx_str_t   x, y, xb64, yb64;
    u_char     *p;
    size_t      size;

    if (ngx_http_autocert_is_mldsa65(pkey)) {
        return ngx_http_autocert_jwk_akp(pool, pkey, out);
    }

    c = ngx_http_autocert_curve_of(pkey);
    if (c == NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_CORE, pool->log, 0,
                       "autocert: jwk_public: unsupported/non-EC key");
        return NGX_ERROR;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, pool->log, 0,
                   "autocert: building public JWK, crv=%s", c->jwk_crv);

    if (ngx_http_autocert_ec_xy(pool, c, pkey, &x, &y) != NGX_OK
        || ngx_http_autocert_base64url_encode(pool, &x, &xb64) != NGX_OK
        || ngx_http_autocert_base64url_encode(pool, &y, &yb64) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* {"crv":"P-384","kty":"EC","x":"…","y":"…"} */
    size = sizeof("{\"crv\":\"\",\"kty\":\"EC\",\"x\":\"\",\"y\":\"\"}") - 1
           + ngx_strlen(c->jwk_crv) + xb64.len + yb64.len;

    p = ngx_pnalloc(pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    out->data = p;
    p = ngx_cpymem(p, "{\"crv\":\"", sizeof("{\"crv\":\"") - 1);
    p = ngx_cpymem(p, c->jwk_crv, ngx_strlen(c->jwk_crv));
    p = ngx_cpymem(p, "\",\"kty\":\"EC\",\"x\":\"",
                   sizeof("\",\"kty\":\"EC\",\"x\":\"") - 1);
    p = ngx_cpymem(p, xb64.data, xb64.len);
    p = ngx_cpymem(p, "\",\"y\":\"", sizeof("\",\"y\":\"") - 1);
    p = ngx_cpymem(p, yb64.data, yb64.len);
    *p++ = '"';
    *p++ = '}';

    out->len = p - out->data;

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, pool->log, 0,
                   "autocert: public JWK built, %uz bytes", out->len);
    return NGX_OK;
}


ngx_int_t
ngx_http_autocert_jwk_thumbprint(ngx_pool_t *pool, EVP_PKEY *pkey,
    ngx_str_t *out)
{
    ngx_str_t  jwk, digest;
    u_char     md[SHA256_DIGEST_LENGTH];

    if (ngx_http_autocert_jwk_public(pool, pkey, &jwk) != NGX_OK) {
        return NGX_ERROR;
    }

    if (SHA256(jwk.data, jwk.len, md) == NULL) {
        return NGX_ERROR;
    }

    digest.data = md;
    digest.len = SHA256_DIGEST_LENGTH;

    return ngx_http_autocert_base64url_encode(pool, &digest, out);
}


ngx_int_t
ngx_http_autocert_dns01_txt(ngx_pool_t *pool, ngx_str_t *keyauth,
    ngx_str_t *out)
{
    ngx_str_t  digest;
    u_char     md[SHA256_DIGEST_LENGTH];

    if (SHA256(keyauth->data, keyauth->len, md) == NULL) {
        return NGX_ERROR;
    }

    digest.data = md;
    digest.len = SHA256_DIGEST_LENGTH;

    return ngx_http_autocert_base64url_encode(pool, &digest, out);
}


ngx_int_t
ngx_http_autocert_hmac_sha256(ngx_pool_t *pool, ngx_str_t *key, ngx_str_t *msg,
    ngx_str_t *out)
{
    u_char        *mac;
    unsigned int   maclen = 0;

    /* HMAC() takes the key length as int; a key beyond INT_MAX would wrap. The
     * EAB key is a few dozen bytes in practice, but guard the cast anyway. */
    if (key->len > INT_MAX) {
        return NGX_ERROR;
    }

    mac = ngx_pnalloc(pool, SHA256_DIGEST_LENGTH);
    if (mac == NULL) {
        return NGX_ERROR;
    }

    /* HMAC() tolerates a NULL data pointer only for a zero-length message; the
     * EAB key is always non-empty (caller rejects a zero-length decode). */
    if (HMAC(EVP_sha256(), key->data, (int) key->len, msg->data, msg->len,
             mac, &maclen)
        == NULL
        || maclen != SHA256_DIGEST_LENGTH)
    {
        return NGX_ERROR;
    }

    out->data = mac;
    out->len = SHA256_DIGEST_LENGTH;

    return NGX_OK;
}


const char *
ngx_http_autocert_jws_alg(EVP_PKEY *pkey)
{
    const ngx_http_autocert_curve_t  *c;

    if (ngx_http_autocert_is_mldsa65(pkey)) {
        return NGX_HTTP_AUTOCERT_MLDSA65_NAME;
    }

    c = ngx_http_autocert_curve_of(pkey);
    return c ? c->jws_alg : NULL;
}


/*
 * Pure ML-DSA-65 signature (RFC 9964 s5, FIPS 204 Algorithm 2): no digest
 * and OpenSSL's default empty context string. JOSE carries the raw
 * signature, so there is no DER conversion.
 */
static ngx_int_t
ngx_http_autocert_mldsa65_sign(ngx_pool_t *pool, EVP_MD_CTX *mdctx,
    EVP_PKEY *pkey, ngx_str_t *tbs, ngx_str_t *sig)
{
    u_char  *buf;
    size_t   len;

    buf = ngx_pnalloc(pool, NGX_HTTP_AUTOCERT_MLDSA65_SIG_LEN);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    if (EVP_DigestSignInit(mdctx, NULL, NULL, NULL, pkey) != 1) {
        return NGX_ERROR;
    }

    len = NGX_HTTP_AUTOCERT_MLDSA65_SIG_LEN;
    if (EVP_DigestSign(mdctx, buf, &len, tbs->data, tbs->len) != 1
        || len != NGX_HTTP_AUTOCERT_MLDSA65_SIG_LEN)
    {
        return NGX_ERROR;
    }

    sig->data = buf;
    sig->len = len;
    return NGX_OK;
}


/*
 * OpenSSL signs ECDSA as a DER SEQUENCE{r,s}; JOSE wants the raw fixed-width
 * R||S concatenation (RFC 7518 §3.4). Convert in place into `out` (2*coord_len
 * bytes, each integer left-zero-padded).
 */
static ngx_int_t
ngx_http_autocert_der_to_jose(const ngx_http_autocert_curve_t *c,
    const u_char *der, size_t derlen, u_char *out)
{
    const unsigned char  *p = der;
    ECDSA_SIG            *sig;
    const BIGNUM         *r, *s;
    ngx_int_t             rc = NGX_ERROR;

    sig = d2i_ECDSA_SIG(NULL, &p, derlen);
    if (sig == NULL) {
        return NGX_ERROR;
    }

    ECDSA_SIG_get0(sig, &r, &s);

    if (BN_bn2binpad(r, out, c->coord_len) != (int) c->coord_len
        || BN_bn2binpad(s, out + c->coord_len, c->coord_len)
           != (int) c->coord_len)
    {
        goto done;
    }

    rc = NGX_OK;

done:
    ECDSA_SIG_free(sig);
    return rc;
}


ngx_int_t
ngx_http_autocert_jws_sign(ngx_pool_t *pool, EVP_PKEY *pkey,
    ngx_str_t *protected_json, ngx_str_t *payload, ngx_str_t *out)
{
    const ngx_http_autocert_curve_t  *c;
    EVP_MD_CTX  *mdctx = NULL;
    ngx_str_t    prot_b64, pay_b64, sig_b64, signing_input, raw_sig;
    u_char      *der = NULL, *p, *jose;
    size_t       derlen, max_der;
    ngx_int_t    rc = NGX_ERROR;
    ngx_uint_t   mldsa;

    mldsa = ngx_http_autocert_is_mldsa65(pkey);
    c = mldsa ? NULL : ngx_http_autocert_curve_of(pkey);
    if (c == NULL && !mldsa) {
        return NGX_ERROR;
    }

    if (ngx_http_autocert_base64url_encode(pool, protected_json, &prot_b64)
            != NGX_OK
        || ngx_http_autocert_base64url_encode(pool, payload, &pay_b64)
            != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* JWS signing input = BASE64URL(protected) || '.' || BASE64URL(payload) */
    if (prot_b64.len > NGX_MAX_SIZE_T_VALUE - 1 - pay_b64.len) {
        return NGX_ERROR;
    }
    signing_input.len = prot_b64.len + 1 + pay_b64.len;
    signing_input.data = ngx_pnalloc(pool, signing_input.len);
    if (signing_input.data == NULL) {
        return NGX_ERROR;
    }
    p = ngx_cpymem(signing_input.data, prot_b64.data, prot_b64.len);
    *p++ = '.';
    ngx_memcpy(p, pay_b64.data, pay_b64.len);

#if (NGX_AUTOCERT_TEST_FAULTS)
    mdctx = ngx_http_autocert_test_fail_md_ctx_new ? NULL : EVP_MD_CTX_new();
#else
    mdctx = EVP_MD_CTX_new();
#endif
    if (mdctx == NULL) {
        return NGX_ERROR;
    }

    if (mldsa) {
        if (ngx_http_autocert_mldsa65_sign(pool, mdctx, pkey, &signing_input,
                                           &raw_sig)
            != NGX_OK)
        {
            goto done;
        }

    } else {
        /* Worst-case DER size for two coord_len ints: tag/len per int. */
        max_der = 2 * (c->coord_len + 1) + 8;
        der = ngx_pnalloc(pool, max_der);
        if (der == NULL) {
            goto done;
        }

        if (EVP_DigestSignInit(mdctx, NULL, c->md(), NULL, pkey) != 1) {
            goto done;
        }

        derlen = max_der;
        if (EVP_DigestSign(mdctx, der, &derlen,
                           signing_input.data, signing_input.len) != 1)
        {
            goto done;
        }

        jose = ngx_pnalloc(pool, 2 * c->coord_len);
        if (jose == NULL) {
            goto done;
        }

        if (ngx_http_autocert_der_to_jose(c, der, derlen, jose) != NGX_OK) {
            goto done;
        }

        raw_sig.data = jose;
        raw_sig.len = 2 * c->coord_len;
    }

    if (ngx_http_autocert_base64url_encode(pool, &raw_sig, &sig_b64)
        != NGX_OK)
    {
        goto done;
    }

    /* {"protected":"…","payload":"…","signature":"…"} */
    {
        size_t  fixed = sizeof("{\"protected\":\"\",\"payload\":\"\","
                               "\"signature\":\"\"}") - 1;

        /* prot_b64.len + pay_b64.len is already bounded (signing_input guard);
         * fold in the fixed overhead and the signature length with wrap checks.
         */
        if (sig_b64.len > NGX_MAX_SIZE_T_VALUE - fixed
            || prot_b64.len + pay_b64.len
               > NGX_MAX_SIZE_T_VALUE - fixed - sig_b64.len)
        {
            goto done;
        }
        out->len = fixed + prot_b64.len + pay_b64.len + sig_b64.len;
    }
    out->data = ngx_pnalloc(pool, out->len);
    if (out->data == NULL) {
        goto done;
    }

    p = out->data;
    p = ngx_cpymem(p, "{\"protected\":\"", sizeof("{\"protected\":\"") - 1);
    p = ngx_cpymem(p, prot_b64.data, prot_b64.len);
    p = ngx_cpymem(p, "\",\"payload\":\"", sizeof("\",\"payload\":\"") - 1);
    p = ngx_cpymem(p, pay_b64.data, pay_b64.len);
    p = ngx_cpymem(p, "\",\"signature\":\"",
                   sizeof("\",\"signature\":\"") - 1);
    p = ngx_cpymem(p, sig_b64.data, sig_b64.len);
    *p++ = '"';
    *p++ = '}';
    out->len = p - out->data;

    rc = NGX_OK;

done:
    EVP_MD_CTX_free(mdctx);
    return rc;
}


/*
 * Build a PKCS#10 CSR for `domain`, signed with `pkey` (the certificate key),
 * and emit its DER encoding into *out (pool-allocated).
 *
 * The subject is left EMPTY — ACME ignores the CSR subject and takes the names
 * exclusively from the subjectAltName extension (RFC 8555 §7.4). Per RFC 5280
 * §4.2.1.6 a SAN with an empty subject MUST be marked critical, so it is.
 * A NULL digest selects pure ML-DSA. OpenSSL encodes its AlgorithmIdentifiers
 * without parameters (RFC 9881) and signs with the default empty context.
 */
static ngx_int_t
ngx_http_autocert_csr_build(ngx_pool_t *pool, OSSL_LIB_CTX *libctx,
    const char *propq, EVP_PKEY *pkey, const EVP_MD *md, ngx_str_t *domain,
    ngx_str_t *out)
{
    ngx_int_t                          rc = NGX_ERROR;
    int                                der_len;
    int                                family;
    u_char                            *der = NULL, *buf;
    X509_REQ                          *req = NULL;
    STACK_OF(X509_EXTENSION)          *exts = NULL;
    X509_EXTENSION                    *san = NULL;
    GENERAL_NAME                      *gn = NULL;
    GENERAL_NAMES                     *gns = NULL;
    ASN1_IA5STRING                    *ia5 = NULL;
    ASN1_OCTET_STRING                 *oct = NULL;
    struct in6_addr                    v6;

    req = X509_REQ_new_ex(libctx, propq);
    if (req == NULL) {
        return NGX_ERROR;
    }
    if (X509_REQ_set_version(req, 0) != 1            /* v1 */
        || X509_REQ_set_pubkey(req, pkey) != 1)
    {
        goto done;
    }

    /* subjectAltName, built by hand to bound the name length (no NUL-terminated
     * input assumed). An IP identifier (RFC 8738) becomes an iPAddress SAN
     * carrying the packed 4- or 16-byte address; a name becomes DNS:<domain>.
     * The CSR subject stays empty either way (ACME ignores it; the CN-with-IP
     * ambiguity never arises). */
    gns = GENERAL_NAMES_new();
    gn = GENERAL_NAME_new();
    if (gns == NULL || gn == NULL) {
        goto done;
    }

    family = ngx_autocert_str_is_ip(domain, &v6);

    if (family != 0) {
        u_char  *addr;
        size_t   addr_len;
        in_addr_t v4;

        oct = ASN1_OCTET_STRING_new();
        if (oct == NULL) {
            goto done;
        }
        if (family == AF_INET6) {
            addr = v6.s6_addr;
            addr_len = 16;
        } else {
            v4 = ngx_inet_addr(domain->data, domain->len);   /* network order */
            addr = (u_char *) &v4;
            addr_len = 4;
        }
        if (ASN1_OCTET_STRING_set(oct, addr, (int) addr_len) != 1) {
            goto done;
        }
        GENERAL_NAME_set0_value(gn, GEN_IPADD, oct);
        oct = NULL;                                  /* owned by gn now */

    } else {
        ia5 = ASN1_IA5STRING_new();
        if (ia5 == NULL) {
            goto done;
        }
        if (domain->len > INT_MAX
            || ASN1_STRING_set(ia5, domain->data, (int) domain->len) != 1)
        {
            goto done;
        }
        GENERAL_NAME_set0_value(gn, GEN_DNS, ia5);
        ia5 = NULL;                                  /* owned by gn now */
    }

    if (sk_GENERAL_NAME_push(gns, gn) <= 0) {
        goto done;
    }
    gn = NULL;                                       /* owned by gns now */

    san = X509V3_EXT_i2d(NID_subject_alt_name, 1 /* critical */, gns);
    if (san == NULL) {
        goto done;
    }

    exts = sk_X509_EXTENSION_new_null();
    if (exts == NULL || sk_X509_EXTENSION_push(exts, san) <= 0) {
        goto done;
    }
    san = NULL;                                      /* owned by exts now */
    if (X509_REQ_add_extensions(req, exts) != 1) {
        goto done;
    }

    if (X509_REQ_sign(req, pkey, md) <= 0) {
        goto done;
    }

    der_len = i2d_X509_REQ(req, &der);
    if (der_len <= 0 || der == NULL) {
        goto done;
    }

    buf = ngx_pnalloc(pool, der_len);
    if (buf == NULL) {
        goto done;
    }
    ngx_memcpy(buf, der, der_len);
    out->data = buf;
    out->len = der_len;
    rc = NGX_OK;

done:
    if (der != NULL) {
        OPENSSL_free(der);
    }
    if (ia5 != NULL) {
        ASN1_STRING_free(ia5);
    }
    if (oct != NULL) {
        ASN1_OCTET_STRING_free(oct);
    }
    if (gn != NULL) {
        GENERAL_NAME_free(gn);
    }
    if (gns != NULL) {
        GENERAL_NAMES_free(gns);
    }
    if (san != NULL) {
        X509_EXTENSION_free(san);
    }
    if (exts != NULL) {
        sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    }
    if (req != NULL) {
        X509_REQ_free(req);
    }
    return rc;
}


ngx_int_t
ngx_http_autocert_csr_der(ngx_pool_t *pool, EVP_PKEY *pkey, ngx_str_t *domain,
    ngx_str_t *out)
{
    const EVP_MD  *md;

    md = ngx_http_autocert_sign_md(pkey);
    if (md == NULL || domain->len == 0) {
        return NGX_ERROR;
    }

    return ngx_http_autocert_csr_build(pool, NULL, NULL, pkey, md, domain, out);
}


ngx_int_t
ngx_http_autocert_mldsa_csr_der(ngx_pool_t *pool, OSSL_LIB_CTX *libctx,
    const char *propq, EVP_PKEY *pkey, ngx_str_t *domain, ngx_str_t *out)
{
    if (pool == NULL || pkey == NULL || domain == NULL || out == NULL
        || domain->data == NULL || domain->len == 0 || domain->len > 253
        || ngx_autocert_mldsa_by_key(pkey) == NULL)
    {
        return NGX_ERROR;
    }

    return ngx_http_autocert_csr_build(pool, libctx, propq, pkey, NULL,
                                       domain, out);
}


/*
 * M7 bootstrap: self-signed dummy cert. See the header. The digest is chosen
 * from the key's curve (SHA-256 for P-256, SHA-384 for P-384) so the signature
 * matches the key strength; any EC key works.
 */
X509 *
ngx_http_autocert_dummy_cert(EVP_PKEY *pkey)
{
    X509          *x = NULL;
    X509_NAME     *name = NULL;
    ASN1_INTEGER  *serial = NULL;
    const EVP_MD  *md;

    if (pkey == NULL) {
        return NULL;
    }

    x = X509_new();
    if (x == NULL) {
        return NULL;
    }

    if (X509_set_version(x, 2) != 1) {                /* X.509 v3 */
        goto failed;
    }

    serial = ASN1_INTEGER_new();
    if (serial == NULL || ASN1_INTEGER_set(serial, 1) != 1
        || X509_set_serialNumber(x, serial) != 1)
    {
        goto failed;
    }

    if (X509_gmtime_adj(X509_getm_notBefore(x), 0) == NULL
        || X509_gmtime_adj(X509_getm_notAfter(x), 24L * 60 * 60) == NULL)
    {
        goto failed;
    }

    if (X509_set_pubkey(x, pkey) != 1) {
        goto failed;
    }

    name = X509_NAME_new();
    if (name == NULL
        || X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                      (const unsigned char *) "localhost",
                                      -1, -1, 0) != 1
        || X509_set_subject_name(x, name) != 1
        || X509_set_issuer_name(x, name) != 1)        /* self-signed */
    {
        goto failed;
    }

    /* Curve-matched signing digest (P-256 -> SHA-256, P-384 -> SHA-384). */
    md = ngx_http_autocert_sign_md(pkey);

    if (X509_sign(x, pkey, md) == 0) {
        goto failed;
    }

    X509_NAME_free(name);
    ASN1_INTEGER_free(serial);
    return x;

failed:

    X509_NAME_free(name);
    if (serial != NULL) {
        ASN1_INTEGER_free(serial);
    }
    X509_free(x);
    return NULL;
}


X509 *
ngx_http_autocert_acme_tls_cert(EVP_PKEY *pkey, ngx_str_t *domain,
    ngx_str_t *keyauth)
{
    X509               *x = NULL;
    const X509_NAME    *name;
    ASN1_INTEGER       *serial = NULL;
    GENERAL_NAMES      *gns = NULL;
    GENERAL_NAME       *gn = NULL;
    ASN1_IA5STRING     *ia5 = NULL;
    ASN1_OCTET_STRING  *oct = NULL;
    struct in6_addr     v6;
    int                 family;
    X509_EXTENSION     *san = NULL;
    X509_EXTENSION     *acmeid = NULL;
    ASN1_OBJECT        *obj = NULL;
    ASN1_OCTET_STRING  *inner = NULL;
    ASN1_OCTET_STRING  *value = NULL;
    unsigned char       digest[SHA256_DIGEST_LENGTH];
    unsigned char      *der = NULL;
    int                 der_len;
    const EVP_MD       *md;

    if (pkey == NULL || domain == NULL || domain->len == 0
        || keyauth == NULL || keyauth->len == 0)
    {
        return NULL;
    }

    /* The acmeIdentifier value is SHA-256 over the key authorization. */
    if (SHA256(keyauth->data, keyauth->len, digest) == NULL) {
        return NULL;
    }

    x = X509_new();
    if (x == NULL) {
        return NULL;
    }
    if ( X509_set_version( x, 2 ) != 1 ) { /* X.509 v3 (extensions) */
        goto failed;
    }

    serial = ASN1_INTEGER_new();
    if (serial == NULL || ASN1_INTEGER_set(serial, 1) != 1
        || X509_set_serialNumber(x, serial) != 1)
    {
        goto failed;
    }

    if (X509_gmtime_adj(X509_getm_notBefore(x), 0) == NULL
        || X509_gmtime_adj(X509_getm_notAfter(x), 24L * 60 * 60) == NULL)
    {
        goto failed;
    }
    if (X509_set_pubkey(x, pkey) != 1) {
        goto failed;
    }

    /* Empty subject; self-signed (issuer == subject). The identity lives in the
     * subjectAltName, per RFC 8737. */
    name = X509_get_subject_name(x);                  /* internal ptr */
    if (name == NULL || X509_set_issuer_name(x, name) != 1) {
        goto failed;
    }

    /* subjectAltName, length-bounded (no NUL assumed). An IP identifier gets an
     * iPAddress SAN with the packed address (RFC 8738/8737); a name gets
     * DNS:<domain>. The validated identity must match the ordered identifier.
     */
    gns = GENERAL_NAMES_new();
    gn = GENERAL_NAME_new();
    if (gns == NULL || gn == NULL) {
        goto failed;
    }

    family = ngx_autocert_str_is_ip(domain, &v6);

    if (family != 0) {
        u_char    *addr;
        size_t     addr_len;
        in_addr_t  v4;

        oct = ASN1_OCTET_STRING_new();
        if (oct == NULL) {
            goto failed;
        }
        if (family == AF_INET6) {
            addr = v6.s6_addr;
            addr_len = 16;
        } else {
            v4 = ngx_inet_addr(domain->data, domain->len);   /* network order */
            addr = (u_char *) &v4;
            addr_len = 4;
        }
        if (ASN1_OCTET_STRING_set(oct, addr, (int) addr_len) != 1) {
            goto failed;
        }
        GENERAL_NAME_set0_value(gn, GEN_IPADD, oct);
        oct = NULL;                                   /* owned by gn now */

    } else {
        ia5 = ASN1_IA5STRING_new();
        if (ia5 == NULL) {
            goto failed;
        }
        if (domain->len > INT_MAX
            || ASN1_STRING_set(ia5, domain->data, (int) domain->len) != 1)
        {
            goto failed;
        }
        GENERAL_NAME_set0_value(gn, GEN_DNS, ia5);
        ia5 = NULL;                                   /* owned by gn now */
    }

    if (sk_GENERAL_NAME_push(gns, gn) <= 0) {
        goto failed;
    }
    gn = NULL;                                        /* owned by gns now */
    /* Subject is empty, so the SAN MUST be critical (RFC 5280 §4.2.1.6). */
    san = X509V3_EXT_i2d(NID_subject_alt_name, 1 /* critical */, gns);
    if (san == NULL || X509_add_ext(x, san, -1) != 1) {  /* add_ext dups */
        goto failed;
    }

    /* CRITICAL id-pe-acmeIdentifier: extnValue is the DER of an OCTET STRING
     * wrapping the 32-byte digest. */
    inner = ASN1_OCTET_STRING_new();
    if (inner == NULL
        || ASN1_OCTET_STRING_set(inner, digest, (int) sizeof(digest)) != 1)
    {
        goto failed;
    }
    der_len = i2d_ASN1_OCTET_STRING(inner, &der);
    if (der_len <= 0 || der == NULL) {
        goto failed;
    }
    value = ASN1_OCTET_STRING_new();
    if (value == NULL || ASN1_OCTET_STRING_set(value, der, der_len) != 1) {
        goto failed;
    }
    obj = OBJ_txt2obj("1.3.6.1.5.5.7.1.31", 1 /* numeric OID only */);
    if (obj == NULL) {
        goto failed;
    }
    acmeid = X509_EXTENSION_create_by_OBJ(NULL, obj, 1 /* critical */, value);
    if (acmeid == NULL || X509_add_ext(x, acmeid, -1) != 1) {
        goto failed;
    }

    md = ngx_http_autocert_sign_md(pkey);             /* curve-matched digest */
    if (X509_sign(x, pkey, md) == 0) {
        goto failed;
    }

    OPENSSL_free(der);
    ASN1_OCTET_STRING_free(inner);
    ASN1_OCTET_STRING_free(value);
    ASN1_OBJECT_free(obj);
    X509_EXTENSION_free(san);
    X509_EXTENSION_free(acmeid);
    GENERAL_NAMES_free(gns);
    ASN1_INTEGER_free(serial);
    return x;

failed:

    if (der != NULL)    { OPENSSL_free(der); }
    if (inner != NULL)  { ASN1_OCTET_STRING_free(inner); }
    if (value != NULL)  { ASN1_OCTET_STRING_free(value); }
    if (obj != NULL)    { ASN1_OBJECT_free(obj); }
    if (san != NULL)    { X509_EXTENSION_free(san); }
    if (acmeid != NULL) { X509_EXTENSION_free(acmeid); }
    if (ia5 != NULL)    { ASN1_STRING_free(ia5); }
    if (oct != NULL)    { ASN1_OCTET_STRING_free(oct); }
    if (gn != NULL)     { GENERAL_NAME_free(gn); }
    if (gns != NULL)    { GENERAL_NAMES_free(gns); }
    if (serial != NULL) { ASN1_INTEGER_free(serial); }
    X509_free(x);
    return NULL;
}


/*
 * Convert a UTC `struct tm` to a Unix time_t without relying on the non-POSIX
 * timegm(3) or the process timezone. Days-since-epoch via the civil-from-days
 * algorithm; only the fields ASN1_TIME_to_tm populates are used. Returns
 * (time_t) -1 on an out-of-range year.
 */
static time_t
ngx_autocert_timegm(const struct tm *tm)
{
    int64_t  y = tm->tm_year + 1900;
    int64_t  m = tm->tm_mon + 1;       /* 1..12 */
    int64_t  d = tm->tm_mday;          /* 1..31 */
    int64_t  era, yoe, doy, doe, days, secs;
    time_t   t;

    if (y < 1970 || y > 9999) {
        return (time_t) -1;
    }

    /* Howard Hinnant's days_from_civil: days since 1970-01-01. */
    y -= (m <= 2);
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;                                  /* 0..399 */
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1; /* 0..365 */
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;          /* 0..146096 */
    days = era * 146097 + doe - 719468;

    secs = days * 86400 + tm->tm_hour * 3600 + tm->tm_min * 60 + tm->tm_sec;

    /*
     * On a 64-bit time_t the int64_t result always fits. On a 32-bit time_t
     * (EOL but still possible cross-compiling) a notAfter past 2038 would wrap
     * silently to a negative/small value and corrupt the renewal arithmetic.
     * Detect that by round-tripping through time_t: if casting to time_t and
     * back does not reproduce the value, it didn't fit — return (time_t) -1,
     * which the caller treats as an unreadable expiry (same as a parse error).
     * This is correct for signed OR unsigned, 32- OR 64-bit time_t without any
     * width/signedness macro (a UINT64_MAX-based bound mis-casts on unsigned
     * 64-bit time_t and would reject every timestamp).
     */
    t = (time_t) secs;
    if ((int64_t) t != secs) {
        return (time_t) -1;
    }

    return t;
}


ngx_int_t
ngx_http_autocert_read_pem(ngx_pool_t *pool, int fd, off_t fsize,
    ngx_str_t *out)
{
    size_t   size;
    u_char  *buf;

    /* Check the wide size before narrowing to size_t. */
    if (fsize <= 0 || fsize > 1024 * 1024) {
        return NGX_ABORT;
    }
    size = (size_t) fsize;

    buf = ngx_pnalloc(pool, size);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    if (ngx_autocert_read(fd, buf, size) != (ssize_t) size) {
        /* This may be a partial private key. */
        OPENSSL_cleanse(buf, size);
        return NGX_ERROR;
    }

    out->data = buf;
    out->len = size;

    return NGX_OK;
}


/*
 * Open a stored private key under the policy serving applies to it: a regular
 * file, no group/other access, owned by our euid. NGX_OK returns the open fd
 * and its stat. NGX_ABORT is a persistent refusal the caller answers by
 * replacing the key. NGX_ERROR (errno set) is an open, fstat or owner-query
 * failure that a retry may cure. O_NONBLOCK keeps a planted FIFO from
 * stalling the worker. A refusal is logged at `level`, and *said is set when
 * one is, so that a caller can limit the repeats.
 */
static ngx_int_t
ngx_http_autocert_open_key(const char *path, int *fd, ngx_autocert_stat_t *st,
    ngx_log_t *log, ngx_uint_t level, ngx_uint_t *said)
{
    ngx_err_t  err;
    ngx_int_t  owner;

    *said = 0;

    *fd = ngx_autocert_open_file_path(path, O_RDONLY | O_NONBLOCK);
    if (*fd == -1) {
        err = errno;
        if (err == EACCES || err == EPERM) {
            ngx_log_error(level, log, err,
                          "autocert: serving key \"%s\" is not readable "
                          "(refusing to adopt it)", path);
            *said = 1;
            return NGX_ABORT;
        }

        /* ENXIO: a UNIX socket, so not a regular file. */
        if (err == ENOENT || err == ENOTDIR || err == ELOOP || err == ENXIO) {
            return NGX_ABORT;           /* absent, symlinked or a socket */
        }

        errno = err;
        return NGX_ERROR;
    }

    if (ngx_autocert_fstat(*fd, st) == -1) {
        err = errno;
        (void) ngx_autocert_close(*fd);
        errno = err;
        return NGX_ERROR;
    }

    if (!S_ISREG(st->st_mode)) {
        ngx_log_error(level, log, 0,
                      "autocert: serving key is not a regular file "
                      "(refusing to adopt it)");
    } else if (st->st_mode & (S_IRWXG | S_IRWXO)) {
        ngx_log_error(level, log, 0,
                      "autocert: serving key is accessible by group/other "
                      "(refusing to adopt it)");
    } else {
        /* win32 logs an unreadable owner itself */
        *ngx_autocert_owner_log_level() = level;
        owner = ngx_autocert_owner_check(*fd, st, log);
        *ngx_autocert_owner_log_level() = NGX_LOG_ERR;
        if (owner == NGX_OK) {
            return NGX_OK;
        }
        if (owner == NGX_ERROR) {
            *said = 1;
            (void) ngx_autocert_close(*fd);
            errno = EIO;
            return NGX_ERROR;
        }
        ngx_log_error(level, log, 0,
                      "autocert: serving key is not owned by the worker "
                      "euid (refusing to adopt it)");
    }

    *said = 1;
    (void) ngx_autocert_close(*fd);

    return NGX_ABORT;
}


ngx_int_t
ngx_http_autocert_read_key(ngx_pool_t *pool, const char *path, ngx_str_t *out,
    ngx_log_t *log)
{
    ngx_uint_t  said;

    return ngx_http_autocert_read_key_at(pool, path, out, log, NGX_LOG_ERR,
                                         &said);
}


ngx_int_t
ngx_http_autocert_read_key_at(ngx_pool_t *pool, const char *path,
    ngx_str_t *out, ngx_log_t *log, ngx_uint_t level, ngx_uint_t *said)
{
    int                  fd;
    ngx_int_t            rc;
    ngx_autocert_stat_t  st;

    rc = ngx_http_autocert_open_key(path, &fd, &st, log, level, said);
    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_http_autocert_read_pem(pool, fd, st.st_size, out);
    (void) ngx_autocert_close(fd);

    return rc;
}


ngx_int_t
ngx_http_autocert_read_intermediates(BIO *bio, STACK_OF(X509) *chain)
{
    X509          *x;
    unsigned long  err;

    ERR_clear_error();
    errno = 0;
    while ((x = PEM_read_bio_X509(bio, NULL,
                                  ngx_http_autocert_no_passphrase_cb, NULL))
           != NULL)
    {
        if (chain == NULL) {
            X509_free(x);
        } else if (sk_X509_push(chain, x) == 0) {
            X509_free(x);
            ERR_clear_error();
            return NGX_ERROR;
        }
    }

    /* A leaf-only chain reaches the same clean EOF as a longer chain.
     * Do not silently drop a malformed trailing intermediate. */
    err = ERR_peek_last_error();
    if (ERR_GET_LIB(err) == ERR_LIB_PEM
        && ERR_GET_REASON(err) == PEM_R_NO_START_LINE)
    {
        ERR_clear_error();
        return NGX_OK;
    }

    /* OpenSSL 3.5 queues nothing when a reallocation fails. */
    return ngx_http_autocert_openssl_error_transient(errno == ENOMEM ? errno
                                                                     : 0)
           ? NGX_ERROR : NGX_ABORT;
}


/*
 * OpenSSL decodes the public key while it reads a certificate, and the
 * extensions on their first use. It keeps the certificate without the key, or
 * marks it invalid, when that fails, also when memory ran out. It is then
 * nobody's issuer, has no issuer or pairs with no private key.
 * NGX_ERROR: a fresh copy decodes better, or memory ran out again, so the read
 * is to be retried. NGX_OK: the certificate is whole, or never will be.
 */
static ngx_int_t
ngx_http_autocert_cert_decoded(X509 *x)
{
    X509       *copy;
    uint32_t    invalid;
    EVP_PKEY   *key;
    ngx_int_t   better;

    ERR_clear_error();
    key = X509_get0_pubkey(x);
    invalid = X509_get_extension_flags(x) & EXFLAG_INVALID;
    if (key != NULL && !invalid) {
        return NGX_OK;
    }
    ERR_clear_error();
    errno = 0;

    copy = X509_dup(x);
    if (copy == NULL) {
        ERR_clear_error();
        return NGX_ERROR;
    }

    better = (key == NULL && X509_get0_pubkey(copy) != NULL)
             || (invalid
                 && !(X509_get_extension_flags(copy) & EXFLAG_INVALID));
    X509_free(copy);

    if (ngx_http_autocert_openssl_error_transient(errno == ENOMEM ? errno : 0)
        || better)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* A real path is a few certificates long. The limits bound the work for a
 * hostile file of many: passes over the chain, and signature checks. */
#define NGX_AUTOCERT_PATH_ROUNDS  32
#ifndef NGX_AUTOCERT_PATH_CHECKS
#define NGX_AUTOCERT_PATH_CHECKS  1024
#endif


/* The rule for the dates of a path:
 *
 * A certificate of the chain could be the issuer of another one when
 * X509_check_issued() accepts it and no completed signature check has refuted
 * it. If nobody is known to have signed the other one, the refuted ones stay
 * too: a broken link is followed by name.
 *
 * The walk follows the best path when checks identify a signer or there is
 * only one candidate and it has not been refuted. Otherwise (all checked
 * signatures fail, a limit is reached, a key cannot be used, or the path
 * loops), it uses the earliest end and latest start of the possible path
 * certificates.
 *
 * A path ends below a self-signed root, which is the client's own copy. One is
 * a root when its own signature verifies: a rollover certificate, with the same
 * names but signed by the previous key, is an ordinary issuer. A root is never
 * in a path it signed. If it did not sign and there is no known signer,
 * its dates still bound the broken path. */


/* What a signature check found. */
#define NGX_AUTOCERT_SIGNED_UNKNOWN  0      /* not checked, or it cannot be */
#define NGX_AUTOCERT_SIGNED_PROVEN   1
#define NGX_AUTOCERT_SIGNED_REFUTED  2


/* The best paths from a certificate of the chain to the top. A path ends when
 * its first certificate does. */
typedef struct {
    const ASN1_TIME  *end;        /* of the path that lasts longest */
    const ASN1_TIME  *valid_end;  /* of the longest one valid now, or NULL */
    ngx_uint_t        root;       /* NGX_AUTOCERT_SIGNED_* by its own key */
    ngx_uint_t        top;        /* a root signed it */
    ngx_uint_t        has_signer; /* a key of the chain did */
    ngx_uint_t        seen;       /* it is in the walk, or could be */
    int               reached;    /* the certificates in the order reached */
    int               refuted_for;  /* the certificate it did not sign */
} ngx_http_autocert_path_t;


typedef struct {
    int               cert;
    int               issuer;
} ngx_http_autocert_refuted_t;


/* A certificate goes by its index in `chain`, and the leaf by `n`. */
typedef struct {
    X509                         *leaf;
    STACK_OF(X509)               *chain;
    int                           n;
    ngx_http_autocert_path_t     *path;     /* n + 1 */
    ngx_uint_t                    checks;   /* signature checks left */
    ngx_uint_t                    unsure;   /* the last issuer is a guess */
    ngx_uint_t                    nrefuted;
    ngx_http_autocert_refuted_t  *refuted;  /* one per check */
} ngx_http_autocert_walk_t;


/* 1 when the paths at `a` are better than those at `b`, 0 when not, -2 for a
 * malformed time. With `valid` a path that is valid now goes before one that is
 * not. Without it only the end counts: a certificate below is not valid now, so
 * no path is. */
static int
ngx_http_autocert_path_better(const ngx_http_autocert_path_t *a,
    const ngx_http_autocert_path_t *b, ngx_uint_t valid)
{
    int               cmp;
    const ASN1_TIME  *a_end = a->end, *b_end = b->end;

    if (valid && (a->valid_end != NULL || b->valid_end != NULL)) {
        a_end = a->valid_end;
        b_end = b->valid_end;
        if (a_end == NULL || b_end == NULL) {
            return a_end != NULL;
        }
    }

    cmp = ASN1_TIME_compare(a_end, b_end);
    if (cmp == -2) {
        return -2;
    }

    return cmp > 0;
}


static ngx_uint_t
ngx_http_autocert_valid_at(X509 *x, time_t now)
{
    int  from, to;

    from = ASN1_TIME_cmp_time_t(X509_get0_notBefore(x), now);
    to = ASN1_TIME_cmp_time_t(X509_get0_notAfter(x), now);

    return (from == -1 || from == 0) && to == 1;
}


static X509 *
ngx_http_autocert_walk_cert(const ngx_http_autocert_walk_t *w, int c)
{
    return c == w->n ? w->leaf : sk_X509_value(w->chain, c);
}


/* NGX_OK when `i` is an issuer of `c` but for the signature, NGX_DECLINED when
 * not. */
static ngx_int_t
ngx_http_autocert_issued_by(const ngx_http_autocert_walk_t *w, int c, int i)
{
    X509  *cert = ngx_http_autocert_walk_cert(w, c);
    X509  *x = sk_X509_value(w->chain, i);

    ERR_clear_error();
    errno = 0;
    if (x != cert && X509_check_issued(x, cert) == X509_V_OK) {
        return NGX_OK;
    }

    /* A failed allocation must not hide an issuer. */
    return ngx_http_autocert_openssl_error_transient(errno == ENOMEM ? errno
                                                                     : 0)
           ? NGX_ERROR : NGX_DECLINED;
}


ngx_int_t
ngx_http_autocert_cert_signed_by(X509 *cert, X509 *issuer)
{
    int        rc;
    EVP_PKEY  *key;

    ERR_clear_error();
    errno = 0;
    key = X509_get0_pubkey(issuer);
    rc = (key != NULL) ? X509_verify(cert, key) : -1;
    if (rc == 1) {
        return NGX_OK;
    }

    /* A failed allocation may leave nothing on the error queue. */
    if (ngx_http_autocert_openssl_error_transient(errno == ENOMEM ? errno : 0))
    {
        return NGX_ERROR;
    }

    return rc == 0 ? NGX_ABORT : NGX_DECLINED;
}


/* *by is what the key of `i` says about the signature of `c`. NGX_DECLINED when
 * no check is left. */
static ngx_int_t
ngx_http_autocert_signed_by(ngx_http_autocert_walk_t *w, int c, int i,
    ngx_uint_t *by)
{
    ngx_int_t  rc;

    *by = NGX_AUTOCERT_SIGNED_UNKNOWN;

    if (w->checks == 0) {
        return NGX_DECLINED;
    }
    w->checks--;

    rc = ngx_http_autocert_cert_signed_by(ngx_http_autocert_walk_cert(w, c),
                                         sk_X509_value(w->chain, i));
    if (rc == NGX_ERROR) {
        return rc;
    }

    if (rc == NGX_OK) {
        *by = NGX_AUTOCERT_SIGNED_PROVEN;
        w->path[c].has_signer = 1;
    } else if (rc == NGX_ABORT) {
        *by = NGX_AUTOCERT_SIGNED_REFUTED;
        w->refuted[w->nrefuted].cert = c;
        w->refuted[w->nrefuted++].issuer = i;
    }

    return NGX_OK;
}


/* The issuer of `c` in the chain: of several, one that signed it before one
 * that did not, then the one with the best path, see path_better for `valid`.
 * If none is proven and any check was inconclusive or refuted an issuer,
 * mark this choice as uncertain so the walk considers all possible dates.
 * A lone issuer is taken on its name, so a key type that cannot be verified
 * does not end the path there.
 * -1 in *out when the path ends here. NGX_DECLINED: no check is left to
 * tell. */
static ngx_int_t
ngx_http_autocert_path_issuer(ngx_http_autocert_walk_t *w, int c,
    ngx_uint_t valid, int *out)
{
    int                        i, cmp, best = -1;
    ngx_int_t                  rc;
    ngx_uint_t                 by, best_by = NGX_AUTOCERT_SIGNED_UNKNOWN;
    ngx_uint_t                 best_checked = 0, unproven = 0;
    ngx_http_autocert_path_t  *path = w->path;

    *out = -1;
    w->unsure = 0;

    for (i = 0; i < w->n; i++) {
        rc = ngx_http_autocert_issued_by(w, c, i);
        if (rc == NGX_DECLINED) {
            continue;
        }
        if (rc != NGX_OK) {
            return rc;
        }

        /* EXFLAG_SS comes from names and extensions only. */
        if (X509_get_extension_flags(sk_X509_value(w->chain, i)) & EXFLAG_SS) {
            if (path[i].root == NGX_AUTOCERT_SIGNED_UNKNOWN) {
                rc = ngx_http_autocert_signed_by(w, i, i, &by);
                if (rc != NGX_OK) {
                    return rc;
                }
                path[i].root = (by == NGX_AUTOCERT_SIGNED_PROVEN)
                               ? by : NGX_AUTOCERT_SIGNED_REFUTED;
            }
            if (path[i].root == NGX_AUTOCERT_SIGNED_PROVEN) {
                rc = ngx_http_autocert_signed_by(w, c, i, &by);
                if (rc != NGX_OK) {
                    return rc;
                }
                if (by == NGX_AUTOCERT_SIGNED_PROVEN) {
                    path[c].top = 1;
                    return NGX_OK;
                }
                unproven |= (by == NGX_AUTOCERT_SIGNED_REFUTED);
                continue;
            }
        }

        if (best == -1) {
            best = i;
            continue;
        }

        /* Two of one name, as after a key rollover. */
        if (!best_checked) {
            rc = ngx_http_autocert_signed_by(w, c, best, &best_by);
            if (rc != NGX_OK) {
                return rc;
            }
            best_checked = 1;
            unproven |= (best_by != NGX_AUTOCERT_SIGNED_PROVEN);
        }
        rc = ngx_http_autocert_signed_by(w, c, i, &by);
        if (rc != NGX_OK) {
            return rc;
        }
        unproven |= (by != NGX_AUTOCERT_SIGNED_PROVEN);

        if ((by == NGX_AUTOCERT_SIGNED_PROVEN)
            == (best_by == NGX_AUTOCERT_SIGNED_PROVEN))
        {
            cmp = ngx_http_autocert_path_better(&path[i], &path[best], valid);
            if (cmp == -2) {
                return NGX_ABORT;
            }
            if (cmp == 0) {
                continue;
            }

        } else if (by != NGX_AUTOCERT_SIGNED_PROVEN) {
            continue;
        }
        best = i;
        best_by = by;
    }

    /* A refuted root and an ordinary issuer are two candidates too. */
    if (unproven && best != -1 && !best_checked) {
        rc = ngx_http_autocert_signed_by(w, c, best, &best_by);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    w->unsure = unproven && best_by != NGX_AUTOCERT_SIGNED_PROVEN;
    *out = best;
    return NGX_OK;
}


/* In path[i] the best paths from certificate i of the chain: each ends with the
 * certificate or with the path from its issuer, whichever is earlier, and is
 * valid now when both are. NGX_DECLINED: a limit was reached before that. */
static ngx_int_t
ngx_http_autocert_paths(ngx_http_autocert_walk_t *w, time_t now)
{
    int                        i, cmp, best, round;
    X509                      *x;
    ngx_int_t                  rc;
    ngx_uint_t                 changed, valid;
    const ASN1_TIME           *t, **end;
    ngx_http_autocert_path_t  *path = w->path;

    /* At first each certificate stands alone. */
    for (i = 0; i < w->n; i++) {
        x = sk_X509_value(w->chain, i);
        path[i].end = X509_get0_notAfter(x);
        path[i].valid_end = ngx_http_autocert_valid_at(x, now) ? path[i].end
                                                               : NULL;
    }

    changed = 1;

    /* Both ends only move to an earlier time of the chain, or to NULL, so this
     * stops, also for certificates that name each other as issuer. No path is
     * longer than the chain, so n rounds are enough. */
    for (round = 0; changed && round < w->n; round++) {
        if (round == NGX_AUTOCERT_PATH_ROUNDS) {
            return NGX_DECLINED;
        }
        changed = 0;

        for (i = 0; i < w->n; i++) {
            for (valid = 0; valid < 2; valid++) {
                end = valid ? &path[i].valid_end : &path[i].end;
                if (*end == NULL) {
                    continue;
                }

                /* A guess is the best that could be. If the walk comes here all
                 * the same, it finds out. */
                rc = ngx_http_autocert_path_issuer(w, i, valid, &best);
                if (rc != NGX_OK) {
                    return rc;
                }
                if (best == -1) {
                    break;
                }

                t = valid ? path[best].valid_end : path[best].end;
                if (t != NULL) {
                    cmp = ASN1_TIME_compare(t, *end);
                    if (cmp == -2) {
                        return NGX_ABORT;
                    }
                    if (cmp >= 0) {
                        continue;
                    }
                }
                *end = t;
                changed = 1;
            }
        }
    }

    return NGX_OK;
}


/* Narrow the dates to those of `x`. */
static ngx_int_t
ngx_http_autocert_path_narrow(X509 *x, const ASN1_TIME **before,
    const ASN1_TIME **after)
{
    int               from, to;
    const ASN1_TIME  *start = X509_get0_notBefore(x);
    const ASN1_TIME  *end = X509_get0_notAfter(x);

    from = ASN1_TIME_compare(start, *before);
    to = ASN1_TIME_compare(end, *after);
    if (from == -2 || to == -2) {
        return NGX_ABORT;
    }
    if (from > 0) {
        *before = start;
    }
    if (to < 0) {
        *after = end;
    }

    return NGX_OK;
}


/* The dates of the best path of the leaf. NGX_DECLINED: it is not known. */
static ngx_int_t
ngx_http_autocert_path_walk(ngx_http_autocert_walk_t *w, time_t now,
    const ASN1_TIME **before, const ASN1_TIME **after)
{
    int         c, best, left;
    ngx_int_t   rc;
    ngx_uint_t  valid;

    rc = ngx_http_autocert_paths(w, now);
    if (rc != NGX_OK) {
        return rc;
    }

    c = w->n;
    valid = ngx_http_autocert_valid_at(w->leaf, now);

    /* After n certificates none is left. */
    for (left = w->n; left > 0; left--) {
        rc = ngx_http_autocert_path_issuer(w, c, valid, &best);
        if (rc != NGX_OK) {
            return rc;
        }
        if (best == -1) {
            return w->unsure ? NGX_DECLINED : NGX_OK;
        }
        if (w->unsure || w->path[best].seen) {
            return NGX_DECLINED;
        }
        w->path[best].seen = 1;
        valid = valid && w->path[best].valid_end != NULL;
        c = best;

        rc = ngx_http_autocert_path_narrow(sk_X509_value(w->chain, c), before,
                                           after);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    return NGX_OK;
}


/* The dates of all certificates that could be in the path of the leaf, each
 * visited once and without a signature check. */
static ngx_int_t
ngx_http_autocert_path_reach(ngx_http_autocert_walk_t *w,
    const ASN1_TIME **before, const ASN1_TIME **after)
{
    int                        c, i, k, count;
    ngx_int_t                  rc;
    ngx_uint_t                 r;
    ngx_http_autocert_path_t  *path = w->path;

    for (i = 0; i <= w->n; i++) {
        path[i].seen = 0;
        path[i].refuted_for = -1;
    }
    path[0].reached = w->n;
    count = 1;

    for (k = 0; k < count; k++) {
        c = path[k].reached;
        if (path[c].top || path[c].root == NGX_AUTOCERT_SIGNED_PROVEN) {
            continue;
        }

        for (r = 0; r < w->nrefuted; r++) {
            if (w->refuted[r].cert == c) {
                path[w->refuted[r].issuer].refuted_for = c;
            }
        }

        for (i = 0; i < w->n; i++) {
            if (path[i].seen
                || (path[i].refuted_for == c && path[c].has_signer)
                || (path[i].root == NGX_AUTOCERT_SIGNED_PROVEN
                    && path[i].refuted_for != c))
            {
                continue;
            }

            rc = ngx_http_autocert_issued_by(w, c, i);
            if (rc == NGX_OK) {
                path[i].seen = 1;
                path[count++].reached = i;
                rc = ngx_http_autocert_path_narrow(sk_X509_value(w->chain, i),
                                                   before, after);
            }
            if (rc != NGX_OK && rc != NGX_DECLINED) {
                return rc;
            }
        }
    }

    return NGX_OK;
}


ngx_int_t
ngx_http_autocert_path_validity(X509 *leaf, STACK_OF(X509) *chain,
    const ASN1_TIME **before, const ASN1_TIME **after)
{
    int                       i;
    size_t                    size;
    ngx_int_t                 rc;
    ngx_http_autocert_walk_t  w;

    *before = X509_get0_notBefore(leaf);
    *after = X509_get0_notAfter(leaf);

    ngx_memzero(&w, sizeof(w));
    w.leaf = leaf;
    w.chain = chain;
    w.n = (chain != NULL) ? sk_X509_num(chain) : 0;
    w.checks = NGX_AUTOCERT_PATH_CHECKS;
    if (w.n <= 0) {
        return NGX_OK;
    }

    /* A certificate decoded in part would end the path unnoticed. */
    for (i = 0; i <= w.n; i++) {
        if (ngx_http_autocert_cert_decoded(ngx_http_autocert_walk_cert(&w, i))
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    size = ((size_t) w.n + 1) * sizeof(*w.path);
    w.path = OPENSSL_zalloc(size + w.checks * sizeof(*w.refuted));
    if (w.path == NULL) {
        ERR_clear_error();
        return NGX_ERROR;
    }
    w.refuted = (ngx_http_autocert_refuted_t *) ((u_char *) w.path + size);

    rc = ngx_http_autocert_path_walk(&w, time(NULL), before, after);
    if (rc == NGX_DECLINED) {
        rc = ngx_http_autocert_path_reach(&w, before, after);
    }

    OPENSSL_free(w.path);
    return rc;
}


ngx_int_t
ngx_http_autocert_asn1_time(const ASN1_TIME *in, time_t *out)
{
    time_t     t;
    struct tm  tm;

    ngx_memzero(&tm, sizeof(struct tm));

    /* ASN1_TIME_to_tm fills a UTC struct tm. */
    if (ASN1_TIME_to_tm(in, &tm) != 1) {
        return NGX_ABORT;
    }

    t = ngx_autocert_timegm(&tm);
    if (t == (time_t) -1) {
        return NGX_ABORT;
    }

    *out = t;
    return NGX_OK;
}


/*
 * Does the private key at `key_path` match `leaf`? Returns NGX_OK on a
 * verified match, NGX_ABORT when the key is absent, refused by the serving key
 * policy (ngx_http_autocert_read_key), unparsable or does not pair with the
 * leaf, and NGX_ERROR when opening or decoding failed transiently (e.g. a
 * concurrent publish holding the file busy or decoder allocation failure) --
 * the caller treats NGX_ERROR as "skip this check for now", not as "reissue".
 *
 * Why the freshness path needs this at all: the store publishes privkey and
 * fullchain as two separate files, so a crash or a partially restored backup
 * can leave a NEW key beside an OLD-but-perfectly-valid chain. That chain
 * parses, covers the right name, has the right key family and is not yet in
 * its renew window, so every other freshness test reads it as fresh and no
 * reissue is ever scheduled — while serve.c's X509_check_private_key rejects
 * the pair on every handshake and serves nothing. The vhost would stay dark
 * until the OLD chain's own notAfter finally drifted into the renew window.
 * Checking the pair here is what turns that silent outage into a reissue.
 *
 * A key serving refuses for its mode, owner or permissions leaves the vhost
 * just as dark, so it is replaced too. Other errno values (e.g. win32's
 * sharing-violation errno when the freshness sweep races the publish path's
 * per-file rename over this file) are transient I/O conditions, not evidence
 * the pair is torn -- forcing NGX_ABORT on one would trigger a real ACME
 * reissue against the CA's rate limits on every such race. Log at WARN and let
 * the caller skip the pair check for this sweep.
 */
static ngx_int_t
ngx_http_autocert_key_pairs_with(const char *key_path, X509 *leaf,
    ngx_pool_t *pool, ngx_log_t *log)
{
    BIO        *bio;
    int         ok, err;
    EVP_PKEY   *key;
    ngx_int_t   rc, transient;
    ngx_str_t   pem;

    rc = ngx_http_autocert_read_key(pool, key_path, &pem, log);
    if (rc == NGX_ABORT) {
        return NGX_ABORT;               /* absent or refused -> reissue */
    }
    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, log, errno,
                      "autocert: read key \"%s\" failed transiently; "
                      "skipping key-pair freshness check for this sweep",
                      key_path);
        return NGX_ERROR;               /* transient -> back off, no reissue */
    }

    bio = BIO_new_mem_buf(pem.data, (int) pem.len);
    if (bio == NULL) {
        ngx_http_autocert_cleanse(&pem);
        return NGX_ERROR;
    }

    ERR_clear_error();
    errno = 0;
    key = PEM_read_bio_PrivateKey(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                                  NULL);
    /* A late decoder failure can accompany a partial key. */
    transient = ngx_http_autocert_openssl_error_transient(errno);
    BIO_free(bio);
    ngx_http_autocert_cleanse(&pem);
    if (key == NULL) {
        return transient ? NGX_ERROR : NGX_ABORT;
    }

    if (transient) {
        EVP_PKEY_free(key);
        return NGX_ERROR;
    }

    /* The comparison allocates too, and then answers "no match". */
    errno = 0;
    ok = X509_check_private_key(leaf, key);
    err = errno;
    EVP_PKEY_free(key);

    if (ok != 1) {
        /* A mismatch queues an error. */
        return ngx_http_autocert_openssl_error_transient(err == ENOMEM ? err
                                                                       : 0)
               ? NGX_ERROR : NGX_ABORT;
    }

    return NGX_OK;
}


/* OpenSSL puts both format and resource failures on its error queue. A
 * system/BIO/allocation entry means the operation may succeed on retry;
 * format-only errors mean the bytes are persistently invalid.
 * Consume the queue: callers do not expose it and stale entries must not
 * influence the next certificate. */
ngx_int_t
ngx_http_autocert_openssl_error_transient(ngx_err_t read_errno)
{
    unsigned long  err;
    ngx_int_t      transient = (read_errno != 0);
    int            lib, reason;

    while ((err = ERR_get_error()) != 0) {
        lib = ERR_GET_LIB(err);
        reason = ERR_GET_REASON(err);
        if (lib == ERR_LIB_SYS || lib == ERR_LIB_BIO
            || reason == ERR_R_MALLOC_FAILURE)
        {
            transient = 1;
        }
    }

    return transient;
}


/*
 * Read when the stored PEM fullchain at `path` ends. See the
 * header for the contract. ENOENT/ENOTDIR => NGX_DECLINED (no cert yet);
 * persistent invalid states => NGX_ABORT; transient resource failures =>
 * NGX_ERROR. When `info` is non-NULL, also report the leaf's public-key
 * family and whether it is past notBefore. The scheduler uses these results
 * to check the key slot and whether it can publish the retained leaf.
 */
static ngx_int_t
ngx_http_autocert_verify_reuse_chain(BIO *bio, X509 *leaf,
    STACK_OF(X509) *untrusted, const ngx_str_t *anchor, ngx_log_t *log)
{
    X509_STORE      *store;
    X509_STORE_CTX  *ctx;
    ngx_int_t        rc;
    int              err, purpose;

    ERR_clear_error();
    errno = 0;
    purpose = X509_check_purpose(leaf, X509_PURPOSE_SSL_SERVER, 0);
    if (purpose != 1) {
        if (purpose < 0) {
            rc = ngx_http_autocert_openssl_error_transient(errno)
                 ? NGX_ERROR : NGX_ABORT;
            if (rc == NGX_ERROR) {
                ngx_log_error(NGX_LOG_WARN, log, 0,
                              "autocert: cannot check retained "
                              "TLS server purpose");
            } else {
                ngx_log_error(NGX_LOG_WARN, log, 0,
                              "autocert: retained leaf has invalid extensions");
            }
            return rc;
        }
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "autocert: retained leaf is not valid "
                      "for TLS server use");
        ERR_clear_error();
        return NGX_ABORT;
    }

    if (anchor == NULL || anchor->len == 0) {
        return ngx_http_autocert_read_intermediates(bio, untrusted);
    }

    store = NULL;
    ctx = NULL;

    rc = ngx_http_autocert_read_intermediates(bio, untrusted);
    if (rc != NGX_OK) {
        goto done;
    }

    rc = NGX_ERROR;
    store = X509_STORE_new();
    ctx = X509_STORE_CTX_new();
    if (store == NULL || ctx == NULL
        || X509_STORE_load_locations(store, (char *) anchor->data, NULL) != 1
        || X509_STORE_CTX_init(ctx, store, leaf, untrusted) != 1)
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "autocert: cannot check retained issuance chain");
        goto done;
    }

    /* Match the order validator: a pinned intermediate may terminate the
     * chain without including a self-signed root in the configured bundle. */
    X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_PARTIAL_CHAIN);
    if (X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER) != 1) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "autocert: cannot set retained TLS server purpose");
        goto done;
    }
    if (X509_verify_cert(ctx) != 1) {
        err = X509_STORE_CTX_get_error(ctx);
        if (err == X509_V_ERR_OUT_OF_MEM || err == X509_V_ERR_STORE_LOOKUP) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "autocert: cannot verify retained issuance chain "
                          "(%d: %s)",
                          err, X509_verify_cert_error_string(err));
            rc = NGX_ERROR;
        } else {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "autocert: retained chain does not verify against "
                          "the issuance anchor (%d: %s)",
                          err, X509_verify_cert_error_string(err));
            rc = NGX_ABORT;
        }
        goto done;
    }

    rc = NGX_OK;

done:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    ERR_clear_error();
    return rc;
}


/*
 * After EACCES on the chain at `path`: is it the file itself that is refused?
 * A new certificate replaces such a file. It cannot be stored while the
 * directory is not readable to us either, so that must not cost a CA order.
 */
static ngx_uint_t
ngx_http_autocert_chain_refused(const char *path)
{
    int                  fd;
    char                 dir[NGX_MAX_PATH];
    size_t               len;
    ngx_uint_t           refused;
    const char          *leaf;
    ngx_autocert_stat_t  st;

    leaf = strrchr(path, '/');
    if (leaf == NULL || leaf == path) {
        return 0;
    }

    len = leaf - path;
    if (len >= sizeof(dir)) {
        return 0;
    }
    ngx_memcpy(dir, path, len);
    dir[len] = '\0';

    fd = ngx_autocert_open_dir_path(dir, 0, 0);
    if (fd == -1) {
        return 0;
    }

    refused = (ngx_autocert_fstatat(fd, leaf + 1, &st, AT_SYMLINK_NOFOLLOW)
               == 0);
    (void) ngx_autocert_close(fd);

    return refused;
}


/* RFC 9773 4.1: extract the AKI keyIdentifier and DER serial. */
ngx_int_t
ngx_http_autocert_leaf_certid(X509 *leaf, ngx_str_t *out)
{
    size_t               capacity = out->len;
    int                  crit, der_len;
    size_t               slen;
    u_char              *der = NULL, *p;
    ngx_int_t            rc;
    AUTHORITY_KEYID     *akid;
    const ASN1_INTEGER  *serial;

    out->len = 0;
    rc = NGX_DECLINED;

    /* Decoded here, not by X509_get0_authority_key_id(): that one reports a
     * failed allocation like a missing extension (crit -1). */
    ERR_clear_error();
    errno = 0;
    akid = X509_get_ext_d2i(leaf, NID_authority_key_identifier, &crit, NULL);
    if (akid == NULL && crit != -1
        && ngx_http_autocert_openssl_error_transient(errno == ENOMEM ? errno
                                                                     : 0))
    {
        rc = NGX_ERROR;
        goto done;
    }

    serial = X509_get0_serialNumber(leaf);
    if (akid == NULL || akid->keyid == NULL || serial == NULL) {
        goto done;
    }

    /* The serial's DER content octets: strip the INTEGER tag and the
     * short-form length (at most 21 content octets). */
    der_len = i2d_ASN1_INTEGER(serial, &der);
    if (der_len < 3 || der[0] != 0x02 || der[1] != (u_char) (der_len - 2)) {
        rc = der_len <= 0 ? NGX_ERROR : NGX_DECLINED;
        goto done;
    }
    p = der + 2;
    slen = (size_t) der_len - 2;

    out->len = ngx_autocert_ari_certid(out->data, capacity,
                   ASN1_STRING_get0_data(akid->keyid),
                   (size_t) ASN1_STRING_length(akid->keyid), p, slen);
    rc = out->len != 0 ? NGX_OK : NGX_DECLINED;

done:

    OPENSSL_free(der);
    AUTHORITY_KEYID_free(akid);
    ERR_clear_error();
    return rc;
}


/* The end of the leaf's path in *out, and the leaf itself in `info`, which can
 * be NULL. */
static ngx_int_t
ngx_http_autocert_leaf_info(X509 *leaf, STACK_OF(X509) *chain, time_t *out,
    ngx_http_autocert_leaf_info_t *info)
{
    time_t            leaf_na;
    EVP_PKEY         *pk;
    ngx_int_t         rc;
    const ASN1_TIME  *before, *after;

    /* Clients need the whole path, so it ends with its first certificate. */
    rc = ngx_http_autocert_path_validity(leaf, chain, &before, &after);
    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_http_autocert_asn1_time(X509_get0_notAfter(leaf), &leaf_na);
    if (rc == NGX_OK) {
        rc = ngx_http_autocert_asn1_time(after, out);
    }

    if (rc == NGX_OK && info != NULL) {
        pk = X509_get0_pubkey(leaf);
        info->key_id = (pk != NULL) ? EVP_PKEY_base_id(pk) : EVP_PKEY_NONE;
        info->not_after = leaf_na;

        /* X509_cmp_current_time() allocates: without memory it would say that
         * a certificate in use has not started yet. */
        if (ngx_http_autocert_asn1_time(X509_get0_notBefore(leaf),
                                        &info->not_before)
            == NGX_OK)
        {
            info->started = info->not_before <= time(NULL);

        } else {
            info->not_before = 0;
            info->started = 0;
        }
    }

    return rc;
}


ngx_int_t
ngx_http_autocert_chain_not_after(const ngx_str_t *pem, time_t *out,
    ngx_http_autocert_leaf_info_t *info)
{
    BIO             *bio;
    X509            *leaf = NULL;
    ngx_int_t        rc = NGX_ERROR;
    STACK_OF(X509)  *chain = NULL;

    ERR_clear_error();
    errno = 0;

    bio = BIO_new_mem_buf(pem->data, (int) pem->len);
    if (bio == NULL) {
        goto done;
    }

    leaf = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                             NULL);
    if (leaf == NULL) {
        rc = ngx_http_autocert_openssl_error_transient(errno)
                 ? NGX_ERROR : NGX_ABORT;
        goto done;
    }

    chain = sk_X509_new_null();
    if (chain == NULL || ngx_http_autocert_cert_decoded(leaf) != NGX_OK) {
        goto done;
    }

    rc = ngx_http_autocert_read_intermediates(bio, chain);
    if (rc == NGX_OK) {
        rc = ngx_http_autocert_leaf_info(leaf, chain, out, info);
    }

done:

    sk_X509_pop_free(chain, X509_free);
    X509_free(leaf);
    BIO_free(bio);
    ERR_clear_error();
    return rc;
}


/*
 * The whole chain is read at once and every certificate in it must parse, as
 * serving requires. `reuse` adds the checks for a retained cert.
 */
static ngx_int_t
ngx_http_autocert_cert_check(ngx_pool_t *pool, ngx_uint_t reuse,
    const char *path, time_t *out,
    ngx_http_autocert_leaf_info_t *info, const ngx_str_t *verify_name,
    const char *key_path, const ngx_str_t *anchor, ngx_str_t *certid,
    ngx_log_t *log)
{
    int                  fd;
    BIO                 *bio;
    X509                *leaf;
    ngx_int_t            rc;
    ngx_str_t            pem = ngx_null_string;
    STACK_OF(X509)      *chain;
    ngx_autocert_stat_t  st;

    /* Pin every ancestor and the final leaf; O_NOFOLLOW on open(path) alone
     * would still traverse a symlink in the store's parent chain. */
    fd = ngx_autocert_open_file_path(path, O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return NGX_DECLINED;            /* no cert stored yet */
        }
        if (errno == ELOOP || errno == ENXIO) {
            return NGX_ABORT;               /* symlinked or a socket */
        }
        if (!reuse && (errno == EACCES || errno == EPERM)
            && ngx_http_autocert_chain_refused(path))
        {
            if (key_path != NULL) {     /* not on every metrics scrape */
                ngx_log_error(NGX_LOG_ERR, log, 0,
                              "autocert: stored fullchain \"%s\" is not "
                              "readable", path);
            }
            return NGX_ABORT;
        }
        return NGX_ERROR;           /* descriptor pressure, ... */
    }

    if (ngx_autocert_fstat(fd, &st) == -1) {
        (void) ngx_autocert_close(fd);
        return NGX_ERROR;
    }
    if (!S_ISREG(st.st_mode)) {
        (void) ngx_autocert_close(fd);
        return NGX_ABORT;           /* serving refuses it too */
    }

    rc = ngx_http_autocert_read_pem(pool, fd, st.st_size, &pem);
    (void) ngx_autocert_close(fd);
    if (rc != NGX_OK) {
        return rc;
    }

    bio = BIO_new_mem_buf(pem.data, (int) pem.len);
    if (bio == NULL) {
        return NGX_ERROR;
    }

    ERR_clear_error();
    errno = 0;
    leaf = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb,
                             NULL);
    if (leaf == NULL) {
        rc = ngx_http_autocert_openssl_error_transient(errno)
                 ? NGX_ERROR : NGX_ABORT;

        BIO_free(bio);
        return rc;
    }

    chain = sk_X509_new_null();
    if (chain == NULL || ngx_http_autocert_cert_decoded(leaf) != NGX_OK) {
        rc = NGX_ERROR;
    } else if (reuse) {
        rc = ngx_http_autocert_verify_reuse_chain(bio, leaf, chain, anchor,
                                                  log);
    } else {
        rc = ngx_http_autocert_read_intermediates(bio, chain);
    }
    BIO_free(bio);
    if (rc != NGX_OK) {
        goto done;
    }

    /*
     * Identity check (M2): the freshness path selects the file by name+keytype,
     * but a wrong-domain leaf with the right key family and an unexpired
     * notAfter would otherwise read as fresh while serve.c's X509_check_host
     * rejects it — wedging the vhost with no working cert until expiry. When
     * the caller passes a verify_name, require the stored leaf to actually
     * cover it; a mismatch is reported as NGX_ABORT so the caller reissues
     * (distinct from "no cert" so it can be logged accurately). A wildcard
     * verify_name needs the wildcard SAN itself, as at publication: a concrete
     * probe label would also accept a leaf for that one host. An IP
     * verify_name is checked against the leaf's iPAddress SAN. All three go
     * through ngx_autocert_cert_check. An allocation failure in there is no
     * verdict on the leaf: NGX_ERROR, so the caller retries the read instead
     * of ordering a replacement.
     */
    if (verify_name != NULL && verify_name->len != 0) {
        int        cmp;
        ngx_int_t  transient;

        ERR_clear_error();
        errno = 0;
        cmp = ngx_autocert_cert_check(leaf, verify_name);
        transient = ngx_http_autocert_openssl_error_transient(
                        errno == ENOMEM ? errno : 0);
        if (transient || cmp != 1) {
            rc = transient ? NGX_ERROR : NGX_ABORT;
            goto done;
        }
    }

    /*
     * Pair check: the stored private key must actually match this leaf.
     * NGX_ABORT here has the same "caller reissues" contract as the identity
     * check above. NGX_ERROR from the pair check itself means the open failed
     * transiently (not a torn pair) -- propagate it so the driver backs off
     * rather than issuing based on the chain's expiry alone. Runs after the
     * identity check so a
     * wrong-domain leaf is still reported as such, and only when the caller
     * asks (key_path non-NULL).
     */
    if (key_path != NULL) {
        rc = ngx_http_autocert_key_pairs_with(key_path, leaf, pool, log);
        if (rc != NGX_OK) {
            goto done;
        }
    }

    rc = ngx_http_autocert_leaf_info(leaf, chain, out, info);

    if (rc == NGX_OK && certid != NULL) {
        (void) ngx_http_autocert_leaf_certid(leaf, certid);
    }

done:

    sk_X509_pop_free(chain, X509_free);
    X509_free(leaf);
    ERR_clear_error();
    return rc;
}


ngx_int_t
ngx_http_autocert_cert_not_after(const char *path, time_t *out,
    ngx_http_autocert_leaf_info_t *info, const ngx_str_t *verify_name,
    const char *key_path, ngx_log_t *log)
{
    return ngx_http_autocert_cert_renewal_info(path, out, info, verify_name,
                                               key_path, NULL, log);
}


ngx_int_t
ngx_http_autocert_cert_renewal_info(const char *path, time_t *out,
    ngx_http_autocert_leaf_info_t *info, const ngx_str_t *verify_name,
    const char *key_path, ngx_str_t *certid, ngx_log_t *log)
{
    ngx_int_t    rc;
    ngx_pool_t  *pool;

    pool = ngx_create_pool(NGX_MIN_POOL_SIZE, log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    rc = ngx_http_autocert_cert_check(pool, 0, path, out, info, verify_name,
                                      key_path, NULL, certid, log);
    ngx_destroy_pool(pool);

    return rc;
}


ngx_int_t
ngx_http_autocert_reuse_cert_not_after(ngx_pool_t *pool, const char *path,
    time_t *out, ngx_http_autocert_leaf_info_t *info,
    const ngx_str_t *verify_name, const char *key_path,
    const ngx_str_t *anchor, ngx_log_t *log)
{
    return ngx_http_autocert_cert_check(pool, 1, path, out, info, verify_name,
                                        key_path, anchor, NULL, log);
}
