/*
 * Unit tests for ngx_http_autocert_crypto (M3).
 *
 * Standalone harness: links the crypto translation unit against an nginx build
 * tree (for ngx_pool / ngx_str / ngx_base64) plus OpenSSL. Verifies:
 *   - base64url round-trip + known vectors (RFC 4648 / JOSE no-padding)
 *   - fixed P-256 key → canonical JWK and RFC 7638 thumbprint (locked vector,
 *     cross-checked against the openssl CLI)
 *   - JWK member order is the RFC 7638 canonical {crv,kty,x,y}
 *   - generated keys (P-256 and P-384) produce a JWS whose ECDSA R||S
 *     signature verifies against the public key and matches the curve's alg
 *   - ML-DSA-65 (RFC 9964): AKP JWK and the Appendix A thumbprint KAT, raw
 *     3309-byte pure ML-DSA JWS signature, ML-DSA-44/87 rejected. The JWS is
 *     also written out for run.sh to verify with the openssl CLI.
 *
 * Exit 0 = all pass; non-zero on first failure (prints which).
 *
 * Driven from the CI build-test workflow once an nginx tree is present.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "../../../src/ngx_http_autocert_crypto.h"

#include <openssl/ecdsa.h>
#include <openssl/sha.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/rsa.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>


/* Locked P-256 vector (see tests/unit/vec_p256_p8.pem; derived via openssl CLI). */
static const char *VEC_P256_PEM =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgCiiqnUnKUr9CM7ky\n"
    "tL3XPlXXrm5/yX9Ra0S+A+61kQChRANCAATOPC4hvOpIersqqDf4KBwAwcMDJdVY\n"
    "8B7ypOJn7YXtX0qfHOo+M8nVgehsMNagM9ucpfcsFZvKLnQSuEzcWxu4\n"
    "-----END PRIVATE KEY-----\n";

static const char *VEC_P256_JWK =
    "{\"crv\":\"P-256\",\"kty\":\"EC\","
    "\"x\":\"zjwuIbzqSHq7Kqg3-CgcAMHDAyXVWPAe8qTiZ-2F7V8\","
    "\"y\":\"Sp8c6j4zydWB6Gww1qAz25yl9ywVm8oudBK4TNxbG7g\"}";

static const char *VEC_P256_THUMB =
    "gnTD3ejYaoM85Ny1R7N27cQZUxVlGCgTreiBm94DP6Y";

/*
 * RFC 9964 Appendix A: ML-DSA-65 key from the all-zero 32-byte seed, as a
 * seed-only PKCS#8 PEM (openssl genpkey -algorithm ML-DSA-65 -pkeyopt
 * hexseed:00..00 -provparam ml-dsa.output_formats=seed-only). The 44 and 87
 * keys use the same seed and are negative controls.
 */
static const char *VEC_MLDSA65_PEM =
    "-----BEGIN PRIVATE KEY-----\n"
    "MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "AAAAAAAA\n"
    "-----END PRIVATE KEY-----\n";

static const char *VEC_MLDSA44_PEM =
    "-----BEGIN PRIVATE KEY-----\n"
    "MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "AAAAAAAA\n"
    "-----END PRIVATE KEY-----\n";

static const char *VEC_MLDSA87_PEM =
    "-----BEGIN PRIVATE KEY-----\n"
    "MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "AAAAAAAA\n"
    "-----END PRIVATE KEY-----\n";

/* RFC 9964 Appendix A, Figure 4: the thumbprint (kid) of that key. */
static const char *VEC_MLDSA65_THUMB =
    "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM";

/* ML-DSA-65 SubjectPublicKeyInfo DER header; the 1952-byte key follows. */
static const u_char MLDSA65_SPKI_HDR[] = {
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00
};

#define MLDSA65_PUB_LEN  1952
#define MLDSA65_SIG_LEN  3309
#define MLDSA65_JWK_PREFIX  "{\"alg\":\"ML-DSA-65\",\"kty\":\"AKP\",\"pub\":\""
/* The same members in a non-canonical order (n4 control). */
#define MLDSA65_JWK_REORDERED \
    "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\""


static int failures;
static ngx_pool_t *pool;
/* Pass a zero-initialised log (log_level 0) so ngx_log_debug*() stay no-ops
 * in --with-debug builds instead of dereferencing a NULL log (segfault). */
static ngx_log_t   test_log;

extern ngx_uint_t  ngx_http_autocert_test_fail_pnalloc;
extern ngx_uint_t  ngx_http_autocert_test_fail_md_ctx_new;
extern ngx_uint_t  ngx_http_autocert_test_short_mldsa_pub;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)

static int
streq(ngx_str_t *s, const char *lit)
{
    return s->len == ngx_strlen(lit)
           && ngx_strncmp(s->data, lit, s->len) == 0;
}

static ngx_str_t
S(const char *lit)
{
    ngx_str_t s;
    s.data = (u_char *) lit;
    s.len = ngx_strlen(lit);
    return s;
}


static void
test_base64url(void)
{
    ngx_str_t  in, enc, dec;

    /* JOSE vectors: no padding, '-'/'_' alphabet. */
    in = S("");        ngx_http_autocert_base64url_encode(pool, &in, &enc);
    CHECK(streq(&enc, ""), "b64url(\"\") == \"\"");

    in = S("f");       ngx_http_autocert_base64url_encode(pool, &in, &enc);
    CHECK(streq(&enc, "Zg"), "b64url(\"f\") == \"Zg\" (no padding)");

    in = S("foobar");  ngx_http_autocert_base64url_encode(pool, &in, &enc);
    CHECK(streq(&enc, "Zm9vYmFy"), "b64url(\"foobar\") == \"Zm9vYmFy\"");

    /* A value that exercises both '+'→'-' and '/'→'_' remapping. */
    in = S("\xfb\xff\xbf"); ngx_http_autocert_base64url_encode(pool, &in, &enc);
    CHECK(streq(&enc, "-_-_"), "b64url(0xfbffbf) == \"-_-_\"");

    /* Round-trip back to the original bytes. */
    ngx_http_autocert_base64url_decode(pool, &enc, &dec);
    CHECK(dec.len == 3
          && (u_char) dec.data[0] == 0xfb
          && (u_char) dec.data[1] == 0xff
          && (u_char) dec.data[2] == 0xbf,
          "b64url decode round-trip");

    /* Strict contract: padding and out-of-alphabet bytes are rejected. */
    in = S("Zg==");
    CHECK(ngx_http_autocert_base64url_decode(pool, &in, &dec) == NGX_ERROR,
          "b64url decode rejects '=' padding");
    in = S("Zm+9");
    CHECK(ngx_http_autocert_base64url_decode(pool, &in, &dec) == NGX_ERROR,
          "b64url decode rejects non-URL-safe '+'");
}


/* Portable substring search over a possibly non-terminated buffer; avoids
 * needing _GNU_SOURCE for memmem() in this standalone harness. */
static int
buf_has(const u_char *buf, size_t len, const char *needle)
{
    size_t  n = strlen(needle);
    size_t  i;

    if (n > len) {
        return 0;
    }
    for (i = 0; i + n <= len; i++) {
        if (memcmp(buf + i, needle, n) == 0) {
            return 1;
        }
    }
    return 0;
}


/*
 * Key-material wiping (issues.md NIT/Security): private key PEMs and the
 * decoded EAB HMAC secret live in nginx pool/slab memory that is reclaimed by
 * its arena, not zeroed. ngx_http_autocert_cleanse() is what every last-use
 * site calls before that reclamation, so this asserts the ACTUAL bytes are
 * zero afterwards -- not merely that the helper returned.
 *
 * cert_key_pem (the issued certificate's private key, the highest-value
 * buffer) is wiped by exactly this helper in ngx_autocert_order_free(); the
 * order machinery needs a live ACME driver, so the helper is exercised here
 * on a real PKCS#8 key PEM produced by the same key_to_pem() that fills it.
 */
static void
test_cleanse(void)
{
    EVP_PKEY   *pkey;
    ngx_str_t   pem, copy;
    size_t      i, nonzero;
    size_t      saved_len;
    u_char     *saved_data;

    pkey = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P384);
    CHECK(pkey != NULL, "cleanse: keygen");
    if (pkey == NULL) {
        return;
    }

    CHECK(ngx_http_autocert_key_to_pem(pool, pkey, &pem) == NGX_OK,
          "cleanse: key_to_pem");
    ngx_http_autocert_key_free(pkey);

    /* Sanity: the buffer really does hold a private key before the wipe,
     * otherwise an all-zero assertion afterwards would be vacuous. */
    CHECK(pem.len > 100, "cleanse: PEM is non-trivial");
    CHECK(buf_has(pem.data, pem.len, "BEGIN PRIVATE KEY"),
          "cleanse: PEM holds key material before wipe");

    /* The helper clears ->len, so keep the extent to scan afterwards. The
     * pool still owns the allocation, so reading it back is defined. */
    saved_data = pem.data;
    saved_len = pem.len;

    ngx_http_autocert_cleanse(&pem);

    CHECK(pem.len == 0, "cleanse: length cleared");

    nonzero = 0;
    for (i = 0; i < saved_len; i++) {
        if (saved_data[i] != 0) {
            nonzero++;
        }
    }
    CHECK(nonzero == 0, "cleanse: every PEM byte is zero after wipe");
    CHECK(!buf_has(saved_data, saved_len, "BEGIN PRIVATE KEY"),
          "cleanse: PEM header gone after wipe");

    /* Crash-tolerance smoke for the guard clauses (asserts only that these
     * calls do not fault; a NULL/empty ngx_str_t and a second call on an
     * already-wiped buffer are the error paths exercised here, and none of
     * them has an observable effect to assert on). */
    ngx_str_null(&copy);
    ngx_http_autocert_cleanse(&copy);
    ngx_http_autocert_cleanse(NULL);
    ngx_http_autocert_cleanse(&pem);
    CHECK(pem.len == 0, "cleanse: still zero-length after redundant calls");
}


static void
test_base64url_alloc_failure(void)
{
    ngx_str_t  in, out, sentinel;

    in = S("f");
    sentinel = S("base64url sentinel");
    out = sentinel;
    ngx_http_autocert_test_fail_pnalloc = 1;
    CHECK(ngx_http_autocert_base64url_encode(pool, &in, &out) == NGX_ERROR
          && out.data == sentinel.data && out.len == sentinel.len,
          "b64url allocation failure preserves output sentinel");
    ngx_http_autocert_test_fail_pnalloc = 0;
}


/* Compare a byte buffer against a lowercase hex string. */
static int
eq_hex(ngx_str_t *got, const char *hex)
{
    size_t  i;

    if (got->len * 2 != ngx_strlen(hex)) {
        return 0;
    }
    for (i = 0; i < got->len; i++) {
        char  b[3];
        snprintf(b, sizeof(b), "%02x", (unsigned) got->data[i]);
        if (b[0] != hex[2 * i] || b[1] != hex[2 * i + 1]) {
            return 0;
        }
    }
    return 1;
}


/* HMAC-SHA256 (the EAB outer-JWS MAC) against RFC 4231 known-answer vectors,
 * plus the EAB-shaped flow: base64url key -> decode -> HMAC. */
static void
test_hmac_sha256(void)
{
    ngx_str_t  key, msg, mac, b64key, rawkey;
    u_char     k1[20];

    /* RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?" */
    key = S("Jefe");
    msg = S("what do ya want for nothing?");
    CHECK(ngx_http_autocert_hmac_sha256(pool, &key, &msg, &mac) == NGX_OK
          && eq_hex(&mac,
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
          "HMAC-SHA256 RFC 4231 TC2");

    /* RFC 4231 Test Case 1: key = 20 * 0x0b, data="Hi There". */
    ngx_memset(k1, 0x0b, sizeof(k1));
    key.data = k1; key.len = sizeof(k1);
    msg = S("Hi There");
    CHECK(ngx_http_autocert_hmac_sha256(pool, &key, &msg, &mac) == NGX_OK
          && eq_hex(&mac,
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
          "HMAC-SHA256 RFC 4231 TC1");

    /* EAB-shaped: the directive carries a base64url key; build_eab decodes it to
     * raw bytes before HMAC. Feed base64url("Jefe")="SmVmZQ" through that path
     * and confirm it reproduces TC2. */
    b64key = S("SmVmZQ");
    CHECK(ngx_http_autocert_base64url_decode(pool, &b64key, &rawkey) == NGX_OK
          && rawkey.len == 4
          && ngx_strncmp(rawkey.data, "Jefe", 4) == 0,
          "base64url EAB key decodes to raw");
    msg = S("what do ya want for nothing?");
    CHECK(ngx_http_autocert_hmac_sha256(pool, &rawkey, &msg, &mac) == NGX_OK
          && eq_hex(&mac,
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
          "HMAC over base64url-decoded EAB key matches TC2");
}


static void
test_jwk_and_thumbprint(void)
{
    ngx_str_t  pem, jwk, thumb;
    EVP_PKEY  *pkey = NULL;

    pem = S(VEC_P256_PEM);
    CHECK(ngx_http_autocert_key_from_pem(&pem, &pkey) == NGX_OK,
          "load fixed P-256 PEM");
    if (pkey == NULL) {
        return;
    }

    CHECK(ngx_http_autocert_jwk_public(pool, pkey, &jwk) == NGX_OK
          && streq(&jwk, VEC_P256_JWK),
          "canonical JWK matches locked vector (crv,kty,x,y order)");

    CHECK(ngx_http_autocert_jwk_thumbprint(pool, pkey, &thumb) == NGX_OK
          && streq(&thumb, VEC_P256_THUMB),
          "RFC 7638 thumbprint matches locked vector");

    ngx_http_autocert_key_free(pkey);
}


/* Decode base64url-in-JSON value for a given key out of a flattened JWS. */
static ngx_int_t
json_b64_field(ngx_str_t *json, const char *key, ngx_str_t *raw_out)
{
    u_char  *p, *q;
    char     pat[32];
    ngx_str_t b64;

    ngx_sprintf((u_char *) pat, "\"%s\":\"%Z", key);
    p = (u_char *) strstr((char *) json->data, pat);
    if (p == NULL) {
        return NGX_ERROR;
    }
    p += ngx_strlen(pat);
    q = (u_char *) strchr((char *) p, '"');
    if (q == NULL) {
        return NGX_ERROR;
    }

    b64.data = p;
    b64.len = q - p;
    return ngx_http_autocert_base64url_decode(pool, &b64, raw_out);
}


static void
test_jws_sign_verify(ngx_uint_t curve, const char *expect_alg)
{
    EVP_PKEY    *pkey;
    ngx_str_t    prot, payload, jws, prot_raw, pay_raw, sig_raw, signing_input;
    const char  *alg;
    EVP_MD_CTX  *mdctx;
    const EVP_MD *md;
    u_char      *der, *p;
    size_t       derlen, half;
    ECDSA_SIG   *sig;
    BIGNUM      *r, *s;
    int          ok;

    pkey = ngx_http_autocert_key_generate(curve);
    CHECK(pkey != NULL, expect_alg);
    if (pkey == NULL) {
        return;
    }

    alg = ngx_http_autocert_jws_alg(pkey);
    CHECK(alg != NULL && strcmp(alg, expect_alg) == 0,
          "jws_alg matches curve");

    prot = S("{\"alg\":\"X\",\"nonce\":\"abc\",\"url\":\"https://ca/acct\"}");
    payload = S("{\"termsOfServiceAgreed\":true}");

    CHECK(ngx_http_autocert_jws_sign(pool, pkey, &prot, &payload, &jws)
              == NGX_OK,
          "jws_sign produces flattened JSON");

    /* protected/payload decode back to the originals. */
    CHECK(json_b64_field(&jws, "protected", &prot_raw) == NGX_OK
          && prot_raw.len == prot.len
          && ngx_memcmp(prot_raw.data, prot.data, prot.len) == 0,
          "jws protected decodes to input");
    CHECK(json_b64_field(&jws, "payload", &pay_raw) == NGX_OK
          && pay_raw.len == payload.len
          && ngx_memcmp(pay_raw.data, payload.data, payload.len) == 0,
          "jws payload decodes to input");

    /* signature is raw R||S of the right width; rebuild DER and verify. */
    CHECK(json_b64_field(&jws, "signature", &sig_raw) == NGX_OK,
          "jws signature decodes");
    half = sig_raw.len / 2;
    CHECK(sig_raw.len % 2 == 0 && (half == 32 || half == 48),
          "signature is fixed-width R||S");

    /* signing input = protected_b64 . payload_b64 (re-derive from jws). */
    {
        u_char *dot;
        u_char *pb, *yb;
        /* pull the two base64url strings straight out of the JWS text */
        pb = (u_char *) strstr((char *) jws.data, "\"protected\":\"")
             + sizeof("\"protected\":\"") - 1;
        dot = (u_char *) strchr((char *) pb, '"');
        yb = (u_char *) strstr((char *) jws.data, "\"payload\":\"")
             + sizeof("\"payload\":\"") - 1;
        signing_input.len = (dot - pb) + 1
            + ((u_char *) strchr((char *) yb, '"') - yb);
        signing_input.data = ngx_pnalloc(pool, signing_input.len);
        p = ngx_cpymem(signing_input.data, pb, dot - pb);
        *p++ = '.';
        ngx_memcpy(p, yb, (u_char *) strchr((char *) yb, '"') - yb);
    }

    sig = ECDSA_SIG_new();
    r = BN_bin2bn(sig_raw.data, half, NULL);
    s = BN_bin2bn(sig_raw.data + half, half, NULL);
    ECDSA_SIG_set0(sig, r, s);
    derlen = i2d_ECDSA_SIG(sig, NULL);
    der = ngx_pnalloc(pool, derlen);
    p = der;
    i2d_ECDSA_SIG(sig, &p);

    md = (half == 32) ? EVP_sha256() : EVP_sha384();
    mdctx = EVP_MD_CTX_new();
    ok = EVP_DigestVerifyInit(mdctx, NULL, md, NULL, pkey) == 1
         && EVP_DigestVerify(mdctx, der, derlen,
                             signing_input.data, signing_input.len) == 1;
    CHECK(ok, "JWS R||S signature verifies against public key");

    EVP_MD_CTX_free(mdctx);
    ECDSA_SIG_free(sig);
    ngx_http_autocert_key_free(pkey);
}


static void
test_jws_mdctx_alloc_failure(void)
{
    EVP_PKEY  *pkey;
    ngx_str_t  protected_json, payload, out, sentinel;

    pkey = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P256);
    CHECK(pkey != NULL, "jws failpoint key generation");
    if (pkey == NULL) {
        return;
    }

    protected_json = S("{\"alg\":\"ES256\"}");
    payload = S("{}");
    sentinel = S("jws sentinel");
    out = sentinel;
    ngx_http_autocert_test_fail_md_ctx_new = 1;
    CHECK(ngx_http_autocert_jws_sign(pool, pkey, &protected_json, &payload,
                                      &out) == NGX_ERROR
          && out.data == sentinel.data && out.len == sentinel.len,
          "jws digest-context failure preserves output sentinel");
    ngx_http_autocert_test_fail_md_ctx_new = 0;
    ngx_http_autocert_key_free(pkey);
}


/* Parse a PEM private key directly, bypassing key_from_pem's type filter. */
static EVP_PKEY *
raw_pem_key(const char *pem)
{
    BIO       *bio;
    EVP_PKEY  *pkey;

    bio = BIO_new_mem_buf(pem, -1);
    if (bio == NULL) {
        return NULL;
    }
    pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return pkey;
}


static int
write_file(const char *path, const u_char *data, size_t len)
{
    FILE  *f;
    int    ok;

    f = fopen(path, "wb");
    if (f == NULL) {
        return 0;
    }
    ok = fwrite(data, 1, len, f) == len;
    return (fclose(f) == 0) && ok;
}


/* Rebuild the JWS signing input (protected_b64 "." payload_b64) from a
 * flattened JWS. */
static ngx_int_t
jws_signing_input(ngx_str_t *jws, ngx_str_t *out)
{
    u_char  *pb, *pe, *yb, *ye, *p, *end;

    /* jws->data is not NUL-terminated: every scan is bounded by jws->len. */
    end = jws->data + jws->len;
    pb = ngx_strnstr(jws->data, "\"protected\":\"", jws->len);
    yb = ngx_strnstr(jws->data, "\"payload\":\"", jws->len);
    if (pb == NULL || yb == NULL) {
        return NGX_ERROR;
    }
    pb += sizeof("\"protected\":\"") - 1;
    yb += sizeof("\"payload\":\"") - 1;
    pe = ngx_strlchr(pb, end, '"');
    ye = ngx_strlchr(yb, end, '"');
    if (pe == NULL || ye == NULL) {
        return NGX_ERROR;
    }

    out->len = (pe - pb) + 1 + (ye - yb);
    out->data = ngx_pnalloc(pool, out->len);
    if (out->data == NULL) {
        return NGX_ERROR;
    }
    p = ngx_cpymem(out->data, pb, pe - pb);
    *p++ = '.';
    ngx_memcpy(p, yb, ye - yb);
    return NGX_OK;
}


/* Pure ML-DSA verify with an empty context, as RFC 9964 s5 requires. */
static int
mldsa_verify(EVP_PKEY *pkey, ngx_str_t *sig, ngx_str_t *msg)
{
    EVP_MD_CTX  *mdctx;
    int          ok;

    mdctx = EVP_MD_CTX_new();
    if (mdctx == NULL) {
        return 0;
    }
    ok = EVP_DigestVerifyInit(mdctx, NULL, NULL, NULL, pkey) == 1
         && EVP_DigestVerify(mdctx, sig->data, sig->len,
                             msg->data, msg->len) == 1;
    EVP_MD_CTX_free(mdctx);
    return ok;
}


/* RFC 9964: AKP JWK, Appendix A thumbprint KAT and canonical member order. */
static void
test_mldsa65_jwk(EVP_PKEY *pkey)
{
    ngx_str_t  jwk, thumb, b64, pub, digest, enc;
    u_char     md[SHA256_DIGEST_LENGTH], *spki, *p;
    size_t     plen;
    int        spki_len;

    ngx_str_null(&jwk);

    CHECK(ngx_http_autocert_jwk_thumbprint(pool, pkey, &thumb) == NGX_OK
          && streq(&thumb, VEC_MLDSA65_THUMB),
          "ML-DSA-65 thumbprint matches RFC 9964 Appendix A KAT");

    CHECK(ngx_http_autocert_jwk_public(pool, pkey, &jwk) == NGX_OK,
          "ML-DSA-65 jwk_public succeeds");
    if (jwk.data == NULL) {
        return;
    }

    plen = sizeof(MLDSA65_JWK_PREFIX) - 1;
    CHECK(jwk.len == plen + 2603 + 2
          && ngx_strncmp(jwk.data, MLDSA65_JWK_PREFIX, plen) == 0
          && jwk.data[jwk.len - 2] == '"' && jwk.data[jwk.len - 1] == '}',
          "ML-DSA-65 JWK is exactly {alg,kty,pub} in canonical order");
    CHECK(ngx_strlchr(jwk.data, jwk.data + jwk.len, ' ') == NULL
          && ngx_strnstr(jwk.data, "priv", jwk.len) == NULL
          && ngx_strnstr(jwk.data, "crv", jwk.len) == NULL,
          "ML-DSA-65 JWK has no whitespace, priv or EC members");

    /* pub is the raw key: equal to the SPKI payload OpenSSL encodes. */
    b64.data = jwk.data + plen;
    b64.len = jwk.len - plen - 2;
    spki = NULL;
    spki_len = i2d_PUBKEY(pkey, &spki);
    CHECK(ngx_http_autocert_base64url_decode(pool, &b64, &pub) == NGX_OK
          && pub.len == MLDSA65_PUB_LEN
          && spki_len == (int) (sizeof(MLDSA65_SPKI_HDR) + MLDSA65_PUB_LEN)
          && memcmp(spki, MLDSA65_SPKI_HDR, sizeof(MLDSA65_SPKI_HDR)) == 0
          && memcmp(spki + sizeof(MLDSA65_SPKI_HDR), pub.data,
                    MLDSA65_PUB_LEN) == 0,
          "ML-DSA-65 JWK pub is the 1952-byte raw public key");
    OPENSSL_free(spki);

    /* n4: the same members in another order hash to a different value, so
     * the KAT pins the canonical order. */
    digest.len = sizeof(MLDSA65_JWK_REORDERED) - 1 + b64.len + 2;
    digest.data = ngx_pnalloc(pool, digest.len);
    if (digest.data != NULL) {
        p = ngx_cpymem(digest.data, MLDSA65_JWK_REORDERED,
                       sizeof(MLDSA65_JWK_REORDERED) - 1);
        p = ngx_cpymem(p, b64.data, b64.len);
        *p++ = '"';
        *p = '}';
        SHA256(digest.data, digest.len, md);
        digest.data = md;
        digest.len = sizeof(md);
        CHECK(ngx_http_autocert_base64url_encode(pool, &digest, &enc) == NGX_OK
              && !streq(&enc, VEC_MLDSA65_THUMB),
              "reordered ML-DSA-65 JWK members do not match the KAT");
    }
}


/* Pure ML-DSA-65 JWS; artifacts go to the cwd for run.sh's CLI verify. */
static void
test_mldsa65_jws(EVP_PKEY *pkey)
{
    ngx_str_t    prot, payload, jws, prot_raw, pay_raw, sig, tbs, jwk, pub;
    ngx_str_t    b64;
    const char  *alg;
    u_char      *spki;
    size_t       plen;

    ngx_str_null(&jws);
    ngx_str_null(&jwk);
    ngx_str_null(&sig);
    ngx_str_null(&tbs);
    ngx_str_null(&pub);

    alg = ngx_http_autocert_jws_alg(pkey);
    CHECK(alg != NULL && strcmp(alg, "ML-DSA-65") == 0,
          "jws_alg(ML-DSA-65 key) == \"ML-DSA-65\"");

    prot = S("{\"alg\":\"ML-DSA-65\",\"nonce\":\"abc\","
             "\"url\":\"https://ca/acct\"}");
    payload = S("{\"termsOfServiceAgreed\":true}");
    CHECK(ngx_http_autocert_jws_sign(pool, pkey, &prot, &payload, &jws)
              == NGX_OK,
          "ML-DSA-65 jws_sign produces flattened JSON");
    if (jws.data == NULL) {
        return;
    }

    CHECK(json_b64_field(&jws, "protected", &prot_raw) == NGX_OK
          && prot_raw.len == prot.len
          && ngx_memcmp(prot_raw.data, prot.data, prot.len) == 0
          && json_b64_field(&jws, "payload", &pay_raw) == NGX_OK
          && pay_raw.len == payload.len
          && ngx_memcmp(pay_raw.data, payload.data, payload.len) == 0,
          "ML-DSA-65 jws protected/payload decode to input");
    CHECK(json_b64_field(&jws, "signature", &sig) == NGX_OK
          && sig.len == MLDSA65_SIG_LEN,
          "ML-DSA-65 signature is the raw 3309-byte value");
    CHECK(jws_signing_input(&jws, &tbs) == NGX_OK,
          "ML-DSA-65 signing input rebuilt");
    if (sig.len != MLDSA65_SIG_LEN || tbs.data == NULL) {
        return;
    }

    CHECK(mldsa_verify(pkey, &sig, &tbs),
          "ML-DSA-65 JWS verifies (pure, empty context)");
    sig.data[sig.len / 2] ^= 0x01;
    CHECK(!mldsa_verify(pkey, &sig, &tbs),
          "ML-DSA-65 JWS with a flipped byte fails to verify");
    sig.data[sig.len / 2] ^= 0x01;

    /* The CLI verifier gets SPKI = fixed header || the JWK pub, so it checks
     * the JWK this module would send, not OpenSSL's own encoding. */
    CHECK(ngx_http_autocert_jwk_public(pool, pkey, &jwk) == NGX_OK,
          "ML-DSA-65 JWK for the CLI verify");
    plen = sizeof(MLDSA65_JWK_PREFIX) - 1;
    if (jwk.len < plen + 2) {
        return;
    }
    b64.data = jwk.data + plen;
    b64.len = jwk.len - plen - 2;
    spki = ngx_pnalloc(pool, sizeof(MLDSA65_SPKI_HDR) + MLDSA65_PUB_LEN);
    CHECK(spki != NULL
          && ngx_http_autocert_base64url_decode(pool, &b64, &pub) == NGX_OK
          && pub.len == MLDSA65_PUB_LEN,
          "ML-DSA-65 JWK pub decodes for the CLI verify");
    if (spki == NULL || pub.len != MLDSA65_PUB_LEN) {
        return;
    }
    ngx_memcpy(spki, MLDSA65_SPKI_HDR, sizeof(MLDSA65_SPKI_HDR));
    ngx_memcpy(spki + sizeof(MLDSA65_SPKI_HDR), pub.data, pub.len);

    CHECK(write_file("mldsa65-jws.spki.der", spki,
                     sizeof(MLDSA65_SPKI_HDR) + MLDSA65_PUB_LEN)
          && write_file("mldsa65-jws.tbs", tbs.data, tbs.len)
          && write_file("mldsa65-jws.sig", sig.data, sig.len),
          "ML-DSA-65 JWS artifacts written for the CLI verify");
}


/* A rejected key must not leave its parse error for a later SSL call. */
static void
test_key_from_pem_error_queue(void)
{
    EVP_PKEY   *out = NULL;
    ngx_str_t   pem;

    pem = S("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
    ERR_clear_error();
    CHECK(ngx_http_autocert_key_from_pem(&pem, &out) == NGX_ERROR
          && out == NULL, "key_from_pem rejects an unparsable key");
    CHECK(ERR_peek_error() == 0,
          "key_from_pem leaves the OpenSSL error queue empty");
}


/* n2: ML-DSA-44/87 are not admitted anywhere in the JOSE primitives. */
static void
test_mldsa_other_sets(const char *pem, const char *name)
{
    EVP_PKEY   *pkey, *out;
    ngx_str_t   s, jwk, thumb, jws, prot, payload, sentinel;
    char        msg[96];

    s = S(pem);
    out = NULL;
    (void) snprintf(msg, sizeof(msg), "key_from_pem rejects %s", name);
    CHECK(ngx_http_autocert_key_from_pem(&s, &out) == NGX_ERROR
          && out == NULL, msg);

    pkey = raw_pem_key(pem);
    (void) snprintf(msg, sizeof(msg), "parse %s control key", name);
    CHECK(pkey != NULL, msg);
    if (pkey == NULL) {
        return;
    }

    sentinel = S("mldsa sentinel");
    jwk = sentinel;
    thumb = sentinel;
    jws = sentinel;
    prot = S("{\"alg\":\"ML-DSA-65\"}");
    payload = S("{}");
    (void) snprintf(msg, sizeof(msg), "jwk/thumbprint/alg/sign reject %s",
                    name);
    CHECK(ngx_http_autocert_jwk_public(pool, pkey, &jwk) == NGX_ERROR
          && jwk.data == sentinel.data
          && ngx_http_autocert_jwk_thumbprint(pool, pkey, &thumb) == NGX_ERROR
          && thumb.data == sentinel.data
          && ngx_http_autocert_jws_alg(pkey) == NULL
          && ngx_http_autocert_jws_sign(pool, pkey, &prot, &payload, &jws)
             == NGX_ERROR
          && jws.data == sentinel.data,
          msg);
    EVP_PKEY_free(pkey);
}


/* The table row, key and CSR of one leaf parameter set. */
static void
test_mldsa_leaf(const char *name, unsigned bit, unsigned scheme)
{
    const ngx_autocert_mldsa_t  *alg;
    ngx_autocert_tls_caps_t      caps;
    const unsigned char         *p;
    EVP_PKEY                    *pkey, *pub;
    X509_REQ                    *req;
    ngx_str_t                    domain, csr;
    char                         msg[96];

    alg = ngx_autocert_mldsa_by_name((const u_char *) name, strlen(name));
    (void) snprintf(msg, sizeof(msg), "%s has its own table row", name);
    CHECK(alg != NULL && strcmp(alg->name, name) == 0 && alg->bit == bit
          && alg->scheme == scheme, msg);
    if (alg == NULL) {
        return;
    }

    ngx_memzero(&caps, sizeof(caps));
    caps.mldsa = (NGX_AUTOCERT_MLDSA_44 | NGX_AUTOCERT_MLDSA_65
                  | NGX_AUTOCERT_MLDSA_87) & ~bit;
    (void) snprintf(msg, sizeof(msg), "no %s key without its capability",
                    name);
    CHECK(ngx_http_autocert_mldsa_key_generate(NULL, NULL, &caps, alg) == NULL,
          msg);

    caps.mldsa = bit;
    pkey = ngx_http_autocert_mldsa_key_generate(NULL, NULL, &caps, alg);
    (void) snprintf(msg, sizeof(msg), "generated leaf key is %s", name);
    CHECK(pkey != NULL && EVP_PKEY_is_a(pkey, name)
          && ngx_autocert_mldsa_by_key(pkey) == alg, msg);
    if (pkey == NULL) {
        return;
    }

    domain = S("leaf.example.test");
    csr = (ngx_str_t) ngx_null_string;
    (void) snprintf(msg, sizeof(msg), "%s CSR carries and is signed by its key",
                    name);
    CHECK(ngx_http_autocert_mldsa_csr_der(pool, NULL, NULL, pkey, &domain, &csr)
          == NGX_OK, "ML-DSA CSR is built");
    p = csr.data;
    req = p != NULL ? d2i_X509_REQ(NULL, &p, (long) csr.len) : NULL;
    pub = req != NULL ? X509_REQ_get0_pubkey(req) : NULL;
    CHECK(pub != NULL && p == csr.data + csr.len && EVP_PKEY_is_a(pub, name)
          && EVP_PKEY_eq(pub, pkey) == 1 && X509_REQ_verify(req, pub) == 1,
          msg);
    X509_REQ_free(req);
    ngx_http_autocert_key_free(pkey);
}


/* What no leaf may use: ML-DSA-87, a classical key, an inexact name. */
static void
test_mldsa_leaf_refused(void)
{
    static const char *const  names[] = {
        "ML-DSA-87", "ml-dsa-44", "ml-dsa-65", "ML-DSA-4", "ML-DSA-655",
        "MLDSA44", ""
    };
    ngx_autocert_tls_caps_t   caps;
    EVP_PKEY                 *pkey;
    ngx_str_t                 domain, csr, sentinel;
    char                      msg[96];
    size_t                    i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        (void) snprintf(msg, sizeof(msg), "leaf algorithm \"%s\" is refused",
                        names[i]);
        CHECK(ngx_autocert_mldsa_by_name((const u_char *) names[i],
                                         strlen(names[i])) == NULL, msg);
    }

    ngx_memzero(&caps, sizeof(caps));
    caps.mldsa = NGX_AUTOCERT_MLDSA_87;
    CHECK(ngx_http_autocert_mldsa_key_generate(NULL, NULL, &caps, NULL) == NULL,
          "no leaf key without an algorithm");

    domain = S("leaf.example.test");
    sentinel = S("unpublished");
    csr = sentinel;
    pkey = raw_pem_key(VEC_MLDSA87_PEM);
    CHECK(pkey != NULL && ngx_autocert_mldsa_by_key(pkey) == NULL
          && ngx_http_autocert_mldsa_csr_der(pool, NULL, NULL, pkey, &domain,
                                             &csr) == NGX_ERROR
          && csr.data == sentinel.data,
          "ML-DSA-87 leaf key and CSR are refused");
    EVP_PKEY_free(pkey);

    pkey = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P256);
    CHECK(pkey != NULL && ngx_autocert_mldsa_by_key(pkey) == NULL
          && ngx_http_autocert_mldsa_csr_der(pool, NULL, NULL, pkey, &domain,
                                             &csr) == NGX_ERROR
          && csr.data == sentinel.data, "P-256 key is no ML-DSA leaf key");
    ngx_http_autocert_key_free(pkey);
    CHECK(ngx_autocert_mldsa_by_key(NULL) == NULL, "no key has no algorithm");
    ERR_clear_error();
}


static void
test_mldsa65(void)
{
    EVP_PKEY   *pkey, *raw, *again;
    ngx_str_t   pem, jwk, thumb, sentinel, out_pem;

    if (OpenSSL_version_num() < 0x30500000L) {
        (void) fprintf(stderr,
                       "skip: ML-DSA tests need OpenSSL >= 3.5, have %s\n",
                       OpenSSL_version(OPENSSL_VERSION));
        return;
    }

    pem = S(VEC_MLDSA65_PEM);
    pkey = NULL;
    CHECK(ngx_http_autocert_key_from_pem(&pem, &pkey) == NGX_OK
          && pkey != NULL,
          "key_from_pem admits the ML-DSA-65 KAT key");
    if (pkey == NULL) {
        return;
    }
    CHECK(ngx_http_autocert_key_curve_name(pkey) == NULL,
          "key_curve_name(ML-DSA-65 key) is NULL");

    test_mldsa65_jwk(pkey);
    test_mldsa65_jws(pkey);

    /* key_to_pem output (OpenSSL's default ML-DSA PKCS#8) loads back to the
     * same key. */
    again = NULL;
    ngx_str_null(&out_pem);
    CHECK(ngx_http_autocert_key_to_pem(pool, pkey, &out_pem) == NGX_OK
          && ngx_http_autocert_key_from_pem(&out_pem, &again) == NGX_OK
          && ngx_http_autocert_jwk_thumbprint(pool, again, &thumb) == NGX_OK
          && streq(&thumb, VEC_MLDSA65_THUMB),
          "ML-DSA-65 key_to_pem round-trips through key_from_pem");
    ngx_http_autocert_cleanse(&out_pem);
    ngx_http_autocert_key_free(again);
    ngx_http_autocert_key_free(pkey);

    /* n3: a public key shorter than 1952 bytes is rejected at load and when
     * building the JWK, and no output is published. */
    raw = raw_pem_key(VEC_MLDSA65_PEM);
    CHECK(raw != NULL, "parse ML-DSA-65 key for the short-pub control");
    ngx_http_autocert_test_short_mldsa_pub = 1;
    pkey = NULL;
    CHECK(ngx_http_autocert_key_from_pem(&pem, &pkey) == NGX_ERROR
          && pkey == NULL,
          "key_from_pem rejects a truncated ML-DSA-65 pub");
    sentinel = S("short pub sentinel");
    jwk = sentinel;
    thumb = sentinel;
    CHECK(raw != NULL
          && ngx_http_autocert_jwk_public(pool, raw, &jwk) == NGX_ERROR
          && jwk.data == sentinel.data && jwk.len == sentinel.len
          && ngx_http_autocert_jwk_thumbprint(pool, raw, &thumb) == NGX_ERROR
          && thumb.data == sentinel.data,
          "jwk_public/thumbprint reject a truncated ML-DSA-65 pub");
    ngx_http_autocert_test_short_mldsa_pub = 0;
    EVP_PKEY_free(raw);

    test_mldsa_other_sets(VEC_MLDSA44_PEM, "ML-DSA-44");
    test_mldsa_other_sets(VEC_MLDSA87_PEM, "ML-DSA-87");
    test_mldsa_leaf("ML-DSA-44", NGX_AUTOCERT_MLDSA_44, 0x0904);
    test_mldsa_leaf("ML-DSA-65", NGX_AUTOCERT_MLDSA_65, 0x0905);
    test_mldsa_leaf_refused();
}


/* Minimal ngx_log stub so the crypto TU links without the full nginx core. */
volatile ngx_cycle_t  *ngx_cycle;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) err; (void) fmt;
}


/*
 * Generate a key on `curve`, build a CSR for `domain`, then parse the DER back
 * and verify: it is a valid PKCS#10, its signature verifies under its own
 * public key, and its subjectAltName lists exactly the domain.
 */
static void
test_csr(ngx_uint_t curve, const char *domain)
{
    EVP_PKEY                  *pkey;
    ngx_str_t                  dom, der = ngx_null_string;
    const unsigned char       *dp;
    X509_REQ                  *req;
    EVP_PKEY                  *reqpub;
    GENERAL_NAMES             *gns;
    int                        found, i;

    pkey = ngx_http_autocert_key_generate(curve);
    CHECK(pkey != NULL, "csr: key generate");
    if (pkey == NULL) {
        return;
    }

    dom = S(domain);
    CHECK(ngx_http_autocert_csr_der(pool, pkey, &dom, &der) == NGX_OK
          && der.len > 0,
          "csr: DER produced");
    if (der.len == 0) {
        ngx_http_autocert_key_free(pkey);
        return;
    }

    dp = der.data;
    req = d2i_X509_REQ(NULL, &dp, (long) der.len);
    CHECK(req != NULL, "csr: DER parses as X509_REQ");
    if (req == NULL) {
        ngx_http_autocert_key_free(pkey);
        return;
    }

    reqpub = X509_REQ_get_pubkey(req);
    CHECK(reqpub != NULL && X509_REQ_verify(req, reqpub) == 1,
          "csr: self-signature verifies");

    /* subjectAltName carries exactly the domain as a DNS name. */
    found = 0;
    {
        STACK_OF(X509_EXTENSION)  *exts = X509_REQ_get_extensions(req);

        gns = X509V3_get_d2i(exts, NID_subject_alt_name, NULL, NULL);
        if (exts != NULL) {
            sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
        }
    }
    if (gns != NULL) {
        for (i = 0; i < sk_GENERAL_NAME_num(gns); i++) {
            GENERAL_NAME  *gn = sk_GENERAL_NAME_value(gns, i);
            if (gn->type == GEN_DNS) {
                ASN1_IA5STRING  *ia5 = gn->d.dNSName;
                if ((size_t) ASN1_STRING_length(ia5) == dom.len
                    && memcmp(ASN1_STRING_get0_data(ia5), dom.data, dom.len)
                       == 0)
                {
                    found = 1;
                }
            }
        }
        GENERAL_NAMES_free(gns);
    }
    CHECK(found, "csr: SAN lists the domain");

    if (reqpub != NULL) {
        EVP_PKEY_free(reqpub);
    }
    X509_REQ_free(req);
    ngx_http_autocert_key_free(pkey);
}


static void
test_dummy_cert(void)
{
    EVP_PKEY        *pkey;
    X509            *cert;
    const X509_NAME *subject;
    char             common_name[sizeof("localhost")];

    CHECK(ngx_http_autocert_dummy_cert(NULL) == NULL,
          "dummy cert: missing key rejected");
    pkey = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P256);
    CHECK(pkey != NULL, "dummy cert: key generated");
    if (pkey == NULL) {
        return;
    }

    cert = ngx_http_autocert_dummy_cert(pkey);
    CHECK(cert != NULL, "dummy cert: cert built");
    if (cert != NULL) {
        subject = X509_get_subject_name(cert);
        CHECK(subject != NULL
              && X509_NAME_get_text_by_NID(subject, NID_commonName, common_name,
                                          sizeof(common_name))
                 == sizeof(common_name) - 1
              && strcmp(common_name, "localhost") == 0,
              "dummy cert: subject CN is localhost");
        CHECK(subject != NULL
              && X509_NAME_cmp(subject, X509_get_issuer_name(cert)) == 0,
              "dummy cert: issuer matches subject");
        CHECK(X509_verify(cert, pkey) == 1, "dummy cert: signature verifies");
        X509_free(cert);
    }

    ngx_http_autocert_key_free(pkey);
}


/*
 * Build a tls-alpn-01 challenge cert for `domain` with key authorization
 * `keyauth`, then verify: it self-verifies, lists `domain` in its SAN, and
 * carries a CRITICAL id-pe-acmeIdentifier extension whose value is the DER
 * OCTET STRING of SHA-256(keyauth).
 */
static void
test_acme_tls_cert(ngx_uint_t curve, const char *domain, const char *keyauth)
{
    EVP_PKEY          *pkey;
    ngx_str_t          dom, ka;
    X509              *x;
    GENERAL_NAMES     *gns;
    int                found, i, crit;
    unsigned char      expect[SHA256_DIGEST_LENGTH];
    ASN1_OBJECT       *want;

    pkey = ngx_http_autocert_key_generate(curve);
    CHECK(pkey != NULL, "acme-tls: key generate");
    if (pkey == NULL) {
        return;
    }

    dom = S(domain);
    ka = S(keyauth);
    x = ngx_http_autocert_acme_tls_cert(pkey, &dom, &ka);
    CHECK(x != NULL, "acme-tls: cert built");
    if (x == NULL) {
        ngx_http_autocert_key_free(pkey);
        return;
    }

    CHECK(X509_verify(x, pkey) == 1, "acme-tls: self-signature verifies");
    CHECK(X509_NAME_entry_count(X509_get_subject_name(x)) == 0
          && X509_NAME_cmp(X509_get_subject_name(x),
                           X509_get_issuer_name(x)) == 0,
          "acme-tls: subject and issuer are matching empty names");

    /* SAN lists exactly the domain. */
    found = 0;
    gns = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
    if (gns != NULL) {
        for (i = 0; i < sk_GENERAL_NAME_num(gns); i++) {
            GENERAL_NAME  *gn = sk_GENERAL_NAME_value(gns, i);
            if (gn->type == GEN_DNS) {
                ASN1_IA5STRING  *ia5 = gn->d.dNSName;
                if ((size_t) ASN1_STRING_length(ia5) == dom.len
                    && memcmp(ASN1_STRING_get0_data(ia5), dom.data, dom.len)
                       == 0)
                {
                    found = 1;
                }
            }
        }
        GENERAL_NAMES_free(gns);
    }
    CHECK(found, "acme-tls: SAN lists the domain");

    /* critical id-pe-acmeIdentifier extension == OCTET STRING of SHA256(keyauth) */
    SHA256((const unsigned char *) keyauth, strlen(keyauth), expect);
    want = OBJ_txt2obj("1.3.6.1.5.5.7.1.31", 1);
    found = 0;
    crit = 0;
    for (i = 0; i < X509_get_ext_count(x); i++) {
        X509_EXTENSION           *ext = X509_EXTENSION_dup(X509_get_ext(x, i));
        const ASN1_OCTET_STRING  *data;
        const unsigned char      *dp;
        ASN1_OCTET_STRING        *got;

        if (ext == NULL || OBJ_cmp(X509_EXTENSION_get_object(ext), want) != 0) {
            X509_EXTENSION_free(ext);
            continue;
        }
        crit = X509_EXTENSION_get_critical(ext);
        data = X509_EXTENSION_get_data(ext);
        dp = ASN1_STRING_get0_data(data);
        got = d2i_ASN1_OCTET_STRING(NULL, &dp, ASN1_STRING_length(data));
        X509_EXTENSION_free(ext);
        if (got != NULL) {
            if (ASN1_STRING_length(got) == (int) sizeof(expect)
                && memcmp(ASN1_STRING_get0_data(got), expect, sizeof(expect))
                   == 0)
            {
                found = 1;
            }
            ASN1_OCTET_STRING_free(got);
        }
    }
    ASN1_OBJECT_free(want);
    CHECK(crit, "acme-tls: acmeIdentifier extension is critical");
    CHECK(found, "acme-tls: acmeIdentifier == SHA256(keyauth)");

    /* The signing digest is curve-matched, not bits-guessed: P-256 must be
     * ecdsa-with-SHA256 and P-384 ecdsa-with-SHA384 (regression for the
     * EVP_PKEY_bits>256 heuristic that would mis-size other curves). */
    {
        int  want_nid = (curve == NGX_HTTP_AUTOCERT_CRYPTO_P256)
                        ? NID_ecdsa_with_SHA256 : NID_ecdsa_with_SHA384;
        int  got_nid  = X509_get_signature_nid(x);
        CHECK(got_nid == want_nid, "acme-tls: signature digest matches curve");
    }

    X509_free(x);
    ngx_http_autocert_key_free(pkey);
}


/* RFC 9773 4.1 CertID of fixed serials. Expected values were made outside
 * the module: "openssl asn1parse -genstr INTEGER:0x... -out i.der", then
 * base64url of i.der without its two header bytes. */
static void
test_leaf_certid(void)
{
    static const struct {
        const char  *name, *serial, *want;
    } cases[] = {
        { "certid: high bit set keeps the leading 00",
          "84BDF09C4E1197", "AIS98JxOEZc" },
        { "certid: high bit clear", "0B8F5F9E4FD36855", "C49fnk_TaFU" },
        { "certid: redundant leading zeros dropped", "00001234", "EjQ" },
        { "certid: 20 content octets with leading 00",
          "80A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2",
          "AIChoqOkpaanqKmqq6ytrq-wsbI" },
    };
    static const u_char  kid[] = { 0x11, 0x22, 0x33, 0x44,
                                   0x55, 0x66, 0x77, 0x88 };
    u_char            out[256];
    char              want[64];
    ngx_str_t         id;
    ngx_uint_t        i;
    X509             *leaf;
    BIGNUM           *bn;
    AUTHORITY_KEYID  *akid;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        bn = NULL;
        leaf = X509_new();
        akid = AUTHORITY_KEYID_new();
        akid->keyid = ASN1_OCTET_STRING_new();
        ASN1_OCTET_STRING_set(akid->keyid, kid, sizeof(kid));
        BN_hex2bn(&bn, cases[i].serial);
        BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(leaf));
        X509_add1_ext_i2d(leaf, NID_authority_key_identifier, akid, 0, 0);

        snprintf(want, sizeof(want), "ESIzRFVmd4g.%s", cases[i].want);
        id.data = out;
        id.len = sizeof(out);
        CHECK(ngx_http_autocert_leaf_certid(leaf, &id) == NGX_OK
              && id.len == strlen(want) && memcmp(out, want, id.len) == 0,
              cases[i].name);

        BN_free(bn);
        AUTHORITY_KEYID_free(akid);
        X509_free(leaf);
    }
}


/*
 * ngx_http_autocert_key_curve_name (L1's "account key stays P-384" check
 * depends on this). Was entirely untested (0/26 lines) before step42:
 * boundary cases -- NULL pkey, a non-EC key (RSA, so EVP_PKEY_base_id !=
 * EVP_PKEY_EC short-circuits before curve inspection), and both supported
 * curves round-tripping through key_generate.
 */
static void
test_key_curve_name(void)
{
    EVP_PKEY  *pkey;

    CHECK(ngx_http_autocert_key_curve_name(NULL) == NULL,
          "key_curve_name(NULL) returns NULL, does not crash");

    pkey = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P256);
    CHECK(pkey != NULL, "key_curve_name: generate P-256 key");
    if (pkey != NULL) {
        const char *name = ngx_http_autocert_key_curve_name(pkey);
        CHECK(name != NULL && strcmp(name, "P-256") == 0,
              "key_curve_name(P-256 key) == \"P-256\"");
        ngx_http_autocert_key_free(pkey);
    }

    pkey = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_CRYPTO_P384);
    CHECK(pkey != NULL, "key_curve_name: generate P-384 key");
    if (pkey != NULL) {
        const char *name = ngx_http_autocert_key_curve_name(pkey);
        CHECK(name != NULL && strcmp(name, "P-384") == 0,
              "key_curve_name(P-384 key) == \"P-384\"");
        ngx_http_autocert_key_free(pkey);
    }

    /* Non-EC key: EVP_PKEY_base_id != EVP_PKEY_EC short-circuits before any
     * curve-table lookup -- must return NULL, not misread garbage as a curve.
     *
     * Built with the EVP keygen API, not RSA_new/RSA_generate_key_ex: the
     * low-level RSA_* calls are deprecated in OpenSSL 3.0, so under the
     * suite's -Werror they make this file unbuildable on any OpenSSL 3 host.
     * EVP_PKEY_keygen is available on 1.1.0+ and 3.x alike. */
    {
        EVP_PKEY_CTX  *rctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);

        pkey = NULL;
        CHECK(rctx != NULL, "key_curve_name: alloc RSA keygen ctx");
        if (rctx != NULL) {
            CHECK(EVP_PKEY_keygen_init(rctx) == 1
                  && EVP_PKEY_CTX_set_rsa_keygen_bits(rctx, 2048) == 1
                  && EVP_PKEY_keygen(rctx, &pkey) == 1 && pkey != NULL,
                  "key_curve_name: generate RSA fixture key");
            EVP_PKEY_CTX_free(rctx);
        }
        if (pkey != NULL) {
            CHECK(ngx_http_autocert_key_curve_name(pkey) == NULL,
                  "key_curve_name(RSA key) returns NULL, not a curve name");
            EVP_PKEY_free(pkey);
        }
    }
}


static void
test_dns01_txt(void)
{
    ngx_str_t  keyauth, txt;

    keyauth = S("test-keyauth-value");
    CHECK(ngx_http_autocert_dns01_txt(pool, &keyauth, &txt) == NGX_OK
          && streq(&txt, "_i591TnU3kzbh5rN8Dh7XorQu7fzERBX59qhEnpZT6s"),
          "dns01_txt = base64url(SHA256(keyauth))");
}


int
main(void)
{
    ngx_pool_t  *p;

    /* ngx_pnalloc/ngx_pcalloc need an initialised time + a pool. */
    ngx_time_init();

    p = ngx_create_pool(16 * 1024, &test_log);
    if (p == NULL) {
        fprintf(stderr, "FAIL: pool\n");
        return 2;
    }
    pool = p;

    test_base64url();
    test_base64url_alloc_failure();
    test_hmac_sha256();
    test_cleanse();
    test_key_from_pem_error_queue();
    test_dns01_txt();
    test_jwk_and_thumbprint();
    test_leaf_certid();
    test_key_curve_name();
    test_jws_sign_verify(NGX_HTTP_AUTOCERT_CRYPTO_P256, "ES256");
    test_jws_sign_verify(NGX_HTTP_AUTOCERT_CRYPTO_P384, "ES384");
    test_jws_mdctx_alloc_failure();
    test_mldsa65();
    test_csr(NGX_HTTP_AUTOCERT_CRYPTO_P256, "le.example.com");
    test_csr(NGX_HTTP_AUTOCERT_CRYPTO_P384, "example.org");
    test_csr(NGX_HTTP_AUTOCERT_CRYPTO_RSA2048, "rsa.example.org");
    test_dummy_cert();
    test_acme_tls_cert(NGX_HTTP_AUTOCERT_CRYPTO_P256, "le.example.com",
                       "tok-abc.thumbprint-xyz");
    test_acme_tls_cert(NGX_HTTP_AUTOCERT_CRYPTO_P384, "example.org",
                       "another-token.another-thumb");

    ngx_destroy_pool(p);

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
    return 0;
}
