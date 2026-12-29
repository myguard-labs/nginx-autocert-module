/*
 * Minimal nginx surface for fuzzing the sealed records of a shared store
 * (sliced by extract_seal.sh into generated_seal.inc). The pool, ngx_str_t and
 * nginx's base64 decoder come from ngx_b64_shim.h; OpenSSL is the real one.
 */

#ifndef NGX_AUTOCERT_SEAL_FUZZ_SHIM_H
#define NGX_AUTOCERT_SEAL_FUZZ_SHIM_H

#include <time.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "ngx_b64_shim.h"

#define ngx_memcpy(dst, src, n)  (void) memcpy(dst, src, n)
#define ngx_cpymem(dst, src, n)  (((u_char *) memcpy(dst, src, n)) + (n))
#define ngx_memcmp(a, b, n)      memcmp(a, b, n)
#define ngx_memzero(buf, n)      (void) memset(buf, 0, n)


/* nginx core's ngx_decode_base64(): the standard alphabet. */
static ngx_int_t
ngx_decode_base64(ngx_str_t *dst, ngx_str_t *src)
{
    static const char  letters[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static u_char      basis[256];
    size_t             i;

    if (basis[0] == 0) {
        memset(basis, 77, sizeof(basis));
        for (i = 0; i < 64; i++) {
            basis[(u_char) letters[i]] = (u_char) i;
        }
    }

    return ngx_decode_base64_internal(dst, src, basis);
}

#endif /* NGX_AUTOCERT_SEAL_FUZZ_SHIM_H */
