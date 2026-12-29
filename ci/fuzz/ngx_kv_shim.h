/*
 * Minimal nginx surface for fuzzing the reply parser of a shared store (sliced
 * by extract_kv_reply.sh into generated_kv_reply.inc).
 */

#ifndef NGX_AUTOCERT_KV_FUZZ_SHIM_H
#define NGX_AUTOCERT_KV_FUZZ_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef intptr_t       ngx_int_t;
typedef uintptr_t      ngx_uint_t;
typedef unsigned char  u_char;

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

#define ngx_string(str)        { sizeof(str) - 1, (u_char *) str }
#define ngx_memzero(buf, n)    (void) memset(buf, 0, n)
#define ngx_memcmp(a, b, n)    memcmp(a, b, n)

#define NGX_OK       0
#define NGX_ERROR   -1
#define NGX_AGAIN   -2

#define LF  (u_char) '\n'
#define CR  (u_char) '\r'

#endif /* NGX_AUTOCERT_KV_FUZZ_SHIM_H */
