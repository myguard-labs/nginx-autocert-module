/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_seal — sealed records for a certificate store that several
 * hosts share.
 *
 * The store is not trusted. Whoever can write to it must not be able to read
 * a private key, forge a record or move one to another name. Every record is
 * therefore sealed with AES-256-GCM, under a key derived from the operator's
 * key file, and its name in the store is authenticated with it.
 *
 * A record, integers in network byte order:
 *
 *   header      "AC1", key ID (8), generation (16), notBefore (8),
 *               notAfter (8), leaf notAfter (8); plain text, authenticated.
 *               notAfter is the first end on the path of the certificate. The
 *               last field is 0 unless the certificate itself ends later: with
 *               it every host knows when the scheduler finds it due.
 *   nonce       12 random bytes, fresh for every record
 *   sealed      three lengths (4 each), then name, key and chain
 *   tag         16 bytes
 *
 * The functions for records do not log. Those that read or create the key file
 * do, but never a key or a part of one.
 */

#ifndef _NGX_AUTOCERT_SEAL_H_INCLUDED_
#define _NGX_AUTOCERT_SEAL_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>


#define NGX_AUTOCERT_SEAL_KEY_LEN         32    /* operator key and AES key */
#define NGX_AUTOCERT_SEAL_KEY_ID_LEN      8
#define NGX_AUTOCERT_SEAL_GENERATION_LEN  16
#define NGX_AUTOCERT_SEAL_NONCE_LEN       12
#define NGX_AUTOCERT_SEAL_TAG_LEN         16

/* "AC1", key ID, generation, notBefore, notAfter, leaf notAfter */
#define NGX_AUTOCERT_SEAL_HEADER_LEN                                          \
    (3 + NGX_AUTOCERT_SEAL_KEY_ID_LEN + NGX_AUTOCERT_SEAL_GENERATION_LEN      \
     + 8 + 8 + 8)

#define NGX_AUTOCERT_SEAL_PREFIX_MAX      32
#define NGX_AUTOCERT_SEAL_STORE_KEY_MAX   250   /* Memcached allows no more */
#define NGX_AUTOCERT_SEAL_ANSWERS_MAX     64    /* answers in one list */


/* What a store key holds. Only certificates and answers are sealed. */
typedef enum {
    NGX_AUTOCERT_SEAL_CERT = 0,   /* a certificate with its private key */
    NGX_AUTOCERT_SEAL_CLAIM,      /* the owner token of a renewal */
    NGX_AUTOCERT_SEAL_FAILS,      /* failed orders in a row */
    NGX_AUTOCERT_SEAL_ANSWER      /* one entry in the list of answers */
} ngx_autocert_seal_kind_e;


typedef enum {
    NGX_AUTOCERT_SEAL_OK = 0,
    NGX_AUTOCERT_SEAL_ERROR,      /* no memory, or OpenSSL failed: try again */
    NGX_AUTOCERT_SEAL_VERSION,    /* a later format: leave the record alone */
    NGX_AUTOCERT_SEAL_KEY,        /* sealed with a key this host lacks */
    NGX_AUTOCERT_SEAL_SIZE,       /* above the limit for its kind */
    NGX_AUTOCERT_SEAL_BAD         /* damaged, forged, moved or incomplete */
} ngx_autocert_seal_rc_e;


typedef struct {
    u_char               id[NGX_AUTOCERT_SEAL_KEY_ID_LEN];
    u_char               secret[NGX_AUTOCERT_SEAL_KEY_LEN];
} ngx_autocert_seal_key_t;


/* The first key seals, every key opens. */
typedef struct {
    ngx_uint_t               n;
    ngx_autocert_seal_key_t  key[2];
} ngx_autocert_seal_keys_t;


typedef struct {
    u_char      key_id[NGX_AUTOCERT_SEAL_KEY_ID_LEN];
    u_char      generation[NGX_AUTOCERT_SEAL_GENERATION_LEN];
    time_t      not_before;
    time_t      not_after;    /* the first end on the path */
    time_t      leaf_after;   /* 0, or the later end of the leaf */
} ngx_autocert_seal_header_t;


typedef struct {
    ngx_autocert_seal_header_t  header;

    ngx_str_t   name;       /* DNS name or IP address */
    ngx_str_t   key;        /* private key, PEM; answer: key authorization */
    ngx_str_t   chain;      /* full chain, PEM; answer: challenge type */

    ngx_str_t   plain;      /* the opened text that the three point into */
} ngx_autocert_seal_record_t;


/*
 * Derive the sealing keys from the text of an operator key file: one or two
 * lines, each 32 bytes in base64. On NGX_ERROR *keys is wiped and *err says
 * what is wrong, without quoting the file.
 */
ngx_int_t ngx_autocert_seal_parse_keys(u_char *data, size_t len,
    ngx_autocert_seal_keys_t *keys, const char **err);

/*
 * The same from a file, under the rules for private keys: a regular file, no
 * symlink in its path, owned by our euid, closed to group and others. Logs
 * why on NGX_ERROR.
 */
ngx_int_t ngx_autocert_seal_read_keys(const char *path,
    ngx_autocert_seal_keys_t *keys, ngx_log_t *log);

/* Reserved internal directory, never a path for an operator's named key. */
#define NGX_AUTOCERT_SEAL_STAGE_DIR  ".autocert-shared-key-stage"

ngx_uint_t ngx_autocert_seal_stage_path(ngx_str_t *path);

/*
 * With create set, make a random key file, mode 0600, unless `path` exists.
 * The directory must be there. NGX_OK: made. NGX_DECLINED: something has that
 * name, perhaps since a moment ago; it is left alone. NGX_ERROR: errno says
 * why. Anything but NGX_ERROR must be followed by
 * ngx_autocert_seal_read_keys(), which judges the file: of several starts at
 * once all read the key of the one that was first.
 * Without create, only clean internal staging files for a present key.
 */
ngx_int_t ngx_autocert_seal_make_key_file(const char *path, ngx_log_t *log,
    ngx_uint_t create);

void ngx_autocert_seal_wipe_keys(ngx_autocert_seal_keys_t *keys);


/*
 * Name of a value in the store: "<prefix>:v1:cert:<id>" and so on, where id is
 * the SHA-256 of the CA URL, the file slot and the name. The list of answers
 * is one value for all names, so it takes only the prefix. NGX_ERROR on a bad
 * prefix, an empty argument, a line break in one, or no memory.
 */
ngx_int_t ngx_autocert_seal_store_key(ngx_pool_t *pool, ngx_str_t *prefix,
    ngx_autocert_seal_kind_e kind, ngx_str_t *ca, ngx_uint_t rsa,
    ngx_str_t *name, ngx_str_t *out);

/* The most bytes a value of this kind may have in the store. */
size_t ngx_autocert_seal_limit(ngx_autocert_seal_kind_e kind);


/*
 * Seal name, key and chain with the validity in rec->header. The key ID and a
 * new random generation are written back to the header.
 */
ngx_autocert_seal_rc_e ngx_autocert_seal(ngx_pool_t *pool,
    ngx_autocert_seal_keys_t *keys, ngx_autocert_seal_kind_e kind,
    ngx_str_t *store_key, ngx_autocert_seal_record_t *rec, ngx_str_t *out);

/*
 * Open a record that was read from store_key. `name` is the name it must be
 * for, or NULL for an answer, whose name is not known in advance. Only
 * NGX_AUTOCERT_SEAL_OK leaves anything in *rec, and then the caller must end
 * with ngx_autocert_seal_wipe().
 */
ngx_autocert_seal_rc_e ngx_autocert_seal_open(ngx_pool_t *pool,
    ngx_autocert_seal_keys_t *keys, ngx_autocert_seal_kind_e kind,
    ngx_str_t *store_key, ngx_str_t *name, ngx_str_t *in,
    ngx_autocert_seal_record_t *rec);

/*
 * Read the header alone, from a record or its first
 * NGX_AUTOCERT_SEAL_HEADER_LEN bytes. Nothing in it is verified: use it to
 * see that there is nothing new, never to accept a certificate.
 */
ngx_autocert_seal_rc_e ngx_autocert_seal_read_header(ngx_str_t *in,
    ngx_autocert_seal_header_t *header);

/*
 * Whether certificate a replaces b: a later notBefore, on a tie the later end
 * of the path (the same certificate with a repaired chain), then the higher
 * generation. A certificate from the local store has no generation; leave it
 * zero, and the shared one wins the tie.
 */
ngx_uint_t ngx_autocert_seal_newer(ngx_autocert_seal_header_t *a,
    ngx_autocert_seal_header_t *b);

/* Wipe the opened text and forget the record. */
void ngx_autocert_seal_wipe(ngx_autocert_seal_record_t *rec);


#endif /* _NGX_AUTOCERT_SEAL_H_INCLUDED_ */
