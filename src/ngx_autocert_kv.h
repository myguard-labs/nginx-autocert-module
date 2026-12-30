/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_kv - small Redis client for a shared certificate store.
 *
 * One connection in the driver worker, on nginx events: name lookup, connect,
 * optional TLS with server verification, login, and a queue of requests that
 * are answered in order. It opens the connection for the first request, closes
 * it after a minute without work and, after a failure, connects again after
 * 1 s, then twice as long each time, up to 60 s.
 *
 * It speaks RESP2, the protocol a new Redis connection starts with.
 */

#ifndef _NGX_AUTOCERT_KV_H_INCLUDED_
#define _NGX_AUTOCERT_KV_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/evp.h>
#include <openssl/x509.h>


#define NGX_AUTOCERT_KV_REPLY_MAX  (256 * 1024)  /* one reply, all of it */
#define NGX_AUTOCERT_KV_LINE_MAX   1024          /* status or error text */
#define NGX_AUTOCERT_KV_ELTS_MAX   128           /* values in an array */

/* The type of a value is its first byte on the wire. */
#define NGX_AUTOCERT_KV_STATUS   '+'
#define NGX_AUTOCERT_KV_ERROR    '-'
#define NGX_AUTOCERT_KV_INTEGER  ':'
#define NGX_AUTOCERT_KV_BULK     '$'
#define NGX_AUTOCERT_KV_ARRAY    '*'


typedef struct {
    ngx_uint_t                type;
    ngx_uint_t                nil;   /* a bulk or an array that is not there */
    ngx_str_t                 str;   /* status, error or bulk; not copied */
    int64_t                   num;   /* integer */
} ngx_autocert_kv_value_t;


typedef struct {
    ngx_autocert_kv_value_t   value;
    ngx_uint_t                nelts;
    ngx_autocert_kv_value_t   elts[NGX_AUTOCERT_KV_ELTS_MAX];
    size_t                    size;  /* bytes that the reply takes */
} ngx_autocert_kv_reply_t;


typedef struct {
    /* a name, an address without brackets, or the path of a Unix socket */
    ngx_str_t                 host;
    in_port_t                 port;
    ngx_uint_t                db;
    ngx_str_t                 user;      /* empty: the default user */
    ngx_str_t                 password;  /* empty: no login */
    ngx_str_t                 trusted_certificate;  /* empty: system's CAs */
    /* Configuration owns these; create() borrows them for its TLS context. */
    X509                     *client_cert;
    STACK_OF(X509)           *client_chain;
    EVP_PKEY                 *client_key;
    ngx_resolver_t           *resolver;  /* only needed for a name */
    unsigned                  unix_socket:1;
    unsigned                  tls:1;
} ngx_autocert_kv_conf_t;


typedef struct ngx_autocert_kv_s  ngx_autocert_kv_t;

/*
 * The end of a request. NGX_OK: the server answered, and reply (possibly an
 * error reply) is valid until the handler returns. NGX_ERROR: no answer, the
 * store is down. NGX_ABORT: the client is being destroyed. Without an answer
 * the server may still have run the command. reply is NULL then.
 *
 * The handler may send new requests and may destroy the client.
 */
typedef void (*ngx_autocert_kv_handler_pt)(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);


/* Make a client. Copies conf and makes no connection. NULL on failure. */
ngx_autocert_kv_t *ngx_autocert_kv_create(ngx_cycle_t *cycle,
    ngx_autocert_kv_conf_t *conf);

/*
 * End all requests with NGX_ABORT and free the client. On a connection that is
 * ready, requests that are not sent yet get one attempt, without waiting; in
 * any other state they are dropped. Call it before the data of the handlers is
 * freed.
 */
void ngx_autocert_kv_destroy(ngx_autocert_kv_t *kv);

/*
 * Queue one command; argv[0] is its name, and all arguments are copied. NGX_OK:
 * the handler will run exactly once, never from inside this call. NGX_DECLINED:
 * the store is known to be down. NGX_ERROR: out of memory, too large, or the
 * client is being destroyed. The handler does not run in the last two cases.
 */
ngx_int_t ngx_autocert_kv_request(ngx_autocert_kv_t *kv, ngx_uint_t argc,
    ngx_str_t *argv, ngx_autocert_kv_handler_pt handler, void *data);

/* 1 from a failure until a new connection is logged in. */
ngx_uint_t ngx_autocert_kv_down(ngx_autocert_kv_t *kv);

/*
 * The code at the start of an error reply, such as "NOPERM". Log this and never
 * the text: Redis can repeat arguments there, also a password.
 */
ngx_str_t ngx_autocert_kv_error_code(ngx_autocert_kv_value_t *value);

/*
 * Read one reply from the start of buf. NGX_OK: complete, and reply->size bytes
 * long. NGX_AGAIN: more bytes are needed; call again with all of them.
 * NGX_ERROR: malformed or above a limit. The verdict does not depend on how the
 * bytes arrive. An array holds plain values only, not another array.
 */
ngx_int_t ngx_autocert_kv_parse(ngx_autocert_kv_reply_t *reply, u_char *buf,
    size_t len);


#endif /* _NGX_AUTOCERT_KV_H_INCLUDED_ */
