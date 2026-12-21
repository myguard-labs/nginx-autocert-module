/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef NGX_AUTOCERT_STRICT_SESSION_H
#define NGX_AUTOCERT_STRICT_SESSION_H

#include <openssl/ssl.h>

/* nginx uses a SHA-1 digest for its session ID context. A different length
 * reserves this context for strict connections, which never issue tickets. */
static const unsigned char ngx_autocert_full_handshake_sid_ctx[] =
    "autocert:strict:full-handshake";

static int
ngx_autocert_strict_session_settings(SSL *ssl_conn)
{
    return SSL_set_session_id_context(ssl_conn,
               ngx_autocert_full_handshake_sid_ctx,
               sizeof(ngx_autocert_full_handshake_sid_ctx) - 1) == 1
           && SSL_set_num_tickets(ssl_conn, 0) == 1
           && SSL_set_max_early_data(ssl_conn, 0) == 1;
}

#endif
