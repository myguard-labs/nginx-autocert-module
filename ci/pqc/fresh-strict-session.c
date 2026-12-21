/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "ngx_autocert_strict_session.h"
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

static int advance(SSL *ssl)
{
    int result = SSL_do_handshake(ssl);
    return result == 1 || SSL_get_error(ssl, result) == SSL_ERROR_WANT_READ;
}

static int exercise(SSL_CTX *server_ctx, SSL_CTX *client_ctx, int strict)
{
    static const unsigned char expected[] = "autocert:strict:full-handshake";
    SSL *server = SSL_new(server_ctx);
    SSL *client = SSL_new(client_ctx);
    BIO *server_bio = NULL, *client_bio = NULL;
    unsigned int length = 0;
    int success = 0;
    if (server == NULL || client == NULL
        || !BIO_new_bio_pair(&server_bio, 0, &client_bio, 0)) {
        goto done;
    }
    SSL_set_bio(server, server_bio, server_bio);
    SSL_set_bio(client, client_bio, client_bio);
    server_bio = NULL;
    client_bio = NULL;
    SSL_set_accept_state(server);
    SSL_set_connect_state(client);
    if (!X509_VERIFY_PARAM_set1_host(SSL_get0_param(client), "localhost", 0)) {
        goto done;
    }
    if (strict && !ngx_autocert_strict_session_settings(server)) {
        goto done;
    }
    for (unsigned int i = 0; i < 16; ++i) {
        if (!advance(client) || !advance(server)) {
            goto done;
        }
        if (SSL_is_init_finished(server) && SSL_is_init_finished(client)) {
            break;
        }
    }
    const SSL_SESSION *session = SSL_get_session(server);
    if (!session || SSL_version(server) != TLS1_3_VERSION
        || !SSL_is_init_finished(server) || !SSL_is_init_finished(client)
        || SSL_session_reused(server) || SSL_get_verify_result(client) != X509_V_OK) {
        goto done;
    }
    const unsigned char *context = SSL_SESSION_get0_id_context(session, &length);
    static const unsigned char ordinary_context[] = "ordinary";
    int expected_context = length == sizeof(expected) - 1
                           && memcmp(context, expected, length) == 0;
    int expected_ordinary = length == sizeof(ordinary_context) - 1
                            && memcmp(context, ordinary_context, length) == 0;
    printf("%s fresh TLS 1.3: expected_context=%d tickets=%zu max_early_data=%u ordinary_context=%d\n",
           strict ? "strict" : "ordinary", expected_context,
           SSL_get_num_tickets(server), SSL_get_max_early_data(server),
           expected_ordinary);
    success = strict ? expected_context && SSL_get_num_tickets(server) == 0
               && SSL_get_max_early_data(server) == 0
              : expected_ordinary && SSL_get_num_tickets(server) == 2
               && SSL_get_max_early_data(server) == 8192;
done:
    if (!success) {
        if (client != NULL) {
            fprintf(stderr, "verify: %s\n",
                    X509_verify_cert_error_string(SSL_get_verify_result(client)));
        }
        ERR_print_errors_fp(stderr);
    }
    BIO_free(client_bio);
    BIO_free(server_bio);
    SSL_free(client);
    SSL_free(server);
    return success;
}

int main(int argc, char **argv)
{
    if (argc != 4) return 2;
    SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
    static const unsigned char ordinary[] = "ordinary";
    if (!server_ctx || !client_ctx
        || !SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION)
        || !SSL_CTX_use_certificate_chain_file(server_ctx, argv[1])
        || !SSL_CTX_use_PrivateKey_file(server_ctx, argv[2], SSL_FILETYPE_PEM)
        || !SSL_CTX_load_verify_locations(client_ctx, argv[3], NULL)
        || !SSL_CTX_set_session_id_context(server_ctx, ordinary, sizeof(ordinary) - 1)
        || !SSL_CTX_set_num_tickets(server_ctx, 2)
        || !SSL_CTX_set_max_early_data(server_ctx, 8192)) {
        SSL_CTX_free(client_ctx);
        SSL_CTX_free(server_ctx);
        return 2;
    }
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    int ok = exercise(server_ctx, client_ctx, 0);
    ok &= exercise(server_ctx, client_ctx, 1);
    ok &= exercise(server_ctx, client_ctx, 0);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);
    return ok ? 0 : 1;
}
