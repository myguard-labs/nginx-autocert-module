/* Local TLS 1.3 protocol observation; no network or production trust. */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

static X509 *read_cert(const char *path)
{
    BIO *bio = BIO_new_file(path, "r");
    X509 *cert = bio == NULL ? NULL : PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return cert;
}

static int run(const char *ca, const char *certfile, const char *key,
               const char *groups, const char *expected_group, int expect_success)
{
    SSL_CTX *cc = NULL, *sc = NULL;
    SSL *client = NULL, *server = NULL;
    BIO *cbio = NULL, *sbio = NULL;
    X509 *expected_cert = NULL, *expected_ca = NULL;
    STACK_OF(X509) *chain;
    const char *signature = NULL, *group;
    int i, cr = 0, sr = 0, ok = 0;

    cc = SSL_CTX_new(TLS_client_method());
    sc = SSL_CTX_new(TLS_server_method());
    if (cc == NULL || sc == NULL ||
        !SSL_CTX_set_min_proto_version(cc, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(cc, TLS1_3_VERSION) ||
        !SSL_CTX_set_min_proto_version(sc, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(sc, TLS1_3_VERSION) ||
        !SSL_CTX_load_verify_locations(cc, ca, NULL) ||
        !SSL_CTX_use_certificate_file(sc, certfile, SSL_FILETYPE_PEM) ||
        !SSL_CTX_use_PrivateKey_file(sc, key, SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(sc))
        goto end;
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    client = SSL_new(cc);
    server = SSL_new(sc);
    if (client == NULL || server == NULL ||
        !SSL_set1_groups_list(client, groups) ||
        !SSL_set1_groups_list(server, groups) ||
        !BIO_new_bio_pair(&cbio, 0, &sbio, 0))
        goto end;
    SSL_set_bio(client, cbio, cbio);
    SSL_set_bio(server, sbio, sbio);
    cbio = sbio = NULL;
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    for (i = 0; i < 100 && (cr != 1 || sr != 1); i++) {
        if (cr != 1) {
            int error;
            cr = SSL_do_handshake(client);
            error = SSL_get_error(client, cr);
            if (cr != 1 && error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                break;
        }
        if (sr != 1) {
            int error;
            sr = SSL_do_handshake(server);
            error = SSL_get_error(server, sr);
            if (sr != 1 && error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                break;
        }
    }
    if (!expect_success) {
        if (cr != 1 && SSL_get_verify_result(client) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY) {
            printf("untrusted CA rejected: %s\n", X509_verify_cert_error_string(SSL_get_verify_result(client)));
            ok = 1;
        }
        goto end;
    }
    expected_cert = read_cert(certfile);
    expected_ca = read_cert(ca);
    chain = SSL_get0_verified_chain(client);
    group = SSL_group_to_name(client, SSL_get_negotiated_group(client));
    if (cr != 1 || sr != 1 || SSL_get_verify_result(client) != X509_V_OK ||
        expected_cert == NULL || expected_ca == NULL || chain == NULL ||
        sk_X509_num(chain) < 2 || group == NULL || strcmp(group, expected_group) != 0 ||
        X509_cmp(SSL_get0_peer_certificate(client), expected_cert) != 0 ||
        X509_cmp(sk_X509_value(chain, sk_X509_num(chain) - 1), expected_ca) != 0 ||
        !SSL_get0_peer_signature_name(client, &signature) || signature == NULL ||
        strcmp(signature, "ecdsa_secp256r1_sha256") != 0)
        goto end;
    printf("TLSv1.3 group=%s CertificateVerify=%s credential=local-leaf trust-anchor=local-CA\n", group, signature);
    ok = 1;
end:
    if (!ok) {
        fprintf(stderr, "oracle failed: groups=%s client=%d server=%d verify=%ld group=%s signature=%s\n",
                groups, cr, sr, client ? SSL_get_verify_result(client) : -1L,
                client && SSL_group_to_name(client, SSL_get_negotiated_group(client)) ?
                    SSL_group_to_name(client, SSL_get_negotiated_group(client)) : "none",
                signature ? signature : "none");
        ERR_print_errors_fp(stderr);
    }
    X509_free(expected_cert);
    X509_free(expected_ca);
    BIO_free(cbio);
    BIO_free(sbio);
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: oracle CA CERT KEY WRONG_CA\n");
        return 2;
    }
    if (!run(argv[1], argv[2], argv[3], "X25519MLKEM768", "X25519MLKEM768", 1) ||
        !run(argv[1], argv[2], argv[3], "X25519", "x25519", 1) ||
        !run(argv[4], argv[2], argv[3], "X25519", "X25519", 0))
        return 1;
    return 0;
}
