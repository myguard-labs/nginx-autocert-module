/* Protocol observations against the pinned prototype's plants-06 fixtures. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/mtc.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

static X509 *received_leaf;

static void capture_message(int write_p, int version, int type, const void *buf,
                            size_t len, SSL *ssl, void *arg)
{
    const unsigned char *p = buf, *der;
    size_t off, cert_len;
    (void)version; (void)ssl; (void)arg;
    if (write_p || type != SSL3_RT_HANDSHAKE || len < 11 || p[0] != SSL3_MT_CERTIFICATE) return;
    off = 5 + p[4];
    if (off + 6 > len) return;
    off += 3;
    cert_len = ((size_t)p[off] << 16) | ((size_t)p[off + 1] << 8) | p[off + 2];
    off += 3;
    if (cert_len > len - off) return;
    der = p + off;
    X509_free(received_leaf);
    received_leaf = d2i_X509(NULL, &der, (long)cert_len);
}

static BIO *fixture(const char *dir, const char *name)
{
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    return n < 0 || (size_t)n >= sizeof(path) ? NULL : BIO_new_file(path, "r");
}

static X509 *cert(const char *dir, const char *name)
{
    BIO *in = fixture(dir, name);
    X509 *x = in ? PEM_read_bio_X509(in, NULL, NULL, NULL) : NULL;
    BIO_free(in);
    return x;
}

static int credential(SSL_CTX *ctx, const char *dir, const char *chain, const char *key)
{
    STACK_OF(EVP_PKEY) *keys = sk_EVP_PKEY_new_null();
    STACK_OF(SSL_CREDENTIAL) *creds = sk_SSL_CREDENTIAL_new_null();
    BIO *in = fixture(dir, key);
    int ok = 0, i;
    if (!keys || !creds || !in || !SSL_parse_private_keys(in, keys)) goto end;
    BIO_free(in);
    in = fixture(dir, chain);
    if (!in || !SSL_parse_certificates_with_properties(in, keys, creds) ||
        sk_SSL_CREDENTIAL_num(creds) != 1) goto end;
    for (i = 0; i < sk_SSL_CREDENTIAL_num(creds); i++)
        if (!SSL_CTX_add1_credential(ctx, sk_SSL_CREDENTIAL_value(creds, i))) goto end;
    ok = 1;
end:
    BIO_free(in);
    sk_EVP_PKEY_pop_free(keys, EVP_PKEY_free);
    sk_SSL_CREDENTIAL_pop_free(creds, SSL_CREDENTIAL_free);
    return ok;
}

struct scenario {
    const char *name;
    const char *groups;
    const char *group_name;
    const char *sigalgs;
    const char *signature;
    const char *expected;
    int mtc;
    int landmark;
    int wrong_hash;
    int corrupt;
    int verify_error;
};

static int run(const char *dir, const char *ca_file, const char *fallback,
               const char *key, const struct scenario *test)
{
    SSL_CTX *cc = NULL, *sc = NULL;
    SSL *c = NULL, *s = NULL;
    BIO *in = NULL, *cb = NULL, *sb = NULL;
    STACK_OF(OSSL_MTC_CA) *cas = NULL;
    OSSL_MTC_CA *anchor;
    X509 *peer = NULL, *trusted_ca = NULL;
    STACK_OF(X509) *chain;
    const unsigned char *anchor_id = NULL;
    size_t anchor_len = 0;
    const char *sig = NULL, *group = NULL;
    int cr = 0, sr = 0, i, ok = 0;
    cc = SSL_CTX_new(TLS_client_method());
    sc = SSL_CTX_new(TLS_server_method());
    if (!cc || !sc || !SSL_CTX_set_min_proto_version(cc, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(cc, TLS1_3_VERSION) ||
        !SSL_CTX_set_min_proto_version(sc, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(sc, TLS1_3_VERSION) ||
        !SSL_CTX_use_certificate_file(sc, fallback, SSL_FILETYPE_PEM) ||
        !SSL_CTX_use_PrivateKey_file(sc, key, SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(sc)) goto end;
    if (!test->corrupt && !credential(sc, dir, "mtc-landmark-1.pem", "mtc-landmark-key.pem")) goto end;
    if (!credential(sc, dir, test->corrupt ? "corrupt.pem" : "mtc-server.pem", "mtc-server-key.pem")) goto end;
    X509_free(received_leaf); received_leaf = NULL;
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_msg_callback(cc, capture_message);
    if (test->mtc) {
        if (test->expected)
            X509_VERIFY_PARAM_set_time(SSL_CTX_get0_param(cc), 1735689600);
        cas = sk_OSSL_MTC_CA_new_null();
        in = fixture(dir, "mtc-ca-cert.pem");
        if (!cas || !in || !OSSL_MTC_CA_parse_certificates(NULL, NULL, in, cas) ||
            sk_OSSL_MTC_CA_num(cas) != 1) goto end;
        BIO_free(in); in = NULL;
        anchor = sk_OSSL_MTC_CA_value(cas, 0);
        if (!OSSL_MTC_CA_get0_id(anchor, &anchor_id, &anchor_len) || !anchor_len ||
            !X509_STORE_trust_mtc_ca(SSL_CTX_get_cert_store(cc), anchor)) goto end;
        if (test->landmark) {
            char oid[64], b64[128];
            unsigned long long log, start, end;
            unsigned char hash[128];
            in = fixture(dir, "mtc-landmark-1-w2-landmarks.txt");
            if (!in || !OSSL_MTC_CA_load_landmarks(anchor, 2, in, 1735689600)) goto end;
            BIO_free(in); in = fixture(dir, test->wrong_hash ? "mtc-landmark-5-w2-subtrees.txt" : "mtc-landmark-1-w2-subtrees.txt");
            if (!in) goto end;
            { char line[512];
              if (BIO_gets(in, line, sizeof(line)) <= 0 ||
                  sscanf(line, "%63s %llu %llu %llu %127s", oid, &log, &start, &end, b64) != 5 ||
                  EVP_DecodeBlock(hash, (const unsigned char *)b64, (int)strlen(b64)) < 32 ||
                  !OSSL_MTC_CA_add_subtree_hash(anchor, 2, 0, 4, hash, 32)) goto end;
            }
            BIO_free(in); in = NULL;
        }
    }
    if (!test->expected && !SSL_CTX_load_verify_locations(cc, ca_file, NULL)) goto end;
    c = SSL_new(cc); s = SSL_new(sc);
    if (!c || !s || !SSL_set1_groups_list(c, test->groups) ||
        !SSL_set1_groups_list(s, "X25519MLKEM768:X25519") ||
        (test->sigalgs && !SSL_set1_sigalgs_list(c, test->sigalgs)) ||
        !BIO_new_bio_pair(&cb, 0, &sb, 0)) goto end;
    SSL_set_bio(c, cb, cb); SSL_set_bio(s, sb, sb); cb = sb = NULL;
    SSL_set_connect_state(c); SSL_set_accept_state(s);
    for (i = 0; i < 100 && (cr != 1 || sr != 1); i++) {
        if (cr != 1) { int e; cr = SSL_do_handshake(c); e = SSL_get_error(c, cr);
            if (cr != 1 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) break; }
        if (sr != 1) { int e; sr = SSL_do_handshake(s); e = SSL_get_error(s, sr);
            if (sr != 1 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) break; }
    }
    if (test->verify_error) {
        peer = cert(dir, test->expected);
        if (cr != 1 && SSL_get_verify_result(c) == test->verify_error &&
            peer && received_leaf && X509_cmp(peer, received_leaf) == 0) {
            printf("%s: rejected verify=%ld (%s)\n", test->name, SSL_get_verify_result(c),
                   X509_verify_cert_error_string(SSL_get_verify_result(c)));
            ok = 1;
        }
        goto end;
    }
    if (test->expected) peer = cert(dir, test->expected);
    else {
        BIO *fallback_in = BIO_new_file(fallback, "r");
        peer = fallback_in ? PEM_read_bio_X509(fallback_in, NULL, NULL, NULL) : NULL;
        BIO_free(fallback_in);
    }
    if (!test->expected) {
        BIO *ca_in = BIO_new_file(ca_file, "r");
        trusted_ca = ca_in ? PEM_read_bio_X509(ca_in, NULL, NULL, NULL) : NULL;
        BIO_free(ca_in);
        chain = SSL_get0_verified_chain(c);
        if (!trusted_ca || !chain || sk_X509_num(chain) < 2 ||
            X509_cmp(trusted_ca, sk_X509_value(chain, sk_X509_num(chain) - 1))) goto end;
    }
    group = SSL_group_to_name(c, SSL_get_negotiated_group(c));
    if (cr != 1 || sr != 1 || SSL_get_verify_result(c) != X509_V_OK ||
        !group || strcmp(group, test->group_name) ||
        !SSL_get0_peer_signature_name(c, &sig) || !sig ||
        strcmp(sig, test->signature) ||
        (!peer || X509_cmp(peer, SSL_get0_peer_certificate(c)) != 0) ||
        (test->expected && !SSL_peer_matched_trust_anchor(c))) goto end;
    printf("%s: group=%s CertificateVerify=%s credential=%s anchor=%s matched=%d\n",
           test->name, group, sig, test->expected ? test->expected : "local-leaf",
           test->expected ? "sole configured MTC CA (verified by exclusive store)" : "local CA",
           SSL_peer_matched_trust_anchor(c));
    if (test->expected) {
        printf("%s: sole configured anchor ID=", test->name);
        for (i = 0; i < (int)anchor_len; i++) printf("%02x", anchor_id[i]);
        putchar('\n');
    }
    ok = 1;
end:
    if (!ok) { fprintf(stderr, "%s failed: client=%d server=%d verify=%ld\n", test->name, cr, sr,
                        c ? SSL_get_verify_result(c) : -1L); ERR_print_errors_fp(stderr); }
    X509_free(trusted_ca); X509_free(peer); X509_free(received_leaf); received_leaf = NULL; BIO_free(in); BIO_free(cb); BIO_free(sb);
    SSL_free(c); SSL_free(s); SSL_CTX_free(cc); SSL_CTX_free(sc);
    sk_OSSL_MTC_CA_pop_free(cas, OSSL_MTC_CA_free);
    return ok;
}

int main(int argc, char **argv)
{
    static const struct scenario cases[] = {
        {.name = "no-MTC-client", .groups = "X25519MLKEM768", .group_name = "X25519MLKEM768",
         .signature = "ecdsa_secp256r1_sha256"},
        {.name = "classical-only-client", .groups = "X25519", .group_name = "x25519",
         .sigalgs = "ecdsa_secp256r1_sha256", .signature = "ecdsa_secp256r1_sha256", .mtc = 1},
        {.name = "missing-landmark-standalone", .groups = "X25519MLKEM768", .group_name = "X25519MLKEM768",
         .signature = "mldsa44", .expected = "mtc-server.pem", .mtc = 1},
        {.name = "forced-classical-group-MTC", .groups = "X25519", .group_name = "x25519",
         .signature = "mldsa44", .expected = "mtc-server.pem", .mtc = 1},
        {.name = "landmark", .groups = "X25519MLKEM768", .group_name = "X25519MLKEM768",
         .signature = "mldsa44", .expected = "mtc-landmark-1.pem", .mtc = 1, .landmark = 1},
        {.name = "wrong-landmark-hash", .groups = "X25519MLKEM768", .group_name = "X25519MLKEM768",
         .expected = "mtc-landmark-1.pem", .mtc = 1, .landmark = 1, .wrong_hash = 1,
         .verify_error = X509_V_ERR_MTC_NOT_TRUSTED},
        {.name = "corrupt-proof", .groups = "X25519MLKEM768", .group_name = "X25519MLKEM768",
         .expected = "corrupt.pem", .mtc = 1, .corrupt = 1,
         .verify_error = X509_V_ERR_MTC_NOT_TRUSTED}
    };
    size_t i;
    if (argc != 5) { fprintf(stderr, "usage: mtc-oracle FIXTURES CA CERT KEY\n"); return 2; }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        if (!run(argv[1], argv[2], argv[3], argv[4], &cases[i])) return 1;
    return 0;
}
