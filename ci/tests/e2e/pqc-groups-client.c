/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Loopback-only handshake oracle for pqc-groups.sh. Keep connection/setup,
 * incoming TLS alerts and a verified-but-wrong group distinguishable.
 */

#if defined(PQC_GROUPS_NO_HYBRID)

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/ssl.h>

/* Fixture-only fault injection. Leave the backend's classical operations
 * intact and give autocert the same group-list rejection as an older build. */
long
SSL_ctrl(SSL *ssl, int cmd, long value, void *arg)
{
    long (*next)(SSL *, int, long, void *);

    if (cmd == SSL_CTRL_SET_GROUPS_LIST && arg != NULL
        && strstr(arg, "X25519MLKEM768") != NULL)
    {
        fputs("PQC fixture: backend rejected requested hybrid group list\n", stderr);
        return 0;
    }

    next = (long (*)(SSL *, int, long, void *)) dlsym(RTLD_NEXT, "SSL_ctrl");
    if (next == NULL) {
        abort();
    }
    return next(ssl, cmd, value, arg);
}

#else

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static int peer_alert;

enum { CHALLENGE_DIGEST_MISMATCH = 4, RESUME_GROUP_MISMATCH = 5 };

static int
env_flag(const char *name)
{
    const char *value = getenv(name);

    return value != NULL && strcmp(value, "1") == 0;
}

/* A resumed session reports its original group even after psk_ke. Record
 * whether the final ServerHello carried a key_share extension instead. */
static int server_key_share = -1;
static int saw_hrr;

static void
record_server_hello(int write_p, int version, int content_type, const void *buf,
    size_t len, SSL *ssl, void *arg)
{
    static const unsigned char hrr_random[32] = {
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02,
        0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
        0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c
    };
    const unsigned char *p = buf, *end = p + len;
    size_t               n;

    (void) version;
    (void) ssl;
    (void) arg;
    if (write_p || content_type != SSL3_RT_HANDSHAKE || len < 4
        || p[0] != SSL3_MT_SERVER_HELLO)
    {
        return;
    }

    server_key_share = 0;
    if (len < 4 + 2 + 32 + 1) {
        return;
    }
    if (memcmp(p + 6, hrr_random, sizeof(hrr_random)) == 0) {
        saw_hrr = 1;
    }
    p += 4 + 2 + 32;                       /* header, legacy_version, random */
    if ((size_t) (end - p) < 1u + p[0] + 2 + 1 + 2) {
        return;
    }
    p += 1 + p[0] + 2 + 1;                 /* session id, suite, compression */
    n = ((size_t) p[0] << 8) | p[1];
    p += 2;
    if ((size_t) (end - p) < n) {
        return;
    }
    end = p + n;
    while (end - p >= 4) {
        n = ((size_t) p[2] << 8) | p[3];
        if ((size_t) (end - p - 4) < n) {
            return;
        }
        if (((p[0] << 8) | p[1]) == TLSEXT_TYPE_key_share) {
            server_key_share = 1;
        }
        p += 4 + n;
    }
}

static int
drain_response(SSL *ssl)
{
    static const char request[] = "GET / HTTP/1.0\r\n\r\n";
    char              buf[512];
    int               n;

    if (SSL_write(ssl, request, (int) sizeof(request) - 1) <= 0) {
        return 0;
    }
    while ((n = SSL_read(ssl, buf, sizeof(buf))) > 0) {
        /* Process post-handshake tickets before checking the session. */
    }
    return SSL_get_error(ssl, n) == SSL_ERROR_ZERO_RETURN;
}

/* PQC_GROUPS_RESUME=1: read a ticket, then resume offering psk_ke as well as
 * psk_dhe_ke on the same route. Report the resumed key exchange group. */
static int
resume_check(SSL_CTX *ctx, SSL *first, const struct sockaddr_in *addr,
    const char *sni, const char *groups, const char *want_group)
{
    static const char  request[] = "GET / HTTP/1.0\r\n\r\n";
    const char        *group;
    SSL_SESSION       *session = NULL;
    SSL               *ssl = NULL;
    int                rc = 1, next = -1, early, early_accepted = 0;

    early = env_flag("PQC_GROUPS_EARLY_DATA");

    if (!drain_response(first)) {
        return 1;
    }
    session = SSL_get1_session(first);
    if (session == NULL || !SSL_SESSION_is_resumable(session)) {
        fprintf(stderr, "no resumable session ticket\n");
        goto done;
    }

    SSL_CTX_set_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX);
    ssl = SSL_new(ctx);
    if (ssl == NULL || !SSL_set1_groups_list(ssl, groups)
        || (strcmp(sni, "-") != 0 && !SSL_set_tlsext_host_name(ssl, sni))
        || !SSL_set_session(ssl, session))
    {
        goto done;
    }
    SSL_set_msg_callback(ssl, record_server_hello);
    next = socket(AF_INET, SOCK_STREAM, 0);
    if (next < 0 || connect(next, (const struct sockaddr *) addr, sizeof(*addr)) < 0
        || !SSL_set_fd(ssl, next))
    {
        goto done;
    }
    if (early) {
        size_t written;

        if (SSL_SESSION_get_max_early_data(session) == 0) {
            early = 2;                     /* the ticket forbids 0-RTT */
        } else if (!SSL_write_early_data(ssl, request, sizeof(request) - 1,
                                         &written))
        {
            goto done;
        }
    }
    if (SSL_connect(ssl) != 1) {
        goto done;
    }
    if (early == 1) {
        early_accepted = SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_ACCEPTED;
    }
    if (!SSL_session_reused(ssl)) {
        fprintf(stderr, "session was not resumed\n");
        goto done;
    }

    group = server_key_share == 1
            ? SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl)) : NULL;
    if (group == NULL || strcmp(group, want_group) != 0) {
        fprintf(stderr, "resumed group-mismatch expected=%s actual=%s\n",
                want_group, group != NULL ? group : "(none)");
        rc = RESUME_GROUP_MISMATCH;
        goto done;
    }
    if (early) {
        printf("resumed=1 group=%s early-data=%s\n", group,
               early == 2 ? "not-offered" : early_accepted ? "accepted" : "rejected");
    } else {
        printf("resumed=1 group=%s\n", group);
    }
    rc = 0;

done:
    SSL_SESSION_free(session);
    SSL_free(ssl);
    if (next >= 0) {
        (void) close(next);
    }
    return rc;
}

static int
no_ticket_check(SSL *ssl)
{
    const SSL_SESSION  *session;

    if (!drain_response(ssl)) {
        return 1;
    }
    session = SSL_get_session(ssl);
    if (session != NULL && SSL_SESSION_is_resumable(session)) {
        fprintf(stderr, "strict handshake issued a session ticket\n");
        return 1;
    }
    printf("no resumable session ticket\n");
    return 0;
}

static int
challenge_san_matches(X509 *leaf, const char *host)
{
    GENERAL_NAMES *names = X509_get_ext_d2i(leaf, NID_subject_alt_name, NULL, NULL);
    const GENERAL_NAME *name;
    int match = 0;

    /* A challenge certificate has one exact DNS SAN, without wildcards. */
    if (names != NULL && sk_GENERAL_NAME_num(names) == 1) {
        name = sk_GENERAL_NAME_value(names, 0);
        if (name != NULL && name->type == GEN_DNS) {
            const ASN1_IA5STRING *dns = name->d.dNSName;
            size_t len = strlen(host);

            match = dns != NULL && ASN1_STRING_length(dns) > 0
                    && (size_t) ASN1_STRING_length(dns) == len
                    && OPENSSL_strncasecmp((const char *) ASN1_STRING_get0_data(dns),
                                            host, len) == 0;
        }
    }
    GENERAL_NAMES_free(names);
    return match;
}

static int
challenge_digest_matches(X509_EXTENSION *ext, const char *keyauth)
{
    const ASN1_OCTET_STRING *value = X509_EXTENSION_get_data(ext);
    const unsigned char *der = ASN1_STRING_get0_data(value);
    unsigned char digest[SHA256_DIGEST_LENGTH];

    /* extnValue contains the DER of a 32-byte OCTET STRING, not a raw digest. */
    return ASN1_STRING_length(value) == 2 + SHA256_DIGEST_LENGTH
           && der[0] == V_ASN1_OCTET_STRING && der[1] == SHA256_DIGEST_LENGTH
           && SHA256((const unsigned char *) keyauth, strlen(keyauth), digest) != NULL
           && memcmp(der + 2, digest, sizeof(digest)) == 0;
}

/* The throwaway certificate a managed server presents without a stored leaf. */
static int
is_bootstrap(X509 *leaf)
{
    char       cn[32];
    EVP_PKEY  *key = X509_get0_pubkey(leaf);

    return X509_NAME_get_text_by_NID(X509_get_subject_name(leaf), NID_commonName,
                                     cn, sizeof(cn)) > 0
           && strcmp(cn, "localhost") == 0
           && key != NULL && X509_verify(leaf, key) == 1;
}

static void
record_alert(const SSL *ssl, int event, int value)
{
    (void) ssl;

    if (event == (SSL_CB_READ | SSL_CB_ALERT)) {
        peer_alert = value & 255;
    }
}

int
main(int argc, char **argv)
{
    struct sockaddr_in addr = { .sin_family = AF_INET };
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    BIO *pem = NULL;
    X509 *leaf = NULL, *expected = NULL;
    ASN1_OBJECT *challenge_oid = NULL;
    X509_EXTENSION *challenge_ext = NULL;
    const unsigned char *alpn;
    unsigned int alpn_len;
    const char *group, *want_alpn;
    unsigned char alpn_offer[256];
    char *end;
    long port;
    int fd = -1, version, rc = 1, hs, ext, group_matches, bootstrap;

    if (argc < 8 || argc > 9
        || (strcmp(argv[6], "challenge") == 0
            ? argc != 9 || argv[8][0] == '\0' || strcmp(argv[7], "acme-tls/1") != 0
            : argc != 8))
    {
        fprintf(stderr, "usage: %s PORT SNI|- 12|13 GROUPS GROUP|alert|internal|protocol "
                "LEAF|bootstrap|challenge ALPN|- [KEY_AUTHORIZATION for challenge]\n",
                argv[0]);
        return 1;
    }

    bootstrap = strcmp(argv[6], "bootstrap") == 0;

    errno = 0;
    port = strtol(argv[1], &end, 10);
    if (errno || *end != '\0' || port < 1 || port > 65535) {
        goto done;
    }
    addr.sin_port = htons((unsigned short) port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (strcmp(argv[3], "13") == 0) {
        version = TLS1_3_VERSION;
    } else if (strcmp(argv[3], "12") == 0) {
        version = TLS1_2_VERSION;
    } else {
        goto done;
    }

    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL || !SSL_CTX_set_min_proto_version(ctx, version)
        || !SSL_CTX_set_max_proto_version(ctx, version))
    {
        goto done;
    }
    SSL_CTX_set_info_callback(ctx, record_alert);

    if (!bootstrap && strcmp(argv[6], "challenge") != 0) {
        pem = BIO_new_file(argv[6], "r");
        if (pem == NULL || (expected = PEM_read_bio_X509(pem, NULL, NULL, NULL)) == NULL
            || !X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), expected))
        {
            goto done;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }

    ssl = SSL_new(ctx);
    if (ssl != NULL) {
        SSL_set_msg_callback(ssl, record_server_hello);
    }
    if (ssl == NULL || !SSL_set1_groups_list(ssl, argv[4])
        || (strcmp(argv[2], "-") != 0 && !SSL_set_tlsext_host_name(ssl, argv[2])))
    {
        goto done;
    }

    want_alpn = argv[7];
    if (strcmp(want_alpn, "-") != 0) {
        size_t len = strlen(want_alpn);
        if (len == 0 || len > 255) {
            goto done;
        }
        alpn_offer[0] = (unsigned char) len;
        memcpy(alpn_offer + 1, want_alpn, len);
        if (SSL_set_alpn_protos(ssl, alpn_offer, (unsigned int) len + 1) != 0) {
            goto done;
        }
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (const struct sockaddr *) &addr, sizeof(addr)) < 0) {
        rc = errno == ECONNREFUSED ? 2 : 1;
        perror("loopback connect");
        goto done;
    }
    if (!SSL_set_fd(ssl, fd)) {
        goto done;
    }

    hs = SSL_connect(ssl);
    leaf = SSL_get1_peer_certificate(ssl);

    if (strcmp(argv[5], "alert") == 0 || strcmp(argv[5], "internal") == 0
        || strcmp(argv[5], "protocol") == 0)
    {
        int want_alert = strcmp(argv[5], "alert") == 0 ? SSL_AD_HANDSHAKE_FAILURE
                         : strcmp(argv[5], "protocol") == 0 ? SSL_AD_PROTOCOL_VERSION
                         : SSL_AD_INTERNAL_ERROR;
        if (hs != 1 && peer_alert == want_alert && leaf == NULL) {
            printf("peer-alert=%d no-peer-leaf\n", peer_alert);
            rc = 0;
        }
        goto done;
    }

    if (hs != 1 || SSL_version(ssl) != version || leaf == NULL) {
        goto done;
    }

    if (expected != NULL) {
        if (SSL_get_verify_result(ssl) != X509_V_OK || X509_cmp(leaf, expected) != 0) {
            fprintf(stderr, "unexpected TLS leaf\n");
            goto done;
        }
    } else if (bootstrap) {
        if (!is_bootstrap(leaf)) {
            fprintf(stderr, "unexpected TLS leaf, not the bootstrap certificate\n");
            goto done;
        }
    } else {
        challenge_oid = OBJ_txt2obj("1.3.6.1.5.5.7.1.31", 1);
        ext = challenge_oid == NULL ? -1 : X509_get_ext_by_OBJ(leaf, challenge_oid, -1);
        challenge_ext = ext < 0 ? NULL : X509_get_ext(leaf, ext);
        if (challenge_ext == NULL || !X509_EXTENSION_get_critical(challenge_ext)
            || X509_get_ext_by_OBJ(leaf, challenge_oid, ext) != -1
            || !challenge_san_matches(leaf, argv[2]))
        {
            fprintf(stderr, "invalid critical acmeIdentifier or acme-tls/1 SAN\n");
            goto done;
        }
    }

    SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
    if (strcmp(want_alpn, "-") != 0
        && (alpn_len != strlen(want_alpn) || memcmp(alpn, want_alpn, alpn_len) != 0))
    {
        fprintf(stderr, "unexpected ALPN\n");
        goto done;
    }

    group = SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl));
    group_matches = group != NULL && strcmp(group, argv[5]) == 0;
    if (challenge_ext != NULL && !challenge_digest_matches(challenge_ext, argv[8])) {
        if (!group_matches) {
            fprintf(stderr, "invalid acmeIdentifier and unexpected TLS group\n");
            goto done;
        }
        fprintf(stderr, "%s group=%s leaf=challenge alpn=%s acmeIdentifier-mismatch\n",
                SSL_get_version(ssl), group, want_alpn);
        rc = CHALLENGE_DIGEST_MISMATCH;
    } else if (!group_matches) {
        fprintf(stderr, "%s group-mismatch expected=%s actual=%s leaf=%s\n",
                SSL_get_version(ssl), argv[5], group != NULL ? group : "(none)",
                challenge_ext != NULL ? "challenge"
                : bootstrap ? "bootstrap" : "verified");
        rc = 3;
    } else if (env_flag("PQC_GROUPS_EXPECT_HRR") && !saw_hrr) {
        fprintf(stderr, "%s group=%s without HelloRetryRequest\n",
                SSL_get_version(ssl), group);
    } else {
        printf("%s group=%s leaf=%s alpn=%s\n", SSL_get_version(ssl), group,
               expected != NULL ? "verified" : bootstrap ? "bootstrap" : "challenge",
               want_alpn);
        rc = 0;
        if (env_flag("PQC_GROUPS_RESUME")) {
            rc = resume_check(ctx, ssl, &addr, argv[2], argv[4], argv[5]);
        } else if (env_flag("PQC_GROUPS_NO_TICKET")) {
            rc = no_ticket_check(ssl);
        }
    }

done:
    if (rc == 1) {
        fprintf(stderr, "handshake assertion failed (peer alert %d)\n", peer_alert);
        ERR_print_errors_fp(stderr);
    }
    ASN1_OBJECT_free(challenge_oid);
    X509_free(expected);
    X509_free(leaf);
    BIO_free(pem);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    if (fd >= 0) {
        (void) close(fd);
    }
    return rc;
}

#endif
