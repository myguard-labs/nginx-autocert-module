/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Run ngx_autocert_order_publish_pq() on real files: stages left by a
 * crash, what a publication must leave alone, and the snapshot header.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <sys/wait.h>
#include "ngx_autocert_shared.h"

static ngx_int_t test_renameat2(int oldfd, const char *old, int newfd,
    const char *new, unsigned flags);
static int test_renameat(int oldfd, const char *old, int newfd,
    const char *new);

static time_t test_time(time_t *out);

/* Set: the owner of this inode cannot be read (win32 only). */
static ino_t  unreadable_ino;
#undef ngx_autocert_owner_check
#define ngx_autocert_owner_check(fd, st, log)                                 \
    ((void) (fd), (void) (log),                                               \
     (st)->st_ino == unreadable_ino ? NGX_ERROR                               \
     : (st)->st_uid == geteuid() ? NGX_OK : NGX_DECLINED)

#define ngx_autocert_renameat2 test_renameat2
#define renameat test_renameat   /* over an existing snapshot */
#define time(out) test_time(out)
#include "../../../src/ngx_autocert_order.c"
#undef time
#undef renameat
#undef ngx_autocert_renameat2

#define HOST "pq.example.com"

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "FAIL: %s (line %d)\n", #condition, __LINE__);    \
            abort();                                                          \
        }                                                                     \
    } while (0)

static ngx_cycle_t cycle;
static ngx_log_t log_object;
volatile ngx_cycle_t *ngx_cycle = &cycle;
ngx_pid_t ngx_pid;

static ngx_autocert_order_t order;
static char root[NGX_MAX_PATH];

/* Set: a publication ends as a crash would, before its rename or link. */
static int crash_before_install;
static unsigned installs;
/* Not 0: the clock stands still at this time. */
static time_t frozen_now;
/* The intermediate starts this many seconds from now. */
static long inter_start = -7200;
/* Not 0: the verified path expires in that many seconds. */
static long verified_expiry;
/* Set: the chain ends inside its last certificate. */
static int cut_chain;
static char last_error[512];


static time_t
test_time(time_t *out)
{
    time_t  t = frozen_now != 0 ? frozen_now : time(NULL);

    if (out != NULL) {
        *out = t;
    }
    return t;
}


void
ngx_debug_point(void)
{
    abort();
}


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    va_list  args;
    u_char  *p;

    (void) level;
    (void) log;
    (void) err;
    va_start(args, fmt);
    p = ngx_vslprintf((u_char *) last_error,
                      (u_char *) last_error + sizeof(last_error) - 1, fmt,
                      args);
    va_end(args);
    *p = '\0';
}


static void
before_install(int fd, const char *staging)
{
    struct stat  st;

    /* The publication's own stage is complete and still there. */
    CHECK(fstatat(fd, staging, &st, AT_SYMLINK_NOFOLLOW) == 0
          && st.st_size > 0);
    if (crash_before_install) {
        _exit(0);
    }
    installs++;
}


static ngx_int_t
test_renameat2(int oldfd, const char *old, int newfd, const char *new,
    unsigned flags)
{
    before_install(oldfd, old);
    return ngx_autocert_renameat2(oldfd, old, newfd, new, flags);
}


static int
test_renameat(int oldfd, const char *old, int newfd, const char *new)
{
    before_install(oldfd, old);
    return renameat(oldfd, old, newfd, new);
}


static const char *
path_of(const char *leaf)
{
    static char  path[NGX_MAX_PATH + 64];

    snprintf(path, sizeof(path), "%s/.pqc/" HOST "/%s", root, leaf);
    return path;
}


static int
present(const char *leaf)
{
    struct stat  st;

    if (lstat(path_of(leaf), &st) == 0) {
        return 1;
    }
    CHECK(errno == ENOENT);
    return 0;
}


/* The file cases use a P-256 key, which every libcrypto can make. The header
 * writer then sees ML-DSA-65; check_algorithm() turns this off. */
static int  substitute_algorithm = 1;

const ngx_autocert_mldsa_t *__real_ngx_autocert_mldsa_by_key(
    const EVP_PKEY *key);
const ngx_autocert_mldsa_t *__wrap_ngx_autocert_mldsa_by_key(
    const EVP_PKEY *key);

const ngx_autocert_mldsa_t *
__wrap_ngx_autocert_mldsa_by_key(const EVP_PKEY *key)
{
    if (substitute_algorithm) {
        return ngx_autocert_mldsa_by_name((const u_char *) "ML-DSA-65",
                                          sizeof("ML-DSA-65") - 1);
    }

    return __real_ngx_autocert_mldsa_by_key(key);
}


/* Append one self-signed certificate valid from `from` to `to`, in seconds
 * from now. */
static void
add_cert(BIO *bio, long from, long to)
{
    X509  *x = X509_new();

    time_t  now = test_time(NULL);

    CHECK(x != NULL && X509_set_version(x, 2) == 1
          && ASN1_INTEGER_set(X509_get_serialNumber(x), 1) == 1
          && ASN1_TIME_set(X509_getm_notBefore(x), now + from) != NULL
          && ASN1_TIME_set(X509_getm_notAfter(x), now + to) != NULL
          && X509_set_pubkey(x, order.cert_key) == 1
          && X509_sign(x, order.cert_key, EVP_sha256()) > 0
          && PEM_write_bio_X509(bio, x) == 1);
    X509_free(x);
}


static void
set_time(struct tm *tm, long offset)
{
    time_t  t = test_time(NULL) + offset;

    CHECK(gmtime_r(&t, tm) != NULL);
}


/* Publish a leaf valid for a day, with an intermediate that expires in
 * `inter` seconds unless that is 0. */
static ngx_int_t
publish(ngx_uint_t variant, long inter)
{
    BIO                           *bio = BIO_new(BIO_s_mem());
    char                          *pem;
    ngx_int_t                      rc;
    ngx_autocert_pqc_validation_t  v;

    CHECK(bio != NULL);
    add_cert(bio, -7200, 86400);
    if (inter != 0) {
        add_cert(bio, inter_start, inter);
    }

    ngx_memzero(&v, sizeof(v));
    v.recordable = 1;
    v.chain.len = BIO_get_mem_data(bio, &pem);
    v.chain.data = (u_char *) pem;
    ngx_str_set(&v.certificate_url, "https://ca.test/cert/1");
    set_time(&v.not_before, -7200);
    set_time(&v.not_after, 86400);
    if (verified_expiry != 0) {
        v.x509_verified = 1;
        set_time(&v.chain_not_before, -7200);
        set_time(&v.chain_not_after, verified_expiry);
    }
    if (cut_chain) {
        v.chain.len -= 40;
    }

    last_error[0] = '\0';
    rc = ngx_autocert_order_publish_pq(&order, variant, &v);
    BIO_free(bio);
    return rc;
}


/* Leave the stage of `variant` behind, as a crash before the install does. */
static void
crash(ngx_uint_t variant)
{
    int    status;
    pid_t  pid = fork();

    CHECK(pid != -1);
    if (pid == 0) {
        crash_before_install = 1;
        (void) publish(variant, 0);
        _exit(1);
    }
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}


static void
check_stale_stages(void)
{
    struct stat  before, after;

    /* The order that left alternate-1.tmp is followed by one without it. */
    crash(1);
    CHECK(present("alternate-1.tmp") && !present("alternate-1"));
    CHECK(publish(0, 0) == NGX_OK);
    CHECK(present("standalone") && !present("standalone.tmp"));
    CHECK(!present("alternate-1.tmp"));

    /* The same for the standalone stage; live snapshots are not touched. */
    CHECK(stat(path_of("standalone"), &before) == 0);
    crash(0);
    CHECK(present("standalone.tmp"));
    CHECK(publish(1, 0) == NGX_OK);
    CHECK(present("alternate-1") && !present("standalone.tmp"));
    crash(2);
    CHECK(present("alternate-2.tmp"));
    CHECK(publish(1, 0) == NGX_OK);
    CHECK(!present("alternate-2.tmp"));
    CHECK(stat(path_of("standalone"), &after) == 0);
    CHECK(after.st_ino == before.st_ino && after.st_size == before.st_size);

    /* What is not a private file of ours stays and stops nothing. */
    CHECK(mkdir(path_of("alternate-1.tmp"), 0700) == 0);
    CHECK(symlink("standalone", path_of("alternate-2.tmp")) == 0);
    CHECK(publish(0, 0) == NGX_OK);
    CHECK(present("alternate-1.tmp") && present("alternate-2.tmp"));
    CHECK(present("alternate-1") && present("standalone"));
    CHECK(rmdir(path_of("alternate-1.tmp")) == 0);
    CHECK(unlink(path_of("alternate-2.tmp")) == 0);

    /* So does a stage that still has a second name. */
    crash(2);
    {
        char  stage[NGX_MAX_PATH + 64];

        ngx_cpystrn((u_char *) stage, (u_char *) path_of("alternate-2.tmp"),
                    sizeof(stage));
        CHECK(link(stage, path_of("held")) == 0);
        CHECK(publish(0, 0) == NGX_OK);
        CHECK(present("alternate-2.tmp"));
        CHECK(unlink(path_of("held")) == 0);
    }
    CHECK(publish(0, 0) == NGX_OK);
    CHECK(!present("alternate-2.tmp"));

    /* And one whose owner cannot be read. */
    crash(2);
    CHECK(stat(path_of("alternate-2.tmp"), &after) == 0);
    unreadable_ino = after.st_ino;
    CHECK(publish(0, 0) == NGX_OK);
    CHECK(present("alternate-2.tmp"));
    unreadable_ino = 0;
    CHECK(publish(0, 0) == NGX_OK);
    CHECK(!present("alternate-2.tmp"));
}


/* The start of the standalone snapshot, cut after its header. */
static const char *
header(void)
{
    char        *end;
    FILE        *file = fopen(path_of("standalone"), "r");
    size_t       n;
    static char  buf[NGX_AUTOCERT_PQ_HEADER_MAX + 1];

    CHECK(file != NULL);
    n = fread(buf, 1, sizeof(buf) - 1, file);
    buf[n] = '\0';
    CHECK(fclose(file) == 0);
    end = strstr(buf, "\n\n");
    CHECK(end != NULL);
    end[1] = '\0';
    return buf;
}


/* Copy the generation id of a header of this version. */
static void
generation(char version, char id[NGX_AUTOCERT_PQ_GENERATION_LEN + 1])
{
    size_t              i;
    const char         *p = header();
    char                first[] = "autocert-pq ?\ngeneration=";

    *strchr(first, '?') = version;
    CHECK(strncmp(p, first, sizeof(first) - 1) == 0);
    p += sizeof(first) - 1;
    for (i = 0; i < NGX_AUTOCERT_PQ_GENERATION_LEN; i++) {
        CHECK((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f'));
        id[i] = p[i];
    }
    id[i] = '\0';
    CHECK(strncmp(p + i, "\nvariant=standalone\n", 20) == 0);
}


/* Publish, and check that chain_not_after, the header's last line, is
 * `offset` seconds after the publication. */
static void
check_chain_expiry(long inter, long offset)
{
    time_t       before = time(NULL), at;
    struct tm    tm;
    const char  *line, *end;

    CHECK(publish(0, inter) == NGX_OK);
    line = strstr(header(), "\nchain_not_after=");
    CHECK(line != NULL);
    ngx_memzero(&tm, sizeof(tm));
    CHECK(sscanf(line, "\nchain_not_after=%4d-%2d-%2dT%2d:%2d:%2d",
                 &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour,
                 &tm.tm_min, &tm.tm_sec) == 6);
    end = strchr(line, 'Z');
    CHECK(end != NULL && strcmp(end, "Z\n") == 0);
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    at = timegm(&tm);
    CHECK(at >= before + offset && at <= time(NULL) + offset);
}


static void
check_header(void)
{
    char         a[NGX_AUTOCERT_PQ_GENERATION_LEN + 1];
    char         b[NGX_AUTOCERT_PQ_GENERATION_LEN + 1];
    unsigned     before;
    struct stat  was, is;

    /* The earliest expiry in the chain: the leaf's, or an intermediate's. */
    check_chain_expiry(0, 86400);
    generation('2', a);
    check_chain_expiry(3600, 3600);
    generation('2', b);
    CHECK(strcmp(a, b) != 0);
    check_chain_expiry(2 * 86400, 86400);

    /* What the worker would refuse does not replace the live snapshot. */
    CHECK(stat(path_of("standalone"), &was) == 0);
    before = installs;
    CHECK(publish(0, -60) == NGX_ERROR);
    inter_start = 3600;
    CHECK(publish(0, 7200) == NGX_ERROR);
    CHECK(strstr(last_error, "not currently valid") != NULL);
    /* Nor is it stored where there is no snapshot yet. */
    CHECK(!present("alternate-2"));
    CHECK(publish(2, 7200) == NGX_ERROR);
    CHECK(!present("alternate-2") && !present("alternate-2.tmp"));
    inter_start = -7200;
    verified_expiry = -60;
    CHECK(publish(0, 0) == NGX_ERROR);
    verified_expiry = 0;
    cut_chain = 1;
    CHECK(publish(0, 3600) == NGX_ERROR);
    cut_chain = 0;
    CHECK(installs == before && !present("standalone.tmp"));
    CHECK(stat(path_of("standalone"), &is) == 0);
    CHECK(is.st_ino == was.st_ino && is.st_size == was.st_size);

    verified_expiry = 3600;
    CHECK(publish(0, 0) == NGX_OK);
    verified_expiry = 0;

    /* An intermediate that starts now is valid; one second later is not. */
    frozen_now = time(NULL);
    inter_start = 1;
    CHECK(publish(0, 7200) == NGX_ERROR);
    inter_start = 0;
    CHECK(publish(0, 7200) == NGX_OK);
    inter_start = -7200;
    frozen_now = 0;
}


/* The header names the key it is stored with, whatever the order asked for. */
static void
check_algorithm(void)
{
    static const char *const  names[] = { "ML-DSA-44", "ML-DSA-65" };
    EVP_PKEY                      *saved = order.cert_key;
    char                           want[32];
    size_t                         i;
    struct tm                      expiry;
    ngx_int_t                      rc;
    ngx_str_t                      name = ngx_string("standalone"), header;
    u_char                         buf[4096];
    ngx_autocert_pqc_validation_t  v;

    ngx_memzero(&v, sizeof(v));
    ngx_str_set(&v.certificate_url, "https://ca.test/cert/1");
    set_time(&v.not_before, -7200);
    set_time(&v.not_after, 86400);
    set_time(&expiry, 86400);
    substitute_algorithm = 0;
    header.data = buf;

    for (i = 0; i < 2; i++) {
        order.cert_key = EVP_PKEY_Q_keygen(NULL, NULL, names[i]);
        if (order.cert_key == NULL) {
            printf("skip: libcrypto has no %s\n", names[i]);
            continue;
        }
        order.pqc_alg = ngx_autocert_mldsa_by_name(
                            (const u_char *) names[1 - i], strlen(names[i]));
        rc = ngx_autocert_order_pq_header(&order, &v, &expiry, &name, &header,
                                          sizeof(buf) - 1, 1);
        CHECK(rc == NGX_OK);
        buf[header.len] = '\0';
        snprintf(want, sizeof(want), "\nalgorithm=%s\n", names[i]);
        CHECK(strstr((char *) buf, want) != NULL);
        EVP_PKEY_free(order.cert_key);
    }

    ERR_clear_error();
    order.pqc_alg = NULL;
    order.cert_key = saved;
    CHECK(ngx_autocert_order_pq_header(&order, &v, &expiry, &name, &header,
                                       sizeof(buf) - 1, 1) == NGX_ERROR);
    substitute_algorithm = 1;
}


/* PQC-18a: only a proven strict order writes version 3, which is version 2
 * with one more line at the end. A strict order without the proof stores
 * nothing. */
static void
check_strict(void)
{
    static const char  last[] = "\nvalidator=pq-tls-alpn-01\n";
    char               id[NGX_AUTOCERT_PQ_GENERATION_LEN + 1];
    char               v2[NGX_AUTOCERT_PQ_HEADER_MAX + 1], *p;
    size_t             len;
    unsigned           before;
    struct stat        was, is;

    frozen_now = time(NULL);
    CHECK(publish(0, 0) == NGX_OK);
    generation('2', id);
    CHECK(strstr(header(), "validator") == NULL);
    snprintf(v2, sizeof(v2), "%s", header());

    CHECK(stat(path_of("standalone"), &was) == 0);
    before = installs;
    order.pqc_strict = 1;
    CHECK(publish(0, 0) == NGX_ERROR);
    CHECK(strstr(last_error, "is not proven") != NULL);
    CHECK(publish(2, 0) == NGX_ERROR);
    CHECK(installs == before && !present("alternate-2"));
    CHECK(stat(path_of("standalone"), &is) == 0 && is.st_ino == was.st_ino);

    order.pqc_proven = 1;
    CHECK(publish(0, 0) == NGX_OK);
    generation('3', id);
    len = strlen(header());
    CHECK(len > sizeof(last) - 1
          && strcmp(header() + len - (sizeof(last) - 1), last) == 0);

    /* The rest is version 2: only the version and the random id differ, and
     * the certificate and key lengths of the new ECDSA signature. */
    p = strstr(v2, "\nvariant=");
    CHECK(p != NULL && strstr(v2, "\nchain_bytes=") != NULL
          && strstr(header(), "\nvariant=") != NULL);
    CHECK(strncmp(p, strstr(header(), "\nvariant="),
                  strstr(v2, "\nchain_bytes=") - p) == 0);
    p = strstr(v2, "\nchain_not_after=");
    CHECK(p != NULL && strstr(header(), p) != NULL);

    order.pqc_strict = 0;
    order.pqc_proven = 0;
    frozen_now = 0;
}


/* The longest header of each version, against what the reader accepts. */
static void
check_longest(void)
{
    u_char                         domain[253], profile[64];
    u_char                         buf[NGX_AUTOCERT_PQ_HEADER_MAX + 256];
    ngx_uint_t                     proven;
    ngx_str_t                      name = ngx_string("alternate-2"), header;
    ngx_str_t                      saved_domain = order.domain;
    ngx_str_t                      saved_profile = order.profile;
    ngx_autocert_pqc_validation_t  v;

    ngx_memset(domain, 'd', sizeof(domain));
    ngx_memset(profile, 'p', sizeof(profile));
    order.domain.data = domain;
    order.domain.len = sizeof(domain);
    order.profile.data = profile;
    order.profile.len = sizeof(profile);
    order.challenge = NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01;

    ngx_memzero(&v, sizeof(v));
    ngx_str_set(&v.certificate_url, "https://ca.test/cert/1");
    set_time(&v.not_before, -7200);
    set_time(&v.not_after, 86400);
    v.mtc = 1;
    v.x509_verified = 1;
    v.mtc_landmarks_loaded = 1;
    v.chain.len = 256 * 1024;
    header.data = buf;

    for (proven = 0; proven < 2; proven++) {
        order.pqc_proven = proven;
        order.authz_uncertain = !proven;
        CHECK(ngx_autocert_order_pq_header(&order, &v, &v.not_after, &name,
                                           &header, sizeof(buf) - 1, 16 * 1024)
              == NGX_OK);
        printf("longest version %lu header: %lu of %d bytes\n",
               (unsigned long) proven + 2, (unsigned long) header.len,
               NGX_AUTOCERT_PQ_HEADER_MAX);
        CHECK(header.len < NGX_AUTOCERT_PQ_HEADER_MAX);
    }

    order.domain = saved_domain;
    order.profile = saved_profile;
    order.challenge = NGX_AUTOCERT_CHALLENGE_HTTP_01;
    order.pqc_proven = 0;
    order.authz_uncertain = 0;
}


int
main(int argc, char **argv)
{
    CHECK(argc == 2);
    snprintf(root, sizeof(root), "%s", argv[1]);
    CHECK(chmod(root, 0700) == 0);

    ngx_pagesize = getpagesize();
    log_object.log_level = NGX_LOG_DEBUG_ALL;
    cycle.log = &log_object;
    ngx_time_init();

    order.log = &log_object;
    order.pool = ngx_create_pool(4096, &log_object);
    order.cert_key = EVP_EC_gen("P-256");
    CHECK(order.pool != NULL && order.cert_key != NULL);
    ngx_str_set(&order.domain, HOST);
    ngx_str_set(&order.profile, "tlsserver");
    ngx_str_set(&order.directory_url, "https://ca.test/dir");
    ngx_str_set(&order.order_url, "https://ca.test/order/1");
    order.store_path.data = (u_char *) root;
    order.store_path.len = strlen(root);

    check_stale_stages();
    check_header();
    check_algorithm();
    check_strict();
    check_longest();

    CHECK(installs != 0);
    EVP_PKEY_free(order.cert_key);
    ngx_destroy_pool(order.pool);
    printf("ok: PQ snapshot publication\n");
    return 0;
}
