/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The driver without renameat2(), sliced from ngx_autocert_driver.c, on a real
 * directory: the certificate check and the start-up seed put an interrupted
 * store update back, and the legacy account key moves to its CA directory.
 *
 * A stopped process keeps what it wrote, so the crash cases do not prove that
 * the data is flushed before the legacy name goes. The call order does that.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_account.h"
#include "ngx_autocert_ident.h"
#include "ngx_autocert_ari.h"
#include "ngx_autocert_order.h"
#include "ngx_autocert_pqdue.h"
#include "ngx_autocert_requests.h"
#include "ngx_http_autocert_crypto.h"
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

#define CRASHED  42

volatile ngx_cycle_t *ngx_cycle;
ngx_pid_t ngx_pid;

static unsigned  checks, failures;
static char      root[512], store[640];
static int       sfd = -1;
static ngx_log_t test_log;
static ngx_cycle_t cycle;
static unsigned  warns, notices;

#define CHECK(cond, ...)                                                    \
    do {                                                                    \
        checks++;                                                           \
        if (!(cond)) {                                                      \
            printf("FAIL line %d: %s: ", __LINE__, #cond);                  \
            printf(__VA_ARGS__);                                            \
            printf("\n");                                                   \
            failures++;                                                     \
        }                                                                   \
    } while (0)


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
#ifdef ngx_src_file
    (void) filename;
#endif
    (void) log; (void) err; (void) fmt;
    warns += (level <= NGX_LOG_WARN);
    notices += (level == NGX_LOG_NOTICE);
}


/* File operations of the account key move. */
static unsigned  ops, crash_at, fail_flush, flushes;
static int       link_errno, unlink_fails;
static char      trace[64];

static void
did(char op)
{
    size_t  n = strlen(trace);

    if (n + 1 < sizeof(trace)) {
        trace[n] = op;
        trace[n + 1] = '\0';
    }
    if (++ops == crash_at) {
        _exit(CRASHED);
    }
}


static int
hook_linkat(int ofd, const char *from, int nfd, const char *to, int flags)
{
    int  rc, err;

    if (link_errno) {
        errno = link_errno;
        return -1;
    }
    rc = ngx_autocert_linkat(ofd, from, nfd, to, flags);
    err = errno;
    if (rc == 0) {
        did('L');
    }
    errno = err;
    return rc;
}


static int
hook_unlinkat(int dfd, const char *name, int flags)
{
    int  rc;

    if (unlink_fails) {
        errno = EIO;
        return -1;
    }
    rc = ngx_autocert_unlinkat(dfd, name, flags);
    if (rc == 0) {
        did('U');
    }
    return rc;
}


static int
hook_fsync_dir(int fd)
{
    if (++flushes == fail_flush) {
        errno = EIO;
        return -1;
    }
    if (fsync(fd) == -1) {
        return -1;
    }
    did('D');
    return 0;
}


/* The registry and the configured names, as the seed sees them. */
static char       restored[128];
static ngx_uint_t restored_state;
static ngx_uint_t served;

static ngx_uint_t
ngx_autocert_name_is_config(ngx_str_t *host, ngx_str_t **covering)
{
    (void) host; (void) covering;
    return 0;
}


ngx_int_t
ngx_autocert_requests_ensure(ngx_shm_zone_t *zone, ngx_str_t *host)
{
    (void) zone; (void) host;
    return NGX_AUTOCERT_REQ_REQUESTED;
}


ngx_int_t
ngx_autocert_requests_available(ngx_shm_zone_t *zone, ngx_str_t *host)
{
    (void) zone; (void) host;
    return served;
}


ngx_int_t
ngx_autocert_requests_set_state(ngx_shm_zone_t *zone, ngx_str_t *host,
    ngx_uint_t state, time_t next_eligible)
{
    (void) zone; (void) next_eligible;
    snprintf(restored, sizeof(restored), "%.*s", (int) host->len, host->data);
    restored_state = state;
    return NGX_OK;
}


static unsigned  recoveries;

static ngx_int_t
count_recover(ngx_log_t *log, int cfd, ngx_str_t *name)
{
    recoveries++;
    return ngx_autocert_order_recover(log, cfd, name);
}


static time_t      ngx_autocert_sched_window;
static time_t      ngx_autocert_chain_hold_tell;
static ngx_uint_t  ngx_autocert_seed_key_type = NGX_HTTP_AUTOCERT_KEY_P256;

#define ngx_autocert_order_recover  count_recover
#define ngx_autocert_linkat         hook_linkat
#define ngx_autocert_unlinkat       hook_unlinkat
#undef ngx_autocert_fsync_dir
#define ngx_autocert_fsync_dir      hook_fsync_dir
#include "driver_recover.inc"


static void
put(const char *name, const void *data, size_t len, mode_t mode)
{
    int  fd = openat(sfd, name, O_CREAT | O_WRONLY | O_TRUNC, mode);

    if (fd < 0 || write(fd, data, len) != (ssize_t) len
        || fchmod(fd, mode) != 0)
    {
        perror(name);
        exit(2);
    }
    close(fd);
}


static int
exists(const char *name)
{
    struct stat  st;

    return fstatat(sfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
}


static const char *
content(const char *name)
{
    static char  buf[64];
    int          fd = openat(sfd, name, O_RDONLY);
    ssize_t      n;

    if (fd < 0) {
        return "-";
    }
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    buf[n < 0 ? 0 : n] = '\0';
    return buf;
}


static void
must_mkdir(const char *name)
{
    if (mkdirat(sfd, name, 0700) != 0 && errno != EEXIST) {
        perror(name);
        exit(2);
    }
}


static void
fresh(void)
{
    static unsigned  n;

    if (sfd != -1) {
        close(sfd);
    }
    snprintf(store, sizeof(store), "%s/s%u", root, ++n);
    if (mkdir(store, 0700) != 0
        || (sfd = open(store, O_RDONLY | O_DIRECTORY)) == -1)
    {
        perror(store);
        exit(2);
    }
    ops = crash_at = fail_flush = flushes = 0;
    link_errno = unlink_fails = 0;
    warns = notices = recoveries = 0;
    memset(trace, 0, sizeof(trace));
}


/* A new EC key, or always the same RSA one, which takes long to make. */
static EVP_PKEY *
make_key(int rsa)
{
    static EVP_PKEY  *rsa_key;

    if (!rsa) {
        return EVP_EC_gen("P-256");
    }
    if (rsa_key == NULL) {
        rsa_key = EVP_RSA_gen(2048);
    }
    if (rsa_key == NULL || EVP_PKEY_up_ref(rsa_key) != 1) {
        return NULL;
    }
    return rsa_key;
}


/* A pair for `name` in `dir`, valid from `start` until `end`. */
static void
put_pair_at(const char *dir, const char *name, int rsa, time_t start,
    time_t end)
{
    EVP_PKEY        *key = make_key(rsa);
    X509            *x = X509_new();
    X509_EXTENSION  *ext;
    BIO             *bio;
    char             san[160], path[256];
    char            *data;
    long             len;

    snprintf(san, sizeof(san), "DNS:%s", name);
    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    if (key == NULL || x == NULL || ext == NULL
        || !X509_set_version(x, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), 1)
        || !ASN1_TIME_set(X509_getm_notBefore(x), start)
        || !ASN1_TIME_set(X509_getm_notAfter(x), end)
        || !X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN",
               MBSTRING_ASC, (const unsigned char *) "t", -1, -1, 0)
        || !X509_NAME_add_entry_by_txt(X509_get_issuer_name(x), "CN",
               MBSTRING_ASC, (const unsigned char *) "i", -1, -1, 0)
        || !X509_set_pubkey(x, key) || !X509_add_ext(x, ext, -1)
        || !X509_sign(x, key, EVP_sha256()))
    {
        fprintf(stderr, "cannot make a certificate\n");
        exit(2);
    }

    must_mkdir(dir);

    bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL);
    len = BIO_get_mem_data(bio, &data);
    snprintf(path, sizeof(path), "%s/privkey%s.pem", dir, rsa ? ".rsa" : "");
    put(path, data, len, 0600);
    BIO_free(bio);

    bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, x);
    len = BIO_get_mem_data(bio, &data);
    snprintf(path, sizeof(path), "%s/fullchain%s.pem", dir, rsa ? ".rsa" : "");
    put(path, data, len, 0644);
    BIO_free(bio);

    X509_EXTENSION_free(ext);
    X509_free(x);
    EVP_PKEY_free(key);
}


/* An EC pair for `name`, valid from yesterday for 90 days, in `dir`. */
static void
put_pair(const char *dir, const char *name)
{
    time_t  now = time(NULL);

    put_pair_at(dir, name, 0, now - 86400, now + 90 * 86400L);
}


/* Store the issuer of the pair in `dir`, which ends at `end`. Its key must be of
 * the type that signed the leaf. */
static void
put_issuer_at(const char *dir, int rsa, time_t end)
{
    BIO             *bio = BIO_new(BIO_s_mem());
    char             path[768];
    char            *data;
    long             len;
    X509            *x = X509_new();
    EVP_PKEY        *key = make_key(rsa);
    X509_EXTENSION  *ext;

    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                              "critical,CA:TRUE");
    if (key == NULL || x == NULL || ext == NULL || bio == NULL
        || !X509_set_version(x, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), 2)
        || !ASN1_TIME_set(X509_getm_notBefore(x), end - 90 * 86400L)
        || !ASN1_TIME_set(X509_getm_notAfter(x), end)
        || !X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN",
               MBSTRING_ASC, (const unsigned char *) "i", -1, -1, 0)
        || !X509_NAME_add_entry_by_txt(X509_get_issuer_name(x), "CN",
               MBSTRING_ASC, (const unsigned char *) "r", -1, -1, 0)
        || !X509_set_pubkey(x, key) || !X509_add_ext(x, ext, -1)
        || !X509_sign(x, key, EVP_sha256()) || !PEM_write_bio_X509(bio, x))
    {
        fprintf(stderr, "cannot make an issuer\n");
        exit(2);
    }

    len = BIO_get_mem_data(bio, &data);
    snprintf(path, sizeof(path), "%s/%s/fullchain%s.pem", store, dir,
             rsa ? ".rsa" : "");
    {
        FILE  *f = fopen(path, "ab");

        if (f == NULL || fwrite(data, 1, len, f) != (size_t) len
            || fclose(f) != 0)
        {
            perror(path);
            exit(2);
        }
    }

    BIO_free(bio);
    X509_EXTENSION_free(ext);
    X509_free(x);
    EVP_PKEY_free(key);
}


static void
put_issuer(const char *dir, long left)
{
    put_issuer_at(dir, 0, time(NULL) + left);
}


static ngx_autocert_conf_t  acf;

static void
use_store(ngx_uint_t layout)
{
    ngx_memzero(&acf, sizeof(acf));
    acf.path.data = (u_char *) store;
    acf.path.len = strlen(store);
    acf.store = layout;
    acf.renew_before = 30 * 86400;
}


static int          due;
static ngx_int_t    read_result;
static time_t       next_at;
static ngx_uint_t   available;

static void
check_name(const char *host, ngx_uint_t key_type)
{
    ngx_str_t  name;

    name.data = (u_char *) host;
    name.len = strlen(host);
    next_at = 0;
    recoveries = 0;
    due = ngx_autocert_name_check(&cycle, &acf, &name, key_type, &available,
                                  NULL, NULL, &read_result, &next_at, NULL);
}


static void
test_name_check(void)
{
    static const ngx_uint_t  layouts[] = {
        NGX_HTTP_AUTOCERT_STORE_SECURE, NGX_HTTP_AUTOCERT_STORE_CERTBOT
    };
    ngx_uint_t  i, certbot;
    char        live[64], old[80];
    time_t      before;

    for (i = 0; i < 2; i++) {
        certbot = layouts[i] == NGX_HTTP_AUTOCERT_STORE_CERTBOT;
        snprintf(live, sizeof(live), "%sa.example", certbot ? "live/" : "");
        snprintf(old, sizeof(old), "%s.~0~", live);

        fresh();
        use_store(layouts[i]);
        check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
        CHECK(due == 1 && read_result == NGX_DECLINED,
              "layout %d, no container: due=%d rc=%d", (int) certbot, due,
              (int) read_result);

        if (certbot) {
            must_mkdir("live");
        }
        check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
        CHECK(due == 1 && read_result == NGX_DECLINED && recoveries == 1,
              "layout %d, nothing stored: due=%d rc=%d", (int) certbot, due,
              (int) read_result);

        put_pair(old, "a.example");
        check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
        CHECK(due == 0 && read_result == NGX_OK && available == 1,
              "layout %d, old pair: due=%d rc=%d", (int) certbot, due,
              (int) read_result);
        CHECK(exists(live) && !exists(old) && recoveries == 1,
              "layout %d: old pair not put back", (int) certbot);

        /* The other type is missing after the recovery: due, one attempt. */
        if (renameat(sfd, live, sfd, old) != 0) {
            perror("renameat");
            exit(2);
        }
        check_name("a.example", NGX_HTTP_AUTOCERT_KEY_RSA2048);
        CHECK(due == 1 && read_result == NGX_DECLINED && recoveries == 1,
              "layout %d, RSA missing: due=%d rc=%d recoveries=%u",
              (int) certbot, due, (int) read_result, recoveries);
        CHECK(exists(live) && !exists(old), "layout %d: RSA check",
              (int) certbot);

        fresh();
        use_store(layouts[i]);
        if (certbot) {
            must_mkdir("live");
        }
        put(old, "x", 1, 0600);
        before = ngx_time();
        check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
        CHECK(due == 0 && read_result == NGX_ERROR && next_at >= before + 60,
              "layout %d, file as old name: due=%d rc=%d next=%ld",
              (int) certbot, due, (int) read_result, (long) next_at);
    }
}


/* An intermediate that ends before the leaf brings the renewal forward. The
 * bounds for the hint of the CA stay those of the leaf. */
static void
test_chain_end(void)
{
    ngx_str_t                name = ngx_string("a.example");
    ngx_uint_t               i;
    ngx_autocert_ari_leaf_t  leaf;

    static const struct {
        const char  *name;
        long         left;              /* of the issuer, 0: none */
        int          due;
        long         next;              /* from now, unless due */
    } cases[] = {
        /* The window is 30 days, or a third of the time since the start. */
        { "no intermediate", 0, 0, 60 * 86400L },
        { "longer intermediate", 200 * 86400L, 0, 60 * 86400L },
        { "shorter intermediate", 20 * 86400L, 0, 13 * 86400L },
        /* The leaf is a day old: one more until the hold is over. */
        { "intermediate that is about to end", 21600, 0, 86400 },
        { "expired intermediate", -1, 0, 86400 }
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        fresh();
        use_store(NGX_HTTP_AUTOCERT_STORE_SECURE);
        put_pair("a.example", "a.example");
        if (cases[i].left != 0) {
            put_issuer("a.example", cases[i].left);
        }

        check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
        CHECK(due == cases[i].due && read_result == NGX_OK && available == 1,
              "%s: due=%d rc=%d available=%d", cases[i].name, due,
              (int) read_result, (int) available);
        CHECK(cases[i].due
              || labs((long) (next_at - ngx_time()) - cases[i].next) <= 60,
              "%s: due in %ld s", cases[i].name,
              (long) (next_at - ngx_time()));

        ngx_memzero(&leaf, sizeof(leaf));
        (void) ngx_autocert_name_check(&cycle, &acf, &name,
                                       NGX_HTTP_AUTOCERT_KEY_P256, NULL, NULL,
                                       NULL, NULL, NULL, &leaf);
        CHECK(labs((long) (leaf.not_after - ngx_time()) - 90 * 86400L) <= 60
              && labs((long) (leaf.not_before - ngx_time()) + 86400L) <= 60,
              "%s: bounds for the hint", cases[i].name);
    }
}


/* A CA that keeps sending an issuer that has ended: every hour a sweep, and an
 * order whenever the name is due. Returns the most orders in any seven days. */
static unsigned
most_orders(ngx_uint_t runtime, ngx_uint_t types, ngx_uint_t restart,
    time_t chain_left)
{
    static ngx_uint_t        keys[] = {
        NGX_HTTP_AUTOCERT_KEY_P256, NGX_HTTP_AUTOCERT_KEY_RSA2048
    };
    time_t                   start, t, orders[2 * 21 * 24];
    unsigned                 i, j, k, n = 0, first = 0, most = 0;
    ngx_str_t                host = ngx_string("h.example");
    ngx_array_t              key_types;
    ngx_autocert_seed_ctx_t  ctx;

    fresh();
    use_store(NGX_HTTP_AUTOCERT_STORE_SECURE);
    ngx_memzero(&key_types, sizeof(key_types));
    key_types.elts = keys;
    key_types.nelts = types;
    acf.cert_key_types = &key_types;
    ctx.cycle = &cycle;
    ctx.acf = &acf;

    /* In the past, so that every certificate has started. */
    start = time(NULL) - 30 * 86400L;
    for (k = 0; k < types; k++) {
        put_pair_at("h.example", "h.example", k, start - 10 * 86400L,
                    start + 80 * 86400L);
        put_issuer_at("h.example", k, start - 1);
    }

    for (t = start; t < start + 21 * 86400L; t += 3600) {
        ngx_cached_time->sec = t;

        if (restart) {
            /* Nothing but the store is left. */
            ngx_autocert_sched_window = 0;
            ngx_autocert_chain_hold_tell = 0;
            if (runtime) {
                restored_state = 0;
                CHECK(ngx_autocert_seed_restore_entry(&ctx, &host) == NGX_OK
                      && restored_state == NGX_AUTOCERT_REQ_ISSUED,
                      "the restart lost the host");
            }
        }

        /* A runtime host has only the first key type. */
        for (k = 0; k < (runtime ? 1 : types); k++) {
            check_name("h.example", keys[k]);
            CHECK(read_result == NGX_OK && available == 1, "not served");
            if (!due) {
                CHECK(next_at > t, "not due, but no later time");
                continue;
            }
            first += (t == start);
            orders[n++] = t;
            put_pair_at("h.example", "h.example", k, t - 3600,
                        t - 3600 + 90 * 86400L);
            put_issuer_at("h.example", k, t + chain_left);
        }
    }

    CHECK(first == (runtime ? 1 : types), "%u old certificates renewed first",
          first);

    for (i = 0; i < n; i++) {
        for (j = i; j < n && orders[j] < orders[i] + 7 * 86400L; j++) {
            most = ngx_max(most, j - i + 1);
        }
    }

    ngx_time_update();
    acf.cert_key_types = NULL;
    return most;
}


/* A chain that ends too early may not use up the orders the CA allows. */
static void
test_chain_hold(void)
{
    static const long  left[] = { -1, 6 * 3600L, 60 * 3600L };
    ngx_uint_t         i, runtime, types, restart;
    unsigned           n;
    time_t             now, start;

    for (i = 0; i < sizeof(left) / sizeof(left[0]); i++) {
        for (runtime = 0; runtime < 2; runtime++) {
            for (types = 1; types < 3; types++) {
                for (restart = 0; restart < 2; restart++) {
                    n = most_orders(runtime, types, restart, left[i]);
                    printf("%s, %s, %s, chain ends after %ld h: %u orders in "
                           "7 days\n", runtime ? "runtime" : "configured",
                           types == 2 ? "EC and RSA" : "EC",
                           restart ? "a restart each hour" : "no restart",
                           left[i] / 3600, n);
                    CHECK(n >= 2 && n <= 5, "%u orders in 7 days", n);
                }
            }
        }
    }

    /* The exact end of the hold, and one warning for a hold. */
    fresh();
    use_store(NGX_HTTP_AUTOCERT_STORE_SECURE);
    now = time(NULL);
    start = now - 2 * 86400L;
    put_pair_at("a.example", "a.example", 0, start, start + 90 * 86400L);
    put_issuer_at("a.example", 0, start + 3600);
    ngx_autocert_chain_hold_tell = 0;
    ngx_autocert_sched_window = 0;
    ngx_cached_time->sec = now - 1;
    warns = 0;
    check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
    CHECK(due == 0 && next_at == now && warns == 1, "held: due=%d warns=%u",
          due, warns);
    CHECK(ngx_autocert_sched_window == 30 * 86400,
          "the short chain sets the sweep: %ld",
          (long) ngx_autocert_sched_window);
    check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
    CHECK(due == 0 && warns == 1, "warned again: %u", warns);
    ngx_cached_time->sec = now;
    check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
    CHECK(due == 1, "the hold is over");

    /* A leaf that is due by itself is not held. */
    put_pair_at("a.example", "a.example", 0, now - 7200, now + 3600);
    put_issuer_at("a.example", 0, now - 1);
    ngx_cached_time->sec = now - 1;
    check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
    CHECK(due == 0 && next_at == now, "before its window: due=%d", due);
    ngx_cached_time->sec = now;
    check_name("a.example", NGX_HTTP_AUTOCERT_KEY_P256);
    CHECK(due == 1, "a leaf in its own window was held");
    ngx_time_update();
}


static void
test_seed(void)
{
    ngx_autocert_seed_ctx_t  ctx;
    ngx_autocert_dir_t      *dh;
    ngx_int_t                rc;
    u_char                   buf[NGX_AUTOCERT_REQUEST_NAME_MAX];
    int                      cfd;

    fresh();
    use_store(NGX_HTTP_AUTOCERT_STORE_SECURE);
    put_pair("h.example.~0~", "h.example");
    put("h.example.~0~/" NGX_AUTOCERT_RUNTIME_MARKER, "h.example", 9, 0600);
    ctx.cycle = &cycle;
    ctx.acf = &acf;
    restored[0] = '\0';
    restored_state = 0;

    cfd = ngx_autocert_open_dir_path(store, 0, 0);
    dh = cfd == -1 ? NULL : ngx_autocert_fdopendir(cfd);
    if (dh == NULL) {
        perror("fdopendir");
        exit(2);
    }
    do {
        rc = ngx_autocert_seed_walk_chunk(dh, cfd, NGX_AUTOCERT_SEED_CHUNK,
                 buf, ngx_autocert_seed_restore_entry, &ctx);
    } while (rc == NGX_AGAIN);
    (void) ngx_autocert_closedir(dh);

    CHECK(rc == NGX_DONE, "walk rc=%d", (int) rc);
    CHECK(strcmp(restored, "h.example") == 0
          && restored_state == NGX_AUTOCERT_REQ_ISSUED,
          "restored \"%s\" state %d", restored, (int) restored_state);
    CHECK(exists("h.example") && !exists("h.example.~0~"), "not put back");

    /* After a reload the zone still has the host, perhaps with a retry hold. */
    {
        ngx_str_t  host = ngx_string("h.example");

        restored_state = 0;
        served = 1;
        rc = ngx_autocert_seed_restore_entry(&ctx, &host);
        CHECK(rc == NGX_DECLINED && restored_state == 0,
              "a served host was restored again, state %d",
              (int) restored_state);
        served = 0;
        rc = ngx_autocert_seed_restore_entry(&ctx, &host);
        CHECK(rc == NGX_OK && restored_state == NGX_AUTOCERT_REQ_ISSUED,
              "a host that is not served yet was not restored");
    }
}


#define FLAT  "account.key"
#define MOVED "accounts/ca1/account.key"

static void
start(ngx_uint_t migrate)
{
    static ngx_autocert_ca_entry_t  ca;
    static u_char                   key_path[NGX_MAX_PATH];
    ngx_pool_t                     *pool;
    u_char                         *got;

    use_store(NGX_HTTP_AUTOCERT_STORE_SECURE);
    ngx_memzero(&ca, sizeof(ca));
    memcpy(ca.account_dir, "ca1", sizeof("ca1"));
    snprintf((char *) key_path, sizeof(key_path), "%s/" MOVED, store);
    ca.account_key_path.data = key_path;
    ca.account_key_path.len = strlen((char *) key_path);

    pool = ngx_create_pool(4096, &test_log);
    if (pool == NULL) {
        exit(2);
    }
    got = ngx_autocert_prepare_account_key(&cycle, &acf, &ca, migrate, pool);
    CHECK(got == key_path, "no key path");
    ngx_destroy_pool(pool);
}


static void
again(void)
{
    ops = crash_at = fail_flush = flushes = 0;
    link_errno = unlink_fails = 0;
    warns = notices = 0;
    memset(trace, 0, sizeof(trace));
    start(1);
}


static int
moved(void)
{
    return !exists(FLAT) && strcmp(content(MOVED), "KEY") == 0;
}


static int
both(void)
{
    return exists(FLAT) && strcmp(content(MOVED), "KEY") == 0;
}


static void
with_flat_key(void)
{
    fresh();
    put(FLAT, "KEY", 3, 0600);
}


static void
test_account_key_move(void)
{
    unsigned  k;
    int       status;
    pid_t     pid;

    with_flat_key();
    start(1);
    CHECK(moved() && strcmp(trace, "LDDDUD") == 0, "trace %s", trace);
    CHECK(warns == 0 && notices == 1, "warns %u notices %u", warns, notices);
    again();
    CHECK(moved() && warns == 0 && notices == 0 && strcmp(trace, "") == 0,
          "second start: trace %s", trace);

    for (k = 1; k <= 6; k++) {
        with_flat_key();
        fflush(stdout);
        pid = fork();
        if (pid == 0) {
            crash_at = k;
            start(1);
            _exit(0);
        }
        if (pid == -1 || waitpid(pid, &status, 0) != pid) {
            perror("fork");
            exit(2);
        }
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == CRASHED,
              "no crash at %u", k);
        CHECK(strcmp(content(MOVED), "KEY") == 0, "crash %u: no per-CA key", k);
        again();
        CHECK(moved() && warns == 0, "crash %u: warns %u", k, warns);
    }

    for (k = 1; k <= 3; k++) {
        with_flat_key();
        fail_flush = k;
        start(1);
        CHECK(both() && warns == 1, "flush %u fails: warns %u", k, warns);
        again();
        CHECK(moved() && warns == 0, "after flush %u: warns %u", k, warns);
    }

    /* The flush after the unlink only repeats work if it is lost. */
    with_flat_key();
    fail_flush = 4;
    start(1);
    CHECK(moved() && warns == 0 && notices == 1, "last flush: warns %u", warns);

    with_flat_key();
    unlink_fails = 1;
    start(1);
    CHECK(both() && warns == 1, "unlink fails: warns %u", warns);
    again();
    CHECK(moved() && warns == 0, "after unlink failure");

    with_flat_key();
    must_mkdir("accounts");
    must_mkdir("accounts/ca1");
    put(MOVED, "OTHER", 5, 0600);
    start(1);
    CHECK(exists(FLAT) && strcmp(content(MOVED), "OTHER") == 0 && warns == 0
          && notices == 0, "other key: warns %u", warns);

    with_flat_key();
    link_errno = EPERM;
    start(1);
    CHECK(exists(FLAT) && !exists(MOVED) && warns == 1, "linkat refused: %u",
          warns);

    with_flat_key();
    must_mkdir("accounts");
    must_mkdir("accounts/ca1");
    put("accounts/ca1/" NGX_AUTOCERT_ACCOUNT_KEY_NEXT, "N", 1, 0600);
    start(1);
    CHECK(exists(FLAT) && !exists(MOVED) && strcmp(trace, "") == 0,
          "pending key: trace %s", trace);

    with_flat_key();
    start(0);
    CHECK(exists(FLAT) && !exists(MOVED) && strcmp(trace, "") == 0,
          "not the primary CA: trace %s", trace);

    fresh();
    start(1);
    CHECK(!exists(FLAT) && !exists(MOVED) && warns == 0, "no flat key");
}


int
main(int argc, char **argv)
{
    if (argc != 2) {
        return 2;
    }
    snprintf(root, sizeof(root), "%s", argv[1]);
    test_log.log_level = NGX_LOG_DEBUG - 1;
    cycle.log = &test_log;
    ngx_cycle = &cycle;
    ngx_pagesize = 4096;
    ngx_cacheline_size = 64;
    ngx_time_init();

    test_name_check();
    test_chain_end();
    test_chain_hold();
    test_seed();
    test_account_key_move();

    close(sfd);
    printf("driver recover: %u checks, %u failed\n", checks, failures);
    return failures != 0;
}
