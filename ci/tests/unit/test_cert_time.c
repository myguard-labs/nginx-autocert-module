/*
 * Unit tests for the crypto TU's certificate-expiry helpers (M8 renewal):
 *   - ngx_http_autocert_cert_not_after(path, &out, &info, verify_name,
 *     key_path, &test_log) — read a leaf PEM's notAfter as a Unix epoch;
 *     ENOENT/ENOTDIR -> NGX_DECLINED, a symlinked/malformed chain -> NGX_ABORT,
 *     transient resource failure -> NGX_ERROR; a non-NULL verify_name the leaf
 *     does not cover -> NGX_ABORT.
 *   - ngx_autocert_timegm(struct tm*) — a self-contained, timezone-independent
 *     UTC tm -> time_t, exercised with a leap day and a year past 2038.
 *
 * ngx_autocert_timegm is static, so this TU include-shims the whole crypto .c
 * (the same source the server compiles) to reach it — no production hook and no
 * copy drift. The PEM fixture is ci/tests/unit/fixture_leaf.pem (notAfter 2099-12-31
 * 23:59:59Z, epoch 4102444799 — past 2038 to exercise 64-bit time_t).
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ui.h>

static int  test_err_logs;

/* Log + cycle stubs the crypto TU references; define BEFORE including it. */
volatile ngx_cycle_t  *ngx_cycle;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) log; (void) err; (void) fmt;
    if (level == NGX_LOG_ERR) {
        test_err_logs++;
    }
}

enum {
    TEST_BIO_FAIL_NONE = 0,
    TEST_BIO_FAIL_SYS_EIO,
    TEST_BIO_FAIL_MALLOC
};

static int  test_cert_bio_fail_mode;
static int  test_cert_bio_fail_after;
static int  test_cert_bio_gets_calls;
static int  test_cert_alloc_fail_armed;
static int  test_cert_alloc_fail_calls;
static int  test_cert_alloc_fail_quiet;     /* nothing on the error queue */
static int  test_purpose_alloc_fail;
static int  test_purpose_fail_calls;
static int  test_purpose_alloc_in_progress;
static int  test_purpose_invalid_only;

static void *
test_crypto_malloc(size_t size, const char *file, int line)
{
    void  *ptr;

    (void) file;
    (void) line;

    if (test_cert_alloc_fail_armed > 0
        && --test_cert_alloc_fail_armed == 0)
    {
        test_cert_alloc_fail_calls++;
        errno = ENOMEM;
        if (!test_purpose_alloc_in_progress && !test_cert_alloc_fail_quiet) {
            ERR_raise(ERR_LIB_SYS, ENOMEM);
        }
        return NULL;
    }
    ptr = malloc(size);
    if (test_cert_alloc_fail_calls != 0) {
        errno = ENOMEM;
    }
    return ptr;
}

static void *
test_crypto_realloc(void *ptr, size_t size, const char *file, int line)
{
    void  *new_ptr;

    (void) file;
    (void) line;

    if (test_cert_alloc_fail_armed > 0
        && --test_cert_alloc_fail_armed == 0)
    {
        test_cert_alloc_fail_calls++;
        errno = ENOMEM;
        if (!test_purpose_alloc_in_progress && !test_cert_alloc_fail_quiet) {
            ERR_raise(ERR_LIB_SYS, ENOMEM);
        }
        return NULL;
    }
    new_ptr = realloc(ptr, size);
    if (test_cert_alloc_fail_calls != 0) {
        errno = ENOMEM;
    }
    return new_ptr;
}

static void
test_crypto_free(void *ptr, const char *file, int line)
{
    (void) file;
    (void) line;
    free(ptr);
}

static int
test_fail_bio_create(BIO *bio)
{
    BIO_set_init(bio, 1);
    BIO_set_data(bio, NULL);
    return 1;
}

static int
test_fail_bio_destroy(BIO *bio)
{
    BIO  *inner;

    if (bio == NULL) {
        return 0;
    }
    inner = BIO_get_data(bio);
    if (inner != NULL) {
        BIO_free(inner);
    }
    BIO_set_init(bio, 0);
    BIO_set_data(bio, NULL);
    return 1;
}

static int
test_raise_bio_failure(void)
{
    if (test_cert_bio_fail_mode == TEST_BIO_FAIL_SYS_EIO) {
        errno = EIO;
        ERR_raise(ERR_LIB_SYS, EIO);
    } else {
        errno = 0;
        ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
    }
    return -1;
}

static int
test_fail_bio_read(BIO *bio, char *buf, int len)
{
    int  n;

    if (test_cert_bio_fail_mode == TEST_BIO_FAIL_MALLOC) {
        test_cert_alloc_fail_armed = 1;
        n = BIO_read(BIO_get_data(bio), buf, len);
        return n;
    }
    return test_raise_bio_failure();
}

static int
test_fail_bio_gets(BIO *bio, char *buf, int len)
{
    int  n;

    test_cert_bio_gets_calls++;
    if (test_cert_bio_fail_mode == TEST_BIO_FAIL_MALLOC) {
        test_cert_alloc_fail_armed = 1;
        n = BIO_gets(BIO_get_data(bio), buf, len);
        return n;
    }
    return test_raise_bio_failure();
}

static long
test_fail_bio_ctrl(BIO *bio, int cmd, long num, void *ptr)
{
    (void) num;
    (void) ptr;

    if (cmd == BIO_CTRL_GET_CLOSE) {
        return BIO_get_shutdown(bio);
    }
    if (cmd == BIO_CTRL_FLUSH) {
        return 1;
    }
    return BIO_ctrl(BIO_get_data(bio), cmd, num, ptr);
}

/* Hand `inner` out as it is, or wrapped so that reading from it fails. */
static BIO *
test_bio_wrap(BIO *inner)
{
    static BIO_METHOD  *method;
    BIO                *bio;

    if (inner == NULL || test_cert_bio_fail_mode == TEST_BIO_FAIL_NONE) {
        return inner;
    }
    if (test_cert_bio_fail_after > 0) {
        test_cert_bio_fail_after--;
        return inner;
    }

    if (test_cert_bio_fail_mode == TEST_BIO_FAIL_MALLOC) {
        if (test_cert_alloc_fail_calls == 0) {
            test_cert_alloc_fail_armed = 20;
        }
        return inner;
    }

    if (method == NULL) {
        method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "autocert test failure");
        if (method == NULL
            || BIO_meth_set_create(method, test_fail_bio_create) != 1
            || BIO_meth_set_destroy(method, test_fail_bio_destroy) != 1
            || BIO_meth_set_read(method, test_fail_bio_read) != 1
            || BIO_meth_set_gets(method, test_fail_bio_gets) != 1
            || BIO_meth_set_ctrl(method, test_fail_bio_ctrl) != 1)
        {
            BIO_meth_free(method);
            method = NULL;
            BIO_free(inner);
            return NULL;
        }
    }

    bio = BIO_new(method);
    if (bio == NULL) {
        BIO_free(inner);
        return NULL;
    }
    BIO_set_data(bio, inner);
    BIO_set_shutdown(bio, 1);
    return bio;
}

static BIO *
test_bio_new_mem_buf(const void *buf, int len)
{
    return test_bio_wrap(BIO_new_mem_buf(buf, len));
}

static ngx_uint_t  test_x509_read_fail_after;

static X509 *
test_pem_read_bio_x509(BIO *bio, X509 **cert, pem_password_cb *cb, void *u)
{
    if (test_x509_read_fail_after && --test_x509_read_fail_after == 0) {
        ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    return PEM_read_bio_X509(bio, cert, cb, u);
}

static int
test_x509_check_purpose(X509 *cert, int id, int ca)
{
    void  *probe;

    if (!test_purpose_alloc_fail) {
        return X509_check_purpose(cert, id, ca);
    }

    /* Model OpenSSL's error boundary when purpose-cache allocation fails:
     * errno carries ENOMEM while the queue names only an invalid cert. */
    test_purpose_alloc_fail = 0;
    test_purpose_fail_calls++;
    test_cert_alloc_fail_armed = 1;
    test_purpose_alloc_in_progress = 1;
    probe = OPENSSL_malloc(16);
    test_purpose_alloc_in_progress = 0;
    if (probe != NULL) {
        OPENSSL_free(probe);
    }
    ERR_clear_error();
    ERR_raise(ERR_LIB_X509V3, X509V3_R_INVALID_CERTIFICATE);
    test_purpose_invalid_only = ERR_GET_LIB(ERR_peek_last_error())
                                == ERR_LIB_X509V3
                                && ERR_GET_REASON(ERR_peek_last_error())
                                   == X509V3_R_INVALID_CERTIFICATE
                                && ERR_peek_error() == ERR_peek_last_error();
    errno = ENOMEM;
    return -1;
}

/* Open faults: fail the open of one path with a chosen errno, fail the
 * Nth fstat, or move our euid away from the owner of the fixture files. */
#include "../../../src/ngx_autocert_shared.h"

static const char  *test_open_fail_path;
static int          test_open_fail_errno;
static int          test_open_fail_calls;
static int          test_fstat_fail_errno;
static int          test_fstat_fail_after;
static uid_t        test_euid_shift;

static int
test_open_file_path(const char *path, int flags)
{
    if (test_open_fail_path != NULL && strcmp(path, test_open_fail_path) == 0) {
        test_open_fail_calls++;
        errno = test_open_fail_errno;
        return -1;
    }
    return ngx_autocert_open_file_path(path, flags);
}

static int
test_fstat(int fd, ngx_autocert_stat_t *st)
{
    if (test_fstat_fail_errno != 0 && --test_fstat_fail_after == 0) {
        errno = test_fstat_fail_errno;
        return -1;
    }
    return ngx_autocert_fstat(fd, st);
}

#undef ngx_autocert_geteuid
#define ngx_autocert_geteuid()      (geteuid() + test_euid_shift)
#define ngx_autocert_open_file_path test_open_file_path
#define ngx_autocert_fstat          test_fstat

/* Count the signature checks, and limit them as the module does or less. */
static ngx_uint_t  test_verify_calls;
static ngx_uint_t  test_path_checks = 1024;
#define NGX_AUTOCERT_PATH_CHECKS  test_path_checks

static int
test_x509_verify(X509 *cert, EVP_PKEY *key)
{
    test_verify_calls++;
    return X509_verify(cert, key);
}

/* Include-shim: pulls in the static ngx_autocert_timegm + the public
 * ngx_http_autocert_cert_not_after, compiled exactly as shipped. */
#define BIO_new_mem_buf    test_bio_new_mem_buf
#define PEM_read_bio_X509  test_pem_read_bio_x509
#define X509_check_purpose test_x509_check_purpose
#define X509_verify        test_x509_verify
#include "../../../src/ngx_http_autocert_crypto.c"
#include "../../../src/ngx_autocert_pqdue.h"
#undef ngx_autocert_fstat
#undef ngx_autocert_open_file_path
#undef X509_verify
#undef X509_check_purpose
#undef PEM_read_bio_X509
#undef BIO_new_mem_buf

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>


static int  failures;

/* Minimal real ngx_log_t so ngx_log_error(...)'s (log)->log_level check
 * dereferences a valid object instead of NULL; ngx_log_error_core above is
 * stubbed to a no-op so nothing actually prints. */
static ngx_log_t  test_log = { .log_level = NGX_LOG_DEBUG_ALL };

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)


/* The committed fixture; epoch of its notAfter (2099-12-31T23:59:59Z). */
#define FIXTURE_PATH   "ci/tests/unit/fixture_leaf.pem"
#define FIXTURE_EPOCH  ((time_t) 4102444799)


static void
test_timegm_vectors(void)
{
    struct tm  tm;

    struct {
        int  y, mon, mday, h, mi, s;
        time_t expect;
        const char *msg;
    } v[] = {
        /* epoch itself */
        { 1970,  1,  1,  0,  0,  0,          0, "timegm epoch 1970-01-01" },
        /* a known value: 2001-09-09T01:46:40Z == 1000000000 */
        { 2001,  9,  9,  1, 46, 40, 1000000000, "timegm 2001-09-09 == 1e9" },
        /* leap day 2024-02-29 (2024 IS a leap year) */
        { 2024,  2, 29, 12,  0,  0, 1709208000, "timegm leap day 2024-02-29" },
        /* A year past 2038: on a 64-bit time_t this must compute exactly (and
         * NOT be clamped to -1 by the 32-bit overflow guard); on a 32-bit
         * time_t the guard would return -1 instead of wrapping. 2099-12-31. */
        { 2099, 12, 31, 23, 59, 59, 4102444799, "timegm 2099 (> 2038)" },
    };
    size_t  i;

    for (i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        memset(&tm, 0, sizeof(tm));
        tm.tm_year = v[i].y - 1900;
        tm.tm_mon  = v[i].mon - 1;
        tm.tm_mday = v[i].mday;
        tm.tm_hour = v[i].h;
        tm.tm_min  = v[i].mi;
        tm.tm_sec  = v[i].s;
        CHECK(ngx_autocert_timegm(&tm) == v[i].expect, v[i].msg);
    }

    /* cross-check against libc timegm for a sweep of dates */
    {
        int  ok = 1;
        struct tm  t;
        time_t years[] = { 1971, 1999, 2000, 2016, 2038, 2040, 2100, 2400 };
        size_t k;
        for (k = 0; k < sizeof(years) / sizeof(years[0]); k++) {
            memset(&t, 0, sizeof(t));
            t.tm_year = (int) years[k] - 1900;
            t.tm_mon = 5; t.tm_mday = 15; t.tm_hour = 6;
            t.tm_min = 7; t.tm_sec = 8;
            if (ngx_autocert_timegm(&t) != timegm(&t)) {
                ok = 0;
            }
        }
        CHECK(ok, "timegm matches libc timegm across a year sweep");
    }

    /* out-of-range year => (time_t) -1 */
    memset(&tm, 0, sizeof(tm));
    tm.tm_year = 10000 - 1900;     /* y == 10000 > 9999 */
    tm.tm_mon = 0; tm.tm_mday = 1;
    CHECK(ngx_autocert_timegm(&tm) == (time_t) -1,
          "timegm rejects out-of-range year");

    /* boundary: year == 9999 is IN range (the guard is "> 9999", not ">="),
     * and must match libc timegm exactly -- catches a mutation that widens
     * the rejection to ">= 9999".
     *
     * The comparison alone is NOT a sufficient oracle: where time_t is too
     * narrow to represent year 9999 (32-bit time_t), libc timegm also returns
     * (time_t) -1, so a ">= 9999" mutation would compare -1 == -1 and PASS.
     * Require the libc reference to be representable before asserting the
     * match; skip explicitly otherwise, rather than assert a tautology. */
    memset(&tm, 0, sizeof(tm));
    tm.tm_year = 9999 - 1900;
    tm.tm_mon = 11; tm.tm_mday = 31; tm.tm_hour = 23; tm.tm_min = 59; tm.tm_sec = 59;
    {
        struct tm  ref = tm;
        time_t     libc_ref = timegm(&ref);

        if (libc_ref == (time_t) -1) {
            fprintf(stderr,
                    "skip: year 9999 not representable in time_t "
                    "(%zu-bit) -- boundary oracle would be a tautology\n",
                    sizeof(time_t) * 8);
        } else {
            time_t  got = ngx_autocert_timegm(&tm);

            CHECK(got != (time_t) -1 && got == libc_ref,
                  "timegm accepts year == 9999 (upper boundary is inclusive)");
        }
    }
}


static void
test_cert_malformed_pem(void)
{
    char        path[] = "/tmp/autocert_bad_pem_XXXXXX";
    const char  payload[] = "not a certificate\n";
    time_t      out = 0;
    int         fd;

    fd = mkstemp(path);
    CHECK(fd != -1, "malformed PEM fixture created");
    if (fd == -1) {
        return;
    }

    CHECK(write(fd, payload, sizeof(payload) - 1)
              == (ssize_t) (sizeof(payload) - 1),
          "malformed PEM fixture written");
    close(fd);
    CHECK(ngx_http_autocert_cert_not_after(path, &out, NULL, NULL, NULL,
                                           &test_log) == NGX_ABORT,
          "cert_not_after marks malformed PEM invalid");

    ERR_raise(ERR_LIB_SYS, EIO);
    CHECK(ngx_http_autocert_cert_not_after(path, &out, NULL, NULL, NULL,
                                           &test_log) == NGX_ABORT,
          "stale system error does not make malformed PEM transient");
    unlink(path);
}


static void
test_cert_malformed_not_after(void)
{
    char        path[] = "/tmp/autocert_bad_time_XXXXXX";
    int         fd = -1;
    time_t      out = 0;
    FILE       *in = NULL;
    FILE       *outf = NULL;
    X509       *cert = NULL;
    ASN1_TIME  *invalid = NULL;

    fd = mkstemp(path);
    in = fopen(FIXTURE_PATH, "r");
    if (in != NULL) {
        cert = PEM_read_X509(in, NULL, NULL, NULL);
        fclose(in);
        in = NULL;
    }
    invalid = ASN1_TIME_new();
    CHECK(fd != -1 && cert != NULL && invalid != NULL,
          "malformed notAfter fixture inputs created");
    if (fd == -1 || cert == NULL || invalid == NULL) {
        goto cleanup;
    }

    close(fd);
    fd = -1;
    CHECK(ASN1_STRING_set(invalid, "991332235959Z", -1) == 1,
          "malformed notAfter payload set");
    invalid->type = V_ASN1_UTCTIME;
    CHECK(X509_set1_notAfter(cert, invalid) == 1,
          "malformed notAfter installed in certificate");
    outf = fopen(path, "w");
    CHECK(outf != NULL && PEM_write_X509(outf, cert) == 1,
          "malformed notAfter fixture written");
    if (outf == NULL) {
        goto cleanup;
    }
    fclose(outf);
    outf = NULL;

    CHECK(ngx_http_autocert_cert_not_after(path, &out, NULL, NULL, NULL,
                                           &test_log) == NGX_ABORT,
          "cert_not_after marks malformed notAfter invalid");

cleanup:
    if (outf != NULL) {
        fclose(outf);
    }
    if (fd != -1) {
        close(fd);
    }
    unlink(path);
    ASN1_TIME_free(invalid);
    X509_free(cert);
}


static void
test_pem_read_transient_queue_only(void)
{
    ERR_clear_error();
    errno = 0;
    ERR_raise(ERR_LIB_BIO, 1);
    CHECK(ngx_http_autocert_openssl_error_transient(errno) == 1,
          "BIO error queue entry is transient when errno is zero");
    CHECK(ERR_peek_error() == 0,
          "BIO queue-only classification consumes the error queue");

    ERR_clear_error();
    errno = 0;
    ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
    CHECK(ngx_http_autocert_openssl_error_transient(errno) == 1,
          "malloc-failure reason is transient when errno is zero");
    CHECK(ERR_peek_error() == 0,
          "malloc queue-only classification consumes the error queue");
}


static void
test_cert_bio_failures(void)
{
    time_t     out = 0;
    ngx_int_t  rc;

    test_cert_bio_gets_calls = 0;
    test_cert_bio_fail_after = 0;
    test_cert_bio_fail_mode = TEST_BIO_FAIL_SYS_EIO;
    rc = ngx_http_autocert_cert_not_after(FIXTURE_PATH, &out, NULL, NULL,
                                          NULL, &test_log);
    CHECK(test_cert_bio_gets_calls > 0,
          "PEM reader invoked the injected BIO gets callback for EIO");
    CHECK(rc == NGX_ERROR,
          "cert_not_after classifies BIO EIO as transient");

    test_cert_bio_gets_calls = 0;
    test_cert_alloc_fail_calls = 0;
    test_cert_bio_fail_after = 0;
    test_cert_bio_fail_mode = TEST_BIO_FAIL_MALLOC;
    rc = ngx_http_autocert_cert_not_after(FIXTURE_PATH, &out, NULL, NULL,
                                          NULL, &test_log);
    CHECK(test_cert_alloc_fail_calls == 1,
          "certificate decoder reached the injected allocation failure");
    CHECK(rc == NGX_ERROR,
          "cert_not_after classifies PEM allocation failure as transient");
    test_cert_bio_fail_mode = TEST_BIO_FAIL_NONE;
    test_cert_alloc_fail_armed = 0;
    test_cert_alloc_fail_calls = 0;
}


static void
test_cert_not_after(void)
{
    time_t                         out = 0;
    ngx_http_autocert_leaf_info_t   info = {0};

    CHECK(ngx_http_autocert_cert_not_after(FIXTURE_PATH, &out, &info, NULL, NULL, &test_log)
              == NGX_OK
          && out == FIXTURE_EPOCH,
          "cert_not_after reads the fixture's exact notAfter epoch");

    CHECK(info.key_id == EVP_PKEY_EC,
          "cert_not_after reports the leaf key family (EC)");
    CHECK(info.started, "cert_not_after reports that the fixture is past notBefore");
    CHECK(info.not_before == (time_t) 1704067200,
          "cert_not_after reports the leaf notBefore");

    /* Leaf info is optional: a NULL pointer must be accepted. */
    out = 0;
    CHECK(ngx_http_autocert_cert_not_after(FIXTURE_PATH, &out, NULL, NULL, NULL, &test_log) == NGX_OK
          && out == FIXTURE_EPOCH,
          "cert_not_after accepts a NULL leaf info out-param");

    /* M2 SAN/identity check. The fixture has CN=fixture.example, no SAN;
     * X509_check_host falls back to the CN. A matching verify_name passes; a
     * wrong name returns NGX_ABORT so the scheduler reissues. */
    {
        ngx_str_t  good = ngx_string("fixture.example");
        ngx_str_t  bad  = ngx_string("wrong.example");
        ngx_str_t  empty = ngx_null_string;

        out = 0;
        CHECK(ngx_http_autocert_cert_not_after(FIXTURE_PATH, &out, NULL, &good, NULL, &test_log)
                  == NGX_OK
              && out == FIXTURE_EPOCH,
              "cert_not_after accepts a leaf that covers verify_name");

        out = 0;
        CHECK(ngx_http_autocert_cert_not_after(FIXTURE_PATH, &out, NULL, &bad, NULL, &test_log)
                  == NGX_ABORT,
              "cert_not_after returns NGX_ABORT for a wrong-domain leaf");

        /* An empty verify_name is treated as "no check". */
        out = 0;
        CHECK(ngx_http_autocert_cert_not_after(FIXTURE_PATH, &out, NULL, &empty, NULL, &test_log)
                  == NGX_OK,
              "cert_not_after skips the identity check for an empty verify_name");
    }

    /* Missing file -> NGX_DECLINED (no cert stored yet). */
    out = 0;
    CHECK(ngx_http_autocert_cert_not_after("ci/tests/unit/does-not-exist.pem", &out, NULL, NULL, NULL, &test_log)
              == NGX_DECLINED,
          "cert_not_after missing file -> NGX_DECLINED");

    /* A symlink is a persistent-invalid store entry, not transient I/O. */
    {
        char  link[] = "/tmp/autocert_test_link_XXXXXX";
        int   fd = mkstemp(link);
        char  abs_target[4096];

        if (fd != -1) {
            close(fd);
            unlink(link);
            if (realpath(FIXTURE_PATH, abs_target) != NULL
                && symlink(abs_target, link) == 0)
            {
                out = 0;
                CHECK(ngx_http_autocert_cert_not_after(link, &out, NULL, NULL, NULL, &test_log) == NGX_ABORT,
                      "cert_not_after marks a symlinked chain invalid");
                unlink(link);
            } else {
                CHECK(0, "could not set up symlink fixture");
            }
        } else {
            CHECK(0, "could not create temp path for symlink fixture");
        }
    }

    test_cert_malformed_pem();
    test_cert_malformed_not_after();
    test_pem_read_transient_queue_only();
    test_cert_bio_failures();
}


/*
 * serve.c and order.c both gate a loaded leaf's validity window with:
 *
 *   if (X509_cmp_current_time(notBefore) >= 0
 *       || X509_cmp_current_time(notAfter) <= 0)
 *       -> reject
 *
 * X509_cmp_current_time() returns 0 on a parse ERROR for the ASN1_TIME, not
 * "equal to now" -- a >0/<0-only check would silently treat a malformed
 * notBefore/notAfter as valid.
 *
 * The guard itself is inline in two large static server functions this TU
 * cannot reach, so it is mirrored here as two functions with the SHIPPED and
 * the PRE-FIX shapes, and both are driven with the same inputs. That makes the
 * negative control a real one: `window_pre_fix` is the code that used to ship,
 * and the test asserts it ACCEPTS the malformed time the fixed shape rejects.
 * If someone reverts serve.c/order.c to the >0/<0 spelling, the mirrored
 * `window_fixed` must be reverted with it or the two disagree here.
 */

/* The shape now shipping in serve.c:1268 and order.c:2236. */
static int
window_fixed(int nb, int na)
{
    return (nb >= 0 || na <= 0) ? 0 : 1;   /* 0 = reject, 1 = accept */
}


/* The shape that shipped before this fix. */
static int
window_pre_fix(int nb, int na)
{
    return (nb > 0 || na < 0) ? 0 : 1;
}


/*
 * Pair check (key_path): the freshness path must treat a stored chain whose
 * private key does not match as DUE, not fresh.
 *
 * This is the regression guard for a silent multi-week outage: the store
 * publishes privkey and fullchain as two files, so a crash mid-commit or a
 * partially restored backup can leave a NEW key beside an OLD-but-valid
 * chain. That chain parses, covers the name, has the right key family and is
 * not yet in its renew window, so before this check every freshness test read
 * it as fresh and no reissue was ever scheduled -- while the serve path
 * refused the mismatched pair on every handshake and served nothing.
 *
 * Both PEMs are generated here rather than committed so the test carries no
 * private key in the repo, and so the MATCHING and MISMATCHED cases come from
 * the same generator (a committed pair could drift out of sync silently).
 */
static int
write_pem_key(const char *path, EVP_PKEY *k)
{
    FILE *f = fopen(path, "wb");
    int   ok;

    if (f == NULL) {
        return 0;
    }
    ok = PEM_write_PrivateKey(f, k, NULL, NULL, 0, NULL, NULL);
    fclose(f);
    return ok == 1;
}


static EVP_PKEY *
gen_ec_key(void)
{
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);

    if (c == NULL) {
        return NULL;
    }
    if (EVP_PKEY_keygen_init(c) == 1
        && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c, NID_X9_62_prime256v1) == 1)
    {
        (void) EVP_PKEY_keygen(c, &k);
    }
    EVP_PKEY_CTX_free(c);
    return k;
}


static void
test_cmp_current_time_zero_is_rejected(void)
{
    ASN1_TIME  *bad = ASN1_STRING_new();
    ASN1_TIME  *past = ASN1_TIME_new();
    ASN1_TIME  *future = ASN1_TIME_new();
    int         r_bad, r_past, r_future;

    CHECK(bad != NULL && past != NULL && future != NULL,
          "allocated the ASN1_TIME probes");
    if (bad == NULL || past == NULL || future == NULL) {
        return;
    }

    /* Not a valid UTCTime/GeneralizedTime payload -> parse failure. */
    ASN1_STRING_set(bad, "not-a-time", -1);
    CHECK(ASN1_TIME_set_string(past, "19700101000000Z") == 1,
          "constructed a parseable past ASN1_TIME");
    CHECK(ASN1_TIME_set_string(future, "21000101000000Z") == 1,
          "constructed a parseable future ASN1_TIME");

    r_bad = X509_cmp_current_time(bad);
    r_past = X509_cmp_current_time(past);
    r_future = X509_cmp_current_time(future);

    /* The premise the whole fix rests on: 0 means "could not parse", and a
     * parseable time never yields 0 -- not even one equal to now. */
    CHECK(r_bad == 0,
          "X509_cmp_current_time returns 0 on a malformed ASN1_TIME");
    CHECK(r_past < 0, "a past time compares < 0, never 0");
    CHECK(r_future > 0, "a future time compares > 0, never 0");

    /* A genuinely valid window (notBefore in the past, notAfter in the
     * future) must still be ACCEPTED -- the fix must not over-reject. */
    CHECK(window_fixed(r_past, r_future) == 1,
          "fixed guard still accepts a valid notBefore/notAfter window");

    /* A malformed notBefore is rejected by the fixed guard... */
    CHECK(window_fixed(r_bad, r_future) == 0,
          "fixed guard rejects a malformed notBefore");
    CHECK(window_fixed(r_past, r_bad) == 0,
          "fixed guard rejects a malformed notAfter");

    /* ...and NEGATIVE CONTROL: the pre-fix guard accepted both, which is the
     * exact gap this change closes. If these two go green-as-reject, the
     * control has stopped controlling and this test is worthless. */
    CHECK(window_pre_fix(r_bad, r_future) == 1,
          "NEGATIVE CONTROL: pre-fix guard ACCEPTED a malformed notBefore");
    CHECK(window_pre_fix(r_past, r_bad) == 1,
          "NEGATIVE CONTROL: pre-fix guard ACCEPTED a malformed notAfter");

    /* Both shapes must agree on unambiguous, parseable input, so the fix is
     * a strictly narrower accept -- not a behaviour change for good certs. */
    CHECK(window_fixed(r_past, r_future) == window_pre_fix(r_past, r_future),
          "fixed and pre-fix guards agree on a valid window");
    CHECK(window_fixed(r_future, r_future) == window_pre_fix(r_future, r_future),
          "fixed and pre-fix guards agree on a not-yet-valid certificate");
    CHECK(window_fixed(r_past, r_past) == window_pre_fix(r_past, r_past),
          "fixed and pre-fix guards agree on an expired certificate");

    ASN1_STRING_free(bad);
    ASN1_TIME_free(past);
    ASN1_TIME_free(future);
}


static void
check_encrypted_pair(const char *cert_path, const char *key_path, EVP_PKEY *key)
{
    unsigned char  passphrase[] = "fixture-only";
    time_t         out = 0;
    FILE          *f;

    f = fopen(key_path, "wb");
    CHECK(f != NULL, "opened the matching key fixture for encryption");
    if (f == NULL) {
        return;
    }

    CHECK(PEM_write_PrivateKey(f, key, EVP_aes_256_cbc(), passphrase,
                                sizeof(passphrase) - 1, NULL, NULL) == 1,
          "wrote the encrypted matching private key");
    CHECK(fclose(f) == 0, "closed the encrypted key fixture");
    CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                           key_path, &test_log) == NGX_ABORT,
          "cert_not_after refuses the encrypted matching key");
}


static int
write_reuse_leaf(const char *cert_path, X509 *leaf, const char *message)
{
    FILE  *f = fopen(cert_path, "wb");
    int    written, closed;

    CHECK(f != NULL, "opened the replacement reuse leaf");
    if (f == NULL) {
        return 0;
    }
    written = PEM_write_X509(f, leaf);
    closed = fclose(f);
    CHECK(written == 1 && closed == 0, message);
    return written == 1 && closed == 0;
}


/* Leave a UNIX socket file at `path`. */
static int
make_socket(const char *path)
{
    int                 s, rc;
    struct sockaddr_un  addr;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == -1) {
        return -1;
    }
    rc = bind(s, (struct sockaddr *) &addr, sizeof(addr));
    close(s);
    return rc;
}


static void
test_cert_reuse(const char *cert_path, const char *key_path, X509 *leaf,
    EVP_PKEY *key)
{
    const char   invalid[] = "-----BEGIN CERTIFICATE-----\n"
                             "MAEA\n-----END CERTIFICATE-----\n";
    ngx_pool_t  *pool;
    ngx_str_t    missing_anchor = ngx_string("ci/tests/unit/does-not-exist.pem");
    time_t       out = 0;
    FILE        *f;
    int          fd;
    X509        *client = NULL;
    X509        *bad_extension_leaf = NULL;
    X509_EXTENSION *eku = NULL;
    ngx_str_t    fifo_key = ngx_null_string;
    char         fifo_path[] = "/tmp/autocert_reuse_fifo_XXXXXX";
    int          fifo_fd, fifo_rc, prepared;

    pool = ngx_create_pool(4096, &test_log);
    CHECK(pool != NULL, "created the reuse scratch pool");
    if (pool == NULL) {
        return;
    }

    CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out, NULL,
                                                NULL, key_path, NULL, &test_log)
              == NGX_OK && out > 0,
          "reuse accepts a leaf-only chain with its worker-owned 0600 key");

    client = X509_dup(leaf);
    eku = X509V3_EXT_conf_nid(NULL, NULL, NID_ext_key_usage, "clientAuth");
    prepared = client != NULL && eku != NULL
               && X509_add_ext(client, eku, -1) == 1
               && X509_sign(client, key, EVP_sha256()) > 0;
    CHECK(prepared,
          "created a matching leaf restricted to TLS client use");
    if (!prepared) {
        goto cleanup;
    }
    X509_EXTENSION_free(eku);
    eku = NULL;
    if (!write_reuse_leaf(cert_path, client, "stored the client-only leaf")) {
        goto cleanup;
    }
    CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out, NULL,
                                                NULL, key_path, NULL, &test_log)
              == NGX_ABORT,
          "reuse rejects a client-only leaf without an issuance anchor");
    X509_free(client);
    client = NULL;
    if (!write_reuse_leaf(cert_path, leaf,
                          "restored the server-compatible leaf")) {
        goto cleanup;
    }

    test_cert_alloc_fail_calls = 0;
    test_purpose_fail_calls = 0;
    test_purpose_invalid_only = 0;
    test_purpose_alloc_fail = 1;
    CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out, NULL,
                                                NULL, key_path, NULL, &test_log)
              == NGX_ERROR,
          "reuse defers a purpose-check allocation failure");
    CHECK(test_purpose_fail_calls == 1 && test_cert_alloc_fail_calls == 1
          && test_purpose_invalid_only,
          "purpose check reached the allocation failure with invalid-only queue");
    test_purpose_alloc_fail = 0;
    test_cert_alloc_fail_armed = 0;
    test_cert_alloc_fail_calls = 0;

    bad_extension_leaf = X509_dup(leaf);
    eku = X509V3_EXT_conf_nid(NULL, NULL, NID_ext_key_usage, "serverAuth");
    prepared = bad_extension_leaf != NULL && eku != NULL
               && X509_add_ext(bad_extension_leaf, eku, -1) == 1
               && X509_add_ext(bad_extension_leaf, eku, -1) == 1
               && X509_sign(bad_extension_leaf, key, EVP_sha256()) > 0;
    CHECK(prepared,
          "created a leaf with duplicate extended-key-usage extensions");
    if (!prepared) {
        goto cleanup;
    }
    X509_EXTENSION_free(eku);
    eku = NULL;
    CHECK(X509_check_purpose(bad_extension_leaf,
                            X509_PURPOSE_SSL_SERVER, 0) < 0,
          "duplicate extended-key-usage extensions fail the purpose cache");
    if (!write_reuse_leaf(cert_path, bad_extension_leaf,
                          "stored the invalid-extension leaf")) {
        goto cleanup;
    }
    CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out, NULL,
                                                NULL, key_path, NULL, &test_log)
              == NGX_ABORT,
          "reuse treats an invalid extension as persistently invalid");
    X509_free(bad_extension_leaf);
    bad_extension_leaf = NULL;
    if (!write_reuse_leaf(cert_path, leaf,
                          "restored valid leaf after the invalid extension")) {
        goto cleanup;
    }

    CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out, NULL,
                                                NULL, key_path, &missing_anchor,
                                                &test_log) == NGX_ERROR,
          "reuse defers when the configured issuance anchor is unavailable");

    test_x509_read_fail_after = 2;  /* read the leaf, then fail in the tail */
    CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out, NULL,
                                                NULL, key_path, NULL, &test_log)
              == NGX_ERROR && test_x509_read_fail_after == 0,
          "reuse classifies intermediate resource failure as transient");
    test_x509_read_fail_after = 2;
    CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                           key_path, &test_log) == NGX_ERROR
              && test_x509_read_fail_after == 0,
          "renewal retries after an intermediate resource failure");
    test_x509_read_fail_after = 0;

    CHECK(chmod(key_path, 0644) == 0, "made the matching key permissive");
    CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out, NULL,
                                                NULL, key_path, NULL, &test_log)
              == NGX_ABORT,
          "reuse classifies a permissive matching key as persistently invalid");
    CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                           key_path, &test_log) == NGX_ABORT,
          "ordinary renewal replaces a permissive matching key too");
    CHECK(chmod(key_path, 0600) == 0, "restored the restrictive key mode");

    fifo_fd = mkstemp(fifo_path);
    CHECK(fifo_fd != -1, "reserved a FIFO path for retained-key validation");
    if (fifo_fd != -1) {
        close(fifo_fd);
        unlink(fifo_path);
        fifo_rc = mkfifo(fifo_path, 0600);
        CHECK(fifo_rc == 0,
              "created a FIFO in place of the retained key");
        if (fifo_rc == 0) {
            alarm(20);
            CHECK(ngx_http_autocert_read_key(pool, fifo_path, &fifo_key,
                                             &test_log) == NGX_ABORT,
                  "reuse rejects a FIFO key without blocking the driver");
            alarm(0);
            unlink(fifo_path);

            fifo_rc = mkfifo(fifo_path, 0600);
            CHECK(fifo_rc == 0,
                  "created a FIFO in place of the retained chain");
            if (fifo_rc == 0) {
                alarm(20);
                CHECK(ngx_http_autocert_reuse_cert_not_after(pool, fifo_path,
                                  &out, NULL, NULL, key_path, NULL, &test_log)
                          == NGX_ABORT,
                      "reuse rejects a FIFO chain without blocking the driver");
                alarm(0);
                unlink(fifo_path);
            }
        }
    }

    /* The FIFO path is free again: the same two places, with a socket. */
    CHECK(make_socket(fifo_path) == 0,
          "created a socket in place of the retained key");
    CHECK(ngx_http_autocert_read_key(pool, fifo_path, &fifo_key, &test_log)
              == NGX_ABORT,
          "reuse replaces a key that is a socket");
    CHECK(ngx_http_autocert_reuse_cert_not_after(pool, fifo_path, &out, NULL,
                                NULL, key_path, NULL, &test_log) == NGX_ABORT,
          "reuse replaces a chain that is a socket");
    CHECK(unlink(fifo_path) == 0, "removed the socket");

    fd = open(key_path, O_WRONLY);
    CHECK(fd != -1, "opened the matching key for the size boundary");
    if (fd != -1) {
        off_t  size = lseek(fd, 0, SEEK_END);

        CHECK(size > 0, "measured the original matching key");
        if (size > 0) {
            CHECK(ftruncate(fd, 1024 * 1024) == 0, "padded the key to the cap");
            CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out,
                                                NULL, NULL, key_path,
                                                NULL, &test_log) == NGX_OK,
                  "reuse allows a matching key at the serving size cap");
            CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                                key_path, &test_log) == NGX_OK,
                  "renewal allows a matching key at the serving size cap");
            CHECK(ftruncate(fd, 1024 * 1024 + 1) == 0,
                  "padded the key beyond the cap");
            CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out,
                                                NULL, NULL, key_path,
                                                NULL, &test_log) == NGX_ABORT,
                  "reuse rejects a key exceeding the serving size cap");
            CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                                key_path, &test_log)
                      == NGX_ABORT,
                  "renewal replaces a key exceeding the serving size cap");
            CHECK(ftruncate(fd, size) == 0, "restored the matching key size");
        }
        close(fd);
    }

    f = fopen(cert_path, "ab");
    CHECK(f != NULL, "opened the leaf-only chain for an extra cert");
    if (f != NULL) {
        CHECK(PEM_write_X509(f, leaf) == 1, "appended a valid PEM cert");
        CHECK(fclose(f) == 0, "flushed the complete PEM chain");
        CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out,
                                                NULL, NULL, key_path,
                                                NULL, &test_log) == NGX_OK,
              "reuse accepts a parseable chain with more than one cert");
        CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                               key_path, &test_log) == NGX_OK,
              "renewal accepts a parseable chain with more than one cert");
    }

    f = fopen(cert_path, "ab");
    CHECK(f != NULL, "opened the chain for an invalid trailing intermediate");
    if (f != NULL) {
        CHECK(fputs(invalid, f) != EOF, "appended a malformed certificate");
        CHECK(fclose(f) == 0, "flushed the malformed trailing intermediate");
        CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out, NULL,
                                                NULL, key_path, NULL, &test_log)
                  == NGX_ABORT,
              "reuse rejects a malformed trailing intermediate");
        CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                               key_path, &test_log)
                  == NGX_ABORT,
              "renewal replaces a chain with a malformed intermediate");
        CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                               NULL, &test_log) == NGX_ABORT,
              "a read without a key path sees it too");
    }
cleanup:
    X509_EXTENSION_free(eku);
    X509_free(client);
    X509_free(bad_extension_leaf);
    ngx_destroy_pool(pool);
}


/* A key serving refuses must read as invalid (due); an open or fstat failure a
 * retry may cure must stay NGX_ERROR, so no order is spent on it. */
static void
check_key_policy(const char *cert_path, const char *key_path)
{
    static const struct {
        int          err;
        ngx_int_t    want;
        const char  *what;
    } opens[] = {
        { EACCES, NGX_ABORT, "EACCES on the key open is a refusal" },
        { EPERM,  NGX_ABORT, "EPERM on the key open is a refusal" },
        { EMFILE, NGX_ERROR, "EMFILE on the key open stays transient" },
        { ENFILE, NGX_ERROR, "ENFILE on the key open stays transient" },
        { EIO,    NGX_ERROR, "EIO on the key open stays transient" },
        { EAGAIN, NGX_ERROR, "EAGAIN on the key open stays transient" },
    };
    static const struct {
        mode_t       mode;
        ngx_int_t    want;
        const char  *what;
    } modes[] = {
        { 0600, NGX_OK,    "a 0600 key is accepted" },
        { 0400, NGX_OK,    "a 0400 key is accepted" },
        { 0644, NGX_ABORT, "a 0644 key is refused" },
        { 0640, NGX_ABORT, "a group-readable key is refused" },
        { 0602, NGX_ABORT, "a world-writable key is refused" },
        { 0000, NGX_ABORT, "an unreadable (0000) key is refused" },
        { 0600, NGX_OK,    "the key is accepted again at 0600" },
    };
    size_t  i;
    time_t  out;

#define KEY_CHECK()                                                           \
    ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL, key_path,   \
                                     &test_log)

    for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        if (modes[i].mode == 0 && geteuid() == 0) {
            fprintf(stderr, "skip: root opens a mode 0000 key\n");
            continue;
        }
        CHECK(chmod(key_path, modes[i].mode) == 0, "set the key mode");
        test_err_logs = 0;
        CHECK(KEY_CHECK() == modes[i].want, modes[i].what);
        CHECK(test_err_logs == (modes[i].want == NGX_ABORT),
              "only a refused key is logged");
    }

    test_euid_shift = 1;
    CHECK(KEY_CHECK() == NGX_ABORT, "a key owned by another uid is refused");
    test_euid_shift = 0;

    test_open_fail_path = key_path;
    for (i = 0; i < sizeof(opens) / sizeof(opens[0]); i++) {
        test_open_fail_calls = 0;
        test_open_fail_errno = opens[i].err;
        CHECK(KEY_CHECK() == opens[i].want && test_open_fail_calls == 1,
              opens[i].what);
    }
    test_open_fail_path = NULL;

    test_fstat_fail_errno = EIO;
    test_fstat_fail_after = 1;
    CHECK(KEY_CHECK() == NGX_ERROR, "a failed chain fstat stays transient");
    test_fstat_fail_after = 2;
    CHECK(KEY_CHECK() == NGX_ERROR && test_fstat_fail_after == 0,
          "a failed key fstat stays transient");
    test_fstat_fail_errno = 0;

    CHECK(KEY_CHECK() == NGX_OK, "the healthy key is accepted after the faults");
#undef KEY_CHECK
}


/* A chain serving cannot use must read as invalid (due), but only when a new
 * one could be stored in its place. */
static void
check_chain_policy(const char *cert_path, const char *key_path)
{
    static const struct {
        int          err;
        ngx_int_t    want;
        const char  *what;
    } opens[] = {
        { EACCES, NGX_ABORT, "EACCES on the chain open is a refusal" },
        { EPERM,  NGX_ABORT, "EPERM on the chain open is a refusal" },
        { EMFILE, NGX_ERROR, "EMFILE on the chain open stays transient" },
        { ENFILE, NGX_ERROR, "ENFILE on the chain open stays transient" },
        { EIO,    NGX_ERROR, "EIO on the chain open stays transient" },
        { EAGAIN, NGX_ERROR, "EAGAIN on the chain open stays transient" },
    };
    int          fd;
    char         dir[] = "/tmp/autocert_chain_dir_XXXXXX";
    char         chain[sizeof(dir) + sizeof("/chain")];
    off_t        size;
    size_t       i;
    time_t       out;
    ngx_pool_t  *pool;

#define CHAIN_CHECK(chain, key)                                               \
    ngx_http_autocert_cert_not_after(chain, &out, NULL, NULL, key, &test_log)

    test_open_fail_path = cert_path;
    for (i = 0; i < sizeof(opens) / sizeof(opens[0]); i++) {
        test_err_logs = 0;
        test_open_fail_calls = 0;
        test_open_fail_errno = opens[i].err;
        CHECK(CHAIN_CHECK(cert_path, key_path) == opens[i].want
                  && test_open_fail_calls == 1,
              opens[i].what);
        CHECK(test_err_logs == (opens[i].want == NGX_ABORT),
              "only a refused chain is logged");
    }

    test_open_fail_errno = EACCES;
    pool = ngx_create_pool(4096, &test_log);
    CHECK(pool != NULL, "created the pool for the refused chain");
    if (pool != NULL) {
        CHECK(ngx_http_autocert_reuse_cert_not_after(pool, cert_path, &out,
                                NULL, NULL, key_path, NULL, &test_log)
                  == NGX_ERROR,
              "reuse defers a chain it may not open");
        ngx_destroy_pool(pool);
    }

    if (mkdtemp(dir) == NULL) {
        CHECK(0, "created the chain fixture directory");
        test_open_fail_path = NULL;
        return;
    }
    snprintf(chain, sizeof(chain), "%s/chain", dir);

    /* EACCES came from the way to the file, not from the file. */
    test_open_fail_path = chain;
    CHECK(CHAIN_CHECK(chain, key_path) == NGX_ERROR,
          "EACCES without a chain file stays transient");
    CHECK(rmdir(dir) == 0, "removed the chain fixture directory");
    CHECK(CHAIN_CHECK(chain, key_path) == NGX_ERROR,
          "EACCES without an openable directory stays transient");
    test_open_fail_path = NULL;

    CHECK(mkdir(dir, 0700) == 0, "created the chain fixture directory again");
    fd = open(chain, O_WRONLY | O_CREAT | O_EXCL, 0000);
    CHECK(fd != -1, "created an unreadable chain");
    if (fd != -1) {
        close(fd);
    }
    if (geteuid() == 0) {
        fprintf(stderr, "skip: root opens a mode 0000 chain\n");
    } else {
        CHECK(CHAIN_CHECK(chain, key_path) == NGX_ABORT,
              "an unreadable (0000) chain is replaced");
        CHECK(chmod(dir, 0300) == 0, "made the directory unreadable");
        CHECK(CHAIN_CHECK(chain, key_path) == NGX_ERROR,
              "an unreadable chain in an unreadable directory costs no order");
        CHECK(chmod(dir, 0700) == 0, "made the directory readable again");
    }
    unlink(chain);
    rmdir(dir);

    fd = open(cert_path, O_WRONLY);
    CHECK(fd != -1, "opened the chain for the size boundary");
    if (fd != -1) {
        size = lseek(fd, 0, SEEK_END);
        CHECK(size > 0 && ftruncate(fd, 1024 * 1024) == 0,
              "padded the chain to the cap");
        CHECK(CHAIN_CHECK(cert_path, key_path) == NGX_OK,
              "renewal allows a chain at the serving size cap");
        CHECK(ftruncate(fd, 1024 * 1024 + 1) == 0,
              "padded the chain beyond the cap");
        CHECK(CHAIN_CHECK(cert_path, key_path) == NGX_ABORT,
              "renewal replaces a chain exceeding the serving size cap");
        CHECK(CHAIN_CHECK(cert_path, NULL) == NGX_ABORT,
              "a read without a key path has the same size cap");
        CHECK(ftruncate(fd, size) == 0, "restored the chain size");
        close(fd);
    }

    CHECK(CHAIN_CHECK(cert_path, key_path) == NGX_OK,
          "the healthy chain is accepted after the faults");
#undef CHAIN_CHECK
}


/* Renewal must neither wait on a chain or key that is not a regular file nor
 * retry it as a transient failure. A writer holding the FIFO open turns the
 * read from EOF into EAGAIN. alarm() ends a blocked open. */
static void
check_not_regular(const char *cert_path, const char *key_path)
{
    char    dir[] = "/tmp/autocert_pair_dir_XXXXXX";
    char    fifo[sizeof(dir) + sizeof("/fifo")];
    int     fd;
    time_t  out;

    if (mkdtemp(dir) == NULL) {
        CHECK(0, "created the non-regular fixture directory");
        return;
    }
    snprintf(fifo, sizeof(fifo), "%s/fifo", dir);
    CHECK(mkfifo(fifo, 0600) == 0, "created the FIFO fixture");

    alarm(20);
    CHECK(ngx_http_autocert_cert_not_after(fifo, &out, NULL, NULL, key_path,
                                           &test_log) == NGX_ABORT,
          "renewal refuses a FIFO chain without blocking");
    CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL, fifo,
                                           &test_log) == NGX_ABORT,
          "renewal refuses a FIFO key without blocking");
    fd = open(fifo, O_RDWR | O_NONBLOCK);
    CHECK(fd != -1, "held a writer on the FIFO");
    CHECK(ngx_http_autocert_cert_not_after(fifo, &out, NULL, NULL, key_path,
                                           &test_log) == NGX_ABORT,
          "renewal refuses a FIFO chain with a writer");
    CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL, fifo,
                                           &test_log) == NGX_ABORT,
          "renewal refuses a FIFO key with a writer");
    alarm(0);
    if (fd != -1) {
        close(fd);
    }

    CHECK(ngx_http_autocert_cert_not_after(dir, &out, NULL, NULL, key_path,
                                           &test_log) == NGX_ABORT,
          "renewal refuses a directory as chain");
    CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                           key_path, &test_log) == NGX_OK,
          "renewal accepts the regular files");
    unlink(fifo);
    rmdir(dir);
}


static int  test_prompts;

static int
test_ui_open(UI *ui)
{
    (void) ui;
    test_prompts++;
    return 0;
}


/* A CERTIFICATE block with an encryption header must not reach OpenSSL's
 * default passphrase prompt, with or without a terminal. The default UI
 * method is replaced, so a prompt is counted instead of waiting. */
static void
check_encrypted_cert(const char *key_path, X509 *leaf)
{
    char              cert_path[] = "/tmp/autocert_enc_cert_XXXXXX";
    static const char  block[] =
        "-----BEGIN CERTIFICATE-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-256-CBC,000102030405060708090A0B0C0D0E0F\n"
        "\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "-----END CERTIFICATE-----\n";
    const UI_METHOD  *old;
    UI_METHOD        *ui;
    FILE             *fp;
    time_t            out;
    int               fd, with_leaf, ok;

    fd = mkstemp(cert_path);
    if (fd == -1) {
        CHECK(0, "reserved the encrypted certificate path");
        return;
    }
    close(fd);

    ui = UI_create_method("count prompts");
    if (ui == NULL || UI_method_set_opener(ui, test_ui_open) != 0) {
        CHECK(0, "created the prompt counter");
        UI_destroy_method(ui);
        unlink(cert_path);
        return;
    }
    old = UI_get_default_method();
    UI_set_default_method(ui);

    for (with_leaf = 0; with_leaf <= 1; with_leaf++) {
        fp = fopen(cert_path, "w");
        ok = fp != NULL
             && (!with_leaf || PEM_write_X509(fp, leaf) == 1)
             && fputs(block, fp) >= 0;
        if (fp != NULL && fclose(fp) != 0) {
            ok = 0;
        }
        CHECK(ok, "wrote the encrypted certificate block");

        test_prompts = 0;
        CHECK(ngx_http_autocert_cert_not_after(cert_path, &out, NULL, NULL,
                                               key_path, &test_log)
              == NGX_ABORT,
              with_leaf ? "renewal refuses an encrypted trailing certificate"
                        : "renewal refuses an encrypted leaf certificate");
        CHECK(test_prompts == 0,
              with_leaf ? "no prompt for an encrypted trailing certificate"
                        : "no prompt for an encrypted leaf certificate");
    }

    UI_set_default_method(old);
    UI_destroy_method(ui);
    unlink(cert_path);
}


/* Rewrite `cert_path` with a copy of `base` naming only `san`, then return the
 * freshness verdict for `name`. */
static ngx_int_t
san_verdict(const char *cert_path, X509 *base, EVP_PKEY *key,
    const char *san, const char *name)
{
    X509            *leaf = X509_dup(base);
    X509_EXTENSION  *ext;
    ngx_str_t        verify;
    ngx_int_t        rc = NGX_DONE;     /* the fixture could not be built */
    time_t           out = 0;

    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    if (leaf != NULL && ext != NULL
        && X509_add_ext(leaf, ext, -1) == 1
        && X509_sign(leaf, key, EVP_sha256()) > 0
        && write_reuse_leaf(cert_path, leaf, "stored the leaf naming one SAN"))
    {
        verify.data = (u_char *) name;
        verify.len = strlen(name);
        rc = ngx_http_autocert_cert_not_after(cert_path, &out, NULL, &verify,
                                              NULL, &test_log);
    }
    X509_EXTENSION_free(ext);
    X509_free(leaf);
    return rc;
}


/* Freshness follows the publisher's name rule: a stored wildcard certificate
 * needs the wildcard SAN, so an imported one for a single host is due. */
static void
test_cert_san_identity(const char *cert_path, X509 *leaf, EVP_PKEY *key)
{
    CHECK(san_verdict(cert_path, leaf, key, "DNS:*.example.com",
                      "*.example.com") == NGX_OK,
          "wildcard SAN is fresh for the wildcard name");
    CHECK(san_verdict(cert_path, leaf, key, "DNS:x.example.com",
                      "*.example.com") == NGX_ABORT,
          "x.example.com SAN is due for the wildcard name");
    CHECK(san_verdict(cert_path, leaf, key, "DNS:*.other.com",
                      "*.example.com") == NGX_ABORT,
          "unrelated wildcard SAN is due for the wildcard name");
    CHECK(san_verdict(cert_path, leaf, key, "DNS:x.example.com",
                      "x.example.com") == NGX_OK,
          "exact SAN is fresh for its concrete name");
    CHECK(san_verdict(cert_path, leaf, key, "DNS:*.example.com",
                      "www.example.com") == NGX_OK,
          "wildcard SAN is fresh for a concrete name under it");
    CHECK(san_verdict(cert_path, leaf, key, "DNS:w*.example.com",
                      "www.example.com") == NGX_ABORT,
          "partial-label wildcard SAN is due for a name it resembles");
    CHECK(san_verdict(cert_path, leaf, key, "IP:192.0.2.7",
                      "192.0.2.7") == NGX_OK,
          "iPAddress SAN is fresh for its IP name");
    CHECK(san_verdict(cert_path, leaf, key, "DNS:192.0.2.7",
                      "192.0.2.7") == NGX_ABORT,
          "dNSName SAN is due for an IP name");
}


/* Fail each OpenSSL allocation of one read in turn. The stored leaf covers
 * `name`, so no failure may report it as wrong: that would order a new
 * certificate instead of reading the file again. */
static void
check_name_alloc_failure(const char *cert_path, const char *name)
{
    ngx_str_t  verify = { strlen(name), (u_char *) name };
    ngx_int_t  rc;
    time_t     out;
    int        n, quiet, retried, wrong;

    for (quiet = 0; quiet < 2; quiet++) {
        test_cert_alloc_fail_quiet = quiet;
        retried = wrong = 0;
        rc = NGX_ABORT;

        for (n = 1; n < 100000; n++) {
            test_cert_alloc_fail_calls = 0;
            test_cert_alloc_fail_armed = n;
            rc = ngx_http_autocert_cert_not_after(cert_path, &out, NULL,
                                                  &verify, NULL, &test_log);
            test_cert_alloc_fail_armed = 0;
            if (test_cert_alloc_fail_calls == 0) {
                break;                  /* the read makes fewer than n */
            }
            retried += (rc == NGX_ERROR);
            wrong += (rc == NGX_ABORT);
        }
        test_cert_alloc_fail_calls = 0;
        ERR_clear_error();

        fprintf(stderr, "%s%s: %d allocations, %d retried, %d called wrong\n",
                name, quiet ? ", quiet" : "", n - 1, retried, wrong);
        CHECK(rc == NGX_OK && retried > 0,
              "allocation failures in a stored leaf read are retried");
        CHECK(wrong == 0,
              "no allocation failure makes a stored leaf look wrong");
    }

    test_cert_alloc_fail_quiet = 0;
}


/* Fail each OpenSSL allocation of one CertID in turn: a leaf that has an AKI
 * must not look like one without. */
static void
check_certid_alloc_failure(void)
{
    static const u_char  kid[] = { 0x11, 0x22, 0x33, 0x44 };
    int               n, quiet, retried, wrong;
    X509             *leaf = X509_new();
    u_char            buf[256];
    ngx_int_t         rc;
    ngx_str_t         id = { 0, buf };
    AUTHORITY_KEYID  *akid = AUTHORITY_KEYID_new();

    if (leaf == NULL || akid == NULL
        || (akid->keyid = ASN1_OCTET_STRING_new()) == NULL
        || ASN1_OCTET_STRING_set(akid->keyid, kid, sizeof(kid)) != 1
        || ASN1_INTEGER_set(X509_get_serialNumber(leaf), 7) != 1
        || X509_add1_ext_i2d(leaf, NID_authority_key_identifier, akid, 0, 0)
           != 1)
    {
        CHECK(0, "CertID fixture setup");
        goto done;
    }

    for (quiet = 0; quiet < 2; quiet++) {
        test_cert_alloc_fail_quiet = quiet;
        retried = wrong = 0;
        rc = NGX_ABORT;

        for (n = 1; n < 100000; n++) {
            id.len = sizeof(buf);
            test_cert_alloc_fail_calls = 0;
            test_cert_alloc_fail_armed = n;
            rc = ngx_http_autocert_leaf_certid(leaf, &id);
            test_cert_alloc_fail_armed = 0;
            if (test_cert_alloc_fail_calls == 0) {
                break;
            }
            retried += (rc == NGX_ERROR);
            wrong += (rc == NGX_DECLINED || rc == NGX_ABORT);
        }
        test_cert_alloc_fail_calls = 0;
        ERR_clear_error();

        fprintf(stderr, "CertID%s: %d allocations, %d retried, %d wrong\n",
                quiet ? ", quiet" : "", n - 1, retried, wrong);
        CHECK(rc == NGX_OK && retried > 0 && wrong == 0,
              "no allocation failure hides the AKI of a leaf");
    }

    test_cert_alloc_fail_quiet = 0;

done:
    AUTHORITY_KEYID_free(akid);
    X509_free(leaf);
}


static void
test_cert_pair_check(void)
{
    EVP_PKEY  *key = gen_ec_key();
    EVP_PKEY  *other = gen_ec_key();
    X509      *leaf = NULL;
    char       cert_p[] = "/tmp/autocert_pair_cert_XXXXXX";
    char       key_p[]  = "/tmp/autocert_pair_key_XXXXXX";
    char       oth_p[]  = "/tmp/autocert_pair_oth_XXXXXX";
    int        fd_c = -1, fd_k = -1, fd_o = -1;
    time_t     out = 0;
    ngx_int_t  rc;
    FILE      *f;

    if (key == NULL || other == NULL) {
        CHECK(0, "could not generate EC keys for the pair fixture");
        goto cleanup;
    }

    fd_c = mkstemp(cert_p); fd_k = mkstemp(key_p); fd_o = mkstemp(oth_p);
    if (fd_c == -1 || fd_k == -1 || fd_o == -1) {
        CHECK(0, "could not create temp paths for the pair fixture");
        goto cleanup;
    }
    close(fd_c); close(fd_k); close(fd_o);
    fd_c = fd_k = fd_o = -1;

    /* Self-signed leaf bound to `key`, valid far in the future so nothing
     * except the pair check can make it read as due. */
    leaf = X509_new();
    if (leaf == NULL
        || X509_set_version(leaf, 2) != 1
        || ASN1_INTEGER_set(X509_get_serialNumber(leaf), 1) != 1
        || X509_gmtime_adj(X509_getm_notBefore(leaf), -3600) == NULL
        || X509_gmtime_adj(X509_getm_notAfter(leaf), 365 * 24 * 3600) == NULL
        || X509_set_pubkey(leaf, key) != 1
        || X509_sign(leaf, key, EVP_sha256()) == 0)
    {
        CHECK(0, "could not build the self-signed pair fixture leaf");
        goto cleanup;
    }

    f = fopen(cert_p, "wb");
    CHECK(f != NULL, "opened the pair fixture leaf");
    if (f == NULL || PEM_write_X509(f, leaf) != 1) {
        if (f != NULL) { fclose(f); }
        CHECK(0, "could not write the pair fixture leaf");
        goto cleanup;
    }
    fclose(f);

    if (!write_pem_key(key_p, key) || !write_pem_key(oth_p, other)) {
        CHECK(0, "could not write the pair fixture keys");
        goto cleanup;
    }

    /* Matching pair: unchanged behaviour, still fresh (NGX_OK). This is the
     * control that keeps the check from reading as due for everyone. */
    out = 0;
    CHECK(ngx_http_autocert_cert_not_after(cert_p, &out, NULL, NULL, key_p, &test_log)
              == NGX_OK && out > 0,
          "cert_not_after accepts a chain whose stored key matches");

    test_cert_bio_gets_calls = 0;
    test_cert_bio_fail_after = 1;       /* chain BIO succeeds; key BIO fails */
    test_cert_bio_fail_mode = TEST_BIO_FAIL_SYS_EIO;
    rc = ngx_http_autocert_cert_not_after(cert_p, &out, NULL, NULL, key_p,
                                          &test_log);
    CHECK(test_cert_bio_gets_calls > 0,
          "private-key decoder invoked the injected BIO gets callback for EIO");
    CHECK(rc == NGX_ERROR,
          "cert_not_after classifies private-key BIO EIO as transient");

    test_cert_bio_gets_calls = 0;
    test_cert_alloc_fail_calls = 0;
    test_cert_bio_fail_after = 1;
    test_cert_bio_fail_mode = TEST_BIO_FAIL_MALLOC;
    rc = ngx_http_autocert_cert_not_after(cert_p, &out, NULL, NULL, key_p,
                                          &test_log);
    CHECK(test_cert_alloc_fail_calls == 1,
          "private-key decoder reached the injected allocation failure");
    CHECK(rc == NGX_ERROR,
          "cert_not_after classifies private-key allocation failure as transient");
    test_cert_bio_fail_mode = TEST_BIO_FAIL_NONE;
    test_cert_alloc_fail_armed = 0;
    test_cert_alloc_fail_calls = 0;

    {
        char        bad_key[] = "/tmp/autocert_pair_bad_key_XXXXXX";
        const char  payload[] = "not a private key\n";
        int         fd = mkstemp(bad_key);

        CHECK(fd != -1, "malformed private-key fixture created");
        if (fd != -1) {
            CHECK(write(fd, payload, sizeof(payload) - 1)
                      == (ssize_t) (sizeof(payload) - 1),
                  "malformed private-key fixture written");
            close(fd);
            CHECK(ngx_http_autocert_cert_not_after(cert_p, &out, NULL, NULL,
                                                   bad_key, &test_log)
                      == NGX_ABORT,
                  "cert_not_after marks malformed private key invalid");
            unlink(bad_key);
        }
    }

    /* Mismatched pair -> NGX_ABORT, which the scheduler routes to reissue. */
    out = 0;
    CHECK(ngx_http_autocert_cert_not_after(cert_p, &out, NULL, NULL, oth_p, &test_log)
              == NGX_ABORT,
          "cert_not_after returns NGX_ABORT for a mismatched key/chain pair");

    /* Absent key beside a valid chain is equally unserveable -> reissue. */
    out = 0;
    CHECK(ngx_http_autocert_cert_not_after(cert_p, &out, NULL, NULL,
                                           "/tmp/autocert-no-such-key.pem", &test_log)
              == NGX_ABORT,
          "cert_not_after returns NGX_ABORT when the stored key is missing");

    /* A NULL key_path skips the pair check entirely (back-compat). */
    out = 0;
    CHECK(ngx_http_autocert_cert_not_after(cert_p, &out, NULL, NULL, NULL, &test_log)
              == NGX_OK,
          "cert_not_after skips the pair check when key_path is NULL");

    check_key_policy(cert_p, key_p);
    check_chain_policy(cert_p, key_p);
    check_not_regular(cert_p, key_p);
    check_encrypted_cert(key_p, leaf);

    /* O_NOFOLLOW rejects a symlinked key with ELOOP. Like a symlinked chain,
     * this is a persistent-invalid store entry that must trigger reissue. */
    {
        char  link_p[] = "/tmp/autocert_pair_link_XXXXXX";
        int   fd_l = mkstemp(link_p);

        CHECK(fd_l != -1, "symlink key fixture path reserved");
        if (fd_l != -1) {
            close(fd_l);
            unlink(link_p);
            CHECK(symlink(key_p, link_p) == 0,
                  "symlink key fixture created");
            out = 0;
            CHECK(ngx_http_autocert_cert_not_after(cert_p, &out, NULL, NULL,
                                                   link_p, &test_log)
                      == NGX_ABORT,
                  "cert_not_after marks a symlinked private key invalid");
            unlink(link_p);
        }
    }

    /* The same matching key must be refused when it needs a passphrase. */
    check_encrypted_pair(cert_p, key_p, key);

    /* Restore the plain key before running the independent reuse controls. */
    if (write_pem_key(key_p, key)) {
        test_cert_reuse(cert_p, key_p, leaf, key);
    } else {
        CHECK(0, "could not restore the matching plain key for reuse checks");
    }

    test_cert_san_identity(cert_p, leaf, key);
    if (san_verdict(cert_p, leaf, key,
                    "DNS:*.example.com,IP:192.0.2.7", "192.0.2.7") == NGX_OK)
    {
        check_name_alloc_failure(cert_p, "*.example.com");
        check_name_alloc_failure(cert_p, "www.example.com");
        check_name_alloc_failure(cert_p, "192.0.2.7");
    } else {
        CHECK(0, "could not store the leaf for the allocation failures");
    }

cleanup:
    /* Below the label so an early `goto cleanup` (failed keygen, failed leaf
     * build, failed PEM write) still removes whatever mkstemp() created. An
     * unexpanded XXXXXX template just yields ENOENT, which is harmless. */
    if (fd_c != -1) { close(fd_c); }
    if (fd_k != -1) { close(fd_k); }
    if (fd_o != -1) { close(fd_o); }
    unlink(cert_p); unlink(key_p); unlink(oth_p);
    if (leaf != NULL)  { X509_free(leaf); }
    if (key != NULL)   { EVP_PKEY_free(key); }
    if (other != NULL) { EVP_PKEY_free(other); }
}


/* One certificate of a stored chain. The times are seconds from now. */
typedef struct {
    const char  *subject;               /* NULL: no more */
    const char  *issuer;                /* NULL: a stranger, see below */
    long         start, end;
} chain_cert_t;


/* A NULL issuer makes a self-signed certificate with its own key, unrelated to
 * the certificates of the chain but for its name. A subject that starts with
 * '*' has its own key too: an issuer of that name which did not sign. One
 * that starts with '+' has the key of the chain and is signed by a previous
 * key: a rollover certificate. */
static X509 *
make_chain_cert(const chain_cert_t *c, time_t now, EVP_PKEY *key, long serial)
{
    int         other = c->subject[0] == '*';
    int         rollover = c->subject[0] == '+';
    const char *cn = c->subject + other + rollover;
    const char *issuer_cn = c->issuer != NULL ? c->issuer : cn;
    EVP_PKEY   *own = c->issuer != NULL && !other ? NULL : gen_ec_key();
    EVP_PKEY   *old = rollover ? gen_ec_key() : NULL;
    int         ca = strcmp(cn, "leaf") != 0;
    X509       *x = X509_new();
    X509_NAME  *subject = X509_NAME_new(), *issuer = X509_NAME_new();

    if (x == NULL || subject == NULL || issuer == NULL
        || X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                      (const unsigned char *) cn, -1,
                                      -1, 0) != 1
        || X509_NAME_add_entry_by_txt(issuer, "CN", MBSTRING_ASC,
                                      (const unsigned char *) issuer_cn, -1,
                                      -1, 0) != 1
        || X509_set_version(x, 2) != 1
        || ASN1_INTEGER_set(X509_get_serialNumber(x), serial) != 1
        || X509_set_subject_name(x, subject) != 1
        || X509_set_issuer_name(x, issuer) != 1
        || ASN1_TIME_set(X509_getm_notBefore(x), now + c->start) == NULL
        || ASN1_TIME_set(X509_getm_notAfter(x), now + c->end) == NULL
        || X509_set_pubkey(x, own != NULL ? own : key) != 1)
    {
        abort();
    }

    if (ca) {
        X509_EXTENSION  *ext = X509V3_EXT_conf_nid(NULL, NULL,
                                                   NID_basic_constraints,
                                                   "critical,CA:TRUE");

        if (ext == NULL || X509_add_ext(x, ext, -1) != 1) {
            abort();
        }
        X509_EXTENSION_free(ext);
    }

    if (X509_sign(x, rollover ? old : c->issuer != NULL ? key : own,
                  EVP_sha256()) == 0)
    {
        abort();
    }
    EVP_PKEY_free(own);
    EVP_PKEY_free(old);
    X509_NAME_free(subject);
    X509_NAME_free(issuer);
    return x;
}


static void
put_chain_cert(FILE *f, const chain_cert_t *c, time_t now, EVP_PKEY *key,
    long serial)
{
    X509  *x = make_chain_cert(c, now, key, serial);

    CHECK(PEM_write_X509(f, x) == 1, "wrote a certificate of the chain");
    X509_free(x);
}


#define DAYS  86400L
#define CHAIN_MAX  5

/* Fail each OpenSSL allocation of one walk of the loaded chain in turn. */
static void
check_walk_alloc_failure(const char *cert_path)
{
    X509             *leaf = NULL, *x;
    FILE             *f = fopen(cert_path, "rb");
    STACK_OF(X509)   *chain = sk_X509_new_null();
    const ASN1_TIME  *before, *after, *want_before, *want_after;
    ngx_int_t         rc = NGX_ABORT;
    int               n, retried = 0, wrong = 0;

    CHECK(f != NULL, "opened the chain for a walk without memory");
    if (f != NULL && chain != NULL) {
        leaf = PEM_read_X509(f, NULL, NULL, NULL);
        while ((x = PEM_read_X509(f, NULL, NULL, NULL)) != NULL) {
            sk_X509_push(chain, x);
        }
        ERR_clear_error();
    }

    if (leaf == NULL
        || ngx_http_autocert_path_validity(leaf, chain, &want_before,
                                           &want_after) != NGX_OK)
    {
        CHECK(0, "walked the chain without a failure");
        goto done;
    }

    for (n = 1; n < 100000; n++) {
        test_cert_alloc_fail_calls = 0;
        test_cert_alloc_fail_armed = n;
        rc = ngx_http_autocert_path_validity(leaf, chain, &before, &after);
        test_cert_alloc_fail_armed = 0;
        if (test_cert_alloc_fail_calls == 0) {
            break;                      /* the walk makes fewer than n */
        }
        retried += (rc == NGX_ERROR);
        wrong += (rc == NGX_ABORT
                  || (rc == NGX_OK && ASN1_TIME_compare(after, want_after)));
        ERR_clear_error();
    }
    test_cert_alloc_fail_calls = 0;

    CHECK(rc == NGX_OK && retried > 0,
          "allocation failures in a chain walk are retried");
    CHECK(wrong == 0, "no allocation failure changes the end of a chain");

done:
    if (f != NULL) {
        fclose(f);
    }
    sk_X509_pop_free(chain, X509_free);
    X509_free(leaf);
}


/* Fail each OpenSSL allocation of one read of the stored chain and key in turn,
 * with and without an entry on the error queue. */
static void
check_read_alloc_failure(const char *name, const char *cert_path,
    const char *key_path, time_t want)
{
    int                            n, quiet, retried, wrong;
    char                           msg[200];
    time_t                         out;
    ngx_int_t                      rc;
    ngx_http_autocert_leaf_info_t  info, good;

    ngx_memzero(&good, sizeof(good));
    if (ngx_http_autocert_cert_not_after(cert_path, &out, &good, NULL,
                                         key_path, &test_log)
        != NGX_OK)
    {
        CHECK(0, "read the chain without a failure");
        return;
    }

    for (quiet = 0; quiet < 2; quiet++) {
        test_cert_alloc_fail_quiet = quiet;
        retried = wrong = 0;
        rc = NGX_ABORT;

        for (n = 1; n < 100000; n++) {
            out = 0;
            ngx_memzero(&info, sizeof(info));
            test_cert_alloc_fail_calls = 0;
            test_cert_alloc_fail_armed = n;
            rc = ngx_http_autocert_cert_not_after(cert_path, &out, &info, NULL,
                                                  key_path, &test_log);
            test_cert_alloc_fail_armed = 0;
            if (test_cert_alloc_fail_calls == 0) {
                break;                  /* the read makes fewer than n */
            }
            retried += (rc == NGX_ERROR);
            if (rc == NGX_ABORT
                || (rc == NGX_OK
                    && (out != want || info.key_id != good.key_id
                        || info.started != good.started
                        || info.not_before != good.not_before
                        || info.not_after != good.not_after)))
            {
                if (wrong++ == 0) {
                    fprintf(stderr, "allocation %d: rc %d, off by %ld, "
                            "key %ld\n", n, (int) rc, (long) (out - want),
                            (long) info.key_id);
                }
            }
            ERR_clear_error();
        }
        test_cert_alloc_fail_calls = 0;

        snprintf(msg, sizeof(msg), "%s%s: allocation failures are retried%s "
                 "(%d wrong)", name, key_path != NULL ? ", with key" : "",
                 quiet ? ", quiet" : "", wrong);
        CHECK(rc == NGX_OK && retried > 0 && wrong == 0, msg);
    }

    test_cert_alloc_fail_quiet = 0;
}


/* The same chain in memory gives the same answer as its file, and an allocation
 * that fails gives no other one. */
static void
check_chain_in_memory(const char *name, const char *cert_path)
{
    int                            n, retried = 0, wrong = 0;
    char                           msg[200];
    u_char                         buf[16384];
    FILE                          *f = fopen(cert_path, "rb");
    time_t                         out = 0, want = 0;
    ngx_int_t                      rc = NGX_ABORT;
    ngx_str_t                      pem = { 0, buf };
    ngx_http_autocert_leaf_info_t  info, good;

    if (f != NULL) {
        pem.len = fread(buf, 1, sizeof(buf), f);
        fclose(f);
    }

    ngx_memzero(&good, sizeof(good));
    if (pem.len == 0 || pem.len == sizeof(buf)
        || ngx_http_autocert_cert_not_after(cert_path, &want, &good, NULL,
                                            NULL, &test_log)
           != NGX_OK)
    {
        CHECK(0, "read the chain for the comparison");
        return;
    }

    for (n = 1; n < 100000; n++) {
        out = 0;
        ngx_memzero(&info, sizeof(info));
        test_cert_alloc_fail_calls = 0;
        test_cert_alloc_fail_armed = n;
        rc = ngx_http_autocert_chain_not_after(&pem, &out, &info);
        test_cert_alloc_fail_armed = 0;
        if (test_cert_alloc_fail_calls == 0) {
            break;                      /* the read makes fewer than n */
        }
        retried += (rc == NGX_ERROR);
        wrong += (rc == NGX_ABORT
                  || (rc == NGX_OK
                      && (out != want || info.key_id != good.key_id
                          || info.started != good.started
                          || info.not_before != good.not_before
                          || info.not_after != good.not_after)));
        wrong += (ERR_peek_error() != 0);
        ERR_clear_error();
    }
    test_cert_alloc_fail_calls = 0;

    snprintf(msg, sizeof(msg), "%s: the chain in memory reads as its file "
             "(%d wrong)", name, wrong);
    CHECK(rc == NGX_OK && out == want && retried > 0 && wrong == 0
          && info.key_id == good.key_id && info.started == good.started
          && info.not_before == good.not_before
          && info.not_after == good.not_after, msg);
}


/* Text that is no chain has no dates. */
static void
test_chain_in_memory_malformed(void)
{
    static const char *const       texts[] = {
        "", "no PEM\n",
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    };
    char                           two[8192];
    BIO                           *bio = BIO_new(BIO_s_mem());
    X509                          *x;
    char                          *data;
    long                           len;
    size_t                         i;
    time_t                         out;
    EVP_PKEY                      *key = gen_ec_key();
    ngx_str_t                      pem;
    ngx_http_autocert_leaf_info_t  info;
    static const chain_cert_t      leaf = { "leaf", "I", -10 * DAYS,
                                            80 * DAYS };

    for (i = 0; i < sizeof(texts) / sizeof(texts[0]); i++) {
        pem.data = (u_char *) texts[i];
        pem.len = strlen(texts[i]);
        CHECK(ngx_http_autocert_chain_not_after(&pem, &out, &info)
              == NGX_ABORT && ERR_peek_error() == 0,
              "a chain without a leaf is refused");
    }

    if (key == NULL || bio == NULL) {
        CHECK(0, "a leaf in memory");
        goto done;
    }

    x = make_chain_cert(&leaf, time(NULL), key, 1);
    CHECK(PEM_write_bio_X509(bio, x) == 1, "wrote the leaf to memory");
    X509_free(x);
    len = BIO_get_mem_data(bio, &data);
    CHECK(len > 0 && (size_t) len < sizeof(two) - 200, "the leaf fits");
    snprintf(two, sizeof(two), "%.*s%s", (int) len, data, texts[2]);

    pem.data = (u_char *) two;
    pem.len = (size_t) len;
    CHECK(ngx_http_autocert_chain_not_after(&pem, &out, NULL) == NGX_OK,
          "a leaf alone is a chain, and its details are optional");
    pem.len = strlen(two);
    CHECK(ngx_http_autocert_chain_not_after(&pem, &out, &info) == NGX_ABORT
          && ERR_peek_error() == 0, "a damaged intermediate is refused");

done:
    BIO_free(bio);
    EVP_PKEY_free(key);
}


/* A client that has the root S accepts the stored chain of `cert_path`. */
static void
check_chain_verifies(const char *cert_path, const chain_cert_t *root,
    time_t now, EVP_PKEY *key)
{
    X509            *leaf = NULL, *x, *anchor;
    FILE            *f = fopen(cert_path, "rb");
    X509_STORE      *store = X509_STORE_new();
    X509_STORE_CTX  *ctx = X509_STORE_CTX_new();
    STACK_OF(X509)  *untrusted = sk_X509_new_null();

    anchor = make_chain_cert(root, now, key, 99);

    CHECK(f != NULL, "opened the chain for a client");
    if (f != NULL && store != NULL && ctx != NULL && untrusted != NULL) {
        leaf = PEM_read_X509(f, NULL, NULL, NULL);
        while ((x = PEM_read_X509(f, NULL, NULL, NULL)) != NULL) {
            sk_X509_push(untrusted, x);
        }
        ERR_clear_error();
    }

    CHECK(leaf != NULL && X509_STORE_add_cert(store, anchor) == 1
          && X509_STORE_CTX_init(ctx, store, leaf, untrusted) == 1
          && X509_verify_cert(ctx) == 1,
          "a client verifies the chain through its valid branch");

    if (f != NULL) {
        fclose(f);
    }
    sk_X509_pop_free(untrusted, X509_free);
    X509_free(leaf);
    X509_free(anchor);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
}


/* Walk the chain with a limit of signature checks. Where it ends, in seconds
 * from now, and in *start where it starts. */
static long
walk_end(X509 *leaf, STACK_OF(X509) *chain, ngx_uint_t limit, time_t now,
    long *start, ngx_int_t *rc)
{
    time_t            from = 0, to = 0;
    ngx_uint_t        saved = test_path_checks;
    const ASN1_TIME  *before, *after;

    test_path_checks = limit;
    test_verify_calls = 0;
    *rc = ngx_http_autocert_path_validity(leaf, chain, &before, &after);
    test_path_checks = saved;

    if (*rc == NGX_OK
        && (ngx_http_autocert_asn1_time(before, &from) != NGX_OK
            || ngx_http_autocert_asn1_time(after, &to) != NGX_OK))
    {
        *rc = NGX_ABORT;
    }
    *start = (long) (from - now);

    return (long) (to - now);
}


static void
push_cert(STACK_OF(X509) *chain, X509 *x)
{
    if (chain == NULL || x == NULL || sk_X509_push(chain, x) == 0) {
        abort();
    }
}


/* The checks run out while the issuer of the leaf is looked up, the last one
 * that the walk asks for. `child` has the same issuers, so a root among them is
 * proven by then. */
static void
check_root_without_checks(time_t now, EVP_PKEY *key)
{
    X509            *leaf, *other, *apart, *x;
    char             msg[200];
    long             end, start;
    size_t           i;
    int              j;
    ngx_int_t        rc, last_rc;
    ngx_uint_t       before, all;
    STACK_OF(X509)  *chain;

    static const chain_cert_t  below = { "leaf", "I", -10 * DAYS, 80 * DAYS };
    static const chain_cert_t  unsign = { "+leaf", "I", -10 * DAYS, 80 * DAYS };
    static const chain_cert_t  alone = { "leaf", "Z", -10 * DAYS, 80 * DAYS };
    static const chain_cert_t  child = { "K", "I", -99 * DAYS, 60 * DAYS };
    static const struct {
        const char    *name;
        chain_cert_t   chain[3];
        ngx_uint_t     checks;          /* left for the issuer of the leaf */
        long           end;
        ngx_uint_t     unsigned_leaf;   /* no key of the chain signed it */
    } cases[] = {
        { "an unchecked issuer that ends first goes before a proven root",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 0, 20 * DAYS, 0 },
        { "the order of the unchecked issuers does not matter",
          { { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "R", -99 * DAYS, 20 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 0, 20 * DAYS, 0 },
        { "a proven root with another key does not hide an early issuer",
          { { "*I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 0, 20 * DAYS, 0 },
        { "one that ended before counts too",
          { { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "*I", "R", -99 * DAYS, -1 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 0, -1 * DAYS, 0 },
        { "a lone issuer with another key counts beside a proven root",
          { { "J", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 0, 60 * DAYS, 0 },
        { "only a check ends the path at a proven root, not its key",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 0, 20 * DAYS, 0 },
        { "a refuted issuer stays while no signer is known",
          { { "*I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 1, 20 * DAYS, 0 },
        { "of a refuted and an unchecked issuer the first to end counts",
          { { "*I", "R", -99 * DAYS, 20 * DAYS },
            { "I", "R", -99 * DAYS, 60 * DAYS },
            { "J", "J", -99 * DAYS, 5 * DAYS } }, 1, 20 * DAYS, 0 },
        { "an unchecked issuer counts beside a known signer",
          { { "I", "R", -99 * DAYS, 60 * DAYS },
            { "*I", "R", -99 * DAYS, 20 * DAYS },
            { "J", "J", -99 * DAYS, 5 * DAYS } }, 1, 20 * DAYS, 0 },
        { "with the checks left the earliest of the refuted counts",
          { { "*I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "J", "J", -99 * DAYS, 5 * DAYS } }, 2, 20 * DAYS, 0 },
        { "a proven root beside a known signer needs its own check",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 2, 20 * DAYS, 0 },
        { "the last check still finds the root that signed",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 3, 80 * DAYS, 0 },
        { "an issuer refuted beside a known signer does not count",
          { { "I", "R", -99 * DAYS, 60 * DAYS },
            { "*I", "R", -99 * DAYS, 20 * DAYS },
            { "I", NULL, -99 * DAYS, 5 * DAYS } }, 2, 60 * DAYS, 0 },
        { "the last check still refutes a proven root",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "I", NULL, -99 * DAYS, 5 * DAYS } }, 3, 20 * DAYS, 0 },
        { "a root refuted before the checks run out bounds the renewal",
          { { "I", "I", -99 * DAYS, 5 * DAYS },
            { "I", "R", -99 * DAYS, 20 * DAYS },
            { "I", "I", -99 * DAYS, 5 * DAYS } }, 1, 5 * DAYS, 1 }
    };

    leaf = make_chain_cert(&below, now, key, 1);
    other = make_chain_cert(&unsign, now, key, 1);
    apart = make_chain_cert(&alone, now, key, 1);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        chain = sk_X509_new_null();
        push_cert(chain, make_chain_cert(&child, now, key, 2));
        for (j = 0; j < 3; j++) {
            push_cert(chain, make_chain_cert(&cases[i].chain[j], now, key,
                                             3 + j));
        }

        /* A leaf without an issuer shows what the chain alone takes. */
        (void) walk_end(apart, chain, 1024, now, &start, &rc);
        before = test_verify_calls;
        x = cases[i].unsigned_leaf ? other : leaf;
        (void) walk_end(x, chain, 1024, now, &start, &last_rc);
        all = test_verify_calls - before;

        end = walk_end(x, chain, before + cases[i].checks, now, &start,
                       &last_rc);
        snprintf(msg, sizeof(msg), "%s: %ld, want %ld", cases[i].name, end,
                 cases[i].end);
        CHECK(rc == NGX_OK && last_rc == NGX_OK && end == cases[i].end
              && cases[i].checks <= all
              && test_verify_calls == before + cases[i].checks, msg);
        sk_X509_pop_free(chain, X509_free);
    }

    /* A malformed end matters if the certificate could be in the path. */
    chain = sk_X509_new_null();
    push_cert(chain, make_chain_cert(&child, now, key, 2));
    for (j = 0; j < 3; j++) {
        push_cert(chain, make_chain_cert(&cases[0].chain[j], now, key, 3 + j));
    }
    if (ASN1_STRING_set(X509_getm_notAfter(sk_X509_value(chain, 2)), "x", 1)
        != 1)
    {
        abort();
    }
    (void) walk_end(apart, chain, 1024, now, &start, &rc);
    before = test_verify_calls;
    (void) walk_end(leaf, chain, before, now, &start, &last_rc);
    CHECK(rc == NGX_OK && last_rc == NGX_ABORT,
          "a malformed end among unchecked issuers is refused");
    end = walk_end(leaf, chain, before + 2, now, &start, &rc);
    CHECK(rc == NGX_OK && end == 20 * DAYS,
          "a malformed end that is refuted beside a signer does not matter");
    sk_X509_pop_free(chain, X509_free);

    X509_free(apart);
    X509_free(other);
    X509_free(leaf);
}


/* Links that no check decides although there are checks left, and the walk that
 * went round in a circle past an early end. */
static void
check_undecided_paths(time_t now, EVP_PKEY *key)
{
    X509                *leaf;
    char                 names[2][16];
    long                 end, start;
    int                  i;
    ngx_int_t            rc;
    STACK_OF(X509)      *chain;
    chain_cert_t         c;
    ASN1_BIT_STRING     *sig;

    const ASN1_BIT_STRING  *csig;

    static const chain_cert_t  below = { "leaf", "A", -10 * DAYS, 90 * DAYS };
    static const chain_cert_t  stranger = { "J", NULL, -99 * DAYS, 60 * DAYS };
    static const chain_cert_t  circle[] = {
        { "A", "N", -99 * DAYS, 90 * DAYS },
        { "N", "R", -99 * DAYS, 60 * DAYS },
        { "N", "A", -99 * DAYS, 90 * DAYS },
        { "*N", "R", -99 * DAYS, 5 * DAYS }
    };
    static const chain_cert_t  ended[] = {
        { "A", "S", -99 * DAYS, 60 * DAYS },
        { "S", "S", -99 * DAYS, 20 * DAYS },
        { "S", "R", -99 * DAYS, 10 * DAYS }
    };
    static const chain_cert_t  two[] = {
        { "A", "R", -99 * DAYS, 20 * DAYS },
        { "A", "S", -9 * DAYS, 60 * DAYS }
    };

    leaf = make_chain_cert(&below, now, key, 1);

    chain = sk_X509_new_null();
    for (i = 0; i < 40; i++) {
        push_cert(chain, make_chain_cert(&stranger, now, key, 2 + i));
    }
    for (i = 0; i < 4; i++) {
        push_cert(chain, make_chain_cert(&circle[i], now, key, 50 + i));
    }
    end = walk_end(leaf, chain, 1024, now, &start, &rc);
    CHECK(rc == NGX_OK && test_verify_calls == 1024 && end == 5 * DAYS,
          "a circle past the limit of checks does not hide an early end");
    sk_X509_pop_free(chain, X509_free);

    /* What was checked before the limit stays known. */
    chain = sk_X509_new_null();
    for (i = 0; i < 3; i++) {
        push_cert(chain, make_chain_cert(&ended[i], now, key, 2 + i));
    }
    for (i = 0; i < 40; i++) {
        push_cert(chain, make_chain_cert(&stranger, now, key, 5 + i));
    }
    end = walk_end(leaf, chain, 1024, now, &start, &rc);
    CHECK(rc == NGX_OK && test_verify_calls == 1024 && end == 60 * DAYS,
          "a root checked before the limit still ends the path");
    sk_X509_pop_free(chain, X509_free);

    /* Neither issuer is refuted when the signature cannot be read. */
    chain = sk_X509_new_null();
    push_cert(chain, make_chain_cert(&two[0], now, key, 2));
    end = walk_end(leaf, chain, 1024, now, &start, &rc);
    CHECK(rc == NGX_OK && end == 20 * DAYS && test_verify_calls == 0,
          "a lone issuer is taken without a check");
    push_cert(chain, make_chain_cert(&two[1], now, key, 3));
    end = walk_end(leaf, chain, 1024, now, &start, &rc);
    CHECK(rc == NGX_OK && end == 60 * DAYS && start == -9 * DAYS,
          "of two signers the longer one counts");
    X509_get0_signature(&csig, NULL, leaf);
    sig = (ASN1_BIT_STRING *) (uintptr_t) csig;
    if (ASN1_STRING_set(sig, "x", 1) != 1) {
        abort();
    }
    end = walk_end(leaf, chain, 1024, now, &start, &rc);
    CHECK(rc == NGX_OK && end == 20 * DAYS && start == -9 * DAYS,
          "with a signature that no key can check the first end counts");
    sk_X509_pop_free(chain, X509_free);
    X509_free(leaf);

    /* The end of a path that is longer than the walk looks ahead: its last
     * certificate is not valid yet, so the other issuer is the one to use. */
    leaf = make_chain_cert(&below, now, key, 1);
    chain = sk_X509_new_null();
    for (i = 0; i < 40; i++) {
        snprintf(names[0], sizeof(names[0]), "L%d", i);
        snprintf(names[1], sizeof(names[1]), "L%d", i + 1);
        c.subject = i == 0 ? "A" : names[0];
        c.issuer = names[1];
        c.start = i == 39 ? 5 * DAYS : -99 * DAYS;
        c.end = 80 * DAYS;
        push_cert(chain, make_chain_cert(&c, now, key, 2 + i));
    }
    push_cert(chain, make_chain_cert(&two[1], now, key, 50));
    end = walk_end(leaf, chain, 1024, now, &start, &rc);
    CHECK(rc == NGX_OK && end == 60 * DAYS,
          "a path too long to look through is not taken for a valid one");
    sk_X509_pop_free(chain, X509_free);
    X509_free(leaf);
}


/* Small random chains against a slow reference. Certificate 0 is the leaf. */
#define MODEL_CHAINS  1200
#define MODEL_CERTS   8
#define MODEL_NAMES   4                 /* the last one has no certificate */
#define MODEL_KEYS    4

typedef struct {
    int   subject, issuer;              /* names */
    int   key, signer;                  /* keys */
    long  start, end;                   /* days from now */
} model_cert_t;

typedef struct {
    int           n;                    /* with the leaf */
    model_cert_t  cert[MODEL_CERTS];
    int           on_path[MODEL_CERTS];
    int           cycle, broken;
    long          valid_end, any_end;   /* 0: no path that is valid, or none */
    long          broken_valid_end, broken_any_end;
} model_t;


static unsigned int  model_state;

static int
model_random(int n)
{
    model_state = model_state * 1103515245u + 12345u;
    return (int) ((model_state >> 16) % (unsigned int) n);
}


static X509 *
make_model_cert(const model_cert_t *m, int serial, time_t now, EVP_PKEY **keys)
{
    int              i;
    char             cn[2][16];
    X509            *x = X509_new();
    X509_NAME       *name;
    X509_EXTENSION  *ext = X509V3_EXT_conf_nid(NULL, NULL,
                                               NID_basic_constraints,
                                               "critical,CA:TRUE");

    snprintf(cn[0], sizeof(cn[0]), "N%d", m->subject);
    snprintf(cn[1], sizeof(cn[1]), "N%d", m->issuer);

    if (x == NULL || ext == NULL || X509_set_version(x, 2) != 1
        || ASN1_INTEGER_set(X509_get_serialNumber(x), serial + 1) != 1
        || ASN1_TIME_set(X509_getm_notBefore(x), now + m->start * DAYS) == NULL
        || ASN1_TIME_set(X509_getm_notAfter(x), now + m->end * DAYS) == NULL
        || X509_set_pubkey(x, keys[m->key]) != 1
        || X509_add_ext(x, ext, -1) != 1)
    {
        abort();
    }
    for (i = 0; i < 2; i++) {
        name = X509_NAME_new();
        if (name == NULL
            || X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                          (const unsigned char *) cn[i], -1,
                                          -1, 0) != 1
            || (i == 0 ? X509_set_subject_name(x, name)
                       : X509_set_issuer_name(x, name)) != 1)
        {
            abort();
        }
        X509_NAME_free(name);
    }
    if (X509_sign(x, keys[m->signer], EVP_sha256()) == 0) {
        abort();
    }
    X509_EXTENSION_free(ext);

    return x;
}


/* Few dates, so that paths often tie. */
static void
model_make(model_t *m)
{
    int            i, j;
    model_cert_t  *c;

    static const long  ends[] = { 5, 20, 40, 60, 60, 90, 90, 120, -2 };

    memset(m, 0, sizeof(*m));
    m->n = 3 + model_random(MODEL_CERTS - 2);

    for (i = 0; i < m->n; i++) {
        c = &m->cert[i];
        c->subject = i == 0 ? MODEL_NAMES : model_random(MODEL_NAMES - 1);
        c->issuer = model_random(i == 0 ? MODEL_NAMES - 1 : MODEL_NAMES);
        c->key = model_random(3) ? c->subject % MODEL_KEYS
                                 : model_random(MODEL_KEYS);
        c->start = model_random(10) ? -99 : 3;
        c->end = i == 0 ? 80 : ends[model_random(9)];
    }

    /* Mostly signed by a certificate with the name of the issuer. */
    for (i = 0; i < m->n; i++) {
        c = &m->cert[i];
        c->signer = model_random(MODEL_KEYS);
        j = 1 + model_random(m->n - 1);
        if (m->cert[j].subject == c->issuer || model_random(3)) {
            c->signer = m->cert[j].subject == c->issuer ? m->cert[j].key
                                                        : c->issuer;
        }
        if (c->subject == c->issuer && model_random(2)) {
            c->signer = c->key;
        }
    }
}


static int
model_root(const model_cert_t *cert)
{
    return cert->issuer == cert->subject && cert->signer == cert->key;
}


/* With every signature known, stop at a signing root, follow known signers,
 * or retain the named issuers. Several refuted issuers or a refuted root
 * make a link ambiguous. A refuted root's own expiry counts as a boundary. */
static int
model_next(const model_t *m, int c, int *next, int *broken)
{
    int                  i, n = 0, signers = 0, refuted_root = 0;
    const model_cert_t  *x, *cert = &m->cert[c];

    *broken = 0;
    if (model_root(cert)) {
        return 0;
    }

    for (i = 1; i < m->n; i++) {
        x = &m->cert[i];
        if (i == c || x->subject != cert->issuer) {
            continue;
        }
        if (model_root(x)) {
            if (x->key == cert->signer) {
                return 0;
            }
            refuted_root = 1;
        }
        signers += (x->key == cert->signer);
        next[n++] = i;
    }

    if (signers > 0) {
        for (i = n = 0; i < m->n; i++) {
            x = &m->cert[i];
            if (i > 0 && i != c && x->subject == cert->issuer
                && x->key == cert->signer)
            {
                next[n++] = i;
            }
        }
    } else {
        *broken = n > 1 || refuted_root;
    }

    return n;
}


/* Try every path with resolved links from `c` that meets each certificate
 * at most once. */
static void
model_paths(model_t *m, int c, long end, int valid)
{
    int                  i, n, broken, next[MODEL_CERTS];
    const model_cert_t  *cert = &m->cert[c];

    end = cert->end < end ? cert->end : end;
    valid = valid && cert->start < 0 && cert->end > 0;

    n = model_next(m, c, next, &broken);
    if (broken) {
        m->broken = 1;
        if (m->broken_any_end == 0 || end > m->broken_any_end) {
            m->broken_any_end = end;
        }
        if (valid && end > m->broken_valid_end) {
            m->broken_valid_end = end;
        }
        return;
    }
    if (n == 0) {
        if (m->any_end == 0 || end > m->any_end) {
            m->any_end = end;
        }
        if (valid && end > m->valid_end) {
            m->valid_end = end;
        }
        return;
    }

    m->on_path[c] = 1;
    for (i = 0; i < n; i++) {
        if (m->on_path[next[i]]) {
            m->cycle = 1;
        } else {
            model_paths(m, next[i], end, valid);
        }
    }
    m->on_path[c] = 0;
}


/* Intersect the dates reachable from the leaf. The names alone give a lower
 * bound on expiry. A check limit can leave a root's link untested, in which
 * case the root's dates need not enter the intersection. */
static long
model_reach(const model_t *m, int named, int omit_roots, long *start)
{
    int   i, c, n, again, broken, next[MODEL_CERTS], seen[MODEL_CERTS] = { 1 };
    long  end = m->cert[0].end;

    *start = m->cert[0].start;
    do {
        again = 0;
        for (c = 0; c < m->n; c++) {
            if (!seen[c]) {
                continue;
            }
            n = 0;
            if (!named) {
                n = model_next(m, c, next, &broken);
            } else {
                for (i = 1; i < m->n; i++) {
                    if (m->cert[i].subject == m->cert[c].issuer) {
                        next[n++] = i;
                    }
                }
            }
            for (i = 0; i < n; i++) {
                if (seen[next[i]]
                    || (omit_roots && model_root(&m->cert[next[i]])))
                {
                    continue;
                }
                seen[next[i]] = again = 1;
                end = m->cert[next[i]].end < end ? m->cert[next[i]].end : end;
                *start = m->cert[next[i]].start > *start
                         ? m->cert[next[i]].start : *start;
            }
        }
    } while (again);

    return end;
}


static void
model_show(const model_t *m, const char *what, ngx_uint_t limit, long end,
    long want)
{
    int                  i;
    const model_cert_t  *c;

    fprintf(stderr, "%s with %lu checks: %ld, want %ld\n", what,
            (unsigned long) limit, end, want);
    for (i = 0; i < m->n; i++) {
        c = &m->cert[i];
        fprintf(stderr, "  %d: N%d by N%d, key %d by %d, %ld to %ld\n", i,
                c->subject, c->issuer, c->key, c->signer, c->start, c->end);
    }
}


static void
check_random_chains(time_t now)
{
    int              i, j, wrong = 0, late = 0, early = 0, start_wrong = 0;
    int              circles = 0, cut = 0, bounded = 0, broken_competes;
    long             end, exact, reach, named, start, full, full_start;
    long             omit_end, omit_start, last_end, first_start;
    X509            *leaf;
    model_t          m;
    EVP_PKEY        *keys[MODEL_KEYS];
    ngx_int_t        rc;
    ngx_uint_t       limit, all;
    STACK_OF(X509)  *chain;

    for (i = 0; i < MODEL_KEYS; i++) {
        keys[i] = gen_ec_key();
        if (keys[i] == NULL) {
            abort();
        }
    }

    for (i = 0; i < MODEL_CHAINS; i++) {
        model_state = 20261230u + (unsigned int) i * 7919u;
        model_make(&m);
        leaf = make_model_cert(&m.cert[0], 0, now, keys);
        chain = sk_X509_new_null();
        for (j = 1; j < m.n; j++) {
            push_cert(chain, make_model_cert(&m.cert[j], j, now, keys));
        }

        model_paths(&m, 0, m.cert[0].end, 1);
        exact = (m.valid_end != 0 ? m.valid_end : m.any_end) * DAYS;
        reach = model_reach(&m, 0, 0, &start) * DAYS;
        named = model_reach(&m, 1, 0, &start) * DAYS;
        omit_end = model_reach(&m, 0, 1, &omit_start) * DAYS;

        /* A broken prefix can only lose validity or expiry as it continues. */
        broken_competes = m.broken && (m.any_end == 0
            || (m.valid_end != 0 && m.broken_valid_end >= m.valid_end)
            || (m.valid_end == 0 && (m.broken_valid_end != 0
                                    || m.broken_any_end >= m.any_end)));

        /* A resolved walk is exact. A walk through a circle or a broken link
         * takes the first reachable end. */
        full = walk_end(leaf, chain, 1024, now, &full_start, &rc);
        all = test_verify_calls;
        if (rc != NGX_OK
            || !((m.any_end != 0 && full == exact)
                 || ((m.cycle || broken_competes) && full == reach)))
        {
            if (wrong++ == 0) {
                model_show(&m, "not exact", 1024, full,
                           m.any_end != 0 ? exact : reach);
            }
        }
        circles += m.cycle;

        last_end = full;
        first_start = full_start;
        if (m.broken && full == reach) {
            last_end = omit_end > full ? omit_end : full;
            first_start = omit_start * DAYS < full_start ? omit_start * DAYS
                                                         : full_start;
        }

        for (limit = 0; limit < all; limit += 1 + all / 12) {
            end = walk_end(leaf, chain, limit, now, &start, &rc);
            cut++;
            bounded += (end < full);
            if ((rc != NGX_OK || end > last_end || end > m.cert[0].end * DAYS)
                && late++ == 0)
            {
                model_show(&m, "too late", limit, end, last_end);
            }
            if (end < named && early++ == 0) {
                model_show(&m, "too early", limit, end, named);
            }
            start_wrong += (start < first_start);
        }

        sk_X509_pop_free(chain, X509_free);
        X509_free(leaf);
    }

    fprintf(stderr, "%d chains, %d with a circle, %d walks cut short, %d of "
            "them earlier; %d wrong, %d late, %d early, %d started\n",
            MODEL_CHAINS, circles, cut, bounded, wrong, late, early,
            start_wrong);
    CHECK(circles > MODEL_CHAINS / 20 && cut > MODEL_CHAINS
          && bounded > cut / 20, "the random chains reach the limits");
    CHECK(wrong == 0, "random chains with enough checks end as the reference");
    CHECK(late == 0, "a walk without checks left never ends too late");
    CHECK(early == 0, "nor before all that the names can reach");
    CHECK(start_wrong == 0, "nor does it start too early");
    CHECK(ERR_peek_error() == 0, "the random walks leave no error");

    for (i = 0; i < MODEL_KEYS; i++) {
        EVP_PKEY_free(keys[i]);
    }
}


/* The checks run out before the issuer of a new leaf: a proven root, or one of
 * two others with that name and other keys. The end that the walk returns is
 * never later than the one of a walk that can check, and the renewal date is
 * neither after the leaf's own nor at once, which would order in a loop. */
static void
check_unknown_chain_end(const char *cert_path, time_t now, EVP_PKEY *key)
{
    FILE                          *f;
    char                           msg[200];
    long                           serial;
    time_t                         out, at, leaf_at;
    size_t                         i, j, k;
    ngx_int_t                      rc;
    chain_cert_t                   c;
    ngx_http_autocert_leaf_info_t  info;

    static const chain_cert_t  leaf = { "leaf", "I", -3600, 90 * DAYS };
    static const chain_cert_t  child = { "K", "I", -99 * DAYS, 60 * DAYS };
    static const chain_cert_t  stranger = { "J", NULL, -99 * DAYS, 60 * DAYS };
    static const char  orders[][4] = { "ELR", "LER", "REL", "RLE", "ERL",
                                       "LRE" };
    static const long  ends[] = { 5 * DAYS, -DAYS };

    for (i = 0; i < sizeof(orders) / sizeof(orders[0]); i++) {
        for (k = 0; k < sizeof(ends) / sizeof(ends[0]); k++) {
            f = fopen(cert_path, "wb");
            CHECK(f != NULL, "opened the unknown issuer fixture");
            if (f == NULL) {
                return;
            }
            serial = 1;
            put_chain_cert(f, &leaf, now, key, serial++);
            for (j = 0; j < 3; j++) {
                c.subject = orders[i][j] == 'R' ? "I" : "*I";
                c.issuer = orders[i][j] == 'R' ? "I" : "R";
                c.start = -99 * DAYS;
                c.end = orders[i][j] == 'E' ? ends[k] : 80 * DAYS;
                put_chain_cert(f, &c, now, key, serial++);
            }
            put_chain_cert(f, &child, now, key, serial++);
            for (j = 0; j < 40; j++) {
                put_chain_cert(f, &stranger, now, key, serial++);
            }
            CHECK(fclose(f) == 0, "closed the chain fixture");

            test_verify_calls = 0;
            out = 0;
            rc = ngx_http_autocert_cert_not_after(cert_path, &out, &info, NULL,
                                                  NULL, &test_log);
            snprintf(msg, sizeof(msg), "order %s: an unknown issuer gives the "
                     "first end: %ld, want %ld", orders[i], (long) (out - now),
                     ends[k]);
            CHECK(rc == NGX_OK && out == now + ends[k], msg);
            CHECK(test_verify_calls == NGX_AUTOCERT_PATH_CHECKS,
                  "the unknown issuer comes after the limit of checks");
            if (rc != NGX_OK) {
                continue;
            }

            at = ngx_autocert_renew_at(30 * DAYS, info.not_before,
                                       info.not_after, out, 1);
            leaf_at = ngx_autocert_renew_at(30 * DAYS, info.not_before,
                                            info.not_after, info.not_after, 1);
            snprintf(msg, sizeof(msg), "order %s: a chain with an unknown end "
                     "is renewed before the leaf's date: %ld, leaf %ld",
                     orders[i], (long) (at - now), (long) (leaf_at - now));
            CHECK(at < leaf_at, msg);
            CHECK(at >= info.not_before + NGX_AUTOCERT_CHAIN_HOLD && at > now,
                  "a new certificate with an unknown chain end is not due");
        }
    }
}


/* The stored chain ends with the first certificate that clients need. */
static void
test_cert_chain_end(void)
{
    char                           dir[] = "/tmp/autocert-chain.XXXXXX";
    char                           cert[64], key_path[64], msg[160];
    FILE                          *f;
    X509                          *x;
    time_t                         now, out;
    size_t                         i, j;
    ngx_int_t                      rc;
    ngx_uint_t                     with_key, proven, first;
    EVP_PKEY                      *key;
    ngx_http_autocert_leaf_info_t  info;

    static const struct {
        const char    *name;
        chain_cert_t   chain[CHAIN_MAX];  /* above the leaf */
        long           end;
    } cases[] = {
        { "no intermediate", { { NULL, NULL, 0, 0 } }, 80 * DAYS },
        { "longer intermediate",
          { { "I", "R", -99 * DAYS, 200 * DAYS } }, 80 * DAYS },
        { "intermediate that ends with the leaf",
          { { "I", "R", -99 * DAYS, 80 * DAYS } }, 80 * DAYS },
        { "intermediate one second shorter",
          { { "I", "R", -99 * DAYS, 80 * DAYS - 1 } }, 80 * DAYS - 1 },
        { "shorter intermediate",
          { { "I", "R", -99 * DAYS, 20 * DAYS } }, 20 * DAYS },
        { "expired intermediate",
          { { "I", "R", -99 * DAYS, -1 * DAYS } }, -1 * DAYS },
        { "shorter certificate above the intermediate",
          { { "I", "R", -99 * DAYS, 200 * DAYS },
            { "R", "S", -99 * DAYS, 30 * DAYS } }, 30 * DAYS },
        { "certificates in another order",
          { { "R", "S", -99 * DAYS, 30 * DAYS },
            { "I", "R", -99 * DAYS, 200 * DAYS } }, 30 * DAYS },
        { "certificate outside the chain",
          { { "I", "R", -99 * DAYS, 200 * DAYS },
            { "X", "Y", -99 * DAYS, 5 * DAYS } }, 80 * DAYS },
        { "self-signed root",
          { { "I", "R", -99 * DAYS, 200 * DAYS },
            { "R", "R", -99 * DAYS, 5 * DAYS } }, 80 * DAYS },
        { "self-signed root beside a cross-signed one",
          { { "I", "R", -99 * DAYS, 200 * DAYS },
            { "R", "S", -99 * DAYS, 4 * DAYS },
            { "R", "R", -99 * DAYS, 5 * DAYS } }, 80 * DAYS },
        { "self-signed names, signed by the previous key",
          { { "I", "R", -99 * DAYS, 200 * DAYS },
            { "+R", "R", -99 * DAYS, 20 * DAYS } }, 20 * DAYS },
        { "two issuers, the longer one last",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "I", "S", -99 * DAYS, 60 * DAYS } }, 60 * DAYS },
        { "two issuers, the longer one first",
          { { "I", "S", -99 * DAYS, 60 * DAYS },
            { "I", "R", -99 * DAYS, 20 * DAYS } }, 60 * DAYS },
        { "issuers of each other",
          { { "I", "J", -99 * DAYS, 50 * DAYS },
            { "J", "I", -99 * DAYS, 40 * DAYS } }, 40 * DAYS },
        { "issuers of each other beside another issuer",
          { { "I", "J", -99 * DAYS, 70 * DAYS },
            { "J", "I", -99 * DAYS, -1 * DAYS },
            { "I", "R", -99 * DAYS, 60 * DAYS } }, 60 * DAYS },
        { "ended certificate above the longer issuer",
          { { "I", "S", -99 * DAYS, 60 * DAYS },
            { "I", "U", -99 * DAYS, 200 * DAYS },
            { "U", "R", -99 * DAYS, -1 * DAYS } }, 60 * DAYS },
        { "both branches valid, the longer issuer ends first",
          { { "I", "U", -99 * DAYS, 200 * DAYS },
            { "U", "R", -99 * DAYS, 30 * DAYS },
            { "I", "S", -99 * DAYS, 60 * DAYS } }, 60 * DAYS },
        { "both branches valid, the longer path above",
          { { "I", "S", -99 * DAYS, 60 * DAYS },
            { "I", "U", -99 * DAYS, 200 * DAYS },
            { "U", "R", -99 * DAYS, 70 * DAYS } }, 70 * DAYS },
        { "both branches ended",
          { { "I", "S", -99 * DAYS, -2 * DAYS },
            { "I", "U", -99 * DAYS, 200 * DAYS },
            { "U", "R", -99 * DAYS, -1 * DAYS } }, -1 * DAYS },
        { "issuer not valid yet first",
          { { "I", "S", 5 * DAYS, 200 * DAYS },
            { "I", "R", -99 * DAYS, 60 * DAYS } }, 60 * DAYS },
        { "issuer not valid yet last",
          { { "I", "R", -99 * DAYS, 60 * DAYS },
            { "I", "S", 5 * DAYS, 200 * DAYS } }, 60 * DAYS },
        { "certificate above not valid yet",
          { { "I", "U", -99 * DAYS, 200 * DAYS },
            { "U", "R", 5 * DAYS, 200 * DAYS },
            { "I", "S", -99 * DAYS, 60 * DAYS } }, 60 * DAYS },
        { "only an issuer not valid yet",
          { { "I", "R", 5 * DAYS, 60 * DAYS } }, 60 * DAYS },
        { "no issuer valid now, one ended and one not valid yet",
          { { "I", "R", -99 * DAYS, -1 * DAYS },
            { "I", "S", 5 * DAYS, 60 * DAYS } }, 60 * DAYS },
        { "leaf not valid yet, the longer issuer neither",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "I", "S", 5 * DAYS, 60 * DAYS } }, 60 * DAYS },
        { "leaf not valid yet, the longest path not valid yet above",
          { { "I", "U", -99 * DAYS, 200 * DAYS },
            { "U", "R", -99 * DAYS, 10 * DAYS },
            { "U", "S", 5 * DAYS, 70 * DAYS },
            { "I", "S", -99 * DAYS, 30 * DAYS } }, 70 * DAYS },
        { "issuer not valid yet below a valid and a longer one",
          { { "I", "U", 5 * DAYS, 200 * DAYS },
            { "U", "S", -99 * DAYS, 30 * DAYS },
            { "U", "R", 5 * DAYS, 70 * DAYS } }, 70 * DAYS },
        { "path not valid now that gets longer in a later pass",
          { { "I", "U", 5 * DAYS, 200 * DAYS },
            { "U", "V", -99 * DAYS, 30 * DAYS },
            { "U", "S", 5 * DAYS, 60 * DAYS },
            { "V", "R", -99 * DAYS, -1 * DAYS },
            { "I", "S", 5 * DAYS, 40 * DAYS } }, 60 * DAYS },
        { "issuers of each other, not valid yet",
          { { "I", "J", 5 * DAYS, 50 * DAYS },
            { "J", "I", 5 * DAYS, 40 * DAYS } }, 40 * DAYS },
        { "unrelated self-signed certificate with the issuer name",
          { { "I", "R", -99 * DAYS, -1 * DAYS },
            { "I", NULL, -99 * DAYS, 200 * DAYS } }, -1 * DAYS },
        { "issuer of another key ends later, first",
          { { "*I", "R", -99 * DAYS, 200 * DAYS },
            { "I", "R", -99 * DAYS, 20 * DAYS } }, 20 * DAYS },
        { "issuer of another key ends later, last",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 200 * DAYS } }, 20 * DAYS },
        { "issuer of another key between two that signed",
          { { "I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 200 * DAYS },
            { "I", "S", -99 * DAYS, 30 * DAYS } }, 30 * DAYS },
        { "two issuers of other keys, none signed",
          { { "*I", "R", -99 * DAYS, 20 * DAYS },
            { "*I", "R", -99 * DAYS, 60 * DAYS } }, 20 * DAYS },
        { "two refuted issuers with the earlier one last",
          { { "*I", "R", -99 * DAYS, 60 * DAYS },
            { "*I", "R", -99 * DAYS, 20 * DAYS } }, 20 * DAYS },
        { "the leaf ends before both refuted issuers",
          { { "*I", "R", -99 * DAYS, 90 * DAYS },
            { "*I", "R", -99 * DAYS, 100 * DAYS } }, 80 * DAYS },
        { "the only issuer is a root that did not sign",
          { { "I", NULL, -99 * DAYS, 5 * DAYS } }, 5 * DAYS },
        { "a refuted root is ignored when the intermediate signed",
          { { "I", NULL, -99 * DAYS, 5 * DAYS },
            { "I", "R", -99 * DAYS, 20 * DAYS } }, 20 * DAYS },
        { "lone issuer of another key is taken on its name",
          { { "*I", "R", -99 * DAYS, 20 * DAYS } }, 20 * DAYS }
    };
    chain_cert_t               leaf = { "leaf", "I", -10 * DAYS, 80 * DAYS };
    static const chain_cert_t  root = { "S", "S", -99 * DAYS, 300 * DAYS };
    static const chain_cert_t  below = { "I", "S", -99 * DAYS, 60 * DAYS };
    static const chain_cert_t  top = { "S", "S", -99 * DAYS, 20 * DAYS };
    static const chain_cert_t  rollover = { "+S", "S", -99 * DAYS, 20 * DAYS };
    static const chain_cert_t  stranger = { "J", NULL, -99 * DAYS, 60 * DAYS };
    static const chain_cert_t  unchecked = { "I", NULL, -99 * DAYS, 60 * DAYS };
    static const chain_cert_t  own = { "I", "I", -99 * DAYS, 5 * DAYS };
    static const chain_cert_t  cross = { "I", "R", -99 * DAYS, 20 * DAYS };
    static const chain_cert_t  child = { "K", "I", -99 * DAYS, 60 * DAYS };

    key = gen_ec_key();
    if (key == NULL || mkdtemp(dir) == NULL) {
        CHECK(0, "chain fixture setup");
        EVP_PKEY_free(key);
        return;
    }
    snprintf(cert, sizeof(cert), "%s/fullchain.pem", dir);
    snprintf(key_path, sizeof(key_path), "%s/privkey.pem", dir);
    CHECK(write_pem_key(key_path, key) && chmod(key_path, 0600) == 0,
          "wrote the key of the chain");
    now = time(NULL);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        f = fopen(cert, "wb");
        if (f == NULL) {
            CHECK(0, "opened the chain fixture");
            break;
        }
        leaf.start = strstr(cases[i].name, "leaf not valid yet") != NULL
                     ? 1 * DAYS : -10 * DAYS;
        x = make_chain_cert(&leaf, now, key, 1);
        CHECK(PEM_write_X509(f, x) == 1, "wrote the leaf");
        X509_free(x);
        for (j = 0; j < CHAIN_MAX && cases[i].chain[j].subject != NULL; j++) {
            x = make_chain_cert(&cases[i].chain[j], now, key, 2 + (long) j);
            CHECK(PEM_write_X509(f, x) == 1, "wrote an intermediate");
            X509_free(x);
        }
        CHECK(fclose(f) == 0, "closed the chain fixture");

        /* A failed allocation in the walk is retried, never an answer. */
        if (strstr(cases[i].name, "self-signed") != NULL
            || strstr(cases[i].name, "another key") != NULL)
        {
            check_walk_alloc_failure(cert);
        }

        check_read_alloc_failure(cases[i].name, cert, NULL,
                                 now + cases[i].end);
        check_read_alloc_failure(cases[i].name, cert, key_path,
                                 now + cases[i].end);

        check_chain_in_memory(cases[i].name, cert);

        if (strcmp(cases[i].name,
                   "ended certificate above the longer issuer") == 0)
        {
            check_chain_verifies(cert, &root, now, key);
        }

        for (with_key = 0; with_key < 2; with_key++) {
            out = 0;
            ngx_memzero(&info, sizeof(info));
            rc = ngx_http_autocert_cert_not_after(cert, &out, &info, NULL,
                                                  with_key ? key_path : NULL,
                                                  &test_log);
            snprintf(msg, sizeof(msg), "%s%s: ends at %ld, want %ld",
                     cases[i].name, with_key ? ", with key" : "",
                     (long) (out - now), cases[i].end);
            CHECK(rc == NGX_OK && out == now + cases[i].end, msg);
            CHECK(ERR_peek_error() == 0, "the chain walk leaves no error");
            CHECK(info.not_after == now + leaf.end
                  && info.not_before == now + leaf.start
                  && info.started == (leaf.start < 0),
                  "the validity of the leaf stays its own");
        }
    }

    leaf.start = -10 * DAYS;

    /* Many issuers of one name, every other one not valid yet. */
    f = fopen(cert, "wb");
    CHECK(f != NULL, "opened the fixture with many issuers");
    if (f != NULL) {
        x = make_chain_cert(&leaf, now, key, 1);
        CHECK(PEM_write_X509(f, x) == 1, "wrote the leaf");
        X509_free(x);
        for (j = 0; j < 64; j++) {
            chain_cert_t  c = { "I", "R", -99 * DAYS,
                                (long) (j + 1) * DAYS };

            if (j % 2 == 0) {
                c.start = 5 * DAYS;
                c.end = 200 * DAYS;
            }
            x = make_chain_cert(&c, now, key, 2 + (long) j);
            CHECK(PEM_write_X509(f, x) == 1, "wrote an intermediate");
            X509_free(x);
        }
        CHECK(fclose(f) == 0, "closed the chain fixture");
        out = 0;
        rc = ngx_http_autocert_cert_not_after(cert, &out, NULL, NULL, NULL,
                                              &test_log);
        CHECK(rc == NGX_OK && out == now + 64 * DAYS,
              "of many issuers the longest one valid now is used");
    }

    /* The signature checks of one walk are bounded: a signer behind more
     * issuers of its name than that is not found, and the path that ends first
     * counts. */
    f = fopen(cert, "wb");
    CHECK(f != NULL, "opened the signature limit fixture");
    if (f != NULL) {
        x = make_chain_cert(&leaf, now, key, 1);
        CHECK(PEM_write_X509(f, x) == 1, "wrote the leaf");
        X509_free(x);
        for (j = 0; j <= NGX_AUTOCERT_PATH_CHECKS; j++) {
            chain_cert_t  c = { "*I", "R", -99 * DAYS, 60 * DAYS };

            if (j == NGX_AUTOCERT_PATH_CHECKS) {
                c.subject = "I";
                c.end = 20 * DAYS;
            }
            x = make_chain_cert(&c, now, key, 2 + (long) j);
            CHECK(PEM_write_X509(f, x) == 1, "wrote an intermediate");
            X509_free(x);
        }
        CHECK(fclose(f) == 0, "closed the chain fixture");
        out = 0;
        rc = ngx_http_autocert_cert_not_after(cert, &out, NULL, NULL, NULL,
                                              &test_log);
        CHECK(rc == NGX_OK && out == now + 20 * DAYS,
              "past the limit of checks the first end counts");
    }

    /* The same for self-signed certificates. Strangers use up the checks. The
     * issuer of the leaf is then a root signed by itself that was not checked,
     * or an intermediate below one that was proven before. */
    for (proven = 0; proven < 2; proven++) {
        f = fopen(cert, "wb");
        CHECK(f != NULL, "opened the self-signed limit fixture");
        if (f == NULL) {
            break;
        }
        put_chain_cert(f, &leaf, now, key, 1);
        if (proven) {
            put_chain_cert(f, &below, now, key, 2);
            put_chain_cert(f, &top, now, key, 3);
        }
        for (j = 0; j < 40; j++) {
            put_chain_cert(f, &stranger, now, key, 4 + (long) j);
        }
        if (!proven) {
            put_chain_cert(f, &unchecked, now, key, 44);
        }
        CHECK(fclose(f) == 0, "closed the chain fixture");
        test_verify_calls = 0;
        out = 0;
        rc = ngx_http_autocert_cert_not_after(cert, &out, NULL, NULL, NULL,
                                              &test_log);
        snprintf(msg, sizeof(msg), "checks of self-signed certificates count "
                 "against the limit (%lu)", (unsigned long) test_verify_calls);
        CHECK(rc == NGX_OK && test_verify_calls == NGX_AUTOCERT_PATH_CHECKS,
              msg);
        /* An unchecked one may be a rollover certificate or the root: the end
         * of the leaf alone could be too late. */
        CHECK(out == now + 60 * DAYS,
              proven ? "a root proven before the checks ran out ends the path"
                     : "an unchecked self-signed certificate stays an issuer");
    }

    /* The leaf is issued by a root proven for `child`, which stands beside a
     * cross-signed certificate of the same key that ends earlier. No check is
     * left to show that the path ends below the root. */
    for (first = 0; first < 2; first++) {
        f = fopen(cert, "wb");
        CHECK(f != NULL, "opened the cross-signed limit fixture");
        if (f == NULL) {
            break;
        }
        put_chain_cert(f, &leaf, now, key, 1);
        put_chain_cert(f, first ? &own : &cross, now, key, 2);
        put_chain_cert(f, first ? &cross : &own, now, key, 3);
        put_chain_cert(f, &child, now, key, 4);
        for (j = 0; j < 40; j++) {
            put_chain_cert(f, &stranger, now, key, 5 + (long) j);
        }
        CHECK(fclose(f) == 0, "closed the chain fixture");
        test_verify_calls = 0;
        out = 0;
        rc = ngx_http_autocert_cert_not_after(cert, &out, NULL, NULL, NULL,
                                              &test_log);
        snprintf(msg, sizeof(msg), "without a check left a proven root %s a "
                 "cross-signed one does not hide it: ends at %ld, want %ld",
                 first ? "before" : "after", (long) (out - now), 20 * DAYS);
        CHECK(rc == NGX_OK && out == now + 20 * DAYS, msg);
        CHECK(test_verify_calls == NGX_AUTOCERT_PATH_CHECKS,
              "a proven root buys no check above the limit");
    }

    check_root_without_checks(now, key);
    check_undecided_paths(now, key);
    check_random_chains(now);
    check_unknown_chain_end(cert, now, key);

    /* The other answer is kept too. */
    f = fopen(cert, "wb");
    CHECK(f != NULL, "opened the rollover fixture");
    if (f != NULL) {
        put_chain_cert(f, &leaf, now, key, 1);
        put_chain_cert(f, &below, now, key, 2);
        put_chain_cert(f, &rollover, now, key, 3);
        CHECK(fclose(f) == 0, "closed the chain fixture");
        test_verify_calls = 0;
        out = 0;
        rc = ngx_http_autocert_cert_not_after(cert, &out, NULL, NULL, NULL,
                                              &test_log);
        CHECK(rc == NGX_OK && out == now + 20 * DAYS && test_verify_calls == 1,
              "the signature of a rollover certificate is checked once");
    }

    /* Serving refuses such a file, also when no key is asked for. */
    f = fopen(cert, "ab");
    CHECK(f != NULL, "opened the chain for a malformed tail");
    if (f != NULL) {
        CHECK(fputs("-----BEGIN CERTIFICATE-----\nAAAA\n"
                    "-----END CERTIFICATE-----\n", f) >= 0,
              "wrote a malformed tail");
        CHECK(fclose(f) == 0, "closed the malformed chain");
    }
    CHECK(ngx_http_autocert_cert_not_after(cert, &out, NULL, NULL, NULL,
                                           &test_log) == NGX_ABORT,
          "a malformed intermediate makes the chain invalid");

    unlink(cert);
    unlink(key_path);
    rmdir(dir);
    EVP_PKEY_free(key);
}


int
main(void)
{
    if (CRYPTO_set_mem_functions(test_crypto_malloc, test_crypto_realloc,
                                 test_crypto_free) != 1)
    {
        fprintf(stderr, "FAIL: could not install OpenSSL allocator hooks\n");
        return 1;
    }

    /* timegm path needs ngx_time initialised? It does not, but harmless. */
    ngx_time_init();

    test_timegm_vectors();
    test_cert_not_after();
    test_cmp_current_time_zero_is_rejected();
    test_cert_pair_check();
    test_cert_chain_end();
    test_chain_in_memory_malformed();
    check_certid_alloc_failure();

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
    return 0;
}
