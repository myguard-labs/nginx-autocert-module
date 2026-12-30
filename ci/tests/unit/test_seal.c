/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The sealed records of a shared certificate store (ngx_autocert_seal.c), as
 * an untrusted store could hand them back: altered, cut short, moved to
 * another name, sealed with another key. And the operator key file and the
 * making of the default one, on a real directory.
 *
 * Every pool allocation is a malloc() of its exact size, so AddressSanitizer
 * sees each read or write past an end. The blocks stay until the end of a
 * case, so a case can also look for text that was not wiped.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_autocert_seal.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define PREFIX  "autocert"
#define CA      "https://ca.test/dir"
#define NAME    "example.com"
#define SECRET  "-----PRIVATE KEY MARKER-----"
#define CHAIN   "-----CHAIN-----"

/* `openssl rand -base64 32` twice; key A is the bytes 0 to 31 */
#define KEY_A   "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
#define KEY_B   "q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k="
#define KEY_C   "3q2+797erb7v3q2+797erb7v3q2+797erb7v3q2+794="

#define OK       NGX_AUTOCERT_SEAL_OK
#define FAILED   NGX_AUTOCERT_SEAL_ERROR
#define VERSION  NGX_AUTOCERT_SEAL_VERSION
#define NOKEY    NGX_AUTOCERT_SEAL_KEY
#define SIZE     NGX_AUTOCERT_SEAL_SIZE
#define BAD      NGX_AUTOCERT_SEAL_BAD
#define CERT     NGX_AUTOCERT_SEAL_CERT
#define ANSWER   NGX_AUTOCERT_SEAL_ANSWER

#define ID_LEN   (2 * SHA256_DIGEST_LENGTH)
#define HEADER   NGX_AUTOCERT_SEAL_HEADER_LEN
#define EXTRA    (HEADER + NGX_AUTOCERT_SEAL_NONCE_LEN + 12                   \
                  + NGX_AUTOCERT_SEAL_TAG_LEN)

volatile ngx_cycle_t *ngx_cycle;

static unsigned     failures, checks;
static ngx_log_t    test_log;
static char         logged[2048];
static const char  *dir;

static struct {
    u_char  *data;
    size_t   size;
} blocks[256];
static size_t       nblocks;

/* The call of each that fails, counted down from here; 0 is none. */
static unsigned     fail_pnalloc, fail_rand, fail_hmac, fail_sha, fail_ctx;
static unsigned     fail_final;

/* What takes the name of a new key file just before the link. */
enum { NOBODY, A_FILE, A_SYMLINK, ANOTHER_START };

/* What the shims of the key file calls do and see; all 0 is a plain call. */
static struct {
    int           err_fchmod, err_write, err_fsync, err_close, err_linkat;
    int           err_dirsync;
    unsigned      intr_write, intr_fsync, intr_dirsync;
    int           short_write, zero_write, fixed_id;
    int           err_read, flood_read;
    unsigned      intr_read;
    size_t        short_read;       /* cap of the next read only */
    int           crash;            /* 1: before the link, 2: after it */
    int           race;
    const char   *path;             /* of the other start */
    ngx_int_t     other;            /* and what it returned */
    int           at_sync[2];       /* meet the other process: write, read */
    int           at_unlink[2];
    char          seen[16];         /* F file flush, L link, D directory */
    u_char        drawn[NGX_AUTOCERT_SEAL_KEY_LEN];
    const void   *drawn_at;
    unsigned      wiped_secret, wiped_text;
} io;

#define CHECK(cond, ...)                                                      \
    do {                                                                      \
        checks++;                                                             \
        if (!(cond)) {                                                        \
            printf("FAIL: line %d: ", __LINE__);                              \
            printf(__VA_ARGS__);                                              \
            printf("\n");                                                     \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* For what the next lines use: a CHECK that fails does not stop. */
#define REQUIRE(cond, ...)                                                    \
    do {                                                                      \
        unsigned  before = failures;                                          \
        CHECK(cond, __VA_ARGS__);                                             \
        if (failures != before) {                                             \
            exit(1);                                                          \
        }                                                                     \
    } while (0)


void *__wrap_ngx_pnalloc(ngx_pool_t *pool, size_t size);
int __wrap_RAND_bytes(unsigned char *buf, int num);
int __real_RAND_bytes(unsigned char *buf, int num);
unsigned char *__wrap_HMAC(const EVP_MD *md, const void *key, int key_len,
    const unsigned char *data, size_t n, unsigned char *out,
    unsigned int *len);
unsigned char *__real_HMAC(const EVP_MD *md, const void *key, int key_len,
    const unsigned char *data, size_t n, unsigned char *out,
    unsigned int *len);
ssize_t __wrap_read(int fd, void *buf, size_t n);
ssize_t __real_read(int fd, void *buf, size_t n);
ssize_t __wrap_write(int fd, const void *buf, size_t n);
ssize_t __real_write(int fd, const void *buf, size_t n);
int __wrap_fsync(int fd);
int __real_fsync(int fd);
int __wrap_fchmod(int fd, mode_t mode);
int __real_fchmod(int fd, mode_t mode);
int __wrap_close(int fd);
int __real_close(int fd);
int __wrap_linkat(int ofd, const char *old, int nfd, const char *new,
    int flags);
int __real_linkat(int ofd, const char *old, int nfd, const char *new,
    int flags);
int __wrap_unlinkat(int fd, const char *name, int flags);
int __real_unlinkat(int fd, const char *name, int flags);
void __wrap_OPENSSL_cleanse(void *p, size_t len);
void __real_OPENSSL_cleanse(void *p, size_t len);
unsigned char *__wrap_SHA256(const unsigned char *data, size_t n,
    unsigned char *out);
unsigned char *__real_SHA256(const unsigned char *data, size_t n,
    unsigned char *out);
EVP_CIPHER_CTX *__wrap_EVP_CIPHER_CTX_new(void);
EVP_CIPHER_CTX *__real_EVP_CIPHER_CTX_new(void);
int __wrap_EVP_CipherFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out,
    int *len);
int __real_EVP_CipherFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out,
    int *len);


/* Whether this call is the one that must fail; leaves an error as OpenSSL
 * does. */
static int
fails(unsigned *left)
{
    if (*left == 0 || --*left != 0) {
        return 0;
    }
    ERR_raise(ERR_LIB_USER, 1);
    return 1;
}


void *
__wrap_ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    void  *p;

    (void) pool;

    if (fail_pnalloc != 0 && --fail_pnalloc == 0) {
        return NULL;
    }

    p = malloc(size);
    if (p == NULL || nblocks == sizeof(blocks) / sizeof(blocks[0])) {
        abort();
    }
    memset(p, 0xa5, size);
    blocks[nblocks].data = p;
    blocks[nblocks++].size = size;

    return p;
}


int
__wrap_RAND_bytes(unsigned char *buf, int num)
{
    int  rc;

    if (fails(&fail_rand)) {
        return 0;
    }

    /* the random part of the name of a new key file */
    if (io.fixed_id && num == 8) {
        memset(buf, 0x5a, 8);
        return 1;
    }

    rc = __real_RAND_bytes(buf, num);

    if (num == sizeof(io.drawn)) {
        memcpy(io.drawn, buf, sizeof(io.drawn));
        io.drawn_at = buf;
    }

    return rc;
}


static void
note(char c)
{
    size_t  n;

    n = strlen(io.seen);
    if (n + 1 < sizeof(io.seen)) {
        io.seen[n] = c;
    }
}


/* Say that we are here and wait to be sent on. Once. */
static void
meet(int *fd)
{
    char  c;

    if (fd[0] == 0) {
        return;
    }

    if (__real_write(fd[0], "x", 1) != 1 || read(fd[1], &c, 1) != 1) {
        _exit(9);
    }

    fd[0] = 0;
}


static int
fail_with(int err)
{
    errno = err;
    return -1;
}


ssize_t
__wrap_read(int fd, void *buf, size_t n)
{
    size_t  cap;

    if (io.intr_read != 0) {
        io.intr_read--;
        return fail_with(EINTR);
    }

    if (io.err_read != 0) {
        return fail_with(io.err_read);
    }

    /* A file that grew after the stat: more than was asked for is there. */
    if (io.flood_read) {
        memset(buf, 'A', n);
        return (ssize_t) n;
    }

    cap = io.short_read;
    io.short_read = 0;

    return __real_read(fd, buf, cap != 0 && n > cap ? cap : n);
}


ssize_t
__wrap_write(int fd, const void *buf, size_t n)
{
    if (io.intr_write != 0) {
        io.intr_write--;
        return fail_with(EINTR);
    }

    if (io.err_write != 0) {
        return fail_with(io.err_write);
    }

    if (io.zero_write) {
        return 0;
    }

    return __real_write(fd, buf, io.short_write && n > 7 ? 7 : n);
}


int
__wrap_fsync(int fd)
{
    struct stat  st;

    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        if (io.intr_dirsync != 0) {
            io.intr_dirsync--;
            return fail_with(EINTR);
        }
        if (io.err_dirsync != 0) {
            return fail_with(io.err_dirsync);
        }
        note('D');

    } else {
        if (io.intr_fsync != 0) {
            io.intr_fsync--;
            return fail_with(EINTR);
        }
        if (io.err_fsync != 0) {
            return fail_with(io.err_fsync);
        }
        note('F');
        meet(io.at_sync);
    }

    return __real_fsync(fd);
}


int
__wrap_fchmod(int fd, mode_t mode)
{
    return io.err_fchmod ? fail_with(io.err_fchmod) : __real_fchmod(fd, mode);
}


/* Fails only for a file; the directory walk closes descriptors too. */
int
__wrap_close(int fd)
{
    int          file;
    struct stat  st;

    file = io.err_close != 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode);

    if (__real_close(fd) != 0) {
        return -1;
    }

    return file ? fail_with(io.err_close) : 0;
}


int
__wrap_linkat(int ofd, const char *old, int nfd, const char *new, int flags)
{
    int  fd, rc, race;

    if (io.crash == 1) {
        _exit(7);
    }

    if (io.err_linkat != 0) {
        return fail_with(io.err_linkat);
    }

    race = io.race;
    io.race = NOBODY;

    if (race == A_FILE) {
        fd = openat(nfd, new, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd == -1 || __real_write(fd, "planted\n", 8) != 8
            || __real_close(fd) != 0)
        {
            _exit(9);
        }

    } else if (race == A_SYMLINK) {
        if (symlinkat("nowhere", nfd, new) != 0) {
            _exit(9);
        }

    } else if (race == ANOTHER_START) {
        io.other = ngx_autocert_seal_make_key_file(io.path, &test_log, 1);
    }

    rc = __real_linkat(ofd, old, nfd, new, flags);

    if (io.crash == 2) {
        _exit(7);
    }

    if (rc == 0) {
        note('L');
    }

    return rc;
}


int
__wrap_unlinkat(int fd, const char *name, int flags)
{
    meet(io.at_unlink);

    return __real_unlinkat(fd, name, flags);
}


void
__wrap_OPENSSL_cleanse(void *p, size_t len)
{
    if (len == NGX_AUTOCERT_SEAL_KEY_LEN
        && (io.drawn_at == NULL || p == io.drawn_at))
    {
        io.wiped_secret++;
    }

    /* a key in base64 and a line feed */
    if (len == 45) {
        io.wiped_text++;
    }

    __real_OPENSSL_cleanse(p, len);
}


unsigned char *
__wrap_HMAC(const EVP_MD *md, const void *key, int key_len,
    const unsigned char *data, size_t n, unsigned char *out, unsigned int *len)
{
    return fails(&fail_hmac) ? NULL
                             : __real_HMAC(md, key, key_len, data, n, out, len);
}


unsigned char *
__wrap_SHA256(const unsigned char *data, size_t n, unsigned char *out)
{
    return fails(&fail_sha) ? NULL : __real_SHA256(data, n, out);
}


EVP_CIPHER_CTX *
__wrap_EVP_CIPHER_CTX_new(void)
{
    return fails(&fail_ctx) ? NULL : __real_EVP_CIPHER_CTX_new();
}


int
__wrap_EVP_CipherFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *len)
{
    return fails(&fail_final) ? 0 : __real_EVP_CipherFinal_ex(ctx, out, len);
}


void
#if (NGX_HAVE_VARIADIC_MACROS)
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
    va_list   args;
    u_char   *p, *last;

#ifdef ngx_src_file
    (void) filename;
#endif
    (void) level; (void) log; (void) err;

    p = (u_char *) logged + strlen(logged);
    last = (u_char *) logged + sizeof(logged) - 2;
    if (p > last) {
        return;
    }

    va_start(args, fmt);
    p = ngx_vslprintf(p, last, fmt, args);
    va_end(args);

    *p++ = '\n';
    *p = '\0';
}
#endif


static void
test_stage_path(void)
{
    size_t      i;
    ngx_str_t   path;

    static const struct {
        const char  *path;
        ngx_uint_t   reserved;
    } cases[] = {
        { "/store/" NGX_AUTOCERT_SEAL_STAGE_DIR "/k", 1 },
        /* the file is opened with '\\' folded to '/' on every platform */
        { "/store/" NGX_AUTOCERT_SEAL_STAGE_DIR "\\k", 1 },
        { "/store\\" NGX_AUTOCERT_SEAL_STAGE_DIR "\\k", 1 },
        { "/store/" NGX_AUTOCERT_SEAL_STAGE_DIR, 0 },
        { "/store/" NGX_AUTOCERT_SEAL_STAGE_DIR "x\\k", 0 },
        { "/store/x" NGX_AUTOCERT_SEAL_STAGE_DIR "\\k", 0 },
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        path.data = (u_char *) cases[i].path;
        path.len = strlen(cases[i].path);
        CHECK(ngx_autocert_seal_stage_path(&path) == cases[i].reserved,
              "stage path %s", cases[i].path);
    }
}


static void
test_log_capacity(void)
{
    char  text[sizeof(logged) + 1];

    logged[0] = '\0';
    ngx_log_error(NGX_LOG_INFO, &test_log, 0, "first");
    CHECK(strcmp(logged, "first\n") == 0, "short log line was changed");

    memset(text, 'x', sizeof(text) - 1);
    text[sizeof(text) - 1] = '\0';
    ngx_log_error(NGX_LOG_INFO, &test_log, 0, "%s", text);
    REQUIRE(memchr(logged, '\0', sizeof(logged)) == logged + sizeof(logged) - 1,
            "full log is not terminated within the buffer");
    CHECK(logged[sizeof(logged) - 2] == '\n', "full log lacks its final newline");
    CHECK(memcmp(logged, "first\n", sizeof("first\n") - 1) == 0,
          "full log did not preserve the first line");

    memcpy(text, logged, sizeof(logged));
    ngx_log_error(NGX_LOG_INFO, &test_log, 0, "ignored");
    CHECK(memcmp(text, logged, sizeof(logged)) == 0, "full log changed");
}


/* ngx_string.o refers to these; nothing here gets that far. */
void *
ngx_alloc(size_t size, ngx_log_t *log)
{
    (void) log;
    return malloc(size);
}


void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    return __wrap_ngx_pnalloc(pool, size);
}


void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    return __wrap_ngx_pnalloc(pool, size);
}


static void
release(void)
{
    while (nblocks > 0) {
        free(blocks[--nblocks].data);
    }
}


/* Whether private text is left in anything allocated since `from`. */
static int
leaked(size_t from)
{
    size_t  i;

    for (i = from; i < nblocks; i++) {
        if (memmem(blocks[i].data, blocks[i].size, SECRET,
                   sizeof(SECRET) - 1)
            != NULL)
        {
            return 1;
        }
    }
    return 0;
}


static ngx_str_t
str(const char *s)
{
    ngx_str_t  v;

    v.data = (u_char *) (uintptr_t) s;
    v.len = strlen(s);
    return v;
}


static int
same(ngx_str_t *a, const char *b)
{
    return a->len == strlen(b) && memcmp(a->data, b, a->len) == 0;
}


/* A copy of exactly `len` bytes, so that a read past the end is caught. */
static ngx_str_t
cut(ngx_str_t *in, size_t len)
{
    ngx_str_t  v;

    v.data = malloc(len != 0 ? len : 1);
    if (v.data == NULL) {
        abort();
    }
    if (len != 0) {
        memcpy(v.data, in->data, len);
    }
    v.len = len;
    return v;
}


static ngx_int_t
parse(const char *text, ngx_autocert_seal_keys_t *keys, const char **err)
{
    ngx_int_t  rc;
    ngx_str_t  in, copy;

    in = str(text);
    copy = cut(&in, in.len);
    rc = ngx_autocert_seal_parse_keys(copy.data, copy.len, keys, err);
    free(copy.data);
    return rc;
}


static ngx_autocert_seal_keys_t
keys_of(const char *text)
{
    const char                *err;
    ngx_autocert_seal_keys_t   keys;

    if (parse(text, &keys, &err) != NGX_OK) {
        printf("FAIL: cannot parse a good key file: %s\n", err);
        exit(1);
    }
    return keys;
}


static ngx_str_t
store_key(ngx_autocert_seal_kind_e kind, const char *ca, ngx_uint_t rsa,
    const char *name)
{
    ngx_str_t  p, c, n, out;

    p = str(PREFIX);
    c = str(ca);
    n = str(name);

    if (ngx_autocert_seal_store_key(NULL, &p, kind, &c, rsa, &n, &out)
        != NGX_OK)
    {
        printf("FAIL: no store key for %s\n", name);
        exit(1);
    }
    return out;
}


static ngx_autocert_seal_record_t
record(const char *name)
{
    ngx_autocert_seal_record_t  rec;

    memset(&rec, 0, sizeof(rec));
    rec.name = str(name);
    rec.key = str(SECRET);
    rec.chain = str(CHAIN);
    rec.header.not_before = 1700000000;
    rec.header.not_after = 1707776000;
    return rec;
}


/* Open `in`, which must be refused with `want` and leave nothing behind. */
static void
refused(const char *what, size_t at, ngx_autocert_seal_keys_t *keys,
    ngx_autocert_seal_kind_e kind, ngx_str_t *key, const char *name,
    ngx_str_t *in, ngx_autocert_seal_rc_e want)
{
    size_t                       from;
    ngx_str_t                    n, copy;
    ngx_autocert_seal_rc_e       rc;
    ngx_autocert_seal_record_t   rec, zero;

    memset(&zero, 0, sizeof(zero));
    memset(&rec, 0xa5, sizeof(rec));
    n = str(name);
    from = nblocks;

    copy = cut(in, in->len);
    rc = ngx_autocert_seal_open(NULL, keys, kind, key, &n, &copy, &rec);
    free(copy.data);

    CHECK(rc == want, "%s (%zu): got %d, not %d", what, at, rc, want);
    CHECK(memcmp(&rec, &zero, sizeof(rec)) == 0, "%s (%zu): the record is not "
          "cleared", what, at);
    CHECK(!leaked(from), "%s (%zu): text is left in memory", what, at);
    CHECK(ERR_peek_error() == 0, "%s (%zu): an OpenSSL error is left", what,
          at);
    ERR_clear_error();

    while (nblocks > from) {
        free(blocks[--nblocks].data);
    }
}


static void
test_parse_keys(void)
{
    size_t                     i;
    const char                *err;
    ngx_autocert_seal_keys_t   a, b, two, zero;

    static const struct {
        const char  *text;
        const char  *err;
    } bad[] = {
        { "", "empty" },
        { "\n", "32 bytes" },
        { "\n" KEY_A "\n", "32 bytes" },
        { KEY_A "\n\n", "32 bytes" },
        { KEY_A "\n" KEY_B "\n\n", "two lines" },
        { KEY_A "\n" KEY_B "\n" KEY_C "\n", "two lines" },
        { KEY_A "\n" KEY_A "\n", "same key" },
        { " " KEY_A, "32 bytes" },
        { KEY_A " ", "32 bytes" },
        { KEY_A "\r\r\n", "32 bytes" },
        { KEY_A KEY_B, "32 bytes" },
        /* 31 and 33 bytes, no '=', a letter behind it, URL-safe letters */
        { "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==\n", "32 bytes" },
        { "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n", "32 bytes" },
        { "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n", "32 bytes" },
        { "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh=8\n", "32 bytes" },
        { "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdH-_=\n", "32 bytes" },
        { "0001020304050607080910111213141516171819202122\n", "32 bytes" },
        { KEY_A "\n# old key\n", "32 bytes" },
    };

    memset(&zero, 0, sizeof(zero));

    a = keys_of(KEY_A "\n");
    CHECK(a.n == 1, "one line gives %lu keys", (unsigned long) a.n);

    b = keys_of(KEY_A);
    CHECK(memcmp(&a, &b, sizeof(a)) == 0, "the line end matters");
    b = keys_of(KEY_A "\r\n");
    CHECK(memcmp(&a, &b, sizeof(a)) == 0, "CR LF matters");

    b = keys_of(KEY_B "\n");
    two = keys_of(KEY_A "\r\n" KEY_B);
    CHECK(two.n == 2
          && memcmp(&two.key[0], &a.key[0], sizeof(a.key[0])) == 0
          && memcmp(&two.key[1], &b.key[0], sizeof(b.key[0])) == 0,
          "two lines do not give both keys in order");
    CHECK(memcmp(a.key[0].id, b.key[0].id, sizeof(a.key[0].id)) != 0,
          "two keys share an ID");
    CHECK(memmem(a.key[0].secret, 32, a.key[0].id, sizeof(a.key[0].id))
          == NULL, "the public ID is a part of the secret key");

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        memset(&a, 0xa5, sizeof(a));
        err = NULL;
        CHECK(parse(bad[i].text, &a, &err) == NGX_ERROR,
              "bad key file %zu is accepted", i);
        CHECK(err != NULL && strstr(err, bad[i].err) != NULL,
              "bad key file %zu: reason \"%s\"", i, err ? err : "none");
        CHECK(memcmp(&a, &zero, sizeof(a)) == 0,
              "bad key file %zu: the keys are not wiped", i);
    }

    for (i = 1; i <= 4; i++) {
        fail_hmac = (unsigned) i;
        CHECK(parse(KEY_A "\n" KEY_B "\n", &a, &err) == NGX_ERROR
              && strstr(err, "OpenSSL") != NULL
              && memcmp(&a, &zero, sizeof(a)) == 0,
              "HMAC failure %zu is not reported", i);
        CHECK(fail_hmac == 0, "HMAC call %zu was not made", i);
        CHECK(ERR_peek_error() == 0, "an OpenSSL error is left");
    }

    two = keys_of(KEY_A "\n" KEY_B "\n");
    ngx_autocert_seal_wipe_keys(&two);
    CHECK(memcmp(&two, &zero, sizeof(two)) == 0, "the keys are not wiped");
}


/* Write a key file and read it back; `want` is the reason to refuse it. */
static void
key_file(const char *leaf, const char *text, mode_t mode, const char *want)
{
    FILE                      *f;
    char                       path[4096];
    ngx_int_t                  rc;
    ngx_autocert_seal_keys_t   keys, zero;

    memset(&zero, 0, sizeof(zero));
    memset(&keys, 0xa5, sizeof(keys));
    logged[0] = '\0';
    (void) snprintf(path, sizeof(path), "%s/%s", dir, leaf);

    if (text != NULL) {
        f = fopen(path, "w");
        if (f == NULL || fputs(text, f) == EOF || fclose(f) != 0
            || chmod(path, mode) != 0)
        {
            printf("FAIL: cannot write %s\n", path);
            exit(1);
        }
    }

    rc = ngx_autocert_seal_read_keys(path, &keys, &test_log);

    if (want == NULL) {
        CHECK(rc == NGX_OK && keys.n >= 1, "%s is refused: %s", leaf, logged);
        CHECK(logged[0] == '\0', "%s: logged %s", leaf, logged);
        return;
    }

    CHECK(rc == NGX_ERROR, "%s is accepted", leaf);
    CHECK(strstr(logged, want) != NULL, "%s: logged \"%s\"", leaf, logged);
    CHECK(strstr(logged, "AAEC") == NULL, "%s: the log has the key", leaf);
    CHECK(memcmp(&keys, &zero, sizeof(keys)) == 0, "%s: the keys are not "
          "wiped", leaf);
}


static void
test_read_keys(void)
{
    char  path[4096], target[4096];

    key_file("one", KEY_A "\n", 0600, NULL);
    key_file("two", KEY_A "\r\n" KEY_B "\r\n", 0400, NULL);

    key_file("group", KEY_A "\n", 0640, "accessible by group/other");
    key_file("other", KEY_A "\n", 0604, "accessible by group/other");
    key_file("empty", "", 0600, "empty");
    key_file("short", "AAEC\n", 0600, "32 bytes in base64");
    key_file("same", KEY_A "\n" KEY_A "\n", 0600, "same key");
    key_file("three", KEY_A "\n" KEY_B "\n" KEY_C "\n", 0600, "too long");
    /* two CR LF lines fill the buffer; one byte more is too long */
    key_file("long", KEY_A "\r\n" KEY_B "\r\n\n", 0600, "too long");
    key_file("absent", NULL, 0, "cannot open");

    (void) snprintf(target, sizeof(target), "%s/one", dir);
    (void) snprintf(path, sizeof(path), "%s/link", dir);
    CHECK(symlink(target, path) == 0, "symlink");
    key_file("link", NULL, 0, "cannot open");

    (void) snprintf(path, sizeof(path), "%s/dirlink", dir);
    CHECK(symlink(dir, path) == 0, "symlink");
    key_file("dirlink/one", NULL, 0, "cannot open");

    (void) snprintf(path, sizeof(path), "%s/fifo", dir);
    CHECK(mkfifo(path, 0600) == 0, "mkfifo");
    key_file("fifo", NULL, 0, "not a regular file");

    (void) snprintf(path, sizeof(path), "%s/dir", dir);
    CHECK(mkdir(path, 0700) == 0, "mkdir");
    key_file("dir", NULL, 0, "not a regular file");

    /* Only root can give a file away. */
    if (geteuid() == 0) {
        (void) snprintf(path, sizeof(path), "%s/one", dir);
        CHECK(chown(path, 1, 1) == 0, "chown");
        key_file("one", NULL, 0, "not owned by");
    }
}


/* The key file in several reads, interrupted, failing and growing. */
static void
test_read_keys_io(void)
{
    char                      path[4096];
    ngx_int_t                 rc;
    ngx_autocert_seal_keys_t  keys;

    (void) snprintf(path, sizeof(path), "%s/two", dir);

    /* the first read returns the first line only */
    logged[0] = '\0';
    io.short_read = sizeof(KEY_A "\r\n") - 1;
    rc = ngx_autocert_seal_read_keys(path, &keys, &test_log);
    CHECK(io.short_read == 0, "read is not wrapped");
    CHECK(rc == NGX_OK && keys.n == 2, "short read: %u keys: %s",
          (unsigned) keys.n, logged);
    ngx_autocert_seal_wipe_keys(&keys);

    io.intr_read = 1;
    key_file("two", NULL, 0, NULL);
    CHECK(io.intr_read == 0, "read is not wrapped");

    io.err_read = EIO;
    key_file("two", NULL, 0, "cannot read");
    io.err_read = 0;

    io.flood_read = 1;
    key_file("two", NULL, 0, "too long");
    io.flood_read = 0;
}


/* The number of names in a directory. */
static unsigned
entries(const char *path)
{
    DIR            *d;
    unsigned        n;
    struct dirent  *de;

    d = opendir(path);
    if (d == NULL) {
        printf("FAIL: cannot list %s\n", path);
        exit(1);
    }

    for (n = 0; (de = readdir(d)) != NULL; /* void */) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) {
            n++;
        }
    }

    (void) closedir(d);
    return n;
}


static unsigned
stage_files(const char *path)
{
    char         stage[4200];
    struct stat  st;
    unsigned     names;

    (void) snprintf(stage, sizeof(stage), "%s/%s", path,
                    NGX_AUTOCERT_SEAL_STAGE_DIR);
    if (lstat(stage, &st) == -1) {
        CHECK(errno == ENOENT, "cannot examine staging directory");
        return 0;
    }

    CHECK(S_ISDIR(st.st_mode) && (st.st_mode & 077) == 0
          && st.st_uid == geteuid(), "staging directory is not private");
    names = entries(stage);
    CHECK(names != 0, "missing staging label");
    return names > 0 ? names - 1 : 0;
}


/* A new empty directory, and the name of the key file in it. */
static void
key_dir(char *d, char *path, const char *leaf)
{
    (void) snprintf(d, 4096, "%s/make-%s", dir, leaf);
    (void) snprintf(path, 4200, "%s/key", d);

    if (mkdir(d, 0700) != 0 || chmod(d, 0700) != 0) {
        printf("FAIL: cannot make %s\n", d);
        exit(1);
    }

    memset(&io, 0, sizeof(io));
    logged[0] = '\0';
}


static void
put(const char *path, const char *text, mode_t mode)
{
    FILE  *f;

    f = fopen(path, "w");
    if (f == NULL || fputs(text, f) == EOF || fclose(f) != 0
        || chmod(path, mode) != 0)
    {
        printf("FAIL: cannot write %s\n", path);
        exit(1);
    }
}


/* The text of a file, "" if it cannot be read. */
static void
get(const char *path, char *buf, size_t cap)
{
    FILE    *f;
    size_t   n;

    n = 0;
    f = fopen(path, "r");
    if (f != NULL) {
        n = fread(buf, 1, cap - 1, f);
        (void) fclose(f);
    }
    buf[n] = '\0';
}


static int
reads(const char *path)
{
    ngx_int_t                 rc;
    ngx_autocert_seal_keys_t  keys;

    rc = ngx_autocert_seal_read_keys(path, &keys, &test_log);
    ngx_autocert_seal_wipe_keys(&keys);
    return rc == NGX_OK;
}


/* The exit status of a child, -1 if it did not exit. */
static int
reap(pid_t pid)
{
    int  status;

    if (pid == -1 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
        return -1;
    }
    return WEXITSTATUS(status);
}


static void
test_make_new(void)
{
    char          d[4096], path[4200], text[64];
    u_char        want[64];
    size_t        i;
    mode_t        old;
    unsigned      fds;
    ngx_int_t     rc;
    struct stat   st;

    static const mode_t  mask[] = { 0, 0777 };

    for (i = 0; i < 2; i++) {
        key_dir(d, path, i == 0 ? "new0" : "new777");
        fds = entries("/proc/self/fd");

        old = umask(mask[i]);
        rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
        (void) umask(old);

        CHECK(rc == NGX_OK, "umask %o: not made, errno %d", mask[i], errno);
        CHECK(lstat(path, &st) == 0 && S_ISREG(st.st_mode)
              && (st.st_mode & 07777) == 0600 && st.st_uid == geteuid()
              && st.st_nlink == 1 && st.st_size == 45,
              "umask %o: bad file", mask[i]);

        (void) EVP_EncodeBlock(want, io.drawn, sizeof(io.drawn));
        want[44] = '\n';
        want[45] = '\0';
        get(path, text, sizeof(text));
        CHECK(strcmp(text, (char *) want) == 0,
              "the file is not the random key in base64");
        CHECK(strcmp(io.seen, "FLD") == 0, "order \"%s\"", io.seen);
        CHECK(io.wiped_secret == 1 && io.wiped_text == 1, "not wiped");
        CHECK(entries(d) == (mask[i] && geteuid() != 0 ? 1u : 2u)
              && stage_files(d) == 0, "another file is left");
        CHECK(entries("/proc/self/fd") == fds, "a descriptor is left");
        CHECK(logged[0] == '\0', "logged %s", logged);
        CHECK(reads(path), "the new file is refused: %s", logged);
    }
}


static void
test_make_present(void)
{
    char          d[4096], path[4200], other[4200], was[128], is[128];
    size_t        i;
    ssize_t       n;
    unsigned      names;
    ngx_int_t     rc;
    struct stat   a, b;

    static const struct {
        const char  *leaf, *text;
        mode_t       mode;
        int          good;
    } present[] = {
        { "good",     KEY_A "\n",  0600, 1 },
        { "broken",   "junk\n",    0600, 0 },
        { "empty",    "",          0600, 0 },
        { "open",     KEY_A "\n",  0644, 0 },
        { "symlink",  NULL,        0,    0 },
        { "dangling", NULL,        0,    0 },
        { "dir",      NULL,        0,    0 },
    };

    for (i = 0; i < sizeof(present) / sizeof(present[0]); i++) {
        key_dir(d, path, present[i].leaf);
        (void) snprintf(other, sizeof(other), "%s/real", d);

        if (present[i].text != NULL) {
            put(path, present[i].text, present[i].mode);

        } else if (strcmp(present[i].leaf, "symlink") == 0) {
            put(other, KEY_A "\n", 0600);
            CHECK(symlink("real", path) == 0, "symlink");

        } else if (strcmp(present[i].leaf, "dangling") == 0) {
            CHECK(symlink("real", path) == 0, "symlink");

        } else {
            CHECK(mkdir(path, 0700) == 0, "mkdir");
        }

        names = entries(d);
        get(path, was, sizeof(was));
        REQUIRE(lstat(path, &a) == 0, "lstat");

        rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
        CHECK(rc == NGX_DECLINED, "%s: %d, errno %d", present[i].leaf,
              (int) rc, errno);
        CHECK(strcmp(io.seen, "D") == 0, "%s: order \"%s\"", present[i].leaf,
              io.seen);

        get(path, is, sizeof(is));
        CHECK(lstat(path, &b) == 0 && a.st_ino == b.st_ino
              && a.st_mode == b.st_mode && a.st_size == b.st_size
              && a.st_mtim.tv_sec == b.st_mtim.tv_sec
              && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec
              && strcmp(was, is) == 0 && entries(d) == names,
              "%s is changed", present[i].leaf);

        if (S_ISLNK(a.st_mode)) {
            n = readlink(path, is, sizeof(is));
            CHECK(n == 4 && memcmp(is, "real", 4) == 0, "the link changed");
        }

        CHECK(reads(path) == present[i].good, "%s: read_keys: %s",
              present[i].leaf, logged);
    }
}


static void
test_make_no_place(void)
{
    char       d[4096], path[4200], other[4200];
    pid_t      pid;
    ngx_int_t  rc;

    key_dir(d, path, "place");

    (void) snprintf(other, sizeof(other), "%s/no/key", d);
    rc = ngx_autocert_seal_make_key_file(other, &test_log, 1);
    CHECK(rc == NGX_ERROR && errno == ENOENT, "missing directory: %d, %d",
          (int) rc, errno);

    (void) snprintf(other, sizeof(other), "%s/", d);
    rc = ngx_autocert_seal_make_key_file(other, &test_log, 1);
    CHECK(rc == NGX_ERROR, "a path without a name: %d", (int) rc);
    CHECK(entries(d) == 0, "something is made");

    (void) snprintf(other, sizeof(other), "%s/link", d);
    CHECK(symlink(".", other) == 0, "symlink");
    (void) snprintf(other, sizeof(other), "%s/link/key", d);
    rc = ngx_autocert_seal_make_key_file(other, &test_log, 1);
    CHECK(rc == NGX_ERROR && (errno == ENOTDIR || errno == ELOOP),
          "symlink in the path: %d, %d", (int) rc, errno);
    CHECK(entries(d) == 1, "something is made behind the symlink");

    key_dir(d, path, "readonly");
    CHECK(chmod(d, 0555) == 0, "chmod");
    (void) fflush(stdout);
    pid = fork();

    if (pid == 0) {
        /* root may write anywhere, so drop to nobody once inside */
        if (chdir(d) != 0 || (geteuid() == 0 && seteuid(65534) != 0)) {
            _exit(2);
        }
        rc = ngx_autocert_seal_make_key_file("key", &test_log, 1);
        _exit(rc == NGX_ERROR && errno == EACCES ? 0 : 1);
    }

    CHECK(reap(pid) == 0, "read-only directory: no EACCES");
    CHECK(entries(d) == 0, "something is made");
    CHECK(chmod(d, 0700) == 0, "chmod");
}


static void
test_make_crash(void)
{
    int          when;
    char         d[4096], path[4200], other[4200], was[64], is[64];
    pid_t        pid;
    size_t       i;
    ngx_int_t    rc;
    struct stat  st;

    static const char  *near[] = {
        "key.0123456789abcde.new", "key.0123456789abcdef0.new",
        "key.0123456789ABCDEF.new", "key.0123456789abcdeg.new",
        "key.0123456789abcdef.newx", "key.0123456789abcdef",
        "key-0123456789abcdef.new", "kez.0123456789abcdef.new"
    };

    for (when = 1; when <= 2; when++) {
        key_dir(d, path, when == 1 ? "crash1" : "crash2");
        (void) fflush(stdout);
        pid = fork();

        if (pid == 0) {
            io.crash = when;
            (void) ngx_autocert_seal_make_key_file(path, &test_log, 1);
            _exit(1);
        }

        CHECK(reap(pid) == 7, "crash %d did not happen", when);
        CHECK(entries(d) == (unsigned) when && stage_files(d) == 1,
              "crash %d: no isolated stage file", when);
        get(path, was, sizeof(was));

        for (i = 0; i < sizeof(near) / sizeof(near[0]); i++) {
            (void) snprintf(other, sizeof(other), "%s/%s", d, near[i]);
            put(other, "x", 0600);
        }

        (void) snprintf(other, sizeof(other), "%s/key.0123456789abcdef.new", d);
        put(other, KEY_A "\n", 0600);
        rc = ngx_autocert_seal_make_key_file(path, &test_log, when == 1);
        CHECK(rc == (when == 1 ? NGX_OK : NGX_DECLINED),
              "after crash %d: %d, errno %d", when, (int) rc, errno);
        get(path, is, sizeof(is));
        CHECK(when == 1 || strcmp(was, is) == 0, "the key changed");
        CHECK(lstat(path, &st) == 0 && st.st_nlink == 1 && reads(path),
              "after crash %d: bad key file", when);
        CHECK(entries(d) == 3 + sizeof(near) / sizeof(near[0])
              && stage_files(d) == 0, "after crash %d: %u names", when,
              entries(d));
        get(other, is, sizeof(is));
        CHECK(strcmp(is, KEY_A "\n") == 0 && reads(other),
              "the independently named key changed");

        for (i = 0; i < sizeof(near) / sizeof(near[0]); i++) {
            (void) snprintf(other, sizeof(other), "%s/%s", d, near[i]);
            CHECK(access(other, F_OK) == 0, "%s is removed", near[i]);
        }
    }
}


/*
 * A name that leaves no room for the rest of a stage name. The stage files of
 * two such names, and of a short name that both start with, stay apart.
 */
static void
test_make_long(void)
{
    char       d[4096], path[4400], other[4400], text[64], leaf[256];
    pid_t      pid;
    size_t     i;
    ngx_int_t  rc;

    static const size_t  sizes[] = { 200, 201, 234, 235, 255 };

    key_dir(d, path, "long");
    memset(leaf, 'k', sizeof(leaf));

    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        (void) snprintf(path, sizeof(path), "%s/%.*s", d, (int) sizes[i],
                        leaf);
        rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
        CHECK(rc == NGX_OK && reads(path), "a name of %zu bytes: %d, errno %d",
              sizes[i], (int) rc, errno);
        CHECK(entries(d) == i + 2 && stage_files(d) == 0,
              "a name of %zu bytes left files", sizes[i]);
    }

    /* 255 bytes, killed before the link */
    leaf[254] = 'a';
    (void) snprintf(path, sizeof(path), "%s/%.255s", d, leaf);
    (void) fflush(stdout);
    pid = fork();

    if (pid == 0) {
        io.crash = 1;
        (void) ngx_autocert_seal_make_key_file(path, &test_log, 1);
        _exit(1);
    }

    CHECK(reap(pid) == 7 && stage_files(d) == 1 && access(path, F_OK) == -1,
          "no stage file of a long name");

    /* these sweep, but not the file of the key that is not there yet */
    leaf[254] = 'b';
    (void) snprintf(other, sizeof(other), "%s/%.255s", d, leaf);
    rc = ngx_autocert_seal_make_key_file(other, &test_log, 1);
    CHECK(rc == NGX_OK && stage_files(d) == 1,
          "another long name: %d, %u stage files", (int) rc, stage_files(d));

    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        (void) snprintf(other, sizeof(other), "%s/%.*s", d, (int) sizes[i],
                        i == 4 ? "k" : leaf);
        rc = ngx_autocert_seal_make_key_file(other, &test_log, 1);
        CHECK(rc != NGX_ERROR && stage_files(d) == 1,
              "the start of a long name: %d, %u stage files", (int) rc,
              stage_files(d));
    }

    /* without its hash the name is not known: nothing is made or removed */
    fail_sha = 1;
    errno = 0;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_ERROR && errno == EIO && ERR_peek_error() == 0
          && access(path, F_OK) == -1 && stage_files(d) == 1,
          "failed SHA-256: %d, errno %d", (int) rc, errno);

    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_OK && reads(path) && stage_files(d) == 0,
          "after a crash: %d, errno %d, %u stage files", (int) rc, errno,
          stage_files(d));

    get(path, text, sizeof(text));
    fail_sha = 1;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    get(path, other, sizeof(other));
    CHECK(rc == NGX_DECLINED && fail_sha == 0 && strcmp(text, other) == 0,
          "a present key without SHA-256: %d", (int) rc);
}


static void
test_make_taken(void)
{
    char       d[4096], path[4200], is[64];
    u_char     inner[64];
    ngx_int_t  rc;

    key_dir(d, path, "takenfile");
    io.race = A_FILE;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_DECLINED, "a file in between: %d, %d", (int) rc, errno);
    get(path, is, sizeof(is));
    CHECK(strcmp(is, "planted\n") == 0 && entries(d) == 2
          && stage_files(d) == 0,
          "a file in between is replaced");

    key_dir(d, path, "takenlink");
    io.race = A_SYMLINK;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_DECLINED, "a link in between: %d, %d", (int) rc, errno);
    CHECK(readlink(path, is, sizeof(is)) == 7 && memcmp(is, "nowhere", 7) == 0
          && entries(d) == 2 && stage_files(d) == 0,
          "a link in between is replaced");

    /* The other start also removes our unfinished file. */
    key_dir(d, path, "takenstart");
    io.race = ANOTHER_START;
    io.path = path;
    io.other = NGX_ABORT;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(io.other == NGX_OK, "the other start: %d", (int) io.other);
    CHECK(rc == NGX_DECLINED, "beside another start: %d, %d", (int) rc,
          errno);

    /* its key was drawn last */
    (void) EVP_EncodeBlock(inner, io.drawn, sizeof(io.drawn));
    get(path, is, sizeof(is));
    CHECK(strncmp(is, (char *) inner, 44) == 0 && entries(d) == 2
          && stage_files(d) == 0,
          "not the key of the other start");
}


/*
 * Two processes that have both looked and written their file before either
 * names it. In every other round also both try the name before either tidies
 * up, so a naming that replaces would give two makers.
 */
static void
test_make_two(void)
{
    int      round, i, p, b, status, complete;
    int      ready[2][2], go[2][2], out[2];
    char     d[4096], path[4200], leaf[32], c;
    pid_t    pid[2];
    size_t   len;
    ssize_t  n;
    struct {
        ngx_int_t  rc;
        char       text[64];
    } got[2];

    for (round = 0; round < 20; round++) {
        (void) snprintf(leaf, sizeof(leaf), "two%d", round);
        key_dir(d, path, leaf);
        b = 1 + (round % 2 == 0);

        if (pipe(out) != 0) {
            printf("FAIL: pipe\n");
            exit(1);
        }
        for (i = 0; i < b; i++) {
            if (pipe(ready[i]) != 0 || pipe(go[i]) != 0) {
                printf("FAIL: pipe\n");
                exit(1);
            }
        }
        (void) fflush(stdout);

        for (p = 0; p < 2; p++) {
            pid[p] = fork();

            if (pid[p] == 0) {
                (void) alarm(30);
                io.at_sync[0] = ready[0][1];
                io.at_sync[1] = go[0][0];
                if (b == 2) {
                    io.at_unlink[0] = ready[1][1];
                    io.at_unlink[1] = go[1][0];
                }

                memset(&got[0], 0, sizeof(got[0]));
                got[0].rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
                get(path, got[0].text, sizeof(got[0].text));
                _exit(__real_write(out[1], &got[0], sizeof(got[0]))
                      == sizeof(got[0]) ? 0 : 1);
            }
        }

        (void) close(out[1]);

        for (i = 0; i < b; i++) {
            (void) close(ready[i][1]);
            /* end of file means a child is gone; its status is checked */
            for (p = 0; p < 2 && read(ready[i][0], &c, 1) == 1; p++) {
                /* void */
            }
            CHECK(p == 2, "round %d: the processes did not meet", round);
            CHECK(__real_write(go[i][1], "gg", 2) == 2, "write");
        }

        complete = 1;
        for (p = 0; p < 2; p++) {
            status = reap(pid[p]);
            CHECK(status == 0, "round %d: a child failed", round);
            for (len = 0; len < sizeof(got[p]); ) {
                n = read(out[0], (char *) &got[p] + len, sizeof(got[p]) - len);
                if (n == -1 && errno == EINTR) {
                    continue;
                }
                if (n <= 0) {
                    break;
                }
                len += (size_t) n;
            }
            CHECK(len == sizeof(got[p]), "round %d: no complete result", round);
            complete = complete && status == 0 && len == sizeof(got[p]);
        }

        if (complete) {
            CHECK((got[0].rc == NGX_OK && got[1].rc == NGX_DECLINED)
                  || (got[0].rc == NGX_DECLINED && got[1].rc == NGX_OK),
                  "round %d: %d and %d, not one maker", round, (int) got[0].rc,
                  (int) got[1].rc);
            CHECK(strnlen(got[0].text, sizeof(got[0].text)) == 45
                  && strnlen(got[1].text, sizeof(got[1].text)) == 45
                  && memcmp(got[0].text, got[1].text, 45) == 0,
                  "round %d: not the same key", round);
        }
        CHECK(entries(d) == 2 && stage_files(d) == 0 && reads(path),
              "round %d: bad directory", round);

        (void) close(out[0]);
        for (i = 0; i < b; i++) {
            (void) close(ready[i][0]);
            (void) close(go[i][0]);
            (void) close(go[i][1]);
        }
    }
}


static void
test_make_faults(void)
{
    char       d[4096], path[4200], leaf[32], is[64];
    size_t     i;
    unsigned   fds;
    ngx_int_t  rc;

    enum { RAND_ID, RAND_KEY, FCHMOD, WRITE, WRITE_0, FSYNC, CLOSE, LINK };

    static const int  want[] = {
        EIO, EIO, EPERM, ENOSPC, EIO, EIO, EIO, EPERM
    };

    for (i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        (void) snprintf(leaf, sizeof(leaf), "fault%zu", i);
        key_dir(d, path, leaf);
        fds = entries("/proc/self/fd");

        switch (i) {
        case RAND_ID:  fail_rand = 1; break;
        case RAND_KEY: fail_rand = 2; break;
        case FCHMOD:   io.err_fchmod = EPERM; break;
        case WRITE:    io.err_write = ENOSPC; break;
        case WRITE_0:  io.zero_write = 1; break;
        case FSYNC:    io.err_fsync = EIO; break;
        case CLOSE:    io.err_close = EIO; break;
        default:       io.err_linkat = EPERM; break;
        }

        rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
        CHECK(rc == NGX_ERROR && errno == want[i], "fault %zu: %d, errno %d",
              i, (int) rc, errno);
        CHECK(fail_rand == 0, "fault %zu: RAND_bytes was not called", i);
        CHECK(entries(d) == 1 && stage_files(d) == 0,
              "fault %zu: a file is left", i);
        CHECK(entries("/proc/self/fd") == fds, "fault %zu: a descriptor", i);
        CHECK(ERR_peek_error() == 0, "fault %zu: an OpenSSL error is left", i);
        CHECK(i == RAND_ID
              ? io.wiped_secret == 0 && io.wiped_text == 0
              : io.wiped_secret == 1 && io.wiped_text == 1,
              "fault %zu: wiped %u and %u", i, io.wiped_secret,
              io.wiped_text);
    }

    key_dir(d, path, "interrupted");
    io.short_write = 1;
    io.intr_write = 2;
    io.intr_fsync = 2;
    io.intr_dirsync = 2;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_OK, "short and interrupted calls: %d, %d", (int) rc,
          errno);
    CHECK(io.intr_write == 0 && io.intr_fsync == 0 && io.intr_dirsync == 0,
          "not all interrupted calls were made");
    CHECK(strcmp(io.seen, "FLD") == 0, "order \"%s\"", io.seen);
    get(path, is, sizeof(is));
    CHECK(strlen(is) == 45 && entries(d) == 2 && stage_files(d) == 0
          && reads(path),
          "a short write leaves a bad file");

    key_dir(d, path, "dirsync");
    io.err_dirsync = EIO;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_ERROR && errno == EIO, "directory flush: %d, %d", (int) rc,
          errno);
    CHECK(entries(d) == 2 && stage_files(d) == 0 && reads(path),
          "the key is not complete");
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_ERROR, "a present key without a flush: %d", (int) rc);
    io.err_dirsync = 0;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_DECLINED, "after the flush failed: %d", (int) rc);
}


static void
test_make_stage_taken(void)
{
    char       d[4096], path[4200], stages[4200], stage[4300], victim[4300];
    char       is[64];
    ngx_int_t  rc;

    key_dir(d, path, "stage");
    (void) snprintf(stages, sizeof(stages), "%s/%s", d,
                    NGX_AUTOCERT_SEAL_STAGE_DIR);
    CHECK(mkdir(stages, 0700) == 0, "staging directory");
    (void) snprintf(stage, sizeof(stage), "%s/key.5a5a5a5a5a5a5a5a.new", stages);
    (void) snprintf(victim, sizeof(victim), "%s/victim", stages);
    put(victim, "untouched\n", 0600);
    CHECK(symlink("victim", stage) == 0, "symlink");

    io.fixed_id = 1;
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 1);
    CHECK(rc == NGX_ERROR && errno == EEXIST, "stage name taken: %d, %d",
          (int) rc, errno);
    get(victim, is, sizeof(is));
    CHECK(strcmp(is, "untouched\n") == 0, "the target is written to");
    CHECK(readlink(stage, is, sizeof(is)) == 6 && memcmp(is, "victim", 6) == 0,
          "the link is changed");
    CHECK(entries(d) == 1 && entries(stages) == 2, "stage collision left files");

    memset(&io, 0, sizeof(io));
    CHECK(unlink(stage) == 0, "remove fixture link");
    put(stage, KEY_A "\n", 0600);
    put(path, KEY_B "\n", 0600);
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 0);
    CHECK(rc == NGX_DECLINED && entries(stages) == 2 && reads(stage),
          "an unlabeled private directory was swept");

    (void) snprintf(victim, sizeof(victim), "%s/.autocert-stage-v1", stages);
    put(victim, "", 0600);
    CHECK(chmod(stages, 0755) == 0, "make directory readable");
    rc = ngx_autocert_seal_make_key_file(path, &test_log, 0);
    CHECK(rc == NGX_DECLINED && entries(stages) == 3 && reads(stage),
          "a nonprivate labeled directory was swept");
}


static void
test_store_key(void)
{
    size_t      i;
    ngx_str_t   key, p, c, n, out;

    static const char  *prefix[] = {
        "", "a:b", "a b", "a\n", "\xc3\xa9",
        "a23456789012345678901234567890123"
    };

    key = store_key(CERT, CA, 0, NAME);
    CHECK(same(&key, "autocert:v1:cert:"
               "82322d94ab69ed6af236b09514afd5e0e866493be1d539886fb210e106b041f9"),
          "EC store key is %.*s", (int) key.len, key.data);
    key = store_key(CERT, CA, 1, NAME);
    CHECK(same(&key, "autocert:v1:cert:"
               "6e91a67d48919d913dfd7bc62fbf68bd66560b5f42eb89017ee9a1a8bf8e97ea"),
          "RSA store key is %.*s", (int) key.len, key.data);
    key = store_key(NGX_AUTOCERT_SEAL_CLAIM, CA, 0, NAME);
    CHECK(key.len == 18 + ID_LEN
          && memcmp(key.data, "autocert:v1:claim:8232", 22) == 0,
          "claim key is %.*s", (int) key.len, key.data);
    key = store_key(NGX_AUTOCERT_SEAL_FAILS, CA, 0, NAME);
    CHECK(key.len == 18 + ID_LEN
          && memcmp(key.data, "autocert:v1:fails:8232", 22) == 0,
          "fail count key is %.*s", (int) key.len, key.data);

    p = str("A-Za-z0-9_-b23456789012345678901");
    c = str(CA);
    n = str(NAME);
    CHECK(p.len == NGX_AUTOCERT_SEAL_PREFIX_MAX
          && ngx_autocert_seal_store_key(NULL, &p, NGX_AUTOCERT_SEAL_CLAIM, &c,
                                         0, &n, &out)
             == NGX_OK
          && out.len <= NGX_AUTOCERT_SEAL_STORE_KEY_MAX,
          "the longest prefix is refused");

    p = str(PREFIX);
    CHECK(ngx_autocert_seal_store_key(NULL, &p, ANSWER, NULL, 0, NULL, &out)
          == NGX_OK && same(&out, "autocert:v1:chal"), "answer list key");
    CHECK(ngx_autocert_seal_store_key(NULL, &p, CERT, NULL, 0, &n, &out)
          == NGX_ERROR, "a missing CA URL is accepted");
    CHECK(ngx_autocert_seal_store_key(NULL, &p, CERT, &c, 0, NULL, &out)
          == NGX_ERROR, "a missing certificate name is accepted");

    for (i = 0; i < sizeof(prefix) / sizeof(prefix[0]); i++) {
        p = str(prefix[i]);
        CHECK(ngx_autocert_seal_store_key(NULL, &p, CERT, &c, 0, &n, &out)
              == NGX_ERROR, "bad prefix %zu is accepted", i);
    }

    p = str(PREFIX);
    n = str("");
    CHECK(ngx_autocert_seal_store_key(NULL, &p, CERT, &c, 0, &n, &out)
          == NGX_ERROR, "an empty name is accepted");
    n = str("a\nb");
    CHECK(ngx_autocert_seal_store_key(NULL, &p, CERT, &c, 0, &n, &out)
          == NGX_ERROR, "a name with a line break is accepted");
    n = str(NAME);
    c = str(CA "\nec\nexample.net");
    CHECK(ngx_autocert_seal_store_key(NULL, &p, CERT, &c, 0, &n, &out)
          == NGX_ERROR, "a CA URL with a line break is accepted");
    c = str(CA);
    CHECK(ngx_autocert_seal_store_key(NULL, &p, (ngx_autocert_seal_kind_e) 9,
                                      &c, 0, &n, &out)
          == NGX_ERROR, "an unknown kind is accepted");

    for (i = 1; i <= 2; i++) {
        fail_pnalloc = (unsigned) i;
        CHECK(ngx_autocert_seal_store_key(NULL, &p, CERT, &c, 0, &n, &out)
              == NGX_ERROR && fail_pnalloc == 0, "failed allocation %zu", i);
    }
    fail_pnalloc = 1;
    CHECK(ngx_autocert_seal_store_key(NULL, &p, ANSWER, NULL, 0, NULL, &out)
          == NGX_ERROR, "failed allocation of the list key");
    fail_sha = 1;
    CHECK(ngx_autocert_seal_store_key(NULL, &p, CERT, &c, 0, &n, &out)
          == NGX_ERROR && ERR_peek_error() == 0, "failed SHA-256");

    release();
}


/*
 * A record that Python's cryptography package made from the layout in
 * ngx_autocert_seal.h. If this fails, hosts with an older version of the
 * module can no longer read the records of this one: use a new version.
 */
static void
test_vector(void)
{
    ngx_str_t                    key, name, in;
    ngx_autocert_seal_keys_t     keys;
    ngx_autocert_seal_record_t   rec;

    static u_char  vector[] = {
        0x41, 0x43, 0x31, 0xea, 0xe6, 0x44, 0xe3, 0x93, 0x26, 0x57, 0xa0,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a,
        0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x00, 0x00, 0x00, 0x00, 0x65, 0x53,
        0xf1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x65, 0xca, 0x98, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x65, 0xec, 0x87, 0x80, 0x60, 0x61, 0x62, 0x63,
        0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x54, 0x44, 0x26,
        0xb7, 0xb8, 0xd8, 0xba, 0x7f, 0x1d, 0xc5, 0x05, 0x3a, 0xdb, 0x6f,
        0x0a, 0xba, 0x92, 0xdd, 0x43, 0xca, 0x5f, 0x6e, 0xc3, 0x4e, 0xdf,
        0x9d, 0xc8, 0x1d, 0x5f, 0x36, 0x60, 0x24, 0x57, 0x45, 0xb9, 0xb5,
        0x32, 0xcd, 0xe4, 0xaf, 0xa4, 0x4c, 0x16, 0x26, 0x65, 0xa1, 0x20
    };

    keys = keys_of(KEY_A);
    key = store_key(CERT, CA, 0, NAME);
    name = str(NAME);
    in.data = vector;
    in.len = sizeof(vector);

    CHECK(ngx_autocert_seal_open(NULL, &keys, CERT, &key, &name, &in, &rec)
          == OK, "the fixed record does not open");
    CHECK(same(&rec.name, NAME) && same(&rec.key, "KEY")
          && same(&rec.chain, "CHAIN")
          && rec.header.not_before == 1700000000
          && rec.header.not_after == 1707776000
          && rec.header.leaf_after == 1710000000
          && memcmp(rec.header.generation, "@ABCDEFGHIJKLMNO", 16) == 0,
          "the fixed record has other contents");

    ngx_autocert_seal_wipe(&rec);
    release();
}


static void
test_round_trip(void)
{
    size_t                       i;
    ngx_str_t                    key, name, out, again;
    ngx_autocert_seal_keys_t     a, b, ab, ba;
    ngx_autocert_seal_header_t   header;
    ngx_autocert_seal_record_t   rec, rec2, got;

    a = keys_of(KEY_A);
    b = keys_of(KEY_B);
    ab = keys_of(KEY_A "\n" KEY_B);
    ba = keys_of(KEY_B "\n" KEY_A);
    key = store_key(CERT, CA, 0, NAME);
    name = str(NAME);
    rec = record(NAME);
    rec2 = rec;

    REQUIRE(ngx_autocert_seal(NULL, &a, CERT, &key, &rec, &out) == OK, "seal");
    REQUIRE(out.len == EXTRA + sizeof(NAME SECRET CHAIN) - 1, "length %zu",
          out.len);
    CHECK(memmem(out.data, out.len, NAME, sizeof(NAME) - 1) == NULL
          && memmem(out.data, out.len, SECRET, sizeof(SECRET) - 1) == NULL
          && memmem(out.data, out.len, CHAIN, sizeof(CHAIN) - 1) == NULL,
          "the record shows its contents");

    REQUIRE(ngx_autocert_seal(NULL, &a, CERT, &key, &rec2, &again) == OK
            && again.len == out.len, "seal again");
    CHECK(memcmp(out.data + HEADER, again.data + HEADER,
                 NGX_AUTOCERT_SEAL_NONCE_LEN)
          != 0, "a nonce is used twice");
    CHECK(memcmp(rec.header.generation, rec2.header.generation,
                 NGX_AUTOCERT_SEAL_GENERATION_LEN)
          != 0, "a generation is used twice");

    /* the header alone, as the walk over all names reads it */
    again = cut(&out, HEADER);
    CHECK(ngx_autocert_seal_read_header(&again, &header) == OK
          && memcmp(&header, &rec.header, sizeof(header)) == 0,
          "the header differs from what was sealed");
    free(again.data);

    /* line 1 seals, both open */
    CHECK(ngx_autocert_seal_open(NULL, &ba, CERT, &key, &name, &out, &got)
          == OK, "the second key does not open");
    CHECK(same(&got.name, NAME) && same(&got.key, SECRET)
          && same(&got.chain, CHAIN)
          && memcmp(&got.header, &rec.header, sizeof(got.header)) == 0,
          "the opened record differs");
    i = nblocks - 1;
    CHECK(leaked(i), "the search for private text does not work");
    ngx_autocert_seal_wipe(&got);
    CHECK(!leaked(i) && got.plain.data == NULL && got.key.len == 0,
          "the opened record is not wiped");
    ngx_autocert_seal_wipe(&got);

    refused("other key", 0, &b, CERT, &key, NAME, &out, NOKEY);
    REQUIRE(ngx_autocert_seal(NULL, &ba, CERT, &key, &rec, &out) == OK, "seal");
    refused("sealed with line 1", 0, &a, CERT, &key, NAME, &out, NOKEY);
    CHECK(ngx_autocert_seal_open(NULL, &ab, CERT, &key, &name, &out, &got)
          == OK, "line 2 does not open");
    ngx_autocert_seal_wipe(&got);

    /* The ID of a key we have, on a record of another. */
    memcpy(out.data + 3, a.key[0].id, NGX_AUTOCERT_SEAL_KEY_ID_LEN);
    refused("false key ID", 0, &ab, CERT, &key, NAME, &out, BAD);

    /* an answer, whose name the reader does not know yet */
    key = store_key(ANSWER, CA, 0, NAME);
    rec = record("192.0.2.1");
    rec.chain = str("http-01");
    CHECK(ngx_autocert_seal(NULL, &a, ANSWER, &key, &rec, &out) == OK
          && ngx_autocert_seal_open(NULL, &a, ANSWER, &key, NULL, &out, &got)
             == OK
          && same(&got.name, "192.0.2.1") && same(&got.chain, "http-01"),
          "an answer does not open");
    ngx_autocert_seal_wipe(&got);

    release();
}


static void
test_altered(void)
{
    size_t                       i;
    u_char                       was;
    unsigned                     v;
    ngx_str_t                    key, out, part;
    ngx_autocert_seal_rc_e       want;
    ngx_autocert_seal_keys_t     keys;
    ngx_autocert_seal_header_t   header;
    ngx_autocert_seal_record_t   rec;

    keys = keys_of(KEY_A "\n" KEY_B);
    key = store_key(CERT, CA, 0, NAME);
    rec = record(NAME);
    REQUIRE(ngx_autocert_seal(NULL, &keys, CERT, &key, &rec, &out) == OK,
            "seal");

    for (i = 0; i < out.len; i++) {
        was = out.data[i];
        for (v = 0; v < 256; v++) {
            if (v == was) {
                continue;
            }
            want = BAD;
            if (i == 2 && v >= '2' && v <= '9') {
                want = VERSION;
            } else if (i >= 3 && i < 3 + NGX_AUTOCERT_SEAL_KEY_ID_LEN) {
                want = NOKEY;
            }
            out.data[i] = (u_char) v;
            refused("changed byte", i, &keys, CERT, &key, NAME, &out, want);
        }
        out.data[i] = was;
    }

    for (i = 0; i < out.len; i++) {
        part = cut(&out, i);
        refused("cut short", i, &keys, CERT, &key, NAME, &part, BAD);
        CHECK(ngx_autocert_seal_read_header(&part, &header)
              == (i < HEADER ? BAD : OK), "header of %zu bytes", i);
        free(part.data);
    }

    part.data = malloc(out.len + 1);
    part.len = out.len + 1;
    if (part.data == NULL) {
        abort();
    }
    memcpy(part.data, out.data, out.len);
    part.data[out.len] = 0;
    refused("one byte more", 0, &keys, CERT, &key, NAME, &part, BAD);
    free(part.data);

    /* a later format may be of any length, and is told from its start */
    part = str("AC2");
    refused("later version", 0, &keys, CERT, &key, NAME, &part, VERSION);
    part = str("AC0");
    refused("no version", 0, &keys, CERT, &key, NAME, &part, BAD);

    release();
}


static void
test_moved(void)
{
    ngx_str_t                    key, other, out;
    ngx_autocert_seal_keys_t     keys;
    ngx_autocert_seal_record_t   rec;

    keys = keys_of(KEY_A);
    key = store_key(CERT, CA, 0, NAME);
    rec = record(NAME);
    REQUIRE(ngx_autocert_seal(NULL, &keys, CERT, &key, &rec, &out) == OK,
            "seal");

    /* Ask for the name inside, so that only the store key can refuse. */
    other = store_key(CERT, CA, 0, "example.net");
    refused("moved to another name", 0, &keys, CERT, &other, NAME, &out, BAD);
    other = store_key(CERT, CA, 1, NAME);
    refused("moved to the RSA slot", 0, &keys, CERT, &other, NAME, &out, BAD);
    other = store_key(CERT, "https://other.test/dir", 0, NAME);
    refused("moved to another CA", 0, &keys, CERT, &other, NAME, &out, BAD);
    other = store_key(ANSWER, CA, 0, NAME);
    refused("moved to the answers", 0, &keys, ANSWER, &other, NAME, &out, BAD);
    other = key;
    other.len--;
    refused("shorter store key", 0, &keys, CERT, &other, NAME, &out, BAD);
    other.len = 0;
    refused("no store key", 0, &keys, CERT, &other, NAME, &out, BAD);

    /* The right store key, but the sealer put in another name. */
    refused("other name inside", 0, &keys, CERT, &key, "example.net", &out,
            BAD);
    refused("longer name inside", 0, &keys, CERT, &key, "example.co", &out,
            BAD);

    release();
}


/* Fill the chain up to the limit for the kind, then one byte more. */
static void
limit_of(ngx_autocert_seal_kind_e kind, size_t limit)
{
    char                        *fill;
    size_t                       room;
    ngx_str_t                    key, out, big;
    ngx_autocert_seal_keys_t     keys;
    ngx_autocert_seal_record_t   rec, got;

    CHECK(ngx_autocert_seal_limit(kind) == limit, "limit of kind %d", kind);

    keys = keys_of(KEY_A);
    key = store_key(kind, CA, 0, NAME);
    rec = record(NAME);
    room = limit - EXTRA - rec.name.len - rec.key.len;

    fill = malloc(room + 1);
    if (fill == NULL) {
        abort();
    }
    memset(fill, 'x', room + 1);

    rec.chain.data = (u_char *) fill;
    rec.chain.len = room;
    REQUIRE(ngx_autocert_seal(NULL, &keys, kind, &key, &rec, &out) == OK
            && out.len == limit, "a record of %zu bytes is refused", limit);
    CHECK(ngx_autocert_seal_open(NULL, &keys, kind, &key, &rec.name, &out,
                                 &got)
          == OK && got.chain.len == room
          && memcmp(got.chain.data, fill, room) == 0,
          "a record of %zu bytes does not open", limit);
    ngx_autocert_seal_wipe(&got);

    big.len = limit + 1;
    big.data = malloc(big.len);
    if (big.data == NULL) {
        abort();
    }
    memcpy(big.data, out.data, limit);
    big.data[limit] = 0;
    refused("above the limit", limit, &keys, kind, &key, NAME, &big, SIZE);
    free(big.data);

    rec.chain.len = room + 1;
    CHECK(ngx_autocert_seal(NULL, &keys, kind, &key, &rec, &out) == SIZE,
          "%zu bytes are sealed", limit + 1);

    /* lengths whose sum wraps; nothing may be read */
    rec.chain.len = (size_t) -1;
    CHECK(ngx_autocert_seal(NULL, &keys, kind, &key, &rec, &out) == SIZE,
          "a huge chain is sealed");
    rec.key.len = (size_t) -8;
    CHECK(ngx_autocert_seal(NULL, &keys, kind, &key, &rec, &out) == SIZE,
          "a huge key is sealed");
    rec.name.len = (size_t) -1;
    CHECK(ngx_autocert_seal(NULL, &keys, kind, &key, &rec, &out) == SIZE,
          "a huge name is sealed");

    free(fill);
    release();
}


static void
test_bad_input(void)
{
    size_t                       i, from;
    u_char                       longkey[NGX_AUTOCERT_SEAL_STORE_KEY_MAX + 1];
    ngx_str_t                    key, name, out;
    ngx_autocert_seal_rc_e       rc;
    ngx_autocert_seal_keys_t     keys, none;
    ngx_autocert_seal_record_t   rec, bad, got;

    keys = keys_of(KEY_A);
    memset(&none, 0, sizeof(none));
    key = store_key(CERT, CA, 0, NAME);
    name = str(NAME);
    rec = record(NAME);

#define SEAL(k, kind, sk, r)                                                  \
    ngx_autocert_seal(NULL, (k), (kind), (sk), (r), &out)

    bad = rec;
    bad.name.len = 0;
    CHECK(SEAL(&keys, CERT, &key, &bad) == BAD, "no name");
    bad = rec;
    bad.key.len = 0;
    CHECK(SEAL(&keys, CERT, &key, &bad) == BAD, "no key");
    bad = rec;
    bad.chain.len = 0;
    CHECK(SEAL(&keys, CERT, &key, &bad) == BAD, "no chain");
    bad = rec;
    bad.header.not_before = -1;
    CHECK(SEAL(&keys, CERT, &key, &bad) == BAD, "negative notBefore");
    bad = rec;
    bad.header.not_after = bad.header.not_before - 1;
    CHECK(SEAL(&keys, CERT, &key, &bad) == BAD, "ends before it begins");
    bad.header.not_after = bad.header.not_before;
    CHECK(SEAL(&keys, CERT, &key, &bad) == OK, "one second is refused");
    bad.header.leaf_after = bad.header.not_after;
    CHECK(SEAL(&keys, CERT, &key, &bad) == BAD, "leaf end that is not later");
    CHECK(SEAL(&none, CERT, &key, &rec) == BAD, "sealed without a key");
    CHECK(SEAL(&keys, NGX_AUTOCERT_SEAL_CLAIM, &key, &rec) == BAD,
          "a claim is sealed");
    CHECK(SEAL(&keys, NGX_AUTOCERT_SEAL_FAILS, &key, &rec) == BAD,
          "a fail count is sealed");
    CHECK(ngx_autocert_seal_limit(NGX_AUTOCERT_SEAL_CLAIM) == 32
          && ngx_autocert_seal_limit(NGX_AUTOCERT_SEAL_FAILS) == 4
          && ngx_autocert_seal_limit((ngx_autocert_seal_kind_e) 9) == 0,
          "limits of the plain values");

    memset(longkey, 'k', sizeof(longkey));
    key.data = longkey;
    key.len = sizeof(longkey);
    CHECK(SEAL(&keys, CERT, &key, &rec) == BAD, "store key too long");
    key.len--;
    REQUIRE(SEAL(&keys, CERT, &key, &rec) == OK, "longest store key");
    CHECK(ngx_autocert_seal_open(NULL, &keys, CERT, &key, &name, &out, &got)
          == OK, "longest store key does not open");
    ngx_autocert_seal_wipe(&got);
    key.len++;
    refused("store key too long", 0, &keys, CERT, &key, NAME, &out, BAD);
    key.len = 0;
    CHECK(SEAL(&keys, CERT, &key, &rec) == BAD, "no store key");

    /* Every step of a seal and of an open that can fail on this host. */
    key = store_key(CERT, CA, 0, NAME);
    for (i = 0; i < 5; i++) {
        from = nblocks;
        fail_pnalloc = (i == 0);
        fail_rand = (i == 1) ? 1 : (i == 2) ? 2 : 0;
        fail_ctx = (i == 3);
        fail_final = (i == 4);
        rc = SEAL(&keys, CERT, &key, &rec);
        CHECK(rc == FAILED, "failure %zu of a seal gives %d", i, rc);
        CHECK(fail_pnalloc + fail_rand + fail_ctx + fail_final == 0,
              "failure %zu of a seal was not reached", i);
        CHECK(!leaked(from), "failure %zu of a seal leaves text", i);
        CHECK(ERR_peek_error() == 0, "failure %zu leaves an error", i);
        ERR_clear_error();
    }

    REQUIRE(SEAL(&keys, CERT, &key, &rec) == OK, "seal");
    fail_pnalloc = 1;
    refused("no memory", 0, &keys, CERT, &key, NAME, &out, FAILED);
    fail_ctx = 1;
    refused("no cipher", 0, &keys, CERT, &key, NAME, &out, FAILED);
#undef SEAL

    release();
}


/*
 * Text that a holder of the key sealed, but not in the layout of a record.
 * Made with OpenSSL here, since ngx_autocert_seal() writes only good ones.
 */
static void
test_layout(void)
{
    int                          n;
    size_t                       i, len;
    u_char                       out[256];
    ngx_str_t                    key, name, in, rec_in;
    EVP_CIPHER_CTX              *ctx;
    ngx_autocert_seal_keys_t     keys;
    ngx_autocert_seal_record_t   rec, got;

#define L(a, b, c)  { 0, 0, 0, a, 0, 0, 0, b, 0, 0, 0, c }
/* The name, SECRET as the key and one byte of chain; lengths fit in a byte. */
#define N  (sizeof(NAME) - 1)
#define K  (sizeof(SECRET) - 1)
#define T  (N + K + 1)
    static const struct {
        u_char                  lengths[12];
        size_t                  text;       /* bytes behind the lengths */
        ngx_autocert_seal_rc_e  want;
    } t[] = {
        { L(N, K, 1), T, OK },
        { L(N, K, 1), T - 1, BAD },
        { L(N, K, 1), T + 1, BAD },
        { L(N, K, 0), T - 1, BAD },
        { L(N, 0, K), T - 1, BAD },
        { L(0, N + K, 1), T, BAD },
        { L(N, K + 1, 1), T - 1, BAD },
        { L(N + 3, K, 1), T, BAD },
        { L(N, K, 1), 0, BAD },
        { { 0, 0, 0, N, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, K + 2 }, T, BAD },
        { { 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0, 0, T }, T, BAD },
        { { 0, 0, 0, N, 0, 0, 0, K, 1, 0, 0, 1 }, T, BAD },
    };
#undef T
#undef K
#undef N
#undef L

    keys = keys_of(KEY_A);
    key = store_key(CERT, CA, 0, NAME);
    name = str(NAME);
    rec = record(NAME);
    REQUIRE(ngx_autocert_seal(NULL, &keys, CERT, &key, &rec, &rec_in) == OK,
            "seal");

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        /* header and nonce of the good record, then our own text and tag */
        memcpy(out, rec_in.data, HEADER + NGX_AUTOCERT_SEAL_NONCE_LEN);
        in.data = out + HEADER + NGX_AUTOCERT_SEAL_NONCE_LEN;
        memcpy(in.data, t[i].lengths, 12);
        memcpy(in.data + 12, NAME SECRET "Cx", t[i].text);
        len = 12 + t[i].text;

        ctx = EVP_CIPHER_CTX_new();
        REQUIRE(ctx != NULL
                && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL,
                                      keys.key[0].secret, out + HEADER)
                && EVP_EncryptUpdate(ctx, NULL, &n, key.data, (int) key.len)
                && EVP_EncryptUpdate(ctx, NULL, &n, out, HEADER)
                && EVP_EncryptUpdate(ctx, in.data, &n, in.data, (int) len)
                && EVP_EncryptFinal_ex(ctx, in.data + len, &n)
                && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                       NGX_AUTOCERT_SEAL_TAG_LEN, in.data + len),
                "OpenSSL");
        EVP_CIPHER_CTX_free(ctx);

        in.data = out;
        in.len = EXTRA + t[i].text;

        if (t[i].want != OK) {
            refused("layout", i, &keys, CERT, &key, NAME, &in, t[i].want);
            continue;
        }

        CHECK(ngx_autocert_seal_open(NULL, &keys, CERT, &key, &name, &in, &got)
              == OK && same(&got.name, NAME) && same(&got.key, SECRET)
              && same(&got.chain, "C"), "layout %zu does not open", i);
        ngx_autocert_seal_wipe(&got);
    }

    release();
}


/* Bytes 27 to 50 of a header are notBefore, notAfter and the leaf's end. */
static void
test_header_times(void)
{
    size_t                       i;
    u_char                       h[HEADER];
    ngx_str_t                    in;
    ngx_autocert_seal_header_t   header, zero;

    static const struct {
        u_char                  before[8], after[8], leaf[8];
        ngx_autocert_seal_rc_e  want;
    } t[] = {
        { { 0 }, { 0 }, { 0 }, OK },
        { { 0, 0, 0, 0, 0, 0, 0, 2 }, { 0, 0, 0, 0, 0, 0, 0, 2 }, { 0 }, OK },
        { { 0, 0, 0, 0, 0, 0, 0, 2 }, { 0, 0, 0, 0, 0, 0, 0, 1 }, { 0 }, BAD },
        { { 0x80 }, { 0x80 }, { 0 }, BAD },
        { { 0 }, { 0x80 }, { 0 }, BAD },
        { { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
          { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, { 0 }, BAD },
        { { 0, 0, 0, 0, 0, 0, 0, 2 }, { 0, 0, 0, 0, 0, 0, 0, 3 },
          { 0, 0, 0, 0, 0, 0, 0, 4 }, OK },
        { { 0, 0, 0, 0, 0, 0, 0, 2 }, { 0, 0, 0, 0, 0, 0, 0, 3 },
          { 0, 0, 0, 0, 0, 0, 0, 3 }, BAD },
        { { 0, 0, 0, 0, 0, 0, 0, 2 }, { 0, 0, 0, 0, 0, 0, 0, 3 },
          { 0x80 }, BAD },
    };

    memset(&zero, 0, sizeof(zero));
    in.data = h;
    in.len = sizeof(h);

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        memset(h, 'x', sizeof(h));
        memcpy(h, "AC1", 3);
        memcpy(h + HEADER - 24, t[i].before, 8);
        memcpy(h + HEADER - 16, t[i].after, 8);
        memcpy(h + HEADER - 8, t[i].leaf, 8);
        CHECK(ngx_autocert_seal_read_header(&in, &header) == t[i].want,
              "header times %zu", i);
        CHECK(t[i].want == OK || memcmp(&header, &zero, sizeof(zero)) == 0,
              "header times %zu: not cleared", i);
    }
}


static void
test_newer(void)
{
    ngx_autocert_seal_header_t  a, b;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));

    /* A new 6-day certificate replaces an older 90-day one. */
    a.not_before = 2000;
    a.not_after = 2006;
    b.not_before = 1999;
    b.not_after = 2090;
    memset(b.generation, 0xff, sizeof(b.generation));
    CHECK(ngx_autocert_seal_newer(&a, &b), "a later notBefore loses");
    CHECK(!ngx_autocert_seal_newer(&b, &a), "an earlier notBefore wins");

    /* the same certificate, one with a repaired chain */
    b.not_before = 2000;
    a.not_after = 2091;
    CHECK(ngx_autocert_seal_newer(&a, &b) && !ngx_autocert_seal_newer(&b, &a),
          "notBefore tie, the later end wins");

    /* on a tie the higher generation wins, compared as unsigned bytes */
    a.not_after = b.not_after;
    a.generation[0] = 0x7f;
    b.generation[0] = 0x80;
    CHECK(ngx_autocert_seal_newer(&b, &a) && !ngx_autocert_seal_newer(&a, &b),
          "notBefore tie");
    a = b;
    a.generation[15] = 0xfe;
    CHECK(ngx_autocert_seal_newer(&b, &a) && !ngx_autocert_seal_newer(&a, &b),
          "notBefore tie, last byte");
    CHECK(!ngx_autocert_seal_newer(&b, &b), "a record is newer than itself");

    /* a local certificate, which has no generation */
    memset(a.generation, 0, sizeof(a.generation));
    CHECK(ngx_autocert_seal_newer(&b, &a) && !ngx_autocert_seal_newer(&a, &b),
          "tie with a local certificate");
}


int
main(int argc, char **argv)
{
    if (argc != 2) {
        printf("usage: %s <empty directory>\n", argv[0]);
        return 2;
    }
    dir = argv[1];
    test_log.log_level = NGX_LOG_DEBUG;

    test_parse_keys();
    test_read_keys();
    test_read_keys_io();
    test_make_new();
    test_make_present();
    test_make_no_place();
    test_make_crash();
    test_make_long();
    test_make_taken();
    test_make_two();
    test_make_faults();
    test_make_stage_taken();
    test_store_key();
    test_vector();
    test_round_trip();
    test_altered();
    test_moved();
    limit_of(CERT, 128 * 1024);
    limit_of(ANSWER, 1024);
    test_bad_input();
    test_layout();
    test_header_times();
    test_newer();
    test_log_capacity();
    test_stage_path();

    if (failures != 0) {
        printf("%u of %u checks failed\n", failures, checks);
        return 1;
    }
    printf("ok: sealed records, %u checks\n", checks);
    return 0;
}
