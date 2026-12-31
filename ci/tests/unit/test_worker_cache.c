/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Exercise the actual cert callback, registry TTL GC, PEM loader and SSL refs.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "../../../src/ngx_autocert_shared.h"
/* An owner that cannot be read (win32 only) or a foreign one, injected. */
static ngx_int_t owner_fault;       /* NGX_OK (0): the real uid comparison */
#undef ngx_autocert_owner_check
#define ngx_autocert_owner_check(fd, st, log)                                 \
    ((void) (fd), (void) (log),                                               \
     owner_fault != NGX_OK ? owner_fault                                      \
     : (st)->st_uid == geteuid() ? NGX_OK : NGX_DECLINED)
/* The nsec identity cases need the build tree configured with this module,
 * whose config probes struct stat for st_mtim/st_ctim. */
#if defined(__linux__) && !(NGX_AUTOCERT_HAVE_STAT_NSEC)
#error "NGX_BUILD_DIR lacks NGX_AUTOCERT_HAVE_STAT_NSEC (module config)"
#endif
#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "FAIL: %s (line %d)%s%s\n", #condition, __LINE__,  \
                    check_step != NULL ? " in " : "",                         \
                    check_step != NULL ? check_step : "");                    \
            abort();                                                          \
        }                                                                     \
    } while (0)

static const char *check_step;   /* names the failing step of a sequence */

static ngx_cycle_t cycle;
static ngx_log_t log_object;
static ngx_log_t connection_log;
volatile ngx_cycle_t *ngx_cycle = &cycle;
ngx_pid_t ngx_pid;
ngx_int_t ngx_ncpu = 1;
ngx_uint_t ngx_worker;
int ngx_ssl_connection_index;
static int fail_alloc;
static int fail_pool;

static enum { CHAIN_OK, CHAIN_STAT_ERROR, CHAIN_SHORT, CHAIN_READ_ERROR }
    chain_fault;
/* A transient failure of the next open, fstat or read of a privkey.pem. */
static enum { KEY_OK, KEY_OPEN_ERROR, KEY_STAT_ERROR, KEY_READ_ERROR }
    key_fault;
static int key_fault_fd = -1;
static int track_chain, chain_fd = -1;
static unsigned chain_opens, chain_stats, chain_reads, chain_closes;
static unsigned chain_rsa_opens;    /* RSA slot fullchain.rsa.pem opens */
static unsigned pq_opens, pq_swaps, pq_reads;
static int pq_fd = -1;
/* PQC-10c: opens of, and reads from, each snapshot variant path (index 0
 * standalone, 1-2 alternate-<n>, 3 any other path under .pqc). */
#define PQ_PATHS  4
static unsigned pq_vopens[PQ_PATHS], pq_vreads[PQ_PATHS];
static unsigned pq_fd_path, pq_fd_read;
/* Reads of only the generation id's prefix, which tell an unchanged file:
 * not counted above. pq_short_head: the next one returns a byte less. */
#define PQ_HEAD  58
static unsigned pq_heads;
static int pq_short_head;
static int pq_short_body;   /* a second read of a file returns a byte less */
/* PQ snapshot fds opened and not yet closed, whatever their variant: the
 * fd values themselves, so any valid fd is tracked, however high. */
#define PQ_LIVE_MAX  8
static unsigned pq_live;
static int pq_live_fd[PQ_LIVE_MAX];
/* When set, rename this file over pq_swap_to between the open and fstat of
 * the next PQ snapshot: an atomic publish racing the reader. */
static const char *pq_swap_from, *pq_swap_to;
/* Likewise between the fstat and the first read of the opened snapshot: the
 * reader is already pinned on the old inode. */
static const char *pq_rswap_from, *pq_rswap_to;
static unsigned pq_rswaps;
/* When pq_fake_ino is set, fstat of PQ variant path pq_fake_path reports it
 * as the inode and pq_fake_ctim as the change time: a later file reusing an
 * earlier file's freed inode. Only the change time cannot be set directly;
 * the mtime is set with utimensat(). pq_fake_mtim_ns, when not -1, is also
 * reported as the mtime's nanoseconds: a filesystem storing whole seconds
 * rounds a 1 ns difference set with utimensat() away. */
static ino_t pq_fake_ino;
static struct timespec pq_fake_ctim;
static long pq_fake_mtim_ns = -1;
static unsigned pq_fake_path;

/* Track an opened PQ snapshot fd; one already tracked is a test failure. */
static void
pq_track_open(int fd)
{
    unsigned i;

    for (i = 0; i < pq_live; i++) {
        CHECK(pq_live_fd[i] != fd);
    }
    CHECK(pq_live < PQ_LIVE_MAX);
    pq_live_fd[pq_live++] = fd;
}

/* Stop tracking `fd` if it is a tracked PQ snapshot fd. */
static void
pq_track_close(int fd)
{
    unsigned i;

    for (i = 0; i < pq_live; i++) {
        if (pq_live_fd[i] == fd) {
            pq_live_fd[i] = pq_live_fd[--pq_live];
            return;
        }
    }
}

/* The variant index of a PQ snapshot path, PQ_PATHS - 1 for any other. */
static unsigned
pq_path_index(const char *path)
{
    static const char *const names[] = { "/standalone", "/alternate-1",
                                         "/alternate-2" };
    size_t len = strlen(path), n;
    unsigned v;

    for (v = 0; v < PQ_PATHS - 1; v++) {
        n = strlen(names[v]);
        if (len >= n && strcmp(path + len - n, names[v]) == 0) {
            return v;
        }
    }
    return PQ_PATHS - 1;
}

/* Observe only the ordinary fullchain fixture during focused reloads. */
static int
cache_open_file_path(const char *path, int flags)
{
    int fd;
    size_t len = strlen(path);

    if (key_fault != KEY_OK && len > 12
        && strcmp(path + len - 12, "/privkey.pem") == 0)
    {
        if (key_fault == KEY_OPEN_ERROR) {
            key_fault = KEY_OK;
            errno = EIO;
            return -1;
        }
        fd = ngx_autocert_open_file_path(path, flags);
        key_fault_fd = fd;
        return fd;
    }

    fd = ngx_autocert_open_file_path(path, flags);

    /* Every PQ snapshot open attempt, found or not; pq_opens counts the
     * standalone variant only. */
    if (strstr(path, "/.pqc/") != NULL) {
        pq_fd_path = pq_path_index(path);
        pq_vopens[pq_fd_path]++;
        pq_opens += pq_fd_path == 0;
        pq_fd = fd;
        pq_fd_read = 0;
        if (fd != -1) {
            pq_track_open(fd);
        }
    }
    if (track_chain && fd != -1) {
        const char *leaf_name = strrchr(path, '/');
        if (leaf_name != NULL && strcmp(leaf_name, "/fullchain.pem") == 0) {
            CHECK(chain_fd == -1);
            chain_fd = fd;
            chain_opens++;
        }
        if (leaf_name != NULL && strcmp(leaf_name, "/fullchain.rsa.pem") == 0) {
            chain_rsa_opens++;
        }
    }
    return fd;
}

static int
cache_fstat(int fd, ngx_autocert_stat_t *st)
{
    if (fd != -1 && fd == key_fault_fd && key_fault == KEY_STAT_ERROR) {
        key_fault = KEY_OK;
        key_fault_fd = -1;
        errno = EIO;
        return -1;
    }
    if (fd == chain_fd) {
        chain_stats++;
        if (chain_fault == CHAIN_STAT_ERROR) {
            errno = EIO;
            return -1;
        }
    }
    if (fd != -1 && fd == pq_fd && pq_swap_from != NULL) {
        CHECK(rename(pq_swap_from, pq_swap_to) == 0);
        pq_swap_from = NULL;
        pq_swaps++;
    }
    if (ngx_autocert_fstat(fd, st) == -1) {
        return -1;
    }
    if (fd != -1 && fd == pq_fd && pq_fake_ino != 0
        && pq_fd_path == pq_fake_path)
    {
        st->st_ino = pq_fake_ino;
        st->st_ctim = pq_fake_ctim;
        if (pq_fake_mtim_ns != -1) {
            st->st_mtim.tv_nsec = pq_fake_mtim_ns;
        }
    }
    return 0;
}

static ssize_t
cache_read(int fd, void *buf, size_t size)
{
    if (fd != -1 && fd == key_fault_fd && key_fault == KEY_READ_ERROR) {
        key_fault = KEY_OK;
        key_fault_fd = -1;
        errno = EIO;
        return -1;
    }
    if (fd != -1 && fd == pq_fd && !pq_fd_read && size <= PQ_HEAD) {
        pq_heads++;
        if (pq_short_head) {
            pq_short_head = 0;
            size--;
        }
        return ngx_autocert_read(fd, buf, size);
    }
    if (fd != -1 && fd == pq_fd) {
        if (pq_short_body && pq_fd_read) {
            pq_short_body = 0;
            size--;
        }
        pq_reads++;
        pq_vreads[pq_fd_path] += !pq_fd_read;   /* files read, not calls */
        if (pq_rswap_from != NULL) {
            CHECK(rename(pq_rswap_from, pq_rswap_to) == 0);
            pq_rswap_from = NULL;
            pq_rswaps++;
        }
        pq_fd_read = 1;
    }
    if (fd == chain_fd) {
        chain_reads++;
        if (chain_fault == CHAIN_READ_ERROR) {
            errno = EIO;
            return -1;
        }
        if (chain_fault == CHAIN_SHORT) {
            CHECK(size > 1);
            size--;
        }
    }
    return ngx_autocert_read(fd, buf, size);
}

static int
cache_close(int fd)
{
    int rc = ngx_autocert_close(fd);

    if (fd == chain_fd) {
        CHECK(rc == 0);
        chain_closes++;
        chain_fd = -1;
    }
    if (fd == pq_fd) {
        pq_fd = -1;
    }
    pq_track_close(fd);
    return rc;
}

/* This fixture supplies SNI on every connection; local-IP lookup is unexpected. */
ngx_int_t
ngx_connection_local_sockaddr(ngx_connection_t *c, ngx_str_t *s, ngx_uint_t port)
{
    (void) c; (void) s; (void) port;
    abort();
}

void ngx_debug_point(void) { abort(); }
/* The last message of a log whose log_level lets it through. */
static char last_error[512];
static unsigned log_lines;   /* lines the log_level let through */

void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    va_list  args;
    u_char  *p;

    (void) level; (void) err;
    CHECK(log != NULL);
    log_lines++;
    va_start(args, fmt);
    p = ngx_vslprintf((u_char *) last_error,
                      (u_char *) last_error + sizeof(last_error) - 1, fmt,
                      args);
    va_end(args);
    *p = '\0';
}

/* As nginx: log with the OpenSSL error text and drain the error queue. */
void ngx_ssl_error(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    char *fmt, ...)
{
    (void) err; (void) fmt;
    CHECK(log != NULL);
    log_lines += log->log_level >= level;
    ERR_clear_error();
}

static void *
cache_calloc(size_t size, ngx_log_t *log)
{
    CHECK(log == cycle.log);
    return fail_alloc ? NULL : ngx_calloc(size, log);
}

/* PQC-10c payload faults: the nth call after arming fails, as on allocation
 * failure (a PEM read also queues ERR_R_MALLOC_FAILURE); pq_faults counts
 * the failures injected. fail_pubkey_at instead makes the nth PEM read
 * return its certificate as OpenSSL does when the opportunistic public-key
 * decode fails: parsed, with no decoded key. fail_pool_at fails the nth
 * scratch pool. fail_encode_at fails the nth public-key encoding (the
 * keyless-leaf compare: 1 the leaf's SPKI, 2 the private key's).
 * fail_name_at fails the nth leaf name check as OpenSSL does when an
 * allocation in its SAN decode fails: no match (name_fault_rc, 0 or the -1
 * internal error), ERR_R_MALLOC_FAILURE queued; name_fault_rc 1 is the
 * match OpenSSL 3.5 can report from the subject CN after the SAN decode
 * failed. name_fault_final queues an ASN1 decoding reason instead, a cause no
 * retry can fix. fail_match_at fails the nth key match the same way: no match,
 * ERR_R_MALLOC_FAILURE queued. fail_pnalloc_size fails the next ngx_pnalloc of exactly
 * that many bytes: a snapshot's read buffer, sized by its st_size. */
static unsigned fail_bio_at, fail_sk_at, fail_x509_at, fail_key_at;
static unsigned fail_pubkey_at, fail_pool_at, fail_encode_at, fail_name_at;
static unsigned fail_match_at;
static int name_fault_rc, name_fault_final;
static size_t fail_pnalloc_size;
static unsigned pq_faults;
static int fault_due(unsigned *at);

static void *
cache_pnalloc(ngx_pool_t *pool, size_t size)
{
    if (fail_pnalloc_size != 0 && size == fail_pnalloc_size) {
        fail_pnalloc_size = 0;
        pq_faults++;
        return NULL;
    }
    return ngx_pnalloc(pool, size);
}

/* Only the renewal check's content buffer comes from ngx_alloc(). */
static int fail_content_alloc;

static void *
cache_alloc(size_t size, ngx_log_t *log)
{
    if (fail_content_alloc) {
        fail_content_alloc = 0;
        pq_faults++;
        return NULL;
    }
    return ngx_alloc(size, log);
}

static ngx_pool_t *
cache_pool(size_t size, ngx_log_t *log)
{
    return fail_pool || fault_due(&fail_pool_at)
           ? NULL : ngx_create_pool(size, log);
}

/* sk_X509_new_null stays on the hook below the includes: the OpenSSL macro
 * it replaced cannot be restored, and an unarmed hook is the same call. */
static int
fault_due(unsigned *at)
{
    if (*at == 0 || --*at != 0) {
        return 0;
    }
    pq_faults++;
    return 1;
}

/* When set, a wrapped OpenSSL call that succeeds leaves ENOMEM in errno, so
 * that the next call finds one it did not cause. */
static int stale_errno;

static void
leave_stale(int done)
{
    if (stale_errno && done) {
        errno = ENOMEM;
    }
}

static BIO *
cache_bio_new_mem_buf(const void *buf, int len)
{
    BIO *bio = fault_due(&fail_bio_at) ? NULL : BIO_new_mem_buf(buf, len);

    leave_stale(bio != NULL);
    return bio;
}

static STACK_OF(X509) *
cache_sk_x509_new_null(void)
{
    return fault_due(&fail_sk_at) ? NULL : sk_X509_new_null();
}

/*
 * OpenSSL's allocator, set before its first call. crypto_fail_at fails the nth
 * allocation. OpenSSL 3.5 queues an error for a failed malloc(), but not for a
 * failed realloc(), which leaves errno and nothing else. With crypto_fail_on
 * every realloc() after the nth allocation fails too, so that OpenSSL's second
 * attempt at a private key finds no memory either.
 */
static unsigned crypto_fail_at, crypto_mallocs_failed, crypto_reallocs_failed;
static int crypto_fail_on, crypto_failing;
static unsigned crypto_mallocs_made, crypto_reallocs_made;

static void *
crypto_malloc(size_t size, const char *file, int line)
{
    (void) file;
    (void) line;
    crypto_mallocs_made++;
    if (crypto_fail_at != 0 && --crypto_fail_at == 0) {
        crypto_failing = crypto_fail_on;
        crypto_mallocs_failed++;
        errno = ENOMEM;
        return NULL;
    }
    return malloc(size);
}

static void *
crypto_realloc(void *ptr, size_t size, const char *file, int line)
{
    (void) file;
    (void) line;
    crypto_reallocs_made++;
    if (crypto_failing || (crypto_fail_at != 0 && --crypto_fail_at == 0)) {
        crypto_failing = crypto_fail_on;
        crypto_reallocs_failed++;
        errno = ENOMEM;
        return NULL;
    }
    return realloc(ptr, size);
}

static void
crypto_free(void *ptr, const char *file, int line)
{
    (void) file;
    (void) line;
    free(ptr);
}

/* Only the null provider: no key decoder, so OpenSSL's own opportunistic
 * public-key decode fails and leaves the parsed certificate keyless. */
static OSSL_LIB_CTX *no_decoder_ctx;
static OSSL_PROVIDER *no_decoder_null;

static X509 *
cache_pem_read_bio_x509(BIO *bio, X509 **x, pem_password_cb *cb, void *u)
{
    X509 *cert, *keyless;
    unsigned char *der = NULL;
    const unsigned char *p;
    int len;

    if (fault_due(&fail_x509_at)) {
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
        return NULL;
    }
    if (!fault_due(&fail_pubkey_at)) {
        cert = PEM_read_bio_X509(bio, x, cb, u);
        leave_stale(cert != NULL);
        return cert;
    }
    cert = PEM_read_bio_X509(bio, x, cb, u);
    CHECK(cert != NULL && x == NULL);
    if (no_decoder_ctx == NULL) {
        no_decoder_ctx = OSSL_LIB_CTX_new();
        CHECK(no_decoder_ctx != NULL);
        no_decoder_null = OSSL_PROVIDER_load(no_decoder_ctx, "null");
        CHECK(no_decoder_null != NULL);
    }
    len = i2d_X509(cert, &der);
    CHECK(len > 0);
    p = der;
    keyless = (X509 *) ASN1_item_d2i_ex(NULL, &p, len, ASN1_ITEM_rptr(X509),
                                        no_decoder_ctx, NULL);
    OPENSSL_free(der);
    X509_free(cert);
    CHECK(keyless != NULL && X509_get0_pubkey(keyless) == NULL);
    ERR_clear_error();
    return keyless;
}

static EVP_PKEY *
cache_pem_read_bio_key(BIO *bio, EVP_PKEY **x, pem_password_cb *cb, void *u)
{
    EVP_PKEY *key;

    if (fault_due(&fail_key_at)) {
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
        return NULL;
    }
    key = PEM_read_bio_PrivateKey(bio, x, cb, u);
    leave_stale(key != NULL);
    return key;
}

/* A failed extension decode: found (crit 0), but no memory for it. */
static unsigned fail_ext_at;

static void *
cache_x509_get_ext_d2i(const X509 *x, int nid, int *crit, int *idx)
{
    if (fault_due(&fail_ext_at)) {
        CHECK(crit != NULL);
        *crit = 0;
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
        return NULL;
    }
    return X509_get_ext_d2i(x, nid, crit, idx);
}

/* A failed i2d allocates nothing and leaves *out untouched, as OpenSSL. */
static int
cache_i2d_x509_pubkey(const X509_PUBKEY *a, unsigned char **out)
{
    return fault_due(&fail_encode_at) ? -1 : i2d_X509_PUBKEY(a, out);
}

static int
cache_i2d_pubkey(const EVP_PKEY *a, unsigned char **out)
{
    return fault_due(&fail_encode_at) ? -1 : i2d_PUBKEY(a, out);
}

static int
cache_x509_check_private_key(const X509 *x, const EVP_PKEY *key)
{
    int rc;

    if (fault_due(&fail_match_at)) {
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
        return 0;
    }
    rc = X509_check_private_key(x, key);
    leave_stale(rc == 1);
    return rc;
}

static int
name_fault(void)
{
    if (name_fault_final) {
        ERR_raise(ERR_LIB_ASN1, ASN1_R_INVALID_BMPSTRING_LENGTH);
    } else {
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
    }
    return name_fault_rc;
}

static int
cache_x509_check_host(X509 *x, const char *chk, size_t len,
    unsigned int flags, char **peername)
{
    int rc;

    if (fault_due(&fail_name_at)) {
        return name_fault();
    }
    rc = X509_check_host(x, chk, len, flags, peername);
    leave_stale(rc == 1);
    return rc;
}

static int
cache_x509_check_ip_asc(X509 *x, const char *ip, unsigned int flags)
{
    return fault_due(&fail_name_at)
           ? name_fault() : X509_check_ip_asc(x, ip, flags);
}

/* fail_cmp_time, when set, fails the next comparison of a bound equal to it
 * as X509_cmp_time() does when its own allocation fails: 0, with
 * ERR_R_MALLOC_FAILURE queued. cmp_fault_final queues nothing instead: the
 * 0 of a bound that does not parse. ASN1_TIME_cmp_time_t() allocates
 * nothing, and a unique bound keeps every other comparison real.
 * fail_parse_at fails the nth comparison against time 0 in the same way: the
 * load-time validity parse, the only caller that compares with 0. */
static time_t fail_cmp_time;
static int cmp_fault_final;
static unsigned fail_parse_at;

static int
cache_x509_cmp_time(const ASN1_TIME *ctm, time_t *cmp_time)
{
    int rc;

    if (cmp_time != NULL && *cmp_time == 0 && fault_due(&fail_parse_at)) {
        /* counted by fault_due() */
    } else if (fail_cmp_time == 0
               || ASN1_TIME_cmp_time_t(ctm, fail_cmp_time) != 0)
    {
        rc = X509_cmp_time(ctm, cmp_time);
        leave_stale(rc != 0);
        return rc;
    } else {
        fail_cmp_time = 0;
        pq_faults++;
    }
    if (!cmp_fault_final) {
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
    }
    return 0;
}

/* fail_name_cmp fails the next name comparison as X509_NAME_cmp() does when
 * it cannot encode a name: -2, with an error queued. */
static int fail_name_cmp;

static int
cache_x509_name_cmp(const X509_NAME *a, const X509_NAME *b)
{
    if (!fail_name_cmp) {
        return X509_NAME_cmp(a, b);
    }
    fail_name_cmp = 0;
    ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
    return -2;
}

/*
 * PQC-13a: the ClientHello inputs a bare SSL_new() object cannot carry. Every
 * call is counted. The defaults (not TLS 1.3, nothing shared, no CA list)
 * keep every other case on the classical slots.
 */
static int fake_tls_version;
static const unsigned *fake_sigalgs;      /* rhash << 8 | rsig */
static int fake_nsigalgs;
static STACK_OF(X509_NAME) *fake_cas;
static unsigned fake_version_calls, fake_sigalg_calls, fake_ca_calls;
/* SSL_check_chain() on a bare SSL has no ClientHello to judge; the verdict is
 * set per case and the arguments are recorded. */
#define FAKE_CHAIN_OK \
    (CERT_PKEY_VALID | CERT_PKEY_EE_SIGNATURE | CERT_PKEY_CA_SIGNATURE)
static int fake_chain_rv = FAKE_CHAIN_OK;
static int fake_chain_err;      /* queue an error before the verdict */
static unsigned fake_chain_calls;
static X509 *fake_chain_x;
static EVP_PKEY *fake_chain_pk;
static STACK_OF(X509) *fake_chain_sk;
static int real_client;         /* a real handshake: no fake answers */

static int
cache_check_chain(SSL *ssl, X509 *x, EVP_PKEY *pk, STACK_OF(X509) *chain)
{
    fake_chain_calls++;
    fake_chain_x = x;
    fake_chain_pk = pk;
    fake_chain_sk = chain;
    if (real_client) {
        return SSL_check_chain(ssl, x, pk, chain);
    }
    if (fake_chain_err) {
        ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
    }
    return fake_chain_rv;
}

/* One-shot failure of the next chain install, as an allocation failure. */
static int fail_set1_chain;

static long
cache_set1_chain(SSL *ssl, STACK_OF(X509) *chain)
{
    if (fail_set1_chain) {
        fail_set1_chain = 0;
        return 0;
    }
    return SSL_ctrl(ssl, SSL_CTRL_CHAIN, 1, chain);
}

/* The connections serve.c opens to ask the library about a certificate. */
static unsigned library_checks, fail_ssl_new;

static SSL *
cache_ssl_new(SSL_CTX *ssl_context)
{
    library_checks++;
    if (fail_ssl_new) {
        return NULL;
    }
    return SSL_new(ssl_context);
}

static int
cache_ssl_version(const SSL *ssl)
{
    fake_version_calls++;
    return real_client ? SSL_version(ssl) : fake_tls_version;
}

/* As OpenSSL: the shared count, or 0 for an index past the list. */
static int
cache_shared_sigalgs(SSL *ssl, int idx, int *psign, int *phash,
    int *psignhash, unsigned char *rsig, unsigned char *rhash)
{
    fake_sigalg_calls++;
    if (idx < 0 || idx >= fake_nsigalgs) {
        return 0;
    }
    if (rsig != NULL) {
        *rsig = (unsigned char) (fake_sigalgs[idx] & 0xff);
    }
    if (rhash != NULL) {
        *rhash = (unsigned char) (fake_sigalgs[idx] >> 8);
    }
    return fake_nsigalgs;
}

static const STACK_OF(X509_NAME) *
cache_peer_ca_list(const SSL *ssl)
{
    fake_ca_calls++;
    return fake_cas;
}

/* As OpenSSL: the peer's own signature_algorithms list, NULL for the shared
 * one above. */
static const unsigned *fake_peer_sigalgs;
static int fake_npeer_sigalgs;

static int
cache_sigalgs(SSL *ssl, int idx, int *psign, int *phash, int *psignhash,
    unsigned char *rsig, unsigned char *rhash)
{
    const unsigned *list = fake_peer_sigalgs ? fake_peer_sigalgs : fake_sigalgs;
    int n = fake_peer_sigalgs ? fake_npeer_sigalgs : fake_nsigalgs;

    if (idx < 0 || idx >= n) {
        return 0;
    }
    *rsig = (unsigned char) (list[idx] & 0xff);
    *rhash = (unsigned char) (list[idx] >> 8);
    return n;
}

/* The ClientHello's raw signature_algorithms_cert extension, NULL: absent. */
static const u_char *fake_cert_list;
static size_t fake_cert_list_len;

static int
cache_client_hello_ext(SSL *ssl, unsigned int type, const unsigned char **out,
    size_t *outlen)
{
    if (type != TLSEXT_TYPE_signature_algorithms_cert
        || fake_cert_list == NULL)
    {
        return 0;
    }
    *out = fake_cert_list;
    *outlen = fake_cert_list_len;
    return 1;
}

/* One-shot allocation failure while the signature scheme is read. */
static int fail_signature_info;

static int
cache_signature_info(X509 *x, int *md, int *pk, int *bits, uint32_t *flags)
{
    if (fail_signature_info) {
        fail_signature_info = 0;
        ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
        return 0;
    }
    return X509_get_signature_info(x, md, pk, bits, flags);
}

#define SSL_get_sigalgs cache_sigalgs
#define SSL_client_hello_get0_ext cache_client_hello_ext
#define X509_get_signature_info cache_signature_info
#define SSL_version cache_ssl_version
#define SSL_get_shared_sigalgs cache_shared_sigalgs
#define SSL_get0_peer_CA_list cache_peer_ca_list
#define SSL_check_chain cache_check_chain
#undef SSL_set1_chain                   /* itself a macro over SSL_ctrl() */
#define SSL_set1_chain cache_set1_chain
#define ngx_calloc cache_calloc
#define ngx_create_pool cache_pool
#undef ngx_alloc
#define ngx_alloc cache_alloc
#define ngx_pnalloc cache_pnalloc
#define BIO_new_mem_buf cache_bio_new_mem_buf
#undef sk_X509_new_null
#define sk_X509_new_null cache_sk_x509_new_null
#define PEM_read_bio_X509 cache_pem_read_bio_x509
#define PEM_read_bio_PrivateKey cache_pem_read_bio_key
#define X509_get_ext_d2i cache_x509_get_ext_d2i
#define i2d_X509_PUBKEY cache_i2d_x509_pubkey
#define i2d_PUBKEY cache_i2d_pubkey
#define X509_check_private_key cache_x509_check_private_key
#define X509_check_host cache_x509_check_host
#define X509_check_ip_asc cache_x509_check_ip_asc
#define X509_cmp_time cache_x509_cmp_time
#define X509_NAME_cmp cache_x509_name_cmp
#define ngx_autocert_open_file_path cache_open_file_path
#define ngx_autocert_fstat cache_fstat
#undef ngx_autocert_read
#undef ngx_autocert_close
#define ngx_autocert_read cache_read
#define ngx_autocert_close cache_close
/* Keep the read fault and descriptor probes on the shared PEM reader. */
#include "../../../src/ngx_http_autocert_crypto.c"
#define SSL_new cache_ssl_new
#define X509_cmp_current_time(ctm) cache_x509_cmp_time(ctm, NULL)
/* Exercise strict selection in this private copy of the serve callback. */
#define NGX_AUTOCERT_REQUIRE_STANDALONE_TEST 1
#include "../../../src/ngx_autocert_serve.c"

void
ngx_autocert_metrics_tag_key(EVP_PKEY *key, ngx_uint_t variant)
{
    /* The cache fixture has no metrics location. */
    (void) key;
    (void) variant;
}
_Static_assert(PQ_HEAD == NGX_AUTOCERT_PQ_PREFIX_LEN, "PQ_HEAD is stale");
#undef SSL_new
#undef X509_cmp_current_time
#undef SSL_get_sigalgs
#undef SSL_client_hello_get0_ext
#undef X509_get_signature_info
#undef SSL_version
#undef SSL_get_shared_sigalgs
#undef SSL_get0_peer_CA_list
#undef SSL_check_chain
#undef ngx_autocert_close
#undef ngx_autocert_read
#undef ngx_autocert_fstat
#undef ngx_autocert_open_file_path
#undef ngx_calloc
#undef ngx_create_pool
#undef BIO_new_mem_buf
#undef PEM_read_bio_X509
#undef PEM_read_bio_PrivateKey
#undef i2d_X509_PUBKEY
#undef i2d_PUBKEY
#undef X509_check_host
#undef X509_check_ip_asc
#undef X509_NAME_cmp

static EVP_PKEY *leaf_key;
static X509 *leaf;
static SSL_CTX *ssl_ctx;
static ngx_autocert_serve_ctx_t ctx;
static ngx_autocert_serve_vhost_t vhost = { .serve = &ctx };
static char root[] = "/tmp/ac-worker-cache-XXXXXX";

static ngx_str_t
str(const char *s)
{
    ngx_str_t value = { strlen(s), (u_char *) s };
    return value;
}

static void
pad_chain(FILE *file)
{
    long length = ftell(file);

    CHECK(length > 0 && length < 2048);
    while (length++ < 2048) {
        CHECK(fputc('\n', file) != EOF);
    }
}

static void
write_leaf_cert(const char *host, X509 *cert)
{
    char path[512];
    FILE *file;
    snprintf(path, sizeof(path), "%s/%s", root, host);
    CHECK(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/%s/fullchain.pem", root, host);
    file = fopen(path, "w");
    CHECK(file != NULL && PEM_write_X509(file, cert) == 1);
    pad_chain(file);
    CHECK(fclose(file) == 0);
    snprintf(path, sizeof(path), "%s/%s/privkey.pem", root, host);
    file = fopen(path, "w");
    CHECK(file != NULL);
    CHECK(PEM_write_PrivateKey(file, leaf_key, NULL, NULL, 0, NULL, NULL) == 1);
    CHECK(fchmod(fileno(file), 0600) == 0);
    CHECK(fclose(file) == 0);
}

static void
write_leaf(const char *host)
{
    write_leaf_cert(host, leaf);
}

/* `leaf` with `san` as its only SAN. */
static X509 *
leaf_with_san(const char *san)
{
    X509 *cert = X509_dup(leaf);
    X509_EXTENSION *ext;
    int i;

    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    CHECK(cert != NULL && ext != NULL);
    i = X509_get_ext_by_NID(cert, NID_subject_alt_name, -1);
    CHECK(i >= 0);
    X509_EXTENSION_free(X509_delete_ext(cert, i));
    CHECK(X509_add_ext(cert, ext, -1) == 1);
    X509_EXTENSION_free(ext);
    CHECK(X509_sign(cert, leaf_key, EVP_sha256()) > 0);
    return cert;
}

/* When set, serve() builds its SSL from this context instead of ssl_ctx. */
static SSL_CTX *serve_ctx;

/* A handshake up to the certificate callback, whose verdict must be `rc`. */
static SSL *
serve_rc(const char *host, int rc)
{
    ngx_connection_t connection;
    SSL *ssl = SSL_new(serve_ctx != NULL ? serve_ctx : ssl_ctx);
    CHECK(ssl != NULL && SSL_set_tlsext_host_name(ssl, host) == 1);
    ngx_memzero(&connection, sizeof(connection));
    connection.log = &connection_log;
    CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, &connection) == 1);
    if (ngx_autocert_sigalgs_conn_index != -1) {
        int alert = 0;

        CHECK(ngx_http_autocert_record_client_hello(ssl, &alert, NULL)
              == SSL_CLIENT_HELLO_SUCCESS);
    }
    CHECK(ngx_http_autocert_cert_cb(ssl, &vhost) == rc);
    CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, NULL) == 1);
    return ssl;
}

static SSL *
serve(const char *host, int installed)
{
    SSL *ssl = serve_rc(host, 1);

    CHECK((SSL_get_certificate(ssl) != NULL) == installed);
    return ssl;
}

static void
remove_leaf(const char *host)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s/fullchain.pem", root, host);
    if (unlink(path) != 0) {
        CHECK(errno == ENOENT); /* the missing-file refresh control */
    }
    snprintf(path, sizeof(path), "%s/%s/privkey.pem", root, host);
    CHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/%s", root, host);
    CHECK(rmdir(path) == 0);
}

static ngx_autocert_cert_t *
lookup(const char *host)
{
    ngx_str_t name = str(host);
    return (ngx_autocert_cert_t *) ngx_str_rbtree_lookup(
        &ngx_autocert_cache_rbtree, &name,
        ngx_crc32_short(name.data, name.len));
}

/* The serving key: an unreadable owner is transient, never a reissue. */
static void
check_key_owner(const char *host)
{
    char         path[512];
    ngx_str_t    pem;
    ngx_pool_t  *pool;

    pool = ngx_create_pool(4096, cycle.log);
    CHECK(pool != NULL);
    snprintf(path, sizeof(path), "%s/%s/privkey.pem", root, host);

    owner_fault = NGX_ERROR;
    CHECK(ngx_http_autocert_read_key(pool, path, &pem, cycle.log)
          == NGX_ERROR);
    CHECK(ngx_http_autocert_key_pairs_with(path, leaf, pool, cycle.log)
          == NGX_ERROR);
    /* A handshake refuses the pair all the same. */
    SSL_free(serve(host, 0));

    owner_fault = NGX_DECLINED;
    CHECK(ngx_http_autocert_read_key(pool, path, &pem, cycle.log)
          == NGX_ABORT);
    CHECK(ngx_http_autocert_key_pairs_with(path, leaf, pool, cycle.log)
          == NGX_ABORT);
    ngx_cached_time->sec += 1;
    SSL_free(serve(host, 0));

    owner_fault = NGX_OK;
    CHECK(ngx_http_autocert_key_pairs_with(path, leaf, pool, cycle.log)
          == NGX_OK);
    ngx_cached_time->sec += 1;
    SSL_free(serve(host, 1));

    CHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/%s/fullchain.pem", root, host);
    CHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/%s", root, host);
    CHECK(rmdir(path) == 0);

    ngx_destroy_pool(pool);
    puts("PASS serving key owner: unreadable, foreign, own, handshake");
}

static void
check_chain_reload(ngx_autocert_cert_t *cert, ngx_int_t expected,
    unsigned reads)
{
    ngx_str_t name = str("config.example.com");
    ngx_autocert_slot_t *slot = &cert->slots[0];
    ngx_autocert_slot_t previous = *slot;
    ngx_int_t rc;

    chain_opens = chain_stats = chain_reads = chain_closes = 0;
    track_chain = 1;
    rc = ngx_http_autocert_cache_reload(cert, 0, &name, &name, &ctx,
                                       &connection_log);
    track_chain = 0;
    CHECK(rc == expected);
    if (chain_opens != 1) {
        fprintf(stderr, "fullchain opens: expected 1, got %u\n", chain_opens);
    }
    CHECK(chain_opens == 1 && chain_stats == 1);
    CHECK(chain_reads == reads);
    CHECK(chain_closes == 1 && chain_fd == -1);
    if (expected == NGX_ERROR || reads == 0) {
        CHECK(slot->cert == previous.cert && slot->key == previous.key
              && slot->chain == previous.chain && slot->uniq == previous.uniq
              && slot->size == previous.size && slot->mtime == previous.mtime);
    }
}

static void
check_chain_replacement(ngx_autocert_cert_t *cert)
{
    ngx_autocert_slot_t *slot = &cert->slots[0];
    X509 *renewed = X509_dup(leaf);
    struct stat old_st, new_st;
    struct timespec times[2];
    char path[512], stage[512];
    FILE *file;

    check_chain_reload(cert, NGX_OK, 0); /* unchanged: no read */
    snprintf(path, sizeof(path), "%s/config.example.com/fullchain.pem", root);
    snprintf(stage, sizeof(stage), "%s/config.example.com/fullchain.new", root);
    CHECK(stat(path, &old_st) == 0);
    CHECK(renewed != NULL && ASN1_INTEGER_set(X509_get_serialNumber(renewed),
                                             8) == 1);
    CHECK(X509_sign(renewed, leaf_key, EVP_sha256()) > 0);
    file = fopen(stage, "w");
    CHECK(file != NULL && PEM_write_X509(file, renewed) == 1);
    pad_chain(file);
    CHECK(fclose(file) == 0);
    times[0] = old_st.st_atim;
    times[1] = old_st.st_mtim;
    CHECK(utimensat(AT_FDCWD, stage, times, 0) == 0);
    CHECK(rename(stage, path) == 0 && stat(path, &new_st) == 0);
    CHECK(new_st.st_ino != old_st.st_ino && new_st.st_mtime == old_st.st_mtime
          && new_st.st_size == old_st.st_size);

    chain_fault = CHAIN_STAT_ERROR;
    check_chain_reload(cert, NGX_ERROR, 0);
    chain_fault = CHAIN_OK;
    fail_pool = 1;
    check_chain_reload(cert, NGX_ERROR, 0);
    fail_pool = 0;
    chain_fault = CHAIN_SHORT;
    check_chain_reload(cert, NGX_ERROR, 1);
    chain_fault = CHAIN_READ_ERROR;
    check_chain_reload(cert, NGX_ERROR, 1);
    chain_fault = CHAIN_OK;
    check_chain_reload(cert, NGX_OK, 1);
    CHECK(X509_cmp(slot->cert, renewed) == 0);
    CHECK(slot->uniq == new_st.st_ino && slot->size == new_st.st_size
          && slot->mtime == new_st.st_mtime);
    check_chain_reload(cert, NGX_OK, 0);

    /* Rewritten in place within one second: same inode, size and mtime
     * second. Only the finer times tell the two writes apart. */
    CHECK(stat(path, &old_st) == 0);
    times[0] = old_st.st_atim;
    times[1] = old_st.st_mtim;
    times[1].tv_nsec = (times[1].tv_nsec + 1) % 1000000000;
    usleep(20000);                  /* past a coarse change-time tick */
    file = fopen(path, "r+");
    CHECK(file != NULL && PEM_write_X509(file, leaf) == 1);
    CHECK(fclose(file) == 0);
    CHECK(utimensat(AT_FDCWD, path, times, 0) == 0);
    CHECK(stat(path, &new_st) == 0);
    CHECK(new_st.st_ino == old_st.st_ino && new_st.st_size == old_st.st_size
          && new_st.st_mtime == old_st.st_mtime);
    check_chain_reload(cert, NGX_OK, 1);
    CHECK(X509_cmp(slot->cert, leaf) == 0);
    check_chain_reload(cert, NGX_OK, 0);
    X509_free(renewed);
    puts("PASS fullchain replacement, stat/pool/short-read/EIO, close and cache retention");
}

/* A leaf whose public key did not decode is reported as that, or as out of
 * memory; only a key that differs is a mismatch. The cached pair stays. */
static void
check_keyless_leaf(ngx_autocert_cert_t *cert)
{
    static const struct {
        const char  *want;
        unsigned     keyless;
        unsigned     encode;       /* fail_encode_at */
        int          other_key;
    } cases[] = {
        { "leaf public key could not be decoded for", 1, 0, 0 },
        { "out of memory for", 1, 1, 0 },
        { "key/cert mismatch for", 1, 0, 1 },
        { "key/cert mismatch for", 0, 0, 1 },
    };
    char path[512], saved[512];
    struct stat st;
    struct timespec times[2];
    EVP_PKEY *other = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    FILE *file;
    unsigned i;

    snprintf(path, sizeof(path), "%s/config.example.com/privkey.pem", root);
    snprintf(saved, sizeof(saved), "%s/config.example.com/saved", root);
    CHECK(other != NULL && rename(path, saved) == 0);
    connection_log.log_level = NGX_LOG_ERR;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        file = fopen(path, "w");
        CHECK(file != NULL && fchmod(fileno(file), 0600) == 0);
        CHECK(PEM_write_PrivateKey(file,
                                   cases[i].other_key ? other : leaf_key,
                                   NULL, NULL, 0, NULL, NULL) == 1);
        CHECK(fclose(file) == 0);

        /* the chain must look changed to be read again */
        snprintf(saved, sizeof(saved), "%s/config.example.com/fullchain.pem",
                 root);
        CHECK(stat(saved, &st) == 0);
        times[0] = st.st_atim;
        times[1] = st.st_mtim;
        times[1].tv_sec++;
        CHECK(utimensat(AT_FDCWD, saved, times, 0) == 0);

        cert->logged[0].at = 0;     /* each case is its own first line */
        fail_pubkey_at = cases[i].keyless;
        fail_encode_at = cases[i].encode;
        last_error[0] = '\0';
        check_chain_reload(cert, NGX_ERROR, 1);
        CHECK(fail_pubkey_at == 0 && fail_encode_at == 0);
        CHECK(ERR_peek_error() == 0);
        if (strstr(last_error, cases[i].want) == NULL) {
            fprintf(stderr, "keyless case %u logged: %s\n", i, last_error);
        }
        CHECK(strstr(last_error, cases[i].want) != NULL);
    }

    connection_log.log_level = 0;
    snprintf(saved, sizeof(saved), "%s/config.example.com/saved", root);
    CHECK(rename(saved, path) == 0);
    check_chain_reload(cert, NGX_OK, 1);
    EVP_PKEY_free(other);
    puts("PASS keyless leaf: decode failure and out of memory are not a "
         "mismatch");
}

/* Running out of memory while a validity bound is read fails the load: the
 * last good pair stays with its own bounds, nothing is queued and the next
 * reload installs the new pair and bounds. */
static void
check_validity_parse_oom(ngx_autocert_cert_t *cert)
{
    char path[512];
    FILE *file;
    X509 *renewed = X509_dup(leaf), *old;
    ngx_autocert_slot_t *slot = &cert->slots[0];
    time_t not_before = slot->not_before, not_after = slot->not_after;
    unsigned nth;

    snprintf(path, sizeof(path), "%s/config.example.com/fullchain.pem", root);
    CHECK(renewed != NULL);
    CHECK(X509_gmtime_adj(X509_getm_notBefore(renewed), -3600) != NULL);
    CHECK(X509_gmtime_adj(X509_getm_notAfter(renewed), 2 * 86400) != NULL);
    CHECK(X509_sign(renewed, leaf_key, EVP_sha256()) > 0);
    CHECK(unlink(path) == 0);           /* a new inode, so it is read */
    file = fopen(path, "w");
    CHECK(file != NULL && PEM_write_X509(file, renewed) == 1);
    CHECK(fclose(file) == 0);
    old = slot->cert;
    ERR_clear_error();

    for (nth = 1; nth <= 4; nth++) {    /* both bounds: the leaf, its path */
        pq_faults = 0;
        fail_parse_at = nth;
        check_chain_reload(cert, NGX_ERROR, 1);
        CHECK(pq_faults == 1 && fail_parse_at == 0 && ERR_peek_error() == 0);
        CHECK(slot->cert == old);
        CHECK(slot->not_before == not_before && slot->not_after == not_after);
        CHECK(ngx_autocert_cache_serving(cert, &ctx, ngx_time()) == 1);
    }
    pq_faults = 0;

    check_chain_reload(cert, NGX_OK, 1);
    CHECK(X509_cmp(slot->cert, renewed) == 0);
    CHECK(slot->not_before < not_before && slot->not_after > not_after);
    SSL_free(serve("config.example.com", 1));

    usleep(20000);                      /* past a coarse change-time tick */
    file = fopen(path, "w");
    CHECK(file != NULL && PEM_write_X509(file, leaf) == 1);
    CHECK(fclose(file) == 0);
    check_chain_reload(cert, NGX_OK, 1);
    CHECK(X509_cmp(slot->cert, leaf) == 0);
    X509_free(renewed);
    puts("PASS validity parse out of memory: failed load, last good kept");
}

/* A FIFO or directory in place of the chain or key is refused at once and the
 * cached pair stays; alarm() ends a blocked open. The mtime step makes the
 * regular chain look changed, so that the key is opened too. */
static void
check_not_regular(ngx_autocert_cert_t *cert)
{
    char chain[512], key[512], saved[512];
    struct stat st;
    struct timespec times[2];

    snprintf(chain, sizeof(chain), "%s/config.example.com/fullchain.pem", root);
    snprintf(key, sizeof(key), "%s/config.example.com/privkey.pem", root);
    snprintf(saved, sizeof(saved), "%s/config.example.com/saved", root);

    CHECK(rename(chain, saved) == 0 && mkfifo(chain, 0600) == 0);
    alarm(20);
    check_chain_reload(cert, NGX_ERROR, 0);
    alarm(0);
    CHECK(unlink(chain) == 0 && mkdir(chain, 0700) == 0);
    check_chain_reload(cert, NGX_ERROR, 0);
    CHECK(rmdir(chain) == 0 && rename(saved, chain) == 0);

    CHECK(stat(chain, &st) == 0);
    times[0] = st.st_atim;
    times[1] = st.st_mtim;
    times[1].tv_sec++;
    CHECK(utimensat(AT_FDCWD, chain, times, 0) == 0);
    CHECK(rename(key, saved) == 0 && mkfifo(key, 0600) == 0);
    alarm(20);
    check_chain_reload(cert, NGX_ERROR, 1);
    alarm(0);
    CHECK(unlink(key) == 0 && rename(saved, key) == 0);

    check_chain_reload(cert, NGX_OK, 1);
    puts("PASS fullchain and key: FIFO and directory refused without blocking");
}

/*
 * A PQ snapshot file .pqc/<segment>/<file> whose header names
 * `variant` and whose self-signed ML-DSA leaf carries `san` (a SAN list
 * after its first "DNS:"); it expires at `not_after`, or in a day when 0.
 */
/* write_pq_file() knobs, reset after each file: a notBefore (0: a minute
 * ago), a chain whose PEM start line is broken, pq_intermediate: 1 adds
 * one real intermediate after the leaf, 2 also a malformed one after it,
 * 3 one whose BEGIN line is damaged, 4 the same with a real one after it,
 * 5 a real one with blank lines around it, the last without a newline,
 * and pq_other_key: the key block holds another key of the algorithm. */
static time_t pq_not_before;
static int pq_bad_chain;
static int pq_intermediate;
static int pq_other_key;
/* PQC-13a: the leaf's issuer CN, and the intermediate's (else the leaf's
 * issuer, its empty subject when pq_issuer is unset too). */
static const char *pq_issuer;
static const char *pq_inter_issuer;
/* PQC-11a: the header's not_before / not_after lines (else "x"); also a
 * file-mode knob, 0 = 0600. */
static const char *pq_hdr_nb;
static const char *pq_hdr_na;
static mode_t pq_file_mode;
/* The chain_not_after line (else the not_after one), the generation id (else
 * a random one), and an authority key identifier in the leaf. */
static const char *pq_hdr_chain;
static const char *pq_generation;
static const char *pq_validator, *pq_challenge, *pq_authz;
static int pq_v3;
static int pq_aki;
/* The leaf's Key Usage, the key that signs it (else its own) and the header's
 * trust and proof lines (else "x"). */
static const char *pq_key_usage;
static EVP_PKEY *pq_signer;
static const char *pq_hdr_trust;
static const char *pq_hdr_proof;
/* The algorithm of the leaf and key (else ML-DSA-65), and the header's (else
 * that of the key). */
static const char *pq_key_alg;
static const char *pq_hdr_alg;
/* Not reset: files are version 1, without those two lines. */
static int pq_v1;
/* The leaf's signature algorithm is one no library knows. Needs an EC
 * pq_signer, and an issuer name other than the subject. */
static int pq_refused;

/* `cert`, signed with ecdsa-with-SHA256, under the signature algorithm `oid`,
 * a DER object identifier of the same length. */
static X509 *
signature_oid(X509 *cert, const u_char oid[10])
{
    static const u_char ecdsa[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
                                    0x04, 0x03, 0x02 };
    const u_char *in;
    u_char *der = NULL;
    int i, len, changed = 0;

    len = i2d_X509(cert, &der);
    CHECK(len > 0);
    X509_free(cert);
    for (i = 0; i + (int) sizeof(ecdsa) <= len; i++) {
        if (memcmp(der + i, ecdsa, sizeof(ecdsa)) == 0) {
            memcpy(der + i, oid, sizeof(ecdsa));
            changed++;
        }
    }
    CHECK(changed == 2);    /* inside and outside the signed part */
    in = der;
    cert = d2i_X509(NULL, &in, len);
    CHECK(cert != NULL);
    OPENSSL_free(der);
    return cert;
}

/* `cert` under a signature algorithm no library knows (2.999.1.1.1.1.1.1), as
 * an MTC proof is to OpenSSL 3.5. */
static X509 *
unknown_signature(X509 *cert)
{
    static const u_char unknown[] = { 0x06, 0x08, 0x88, 0x37, 0x01, 0x01, 0x01,
                                      0x01, 0x01, 0x01 };

    return signature_oid(cert, unknown);
}

static void
pq_set_issuer(X509 *cert, const char *cn)
{
    X509_NAME *name = X509_NAME_new();

    CHECK(name != NULL);
    CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                     (const u_char *) cn, -1, -1, 0) == 1);
    CHECK(X509_set_issuer_name(cert, name) == 1);
    X509_NAME_free(name);
}

static void
write_pq_file(const char *segment, const char *file_name, const char *variant,
    const char *identifier, const char *san, time_t not_after)
{
    static const char *const fields[] = { "profile", "challenge",
        "authorization", "directory_sha256", "order_sha256",
        "certificate_url_sha256", "not_before", "not_after", "trust", "proof",
        "anchor_sha256", "landmarks_sha256", "subtrees_sha256" };
    const char *alg = pq_key_alg != NULL ? pq_key_alg : "ML-DSA-65";
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, alg);
    X509 *cert = X509_new(), *inter;
    X509_EXTENSION *ext;
    BIO *chain = BIO_new(BIO_s_mem()), *pem = BIO_new(BIO_s_mem());
    char *chain_data, *key_data, path[512], stage[520], names[300];
    u_char id[NGX_AUTOCERT_PQ_GENERATION_LEN / 2];
    long chain_len, key_len, inter_at;
    unsigned i;
    FILE *file;

    CHECK(key != NULL && cert != NULL && chain != NULL && pem != NULL);
    CHECK(X509_set_version(cert, 2) == 1);
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(cert), 9) == 1);
    CHECK(pq_not_before != 0
          ? ASN1_TIME_set(X509_getm_notBefore(cert), pq_not_before) != NULL
          : X509_gmtime_adj(X509_getm_notBefore(cert), -60) != NULL);
    CHECK(not_after != 0
          ? ASN1_TIME_set(X509_getm_notAfter(cert), not_after) != NULL
          : X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != NULL);
    CHECK(X509_set_pubkey(cert, key) == 1);
    CHECK(X509_set_issuer_name(cert, X509_get_subject_name(cert)) == 1);
    if (pq_issuer != NULL) {
        pq_set_issuer(cert, pq_issuer);
    }
    snprintf(names, sizeof(names), "DNS:%s", san);
    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, names);
    CHECK(ext != NULL && X509_add_ext(cert, ext, -1) == 1);
    X509_EXTENSION_free(ext);
    if (pq_aki) {
        AUTHORITY_KEYID *aki = AUTHORITY_KEYID_new();

        CHECK(aki != NULL && (aki->keyid = ASN1_OCTET_STRING_new()) != NULL);
        CHECK(ASN1_OCTET_STRING_set(aki->keyid, (const u_char *) "issuer", 6)
              == 1);
        CHECK(X509_add1_ext_i2d(cert, NID_authority_key_identifier, aki, 0,
                                X509V3_ADD_DEFAULT) == 1);
        AUTHORITY_KEYID_free(aki);
    }
    if (pq_key_usage != NULL) {
        ext = X509V3_EXT_conf_nid(NULL, NULL, NID_key_usage, pq_key_usage);
        CHECK(ext != NULL && X509_add_ext(cert, ext, -1) == 1);
        X509_EXTENSION_free(ext);
    }
    CHECK(X509_sign(cert, pq_signer != NULL ? pq_signer : key,
                    pq_signer != NULL && EVP_PKEY_is_a(pq_signer, "EC")
                    ? EVP_sha256() : NULL) > 0);
    if (pq_refused) {
        cert = unknown_signature(cert);
    }
    CHECK(PEM_write_bio_X509(chain, cert) == 1);
    if (pq_intermediate != 0) {     /* a distinct certificate, serial 10 */
        inter = X509_dup(cert);
        CHECK(inter != NULL);
        CHECK(ASN1_INTEGER_set(X509_get_serialNumber(inter), 10) == 1);
        if (pq_inter_issuer != NULL) {
            pq_set_issuer(inter, pq_inter_issuer);
        }
        CHECK(X509_sign(inter, key, NULL) > 0);
        if (pq_intermediate == 5) {
            CHECK(BIO_puts(chain, "\n") > 0);
        }
        inter_at = BIO_get_mem_data(chain, &chain_data);
        CHECK(PEM_write_bio_X509(chain, inter) == 1);
        if (pq_intermediate == 3 || pq_intermediate == 4) {
            CHECK(BIO_get_mem_data(chain, &chain_data) > inter_at);
            chain_data[inter_at] = 'X';         /* "X----BEGIN" */
        }
        if (pq_intermediate == 4) {
            CHECK(PEM_write_bio_X509(chain, inter) == 1);
        }
        if (pq_intermediate == 5) {
            CHECK(BIO_puts(chain, "\n \t\r\n\n ") > 0);
        }
        X509_free(inter);
    }
    if (pq_intermediate == 2) {     /* PEM framing, not a certificate */
        CHECK(BIO_puts(chain, "-----BEGIN CERTIFICATE-----\nAAAA\n"
                       "-----END CERTIFICATE-----\n") > 0);
    }
    if (pq_other_key) {
        EVP_PKEY_free(key);
        key = EVP_PKEY_Q_keygen(NULL, NULL, alg);
        CHECK(key != NULL);
    }
    CHECK(PEM_write_bio_PrivateKey(pem, key, NULL, NULL, 0, NULL, NULL) == 1);
    chain_len = BIO_get_mem_data(chain, &chain_data);
    key_len = BIO_get_mem_data(pem, &key_data);
    CHECK(chain_len > 0 && key_len > 0);
    snprintf(path, sizeof(path), "%s/.pqc", root);
    CHECK(mkdir(path, 0700) == 0 || errno == EEXIST);
    snprintf(path, sizeof(path), "%s/.pqc/%s", root, segment);
    CHECK(mkdir(path, 0700) == 0 || errno == EEXIST);
    /* Published like the order writer: a new inode renamed into place. */
    snprintf(path, sizeof(path), "%s/.pqc/%s/%s", root, segment, file_name);
    snprintf(stage, sizeof(stage), "%s.new", path);
    file = fopen(stage, "w");
    CHECK(file != NULL
          && fchmod(fileno(file), pq_file_mode ? pq_file_mode : 0600) == 0);
    if (pq_v1) {
        fprintf(file, "autocert-pq 1\n");
    } else if (pq_generation != NULL) {
        fprintf(file, "autocert-pq %d\ngeneration=%s\n", pq_v3 ? 3 : 2,
                pq_generation);
    } else {
        CHECK(RAND_bytes(id, sizeof(id)) == 1);
        fprintf(file, "autocert-pq %d\ngeneration=", pq_v3 ? 3 : 2);
        for (i = 0; i < sizeof(id); i++) {
            fprintf(file, "%02x", id[i]);
        }
        fprintf(file, "\n");
    }
    fprintf(file, "variant=%s\nalgorithm=%s\nidentifier=%s\n",
            variant, pq_hdr_alg != NULL ? pq_hdr_alg : alg, identifier);
    for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        fprintf(file, "%s=%s\n", fields[i],
                strcmp(fields[i], "not_before") == 0 && pq_hdr_nb != NULL
                ? pq_hdr_nb
                : strcmp(fields[i], "not_after") == 0 && pq_hdr_na != NULL
                ? pq_hdr_na
                : strcmp(fields[i], "trust") == 0 && pq_hdr_trust != NULL
                ? pq_hdr_trust
                : strcmp(fields[i], "proof") == 0 && pq_hdr_proof != NULL
                ? pq_hdr_proof
                : strcmp(fields[i], "challenge") == 0 && pq_challenge != NULL
                ? pq_challenge
                : strcmp(fields[i], "authorization") == 0 && pq_authz != NULL
                ? pq_authz : "x");
    }
    fprintf(file, "chain_bytes=%ld\nkey_bytes=%ld\n", chain_len, key_len);
    if (!pq_v1) {
        fprintf(file, "chain_not_after=%s\n",
                pq_hdr_chain != NULL ? pq_hdr_chain
                : pq_hdr_na != NULL ? pq_hdr_na : "x");
    }
    if (pq_validator != NULL) {
        fprintf(file, "validator=%s\n", pq_validator);
    }
    fprintf(file, "\n");
    if (pq_bad_chain) {             /* "X----BEGIN": no PEM start line */
        CHECK(fputc('X', file) != EOF);
        CHECK(fwrite(chain_data + 1, 1, chain_len - 1, file)
              == (size_t) chain_len - 1);
    } else {
        CHECK(fwrite(chain_data, 1, chain_len, file) == (size_t) chain_len);
    }
    CHECK(fwrite(key_data, 1, key_len, file) == (size_t) key_len);
    CHECK(fclose(file) == 0);
    CHECK(rename(stage, path) == 0);
    BIO_free(chain);
    BIO_free(pem);
    X509_free(cert);
    EVP_PKEY_free(key);
    pq_not_before = 0;
    pq_bad_chain = 0;
    pq_intermediate = 0;
    pq_other_key = 0;
    pq_issuer = NULL;
    pq_inter_issuer = NULL;
    pq_hdr_nb = NULL;
    pq_hdr_na = NULL;
    pq_hdr_chain = NULL;
    pq_generation = NULL;
    pq_validator = pq_challenge = pq_authz = NULL;
    pq_v3 = 0;
    pq_aki = 0;
    pq_key_usage = NULL;
    pq_signer = NULL;
    pq_hdr_trust = NULL;
    pq_hdr_proof = NULL;
    pq_key_alg = NULL;
    pq_hdr_alg = NULL;
    pq_file_mode = 0;
    pq_refused = 0;
}

static void
write_pq_snapshot(const char *segment, const char *identifier, const char *san)
{
    write_pq_file(segment, "standalone", "standalone", identifier, san, 0);
}

/* Set the standalone snapshot's mtime to `mtim`, nanoseconds included. */
static void
set_pq_mtim(const char *segment, const struct timespec *mtim)
{
    char path[512];
    struct timespec times[2];

    times[0] = times[1] = *mtim;
    snprintf(path, sizeof(path), "%s/.pqc/%s/standalone", root, segment);
    CHECK(utimensat(AT_FDCWD, path, times, 0) == 0);
}

/* Give the snapshot a distinct mtime, so its file triple changes. */
static void
set_pq_mtime(const char *segment, time_t mtime)
{
    struct timespec mtim = { mtime, 0 };

    set_pq_mtim(segment, &mtim);
}

static void
remove_pq_snapshot(const char *segment)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/.pqc/%s/standalone", root, segment);
    CHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/.pqc/%s", root, segment);
    CHECK(rmdir(path) == 0);
}

/*
 * A PQ cold load pays one extra unit only where it leaves other names what the
 * classical batch alone would: from the general pool, or in an idle window the
 * batch closes anyway. It never makes a classical refresh lose the retry
 * reserve, and a policy-off server never pays for it.
 */
static void
check_pq_admit(void)
{
    ngx_autocert_serve_vhost_t pq_vhost = { .serve = &ctx, .pq_load = 1 };
    ngx_autocert_cert_t first, deferred, late, fresh;
    ngx_uint_t pq;

    ngx_memzero(&first, sizeof(first));
    ngx_memzero(&deferred, sizeof(deferred));
    ngx_memzero(&late, sizeof(late));
    ngx_memzero(&fresh, sizeof(fresh));
    deferred.deferred = 1;
    /* limit 2, one slot: reserve 1, general 1 == batch. */
    ctx.load_limit = 2;
    CHECK(ngx_autocert_cache_admit(&first, &vhost, &ctx, 1, &pq) == 1 && !pq);
    CHECK(ngx_autocert_cache_admit(&deferred, &pq_vhost, &ctx, 1, &pq) == 1);
    CHECK(!pq && !deferred.pq_checked);      /* classical refresh, PQ owed */
    CHECK(ngx_autocert_cache_admit(&late, &pq_vhost, &ctx, 1, &pq) == 0);
    /* A fresh PQ name first in an idle window leaves the reserve alone... */
    CHECK(ngx_autocert_cache_admit(&fresh, &pq_vhost, &ctx, 2, &pq) == 1);
    CHECK(!pq && ngx_autocert_cache_loadcap.spent_res == 0);
    /* ...so a name deferred last window still refreshes from it. */
    CHECK(ngx_autocert_cache_admit(&deferred, &vhost, &ctx, 2, &pq) == 1);
    CHECK(ngx_autocert_cache_admit(&first, &vhost, &ctx, 2, &pq) == 0);
    /* limit 1, one slot: no reserve; the idle window pays the PQ unit. */
    ctx.load_limit = 1;
    CHECK(ngx_autocert_cache_admit(&fresh, &pq_vhost, &ctx, 3, &pq) == 1 && pq);
    CHECK(ngx_autocert_cache_admit(&deferred, &vhost, &ctx, 3, &pq) == 0);
    /* limit 2, two slots: the batch alone closes the window too. */
    ctx.load_limit = 2;
    ctx.slot_count = 2;
    CHECK(ngx_autocert_cache_admit(&fresh, &pq_vhost, &ctx, 4, &pq) == 1 && pq);
    CHECK(ngx_autocert_cache_admit(&deferred, &vhost, &ctx, 4, &pq) == 0);
    ctx.slot_count = 1;
    ctx.load_limit = 64;
    CHECK(ngx_autocert_cache_admit(&late, &pq_vhost, &ctx, 5, &pq) == 1 && pq);
    CHECK(ngx_autocert_cache_loadcap.spent == 2);
    CHECK(ngx_autocert_cache_admit(&late, &vhost, &ctx, 5, &pq) == 1 && !pq);
    late.pq_checked = 1;
    CHECK(ngx_autocert_cache_admit(&late, &pq_vhost, &ctx, 5, &pq) == 1 && !pq);
    ctx.load_limit = 0;
    puts("PASS PQ admit: classical refresh keeps its reserve, PQ unit general-only");
}

static int pq_supported(const char *check);

/* Write "expiry.example.com" with a leaf valid 90 days and `chain` as its
 * chain_not_after, and return what the renewal check reads. */
static ngx_int_t
pq_expiry(const char *chain, time_t *nb, time_t *na)
{
    ngx_str_t  rt = { strlen(root), (u_char *) root };
    ngx_str_t  seg = ngx_string("expiry.example.com");

    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-03-17T16:22:44Z";
    pq_hdr_chain = chain;
    write_pq_snapshot("expiry.example.com", "expiry.example.com",
                      "expiry.example.com");
    return ngx_autocert_pq_snapshot_validity(&rt, &seg, nb, na, NULL, NULL,
                                           cycle.log);
}

static void
check_pq_snapshot_provenance(void)
{
    static const struct {
        const char *label, *validator, *challenge, *authz;
        int version;
        ngx_int_t rc;
        ngx_uint_t proven;
    } cases[] = {
        { "v1", NULL, "tls-alpn-01", "fresh", 1, NGX_OK, 0 },
        { "v2", NULL, "tls-alpn-01", "fresh", 2, NGX_OK, 0 },
        { "v2 extra field", "pq-tls-alpn-01", "tls-alpn-01", "fresh", 2,
          NGX_DECLINED, 0 },
        { "v3 exact proof", "pq-tls-alpn-01", "tls-alpn-01", "fresh", 3,
          NGX_OK, 1 },
        { "v3 altered validator", "pq-tls-alpn-01x", "tls-alpn-01", "fresh",
          3, NGX_OK, 0 },
        { "v3 different challenge", "pq-tls-alpn-01", "http-01", "fresh", 3,
          NGX_OK, 0 },
        { "v3 reused authorization", "pq-tls-alpn-01", "tls-alpn-01", "reused",
          3, NGX_OK, 0 },
        { "v3 unknown authorization", "pq-tls-alpn-01", "tls-alpn-01",
          "unknown", 3, NGX_OK, 0 },
        { "v3 missing field", NULL, "tls-alpn-01", "fresh", 3, NGX_DECLINED, 0 },
    };
    ngx_str_t  rt = str(root), seg = ngx_string("provenance.example.com");
    ngx_uint_t i, proven, saved = ngx_worker;
    time_t     nb, na;
    ngx_int_t  rc;

    if (!pq_supported("PQ snapshot provenance")) {
        return;
    }

    /* Only worker 0 cross-checks these synthetic dates against the leaf. */
    ngx_worker = 1;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_step = cases[i].label;
        pq_v1 = cases[i].version == 1;
        pq_v3 = cases[i].version == 3;
        pq_validator = cases[i].validator;
        pq_challenge = cases[i].challenge;
        pq_authz = cases[i].authz;
        pq_hdr_nb = "2026-12-17T16:22:44Z";
        pq_hdr_na = "2027-03-17T16:22:44Z";
        write_pq_snapshot((char *) seg.data, (char *) seg.data,
                          (char *) seg.data);
        proven = 2;
        rc = ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL,
                                                &proven, cycle.log);
        CHECK(rc == cases[i].rc);
        CHECK(proven == (rc == NGX_OK ? cases[i].proven : 2));
        printf("PASS snapshot provenance %s\n", cases[i].label);
    }

    pq_v1 = 0;
    ngx_worker = saved;
    remove_pq_snapshot((char *) seg.data);
    check_step = NULL;
}

/*
 * Both header readers report the earliest expiry of the stored chain, so an
 * intermediate that ends before the leaf makes the renewal due in time. A
 * version 1 file has only the leaf's. An impossible chain expiry and a
 * malformed generation id are refused.
 */
static void
check_pq_chain_expiry(void)
{
    time_t       nb, na, next, now;
    ngx_str_t    rt = { strlen(root), (u_char *) root };
    ngx_str_t    seg = ngx_string("expiry.example.com"), certid;
    ngx_pool_t  *pool = ngx_create_pool(4096, cycle.log);
    const time_t from = 1797524564, leaf = from + 90 * 86400;

    CHECK(pool != NULL);
    pq_aki = 1;
    CHECK(pq_expiry("2027-01-16T16:22:44Z", &nb, &na) == NGX_OK);
    CHECK(nb == from && na == from + 30 * 86400);
    now = from + 25 * 86400;
    CHECK(ngx_autocert_pq_due(now, nb, na, 0, &next) == NGX_AUTOCERT_PQ_DUE);
    CHECK(ngx_autocert_pq_due(now, nb, leaf, 0, &next)
          == NGX_AUTOCERT_PQ_NOT_DUE);
    nb = na = 0;
    CHECK(ngx_autocert_pq_snapshot_certid(&rt, &seg, pool, &certid, &nb, &na,
                                          cycle.log) == NGX_OK);
    CHECK(certid.len != 0 && nb == from && na == from + 30 * 86400);

    /* No memory to decode the key identifier: retry. None in the leaf: no
     * CertID. */
    fail_ext_at = 1;
    CHECK(ngx_autocert_pq_snapshot_certid(&rt, &seg, pool, &certid, &nb, &na,
                                          cycle.log) == NGX_ERROR);
    CHECK(fail_ext_at == 0 && ERR_peek_error() == 0);
    CHECK(pq_expiry("2027-01-16T16:22:44Z", &nb, &na) == NGX_OK);
    CHECK(ngx_autocert_pq_snapshot_certid(&rt, &seg, pool, &certid, &nb, &na,
                                          cycle.log) == NGX_DECLINED);

    CHECK(pq_expiry("2027-03-17T16:22:44Z", &nb, &na) == NGX_OK && na == leaf);
    CHECK(pq_expiry("2027-03-17T16:22:45Z", &nb, &na) == NGX_DECLINED);
    CHECK(pq_expiry("2027-02-30T16:22:44Z", &nb, &na) == NGX_DECLINED);
    CHECK(pq_expiry("", &nb, &na) == NGX_DECLINED);

    pq_generation = "0123456789abcdef0123456789abcdef";
    CHECK(pq_expiry(NULL, &nb, &na) == NGX_OK);
    pq_generation = "0123456789abcdef0123456789abcdeF";
    CHECK(pq_expiry(NULL, &nb, &na) == NGX_DECLINED);
    pq_generation = "0123456789abcdef0123456789abcde";
    CHECK(pq_expiry(NULL, &nb, &na) == NGX_DECLINED);

    pq_v1 = 1;
    pq_aki = 1;
    na = 0;
    CHECK(pq_expiry(NULL, &nb, &na) == NGX_OK && nb == from && na == leaf);
    na = 0;
    CHECK(ngx_autocert_pq_snapshot_certid(&rt, &seg, pool, &certid, &nb, &na,
                                          cycle.log) == NGX_OK && na == leaf);
    pq_v1 = 0;
    remove_pq_snapshot("expiry.example.com");
    ngx_destroy_pool(pool);
    puts("PASS PQ chain expiry: earliest in the chain, version 1 the leaf's, "
         "later than the leaf or malformed refused");
}

#define CONTENT "content.example.com"

/* Publish CONTENT with header dates `nb` and `na`, and a leaf with the same
 * dates unless pq_not_before or `leaf_na` says otherwise. */
static void
content_write(time_t nb, time_t na, time_t leaf_na)
{
    char       from[32], to[32];
    struct tm  tm;

    CHECK(gmtime_r(&nb, &tm) != NULL
          && strftime(from, sizeof(from), "%Y-%m-%dT%H:%M:%SZ", &tm) != 0);
    CHECK(gmtime_r(&na, &tm) != NULL
          && strftime(to, sizeof(to), "%Y-%m-%dT%H:%M:%SZ", &tm) != 0);
    pq_hdr_nb = from;
    pq_hdr_na = to;
    if (pq_not_before == 0) {
        pq_not_before = nb;
    }
    write_pq_file(CONTENT, "standalone", "standalone", CONTENT, CONTENT,
                  leaf_na != 0 ? leaf_na : na);
}

/* One sweep's check returns `rc` after `reads` reads of the file: 1 for the
 * header, 2 with the content. No descriptor stays open. */
static int
content_is(ngx_int_t rc, unsigned reads)
{
    time_t     nb = 0, na = 0;
    unsigned   before = pq_reads;
    ngx_int_t  got;
    ngx_str_t  rt = { strlen(root), (u_char *) root };
    ngx_str_t  seg = ngx_string(CONTENT);

    got = ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log);
    if (got != rc || pq_reads - before != reads || pq_fd != -1
        || ERR_peek_error() != 0)
    {
        fprintf(stderr, "content: rc %d, %u reads\n", (int) got,
                pq_reads - before);
        return 0;
    }
    return 1;
}

/*
 * Worker 0 checks once per file that the chain and key of a snapshot would
 * load: a damaged one is due now, not at its header's date. A transient
 * failure is not remembered. Other workers, names due by date and names
 * without a table entry stay with the header.
 */
static void
check_pq_snapshot_content(void)
{
    char                        path[512];
    time_t                      now = ngx_time(), nb = now - 60;
    time_t                      na = now + 90 * 86400;
    uint32_t                    key;
    unsigned                    i, faults;
    ngx_autocert_pq_checked_t  *e;

    ngx_memzero(ngx_autocert_pq_checked, sizeof(ngx_autocert_pq_checked));

    check_step = "damaged leaf";
    pq_bad_chain = 1;
    content_write(nb, na, 0);
    CHECK(content_is(NGX_DECLINED, 2));
    CHECK(content_is(NGX_DECLINED, 1));

    check_step = "healthy";
    content_write(nb, na, 0);
    CHECK(content_is(NGX_OK, 2));
    CHECK(content_is(NGX_OK, 1));
    pq_v1 = 1;
    content_write(nb, na, 0);
    CHECK(content_is(NGX_OK, 2));
    CHECK(content_is(NGX_OK, 1));
    pq_v1 = 0;

    check_step = "damaged intermediate";
    pq_intermediate = 3;
    content_write(nb, na, 0);
    CHECK(content_is(NGX_DECLINED, 2));

    check_step = "another key";
    pq_other_key = 1;
    content_write(nb, na, 0);
    CHECK(content_is(NGX_DECLINED, 2));
    CHECK(content_is(NGX_DECLINED, 1));

    check_step = "header date after the leaf's";
    content_write(nb, na + 900 * 86400, na);
    CHECK(content_is(NGX_DECLINED, 2));
    CHECK(content_is(NGX_DECLINED, 1));

    check_step = "leaf starts after the header's end";
    pq_not_before = na + 86400;
    content_write(nb, na, na + 90 * 86400);
    CHECK(content_is(NGX_DECLINED, 2));
    CHECK(content_is(NGX_DECLINED, 1));

    check_step = "repaired";
    content_write(nb, na, 0);
    CHECK(content_is(NGX_OK, 2));

    check_step = "same stat, another generation";
    snprintf(path, sizeof(path), "%s/.pqc/%s/standalone", root, CONTENT);
    key = ngx_autocert_pq_jitter_seed((u_char *) path, strlen(path));
    e = ngx_autocert_pq_checked_entry(key, now);
    CHECK(e != NULL && e->file[0] != 0 && e->key == key);
    e->generation[0] ^= 1;
    CHECK(content_is(NGX_OK, 2));
    CHECK(content_is(NGX_OK, 1));

    check_step = "transient failure";
    faults = pq_faults;
    content_write(nb, na, 0);
    pq_short_body = 1;
    CHECK(content_is(NGX_AGAIN, 2) && pq_short_body == 0);
    fail_content_alloc = 1;
    CHECK(content_is(NGX_AGAIN, 1));
    fail_x509_at = 1;
    CHECK(content_is(NGX_AGAIN, 2));
    fail_key_at = 1;
    CHECK(content_is(NGX_AGAIN, 2));
    CHECK(pq_faults == faults + 3);
    CHECK(content_is(NGX_OK, 2));

    check_step = "due by date";
    content_write(now - 90 * 86400, now + 3600, 0);
    fail_x509_at = 1;
    CHECK(content_is(NGX_OK, 1) && fail_x509_at == 1);
    fail_x509_at = 0;

    /* 90 days, so due 33 to 30 days before the end, by jitter. */
    check_step = "maybe due by jitter";
    content_write(now - 59 * 86400, now + 31 * 86400, 0);
    fail_x509_at = 1;
    CHECK(content_is(NGX_OK, 2) && fail_x509_at == 0);
    pq_other_key = 1;
    content_write(now - 59 * 86400, now + 31 * 86400, 0);
    CHECK(content_is(NGX_DECLINED, 2));

    check_step = "another worker";
    pq_other_key = 1;
    content_write(nb, na, 0);
    ngx_worker = 1;
    CHECK(content_is(NGX_OK, 1));
    ngx_worker = 0;

    check_step = "no free entry";
    for (i = 0; i < NGX_AUTOCERT_PQ_CHECKED_MAX; i++) {
        ngx_autocert_pq_checked[i].key = key + 1;
        ngx_autocert_pq_checked[i].file[0] = 1;
        ngx_autocert_pq_checked[i].used = now - NGX_AUTOCERT_PQ_CHECKED_IDLE;
    }
    CHECK(content_is(NGX_OK, 1));
    ngx_autocert_pq_checked[(key + NGX_AUTOCERT_PQ_CHECKED_PROBE - 1)
                            % NGX_AUTOCERT_PQ_CHECKED_MAX].used--;
    CHECK(content_is(NGX_DECLINED, 2));
    CHECK(content_is(NGX_DECLINED, 1));

    ngx_memzero(ngx_autocert_pq_checked, sizeof(ngx_autocert_pq_checked));
    check_step = NULL;
    remove_pq_snapshot(CONTENT);
    puts("PASS PQ snapshot content: damage is due once read, failures retry, "
         "other workers, due names and a full table read the header only");
}

/*
 * PQC-24a: the header may name ML-DSA-44 or ML-DSA-65 and must name the
 * algorithm of its key. The renewal check reports which one it is.
 */
static void
check_pq_algorithms(void)
{
    static const struct {
        const char *what, *header, *key;
        const char *reason;         /* NULL: a usable snapshot */
        unsigned    reads;          /* 1: refused by the header alone */
    } cases[] = {
        { "ML-DSA-65", "ML-DSA-65", "ML-DSA-65", NULL, 2 },
        { "ML-DSA-44", "ML-DSA-44", "ML-DSA-44", NULL, 2 },
        { "header 44, key 65", "ML-DSA-44", "ML-DSA-65",
          "private key does not match the header algorithm", 2 },
        { "header 65, key 44", "ML-DSA-65", "ML-DSA-44",
          "private key does not match the header algorithm", 2 },
        { "ML-DSA-87", "ML-DSA-87", "ML-DSA-87", "unsupported algorithm", 1 },
        { "lower case", "ml-dsa-44", "ML-DSA-44", "unsupported algorithm", 1 },
        { "a longer name", "ML-DSA-440", "ML-DSA-44",
          "unsupported algorithm", 1 }
    };
    const ngx_autocert_mldsa_t  *alg;
    ngx_str_t   rt = { strlen(root), (u_char *) root };
    ngx_str_t   seg = ngx_string(CONTENT);
    ngx_int_t   rc;
    unsigned    i, reads;
    time_t      now = ngx_time(), nb, na;
    ngx_uint_t  level = cycle.log->log_level;

    cycle.log->log_level = NGX_LOG_WARN;
    ngx_memzero(ngx_autocert_pq_checked, sizeof(ngx_autocert_pq_checked));

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_step = cases[i].what;
        pq_hdr_alg = cases[i].header;
        pq_key_alg = cases[i].key;
        content_write(now - 60, now + 90 * 86400, 0);
        last_error[0] = '\0';
        alg = NULL;
        reads = pq_reads;
        rc = ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, &alg,
                                               NULL, cycle.log);
        CHECK(pq_reads - reads == cases[i].reads);
        if (cases[i].reason == NULL) {
            CHECK(rc == NGX_OK && alg != NULL);
            CHECK(strcmp(alg->name, cases[i].key) == 0);
        } else {
            CHECK(rc == NGX_DECLINED);
            CHECK(strstr(last_error, cases[i].reason) != NULL);
        }
    }

    ngx_memzero(ngx_autocert_pq_checked, sizeof(ngx_autocert_pq_checked));
    cycle.log->log_level = level;
    check_step = NULL;
    remove_pq_snapshot(CONTENT);
    puts("PASS PQ snapshot algorithm: ML-DSA-44 and ML-DSA-65, header and key "
         "agree, others refused");
}

/*
 * PQC-11a: ngx_autocert_pq_snapshot_validity() reports the stored standalone
 * snapshot's header validity: NGX_OK with both times for a valid file,
 * NGX_DECLINED for an absent, policy-refused, malformed or other-name file,
 * NGX_ABORT for a store key that cannot name a snapshot path (never ordered).
 */
static void
check_pq_snapshot_validity(void)
{
    ngx_str_t  seg, rt;
    time_t     nb = -1, na = -1;

    if (!pq_supported("PQ snapshot validity")) {
        return;
    }

    /* These headers do not match their leaf: only worker 0 may notice. */
    ngx_worker = 1;

    rt.data = (u_char *) root;
    rt.len = strlen(root);
    seg.data = (u_char *) "validity.example.com";
    seg.len = sizeof("validity.example.com") - 1;

    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_DECLINED);

    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-03-17T16:22:44Z";
    write_pq_snapshot("validity.example.com", "validity.example.com",
                      "validity.example.com");
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_OK);
    CHECK(nb == 1797524564 && na == 1797524564 + 90 * 86400);
    remove_pq_snapshot("validity.example.com");

    pq_file_mode = 0644;
    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-03-17T16:22:44Z";
    write_pq_snapshot("validity.example.com", "validity.example.com",
                      "validity.example.com");
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_DECLINED);
    remove_pq_snapshot("validity.example.com");

    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-02-30T16:22:44Z";
    write_pq_snapshot("validity.example.com", "validity.example.com",
                      "validity.example.com");
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_DECLINED);
    remove_pq_snapshot("validity.example.com");

    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-03-17T16:22:44Z";
    write_pq_snapshot("validity.example.com", "other.example.org",
                      "validity.example.com");
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_DECLINED);
    remove_pq_snapshot("validity.example.com");

    /* A leaf symlink to a valid snapshot is refused by O_NOFOLLOW (ELOOP):
     * a persistent policy refusal, so an order is due, not a retry. */
    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-03-17T16:22:44Z";
    write_pq_snapshot("validity.example.com", "validity.example.com",
                      "validity.example.com");
    {
        char  real[512], link[512];

        snprintf(real, sizeof(real), "%s/.pqc/validity.example.com/standalone",
                 root);
        snprintf(link, sizeof(link), "%s/.pqc/validity.example.com/real", root);
        CHECK(rename(real, link) == 0);
        CHECK(symlink("real", real) == 0);
        CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL,
                                                NULL, cycle.log) == NGX_DECLINED);
        CHECK(unlink(real) == 0);
        CHECK(rename(link, real) == 0);
    }
    /* Back as a regular file it is valid again. */
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_OK);

    /* A UNIX socket fails to open (ENXIO): persistent, like a FIFO. */
    {
        int                 s;
        char                saved[512];
        struct sockaddr_un  addr = { .sun_family = AF_UNIX };

        snprintf(addr.sun_path, sizeof(addr.sun_path),
                 "%s/.pqc/validity.example.com/standalone", root);
        snprintf(saved, sizeof(saved), "%s/.pqc/validity.example.com/real",
                 root);
        CHECK(rename(addr.sun_path, saved) == 0);
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(s != -1);
        CHECK(bind(s, (struct sockaddr *) &addr, sizeof(addr)) == 0);
        CHECK(close(s) == 0);
        CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL,
                                                NULL, cycle.log) == NGX_DECLINED);
        CHECK(unlink(addr.sun_path) == 0);
        CHECK(rename(saved, addr.sun_path) == 0);
    }

    /* An unreadable snapshot (EACCES) is persistent too; root bypasses it. */
    if (geteuid() == 0) {
        puts("SKIP PQ snapshot validity: mode 000 (running as root)");
    } else {
        char  path[512];

        snprintf(path, sizeof(path), "%s/.pqc/validity.example.com/standalone",
                 root);
        CHECK(chmod(path, 0) == 0);
        CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL,
                                                NULL, cycle.log) == NGX_DECLINED);
        CHECK(chmod(path, 0600) == 0);
    }
    remove_pq_snapshot("validity.example.com");
    check_pq_chain_expiry();
    ngx_worker = 0;
    check_pq_snapshot_content();
    check_pq_algorithms();

    /* An owner that cannot be read is retried; only a foreign one orders.
     * Header only: this snapshot has no chain for worker 0 to load. */
    ngx_worker = 1;
    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-03-17T16:22:44Z";
    write_pq_snapshot("validity.example.com", "validity.example.com",
                      "validity.example.com");
    owner_fault = NGX_ERROR;
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_AGAIN);
    owner_fault = NGX_DECLINED;
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_DECLINED);
    owner_fault = NGX_OK;
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_OK);
    remove_pq_snapshot("validity.example.com");
    ngx_worker = 0;

    /* A store key that cannot name a snapshot path is deterministic. */
    seg.data = (u_char *) ".hidden";
    seg.len = sizeof(".hidden") - 1;
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_ABORT);
    seg.data = (u_char *) "a/b";
    seg.len = sizeof("a/b") - 1;
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_ABORT);
    seg.len = 0;
    CHECK(ngx_autocert_pq_snapshot_validity(&rt, &seg, &nb, &na, NULL, NULL,
                                           cycle.log)
          == NGX_ABORT);

    puts("PASS PQ snapshot validity: absent, valid, bad mode, malformed time, other identifier, symlink, socket, mode 000, unstorable key");
}

/*
 * The shared wildcard PQ slot binds to its identifier: the first SNI that
 * misses (one OpenSSL's wildcard match refuses) cannot keep a valid snapshot
 * out of the entry every other covered SNI uses. A non-wildcard leaf that does
 * not cover its identifier is still refused.
 */
/* OpenSSL 3.0-3.4 lacks ML-DSA: skip only the PQ checks, not the binary. */
static int
pq_supported(const char *check)
{
    EVP_KEYMGMT *mldsa = EVP_KEYMGMT_fetch(NULL, "ML-DSA-65", NULL);

    if (mldsa == NULL) {
        ERR_clear_error();
        printf("SKIP %s: libcrypto lacks ML-DSA-65\n", check);
        return 0;
    }
    EVP_KEYMGMT_free(mldsa);
    return 1;
}

static void
check_pq_identifier(void)
{
    ngx_autocert_cert_t *cert;

    if (!pq_supported("PQ cold load identifier binding")) {
        return;
    }
    write_pq_snapshot("_wildcard_.wild.example.com", "*.wild.example.com",
                      "*.wild.example.com");
    write_pq_snapshot("config.example.com", "config.example.com",
                      "other.example.org");
    vhost.pq_load = 1;
    ngx_cached_time->sec += 1;
    SSL_free(serve("a_b.wild.example.com", 1));
    cert = lookup("_wildcard_.wild.example.com");
    CHECK(cert != NULL && cert->pq_checked && cert->pq[0].slot.cert != NULL);
    CHECK(ngx_autocert_cache_pq_bytes == cert->pq[0].slot.size && cert->pq[0].slot.size > 0);
    SSL_free(serve("config.example.com", 1));
    cert = lookup("config.example.com");
    CHECK(cert != NULL && cert->pq_checked && cert->pq[0].slot.cert == NULL);
    CHECK(ngx_autocert_cache_pq_bytes
          == lookup("_wildcard_.wild.example.com")->pq[0].slot.size);
    vhost.pq_load = 0;
    remove_pq_snapshot("_wildcard_.wild.example.com");
    remove_pq_snapshot("config.example.com");
    puts("PASS PQ cold load binds the shared wildcard slot to its identifier");
}

/*
 * A publisher renames a new snapshot over the opened one before the fstat:
 * zero links is no fault, so no backoff, no read charge and the held
 * generation stays; the next window adopts the new file. Expects the warm
 * state check_pq_warm() leaves: mtime 1001 held, four opens, limit 4.
 */
static void
check_pq_replaced(ngx_autocert_cert_t *cert)
{
    char next[512], path[512];
    X509 *held = cert->pq[0].slot.cert;

    write_pq_snapshot("next", "config.example.com", "config.example.com");
    set_pq_mtime("next", 1003);
    snprintf(next, sizeof(next), "%s/.pqc/next/standalone", root);
    snprintf(path, sizeof(path), "%s/.pqc/config.example.com/standalone", root);
    pq_swap_from = next;
    pq_swap_to = path;
    pq_swaps = 0;
    ngx_cached_time->sec += 1;
    SSL_free(serve("config.example.com", 1));
    CHECK(pq_swaps == 1 && pq_opens == 5 && pq_fd == -1 && pq_live == 0);
    CHECK(ngx_autocert_cache_loadcap.spent == 1);   /* classical batch only */
    CHECK(cert->pq[0].slot.cert == held && cert->pq[0].slot.mtime == 1001);
    CHECK(cert->pq[0].retry == 0 && cert->pq[0].backoff == 0);   /* not transient */
    snprintf(next, sizeof(next), "%s/.pqc/next", root);
    CHECK(rmdir(next) == 0);
    ngx_cached_time->sec += 1;
    SSL_free(serve("config.example.com", 1));
    CHECK(pq_opens == 6 && cert->pq[0].slot.cert != NULL && cert->pq[0].slot.mtime == 1003);
}

/*
 * PQC-11b C5: a publisher renames a new generation over the snapshot after
 * the reader's fstat and before its read. The reader holds the old inode, so
 * it adopts the old generation whole (its key matches its certificate), never
 * a mix; the new generation loads in the next window. Expects the state
 * check_pq_replaced() leaves (mtime 1003 held).
 */
static void
check_pq_read_swap(ngx_autocert_cert_t *cert)
{
    char mid[512], next[512], path[512];
    struct stat old, fresh;
    unsigned opens;

    snprintf(path, sizeof(path), "%s/.pqc/config.example.com/standalone", root);
    write_pq_snapshot("mid", "config.example.com", "config.example.com");
    set_pq_mtime("mid", 1004);
    snprintf(mid, sizeof(mid), "%s/.pqc/mid/standalone", root);
    CHECK(rename(mid, path) == 0);
    snprintf(mid, sizeof(mid), "%s/.pqc/mid", root);
    CHECK(rmdir(mid) == 0);
    /* The new generation carries an intermediate: a different size, so a
     * read of it through the old description cannot pass as the old file. */
    pq_intermediate = 1;
    write_pq_snapshot("next", "config.example.com", "config.example.com");
    pq_intermediate = 0;
    set_pq_mtime("next", 1005);
    snprintf(next, sizeof(next), "%s/.pqc/next/standalone", root);
    CHECK(stat(path, &old) == 0 && stat(next, &fresh) == 0);
    CHECK(old.st_size != fresh.st_size);
    pq_rswap_from = next;
    pq_rswap_to = path;
    pq_rswaps = 0;
    opens = pq_opens;
    ngx_cached_time->sec += 1;
    SSL_free(serve("config.example.com", 1));
    CHECK(pq_rswaps == 1 && pq_opens == opens + 1 && pq_fd == -1 && pq_live == 0);
    CHECK(cert->pq[0].slot.cert != NULL && cert->pq[0].slot.key != NULL);
    CHECK(X509_check_private_key(cert->pq[0].slot.cert, cert->pq[0].slot.key) == 1);
    CHECK(cert->pq[0].slot.mtime == 1004);          /* old file, whole */
    CHECK(cert->pq[0].slot.size == (size_t) old.st_size
          && cert->pq[0].slot.uniq == (ngx_uint_t) old.st_ino);
    CHECK(cert->pq[0].retry == 0 && cert->pq[0].backoff == 0);
    snprintf(next, sizeof(next), "%s/.pqc/next", root);
    CHECK(rmdir(next) == 0);
    ngx_cached_time->sec += 1;
    SSL_free(serve("config.example.com", 1));
    CHECK(pq_opens == opens + 2 && pq_rswaps == 1);
    CHECK(cert->pq[0].slot.cert != NULL && cert->pq[0].slot.mtime == 1005);
    CHECK(cert->pq[0].slot.size == (size_t) fresh.st_size);
    CHECK(X509_check_private_key(cert->pq[0].slot.cert, cert->pq[0].slot.key) == 1);
}

/*
 * PQC-10b warm refresh of a name whose cold load was already paid: an
 * unchanged snapshot costs one open and no reload; a changed one is re-read
 * with one unit from the general pool only, so when the classical refresh took
 * the last general unit the read is deferred to the next window and the retry
 * reserve stays untouched; a snapshot replaced between the open and the fstat
 * is looked at again in the next window without a backoff step; a policy-off
 * server never opens the snapshot, even for a name a PQ server loaded.
 */
static void
check_pq_warm(void)
{
    ngx_autocert_cert_t *cert = lookup("config.example.com");
    X509 *held;

    if (!pq_supported("PQ warm refresh")) {
        return;
    }
    CHECK(cert != NULL && cert->pq_checked && cert->pq[0].slot.cert == NULL);
    write_pq_snapshot("config.example.com", "config.example.com",
                      "config.example.com");
    set_pq_mtime("config.example.com", 1000);
    vhost.pq_load = 1;
    pq_opens = 0;
    ngx_cached_time->sec += 1;
    SSL_free(serve("config.example.com", 1));
    CHECK(pq_opens == 1 && cert->pq[0].slot.cert != NULL && cert->pq[0].slot.mtime == 1000);
    held = cert->pq[0].slot.cert;
    ngx_cached_time->sec += 1;                      /* unchanged */
    SSL_free(serve("config.example.com", 1));
    CHECK(pq_opens == 2 && cert->pq[0].slot.cert == held && cert->pq[0].slot.mtime == 1000);
    /* limit 4, one slot: reserve 1, general 3; two other loads this second
     * leave the classical batch the last general unit. */
    ctx.load_limit = 4;
    ngx_cached_time->sec += 1;
    CHECK(ngx_autocert_loadcap_admit_n(&ngx_autocert_cache_loadcap,
                                       ngx_time(), ctx.load_limit, 2));
    set_pq_mtime("config.example.com", 1001);
    SSL_free(serve("config.example.com", 1));
    CHECK(ngx_autocert_cache_loadcap.spent == 3);
    CHECK(ngx_autocert_cache_loadcap.spent_res == 0);
    CHECK(pq_opens == 3 && cert->pq[0].slot.cert == held && cert->pq[0].slot.mtime == 1000);
    CHECK(cert->pq[0].retry == 0 && cert->pq[0].backoff == 0);   /* not transient */
    ngx_cached_time->sec += 1;                      /* room: read, no reserve */
    SSL_free(serve("config.example.com", 1));
    CHECK(ngx_autocert_cache_loadcap.spent == 2);
    CHECK(ngx_autocert_cache_loadcap.spent_res == 0);
    CHECK(pq_opens == 4 && cert->pq[0].slot.mtime == 1001);
    check_pq_replaced(cert);
    check_pq_read_swap(cert);
    /* Policy off: no open, and the changed file is not loaded. */
    vhost.pq_load = 0;
    set_pq_mtime("config.example.com", 1004);
    ngx_cached_time->sec += 1;
    SSL_free(serve("config.example.com", 1));
    CHECK(pq_opens == 8 && cert->pq[0].slot.mtime == 1005);
    ctx.load_limit = 0;
    remove_pq_snapshot("config.example.com");
    puts("PASS PQ warm refresh: one open when unchanged, general pool only, "
         "replaced while opening retried without backoff, replaced between "
         "fstat and read adopts the old file whole, never under policy off");
}

static void
issue(const char *host)
{
    ngx_str_t name = str(host);
    CHECK(ngx_autocert_requests_ensure(ctx.requests_zone, &name)
           == NGX_AUTOCERT_REQ_REQUESTED);
    CHECK(ngx_autocert_requests_set_state(ctx.requests_zone, &name,
               NGX_AUTOCERT_REQ_ISSUED, 0) == NGX_OK);
}

static void
gc_n(ngx_int_t removed)
{
    ngx_pool_t *pool = ngx_create_pool(4096, &log_object);
    ngx_array_t out;
    CHECK(pool != NULL);
    ngx_cached_time->sec += 11;
    CHECK(ngx_array_init(&out, pool, 1, sizeof(ngx_str_t)) == NGX_OK);
    CHECK(ngx_autocert_requests_gc(ctx.requests_zone, 10, pool, &out)
          == removed);
    ngx_destroy_pool(pool);
}

static void
gc(void)
{
    gc_n(1);
}

/* One handshake for `host` in the current second: refreshed or denied by the
 * load budget, and the general and reserve units spent so far this second. */
static void
cap_serve(const char *step, const char *host, int refreshed, int installed,
    ngx_uint_t spent, ngx_uint_t spent_res)
{
    ngx_autocert_cert_t *c;
    unsigned chains = chain_opens;

    check_step = step;
    SSL_free(serve(host, installed));
    c = lookup(host);
    CHECK(c != NULL && (c->checked == ngx_time()) == refreshed);
    CHECK(c->deferred == !refreshed);
    CHECK(chain_opens - chains == (unsigned) refreshed);
    CHECK(ngx_autocert_cache_loadcap.spent == spent);
    CHECK(ngx_autocert_cache_loadcap.spent_res == spent_res);
    check_step = NULL;
}

/* A new second (`step` away) with `n` general units already spent. */
static void
cap_window(int step, ngx_uint_t n)
{
    ngx_cached_time->sec += step;
    CHECK(ngx_autocert_loadcap_admit_n(&ngx_autocert_cache_loadcap,
                                       ngx_time(), ctx.load_limit, n));
}

/*
 * A name the load budget denied draws on the retry reserve from the next
 * second on, never in the second that denied it, however often it comes back.
 * It keeps that standing until it is refreshed, also when a later second
 * denies it again or the clock steps back.
 */
static void
check_deferred_second(void)
{
    static const char *const host[] = {
        "cap0.example.com", "cap1.example.com", "cap2.example.com",
        "cap3.example.com", "cap4.example.com", "cap5.example.com"
    };
    unsigned i, pass;

    for (i = 0; i < 6; i++) {
        issue(host[i]);
        write_leaf(host[i]);
    }
    vhost.pq_load = 0;
    track_chain = 1;
    ctx.load_limit = 4;                 /* one slot: reserve 1, general 3 */

    cap_window(1, 3);
    cap_serve("deferred: denied", host[0], 0, 0, 3, 0);
    cap_serve("deferred: same second", host[0], 0, 0, 3, 0);
    cap_window(1, 3);
    cap_serve("deferred: next second", host[0], 1, 1, 3, 1);

    /* Denied again as a retry, the reserve being spent: still a retry. */
    cap_window(1, 3);
    cap_serve("deferred: two names denied", host[0], 0, 1, 3, 0);
    cap_serve("deferred: two names denied", host[1], 0, 0, 3, 0);
    cap_window(1, 3);
    cap_serve("deferred: reserve taken", host[1], 1, 1, 3, 1);
    cap_serve("deferred: retry denied", host[0], 0, 1, 3, 1);
    cap_window(1, 3);
    cap_serve("deferred: retry after a denied retry", host[0], 1, 1, 3, 1);

    cap_window(1, 3);
    cap_serve("deferred: denied before the clock steps", host[0], 0, 1, 3, 0);
    cap_window(-20, 3);
    cap_serve("deferred: clock stepped back", host[0], 1, 1, 3, 1);
    ngx_cached_time->sec += 20;

    /* Cold flood: every name comes twice in its first second and none takes
     * the reserve from the name denied the second before. */
    cap_window(1, 3);
    cap_serve("cold flood: victim denied", host[0], 0, 1, 3, 0);
    cap_window(1, 1);
    for (pass = 0; pass < 2; pass++) {
        for (i = 2; i < 6; i++) {
            if (i < 4 && pass == 1) {
                SSL_free(serve(host[i], 1));    /* refreshed this second */
                continue;
            }
            cap_serve("cold flood", host[i], i < 4, i < 4,
                      i == 2 ? 2 : 3, 0);
        }
    }
    cap_serve("cold flood: victim served", host[0], 1, 1, 3, 1);

    ctx.load_limit = 0;
    track_chain = 0;
    for (i = 0; i < 6; i++) {
        remove_leaf(host[i]);
    }
    gc_n(6);
    puts("PASS load budget: a denied name uses the retry reserve from the next "
         "second on, not in the second that denied it");
}

#define PQCAP "pqcap.example.com"

/*
 * One handshake for PQCAP in a new second: `chain` classical reloads, whether
 * the PQ snapshot was read, `spent` general units and never the reserve; the
 * name refreshed (not deferred), holds `mtime` and owes a read when `owed`.
 * An open of the snapshot happens in every admitted window.
 */
static void
pq_window(const char *step, ngx_autocert_cert_t *cert, unsigned chain,
    unsigned read, ngx_uint_t spent, time_t mtime, unsigned owed)
{
    unsigned chains = chain_opens, opens = pq_opens, reads = pq_reads;

    check_step = step;
    ngx_cached_time->sec += 1;
    SSL_free(serve(PQCAP, 1));
    CHECK(chain_opens - chains == chain);
    CHECK(pq_opens - opens == 1);
    CHECK((pq_reads != reads) == read);
    CHECK(ngx_autocert_cache_loadcap.spent == spent);
    CHECK(ngx_autocert_cache_loadcap.spent_res == 0);
    CHECK(cert->checked == ngx_time() && cert->deferred == 0);
    CHECK(cert->pq[0].slot.mtime == mtime);
    CHECK(cert->pq_owed == owed);
    check_step = NULL;
}

/*
 * Where the classical batch fills the general pool beside a reserve (limit 2
 * with one slot, 3 with two), a changed snapshot is owed by the classical
 * window, read alone in the next one, and the classical refresh follows.
 */
static void
pq_alternate(ngx_autocert_cert_t *cert, time_t held, time_t mtime)
{
    set_pq_mtime(PQCAP, mtime);
    pq_window("classical, read owed", cert, 1, 0, ctx.slot_count, held, 1);
    pq_window("PQ only", cert, 0, 1, 1, mtime, 0);
    pq_window("classical after PQ", cert, 1, 0, ctx.slot_count, mtime, 0);
}

/*
 * A name the budget deferred gets its classical retry before a PQ-only
 * window; a denied PQ-only unit falls through to the classical admission.
 */
static void
pq_deferred_first(ngx_autocert_cert_t *cert)
{
    unsigned chains, reads;

    set_pq_mtime(PQCAP, 2003);
    pq_window("classical, read owed", cert, 1, 0, 1, 2002, 1);
    ngx_cached_time->sec += 1;
    CHECK(ngx_autocert_loadcap_admit_n(&ngx_autocert_cache_loadcap,
                                       ngx_time(), ctx.load_limit, 1));
    chains = chain_opens;
    reads = pq_reads;
    SSL_free(serve(PQCAP, 1));
    CHECK(ngx_autocert_cache_loadcap.spent_res == 0);
    CHECK(ngx_autocert_cache_loadcap.spent == 1);
    CHECK(cert->deferred && cert->checked != ngx_time() && cert->pq_owed);
    CHECK(chain_opens == chains && pq_reads == reads);
    pq_window("deferred classical retry", cert, 1, 0, 1, 2002, 1);
    pq_window("PQ only after retry", cert, 0, 1, 1, 2003, 0);
}

/*
 * PQC-10b load budget: owed PQ work never spends the retry reserve, a changed
 * snapshot is read in some admitted window at every limit, and an unchanged
 * one costs one open and no charge. At limit = key types + reserve a PQ-only
 * window takes its own second, never before the name serves a usable classical
 * certificate: a failed classical load is retried first.
 */
static void
check_pq_loadcap(void)
{
    ngx_autocert_cert_t *cert;
    unsigned opens = pq_opens, chains;

    if (!pq_supported("PQ load budget threshold")) {
        return;
    }
    issue(PQCAP);
    write_pq_snapshot(PQCAP, PQCAP, PQCAP);
    set_pq_mtime(PQCAP, 2000);
    vhost.pq_load = 1;
    track_chain = 1;
    ctx.load_limit = 2;                 /* one slot: reserve 1, general 1 */
    /* The classical files are not published yet: the load fails and the
     * bootstrap certificate is served. */
    ngx_cached_time->sec += 1;
    SSL_free(serve(PQCAP, 0));
    cert = lookup(PQCAP);
    CHECK(cert != NULL && cert->checked == ngx_time());
    CHECK(!cert->pq_checked && pq_opens == opens);
    CHECK(ngx_autocert_cache_loadcap.spent == 1);
    /* A failed classical load is no load: the next window retries it rather
     * than spending the second on a PQ-only read. */
    write_leaf(PQCAP);
    chains = chain_opens;
    check_step = "classical retry after a failed load";
    ngx_cached_time->sec += 1;
    SSL_free(serve(PQCAP, 1));
    CHECK(chain_opens - chains == 1);
    CHECK(!cert->pq_checked && pq_opens == opens);
    CHECK(ngx_autocert_cache_loadcap.spent == 1);
    check_step = NULL;
    pq_window("cold PQ only", cert, 0, 1, 1, 2000, 0);
    CHECK(cert->pq_checked && cert->pq[0].slot.cert != NULL);
    pq_window("classical, unchanged", cert, 1, 0, 1, 2000, 0);
    pq_alternate(cert, 2000, 2001);
    ctx.load_limit = 3;                 /* two slots: reserve 1, general 2 */
    ctx.slot_count = 2;
    pq_alternate(cert, 2001, 2002);
    ctx.load_limit = 2;
    ctx.slot_count = 1;
    pq_deferred_first(cert);
    ctx.load_limit = 1;                 /* no reserve: rides the next batch */
    set_pq_mtime(PQCAP, 2004);
    pq_window("limit 1, read owed", cert, 1, 0, 1, 2003, 1);
    pq_window("limit 1, read paid", cert, 1, 1, 1, 2004, 0);
    ctx.load_limit = 8;                 /* room: the read stays inline */
    set_pq_mtime(PQCAP, 2005);
    pq_window("limit 8, inline read", cert, 1, 1, 2, 2005, 0);
    ctx.load_limit = 0;
    vhost.pq_load = 0;
    track_chain = 0;
    remove_pq_snapshot(PQCAP);
    remove_leaf(PQCAP);
    gc();
    puts("PASS PQ load budget: owed reads never spend the reserve, PQ-only "
         "window at limit = key types + reserve");
}

/*
 * PQC-10c fixtures. The variant file names a publisher writes, spelled here
 * independently of the module's table so a typo there is caught.
 */
static const char *const pq_files[] = { "standalone", "alternate-1",
                                        "alternate-2" };
typedef char pq_files_match_variants[
    (sizeof(pq_files) / sizeof(pq_files[0]) == NGX_AUTOCERT_PQ_NVARIANTS
     && PQ_PATHS - 1 == NGX_AUTOCERT_PQ_NVARIANTS) ? 1 : -1];

#define PQV "pqv.example.com"   /* cold, independence, D4, reload */
#define PQM "pqm.example.com"   /* variant and identifier rejects */
#define PQL "pql.example.com"   /* per-read charge, alternation, T7 */
#define PQO "pqo.example.com"   /* per-worker byte cap */
#define PQS "pqs.example.com"   /* idle name of the expiry sweep */
#define PQE "pqe.example.com"   /* LRU eviction with external references */

static unsigned io_mark_opens[PQ_PATHS], io_mark_reads[PQ_PATHS];
static off_t pq_offset;   /* stands in for other names' bytes (cap test) */

/* Per-path deltas since io_mark() as decimal digits: thousands for any other
 * .pqc path, then standalone, alternate-1, alternate-2. */
static unsigned
io_digits(const unsigned *now, const unsigned *mark)
{
    unsigned v, d = now[PQ_PATHS - 1] - mark[PQ_PATHS - 1];

    for (v = 0; v < PQ_PATHS - 1; v++) {
        CHECK(now[v] - mark[v] < 10);
        d = d * 10 + (now[v] - mark[v]);
    }
    return d;
}

#define io_opens() io_digits(pq_vopens, io_mark_opens)
#define io_reads() io_digits(pq_vreads, io_mark_reads)

static void
write_pq_variant(const char *host, unsigned v)
{
    write_pq_file(host, pq_files[v], pq_files[v], host, host, 0);
}

static void
pq_stat(const char *segment, const char *file_name, struct stat *st)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/.pqc/%s/%s", root, segment, file_name);
    CHECK(stat(path, st) == 0);
}

static ino_t
pq_ino(const char *segment, const char *file_name)
{
    struct stat st;
    pq_stat(segment, file_name, &st);
    return st.st_ino;
}

static void
pq_chmod(const char *segment, const char *file_name, mode_t mode)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/.pqc/%s/%s", root, segment, file_name);
    CHECK(chmod(path, mode) == 0);
}

static void
remove_pq_file(const char *segment, const char *file_name)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/.pqc/%s/%s", root, segment, file_name);
    CHECK(unlink(path) == 0);
}

/* Remove .pqc/<segment> and whichever variant files are still in it. */
static void
remove_pq_segment(const char *segment)
{
    char path[512];
    unsigned v;

    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        snprintf(path, sizeof(path), "%s/.pqc/%s/%s", root, segment,
                 pq_files[v]);
        CHECK(unlink(path) == 0 || errno == ENOENT);
    }
    snprintf(path, sizeof(path), "%s/.pqc/%s", root, segment);
    CHECK(rmdir(path) == 0);
}

/* Bytes held by one cached name's PQ variants. */
static off_t
pq_entry_bytes(ngx_autocert_cert_t *c)
{
    off_t sum = 0;
    unsigned v;

    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        sum += c->pq[v].slot.cert != NULL ? c->pq[v].slot.size : 0;
    }
    return sum;
}

/* Bytes held by the PQ variants of every cached name. */
static off_t
pq_held(ngx_rbtree_node_t *node)
{
    if (ngx_autocert_cache_pool == NULL
        || node == &ngx_autocert_cache_sentinel)
    {
        return 0;
    }
    return pq_held(node->left) + pq_held(node->right)
           + pq_entry_bytes((ngx_autocert_cert_t *) node);
}

/* The tally is exactly what the cache holds, and never past the cap. */
static void
check_tally(void)
{
    CHECK(ngx_autocert_cache_pq_bytes
          == pq_held(ngx_autocert_cache_rbtree.root) + pq_offset);
    CHECK(ngx_autocert_cache_pq_bytes <= NGX_AUTOCERT_PQ_CACHE_BYTES_MAX);
}

/* One installed handshake for `host` in a new second, I/O marked before. */
static ngx_autocert_cert_t *
pq_step(const char *step, const char *host)
{
    check_step = step;
    memcpy(io_mark_opens, pq_vopens, sizeof(pq_vopens));
    memcpy(io_mark_reads, pq_vreads, sizeof(pq_vreads));
    ngx_cached_time->sec += 1;
    SSL_free(serve(host, 1));
    CHECK(pq_live == 0);
    return lookup(host);
}

/* A held variant is the file it was read from (distinct per variant). */
static void
check_pq_holds(ngx_autocert_cert_t *c, unsigned v, const char *host)
{
    CHECK(c->pq[v].slot.cert != NULL && c->pq[v].slot.key != NULL);
    CHECK(c->pq[v].slot.uniq == pq_ino(host, pq_files[v]));
}

/*
 * PQC-10c cold load: standalone and both alternates land in their own slots,
 * each read once; a path past NGX_AUTOCERT_ORDER_ALT_MAX is never opened.
 */
static void
check_pq_variant_cold(void)
{
    ngx_autocert_cert_t *c;
    unsigned v;

    issue(PQV);
    write_leaf(PQV);
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        write_pq_variant(PQV, v);
    }
    write_pq_file(PQV, "alternate-3", "alternate-3", PQV, PQV, 0);
    vhost.pq_load = 1;
    c = pq_step("variants: cold load", PQV);
    CHECK(c != NULL && c->pq_checked && !c->pq_owed);
    CHECK(io_opens() == 111);
    CHECK(io_reads() == 111);
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        check_pq_holds(c, v, PQV);
        CHECK(c->pq[v].retry == 0 && c->pq[v].backoff == 0);
    }
    CHECK(X509_cmp(c->pq[0].slot.cert, c->pq[1].slot.cert) != 0);
    CHECK(X509_cmp(c->pq[1].slot.cert, c->pq[2].slot.cert) != 0);
    check_tally();
    pq_step("variants: unchanged", PQV);
    CHECK(io_opens() == 111);
    CHECK(io_reads() == 0);
    remove_pq_file(PQV, "alternate-3");
    /* Each replacement is renamed over its still-linked predecessor, so it
     * has a new inode even within the same second and at the same size. */
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        write_pq_variant(PQV, v);
    }
    pq_step("variants: republished", PQV);
    CHECK(io_reads() == 111);
    check_tally();
    puts("PASS PQ variants: standalone and alternates load into their own "
         "slots, alternate-3 never opened");
}

/*
 * One variant's hot update, removal or expiry never changes another's. Under
 * a policy-off server an expired generation is purged in memory with no PQ
 * path build, open or stat, while a valid one stays held and charged (D4).
 */
static void
check_pq_variant_independence(void)
{
    ngx_autocert_cert_t *c = lookup(PQV);
    X509 *held0 = c->pq[0].slot.cert, *held1;
    ino_t uniq1;
    time_t bound;

    write_pq_variant(PQV, 1);
    c = pq_step("independence: alternate-1 update", PQV);
    CHECK(io_reads() == 10);
    check_pq_holds(c, 1, PQV);
    CHECK(c->pq[0].slot.cert == held0 && c->pq[2].slot.cert != NULL);
    check_tally();
    held1 = c->pq[1].slot.cert;
    uniq1 = c->pq[1].slot.uniq;
    remove_pq_file(PQV, "alternate-2");
    c = pq_step("independence: alternate-2 removal", PQV);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[2].slot.cert == NULL && c->pq[0].slot.cert == held0);
    CHECK(c->pq[1].slot.cert == held1 && c->pq[1].slot.uniq == uniq1);
    check_tally();
    write_pq_file(PQV, "standalone", "standalone", PQV, PQV, ngx_time() + 2);
    c = pq_step("independence: short-lived standalone", PQV);
    CHECK(io_reads() == 100);
    check_pq_holds(c, 0, PQV);
    ngx_cached_time->sec += 1;
    c = pq_step("independence: standalone expired", PQV);
    CHECK(io_opens() == 111 && io_reads() == 0);    /* purged, not re-read */
    CHECK(c->pq[0].slot.cert == NULL && c->pq[1].slot.cert == held1);
    check_tally();
    write_pq_file(PQV, "standalone", "standalone", PQV, PQV, ngx_time() + 2);
    c = pq_step("D4: short-lived standalone", PQV);
    CHECK(io_reads() == 100 && c->pq[0].slot.cert != NULL);
    vhost.pq_load = 0;
    ngx_cached_time->sec += 1;
    c = pq_step("D4: policy off, standalone expired", PQV);
    CHECK(c->checked == ngx_time());                /* an admitted refresh */
    CHECK(io_opens() == 0 && io_reads() == 0);
    CHECK(c->pq[0].slot.cert == NULL && c->pq[1].slot.cert == held1);
    check_tally();
    /* An expiry check that fails on its own allocation keeps the generation
     * and its recorded file; a 0 with nothing queued still purges. */
    vhost.pq_load = 1;
    bound = ngx_time() + 9 * 86400 + 13;
    write_pq_file(PQV, "alternate-1", "alternate-1", PQV, PQV, bound);
    c = pq_step("D4: alternate-1 with a unique notAfter", PQV);
    CHECK(io_reads() == 10);
    check_pq_holds(c, 1, PQV);
    held1 = c->pq[1].slot.cert;
    vhost.pq_load = 0;
    fail_cmp_time = bound;
    pq_faults = 0;
    c = pq_step("D4: policy off, expiry check out of memory", PQV);
    CHECK(pq_faults == 1 && fail_cmp_time == 0);
    CHECK(io_opens() == 0 && io_reads() == 0);
    CHECK(c->pq[1].slot.cert == held1);
    check_tally();
    vhost.pq_load = 1;
    c = pq_step("D4: policy on, kept generation unchanged", PQV);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[1].slot.cert == held1);
    vhost.pq_load = 0;
    fail_cmp_time = bound;
    cmp_fault_final = 1;
    c = pq_step("D4: policy off, expiry check fails for good", PQV);
    CHECK(pq_faults == 2 && fail_cmp_time == 0);
    cmp_fault_final = 0;
    CHECK(io_opens() == 0 && c->pq[1].slot.cert == NULL);
    check_tally();
    vhost.pq_load = 1;
    write_pq_variant(PQV, 1);
    c = pq_step("D4: alternate-1 republished", PQV);
    CHECK(io_reads() == 10);
    check_pq_holds(c, 1, PQV);
    check_tally();
    puts("PASS PQ variants: update, removal and expiry are per variant; "
         "policy-off purge without PQ I/O keeps valid generations and one "
         "whose expiry check runs out of memory");
}

/*
 * The header variant must equal the file name, and the identifier the store
 * key: both are final rejects of that file only. Another name's snapshot
 * dropped into this name's directory is never adopted.
 */
static void
check_pq_variant_reject(void)
{
    ngx_autocert_cert_t *c, *a = lookup(PQV);
    X509 *a0 = a->pq[0].slot.cert, *a1 = a->pq[1].slot.cert;
    ino_t uniq2;

    issue(PQM);
    write_leaf(PQM);
    write_pq_file(PQM, "standalone", "alternate-1", PQM, PQM, 0);
    write_pq_file(PQM, "alternate-1", "standalone", PQM, PQM, 0);
    write_pq_variant(PQM, 2);
    c = pq_step("reject: variant mismatch", PQM);
    CHECK(io_opens() == 111 && io_reads() == 111);
    CHECK(c->pq[0].slot.cert == NULL && c->pq[1].slot.cert == NULL);
    CHECK(c->pq[0].seen_uniq == pq_ino(PQM, "standalone"));
    CHECK(c->pq[1].seen_uniq == pq_ino(PQM, "alternate-1"));
    CHECK(c->pq[0].retry == 0 && c->pq[1].retry == 0);     /* final */
    check_pq_holds(c, 2, PQM);
    check_tally();
    c = pq_step("reject: final, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    uniq2 = c->pq[2].slot.uniq;
    write_pq_file(PQM, "alternate-2", "alternate-2", PQV, PQV, 0);
    c = pq_step("reject: another name's alternate", PQM);
    CHECK(io_reads() == 1);
    CHECK(c->pq[2].slot.cert != NULL && c->pq[2].slot.uniq == uniq2);
    CHECK(c->pq[2].seen_uniq == pq_ino(PQM, "alternate-2"));
    CHECK(c->pq[2].retry == 0);
    CHECK(a->pq[0].slot.cert == a0 && a->pq[1].slot.cert == a1);
    check_tally();
    puts("PASS PQ variants: header variant and identifier mismatches are "
         "final per file, other variants and names unaffected");
}

/* A distinct mtime for each file published below: rename frees the old
 * inode, which a later file can reuse, so only the mtime keeps two PQM
 * publications of one variant apart in the file triple. */
static void
pq_stamp(unsigned v)
{
    static time_t mtime = 3000;
    char path[512];
    struct timespec times[2];

    mtime++;
    times[0].tv_sec = times[1].tv_sec = mtime;
    times[0].tv_nsec = times[1].tv_nsec = 0;
    snprintf(path, sizeof(path), "%s/.pqc/%s/%s", root, PQM, pq_files[v]);
    CHECK(utimensat(AT_FDCWD, path, times, 0) == 0);
}

/* Is variant v's file the one its last verdict was recorded for? */
static int
pq_seen(ngx_autocert_cert_t *c, unsigned v)
{
    struct stat st;
    char segment[256];

    snprintf(segment, sizeof(segment), "%.*s", (int) c->sn.str.len,
             c->sn.str.data);
    pq_stat(segment, pq_files[v], &st);
    return c->pq[v].seen_mtime == st.st_mtime
           && c->pq[v].seen_size == st.st_size
           && c->pq[v].seen_uniq == st.st_ino
#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
           && c->pq[v].seen_mtime_ns == st.st_mtim.tv_nsec
           && c->pq[v].seen_ctime.tv_sec == st.st_ctim.tv_sec
           && c->pq[v].seen_ctime.tv_nsec == st.st_ctim.tv_nsec
#endif
           ;
}

/* A transient reject: `held` kept, the file not recorded, backoff step b. */
static void
check_pq_transient(ngx_autocert_cert_t *c, unsigned v, X509 *held,
    unsigned b)
{
    CHECK(c->pq[v].slot.cert == held);
    CHECK(!pq_seen(c, v));
    CHECK(c->pq[v].backoff == b);
    CHECK(c->pq[v].retry == ngx_time() + ((time_t) 1 << (b - 1)));
}

/* A final verdict (adopted or rejected): the file recorded, no backoff. */
static void
check_pq_final(ngx_autocert_cert_t *c, unsigned v)
{
    CHECK(pq_seen(c, v));
    CHECK(c->pq[v].retry == 0 && c->pq[v].backoff == 0);
}

/*
 * Only a verdict re-reading the same bytes cannot change is final. An
 * allocation failure while parsing, injected once at each payload allocation
 * and PEM read, a leaf public key OpenSSL failed to decode whose stored bytes
 * are the private key's, either encoding of that compare failing, a leaf name
 * check that fails on an allocation (no match, an internal error or a subject
 * CN match), and a leaf before its notBefore by the worker clock, are
 * transient: the unchanged file is read again after the backoff and adopted
 * without a republish, on standalone and alternates alike. A failed read after
 * a real intermediate frees the partly built chain (ASan leak check), as is
 * running out of memory while a validity bound of the path is read. A
 * malformed chain, a malformed trailing intermediate, a private key that does
 * not match the leaf key, decoded or not, a SAN that does not cover the
 * identifier, a name check failing on a SAN decode error, and an expired leaf
 * stay final and are not re-read.
 * Continues on the PQM state check_pq_variant_reject() left; a load limit
 * of 0 is unbounded.
 */
static void
check_pq_variant_retry(void)
{
    static const struct {
        const char  *name;
        unsigned    *at;
        unsigned     nth;
        int          inter;        /* pq_intermediate for the file */
        int          keyless;      /* also fail_pubkey_at = 1 */
        int          name_rc;      /* name_fault_rc */
    } faults[] = {
        { "chain BIO", &fail_bio_at, 1, 0, 0, 0 },
        { "chain stack", &fail_sk_at, 1, 0, 0, 0 },
        { "leaf PEM read", &fail_x509_at, 1, 0, 0, 0 },
        { "intermediate PEM read", &fail_x509_at, 2, 0, 0, 0 },
        { "key BIO", &fail_bio_at, 2, 0, 0, 0 },
        { "key PEM read", &fail_key_at, 1, 0, 0, 0 },
        { "PEM read after an intermediate", &fail_x509_at, 3, 1, 0, 0 },
        { "leaf public-key decode", &fail_pubkey_at, 1, 0, 0, 0 },
        { "keyless leaf SPKI encoding", &fail_encode_at, 1, 0, 1, 0 },
        { "keyless leaf key encoding", &fail_encode_at, 2, 0, 1, 0 },
        { "leaf key match", &fail_match_at, 1, 0, 0, 0 },
        { "leaf name check", &fail_name_at, 1, 0, 0, 0 },
        { "leaf name check internal error", &fail_name_at, 1, 0, 0, -1 },
        { "leaf name check subject fallback", &fail_name_at, 1, 0, 0, 1 },
        { "leaf notBefore parse", &fail_parse_at, 1, 0, 0, 0 },
        { "leaf notAfter parse", &fail_parse_at, 2, 0, 0, 0 },
        { "intermediate notBefore parse", &fail_parse_at, 3, 1, 0, 0 },
        { "intermediate notAfter parse", &fail_parse_at, 4, 1, 0, 0 },
    };
    static const unsigned read_of[] = { 100, 10, 1 };
    static char step[96];
    ngx_autocert_cert_t *c = lookup(PQM);
    X509 *held, *held1;
    time_t start, bound;
    unsigned i, v;

    CHECK(ctx.load_limit == 0);
    for (i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
        v = i % NGX_AUTOCERT_PQ_NVARIANTS;
        held = c->pq[v].slot.cert;
        pq_intermediate = faults[i].inter;
        write_pq_variant(PQM, v);
        pq_stamp(v);
        *faults[i].at = faults[i].nth;
        if (faults[i].keyless) {
            fail_pubkey_at = 1;
        }
        name_fault_rc = faults[i].name_rc;
        pq_faults = 0;
        snprintf(step, sizeof(step), "retry: %s fails, %s", faults[i].name,
                 pq_files[v]);
        c = pq_step(step, PQM);
        CHECK(pq_faults == 1u + faults[i].keyless && *faults[i].at == 0);
        CHECK(fail_pubkey_at == 0 && fail_encode_at == 0);
        name_fault_rc = 0;
        CHECK(io_opens() == 111 && io_reads() == read_of[v]);
        check_pq_transient(c, v, held, 1);
        snprintf(step, sizeof(step), "retry: %s recovered, %s",
                 faults[i].name, pq_files[v]);
        c = pq_step(step, PQM);
        CHECK(pq_faults == 1u + faults[i].keyless);
        CHECK(io_reads() == read_of[v]);    /* the same file, re-read */
        check_pq_holds(c, v, PQM);
        CHECK(sk_X509_num(c->pq[v].slot.chain) == faults[i].inter);
        check_pq_final(c, v);
        check_tally();
    }

    /* Either validity comparison failing on its own allocation (0 with
     * ERR_R_MALLOC_FAILURE queued) is transient: the unchanged file is read
     * again and adopted. A bound that does not parse (0, nothing queued)
     * stays final. Each bound is unique, so only that comparison fails. */
    held = c->pq[0].slot.cert;
    bound = ngx_time() - 9 * 86400 + 13;
    pq_not_before = bound;
    write_pq_variant(PQM, 0);
    pq_stamp(0);
    fail_cmp_time = bound;
    pq_faults = 0;
    c = pq_step("retry: notBefore check out of memory, standalone", PQM);
    CHECK(pq_faults == 1 && fail_cmp_time == 0);
    CHECK(io_opens() == 111 && io_reads() == 100);
    check_pq_transient(c, 0, held, 1);
    c = pq_step("retry: notBefore check recovered, standalone", PQM);
    CHECK(pq_faults == 1);
    CHECK(io_reads() == 100);           /* the same file, re-read */
    check_pq_holds(c, 0, PQM);
    check_pq_final(c, 0);
    held = c->pq[1].slot.cert;
    bound = ngx_time() + 9 * 86400 + 13;
    write_pq_file(PQM, "alternate-1", "alternate-1", PQM, PQM, bound);
    pq_stamp(1);
    fail_cmp_time = bound;
    pq_faults = 0;
    c = pq_step("retry: notAfter check out of memory, alternate-1", PQM);
    CHECK(pq_faults == 1 && fail_cmp_time == 0);
    CHECK(io_opens() == 111 && io_reads() == 10);
    check_pq_transient(c, 1, held, 1);
    c = pq_step("retry: notAfter check recovered, alternate-1", PQM);
    CHECK(pq_faults == 1);
    CHECK(io_reads() == 10);
    check_pq_holds(c, 1, PQM);
    check_pq_final(c, 1);
    held = c->pq[0].slot.cert;
    bound = ngx_time() - 9 * 86400 + 17;
    pq_not_before = bound;
    write_pq_variant(PQM, 0);
    pq_stamp(0);
    fail_cmp_time = bound;
    cmp_fault_final = 1;
    pq_faults = 0;
    c = pq_step("retry: notBefore check fails for good, standalone", PQM);
    CHECK(pq_faults == 1 && fail_cmp_time == 0);
    cmp_fault_final = 0;
    CHECK(io_reads() == 100);
    CHECK(c->pq[0].slot.cert == held);
    check_pq_final(c, 0);
    c = pq_step("retry: notBefore check fails for good, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[0].slot.cert == held);
    check_tally();

    pq_not_before = ngx_time() + 3;
    write_pq_variant(PQM, 0);
    pq_stamp(0);
    pq_not_before = ngx_time() + 3;
    write_pq_variant(PQM, 1);
    pq_stamp(1);
    start = ngx_time();
    held = c->pq[0].slot.cert;
    held1 = c->pq[1].slot.cert;
    c = pq_step("retry: not yet valid", PQM);
    CHECK(io_reads() == 110);
    check_pq_transient(c, 0, held, 1);
    check_pq_transient(c, 1, held1, 1);
    c = pq_step("retry: still not yet valid", PQM);
    CHECK(io_reads() == 110);
    check_pq_transient(c, 0, held, 2);
    check_pq_transient(c, 1, held1, 2);
    pq_step("retry: notBefore reached, backing off", PQM);
    CHECK(ngx_time() == start + 3);
    CHECK(io_opens() == 1 && io_reads() == 0);
    c = pq_step("retry: valid, adopted unchanged", PQM);
    CHECK(io_opens() == 111 && io_reads() == 110);
    check_pq_holds(c, 0, PQM);
    check_pq_holds(c, 1, PQM);
    CHECK(c->pq[0].slot.cert != held && c->pq[1].slot.cert != held1);
    check_pq_final(c, 0);
    check_pq_final(c, 1);
    c = pq_step("retry: adopted, unchanged", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    check_tally();

    held = c->pq[2].slot.cert;
    pq_bad_chain = 1;
    write_pq_variant(PQM, 2);
    pq_stamp(2);
    c = pq_step("retry: malformed chain", PQM);
    CHECK(io_reads() == 1);
    CHECK(c->pq[2].slot.cert == held);
    check_pq_final(c, 2);
    c = pq_step("retry: malformed chain, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[2].slot.cert == held);

    held = c->pq[1].slot.cert;
    CHECK(held != NULL);
    pq_intermediate = 2;
    write_pq_variant(PQM, 1);
    pq_stamp(1);
    c = pq_step("retry: malformed trailing intermediate", PQM);
    CHECK(io_reads() == 10);
    CHECK(c->pq[1].slot.cert == held);
    check_pq_final(c, 1);
    c = pq_step("retry: malformed trailing intermediate, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[1].slot.cert == held);

    /* OpenSSL skips a block whose BEGIN line is damaged: the chain must not
     * be served without it, whether or not another certificate follows. */
    for (i = 3; i <= 4; i++) {
        pq_intermediate = (int) i;
        write_pq_variant(PQM, 1);
        pq_stamp(1);
        snprintf(step, sizeof(step), "retry: damaged BEGIN, %s",
                 i == 3 ? "last certificate" : "middle certificate");
        c = pq_step(step, PQM);
        CHECK(io_reads() == 10);
        CHECK(c->pq[1].slot.cert == held);
        check_pq_final(c, 1);
        c = pq_step("retry: damaged BEGIN, not re-read", PQM);
        CHECK(io_opens() == 111 && io_reads() == 0);
        CHECK(c->pq[1].slot.cert == held);
    }
    pq_intermediate = 5;
    write_pq_variant(PQM, 1);
    pq_stamp(1);
    c = pq_step("retry: blank lines around an intermediate", PQM);
    CHECK(io_reads() == 10);
    check_pq_holds(c, 1, PQM);
    CHECK(c->pq[1].slot.cert != held);
    CHECK(sk_X509_num(c->pq[1].slot.chain) == 1);
    check_pq_final(c, 1);
    check_tally();

    held = c->pq[2].slot.cert;
    CHECK(held != NULL);
    pq_other_key = 1;
    write_pq_variant(PQM, 2);
    pq_stamp(2);
    c = pq_step("retry: key mismatch", PQM);
    CHECK(io_reads() == 1);
    CHECK(c->pq[2].slot.cert == held);
    check_pq_final(c, 2);
    c = pq_step("retry: key mismatch, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[2].slot.cert == held);

    /* Keyless like "leaf public-key decode", but its SPKI is not the
     * private key's: no decode can make them match. */
    pq_other_key = 1;
    write_pq_variant(PQM, 2);
    pq_stamp(2);
    fail_pubkey_at = 1;
    pq_faults = 0;
    c = pq_step("retry: keyless leaf of another key", PQM);
    CHECK(pq_faults == 1 && fail_pubkey_at == 0);
    CHECK(io_reads() == 1);
    CHECK(c->pq[2].slot.cert == held);
    check_pq_final(c, 2);
    c = pq_step("retry: keyless leaf of another key, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[2].slot.cert == held);
    CHECK(no_decoder_ctx != NULL);      /* its keyless leaf is freed */
    CHECK(OSSL_PROVIDER_unload(no_decoder_null) == 1);
    OSSL_LIB_CTX_free(no_decoder_ctx);
    no_decoder_ctx = NULL;

    write_pq_file(PQM, "alternate-2", "alternate-2", PQM,
                  "other.example.org", 0);
    pq_stamp(2);
    c = pq_step("retry: SAN mismatch", PQM);
    CHECK(io_reads() == 1);
    CHECK(c->pq[2].slot.cert == held);
    check_pq_final(c, 2);
    c = pq_step("retry: SAN mismatch, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[2].slot.cert == held);

    /* A name check that fails for a cause no retry fixes (a SAN that does
     * not decode) is final even though the leaf would match. */
    write_pq_variant(PQM, 2);
    pq_stamp(2);
    fail_name_at = 1;
    name_fault_rc = -1;
    name_fault_final = 1;
    pq_faults = 0;
    c = pq_step("retry: name check fails for good", PQM);
    CHECK(pq_faults == 1 && fail_name_at == 0);
    name_fault_rc = 0;
    name_fault_final = 0;
    CHECK(io_reads() == 1);
    CHECK(c->pq[2].slot.cert == held);
    check_pq_final(c, 2);
    c = pq_step("retry: name check fails for good, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[2].slot.cert == held);

    held = c->pq[0].slot.cert;
    write_pq_file(PQM, "standalone", "standalone", PQM, PQM, ngx_time() - 1);
    pq_stamp(0);
    c = pq_step("retry: expired leaf", PQM);
    CHECK(io_reads() == 100);
    CHECK(c->pq[0].slot.cert == held);
    check_pq_final(c, 0);
    c = pq_step("retry: expired leaf, not re-read", PQM);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[0].slot.cert == held);
    check_tally();
    puts("PASS PQ variants: allocation failures, an undecoded leaf key of "
         "the private key, a failed name check, a validity check out of "
         "memory and a not-yet-valid leaf are retried unchanged; malformed, "
         "mismatched (decoded or not) and expired stay final");
}

/* The PQ fd tracker keys on fd values: any valid fd counts, 1024 and above
 * too; closing an fd it never tracked changes nothing. */
static void
check_pq_fd_tracker(void)
{
    static const int fds[] = { 3, 1024, 65536 };
    unsigned i;

    check_step = "PQ fd tracker";
    CHECK(pq_live == 0);
    for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
        pq_track_open(fds[i]);
    }
    CHECK(pq_live == 3);
    pq_track_close(1023);
    CHECK(pq_live == 3);
    pq_track_close(1024);
    CHECK(pq_live == 2);
    pq_track_close(1024);
    CHECK(pq_live == 2);
    pq_track_close(65536);
    pq_track_close(3);
    CHECK(pq_live == 0);
    check_step = NULL;
    puts("PASS PQ fd tracker: fds of any value are tracked until closed");
}

/* A leaf of `key` whose subject CN is `cn`, with no SAN, or (dup) with two
 * SAN extensions naming another host: OpenSSL then finds no SAN at all. */
static X509 *
pq_cn_leaf(EVP_PKEY *key, const char *cn, int dup)
{
    X509 *cert = X509_new();
    X509_EXTENSION *ext;
    int n;

    CHECK(cert != NULL && X509_set_version(cert, 2) == 1);
    CHECK(X509_gmtime_adj(X509_getm_notBefore(cert), -60) != NULL);
    CHECK(X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != NULL);
    CHECK(X509_set_pubkey(cert, key) == 1);
    /* OpenSSL 4 hands the name out as const. */
    CHECK(X509_NAME_add_entry_by_txt((X509_NAME *) X509_get_subject_name(cert),
                                     "CN",
                                     MBSTRING_ASC, (const u_char *) cn, -1,
                                     -1, 0) == 1);
    for (n = 0; n < (dup ? 2 : 0); n++) {
        ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                                  "DNS:other.example.org");
        CHECK(ext != NULL && X509_add_ext(cert, ext, -1) == 1);
        X509_EXTENSION_free(ext);
    }
    CHECK(X509_sign(cert, key, EVP_sha256()) > 0);
    return cert;
}

/*
 * The PQ leaf name check on its own, for a dNSName, a wildcard and an IP
 * identifier: a match passes; a leaf whose only match is its subject CN (no
 * SAN, or duplicate SAN extensions) is a final mismatch; a check failing on
 * an allocation (no match or an internal error, ERR_R_MALLOC_FAILURE queued)
 * is transient, also when it reports a match the subject CN gave after the
 * SAN decode failed; a real mismatch is final, also when an allocation
 * failure was queued before the check began; a check failing on a SAN decode
 * error is final, matched or not.
 */
static void
check_pq_name_check(void)
{
    static const char *const ids[] = { "pqn.example.com", "*.pqn.example.com",
                                       "192.0.2.7" };
    static const char *const others[] = { "other.example.org",
                                          "*.other.example.org", "192.0.2.8" };
    static const char *const mismatch[] = {
        "leaf does not cover the identifier",
        "leaf does not carry the wildcard identifier",
        "leaf does not cover the identifier" };
    static const int rcs[] = { 0, -1, 1 };
    static const int final_rcs[] = { -1, 1 };
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = X509_new(), *cn_leaf;
    X509_EXTENSION *ext;
    ngx_str_t id;
    ngx_uint_t final;
    const char *reason;
    time_t now = time(NULL);
    unsigned i, r;
    int cn_read;

    check_step = "PQ name check";
    CHECK(key != NULL && cert != NULL);
    CHECK(X509_set_version(cert, 2) == 1);
    CHECK(X509_gmtime_adj(X509_getm_notBefore(cert), -60) != NULL);
    CHECK(X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != NULL);
    CHECK(X509_set_pubkey(cert, key) == 1);
    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                              "DNS:pqn.example.com,DNS:*.pqn.example.com,"
                              "IP:192.0.2.7");
    CHECK(ext != NULL && X509_add_ext(cert, ext, -1) == 1);
    X509_EXTENSION_free(ext);
    CHECK(X509_sign(cert, key, EVP_sha256()) > 0);

    /* Whether the library still matches a subject CN: 4.2 no longer does. */
    cn_leaf = pq_cn_leaf(key, ids[0], 0);
    cn_read = X509_check_host(cn_leaf, ids[0], 0,
                              X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, NULL) == 1;
    CHECK(cn_read || OPENSSL_version_major() >= 4);
    X509_free(cn_leaf);

    for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        id = str(ids[i]);
        final = 1;
        reason = ngx_autocert_pq_leaf_check(cert, key, &id, now, &final);
        CHECK(reason == NULL && final == 1);

        for (r = 0; r < 2; r++) {       /* no SAN, then duplicate SANs */
            cn_leaf = pq_cn_leaf(key, ids[i], r);
            if (i == 0) {
                /* The classical check takes the CN if the library does. */
                CHECK(ngx_autocert_cert_check(cn_leaf, &id) == cn_read);
            }
            ERR_clear_error();
            final = 1;
            reason = ngx_autocert_pq_leaf_check(cn_leaf, key, &id, now,
                                                &final);
            CHECK(reason != NULL && strcmp(reason, mismatch[i]) == 0);
            CHECK(final == 1);
            X509_free(cn_leaf);
        }

        for (r = 0; r < sizeof(rcs) / sizeof(rcs[0]); r++) {
            fail_name_at = 1;
            name_fault_rc = rcs[r];
            pq_faults = 0;
            final = 1;
            reason = ngx_autocert_pq_leaf_check(cert, key, &id, now, &final);
            CHECK(pq_faults == 1 && fail_name_at == 0);
            CHECK(reason != NULL
                  && strcmp(reason, "leaf identifier check failed") == 0);
            CHECK(final == 0);
            CHECK(ERR_peek_error() == 0);
        }

        for (r = 0; r < sizeof(final_rcs) / sizeof(final_rcs[0]); r++) {
            fail_name_at = 1;           /* a SAN that does not decode */
            name_fault_rc = final_rcs[r];
            name_fault_final = 1;
            final = 1;
            reason = ngx_autocert_pq_leaf_check(cert, key, &id, now, &final);
            CHECK(fail_name_at == 0);
            CHECK(reason != NULL && strcmp(reason, mismatch[i]) == 0);
            CHECK(final == 1);
            CHECK(ERR_peek_error() == 0);
        }
        name_fault_rc = 0;
        name_fault_final = 0;

        id = str(others[i]);
        final = 1;
        reason = ngx_autocert_pq_leaf_check(cert, key, &id, now, &final);
        CHECK(reason != NULL && strcmp(reason, mismatch[i]) == 0);
        CHECK(final == 1);

        /* A stale allocation failure from earlier work does not make a
         * real mismatch transient. */
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
        final = 1;
        reason = ngx_autocert_pq_leaf_check(cert, key, &id, now, &final);
        CHECK(reason != NULL && strcmp(reason, mismatch[i]) == 0);
        CHECK(final == 1);
    }
    X509_free(cert);
    EVP_PKEY_free(key);
    check_step = NULL;
    puts("PASS PQ name check: an allocation failure in it is transient; a "
         "real mismatch, a CN-only match and a SAN decode error stay final");
}

/*
 * PQC-10c per-read charging: the admission's unit pays the first read, each
 * further read one general unit, a denied read is owed; unchanged variants
 * cost an open and no unit; the reserve is never spent. A scratch pool or
 * read buffer that cannot be allocated stops a read before any I/O and spends
 * no unit, so another name's refresh in that second still fits the general
 * share; a read that starts costs its unit even when it fails.
 * A file reusing the inode, size and mtime second of the file whose verdict
 * is on record is read, not passed as unchanged, after a denied read, after
 * the opened file was unlinked before its fstat and after a policy reject of
 * another file. Inodes and change times are faked, so the filesystem's reuse
 * does not matter. The files are version 1: their identity is all there is.
 */
static void
check_pq_variant_charge(void)
{
    ngx_autocert_cert_t *c, *m;
    X509 *held0, *held1;
    struct stat st_a, st_c;
    struct timespec times[2], mtim;
    char path[512], next[512];
    unsigned v;

    issue(PQL);
    write_leaf(PQL);
    pq_v1 = 1;
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        write_pq_variant(PQL, v);
    }
    ctx.load_limit = 4;                 /* one slot: reserve 1, general 3 */
    c = pq_step("charge: cold, third read owed", PQL);
    CHECK(io_opens() == 111 && io_reads() == 110);
    CHECK(ngx_autocert_cache_loadcap.spent == 3);
    CHECK(ngx_autocert_cache_loadcap.spent_res == 0);
    CHECK(c->pq_owed && c->pq[2].slot.cert == NULL && c->pq[2].retry == 0);
    c = pq_step("charge: owed read paid", PQL);
    CHECK(io_opens() == 111 && io_reads() == 1);
    CHECK(ngx_autocert_cache_loadcap.spent == 2);
    CHECK(ngx_autocert_cache_loadcap.spent_res == 0);
    CHECK(!c->pq_owed);
    check_pq_holds(c, 2, PQL);
    c = pq_step("charge: unchanged, classical only", PQL);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(ngx_autocert_cache_loadcap.spent == 1);
    CHECK(!c->pq_owed);
    held0 = c->pq[0].slot.cert;
    held1 = c->pq[1].slot.cert;
    write_pq_variant(PQL, 0);
    write_pq_variant(PQL, 1);
    fail_pool_at = 1;                   /* standalone's scratch pool */
    pq_faults = 0;
    c = pq_step("charge: scratch pool fails before the read", PQL);
    CHECK(pq_faults == 1 && fail_pool_at == 0);
    CHECK(io_opens() == 111 && io_reads() == 10);
    CHECK(ngx_autocert_cache_loadcap.spent == 2);
    CHECK(c->pq[0].slot.cert == held0 && c->pq[0].backoff == 1
          && c->pq[0].retry == ngx_time() + 1);
    check_pq_holds(c, 1, PQL);
    CHECK(c->pq[1].slot.cert != held1 && !c->pq_owed);
    SSL_free(serve(PQM, 1));            /* the unit left, this second */
    m = lookup(PQM);
    CHECK(m->checked == ngx_time() && !m->deferred);
    CHECK(ngx_autocert_cache_loadcap.spent == 3);
    fail_x509_at = 1;
    c = pq_step("charge: a started read fails, charged", PQL);
    CHECK(pq_faults == 2 && fail_x509_at == 0);
    CHECK(io_reads() == 100 && ngx_autocert_cache_loadcap.spent == 2);
    CHECK(c->pq[0].slot.cert == held0 && c->pq[0].backoff == 2);
    (void) pq_step("charge: backing off", PQL);
    CHECK(io_reads() == 0 && ngx_autocert_cache_loadcap.spent == 1);
    c = pq_step("charge: recovered", PQL);
    CHECK(io_reads() == 100 && ngx_autocert_cache_loadcap.spent == 2);
    check_pq_holds(c, 0, PQL);
    CHECK(c->pq[0].backoff == 0 && !c->pq_owed);
    check_tally();

    /* The read buffer, the last allocation before the read, fails. */
    held0 = c->pq[0].slot.cert;
    held1 = c->pq[1].slot.cert;
    write_pq_variant(PQL, 0);
    write_pq_variant(PQL, 1);
    pq_stat(PQL, pq_files[0], &st_a);
    fail_pnalloc_size = (size_t) st_a.st_size;  /* standalone's, first */
    pq_faults = 0;
    c = pq_step("charge: read buffer fails before the read", PQL);
    CHECK(pq_faults == 1 && fail_pnalloc_size == 0);
    CHECK(io_opens() == 111 && io_reads() == 10);
    CHECK(ngx_autocert_cache_loadcap.spent == 2);
    CHECK(c->pq[0].slot.cert == held0 && c->pq[0].backoff == 1
          && c->pq[0].retry == ngx_time() + 1);
    check_pq_holds(c, 1, PQL);
    CHECK(c->pq[1].slot.cert != held1 && !c->pq_owed);
    SSL_free(serve(PQM, 1));            /* the unit left, this second */
    m = lookup(PQM);
    CHECK(m->checked == ngx_time() && !m->deferred);
    CHECK(ngx_autocert_cache_loadcap.spent == 3);
    c = pq_step("charge: read buffer recovered", PQL);
    CHECK(io_reads() == 100 && ngx_autocert_cache_loadcap.spent == 2);
    check_pq_holds(c, 0, PQL);
    CHECK(c->pq[0].backoff == 0 && !c->pq_owed);
    check_tally();

    /* An unpaid read the budget admits, whose buffer then fails, spends no
     * unit: the admission is committed only once the read can start. */
    held1 = c->pq[1].slot.cert;
    write_pq_variant(PQL, 0);
    write_pq_variant(PQL, 1);
    pq_stat(PQL, pq_files[0], &st_c);
    pq_stat(PQL, pq_files[1], &st_a);
    CHECK(st_a.st_size != st_c.st_size);
    fail_pnalloc_size = (size_t) st_a.st_size;  /* alternate-1's, unpaid */
    pq_faults = 0;
    c = pq_step("charge: admitted read's buffer fails, uncharged", PQL);
    CHECK(pq_faults == 1 && fail_pnalloc_size == 0);
    CHECK(io_opens() == 111 && io_reads() == 100);
    CHECK(ngx_autocert_cache_loadcap.spent == 2);
    check_pq_holds(c, 0, PQL);
    CHECK(c->pq[1].slot.cert == held1 && c->pq[1].backoff == 1
          && c->pq[1].retry == ngx_time() + 1 && !c->pq_owed);
    c = pq_step("charge: admitted read's buffer recovered", PQL);
    CHECK(io_reads() == 10 && ngx_autocert_cache_loadcap.spent == 2);
    check_pq_holds(c, 1, PQL);
    CHECK(c->pq[1].backoff == 0 && !c->pq_owed);
    check_tally();

    /* A later file C reusing the inode, size and mtime second of A, the file
     * whose verdict was recorded, after a read of B was denied in between:
     * C is read, not passed as unchanged. */
    held1 = c->pq[2].slot.cert;
    pq_stat(PQL, pq_files[2], &st_a);
    CHECK(c->pq[2].slot.uniq == st_a.st_ino);
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        write_pq_variant(PQL, v);
    }
    c = pq_step("charge: B read denied", PQL);
    CHECK(io_reads() == 110 && c->pq_owed);
    CHECK(c->pq[2].slot.cert == held1);
    write_pq_variant(PQL, 2);
    pq_stat(PQL, pq_files[2], &st_c);
    CHECK(st_c.st_size == st_a.st_size);
    times[0] = st_a.st_mtim;
    times[1] = st_a.st_mtim;
    snprintf(path, sizeof(path), "%s/.pqc/%s/%s", root, PQL, pq_files[2]);
    CHECK(utimensat(AT_FDCWD, path, times, 0) == 0);
    pq_fake_ino = st_a.st_ino;
    pq_fake_ctim = st_a.st_ctim;
    pq_fake_path = 2;
    c = pq_step("charge: C on A's identity, owed read paid", PQL);
    CHECK(io_opens() == 111 && io_reads() == 1);
    CHECK(!c->pq_owed);
    CHECK(c->pq[2].slot.cert != NULL && c->pq[2].slot.cert != held1);
    /* An inode of C's own: never A's, whatever inode the filesystem gave C. */
    pq_fake_ino = (st_a.st_ino > st_c.st_ino ? st_a.st_ino : st_c.st_ino) + 1;
    c = pq_step("charge: C on its own inode, re-read", PQL);
    CHECK(io_reads() == 1 && c->pq[2].slot.uniq == pq_fake_ino);
    (void) pq_step("charge: C unchanged", PQL);
    CHECK(io_opens() == 111 && io_reads() == 0);
    check_tally();

    /* Standalone: B, opened, is unlinked before its fstat by D renamed over
     * it, and D carries the inode, size and mtime second of A, the file the
     * verdict on record was given on. Alternate-2 goes back to its real
     * inode, which differs from the faked one, and is re-read. */
    held0 = c->pq[0].slot.cert;
    pq_stat(PQL, pq_files[0], &st_a);
    write_pq_variant(PQL, 0);
    write_pq_snapshot("pqlnext", PQL, PQL);
    set_pq_mtim("pqlnext", &st_a.st_mtim);
    pq_stat("pqlnext", pq_files[0], &st_c);
    CHECK(st_c.st_size == st_a.st_size);
    snprintf(next, sizeof(next), "%s/.pqc/pqlnext/standalone", root);
    snprintf(path, sizeof(path), "%s/.pqc/%s/standalone", root, PQL);
    pq_swap_from = next;
    pq_swap_to = path;
    pq_swaps = 0;
    pq_fake_ino = st_a.st_ino;
    pq_fake_ctim = st_a.st_ctim;
    pq_fake_path = 0;
    c = pq_step("charge: B unlinked before its fstat", PQL);
    CHECK(pq_swaps == 1 && io_opens() == 111 && io_reads() == 1);
    CHECK(c->pq[0].slot.cert == held0 && c->pq[0].backoff == 0);
    check_pq_holds(c, 2, PQL);
    snprintf(next, sizeof(next), "%s/.pqc/pqlnext", root);
    CHECK(rmdir(next) == 0);
    c = pq_step("charge: D on A's identity, read", PQL);
    CHECK(io_opens() == 111 && io_reads() == 100);
    CHECK(c->pq[0].slot.cert != held0 && c->pq[0].slot.uniq == st_a.st_ino);

    /* A policy reject of B, which differs from D by its mtime, then C on D's
     * identity once B is replaced: C is read after the backoff. */
    held0 = c->pq[0].slot.cert;
    write_pq_variant(PQL, 0);
    set_pq_mtime(PQL, st_a.st_mtime - 100);
    pq_chmod(PQL, "standalone", 0640);
    c = pq_step("charge: B refused by policy", PQL);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[0].slot.cert == held0 && c->pq[0].backoff == 1);
    write_pq_variant(PQL, 0);
    set_pq_mtim(PQL, &st_a.st_mtim);
    c = pq_step("charge: C on D's identity, read", PQL);
    CHECK(io_opens() == 111 && io_reads() == 100);
    CHECK(c->pq[0].slot.cert != held0 && c->pq[0].backoff == 0);

#if (NGX_AUTOCERT_HAVE_STAT_NSEC)
    /* Two publishes between scans leave E on the recorded inode, size and
     * mtime second: E differs only in its sub-second mtime, then F only in
     * its change time. Each is read; F unchanged is not. E's nanoseconds
     * come from the fstat hook, whatever resolution the filesystem keeps. */
    held0 = c->pq[0].slot.cert;
    CHECK(c->pq[0].seen_uniq == st_a.st_ino
          && c->pq[0].seen_mtime_ns == st_a.st_mtim.tv_nsec
          && c->pq[0].seen_ctime.tv_nsec == st_a.st_ctim.tv_nsec);
    mtim = st_a.st_mtim;
    mtim.tv_nsec = mtim.tv_nsec == 0 ? 1 : mtim.tv_nsec - 1;
    write_pq_variant(PQL, 0);
    pq_stat(PQL, pq_files[0], &st_c);
    CHECK(st_c.st_size == st_a.st_size);
    set_pq_mtim(PQL, &st_a.st_mtim);
    pq_fake_mtim_ns = mtim.tv_nsec;
    c = pq_step("charge: E on the recorded second, other nanosecond, read",
                PQL);
    CHECK(io_opens() == 111 && io_reads() == 100);
    CHECK(c->pq[0].slot.cert != held0 && c->pq[0].backoff == 0);
    CHECK(c->pq[0].seen_uniq == st_a.st_ino
          && c->pq[0].seen_mtime_ns == mtim.tv_nsec);
    held0 = c->pq[0].slot.cert;
    write_pq_variant(PQL, 0);
    set_pq_mtim(PQL, &st_a.st_mtim);
    pq_fake_ctim.tv_nsec = pq_fake_ctim.tv_nsec == 0
                           ? 1 : pq_fake_ctim.tv_nsec - 1;
    c = pq_step("charge: F on E's mtime, other change time, read", PQL);
    CHECK(io_opens() == 111 && io_reads() == 100);
    CHECK(c->pq[0].slot.cert != held0 && c->pq[0].backoff == 0);
    (void) pq_step("charge: F unchanged", PQL);
    CHECK(io_opens() == 111 && io_reads() == 0);
    pq_fake_mtim_ns = -1;
#endif

    /* Back on real inodes: a distinct mtime makes the triple differ. */
    pq_fake_ino = 0;
    set_pq_mtime(PQL, st_a.st_mtime - 200);
    c = pq_step("charge: C on its real inode, re-read", PQL);
    CHECK(io_reads() == 100);
    check_pq_holds(c, 0, PQL);
    (void) pq_step("charge: C unchanged", PQL);
    CHECK(io_opens() == 111 && io_reads() == 0);
    check_tally();
    pq_v1 = 0;
    puts("PASS PQ variants: one unit per read, extra reads owed, reserve "
         "untouched, none for a read an allocation failure stops");
}

/* Replace PQL's standalone snapshot by one with the same size and times. */
static void
pq_replace_same(const struct stat *was)
{
    struct stat  st;

    write_pq_variant(PQL, 0);
    set_pq_mtim(PQL, &was->st_mtim);
    pq_stat(PQL, pq_files[0], &st);
    CHECK(st.st_size == was->st_size);
}

/*
 * A new snapshot whose inode, size and times all equal the recorded ones is
 * told apart by its generation id, read from the file's first bytes without a
 * charge. When those cannot be read, the held generation stays and the file
 * is tried again.
 */
static void
check_pq_variant_generation(void)
{
    X509 *held;
    struct stat st;
    unsigned heads;
    ngx_autocert_cert_t *c;

    write_pq_variant(PQL, 0);
    pq_stat(PQL, pq_files[0], &st);
    pq_fake_ino = st.st_ino;
    pq_fake_ctim = st.st_ctim;
    pq_fake_mtim_ns = st.st_mtim.tv_nsec;
    pq_fake_path = 0;
    c = pq_step("generation: A read", PQL);
    CHECK(io_reads() == 100 && c->pq[0].backoff == 0);
    held = c->pq[0].slot.cert;
    heads = pq_heads;
    c = pq_step("generation: A unchanged", PQL);
    CHECK(io_opens() == 111 && io_reads() == 0 && pq_heads - heads == 3);
    CHECK(ngx_autocert_cache_loadcap.spent == 1);
    CHECK(c->pq[0].slot.cert == held);

    pq_replace_same(&st);
    c = pq_step("generation: B on A's identity, read", PQL);
    CHECK(io_opens() == 111 && io_reads() == 100);
    CHECK(ngx_autocert_cache_loadcap.spent == 2);
    CHECK(c->pq[0].slot.cert != held && c->pq[0].backoff == 0);
    held = c->pq[0].slot.cert;
    (void) pq_step("generation: B unchanged", PQL);
    CHECK(io_opens() == 111 && io_reads() == 0);

    pq_replace_same(&st);
    pq_short_head = 1;
    c = pq_step("generation: C's first bytes short", PQL);
    CHECK(!pq_short_head && io_opens() == 111 && io_reads() == 0);
    CHECK(ngx_autocert_cache_loadcap.spent == 1);
    CHECK(c->pq[0].slot.cert == held && c->pq[0].backoff == 1
          && c->pq[0].retry == ngx_time() + 1);
    c = pq_step("generation: C read", PQL);
    CHECK(io_reads() == 100);
    CHECK(c->pq[0].slot.cert != held && c->pq[0].backoff == 0);

    pq_fake_ino = 0;
    pq_fake_mtim_ns = -1;
    set_pq_mtime(PQL, st.st_mtime - 200);
    c = pq_step("generation: real inode again", PQL);
    CHECK(io_reads() == 100);
    check_pq_holds(c, 0, PQL);
    check_tally();
    puts("PASS PQ variants: a new generation on the same inode, size and "
         "times is read; an unreadable id keeps the held one");
}

/* One handshake for PQL: classical reloads (each enabled slot's fullchain
 * opened `chain` times), variant reads, units, owed. */
static void
pq_second(const char *step, unsigned chain, unsigned reads, ngx_uint_t spent,
    unsigned owed)
{
    unsigned chains = chain_opens, rsas = chain_rsa_opens;
    ngx_autocert_cert_t *c = pq_step(step, PQL);

    CHECK(chain_opens - chains == chain);
    CHECK(chain_rsa_opens - rsas == ((ctx.slot_mask & 2) ? chain : 0));
    CHECK(io_reads() == reads);
    CHECK(ngx_autocert_cache_loadcap.spent == spent);
    CHECK(ngx_autocert_cache_loadcap.spent_res == 0);
    CHECK(c->checked == ngx_time() && !c->deferred);
    CHECK(c->pq_only == !chain);
    CHECK(c->pq_owed == owed);
}

/* The RSA slot's files for `host`: the fixture leaf re-keyed to RSA. */
static void
write_rsa_leaf(const char *host)
{
    EVP_PKEY *key = ngx_http_autocert_key_generate(
                        NGX_HTTP_AUTOCERT_KEY_RSA2048);
    X509 *cert = X509_dup(leaf);
    char path[512];
    FILE *file;

    CHECK(key != NULL && cert != NULL);
    CHECK(X509_set_pubkey(cert, key) == 1);
    CHECK(X509_sign(cert, key, EVP_sha256()) > 0);
    snprintf(path, sizeof(path), "%s/%s/fullchain.rsa.pem", root, host);
    file = fopen(path, "w");
    CHECK(file != NULL && PEM_write_X509(file, cert) == 1);
    CHECK(fclose(file) == 0);
    snprintf(path, sizeof(path), "%s/%s/privkey.rsa.pem", root, host);
    file = fopen(path, "w");
    CHECK(file != NULL);
    CHECK(PEM_write_PrivateKey(file, key, NULL, NULL, 0, NULL, NULL) == 1);
    CHECK(fchmod(fileno(file), 0600) == 0);
    CHECK(fclose(file) == 0);
    X509_free(cert);
    EVP_PKEY_free(key);
}

static void
remove_rsa_leaf(const char *host)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s/fullchain.rsa.pem", root, host);
    CHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/%s/privkey.rsa.pem", root, host);
    CHECK(unlink(path) == 0);
}

/*
 * D2b: with owed reads left after a PQ-only second, the next second is still
 * classical: PQ-only and classical seconds strictly alternate at the
 * threshold (limit 2 with one slot, 3 with two).
 */
static void
check_pq_variant_alternation(void)
{
    unsigned v;

    track_chain = 1;
    ctx.load_limit = 2;                 /* one slot: reserve 1, general 1 */
    write_pq_variant(PQL, 0);
    write_pq_variant(PQL, 1);
    pq_second("D2b limit 2: classical, owed", 1, 0, 1, 1);
    pq_second("D2b limit 2: PQ only", 0, 100, 1, 1);
    pq_second("D2b limit 2: classical despite owed", 1, 0, 1, 1);
    pq_second("D2b limit 2: PQ only again", 0, 10, 1, 0);
    pq_second("D2b limit 2: classical, settled", 1, 0, 1, 0);
    /* Both slots enabled: every classical second opens EC and RSA
     * fullchains once each, a PQ-only second neither (pq_second). */
    ctx.load_limit = 3;                 /* two slots: reserve 1, general 2 */
    ctx.slot_count = 2;
    ctx.slot_mask = 3;
    write_rsa_leaf(PQL);
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        write_pq_variant(PQL, v);
    }
    pq_second("D2b limit 3: classical, owed", 1, 0, 2, 1);
    CHECK(lookup(PQL)->slots[NGX_AUTOCERT_SLOT_RSA].cert != NULL);
    pq_second("D2b limit 3: PQ only, two reads", 0, 110, 2, 1);
    pq_second("D2b limit 3: classical despite owed", 1, 0, 2, 1);
    pq_second("D2b limit 3: PQ only again", 0, 1, 1, 0);
    pq_second("D2b limit 3: classical, settled", 1, 0, 2, 0);
    ctx.slot_mask = 1;
    ctx.slot_count = 1;
    remove_rsa_leaf(PQL);
    check_tally();
    puts("PASS PQ variants: PQ-only and classical seconds strictly alternate "
         "at the threshold");
}

/*
 * T7: at limit 2 with one slot, a PQ-only read that fails transiently clears
 * the owed bit and backs that variant off; the next seconds are classical and
 * no PQ-only second is granted during the backoff.
 */
static void
check_pq_variant_backoff(void)
{
    ngx_autocert_cert_t *c = lookup(PQL);
    struct stat st;

    ctx.load_limit = 2;                 /* one slot: reserve 1, general 1 */
    write_pq_variant(PQL, 0);
    pq_second("T7: classical, owed", 1, 0, 1, 1);
    pq_chmod(PQL, "standalone", 0640);
    pq_second("T7: PQ only, transient", 0, 0, 1, 0);
    CHECK(io_opens() == 111);
    CHECK(c->pq[0].retry == ngx_time() + 1 && c->pq[0].backoff == 1);
    pq_second("T7: classical, retried", 1, 0, 1, 0);
    CHECK(io_opens() == 111);
    CHECK(c->pq[0].retry == ngx_time() + 2 && c->pq[0].backoff == 2);
    pq_second("T7: classical during backoff", 1, 0, 1, 0);
    CHECK(io_opens() == 11);
    pq_chmod(PQL, "standalone", 0600);
    pq_second("T7: backoff over, read owed", 1, 0, 1, 1);
    pq_second("T7: PQ only, adopted", 0, 100, 1, 0);
    CHECK(c->pq[0].retry == 0 && c->pq[0].backoff == 0);
    check_pq_holds(c, 0, PQL);
    /* A read the budget denies is owed before its buffer is allocated: the
     * armed buffer fault is never reached, so nothing backs off. */
    write_pq_variant(PQL, 0);
    pq_stat(PQL, pq_files[0], &st);
    fail_pnalloc_size = (size_t) st.st_size;
    pq_faults = 0;
    pq_second("T7: classical, denied read owed before its buffer", 1, 0, 1, 1);
    CHECK(pq_faults == 0 && fail_pnalloc_size == (size_t) st.st_size);
    CHECK(c->pq[0].retry == 0 && c->pq[0].backoff == 0);
    fail_pnalloc_size = 0;
    pq_second("T7: PQ only, owed read adopted", 0, 100, 1, 0);
    check_pq_holds(c, 0, PQL);
    puts("PASS PQ variants: a transient PQ-only failure backs off and leaves "
         "nothing owed; a denied read is owed before any allocation");
}

/*
 * The paid unit goes to the variant denied longest ago, so a variant
 * that changes before every refresh cannot keep a stable owed one from being
 * read: off the threshold (limit 3, one slot) with alternate-1 re-changed
 * before every paid window, and at the threshold (limit 2, one slot) with
 * standalone re-changed before every PQ-only second. Every scan still opens
 * all three variants; the reserve is never spent.
 */
static void
check_pq_variant_rotation(void)
{
    ngx_autocert_cert_t *c = lookup(PQL);
    unsigned v;

    ctx.load_limit = 3;                 /* one slot: reserve 1, general 2 */
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        write_pq_variant(PQL, v);
    }
    pq_second("rotation limit 3: standalone read, alternates owed", 1, 100,
              2, 1);
    CHECK(io_opens() == 111 && c->pq_order[0] == 1);
    write_pq_variant(PQL, 1);
    pq_second("rotation limit 3: alternate-1 owed first", 1, 10, 2, 1);
    CHECK(io_opens() == 111 && c->pq_order[0] == 2);
    check_pq_holds(c, 1, PQL);
    write_pq_variant(PQL, 1);
    pq_second("rotation limit 3: alternate-2 despite alternate-1 change", 1, 1,
              2, 1);
    CHECK(io_opens() == 111 && c->pq_order[0] == 1);
    check_pq_holds(c, 2, PQL);
    pq_second("rotation limit 3: alternate-1, settled", 1, 10, 2, 0);
    CHECK(c->pq_order[0] == 0);
    check_pq_holds(c, 1, PQL);

    ctx.load_limit = 2;                 /* one slot: reserve 1, general 1 */
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        write_pq_variant(PQL, v);
    }
    pq_second("T8 limit 2: classical, all owed", 1, 0, 1, 1);
    CHECK(c->pq_order[0] == 0);
    write_pq_variant(PQL, 0);
    pq_second("T8 limit 2: PQ only, standalone", 0, 100, 1, 1);
    CHECK(c->pq_order[0] == 1);
    check_pq_holds(c, 0, PQL);
    pq_second("T8 limit 2: classical", 1, 0, 1, 1);
    write_pq_variant(PQL, 0);
    pq_second("T8 limit 2: PQ only, alternate-1 despite standalone change",
              0, 10, 1, 1);
    CHECK(c->pq_order[0] == 2);
    check_pq_holds(c, 1, PQL);
    pq_second("T8 limit 2: classical again", 1, 0, 1, 1);
    write_pq_variant(PQL, 0);
    pq_second("T8 limit 2: PQ only, alternate-2 despite standalone change",
              0, 1, 1, 1);
    CHECK(c->pq_order[0] == 0);
    check_pq_holds(c, 2, PQL);
    pq_second("T8 limit 2: classical, standalone owed", 1, 0, 1, 1);
    pq_second("T8 limit 2: PQ only, settled", 0, 100, 1, 0);
    check_pq_holds(c, 0, PQL);

    /* Staggered denials: standalone is denied one second before alternate-2
     * and is read first, though alternate-2 follows alternate-1 in index
     * order. */
    write_pq_variant(PQL, 0);
    write_pq_variant(PQL, 1);
    pq_second("age limit 2: classical, two owed", 1, 0, 1, 1);
    pq_second("age limit 2: PQ only, standalone", 0, 100, 1, 1);
    write_pq_variant(PQL, 0);
    pq_second("age limit 2: classical, standalone denied again", 1, 0, 1, 1);
    write_pq_variant(PQL, 2);
    pq_second("age limit 2: PQ only, alternate-1, alternate-2 denied",
              0, 10, 1, 1);
    pq_second("age limit 2: classical, both still owed", 1, 0, 1, 1);
    pq_second("age limit 2: PQ only, the older denial", 0, 100, 1, 1);
    CHECK(io_opens() == 111);
    check_pq_holds(c, 0, PQL);
    pq_second("age limit 2: classical, alternate-2 owed", 1, 0, 1, 1);
    pq_second("age limit 2: PQ only, settled", 0, 1, 1, 0);
    check_pq_holds(c, 2, PQL);
    check_tally();
    ctx.load_limit = 0;
    track_chain = 0;
    puts("PASS PQ variants: the paid read goes to the longest denied variant, "
         "so a re-changed variant cannot starve another");
}

/*
 * D3: the per-worker byte cap. Replacement counts only the net change; a
 * snapshot that would pass the cap is refused before any charge or read, kept
 * transient (backoff, seen not recorded) with the last good generation; it is
 * adopted once room frees and the backoff elapses.
 */
static void
check_pq_variant_cap(void)
{
    ngx_autocert_cert_t *c;
    struct stat st;
    X509 *held;
    off_t size;

    issue(PQO);
    write_leaf(PQO);
    write_pq_variant(PQO, 0);
    ctx.load_limit = 8;                 /* reserve 2, general 6 */
    c = pq_step("cap: cold", PQO);
    size = c->pq[0].slot.size;
    pq_offset = NGX_AUTOCERT_PQ_CACHE_BYTES_MAX - ngx_autocert_cache_pq_bytes;
    ngx_autocert_cache_pq_bytes += pq_offset;
    write_pq_variant(PQO, 0);
    pq_stat(PQO, "standalone", &st);
    CHECK(st.st_size == size);
    c = pq_step("cap: same-size replacement at the cap", PQO);
    CHECK(io_reads() == 100);
    check_pq_holds(c, 0, PQO);
    check_tally();
    held = c->pq[0].slot.cert;
    write_pq_file(PQO, "standalone", "standalone", PQO,
                  PQO ",DNS:grown." PQO, 0);
    pq_stat(PQO, "standalone", &st);
    CHECK(st.st_size > size);
    write_pq_variant(PQO, 1);
    c = pq_step("cap: growth and new variant refused", PQO);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(ngx_autocert_cache_loadcap.spent == 1 && !c->pq_owed);
    CHECK(c->pq[0].slot.cert == held && c->pq[1].slot.cert == NULL);
    CHECK(c->pq[0].seen_uniq != st.st_ino);
    CHECK(c->pq[1].seen_uniq != pq_ino(PQO, "alternate-1"));
    CHECK(c->pq[0].retry == ngx_time() + 1 && c->pq[1].retry == ngx_time() + 1);
    check_tally();
    c = pq_step("cap: still full", PQO);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(c->pq[0].retry == ngx_time() + 2 && c->pq[1].backoff == 2);
    ngx_autocert_cache_pq_bytes -= pq_offset;
    pq_offset = 0;
    pq_step("cap: room, backoff pending", PQO);
    CHECK(io_opens() == 1 && io_reads() == 0);
    c = pq_step("cap: adopted after backoff", PQO);
    CHECK(io_reads() == 110);
    CHECK(ngx_autocert_cache_loadcap.spent == 3);
    check_pq_holds(c, 0, PQO);
    check_pq_holds(c, 1, PQO);
    CHECK(c->pq[0].retry == 0 && c->pq[1].backoff == 0);
    check_tally();
    ctx.load_limit = 0;
    puts("PASS PQ variants: per-worker byte cap refuses, keeps last good, "
         "charges nothing and adopts after room and backoff");
}

#define SWEEP_NAMES (NGX_AUTOCERT_PQ_SWEEP_MAX + 4)

static unsigned
sweep_held(void)
{
    char host[80];
    unsigned i, held = 0;

    for (i = 0; i < SWEEP_NAMES; i++) {
        snprintf(host, sizeof(host), "sweep%u.example.com", i);
        held += lookup(host)->pq[0].slot.cert != NULL;
    }
    return held;
}

/*
 * T9: expired generations of idle names are released by another name's
 * refresh, in time for its own load at the byte cap and also under a
 * policy-off server. Valid ones stay, no PQ file of the idle name is touched,
 * and one second visits at most NGX_AUTOCERT_PQ_SWEEP_MAX entries.
 */
static void
check_pq_variant_sweep(void)
{
    ngx_autocert_cert_t *c, *idle;
    X509 *held;
    char host[80];
    time_t bound, checked;
    unsigned i, left;

    issue(PQS);
    write_leaf(PQS);
    write_pq_file(PQS, "standalone", "standalone", PQS,
                  PQS ",DNS:grown." PQS, ngx_time() + 3);
    write_pq_variant(PQS, 1);
    idle = pq_step("sweep: idle name, cold", PQS);
    check_pq_holds(idle, 0, PQS);
    check_pq_holds(idle, 1, PQS);
    held = idle->pq[1].slot.cert;
    checked = idle->checked;
    pq_offset = NGX_AUTOCERT_PQ_CACHE_BYTES_MAX - ngx_autocert_cache_pq_bytes;
    ngx_autocert_cache_pq_bytes += pq_offset;
    write_pq_variant(PQO, 2);
    c = pq_step("sweep: not expired, cap full", PQO);
    CHECK(io_opens() == 111 && io_reads() == 0);
    CHECK(idle->pq[0].slot.cert != NULL && c->pq[2].slot.cert == NULL);
    CHECK(c->pq[2].backoff == 1);
    ngx_cached_time->sec += 2;
    c = pq_step("sweep: expired, room for another name", PQO);
    CHECK(io_opens() == 111 && io_reads() == 1);
    CHECK(idle->pq[0].slot.cert == NULL && idle->pq[1].slot.cert == held);
    CHECK(idle->checked == checked);
    check_pq_holds(c, 2, PQO);
    check_tally();
    ngx_autocert_cache_pq_bytes -= pq_offset;
    pq_offset = 0;

    write_pq_file(PQS, "standalone", "standalone", PQS, PQS, ngx_time() + 2);
    idle = pq_step("sweep: idle name again", PQS);
    check_pq_holds(idle, 0, PQS);
    held = idle->pq[1].slot.cert;
    ngx_cached_time->sec += 2;
    vhost.pq_load = 0;
    pq_step("sweep: policy off", PQO);
    CHECK(io_opens() == 0);
    CHECK(idle->pq[0].slot.cert == NULL && idle->pq[1].slot.cert == held);
    check_tally();
    vhost.pq_load = 1;

    bound = ngx_time() + SWEEP_NAMES + 2;
    for (i = 0; i < SWEEP_NAMES; i++) {
        snprintf(host, sizeof(host), "sweep%u.example.com", i);
        issue(host);
        write_leaf(host);
        write_pq_file(host, "standalone", "standalone", host, host, bound);
        pq_step("sweep: many idle names", host);
    }
    CHECK(sweep_held() == SWEEP_NAMES);
    ngx_cached_time->sec = bound;
    vhost.pq_load = 0;
    pq_step("sweep: first pass", PQO);
    left = sweep_held();
    CHECK(left < SWEEP_NAMES);
    CHECK(left >= SWEEP_NAMES - NGX_AUTOCERT_PQ_SWEEP_MAX);
    check_step = "sweep: once a second";
    SSL_free(serve(PQV, 1));
    CHECK(lookup(PQV)->checked == ngx_time());      /* admitted as well */
    CHECK(sweep_held() == left);
    pq_step("sweep: second pass", PQO);
    CHECK(sweep_held() == 0);
    CHECK(idle->pq[1].slot.cert == held);
    check_tally();
    vhost.pq_load = 1;

    for (i = 0; i < SWEEP_NAMES; i++) {
        snprintf(host, sizeof(host), "sweep%u.example.com", i);
        remove_leaf(host);
        remove_pq_segment(host);
    }
    puts("PASS PQ variants: expired generations of idle names are released "
         "by other names' refreshes, valid ones stay, bounded per second");
}

/* D5: a worker reload releases every variant; the next refresh cold-loads. */
static void
check_pq_variant_reload(void)
{
    ngx_autocert_cert_t *c;
    unsigned v;

    write_pq_variant(PQV, 0);
    write_pq_variant(PQV, 2);
    ngx_autocert_serve_reload();
    CHECK(ngx_autocert_cache_pq_bytes == 0);
    c = pq_step("reload: cold cache", PQV);
    CHECK(c != NULL && c->pq_checked);
    CHECK(io_opens() == 111 && io_reads() == 111);
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        check_pq_holds(c, v, PQV);
    }
    check_tally();
    puts("PASS PQ variants: reload releases every variant, next admission "
         "cold-loads all");
}

/*
 * D5: LRU eviction releases every variant and its charge; references a
 * connection holds stay valid and are freed by their own release only. Runs
 * on the cache check_pq_variant_reload() left (PQV, older than PQE): exactly
 * NGX_AUTOCERT_REQUESTS_MAX runtime fills evict PQE, PQV one fill earlier.
 */
static void
check_pq_variant_evict(void)
{
    ngx_autocert_cert_t *c;
    X509 *x[NGX_AUTOCERT_PQ_NVARIANTS];
    EVP_PKEY *k[NGX_AUTOCERT_PQ_NVARIANTS];
    off_t own = 0;
    char host[80];
    unsigned i, v;

    issue(PQE);
    write_leaf(PQE);
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        write_pq_variant(PQE, v);
    }
    c = pq_step("evict: cold", PQE);
    CHECK(io_reads() == 111);
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        x[v] = c->pq[v].slot.cert;
        k[v] = c->pq[v].slot.key;
        CHECK(X509_up_ref(x[v]) == 1 && EVP_PKEY_up_ref(k[v]) == 1);
        own += c->pq[v].slot.size;
    }
    CHECK(own == pq_entry_bytes(c) && own > 0);
    CHECK(ngx_autocert_cache_pq_bytes == own + pq_entry_bytes(lookup(PQV)));
    gc();
    vhost.pq_load = 0;
    check_step = "evict: runtime fills";
    for (i = 0; i < NGX_AUTOCERT_REQUESTS_MAX; i++) {
        CHECK(lookup(PQE) == c);
        snprintf(host, sizeof(host), "evict%u.example.com", i);
        write_leaf(host);
        issue(host);
        SSL_free(serve(host, 1));
        gc();
    }
    CHECK(lookup(PQE) == NULL && lookup(PQV) == NULL);
    CHECK(ngx_autocert_cache_pq_bytes == 0);       /* fills hold no PQ */
    CHECK(ngx_queue_empty(&ngx_autocert_cache_pq_queue));
    check_tally();
    for (v = 0; v < NGX_AUTOCERT_PQ_NVARIANTS; v++) {
        CHECK(X509_check_private_key(x[v], k[v]) == 1);
        X509_free(x[v]);
        EVP_PKEY_free(k[v]);
    }
    for (i = 0; i < NGX_AUTOCERT_REQUESTS_MAX; i++) {
        snprintf(host, sizeof(host), "evict%u.example.com", i);
        remove_leaf(host);
    }
    check_step = NULL;
    puts("PASS PQ variants: LRU eviction releases every variant charge, "
         "external references outlive it");
}

static void
check_pq_variants(void)
{
    if (!pq_supported("PQ variants")) {
        return;
    }
    check_pq_variant_cold();
    check_pq_variant_independence();
    check_pq_variant_reject();
    check_pq_variant_retry();
    check_pq_fd_tracker();
    check_pq_name_check();
    check_pq_variant_charge();
    check_pq_variant_generation();
    check_pq_variant_alternation();
    check_pq_variant_backoff();
    check_pq_variant_rotation();
    check_pq_variant_cap();
    check_pq_variant_sweep();
    check_pq_variant_reload();
    gc_n(5 + SWEEP_NAMES);              /* PQV, PQM, PQL, PQO, PQS, sweep */
    check_pq_variant_evict();
    vhost.pq_load = 0;
    check_step = NULL;
    remove_pq_segment(PQV);
    remove_pq_segment(PQM);
    remove_pq_segment(PQL);
    remove_pq_segment(PQO);
    remove_pq_segment(PQS);
    remove_pq_segment(PQE);
    remove_leaf(PQV);
    remove_leaf(PQM);
    remove_leaf(PQL);
    remove_leaf(PQO);
    remove_leaf(PQS);
    remove_leaf(PQE);
}

/*
 * PQC-13a selection. PQS holds a standalone whose leaf is issued by PQS_CA
 * and whose one intermediate is issued by PQS_ROOT; PQS0 holds none.
 */
#define PQS       "pqs.example.com"
#define PQS0      "pqs0.example.com"
#define PQS_CA    "PQS Issuing CA"
#define PQS_ROOT  "PQS Root CA"

/* ecdsa_secp256r1_sha256 then mldsa65; ecdsa and rsa_pss_rsae_sha256;
 * mldsa44 and mldsa87 (draft-ietf-tls-mldsa). */
static const unsigned pqs_offer_pq[] = { 0x0403, 0x0905 };
static const unsigned pqs_offer_classic[] = { 0x0403, 0x0804 };
static const unsigned pqs_offer_other[] = { 0x0904, 0x0906 };
/* The parameter set of the standalone that pqs_serve() expects. */
static const char *pqs_alg = "ML-DSA-65";

/* Append a name of one CN `cn` to `cas`, or an empty name when cn is "". */
static STACK_OF(X509_NAME) *
pqs_cas_add(STACK_OF(X509_NAME) *cas, const char *cn)
{
    X509_NAME *name = X509_NAME_new();

    CHECK(cas != NULL && name != NULL);
    if (*cn != '\0') {
        CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                         (const u_char *) cn, -1, -1, 0)
              == 1);
    }
    CHECK(sk_X509_NAME_push(cas, name) > 0);
    return cas;
}

static STACK_OF(X509_NAME) *
pqs_cas(const char *cn)
{
    return pqs_cas_add(sk_X509_NAME_new_null(), cn);
}

/* Set the next ClientHello; the fake list is owned here. */
static void
pqs_client(int version, const unsigned *offer, int n,
    STACK_OF(X509_NAME) *cas)
{
    fake_tls_version = version;
    fake_sigalgs = offer;
    fake_nsigalgs = n;
    sk_X509_NAME_pop_free(fake_cas, X509_NAME_free);
    fake_cas = cas;
    fake_version_calls = fake_sigalg_calls = fake_ca_calls = 0;
    fake_chain_rv = FAKE_CHAIN_OK;
    fake_chain_err = 0;
    fake_chain_calls = 0;
}

/* Certificates the SSL would present. Moves its current certificate. */
static int
pqs_certs(SSL *ssl)
{
    int n = 0;

    if (SSL_set_current_cert(ssl, SSL_CERT_SET_FIRST) == 1) {
        do {
            n++;
        } while (SSL_set_current_cert(ssl, SSL_CERT_SET_NEXT) == 1);
    }
    return n;
}

/* A context seeded with an EC certificate and key, so an SSL built from it
 * inherits that pair before cert_cb runs (the shared ssl_ctx has none). A PQ
 * install that adds next to it instead of replacing it shows as two certs. */
static SSL_CTX *pqs_seed_ctx;
/* Set to serve in the second of the previous handshake. */
static int pqs_same_second;

static SSL_CTX *
pqs_seeded_ctx(void)
{
    EVP_PKEY *key;
    X509 *cert;
    SSL *probe;

    if (pqs_seed_ctx != NULL) {
        return pqs_seed_ctx;
    }
    key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    cert = X509_new();
    pqs_seed_ctx = SSL_CTX_new(TLS_method());
    CHECK(key != NULL && cert != NULL && pqs_seed_ctx != NULL);
    CHECK(X509_set_version(cert, 2) == 1);
    CHECK(X509_gmtime_adj(X509_getm_notBefore(cert), -60) != NULL);
    CHECK(X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != NULL);
    CHECK(X509_set_pubkey(cert, key) == 1);
    CHECK(X509_sign(cert, key, EVP_sha256()) > 0);
    CHECK(SSL_CTX_use_certificate(pqs_seed_ctx, cert) == 1);
    CHECK(SSL_CTX_use_PrivateKey(pqs_seed_ctx, key) == 1);
    X509_free(cert);
    EVP_PKEY_free(key);
    probe = SSL_new(pqs_seed_ctx);
    CHECK(probe != NULL && pqs_certs(probe) == 1);   /* the inherited pair */
    SSL_free(probe);
    return pqs_seed_ctx;
}

/* Serve `host`: the held standalone alone with its chain when pq, else the
 * classical EC slot. The PQ case starts from the seeded EC pair, so the
 * exclusivity check tells replaced from added. */
static SSL *
pqs_serve(const char *step, const char *host, int pq)
{
    ngx_autocert_cert_t *c;
    STACK_OF(X509) *chain = NULL;
    SSL *ssl;

    check_step = step;
    ngx_cached_time->sec += !pqs_same_second;
    if (pq) {
        serve_ctx = pqs_seeded_ctx();
    }
    ssl = serve(host, 1);
    serve_ctx = NULL;
    c = lookup(host);
    CHECK(c != NULL);
    if (pq) {
        CHECK(SSL_get_certificate(ssl) == c->pq[0].slot.cert);
        CHECK(EVP_PKEY_is_a(SSL_get_privatekey(ssl), pqs_alg));
        CHECK(SSL_get0_chain_certs(ssl, &chain) == 1);
        CHECK(chain != NULL && sk_X509_num(chain) == 1);
        CHECK(sk_X509_value(chain, 0) == sk_X509_value(c->pq[0].slot.chain, 0));
    } else {
        CHECK(SSL_get_certificate(ssl) == c->slots[0].cert);
        CHECK(EVP_PKEY_is_a(SSL_get_privatekey(ssl), "EC"));
    }
    CHECK(pqs_certs(ssl) == 1);
    return ssl;
}

/* An ML-DSA-65 leaf of `key` with SANs `san` (an X509V3 conf list), valid
 * from `not_before` to `not_after`, issued by CN `issuer` (NULL: empty). */
static X509 *
pqs_leaf(EVP_PKEY *key, const char *san, time_t not_before, time_t not_after,
    const char *issuer)
{
    X509 *cert = X509_new();
    X509_EXTENSION *ext;

    CHECK(cert != NULL && X509_set_version(cert, 2) == 1);
    CHECK(ASN1_TIME_set(X509_getm_notBefore(cert), not_before) != NULL);
    CHECK(ASN1_TIME_set(X509_getm_notAfter(cert), not_after) != NULL);
    CHECK(X509_set_pubkey(cert, key) == 1);
    if (issuer != NULL) {
        pq_set_issuer(cert, issuer);
    }
    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    CHECK(ext != NULL && X509_add_ext(cert, ext, -1) == 1);
    X509_EXTENSION_free(ext);
    CHECK(X509_sign(cert, key, NULL) > 0);
    return cert;
}

/*
 * The validity and name predicate on its own: both bounds, a wildcard SAN
 * covering one full label only (never a partial label), a DNS SNI against
 * DNS SANs only, a connection without SNI against its local IP's iPAddress
 * SAN only, an IP-literal SNI never; no case leaves an error queued.
 */
static void
check_pq_selectable(void)
{
    static const struct {
        const char *san;
        long        not_before, not_after;
        const char *host;
        ngx_uint_t  sni, want;
    } cases[] = {
        { "DNS:" PQS, -60, 86400, PQS, 1, 1 },
        { "DNS:" PQS, 0, 86400, PQS, 1, 1 },             /* starts now */
        { "DNS:" PQS, -7200, -60, PQS, 1, 0 },           /* expired */
        { "DNS:" PQS, -7200, 0, PQS, 1, 0 },             /* ends now */
        { "DNS:" PQS, 60, 86400, PQS, 1, 0 },            /* not yet valid */
        { "DNS:*.wild.example.com", -60, 86400, "a.wild.example.com", 1, 1 },
        { "DNS:*.wild.example.com", -60, 86400, "b.a.wild.example.com", 1, 0 },
        { "DNS:*.wild.example.com", -60, 86400, "wild.example.com", 1, 0 },
        /* A partial-label wildcard never covers a host; a full-label one
         * and an exact SAN do. */
        { "DNS:w*.example.com", -60, 86400, "www.example.com", 1, 0 },
        { "DNS:*.example.com", -60, 86400, "www.example.com", 1, 1 },
        { "DNS:www.example.com", -60, 86400, "www.example.com", 1, 1 },
        { "DNS:" PQS, -60, 86400, "other.example.org", 1, 0 },
        { "IP:192.0.2.7", -60, 86400, PQS, 1, 0 },       /* IP leaf, DNS SNI */
        { "DNS:" PQS, -60, 86400, "192.0.2.7", 0, 0 },   /* DNS leaf, IP */
        { "IP:192.0.2.7", -60, 86400, "192.0.2.7", 0, 1 },
        { "IP:192.0.2.7", -60, 86400, "192.0.2.8", 0, 0 },
        { "IP:192.0.2.7", -60, 86400, "192.0.2.7", 1, 0 },   /* IP SNI */
#if (NGX_HAVE_INET6)
        { "IP:2001:db8::7", -60, 86400, "2001:db8::7", 0, 1 },
#endif
    };
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    ngx_autocert_slot_t sl;
    time_t now = ngx_time();
    ngx_str_t host;
    char step[80];
    unsigned i;

    CHECK(key != NULL);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        snprintf(step, sizeof(step), "selectable case %u", i);
        check_step = step;
        ngx_memzero(&sl, sizeof(sl));
        sl.cert = pqs_leaf(key, cases[i].san, now + cases[i].not_before,
                           now + cases[i].not_after, NULL);
        sl.key = key;
        CHECK(ngx_autocert_slot_validity(&sl) == NGX_OK);
        host = str(cases[i].host);
        ERR_clear_error();
        CHECK(ngx_autocert_pq_selectable(&sl, &host, cases[i].sni, now)
              == cases[i].want);
        CHECK(ERR_peek_error() == 0);
        if (i == 0) {                                /* no key, no install */
            sl.key = NULL;
            CHECK(ngx_autocert_pq_selectable(&sl, &host, 1, now) == 0);
        }
        X509_free(sl.cert);
    }

    /* The chain's own windows: a valid leaf never rescues an expired or
     * not-yet-valid intermediate, and a valid one is selected. */
    {
        static const struct {
            const char *what;
            long        not_before, not_after;
            ngx_uint_t  want;
        } inter[] = {
            { "valid intermediate", -60, 86400, 1 },
            { "expired intermediate", -7200, -60, 0 },
            { "intermediate ends now", -7200, 0, 0 },
            { "not-yet-valid intermediate", 60, 86400, 0 },
            { "intermediate starts now", 0, 86400, 1 },
        };

        host = str(PQS);
        for (i = 0; i < sizeof(inter) / sizeof(inter[0]); i++) {
            check_step = inter[i].what;
            ngx_memzero(&sl, sizeof(sl));
            sl.cert = pqs_leaf(key, "DNS:" PQS, now - 60, now + 86400, NULL);
            sl.key = key;
            sl.chain = sk_X509_new_null();
            CHECK(sl.chain != NULL);
            CHECK(sk_X509_push(sl.chain,
                               pqs_leaf(key, "DNS:" PQS,
                                        now + inter[i].not_before,
                                        now + inter[i].not_after, NULL)) > 0);
            CHECK(ngx_autocert_slot_validity(&sl) == NGX_OK);
            ERR_clear_error();
            CHECK(ngx_autocert_pq_selectable(&sl, &host, 1, now)
                  == inter[i].want);
            CHECK(ERR_peek_error() == 0);
            sk_X509_pop_free(sl.chain, X509_free);
            X509_free(sl.cert);
        }
    }
    EVP_PKEY_free(key);
    check_step = NULL;
}

/*
 * The trust signal on its own: a certificate_authorities name equal to the
 * leaf's issuer or an intermediate's, wherever it sits in the list; never an
 * unrelated name, an absent or empty list, an intermediate's issuer once the
 * chain is gone, or an empty issuer even against an empty name.
 */
static void
check_pq_trusts(void)
{
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    ngx_autocert_slot_t sl;
    time_t now = ngx_time();
    SSL *ssl = SSL_new(ssl_ctx);
    X509 *inter;

    CHECK(key != NULL && ssl != NULL);
    check_step = "trust signal";
    ngx_memzero(&sl, sizeof(sl));
    sl.cert = pqs_leaf(key, "DNS:" PQS, now - 60, now + 86400, PQS_CA);
    sl.key = key;
    sl.chain = sk_X509_new_null();
    inter = pqs_leaf(key, "DNS:" PQS, now - 60, now + 86400, PQS_ROOT);
    CHECK(sl.chain != NULL && sk_X509_push(sl.chain, inter) > 0);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 1);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_ROOT));
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 1);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2,
               pqs_cas_add(pqs_cas_add(pqs_cas("Unrelated CA"), ""),
                           PQS_ROOT));
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 1);
    CHECK(fake_ca_calls == 1);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas("Unrelated CA"));
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 0);
    /* A failed name compare is no match and queues nothing, whether the
     * verdict then rejects or a later name accepts. */
    ERR_clear_error();
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    fail_name_cmp = 1;
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 0);
    CHECK(fail_name_cmp == 0 && ERR_peek_error() == 0);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2,
               pqs_cas_add(pqs_cas(PQS_CA), PQS_ROOT));
    fail_name_cmp = 1;
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 1);
    CHECK(fail_name_cmp == 0 && ERR_peek_error() == 0);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, NULL);
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 0);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, sk_X509_NAME_new_null());
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 0);
    sk_X509_pop_free(sl.chain, X509_free);
    sl.chain = NULL;
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_ROOT));
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 0);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 1);
    X509_free(sl.cert);
    sl.cert = pqs_leaf(key, "DNS:" PQS, now - 60, now + 86400, NULL);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(""));
    CHECK(ngx_autocert_pq_client_trusts(ssl, &sl) == 0);
    pqs_client(0, NULL, 0, NULL);
    X509_free(sl.cert);
    EVP_PKEY_free(key);
    SSL_free(ssl);
    check_step = NULL;
}

#if defined(CACHE_TEST_EXPECT_STRICT) && !NGX_AUTOCERT_REQUIRE_AUTH_TEST
#error "strict worker-cache fixture requires strict authentication"
#endif

#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
static void
check_strict_alpn(void)
{
    ngx_shm_zone_t zone = { .shm = { .size = 256 * 1024, .log = cycle.log } };
    ngx_connection_t connection = { .log = cycle.log };
    ngx_str_t name = ngx_string(PQS);
    ngx_str_t keyauth = ngx_string("fixture-token.test-thumbprint");
    ngx_slab_pool_t *slab;
    void *arena;
    uint64_t publication;
    SSL *ssl;
    int index = ngx_autocert_alpn_conn_index;

    CHECK(posix_memalign(&arena, ngx_pagesize, zone.shm.size) == 0);
    ngx_memzero(arena, zone.shm.size);
    zone.shm.addr = arena;
    slab = arena;
    slab->addr = zone.shm.addr;
    slab->end = slab->addr + zone.shm.size;
    slab->min_shift = 3;
    CHECK(ngx_shmtx_create(&slab->mutex, &slab->lock, NULL) == NGX_OK);
    ngx_slab_init(slab);
    CHECK(ngx_autocert_alpn_init_zone(&zone, NULL) == NGX_OK);
    CHECK(ngx_autocert_alpn_publish_answer(&zone, &name, &keyauth, cycle.log,
                                          0, &publication) == NGX_OK);

    connection.pool = ngx_create_pool(4096, cycle.log);
    CHECK(connection.pool != NULL);
    ssl = SSL_new(ssl_ctx);
    CHECK(ssl != NULL && SSL_set_tlsext_host_name(ssl, PQS) == 1);
    CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, &connection) == 1);
    ngx_autocert_alpn_conn_index = SSL_get_ex_new_index(0, NULL, NULL, NULL,
                                                       NULL);
    CHECK(ngx_autocert_alpn_conn_index >= 0);
    CHECK(SSL_set_ex_data(ssl, ngx_autocert_alpn_conn_index, &connection) == 1);
    ctx.alpn_zone = &zone;

    vhost.pq_load = NGX_AUTOCERT_PQ_SERVE_AUTO;
    check_step = "auto serves an ordinary ALPN challenge";
    CHECK(ngx_http_autocert_cert_cb(ssl, &vhost) == 1);
    CHECK(ngx_autocert_alpn_release(&zone, &name, publication) == NGX_OK);
    CHECK(ngx_autocert_alpn_publish_answer(&zone, &name, &keyauth, cycle.log,
                                          1, &publication) == NGX_OK);
    check_step = "auto refuses a strict ALPN challenge";
    CHECK(ngx_http_autocert_cert_cb(ssl, &vhost) == 0);
    vhost.pq_load = NGX_AUTOCERT_PQ_SERVE_REQUIRE;
    check_step = "require serves a strict ALPN challenge";
    CHECK(ngx_http_autocert_cert_cb(ssl, &vhost) == 1);
    CHECK(ngx_autocert_alpn_release(&zone, &name, publication) == NGX_OK);

    ctx.alpn_zone = NULL;
    ngx_autocert_alpn_conn_index = index;
    vhost.pq_load = NGX_AUTOCERT_PQ_SERVE_AUTO;
    SSL_free(ssl);
    ngx_destroy_pool(connection.pool);
    free(zone.shm.addr);
    check_step = NULL;
    puts("PASS ALPN challenge eligibility");
}


static ngx_int_t
strict_consumer(SSL *ssl, void *arg)
{
    ngx_int_t *input = arg;
    ngx_int_t verdict = *input;

    *input = NGX_AGAIN;                 /* prove the callback was invoked */
    if (verdict == NGX_OK) {
        CHECK(SSL_use_certificate(ssl, leaf) == 1);
        CHECK(SSL_use_PrivateKey(ssl, leaf_key) == 1);
    }
    return verdict;
}


static void
check_pq_strict_callback(ngx_autocert_pq_variant_t *pv)
{
    static const struct {
        const char *label;
        ngx_int_t verdict;
        int accepted, bad_key, proven;
    } cases[] = {
        { "strict consumer NGX_ERROR", NGX_ERROR, 0, 0, 1 },
        { "strict consumer NGX_OK", NGX_OK, 0, 0, 1 },
        { "strict consumer NGX_DECLINED", NGX_DECLINED, 1, 0, 1 },
        { "strict standalone install failure", NGX_DECLINED, 0, 1, 1 },
        { "strict standalone rejects unproven provenance",
          NGX_DECLINED, 0, 0, 0 },
    };
    struct sockaddr peer = { .sa_family = AF_INET };
    ngx_listening_t listener = { .type = SOCK_STREAM };
    ngx_connection_t connection = {
        .log = &connection_log, .listening = &listener, .sockaddr = &peer
    };
    SSL *ssl;
    ngx_autocert_slot_t *slot = &pv->slot;
    unsigned proven = pv->proven;
    EVP_PKEY *good = slot->key;
    EVP_PKEY *wrong = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    unsigned i;

    CHECK(wrong != NULL);
    CHECK(ngx_autocert_cert_cb_next == NULL);
    vhost.pq_load = NGX_AUTOCERT_PQ_SERVE_REQUIRE;
    ngx_autocert_cert_cb_next = strict_consumer;
    ngx_autocert_cert_cb_next_cycle = &cycle;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ngx_int_t verdict = cases[i].verdict;

        check_step = cases[i].label;
        ngx_autocert_cert_cb_next_arg = &verdict;
        slot->key = cases[i].bad_key ? wrong : good;
        pv->proven = cases[i].proven;
        pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
        ssl = SSL_new(ssl_ctx);
        CHECK(ssl != NULL && SSL_set_tlsext_host_name(ssl, PQS) == 1);
        CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, &connection) == 1);
        CHECK(ngx_http_autocert_cert_cb(ssl, &vhost) == cases[i].accepted);
        CHECK(verdict == NGX_AGAIN);
        CHECK(fake_version_calls
              == (cases[i].verdict == NGX_DECLINED && cases[i].proven ? 1U : 0U));
        if (cases[i].accepted) {
            CHECK(SSL_get_certificate(ssl) == slot->cert);
            CHECK(pqs_certs(ssl) == 1);
        } else if (cases[i].verdict == NGX_OK) {
            CHECK(SSL_get_certificate(ssl) == leaf);
        } else if (cases[i].bad_key) {
            CHECK(SSL_get_certificate(ssl) == NULL && pqs_certs(ssl) == 0);
        }
        SSL_free(ssl);
        ERR_clear_error();
        printf("PASS %s\n", cases[i].label);
    }
    ngx_autocert_cert_cb_next_arg = NULL;
    ngx_autocert_cert_cb_next_cycle = NULL;
    ngx_autocert_cert_cb_next = NULL;
    slot->key = good;
    pv->proven = proven;
    EVP_PKEY_free(wrong);
    vhost.pq_load = NGX_AUTOCERT_PQ_SERVE_AUTO;
    pqs_client(0, NULL, 0, NULL);
    check_step = NULL;
}

#endif

/* Sign `cert` with `key`; pss selects RSA-PSS padding. */
static void
pqs_sign(X509 *cert, EVP_PKEY *key, const EVP_MD *md, int pss)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx;

    CHECK(mctx != NULL
          && EVP_DigestSignInit(mctx, &pctx, md, NULL, key) == 1);
    if (pss) {
        CHECK(EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1);
    }
    CHECK(X509_sign_ctx(cert, mctx) > 0);
    EVP_MD_CTX_free(mctx);
}

/*
 * The scheme of a leaf's own signature: exact for the pure and PKCS#1 forms
 * without an issuer, for ECDSA only with the issuer that made it, and unknown
 * for RSA-PSS.
 */
static void
check_pq_leaf_scheme(void)
{
    static const struct {
        const char *what, *alg, *param;
        int         sha, pss, issuer;   /* issuer 2: right name, other key */
        unsigned    wire;               /* 0: unknown */
    } cases[] = {
        { "scheme: ML-DSA-65", "ML-DSA-65", NULL, 0, 0, 0, 0x0905 },
        { "scheme: ML-DSA-87", "ML-DSA-87", NULL, 0, 0, 0, 0x0906 },
        { "scheme: Ed25519", "ED25519", NULL, 0, 0, 0, 0x0807 },
        { "scheme: PKCS#1 SHA-256", "RSA", NULL, 256, 0, 0, 0x0401 },
        { "scheme: RSA-PSS", "RSA", NULL, 256, 1, 1, 0 },
        { "scheme: P-256, issuer", "EC", "P-256", 256, 0, 1, 0x0403 },
        { "scheme: P-384, issuer", "EC", "P-384", 384, 0, 1, 0x0503 },
        { "scheme: P-256 with SHA-384", "EC", "P-256", 384, 0, 1, 0 },
        { "scheme: P-256, no issuer", "EC", "P-256", 256, 0, 0, 0 },
        { "scheme: P-256, other issuer", "EC", "P-256", 256, 0, 2, 0 },
    };
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65"), *ca, *other;
    ngx_uint_t want;
    time_t now = ngx_time();
    X509 *cert, *issuer;
    unsigned i;

    CHECK(key != NULL);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_step = cases[i].what;
        other = NULL;
        if (strcmp(cases[i].alg, "RSA") == 0) {
            ca = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t) 2048);
        } else if (cases[i].param != NULL) {
            ca = EVP_PKEY_Q_keygen(NULL, NULL, "EC", cases[i].param);
            other = EVP_PKEY_Q_keygen(NULL, NULL, "EC", cases[i].param);
            CHECK(other != NULL);
        } else {
            ca = EVP_PKEY_Q_keygen(NULL, NULL, cases[i].alg);
        }
        CHECK(ca != NULL);
        cert = pqs_leaf(key, "DNS:" PQS, now - 60, now + 86400, PQS_CA);
        pqs_sign(cert, ca, cases[i].sha == 256 ? EVP_sha256()
                           : cases[i].sha == 384 ? EVP_sha384() : NULL,
                 cases[i].pss);
        issuer = NULL;
        if (cases[i].issuer) {
            X509_NAME *name = X509_NAME_new();

            issuer = pqs_leaf(key, "DNS:" PQS, now - 60, now + 86400,
                              PQS_ROOT);
            CHECK(name != NULL);
            CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                             (const u_char *) PQS_CA, -1, -1,
                                             0) == 1);
            CHECK(X509_set_subject_name(issuer, name) == 1);
            X509_NAME_free(name);
            CHECK(X509_set_pubkey(issuer, cases[i].issuer == 2 ? other : ca)
                  == 1);
            CHECK(X509_sign(issuer, key, NULL) > 0);
        }
        want = cases[i].wire ? ngx_autocert_cert_scheme(cases[i].wire)
                             : NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED;
        CHECK(want != 0);
        CHECK(ngx_autocert_pq_read_cert_scheme(cert, issuer) == want);
        ERR_clear_error();
        X509_free(cert);
        X509_free(issuer);
        EVP_PKEY_free(ca);
        EVP_PKEY_free(other);
    }
    EVP_PKEY_free(key);
    check_step = NULL;
}

/* Publish the PQS standalone again; the pq_* knobs shape its leaf. */
static void
pqs_republish(void)
{
    pq_issuer = PQS_CA;
    pq_intermediate = 1;
    pq_inter_issuer = PQS_ROOT;
    write_pq_snapshot(PQS, PQS, PQS);
}

/*
 * The leaf's own signature and Key Usage. SSL_check_chain() accepts every
 * case here, as it does for a client without signature_algorithms_cert. That
 * list, when sent, replaces signature_algorithms for certificate signatures.
 */
static void
check_pq_leaf_accepted(void)
{
    static const unsigned plain[] = { 0x0403, 0x0905 };
    static const unsigned ed[] = { 0x0403, 0x0905, 0x0807 };
    static const u_char list_none[] = { 0, 4, 4, 3, 9, 5 };
    static const u_char list_ed[] = { 0, 4, 4, 3, 8, 7 };
    static const u_char list_bad[] = { 0, 6, 4, 3, 8, 7 };   /* bad length */
    static const struct {
        const char     *what;
        const unsigned *offer;
        int             n;
        const u_char   *list;
        size_t          len;
        int             want;
    } cases[] = {
        { "leaf signature: offered", ed, 3, NULL, 0, 1 },
        { "leaf signature: not offered", plain, 2, NULL, 0, 0 },
        { "leaf signature: in the _cert list alone", plain, 2,
          list_ed, sizeof(list_ed), 1 },
        { "leaf signature: missing from the _cert list", ed, 3,
          list_none, sizeof(list_none), 0 },
        { "leaf signature: malformed _cert list", ed, 3,
          list_bad, sizeof(list_bad), 0 },
        { "leaf signature: empty _cert list", ed, 3, list_ed, 0, 0 },
    };
    static const struct {
        const char *what, *usage;
        int         want;
    } usages[] = {
        { "Key Usage: digitalSignature", "critical,digitalSignature", 1 },
        { "Key Usage: one of two", "digitalSignature,keyAgreement", 1 },
        { "Key Usage: no digitalSignature", "critical,keyAgreement", 0 },
        { "Key Usage: absent", NULL, 1 },
    };
    EVP_PKEY *ed_key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    EVP_PKEY *ec_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    ngx_autocert_pq_variant_t *pv = &lookup(PQS)->pq[0];
    X509 *held;
    unsigned i;

    CHECK(ed_key != NULL && ec_key != NULL);

    /* Without the recorded list, signature_algorithms alone is checked. */
    CHECK(ngx_autocert_sigalgs_conn_index == -1);
    pq_signer = ed_key;
    pqs_republish();
    pqs_client(TLS1_3_VERSION, plain, 2, pqs_cas(PQS_CA));
    fake_peer_sigalgs = ed;
    fake_npeer_sigalgs = 3;
    SSL_free(pqs_serve("leaf signature: offered, no list index", PQS, 1));
    CHECK(pv->cert_schemes == ngx_autocert_cert_scheme(0x0807));
    fake_npeer_sigalgs = 2;
    pqs_client(TLS1_3_VERSION, plain, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("leaf signature: not offered, no index", PQS, 0));
    CHECK(fake_chain_calls == 1);

    ngx_autocert_sigalgs_conn_index = SSL_get_ex_new_index(0, NULL, NULL, NULL,
                                                           NULL);
    CHECK(ngx_autocert_sigalgs_conn_index != -1);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        pqs_client(TLS1_3_VERSION, plain, 2, pqs_cas(PQS_CA));
        fake_peer_sigalgs = cases[i].offer;
        fake_npeer_sigalgs = cases[i].n;
        fake_cert_list = cases[i].list;
        fake_cert_list_len = cases[i].len;
        SSL_free(pqs_serve(cases[i].what, PQS, cases[i].want));
        CHECK(fake_chain_calls == 1);
    }
    ngx_autocert_sigalgs_conn_index = -1;

    /* Without the native dispatcher or the credential API, the list is
     * recorded only when tls-alpn-01 already needs a ClientHello callback. */
    {
        ngx_shm_zone_t alpn_zone;

        check_step = "sigalgs observed: tls-alpn-01 wiring";
        CHECK(!ngx_autocert_observe_sigalgs(0, NULL));
        CHECK(ngx_autocert_observe_sigalgs(1, NULL));
        if (ngx_autocert_observe_sigalgs(0, &alpn_zone)) {
            ngx_autocert_sigalgs_conn_index = SSL_get_ex_new_index(0, NULL,
                                                        NULL, NULL, NULL);
            CHECK(ngx_autocert_sigalgs_conn_index != -1);
        }
        pqs_client(TLS1_3_VERSION, plain, 2, pqs_cas(PQS_CA));
        fake_peer_sigalgs = plain;
        fake_npeer_sigalgs = 2;
        fake_cert_list = list_ed;
        fake_cert_list_len = sizeof(list_ed);
        SSL_free(pqs_serve("tls-alpn-01 wired: in the _cert list alone",
                           PQS, 1));
    }
    fake_cert_list = NULL;
    fake_peer_sigalgs = NULL;
    ngx_autocert_sigalgs_conn_index = -1;

    /* An allocation failure keeps the held generation and is retried. */
    held = pv->slot.cert;
    pqs_republish();
    fail_signature_info = 1;
    pqs_client(TLS1_3_VERSION, ed, 3, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("leaf signature: read fails", PQS, 1));
    CHECK(fail_signature_info == 0 && pv->slot.cert == held);
    CHECK(pv->cert_schemes == ngx_autocert_cert_scheme(0x0807));
    CHECK(pv->retry > ngx_time() && ERR_peek_error() == 0);
    ngx_cached_time->sec = pv->retry;
    pqs_client(TLS1_3_VERSION, plain, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("leaf signature: read retried", PQS, 1));
    CHECK(pv->cert_schemes == ngx_autocert_cert_scheme(0x0905));

    /* An ECDSA signature whose issuer is not in the chain has no known
     * scheme: EC/RSA. A leaf with a proof is not judged by its signature. */
    pq_signer = ec_key;
    pqs_republish();
    pqs_client(TLS1_3_VERSION, plain, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("leaf signature: unknown scheme", PQS, 0));
    CHECK(pv->cert_schemes == NGX_AUTOCERT_CERT_SIGALGS_UNSUPPORTED);
    pq_signer = ec_key;
    pq_hdr_trust = "mtc";
    pq_hdr_proof = "verified";
    pqs_republish();
    pqs_client(TLS1_3_VERSION, plain, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("leaf signature: a proof", PQS, 1));
    CHECK(pv->mtc && pv->cert_schemes == 0);

    for (i = 0; i < sizeof(usages) / sizeof(usages[0]); i++) {
        pq_key_usage = usages[i].usage;
        pqs_republish();
        pqs_client(TLS1_3_VERSION, plain, 2, pqs_cas(PQS_CA));
        SSL_free(pqs_serve(usages[i].what, PQS, usages[i].want));
        CHECK(fake_chain_calls == (unsigned) usages[i].want);
        CHECK(ERR_peek_error() == 0);
    }
    CHECK(!pv->mtc);
    EVP_PKEY_free(ed_key);
    EVP_PKEY_free(ec_key);
    check_step = NULL;
}

/*
 * PQC-24a: a standalone goes only to a client that shares the scheme of its
 * own leaf. SSL_check_chain() accepts every case here, so the scheme test
 * alone decides. A file whose header and key differ replaces nothing.
 */
static void
check_pq_select_algorithm(void)
{
    static const unsigned  only44[] = { 0x0403, 0x0904 };
    static const unsigned  only65[] = { 0x0403, 0x0905 };
    static const struct {
        const char     *what, *leaf;
        const unsigned *offer;
        int             pq;
    } cases[] = {
        { "algorithm: 44 leaf, client shares 65", "ML-DSA-44", only65, 0 },
        { "algorithm: 44 leaf, client shares 44", "ML-DSA-44", only44, 1 },
        { "algorithm: 65 leaf, client shares 44", "ML-DSA-65", only44, 0 },
        { "algorithm: 65 leaf, client shares 65", "ML-DSA-65", only65, 1 }
    };
    ngx_autocert_pq_variant_t *pv = &lookup(PQS)->pq[0];
    X509 *held;
    unsigned i;
    ngx_uint_t level = connection_log.log_level;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        pqs_alg = cases[i].leaf;
        pq_key_alg = cases[i].leaf;
        pqs_republish();
        pqs_client(TLS1_3_VERSION, cases[i].offer, 2, pqs_cas(PQS_CA));
        SSL_free(pqs_serve(cases[i].what, PQS, cases[i].pq));
        CHECK(EVP_PKEY_is_a(pv->slot.key, cases[i].leaf));
        CHECK(pv->alg != NULL && strcmp(pv->alg->name, cases[i].leaf) == 0);
        /* A refused leaf stops at the scheme, before the CA names. */
        CHECK(fake_ca_calls == (unsigned) cases[i].pq
              && fake_chain_calls == (unsigned) cases[i].pq);
    }

    held = pv->slot.cert;
    last_error[0] = '\0';
    connection_log.log_level = NGX_LOG_WARN;
    pq_hdr_alg = "ML-DSA-44";
    pqs_republish();
    pqs_client(TLS1_3_VERSION, only65, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("algorithm: header 44 with a 65 key", PQS, 1));
    CHECK(pv->slot.cert == held && strcmp(pv->alg->name, "ML-DSA-65") == 0);
    CHECK(strstr(last_error, "private key does not match the header algorithm")
          != NULL);
    connection_log.log_level = level;

    pqs_republish();
    pqs_client(TLS1_3_VERSION, only65, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("algorithm: repaired", PQS, 1));
    CHECK(pv->slot.cert != held);
    check_step = NULL;
}

/*
 * PQC-13a through the real callback: the held standalone replaces the
 * classical slot only for TLS 1.3, its shared scheme AND a CA name issuing its
 * chain; every other client keeps EC. A policy-off server or a name with no
 * standalone makes no OpenSSL query. The installed chain outlives the cache.
 */
static void
check_pq_select(void)
{
    ngx_autocert_cert_t *c;
    STACK_OF(X509) *chain = NULL;
    STACK_OF(X509_NAME) *root_name;
    SSL *held;

    if (!pq_supported("PQ selection")) {
#ifdef CACHE_TEST_EXPECT_STRICT
        CHECK(0 && "strict fixture requires ML-DSA-65");
#else
        return;
#endif
    }
    check_pq_selectable();
    check_pq_trusts();
    check_pq_leaf_scheme();
    issue(PQS);
    write_leaf(PQS);
    issue(PQS0);
    write_leaf(PQS0);
    pq_issuer = PQS_CA;
    pq_intermediate = 1;
    pq_inter_issuer = PQS_ROOT;
    write_pq_snapshot(PQS, PQS, PQS);
    vhost.pq_load = 1;
    pqs_client(0, NULL, 0, NULL);
    SSL_free(pqs_serve("select: cold load, default client", PQS, 0));
    c = lookup(PQS);
    CHECK(c->pq[0].slot.cert != NULL && c->pq[0].slot.chain != NULL
          && sk_X509_num(c->pq[0].slot.chain) == 1);
    CHECK(fake_version_calls == 1 && fake_sigalg_calls == 0);

    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("select: mldsa65, the leaf's issuer", PQS, 1));
    CHECK(fake_version_calls == 1 && fake_sigalg_calls == 2
          && fake_ca_calls == 1);
    CHECK(fake_chain_calls == 1 && fake_chain_x == c->pq[0].slot.cert
          && fake_chain_pk == c->pq[0].slot.key
          && fake_chain_sk == c->pq[0].slot.chain);
    /* The classical path has no say here: with an ended one the standalone is
     * still the choice, nothing is logged and no classical pair is probed. */
    {
        time_t    ends = c->slots[0].path_not_after;
        int       level = connection_log.log_level;

        connection_log.log_level = NGX_LOG_ERR;
        log_lines = 0;
        c->slots[0].path_not_after = 1;
        pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
        SSL_free(pqs_serve("select: mldsa65, the EC path ended", PQS, 1));
        CHECK(c->slots[0].path_not_after == 1 && !c->slots[0].path_logged);
        CHECK(log_lines == 0 && fake_chain_calls == 1);
        c->slots[0].path_not_after = ends;
        connection_log.log_level = level;
    }
    /* A second handshake in the same cache second selects the held
     * generation without opening the snapshot again. */
    {
        unsigned  opens = pq_opens;

        pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
        pqs_same_second = 1;
        SSL_free(pqs_serve("select: same cache second", PQS, 1));
        pqs_same_second = 0;
        CHECK(pq_opens == opens);
    }
    /* An accepting probe that queued an error leaves the queue empty. */
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    fake_chain_err = 1;
    ERR_clear_error();
    SSL_free(pqs_serve("select: check_chain accepts, error queued", PQS, 1));
    CHECK(fake_chain_calls == 1);
    CHECK(ERR_peek_error() == 0);
    /* The chain install fails after the matching key was accepted: the
     * half-set PQ pair is dropped and EC alone is presented. */
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    fail_set1_chain = 1;
    SSL_free(pqs_serve("select: PQ chain install fails, falls to EC", PQS, 0));
    CHECK(fail_set1_chain == 0 && fake_chain_calls == 1);
    ERR_clear_error();
    check_step = NULL;
#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)
    check_pq_strict_callback(&c->pq[0]);
    check_strict_alpn();
#endif
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_ROOT));
    SSL_free(pqs_serve("select: mldsa65, the intermediate's issuer", PQS, 1));

    check_step = NULL;

    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, NULL);
    SSL_free(pqs_serve("select: mldsa65, no CA list", PQS, 0));
    CHECK(fake_sigalg_calls == 2 && fake_ca_calls == 1);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, sk_X509_NAME_new_null());
    SSL_free(pqs_serve("select: mldsa65, empty CA list", PQS, 0));
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas("Unrelated CA"));
    SSL_free(pqs_serve("select: mldsa65, unrelated CA", PQS, 0));
    CHECK(fake_ca_calls == 1);
    CHECK(fake_chain_calls == 0);       /* the cheaper gates came first */

    /* SSL_check_chain() judges the peer's handshake and certificate
     * signature algorithms: the leaf and every chain certificate must pass. */
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    fake_chain_rv = 0;
    SSL_free(pqs_serve("select: check_chain rejects", PQS, 0));
    CHECK(fake_chain_calls == 1);
    /* A rejecting probe that queued an error leaves the queue empty. */
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    fake_chain_rv = 0;
    fake_chain_err = 1;
    ERR_clear_error();
    SSL_free(pqs_serve("select: check_chain rejects, error queued", PQS, 0));
    CHECK(fake_chain_calls == 1);
    CHECK(ERR_peek_error() == 0);
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    fake_chain_rv = FAKE_CHAIN_OK & ~CERT_PKEY_VALID;
    SSL_free(pqs_serve("select: check_chain not valid", PQS, 0));
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    fake_chain_rv = FAKE_CHAIN_OK & ~CERT_PKEY_EE_SIGNATURE;
    SSL_free(pqs_serve("select: leaf signature refused", PQS, 0));
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    fake_chain_rv = FAKE_CHAIN_OK & ~CERT_PKEY_CA_SIGNATURE;
    SSL_free(pqs_serve("select: chain signature refused", PQS, 0));
    CHECK(fake_chain_calls == 1);

    pqs_client(TLS1_3_VERSION, pqs_offer_classic, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("select: classic-only offer", PQS, 0));
    CHECK(fake_sigalg_calls == 3 && fake_ca_calls == 0);
    pqs_client(TLS1_3_VERSION, pqs_offer_other, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("select: mldsa44 and mldsa87 only", PQS, 0));
    CHECK(fake_ca_calls == 0);
    pqs_client(TLS1_2_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("select: TLS 1.2", PQS, 0));
    CHECK(fake_version_calls == 1 && fake_sigalg_calls == 0
          && fake_ca_calls == 0);

    vhost.pq_load = 0;
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("select: policy off", PQS, 0));
    CHECK(c->pq[0].slot.cert != NULL);
    CHECK(fake_version_calls == 0 && fake_sigalg_calls == 0
          && fake_ca_calls == 0);
    vhost.pq_load = 1;
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    SSL_free(pqs_serve("select: no standalone", PQS0, 0));
    CHECK(lookup(PQS0)->pq_checked && lookup(PQS0)->pq[0].slot.cert == NULL);
    CHECK(fake_version_calls == 0 && fake_sigalg_calls == 0
          && fake_ca_calls == 0);

    /* An install that fails after SSL_certs_clear (a key that does not
     * match the leaf fails SSL_use_PrivateKey) falls through to EC. */
    {
        EVP_PKEY *good = c->pq[0].slot.key;
        EVP_PKEY *wrong = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");

        CHECK(wrong != NULL);
        c->pq[0].slot.key = wrong;
        pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
        SSL_free(pqs_serve("select: PQ install fails, falls to EC", PQS, 0));
        CHECK(fake_ca_calls == 1);
        /* The same failure with no usable classical slot: the inherited
         * bootstrap is already gone, so the callback fails and the SSL holds
         * no certificate. */
        {
            EVP_PKEY *saved[NGX_AUTOCERT_NSLOTS];
            ngx_connection_t connection;
            ngx_uint_t s;
            SSL *ssl;

            pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
            check_step = "select: PQ install fails, no classical slot";
            ngx_cached_time->sec += 1;
            ssl = SSL_new(ssl_ctx);
            CHECK(ssl != NULL && SSL_set_tlsext_host_name(ssl, PQS) == 1);
            ngx_memzero(&connection, sizeof(connection));
            connection.log = &connection_log;
            CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, &connection)
                  == 1);
            for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
                saved[s] = c->slots[s].key;
                c->slots[s].key = NULL;
            }
            CHECK(ngx_http_autocert_cert_cb(ssl, &vhost) == 0);
            for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
                c->slots[s].key = saved[s];
            }
            CHECK(fake_ca_calls == 1);
            CHECK(SSL_get_certificate(ssl) == NULL && pqs_certs(ssl) == 0);
            CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, NULL) == 1);
            SSL_free(ssl);
        }
        c->pq[0].slot.key = good;
        EVP_PKEY_free(wrong);
        ERR_clear_error();
    }

    /* The success control for the case above: with no usable classical slot
     * and the matching PQ key, the standalone is installed alone with its
     * chain (pqs_serve checks cert, key, chain and that nothing else is
     * held). */
    {
        EVP_PKEY *saved[NGX_AUTOCERT_NSLOTS];
        ngx_uint_t s;

        for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
            saved[s] = c->slots[s].key;
            c->slots[s].key = NULL;
        }
        pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
        SSL_free(pqs_serve("select: PQ installs, no classical slot", PQS, 1));
        CHECK(fake_ca_calls == 1);
        for (s = 0; s < NGX_AUTOCERT_NSLOTS; s++) {
            CHECK(c->slots[s].key == NULL);     /* not reloaded meanwhile */
            c->slots[s].key = saved[s];
        }
    }

    check_pq_leaf_accepted();
    check_pq_select_algorithm();

    /* The SSL holds its own references: freeing the cache leaves them. */
    pqs_client(TLS1_3_VERSION, pqs_offer_pq, 2, pqs_cas(PQS_CA));
    held = pqs_serve("select: held across a cache free", PQS, 1);
    ngx_autocert_serve_reload();
    CHECK(ngx_autocert_cache_pool == NULL);
    CHECK(SSL_set_current_cert(held, SSL_CERT_SET_FIRST) == 1);
    CHECK(EVP_PKEY_is_a(SSL_get_privatekey(held), "ML-DSA-65"));
    CHECK(X509_check_private_key(SSL_get_certificate(held),
                                 SSL_get_privatekey(held)) == 1);
    CHECK(SSL_get0_chain_certs(held, &chain) == 1 && sk_X509_num(chain) == 1);
    root_name = pqs_cas(PQS_ROOT);
    CHECK(X509_NAME_cmp(X509_get_issuer_name(sk_X509_value(chain, 0)),
                        sk_X509_NAME_value(root_name, 0)) == 0);
    sk_X509_NAME_pop_free(root_name, X509_NAME_free);
    SSL_free(held);
    pqs_client(0, NULL, 0, NULL);
    vhost.pq_load = 0;
    check_step = NULL;
    remove_pq_segment(PQS);
    remove_leaf(PQS);
    remove_leaf(PQS0);
    puts("PASS PQ selection: standalone only for TLS 1.3 + its scheme + an "
         "issuing CA name, else EC; validity/name predicate; leaf signature "
         "scheme and Key Usage; no query under "
         "policy off or without a standalone; held after cache free");
}

#include "../../../src/ngx_autocert_metrics_fmt.h"
static time_t ngx_autocert_sched_window;
static time_t ngx_autocert_chain_hold_tell;
#include "stored_leaf.inc"

/* A handshake for `sni` gets the certificate stored for the configured `name`
 * when `usable`, and the metrics give that same verdict on it. The scheduler
 * agrees: a certificate serving refuses is due, a served one is not. */
static void
check_stored(const char *name, const char *sni, int usable, const char *step)
{
    ngx_http_autocert_main_conf_t amcf;
    ngx_autocert_metrics_cert_t entry;
    ngx_autocert_conf_t acf;
    ngx_str_t configured = str(name);

    check_step = step;
    SSL_free(serve(sni, usable));

    ngx_memzero(&acf, sizeof(acf));
    acf.path = ctx.path;
    acf.renew_before = 3600;
    CHECK(ngx_autocert_name_check(&cycle, &acf, &configured,
                                  NGX_HTTP_AUTOCERT_KEY_P256, NULL, NULL, NULL,
                                  NULL, NULL, NULL) == !usable);

    ngx_memzero(&amcf, sizeof(amcf));
    ngx_memzero(&entry, sizeof(entry));
    amcf.path = ctx.path;
    entry.name = configured;
    ngx_autocert_metrics_read_cert(&amcf, &entry, NGX_HTTP_AUTOCERT_KEY_P256,
                                   &connection_log);
    CHECK(entry.status == (usable ? NGX_AUTOCERT_METRICS_CERT_VALID
                                  : NGX_AUTOCERT_METRICS_CERT_INVALID));
    check_step = NULL;
}

/*
 * A cold wildcard entry is checked against its identifier, not the SNI that
 * asks first. OpenSSL matches no wildcard to a_b.*, and that verdict used to
 * keep the certificate from every other subdomain for the rest of the second.
 * A leaf for one subdomain only is refused, whoever asks. A wildcard SAN
 * serves a configured host as a full label only, never as c*.example.com.
 */
static void
check_wildcard_identity(void)
{
    static const char seg[] = "_wildcard_.wild.example.com";
    static const char wild[] = "*.wild.example.com";
    static const char conf[] = "config.example.com";
    ngx_autocert_cert_t *cert;
    X509 *one = leaf_with_san("DNS:x.wild.example.com");
    X509 *partial = leaf_with_san("DNS:c*.example.com");
    time_t now = ngx_time();

    write_leaf(seg);
    ngx_autocert_serve_reload();
    check_stored(wild, "a_b.wild.example.com", 1,
                 "wildcard: underscore SNI first");
    check_stored(wild, "sub.wild.example.com", 1,
                 "wildcard: valid SNI in the same second");
    CHECK(ngx_time() == now);
    remove_leaf(seg);

    write_leaf_cert(seg, one);
    ngx_autocert_serve_reload();
    check_stored(wild, "x.wild.example.com", 0,
                 "wildcard: one-host leaf refused for its own host");
    check_stored(wild, "sub.wild.example.com", 0,
                 "wildcard: one-host leaf refused for a sibling");
    cert = lookup(seg);
    CHECK(cert != NULL && cert->slots[0].cert == NULL);
    remove_leaf(seg);

    write_leaf_cert(conf, partial);
    check_stored(conf, conf, 0, "partial-label wildcard SAN refused");
    remove_leaf(conf);
    write_leaf(conf);
    ngx_autocert_serve_reload();
    check_stored(conf, conf, 1, "full-label wildcard SAN served");
    remove_leaf(conf);

    X509_free(partial);
    X509_free(one);
    ngx_autocert_serve_reload();
    puts("PASS wildcard entry checked against its identifier, not the first SNI");
}

static void
set_window(X509 *cert, time_t not_before, time_t not_after)
{
    CHECK(ASN1_TIME_set(X509_getm_notBefore(cert), not_before) != NULL);
    CHECK(ASN1_TIME_set(X509_getm_notAfter(cert), not_after) != NULL);
}

/*
 * Store a pair for config.example.com in the EC or RSA slot: a leaf that is
 * valid from an hour ago for a day, its intermediate with the window `begins`
 * .. `ends` (0: a time that does not parse), and, with `root_ends`, the
 * self-signed root up to that time.
 */
static void
write_path(ngx_uint_t slot, time_t begins, time_t ends, time_t root_ends)
{
    static const char *const names[2][2] = {
        { "fullchain.pem", "privkey.pem" },
        { "fullchain.rsa.pem", "privkey.rsa.pem" },
    };
    EVP_PKEY *ca = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_KEY_P256);
    EVP_PKEY *key = ngx_http_autocert_key_generate(
                        slot == NGX_AUTOCERT_SLOT_RSA
                        ? NGX_HTTP_AUTOCERT_KEY_RSA2048
                        : NGX_HTTP_AUTOCERT_KEY_P256);
    X509 *certs[3] = { X509_dup(leaf), X509_new(), X509_new() };
    X509_NAME *inter = X509_NAME_new(), *top = X509_NAME_new();
    time_t now = time(NULL);
    char path[512];
    FILE *file;
    int i, n = root_ends != 0 ? 3 : 2;

    CHECK(ca != NULL && key != NULL && inter != NULL && top != NULL);
    CHECK(certs[0] != NULL && certs[1] != NULL && certs[2] != NULL);
    CHECK(X509_NAME_add_entry_by_txt(inter, "CN", MBSTRING_ASC,
                                     (u_char *) "path inter", -1, -1, 0) == 1);
    CHECK(X509_NAME_add_entry_by_txt(top, "CN", MBSTRING_ASC,
                                     (u_char *) "path root", -1, -1, 0) == 1);

    CHECK(X509_set_pubkey(certs[0], key) == 1);
    CHECK(X509_set_issuer_name(certs[0], inter) == 1);
    set_window(certs[0], now - 3600, now + 10 * 86400);

    for (i = 1; i < 3; i++) {
        CHECK(X509_set_version(certs[i], 2) == 1);
        CHECK(X509_set_pubkey(certs[i], ca) == 1);
        CHECK(X509_set_subject_name(certs[i], i == 1 ? inter : top) == 1);
        CHECK(X509_set_issuer_name(certs[i], top) == 1);
    }
    set_window(certs[1], begins, ends);
    if (ends == 0) {
        CHECK(ASN1_STRING_set(X509_getm_notAfter(certs[1]), "991301000000Z",
                              13) == 1);
    }
    set_window(certs[2], now - 7200, root_ends);

    snprintf(path, sizeof(path), "%s/config.example.com", root);
    CHECK(mkdir(path, 0700) == 0 || errno == EEXIST);
    snprintf(path, sizeof(path), "%s/config.example.com/%s", root,
             names[slot][0]);
    CHECK(unlink(path) == 0 || errno == ENOENT);
    file = fopen(path, "w");
    CHECK(file != NULL);
    for (i = 0; i < n; i++) {
        CHECK(X509_sign(certs[i], ca, EVP_sha256()) > 0);
        CHECK(PEM_write_X509(file, certs[i]) == 1);
    }
    CHECK(fclose(file) == 0);

    snprintf(path, sizeof(path), "%s/config.example.com/%s", root,
             names[slot][1]);
    file = fopen(path, "w");
    CHECK(file != NULL && fchmod(fileno(file), 0600) == 0);
    CHECK(PEM_write_PrivateKey(file, key, NULL, NULL, 0, NULL, NULL) == 1);
    CHECK(fclose(file) == 0);

    for (i = 0; i < 3; i++) {
        X509_free(certs[i]);
    }
    X509_NAME_free(inter);
    X509_NAME_free(top);
    EVP_PKEY_free(ca);
    EVP_PKEY_free(key);
}

/* A handshake at `now` installs exactly the slots in `want` and logs `lines`
 * lines at error level, each about an ended path. */
static void
path_step(const char *step, time_t now, unsigned want, unsigned lines)
{
    SSL *ssl;
    long op;
    unsigned got = 0;

    check_step = step;
    ngx_cached_time->sec = now;
    log_lines = 0;
    last_error[0] = '\0';
    ssl = serve("config.example.com", 1);

    for (op = SSL_CERT_SET_FIRST; SSL_set_current_cert(ssl, op) == 1;
         op = SSL_CERT_SET_NEXT)
    {
        got |= EVP_PKEY_base_id(SSL_get_privatekey(ssl)) == EVP_PKEY_RSA
               ? 1U << NGX_AUTOCERT_SLOT_RSA : 1U << NGX_AUTOCERT_SLOT_EC;
    }
    SSL_free(ssl);

    if (got != want || log_lines != lines) {
        fprintf(stderr, "%s: slots %u, want %u; %u error lines, want %u: %s\n",
                step, got, want, log_lines, lines, last_error);
    }
    CHECK(got == want);
    CHECK(log_lines == lines);
    CHECK(lines == 0 || strstr(last_error, "no certificate with a valid chain")
                        != NULL);
    check_step = NULL;
}

/* The expiry in the metrics is the leaf's, the renewal time of a path that
 * ends early is two days after the leaf's notBefore (one key type here), and
 * an ended path does not make the certificate invalid. */
static void
check_path_metrics(ngx_uint_t key_type, time_t ends)
{
    ngx_http_autocert_main_conf_t amcf;
    ngx_autocert_metrics_cert_t entry;
    ngx_autocert_slot_t *sl;

    sl = &lookup("config.example.com")->slots[
             key_type == NGX_HTTP_AUTOCERT_KEY_P256 ? NGX_AUTOCERT_SLOT_EC
                                                    : NGX_AUTOCERT_SLOT_RSA];
    ngx_memzero(&amcf, sizeof(amcf));
    ngx_memzero(&entry, sizeof(entry));
    amcf.path = ctx.path;
    amcf.renew_before = 600;
    entry.name = str("config.example.com");
    ngx_autocert_metrics_read_cert(&amcf, &entry, key_type, &connection_log);
    CHECK(entry.status == NGX_AUTOCERT_METRICS_CERT_VALID);
    CHECK(entry.not_after == sl->not_after && sl->not_after > ends);
    CHECK(entry.renew_at == sl->not_after - (10 * 86400 + 3600) + 2 * 86400);
}

/*
 * A pair whose whole path is valid is preferred over one with an ended or a
 * future intermediate. Without such a pair the others are still served, with
 * one error line per loaded certificate.
 */
static void
check_path_preference(void)
{
    const unsigned ec = 1U << NGX_AUTOCERT_SLOT_EC;
    const unsigned rsa = 1U << NGX_AUTOCERT_SLOT_RSA;
    const time_t start = ngx_time();
    const time_t e1 = start + 1000, e2 = start + 2000, late = start + 80000;
    const time_t past = start - 7200;

    connection_log.log_level = NGX_LOG_ERR;
    ctx.slot_count = 2;
    ctx.slot_mask = 3;

    write_path(NGX_AUTOCERT_SLOT_EC, past, e1, 0);
    write_path(NGX_AUTOCERT_SLOT_RSA, past, e2, 0);
    ngx_autocert_serve_reload();
    path_step("both paths valid", start, ec | rsa, 0);
    check_path_metrics(NGX_HTTP_AUTOCERT_KEY_P256, e1);
    check_path_metrics(NGX_HTTP_AUTOCERT_KEY_RSA2048, e2);
    path_step("one second before the EC path ends", e1 - 1, ec | rsa, 0);
    path_step("the EC path ends", e1, rsa, 0);
    path_step("one second before the RSA path ends", e2 - 1, rsa, 0);
    path_step("both paths ended", e2, ec | rsa, 2);
    path_step("both paths ended, same second", e2, ec | rsa, 0);
    path_step("both paths ended, much later", e2 + 7200, ec | rsa, 0);
    check_path_metrics(NGX_HTTP_AUTOCERT_KEY_P256, e1);

    write_path(NGX_AUTOCERT_SLOT_EC, past, e1, 0);
    path_step("a new EC pair with an ended path", e2 + 7201, ec | rsa, 1);
    write_path(NGX_AUTOCERT_SLOT_EC, past, late, 0);
    path_step("a new EC pair with a valid path", e2 + 7202, ec, 0);

    write_path(NGX_AUTOCERT_SLOT_RSA, e1, late, 0);
    ngx_autocert_serve_reload();
    path_step("one second before the RSA path begins", e1 - 1, ec, 0);
    path_step("the RSA path begins", e1, ec | rsa, 0);

    /* A root in the file is the client's own copy: its end does not count. */
    write_path(NGX_AUTOCERT_SLOT_RSA, past, late, e1);
    path_step("an ended root", e2, ec | rsa, 0);
    remove_rsa_leaf("config.example.com");

    ctx.slot_count = 1;
    ctx.slot_mask = 1;
    write_path(NGX_AUTOCERT_SLOT_EC, past, e1, 0);
    ngx_autocert_serve_reload();
    path_step("the only pair, path valid", e1 - 1, ec, 0);
    path_step("the only pair, path ended", e1, ec, 1);
    path_step("the only pair, path ended, again", e1 + 1, ec, 0);
    write_path(NGX_AUTOCERT_SLOT_EC, past, 0, 0);
    path_step("the only pair, malformed path", start + 1, ec, 1);
    remove_leaf("config.example.com");

    write_leaf("config.example.com");
    ngx_autocert_serve_reload();
    path_step("leaf only", start, ec, 0);
    path_step("leaf only, later", e2, ec, 0);
    remove_leaf("config.example.com");

    ngx_cached_time->sec = start;
    connection_log.log_level = 0;
    ngx_autocert_serve_reload();
    puts("PASS path preference: a valid chain first, an ended one served with "
         "one error line per loaded certificate");
}

typedef struct {
    const char *name;
    int version;
    const char *sigalgs, *ciphers, *groups;    /* NULL: the defaults */
    int hello;                  /* one of the PATH_HELLO_* below */
    ngx_uint_t want[4];         /* the slot it gets in each state below */
} path_client_t;

enum { PATH_BOTH_VALID, PATH_EC_ENDED, PATH_RSA_ENDED, PATH_BOTH_ENDED };

/* The ClientHello as OpenSSL sends it, or edited to one it does not send:
 * without signature_algorithms, to a server that still signs with SHA-1 or to
 * one with the defaults, or with ECDSA signatures next to RSA ciphers. */
enum { PATH_HELLO_FULL, PATH_HELLO_SHA1, PATH_HELLO_NO_SIGALGS,
       PATH_HELLO_ECDSA };

#define PATH_NONE  NGX_AUTOCERT_NSLOTS          /* the handshake fails */

/* Edit signature_algorithms (13) of a ClientHello in one TLS record. */
static int
path_edit_hello(u_char *b, int len, int hello)
{
    int p = 5 + 4 + 2 + 32, exts, n, end;

#define PATH_U16(at)  (b[at] << 8 | b[(at) + 1])
#define PATH_SUB(at)                                                          \
    do {                                                                      \
        int v = PATH_U16(at) - n;                                             \
        b[at] = (u_char) (v >> 8);                                            \
        b[(at) + 1] = (u_char) v;                                             \
    } while (0)

    CHECK(len > p && b[0] == 22 && b[5] == 1 && PATH_U16(3) == len - 5);
    p += 1 + b[p];                              /* session id */
    p += 2 + PATH_U16(p);                       /* cipher suites */
    p += 1 + b[p];                              /* compression */
    exts = p;
    p += 2;
    end = p + PATH_U16(exts);
    CHECK(end == len);

    while (p < end && PATH_U16(p) != 13) {
        p += 4 + PATH_U16(p + 2);
    }
    CHECK(p + 4 < end);
    n = 4 + PATH_U16(p + 2);
    if (hello == PATH_HELLO_ECDSA) {
        for (p += 6; n > 6; n -= 2, p += 2) {   /* ecdsa_secp256r1_sha256 */
            b[p] = 4;
            b[p + 1] = 3;
        }
        return len;
    }
    memmove(b + p, b + p + n, end - p - n);
    PATH_SUB(3);                                /* record */
    PATH_SUB(7);                                /* message */
    PATH_SUB(exts);
#undef PATH_U16
#undef PATH_SUB
    return len - n;
}

static ngx_uint_t
path_slot(X509 *cert)
{
    return EVP_PKEY_base_id(X509_get0_pubkey(cert)) == EVP_PKEY_RSA
           ? NGX_AUTOCERT_SLOT_RSA : NGX_AUTOCERT_SLOT_EC;
}

/* The slot of the first server flight for an edited ClientHello. The client
 * did not send that one, so the handshake cannot go on. */
static ngx_uint_t
path_first_flight(SSL *client, SSL *server, BIO *sbio, int edit)
{
    u_char hello[4096];
    BIO *in = BIO_new(BIO_s_mem());
    int len;

    CHECK(in != NULL && SSL_do_handshake(client) == -1);
    len = path_edit_hello(hello, BIO_read(sbio, hello, sizeof(hello)), edit);
    CHECK(BIO_write(in, hello, len) == len);
    BIO_set_mem_eof_return(in, -1);
    SSL_set0_rbio(server, in);

    len = SSL_do_handshake(server);
    return SSL_get_error(server, len) == SSL_ERROR_WANT_READ
           ? path_slot(SSL_get_certificate(server)) : PATH_NONE;
}

/* The server context that SNI selects, when not the initial one. */
static SSL_CTX *path_sni_ctx;

/* A handshake for `host` over a BIO pair with the real callback on the server
 * side. The result is the slot whose certificate the client got. */
static ngx_uint_t
path_handshake(const path_client_t *peer, const char *host)
{
    ngx_connection_t connection;
    SSL *client = SSL_new(ssl_ctx);
    SSL *server = SSL_new(serve_ctx != NULL ? serve_ctx : ssl_ctx);
    BIO *cbio, *sbio;
    ngx_uint_t got = PATH_NONE;
    int i, done = 0;

    CHECK(client != NULL && server != NULL);
    CHECK(BIO_new_bio_pair(&cbio, 0, &sbio, 0) == 1);
    SSL_set_bio(client, cbio, cbio);
    SSL_set_bio(server, sbio, sbio);
    CHECK(path_sni_ctx == NULL
          || SSL_set_SSL_CTX(server, path_sni_ctx) == path_sni_ctx);

    ngx_memzero(&connection, sizeof(connection));
    connection.log = &connection_log;
    CHECK(SSL_set_ex_data(server, ngx_ssl_connection_index, &connection) == 1);
    SSL_set_cert_cb(server, ngx_http_autocert_cert_cb, &vhost);
    SSL_set_accept_state(server);

    CHECK(SSL_set_min_proto_version(client, peer->version) == 1);
    CHECK(SSL_set_max_proto_version(client, peer->version) == 1);
    CHECK(SSL_set_tlsext_host_name(client, host) == 1);
    CHECK(peer->sigalgs == NULL
          || SSL_set1_sigalgs_list(client, peer->sigalgs) == 1);
    CHECK(peer->ciphers == NULL
          || SSL_set_cipher_list(client, peer->ciphers) == 1);
    CHECK(peer->groups == NULL
          || SSL_set1_groups_list(client, peer->groups) == 1);
    SSL_set_connect_state(client);

    real_client = 1;
    if (peer->hello != PATH_HELLO_FULL) {
        if (peer->hello == PATH_HELLO_SHA1) {
            SSL_set_security_level(server, 0);
            CHECK(SSL_set1_sigalgs_list(server, "ECDSA+SHA256:RSA+SHA256:"
                                        "ECDSA+SHA1:RSA+SHA1") == 1);
        }
        got = path_first_flight(client, server, sbio, peer->hello);
    }
    for (i = 0; i < 10 && !done && peer->hello == PATH_HELLO_FULL; i++) {
        done = SSL_do_handshake(client) == 1;
        done &= SSL_do_handshake(server) == 1;
    }
    real_client = 0;

    if (done) {
        CHECK(SSL_version(client) == peer->version);
        got = path_slot(SSL_get0_peer_certificate(client));
    }

    ERR_clear_error();
    SSL_free(client);
    SSL_free(server);
    return got;
}

typedef struct {
    ngx_http_ssl_srv_conf_t  sscf;
    ngx_array_t              commands;
    ngx_keyval_t             command;
} path_dh_conf_t;


/*
 * A context for the server that SNI selects, marked as the module marks it from
 * `directive`: ssl_dhparam, an ssl_conf_command name, or nothing (NULL).
 * `conf` must stay alive until the context is freed.
 */
static SSL_CTX *
path_dh_ctx(const char *directive, path_dh_conf_t *conf)
{
    SSL_CTX  *sni = SSL_CTX_new(TLS_method());

    CHECK(sni != NULL && SSL_CTX_set_dh_auto(sni, 1) == 1);
    ngx_memzero(conf, sizeof(*conf));
    if (directive != NULL && strcmp(directive, "ssl_dhparam") == 0) {
        conf->sscf.dhparam = str("dh.pem");

    } else if (directive != NULL) {
        conf->command.key = str(directive);
        conf->command.value = str("dh.pem");
        conf->commands.elts = &conf->command;
        conf->commands.nelts = 1;
        conf->sscf.conf_commands = &conf->commands;
    }
    CHECK(ngx_autocert_mark_dh(sni, &conf->sscf) == NGX_OK);
    return sni;
}

/*
 * A client with a DHE-RSA and an ECDHE-ECDSA cipher can use the RSA pair only
 * when the selected server has DH parameters. Offer no FFDHE groups, so the
 * TLS library cannot use a shared FFDHE group without configured parameters.
 * The initial context has none.
 */
static void
check_path_dh(time_t past, time_t late, time_t ended)
{
    enum { EC = NGX_AUTOCERT_SLOT_EC, RSA = NGX_AUTOCERT_SLOT_RSA };
    static const path_client_t peer = {
        "DHE-RSA or ECDHE-ECDSA", TLS1_2_VERSION, NULL,
        "DHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256",
        "P-256", PATH_HELLO_FULL, { 0, 0, 0, 0 }
    };
    static const struct {
        const char *directive;
        ngx_uint_t dh;
        ngx_uint_t want[4];
    } servers[] = {
        { "ssl_dhparam",  1, { RSA, RSA, EC, RSA } },
        { "dhParameters", 1, { RSA, RSA, EC, RSA } },
        { "Options",      0, { EC, EC, EC, EC } },
        { NULL,           0, { EC, EC, EC, EC } },
    };
    ngx_uint_t      i, state, got;
    path_dh_conf_t  conf;

    for (i = 0; i < sizeof(servers) / sizeof(servers[0]); i++) {
        path_sni_ctx = path_dh_ctx(servers[i].directive, &conf);
        CHECK(SSL_CTX_get_ex_data(path_sni_ctx, ngx_autocert_dh_index)
              == (servers[i].dh ? &conf.sscf : NULL));

        /* A server without the directive has no DH parameters at all. */
        if (!servers[i].dh) {
            CHECK(SSL_CTX_set_dh_auto(path_sni_ctx, 0) == 1);
        }

        for (state = PATH_BOTH_VALID; state <= PATH_BOTH_ENDED; state++) {
            write_path(EC, past, state & PATH_EC_ENDED ? ended : late, 0);
            write_path(RSA, past, state & PATH_RSA_ENDED ? ended : late, 0);
            check_step = servers[i].directive;
            ngx_autocert_serve_reload();
            got = path_handshake(&peer, "config.example.com");
            if (got != servers[i].want[state]) {
                fprintf(stderr, "path dh: server %u, state %u: slot %u, "
                        "want %u\n", (unsigned) i, (unsigned) state,
                        (unsigned) got, (unsigned) servers[i].want[state]);
                CHECK(0);
            }
        }

        SSL_CTX_free(path_sni_ctx);
        path_sni_ctx = NULL;
    }
}

/*
 * A client that can use only the pair with the ended path gets that pair, with
 * the error line. Every other client gets the pair with the valid path, and
 * with two valid paths the client is not looked at.
 */
static void
check_path_clients(void)
{
    enum { EC = NGX_AUTOCERT_SLOT_EC, RSA = NGX_AUTOCERT_SLOT_RSA };
    static const path_client_t clients[] = {
        { "TLS 1.3, ordinary",
          TLS1_3_VERSION, NULL, NULL,
          NULL, PATH_HELLO_FULL,
          { EC, RSA, EC, EC } },
        { "TLS 1.3, ECDSA only",
          TLS1_3_VERSION, "ECDSA+SHA256", NULL,
          NULL, PATH_HELLO_FULL,
          { EC, EC, EC, EC } },
        { "TLS 1.3, RSA only",
          TLS1_3_VERSION, "RSA-PSS+SHA256", NULL,
          NULL, PATH_HELLO_FULL,
          { RSA, RSA, RSA, RSA } },
        /* The curve of the key is not a key exchange group in TLS 1.3. */
        { "TLS 1.3, X25519 only",
          TLS1_3_VERSION, NULL, NULL,
          "X25519", PATH_HELLO_FULL,
          { EC, RSA, EC, EC } },
        { "TLS 1.3, neither",
          TLS1_3_VERSION, "ed25519", NULL,
          NULL, PATH_HELLO_FULL,
          { PATH_NONE, PATH_NONE, PATH_NONE, PATH_NONE } },
        { "TLS 1.2, ordinary",
          TLS1_2_VERSION, NULL, NULL,
          NULL, PATH_HELLO_FULL,
          { EC, RSA, EC, EC } },
        { "TLS 1.2, ECDSA signatures only",
          TLS1_2_VERSION, "ECDSA+SHA256", NULL,
          NULL, PATH_HELLO_FULL,
          { EC, EC, EC, EC } },
        /* With both pairs installed OpenSSL picks the RSA cipher, which this
         * client cannot use. So the ended pair must be installed alone. */
        { "TLS 1.2, ECDSA signatures only, RSA cipher first",
          TLS1_2_VERSION, NULL, "ECDHE-RSA-AES128-GCM-SHA256"
          ":ECDHE-ECDSA-AES128-GCM-SHA256",
          NULL, PATH_HELLO_ECDSA,
          { PATH_NONE, EC, EC, PATH_NONE } },
        { "TLS 1.2, ECDSA ciphers only",
          TLS1_2_VERSION, NULL, "ECDHE-ECDSA-AES128-GCM-SHA256",
          NULL, PATH_HELLO_FULL,
          { EC, EC, EC, EC } },
        { "TLS 1.2, RSA signatures only",
          TLS1_2_VERSION, "RSA+SHA256", NULL,
          NULL, PATH_HELLO_FULL,
          { RSA, RSA, RSA, RSA } },
        { "TLS 1.2, RSA ciphers only",
          TLS1_2_VERSION, NULL, "ECDHE-RSA-AES128-GCM-SHA256",
          NULL, PATH_HELLO_FULL,
          { RSA, RSA, RSA, RSA } },
        /* No DH parameters and no offered FFDHE group, so only ECDSA works. */
        { "TLS 1.2, DHE-RSA or ECDHE-ECDSA, no DH parameters",
          TLS1_2_VERSION, NULL, "DHE-RSA-AES128-GCM-SHA256"
          ":ECDHE-ECDSA-AES128-GCM-SHA256",
          "P-256", PATH_HELLO_FULL,
          { EC, EC, EC, EC } },
        { "TLS 1.2, X25519 only",
          TLS1_2_VERSION, NULL, NULL,
          "X25519", PATH_HELLO_FULL,
          { RSA, RSA, RSA, RSA } },
        { "TLS 1.2, neither signature",
          TLS1_2_VERSION, "ed25519", NULL,
          NULL, PATH_HELLO_FULL,
          { PATH_NONE, PATH_NONE, PATH_NONE, PATH_NONE } },
        { "TLS 1.2, ECDSA signatures and RSA ciphers",
          TLS1_2_VERSION, NULL, "ECDHE-RSA-AES128-GCM-SHA256",
          NULL, PATH_HELLO_ECDSA,
          { PATH_NONE, PATH_NONE, PATH_NONE, PATH_NONE } },
        { "TLS 1.2, no signature_algorithms",
          TLS1_2_VERSION, NULL, "ECDHE-ECDSA-AES128-GCM-SHA256"
          ":ECDHE-RSA-AES128-GCM-SHA256",
          NULL, PATH_HELLO_SHA1,
          { EC, RSA, EC, EC } },
        { "TLS 1.2, no signature_algorithms, ECDSA ciphers only",
          TLS1_2_VERSION, NULL, "ECDHE-ECDSA-AES128-GCM-SHA256",
          NULL, PATH_HELLO_SHA1,
          { EC, EC, EC, EC } },
        { "TLS 1.2, no signature_algorithms, RSA ciphers only",
          TLS1_2_VERSION, NULL, "ECDHE-RSA-AES128-GCM-SHA256",
          NULL, PATH_HELLO_SHA1,
          { RSA, RSA, RSA, RSA } },
        { "TLS 1.2, no signature_algorithms, SHA-1 refused",
          TLS1_2_VERSION, NULL, NULL,
          NULL, PATH_HELLO_NO_SIGALGS,
          { PATH_NONE, PATH_NONE, PATH_NONE, PATH_NONE } },
    };
    const time_t start = ngx_time();
    const time_t past = start - 7200, late = start + 80000;
    ngx_uint_t i, state, got, again;
    unsigned lines, want_lines, probed, failed = 0;

    connection_log.log_level = NGX_LOG_ERR;
    ctx.slot_count = 2;
    ctx.slot_mask = 3;

    for (state = PATH_BOTH_VALID; state <= PATH_BOTH_ENDED; state++) {
        write_path(EC, past, state & PATH_EC_ENDED ? start - 600 : late, 0);
        write_path(RSA, past, state & PATH_RSA_ENDED ? start - 600 : late, 0);

        for (i = 0; i < sizeof(clients) / sizeof(clients[0]); i++) {
            check_step = clients[i].name;
            ngx_autocert_serve_reload();
            log_lines = 0;
            fake_chain_calls = 0;

            got = path_handshake(&clients[i], "config.example.com");
            lines = log_lines;
            again = path_handshake(&clients[i], "config.example.com");

            /* Once for each ended pair that is served. */
            want_lines = state == PATH_BOTH_ENDED ? 2
                         : clients[i].want[state] != PATH_NONE
                           && (state & (1U << clients[i].want[state])) != 0;
            /* Two valid or two ended paths: the client is not looked at. */
            probed = state == PATH_EC_ENDED || state == PATH_RSA_ENDED;

            /* Show every wrong case, not only the first. */
            if (got != clients[i].want[state] || again != got
                || lines != want_lines || log_lines != lines
                || (fake_chain_calls != 0) != probed)
            {
                failed++;
                fprintf(stderr, "path client: %s, state %u: slot %u then %u, "
                        "want %u; %u error lines then %u, want %u; "
                        "%u probes\n", check_step, (unsigned) state,
                        (unsigned) got, (unsigned) again,
                        (unsigned) clients[i].want[state], lines, log_lines,
                        want_lines, fake_chain_calls);
            }
        }
    }

    check_step = "path clients";
    CHECK(failed == 0);

    check_path_dh(past, late, start - 600);

    check_step = NULL;
    remove_rsa_leaf("config.example.com");
    remove_leaf("config.example.com");
    ctx.slot_count = 1;
    ctx.slot_mask = 1;
    connection_log.log_level = 0;
    ngx_autocert_serve_reload();
    puts("PASS path clients: an ended chain only for a client that can use "
         "nothing else (TLS 1.2 and 1.3)");
}

static ngx_int_t
garbage_consumer(SSL *ssl, void *arg)
{
    (void) ssl; (void) arg;
    return 7;
}

/* One handshake that cannot install the cached pair. */
static void
fail_handshake(const char *host)
{
    ngx_connection_t connection;
    SSL *ssl = SSL_new(ssl_ctx);

    CHECK(ssl != NULL && SSL_set_tlsext_host_name(ssl, host) == 1);
    ngx_memzero(&connection, sizeof(connection));
    connection.log = &connection_log;
    CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, &connection) == 1);
    CHECK(ngx_http_autocert_cert_cb(ssl, &vhost) == 0);
    CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, NULL) == 1);
    ERR_clear_error();
    SSL_free(ssl);
}

static void
write_key(const char *path, EVP_PKEY *key)
{
    FILE *file = fopen(path, "w");

    CHECK(file != NULL && fchmod(fileno(file), 0600) == 0);
    if (key != NULL) {
        CHECK(PEM_write_PrivateKey(file, key, NULL, NULL, 0, NULL, NULL) == 1);
    } else {
        CHECK(fputs("not a key\n", file) >= 0);
    }
    CHECK(fclose(file) == 0);
}

/* A repeating line is shown once a minute, each kind for itself. */
static void
check_log_limits(ngx_autocert_cert_t *cert)
{
    ngx_str_t name = str("config.example.com");
    EVP_PKEY *kept = cert->slots[0].key;
    EVP_PKEY *other = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    time_t start = ngx_cached_time->sec;
    char key_path[512], chain_path[512];
    struct stat st;
    struct timespec times[2];
    SSL *ssl;

    CHECK(other != NULL && kept != NULL);
    connection_log.log_level = NGX_LOG_ERR;

    /* The handshake path: one line, then silence for a minute. */
    check_step = "failing handshakes";
    cert->slots[0].key = other;          /* libssl refuses the pair */
    log_lines = 0;
    fail_handshake("config.example.com");
    fail_handshake("config.example.com");
    CHECK(log_lines == 1 && strstr(last_error, "(slot 0) failed") != NULL);
    ngx_cached_time->sec += 59;
    fail_handshake("config.example.com");
    CHECK(log_lines == 1);
    ngx_cached_time->sec += 1;
    fail_handshake("config.example.com");
    CHECK(log_lines == 2);
    ngx_cached_time->sec -= 30;             /* the clock stepped back */
    fail_handshake("config.example.com");
    CHECK(log_lines == 3);
    cert->slots[0].key = kept;

    /* Another kind is not hidden; the consumer line shows once a worker. */
    check_step = "consumer line";
    ngx_autocert_cert_cb_next = garbage_consumer;
    ngx_autocert_cert_cb_next_cycle = &cycle;
    log_lines = 0;
    ssl = serve("config.example.com", 1);
    SSL_free(ssl);
    CHECK(log_lines == 1 && strstr(last_error, "consumer returned 7") != NULL);
    ngx_cached_time->sec += 61;
    ssl = serve("config.example.com", 1);
    SSL_free(ssl);
    CHECK(log_lines == 1);
    ngx_autocert_cert_cb_next = NULL;
    ngx_autocert_cert_cb_next_cycle = NULL;

    /* A rejected stored pair is read again on every call. */
    check_step = "rejected stored pair";
    snprintf(key_path, sizeof(key_path), "%s/config.example.com/privkey.pem",
             root);
    snprintf(chain_path, sizeof(chain_path),
             "%s/config.example.com/fullchain.pem", root);
    CHECK(stat(chain_path, &st) == 0);
    times[0] = st.st_atim;
    times[1] = st.st_mtim;
    times[1].tv_sec++;
    CHECK(utimensat(AT_FDCWD, chain_path, times, 0) == 0);
#define RELOAD(want)                                                          \
    CHECK(ngx_http_autocert_cache_reload(cert, 0, &name, &name, &ctx,         \
                                         &connection_log) == (want))
    write_key(key_path, other);
    log_lines = 0;
    RELOAD(NGX_ERROR);
    RELOAD(NGX_ERROR);
    CHECK(log_lines == 1 && strstr(last_error, "key/cert mismatch") != NULL);
    write_key(key_path, NULL);
    RELOAD(NGX_ERROR);
    RELOAD(NGX_ERROR);
    CHECK(log_lines == 2 && strstr(last_error, "bad private key") != NULL);
    ngx_cached_time->sec += 60;
    RELOAD(NGX_ERROR);
    CHECK(log_lines == 3);
    write_key(key_path, leaf_key);
    RELOAD(NGX_OK);
    times[1].tv_sec++;
    CHECK(utimensat(AT_FDCWD, chain_path, times, 0) == 0);
    write_key(key_path, NULL);
    RELOAD(NGX_ERROR);                      /* news after a good load */
    CHECK(log_lines == 4);
    write_key(key_path, leaf_key);
    RELOAD(NGX_OK);

    /* A key the policy refuses is limited like any other rejection, and a
     * silent failure (no key) does not use up the minute. */
    check_step = "refused serving key";
    times[1].tv_sec++;
    CHECK(utimensat(AT_FDCWD, chain_path, times, 0) == 0);
    ngx_cached_time->sec += 60;
    CHECK(unlink(key_path) == 0);
    log_lines = 0;
    RELOAD(NGX_ERROR);
    CHECK(log_lines == 0);
    write_key(key_path, leaf_key);

#define TWICE_ONE_LINE(text)                                                  \
    log_lines = 0;                                                            \
    RELOAD(NGX_ERROR);                                                        \
    RELOAD(NGX_ERROR);                                                        \
    CHECK(log_lines == 1 && strstr(last_error, (text)) != NULL);              \
    ngx_cached_time->sec += 60;                                               \
    RELOAD(NGX_ERROR);                                                        \
    CHECK(log_lines == 2);                                                    \
    ngx_cached_time->sec += 60

    CHECK(chmod(key_path, 0640) == 0);
    TWICE_ONE_LINE("accessible by group/other");

    /* Callers of read_key still report every refusal. */
    {
        ngx_pool_t  *pool = ngx_create_pool(4096, cycle.log);
        ngx_str_t    pem;

        CHECK(pool != NULL);
        log_lines = 0;
        CHECK(ngx_http_autocert_read_key(pool, key_path, &pem,
                                         &connection_log) == NGX_ABORT);
        CHECK(ngx_http_autocert_read_key(pool, key_path, &pem,
                                         &connection_log) == NGX_ABORT);
        CHECK(log_lines == 2);
        ngx_destroy_pool(pool);
    }

    CHECK(chmod(key_path, 0600) == 0);
    owner_fault = NGX_DECLINED;
    TWICE_ONE_LINE("not owned by the worker");
    owner_fault = NGX_OK;

    CHECK(unlink(key_path) == 0);
    CHECK(mkdir(key_path, 0700) == 0);
    TWICE_ONE_LINE("not a regular file");
    CHECK(rmdir(key_path) == 0);
#undef TWICE_ONE_LINE

    write_key(key_path, leaf_key);
    RELOAD(NGX_OK);
#undef RELOAD

    ngx_cached_time->sec = start;
    cert->checked = 0;
    connection_log.log_level = 0;
    check_step = NULL;
    EVP_PKEY_free(other);
    puts("PASS log limits: once a minute per site and per cache slot");
}

/*
 * A cached slot whose key type is no longer config-enabled is dropped: the
 * RSA slot is released and marked never loaded, the EC slot keeps serving.
 */
static void
check_slot_drop(void)
{
    const char *host = "slotdrop.example.com";
    ngx_autocert_cert_t *cert;
    ngx_autocert_slot_t *rsa;

    ctx.slot_count = 2;
    ctx.slot_mask = 3;
    issue(host);
    write_leaf(host);
    write_rsa_leaf(host);
    ngx_cached_time->sec += 1;
    SSL_free(serve(host, 1));
    cert = lookup(host);
    CHECK(cert != NULL && cert->slots[NGX_AUTOCERT_SLOT_EC].cert != NULL);
    CHECK(cert->slots[NGX_AUTOCERT_SLOT_RSA].cert != NULL);

    ctx.slot_mask = 1;
    ctx.slot_count = 1;
    ngx_cached_time->sec += 1;
    SSL_free(serve(host, 1));
    rsa = &cert->slots[NGX_AUTOCERT_SLOT_RSA];
    CHECK(rsa->cert == NULL && rsa->chain == NULL && rsa->key == NULL);
    CHECK(rsa->mtime == -1 && rsa->uniq == NGX_AUTOCERT_UNIQ_NEVER_LOADED);
    CHECK(cert->slots[NGX_AUTOCERT_SLOT_EC].cert != NULL);
    remove_rsa_leaf(host);
    puts("PASS worker cache: a cached slot whose key type is disabled is "
         "dropped");
}

#define REFUSED_HOST "refused.example.com"

/* Seconds from now to the end of the next issued leaf; 0: that of `leaf`. */
static long issued_end;

/*
 * A leaf for *.example.com from another issuer: a self-signed one is exempt
 * from the library's signature check. `refused` gives it a signature algorithm
 * no library knows.
 */
static X509 *
issued_leaf(EVP_PKEY *key, long serial, int refused)
{
    X509 *cert = X509_dup(leaf);
    X509_NAME *issuer = X509_NAME_new();

    CHECK(cert != NULL && issuer != NULL);
    CHECK(X509_NAME_add_entry_by_txt(issuer, "CN", MBSTRING_ASC,
                                     (u_char *) "Unit CA", -1, -1, 0) == 1);
    CHECK(X509_set_issuer_name(cert, issuer) == 1);
    X509_NAME_free(issuer);
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1);
    CHECK(X509_set_pubkey(cert, key) == 1);
    if (issued_end != 0) {
        CHECK(X509_gmtime_adj(X509_getm_notAfter(cert), issued_end) != NULL);
        issued_end = 0;
    }
    CHECK(X509_sign(cert, leaf_key, EVP_sha256()) > 0);
    return refused ? unknown_signature(cert) : cert;
}

/* Store a pair as the module does, by rename, and let the next handshake look
 * at the store. */
static void
store_pair(unsigned slot, EVP_PKEY *key, long serial, int refused)
{
    static const char *names[2][2] = { { "privkey.pem", "fullchain.pem" },
                                       { "privkey.rsa.pem",
                                         "fullchain.rsa.pem" } };
    X509 *cert = issued_leaf(key, serial, refused);
    char path[512], stage[512];
    FILE *file;
    unsigned i;

    snprintf(path, sizeof(path), "%s/%s", root, REFUSED_HOST);
    CHECK(mkdir(path, 0700) == 0 || errno == EEXIST);
    for (i = 0; i < 2; i++) {
        snprintf(path, sizeof(path), "%s/%s/%s", root, REFUSED_HOST,
                 names[slot][i]);
        snprintf(stage, sizeof(stage), "%s/%s/stage", root, REFUSED_HOST);
        file = fopen(stage, "w");
        CHECK(file != NULL && fchmod(fileno(file), 0600) == 0);
        CHECK((i == 0 ? PEM_write_PrivateKey(file, key, NULL, NULL, 0, NULL,
                                             NULL)
                      : PEM_write_X509(file, cert)) == 1);
        CHECK(fclose(file) == 0 && rename(stage, path) == 0);
    }
    X509_free(cert);
    ngx_cached_time->sec += 1;
}

/*
 * One handshake: the callback answers `rc`, and the connection then holds the
 * EC and RSA leaves with these serials (0: none) and no other certificate.
 */
static void
presents(int rc, long ec, long rsa)
{
    SSL *ssl;
    long found[2] = { 0, 0 };
    X509 *cert;
    int more;

    last_error[0] = '\0';
    log_lines = 0;
    library_checks = 0;
    ERR_clear_error();
    ssl = serve_rc(REFUSED_HOST, rc);
    if (rc == 1) {
        CHECK(ERR_peek_error() == 0);   /* else the handshake would fail */
        for (more = SSL_set_current_cert(ssl, SSL_CERT_SET_FIRST); more == 1;
             more = SSL_set_current_cert(ssl, SSL_CERT_SET_NEXT))
        {
            cert = SSL_get_certificate(ssl);
            CHECK(X509_check_private_key(cert, SSL_get_privatekey(ssl)) == 1);
            found[EVP_PKEY_base_id(X509_get0_pubkey(cert)) == EVP_PKEY_RSA] =
                ASN1_INTEGER_get(X509_get0_serialNumber(cert));
        }
        if (found[0] != ec || found[1] != rsa) {
            fprintf(stderr, "presents EC %ld RSA %ld, expected %ld %ld\n",
                    found[0], found[1], ec, rsa);
        }
        CHECK(found[0] == ec && found[1] == rsa);
    } else {
        /* The reason stays queued for the handshake's own error line. */
        CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_CA_MD_TOO_WEAK);
        ERR_clear_error();
    }
    SSL_free(ssl);
}

/* Whether the library judges the signature of a certificate it is to present.
 * OpenSSL up to 3.5 does, 4.2 leaves that to the module: a handshake then
 * presents a stored one that nothing better could replace. */
static int library_judges;

/* Which call refuses, and that the good leaf passes all three. */
static void
check_refusing_call(SSL_CTX *strict)
{
    X509 *good = issued_leaf(leaf_key, 1, 0), *bad = issued_leaf(leaf_key, 2, 1);
    STACK_OF(X509) *none = sk_X509_new_null();
    SSL *ssl = SSL_new(strict);

    CHECK(ssl != NULL && none != NULL);
    CHECK(SSL_use_certificate(ssl, good) == 1);
    CHECK(SSL_use_PrivateKey(ssl, leaf_key) == 1);
    CHECK(SSL_set1_chain(ssl, none) == 1);
    ERR_clear_error();
    library_judges = SSL_use_certificate(ssl, bad) == 0;
    CHECK(library_judges
          ? ERR_GET_REASON(ERR_peek_error()) == SSL_R_CA_MD_TOO_WEAK
          : OPENSSL_version_major() >= 4);
    ERR_clear_error();
    CHECK(SSL_use_PrivateKey(ssl, leaf_key) == 1);
    CHECK(SSL_set1_chain(ssl, none) == 1);
    SSL_free(ssl);
    sk_X509_free(none);
    X509_free(good);
    X509_free(bad);
}

/* Record a managed server as the configuration does; `names`: up to two. */
static void
serve_context(ngx_conf_t *cf, SSL_CTX *context, const char *first,
    const char *second)
{
    ngx_http_core_srv_conf_t cscf;
    ngx_http_server_name_t names[2];

    ngx_memzero(&cscf, sizeof(cscf));
    ngx_memzero(names, sizeof(names));
    names[0].name = str(first);
    if (second != NULL) {
        names[1].name = str(second);
    }
    cscf.server_names.elts = names;
    cscf.server_names.nelts = second != NULL ? 2 : 1;
    CHECK(ngx_http_autocert_serve_context(cf, &ctx, &cscf, context) == NGX_OK);
    ngx_memset(names, 0xff, sizeof(names));     /* the array is temporary */
}

/*
 * The slot with the valid chain is preferred, but the library refuses it: the
 * slot left out for its ended chain is served, as without that preference.
 */
static void
check_refused_beside_ended(EVP_PKEY *rsa)
{
    static const path_client_t both[] = {
        { "both key types, TLS 1.3", TLS1_3_VERSION, NULL, NULL, NULL,
          PATH_HELLO_FULL, { 0 } },
        { "both key types, TLS 1.2", TLS1_2_VERSION, NULL, NULL, NULL,
          PATH_HELLO_FULL, { 0 } },
    };
    EVP_PKEY *keys[2] = { leaf_key, rsa };
    ngx_autocert_cert_t *cert;
    ngx_uint_t bad, good, i;
    unsigned wrong = 0;

    for (bad = 0; bad < 2; bad++) {
        good = 1 - bad;
        check_step = bad ? "RSA refused, EC chain ended"
                         : "EC refused, RSA chain ended";
        ngx_autocert_serve_reload();
        store_pair(bad, keys[bad], 401, 1);
        store_pair(good, keys[good], 402, 0);
        presents(1, good == 0 ? 402 : 0, good == 1 ? 402 : 0);
        cert = lookup(REFUSED_HOST);
        CHECK(cert != NULL);
        cert->slots[good].path_not_after = ngx_time();
        CHECK(cert->slots[bad].path_not_after > ngx_time());

        for (i = 0; i < sizeof(both) / sizeof(both[0]); i++) {
            ngx_uint_t got;

            ngx_cached_time->sec += 61;     /* past the log limit */
            log_lines = 0;
            got = path_handshake(&both[i], REFUSED_HOST);
            /* The refusal each time, the ended chain once. */
            if (got != good || log_lines != (i == 0 ? 2 : 1)) {
                fprintf(stderr, "%s, %s: slot %u, want %u; %u lines: %s\n",
                        check_step, both[i].name, (unsigned) got,
                        (unsigned) good, log_lines, last_error);
                wrong++;
            }
        }
        CHECK(wrong == 0);
        CHECK(strstr(last_error, "failed: ca md too weak; serving the other "
                                 "key type") != NULL);
        presents(1, good == 0 ? 402 : 0, good == 1 ? 402 : 0);

        /* The other one refused as well: each is tried once, then it fails. */
        store_pair(good, keys[good], 403, 1);
        cert->slots[good].not_after = ngx_time();   /* let it be adopted */
        ngx_cached_time->sec += 61;
        presents(0, 0, 0);
        cert->slots[good].path_not_after = ngx_time();
        ngx_cached_time->sec += 61;
        presents(0, 0, 0);
        /* The second refusal is within the log limit, nginx logs its reason. */
        CHECK(log_lines == 2 && strstr(last_error, "chain of the ") != NULL);
    }
    ngx_autocert_serve_reload();
}

/*
 * MAGNOLIA-LEAF-NOT-SERVED: a stored certificate the TLS library refuses never
 * replaces one that works, nor takes down the other key type. The contexts
 * decide by their own level: `strict` as distributions set it, `lax` none.
 */
static void
check_refused_leaf(void)
{
    ngx_str_t configured = ngx_string(REFUSED_HOST), id;
    ngx_array_t *names = ctx.names, own = { .elts = &configured, .nelts = 1 };
    SSL_CTX *strict = SSL_CTX_new(TLS_method()), *lax = SSL_CTX_new(TLS_method());
    EVP_PKEY *rsa = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_KEY_RSA2048);
    ngx_autocert_serve_context_t *sc;
    ngx_autocert_cert_t *cert;
    ngx_conf_t cf;
    char path[512];

    CHECK(strict != NULL && lax != NULL && rsa != NULL);
    SSL_CTX_set_security_level(strict, 2);
    SSL_CTX_set_security_level(lax, 0);
    check_refusing_call(strict);

    ngx_memzero(&cf, sizeof(cf));
    cf.pool = ngx_create_pool(4096, &log_object);
    CHECK(cf.pool != NULL);
    ctx.contexts = ngx_array_create(cf.pool, 1,
                                    sizeof(ngx_autocert_serve_context_t));
    CHECK(ctx.contexts != NULL);
    serve_context(&cf, strict, REFUSED_HOST, NULL);

    ngx_autocert_serve_reload();
    ctx.names = &own;
    serve_ctx = strict;
    connection_log.log_level = NGX_LOG_ERR;

    check_step = "working, then refused";
    /* A working certificate, then a refused one: the working one stays. */
    store_pair(0, leaf_key, 101, 0);
    presents(1, 101, 0);
    CHECK(library_checks == 0 && log_lines == 0);   /* nothing to protect */
    store_pair(0, leaf_key, 102, 1);
    presents(1, 101, 0);
    CHECK(library_checks == 2 && log_lines == 1);
    CHECK(strstr(last_error, "refuses the new certificate for \"" REFUSED_HOST
                             "\" (slot 0): ca md too weak; keeping") != NULL);

    check_step = "refused, unchanged file";
    /* Asked and said once per file: not per handshake, not per second. */
    presents(1, 101, 0);
    CHECK(library_checks == 0 && log_lines == 0);
    ngx_cached_time->sec += 1;
    track_chain = 1;
    chain_reads = 0;
    presents(1, 101, 0);
    track_chain = 0;
    CHECK(library_checks == 0 && log_lines == 0 && chain_reads == 0);

    check_step = "normal renewal";
    /* Normal renewal. */
    store_pair(0, leaf_key, 103, 0);
    presents(1, 103, 0);
    CHECK(library_checks == 1 && log_lines == 0);

    check_step = "library out of memory";
    /* No answer for lack of memory: keep the old one, ask again. */
    fail_ssl_new = 1;
    store_pair(0, leaf_key, 104, 0);
    presents(1, 103, 0);
    fail_ssl_new = 0;
    ngx_cached_time->sec += 1;
    presents(1, 104, 0);

    /* The next steps need a handshake that fails on the refused one. */
    if (!library_judges) {
        puts("SKIP refused-leaf handshake failures: the library presents a "
             "certificate with a weak signature");
        store_pair(1, rsa, 203, 0);
        goto servers;
    }

    check_step = "kept one expires";
    /* The kept one expires: nothing works any more, so the failure shows. */
    store_pair(0, leaf_key, 105, 1);
    presents(1, 104, 0);
    cert = lookup(REFUSED_HOST);
    CHECK(cert != NULL);
    cert->slots[0].not_after = ngx_time() + 1;
    ngx_cached_time->sec += 1;
    ngx_cached_time->sec += 61;     /* past the log limit */
    presents(0, 0, 0);
    CHECK(library_checks == 0 && log_lines == 1);
    CHECK(strstr(last_error, "(slot 0) failed: ca md too weak") != NULL
          && strstr(last_error, "serving") == NULL);

    check_step = "successor of a refused one";
    /* A refused one is no reason to refuse its successor. */
    store_pair(0, leaf_key, 106, 0);
    presents(1, 106, 0);

    check_step = "refused beside expired";
    /* A refused one beside an expired one: never the bootstrap. */
    cert->slots[0].not_after = ngx_time();
    store_pair(0, leaf_key, 107, 1);
    presents(0, 0, 0);

    check_step = "only refused";
    /* Only a refused one, in a new worker. */
    ngx_autocert_serve_reload();
    ngx_cached_time->sec += 1;
    presents(0, 0, 0);

    check_step = "one key type refused";
    /* EC refused beside a working RSA, then the other way round: the second
     * finds the first slot installed already. */
    ctx.slot_mask = 3;
    ctx.slot_count = 2;
    store_pair(1, rsa, 201, 0);
    ngx_cached_time->sec += 61;     /* past the log limit */
    presents(1, 0, 201);
    CHECK(log_lines == 1 && library_checks == 0);
    CHECK(strstr(last_error, "(slot 0) failed: ca md too weak; serving the "
                             "other key type") != NULL);
    ngx_autocert_serve_reload();
    store_pair(0, leaf_key, 108, 0);
    store_pair(1, rsa, 202, 1);
    ngx_cached_time->sec += 61;     /* past the log limit */
    presents(1, 108, 0);
    CHECK(log_lines == 1 && strstr(last_error, "(slot 1) failed") != NULL);

    check_step = "chain not installed";
    /* Half set: the certificate went in, its chain did not. */
    store_pair(1, rsa, 203, 0);
    presents(1, 108, 203);
    fail_set1_chain = 1;
    presents(1, 0, 203);

    check_refused_beside_ended(rsa);
    ctx.slot_mask = 1;
    ctx.slot_count = 1;

servers:

    check_step = "servers of one name";
    /* Each server is asked in its own context. One that takes neither
     * certificate loses nothing. */
    ctx.contexts->nelts = 0;
    serve_context(&cf, lax, REFUSED_HOST, NULL);
    store_pair(0, leaf_key, 109, 1);
    serve_ctx = lax;
    presents(1, 109, 0);
    serve_context(&cf, strict, "other.example.com", REFUSED_HOST);
    store_pair(0, leaf_key, 110, 1);
    presents(1, 110, 0);
    store_pair(0, leaf_key, 111, 0);
    presents(1, 111, 0);
    store_pair(0, leaf_key, 112, 1);        /* the second server had 111 */
    presents(1, 111, 0);

    check_step = "servers of other names";
    /* A strict server for other names has no say; without any server of this
     * name all of them do. */
    ctx.contexts->nelts = 1;
    serve_context(&cf, strict, "other.example.com", NULL);
    store_pair(0, leaf_key, 113, 1);
    presents(1, 113, 0);
    store_pair(0, leaf_key, 114, 0);
    presents(1, 114, 0);
    sc = ctx.contexts->elts;
    sc[0].names.nelts = 0;
    store_pair(0, leaf_key, 115, 1);
    presents(1, 114, 0);

    check_step = "names of a server";
    /* Which names a server answers to. */
    ctx.contexts->nelts = 0;
    serve_context(&cf, strict, ".example.com", "");
    sc = ctx.contexts->elts;
    id = str("example.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 1);
    id = str("*.example.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 1);
    id = str("www.example.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 0);
    ctx.contexts->nelts = 0;
    serve_context(&cf, strict, "www.example.com", "*.example.net");
    CHECK(ngx_autocert_context_serves(sc, &id) == 1);
    id = str("*.example.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 1);
    id = str("*.example.net");
    CHECK(ngx_autocert_context_serves(sc, &id) == 1);
    id = str("example.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 0);
    id = str("*.ample.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 0);
    /* A wildcard covers one label. */
    id = str("*.example.com");
    ctx.contexts->nelts = 0;
    serve_context(&cf, strict, "a.b.example.com", ".a.b.example.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 0);
    ctx.contexts->nelts = 0;
    serve_context(&cf, strict, "*.b.example.com", "..example.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 0);
    ctx.contexts->nelts = 0;
    serve_context(&cf, strict, "a.b.example.com", ".b.example.com");
    CHECK(ngx_autocert_context_serves(sc, &id) == 1);

    check_step = NULL;
    connection_log.log_level = 0;
    ngx_cached_time->sec += 61;     /* past the log limit */
    serve_ctx = NULL;
    ngx_autocert_serve_reload();
    ctx.names = names;
    ctx.contexts = NULL;
    ngx_destroy_pool(cf.pool);
    SSL_CTX_free(strict);
    SSL_CTX_free(lax);
    EVP_PKEY_free(rsa);
    snprintf(path, sizeof(path), "%s/%s/fullchain.rsa.pem", root,
             REFUSED_HOST);
    CHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/%s/privkey.rsa.pem", root, REFUSED_HOST);
    CHECK(unlink(path) == 0);
    remove_leaf(REFUSED_HOST);
    puts("PASS refused leaf: keeps the working one, other key type, only "
         "refused, expired, renewal, server names");
}

/* An issued pair as the order hands it over: PEM bytes and the key. */
typedef struct {
    BIO        *bio;
    ngx_str_t   chain;
    EVP_PKEY   *key;
    ngx_uint_t  key_type;
    ngx_uint_t  pqc;
} issued_t;

static void
issued_pem(issued_t *issued, X509 *cert, EVP_PKEY *key, ngx_uint_t key_type)
{
    char *data;

    ngx_memzero(issued, sizeof(issued_t));
    issued->bio = BIO_new(BIO_s_mem());
    CHECK(issued->bio != NULL && PEM_write_bio_X509(issued->bio, cert) == 1);
    issued->chain.len = BIO_get_mem_data(issued->bio, &data);
    issued->chain.data = (u_char *) data;
    issued->key = key;
    issued->key_type = key_type;
}

/* May `issued` replace the stored pair of `name`? `said`: part of the last
 * line, NULL for none at all. */
static void
replaceable(const char *name, issued_t *issued, ngx_int_t want,
    const char *said)
{
    ngx_str_t id = str(name);
    ngx_int_t rc;

    last_error[0] = '\0';
    log_lines = 0;
    library_checks = 0;
    rc = ngx_autocert_serve_replaceable(&ctx, &id, issued->key_type,
                                        issued->pqc, &issued->chain,
                                        issued->key, &connection_log);
    if (rc != want || (said != NULL && strstr(last_error, said) == NULL)) {
        fprintf(stderr, "replaceable %ld, expected %ld: %s\n", (long) rc,
                (long) want, last_error);
    }
    CHECK(rc == want && ERR_peek_error() == 0);
    CHECK(said != NULL ? strstr(last_error, said) != NULL : log_lines == 0);
    CHECK(pq_live == 0);
}

#define NOT_STORED  "; not storing it, the stored one works"
#define NONE_WORKS  "; storing it, as no stored one works"

/*
 * Fail each allocation behind `fault` once, in the new pair as well as in the
 * stored one: the answer is "do not know", never "nothing works, store it".
 */
static void
replaceable_faults(issued_t *issued, unsigned *fault, unsigned least)
{
    unsigned nth;

    for (nth = 1;; nth++) {
        CHECK(nth < 20);
        *fault = nth;
        pq_faults = 0;
        if (nth > least) {
            replaceable(REFUSED_HOST, issued,
                        NGX_DECLINED, NOT_STORED);
            CHECK(pq_faults == 0 && *fault != 0);
            *fault = 0;
            return;
        }
        replaceable(REFUSED_HOST, issued, NGX_ERROR, "; not storing it");
        CHECK(pq_faults == 1 && *fault == 0);
        CHECK(strstr(last_error, "cannot check whether the new ") != NULL);
    }
}

/* A leaf of "Unit CA" signed by `signer` with `md`. */
static X509 *
signed_leaf(EVP_PKEY *signer, const EVP_MD *md)
{
    X509 *cert = issued_leaf(leaf_key, 320, 0);

    CHECK(X509_sign(cert, signer, md) > 0);
    return cert;
}

/* Judge `cert`, with `inter` as its chain unless NULL, as an issued pair of
 * leaf_key. Frees both. */
static void
judged(X509 *cert, X509 *inter, ngx_uint_t pqc, ngx_int_t want,
    const char *said)
{
    issued_t issued;
    char *data;

    issued_pem(&issued, cert, leaf_key, NGX_HTTP_AUTOCERT_KEY_P256);
    issued.pqc = pqc;
    if (inter != NULL) {
        CHECK(PEM_write_bio_X509(issued.bio, inter) == 1);
        issued.chain.len = BIO_get_mem_data(issued.bio, &data);
        issued.chain.data = (u_char *) data;
        X509_free(inter);
    }
    replaceable(REFUSED_HOST, &issued, want, said);
    BIO_free(issued.bio);
    X509_free(cert);
}

/* id-alg-mtcProof (1.3.6.1.5.5.7.6.67) */
static const u_char mtc_oid[] = { 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05,
                                  0x07, 0x06, 0x43 };

/*
 * PQC-42DEV-UNVERIFIABLE-SIGNATURE: the same choice with each library.
 * `stored`: a working pair is, else none.
 */
static void
check_judged_signatures(unsigned stored)
{
    ngx_int_t want = stored ? NGX_DECLINED : NGX_DONE;
    const char *said = stored ? "(ca md too weak)" NOT_STORED
                              : "(ca md too weak)" NONE_WORKS;
    EVP_PKEY *mldsa;
    X509 *cert;

    check_step = stored ? "signature, one stored: unknown algorithm"
                        : "signature, none stored: unknown algorithm";
    judged(issued_leaf(leaf_key, 321, 1), NULL, 0, want, said);
    check_step = "signature: weak digest";
    judged(signed_leaf(leaf_key, EVP_sha1()), NULL, 0, want, said);
    check_step = "signature: weak digest in the chain";
    judged(signed_leaf(leaf_key, EVP_sha256()),
           signed_leaf(leaf_key, EVP_sha1()), 0, want, said);
    check_step = "signature: unverified proof";
    judged(signature_oid(issued_leaf(leaf_key, 322, 0), mtc_oid), NULL, 0,
           want, said);

    check_step = "signature: strong digest in the chain";
    judged(signed_leaf(leaf_key, EVP_sha256()),
           signed_leaf(leaf_key, EVP_sha384()), 0, NGX_OK, NULL);
    check_step = "signature: self-signed, weak digest";
    cert = X509_dup(leaf);
    CHECK(cert != NULL && X509_sign(cert, leaf_key, EVP_sha1()) > 0);
    judged(cert, NULL, 0, NGX_OK, NULL);

    if (pq_supported("ML-DSA signature")) {
        check_step = "signature: ML-DSA";
        mldsa = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-44");
        CHECK(mldsa != NULL);
        judged(signed_leaf(mldsa, NULL), NULL, 0, NGX_OK, NULL);
        EVP_PKEY_free(mldsa);
    }
}

/* Whether the library presents an MTC leaf and can verify its proof. */
static int
library_takes_mtc(void)
{
    ngx_autocert_tls_caps_t caps;
    X509 *cert = signature_oid(issued_leaf(leaf_key, 323, 0), mtc_oid);
    SSL *ssl = SSL_new(serve_ctx);
    int taken;

    CHECK(ssl != NULL);
    taken = SSL_use_certificate(ssl, cert) == 1;
    SSL_free(ssl);
    X509_free(cert);
    ERR_clear_error();
    ngx_autocert_tls_probe(NULL, NULL, &caps);
    return taken && ngx_autocert_tls_mtc_policy(caps.available_apis)
                    == NGX_AUTOCERT_TLS_MTC_VERIFY;
}

/* The standalone snapshot of REFUSED_HOST: signed by "Unit CA". */
static void
store_pq(int refused, time_t not_after)
{
    pq_issuer = "Unit CA";
    pq_signer = leaf_key;
    pq_refused = refused;
    write_pq_file(REFUSED_HOST, "standalone", "standalone", REFUSED_HOST,
                  REFUSED_HOST, not_after);
}

/* A handshake after a refused snapshot replaced a working one, and what the
 * order side answers for a refused pair. */
static void
check_replaceable_pq(void)
{
    ngx_autocert_pq_variant_t *pv;
    ngx_autocert_cert_t *cert;
    issued_t bad, good;
    off_t bytes;
    X509 *held;
    char path[512], next[512];
    int mtc;

    if (!pq_supported("refused PQ snapshot")) {
        return;
    }

    vhost.pq_load = 1;
    store_pair(0, leaf_key, 310, 0);

    /* Nothing held: a refused one is loaded. Take it as the issued pair. */
    store_pq(1, 0);
    cert = pq_step("PQ: only refused", REFUSED_HOST);
    CHECK(cert != NULL && cert->pq[0].slot.cert != NULL);
    pv = &cert->pq[0];
    held = pv->slot.cert;
    CHECK(X509_up_ref(held) == 1 && EVP_PKEY_up_ref(pv->slot.key) == 1);
    issued_pem(&bad, held, pv->slot.key, NGX_HTTP_AUTOCERT_KEY_P256);
    bad.pqc = 1;
    X509_free(held);

    if (!ngx_autocert_pq_judged()) {
        /* Served as a credential, which this check cannot try. */
        store_pq(0, 0);
        replaceable(REFUSED_HOST, &bad, NGX_OK, NULL);
        CHECK(library_checks == 0);
        goto done;
    }

    /* A refused one is no reason to refuse its successor. */
    store_pq(0, 0);
    pq_step("PQ: working", REFUSED_HOST);
    check_pq_holds(cert, 0, REFUSED_HOST);
    held = pv->slot.cert;
    bytes = ngx_autocert_cache_pq_bytes;

    store_pq(1, 0);
    last_error[0] = '\0';
    log_lines = 0;
    pq_step("PQ: working, then refused", REFUSED_HOST);
    CHECK(io_reads() == 100 && pv->slot.cert == held);
    CHECK(ngx_autocert_cache_pq_bytes == bytes);
    CHECK(log_lines == 1);
    CHECK(strstr(last_error, "ignoring PQ standalone snapshot for \""
                             REFUSED_HOST "\": ca md too weak") != NULL);
    check_pq_final(cert, 0);
    log_lines = 0;
    pq_step("PQ: refused, unchanged file", REFUSED_HOST);
    CHECK(io_reads() == 0 && pv->slot.cert == held && log_lines == 0);

    /* A verified proof is no signature: only the library's word counts. */
    pq_hdr_trust = "mtc";
    pq_hdr_proof = "verified";
    store_pq(1, 0);
    pq_step("PQ: working, then a proof", REFUSED_HOST);
    CHECK((pv->slot.cert == held) == library_judges);
    held = pv->slot.cert;

    /* No memory for the check: keep the held one, read the file again. */
    store_pq(0, 0);
    fail_ssl_new = 1;
    pq_step("PQ: no answer", REFUSED_HOST);
    fail_ssl_new = 0;
    CHECK(io_reads() == 100);
    check_pq_transient(cert, 0, held, 1);
    pq_step("PQ: asked again", REFUSED_HOST);
    check_pq_holds(cert, 0, REFUSED_HOST);
    check_tally();
    bytes = ngx_autocert_cache_pq_bytes;

    check_step = "PQ order: stored one works";
    replaceable(REFUSED_HOST, &bad, NGX_DECLINED,
                "refuses the new PQ standalone certificate for \"" REFUSED_HOST
                "\" (ca md too weak)" NOT_STORED);
    CHECK(log_lines == 1);
    issued_pem(&good, pv->slot.cert, pv->slot.key, NGX_HTTP_AUTOCERT_KEY_P256);
    good.pqc = 1;
    replaceable(REFUSED_HOST, &good, NGX_OK, NULL);
    CHECK(library_checks == 1);
    BIO_free(good.bio);

    check_step = "PQ order: a proof";
    mtc = library_takes_mtc();
    judged(signature_oid(issued_leaf(leaf_key, 324, 0), mtc_oid), NULL, 1,
           mtc ? NGX_OK : NGX_DECLINED, mtc ? NULL : NOT_STORED);

    check_step = "PQ order: no answer";
    fail_ssl_new = 1;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR, "(out of memory); not storing");
    fail_ssl_new = 0;
    replaceable_faults(&bad, &fail_pool_at, 1);
    replaceable_faults(&bad, &fail_key_at, 1);
    replaceable_faults(&bad, &fail_x509_at, 4);
    fail_pool_at = 1;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR, "(out of memory); not storing");

    check_step = "PQ order: cache full";
    pq_offset = NGX_AUTOCERT_PQ_CACHE_BYTES_MAX - ngx_autocert_cache_pq_bytes;
    ngx_autocert_cache_pq_bytes += pq_offset;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR,
                "(PQ cache byte budget full); not storing");
    ngx_autocert_cache_pq_bytes -= pq_offset;
    pq_offset = 0;

    /* A working one renamed over the opened one is found by a second look. */
    check_step = "PQ order: stored one replaced while opening";
    write_pq_file("pqnext", "standalone", "standalone", REFUSED_HOST,
                  REFUSED_HOST, 0);
    snprintf(next, sizeof(next), "%s/.pqc/pqnext/standalone", root);
    snprintf(path, sizeof(path), "%s/.pqc/%s/standalone", root, REFUSED_HOST);
    pq_swap_from = next;
    pq_swap_to = path;
    pq_swaps = 0;
    replaceable(REFUSED_HOST, &bad, NGX_DECLINED, NOT_STORED);
    CHECK(pq_swaps == 1);
    snprintf(next, sizeof(next), "%s/.pqc/pqnext", root);
    CHECK(rmdir(next) == 0);

    check_step = "PQ order: stored one refused";
    store_pq(1, 0);
    replaceable(REFUSED_HOST, &bad, NGX_DONE, NONE_WORKS);
    check_step = "PQ order: stored one expired";
    store_pq(0, time(NULL) - 10);
    replaceable(REFUSED_HOST, &bad, NGX_DONE, NONE_WORKS);
    check_step = "PQ order: none stored";
    remove_pq_snapshot(REFUSED_HOST);
    replaceable(REFUSED_HOST, &bad, NGX_DONE, NONE_WORKS);
    CHECK(log_lines == 1);

    /* The loads for the answer charge nothing to the cache. */
    CHECK(ngx_autocert_cache_pq_bytes == bytes);
    check_tally();
    store_pq(0, 0);

done:

    check_step = NULL;
    vhost.pq_load = 0;
    remove_pq_snapshot(REFUSED_HOST);
    EVP_PKEY_free(bad.key);
    BIO_free(bad.bio);
    puts("PASS refused PQ snapshot: the held one stays, final for the file; "
         "order side keeps a working stored one");
}

/* What the walk through the shared store needs from the rest of the driver. */
#include "../../../src/ngx_autocert_order.h"
#include "../../../src/ngx_autocert_shared_store.h"
typedef struct { int unused; } ngx_autocert_ca_state_t;
static ngx_autocert_order_t *ngx_autocert_order;
static ngx_autocert_ca_state_t *ngx_autocert_ca_states;
static ngx_uint_t ngx_autocert_ca_states_n;
static time_t ngx_autocert_sched_due_at;
static ngx_autocert_conf_t walk_conf;
static ngx_str_t walk_taken;    /* the chain of the last import */
static unsigned walk_imports;

ngx_int_t
ngx_autocert_get_conf(ngx_cycle_t *c, ngx_autocert_conf_t *out)
{
    (void) c;
    *out = walk_conf;
    return NGX_OK;
}

static ngx_int_t
ngx_autocert_order_storable(ngx_autocert_order_t *order)
{
    (void) order;
    return NGX_OK;
}

ngx_int_t
ngx_autocert_order_import(ngx_autocert_order_t *order, ngx_str_t *key,
    ngx_str_t *chain)
{
    CHECK(order->on_store == ngx_autocert_order_storable && key->len != 0);
    walk_taken = *chain;
    walk_imports++;
    return NGX_OK;
}

static void
ngx_autocert_runtime_marker_write(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *host)
{
    (void) c; (void) acf; (void) host;
    CHECK(0);                   /* no runtime name here */
}

static ngx_int_t
ngx_autocert_name_due(ngx_cycle_t *c, ngx_autocert_conf_t *acf,
    ngx_str_t *name, ngx_uint_t key_type, time_t *next_at)
{
    (void) c; (void) acf; (void) name; (void) key_type; (void) next_at;
    return 1;
}

static void
ngx_autocert_backoff_record(ngx_autocert_ca_state_t *state, ngx_uint_t index,
    ngx_uint_t success)
{
    (void) state; (void) index; (void) success;
}

static void
ngx_autocert_sched_tighten(void)
{
}

#define ngx_autocert_close(fd) close(fd)     /* undefined above */
#include "walk.inc"
#undef ngx_autocert_close

/* This pair as a record of the store. Free the result, which holds the key. */
static BIO *
walk_record(ngx_autocert_seal_record_t *rec, issued_t *pair)
{
    BIO *bio = BIO_new(BIO_s_mem());
    char *data;

    CHECK(bio != NULL && PEM_write_bio_PrivateKey(bio, pair->key, NULL, NULL,
                                                  0, NULL, NULL) == 1);
    ngx_memzero(rec, sizeof(*rec));
    rec->key.len = (size_t) BIO_get_mem_data(bio, &data);
    rec->key.data = (u_char *) data;
    rec->chain = pair->chain;
    return bio;
}

/* The walk gets this pair from the store, with dates that say that it starts
 * `age` seconds from now. Returns whether it was taken. */
static unsigned
walk_import(ngx_autocert_shared_item_t *item, issued_t *pair, time_t age)
{
    ngx_autocert_seal_record_t rec;
    BIO *bio = walk_record(&rec, pair);

    rec.header.not_before = ngx_time() + age;
    rec.header.not_after = ngx_time() + 1800;
    walk_imports = 0;
    ngx_autocert_walk_import(&cycle, item, &rec);
    CHECK(walk_imports == 0 || walk_taken.data == pair->chain.data);
    BIO_free(bio);
    return walk_imports;
}

/*
 * The stored pair passes every check of the files, but no server can present
 * it: its key is too small for the security level. The walk has to take a
 * certificate that works, and no other one that is refused.
 */
static void
check_walk_refused(EVP_PKEY *rsa)
{
    ngx_autocert_seal_header_t header;
    ngx_autocert_walk_name_t name;
    ngx_autocert_shared_item_t item;
    ngx_autocert_seal_record_t rec;
    ngx_autocert_ca_entry_t ca;
    ngx_pool_t *pool = ngx_create_pool(4096, &log_object);
    EVP_PKEY *small = EVP_RSA_gen(512), *other = EVP_RSA_gen(512);
    ngx_log_t *log = cycle.log;
    SSL_CTX *lax = SSL_CTX_new(TLS_method());
    ngx_conf_t cf;
    issued_t good, bad;
    X509 *cert;
    BIO *bio;
    u_char path[NGX_MAX_PATH], key_path[NGX_MAX_PATH];

    CHECK(pool != NULL && small != NULL && other != NULL && lax != NULL);
    SSL_CTX_set_security_level(lax, 0);
    ngx_memzero(&cf, sizeof(cf));
    cf.pool = pool;
    cycle.log = &connection_log;
    ngx_memzero(&ca, sizeof(ca));
    ngx_memzero(&name, sizeof(name));
    ngx_memzero(&item, sizeof(item));
    ngx_memzero(&walk_conf, sizeof(walk_conf));
    walk_conf.path = ctx.path;
    walk_conf.serve = &ctx;
    walk_conf.renew_before = 600;
    name.ca = &ca;
    name.key_type = NGX_HTTP_AUTOCERT_KEY_RSA2048;
    item.name = str(REFUSED_HOST);
    item.rsa = 1;
    item.data = &name;

    cert = issued_leaf(rsa, 401, 0);
    issued_pem(&good, cert, rsa, NGX_HTTP_AUTOCERT_KEY_RSA2048);
    X509_free(cert);
    cert = issued_leaf(other, 402, 0);
    issued_pem(&bad, cert, other, NGX_HTTP_AUTOCERT_KEY_RSA2048);
    X509_free(cert);

    check_step = "walk: ours is refused";
    store_pair(1, small, 403, 0);
    CHECK(ngx_autocert_walk_check(&cycle, &walk_conf, &item, path, key_path,
                                  &header) == NGX_OK);
    CHECK(ngx_autocert_walk_local(&cycle, &item) == NGX_DECLINED);
    CHECK(strstr(last_error, "as the TLS library refuses it") != NULL);
    CHECK(ERR_peek_error() == 0);

    check_step = "walk: ours is refused, the record works";
    CHECK(walk_import(&item, &good, 0) == 1);
    CHECK(walk_import(&item, &good, -365 * 86400) == 1);

    check_step = "walk: both are refused";
    CHECK(walk_import(&item, &bad, 0) == 0);

    check_step = "walk: no answer";
    fail_ssl_new = 1;
    CHECK(ngx_autocert_walk_local(&cycle, &item) == NGX_ERROR);
    CHECK(walk_import(&item, &good, 0) == 0);
    fail_ssl_new = 0;
    fail_pool = 1;
    CHECK(ngx_autocert_walk_local(&cycle, &item) == NGX_ERROR);
    fail_pool = 0;

    check_step = "walk: ours works";
    store_pair(1, rsa, 404, 0);
    CHECK(ngx_autocert_walk_local(&cycle, &item) == NGX_OK);
    CHECK(walk_import(&item, &good, -365 * 86400) == 0);
    ngx_memzero(&rec, sizeof(rec));
    CHECK(ngx_autocert_walk_load(&cycle, &item, pool, &rec) == NGX_OK);
    CHECK(rec.header.not_after == item.not_after && rec.key.len != 0);
    ngx_http_autocert_cleanse(&rec.key);

    /* One server that refuses a pair is enough. So a host goes from a refused
     * pair to one that all servers take, and never back. */
    check_step = "walk: one of two servers refuses ours";
    serve_context(&cf, lax, REFUSED_HOST, NULL);
    store_pair(1, small, 405, 0);
    CHECK(ngx_autocert_walk_local(&cycle, &item) == NGX_DECLINED);
    CHECK(walk_import(&item, &good, -365 * 86400) == 1);
    CHECK(walk_import(&item, &bad, 0) == 0);

    check_step = "walk: one of two servers refuses the record";
    store_pair(1, rsa, 406, 0);
    CHECK(ngx_autocert_walk_local(&cycle, &item) == NGX_OK);
    bio = walk_record(&rec, &bad);
    CHECK(ngx_autocert_walk_ask(&cycle, &walk_conf, &item, &rec)
          == NGX_DECLINED);
    BIO_free(bio);

    check_step = "walk: the only server takes the small key";
    ngx_memmove(ctx.contexts->elts,
                (ngx_autocert_serve_context_t *) ctx.contexts->elts + 1,
                sizeof(ngx_autocert_serve_context_t));
    ctx.contexts->nelts = 1;
    store_pair(1, small, 407, 0);
    CHECK(ngx_autocert_walk_local(&cycle, &item) == NGX_OK);

    check_step = NULL;
    cycle.log = log;
    ctx.contexts->nelts = 0;            /* their names are in this pool */
    ngx_destroy_pool(pool);
    SSL_CTX_free(lax);
    EVP_PKEY_free(small);
    EVP_PKEY_free(other);
    BIO_free(good.bio);
    BIO_free(bad.bio);
    puts("PASS walk: a refused pair gives way to one that works, and to no "
         "other");
}

/*
 * MAGNOLIA-LEAF-NOT-SERVED, order side: a restarted server has only the store,
 * so a pair the TLS library refuses may not replace a stored one that works.
 */
static void
check_replaceable(void)
{
    static const char wildcard[] = "*.example.com";
    ngx_str_t configured = ngx_string(REFUSED_HOST), id = str(wildcard);
    ngx_array_t *names = ctx.names, own = { .elts = &configured, .nelts = 1 };
    SSL_CTX *strict = SSL_CTX_new(TLS_method());
    EVP_PKEY *rsa = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_KEY_RSA2048);
    issued_t bad, good, bad_rsa;
    ngx_conf_t cf;
    u_char seg[NGX_AUTOCERT_DOMAIN_SEG_MAX];
    size_t len;
    X509 *cert;
    unsigned fault;
    char path[512], away[512];

    CHECK(strict != NULL && rsa != NULL);
    SSL_CTX_set_security_level(strict, 2);  /* as distributions set it */
    ngx_memzero(&cf, sizeof(cf));
    cf.pool = ngx_create_pool(4096, &log_object);
    CHECK(cf.pool != NULL);
    ctx.contexts = ngx_array_create(cf.pool, 1,
                                    sizeof(ngx_autocert_serve_context_t));
    CHECK(ctx.contexts != NULL);
    serve_context(&cf, strict, REFUSED_HOST, NULL);
    ngx_autocert_serve_reload();
    ctx.names = &own;
    serve_ctx = strict;
    connection_log.log_level = NGX_LOG_WARN;

    cert = issued_leaf(leaf_key, 301, 0);
    issued_pem(&good, cert, leaf_key, NGX_HTTP_AUTOCERT_KEY_P256);
    X509_free(cert);
    cert = issued_leaf(leaf_key, 302, 1);
    issued_pem(&bad, cert, leaf_key, NGX_HTTP_AUTOCERT_KEY_P256);
    X509_free(cert);
    cert = issued_leaf(rsa, 303, 1);
    issued_pem(&bad_rsa, cert, rsa, NGX_HTTP_AUTOCERT_KEY_RSA2048);
    X509_free(cert);

    check_step = "order: none stored";
    replaceable(REFUSED_HOST, &bad, NGX_DONE,
                "refuses the new certificate for \"" REFUSED_HOST
                "\" (ca md too weak)" NONE_WORKS);
    CHECK(log_lines == 1 && library_checks == 1);
    check_judged_signatures(0);

    check_step = "order: stored one works";
    store_pair(0, leaf_key, 304, 0);
    replaceable(REFUSED_HOST, &bad, NGX_DECLINED,
                "refuses the new certificate for \"" REFUSED_HOST
                "\" (ca md too weak)" NOT_STORED);
    CHECK(log_lines == 1);

    check_judged_signatures(1);

    /* One the library takes: no line, and the store is not looked at. */
    check_step = "order: accepted";
    track_chain = 1;
    chain_opens = 0;
    replaceable(REFUSED_HOST, &good, NGX_OK, NULL);
    CHECK(chain_opens == 0 && library_checks == 1);
    track_chain = 0;

    check_step = "order: no serving side";
    id = str(REFUSED_HOST);
    log_lines = library_checks = 0;
    CHECK(ngx_autocert_serve_replaceable(NULL, &id, bad.key_type, 0,
                                         &bad.chain, bad.key, &connection_log)
          == NGX_OK);
    CHECK(log_lines == 0 && library_checks == 0);

    check_step = "order: no answer";
    fail_ssl_new = 1;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR,
                "cannot check whether the new certificate for \"" REFUSED_HOST
                "\" can replace the stored one (out of memory); not storing");
    CHECK(log_lines == 1);
    fail_ssl_new = 0;
    fail_signature_info = 1;
    replaceable(REFUSED_HOST, &good, NGX_ERROR, "cannot check whether");
    CHECK(fail_signature_info == 0);
    fail_bio_at = 1;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR, "cannot check whether");
    fail_sk_at = 1;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR, "cannot check whether");
    replaceable_faults(&bad, &fail_pool_at, 1);
    replaceable_faults(&bad, &fail_key_at, 1);
    replaceable_faults(&bad, &fail_x509_at, 4);
    replaceable_faults(&bad, &fail_match_at, 1);
    replaceable_faults(&bad, &fail_parse_at, 4);    /* leaf, then its path */
    fail_pubkey_at = 3;             /* undecoded, and no memory to compare */
    fail_encode_at = 1;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR, "cannot check whether");
    CHECK(fail_pubkey_at == 0 && fail_encode_at == 0);
    track_chain = 1;
    chain_fault = CHAIN_STAT_ERROR;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR, "cannot check whether");
    chain_fault = CHAIN_READ_ERROR;
    replaceable(REFUSED_HOST, &bad, NGX_ERROR, "cannot check whether");
    chain_fault = 0;
    track_chain = 0;

    check_step = "order: stored key cannot be read";
    for (fault = KEY_OPEN_ERROR; fault <= KEY_READ_ERROR; fault++) {
        key_fault = fault;
        replaceable(REFUSED_HOST, &bad, NGX_ERROR, "cannot check whether");
        CHECK(key_fault == KEY_OK && key_fault_fd == -1);
    }
    replaceable(REFUSED_HOST, &bad, NGX_DECLINED, NOT_STORED);

    check_step = "order: stored one cannot be opened";
    snprintf(path, sizeof(path), "%s/%s/fullchain.pem", root, REFUSED_HOST);
    CHECK(unlink(path) == 0 && symlink("fullchain.pem", path) == 0);
    replaceable(REFUSED_HOST, &bad, NGX_ERROR, "cannot check whether");
    CHECK(unlink(path) == 0);

    check_step = "order: other key type";
    store_pair(0, leaf_key, 305, 0);
    replaceable(REFUSED_HOST, &bad_rsa, NGX_DONE, NONE_WORKS);
    store_pair(1, rsa, 306, 0);
    replaceable(REFUSED_HOST, &bad_rsa, NGX_DECLINED, NOT_STORED);

    check_step = "order: stored one expired";
    issued_end = -10;
    store_pair(0, leaf_key, 307, 0);
    replaceable(REFUSED_HOST, &bad, NGX_DONE, NONE_WORKS);

    check_step = "order: stored one refused";
    store_pair(0, leaf_key, 308, 1);
    replaceable(REFUSED_HOST, &bad, NGX_DONE, NONE_WORKS);

    /* The store names a wildcard's directory differently. */
    check_step = "order: wildcard";
    store_pair(0, leaf_key, 309, 0);
    id = str(wildcard);
    len = ngx_autocert_fs_segment(seg, sizeof(seg), &id);
    CHECK(len != 0);
    snprintf(path, sizeof(path), "%s/%s", root, REFUSED_HOST);
    snprintf(away, sizeof(away), "%s/%.*s", root, (int) len, seg);
    CHECK(rename(path, away) == 0);
    replaceable(REFUSED_HOST, &bad, NGX_DONE, NONE_WORKS);
    replaceable(wildcard, &bad, NGX_DECLINED, NOT_STORED);
    CHECK(rename(away, path) == 0);

    check_replaceable_pq();
    check_walk_refused(rsa);

    check_step = NULL;
    connection_log.log_level = 0;
    ngx_cached_time->sec += 61;     /* past the log limit */
    serve_ctx = NULL;
    ngx_autocert_serve_reload();
    ctx.names = names;
    ctx.contexts = NULL;
    ngx_destroy_pool(cf.pool);
    SSL_CTX_free(strict);
    EVP_PKEY_free(rsa);
    BIO_free(good.bio);
    BIO_free(bad.bio);
    BIO_free(bad_rsa.bio);
    snprintf(path, sizeof(path), "%s/%s/fullchain.rsa.pem", root,
             REFUSED_HOST);
    CHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/%s/privkey.rsa.pem", root, REFUSED_HOST);
    CHECK(unlink(path) == 0);
    remove_leaf(REFUSED_HOST);
    puts("PASS refused leaf, order side: a working stored one stays, no "
         "answer is no permission");
}

/*
 * A failed realloc() inside OpenSSL queues no error. Every allocation of one
 * call is failed in turn: none may be answered with a verdict on the
 * certificate, the key or the time, which would order a new certificate, drop
 * a held one or keep a wrong signature scheme.
 */
#define SILENT_HOST "silent.example.com"
#define SILENT_IP "192.0.2.7"
#define SILENT_NAMES                                                          \
    "DNS:a.example.org,DNS:b.example.org,DNS:c.example.org,"                  \
    "DNS:d.example.org,DNS:e.example.org,DNS:" SILENT_HOST                    \
    ",DNS:*." SILENT_HOST ",IP:" SILENT_IP
#define SILENT_CHAIN 6

/* What a call made of its input. */
enum { VERDICT = -1, RETRY, GOOD };

static struct {
    X509                       *cert;
    STACK_OF(X509)             *chain;
    SSL_CTX                    *strict;     /* refuses a weak signature */
    ngx_str_t                   name;
    ngx_uint_t                  slot;       /* of the classical pair */
    ngx_autocert_cert_t         entry;
    ngx_autocert_pq_variant_t   pv;
    ngx_uint_t                  schemes;    /* of the snapshot's leaf */
    const char                 *reason;
} silent;

static int
silent_time_parse(void)
{
    time_t     out = 0;
    ngx_int_t  rc = ngx_autocert_time_parse(X509_get0_notAfter(silent.cert),
                                            &out);

    return rc == NGX_OK ? (out > ngx_time() ? GOOD : VERDICT)
           : rc == NGX_AGAIN ? RETRY : VERDICT;
}

/* A certificate read from the store has no decoded extensions yet: OpenSSL
 * keeps them, so each call gets its own copy. */
static int
silent_context_accepts(void)
{
    ngx_autocert_slot_t  sl;
    ngx_int_t            rc;
    unsigned             at = crypto_fail_at;

    ngx_memzero(&sl, sizeof(sl));
    crypto_fail_at = 0;
    sl.cert = X509_dup(silent.cert);
    CHECK(sl.cert != NULL);
    ERR_clear_error();
    crypto_fail_at = at;
    sl.chain = silent.chain;
    sl.key = leaf_key;
    rc = ngx_autocert_context_accepts(silent.strict, &sl, &silent.reason);
    X509_free(sl.cert);
    return rc == NGX_OK ? GOOD : rc == NGX_ERROR ? RETRY : VERDICT;
}

/* The classical load: without `no_answer` the order side may overwrite the
 * stored pair. */
static int
silent_reload(void)
{
    ngx_str_t             host = ngx_string(SILENT_HOST);
    ngx_autocert_cert_t  *c = &silent.entry;

    c->no_answer = 0;
    c->slots[silent.slot].mtime = -1;   /* read the file again */
    if (ngx_http_autocert_cache_reload(c, silent.slot, &host, &silent.name, &ctx,
                                       cycle.log) != NGX_OK)
    {
        return c->no_answer ? RETRY : VERDICT;
    }
    return sk_X509_num(c->slots[silent.slot].chain) == SILENT_CHAIN
           ? GOOD : VERDICT;
}

static int
silent_leaf_check(void)
{
    ngx_uint_t  final = 1;

    silent.reason = ngx_autocert_pq_leaf_check(silent.cert, leaf_key,
                                               &silent.name, ngx_time(),
                                               &final);
    return silent.reason == NULL ? GOOD : final ? VERDICT : RETRY;
}

static int
silent_pq_read(void)
{
    char                       path[512];
    u_char                    *buf;
    ngx_str_t                  store = ngx_string(SILENT_HOST);
    ngx_uint_t                 final = 1;
    ngx_autocert_stat_t        st;
    int                        fd, rc;

    snprintf(path, sizeof(path), "%s/.pqc/" SILENT_HOST "/standalone", root);
    fd = open(path, O_RDONLY);
    CHECK(fd != -1 && ngx_autocert_fstat(fd, &st) == 0);
    buf = malloc((size_t) st.st_size);
    CHECK(buf != NULL);
    silent.reason = ngx_autocert_cache_pq_read(&silent.pv, 0, fd, &st, &store,
                                               &ctx, ngx_time(), &final, buf,
                                               0, cycle.log);
    rc = silent.reason != NULL ? (final ? VERDICT : RETRY)
         : silent.pv.alg != NULL && silent.pv.cert_schemes == silent.schemes
         ? GOOD : VERDICT;
    ngx_autocert_cache_pq_drop(&silent.pv);
    free(buf);
    close(fd);
    return rc;
}

static int
silent_certid(void)
{
    time_t       nb = 0, na = 0;
    ngx_int_t    rc;
    ngx_str_t    store = ngx_string(SILENT_HOST), certid = ngx_null_string;
    ngx_pool_t  *pool = ngx_create_pool(4096, cycle.log);

    CHECK(pool != NULL);
    rc = ngx_autocert_pq_snapshot_certid(&ctx.path, &store, pool, &certid, &nb,
                                         &na, cycle.log);
    ngx_destroy_pool(pool);
    return rc == NGX_OK ? GOOD : rc == NGX_ERROR ? RETRY : VERDICT;
}

/* No answer keeps the generation, so there is nothing to tell from GOOD. */
static int
silent_purge(void)
{
    ngx_str_t             store = ngx_string(SILENT_HOST);
    ngx_autocert_cert_t   c;

    ngx_memzero(&c, sizeof(c));
    CHECK(X509_up_ref(silent.cert) == 1);
    c.pq[0].slot.cert = silent.cert;
    ngx_autocert_cache_pq_purge(&c, &store, ngx_time(), cycle.log);
    if (c.pq[0].slot.cert == NULL) {
        return VERDICT;
    }
    ngx_autocert_cache_pq_drop(&c.pq[0]);
    return GOOD;
}

static void
silent_sweep_mode(const char *what, int (*call)(void), int retries, int lasting)
{
    unsigned  n, retried = 0, judged = 0, first = 0;
    unsigned  mallocs, reallocs;
    int       rc;

    check_step = what;
    CHECK(call() == GOOD);              /* also OpenSSL's one-time setup */
    /* The library is asked what this call allocates: 4.2 does less. */
    crypto_mallocs_made = crypto_reallocs_made = 0;
    CHECK(call() == GOOD);
    mallocs = crypto_mallocs_made;
    reallocs = crypto_reallocs_made;
    /* Version check: 3.5 reallocates in every swept call, and must. */
    CHECK(reallocs > 0 || OPENSSL_version_major() >= 4);
    crypto_mallocs_failed = crypto_reallocs_failed = 0;

    for (n = 1; ; n++) {
        unsigned  failed = crypto_mallocs_failed + crypto_reallocs_failed;

        ERR_clear_error();
        errno = 0;
        crypto_fail_at = n;
        crypto_fail_on = lasting;
        rc = call();
        crypto_fail_at = 0;
        crypto_fail_on = crypto_failing = 0;
        if (crypto_mallocs_failed + crypto_reallocs_failed == failed) {
            break;                      /* the call makes fewer than n */
        }
        retried += rc == RETRY;
        if (rc == VERDICT && judged++ == 0) {
            first = n;
        }
    }
    ERR_clear_error();

    printf("%s%s: %u malloc and %u realloc failures, %u retried, %u judged "
           "(first %u)\n", what, lasting ? ", lasting" : "",
           crypto_mallocs_failed, crypto_reallocs_failed, retried, judged,
           first);
    CHECK(rc == GOOD);
    CHECK(reallocs > 0 ? crypto_reallocs_failed > 0
                       : crypto_reallocs_failed == 0);
    CHECK(!retries || mallocs + reallocs == 0 || retried > 0);
    if (reallocs == 0 && !lasting) {
        printf("SKIP %s, %s: the library makes no such allocation in this "
               "call\n", what,
               mallocs ? "realloc failures" : "allocation failures");
    }
    CHECK(judged == 0);
    check_step = NULL;
}

static void
silent_sweep(const char *what, int (*call)(void), int retries)
{
    silent_sweep_mode(what, call, retries, 0);
    silent_sweep_mode(what, call, retries, 1);
}

/* The same call on bad material: a verdict, whatever errno held before. */
static void
silent_verdict(const char *what, int (*call)(void))
{
    check_step = what;
    ERR_clear_error();
    stale_errno = 1;
    errno = ENOMEM;
    CHECK(call() == VERDICT);
    stale_errno = 0;
    check_step = NULL;
}

static void
silent_path(char *path, size_t size, const char *kind)
{
    snprintf(path, size, "%s/" SILENT_HOST "/%s%s.pem", root, kind,
             silent.slot == NGX_AUTOCERT_SLOT_RSA ? ".rsa" : "");
}

/* Store `cert` with SILENT_CHAIN issuers and `key`; NULL: a broken PEM body. */
static void
silent_store(X509 *cert, EVP_PKEY *key)
{
    static const char  broken[] = "-----BEGIN %s-----\nAAAA\n-----END %s-----\n";
    char               path[512];
    FILE              *file;
    int                i;

    snprintf(path, sizeof(path), "%s/" SILENT_HOST, root);
    CHECK(mkdir(path, 0700) == 0 || errno == EEXIST);
    silent_path(path, sizeof(path), "fullchain");
    file = fopen(path, "w");
    CHECK(file != NULL);
    if (cert == NULL) {
        CHECK(fprintf(file, broken, "CERTIFICATE", "CERTIFICATE") > 0);
    } else {
        CHECK(PEM_write_X509(file, cert) == 1);
        for (i = 0; i < SILENT_CHAIN; i++) {
            CHECK(PEM_write_X509(file, sk_X509_value(silent.chain, i)) == 1);
        }
    }
    CHECK(fclose(file) == 0);
    silent_path(path, sizeof(path), "privkey");
    file = fopen(path, "w");
    CHECK(file != NULL && fchmod(fileno(file), 0600) == 0);
    CHECK((key == NULL
           ? fprintf(file, broken, "PRIVATE KEY", "PRIVATE KEY") > 0
           : PEM_write_PrivateKey(file, key, NULL, NULL, 0, NULL, NULL)) == 1);
    CHECK(fclose(file) == 0);
}

/* Break the PEM body of the snapshot's private key. */
static void
silent_break_key(void)
{
    static const char  begin[] = "-----BEGIN PRIVATE KEY-----\n";
    char               path[512], *buf, *key;
    struct stat        st;
    FILE              *file;

    snprintf(path, sizeof(path), "%s/.pqc/" SILENT_HOST "/standalone", root);
    file = fopen(path, "r+");
    CHECK(file != NULL && fstat(fileno(file), &st) == 0);
    buf = calloc(1, (size_t) st.st_size + 1);
    CHECK(buf != NULL
          && fread(buf, 1, (size_t) st.st_size, file) == (size_t) st.st_size);
    key = strstr(buf, begin);
    CHECK(key != NULL);
    CHECK(fseek(file, key - buf + (long) sizeof(begin) - 1, SEEK_SET) == 0);
    CHECK(fputs("!!!!", file) >= 0 && fclose(file) == 0);
    free(buf);
}

/* The snapshots of a PQ name. */
static void
check_silent_alloc_pq(void)
{
    static const char  names[] = SILENT_HOST ",DNS:a.example.org"
                                 ",DNS:b.example.org,DNS:c.example.org"
                                 ",DNS:d.example.org,DNS:e.example.org";

    if (!pq_supported("silent allocation failures, PQ snapshots")) {
        return;
    }

    /* Signed by its own key and name: no scheme to match. */
    write_pq_snapshot(SILENT_HOST, SILENT_HOST, names);
    silent.schemes = 0;
    silent_sweep("silent: PQ snapshot, self-signed", silent_pq_read, 1);
    /* The scheme read is the only one here that does not judge by failing. */
    stale_errno = 1;
    CHECK(silent_pq_read() == GOOD);
    stale_errno = 0;

    pq_issuer = "Unit CA";
    pq_intermediate = 1;
    pq_aki = 1;
    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-03-17T16:22:44Z";
    write_pq_snapshot(SILENT_HOST, SILENT_HOST, names);
    silent.schemes = ngx_autocert_cert_scheme(0x0905);
    silent_sweep("silent: PQ snapshot, issued", silent_pq_read, 1);
    silent_sweep("silent: PQ CertID", silent_certid, 1);

    pq_bad_chain = 1;
    pq_hdr_nb = "2026-12-17T16:22:44Z";
    pq_hdr_na = "2027-03-17T16:22:44Z";
    write_pq_snapshot(SILENT_HOST, SILENT_HOST, names);
    silent_verdict("silent: PQ snapshot, bad chain", silent_pq_read);
    CHECK(strcmp(silent.reason, "malformed certificate chain") == 0);
    silent_verdict("silent: PQ CertID, bad chain", silent_certid);

    write_pq_snapshot(SILENT_HOST, SILENT_HOST, names);
    silent_break_key();
    silent_verdict("silent: PQ snapshot, bad key", silent_pq_read);
    CHECK(strcmp(silent.reason, "malformed private key") == 0);
    remove_pq_snapshot(SILENT_HOST);
}

static void
check_silent_alloc(void)
{
    static const char *const  names[] = { SILENT_HOST, "*." SILENT_HOST,
                                          SILENT_IP };
    static const char *const  steps[] = { "silent: PQ leaf check, name",
                                          "silent: PQ leaf check, wildcard",
                                          "silent: PQ leaf check, address" };
    X509      *good = leaf_with_san(SILENT_NAMES), *ended, *refused;
    X509      *garbled, *own, *rsa_leaf;
    EVP_PKEY  *rsa = ngx_http_autocert_key_generate(
                         NGX_HTTP_AUTOCERT_KEY_RSA2048);
    EVP_PKEY  *other = ngx_http_autocert_key_generate(
                           NGX_HTTP_AUTOCERT_KEY_P256);
    char       path[512];
    unsigned   i;

    ngx_memzero(&silent, sizeof(silent));
    silent.chain = sk_X509_new_null();
    silent.strict = SSL_CTX_new(TLS_method());
    CHECK(silent.strict != NULL);
    SSL_CTX_set_security_level(silent.strict, 2);
    CHECK(good != NULL && other != NULL && silent.chain != NULL);
    for (i = 0; i < SILENT_CHAIN; i++) {
        CHECK(sk_X509_push(silent.chain, issued_leaf(leaf_key, 400 + i, 0))
              > 0);
    }
    issued_end = -30;
    ended = issued_leaf(leaf_key, 420, 0);
    refused = issued_leaf(leaf_key, 421, 1);
    rsa_leaf = X509_dup(good);
    CHECK(rsa != NULL && rsa_leaf != NULL);
    CHECK(X509_set_pubkey(rsa_leaf, rsa) == 1);
    CHECK(X509_sign(rsa_leaf, rsa, EVP_sha256()) > 0);
    garbled = X509_dup(good);
    CHECK(garbled != NULL);
    CHECK(ASN1_STRING_set(X509_getm_notAfter(garbled), "garbled", -1) == 1);

    silent.cert = good;
    silent.name = str(SILENT_HOST);
    silent_sweep("silent: validity parse", silent_time_parse, 1);
    /* SHA-1 passes at this level only because the leaf is self-signed. The
     * library check has no errno classification: this sweep passes without it,
     * so it does not prove that the check is exempt from a silent failure. */
    own = X509_dup(good);
    CHECK(own != NULL && X509_sign(own, leaf_key, EVP_sha1()) > 0);
    silent.cert = own;
    silent_sweep("silent: library check", silent_context_accepts, 1);
    silent.cert = good;
    silent_sweep("silent: purge", silent_purge, 0);
    for (i = 0; i < 3; i++) {
        silent.name = str(names[i]);
        silent_sweep(steps[i], silent_leaf_check, 1);
    }

    /* Not under *.example.com: the subject CN would match in place of a SAN
     * that did not decode. */
    silent.name = str("e.example.org");
    silent_store(good, leaf_key);
    silent_sweep("silent: classical load, EC", silent_reload, 1);
    silent.slot = NGX_AUTOCERT_SLOT_RSA;
    silent_store(rsa_leaf, rsa);        /* a key long enough to grow a buffer */
    silent_sweep("silent: classical load, RSA", silent_reload, 1);
    silent_path(path, sizeof(path), "fullchain");
    CHECK(unlink(path) == 0);
    silent_path(path, sizeof(path), "privkey");
    CHECK(unlink(path) == 0);
    silent.slot = 0;

    /* Bad material is still judged, one kind per repaired call. */
    silent_store(NULL, leaf_key);
    silent_verdict("silent: load, bad leaf", silent_reload);
    silent_store(good, NULL);
    silent_verdict("silent: load, bad key", silent_reload);
    silent_store(good, other);
    silent_verdict("silent: load, other key", silent_reload);
    silent_store(good, leaf_key);
    silent.name = str("other.example.net");
    silent_verdict("silent: load, other name", silent_reload);
    silent_verdict("silent: PQ leaf check, other name", silent_leaf_check);
    silent.name = str("any.example.com");
    silent_store(ended, leaf_key);
    silent_verdict("silent: load, ended", silent_reload);

    silent.cert = garbled;
    silent_verdict("silent: validity parse, garbled", silent_time_parse);
    silent_verdict("silent: purge, garbled", silent_purge);
    silent.name = str(SILENT_HOST);
    silent_verdict("silent: PQ leaf check, garbled", silent_leaf_check);
    CHECK(strcmp(silent.reason, "leaf is not currently valid") == 0);

    silent.cert = good;
    CHECK(ASN1_TIME_set(X509_getm_notBefore(good), ngx_time()) != NULL);
    CHECK(silent_leaf_check() == GOOD);
    CHECK(ASN1_TIME_set(X509_getm_notAfter(good), ngx_time()) != NULL);
    silent_verdict("silent: PQ leaf check, notAfter reached", silent_leaf_check);
    CHECK(ASN1_TIME_set(X509_getm_notAfter(good), ngx_time() + 2) != NULL);
    CHECK(ASN1_TIME_set(X509_getm_notBefore(good), ngx_time() + 1) != NULL);
    CHECK(silent_leaf_check() == RETRY);
    CHECK(silent.reason == ngx_autocert_pq_not_yet_valid);
    puts("PASS PQ leaf validity: notBefore equality accepted, notAfter "
         "equality final, future notBefore retried");

    silent.cert = ended;
    silent_verdict("silent: purge, ended", silent_purge);
    silent.cert = refused;
    silent_verdict("silent: library check, refused", silent_context_accepts);

    check_silent_alloc_pq();

    for (i = 0; i < 2; i++) {
        ngx_autocert_slot_release(&silent.entry.slots[i]);
    }
    remove_leaf(SILENT_HOST);
    sk_X509_pop_free(silent.chain, X509_free);
    SSL_CTX_free(silent.strict);
    X509_free(own);
    X509_free(rsa_leaf);
    EVP_PKEY_free(rsa);
    X509_free(garbled);
    X509_free(refused);
    X509_free(ended);
    X509_free(good);
    EVP_PKEY_free(other);
    puts("PASS silent allocation failures: retried, never a verdict; bad "
         "material still judged");
}

int main(void)
{
    ngx_shm_zone_t zone;
    ngx_slab_pool_t *slab;
    ngx_array_t names;
    ngx_str_t configured[] = { ngx_string("config.example.com"),
                               ngx_string("*.wild.example.com"),
                               ngx_string("owner.example.com") };
    ngx_autocert_cert_t *saved;
    SSL *held, *ssl;
    X509_EXTENSION *san;
    X509_NAME *subject;
    const unsigned total_hosts = 2 * NGX_AUTOCERT_REQUESTS_MAX + 2;
    const unsigned oldest_survivor = total_hosts - NGX_AUTOCERT_REQUESTS_MAX;
    unsigned i;
    char host[80], oldest_host[80], next_host[80], path[512];

    CHECK(CRYPTO_set_mem_functions(crypto_malloc, crypto_realloc, crypto_free)
          == 1);
    snprintf(oldest_host, sizeof(oldest_host), "runtime%u.example.com",
             oldest_survivor);
    snprintf(next_host, sizeof(next_host), "runtime%u.example.com",
             oldest_survivor + 1);

    cycle.log = &log_object;
    ngx_pid = getpid();
    ngx_pagesize = (ngx_uint_t) getpagesize();
    for (ngx_pagesize_shift = 0;
         (1u << ngx_pagesize_shift) != ngx_pagesize; ngx_pagesize_shift++) { }
    ngx_cacheline_size = 64;
    ngx_time_init();
    CHECK(ngx_crc32_table_init() == NGX_OK);
    ngx_slab_sizes_init();
    ngx_memzero(&zone, sizeof(zone));
    zone.shm.log = &log_object;
    zone.shm.size = 2 * 1024 * 1024;
    zone.shm.addr = calloc(1, zone.shm.size);
    CHECK(zone.shm.addr != NULL);
    slab = (ngx_slab_pool_t *) zone.shm.addr;
    slab->end = zone.shm.addr + zone.shm.size;
    slab->addr = zone.shm.addr;
    slab->min_shift = 3;
    CHECK(ngx_shmtx_create(&slab->mutex, &slab->lock, NULL) == NGX_OK);
    ngx_slab_init(slab);
    CHECK(ngx_autocert_requests_init_zone(&zone, NULL) == NGX_OK);
    ctx.requests_zone = &zone;
    names.elts = configured;
    names.nelts = 3;
    ctx.names = &names;
    ctx.slot_mask = 1;
    ctx.slot_count = 1;
    CHECK(mkdtemp(root) != NULL);
    ctx.path = str(root);
    leaf_key = ngx_http_autocert_key_generate(NGX_HTTP_AUTOCERT_KEY_P256);
    leaf = X509_new();
    CHECK(leaf_key != NULL && leaf != NULL);
    CHECK(X509_set_version(leaf, 2) == 1);
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(leaf), 7) == 1);
    CHECK(X509_gmtime_adj(X509_getm_notBefore(leaf), -60) != NULL);
    CHECK(X509_gmtime_adj(X509_getm_notAfter(leaf), 86400) != NULL);
    CHECK(X509_set_pubkey(leaf, leaf_key) == 1);
    subject = (X509_NAME *) X509_get_subject_name(leaf);
    CHECK(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
           (u_char *) "*.example.com", -1, -1, 0) == 1);
    CHECK(X509_set_issuer_name(leaf, subject) == 1);
    san = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                             "DNS:*.example.com,DNS:*.wild.example.com");
    CHECK(san != NULL && X509_add_ext(leaf, san, -1) == 1);
    X509_EXTENSION_free(san);
    CHECK(X509_sign(leaf, leaf_key, EVP_sha256()) > 0);
    ssl_ctx = SSL_CTX_new(TLS_method());
    CHECK(ssl_ctx != NULL);
    ngx_ssl_connection_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    CHECK(ngx_ssl_connection_index >= 0);
    check_wildcard_identity();
    check_path_preference();
    check_path_clients();
    write_leaf("config.example.com");
    write_leaf("_wildcard_.wild.example.com");
    fail_pool = 1;
    SSL_free(serve("config.example.com", 0));
    CHECK(ngx_autocert_cache_pool == NULL);
    fail_pool = 0;
    SSL_free(serve("config.example.com", 1));
    CHECK(ngx_autocert_cache_pool->log == cycle.log);
    SSL_free(serve("sub.wild.example.com", 1));
    write_leaf("owner.example.com");
    check_key_owner("owner.example.com");
    check_pq_admit();
    check_pq_identifier();
    check_pq_snapshot_validity();
    check_pq_snapshot_provenance();
    check_pq_warm();
    check_pq_loadcap();
    check_deferred_second();
    SSL_free(serve("unissued.example.com", 0));
    CHECK(lookup("unissued.example.com") == NULL);
    saved = lookup("config.example.com");
    CHECK(saved != NULL);
    check_chain_replacement(saved);
    check_not_regular(saved);
    check_keyless_leaf(saved);
    check_validity_parse_oom(saved);
    check_log_limits(saved);
    held = NULL;
    for (i = 0; i < total_hosts; i++) {
        snprintf(host, sizeof(host), "runtime%u.example.com", i);
        write_leaf(host);
        issue(host);
        ssl = serve(host, 1);
        if (i == 0) { held = ssl; } else { SSL_free(ssl); }
        CHECK(ngx_autocert_cache_runtime_count <= NGX_AUTOCERT_REQUESTS_MAX);
        CHECK(lookup("config.example.com") == saved);
        CHECK(lookup("_wildcard_.wild.example.com") != NULL);
        gc();
        SSL_free(serve(host, 0)); /* GC removes admission, despite cached leaf. */
    }
    CHECK(lookup("runtime0.example.com") == NULL);
    CHECK(SSL_get_certificate(held) != NULL);
    CHECK(X509_check_private_key(SSL_get_certificate(held),
                                   SSL_get_privatekey(held)) == 1);
    /* Allocation failure cannot evict even the LRU's last-good material. */
    saved = lookup(oldest_host);
    CHECK(saved != NULL);
    fail_alloc = 1;
    issue("new.example.com");
    SSL_free(serve("new.example.com", 0));
    CHECK(lookup(oldest_host) == saved);
    CHECK(lookup("new.example.com") == NULL);
    SSL_free(serve("config.example.com", 1));
    fail_alloc = 0;
    gc();
    issue(oldest_host);
    SSL_free(serve(oldest_host, 1)); /* LRU hit -> newest. */
    gc();
    issue("runtime0.example.com");
    SSL_free(serve("runtime0.example.com", 1)); /* Relearn/reload after eviction. */
    CHECK(lookup(oldest_host) == saved);
    CHECK(lookup(next_host) == NULL);
    gc();
    /* Missing files on refresh keep a pinned last-good certificate. */
    snprintf(path, sizeof(path), "%s/config.example.com/fullchain.pem", root);
    CHECK(unlink(path) == 0);
    SSL_free(serve("config.example.com", 1));
    ngx_autocert_serve_reload();
    CHECK(ngx_autocert_cache_pool == NULL);
    CHECK(ngx_autocert_cache_runtime_count == 0);
    CHECK(X509_check_private_key(SSL_get_certificate(held),
                                   SSL_get_privatekey(held)) == 1);
    SSL_free(held);
    /* Late config generation is rebuilt; no prior name index or cache persists. */
    configured[0] = str("replacement.example.com");
    write_leaf("replacement.example.com");
    SSL_free(serve("config.example.com", 0));
    SSL_free(serve("replacement.example.com", 1));
    check_pq_variants();
    check_pq_select();
    check_slot_drop();
    check_refused_leaf();
    check_replaceable();
    check_silent_alloc();
    ngx_autocert_serve_reload();
    SSL_CTX_free(pqs_seed_ctx);
    SSL_CTX_free(ssl_ctx);
    X509_free(leaf);
    EVP_PKEY_free(leaf_key);
    ngx_shmtx_destroy(&slab->mutex);
    free(zone.shm.addr);
    /* Delete only this test's private store. */
    remove_leaf("config.example.com");
    remove_leaf("_wildcard_.wild.example.com");
    remove_leaf("replacement.example.com");
    remove_leaf("slotdrop.example.com");
    snprintf(path, sizeof(path), "%s/.pqc", root);
    CHECK(rmdir(path) == 0 || errno == ENOENT); /* absent if PQ was skipped */
    for (i = 0; i < total_hosts; i++) {
        snprintf(host, sizeof(host), "runtime%u.example.com", i);
        remove_leaf(host);
    }
    CHECK(rmdir(root) == 0);
    printf("PASS worker cache: %u TTL/GC churn, LRU, allocation errors, "
           "pinned names, held SSL, reload\n", total_hosts);
    return 0;
}
