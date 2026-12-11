/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Exercise the actual cert callback, registry TTL GC, PEM loader and SSL refs.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include "../../../src/ngx_autocert_shared.h"
#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "FAIL: %s (line %d)\n", #condition, __LINE__);      \
            abort();                                                          \
        }                                                                     \
    } while (0)

static ngx_cycle_t cycle;
static ngx_log_t log_object;
static ngx_log_t connection_log;
volatile ngx_cycle_t *ngx_cycle = &cycle;
ngx_pid_t ngx_pid;
ngx_int_t ngx_ncpu = 1;
int ngx_ssl_connection_index;
static int fail_alloc;
static int fail_pool;

static enum { CHAIN_OK, CHAIN_STAT_ERROR, CHAIN_SHORT, CHAIN_READ_ERROR }
    chain_fault;
static int track_chain, chain_fd = -1;
static unsigned chain_opens, chain_stats, chain_reads, chain_closes;

/* Observe only the ordinary fullchain fixture during focused reloads. */
static int
cache_open_file_path(const char *path, int flags)
{
    int fd = ngx_autocert_open_file_path(path, flags);

    if (track_chain && fd != -1) {
        const char *leaf_name = strrchr(path, '/');
        if (leaf_name != NULL && strcmp(leaf_name, "/fullchain.pem") == 0) {
            CHECK(chain_fd == -1);
            chain_fd = fd;
            chain_opens++;
        }
    }
    return fd;
}

static int
cache_fstat(int fd, ngx_autocert_stat_t *st)
{
    if (fd == chain_fd) {
        chain_stats++;
        if (chain_fault == CHAIN_STAT_ERROR) {
            errno = EIO;
            return -1;
        }
    }
    return ngx_autocert_fstat(fd, st);
}

static ssize_t
cache_read(int fd, void *buf, size_t size)
{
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
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) err; (void) fmt;
    CHECK(log != NULL);
}

static void *
cache_calloc(size_t size, ngx_log_t *log)
{
    CHECK(log == cycle.log);
    return fail_alloc ? NULL : ngx_calloc(size, log);
}

static ngx_pool_t *
cache_pool(size_t size, ngx_log_t *log)
{
    return fail_pool ? NULL : ngx_create_pool(size, log);
}

#define ngx_calloc cache_calloc
#define ngx_create_pool cache_pool
#define ngx_autocert_open_file_path cache_open_file_path
#define ngx_autocert_fstat cache_fstat
#undef ngx_autocert_read
#undef ngx_autocert_close
#define ngx_autocert_read cache_read
#define ngx_autocert_close cache_close
/* Keep the read fault and descriptor probes on the shared PEM reader. */
#include "../../../src/ngx_http_autocert_crypto.c"
#include "../../../src/ngx_autocert_serve.c"
#undef ngx_autocert_close
#undef ngx_autocert_read
#undef ngx_autocert_fstat
#undef ngx_autocert_open_file_path
#undef ngx_calloc
#undef ngx_create_pool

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
write_leaf(const char *host)
{
    char path[512];
    FILE *file;
    snprintf(path, sizeof(path), "%s/%s", root, host);
    CHECK(mkdir(path, 0700) == 0);
    snprintf(path, sizeof(path), "%s/%s/fullchain.pem", root, host);
    file = fopen(path, "w");
    CHECK(file != NULL && PEM_write_X509(file, leaf) == 1);
    pad_chain(file);
    CHECK(fclose(file) == 0);
    snprintf(path, sizeof(path), "%s/%s/privkey.pem", root, host);
    file = fopen(path, "w");
    CHECK(file != NULL);
    CHECK(PEM_write_PrivateKey(file, leaf_key, NULL, NULL, 0, NULL, NULL) == 1);
    CHECK(fchmod(fileno(file), 0600) == 0);
    CHECK(fclose(file) == 0);
}

static SSL *
serve(const char *host, int installed)
{
    ngx_connection_t connection;
    SSL *ssl = SSL_new(ssl_ctx);
    CHECK(ssl != NULL && SSL_set_tlsext_host_name(ssl, host) == 1);
    ngx_memzero(&connection, sizeof(connection));
    connection.log = &connection_log;
    CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, &connection) == 1);
    CHECK(ngx_http_autocert_cert_cb(ssl, &vhost) == 1);
    CHECK((SSL_get_certificate(ssl) != NULL) == installed);
    CHECK(SSL_set_ex_data(ssl, ngx_ssl_connection_index, NULL) == 1);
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
    X509_free(renewed);
    puts("PASS fullchain replacement, stat/pool/short-read/EIO, close and cache retention");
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
gc(void)
{
    ngx_pool_t *pool = ngx_create_pool(4096, &log_object);
    ngx_array_t out;
    CHECK(pool != NULL);
    ngx_cached_time->sec += 11;
    CHECK(ngx_array_init(&out, pool, 1, sizeof(ngx_str_t)) == NGX_OK);
    CHECK(ngx_autocert_requests_gc(ctx.requests_zone, 10, pool, &out) == 1);
    ngx_destroy_pool(pool);
}

int main(void)
{
    ngx_shm_zone_t zone;
    ngx_slab_pool_t *slab;
    ngx_array_t names;
    ngx_str_t configured[] = { ngx_string("config.example.com"),
                               ngx_string("*.wild.example.com") };
    ngx_autocert_cert_t *saved;
    SSL *held, *ssl;
    X509_EXTENSION *san;
    X509_NAME *subject;
    const unsigned total_hosts = 2 * NGX_AUTOCERT_REQUESTS_MAX + 2;
    const unsigned oldest_survivor = total_hosts - NGX_AUTOCERT_REQUESTS_MAX;
    unsigned i;
    char host[80], oldest_host[80], next_host[80], path[512];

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
    names.nelts = 2;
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
    subject = X509_get_subject_name(leaf);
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
    write_leaf("config.example.com");
    write_leaf("_wildcard_.wild.example.com");
    fail_pool = 1;
    SSL_free(serve("config.example.com", 0));
    CHECK(ngx_autocert_cache_pool == NULL);
    fail_pool = 0;
    SSL_free(serve("config.example.com", 1));
    CHECK(ngx_autocert_cache_pool->log == cycle.log);
    SSL_free(serve("sub.wild.example.com", 1));
    SSL_free(serve("unissued.example.com", 0));
    CHECK(lookup("unissued.example.com") == NULL);
    saved = lookup("config.example.com");
    CHECK(saved != NULL);
    check_chain_replacement(saved);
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
    ngx_autocert_serve_reload();
    SSL_CTX_free(ssl_ctx);
    X509_free(leaf);
    EVP_PKEY_free(leaf_key);
    ngx_shmtx_destroy(&slab->mutex);
    free(zone.shm.addr);
    /* Delete only this test's private store. */
    remove_leaf("config.example.com");
    remove_leaf("_wildcard_.wild.example.com");
    remove_leaf("replacement.example.com");
    for (i = 0; i < total_hosts; i++) {
        snprintf(host, sizeof(host), "runtime%u.example.com", i);
        remove_leaf(host);
    }
    CHECK(rmdir(root) == 0);
    printf("PASS worker cache: %u TTL/GC churn, LRU, allocation errors, "
           "pinned names, held SSL, reload\n", total_hosts);
    return 0;
}
