/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Test the shared-answer copier against real slabs, OpenSSL and nginx timers.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#include <openssl/x509v3.h>

#include "../../../src/ngx_autocert_alpn.h"
#include "../../../src/ngx_autocert_answers.h"
#include "../../../src/ngx_autocert_challenge.h"
#include "../../../src/ngx_autocert_requests.h"
#include "../../../src/ngx_http_autocert_crypto.h"


#define HTTP     NGX_AUTOCERT_CHALLENGE_HTTP_01
#define ALPN     NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01
#define HTTP_SZ  (128 * 1024)
#define ALPN_SZ  (256 * 1024)
#define MAX      NGX_AUTOCERT_SEAL_ANSWERS_MAX

#define THUMBPRINT   "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
#define FIRST_AUTH   "first." THUMBPRINT
#define SECOND_AUTH  "second." THUMBPRINT

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        checks++;                                                             \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: line %d: %s\n", __LINE__, msg);            \
            exit(1);                                                          \
        }                                                                     \
    } while (0)


static ngx_log_t      test_log;
static ngx_cycle_t    test_cycle;
static ngx_time_t     test_time;
static ngx_str_t      own;
static ngx_pool_t    *results;
static unsigned       checks, missing, full;
static unsigned       fail_create_pool, fail_pcalloc, fail_key, fail_pem;

ngx_pid_t                    ngx_pid;
ngx_int_t                    ngx_ncpu = 1;
volatile ngx_cycle_t        *ngx_cycle = &test_cycle;
volatile ngx_time_t         *ngx_cached_time = &test_time;
volatile ngx_msec_t          ngx_current_msec;

#if (NGX_HAVE_DEBUG_MALLOC)
ngx_uint_t  ngx_debug_malloc;
#endif


void
ngx_debug_point(void)
{
    abort();
}


void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
    const char  *message;
    va_list      ap;

#ifdef ngx_src_file
    (void) filename;
#endif
    (void) log;
    (void) err;

    if (strcmp(fmt, "autocert: %s") != 0) {
        return;
    }

    va_start(ap, fmt);
    message = va_arg(ap, const char *);
    va_end(ap);

    if (level == NGX_LOG_WARN && strstr(message, "autocert_challenge") != NULL) {
        missing++;
    }
    if (level == NGX_LOG_ERR && strstr(message, "no room") != NULL) {
        full++;
    }
}


/* Drive the production event tree with a fixed wall clock and monotonic clock. */
void
ngx_time_update(void)
{
}


static void
set_time(ngx_msec_t msec)
{
    ngx_current_msec = msec;
    test_time.sec = 100000 + (time_t) (msec / 1000);
    test_time.msec = (ngx_uint_t) (msec % 1000);
}


ngx_pool_t *__real_ngx_create_pool(size_t size, ngx_log_t *log);
void *__real_ngx_pcalloc(ngx_pool_t *pool, size_t size);
EVP_PKEY *__real_ngx_http_autocert_key_generate(ngx_uint_t curve);
ngx_int_t __real_ngx_http_autocert_key_to_pem(ngx_pool_t *pool, EVP_PKEY *key,
    ngx_str_t *pem);


ngx_pool_t *
__wrap_ngx_create_pool(size_t size, ngx_log_t *log)
{
    if (fail_create_pool) {
        fail_create_pool = 0;
        return NULL;
    }

    return __real_ngx_create_pool(size, log);
}


void *
__wrap_ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    if (fail_pcalloc) {
        fail_pcalloc = 0;
        return NULL;
    }

    return __real_ngx_pcalloc(pool, size);
}


EVP_PKEY *
__wrap_ngx_http_autocert_key_generate(ngx_uint_t curve)
{
    if (fail_key) {
        fail_key = 0;
        return NULL;
    }

    return __real_ngx_http_autocert_key_generate(curve);
}


ngx_int_t
__wrap_ngx_http_autocert_key_to_pem(ngx_pool_t *pool, EVP_PKEY *key,
    ngx_str_t *pem)
{
    if (fail_pem) {
        fail_pem = 0;
        return NGX_ERROR;
    }

    return __real_ngx_http_autocert_key_to_pem(pool, key, pem);
}

static ngx_str_t
str(const char *s)
{
    ngx_str_t  out;

    out.data = (u_char *) s;
    out.len = strlen(s);
    return out;
}


static ngx_uint_t
own_token(ngx_str_t *token)
{
    return token->len == own.len
           && ngx_memcmp(token->data, own.data, own.len) == 0;
}


static void
zone_create(ngx_shm_zone_t *zone, size_t size, ngx_shm_zone_init_pt init)
{
    void            *arena;
    ngx_slab_pool_t *pool;

    CHECK(posix_memalign(&arena, ngx_pagesize, size) == 0,
          "allocate a page-aligned slab");
    ngx_memzero(arena, size);
    ngx_memzero(zone, sizeof(*zone));

    zone->shm.addr = arena;
    zone->shm.size = size;
    zone->shm.log = &test_log;

    pool = arena;
    pool->end = zone->shm.addr + size;
    pool->min_shift = 3;
    pool->addr = arena;

    CHECK(ngx_shmtx_create(&pool->mutex, &pool->lock, NULL) == NGX_OK,
          "initialize slab mutex");
    ngx_slab_init(pool);
    CHECK(init(zone, NULL) == NGX_OK, "initialize production zone");
}


static void
zone_destroy(ngx_shm_zone_t *zone)
{
    ngx_slab_pool_t  *pool = (ngx_slab_pool_t *) zone->shm.addr;

    ngx_shmtx_destroy(&pool->mutex);
    free(pool);
}


static ngx_autocert_answers_t *
create(ngx_shm_zone_t *http, ngx_shm_zone_t *alpn)
{
    ngx_autocert_answers_t  *a;

    a = ngx_autocert_answers_create(&test_log, http, alpn, own_token);
    CHECK(a != NULL, "create answer copier");
    return a;
}


static ngx_autocert_shared_answer_t
answer(ngx_uint_t challenge, const char *name, const char *keyauth, time_t ttl)
{
    ngx_autocert_shared_answer_t  a;

    a.name = str(name);
    a.keyauth = str(keyauth);
    a.challenge = challenge;
    a.not_after = ngx_time() + ttl;
    return a;
}


static ngx_int_t
http_get(ngx_shm_zone_t *zone, const char *lit, const char *expected)
{
    ngx_int_t  rc;
    ngx_str_t  token, keyauth;

    token = str(lit);
    rc = ngx_autocert_challenge_get(zone, &token, results, &keyauth);
    if (expected != NULL) {
        CHECK(rc == NGX_OK && keyauth.len == strlen(expected)
              && memcmp(keyauth.data, expected, keyauth.len) == 0,
              "HTTP zone contains the expected authorization");
    }

    return rc;
}


static ngx_int_t
alpn_get(ngx_shm_zone_t *zone, const char *sni, ngx_str_t *cert, ngx_str_t *key)
{
    ngx_str_t   name = str(sni);
    ngx_int_t   rc;
    ngx_uint_t  strict = 1;

    rc = ngx_autocert_alpn_get(zone, &name, results, cert, key, &strict);
    if (rc == NGX_OK) {
        CHECK(strict == 0, "shared and ordinary local answers stay ordinary");
    }
    return rc;
}


static ngx_uint_t
alpn_present(ngx_shm_zone_t *zone, const char *sni)
{
    ngx_str_t  cert, key;

    return alpn_get(zone, sni, &cert, &key) == NGX_OK;
}


static void
alpn_check_certificate(ngx_str_t *pem, ngx_str_t *key, ngx_str_t *keyauth,
    const char *ip)
{
    BIO                     *bio;
    X509                    *cert;
    EVP_PKEY                *pkey;
    X509_EXTENSION          *ext;
    ASN1_OBJECT             *oid;
    const ASN1_OCTET_STRING  *value;
    int                      idx;
    unsigned int             len;
    const unsigned char     *der;
    unsigned char            hash[EVP_MAX_MD_SIZE];

    bio = BIO_new_mem_buf(pem->data, (int) pem->len);
    CHECK(bio != NULL, "open challenge certificate PEM");
    cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    CHECK(cert != NULL, "parse challenge certificate PEM");

    CHECK(ngx_http_autocert_key_from_pem(key, &pkey) == NGX_OK,
          "parse challenge key PEM");
    CHECK(EVP_PKEY_get_bits(pkey) == 384 && X509_check_private_key(cert, pkey),
          "ephemeral P-384 key matches the served certificate");
    ngx_http_autocert_key_free(pkey);

    oid = OBJ_txt2obj("1.3.6.1.5.5.7.1.31", 1);
    CHECK(oid != NULL, "construct acmeIdentifier OID");
    idx = X509_get_ext_by_OBJ(cert, oid, -1);
    ASN1_OBJECT_free(oid);
    CHECK(idx >= 0, "challenge certificate contains acmeIdentifier");
    ext = sk_X509_EXTENSION_value(X509_get0_extensions(cert), idx);
    value = X509_EXTENSION_get_data(ext);
    der = ASN1_STRING_get0_data(value);
    CHECK(EVP_Digest(keyauth->data, keyauth->len, hash, &len,
                     EVP_sha256(), NULL) == 1,
          "compute reference key authorization digest");
    CHECK(X509_EXTENSION_get_critical(ext)
          && ASN1_STRING_length(value) == 34 && len == 32
          && der[0] == 4 && der[1] == len && memcmp(der + 2, hash, len) == 0,
          "served ALPN certificate contains the selected authorization");
    if (ip != NULL) {
        CHECK(X509_check_ip_asc(cert, ip, 0) == 1,
              "reverse-name lookup serves a certificate for the IP");
    }

    X509_free(cert);
}


static void
test_alpn_helper_errors(ngx_shm_zone_t *alpn)
{
    ngx_str_t  host, empty, keyauth;
    uint64_t   id, untouched;

    host = str("alpn.example");
    ngx_str_null(&empty);
    keyauth = str(FIRST_AUTH);
    untouched = 0;

    CHECK(ngx_autocert_alpn_publish_answer(NULL, &host, &keyauth,
                                           &test_log, 0, &untouched) == NGX_ERROR,
          "answer helper reports a missing zone");

    fail_create_pool = 1;
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &host, &keyauth,
                                           &test_log, 0, &untouched) == NGX_ERROR,
          "answer helper reports temporary pool failure");

    fail_key = 1;
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &host, &keyauth,
                                           &test_log, 0, &untouched) == NGX_ERROR,
          "answer helper reports unavailable P-384 key generation");

    CHECK(ngx_autocert_alpn_publish_answer(alpn, &empty, &keyauth,
                                           &test_log, 0, &untouched) == NGX_ERROR,
          "answer helper reports an unbuildable certificate");

    fail_pem = 1;
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &host, &keyauth,
                                           &test_log, 0, &untouched) == NGX_ERROR,
          "answer helper reports PEM encoding failure");
    CHECK(!alpn_present(alpn, "alpn.example") && untouched == 0,
          "failed answer generation never publishes or assigns an ID");

    CHECK(ngx_autocert_alpn_publish_answer(alpn, &host, &keyauth,
                                           &test_log, 0, &id) == NGX_OK,
          "helper can publish after a transient local failure");
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &host, &keyauth,
                                           &test_log, 0, &untouched) == NGX_BUSY
          && untouched == 0, "helper returns busy without replacing a live pair");
    CHECK(ngx_autocert_alpn_release(alpn, &host, id) == NGX_OK,
          "helper's successful publication can be released by ID");
}

static void
test_reconcile(ngx_shm_zone_t *http, ngx_shm_zone_t *alpn)
{
    ngx_autocert_answers_t       *a;
    ngx_autocert_shared_answer_t  items[2];
    ngx_str_t                     cert, key, initial_cert, initial_key;
    const char                   *ip = "192.0.2.1";
    const char                   *sni = "1.2.0.192.in-addr.arpa";

    a = create(http, alpn);
    items[0] = answer(HTTP, "http.example", FIRST_AUTH, 30);
    items[1] = answer(ALPN, ip, FIRST_AUTH, 30);
    ngx_autocert_answers_apply(a, 2, items);
    http_get(http, "first", FIRST_AUTH);
    CHECK(alpn_get(alpn, sni, &initial_cert, &initial_key) == NGX_OK,
          "IP answer is published under its reverse name");
    alpn_check_certificate(&initial_cert, &initial_key, &items[1].keyauth, ip);

    ngx_autocert_answers_apply(a, 2, items);
    http_get(http, "first", FIRST_AUTH);
    CHECK(alpn_get(alpn, sni, &cert, &key) == NGX_OK
          && key.len == initial_key.len
          && ngx_memcmp(key.data, initial_key.data, key.len) == 0,
          "repeat snapshot keeps the existing ALPN publication");

    items[0].keyauth = str(SECOND_AUTH);
    items[1].keyauth = str(SECOND_AUTH);
    ngx_autocert_answers_apply(a, 2, items);
    CHECK(http_get(http, "first", NULL) == NGX_DECLINED, "old HTTP token leaves");
    http_get(http, "second", SECOND_AUTH);
    CHECK(alpn_get(alpn, sni, &cert, &key) == NGX_OK,
          "replacement for the same ALPN name publishes in one read");
    alpn_check_certificate(&cert, &key, &items[1].keyauth, ip);

    ngx_autocert_answers_apply(a, 0, NULL);
    CHECK(http_get(http, "second", NULL) == NGX_DECLINED,
          "empty snapshot withdraws HTTP");
    CHECK(!alpn_present(alpn, sni), "empty snapshot withdraws ALPN");
    CHECK(ngx_event_find_timer() == NGX_TIMER_INFINITE,
          "empty snapshot disarms expiry");
    ngx_autocert_answers_destroy(a);
}


static void
test_ownership(ngx_shm_zone_t *http, ngx_shm_zone_t *alpn)
{
    ngx_autocert_answers_t       *a;
    ngx_autocert_shared_answer_t  items[2];
    ngx_str_t                     host, local, cert, key;
    ngx_slab_pool_t               *pool;
    ngx_autocert_alpn_sh_t        *sh;
    uint64_t                      id, copy_id;

    a = create(http, alpn);
    items[0] = answer(HTTP, "owned.example", FIRST_AUTH, 20);
    items[1] = answer(ALPN, "owned.example", FIRST_AUTH, 20);
    host = items[1].name;
    own = str("first");
    local = str("local." THUMBPRINT);
    CHECK(ngx_autocert_challenge_set(http, &own, &local) == NGX_OK,
          "seed active local HTTP order");
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &host, &local, &test_log, 0, &id)
          == NGX_OK, "seed active local ALPN order");

    ngx_autocert_answers_apply(a, 2, items);
    http_get(http, "first", (const char *) local.data);
    CHECK(alpn_get(alpn, "owned.example", &cert, &key) == NGX_OK,
          "live ALPN order remains published");
    alpn_check_certificate(&cert, &key, &local, NULL);
    ngx_autocert_answers_apply(a, 0, NULL);
    http_get(http, "first", (const char *) local.data);
    CHECK(alpn_present(alpn, "owned.example"), "empty read preserves local ALPN");

    ngx_autocert_answers_apply(a, 2, items);
    CHECK(ngx_autocert_challenge_remove(http, &own) == NGX_OK,
          "local order ends and removes its token");
    ngx_str_null(&own);
    CHECK(ngx_autocert_alpn_release(alpn, &host, id) == NGX_OK,
          "local ALPN order kept its original publication ID");

    ngx_autocert_answers_apply(a, 2, items);
    http_get(http, "first", FIRST_AUTH);
    CHECK(alpn_get(alpn, "owned.example", &cert, &key) == NGX_OK,
          "blocked ALPN copy succeeds after local release");
    alpn_check_certificate(&cert, &key, &items[1].keyauth, NULL);

    /* A local order can publish the same HTTP token after a remote copy. */
    own = str("first");
    CHECK(ngx_autocert_challenge_set(http, &own, &local) == NGX_OK,
          "local order took over previously copied token");
    ngx_autocert_answers_apply(a, 2, items);
    CHECK(ngx_autocert_challenge_remove(http, &own) == NGX_OK,
          "local order removes the previously copied token");
    ngx_str_null(&own);
    ngx_autocert_answers_apply(a, 2, items);
    http_get(http, "first", FIRST_AUTH);

    own = str("first");
    CHECK(ngx_autocert_challenge_set(http, &own, &local) == NGX_OK,
          "local token supersedes remote token before copier teardown");

    /* Retire the copy with its real publication ID and publish a successor
     * before the copier has forgotten its old ID. */
    pool = (ngx_slab_pool_t *) alpn->shm.addr;
    sh = pool->data;
    copy_id = ((uint64_t) ngx_autocert_requests_incarnation() << 32)
              | sh->last_publication;
    CHECK(ngx_autocert_alpn_release(alpn, &host, copy_id) == NGX_OK,
          "retire initial ALPN publication");
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &host, &local, &test_log, 0, &id)
          == NGX_OK, "local successor publishes a different ID");

    ngx_autocert_answers_destroy(a);
    CHECK(ngx_event_find_timer() == NGX_TIMER_INFINITE,
          "destroy cancels the last timer");
    http_get(http, "first", (const char *) local.data);
    CHECK(ngx_autocert_alpn_release(alpn, &host, id) == NGX_OK,
          "destroy leaves successor publication ID intact");
    CHECK(ngx_autocert_challenge_remove(http, &own) == NGX_OK,
          "local order still owns token after copier teardown");
    ngx_str_null(&own);
}


static void
test_expiry(ngx_shm_zone_t *http, ngx_shm_zone_t *alpn)
{
    ngx_autocert_answers_t       *a;
    ngx_autocert_shared_answer_t  items[6];
    char                          ephemeral[] = "early." THUMBPRINT;
    ngx_msec_t                    next;

    set_time(1200);
    a = create(http, alpn);
    items[0] = answer(HTTP, "early.example", ephemeral, 2);
    items[1] = answer(ALPN, "later.example", FIRST_AUTH, 4);
    items[2] = answer(HTTP, "elapsed.example", SECOND_AUTH, 0);
    items[3] = answer(ALPN, "elapsed.example", FIRST_AUTH, -1);
    items[4] = answer(HTTP, "same-token.example", FIRST_AUTH, 6);
    items[5] = answer(HTTP, "second-copy.example", FIRST_AUTH, 2);
    ngx_autocert_answers_apply(a, 6, items);
    memset(ephemeral, 'x', sizeof(ephemeral) - 1);

    CHECK(http_get(http, "second", NULL) == NGX_DECLINED,
          "elapsed HTTP input is discarded at the boundary");
    CHECK(!alpn_present(alpn, "elapsed.example"), "elapsed ALPN input discarded");
    CHECK(ngx_event_find_timer() == 1800,
          "earliest expiry uses subsecond remaining time");
    CHECK(ngx_event_no_timers_left() == NGX_OK, "expiry is cancelable");

    set_time(2999);
    ngx_event_expire_timers();
    http_get(http, "early", "early." THUMBPRINT);
    set_time(3000);
    ngx_event_expire_timers();
    CHECK(http_get(http, "early", NULL) == NGX_DECLINED,
          "first HTTP copy vanishes at its exact cutoff with no store reply");
    http_get(http, "first", FIRST_AUTH);
    CHECK(alpn_present(alpn, "later.example"),
          "first deadline leaves later ALPN copy in place during read outage");
    CHECK(ngx_event_find_timer() == 2000, "first deadline rearms the next one");

    set_time(4999);
    ngx_event_expire_timers();
    CHECK(alpn_present(alpn, "later.example"), "ALPN present one ms before expiry");
    set_time(5000);
    ngx_event_expire_timers();
    CHECK(!alpn_present(alpn, "later.example"),
          "ALPN vanishes at its exact cutoff with no store reply");
    http_get(http, "first", FIRST_AUTH);
    CHECK(ngx_event_find_timer() == 2000, "remaining HTTP deadline is armed");
    set_time(6999);
    ngx_event_expire_timers();
    http_get(http, "first", FIRST_AUTH);
    set_time(7000);
    ngx_event_expire_timers();
    CHECK(http_get(http, "first", NULL) == NGX_DECLINED,
          "shared HTTP token expires only with its last copy");
    CHECK(ngx_event_find_timer() == NGX_TIMER_INFINITE, "expiry tree is empty");

    set_time(7800);
    items[0] = answer(HTTP, "moving.example", SECOND_AUTH, 2);
    ngx_autocert_answers_apply(a, 1, items);
    CHECK(ngx_event_find_timer() == 1200, "initial moving deadline");
    items[0].not_after += 2;
    ngx_autocert_answers_apply(a, 1, items);
    CHECK(ngx_event_find_timer() == 3200, "read extends the same answer");
    set_time(9000);
    ngx_event_expire_timers();
    http_get(http, "second", SECOND_AUTH);

    /* Move cached wall time forward 150 ms while monotonic time is unchanged,
     * so recalculating the same absolute deadline must bypass timer laziness. */
    test_time.msec = 150;
    ngx_autocert_answers_apply(a, 1, items);
    CHECK(ngx_event_find_timer() == 1850, "expiry rearm honors a 150 ms change");
    items[0].not_after--;
    ngx_autocert_answers_apply(a, 1, items);
    CHECK(ngx_event_find_timer() == 850, "read shortens the same answer");

    next = ngx_current_msec + ngx_event_find_timer();
    set_time(next);
    test_time.sec = items[0].not_after;
    test_time.msec = 0;
    ngx_event_expire_timers();
    CHECK(http_get(http, "second", NULL) == NGX_DECLINED,
          "shortened deadline takes effect without a subsequent read");

    ngx_autocert_answers_destroy(a);
}


static void
test_duplicate_deadlines(ngx_shm_zone_t *http)
{
    ngx_autocert_answers_t       *a;
    ngx_autocert_shared_answer_t  items[3];

    set_time(0);
    a = create(http, NULL);
    items[0] = answer(HTTP, "existing.example", FIRST_AUTH, 2);
    ngx_autocert_answers_apply(a, 1, items);

    items[1] = answer(HTTP, "new.example", SECOND_AUTH, 3);
    items[2] = answer(HTTP, "new.example", SECOND_AUTH, 7);
    ngx_autocert_answers_apply(a, 3, items);
    set_time(3000);
    ngx_event_expire_timers();
    CHECK(http_get(http, "first", NULL) == NGX_DECLINED,
          "adding a new answer leaves the existing answer's cutoff intact");
    http_get(http, "second", SECOND_AUTH);
    CHECK(ngx_event_find_timer() == 4000,
          "duplicate inputs keep the latest deadline for one publication");
    set_time(7000);
    ngx_event_expire_timers();
    CHECK(http_get(http, "second", NULL) == NGX_DECLINED,
          "duplicate input leaves one withdrawal at the latest cutoff");
    ngx_autocert_answers_destroy(a);
}

static void
test_retry_and_destroy(ngx_shm_zone_t *http)
{
    ngx_autocert_answers_t       *a;
    ngx_autocert_shared_answer_t  items[2];
    ngx_shm_zone_t                alpn;
    ngx_slab_pool_t              *pool;
    void                         *pages[ALPN_SZ / 4096];
    ngx_uint_t                    i, n;
    unsigned                      old_missing, old_full;

    set_time(12000);
    a = create(NULL, NULL);
    items[0] = answer(HTTP, "http.example", FIRST_AUTH, 30);
    items[1] = answer(ALPN, "alpn.example", FIRST_AUTH, 30);

    old_missing = missing;
    ngx_autocert_answers_apply(a, 2, items);
    ngx_autocert_answers_apply(a, 2, items);
    CHECK(missing == old_missing + 1, "missing-zone warning is rate-limited");
    set_time(3612000);
    items[0].not_after = items[1].not_after = ngx_time() + 30;
    ngx_autocert_answers_apply(a, 2, items);
    CHECK(missing == old_missing + 2, "missing-zone warning resumes after an hour");
    ngx_autocert_answers_destroy(a);

    zone_create(&alpn, ALPN_SZ, ngx_autocert_alpn_init_zone);
    pool = (ngx_slab_pool_t *) alpn.shm.addr;
    n = pool->pfree;
    CHECK(n > 0 && n <= sizeof(pages) / sizeof(pages[0]),
          "room to fill all free ALPN slab pages");
    for (i = 0; i < n; i++) {
        pages[i] = ngx_slab_alloc(pool, ngx_pagesize);
        CHECK(pages[i] != NULL, "occupy a free ALPN slab page");
    }

    a = create(http, &alpn);
    old_full = full;
    ngx_autocert_answers_apply(a, 2, items);
    ngx_autocert_answers_apply(a, 2, items);
    http_get(http, "first", FIRST_AUTH);
    CHECK(full == old_full + 1 && !alpn_present(&alpn, "alpn.example"),
          "full slab is reported once while HTTP still publishes");

    for (i = 0; i < n; i++) {
        ngx_slab_free(pool, pages[i]);
    }

    ngx_autocert_answers_apply(a, 2, items);
    CHECK(alpn_present(&alpn, "alpn.example"), "retry after slab space is released");
    ngx_autocert_answers_destroy(a);
    CHECK(!alpn_present(&alpn, "alpn.example")
          && http_get(http, "first", NULL) == NGX_DECLINED,
          "destroy withdraws both live copies");
    CHECK(ngx_event_find_timer() == NGX_TIMER_INFINITE,
          "destroy leaves no timer for the next copier");
    zone_destroy(&alpn);
}


static void
long_name(char dst[254], ngx_uint_t index)
{
    ngx_memset(dst, 'a', 253);
    dst[0] = 'a' + index % 26;
    dst[1] = 'a' + index / 26;
    dst[63] = dst[127] = dst[191] = '.';
    dst[253] = '\0';
}


static void
test_capacity(ngx_shm_zone_t *http, ngx_shm_zone_t *alpn)
{
    ngx_autocert_answers_t       *a;
    ngx_autocert_shared_answer_t  items[MAX + 1];
    ngx_str_t                     local, keyauth, token;
    char                          names[MAX + 1][254];
    char                          tokens[MAX + 1][44];
    char                          auths[MAX + 1][44 + sizeof(THUMBPRINT)];
    ngx_uint_t                    i;
    uint64_t                      id;

    a = create(http, alpn);
    for (i = 0; i <= MAX; i++) {
        long_name(names[i], i);
        items[i] = answer(ALPN, names[i], FIRST_AUTH, 30);
    }
    ngx_autocert_answers_apply(a, MAX + 1, items);
    for (i = 0; i < MAX; i++) {
        CHECK(alpn_present(alpn, names[i]), "long-name ALPN copy fits in 256 KiB");
    }
    CHECK(!alpn_present(alpn, names[MAX]), "65th ALPN copy is outside the limit");

    local = str("local.example");
    keyauth = str(FIRST_AUTH);
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &local, &keyauth, &test_log, 0, &id)
          == NGX_OK, "an own ALPN pair fits beside 64 long-name copies");

    for (i = 0; i <= MAX; i++) {
        snprintf(tokens[i], sizeof(tokens[i]), "%043lu", (unsigned long) i);
        snprintf(auths[i], sizeof(auths[i]), "%.43s.%s", tokens[i], THUMBPRINT);
        items[i] = answer(HTTP, names[i], auths[i], 30);
    }
    ngx_autocert_answers_apply(a, MAX + 1, items);
    for (i = 0; i < MAX; i++) {
        http_get(http, tokens[i], auths[i]);
        CHECK(!alpn_present(alpn, names[i]), "removed ALPN copy is gone");
    }
    CHECK(http_get(http, tokens[MAX], NULL) == NGX_DECLINED,
          "65th HTTP copy is outside the limit");
    token = str("local");
    CHECK(ngx_autocert_challenge_set(http, &token, &keyauth) == NGX_OK,
          "an own HTTP token fits beside 64 copies");

    ngx_autocert_answers_destroy(a);
    for (i = 0; i < MAX; i++) {
        CHECK(http_get(http, tokens[i], NULL) == NGX_DECLINED,
              "destroy removes every copied HTTP token");
    }
    CHECK(ngx_autocert_challenge_remove(http, &token) == NGX_OK,
          "clean up local HTTP token");
    CHECK(ngx_autocert_alpn_release(alpn, &local, id) == NGX_OK,
          "destroy leaves local ALPN pair at capacity");
}


static void
test_large_pages(ngx_shm_zone_t *http, ngx_shm_zone_t *alpn)
{
    ngx_autocert_answers_t       *a;
    ngx_autocert_shared_answer_t  inputs[MAX];
    ngx_slab_pool_t              *pool;
    ngx_str_t                     owned, copied, keyauth, cert, key;
    uint64_t                      id, copy_ids[63];
    unsigned                      old_full;
    ngx_uint_t                    i;
    char                          names[MAX][254], own_name[254];
    char                          tokens[MAX][44];
    char                          auths[MAX][44 + sizeof(THUMBPRINT)];

    pool = (ngx_slab_pool_t *) alpn->shm.addr;
    CHECK(pool->pfree == 2, "256 KiB zone has three 64 KiB pages after metadata");
    long_name(own_name, MAX);
    owned = str(own_name);
    keyauth = str(FIRST_AUTH);

    CHECK(ngx_autocert_alpn_publish_answer(alpn, &owned, &keyauth, &test_log, 0, &id)
          == NGX_OK, "baseline own long-name certificate fits on 64 KiB pages");
    CHECK(alpn_get(alpn, own_name, &cert, &key) == NGX_OK,
          "measure production certificate and key in the real slab");
    printf("64 KiB production long-name PEM: cert=%zu key=%zu free_pages=%lu\n",
           cert.len, key.len, (unsigned long) pool->pfree);
    CHECK(cert.len > 512 && cert.len <= 1024 && key.len > 256 && key.len <= 512,
          "production certificate and key use the expected slab classes");
    CHECK(ngx_autocert_alpn_release(alpn, &owned, id) == NGX_OK,
          "release baseline publication");

    for (i = 0; i < MAX; i++) {
        long_name(names[i], i);
        inputs[i] = answer(ALPN, names[i], FIRST_AUTH, 30);
    }
    for (i = 0; i < 63; i++) {
        CHECK(ngx_autocert_alpn_publish_answer(alpn, &inputs[i].name, &keyauth,
                                               &test_log, 0, &copy_ids[i]) == NGX_OK,
              "unrestricted zone accepts 63 long-name answers");
    }
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &owned, &keyauth, &test_log, 0, &id)
          == NGX_ERROR, "63 long-name copies block another long-name own pair");
    for (i = 0; i < 63; i++) {
        CHECK(ngx_autocert_alpn_release(alpn, &inputs[i].name, copy_ids[i])
              == NGX_OK, "release unrestricted comparison publication");
    }

    a = create(http, alpn);
    old_full = full;
    ngx_autocert_answers_apply(a, MAX, inputs);
    for (i = 0; i < 62; i++) {
        CHECK(alpn_present(alpn, names[i]), "long-name ALPN copy fits on 64 KiB");
    }
    CHECK(full == old_full + 1 && !alpn_present(alpn, names[62])
          && !alpn_present(alpn, names[63]),
          "large-page copier stops at 62 and reports ALPN space limit once");
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &owned, &keyauth, &test_log, 0, &id)
          == NGX_OK, "large-page cap leaves room for local TLS issuance");

    /* The existing HTTP zone only has one page, of the header's class.
     * A 43-byte token needs a new class even on the file-backed path. */
    copied = str("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG");
    keyauth = str(THUMBPRINT "." THUMBPRINT);
    CHECK(ngx_autocert_challenge_set(http, &copied, &keyauth) == NGX_ERROR,
          "unchanged HTTP slab cannot fit a 43-byte token on 64 KiB pages");
    inputs[0] = answer(HTTP, "long-token.example", (char *) keyauth.data, 30);
    ngx_autocert_answers_apply(a, 1, inputs);
    CHECK(http_get(http, (char *) copied.data, NULL) == NGX_DECLINED,
          "HTTP copy follows the existing slab's capacity");

    for (i = 0; i < MAX; i++) {
        snprintf(tokens[i], sizeof(tokens[i]), "%03lu", (unsigned long) i);
        snprintf(auths[i], sizeof(auths[i]), "%.3s.%s", tokens[i], THUMBPRINT);
        inputs[i] = answer(HTTP, "name.test", auths[i], 30);
    }
    ngx_autocert_answers_apply(a, MAX, inputs);
    for (i = 0; i < MAX; i++) {
        http_get(http, tokens[i], auths[i]);
    }
    ngx_autocert_answers_destroy(a);
    CHECK(ngx_autocert_alpn_release(alpn, &owned, id) == NGX_OK,
          "large-page teardown leaves local TLS publication intact");

    /* Use the actual P-384 path again for a short certificate. */
    copied = str("short.test");
    keyauth = str(FIRST_AUTH);
    CHECK(ngx_autocert_alpn_publish_answer(alpn, &copied, &keyauth, &test_log, 0, &id)
          == NGX_OK, "short-name certificate also fits on 64 KiB pages");
    CHECK(alpn_get(alpn, "short.test", &cert, &key) == NGX_OK && cert.len > 512
          && cert.len <= 1024, "short and long certificates share a slab class");
    printf("64 KiB production short-name PEM: cert=%zu key=%zu\n",
           cert.len, key.len);
    CHECK(ngx_autocert_alpn_release(alpn, &copied, id) == NGX_OK,
          "release short-name measurement publication");
}


int
main(int argc, char **argv)
{
    ngx_shm_zone_t  http, alpn;

    CHECK(argc == 2, "select a slab page size");
    ngx_pagesize = (ngx_uint_t) strtoul(argv[1], NULL, 10);
    CHECK(ngx_pagesize == 4096 || ngx_pagesize == 65536, "valid page size");
    for (ngx_pagesize_shift = 0; (1u << ngx_pagesize_shift) != ngx_pagesize;
         ngx_pagesize_shift++) { /* void */ }
    ngx_cacheline_size = 64;
    ngx_pid = ngx_getpid();
    test_cycle.log = &test_log;
    test_log.log_level = NGX_LOG_INFO;
    ngx_slab_sizes_init();
    CHECK(ngx_crc32_table_init() == NGX_OK, "initialize CRC32 table");
    CHECK(ngx_event_timer_init(&test_log) == NGX_OK, "initialize event timers");
    results = ngx_create_pool(4096, &test_log);
    CHECK(results != NULL, "create lookup result pool");

    zone_create(&http, HTTP_SZ, ngx_autocert_challenge_init_zone);
    zone_create(&alpn, ALPN_SZ, ngx_autocert_alpn_init_zone);
    set_time(100);
    if (ngx_pagesize == 4096) {
        fail_create_pool = 1;
        CHECK(ngx_autocert_answers_create(&test_log, &http, &alpn, NULL) == NULL,
              "copier handles pool creation failure");
        fail_pcalloc = 1;
        CHECK(ngx_autocert_answers_create(&test_log, &http, &alpn, NULL) == NULL,
              "copier frees the pool when its table cannot be allocated");
        ngx_autocert_answers_destroy(NULL);

        test_alpn_helper_errors(&alpn);
        test_reconcile(&http, &alpn);
        test_ownership(&http, &alpn);
        test_expiry(&http, &alpn);
        test_duplicate_deadlines(&http);
        test_retry_and_destroy(&http);
        test_capacity(&http, &alpn);
    } else {
        test_large_pages(&http, &alpn);
    }
    zone_destroy(&alpn);
    zone_destroy(&http);
    ngx_destroy_pool(results);
    printf("ok: %u checks, %lu-byte pages\n", checks, (unsigned long) ngx_pagesize);
    return 0;
}
