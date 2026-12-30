/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Combined driver/order fixture. Ticket, resume, JSON/poll/download/finish and
 * driver completion bodies are extracted unchanged. The CA transport queues
 * real callback inputs. Crypto validation and local storage below are explicit
 * fixture boundaries, not coverage of the production validator or disk store.
 */
static struct {
    ngx_autocert_acme_handler_pt handler;
    ngx_autocert_order_t        *order;
    unsigned                    polls, downloads, finalizes, stores;
    ngx_int_t                   fail_post, fail_store;
    char                        dir[128];
    ngx_str_t                   chain;
} ca_fixture;

static void reset(void);
static ngx_int_t launch(ngx_uint_t runtime);
static void clean(void);
static void answer(ngx_autocert_shared_rc_e rc, ngx_msec_t wait, ngx_uint_t fails);
static void ngx_autocert_order_finish(ngx_autocert_order_t *order, ngx_int_t rc);
static void ngx_autocert_order_poll_order_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static void ngx_autocert_order_download_done(ngx_autocert_acme_request_t *req,
    ngx_int_t rc);
static ngx_int_t ngx_autocert_order_download(ngx_autocert_order_t *order);
static ngx_int_t ngx_autocert_order_gate(ngx_autocert_order_t *order);

/* No fixture response carries Retry-After; no fake JSON reader is used. */
static ngx_int_t
ngx_autocert_order_note_retry_after(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req)
{
    (void) order;
    CHECK(req->nonce_retry_after == 0, "no unmodelled nonce hold");
    return 0;
}

static void
ngx_autocert_order_poll_order_timer(ngx_event_t *ev)
{
    (void) ev;
    abort();                    /* these cases deliver an immediate CA reply */
}

/* A ready reply must still pass the real commitment guard. */
static ngx_int_t
ngx_autocert_order_finalize(ngx_autocert_order_t *order)
{
    if (ngx_autocert_order_gate(order) != NGX_OK) {
        return NGX_ERROR;
    }
    ca_fixture.finalizes++;
    return NGX_ERROR;            /* no fixture permits a new CSR */
}

static ngx_int_t
ngx_autocert_order_dns_hook(ngx_autocert_order_t *order, ngx_keyval_t *hook,
    ngx_uint_t add)
{
    (void) order; (void) hook; (void) add;
    abort();
}

static ngx_int_t
ngx_autocert_order_alt_collect(ngx_autocert_order_t *order,
    ngx_autocert_acme_request_t *req)
{
    (void) order; (void) req;
    abort();
}

static ngx_msec_t
ngx_autocert_order_alt_jitter(ngx_msec_t delay)
{
    (void) delay;
    abort();
}

static void
ngx_autocert_order_alt_next(ngx_autocert_order_t *order)
{
    (void) order;
    abort();
}

void
ngx_http_autocert_key_free(EVP_PKEY *key)
{
    EVP_PKEY_free(key);
}

void
ngx_http_autocert_cleanse(ngx_str_t *value)
{
    if (value->data != NULL) {
        OPENSSL_cleanse(value->data, value->len);
    }
    ngx_str_null(value);
}

ngx_int_t
ngx_http_autocert_key_to_pem(ngx_pool_t *pool, EVP_PKEY *key, ngx_str_t *out)
{
    BIO     *bio = BIO_new(BIO_s_mem());
    char    *data;
    long     len;

    if (bio == NULL || PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0,
                                               NULL, NULL) != 1)
    {
        BIO_free(bio);
        return NGX_ERROR;
    }
    len = BIO_get_mem_data(bio, &data);
    out->len = (size_t) len;
    out->data = ngx_pnalloc(pool, out->len);
    if (out->data != NULL) {
        ngx_memcpy(out->data, data, out->len);
    }
    BIO_free(bio);
    return out->data == NULL ? NGX_ERROR : NGX_OK;
}

ngx_int_t
ngx_autocert_account_post(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_str_t *payload, ngx_autocert_acme_handler_pt handler, void *data)
{
    CHECK(acct == &account && payload->len == 0, "POST-as-GET on owning account");
    CHECK(url->len == sizeof("https://ca.example/order/1") - 1
          && memcmp(url->data, "https://ca.example/order/1", url->len) == 0
          && handler == ngx_autocert_order_poll_order_done,
          "resume polls its existing CA resource");
    ca_fixture.polls++;
    if (ca_fixture.fail_post) {
        return NGX_ERROR;
    }
    ca_fixture.handler = handler;
    ca_fixture.order = data;
    return NGX_OK;
}

ngx_int_t
ngx_autocert_account_post_chain(ngx_autocert_account_t *acct, ngx_str_t *url,
    ngx_autocert_acme_handler_pt handler, void *data)
{
    CHECK(acct == &account
          && url->len == sizeof("https://ca.example/cert/1") - 1
          && memcmp(url->data, "https://ca.example/cert/1", url->len) == 0
          && handler == ngx_autocert_order_download_done,
          "download follows the parsed certificate URL");
    ca_fixture.downloads++;
    ca_fixture.handler = handler;
    ca_fixture.order = data;
    return NGX_OK;
}

static ngx_int_t
ngx_autocert_order_validate_cert(ngx_autocert_order_t *order, ngx_str_t *chain,
    ngx_str_t *url, ngx_autocert_pqc_validation_t *validation)
{
    BIO     *bio = BIO_new_mem_buf(chain->data, (int) chain->len);
    X509    *cert = bio == NULL ? NULL : PEM_read_bio_X509(bio, NULL, NULL, NULL);
    int      valid;

    (void) url;
    CHECK(validation == NULL, "classical certificate validation");
    valid = cert != NULL && X509_check_private_key(cert, order->cert_key) == 1
            && X509_check_host(cert, (char *) order->domain.data,
                               order->domain.len, 0, NULL) == 1;
    X509_free(cert);
    BIO_free(bio);
    return valid ? NGX_OK : NGX_ERROR;
}

static ngx_int_t
ngx_autocert_order_store(ngx_autocert_order_t *order)
{
    char        path[160];
    FILE       *file;
    ngx_str_t  *parts[] = { &order->cert_key_pem, &order->cert_chain };
    unsigned    i;

    if (ca_fixture.fail_store) {
        return NGX_ERROR;
    }
    for (i = 0; i < 2; i++) {
        snprintf(path, sizeof(path), "%s/%s", ca_fixture.dir, i ? "cert" : "key");
        file = fopen(path, "wb");
        if (file == NULL) {
            return NGX_ERROR;
        }
        if (fwrite(parts[i]->data, 1, parts[i]->len, file) != parts[i]->len) {
            fclose(file);
            return NGX_ERROR;
        }
        if (fclose(file) != 0) {
            return NGX_ERROR;
        }
    }
    pair.read_rc = pair.path_rc = NGX_OK;
    pair.key_id = EVP_PKEY_EC;
    pair.not_before = T0;
    pair.not_after = T0 + 90 * DAY;
    ca_fixture.stores++;
    return NGX_OK;
}

#undef ngx_add_timer
#define ngx_add_timer(ev, delay) ((ev)->timer_set = 1, (void) (delay))
#undef ngx_del_timer
#define ngx_del_timer(ev) ((ev)->timer_set = 0)
#include "shared_gate_ca.inc"
#include "shared_gate_tickets.inc"

static void
ca_deliver(ngx_uint_t status, const char *body)
{
    ngx_autocert_acme_request_t   req;
    ngx_autocert_acme_handler_pt  handler = ca_fixture.handler;

    ngx_memzero(&req, sizeof(req));
    REQUIRE(handler != NULL && ca_fixture.order != NULL, "CA callback is queued");
    req.pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, &test_log);
    req.data = ca_fixture.order;
    req.status = status;
    req.body_out.len = strlen(body);
    req.body_out.data = ngx_pstrdup(req.pool, &((ngx_str_t) {
                                            strlen(body), (u_char *) body }));
    ca_fixture.handler = NULL;
    handler(&req, NGX_OK);
}

/* A finalized ticket made by the real producer, with a matching real PEM. */
static void
ca_park(ngx_uint_t finalized)
{
    ngx_autocert_order_t   order;
    BIO                  *bio;
    X509                 *cert;
    X509_NAME            *subject;
    char                 *data;
    long                  len;

    ngx_memzero(&order, sizeof(order));
    order.account = &account;
    order.log = &test_log;
    ngx_str_set(&order.domain, "a.example.com");
    ngx_str_set(&order.order_url, "https://ca.example/order/1");
    order.key_type = P256;
    order.finalized = finalized;
    order.cert_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    REQUIRE(order.cert_key != NULL, "fixture key generated");
    if (!finalized) {
        CHECK(ngx_autocert_order_hold_rc(&order) == NGX_ERROR,
              "pre-finalize wait is terminal, never a parked ticket");
        EVP_PKEY_free(order.cert_key);
        return;
    }
    CHECK(ngx_autocert_order_hold_rc(&order) == NGX_AGAIN,
          "only an accepted CSR may become a ticket");
    cert = X509_new();
    REQUIRE(cert != NULL && X509_set_version(cert, 2) == 1
            && ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1
            && X509_gmtime_adj(X509_getm_notBefore(cert), -60) != NULL
            && X509_gmtime_adj(X509_getm_notAfter(cert), DAY) != NULL
            && X509_set_pubkey(cert, order.cert_key) == 1, "fixture certificate");
    subject = X509_get_subject_name(cert);
    CHECK(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
              (u_char *) "a.example.com", -1, -1, 0) == 1
          && X509_set_issuer_name(cert, subject) == 1
          && X509_sign(cert, order.cert_key, EVP_sha256()) > 0, "fixture signing");
    bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL && PEM_write_bio_X509(bio, cert) == 1,
            "fixture chain PEM");
    len = BIO_get_mem_data(bio, &data);
    ca_fixture.chain.len = (size_t) len;
    ca_fixture.chain.data = malloc((size_t) len + 1);
    ngx_memcpy(ca_fixture.chain.data, data, (size_t) len);
    ca_fixture.chain.data[len] = '\0';
    BIO_free(bio);
    X509_free(cert);
    REQUIRE(native_parked_add(&order) == NGX_OK && order.cert_key == NULL
            && ngx_autocert_parked[0] != NULL,
            "ticket takes sole ownership of finalized key");
}

static void
test_parked_ca(void)
{
    unsigned              mode, runtime, held, success;
    char                  path[160];
    FILE                 *file;
    X509                 *cert;
    EVP_PKEY             *key;
    ngx_autocert_order_t  *order;
    static const char *names[] = {
        "store-down", "store-up", "new", "pre-finalize", "bad-json",
        "store-error", "post-error", "ready-needs-claim", "async-down",
        "bad-certificate", "foreign-store", "busy-claim", "account-rollover",
        "other-key-family", "expired-ticket", "other-CA"
    };

    for (runtime = 0; runtime < 2; runtime++) {
    for (mode = 0; mode < sizeof(names) / sizeof(names[0]); mode++) {
        reset();
        ngx_memzero(&ca_fixture, sizeof(ca_fixture));
        does.native_ca = 1;
        does.claim = mode == 1 || mode == 8 || mode == 10 || mode == 11
                     ? NGX_OK : NGX_DECLINED;
        pair.read_rc = NGX_DECLINED;
        at = names[mode];
        ngx_str_set(&account.kid, "owning-account");
        snprintf(ca_fixture.dir, sizeof(ca_fixture.dir), "/tmp/shared-ca-XXXXXX");
        REQUIRE(mkdtemp(ca_fixture.dir) != NULL,
                "private local certificate store");
        if (mode != 2) {
            ca_park(mode != 3);
        }
        if (mode == 12) { ngx_str_set(&account.kid, "rolled-account"); }
        if (mode == 13) { ngx_autocert_parked[0]->key_type = P256 + 1; }
        if (mode == 14) { ngx_autocert_parked[0]->parked_at = T0 - NGX_AUTOCERT_PARKED_AGE; }
        if (mode == 15) { ngx_autocert_parked[0]->state = NULL; }
        held = mode == 2 || mode == 3 || mode >= 10;
        success = mode < 2 || mode == 8;
        ca_fixture.fail_post = mode == 6;
        CHECK(launch(runtime) == (mode == 2 || mode == 3 || mode >= 12 ? NGX_DECLINED
                                 : mode == 6 ? NGX_ERROR : NGX_OK),
              "finalized completion resumes; fresh and pre-finalize stay held");
        if (mode == 1) {
            answer(NGX_AUTOCERT_SHARED_ORDER, 0, 0);
        } else if (mode == 8 || mode == 10 || mode == 11) {
            answer(mode == 8 ? NGX_AUTOCERT_SHARED_DOWN
                   : mode == 10 ? NGX_AUTOCERT_SHARED_FOREIGN
                                : NGX_AUTOCERT_SHARED_BUSY, 0, 0);
        }
        order = ngx_autocert_order;
        if (!held && mode != 6 && order != NULL) {
            CHECK(ca_fixture.polls == 1 && did.starts == 0 && did.claims == 1
                  && order->finalized && ngx_autocert_parked[0] == NULL,
                  "one existing-resource poll, no newOrder or outage hold");
            ca_fixture.fail_store = mode == 5;
            ca_deliver(200, mode == 4 ? "{broken-json" : mode == 7 ?
                "{\"status\":\"ready\"}" :
                "{\"status\":\"valid\",\"certificate\":\"https://ca.example/cert/1\"}");
            if (mode != 4 && mode != 7) {
                ca_deliver(200, mode == 9 ? "not a certificate" :
                                           (char *) ca_fixture.chain.data);
            }
            CHECK(ngx_autocert_order == NULL && ngx_autocert_order_pool == NULL
                  && did.settles == 1
                  && did.settle_rc == (success ? NGX_OK : NGX_ERROR),
                  "real callbacks finish with actual success/error status");
        }
        if (success && ca_fixture.stores == 1) {
            snprintf(path, sizeof(path), "%s/key", ca_fixture.dir);
            file = fopen(path, "rb");
            key = file == NULL ? NULL : PEM_read_PrivateKey(file, NULL, NULL, NULL);
            if (file != NULL) { fclose(file); }
            snprintf(path, sizeof(path), "%s/cert", ca_fixture.dir);
            file = fopen(path, "rb");
            cert = file == NULL ? NULL : PEM_read_X509(file, NULL, NULL, NULL);
            if (file != NULL) { fclose(file); }
            CHECK(key != NULL && cert != NULL
                  && X509_check_private_key(cert, key) == 1,
                  "completed first issuance leaves matching PEM on disk");
            EVP_PKEY_free(key);
            X509_free(cert);
        }
        CHECK(ca_fixture.stores == success
              && ca_fixture.downloads == (success || mode == 5 || mode == 9 ? 1u : 0u)
              && ca_fixture.finalizes == 0 && did.starts == 0,
              "CA operation counts distinguish completion, hold and error");
        CHECK(did.publishes == (mode == 1 ? 1u : 0u)
              && did.releases == 0 && did.holds == 0,
              "only a store-up owned claim publishes, never releases another owner");
        CHECK(!held || (ngx_autocert_order == NULL && ca_fixture.polls == 0),
              "new/pre-commit/busy/foreign/identity failures make no CA request");
        CHECK(mode != 6 || (ca_fixture.polls == 1 && ngx_autocert_order == NULL
                           && ngx_autocert_order_pool == NULL),
              "resume submission error frees key and both pools");
        printf("parked CA runtime=%u mode=%s polls=%u downloads=%u newOrder=%u "
               "finalize=%u stored=%u callbacks=%u completion=%ld\n", runtime, names[mode],
               ca_fixture.polls, ca_fixture.downloads, did.starts,
               ca_fixture.finalizes, ca_fixture.stores, did.settles, (long) did.settle_rc);
        clean();
        native_parked_drop(0);
        free(ca_fixture.chain.data);
        snprintf(path, sizeof(path), "%s/key", ca_fixture.dir); unlink(path);
        snprintf(path, sizeof(path), "%s/cert", ca_fixture.dir); unlink(path);
        CHECK(rmdir(ca_fixture.dir) == 0, "fixture store cleaned");
    }
    }
}
