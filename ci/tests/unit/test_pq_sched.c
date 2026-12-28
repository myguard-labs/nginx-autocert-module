/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Execute the shipped ML-DSA-65 pump, renewalInfo fetch and completion: when
 * failure history is dropped, when the next fetch is scheduled and which names
 * are ordered after it. The store, the CA answer and orders are modelled.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include "ngx_http_autocert_conf.h"
#include "ngx_autocert_shared.h"
#include "ngx_autocert_acme.h"
#include "ngx_autocert_order.h"
#include "ngx_autocert_ari.h"
#include "ngx_autocert_pqdue.h"
#include "ngx_autocert_metrics.h"
#include "ngx_autocert_metrics_fmt.h"
#include <stdio.h>

volatile ngx_cycle_t  *ngx_cycle;

static time_t       fake_now = 1700000000;
static unsigned     failures;
static const char  *retry_after;    /* Retry-After of the CA answer */

#define CHECK(cond, message)                                                \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("FAIL: %s (line %d)\n", message, __LINE__);             \
            failures++;                                                     \
        }                                                                   \
    } while (0)

#undef ngx_time
#define ngx_time() fake_now
#undef ngx_log_error
#define ngx_log_error(...)
#undef ngx_log_debug1
#define ngx_log_debug1(level, log, err, fmt, a)  ((void) (a))
#undef ngx_log_debug2
#define ngx_log_debug2(...)
#undef ngx_log_debug3
#define ngx_log_debug3(...)

typedef struct {
    time_t      next_eligible;
    ngx_uint_t  fails;
} ngx_autocert_backoff_t;

typedef struct ngx_autocert_ca_state_s  ngx_autocert_ca_state_t;

#include "pq_state.inc"

struct ngx_autocert_ca_state_s {
    ngx_autocert_ca_entry_t     *entry;
    ngx_autocert_account_t      *account;
    ngx_autocert_acme_client_t   client;
    ngx_uint_t                   account_live;
    ngx_autocert_pqc_attempt_t  *pqc;
    time_t                       pqc_retry_after;
    time_t                       ari_hold;
};

void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...);
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{ (void) level; (void) log; (void) err; (void) fmt; }

static ngx_autocert_ca_state_t    ca_state;
static ngx_autocert_ca_state_t   *ngx_autocert_ca_states = &ca_state;
static ngx_uint_t                 ngx_autocert_ca_states_n = 1;
static ngx_autocert_order_t      *ngx_autocert_pqc_paused;
static ngx_pool_t                *ngx_autocert_ari_pool;
static ngx_uint_t                 ngx_autocert_ari_starting;
static ngx_uint_t                 ngx_autocert_pqc_recheck;
static ngx_uint_t  ngx_autocert_pqc_ca, ngx_autocert_pqc_index,
    ngx_autocert_pqc_revisit, ngx_autocert_sched_ca,
    ngx_autocert_sched_index, ngx_autocert_sched_kt,
    ngx_autocert_sched_mark_ca, ngx_autocert_sched_mark_index,
    ngx_autocert_sched_mark_kt, ngx_autocert_sched_replayed;
static time_t      ngx_autocert_sched_classic_at, ngx_autocert_sched_due_at;

/* Modelled store: one snapshot and the result of reading it. */
static time_t      snapshot_nb, snapshot_na;
static time_t      short_na;           /* of the name "a...", 0: the same */
static ngx_int_t   snapshot_rc;
static ngx_int_t   certid_rc;
static const char *certid_is = "key.serialA";
static ngx_int_t   start_rc = NGX_ERROR;
static char        ordered[16];        /* first letter of each started name */
static ngx_autocert_acme_request_t  *held;   /* the GET in flight */

static ngx_int_t
ngx_autocert_pq_snapshot_validity(ngx_str_t *path, ngx_str_t *seg,
    time_t *not_before, time_t *not_after, ngx_log_t *log)
{
    (void) path;
    (void) log;
    *not_before = snapshot_nb;
    *not_after = seg->data[0] == 'a' && short_na != 0 ? short_na : snapshot_na;
    return snapshot_rc;
}

static void
ngx_autocert_pqc_unstorable(ngx_cycle_t *cycle, ngx_str_t *name,
    ngx_autocert_pqc_attempt_t *attempt, const char *why)
{
    (void) cycle;
    (void) name;
    (void) attempt;
    (void) why;
}

static ngx_int_t
ngx_autocert_pq_snapshot_certid(ngx_str_t *path, ngx_str_t *seg,
    ngx_pool_t *pool, ngx_str_t *certid, time_t *not_before,
    time_t *not_after, ngx_log_t *log)
{
    (void) path;
    (void) pool;
    (void) log;
    certid->data = (u_char *) certid_is;
    certid->len = strlen(certid_is);
    *not_before = snapshot_nb;
    *not_after = seg->data[0] == 'a' && short_na != 0 ? short_na : snapshot_na;
    return certid_rc;
}

/* The GET stays in flight until the test completes it. */
ngx_int_t
ngx_autocert_acme_request(ngx_autocert_acme_request_t *req)
{
    held = req;
    return NGX_OK;
}

static ngx_int_t
ngx_autocert_start_order_for(ngx_cycle_t *cycle, ngx_autocert_conf_t *acf,
    ngx_autocert_ca_state_t *state, ngx_str_t *name, ngx_uint_t key_type,
    ngx_uint_t runtime, ngx_uint_t pqc)
{
    (void) cycle;
    (void) acf;
    (void) state;
    (void) key_type;
    (void) runtime;
    (void) pqc;
    if (strlen(ordered) < sizeof(ordered) - 1) {
        ordered[strlen(ordered)] = (char) name->data[0];
    }
    return start_rc;
}

void
ngx_autocert_metrics_pq_order_done(ngx_cycle_t *cycle, ngx_str_t *name,
    ngx_int_t rc)
{
    (void) cycle;
    (void) name;
    (void) rc;
}

void
ngx_autocert_metrics_pq_window(ngx_cycle_t *cycle, ngx_str_t *name,
    time_t start, time_t end, time_t not_before, time_t not_after,
    const ngx_str_t *certid)
{
    (void) cycle;
    (void) name;
    (void) start;
    (void) end;
    (void) not_before;
    (void) not_after;
    (void) certid;
}

ngx_str_t *
ngx_autocert_acme_header(ngx_autocert_acme_request_t *r, const char *name)
{
    static ngx_str_t  value;

    (void) r;
    (void) name;
    if (retry_after == NULL) {
        return NULL;
    }
    value.data = (u_char *) retry_after;
    value.len = strlen(retry_after);
    return &value;
}

static void ngx_autocert_sched_pump(ngx_cycle_t *cycle);

#include "pq_sched.inc"

static ngx_uint_t  pump_on_done;

/* What the shipped pump does for PQ names once a GET has ended. */
static void
ngx_autocert_sched_pump(ngx_cycle_t *cycle)
{
    ngx_autocert_conf_t  acf;

    if (!pump_on_done) {
        return;
    }
    ngx_memzero(&acf, sizeof(acf));
    ngx_str_set(&acf.path, "/store");
    ngx_autocert_sched_pump_pqc(cycle, &acf);
}


static ngx_str_t                   name = ngx_string("pq.example.test");
static ngx_cycle_t                 cycle;
static ngx_log_t                   test_log;
static ngx_autocert_pqc_attempt_t  attempt;

static void
pump(void)
{
    ngx_autocert_conf_t  acf;

    ngx_memzero(&acf, sizeof(acf));
    ngx_str_set(&acf.path, "/store");
    ngx_autocert_pqc_ca = 0;
    ngx_autocert_pqc_index = 0;
    ngx_autocert_sched_pump_pqc(&cycle, &acf);
}

/* A name with two failed orders whose hold is over, then one pump. */
static void
after_failures(ngx_int_t rc)
{
    ngx_memzero(&attempt, sizeof(attempt));
    ngx_autocert_backoff_update(&attempt.backoff, 0, 0);
    ngx_autocert_backoff_update(&attempt.backoff, 0, 0);
    fake_now = attempt.backoff.next_eligible;
    snapshot_nb = fake_now - 86400;
    snapshot_na = fake_now + 60 * 86400;
    snapshot_rc = rc;
    pump();
}

static void
test_backoff_clear(void)
{
    after_failures(NGX_ERROR);
    CHECK(attempt.backoff.fails == 2, "an unreadable snapshot keeps history");

    after_failures(NGX_OK);
    CHECK(attempt.backoff.fails == 0 && attempt.backoff.next_eligible == 0,
          "a fresh snapshot clears the history");
    ngx_autocert_backoff_update(&attempt.backoff, 0, 0);
    CHECK(attempt.backoff.next_eligible
          == fake_now + NGX_AUTOCERT_BACKOFF_BASE,
          "the next failure starts at step one");

    after_failures(NGX_DECLINED);    /* due: the order fails to start */
    CHECK(attempt.backoff.fails == 3, "a due name keeps counting");
}

/* The seconds until the next fetch after one renewalInfo answer. */
static time_t
next_fetch(ngx_int_t rc, ngx_uint_t status, const char *ra, time_t start,
    time_t end)
{
    static ngx_autocert_ari_ctx_t       ctx;
    static ngx_autocert_acme_request_t  req;
    static char                         body[256];
    char                                s[32], e[32];
    struct tm                           tm;
    time_t                              t;

    t = start;
    strftime(s, sizeof(s), "%Y-%m-%dT%H:%M:%SZ", gmtime_r(&t, &tm));
    t = end;
    strftime(e, sizeof(e), "%Y-%m-%dT%H:%M:%SZ", gmtime_r(&t, &tm));
    snprintf(body, sizeof(body),
             "{\"suggestedWindow\":{\"start\":\"%s\",\"end\":\"%s\"}}",
             s, e);

    ngx_memzero(&attempt, sizeof(attempt));
    ngx_memzero(&ctx, sizeof(ctx));
    ngx_memzero(&req, sizeof(req));
    ca_state.ari_hold = 0;
    retry_after = ra;
    ctx.cycle = &cycle;
    ctx.state = &ca_state;
    ctx.attempt = &attempt;
    ctx.name = &name;
    ngx_str_set(&ctx.certid, "key.serialA");
    ctx.not_before = fake_now - 86400;
    ctx.not_after = fake_now + 60 * 86400;
    req.data = &ctx;
    req.status = status;
    req.pool = ngx_create_pool(4096, &test_log);
    req.body_out.data = (u_char *) body;
    req.body_out.len = strlen(body);
    ngx_autocert_ari_done(&req, rc);

    return attempt.ari_next - fake_now;
}

static void
test_ari_interval(void)
{
    const time_t  a = fake_now + 30 * 86400, b = a + 86400;
    const time_t  lng = NGX_AUTOCERT_ARI_RETRY_DEFAULT;

    CHECK(next_fetch(NGX_OK, 200, "7200", a, b) == 7200,
          "an accepted window honours Retry-After");
    CHECK(next_fetch(NGX_OK, 404, "7200", a, b) == lng,
          "a 404 waits the long-term interval");
    CHECK(ca_state.ari_hold == 0, "a 404 does not hold the CA");
    CHECK(next_fetch(NGX_OK, 400, "86400", a, b) == lng,
          "a longer Retry-After does not stretch a long-term error");
    CHECK(next_fetch(NGX_OK, 200, "7200", b, a) == lng,
          "an inverted window waits the long-term interval");
    CHECK(next_fetch(NGX_OK, 503, "7200", a, b) == 7200,
          "a 503 honours Retry-After");
    CHECK(ca_state.ari_hold == fake_now + 7200, "and holds the CA");
    CHECK(next_fetch(NGX_OK, 429, "7200", a, b) == 7200,
          "a 429 honours Retry-After");
    CHECK(next_fetch(NGX_ERROR, 0, "7200", a, b) == lng,
          "a transport error waits the default");
}

/* One name, a valid snapshot, one fetch for it. */
static ngx_int_t
fetch(ngx_int_t rc, time_t local)
{
    ngx_autocert_conf_t  acf;

    ngx_memzero(&acf, sizeof(acf));
    ngx_str_set(&acf.path, "/store");
    certid_rc = rc;
    held = NULL;
    attempt.ari_nb = snapshot_nb;
    attempt.ari_na = snapshot_na;
    attempt.ari_local = fake_now + local;
    return ngx_autocert_ari_fetch(&cycle, &acf, &ca_state, &name, &attempt);
}

static void
test_ari_certid(void)
{
    ngx_autocert_conf_t  acf;
    ngx_str_t            seg = ngx_string("pq.example.test");
    const time_t         far = 30 * 86400;

    ngx_memzero(&acf, sizeof(acf));
    ngx_memzero(&attempt, sizeof(attempt));
    snapshot_nb = fake_now - 86400;
    snapshot_na = fake_now + 60 * 86400;

    CHECK(fetch(NGX_ERROR, far) == NGX_OK && held == NULL
          && attempt.ari_next == fake_now + NGX_AUTOCERT_ARI_RETRY_MIN,
          "a failed decode is tried again soon");
    CHECK(fetch(NGX_DECLINED, far) == NGX_OK && held == NULL
          && attempt.ari_next == fake_now + NGX_AUTOCERT_ARI_RETRY_DEFAULT,
          "a leaf with no CertID is looked at again later");
    CHECK(fetch(NGX_DECLINED, 100) == NGX_OK
          && attempt.ari_next == fake_now + 100,
          "but not after the local renewal time");

    /* The replacement leaf has the same dates and a CertID. */
    fake_now += NGX_AUTOCERT_ARI_RETRY_DEFAULT;
    CHECK(fetch(NGX_OK, far) == NGX_AGAIN && held != NULL
          && held->url.len == strlen("https://ca.test/ari/key.serialA")
          && ngx_memcmp(held->url.data, "https://ca.test/ari/key.serialA",
                        held->url.len) == 0,
          "the replacement leaf is asked about");
    ngx_destroy_pool(held->pool);
    ngx_autocert_ari_pool = NULL;

    attempt.ari_id_len = strlen("key.serialA");
    ngx_memcpy(attempt.ari_id, "key.serialA", attempt.ari_id_len);
    certid_rc = NGX_OK;
    CHECK(ngx_autocert_ari_same_cert(&cycle, &acf, &seg, &attempt) == NGX_OK,
          "the hinted leaf matches");
    certid_is = "key.serialB";
    CHECK(ngx_autocert_ari_same_cert(&cycle, &acf, &seg, &attempt)
          == NGX_DECLINED, "another leaf is another certificate");
    certid_rc = NGX_DECLINED;
    CHECK(ngx_autocert_ari_same_cert(&cycle, &acf, &seg, &attempt)
          == NGX_ABORT, "a leaf with no CertID is told apart");
    certid_rc = NGX_ERROR;
    CHECK(ngx_autocert_ari_same_cert(&cycle, &acf, &seg, &attempt)
          == NGX_ERROR, "a failed decode stays transient");
    certid_is = "key.serialA";
    certid_rc = NGX_OK;
}

/* The renewal hint is due, and the stored leaf cannot be decoded once. */
static void
test_hint_recheck(void)
{
    ngx_autocert_conf_t  acf;

    ngx_memzero(&acf, sizeof(acf));
    ngx_str_set(&acf.path, "/store");
    ngx_memzero(&attempt, sizeof(attempt));
    snapshot_nb = fake_now - 86400;
    snapshot_na = fake_now + 60 * 86400;
    snapshot_rc = NGX_OK;
    attempt.ari_nb = snapshot_nb;
    attempt.ari_na = snapshot_na;
    attempt.ari_at = fake_now;
    attempt.ari_id_len = strlen(certid_is);
    ngx_memcpy(attempt.ari_id, certid_is, attempt.ari_id_len);

    certid_rc = NGX_ERROR;
    CHECK(ngx_autocert_pqc_due(&cycle, &acf, &name, &attempt)
          == NGX_AUTOCERT_PQC_UNKNOWN, "a failed decode orders nothing");
    CHECK(attempt.next_due == fake_now + NGX_AUTOCERT_PQC_UNKNOWN_RETRY
          && attempt.ari_at == fake_now, "the hint is kept for a retry");
    certid_rc = NGX_OK;
    CHECK(ngx_autocert_pqc_due(&cycle, &acf, &name, &attempt)
          == NGX_AUTOCERT_PQC_DUE, "the retry orders on the hint");
}

/* The cursor passes name a, then a's renewal time comes during the GET for
 * name b, the last of the sweep. */
static void
tail_due(ngx_array_t *array, ngx_int_t rc_of_start)
{
    static ngx_autocert_pqc_attempt_t  two[2];
    static ngx_str_t                   names[2] = {
        ngx_string("a.example.test"), ngx_string("b.example.test")
    };
    ngx_autocert_conf_t  acf;
    time_t               local;

    ngx_memzero(&acf, sizeof(acf));
    ngx_str_set(&acf.path, "/store");
    ngx_memzero(two, sizeof(two));
    array->elts = names;
    array->nelts = 2;
    ca_state.pqc = two;
    ca_state.ari_hold = 0;
    snapshot_nb = fake_now - 86400;
    snapshot_na = fake_now + 60 * 86400;
    short_na = fake_now + 86400;
    snapshot_rc = certid_rc = NGX_OK;
    two[0].ari_nb = snapshot_nb;
    two[0].ari_na = short_na;
    two[0].ari_next = fake_now + 10 * 86400;
    ordered[0] = '\0';
    memset(ordered, 0, sizeof(ordered));
    start_rc = rc_of_start;
    held = NULL;
    ngx_autocert_pqc_recheck = 0;

    ngx_autocert_pqc_ca = 0;
    ngx_autocert_pqc_index = 0;
    ngx_autocert_sched_pump_pqc(&cycle, &acf);
    CHECK(held != NULL && ordered[0] == '\0', "the last name is asked about");
    if (held == NULL) {
        return;
    }

    local = two[0].next_due;
    CHECK(local > fake_now, "the first name was not due yet");
    fake_now = local;
    held->status = 404;
    pump_on_done = 1;
    held->handler(held, NGX_OK);
    pump_on_done = 0;
}

static void
test_tail_due(ngx_array_t *array)
{
    tail_due(array, NGX_OK);
    CHECK(strcmp(ordered, "a") == 0,
          "a name due during the last GET is ordered at once");

    tail_due(array, NGX_ERROR);
    CHECK(strcmp(ordered, "a") == 0, "a failed start is not repeated");
    short_na = 0;
    start_rc = NGX_ERROR;
}

int
main(void)
{
    static ngx_str_t                names[1];
    static ngx_array_t              array;
    static ngx_autocert_ca_entry_t  entry;

    ngx_pagesize = 4096;
    names[0] = name;
    array.elts = names;
    array.nelts = 1;
    entry.names = &array;
    ca_state.entry = &entry;
    ca_state.account_live = 1;
    ngx_str_set(&entry.pqc_profile, "tlsserver");
    ca_state.pqc = &attempt;
    {
        static ngx_autocert_account_t  account;

        ngx_str_set(&account.renewal_info_url, "https://ca.test/ari");
        ca_state.account = &account;
    }
    cycle.log = &test_log;
    ngx_cycle = &cycle;

    {
        ngx_autocert_account_t  *account = ca_state.account;

        ca_state.account = NULL;        /* no GET from the pump here */
        test_backoff_clear();
        ca_state.account = account;
    }
    test_ari_interval();
    test_ari_certid();
    test_hint_recheck();
    test_tail_due(&array);

    if (failures != 0) {
        printf("%u PQ schedule checks failed\n", failures);
        return 1;
    }
    printf("PQ schedule tests passed\n");
    return 0;
}
