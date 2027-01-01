/*
 * Unit tests for ngx_autocert_metrics_fmt.h, the Prometheus text exposition
 * writer behind autocert_metrics. Header-only; links ONLY ngx_string.o, same
 * idiom as test_ratecap.c.
 *
 * Every rendered body goes through check_exposition(), a strict reader of
 * the 0.0.4 text format: each line is "# HELP", "# TYPE" or a sample; a
 * metric name matches [a-zA-Z_:][a-zA-Z0-9_:]*; a label name matches
 * [a-zA-Z_][a-zA-Z0-9_]*; a label value contains only printable ASCII with
 * backslash, quote and line feed escaped; the value is an integer; each
 * family's TYPE comes once, before its samples, and its samples are
 * contiguous; the body ends with a line feed.
 *
 * Verifies:
 *   - empty snapshot: only the two always-present families, measured length
 *     equals written length
 *   - odd characters in a name: quote, backslash, line feed, CR, tab, DEL
 *     and bytes >= 0x80 are escaped or replaced and the body stays valid
 *   - many names (2048 certificate slots plus registry rows) render with
 *     measure == write and the expected line count
 *   - families without samples are left out (no valid leaf, no PQ, registry
 *     inactive); an active empty registry still reports zero counts
 *   - a buffer one byte short drops the whole last line and sets overflow;
 *     nothing torn is written
 *   - an out-of-range registry state is reported as "unknown"
 *   - boundary values: notAfter 0, negative, INT64 max
 *   - order table: entries come only from sync, start at zero, count per
 *     name and key type, and hold last order and ARI window; a second init
 *     (reload) keeps them; sync drops removed names, keeps the others and
 *     adds new ones; a full zone, a 255-byte and a 256-byte name
 *   - order families: absent without entries, counters typed "counter"
 *   - collect pass: the certificate array is sized to the names in use (zero,
 *     one, mixed PQ, over-limit), the omission limit is unchanged
 *   - post-quantum status: every mode and key exchange status has its own
 *     name, CA group outcomes, handshake group and authentication classes,
 *     the rendered families, and one "other" for anything unknown
 *   - a running, failed and declined ML-DSA order and a stale certificate are
 *     told apart; every label of a full response comes from a fixed list
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include "../../../src/ngx_autocert_metrics_fmt.h"
#include "../../../src/ngx_autocert_ratecap.h"
#include "generated_pqc_enums.inc"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


volatile ngx_cycle_t  *ngx_cycle;

void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file                         /* Angie passes the source file */
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...);
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log,
#ifdef ngx_src_file
    const char *filename,
#endif
    ngx_err_t err, const char *fmt, ...)
{
#ifdef ngx_src_file
    (void) filename;
#endif
    (void) level; (void) log; (void) err; (void) fmt;
}

void *ngx_pnalloc(ngx_pool_t *pool, size_t size);
void *ngx_pnalloc(ngx_pool_t *pool, size_t size)
{ (void) pool; (void) size; return NULL; }

void *ngx_alloc(size_t size, ngx_log_t *log);
void *ngx_alloc(size_t size, ngx_log_t *log)
{ (void) size; (void) log; return NULL; }


/* Stand-ins for the slab pool: malloc with a budget, and a lock that only
 * checks every operation pairs it and allocates inside it. */
static int  locked, lock_errors, slab_left = 100000, slab_live;
static size_t  slab_max = (size_t) -1;     /* larger requests do not fit */

void ngx_shmtx_lock(ngx_shmtx_t *mtx);
void ngx_shmtx_lock(ngx_shmtx_t *mtx)
{ (void) mtx; if (locked++) { lock_errors++; } }

void ngx_shmtx_unlock(ngx_shmtx_t *mtx);
void ngx_shmtx_unlock(ngx_shmtx_t *mtx)
{ (void) mtx; if (--locked) { lock_errors++; } }

void *ngx_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size);
void *ngx_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size)
{
    void  *p;

    (void) pool;
    if (locked != 1) {
        lock_errors++;
    }
    if (slab_left == 0 || size > slab_max) {
        return NULL;
    }
    p = malloc(size);
    if (p != NULL) {
        memset(p, 0xa5, size);              /* the slab does not zero */
        slab_left--;
        slab_live++;
    }
    return p;
}

void ngx_slab_free_locked(ngx_slab_pool_t *pool, void *p);
void ngx_slab_free_locked(ngx_slab_pool_t *pool, void *p)
{
    (void) pool;
    if (locked != 1) {
        lock_errors++;
    }
    free(p);
    slab_left++;
    slab_live--;
}


static int  failures;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s\n", msg);                                \
            failures++;                                                        \
        } else {                                                               \
            fprintf(stderr, "ok:   %s\n", msg);                                \
        }                                                                      \
    } while (0)


/* Render twice like the handler: measure, then write into an exact buffer.
 * Returns a malloc'd NUL-terminated body, or NULL on a mismatch. */
static char *
render(const ngx_autocert_metrics_snapshot_t *s, size_t *lenp)
{
    char                        *buf;
    ngx_autocert_metrics_out_t   w;

    memset(&w, 0, sizeof(w));
    ngx_autocert_metrics_render(&w, s);

    buf = malloc(w.len + 1);
    if (buf == NULL) {
        return NULL;
    }

    *lenp = w.len;

    memset(&w, 0, sizeof(w));
    w.pos = (u_char *) buf;
    w.end = (u_char *) buf + *lenp;
    ngx_autocert_metrics_render(&w, s);

    if (w.overflow || w.len != *lenp || w.pos != (u_char *) buf + *lenp) {
        free(buf);
        return NULL;
    }

    buf[*lenp] = '\0';
    return buf;
}


static int
is_name_start(int c, int colon)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
           || (colon && c == ':');
}


static int
is_name_char(int c, int colon)
{
    return is_name_start(c, colon) || (c >= '0' && c <= '9');
}


/* Strict 0.0.4 reader. Returns the number of sample lines, or -1. */
static int
check_exposition(const char *b, size_t len)
{
    char         family[256], typed[64][256], cur[256];
    size_t       i, n, ntyped, k;
    int          samples;
    const char  *p, *end, *eol;

    if (len == 0 || b[len - 1] != '\n') {
        return -1;
    }

    p = b;
    end = b + len;
    samples = 0;
    ntyped = 0;
    cur[0] = '\0';

    while (p < end) {
        eol = memchr(p, '\n', (size_t) (end - p));
        if (eol == NULL) {
            return -1;
        }

        for (i = 0; p + i < eol; i++) {
            if ((unsigned char) p[i] < 0x20 || (unsigned char) p[i] >= 0x7f) {
                return -1;                  /* raw control or non-ASCII */
            }
        }

        if (strncmp(p, "# HELP ", 7) == 0 || strncmp(p, "# TYPE ", 7) == 0) {
            const char  *q = p + 7;

            n = 0;
            if (!is_name_start((unsigned char) *q, 1)) {
                return -1;
            }
            while (q < eol && is_name_char((unsigned char) *q, 1)) {
                if (n + 1 >= sizeof(family)) {
                    return -1;
                }
                family[n++] = *q++;
            }
            family[n] = '\0';

            if (q >= eol || *q != ' ') {
                return -1;
            }

            if (p[2] == 'T') {
                /* A counter is named *_total, and nothing else is. */
                if (n > 6 && strcmp(family + n - 6, "_total") == 0) {
                    if (eol - (q + 1) != 7
                        || strncmp(q + 1, "counter", 7) != 0)
                    {
                        return -1;
                    }
                } else if (eol - (q + 1) != 5
                           || strncmp(q + 1, "gauge", 5) != 0)
                {
                    return -1;
                }
                for (k = 0; k < ntyped; k++) {
                    if (strcmp(typed[k], family) == 0) {
                        return -1;          /* TYPE twice */
                    }
                }
                if (ntyped == 64) {
                    return -1;
                }
                memcpy(typed[ntyped++], family, n + 1);  /* n < sizeof(family) */
                memcpy(cur, family, n + 1);
            }

            p = eol + 1;
            continue;
        }

        if (*p == '#') {
            return -1;
        }

        /* sample: name[{labels}] value */
        n = 0;
        if (!is_name_start((unsigned char) *p, 1)) {
            return -1;
        }
        while (p < eol && is_name_char((unsigned char) *p, 1)) {
            if (n + 1 >= sizeof(family)) {
                return -1;
            }
            family[n++] = *p++;
        }
        family[n] = '\0';

        if (cur[0] == '\0' || strcmp(family, cur) != 0) {
            return -1;                      /* untyped or interleaved */
        }

        if (p < eol && *p == '{') {
            p++;
            for ( ;; ) {
                if (!is_name_start((unsigned char) *p, 0)) {
                    return -1;
                }
                while (p < eol && is_name_char((unsigned char) *p, 0)) {
                    p++;
                }
                if (p + 1 >= eol || p[0] != '=' || p[1] != '"') {
                    return -1;
                }
                p += 2;
                while (p < eol && *p != '"') {
                    if (*p == '\\') {
                        if (p + 1 >= eol
                            || (p[1] != '\\' && p[1] != '"' && p[1] != 'n'))
                        {
                            return -1;
                        }
                        p++;
                    }
                    p++;
                }
                if (p >= eol) {
                    return -1;
                }
                p++;                        /* closing quote */
                if (p < eol && *p == ',') {
                    p++;
                    continue;
                }
                if (p < eol && *p == '}') {
                    p++;
                    break;
                }
                return -1;
            }
        }

        if (p >= eol || *p != ' ') {
            return -1;
        }
        p++;
        if (p < eol && *p == '-') {
            p++;
        }
        if (p >= eol) {
            return -1;
        }
        while (p < eol) {
            if (*p < '0' || *p > '9') {
                return -1;
            }
            p++;
        }

        samples++;
        p = eol + 1;
    }

    return samples;
}


static ngx_uint_t
count_lines(const char *b)
{
    ngx_uint_t  n = 0;

    for ( ; *b; b++) {
        n += (*b == '\n');
    }
    return n;
}


static void
test_empty(void)
{
    char                             *b;
    size_t                            len;
    ngx_autocert_metrics_snapshot_t   s;

    memset(&s, 0, sizeof(s));
    s.renew_before = 2592000;

    b = render(&s, &len);
    CHECK(b != NULL, "empty: measure == write");
    if (b == NULL) {
        return;
    }

    CHECK(check_exposition(b, len) == 2, "empty: valid, two samples");
    CHECK(strstr(b, "autocert_metrics_names_omitted 0\n") != NULL,
          "empty: omitted counter present and zero");
    CHECK(strstr(b, "autocert_renew_before_seconds 2592000\n") != NULL,
          "empty: renew_before present");
    CHECK(strstr(b, "autocert_certificate") == NULL,
          "empty: no certificate families");
    CHECK(strstr(b, "autocert_pq_") == NULL, "empty: no PQ families");
    CHECK(strstr(b, "autocert_runtime") == NULL,
          "empty: inactive registry omitted");
    CHECK(count_lines(b) == 6, "empty: 2 x (HELP, TYPE, sample)");

    free(b);
}


static void
test_odd_characters(void)
{
    char                             *b;
    size_t                            len;
    ngx_autocert_metrics_cert_t       c[1];
    ngx_autocert_metrics_rt_t         rt[1];
    ngx_autocert_metrics_snapshot_t   s;
    static u_char                     odd[] = "a\"b\\c\nd\re\tf\x7fg\x80h\xffi";

    memset(&s, 0, sizeof(s));
    memset(c, 0, sizeof(c));
    memset(rt, 0, sizeof(rt));

    c[0].name.data = odd;
    c[0].name.len = sizeof(odd) - 1;
    ngx_str_set(&c[0].key_type, "p384");
    c[0].status = NGX_AUTOCERT_METRICS_CERT_VALID;
    c[0].not_after = 1767225600;
    c[0].renew_at = 1766620800;

    rt[0].name = c[0].name;
    rt[0].state = 3;

    s.certs = c;
    s.ncerts = 1;
    s.rt = rt;
    s.nrt = 1;
    s.rt_active = 1;

    b = render(&s, &len);
    CHECK(b != NULL, "odd: measure == write");
    if (b == NULL) {
        return;
    }

    CHECK(check_exposition(b, len) > 0, "odd: strict reader accepts body");
    CHECK(strstr(b,
          "autocert_certificate_expiry_timestamp_seconds{"
          "name=\"a\\\"b\\\\c\\nd?e?f?g?h?i\",key_type=\"p384\"} 1767225600\n")
          != NULL,
          "odd: quote/backslash/LF escaped, CR/TAB/DEL/high bytes -> '?'");
    CHECK(strstr(b,
          "autocert_certificate_renewal_timestamp_seconds{"
          "name=\"a\\\"b\\\\c\\nd?e?f?g?h?i\",key_type=\"p384\"} 1766620800\n")
          != NULL, "odd: renewal time of a valid leaf");
    CHECK(strstr(b, "autocert_runtime_request_state{name=\"a\\\"b") != NULL,
          "odd: registry name escaped the same way");

    free(b);

    /* Negative control for the reader itself: an unescaped quote fails. */
    {
        const char  bad[] = "# HELP x h\n# TYPE x gauge\nx{name=\"a\"b\"} 1\n";
        const char  raw[] = "# HELP x h\n# TYPE x gauge\nx{name=\"a\nb\"} 1\n";
        const char  utf[] = "# HELP x h\n# TYPE x gauge\nx{name=\"\xc3\xa9\"} 1\n";
        const char  untyped[] = "x 1\n";
        const char  noeol[] = "# HELP x h\n# TYPE x gauge\nx 1";

        CHECK(check_exposition(bad, sizeof(bad) - 1) == -1,
              "reader: rejects an unescaped quote");
        CHECK(check_exposition(raw, sizeof(raw) - 1) == -1,
              "reader: rejects a raw line feed in a value");
        CHECK(check_exposition(utf, sizeof(utf) - 1) == -1,
              "reader: rejects non-ASCII bytes");
        CHECK(check_exposition(untyped, sizeof(untyped) - 1) == -1,
              "reader: rejects an untyped sample");
        CHECK(check_exposition(noeol, sizeof(noeol) - 1) == -1,
              "reader: rejects a body without a final line feed");
    }
}


#define MANY  2048

static void
test_many(void)
{
    char                             *b;
    size_t                            len, i;
    int                               samples;
    ngx_uint_t                        valid, lines;
    ngx_autocert_metrics_cert_t      *c;
    ngx_autocert_metrics_pq_t         pq[3];
    ngx_autocert_metrics_rt_t        *rt;
    ngx_autocert_metrics_snapshot_t   s;
    static u_char                     names[MANY][32];

    c = calloc(MANY, sizeof(*c));
    rt = calloc(64, sizeof(*rt));
    if (c == NULL || rt == NULL) {
        CHECK(0, "many: allocation");
        free(c);
        free(rt);
        return;
    }

    memset(&s, 0, sizeof(s));
    memset(pq, 0, sizeof(pq));

    valid = 0;
    for (i = 0; i < MANY; i++) {
        c[i].name.data = names[i];
        c[i].name.len = (size_t) snprintf((char *) names[i], sizeof(names[i]),
                                          "host%zu.example.test", i);
        ngx_str_set(&c[i].key_type, "rsa2048");
        c[i].runtime = (i % 7 == 0);
        c[i].status = (ngx_uint_t) (i % 4);
        c[i].not_after = (time_t) (1700000000 + i);
        valid += (c[i].status == NGX_AUTOCERT_METRICS_CERT_VALID);
    }

    for (i = 0; i < 64; i++) {
        rt[i].name = c[i].name;
        rt[i].state = 1 + i % 5;
        rt[i].fail_count = i;
        rt[i].last_attempt = (i % 2) ? (time_t) (1700000000 + i) : -1234;
        rt[i].next_eligible = (i % 3) ? 0 : (time_t) (1700000600 + i);
    }

    ngx_str_set(&pq[0].name, "pq.example.test");
    pq[0].status = NGX_AUTOCERT_METRICS_PQ_VALID;
    pq[0].not_after = 1800000000;
    ngx_str_set(&pq[1].name, "pq2.example.test");
    pq[1].status = NGX_AUTOCERT_METRICS_PQ_UNUSABLE;
    ngx_str_set(&pq[2].name, "pq3.example.test");
    pq[2].status = NGX_AUTOCERT_METRICS_PQ_ERROR;

    s.certs = c;
    s.ncerts = MANY;
    s.pq = pq;
    s.npq = 3;
    s.rt = rt;
    s.nrt = 64;
    s.rt_active = 1;
    s.omitted = 17;

    b = render(&s, &len);
    CHECK(b != NULL, "many: measure == write");
    if (b == NULL) {
        free(c);
        free(rt);
        return;
    }

    samples = check_exposition(b, len);
    CHECK(samples > 0, "many: strict reader accepts body");

    /* 2 fixed + certs + valid + pq(3) + pq valid(1) + 5 counts + 64 state
     * + 64 failures + 32 last_attempt + 22 next_eligible (i % 3 == 0). */
    CHECK(samples == (int) (2 + MANY + 2 * valid + 3 + 1 + 5 + 64 + 64 + 32 + 22),
          "many: every expected sample present");

    /* 12 families in use, two header lines each. */
    lines = count_lines(b);
    CHECK(lines == (ngx_uint_t) samples + 2 * 12, "many: one TYPE per family");

    CHECK(strstr(b, "autocert_metrics_names_omitted 17\n") != NULL,
          "many: omitted count reported");
    CHECK(strstr(b, "autocert_runtime_requests{state=\"requested\"} 13\n")
          != NULL, "many: per-state count");
    CHECK(strstr(b, "autocert_runtime_request_last_attempt_timestamp_seconds"
                    "{name=\"host0.example.test\"}") == NULL,
          "many: driver claim (negative last_attempt) not exported as time");
    CHECK(strstr(b, "autocert_pq_certificate_expiry_timestamp_seconds"
                    "{name=\"pq.example.test\"} 1800000000\n") != NULL,
          "many: PQ expiry");
    CHECK(strstr(b, "autocert_pq_certificate_expiry_timestamp_seconds"
                    "{name=\"pq2.example.test\"}") == NULL,
          "many: no PQ expiry for an unusable snapshot");
    CHECK(strstr(b, "autocert_certificate_status{name=\"host7.example.test\","
                    "key_type=\"rsa2048\",source=\"runtime\","
                    "status=\"error\"} 1\n") != NULL,
          "many: status/source labels");

    free(b);
    free(c);
    free(rt);
}


static void
test_omitted_families(void)
{
    char                             *b;
    size_t                            len;
    ngx_autocert_metrics_cert_t       c[1];
    ngx_autocert_metrics_pq_t         pq[1];
    ngx_autocert_metrics_snapshot_t   s;

    memset(&s, 0, sizeof(s));
    memset(c, 0, sizeof(c));
    memset(pq, 0, sizeof(pq));

    ngx_str_set(&c[0].name, "missing.example.test");
    ngx_str_set(&c[0].key_type, "p256");
    c[0].status = NGX_AUTOCERT_METRICS_CERT_MISSING;
    ngx_str_set(&pq[0].name, "missing.example.test");
    pq[0].status = NGX_AUTOCERT_METRICS_PQ_UNUSABLE;

    s.certs = c;
    s.ncerts = 1;
    s.pq = pq;
    s.npq = 1;
    s.rt_active = 1;                       /* live registry, no rows */

    b = render(&s, &len);
    CHECK(b != NULL, "sparse: measure == write");
    if (b == NULL) {
        return;
    }

    CHECK(check_exposition(b, len) == 2 + 1 + 1 + 5, "sparse: valid body");
    CHECK(strstr(b, "status=\"missing\"} 1\n") != NULL,
          "sparse: missing slot reported");
    CHECK(strstr(b, "autocert_certificate_expiry_timestamp_seconds") == NULL,
          "sparse: no expiry family without a valid leaf");
    CHECK(strstr(b, "autocert_certificate_renewal_timestamp") == NULL,
          "sparse: no renewal family without a valid leaf");
    CHECK(strstr(b, "autocert_pq_certificate_expiry") == NULL,
          "sparse: no PQ expiry family without a valid snapshot");
    CHECK(strstr(b, "autocert_runtime_requests{state=\"denied\"} 0\n") != NULL,
          "sparse: empty active registry reports zero counts");
    CHECK(strstr(b, "autocert_runtime_request_state") == NULL,
          "sparse: no per-name registry families without rows");

    free(b);
}


static void
test_overflow(void)
{
    char                             *buf;
    size_t                            len, written;
    ngx_autocert_metrics_out_t        w;
    ngx_autocert_metrics_snapshot_t   s;

    memset(&s, 0, sizeof(s));
    s.renew_before = 86400;

    memset(&w, 0, sizeof(w));
    ngx_autocert_metrics_render(&w, &s);
    len = w.len;

    buf = malloc(len);
    if (buf == NULL) {
        CHECK(0, "overflow: allocation");
        return;
    }

    memset(&w, 0, sizeof(w));
    w.pos = (u_char *) buf;
    w.end = (u_char *) buf + len - 1;
    ngx_autocert_metrics_render(&w, &s);

    written = (size_t) (w.pos - (u_char *) buf);

    CHECK(w.overflow == 1, "overflow: one byte short sets overflow");
    CHECK(written < len - 1, "overflow: last line dropped whole");
    CHECK(written > 0 && buf[written - 1] == '\n',
          "overflow: output ends on a complete line");

    /* Zero-size buffer: nothing written, overflow set. */
    memset(&w, 0, sizeof(w));
    w.pos = (u_char *) buf;
    w.end = (u_char *) buf;
    ngx_autocert_metrics_render(&w, &s);
    CHECK(w.overflow == 1 && w.pos == (u_char *) buf,
          "overflow: empty buffer writes nothing");

    free(buf);
}


static void
test_boundaries(void)
{
    char                             *b;
    size_t                            len;
    ngx_autocert_metrics_cert_t       c[3];
    ngx_autocert_metrics_rt_t         rt[1];
    ngx_autocert_metrics_snapshot_t   s;

    memset(&s, 0, sizeof(s));
    memset(c, 0, sizeof(c));
    memset(rt, 0, sizeof(rt));

    ngx_str_set(&c[0].name, "zero.example.test");
    ngx_str_set(&c[1].name, "neg.example.test");
    ngx_str_set(&c[2].name, "max.example.test");
    ngx_str_set(&c[0].key_type, "p256");
    ngx_str_set(&c[1].key_type, "p256");
    ngx_str_set(&c[2].key_type, "p256");
    c[0].not_after = 0;
    c[1].not_after = -1;
    c[2].not_after = (time_t) NGX_MAX_TIME_T_VALUE;

    ngx_str_set(&rt[0].name, "weird.example.test");
    rt[0].state = 99;

    s.certs = c;
    s.ncerts = 3;
    s.rt = rt;
    s.nrt = 1;
    s.rt_active = 1;

    b = render(&s, &len);
    CHECK(b != NULL, "bounds: measure == write");
    if (b == NULL) {
        return;
    }

    CHECK(check_exposition(b, len) > 0, "bounds: strict reader accepts body");
    CHECK(strstr(b, "name=\"zero.example.test\",key_type=\"p256\"} 0\n")
          != NULL, "bounds: notAfter 0");
    CHECK(strstr(b, "name=\"neg.example.test\",key_type=\"p256\"} -1\n")
          != NULL, "bounds: negative notAfter");
    {
        char  want[128];

        snprintf(want, sizeof(want), "name=\"max.example.test\","
                 "key_type=\"p256\"} %lld\n",
                 (long long) NGX_MAX_TIME_T_VALUE);
        CHECK(strstr(b, want) != NULL, "bounds: largest time_t");
    }
    CHECK(strstr(b, "autocert_runtime_request_state{name=\"weird.example.test\","
                    "state=\"unknown\"} 1\n") != NULL,
          "bounds: out-of-range state is \"unknown\"");

    free(b);
}


static void
sync_names(ngx_slab_pool_t *pool, ngx_str_t *names, ngx_uint_t n)
{
    ngx_uint_t  i;

    ngx_autocert_metrics_sync_begin(pool);
    for (i = 0; i < n; i++) {
        (void) ngx_autocert_metrics_sync_name(pool, &names[i], 0, 0);
    }
    ngx_autocert_metrics_sync_sweep(pool);
    for (i = 0; i < n; i++) {
        (void) ngx_autocert_metrics_sync_name(pool, &names[i], 0, 1);
    }
}


static void
test_order_table(void)
{
    u_char                         raw[256];
    ngx_str_t                      a = ngx_string("a.example.test");
    ngx_str_t                      two[2] = { ngx_string("a.example.test"),
                                              ngx_string("b.example.test") };
    ngx_str_t                      swap[2] = { ngx_string("a.example.test"),
                                               ngx_string("c.example.test") };
    ngx_str_t                      max, over;
    ngx_slab_pool_t                pool;
    ngx_autocert_metrics_order_t   o;

    memset(&pool, 0, sizeof(pool));
    memset(raw, 'x', sizeof(raw));
    max.data = raw;
    max.len = 255;
    over.data = raw;
    over.len = 256;

    ngx_autocert_metrics_lookup(NULL, &a, 0, &o);
    CHECK(!o.known, "table: no zone, no entry");

    CHECK(ngx_autocert_metrics_table_init(&pool) == NGX_OK
          && pool.data != NULL, "table: init");

    ngx_autocert_metrics_record(&pool, &a, 0, NGX_OK, 100);
    ngx_autocert_metrics_lookup(&pool, &a, 0, &o);
    CHECK(!o.known, "table: record never creates an entry");

    sync_names(&pool, two, 2);
    ngx_autocert_metrics_lookup(&pool, &a, 0, &o);
    CHECK(o.known && o.success == 0 && o.failure == 0 && o.declined == 0
          && o.last_order == 0 && o.ari_end == 0, "table: starts at zero");

    ngx_autocert_metrics_record(&pool, &a, 0, NGX_OK, 100);
    ngx_autocert_metrics_record(&pool, &a, 0, NGX_ERROR, 200);
    ngx_autocert_metrics_record(&pool, &a, 0, NGX_ERROR, 300);
    ngx_autocert_metrics_record(&pool, &two[1], 0, NGX_ERROR, 400);
    ngx_autocert_metrics_lookup(&pool, &a, 0, &o);
    CHECK(o.success == 1 && o.failure == 2 && o.last_order == 300,
          "table: success, failure and last order");

    /* Same name in the PQ slot is a separate entry. */
    ngx_autocert_metrics_lookup(&pool, &a, NGX_AUTOCERT_METRICS_KEY_PQ, &o);
    CHECK(!o.known, "table: key types are separate");
    (void) ngx_autocert_metrics_sync_name(&pool, &a,
                                          NGX_AUTOCERT_METRICS_KEY_PQ, 1);
    ngx_autocert_metrics_record(&pool, &a, NGX_AUTOCERT_METRICS_KEY_PQ,
                                NGX_DECLINED, 500);
    ngx_autocert_metrics_window(&pool, &a, 1000, 2000, 100, 900, 77);
    ngx_autocert_metrics_lookup(&pool, &a, NGX_AUTOCERT_METRICS_KEY_PQ, &o);
    CHECK(o.ari_id == 77, "table: ARI window CertID hash set");
    CHECK(o.declined == 1 && o.success == 0 && o.failure == 0
          && o.last_order == 500, "table: declined counts on its own");
    CHECK(o.ari_start == 1000 && o.ari_end == 2000 && o.ari_nb == 100
          && o.ari_na == 900, "table: ARI window and its leaf validity set");
    /* A new driver has not asked the CA yet. */
    (void) ngx_autocert_metrics_sync_name(&pool, &a,
                                          NGX_AUTOCERT_METRICS_KEY_PQ, 1);
    ngx_autocert_metrics_lookup(&pool, &a, NGX_AUTOCERT_METRICS_KEY_PQ, &o);
    CHECK(o.ari_start == 0 && o.ari_end == 0 && o.declined == 1,
          "table: sync clears the ARI window, keeps the counters");
    ngx_autocert_metrics_window(&pool, &a, 1000, 2000, 100, 900, 77);
    ngx_autocert_metrics_window(&pool, &a, 0, 0, 0, 0, 0);
    ngx_autocert_metrics_lookup(&pool, &a, NGX_AUTOCERT_METRICS_KEY_PQ, &o);
    CHECK(o.known && o.ari_start == 0 && o.ari_end == 0 && o.declined == 1,
          "table: ARI window cleared, counters kept");
    ngx_autocert_metrics_lookup(&pool, &a, 0, &o);
    CHECK(o.success == 1 && o.failure == 2, "table: classical slot untouched");

    /* Reload: init again on the inherited zone, then sync the new names. */
    CHECK(ngx_autocert_metrics_table_init(&pool) == NGX_OK,
          "table: init on an inherited zone");
    sync_names(&pool, swap, 2);
    ngx_autocert_metrics_lookup(&pool, &a, 0, &o);
    CHECK(o.known && o.success == 1 && o.failure == 2 && o.last_order == 300,
          "table: reload keeps the counters of a kept name");
    ngx_autocert_metrics_lookup(&pool, &two[1], 0, &o);
    CHECK(!o.known, "table: reload drops a removed name");
    ngx_autocert_metrics_lookup(&pool, &swap[1], 0, &o);
    CHECK(o.known && o.failure == 0, "table: reload adds a new name at zero");
    ngx_autocert_metrics_record(&pool, &two[1], 0, NGX_OK, 600);
    ngx_autocert_metrics_lookup(&pool, &two[1], 0, &o);
    CHECK(!o.known, "table: late result for a removed name is ignored");
    sync_names(&pool, two, 2);
    ngx_autocert_metrics_lookup(&pool, &two[1], 0, &o);
    CHECK(o.known && o.failure == 0, "table: a name added back starts at zero");

    CHECK(ngx_autocert_metrics_sync_name(&pool, &max, 0, 1) == NGX_OK,
          "table: 255-byte name accepted");
    ngx_autocert_metrics_lookup(&pool, &max, 0, &o);
    CHECK(o.known, "table: 255-byte name stored");
    CHECK(ngx_autocert_metrics_sync_name(&pool, &over, 0, 1) == NGX_OK,
          "table: 256-byte name is not an error");
    ngx_autocert_metrics_lookup(&pool, &over, 0, &o);
    CHECK(!o.known, "table: 256-byte name not stored");

    slab_left = 0;
    CHECK(ngx_autocert_metrics_sync_name(&pool, &swap[1], 0, 1) == NGX_ERROR,
          "table: full zone reported");
    CHECK(ngx_autocert_metrics_sync_name(&pool, &a, 0, 1) == NGX_OK,
          "table: full zone keeps existing entries");
    ngx_autocert_metrics_lookup(&pool, &a, 0, &o);
    CHECK(o.success == 1, "table: full zone keeps their counters");

    sync_names(&pool, NULL, 0);
    CHECK(slab_live == 1, "table: empty sync frees every entry");
    CHECK(locked == 0 && lock_errors == 0, "table: lock is paired");

    free(pool.data);
}


/* Only the fields the sliced sync and collect passes read. */
typedef struct {
    time_t        renew_before;
    ngx_str_t     path;
    ngx_array_t  *key_types;
    ngx_uint_t    key_type;
    ngx_array_t  *names;
    ngx_array_t  *ca_list;
} ngx_http_autocert_main_conf_t;

typedef struct {
    ngx_str_t     pqc_profile;
    ngx_array_t  *names;
} ngx_autocert_ca_entry_t;

/* The stored leaf as the scrape reads it. */
static const char  *leaf_certid;
static ngx_int_t    leaf_rc;
static time_t       leaf_na;
static unsigned     leaf_reads, pools;

static ngx_pool_t   test_pool;

ngx_pool_t *
ngx_create_pool(size_t size, ngx_log_t *log)
{
    (void) size;
    (void) log;
    pools++;
    return &test_pool;
}

void
ngx_destroy_pool(ngx_pool_t *pool)
{
    (void) pool;
    pools--;
}

static ngx_int_t
ngx_autocert_pq_snapshot_certid(ngx_str_t *root, ngx_str_t *store,
    ngx_pool_t *pool, ngx_str_t *certid, time_t *not_before,
    time_t *not_after, ngx_log_t *log)
{
    (void) root;
    (void) store;
    (void) pool;
    (void) log;
    leaf_reads++;
    certid->data = (u_char *) leaf_certid;
    certid->len = strlen(leaf_certid);
    *not_before = 100;
    *not_after = leaf_na;
    return leaf_rc;
}

/*
 * What the sliced collect pass reaches besides the store: the registry copy,
 * the leaf readers, and ngx_palloc(), whose sizes are recorded.
 */
typedef struct {
    ngx_pool_t        *pool;
    ngx_connection_t  *connection;
} ngx_http_request_t;

enum {
    NGX_HTTP_AUTOCERT_KEY_P256 = 0,
    NGX_HTTP_AUTOCERT_KEY_P384,
    NGX_HTTP_AUTOCERT_KEY_RSA2048,
    NGX_HTTP_AUTOCERT_KEY_RSA3072,
    NGX_HTTP_AUTOCERT_KEY_RSA4096
};

#define NGX_AUTOCERT_DOMAIN_SEG_MAX  288

static void                       *allocs[4];
static size_t                      alloc_sizes[4];
static ngx_uint_t                  nallocs;
static ngx_uint_t                  alloc_limit = 4;  /* then NULL */
static ngx_autocert_metrics_rt_t  *registry;
static ngx_uint_t                  registry_n;

void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    (void) pool;
    if (nallocs == alloc_limit) {
        return NULL;
    }
    alloc_sizes[nallocs] = size;
    allocs[nallocs] = malloc(size);       /* exact: ASan sees an overrun */
    return allocs[nallocs++];
}

static ngx_int_t
ngx_autocert_metrics_registry(ngx_http_request_t *r,
    ngx_http_autocert_main_conf_t *amcf, ngx_autocert_metrics_snapshot_t *s)
{
    (void) r;
    (void) amcf;
    s->rt = registry;
    s->nrt = registry_n;
    return NGX_OK;
}

static ngx_slab_pool_t *
ngx_autocert_metrics_pool(ngx_http_autocert_main_conf_t *amcf)
{
    (void) amcf;
    return NULL;
}

static void
ngx_autocert_metrics_read_cert(ngx_http_autocert_main_conf_t *amcf,
    ngx_autocert_metrics_cert_t *c, ngx_uint_t key_type, ngx_log_t *log)
{
    (void) amcf;
    (void) key_type;
    (void) log;
    c->status = NGX_AUTOCERT_METRICS_CERT_MISSING;
    c->not_after = 0;
    c->renew_at = 0;
}

static size_t
ngx_autocert_fs_segment(u_char *buf, size_t cap, ngx_str_t *name)
{
    (void) buf;
    (void) cap;
    (void) name;
    return 0;                       /* no stored PQ snapshot to read */
}

static ngx_int_t
ngx_autocert_pq_snapshot_validity(ngx_str_t *root, ngx_str_t *store,
    time_t *not_before, time_t *not_after, const void **alg,
    ngx_uint_t *proven, ngx_log_t *log)
{
    (void) root;
    (void) store;
    (void) not_before;
    (void) not_after;
    (void) alg;
    (void) proven;
    (void) log;
    return NGX_DECLINED;
}

/* Model the selected context at the callback boundary without a handshake. */
typedef struct metrics_test_ssl_s metrics_test_ssl_t;
typedef void (*ngx_autocert_info_pt)(const metrics_test_ssl_t *, int, int);

typedef struct {
    ngx_autocert_info_pt  next;
} ngx_autocert_hs_watch_t;

typedef struct {
    ngx_autocert_hs_watch_t  *watch;
    ngx_autocert_info_pt     info;
} metrics_test_ssl_ctx_t;

struct metrics_test_ssl_s {
    metrics_test_ssl_ctx_t  *ctx;
};

static const int                ngx_autocert_hs_ctx_index = 1;
static int                      info_lookups, info_calls, wrapper_calls;
static int                      info_where, info_ret;
static const metrics_test_ssl_t *info_ssl;

static void
record_info(const metrics_test_ssl_t *ssl, int where, int ret)
{
    info_calls++;
    info_ssl = ssl;
    info_where = where;
    info_ret = ret;
}

static void
ngx_autocert_hs_info(const metrics_test_ssl_t *ssl, int where, int ret)
{
    (void) ssl;
    (void) where;
    (void) ret;
    wrapper_calls++;
}

static ngx_autocert_info_pt
selected_info(metrics_test_ssl_ctx_t *ctx)
{
    info_lookups++;
    return ctx->info;
}

#define SSL metrics_test_ssl_t
#define SSL_CTX metrics_test_ssl_ctx_t
#define SSL_get_SSL_CTX(ssl) ((ssl)->ctx)
#define SSL_CTX_get_ex_data(ctx, index) ((index) == 1 ? (ctx)->watch : NULL)
#define SSL_CTX_get_info_callback(ctx) selected_info(ctx)
#include "generated_metrics_sync.inc"
#undef SSL_CTX_get_info_callback
#undef SSL_CTX_get_ex_data
#undef SSL_get_SSL_CTX
#undef SSL_CTX
#undef SSL


static void
test_handshake_forward(void)
{
    ngx_autocert_hs_watch_t   watch = { record_info };
    metrics_test_ssl_ctx_t   watched = { &watch, ngx_autocert_hs_info };
    metrics_test_ssl_ctx_t   unwatched = { NULL, record_info };
    metrics_test_ssl_t       ssl = { &watched };

    CHECK(ngx_autocert_hs_forward(&ssl, 1, 0) == &watch,
          "watched context returns its metrics watcher");
    CHECK(info_calls == 1 && info_ssl == &ssl && info_where == 1 && info_ret == 0,
          "watched context forwards the event to its saved callback");
    CHECK(info_lookups == 0 && wrapper_calls == 0,
          "watched context does not read or invoke its current callback");

    ssl.ctx = &unwatched;
    CHECK(ngx_autocert_hs_forward(&ssl, 2, -1) == NULL,
          "unwatched context returns no metrics watcher");
    CHECK(info_calls == 2 && info_ssl == &ssl && info_where == 2 && info_ret == -1,
          "unwatched context forwards the event to its current callback");

    info_calls = 0;
    unwatched.info = NULL;
    CHECK(ngx_autocert_hs_forward(&ssl, 2, -1) == NULL && info_calls == 0,
          "unwatched context with no callback has no effect");

    unwatched.info = ngx_autocert_hs_info;
    CHECK(ngx_autocert_hs_forward(&ssl, 2, -1) == NULL && info_calls == 0
          && wrapper_calls == 0,
          "unwatched context with the wrapper callback has no effect");
    info_ssl = NULL;
}


static ngx_int_t
collect_rc(ngx_http_autocert_main_conf_t *amcf,
    ngx_autocert_metrics_snapshot_t *s)
{
    ngx_log_t           log;
    ngx_connection_t    c;
    ngx_http_request_t  r;

    ngx_memzero(&log, sizeof(log));
    ngx_memzero(&c, sizeof(c));
    c.log = &log;
    r.pool = NULL;
    r.connection = &c;

    while (nallocs != 0) {
        free(allocs[--nallocs]);
    }

    return ngx_autocert_metrics_collect(&r, amcf, s);
}


static void
collect(ngx_http_autocert_main_conf_t *amcf,
    ngx_autocert_metrics_snapshot_t *s)
{
    CHECK(collect_rc(amcf, s) == NGX_OK, "collect: ok");
}


static void
test_collect_size(void)
{
    static ngx_str_t                  many[1500];
    ngx_str_t                         one[1] = { ngx_string("a.example") };
    ngx_str_t                         two[2] = { ngx_string("a.example"),
                                                 ngx_string("b.example") };
    ngx_uint_t                        kts[2] = { NGX_HTTP_AUTOCERT_KEY_P256,
                                            NGX_HTTP_AUTOCERT_KEY_RSA2048 };
    ngx_uint_t                        i;
    ngx_array_t                       names, types, cas;
    ngx_autocert_ca_entry_t           ca;
    ngx_autocert_metrics_rt_t         rt;
    ngx_autocert_metrics_snapshot_t   s;
    ngx_http_autocert_main_conf_t     amcf;
    char                             *body;
    size_t                            len;
    size_t                            sz = sizeof(ngx_autocert_metrics_cert_t);

    ngx_memzero(&amcf, sizeof(amcf));
    ngx_memzero(&names, sizeof(names));
    ngx_memzero(&types, sizeof(types));
    ngx_memzero(&cas, sizeof(cas));
    ngx_memzero(&ca, sizeof(ca));
    ngx_memzero(&rt, sizeof(rt));
    registry = NULL;
    registry_n = 0;

    /* Nothing configured, nothing registered: no certificate array. */
    collect(&amcf, &s);
    CHECK(nallocs == 0 && s.ncerts == 0 && s.omitted == 0,
          "collect: zero names allocate no certificate array");
    body = render(&s, &len);
    CHECK(body != NULL
          && strstr(body, "autocert_metrics_names_omitted 0\n") != NULL,
          "collect: zero names render");
    free(body);

    names.elts = one;
    names.nelts = 1;
    amcf.names = &names;
    collect(&amcf, &s);
    CHECK(nallocs == 1 && alloc_sizes[0] == sz,
          "collect: one name and key type take one slot");
    CHECK(s.ncerts == 1 && s.omitted == 0, "collect: one certificate entry");
    body = render(&s, &len);
    CHECK(body != NULL && strstr(body, "a.example") != NULL,
          "collect: one name renders");
    free(body);

    /* Two names, two key types, one runtime name, PQ for both names. */
    names.elts = two;
    names.nelts = 2;
    types.elts = kts;
    types.nelts = 2;
    amcf.key_types = &types;
    rt.name = (ngx_str_t) ngx_string("r.example");
    rt.available = 1;
    registry = &rt;
    registry_n = 1;
    ca.pqc_profile = (ngx_str_t) ngx_string("mldsa65");
    ca.names = &names;
    cas.elts = &ca;
    cas.nelts = 1;
    amcf.ca_list = &cas;
    collect(&amcf, &s);
    CHECK(nallocs == 2 && alloc_sizes[0] == 5 * sz,
          "collect: names by key types plus runtime names");
    CHECK(alloc_sizes[1] == (NGX_AUTOCERT_METRICS_ENTRIES_MAX - 5)
                            * sizeof(ngx_autocert_metrics_pq_t),
          "collect: PQ array keeps the rest of the shared cap");
    CHECK(s.ncerts == 5 && s.npq == 2 && s.omitted == 0,
          "collect: mixed PQ entries");
    body = render(&s, &len);
    CHECK(body != NULL && strstr(body, "r.example") != NULL
          && strstr(body, "b.example") != NULL, "collect: mixed PQ renders");
    free(body);

    /* The certificate array is refused: an error, and nothing written. */
    alloc_limit = 0;
    CHECK(collect_rc(&amcf, &s) == NGX_ERROR,
          "collect: a refused certificate array is an error");
    CHECK(nallocs == 0 && s.certs == NULL && s.ncerts == 0
          && s.pq == NULL && s.npq == 0 && s.omitted == 0,
          "collect: a refused certificate array leaves nothing");
    alloc_limit = 4;

    /* Over the limit: the array and the omission count stop at the cap. */
    for (i = 0; i < 1500; i++) {
        many[i] = (ngx_str_t) ngx_string("m.example");
    }
    names.elts = many;
    names.nelts = 1500;
    amcf.ca_list = NULL;
    collect(&amcf, &s);
    CHECK(nallocs == 1
          && alloc_sizes[0] == NGX_AUTOCERT_METRICS_ENTRIES_MAX * sz,
          "collect: over-limit saturates at the cap");
    CHECK(s.ncerts == NGX_AUTOCERT_METRICS_ENTRIES_MAX
          && s.omitted == 3001 - NGX_AUTOCERT_METRICS_ENTRIES_MAX,
          "collect: over-limit entries are counted as omitted");

    /* Literal numbers: a raised limit must fail here. */
    body = render(&s, &len);
    CHECK(body != NULL, "collect: over-limit renders");
    if (body != NULL) {
        const char  *p;
        ngx_uint_t   n = 0;

        for (p = body;
             (p = strstr(p, "\nautocert_certificate_status{")) != NULL;
             p++)
        {
            n++;
        }
        CHECK(n == 2048, "collect: over-limit output is bounded");
        CHECK(strstr(body, "\nautocert_metrics_names_omitted 953\n") != NULL,
              "collect: over-limit output reports the omission");
    }
    free(body);

    while (nallocs != 0) {
        free(allocs[--nallocs]);
    }
}


static uint64_t
scraped_certid(time_t ari_end)
{
    ngx_autocert_metrics_pq_t  pq;
    ngx_str_t                  root, seg;
    ngx_log_t                  log;

    ngx_memzero(&pq, sizeof(pq));
    ngx_str_null(&root);
    ngx_str_null(&seg);
    pq.not_before = 100;
    pq.not_after = 900;
    pq.order.ari_nb = 100;
    pq.order.ari_na = 900;
    pq.order.ari_end = ari_end;
    ngx_autocert_metrics_pq_certid(&root, &seg, &pq, &log);

    return pq.certid;
}


static void
test_pq_certid(void)
{
    ngx_str_t  a = ngx_string("key.serialA");

    leaf_certid = "key.serialA";
    leaf_rc = NGX_OK;
    leaf_na = 900;
    CHECK(scraped_certid(2000) == ngx_autocert_metrics_certid_hash(&a),
          "certid: the stored leaf is identified");
    CHECK(scraped_certid(0) == 0 && leaf_reads == 1,
          "certid: no window, no read");
    leaf_certid = "key.serialB";
    CHECK(scraped_certid(2000) != ngx_autocert_metrics_certid_hash(&a),
          "certid: a replacement leaf differs");
    leaf_na = 901;
    CHECK(scraped_certid(2000) == 0, "certid: a leaf replaced mid scrape");
    leaf_na = 900;
    leaf_rc = NGX_DECLINED;
    CHECK(scraped_certid(2000) == 0, "certid: an unreadable CertID");
    CHECK(pools == 0, "certid: every pool is destroyed");
}


static void
test_sync_pass_full_zone(void)
{
    ngx_str_t                      names[2], pq_name;
    ngx_array_t                    cfg, pq_names, cas;
    ngx_slab_pool_t                pool;
    ngx_autocert_ca_entry_t        ca;
    ngx_autocert_metrics_order_t   o;
    ngx_http_autocert_main_conf_t  amcf;

    memset(&pool, 0, sizeof(pool));
    memset(&amcf, 0, sizeof(amcf));
    memset(&cfg, 0, sizeof(cfg));
    memset(&pq_names, 0, sizeof(pq_names));
    memset(&cas, 0, sizeof(cas));
    memset(&ca, 0, sizeof(ca));

    CHECK(ngx_autocert_metrics_table_init(&pool) == NGX_OK, "pass: init");

    ngx_str_set(&names[0], "a-much-longer-name-that-does-not-fit.example.test");
    ngx_str_set(&names[1], "b.test");
    ngx_str_set(&pq_name, "p.test");

    cfg.elts = names;
    cfg.nelts = 2;
    pq_names.elts = &pq_name;
    pq_names.nelts = 1;
    ngx_str_set(&ca.pqc_profile, "mldsa");
    ca.names = &pq_names;
    cas.elts = &ca;
    cas.nelts = 1;
    amcf.names = &cfg;
    amcf.ca_list = &cas;

    /* Room for the short names only. */
    slab_max = offsetof(ngx_autocert_metrics_node_t, name) + names[1].len;

    CHECK(ngx_autocert_metrics_sync_pass(&amcf, &pool, 1) == NGX_ERROR,
          "pass: full zone reported");
    ngx_autocert_metrics_lookup(&pool, &names[0], 0, &o);
    CHECK(!o.known, "pass: the name that does not fit has no entry");
    ngx_autocert_metrics_lookup(&pool, &names[1], 0, &o);
    CHECK(o.known, "pass: a later shorter name is still added");
    ngx_autocert_metrics_lookup(&pool, &pq_name, NGX_AUTOCERT_METRICS_KEY_PQ,
                                &o);
    CHECK(o.known, "pass: the PQ names are still added");

    slab_max = (size_t) -1;
    ngx_autocert_metrics_sync_begin(&pool);
    ngx_autocert_metrics_sync_sweep(&pool);
    free(pool.data);
}


static void
test_order_families(void)
{
    char                             *b;
    size_t                            len;
    ngx_autocert_metrics_pq_t         pq[2];
    ngx_autocert_metrics_cert_t       c[2];
    ngx_autocert_metrics_snapshot_t   s;

    memset(&s, 0, sizeof(s));
    memset(c, 0, sizeof(c));
    memset(pq, 0, sizeof(pq));

    ngx_str_set(&c[0].name, "a.example.test");
    ngx_str_set(&c[0].key_type, "p384");
    ngx_str_set(&c[1].name, "rt.example.test");
    ngx_str_set(&c[1].key_type, "p384");
    ngx_str_set(&pq[0].name, "a.example.test");
    ngx_str_set(&pq[1].name, "b.example.test");
    s.certs = c;
    s.ncerts = 2;
    s.pq = pq;
    s.npq = 2;

    b = render(&s, &len);
    CHECK(b != NULL && check_exposition(b, len) > 0
          && strstr(b, "orders_total") == NULL
          && strstr(b, "last_order") == NULL
          && strstr(b, "renewal_window") == NULL,
          "orders: no entry, no family");
    free(b);

    c[0].order.known = 1;
    pq[0].order.known = 1;

    b = render(&s, &len);
    CHECK(b != NULL && check_exposition(b, len) > 0,
          "orders: strict reader accepts zero counters");
    if (b == NULL) {
        return;
    }
    CHECK(strstr(b, "# TYPE autocert_orders_total counter\n") != NULL
          && strstr(b, "autocert_orders_total{name=\"a.example.test\","
                       "key_type=\"p384\",result=\"success\"} 0\n") != NULL
          && strstr(b, "autocert_orders_total{name=\"a.example.test\","
                       "key_type=\"p384\",result=\"failure\"} 0\n") != NULL,
          "orders: known name starts at 0");
    CHECK(strstr(b, "orders_total{name=\"rt.example.test\"") == NULL
          && strstr(b, "orders_total{name=\"b.example.test\"") == NULL,
          "orders: unknown entries left out");
    CHECK(strstr(b, "last_order") == NULL
          && strstr(b, "renewal_window") == NULL,
          "orders: no timestamp before the first order");
    free(b);

    c[0].order.success = 3;
    c[0].order.failure = 4;
    c[0].order.last_order = 1700000000;
    pq[0].order.declined = 5;
    pq[0].order.last_order = 1700000001;
    pq[0].order.ari_start = 1700000002;
    pq[0].order.ari_end = 1700000003;
    pq[0].order.ari_nb = 1690000000;
    pq[0].order.ari_na = 1710000000;
    pq[0].order.ari_id = 77;
    pq[0].certid = 77;
    pq[0].status = NGX_AUTOCERT_METRICS_PQ_VALID;
    pq[0].not_before = 1690000000;
    pq[0].not_after = 1710000000;

    b = render(&s, &len);
    CHECK(b != NULL && check_exposition(b, len) > 0,
          "orders: strict reader accepts all families");
    if (b == NULL) {
        return;
    }
    CHECK(strstr(b, "result=\"success\"} 3\n") != NULL
          && strstr(b, "result=\"failure\"} 4\n") != NULL
          && strstr(b, "autocert_last_order_timestamp_seconds{name=\"a.example."
                       "test\",key_type=\"p384\"} 1700000000\n") != NULL,
          "orders: classical values");
    CHECK(strstr(b, "autocert_pq_orders_total{name=\"a.example.test\","
                    "result=\"declined\"} 5\n") != NULL
          && strstr(b, "autocert_pq_last_order_timestamp_seconds{name=\"a."
                       "example.test\"} 1700000001\n") != NULL
          && strstr(b, "autocert_pq_renewal_window_start_timestamp_seconds{"
                       "name=\"a.example.test\"} 1700000002\n") != NULL
          && strstr(b, "autocert_pq_renewal_window_end_timestamp_seconds{"
                       "name=\"a.example.test\"} 1700000003\n") != NULL,
          "orders: PQ values");
    free(b);

    /* The window is for one leaf; any other snapshot hides it. */
    pq[0].not_after++;
    b = render(&s, &len);
    CHECK(b != NULL && check_exposition(b, len) > 0
          && strstr(b, "renewal_window") == NULL,
          "window: another notAfter gives no sample");
    free(b);
    pq[0].not_after--;

    pq[0].not_before++;
    b = render(&s, &len);
    CHECK(b != NULL && strstr(b, "renewal_window") == NULL,
          "window: another notBefore gives no sample");
    free(b);
    pq[0].not_before--;

    /* A replacement leaf with the same dates. */
    pq[0].certid = 78;
    b = render(&s, &len);
    CHECK(b != NULL && strstr(b, "renewal_window") == NULL,
          "window: another leaf with equal dates gives no sample");
    free(b);

    pq[0].certid = 0;
    pq[0].order.ari_id = 0;
    b = render(&s, &len);
    CHECK(b != NULL && strstr(b, "renewal_window") == NULL,
          "window: no CertID gives no sample");
    free(b);
    pq[0].certid = 77;
    pq[0].order.ari_id = 77;

    pq[0].status = NGX_AUTOCERT_METRICS_PQ_UNUSABLE;
    b = render(&s, &len);
    CHECK(b != NULL && strstr(b, "renewal_window") == NULL,
          "window: unusable snapshot gives no sample");
    free(b);

    pq[0].status = NGX_AUTOCERT_METRICS_PQ_ERROR;
    b = render(&s, &len);
    CHECK(b != NULL && strstr(b, "renewal_window") == NULL,
          "window: unreadable snapshot gives no sample");
    free(b);

    pq[0].status = NGX_AUTOCERT_METRICS_PQ_VALID;
    b = render(&s, &len);
    CHECK(b != NULL
          && strstr(b, "autocert_pq_renewal_window_start_timestamp_seconds{")
             != NULL
          && strstr(b, "autocert_pq_renewal_window_end_timestamp_seconds{")
             != NULL,
          "window: the same validity gives both samples");
    free(b);
}


static void
test_pqc_names(void)
{
    static const struct {
        ngx_uint_t   value;
        const char  *name;
    } modes[] = {
        { NGX_AUTOCERT_PQC_AUTO, "auto" },
        { NGX_AUTOCERT_PQC_OFF, "off" },
        { NGX_AUTOCERT_PQC_REQUIRE, "require" },
        { NGX_AUTOCERT_PQC_HYBRID, "hybrid" }
    }, reasons[] = {
        { NGX_AUTOCERT_PQC_DISABLED, "disabled" },
        { NGX_AUTOCERT_PQC_NO_TLS_CONTEXT, "no-tls-context" },
        { NGX_AUTOCERT_PQC_OPERATOR_GROUPS, "operator-groups" },
        { NGX_AUTOCERT_PQC_TLS13_DISABLED, "tls13-disabled" },
        { NGX_AUTOCERT_PQC_NO_ALGORITHMS, "backend-algorithms-unavailable" },
        { NGX_AUTOCERT_PQC_NO_EARLY_SNI, "early-sni-hook-unavailable" },
        { NGX_AUTOCERT_PQC_CUSTOM_CA, "custom-ca-unqualified" },
        { NGX_AUTOCERT_PQC_CLASSIC_PROFILE, "classic-profile" },
        { NGX_AUTOCERT_PQC_NOT_IMPLEMENTED, "not-implemented" },
        { NGX_AUTOCERT_PQC_ORDER_CONFIGURED, "pq-order-configured" },
        { NGX_AUTOCERT_PQC_HYBRID_GROUPS, "hybrid-groups-configured" },
        { NGX_AUTOCERT_PQC_OPENSSL_CONF_GROUPS, "openssl-conf-groups" },
        { NGX_AUTOCERT_PQC_REQUIRE_GROUPS, "require-groups-enforced" },
        { NGX_AUTOCERT_PQC_NO_THREADS, "no-threads" }
    };

    ngx_uint_t  i, ok;

    for (ok = 1, i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        ok &= strcmp(ngx_autocert_pqc_mode_name(
                         ngx_autocert_pqc_mode_index(modes[i].value)),
                     modes[i].name) == 0;
    }
    CHECK(ok, "pqc: every mode has its own name");
    CHECK(strcmp(ngx_autocert_pqc_mode_name(
                     ngx_autocert_pqc_mode_index(3)), "other") == 0,
          "pqc: an unknown mode is other");

    CHECK(sizeof(reasons) / sizeof(reasons[0]) == NGX_AUTOCERT_PQC_NREASONS,
          "pqc: every status is listed");
    for (ok = 1, i = 0; i < sizeof(reasons) / sizeof(reasons[0]); i++) {
        ok &= strcmp(ngx_autocert_pqc_reason_name(reasons[i].value),
                     reasons[i].name) == 0;
    }
    CHECK(ok, "pqc: every status has its own name");
    CHECK(strcmp(ngx_autocert_pqc_reason_name(NGX_AUTOCERT_PQC_NREASONS),
                 "other") == 0, "pqc: an unknown status is other");

    CHECK(ngx_autocert_hs_group("X25519MLKEM768") == NGX_AUTOCERT_HS_HYBRID
          && ngx_autocert_hs_group("SecP384r1MLKEM1024")
             == NGX_AUTOCERT_HS_HYBRID
          && ngx_autocert_hs_group("MLKEM768") == NGX_AUTOCERT_HS_PQ
          && ngx_autocert_hs_group("x25519") == NGX_AUTOCERT_HS_CLASSICAL
          && ngx_autocert_hs_group("secp256r1") == NGX_AUTOCERT_HS_CLASSICAL,
          "pqc: group classes");
    CHECK(ngx_autocert_hs_group(NULL) == NGX_AUTOCERT_HS_GROUP_OTHER
          && ngx_autocert_hs_group("client-made-up")
             == NGX_AUTOCERT_HS_GROUP_OTHER
          && ngx_autocert_hs_group("x25519x") == NGX_AUTOCERT_HS_GROUP_OTHER,
          "pqc: unknown groups are other");
    CHECK(ngx_autocert_hs_auth(EVP_PKEY_EC) == NGX_AUTOCERT_HS_ECDSA
          && ngx_autocert_hs_auth(EVP_PKEY_RSA) == NGX_AUTOCERT_HS_RSA
          && ngx_autocert_hs_auth(EVP_PKEY_RSA_PSS) == NGX_AUTOCERT_HS_RSA
          && ngx_autocert_hs_auth(NID_undef) == NGX_AUTOCERT_HS_AUTH_OTHER
          && ngx_autocert_hs_auth(EVP_PKEY_ED25519)
             == NGX_AUTOCERT_HS_AUTH_OTHER, "pqc: authentication classes");
#ifdef NID_ML_DSA_65
    CHECK(ngx_autocert_hs_auth(NID_ML_DSA_65) == NGX_AUTOCERT_HS_MLDSA,
          "pqc: ML-DSA authentication");
#endif
}


static void
test_pqc_ca_status(void)
{
    CHECK(NGX_AUTOCERT_PQC_ORDER_CONFIGURED == NGX_AUTOCERT_PQC_REASON_ORDER
          && NGX_AUTOCERT_PQC_OFF == 2 && NGX_AUTOCERT_PQC_REQUIRE == 4,
          "pqc: classification constants match enums");
    CHECK(ngx_autocert_pqc_ca_status(1, NGX_AUTOCERT_PQC_AUTO,
              NGX_AUTOCERT_PQC_ORDER_CONFIGURED)
          == NGX_AUTOCERT_PQC_ORDER_CONFIGURED, "pqc: CA group orders PQ");
    CHECK(ngx_autocert_pqc_ca_status(1, NGX_AUTOCERT_PQC_REQUIRE,
              NGX_AUTOCERT_PQC_ORDER_CONFIGURED)
          == NGX_AUTOCERT_PQC_ORDER_CONFIGURED, "pqc: require group orders PQ");
    CHECK(strcmp(ngx_autocert_pqc_ca_name(ngx_autocert_pqc_ca_status(0,
              NGX_AUTOCERT_PQC_REQUIRE, NGX_AUTOCERT_PQC_ORDER_CONFIGURED)),
              "strict-policy-refused") == 0, "pqc: strict policy refused");
    CHECK(ngx_autocert_pqc_ca_status(0, NGX_AUTOCERT_PQC_REQUIRE,
              NGX_AUTOCERT_PQC_CUSTOM_CA) == NGX_AUTOCERT_PQC_CUSTOM_CA,
          "pqc: unqualified require CA retains reason");
    CHECK(ngx_autocert_pqc_ca_status(0, NGX_AUTOCERT_PQC_OFF, 0)
          == NGX_AUTOCERT_PQC_DISABLED, "pqc: CA group all off");
    CHECK(ngx_autocert_pqc_ca_status(0,
              NGX_AUTOCERT_PQC_AUTO | NGX_AUTOCERT_PQC_OFF,
              NGX_AUTOCERT_PQC_ORDER_CONFIGURED) == NGX_AUTOCERT_PQC_CA_MIXED,
          "pqc: a mixed CA group orders no PQ");
    CHECK(ngx_autocert_pqc_ca_status(0, NGX_AUTOCERT_PQC_AUTO,
              NGX_AUTOCERT_PQC_NO_ALGORITHMS)
          == NGX_AUTOCERT_PQC_NO_ALGORITHMS, "pqc: unsupported provider");

}


/*
 * What an operator tells apart from the existing series: an ML-DSA order still
 * running (nothing counted), one that failed (a suspicious CA answer is a
 * failure), one the CA declined, and a certificate that was stored but has
 * gone stale (valid, its notAfter in the past).
 */
static void
test_pqc_states(void)
{
    char                             *b;
    size_t                            len, i;
    ngx_autocert_metrics_pq_t         pq[4];
    ngx_autocert_metrics_cert_t       c[1];
    ngx_autocert_metrics_snapshot_t   s;
    static const char *const          want[] = {
        "autocert_pq_orders_total{name=\"run.test\",result=\"success\"} 0\n",
        "autocert_pq_orders_total{name=\"run.test\",result=\"failure\"} 0\n",
        "autocert_pq_orders_total{name=\"run.test\",result=\"declined\"} 0\n",
        "autocert_pq_orders_total{name=\"bad.test\",result=\"failure\"} 1\n",
        "autocert_pq_orders_total{name=\"bad.test\",result=\"declined\"} 0\n",
        "autocert_pq_orders_total{name=\"no.test\",result=\"failure\"} 0\n",
        "autocert_pq_orders_total{name=\"no.test\",result=\"declined\"} 1\n",
        "autocert_pq_last_order_timestamp_seconds{name=\"bad.test\"} 1700\n",
        "autocert_pq_certificate_status{name=\"run.test\","
            "status=\"unusable\"} 1\n",
        "autocert_pq_certificate_status{name=\"old.test\","
            "status=\"valid\"} 1\n",
        "autocert_pq_certificate_expiry_timestamp_seconds{name=\"old.test\"}"
            " 1000\n",
        "autocert_certificate_expiry_timestamp_seconds{name=\"old.test\","
            "key_type=\"p384\"} 2000000000\n"
    };

    memset(&s, 0, sizeof(s));
    memset(c, 0, sizeof(c));
    memset(pq, 0, sizeof(pq));

    ngx_str_set(&pq[0].name, "run.test");
    ngx_str_set(&pq[1].name, "bad.test");
    ngx_str_set(&pq[2].name, "no.test");
    ngx_str_set(&pq[3].name, "old.test");
    for (i = 0; i < 3; i++) {
        pq[i].status = NGX_AUTOCERT_METRICS_PQ_UNUSABLE;
        pq[i].order.known = 1;
    }
    pq[1].order.failure = 1;
    pq[1].order.last_order = 1700;
    pq[2].order.declined = 1;
    pq[2].order.last_order = 1800;
    pq[3].status = NGX_AUTOCERT_METRICS_PQ_VALID;
    pq[3].not_after = 1000;

    /* The fresh classical leaf of the stale name does not hide it. */
    ngx_str_set(&c[0].name, "old.test");
    ngx_str_set(&c[0].key_type, "p384");
    c[0].status = NGX_AUTOCERT_METRICS_CERT_VALID;
    c[0].not_after = (time_t) 2000000000;

    s.pq = pq;
    s.npq = 4;
    s.certs = c;
    s.ncerts = 1;

    b = render(&s, &len);
    CHECK(b != NULL && check_exposition(b, len) > 0, "pqc states: renders");
    if (b == NULL) {
        return;
    }

    for (i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        CHECK(strstr(b, want[i]) != NULL, want[i]);
    }
    CHECK(strstr(b, "last_order_timestamp_seconds{name=\"run.test\"") == NULL,
          "pqc states: a running order has finished nothing");
    free(b);
}


/*
 * Every label of the whole response: "name" carries a configured name, every
 * other label a value from its fixed list. So no secret, no SNI value and no
 * CA or client text can become a label.
 */
static void
test_label_values(void)
{
    static const struct {
        const char  *label;
        const char  *values;        /* space separated and space delimited */
    } fixed[] = {
        { "name", " a.test rt.test " },
        { "key_type", " p384 " },
        { "source", " config runtime " },
        { "status", " valid missing invalid error unusable " },
        { "result", " success failure declined " },
        { "state", " unknown requested pending issued failed denied " },
        { "mode", " auto off require hybrid " },
        { "key_exchange", " disabled no-tls-context operator-groups "
          "tls13-disabled backend-algorithms-unavailable "
          "early-sni-hook-unavailable custom-ca-unqualified classic-profile "
          "not-implemented pq-order-configured hybrid-groups-configured "
          "openssl-conf-groups require-groups-enforced no-threads " },
        { "certificates", " disabled no-tls-context operator-groups "
          "tls13-disabled backend-algorithms-unavailable "
          "early-sni-hook-unavailable custom-ca-unqualified classic-profile "
          "not-implemented pq-order-configured hybrid-groups-configured "
          "openssl-conf-groups require-groups-enforced no-threads "
          "mixed-server-modes strict-policy-refused " },
        { "group", " hybrid pq classical other " },
        { "authentication", " mldsa ecdsa rsa resumed other " },
        { "variant", " unknown none classical standalone alternate-1 alternate-2 " }
    };

    char                             *b, *p, *q, *eol, label[32], value[100];
    int                               used;
    size_t                            len, i, j, seen[sizeof(fixed) / sizeof(fixed[0])];
    ngx_uint_t                        bad;
    ngx_autocert_metrics_cert_t       c[2];
    ngx_autocert_metrics_pq_t         pq[1];
    ngx_autocert_metrics_rt_t         rt[1];
    ngx_autocert_metrics_snapshot_t   s;

    memset(&s, 0, sizeof(s));
    memset(c, 0, sizeof(c));
    memset(pq, 0, sizeof(pq));
    memset(rt, 0, sizeof(rt));
    memset(seen, 0, sizeof(seen));

    ngx_str_set(&c[0].name, "a.test");
    ngx_str_set(&c[0].key_type, "p384");
    c[0].status = NGX_AUTOCERT_METRICS_CERT_VALID;
    c[0].order.known = 1;
    c[0].order.last_order = 1;
    c[1] = c[0];
    ngx_str_set(&c[1].name, "rt.test");
    c[1].runtime = 1;
    c[1].status = 99;               /* out of range stays in the list */
    ngx_str_set(&pq[0].name, "a.test");
    pq[0].order.known = 1;
    pq[0].order.last_order = 1;
    ngx_str_set(&rt[0].name, "rt.test");
    rt[0].state = 99;
    rt[0].last_attempt = 1;
    rt[0].next_eligible = 1;

    s.certs = c;
    s.ncerts = 2;
    s.pq = pq;
    s.npq = 1;
    s.rt = rt;
    s.nrt = 1;
    s.rt_active = 1;
    s.hs_active = 1;
    s.hs_certs_active = 1;
    for (i = 0; i < NGX_AUTOCERT_PQC_NMODES; i++) {
        for (j = 0; j < NGX_AUTOCERT_PQC_NREASONS; j++) {
            s.pqc_servers[i][j] = 1;
        }
    }
    for (i = 0; i < NGX_AUTOCERT_PQC_NCA; i++) {
        s.pqc_ca[i] = 1;
    }

    b = render(&s, &len);
    CHECK(b != NULL, "labels: renders");
    if (b == NULL) {
        return;
    }

    bad = 0;
    for (p = b; *p != '\0'; p = eol + 1) {
        eol = strchr(p, '\n');
        if (eol == NULL) {
            bad = 1;
            break;
        }
        q = memchr(p, '{', eol - p);
        if (*p == '#' || q == NULL) {
            continue;
        }
        while (*q == '{' || *q == ',') {
            /* %n is reached only past the closing quote. */
            used = 0;
            if (sscanf(q + 1, "%31[a-z_]=\"%95[^\"]\"%n", label + 0,
                       value + 1, &used) != 2
                || used == 0 || q + 1 + used >= eol)
            {
                bad = 1;
                break;
            }
            value[0] = ' ';
            strcat(value, " ");
            for (i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++) {
                if (strcmp(label, fixed[i].label) == 0) {
                    break;
                }
            }
            /* One word only: two listed neighbours are no listed value. */
            if (i == sizeof(fixed) / sizeof(fixed[0])
                || strchr(value + 1, ' ') != value + strlen(value) - 1
                || strstr(fixed[i].values, value) == NULL)
            {
                fprintf(stderr, "      label %s=%s\n", label, value);
                bad = 1;
            } else {
                seen[i]++;
            }
            q += 1 + used;
        }
        if (*q != '}') {
            bad = 1;
        }
    }
    CHECK(!bad, "labels: every value comes from its fixed list or the names");

    for (i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++) {
        CHECK(seen[i] != 0, fixed[i].label);
    }
    free(b);
}


static void
test_pqc_render(void)
{
    char                             *b;
    size_t                            len;
    ngx_uint_t                        i, j;
    ngx_autocert_metrics_snapshot_t   s;

    memset(&s, 0, sizeof(s));
    s.pqc_servers[0][NGX_AUTOCERT_PQC_HYBRID_GROUPS] = 2;
    s.pqc_servers[1][NGX_AUTOCERT_PQC_DISABLED] = 1;
    s.pqc_ca[NGX_AUTOCERT_PQC_CA_MIXED] = 1;
    s.pqc_ca[ngx_autocert_pqc_ca_status(0, NGX_AUTOCERT_PQC_REQUIRE,
             NGX_AUTOCERT_PQC_ORDER_CONFIGURED)] = 1;
    s.hs_active = 1;
    s.hs[NGX_AUTOCERT_HS_CLASSICAL][NGX_AUTOCERT_HS_ECDSA] = 7;
    s.hs[NGX_AUTOCERT_HS_HYBRID][NGX_AUTOCERT_HS_MLDSA] = 3;
    s.hs_certs_active = 1;
    s.hs_certs[NGX_AUTOCERT_HS_CERT_STANDALONE] = 2;
    s.hs_certs[NGX_AUTOCERT_HS_CERT_ALTERNATE_1] = 1;
    s.hs_certs[NGX_AUTOCERT_HS_CERT_NONE] = 4;
    s.hs_certs[NGX_AUTOCERT_HS_CERT_UNKNOWN] = 5;

    b = render(&s, &len);
    CHECK(b != NULL, "pqc: measure == write");
    if (b == NULL) {
        return;
    }

    CHECK(check_exposition(b, len)
          == 2 + 2 + 2 + NGX_AUTOCERT_HS_NGROUPS * NGX_AUTOCERT_HS_NAUTHS
             + NGX_AUTOCERT_HS_NCERTS,
          "pqc: strict exposition, a fixed series count");
    CHECK(strstr(b, "autocert_pqc_servers{mode=\"auto\","
                 "key_exchange=\"hybrid-groups-configured\"} 2\n") != NULL,
          "pqc: servers by mode and key exchange");
    CHECK(strstr(b, "autocert_pqc_servers{mode=\"off\","
                 "key_exchange=\"disabled\"} 1\n") != NULL,
          "pqc: off servers told apart");
    CHECK(strstr(b, "autocert_pqc_ca_groups{certificates="
                 "\"mixed-server-modes\"} 1\n") != NULL,
          "pqc: CA group status");
    CHECK(strstr(b, "autocert_pqc_ca_groups{certificates="
                 "\"strict-policy-refused\"} 1\n") != NULL,
          "pqc: strict policy refusal label");
    CHECK(strstr(b, "autocert_tls_handshakes_total{group=\"classical\","
                 "authentication=\"ecdsa\"} 7\n") != NULL,
          "pqc: classical fallback handshakes");
    CHECK(strstr(b, "autocert_tls_handshakes_total{group=\"hybrid\","
                 "authentication=\"mldsa\"} 3\n") != NULL,
          "pqc: hybrid ML-DSA handshakes");
    CHECK(strstr(b, "autocert_tls_handshakes_total{group=\"hybrid\","
                 "authentication=\"ecdsa\"} 0\n") != NULL,
          "pqc: hybrid exchange is not ML-DSA authentication");
    CHECK(strstr(b, "autocert_tls_certificate_variants_total{variant=\"standalone\"} 2\n")
          != NULL, "pqc: distinct standalone variant");
    CHECK(strstr(b, "autocert_tls_certificate_variants_total{variant=\"alternate-1\"} 1\n")
          != NULL, "pqc: distinct selected alternate variant");
    CHECK(strstr(b, "autocert_tls_certificate_variants_total{variant=\"alternate-2\"} 0\n")
          != NULL, "pqc: unused alternate variant starts at zero");
    CHECK(strstr(b, "autocert_tls_certificate_variants_total{variant=\"none\"} 4\n")
          != NULL, "pqc: resumption sends no fresh certificate");
    CHECK(strstr(b, "autocert_tls_certificate_variants_total{variant=\"unknown\"} 5\n")
          != NULL, "pqc: unknown variant is distinct from resumption");
    free(b);

    /* A library that cannot name the group counts nothing. */
    s.hs_active = 0;
    b = render(&s, &len);
    CHECK(b != NULL && strstr(b, "autocert_tls_handshakes") == NULL,
          "pqc: unsupported provider has no handshake series");
    CHECK(b != NULL && strstr(b, "autocert_tls_certificate_variants") == NULL,
          "pqc: unsupported provider has no variant series");
    free(b);

    /* Every cell at once stays strict text. */
    for (i = 0; i < NGX_AUTOCERT_PQC_NMODES; i++) {
        for (j = 0; j < NGX_AUTOCERT_PQC_NREASONS; j++) {
            s.pqc_servers[i][j] = 1;
        }
    }
    for (i = 0; i < NGX_AUTOCERT_PQC_NCA; i++) {
        s.pqc_ca[i] = 1;
    }
    b = render(&s, &len);
    CHECK(b != NULL && check_exposition(b, len)
          == 2 + NGX_AUTOCERT_PQC_NMODES * NGX_AUTOCERT_PQC_NREASONS
             + NGX_AUTOCERT_PQC_NCA && strstr(b, "other") == NULL,
          "pqc: every enum value renders");
    free(b);
}


int
main(void)
{
    test_empty();
    test_odd_characters();
    test_many();
    test_omitted_families();
    test_overflow();
    test_boundaries();
    test_order_table();
    test_sync_pass_full_zone();
    test_order_families();
    test_handshake_forward();
    test_pq_certid();
    test_collect_size();
    test_pqc_names();
    test_pqc_ca_status();
    test_pqc_render();
    test_pqc_states();
    test_label_values();

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    fprintf(stderr, "all metrics formatter tests passed\n");
    return 0;
}
