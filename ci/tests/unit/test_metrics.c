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
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include "../../../src/ngx_autocert_metrics_fmt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


volatile ngx_cycle_t  *ngx_cycle;

void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...);
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{ (void) level; (void) log; (void) err; (void) fmt; }

void *ngx_pnalloc(ngx_pool_t *pool, size_t size);
void *ngx_pnalloc(ngx_pool_t *pool, size_t size)
{ (void) pool; (void) size; return NULL; }

void *ngx_alloc(size_t size, ngx_log_t *log);
void *ngx_alloc(size_t size, ngx_log_t *log)
{ (void) size; (void) log; return NULL; }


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
                if (eol - (q + 1) != 5 || strncmp(q + 1, "gauge", 5) != 0) {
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
    CHECK(samples == (int) (2 + MANY + valid + 3 + 1 + 5 + 64 + 64 + 32 + 22),
          "many: every expected sample present");

    /* 11 families in use, two header lines each. */
    lines = count_lines(b);
    CHECK(lines == (ngx_uint_t) samples + 2 * 11, "many: one TYPE per family");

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


int
main(void)
{
    test_empty();
    test_odd_characters();
    test_many();
    test_omitted_families();
    test_overflow();
    test_boundaries();

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }

    fprintf(stderr, "all metrics formatter tests passed\n");
    return 0;
}
