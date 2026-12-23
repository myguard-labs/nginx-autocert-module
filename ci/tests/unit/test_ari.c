/*
 * Unit tests for ngx_autocert_ari.h -- the RFC 9773 CertID encoder, the
 * strict RFC 3339 parser, the suggestedWindow validator, the deterministic
 * pick and the Retry-After clamp (PQC-11c). Links the JSON TU and nginx's
 * pool/string/time objects; no OpenSSL, no running server.
 *
 * Exit 0 = all pass; non-zero on any failure.
 */

#include <ngx_config.h>
#include <ngx_core.h>

/* Test the range edges of a 32-bit time_t: a 64-bit one is out of reach of
 * a four-digit year. */
#undef NGX_MAX_TIME_T_VALUE
#define NGX_MAX_TIME_T_VALUE  2147483647

#include "../../../src/ngx_autocert_ari.h"

#include <stdio.h>
#include <string.h>


static int          failures;
static ngx_pool_t  *pool;
static ngx_log_t    test_log;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s\n", msg);                                \
            failures++;                                                        \
        } else {                                                               \
            fprintf(stderr, "ok:   %s\n", msg);                                \
        }                                                                      \
    } while (0)

#define T0    ((time_t) 1798761600)      /* 2027-01-01T00:00:00Z */
#define DAY   86400


static unsigned int
nibble(char c)
{
    return (unsigned int) (c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
}

static size_t
unhex(const char *hex, u_char *out)
{
    size_t  n = strlen(hex) / 2, i;

    for (i = 0; i < n; i++) {
        out[i] = (u_char) (nibble(hex[2 * i]) << 4 | nibble(hex[2 * i + 1]));
    }
    return n;
}


/* certid of hex keyid and hex serial equals `want` (NULL: must return 0). */
static int
certid_is(const char *kid_hex, const char *ser_hex, size_t cap,
    const char *want)
{
    u_char  kid[128], serial[128], out[256];
    size_t  kl = unhex(kid_hex, kid), sl = unhex(ser_hex, serial), n;

    memset(out, 0xAA, sizeof(out));
    n = ngx_autocert_ari_certid(out, cap, kid, kl, serial, sl);

    if (want == NULL) {
        return n == 0;
    }
    return n == strlen(want) && memcmp(out, want, n) == 0;
}


static void
test_certid(void)
{
    u_char  kid[128], serial[128], out[256];
    size_t  n;

    memset(kid, 0, sizeof(kid));
    memset(serial, 0, sizeof(serial));

    /* RFC 9773 section 4.1 worked example. */
    CHECK(certid_is("69885B6B87464041E1B37B847BA0AE2CDE01C8D4", "0087654321",
                    128, "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"),
          "certid: RFC 9773 vector, leading 0x00 serial octet kept");

    /* The bound is the padded size: 28 + 1 + 8 = 37 (output is 35 bytes). */
    CHECK(certid_is("69885B6B87464041E1B37B847BA0AE2CDE01C8D4", "0087654321",
                    37, "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"),
          "certid: cap == padded bound succeeds");
    CHECK(certid_is("69885B6B87464041E1B37B847BA0AE2CDE01C8D4", "0087654321",
                    36, NULL), "certid: cap one below padded bound refused");
    CHECK(certid_is("69885B6B87464041E1B37B847BA0AE2CDE01C8D4", "0087654321",
                    0, NULL), "certid: cap 0 refused");

    /* Single-octet parts: base64url has no padding and no '+' '/'. */
    CHECK(certid_is("FB", "FF", 128, "-w._w"),
          "certid: 0xFB/0xFF use the url alphabet, unpadded");

    /* Empty parts. */
    n = ngx_autocert_ari_certid(out, sizeof(out), kid, 0, serial, 1);
    CHECK(n == 0, "certid: empty keyid refused");
    n = ngx_autocert_ari_certid(out, sizeof(out), kid, 1, serial, 0);
    CHECK(n == 0, "certid: empty serial refused");

    /* Limits: keyid 64 ok / 65 refused, serial 21 ok / 22 refused. */
    memset(kid, 0x11, sizeof(kid));
    memset(serial, 0x22, sizeof(serial));

    n = ngx_autocert_ari_certid(out, sizeof(out), kid, 64, serial, 21);
    CHECK(n == 86 + 1 + 28, "certid: keyid 64 + serial 21 accepted, 115 bytes");
    CHECK(n <= NGX_AUTOCERT_ARI_CERTID_MAX, "certid: max within CERTID_MAX");
    n = ngx_autocert_ari_certid(out, sizeof(out), kid, 65, serial, 21);
    CHECK(n == 0, "certid: keyid 65 refused");
    n = ngx_autocert_ari_certid(out, sizeof(out), kid, 64, serial, 22);
    CHECK(n == 0, "certid: serial 22 refused");
}


/* A hint is bound to its leaf's CertID: a successor with the same validity
 * but another serial (or key identifier) must not inherit it. */
static void
test_same_certid(void)
{
    u_char  a[NGX_AUTOCERT_ARI_CERTID_MAX], b[NGX_AUTOCERT_ARI_CERTID_MAX];
    u_char  kid[20], serial[3];
    size_t  al, bl;

    memset(kid, 0x5a, sizeof(kid));
    serial[0] = 0x01; serial[1] = 0x02; serial[2] = 0x03;
    al = ngx_autocert_ari_certid(a, sizeof(a), kid, sizeof(kid), serial, 3);
    CHECK(al != 0, "same: leaf A CertID");

    CHECK(ngx_autocert_ari_same_certid(a, al, a, al), "same: identical");
    bl = ngx_autocert_ari_certid(b, sizeof(b), kid, sizeof(kid), serial, 3);
    CHECK(ngx_autocert_ari_same_certid(a, al, b, bl),
          "same: recomputed from the same leaf");

    serial[2] = 0x04;
    bl = ngx_autocert_ari_certid(b, sizeof(b), kid, sizeof(kid), serial, 3);
    CHECK(bl == al && !ngx_autocert_ari_same_certid(a, al, b, bl),
          "same: successor serial, same length, refused");

    bl = ngx_autocert_ari_certid(b, sizeof(b), kid, sizeof(kid), serial, 2);
    CHECK(!ngx_autocert_ari_same_certid(a, al, b, bl),
          "same: shorter serial refused");
    CHECK(!ngx_autocert_ari_same_certid(a, al, a, al - 1),
          "same: prefix refused");

    serial[2] = 0x03;
    kid[19] = 0x5b;
    bl = ngx_autocert_ari_certid(b, sizeof(b), kid, sizeof(kid), serial, 3);
    CHECK(!ngx_autocert_ari_same_certid(a, al, b, bl),
          "same: other key identifier, same serial, refused");

    CHECK(!ngx_autocert_ari_same_certid(a, 0, a, 0),
          "same: empty binding matches nothing");
    CHECK(!ngx_autocert_ari_same_certid(a, 0, a, al),
          "same: empty binding vs a CertID refused");
}


static int
time_is(const char *s, time_t want)
{
    time_t    t = -1;
    uint64_t  f;

    return ngx_autocert_ari_time_parse((const u_char *) s, strlen(s), &t, &f)
               == NGX_OK && t == want;
}

static int
time_bad(const char *s)
{
    time_t    t = 12345;
    uint64_t  f;

    return ngx_autocert_ari_time_parse((const u_char *) s, strlen(s), &t, &f)
               == NGX_ERROR && t == 12345;
}

static void
test_time(void)
{
    CHECK(time_is("2027-01-01T00:00:00Z", T0), "time: Z form");
    CHECK(time_is("2027-01-01t00:00:00z", T0), "time: lowercase t and z");
    CHECK(time_is("2027-01-01T00:00:00.5Z", T0), "time: 1-digit fraction");
    CHECK(time_is("2027-01-01T00:00:00.999999999Z", T0),
          "time: 9-digit fraction truncated");
    CHECK(time_is("2027-01-01T00:00:00.1234567890Z", T0),
          "time: 10-digit fraction accepted");
    CHECK(time_is("2027-01-01T00:00:00.12345678901234Z", T0),
          "time: 14-digit fraction accepted");
    CHECK(time_bad("2027-01-01T00:00:00.123456789012345Z"),
          "time: 15-digit fraction exceeds the length cap");
    CHECK(time_bad("2027-01-01T00:00:00.1aZ"),
          "time: non-digit fraction refused");
    CHECK(time_bad("2027-01-01T00:00:00.Z"), "time: empty fraction refused");
    CHECK(time_bad("2027-01-01T00:00:00."), "time: fraction without zone");
    CHECK(time_is("2027-01-01T01:00:00+01:00", T0), "time: +01:00 offset");
    CHECK(time_is("2026-12-31T23:00:00-01:00", T0), "time: -01:00 offset");
    CHECK(time_is("2027-01-01T05:30:00+05:30", T0), "time: +05:30 offset");
    CHECK(time_is("2027-01-01T00:00:00.25+00:00", T0),
          "time: fraction plus numeric offset");
    CHECK(time_bad("2027-01-01T00:00:00+24:00"), "time: offset hour 24");
    CHECK(time_bad("2027-01-01T00:00:00+00:60"), "time: offset minute 60");
    CHECK(time_bad("2027-01-01T00:00:00+0100"), "time: offset without colon");
    CHECK(time_bad("2027-01-01T00:00:00+01:0"), "time: short offset");
    CHECK(time_bad("2027-01-01T00:00:00+0a:00"), "time: non-digit offset");
    CHECK(time_bad("2027-01-01T00:00:00 Z"), "time: space before zone");
    CHECK(time_bad("2027-01-01T00:00:00ZZ"), "time: trailing byte after Z");
    CHECK(time_bad("2027-01-01T00:00:00+01:00x"), "time: trailing after off");
    CHECK(time_bad("2027-01-01T00:00:60Z"), "time: leap second refused");
    CHECK(time_bad("2027-02-29T00:00:00Z"), "time: calendar day checked");
    CHECK(time_bad("2027-01-01 00:00:00Z"), "time: space instead of T");
    CHECK(time_bad("2027-01-01T00:00:00"), "time: length 19 refused");
    CHECK(time_bad(""), "time: empty refused");
    CHECK(time_bad("2027-01-01T00:00:00.1234567890+01:00"),
          "time: length 36 refused");
    CHECK(time_is("1970-01-01T00:00:00Z", 0), "time: epoch");
    CHECK(time_is("1970-01-01T01:00:00+01:00", 0),
          "time: epoch through a positive offset");
    CHECK(time_bad("1970-01-01T00:30:00+01:00"),
          "time: before 1970 after offset refused");
    CHECK(time_bad("1969-12-31T23:59:59Z"), "time: 1969 refused");

    /* The range applies to the UTC result, not to the wall clock. */
    CHECK(time_is("1969-12-31T23:00:00-01:00", 0),
          "time: 1969 wall clock that is the epoch in UTC");
    CHECK(time_is("1969-12-31T00:01:00-23:59", 0),
          "time: largest offset back to the epoch");
    CHECK(time_bad("1969-12-31T22:59:59-01:00"),
          "time: one second before the epoch in UTC refused");
    CHECK(time_bad("1968-12-31T23:59:59-23:59"), "time: 1968 refused");
    CHECK(time_is("2038-01-19T03:14:07Z", 2147483647), "time: time_t max");
    CHECK(time_is("2038-01-19T04:14:07+01:00", 2147483647),
          "time: wall clock past time_t max, UTC at it");
    CHECK(time_bad("2038-01-19T03:14:08Z"), "time: past time_t max refused");
    CHECK(time_bad("2038-01-19T02:14:08-01:00"),
          "time: offset takes UTC past time_t max, refused");
}


static const char *
win(const char *body_in, time_t nb, time_t na, time_t *s, time_t *e)
{
    size_t   n = strlen(body_in);
    u_char  *copy = ngx_pnalloc(pool, n + 1);

    memcpy(copy, body_in, n + 1);
    *s = *e = -7;
    return ngx_autocert_ari_window(pool, copy, n, nb, na, s, e);
}

static int
win_ok(const char *body, time_t nb, time_t na, time_t ws, time_t we)
{
    time_t  s, e;

    return win(body, nb, na, &s, &e) == NULL && s == ws && e == we;
}

static int
win_err(const char *body, time_t nb, time_t na, const char *reason)
{
    time_t  s, e;
    const char  *r = win(body, nb, na, &s, &e);

    return r != NULL && strcmp(r, reason) == 0;
}

#define W(a, b) "{\"suggestedWindow\":{\"start\":\"" a "\",\"end\":\"" b "\"}}"

static void
test_window(void)
{
    time_t  nb = T0, na = T0 + 2 * DAY;
    time_t  s, e;
    char   *big;
    size_t  n;
    const char  *r;

    CHECK(win_ok(W("2027-01-01T01:00:00Z", "2027-01-01T02:00:00Z"), nb, na,
                 T0 + 3600, T0 + 7200), "window: valid");
    CHECK(win_ok("{\"explanationURL\":\"https://x/\",\"suggestedWindow\":"
                 "{\"start\":\"2027-01-01T01:00:00Z\","
                 "\"end\":\"2027-01-01T02:00:00Z\",\"x\":1},\"y\":[1]}",
                 nb, na, T0 + 3600, T0 + 7200),
          "window: extra members ignored");
    CHECK(win_ok(W("2027-01-01T00:00:00Z", "2027-01-03T00:00:00Z"), nb, na,
                 T0, T0 + 2 * DAY),
          "window: start == not_before and end == not_after accepted");
    CHECK(win_ok(W("2027-01-01T02:00:00+01:00", "2027-01-01T03:00:00+01:00"),
                 nb, na, T0 + 3600, T0 + 7200), "window: offsets normalised");

    CHECK(win_err(W("2027-01-01T01:00:00Z", "2027-01-01T01:00:00Z"), nb, na,
                  "empty or inverted window"), "window: start == end");
    CHECK(win_err(W("2027-01-01T02:00:00Z", "2027-01-01T01:00:00Z"), nb, na,
                  "empty or inverted window"), "window: inverted");
    /* Fractions order the two ends; the stored seconds are truncated. */
    CHECK(win_ok(W("2027-01-01T01:00:00.1Z", "2027-01-01T01:00:00.9Z"), nb, na,
                 T0 + 3600, T0 + 3600), "window: inside one second");
    CHECK(win_ok(W("2027-01-01T01:00:00Z",
                   "2027-01-01T01:00:00.00000000000001Z"), nb, na, T0 + 3600, T0 + 3600),
          "window: no fraction before a 14-digit fraction");
    CHECK(win_ok(W("2027-01-01T01:00:00.09Z", "2027-01-01T02:00:00.1+01:00"),
                 nb, na, T0 + 3600, T0 + 3600),
          "window: inside one second across offsets");
    CHECK(win_err(W("2027-01-01T01:00:00.9Z", "2027-01-01T01:00:00.1Z"), nb, na,
                  "empty or inverted window"),
          "window: inverted inside one second");
    CHECK(win_err(W("2027-01-01T01:00:00.1Z", "2027-01-01T01:00:00Z"), nb, na,
                  "empty or inverted window"),
          "window: fraction on start only, same second");
    CHECK(win_err(W("2027-01-01T01:00:00.5Z", "2027-01-01T01:00:00.50Z"),
                  nb, na, "empty or inverted window"),
          "window: equal fractions of different width");
    CHECK(win_ok(W("2027-01-01T00:00:00.5Z", "2027-01-03T00:00:00.000Z"),
                 nb, na, T0, T0 + 2 * DAY),
          "window: fraction past not_before, zero fraction at not_after");
    CHECK(win_err(W("2027-01-01T01:00:00Z", "2027-01-03T00:00:00.001Z"),
                  nb, na, "window outside the certificate lifetime"),
          "window: end a fraction after not_after");
    CHECK(win_err(W("2026-12-31T23:59:59.999Z", "2027-01-01T02:00:00Z"),
                  nb, na, "window outside the certificate lifetime"),
          "window: start a fraction before not_before");
    CHECK(win_err(W("2027-01-01T01:00:00Z", "2027-01-03T00:00:01Z"), nb, na,
                  "window outside the certificate lifetime"),
          "window: end after not_after");
    CHECK(win_err(W("2026-12-31T23:59:59Z", "2027-01-01T02:00:00Z"), nb, na,
                  "window outside the certificate lifetime"),
          "window: start before not_before");
    CHECK(win_err(W("garbage", "2027-01-01T02:00:00Z"), nb, na,
                  "malformed window timestamp"), "window: garbage start");
    CHECK(win_err(W("2027-01-01T01:00:00Z", "2027-13-01T02:00:00Z"), nb, na,
                  "malformed window timestamp"), "window: bad end month");
    CHECK(win_err("{\"suggestedWindow\":{\"end\":\"2027-01-01T02:00:00Z\"}}",
                  nb, na, "missing window start or end"), "window: no start");
    CHECK(win_err("{\"suggestedWindow\":{\"start\":\"2027-01-01T02:00:00Z\"}}",
                  nb, na, "missing window start or end"), "window: no end");
    CHECK(win_err("{\"suggestedWindow\":{\"start\":1,\"end\":2}}", nb, na,
                  "missing window start or end"), "window: numeric members");
    CHECK(win_err("{\"suggestedWindow\":[\"2027-01-01T01:00:00Z\"]}", nb, na,
                  "no suggestedWindow object"), "window: array window");
    CHECK(win_err("{\"suggestedWindow\":\"x\"}", nb, na,
                  "no suggestedWindow object"), "window: string window");
    CHECK(win_err("{\"other\":{}}", nb, na, "no suggestedWindow object"),
          "window: no suggestedWindow");
    CHECK(win_err("[1,2]", nb, na, "malformed JSON"), "window: array root");
    CHECK(win_err("\"x\"", nb, na, "malformed JSON"), "window: string root");
    CHECK(win_err("{not json", nb, na, "malformed JSON"),
          "window: malformed JSON");
    CHECK(win_err("", nb, na, "empty body"), "window: empty body");

    /* Body cap: 4096 bytes accepted, 4097 refused before parsing. */
    big = ngx_pnalloc(pool, 4200);
    n = (size_t) snprintf(big, 4200, "%s",
                          W("2027-01-01T01:00:00Z", "2027-01-01T02:00:00Z"));
    memset(big + n, ' ', 4096 - n);
    r = ngx_autocert_ari_window(pool, (u_char *) big, 4096, nb, na, &s, &e);
    CHECK(r == NULL && s == T0 + 3600 && e == T0 + 7200,
          "window: 4096-byte body accepted");
    memset(big + n, ' ', 4097 - n);
    r = ngx_autocert_ari_window(pool, (u_char *) big, 4097, nb, na, &s, &e);
    CHECK(r != NULL && strcmp(r, "oversized body") == 0,
          "window: 4097-byte body refused");
}


static void
test_pick(void)
{
    time_t  s = T0 + 1000, e = T0 + 101000, na = T0 + 2 * DAY;

    CHECK(ngx_autocert_ari_pick(s, e, na, 0) == s, "pick: seed 0 -> start");
    CHECK(ngx_autocert_ari_pick(s, e, na, 500) == s + 50000,
          "pick: seed 500 -> midpoint");
    CHECK(ngx_autocert_ari_pick(s, e, na, 1000) == e,
          "pick: seed 1000 -> end when within cap");
    CHECK(ngx_autocert_ari_pick(s, e, na, 1001) == s,
          "pick: seed 1001 wraps to start");
    CHECK(ngx_autocert_ari_pick(s, e, na, 2002) == s,
          "pick: seed 2002 wraps to start");
    CHECK(ngx_autocert_ari_pick(s, e, na, 1) == s + 100,
          "pick: seed 1 -> start + 1/1000");

    /* Cap: never later than not_after - margin. */
    CHECK(ngx_autocert_ari_pick(s, e, e, 1000) == e - NGX_AUTOCERT_PQ_MARGIN,
          "pick: seed 1000 capped at not_after - margin");
    CHECK(ngx_autocert_ari_pick(s, e, e + NGX_AUTOCERT_PQ_MARGIN, 1000) == e,
          "pick: end exactly at the cap is kept");
    CHECK(ngx_autocert_ari_pick(s, e, e + NGX_AUTOCERT_PQ_MARGIN - 1, 1000)
          == e - 1, "pick: one second inside the cap is capped");
}


static int
retry_is(const char *v, time_t now, time_t want)
{
    ngx_str_t  ra;

    if (v == NULL) {
        return ngx_autocert_ari_retry(NULL, now) == want;
    }
    ra.data = (u_char *) v;
    ra.len = strlen(v);
    return ngx_autocert_ari_retry(&ra, now) == want;
}

static void
test_retry(void)
{
    time_t  now = T0;

    CHECK(retry_is(NULL, now, 21600), "retry: NULL -> default 6h");
    CHECK(retry_is("", now, 21600), "retry: empty -> default 6h");
    CHECK(retry_is("60", now, 3600), "retry: 60 clamped up to 1h");
    CHECK(retry_is("0", now, 3600), "retry: 0 clamped up to 1h");
    CHECK(retry_is("3600", now, 3600), "retry: 3600 kept");
    CHECK(retry_is("7200", now, 7200), "retry: 7200 kept");
    CHECK(retry_is("86400", now, 86400), "retry: 86400 kept");
    CHECK(retry_is("86401", now, 86400), "retry: 86401 clamped down to 24h");
    CHECK(retry_is("999999", now, 86400), "retry: 999999 clamped to 24h");
    CHECK(retry_is("99999999999999999999999", now, 21600),
          "retry: overflowing delta -> default");
    CHECK(retry_is("garbage", now, 21600), "retry: garbage -> default");
    CHECK(retry_is("-5", now, 21600), "retry: negative -> default");
    CHECK(retry_is("12x", now, 21600), "retry: trailing garbage -> default");
    CHECK(retry_is("Fri, 01 Jan 2027 03:00:00 GMT", now, 10800),
          "retry: HTTP-date 3h ahead");
    CHECK(retry_is("Fri, 01 Jan 2027 00:10:00 GMT", now, 3600),
          "retry: HTTP-date 10min ahead clamped up to 1h");
    CHECK(retry_is("Thu, 31 Dec 2026 00:00:00 GMT", now, 3600),
          "retry: HTTP-date in the past -> 1h");
    CHECK(retry_is("Fri, 01 Jan 2027 00:00:00 GMT", now, 3600),
          "retry: HTTP-date == now -> 1h");
    CHECK(retry_is("Sat, 09 Jan 2027 00:00:00 GMT", now, 86400),
          "retry: HTTP-date far ahead clamped to 24h");
}


int
main(void)
{
    ngx_time_init();

    pool = ngx_create_pool(64 * 1024, &test_log);
    if (pool == NULL) {
        fprintf(stderr, "FAIL: pool\n");
        return 2;
    }

    test_certid();
    test_same_certid();
    test_time();
    test_window();
    test_pick();
    test_retry();

    ngx_destroy_pool(pool);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    fprintf(stderr, "all checks passed\n");
    return 0;
}


/* Minimal ngx_log stub so the TU links without the full nginx core. */
volatile ngx_cycle_t  *ngx_cycle;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) err; (void) fmt;
}
