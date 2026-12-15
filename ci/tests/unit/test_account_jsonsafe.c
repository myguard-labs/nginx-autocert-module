/*
 * Unit test for ngx_autocert_account_json_safe() (M4d) — the guard that rejects
 * bytes which would break the protected JWS JSON header (control chars < 0x20,
 * double-quote, backslash). The kid/nonce/url values it screens come straight
 * from ACME response headers, so a hostile/buggy server must not be able to
 * inject a field or corrupt the header.
 *
 * The function is static, so this TU slices JUST it from the shipped
 * src/ngx_autocert_account.c via tests/unit/extract_jsonsafe.sh (the whole .c is the
 * account state machine and would drag in the acme client + json + crypto TUs
 * to link). Locked to production code, no copy drift.
 *
 * Exit 0 = all pass; non-zero on first failure.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "../../../src/ngx_autocert_shared.h"
#include "../../../src/ngx_autocert_account.h"
#include "../../../src/ngx_http_autocert_crypto.h"
#include "generated_jsonsafe.inc"
#include "generated_account_finish.inc"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef ngx_str_t *ngx_str_ptr_t;


static int  failures;
static size_t  logged_len;
static u_char  logged_kid[4096];
static ngx_uint_t  log_count, callback_count;
static ngx_int_t  callback_rc;
static u_char  *callback_kid;
static EVP_PKEY  *freed_recovery_key;
static ngx_uint_t  recovery_free_count;


void
ngx_http_autocert_key_free(EVP_PKEY *pkey)
{
    freed_recovery_key = pkey;
    recovery_free_count++;
}

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)


static ngx_uint_t
safe_lit(const char *lit)
{
    ngx_str_t s;
    s.data = (u_char *) lit;
    s.len = ngx_strlen(lit);
    return ngx_autocert_account_json_safe(&s);
}

static ngx_uint_t
safe_n(const u_char *data, size_t len)
{
    ngx_str_t s;
    s.data = (u_char *) data;
    s.len = len;
    return ngx_autocert_account_json_safe(&s);
}


static void
finish_callback(ngx_autocert_account_t *acct, ngx_int_t rc)
{
    callback_count++;
    callback_rc = rc;
    callback_kid = acct->kid.data;
    CHECK(acct->done == 1, "finish: done is set before callback");
    CHECK(acct->recovery == NULL,
          "finish: recovery is cleared before callback");
}


static void
check_finish(u_char *raw, size_t len, u_char *expected, size_t expected_len)
{
    ngx_autocert_account_t  acct;
    ngx_log_t              log;
    u_char                 original[4096];

    memcpy(original, raw, len);
    ngx_memzero(&acct, sizeof(acct));
    ngx_memzero(&log, sizeof(log));
    log.log_level = NGX_LOG_NOTICE;
    acct.log = &log;
    acct.pool = (ngx_pool_t *) &log;  /* identity marker, never dereferenced */
    acct.kid.data = raw;
    acct.kid.len = len;
    acct.handler = finish_callback;
    log_count = callback_count = 0;
    ngx_autocert_account_finish(&acct, NGX_OK);

    CHECK(log_count == 1 && logged_len == expected_len
          && memcmp(logged_kid, expected, expected_len) == 0,
          "finish: NOTICE uses bounded escaped kid from real call site");
    CHECK(acct.kid.data == raw && acct.kid.len == len
          && memcmp(raw, original, len) == 0 && callback_kid == raw,
          "finish: stored and callback kid identity/bytes unchanged");
    CHECK(callback_count == 1 && callback_rc == NGX_OK
          && acct.pool == (ngx_pool_t *) &log,
          "finish: callback rc and account lifetime preserved");
    ngx_autocert_account_finish(&acct, NGX_ERROR);
    CHECK(log_count == 1 && callback_count == 1,
          "finish: already-done guard prevents duplicate log/callback");

    acct.done = 0;
    log_count = callback_count = 0;
    ngx_autocert_account_finish(&acct, NGX_ERROR);
    CHECK(log_count == 0 && callback_count == 1 && callback_rc == NGX_ERROR,
          "finish: error completion preserves rc/callback without success log");
}


static void
check_recovery_finish(void)
{
    ngx_autocert_account_t           acct;
    ngx_autocert_account_recovery_t  recovery;
    ngx_log_t                       log;
    u_char                          kid[] = "pending-account";
    int                             fd;

    fd = open("/dev/null", O_RDONLY);
    CHECK(fd >= 0, "finish: open pending descriptor fixture");
    if (fd < 0) {
        return;
    }
    ngx_memzero(&acct, sizeof(acct));
    ngx_memzero(&recovery, sizeof(recovery));
    ngx_memzero(&log, sizeof(log));
    acct.log = &log;
    acct.kid.data = kid;
    acct.kid.len = sizeof(kid) - 1;
    acct.recovery = &recovery;
    acct.handler = finish_callback;
    recovery.dfd = fd;
    recovery.next_key = (EVP_PKEY *) &log;  /* opaque identity marker */
    freed_recovery_key = NULL;
    recovery_free_count = callback_count = 0;

    ngx_autocert_account_finish(&acct, NGX_ERROR);
    CHECK(acct.recovery == NULL && callback_count == 1,
          "finish: recovery is cleared and callback ran once");
    CHECK(recovery_free_count == 1 && freed_recovery_key == recovery.next_key,
          "finish: pending key is released once");
    errno = 0;
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF,
          "finish: pending directory descriptor is closed");

    ngx_autocert_account_finish(&acct, NGX_ERROR);
    CHECK(recovery_free_count == 1 && callback_count == 1,
          "finish: duplicate completion does not release recovery twice");
}


static void
check_kid_capacity(u_char *raw, size_t len, size_t capacity,
    u_char *expected, size_t expected_len)
{
    u_char     guarded[258];
    ngx_str_t  src, out;

    memset(guarded, 0xa5, sizeof(guarded));
    src.data = raw;
    src.len = len;
    out = ngx_autocert_account_kid_log_safe(&src,
                capacity == 0 ? NULL : guarded + 1, capacity);
    CHECK(out.len == expected_len
          && (expected_len == 0
              || memcmp(out.data, expected, expected_len) == 0),
          "kid_log_safe: exact escaped capacity and truncation marker");
    CHECK(guarded[0] == 0xa5 && guarded[capacity + 1] == 0xa5,
          "kid_log_safe: no write before or beyond the output capacity");
}


int
main(void)
{
    ngx_uint_t  c;

    /* ordinary ACME tokens / URLs / nonces accepted */
    CHECK(safe_lit("https://acme.example/acme/acct/12345") == 1,
          "accepts an ordinary URL");
    CHECK(safe_lit("0123456789abcdef-_.~") == 1,
          "accepts a base64url-ish token");
    CHECK(safe_lit("") == 1, "accepts the empty string");
    CHECK(safe_lit("space and ~tilde!") == 1,
          "accepts spaces and printable punctuation");

    /* every control byte 0x00..0x1f rejected (one embedded in a token) */
    for (c = 0x00; c <= 0x1f; c++) {
        u_char  buf[5] = { 'a', 'b', (u_char) c, 'c', 'd' };
        char    msg[48];
        snprintf(msg, sizeof(msg), "rejects control byte 0x%02x", (unsigned) c);
        CHECK(safe_n(buf, sizeof(buf)) == 0, msg);
    }

    /* the two JSON-structural bytes rejected */
    CHECK(safe_lit("has\"quote") == 0, "rejects a double quote");
    CHECK(safe_lit("has\\backslash") == 0, "rejects a backslash");

    /* 0x7f (DEL) and high bytes are NOT rejected by this guard (only < 0x20,
     * '"' and '\\' are) — pin the exact contract so a future change is noticed. */
    {
        u_char  del[3] = { 'a', 0x7f, 'b' };
        u_char  hi[3]  = { 'a', 0xff, 'b' };
        CHECK(safe_n(del, sizeof(del)) == 1,
              "accepts 0x7f (DEL) — guard only screens <0x20, quote, backslash");
        CHECK(safe_n(hi, sizeof(hi)) == 1, "accepts a high byte (>= 0x80)");
    }

    /*
     * ngx_autocert_account_log_safe: bound + escape server-controlled bytes
     * (an ACME problem-document body) before they reach the error log.
     */
    {
        u_char     buf[256];
        ngx_str_t  src;
        ngx_str_t  out;

        /* ordinary printable body with no bytes needing escaping (no
         * quote, backslash or control byte) passes through unchanged */
        src.data = (u_char *) "type: badNonce";
        src.len = ngx_strlen((char *) src.data);
        out = ngx_autocert_account_log_safe(&src, buf, sizeof(buf));
        CHECK(out.len == src.len
              && memcmp(out.data, src.data, src.len) == 0,
              "log_safe: ordinary printable body passes through unchanged");

        /* CRLF is escaped, not passed through raw -- a hostile server must
         * not be able to forge a second log line via an embedded newline. */
        {
            u_char  raw[] = "line1\r\nautocert: FORGED line\r\n";
            src.data = raw;
            src.len = sizeof(raw) - 1;
            out = ngx_autocert_account_log_safe(&src, buf, sizeof(buf));
            CHECK(memchr(out.data, '\r', out.len) == NULL
                  && memchr(out.data, '\n', out.len) == NULL,
                  "log_safe: raw CR and LF bytes never appear in the output");
            CHECK(out.len > src.len,
                  "log_safe: CRLF escaping strictly grows the output "
                  "(\\r\\n each become 2 output bytes)");
        }

        /* a NUL and other control bytes are escaped, not passed through
         * raw or silently dropped. */
        {
            u_char  raw[] = { 'a', 0x00, 0x01, 0x1f, 'b' };
            src.data = raw;
            src.len = sizeof(raw);
            out = ngx_autocert_account_log_safe(&src, buf, sizeof(buf));
            CHECK(memchr(out.data, 0x00, out.len) == NULL
                  && memchr(out.data, 0x01, out.len) == NULL
                  && memchr(out.data, 0x1f, out.len) == NULL,
                  "log_safe: raw control bytes never appear in the output");
        }

        /* over-long input is truncated to the buffer's capacity (a hostile
         * server sending a multi-megabyte body must not flood the log or
         * overrun the caller's fixed buffer). Feed a body of 0x01, whose
         * escape is the SIX-byte "\\u0001" -- that, not '\r', is the
         * worst case the buf_size / 6 cap exists for. '\r' escapes to the
         * two-byte "\\r", so a regressed "buf_size / 2" cap would still pass
         * a '\r' body while overflowing on any other control byte. */
        {
            static u_char  big[4096];
            size_t         i;

            for (i = 0; i < sizeof(big); i++) {
                big[i] = 0x01;          /* six-byte escape sequence */
            }
            src.data = big;
            src.len = sizeof(big);
            out = ngx_autocert_account_log_safe(&src, buf, sizeof(buf));
            CHECK(out.len <= sizeof(buf),
                  "log_safe: escaped output never exceeds the caller's "
                  "buffer capacity, even under worst-case 6x-per-byte "
                  "escaping");
            CHECK(out.len < sizeof(buf),
                  "log_safe: an over-long body is truncated (bounded), "
                  "not merely happening to fit");
        }
    }

    /* Exercise the production log argument, not merely the escaping helper. */
    {
        u_char  printable[] = "https://acme-v02.api.letsencrypt.org/acme/acct/123";
        u_char  hostile[] = { 'a', '\r', '\n', 0, 1, '"', '\\' };
        u_char  escaped[] = "a\\r\\n\\u0000\\u0001\\\"\\\\";
        u_char  boundary[257];
        u_char  overlong[4096];
        u_char  capped[255];
        u_char  escaped_boundary[129];
        u_char  escaped_exact[256];
        u_char  escaped_capped[255];
        size_t  i;

        check_finish(printable, sizeof(printable) - 1,
                     printable, sizeof(printable) - 1);
        check_finish(hostile, sizeof(hostile), escaped, sizeof(escaped) - 1);
        check_finish(printable, 0, printable, 0);
        memset(boundary, 'x', sizeof(boundary));
        check_finish(boundary, 256, boundary, 256);
        memset(overlong, 'x', 253);
        memcpy(overlong + 253, "...", 3);
        check_finish(boundary, 257, overlong, 256);
        memset(overlong, 1, sizeof(overlong));
        for (i = 0; i < 252; i += 6) {
            memcpy(capped + i, "\\u0001", 6);
        }
        memcpy(capped + 252, "...", 3);
        check_finish(overlong, sizeof(overlong), capped, sizeof(capped));

        memset(escaped_boundary, '\n', sizeof(escaped_boundary));
        for (i = 0; i < sizeof(escaped_exact); i += 2) {
            memcpy(escaped_exact + i, "\\n", 2);
        }
        memcpy(escaped_capped, escaped_exact, 252);
        memcpy(escaped_capped + 252, "...", 3);
        check_finish(escaped_boundary, 128, escaped_exact, 256);
        check_finish(escaped_boundary, 129, escaped_capped, 255);

        check_kid_capacity(printable, sizeof(printable) - 1, 0, printable, 0);
        check_kid_capacity(printable, 0, 1, printable, 0);
        check_kid_capacity(boundary, 1, 1, boundary, 1);
        check_kid_capacity(boundary, 2, 1, (u_char *) ".", 1);
        check_kid_capacity(boundary, 3, 2, (u_char *) "..", 2);
        check_kid_capacity(boundary, 4, 3, (u_char *) "...", 3);
        check_kid_capacity(escaped_boundary, 3, 6, (u_char *) "\\n\\n\\n", 6);
        check_kid_capacity(escaped_boundary, 3, 5, (u_char *) "\\n...", 5);
    }

    check_recovery_finish();

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
    return 0;
}


/*
 * Minimal ngx_log stub so the TU links: ngx_string.o / ngx_palloc.o are
 * linked whole-object for ngx_escape_json / ngx_pnalloc, and drag in
 * references to ngx_cycle / ngx_log_error_core from OTHER functions in
 * those objects that this test never calls. Same idiom as test_json.c and
 * test_ratecap.c.
 */
volatile ngx_cycle_t  *ngx_cycle;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    va_list     args;
    ngx_str_t  *kid;

    (void) log; (void) err;
    if (level == NGX_LOG_NOTICE
        && strstr(fmt, "ACME account registered") != NULL)
    {
        va_start(args, fmt);
        kid = va_arg(args, ngx_str_ptr_t);
        logged_len = kid->len;
        if (kid->len <= sizeof(logged_kid)) {
            memcpy(logged_kid, kid->data, kid->len);
        }
        va_end(args);
        log_count++;
    }
}
