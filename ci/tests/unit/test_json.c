/*
 * Unit tests for ngx_autocert_json (M4c).
 *
 * Standalone harness: links the JSON translation unit against an nginx build
 * tree (for ngx_pool / ngx_str) — no OpenSSL, no running server. Verifies the
 * parser against canned ACME response vectors (directory / account / order /
 * authorization+challenge) plus a battery of escape, edge and malformed-input
 * cases that must be rejected (not crash, not over-read).
 *
 * Exit 0 = all pass; non-zero on first failure (prints which).
 *
 * Driven from the CI build-test workflow once an nginx tree is present.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "../../../src/ngx_autocert_json.h"

#include <stdio.h>
#include <string.h>


static int failures;
static ngx_pool_t *pool;
/* Pass a zero-initialised log (log_level 0) so ngx_log_debug*() stay no-ops
 * in --with-debug builds instead of dereferencing a NULL log (segfault). */
static ngx_log_t   test_log;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)


/* Linked with -Wl,--wrap=ngx_pnalloc: the parser takes its string buffers,
 * and nothing else, from ngx_pnalloc. */
static size_t  pnalloc_bytes;

void *__real_ngx_pnalloc(ngx_pool_t *p, size_t size);
void *__wrap_ngx_pnalloc(ngx_pool_t *p, size_t size);

void *
__wrap_ngx_pnalloc(ngx_pool_t *p, size_t size)
{
    pnalloc_bytes += size;
    return __real_ngx_pnalloc(p, size);
}


static int
streq(ngx_str_t *s, const char *lit)
{
    return s->len == strlen(lit)
           && memcmp(s->data, lit, s->len) == 0;
}


/* Parse a NUL-terminated C string literal (length excludes the NUL). */
static ngx_autocert_json_value_t *
parse(const char *lit)
{
    return ngx_autocert_json_parse(pool, (u_char *) lit, strlen(lit));
}


/* Real Let's Encrypt-style directory document. */
static const char *DIRECTORY =
    "{\n"
    "  \"keyChange\": \"https://acme.example/acme/key-change\",\n"
    "  \"newAccount\": \"https://acme.example/acme/new-acct\",\n"
    "  \"newNonce\": \"https://acme.example/acme/new-nonce\",\n"
    "  \"newOrder\": \"https://acme.example/acme/new-order\",\n"
    "  \"revokeCert\": \"https://acme.example/acme/revoke-cert\",\n"
    "  \"meta\": {\n"
    "    \"caaIdentities\": [\"example.org\"],\n"
    "    \"termsOfService\": \"https://acme.example/terms/v1\",\n"
    "    \"website\": \"https://example.org\",\n"
    "    \"externalAccountRequired\": false\n"
    "  }\n"
    "}";

static const char *ACCOUNT =
    "{\"status\":\"valid\","
    "\"contact\":[\"mailto:admin@example.com\"],"
    "\"orders\":\"https://acme.example/acme/acct/1/orders\"}";

static const char *ORDER =
    "{\"status\":\"pending\","
    "\"expires\":\"2026-06-25T00:00:00Z\","
    "\"identifiers\":["
       "{\"type\":\"dns\",\"value\":\"a.example.com\"},"
       "{\"type\":\"dns\",\"value\":\"www.a.example.com\"}],"
    "\"authorizations\":["
       "\"https://acme.example/acme/authz/A\","
       "\"https://acme.example/acme/authz/B\"],"
    "\"finalize\":\"https://acme.example/acme/order/1/finalize\"}";

static const char *AUTHZ =
    "{\"identifier\":{\"type\":\"dns\",\"value\":\"a.example.com\"},"
    "\"status\":\"pending\","
    "\"challenges\":["
       "{\"type\":\"http-01\","
        "\"url\":\"https://acme.example/acme/chall/1\","
        "\"token\":\"DGyRejmCefe7v4NfDGDKfA\"},"
       "{\"type\":\"dns-01\","
        "\"url\":\"https://acme.example/acme/chall/2\","
        "\"token\":\"abc123\"}]}";


static void
test_directory(void)
{
    ngx_autocert_json_value_t  *root, *meta;
    ngx_str_t                   s;

    root = parse(DIRECTORY);
    CHECK(root != NULL && root->type == NGX_AUTOCERT_JSON_OBJECT,
          "directory parses to object");
    if (root == NULL) return;

    CHECK(ngx_autocert_json_object_str(root, "newNonce", &s) == NGX_OK
          && streq(&s, "https://acme.example/acme/new-nonce"),
          "directory newNonce");
    CHECK(ngx_autocert_json_object_str(root, "newAccount", &s) == NGX_OK
          && streq(&s, "https://acme.example/acme/new-acct"),
          "directory newAccount");
    CHECK(ngx_autocert_json_object_str(root, "newOrder", &s) == NGX_OK
          && streq(&s, "https://acme.example/acme/new-order"),
          "directory newOrder");

    /* absent key -> DECLINED, not ERROR */
    CHECK(ngx_autocert_json_object_str(root, "nope", &s) == NGX_DECLINED,
          "absent key returns NGX_DECLINED");

    meta = ngx_autocert_json_object_get(root, "meta");
    CHECK(meta != NULL && meta->type == NGX_AUTOCERT_JSON_OBJECT,
          "directory meta is a nested object");
    CHECK(ngx_autocert_json_object_str(meta, "termsOfService", &s) == NGX_OK
          && streq(&s, "https://acme.example/terms/v1"),
          "meta termsOfService");

    /* nested array of one string */
    {
        ngx_autocert_json_value_t  *caa, *e0;
        caa = ngx_autocert_json_object_get(meta, "caaIdentities");
        CHECK(ngx_autocert_json_array_count(caa) == 1, "caaIdentities len 1");
        e0 = ngx_autocert_json_array_item(caa, 0);
        CHECK(e0 != NULL && e0->type == NGX_AUTOCERT_JSON_STRING
              && streq(&e0->u.string, "example.org"), "caaIdentities[0]");
    }

    /* bool literal */
    {
        ngx_autocert_json_value_t  *ear;
        ear = ngx_autocert_json_object_get(meta, "externalAccountRequired");
        CHECK(ear != NULL && ear->type == NGX_AUTOCERT_JSON_BOOL
              && ear->u.boolean == 0, "externalAccountRequired == false");
    }
}


static void
test_account_order_authz(void)
{
    ngx_autocert_json_value_t  *root, *ids, *id0, *auths, *chs, *ch0;
    ngx_str_t                   s;

    /* account */
    root = parse(ACCOUNT);
    CHECK(ngx_autocert_json_object_str(root, "status", &s) == NGX_OK
          && streq(&s, "valid"), "account status valid");
    CHECK(ngx_autocert_json_object_str(root, "orders", &s) == NGX_OK
          && streq(&s, "https://acme.example/acme/acct/1/orders"),
          "account orders URL");

    /* order */
    root = parse(ORDER);
    CHECK(root != NULL, "order parses");
    CHECK(ngx_autocert_json_object_str(root, "status", &s) == NGX_OK
          && streq(&s, "pending"), "order status pending");
    CHECK(ngx_autocert_json_object_str(root, "finalize", &s) == NGX_OK
          && streq(&s, "https://acme.example/acme/order/1/finalize"),
          "order finalize URL");

    ids = ngx_autocert_json_object_get(root, "identifiers");
    CHECK(ngx_autocert_json_array_count(ids) == 2, "order has 2 identifiers");
    id0 = ngx_autocert_json_array_item(ids, 0);
    CHECK(ngx_autocert_json_object_str(id0, "value", &s) == NGX_OK
          && streq(&s, "a.example.com"), "identifiers[0].value");

    auths = ngx_autocert_json_object_get(root, "authorizations");
    CHECK(ngx_autocert_json_array_count(auths) == 2, "2 authorizations");
    {
        ngx_autocert_json_value_t *a1 = ngx_autocert_json_array_item(auths, 1);
        CHECK(a1 != NULL && a1->type == NGX_AUTOCERT_JSON_STRING
              && streq(&a1->u.string, "https://acme.example/acme/authz/B"),
              "authorizations[1]");
    }
    CHECK(ngx_autocert_json_array_item(auths, 2) == NULL,
          "out-of-range array item is NULL");

    /* authz + challenges */
    root = parse(AUTHZ);
    chs = ngx_autocert_json_object_get(root, "challenges");
    CHECK(ngx_autocert_json_array_count(chs) == 2, "authz has 2 challenges");
    ch0 = ngx_autocert_json_array_item(chs, 0);
    CHECK(ngx_autocert_json_object_str(ch0, "type", &s) == NGX_OK
          && streq(&s, "http-01"), "challenges[0].type http-01");
    CHECK(ngx_autocert_json_object_str(ch0, "token", &s) == NGX_OK
          && streq(&s, "DGyRejmCefe7v4NfDGDKfA"), "challenges[0].token");
}


static void
test_strings_escapes(void)
{
    ngx_autocert_json_value_t  *v;
    ngx_str_t                   s;

    /* every simple escape */
    v = parse("{\"k\":\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\te\"}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && s.len == 13
          && memcmp(s.data, "a\"b\\c/d\b\f\n\r\te", 13) == 0,
          "all simple escapes decode");

    /* \uXXXX BMP: U+00E9 (é) -> 2-byte UTF-8 0xC3 0xA9 */
    v = parse("{\"k\":\"caf\\u00e9\"}"); /* codespell:ignore caf */
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && s.len == 5
          && memcmp(s.data, "caf\xc3\xa9", 5) == 0, /* codespell:ignore caf */
          "\\u00e9 -> UTF-8 café");

    /* \uXXXX ASCII: U+0041 -> 'A' */
    v = parse("{\"k\":\"\\u0041\"}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && streq(&s, "A"), "\\u0041 -> A");

    /* surrogate pair: U+1F600 (emoji) -> 4-byte UTF-8 F0 9F 98 80 */
    v = parse("{\"k\":\"\\ud83d\\ude00\"}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && s.len == 4
          && memcmp(s.data, "\xf0\x9f\x98\x80", 4) == 0,
          "surrogate pair -> 4-byte UTF-8");

    /* \uXXXX exact UTF-8 length-class boundary: U+0800 is the FIRST codepoint
     * requiring the 3-byte encoding (U+07FF still fits in 2 bytes) -- a
     * mutation on "cp < 0x800" only misencodes at this exact value. */
    v = parse("{\"k\":\"\\u0800\"}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && s.len == 3
          && memcmp(s.data, "\xe0\xa0\x80", 3) == 0,
          "\\u0800 -> 3-byte UTF-8 (exact 2-byte/3-byte boundary)");

    /* empty string value */
    v = parse("{\"k\":\"\"}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK && s.len == 0,
          "empty string value");

    /* empty object / array */
    v = parse("{}");
    CHECK(v != NULL && v->type == NGX_AUTOCERT_JSON_OBJECT
          && v->u.members == NULL, "empty object {}");
    v = parse("[]");
    CHECK(v != NULL && v->type == NGX_AUTOCERT_JSON_ARRAY
          && ngx_autocert_json_array_count(v) == 0, "empty array []");
}


static void
test_numbers(void)
{
    ngx_autocert_json_value_t  *v, *n;
    ngx_int_t                   i;

    v = parse("{\"a\":0,\"b\":42,\"c\":-7,\"d\":3.14,\"e\":1e3}");
    CHECK(v != NULL, "number object parses");

    n = ngx_autocert_json_object_get(v, "a");
    CHECK(n && n->type == NGX_AUTOCERT_JSON_NUMBER
          && ngx_autocert_json_number_int(n, &i) == NGX_OK && i == 0,
          "int 0");
    n = ngx_autocert_json_object_get(v, "b");
    CHECK(ngx_autocert_json_number_int(n, &i) == NGX_OK && i == 42, "int 42");

    /* negative / fractional / exponent are NUMBERs but not _int */
    n = ngx_autocert_json_object_get(v, "c");
    CHECK(ngx_autocert_json_number_int(n, &i) == NGX_ERROR, "-7 not _int");
    n = ngx_autocert_json_object_get(v, "d");
    CHECK(n->type == NGX_AUTOCERT_JSON_NUMBER
          && ngx_autocert_json_number_int(n, &i) == NGX_ERROR, "3.14 not _int");
    n = ngx_autocert_json_object_get(v, "e");
    CHECK(n->type == NGX_AUTOCERT_JSON_NUMBER, "1e3 is a number");

    /* huge integer overflows _int -> NGX_ERROR, not a wrapped value */
    v = parse("{\"x\":999999999999999999999999}");
    n = ngx_autocert_json_object_get(v, "x");
    CHECK(n && n->type == NGX_AUTOCERT_JSON_NUMBER
          && ngx_autocert_json_number_int(n, &i) == NGX_ERROR,
          "overflow integer rejected by _int");
}


static void
test_type_mismatch(void)
{
    ngx_autocert_json_value_t  *v;
    ngx_str_t                   s;

    /* member present but not a string -> ERROR (distinct from DECLINED) */
    v = parse("{\"k\":123}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_ERROR,
          "non-string member -> NGX_ERROR");

    /* accessors are type-safe on the wrong container type */
    v = parse("[1,2,3]");
    CHECK(ngx_autocert_json_object_get(v, "k") == NULL,
          "object_get on array -> NULL");
    v = parse("\"scalar\"");
    CHECK(ngx_autocert_json_array_count(v) == 0,
          "array_count on string -> 0");
}


static void
test_malformed(void)
{
    /* Each must return NULL (reject), never crash or over-read. */
    static const char *bad[] = {
        "",                       /* empty input */
        "   ",                    /* whitespace only */
        "{",                      /* unterminated object */
        "}",                      /* stray close */
        "[",                      /* unterminated array */
        "[1,]",                   /* trailing comma in array */
        "{\"k\":1,}",             /* trailing comma in object */
        "{\"k\" 1}",              /* missing colon */
        "{k:1}",                  /* unquoted key */
        "{\"k\":}",               /* missing value */
        "{\"a\":1 \"b\":2}",      /* missing comma between members */
        "\"unterminated",         /* unterminated string */
        "\"bad\\xescape\"",       /* invalid escape */
        "\"\\u00g0\"",            /* bad hex in \u */
        "\"\\u00\"",              /* truncated \u: <4 hex digits before quote */
        "\"\\ud83d\"",            /* lone high surrogate */
        "\"\\udc00\"",            /* lone low surrogate */
        "\"\\ud83dx\"",           /* high surrogate not followed by \\u */
        "tru",                    /* truncated literal; codespell:ignore tru */
        "truefalse",              /* literal + trailing junk */
        "01",                     /* leading zero */
        "1.",                     /* fraction with no digits */
        "1e",                     /* exponent with no digits */
        "-",                      /* bare minus */
        "nul",                    /* truncated null */
        "{} {}",                  /* two values / trailing junk */
        "\x01",                   /* control byte where a value is expected */
        "{\"a\":\"\x01\"}",       /* raw control char inside a string */
    };
    ngx_uint_t  i;
    char        msg[64];

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ngx_autocert_json_value_t *v = parse(bad[i]);
        snprintf(msg, sizeof(msg), "malformed[%u] rejected", (unsigned) i);
        CHECK(v == NULL, msg);
    }
}


static void
test_no_overread(void)
{
    /*
     * The parser must honour the length, not look for a NUL. Build a buffer
     * with valid JSON followed by garbage that is NOT included in len; parsing
     * the prefix must succeed and stop exactly at len.
     */
    u_char  buf[64];
    ngx_autocert_json_value_t  *v;
    ngx_str_t  s;
    size_t     n;

    memcpy(buf, "{\"k\":\"v\"}GARBAGE", 16);
    n = 9;  /* only the {"k":"v"} part */
    v = ngx_autocert_json_parse(pool, buf, n);
    CHECK(v != NULL && ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && streq(&s, "v"), "length-honoured parse ignores trailing garbage");

    /* A truncated buffer (valid prefix but cut mid-token) must be rejected. */
    memcpy(buf, "{\"k\":\"value\"}", 13);
    v = ngx_autocert_json_parse(pool, buf, 8);   /* {"k":"v  -> truncated */
    CHECK(v == NULL, "truncated buffer (cut mid-string) rejected");
}


static void
test_unicode_edge_bounded(void)
{
    /*
     * Surrogate / \u handling at the EXACT length boundary: the buffer ends
     * with no trailing bytes, so a parser that peeks past the high surrogate
     * for the "\u" of a low surrogate (or past a \u for its 4 hex digits)
     * would over-read. These must be rejected (NULL) without touching
     * buf[len]. Built as length-bounded buffers (not C strings) so there is
     * genuinely nothing after the final byte for the parser to read.
     */
    ngx_autocert_json_value_t  *v;

    /* "\ud83d  — a high surrogate as the very last token, buffer ends right
     * after the closing quote: no low surrogate follows, must reject. */
    {
        static const u_char hi[] = { '"', '\\', 'u', 'd', '8', '3', 'd', '"' };
        v = ngx_autocert_json_parse(pool, (u_char *) hi, sizeof(hi));
        CHECK(v == NULL, "bounded: lone high surrogate at buffer end rejected");
    }

    /* High surrogate immediately followed by a backslash but the buffer ends
     * before the 'u' of the would-be low surrogate — must reject, not read on. */
    {
        static const u_char hb[] = {
            '"', '\\', 'u', 'd', '8', '3', 'd', '\\'
        };
        v = ngx_autocert_json_parse(pool, (u_char *) hb, sizeof(hb));
        CHECK(v == NULL, "bounded: high surrogate + bare backslash at end rejected");
    }

    /* A \u escape whose 4 hex digits run past the buffer end: "\u00 then EOF. */
    {
        static const u_char tu[] = { '"', '\\', 'u', '0', '0' };
        v = ngx_autocert_json_parse(pool, (u_char *) tu, sizeof(tu));
        CHECK(v == NULL, "bounded: \\u with <4 hex digits before end rejected");
    }

    /* NOTE: the hex4 entry guard "c->last - c->p < 4" is checked against the
     * END OF THE WHOLE DOCUMENT BUFFER, not end-of-string -- so the ONLY way
     * to make it exactly 4 at entry is to end the buffer immediately after
     * the 4th digit with no closing quote, which is unterminated-string
     * malformed input regardless of the guard's boundary. That makes the
     * "< 4" vs "<= 4" boundary unreachable through ngx_autocert_json_parse
     * on any well-formed input, and hex4 itself is `static` (no direct call
     * from this TU, which links against a separately-compiled object, not an
     * include-shim). Left undertested; see mutation-findings-step24.md. */
}


static void
test_string_span_prescan(void)
{
    /*
     * Targets the closing-quote pre-scan added to size the string
     * allocation to its own span (not the rest of the document). These
     * cases exercise the pre-scan's boundary and its backslash handling
     * specifically -- separate from the decode-loop escape coverage above.
     */
    ngx_autocert_json_value_t  *v;
    ngx_str_t                   s;

    /* single-char string value */
    v = parse("{\"k\":\"x\"}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && streq(&s, "x"), "single-char string value");

    /* closing quote is the very last byte of the buffer (c->last) */
    {
        static const u_char buf[] = { '"', 'x', 'y', '"' };
        v = ngx_autocert_json_parse(pool, (u_char *) buf, sizeof(buf));
        CHECK(v != NULL && v->type == NGX_AUTOCERT_JSON_STRING
              && streq(&v->u.string, "xy"),
              "closing quote as last byte before c->last accepted");
    }

    /*
     * Basic escaped-quote decoding: the value contains the quote and
     * continues to the real terminator. Too short to detect an escape-blind
     * pre-scan on its own -- the long-tail case below is that oracle.
     */
    v = parse("{\"k\":\"a\\\"b\"}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && s.len == 3
          && memcmp(s.data, "a\"b", 3) == 0,
          "escaped quote inside string does not terminate pre-scan early");

    /*
     * The escape-blindness oracle. An escape-blind pre-scan would size this
     * string's buffer to the 2-byte span ending at the escaped quote while
     * the decode loop writes all 20 bytes, overflowing into the next pool
     * allocation. A pool allocator has no per-allocation redzone, so ASan
     * does not catch it: the trailing "k2" member forces a real adjacent
     * allocation, and the decoded CONTENT is the only reliable oracle.
     */
    v = parse("{\"k\":\"a\\\"BBBBBBBBBBBBBBBBBB\",\"k2\":\"end\"}");
    CHECK(ngx_autocert_json_object_str(v, "k", &s) == NGX_OK
          && s.len == 20
          && memcmp(s.data, "a\"BBBBBBBBBBBBBBBBBB", 20) == 0,
          "escaped quote near string start: full decoded value intact "
          "(not sized to the escaped quote's short span)");

    /* trailing bare backslash at end of input (no byte to escape) */
    {
        static const u_char buf[] = { '"', 'a', '\\' };
        v = ngx_autocert_json_parse(pool, (u_char *) buf, sizeof(buf));
        CHECK(v == NULL, "trailing bare backslash at end of input rejected");
    }

    /* unterminated string (no closing quote at all) */
    v = parse("\"abc");
    CHECK(v == NULL, "unterminated string with no closing quote rejected");
}


static void
test_string_alloc_size(void)
{
    /*
     * Each string buffer is sized to its own span. Sized to the rest of the
     * document instead, the requests for many short strings add up to far
     * more than the document.
     */
    char                        doc[1024];
    size_t                      len = 0;
    ngx_uint_t                  i;
    ngx_autocert_json_value_t  *v;

    doc[len++] = '[';
    for (i = 0; i < 100; i++) {
        memcpy(doc + len, i ? ",\"ab\"" : "\"ab\"", i ? 5 : 4);
        len += i ? 5 : 4;
    }
    doc[len++] = ']';

    pnalloc_bytes = 0;
    v = ngx_autocert_json_parse(pool, (u_char *) doc, len);
    CHECK(v != NULL && v->type == NGX_AUTOCERT_JSON_ARRAY,
          "array of short strings parses");
    CHECK(pnalloc_bytes >= 200 && pnalloc_bytes <= len,
          "string buffers together are no larger than the document");
}


static void
test_depth_limit(void)
{
    /* Nesting beyond the bound must be rejected, not recurse unbounded. */
    u_char   deep[256];
    ngx_uint_t  i, levels = 100;   /* > NGX_AUTOCERT_JSON_MAX_DEPTH (32) */
    ngx_autocert_json_value_t  *v;

    for (i = 0; i < levels; i++) deep[i] = '[';
    for (i = 0; i < levels; i++) deep[levels + i] = ']';

    v = ngx_autocert_json_parse(pool, deep, levels * 2);
    CHECK(v == NULL, "over-deep nesting rejected (depth limit)");

    /* A modest, in-bounds nesting still parses. */
    {
        const char *ok = "[[[[[[[[1]]]]]]]]";  /* 8 deep */
        v = parse(ok);
        CHECK(v != NULL && v->type == NGX_AUTOCERT_JSON_ARRAY,
              "in-bounds nesting parses");
    }

    /* Exact boundary: NGX_AUTOCERT_JSON_MAX_DEPTH (32) is itself the limit and
     * must be accepted -- a one-off in the depth check (">"  vs ">=") only
     * shows up right at this line, not at 100-vs-32. */
    {
        u_char  buf[80];
        ngx_uint_t  i, n = 32;

        for (i = 0; i < n; i++) buf[i] = '[';
        buf[n] = '1';
        for (i = 0; i < n; i++) buf[n + 1 + i] = ']';

        v = ngx_autocert_json_parse(pool, buf, n * 2 + 1);
        CHECK(v != NULL && v->type == NGX_AUTOCERT_JSON_ARRAY,
              "nesting at exactly MAX_DEPTH (32) parses");

        /* One level deeper (33) must be rejected. */
        for (i = 0; i < n + 1; i++) buf[i] = '[';
        buf[n + 1] = '1';
        for (i = 0; i < n + 1; i++) buf[n + 2 + i] = ']';

        v = ngx_autocert_json_parse(pool, buf, (n + 1) * 2 + 1);
        CHECK(v == NULL, "nesting at MAX_DEPTH + 1 (33) rejected");
    }

    /* Same exact-boundary check for the OBJECT parser's depth guard, which
     * is a separate "++c->depth > MAX_DEPTH" check from the array one above
     * and not exercised by it. */
    {
        u_char  obuf[400];
        ngx_uint_t  i, n = 32;
        u_char  *p = obuf;

        for (i = 0; i < n; i++) { *p++ = '{'; *p++ = '"'; *p++ = 'a'; *p++ = '"'; *p++ = ':'; }
        *p++ = '1';
        for (i = 0; i < n; i++) { *p++ = '}'; }

        v = ngx_autocert_json_parse(pool, obuf, (size_t) (p - obuf));
        CHECK(v != NULL && v->type == NGX_AUTOCERT_JSON_OBJECT,
              "object nesting at exactly MAX_DEPTH (32) parses");

        p = obuf;
        for (i = 0; i < n + 1; i++) { *p++ = '{'; *p++ = '"'; *p++ = 'a'; *p++ = '"'; *p++ = ':'; }
        *p++ = '1';
        for (i = 0; i < n + 1; i++) { *p++ = '}'; }

        v = ngx_autocert_json_parse(pool, obuf, (size_t) (p - obuf));
        CHECK(v == NULL, "object nesting at MAX_DEPTH + 1 (33) rejected");
    }
}


static void
test_parse_status(void)
{
    static const struct {
        const char  *what;
        const char  *doc;
    } bad[] = {
        { "empty", "" },
        { "syntax", "{" },
        { "trailing data", "{} {}" },
        { "syntax after allocations", "{\"a\":[1,\"b\"],\"c\":}" }
    };
    u_char                      deep[67];
    ngx_autocert_json_value_t  *v, stale;
    ngx_uint_t                  i;
    ngx_int_t                   rc;
    char                        msg[64];

    v = NULL;
    rc = ngx_autocert_json_parse_status(pool, (u_char *) "{\"a\":1}", 7, &v);
    CHECK(rc == NGX_OK && v != NULL && v->type == NGX_AUTOCERT_JSON_OBJECT,
          "parse_status of a valid document: OK");

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        v = &stale;
        rc = ngx_autocert_json_parse_status(pool, (u_char *) bad[i].doc,
                                            strlen(bad[i].doc), &v);
        snprintf(msg, sizeof(msg), "parse_status %s: DECLINED, no root",
                 bad[i].what);
        CHECK(rc == NGX_DECLINED && v == NULL, msg);
    }

    v = &stale;
    rc = ngx_autocert_json_parse_status(pool, NULL, 0, &v);
    CHECK(rc == NGX_DECLINED && v == NULL, "parse_status NULL: DECLINED");

    /* 33 arrays, one past the limit */
    for (i = 0; i < 33; i++) {
        deep[i] = '[';
        deep[34 + i] = ']';
    }
    deep[33] = '1';
    v = &stale;
    rc = ngx_autocert_json_parse_status(pool, deep, sizeof(deep), &v);
    CHECK(rc == NGX_DECLINED && v == NULL,
          "parse_status depth 33: DECLINED, no root");
}


int
main(void)
{
    ngx_pool_t  *p;

    ngx_time_init();

    p = ngx_create_pool(64 * 1024, &test_log);
    if (p == NULL) {
        fprintf(stderr, "FAIL: pool\n");
        return 2;
    }
    pool = p;

    test_directory();
    test_account_order_authz();
    test_strings_escapes();
    test_numbers();
    test_type_mismatch();
    test_malformed();
    test_no_overread();
    test_unicode_edge_bounded();
    test_string_span_prescan();
    test_string_alloc_size();
    test_depth_limit();
    test_parse_status();

    ngx_destroy_pool(p);

    if (failures) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }
    fprintf(stderr, "\nall tests passed\n");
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
