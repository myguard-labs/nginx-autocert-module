/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Redis replies of a shared certificate store: the shipped parser on whole
 * replies, on every shorter prefix, and on input that a broken or hostile
 * server could send. Every buffer is a heap block of its exact size, so that a
 * sanitizer build sees a read past the end.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_autocert_kv.h"

#include "kv_reply.inc"

static unsigned  checks, failures;

#define CHECK(cond, ...)                                                      \
    do {                                                                      \
        checks++;                                                             \
        if (!(cond)) {                                                        \
            failures++;                                                       \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                       \
            printf(__VA_ARGS__);                                              \
            printf("\n");                                                     \
        }                                                                     \
    } while (0)

/* For what the next lines use: a CHECK that fails does not stop. */
#define REQUIRE(cond, ...)                                                    \
    do {                                                                      \
        unsigned  before = failures;                                          \
        CHECK(cond, __VA_ARGS__);                                             \
        if (failures != before) {                                             \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

#define S(s)  s, sizeof(s) - 1

static ngx_autocert_kv_reply_t  reply;
static u_char                  *block;   /* what reply points into */


static ngx_int_t
parse(const char *data, size_t len)
{
    free(block);

    block = malloc(len ? len : 1);
    if (block == NULL) {
        abort();
    }
    memcpy(block, data, len);

    return ngx_autocert_kv_parse(&reply, block, len);
}


/* Every prefix asks for more until one verdict, and that verdict stays. */
static ngx_int_t
split(const char *what, const char *data, size_t len)
{
    size_t     n, size = 0;
    ngx_int_t  rc, last = NGX_AGAIN;

    for (n = 0; n <= len; n++) {
        rc = parse(data, n);

        if (last != NGX_AGAIN) {
            CHECK(rc == last && (rc != NGX_OK || reply.size == size),
                  "%s: %zu bytes change the verdict from %d to %d", what, n,
                  (int) last, (int) rc);

        } else if (rc == NGX_OK) {
            size = reply.size;
            CHECK(size == n, "%s: %zu bytes give a reply of %zu", what, n,
                  size);
        }

        last = rc;
    }

    return last;
}


static void
good(const char *data, size_t len)
{
    REQUIRE(split(data, data, len) == NGX_OK && reply.size == len,
            "not accepted: %s", data);
}


static void
bad(const char *data, size_t len)
{
    CHECK(split(data, data, len) == NGX_ERROR, "not refused: %s", data);
}


static void
test_values(void)
{
    ngx_autocert_kv_value_t  *v = &reply.value, *e = reply.elts;

#define IS(val, text)                                                         \
    ((val)->str.len == sizeof(text) - 1                                       \
     && memcmp((val)->str.data, text, sizeof(text) - 1) == 0)

    good(S("+OK\r\n"));
    CHECK(v->type == NGX_AUTOCERT_KV_STATUS && IS(v, "OK"), "status");

    good(S("+\r\n"));
    CHECK(v->str.len == 0, "empty status");

    good(S("-ERR no such thing\r\n"));
    CHECK(v->type == NGX_AUTOCERT_KV_ERROR && IS(v, "ERR no such thing"),
          "error");

    good(S(":0\r\n"));
    CHECK(v->type == NGX_AUTOCERT_KV_INTEGER && v->num == 0, "zero");
    good(S(":-2\r\n"));
    CHECK(v->num == -2, "negative integer");
    good(S(":9223372036854775807\r\n"));
    CHECK(v->num == INT64_MAX, "largest integer");
    good(S(":-9223372036854775808\r\n"));
    CHECK(v->num == INT64_MIN, "smallest integer");

    good(S("$5\r\na\r\n\0b\r\n"));
    CHECK(v->type == NGX_AUTOCERT_KV_BULK && !v->nil && IS(v, "a\r\n\0b"),
          "bulk with line ends and a zero byte");
    good(S("$0\r\n\r\n"));
    CHECK(!v->nil && v->str.len == 0, "an empty bulk is not nil");
    good(S("$-1\r\n"));
    CHECK(v->nil && v->str.len == 0, "nil bulk");

    good(S("*0\r\n"));
    CHECK(v->type == NGX_AUTOCERT_KV_ARRAY && !v->nil && reply.nelts == 0,
          "empty array");
    good(S("*-1\r\n"));
    CHECK(v->nil && reply.nelts == 0, "nil array");

    good(S("*5\r\n$3\r\none\r\n:2\r\n$-1\r\n+four\r\n-FIVE\r\n"));
    CHECK(reply.nelts == 5 && e[0].type == NGX_AUTOCERT_KV_BULK
          && IS(&e[0], "one") && e[1].type == NGX_AUTOCERT_KV_INTEGER
          && e[1].num == 2 && e[2].nil && IS(&e[3], "four")
          && e[4].type == NGX_AUTOCERT_KV_ERROR && IS(&e[4], "FIVE"),
          "array with one of each");

    /* a second reply behind the first is left alone */
    CHECK(parse(S("+OK\r\n:7\r\n")) == NGX_OK && reply.size == 5,
          "first of two replies");
    CHECK(parse(S("$2\r\nhi\r\ngarbage")) == NGX_OK && reply.size == 8,
          "bytes after a reply");
}


static void
test_malformed(void)
{
    /* types: none, unknown, and those of RESP3 */
    bad(S("OK\r\n"));
    bad(S("\r\n"));
    bad(S(" +OK\r\n"));
    bad(S("_\r\n"));
    bad(S("#t\r\n"));
    bad(S("%1\r\n+a\r\n+b\r\n"));
    bad(S("=5\r\ntxt:a\r\n"));
    bad(S("HTTP/1.1 400 Bad Request\r\n"));
    bad(S("\0"));

    /* line ends */
    bad(S("+OK\n"));
    bad(S("+OK\rX"));
    bad(S("+O\nK\r\n"));
    bad(S(":1\n"));
    bad(S(":1\r\r\n"));
    bad(S("$2\nhi\r\n"));

    /* numbers */
    bad(S(":\r\n"));
    bad(S(":-\r\n"));
    bad(S(":+1\r\n"));
    bad(S(":-0\r\n"));
    bad(S(":01\r\n"));
    bad(S(":1 \r\n"));
    bad(S(": 1\r\n"));
    bad(S(":0x1\r\n"));
    bad(S(":1-\r\n"));
    bad(S(":9223372036854775808\r\n"));
    bad(S(":-9223372036854775809\r\n"));
    bad(S(":18446744073709551617\r\n"));

    /* lengths */
    bad(S("$\r\n"));
    bad(S("$-2\r\n"));
    bad(S("$-262133\r\n"));
    bad(S("$-9223372036854775808\r\n"));
    bad(S("$9223372036854775807\r\n"));
    bad(S("$4294967296\r\n"));
    bad(S("*\r\n"));
    bad(S("*-2\r\n"));
    bad(S("*129\r\n"));
    bad(S("*4294967297\r\n+a\r\n"));

    /* a bulk that is longer or shorter than announced */
    bad(S("$2\r\nhix\r\n"));
    bad(S("$2\r\nhi\n"));
    bad(S("$2\r\nhi\rx"));
    bad(S("$3\r\nhi\r\n+OK\r\n"));

    /* depth */
    bad(S("*1\r\n*1\r\n+a\r\n"));
    bad(S("*2\r\n+a\r\n*0\r\n"));
    bad(S("*1\r\n*-1\r\n"));
    bad(S("*1\r\n%0\r\n"));
}


/* One reply of len bytes of filler behind a head and before a tail. */
static ngx_int_t
filled(const char *head, size_t len, const char *tail, size_t cut)
{
    char       *p;
    size_t      h = strlen(head), t = strlen(tail);
    ngx_int_t   rc;

    p = malloc(h + len + t);
    if (p == NULL) {
        abort();
    }
    memcpy(p, head, h);
    memset(p + h, 'x', len);
    memcpy(p + h + len, tail, t);

    rc = parse(p, h + len + t - cut);
    free(p);

    return rc;
}


static void
test_limits(void)
{
    char        text[4096], *p;
    ngx_uint_t  i;

    /* "$262133\r\n" and "\r\n" are 11 bytes: exactly 256 KiB in total. */
    CHECK(filled("$262133\r\n", 262133, "\r\n", 0) == NGX_OK
          && reply.size == NGX_AUTOCERT_KV_REPLY_MAX
          && reply.value.str.len == 262133, "largest bulk");
    CHECK(filled("$262133\r\n", 262133, "\r\n", 1) == NGX_AGAIN,
          "largest bulk without its last byte");

    /* refused on the length alone, before a byte of it is stored */
    CHECK(parse(S("$262133\r\n")) == NGX_AGAIN, "announced: the largest bulk");
    CHECK(parse(S("$262134\r\n")) == NGX_ERROR, "announced: one byte more");
    CHECK(parse(S("$1000000000\r\n")) == NGX_ERROR, "announced: 1 GB");

    /* the limit is for the whole array */
    CHECK(filled("*2\r\n$262000\r\n", 262000, "\r\n$100\r\n", 0) == NGX_AGAIN,
          "second bulk fits");
    CHECK(filled("*2\r\n$262000\r\n", 262000, "\r\n$200\r\n", 0) == NGX_ERROR,
          "second bulk does not fit");

    memset(text, 'y', sizeof(text));
    memcpy(text, "\r\n+", 3);
    memcpy(text + 1000, "\r\n", 3);
    CHECK(filled("*2\r\n$262000\r\n", 262000, text, 0) == NGX_ERROR,
          "a line above the limit");
    CHECK(filled("*2\r\n$262000\r\n", 262000, text, 2) == NGX_ERROR,
          "an open line above the limit");
    CHECK(filled("*2\r\n$262000\r\n", 262000, text, 950) == NGX_AGAIN,
          "an open line below the limit");

    /* status and error lines */
    CHECK(filled("+", NGX_AUTOCERT_KV_LINE_MAX, "\r\n", 0) == NGX_OK
          && reply.value.str.len == NGX_AUTOCERT_KV_LINE_MAX, "longest line");
    CHECK(filled("+", NGX_AUTOCERT_KV_LINE_MAX, "", 0) == NGX_AGAIN,
          "longest line, still open");
    CHECK(filled("-", NGX_AUTOCERT_KV_LINE_MAX + 1, "\r\n", 0) == NGX_ERROR,
          "line too long");
    CHECK(filled("-", NGX_AUTOCERT_KV_LINE_MAX + 1, "", 0) == NGX_ERROR,
          "open line too long");

    /* a full array */
    p = text + sprintf(text, "*%d\r\n", NGX_AUTOCERT_KV_ELTS_MAX);
    for (i = 0; i < NGX_AUTOCERT_KV_ELTS_MAX; i++) {
        p += sprintf(p, ":%d\r\n", (int) i);
    }
    CHECK(split("full array", text, p - text) == NGX_OK
          && reply.nelts == NGX_AUTOCERT_KV_ELTS_MAX
          && reply.elts[NGX_AUTOCERT_KV_ELTS_MAX - 1].num
             == NGX_AUTOCERT_KV_ELTS_MAX - 1, "full array");
}


/* Random strings of the bytes that matter: any verdict, but only one. */
static void
test_random(void)
{
    static const char  set[] = "+-:$**$:0112\r\n\r\n\r\nx";
    char               s[24];
    size_t             i, len;
    unsigned           n, ok = 0;
    uint32_t           x = 2463534242U;

    for (n = 0; n < 200000; n++) {
        for (i = 0; i < sizeof(s); i++) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            s[i] = set[x % (sizeof(set) - 1)];
        }
        len = 1 + x % sizeof(s);

        ok += split("random", s, len) == NGX_OK;
    }

    CHECK(ok > 100, "only %u random replies were complete", ok);
}


static void
test_error_code(void)
{
    ngx_uint_t  i;
    ngx_str_t   code;

    static const struct {
        const char  *line, *code;
    } t[] = {
        { "-WRONGPASS invalid username-password pair\r\n", "WRONGPASS" },
        { "-OOM\r\n", "OOM" },
        { "-ERR unknown command 'AUTH', with args: 'secret'\r\n", "ERR" },
        { "-secret\r\n", "unknown error" },
        { "-ERRsecret x\r\n", "unknown error" },
        { "-ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJ x\r\n", "unknown error" },
        { "-\r\n", "unknown error" },
        { "+OK\r\n", "unknown error" },
    };

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        REQUIRE(parse(t[i].line, strlen(t[i].line)) == NGX_OK, "%s",
                t[i].line);
        code = ngx_autocert_kv_error_code(&reply.value);
        CHECK(code.len == strlen(t[i].code)
              && memcmp(code.data, t[i].code, code.len) == 0,
              "code of %s: %.*s", t[i].line, (int) code.len, code.data);
    }
}


int
main(void)
{
    test_values();
    test_malformed();
    test_limits();
    test_random();
    test_error_code();
    free(block);

    if (failures) {
        printf("test_kv_reply: %u of %u checks failed\n", failures, checks);
        return 1;
    }

    printf("test_kv_reply: %u checks passed\n", checks);
    return 0;
}
