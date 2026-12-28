/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Unit tests for ngx_autocert_resolvconf.h: which lines count as a
 * "nameserver" line, and which addresses nginx can send queries to.
 *
 * Exit 0 = all pass; non-zero otherwise.
 */

#include <ngx_config.h>
#include <ngx_core.h>

/* Log + cycle stubs referenced by the linked nginx string/inet objects. */
volatile ngx_cycle_t  *ngx_cycle;

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    (void) level; (void) log; (void) err; (void) fmt;
}

#include "../../../src/ngx_autocert_resolvconf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


static int  failures;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)


/*
 * Parse len bytes from an exact-size heap copy, so a sanitizer build catches a
 * read past the end, and join the values as "a|b|". Returns a static buffer.
 */
static const char *
parse(const char *text, size_t len)
{
    static char  out[512];
    u_char      *buf, *p;
    size_t       used = 0;
    ngx_str_t    value;

    buf = malloc(len ? len : 1);
    if (buf == NULL) {
        abort();
    }
    memcpy(buf, text, len);

    out[0] = '\0';
    p = buf;
    while (ngx_autocert_resolvconf_next(&p, buf + len, &value) == NGX_OK) {
        used += snprintf(out + used, sizeof(out) - used, "%.*s|",
                         (int) value.len, (char *) value.data);
    }

    free(buf);
    return out;
}

#define PARSE(text, want, msg)                                                \
    CHECK(strcmp(parse(text, sizeof(text) - 1), want) == 0, msg)


static int
family(const char *text)
{
    ngx_str_t  value;

    value.data = (u_char *) text;
    value.len = strlen(text);

    return ngx_autocert_resolvconf_family(&value);
}


int
main(void)
{
    PARSE("", "", "empty file");
    PARSE("\n\n", "", "blank lines");
    PARSE("nameserver 192.0.2.1\n", "192.0.2.1|", "one server");
    PARSE("nameserver 192.0.2.1", "192.0.2.1|", "no final newline");
    PARSE("nameserver \t 192.0.2.1  \t\n", "192.0.2.1|", "spaces and tabs");
    PARSE("nameserver\t192.0.2.1\n", "192.0.2.1|", "tab separator");
    PARSE("nameserver 192.0.2.1\r\nnameserver 192.0.2.2\r\n",
          "192.0.2.1|192.0.2.2|", "CRLF");
    PARSE("nameserver 192.0.2.1 # local\n", "192.0.2.1|", "trailing text");
    PARSE("# nameserver 192.0.2.1\n;nameserver 192.0.2.2\n"
          "#nameserver 192.0.2.3\n", "", "comments");
    PARSE(" nameserver 192.0.2.1\n", "", "keyword must start the line");
    PARSE("nameservers 192.0.2.1\nnameserver192.0.2.1\nNAMESERVER 192.0.2.1\n",
          "", "other keywords");
    PARSE("search example.com\noptions ndots:2\nnameserver 2001:db8::1\n",
          "2001:db8::1|", "other options");
    PARSE("nameserver\nnameserver", "", "keyword without a separator");
    PARSE("nameserver \nnameserver ", "||", "empty value");
    PARSE("nameserve", "", "truncated keyword");
    PARSE("nameserver 1\nnameserver 2\nnameserver 3\nnameserver 4\n",
          "1|2|3|4|", "the caller applies the limit");

    CHECK(family("192.0.2.1") == AF_INET, "IPv4");
    CHECK(family("127.0.0.53") == AF_INET, "loopback stub");
    CHECK(family("") == 0, "empty");
    CHECK(family("dns.example.com") == 0, "host name");
    CHECK(family("192.0.2") == 0, "short IPv4");
    CHECK(family("192.0.2.256") == 0, "IPv4 octet out of range");
    CHECK(family("192.0.2.1:53") == 0, "IPv4 with a port");
    CHECK(family("255.255.255.255") == 0, "broadcast");
    CHECK(family("[2001:db8::1]") == 0, "bracketed IPv6");
    CHECK(family("fe80::1%eth0") == 0, "scoped IPv6");
    CHECK(family("fe80::1") == 0, "link-local without a scope");
    CHECK(family("febf::1") == 0, "end of the link-local range");
#if (NGX_HAVE_INET6)
    CHECK(family("2001:db8::1") == AF_INET6, "IPv6");
    CHECK(family("::1") == AF_INET6, "IPv6 loopback");
    CHECK(family("fec0::1") == AF_INET6, "just past the link-local range");
#endif

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    fprintf(stderr, "all checks passed\n");
    return 0;
}
