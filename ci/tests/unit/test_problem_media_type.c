/*
 * Copyright (C) 2027 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef unsigned char u_char;
typedef uintptr_t ngx_uint_t;
typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

#define ngx_strncasecmp(a, b, n) strncasecmp((const char *) (a), \
                                            (const char *) (b), (n))
#define ngx_strchr(s, c) strchr((const char *) (s), (c))

#include "generated_problem_media_type.inc"


#define PROBLEM  "application/problem+json"
#define CASE(name, value, match) { name, value, sizeof(value) - 1, match }


int
main(void)
{
    static const struct {
        const char  *name;
        const char  *value;
        size_t       len;
        ngx_uint_t   match;
    } cases[] = {
        CASE("exact", PROBLEM, 1),
        CASE("case insensitive", "APPLICATION/Problem+JSON", 1),
        CASE("trailing OWS", PROBLEM " \t", 1),
        CASE("token parameter", PROBLEM ";charset=UTF-8", 1),
        CASE("empty slots and OWS", PROBLEM "\t ; \t; a=x \t;\t ; ", 1),
        CASE("duplicate names", PROBLEM ";z=first;A=1;Z=last", 1),
        CASE("token punctuation", PROBLEM ";!#$%&'*+-.^_`|~=0", 1),
        CASE("empty quoted value", PROBLEM ";a=\"\"", 1),
        CASE("quoted delimiters", PROBLEM ";a=\"x;y= z, w\t\";b=2", 1),
        CASE("quoted pairs", PROBLEM ";a=\"\\\"\\\\\\\t\\q\"", 1),
        CASE("quoted obs-text", PROBLEM ";a=\"\x80\\\xff\"", 1),
        CASE("empty input", "", 0),
        CASE("short type", "application/problem+jso", 0),
        CASE("subtype extension", PROBLEM "-extra", 0),
        CASE("other type", "application/json", 0),
        CASE("leading whitespace", " " PROBLEM, 0),
        CASE("missing semicolon", PROBLEM " a=b", 0),
        CASE("bare parameter", PROBLEM ";a", 0),
        CASE("missing name", PROBLEM ";=b", 0),
        CASE("missing value", PROBLEM ";a=", 0),
        CASE("space before equals", PROBLEM ";a =b", 0),
        CASE("tab after equals", PROBLEM ";a=\tb", 0),
        CASE("invalid token octet", PROBLEM ";a=b/c", 0),
        CASE("NUL in token", PROBLEM ";a=b\0c", 0),
        CASE("unclosed quote", PROBLEM ";a=\"x", 0),
        CASE("text after quote", PROBLEM ";a=\"x\"y", 0),
        CASE("control in quote", PROBLEM ";a=\"x\ny\"", 0),
        CASE("escaped DEL", PROBLEM ";a=\"\\\x7f\"", 0),
        CASE("trailing text", PROBLEM ";a=b tail", 0),
        { "truncated quoted pair", PROBLEM ";a=\"x\\y\"",
          sizeof(PROBLEM ";a=\"x\\") - 1, 0 },
    };

    size_t       i;
    int          failures;
    ngx_str_t    type;
    ngx_uint_t   got;

    failures = 0;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        /* Give ASan a boundary at the precise field end, with no NUL. */
        type.len = cases[i].len;
        type.data = NULL;
        if (type.len != 0) {
            type.data = malloc(type.len);
            if (type.data == NULL) {
                fputs("FAIL: fixture allocation\n", stderr);
                return 2;
            }
            memcpy(type.data, cases[i].value, type.len);
        }

        got = ngx_autocert_account_problem_media_type(&type);
        free(type.data);
        if (got != cases[i].match) {
            fprintf(stderr, "FAIL: %s: expected %d, got %d\n",
                    cases[i].name, (int) cases[i].match, (int) got);
            failures++;
        }
    }

    if (failures != 0) {
        return 1;
    }

    printf("problem media type: %zu cases passed\n",
           sizeof(cases) / sizeof(cases[0]));
    return 0;
}
