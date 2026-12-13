/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the Retry-After HTTP-date shape check that guards PQ
 * alternate polls (ngx_autocert_order.c). ngx_parse_http_time() reads the
 * date and time fields but ignores the zone and any text after the seconds,
 * so "Sun, 06 Nov 1994 08:49:37 XYZ" parsed like the GMT form. The check
 * accepts exactly the three RFC 9110 5.6.7 forms before the parser runs.
 *
 * The functions are static, so ci/tests/unit/extract_http_date.sh slices
 * them from the shipped source. Exit 0 = all pass.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <stdio.h>

#include "generated_http_date.inc"


static int  failures;


static void
check(const char *value, ngx_uint_t want)
{
    ngx_str_t  v;

    v.data = (u_char *) value;
    v.len = strlen(value);

    if (ngx_autocert_order_http_date(&v) != want) {
        fprintf(stderr, "FAIL: %s \"%s\"\n", want ? "accept" : "reject", value);
        failures++;
        return;
    }

    fprintf(stderr, "ok:   %s \"%s\"\n", want ? "accept" : "reject", value);
}


int
main(void)
{
    /* the three forms, every day and month name */
    check("Sun, 06 Nov 1994 08:49:37 GMT", 1);
    check("Sunday, 06-Nov-94 08:49:37 GMT", 1);
    check("Sun Nov  6 08:49:37 1994", 1);
    check("Sun Nov 16 08:49:37 1994", 1);
    check("Mon, 31 Jan 2028 00:00:00 GMT", 1);
    check("Tuesday, 29-Feb-28 23:59:59 GMT", 1);
    check("Wednesday, 01-Mar-28 12:00:00 GMT", 1);
    check("Thu Apr  1 00:00:00 2027", 1);
    check("Fri, 07 May 2027 00:00:00 GMT", 1);
    check("Saturday, 12-Jun-27 00:00:00 GMT", 1);
    check("Sat, 31 Jul 2027 00:00:00 GMT", 1);
    check("Thu, 05 Aug 2027 00:00:00 GMT", 1);
    check("Tue, 07 Sep 2027 00:00:00 GMT", 1);
    check("Fri, 01 Oct 2027 00:00:00 GMT", 1);
    check("Wed, 01 Dec 2027 00:00:00 GMT", 1);

    /* a zone other than GMT, or text after the date */
    check("Sun, 06 Nov 1994 08:49:37 XYZ", 0);
    check("Sun, 06 Nov 1994 08:49:37 gmt", 0);
    check("Sun, 06 Nov 1994 08:49:37 UTC", 0);
    check("Sun, 06 Nov 1994 08:49:37", 0);
    check("Sun, 06 Nov 1994 08:49:37 GMT ", 0);
    check("Sun, 06 Nov 1994 08:49:37 GMTX", 0);
    check("Sunday, 06-Nov-94 08:49:37 PST", 0);
    check("Sun Nov  6 08:49:37 1994 GMT", 0);
    check("Sun Nov  6 08:49:37 19945", 0);

    /* wrong day or month names, case or separators */
    check("Sux, 06 Nov 1994 08:49:37 GMT", 0);
    check("sun, 06 Nov 1994 08:49:37 GMT", 0);
    check("Sun, 06 Nxv 1994 08:49:37 GMT", 0);
    check("Sun, 06 nov 1994 08:49:37 GMT", 0);
    check("Sunday, 06 Nov 1994 08:49:37 GMT", 0);
    check("Sun, 06-Nov-94 08:49:37 GMT", 0);
    check("Sundayx, 06-Nov-94 08:49:37 GMT", 0);
    check("Sun Nov 6 08:49:37 1994", 0);
    check("Sun, 6 Nov 1994 08:49:37 GMT", 0);
    check("Sun, 06 Nov 1994 8:49:37 GMT", 0);
    check("Sun, 06 Nov 1994 08-49-37 GMT", 0);

    /* not a date at all */
    check("", 0);
    check("Sun", 0);
    check("Sun,", 0);
    check("120", 0);
    check("soon", 0);

    return failures != 0;
}
