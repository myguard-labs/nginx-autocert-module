/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_resolvconf -- read "nameserver" lines from a resolv.conf buffer.
 *
 * Pure parsing without file access or logging, so the unit test can compile it
 * on its own. The caller reads the file and reports what was skipped.
 */

#ifndef _NGX_AUTOCERT_RESOLVCONF_H_INCLUDED_
#define _NGX_AUTOCERT_RESOLVCONF_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>


/* As many name servers as the C library uses (MAXNS). */
#define NGX_AUTOCERT_RESOLVCONF_MAX_NS  3


/*
 * Find the next "nameserver" line in [*pos, last) and set value to its
 * address text, which may be empty. Like the C library, the keyword must start
 * the line and be followed by a space or tab, and text after the address is
 * ignored. Comment lines never match. Returns NGX_OK, or NGX_DONE at the end.
 */
static ngx_inline ngx_int_t
ngx_autocert_resolvconf_next(u_char **pos, u_char *last, ngx_str_t *value)
{
    u_char              *p, *line, *eol;
    static const size_t  klen = sizeof("nameserver") - 1;

    while (*pos < last) {
        line = *pos;
        eol = ngx_strlchr(line, last, '\n');
        if (eol == NULL) {
            eol = last;
        }
        *pos = (eol < last) ? eol + 1 : last;

        if ((size_t) (eol - line) <= klen
            || ngx_strncmp(line, "nameserver", klen) != 0
            || (line[klen] != ' ' && line[klen] != '\t'))
        {
            continue;
        }

        p = line + klen;
        while (p < eol && (*p == ' ' || *p == '\t')) {
            p++;
        }

        value->data = p;
        while (p < eol && *p != ' ' && *p != '\t' && *p != '\r') {
            p++;
        }
        value->len = p - value->data;

        return NGX_OK;
    }

    return NGX_DONE;
}


/*
 * Address family of a nameserver value nginx can send queries to, or 0.
 * A scoped address (fe80::1%eth0) and a link-local one without its scope are
 * unusable: nginx has no way to name the interface.
 */
static ngx_inline int
ngx_autocert_resolvconf_family(ngx_str_t *value)
{
#if (NGX_HAVE_INET6)
    u_char  addr[16];
#endif

    if (value->len == 0) {
        return 0;
    }

    if (ngx_inet_addr(value->data, value->len) != INADDR_NONE) {
        return AF_INET;
    }

#if (NGX_HAVE_INET6)
    if (ngx_inet6_addr(value->data, value->len, addr) == NGX_OK
        && !(addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80))
    {
        return AF_INET6;
    }
#endif

    return 0;
}


#endif /* _NGX_AUTOCERT_RESOLVCONF_H_INCLUDED_ */
