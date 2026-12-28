/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_ident — identifier classification + store-segment mapping
 * helpers, shared across the CORE and HTTP modules AND the standalone crypto
 * unit tests (M3/M8).
 *
 * Deliberately http-free: it pulls only ngx_core.h + openssl/x509v3.h, never
 * <ngx_http.h>. ngx_http_autocert_crypto.c needs ngx_autocert_str_is_ip /
 * ngx_autocert_cert_covers but is compiled standalone by the crypto/cert-expiry
 * unit-test jobs with only the core/event/os include paths — dragging the HTTP
 * config struct header (and its <ngx_http.h>) in there broke that build. Keep
 * the pure ident helpers here and the http-dependent config structs in
 * ngx_http_autocert_conf.h, which includes this file.
 */

#ifndef _NGX_AUTOCERT_IDENT_H_INCLUDED_
#define _NGX_AUTOCERT_IDENT_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/x509v3.h>
#include <openssl/sha.h>


/*
 * D4 wildcard (#16): map an issuable name to its on-disk store segment. A
 * wildcard name "*.example.com" is stored under "_wildcard_.example.com".
 * If that segment exceeds a 255-byte filesystem component, use a SHA-256
 * name instead. The classical writer uses a short hashed staging sibling
 * when adding ".tmp" would overflow. Existing wildcard live directories
 * retain their names. Every other name maps to itself. Writes into buf (cap
 * bytes, no NUL) and returns the written length, or 0 if it would not fit.
 * Shared by the driver freshness check, the
 * order store writer, and the serve cache key so all three agree on the dir.
 *
 * static ngx_inline in the shared header: each TU that uses it gets its own
 * copy, and TUs that include the header without using it don't warn under
 * -Werror (inline suppresses the unused-function diagnostic).
 */
#define NGX_AUTOCERT_WILDCARD_SEG  "_wildcard_."
#define NGX_AUTOCERT_WILDCARD_HASH_SEG  "_wildcard_sha256_"
#define NGX_AUTOCERT_STORE_SEG_LIMIT  255
#define NGX_AUTOCERT_STAGE_SEG_LIMIT  251

/* IPv6 store-key prefix. An IPv6 identifier is stored under a normalized,
 * fully-expanded 8-group hex segment with ':' rendered as '-' — a durable
 * on-disk contract (2001:db8::1 -> _ip6_2001-0db8-0000-...-0001). IPv4 needs no
 * mapping (no path-illegal chars) and is stored verbatim like a dns name. Do
 * NOT change this encoding: it orphans every stored IPv6 cert. */
#define NGX_AUTOCERT_IP6_SEG       "_ip6_"

/* "_ip6_" + 8 groups of 4 hex + 7 '-' separators. */
#define NGX_AUTOCERT_IP6_SEG_LEN                                               \
    ( sizeof( NGX_AUTOCERT_IP6_SEG ) - 1 + 8 * 4 + 7 )

/* Keep the existing caller buffer size; mapped wildcard segments are
 * shorter. */
#define NGX_AUTOCERT_DOMAIN_SEG_MAX  288


/* Safe profile token: [A-Za-z0-9._-] only. An empty string passes. */
static ngx_inline ngx_uint_t
ngx_autocert_profile_token_valid(const ngx_str_t *s)
{
    size_t  i;
    u_char  ch;

    for (i = 0; i < s->len; i++) {
        ch = s->data[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
              || (ch >= '0' && ch <= '9')
              || ch == '.' || ch == '_' || ch == '-'))
        {
            return 0;
        }
    }

    return 1;
}


/* Classify an identifier as IPv4, IPv6, or a dns name. Returns the address
 * family (AF_INET / AF_INET6) for an IP literal, or 0 for a dns name. Mirrors
 * angie's ngx_acme_str_is_ip: ngx_inet_addr for v4, ngx_inet6_addr for v6. The
 * v6 result is written to out6 (when non-NULL) so the fs-segment mapper can
 * reuse the parse instead of parsing twice. */
static ngx_inline int
ngx_autocert_str_is_ip(const ngx_str_t *name, struct in6_addr *out6)
{
    in_addr_t        v4;
#if (NGX_HAVE_INET6)
    struct in6_addr  v6;
#endif

    /* ngx_inet_addr returns INADDR_NONE (0xffffffff) both on parse failure AND
     * for the valid all-ones address 255.255.255.255, so that one literal would
     * be misread as a non-IP. Disambiguate by matching the literal explicitly:
     * a real 255.255.255.255 is IPv4, a parse failure falls through to IPv6. */
    v4 = ngx_inet_addr(name->data, name->len);
    if (v4 != INADDR_NONE
        || (name->len == sizeof("255.255.255.255") - 1
            && ngx_strncmp(name->data, "255.255.255.255", name->len) == 0))
    {
        return AF_INET;
    }

#if (NGX_HAVE_INET6)
    if (ngx_inet6_addr(name->data, name->len, v6.s6_addr) == NGX_OK) {
        if (out6 != NULL) {
            *out6 = v6;
        }
        return AF_INET6;
    }
#endif

    return 0;
}


/*
 * Config-time shape check for an issuable DNS name (concrete or the sole
 * leading-label wildcard "*.rest" ngx_http_autocert_is_wildcard already
 * accepted). Rejects anything that would corrupt the ACME order JSON
 * (ngx_autocert_order.c embeds the name verbatim, unescaped) or that is not a
 * legal LDH hostname per RFC 1035/1123: total length, per-label length,
 * leading/trailing/embedded hyphen, and the LDH charset (letters, digits,
 * hyphen; '.' as the label separator). An IDNA/punycode label ("xn--...") is
 * plain LDH and passes unchanged — this never decodes punycode, it only
 * enforces the wire charset ACME itself requires. Skip entirely for an IP
 * literal (classified by ngx_autocert_str_is_ip before this is reached) and
 * strip a leading "*." before scanning so a wildcard's "rest" is checked like
 * any other name.
 *
 * Deliberately NOT ngx_autocert_requests_normalize (ngx_autocert_requests.c):
 * that helper is vendored verbatim, hidden-visibility, into two separate .so
 * files under an ABI contract with nginx-label-autoconf-module and must not
 * gain a new caller or a new accepted shape (it also hard-rejects '*', so it
 * cannot validate a wildcard's "rest" without changing that contract).
 */
static ngx_inline ngx_uint_t
ngx_autocert_dns_name_valid(const ngx_str_t *name)
{
    u_char      *p, *end;
    size_t       label_len;

    if (name->len >= 2 && name->data[0] == '*' && name->data[1] == '.') {
        p = name->data + 2;
    } else {
        p = name->data;
    }

    end = name->data + name->len;

    /*
     * The 253-byte cap is on the WHOLE name, not on the part after a stripped
     * "*." -- measuring only the suffix let a wildcard buy two extra bytes and
     * accepted a 255-byte name.
     */
    if (p >= end || name->len > 253) {
        return 0;
    }

    label_len = 0;

    for (; p < end; p++) {
        if (*p == '.') {
            if (label_len == 0) {
                return 0;               /* leading/empty/consecutive dot */
            }
            if (p[-1] == '-') {
                return 0;               /* label ends in a hyphen */
            }
            label_len = 0;
            continue;
        }

        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')
              || (*p >= '0' && *p <= '9') || *p == '-'))
        {
            return 0;                   /* not LDH */
        }

        if (*p == '-' && label_len == 0) {
            return 0;                   /* label starts with a hyphen */
        }

        if (++label_len > 63) {
            return 0;                   /* label too long */
        }
    }

    if (label_len == 0 || end[-1] == '-') {
        return 0;                       /* trailing dot, or trailing hyphen */
    }

    return 1;
}


/* A leaf for a wildcard identifier must carry the wildcard SAN itself.
 * Checking a concrete probe such as x.example.com also accepts an exact
 * x.example.com SAN, which would publish a certificate for the wrong
 * identifier. Returns X509_check_host's result as ngx_autocert_cert_check
 * does; an identifier that is not a wildcard is 0. */
static ngx_inline int
ngx_autocert_wildcard_check(X509 *leaf, const ngx_str_t *id)
{
    if (id->len <= 2 || id->data[0] != '*' || id->data[1] != '.') {
        return 0;
    }

    return X509_check_host(leaf, (char *) id->data, id->len,
                           X509_CHECK_FLAG_NO_WILDCARDS
                           | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, NULL);
}


/* Check that an X.509 leaf covers the identifier `id`. A dns name goes
 * through X509_check_host against the leaf's dNSName SANs, a wildcard "*.rest"
 * through ngx_autocert_wildcard_check; an IP identifier goes through
 * X509_check_ip_asc against its iPAddress SANs (the two never cross-match).
 * Returns OpenSSL's result: 1 on match, 0 on no match, negative on error; an
 * over-long IP identifier is 0. A wildcard SAN covers a host only as a full
 * left-most label (*.example.com); OpenSSL otherwise also takes a partial
 * label such as w*.example.com, which strict verifiers reject. A failed SAN
 * decode also returns 0 and queues its cause, so a caller that must tell an
 * allocation failure from a mismatch clears the error queue first. The IP
 * path copies into a bounded stack buffer, so `id` need not be
 * NUL-terminated. */
static ngx_inline int
ngx_autocert_cert_check(X509 *leaf, const ngx_str_t *id)
{
    u_char  ipbuf[NGX_INET6_ADDRSTRLEN + 1];

    if (ngx_autocert_str_is_ip(id, NULL) != 0) {
        if (id->len >= sizeof(ipbuf)) {
            return 0;
        }
        ngx_memcpy(ipbuf, id->data, id->len);
        ipbuf[id->len] = '\0';
        return X509_check_ip_asc(leaf, (char *) ipbuf, 0);
    }

    if (id->len > 2 && id->data[0] == '*' && id->data[1] == '.') {
        return ngx_autocert_wildcard_check(leaf, id);
    }

    return X509_check_host(leaf, (char *) id->data, id->len,
                           X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, NULL);
}


/* ngx_autocert_cert_check as a verdict: 1 on match, 0 otherwise. */
static ngx_inline int
ngx_autocert_cert_covers(X509 *leaf, const ngx_str_t *id)
{
    return ngx_autocert_cert_check(leaf, id) == 1;
}


/* The PQ exact-name check: ngx_autocert_cert_check against the SANs alone.
 * OpenSSL falls back to the subject CN when a leaf has no dNSName SAN, and
 * when it carries duplicate SAN extensions (the lookup then returns none
 * and queues no error), so a CN could stand in for the SAN the publisher
 * requires. NEVER_CHECK_SUBJECT makes both a mismatch. An IP identifier is
 * only ever matched against iPAddress SANs. Returns as
 * ngx_autocert_cert_check does. */
static ngx_inline int
ngx_autocert_pq_name_check(X509 *leaf, const ngx_str_t *id)
{
    if (ngx_autocert_str_is_ip(id, NULL) != 0) {
        return ngx_autocert_cert_check(leaf, id);
    }

    return X509_check_host(leaf, (char *) id->data, id->len,
                           X509_CHECK_FLAG_NEVER_CHECK_SUBJECT
                           | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, NULL);
}


/* ngx_autocert_wildcard_check as a verdict: 1 on match, 0 otherwise. */
static ngx_inline int
ngx_autocert_pq_wildcard_covers(X509 *leaf, const ngx_str_t *id)
{
    return ngx_autocert_wildcard_check(leaf, id) == 1;
}


/* The publisher's name check on a downloaded leaf: 1 when it may replace
 * the live certificate for `domain`, 0 otherwise. A wildcard order requires
 * the wildcard SAN itself. A PQ snapshot is stored under the requested
 * identifier and the worker reads it back with the SAN-only checks, so for a
 * concrete identifier a PQ order requires a SAN without the CN fallback
 * (ngx_autocert_pq_name_check). A classical order keeps
 * ngx_autocert_cert_covers. */
static ngx_inline int
ngx_autocert_publish_covers(X509 *leaf, const ngx_str_t *domain,
    ngx_uint_t pqc)
{
    ngx_uint_t wildcard;

    if (pqc) {
        wildcard = domain->len > 2
                   && domain->data[0] == '*' && domain->data[1] == '.';

        return wildcard ? ngx_autocert_pq_wildcard_covers(leaf, domain)
                        : ngx_autocert_pq_name_check(leaf, domain) == 1;
    }

    return ngx_autocert_cert_covers(leaf, domain);
}


static ngx_inline size_t
ngx_autocert_wildcard_hash_segment(u_char *buf, size_t cap, ngx_str_t *name)
{
    u_char           *p;
    u_char            digest[SHA256_DIGEST_LENGTH];
    ngx_uint_t        i;
    size_t            need;
    static const u_char hex[] = "0123456789abcdef";

    need = sizeof(NGX_AUTOCERT_WILDCARD_HASH_SEG) - 1
           + 2 * SHA256_DIGEST_LENGTH;
    if (need > cap || SHA256(name->data, name->len, digest) == NULL) {
        return 0;
    }
    p = ngx_cpymem(buf, NGX_AUTOCERT_WILDCARD_HASH_SEG,
                   sizeof(NGX_AUTOCERT_WILDCARD_HASH_SEG) - 1);
    for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        *p++ = hex[digest[i] >> 4];
        *p++ = hex[digest[i] & 15];
    }
    return need;
}


static ngx_inline size_t
ngx_autocert_fs_segment(u_char *buf, size_t cap, ngx_str_t *name)
{
    u_char          *p;
    size_t           rest, need;
    ngx_uint_t       i;
    struct in6_addr  v6;

    if (name->len >= 2 && name->data[0] == '*' && name->data[1] == '.') {
        rest = name->len - 2;                         /* after the "*." */
        need = sizeof(NGX_AUTOCERT_WILDCARD_SEG) - 1 + rest;
        if (need > NGX_AUTOCERT_STORE_SEG_LIMIT) {
            return ngx_autocert_wildcard_hash_segment(buf, cap, name);
        }
        if (need > cap) {
            return 0;
        }
        p = ngx_cpymem(buf, NGX_AUTOCERT_WILDCARD_SEG,
                       sizeof(NGX_AUTOCERT_WILDCARD_SEG) - 1);
        ngx_memcpy(p, name->data + 2, rest);
        return need;
    }

    /* IPv6 literal: normalize to "_ip6_" + 8 zero-padded hex groups joined by
     * '-'. IPv4 falls through to the verbatim copy below (no illegal chars). */
    if (ngx_autocert_str_is_ip(name, &v6) == AF_INET6) {
        if (NGX_AUTOCERT_IP6_SEG_LEN > cap) {
            return 0;
        }
        p = ngx_cpymem(buf, NGX_AUTOCERT_IP6_SEG,
                       sizeof(NGX_AUTOCERT_IP6_SEG) - 1);
        for (i = 0; i < 8; i++) {
            if (i != 0) {
                *p++ = '-';
            }
            p = ngx_sprintf(p, "%04xd",
                            (v6.s6_addr[i * 2] << 8) | v6.s6_addr[i * 2 + 1]);
        }
        return (size_t) (p - buf);
    }

    if (name->len > cap) {
        return 0;
    }
    ngx_memcpy(buf, name->data, name->len);
    return name->len;
}


/* The classical writer needs a staging sibling. Keep the historical name
 * whenever it fits; a 252-255-byte wildcard live name gets a short staging
 * sibling while its existing live directory remains readable. */
static ngx_inline size_t
ngx_autocert_fs_staging_segment(u_char *buf, size_t cap, ngx_str_t *name)
{
    size_t  n;

    if (name->len >= 2 && name->data[0] == '*' && name->data[1] == '.'
        && sizeof(NGX_AUTOCERT_WILDCARD_SEG) - 1 + name->len - 2
           > NGX_AUTOCERT_STAGE_SEG_LIMIT)
    {
        n = ngx_autocert_wildcard_hash_segment(buf, cap, name);
    } else {
        n = ngx_autocert_fs_segment(buf, cap, name);
    }
    if (n == 0 || n + sizeof(".tmp") > cap
        || n + sizeof(".tmp") - 1 > NGX_AUTOCERT_STORE_SEG_LIMIT)
    {
        return 0;
    }
    ngx_memcpy(buf + n, ".tmp", sizeof(".tmp"));
    return n + sizeof(".tmp") - 1;
}


#endif /* _NGX_AUTOCERT_IDENT_H_INCLUDED_ */
