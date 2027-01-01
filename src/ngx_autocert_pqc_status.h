/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The fixed name lists behind the post-quantum diagnostics: startup notices
 * and autocert_metrics labels. Every label comes from one of these lists, so
 * nothing a client or a CA sends can create a series. Pure functions, driven
 * by ci/tests/unit/test_metrics.c.
 */

#ifndef _NGX_AUTOCERT_PQC_STATUS_H_INCLUDED_
#define _NGX_AUTOCERT_PQC_STATUS_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>


/* autocert_pqc values, in the order of their ngx_autocert_pqc_mode_e bits. */
#define NGX_AUTOCERT_PQC_NMODES        4

/* One name per ngx_autocert_pqc_status_e value. */
#define NGX_AUTOCERT_PQC_NREASONS      14
#define NGX_AUTOCERT_PQC_REASON_ORDER  9    /* pq-order-configured */

/* CA group outcomes: the reasons, mixed modes, and strict refusal. */
#define NGX_AUTOCERT_PQC_CA_MIXED      NGX_AUTOCERT_PQC_NREASONS
#define NGX_AUTOCERT_PQC_CA_STRICT_REFUSED     (NGX_AUTOCERT_PQC_NREASONS + 1)
#define NGX_AUTOCERT_PQC_NCA           (NGX_AUTOCERT_PQC_NREASONS + 2)

/* What a handshake negotiated. */
#define NGX_AUTOCERT_HS_HYBRID         0
#define NGX_AUTOCERT_HS_PQ             1
#define NGX_AUTOCERT_HS_CLASSICAL      2
#define NGX_AUTOCERT_HS_GROUP_OTHER    3
#define NGX_AUTOCERT_HS_NGROUPS        4

#define NGX_AUTOCERT_HS_MLDSA          0
#define NGX_AUTOCERT_HS_ECDSA          1
#define NGX_AUTOCERT_HS_RSA            2
#define NGX_AUTOCERT_HS_RESUMED        3
#define NGX_AUTOCERT_HS_AUTH_OTHER     4
#define NGX_AUTOCERT_HS_NAUTHS         5


static ngx_inline const char *
ngx_autocert_pqc_mode_name(ngx_uint_t index)
{
    static const char *const  names[NGX_AUTOCERT_PQC_NMODES] = {
        "auto", "off", "require", "hybrid"
    };

    return index < NGX_AUTOCERT_PQC_NMODES ? names[index] : "other";
}


/* The list index of a ngx_autocert_pqc_mode_e bit; NMODES for anything else. */
static ngx_inline ngx_uint_t
ngx_autocert_pqc_mode_index(ngx_uint_t mode)
{
    ngx_uint_t  i;

    for (i = 0; i < NGX_AUTOCERT_PQC_NMODES; i++) {
        if (mode == (ngx_uint_t) 1 << i) {
            break;
        }
    }

    return i;
}


static ngx_inline const char *
ngx_autocert_pqc_reason_name(ngx_uint_t status)
{
    static const char *const  names[NGX_AUTOCERT_PQC_NREASONS] = {
        "disabled",
        "no-tls-context",
        "operator-groups",
        "tls13-disabled",
        "backend-algorithms-unavailable",
        "early-sni-hook-unavailable",
        "custom-ca-unqualified",
        "classic-profile",
        "not-implemented",
        "pq-order-configured",
        "hybrid-groups-configured",
        "openssl-conf-groups",
        "require-groups-enforced",
        "no-threads"
    };

    return status < NGX_AUTOCERT_PQC_NREASONS ? names[status] : "other";
}


static ngx_inline const char *
ngx_autocert_pqc_ca_name(ngx_uint_t status)
{
    if (status == NGX_AUTOCERT_PQC_CA_MIXED) {
        return "mixed-server-modes";
    }

    return status == NGX_AUTOCERT_PQC_CA_STRICT_REFUSED
           ? "strict-policy-refused" : ngx_autocert_pqc_reason_name(status);
}


/*
 * What a CA group orders. profile: the group has the PQ order profile; modes:
 * the OR of its servers' mode bits (hybrid counted as auto); acme: the status
 * collected from an auto server, or a require server in test builds when no
 * auto status has been collected.
 */
static ngx_inline ngx_uint_t
ngx_autocert_pqc_ca_status(ngx_uint_t profile, ngx_uint_t modes,
    ngx_uint_t acme)
{
    if (profile) {
        return NGX_AUTOCERT_PQC_REASON_ORDER;
    }

    if (modes == 2) {                       /* every server is off */
        return 0;
    }

    if (acme != NGX_AUTOCERT_PQC_REASON_ORDER) {
        return acme;
    }

    if (modes == 4) {                       /* every server is require */
        return NGX_AUTOCERT_PQC_CA_STRICT_REFUSED;
    }

    return NGX_AUTOCERT_PQC_CA_MIXED;
}


static ngx_inline const char *
ngx_autocert_hs_group_name(ngx_uint_t group)
{
    static const char *const  names[NGX_AUTOCERT_HS_NGROUPS] = {
        "hybrid", "pq", "classical", "other"
    };

    return names[group < NGX_AUTOCERT_HS_NGROUPS
                 ? group : NGX_AUTOCERT_HS_GROUP_OTHER];
}


static ngx_inline const char *
ngx_autocert_hs_auth_name(ngx_uint_t auth)
{
    static const char *const  names[NGX_AUTOCERT_HS_NAUTHS] = {
        "mldsa", "ecdsa", "rsa", "resumed", "other"
    };

    return names[auth < NGX_AUTOCERT_HS_NAUTHS
                 ? auth : NGX_AUTOCERT_HS_AUTH_OTHER];
}


enum {
    NGX_AUTOCERT_HS_CERT_UNKNOWN = 0,
    NGX_AUTOCERT_HS_CERT_NONE,
    NGX_AUTOCERT_HS_CERT_CLASSICAL,
    NGX_AUTOCERT_HS_CERT_STANDALONE,
    NGX_AUTOCERT_HS_CERT_ALTERNATE_1,
    NGX_AUTOCERT_HS_CERT_ALTERNATE_2,
    NGX_AUTOCERT_HS_NCERTS
};


/* The class of a TLS group name as the library spells it; NULL is "other". */
static ngx_inline ngx_uint_t
ngx_autocert_hs_group(const char *name)
{
    static const struct {
        const char  *name;
        ngx_uint_t   group;
    } known[] = {
        { "X25519MLKEM768", NGX_AUTOCERT_HS_HYBRID },
        { "SecP256r1MLKEM768", NGX_AUTOCERT_HS_HYBRID },
        { "SecP384r1MLKEM1024", NGX_AUTOCERT_HS_HYBRID },
        { "curveSM2MLKEM768", NGX_AUTOCERT_HS_HYBRID },
        { "MLKEM512", NGX_AUTOCERT_HS_PQ },
        { "MLKEM768", NGX_AUTOCERT_HS_PQ },
        { "MLKEM1024", NGX_AUTOCERT_HS_PQ },
        { "x25519", NGX_AUTOCERT_HS_CLASSICAL },
        { "x448", NGX_AUTOCERT_HS_CLASSICAL },
        { "secp224r1", NGX_AUTOCERT_HS_CLASSICAL },
        { "secp256r1", NGX_AUTOCERT_HS_CLASSICAL },
        { "secp384r1", NGX_AUTOCERT_HS_CLASSICAL },
        { "secp521r1", NGX_AUTOCERT_HS_CLASSICAL },
        { "brainpoolP256r1", NGX_AUTOCERT_HS_CLASSICAL },
        { "brainpoolP384r1", NGX_AUTOCERT_HS_CLASSICAL },
        { "brainpoolP512r1", NGX_AUTOCERT_HS_CLASSICAL },
        { "brainpoolP256r1tls13", NGX_AUTOCERT_HS_CLASSICAL },
        { "brainpoolP384r1tls13", NGX_AUTOCERT_HS_CLASSICAL },
        { "brainpoolP512r1tls13", NGX_AUTOCERT_HS_CLASSICAL },
        { "ffdhe2048", NGX_AUTOCERT_HS_CLASSICAL },
        { "ffdhe3072", NGX_AUTOCERT_HS_CLASSICAL },
        { "ffdhe4096", NGX_AUTOCERT_HS_CLASSICAL },
        { "ffdhe6144", NGX_AUTOCERT_HS_CLASSICAL },
        { "ffdhe8192", NGX_AUTOCERT_HS_CLASSICAL }
    };

    ngx_uint_t  i;

    for (i = 0; name != NULL && i < sizeof(known) / sizeof(known[0]); i++) {
        if (ngx_strcmp(name, known[i].name) == 0) {
            return known[i].group;
        }
    }

    return NGX_AUTOCERT_HS_GROUP_OTHER;
}


/* The class of the server's handshake signature type NID. */
static ngx_inline ngx_uint_t
ngx_autocert_hs_auth(int nid)
{
    switch (nid) {

    case EVP_PKEY_EC:
        return NGX_AUTOCERT_HS_ECDSA;

    case EVP_PKEY_RSA:
    case EVP_PKEY_RSA_PSS:
        return NGX_AUTOCERT_HS_RSA;

#ifdef NID_ML_DSA_44
    case NID_ML_DSA_44:
    case NID_ML_DSA_65:
    case NID_ML_DSA_87:
        return NGX_AUTOCERT_HS_MLDSA;
#endif

    default:
        return NGX_AUTOCERT_HS_AUTH_OTHER;
    }
}


#endif /* _NGX_AUTOCERT_PQC_STATUS_H_INCLUDED_ */
