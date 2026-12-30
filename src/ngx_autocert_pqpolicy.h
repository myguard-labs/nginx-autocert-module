/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * PQC-18a: which validation of a name counts as post-quantum. Header-only
 * and pure, so the policy is tested on its own (ci/tests/unit/test_pqpolicy.c).
 *
 * Only tls-alpn-01 (RFC 8737) can be proven from here: the CA must complete a
 * TLS handshake with this server to see the challenge certificate, and a
 * strict order gives that certificate out only on a connection limited to
 * TLS 1.3 and the hybrid groups. The validation request of http-01 (RFC 8555,
 * section 8.3) is plain HTTP, and the DNS queries of dns-01 are not visible
 * here. The proof covers the key exchange of that connection, not the
 * signature of the challenge certificate.
 */
#ifndef NGX_AUTOCERT_PQPOLICY_H_INCLUDED
#define NGX_AUTOCERT_PQPOLICY_H_INCLUDED


#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_autocert_alpn.h"


/* The "validator" value of a snapshot from a proven strict order. */
#define NGX_AUTOCERT_PQPOLICY_VALIDATOR  "pq-tls-alpn-01"


/*
 * Why a CA group with an "autocert_pqc require" server cannot make strict
 * orders, or NULL if it can. all_require: every server of the group uses
 * require. order_configured: post-quantum orders are set up for this CA.
 * challenge: NGX_AUTOCERT_CHALLENGE_*. shared: a shared store is configured.
 */
static ngx_inline const char *
ngx_autocert_pqpolicy_refusal(ngx_uint_t all_require,
    ngx_uint_t order_configured, ngx_uint_t challenge, ngx_uint_t shared)
{
    if (!order_configured) {
        return "post-quantum orders are not set up for this CA";
    }

    if (!all_require) {
        return "not all servers of this CA group use autocert_pqc require";
    }

    if (challenge != NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01) {
        return "only autocert_challenge tls-alpn-01 can prove a post-quantum "
               "validation";
    }

    /* Another host may answer, on a connection this one cannot see. */
    if (shared) {
        return "other hosts of autocert_shared_store can answer the "
               "validation";
    }

    return NULL;
}


/*
 * Whether a valid authorization of a strict order proves a post-quantum
 * validation. reused: the CA had it before this order. uncertain: its state
 * was read back after a lost reply. Neither says anything about a connection
 * made for this order.
 */
static ngx_inline ngx_uint_t
ngx_autocert_pqpolicy_proven(ngx_uint_t challenge, ngx_uint_t reused,
    ngx_uint_t uncertain)
{
    return challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01
           && !reused && !uncertain;
}


#endif /* NGX_AUTOCERT_PQPOLICY_H_INCLUDED */
