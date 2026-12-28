/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause */
#include <ngx_config.h>
#include <assert.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_ssl_module.h>
#include "ngx_http_autocert_conf.h"

ngx_module_t ngx_http_core_module;
ngx_module_t ngx_http_ssl_module;
ngx_module_t ngx_http_autocert_module;
static ngx_array_t arrays[8];
static unsigned allocations, fail_at, checks;

ngx_array_t *
ngx_array_create(ngx_pool_t *pool, ngx_uint_t n, size_t size)
{
    (void) pool;
    assert(n == 1 && size == sizeof(ngx_str_t));
    allocations++;
    if (allocations == fail_at) {
        return NULL;
    }
    assert(allocations <= 8);
    return &arrays[allocations - 1];
}

#include "ssl_seed.inc"

#define CHECK(label, expr) do { \
    checks++; \
    if (!(expr)) { fprintf(stderr, "FAIL %s\n", label); exit(1); } \
    printf("PASS %s\n", label); \
} while (0)

#define SEEDED(n) (ssl[n].certificates != NGX_CONF_UNSET_PTR \
                   && ssl[n].certificate_keys != NGX_CONF_UNSET_PTR)
#define UNTOUCHED(n) (ssl[n].certificates == NGX_CONF_UNSET_PTR \
                      && ssl[n].certificate_keys == NGX_CONF_UNSET_PTR)

static void
reset_ssl(ngx_http_ssl_srv_conf_t *ssl)
{
    unsigned i;

    for (i = 0; i < 4; i++) {
        ssl[i].certificates = NGX_CONF_UNSET_PTR;
        ssl[i].certificate_keys = NGX_CONF_UNSET_PTR;
    }
    allocations = 0;
    fail_at = 0;
}

/* The configuration tree the checks share; static storage starts zeroed. */
static ngx_conf_t cf;
static ngx_http_conf_ctx_t ctx, server_ctx[4];
static ngx_http_core_main_conf_t cmcf;
static ngx_http_core_srv_conf_t servers[4], *ptrs[4];
static ngx_http_ssl_srv_conf_t parent, ssl[4];
static ngx_http_autocert_srv_conf_t amain, ac[4];
static ngx_array_t owned;
static void *main_conf[3] = {&cmcf, NULL, NULL};
static void *parent_conf[3] = {NULL, &parent, &amain};
static void *server_conf[4][3] = {{NULL, &ssl[0], &ac[0]},
                                 {NULL, &ssl[1], &ac[1]},
                                 {NULL, &ssl[2], &ac[2]},
                                 {NULL, &ssl[3], &ac[3]}};
/* 0: ssl, 1: quic only, 2: plain, 3: shares the ssl address with 0 */
static ngx_http_core_srv_conf_t *on_plain[1] = {&servers[2]};
static ngx_http_core_srv_conf_t *on_ssl[2] = {&servers[3], &servers[0]};
static ngx_http_core_srv_conf_t *on_quic[1] = {&servers[1]};
static ngx_http_conf_addr_t tcp[2], udp[1];
static ngx_http_conf_port_t port[2];
static ngx_array_t ports;

static void
setup_conf(void)
{
    unsigned i;

    ngx_http_core_module.ctx_index = 0;
    ngx_http_ssl_module.ctx_index = 1;
    ngx_http_autocert_module.ctx_index = 2;
    cf.ctx = &ctx;
    ctx.main_conf = main_conf;
    ctx.srv_conf = parent_conf;
    cmcf.servers.elts = ptrs;
    cmcf.servers.nelts = 2;
    parent.certificates = NGX_CONF_UNSET_PTR;
    parent.certificate_keys = NGX_CONF_UNSET_PTR;
    tcp[0].servers.elts = on_plain;
    tcp[0].servers.nelts = 1;
    tcp[1].opt.ssl = 1;
    tcp[1].servers.elts = on_ssl;
    tcp[1].servers.nelts = 2;
    udp[0].opt.quic = 1;
    udp[0].servers.elts = on_quic;
    udp[0].servers.nelts = 1;
    port[0].addrs.elts = tcp;
    port[0].addrs.nelts = 2;
    port[1].addrs.elts = udp;
    port[1].addrs.nelts = 1;
    ports.elts = port;
    ports.nelts = 2;
    cmcf.ports = &ports;
    /* what create_srv_conf leaves when http{} has no "autocert" */
    amain.enable = NGX_CONF_UNSET;
    for (i = 0; i < 4; i++) {
        ptrs[i] = &servers[i];
        servers[i].ctx = &server_ctx[i];
        server_ctx[i].srv_conf = server_conf[i];
        ssl[i].certificates = NGX_CONF_UNSET_PTR;
        ssl[i].certificate_keys = NGX_CONF_UNSET_PTR;
        ac[i].enable = NGX_CONF_UNSET;
    }
}

/* one server with "autocert on": what bootstrap seeds and keeps */
static void
check_server_level(void)
{
    ac[0].enable = 1;
    CHECK("bootstrap", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && ssl[0].certificates == &arrays[0]
          && ssl[0].certificate_keys == &arrays[1] && allocations == 2);
    CHECK("server only", parent.certificates == NGX_CONF_UNSET_PTR
          && ssl[1].certificates == NGX_CONF_UNSET_PTR);
    CHECK("idempotent", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && allocations == 2);

    ssl[0].certificates = NGX_CONF_UNSET_PTR;
    ssl[0].certificate_keys = NGX_CONF_UNSET_PTR;
    parent.certificates = &owned;
    CHECK("inherit certificate and keys", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && ssl[0].certificates == NGX_CONF_UNSET_PTR
          && ssl[0].certificate_keys == NGX_CONF_UNSET_PTR && allocations == 2);
    parent.certificates = NGX_CONF_UNSET_PTR;
    ssl[0].certificates = &owned;
    CHECK("explicit certificate", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && ssl[0].certificates == &owned && allocations == 2);
    ssl[0].certificates = NULL;
    CHECK("NULL is not UNSET_PTR", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && ssl[0].certificates == NULL && allocations == 2);
    ssl[0].certificates = NGX_CONF_UNSET_PTR;
}

static void
check_disabled_and_inherited(void)
{
    unsigned i;

    ac[0].enable = 0;
    CHECK("disabled", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && allocations == 2);
    ac[0].enable = NGX_CONF_UNSET;
    CHECK("unset at both levels", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && allocations == 2);
    ac[0].enable = 1;
    allocations = 0;
    ssl[0].certificate_keys = &owned;
    CHECK("explicit key retained", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && ssl[0].certificate_keys == &owned && allocations == 1);
    ssl[0].certificates = NGX_CONF_UNSET_PTR;
    ssl[0].certificate_keys = NGX_CONF_UNSET_PTR;
    parent.certificate_keys = &owned;
    allocations = 0;
    CHECK("inherited key retained", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && ssl[0].certificate_keys == NGX_CONF_UNSET_PTR
          && allocations == 1);
    parent.certificates = NULL;
    parent.certificate_keys = NULL;
    ssl[0].certificates = NGX_CONF_UNSET_PTR;
    allocations = 0;
    CHECK("NULL parent permits bootstrap", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && allocations == 2);
    for (i = 1; i <= 2; i++) {
        ssl[0].certificates = NGX_CONF_UNSET_PTR;
        ssl[0].certificate_keys = NGX_CONF_UNSET_PTR;
        allocations = 0;
        fail_at = i;
        CHECK("allocation error", ngx_http_autocert_seed_ssl(&cf)
              == NGX_CONF_ERROR && allocations == i);
    }
}

static void
check_http_level(void)
{
    unsigned i;

    cmcf.servers.nelts = 4;
    parent.certificates = NGX_CONF_UNSET_PTR;
    parent.certificate_keys = NGX_CONF_UNSET_PTR;
    for (i = 0; i < 4; i++) {
        ac[i].enable = NGX_CONF_UNSET;
    }
    ac[3].enable = 0;

    reset_ssl(ssl);
    CHECK("no http-level directive", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && allocations == 0);
    amain.enable = 0;
    CHECK("http-level off", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && allocations == 0);

    amain.enable = 1;
    CHECK("inherited on", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && allocations == 4);
    CHECK("inherited on, ssl listener", SEEDED(0));
    CHECK("inherited on, quic-only listener", SEEDED(1));
    CHECK("inherited on, plain listener", UNTOUCHED(2));
    CHECK("server off beats inherited on", UNTOUCHED(3));
    CHECK("inherited on never seeds http{}",
          parent.certificates == NGX_CONF_UNSET_PTR);

    ac[2].enable = 1;
    reset_ssl(ssl);
    CHECK("server on needs no tls listener", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && SEEDED(2) && allocations == 6);

    /* http{} off, or no ports table, leaves only the explicit server */
    amain.enable = 0;
    reset_ssl(ssl);
    CHECK("server on beats http-level off", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && SEEDED(2) && UNTOUCHED(0) && UNTOUCHED(1)
          && allocations == 2);
    amain.enable = 1;
    cmcf.ports = NULL;
    reset_ssl(ssl);
    CHECK("no ports table", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && SEEDED(2) && UNTOUCHED(0) && UNTOUCHED(1) && allocations == 2);
}

int
main(void)
{
    setup_conf();
    check_server_level();
    check_disabled_and_inherited();
    check_http_level();
    printf("%u checks passed\n", checks);
    return 0;
}
