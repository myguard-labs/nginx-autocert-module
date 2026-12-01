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
static ngx_array_t arrays[4];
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
    assert(allocations <= 4);
    return &arrays[allocations - 1];
}

#include "ssl_seed.inc"

#define CHECK(label, expr) do { \
    checks++; \
    if (!(expr)) { fprintf(stderr, "FAIL %s\n", label); exit(1); } \
    printf("PASS %s\n", label); \
} while (0)

int
main(void)
{
    ngx_conf_t cf = {0};
    ngx_http_conf_ctx_t ctx = {0}, server_ctx[2] = {0};
    ngx_http_core_main_conf_t cmcf = {0};
    ngx_http_core_srv_conf_t servers[2] = {0}, *ptrs[2];
    ngx_http_ssl_srv_conf_t parent = {0}, ssl[2] = {0};
    ngx_http_autocert_srv_conf_t ac[2] = {0};
    ngx_array_t owned = {0};
    void *main_conf[3] = {&cmcf, NULL, NULL};
    void *parent_conf[3] = {NULL, &parent, NULL};
    void *server_conf[2][3] = {{NULL, &ssl[0], &ac[0]},
                              {NULL, &ssl[1], &ac[1]}};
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
    for (i = 0; i < 2; i++) {
        ptrs[i] = &servers[i];
        servers[i].ctx = &server_ctx[i];
        server_ctx[i].srv_conf = server_conf[i];
        ssl[i].certificates = NGX_CONF_UNSET_PTR;
        ssl[i].certificate_keys = NGX_CONF_UNSET_PTR;
        ac[i].enable = NGX_CONF_UNSET;
    }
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
    ac[0].enable = 0;
    CHECK("disabled", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && allocations == 2);
    ac[0].enable = NGX_CONF_UNSET;
    CHECK("global enable alone does not seed", ngx_http_autocert_seed_ssl(&cf)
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
    printf("%u checks passed\n", checks);
    return 0;
}
