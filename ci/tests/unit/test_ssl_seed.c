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
static ngx_int_t precedence_result;
static unsigned parent_password_reads, local_password_reads;
static int parent_password_readable = 1, local_password_readable = 1;
static ngx_array_t parent_passwords, local_passwords;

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

/* The end-to-end TLS tests use the real precedence and password loaders.
 * Isolate listener selection and pre-merge error propagation here. */
ngx_int_t
ngx_autocert_ssl_precedence(ngx_conf_t *cf, ngx_http_core_srv_conf_t *server,
    ngx_http_ssl_srv_conf_t *conf, const ngx_http_ssl_srv_conf_t *parent,
    const ngx_http_autocert_srv_conf_t *autocert,
    const ngx_http_autocert_srv_conf_t *autocert_parent, ngx_array_t *empty)
{
    (void) cf;
    (void) server;
    (void) parent;
    (void) autocert;
    (void) autocert_parent;
    conf->certificates = empty;
    conf->certificate_keys = empty;
    return precedence_result;
}

ngx_array_t *
ngx_ssl_read_password_file(ngx_conf_t *cf, ngx_str_t *file)
{
    (void) cf;

    if (strcmp((char *) file->data, "parent-password-file") == 0) {
        parent_password_reads++;
        return parent_password_readable ? &parent_passwords : NULL;
    }

    assert(strcmp((char *) file->data, "local-password-file") == 0);
    local_password_reads++;
    return local_password_readable ? &local_passwords : NULL;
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
        ssl[i].passwords = NGX_CONF_UNSET_PTR;
    }
    allocations = 0;
    fail_at = 0;
    precedence_result = NGX_OK;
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

static void
check_server_level(void)
{
    ac[0].enable = 1;
    CHECK("bootstrap", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && ssl[0].certificates == &arrays[0]
          && ssl[0].certificate_keys == &arrays[0] && allocations == 1);
    CHECK("server only", parent.certificates == NGX_CONF_UNSET_PTR
          && ssl[1].certificates == NGX_CONF_UNSET_PTR);
    parent.certificates = &owned;
    parent.certificate_keys = &owned;
    reset_ssl(ssl);
    CHECK("parent template is not written", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && parent.certificates == &owned
          && parent.certificate_keys == &owned && SEEDED(0));
    reset_ssl(ssl);
    fail_at = 1;
    CHECK("empty array allocation failure", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_ERROR && allocations == 1);
    reset_ssl(ssl);
    precedence_result = NGX_ERROR;
    CHECK("precedence error propagates", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_ERROR);
}

static void
check_password_scope(void)
{
    reset_ssl(ssl);
    amain.enable = 1;
    ac[1].enable = 0;
    ngx_str_set(&ac[0].ssl_password_file, "ignored-managed-file");
    ngx_str_set(&amain.ssl_password_file, "parent-password-file");
    CHECK("only native child loads inherited password file",
          ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && parent_password_reads == 1 && local_password_reads == 0
          && parent.passwords == &parent_passwords
          && ssl[1].passwords == NGX_CONF_UNSET_PTR);
    ngx_str_set(&ac[1].ssl_password_file, "local-password-file");
    CHECK("native local password file shadows validated parent",
          ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && parent_password_reads == 2 && local_password_reads == 1
          && parent.passwords == &parent_passwords
          && ssl[1].passwords == &local_passwords);
    parent_password_readable = 0;
    CHECK("native local cannot hide unreadable parent password file",
          ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_ERROR
          && parent_password_reads == 3 && local_password_reads == 2);
    parent_password_readable = 1;
    local_password_readable = 0;
    CHECK("native unreadable local password file is fatal",
          ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_ERROR
          && local_password_reads == 3);
    parent_password_readable = 0;
    parent_password_reads = 0;
    local_password_reads = 0;
    cmcf.servers.nelts = 1;
    CHECK("managed-only skips unreadable password files",
          ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && parent_password_reads == 0 && local_password_reads == 0);
    cmcf.servers.nelts = 0;
    CHECK("no servers still validates parent password file",
          ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_ERROR
          && parent_password_reads == 1 && local_password_reads == 0);
    cmcf.servers.nelts = 2;
    ngx_str_null(&ac[0].ssl_password_file);
    ngx_str_null(&ac[1].ssl_password_file);
    ngx_str_null(&amain.ssl_password_file);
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
    amain.enable = NGX_CONF_UNSET;
    CHECK("no http-level directive", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && allocations == 0);
    amain.enable = 0;
    CHECK("http-level off", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && allocations == 0);

    amain.enable = 1;
    CHECK("inherited on", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && allocations == 1);
    CHECK("inherited on, ssl listener", SEEDED(0));
    CHECK("inherited on, quic-only listener", SEEDED(1));
    CHECK("inherited on, plain listener", UNTOUCHED(2));
    CHECK("server off beats inherited on", UNTOUCHED(3));
    CHECK("inherited on never seeds http{}",
          parent.certificates == NGX_CONF_UNSET_PTR);

    ac[2].enable = 1;
    reset_ssl(ssl);
    CHECK("explicit on leaves a plain server untouched",
          ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && UNTOUCHED(2) && allocations == 1);

    amain.enable = 0;
    ac[0].enable = 1;
    reset_ssl(ssl);
    CHECK("server on beats http-level off", ngx_http_autocert_seed_ssl(&cf)
          == NGX_CONF_OK && SEEDED(0) && UNTOUCHED(1) && UNTOUCHED(2)
          && allocations == 1);
    amain.enable = 1;
    cmcf.ports = NULL;
    reset_ssl(ssl);
    CHECK("no ports table", ngx_http_autocert_seed_ssl(&cf) == NGX_CONF_OK
          && UNTOUCHED(0) && UNTOUCHED(2) && allocations == 0);
}

int
main(void)
{
    setup_conf();
    check_server_level();
    check_password_scope();
    check_http_level();
    printf("%u checks passed\n", checks);
    return 0;
}
