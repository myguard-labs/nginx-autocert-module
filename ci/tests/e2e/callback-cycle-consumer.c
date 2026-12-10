/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Test-only consumer of autocert's optional certificate callback API.
 */
#include <ngx_http.h>
#include <dlfcn.h>


typedef struct {
    ngx_str_t   pem;
    ngx_flag_t  reject;
} callback_conf_t;


static ngx_module_t  callback_module;


static void *
callback_create_conf(ngx_conf_t *cf)
{
    callback_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(callback_conf_t));
    if (conf != NULL) {
        conf->reject = NGX_CONF_UNSET;
    }
    return conf;
}


static ngx_int_t
callback_serve(SSL *ssl_conn, void *arg)
{
    ngx_str_t  *pem = arg;

    if (SSL_use_certificate_chain_file(ssl_conn, (char *) pem->data) != 1
        || SSL_use_PrivateKey_file(ssl_conn, (char *) pem->data,
                                   SSL_FILETYPE_PEM) != 1)
    {
        return NGX_ERROR;
    }
    return NGX_OK;
}


static ngx_int_t
callback_postconfig(ngx_conf_t *cf)
{
    callback_conf_t  *conf;
    ngx_int_t (*reg)(ngx_int_t (*)(SSL *, void *), void *);

    conf = ngx_http_conf_get_module_main_conf(cf, callback_module);
    if (conf->pem.len == 0) {
        return NGX_OK;
    }

    *(void **) &reg = dlsym(RTLD_DEFAULT, "ngx_autocert_cert_cb_register");
    if (reg == NULL || reg(callback_serve, &conf->pem) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "callback cycle fixture could not register");
        return NGX_ERROR;
    }

    if (conf->reject == 1) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "callback cycle fixture rejected after registration");
        return NGX_ERROR;
    }
    return NGX_OK;
}


static ngx_command_t  callback_commands[] = {
    { ngx_string("callback_test_pem"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(callback_conf_t, pem), NULL },

    { ngx_string("callback_test_reject"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot, NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(callback_conf_t, reject), NULL },

    ngx_null_command
};


static ngx_http_module_t  callback_ctx = {
    NULL, callback_postconfig, callback_create_conf,
    NULL, NULL, NULL, NULL, NULL
};


static ngx_module_t  callback_module = {
    NGX_MODULE_V1, &callback_ctx, callback_commands, NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NGX_MODULE_V1_PADDING
};


ngx_module_t *ngx_modules[] = { &callback_module, NULL };
char *ngx_module_names[] = { "callback_cycle_test_consumer", NULL };
char *ngx_module_order[] = {
    "callback_cycle_test_consumer", "ngx_http_autocert_module", NULL
};
