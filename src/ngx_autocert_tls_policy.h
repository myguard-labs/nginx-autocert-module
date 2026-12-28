/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause */

#ifndef _NGX_AUTOCERT_TLS_POLICY_H_INCLUDED_
#define _NGX_AUTOCERT_TLS_POLICY_H_INCLUDED_

#include <ngx_http_ssl_module.h>
#include "ngx_http_autocert_conf.h"

ngx_int_t ngx_autocert_ssl_precedence(ngx_conf_t *cf,
    ngx_http_core_srv_conf_t *server, ngx_http_ssl_srv_conf_t *conf,
    const ngx_http_ssl_srv_conf_t *parent,
    const ngx_http_autocert_srv_conf_t *autocert,
    const ngx_http_autocert_srv_conf_t *autocert_parent, ngx_array_t *empty);

void ngx_autocert_ssl_warn(ngx_conf_t *cf, ngx_http_core_main_conf_t *main);

#endif
