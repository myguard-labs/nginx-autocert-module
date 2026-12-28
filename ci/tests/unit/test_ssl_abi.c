/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * The extracted production callback runs without any allocated srv_conf.
 * Real core headers define both the command ABI and compiled field offsets.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_ssl_module.h>

#include "ngx_autocert_serve.h"

ngx_module_t ngx_http_ssl_module;
static unsigned errors;
static unsigned checks;
static unsigned failures;
static unsigned cycle_begins;
static ngx_int_t cycle_begin_rc = NGX_OK;

/* The slice links without the serving translation unit. */
ngx_int_t
ngx_autocert_cert_cb_cycle_begin(ngx_conf_t *cf)
{
    (void) cf;
    cycle_begins++;
    return cycle_begin_rc;
}

void
ngx_conf_log_error(ngx_uint_t level, ngx_conf_t *cf, ngx_err_t err,
    const char *fmt, ...)
{
    (void) cf;
    (void) err;
    if (level != NGX_LOG_EMERG
        || strstr(fmt, "autocert: ngx_http_ssl_srv_conf_t ABI mismatch") == NULL)
    {
        fprintf(stderr, "unexpected ABI diagnostic\n");
        exit(1);
    }
    errors++;
}

#include "ssl_abi.inc"

static ngx_command_t commands[] = {
    { ngx_string("ssl_certificate"), NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, certificates), NULL },
    { ngx_string("ssl_certificate_key"), NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, certificate_keys), NULL },
    { ngx_string("ssl_ecdh_curve"), NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF
      |NGX_CONF_TAKE1, NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, ecdh_curve), NULL },
    { ngx_string("ssl_conf_command"), NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF
      |NGX_CONF_TAKE2, NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, conf_commands), NULL },
    { ngx_string("unrelated"), 0, NULL, 0, 0, NULL },
    { ngx_string("ssl_protocols"), NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, protocols), NULL },
    { ngx_string("ssl_ciphers"), NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, ciphers), NULL },
    { ngx_string("ssl_stapling"), NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, stapling), NULL },
    { ngx_string("ssl_stapling_verify"), NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, stapling_verify), NULL },
    { ngx_string("ssl_stapling_file"), NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, stapling_file), NULL },
    { ngx_string("ssl_stapling_responder"), NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      NULL, NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ssl_srv_conf_t, stapling_responder), NULL },
    ngx_null_command
};

static void
check(const char *label, ngx_int_t expected)
{
    ngx_conf_t cf;
    ngx_int_t rc;
    unsigned expected_errors;

    memset(&cf, 0, sizeof(cf));
    errors = 0;
    cycle_begins = 0;
    expected_errors = expected == NGX_ERROR && cycle_begin_rc == NGX_OK;
    rc = ngx_http_autocert_preconfig(&cf);
    if (rc != expected || errors != expected_errors || cycle_begins != 1) {
        fprintf(stderr, "FAIL %s: rc=%ld errors=%u cycle_begins=%u "
                "(expected rc=%ld errors=%u one cycle begin)\n",
                label, (long) rc, errors, cycle_begins, (long) expected,
                expected_errors);
        failures++;
    } else {
        printf("PASS %s\n", label);
    }
    checks++;
}

int
main(void)
{
    ngx_command_t saved[sizeof(commands) / sizeof(commands[0])], tmp;
    unsigned i;

    memcpy(saved, commands, sizeof(commands));
    ngx_http_ssl_module.commands = commands;
    cycle_begin_rc = NGX_ERROR;
    check("cycle begin failure", NGX_ERROR);
    cycle_begin_rc = NGX_OK;
    check("matched layout", NGX_OK);
    commands[0].offset += 32;
    commands[1].offset += 32;
    check("A-into-B (+32 bytes)", NGX_ERROR);
    commands[0].offset -= 64;
    commands[1].offset -= 64;
    check("B-into-A (-32 bytes)", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[1].offset++;
    check("key-only one-byte drift", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[0].offset++;
    check("certificate-only one-byte drift", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[2].offset++;
    check("ssl_ecdh_curve-only one-byte drift", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[3].offset++;
    check("ssl_conf_command-only one-byte drift", NGX_ERROR);
    for (i = 5; i < sizeof(commands) / sizeof(commands[0]) - 1; i++) {
        memcpy(commands, saved, sizeof(commands));
        commands[i].offset++;
        check((char *) commands[i].name.data, NGX_ERROR);
    }
    memcpy(commands, saved, sizeof(commands));
    commands[0].conf = 0;
    check("wrong configuration offset", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[1].type = NGX_CONF_TAKE1;
    check("wrong configuration scope", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[0].name.len = 0;
    check("empty command table", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[1].name.len = 0;
    check("missing key directive", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[0].name.data = (u_char *) "ssl_certificatX";
    check("missing certificate directive", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[2] = commands[4];
    check("missing ssl_ecdh_curve directive", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    commands[3] = commands[4];
    check("missing ssl_conf_command directive", NGX_ERROR);
    memcpy(commands, saved, sizeof(commands));
    ngx_http_ssl_module.commands = NULL;
    check("absent command table", NGX_ERROR);
    ngx_http_ssl_module.commands = commands;
    tmp = commands[0];
    commands[0] = commands[1];
    commands[1] = tmp;
    check("reordered matched directives", NGX_OK);
    commands[0].type = NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE12;
    commands[1].type = commands[0].type;
    check("matched multicert directive flags", NGX_OK);
    printf("SSL ABI guard: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
