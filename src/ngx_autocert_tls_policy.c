/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause */

#include <ngx_config.h>

#include "ngx_autocert_tls_policy.h"


static void
ngx_autocert_ssl_override(ngx_conf_t *cf, ngx_http_core_srv_conf_t *server,
    const char *setting, const char *command, ngx_flag_t inherited)
{
    ngx_log_error(NGX_LOG_NOTICE, cf->log, 0,
                  "autocert: TLS override for server \"%V\" (%s:%ui): "
                  "%s%s%s (%s); Autocert owns the server certificate",
                  &server->server_name, server->file_name, server->line,
                  setting, command ? " " : "", command ? command : "",
                  inherited ? "inherited" : "local");
}


/* Drop only SSL_CONF commands that attach material to the server identity.
 * In particular, VerifyCA* and RequestCAFile belong to peer verification. */
static ngx_int_t
ngx_autocert_ssl_filter_commands(ngx_conf_t *cf,
    ngx_http_core_srv_conf_t *server, ngx_http_ssl_srv_conf_t *conf,
    const ngx_http_ssl_srv_conf_t *parent)
{
    static const char *const identity[] = {
        "Certificate", "PrivateKey", "ServerInfoFile", "ChainCAFile",
        "ChainCAPath", "ChainCAStore"
    };

    ngx_flag_t     inherited;
    ngx_uint_t     i, k, seen = 0;
    ngx_array_t   *commands, *kept = NULL;
    ngx_keyval_t  *cmd, *copy;

    inherited = conf->conf_commands == NGX_CONF_UNSET_PTR;
    commands = inherited ? parent->conf_commands : conf->conf_commands;
    if (commands == NGX_CONF_UNSET_PTR || commands == NULL) {
        return NGX_OK;
    }

    cmd = commands->elts;
    for (i = 0; i < commands->nelts; i++) {
        for (k = 0; k < sizeof(identity) / sizeof(identity[0]); k++) {
            if (ngx_strcasecmp(cmd[i].key.data, (u_char *) identity[k]) == 0) {
                break;
            }
        }

        if (k != sizeof(identity) / sizeof(identity[0])) {
            if ((seen & ((ngx_uint_t) 1 << k)) == 0) {
                seen |= (ngx_uint_t) 1 << k;
                ngx_autocert_ssl_override(cf, server, "ssl_conf_command",
                                          identity[k], inherited);
            }
            if (kept == NULL && commands->nelts > 1) {
                kept = ngx_array_create(cf->pool, commands->nelts - 1,
                                        sizeof(ngx_keyval_t));
                if (kept == NULL) {
                    return NGX_ERROR;
                }
                ngx_memcpy(kept->elts, cmd, i * sizeof(ngx_keyval_t));
                kept->nelts = i;
            }
            continue;
        }

        if (kept == NULL) {
            continue;
        }

        copy = ngx_array_push(kept);
        if (copy == NULL) {
            return NGX_ERROR;
        }
        *copy = cmd[i];
    }

    if (seen != 0) {
        /* NULL, unlike UNSET_PTR, prevents native inheritance. */
        conf->conf_commands = kept != NULL && kept->nelts != 0 ? kept : NULL;
    }
    return NGX_OK;
}


ngx_int_t
ngx_autocert_ssl_precedence(ngx_conf_t *cf, ngx_http_core_srv_conf_t *server,
    ngx_http_ssl_srv_conf_t *conf, const ngx_http_ssl_srv_conf_t *parent,
    const ngx_http_autocert_srv_conf_t *autocert,
    const ngx_http_autocert_srv_conf_t *autocert_parent, ngx_array_t *empty)
{
    ngx_flag_t  inherited;

    /* Match nginx's pointer, flag and string merge sentinels. An explicit
     * `off` (NULL cache or zero flag) is not an override. */
#define NGX_AUTOCERT_SSL_OVERRIDE(field, unset, inactive, name, set)        \
    inherited = conf->field == (unset);                                   \
    if ((inherited ? parent->field : conf->field) != (unset)               \
        && (inherited ? parent->field : conf->field) != (inactive))        \
    {                                                                     \
        ngx_autocert_ssl_override(cf, server, name, NULL, inherited);      \
    }                                                                     \
    conf->field = (set)

    NGX_AUTOCERT_SSL_OVERRIDE(certificates, NGX_CONF_UNSET_PTR, NULL,
                              "ssl_certificate", empty);
    NGX_AUTOCERT_SSL_OVERRIDE(certificate_keys, NGX_CONF_UNSET_PTR, NULL,
                              "ssl_certificate_key", empty);
    NGX_AUTOCERT_SSL_OVERRIDE(certificate_cache, NGX_CONF_UNSET_PTR, NULL,
                              "ssl_certificate_cache", NULL);
    NGX_AUTOCERT_SSL_OVERRIDE(stapling, NGX_CONF_UNSET, 0, "ssl_stapling", 0);
    NGX_AUTOCERT_SSL_OVERRIDE(stapling_verify, NGX_CONF_UNSET, 0,
                              "ssl_stapling_verify", 0);

#undef NGX_AUTOCERT_SSL_OVERRIDE

    inherited = autocert->ssl_password_file.data == NULL;
    if ((inherited ? autocert_parent : autocert)->ssl_password_file.data
        != NULL)
    {
        ngx_autocert_ssl_override(cf, server, "ssl_password_file", NULL,
                                  inherited);
    }
    conf->passwords = NULL;

    inherited = conf->stapling_file.data == NULL;
    if ((inherited ? parent : conf)->stapling_file.len != 0) {
        ngx_autocert_ssl_override(cf, server, "ssl_stapling_file", NULL,
                                  inherited);
    }
    ngx_str_set(&conf->stapling_file, "");

    inherited = conf->stapling_responder.data == NULL;
    if ((inherited ? parent : conf)->stapling_responder.len != 0) {
        ngx_autocert_ssl_override(cf, server, "ssl_stapling_responder", NULL,
                                  inherited);
    }
    ngx_str_set(&conf->stapling_responder, "");

    return ngx_autocert_ssl_filter_commands(cf, server, conf, parent);
}


#define NGX_AUTOCERT_LEGACY_PROTOCOLS                                        \
    (NGX_SSL_SSLv2 | NGX_SSL_SSLv3 | NGX_SSL_TLSv1 | NGX_SSL_TLSv1_1)

static ngx_uint_t
ngx_autocert_ssl_pre13_protocols(SSL_CTX *selected, SSL_CTX *initial)
{
    uint64_t    options;
    ngx_uint_t  protocols = 0;
    int         min = 0, max = 0;

    options = SSL_CTX_get_options(selected);
#ifdef SSL_CTX_get_min_proto_version
    min = SSL_CTX_get_min_proto_version(initial);
    max = SSL_CTX_get_max_proto_version(initial);
#else
    (void) initial;
#endif

#define NGX_AUTOCERT_PRE13(version, disabled, flag)                           \
    if ((options & (disabled)) == 0 && (min == 0 || min <= (version))         \
        && (max == 0 || max >= (version)))                                    \
    {                                                                         \
        protocols |= (flag);                                                  \
    }

#if defined(SSL3_VERSION) && !defined(OPENSSL_NO_SSL3)
    NGX_AUTOCERT_PRE13(SSL3_VERSION, SSL_OP_NO_SSLv3, NGX_SSL_SSLv3)
#endif
#ifndef OPENSSL_NO_TLS1
    NGX_AUTOCERT_PRE13(TLS1_VERSION, SSL_OP_NO_TLSv1, NGX_SSL_TLSv1)
#endif
#ifndef OPENSSL_NO_TLS1_1
    NGX_AUTOCERT_PRE13(TLS1_1_VERSION, SSL_OP_NO_TLSv1_1, NGX_SSL_TLSv1_1)
#endif
#ifndef OPENSSL_NO_TLS1_2
    NGX_AUTOCERT_PRE13(TLS1_2_VERSION, SSL_OP_NO_TLSv1_2, NGX_SSL_TLSv1_2)
#endif
#undef NGX_AUTOCERT_PRE13

    return protocols;
}


/* A default's bounds also govern named vhosts on this address. An opted-out
 * default is relevant only on an address that also serves a managed vhost. */
static ngx_uint_t
ngx_autocert_ssl_default_protocols(const ngx_http_conf_addr_t *addr,
    SSL_CTX *ctx, ngx_flag_t relevant, ngx_flag_t *bounds_effective)
{
    ngx_uint_t                     i, protocols;
    ngx_flag_t                     allows_legacy;
    ngx_http_core_srv_conf_t     **members;
    ngx_http_autocert_srv_conf_t  *autocert;
    ngx_http_ssl_srv_conf_t       *ssl;

    protocols = ngx_autocert_ssl_pre13_protocols(ctx, ctx);
    allows_legacy = (protocols & NGX_AUTOCERT_LEGACY_PROTOCOLS) != 0;
    members = addr->servers.elts;

    for (i = 0; i < addr->servers.nelts; i++) {
        if (relevant && (bounds_effective == NULL || allows_legacy)) {
            break;
        }

        if (!relevant) {
            autocert = members[i]->ctx->srv_conf[
                ngx_http_autocert_module.ctx_index];
            relevant = autocert->tls_managed;
        }

        if (bounds_effective != NULL && !allows_legacy) {
            ssl = members[i]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
            if (ssl->ssl.ctx != NULL) {
                allows_legacy = (ngx_autocert_ssl_pre13_protocols(ssl->ssl.ctx,
                                    ctx) & NGX_AUTOCERT_LEGACY_PROTOCOLS) != 0;
            }
        }
    }

    if (!relevant) {
        return 0;
    }
    if (bounds_effective != NULL) {
        *bounds_effective |= allows_legacy;
    }
    return protocols;
}


/* Native SNI selection copies the selected vhost's option bits. Min/max
 * stay on the SSL connection created from the initial listener context. */
static ngx_uint_t
ngx_autocert_ssl_listener_protocols(ngx_http_core_main_conf_t *main,
    ngx_http_core_srv_conf_t *server, SSL_CTX *ctx, ngx_flag_t managed,
    ngx_flag_t *bounds_effective)
{
    ngx_uint_t                  p, a, i, protocols = 0;
    ngx_http_conf_port_t       *port;
    ngx_http_conf_addr_t       *addr;
    ngx_http_core_srv_conf_t  **members, *initial;
    ngx_http_ssl_srv_conf_t    *ssl;

    if (main->ports == NULL) {
        return 0;
    }

    port = main->ports->elts;
    for (p = 0; p < main->ports->nelts; p++) {
        addr = port[p].addrs.elts;
        for (a = 0; a < port[p].addrs.nelts; a++) {
            if (!addr[a].opt.ssl || addr[a].opt.quic) {
                continue;  /* QUIC uses TLS 1.3. */
            }

            initial = addr[a].default_server;
            if (initial == server) {
                protocols |= ngx_autocert_ssl_default_protocols(&addr[a], ctx,
                                                  managed, bounds_effective);
                continue;
            }
            if (!managed) {
                continue;
            }

            members = addr[a].servers.elts;
            for (i = 0; i < addr[a].servers.nelts; i++) {
                if (members[i] == server) {
                    ssl = initial->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
                    if (ssl->ssl.ctx != NULL) {
                        protocols |= ngx_autocert_ssl_pre13_protocols(ctx,
                                                                  ssl->ssl.ctx);
                    }
                    break;
                }
            }
        }
    }
    return protocols;
}


static ngx_uint_t
ngx_autocert_ssl_legacy_token(const u_char *start, size_t len)
{
    static const struct {
        ngx_str_t   name;
        ngx_uint_t  protocol;
    } tokens[] = {
        { ngx_string("SSLv2"), NGX_SSL_SSLv2 },
        { ngx_string("SSLv3"), NGX_SSL_SSLv3 },
        { ngx_string("TLSv1"), NGX_SSL_TLSv1 },
        { ngx_string("TLSv1.0"), NGX_SSL_TLSv1 },
        { ngx_string("TLSv1.1"), NGX_SSL_TLSv1_1 },
        { ngx_string("ALL"), NGX_AUTOCERT_LEGACY_PROTOCOLS }
    };
    ngx_uint_t  i;

    for (i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++) {
        if (len == tokens[i].name.len
            && ngx_strncasecmp((u_char *) start, tokens[i].name.data, len) == 0)
        {
            return tokens[i].protocol;
        }
    }

    return 0;
}


static ngx_uint_t
ngx_autocert_ssl_legacy_list(const ngx_str_t *value)
{
    u_char      *p, *start, *end;
    ngx_uint_t   legacy = 0;

    p = value->data;
    end = p + value->len;

    while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == ',')) {
            p++;
        }
        start = p;
        while (p < end && *p != ',' && *p != ' ' && *p != '\t') {
            p++;
        }
        if (start == p || *start == '-') {
            continue;
        }
        if (*start == '+') {
            start++;
        }
        legacy |= ngx_autocert_ssl_legacy_token(start, p - start);
    }

    return legacy;
}


static ngx_flag_t
ngx_autocert_ssl_weak_ciphers(SSL_CTX *ctx)
{
    const SSL_CIPHER         *cipher;
    const char               *name;
    STACK_OF(SSL_CIPHER)      *ciphers;
    int                       i;

    ciphers = SSL_CTX_get_ciphers(ctx);

    for (i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
        cipher = sk_SSL_CIPHER_value(ciphers, i);
        name = SSL_CIPHER_get_name(cipher);

        if (SSL_CIPHER_get_bits(cipher, NULL) < 128
            || ngx_strncmp(name, "ADH-", 4) == 0
            || ngx_strncmp(name, "AECDH-", 6) == 0
            || ngx_strncmp(name, "EXP-", 4) == 0
            || ngx_strstr(name, "NULL") != NULL
            || ngx_strstr(name, "RC4") != NULL
            || ngx_strstr(name, "3DES") != NULL
            || ngx_strstr(name, "MD5") != NULL)
        {
            return 1;
        }
    }

    return 0;
}


static void
ngx_autocert_ssl_warning(ngx_conf_t *cf, ngx_http_core_srv_conf_t *server,
    const ngx_str_t *listener, const char *setting, const char *reason,
    ngx_flag_t effective)
{
    static ngx_str_t  no_listener = ngx_null_string;

    ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                  "autocert: weak TLS policy for server \"%V\" (%s:%ui)%s%V: "
                  "%s (%s); status=%s",
                  &server->server_name, server->file_name, server->line,
                  listener ? " on shared listener " : "",
                  listener ? listener : &no_listener, setting, reason,
                  effective ? "effective" : "overridden");
}


#define NGX_AUTOCERT_WEAK_CIPHERS  1
#define NGX_AUTOCERT_LOW_SECLEVEL  2
#define NGX_AUTOCERT_SET_SECLEVEL  4

static ngx_uint_t
ngx_autocert_ssl_cipher_policy(const ngx_str_t *rule, SSL_CTX *ctx,
    SSL_CTX **probe, ngx_flag_t replaced)
{
    ngx_uint_t   weak = 0;
    int          error_mark;
    SSL_CTX     *selected;
#if defined(SSL_CONF_FLAG_FILE) && !defined(LIBRESSL_VERSION_NUMBER)
    static const char  level_option[] = "@SECLEVEL=";
    const char        *start, *level;
#endif

    selected = ctx;
    if (replaced) {
        /* Re-evaluate the earlier rule in a config-only context. The live
         * context has already processed its replacement. */
        error_mark = ERR_set_mark();
        if (*probe == NULL) {
            *probe = SSL_CTX_new(TLS_method());
        }

        selected = NULL;
        if (*probe != NULL
            && SSL_CTX_set_cipher_list(*probe, (char *) rule->data) == 1)
        {
            selected = *probe;
        }
        if (error_mark) {
            ERR_pop_to_mark();
        } else {
            ERR_clear_error();
        }
    }

    if (selected != NULL && ngx_autocert_ssl_weak_ciphers(selected)) {
        weak |= NGX_AUTOCERT_WEAK_CIPHERS;
    }

#if defined(SSL_CONF_FLAG_FILE) && !defined(LIBRESSL_VERSION_NUMBER)
    start = (const char *) rule->data;
    level = start;
    while ((level = ngx_strstr(level, level_option)) != NULL) {
        /* OpenSSL only treats @ options at the start of a cipher-list item
         * as assignments. A later rule may replace only the list. */
        if (level == start || ngx_strchr(":;, ", level[-1]) != NULL) {
            weak |= NGX_AUTOCERT_SET_SECLEVEL;
            if (level[sizeof(level_option) - 1] == '0'
                || level[sizeof(level_option) - 1] == '1')
            {
                weak |= NGX_AUTOCERT_LOW_SECLEVEL;
            }
        }
        level += sizeof(level_option) - 1;
    }
#endif

    return weak;
}


static void
ngx_autocert_ssl_warn_ciphers(ngx_conf_t *cf, ngx_http_core_srv_conf_t *server,
    const ngx_str_t *listener, const char *setting, ngx_uint_t weak,
    ngx_flag_t ciphers_effective, ngx_flag_t level_effective)
{
    if (weak & NGX_AUTOCERT_WEAK_CIPHERS) {
        ngx_autocert_ssl_warning(cf, server, NULL, setting,
                                 "legacy or weak cipher suite",
                                 ciphers_effective);
    }

    if (weak & NGX_AUTOCERT_LOW_SECLEVEL) {
        ngx_autocert_ssl_warning(cf, server, listener, setting,
                                 "security level below 2", level_effective);
    }
}


static void
ngx_autocert_ssl_check_server(ngx_conf_t *cf, ngx_http_core_main_conf_t *main,
    ngx_http_core_srv_conf_t *server, const ngx_str_t *listener,
    SSL_CTX **probe)
{
    ngx_http_autocert_srv_conf_t  *autocert;
    ngx_http_ssl_srv_conf_t       *ssl;
    ngx_array_t                   *commands;
    ngx_keyval_t                  *cmd, *cipher = NULL;
    ngx_uint_t                     i, pre13 = 0, weak, options, protocol = 0;
    ngx_uint_t                     ciphers = 0;
    ngx_uint_t                     last_ciphers = 0;
    ngx_uint_t                     min = 0, max = 0, last_min = 0, last_max = 0;
    ngx_flag_t                     level_low = 0, level_from_command;
    ngx_flag_t                     bounds_effective = 0;

    autocert = server->ctx->srv_conf[ngx_http_autocert_module.ctx_index];
    ssl = server->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
    if (autocert->tls_policy_reported || ssl->ssl.ctx == NULL) {
        return;
    }
    autocert->tls_policy_reported = 1;

    commands = ssl->conf_commands;
    if (commands != NULL) {
        cmd = commands->elts;
        for (i = 0; i < commands->nelts; i++) {
            if (ngx_strcasecmp(cmd[i].key.data, (u_char *) "CipherString") == 0)
            {
                if (cipher != NULL) {
                    ciphers |= ngx_autocert_ssl_cipher_policy(&cipher->value,
                                                    ssl->ssl.ctx, probe, 1);
                }
                cipher = &cmd[i];
            } else if (ngx_strcasecmp(cmd[i].key.data, (u_char *) "MinProtocol")
                       == 0)
            {
                last_min = ngx_autocert_ssl_legacy_token(cmd[i].value.data,
                                                        cmd[i].value.len);
                min |= last_min;
            } else if (ngx_strcasecmp(cmd[i].key.data, (u_char *) "MaxProtocol")
                       == 0)
            {
                last_max = ngx_autocert_ssl_legacy_token(cmd[i].value.data,
                                                        cmd[i].value.len);
                max |= last_max;
            } else if (ngx_strcasecmp(cmd[i].key.data, (u_char *) "Protocol")
                       == 0)
            {
                protocol |= ngx_autocert_ssl_legacy_list(&cmd[i].value);
            }
        }
    }

    if (cipher != NULL) {
        last_ciphers = ngx_autocert_ssl_cipher_policy(&cipher->value,
                                                     ssl->ssl.ctx, probe, 0);
        ciphers |= last_ciphers;
    }
    weak = ngx_autocert_ssl_cipher_policy(&ssl->ciphers, ssl->ssl.ctx, probe,
                                         cipher != NULL);

    /* Protocol and cipher-list verdicts combine applicable listeners.
     * The pre-1.3 cipher list also applies to TLS 1.2. */
    options = ssl->protocols & NGX_AUTOCERT_LEGACY_PROTOCOLS;
    if ((options | protocol | last_min | last_max) != 0
        || ((weak | ciphers) & NGX_AUTOCERT_WEAK_CIPHERS) != 0)
    {
        pre13 = ngx_autocert_ssl_listener_protocols(main, server,
                     ssl->ssl.ctx, autocert->tls_managed,
                     (last_min | last_max) ? &bounds_effective : NULL);
    }
    if (options != 0) {
        ngx_autocert_ssl_warning(cf, server, NULL, "ssl_protocols",
                                 "protocol below TLS 1.2",
                                 (pre13 & options) != 0);
    }

    level_from_command = (ciphers & NGX_AUTOCERT_SET_SECLEVEL) != 0;
#if defined(SSL_CONF_FLAG_FILE) && !defined(LIBRESSL_VERSION_NUMBER)
    level_low = SSL_CTX_get_security_level(ssl->ssl.ctx) < 2;
#endif

    ngx_autocert_ssl_warn_ciphers(cf, server, listener, "ssl_ciphers", weak,
                                 cipher == NULL && pre13 != 0,
                                 level_low && !level_from_command);
    if (cipher != NULL) {
        ngx_autocert_ssl_warn_ciphers(cf, server, listener,
                                     "ssl_conf_command CipherString",
                                     ciphers,
                                     pre13 != 0 && (last_ciphers
                                         & NGX_AUTOCERT_WEAK_CIPHERS) != 0,
                                     level_low && level_from_command);
    }
    if (min != 0) {
        ngx_autocert_ssl_warning(cf, server, NULL,
                                 "ssl_conf_command MinProtocol",
                                 "protocol below TLS 1.2",
                                 last_min != 0 && bounds_effective);
    }
    if (max != 0) {
        ngx_autocert_ssl_warning(cf, server, NULL,
                                 "ssl_conf_command MaxProtocol",
                                 "protocol below TLS 1.2",
                                 last_max != 0 && bounds_effective);
    }
    if (protocol != 0) {
        ngx_autocert_ssl_warning(cf, server, NULL,
                                 "ssl_conf_command Protocol",
                                 "protocol below TLS 1.2",
                                 (pre13 & protocol) != 0);
    }
}


void
ngx_autocert_ssl_warn(ngx_conf_t *cf, ngx_http_core_main_conf_t *main)
{
    ngx_uint_t                     p, a, s, index;
    SSL_CTX                       *probe = NULL;
    ngx_http_conf_port_t          *port;
    ngx_http_conf_addr_t          *addr;
    ngx_http_core_srv_conf_t     **server;
    ngx_http_autocert_srv_conf_t  *autocert;

    index = ngx_http_autocert_module.ctx_index;

    /* Check defaults first so the warning can name the shared listener, even
     * when the default opts out and only owns the initial TLS context. */
    if (main->ports != NULL) {
        port = main->ports->elts;
        for (p = 0; p < main->ports->nelts; p++) {
            addr = port[p].addrs.elts;
            for (a = 0; a < port[p].addrs.nelts; a++) {
                if (!addr[a].opt.ssl && !addr[a].opt.quic) {
                    continue;
                }

                server = addr[a].servers.elts;
                for (s = 0; s < addr[a].servers.nelts; s++) {
                    autocert = server[s]->ctx->srv_conf[index];
                    if (autocert->tls_managed
                        && server[s] != addr[a].default_server)
                    {
                        ngx_autocert_ssl_check_server(cf, main,
                            addr[a].default_server, &addr[a].opt.addr_text,
                            &probe);
                        break;
                    }
                }
            }
        }
    }

    server = main->servers.elts;
    for (s = 0; s < main->servers.nelts; s++) {
        autocert = server[s]->ctx->srv_conf[index];
        if (autocert->tls_managed) {
            ngx_autocert_ssl_check_server(cf, main, server[s], NULL, &probe);
        }
    }

    SSL_CTX_free(probe);
}
