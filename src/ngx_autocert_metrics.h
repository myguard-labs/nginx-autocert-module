/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * autocert_metrics: a location content handler that serves Prometheus text
 * exposition (format 0.0.4) about stored certificates, ML-DSA-65 snapshots
 * and the runtime request registry. Off unless a location names it.
 */

#ifndef _NGX_AUTOCERT_METRICS_H_INCLUDED_
#define _NGX_AUTOCERT_METRICS_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


/* Directive handler for "autocert_metrics;" (location context, no args). */
char *ngx_http_autocert_metrics(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);


#endif /* _NGX_AUTOCERT_METRICS_H_INCLUDED_ */
