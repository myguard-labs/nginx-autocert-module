/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * autocert_metrics: a location content handler that serves Prometheus text
 * exposition (format 0.0.4) about stored certificates, ML-DSA-65 snapshots,
 * ACME order results and the runtime request registry. Off unless a location
 * names it.
 */

#ifndef _NGX_AUTOCERT_METRICS_H_INCLUDED_
#define _NGX_AUTOCERT_METRICS_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_event_openssl.h>

#include "ngx_autocert_pqc_status.h"


/* Directive handler for "autocert_metrics;" (location context, no args). */
char *ngx_http_autocert_metrics(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);


/* Shared order table: order results and ARI windows per configured name,
 * written by the ACME driver and read by any worker. The size is fixed because
 * nginx keeps a zone across a reload only while its size is unchanged. */
#define NGX_AUTOCERT_METRICS_ZONE       "autocert_metrics"
#define NGX_AUTOCERT_METRICS_ZONE_SIZE  (512 * 1024)

ngx_int_t ngx_autocert_metrics_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);

/* Certificate variant counters have their own reload-persistent layout. */
ngx_int_t ngx_autocert_metrics_cert_zone(ngx_conf_t *cf, ngx_shm_zone_t **zone);
void ngx_autocert_metrics_tag_key(EVP_PKEY *key, ngx_uint_t variant);

/* Count completed handshakes of a managed server context. A no-op on TLS
 * libraries that cannot name the negotiated group. */
ngx_int_t ngx_autocert_metrics_watch_handshakes(ngx_conf_t *cf,
    ngx_shm_zone_t *zone, ngx_shm_zone_t *cert_zone, SSL_CTX *ctx);

/* Driver hooks; each does nothing when no location uses autocert_metrics. */

/* Match the table to the names cycle configures: keep, add, drop. Call with
 * the driver singleton held. */
void ngx_autocert_metrics_sync(ngx_cycle_t *cycle);

/* A classical (name, key type) order for a configured name ended. */
void ngx_autocert_metrics_order_done(ngx_cycle_t *cycle, ngx_str_t *name,
    ngx_uint_t key_type, ngx_int_t rc);

/* An ML-DSA-65 order ended; NGX_DECLINED is counted apart. */
void ngx_autocert_metrics_pq_order_done(ngx_cycle_t *cycle, ngx_str_t *name,
    ngx_int_t rc);

/* The accepted RFC 9773 window, and the validity and CertID of the leaf it is
 * for; zeros and NULL: none. A scrape shows it only for that leaf. */
void ngx_autocert_metrics_pq_window(ngx_cycle_t *cycle, ngx_str_t *name,
    time_t start, time_t end, time_t not_before, time_t not_after,
    const ngx_str_t *certid);


#endif /* _NGX_AUTOCERT_METRICS_H_INCLUDED_ */
