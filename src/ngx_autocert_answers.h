/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * Driver-local copies of shared HTTP-01 and TLS-ALPN-01 answers.
 */

#ifndef _NGX_AUTOCERT_ANSWERS_H_INCLUDED_
#define _NGX_AUTOCERT_ANSWERS_H_INCLUDED_


#include "ngx_autocert_shared_store.h"


typedef struct ngx_autocert_answers_s  ngx_autocert_answers_t;


ngx_autocert_answers_t *ngx_autocert_answers_create(ngx_log_t *log,
    ngx_shm_zone_t *challenge_zone, ngx_shm_zone_t *alpn_zone,
    ngx_uint_t (*own_token)(ngx_str_t *token));

/* Watch handler. Copies the input strings, whose lifetime ends on return. */
void ngx_autocert_answers_apply(void *data, ngx_uint_t n,
    ngx_autocert_shared_answer_t *answers);

/* Withdraw owned copies and cancel their deadline timer. NULL is allowed. */
void ngx_autocert_answers_destroy(ngx_autocert_answers_t *a);


#endif /* _NGX_AUTOCERT_ANSWERS_H_INCLUDED_ */
