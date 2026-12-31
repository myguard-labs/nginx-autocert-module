/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#include "ngx_autocert_alpn.h"
#include "ngx_autocert_answers.h"
#include "ngx_autocert_challenge.h"


#define NGX_AUTOCERT_ANSWERS_LOG_PERIOD   3600
#define NGX_AUTOCERT_ANSWERS_LARGE_PAGES  62


typedef struct {
    time_t      not_after;  /* zero marks a free slot */
    uint64_t    publication;
    ngx_uint_t  challenge;
    ngx_str_t   name;
    ngx_str_t   keyauth;
    size_t      token_len;
    unsigned    seen:1;
    unsigned    http_set:1;
    u_char      name_bytes[NGX_AUTOCERT_ALPN_DOMAIN_MAX];
    u_char      keyauth_bytes[NGX_AUTOCERT_KEYAUTH_MAX];
} ngx_autocert_answer_copy_t;


struct ngx_autocert_answers_s {
    ngx_pool_t                  *pool;
    ngx_shm_zone_t              *challenge_zone;
    ngx_shm_zone_t              *alpn_zone;
    ngx_uint_t                 (*own_token)(ngx_str_t *token);
    ngx_event_t                  expiry;
    time_t                       missing_log;
    time_t                       full_log;
    ngx_uint_t                   alpn_limit;
    ngx_uint_t                   alpn_count;
    ngx_autocert_answer_copy_t   copies[NGX_AUTOCERT_SEAL_ANSWERS_MAX];
};


static void ngx_autocert_answers_expire(ngx_event_t *ev);


ngx_autocert_answers_t *
ngx_autocert_answers_create(ngx_log_t *log, ngx_shm_zone_t *challenge_zone,
    ngx_shm_zone_t *alpn_zone, ngx_uint_t (*own_token)(ngx_str_t *token))
{
    ngx_pool_t              *pool;
    ngx_autocert_answers_t  *a;

    pool = ngx_create_pool(4096, log);
    if (pool == NULL) {
        return NULL;
    }

    a = ngx_pcalloc(pool, sizeof(ngx_autocert_answers_t));
    if (a == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    a->pool = pool;
    a->challenge_zone = challenge_zone;
    a->alpn_zone = alpn_zone;
    a->own_token = own_token;
    a->expiry.handler = ngx_autocert_answers_expire;
    a->expiry.data = a;
    a->expiry.log = log;
    a->expiry.cancelable = 1;

    a->alpn_limit = NGX_AUTOCERT_SEAL_ANSWERS_MAX;

    /* With 64 KiB pages the 256 KiB zone can have just one 512-byte
     * slab page (127 slots after the bitmap). A long name and its P-384
     * key both use that class. Leave two slots for a local publication. */
    if (alpn_zone != NULL && ngx_pagesize == 64 * 1024
        && alpn_zone->shm.size == 256 * 1024)
    {
        a->alpn_limit = NGX_AUTOCERT_ANSWERS_LARGE_PAGES;
    }

    return a;
}


static void
ngx_autocert_answers_log(ngx_autocert_answers_t *a, time_t *last,
    ngx_uint_t level, const char *text)
{
    time_t  now;

    now = ngx_time();
    if (*last != 0 && now - *last < NGX_AUTOCERT_ANSWERS_LOG_PERIOD) {
        return;
    }

    *last = now;
    ngx_log_error(level, a->pool->log, 0, "autocert: %s", text);
}


static ngx_uint_t
ngx_autocert_answers_own_token(ngx_autocert_answers_t *a, ngx_str_t *token)
{
    return a->own_token != NULL && a->own_token(token);
}


static void
ngx_autocert_answers_remove(ngx_autocert_answers_t *a,
    ngx_autocert_answer_copy_t *copy)
{
    ngx_uint_t                   i;
    ngx_str_t                    token, name;
    u_char                       reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];
    ngx_autocert_answer_copy_t  *other;

    copy->not_after = 0;

    if (copy->publication != 0) {
        name = ngx_autocert_alpn_name(&copy->name, reverse);
        (void) ngx_autocert_alpn_release(a->alpn_zone, &name,
                                         copy->publication);
        copy->publication = 0;
        a->alpn_count--;
    }

    if (!copy->http_set) {
        return;
    }

    copy->http_set = 0;
    token.data = copy->keyauth.data;
    token.len = copy->token_len;

    if (ngx_autocert_answers_own_token(a, &token)) {
        return;
    }

    /* A repeated token for the same account has the same authorization.
     * Keep serving it if another tracked copy still uses it. */
    for (i = 0; i < NGX_AUTOCERT_SEAL_ANSWERS_MAX; i++) {
        other = &a->copies[i];
        if (other->http_set && other->token_len == token.len
            && ngx_memcmp(other->keyauth.data, token.data, token.len) == 0)
        {
            return;
        }
    }

    (void) ngx_autocert_challenge_remove(a->challenge_zone, &token);
}


static void
ngx_autocert_answers_expire(ngx_event_t *ev)
{
    ngx_autocert_answers_t      *a = ev->data;

    time_t                       now, next;
    ngx_msec_t                   delay;
    ngx_uint_t                   i;
    volatile ngx_time_t         *tp;
    ngx_autocert_answer_copy_t  *copy;

    tp = ngx_timeofday();
    now = tp->sec;
    next = 0;

    for (i = 0; i < NGX_AUTOCERT_SEAL_ANSWERS_MAX; i++) {
        copy = &a->copies[i];
        if (copy->not_after == 0) {
            continue;
        }

        if (copy->not_after <= now) {
            ngx_autocert_answers_remove(a, copy);
        } else if (next == 0 || copy->not_after < next) {
            next = copy->not_after;
        }
    }

    if (next == 0) {
        if (ev->timer_set) {
            ngx_del_timer(ev);
        }

        return;
    }

    delay = (ngx_msec_t) (next - now) * 1000 - tp->msec;
    if (ev->timer_set) {
        if (ev->timer.key == ngx_current_msec + delay) {
            return;
        }

        /* nginx can keep an old timer within NGX_TIMER_LAZY_DELAY. */
        ngx_del_timer(ev);
    }

    ngx_add_timer(ev, delay);
}


static void
ngx_autocert_answers_publish(ngx_autocert_answers_t *a,
    ngx_autocert_answer_copy_t *copy)
{
    ngx_int_t   rc;
    ngx_uint_t  already_set;
    ngx_str_t   token, name;
    ngx_log_t   quiet = {0};
    u_char      reverse[NGX_AUTOCERT_ALPN_REVERSE_MAX];

    if (copy->challenge == NGX_AUTOCERT_CHALLENGE_HTTP_01) {
        if (a->challenge_zone == NULL) {
            goto missing;
        }

        token.data = copy->keyauth.data;
        token.len = copy->token_len;

        if (ngx_autocert_answers_own_token(a, &token)) {
            return;
        }

        already_set = copy->http_set;
        /* Our own order may have removed this token since the last read. */
        rc = ngx_autocert_challenge_set(a->challenge_zone, &token,
                                       &copy->keyauth);
        if (rc == NGX_OK) {
            copy->http_set = 1;
        }

    } else {
        if (a->alpn_zone == NULL) {
            goto missing;
        }

        if (copy->publication != 0) {
            return;
        }

        if (a->alpn_count == a->alpn_limit) {
            goto full;
        }

        name = ngx_autocert_alpn_name(&copy->name, reverse);
        if (ngx_autocert_alpn_busy(a->alpn_zone, &name)) {
            return;
        }

        already_set = 0;
        /* The copier reports its own rate-limited publication failures. */
        rc = ngx_autocert_alpn_publish_answer(a->alpn_zone, &copy->name,
                                             &copy->keyauth, &quiet, 0,
                                             &copy->publication);
        if (rc == NGX_OK) {
            a->alpn_count++;
        }
    }

    if (rc == NGX_OK) {
        if (!already_set) {
            ngx_log_error(NGX_LOG_INFO, a->pool->log, 0,
                          "autocert: serving a challenge answer of another "
                          "host for \"%V\"", &copy->name);
        }
    } else if (rc == NGX_ERROR) {
        goto full;
    }

    return;

missing:

    ngx_autocert_answers_log(a, &a->missing_log, NGX_LOG_WARN,
        "another host uses a challenge type that is not set up here; "
        "use the same autocert_challenge on all hosts");
    return;

full:

    ngx_autocert_answers_log(a, &a->full_log, NGX_LOG_ERR,
                            "no room for a challenge answer of another host");
}


static ngx_autocert_answer_copy_t *
ngx_autocert_answers_find(ngx_autocert_answers_t *a,
    ngx_autocert_shared_answer_t *answer, time_t now)
{
    ngx_uint_t                   i;
    ngx_autocert_answer_copy_t  *copy;

    for (i = 0; i < NGX_AUTOCERT_SEAL_ANSWERS_MAX; i++) {
        copy = &a->copies[i];
        if (copy->not_after > now && copy->challenge == answer->challenge
            && copy->name.len == answer->name.len
            && copy->keyauth.len == answer->keyauth.len
            && ngx_memcmp(copy->name.data, answer->name.data, copy->name.len)
               == 0
            && ngx_memcmp(copy->keyauth.data, answer->keyauth.data,
                          copy->keyauth.len) == 0)
        {
            return copy;
        }
    }

    return NULL;
}


static void
ngx_autocert_answers_copy(ngx_autocert_answer_copy_t *copy,
    ngx_autocert_shared_answer_t *answer)
{
    u_char  *dot;

    copy->challenge = answer->challenge;
    copy->name.data = copy->name_bytes;
    copy->name.len = answer->name.len;
    ngx_memcpy(copy->name.data, answer->name.data, answer->name.len);
    copy->keyauth.data = copy->keyauth_bytes;
    copy->keyauth.len = answer->keyauth.len;
    ngx_memcpy(copy->keyauth.data, answer->keyauth.data, answer->keyauth.len);
    copy->not_after = answer->not_after;

    /* The watch has validated token.thumbprint before passing it here. */
    dot = ngx_strlchr(copy->keyauth.data,
                     copy->keyauth.data + copy->keyauth.len, '.');
    copy->token_len = dot == NULL ? 0 : (size_t) (dot - copy->keyauth.data);
}


void
ngx_autocert_answers_apply(void *data, ngx_uint_t n,
    ngx_autocert_shared_answer_t *answers)
{
    ngx_autocert_answers_t        *a = data;

    time_t                         now;
    ngx_uint_t                     i, nlive, next_free;
    ngx_autocert_shared_answer_t  *answer;
    ngx_autocert_shared_answer_t  *live[NGX_AUTOCERT_SEAL_ANSWERS_MAX];
    ngx_autocert_answer_copy_t    *copy;

    now = ngx_time();
    nlive = 0;
    n = ngx_min(n, NGX_AUTOCERT_SEAL_ANSWERS_MAX);

    for (i = 0; i < NGX_AUTOCERT_SEAL_ANSWERS_MAX; i++) {
        a->copies[i].seen = 0;
    }

    for (i = 0; i < n; i++) {
        answer = &answers[i];
        if (answer->not_after <= now
            || answer->name.len == 0
            || answer->name.len > NGX_AUTOCERT_ALPN_DOMAIN_MAX
            || answer->keyauth.len == 0
            || answer->keyauth.len > NGX_AUTOCERT_KEYAUTH_MAX
            || (answer->challenge != NGX_AUTOCERT_CHALLENGE_HTTP_01
                && answer->challenge != NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01))
        {
            continue;
        }

        live[nlive++] = answer;
        copy = ngx_autocert_answers_find(a, answer, now);
        if (copy != NULL) {
            if (!copy->seen || answer->not_after > copy->not_after) {
                copy->not_after = answer->not_after;
            }
            copy->seen = 1;
        }
    }

    for (i = 0; i < NGX_AUTOCERT_SEAL_ANSWERS_MAX; i++) {
        copy = &a->copies[i];
        if (copy->not_after != 0 && !copy->seen) {
            ngx_autocert_answers_remove(a, copy);
        }
    }

    /* At most n distinct inputs can remain after the previous pass. */
    next_free = 0;
    for (i = 0; i < nlive; i++) {
        answer = live[i];
        copy = ngx_autocert_answers_find(a, answer, now);
        if (copy == NULL) {
            while (a->copies[next_free].not_after != 0) {
                next_free++;
            }
            ngx_autocert_answers_copy(&a->copies[next_free++], answer);

        } else if (answer->not_after > copy->not_after) {
            copy->not_after = answer->not_after;
        }
    }

    for (i = 0; i < NGX_AUTOCERT_SEAL_ANSWERS_MAX; i++) {
        copy = &a->copies[i];
        if (copy->not_after != 0) {
            ngx_autocert_answers_publish(a, copy);
        }
    }

    ngx_time_update();
    ngx_autocert_answers_expire(&a->expiry);
}


void
ngx_autocert_answers_destroy(ngx_autocert_answers_t *a)
{
    ngx_uint_t  i;

    if (a == NULL) {
        return;
    }

    if (a->expiry.timer_set) {
        ngx_del_timer(&a->expiry);
    }

    for (i = 0; i < NGX_AUTOCERT_SEAL_ANSWERS_MAX; i++) {
        if (a->copies[i].not_after != 0) {
            ngx_autocert_answers_remove(a, &a->copies[i]);
        }
    }

    ngx_destroy_pool(a->pool);
}
