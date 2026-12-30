/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 * ngx_autocert_shared_store - see ngx_autocert_shared_store.h
 *
 * The handlers of requests get the session or one of its answer slots. A job
 * can end while a request is under way. NGX_ABORT only comes from destroy(),
 * so a handler then touches nothing.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>

#include "ngx_autocert_alpn.h"
#include "ngx_autocert_challenge.h"
#include "ngx_autocert_ident.h"
#include "ngx_autocert_shared_store.h"

#include <openssl/err.h>
#include <openssl/rand.h>


/* Times of a claim in ms. LIMIT counts from before the last renewal. */
#if (NGX_AUTOCERT_TEST)
#define NGX_AUTOCERT_SHARED_TTL        12000
#define NGX_AUTOCERT_SHARED_LIMIT      9000
#define NGX_AUTOCERT_SHARED_EXTEND     3000
#define NGX_AUTOCERT_SHARED_PERIOD     5000
#define NGX_AUTOCERT_SHARED_RETRY      2000
#define NGX_AUTOCERT_SHARED_JITTER     2000
#define NGX_AUTOCERT_SHARED_TICK       250
#else
#define NGX_AUTOCERT_SHARED_TTL        90000
#define NGX_AUTOCERT_SHARED_LIMIT      75000
#define NGX_AUTOCERT_SHARED_EXTEND     20000
#define NGX_AUTOCERT_SHARED_PERIOD     600000   /* between two walks */
#define NGX_AUTOCERT_SHARED_RETRY      60000    /* after an error reply */
#define NGX_AUTOCERT_SHARED_JITTER     30000    /* most time before uploads */
#define NGX_AUTOCERT_SHARED_TICK       1000     /* between looks at the store */
#endif

#define NGX_AUTOCERT_SHARED_TURN       1        /* ms between two names */
#define NGX_AUTOCERT_SHARED_BATCH      64       /* headers per request */

#define NGX_AUTOCERT_SHARED_HOUR       3600000  /* ms */
#define NGX_AUTOCERT_SHARED_FAILS_MAX  9999     /* four bytes in the store */
#define NGX_AUTOCERT_SHARED_CONFLICTS  3
#define NGX_AUTOCERT_SHARED_TRIES      4        /* without an answer */
#define NGX_AUTOCERT_SHARED_DAY        86400    /* s, a record outlives this */

#define NGX_AUTOCERT_SHARED_OWNER_LEN  32       /* hex digits of a session */
#define NGX_AUTOCERT_SHARED_TOKEN_LEN  48       /* and 16 of its claim */
#define NGX_AUTOCERT_SHARED_CODES      8
#define NGX_AUTOCERT_SHARED_CODE_LEN   32
#define NGX_AUTOCERT_SHARED_LOG_PERIOD 3600     /* s between equal errors */

#define NGX_AUTOCERT_SHARED_WATCH      2000     /* ms between list reads */
#define NGX_AUTOCERT_SHARED_ANSWER_AGE 600      /* s, authenticated lifetime */
#define NGX_AUTOCERT_SHARED_ANSWER_SLOTS 4      /* includes pending removals */
#define NGX_AUTOCERT_SHARED_THUMBPRINT 43

/* where the generation is in a record: after "AC1" and the key ID */
#define NGX_AUTOCERT_SHARED_SEEN       (3 + NGX_AUTOCERT_SEAL_KEY_ID_LEN)


typedef struct {
    ngx_pool_t                   *pool;
    ngx_str_t                     name;
    ngx_str_t                     cert_key;
    ngx_str_t                     fails_key;
    ngx_str_t                     seen;
    ngx_uint_t                    seen_present;
    ngx_str_t                     seen_prefix;
    u_char                        prefix_data[NGX_AUTOCERT_SHARED_SEEN];
    ngx_str_t                     record;
    ngx_autocert_seal_header_t    header;
    ngx_uint_t                    conflicts;
    ngx_uint_t                    tries;
    unsigned                      busy:1;     /* a request is under way */
    unsigned                      reread:1;   /* the next step is to read */
} ngx_autocert_shared_publish_t;


typedef struct {
    u_char                        text[NGX_AUTOCERT_SHARED_CODE_LEN];
    size_t                        len;
    time_t                        next;
} ngx_autocert_shared_code_t;


typedef struct {
    ngx_autocert_shared_t          *sh;
    ngx_pool_t                     *pool;
    ngx_str_t                       member;
    ngx_str_t                       name;
    ngx_uint_t                      challenge;
    ngx_uint_t                      id;
    ngx_uint_t                      pending;
    ngx_msec_t                      sent;
    time_t                          not_after;
    void                          (*done)(void *data, ngx_int_t rc);
    void                           *data;
    unsigned                        renew:1;
} ngx_autocert_shared_answer_slot_t;


typedef enum {
    NGX_AUTOCERT_SHARED_READ = 0,   /* compare headers, a batch at a time */
    NGX_AUTOCERT_SHARED_FETCH,      /* take the newer records of the batch */
    NGX_AUTOCERT_SHARED_UPLOAD      /* what is missing, after a random wait */
} ngx_autocert_shared_phase_e;


/* Its timer runs in every state, except while a request is under way. */
typedef struct {
    ngx_pool_t                     *pool;       /* NULL between two walks */
    ngx_autocert_shared_item_t     *items;
    ngx_uint_t                      n;
    ngx_uint_t                      first;      /* of the batch */
    ngx_uint_t                      next;
    ngx_uint_t                      asked;      /* headers in the request */
    ngx_autocert_shared_item_t     *item;       /* of the request */
    ngx_autocert_shared_phase_e     phase;
    ngx_msec_t                      since;      /* start of the wait */
    ngx_msec_t                      wait;
    ngx_event_t                     timer;
    ngx_autocert_shared_walk_cb_t  *cb;
    void                           *data;
    unsigned                        again:1;    /* as soon as the store is up */
} ngx_autocert_shared_walk_t;


struct ngx_autocert_shared_s {
    ngx_pool_t                     *pool;
    ngx_log_t                      *log;
    ngx_autocert_kv_t              *kv;
    ngx_autocert_seal_keys_t        keys;
    ngx_str_t                       prefix;
    time_t                          renew_before;
    ngx_uint_t                      types;
    ngx_str_t                       token;          /* of the last claim */
    uint64_t                        claims;
    ngx_uint_t                      seen_present;
    ngx_str_t                       seen_prefix;
    u_char                          prefix_data[NGX_AUTOCERT_SHARED_SEEN];

    ngx_autocert_shared_job_t      *job;
    ngx_autocert_shared_publish_t  *publish;

    ngx_event_t                     timer;
    ngx_str_t                       claim_key;
    ngx_msec_t                      renewed_at;
    ngx_msec_t                      extend_sent;

    ngx_autocert_shared_code_t      codes[NGX_AUTOCERT_SHARED_CODES];
    time_t                          rejected;       /* when to log it again */

    unsigned                        held:1;
    unsigned                        lost:1;
    unsigned                        extending:1;

    u_char                          token_data[NGX_AUTOCERT_SHARED_TOKEN_LEN];
    u_char                          claim_data[NGX_AUTOCERT_SEAL_STORE_KEY_MAX];

    ngx_str_t                       chal_key;
    ngx_event_t                     watch_timer;
    ngx_msec_t                      polled_at;
    ngx_msec_t                      read_at;
    ngx_msec_t                      fresh_at;
    ngx_autocert_shared_answers_pt  watcher;
    void                           *watch_data;
    ngx_uint_t                      answer_id;
    ngx_autocert_shared_answer_slot_t slots[NGX_AUTOCERT_SHARED_ANSWER_SLOTS];
    time_t                          answer_bad;
    time_t                          answer_key;
    time_t                          answer_clock;
    unsigned                        reading:1;
    unsigned                        watch_stale:1;

    ngx_autocert_shared_walk_t      walk;
};


static void ngx_autocert_shared_claim_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);
static void ngx_autocert_shared_record_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);
static void ngx_autocert_shared_fails_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);
static void ngx_autocert_shared_extend_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);
static void ngx_autocert_shared_end_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);
static void ngx_autocert_shared_timer_handler(ngx_event_t *ev);
static void ngx_autocert_shared_publish_next(ngx_autocert_shared_t *sh);
static void ngx_autocert_shared_publish_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);
static void ngx_autocert_shared_reread_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply);
static void ngx_autocert_shared_watch_timer(ngx_event_t *ev);
static void ngx_autocert_shared_stop_answers(ngx_autocert_shared_t *sh);
static void ngx_autocert_shared_walk_timer(ngx_event_t *ev);


/*
 * A token is the session, then the number of its claim. A session takes over
 * its own earlier claim, so a lost answer does no harm. The other scripts want
 * the exact token: a late request of an earlier claim changes nothing, also
 * when it is the claim itself. A value without an expiry is taken over: nothing
 * else would ever end it.
 */
static ngx_str_t  ngx_autocert_shared_claim_script = ngx_string(
    "local v=redis.call('get',KEYS[1]) "
    "if v and (v:sub(1,32)~=ARGV[1]:sub(1,32) "
    "or tonumber(v:sub(33),16)>tonumber(ARGV[1]:sub(33),16)) then "
    "local t=redis.call('pttl',KEYS[1]) "
    "if t>=0 then return {0,t} end end "
    "redis.call('set',KEYS[1],ARGV[1],'PX',ARGV[2]) return {1,0}");

static ngx_str_t  ngx_autocert_shared_extend_script = ngx_string(
    "if redis.call('get',KEYS[1])~=ARGV[1] then return 0 end "
    "redis.call('pexpire',KEYS[1],ARGV[2]) return 1");

static ngx_str_t  ngx_autocert_shared_end_script = ngx_string(
    "if redis.call('get',KEYS[1])~=ARGV[1] then return 0 end "
    "if ARGV[2]=='0' then redis.call('del',KEYS[1]) "
    "else redis.call('set',KEYS[1],'hold','PX',ARGV[2]) end return 1");

/* Change the count and hold only if the claim still belongs to this job. */
static ngx_str_t  ngx_autocert_shared_hold_script = ngx_string(
    "if redis.call('get',KEYS[1])~=ARGV[1] then return 0 end "
    "redis.call('set',KEYS[2],ARGV[3],'PX',ARGV[4]) "
    "if ARGV[2]=='0' then redis.call('del',KEYS[1]) "
    "else redis.call('set',KEYS[1],'hold','PX',ARGV[2]) end return 1");

/* The end after a success: the next failure is the first in a row again. */
static ngx_str_t  ngx_autocert_shared_success_script = ngx_string(
    "if redis.call('get',KEYS[1])~=ARGV[1] then return 0 end "
    "redis.call('del',KEYS[1],KEYS[2]) return 1");

/* 11 to 26 is the generation, see NGX_AUTOCERT_SHARED_SEEN. A value that is not
 * a string counts as empty, as in ngx_autocert_shared_record_value(). */
static ngx_str_t  ngx_autocert_shared_publish_script = ngx_string(
    "if redis.call('exists',KEYS[1])~=tonumber(ARGV[4]) then return 0 end "
    "local v=redis.pcall('getrange',KEYS[1],0,26) "
    "if type(v)=='table' then "
    "if v.err:sub(1,9)~='WRONGTYPE' then return v end v='' end "
    "if v:sub(1,11)~=ARGV[5] or v:sub(12)~=ARGV[1] then return 0 end "
    "redis.call('set',KEYS[1],ARGV[2],'PX',ARGV[3]) return 1");

/* A header is 51 bytes. "": no record, or a value that is not a string. */
static ngx_str_t  ngx_autocert_shared_headers_script = ngx_string(
    "local r={} for i=1,#KEYS do "
    "local v=redis.pcall('getrange',KEYS[i],0,50) "
    "r[i]=type(v)=='string' and v or '' end return r");

/* As GET, but a huge value does not reach the client's limit for a reply. With
 * pcall the error keeps its code in every version of Redis. */
static ngx_str_t  ngx_autocert_shared_look_script = ngx_string(
    "if redis.call('exists',KEYS[1])==0 then return false end "
    "return redis.pcall('getrange',KEYS[1],0,ARGV[1])");

static ngx_str_t  ngx_autocert_shared_ttl =
    ngx_string(ngx_value(NGX_AUTOCERT_SHARED_TTL));

/* All scores are based on the store's clock. An expired member is gone. */
#define NGX_AUTOCERT_SHARED_PRUNE                                             \
    "local t=tonumber(redis.call('time')[1]) "                                 \
    "redis.call('zremrangebyscore',KEYS[1],'-inf',t) "

static ngx_str_t  ngx_autocert_shared_add_script = ngx_string(
    NGX_AUTOCERT_SHARED_PRUNE
    "redis.call('zadd',KEYS[1],t+ARGV[2]/1000,ARGV[1]) "
    "if redis.call('zcard',KEYS[1])>tonumber(ARGV[3]) then "
    "redis.call('zrem',KEYS[1],ARGV[1]) return {0} end "
    "redis.call('pexpire',KEYS[1],ARGV[2]) "
    "local v=redis.call('zrange',KEYS[1],0,tonumber(ARGV[3])-1) "
    "table.insert(v,1,1) return v");

/* A renewal cannot reclaim a name after another host took over. */
static ngx_str_t  ngx_autocert_shared_renew_script = ngx_string(
    NGX_AUTOCERT_SHARED_PRUNE
    "if not redis.call('zadd',KEYS[1],'XX','INCR',0,ARGV[1]) then return 0 end "
    "redis.call('zadd',KEYS[1],'XX',t+ARGV[2]/1000,ARGV[1]) "
    "return redis.call('pexpire',KEYS[1],ARGV[2])");

static ngx_str_t  ngx_autocert_shared_read_script = ngx_string(
    NGX_AUTOCERT_SHARED_PRUNE
    "return redis.call('zrange',KEYS[1],0,tonumber(ARGV[1])-1)");

static ngx_str_t  ngx_autocert_shared_answer_max =
    ngx_string(ngx_value(NGX_AUTOCERT_SEAL_ANSWERS_MAX));

static ngx_str_t  ngx_autocert_shared_http_type = ngx_string("http-01");
static ngx_str_t  ngx_autocert_shared_alpn_type = ngx_string("tls-alpn-01");


ngx_autocert_shared_t *
ngx_autocert_shared_create(ngx_cycle_t *cycle, ngx_autocert_shared_conf_t *conf,
    ngx_resolver_t *resolver, time_t renew_before, ngx_uint_t types)
{
    u_char                   random[NGX_AUTOCERT_SHARED_OWNER_LEN / 2];
    ngx_pool_t              *pool;
    ngx_autocert_shared_t   *sh;
    ngx_autocert_kv_conf_t   kv;

    if (conf->keys.n == 0) {
        return NULL;
    }

    if (RAND_bytes(random, sizeof(random)) != 1) {
        ERR_clear_error();
        return NULL;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cycle->log);
    if (pool == NULL) {
        return NULL;
    }

    sh = ngx_pcalloc(pool, sizeof(ngx_autocert_shared_t));
    if (sh == NULL) {
        goto failed;
    }

    sh->pool = pool;
    sh->log = cycle->log;
    sh->renew_before = renew_before;
    sh->types = types;

    sh->prefix.len = conf->prefix.len;
    sh->prefix.data = ngx_pstrdup(pool, &conf->prefix);
    if (sh->prefix.data == NULL) {
        goto failed;
    }

    if (ngx_autocert_seal_store_key(pool, &sh->prefix, NGX_AUTOCERT_SEAL_ANSWER,
                                    NULL, 0, NULL, &sh->chal_key)
        != NGX_OK)
    {
        goto failed;
    }

    ngx_hex_dump(sh->token_data, random, sizeof(random));
    sh->token.data = sh->token_data;
    sh->token.len = NGX_AUTOCERT_SHARED_TOKEN_LEN;

    sh->claim_key.data = sh->claim_data;
    sh->seen_prefix.data = sh->prefix_data;

    /* cancelable: it does not keep a worker that shuts down */
    sh->timer.handler = ngx_autocert_shared_timer_handler;
    sh->timer.data = sh;
    sh->timer.log = sh->log;
    sh->timer.cancelable = 1;

    sh->watch_timer.handler = ngx_autocert_shared_watch_timer;
    sh->watch_timer.data = sh;
    sh->watch_timer.log = sh->log;
    sh->watch_timer.cancelable = 1;

    sh->walk.timer.handler = ngx_autocert_shared_walk_timer;
    sh->walk.timer.data = sh;
    sh->walk.timer.log = sh->log;
    sh->walk.timer.cancelable = 1;

    kv = conf->kv;
    kv.resolver = resolver;

    sh->kv = ngx_autocert_kv_create(cycle, &kv);
    if (sh->kv == NULL) {
        goto failed;
    }

    sh->keys = conf->keys;

    return sh;

failed:

    ngx_destroy_pool(pool);

    return NULL;
}


ngx_uint_t
ngx_autocert_shared_down(ngx_autocert_shared_t *sh)
{
    return ngx_autocert_kv_down(sh->kv);
}


ngx_uint_t
ngx_autocert_shared_publishing(ngx_autocert_shared_t *sh)
{
    return sh->publish != NULL;
}


ngx_uint_t
ngx_autocert_shared_held(ngx_autocert_shared_t *sh)
{
    return sh->held && !sh->lost
           && ngx_current_msec - sh->renewed_at < NGX_AUTOCERT_SHARED_LIMIT;
}


static ngx_int_t
ngx_autocert_shared_eval(ngx_autocert_shared_t *sh, ngx_str_t *script,
    ngx_str_t *key, ngx_uint_t n, ngx_str_t *args,
    ngx_autocert_kv_handler_pt handler, void *data)
{
    ngx_uint_t  i;
    ngx_str_t   argv[9];

    ngx_str_set(&argv[0], "EVAL");
    argv[1] = *script;
    ngx_str_set(&argv[2], "1");
    argv[3] = *key;

    for (i = 0; i < n; i++) {
        argv[4 + i] = args[i];
    }

    return ngx_autocert_kv_request(sh->kv, 4 + n, argv, handler, data);
}


static ngx_int_t
ngx_autocert_shared_get(ngx_autocert_shared_t *sh, ngx_str_t *key,
    ngx_autocert_kv_handler_pt handler)
{
    ngx_str_t  argv[2];

    ngx_str_set(&argv[0], "GET");
    argv[1] = *key;

    return ngx_autocert_kv_request(sh->kv, 2, argv, handler, sh);
}


/* Each code once per hour, and no more codes than there is room for. */
static void
ngx_autocert_shared_log_code(ngx_autocert_shared_t *sh,
    ngx_autocert_kv_value_t *value)
{
    time_t                       now;
    ngx_str_t                    code;
    ngx_uint_t                   i;
    ngx_autocert_shared_code_t  *c, *slot;

    code = ngx_autocert_kv_error_code(value);
    code.len = ngx_min(code.len, NGX_AUTOCERT_SHARED_CODE_LEN);

    now = ngx_time();
    slot = NULL;

    for (i = 0; i < NGX_AUTOCERT_SHARED_CODES; i++) {
        c = &sh->codes[i];

        if (now >= c->next) {
            slot = c;
            continue;
        }

        if (c->len == code.len && ngx_memcmp(c->text, code.data, code.len) == 0)
        {
            return;
        }
    }

    if (slot == NULL) {
        return;
    }

    ngx_memcpy(slot->text, code.data, code.len);
    slot->len = code.len;
    slot->next = now + NGX_AUTOCERT_SHARED_LOG_PERIOD;

    ngx_log_error(NGX_LOG_ERR, sh->log, 0,
                  "autocert: the shared store answered with error \"%V\"",
                  &code);
}


/* NULL: no answer, or an error. */
static ngx_autocert_kv_value_t *
ngx_autocert_shared_answer(ngx_autocert_shared_t *sh, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    if (rc != NGX_OK) {
        return NULL;            /* the client logs why */
    }

    if (reply->value.type == NGX_AUTOCERT_KV_ERROR) {
        ngx_autocert_shared_log_code(sh, &reply->value);
        return NULL;
    }

    return &reply->value;
}


/*
 * The answer to a request for a record. A value that is not a string is damage:
 * no version of the module stores one. It counts as an empty record, which the
 * publish script replaces if it is still there.
 */
static ngx_autocert_kv_value_t *
ngx_autocert_shared_record_value(ngx_autocert_shared_t *sh, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_str_t  code;

    if (rc == NGX_OK && reply->value.type == NGX_AUTOCERT_KV_ERROR) {
        code = ngx_autocert_kv_error_code(&reply->value);

        if (code.len == sizeof("WRONGTYPE") - 1
            && ngx_memcmp(code.data, "WRONGTYPE", code.len) == 0)
        {
            reply->value.type = NGX_AUTOCERT_KV_BULK;
            reply->value.nil = 0;
            reply->value.str.len = 0;
        }
    }

    return ngx_autocert_shared_answer(sh, rc, reply);
}


/* What a script says: 1, 0, or NGX_ERROR without a usable answer. */
static ngx_int_t
ngx_autocert_shared_verdict(ngx_autocert_shared_t *sh, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_kv_value_t  *value;

    value = ngx_autocert_shared_answer(sh, rc, reply);

    if (value == NULL || value->type != NGX_AUTOCERT_KV_INTEGER
        || (value->num != 0 && value->num != 1))
    {
        return NGX_ERROR;
    }

    return (ngx_int_t) value->num;
}


/* Stop renewing. The claim itself then ends in the store by time. */
static void
ngx_autocert_shared_let_go(ngx_autocert_shared_t *sh)
{
    if (sh->timer.timer_set) {
        ngx_del_timer(&sh->timer);
    }

    sh->held = 0;
}


/* One attempt to end the claim; ms is the time of a hold, or 0. */
static void
ngx_autocert_shared_end(ngx_autocert_shared_t *sh, ngx_msec_t ms)
{
    u_char     buf[NGX_INT64_LEN];
    ngx_str_t  args[2];

    ngx_autocert_shared_let_go(sh);

    args[0] = sh->token;
    args[1].data = buf;
    args[1].len = (size_t) (ngx_sprintf(buf, "%M", ms) - buf);

    (void) ngx_autocert_shared_eval(sh, &ngx_autocert_shared_end_script,
                                    &sh->claim_key, 2, args,
                                    ngx_autocert_shared_end_handler, sh);
}


static void
ngx_autocert_shared_end_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t  *sh = data;

    if (rc == NGX_ABORT) {
        return;
    }

    (void) ngx_autocert_shared_answer(sh, rc, reply);
}


/* The driver may free the job after this. */
static void
ngx_autocert_shared_forget_job(ngx_autocert_shared_t *sh)
{
    if (sh->job != NULL) {
        ngx_autocert_seal_wipe(&sh->job->rec);
        sh->job = NULL;
    }
}


void
ngx_autocert_shared_destroy(ngx_autocert_shared_t *sh)
{
    if (sh == NULL) {
        return;
    }

    ngx_autocert_shared_stop_answers(sh);

    /*
     * A claim without an answer may be ours. While publishing the claim stays:
     * the record may not have arrived, and another host would order at once.
     */
    if (sh->publish == NULL
        && ((sh->held && !sh->lost)
            || (sh->job != NULL && sh->job->pending != 0)))
    {
        ngx_autocert_shared_end(sh, 0);
    }

    ngx_autocert_shared_let_go(sh);
    ngx_autocert_shared_forget_job(sh);

    if (sh->walk.timer.timer_set) {
        ngx_del_timer(&sh->walk.timer);
    }

    /* Runs the handlers that are left. */
    ngx_autocert_kv_destroy(sh->kv);

    if (sh->walk.pool != NULL) {
        ngx_destroy_pool(sh->walk.pool);
    }

    if (sh->publish != NULL) {
        ngx_destroy_pool(sh->publish->pool);
    }

    ngx_autocert_seal_wipe_keys(&sh->keys);

    ngx_destroy_pool(sh->pool);
}


ngx_int_t
ngx_autocert_shared_claim(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_job_t *job, ngx_str_t *ca, ngx_uint_t rsa,
    ngx_str_t *name)
{
    ngx_int_t  rc;
    ngx_str_t  args[2];

    if (sh->job != NULL || sh->held || sh->publish != NULL) {
        return NGX_BUSY;
    }

    job->name.len = name->len;
    job->name.data = ngx_pstrdup(job->pool, name);
    job->seen.len = 0;
    sh->seen_present = 0;
    sh->seen_prefix.len = 0;
    job->seen_usable = 0;
    job->seen.data = ngx_pnalloc(job->pool, NGX_AUTOCERT_SEAL_GENERATION_LEN);

    if (job->name.data == NULL || job->seen.data == NULL
        || ngx_autocert_seal_store_key(job->pool, &sh->prefix,
                                       NGX_AUTOCERT_SEAL_CLAIM, ca, rsa, name,
                                       &job->claim_key)
           != NGX_OK
        || ngx_autocert_seal_store_key(job->pool, &sh->prefix,
                                       NGX_AUTOCERT_SEAL_CERT, ca, rsa, name,
                                       &job->cert_key)
           != NGX_OK
        || ngx_autocert_seal_store_key(job->pool, &sh->prefix,
                                       NGX_AUTOCERT_SEAL_FAILS, ca, rsa, name,
                                       &job->fails_key)
           != NGX_OK
        || job->claim_key.len > NGX_AUTOCERT_SEAL_STORE_KEY_MAX)
    {
        return NGX_ERROR;
    }

    ngx_memzero(&job->rec, sizeof(ngx_autocert_seal_record_t));

    job->rc = NGX_AUTOCERT_SHARED_ORDER;
    job->pending = 0;
    job->fails = 0;
    job->wait = 0;
    job->sent = ngx_current_msec;

    (void) ngx_sprintf(sh->token_data + NGX_AUTOCERT_SHARED_OWNER_LEN,
                       "%016xL", (int64_t) ++sh->claims);

    args[0] = sh->token;
    args[1] = ngx_autocert_shared_ttl;

    /*
     * The claim goes first. A record that another host published before it gave
     * up the claim is then always seen.
     */
    rc = ngx_autocert_shared_eval(sh, &ngx_autocert_shared_claim_script,
                                  &job->claim_key, 2, args,
                                  ngx_autocert_shared_claim_handler, sh);
    if (rc != NGX_OK) {
        return rc;
    }

    ngx_memcpy(sh->claim_data, job->claim_key.data, job->claim_key.len);
    sh->claim_key.len = job->claim_key.len;
    sh->lost = 0;
    sh->job = job;
    job->pending = 1;

#if (NGX_AUTOCERT_TEST)
    ngx_log_error(NGX_LOG_INFO, sh->log, 0,
                  "autocert: shared store claim of \"%V\" queued", &job->name);
#endif

    if (ngx_autocert_shared_get(sh, &job->cert_key,
                                ngx_autocert_shared_record_handler)
        != NGX_OK)
    {
        job->rc = NGX_AUTOCERT_SHARED_DOWN;
        return NGX_OK;
    }

    job->pending++;

    if (ngx_autocert_shared_get(sh, &job->fails_key,
                                ngx_autocert_shared_fails_handler)
        != NGX_OK)
    {
        job->rc = NGX_AUTOCERT_SHARED_DOWN;
        return NGX_OK;
    }

    job->pending++;

    return NGX_OK;
}


/* The last call of its callers: the handler may destroy the session. */
static void
ngx_autocert_shared_answered(ngx_autocert_shared_t *sh)
{
    ngx_autocert_shared_job_t  *job = sh->job;

    if (--job->pending != 0) {
        return;
    }

    if (job->rc != NGX_AUTOCERT_SHARED_ORDER
        && job->rc != NGX_AUTOCERT_SHARED_RECORD)
    {
        ngx_autocert_shared_forget_job(sh);

        /* Without an answer the claim can still be ours. */
        if (job->rc != NGX_AUTOCERT_SHARED_BUSY) {
            ngx_autocert_shared_end(sh, 0);
        }
    }

    job->handler(job->data, job->rc);
}


static void
ngx_autocert_shared_claim_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t      *sh = data;

    int64_t                     wait;
    ngx_autocert_kv_value_t    *value;
    ngx_autocert_shared_job_t  *job;

    if (rc == NGX_ABORT) {
        return;
    }

    job = sh->job;
    value = ngx_autocert_shared_answer(sh, rc, reply);

    if (value == NULL || value->type != NGX_AUTOCERT_KV_ARRAY || value->nil
        || reply->nelts != 2
        || reply->elts[0].type != NGX_AUTOCERT_KV_INTEGER
        || reply->elts[1].type != NGX_AUTOCERT_KV_INTEGER)
    {
        job->rc = NGX_AUTOCERT_SHARED_DOWN;

    } else if (reply->elts[0].num == 1) {
        sh->held = 1;
        sh->renewed_at = job->sent;
        ngx_add_timer(&sh->timer, NGX_AUTOCERT_SHARED_EXTEND);

    } else if (reply->elts[0].num == 0) {
        /* BUSY is authoritative even when an auxiliary GET was not queued. */
        wait = reply->elts[1].num;
        wait = ngx_max(wait, 0);

        job->rc = NGX_AUTOCERT_SHARED_BUSY;
        job->wait = (ngx_msec_t) ngx_min(wait, NGX_MAX_INT32_VALUE);

    } else {
        job->rc = NGX_AUTOCERT_SHARED_DOWN;
    }

    ngx_autocert_shared_answered(sh);
}


/*
 * Judge a record. ORDER: there is none, or a bad one that may be replaced; seen
 * gets what stands at the place of its generation, valid or not.
 */
static ngx_autocert_shared_rc_e
ngx_autocert_shared_open(ngx_autocert_shared_t *sh, ngx_pool_t *pool,
    ngx_str_t *cert_key, ngx_str_t *name, ngx_autocert_kv_value_t *value,
    ngx_str_t *seen, ngx_uint_t *seen_present, ngx_str_t *seen_prefix,
    ngx_autocert_seal_record_t *rec)
{
    if (value->type != NGX_AUTOCERT_KV_BULK) {
        return NGX_AUTOCERT_SHARED_DOWN;
    }

    seen->len = 0;
    *seen_present = !value->nil;
    seen_prefix->len = value->nil ? 0
                                 : ngx_min(value->str.len,
                                           NGX_AUTOCERT_SHARED_SEEN);
    if (seen_prefix->len != 0) {
        ngx_memcpy(seen_prefix->data, value->str.data, seen_prefix->len);
    }

    if (value->nil) {
        return NGX_AUTOCERT_SHARED_ORDER;
    }

    if (value->str.len > NGX_AUTOCERT_SHARED_SEEN) {
        seen->len = ngx_min(value->str.len - NGX_AUTOCERT_SHARED_SEEN,
                            NGX_AUTOCERT_SEAL_GENERATION_LEN);
        ngx_memcpy(seen->data, value->str.data + NGX_AUTOCERT_SHARED_SEEN,
                   seen->len);
    }

    switch (ngx_autocert_seal_open(pool, &sh->keys, NGX_AUTOCERT_SEAL_CERT,
                                   cert_key, name, &value->str, rec))
    {
    case NGX_AUTOCERT_SEAL_OK:
        return NGX_AUTOCERT_SHARED_RECORD;

    case NGX_AUTOCERT_SEAL_VERSION:
    case NGX_AUTOCERT_SEAL_KEY:
        return NGX_AUTOCERT_SHARED_FOREIGN;

    case NGX_AUTOCERT_SEAL_SIZE:
    case NGX_AUTOCERT_SEAL_BAD:
        if (ngx_time() >= sh->rejected) {
            sh->rejected = ngx_time() + NGX_AUTOCERT_SHARED_LOG_PERIOD;
            ngx_log_error(NGX_LOG_ERR, sh->log, 0,
                          "autocert: record of \"%V\" in the shared store was "
                          "rejected: damaged, forged or too large", name);
        }

        return NGX_AUTOCERT_SHARED_ORDER;

    case NGX_AUTOCERT_SEAL_ERROR:
    default:
        return NGX_AUTOCERT_SHARED_DOWN;
    }
}


static void
ngx_autocert_shared_record_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t      *sh = data;

    ngx_autocert_kv_value_t    *value;
    ngx_autocert_shared_job_t  *job;

    if (rc == NGX_ABORT) {
        return;
    }

    job = sh->job;
    value = ngx_autocert_shared_record_value(sh, rc, reply);

    /* Only the owner of the claim needs the record. */
    if (job->rc == NGX_AUTOCERT_SHARED_ORDER) {
        job->rc = (value == NULL)
                  ? NGX_AUTOCERT_SHARED_DOWN
                  : ngx_autocert_shared_open(sh, job->pool, &job->cert_key,
                                             &job->name, value, &job->seen,
                                             &sh->seen_present,
                                             &sh->seen_prefix, &job->rec);

        if (job->rc == NGX_AUTOCERT_SHARED_RECORD) {
            job->seen_since = job->rec.header.not_before;
            job->seen_until = job->rec.header.not_after;
            job->seen_leaf = job->rec.header.leaf_after;
            job->seen_usable = 1;
        }
    }

    ngx_autocert_shared_answered(sh);
}


static void
ngx_autocert_shared_fails_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t      *sh = data;

    ngx_int_t                   n;
    ngx_autocert_kv_value_t    *value;
    ngx_autocert_shared_job_t  *job;

    if (rc == NGX_ABORT) {
        return;
    }

    job = sh->job;
    value = ngx_autocert_shared_answer(sh, rc, reply);

    if (value == NULL || value->type != NGX_AUTOCERT_KV_BULK) {

        if (job->rc == NGX_AUTOCERT_SHARED_ORDER
            || job->rc == NGX_AUTOCERT_SHARED_RECORD)
        {
            job->rc = NGX_AUTOCERT_SHARED_DOWN;
        }

    } else if (!value->nil) {
        n = ngx_atoi(value->str.data, value->str.len);

        if (n != NGX_ERROR) {
            job->fails = ngx_min(n, NGX_AUTOCERT_SHARED_FAILS_MAX);
        }
    }

    ngx_autocert_shared_answered(sh);
}


static void
ngx_autocert_shared_timer_handler(ngx_event_t *ev)
{
    ngx_str_t               args[2];
    ngx_autocert_shared_t  *sh = ev->data;

    ngx_add_timer(&sh->timer, NGX_AUTOCERT_SHARED_EXTEND);

    if (!sh->extending) {
        args[0] = sh->token;
        args[1] = ngx_autocert_shared_ttl;

        if (ngx_autocert_shared_eval(sh, &ngx_autocert_shared_extend_script,
                                     &sh->claim_key, 2, args,
                                     ngx_autocert_shared_extend_handler, sh)
            == NGX_OK)
        {
            sh->extending = 1;
            sh->extend_sent = ngx_current_msec;
        }
    }

    if (sh->publish != NULL && !sh->publish->busy) {
        ngx_autocert_shared_publish_next(sh);
    }
}


/* Give up a publish. The claim ends by time: the record may have arrived. */
static void
ngx_autocert_shared_publish_lost(ngx_autocert_shared_t *sh)
{
    ngx_log_error(NGX_LOG_WARN, sh->log, 0,
                  "autocert: certificate for \"%V\" could not be published to "
                  "the shared store", &sh->publish->name);

    ngx_destroy_pool(sh->publish->pool);
    sh->publish = NULL;

    ngx_autocert_shared_let_go(sh);
}


static void
ngx_autocert_shared_extend_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t  *sh = data;

    ngx_int_t               verdict;

    if (rc == NGX_ABORT) {
        return;
    }

    sh->extending = 0;

    verdict = ngx_autocert_shared_verdict(sh, rc, reply);

    /*
     * That claim has ended. The next one is not held yet, as answers come in
     * the order of the requests.
     */
    if (!sh->held) {
        return;
    }

    if (verdict == 1) {
        sh->renewed_at = sh->extend_sent;

    } else if (verdict == 0) {
        sh->lost = 1;

        if (sh->timer.timer_set) {
            ngx_del_timer(&sh->timer);
        }

        if (sh->publish != NULL && !sh->publish->busy) {
            ngx_autocert_shared_publish_lost(sh);
        }
    }

    /* No answer: the next tick tries again, and held() watches the time. */
}


/* End the job, and the claim with it. The count of failures stays. */
static void
ngx_autocert_shared_end_job(ngx_autocert_shared_t *sh)
{
    ngx_autocert_shared_forget_job(sh);

    if (sh->held && !sh->lost) {
        ngx_autocert_shared_end(sh, 0);

    } else {
        ngx_autocert_shared_let_go(sh);
    }
}


/*
 * The same when the store has the new certificate, or a newer one. The count
 * of failures goes too, unless the claim, and so the count, is of another host.
 */
static void
ngx_autocert_shared_end_success(ngx_autocert_shared_t *sh, ngx_str_t *fails_key)
{
    ngx_str_t  argv[6];

    if (sh->held && !sh->lost) {
        ngx_str_set(&argv[0], "EVAL");
        argv[1] = ngx_autocert_shared_success_script;
        ngx_str_set(&argv[2], "2");
        argv[3] = sh->claim_key;
        argv[4] = *fails_key;
        argv[5] = sh->token;

        (void) ngx_autocert_kv_request(sh->kv, 6, argv,
                                       ngx_autocert_shared_end_handler, sh);
    }

    ngx_autocert_shared_forget_job(sh);
    ngx_autocert_shared_let_go(sh);
}


void
ngx_autocert_shared_release(ngx_autocert_shared_t *sh)
{
    if (sh->job == NULL || sh->job->pending != 0) {
        return;
    }

    ngx_autocert_shared_end_job(sh);
}


void
ngx_autocert_shared_hold(ngx_autocert_shared_t *sh, ngx_msec_t ms,
    ngx_uint_t fails)
{
    u_char     hold[NGX_INT64_LEN], count[NGX_INT_T_LEN], ttl[NGX_INT64_LEN];
    ngx_str_t  argv[9];

    if (sh->job == NULL || sh->job->pending != 0) {
        return;
    }

    if (sh->held && !sh->lost) {
        ngx_str_set(&argv[0], "EVAL");
        argv[1] = ngx_autocert_shared_hold_script;
        ngx_str_set(&argv[2], "2");
        argv[3] = sh->claim_key;
        argv[4] = sh->job->fails_key;
        argv[5] = sh->token;
        argv[6].data = hold;
        argv[6].len = (size_t) (ngx_sprintf(hold, "%M", ms) - hold);
        argv[7].data = count;
        argv[7].len = (size_t)
                      (ngx_sprintf(count, "%ui",
                                   ngx_min(fails,
                                           NGX_AUTOCERT_SHARED_FAILS_MAX))
                       - count);
        argv[8].data = ttl;
        argv[8].len = (size_t)
                      (ngx_sprintf(ttl, "%M",
                                   ngx_max(ms, NGX_AUTOCERT_SHARED_HOUR)
                                   + NGX_AUTOCERT_SHARED_HOUR)
                       - ttl);

        (void) ngx_autocert_kv_request(sh->kv, 9, argv,
                                       ngx_autocert_shared_end_handler, sh);
    }

    ngx_autocert_shared_forget_job(sh);
    ngx_autocert_shared_let_go(sh);
}


ngx_int_t
ngx_autocert_shared_publish(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_job_t *job, ngx_str_t *key_pem, ngx_str_t *chain,
    ngx_autocert_seal_header_t *dates)
{
    ngx_pool_t                     *pool;
    ngx_autocert_seal_rc_e          rc;
    ngx_autocert_seal_header_t      seen;
    ngx_autocert_seal_record_t      rec;
    ngx_autocert_shared_publish_t  *p;

    if (job == NULL || sh->job != job || job->pending != 0) {
        return NGX_ERROR;
    }

    rc = NGX_AUTOCERT_SEAL_ERROR;
    pool = NULL;

    if ((int64_t) dates->not_after
        <= (int64_t) ngx_time() - NGX_AUTOCERT_SHARED_DAY)
    {
        goto failed;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, sh->log);
    if (pool == NULL) {
        goto failed;
    }

    p = ngx_pcalloc(pool, sizeof(ngx_autocert_shared_publish_t));
    if (p == NULL) {
        goto failed;
    }

    p->pool = pool;

    p->name.len = job->name.len;
    p->name.data = ngx_pstrdup(pool, &job->name);
    p->cert_key.len = job->cert_key.len;
    p->cert_key.data = ngx_pstrdup(pool, &job->cert_key);
    p->fails_key.len = job->fails_key.len;
    p->fails_key.data = ngx_pstrdup(pool, &job->fails_key);
    p->seen.data = ngx_pnalloc(pool, NGX_AUTOCERT_SEAL_GENERATION_LEN);
    if (p->name.data == NULL || p->cert_key.data == NULL
        || p->fails_key.data == NULL || p->seen.data == NULL)
    {
        goto failed;
    }

    p->seen.len = job->seen.len;
    p->seen_present = sh->seen_present;
    p->seen_prefix.data = p->prefix_data;
    p->seen_prefix.len = sh->seen_prefix.len;
    ngx_memcpy(p->seen_prefix.data, sh->seen_prefix.data, p->seen_prefix.len);
    ngx_memcpy(p->seen.data, job->seen.data, job->seen.len);

    ngx_memzero(&rec, sizeof(ngx_autocert_seal_record_t));

    rec.name = p->name;
    rec.key = *key_pem;
    rec.chain = *chain;
    rec.header.not_before = dates->not_before;
    rec.header.not_after = dates->not_after;
    rec.header.leaf_after = dates->leaf_after;

    rc = ngx_autocert_seal(pool, &sh->keys, NGX_AUTOCERT_SEAL_CERT,
                           &p->cert_key, &rec, &p->record);
    if (rc != NGX_AUTOCERT_SEAL_OK) {
        goto failed;
    }

    if (job->seen_usable) {
        seen.not_before = job->seen_since;
        seen.not_after = job->seen_until;
        seen.leaf_after = job->seen_leaf;
        ngx_memcpy(seen.generation, job->seen.data, sizeof(seen.generation));

        if (!ngx_autocert_shared_better(sh->renew_before, sh->types,
                                        &rec.header, &seen))
        {
            ngx_log_error(NGX_LOG_INFO, sh->log, 0,
                          "autocert: the shared store has a newer certificate "
                          "for \"%V\"", &job->name);
            ngx_destroy_pool(pool);
            ngx_autocert_shared_end_success(sh, &job->fails_key);
            return NGX_OK;
        }
    }

    p->header = rec.header;

    ngx_autocert_shared_forget_job(sh);

    sh->publish = p;
    ngx_autocert_shared_publish_next(sh);

    return NGX_OK;

failed:

    if (pool != NULL) {
        ngx_destroy_pool(pool);
    }

    ngx_autocert_shared_end_job(sh);

    return rc == NGX_AUTOCERT_SEAL_SIZE ? NGX_DECLINED : NGX_ERROR;
}


/* A step without a usable answer. The next tick repeats it. */
static void
ngx_autocert_shared_publish_failed(ngx_autocert_shared_t *sh)
{
    /*
     * A store can refuse the record for ever and still renew the claim, for
     * example when its memory is full. The other names must not wait for that.
     */
    if (++sh->publish->tries == NGX_AUTOCERT_SHARED_TRIES
        || !ngx_autocert_shared_held(sh))
    {
        ngx_autocert_shared_publish_lost(sh);
    }
}


/* Replace the record that was seen by this one, which stays for ttl s. */
static ngx_int_t
ngx_autocert_shared_send(ngx_autocert_shared_t *sh, ngx_str_t *cert_key,
    ngx_str_t *seen, ngx_uint_t seen_present, ngx_str_t *seen_prefix,
    ngx_str_t *record, int64_t ttl, ngx_autocert_kv_handler_pt handler)
{
    u_char     buf[NGX_INT64_LEN];
    ngx_str_t  args[5];

    args[0] = *seen;
    args[1] = *record;
    args[2].data = buf;
    args[2].len = (size_t) (ngx_sprintf(buf, "%L", ttl * 1000) - buf);
    if (seen_present) {
        ngx_str_set(&args[3], "1");
    } else {
        ngx_str_set(&args[3], "0");
    }
    args[4] = *seen_prefix;

    return ngx_autocert_shared_eval(sh, &ngx_autocert_shared_publish_script,
                                    cert_key, 5, args, handler, sh);
}


static void
ngx_autocert_shared_publish_next(ngx_autocert_shared_t *sh)
{
    int64_t                         ttl;
    ngx_int_t                       rc;
    ngx_autocert_shared_publish_t  *p = sh->publish;

    ttl = (int64_t) p->header.not_after
          - ((int64_t) ngx_time() - NGX_AUTOCERT_SHARED_DAY);
    if (ttl <= 0) {
        ngx_autocert_shared_publish_lost(sh);
        return;
    }

    if (p->reread) {
        rc = ngx_autocert_shared_get(sh, &p->cert_key,
                                     ngx_autocert_shared_reread_handler);

    } else {
        rc = ngx_autocert_shared_send(sh, &p->cert_key, &p->seen,
                                      p->seen_present, &p->seen_prefix,
                                      &p->record, ttl,
                                      ngx_autocert_shared_publish_handler);
    }

    if (rc == NGX_OK) {
        p->busy = 1;
        return;
    }

    ngx_autocert_shared_publish_failed(sh);
}


/* The store has a record that we do not replace: ours, a newer or a foreign. */
static void
ngx_autocert_shared_publish_done(ngx_autocert_shared_t *sh, ngx_uint_t success)
{
    if (success) {
        ngx_autocert_shared_end_success(sh, &sh->publish->fails_key);

    } else {
        ngx_autocert_shared_end_job(sh);
    }

    ngx_destroy_pool(sh->publish->pool);
    sh->publish = NULL;
}


static void
ngx_autocert_shared_publish_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t          *sh = data;

    ngx_autocert_shared_publish_t  *p;

    if (rc == NGX_ABORT) {
        return;
    }

    p = sh->publish;
    p->busy = 0;

    switch (ngx_autocert_shared_verdict(sh, rc, reply)) {

    case 1:
        ngx_log_error(NGX_LOG_NOTICE, sh->log, 0,
                      "autocert: certificate for \"%V\" published to the "
                      "shared store", &p->name);
        ngx_autocert_shared_publish_done(sh, 1);
        return;

    case 0:
        if (++p->conflicts == NGX_AUTOCERT_SHARED_CONFLICTS) {
            ngx_log_error(NGX_LOG_WARN, sh->log, 0,
                          "autocert: certificate for \"%V\" not published: its "
                          "record in the shared store keeps changing",
                          &p->name);
            ngx_autocert_shared_publish_done(sh, 0);
            return;
        }

        p->reread = 1;
        ngx_autocert_shared_publish_next(sh);
        return;

    default:
        ngx_autocert_shared_publish_failed(sh);
    }
}


/* The record was not the one that we had read. Keep the better certificate. */
static void
ngx_autocert_shared_reread_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t          *sh = data;

    ngx_pool_t                     *pool;
    ngx_uint_t                      ours, better;
    ngx_autocert_kv_value_t        *value;
    ngx_autocert_shared_rc_e        verdict;
    ngx_autocert_seal_record_t      rec;
    ngx_autocert_shared_publish_t  *p;

    if (rc == NGX_ABORT) {
        return;
    }

    p = sh->publish;
    p->busy = 0;

    ours = 0;
    better = 0;
    verdict = NGX_AUTOCERT_SHARED_DOWN;

    value = ngx_autocert_shared_record_value(sh, rc, reply);

    if (value != NULL) {
        pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, sh->log);

        if (pool != NULL) {
            verdict = ngx_autocert_shared_open(sh, pool, &p->cert_key,
                                               &p->name, value, &p->seen,
                                               &p->seen_present,
                                               &p->seen_prefix, &rec);

            if (verdict == NGX_AUTOCERT_SHARED_RECORD) {
                better = ngx_autocert_shared_better(sh->renew_before, sh->types,
                                                    &p->header, &rec.header);
                ours = !better
                       && !ngx_autocert_shared_better(sh->renew_before,
                                                      sh->types,
                                                      &rec.header, &p->header);
                ngx_autocert_seal_wipe(&rec);
            }

            ngx_destroy_pool(pool);
        }
    }

    switch (verdict) {

    case NGX_AUTOCERT_SHARED_ORDER:
        break;

    case NGX_AUTOCERT_SHARED_RECORD:
        if (better) {
            break;
        }

        if (ours) {
            /* the answer to an earlier attempt was lost */
            ngx_log_error(NGX_LOG_NOTICE, sh->log, 0,
                          "autocert: certificate for \"%V\" published to the "
                          "shared store", &p->name);

        } else {
            ngx_log_error(NGX_LOG_INFO, sh->log, 0,
                          "autocert: the shared store has a newer certificate "
                          "for \"%V\"", &p->name);
        }

        ngx_autocert_shared_publish_done(sh, 1);
        return;

    case NGX_AUTOCERT_SHARED_FOREIGN:
        ngx_log_error(NGX_LOG_WARN, sh->log, 0,
                      "autocert: certificate for \"%V\" not published: the "
                      "shared store holds a record of another key or a later "
                      "version", &p->name);
        ngx_autocert_shared_publish_done(sh, 0);
        return;

    default:
        ngx_autocert_shared_publish_failed(sh);
        return;
    }

    p->reread = 0;
    ngx_autocert_shared_publish_next(sh);
}


static ngx_uint_t
ngx_autocert_shared_answer_equal(const ngx_str_t *a, const ngx_str_t *b)
{
    return a->len == b->len && ngx_memcmp(a->data, b->data, a->len) == 0;
}


static ngx_uint_t
ngx_autocert_shared_answer_valid(const ngx_str_t *name,
    const ngx_str_t *keyauth)
{
    size_t   i, dot;
    u_char   c;

    if (name->len == 0 || name->len > 253 || name->data[0] == '*'
        || (!ngx_autocert_dns_name_valid(name)
            && ngx_autocert_str_is_ip(name, NULL) == 0))
    {
        return 0;
    }

    for (i = 0; i < name->len; i++) {
        if (name->data[i] >= 'A' && name->data[i] <= 'Z') {
            return 0;
        }
    }

    if (keyauth->len <= 1 + NGX_AUTOCERT_SHARED_THUMBPRINT
        || keyauth->len > NGX_AUTOCERT_TOKEN_MAX + 1
                         + NGX_AUTOCERT_SHARED_THUMBPRINT)
    {
        return 0;
    }

    dot = keyauth->len - 1 - NGX_AUTOCERT_SHARED_THUMBPRINT;

    /* Both the CA token and the thumbprint use the base64url alphabet. */
    for (i = 0; i < keyauth->len; i++) {
        c = keyauth->data[i];
        if (i == dot ? c != '.'
                     : !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                         || (c >= '0' && c <= '9') || c == '-' || c == '_'))
        {
            return 0;
        }
    }

    return 1;
}


static void
ngx_autocert_shared_answer_log(ngx_autocert_shared_t *sh, time_t *last,
    ngx_uint_t level, const char *text)
{
    time_t  now;

    now = ngx_time();
    if (*last != 0 && now - *last < NGX_AUTOCERT_SHARED_LOG_PERIOD) {
        return;
    }

    *last = now;
    ngx_log_error(level, sh->log, 0, "autocert: %s", text);
}


/* The member is ignored unless its authenticated contents are usable. */
static ngx_int_t
ngx_autocert_shared_answer_open(ngx_autocert_shared_t *sh, ngx_pool_t *pool,
    ngx_str_t *member, ngx_autocert_seal_record_t *rec,
    ngx_autocert_shared_answer_t *answer)
{
    time_t                             now;
    ngx_uint_t                         i;
    ngx_autocert_seal_rc_e             rc;
    ngx_autocert_shared_answer_slot_t  *slot;

    for (i = 0; i < NGX_AUTOCERT_SHARED_ANSWER_SLOTS; i++) {
        slot = &sh->slots[i];
        if (slot->pool != NULL
            && ngx_autocert_shared_answer_equal(&slot->member, member))
        {
            return NGX_DECLINED;
        }
    }

    rc = ngx_autocert_seal_open(pool, &sh->keys, NGX_AUTOCERT_SEAL_ANSWER,
                                &sh->chal_key, NULL, member, rec);

    switch (rc) {
    case NGX_AUTOCERT_SEAL_OK:
        break;
    case NGX_AUTOCERT_SEAL_ERROR:
        return NGX_ERROR;
    case NGX_AUTOCERT_SEAL_VERSION:
        return NGX_DECLINED;
    case NGX_AUTOCERT_SEAL_KEY:
        ngx_autocert_shared_answer_log(sh, &sh->answer_key, NGX_LOG_ERR,
            "the shared store holds a challenge answer sealed with another "
            "key; use the same key file on every host");
        return NGX_DECLINED;
    default:
        goto rejected;
    }

    if (ngx_autocert_shared_answer_equal(&rec->chain,
                                         &ngx_autocert_shared_http_type))
    {
        answer->challenge = NGX_AUTOCERT_CHALLENGE_HTTP_01;

    } else if (ngx_autocert_shared_answer_equal(&rec->chain,
                                                &ngx_autocert_shared_alpn_type))
    {
        answer->challenge = NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01;

    } else {
        goto rejected;
    }

    if (!ngx_autocert_shared_answer_valid(&rec->name, &rec->key)
        || rec->header.not_after == rec->header.not_before
        || rec->header.not_after - rec->header.not_before
           > NGX_AUTOCERT_SHARED_ANSWER_AGE)
    {
        goto rejected;
    }

    now = ngx_time();
    if (rec->header.not_before - now > NGX_AUTOCERT_SHARED_ANSWER_AGE
        || now - rec->header.not_after > NGX_AUTOCERT_SHARED_TTL / 1000)
    {
        ngx_autocert_shared_answer_log(sh, &sh->answer_clock, NGX_LOG_WARN,
            "a challenge answer in the shared store is out of date; "
            "check the clocks of the hosts");
        ngx_autocert_seal_wipe(rec);
        return NGX_DECLINED;
    }

    if (rec->header.not_after <= now) {
        ngx_autocert_seal_wipe(rec);
        return NGX_DECLINED;
    }

    answer->name = rec->name;
    answer->keyauth = rec->key;
    answer->not_after = rec->header.not_after;

    return NGX_OK;

rejected:

    ngx_autocert_shared_answer_log(sh, &sh->answer_bad, NGX_LOG_ERR,
        "the shared store holds a challenge answer that was rejected");
    ngx_autocert_seal_wipe(rec);

    return NGX_DECLINED;
}


static ngx_uint_t
ngx_autocert_shared_answer_list(ngx_autocert_kv_reply_t *reply, ngx_uint_t skip)
{
    ngx_uint_t  i;

    if (reply->value.type != NGX_AUTOCERT_KV_ARRAY || reply->value.nil
        || reply->nelts < skip
        || reply->nelts - skip > NGX_AUTOCERT_SEAL_ANSWERS_MAX)
    {
        return 0;
    }

    for (i = skip; i < reply->nelts; i++) {
        if (reply->elts[i].type != NGX_AUTOCERT_KV_BULK || reply->elts[i].nil) {
            return 0;
        }
    }

    return 1;
}


static void
ngx_autocert_shared_answer_clear(ngx_autocert_shared_answer_slot_t *slot)
{
    if (slot->id == 0 && slot->pending == 0) {
        ngx_destroy_pool(slot->pool);
        ngx_memzero(slot, sizeof(ngx_autocert_shared_answer_slot_t));
    }
}


/* Both renewal and ZREM return integers. Only renewal has a live id. */
static ngx_int_t
ngx_autocert_shared_answer_result(ngx_autocert_shared_answer_slot_t *slot,
    ngx_int_t rc, ngx_autocert_kv_reply_t *reply)
{
    if (rc == NGX_ABORT) {
        return NGX_ABORT;
    }

    rc = ngx_autocert_shared_verdict(slot->sh, rc, reply);
    slot->pending--;
    if (slot->id == 0) {
        ngx_autocert_shared_answer_clear(slot);
    } else if (rc == 0) {
        slot->renew = 0;
    }

    return rc;
}


static void
ngx_autocert_shared_answer_changed(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    (void) ngx_autocert_shared_answer_result(data, rc, reply);
}


static ngx_int_t
ngx_autocert_shared_answer_drop(ngx_autocert_shared_answer_slot_t *slot)
{
    ngx_int_t  rc;
    ngx_str_t  argv[3];

    ngx_str_set(&argv[0], "ZREM");
    argv[1] = slot->sh->chal_key;
    argv[2] = slot->member;
    rc = ngx_autocert_kv_request(slot->sh->kv, 3, argv,
                                  ngx_autocert_shared_answer_changed, slot);
    if (rc == NGX_OK) {
        slot->pending++;
    }

    return rc;
}


void
ngx_autocert_shared_answer_remove(ngx_autocert_shared_t *sh, ngx_uint_t id)
{
    ngx_uint_t                         i;
    ngx_autocert_shared_answer_slot_t  *slot;

    if (id == 0) {
        return;
    }

    for (i = 0; i < NGX_AUTOCERT_SHARED_ANSWER_SLOTS; i++) {
        slot = &sh->slots[i];
        if (slot->id == id) {
            slot->id = 0;
            slot->done = NULL;
            slot->data = NULL;
            (void) ngx_autocert_shared_answer_drop(slot);
            ngx_autocert_shared_answer_clear(slot);
            return;
        }
    }
}


static void
ngx_autocert_shared_stop_answers(ngx_autocert_shared_t *sh)
{
    ngx_uint_t                         i;
    ngx_autocert_shared_answer_slot_t  *slot;

    if (sh->watch_timer.timer_set) {
        ngx_del_timer(&sh->watch_timer);
    }

    for (i = 0; i < NGX_AUTOCERT_SHARED_ANSWER_SLOTS; i++) {
        slot = &sh->slots[i];
        if (slot->pool != NULL) {
            (void) ngx_autocert_shared_answer_drop(slot);
            ngx_destroy_pool(slot->pool);
        }
    }
}


static ngx_int_t
ngx_autocert_shared_answer_contention(ngx_autocert_shared_answer_slot_t *slot,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_int_t                      rc;
    ngx_uint_t                     i;
    ngx_pool_t                    *pool;
    ngx_autocert_seal_record_t     rec;
    ngx_autocert_shared_answer_t   other;

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, slot->sh->log);
    if (pool == NULL) {
        return NGX_ERROR;
    }

    rc = NGX_OK;

    for (i = 1; i < reply->nelts; i++) {
        rc = ngx_autocert_shared_answer_open(slot->sh, pool,
                                             &reply->elts[i].str, &rec, &other);
        if (rc == NGX_ERROR) {
            break;
        }

        if (rc == NGX_OK) {
            if (other.challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01
                && ngx_autocert_alpn_name_equal(&other.name, &slot->name))
            {
                rc = NGX_BUSY;
            }
            ngx_autocert_seal_wipe(&rec);
            if (rc == NGX_BUSY) {
                break;
            }
        }

        rc = NGX_OK;
    }

    ngx_destroy_pool(pool);

    return rc;
}


static ngx_int_t
ngx_autocert_shared_answer_added(ngx_autocert_shared_answer_slot_t *slot,
    ngx_int_t rc, ngx_autocert_kv_reply_t *reply)
{
    ngx_uint_t  i;

    if (ngx_autocert_shared_answer(slot->sh, rc, reply) == NULL
        || !ngx_autocert_shared_answer_list(reply, 1)
        || reply->elts[0].type != NGX_AUTOCERT_KV_INTEGER)
    {
        return NGX_ERROR;
    }

    if (reply->elts[0].num == 0 && reply->nelts == 1) {
        return NGX_DECLINED;
    }

    if (reply->elts[0].num != 1) {
        return NGX_ERROR;
    }

    for (i = 1; i < reply->nelts; i++) {
        if (ngx_autocert_shared_answer_equal(&slot->member,
                                              &reply->elts[i].str))
        {
            if (reply->nelts > 2
                && slot->challenge == NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01)
            {
                return ngx_autocert_shared_answer_contention(slot, reply);
            }
            return NGX_OK;
        }
    }

    return NGX_ERROR;
}


static void
ngx_autocert_shared_answer_add_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_answer_slot_t  *slot = data;

    void  (*done)(void *data, ngx_int_t rc);

    if (rc == NGX_ABORT) {
        return;
    }

    slot->pending--;
    if (slot->id == 0) {
        ngx_autocert_shared_answer_clear(slot);
        return;
    }

    rc = ngx_autocert_shared_answer_added(slot, rc, reply);
    if (rc == NGX_BUSY && ngx_autocert_shared_answer_drop(slot) != NGX_OK) {
        rc = NGX_ERROR;
    }

    done = slot->done;
    data = slot->data;
    slot->done = NULL;
    slot->data = NULL;
    slot->renew = (rc == NGX_OK);

    if (slot->renew && !slot->sh->watch_timer.timer_set) {
        ngx_add_timer(&slot->sh->watch_timer, NGX_AUTOCERT_SHARED_WATCH);
    }

    if (rc == NGX_BUSY || rc == NGX_DECLINED) {
        slot->id = 0;
        ngx_autocert_shared_answer_clear(slot);
    }

    done(data, rc);
}


ngx_int_t
ngx_autocert_shared_answer_add(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_answer_t *answer,
    void (*done)(void *data, ngx_int_t rc), void *data, ngx_uint_t *id)
{
    time_t                             now;
    ngx_int_t                          rc;
    ngx_str_t                          args[3];
    ngx_uint_t                         i;
    ngx_autocert_seal_record_t         rec;
    ngx_autocert_shared_answer_slot_t  *slot;

    if (ngx_autocert_kv_down(sh->kv)) {
        return NGX_DECLINED;
    }

    for (i = 0; i < NGX_AUTOCERT_SHARED_ANSWER_SLOTS; i++) {
        if (sh->slots[i].pool == NULL) {
            break;
        }
    }

    if (i == NGX_AUTOCERT_SHARED_ANSWER_SLOTS) {
        return NGX_BUSY;
    }

    now = ngx_time();
    if (sh->answer_id == (ngx_uint_t) -1 || done == NULL
        || now > NGX_MAX_TIME_T_VALUE - NGX_AUTOCERT_SHARED_ANSWER_AGE
        || !ngx_autocert_shared_answer_valid(&answer->name, &answer->keyauth))
    {
        return NGX_ERROR;
    }

    ngx_memzero(&rec, sizeof(ngx_autocert_seal_record_t));
    rec.header.not_before = now;
    rec.header.not_after = now + NGX_AUTOCERT_SHARED_ANSWER_AGE;
    rec.name = answer->name;
    rec.key = answer->keyauth;

    switch (answer->challenge) {
    case NGX_AUTOCERT_CHALLENGE_HTTP_01:
        rec.chain = ngx_autocert_shared_http_type;
        break;
    case NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01:
        rec.chain = ngx_autocert_shared_alpn_type;
        break;
    default:
        return NGX_ERROR;
    }

    slot = &sh->slots[i];
    slot->pool = ngx_create_pool(2048, sh->log);
    if (slot->pool == NULL) {
        return NGX_ERROR;
    }

    rc = NGX_ERROR;
    slot->name.len = rec.name.len;
    slot->name.data = ngx_pstrdup(slot->pool, &rec.name);
    if (slot->name.data == NULL
        || ngx_autocert_seal(slot->pool, &sh->keys, NGX_AUTOCERT_SEAL_ANSWER,
                              &sh->chal_key, &rec, &slot->member)
           != NGX_AUTOCERT_SEAL_OK)
    {
        goto failed;
    }

    args[0] = slot->member;
    args[1] = ngx_autocert_shared_ttl;
    args[2] = ngx_autocert_shared_answer_max;
    rc = ngx_autocert_shared_eval(sh, &ngx_autocert_shared_add_script,
                                  &sh->chal_key, 3, args,
                                  ngx_autocert_shared_answer_add_handler, slot);
    if (rc != NGX_OK) {
        goto failed;
    }

    slot->sh = sh;
    slot->id = ++sh->answer_id;
    slot->challenge = answer->challenge;
    slot->pending = 1;
    slot->sent = ngx_current_msec;
    slot->not_after = rec.header.not_after;
    slot->done = done;
    slot->data = data;
    *id = slot->id;

    return NGX_OK;

failed:

    ngx_autocert_shared_answer_clear(slot);

    return rc;
}


static ngx_int_t
ngx_autocert_shared_answer_renew(ngx_autocert_shared_answer_slot_t *slot,
    ngx_autocert_kv_handler_pt handler)
{
    ngx_int_t  rc;
    ngx_str_t  args[2];

    slot->sent = ngx_current_msec;
    args[0] = slot->member;
    args[1] = ngx_autocert_shared_ttl;

    rc = ngx_autocert_shared_eval(slot->sh, &ngx_autocert_shared_renew_script,
                                  &slot->sh->chal_key, 2, args, handler, slot);
    if (rc == NGX_OK) {
        slot->pending++;
    }

    return rc;
}


static void
ngx_autocert_shared_answer_refreshed(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_answer_slot_t  *slot = data;
    void  (*done)(void *data, ngx_int_t rc);

    rc = ngx_autocert_shared_answer_result(slot, rc, reply);
    if (rc == NGX_ABORT || slot->id == 0) {
        return;
    }

    done = slot->done;
    data = slot->data;
    slot->done = NULL;
    slot->data = NULL;

    done(data, rc == 1 ? NGX_OK : NGX_DECLINED);
}


ngx_int_t
ngx_autocert_shared_answer_refresh(ngx_autocert_shared_t *sh, ngx_uint_t id,
    void (*done)(void *data, ngx_int_t rc), void *data)
{
    ngx_uint_t                         i;
    ngx_int_t                          rc;
    ngx_autocert_shared_answer_slot_t  *slot;

    if (sh == NULL || id == 0 || done == NULL || ngx_autocert_kv_down(sh->kv)) {
        return NGX_DECLINED;
    }

    for (i = 0; i < NGX_AUTOCERT_SHARED_ANSWER_SLOTS; i++) {
        slot = &sh->slots[i];
        if (slot->id == id && slot->renew && slot->done == NULL
            && ngx_time() < slot->not_after)
        {
            rc = ngx_autocert_shared_answer_renew(slot,
                     ngx_autocert_shared_answer_refreshed);
            if (rc == NGX_OK) {
                slot->done = done;
                slot->data = data;
            }
            return rc;
        }
    }

    return NGX_DECLINED;
}


static void
ngx_autocert_shared_read_answers_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t         *sh = data;

    ngx_uint_t                     i, n;
    ngx_pool_t                    *pool;
    ngx_autocert_seal_record_t     records[NGX_AUTOCERT_SEAL_ANSWERS_MAX];
    ngx_autocert_shared_answer_t   answers[NGX_AUTOCERT_SEAL_ANSWERS_MAX];

    if (rc == NGX_ABORT) {
        return;
    }

    sh->reading = 0;

    if (sh->watcher == NULL
        || ngx_current_msec - sh->read_at >= NGX_AUTOCERT_SHARED_TTL
        || ngx_autocert_shared_answer(sh, rc, reply) == NULL
        || !ngx_autocert_shared_answer_list(reply, 0))
    {
        return;
    }

    if (reply->nelts == 0) {
        sh->fresh_at = sh->read_at;
        sh->watch_stale = 0;
        sh->watcher(sh->watch_data, 0, NULL);
        return;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, sh->log);
    if (pool == NULL) {
        return;
    }

    n = 0;
    for (i = 0; i < reply->nelts; i++) {
        rc = ngx_autocert_shared_answer_open(sh, pool, &reply->elts[i].str,
                                             &records[n], &answers[n]);
        if (rc == NGX_ERROR) {
            break;
        }
        if (rc == NGX_OK) {
            n++;
        }
    }

    if (rc != NGX_ERROR) {
        sh->fresh_at = sh->read_at;
        sh->watch_stale = 0;
        sh->watcher(sh->watch_data, n, answers);
    }

    /* The callback may have destroyed the session. */
    while (n != 0) {
        ngx_autocert_seal_wipe(&records[--n]);
    }
    ngx_destroy_pool(pool);
}


static void
ngx_autocert_shared_read_answers(ngx_autocert_shared_t *sh)
{
    sh->polled_at = ngx_current_msec;

    if (!sh->reading
        && ngx_autocert_shared_eval(sh, &ngx_autocert_shared_read_script,
                                     &sh->chal_key, 1,
                                     &ngx_autocert_shared_answer_max,
                                     ngx_autocert_shared_read_answers_handler,
                                     sh)
           == NGX_OK)
    {
        sh->reading = 1;
        sh->read_at = ngx_current_msec;
    }
}


void
ngx_autocert_shared_watch(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_answers_pt handler, void *data)
{
    if (sh->watcher == NULL) {
        sh->fresh_at = ngx_current_msec;
        sh->watch_stale = 0;
    }

    sh->watcher = handler;
    sh->watch_data = data;

    if (handler != NULL) {
        ngx_autocert_shared_read_answers(sh);
        if (!sh->watch_timer.timer_set) {
            ngx_add_timer(&sh->watch_timer, NGX_AUTOCERT_SHARED_WATCH);
        }
    }
}


static void
ngx_autocert_shared_watch_timer(ngx_event_t *ev)
{
    ngx_autocert_shared_t              *sh = ev->data;

    ngx_msec_t                         age, wait;
    ngx_uint_t                         i, notify, renewing;
    ngx_autocert_shared_answer_slot_t  *slot;

    wait = NGX_AUTOCERT_SHARED_WATCH;
    notify = 0;
    renewing = 0;

    if (sh->watcher != NULL) {
        age = ngx_current_msec - sh->polled_at;
        if (age >= NGX_AUTOCERT_SHARED_WATCH) {
            ngx_autocert_shared_read_answers(sh);
            age = 0;
        }
        wait -= age;

        age = ngx_current_msec - sh->fresh_at;
        if (!sh->watch_stale) {
            if (age >= NGX_AUTOCERT_SHARED_TTL) {
                sh->watch_stale = 1;
                notify = 1;
            } else {
                wait = ngx_min(wait, NGX_AUTOCERT_SHARED_TTL - age);
            }
        }
    }

    for (i = 0; i < NGX_AUTOCERT_SHARED_ANSWER_SLOTS; i++) {
        slot = &sh->slots[i];
        if (slot->id == 0 || !slot->renew || ngx_time() >= slot->not_after) {
            continue;
        }

        renewing = 1;
        age = ngx_current_msec - slot->sent;
        if (age >= NGX_AUTOCERT_SHARED_EXTEND && slot->pending == 0) {
            (void) ngx_autocert_shared_answer_renew(slot,
                                            ngx_autocert_shared_answer_changed);
            age = 0;
        }
        if (age < NGX_AUTOCERT_SHARED_EXTEND) {
            wait = ngx_min(wait, NGX_AUTOCERT_SHARED_EXTEND - age);
        }
    }

    if (sh->watcher != NULL || renewing) {
        ngx_add_timer(ev, wait);
    }

    if (notify) {
        sh->watcher(sh->watch_data, 0, NULL);
    }
}


void
ngx_autocert_shared_walk(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_walk_cb_t *callbacks, void *data)
{
    sh->walk.cb = callbacks;
    sh->walk.data = data;
    sh->walk.again = 1;

    ngx_add_timer(&sh->walk.timer, NGX_AUTOCERT_SHARED_TURN);
}


static void
ngx_autocert_shared_walk_next(ngx_autocert_shared_t *sh)
{
    ngx_add_timer(&sh->walk.timer, NGX_AUTOCERT_SHARED_TURN);
}


/*
 * End a walk. NGX_OK: the next one is due after the period. NGX_DECLINED: the
 * store did not answer, so walk when it is back. NGX_ERROR: it refuses, or this
 * host lacks something; wait before the next attempt.
 */
static void
ngx_autocert_shared_walk_end(ngx_autocert_shared_t *sh, ngx_int_t rc)
{
    ngx_autocert_shared_walk_t  *w = &sh->walk;

    if (w->pool != NULL) {
        ngx_destroy_pool(w->pool);
        w->pool = NULL;
    }

    w->items = NULL;
    w->item = NULL;
    w->n = 0;

    w->again = (rc == NGX_DECLINED);
    w->since = ngx_current_msec;
    w->wait = (rc == NGX_OK) ? NGX_AUTOCERT_SHARED_PERIOD
                             : NGX_AUTOCERT_SHARED_RETRY;

    ngx_add_timer(&w->timer, NGX_AUTOCERT_SHARED_TICK);
}


static void
ngx_autocert_shared_walk_begin(ngx_autocert_shared_t *sh)
{
    ngx_autocert_shared_walk_t  *w = &sh->walk;

    w->again = 0;
    w->phase = NGX_AUTOCERT_SHARED_READ;
    w->first = 0;
    w->next = 0;
    w->asked = 0;

    w->pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, sh->log);

    if (w->pool == NULL
        || w->cb->names(w->data, w->pool, &w->items, &w->n) != NGX_OK)
    {
        ngx_autocert_shared_walk_end(sh, NGX_ERROR);
        return;
    }

    ngx_autocert_shared_walk_next(sh);
}


/* Whether our own pair may go to the store. One whose chain has ended is of no
 * use to other hosts. */
static ngx_uint_t
ngx_autocert_shared_walk_ours(ngx_autocert_shared_item_t *item)
{
    return item->valid && item->not_after > ngx_time();
}


/* The validity of our own pair, as local() gave it. */
static void
ngx_autocert_shared_walk_dates(ngx_autocert_shared_item_t *item,
    ngx_autocert_seal_header_t *local)
{
    ngx_memzero(local, sizeof(ngx_autocert_seal_header_t));
    local->not_before = item->not_before;
    local->not_after = item->not_after;
    local->leaf_after = item->leaf_after;
}


/* What to do about a name, from the validity of its record in the store. */
static ngx_uint_t
ngx_autocert_shared_walk_judge(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_item_t *item, ngx_autocert_seal_header_t *header)
{
    ngx_autocert_seal_header_t  local;

    if (item->valid) {
        ngx_autocert_shared_walk_dates(item, &local);

        if (ngx_autocert_shared_same(header, &local)) {
            return 0;
        }

        if (!ngx_autocert_shared_take(sh->renew_before, sh->types, header,
                                      &local))
        {
            return ngx_autocert_shared_walk_ours(item)
                   ? NGX_AUTOCERT_SHARED_UPLOAD : 0;
        }
    }

    return header->not_after > ngx_time() ? NGX_AUTOCERT_SHARED_FETCH : 0;
}


/* Ask our own files. 0: leave this name alone. */
static ngx_uint_t
ngx_autocert_shared_walk_local(ngx_autocert_shared_t *sh,
    ngx_autocert_shared_item_t *item)
{
    ngx_int_t  rc;

    rc = sh->walk.cb->local(sh->walk.data, item);

    item->valid = (rc == NGX_OK);

    return rc == NGX_OK || rc == NGX_DECLINED;
}


static void
ngx_autocert_shared_headers_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t       *sh = data;

    ngx_uint_t                   i, n, same;
    ngx_autocert_kv_value_t     *value;
    ngx_autocert_seal_header_t   header;
    ngx_autocert_shared_item_t  *item, *whole = NULL;
    ngx_autocert_shared_walk_t  *w;

    if (rc == NGX_ABORT) {
        return;
    }

    w = &sh->walk;

    if (rc != NGX_OK) {
        ngx_autocert_shared_walk_end(sh, NGX_DECLINED);
        return;
    }

    value = ngx_autocert_shared_answer(sh, rc, reply);

    if (value == NULL || value->type != NGX_AUTOCERT_KV_ARRAY || value->nil
        || reply->nelts != w->asked)
    {
        ngx_autocert_shared_walk_end(sh, NGX_ERROR);
        return;
    }

    for (i = w->first, n = 0, same = 0; i < w->next; i++) {
        item = &w->items[i];

        if (!item->asked) {
            continue;
        }

        value = &reply->elts[n++];

        if (value->type != NGX_AUTOCERT_KV_BULK) {
            continue;
        }

        switch (ngx_autocert_seal_read_header(&value->str, &header)) {

        case NGX_AUTOCERT_SEAL_OK:
            item->todo = ngx_autocert_shared_walk_judge(sh, item, &header);
            if (item->todo == 0 && ngx_autocert_shared_walk_ours(item)
                && (ngx_uint_t) ngx_random() % ++same == 0)
            {
                whole = item;           /* each with the same chance */
            }
            break;

        case NGX_AUTOCERT_SEAL_BAD:
            item->todo = ngx_autocert_shared_walk_ours(item)
                         ? NGX_AUTOCERT_SHARED_UPLOAD : 0;
            break;

        default:                        /* a later format */
            break;
        }
    }

    /*
     * A header does not show damage behind it. Of each batch, open one record
     * that seems to be ours as well.
     */
    if (whole != NULL) {
        whole->todo = NGX_AUTOCERT_SHARED_FETCH;
    }

    w->phase = NGX_AUTOCERT_SHARED_FETCH;
    w->next = w->first;

    ngx_autocert_shared_walk_next(sh);
}


/* One name per turn; the last one of a batch sends the request. */
static void
ngx_autocert_shared_walk_read(ngx_autocert_shared_t *sh)
{
    ngx_int_t                    rc;
    ngx_str_t                    argv[3 + NGX_AUTOCERT_SHARED_BATCH];
    ngx_uint_t                   i, n;
    u_char                       buf[NGX_INT_T_LEN];
    ngx_autocert_shared_walk_t  *w = &sh->walk;
    ngx_autocert_shared_item_t  *item;

    if (w->next < w->n) {
        item = &w->items[w->next++];

        if (ngx_autocert_shared_walk_local(sh, item)
            && ngx_autocert_seal_store_key(w->pool, &sh->prefix,
                                           NGX_AUTOCERT_SEAL_CERT, &item->ca,
                                           item->rsa, &item->name,
                                           &item->cert_key)
               == NGX_OK)
        {
            item->asked = 1;
            w->asked++;
        }

        if (w->next < w->n && w->next - w->first < NGX_AUTOCERT_SHARED_BATCH) {
            ngx_autocert_shared_walk_next(sh);
            return;
        }
    }

    if (w->asked == 0) {
        w->phase = NGX_AUTOCERT_SHARED_FETCH;
        w->next = w->first;
        ngx_autocert_shared_walk_next(sh);
        return;
    }

    ngx_str_set(&argv[0], "EVAL");
    argv[1] = ngx_autocert_shared_headers_script;
    argv[2].data = buf;
    argv[2].len = (size_t) (ngx_sprintf(buf, "%ui", w->asked) - buf);

    for (i = w->first, n = 3; i < w->next; i++) {
        if (w->items[i].asked) {
            argv[n++] = w->items[i].cert_key;
        }
    }

    rc = ngx_autocert_kv_request(sh->kv, n, argv,
                                 ngx_autocert_shared_headers_handler, sh);
    if (rc != NGX_OK) {
        ngx_autocert_shared_walk_end(sh, rc);
    }
}


static void
ngx_autocert_shared_upload_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t  *sh = data;

    if (rc == NGX_ABORT) {
        return;
    }

    if (rc != NGX_OK) {
        /* It may have arrived. The next walk sees that. */
        ngx_autocert_shared_walk_end(sh, NGX_DECLINED);
        return;
    }

    switch (ngx_autocert_shared_verdict(sh, rc, reply)) {

    case 1:
        ngx_log_error(NGX_LOG_NOTICE, sh->log, 0,
                      "autocert: certificate for \"%V\" published to the "
                      "shared store", &sh->walk.item->name);
        break;

    case 0:                             /* another host was faster */
        break;

    default:
        ngx_autocert_shared_walk_end(sh, NGX_ERROR);
        return;
    }

    ngx_autocert_shared_walk_next(sh);
}


/* NGX_OK: the request is on its way. NGX_ABORT: nothing to send. */
static ngx_int_t
ngx_autocert_shared_walk_upload(ngx_autocert_shared_t *sh, ngx_pool_t *pool,
    ngx_str_t *seen, ngx_uint_t seen_present, ngx_str_t *seen_prefix)
{
    ngx_str_t                    out;
    ngx_autocert_seal_rc_e       rc;
    ngx_autocert_seal_header_t   judged;
    ngx_autocert_seal_record_t   rec;
    ngx_autocert_shared_item_t  *item = sh->walk.item;

    ngx_memzero(&rec, sizeof(ngx_autocert_seal_record_t));

    if (sh->walk.cb->load(sh->walk.data, item, pool, &rec) != NGX_OK) {
        return NGX_ABORT;
    }

    rec.name = item->name;
    ngx_autocert_shared_walk_dates(item, &judged);

    if (ngx_autocert_shared_same(&rec.header, &judged)
        && rec.header.not_after > ngx_time())
    {
        rc = ngx_autocert_seal(pool, &sh->keys, NGX_AUTOCERT_SEAL_CERT,
                               &item->cert_key, &rec, &out);

    } else {
        rc = NGX_AUTOCERT_SEAL_ERROR;   /* new files since the comparison */
    }

    ngx_explicit_memzero(rec.key.data, rec.key.len);

    if (rc != NGX_AUTOCERT_SEAL_OK) {
        if (rc == NGX_AUTOCERT_SEAL_SIZE) {
            ngx_log_error(NGX_LOG_WARN, sh->log, 0,
                          "autocert: certificate for \"%V\" is too large for "
                          "the shared store", &item->name);
        }

        return NGX_ABORT;
    }

    return ngx_autocert_shared_send(sh, &item->cert_key, seen, seen_present,
                                    seen_prefix, &out,
                                    (int64_t) rec.header.not_after - ngx_time()
                                    + NGX_AUTOCERT_SHARED_DAY,
                                    ngx_autocert_shared_upload_handler);
}


/*
 * The whole record of one name. While fetching, a name whose record is missing,
 * older or damaged is only marked. The upload comes after the random wait and
 * this second look, so that of many hosts normally one sends it.
 */
static void
ngx_autocert_shared_look_handler(void *data, ngx_int_t rc,
    ngx_autocert_kv_reply_t *reply)
{
    ngx_autocert_shared_t       *sh = data;

    u_char                       prefix[NGX_AUTOCERT_SHARED_SEEN];
    u_char                       generation[NGX_AUTOCERT_SEAL_GENERATION_LEN];
    ngx_str_t                    seen, seen_prefix;
    ngx_uint_t                   todo, present;
    ngx_pool_t                  *pool;
    ngx_autocert_kv_value_t     *value;
    ngx_autocert_seal_record_t   rec;
    ngx_autocert_shared_item_t  *item;
    ngx_autocert_shared_walk_t  *w;

    if (rc == NGX_ABORT) {
        return;
    }

    w = &sh->walk;
    item = w->item;

    if (rc != NGX_OK) {
        ngx_autocert_shared_walk_end(sh, NGX_DECLINED);
        return;
    }

    value = ngx_autocert_shared_record_value(sh, rc, reply);
    if (value == NULL) {
        /* perhaps only this value; the other names go on */
        ngx_autocert_shared_walk_next(sh);
        return;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, sh->log);
    if (pool == NULL) {
        ngx_autocert_shared_walk_end(sh, NGX_ERROR);
        return;
    }

    seen.data = generation;
    seen_prefix.data = prefix;
    todo = 0;

    switch (ngx_autocert_shared_open(sh, pool, &item->cert_key, &item->name,
                                     value, &seen, &present, &seen_prefix,
                                     &rec))
    {
    case NGX_AUTOCERT_SHARED_RECORD:
        todo = ngx_autocert_shared_walk_judge(sh, item, &rec.header);

        if (todo == NGX_AUTOCERT_SHARED_FETCH) {
            w->cb->import(w->data, item, &rec);
        }

        ngx_autocert_seal_wipe(&rec);
        break;

    case NGX_AUTOCERT_SHARED_ORDER:
        todo = ngx_autocert_shared_walk_ours(item)
               ? NGX_AUTOCERT_SHARED_UPLOAD : 0;
        break;

    default:
        break;
    }

    rc = NGX_ABORT;

    if (todo == NGX_AUTOCERT_SHARED_UPLOAD) {
        if (w->phase == NGX_AUTOCERT_SHARED_UPLOAD) {
            rc = ngx_autocert_shared_walk_upload(sh, pool, &seen, present,
                                                 &seen_prefix);
        } else {
            item->todo = todo;
        }
    }

    ngx_destroy_pool(pool);

    if (rc == NGX_ABORT) {
        ngx_autocert_shared_walk_next(sh);

    } else if (rc != NGX_OK) {
        ngx_autocert_shared_walk_end(sh, rc);
    }
}


/* Look at the next name of [next, end) that this phase is for. 0: no more. */
static ngx_uint_t
ngx_autocert_shared_walk_look(ngx_autocert_shared_t *sh, ngx_uint_t end)
{
    u_char                       buf[NGX_SIZE_T_LEN];
    ngx_int_t                    rc;
    ngx_str_t                    limit;
    ngx_autocert_shared_walk_t  *w = &sh->walk;
    ngx_autocert_shared_item_t  *item;

    while (w->next < end && w->items[w->next].todo != w->phase) {
        w->next++;
    }

    if (w->next == end) {
        return 0;
    }

    item = &w->items[w->next++];
    item->todo = 0;

    /* Time has passed since the first comparison. */
    if (!ngx_autocert_shared_walk_local(sh, item)) {
        ngx_autocert_shared_walk_next(sh);
        return 1;
    }

    /* one byte more than a record may have */
    limit.data = buf;
    limit.len = (size_t)
                (ngx_sprintf(buf, "%uz",
                             ngx_autocert_seal_limit(NGX_AUTOCERT_SEAL_CERT))
                 - buf);

    w->item = item;

    rc = ngx_autocert_shared_eval(sh, &ngx_autocert_shared_look_script,
                                  &item->cert_key, 1, &limit,
                                  ngx_autocert_shared_look_handler, sh);
    if (rc != NGX_OK) {
        ngx_autocert_shared_walk_end(sh, rc);
    }

    return 1;
}


/* After a batch: the next one, or the uploads when all names were compared. */
static void
ngx_autocert_shared_walk_batch(ngx_autocert_shared_t *sh)
{
    ngx_uint_t                   i;
    ngx_autocert_shared_walk_t  *w = &sh->walk;

    w->first = ngx_min(w->first + NGX_AUTOCERT_SHARED_BATCH, w->n);
    w->next = w->first;
    w->asked = 0;

    if (w->first < w->n) {
        w->phase = NGX_AUTOCERT_SHARED_READ;
        ngx_autocert_shared_walk_next(sh);
        return;
    }

    for (i = 0; i < w->n; i++) {
        if (w->items[i].todo == NGX_AUTOCERT_SHARED_UPLOAD) {
            w->phase = NGX_AUTOCERT_SHARED_UPLOAD;
            w->next = i;
            w->since = ngx_current_msec;
            w->wait = (ngx_msec_t) ngx_random()
                      % (NGX_AUTOCERT_SHARED_JITTER + 1);
            ngx_autocert_shared_walk_next(sh);
            return;
        }
    }

    ngx_autocert_shared_walk_end(sh, NGX_OK);
}


static void
ngx_autocert_shared_walk_timer(ngx_event_t *ev)
{
    ngx_msec_t                   passed;
    ngx_autocert_shared_t       *sh = ev->data;
    ngx_autocert_shared_walk_t  *w = &sh->walk;

    passed = ngx_current_msec - w->since;

    if (w->pool == NULL) {
        if (ngx_autocert_kv_down(sh->kv)) {
            w->again = 1;

        } else if (w->again || passed >= w->wait) {
            ngx_autocert_shared_walk_begin(sh);
            return;
        }

        ngx_add_timer(&w->timer, NGX_AUTOCERT_SHARED_TICK);
        return;
    }

    switch (w->phase) {

    case NGX_AUTOCERT_SHARED_READ:
        ngx_autocert_shared_walk_read(sh);
        return;

    case NGX_AUTOCERT_SHARED_FETCH:
        if (!ngx_autocert_shared_walk_look(sh,
                          ngx_min(w->first + NGX_AUTOCERT_SHARED_BATCH, w->n)))
        {
            ngx_autocert_shared_walk_batch(sh);
        }

        return;

    case NGX_AUTOCERT_SHARED_UPLOAD:
    default:
        /* What we compared with may be gone after an outage. */
        if (ngx_autocert_kv_down(sh->kv)) {
            ngx_autocert_shared_walk_end(sh, NGX_DECLINED);
            return;
        }

        if (passed < w->wait) {
            ngx_add_timer(&w->timer, ngx_min(w->wait - passed,
                                             NGX_AUTOCERT_SHARED_TICK));
            return;
        }

        /* since + wait stays in the past for the rest of the walk */
        if (!ngx_autocert_shared_walk_look(sh, w->n)) {
            ngx_autocert_shared_walk_end(sh, NGX_OK);
        }
    }
}
