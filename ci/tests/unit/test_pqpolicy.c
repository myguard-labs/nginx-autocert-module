/*
 * Unit tests for ngx_autocert_pqpolicy.h: which CA group may make strict
 * post-quantum orders, and which authorization proves a post-quantum
 * validation. Every input combination is checked, so a rule that starts to
 * accept one more case fails here.
 */

#include "../../../src/ngx_autocert_pqpolicy.h"

#include <stdio.h>
#include <string.h>


/* Link stubs for ngx_string.o; never called here. */
volatile ngx_cycle_t  *ngx_cycle;

void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...);
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{ (void) level; (void) log; (void) err; (void) fmt; }

void *ngx_pnalloc(ngx_pool_t *pool, size_t size);
void *ngx_pnalloc(ngx_pool_t *pool, size_t size)
{ (void) pool; (void) size; return NULL; }

void *ngx_alloc(size_t size, ngx_log_t *log);
void *ngx_alloc(size_t size, ngx_log_t *log)
{ (void) size; (void) log; return NULL; }


static int  failures;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                               \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                               \
        }                                                                     \
    } while (0)


static int
says(const char *reason, const char *text)
{
    return reason != NULL && strstr(reason, text) != NULL;
}


int
main(void)
{
    /* The last value is no known challenge. */
    static const ngx_uint_t  challenges[] = {
        NGX_AUTOCERT_CHALLENGE_HTTP_01, NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01,
        NGX_AUTOCERT_CHALLENGE_DNS_01, 3
    };
    const ngx_uint_t         alpn = NGX_AUTOCERT_CHALLENGE_TLS_ALPN_01;
    ngx_uint_t               i, bits, accepted, proven;

    CHECK(ngx_autocert_pqpolicy_refusal(1, 1, alpn, 0) == NULL,
          "refusal: all require, orders set up, tls-alpn-01, no shared store");
    CHECK(says(ngx_autocert_pqpolicy_refusal(1, 0, alpn, 0), "not set up"),
          "refusal: no post-quantum orders for this CA");
    CHECK(says(ngx_autocert_pqpolicy_refusal(0, 1, alpn, 0), "not all servers"),
          "refusal: a server of the group does not use require");
    CHECK(says(ngx_autocert_pqpolicy_refusal(1, 1,
                   NGX_AUTOCERT_CHALLENGE_HTTP_01, 0), "tls-alpn-01"),
          "refusal: http-01");
    CHECK(says(ngx_autocert_pqpolicy_refusal(1, 1,
                   NGX_AUTOCERT_CHALLENGE_DNS_01, 0), "tls-alpn-01"),
          "refusal: dns-01");
    CHECK(says(ngx_autocert_pqpolicy_refusal(1, 1, alpn, 1),
               "autocert_shared_store"),
          "refusal: shared store");

    accepted = 0;
    proven = 0;
    for (i = 0; i < sizeof(challenges) / sizeof(challenges[0]); i++) {
        for (bits = 0; bits < 8; bits++) {
            accepted += ngx_autocert_pqpolicy_refusal(bits & 1, bits & 2,
                            challenges[i], bits & 4) == NULL;
        }
        for (bits = 0; bits < 4; bits++) {
            proven += ngx_autocert_pqpolicy_proven(challenges[i], bits & 1,
                                                   bits & 2);
        }
    }
    CHECK(accepted == 1, "refusal: exactly one of all combinations is allowed");

    CHECK(ngx_autocert_pqpolicy_proven(alpn, 0, 0),
          "proven: a fresh tls-alpn-01 authorization");
    CHECK(!ngx_autocert_pqpolicy_proven(alpn, 1, 0),
          "proven: not an authorization the CA already had");
    CHECK(!ngx_autocert_pqpolicy_proven(alpn, 0, 1),
          "proven: not a state read back after a lost reply");
    CHECK(!ngx_autocert_pqpolicy_proven(NGX_AUTOCERT_CHALLENGE_HTTP_01, 0, 0),
          "proven: not http-01");
    CHECK(!ngx_autocert_pqpolicy_proven(NGX_AUTOCERT_CHALLENGE_DNS_01, 0, 0),
          "proven: not dns-01");
    CHECK(proven == 1, "proven: exactly one of all combinations is proven");

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    fprintf(stderr, "all policy checks passed\n");
    return 0;
}
