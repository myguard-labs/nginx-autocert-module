/* Focused renewal-policy test for the function sliced from driver.c. */
#include <ngx_config.h>
#include <ngx_core.h>

#include "../../../src/ngx_autocert_pqdue.h"
#include "generated_cert_read_due.inc"

#include <stdio.h>

static int failures;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s\n", msg);                             \
            failures++;                                                       \
        } else {                                                              \
            fprintf(stderr, "ok:   %s\n", msg);                             \
        }                                                                     \
    } while (0)

#define HOUR     ((time_t) 3600)
#define DAY      (24 * HOUR)
#define NB       ((time_t) 1700000000)
#define CEILING  ((ngx_msec_t) (12 * 60 * 60 * 1000))

static void
test_renew_window(void)
{
    time_t  w;

    CHECK(ngx_autocert_renew_window(7 * DAY, NB, NB + 90 * DAY) == 7 * DAY,
          "90d lifetime keeps renew_before 7d");
    CHECK(ngx_autocert_renew_window(7 * DAY, NB, NB + 6 * DAY) == 2 * DAY,
          "6d lifetime renews at a third (2d)");
    CHECK(ngx_autocert_renew_window(7 * DAY, NB, NB + 47 * DAY) == 7 * DAY,
          "47d lifetime keeps renew_before 7d");
    CHECK(ngx_autocert_renew_window(7 * DAY, NB, NB + 21 * DAY) == 7 * DAY,
          "lifetime of exactly three windows keeps renew_before");
    CHECK(ngx_autocert_renew_window(7 * DAY, NB, NB + HOUR) == 20 * 60,
          "1h lifetime renews at 20 minutes");
    CHECK(ngx_autocert_renew_window(DAY, NB, NB + 6 * DAY) == DAY,
          "explicit renew_before below a third stays the limit");

    CHECK(ngx_autocert_renew_window(7 * DAY, NB + DAY, NB) == 7 * DAY,
          "notBefore after notAfter falls back");
    CHECK(ngx_autocert_renew_window(7 * DAY, NB, NB) == 7 * DAY,
          "zero lifetime falls back");
    CHECK(ngx_autocert_renew_window(7 * DAY, NB, NB + 2) == 7 * DAY,
          "a lifetime under 3s falls back");
    CHECK(ngx_autocert_renew_window(7 * DAY, 0, NB) == 7 * DAY,
          "unreadable notBefore falls back");
    CHECK(ngx_autocert_renew_window(7 * DAY, -NGX_MAX_TIME_T_VALUE,
                                    NGX_MAX_TIME_T_VALUE) == 7 * DAY,
          "extreme dates fall back without overflow");

    CHECK(ngx_autocert_renew_at(7 * DAY, NB, NB + 6 * DAY, NB + 6 * DAY, 1)
          == NB + 4 * DAY, "due from the start of the window");
    CHECK(ngx_autocert_renew_at(7 * DAY, 0, 0, 0, 1) <= NB,
          "no certificate is due");

    w = ngx_autocert_renew_window(7 * DAY, NB, NB + 6 * DAY);
    CHECK(ngx_autocert_sweep_interval(CEILING, w) == CEILING,
          "6d certificate sweeps at the 12h ceiling, inside its 2d window");
    w = ngx_autocert_renew_window(7 * DAY, NB, NB + HOUR);
    CHECK(ngx_autocert_sweep_interval(CEILING, w) == 600 * 1000,
          "1h certificate sweeps every 10 minutes");
    CHECK(ngx_autocert_sweep_interval(CEILING, 0) == CEILING,
          "no window keeps the ceiling");
    CHECK(ngx_autocert_sweep_interval(CEILING, NGX_MAX_TIME_T_VALUE / 1000)
              == CEILING,
          "a huge window does not overflow");
}


static void
test_renew_at(void)
{
    time_t  end = NB + 90 * DAY;

    CHECK(ngx_autocert_renew_at(30 * DAY, NB, end, end, 1) == NB + 60 * DAY
          && ngx_autocert_renew_at(30 * DAY, NB, end, end, 2)
             == NB + 60 * DAY,
          "a chain as long as the leaf: no hold");
    CHECK(ngx_autocert_renew_at(30 * DAY, NB, end, NB + 60 * DAY, 2)
              == NB + 40 * DAY,
          "a chain due after the hold keeps its own time");
    CHECK(ngx_autocert_renew_at(30 * DAY, NB, end, NB + 3 * DAY, 1)
              == NB + 2 * DAY
          && ngx_autocert_renew_at(30 * DAY, NB, end, NB + 3 * DAY - 3, 1)
             == NB + 2 * DAY
          && ngx_autocert_renew_at(30 * DAY, NB, end, NB + 3 * DAY + 3, 1)
             == NB + 2 * DAY + 2,
          "the hold is two days, to the second");
    CHECK(ngx_autocert_renew_at(30 * DAY, NB, end, NB + HOUR, 1)
              == NB + 2 * DAY
          && ngx_autocert_renew_at(30 * DAY, NB, end, NB - DAY, 1)
             == NB + 2 * DAY,
          "a chain that ends early or before the leaf starts waits");
    CHECK(ngx_autocert_renew_at(30 * DAY, NB, end, NB + HOUR, 2)
              == NB + 4 * DAY,
          "two key types wait twice as long");
    CHECK(ngx_autocert_renew_at(30 * DAY, NB, NB + 3 * HOUR, NB + HOUR, 2)
              == NB + 2 * HOUR,
          "a leaf that is due sooner ends the hold");
    CHECK(ngx_autocert_renew_at(30 * DAY, 0, end, NB, 2) == NB - 30 * DAY,
          "no hold without a notBefore");
    CHECK(ngx_autocert_renew_at(DAY, NGX_MAX_TIME_T_VALUE - 9 * HOUR,
                                NGX_MAX_TIME_T_VALUE,
                                NGX_MAX_TIME_T_VALUE - 6 * HOUR, 2)
              == NGX_MAX_TIME_T_VALUE - 3 * HOUR,
          "dates near the end of time_t do not overflow");
}


int
main(void)
{
    test_renew_window();
    test_renew_at();

    CHECK(ngx_autocert_cert_read_due(NGX_DECLINED),
          "a missing stored chain remains due for issuance");
    CHECK(ngx_autocert_cert_read_due(NGX_ABORT),
          "an invalid or mismatched stored pair remains due for issuance");
    CHECK(!ngx_autocert_cert_read_due(NGX_ERROR),
          "an unreadable stored key or chain backs off without issuance");
    CHECK(!ngx_autocert_cert_read_due(NGX_OK),
          "a readable fresh pair remains not due");

    return failures ? 1 : 0;
}
