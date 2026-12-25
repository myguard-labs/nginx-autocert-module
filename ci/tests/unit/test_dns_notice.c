/* Exercise publication and hook arguments with no child process or DNS. */
#include <ngx_config.h>
#include <ngx_core.h>

typedef struct {
    ngx_str_t    domain, keyauth, dns_txt_value;
    ngx_keyval_t dns_hook_add;
    ngx_pool_t  *pool;
    ngx_log_t   *log;
    time_t       dns_hook_timeout;
    unsigned     dns_hook_timed_out, dns_set, dns_hook_is_add;
} ngx_autocert_order_t;

#define TEST_TXT "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
#define DASH_TXT "-bcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"

static u_char      notice[512], error[512], allocations[3][512];
static const char *hook_owner;
static char        hook_argv[512];     /* every argument, "|" after each */
static int         failures, computes, spawns, delays, allocated, fail_alloc;
static int         compute_fail;

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #condition);       \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static void
capture_log(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    u_char   *buf, *end;
    va_list   args;

    (void) log;
    (void) err;
    if (level == NGX_LOG_NOTICE && notice[0] == '\0') {
        buf = notice;
    } else if (level == NGX_LOG_ERR) {
        buf = error;
    } else {
        return;
    }
    va_start(args, fmt);
    end = ngx_vslprintf(buf, buf + sizeof(notice) - 1, fmt, args);
    va_end(args);
    *end = '\0';
}

static void *
test_alloc(ngx_pool_t *pool, size_t size)
{
    (void) pool;
    allocated++;
    if (allocated == fail_alloc || allocated > 3
        || size > sizeof(allocations[0]))
    {
        return NULL;
    }
    return allocations[allocated - 1];
}

static ngx_int_t
ngx_autocert_str_is_ip(const ngx_str_t *name, struct in6_addr *address)
{
    (void) name;
    (void) address;
    return 0;  /* Only synthetic DNS identifiers are in scope. */
}

static ngx_int_t
ngx_http_autocert_dns01_txt(ngx_pool_t *pool, ngx_str_t *keyauth,
    ngx_str_t *txt)
{
    (void) pool;
    (void) keyauth;
    computes++;
    if (compute_fail) {
        return NGX_ERROR;
    }
    ngx_str_set(txt, TEST_TXT);
    return NGX_OK;
}

static ngx_int_t
ngx_autocert_dns_hook_spawn(ngx_autocert_order_t *order, ngx_str_t *hook,
    char **argv, ngx_msec_t timeout_ms)
{
    size_t  len;
    int     n;

    (void) order;
    (void) hook;
    (void) timeout_ms;
    spawns++;
    for (len = 0, n = 0; argv[n] != NULL; n++) {
        len += (size_t) snprintf(hook_argv + len, sizeof(hook_argv) - len,
                                 "%s|", argv[n]);
        CHECK(len < sizeof(hook_argv));
    }
    hook_owner = argv[1];
    return NGX_OK;
}

static void
ngx_autocert_order_dns_delay_start(ngx_autocert_order_t *order)
{
    (void) order;
    delays++;
}

#undef ngx_log_error
#define ngx_log_error capture_log
#define ngx_pnalloc test_alloc
#include "dns_notice.inc"

static ngx_autocert_order_t
test_order(ngx_str_t domain)
{
    ngx_autocert_order_t  order = {0};

    order.domain = domain;
    ngx_str_set(&order.dns_hook_add.key, "synthetic-hook");
    notice[0] = error[0] = '\0';
    hook_owner = "";
    computes = spawns = delays = allocated = fail_alloc = compute_fail = 0;
    return order;
}

static void
check_publish(ngx_str_t domain, const char *expected_notice)
{
    ngx_autocert_order_t  order = test_order(domain);

    CHECK(ngx_autocert_order_publish_dns(&order) == NGX_OK);
    printf("%s\nadd-hook owner: %s\n", (char *) notice, hook_owner);
    CHECK(strcmp((char *) notice, expected_notice) == 0);
    CHECK(strcmp(hook_owner, "_acme-challenge.example.com") == 0);
    CHECK(strcmp(hook_argv, "synthetic-hook|_acme-challenge.example.com|"
                 TEST_TXT "|") == 0);
    CHECK(computes == 1 && spawns == 1 && delays == 1 && error[0] == '\0');
    CHECK(order.dns_set && order.dns_hook_is_add);
    CHECK(order.domain.data == domain.data && order.domain.len == domain.len);
}

/* A TXT value may start with "-": the default arguments never change, and
 * end_of_options puts "--" in front of the name. */
static void
check_hook_args(ngx_uint_t is_add, ngx_uint_t end_of_options,
    const char *expected)
{
    ngx_str_t             domain = ngx_string("*.example.com");
    ngx_autocert_order_t  order = test_order(domain);

    ngx_str_set(&order.dns_txt_value, DASH_TXT);
    if (end_of_options) {
        ngx_str_set(&order.dns_hook_add.value, "end_of_options");
    }
    hook_argv[0] = '\0';
    CHECK(ngx_autocert_order_dns_hook(&order, &order.dns_hook_add, is_add)
          == NGX_OK);
    CHECK(spawns == 1 && error[0] == '\0');
    CHECK(strcmp(hook_argv, expected) == 0);
}

int
main(void)
{
    ngx_str_t             wildcard = ngx_string("*.example.com");
    ngx_str_t             plain = ngx_string("example.com");
    ngx_str_t             empty_base = ngx_string("*.");
    ngx_autocert_order_t  order;
    int                   n;

    check_publish(wildcard,
        "autocert: dns-01 challenge for \"*.example.com\": publish TXT "
        "_acme-challenge.example.com = \"" TEST_TXT "\"");
    check_publish(plain,
        "autocert: dns-01 challenge for \"example.com\": publish TXT "
        "_acme-challenge.example.com = \"" TEST_TXT "\"");

    for (n = 0; n <= 1; n++) {  /* remove, then add */
        check_hook_args(n, 0,
            "synthetic-hook|_acme-challenge.example.com|" DASH_TXT "|");
        check_hook_args(n, 1,
            "synthetic-hook|--|_acme-challenge.example.com|" DASH_TXT "|");
    }

    order = test_order(wildcard);
    compute_fail = 1;
    CHECK(ngx_autocert_order_publish_dns(&order) == NGX_ERROR);
    CHECK(strcmp((char *) error, "autocert: dns-01 TXT value computation "
                 "failed for \"*.example.com\"") == 0);
    CHECK(computes == 1 && spawns == 0 && delays == 0 && !order.dns_set);
    CHECK(notice[0] == '\0' && allocated == 0);

    order = test_order(empty_base);
    CHECK(ngx_autocert_order_publish_dns(&order) == NGX_ERROR);
    CHECK(spawns == 0 && delays == 0 && allocated == 0 && order.dns_set);

    for (n = 1; n <= 3; n++) {
        order = test_order(plain);
        fail_alloc = n;
        CHECK(ngx_autocert_order_publish_dns(&order) == NGX_ERROR);
        CHECK(spawns == 0 && delays == 0 && allocated == n && order.dns_set);
    }

    if (failures != 0) {
        fprintf(stderr, "%d DNS notice check(s) failed\n", failures);
        return 1;
    }
    puts("DNS notice, hook arguments, TXT error, empty base and allocation checks passed");
    return 0;
}
