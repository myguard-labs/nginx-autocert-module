/* Test-only consumer. Publish through the same shared-zone API as peers. */
#include <ngx_http.h>
#include "ngx_autocert_requests.h"


static ngx_shm_zone_t  *requests;


static ngx_int_t
test_enqueue(ngx_http_request_t *r)
{
    ngx_str_t  host;

    if (r->method != NGX_HTTP_POST
        || ngx_http_arg(r, (u_char *) "host", 4, &host) != NGX_OK)
    {
        return NGX_HTTP_BAD_REQUEST;
    }

    if (ngx_autocert_requests_ensure(requests, &host)
        != NGX_AUTOCERT_REQ_REQUESTED)
    {
        return NGX_HTTP_CONFLICT;
    }

    return NGX_HTTP_NO_CONTENT;
}


static char *
test_location(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t  *clcf;

    (void) cmd;
    (void) conf;
    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = test_enqueue;
    return NGX_CONF_OK;
}


static ngx_int_t
test_attach(ngx_conf_t *cf)
{
    ngx_str_t  name = ngx_string(NGX_AUTOCERT_REQUESTS_ZONE);

    requests = ngx_shared_memory_add(cf, &name,
                                    NGX_AUTOCERT_REQUESTS_ZONE_SIZE, NULL);
    if (requests == NULL) {
        return NGX_ERROR;
    }
    if (requests->init == NULL) {
        requests->init = ngx_autocert_requests_init_zone_consumer;
    }
    return NGX_OK;
}


static ngx_command_t  commands[] = {
    { ngx_string("runtime_scheduler_test_enqueue"),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS, test_location, 0, 0, NULL },
    ngx_null_command
};

static ngx_http_module_t  ctx = {
    NULL, test_attach, NULL, NULL, NULL, NULL, NULL, NULL
};

static ngx_module_t  test_module = {
    NGX_MODULE_V1, &ctx, commands, NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NGX_MODULE_V1_PADDING
};

/* nginx's dynamic module loader expects these in a standalone .so. */
ngx_module_t *ngx_modules[] = { &test_module, NULL };
char *ngx_module_names[] = { "runtime_scheduler_test_consumer", NULL };
char *ngx_module_order[] = { NULL };
