/*
 * Minimal link/compile harness for the ap_rwrite reconstruction slice.
 * ALL functions below are STUBS standing in for APR / httpd core entry points;
 * they implement no real behavior and exist only so the slice links and the
 * control/data flow of the reconstruction type-checks end to end.
 * They are NOT faithful reconstructions of those functions.
 */

#include <stddef.h>

typedef int    apr_status_t;
typedef size_t apr_size_t;

typedef struct apr_pool_t          apr_pool_t;
typedef struct apr_bucket_alloc_t  apr_bucket_alloc_t;
typedef struct ap_filter_rec_t     ap_filter_rec_t;

typedef struct apr_bucket { struct apr_bucket *next, *prev; } apr_bucket;
typedef struct apr_bucket_brigade { apr_pool_t *p; apr_bucket *list_next, *list_prev; }
        apr_bucket_brigade;
typedef struct ap_filter_t { ap_filter_rec_t *frec; void *ctx; struct ap_filter_t *next; }
        ap_filter_t;
typedef struct conn_rec { char pad0[0x80]; apr_bucket_alloc_t *bucket_alloc;
                          char pad88[0x9c-0x88]; int aborted; } conn_rec;
typedef struct request_rec { apr_pool_t *pool; conn_rec *connection;
                             char pad10[0x1a8-0x10]; ap_filter_t *output_filters; } request_rec;

typedef apr_status_t (*apr_brigade_flush)(apr_bucket_brigade *bb, void *ctx);

extern int ap_rwrite(const void *buf, int nbyte, request_rec *r);

static char g_backing[0x40];  /* scratch for stub allocations */

void *apr_palloc(apr_pool_t *p, apr_size_t size) { (void)p; (void)size; return g_backing; }
apr_bucket_brigade *apr_brigade_create(apr_pool_t *p, apr_bucket_alloc_t *ba)
    { (void)p; (void)ba; return (apr_bucket_brigade *)g_backing; }
apr_status_t apr_brigade_write(apr_bucket_brigade *b, apr_brigade_flush flush,
                               void *ctx, const char *str, apr_size_t nbyte)
    { (void)b; (void)flush; (void)ctx; (void)str; (void)nbyte; return 0; }
apr_bucket *apr_bucket_transient_create(const char *buf, apr_size_t length,
                                        apr_bucket_alloc_t *list)
    { (void)buf; (void)length; (void)list; return (apr_bucket *)g_backing; }
apr_status_t apr_brigade_cleanup(void *data) { (void)data; return 0; }
apr_status_t ap_pass_brigade(ap_filter_t *filter, apr_bucket_brigade *bb)
    { (void)filter; (void)bb; return 0; }
ap_filter_t *ap_add_output_filter(const char *name, void *ctx, request_rec *r, conn_rec *c)
    { (void)name; (void)ctx; (void)c; return r->output_filters; }
apr_status_t ap_filter_flush(apr_bucket_brigade *bb, void *ctx) { (void)bb; (void)ctx; return 0; }

ap_filter_rec_t *ap_old_write_func = NULL;

int main(void)
{
    static request_rec r;
    static conn_rec    c;
    r.connection = &c;
    c.aborted = 1;              /* exercise the aborted early-return path only */
    return ap_rwrite("x", 1, &r) == -1 ? 0 : 1;
}
