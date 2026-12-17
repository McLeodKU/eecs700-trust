/*
 * BugSpray Q1 reconstruction — apache2 2.4.23 (amd64)
 * Target: ap_rwrite @ 0x0013f9e0
 * Closure: buffer_output (FUN_0013e230 @ 0x0013e230),
 *          find_old_write_filter (FUN_0013e190 @ 0x0013e190)
 *
 * Independent C reconstruction from the binary + Ghidra decompilation.
 * Control flow, data flow, field offsets, integer widths/signedness, and the
 * unsafe length handling are preserved exactly as the binary performs them.
 * APR/httpd runtime calls are kept as their well-known APIs; minimal stub
 * definitions are supplied so the slice is self-contained and links.
 *
 * Structs are modelled at the exact byte offsets the decompiled code reads so
 * that the reconstructed memory operations are faithful. Padding fields encode
 * offsets that the slice does not otherwise touch.
 */

#include <stddef.h>

/* ---- well-known APR/httpd scalar types (headers in a real build) ---- */
typedef int            apr_status_t;
typedef unsigned long  apr_size_t;     /* 64-bit, matches binary */
typedef struct apr_pool_t          apr_pool_t;          /* opaque */
typedef struct apr_bucket_alloc_t  apr_bucket_alloc_t;  /* opaque */

/* ---- forward decls ---- */
typedef struct apr_bucket         apr_bucket;
typedef struct apr_bucket_brigade apr_bucket_brigade;
typedef struct ap_filter_t        ap_filter_t;
typedef struct conn_rec           conn_rec;
typedef struct request_rec        request_rec;
typedef struct ow_ctx             ow_ctx;

/* apr_bucket: APR_RING link entry {next,prev} at offsets 0x00 / 0x08 */
struct apr_bucket {
    apr_bucket *next;   /* 0x00 */
    apr_bucket *prev;   /* 0x08 */
    /* real bucket has type/length/data below; unused by this slice */
};

/* apr_bucket_brigade: pool + APR_RING_HEAD(next@0x08, prev@0x10) */
struct apr_bucket_brigade {
    apr_pool_t *p;            /* 0x00 */
    apr_bucket *head_next;    /* 0x08  ring head .next (also sentinel addr) */
    apr_bucket *head_prev;    /* 0x10  ring head .prev (tail) */
};

/* OLD_WRITE filter context (apr_palloc of 0x10 bytes = two pointers) */
struct ow_ctx {
    apr_bucket_brigade *bb;    /* 0x00  lazily-created buffering brigade */
    apr_bucket_brigade *bb2;   /* 0x08  pre-created pass-through brigade */
};

/* ap_filter_t: frec/handler(0x00), ctx(0x08), next(0x10) as used by slice */
struct ap_filter_t {
    void        *frec;   /* 0x00  compared against ap_old_write_func */
    ow_ctx      *ctx;    /* 0x08 */
    ap_filter_t *next;   /* 0x10 */
};

/* conn_rec: only bucket_alloc(0x80) and aborted(0x9c) are touched */
struct conn_rec {
    char                _pad0[0x80];
    apr_bucket_alloc_t *bucket_alloc;      /* 0x80 */
    char                _pad1[0x9c - 0x88];
    int                 aborted;           /* 0x9c */
};

/* request_rec: pool(0x00), connection(0x08), output_filters(0x1a8) */
struct request_rec {
    apr_pool_t  *pool;              /* 0x00 */
    conn_rec    *connection;        /* 0x08 */
    char         _pad[0x1a8 - 0x10];
    ap_filter_t *output_filters;    /* 0x1a8  == index 0x35 of undefined8[] */
};

/* flush callback type used by apr_brigade_write */
typedef apr_status_t (*apr_brigade_flush)(apr_bucket_brigade *bb, void *ctx);

/* ---- external runtime: declarations (defined as stubs below) ---- */
extern void               *ap_old_write_func;   /* global filter handler id */
apr_status_t ap_filter_flush(apr_bucket_brigade *bb, void *ctx);
apr_bucket_brigade *apr_brigade_create(apr_pool_t *p, apr_bucket_alloc_t *ba);
apr_status_t apr_brigade_write(apr_bucket_brigade *b, apr_brigade_flush flush,
                               void *ctx, const char *str, apr_size_t nbyte);
apr_bucket *apr_bucket_transient_create(const void *buf, apr_size_t nbyte,
                                        apr_bucket_alloc_t *list);
void apr_brigade_cleanup(void *data);
apr_status_t ap_pass_brigade(ap_filter_t *filters);
ap_filter_t *ap_add_output_filter(const char *name, void *ctx,
                                  request_rec *r, conn_rec *c);
void *apr_palloc(apr_pool_t *p, apr_size_t size);

/* ================= FUN_0013e190 — OLD_WRITE filter lookup ================= */
static ap_filter_t *find_old_write_filter(request_rec *r)
{
    ow_ctx             *ctx;
    apr_bucket_brigade *bb;
    ap_filter_t        *f;

    f = r->output_filters;
    if (f != NULL) {
        if (f->frec == ap_old_write_func)
            return f;
        do {
            f = f->next;
            if (f == NULL)
                goto create;
        } while (f->frec != ap_old_write_func);
        return f;
    }

create:
    ctx = (ow_ctx *)apr_palloc(r->pool, 0x10);
    ctx->bb  = NULL;
    ctx->bb2 = NULL;
    bb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
    ctx->bb2 = bb;
    ap_add_output_filter("OLD_WRITE", ctx, r, r->connection);
    return r->output_filters;
}

/* ================= FUN_0013e230 — buffer_output ================= */
/* len is the caller-supplied byte count, taken verbatim (see ap_rwrite). */
static apr_status_t buffer_output(request_rec *r, const char *str, apr_size_t len)
{
    conn_rec           *c;
    ap_filter_t        *f;
    ow_ctx             *ctx;
    apr_bucket_brigade *bb;
    apr_bucket         *b;

    if (len == 0)
        return 0;

    c   = r->connection;
    f   = find_old_write_filter(r);
    ctx = f->ctx;

    if (f == r->output_filters) {
        bb = ctx->bb;
        if (bb == NULL) {
            bb = apr_brigade_create(r->pool, c->bucket_alloc);
            ctx->bb = bb;
        }
        /* UNSAFE SINK: len is written unchecked (see reconstruction_notes). */
        return apr_brigade_write(bb, ap_filter_flush, f->next, str, len);
    }

    /* OLD_WRITE is not the first filter: emit a transient bucket, pass it on */
    b  = apr_bucket_transient_create(str, len, c->bucket_alloc);
    bb = ctx->bb2;
    /* APR_RING_INSERT_TAIL(&bb->list, b): sentinel == &bb->head_next */
    b->next = (apr_bucket *)((char *)bb + offsetof(apr_bucket_brigade, head_next));
    b->prev = bb->head_prev;
    bb->head_prev->next = b;
    bb->head_prev = b;

    apr_status_t rv = ap_pass_brigade(r->output_filters);
    apr_brigade_cleanup(ctx->bb2);
    return rv;
}

/* ================= ap_rwrite @ 0x0013f9e0 (target) ================= */
int ap_rwrite(const void *buf, int nbyte, request_rec *r)
{
    if (r->connection->aborted == 0) {
        /* nbyte (signed int) is sign-extended to long, then taken as the
         * unsigned apr_size_t length — exactly as the binary does. */
        if (buffer_output(r, (const char *)buf, (apr_size_t)(long)nbyte) == 0)
            return nbyte;
    }
    return -1;
}

/* ===================================================================== */
/* Minimal stubs so the slice compiles AND links standalone (marked).    */
/* They model only linkage, not real APR behaviour.                      */
/* ===================================================================== */
#ifndef RECON_NO_STUBS
void *ap_old_write_func = (void *)0;

apr_status_t ap_filter_flush(apr_bucket_brigade *bb, void *ctx)
{ (void)bb; (void)ctx; return 0; }

apr_bucket_brigade *apr_brigade_create(apr_pool_t *p, apr_bucket_alloc_t *ba)
{ (void)p; (void)ba; return (apr_bucket_brigade *)0; }

apr_status_t apr_brigade_write(apr_bucket_brigade *b, apr_brigade_flush flush,
                               void *ctx, const char *str, apr_size_t nbyte)
{ (void)b; (void)flush; (void)ctx; (void)str; (void)nbyte; return 0; }

apr_bucket *apr_bucket_transient_create(const void *buf, apr_size_t nbyte,
                                        apr_bucket_alloc_t *list)
{ (void)buf; (void)nbyte; (void)list; return (apr_bucket *)0; }

void apr_brigade_cleanup(void *data) { (void)data; }

apr_status_t ap_pass_brigade(ap_filter_t *filters) { (void)filters; return 0; }

ap_filter_t *ap_add_output_filter(const char *name, void *ctx,
                                  request_rec *r, conn_rec *c)
{ (void)name; (void)ctx; (void)r; (void)c; return (ap_filter_t *)0; }

void *apr_palloc(apr_pool_t *p, apr_size_t size) { (void)p; (void)size; return (void *)0; }
#endif /* RECON_NO_STUBS */

#ifdef RECON_MAIN
int main(void) { return 0; }   /* harness: link-only smoke test */
#endif
