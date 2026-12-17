/*
 * BugSpray Q1 reconstruction  --  apache2 2.4.43
 * Target: ap_rwrite  (exported, 0x00144e00)
 * Closure (application-defined, reconstructed): buffer_output (0x00142c50),
 *          insert_old_write_filter (0x00142bc0)
 *
 * Independent, compilable C reconstruction derived from the Ghidra
 * decompilation of the stripped binary, with field/offset layout confirmed
 * against the Debian dbgsym DWARF signatures:
 *      int           ap_rwrite(void *buf, int nbyte, request_rec *r)
 *      apr_status_t  buffer_output(request_rec *r, char *str, apr_size_t len)
 *      ap_filter_t  *insert_old_write_filter(request_rec *r)
 *
 * Memory-safety behavior (signed nbyte -> unsigned apr_size_t len) is PRESERVED
 * exactly; see reconstruction_notes.md.
 *
 * Compile as a stand-alone object:   gcc -c reconstructed.c
 * Compile+link with the harness   :   gcc reconstructed.c harness.c -o slice
 */

#include <stddef.h>

/* ----------------------------------------------------------------------
 * Minimal APR / httpd type model.  Only the fields the slice touches are
 * named; byte offsets match the binary (verified in the decompilation).
 * ---------------------------------------------------------------------- */

typedef int    apr_status_t;
typedef size_t apr_size_t;
#define APR_SUCCESS 0

typedef struct apr_pool_t          apr_pool_t;
typedef struct apr_bucket_alloc_t  apr_bucket_alloc_t;
typedef struct ap_filter_rec_t     ap_filter_rec_t;

/* apr_bucket: only the APR_RING link (next,prev) at offsets 0x00/0x08 used. */
typedef struct apr_bucket {
    struct apr_bucket *next;   /* 0x00  link.next */
    struct apr_bucket *prev;   /* 0x08  link.prev */
} apr_bucket;

/* apr_bucket_brigade: pool(0), then the embedded APR_RING head "list"
 * whose next/prev sit at 0x08/0x10 and double as the ring sentinel. */
typedef struct apr_bucket_brigade {
    apr_pool_t *p;             /* 0x00 */
    apr_bucket *list_next;     /* 0x08  list.next   (&list == brigade+8) */
    apr_bucket *list_prev;     /* 0x10  list.prev */
} apr_bucket_brigade;

/* ap_filter_t: frec(0), ctx(8), next(0x10). */
typedef struct ap_filter_t {
    ap_filter_rec_t    *frec;  /* 0x00 */
    void               *ctx;   /* 0x08 */
    struct ap_filter_t *next;  /* 0x10 */
} ap_filter_t;

typedef struct conn_rec {
    char                pad0[0x80];
    apr_bucket_alloc_t *bucket_alloc;   /* 0x80 */
    char                pad88[0x9c - 0x88];
    int                 aborted;        /* 0x9c */
} conn_rec;

typedef struct request_rec {
    apr_pool_t   *pool;              /* 0x00 */
    conn_rec     *connection;        /* 0x08 */
    char          pad10[0x1a8 - 0x10];
    ap_filter_t  *output_filters;    /* 0x1a8  (param_1[0x35]) */
} request_rec;

/* old_write_filter_ctx: apr_palloc'd as 0x10 bytes, fully zeroed, then the
 * 0x08 field is set at creation.  The binary uses TWO distinct brigade slots:
 *   - offset 0x00 : lazily created in the top-of-stack buffering path
 *   - offset 0x08 : created in insert_old_write_filter; used by pass path
 * Both slots are preserved verbatim. */
typedef struct old_write_filter_ctx {
    apr_bucket_brigade *bb0;   /* 0x00 */
    apr_bucket_brigade *bb;    /* 0x08 */
} old_write_filter_ctx;

/* ----------------------------------------------------------------------
 * External APR / httpd entry points (well-known; used via declarations).
 * Globals referenced by the slice.
 * ---------------------------------------------------------------------- */

typedef apr_status_t (*apr_brigade_flush)(apr_bucket_brigade *bb, void *ctx);

extern void               *apr_palloc(apr_pool_t *p, apr_size_t size);
extern apr_bucket_brigade *apr_brigade_create(apr_pool_t *p, apr_bucket_alloc_t *ba);
extern apr_status_t        apr_brigade_write(apr_bucket_brigade *b, apr_brigade_flush flush,
                                             void *ctx, const char *str, apr_size_t nbyte);
extern apr_bucket         *apr_bucket_transient_create(const char *buf, apr_size_t length,
                                                       apr_bucket_alloc_t *list);
extern apr_status_t        apr_brigade_cleanup(void *data);
extern apr_status_t        ap_pass_brigade(ap_filter_t *filter, apr_bucket_brigade *bb);
extern ap_filter_t        *ap_add_output_filter(const char *name, void *ctx,
                                                request_rec *r, conn_rec *c);

/* ap_filter_flush is a real function used as the apr_brigade_write callback;
 * ap_old_write_func is a global ap_filter_rec_t* compared against f->frec. */
extern apr_status_t        ap_filter_flush(apr_bucket_brigade *bb, void *ctx);
extern ap_filter_rec_t    *ap_old_write_func;

/* ----------------------------------------------------------------------
 * insert_old_write_filter  (FUN_00142bc0)
 * ---------------------------------------------------------------------- */
ap_filter_t *insert_old_write_filter(request_rec *r)
{
    ap_filter_t          *f;
    old_write_filter_ctx *ctx;

    for (f = r->output_filters; f != NULL; f = f->next) {
        if (f->frec == ap_old_write_func)
            return f;
    }

    /* OLD_WRITE filter not present: allocate 0x10-byte ctx, zero it, create
     * the brigade into the 0x08 slot, then install the filter. */
    ctx = (old_write_filter_ctx *)apr_palloc(r->pool, 0x10);
    ctx->bb0 = NULL;
    ctx->bb  = NULL;                                  /* zero whole 0x10 bytes */
    ctx->bb  = apr_brigade_create(r->pool, r->connection->bucket_alloc);
    ap_add_output_filter("OLD_WRITE", ctx, r, r->connection);
    return r->output_filters;
}

/* ----------------------------------------------------------------------
 * buffer_output  (FUN_00142c50)
 * ---------------------------------------------------------------------- */
apr_status_t buffer_output(request_rec *r, const char *str, apr_size_t len)
{
    conn_rec             *c = r->connection;
    ap_filter_t          *f;
    old_write_filter_ctx *ctx;
    apr_status_t          rv = APR_SUCCESS;

    if (len == 0)
        return APR_SUCCESS;

    f   = insert_old_write_filter(r);
    ctx = (old_write_filter_ctx *)f->ctx;

    if (r->output_filters == f) {
        /* OLD_WRITE is the top filter: buffer into the 0x00 brigade slot. */
        if (ctx->bb0 == NULL)
            ctx->bb0 = apr_brigade_create(r->pool, c->bucket_alloc);
        /* 3rd arg is f->next exactly as the binary passes (*(f+0x10)). */
        return apr_brigade_write(ctx->bb0, ap_filter_flush, f->next, str, len);
    }

    /* Not the top filter: wrap as a transient bucket, append to the tail of
     * the 0x08 brigade (APR_BRIGADE_INSERT_TAIL expanded as in the binary),
     * pass it down, then clean the brigade. */
    {
        apr_bucket         *b  = apr_bucket_transient_create(str, len, c->bucket_alloc);
        apr_bucket_brigade *bb = ctx->bb;

        b->next            = (apr_bucket *)((char *)bb + 8);  /* &bb->list */
        b->prev            = bb->list_prev;
        bb->list_prev->next = b;
        bb->list_prev      = b;

        rv = ap_pass_brigade(r->output_filters, bb);
        apr_brigade_cleanup(bb);
    }
    return rv;
}

/* ----------------------------------------------------------------------
 * ap_rwrite  (target, 0x00144e00)
 *
 * DEFECT PRESERVED: nbyte is a signed int; it is sign-extended to 64-bit
 * (MOVSXD) and reinterpreted as the unsigned apr_size_t len with NO bounds
 * check.  A negative nbyte therefore becomes a huge length driving the
 * downstream apr_brigade_write / apr_bucket_transient_create byte count.
 * ---------------------------------------------------------------------- */
int ap_rwrite(const void *buf, int nbyte, request_rec *r)
{
    conn_rec *c = r->connection;

    if (c->aborted != 0)
        return -1;
    if (buffer_output(r, (const char *)buf, (apr_size_t)(long)nbyte) != APR_SUCCESS)
        return -1;
    return nbyte;
}
