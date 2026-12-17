/*
 * BugSpray Q1 - faithful C reconstruction of Apache httpd 2.4.37 ap_rwrite
 * and its minimal application-defined closure, derived ONLY from the stripped
 * binary and Ghidra's decompilation.
 *
 *   target  : ap_rwrite                                    @ 0x44430
 *   closure : buffer_output              (FUN_00142470)    @ 0x42470
 *             find_or_create_old_write_filter (FUN_001423d0) @ 0x423d0
 *
 * Preserved exactly as the binary performs them: control flow, data flow,
 * field offsets, integer widths/signedness, and the sign-extension of the
 * signed 32-bit `int nbyte` into the 64-bit apr_size_t length.
 *
 * Well-known APR/httpd APIs are declared (prototypes) and used, not
 * reconstructed; the globals the slice touches are declared `extern`.
 * Build as an object/library:  gcc -c reconstructed.c   (no harness needed).
 */

#include <stddef.h>

/* ---------- opaque well-known types (APR / httpd) ---------- */
typedef struct apr_pool_t         apr_pool_t;
typedef struct apr_bucket_alloc_t apr_bucket_alloc_t;
typedef int                       apr_status_t;
typedef size_t                    apr_size_t;

#define APR_SUCCESS 0

/* APR bucket: starts with an APR_RING_ENTRY {next, prev} at 0x00/0x08. */
typedef struct apr_bucket {
    struct apr_bucket *next;   /* 0x00  link.next */
    struct apr_bucket *prev;   /* 0x08  link.prev */
    /* remaining APR fields not touched by this slice */
} apr_bucket;

/* APR brigade. Offsets match the inlined APR_RING_INSERT_TAIL in the binary:
 * list sentinel is &bb->list == (char*)bb + 0x08, list.prev at bb + 0x10. */
typedef struct apr_bucket_brigade {
    apr_pool_t *p;                      /* 0x00 */
    struct {
        apr_bucket *next;               /* 0x08  list.next (first) */
        apr_bucket *prev;               /* 0x10  list.prev (last)  */
    } list;
    apr_bucket_alloc_t *bucket_alloc;   /* 0x18 */
} apr_bucket_brigade;

typedef struct ap_filter_rec_t ap_filter_rec_t;

/* ap_filter_t as walked in the binary: frec@0x0, ctx@0x8, next@0x10. */
typedef struct ap_filter_t {
    ap_filter_rec_t      *frec;   /* 0x00 */
    void                 *ctx;    /* 0x08 */
    struct ap_filter_t   *next;   /* 0x10 */
    /* remaining fields omitted */
} ap_filter_t;

/* conn_rec - only fields read by this slice, at their binary offsets. */
typedef struct conn_rec {
    char                _pad0[0x80];
    apr_bucket_alloc_t *bucket_alloc;   /* 0x80 */
    char                _pad1[0x9c - 0x88];
    int                 aborted;        /* 0x9c */
} conn_rec;

/* request_rec - only fields read by this slice, at their binary offsets. */
typedef struct request_rec {
    apr_pool_t   *pool;              /* 0x00 */
    conn_rec     *connection;        /* 0x08 */
    char          _pad[0x1a8 - 0x10];
    ap_filter_t  *output_filters;    /* 0x1a8  (param_1[0x35]) */
} request_rec;

/* OLD_WRITE filter context (16 bytes).  find_or_create_* stores the "pass"
 * brigade at 0x08; buffer_output lazily creates/uses a "write" brigade at
 * 0x00 when OLD_WRITE is the top output filter. */
typedef struct old_write_ctx {
    apr_bucket_brigade *bb_write;   /* 0x00 */
    apr_bucket_brigade *bb_pass;    /* 0x08 */
} old_write_ctx;

/* ---------- globals referenced by the slice ---------- */
extern ap_filter_rec_t *ap_old_write_func;     /* compared against f->frec */

/* ---------- well-known APR / httpd APIs (declarations only) ---------- */
apr_status_t ap_filter_flush(apr_bucket_brigade *bb, void *ctx);
void        *apr_palloc(apr_pool_t *p, apr_size_t size);
apr_bucket_brigade *apr_brigade_create(apr_pool_t *p, apr_bucket_alloc_t *ba);
apr_status_t apr_brigade_write(apr_bucket_brigade *b,
                               apr_status_t (*flush)(apr_bucket_brigade *, void *),
                               void *ctx, const char *str, apr_size_t nbyte);
apr_status_t apr_brigade_cleanup(void *data);
apr_bucket  *apr_bucket_transient_create(const void *data, apr_size_t nbyte,
                                         apr_bucket_alloc_t *list);
ap_filter_t *ap_add_output_filter(const char *name, void *ctx,
                                  request_rec *r, conn_rec *c);
apr_status_t ap_pass_brigade(ap_filter_t *filters, apr_bucket_brigade *bb);

/* ============================================================
 * Reconstructed closure
 * ============================================================ */

/* FUN_001423d0 : locate the OLD_WRITE output filter for r, creating it (and
 * its pass brigade) if absent.  Returns r->output_filters. */
static ap_filter_t *find_or_create_old_write_filter(request_rec *r)
{
    ap_filter_t   *f = r->output_filters;
    old_write_ctx *ctx;

    if (f != NULL) {
        if (ap_old_write_func == f->frec)
            return f;
        for (;;) {
            f = f->next;
            if (f == NULL)
                break;
            if (f->frec == ap_old_write_func)
                return f;
        }
    }

    ctx = (old_write_ctx *)apr_palloc(r->pool, 0x10);   /* 16-byte ctx */
    ctx->bb_write = NULL;                               /* *pauVar3 = 0 */
    ctx->bb_pass  = NULL;
    ctx->bb_pass  = apr_brigade_create(r->pool, r->connection->bucket_alloc);
    ap_add_output_filter("OLD_WRITE", ctx, r, r->connection);
    return r->output_filters;
}

/* FUN_00142470 : buffer_output(request_rec *r, const char *str, apr_size_t len).
 * Returns an apr_status_t (0 == APR_SUCCESS). */
static apr_status_t buffer_output(request_rec *r, const char *str, apr_size_t len)
{
    conn_rec           *c;
    ap_filter_t        *f;
    old_write_ctx      *ctx;
    apr_bucket_brigade *bb;
    apr_bucket         *b;
    apr_status_t        rv = APR_SUCCESS;

    if (len == 0)
        return APR_SUCCESS;

    c   = r->connection;
    f   = find_or_create_old_write_filter(r);
    ctx = (old_write_ctx *)f->ctx;

    if (r->output_filters == f) {
        bb = ctx->bb_write;
        if (bb == NULL) {
            bb = apr_brigade_create(r->pool, c->bucket_alloc);
            ctx->bb_write = bb;
        }
        /* flush context is f->next; copies `len` bytes of `str` into bb */
        return apr_brigade_write(bb, ap_filter_flush, f->next, str, len);
    }

    /* OLD_WRITE is not the top filter: wrap str/len in a transient bucket,
     * append it to the pass brigade (inlined APR_BRIGADE_INSERT_TAIL),
     * push it down the chain, then reset the brigade. */
    b  = apr_bucket_transient_create(str, len, c->bucket_alloc);
    bb = ctx->bb_pass;
    b->next            = (apr_bucket *)&bb->list;   /* sentinel = bb + 0x08 */
    b->prev            = bb->list.prev;
    bb->list.prev->next = b;
    bb->list.prev       = b;

    rv = ap_pass_brigade(r->output_filters, bb);
    apr_brigade_cleanup(bb);
    return rv;
}

/* ============================================================
 * Target
 * ============================================================ */

/* ap_rwrite @ 0x44430.
 * DEFECT (preserved): `nbyte` is a signed 32-bit int. The binary sign-extends
 * it (MOVSXD) into the 64-bit apr_size_t length handed to buffer_output with
 * no non-negativity / upper-bound check, so a negative nbyte becomes an
 * enormous length used by the downstream APR copy. */
int ap_rwrite(const void *buf, int nbyte, request_rec *r)
{
    if (r->connection->aborted == 0 &&
        buffer_output(r, (const char *)buf, (apr_size_t)(long)nbyte) == 0) {
        return nbyte;
    }
    return -1;
}
