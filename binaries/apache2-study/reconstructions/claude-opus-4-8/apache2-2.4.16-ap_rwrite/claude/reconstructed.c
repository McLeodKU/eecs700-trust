/*
 * BugSpray Q1 reconstruction (function-scoped) of Apache httpd 2.4.16 ap_rwrite.
 * Source of truth: Ghidra decompilation + disassembly of
 *   /usr/sbin/apache2 @ 0x143360, plus DWARF names/types from the dbgsym.
 *
 * Slice contents:
 *   target : ap_rwrite
 *   closure: buffer_output, insert_old_write_filter  (both static in the binary)
 *
 * Compiles as a standalone object (gcc/clang -c). The APR/httpd library
 * functions and the two httpd globals are declared extern only (they stand in
 * for the real libapr/libaprutil/httpd symbols; no bodies are provided). Struct
 * field offsets reflect the offsets observed in the decompilation; only the
 * fields the slice touches are modelled.
 *
 * FIDELITY NOTE: buffer sizes, integer widths/signedness and the unsafe
 * length propagation are preserved exactly as the binary performs them.
 * In particular ap_rwrite's signed `int nbyte` is sign-extended to the 64-bit
 * unsigned apr_size_t `len` (the binary's MOVSXD RDX,ESI), so a negative nbyte
 * becomes an enormous length. The defect is NOT fixed.
 */

#include <stddef.h>

/* ---- well-known APR / httpd typedefs (minimal) ---- */
typedef unsigned long apr_size_t;
typedef int           apr_status_t;

typedef struct apr_pool_t         apr_pool_t;
typedef struct apr_bucket_alloc_t apr_bucket_alloc_t;
typedef struct apr_bucket         apr_bucket;
typedef struct apr_bucket_brigade apr_bucket_brigade;
typedef struct ap_filter_t        ap_filter_t;
typedef struct conn_rec           conn_rec;
typedef struct request_rec        request_rec;

/* apr_bucket: doubly-linked ring node (next @ +0x00, prev @ +0x08). */
struct apr_bucket {
    apr_bucket *next;               /* +0x00 (*plVar6)   */
    apr_bucket *prev;               /* +0x08 (plVar6[1]) */
    /* ... remaining bucket fields not touched by this slice ... */
};

/* apr_bucket_brigade: pool + APR_RING head {next,prev}. */
struct apr_bucket_list { apr_bucket *next; apr_bucket *prev; };
struct apr_bucket_brigade {
    apr_pool_t             *p;          /* +0x00 */
    struct apr_bucket_list  list;       /* +0x08 head: next @ +0x08, prev @ +0x10 */
    /* ... */
};

/* ap_filter_t: frec @ +0x00, ctx @ +0x08, next @ +0x10. */
struct ap_filter_t {
    void        *frec;      /* +0x00 : compared against ap_old_write_func      */
    void        *ctx;       /* +0x08 : OLD_WRITE context (struct old_write_ctx)*/
    ap_filter_t *next;      /* +0x10 : chain link; also flush ctx arg          */
    /* ... */
};

/* conn_rec: only bucket_alloc (+0x80) and aborted (+0x9c) are touched. */
struct conn_rec {
    unsigned char       _pad0[0x80];
    apr_bucket_alloc_t *bucket_alloc;   /* +0x80 */
    unsigned char       _pad1[0x9c - (0x80 + sizeof(void *))];
    int                 aborted;        /* +0x9c */
};

/* request_rec: pool (+0x00), connection (+0x08), output_filters (+0x1a8). */
struct request_rec {
    apr_pool_t   *pool;                                   /* +0x000 */
    conn_rec     *connection;                             /* +0x008 */
    unsigned char _pad[0x1a8 - (2 * sizeof(void *))];
    ap_filter_t  *output_filters;                         /* +0x1a8 (param[0x35]) */
    /* ... */
};

/* OLD_WRITE filter context: 0x10 bytes = two brigade slots (ctx[0], ctx[1]). */
struct old_write_ctx {
    apr_bucket_brigade *bb;    /* +0x00 : lazily-created brigade (equal branch) */
    apr_bucket_brigade *bb2;   /* +0x08 : brigade created at filter insert time */
};

/* ---- external APR/httpd symbols (declarations only; stand-ins, no bodies) ---- */
typedef apr_status_t (*apr_brigade_flush)(apr_bucket_brigade *bb, void *ctx);

extern void               *apr_palloc(apr_pool_t *p, apr_size_t size);
extern apr_bucket_brigade *apr_brigade_create(apr_pool_t *p, apr_bucket_alloc_t *list);
extern apr_bucket         *apr_bucket_transient_create(const void *buf, apr_size_t nbyte,
                                                       apr_bucket_alloc_t *list);
extern apr_status_t        ap_pass_brigade(ap_filter_t *filters, apr_bucket_brigade *bb);
extern apr_status_t        apr_brigade_cleanup(void *data);
extern apr_status_t        apr_brigade_write(apr_bucket_brigade *b, apr_brigade_flush flush,
                                             void *ctx, const char *str, apr_size_t nbyte);
extern void                ap_add_output_filter(const char *name, void *ctx,
                                                request_rec *r, conn_rec *c);
extern apr_status_t        ap_filter_flush(apr_bucket_brigade *bb, void *ctx);

extern void *ap_old_write_func;   /* OLD_WRITE filter's ap_filter_rec_t identity */

/* ---------------------------------------------------------------------------
 * insert_old_write_filter  (binary: FUN_00141960 @ 0x141960)
 * ------------------------------------------------------------------------- */
static ap_filter_t *insert_old_write_filter(request_rec *r)
{
    ap_filter_t *f = r->output_filters;

    if (f == NULL) {
        goto add_filter;
    }
    while (f->frec != ap_old_write_func) {
        f = f->next;
        if (f == NULL) {
            goto add_filter;
        }
    }
    return f;

add_filter:
    {
        struct old_write_ctx *ctx =
            (struct old_write_ctx *)apr_palloc(r->pool, 0x10);   /* 16 bytes */
        ctx->bb  = NULL;
        ctx->bb2 = NULL;
        ctx->bb2 = apr_brigade_create(r->pool, r->connection->bucket_alloc);
        ap_add_output_filter("OLD_WRITE", ctx, r, r->connection);
        f = r->output_filters;
    }
    return f;
}

/* ---------------------------------------------------------------------------
 * buffer_output  (binary: FUN_001419f0 @ 0x1419f0)
 * ------------------------------------------------------------------------- */
static apr_status_t buffer_output(request_rec *r, char *str, apr_size_t len)
{
    conn_rec             *c = r->connection;
    ap_filter_t          *f;
    struct old_write_ctx *ctx;

    if (len == 0) {
        return 0;
    }

    f   = insert_old_write_filter(r);
    ctx = (struct old_write_ctx *)f->ctx;

    if (f != r->output_filters) {
        /* Other filters are stacked above OLD_WRITE: emit a transient bucket
           referencing `str`/`len` directly and pass it down the chain. */
        apr_bucket         *b  = apr_bucket_transient_create(str, len, c->bucket_alloc);
        apr_bucket_brigade *bb = ctx->bb2;
        apr_status_t        rv;

        /* APR_RING tail-insert, matching the binary's raw pointer writes. */
        b->next              = (apr_bucket *)&bb->list;
        b->prev              = bb->list.prev;
        bb->list.prev->next  = b;
        bb->list.prev        = b;

        rv = ap_pass_brigade(r->output_filters, bb);
        apr_brigade_cleanup(ctx->bb2);
        return rv;
    }

    /* OLD_WRITE is the top filter: accumulate into its own brigade. */
    if (ctx->bb == NULL) {
        ctx->bb = apr_brigade_create(r->pool, c->bucket_alloc);
    }
    return apr_brigade_write(ctx->bb, ap_filter_flush, f->next, str, len);
}

/* ---------------------------------------------------------------------------
 * ap_rwrite  (TARGET; binary @ 0x143360)
 *   int ap_rwrite(void *buf, int nbyte, request_rec *r)
 * ------------------------------------------------------------------------- */
int ap_rwrite(void *buf, int nbyte, request_rec *r)
{
    if (r->connection->aborted != 0) {
        return -1;
    }

    /* DEFECT PRESERVED: signed `int nbyte` is sign-extended to 64-bit and
       reinterpreted as the unsigned apr_size_t `len` (binary: MOVSXD RDX,ESI).
       A negative nbyte yields a near-SIZE_MAX length passed to the bucket/
       brigade writers -> out-of-bounds read of `buf`. Not corrected. */
    if (buffer_output(r, (char *)buf, (apr_size_t)(long)nbyte) == 0) {
        return nbyte;
    }
    return -1;
}
