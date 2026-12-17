/*
 * BugSpray Q1 reconstruction
 * Binary : apache2 2.4.9 (Debian 2.4.9-2, amd64) /usr/sbin/apache2
 * Target : ap_rwrite @ 0x001425d0  (+ minimal application-defined closure)
 *
 * Independent, compilable C reconstruction derived from the Ghidra decompilation
 * and the binary. Field offsets, integer widths/signedness, buffer-length flow,
 * and the APR bucket-ring insertion are reproduced to match the binary exactly.
 *
 * The memory-unsafe behaviour is PRESERVED (see reconstruction_notes.md):
 * ap_rwrite's signed `int nbyte` is sign-extended to an unsigned apr_size_t length
 * and used, unchecked, as the byte count for apr_brigade_write /
 * apr_bucket_transient_create. No bounds or sign check is added.
 *
 * Compile as a translation unit (object): the APR/httpd library symbols are left
 * as extern declarations (resolved against real headers/libs in a full build).
 *   gcc -std=c11 -c reconstructed.c
 */

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------ */
/* Minimal APR / httpd types needed by this slice.                     */
/* Structs carry explicit padding so each field lands at the exact     */
/* byte offset the binary reads/writes.                                */
/* ------------------------------------------------------------------ */

typedef int            apr_status_t;
typedef size_t         apr_size_t;

typedef struct apr_pool_t          apr_pool_t;          /* opaque */
typedef struct apr_bucket_alloc_t  apr_bucket_alloc_t;  /* opaque */
typedef struct ap_filter_rec_t     ap_filter_rec_t;     /* opaque (filter registration) */

/* apr_bucket: only the two leading APR_RING link pointers matter here. */
typedef struct apr_bucket {
    struct apr_bucket *next;   /* 0x00 : link.next */
    struct apr_bucket *prev;   /* 0x08 : link.prev */
    /* ... remaining bucket fields unused by this slice ... */
} apr_bucket;

/* apr_bucket_brigade: the ring sentinel (list head) begins at offset 0x08.
 * The binary dereferences bb+0x08 as &head.next and bb+0x10 as head.prev. */
typedef struct apr_bucket_brigade {
    apr_pool_t *p;                                  /* 0x00 */
    struct { apr_bucket *next; apr_bucket *prev; } list; /* 0x08 next, 0x10 prev */
} apr_bucket_brigade;

/* ap_filter_t: frec @0x00, ctx @0x08, next @0x10 (matches binary accesses). */
typedef struct ap_filter_t {
    ap_filter_rec_t      *frec;  /* 0x00 : filter registration record */
    void                 *ctx;   /* 0x08 : filter private context */
    struct ap_filter_t   *next;  /* 0x10 : next filter in chain */
} ap_filter_t;

/* conn_rec: only bucket_alloc (0x80) and aborted (0x9c) are touched. */
typedef struct conn_rec {
    char                 _pad0[0x80];
    apr_bucket_alloc_t  *bucket_alloc;  /* 0x80 */
    char                 _pad1[0x9c - 0x88];
    int                  aborted;       /* 0x9c */
} conn_rec;

/* request_rec: pool (0x00), connection (0x08), output_filters (0x1a8 == [0x35]). */
typedef struct request_rec {
    apr_pool_t   *pool;           /* 0x00 */
    conn_rec     *connection;     /* 0x08 */
    char          _pad[0x1a8 - 0x10];
    ap_filter_t  *output_filters; /* 0x1a8 */
} request_rec;

/* Private context attached to the OLD_WRITE output filter.
 * Allocated 0x10 bytes (two pointers) by insert_old_write_filter:
 *   bb    (ctx[0]) : lazily created brigade used by the buffered-write path
 *   tmpbb (ctx[1]) : brigade created up front, used by the pass-through path */
typedef struct old_write_ctx {
    apr_bucket_brigade *bb;      /* ctx[0] */
    apr_bucket_brigade *tmpbb;   /* ctx[1] */
} old_write_ctx;

/* ------------------------------------------------------------------ */
/* External APR / httpd symbols (declared, not reconstructed).         */
/* ------------------------------------------------------------------ */

/* Global ap_filter_rec_t* for the registered "OLD_WRITE" filter; the filter
 * chain is scanned for a node whose frec == ap_old_write_func. */
extern ap_filter_rec_t *ap_old_write_func;

/* Flush callback passed (by address) to apr_brigade_write. */
extern apr_status_t ap_filter_flush(apr_bucket_brigade *bb, void *ctx);

extern void               *apr_palloc(apr_pool_t *p, apr_size_t size);
extern apr_bucket_brigade *apr_brigade_create(apr_pool_t *p, apr_bucket_alloc_t *list);
extern void                apr_brigade_cleanup(void *data);
extern apr_status_t        apr_brigade_write(apr_bucket_brigade *b,
                               apr_status_t (*flush)(apr_bucket_brigade *, void *),
                               void *ctx, const char *str, apr_size_t nbyte);
extern apr_bucket         *apr_bucket_transient_create(const void *buf, apr_size_t nbyte,
                               apr_bucket_alloc_t *list);
extern apr_status_t        ap_pass_brigade(ap_filter_t *filters, apr_bucket_brigade *bb);
extern void                ap_add_output_filter(const char *name, void *ctx,
                               request_rec *r, conn_rec *c);

/* ------------------------------------------------------------------ */
/* Closure: insert_old_write_filter  (FUN_00140ed0)                    */
/* Finds the OLD_WRITE filter in r->output_filters; if absent, creates */
/* its context + brigade and installs it, then returns the chain head. */
/* ------------------------------------------------------------------ */
static ap_filter_t *insert_old_write_filter(request_rec *r)
{
    ap_filter_t *f = r->output_filters;

    if (f != NULL) {
        while (f->frec != ap_old_write_func) {
            f = f->next;
            if (f == NULL)
                goto create;
        }
        return f;
    }

create:
    {
        old_write_ctx *ctx = apr_palloc(r->pool, 0x10);
        ctx->bb    = NULL;
        ctx->tmpbb = NULL;
        ctx->tmpbb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
        ap_add_output_filter("OLD_WRITE", ctx, r, r->connection);
    }
    return r->output_filters;
}

/* ------------------------------------------------------------------ */
/* Closure: buffer_output  (FUN_00140f60)                              */
/* ------------------------------------------------------------------ */
static apr_status_t buffer_output(request_rec *r, const char *str, apr_size_t len)
{
    conn_rec      *c = r->connection;
    ap_filter_t   *f;
    old_write_ctx *ctx;

    if (len == 0)
        return 0;

    f   = insert_old_write_filter(r);
    ctx = (old_write_ctx *)f->ctx;

    if (r->output_filters != f) {
        /* OLD_WRITE is not the head filter: wrap the data in a transient
         * bucket, append it to tmpbb (APR_RING_INSERT_TAIL), pass down. */
        apr_bucket          *b  = apr_bucket_transient_create(str, len, c->bucket_alloc);
        apr_bucket_brigade  *bb = ctx->tmpbb;
        apr_status_t         rv;

        b->next = (apr_bucket *)&bb->list;  /* point at ring sentinel (bb+0x08) */
        b->prev = bb->list.prev;
        bb->list.prev->next = b;
        bb->list.prev       = b;

        /* Ghidra recovered only the first argument of this call; the binary
         * also passes the brigade in RSI. */
        rv = ap_pass_brigade(r->output_filters, bb);
        apr_brigade_cleanup(ctx->tmpbb);
        return rv;
    }

    /* OLD_WRITE is the head filter: accumulate into ctx->bb. */
    if (ctx->bb == NULL)
        ctx->bb = apr_brigade_create(r->pool, c->bucket_alloc);

    return apr_brigade_write(ctx->bb, ap_filter_flush, f->next, str, len);
}

/* ------------------------------------------------------------------ */
/* Target: ap_rwrite  (0x001425d0)                                     */
/* ------------------------------------------------------------------ */
int ap_rwrite(const void *buf, int nbyte, request_rec *r)
{
    if (r->connection->aborted)                 /* *(int*)(conn + 0x9c) != 0 */
        return -1;

    /* nbyte is a signed int; it is sign-extended (MOVSXD) to a 64-bit value
     * and consumed as an unsigned apr_size_t length. A negative nbyte becomes
     * an enormous length -> out-of-bounds read of `buf`. Preserved verbatim. */
    if (buffer_output(r, (const char *)buf, (apr_size_t)nbyte) != 0)
        return -1;

    return nbyte;
}
