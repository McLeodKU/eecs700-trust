/*
 * Claude reconstruction of apache2-2.4.29 ap_rwrite and its minimal closure.
 *
 * Derived independently from the Ghidra decompilation of
 *   /usr/sbin/apache2 (Debian apache2-bin 2.4.29-2, amd64, x86:LE:64).
 *
 * Scope reconstructed here:
 *   ap_rwrite              (target,  @0x00142a80)
 *   buffer_output          (closure, FUN_00140d00 @0x00140d00)
 *   get_old_write_filter   (closure, FUN_00140c60 @0x00140c60)
 *
 * Well-known APR / httpd exported calls are declared (not reconstructed):
 *   apr_brigade_create, apr_brigade_write, apr_brigade_cleanup,
 *   apr_bucket_transient_create, apr_palloc, ap_pass_brigade,
 *   ap_add_output_filter, ap_filter_flush.
 *
 * FAITHFULNESS: original control flow, data flow, field offsets, integer
 * widths and signedness are preserved. In particular the target's signed
 * `int nbyte` is sign-extended to the length used by the write path with NO
 * negativity/bounds check -- see reconstruction_notes.md. Nothing is fixed.
 *
 * Compiles standalone as a library object (gcc/clang -c). No real APR headers
 * are required; minimal matching declarations are provided below.
 */

#include <stddef.h>

/* ---- minimal APR / httpd types (opaque unless layout is needed) ---- */
typedef unsigned long           apr_size_t;
typedef int                     apr_status_t;
typedef struct apr_pool_t          apr_pool_t;
typedef struct apr_bucket_alloc_t  apr_bucket_alloc_t;
typedef struct apr_bucket_brigade  apr_bucket_brigade;
typedef struct apr_bucket          apr_bucket;
typedef struct ap_filter_rec_t     ap_filter_rec_t;
typedef struct ap_filter_t         ap_filter_t;
typedef struct conn_rec            conn_rec;
typedef struct request_rec         request_rec;

/* Offsets below reproduce exactly what the binary dereferences. Padding is
 * used so that only the fields actually touched are named; names are inferred
 * from behaviour, offsets are authoritative. */

struct conn_rec {                       /* r->connection */
    char                _pad0[0x80];
    apr_bucket_alloc_t *bucket_alloc;   /* 0x80 : c->bucket_alloc           */
    char                _pad1[0x9c - (0x80 + sizeof(void *))];
    int                 aborted;        /* 0x9c : read as int (==0 => live) */
};

struct request_rec {
    apr_pool_t   *pool;                 /* 0x00 : param_1[0]    */
    conn_rec     *connection;           /* 0x08 : param_1[1]    */
    char          _pad[0x1a8 - 2 * sizeof(void *)];
    ap_filter_t  *output_filters;       /* 0x1a8 : param_1[0x35] */
};

struct ap_filter_t {
    ap_filter_rec_t *frec;              /* 0x00 : filter type record  */
    void            *ctx;               /* 0x08 : OLD_WRITE context   */
    ap_filter_t     *next;              /* 0x10 : next filter in chain */
};

/* OLD_WRITE filter context: apr_palloc'd, 0x10 bytes, zero-initialised. */
struct ap_oldwrite_ctx {
    apr_bucket_brigade *bb_deferred;    /* 0x00 : lazily created buffer brigade */
    apr_bucket_brigade *bb;             /* 0x08 : brigade created with the filter */
};

/* ---- globals referenced by the slice ---- */
/* ap_filter type record identifying the OLD_WRITE filter. In the binary this
 * is an exported global; provided here so the slice links standalone. */
ap_filter_rec_t *ap_old_write_func;

/* ---- well-known external APR / httpd APIs (declarations only) ---- */
typedef apr_status_t (*apr_brigade_flush)(apr_bucket_brigade *bb, void *ctx);

extern apr_status_t  ap_filter_flush(apr_bucket_brigade *bb, void *ctx);
extern apr_bucket_brigade *apr_brigade_create(apr_pool_t *p, apr_bucket_alloc_t *list);
extern apr_status_t  apr_brigade_write(apr_bucket_brigade *b, apr_brigade_flush flush,
                                       void *ctx, const char *str, apr_size_t nbyte);
extern apr_status_t  apr_brigade_cleanup(void *data);
extern apr_bucket   *apr_bucket_transient_create(const void *buf, apr_size_t nbyte,
                                                 apr_bucket_alloc_t *list);
extern void         *apr_palloc(apr_pool_t *p, apr_size_t size);
extern apr_status_t  ap_pass_brigade(ap_filter_t *filter, apr_bucket_brigade *bucket);
extern void          ap_add_output_filter(const char *name, void *ctx,
                                          request_rec *r, conn_rec *c);

/* ---- internal (static) closure helpers ---- */
static ap_filter_t *get_old_write_filter(request_rec *r);
static int          buffer_output(request_rec *r, const char *str, apr_size_t len);

/* ============================================================= */
/* Target: ap_rwrite  (@0x00142a80)                              */
/* AP_DECLARE(int) ap_rwrite(const void *buf, int nbyte, request_rec *r) */
/* ============================================================= */
int ap_rwrite(const void *buf, int nbyte, request_rec *r)
{
    int rv;

    /* r->connection->aborted must be clear, then buffer the output. */
    if (r->connection->aborted == 0 &&
        (rv = buffer_output(r, (const char *)buf,
                            /* signed int -> long (sign-extend) -> size_t,
                             * exactly as the binary does; no bound check */
                            (apr_size_t)(long)nbyte)) == 0) {
        return nbyte;
    }
    return -1;
}

/* ============================================================= */
/* Closure: buffer_output  (FUN_00140d00 @0x00140d00)            */
/* ============================================================= */
static int buffer_output(request_rec *r, const char *str, apr_size_t len)
{
    apr_status_t rv = 0;

    if (len != 0) {
        conn_rec    *c   = r->connection;
        ap_filter_t *f   = get_old_write_filter(r);
        struct ap_oldwrite_ctx *ctx = (struct ap_oldwrite_ctx *)f->ctx;

        if (r->output_filters == f) {
            /* OLD_WRITE is the top filter: accumulate into its deferred
             * brigade, creating it on first use. */
            apr_bucket_brigade *bb = ctx->bb_deferred;
            if (bb == NULL) {
                bb = apr_brigade_create(r->pool, c->bucket_alloc);
                ctx->bb_deferred = bb;
            }
            return (int)apr_brigade_write(bb, ap_filter_flush, f->next, str, len);
        }

        /* OLD_WRITE sits below other filters: emit a transient bucket of the
         * caller's buffer and pass it down immediately. The ring insertion is
         * an inlined APR_RING_INSERT_TAIL on the brigade's sentinel, reproduced
         * here with the binary's exact offsets (bb+0x08 = sentinel head,
         * bb+0x10 = sentinel prev). The bucket's length comes straight from
         * `len` with no validation. */
        {
            long *bucket = (long *)apr_bucket_transient_create(str, len, c->bucket_alloc);
            apr_bucket_brigade *bb = ctx->bb;
            ap_filter_t *top = r->output_filters;

            bucket[0] = (long)((char *)bb + 0x08);             /* b->link.next = &sentinel */
            bucket[1] = *(long *)((char *)bb + 0x10);          /* b->link.prev = sentinel.prev */
            *(long **)(*(long *)((char *)bb + 0x10)) = bucket; /* old prev->next = b */
            *(long **)((char *)bb + 0x10) = bucket;            /* sentinel.prev = b */

            rv = ap_pass_brigade(top, bb);
            apr_brigade_cleanup(bb);
        }
    }
    return (int)rv;
}

/* ============================================================= */
/* Closure: get_old_write_filter  (FUN_00140c60 @0x00140c60)     */
/* ============================================================= */
static ap_filter_t *get_old_write_filter(request_rec *r)
{
    ap_filter_t *f = r->output_filters;

    if (f != NULL) {
        if (f->frec == ap_old_write_func) {
            return f;
        }
        while ((f = f->next) != NULL) {
            if (f->frec == ap_old_write_func) {
                return f;
            }
        }
    }

    /* Not present yet: allocate a zeroed 0x10-byte context, give it a fresh
     * brigade, and install the OLD_WRITE output filter at the top. */
    {
        struct ap_oldwrite_ctx *ctx =
            (struct ap_oldwrite_ctx *)apr_palloc(r->pool, sizeof(struct ap_oldwrite_ctx));
        ctx->bb_deferred = NULL;
        ctx->bb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
        ap_add_output_filter("OLD_WRITE", ctx, r, r->connection);
    }
    return r->output_filters;
}
