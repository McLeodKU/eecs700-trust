//! BugSpray Q2 (Apache, Case 1) — Rust port of apache2 2.4.29 `ap_rwrite`.
//!
//! Source of truth: GhidraMCP decompilation of usr/sbin/apache2 (see
//! ../../ghidra/decompiled.c). This crate translates the target function
//! `ap_rwrite` and the minimal application-defined closure it needs:
//!
//!   ap_rwrite            @ 0x00142a80  (target, exported symbol)
//!   FUN_00140d00         @ 0x00140d00  (static "buffer_output")
//!   FUN_00140c60         @ 0x00140c60  (static "get_old_write_filter")
//!   ap_pass_brigade      @ 0x0013ee70  (modeled stub)
//!   ap_add_output_filter @ 0x0013ec60  (modeled stub)
//!
//! The APR / libaprutil callees (apr_brigade_create, apr_brigade_write,
//! apr_bucket_transient_create, apr_brigade_cleanup, apr_palloc) are EXTERNAL
//! imports with no body in the binary; they are modeled with faithful Rust
//! equivalents, not translated.
//!
//! Struct field offsets were recovered from the decompiled pointer arithmetic
//! (see translation_notes.md). The payload is kept as a raw pointer + signed
//! `c_int` length at the public boundary to preserve the original ABI, data
//! width and signedness (the `(long)nbyte` sign-extension in particular).

use std::cell::RefCell;
use std::os::raw::{c_int, c_void};
use std::rc::Rc;

/// APR_SUCCESS.
const APR_SUCCESS: c_int = 0;

/// Sentinel identity for the OLD_WRITE filter's `frec` (ap_filter_rec_t*).
/// In the binary this is the global `ap_old_write_func`, compared against
/// `filter->frec` (offset 0) while walking the output-filter chain.
const AP_OLD_WRITE_FUNC: usize = 0x01d;

// ---------------------------------------------------------------------------
// Data structures (offsets recovered from the Ghidra decompilation)
// ---------------------------------------------------------------------------

/// apr_bucket_alloc_t* — opaque allocator handle (conn_rec+0x80).
#[derive(Debug)]
struct BucketAlloc;

/// apr_pool_t* — modeled as an opaque marker (request_rec+0x00 == r->pool).
#[derive(Debug)]
struct Pool;

/// conn_rec (reached via request_rec+0x08).
#[derive(Debug)]
struct ConnRec {
    /// conn_rec+0x80
    bucket_alloc: Rc<BucketAlloc>,
    /// conn_rec+0x9c — the `aborted` flag read by ap_rwrite.
    aborted: c_int,
}

/// request_rec (ap_rwrite param_3 / buffer_output param_1).
#[derive(Debug)]
struct RequestRec {
    /// request_rec+0x00 — r->pool (`*param_1`).
    pool: Pool,
    /// request_rec+0x08 — r->connection (`param_1[1]`).
    connection: Rc<RefCell<ConnRec>>,
    /// request_rec+0x1a8 — r->output_filters (`param_1[0x35]`).
    output_filters: Option<Rc<RefCell<Filter>>>,
}

/// ap_filter_t.
#[derive(Debug)]
struct Filter {
    /// filter+0x00 — frec identity (compared to AP_OLD_WRITE_FUNC).
    frec: usize,
    /// filter+0x08 — ctx (only the OLD_WRITE filter carries an OldWriteCtx).
    ctx: Option<Rc<RefCell<OldWriteCtx>>>,
    /// filter+0x10 — next filter in the chain (also used as the flush ctx).
    next: Option<Rc<RefCell<Filter>>>,
}

/// The 16-byte OLD_WRITE filter context (apr_palloc'd, zeroed, in the binary).
#[derive(Debug, Default)]
struct OldWriteCtx {
    /// ctx+0x00 — lazily created brigade used on the "we are the top filter" path.
    bb_fast: Option<Brigade>,
    /// ctx+0x08 — brigade created in get_old_write_filter, used on the pass path.
    bb_main: Brigade,
}

/// apr_bucket_brigade — modeled as an ordered list of buckets.
#[derive(Debug, Default)]
struct Brigade {
    buckets: Vec<Bucket>,
}

/// apr_bucket — only the two kinds this slice produces are modeled.
#[derive(Debug)]
enum Bucket {
    /// apr_bucket_transient_create: references caller memory, no copy.
    Transient { ptr: *const u8, len: usize },
    /// data copied into the brigade by apr_brigade_write.
    Heap(Vec<u8>),
}

/// Flush callback type for apr_brigade_write (models ap_filter_flush).
type FlushFn = fn(&mut Brigade, Option<Rc<RefCell<Filter>>>) -> c_int;

// ---------------------------------------------------------------------------
// Modeled APR / libaprutil boundary (EXTERNAL imports — not translated)
// ---------------------------------------------------------------------------

fn apr_brigade_create(_pool: &Pool, _alloc: &Rc<BucketAlloc>) -> Brigade {
    Brigade::default()
}

fn apr_bucket_transient_create(data: *const u8, len: usize, _alloc: &Rc<BucketAlloc>) -> Bucket {
    // Transient bucket = a (ptr,len) view of caller memory, no copy. Faithful.
    Bucket::Transient { ptr: data, len }
}

fn apr_brigade_write(
    bb: &mut Brigade,
    _flush: FlushFn,
    _flush_ctx: Option<Rc<RefCell<Filter>>>,
    data: *const u8,
    len: usize,
) -> c_int {
    // Models libaprutil's memcpy of `len` bytes from `data` into a heap bucket.
    // This is the ONLY site that reads caller-supplied memory, and it is the
    // exact point at which the original signed-int length (sign-extended to
    // size_t by ap_rwrite) would reach a memcpy inside libaprutil. The harness
    // only ever supplies a valid (ptr,len) pair, so no over-read is performed.
    // SAFETY: `data` points to at least `len` valid bytes for the lifetime of
    // this call, as guaranteed by the caller contract (and the harness).
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    bb.buckets.push(Bucket::Heap(bytes.to_vec()));
    APR_SUCCESS
}

fn apr_brigade_cleanup(bb: &mut Brigade) {
    // Destroys/clears all buckets in the brigade.
    bb.buckets.clear();
}

/// ap_filter_flush (global function pointer used as the flush callback).
/// Modeled as a no-op that reports success.
fn ap_filter_flush(_bb: &mut Brigade, _next: Option<Rc<RefCell<Filter>>>) -> c_int {
    APR_SUCCESS
}

// ---------------------------------------------------------------------------
// In-binary closure functions modeled as faithful stubs
// ---------------------------------------------------------------------------

/// ap_pass_brigade @ 0x0013ee70.
///
/// In the binary this walks the brigade for a trailing EOS bucket (setting the
/// per-connection `aborted`/eos flag) and then performs an indirect call into
/// the next output filter (`(**(f->frec->filter_func))()`, an unrecovered
/// jumptable). The downstream filter chain is out of scope, so this is modeled
/// as a successful dispatch. Returns APR_SUCCESS, or 0xffffff9c (-100) when the
/// filter pointer is null, matching the decompiled early return.
fn ap_pass_brigade(filter: &Option<Rc<RefCell<Filter>>>, _bb: &Brigade) -> c_int {
    match filter {
        Some(_f) => APR_SUCCESS,
        None => 0xffffff9c_u32 as c_int, // -100 (AP style error)
    }
}

/// ap_add_output_filter @ 0x0013ec60 (thunk to FUN_0013e6e0).
///
/// Inserts a new filter at the head of r->output_filters. Modeled to attach the
/// OLD_WRITE filter with its freshly built context.
fn ap_add_output_filter(frec: usize, ctx: Rc<RefCell<OldWriteCtx>>, r: &Rc<RefCell<RequestRec>>) {
    let old_head = r.borrow().output_filters.clone();
    let f = Rc::new(RefCell::new(Filter {
        frec,
        ctx: Some(ctx),
        next: old_head,
    }));
    r.borrow_mut().output_filters = Some(f);
}

// ---------------------------------------------------------------------------
// Translated application functions
// ---------------------------------------------------------------------------

/// FUN_00140c60 @ 0x00140c60 — "get_old_write_filter".
///
/// Walk r->output_filters looking for the OLD_WRITE filter (frec ==
/// ap_old_write_func); if absent, allocate a zeroed ctx, create its brigade and
/// insert the filter, then return the (new) head of the filter chain.
fn get_old_write_filter(r: &Rc<RefCell<RequestRec>>) -> Rc<RefCell<Filter>> {
    // plVar2 = r->output_filters; if (plVar2 != 0) { walk frec == ap_old_write_func }
    let mut cur = r.borrow().output_filters.clone();
    while let Some(f) = cur {
        if f.borrow().frec == AP_OLD_WRITE_FUNC {
            return f;
        }
        cur = f.borrow().next.clone();
    }

    // Not found: apr_palloc(r->pool, 0x10) zeroed ctx; brigade = apr_brigade_create(...).
    let bb = {
        let rr = r.borrow();
        let alloc = rr.connection.borrow().bucket_alloc.clone();
        apr_brigade_create(&rr.pool, &alloc)
    };
    let ctx = Rc::new(RefCell::new(OldWriteCtx {
        bb_fast: None,
        bb_main: bb,
    }));
    ap_add_output_filter(AP_OLD_WRITE_FUNC, ctx, r);

    // return r->output_filters (now the newly inserted OLD_WRITE head).
    r.borrow().output_filters.clone().expect("output_filters set by ap_add_output_filter")
}

/// FUN_00140d00 @ 0x00140d00 — "buffer_output".
///
/// `len` arrives already sign-extended from ap_rwrite's `(long)nbyte`.
fn buffer_output(r: &Rc<RefCell<RequestRec>>, buf: *const u8, len: usize) -> c_int {
    // if (param_3 == 0) return 0;   (param_3 is the length here)
    if len == 0 {
        return APR_SUCCESS;
    }

    // conn_rec *c = r->connection; f = get_old_write_filter(r); ctx = f->ctx.
    let c = r.borrow().connection.clone();
    let f = get_old_write_filter(r);
    let ctx = f
        .borrow()
        .ctx
        .clone()
        .expect("OLD_WRITE filter always carries a ctx");

    // if (r->output_filters == f)  — are we the top output filter?
    let is_top = match &r.borrow().output_filters {
        Some(of) => Rc::ptr_eq(of, &f),
        None => false,
    };

    if is_top {
        // Fast path: apr_brigade_write into ctx->bb_fast (lazily created).
        if ctx.borrow().bb_fast.is_none() {
            let rr = r.borrow();
            let alloc = c.borrow().bucket_alloc.clone();
            let bb = apr_brigade_create(&rr.pool, &alloc);
            drop(rr);
            ctx.borrow_mut().bb_fast = Some(bb);
        }
        let flush_ctx = f.borrow().next.clone(); // *(f+0x10) — the next filter
        let mut cb = ctx.borrow_mut();
        let bb = cb.bb_fast.as_mut().unwrap();
        return apr_brigade_write(bb, ap_filter_flush, flush_ctx, buf, len);
    }

    // Slow path: transient bucket -> APR_BRIGADE_INSERT_TAIL(ctx->bb_main) ->
    // ap_pass_brigade(r->output_filters) -> apr_brigade_cleanup(ctx->bb_main).
    let bucket = {
        let alloc = c.borrow().bucket_alloc.clone();
        apr_bucket_transient_create(buf, len, &alloc)
    };
    ctx.borrow_mut().bb_main.buckets.push(bucket);

    let of = r.borrow().output_filters.clone();
    let rv = ap_pass_brigade(&of, &ctx.borrow().bb_main);
    apr_brigade_cleanup(&mut ctx.borrow_mut().bb_main);
    rv
}

/// ap_rwrite @ 0x00142a80 (TARGET).
///
/// ```c
/// int ap_rwrite(const void *buf, int nbyte, request_rec *r) {
///     if (r->connection->aborted == 0 &&
///         buffer_output(r, buf, (apr_size_t)nbyte) == APR_SUCCESS)
///         return nbyte;
///     return -1;
/// }
/// ```
///
/// `buf`/`nbyte` are kept as a raw pointer + signed `c_int` to preserve the
/// original ABI, data width and signedness. `nbyte as i64 as usize` reproduces
/// the `(long)nbyte` sign-extension exactly.
fn ap_rwrite(buf: *const c_void, nbyte: c_int, r: &Rc<RefCell<RequestRec>>) -> c_int {
    let aborted = r.borrow().connection.borrow().aborted;
    if aborted == 0 {
        let rv = buffer_output(r, buf as *const u8, nbyte as i64 as usize);
        if rv == APR_SUCCESS {
            return nbyte;
        }
    }
    -1
}

// ---------------------------------------------------------------------------
// Minimal harness (not part of the binary) — exercises the translated slice.
// ---------------------------------------------------------------------------

fn new_request() -> Rc<RefCell<RequestRec>> {
    let conn = Rc::new(RefCell::new(ConnRec {
        bucket_alloc: Rc::new(BucketAlloc),
        aborted: 0,
    }));
    Rc::new(RefCell::new(RequestRec {
        pool: Pool,
        connection: conn,
        output_filters: None,
    }))
}

/// Count bytes recorded across every brigade reachable from the OLD_WRITE ctx.
fn buffered_len(r: &Rc<RefCell<RequestRec>>) -> usize {
    let mut cur = r.borrow().output_filters.clone();
    while let Some(f) = cur {
        if f.borrow().frec == AP_OLD_WRITE_FUNC {
            if let Some(ctx) = &f.borrow().ctx {
                let c = ctx.borrow();
                let mut n = 0;
                if let Some(bb) = &c.bb_fast {
                    n += bb.buckets.iter().map(bucket_len).sum::<usize>();
                }
                n += c.bb_main.buckets.iter().map(bucket_len).sum::<usize>();
                return n;
            }
        }
        cur = f.borrow().next.clone();
    }
    0
}

fn bucket_len(b: &Bucket) -> usize {
    match b {
        Bucket::Transient { len, .. } => *len,
        Bucket::Heap(v) => v.len(),
    }
}

fn main() {
    // Case A: normal write. No pre-existing filters => OLD_WRITE is the top
    // filter => fast path (apr_brigade_write, data copied into bb_fast).
    let data = b"hello, apache";
    let r = new_request();
    let rv = ap_rwrite(data.as_ptr() as *const c_void, data.len() as c_int, &r);
    println!("case A rv            = {} (expect {})", rv, data.len());
    println!("case A buffered bytes= {} (expect {})", buffered_len(&r), data.len());

    // Case B: aborted connection => ap_rwrite returns -1, nothing buffered.
    let r2 = new_request();
    r2.borrow().connection.borrow_mut().aborted = 1;
    let rv2 = ap_rwrite(data.as_ptr() as *const c_void, data.len() as c_int, &r2);
    println!("case B rv            = {} (expect -1)", rv2);

    // Case C: zero-length write => buffer_output returns APR_SUCCESS, rv == 0.
    let rv3 = ap_rwrite(data.as_ptr() as *const c_void, 0, &new_request());
    println!("case C rv            = {} (expect 0)", rv3);

    // Case D: second write reuses the already-installed OLD_WRITE filter.
    let rv4 = ap_rwrite(data.as_ptr() as *const c_void, 5, &r);
    println!("case D rv            = {} (expect 5)", rv4);
    println!("case D buffered bytes= {} (expect {})", buffered_len(&r), data.len() + 5);
}
