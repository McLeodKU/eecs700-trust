//! BugSpray Q2 (Apache httpd 2.4.16, Case 1) — faithful Rust port of `ap_rwrite`
//! and the minimal closure needed to make it coherent and compilable.
//!
//! Source of truth: the production binary
//!   /usr/sbin/apache2 (2.4.16-3, amd64)
//! as decompiled by Ghidra 7.0.0 (see ../ghidra/decompiled.c). Debian dbgsym
//! was consulted to recover the two static callee names:
//!   FUN_001419f0 -> buffer_output           (static)
//!   FUN_00141960 -> insert_old_write_filter (static)
//!
//! Scope: only `ap_rwrite` and its application-defined closure
//! (`buffer_output`, `insert_old_write_filter`) are translated faithfully.
//! The APR / apache runtime functions they call are modeled with clearly
//! marked in-crate stubs that preserve observable behavior (return status and,
//! crucially, the read of `len` bytes from `buf`). See translation_notes.md.

#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

// ---------------------------------------------------------------------------
// Status codes (APR / apache conventions used by the slice)
// ---------------------------------------------------------------------------

/// APR_SUCCESS == 0.
const APR_SUCCESS: i32 = 0;
/// ap_rwrite's error return: the binary returns 0xffffffff (i.e. -1 as int).
const AP_RWRITE_ERROR: i32 = -1;

/// Identity tag for the OLD_WRITE filter function. In the binary, each
/// output-filter node carries a function pointer that `insert_old_write_filter`
/// compares against the exported global `ap_old_write_func`. We model that
/// identity with this constant tag so the list walk can recognize an existing
/// OLD_WRITE node.
const AP_OLD_WRITE_FUNC: usize = 0xA817;

// ---------------------------------------------------------------------------
// Data structures recovered from the decompilation
//
// Offsets below are the byte offsets observed in Ghidra's output (field index
// in the `undefined8 *` arrays). They are recorded in comments; the Rust
// layout itself is idiomatic (not #[repr(C)]) because the port does not share
// memory with the binary.
// ---------------------------------------------------------------------------

/// `conn_rec` — only the two fields the slice reads.
struct ConnRec {
    /// conn_rec.bucket_alloc  (offset 0x80): the connection's bucket allocator.
    bucket_alloc: BucketAlloc,
    /// conn_rec.aborted       (offset 0x9c): nonzero once the client aborted.
    aborted: i32,
}

/// `request_rec` — only the fields the slice reads.
struct RequestRec {
    /// request_rec.pool            (offset 0x00): request memory pool.
    pool: Pool,
    /// request_rec.connection      (offset 0x08): owning connection.
    connection: Rc<RefCell<ConnRec>>,
    /// request_rec.output_filters  (offset 0x1a8 == index 0x35): head of the
    /// output filter chain.
    output_filters: Option<Filter>,
}

type Filter = Rc<RefCell<ApFilter>>;

/// `ap_filter_t` output-filter node. Observed field indices:
///   [0] frec/func identity (compared to ap_old_write_func)
///   [1] ctx  (old-write context)
///   [2] next (next filter toward the network)
struct ApFilter {
    func: usize,
    ctx: Rc<RefCell<OldWriteCtx>>,
    next: Option<Filter>,
}

/// The OLD_WRITE filter context. `insert_old_write_filter` allocates 0x10 bytes
/// (two pointers) via apr_palloc; both slots are used:
///   [0] brigade used when this filter IS the top output filter (lazy-created)
///   [1] brigade pre-created at insert time, used when it is NOT the top filter
struct OldWriteCtx {
    bb_top: Option<Brigade>, // ctx[0]
    bb_pre: Option<Brigade>, // ctx[1]
}

// --- Modeled APR primitives (opaque behavioral stubs) ----------------------

/// apr_pool_t* — modeled as a zero-sized token.
#[derive(Clone, Copy)]
struct Pool;

/// apr_bucket_alloc_t* — modeled as a zero-sized token.
#[derive(Clone, Copy)]
struct BucketAlloc;

/// apr_bucket_brigade — modeled as the tail-ordered list of bucket payloads
/// that the ring-insert / write operations append to.
struct Brigade {
    buckets: Vec<Vec<u8>>,
}

impl Brigade {
    fn new() -> Self {
        Brigade { buckets: Vec::new() }
    }
}

// ---------------------------------------------------------------------------
// Modeled APR / apache runtime functions (STUBS — not in experiment scope).
// Each preserves the observable behavior the slice depends on. The read of
// `len` bytes from `buf` is modeled with a bounds-checked slice access, which
// is exactly where Rust neutralizes the original over-read (see notes).
// ---------------------------------------------------------------------------

/// STUB for `apr_palloc`: allocation always succeeds for our ctx.
fn apr_palloc_ctx() -> Rc<RefCell<OldWriteCtx>> {
    Rc::new(RefCell::new(OldWriteCtx { bb_top: None, bb_pre: None }))
}

/// STUB for `apr_brigade_create`.
fn apr_brigade_create(_pool: Pool, _alloc: BucketAlloc) -> Brigade {
    Brigade::new()
}

/// STUB for `apr_brigade_cleanup`: empties the brigade.
fn apr_brigade_cleanup(bb: &mut Brigade) -> i32 {
    bb.buckets.clear();
    APR_SUCCESS
}

/// STUB for `apr_bucket_transient_create`: creates a bucket that references
/// `len` bytes of `buf`. Faithful semantics require reading those bytes; in
/// safe Rust the slice access is bounds-checked.
fn apr_bucket_transient_create(buf: &[u8], len: usize, _alloc: BucketAlloc) -> Vec<u8> {
    // Bounds-checked: panics if `len` exceeds the real buffer length (e.g. a
    // negative nbyte sign-extended to a huge size_t). This replaces the
    // original unchecked pointer+length aliasing.
    buf[..len].to_vec()
}

/// STUB for `ap_pass_brigade`: hands the brigade downstream. Models success.
fn ap_pass_brigade(_filters: &Option<Filter>, _bb: &mut Brigade) -> i32 {
    APR_SUCCESS
}

/// STUB for `apr_brigade_write`: appends `len` bytes of `buf` to the brigade,
/// flushing through `_flush_ctx` as needed. Faithful semantics read the bytes;
/// the slice access is bounds-checked.
fn apr_brigade_write(
    bb: &mut Brigade,
    _flush_ctx: &Option<Filter>,
    buf: &[u8],
    len: usize,
) -> i32 {
    // Bounds-checked read — see apr_bucket_transient_create note.
    bb.buckets.push(buf[..len].to_vec());
    APR_SUCCESS
}

/// STUB for `ap_add_output_filter("OLD_WRITE", ctx, r, c)`: prepends a new
/// OLD_WRITE filter node to the request's output filter chain and returns it.
fn ap_add_output_filter(
    r: &mut RequestRec,
    ctx: Rc<RefCell<OldWriteCtx>>,
) -> Filter {
    let f = Rc::new(RefCell::new(ApFilter {
        func: AP_OLD_WRITE_FUNC,
        ctx,
        next: r.output_filters.clone(),
    }));
    r.output_filters = Some(f.clone());
    f
}

// ---------------------------------------------------------------------------
// Closure function: insert_old_write_filter  (FUN_00141960 @ 0x00141960)
//
//   static ap_filter_t *insert_old_write_filter(request_rec *r)
//
// Walk the existing output filters for an OLD_WRITE node; if none exists,
// allocate its ctx, create a brigade into ctx[1], add the filter, and return
// the (now head) node.
// ---------------------------------------------------------------------------

fn insert_old_write_filter(r: &mut RequestRec) -> Filter {
    // plVar5 = r->output_filters
    let mut cur = r.output_filters.clone();

    // Walk the chain looking for an existing OLD_WRITE filter.
    while let Some(node) = cur {
        if node.borrow().func == AP_OLD_WRITE_FUNC {
            return node; // found existing node
        }
        cur = node.borrow().next.clone();
    }

    // Not found (LAB_0014198e): allocate ctx, pre-create brigade into ctx[1],
    // then add the OLD_WRITE output filter.
    let ctx = apr_palloc_ctx();
    {
        let (pool, alloc) = (r.pool, r.connection.borrow().bucket_alloc);
        let bb = apr_brigade_create(pool, alloc);
        ctx.borrow_mut().bb_pre = Some(bb); // puVar3[1] = bb
    }
    ap_add_output_filter(r, ctx)
}

// ---------------------------------------------------------------------------
// Closure function: buffer_output  (FUN_001419f0 @ 0x001419f0)
//
//   static apr_status_t buffer_output(request_rec *r,
//                                      const char *buf, apr_size_t len)
//
// If `len` is 0, nothing to do. Otherwise find/insert the OLD_WRITE filter. If
// it is the top output filter, write directly into its (lazily created)
// brigade; otherwise build a transient bucket and pass the brigade downstream.
// ---------------------------------------------------------------------------

fn buffer_output(r: &mut RequestRec, buf: &[u8], len: usize) -> i32 {
    // if (param_3 == 0) return 0;
    if len == 0 {
        return APR_SUCCESS;
    }

    let alloc = r.connection.borrow().bucket_alloc; // c = r->connection
    let f = insert_old_write_filter(r); // lVar5
    let ctx = f.borrow().ctx.clone(); // plVar2 = f->ctx

    // if (lVar5 != param_1[0x35])  ->  f is NOT the top output filter
    let is_top = match &r.output_filters {
        Some(top) => Rc::ptr_eq(top, &f),
        None => false,
    };

    if !is_top {
        // Build a transient bucket referencing buf[..len] and insert it at the
        // tail of ctx->bb_pre (the APR_RING_INSERT_TAIL pointer surgery in the
        // binary), then pass the request's whole filter chain downstream and
        // clean up.
        let bucket = apr_bucket_transient_create(buf, len, alloc);
        {
            let mut c = ctx.borrow_mut();
            let bb = c.bb_pre.as_mut().expect("ctx[1] brigade pre-created at insert");
            bb.buckets.push(bucket);
        }
        let filters = r.output_filters.clone();
        let rv = {
            let mut c = ctx.borrow_mut();
            let bb = c.bb_pre.as_mut().unwrap();
            let rv = ap_pass_brigade(&filters, bb);
            apr_brigade_cleanup(bb);
            rv
        };
        return rv;
    }

    // f IS the top output filter: write into ctx->bb_top, creating it lazily.
    let (pool, alloc2) = (r.pool, alloc);
    let mut c = ctx.borrow_mut();
    if c.bb_top.is_none() {
        c.bb_top = Some(apr_brigade_create(pool, alloc2));
    }
    let bb = c.bb_top.as_mut().unwrap();
    let next = f.borrow().next.clone(); // *(lVar5+0x10) == f->next (flush ctx)
    apr_brigade_write(bb, &next, buf, len)
}

// ---------------------------------------------------------------------------
// TARGET function: ap_rwrite  (@ 0x00143360)
//
//   AP_DECLARE(int) ap_rwrite(const void *buf, int nbyte, request_rec *r)
//
// Binary semantics (confirmed by disassembly):
//   if (r->connection->aborted) return -1;
//   rv = buffer_output(r, buf, (apr_size_t)(long)nbyte);  // MOVSXD ESI->RDX
//   if (rv != 0) return -1;
//   return nbyte;
//
// `buf` is a pointer with no length in C; we model it as a slice carrying the
// caller's TRUE buffer length, so the nbyte/length mismatch (the memory-safety
// defect) is observable. `nbyte` stays a signed i32, matching the ABI.
// ---------------------------------------------------------------------------

fn ap_rwrite(buf: &[u8], nbyte: i32, r: &mut RequestRec) -> i32 {
    // if (r->connection->aborted) return -1;
    if r.connection.borrow().aborted != 0 {
        return AP_RWRITE_ERROR;
    }

    // MOVSXD RDX, ESI: sign-extend the 32-bit nbyte to 64-bit, then it is used
    // as an unsigned apr_size_t length. A negative nbyte becomes a huge length.
    let len: usize = (nbyte as i64) as usize;

    // rv = buffer_output(r, buf, len);
    let rv = buffer_output(r, buf, len);

    // if (rv == 0) return nbyte; else return -1;
    if rv == APR_SUCCESS {
        nbyte
    } else {
        AP_RWRITE_ERROR
    }
}

// ---------------------------------------------------------------------------
// Minimal harness: builds a request_rec, writes a buffer, and reports the
// result. Exercises only the normal (top-filter) path so `cargo run` is clean.
// ---------------------------------------------------------------------------

fn make_request(aborted: bool) -> RequestRec {
    RequestRec {
        pool: Pool,
        connection: Rc::new(RefCell::new(ConnRec {
            bucket_alloc: BucketAlloc,
            aborted: if aborted { 1 } else { 0 },
        })),
        output_filters: None,
    }
}

fn main() {
    let data = b"Hello, BugSpray!";
    let mut r = make_request(false);

    let n = ap_rwrite(data, data.len() as i32, &mut r);
    println!("ap_rwrite returned {} (expected {})", n, data.len());

    let mut r2 = make_request(true);
    let n2 = ap_rwrite(data, data.len() as i32, &mut r2);
    println!("ap_rwrite on aborted connection returned {} (expected -1)", n2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_write_returns_nbyte() {
        let data = b"abc";
        let mut r = make_request(false);
        assert_eq!(ap_rwrite(data, 3, &mut r), 3);
    }

    #[test]
    fn aborted_returns_error() {
        let data = b"abc";
        let mut r = make_request(true);
        assert_eq!(ap_rwrite(data, 3, &mut r), AP_RWRITE_ERROR);
    }

    #[test]
    fn zero_length_is_success_and_returns_nbyte() {
        let data = b"abc";
        let mut r = make_request(false);
        assert_eq!(ap_rwrite(data, 0, &mut r), 0);
    }

    #[test]
    #[should_panic]
    fn negative_nbyte_is_neutralized_by_bounds_check() {
        // A negative nbyte sign-extends to a huge apr_size_t. In C this drives
        // an out-of-bounds read; in safe Rust the bounds-checked slice access
        // panics instead of over-reading.
        let data = b"abc";
        let mut r = make_request(false);
        let _ = ap_rwrite(data, -1, &mut r);
    }
}
