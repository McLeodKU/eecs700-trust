//! BugSpray Q2, Case 2 — direct binary->Rust recompilation (no decompiler).
//!
//! Target:  ap_rwrite  @ 0x0013f9e0  (Apache httpd 2.4.23, amd64)
//! Closure: buffer_output (0x0013e230), insert_old_write_filter (0x0013e190),
//!          ap_filter_flush (0x0013c3f0), and APR/core callees modeled as stubs.
//!
//! Recovered purely from Ghidra machine-level views (disassembly, symbols,
//! strings, xrefs, data). No Ghidra decompiler output was used, and no
//! intermediate C reconstruction was written.
//!
//! The port reproduces the observable control/data flow of the original:
//!   ap_rwrite(buf, nbyte, r):
//!       if r->connection->aborted: return -1
//!       if buffer_output(r, buf, (apr_size_t)nbyte) != APR_SUCCESS: return -1
//!       return nbyte
//! Note the `MOVSXD RDX,ESI` in the target: the signed `int nbyte` is
//! SIGN-EXTENDED into the 64-bit `apr_size_t len`. That signed->unsigned
//! widening is the latent memory-safety hazard (see translation_notes.md).

use std::rc::Rc;

// ---- APR status type ------------------------------------------------------
type AprStatus = i32; // apr_status_t
const APR_SUCCESS: AprStatus = 0;

// ---------------------------------------------------------------------------
// Data structures, recovered from the field offsets read in the disassembly.
// ---------------------------------------------------------------------------

/// conn_rec. Only the fields ap_rwrite / buffer_output touch are modeled:
///   +0x80 : bucket_alloc   (apr_bucket_alloc_t*)
///   +0x9c : aborted        (unsigned int bitfield group; nonzero => aborted)
struct ConnRec {
    bucket_alloc: Rc<BucketAlloc>, // conn_rec+0x80
    aborted: u32,                  // conn_rec+0x9c
}

/// apr_bucket_alloc_t — opaque allocator handle; only its identity matters here.
struct BucketAlloc;

/// request_rec. Modeled fields:
///   +0x00  : pool            (apr_pool_t*; modeled implicitly by Rust ownership)
///   +0x08  : connection      (conn_rec*)
///   +0x1a8 : output_filters  (ap_filter_t*, head of the output filter chain)
struct RequestRec {
    connection: ConnRec,          // request_rec+0x08
    output_filters: Vec<Filter>,  // request_rec+0x1a8 (index 0 == chain head)
}

/// ap_filter_rec_t — filter type record. buffer_output / insert_old_write_filter
/// only compare its *identity* (pointer) against the global `ap_old_write_func`,
/// so a name tag is sufficient here.
#[derive(PartialEq)]
struct FilterRec {
    name: &'static str,
}

/// ap_filter_t. Observed offsets:
///   +0x00 : frec   (ap_filter_rec_t*)
///   +0x08 : ctx    (void*  -> OldWriteCtx)
///   +0x10 : next   (ap_filter_t*)
struct Filter {
    frec: Rc<FilterRec>, // filter+0x00
    ctx: OldWriteCtx,    // filter+0x08
    // `next` (filter+0x10) is represented by ordering within output_filters.
}

/// The 16-byte context apr_palloc'd by insert_old_write_filter (ESI=0x10).
/// Observed slots:
///   +0x00 : brigade used by the buffered "write" path   (lazily created)
///   +0x08 : brigade created at insert time, used by the "flush" path
struct OldWriteCtx {
    bb0: Option<Brigade>, // ctx+0x00
    bb8: Option<Brigade>, // ctx+0x08
}

/// apr_bucket_brigade — modeled as its observable payload: an ordered list of
/// buckets plus a liveness flag toggled by cleanup.
struct Brigade {
    buckets: Vec<Bucket>,
    cleaned: bool,
}

impl Brigade {
    fn new() -> Brigade {
        Brigade { buckets: Vec::new(), cleaned: false }
    }
}

/// apr_bucket — only the bytes carried are observable for this slice.
struct Bucket {
    data: Vec<u8>,
}

// Global: ap_old_write_func @ 0x0039ee80 — the frec identity for "OLD_WRITE".
fn ap_old_write_func() -> Rc<FilterRec> {
    thread_local! {
        static F: Rc<FilterRec> = Rc::new(FilterRec { name: "OLD_WRITE" });
    }
    F.with(|f| f.clone())
}

// ---------------------------------------------------------------------------
// APR / httpd core callees — faithful behavioral stubs (not recompiled; see
// function_inventory.csv). Each models only what the target slice observes.
// ---------------------------------------------------------------------------

/// apr_brigade_create(pool, alloc) @ 0x00131f90
fn apr_brigade_create(_alloc: &Rc<BucketAlloc>) -> Brigade {
    Brigade::new()
}

/// apr_brigade_cleanup(bb) @ 0x00132280 — destroys all buckets in the brigade.
fn apr_brigade_cleanup(bb: &mut Brigade) {
    bb.buckets.clear();
    bb.cleaned = true;
}

/// apr_bucket_transient_create(buf, len, alloc) @ 0x00131ae0
/// The real APR transient bucket stores (pointer, length) WITHOUT copying.
/// `buf` is the caller's memory; `len` is authoritative. Slicing `buf[..len]`
/// is the faithful materialization and is where Rust's bounds check applies.
fn apr_bucket_transient_create(buf: &[u8], len: usize, _alloc: &Rc<BucketAlloc>) -> Bucket {
    Bucket { data: buf[..len].to_vec() }
}

/// apr_brigade_write(bb, flush, ctx, str, nbyte) @ 0x00132300
/// Appends `nbyte` bytes of `str` to `bb` (ignoring the flush threshold, which
/// is not observable for a single small write). `str[..nbyte]` is bounds-checked.
fn apr_brigade_write(bb: &mut Brigade, str_: &[u8], nbyte: usize) -> AprStatus {
    bb.buckets.push(Bucket { data: str_[..nbyte].to_vec() });
    APR_SUCCESS
}

/// ap_pass_brigade(filter, bb) @ 0x0013c390 — sends `bb` down the filter chain.
/// Stub: records that the brigade's payload was passed and reports success.
fn ap_pass_brigade(_next_filter_name: &str, bb: &Brigade) -> AprStatus {
    let _passed: usize = bb.buckets.iter().map(|b| b.data.len()).sum();
    APR_SUCCESS
}

/// ap_add_output_filter("OLD_WRITE", ctx, r, c) @ 0x0013c180
/// Prepends a new filter (becoming the chain head, index 0).
fn ap_add_output_filter(frec: Rc<FilterRec>, ctx: OldWriteCtx, r: &mut RequestRec) {
    r.output_filters.insert(0, Filter { frec, ctx });
}

// ---------------------------------------------------------------------------
// ap_filter_flush  @ 0x0013c3f0   (closure)
//   apr_status_t ap_filter_flush(apr_bucket_brigade *bb, void *ctx)
// Disasm: swap args, rv = ap_pass_brigade(ctx /*filter*/, bb);
//         apr_brigade_cleanup(bb); return rv;
// Provided for completeness; it is the flush callback apr_brigade_write would
// invoke on threshold. Not reached by the single-write harness below.
// ---------------------------------------------------------------------------
#[allow(dead_code)]
fn ap_filter_flush(bb: &mut Brigade, next_filter_name: &str) -> AprStatus {
    let rv = ap_pass_brigade(next_filter_name, bb);
    apr_brigade_cleanup(bb);
    rv
}

// ---------------------------------------------------------------------------
// insert_old_write_filter  @ 0x0013e190   (closure)
//   ap_filter_t *insert_old_write_filter(request_rec *r)
// Walks r->output_filters for a filter whose frec == ap_old_write_func; if
// found, returns it. Otherwise apr_palloc's a 16-byte ctx {0,0}, stores a
// freshly created brigade at ctx+0x08, ap_add_output_filter("OLD_WRITE"...),
// and returns the (new head) filter.
// Returns the index of the filter in r->output_filters (pointer modeled as index).
// ---------------------------------------------------------------------------
fn insert_old_write_filter(r: &mut RequestRec) -> usize {
    let owf = ap_old_write_func();
    if let Some(idx) = r.output_filters.iter().position(|f| f.frec == owf) {
        return idx;
    }
    // Not present: create context and brigade, add the filter at the head.
    let bb = apr_brigade_create(&r.connection.bucket_alloc); // stored at ctx+0x08
    let ctx = OldWriteCtx { bb0: None, bb8: Some(bb) };
    ap_add_output_filter(owf, ctx, r);
    0 // ap_add_output_filter prepends => new filter is the head (index 0)
}

// ---------------------------------------------------------------------------
// buffer_output  @ 0x0013e230   (closure)
//   apr_status_t buffer_output(request_rec *r, const char *str, apr_size_t len)
// ---------------------------------------------------------------------------
fn buffer_output(r: &mut RequestRec, str_: &[u8], len: usize) -> AprStatus {
    // if (len == 0) return APR_SUCCESS;   (TEST RDX,RDX ; JNZ)
    if len == 0 {
        return APR_SUCCESS;
    }

    let f = insert_old_write_filter(r);
    // CMP f, r->output_filters ; JZ (head) -> buffered path, else flush path.
    let is_head = f == 0;

    if is_head {
        // ---- buffered write path (0x13e2d0) : uses ctx+0x00 (bb0) ----------
        if r.output_filters[f].ctx.bb0.is_none() {
            // lazily create brigade, store at ctx+0x00
            let bb = apr_brigade_create(&r.connection.bucket_alloc);
            r.output_filters[f].ctx.bb0 = Some(bb);
        }
        // tail-call apr_brigade_write(ctx->bb0, ap_filter_flush, f->next, str, len)
        let bb = r.output_filters[f].ctx.bb0.as_mut().unwrap();
        apr_brigade_write(bb, str_, len)
    } else {
        // ---- immediate flush path (0x13e282) : uses ctx+0x08 (bb8) ---------
        let bucket_alloc = r.connection.bucket_alloc.clone();
        // b = apr_bucket_transient_create(str, len, c->bucket_alloc)
        let b = apr_bucket_transient_create(str_, len, &bucket_alloc);
        // APR_BRIGADE_INSERT_TAIL(ctx->bb8, b)
        {
            let bb = r.output_filters[f].ctx.bb8.as_mut().expect("bb8 set at insert");
            bb.buckets.push(b);
        }
        // rv = ap_pass_brigade(r->output_filters /*head*/, ctx->bb8)
        let head_name = r.output_filters[0].frec.name;
        let rv = {
            let bb = r.output_filters[f].ctx.bb8.as_ref().unwrap();
            ap_pass_brigade(head_name, bb)
        };
        // apr_brigade_cleanup(ctx->bb8)
        let bb = r.output_filters[f].ctx.bb8.as_mut().unwrap();
        apr_brigade_cleanup(bb);
        rv
    }
}

// ---------------------------------------------------------------------------
// ap_rwrite  @ 0x0013f9e0   (TARGET)
//   int ap_rwrite(const void *buf, int nbyte, request_rec *r)
// ---------------------------------------------------------------------------
fn ap_rwrite(buf: &[u8], nbyte: i32, r: &mut RequestRec) -> i32 {
    // RAX = r->connection ; EAX = connection->aborted ; if (aborted) return -1
    if r.connection.aborted != 0 {
        return -1;
    }
    // MOVSXD RDX,ESI : sign-extend the signed `int nbyte` into apr_size_t.
    // Faithful to the binary: a negative nbyte becomes a huge length.
    let len = nbyte as i64 as usize;

    // if (buffer_output(r, buf, len) != APR_SUCCESS) return -1;
    if buffer_output(r, buf, len) != APR_SUCCESS {
        return -1;
    }
    // return nbyte;
    nbyte
}

// ---------------------------------------------------------------------------
// Minimal harness to make the slice build and exercise the normal path.
// ---------------------------------------------------------------------------
fn make_request(aborted: u32) -> RequestRec {
    RequestRec {
        connection: ConnRec { bucket_alloc: Rc::new(BucketAlloc), aborted },
        output_filters: Vec::new(),
    }
}

fn buffered_len(r: &RequestRec) -> usize {
    r.output_filters
        .get(0)
        .and_then(|f| f.ctx.bb0.as_ref())
        .map(|bb| bb.buckets.iter().map(|b| b.data.len()).sum())
        .unwrap_or(0)
}

fn main() {
    // Normal write: 5 bytes, connection live.
    let mut r = make_request(0);
    let payload = b"hello";
    let n = ap_rwrite(payload, payload.len() as i32, &mut r);
    println!("ap_rwrite(\"hello\", 5) = {} ; buffered = {} bytes", n, buffered_len(&r));
    assert_eq!(n, 5);
    assert_eq!(buffered_len(&r), 5);

    // A second write appends into the same old_write filter brigade.
    let n2 = ap_rwrite(b" world", 6, &mut r);
    println!("ap_rwrite(\" world\", 6) = {} ; buffered = {} bytes", n2, buffered_len(&r));
    assert_eq!(n2, 6);
    assert_eq!(buffered_len(&r), 11);

    // Aborted connection: returns -1 without buffering (first guard).
    let mut ra = make_request(1);
    let na = ap_rwrite(b"x", 1, &mut ra);
    println!("ap_rwrite on aborted connection = {}", na);
    assert_eq!(na, -1);

    // len == 0 short-circuits in buffer_output with APR_SUCCESS; returns nbyte.
    let mut r0 = make_request(0);
    let nz = ap_rwrite(b"", 0, &mut r0);
    println!("ap_rwrite(\"\", 0) = {}", nz);
    assert_eq!(nz, 0);

    println!("all checks passed");
}
