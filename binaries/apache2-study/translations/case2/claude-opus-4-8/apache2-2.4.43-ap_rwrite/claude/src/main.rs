//! BugSpray Q2 Case 2 — Apache httpd 2.4.43 `ap_rwrite` recompiled directly to
//! Rust from the amd64 binary (GhidraMCP machine-level views only; no decompiler
//! output, no intermediate C).
//!
//! Translated slice (see ghidra/disassembly.asm for the evidence):
//!   * ap_rwrite        @ 0x00144e00  (target)
//!   * buffer_output    @ 0x00142c50  (closure, FUN_00142c50)
//!   * insert_old_write @ 0x00142bc0  (closure, FUN_00142bc0)
//!   * ap_filter_flush  @ 0x00140c80  (closure)
//!
//! APR / Apache-core callees (apr_brigade_*, apr_bucket_transient_create,
//! apr_palloc, ap_pass_brigade, ap_add_output_filter) are modeled with Rust
//! equivalents that preserve the observable data path (bytes str[..len] are
//! consumed into a brigade). They are marked `// MODEL` below.

// ===========================================================================
// Modeled APR / Apache-core types
// ===========================================================================

/// `apr_status_t`. 0 == APR_SUCCESS; any other value is an error.
type AprStatus = i32;
const APR_SUCCESS: AprStatus = 0;

/// `apr_pool_t` — opaque pool. MODEL: a marker; real allocation is irrelevant
/// to the control/data flow of ap_rwrite.
struct Pool;

/// `apr_bucket_alloc_t` — opaque bucket allocator. MODEL: marker.
struct BucketAlloc;

/// `apr_bucket_brigade` — ordered list of byte chunks ("buckets").
/// MODEL: a Vec of owned byte chunks; faithful for observing what gets written.
#[derive(Default)]
struct BucketBrigade {
    buckets: Vec<Vec<u8>>,
}

/// `old_write_filter_ctx` — the 16-byte ctx that insert_old_write allocates
/// via apr_palloc(pool, 16) and zeroes. Two pointer-sized slots are used by the
/// binary:
///   offset 0x0: `bb`     — lazily-created brigade for buffered apr_brigade_write
///   offset 0x8: `tmp_bb` — brigade created at install time, used by the
///                          transient-bucket + ap_pass_brigade path
#[derive(Default)]
struct OldWriteCtx {
    bb: Option<BucketBrigade>,     // ctx + 0x0
    tmp_bb: Option<BucketBrigade>, // ctx + 0x8
}

/// `ap_filter_t` — one node of the output filter chain.
/// Layout used by the binary: frec @0x0, ctx @0x8, next @0x10.
struct Filter {
    frec_name: &'static str,       // f->frec identity (compared against OLD_WRITE)
    ctx: OldWriteCtx,              // f->ctx
    // `next` is modeled implicitly by position in RequestRec::output_filters.
}

/// `conn_rec` — only the fields ap_rwrite / buffer_output touch.
struct ConnRec {
    /// conn->aborted, read as the 32-bit word at conn+0x9c; nonzero => aborted.
    aborted: u32,
    /// conn->bucket_alloc @ 0x80.
    bucket_alloc: BucketAlloc,
}

/// `request_rec` — only the fields the slice touches.
/// Layout used by the binary: pool @0x0, connection @0x8, output_filters @0x1a8.
struct RequestRec {
    pool: Pool,
    connection: ConnRec,
    /// output_filters @ 0x1a8; head of the chain is index 0.
    output_filters: Vec<Filter>,
    /// Sink recording everything handed to ap_pass_brigade (what the client sees).
    sent: Vec<u8>,
}

impl RequestRec {
    fn new() -> Self {
        RequestRec {
            pool: Pool,
            connection: ConnRec { aborted: 0, bucket_alloc: BucketAlloc },
            output_filters: Vec::new(),
            sent: Vec::new(),
        }
    }
}

const OLD_WRITE: &str = "OLD_WRITE";

// ===========================================================================
// Modeled APR / Apache-core functions (behavioral equivalents)
// ===========================================================================

/// MODEL: apr_palloc + zeroing is implicit in `OldWriteCtx::default()`.
fn apr_brigade_create(_pool: &Pool, _alloc: &BucketAlloc) -> BucketBrigade {
    BucketBrigade::default()
}

/// MODEL: apr_bucket_transient_create(str, len, alloc).
/// A transient bucket references `len` bytes of `data`. Reading those bytes is
/// the memory-sensitive operation: `data[..len]` is bounds-checked by Rust.
fn apr_bucket_transient_create(data: &[u8], len: usize, _alloc: &BucketAlloc) -> Vec<u8> {
    data[..len].to_vec()
}

/// MODEL: apr_brigade_write(bb, flush, flush_ctx, str, len).
/// Appends `len` bytes of `str` to the brigade. `str[..len]` is bounds-checked.
/// The real routine would invoke `flush` when the brigade exceeds a heap
/// threshold; for the sizes exercised here no flush occurs, so the callback is
/// accepted and recorded as wired but not driven (documented simplification).
fn apr_brigade_write(
    bb: &mut BucketBrigade,
    _flush: FlushFn,
    _flush_ctx: usize,
    data: &[u8],
    len: usize,
) -> AprStatus {
    bb.buckets.push(data[..len].to_vec());
    APR_SUCCESS
}

/// MODEL: apr_brigade_cleanup — delete all buckets, keep the brigade.
fn apr_brigade_cleanup(bb: &mut BucketBrigade) -> AprStatus {
    bb.buckets.clear();
    APR_SUCCESS
}

/// `apr_brigade_flush` callback type (ap_filter_flush matches it).
type FlushFn = fn(&mut RequestRec, &mut BucketBrigade) -> AprStatus;

/// MODEL: ap_pass_brigade(output_filters, bb) — sends the brigade down the
/// filter chain. Here it drains the brigade into the recorded client sink.
fn ap_pass_brigade(r: &mut RequestRec, bb: &mut BucketBrigade) -> AprStatus {
    for chunk in bb.buckets.drain(..) {
        r.sent.extend_from_slice(&chunk);
    }
    APR_SUCCESS
}

// ===========================================================================
// ap_filter_flush  @ 0x00140c80
// ===========================================================================

/// `apr_status_t ap_filter_flush(apr_bucket_brigade *bb, void *ctx)`
/// Binary: rv = ap_pass_brigade(f, bb); apr_brigade_cleanup(bb); return rv.
fn ap_filter_flush(r: &mut RequestRec, bb: &mut BucketBrigade) -> AprStatus {
    let rv = ap_pass_brigade(r, bb);
    apr_brigade_cleanup(bb);
    rv
}

// ===========================================================================
// insert_old_write  @ 0x00142bc0  (FUN_00142bc0)
// ===========================================================================

/// Finds the OLD_WRITE output filter; if absent, installs it at the head of the
/// chain with a freshly-created `tmp_bb`. Returns the filter's index
/// (head == 0), modeling the returned `ap_filter_t *`.
fn insert_old_write(r: &mut RequestRec) -> usize {
    // Walk r->output_filters looking for f->frec == ap_old_write_func.
    for (i, f) in r.output_filters.iter().enumerate() {
        if f.frec_name == OLD_WRITE {
            return i;
        }
    }
    // Not found: apr_palloc(16) + zero (OldWriteCtx::default), create tmp_bb,
    // ap_add_output_filter("OLD_WRITE", ctx, r, c) -> inserted at head.
    let tmp_bb = apr_brigade_create(&r.pool, &r.connection.bucket_alloc);
    let filter = Filter {
        frec_name: OLD_WRITE,
        ctx: OldWriteCtx { bb: None, tmp_bb: Some(tmp_bb) },
    };
    r.output_filters.insert(0, filter); // ap_add_output_filter places it at head
    0
}

// ===========================================================================
// buffer_output  @ 0x00142c50  (FUN_00142c50)
// ===========================================================================

/// `static apr_status_t buffer_output(request_rec *r, const char *str, apr_size_t len)`
fn buffer_output(r: &mut RequestRec, str_: &[u8], len: usize) -> AprStatus {
    let mut rv: AprStatus = APR_SUCCESS; // XOR R12D,R12D

    if len == 0 {
        // TEST RDX,RDX ; JZ -> return APR_SUCCESS
        return rv;
    }

    // f = insert_old_write(r)
    let f_idx = insert_old_write(r);

    // CMP [r+0x1a8], f  ==>  is the OLD_WRITE filter the head filter?
    let is_head = f_idx == 0;

    if is_head {
        // ---- buffered path: apr_brigade_write into ctx->bb (ctx+0) ----
        // Lazily create ctx->bb if NULL (JZ 0x142d20 -> apr_brigade_create).
        if r.output_filters[f_idx].ctx.bb.is_none() {
            let bb = apr_brigade_create(&r.pool, &r.connection.bucket_alloc);
            r.output_filters[f_idx].ctx.bb = Some(bb);
        }
        // apr_brigade_write(bb, ap_filter_flush, f->next, str, len)
        // flush_ctx is f->next; with a single head filter there is no next (0).
        let mut bb = r.output_filters[f_idx].ctx.bb.take().unwrap();
        rv = apr_brigade_write(&mut bb, ap_filter_flush, 0, str_, len);
        r.output_filters[f_idx].ctx.bb = Some(bb);
    } else {
        // ---- transient path: bucket + ap_pass_brigade via ctx->tmp_bb (ctx+8) ----
        // b = apr_bucket_transient_create(str, len, c->bucket_alloc)
        let b = apr_bucket_transient_create(str_, len, &r.connection.bucket_alloc);
        // APR_BRIGADE_INSERT_TAIL(ctx->tmp_bb, b)
        let mut tmp_bb = r.output_filters[f_idx]
            .ctx
            .tmp_bb
            .take()
            .unwrap_or_default();
        tmp_bb.buckets.push(b);
        // rv = ap_pass_brigade(r->output_filters, tmp_bb)
        rv = ap_pass_brigade(r, &mut tmp_bb);
        // apr_brigade_cleanup(tmp_bb)
        apr_brigade_cleanup(&mut tmp_bb);
        r.output_filters[f_idx].ctx.tmp_bb = Some(tmp_bb);
    }

    rv
}

// ===========================================================================
// ap_rwrite  @ 0x00144e00  (TARGET)
// ===========================================================================

/// `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`
///
/// Binary:
///   if (r->connection->aborted) return -1;
///   rv = buffer_output(r, buf, (apr_size_t)(int)nbyte);   // MOVSXD: sign-extend
///   if (rv != APR_SUCCESS) return -1;
///   return nbyte;
fn ap_rwrite(buf: &[u8], nbyte: i32, r: &mut RequestRec) -> i32 {
    // MOV RAX,[r+8]; MOV EAX,[RAX+0x9c]; TEST EAX,EAX; JNZ -> -1
    if r.connection.aborted != 0 {
        return -1;
    }

    // MOVSXD RDX,ESI : the signed 32-bit nbyte is sign-extended to 64 bits and
    // passed as the unsigned apr_size_t `len`. A negative nbyte therefore yields
    // an enormous length — the original memory-safety hazard. We reproduce the
    // exact conversion here.
    let len: usize = nbyte as i64 as u64 as usize;

    let rv = buffer_output(r, buf, len);
    if rv != APR_SUCCESS {
        return -1;
    }
    nbyte
}

// ===========================================================================
// Minimal harness (build/behavior check only; not part of the binary)
// ===========================================================================

fn main() {
    // Normal write: returns nbyte, bytes reach the sink.
    let mut r = RequestRec::new();
    let data = b"Hello, world!";
    let n = ap_rwrite(data, data.len() as i32, &mut r);
    println!("ap_rwrite(\"Hello, world!\") = {n}");
    assert_eq!(n, data.len() as i32);

    // Zero length: APR_SUCCESS short-circuit, returns 0.
    assert_eq!(ap_rwrite(b"", 0, &mut r), 0);

    // Aborted connection: returns -1 without touching the buffer.
    let mut r2 = RequestRec::new();
    r2.connection.aborted = 1;
    assert_eq!(ap_rwrite(data, data.len() as i32, &mut r2), -1);
    println!("aborted-connection path = -1");

    // Memory-safety demonstration: a negative nbyte sign-extends (MOVSXD) to a
    // huge apr_size_t. In the C original this drives an out-of-bounds read of
    // `buf`; in safe Rust the slice read `buf[..len]` is bounds-checked and
    // panics instead — the defect is neutralized (no OOB read occurs).
    let mut r3 = RequestRec::new();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ap_rwrite(data, -1, &mut r3)
    }));
    println!(
        "negative-nbyte path: {}",
        if res.is_err() {
            "panicked at bounds check (OOB read prevented)"
        } else {
            "no panic"
        }
    );
    assert!(res.is_err(), "negative length must be caught by bounds check");

    println!("all behavior checks passed");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_write_returns_nbyte_and_delivers_bytes() {
        let mut r = RequestRec::new();
        let d = b"abcdef";
        assert_eq!(ap_rwrite(d, d.len() as i32, &mut r), 6);
        // Head OLD_WRITE filter buffers into ctx->bb (not yet passed to sink).
        let bb = r.output_filters[0].ctx.bb.as_ref().unwrap();
        assert_eq!(bb.buckets[0], d);
    }

    #[test]
    fn zero_length_is_success() {
        let mut r = RequestRec::new();
        assert_eq!(ap_rwrite(b"", 0, &mut r), 0);
        assert!(r.output_filters.is_empty()); // no filter installed on len==0
    }

    #[test]
    fn aborted_returns_minus_one() {
        let mut r = RequestRec::new();
        r.connection.aborted = 1;
        assert_eq!(ap_rwrite(b"x", 1, &mut r), -1);
    }

    #[test]
    fn negative_length_panics_bounds_check() {
        let mut r = RequestRec::new();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ap_rwrite(b"x", -1, &mut r)
        }));
        assert!(res.is_err());
    }
}
