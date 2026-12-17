//! BugSpray Q2, Case 2 — direct binary-to-Rust recompilation (no decompiler).
//!
//! Target : ap_rwrite            @ 0x00142a80  (apache2 2.4.29, x86-64)
//! Closure: buffer_output        @ 0x00140d00  (FUN_00140d00)
//!          insert_old_write_filter @ 0x00140c60 (FUN_00140c60)
//!          + modelled APR/httpd stubs (apr_brigade_*, apr_bucket_*,
//!            ap_pass_brigade, ap_add_output_filter, ap_filter_flush).
//!
//! Translation reads only Ghidra's machine-level views (disassembly, symbols,
//! strings, data, xrefs). No decompiler output was used.
//!
//! Observable behaviour is preserved: control flow, the aborted-connection
//! short circuit, the `len == 0` fast path, the two output paths (direct
//! brigade write vs. transient bucket + pass), the signed->unsigned length
//! conversion, and the integer return contract (nbyte on success, -1 on error).

// ----- APR-ish scalar types (widths recovered from the disassembly) ---------

/// apr_status_t: 32-bit; 0 == APR_SUCCESS. ap_rwrite tests EAX (the low 32
/// bits) of buffer_output's return, so the status is modelled as i32.
type AprStatus = i32;
const APR_SUCCESS: AprStatus = 0;

// ----- Data structures (field offsets recovered from disassembly) -----------
//
// request_rec : connection @ +0x8, output_filters @ +0x1a8, pool @ +0x0
// conn_rec    : bucket_alloc @ +0x80, aborted @ +0x9c (dword / int)
// ap_filter_t : frec @ +0x0, ctx @ +0x8, next @ +0x10
// old_write_filter_ctx : bb_direct @ +0x0, bb_pass @ +0x8  (16 bytes, pcalloc'd)

/// A frec identity. The binary compares `f->frec` against the global at
/// 0x003a3fc0 (the OLD_WRITE filter registration). We model identity by a tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FilterRec {
    OldWrite,
    Other,
}

/// apr_bucket: a view over `len` bytes of transient data. In the binary the
/// bucket stores a pointer+length; here it owns a copy (documented stub).
#[derive(Clone)]
struct Bucket {
    data: Vec<u8>,
}

/// apr_bucket_brigade: an ordered list of buckets (APR_RING in the binary).
#[derive(Default)]
struct Brigade {
    buckets: Vec<Bucket>,
}

/// old_write_filter_ctx: two brigade slots, matching the 16-byte pcalloc'd ctx.
/// `bb_direct` (offset 0) is created lazily in buffer_output's head path;
/// `bb_pass` (offset 8) is created when the filter is inserted.
#[derive(Default)]
struct OldWriteCtx {
    bb_direct: Option<Brigade>, // [ctx + 0x0]
    bb_pass: Brigade,           // [ctx + 0x8]
}

struct Filter {
    frec: FilterRec, // [f + 0x0]
    ctx: OldWriteCtx, // [f + 0x8]
                     // next ([f + 0x10]) is implied by position in the Vec.
}

struct ConnRec {
    bucket_alloc: BucketAlloc, // [c + 0x80]
    aborted: i32,              // [c + 0x9c]
}

struct RequestRec {
    pool: Pool,                 // [r + 0x0]
    connection: ConnRec,        // [r + 0x8]
    output_filters: Vec<Filter>, // [r + 0x1a8] (head is index 0)
}

// Opaque modelled handles.
#[derive(Default)]
struct Pool;
#[derive(Clone, Copy, Default)]
struct BucketAlloc;

// ----- Modelled APR / httpd stubs ------------------------------------------
// These stand in for external PLT thunks / httpd filter machinery whose bodies
// are out of scope. Behaviour is modelled with Rust equivalents; the slicing
// that consumes `len` source bytes is kept faithful so the length semantics
// (and their safety consequences) are preserved.

/// apr_bucket_transient_create(data, len, alloc) @ 0x00133e20.
/// Builds a bucket referencing `len` bytes of `data`. Bounds-checked slice:
/// a `len` larger than the source panics here instead of reading OOB.
fn apr_bucket_transient_create(data: &[u8], len: usize, _alloc: BucketAlloc) -> Bucket {
    Bucket { data: data[..len].to_vec() }
}

/// apr_brigade_write(bb, flush, flush_ctx, str, nbyte) @ 0x00134880.
/// Appends `nbyte` bytes of `str` to the brigade. The flush callback
/// (ap_filter_flush) is modelled as a no-op because the brigade is unbounded.
fn apr_brigade_write(
    bb: &mut Brigade,
    _flush: FlushFn,
    _flush_ctx: *const (),
    str_: &[u8],
    nbyte: usize,
) -> AprStatus {
    bb.buckets.push(Bucket { data: str_[..nbyte].to_vec() });
    APR_SUCCESS
}

/// apr_brigade_cleanup(bb) @ 0x001347e0 — drops all buckets.
fn apr_brigade_cleanup(bb: &mut Brigade) {
    bb.buckets.clear();
}

/// ap_pass_brigade(head_filter, bb) @ 0x0013ee70 — consumes the brigade and
/// reports success. Real httpd runs the output filter chain; out of scope.
fn ap_pass_brigade(_output_filters: &mut [Filter], _bb: &mut Brigade) -> AprStatus {
    APR_SUCCESS
}

type FlushFn = fn();
/// ap_filter_flush @ 0x0013eec0 — flush callback pointer; unused in this model.
fn ap_filter_flush() {}

// ----- insert_old_write_filter  (FUN_00140c60 @ 0x00140c60) -----------------
//
// Walks r->output_filters looking for the OLD_WRITE filter (frec == global
// 0x3a3fc0). If absent, pcalloc's a 16-byte ctx, creates ctx->bb_pass via
// apr_brigade_create, and ap_add_output_filter("OLD_WRITE", ctx, r, c) PREPENDS
// it to the chain. Returns the filter; the binary returns r->output_filters
// after the insert (i.e. the new head). We return the filter's index.
fn insert_old_write_filter(r: &mut RequestRec) -> usize {
    if let Some(i) = r
        .output_filters
        .iter()
        .position(|f| f.frec == FilterRec::OldWrite)
    {
        return i;
    }
    // Not found: create ctx (pcalloc, zeroed) with a fresh pass brigade, prepend.
    let ctx = OldWriteCtx {
        bb_direct: None,
        bb_pass: Brigade::default(), // apr_brigade_create(r->pool, c->bucket_alloc)
    };
    r.output_filters.insert(0, Filter { frec: FilterRec::OldWrite, ctx });
    0 // ap_add_output_filter prepended it; it is now the head.
}

// ----- buffer_output  (FUN_00140d00 @ 0x00140d00) ---------------------------
//
// static apr_status_t buffer_output(request_rec *r, const char *str, apr_size_t len)
//   RDI = r, RSI = str, RDX = len
fn buffer_output(r: &mut RequestRec, str_: &[u8], len: usize) -> AprStatus {
    // 0x140d10: TEST RDX,RDX / JNZ — len == 0 fast path returns APR_SUCCESS.
    if len == 0 {
        return APR_SUCCESS;
    }

    // 0x140d3d: f = insert_old_write_filter(r);  (R13 = f, R14 = f->ctx)
    let f_idx = insert_old_write_filter(r);
    // 0x140d42: CMP r->output_filters, f / JNZ — is the OLD_WRITE filter the head?
    let is_head = f_idx == 0;

    if is_head {
        // --- head path: direct buffered write into ctx->bb_direct (0x140d52) ---
        let ctx = &mut r.output_filters[f_idx].ctx;
        // 0x140d52: if ctx->bb_direct == NULL create it (0x140dd0), store at [ctx+0].
        if ctx.bb_direct.is_none() {
            ctx.bb_direct = Some(Brigade::default()); // apr_brigade_create(...)
        }
        let bb = ctx.bb_direct.as_mut().unwrap();
        // 0x140d5a..0x140d79: tail call
        //   apr_brigade_write(bb, ap_filter_flush, f->next, str, len)
        // f->next is the flush ctx; unused by the modelled flush.
        apr_brigade_write(bb, ap_filter_flush as FlushFn, core::ptr::null(), str_, len)
    } else {
        // --- non-head path: transient bucket + pass brigade (0x140d80) ---
        let alloc = r.connection.bucket_alloc; // [c + 0x80]
        // 0x140d8d: b = apr_bucket_transient_create(str, len, c->bucket_alloc)
        let b = apr_bucket_transient_create(str_, len, alloc);
        // 0x140d92..0x140db3: APR_BRIGADE_INSERT_TAIL(ctx->bb_pass, b)
        r.output_filters[f_idx].ctx.bb_pass.buckets.push(b);
        // 0x140db7: rv = ap_pass_brigade(r->output_filters, ctx->bb_pass)
        // Split the borrows: pass head chain + the filter's pass brigade.
        let mut bb_pass = std::mem::take(&mut r.output_filters[f_idx].ctx.bb_pass);
        let rv = ap_pass_brigade(&mut r.output_filters, &mut bb_pass);
        // 0x140dc2: apr_brigade_cleanup(ctx->bb_pass)
        apr_brigade_cleanup(&mut bb_pass);
        r.output_filters[f_idx].ctx.bb_pass = bb_pass;
        rv
    }
}

// ----- ap_rwrite  (target @ 0x00142a80) -------------------------------------
//
// AP_DECLARE(int) ap_rwrite(const void *buf, int nbyte, request_rec *r)
//   RDI = buf, ESI = nbyte (signed 32-bit), RDX = r
//
// `buf` is a raw pointer in the binary; modelled as a byte slice so the port is
// memory-safe. `nbyte` keeps its original signed 32-bit width.
fn ap_rwrite(buf: &[u8], nbyte: i32, r: &mut RequestRec) -> i32 {
    // 0x142a81-8d: RAX = r->connection; if r->connection->aborted != 0 -> return -1.
    if r.connection.aborted != 0 {
        return -1; // 0x142ab0: EBX = -1
    }

    // 0x142a97: MOVSXD RDX,ESI — the signed 32-bit nbyte is SIGN-EXTENDED to a
    // 64-bit apr_size_t and passed as `len` to buffer_output. A negative nbyte
    // becomes a huge length. (See translation_notes.md.)
    let len: usize = ((nbyte as i64) as u64) as usize;

    // 0x142a9d: rv = buffer_output(r, buf, len)
    let rv = buffer_output(r, buf, len);

    // 0x142aa2-a9: if rv != APR_SUCCESS return -1; else return nbyte.
    if rv != APR_SUCCESS {
        return -1;
    }
    nbyte // 0x142aa6: MOV EAX,EBX (the saved original nbyte)
}

// ----- Minimal harness (required only to build the slice) -------------------
fn main() {
    let mut r = RequestRec {
        pool: Pool,
        connection: ConnRec { bucket_alloc: BucketAlloc, aborted: 0 },
        // Start with a non-OLD_WRITE filter so the insert path (prepend) and
        // the non-head pass path are both exercised.
        output_filters: vec![Filter { frec: FilterRec::Other, ctx: OldWriteCtx::default() }],
    };

    let payload = b"hello, world";
    let n = ap_rwrite(payload, payload.len() as i32, &mut r);
    println!("ap_rwrite returned {n} (expected {})", payload.len());

    // Connection aborted -> -1 (short circuit), no output produced.
    r.connection.aborted = 1;
    let n2 = ap_rwrite(payload, payload.len() as i32, &mut r);
    println!("ap_rwrite (aborted) returned {n2} (expected -1)");

    // len == 0 fast path returns success without touching the buffer.
    r.connection.aborted = 0;
    let n3 = ap_rwrite(payload, 0, &mut r);
    println!("ap_rwrite (nbyte=0) returned {n3} (expected 0)");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> RequestRec {
        RequestRec {
            pool: Pool,
            connection: ConnRec { bucket_alloc: BucketAlloc, aborted: 0 },
            output_filters: vec![Filter { frec: FilterRec::Other, ctx: OldWriteCtx::default() }],
        }
    }

    #[test]
    fn writes_nbyte_on_success() {
        let mut r = req();
        let buf = b"abcdef";
        assert_eq!(ap_rwrite(buf, buf.len() as i32, &mut r), 6);
    }

    #[test]
    fn aborted_returns_minus_one() {
        let mut r = req();
        r.connection.aborted = 1;
        assert_eq!(ap_rwrite(b"x", 1, &mut r), -1);
    }

    #[test]
    fn zero_len_is_success() {
        let mut r = req();
        assert_eq!(ap_rwrite(b"ignored", 0, &mut r), 0);
    }

    // The signed->unsigned length defect: a negative nbyte sign-extends to a
    // huge len. In safe Rust the bounds-checked slice panics instead of reading
    // out of bounds, i.e. the memory-safety defect is NEUTRALIZED.
    #[test]
    fn negative_nbyte_panics_not_oob() {
        let mut r = req();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ap_rwrite(b"short", -1, &mut r)
        }));
        assert!(res.is_err(), "expected a bounds-check panic, not OOB read");
    }
}
