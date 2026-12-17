//! BugSpray Q2 (Apache, Case 1) — faithful Rust port of `ap_rwrite`
//! and its application-defined closure from Apache httpd 2.4.37 (amd64).
//!
//! Source of truth: GhidraMCP decompilation of `usr/sbin/apache2`
//! (see ../ghidra/decompiled.c). This is a function-scoped translation, not a
//! working server. The APR / httpd-core boundary (apr_brigade_*,
//! apr_bucket_transient_create, apr_palloc, ap_pass_brigade,
//! ap_add_output_filter, ap_filter_flush, ap_old_write_func) is modeled with
//! in-crate stubs; only the three application functions
//! (ap_rwrite, buffer_output = FUN_00142470, get_old_write_filter = FUN_001423d0)
//! are translated faithfully.
//!
//! Behavioral fidelity preserved:
//!   * `int nbyte` is a 32-bit signed value; ap_rwrite sign-extends it to a
//!     64-bit length (MOVSXD) before handing it to buffer_output.
//!   * conn->aborted gate; return value is `nbyte` on success, `-1` otherwise.
//!   * buffer_output's `if (len != 0)` guard, fast/slow filter paths, and the
//!     APR_BRIGADE_INSERT_TAIL tail insertion.
//!   * the OLD_WRITE filter lookup walk in get_old_write_filter.

#![allow(dead_code)]

// ---------------------------------------------------------------------------
// APR / httpd types, modeled with only the fields the slice actually touches.
// ---------------------------------------------------------------------------

/// `apr_status_t`. APR_SUCCESS == 0.
type AprStatus = i32;
const APR_SUCCESS: AprStatus = 0;

/// Models the global function pointer `ap_old_write_func` @ 0x001a9080, which the
/// binary uses purely as an identity tag for the OLD_WRITE filter's `frec`.
const AP_OLD_WRITE_FUNC: usize = 0xC0DE_0001;

/// `apr_pool_t` — opaque pool allocator (modeled).
struct Pool;

/// `apr_bucket_alloc_t` — opaque bucket allocator (modeled).
struct BucketAlloc;

/// `apr_bucket`. A transient bucket references a span of caller bytes; here the
/// bytes are copied so the owned model stays memory-safe.
struct Bucket {
    data: Vec<u8>,
}

/// `apr_bucket_brigade`. The binary links buckets through a circular,
/// sentinel-terminated doubly-linked list and appends with
/// APR_BRIGADE_INSERT_TAIL. The observable effect is "append at the tail",
/// modeled here with a `Vec` (no raw pointers, no manual link surgery).
#[derive(Default)]
struct Brigade {
    buckets: Vec<Bucket>,
}

/// OLD_WRITE filter context. Ghidra shows a 16-byte object (apr_palloc(pool,0x10))
/// with two brigade-pointer slots:
///   * offset 0x0 : lazily created in buffer_output's fast path
///   * offset 0x8 : created up-front in get_old_write_filter
#[derive(Default)]
struct OldWriteCtx {
    bb_fast: Option<Brigade>, // ctx+0x0
    bb_slow: Option<Brigade>, // ctx+0x8
}

/// `ap_filter_t` — only the fields the slice reads.
struct Filter {
    frec: usize,         // f+0x0  : filter-rec identity (compared to AP_OLD_WRITE_FUNC)
    ctx: OldWriteCtx,    // f+0x8  : f->ctx
    next: Option<usize>, // f+0x10 : f->next, as an index into RequestRec::filters
}

/// `conn_rec` — only the fields the slice reads.
struct ConnRec {
    bucket_alloc: BucketAlloc, // conn+0x80
    aborted: i32,              // conn+0x9c
}

/// `request_rec` — only the fields the slice reads, plus a `filters` arena that
/// safely backs what the binary represents as a chain of raw `ap_filter_t*`.
struct RequestRec {
    pool: Pool,                    // r+0x0
    connection: ConnRec,           // r+0x8
    output_filters: Option<usize>, // r+0x1a8 (word index 0x35) : head of filter chain
    filters: Vec<Filter>,          // arena (models the heap-linked filter objects)
}

// ---------------------------------------------------------------------------
// Modeled APR / httpd-core boundary (STUBS). Faithful to observable behavior,
// not real implementations.
// ---------------------------------------------------------------------------

type FlushFn = fn();

/// `ap_filter_flush` — flush callback passed to apr_brigade_write. Stub.
fn ap_filter_flush() {}

/// `apr_palloc(pool, size)` — pool allocation. In this port the OLD_WRITE ctx it
/// allocates is modeled by an owned `OldWriteCtx` value, so no raw allocation is
/// needed; provided for completeness.
fn apr_palloc(_pool: &Pool, _size: usize) {}

/// `apr_brigade_create(pool, bucket_alloc)` — new empty brigade. Stub.
fn apr_brigade_create(_pool: &Pool, _alloc: &BucketAlloc) -> Brigade {
    Brigade::default()
}

/// `apr_brigade_cleanup(bb)` — release/empty the brigade. Stub.
fn apr_brigade_cleanup(bb: &mut Brigade) {
    bb.buckets.clear();
}

/// `apr_bucket_transient_create(data, len, bucket_alloc)`.
///
/// `len` arrives from an `int` (sign-extended earlier). A negative or oversized
/// `len` turns into an out-of-range slice index, so this *panics* on a
/// bounds check rather than creating a bucket that over-reads `data` — the
/// memory-safety-relevant difference from the C original.
fn apr_bucket_transient_create(data: &[u8], len: i64, _alloc: &BucketAlloc) -> Bucket {
    let n = len as usize; // negative -> huge usize, mirroring APR's unsigned use
    Bucket {
        data: data[..n].to_vec(), // bounds-checked
    }
}

/// `apr_brigade_write(bb, flush, flush_ctx, data, len)` — append `len` bytes.
///
/// Same bounds-check behavior as above: a malformed `len` panics instead of
/// over-reading `data`.
fn apr_brigade_write(
    bb: &mut Brigade,
    _flush: FlushFn,
    _flush_ctx: Option<usize>,
    data: &[u8],
    len: i64,
) -> AprStatus {
    let n = len as usize;
    let chunk = &data[..n]; // bounds-checked: panics on over-read
    bb.buckets.push(Bucket {
        data: chunk.to_vec(),
    });
    APR_SUCCESS
}

/// `ap_pass_brigade(filter)` — push the brigade down the output filter chain.
/// Stub: reports success.
fn ap_pass_brigade(_filter: Option<usize>) -> AprStatus {
    APR_SUCCESS
}

/// `ap_add_output_filter(name, ctx, r, conn)` — install a new output filter at
/// the head of the chain. Stub (the `conn` argument is dropped); faithful to the
/// observable effect that the new filter becomes `r->output_filters`.
fn ap_add_output_filter(_name: &str, ctx: OldWriteCtx, r: &mut RequestRec) -> usize {
    let idx = r.filters.len();
    let old_head = r.output_filters;
    r.filters.push(Filter {
        frec: AP_OLD_WRITE_FUNC,
        ctx,
        next: old_head,
    });
    r.output_filters = Some(idx);
    idx
}

// ---------------------------------------------------------------------------
// Translated application-defined functions.
// ---------------------------------------------------------------------------

/// `FUN_001423d0` — get_old_write_filter(r).
///
/// Returns the index of the request's OLD_WRITE output filter, creating and
/// installing one (with its own brigade in `ctx.bb_slow`) if none is present.
fn get_old_write_filter(r: &mut RequestRec) -> usize {
    // Walk the existing output-filter chain looking for an OLD_WRITE filter.
    if let Some(mut idx) = r.output_filters {
        if r.filters[idx].frec == AP_OLD_WRITE_FUNC {
            return idx;
        }
        loop {
            idx = match r.filters[idx].next {
                None => break,
                Some(next) => next,
            };
            if r.filters[idx].frec == AP_OLD_WRITE_FUNC {
                return idx;
            }
        }
    }

    // Not found: allocate the ctx (modeled), create its brigade, install filter.
    apr_palloc(&r.pool, 0x10);
    let mut ctx = OldWriteCtx::default();
    ctx.bb_slow = Some(apr_brigade_create(&r.pool, &r.connection.bucket_alloc));
    ap_add_output_filter("OLD_WRITE", ctx, r);
    r.output_filters.expect("OLD_WRITE filter was just installed")
}

/// `FUN_00142470` — buffer_output(r, str, len).
///
/// Buffers `len` bytes of `str` for the request's output. Returns an
/// `apr_status_t` (APR_SUCCESS on success).
fn buffer_output(r: &mut RequestRec, str_: &[u8], len: i64) -> AprStatus {
    // Ghidra: `if (param_3 != 0) { ... }`
    if len == 0 {
        return APR_SUCCESS;
    }

    let f = get_old_write_filter(r);

    if r.output_filters == Some(f) {
        // Fast path: write into the OLD_WRITE filter's own brigade (ctx+0x0),
        // creating it lazily on first use.
        if r.filters[f].ctx.bb_fast.is_none() {
            let bb = apr_brigade_create(&r.pool, &r.connection.bucket_alloc);
            r.filters[f].ctx.bb_fast = Some(bb);
        }
        let flush_ctx = r.filters[f].next; // f->next passed as ap_filter_flush ctx
        let bb = r.filters[f].ctx.bb_fast.as_mut().unwrap();
        apr_brigade_write(bb, ap_filter_flush, flush_ctx, str_, len)
    } else {
        // Slow path: wrap the data in a transient bucket, APR_BRIGADE_INSERT_TAIL
        // it onto ctx->bb_slow (ctx+0x8), pass the brigade, then clean up.
        let bucket = apr_bucket_transient_create(str_, len, &r.connection.bucket_alloc);
        r.filters[f]
            .ctx
            .bb_slow
            .as_mut()
            .expect("bb_slow created in get_old_write_filter")
            .buckets
            .push(bucket); // == APR_BRIGADE_INSERT_TAIL

        let rv = ap_pass_brigade(r.output_filters);
        apr_brigade_cleanup(r.filters[f].ctx.bb_slow.as_mut().unwrap());
        rv
    }
}

/// `ap_rwrite` @ 0x00144430 — the target.
///
/// C: `int ap_rwrite(const void *buf, int nbyte, request_rec *r)`.
/// Returns `nbyte` on success, or `-1` if the connection is aborted or the
/// buffered write fails.
fn ap_rwrite(buf: &[u8], nbyte: i32, r: &mut RequestRec) -> i32 {
    // Ghidra: (r->connection->aborted == 0) && (buffer_output(r,buf,nbyte) == 0)
    if r.connection.aborted == 0 {
        let len = nbyte as i64; // MOVSXD: sign-extend the 32-bit length
        if buffer_output(r, buf, len) == APR_SUCCESS {
            return nbyte;
        }
    }
    -1
}

// ---------------------------------------------------------------------------
// Minimal harness (not part of the binary): exercises the fast path.
// ---------------------------------------------------------------------------

fn main() {
    let mut r = RequestRec {
        pool: Pool,
        connection: ConnRec {
            bucket_alloc: BucketAlloc,
            aborted: 0,
        },
        output_filters: None,
        filters: Vec::new(),
    };

    let msg = b"hello, world";
    let rv = ap_rwrite(msg, msg.len() as i32, &mut r);
    println!(
        "ap_rwrite -> {} (expected {}); aborted-path -> {}",
        rv,
        msg.len(),
        {
            r.connection.aborted = 1;
            ap_rwrite(msg, msg.len() as i32, &mut r)
        }
    );
    assert_eq!(rv, msg.len() as i32);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> RequestRec {
        RequestRec {
            pool: Pool,
            connection: ConnRec {
                bucket_alloc: BucketAlloc,
                aborted: 0,
            },
            output_filters: None,
            filters: Vec::new(),
        }
    }

    #[test]
    fn success_returns_nbyte() {
        let mut r = fresh();
        let msg = b"abcde";
        assert_eq!(ap_rwrite(msg, msg.len() as i32, &mut r), 5);
    }

    #[test]
    fn aborted_returns_minus_one() {
        let mut r = fresh();
        r.connection.aborted = 1;
        assert_eq!(ap_rwrite(b"x", 1, &mut r), -1);
    }

    #[test]
    fn zero_length_is_success_and_returns_nbyte() {
        let mut r = fresh();
        assert_eq!(ap_rwrite(b"", 0, &mut r), 0);
    }

    #[test]
    #[should_panic] // negative/oversized length => bounds-check panic (defect neutralized)
    fn negative_length_panics_instead_of_overread() {
        let mut r = fresh();
        let _ = ap_rwrite(b"short", -1, &mut r);
    }
}
