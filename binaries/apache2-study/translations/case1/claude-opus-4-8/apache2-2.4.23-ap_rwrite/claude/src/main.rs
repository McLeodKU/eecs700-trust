//! Faithful Rust translation of apache2 2.4.23 `ap_rwrite` and its minimal
//! application-defined closure, recovered from GhidraMCP decompilation of the
//! stripped PIE binary (ap_rwrite @ 0x0013f9e0).
//!
//! BugSpray Q2, Case 1 — function-scoped binary->Rust port.
//!
//! Application-defined closure translated here:
//!   * `ap_rwrite`        (target)            <- 0x0013f9e0
//!   * `buffered_output`  (FUN_0013e230)      <- 0x0013e230
//!   * `find_old_write_filter` (FUN_0013e190) <- 0x0013e190
//!
//! Well-known APR/httpd library routines are MODELED with Rust equivalents
//! (marked `// APR MODEL`): apr_brigade_create, apr_brigade_write,
//! apr_brigade_cleanup, apr_bucket_transient_create, ap_pass_brigade,
//! apr_palloc, ap_add_output_filter. Only their observable effect on the data
//! path (bytes buffered / passed, success status) is reproduced.
//!
//! Struct field offsets below were recovered from the decompiler's raw pointer
//! arithmetic; see translation_notes.md.

use std::cell::RefCell;
use std::rc::Rc;

// ---------------------------------------------------------------------------
// APR / httpd status conventions
// ---------------------------------------------------------------------------

/// APR_SUCCESS.
const APR_SUCCESS: i32 = 0;

/// Identity of the OLD_WRITE filter's `ap_filter_rec_t` (global
/// `ap_old_write_func` in the binary). We model the frec identity as a static
/// string tag; equality of two frec pointers becomes string equality.
const AP_OLD_WRITE_FUNC: &str = "OLD_WRITE";

// ---------------------------------------------------------------------------
// Recovered data structures (field names mapped from decompiled offsets)
// ---------------------------------------------------------------------------

/// `apr_pool_t` — opaque allocation arena. Modeled as a zero-sized marker.
#[derive(Clone)]
struct AprPool;

/// `apr_bucket_alloc_t` — opaque bucket allocator. Modeled as a marker.
#[derive(Clone)]
struct AprBucketAlloc;

/// A single APR bucket. In the binary the else-branch builds a *transient*
/// bucket (no copy, just a pointer+length into the caller's buffer) and the
/// if-branch copies bytes via apr_brigade_write. We model both by the bytes
/// that become observable downstream.
struct Bucket {
    data: Vec<u8>,
}

/// `apr_bucket_brigade` — recovered layout:
///   p@0x00, list.next@0x08, list.prev@0x10, bucket_alloc@0x18.
/// The raw APR_RING insert in FUN_0013e230 is reproduced as a safe tail-push.
struct Brigade {
    buckets: Vec<Bucket>,
    bucket_alloc: AprBucketAlloc,
}

impl Brigade {
    /// APR_BRIGADE_INSERT_TAIL (the raw `*plVar6 = ...; plVar6[1] = ...; ...`
    /// ring splice in the decompilation) — expressed safely.
    fn insert_tail(&mut self, b: Bucket) {
        self.buckets.push(b);
    }
}

/// OLD_WRITE filter context (`apr_palloc(pool, 0x10)` in FUN_0013e190):
///   ctx[0] = lazily-created buffered brigade (used by the buffered path)
///   ctx[1] = the pass-through brigade created up front.
struct OldWriteCtx {
    bb: Option<Brigade>, // ctx word 0
    bb2: Brigade,        // ctx word 1
}

/// `ap_filter_t` — recovered layout: frec@0x00, ctx@0x08, next@0x10.
struct Filter {
    frec: &'static str,                     // frec identity (vs ap_old_write_func)
    ctx: Rc<RefCell<OldWriteCtx>>,          // f->ctx
    next: Option<Rc<RefCell<Filter>>>,      // f->next
}

/// `conn_rec` — only the fields the slice touches: bucket_alloc@0x80, aborted@0x9c.
struct ConnRec {
    bucket_alloc: AprBucketAlloc,
    aborted: i32, // conn->aborted (checked by ap_rwrite)
}

/// `request_rec` — recovered touched fields:
///   pool@0x00, connection@0x08, output_filters@0x1a8 (word index 0x35).
struct RequestRec {
    pool: AprPool,
    connection: Rc<RefCell<ConnRec>>,
    output_filters: Option<Rc<RefCell<Filter>>>,
    /// Observable sink for flushed/passed data (models the rest of the output
    /// filter stack reached by ap_pass_brigade). Not a binary field.
    sink: Rc<RefCell<Vec<u8>>>,
}

// ---------------------------------------------------------------------------
// APR / httpd library models (observable behavior only)
// ---------------------------------------------------------------------------

// APR MODEL: apr_brigade_create(pool, bucket_alloc) -> new empty brigade.
fn apr_brigade_create(_pool: &AprPool, bucket_alloc: AprBucketAlloc) -> Brigade {
    Brigade { buckets: Vec::new(), bucket_alloc }
}

// APR MODEL: apr_bucket_transient_create(data, nbyte, bucket_alloc).
// Real APR stores (ptr,len) without copying; the referenced bytes are what the
// downstream filter observes. We materialize those `nbyte` bytes here, which is
// exactly where the signed->unsigned length is consumed as a size (see notes).
fn apr_bucket_transient_create(data: &[u8], nbyte: usize, _ba: &AprBucketAlloc) -> Bucket {
    // Bounds-checked: `data` carries its true length. A bogus (e.g. negative,
    // sign-extended) `nbyte` indexes past the end and PANICS here, rather than
    // reading out of bounds as the C code would.
    Bucket { data: data[..nbyte].to_vec() }
}

// APR MODEL: apr_brigade_write(bb, flush, flush_ctx, str, nbyte).
// Appends `nbyte` bytes from `str` into `bb`. The flush callback/ctx (ap_filter_flush,
// f->next) governs spill-to-downstream when the internal buffer fills; the
// observable data effect is the append, which we reproduce. Returns APR status.
fn apr_brigade_write(bb: &mut Brigade, data: &[u8], nbyte: usize) -> i32 {
    // Same bounds check / panic semantics as above.
    bb.insert_tail(Bucket { data: data[..nbyte].to_vec() });
    APR_SUCCESS
}

// APR MODEL: apr_brigade_cleanup(bb) -> drop all buckets, keep the brigade.
fn apr_brigade_cleanup(bb: &mut Brigade) {
    bb.buckets.clear();
}

// APR MODEL: ap_pass_brigade(next_filter, bb) -> hand buckets downstream.
// Here "downstream" is the request sink. Returns APR status.
fn ap_pass_brigade(sink: &Rc<RefCell<Vec<u8>>>, bb: &mut Brigade) -> i32 {
    let mut out = sink.borrow_mut();
    for b in &bb.buckets {
        out.extend_from_slice(&b.data);
    }
    APR_SUCCESS
}

// APR MODEL: apr_palloc(pool, size) -> fresh OLD_WRITE ctx (ctx[0]=0, ctx[1]=bb).
// ap_add_output_filter("OLD_WRITE", ctx, r, c) -> prepend OLD_WRITE filter.
fn ap_add_output_filter(r: &mut RequestRec, ctx: Rc<RefCell<OldWriteCtx>>) {
    let new_head = Rc::new(RefCell::new(Filter {
        frec: AP_OLD_WRITE_FUNC,
        ctx,
        next: r.output_filters.take(),
    }));
    r.output_filters = Some(new_head);
}

// ---------------------------------------------------------------------------
// FUN_0013e190  @ 0x0013e190  -> find_old_write_filter
// ---------------------------------------------------------------------------
//
// Locate the OLD_WRITE filter in r->output_filters; if absent, allocate its
// context + pass-through brigade and prepend the filter, then return it.
fn find_old_write_filter(r: &mut RequestRec) -> Rc<RefCell<Filter>> {
    // plVar4 = r->output_filters
    let mut cur = r.output_filters.clone();

    let mut found: Option<Rc<RefCell<Filter>>> = None;
    if let Some(ref head) = cur {
        // if (ap_old_write_func == *plVar4) return plVar4;
        if head.borrow().frec == AP_OLD_WRITE_FUNC {
            return head.clone();
        }
        // do { plVar4 = plVar4->next; if (plVar4 == 0) goto create; }
        // while (*plVar4 != ap_old_write_func);
        let mut node = head.borrow().next.clone();
        loop {
            match node {
                None => break, // goto LAB_0013e1be (create)
                Some(f) => {
                    if f.borrow().frec == AP_OLD_WRITE_FUNC {
                        found = Some(f.clone());
                        break;
                    }
                    node = f.borrow().next.clone();
                }
            }
        }
        if let Some(f) = found {
            return f;
        }
    }
    let _ = &mut cur;

    // LAB_0013e1be: create ctx + brigade, add OLD_WRITE filter, re-read head.
    let bucket_alloc = r.connection.borrow().bucket_alloc.clone();
    let bb2 = apr_brigade_create(&r.pool, bucket_alloc);
    let ctx = Rc::new(RefCell::new(OldWriteCtx { bb: None, bb2 }));
    ap_add_output_filter(r, ctx);
    r.output_filters.clone().expect("output_filters set by ap_add_output_filter")
}

// ---------------------------------------------------------------------------
// FUN_0013e230  @ 0x0013e230  -> buffered_output
// ---------------------------------------------------------------------------
//
// Core of the write: either buffer into the OLD_WRITE filter's brigade (when it
// is the topmost output filter) or build a transient bucket and pass it down.
// `nbyte` arrives as the sign-extended `long` from ap_rwrite.
fn buffered_output(r: &mut RequestRec, buf: &[u8], nbyte: i64) -> i64 {
    let mut rv: i64 = 0;

    // if (param_3 != 0)
    if nbyte != 0 {
        let conn_bucket_alloc = r.connection.borrow().bucket_alloc.clone();

        // lVar5 = FUN_0013e190(); plVar2 = f->ctx;
        let f = find_old_write_filter(r);

        // Is f the topmost output filter?  (lVar5 == param_1[0x35])
        let is_top = match &r.output_filters {
            Some(head) => Rc::ptr_eq(head, &f),
            None => false,
        };

        // FAITHFUL signed->unsigned length conversion. In the binary ap_rwrite
        // computes `(long)nbyte` and this value is consumed as an apr_size_t
        // (unsigned) by the APR writers. Reproduce both steps:
        let len: usize = (nbyte as u64) as usize;

        let ctx = f.borrow().ctx.clone();
        if is_top {
            // Buffered path: lazily create ctx[0]=bb, then apr_brigade_write.
            let mut ctx_mut = ctx.borrow_mut();
            if ctx_mut.bb.is_none() {
                let bb = apr_brigade_create(&r.pool, conn_bucket_alloc);
                ctx_mut.bb = Some(bb);
            }
            let bb = ctx_mut.bb.as_mut().unwrap();
            rv = apr_brigade_write(bb, buf, len) as i64; // may PANIC on bad len
            return rv;
        } else {
            // Pass-through path: transient bucket -> ctx[1] brigade -> pass down.
            let bucket = apr_bucket_transient_create(buf, len, &conn_bucket_alloc); // may PANIC
            {
                let mut ctx_mut = ctx.borrow_mut();
                ctx_mut.bb2.insert_tail(bucket);
            }
            let status = {
                let mut ctx_mut = ctx.borrow_mut();
                ap_pass_brigade(&r.sink, &mut ctx_mut.bb2)
            };
            rv = status as i64;
            {
                let mut ctx_mut = ctx.borrow_mut();
                apr_brigade_cleanup(&mut ctx_mut.bb2);
            }
        }
    }
    rv
}

// ---------------------------------------------------------------------------
// ap_rwrite  @ 0x0013f9e0  (TARGET)
// ---------------------------------------------------------------------------
//
// int ap_rwrite(const void *buf, int nbyte, request_rec *r);
// Returns `nbyte` on success, -1 if the connection is aborted or the write fails.
fn ap_rwrite(buf: &[u8], nbyte: i32, r: &mut RequestRec) -> i32 {
    // if (r->connection->aborted == 0)
    if r.connection.borrow().aborted == 0 {
        // FUN_0013e230(r, buf, (long)nbyte)
        let iv = buffered_output(r, buf, nbyte as i64);
        if iv == 0 {
            return nbyte;
        }
    }
    -1
}

// ---------------------------------------------------------------------------
// Minimal harness (not part of the binary) to make the slice runnable.
// ---------------------------------------------------------------------------

fn make_request(aborted: bool) -> RequestRec {
    RequestRec {
        pool: AprPool,
        connection: Rc::new(RefCell::new(ConnRec {
            bucket_alloc: AprBucketAlloc,
            aborted: if aborted { 1 } else { 0 },
        })),
        output_filters: None,
        sink: Rc::new(RefCell::new(Vec::new())),
    }
}

fn main() {
    let mut r = make_request(false);
    let data = b"hello, world";
    let n = ap_rwrite(data, data.len() as i32, &mut r);
    println!("ap_rwrite returned {} (expected {})", n, data.len());

    // Aborted connection -> -1, nothing written.
    let mut r2 = make_request(true);
    let n2 = ap_rwrite(data, data.len() as i32, &mut r2);
    println!("ap_rwrite (aborted) returned {} (expected -1)", n2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_bytes_and_returns_count() {
        let mut r = make_request(false);
        let data = b"abcdef";
        assert_eq!(ap_rwrite(data, data.len() as i32, &mut r), 6);
    }

    #[test]
    fn aborted_connection_returns_minus_one() {
        let mut r = make_request(true);
        let data = b"abcdef";
        assert_eq!(ap_rwrite(data, data.len() as i32, &mut r), -1);
    }

    #[test]
    fn zero_length_is_success() {
        let mut r = make_request(false);
        assert_eq!(ap_rwrite(b"", 0, &mut r), 0);
    }

    // The original memory-safety defect: a negative `nbyte` is sign-extended to
    // `long` and consumed as an unsigned apr_size_t (a huge value), driving an
    // out-of-bounds copy in C. In safe Rust the bounds check turns that into a
    // deterministic panic rather than memory corruption.
    #[test]
    #[should_panic]
    fn negative_length_panics_instead_of_overrunning() {
        let mut r = make_request(false);
        let data = b"abc";
        let _ = ap_rwrite(data, -1, &mut r);
    }
}
