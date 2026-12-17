//! BugSpray Q2 — Case 1: Rust translation of Apache httpd 2.4.43 `ap_rwrite`.
//!
//! Source of truth: GhidraMCP decompilation of
//!   /binaries/apache2-study/build/2.4.43/rootfs/usr/sbin/apache2
//! Target:  ap_rwrite      @ 0x00144e00  (exported dynamic symbol)
//! Closure: FUN_00142c50   @ 0x00142c50  ("buffer_output")
//!          FUN_00142bc0   @ 0x00142bc0  ("find/create OLD_WRITE filter")
//!
//! This is a faithful translation of the target function and the minimal
//! application-defined closure needed to make it coherent and compilable.
//! APR / httpd-core callees (apr_brigade_create, apr_brigade_write,
//! apr_bucket_transient_create, ap_pass_brigade, apr_brigade_cleanup,
//! apr_palloc, ap_add_output_filter, ap_filter_flush) are modeled with
//! clearly-marked stubs so the slice builds and can be exercised. See
//! translation_notes.md for the full rationale, offset recovery, and the
//! memory-safety discussion.
//!
//! Struct field offsets below are recovered directly from the decompiled
//! member accesses (e.g. `param_3 + 8`, `conn + 0x9c`, `param_1[0x35]`).

#![allow(dead_code)]

use std::os::raw::{c_char, c_int, c_long, c_void};
use std::ptr::{self, addr_of_mut};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// APR type models.
type AprStatus = c_int; // apr_status_t
type AprSize = u64; // apr_size_t (64-bit on amd64)
const APR_SUCCESS: AprStatus = 0;

// Opaque pool handle (apr_pool_t). Only passed through; never dereferenced here.
#[repr(C)]
struct AprPool {
    _private: [u8; 0],
}

// Opaque filter record (ap_filter_rec_t). Compared only by pointer identity
// (`f->frec == ap_old_write_func`).
#[repr(C)]
struct ApFilterRec {
    _private: [u8; 0],
}

/// request_rec (only the fields the slice touches).
/// Offsets recovered from decompilation:
///   +0x00  pool             (`*param_1`)
///   +0x08  connection       (`param_1[1]`, also `*(long*)(param_3+8)`)
///   +0x1a8 output_filters   (`param_1[0x35]`, 0x35*8 == 0x1a8)
#[repr(C)]
struct RequestRec {
    pool: *mut AprPool,            // +0x00
    connection: *mut ConnRec,      // +0x08
    _pad_to_1a8: [u8; 0x1a8 - 0x10],
    output_filters: *mut ApFilter, // +0x1a8
}

/// conn_rec (only the fields the slice touches).
///   +0x80  bucket_alloc  (`*(conn+0x80)`)
///   +0x9c  aborted       (`*(int*)(conn+0x9c)`; a :1 bitfield in C, read as int)
#[repr(C)]
struct ConnRec {
    _pad_to_80: [u8; 0x80],
    bucket_alloc: *mut c_void, // +0x80
    _pad_to_9c: [u8; 0x9c - 0x88],
    aborted: c_int,            // +0x9c
}

/// ap_filter_t (only the fields the slice touches).
///   +0x00  frec  (`*plVar1`)
///   +0x08  ctx   (`*(long**)(f+8)`)
///   +0x10  next  (`plVar1[2]`, also `*(f+0x10)`)
#[repr(C)]
struct ApFilter {
    frec: *mut ApFilterRec, // +0x00
    ctx: *mut c_void,       // +0x08
    next: *mut ApFilter,    // +0x10
}

/// OLD_WRITE filter context: a 16-byte block (apr_palloc(pool, 0x10)) that is
/// zeroed on creation. Two pointer slots:
///   +0x00  bb      lazily-created accumulation brigade (`*plVar2`)
///   +0x08  tmp_bb  brigade created at filter registration (`plVar2[1]`)
#[repr(C)]
struct OldWriteCtx {
    bb: *mut AprBucketBrigade,     // +0x00
    tmp_bb: *mut AprBucketBrigade, // +0x08
}

/// apr_bucket_brigade. The ring head (APR_RING_HEAD) sits at +0x08/+0x10:
///   +0x00  p (pool)
///   +0x08  list.next  (first bucket; sentinel address is &list.next == bb+0x08)
///   +0x10  list.prev  (last bucket)
///   +0x18  bucket_alloc
#[repr(C)]
struct AprBucketBrigade {
    p: *mut AprPool,            // +0x00
    list_next: *mut AprBucket,  // +0x08
    list_prev: *mut AprBucket,  // +0x10
    bucket_alloc: *mut c_void,  // +0x18
}

/// apr_bucket. Intrusive ring link is the first member:
///   +0x00  link.next
///   +0x08  link.prev
///   +0x10  type
///   +0x18  length
///   +0x20  start
///   +0x28  data
#[repr(C)]
struct AprBucket {
    next: *mut AprBucket,   // +0x00
    prev: *mut AprBucket,   // +0x08
    btype: *mut c_void,     // +0x10
    length: AprSize,        // +0x18
    start: c_long,          // +0x20
    data: *mut c_void,      // +0x28
}

// ---------------------------------------------------------------------------
// Global referenced by the slice: ap_old_write_func (the OLD_WRITE frec).
// Modeled as a process global set up once during harness init.
// ---------------------------------------------------------------------------
static mut AP_OLD_WRITE_FUNC: *mut ApFilterRec = ptr::null_mut();

// ===========================================================================
// Translated target + closure
// ===========================================================================

/// ap_rwrite @ 0x00144e00  (TARGET)
///
/// Original signature recovered: `int ap_rwrite(const void *buf, int nbyte,
/// request_rec *r)`. `nbyte` is a signed 32-bit int in the binary; it is
/// sign-extended to `long` before being handed to buffer_output
/// (`(long)param_2`). We preserve that width/signedness exactly.
///
/// # Safety
/// Mirrors the C contract: `r`, `r->connection` must be valid; `buf` must be
/// valid for `nbyte` bytes when `nbyte > 0`.
unsafe fn ap_rwrite(buf: *const c_void, nbyte: c_int, r: *mut RequestRec) -> c_int {
    // if (conn->aborted == 0 && buffer_output(r, buf, (long)nbyte) == 0)
    if (*(*r).connection).aborted == 0 && buffer_output(r, buf, nbyte as c_long) == 0 {
        return nbyte;
    }
    -1
}

/// FUN_00142c50 @ 0x00142c50  ("buffer_output")
///
/// `len` arrives already sign-extended from the caller's `int nbyte`.
unsafe fn buffer_output(r: *mut RequestRec, buf: *const c_void, len: c_long) -> AprStatus {
    let mut rv: AprStatus = 0; // uVar6 = 0

    if len != 0 {
        let c = (*r).connection; // lVar1 = param_1[1]
        let f = find_or_create_old_write(r); // lVar5 = FUN_00142bc0(r)
        let ctx = (*f).ctx as *mut OldWriteCtx; // plVar2 = *(long**)(f+8)

        if (*r).output_filters == f {
            // OLD_WRITE is the top output filter: accumulate into ctx->bb.
            if (*ctx).bb.is_null() {
                (*ctx).bb = apr_brigade_create((*r).pool, (*c).bucket_alloc);
            }
            // apr_brigade_write(bb, ap_filter_flush, f->next, buf, len)
            // NOTE: `len as AprSize` reinterprets the sign-extended c_long as an
            // unsigned apr_size_t — faithful to the C implicit conversion.
            rv = apr_brigade_write(
                (*ctx).bb,
                ap_filter_flush as *const () as *const c_void,
                (*f).next as *mut c_void,
                buf,
                len as AprSize,
            );
            return rv;
        }

        // OLD_WRITE is not the top filter: wrap the data in a transient bucket,
        // append it to ctx->tmp_bb, pass the brigade down, then clean up.
        let b = apr_bucket_transient_create(buf, len as AprSize, (*c).bucket_alloc);
        let bb = (*ctx).tmp_bb; // lVar1 = plVar2[1]

        // APR_BRIGADE_INSERT_TAIL(bb, b): the ring sentinel element lives at
        // &bb->list_next (address bb+0x08).
        let sentinel = addr_of_mut!((*bb).list_next) as *mut AprBucket;
        (*b).next = sentinel; // *plVar7       = lVar1 + 8
        (*b).prev = (*bb).list_prev; // plVar7[1]     = *(bb+0x10)
        (*(*bb).list_prev).next = b; // **(bb+0x10)   = plVar7  (old last -> b)
        (*bb).list_prev = b; // *(bb+0x10)    = plVar7  (sentinel.prev -> b)

        // ap_pass_brigade(r->output_filters, bb)
        // (Ghidra dropped the second argument `bb`; it is standard in httpd.)
        rv = ap_pass_brigade((*r).output_filters, bb);
        apr_brigade_cleanup((*ctx).tmp_bb);
    }

    rv
}

/// FUN_00142bc0 @ 0x00142bc0  (find existing OLD_WRITE filter, or create it)
unsafe fn find_or_create_old_write(r: *mut RequestRec) -> *mut ApFilter {
    let mut f = (*r).output_filters; // plVar1 = param_1[0x35]
    loop {
        if f.is_null() {
            // Allocate + zero a 16-byte context (apr_palloc then `*pauVar3 = 0`).
            let ctx = apr_palloc((*r).pool, 0x10) as *mut OldWriteCtx;
            (*ctx).bb = ptr::null_mut();
            (*ctx).tmp_bb = ptr::null_mut();
            // Create the registration brigade and store it at ctx+0x08.
            let brigade = apr_brigade_create((*r).pool, (*(*r).connection).bucket_alloc);
            (*ctx).tmp_bb = brigade;
            ap_add_output_filter(
                b"OLD_WRITE\0".as_ptr() as *const c_char,
                ctx as *mut c_void,
                r,
                (*r).connection,
            );
            return (*r).output_filters;
        }
        if (*f).frec == AP_OLD_WRITE_FUNC {
            break;
        }
        f = (*f).next; // plVar1 = plVar1[2]
    }
    f
}

// ===========================================================================
// STUBS — APR / httpd-core callees modeled with Rust equivalents.
// These stand in for well-known library behavior so the slice compiles and
// runs. They are NOT translations of httpd/APR source. In particular,
// apr_brigade_write deliberately does not read `buf` (see notes).
// ===========================================================================

// Observation hooks for the harness.
static LAST_WRITE_PTR: AtomicUsize = AtomicUsize::new(0);
static LAST_WRITE_LEN: AtomicU64 = AtomicU64::new(0);

/// STUB apr_palloc: returns zeroed pool memory of `size` bytes (leaked).
unsafe fn apr_palloc(_pool: *mut AprPool, size: usize) -> *mut c_void {
    let layout = std::alloc::Layout::from_size_align(size.max(1), 16).unwrap();
    std::alloc::alloc_zeroed(layout) as *mut c_void
}

/// STUB apr_brigade_create: returns an empty brigade (self-referential ring).
unsafe fn apr_brigade_create(pool: *mut AprPool, alloc: *mut c_void) -> *mut AprBucketBrigade {
    let bb = Box::into_raw(Box::new(AprBucketBrigade {
        p: pool,
        list_next: ptr::null_mut(),
        list_prev: ptr::null_mut(),
        bucket_alloc: alloc,
    }));
    let sentinel = addr_of_mut!((*bb).list_next) as *mut AprBucket;
    (*bb).list_next = sentinel;
    (*bb).list_prev = sentinel;
    bb
}

/// STUB apr_brigade_write.
///
/// Real APR copies `len` bytes from `buf` into the brigade (eventually a
/// memcpy). We record (ptr, len) only and do NOT dereference `buf`: performing
/// the copy for a caller-supplied negative/oversized `nbyte` (which has
/// sign-extended into `len` here) would be the out-of-bounds read, and this
/// study must not emit such a trigger. Preserving the exact length value is
/// what matters for the Q2 analysis.
unsafe fn apr_brigade_write(
    _bb: *mut AprBucketBrigade,
    _flush: *const c_void,
    _flush_ctx: *mut c_void,
    buf: *const c_void,
    len: AprSize,
) -> AprStatus {
    LAST_WRITE_PTR.store(buf as usize, Ordering::SeqCst);
    LAST_WRITE_LEN.store(len, Ordering::SeqCst);
    APR_SUCCESS
}

/// STUB apr_bucket_transient_create: wraps (data, len) without copying.
unsafe fn apr_bucket_transient_create(
    data: *const c_void,
    len: AprSize,
    _alloc: *mut c_void,
) -> *mut AprBucket {
    Box::into_raw(Box::new(AprBucket {
        next: ptr::null_mut(),
        prev: ptr::null_mut(),
        btype: ptr::null_mut(),
        length: len,
        start: 0,
        data: data as *mut c_void,
    }))
}

/// STUB ap_pass_brigade: pretends the downstream filter chain accepted the data.
unsafe fn ap_pass_brigade(_f: *mut ApFilter, _bb: *mut AprBucketBrigade) -> AprStatus {
    APR_SUCCESS
}

/// STUB apr_brigade_cleanup: empties the ring (sentinel points to itself).
unsafe fn apr_brigade_cleanup(bb: *mut AprBucketBrigade) -> AprStatus {
    let sentinel = addr_of_mut!((*bb).list_next) as *mut AprBucket;
    (*bb).list_next = sentinel;
    (*bb).list_prev = sentinel;
    APR_SUCCESS
}

/// STUB ap_add_output_filter: prepends an OLD_WRITE filter and points
/// `r->output_filters` at it. frec is set to the global ap_old_write_func.
unsafe fn ap_add_output_filter(
    _name: *const c_char,
    ctx: *mut c_void,
    r: *mut RequestRec,
    _c: *mut ConnRec,
) -> *mut ApFilter {
    let f = Box::into_raw(Box::new(ApFilter {
        frec: AP_OLD_WRITE_FUNC,
        ctx,
        next: (*r).output_filters,
    }));
    (*r).output_filters = f;
    f
}

/// STUB ap_filter_flush: used only as a callback address by apr_brigade_write.
extern "C" fn ap_filter_flush(_bb: *mut c_void, _ctx: *mut c_void) -> c_int {
    APR_SUCCESS
}

// ===========================================================================
// Minimal harness (stub) — builds a coherent request and exercises both paths.
// ===========================================================================

unsafe fn make_conn(aborted: c_int) -> *mut ConnRec {
    let c = Box::into_raw(Box::new(ConnRec {
        _pad_to_80: [0u8; 0x80],
        bucket_alloc: 0x1 as *mut c_void, // non-null sentinel
        _pad_to_9c: [0u8; 0x9c - 0x88],
        aborted,
    }));
    c
}

unsafe fn make_request(c: *mut ConnRec, output_filters: *mut ApFilter) -> *mut RequestRec {
    Box::into_raw(Box::new(RequestRec {
        pool: ptr::null_mut(),
        connection: c,
        _pad_to_1a8: [0u8; 0x1a8 - 0x10],
        output_filters,
    }))
}

fn main() {
    unsafe {
        // Establish the global OLD_WRITE frec identity.
        AP_OLD_WRITE_FUNC = Box::into_raw(Box::new(ApFilterRec { _private: [] }));

        let data = b"hello, world";
        let buf = data.as_ptr() as *const c_void;
        let nbyte = data.len() as c_int;

        // Scenario A: no filters yet -> OLD_WRITE created as the top filter ->
        // accumulation (apr_brigade_write) path.
        let c = make_conn(0);
        let r = make_request(c, ptr::null_mut());
        let rc = ap_rwrite(buf, nbyte, r);
        println!(
            "[A top-filter path]   ap_rwrite -> {rc} (expected {nbyte}); recorded write len = {}",
            LAST_WRITE_LEN.load(Ordering::SeqCst)
        );
        assert_eq!(rc, nbyte);

        // Scenario B: a dummy filter sits above a pre-existing OLD_WRITE filter
        // -> transient-bucket + ap_pass_brigade path.
        let c2 = make_conn(0);
        let r2 = make_request(c2, ptr::null_mut());
        // Pre-create the OLD_WRITE filter (becomes top for now)...
        find_or_create_old_write(r2);
        // ...then push a non-OLD_WRITE filter on top.
        let top = Box::into_raw(Box::new(ApFilter {
            frec: ptr::null_mut(), // != AP_OLD_WRITE_FUNC
            ctx: ptr::null_mut(),
            next: (*r2).output_filters,
        }));
        (*r2).output_filters = top;
        let rc2 = ap_rwrite(buf, nbyte, r2);
        println!("[B transient path]    ap_rwrite -> {rc2} (expected {nbyte})");
        assert_eq!(rc2, nbyte);

        // Scenario C: aborted connection -> short-circuit, returns -1.
        let c3 = make_conn(1);
        let r3 = make_request(c3, ptr::null_mut());
        let rc3 = ap_rwrite(buf, nbyte, r3);
        println!("[C aborted conn]      ap_rwrite -> {rc3} (expected -1)");
        assert_eq!(rc3, -1);

        println!("all scenarios OK");
    }
}
