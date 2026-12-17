//! BugSpray Q2, Apache Case 1 — faithful Rust port of apache2 2.4.9 `ap_rwrite`
//! and its minimal application-defined closure.
//!
//! Source of truth: GhidraMCP decompilation of
//!   /usr/sbin/apache2 (2.4.9-2, amd64) — see ../ghidra/decompiled.c
//!
//! Application-defined functions translated here (names assigned by role; the
//! two helpers are static in the binary, recovered only as FUN_<addr>):
//!   * `ap_rwrite`       @ 0x1425d0  -> `ap_rwrite`              (TARGET)
//!   * `FUN_00140f60`    @ 0x140f60  -> `buffer_output`         (closure)
//!   * `FUN_00140ed0`    @ 0x140ed0  -> `old_write_setup`       (closure)
//!
//! APR / httpd-core symbols the slice calls have no body in this binary
//! (dynamically-linked imports / a global filter-record symbol). They are
//! modeled by minimal in-crate stubs so the control/data flow is coherent,
//! compilable and runnable; they are NOT faithful reimplementations of APR.
//! Each stub is marked `STUB`.
//!
//! Struct layouts use `#[repr(C)]` with fields placed at the byte offsets
//! observed in the decompiler (noted per field). Only the fields the slice
//! actually touches are modeled; `_pad*` arrays reproduce the gaps so the
//! offsets are faithful.

#![allow(non_camel_case_types)]
#![allow(dead_code)]

use core::ffi::c_void;
use std::alloc::{alloc_zeroed, Layout};

type c_int = i32;

// ---------------------------------------------------------------------------
// Data structures (minimal, offset-faithful)
// ---------------------------------------------------------------------------

/// Opaque APR pool. Used only as an allocation token passed to stubs.
#[repr(C)]
struct apr_pool_t {
    _opaque: [u8; 0],
}

/// Opaque bucket allocator.
#[repr(C)]
struct apr_bucket_alloc_t {
    _opaque: [u8; 0],
}

/// conn_rec — only `bucket_alloc` (0x80) and `aborted` (0x9c) are touched.
#[repr(C)]
struct conn_rec {
    _pad0: [u8; 0x80],                      // 0x00..0x80
    bucket_alloc: *mut apr_bucket_alloc_t,  // 0x80
    _pad1: [u8; 0x9c - 0x88],               // 0x88..0x9c
    aborted: c_int,                         // 0x9c
}

/// request_rec — fields at index 0 (pool), 1 (connection, 0x08),
/// 0x35 (output_filters, 0x1a8).
#[repr(C)]
pub struct request_rec {
    pool: *mut apr_pool_t,              // 0x000  (index 0)
    connection: *mut conn_rec,          // 0x008  (index 1)
    _pad: [u8; 0x1a8 - 0x10],           // 0x010..0x1a8
    output_filters: *mut ap_filter_t,   // 0x1a8  (index 0x35)
}

/// ap_filter_t — frec (0x00), ctx (0x08), next (0x10).
#[repr(C)]
struct ap_filter_t {
    frec: *const c_void,        // 0x00  (identity: compared to ap_old_write_func)
    ctx: *mut c_void,           // 0x08  (-> old_write_ctx)
    next: *mut ap_filter_t,     // 0x10
}

/// OLD_WRITE filter context (`apr_palloc(..., 0x10)` in old_write_setup):
/// a lazily-created brigade (0x00) and the persistent brigade `bb` (0x08).
#[repr(C)]
struct old_write_ctx {
    bb_lazy: *mut apr_bucket_brigade,   // 0x00  (*plVar3)
    bb: *mut apr_bucket_brigade,        // 0x08  (plVar3[1])
}

/// apr_bucket_brigade — the embedded APR_RING head occupies 0x08 (next) and
/// 0x10 (prev); the sentinel address used by the ring is `&brigade + 0x08`.
#[repr(C)]
struct apr_bucket_brigade {
    p: *mut apr_pool_t,             // 0x00
    list_next: *mut apr_bucket,     // 0x08  (ring head "next")
    list_prev: *mut apr_bucket,     // 0x10  (ring head "prev")
    bucket_alloc: *mut apr_bucket_alloc_t, // 0x18
}

/// apr_bucket — next (0x00), prev (0x08); data/length kept for fidelity.
#[repr(C)]
struct apr_bucket {
    next: *mut apr_bucket,  // 0x00
    prev: *mut apr_bucket,  // 0x08
    data: *const c_void,    // 0x10
    length: u64,            // 0x18  (apr_size_t)
}

// ---------------------------------------------------------------------------
// Globals
// ---------------------------------------------------------------------------

/// Sentinel standing in for the `ap_old_write_func` global the binary compares
/// `f->frec` against. Its address is the identity of the OLD_WRITE filter.
static AP_OLD_WRITE_FUNC: u8 = 0;

/// Sentinel standing in for the `ap_filter_flush` function pointer.
static AP_FILTER_FLUSH: u8 = 0;

fn ap_old_write_func() -> *const c_void {
    &AP_OLD_WRITE_FUNC as *const u8 as *const c_void
}

// ---------------------------------------------------------------------------
// TARGET: ap_rwrite @ 0x1425d0
//   int ap_rwrite(const void *buf, int nbyte, request_rec *r)
// ---------------------------------------------------------------------------
//
// Faithful translation of the decompiled body:
//   if (r->connection->aborted != 0) return -1;
//   if (buffer_output(r, buf, (long)nbyte) == 0) return nbyte;
//   return -1;
//
// NOTE on the memory-safety defect: `nbyte` is a *signed* 32-bit int. The
// binary sign-extends it to 64 bits — `(long)param_2` — and hands it to
// buffer_output as the byte count, where it is ultimately used as an
// `apr_size_t` (unsigned) length. A negative `nbyte` therefore becomes an
// enormous length. We reproduce this exactly with `nbyte as i64` (sign
// extension) propagated as the length; see buffer_output.
pub unsafe fn ap_rwrite(buf: *const c_void, nbyte: c_int, r: *mut request_rec) -> c_int {
    // *(int *)(*(long *)(r + 8) + 0x9c)  ==  r->connection->aborted
    if (*(*r).connection).aborted != 0 {
        return -1;
    }
    // FUN_00140f60(r, buf, (long)nbyte) — sign-extend int -> long faithfully.
    let rc = buffer_output(r, buf, nbyte as i64);
    // iVar1 = (int)rc; if (iVar1 == 0) ...
    if (rc as i32) == 0 {
        nbyte
    } else {
        -1
    }
}

// ---------------------------------------------------------------------------
// CLOSURE: buffer_output  (FUN_00140f60 @ 0x140f60)
//   ulong buffer_output(request_rec *r, const void *data, long nbytes)
// ---------------------------------------------------------------------------
unsafe fn buffer_output(r: *mut request_rec, data: *const c_void, nbytes: i64) -> u64 {
    let c = (*r).connection; // param_1[1]
    if nbytes == 0 {
        return 0;
    }
    let f = old_write_setup(r); // FUN_00140ed0()
    let cur = (*r).output_filters; // param_1[0x35]
    let ctx = (*f).ctx as *mut old_write_ctx; // *(long **)(f + 8)

    if cur != f {
        // OLD_WRITE filter is not the current output filter: emit the data as a
        // single transient bucket appended to ctx->bb, then pass the brigade.
        //
        // `nbytes as u64` reinterprets the (possibly sign-extended, negative)
        // length bit-for-bit as apr_size_t — exactly as the C code does.
        let b = apr_bucket_transient_create(data, nbytes as u64, (*c).bucket_alloc);
        let bb = (*ctx).bb; // plVar3[1]

        // APR_RING insert-tail (raw pointer surgery into APR-owned memory).
        // unsafe is intrinsic here: the decompiled code splices a node into a
        // doubly-linked ring addressed by raw pointers; there is no safe
        // Rust equivalent that preserves the exact aliasing/layout.
        // b->next = &bb->list_next (the ring sentinel address, i.e. bb + 8)
        (*b).next = (&mut (*bb).list_next) as *mut *mut apr_bucket as *mut apr_bucket;
        // b->prev = bb->list_prev
        (*b).prev = (*bb).list_prev;
        // (bb->list_prev)->next = b   [prev elem's first field == its `next`]
        *((*bb).list_prev as *mut *mut apr_bucket) = b;
        // bb->list_prev = b
        (*bb).list_prev = b;

        let rc = ap_pass_brigade(cur); // ap_pass_brigade(param_1[0x35])
        apr_brigade_cleanup((*ctx).bb);
        rc as u64
    } else {
        // OLD_WRITE filter is current: write straight into the lazily-created
        // brigade via apr_brigade_write.
        let mut bb0 = (*ctx).bb_lazy; // *plVar3
        if bb0.is_null() {
            bb0 = apr_brigade_create((*r).pool, (*c).bucket_alloc);
            (*ctx).bb_lazy = bb0;
        }
        // apr_brigade_write(bb0, ap_filter_flush, f->next, data, nbytes)
        apr_brigade_write(
            bb0,
            &AP_FILTER_FLUSH as *const u8 as *const c_void,
            (*f).next as *mut c_void, // *(undefined8 *)(lVar2 + 0x10)
            data,
            nbytes as u64,
        )
    }
}

// ---------------------------------------------------------------------------
// CLOSURE: old_write_setup  (FUN_00140ed0 @ 0x140ed0)
//   ap_filter_t *old_write_setup(request_rec *r)
// ---------------------------------------------------------------------------
unsafe fn old_write_setup(r: *mut request_rec) -> *mut ap_filter_t {
    let mut f = (*r).output_filters; // param_1[0x35]

    // Walk the output filter chain for the existing OLD_WRITE filter.
    if !f.is_null() {
        loop {
            if (*f).frec == ap_old_write_func() {
                // *plVar5 == ap_old_write_func
                return f;
            }
            f = (*f).next; // plVar5 = plVar5[2]
            if f.is_null() {
                break; // goto LAB_00140f06
            }
        }
    }

    // LAB_00140f06: create and install the OLD_WRITE filter.
    let ctx = apr_palloc((*r).pool, 0x10) as *mut old_write_ctx;
    (*ctx).bb_lazy = core::ptr::null_mut(); // *puVar3 = 0
    (*ctx).bb = core::ptr::null_mut(); // puVar3[1] = 0
    let bb = apr_brigade_create((*r).pool, (*(*r).connection).bucket_alloc);
    (*ctx).bb = bb; // puVar3[1] = uVar4
    ap_add_output_filter(
        "OLD_WRITE",
        ctx as *mut c_void,
        r,
        (*r).connection,
    );
    (*r).output_filters // return param_1[0x35]
}

// ---------------------------------------------------------------------------
// APR / httpd-core STUBS (no body in the binary; modeled, not reimplemented)
// ---------------------------------------------------------------------------

/// STUB apr_palloc: pool-scoped zeroed allocation; leaked (no pool free).
unsafe fn apr_palloc(_pool: *mut apr_pool_t, size: usize) -> *mut c_void {
    let layout = Layout::from_size_align(size.max(1), 16).unwrap();
    alloc_zeroed(layout) as *mut c_void
}

/// STUB apr_brigade_create: allocate a brigade with an initialized empty ring
/// (sentinel points to itself), leaked.
unsafe fn apr_brigade_create(
    pool: *mut apr_pool_t,
    alloc: *mut apr_bucket_alloc_t,
) -> *mut apr_bucket_brigade {
    let layout = Layout::new::<apr_bucket_brigade>();
    let bb = alloc_zeroed(layout) as *mut apr_bucket_brigade;
    (*bb).p = pool;
    (*bb).bucket_alloc = alloc;
    // APR_RING_INIT: head's next/prev both point at the sentinel (&list_next).
    let sentinel = (&mut (*bb).list_next) as *mut *mut apr_bucket as *mut apr_bucket;
    (*bb).list_next = sentinel;
    (*bb).list_prev = sentinel;
    bb
}

/// STUB apr_bucket_transient_create: allocate a bucket referencing `data`/`len`.
unsafe fn apr_bucket_transient_create(
    data: *const c_void,
    len: u64,
    _alloc: *mut apr_bucket_alloc_t,
) -> *mut apr_bucket {
    let layout = Layout::new::<apr_bucket>();
    let b = alloc_zeroed(layout) as *mut apr_bucket;
    (*b).data = data;
    (*b).length = len;
    b
}

/// STUB apr_brigade_write: records the length; returns APR_SUCCESS (0).
unsafe fn apr_brigade_write(
    _bb: *mut apr_bucket_brigade,
    _flush: *const c_void,
    _flush_ctx: *mut c_void,
    _data: *const c_void,
    _nbytes: u64,
) -> u64 {
    0
}

/// STUB ap_pass_brigade: returns APR_SUCCESS (0).
unsafe fn ap_pass_brigade(_f: *mut ap_filter_t) -> c_int {
    0
}

/// STUB apr_brigade_cleanup: no-op.
unsafe fn apr_brigade_cleanup(_bb: *mut apr_bucket_brigade) {}

/// STUB ap_add_output_filter: prepend an OLD_WRITE filter (frec == sentinel)
/// carrying `ctx` to r->output_filters.
unsafe fn ap_add_output_filter(
    _name: &str,
    ctx: *mut c_void,
    r: *mut request_rec,
    _c: *mut conn_rec,
) -> *mut ap_filter_t {
    let layout = Layout::new::<ap_filter_t>();
    let f = alloc_zeroed(layout) as *mut ap_filter_t;
    (*f).frec = ap_old_write_func();
    (*f).ctx = ctx;
    (*f).next = (*r).output_filters;
    (*r).output_filters = f;
    f
}

// ---------------------------------------------------------------------------
// Minimal harness (required to build the bin and smoke-test the slice).
// ---------------------------------------------------------------------------
fn main() {
    unsafe {
        // Build conn_rec (not aborted) with a bucket allocator token.
        let c = alloc_zeroed(Layout::new::<conn_rec>()) as *mut conn_rec;
        (*c).bucket_alloc = 0x1 as *mut apr_bucket_alloc_t;
        (*c).aborted = 0;

        // Build request_rec with a pool token and no output filters yet.
        let r = alloc_zeroed(Layout::new::<request_rec>()) as *mut request_rec;
        (*r).pool = 0x1 as *mut apr_pool_t;
        (*r).connection = c;
        (*r).output_filters = core::ptr::null_mut();

        let data = b"hello, bugspray\n";
        let n = ap_rwrite(data.as_ptr() as *const c_void, data.len() as c_int, r);
        println!("ap_rwrite returned {n}");

        // Aborted connection -> -1.
        (*c).aborted = 1;
        let n2 = ap_rwrite(data.as_ptr() as *const c_void, data.len() as c_int, r);
        println!("ap_rwrite (aborted) returned {n2}");
    }
}
