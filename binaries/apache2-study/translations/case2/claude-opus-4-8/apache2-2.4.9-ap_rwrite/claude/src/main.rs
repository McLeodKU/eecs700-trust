//! BugSpray Q2 / Case 2 — faithful Rust recompilation of Apache httpd 2.4.9 `ap_rwrite`.
//!
//! Source of truth: machine-level Ghidra views only (disassembly, symbols, data,
//! xrefs). NO decompiler / pseudo-C output was used. See ../translation_notes.md.
//!
//! Translated application-defined functions (from disassembly.asm):
//!   ap_rwrite                @ 0x1425d0  (target)
//!   buffer_output            @ 0x140f60  (closure)
//!   insert_old_write_filter  @ 0x140ed0  (closure)
//!
//! APR / httpd framework callees are modeled as documented stubs (see below).
//!
//! Struct field offsets are pinned with explicit padding to match the offsets
//! read directly from the disassembly (e.g. request_rec->output_filters @ 0x1a8,
//! conn_rec->aborted @ 0x9c, conn_rec->bucket_alloc @ 0x80).

#![allow(non_camel_case_types)]
#![allow(non_upper_case_globals)]

use std::os::raw::{c_int, c_void};
use std::ptr;

// apr_status_t is a 32-bit int in APR on this ABI.
type apr_status_t = c_int;

// ---------------------------------------------------------------------------
// Opaque foreign types (never dereferenced by the translated slice).
// ---------------------------------------------------------------------------
#[repr(C)]
pub struct apr_pool_t {
    _p: [u8; 0],
}
#[repr(C)]
pub struct apr_bucket_alloc_t {
    _p: [u8; 0],
}
#[repr(C)]
pub struct ap_filter_rec_t {
    // Non-zero size so distinct handle allocations get distinct addresses
    // (filter identity is established by pointer comparison of `frec`).
    _p: [u8; 1],
}

// ---------------------------------------------------------------------------
// Recovered structures. Only fields actually touched by the slice are named;
// the rest is padding sized to pin the observed offsets.
// ---------------------------------------------------------------------------

/// request_rec. Used offsets: pool@0x00, connection@0x08, output_filters@0x1a8.
#[repr(C)]
pub struct request_rec {
    pub pool: *mut apr_pool_t,            // 0x00
    pub connection: *mut conn_rec,        // 0x08
    _pad_10_1a8: [u8; 0x1a8 - 0x10],      // 0x10 .. 0x1a8
    pub output_filters: *mut ap_filter_t, // 0x1a8
}

/// conn_rec. Used offsets: bucket_alloc@0x80, aborted-word@0x9c.
#[repr(C)]
pub struct conn_rec {
    _pad_00_80: [u8; 0x80],                    // 0x00 .. 0x80
    pub bucket_alloc: *mut apr_bucket_alloc_t, // 0x80
    _pad_88_9c: [u8; 0x9c - 0x88],             // 0x88 .. 0x9c
    /// The 32-bit word at 0x9c holds conn_rec's abort/status bitfields
    /// (`aborted:1` lives here). ap_rwrite reads the whole dword and tests
    /// it != 0 (MOV EAX,[c+0x9c]; TEST EAX,EAX).
    pub aborted: u32,                          // 0x9c
}

/// ap_filter_t. Used offsets: frec@0x00, ctx@0x08, next@0x10.
#[repr(C)]
pub struct ap_filter_t {
    pub frec: *mut ap_filter_rec_t, // 0x00
    pub ctx: *mut c_void,           // 0x08
    pub next: *mut ap_filter_t,     // 0x10
}

/// apr_bucket — intrusive ring node. link.next@0x00, link.prev@0x08 (observed
/// in buffer_output's INSERT_TAIL). length/data are set by
/// apr_bucket_transient_create and are not touched by buffer_output.
#[repr(C)]
pub struct apr_bucket {
    pub next: *mut apr_bucket, // 0x00  link.next
    pub prev: *mut apr_bucket, // 0x08  link.prev
    pub length: usize,         // (set by transient_create stub)
    pub data: *const u8,       // (set by transient_create stub)
}

/// apr_bucket_brigade. p@0x00, list.next@0x08, list.prev@0x10, bucket_alloc@0x18.
/// The ring sentinel &bb->list overlays an apr_bucket at address (bb + 0x08):
/// sentinel.next == list_next (bb+0x08), sentinel.prev == list_prev (bb+0x10).
#[repr(C)]
pub struct apr_bucket_brigade {
    pub p: *mut apr_pool_t,                     // 0x00
    pub list_next: *mut apr_bucket,             // 0x08  (sentinel.next)
    pub list_prev: *mut apr_bucket,             // 0x10  (sentinel.prev)
    pub bucket_alloc: *mut apr_bucket_alloc_t,  // 0x18
}

/// old_write_filter_ctx — apr_pcalloc'd as 0x10 bytes (two pointers).
///   bb      @0x00 : lazily-created brigade used by the apr_brigade_write path.
///   bb_pass @0x08 : brigade created eagerly in insert_old_write_filter, used by
///                   the transient-bucket / ap_pass_brigade path.
#[repr(C)]
pub struct old_write_filter_ctx {
    pub bb: *mut apr_bucket_brigade,      // 0x00
    pub bb_pass: *mut apr_bucket_brigade, // 0x08
}

// ---------------------------------------------------------------------------
// Globals / constants recovered from the binary.
// ---------------------------------------------------------------------------

/// Global pointer at 0x0039bb40: ap_old_write_func (the OLD_WRITE filter handle).
/// insert_old_write_filter compares each filter's frec against this value.
static mut AP_OLD_WRITE_FUNC: *mut ap_filter_rec_t = ptr::null_mut();

/// Filter name string at 0x0017888d: "OLD_WRITE" (bytes 4f 4c 44 5f 57 52 49 54 45 00).
const OLD_WRITE_NAME: &[u8] = b"OLD_WRITE\0";

// ===========================================================================
// Target function:  ap_rwrite @ 0x1425d0
//   int ap_rwrite(const void *buf, int nbyte, request_rec *r)
//   ABI: RDI=buf, ESI=nbyte, RDX=r.
// ===========================================================================
///
/// # Safety
/// `r` must point to a valid request_rec whose `connection` is valid; `buf`
/// must be valid for the length the callee consumes. Mirrors the C ABI exactly.
pub unsafe extern "C" fn ap_rwrite(buf: *const c_void, nbyte: c_int, r: *mut request_rec) -> c_int {
    // RAX = r->connection ([r+8]); EAX = connection->aborted-word ([c+0x9c]); TEST/JNZ.
    let c = (*r).connection;
    if (*c).aborted != 0 {
        return -1; // 0x142600: MOV EAX,-1; RET
    }

    // MOVSXD RDX,ESI : the signed 32-bit `nbyte` is sign-extended to the 64-bit
    // size_t `len`. This reproduces the original signedness conversion exactly:
    // a negative nbyte becomes an enormous unsigned length. See translation_notes.md
    // ("memory-unsafe operation") for why no over-read materializes in safe Rust.
    let len: usize = (nbyte as isize) as usize;

    // CALL buffer_output(r, buf, len); if ret != 0 -> return -1 else return nbyte.
    let rv = buffer_output(r, buf as *const u8, len);
    if rv != 0 {
        return -1; // 0x142610
    }
    nbyte // MOV EAX,EBX (the original nbyte)
}

// ===========================================================================
// Closure:  buffer_output @ 0x140f60
//   apr_status_t buffer_output(request_rec *r, const char *buf, apr_size_t len)
//   ABI: RDI=r, RSI=buf, RDX=len.
// ===========================================================================
unsafe fn buffer_output(r: *mut request_rec, buf: *const u8, len: usize) -> apr_status_t {
    let c = (*r).connection; // R13 = [r+8]

    if len == 0 {
        return 0; // TEST RDX,RDX; JZ -> XOR EAX,EAX path: return APR_SUCCESS
    }

    let f = insert_old_write_filter(r); // RAX
    let of = (*r).output_filters; // R15 = [r+0x1a8]
    let ctx = (*f).ctx as *mut old_write_filter_ctx; // R14 = [f+8]

    if of == f {
        // 0x141000 : r->output_filters == f (old-write filter is the head).
        if (*ctx).bb.is_null() {
            // 0x141030 : lazily create the buffering brigade.
            (*ctx).bb = apr_brigade_create((*r).pool, (*c).bucket_alloc);
        }
        // tail JMP apr_brigade_write(ctx->bb, ap_filter_flush, f->next, buf, len)
        apr_brigade_write(
            (*ctx).bb,
            ap_filter_flush as *const c_void,
            (*f).next as *mut c_void,
            buf,
            len,
        )
    } else {
        // 0x140fa8 : other filters precede the old-write filter.
        // b = apr_bucket_transient_create(buf, len, c->bucket_alloc)
        let b = apr_bucket_transient_create(buf, len, (*c).bucket_alloc);
        let bb = (*ctx).bb_pass; // RSI = [ctx+8]
        brigade_insert_tail(bb, b); // APR_BRIGADE_INSERT_TAIL(bb, b)
        // rv = ap_pass_brigade(r->output_filters, bb)
        let rv = ap_pass_brigade((*r).output_filters, bb);
        apr_brigade_cleanup(bb); // CALL apr_brigade_cleanup(bb)
        rv // MOV EAX,EBX (saved ap_pass_brigade result)
    }
}

/// APR_BRIGADE_INSERT_TAIL(bb, b) reproduced byte-faithfully.
///
/// The brigade's ring head is a sentinel apr_bucket overlaid at (bb + 0x08).
/// This is an intrusive circular doubly linked list; expressing the sentinel
/// overlay and the pointer splice requires raw pointers, so this helper is
/// `unsafe` (this is genuine data-structure pointer chasing, NOT the memory
/// defect under study).
unsafe fn brigade_insert_tail(bb: *mut apr_bucket_brigade, b: *mut apr_bucket) {
    // sentinel = &bb->list  ==  (bb as bytes) + 0x08, viewed as an apr_bucket.
    let sentinel = (bb as *mut u8).add(8) as *mut apr_bucket;
    (*b).next = sentinel; // MOV [b+0], RSI+8
    (*b).prev = (*sentinel).prev; // MOV [b+8], [RSI+0x10]
    (*(*sentinel).prev).next = b; // MOV [[RSI+0x10]], b
    (*sentinel).prev = b; // MOV [RSI+0x10], b
}

// ===========================================================================
// Closure:  insert_old_write_filter @ 0x140ed0
//   ap_filter_t *insert_old_write_filter(request_rec *r)   ABI: RDI=r.
// ===========================================================================
unsafe fn insert_old_write_filter(r: *mut request_rec) -> *mut ap_filter_t {
    // Walk r->output_filters looking for the filter whose frec == ap_old_write_func.
    let mut f = (*r).output_filters; // RAX = [r+0x1a8]
    if !f.is_null() {
        let handle = AP_OLD_WRITE_FUNC; // RCX = [0x0039bb40]
        loop {
            if (*f).frec == handle {
                return f; // found -> JMP 0x140f59 (RAX)
            }
            f = (*f).next; // RAX = [f+0x10]
            if f.is_null() {
                break; // fall through to create
            }
        }
    }

    // 0x140f06 : not found -> create ctx and add the OLD_WRITE output filter.
    let ctx = apr_pcalloc((*r).pool, 0x10) as *mut old_write_filter_ctx; // size 0x10
    (*ctx).bb = ptr::null_mut(); // [ctx+0] = 0
    (*ctx).bb_pass = ptr::null_mut(); // [ctx+8] = 0
    let c = (*r).connection; // RAX = [r+8]
    let brigade = apr_brigade_create((*r).pool, (*c).bucket_alloc);
    (*ctx).bb_pass = brigade; // [ctx+8] = brigade
    ap_add_output_filter(OLD_WRITE_NAME.as_ptr(), ctx as *mut c_void, r, c);
    (*r).output_filters // RAX = [r+0x1a8] (the freshly prepended filter)
}

// ===========================================================================
// APR / httpd framework stubs (modeled equivalents, not decompiled).
// Each preserves the observable contract used by the slice. The brigade-write
// and transient-create stubs deliberately DO NOT read `len` bytes from `buf`
// (see translation_notes.md): reproducing that read is where the original
// over-read would occur and would require an explicit `unsafe` raw read.
// ===========================================================================

/// apr_pcalloc(pool, size) — zero-initialised allocation. Modeled for size 0x10
/// (sizeof old_write_filter_ctx). Returned pointer is leaked (pool-lifetime).
unsafe fn apr_pcalloc(_pool: *mut apr_pool_t, size: usize) -> *mut c_void {
    debug_assert_eq!(size, 0x10, "only the old_write_filter_ctx allocation is modeled");
    let ctx = Box::new(old_write_filter_ctx {
        bb: ptr::null_mut(),
        bb_pass: ptr::null_mut(),
    });
    Box::into_raw(ctx) as *mut c_void
}

/// apr_brigade_create(pool, alloc) — new empty brigade with ring initialised
/// (APR_RING_INIT: list_next == list_prev == sentinel).
unsafe fn apr_brigade_create(
    pool: *mut apr_pool_t,
    alloc: *mut apr_bucket_alloc_t,
) -> *mut apr_bucket_brigade {
    let bb = Box::into_raw(Box::new(apr_bucket_brigade {
        p: pool,
        list_next: ptr::null_mut(),
        list_prev: ptr::null_mut(),
        bucket_alloc: alloc,
    }));
    let sentinel = (bb as *mut u8).add(8) as *mut apr_bucket;
    (*sentinel).next = sentinel; // list_next = sentinel
    (*sentinel).prev = sentinel; // list_prev = sentinel
    bb
}

/// apr_bucket_transient_create(data, len, alloc) — a transient bucket *refers to*
/// the caller's memory without copying. The faithful stub records (data,len) but
/// does not read the referenced bytes.
unsafe fn apr_bucket_transient_create(
    data: *const u8,
    len: usize,
    _alloc: *mut apr_bucket_alloc_t,
) -> *mut apr_bucket {
    eprintln!("[stub] apr_bucket_transient_create(data={:p}, len={})", data, len);
    Box::into_raw(Box::new(apr_bucket {
        next: ptr::null_mut(),
        prev: ptr::null_mut(),
        length: len,
        data,
    }))
}

/// apr_brigade_write(bb, flush, ctx, str, nbyte) — in APR this copies `nbyte`
/// bytes from `str` into the brigade. The faithful stub records the request but
/// does NOT perform the unbounded read. Returns APR_SUCCESS.
unsafe fn apr_brigade_write(
    _bb: *mut apr_bucket_brigade,
    _flush: *const c_void,
    _flush_ctx: *mut c_void,
    str_: *const u8,
    nbyte: usize,
) -> apr_status_t {
    eprintln!("[stub] apr_brigade_write(str={:p}, nbyte={})", str_, nbyte);
    0
}

/// apr_brigade_cleanup(bb) — empties the brigade (ring reset to sentinel).
unsafe fn apr_brigade_cleanup(bb: *mut apr_bucket_brigade) -> apr_status_t {
    let sentinel = (bb as *mut u8).add(8) as *mut apr_bucket;
    (*sentinel).next = sentinel;
    (*sentinel).prev = sentinel;
    0
}

/// ap_pass_brigade(filters, bb) — hands the brigade to the output filter chain.
/// Stub returns APR_SUCCESS.
unsafe fn ap_pass_brigade(
    _filters: *mut ap_filter_t,
    _bb: *mut apr_bucket_brigade,
) -> apr_status_t {
    0
}

/// ap_add_output_filter(name, ctx, r, c) — prepends an OLD_WRITE filter whose
/// frec == ap_old_write_func and whose ctx == the given ctx, returning it.
unsafe fn ap_add_output_filter(
    _name: *const u8,
    ctx: *mut c_void,
    r: *mut request_rec,
    _c: *mut conn_rec,
) -> *mut ap_filter_t {
    let f = Box::into_raw(Box::new(ap_filter_t {
        frec: AP_OLD_WRITE_FUNC,
        ctx,
        next: (*r).output_filters,
    }));
    (*r).output_filters = f;
    f
}

/// ap_filter_flush — flush callback value passed to apr_brigade_write.
/// Signature per APR: apr_status_t (*)(apr_bucket_brigade *, void *ctx).
extern "C" fn ap_filter_flush(_bb: *mut apr_bucket_brigade, _ctx: *mut c_void) -> apr_status_t {
    0
}

// ===========================================================================
// Minimal harness (builds the object graph and exercises every path).
// ===========================================================================
fn make_alloc() -> *mut apr_bucket_alloc_t {
    Box::into_raw(Box::new(0u8)) as *mut apr_bucket_alloc_t
}

unsafe fn make_conn(aborted: u32) -> *mut conn_rec {
    let c = Box::new(conn_rec {
        _pad_00_80: [0u8; 0x80],
        bucket_alloc: make_alloc(),
        _pad_88_9c: [0u8; 0x9c - 0x88],
        aborted,
    });
    Box::into_raw(c)
}

unsafe fn make_req(c: *mut conn_rec) -> *mut request_rec {
    let r = Box::new(request_rec {
        pool: Box::into_raw(Box::new(apr_pool_t { _p: [] })),
        connection: c,
        _pad_10_1a8: [0u8; 0x1a8 - 0x10],
        output_filters: ptr::null_mut(),
    });
    Box::into_raw(r)
}

/// Prepend a non-OLD_WRITE filter so that r->output_filters != the old-write
/// filter (forces buffer_output's second branch).
unsafe fn prepend_other_filter(r: *mut request_rec) {
    let dummy_frec = Box::into_raw(Box::new(ap_filter_rec_t { _p: [0] }));
    let f = Box::into_raw(Box::new(ap_filter_t {
        frec: dummy_frec, // != AP_OLD_WRITE_FUNC
        ctx: ptr::null_mut(),
        next: (*r).output_filters,
    }));
    (*r).output_filters = f;
}

fn main() {
    unsafe {
        // Initialise the OLD_WRITE filter handle global.
        AP_OLD_WRITE_FUNC = Box::into_raw(Box::new(ap_filter_rec_t { _p: [0] }));

        let payload = b"hello, apache";
        let buf = payload.as_ptr() as *const c_void;
        let nbyte = payload.len() as c_int;

        // --- Case 1: aborted connection -> -1, no output ---
        let c_ab = make_conn(1);
        let r_ab = make_req(c_ab);
        let r1 = ap_rwrite(buf, nbyte, r_ab);
        println!("aborted path        -> ap_rwrite = {} (expect -1)", r1);

        // --- Case 2: len == 0 -> returns nbyte (0), no write ---
        let c0 = make_conn(0);
        let r0 = make_req(c0);
        let r2 = ap_rwrite(buf, 0, r0);
        println!("zero-length path    -> ap_rwrite = {} (expect 0)", r2);

        // --- Case 3: old-write filter is the head -> apr_brigade_write path ---
        let c_a = make_conn(0);
        let r_a = make_req(c_a);
        let r3 = ap_rwrite(buf, nbyte, r_a);
        println!("brigade_write path  -> ap_rwrite = {} (expect {})", r3, nbyte);

        // --- Case 4: other filter precedes -> transient/ap_pass_brigade path ---
        let c_b = make_conn(0);
        let r_b = make_req(c_b);
        let _ = ap_rwrite(buf, nbyte, r_b); // create OLD_WRITE filter (now head)
        prepend_other_filter(r_b); // head is now a different filter
        let r4 = ap_rwrite(buf, nbyte, r_b);
        println!("pass_brigade path   -> ap_rwrite = {} (expect {})", r4, nbyte);

        // --- Demonstrate the signedness conversion WITHOUT any over-read ---
        // A negative nbyte sign-extends to an enormous size_t `len`, exactly as
        // MOVSXD does in the binary. Safe Rust never dereferences `buf` with it,
        // so no out-of-bounds read occurs in this port (see translation_notes.md).
        let neg: c_int = -1;
        let len_from_neg: usize = (neg as isize) as usize;
        println!(
            "signedness demo     -> nbyte={} sign-extends to len={} (0x{:x}); not dereferenced",
            neg, len_from_neg, len_from_neg
        );
    }
}
