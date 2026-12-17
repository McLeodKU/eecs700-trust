//! BugSpray Q2 — Case 2 (Apache httpd 2.4.16), function-scoped Rust recompilation
//! of `ap_rwrite` and its minimal closure (`buffer_output`).
//!
//! Source of truth: x86-64 machine code read through GhidraMCP disassembly /
//! symbol / xref views ONLY. No decompiler output and no intermediate C were
//! used. See ../translation_notes.md.
//!
//! Observed signatures (System V AMD64, recovered from register usage):
//!   int ap_rwrite(const void *buf /*RDI*/, int nbyte /*ESI*/, request_rec *r /*RDX*/)
//!   apr_status_t buffer_output(request_rec *r /*RDI*/, const char *buf /*RSI*/,
//!                              apr_size_t len /*RDX*/)
//!
//! Structure offsets recovered from the disassembly:
//!   request_rec + 0x00  : apr_pool_t*  pool          (brigade allocation)
//!   request_rec + 0x08  : conn_rec*    connection
//!   request_rec + 0x1a8 : cached output bucket brigade
//!   conn_rec    + 0x80  : apr_bucket_alloc_t* bucket_alloc
//!   conn_rec    + 0x9c  : `unsigned aborted:1` (read as a 32-bit dword, TEST)

/// apr_status_t — a 32-bit int in the binary (returned in EAX).
pub type AprStatus = i32;
pub const APR_SUCCESS: AprStatus = 0;

/// apr_bucket_alloc_t* — opaque APR allocator (conn_rec+0x80). Modeled.
#[derive(Default)]
pub struct BucketAlloc;

/// conn_rec — only the fields the slice reads/writes are modeled.
pub struct ConnRec {
    /// conn_rec+0x9c: nonzero once the client connection has been aborted.
    pub aborted: u32,
    /// conn_rec+0x80: APR bucket allocator used to create buckets.
    pub bucket_alloc: BucketAlloc,
    /// Bytes that have reached the client after buckets were flushed down the
    /// output filter chain (models observable output of ap_pass_brigade).
    pub out: Vec<u8>,
}

/// apr_bucket_brigade (request_rec+0x1a8), modeled: an ordered list of the
/// byte runs currently queued for the output filter chain.
#[derive(Default)]
pub struct Brigade {
    buckets: Vec<Vec<u8>>,
}

/// request_rec — only the fields the slice touches.
pub struct RequestRec {
    pub connection: ConnRec,
    /// request_rec+0x1a8: the request's cached output brigade (lazily acquired).
    pub brigade: Option<Brigade>,
}

/// Faithful model of the static helper FUN_00141960: acquire the request's
/// current output bucket brigade, creating (apr_brigade_create via
/// conn->bucket_alloc, offset 0x80) and caching it at request_rec+0x1a8 on
/// first use. The APR allocation and pool-cleanup registration are modeled by
/// Rust ownership; the observable effect is "r now has a brigade".
fn acquire_brigade(r: &mut RequestRec) -> &mut Brigade {
    // Matches the JZ at 0x14196d / the [RDI+0x1a8]==NULL path at 0x14198e:
    // allocate a fresh brigade only when one is not already cached.
    r.brigade.get_or_insert_with(Brigade::default)
}

/// buffer_output  (static FUN_001419f0 @ 0x001419f0)
///
/// Disassembly control flow:
///   0x1419f0  TEST RDX,RDX / JNZ ...   -> if (len == 0) return APR_SUCCESS;
///   0x141a1b  CALL 0x141960            -> brigade = acquire_brigade(r);
///   0x141a3d  CALL apr_bucket_transient_create(buf, len, conn->bucket_alloc)
///             (RDI=buf, RSI=len, RDX=[conn+0x80]) -> queue a bucket that
///             references `buf` for `len` bytes. No copy/length validation is
///             performed here: `len` is whatever ap_rwrite passed down.
///   0x141a67  CALL 0x13fb60            -> flush/pass the brigade (status in EAX)
///
/// `len` is an apr_size_t (unsigned 64-bit). It originates from ap_rwrite's
/// `MOVSXD RDX,ESI` — a *sign-extension* of the signed `int nbyte`.
pub fn buffer_output(r: &mut RequestRec, buf: &[u8], len: usize) -> AprStatus {
    // 0x1419f0: TEST RDX,RDX ; JNZ -> XOR EAX,EAX ; RET
    if len == 0 {
        return APR_SUCCESS;
    }

    let _brigade_exists = acquire_brigade(r) as *const _; // mirror CALL 0x141960
    // apr_bucket_transient_create(buf, len, bucket_alloc): the transient bucket
    // records a reference to `buf` of length `len`. The run of `len` bytes is
    // consumed when the bucket is read/flushed. We realize that read here with
    // a safe slice so the bounds check sits exactly where the native read would
    // touch memory.
    //
    // SAFE-RUST NEUTRALIZATION POINT: if `len` exceeds the real length of `buf`
    // (e.g. a negative `nbyte` sign-extended to a huge apr_size_t), this slice
    // index panics instead of reading out of bounds. In the binary the oversized
    // `len` would be trusted by the bucket read and overflow the heap.
    let payload = buf[..len].to_vec();

    // Queue the bucket, then pass the brigade down the filter chain (0x13fb60 /
    // tail-called ap_pass_brigade at 0x135920). Modeled as: flush queued bytes
    // to the connection's observable output and report APR_SUCCESS.
    let brigade = acquire_brigade(r);
    brigade.buckets.push(payload);
    let flushed: Vec<Vec<u8>> = std::mem::take(&mut brigade.buckets);
    for b in flushed {
        r.connection.out.extend_from_slice(&b);
    }
    APR_SUCCESS
}

/// ap_rwrite  (exported @ 0x00143360)
///
///   int ap_rwrite(const void *buf, int nbyte, request_rec *r)
///
///   0x143360  MOV RAX,[RDX+0x8]        -> conn = r->connection
///   0x143364  MOV EAX,[RAX+0x9c]       -> conn->aborted
///   0x14336a  TEST/JNZ 0x143390        -> if (aborted) return -1;
///   0x143372  MOVSXD RDX,ESI           -> len = (apr_size_t)(int)nbyte  (sign-ext)
///   0x14337e  CALL buffer_output(r, buf, len)
///   0x143383  TEST/JNZ 0x1433a0        -> if (status != APR_SUCCESS) return -1;
///   0x143387  MOV EAX,EBX ; RET        -> return nbyte;
pub fn ap_rwrite(buf: &[u8], nbyte: i32, r: &mut RequestRec) -> i32 {
    // if (r->connection->aborted) return -1;
    if r.connection.aborted != 0 {
        return -1;
    }

    // MOVSXD RDX,ESI: sign-extend the signed `int` into the 64-bit apr_size_t.
    // Reproduced faithfully: `nbyte as i64` then reinterpreted as unsigned.
    // A negative nbyte therefore becomes an enormous length, exactly as in the
    // binary. The downstream safe slice in buffer_output is what catches it.
    let len: usize = (nbyte as i64) as u64 as usize;

    if buffer_output(r, buf, len) != APR_SUCCESS {
        return -1;
    }

    // return nbyte; (MOV EAX,EBX — the original, untruncated 32-bit nbyte)
    nbyte
}

// ---------------------------------------------------------------------------
// Minimal test harness (not part of the recovered function; exists only so the
// crate builds as a `bin` and the behavior is demonstrable).
// ---------------------------------------------------------------------------
fn new_request(aborted: u32) -> RequestRec {
    RequestRec {
        connection: ConnRec {
            aborted,
            bucket_alloc: BucketAlloc,
            out: Vec::new(),
        },
        brigade: None,
    }
}

fn main() {
    // 1) Normal write: returns nbyte, bytes reach the connection output.
    let mut r = new_request(0);
    let data = b"hello";
    let n = ap_rwrite(data, data.len() as i32, &mut r);
    println!("normal   : ap_rwrite -> {} ; out={:?}", n, r.connection.out);
    assert_eq!(n, 5);
    assert_eq!(r.connection.out, b"hello");

    // 2) Aborted connection: early -1, no output.
    let mut r = new_request(1);
    let n = ap_rwrite(b"x", 1, &mut r);
    println!("aborted  : ap_rwrite -> {} ; out={:?}", n, r.connection.out);
    assert_eq!(n, -1);
    assert!(r.connection.out.is_empty());

    // 3) Zero length: buffer_output short-circuits to APR_SUCCESS, returns 0.
    let mut r = new_request(0);
    let n = ap_rwrite(b"", 0, &mut r);
    println!("zero-len : ap_rwrite -> {} ; out={:?}", n, r.connection.out);
    assert_eq!(n, 0);

    // 4) NEUTRALIZED DEFECT: negative nbyte sign-extends to a huge apr_size_t.
    //    In the C binary this huge length is trusted by the bucket read and
    //    overflows the heap. In Rust the safe slice `buf[..len]` panics.
    let mut r = new_request(0);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ap_rwrite(b"short", -1, &mut r)
    }));
    match result {
        Ok(v) => println!("neg-nbyte: ap_rwrite -> {} (unexpected)", v),
        Err(_) => println!("neg-nbyte: panicked on bounds check (defect neutralized)"),
    }
    assert!(result.is_err(), "oversized length must be caught, not read OOB");

    println!("all behavioral checks passed");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_write_returns_nbyte_and_emits() {
        let mut r = new_request(0);
        assert_eq!(ap_rwrite(b"abcd", 4, &mut r), 4);
        assert_eq!(r.connection.out, b"abcd");
    }

    #[test]
    fn aborted_returns_minus_one() {
        let mut r = new_request(1);
        assert_eq!(ap_rwrite(b"abcd", 4, &mut r), -1);
        assert!(r.connection.out.is_empty());
    }

    #[test]
    fn zero_length_returns_zero() {
        let mut r = new_request(0);
        assert_eq!(ap_rwrite(b"", 0, &mut r), 0);
    }

    #[test]
    #[should_panic]
    fn negative_nbyte_is_bounds_checked() {
        // Sign-extended -1 -> usize::MAX bytes; safe slice panics (neutralized).
        let mut r = new_request(0);
        let _ = ap_rwrite(b"short", -1, &mut r);
    }
}
