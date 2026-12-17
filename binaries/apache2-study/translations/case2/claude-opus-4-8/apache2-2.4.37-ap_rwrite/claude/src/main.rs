//! BugSpray Q2 Case 2 — faithful Rust recompilation of apache2 2.4.37 `ap_rwrite`.
//!
//! Scope: the exported target `ap_rwrite` (loaded addr 0x00144430) plus the one
//! application-defined function it calls directly, the static `buffer_output`
//! (FUN_00142470). `buffer_output` is modeled as a faithful STUB: its real body
//! drives the APR bucket-brigade / output-filter subsystem (ap_pass_brigade,
//! apr_brigade_create/write/cleanup, apr_bucket_transient_create), which is far
//! out of scope to recompile. The stub preserves the contract that matters to
//! the target: it takes (r, buf, len:apr_size_t), returns apr_status_t (0 ==
//! APR_SUCCESS), only short-circuits when len == 0, and otherwise consumes `len`
//! bytes of `buf` into the connection's output.
//!
//! Produced from the binary and Ghidra's machine-level views (disassembly,
//! symbols, xrefs) ONLY. No decompiler output was used.

// Keep C-style struct/type names for one-to-one fidelity with the binary.
#![allow(non_camel_case_types)]

// ---- C-equivalent scalar types (widths/signedness recovered from asm) --------
#[allow(non_camel_case_types)]
type c_int = i32; // `int nbyte`, `conn_rec.aborted` read as 32-bit (dword)
#[allow(non_camel_case_types)]
type apr_size_t = u64; // 64-bit unsigned size on this LP64 target
#[allow(non_camel_case_types)]
type apr_status_t = i32; // APR status; 0 == APR_SUCCESS

// ---- Data structures touched by the slice -----------------------------------
// Only the fields the target actually reads are modeled; offsets are the ones
// observed in the disassembly and recorded as comments.

/// conn_rec — Apache connection record (modeled subset).
pub struct conn_rec {
    /// `aborted` flag. In ap_rwrite it is read as a 32-bit dword at conn+0x9c
    /// (`MOV EAX,[RAX+0x9c]; TEST EAX,EAX`). Non-zero => connection aborted.
    pub aborted: c_int, // conn_rec + 0x9c
    /// Stand-in for the eventual network output sink. In the real server the
    /// bytes flow through buffer_output -> brigade -> ap_pass_brigade. Here it
    /// lets the stub observably "consume" the written bytes.
    pub output: Vec<u8>,
}

/// request_rec — Apache request record (modeled subset).
pub struct request_rec {
    /// `connection` pointer lives at request_rec + 0x8
    /// (`MOV RAX,[RDX+0x8]`). Owned here for a self-contained, safe port.
    pub connection: conn_rec, // request_rec + 0x8
}

// ---- Closure: buffer_output (FUN_00142470), faithful stub -------------------
/// Faithful stub of the static `buffer_output(request_rec*, const char* str,
/// apr_size_t len)`.
///
/// Observed structure of the real function:
///   * `TEST RDX,RDX; JZ ...` — if `len == 0`, return 0 (EBP, pre-zeroed) and
///     do nothing. Note: only `== 0` is tested; negativity/hugeness of `len`
///     is NOT validated here (RDX is treated as an unsigned apr_size_t).
///   * otherwise it fetches the per-request filter context, then either tail-
///     calls `apr_brigade_write` or builds a transient bucket + `ap_pass_brigade`,
///     reading `len` bytes starting at `str`, and returns that call's status.
///
/// This stub reproduces the only-`len==0` guard and the "read `len` bytes from
/// `buf`" behavior. Because `buf` is modeled as a real Rust slice carrying its
/// true length, the read is bounds-checked (see translation_notes.md).
fn buffer_output(r: &mut request_rec, buf: &[u8], len: apr_size_t) -> apr_status_t {
    // 00142480 TEST RDX,RDX / 00142483 JNZ ... : len == 0 -> success, no write.
    if len == 0 {
        return 0; // EBP was XOR'd to 0 at 0x00142479 and returned as EAX.
    }
    // Real code reads `len` bytes from `buf` and enqueues them for output.
    // `len as usize` keeps the exact (already sign-extended) value from the
    // caller's `nbyte as apr_size_t`. The slice index below is bounds-checked.
    let n = len as usize;
    r.connection.output.extend_from_slice(&buf[..n]);
    0 // APR_SUCCESS
}

// ---- Target: ap_rwrite (0x00144430) -----------------------------------------
/// `AP_DECLARE(int) ap_rwrite(const void *buf, int nbyte, request_rec *r)`
///
/// Faithful translation of the disassembly:
///   PUSH RBX                                   ; prologue
///   MOV  RAX,[RDX+0x8]                          ; c = r->connection
///   MOV  EAX,[RAX+0x9c]                         ; eax = c->aborted (dword)
///   TEST EAX,EAX / JNZ 0x144460                 ; if aborted -> ret -1
///   MOV  RDI,RDX / MOVSXD RDX,ESI / MOV RSI,RCX ; buffer_output(r, buf, (i64)nbyte)
///   CALL 0x142470
///   TEST EAX,EAX / JNZ 0x144460                 ; if status != 0 -> ret -1
///   MOV  EAX,EBX                                ; ret nbyte (saved in EBX)
///   0x144460: MOV EBX,0xffffffff               ; ret value -1
///
/// `nbyte` kept as `i32` to preserve width/signedness. The `MOVSXD RDX,ESI`
/// (sign-extend the 32-bit length into the 64-bit apr_size_t argument) is
/// reproduced exactly by `nbyte as apr_size_t`.
pub fn ap_rwrite(buf: &[u8], nbyte: c_int, r: &mut request_rec) -> c_int {
    // c = r->connection; if (c->aborted) return -1;
    if r.connection.aborted != 0 {
        return -1;
    }

    // MOVSXD RDX,ESI : int -> 64-bit, then passed as unsigned apr_size_t.
    // For nbyte < 0 this yields a huge apr_size_t (the original defect vector).
    let len: apr_size_t = nbyte as apr_size_t;

    // if (buffer_output(r, buf, len) != APR_SUCCESS) return -1;
    if buffer_output(r, buf, len) != 0 {
        return -1;
    }

    // return nbyte;
    nbyte
}

// ---- Minimal harness: exercises the slice; not part of the original binary --
fn main() {
    let mut r = request_rec {
        connection: conn_rec {
            aborted: 0,
            output: Vec::new(),
        },
    };

    // Normal path: write 5 bytes.
    let data = b"hello";
    let rc = ap_rwrite(data, data.len() as c_int, &mut r);
    println!("ap_rwrite(\"hello\", 5) = {rc}; output = {:?}", r.connection.output);

    // len == 0 short-circuit.
    let rc0 = ap_rwrite(b"", 0, &mut r);
    println!("ap_rwrite(\"\", 0) = {rc0}");

    // Aborted connection path -> -1.
    r.connection.aborted = 1;
    let rca = ap_rwrite(data, data.len() as c_int, &mut r);
    println!("ap_rwrite on aborted conn = {rca}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> request_rec {
        request_rec {
            connection: conn_rec { aborted: 0, output: Vec::new() },
        }
    }

    #[test]
    fn writes_bytes_and_returns_count() {
        let mut r = fresh();
        assert_eq!(ap_rwrite(b"abcd", 4, &mut r), 4);
        assert_eq!(r.connection.output, b"abcd");
    }

    #[test]
    fn zero_length_is_noop_success() {
        let mut r = fresh();
        assert_eq!(ap_rwrite(b"abcd", 0, &mut r), 0);
        assert!(r.connection.output.is_empty());
    }

    #[test]
    fn aborted_returns_minus_one() {
        let mut r = fresh();
        r.connection.aborted = 1;
        assert_eq!(ap_rwrite(b"abcd", 4, &mut r), -1);
    }

    #[test]
    #[should_panic] // negative nbyte -> huge apr_size_t -> bounds check fires
    fn negative_length_is_neutralized_by_bounds_check() {
        // In the C original, nbyte = -1 becomes apr_size_t 0xFFFF_FFFF_FFFF_FFFF
        // and buffer_output would read far past `buf` (OOB read). The typed,
        // bounds-checked Rust slice turns that into a panic instead.
        let mut r = fresh();
        let _ = ap_rwrite(b"abcd", -1, &mut r);
    }
}
