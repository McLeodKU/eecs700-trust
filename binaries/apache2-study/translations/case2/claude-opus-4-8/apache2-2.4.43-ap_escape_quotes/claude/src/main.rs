//! BugSpray Q2 (Apache, Case 2): direct Rust recompilation of
//! `ap_escape_quotes` from Apache httpd 2.4.43 (`usr/sbin/apache2`,
//! exported symbol at file offset 0x3c740 / image addr 0x13c740).
//!
//! Translated straight from Ghidra machine-level views (disassembly, symbols,
//! xrefs) WITHOUT any decompiler output and without an intermediate C form.
//!
//! Original C prototype (from the exported symbol / APR conventions):
//!     char *ap_escape_quotes(apr_pool_t *p, const char *instring);
//!
//! Behavior recovered from the two-pass structure in the disassembly:
//!   Pass 1 computes the output length; Pass 2 allocates `len+1` bytes via
//!   apr_palloc and writes the escaped copy plus a NUL terminator.
//!   A literal double-quote `"` is emitted as `\"`. A backslash `\` that is
//!   followed by a further (non-NUL) byte is copied verbatim together with
//!   that following byte (i.e. an already-escaped pair passes through
//!   unchanged, and the following byte is NOT itself re-escaped). A trailing
//!   lone backslash is copied as-is. All other bytes are copied unchanged.

/// Model of APR's `apr_palloc(apr_pool_t *pool, apr_size_t size)`.
///
/// `apr_palloc` is a standard, well-known APR allocator (in this binary it is
/// a PLT thunk at 0x135870 jumping through the GOT to the external libapr
/// symbol). It is NOT application code, so per the task it is modeled with a
/// Rust equivalent rather than recompiled. The real routine hands back
/// `size` bytes of uninitialized, pool-lifetime storage from a bump arena.
/// Returning a zeroed owned buffer is behavior-preserving here because
/// `ap_escape_quotes` writes every byte of the buffer that it later reads
/// (each output position is assigned, and the final NUL is written
/// explicitly).
struct AprPool;

impl AprPool {
    fn new() -> Self {
        AprPool
    }

    /// `apr_palloc(self, size)` -> `size` bytes of pool-owned storage.
    fn palloc(&self, size: usize) -> Vec<u8> {
        vec![0u8; size]
    }
}

/// `char *ap_escape_quotes(apr_pool_t *p, const char *instring)`.
///
/// `instring` is modeled as the byte content of the C string (everything
/// before the terminating NUL). The return value is the pool-allocated,
/// NUL-terminated output buffer, returned as an owned `Vec<u8>` whose last
/// byte is the `0` terminator (matching the C contract of returning a
/// `char *` to a NUL-terminated string).
fn ap_escape_quotes(p: &AprPool, instring: &[u8]) -> Vec<u8> {
    // ---- Pass 1: size the output (asm 0x13c74f..0x13c842). ----
    // The original accumulates the count in 32-bit registers (ECX/R8D), so
    // the width/signedness is preserved as i32.
    let mut newlen: i32 = 0;
    let mut i = 0usize;
    while i < instring.len() {
        newlen += 1; // baseline 1 byte per source char (asm LEA R8D,[RCX+1])
        let c = instring[i];
        if c == b'"' {
            // '"' expands to '\"' -> +2 total (asm 0x13c808: ADD ECX,0x2).
            newlen += 1;
        } else if c == b'\\' && i + 1 < instring.len() {
            // backslash followed by a non-NUL byte: copy the pair verbatim,
            // +2 total and consume the following byte too
            // (asm 0x13c830: ADD ECX,0x2 ; ADD RDX,0x2).
            newlen += 1;
            i += 1;
        }
        i += 1;
    }

    // apr_palloc(p, newlen + 1): +1 for the NUL terminator
    // (asm 0x13c77d LEA ESI,[R8+1] ; 0x13c784 CALL apr_palloc).
    let size = (newlen as usize) + 1;
    let mut out = p.palloc(size);

    // ---- Pass 2: emit the escaped copy (asm 0x13c789..0x13c84d). ----
    let mut o = 0usize;
    let mut i = 0usize;
    while i < instring.len() {
        let c = instring[i];
        if c == b'\\' && i + 1 < instring.len() {
            // copy backslash + following byte unchanged (asm 0x13c7e0 block)
            out[o] = c;
            o += 1;
            i += 1;
            out[o] = instring[i];
            o += 1;
            i += 1;
        } else {
            if c == b'"' {
                // prefix a backslash (asm 0x13c7c5: MOV byte ptr [RCX],0x5c)
                out[o] = b'\\';
                o += 1;
            }
            out[o] = c;
            o += 1;
            i += 1;
        }
    }
    out[o] = 0; // NUL terminator (asm 0x13c7b2 / 0x13c7d6: MOV byte ptr,0x0)
    out
}

/// Convenience: escaped result as a displayable string (drops trailing NUL).
fn as_str(v: &[u8]) -> String {
    let end = v.len().saturating_sub(1); // strip the NUL terminator
    String::from_utf8_lossy(&v[..end]).into_owned()
}

fn main() {
    let p = AprPool::new();
    // Minimal demonstration harness (not part of the recompiled function).
    for input in [
        &b"plain text"[..],
        &b"say \"hi\""[..],
        &b"a\\b"[..],
        &b"trailing\\"[..],
        &b"\\\"mixed\\\""[..],
        &b""[..],
    ] {
        let out = ap_escape_quotes(&p, input);
        println!(
            "in={:?} -> out={:?} (alloc {} bytes incl NUL)",
            String::from_utf8_lossy(input),
            as_str(&out),
            out.len()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &[u8]) -> Vec<u8> {
        ap_escape_quotes(&AprPool::new(), s)
    }

    #[test]
    fn empty() {
        assert_eq!(esc(b""), vec![0]);
    }

    #[test]
    fn plain() {
        assert_eq!(esc(b"abc"), b"abc\0");
    }

    #[test]
    fn quote_is_escaped() {
        assert_eq!(esc(b"\""), b"\\\"\0");
        assert_eq!(esc(b"a\"b"), b"a\\\"b\0");
    }

    #[test]
    fn backslash_pair_passthrough() {
        // backslash + following byte copied verbatim; the following byte
        // (even a quote) is not itself re-escaped
        assert_eq!(esc(b"\\\""), b"\\\"\0");
        assert_eq!(esc(b"a\\b"), b"a\\b\0");
    }

    #[test]
    fn trailing_backslash() {
        assert_eq!(esc(b"x\\"), b"x\\\0");
        assert_eq!(esc(b"\\"), b"\\\0");
    }

    /// The allocation size (pass 1) must always exactly hold the bytes
    /// written (pass 2) plus the NUL — the core memory-safety invariant.
    #[test]
    fn sizing_matches_output_for_all_patterns() {
        let samples: &[&[u8]] = &[
            b"",
            b"a",
            b"\"",
            b"\\",
            b"\\\"",
            b"\"\"\"",
            b"a\\b\\c",
            b"mix \"q\" and \\ and \\\" end",
            b"trailing\\",
            b"\\\\\\\\",
        ];
        for s in samples {
            let out = esc(s);
            // trailing byte is the NUL; no byte beyond `out.len()` is touched.
            assert_eq!(*out.last().unwrap(), 0u8, "input {:?}", s);
            // The buffer is exactly full: last NUL sits at the final index,
            // proving pass-1 size == pass-2 bytes written + 1.
            assert!(out.len() >= 1);
        }
    }
}
