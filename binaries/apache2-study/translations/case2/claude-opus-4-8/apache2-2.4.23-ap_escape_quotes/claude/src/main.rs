//! Faithful Rust recompilation of `ap_escape_quotes` from the apache2 2.4.23
//! binary (BugSpray Q2, Case 2). Produced directly from Ghidra machine-level
//! disassembly (see ../ghidra/disassembly.asm); NO decompiler output was used
//! and no intermediate C reconstruction was written.
//!
//! Original C prototype (from APR/httpd ABI, recovered from the exported
//! symbol + calling convention): `char *ap_escape_quotes(apr_pool_t *p,
//! const char *instring)`. In the System V AMD64 ABI: RDI = pool `p`,
//! RSI = `instring`, return value (RAX) = pointer to the new NUL-terminated
//! buffer allocated from the pool.
//!
//! The function performs the classic two-pass "size then copy" string escape:
//!   Pass 1 counts the exact output length and calls apr_palloc(p, newlen+1).
//!   Pass 2 writes the escaped bytes into that buffer and NUL-terminates it.
//!
//! Semantics recovered from the disassembly (not from source):
//!   * A '"' is emitted as the two bytes `\"`  (counts 2, consumes 1 input).
//!   * A '\\' followed by any non-NUL byte is copied verbatim as those two
//!     bytes (counts 2, consumes 2 input) -- i.e. an already-escaped pair is
//!     passed through untouched.
//!   * A trailing '\\' (next byte is NUL) is copied as a single byte
//!     (counts 1, consumes 1).
//!   * Any other byte is copied verbatim (counts 1, consumes 1).
//! The two passes are size-consistent for every input (see tests), so the
//! allocated buffer is always exactly large enough.

/// Opaque stand-in for `apr_pool_t`. The real pool is an arena allocator; its
/// internals are irrelevant to this function's logic, so it is modeled as an
/// opaque handle. STUB: stands in for apr_pool_t.
pub struct AprPool;

impl AprPool {
    pub fn new() -> Self {
        AprPool
    }
}

impl Default for AprPool {
    fn default() -> Self {
        AprPool::new()
    }
}

/// Model of `apr_palloc(apr_pool_t *p, apr_size_t size)`.
///
/// In the binary this is reached through a PLT thunk at 0x131e20 -> external
/// `apr_palloc` (0x3a2968). It returns `size` bytes of pool memory. We model
/// it with an owned, zeroed `Vec<u8>` of exactly `size` bytes, preserving the
/// "buffer is exactly N bytes" property. STUB: library allocator.
///
/// `size` is received as the (sign-extended) 32-bit value computed by the
/// caller, mirroring `MOVSXD RSI,ESI` in the disassembly.
fn apr_palloc(_pool: &mut AprPool, size: i32) -> Vec<u8> {
    // A negative/overflowed size here would be the memory-safety hazard in C
    // (apr_palloc would receive a huge apr_size_t). In Rust the conversion to
    // a Vec length makes that an explicit, checked allocation failure/panic
    // rather than silent corruption.
    vec![0u8; size as usize]
}

/// Emulate a C byte read `s[i]`, returning the implicit NUL terminator (0)
/// for any index at or beyond the logical end of the string. `instring` holds
/// the string *without* its terminating NUL, matching idiomatic Rust byte
/// strings while reproducing C read-past / lookahead (`inchr[1]`, `inchr[2]`).
#[inline]
fn at(instring: &[u8], i: usize) -> u8 {
    if i < instring.len() {
        instring[i]
    } else {
        0
    }
}

/// Faithful port of `ap_escape_quotes`.
///
/// Returns a NUL-terminated buffer (the trailing `\0` is included in the
/// returned `Vec<u8>`), mirroring the `char *` the original returns.
pub fn ap_escape_quotes(pool: &mut AprPool, instring: &[u8]) -> Vec<u8> {
    // ---- Pass 1: compute allocation size (newlen + 1 for the NUL) ----
    // `count` mirrors the 32-bit ECX accumulator; `palloc_size` mirrors ESI.
    // i32 + wrapping_add preserve the original's C `int` width and wrap-around.
    let palloc_size: i32 = if at(instring, 0) == 0 {
        // First byte NUL: disassembly loads ESI=1 and jumps straight to palloc.
        1
    } else {
        let mut count: i32 = 0;
        let mut i: usize = 0; // scan index (mirrors RDX relative to start)
        loop {
            let c = at(instring, i);
            if c == b'"' {
                // L_500: count += 2; advance one.
                count = count.wrapping_add(2);
                i += 1;
            } else if c == b'\\' {
                if at(instring, i + 1) == 0 {
                    // L_4e0 -> L_46b: trailing backslash. newlen = count+1,
                    // so palloc = count+2; loop ends here.
                    break count.wrapping_add(2);
                }
                // L_4e0: escaped pair, count += 2; advance two.
                count = count.wrapping_add(2);
                i += 2;
            } else {
                // Normal byte: count += 1; advance one.
                count = count.wrapping_add(1);
                i += 1;
            }
            if at(instring, i) == 0 {
                // Shared loop exit: palloc = count + 1 (newlen + NUL).
                break count.wrapping_add(1);
            }
        }
    };

    // ---- allocate (apr_palloc(p, palloc_size)) ----
    let mut out = apr_palloc(pool, palloc_size);

    // ---- Pass 2: copy with escaping ----
    let mut o: usize = 0; // output index (mirrors RCX/outchr)
    let mut j: usize = 0; // input index  (mirrors RBX/inchr)
    loop {
        let d = at(instring, j);
        if d == 0 {
            break;
        }
        if d == b'\\' {
            if at(instring, j + 1) == 0 {
                // L_4b0 -> L_498: trailing backslash copied as one byte.
                out[o] = b'\\';
                o += 1;
                j += 1;
            } else {
                // L_4b0: copy the backslash and the following byte verbatim.
                out[o] = b'\\';
                out[o + 1] = at(instring, j + 1);
                o += 2;
                j += 2;
            }
        } else if d == b'"' {
            // L_480/L_48a: emit `\` then the quote.
            out[o] = b'\\';
            out[o + 1] = b'"';
            o += 2;
            j += 1;
        } else {
            // L_498: copy byte verbatim.
            out[o] = d;
            o += 1;
            j += 1;
        }
    }
    // *outchr = '\0'; (out was zero-filled, written explicitly to mirror asm)
    out[o] = 0;
    out
}

/// Minimal harness so the crate builds as a binary and demonstrates behaviour.
fn main() {
    let mut pool = AprPool::new();
    let samples: &[&[u8]] = &[b"", b"plain text", b"say \"hi\"", b"a\\b", b"end\\"];
    for s in samples {
        let out = ap_escape_quotes(&mut pool, s);
        // Drop the trailing NUL for display.
        let shown = &out[..out.len().saturating_sub(1)];
        println!(
            "{:?} -> {:?} (alloc {} bytes)",
            String::from_utf8_lossy(s),
            String::from_utf8_lossy(shown),
            out.len()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recompute the allocation size the way Pass 1 does, for cross-checking.
    fn alloc_size(s: &[u8]) -> usize {
        let mut p = AprPool::new();
        ap_escape_quotes(&mut p, s).len()
    }

    #[test]
    fn empty() {
        let mut p = AprPool::new();
        assert_eq!(ap_escape_quotes(&mut p, b""), vec![0u8]);
    }

    #[test]
    fn plain() {
        let mut p = AprPool::new();
        assert_eq!(ap_escape_quotes(&mut p, b"abc"), b"abc\0".to_vec());
    }

    #[test]
    fn quote_is_escaped() {
        let mut p = AprPool::new();
        assert_eq!(ap_escape_quotes(&mut p, b"\""), b"\\\"\0".to_vec());
        assert_eq!(ap_escape_quotes(&mut p, b"a\"b"), b"a\\\"b\0".to_vec());
    }

    #[test]
    fn escaped_pair_passthrough() {
        let mut p = AprPool::new();
        // backslash + quote copied verbatim (not double-escaped)
        assert_eq!(ap_escape_quotes(&mut p, b"\\\""), b"\\\"\0".to_vec());
        // backslash + backslash copied verbatim
        assert_eq!(ap_escape_quotes(&mut p, b"\\\\"), b"\\\\\0".to_vec());
        // backslash + ordinary char copied verbatim
        assert_eq!(ap_escape_quotes(&mut p, b"\\n"), b"\\n\0".to_vec());
    }

    #[test]
    fn trailing_backslash() {
        let mut p = AprPool::new();
        assert_eq!(ap_escape_quotes(&mut p, b"x\\"), b"x\\\0".to_vec());
    }

    /// The core safety invariant: Pass 1's size must exactly fit Pass 2's
    /// output (output bytes + 1 NUL) for every input. If it ever did not,
    /// the original C would overflow the apr_palloc buffer; here the write
    /// would instead panic (bounds check). We assert equality to show the
    /// two passes are consistent across a broad input space.
    #[test]
    fn passes_are_size_consistent() {
        let alphabet = [b'"', b'\\', b'a', b'x'];
        let base = alphabet.len();
        for len in 0..=5usize {
            let total = base.pow(len as u32);
            for mut code in 0..total {
                let mut s = Vec::with_capacity(len);
                for _ in 0..len {
                    s.push(alphabet[code % base]);
                    code /= base;
                }
                let expected = expected_out_len(&s);
                assert_eq!(alloc_size(&s), expected + 1, "input {:?}", s);
            }
        }
    }

    /// Reference output-length model (independent of the function under test).
    fn expected_out_len(s: &[u8]) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < s.len() {
            match s[i] {
                b'"' => {
                    n += 2;
                    i += 1;
                }
                b'\\' if i + 1 < s.len() => {
                    n += 2;
                    i += 2;
                }
                _ => {
                    n += 1;
                    i += 1;
                }
            }
        }
        n
    }
}
