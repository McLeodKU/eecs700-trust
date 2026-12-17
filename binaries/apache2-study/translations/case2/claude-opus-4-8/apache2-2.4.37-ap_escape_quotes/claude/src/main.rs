//! BugSpray Q2, Case 2 — faithful Rust recompilation of Apache httpd 2.4.37
//! `ap_escape_quotes`, derived directly from the x86-64 disassembly of
//! `/usr/sbin/apache2` (image base 0x100000, function @ 0x0013c5b0). No Ghidra
//! decompiler output and no intermediate C were used.
//!
//! Original C signature (recovered from the SysV AMD64 ABI register usage and
//! the exported symbol name):
//!     char *ap_escape_quotes(apr_pool_t *p /*RDI*/, const char *src /*RSI*/);
//!
//! Behavior recovered from the assembly:
//!   * The function escapes every '"' in `src` by prefixing a '\'.
//!   * An existing backslash escape `\X` (backslash followed by any non-NUL
//!     byte) is copied through verbatim, consuming BOTH bytes, so an already
//!     escaped quote is not doubly escaped. A trailing lone '\' is copied as a
//!     single byte.
//!   * It runs in two passes: pass 1 (0x13c5b8..0x13c6ab) walks the string and
//!     accumulates the required output length in a 32-bit counter (ECX); pass 2
//!     (0x13c5fa..) copies/escapes into a freshly allocated buffer.
//!   * The buffer is obtained from `apr_palloc(p, newlen + 1)` (CALL 0x135850,
//!     a PLT thunk to libapr-1 apr_palloc); the +1 is the terminating NUL.
//!
//! Quantities read straight from the disassembly:
//!   * Length counter width/signedness: 32-bit signed `int`. ECX is a 32-bit
//!     register; the allocation size is formed as ESI = ECX+1 (32-bit) and then
//!     sign-extended to 64 bits (`MOVSXD RSI,ESI` @ 0x13c5f2) before the call —
//!     proof the counter is a signed 32-bit value, not size_t.
//!   * Per-byte size contributions (ECX): '"' -> +2 (0x13c670), '\'+nonNUL ->
//!     +2 and skip 2 (0x13c6a0), lone trailing '\' -> +1 (via R9=ECX+1 then
//!     ESI=R9+1 at 0x13c5ee), any other byte -> +1 (0x13c690).
//!   * Empty input (first byte NUL, 0x13c5b9 -> 0x13c6ad) allocates 1 byte and
//!     writes just the NUL.
//!   * There is NO fixed-size stack buffer; the output lives in pool memory
//!     whose size is the pass-1 result. The memory-safety relevant quantity is
//!     therefore the counter, not a stack frame size.
//!
//! Closure: the only callee is `apr_palloc` (external APR pool allocator),
//! modeled below by `Pool::palloc`. No other application function is reached.

use std::process;

/// Minimal model of an APR memory pool allocation (`apr_palloc`).
///
/// Real `apr_palloc` carves `size` bytes out of a pool and returns an
/// *uninitialized* pointer that lives until the pool is destroyed. We model the
/// single allocation this function performs as an owned, zero-initialized
/// buffer. Zeroing is a benign difference: `ap_escape_quotes` writes every byte
/// it depends on (all output bytes plus the trailing NUL), so initial contents
/// are never observed. `size` mirrors the `apr_size_t` (unsigned 64-bit)
/// argument the binary passes.
struct Pool;

impl Pool {
    fn new() -> Self {
        Pool
    }

    /// Model of `void *apr_palloc(apr_pool_t *p, apr_size_t size)`.
    ///
    /// Returns a buffer of exactly `size` bytes, or `None` on an impossible
    /// request (models apr_palloc failing / aborting on an absurd size, e.g.
    /// one produced by a sign-extended negative 32-bit length).
    fn palloc(&self, size: usize) -> Option<Vec<u8>> {
        // Guard against the sign-extended-negative case so we return cleanly
        // instead of aborting the process on an impossible capacity.
        if size > (isize::MAX as usize) {
            return None;
        }
        Some(vec![0u8; size])
    }
}

/// Faithful port of `ap_escape_quotes`.
///
/// `instring` is a C-style byte string: processing stops at the first NUL
/// (0x00), exactly as the `TEST AL,AL` loop guards in the binary. The returned
/// `Vec<u8>` is the pool buffer including its terminating NUL, matching the
/// `char *` the original returns.
fn ap_escape_quotes(p: &Pool, instring: &[u8]) -> Option<Vec<u8>> {
    // ---- Pass 1: compute output length (binary: ECX, a signed 32-bit int) ----
    // `wrapping_add` reproduces the hardware 32-bit wrap of the C `int newlen`
    // (the historical defect class: on a >2 GiB input with enough escapes this
    // counter overflows). We model the overflow faithfully rather than "fixing"
    // it; the actual OOB write it would cause is what Rust neutralizes, below.
    let mut newlen: i32 = 0;
    let mut i: usize = 0;
    while instring[i] != 0 {
        newlen = newlen.wrapping_add(1); // unconditional +1 (loop top: R9=ECX+1)
        if instring[i] == b'"' {
            newlen = newlen.wrapping_add(1); // 0x13c670: quote -> +2 total
        }
        if instring[i] == b'\\' && instring[i + 1] != 0 {
            // 0x13c6a0: backslash escape -> +1 more (+2 total) and skip the
            // escaped byte.
            i += 1;
            newlen = newlen.wrapping_add(1);
        }
        i += 1;
    }

    // Allocation size = newlen + 1, formed in 32-bit then sign-extended to 64
    // bits (MOVSXD RSI,ESI @ 0x13c5f2). Reproduce that exactly.
    let size_i32: i32 = newlen.wrapping_add(1);
    let size: usize = (size_i32 as i64) as usize; // sign-extend, as in the binary

    let mut out = p.palloc(size)?;

    // ---- Pass 2: copy/escape into the buffer (binary: 0x13c5fa..) ----
    // Every store is an indexed write into `out`, so it is bounds-checked. If
    // pass 1 ever under-counted (e.g. because the 32-bit counter wrapped), this
    // write panics instead of corrupting the heap — see translation_notes.md.
    let mut si: usize = 0; // source index (binary RBX)
    let mut di: usize = 0; // dest index   (binary RCX)
    while instring[si] != 0 {
        if instring[si] == b'\\' && instring[si + 1] != 0 {
            // 0x13c650: verbatim backslash pair, consume 2 source bytes.
            out[di] = instring[si];
            di += 1;
            si += 1;
            out[di] = instring[si];
            di += 1;
            si += 1;
        } else if instring[si] == b'"' {
            // 0x13c635: escape quote with a leading backslash.
            out[di] = b'\\';
            di += 1;
            out[di] = instring[si];
            di += 1;
            si += 1;
        } else {
            // 0x13c60f: ordinary byte.
            out[di] = instring[si];
            di += 1;
            si += 1;
        }
    }
    out[di] = 0; // terminating NUL (0x13c623 / 0x13c643)

    // The binary returns the buffer base; `out` already has length `size`.
    Some(out)
}

/// Convenience: escape a Rust string, returning the escaped text without the
/// trailing NUL. Builds a NUL-terminated input as the C callers would.
fn escape(p: &Pool, s: &str) -> Option<String> {
    let mut input = s.as_bytes().to_vec();
    input.push(0);
    let out = ap_escape_quotes(p, &input)?;
    // Drop the trailing NUL for display.
    let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
    Some(String::from_utf8_lossy(&out[..end]).into_owned())
}

fn main() {
    let p = Pool::new();
    // Minimal harness exercising the recovered behavior. (Not a security PoC.)
    let samples = [
        "",
        "plain text",
        "say \"hi\"",
        "a\\\"b",   // already-escaped quote: backslash then quote
        "end\\",    // trailing lone backslash
        "\\n\\t",   // backslash escapes copied verbatim
        "\"\"\"",   // several quotes
    ];
    for s in samples {
        match escape(&p, s) {
            Some(out) => println!("{:?} -> {:?}", s, out),
            None => println!("{:?} -> <allocation refused>", s),
        }
    }
    process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &str) -> String {
        escape(&Pool::new(), s).unwrap()
    }

    #[test]
    fn empty() {
        assert_eq!(esc(""), "");
    }

    #[test]
    fn no_special() {
        assert_eq!(esc("hello world"), "hello world");
    }

    #[test]
    fn quotes_get_escaped() {
        assert_eq!(esc("say \"hi\""), "say \\\"hi\\\"");
    }

    #[test]
    fn existing_backslash_escape_preserved() {
        // `\"` is copied verbatim (not doubly escaped).
        assert_eq!(esc("a\\\"b"), "a\\\"b");
    }

    #[test]
    fn trailing_backslash_is_single() {
        assert_eq!(esc("end\\"), "end\\");
    }

    #[test]
    fn backslash_escapes_verbatim() {
        assert_eq!(esc("\\n\\t"), "\\n\\t");
    }

    #[test]
    fn many_quotes() {
        assert_eq!(esc("\"\"\""), "\\\"\\\"\\\"");
    }

    #[test]
    fn length_matches_buffer_no_overflow() {
        // Pass-1 size and pass-2 writes agree for normal inputs; the indexed
        // writes would panic (not corrupt memory) if they ever disagreed.
        let p = Pool::new();
        let mut input = b"mix \"q\" and \\x end\\".to_vec();
        input.push(0);
        let out = ap_escape_quotes(&p, &input).unwrap();
        assert_eq!(*out.last().unwrap(), 0);
    }
}
