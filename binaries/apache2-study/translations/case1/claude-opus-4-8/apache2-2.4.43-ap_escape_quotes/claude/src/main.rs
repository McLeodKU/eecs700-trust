//! Faithful Rust translation of apache2 2.4.43 `ap_escape_quotes`
//! (dynamic symbol `ap_escape_quotes` @ 0x3c740 / Ghidra 0x13c740).
//!
//! Source of truth: the Ghidra decompilation in `../ghidra/decompiled.c`.
//! Produced for BugSpray Q2 (Apache, Case 1). This is a translation of the
//! recovered behaviour, not a reconstruction of upstream source.
//!
//! Recovered prototype: `char *ap_escape_quotes(apr_pool_t *p,
//! const char *instring)`. Ghidra reported a `void` return, but the function
//! returns the allocated buffer in RAX; the port returns the owned buffer.
//!
//! Observable behaviour (both from the decompiled length pass and copy pass):
//!   * a backslash followed by a non-NUL byte is copied verbatim as a 2-byte
//!     pair (the escaped character is NOT itself re-escaped);
//!   * a bare `"` is emitted as `\"` (two bytes);
//!   * a trailing backslash (followed by the NUL) is copied as a single byte;
//!   * every other byte is copied unchanged;
//!   * the result is NUL-terminated and sized exactly `newlen + 1`.

use std::convert::TryFrom;

/// Minimal stand-in for `apr_pool_t` (STUB).
///
/// The real APR pool is an opaque region allocator. The slice only needs an
/// allocation handle, so it is modeled as a zero-sized token. No pool
/// bookkeeping is reproduced because the target function performs exactly one
/// allocation and never frees.
pub struct AprPool;

/// Model of `apr_palloc(apr_pool_t *p, apr_size_t size)` (STUB).
///
/// Returns a zero-initialized owned buffer of `size` bytes "from the pool".
/// The real `apr_palloc` returns a raw pointer into pool-managed memory and
/// does *not* zero it; zeroing is behaviourally invisible here because every
/// byte that is read back (up to and including the terminating NUL) is written
/// by the copy pass before use.
fn apr_palloc(_p: &AprPool, size: usize) -> Vec<u8> {
    vec![0u8; size]
}

/// Faithful translation of `ap_escape_quotes`.
///
/// `instring` models the NUL-terminated C input WITHOUT its trailing NUL;
/// reading at or past the end of the slice yields 0, modeling the C string's
/// NUL terminator. The returned `Vec<u8>` is the pool buffer including its
/// trailing NUL byte, matching the original allocation of `newlen + 1` bytes.
pub fn ap_escape_quotes(p: &AprPool, instring: &[u8]) -> Vec<u8> {
    let s = instring;
    // Models C pointer dereference of a NUL-terminated string: out-of-range
    // reads return the terminator byte (0), exactly as the decompiled code
    // only ever reads look-ahead bytes that are guarded by a non-NUL check.
    let get = |i: usize| -> u8 { s.get(i).copied().unwrap_or(0) };

    // ---- Pass 1: compute the escaped length ----------------------------------
    // The recovered counters `iVar4`/`iVar8` are 32-bit `int`; we preserve that
    // width deliberately. This is where the original's latent integer-overflow
    // lives: for an input whose escaped length exceeds `i32::MAX`, the C code
    // wraps to a small/negative value, under-allocates, and the copy pass then
    // overflows the heap buffer. See translation_notes.md.
    let alloc_len: i32 = if get(0) == 0 {
        // Empty input: the decompiler sets the allocation size directly to 1.
        1
    } else {
        let mut idx: usize = 0; // scan pointer (pcVar3), relative to `s`
        let mut count: i32 = 0; // running length (iVar4)
        let mut last: i32; // length after this unit (iVar8)
        let mut c = get(0); // current byte (cVar2)
        loop {
            let c1 = get(idx + 1); // look-ahead (cVar1)
            last = count + 1; // default: 1 output byte
            let mut adv: usize = 1; // default advance
            if c == b'"' {
                last = count + 2; // a bare quote needs 2 output bytes
                c = c1;
            } else {
                let is_backslash = c == b'\\';
                c = c1;
                if is_backslash {
                    if c1 == 0 {
                        break; // trailing backslash: stop (counts as the 1 above)
                    }
                    last = count + 2; // backslash + escaped char = 2 output bytes
                    adv = 2; // and the escaped char is consumed here
                    c = get(idx + 2);
                }
            }
            idx += adv;
            count = last;
            if c == 0 {
                break;
            }
        }
        // Original: lVar7 = (long)(iVar8 + 1).
        last + 1
    };

    // Faithful to `apr_palloc(param_1, lVar7)`: allocate exactly this many
    // bytes. A negative `alloc_len` (produced only if pass 1 overflowed i32)
    // cannot become a valid Rust allocation length; the conversion fails
    // loudly instead of silently under-allocating -> the memory-safety defect
    // is refused here rather than exploited.
    let size = usize::try_from(alloc_len)
        .expect("escaped length overflowed i32 to a negative value; allocation refused");
    let mut buf = apr_palloc(p, size);

    // ---- Pass 2: copy with escaping -----------------------------------------
    // Index-based writes into the fixed-size `buf` mirror the original writing
    // into the fixed apr_palloc buffer. If pass 1 and pass 2 ever disagreed on
    // size, Rust's bounds check turns the heap overflow into a safe panic.
    //
    // The decompiled copy pass folds a following quote into the current
    // iteration via gotos; that folding is behaviourally identical to simply
    // processing one unit (escaped pair, bare quote, or plain byte) per
    // iteration, which is what this loop does.
    let mut oi: usize = 0; // output index (pcVar3)
    let mut ii: usize = 0; // input index (param_2)
    loop {
        let c = get(ii);
        if c == 0 {
            buf[oi] = 0; // terminating NUL
            break;
        }
        if c == b'\\' && get(ii + 1) != 0 {
            // backslash-escaped sequence: copy both bytes verbatim
            buf[oi] = b'\\';
            buf[oi + 1] = get(ii + 1);
            oi += 2;
            ii += 2;
        } else if c == b'"' {
            // bare quote: emit an escaping backslash then the quote
            buf[oi] = b'\\';
            buf[oi + 1] = b'"';
            oi += 2;
            ii += 1;
        } else {
            buf[oi] = c;
            oi += 1;
            ii += 1;
        }
    }

    buf
}

/// Minimal harness (required only so the crate builds as a binary).
fn main() {
    let pool = AprPool;
    let cases: [&[u8]; 7] = [
        b"",
        b"plain text",
        b"say \"hello\"",
        b"a\\b",       // backslash-escaped pair passes through
        b"\\\"",       // backslash then quote
        b"trail\\",    // trailing backslash
        b"mix \"q\" \\n end",
    ];
    for input in cases {
        let out = ap_escape_quotes(&pool, input);
        let shown = &out[..out.len().saturating_sub(1)]; // drop trailing NUL for display
        println!(
            "{:?} (alloc {}) -> {:?}",
            String::from_utf8_lossy(input),
            out.len(),
            String::from_utf8_lossy(shown),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &[u8]) -> Vec<u8> {
        ap_escape_quotes(&AprPool, s)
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
    fn bare_quote() {
        // "  -> \"
        assert_eq!(esc(b"\""), b"\\\"\0");
    }

    #[test]
    fn backslash_pair_passes_through() {
        // a\b -> a\b   (the backslash+b pair is copied verbatim)
        assert_eq!(esc(b"a\\b"), b"a\\b\0");
    }

    #[test]
    fn backslash_then_quote() {
        // \"  -> \"   (copied as a verbatim pair, quote NOT re-escaped)
        assert_eq!(esc(b"\\\""), b"\\\"\0");
    }

    #[test]
    fn trailing_backslash() {
        // single trailing backslash is copied as one byte
        assert_eq!(esc(b"x\\"), b"x\\\0");
    }

    #[test]
    fn quote_after_pair() {
        // \X"  -> \X\"
        assert_eq!(esc(b"\\X\""), b"\\X\\\"\0");
    }
}
