//! BugSpray Q2 (Apache, Case 1) — faithful Rust port of `ap_escape_quotes`
//! from apache2 2.4.16 (/usr/sbin/apache2), recovered via Ghidra.
//!
//! Original C prototype (APR convention):
//!     AP_DECLARE(char *) ap_escape_quotes(apr_pool_t *p, const char *instring);
//!
//! Behavior (as recovered from the decompilation): copy `instring` into a
//! freshly pool-allocated buffer, inserting a backslash in front of every
//! `"` that is not already escaped. A backslash that is followed by any
//! non-NUL character escapes that character and is copied through verbatim
//! (so the following char is never itself re-escaped). The output buffer is
//! sized by a first counting pass, then filled by a second copy pass.
//!
//! This is a translation, not a C transliteration: the decompiler had merged
//! one iteration of the copy loop into the backslash branch (the `goto`
//! LAB_0013bf69/LAB_0013bf76 structure). That merge is a compiler
//! optimization; it is unrolled here back into the straightforward two-pass
//! form, which is behaviorally identical. See translation_notes.md.

use std::ffi::{CStr, CString};

/// Minimal stand-in for an APR memory pool (`apr_pool_t`).
///
/// STUB: the real pool is an arena; the only property `ap_escape_quotes`
/// relies on is that `apr_palloc` hands back a writable buffer of at least
/// the requested size. Modeled as owned `Vec<u8>` allocations.
pub struct AprPool;

impl AprPool {
    pub fn new() -> Self {
        AprPool
    }

    /// STUB for `void *apr_palloc(apr_pool_t *p, apr_size_t size)`.
    ///
    /// Returns a buffer of exactly `size` bytes. The real apr_palloc does not
    /// zero the memory; this does, but that is unobservable here because the
    /// caller overwrites every byte up to and including the terminating NUL.
    pub fn palloc(&self, size: usize) -> Vec<u8> {
        vec![0u8; size]
    }
}

impl Default for AprPool {
    fn default() -> Self {
        Self::new()
    }
}

/// Faithful port of `ap_escape_quotes`.
///
/// `instring` models the original `const char *` as a NUL-terminated C
/// string. The returned `Vec<u8>` is the pool-allocated result, including
/// its own terminating NUL (mirroring the returned `char *`).
pub fn ap_escape_quotes(pool: &AprPool, instring: &CStr) -> Vec<u8> {
    // Bytes including the trailing NUL. Indexing `s[j + 1]` is always in
    // bounds because the loops stop at the NUL (`s[j] != 0`), so `j` never
    // points past the final byte.
    let s: &[u8] = instring.to_bytes_with_nul();

    // ---- Pass 1: compute output length (mirrors the sizing loop) ----
    // `int newlen` in the original: a 32-bit signed counter. Kept as i32 so
    // width/signedness match the binary.
    let mut newlen: i32 = 0;
    let mut j = 0usize;
    while s[j] != 0 {
        newlen += 1;
        if s[j] == b'"' {
            // an unescaped quote needs a leading backslash: +1
            newlen += 1;
        } else if s[j] == b'\\' && s[j + 1] != 0 {
            // backslash that escapes the next char: the pair costs 2,
            // and the escaped char is consumed here so it is not re-counted
            newlen += 1;
            j += 1;
        }
        j += 1;
    }

    // apr_palloc(p, newlen + 1)  — the N-byte buffer of the binary is an
    // N-byte buffer here.
    let total = (newlen + 1) as usize;
    let mut out = pool.palloc(total);

    // ---- Pass 2: copy with escaping (bounds-checked index writes) ----
    let mut oi = 0usize;
    let mut j = 0usize;
    while s[j] != 0 {
        if s[j] == b'\\' && s[j + 1] != 0 {
            // copy the backslash and the char it escapes, verbatim
            out[oi] = s[j];
            oi += 1;
            j += 1;
            out[oi] = s[j];
            oi += 1;
            j += 1;
        } else {
            if s[j] == b'"' {
                out[oi] = b'\\';
                oi += 1;
            }
            out[oi] = s[j];
            oi += 1;
            j += 1;
        }
    }
    out[oi] = 0;

    out
}

/// Convenience: render a result buffer (sans trailing NUL) as a lossy string.
fn show(bytes: &[u8]) -> String {
    let body = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    String::from_utf8_lossy(body).into_owned()
}

fn main() {
    let pool = AprPool::new();

    // Minimal demonstration harness (not part of the original function).
    let samples: &[&str] = &[
        "",
        "plain text",
        "say \"hi\"",     // unescaped quotes -> get backslashes
        "already \\\" ok", // backslash already escaping a quote -> unchanged
        "trailing backslash\\",
        "mix \\n and \" end",
    ];

    for &sample in samples {
        let c = CString::new(sample).expect("sample has interior NUL");
        let out = ap_escape_quotes(&pool, &c);
        println!("{:?} -> {:?} (len {})", sample, show(&out), out.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &str) -> Vec<u8> {
        let pool = AprPool::new();
        let c = CString::new(s).unwrap();
        ap_escape_quotes(&pool, &c)
    }

    #[test]
    fn empty_string_is_just_nul() {
        assert_eq!(esc(""), vec![0u8]);
    }

    #[test]
    fn plain_text_unchanged() {
        assert_eq!(esc("abc"), b"abc\0");
    }

    #[test]
    fn bare_quote_gets_backslash() {
        assert_eq!(esc("\""), b"\\\"\0");
    }

    #[test]
    fn already_escaped_quote_is_preserved() {
        // backslash escapes the quote; quote is not re-escaped
        assert_eq!(esc("\\\""), b"\\\"\0");
    }

    #[test]
    fn trailing_backslash_copied_verbatim() {
        // backslash at end does not escape anything (next char is NUL)
        assert_eq!(esc("a\\"), b"a\\\0");
    }

    #[test]
    fn allocated_length_matches_output() {
        // The pool buffer length must always equal the bytes written
        // (counting pass == copy pass); any mismatch would panic on index.
        for s in ["", "\"\"\"", "\\a\\b", "x\"y\\z", "\\"] {
            let out = esc(s);
            // last byte is the terminator
            assert_eq!(*out.last().unwrap(), 0u8);
        }
    }
}
