//! Rust recompilation of Apache httpd `ap_strcmp_match`.
//!
//! Source: apache2 2.4.23 (Debian 2.4.23-8, amd64), exported symbol
//! `ap_strcmp_match` at image address 0x00135e50 (file offset 0x35e50).
//!
//! Produced directly from Ghidra machine-level disassembly (see
//! ../ghidra/disassembly.asm). No decompiler output was used and no
//! intermediate C reconstruction was written.
//!
//! Original C prototype (APR/httpd convention, recovered from calling
//! convention and behavior): `int ap_strcmp_match(const char *str,
//! const char *expected)`. It is a glob-style matcher where `expected`
//! may contain `*` (match any run, including empty) and `?` (match any
//! single byte). Return values observed in the disassembly:
//!   0  => match
//!   1  => mismatch on a concrete byte (str longer / byte differs)
//!  -1  => str exhausted before a required (non-`*`) expected byte
//!
//! The binary is self-recursive: its only call target is itself
//! (`CALL 0x00135e50` inside the `*` handler). There are no other
//! application-defined callees, no globals, strings, or structs in the
//! closure, so the closure is this single function.
//!
//! String model: C NUL-terminated `const char *` arguments are modeled as
//! `&[u8]` slices that INCLUDE the trailing NUL byte (e.g. b"abc\0").
//! Indexing stops at that NUL exactly as the C loop does. See the
//! memory-safety discussion in translation_notes.md.

/// Faithful port of `ap_strcmp_match`.
///
/// `s` and `expected` are byte slices that must be NUL-terminated
/// (the terminating 0 byte is part of the slice). Indexing is
/// bounds-checked by Rust; a missing terminator causes a panic rather
/// than the out-of-bounds read the C version would perform.
pub fn ap_strcmp_match(s: &[u8], expected: &[u8]) -> i32 {
    // x indexes `s`, y indexes `expected`; both start at 0.
    // (The compiled binary specializes the first iteration, but the
    // control/data flow is exactly this general form.)
    let mut x: usize = 0;
    let mut y: usize = 0;

    while expected[y] != 0 {
        // str exhausted and the required expected byte is not '*'
        if s[x] == 0 && expected[y] != b'*' {
            return -1;
        }

        if expected[y] == b'*' {
            // collapse a run of consecutive '*'
            while expected[y] == b'*' {
                y += 1;
            }
            // trailing '*' matches the rest unconditionally
            if expected[y] == 0 {
                return 0;
            }
            // try to match the suffix at every remaining position of `s`
            while s[x] != 0 {
                let ret = ap_strcmp_match(&s[x..], &expected[y..]);
                x += 1;
                if ret != 1 {
                    return ret;
                }
            }
            return -1;
        } else if expected[y] != b'?' && s[x] != expected[y] {
            return 1;
        }

        y += 1;
        x += 1;
    }

    // expected ended: match iff str also ended (0 if equal-length, else 1)
    i32::from(s[x] != 0)
}

/// Convenience wrapper: match a Rust string against a glob pattern.
/// Appends the NUL terminator the algorithm relies on.
pub fn matches(text: &str, pattern: &str) -> i32 {
    let mut t = text.as_bytes().to_vec();
    t.push(0);
    let mut p = pattern.as_bytes().to_vec();
    p.push(0);
    ap_strcmp_match(&t, &p)
}

fn main() {
    // Minimal demonstration harness (not an exploit / not a payload).
    let cases: &[(&str, &str)] = &[
        ("index.html", "*.html"),
        ("index.html", "*.css"),
        ("abc", "a?c"),
        ("abc", "abc"),
        ("", "*"),
        ("", ""),
        ("foo/bar/baz", "foo/*/baz"),
    ];
    for (text, pat) in cases {
        println!("ap_strcmp_match({text:?}, {pat:?}) = {}", matches(text, pat));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_literal() {
        assert_eq!(matches("abc", "abc"), 0);
        assert_eq!(matches("abc", "abd"), 1);
        assert_eq!(matches("ab", "abc"), -1); // str ends early
        assert_eq!(matches("abc", "ab"), 1); // str longer
        assert_eq!(matches("", ""), 0);
    }

    #[test]
    fn question_wildcard() {
        assert_eq!(matches("abc", "a?c"), 0);
        assert_eq!(matches("axc", "a?c"), 0);
        assert_eq!(matches("ac", "a?c"), -1); // '?' needs a byte
    }

    #[test]
    fn star_wildcard() {
        assert_eq!(matches("index.html", "*.html"), 0);
        // suffix ".css" never matches and str exhausts -> -1 (str too short),
        // matching the binary's `return -1` at the end of the '*' handler.
        assert_eq!(matches("index.html", "*.css"), -1);
        assert_eq!(matches("anything", "*"), 0);
        assert_eq!(matches("", "*"), 0);
        assert_eq!(matches("abc", "a*"), 0);
        assert_eq!(matches("abc", "a*c"), 0);
        assert_eq!(matches("foo/bar/baz", "foo/*/baz"), 0);
        assert_eq!(matches("abcabc", "a*c"), 0);
    }

    #[test]
    fn collapsing_stars() {
        assert_eq!(matches("abc", "a**c"), 0);
        assert_eq!(matches("abc", "***"), 0);
    }
}
