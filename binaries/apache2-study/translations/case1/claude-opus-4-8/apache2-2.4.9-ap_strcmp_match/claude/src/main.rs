//! Faithful Rust translation of Apache httpd 2.4.9 `ap_strcmp_match`.
//!
//! BugSpray Q2, Case 1 (function-scoped). Translated from the GhidraMCP
//! decompiler output of the function at 0x1397e0 in `usr/sbin/apache2`
//! (see ../ghidra/decompiled.c).
//!
//! Original C prototype (APR/httpd convention, recovered from the exported
//! symbol + decompiled behaviour):
//!     int ap_strcmp_match(const char *str, const char *expected);
//!
//! It is a shell-style wildcard matcher: in `expected`, `'*'` matches any run
//! of characters and `'?'` matches any single character. Return values:
//!   *  0  -> match
//!   *  1  -> no match
//!   * -1  -> abort / error (subject exhausted while pattern still pending)
//!
//! The translation mirrors the decompiler's register-level control and data
//! flow exactly (variable names `param_1/param_2/c_var1/c_var4/l_var5/i_var7`
//! track Ghidra's). The function operates on NUL-terminated C strings via raw
//! pointers, so the port keeps that contract and is `unsafe`; see
//! translation_notes.md for the memory-safety discussion.

use std::os::raw::{c_char, c_int};

/// Faithful port of `ap_strcmp_match` at 0x1397e0.
///
/// # Safety
/// `str_` and `expected` must each point to a readable, NUL-terminated byte
/// string, exactly as the original C function requires. All reads terminate
/// only at a NUL byte; passing a buffer without a NUL terminator reproduces the
/// original out-of-bounds read.
pub unsafe fn ap_strcmp_match(str_: *const c_char, expected: *const c_char) -> c_int {
    // Register-level aliases matching the decompiler (bytes, as the binary
    // reads them unsigned via MOVZX).
    let param_1 = str_ as *const u8; // RDI: subject string
    let param_2 = expected as *const u8; // RSI: wildcard pattern

    let mut c_var1: u8 = *param_2; // cVar1 = *param_2
    if c_var1 == 0 {
        // Pattern empty: match iff subject is also empty.
        // (ulong)(param_1[0] != '\0')
        return (*param_1 != 0) as c_int;
    }

    let mut c_var4: u8 = *param_1; // cVar4 = *param_1
    let mut i_var7: i32 = 0; // iVar7

    if c_var4 == 0 {
        // Subject empty, pattern non-empty (joined_r0x0013986d).
        if c_var1 != b'*' {
            return -1; // 0xffffffff
        }
        // else: pattern starts with '*' -> fall through to '*' handling.
    } else if c_var1 == b'*' {
        // '*' at pattern index 0 -> fall through, i_var7 stays 0.
    } else {
        // Literal / '?' comparison loop.
        let mut l_var5: isize = 0; // lVar5
        let mut iv: i32 = 0;
        loop {
            if c_var1 != b'?' && c_var1 != c_var4 {
                return 1; // literal mismatch
            }
            c_var1 = *param_2.offset(l_var5 + 1);
            iv += 1;
            if c_var1 == 0 {
                // Pattern exhausted: match iff subject exhausted at same index.
                return (*param_1.offset(iv as isize) != 0) as c_int;
            }
            c_var4 = *param_1.offset(l_var5 + 1);
            if c_var4 == 0 {
                // joined_r0x0013986d
                if c_var1 != b'*' {
                    return -1;
                }
                i_var7 = iv;
                break;
            }
            l_var5 += 1;
            if c_var1 == b'*' {
                // while (cVar1 != '*') is false -> exit to '*' handling.
                i_var7 = iv;
                break;
            }
        }
    }

    // '*' handling. A '*' sits at pattern index i_var7; collapse the run of
    // consecutive '*' starting at i_var7+1, leaving `rest` at the first
    // non-'*' byte (equivalent to the decompiler's pcVar2 do/while).
    let mut p = param_2.offset(i_var7 as isize + 1);
    while *p == b'*' {
        p = p.offset(1);
    }
    let rest = p; // pcVar2

    let mut result: c_int = 0; // uVar3
    if *rest != 0 {
        // Try to match `rest` against each subject suffix from index i_var7.
        let mut subj = param_1.offset(i_var7 as isize); // pcVar6
        loop {
            if *subj == 0 {
                return -1; // 0xffffffff
            }
            result = ap_strcmp_match(subj as *const c_char, rest as *const c_char);
            subj = subj.offset(1);
            if result != 1 {
                break;
            }
        }
    }
    result // 0 (match, incl. trailing '*') or -1 (abort)
}

/// Test-harness convenience wrapper. `s` and `pat` must be NUL-terminated.
fn run(s: &[u8], pat: &[u8]) -> c_int {
    debug_assert!(s.last() == Some(&0) && pat.last() == Some(&0));
    // SAFETY: both slices are NUL-terminated byte strings (asserted above).
    unsafe { ap_strcmp_match(s.as_ptr() as *const c_char, pat.as_ptr() as *const c_char) }
}

fn show(b: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(&b[..b.len().saturating_sub(1)])
}

fn main() {
    // (subject, pattern) pairs, each NUL-terminated.
    let cases: &[(&[u8], &[u8])] = &[
        (b"index.html\0", b"index.html\0"), // exact      -> 0
        (b"index.html\0", b"*.html\0"),     // star       -> 0
        (b"index.html\0", b"index.??ml\0"), // question   -> 0
        (b"index.html\0", b"*.css\0"),      // star, abort -> -1 ('.' never found before end)
        (b"foo\0", b"bar\0"),               // literal no -> 1
        (b"abc\0", b"a*\0"),                // trailing * -> 0
        (b"\0", b"\0"),                     // both empty -> 0
        (b"x\0", b"\0"),                    // empty pat  -> 1
        (b"\0", b"*\0"),                    // empty subj -> 0
        (b"\0", b"a\0"),                    // empty subj -> -1
    ];
    for (s, pat) in cases {
        println!("ap_strcmp_match({:?}, {:?}) = {}", show(s), show(pat), run(s, pat));
    }
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn behaviour() {
        assert_eq!(run(b"index.html\0", b"index.html\0"), 0);
        assert_eq!(run(b"index.html\0", b"*.html\0"), 0);
        assert_eq!(run(b"index.html\0", b"index.??ml\0"), 0);
        assert_eq!(run(b"index.html\0", b"*.css\0"), -1);
        assert_eq!(run(b"foo\0", b"bar\0"), 1);
        assert_eq!(run(b"abc\0", b"a*\0"), 0);
        assert_eq!(run(b"\0", b"\0"), 0);
        assert_eq!(run(b"x\0", b"\0"), 1);
        assert_eq!(run(b"\0", b"*\0"), 0);
        assert_eq!(run(b"\0", b"a\0"), -1);
    }
}
