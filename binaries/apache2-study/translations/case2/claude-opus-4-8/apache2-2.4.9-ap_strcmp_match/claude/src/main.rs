//! BugSpray Q2 Case 2 — direct Rust recompilation of Apache httpd 2.4.9
//! `ap_strcmp_match`, recovered from machine-level analysis (Ghidra disassembly,
//! no decompiler). See ../translation_notes.md.
//!
//! Original C prototype (public httpd API):
//!     AP_DECLARE(int) ap_strcmp_match(const char *str, const char *expected);
//!
//! x86-64 SysV mapping recovered from the entry block:
//!   RDI = `str`      (first arg)   -> read as [RDI + i]
//!   RSI = `expected` (second arg)  -> read as [RSI + i]
//! Return value (EAX): 0 = match, 1 = str sorts "after"/mismatch,
//!                     -1 (0xffffffff) = str ran out / no match.
//!
//! The function performs glob-style matching where `expected` may contain
//! '*' (match any run, incl. empty) and '?' (match exactly one char). Both
//! arguments are NUL-terminated C strings; the only callee is itself
//! (recursion at the '*' branch, CALL 0x001397e0).

/// Faithful port of `ap_strcmp_match`.
///
/// `s` and `expected` model the original `const char *` operands as
/// NUL-terminated byte slices (the terminating 0 must be present in the slice,
/// exactly as a valid C string guarantees). All element access is ordinary
/// bounds-checked slice indexing, mirroring the binary's byte-at-a-time reads
/// `[RDI + i]` / `[RSI + i]`.
pub fn ap_strcmp_match(s: &[u8], expected: &[u8]) -> i32 {
    // RDX / R8D in the binary: a single advancing index shared by both strings
    // on the non-'*' path (the two counters stay equal there). We keep two
    // names to match the original control flow in the '*' branch, where the
    // pattern index advances independently before recursing.
    let mut x: usize = 0; // index into `s`        (str[x], binary: [RDI + i])
    let mut y: usize = 0; // index into `expected` (expected[y], binary: [RSI + i])

    // for (x=0, y=0; expected[y]; ++y, ++x)
    while expected[y] != 0 {
        if expected[y] == b'*' {
            // while (expected[++y] == '*') ;   -- collapse a run of '*'
            // Binary: LEA RAX,[RSI+R8+1]; loop at 0x139840 scanning for != '*'.
            y += 1;
            while expected[y] == b'*' {
                y += 1;
            }
            // if (!expected[y]) return 0;  -- trailing '*' matches the rest.
            // Binary: TEST DL,DL; JNZ 0x139894 else fall through to RET (EAX=0).
            if expected[y] == 0 {
                return 0;
            }
            // while (str[x]) { if ((ret = ap_strcmp_match(&str[x++], &expected[y])) != 1) return ret; }
            // Binary: 0x139894 checks str[p]; 0x139880 recurses, CMP EAX,1.
            while s[x] != 0 {
                let ret = ap_strcmp_match(&s[x..], &expected[y..]);
                x += 1;
                if ret != 1 {
                    return ret;
                }
            }
            // return -1;  -- Binary: JMP 0x139870 -> MOV EAX,0xffffffff.
            return -1;
        } else if s[x] == 0 {
            // ran out of `str` before pattern end -> -1
            return -1;
        } else if expected[y] != b'?' && s[x] != expected[y] {
            // literal mismatch ('?' matches any single char) -> 1
            // Binary: 0x139808 CMP AL,0x3f; CMP AL,CL; JNZ 0x1398d0 (EAX=1).
            return 1;
        }

        x += 1;
        y += 1;
    }

    // expected exhausted: return (str[x] != '\0')
    // Binary: 0x1398bb XOR EAX,EAX; CMP [RDI+R8],0; SETNZ AL.
    if s[x] != 0 {
        1
    } else {
        0
    }
}

/// Minimal test harness (not part of the original function). Converts C string
/// literals to NUL-terminated byte slices and prints a few representative
/// results, so the crate builds as a runnable binary.
fn main() {
    let cases: &[(&[u8], &[u8], i32)] = &[
        (b"abc\0", b"abc\0", 0),
        (b"abc\0", b"a?c\0", 0),
        (b"abc\0", b"a*\0", 0),
        (b"abc\0", b"*c\0", 0),
        (b"abc\0", b"*b*\0", 0),
        (b"abc\0", b"abd\0", 1),
        (b"ab\0", b"abc\0", -1),
        (b"\0", b"*\0", 0),
        (b"anything\0", b"*\0", 0),
    ];
    for (s, e, want) in cases {
        let got = ap_strcmp_match(s, e);
        let ok = if got == *want { "ok" } else { "MISMATCH" };
        println!(
            "ap_strcmp_match({:?}, {:?}) = {} (expected {}) [{}]",
            String::from_utf8_lossy(&s[..s.len() - 1]),
            String::from_utf8_lossy(&e[..e.len() - 1]),
            got,
            want,
            ok
        );
    }
}

#[cfg(test)]
mod tests {
    use super::ap_strcmp_match;

    #[test]
    fn literal_and_wildcards() {
        assert_eq!(ap_strcmp_match(b"abc\0", b"abc\0"), 0);
        assert_eq!(ap_strcmp_match(b"abc\0", b"a?c\0"), 0);
        assert_eq!(ap_strcmp_match(b"abc\0", b"abd\0"), 1);
        assert_eq!(ap_strcmp_match(b"ab\0", b"abc\0"), -1);
    }

    #[test]
    fn star_semantics() {
        assert_eq!(ap_strcmp_match(b"abc\0", b"a*\0"), 0);
        assert_eq!(ap_strcmp_match(b"abc\0", b"*c\0"), 0);
        assert_eq!(ap_strcmp_match(b"abc\0", b"*b*\0"), 0);
        assert_eq!(ap_strcmp_match(b"abc\0", b"**c\0"), 0); // collapsed run of '*'
        assert_eq!(ap_strcmp_match(b"\0", b"*\0"), 0);
        assert_eq!(ap_strcmp_match(b"x\0", b"*y\0"), -1);
    }
}
