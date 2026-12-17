//! Rust recompilation of Apache httpd `ap_strcmp_match` (apache2 2.4.29, amd64).
//!
//! Source of truth: machine-level disassembly of the exported symbol
//! `ap_strcmp_match` at 0x001387a0 (see ../ghidra/disassembly.asm). No Ghidra
//! decompiler output and no C reconstruction were used.
//!
//! Original C prototype (recovered from the x86-64 System V calling convention):
//!     int ap_strcmp_match(const char *str, const char *expected);
//!   RDI = str       (the candidate string)
//!   RSI = expected  (the pattern; '*' and '?' are wildcards)
//!   EAX = result    (0 = match, 1 = mismatch, -1 = str ended before pattern)
//!
//! The function is a recursive wildcard matcher. It is fully self-contained:
//! the only CALL target in its body is itself (0x001387a0). It references no
//! globals, strings or data items, so its closure is the single target function.
//!
//! Memory model / faithfulness:
//! The original walks two NUL-terminated C strings via raw pointers with no
//! length argument and no bounds checks (`byte ptr [RSI]`, `byte ptr [RDI+RAX]`),
//! relying entirely on the callers' NUL terminators. We model each C string as a
//! `&[u8]` that INCLUDES its terminating NUL byte (as produced by
//! `CStr::to_bytes_with_nul`). Every path tests for the 0 byte before advancing,
//! so indices never move past the terminator; all accesses are ordinary
//! bounds-checked slice indexing. This preserves the observed control/data flow
//! and the exact 0/1/-1 return values while letting safe Rust bound the reads.

/// Faithful port of `ap_strcmp_match`.
///
/// `s` is `str` and `x` is `expected`; both are byte slices that include the
/// trailing NUL byte, mirroring the C NUL-terminated strings the binary reads.
/// Returns 0 (match), 1 (mismatch), or -1 (str exhausted while pattern remains).
pub fn ap_strcmp_match(s: &[u8], x: &[u8]) -> i32 {
    // Linear scan over leading literal / '?' characters.
    // Corresponds to the head (0x1387a0) + the loop body at 0x1387d0; the
    // register RAX is the index `i`, R8 the sign-extended copy used for the
    // star branch.
    let mut i: usize = 0;
    loop {
        let p = x[i]; // MOVZX EDX, [RSI + i]  -> expected[i]
        if p == 0 {
            // 0x138858: expected exhausted. return (str[i] != 0) ? 1 : 0
            return if s[i] != 0 { 1 } else { 0 };
        }
        if s[i] == 0 {
            // 0x138800 / 0x138808: str exhausted but pattern not.
            if p != b'*' {
                // 0x138860: MOV EAX,-1 ; RET
                return -1;
            }
            // trailing pattern is '*': fall through to star handling at this i.
            return star_match(s, x, i);
        }
        if p == b'*' {
            // 0x1387b5 / 0x1387e6 -> 0x13880d
            return star_match(s, x, i);
        }
        if p == b'?' || p == s[i] {
            // '?' matches any non-NUL (0x1387bb/0x1387ec), or literal equal
            // (0x1387c0/0x1387f1): advance and continue.
            i += 1;
            continue;
        }
        // 0x1387f5: MOV EAX,1 ; RET  -> literal mismatch.
        return 1;
    }
}

/// Star branch, entered at 0x0013880d with `i` = index of the '*' in `expected`
/// (register R8 in the binary).
fn star_match(s: &[u8], x: &[u8], i: usize) -> i32 {
    // 0x13880f..0x138826: collapse a run of consecutive '*' starting just after
    // position i; RBP ends on the first non-'*' character of the pattern.
    let mut j = i + 1;
    while x[j] == b'*' {
        j += 1;
    }
    let exp2 = &x[j..];

    // 0x13882a/0x138830: if the pattern after the stars is empty, everything
    // left in `str` is absorbed by '*': match.
    if exp2[0] == 0 {
        return 0;
    }

    // 0x138832 loop: try to match `exp2` at each remaining position of `str`,
    // starting at the index of the '*' (RBX = RDI + R8).
    let mut bx = i;
    loop {
        if s[bx] == 0 {
            // 0x138870: str exhausted with pattern remaining.
            return -1;
        }
        let r = ap_strcmp_match(&s[bx..], exp2); // 0x138841 recursive CALL
        bx += 1; // 0x13883d: RBX += 1 (post the call setup)
        if r == 1 {
            // 0x138846/0x138849: mismatch here, slide one position right.
            continue;
        }
        // 0x13884b: propagate match (0) or -1.
        return r;
    }
}

// --- Minimal test harness -------------------------------------------------
// Present only to make the slice buildable and to exercise the recovered
// behavior; not part of the original function.

/// Helper: turn a Rust byte-string literal without a NUL into the
/// NUL-terminated representation the matcher expects.
fn cs(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v.push(0);
    v
}

fn run(str_: &[u8], expected: &[u8]) -> i32 {
    ap_strcmp_match(&cs(str_), &cs(expected))
}

fn main() {
    // (str, expected, expected_result)
    let cases: &[(&[u8], &[u8], i32)] = &[
        (b"", b"", 0),
        (b"abc", b"abc", 0),
        (b"abc", b"abd", 1),
        (b"abc", b"ab", 1),   // expected ends first -> mismatch
        (b"ab", b"abc", -1),  // str ends first -> -1
        (b"abc", b"a?c", 0),
        (b"abc", b"a?d", 1),
        (b"abc", b"*", 0),
        (b"abc", b"a*", 0),
        (b"abc", b"*c", 0),
        (b"abc", b"*d", -1),
        (b"abcabc", b"*abc", 0),
        (b"abc", b"a**c", 0),
        (b"", b"*", 0),
        (b"x", b"", 1),
    ];
    let mut failures = 0;
    for (s, e, want) in cases {
        let got = run(s, e);
        let ok = got == *want;
        if !ok {
            failures += 1;
        }
        println!(
            "ap_strcmp_match({:?}, {:?}) = {:>2}  (want {:>2}) {}",
            String::from_utf8_lossy(s),
            String::from_utf8_lossy(e),
            got,
            want,
            if ok { "ok" } else { "FAIL" }
        );
    }
    if failures != 0 {
        eprintln!("{failures} case(s) failed");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn behavior() {
        assert_eq!(run(b"abc", b"abc"), 0);
        assert_eq!(run(b"abc", b"abd"), 1);
        assert_eq!(run(b"ab", b"abc"), -1);
        assert_eq!(run(b"abc", b"a?c"), 0);
        assert_eq!(run(b"abc", b"*c"), 0);
        assert_eq!(run(b"abc", b"*d"), -1);
        assert_eq!(run(b"abcabc", b"*abc"), 0);
        assert_eq!(run(b"abc", b"a**c"), 0);
    }
}
