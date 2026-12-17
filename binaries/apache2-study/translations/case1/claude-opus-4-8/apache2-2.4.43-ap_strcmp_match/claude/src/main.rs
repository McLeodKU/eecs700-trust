//! BugSpray Q2 — Apache httpd 2.4.43, Case 1, function-scoped Rust port.
//!
//! Target: `ap_strcmp_match` @ 0x3a060 in usr/sbin/apache2.
//! Source of truth: GhidraMCP decompilation (see ../ghidra/decompiled.c).
//!
//! This is a faithful, idiomatic Rust port of Apache's wildcard string matcher.
//! It matches a candidate string against an expected pattern that may contain
//! the glob wildcards `*` (any run of characters) and `?` (any one character).
//!
//! Return value convention (preserved from the binary):
//!   0   => match
//!   1   => mismatch at this level
//!  -1   => the candidate ran out of characters before the pattern was satisfied
//!
//! Ghidra typed the return as `ulong` and returned the sentinel `0xffffffff`;
//! that value is `-1` reinterpreted as a 32-bit `int`, which is how every caller
//! (`(int)uVar3`) and Apache's public `AP_DECLARE(int)` signature read it. We
//! model the result as `i32`, which is observably identical.
//!
//! String model: the original reads NUL-terminated C strings through raw
//! pointer arithmetic with no bounds information. We model each argument as a
//! byte slice that INCLUDES its trailing NUL byte (exactly the bytes the C code
//! is entitled to read). All indexing is Rust-bounds-checked; see
//! translation_notes.md for the memory-safety discussion.

/// Faithful port of `ap_strcmp_match`.
///
/// `str_` and `expected` must each be a byte slice ending in a `0` byte
/// (the modelled NUL terminator), mirroring the C contract.
pub fn ap_strcmp_match(str_: &[u8], expected: &[u8]) -> i32 {
    // cVar5 = *param_2;
    let mut c = expected[0];
    // if (cVar5 == '\0') return (*param_1 != '\0');
    if c == 0 {
        return (str_[0] != 0) as i32;
    }

    // lVar4 = 0;
    let mut i: usize = 0;
    loop {
        // if (param_1[lVar4] == '\0') break;
        if str_[i] == 0 {
            break;
        }
        // if (cVar5 == '*') goto LAB_0013a088;
        if c == b'*' {
            return star_match(str_, expected, i);
        }
        // if ((param_1[lVar4] != cVar5) && (cVar5 != '?')) return 1;
        if str_[i] != c && c != b'?' {
            return 1;
        }
        // lVar4 = lVar4 + 1; cVar5 = param_2[lVar4];
        i += 1;
        c = expected[i];
        // if (cVar5 == '\0') return (param_1[lVar4] != '\0');
        if c == 0 {
            return (str_[i] != 0) as i32;
        }
    }

    // Fell out of the loop because param_1[lVar4] == '\0'.
    // if (cVar5 != '*') return 0xffffffff;  (-1)
    if c != b'*' {
        return -1;
    }
    // else fall through into LAB_0013a088 with expected[i] == '*'.
    star_match(str_, expected, i)
}

/// LAB_0013a088: the `*`-wildcard branch.
///
/// `i` is `lVar4`; on entry `expected[i] == '*'`.
#[inline]
fn star_match(str_: &[u8], expected: &[u8], i: usize) -> i32 {
    // pcVar1 = param_2 + lVar4 + 1; collapse the run of consecutive '*'.
    // pcVar2 ends at the first non-'*' byte at or after index i+1.
    let mut p = i + 1;
    while expected[p] == b'*' {
        p += 1;
    }

    // if (*pcVar2 == '\0') return 0;  (trailing '*' matches anything)
    if expected[p] == 0 {
        return 0;
    }

    // cVar5 = param_1[lVar4]; pcVar1 = param_1 + lVar4;
    let mut k = i;
    loop {
        // if (cVar5 == '\0') return 0xffffffff;  (-1)
        if str_[k] == 0 {
            return -1;
        }
        // uVar3 = ap_strcmp_match(pcVar1, pcVar2);
        let r = ap_strcmp_match(&str_[k..], &expected[p..]);
        // if ((int)uVar3 != 1) break;  -> return the non-1 result
        if r != 1 {
            return r;
        }
        // cVar5 = pcVar1[1]; pcVar1 = pcVar1 + 1;
        k += 1;
    }
}

/// Helper: append a modelled NUL terminator to a literal, matching the C
/// contract that inputs are NUL-terminated.
fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn main() {
    // Minimal harness exercising the recovered behavior. Not an exploit.
    let cases: &[(&str, &str, i32)] = &[
        ("", "", 0),           // both empty -> match
        ("a", "", 1),          // expected empty, str non-empty -> mismatch
        ("abc", "abc", 0),     // exact
        ("abc", "abd", 1),     // mismatch
        ("abc", "a?c", 0),     // '?' single char
        ("abc", "a*", 0),      // '*' tail
        ("abcde", "a*e", 0),   // '*' middle
        ("abcde", "a*f", -1),  // '*' middle, no match, str exhausted
        ("abc", "abcd", -1),   // pattern longer -> str exhausted
        ("abc", "*", 0),       // lone star
        ("abc", "**c", 0),     // collapsed stars
    ];

    let mut ok = true;
    for (s, e, want) in cases {
        let got = ap_strcmp_match(&cstr(s), &cstr(e));
        let status = if got == *want { "ok" } else { ok = false; "FAIL" };
        println!("ap_strcmp_match({:?}, {:?}) = {} (want {}) [{}]", s, e, got, want, status);
    }

    if ok {
        println!("all harness cases passed");
    } else {
        std::process::exit(1);
    }
}
