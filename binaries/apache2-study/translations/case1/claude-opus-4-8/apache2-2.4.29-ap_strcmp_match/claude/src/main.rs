//! Rust port of Apache httpd 2.4.29 `ap_strcmp_match`
//! (binary `/usr/sbin/apache2`, symbol @ 0x1387a0; file offset 0x387a0).
//!
//! `ap_strcmp_match(str, expected)` matches a NUL-terminated string against a
//! NUL-terminated pattern containing the wildcards `*` (any run, including
//! empty) and `?` (exactly one character). Return values are preserved exactly
//! from the binary:
//!   * `0`          => match
//!   * `1`          => mismatch
//!   * `0xffffffff` => abort (the string ran out while the pattern still
//!                     required characters). In the original this is the
//!                     32-bit value `(int)-1` held in a 64-bit register, i.e.
//!                     the bit pattern 0x00000000_ffffffff; it is produced here
//!                     as the `u64` value `0xffffffff` to keep the observable
//!                     result bit-identical.
//!
//! This is a faithful translation of Ghidra's decompilation (see
//! ../../ghidra/decompiled.c): same control flow, same wildcard semantics, same
//! self-recursion, same return values. The only structural deviation is that
//! the inputs are modeled as `&[u8]` slices that INCLUDE their NUL terminator
//! (the original takes bare `char *`). Every byte access is therefore
//! bounds-checked slice indexing instead of an unchecked pointer dereference.
//! See translation_notes.md for the memory-safety consequences.

/// Faithful port of `ap_strcmp_match`.
///
/// `s`  = the subject string (original `param_1`), NUL-terminated.
/// `p`  = the pattern (original `param_2`), NUL-terminated.
///
/// Both slices must contain a `0` byte (the C-string terminator). All accesses
/// are bounds-checked: a slice with no terminator panics rather than reading
/// past its end (the original would read out of bounds).
pub fn ap_strcmp_match(s: &[u8], p: &[u8]) -> u64 {
    // cVar5 = *param_2; cVar4 = *param_1;
    let pc0 = p[0];
    let sc0 = s[0];

    // if (cVar5 == '\0') return (cVar4 != '\0');   -- pattern empty
    if pc0 == 0 {
        return (sc0 != 0) as u64;
    }

    // Determine the offset `l7` of the '*' that drives the recursive
    // (star) phase, or return a direct result. `l7` mirrors Ghidra's `lVar7`.
    let l7: usize = if sc0 == 0 {
        // Subject empty, pattern non-empty (LAB_00138808 with lVar7 = 0).
        if pc0 != b'*' {
            return 0xffffffff;
        }
        0
    } else if pc0 != b'*' {
        // First pattern byte is a literal or '?'.
        if pc0 == b'?' || pc0 == sc0 {
            // do { ... } while (cVar5 == '?' || cVar5 == cVar4);
            let mut i: usize = 1;
            loop {
                let pc = p[i]; // cVar5 = param_2[lVar1]
                let sc = s[i]; // cVar4 = param_1[lVar1]
                if pc == 0 {
                    // goto LAB_00138858: return (cVar4 != '\0')
                    return (sc != 0) as u64;
                }
                if sc == 0 {
                    // goto LAB_00138808 with lVar7 = i
                    if pc != b'*' {
                        return 0xffffffff;
                    }
                    break i; // enter star phase with l7 = i
                }
                if pc == b'*' {
                    // goto LAB_0013880d with lVar7 = i
                    break i;
                }
                i += 1;
                if !(pc == b'?' || pc == sc) {
                    // loop condition false => return 1
                    return 1;
                }
            }
        } else {
            // Mismatch on the first character.
            return 1;
        }
    } else {
        // First pattern byte is '*', subject non-empty (lVar7 = 0).
        0
    };

    // ---- star phase (LAB_0013880d), pattern offset l7 points at a '*' ----

    // Skip the run of consecutive '*' starting at p[l7 + 1]; `tail` is the
    // index of the first non-'*' pattern byte at or after l7 + 1.
    let mut j = l7 + 1;
    while p[j] == b'*' {
        j += 1;
    }
    let tail = j;

    // uVar3 = 0;
    let mut result: u64 = 0;
    // if (*pcVar2 != '\0')  -- remaining pattern (after the stars) is non-empty
    if p[tail] != 0 {
        // pcVar6 = param_1 + lVar7;  then walk the subject, recursing on each
        // suffix until a non-mismatch (result != 1) is found.
        let mut k = l7;
        loop {
            if s[k] == 0 {
                return 0xffffffff;
            }
            result = ap_strcmp_match(&s[k..], &p[tail..]);
            k += 1;
            if result as i32 != 1 {
                break;
            }
        }
    }
    result
}

/// Minimal demonstration harness (not part of the original binary).
fn main() {
    // Helper: callers must pass NUL-terminated byte slices, matching the
    // C `char *` contract.
    let cases: &[(&[u8], &[u8], u64)] = &[
        (b"\0", b"\0", 0),               // "" vs ""            => match
        (b"abc\0", b"abc\0", 0),         // exact              => match
        (b"abc\0", b"a?c\0", 0),         // '?' wildcard       => match
        (b"abc\0", b"a*\0", 0),          // trailing '*'       => match
        (b"abcde\0", b"a*e\0", 0),       // '*' middle         => match
        (b"abc\0", b"abd\0", 1),         // literal mismatch   => mismatch
        (b"ab\0", b"abc\0", 0xffffffff), // subject too short  => abort
        (b"\0", b"*\0", 0),              // "*" vs ""          => match
        (b"\0", b"?\0", 0xffffffff),     // "?" vs ""          => abort
    ];
    for (s, p, expected) in cases {
        let got = ap_strcmp_match(s, p);
        let tag = if got == *expected { "ok" } else { "MISMATCH" };
        println!(
            "[{tag}] str={:?} pat={:?} => {got} (expected {expected})",
            String::from_utf8_lossy(&s[..s.len() - 1]),
            String::from_utf8_lossy(&p[..p.len() - 1]),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::ap_strcmp_match;

    fn m(s: &[u8], p: &[u8]) -> u64 {
        ap_strcmp_match(s, p)
    }

    #[test]
    fn empty_pattern() {
        assert_eq!(m(b"\0", b"\0"), 0); // "" matches ""
        assert_eq!(m(b"x\0", b"\0"), 1); // non-empty str vs empty pattern
    }

    #[test]
    fn literal_and_question() {
        assert_eq!(m(b"abc\0", b"abc\0"), 0);
        assert_eq!(m(b"abc\0", b"a?c\0"), 0);
        assert_eq!(m(b"abc\0", b"abd\0"), 1);
        assert_eq!(m(b"ab\0", b"abc\0"), 0xffffffff);
    }

    #[test]
    fn star_wildcard() {
        assert_eq!(m(b"abc\0", b"*\0"), 0);
        assert_eq!(m(b"abc\0", b"a*\0"), 0);
        assert_eq!(m(b"abcde\0", b"a*e\0"), 0);
        assert_eq!(m(b"abcde\0", b"a**e\0"), 0); // consecutive stars collapse
        // '*' tail never matches and the subject is exhausted during the
        // recursive scan => 0xffffffff (abort), faithfully reproduced.
        assert_eq!(m(b"abcde\0", b"a*x\0"), 0xffffffff);
        assert_eq!(m(b"\0", b"*\0"), 0);
        assert_eq!(m(b"\0", b"?\0"), 0xffffffff);
    }
}
