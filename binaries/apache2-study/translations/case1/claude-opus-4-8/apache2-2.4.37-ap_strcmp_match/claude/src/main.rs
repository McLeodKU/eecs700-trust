//! Faithful Rust port of Apache httpd 2.4.37 `ap_strcmp_match`
//! (binary @ 0x00139e40), produced from GhidraMCP decompilation.
//!
//! `ap_strcmp_match` is a wildcard string matcher: it compares a subject
//! string against an expected pattern in which `*` matches any run of
//! characters (including the empty run) and `?` matches any single character.
//!
//! Observable return value (as the surrounding C code uses it, via `(int)`):
//!   *  0  -> strings match
//!   *  1  -> no match, but the subject could be extended to match
//!   * -1  -> no match and no possible extension (subject exhausted / mismatch)
//!
//! Faithfulness decisions (see translation_notes.md):
//!  * The decompiler typed the return as `ulong` with the literal `0xffffffff`,
//!    but every use flows through a 32-bit `int` comparison (`(int)uVar5 != 1`)
//!    and the published APR prototype is `int`. We return `i32`; `0xffffffff`
//!    is the 32-bit value -1.
//!  * The original walks two raw `char *` with pointer arithmetic over
//!    NUL-terminated C strings. We model each string as a `&[u8]` slice that
//!    INCLUDES its terminating NUL byte and replace pointer arithmetic with
//!    equivalent index arithmetic. The algorithm is purely offset-relative, so
//!    the recursive self-calls become tail sub-slices (`&s[m..]`, `&p[k..]`),
//!    which is behaviourally identical to passing the advanced pointers.
//!  * No `unsafe` is used: safe indexing preserves behaviour for well-formed
//!    (NUL-terminated) inputs and, for a malformed non-terminated input where
//!    the C original would read out of bounds, Rust panics on the bounds check
//!    instead. This neutralises the memory-safety defect naturally.

/// Port of `ap_strcmp_match`.
///
/// `param_1` is the subject string, `param_2` the pattern. Both slices must be
/// NUL-terminated (contain a trailing `0` byte), matching the C contract of a
/// `char *` C string.
pub fn ap_strcmp_match(param_1: &[u8], param_2: &[u8]) -> i32 {
    // cVar1 = *param_2 (pattern head); cVar2 = *param_1 (subject head)
    let c_pat = param_2[0];
    let c_str = param_1[0];

    if c_pat == b'\0' {
        // Pattern exhausted: match iff subject is also exhausted.
        return (c_str != b'\0') as i32;
    }
    if c_pat != b'*' && c_str == b'\0' {
        return -1; // 0xffffffff
    }

    if c_pat == b'*' {
        // if (cVar1 == '*') { lVar7 = 0; goto LAB_00139eb0; }
        star_match(param_1, param_2, 0)
    } else {
        // else-branch: first chars already compared below.
        if c_pat == c_str || c_pat == b'?' {
            let mut l_var4: usize = 1;
            loop {
                let c_pat_i = param_2[l_var4]; // cVar1 = param_2[lVar4]
                let l_var7 = l_var4; // lVar7 = (long)(int)lVar4
                let c_str_i = param_1[l_var4]; // cVar2 = param_1[lVar4]
                if c_pat_i == b'\0' {
                    return (c_str_i != b'\0') as i32;
                }
                if c_str_i == b'\0' && c_pat_i != b'*' {
                    return -1;
                }
                if c_pat_i == b'*' {
                    // goto LAB_00139eb0 with lVar7
                    return star_match(param_1, param_2, l_var7);
                }
                l_var4 += 1;
                // do { ... } while ((cVar1 == cVar2) || (cVar1 == '?'));
                if !(c_pat_i == c_str_i || c_pat_i == b'?') {
                    break;
                }
            }
        }
        1 // uVar5 = 1;
    }
}

/// The `LAB_00139eb0` block: a `*` in the pattern occurs at index `l_var7`.
/// Collapses a run of consecutive `*`, then tries to match the remaining
/// pattern tail against every subject suffix starting at `l_var7`.
fn star_match(param_1: &[u8], param_2: &[u8], l_var7: usize) -> i32 {
    // pcVar3 = param_2 + lVar7 + 1;
    // do { pcVar6 = pcVar3; pcVar3 = pcVar6 + 1; } while (*pcVar6 == '*');
    // => k = first index >= lVar7+1 whose byte is not '*'; pcVar6 = &param_2[k]
    let mut k = l_var7 + 1;
    while param_2[k] == b'*' {
        k += 1;
    }

    // uVar5 = 0;
    if param_2[k] != b'\0' {
        // cVar1 = param_1[lVar7]; pcVar3 = param_1 + lVar7;
        let mut m = l_var7;
        let mut c = param_1[m]; // cVar1
        loop {
            if c == b'\0' {
                return -1; // 0xffffffff
            }
            // uVar5 = ap_strcmp_match(pcVar3, pcVar6);
            let r = ap_strcmp_match(&param_1[m..], &param_2[k..]);
            if r != 1 {
                return r; // if ((int)uVar5 != 1) break; return uVar5;
            }
            // cVar1 = pcVar3[1]; pcVar3 = pcVar3 + 1;
            m += 1;
            c = param_1[m];
        }
    }

    // *pcVar6 == '\0': trailing star(s) match the rest -> uVar5 stays 0.
    0
}

/// Minimal demonstration harness (not part of the original binary).
/// Marked clearly as a stub entry point so the crate builds as a binary.
fn main() {
    // Helper: append the NUL terminator to mimic a C string.
    fn cstr(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }

    let cases: &[(&str, &str)] = &[
        ("abc", "abc"),   // exact match      -> 0
        ("abc", "a?c"),   // single wildcard  -> 0
        ("abcdef", "a*f"), // star            -> 0
        ("abc", "abd"),   // mismatch         -> 1 or -1
        ("abc", "ab"),    // subject longer   -> -1
        ("ab", "abc"),    // pattern longer   -> -1
        ("anything", "*"), // bare star       -> 0
    ];

    for (s, p) in cases {
        let r = ap_strcmp_match(&cstr(s), &cstr(p));
        println!("ap_strcmp_match({s:?}, {p:?}) = {r}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn c(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }
    #[test]
    fn exact_and_wildcards() {
        assert_eq!(ap_strcmp_match(&c("abc"), &c("abc")), 0);
        assert_eq!(ap_strcmp_match(&c("abc"), &c("a?c")), 0);
        assert_eq!(ap_strcmp_match(&c("abcdef"), &c("a*f")), 0);
        assert_eq!(ap_strcmp_match(&c("anything"), &c("*")), 0);
        assert_eq!(ap_strcmp_match(&c(""), &c("")), 0);
    }
    #[test]
    fn non_matches() {
        // subject shorter than required exact pattern -> -1 (subject exhausted)
        assert_eq!(ap_strcmp_match(&c("ab"), &c("abc")), -1);
        // subject longer than exhausted pattern -> 1 (no match, but extensible)
        assert_eq!(ap_strcmp_match(&c("abc"), &c("ab")), 1);
        // interior mismatch, same length -> 1
        assert_eq!(ap_strcmp_match(&c("abc"), &c("abd")), 1);
    }
}
