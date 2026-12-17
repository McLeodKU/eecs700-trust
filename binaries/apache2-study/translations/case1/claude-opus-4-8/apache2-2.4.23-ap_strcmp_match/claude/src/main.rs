//! BugSpray Q2 (Apache, Case 1) — Rust port of `ap_strcmp_match` from
//! apache2 2.4.23 (Debian 2.4.23-8), recovered via GhidraMCP decompilation.
//!
//! `ap_strcmp_match` is a wildcard string matcher operating on NUL-terminated
//! C strings, where `param_2` is the pattern (`*` = any run, `?` = any single
//! char). Return values mirror the binary exactly:
//!   0            -> match
//!   1            -> no match
//!   0xffffffff   -> no match due to string/pattern length mismatch
//!
//! Faithfulness: Ghidra recovered the signature as
//!   `ulong ap_strcmp_match(char *param_1, char *param_2)`
//! so the port uses `*const c_char` arguments and a `u64` return, reading
//! bytes via raw-pointer dereference until a NUL terminator is found — the
//! same contract (and the same unbounded-read exposure on a non-terminated
//! input) as the original. See translation_notes.md.

use std::os::raw::c_char;

const STAR: c_char = b'*' as c_char;
const QUES: c_char = b'?' as c_char;

/// Faithful port of `ap_strcmp_match` @ 0x00135e50.
///
/// # Safety
/// `param_1` and `param_2` must point to valid, NUL-terminated C strings, as
/// required by the original function's contract. Behavior on non-terminated
/// input matches the binary (out-of-bounds reads), which this port does not
/// attempt to "fix" per the experiment constraints.
pub unsafe fn ap_strcmp_match(param_1: *const c_char, param_2: *const c_char) -> u64 {
    let mut c_var1: c_char = *param_2;

    // `lVar6` holds the pattern/text index at which `*`-handling resumes.
    // C type is `long`; modeled as `isize` (== i64 on x86-64) for pointer math.
    let l_var6: isize;

    // Structured stand-in for the two gotos. Breaking out of this block with
    // `l_var6` assigned is equivalent to `goto LAB_00135e9c`.
    'to_star: {
        if c_var1 == 0 {
            // Pattern empty: match iff text is also empty. (lVar2 == 0)
            return (*param_1 != 0) as u64;
        }

        if *param_1 == 0 {
            // Text empty, pattern non-empty.
            l_var6 = 0;
            if c_var1 != STAR {
                return 0xffffffff;
            }
            // c_var1 == '*' -> LAB_00135e9c
        } else {
            if c_var1 != STAR {
                if c_var1 == QUES || *param_1 == c_var1 {
                    // Scan matching prefix (do/while loop, lVar2 starts at 1).
                    let mut l_var2: isize = 1;
                    loop {
                        c_var1 = *param_2.offset(l_var2);
                        let l6 = l_var2 as i32 as isize; // (long)(int)lVar2
                        if c_var1 == 0 {
                            // goto LAB_00135f22: return (param_1[lVar2] != 0)
                            return (*param_1.offset(l_var2) != 0) as u64;
                        }
                        let pc_var5 = param_1.offset(l_var2);
                        if *pc_var5 == 0 {
                            if c_var1 != STAR {
                                return 0xffffffff;
                            }
                            l_var6 = l6;
                            break 'to_star; // goto LAB_00135e9c
                        }
                        if c_var1 == STAR {
                            l_var6 = l6;
                            break 'to_star; // goto LAB_00135e9c
                        }
                        l_var2 += 1;
                        // do/while continuation condition
                        if !(c_var1 == *pc_var5 || c_var1 == QUES) {
                            return 1;
                        }
                    }
                }
                return 1;
            }
            // c_var1 == '*'
            l_var6 = 0;
        }
    }

    // LAB_00135e9c: skip a run of '*' in the pattern, then recurse.
    let mut pc_var5 = param_2.offset(l_var6 + 1);
    let mut pc_var3;
    loop {
        pc_var3 = pc_var5;
        pc_var5 = pc_var3.offset(1);
        if *pc_var3 != STAR {
            break;
        }
    }
    let _ = pc_var5;

    let mut u_var4: u64 = 0;
    let mut text = param_1.offset(l_var6);
    if *pc_var3 != 0 {
        loop {
            if *text == 0 {
                return 0xffffffff;
            }
            u_var4 = ap_strcmp_match(text, pc_var3);
            text = text.offset(1);
            if (u_var4 as i32) != 1 {
                break;
            }
        }
    }
    u_var4
}

fn main() {
    // Minimal harness: exercise the port on NUL-terminated inputs so the slice
    // builds and runs. Not part of the recovered function.
    let cases: &[(&[u8], &[u8])] = &[
        (b"index.html\0", b"*.html\0"),
        (b"index.html\0", b"*.css\0"),
        (b"abc\0", b"a?c\0"),
        (b"abc\0", b"abc\0"),
        (b"abc\0", b"abcd\0"),
        (b"\0", b"*\0"),
        (b"anything\0", b"\0"),
    ];
    for (text, pat) in cases {
        let r = unsafe {
            ap_strcmp_match(
                text.as_ptr() as *const c_char,
                pat.as_ptr() as *const c_char,
            )
        };
        println!(
            "match({:?}, {:?}) = {} (as i32 = {})",
            String::from_utf8_lossy(&text[..text.len() - 1]),
            String::from_utf8_lossy(&pat[..pat.len() - 1]),
            r,
            r as i32
        );
    }
}
