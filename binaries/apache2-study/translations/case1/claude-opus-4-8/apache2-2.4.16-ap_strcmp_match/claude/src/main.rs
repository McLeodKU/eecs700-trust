//! BugSpray Q2, Apache Case 1 — faithful Rust port of `ap_strcmp_match`
//! (Apache httpd 2.4.16, amd64), derived from Ghidra's decompilation of the
//! stripped production binary at 0x00139c70.
//!
//! `ap_strcmp_match(str, pat)` is httpd's wildcard matcher: `*` matches any
//! run of characters, `?` matches exactly one character. It returns 0 on
//! match, 1 on a plain mismatch, and 0xffffffff (-1 as i32) on the
//! "pattern still has required chars but string is exhausted" path. The
//! function is self-recursive and has no other application-defined callees,
//! no referenced structs, and no globals — so this slice is self-contained.
//!
//! The original operates purely on NUL-terminated `char*` pointers with
//! unbounded pointer arithmetic and no length information. That contract
//! cannot be modeled in safe Rust without inventing a length that does not
//! exist in the binary, so the port keeps the exact pointer semantics using
//! raw `*const u8` pointers inside a single `unsafe fn`. This preserves
//! observable behavior — including any out-of-bounds reads on malformed or
//! non-NUL-terminated inputs — rather than neutralizing them. See
//! translation_notes.md.

/// Faithful port of `ap_strcmp_match`.
///
/// # Safety
/// `param_1` and `param_2` must point to NUL-terminated byte strings, exactly
/// as the original C function requires. The body performs the same unbounded
/// reads as the binary; passing non-terminated buffers reproduces the same
/// out-of-bounds behavior as the original.
pub unsafe fn ap_strcmp_match(param_1: *const u8, param_2: *const u8) -> u64 {
    // cVar1 = *param_2;
    let mut cvar1: u8 = *param_2;
    // if (cVar1 == '\0') { lVar7 = 0; LAB: return (param_1[lVar7] != 0); }
    if cvar1 == 0 {
        return (*param_1 != 0) as u64; // lVar7 == 0
    }

    // iVar3 carries the pattern/string offset into the LAB_00139cc9 ('*') block.
    let ivar3: i32;

    // 'cc9 emulates the two `goto LAB_00139cc9` edges by breaking out of the
    // labeled block with `ivar3` set; any path that `return`s does so directly.
    'cc9: {
        if *param_1 == 0 {
            ivar3 = 0;
            // joined_r0x00139cfd:
            if cvar1 != b'*' {
                return 0xffffffff;
            }
            // fallthrough to LAB_00139cc9
            break 'cc9;
        } else if cvar1 != b'*' {
            if *param_1 == cvar1 || cvar1 == b'?' {
                let mut lvar7: i64 = 0;
                let mut ivar3_loc: i32 = 0;
                loop {
                    // cVar1 = param_2[lVar7 + 1]; iVar3 = iVar3 + 1;
                    cvar1 = *param_2.offset((lvar7 + 1) as isize);
                    ivar3_loc += 1;
                    if cvar1 == 0 {
                        // lVar7 = (long)iVar3; goto LAB_00139d62;
                        return (*param_1.offset(ivar3_loc as isize) != 0) as u64;
                    }
                    let lvar2 = lvar7 + 1;
                    if *param_1.offset(lvar2 as isize) == 0 {
                        // goto joined_r0x00139cfd;
                        if cvar1 != b'*' {
                            return 0xffffffff;
                        }
                        ivar3 = ivar3_loc;
                        break 'cc9;
                    }
                    if cvar1 == b'*' {
                        // goto LAB_00139cc9;
                        ivar3 = ivar3_loc;
                        break 'cc9;
                    }
                    lvar7 += 1;
                    // } while ((cVar1 == param_1[lVar2]) || (cVar1 == '?'));
                    if !(cvar1 == *param_1.offset(lvar2 as isize) || cvar1 == b'?') {
                        break;
                    }
                }
            }
            return 1;
        } else {
            ivar3 = 0;
            // fallthrough to LAB_00139cc9
            break 'cc9;
        }
    }

    // LAB_00139cc9:
    // pcVar6 = param_2 + iVar3 + 1; do { pcVar4 = pcVar6; pcVar6++; } while (*pcVar4 == '*');
    let mut pcvar6 = param_2.offset((ivar3 as i64 + 1) as isize);
    let mut pcvar4;
    loop {
        pcvar4 = pcvar6;
        pcvar6 = pcvar4.offset(1);
        if *pcvar4 != b'*' {
            break;
        }
    }
    let _ = pcvar6; // matches dead final store in the original

    // uVar5 = 0; pcVar6 = param_1 + iVar3;
    let mut uvar5: u64 = 0;
    let mut p1 = param_1.offset(ivar3 as isize);
    if *pcvar4 != 0 {
        loop {
            if *p1 == 0 {
                return 0xffffffff;
            }
            uvar5 = ap_strcmp_match(p1, pcvar4);
            p1 = p1.offset(1);
            // } while ((int)uVar5 == 1);
            if (uvar5 as i32) != 1 {
                break;
            }
        }
    }
    uvar5
}

/// Minimal harness so the slice builds as a binary and can be sanity-exercised.
/// Inputs are NUL-terminated byte literals; this is a test scaffold, not part
/// of the translated function.
fn main() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"index.html\0", b"*.html\0"),
        (b"index.html\0", b"*.css\0"),
        (b"abc\0", b"a?c\0"),
        (b"abc\0", b"abc\0"),
        (b"abcd\0", b"a*d\0"),
        (b"\0", b"*\0"),
    ];
    for (s, p) in cases {
        let r = unsafe { ap_strcmp_match(s.as_ptr(), p.as_ptr()) };
        println!(
            "ap_strcmp_match({:?}, {:?}) = {} (i32 {})",
            String::from_utf8_lossy(&s[..s.len() - 1]),
            String::from_utf8_lossy(&p[..p.len() - 1]),
            r,
            r as i32
        );
    }
}
