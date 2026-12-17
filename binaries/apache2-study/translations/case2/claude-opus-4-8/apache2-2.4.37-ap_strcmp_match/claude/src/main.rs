//! Rust recompilation of Apache httpd 2.4.37 `ap_strcmp_match`
//! (exported symbol @ dynsym offset 0x39e40; Ghidra addr 0x00139e40).
//!
//! Produced directly from machine-level analysis (Ghidra MCP disassembly,
//! symbols, xrefs) — NO decompiler output was used, and no intermediate C.
//!
//! Original C prototype (recovered from register/ABI usage, not from source):
//!   int ap_strcmp_match(const char *str /*RDI*/, const char *expected /*RSI*/);
//! Returns: 0 = match, 1 = mismatch, -1 = structural no-match (star exhausted).
//!
//! `expected` is a glob-like pattern using '*' (any run) and '?' (any one char);
//! both arguments are NUL-terminated C strings. The function walks both strings
//! until a NUL byte, with no explicit length bound (classic C-string traversal).

/// Faithful port. Operands are NUL-terminated byte strings: each slice MUST
/// contain a terminating 0 byte, exactly as the C callers pass `char *`.
///
/// Register/behavior mapping (see ghidra/disassembly.asm):
///   RDI -> `s` (str), RSI -> `e` (expected), EAX result is 0 / 1 / -1.
/// The recursive `CALL 0x00139e40` at 0x139ee0 maps to the recursive call below,
/// with pointer arithmetic `&str[x]` / `&expected[y]` expressed as subslices.
pub fn ap_strcmp_match(s: &[u8], e: &[u8]) -> i32 {
    let mut x: usize = 0; // index into str  (RDI-relative)
    let mut y: usize = 0; // index into expected (RSI-relative)

    // for (x=0, y=0; expected[y]; ++y, ++x)
    while e[y] != 0 {
        if e[y] == b'*' {
            // while (expected[y] == '*') ++y;   (skip-stars loop @ 0x139eb8)
            while e[y] == b'*' {
                y += 1;
            }
            // if (!expected[y]) return 0;        (@ 0x139ecd/0x139ecf -> return 0)
            if e[y] == 0 {
                return 0;
            }
            // while (str[x]) { ret = match(&str[x++], &expected[y]);
            //                  if (ret != 1) return ret; }   (@ 0x139ed1..0x139eed)
            while s[x] != 0 {
                let ret = ap_strcmp_match(&s[x..], &e[y..]);
                x += 1; // post-increment (RBX += 1 @ 0x139edc, after &str[x] taken)
                if ret != 1 {
                    return ret;
                }
            }
            // return -1;                         (@ 0x139eef/0x139ef3)
            return -1;
        } else if s[x] == 0 {
            // else if (!str[x]) return -1;        (@ 0x139e54/0x139f16, 0x139e8b/0x139eef)
            return -1;
        } else if e[y] != b'?' && s[x] != e[y] {
            // else if (expected[y] != '?' && str[x] != expected[y]) return 1;
            //                                     (@ 0x139e68/0x139ea2, 0x139e9d/0x139ea2)
            return 1;
        }
        y += 1;
        x += 1;
    }

    // return (str[x] != '\0');                    (@ 0x139f00 / 0x139f0e: SETNZ on str byte)
    if s[x] != 0 {
        1
    } else {
        0
    }
}

/// Minimal test harness (NOT part of the original binary). Demonstrates the
/// recovered behavior on NUL-terminated inputs. Stubbed `cstr` just appends \0.
fn cstr(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v.push(0);
    v
}

fn run(str_in: &str, pat: &str) -> i32 {
    ap_strcmp_match(&cstr(str_in.as_bytes()), &cstr(pat.as_bytes()))
}

fn main() {
    // (input, pattern) => expected result per recovered semantics.
    let cases: &[(&str, &str, i32)] = &[
        ("", "", 0),             // both empty -> match
        ("a", "", 1),            // pattern empty, str non-empty -> 1
        ("abc", "abc", 0),       // exact match
        ("abc", "a?c", 0),       // '?' single-char wildcard
        ("abc", "a*", 0),        // '*' trailing
        ("abcdef", "a*f", 0),    // '*' middle
        ("abc", "a*d", -1),      // star cannot reach 'd' -> -1
        ("abc", "abx", 1),       // mismatch -> 1
        ("abc", "ab", 1),        // pattern shorter, str longer -> 1
        ("ab", "abc", -1),       // str ends before pattern -> -1
    ];
    let mut failures = 0;
    for &(s, p, want) in cases {
        let got = run(s, p);
        let ok = got == want;
        if !ok {
            failures += 1;
        }
        println!(
            "ap_strcmp_match({:?}, {:?}) = {:>2}  (expected {:>2}) {}",
            s,
            p,
            got,
            want,
            if ok { "ok" } else { "MISMATCH" }
        );
    }
    if failures != 0 {
        eprintln!("{failures} harness case(s) deviated from recovered semantics");
        std::process::exit(1);
    }
}
