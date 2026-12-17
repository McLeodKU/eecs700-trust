//! BugSpray Q2, Case 2 — direct binary-to-Rust recompilation (no decompiler).
//!
//! Target: `ap_strcmp_match` from Apache httpd 2.4.43
//!   binary offset 0x3a060 (Ghidra address 0x0013a060, image base 0x100000).
//!
//! Original C prototype (recovered from the exported dynamic symbol + ABI):
//!   int ap_strcmp_match(const char *str, const char *expected);
//!   SysV x86-64: RDI = str, RSI = expected, return value in EAX.
//!
//! Behavior (recovered purely from disassembly): a case-sensitive wildcard
//! matcher where `expected` is the pattern. `*` matches any run of characters
//! (including empty) and `?` matches exactly one character. Return values seen
//! in the assembly (EAX):
//!   *  0  -> full match (pattern consumed, incl. trailing `*`s)
//!   *  1  -> definite mismatch at a literal/`?` position
//!   * -1  -> `str` exhausted before `expected` (needs more input / no match)
//!
//! Both arguments are NUL-terminated C strings. Here they are modeled as
//! `&[u8]` slices that INCLUDE the terminating NUL byte; the matcher stops at
//! the first `0` exactly as the original stops at the C string terminator.

/// Faithful port of `ap_strcmp_match`.
///
/// `s` and `expected` must be NUL-terminated byte slices (the trailing `0`
/// byte is part of the slice), matching the C contract of a `const char *`.
pub fn ap_strcmp_match(s: &[u8], expected: &[u8]) -> i32 {
    // The binary keeps `x` (index into `str`) and `y` (index into `expected`)
    // advancing in lockstep until a '*' is encountered; they are kept as
    // separate indices here to mirror the original control/data flow exactly.
    let mut x: usize = 0;
    let mut y: usize = 0;

    loop {
        // for (...; expected[y]; ...)
        if expected[y] == 0 {
            break;
        }

        if expected[y] == b'*' {
            // while (expected[y] == '*') ++y;  -- collapse a run of stars.
            while expected[y] == b'*' {
                y += 1;
            }
            // if (!expected[y]) return 0;  -- trailing stars match the rest.
            if expected[y] == 0 {
                return 0;
            }
            // while (str[x]) { ret = ap_strcmp_match(&str[x++], &expected[y]);
            //                  if (ret != 1) return ret; }
            while s[x] != 0 {
                let ret = ap_strcmp_match(&s[x..], &expected[y..]);
                x += 1;
                if ret != 1 {
                    return ret;
                }
            }
            // return -1;  -- ran out of input while a non-star pattern remains.
            return -1;
        } else if s[x] == 0 {
            // else if (!str[x]) return -1;
            return -1;
        } else if expected[y] != b'?' && s[x] != expected[y] {
            // else if ((expected[y] != '?') && (str[x] != expected[y])) return 1;
            return 1;
        }

        // ++y; ++x;
        y += 1;
        x += 1;
    }

    // return (str[x] != '\0');  -- 1 if str still has chars, else 0.
    if s[x] != 0 {
        1
    } else {
        0
    }
}

/// Helper: turn a Rust string literal into a NUL-terminated byte buffer that
/// honors the C `const char *` contract expected by `ap_strcmp_match`.
fn cstr(buf: &mut Vec<u8>, text: &str) -> usize {
    buf.clear();
    buf.extend_from_slice(text.as_bytes());
    buf.push(0);
    buf.len()
}

fn run(s: &str, pat: &str) -> i32 {
    let (mut sb, mut pb) = (Vec::new(), Vec::new());
    cstr(&mut sb, s);
    cstr(&mut pb, pat);
    ap_strcmp_match(&sb, &pb)
}

fn main() {
    // Minimal demonstration harness (no exploit input).
    let cases: &[(&str, &str)] = &[
        ("index.html", "*.html"),
        ("index.html", "*.css"),
        ("abc", "a?c"),
        ("abc", "a?d"),
        ("anything", "*"),
        ("", "*"),
        ("x", ""),
        ("", ""),
        ("foobar", "foo*bar"),
        ("foobarbar", "foo*bar"),
    ];
    for &(s, p) in cases {
        println!("ap_strcmp_match({s:?}, {p:?}) = {}", run(s, p));
    }
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn literal_and_wildcards() {
        assert_eq!(run("index.html", "*.html"), 0); // match
        assert_eq!(run("index.html", "*.css"), -1); // no match, input exhausted
        assert_eq!(run("abc", "a?c"), 0); // '?' matches one char
        assert_eq!(run("abc", "a?d"), 1); // literal mismatch
        assert_eq!(run("anything", "*"), 0); // trailing star matches rest
        assert_eq!(run("", "*"), 0); // star matches empty
        assert_eq!(run("x", ""), 1); // empty pattern, non-empty str
        assert_eq!(run("", ""), 0); // both empty
        assert_eq!(run("foobar", "foo*bar"), 0);
        assert_eq!(run("foobarbar", "foo*bar"), 0);
    }
}
