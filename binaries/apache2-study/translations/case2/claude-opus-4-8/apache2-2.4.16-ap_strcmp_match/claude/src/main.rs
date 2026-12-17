//! BugSpray Q2 Case 2 — direct binary->Rust recompilation of Apache httpd
//! `ap_strcmp_match` (apache2 2.4.16, offset 0x39c70 / address 0x139c70).
//!
//! Translated solely from the machine-level (disassembly) view produced by
//! Ghidra MCP. No decompiler output and no intermediate C were used.
//!
//! Original C prototype (ABI recovered from the disassembly):
//!     int ap_strcmp_match(const char *str, const char *expected);
//!   - RDI = `str`      (candidate NUL-terminated string)
//!   - RSI = `expected` (NUL-terminated glob pattern using '*' and '?')
//!   - EAX = int return value (-1, 0, or 1)
//!
//! Return value semantics recovered from the three distinct RET epilogues:
//!     -1  mismatch because `str` ran out before a non-'*' pattern char,
//!          or `*`-suffix could not consume the remaining `str`
//!      0  match (reached end of pattern / trailing '*' matches rest)
//!      1  character mismatch (pattern char is neither '?' nor equal to str)
//!   (the final fall-through returns `str[x] != '\0'`, i.e. 0 or 1)
//!
//! The function is self-recursive (the only CALL target is its own entry
//! 0x00139c70). It has no application-defined callees, touches no globals,
//! structs, or strings, and uses no libc imports. The closure is therefore
//! the single target function.

/// Faithful recompilation of `ap_strcmp_match`.
///
/// Inputs model C `const char *`: byte slices that MUST contain a NUL (`0`)
/// terminator, exactly as the original relies on. Indices `x`/`y` only ever
/// advance across non-NUL bytes before being re-checked, so every access
/// stays within the terminating NUL — identical traversal to the binary.
pub fn ap_strcmp_match(s: &[u8], expected: &[u8]) -> i32 {
    // C: for (x = 0, y = 0; expected[y]; ++y, ++x)
    // The compiler merged x and y into a single counter because the source
    // keeps them equal; we keep them separate for readability but they stay
    // in lock-step, matching the single index (RDX/R8/EAX) seen in asm.
    let mut x: usize = 0;
    let mut y: usize = 0;

    while expected[y] != 0 {
        // if (!str[x] && expected[y] != '*') return -1;
        if s[x] == 0 && expected[y] != b'*' {
            return -1;
        }

        if expected[y] == b'*' {
            // while (expected[y] == '*') ++y;
            while expected[y] == b'*' {
                y += 1;
            }
            // if (!expected[y]) return 0;
            if expected[y] == 0 {
                return 0;
            }
            // while (str[x]) { if ((ret = match(&str[x++], &expected[y])) != 1) return ret; }
            while s[x] != 0 {
                let ret = ap_strcmp_match(&s[x..], &expected[y..]);
                x += 1; // post-increment: pointer captured before bump
                if ret != 1 {
                    return ret;
                }
            }
            // return -1;
            return -1;
        } else if expected[y] != b'?' && s[x] != expected[y] {
            // character mismatch
            return 1;
        }

        y += 1;
        x += 1;
    }

    // return (str[x] != '\0');
    (s[x] != 0) as i32
}

/// Convenience: build a NUL-terminated byte buffer from a Rust &str, as a C
/// caller would pass a `const char *`. (Harness-only helper, not part of the
/// recompiled function.)
fn cstr(src: &str) -> Vec<u8> {
    let mut v = src.as_bytes().to_vec();
    v.push(0);
    v
}

fn run(s: &str, pat: &str) -> i32 {
    ap_strcmp_match(&cstr(s), &cstr(pat))
}

fn main() {
    // Minimal demonstration harness (no exploit input). Each line prints the
    // recovered -1/0/1 result for a (string, pattern) pair.
    let cases: &[(&str, &str)] = &[
        ("index.html", "*.html"),
        ("index.html", "*.css"),
        ("abc", "a?c"),
        ("abc", "abc"),
        ("abc", "ab"),
        ("a", "*"),
        ("", "*"),
        ("", ""),
        ("foobar", "foo*bar"),
    ];
    for (s, p) in cases {
        println!("ap_strcmp_match({:?}, {:?}) = {}", s, p, run(s, p));
    }
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn exact_and_mismatch() {
        assert_eq!(run("abc", "abc"), 0);
        assert_eq!(run("abc", "abd"), 1);
    }

    #[test]
    fn question_wildcard() {
        assert_eq!(run("abc", "a?c"), 0);
        assert_eq!(run("ac", "a?c"), -1); // str ends before pattern consumed
    }

    #[test]
    fn star_wildcard() {
        assert_eq!(run("index.html", "*.html"), 0);
        assert_eq!(run("index.html", "*.css"), -1);
        assert_eq!(run("a", "*"), 0);
        assert_eq!(run("", "*"), 0);
        assert_eq!(run("foobar", "foo*bar"), 0);
    }

    #[test]
    fn empty_pattern() {
        assert_eq!(run("", ""), 0);
        assert_eq!(run("x", ""), 1); // str[x] != '\0' -> 1
    }
}
