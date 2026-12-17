//! BugSpray Q2 (Apache, Case 1) — faithful Rust port of `ap_escape_quotes`
//! from apache2 2.4.23 (`/usr/sbin/apache2`, x86-64, gcc), recovered via Ghidra.
//!
//! Original C prototype (APR-declared):
//!     char *ap_escape_quotes(apr_pool_t *p, const char *instring);
//! Ghidra recovered it as `void ap_escape_quotes(undefined8 param_1, char *param_2)`
//! (the `char *` return was dropped); the real function returns the allocated
//! output buffer. This port returns the buffer, matching the API.
//!
//! Behavior is translated faithfully from Ghidra's decompilation (see
//! ../ghidra/decompiled.c and ../translation_notes.md). The two passes are:
//!   1. compute the output length (`newlen`), then allocate `newlen + 1` bytes;
//!   2. copy `instring` into that buffer, prefixing a backslash before each `"`
//!      and copying `\x` escape pairs verbatim.
//!
//! Memory-safety note: in the binary, step 2 writes through raw pointers into a
//! fixed `apr_palloc(p, newlen+1)` buffer with no bounds enforcement — the
//! memory-unsafe operation. Here the buffer is a fixed-length `Vec<u8>` of
//! exactly that size and every write is a bounds-checked index, so any
//! size miscalculation becomes a deterministic panic instead of a heap
//! buffer overflow. See translation_notes.md.

/// Stub for APR's `apr_pool_t *`. The pool's allocation lifetime/arena is not
/// modeled; it is irrelevant to the observable byte-level behavior of this
/// function. Marked clearly as a stub.
pub struct AprPool;

/// Model of `apr_palloc(apr_pool_t *p, apr_size_t size)`.
///
/// The real APR allocator returns an uninitialized `size`-byte region from the
/// pool. We return an owning, zero-initialized `Vec<u8>` of exactly `size`
/// bytes. Zero-init is a benign difference: the C code always writes the
/// terminating NUL itself, and never reads before writing within the region.
fn apr_palloc(_pool: &AprPool, size: usize) -> Vec<u8> {
    vec![0u8; size]
}

/// Faithful port of `ap_escape_quotes`.
///
/// `instring` models a C `const char *`: it MUST be NUL-terminated, i.e. its
/// last byte is `0`. (The recovered code reads `instring[i+1]` / `instring[i+2]`
/// only after guards that keep those indices at or before the NUL, so a
/// NUL-terminated slice keeps every read in bounds.)
///
/// Returns the NUL-terminated output buffer (the `apr_palloc` result), i.e. the
/// pointer the original function returns.
pub fn ap_escape_quotes(pool: &AprPool, instring: &[u8]) -> Vec<u8> {
    let b = instring;

    // ---- Pass 1: size computation (newlen+1) -------------------------------
    // Counters are C `int` (i32) in the binary; the final size is C `long`.
    let mut c: u8 = b[0];
    let size: usize = if c == 0 {
        1
    } else {
        let mut p: usize = 0; // pcVar4 index
        let mut cnt: i32 = 0; // iVar2
        let mut i6: i32; // iVar6 (final value used after the loop)
        loop {
            i6 = cnt + 1;
            if c == b'"' {
                i6 = cnt + 2;
                c = b[p + 1];
            } else if c == b'\\' {
                if b[p + 1] == 0 {
                    break;
                }
                c = b[p + 2];
                i6 = cnt + 2;
                p += 1;
            } else {
                c = b[p + 1];
            }
            p += 1;
            cnt = i6;
            if c == 0 {
                break; // do { ... } while (cVar1 != '\0')
            }
        }
        (i6 as i64 + 1) as usize // lVar7 = (long)(iVar6 + 1)
    };

    // ---- allocate exactly `size` bytes (apr_palloc) ------------------------
    let mut out = apr_palloc(pool, size);

    // ---- Pass 2: copy with escaping ----------------------------------------
    let mut i: usize = 0; // input index (param_2)
    let mut o: usize = 0; // output cursor (pcVar4)
    c = b[0];
    while c != 0 {
        if c == b'\\' {
            if b[i + 1] != 0 {
                // Copy the `\x` escape pair verbatim.
                out[o] = b'\\';
                out[o + 1] = b[i + 1];
                o += 2;
                i += 2;
                c = b[i]; // char following the pair
                if c == b'"' {
                    // Unescaped quote immediately after the pair: prefix '\\'.
                    out[o] = b'\\';
                    o += 1;
                }
                if c == 0 {
                    break;
                }
                out[o] = c;
                o += 1;
                i += 1;
                c = b[i];
                continue;
            }
            // Lone trailing backslash (next byte is NUL): fall through and
            // copy it via the common tail below.
        } else if c == b'"' {
            // Unescaped quote: emit a leading backslash, then the quote.
            out[o] = b'\\';
            o += 1;
        }

        // common tail: copy the current character
        i += 1;
        out[o] = c;
        o += 1;
        c = b[i];
    }

    out[o] = 0; // terminating NUL (*pcVar3 = '\0')
    out
}

/// Convenience: build a NUL-terminated byte buffer from a `&str`.
fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// Render output up to (not including) its terminating NUL, for display.
fn as_cstr(out: &[u8]) -> String {
    let end = out.iter().position(|&x| x == 0).unwrap_or(out.len());
    String::from_utf8_lossy(&out[..end]).into_owned()
}

fn main() {
    let pool = AprPool;
    // Minimal harness over representative inputs (not a server, not a PoC).
    let cases = ["", "plain", "say \"hi\"", "a\\b", "end\\", "\\\"", "\"\\\"", "x\"y\"z"];
    for s in cases {
        let input = cstr(s);
        let out = ap_escape_quotes(&pool, &input);
        println!("in={:?}  out={:?}  (buf={} bytes)", s, as_cstr(&out), out.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str) -> String {
        as_cstr(&ap_escape_quotes(&AprPool, &cstr(s)))
    }

    #[test]
    fn empty() {
        assert_eq!(run(""), "");
    }

    #[test]
    fn no_special() {
        assert_eq!(run("plain text"), "plain text");
    }

    #[test]
    fn quotes_escaped() {
        assert_eq!(run("say \"hi\""), "say \\\"hi\\\"");
    }

    #[test]
    fn escape_pair_preserved() {
        // `\b` is copied verbatim (backslash + the escaped char).
        assert_eq!(run("a\\b"), "a\\b");
    }

    #[test]
    fn trailing_backslash() {
        assert_eq!(run("end\\"), "end\\");
    }

    #[test]
    fn backslash_quote_pair() {
        // input `\"` -> the pair is copied verbatim.
        assert_eq!(run("\\\""), "\\\"");
    }
}
