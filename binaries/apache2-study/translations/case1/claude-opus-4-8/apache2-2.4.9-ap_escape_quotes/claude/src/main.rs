//! BugSpray Q2 (Apache httpd 2.4.9, Case 1) — faithful Rust port of
//! `ap_escape_quotes`, translated from GhidraMCP decompilation of
//! `/usr/sbin/apache2` (function @ 0x0013b9a0).
//!
//! Scope: the target function plus the single application-visible callee it
//! needs, `apr_palloc` (an EXTERNAL libapr-1 symbol, modeled as a stub arena
//! allocator). Behavior — control flow, buffer sizing, integer widths, and the
//! two-pass size/copy structure — is preserved as closely as the recovered
//! C-like output allows. See `translation_notes.md`.
//!
//! This is defensive research: no exploit, payload, or DoS trigger is provided.

/// Stub for APR's pool allocator (`libapr-1.so.0`, EXTERNAL:0000012c).
///
/// The real `void *apr_palloc(apr_pool_t *p, apr_size_t size)` carves `size`
/// bytes of *uninitialized* memory out of a pool arena and returns a pointer.
/// We model a pool as an owning allocator that hands back a zero-initialized
/// `Vec<u8>` of the requested length. Zeroing is a benign superset of APR's
/// "uninitialized" contract for this slice, because `ap_escape_quotes` writes
/// every byte it later reads back.
pub struct AprPool {
    /// Running total of bytes requested from this pool (diagnostic only).
    allocated: usize,
}

impl AprPool {
    pub fn new() -> Self {
        AprPool { allocated: 0 }
    }
}

impl Default for AprPool {
    fn default() -> Self {
        Self::new()
    }
}

/// Model of `apr_palloc(p, size)`.
///
/// `size` is typed `i64` on purpose: in the binary the 32-bit signed `int`
/// length (`newlen`) is sign-extended to 64 bits (`MOVSXD RSI, ESI`) before the
/// call, so a negative/overflowed length would become a huge `apr_size_t`. We
/// preserve that widening here. In safe Rust the conversion to a buffer length
/// is checked: a negative or absurd value aborts via `try_from` instead of
/// triggering a wild allocation.
fn apr_palloc(pool: &mut AprPool, size: i64) -> Vec<u8> {
    let n = usize::try_from(size)
        .expect("apr_palloc: negative or oversized allocation length");
    pool.allocated += n;
    vec![0u8; n]
}

/// Faithful port of `ap_escape_quotes`.
///
/// `instring` must be NUL-terminated (a C `const char *`); the terminating
/// `0` byte must be present in the slice. Returns the freshly allocated,
/// NUL-terminated escaped buffer — modeling the `char *` the original returns
/// (the start of the `apr_palloc` buffer, held in RAX across the copy loop).
///
/// Semantics recovered from the decompilation:
///   * `"`  -> `\"`  (a backslash is inserted before each double quote)
///   * `\X` (backslash followed by any non-NUL X) is copied through verbatim
///     as the two bytes `\` and `X`; the byte *after* X is then processed in
///     the same step (and quote-escaped if it is `"`).
///   * a trailing `\` (backslash as the final byte) is copied literally.
pub fn ap_escape_quotes(pool: &mut AprPool, instring: &[u8]) -> Vec<u8> {
    // ---- Pass 1: size the output buffer (first `char`, then the count loop)
    // `count`/`tentative` mirror the 32-bit signed ints iVar3/iVar6; `newlen`
    // mirrors lVar7. Widths and signedness are preserved (i32).
    let newlen: i32;
    let mut c = instring[0]; // cVar5 = *param_2
    if c == 0 {
        newlen = 1; // empty input -> just the NUL terminator
    } else {
        let mut p: usize = 0; // index tracking pcVar2
        let mut count: i32 = 0; // iVar3
        let mut tentative: i32 = 0; // iVar6
        loop {
            tentative = count + 1;
            if c == b'"' {
                tentative = count + 2;
                c = instring[p + 1];
            } else if c == b'\\' {
                if instring[p + 1] == 0 {
                    break; // trailing backslash: stop counting here
                }
                c = instring[p + 2];
                tentative = count + 2;
                p += 1;
            } else {
                c = instring[p + 1];
            }
            p += 1;
            count = tentative;
            if c == 0 {
                break;
            }
        }
        newlen = tentative + 1; // + NUL terminator
    }

    // ---- Allocate (sign-extended to i64 exactly as the binary does)
    let mut out = apr_palloc(pool, newlen as i64);

    // ---- Pass 2: copy + escape.
    // `si` tracks the input cursor (param_2 / RBX), `oi` the output write
    // cursor (pcVar2 / RCX), `o4` the secondary cursor (pcVar4). All writes go
    // through bounds-checked indexing into `out`; if pass 1 and pass 2 ever
    // disagree on the length the program panics (safe) rather than overflowing
    // the heap (see translation_notes.md).
    let mut si: usize = 0;
    let mut oi: usize = 0;
    let mut o4: usize = 0;

    loop {
        let mut c = instring[si]; // cVar5 = *param_2
        o4 = oi; // pcVar4 = pcVar2
        if c == 0 {
            break; // loop guard: cVar5 != '\0'
        }

        // Decide whether the shared "LAB_0013ba10" block runs this iteration.
        let run_lab: bool;
        if c == b'\\' {
            if instring[si + 1] != 0 {
                // Backslash followed by a non-NUL byte: emit `\` + that byte,
                // advance input by 2, then fall into LAB to process the byte
                // that follows (the `goto LAB_0013ba10`).
                out[oi] = b'\\';
                out[oi + 1] = instring[si + 1];
                o4 = oi + 2;
                si += 2;
                c = instring[si];
                run_lab = true;
            } else {
                // Trailing backslash: treat as a literal '\' and skip LAB.
                c = b'\\';
                run_lab = false;
            }
        } else {
            run_lab = true; // the `else { LAB: ... }` arm
        }

        if run_lab {
            if c == b'"' {
                out[o4] = b'\\';
                o4 += 1;
                c = instring[si];
            }
            oi = o4;
            if c == 0 {
                break;
            }
        }

        out[oi] = c;
        oi += 1;
        si += 1; // for-loop increment (param_2 += 1)
    }

    out[o4] = 0; // *pcVar4 = '\0'
    out
}

/// Convenience: escape a Rust string (bytes), returning the escaped bytes
/// without the trailing NUL. Only used by the harness/tests.
fn escape_str(pool: &mut AprPool, s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0); // make it a C string
    let mut out = ap_escape_quotes(pool, &v);
    if let Some(&0) = out.last() {
        out.pop();
    }
    out
}

fn main() {
    // Minimal harness (clearly marked): demonstrates the port on benign inputs.
    let samples = ["", "plain", "say \"hi\"", "path\\to\\x", "trailing\\"];
    let mut pool = AprPool::new();
    for s in samples {
        let escaped = escape_str(&mut pool, s);
        println!("{:?} -> {:?}", s, String::from_utf8_lossy(&escaped));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &str) -> String {
        let mut pool = AprPool::new();
        String::from_utf8(escape_str(&mut pool, s)).unwrap()
    }

    #[test]
    fn empty() {
        assert_eq!(esc(""), "");
    }

    #[test]
    fn plain() {
        assert_eq!(esc("plain"), "plain");
    }

    #[test]
    fn quote_is_escaped() {
        assert_eq!(esc("a\"b"), "a\\\"b");
    }

    #[test]
    fn backslash_pair_passthrough() {
        // `\t` style: backslash + following byte copied verbatim.
        assert_eq!(esc("x\\tz"), "x\\tz");
    }

    #[test]
    fn trailing_backslash_literal() {
        assert_eq!(esc("ab\\"), "ab\\");
    }

    #[test]
    fn backslash_then_quote() {
        // `\"` -> the pair is passed through as `\` + `"` (quote not re-escaped).
        assert_eq!(esc("\\\""), "\\\"");
    }
}
