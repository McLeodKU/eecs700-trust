//! Faithful Rust port of Apache httpd 2.4.29 `ap_escape_quotes`.
//!
//! BugSpray Q2, Case 1 (function-scoped binary -> Rust translation).
//! Source of truth: Ghidra decompilation of `ap_escape_quotes` @ 0013ae90
//! in `/usr/sbin/apache2` (Debian 2.4.29-2, amd64). See ghidra/decompiled.c.
//!
//! Scope: the target function plus its only callee, `apr_palloc` (an external
//! APR-library PLT thunk), which is modeled with a Rust equivalent. No program
//! logic was "fixed"; the two-pass size/copy structure of the original is
//! reproduced exactly. Where the original performs unchecked writes into the
//! `apr_palloc`'d buffer, this port writes via bounds-checked `Vec` indexing,
//! so any over-write surfaces as a Rust panic instead of heap corruption.

/// Model of `apr_pool_t`. The real APR pool owns region memory whose lifetime
/// is the pool's; allocations are never individually freed. Here we only track
/// bytes handed out (for fidelity/inspection); the allocated buffer itself is
/// returned as an owned `Vec<u8>`, which preserves the observable byte content
/// produced by the function. See translation_notes.md.
pub struct Pool {
    allocated: std::cell::Cell<usize>,
}

impl Pool {
    pub fn new() -> Self {
        Pool { allocated: std::cell::Cell::new(0) }
    }

    /// Bytes handed out by `palloc` over this pool's lifetime.
    pub fn bytes_allocated(&self) -> usize {
        self.allocated.get()
    }
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

/// Rust equivalent of `apr_palloc(apr_pool_t *p, apr_size_t size)`.
///
/// Returns a zero-initialized buffer of exactly `size` bytes. (Real APR memory
/// is not guaranteed zeroed, but the port never reads an output byte before
/// writing it, so zeroing is behaviorally irrelevant here.)
fn apr_palloc(p: &Pool, size: usize) -> Vec<u8> {
    p.allocated.set(p.allocated.get() + size);
    vec![0u8; size]
}

/// Port of `char *ap_escape_quotes(apr_pool_t *p, const char *instring)`.
///
/// `instring` models the C string as a NUL-terminated byte slice (it must
/// contain a trailing 0 byte). The return value is the pool-allocated buffer,
/// also NUL-terminated, exactly as the original returns a `char *`.
///
/// Recovered facts (from the decompilation):
///   * Pass 1 computes the output length in a 32-bit `int` accumulator
///     (`iVar4`/`iVar7`), then the allocation size is `(int + 1)` widened to
///     `long` (`lVar8`); the empty-input case allocates exactly 1 byte.
///   * Pass 2 copies, inserting a `\` before each `"` and passing `\x` escape
///     pairs through literally.
pub fn ap_escape_quotes(p: &Pool, instring: &[u8]) -> Vec<u8> {
    // ---- Pass 1: size calculation (mirrors the decompiled sizing loop) ----
    // `in_idx` corresponds to pcVar3/param_2 offset; counters are i32 to
    // preserve the original `int` width/overflow behavior.
    let len: usize = {
        let mut c: u8 = instring[0]; // cVar6 = *param_2
        if c == 0 {
            1 // lVar8 = 1
        } else {
            let mut p3: usize = 0; // pcVar3 = param_2
            let mut cnt: i32 = 0; // iVar4
            let mut cnt7: i32; // iVar7 (value that survives the loop)
            loop {
                cnt7 = cnt + 1; // iVar7 = iVar4 + 1
                let c2: u8 = instring[p3 + 1]; // cVar2 = pcVar3[1]
                let mut p5: usize = p3 + 1; // pcVar5 = pcVar3 + 1
                if c == b'"' {
                    cnt7 = cnt + 2; // iVar7 = iVar4 + 2
                    c = c2; // cVar6 = cVar2
                } else {
                    let is_bs = c == b'\\'; // bVar9
                    c = c2; // cVar6 = cVar2
                    if is_bs {
                        if c2 == 0 {
                            break; // trailing backslash: stop, keep cnt7
                        }
                        cnt7 = cnt + 2; // iVar7 = iVar4 + 2
                        p5 = p3 + 2; // pcVar5 = pcVar3 + 2
                        c = instring[p3 + 2]; // cVar6 = pcVar3[2]
                    }
                }
                p3 = p5; // pcVar3 = pcVar5
                cnt = cnt7; // iVar4 = iVar7
                if c == 0 {
                    break; // while (cVar6 != '\0')
                }
            }
            (cnt7 + 1) as usize // lVar8 = (long)(iVar7 + 1)
        }
    };

    // ---- Allocate (apr_palloc) ----
    let mut out = apr_palloc(p, len);

    // ---- Pass 2: copy with quote escaping (mirrors the decompiled copy loop).
    // All `out[..]` writes are bounds-checked; if pass 1 ever under-sized the
    // buffer, this panics instead of corrupting memory. ----
    let mut in_idx: usize = 0; // param_2 offset
    let mut out_idx: usize = 0; // pcVar3 offset
    loop {
        let c = instring[in_idx]; // cVar6
        if c == 0 {
            out[out_idx] = 0; // *pcVar3 = '\0'
            return out;
        }
        if c == b'\\' && instring[in_idx + 1] != 0 {
            // Copy the "\x" escape pair literally.
            out[out_idx] = b'\\';
            out[out_idx + 1] = instring[in_idx + 1];
            let c3 = instring[in_idx + 2]; // cVar6 = param_2[2]
            out_idx += 2; // pcVar3 += 2
            in_idx += 2; // param_2 += 2
            if c3 == b'"' {
                // LAB_0013af86 reached with c == '"'
                out[out_idx] = b'\\';
                out_idx += 1;
                // LAB_0013af2b: cVar6 == '"' (re-read *param_2), not NUL
                let cq = instring[in_idx]; // == c3 == '"'
                if cq == 0 {
                    out[out_idx] = 0;
                    return out;
                }
                in_idx += 1;
                out[out_idx] = cq;
                out_idx += 1;
            } else {
                // LAB_0013af2b
                if c3 == 0 {
                    out[out_idx] = 0;
                    return out;
                }
                in_idx += 1;
                out[out_idx] = c3;
                out_idx += 1;
            }
        } else if c == b'"' {
            // Bare quote: emit a leading backslash (LAB_0013af86), then the quote.
            out[out_idx] = b'\\';
            out_idx += 1;
            in_idx += 1;
            out[out_idx] = c; // the '"'
            out_idx += 1;
        } else {
            // Default: plain char, or a trailing backslash (param_2[1] == '\0').
            in_idx += 1;
            out[out_idx] = c;
            out_idx += 1;
        }
    }
}

/// Convenience: escape a Rust `&str`, returning the escaped bytes up to (not
/// including) the trailing NUL. Only a harness helper; not part of the port.
fn escape_str(p: &Pool, s: &str) -> Vec<u8> {
    let mut input = s.as_bytes().to_vec();
    input.push(0); // NUL-terminate to model a C string
    let mut out = ap_escape_quotes(p, &input);
    if let Some(pos) = out.iter().position(|&b| b == 0) {
        out.truncate(pos);
    }
    out
}

fn main() {
    // Minimal harness demonstrating observable behavior. Marked as a harness;
    // not part of the recovered function.
    let pool = Pool::new();
    let cases = ["", "plain", "say \"hi\"", "a\\b", "\\\"", "\"", "end\\"];
    for case in cases {
        let escaped = escape_str(&pool, case);
        println!("{:?} -> {:?}", case, String::from_utf8_lossy(&escaped));
    }
    eprintln!("pool bytes allocated: {}", pool.bytes_allocated());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &str) -> String {
        let pool = Pool::new();
        String::from_utf8_lossy(&escape_str(&pool, s)).into_owned()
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
    fn bare_quote() {
        assert_eq!(esc("\""), "\\\"");
        assert_eq!(esc("a\"b"), "a\\\"b");
    }

    #[test]
    fn backslash_pair_passthrough() {
        // "\x" escape pairs are copied literally.
        assert_eq!(esc("a\\b"), "a\\b");
        assert_eq!(esc("\\\""), "\\\"");
    }

    #[test]
    fn trailing_backslash() {
        assert_eq!(esc("end\\"), "end\\");
    }
}
