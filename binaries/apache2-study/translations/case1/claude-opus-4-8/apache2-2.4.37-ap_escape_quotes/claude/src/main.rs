//! Faithful Rust port of Apache httpd 2.4.37 `ap_escape_quotes`.
//!
//! BugSpray Q2, Case 1 (function-scoped binary -> Rust translation).
//! Source of truth: GhidraMCP decompilation of the `apache2` binary
//! (see ../../ghidra/decompiled.c). Original C signature (APR):
//!
//!     char *ap_escape_quotes(apr_pool_t *p, const char *instring);
//!
//! The function copies `instring` into a freshly pool-allocated buffer,
//! prefixing every double-quote (`"`) with a backslash. The size of the
//! output buffer is computed by a first pass; the second pass performs the
//! copy. The two passes classify the byte that follows a `\x` escape pair
//! DIFFERENTLY, so for certain inputs the copy pass writes more bytes than
//! the size pass allocated -> a heap buffer overflow in the original C.
//! See translation_notes.md for the exact desync and failing input.
//!
//! In this safe-Rust port the output buffer is a sized `Vec<u8>` written by
//! index, so a desync turns the out-of-bounds write into a bounds-check
//! panic instead of memory corruption (the defect class is neutralized).

/// Models APR's pool allocator (`apr_palloc`), which is an EXTERNAL symbol
/// in the binary (imported from libapr-1.so) and therefore not decompilable
/// here. Only the observable contract matters to this slice: it returns a
/// writable region of exactly `size` bytes drawn from the pool `p`.
pub struct Pool;

impl Pool {
    pub fn new() -> Self {
        Pool
    }

    /// Equivalent of `apr_palloc(p, size)`. Real APR returns uninitialized
    /// pool memory; we return a zeroed buffer of exactly `size` bytes. The
    /// pool would own this storage; here the caller takes ownership, which
    /// is observably equivalent for this single allocation.
    pub fn palloc(&self, size: usize) -> Vec<u8> {
        vec![0u8; size]
    }
}

/// First pass: compute the output buffer size (`lVar7` in the decompilation),
/// including the trailing NUL. `inp` is the C string bytes INCLUDING the
/// terminating NUL. Integer widths mirror the binary: the running counters
/// are 32-bit `int` (`iVar3`/`iVar8`) widened to 64-bit at the end.
fn escaped_size(inp: &[u8]) -> usize {
    let mut c = inp[0]; // cVar5 = *param_2
    if c == 0 {
        return 1; // lVar7 = 1
    }

    let mut i: usize = 0; // pcVar2 offset
    let mut n: i32 = 0; // iVar3
    let mut last: i32; // iVar8

    loop {
        last = n + 1; // iVar8 = iVar3 + 1
        let c1 = inp[i + 1]; // cVar1 = pcVar2[1]
        let mut i6 = i + 1; // pcVar6 = pcVar2 + 1

        if c == b'"' {
            last = n + 2; // iVar8 = iVar3 + 2
            c = c1;
        } else {
            let was_backslash = c == b'\\'; // bVar9
            c = c1;
            if was_backslash {
                if c1 == 0 {
                    break; // trailing lone '\': stop, keeping last = n + 1
                }
                last = n + 2; // iVar8 = iVar3 + 2
                i6 = i + 2; // pcVar6 = pcVar2 + 2
                c = inp[i + 2]; // cVar5 = pcVar2[2]
            }
        }

        i = i6; // pcVar2 = pcVar6
        n = last; // iVar3 = iVar8
        if c == 0 {
            break; // while (cVar5 != '\0')
        }
    }

    (last as i64 + 1) as usize // lVar7 = (long)(iVar8 + 1)
}

/// Second pass: copy/escape `inp` into `out` (which has length == size from
/// `escaped_size`). Faithful translation of the decompiled copy loop,
/// including its two `goto` labels (LAB_0013c635 = "emit a '\\' then the
/// pending char", LAB_0013c63f = "terminate if NUL else fall to the tail").
///
/// All writes go through `out[o]`; if `o` ever reaches `out.len()` the write
/// panics (bounds check) rather than corrupting adjacent memory.
fn escape_copy(inp: &[u8], out: &mut [u8]) {
    let mut i: usize = 0; // param_2 offset
    let mut o: usize = 0; // pcVar2 offset
    let mut c = inp[0]; // cVar5 = *param_2

    loop {
        if c == 0 {
            out[o] = 0; // *pcVar2 = '\0';
            return;
        }

        let mut i6 = i; // pcVar6 = param_2
        let mut jump_635 = false;

        if c == b'\\' {
            if inp[i + 1] != 0 {
                out[o] = b'\\'; // *pcVar2 = '\\';
                i6 = i + 2; // pcVar6 = param_2 + 2;
                out[o + 1] = inp[i + 1]; // pcVar2[1] = param_2[1];
                c = inp[i + 2]; // cVar5 = param_2[2];
                o += 2; // pcVar2 = pcVar4 (= pcVar2 + 2);
                if c == b'"' {
                    jump_635 = true; // goto LAB_0013c635
                } else {
                    // LAB_0013c63f
                    if c == 0 {
                        out[o] = 0;
                        return;
                    }
                    // fall to tail
                }
            }
            // else param_2[1] == '\0': i6 stays = i, fall to tail (emits '\\')
        } else if c == b'"' {
            jump_635 = true; // pcVar4 = pcVar2; goto LAB_0013c635
        }
        // else: ordinary byte, fall to tail

        if jump_635 {
            // LAB_0013c635: pcVar4 == current o
            out[o] = b'\\'; // *pcVar4 = '\\';
            c = inp[i6]; // cVar5 = *pcVar6;
            o += 1; // pcVar2 = pcVar4 + 1;
            // LAB_0013c63f
            if c == 0 {
                out[o] = 0;
                return;
            }
        }

        // common tail
        i = i6 + 1; // param_2 = pcVar6 + 1;
        out[o] = c; // *pcVar2 = cVar5;
        o += 1; // pcVar2 = pcVar2 + 1;
        c = inp[i]; // cVar5 = *param_2;
    }
}

/// Public entry point, equivalent to
/// `char *ap_escape_quotes(apr_pool_t *p, const char *instring)`.
///
/// `instring` must be the C string bytes INCLUDING the terminating NUL.
/// Returns the pool-allocated, NUL-terminated escaped buffer.
pub fn ap_escape_quotes(pool: &Pool, instring: &[u8]) -> Vec<u8> {
    let size = escaped_size(instring); // phase 1 (lVar7)
    let mut out = pool.palloc(size); // apr_palloc(p, lVar7)
    escape_copy(instring, &mut out); // phase 2
    out
}

/// Helper: build a NUL-terminated byte buffer from a Rust string.
fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// Helper: render a NUL-terminated result as a &str (up to the first NUL).
fn as_str(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn main() {
    let pool = Pool::new();
    // Benign demonstrations of behavior preservation (no exploit input).
    for s in ["", "plain text", "say \"hi\"", "path\\to\\file", "a\"b\"c"] {
        let out = ap_escape_quotes(&pool, &cstr(s));
        println!("{:?} -> {:?} (buf = {} bytes)", s, as_str(&out), out.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference oracle implemented independently from the semantics
    /// (NOT from the two-pass binary), used only to confirm that the port
    /// escapes quotes correctly on well-formed inputs.
    fn oracle(s: &str) -> String {
        let mut out = String::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'"' => {
                    out.push('\\');
                    out.push('"');
                    i += 1;
                }
                b'\\' if i + 1 < b.len() => {
                    // backslash escape: copy '\' and the next byte verbatim
                    out.push('\\');
                    out.push(b[i + 1] as char);
                    i += 2;
                }
                other => {
                    out.push(other as char);
                    i += 1;
                }
            }
        }
        out
    }

    fn run(s: &str) -> String {
        let pool = Pool::new();
        as_str(&ap_escape_quotes(&pool, &cstr(s)))
    }

    #[test]
    fn empty_string() {
        assert_eq!(run(""), "");
    }

    #[test]
    fn no_special_chars() {
        assert_eq!(run("hello world"), "hello world");
    }

    #[test]
    fn single_quote() {
        assert_eq!(run("\""), "\\\"");
    }

    #[test]
    fn embedded_quotes() {
        assert_eq!(run("a\"b\"c"), oracle("a\"b\"c"));
        assert_eq!(run("say \"hi\""), oracle("say \"hi\""));
    }

    #[test]
    fn backslash_sequences() {
        assert_eq!(run("a\\b"), oracle("a\\b"));
        assert_eq!(run("x\\\"y"), oracle("x\\\"y"));
        assert_eq!(run("trail\\"), oracle("trail\\"));
    }

    /// The input `\a\"` desynchronizes the two passes: the size pass computes
    /// 5 bytes but the copy pass tries to write 6 (indices 0..=5). In the
    /// original C that is a one-byte heap overflow of the pool buffer. In
    /// safe Rust the sized `Vec<u8>` turns that write into a bounds-check
    /// panic, demonstrating that the memory-safety defect is NEUTRALIZED
    /// (converted from silent corruption into a controlled panic).
    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn desync_overflow_is_caught() {
        let pool = Pool::new();
        let _ = ap_escape_quotes(&pool, &cstr("\\a\\\""));
    }

    /// Cross-check the size-pass arithmetic on the desync input.
    #[test]
    fn size_pass_undercounts_desync_input() {
        assert_eq!(escaped_size(&cstr("\\a\\\"")), 5);
    }
}
