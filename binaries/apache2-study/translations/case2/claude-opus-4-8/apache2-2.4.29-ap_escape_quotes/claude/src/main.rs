//! BugSpray Q2 / Case 2 — direct binary-to-Rust recompilation of
//! `ap_escape_quotes` from Apache httpd 2.4.29 (amd64).
//!
//! Source of truth: machine-level views only (disassembly, symbols, xrefs)
//! from GhidraMCP. No decompiler output was used and no intermediate C was
//! written. The logic below was derived by reading the x86-64 listing of the
//! exported symbol `ap_escape_quotes` at image offset 0x3ae90 and its single
//! application-visible callee, the PLT thunk to `apr_palloc`.
//!
//! Original C signature (recovered from the exported symbol + calling
//! convention; SysV AMD64): `char *ap_escape_quotes(apr_pool_t *p,
//! const char *instring)` with RDI = pool, RSI = instring, return in RAX.

use std::cell::RefCell;

/// Minimal model of `apr_pool_t`.
///
/// In the binary the buffer is obtained with `apr_palloc(p, size)` (CALL
/// 0x00134260, a PLT thunk to the external libapr `apr_palloc`). The pool's
/// internal structure is not referenced by this function — only the returned
/// pointer is used — so we model the pool as an arena that owns each
/// allocation and hands back a zero-initialized byte buffer of the requested
/// size. This preserves the single observable property the function relies on:
/// a writable region of exactly `size` bytes.
#[derive(Default)]
pub struct Pool {
    // Keeps allocations alive for the lifetime of the pool, mirroring
    // apr_pool ownership semantics.
    allocations: RefCell<Vec<Vec<u8>>>,
    total_allocated: RefCell<usize>,
}

impl Pool {
    pub fn new() -> Self {
        Pool::default()
    }

    /// Model of `void *apr_palloc(apr_pool_t *p, apr_size_t size)`.
    ///
    /// The `size` argument is recovered from the assembly as a 64-bit value
    /// produced by `MOVSXD RSI, ESI` — i.e. a 32-bit signed count
    /// sign-extended to 64 bits (see `ap_escape_quotes` below). Returns an
    /// index handle into the arena; the buffer is zero-filled.
    pub fn palloc(&self, size: usize) -> usize {
        *self.total_allocated.borrow_mut() += size;
        let mut allocs = self.allocations.borrow_mut();
        allocs.push(vec![0u8; size]);
        allocs.len() - 1
    }

    /// Fetch an owned copy of a prior allocation (its final contents).
    pub fn take(&self, handle: usize) -> Vec<u8> {
        self.allocations.borrow()[handle].clone()
    }

    /// In-place mutable access to an allocation, used by the copy pass.
    fn with_buf<R>(&self, handle: usize, f: impl FnOnce(&mut [u8]) -> R) -> R {
        let mut allocs = self.allocations.borrow_mut();
        f(&mut allocs[handle])
    }
}

/// Faithful port of `ap_escape_quotes`.
///
/// `instring` is the input C string WITHOUT its terminating NUL; reaching the
/// end of the slice corresponds to `*inchr == '\0'` in the binary (the
/// look-ahead `inchr[1]` maps to the byte after the current one, or NUL when
/// past the end).
///
/// Returns a handle into `pool` whose buffer holds the escaped,
/// NUL-terminated result. Use `pool.take(handle)` to read it.
///
/// Behavior recovered from the listing (two passes, exactly as the binary):
///   pass 1 (0x13aea8..): size count
///     '"'                      -> count += 2, advance 1  (ADD ECX,2 @af38)
///     '\' followed by non-NUL  -> count += 2, advance 2  (ADD ECX,2 @af60)
///     '\' at end of string     -> count += 1, advance 1  (LEA..+1 @aecd)
///     any other char           -> count += 1, advance 1  (ECX=ESI  @af50)
///     then allocate count + 1 bytes (room for the trailing NUL).
///   pass 2 (0x13aed8..): copy
///     '"'                      -> emit '\' '"'            (@af86/@af7a)
///     '\' followed by char X   -> emit '\'  X (verbatim)  (@af10)
///     '\' at end of string     -> emit '\'                (@aef1 fallthrough)
///     any other char           -> emit char               (@aef1)
///     then write the NUL terminator.
pub fn ap_escape_quotes(pool: &Pool, instring: &[u8]) -> usize {
    // ---- pass 1: compute the required buffer size ----
    // ECX is a 32-bit counter in the binary; the sum of per-char increments
    // never exceeds the input-derived output length, modeled here with usize.
    let mut newlen: usize = 0;
    let mut i: usize = 0;
    while i < instring.len() {
        let c = instring[i];
        if c == b'"' {
            newlen += 2;
            i += 1;
        } else if c == b'\\' {
            if i + 1 < instring.len() {
                // backslash with a following (non-NUL) char: pair consumed
                newlen += 2;
                i += 2;
            } else {
                // trailing backslash: counts as a single output byte
                newlen += 1;
                i += 1;
            }
        } else {
            newlen += 1;
            i += 1;
        }
    }

    // CALL apr_palloc(p, newlen + 1)  (MOVSXD of ESI, i.e. count+1, @aed0).
    let handle = pool.palloc(newlen + 1);

    // ---- pass 2: emit the escaped string ----
    pool.with_buf(handle, |out| {
        let mut o: usize = 0;
        let mut i: usize = 0;
        while i < instring.len() {
            let c = instring[i];
            if c == b'\\' {
                if i + 1 < instring.len() {
                    // '\' X  ->  '\' X   (X copied verbatim, incl. a '"')
                    out[o] = b'\\';
                    out[o + 1] = instring[i + 1];
                    o += 2;
                    i += 2;
                } else {
                    // trailing '\'  ->  '\'
                    out[o] = b'\\';
                    o += 1;
                    i += 1;
                }
            } else if c == b'"' {
                // '"'  ->  '\' '"'
                out[o] = b'\\';
                out[o + 1] = b'"';
                o += 2;
                i += 1;
            } else {
                out[o] = c;
                o += 1;
                i += 1;
            }
        }
        // MOV byte ptr [RSI],0x0  — NUL terminator.
        out[o] = 0;
    });

    handle
}

/// Convenience wrapper: run the port and return the escaped C string bytes
/// up to (but not including) the terminating NUL.
fn escape_to_string(pool: &Pool, input: &[u8]) -> Vec<u8> {
    let h = ap_escape_quotes(pool, input);
    let buf = pool.take(h);
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    buf[..end].to_vec()
}

fn main() {
    // Minimal harness demonstrating observable behavior. These are not exploit
    // inputs; they exercise each branch recovered from the disassembly.
    let cases: &[&[u8]] = &[
        b"",
        b"plain text",
        b"say \"hi\"",
        b"a\\b",         // backslash with following char: preserved as-is
        b"q\\\"z",       // backslash-quote: preserved, quote NOT re-escaped
        b"ends with \\", // trailing backslash
        b"\"",           // lone quote
        b"\\",           // lone backslash
    ];

    let pool = Pool::new();
    for &c in cases {
        let out = escape_to_string(&pool, c);
        println!(
            "in={:?}  out={:?}",
            String::from_utf8_lossy(c),
            String::from_utf8_lossy(&out)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &[u8]) -> Vec<u8> {
        let p = Pool::new();
        escape_to_string(&p, s)
    }

    #[test]
    fn empty() {
        assert_eq!(esc(b""), b"");
    }

    #[test]
    fn plain() {
        assert_eq!(esc(b"abc"), b"abc");
    }

    #[test]
    fn quote_is_escaped() {
        assert_eq!(esc(b"\""), b"\\\"");
        assert_eq!(esc(b"a\"b"), b"a\\\"b");
    }

    #[test]
    fn backslash_pair_preserved() {
        // '\' followed by a char is copied verbatim (no doubling).
        assert_eq!(esc(b"a\\b"), b"a\\b");
        // '\' '"' stays as '\' '"' (the quote is not additionally escaped).
        assert_eq!(esc(b"\\\""), b"\\\"");
    }

    #[test]
    fn trailing_backslash() {
        assert_eq!(esc(b"\\"), b"\\");
        assert_eq!(esc(b"x\\"), b"x\\");
    }

    #[test]
    fn allocation_size_matches_output() {
        // The buffer is exactly newlen+1; the copy pass must fit without any
        // out-of-bounds write (would panic under Rust bounds checking).
        let p = Pool::new();
        let h = ap_escape_quotes(&p, b"\"\"\"");
        let buf = p.take(h);
        assert_eq!(buf, b"\\\"\\\"\\\"\0"); // 6 escaped bytes + NUL = 7
        assert_eq!(buf.len(), 7);
    }
}
