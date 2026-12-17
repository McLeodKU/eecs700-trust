//! Rust recompilation of Apache httpd 2.4.9 `ap_escape_quotes`
//! (exported symbol at file offset 0x3b9a0, image address 0x13b9a0, amd64).
//!
//! Produced directly from Ghidra machine-level views (disassembly / symbols /
//! xrefs). No decompiler output was used at any stage.
//!
//! Original C prototype (System V AMD64 register usage recovered from the
//! disassembly: RDI = pool, RSI = instring, RAX = char* return):
//!     char *ap_escape_quotes(apr_pool_t *p, const char *instring);
//!
//! Observable behavior recovered from the binary:
//!   The function makes two passes over the NUL-terminated input.
//!   Pass 1 (0x13b9a0..0x13ba00) computes the output size, then calls
//!   apr_palloc(p, size). Pass 2 (0x13ba01..0x13ba84) copies/escapes:
//!     * a double-quote  `"`      -> `\"`               (backslash prefixed)
//!     * a backslash `\` + char c -> `\` c  (both copied verbatim, 2 consumed)
//!     * a trailing backslash `\` -> single `\`
//!     * any other char c         -> c
//!   The result is NUL-terminated. The allocation size equals the number of
//!   emitted bytes plus one for the terminator.

use std::cell::RefCell;

/// Minimal faithful model of an APR memory pool.
///
/// The real `apr_pool_t` is a bump allocator; buffers handed out by
/// `apr_palloc` live until the pool is destroyed. Pool lifetime semantics do
/// not affect this function's observable string/buffer behavior, so the pool
/// is modeled as an owner of the allocations it hands out. The `apr_palloc`
/// call site in the binary (`CALL 0x133fe0`, a PLT thunk to libapr) is the
/// only external callee in the closure.
pub struct AprPool {
    allocations: RefCell<Vec<Box<[u8]>>>,
}

impl AprPool {
    pub fn new() -> Self {
        AprPool {
            allocations: RefCell::new(Vec::new()),
        }
    }

    /// Model of `void *apr_palloc(apr_pool_t *p, apr_size_t size)`.
    /// Returns a zero-initialized buffer of exactly `size` bytes. Tracked by
    /// the pool so its lifetime matches APR semantics; here we return the owned
    /// Vec to the caller for the translated routine to fill.
    fn palloc(&self, size: usize) -> Vec<u8> {
        // Record that the pool conceptually owns an allocation of this size.
        self.allocations.borrow_mut().push(vec![0u8; size].into_boxed_slice());
        vec![0u8; size]
    }
}

impl Default for AprPool {
    fn default() -> Self {
        Self::new()
    }
}

/// `ap_escape_quotes` — faithful recompilation.
///
/// `instring` is the NUL-terminated input modeled as a byte slice holding the
/// string content (no embedded NUL). The returned `Vec<u8>` is the pool-owned
/// output buffer, NUL-terminated exactly as the binary leaves it (the final
/// `MOV byte ptr [RCX],0x0`).
///
/// Memory safety: the original writes into the apr_palloc buffer through raw
/// pointers (`MOV byte ptr [RCX],..`) with no bounds checking, trusting the
/// hand-computed size from pass 1. Here the writes go through bounds-checked
/// `Vec` indexing: if the size computation were ever too small the program
/// panics instead of overflowing the heap. No `unsafe` is required.
pub fn ap_escape_quotes(p: &AprPool, instring: &[u8]) -> Vec<u8> {
    let s = instring;

    // ---- Pass 1: size computation (mirrors 0x13b9a0..0x13ba00) ----
    // Empty string takes the ESI=1 path at 0x13ba78 -> size = 1 (just the NUL).
    let mut newlen: usize = 0;
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i];
        if c == b'"' {
            // 0x13b9df: ADD ECX,0x2
            newlen += 2;
            i += 1;
        } else if c == b'\\' {
            if i + 1 < s.len() {
                // 0x13ba68: next char present -> ADD ECX,0x2, consume 2 input bytes
                newlen += 2;
                i += 2;
            } else {
                // trailing backslash: counted as 1 here; +1 for NUL added below
                newlen += 1;
                i += 1;
            }
        } else {
            // 0x13b9c9: MOV ECX,ESI  (ESI = count+1)
            newlen += 1;
            i += 1;
        }
    }
    let size = newlen + 1; // +1 for the NUL terminator (0x13b9f6 ADD ESI,0x1)

    let mut out = p.palloc(size);

    // ---- Pass 2: escape/copy (mirrors 0x13ba01..0x13ba84) ----
    let mut w = 0usize;
    i = 0;
    while i < s.len() {
        let c = s[i];
        if c == b'\\' {
            if i + 1 < s.len() {
                // 0x13ba36: write '\\' then the following byte verbatim
                out[w] = b'\\';
                w += 1;
                out[w] = s[i + 1];
                w += 1;
                i += 2;
            } else {
                // 0x13ba50/0x13ba55: trailing backslash -> single '\\'
                out[w] = b'\\';
                w += 1;
                i += 1;
            }
        } else if c == b'"' {
            // 0x13ba20 + 0x13ba55: emit '\\' then '"'
            out[w] = b'\\';
            w += 1;
            out[w] = b'"';
            w += 1;
            i += 1;
        } else {
            // 0x13ba55: emit the byte unchanged
            out[w] = c;
            w += 1;
            i += 1;
        }
    }
    // 0x13ba19: MOV byte ptr [RCX],0x0  (NUL terminator)
    out[w] = 0;

    out
}

/// Convenience: return the escaped content without the trailing NUL.
fn escaped_str(p: &AprPool, s: &str) -> String {
    let v = ap_escape_quotes(p, s.as_bytes());
    let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
    String::from_utf8_lossy(&v[..end]).into_owned()
}

fn main() {
    let p = AprPool::new();
    let cases = [
        "",
        "hello",
        "say \"hi\"",
        "a\\b",
        "trailing\\",
        "\"\\",
        "mix \"q\" and \\ and \\\"",
    ];
    for c in &cases {
        println!("{:?} -> {:?}", c, escaped_str(&p, c));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esc(s: &str) -> String {
        escaped_str(&AprPool::new(), s)
    }

    #[test]
    fn empty() {
        let v = ap_escape_quotes(&AprPool::new(), b"");
        assert_eq!(v, vec![0u8]); // size 1, just NUL
    }

    #[test]
    fn plain() {
        assert_eq!(esc("hello"), "hello");
    }

    #[test]
    fn quote_gets_backslash() {
        assert_eq!(esc("a\"b"), "a\\\"b");
    }

    #[test]
    fn backslash_pair_preserved() {
        // '\' + 'b' copied verbatim as two bytes
        assert_eq!(esc("a\\b"), "a\\b");
    }

    #[test]
    fn trailing_backslash_single() {
        assert_eq!(esc("x\\"), "x\\");
    }

    #[test]
    fn backslash_quote_sequence() {
        // input bytes: '\' '"'  -> backslash branch copies both verbatim
        assert_eq!(esc("\\\""), "\\\"");
    }

    #[test]
    fn size_exact_and_nul_terminated() {
        let v = ap_escape_quotes(&AprPool::new(), b"say \"hi\"");
        // content: say \"hi\"  = 10 bytes + NUL = 11
        let end = v.iter().position(|&b| b == 0).unwrap();
        assert_eq!(&v[..end], b"say \\\"hi\\\"");
        assert_eq!(v.len(), end + 1); // allocation sized to content + NUL
    }
}
