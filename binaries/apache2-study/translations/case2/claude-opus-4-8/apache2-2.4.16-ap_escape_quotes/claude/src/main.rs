//! BugSpray Q2 Case 2 — direct binary-to-Rust recompilation of
//! Apache httpd 2.4.16 `ap_escape_quotes` (exported symbol @ 0x3bef0).
//!
//! Source of truth: x86-64 machine code read through Ghidra MCP
//! (disassembly / symbols / xrefs only). NO decompiler output was used
//! and no C reconstruction was produced as an intermediate step.
//!
//! The translation reproduces the two-phase structure of the binary:
//!   Phase 1 (count): scan the input, compute the allocation size.
//!   Phase 2 (copy) : allocate via the pool, then emit the escaped bytes.
//!
//! Observable semantics of the function: copy `instring` to freshly pool
//! allocated memory, escaping every double-quote `"` as `\"`, while a
//! backslash and the byte following it are copied as a verbatim pair.
//!
//! IMPORTANT (faithfulness): phase 1 and phase 2 do NOT use the same
//! look-ahead strategy. GCC peeled the copy loop so that, after emitting a
//! `\<byte>` pair, it re-dispatches on the *next* byte. For certain
//! backslash-adjacent-to-quote inputs this makes phase 2 emit more bytes
//! than phase 1 reserved — the historical length-underestimation defect.
//! Both loops are translated exactly as the machine code expresses them so
//! that this divergence is preserved rather than silently "fixed".

// ---------------------------------------------------------------------------
// Modeled APR type / allocator (closure member `apr_palloc`, external thunk).
// ---------------------------------------------------------------------------
// In the binary `ap_escape_quotes` calls a PLT thunk (0x134850) that jumps to
// the external APR symbol `apr_palloc(apr_pool_t *p, apr_size_t size)`. Its
// body lives in libapr and is NOT part of this module, so it is modeled, not
// reconstructed. APR normally hands back *uninitialized* pool memory; we
// zero-initialize, which is a benign modeling choice (the function writes its
// own NUL terminator regardless).

/// Opaque stand-in for `apr_pool_t`.
struct AprPool;

impl AprPool {
    fn new() -> Self {
        AprPool
    }

    /// Model of `apr_palloc(p, size)`.
    ///
    /// `size` mirrors the 64-bit value the binary passes: the 32-bit counter
    /// `ESI` sign-extended by `MOVSXD` (see phase 1). A buffer of exactly
    /// `size` bytes is returned, matching the binary's allocation width.
    fn palloc(&self, size: usize) -> Vec<u8> {
        vec![0u8; size]
    }
}

// ---------------------------------------------------------------------------
// Phase 1 — length computation (ECX = newlen, ESI = esi), 32-bit arithmetic.
// ---------------------------------------------------------------------------
// Register map recovered from the disassembly:
//   RSI/RBX = instring (base, preserved)   RDX = inchr (scan cursor)
//   ECX     = newlen                       ESI = esi (newlen + 1 snapshot)
//   AL      = current byte
//
// `input` is the NUL-terminated byte buffer (C string). Widths/signedness are
// preserved: the counters are `i32`, and the allocation size is produced by
// sign-extending `esi` to 64 bits exactly as `MOVSXD RSI,ESI` does.
fn count_phase(input: &[u8]) -> usize {
    // 0x13bef7..0x13bf02: empty string -> ESI = 1, jump straight to palloc.
    if input[0] == 0 {
        return 1; // alloc 1 byte for the terminator (0x13bfd0 / 0x13bfd5)
    }

    let mut newlen: i32 = 0; // ECX  (XOR ECX,ECX @0x13bf02)
    let mut i: usize = 0; // RDX  (inchr)
    let esi: i32; // ESI value that reaches the ADD ESI,1 @0x13bf46

    loop {
        let c = input[i]; // AL = current byte (first set @0x13bef1)

        // 0x13bf26: CMP AL,0x22 ; LEA ESI,[RCX+1] (esi snapshot taken every iter)
        if c == 0x22 {
            // '"' : 0x13bf2d ADD ECX,2 ; load next ; 0x13bf1a inchr++
            newlen = newlen.wrapping_add(2);
            i += 1;
            if input[i] == 0 {
                // 0x13bfda: ESI = ECX
                esi = newlen;
                break;
            }
            continue;
        }

        // 0x13bf10: CMP AL,0x5c
        if c == 0x5c {
            // '\\'
            if input[i + 1] == 0 {
                // 0x13bf40 true-fallthrough -> 0x13bf46 with ESI = newlen+1.
                // The trailing backslash contributes +1 via the esi snapshot
                // but was never added to ECX.
                esi = newlen.wrapping_add(1);
                break;
            } else {
                // 0x13bfc0: '\\' + non-NUL -> copy the pair verbatim.
                // ECX += 2 ; AL = input[i+2] ; inchr += 2 total.
                newlen = newlen.wrapping_add(2);
                i += 2;
                if input[i] == 0 {
                    // 0x13bf1a TEST AL,AL ; JZ 0x13bfda -> ESI = ECX
                    esi = newlen;
                    break;
                }
                continue;
            }
        }

        // 0x13bf14: ordinary byte -> ECX = ESI (= newlen + 1) ; inchr++.
        newlen = newlen.wrapping_add(1);
        i += 1;
        if input[i] == 0 {
            esi = newlen;
            break;
        }
    }

    // 0x13bf46: ADD ESI,1 ; 0x13bf49: MOVSXD RSI,ESI (sign-extend to 64-bit).
    let size = esi.wrapping_add(1);
    size as i64 as usize
}

// ---------------------------------------------------------------------------
// Phase 2 — copy / escape (RBX = inchr, RCX = outchr).
// ---------------------------------------------------------------------------
// Writes go through safe slice indexing. If phase 1 under-reserved (the
// historical defect), an index here is out of bounds and Rust panics instead
// of corrupting adjacent heap memory — this is the neutralization recorded in
// the notes. `out.len()` equals the size phase 1 computed.
fn copy_phase(input: &[u8], out: &mut [u8]) {
    let mut i: usize = 0; // RBX (inchr), reset to instring start @0x13bf54
    let mut o: usize = 0; // RCX (outchr) = palloc result @0x13bf51

    loop {
        let c = input[i]; // 0x13bf54: MOVZX EDX,[RBX]

        if c == 0 {
            // 0x13bf59 JZ 0x13bfe9 -> 0x13bf7a: *outchr = 0
            out[o] = 0;
            return;
        }

        if c == 0x5c {
            // 0x13bf5f: '\\'
            if input[i + 1] == 0 {
                // 0x13bf80 true -> fall to 0x13bf86: emit lone backslash.
                out[o] = c;
                i += 1;
                o += 1;
                continue;
            }
            // 0x13bf98: '\\' + non-NUL -> emit the pair verbatim.
            out[o] = 0x5c; // backslash
            out[o + 1] = input[i + 1]; // the following byte
            let c2 = input[i + 2]; // 0x13bfaa: look-ahead byte

            if c2 == 0x22 {
                // 0x13bfb1 not-taken -> 0x13bfb3: outchr+=2, inchr+=2,
                // then 0x13bf69 escapes the quote as \"
                o += 2;
                i += 2;
                // 0x13bf69 block: write '\\' then the '"'
                out[o] = 0x5c;
                out[o + 1] = 0x22;
                i += 1;
                o += 2;
                continue;
            } else if c2 == 0 {
                // 0x13bf76 TEST DL,DL == 0 -> 0x13bf7a: *(outchr+2) = 0
                out[o + 2] = 0;
                return;
            } else {
                // 0x13bf76 non-NUL -> 0x13bfe1: inchr+=2, outchr+=2,
                // 0x13bf86: write the look-ahead byte plainly, advance by 1.
                o += 2;
                i += 2;
                out[o] = c2;
                i += 1;
                o += 1;
                continue;
            }
        }

        if c == 0x22 {
            // 0x13bf64 '"' -> 0x13bf69: emit \" (escape), advance inchr by 1.
            out[o] = 0x5c;
            out[o + 1] = 0x22;
            i += 1;
            o += 2;
            continue;
        }

        // 0x13bf86: ordinary byte -> copy as-is.
        out[o] = c;
        i += 1;
        o += 1;
    }
}

// ---------------------------------------------------------------------------
// Public entry point — faithful signature of
//   char *ap_escape_quotes(apr_pool_t *p, const char *instring)
// `instring` is the NUL-terminated input; the returned Vec is the pool buffer
// holding the escaped, NUL-terminated result (equivalent to the returned
// `char *`).
// ---------------------------------------------------------------------------
fn ap_escape_quotes(p: &AprPool, instring: &[u8]) -> Vec<u8> {
    debug_assert!(
        instring.last() == Some(&0),
        "instring must be NUL-terminated (C string contract)"
    );
    let size = count_phase(instring); // phase 1
    let mut out = p.palloc(size); // call apr_palloc(p, size)
    copy_phase(instring, &mut out); // phase 2
    out
}

/// Helper: build a NUL-terminated byte buffer from a Rust string literal.
fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// Render a pool buffer up to its first NUL as a printable string (for demo).
fn as_str(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn main() {
    let p = AprPool::new();

    // Benign demonstration inputs only (no adversarial / overflow trigger).
    let samples = ["", "plain text", "say \"hi\"", "a\\b", "mix \"q\" and \\ end"];

    for s in samples {
        let input = cstr(s);
        let out = ap_escape_quotes(&p, &input);
        println!("in={:?} -> out={:?} (buf {} bytes)", s, as_str(&out), out.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str) -> Vec<u8> {
        let p = AprPool::new();
        ap_escape_quotes(&p, &cstr(s))
    }

    #[test]
    fn empty_string_allocates_one_byte() {
        let out = run("");
        assert_eq!(out, vec![0u8]);
    }

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(as_str(&run("plain text")), "plain text");
    }

    #[test]
    fn quote_is_escaped() {
        assert_eq!(as_str(&run("say \"hi\"")), "say \\\"hi\\\"");
    }

    #[test]
    fn backslash_pair_is_verbatim() {
        // '\\' + non-NUL byte copied as the verbatim pair.
        assert_eq!(as_str(&run("a\\b")), "a\\b");
    }

    #[test]
    fn mixed_input() {
        assert_eq!(as_str(&run("mix \"q\" and \\ end")), "mix \\\"q\\\" and \\ end");
    }
}
