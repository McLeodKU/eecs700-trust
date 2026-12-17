# ap_escape_quotes — Rust recompilation notes (BugSpray Q2, Case 2)

**Target:** `ap_escape_quotes` @ `0x0013c5b0` (file offset `0x3c5b0`) in
`usr/sbin/apache2`, Apache httpd 2.4.37, x86-64 PIE, image base `0x00100000`.

## Approach
Direct assembly-to-Rust. I read the function only through Ghidra MCP
**non-decompiler** views and wrote idiomatic Rust from my understanding of the
machine code. No Ghidra decompiler tool was called and no intermediate C (in a
file or in reasoning) was produced.

## Ghidra MCP views used
- `import_file` (ELF auto-analysis), `get_metadata`, `get_function_count`.
- `find_functions` / `get_functions` (signature, classification, callees) to
  identify the target and its single callee.
- `disassemble_function` for the target (`0x13c5b0`) and the callee thunk
  (`0x13c5850`) — saved verbatim to `ghidra/disassembly.asm`.
- `list_strings` (only hit: the `ap_hack_ap_escape_quotes` export-forcing stub
  string; no format/string data is used by the function itself).
- No decompiler output (`decompile_function` / equivalents) was used.

## Closure included (and why)
- **`ap_escape_quotes`** — the target.
- **`apr_palloc`** (`0x135850`) — the only callee. It is a 1-instruction PLT
  thunk (`JMP qword ptr [0x1a4950]`) to the external libapr-1 allocator; there
  is no body in this binary. It is a well-known APR API (bump-allocate `size`
  bytes from a pool, returning uninitialized memory), so it is **modeled** by
  `Pool::palloc`, not recompiled. No other function is reached; no globals,
  structs, or constants are referenced (the function is pure pointer/char work).

## How key quantities were recovered from assembly
- **Signature / calling convention:** SysV AMD64. `RDI` = pool (passed straight
  through to `apr_palloc`), `RSI` = source string. Return in `RAX` = allocated
  buffer. => `char *ap_escape_quotes(apr_pool_t*, const char*)`.
- **Integer width/signedness of the length counter:** the counter is the 32-bit
  register `ECX` (an `int`). The size argument to `apr_palloc` is built as
  `ESI = ECX+1` in 32 bits and then **sign-extended** to 64 bits by
  `MOVSXD RSI,ESI` (`0x13c5f2`) — conclusive evidence the accumulator is a
  **signed 32-bit** value rather than a 64-bit `size_t`.
- **Per-byte length contributions (pass 1):** `"` → +2 (`0x13c670`); `\`
  followed by a non-NUL → +2 and skip the escaped byte (`0x13c6a0`,
  `MOVZX ...[RDX+2]`); a lone trailing `\` → +1 (encoded via `R9=ECX+1` then
  `ESI=R9+1` at `0x13c5ee`); any other byte → +1 (`0x13c690`). Allocation is
  `newlen + 1` (the `+1` = NUL).
- **Empty input:** first-byte-NUL branch (`0x13c5b9` → `0x13c6ad`) sets the size
  to 1 and writes only the NUL.
- **Copy rules (pass 2):** `\`+non-NUL copied verbatim, 2 bytes, consume 2
  (`0x13c650`); `"` → emit `\` then the quote (`0x13c635`); otherwise copy 1
  byte (`0x13c60f`); final NUL store (`0x13c623`/`0x13c643`). Traversal advance
  rules match pass 1 exactly.
- **No fixed-size stack buffer exists.** The only stack activity is
  `PUSH/POP RBX`; the output lives entirely in pool memory sized by pass 1. The
  memory-safety-relevant quantity is therefore the length counter, not a frame
  size.

## Memory-unsafe operation in the original, and its fate in Rust
The original is a classic **unsynchronized two-pass copy**: pass 1 computes a
length into a **signed 32-bit `int`**, pass 2 writes the real output through a
raw pointer (`RCX`) with **no bounds check**. The defect class (the historical
CVE for this function) is a **heap buffer overflow driven by 32-bit integer
overflow**: on a sufficiently large input (on the order of 2 GiB with many
escaped bytes) the 32-bit counter wraps, `apr_palloc` under-allocates (or, via
the sign-extended-negative size, is asked for an absurd amount), and pass 2
then writes past the end of the buffer. Nothing in the two passes is internally
inconsistent for ordinary inputs — the hazard is purely the width of the
counter versus the true output length.

In the Rust port:
1. The 32-bit counter is modeled faithfully as `i32` with `wrapping_add`, so the
   overflow itself is **reproduced**, not silently fixed (I did not widen it to
   `usize`).
2. Every store in pass 2 is an **indexed write into a `Vec<u8>`** of the
   pass-1 size, so it is **bounds-checked**. If the counter ever wraps and the
   buffer is too small, the write **panics** (`index out of bounds`) instead of
   corrupting the heap.
3. The sign-extended-negative size is caught by `Pool::palloc`, which refuses
   absurd capacities (returns `None`) instead of aborting.

**Net:** the memory-safety defect is **neutralized** — the out-of-bounds *write*
becomes a safe panic. The logic (including the overflow-prone counter) is
preserved; safe Rust's bounds checks are what remove the exploitable primitive.
This matches the Case-1 finding for the same function.

## `unsafe` blocks
**None.** The entire port is safe Rust; no `unsafe` was needed to reproduce the
behavior, and none was used to re-introduce the defect.

## Stubs / models
- `Pool::palloc` models `apr_palloc`. Difference from APR: it zero-initializes
  the buffer, whereas real `apr_palloc` returns uninitialized memory. This is
  benign — the algorithm writes every output byte plus the NUL, so initial
  contents are never observed.

## Assumptions / uncertainties
- Input is treated as a C NUL-terminated byte string, matching the `TEST AL,AL`
  loop guards; callers pass `const char *`.
- Return type is `char *` into pool memory; the port returns the owned buffer
  (including its NUL) as a `Vec<u8>`, which is the faithful safe-Rust analog.
- Debian dbgsym was **not** loaded (GhidraMCP exposes no external-DWARF attach);
  the target was identified by its exported dynamic symbol, which the locator
  specifies, so function identity is unambiguous.
- No ambiguity remained in reading the control flow; all 79 target instructions
  were accounted for across the two passes.
