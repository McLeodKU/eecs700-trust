# Translation notes — ap_escape_quotes (Apache httpd 2.4.9, amd64)

BugSpray Q2 Case 2 — direct binary→Rust recompilation, no decompiler.

## Approach
Read the target through Ghidra MCP machine-level views only and wrote Rust
directly from the instruction semantics. No C/C-like intermediate was produced
in a file or as reasoning-as-artifact.

Ghidra MCP views used:
- `disassemble_function` — full instruction listing for `ap_escape_quotes`
  (0x13b9a0) and the `apr_palloc` thunk (0x133fe0). Saved verbatim to
  `ghidra/disassembly.asm`.
- `find_functions` / `get_functions` (fields: signature, classification,
  callees, xrefs; `include_call_context=false`) — identity, the single callee,
  and cross-references.
- `get_metadata` / `analysis_status` — format, arch, function count.

**No decompiler tool was called** (no `decompile_function`, no
`force_decompile`, no `refs`/`decompiled_code` fields, no `run_script_inline`).

## Target and closure
- **Target:** `ap_escape_quotes` @ 0x13b9a0 (exported dynamic symbol, file
  offset 0x3b9a0; 199 bytes; classification `api_export`).
- **Closure:** exactly one callee, `apr_palloc` @ 0x133fe0, a PLT thunk
  (`JMP qword ptr [0x396ef8]`) into external libapr. Modeled in Rust as
  `AprPool::palloc` returning a zero-initialized buffer of the requested size;
  pool bump-allocation and lifetime are APR-standard and do not affect the
  function's observable escaping/sizing behavior.
- No globals, constants, or strings are referenced by the target (confirmed:
  the only non-local reference in the body is the `CALL` to apr_palloc).

## Signature recovery
Ghidra reported `undefined ap_escape_quotes(void)` (no param recovery), but the
System V AMD64 register usage is unambiguous from the disassembly:
- RDI = `apr_pool_t *p` (untouched until passed to apr_palloc).
- RSI = `const char *instring` (read at entry, saved to RBX).
- Return in RAX = `char *` (the apr_palloc result, preserved across pass 2).
Recovered prototype: `char *ap_escape_quotes(apr_pool_t *p, const char *instring)`.

## Quantities recovered from assembly
- **Integer widths:** the length counter is 32-bit (ECX/ESI). Before the
  `apr_palloc` call the size is sign-extended `MOVSXD RSI,ESI` (0x13b9f9),
  i.e. passed as a 64-bit `apr_size_t`. Characters are read as bytes
  (`MOVZX EDX,byte ptr`). Modeled with `u8` content and `usize` lengths.
- **Two-pass structure:** pass 1 (0x13b9a0–0x13ba00) computes size; pass 2
  (0x13ba01–0x13ba84) writes output. No stack buffer is used — the only buffer
  is the heap allocation from apr_palloc (`PUSH RBX` is the sole stack use).
- **Size rule (pass 1):** `"` → +2 (0x13b9df); `\`+char → +2 consuming 2 input
  bytes (0x13ba68); trailing `\` → +1; other → +1 (0x13b9c9). Final `ADD ESI,1`
  (0x13b9f6) adds the NUL. Empty string takes the `ESI=1` path (0x13ba78),
  size 1.
- **Escape rule (pass 2):** `"` → `\"` (0x13ba20 then 0x13ba55); `\`+char →
  both bytes copied verbatim, 2 consumed (0x13ba36); trailing `\` → single `\`
  (0x13ba50); other → copied unchanged (0x13ba55); then NUL (0x13ba19).
- The two passes are mutually consistent for every input class (each verified:
  `"`→2/2, `\x`→2/2, trailing `\`→1/1, plain→1/1, plus one NUL), so the
  computed size exactly matches the bytes written.

## Memory-safety operation and what happens in Rust
- **Original primitive:** output is written into the apr_palloc buffer via raw
  pointer stores (`MOV byte ptr [RCX],..`, RCX advanced with no upper bound),
  trusting the hand-computed size from pass 1. This is the classic C defect
  class: a manually sized heap buffer filled by unchecked pointer writes, where
  any mismatch between the sizing pass and the copy pass is a heap buffer
  overflow with no runtime guard.
- **In Rust:** the buffer is a `Vec<u8>` and every write goes through
  bounds-checked indexing (`out[w] = ..`). If the size computation were ever
  smaller than what the copy pass emits, the program **panics** (safe,
  deterministic abort) instead of overflowing adjacent heap memory. The unsafe
  write primitive is therefore **neutralized** — replaced by a checked one —
  regardless of whether the specific count/copy mismatch is reachable.
- **No `unsafe` is used anywhere.** The control/data flow does not require it:
  the two passes map cleanly onto safe index arithmetic over a byte slice.

## Stubs
- `apr_palloc` → `AprPool::palloc` (modeled standard allocator). Marked
  `modeled_stub` in the inventory. It stands in for libapr's pool bump
  allocator; only the "allocate N zeroed bytes" contract matters here.

## Assumptions / uncertainties
- Input is modeled as a byte slice holding the C-string content (no embedded
  NUL); "next char is 0" in the binary corresponds to "index+1 == len". This is
  behaviorally equivalent to the NUL-terminated C input.
- Parameter types were inferred from calling convention, not from DWARF; the
  escaping/sizing logic itself is fully determined by the disassembly.
- `target/` and `Cargo.lock` were removed after the validated build to keep the
  artifact tree clean; rebuild with `cargo build` / `cargo test`.
