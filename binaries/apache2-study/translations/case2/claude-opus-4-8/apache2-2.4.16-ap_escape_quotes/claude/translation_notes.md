# Translation notes — ap_escape_quotes (Apache 2.4.16, BugSpray Q2 Case 2)

## Recompilation approach
Direct binary → Rust. The function was read only through Ghidra MCP
machine-level views and translated straight to idiomatic Rust. No decompiler
was invoked and no intermediate C/pseudo-C was written (in a file or as
reasoning). The two-phase structure of the machine code is preserved:
**phase 1** scans the input to compute an allocation size; **phase 2**
allocates from the pool and emits the escaped bytes.

## Ghidra MCP views used (no decompiler)
- `import_file`, `get_metadata`, `analysis_status` — program facts.
- `find_functions` / `get_functions` (fields: signature, callees, callers,
  xrefs — **not** `decompiled_code`/`refs`, which would decompile) —
  identity, closure, call targets.
- `disassemble_function` — raw instruction listing for the target and the
  `apr_palloc` thunk (saved verbatim in `ghidra/disassembly.asm`).
Confirmed: **no decompilation tool was called**; `decompiled:false` in every
function bundle returned.

## Target and closure
- **Target:** `ap_escape_quotes` @ `0x0013bef0` (file offset `0x3bef0`),
  222 bytes. Exported dynamic symbol (xref from Entry Point = EXTERNAL),
  which is how it is named in the stripped binary and how it was located.
  Signature recovered as `char *ap_escape_quotes(apr_pool_t *p,
  const char *instring)` (System V AMD64: RDI = pool, RSI = string; RAX =
  returned pointer).
- **Closure (1 function):** `apr_palloc` — reached via PLT thunk `0x00134850`
  (`JMP qword ptr [0x0039af78]`) to the external APR symbol (real body
  `0x3a3960`, outside this module). It is standard APR pool-allocation
  behavior, so it is **modeled** by a Rust stub (`AprPool::palloc`), not
  reconstructed. No other callees, globals, strings, or data items are
  referenced by the target — it is pure string processing.

## Quantities recovered from assembly
- **Integer widths/signedness:** the length counters `newlen` (ECX) and the
  snapshot `esi` (ESI) are 32-bit. The `apr_palloc` size argument is produced
  by `MOVSXD RSI,ESI` — a *signed* 32→64 extension; modeled in Rust as
  `esi as i64 as usize`. Counters use `i32` with `wrapping_add` to match the
  binary's modulo-2^32 arithmetic.
- **Byte comparisons:** `0x22` = `"`, `0x5c` = `\`; all `CMP AL,imm` are
  unsigned byte tests → `u8`.
- **Allocation size rule (phase 1):** ordinary byte → +1; `"` → +2 (emits
  `\"`); `\`+non-NUL → +2 (pair copied verbatim); trailing `\` → +1 (via the
  `esi` snapshot) then stop; empty string → size 1. A final `ESI+1` adds the
  NUL terminator (`0x13bf46`). Empty string takes the dedicated
  `MOV ESI,1` path (`0x13bfd0`).
- **No stack buffers / fixed arrays:** the function allocates its single
  output buffer dynamically from the pool; there are no local fixed-size
  buffers in the frame (only `PUSH RBX`). So "buffer size N" here is the
  heap allocation size computed above, reproduced exactly.

## Stubs
- `AprPool` / `AprPool::palloc(size)` stands in for `apr_pool_t` and
  `apr_palloc`. APR returns *uninitialized* pool memory; the stub
  zero-initializes a `Vec<u8>` of exactly `size` bytes. Benign: the function
  always writes its own NUL terminator, so initial contents are unobservable.
  The buffer width (`size`) is faithful, which is what matters for the
  memory-safety question.

## Memory-safety defect: original vs. Rust
**The defect (length underestimation → 1-byte heap overflow).** Phase 1 and
phase 2 use *different* look-ahead strategies — a GCC loop-peeling artifact
that is part of the binary's observable behavior:

- Phase 1 treats every `\<byte>` as a non-expanding 2-byte pair and reserves
  2 bytes for it.
- Phase 2, after emitting a `\<byte>` pair, peels and re-dispatches on the
  *next* byte. If that next byte is itself `\` it is emitted as a lone
  backslash (1 byte) and the byte after it is reclassified; a following `"`
  is then escaped to `\"` (2 bytes). For such backslash-adjacent-to-quote
  inputs phase 2 emits **more** bytes than phase 1 reserved, so the final
  NUL terminator (and possibly a data byte) is written **one past** the
  allocated buffer — a classic off-by-one heap buffer overflow in the
  original C/binary.

(Per the task, no trigger input / PoC is provided; the condition is described
analytically only. Benign inputs — the only ones exercised in `main`/tests —
do not reach it: phase-1 and phase-2 lengths agree and all writes are
in-bounds.)

**What happens in Rust: NEUTRALIZED.** Both phases are translated exactly
(the divergence is preserved, not "fixed"). But phase 2 writes through safe
slice indexing into a `Vec<u8>` whose length is the phase-1 size. On the
pathological input the out-of-range write is caught by Rust's bounds check
and the program **panics** (`index out of bounds`) instead of corrupting
adjacent heap memory. The memory-unsafe write is thus converted into a
safe, deterministic abort. Two safe-Rust mechanisms contribute:
1. **Bounds-checked indexing** — turns the OOB write into a panic (primary).
2. **Typed/checked integers** — `i32` counters would also trap on true
   overflow in debug builds (`wrapping_add` is used to stay faithful to the
   binary's wrap, so this is secondary here).

No `unsafe` is used anywhere — the recovered control/data flow is fully
expressible in safe Rust, so there was no need to reach for `unsafe` to
reproduce behavior.

## Assumptions / uncertainties
- `instring` is a NUL-terminated C string; the Rust port takes a
  NUL-terminated `&[u8]` and asserts it in debug.
- The phase-1/phase-2 look-ahead divergence was derived purely from the
  branch structure (`0x13bf98`→`0x13bfaa`→`0x13bfb1` and the
  `0x13bfe1`/`0x13bf69` targets); it is the trickiest part of reading the
  assembly and is reproduced branch-for-branch. Register preservation (`RBX`
  holds `instring` across phase 1 so phase 2 restarts from the string head;
  `RDI`=pool is untouched before the `apr_palloc` call) was confirmed from
  the listing.
- Ghidra's auto-analysis named the function from the exported dynamic symbol
  table. A separate load of the Debian `apache2-dbg` DWARF was **not**
  performed (no supported MCP operation to attach external debug info to an
  already-imported program was available); it was unnecessary for precise
  identification because the target is an exported public API symbol.
