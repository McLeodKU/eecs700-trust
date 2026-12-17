# Translation notes — `ap_strcmp_match` (Apache httpd 2.4.9, Q2 Case 2)

## Approach
Direct binary → Rust recompilation. The function was read entirely through
machine-level views; no decompiler output (no `decompile_function` / pseudo-C)
was used or produced. Control/data flow was reconstructed by hand from the
x86-64 disassembly, then written as idiomatic Rust.

## Ghidra MCP views used
- `import_file` + `analysis_status` + `get_metadata` — load/identify the program.
- `find_functions` — located `ap_strcmp_match` at `0x001397e0` (exported name
  present in the symbol table; offset matches the locator 0x397e0).
- `disassemble_function` — the only view of the body (saved verbatim to
  `../ghidra/disassembly.asm`).
No decompiler, no `run_script_inline`, no C stepping-stone.

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x001397e0`.
- **Closure size: 1.** The sole callee is the function itself (`CALL 0x001397e0`
  in the `*` branch — recursion). There are no other application-defined
  callees, no imported library calls, no referenced globals, and no structs:
  the two operands are plain `const char *` NUL-terminated strings. Nothing else
  needed to be recompiled.

## Signature recovered from assembly
`AP_DECLARE(int) ap_strcmp_match(const char *str, const char *expected)`
- x86-64 SysV: `RDI = str`, `RSI = expected` (entry reads `[RSI]` then `[RDI]`).
- Return in `EAX`: `0` match, `1` mismatch, `-1` (`0xffffffff`) str exhausted.

## How key quantities were recovered
- **Integer widths/signedness:** bytes are read with `MOVZX` (zero-extended
  `u8`); comparisons are on the low byte (`AL`/`CL`/`DL`). The pattern index is
  held in `R8D` (32-bit) and sign-extended with `MOVSXD` before pointer math
  (`LEA [RSI + R8 + 1]`), i.e. a signed index used as an offset — modeled as a
  `usize` index in Rust. Return constants: `0x1`, `0xffffffff` (= `-1` as i32),
  and `SETNZ` producing 0/1.
- **No fixed buffers:** there are no stack buffers or allocation sizes — only
  byte-at-a-time dereferences `[RDI + i]` / `[RSI + i]` bounded solely by the
  NUL terminators (`TEST AL,AL` / `TEST CL,CL`). So "buffer size" = the C-string
  length; faithfully modeled as NUL-terminated `&[u8]`.
- **Loop bounds / control flow:** the main loop (`0x139808`) compares
  `expected[i]` vs `str[i]` with `'?'` (`0x3f`) as single-char wildcard and
  `'*'` (`0x2a`) triggering the star branch. The star branch (`0x139832`)
  collapses a run of `'*'` (`loop 0x139840`), returns `0` if the pattern then
  ends, otherwise walks `str` positions calling itself and returning the first
  recursive result that is `!= 1` (`CMP EAX,1` at `0x13988f`), else `-1`.
  End-of-pattern (`0x1398bb`) returns `str[i] != 0`.

## Memory-safety analysis
The original reads both operands with no length argument, relying entirely on
NUL terminators. If either argument is **not** NUL-terminated (or the pattern
drives the index past the terminator — which it does not for well-formed
inputs), the loads `[RDI + i]` / `[RSI + i]` walk off the end: an out-of-bounds
read (undefined behavior) in C.

**In the Rust port this defect is neutralized.** Both operands are `&[u8]`
accessed with ordinary bounds-checked slice indexing (`s[x]`, `expected[y]`,
`&s[x..]`, `&expected[y..]`). A missing terminator or any over-read produces a
deterministic `panic!` (index out of bounds) instead of reading adjacent
memory. For well-formed NUL-terminated inputs the observable return values are
identical to the binary (verified by the harness/tests).

- **Mechanism:** safe slice bounds checks → panic instead of OOB read.
- **`unsafe` blocks:** none. The behavior is fully expressible in safe Rust, so
  per the task constraints no `unsafe` was introduced to reproduce the C
  over-read.

## Stubs
None. The entire closure (just the recursive target) is implemented faithfully.
`main()` and the `#[cfg(test)]` module are a test harness only (clearly marked),
added so the slice builds as a runnable binary; they are not part of the
original function.

## Assumptions / uncertainties
- The `&[u8]` slices are assumed to include the trailing `0` byte, matching the
  C `const char *` contract. This is the Rust analogue of "the caller passes a
  valid C string."
- `str`/`expected` argument order (RDI/RSI) is taken directly from the entry
  block's load order and the standard SysV convention; unambiguous from the asm.
- No ambiguity was encountered reading the disassembly; the two index counters
  (`RDX`, `R8D`) stay equal on the non-`*` path and are represented as `x`/`y`.
