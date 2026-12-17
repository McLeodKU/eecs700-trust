# Translation notes — `ap_strcmp_match` (Apache httpd 2.4.43, BugSpray Q2 Case 2)

## Approach
Direct, function-scoped recompilation from the machine-level view of the
production binary straight to idiomatic Rust. **No decompiler was used** — no
`decompile_function`/`force_decompile` call, and no intermediate C/pseudocode
was written anywhere (file or reasoning). The Rust was derived entirely from the
x86-64 disassembly, the exported symbol, and the SysV calling convention.

## Ghidra MCP views used
- `import_file` + `analysis_status` (auto-analysis of the ELF).
- `find_functions` to locate the target by name (from the dynamic symbol table).
- `get_metadata` for format/arch/base/function count.
- `disassemble_function` @ `0x0013a060` — the sole evidence for the body
  (saved verbatim to `ghidra/disassembly.asm`).
- Decompiler views: **none**.

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x0013a060` (image base `0x100000`;
  file offset `0x3a060`). Exported dynamic symbol; 4 xrefs.
- **Closure:** empty apart from the target itself. The only `CALL` in the body
  is `CALL 0x0013a060` — a recursive self-call. No other application functions,
  no global/data references, and no string references appear in the
  disassembly. Closure size (functions included) = 1.

## Prototype recovery
From the exported symbol name and SysV x86-64 ABI:
`int ap_strcmp_match(const char *str, const char *expected)` — `RDI` = `str`,
`RSI` = `expected` (the pattern), return value in `EAX`. Both parameters are
NUL-terminated C strings; the code only ever reads them, never writes.

## How quantities were recovered from assembly
- **Argument roles / widths:** `MOVZX EDX,[RSI]` and `MOVZX ECX,[RDI+RAX]` read
  single bytes → `char` operands; comparisons are 8-bit (`CMP DL,0x2a` = `'*'`,
  `CMP DL,0x3f` = `'?'`, `TEST DL,DL` = NUL test). Index kept in `EAX`/`RBX`
  (`MOVSXD RBX,EAX` sign-extends the loop index).
- **Return values:** three literal exits — `MOV EAX,0xffffffff` (`-1`),
  `MOV EAX,0x1` (`1`), and `XOR EAX,EAX`/`SETNZ AL` paths (`0` or `1`). Return
  type is a 32-bit `int`, modeled as Rust `i32`.
- **Control flow:** a single top-level scan where the `str` index and `expected`
  index advance in lockstep (`ADD RAX,1`, shared index) until a `'*'`; on `'*'`
  a run of stars is collapsed (`0x13a090` loop), and then a recursive-descent
  loop (`0x13a0ad`: `CALL`, `x++`, `if ret != 1 return ret`) tries each
  remaining suffix of `str`.
- **Buffer sizes:** none — the function allocates no stack buffers
  (`SUB RSP,0x8` is only alignment/spill for the two callee-saved pushes). All
  memory access is driven by the caller-supplied pointers and NUL terminators,
  so there is no fixed-size buffer to reproduce.

## Semantics
Case-sensitive wildcard match of pattern `expected` against `str`:
`*` = any run (incl. empty), `?` = exactly one char. Returns `0` = match,
`1` = literal/`?` mismatch, `-1` = `str` exhausted while pattern remains.
Confirmed by the demonstration harness and unit test.

## Memory-safety analysis
- **Original unsafe operation:** unbounded pointer reads (`str[x]`,
  `expected[y]`) that rely entirely on NUL termination. If a caller ever passed
  a non-NUL-terminated buffer, the C code would read past the allocation
  (out-of-bounds read); the recursion over `'*'` can also drive deep call
  nesting.
- **In the Rust port:** inputs are modeled as `&[u8]` slices that include the
  terminating NUL, and every access uses bounds-checked slice indexing (`s[x]`,
  `expected[y]`, and sub-slices `&s[x..]`, `&expected[y..]`). An index past the
  end — the exact situation that is an OOB read in C — instead triggers a Rust
  bounds-check panic (a controlled abort), not arbitrary memory disclosure.
- **Verdict:** the out-of-bounds-read defect is **neutralized** for free by safe
  Rust's bounds checks; well-formed NUL-terminated input behaves identically to
  the binary. (The algorithmic/recursion-depth behavior is preserved verbatim,
  as faithfulness requires; it was not "fixed".)

## `unsafe`
None. The behavior is fully expressible in safe Rust.

## Stubs
None. The closure is self-contained (self-recursive only).

## Assumptions, uncertainties, omissions
- Parameter names (`str`, `expected`) follow the well-known APR/httpd convention
  for this exported symbol; the disassembly fixes their roles (register
  mapping) but not their source-level names.
- Debian dbgsym for this build-id is present on disk; the target was identified
  precisely from the exported dynamic symbol, which is sufficient and
  unambiguous here. (See metadata for the debug-symbol status.)
- The `cstr` helper and `main`/test harness exist only to make the slice
  buildable and demonstrable; they are not part of the recompiled function.
- No ambiguity remained in reading the body: all 67 instructions map cleanly to
  the control/data flow described above.
