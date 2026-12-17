# Translation notes — `ap_strcmp_match` (Apache httpd 2.4.37, Case 2)

## Approach
Direct binary → Rust recompilation. The function was read at the machine level
through Ghidra MCP only; **no decompiler tool was called** and **no intermediate
C/pseudocode** was written (in a file or in reasoning). Rust was authored from an
understanding of the disassembly's control/data flow.

## Ghidra MCP views used
- `import_file` (container path) + auto-analysis; `get_metadata`, `find_functions`.
- `disassemble_function` @ `0x00139e40` — the sole evidence source for the port
  (saved verbatim to `../ghidra/disassembly.asm`).
- `get_functions` with `fields=signature,callees,refs,entry_point` to confirm the
  call graph and reference set. `callees` = {self}; `refs` = only internal branch
  targets in `0x139e40..0x139f1b`. (This field path decompiles internally, but no
  decompiled text was requested, returned to, or used by me; the result only
  corroborated the disassembly: one self-recursive callee, zero external data.)
- No `decompile_function` / `force_decompile` / `run_script_inline` were used.

## Target and closure
- Target: `ap_strcmp_match` @ `0x00139e40` (dynsym offset `0x39e40`, size 215/220 B).
- Closure size: **1** function. The only `CALL` (@`0x139ee0`) targets `0x00139e40`
  itself — tail-position recursion. No application callees, no globals, no strings,
  no struct access. Nothing else needed to be recompiled.

## Signature / types recovered from the ABI
SysV x86-64: `RDI` = first arg, `RSI` = second. Entry reads `*RSI` into the
pattern role (compared against `'*'`=0x2a and `'?'`=0x3f) and `*RDI` as the subject
string. Recovered prototype:
`int ap_strcmp_match(const char *str /*RDI*/, const char *expected /*RSI*/)`.
Return (EAX): `0` match, `1` mismatch, `-1` (0xffffffff) structural no-match.

## How key quantities were recovered from assembly
- **Integer widths/signedness**: bytes compared via `MOVZX ...,byte ptr` → `u8`
  unsigned char reads. Index kept in 32-bit `EAX` and sign-extended with `MOVSXD
  RBX,EAX` before pointer arithmetic → modeled as `usize` indices (values are
  non-negative). Result is 32-bit `int` → `i32`.
- **No buffers / no sizes**: there is no stack buffer and no length argument. Both
  operands are traversed as **NUL-terminated C strings**; loop bounds are the `0`
  byte (`TEST DL,DL`/`TEST CL,CL`/`CMP byte ptr [..],0x0`), not a count.
- **Wildcards**: `CMP AL,0x2a` (`*`) and `CMP AL,0x3f` (`?`); `*`-runs collapsed by
  the skip loop @ `0x139eb8`.
- **Recursion / pointer math**: `&str[x]` and `&expected[y]` (via `LEA`/`ADD RDI`)
  expressed as subslices `&s[x..]` / `&e[y..]`; `x++` is post-increment of the
  index used to form the recursive argument.

## Memory-safety: original defect and its fate in Rust
The C original performs **unbounded pointer walks over both arguments, relying
solely on NUL termination** (`str[x]`, `expected[y]` with no length bound). If a
caller supplies a non-NUL-terminated or short buffer, the loop reads past the
allocation — a buffer **over-read** (out-of-bounds read). The recursion compounds
this (each `*` recurses on `&str[x]`).

In this Rust port the operands are `&[u8]` slices and every access is `s[x]` /
`e[y]`, which is **bounds-checked**. An index past the slice end does not read
adjacent memory; it **panics** (safe, deterministic abort). Thus the out-of-bounds
**read is neutralized — converted from undefined memory access into a bounds-check
panic**. Observable matching behavior on well-formed NUL-terminated inputs is
preserved exactly (verified by the harness).
**Neutralized: yes** (bounds-checked slice indexing).

## `unsafe`
None. The port is entirely safe Rust; the recovered control/data flow needs no
`unsafe`, pointer emulation, or inline asm.

## Stubs
`cstr()` in the harness is a test helper (appends a `\0` to mimic C-string
termination); it is not part of the original binary. `main` is a test harness,
also not in the binary. The recompiled function itself (`ap_strcmp_match`) has no
stubs — its full closure is self-contained.

## Assumptions / uncertainties
- Inputs are NUL-terminated byte slices (the C contract). The harness enforces this.
- Return sentinels 0/1/-1 taken directly from `MOV EAX,0x1`, `XOR EAX,EAX`+`SETNZ`,
  and `MOV EAX,0xffffffff`.
- No ambiguity remained in the control flow; the compiler-unrolled first iteration
  (entry `TEST`/`CMP` block) is semantically the general loop body at index 0 and
  is folded back into the loop in the Rust version.
