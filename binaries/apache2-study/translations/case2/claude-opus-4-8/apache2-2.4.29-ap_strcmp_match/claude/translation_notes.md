# Translation notes — `ap_strcmp_match` (apache2 2.4.29, amd64, Case 2)

## Approach
Direct binary → Rust recompilation. The target was read purely through
GhidraMCP machine-level views and translated straight to Rust from an
understanding of the assembly. **No Ghidra decompiler output was used, and no
intermediate C/pseudocode reconstruction was written** (neither in a file nor as
a reasoning artifact).

GhidraMCP views used:
- `disassemble_function` — the x86-64 instruction listing (saved verbatim to
  `../ghidra/disassembly.asm`); this is the sole basis for the logic.
- `find_functions` — to locate the exported symbol and confirm its address.
- `get_metadata`, `get_function_count` — program facts.
No `decompile_function` / `force_decompile` / equivalent was called.

## Target and closure
- Target: `ap_strcmp_match` @ `0x001387a0` (image base `0x100000` + file offset
  `0x387a0`; matches the dynamic-symbol-table locator).
- Closure: **just the target itself.** The only `CALL` in the body is
  `0x138841 CALL 0x001387a0` — a recursive self-call. The function references no
  globals, strings, data items or other application functions, and uses no
  imported library routines. So the minimal closure is the single function; no
  stubs were needed.

## Recovered prototype (from the SysV AMD64 ABI + instruction behavior)
```
int ap_strcmp_match(const char *str /*RDI*/, const char *expected /*RSI*/);
```
- `expected` (RSI) is the pattern: `*` (`0x2a`) and `?` (`0x3f`) are wildcards —
  they are tested only against bytes loaded from RSI.
- `str` (RDI) is the candidate.
- Return (EAX): `0` = match, `1` = mismatch, `-1` = `str` ended while a required
  (non-`*`) pattern character remained.

## How quantities were recovered from assembly
- **Integer widths / signedness:** characters are read with `MOVZX` (zero-extended
  bytes → unsigned `u8` compares); the loop index is a 32-bit `EAX` extended to 64
  bits with `MOVSXD R8,EAX` before being used as a pointer displacement → modeled
  as `usize`. Return value is a 32-bit `int` (`MOV EAX,1` / `MOV EAX,0xffffffff` /
  `SETNZ AL`) → `i32`.
- **No fixed-size buffers:** there is no stack buffer and no allocation size. Both
  operands are pointer-walked byte-by-byte (`byte ptr [RSI]`,
  `byte ptr [RDI+RAX*1]`) and terminated by the NUL byte — classic C
  NUL-terminated strings. The only stack use is `PUSH RBP/RBX` + `SUB RSP,8`
  (callee-saved regs + alignment) in the star branch.
- **Loop bounds:** the linear scan advances the index only while both bytes are
  non-NUL and either equal or the pattern byte is `?`. The star branch collapses a
  run of consecutive `*` (`CMP DL,0x2a; JZ` at `0x138823`), then tries the
  remaining pattern at each successive position of `str`, recursing.
- **Control flow:** reproduced block-for-block — see the inline `0x…` address
  comments in `src/main.rs`. Branch targets `0x138858` (pattern end),
  `0x138860`/`0x138870` (return -1), `0x1387f5` (return 1), `0x13880d` (star body),
  `0x138877`/`0x138800` (star/str-empty entries) all map to named Rust arms.

## Behavior mapping (verified by harness)
`0` match, `1` mismatch, `-1` str-too-short. Representative cases
(`str`,`expected`→result): `("abc","a?c")→0`, `("abc","*c")→0`,
`("abc","*d")→-1`, `("ab","abc")→-1`, `("abc","ab")→1`, `("abc","a**c")→0`.
All 15 harness cases and the `#[test]` pass.

## Memory-safety operation(s) and disposition
The original performs **unchecked raw-pointer byte reads** on two
caller-supplied C strings with no length parameter
(`MOVZX …,byte ptr [RSI]`, `…[RDI+RAX*1]`, `CMP byte ptr [RBX],0x0`). Safety
depends entirely on the caller providing NUL-terminated input; a non-terminated
or mis-sized argument would cause an **out-of-bounds over-read** walking past the
intended buffer. This is the memory-unsafe behavior of interest.

Disposition in the Rust port: **neutralized (yes).** Each C string is modeled as
a `&[u8]` that includes its terminating NUL (as from `CStr::to_bytes_with_nul`),
and every byte access is ordinary bounds-checked slice indexing. The algorithm
tests for the `0` byte before advancing on every path, so indices never move past
the terminator and all indexing is in-bounds by construction; were a caller to
supply a slice with no `0` byte, the index walk would hit the slice end and Rust
would **panic (safe, defined abort) instead of reading adjacent memory**. The
over-read is therefore converted from undefined behavior into either an
impossible-by-construction case or a controlled panic.

Secondary note: the function is recursive on `*` (self-call at `0x138841`), so a
pathological pattern can drive deep recursion. The Rust port preserves this
recursion faithfully; in Rust a stack overflow is a safe abort rather than
undefined behavior, but the logic (and recursion depth) is unchanged — this is
not altered or "fixed."

## `unsafe`
None. No `unsafe` block was required: the recovered control/data flow is fully
expressible with safe slice indexing, so none was introduced.

## Assumptions / uncertainties
- Argument roles (`str` = RDI, `expected` = RSI) are inferred from which operand
  the wildcard comparisons (`0x2a`/`0x3f`) are applied to; this is unambiguous in
  the disassembly.
- The public name `ap_strcmp_match` comes from the binary's dynamic symbol table
  (exported symbol); no external source or CVE information was consulted.
- Observable behavior is defined here as the `(str, expected) → {0,1,-1}` mapping
  plus the pointer-read discipline; the harness confirms the mapping. Exact
  register-level side effects (which are not observable through the C ABI) were
  intentionally not emulated.
