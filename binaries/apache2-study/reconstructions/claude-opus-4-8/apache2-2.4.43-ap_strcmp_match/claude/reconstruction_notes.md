# Reconstruction notes — apache2-2.4.43-ap_strcmp_match

## Target
`ap_strcmp_match` @ `0x0013a060` (file offset `0x3a060`, image base `0x100000`),
an exported dynamic symbol in `usr/sbin/apache2`. It is a recursive wildcard
string matcher: it compares a string against an expression using `*` (match any
run of characters) and `?` (match any single character).

## Approach
Worked only from the apache2 binary and Ghidra 7.0.0's decompiler output. I read
the decompiled C and the disassembly, confirmed the function's callees/xrefs and
data references through the MCP server, then wrote an independent C version that
preserves the binary's control flow, data flow, comparisons, index arithmetic
and return values. Variables were renamed for readability; logic was not altered.

## Closure (why it is empty)
`ap_strcmp_match`'s only callee is **itself** (self-recursion for the `*` case).
Ghidra's callee/caller lists and the reference list show:
- no application-defined helper functions,
- no libc/APR calls (it uses hand-written byte loops, not `strcmp`/`strchr`/etc.),
- no referenced globals, constants, structs, or typedefs (all data references are
  code addresses inside the function body).

So the minimal compilable slice is the single function. No stubs were required.

## Signature inference
The binary passes `string` in RDI and `expression` in RSI and returns a 32-bit
value in EAX taking the values `0` (match), `1` (no match at this position), and
`0xffffffff`/`-1` (string ended with pattern unsatisfiable). Ghidra widened the
return to `ulong`, but every live return value is a 32-bit int and every use
masks to `int` (`(int)uVar3`), so the faithful prototype is
`int ap_strcmp_match(const char *str, const char *expected)`.

## Memory-unsafe behavior and whether the defect is preserved
**Status: PRESERVED.**
- Every read of `str` / `expected` is **unbounded** and relies solely on NUL
  termination — there is no length argument and no bounds check. Indices
  (`str[i]`, `expected[i]`) and pointer walks (`p1`/`p2`) advance with no upper
  limit, so a non-NUL-terminated argument is read out of bounds. The
  reconstruction keeps these raw accesses verbatim; no bound or guard was added.
- The `*` branch **recurses once per candidate suffix** of the string, with no
  depth/length limit (unbounded recursion).
- Because the function performs **no libc string calls at all**, there is nothing
  for `_FORTIFY_SOURCE` to harden; compiling with `-D_FORTIFY_SOURCE=2` changes
  nothing. The reconstruction therefore neither neutralizes nor fortifies the
  behavior — it reproduces it exactly.

## Faithful detail preserved from Ghidra: truncating `(int)` casts
The accumulated index is a `long` (`lVar4`), but in the `*` branch the binary
re-derives pointers using a 32-bit-truncated copy of it:
`param_2 + (long)(int)lVar4 + 1`, `param_1[(int)lVar4]`, `param_1 + (int)lVar4`
(disassembly: `MOVSXD RBX, EAX`). I kept the `(int)` casts so the slice matches
the binary, including its behavior on indices ≥ 2^31 (an edge case, not the
primary defect).

## Assumptions / uncertainties / differences from Ghidra
- The empty-expression path returns `(ulong)(*param_1 != '\0')`; I render it as
  `return (*str != '\0');` (0 if both empty, else 1) — identical values.
- Arguments typed `const char *` (read-only); the binary never writes through
  them. This is a typing choice only; it does not change code generation.
- No functional differences from Ghidra's decompilation are known. The only
  deliberate departures are cosmetic (names, `for(;;)` vs `while(true)`, `int`
  return type vs `ulong`), all behavior-preserving.
- Debian dbgsym for this binary is present (build-id `89a63d47...4572359`) but
  was **not** loaded as DWARF into the Ghidra program; the exported dynamic
  symbol already named the target precisely and the slice needs no DWARF types.
