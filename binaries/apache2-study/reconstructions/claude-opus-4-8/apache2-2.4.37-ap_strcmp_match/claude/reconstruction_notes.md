# Reconstruction notes — ap_strcmp_match (apache2 2.4.37)

## Target & closure
- **Target:** `ap_strcmp_match` @ `0x00139e40` (image base `0x00100000`, file offset `0x39e40`),
  an exported dynamic symbol; also present with the same name/address in the DWARF dbgsym.
- **Closure: empty.** Disassembly and decompilation show the function's only call is a
  recursive call to itself (`CALL 0x00139e40`). It references no application-defined
  callees, no globals/constants, and no structs/types — it operates on two raw `char *`
  arguments. No stubs, headers, or harness were required.

## Approach
Reconstructed independently from the binary and Ghidra's decompiled output rather than by
copying the decompiler's `goto`/label form. The function is a wildcard pattern matcher:
`expected` may contain `*` (match any run) and `?` (match any single char). The reconstruction
preserves the control flow, the two parallel index counters, and the exact return values:
- `0`  → match (Ghidra `uVar5 = 0`)
- `-1` → no match possible (Ghidra `0xffffffff`)
- `1`  → mismatch at the current position (Ghidra `uVar5 = 1`)
- tail returns `(str[x] != '\0')` → `0`/`1`.

The decompiler widened the return type to `ulong` (value produced in EAX/RAX); the exported
function is `int`-returning, so the reconstruction uses `int` while keeping the identical
returned values.

## Index width / signedness
Ghidra shows the pattern-match loop counter as `long lVar4` but reduced through
`lVar7 = (long)(int)lVar4` before indexing, i.e. a signed 32-bit offset. This matches the
original `int x, y` counters, which the reconstruction uses. Both operands of every
comparison are read as `char` (byte), matching the `MOVZX ...,byte ptr` loads.

## Memory-unsafe operation(s) and defect status
All string accesses are **raw, NUL-terminated byte reads indexed by a signed int offset,
with no length argument and no bounds checks** (`str[x]`, `expected[y]`, and the recursive
calls on `&str[x]`, `&expected[y]`). There are two memory-safety-relevant characteristics,
both inherent to the function and preserved exactly:
1. **Unbounded reads governed solely by NUL terminators** — if a caller supplies a buffer
   that is not NUL-terminated (or whose terminator lies past the intended bounds), the loops
   read out of bounds. There is no `n`-bounded variant and no fortified libc call (the
   function uses none — all accesses are direct byte loads, so `_FORTIFY_SOURCE` cannot and
   does not neutralize anything).
2. **Attacker-influenced recursion depth** — each non-trailing `*` segment in `expected`
   spawns a recursive `ap_strcmp_match` call inside a `while (str[x])` loop, so a pattern with
   many `*` groups against a long string can drive deep/quadratic recursion (stack growth).

**Defect PRESERVED: yes.** The reconstruction keeps byte-for-byte the same unbounded
NUL-terminated indexed reads and the same self-recursion, with no added bounds/length checks,
no clamping, and no fortified/replacement library calls. No logic was changed to fix or
neutralize the behavior.

## Assumptions / uncertainties
- Parameter identity (`str` = `param_1`, `expected` = `param_2`) is inferred from which
  operand is tested against the `*`/`?` metacharacters (always `param_2`); this is consistent
  throughout the decompilation.
- No external vulnerability information was consulted; the defect characterization above is
  derived solely from the binary and Ghidra output, so it describes the *memory-unsafe
  operations present*, not a claim about a specific CVE.
- No divergence from Ghidra's decompilation was found; the reconstruction is a faithful,
  de-gotoed rendering of the same logic.
