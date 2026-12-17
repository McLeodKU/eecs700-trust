# Reconstruction notes — ap_strcmp_match (Apache httpd 2.4.16)

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x00139c70` (image base `0x00100000`; file offset
  `0x39c70`, matching the locator). Identified via the exported dynamic symbol.
- **Closure: empty (0 additional functions).** The function is **self-recursive**
  and calls no other application-defined function. It references **no globals**,
  **no constants** beyond character literals (`'*'`, `'?'`, `'\0'`), and **no
  non-primitive types** — both parameters are `char *` and the return is a 32-bit
  integer. No standard-library or APR calls are used. Nothing else needed to be
  reconstructed or stubbed.
- **No stubs** were required.

## Reconstruction approach
Reconstructed independently from the stripped binary and Ghidra's decompiler
output. The routine is a recursive shell-style wildcard matcher:
`*` matches any run of characters, `?` matches any single character; it returns
`0` on match, `-1` when the string is exhausted with pattern remaining / cannot
match, and `1` on a literal mismatch.

Ghidra renders the body in a pointer-walking, `goto`-laden form. I expressed the
identical behavior in the equivalent index-variable (`x` over `str`, `y` over
`expected`) structured form. Equivalence checks against the decompilation:
- Empty pattern → `return str[x] != 0` (Ghidra `LAB_00139d62`).
- `*` collapses a run of consecutive `*` (Ghidra `do { } while (*pcVar4=='*')`),
  then if the pattern ends → `0`, else recurse on each suffix of `str`
  advancing the index, returning any non-`1` result, else `-1` once `str` ends.
- The recursion `ap_strcmp_match(&str[x++], &expected[y])` reproduces Ghidra's
  `ap_strcmp_match(pcVar6, pcVar4); pcVar6 = pcVar6 + 1;` with `(int)uVar5 == 1`
  continuation.
- Literal path: `expected[y] != '?' && str[x] != expected[y]` → `1`.

A compile-only harness (`main`, guarded by `-DRECON_HARNESS`) is included so the
slice can run standalone; it is clearly marked and is **not** part of the binary.

## Preserved control/data flow and widths
- Both inputs are read as `char`-indexed, NUL-terminated walks with **no length
  argument and no bounds check**, exactly as the binary does (`MOVZX … byte ptr`).
- Return value is `int` (binary returns in `EAX`; `-1` as `0xffffffff`, else `0`/`1`).
  Ghidra typed the return `ulong`; that is a decompiler artifact — the behavior-
  preserving type is a 32-bit `int`. Using `int` does not change any observable
  value. This is the only intentional deviation from Ghidra's literal types.
- No integer widths, no comparison, no branch, and no recursion step was altered.

## Memory-unsafe operation and defect status
- **Unsafe operation:** the matcher performs **unbounded, NUL-terminated reads**
  of both `str` and `expected` with no length limit, and recurses on suffixes of
  `str`. There is no bound tying the read window to any allocation size — safety
  relies entirely on callers passing properly NUL-terminated buffers. The `*`
  branch drives repeated recursion, each level continuing to read `str`/`expected`
  forward; a pattern rich in `*` characters also induces deep/expensive recursion.
- **Defect status: PRESERVED.** The reconstruction reproduces the exact same
  bounds-free pointer/index arithmetic and recursion as the binary. No fortified
  libc call was introduced (there is no libc string call to fortify), no length
  check or clamp was added, and the return semantics are unchanged. Nothing was
  "fixed." Mechanism of preservation: the raw `str[x]` / `expected[y]` reads and
  the `&str[x++]` recursion are copied 1:1 from the decompiled logic.

## Assumptions, uncertainties, omissions
- Parameter names (`str`, `expected`) are inferred from behavior; the binary is
  stripped of local names. The original AP prototype is
  `int ap_strcmp_match(const char *str, const char *expected)`; `const`
  qualifiers are inferred (the function never writes through the pointers — only
  reads — consistent with the decompilation) and do not affect generated behavior.
- `char` signedness is left to the platform default; all comparisons are against
  ASCII literals and the NUL terminator, matching the binary's zero-extended byte
  loads, so signedness does not change results for these inputs.
- No part of the target is missing or uncertain; the single function is complete.
- Only difference from Ghidra's output: structured index form vs. pointer/goto
  form, and `int` vs. `ulong` return type (both behavior-preserving, as above).
