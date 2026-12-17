# Reconstruction notes — ap_strcmp_match (apache2 2.4.29)

## Approach
Worked only from the Apache binary and Ghidra's decompiler/disassembly for
`ap_strcmp_match` @ `001387a0` (image base `00100000`; file offset `0x387a0`,
matching the given locator). The function was identified by the symbol present
in the binary (dynamic export table), which matches the locator exactly. I
reconstructed the recovered control flow branch-for-branch into independent,
idiomatic C rather than copying Ghidra's goto-laden output, then verified the
C's branch structure against both the decompilation and the raw disassembly.

## Closure included (and why)
- **`ap_strcmp_match` (target)** — the only function in the slice. Its sole
  callee is **itself** (recursive; `CALL 0x001387a0` at `00138841`). It
  references no application-defined helpers, no structs, and no globals/constants
  (all `refs` are intra-function code labels). So the minimal coherent,
  compilable closure is the single function. No standard-library or APR calls are
  used, so no external headers are needed.

## Stubs
None. The closure is complete. A `main` harness is included but guarded by
`#ifdef RECON_HARNESS` and is clearly marked as not part of the reconstructed
logic; it exists only so the slice can be linked/run for validation.

## Recovered semantics
Wildcard matcher: `expected` is a pattern with `*` (matches any run, including
empty) and `?` (matches exactly one char). Returns `0` = match, `1` = plain
mismatch, `-1` (`0xffffffff` truncated to int) = pattern cannot be satisfied
because `str` is exhausted. The `*` case collapses consecutive `*`, returns `0`
immediately for a trailing `*`, and otherwise recurses across successive `str`
offsets, continuing while a sub-match returns `1`.

## Memory-safety behavior — PRESERVED
- **Unsafe operation:** both `str` and `expected` are walked purely by NUL
  termination with **no length argument and no bound check** (`*pcVar6 == '\0'`
  / `str[x]` guards only). The matched position is tracked in a **32-bit signed
  `int` index** that is sign-extended for 64-bit addressing in the binary
  (`MOVSXD R8, EAX` at `001387d4`; Ghidra renders this as `lVar7 = (long)(int)lVar1`
  and `(int)uVar3`). For an input whose matched offset exceeds `INT_MAX`, this
  index overflows to a negative value and the subsequent `str[x]` / `expected[y]`
  dereference reads out of bounds at a sign-extended negative offset. Correctness
  therefore depends entirely on the caller supplying NUL-terminated strings
  shorter than 2 GiB.
- **Reconstruction keeps it intact:** indices remain `int` (not `size_t`/`long`),
  the pointer walk remains unbounded and NUL-driven, and no fortified libc call
  (`strncmp`, bounded loop, etc.) or added length check was introduced. The
  defect class — unbounded NUL-terminated indexing with a 32-bit signed index — is
  reproduced exactly, so **the defect is PRESERVED** (neither neutralized nor
  fixed).

## Assumptions / inferences
- Parameter types are inferred: Ghidra reported `undefined ap_strcmp_match(void)`
  (no DWARF prototype applied). From byte-level char loads (`MOVZX ... byte ptr`)
  and the comparisons against `'*'`/`'?'`, both parameters are `char *`
  (`const char *` in the reconstruction) and the return is a small int. The first
  parameter (`RDI`) is the candidate string; the second (`RSI`) is the pattern.
- Return type is modeled as `int`: the binary returns `0`, `1`, and
  `0xffffffff`; callers compare the result against `1` as a 32-bit value
  (`CMP EAX, 0x1`), so `int` is the faithful width.

## Uncertainties / differences from Ghidra output
- Ghidra types the return as `ulong` and yields `0xffffffff` for the
  cannot-satisfy case; the reconstruction uses `int` returning `-1`, which is the
  same 32-bit bit pattern the callers test. This is a presentation choice, not a
  behavioral change.
- Ghidra's structure uses explicit labels/gotos and a hoisted first-iteration
  compare; the reconstruction folds these into the natural `for` loop with
  identical branch outcomes (verified against the disassembly). No logic,
  buffer handling, index width, or signedness was changed.
