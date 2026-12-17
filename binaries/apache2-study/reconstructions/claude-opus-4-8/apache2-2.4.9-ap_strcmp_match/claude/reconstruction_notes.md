# Reconstruction notes — ap_strcmp_match (apache2 2.4.9-2)

## Target and closure
- **Target:** `ap_strcmp_match` @ VA `0x001397e0` (file offset `0x397e0`), recovered
  from the binary's exported dynamic symbol table.
- **Closure:** empty. Disassembly and decompilation show exactly one `CALL`, at
  `0x0013988a`, targeting `0x001397e0` — i.e. the function only recurses into
  itself. It references no application-defined callees, no global data, and no
  structs/types beyond `char *`. Standard-library headers are not even required
  for the function body. Therefore only the target function is reconstructed;
  nothing else is in scope.

## Reconstruction approach
Independent re-expression from the binary + Ghidra output, not a copy. The Ghidra
decompilation is a loop-rotated/indexed form (`lVar5`/`iVar7` advance in lockstep,
so both strings share one index). I verified that this collapses to the classic
parallel-index wildcard matcher and reconstructed that form, checking each branch
against the decompiler output and the disassembly:
- empty pattern -> `return (str[x] != 0)` (match iff subject also empty);
- `'*'` -> skip the run of `'*'`; if pattern then ends, `return 0`; else try to
  match the remainder at each remaining subject position via recursion;
- end-of-subject with non-`'*'` pattern char -> `return -1`;
- `'?'` matches any single non-NUL char; any other char must match exactly else
  `return 1`.

Return values preserved exactly: `0` match, `1` plain mismatch, `-1`
(`0xffffffff`) subject exhausted. Behavioral spot-checks agree (see
`validation/compilation.txt`).

## Stubs
None. The slice is complete and self-contained; the only non-binary code is an
`#ifdef HARNESS` `main()`, clearly marked and excluded from the library build.

## Memory-unsafe operation(s) and defect status
The function performs **no bounded-buffer writes** — there is no fixed-size stack
array, so there is no classic stack/heap overflow write site. The memory-safety
exposure is in two input-driven, bound-free behaviors:

1. **Bound-free string traversal.** Every access (`str[x]`, `expected[y]`,
   `&str[x]`, `&expected[y]`) is terminated only by caller-supplied NUL bytes;
   the function takes no lengths and performs no bounds checks. Correctness and
   in-bounds behavior depend entirely on both arguments being properly
   NUL-terminated.
2. **Unbounded recursion.** Each `'*'` in the pattern spawns one recursive call
   per remaining subject position, with no depth cap. Adversarial patterns drive
   recursion depth and fan-out as a function of input length, i.e. uncontrolled
   stack growth (and super-linear blow-up).

**Defect preserved: YES.** The reconstruction keeps plain pointer/array indexing
with no added bounds, retains genuine self-recursion with no depth limit, and
uses no fortified/`_chk` libc calls. The mechanism that makes the original
memory-unsafe is reproduced unchanged; no fix or neutralization was introduced.

## Assumptions, uncertainties, differences from Ghidra
- Return type recovered as `int` (Ghidra typed it `ulong`; all uses are
  `(int)`-compared against `1`/`0`/`0xffffffff`, so `int` is faithful and the
  three-way result is unchanged). Parameters typed `const char *` (read-only).
- `'?'` vs `'*'` precedence and the "skip run of `*`" scan starting one past the
  first `'*'` were confirmed against both decompiler output and raw disassembly.
- No new defects identified as introduced by reconstruction: the slice compiles
  clean under `-Wall -Wextra` on gcc 13.3 and clang 18.1 with no warnings, and
  logic matches the decompilation branch-for-branch.
- No external vulnerability data was consulted; this analysis is derived solely
  from the binary and Ghidra.
