# Reconstruction notes — apache2 2.4.23 `ap_strcmp_match`

## Target
- Function: `ap_strcmp_match`
- Address: `0x00135e50` (image base `0x100000`; dynamic-symbol offset `0x35e50`), size 219 bytes.
- Recovered from the binary's own symbol table (exported `ap_*` symbol); name matched the locator exactly.

## Approach
Decompiled the target with Ghidra MCP and reconstructed an independent, compilable C
version from the binary + decompiler output. The function is a glob-style string
matcher: `param_1` = subject string (`str`), `param_2` = pattern (`expected`),
with `*` = any sequence (incl. empty) and `?` = any single character. Return values:
`-1` subject exhausted against a non-`*` pattern, `0` full match, `1` char mismatch.

The goto-based shape of Ghidra's output was preserved in the reconstruction so that
equivalence with the decompilation can be audited line-for-line. Nothing was
simplified away or re-derived from an external source.

## Closure
- **Only the target itself.** The sole callee is `ap_strcmp_match` (direct
  recursion). There are no application-defined callees, no referenced globals, and
  no struct/type dependencies — all `refs` reported by Ghidra fall inside the
  function body (`0x135e50`–`0x135f34`). Inputs are plain NUL-terminated `char *`
  C strings. No standard-library or APR calls are made.
- No stubs were required. The optional `main` harness (guarded by
  `-DRECON_HARNESS`) is clearly marked and is not part of the reconstructed
  function; it only exists to link and smoke-test the slice.

## Integer width / return type
Ghidra renders the return as `ulong` with sentinel `0xffffffff`. The function's own
test `(int)uVar4 == 1` and the widened `0xffffffff` show the real value is a 32-bit
signed `int` returning `-1/0/1`. The reconstruction uses `int` with `-1`, which is
the faithful native behavior; this is a decompiler widening artifact, not a semantic
change.

## Memory-unsafe behavior — PRESERVED
The function performs **unbounded, bounds-check-free reads of both input strings**
driven purely by NUL termination, plus **unbounded recursion**:
- Subject/pattern are indexed (`param_1[lVar2]`, `param_2[lVar2]`, `*pcVarN`) with no
  length argument and no upper bound; correctness relies entirely on a terminating
  `'\0'`. A non-terminated or attacker-shaped input is read past its end.
- On each `*`, the function recurses over every remaining suffix of the subject
  (`ap_strcmp_match(pcVar5, pcVar3)` in the `do/while (uVar4 == 1)` loop). Patterns
  with many `*` groups cause exponential/deep recursion over the subject length,
  i.e. unbounded stack growth proportional to input.

The reconstruction **preserves these exactly**: same indexing, same lack of bounds
checks, same recursion structure and termination conditions, same char signedness.
No bound was added, no `*_s`/fortified/`strn*` call was substituted, and the defect
was not neutralized. The slice compiles clean under `-Wall -Wextra` on gcc 13 and
clang 18 with no changes to behavior.

## Assumptions / uncertainties
- Parameter names (`str`/`expected`) and return-code meanings are inferred from the
  control flow; the binary carries no parameter names. Logic does not depend on these
  labels.
- `char` is treated as signed (x86-64 default), matching the binary's byte compares.
- No differences from Ghidra's decompilation other than: `int` vs `ulong` return
  (justified above), `-1` written in place of `0xffffffff`, and renamed labels. The
  algorithm is otherwise a 1:1 transcription.
