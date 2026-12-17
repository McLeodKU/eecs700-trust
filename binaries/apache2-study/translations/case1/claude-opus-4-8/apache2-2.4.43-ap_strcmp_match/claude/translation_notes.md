# Translation notes — `ap_strcmp_match` (Apache httpd 2.4.43, Case 1)

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x3a060` (Ghidra address `0013a060`), an exported
  dynamic symbol. Recovered signature: `ulong ap_strcmp_match(char *param_1, char *param_2)`
  (candidate string, expected pattern).
- **Closure:** none beyond the target itself. The function's only callee is
  `ap_strcmp_match` (direct recursion). It references no application-defined
  functions, no structs/types, and no globals/constants. The full slice is this
  one function, so no stubs were needed.

## What the function does
A glob-style string matcher. `expected` may contain the wildcards `*` (matches any
run, including empty) and `?` (matches exactly one character). Return values
(preserved exactly):
- `0`  — match
- `1`  — mismatch at this recursion level
- `-1` — the candidate was exhausted before the pattern was satisfied

Ghidra typed the return as `ulong` and emitted the sentinel `0xffffffff`; that is
`-1` as a 32-bit `int`. Every use site reads it as `(int)uVar3`, and Apache's public
API is `AP_DECLARE(int)`, so the port returns `i32` with value `-1`. Observably
identical; the `ulong`/`0xffffffff` form is a Ghidra typing artifact (no DWARF types
applied).

## Translation approach
Faithful, structure-preserving port of the GhidraMCP decompilation, kept idiomatic:
- Control flow mirrors the decompiler output one-to-one. The `goto LAB_0013a088`
  target and the loop fall-through (both of which enter the `*` branch with
  `expected[i] == '*'`) are factored into one helper, `star_match`, so the two
  entry paths behave exactly as in the binary.
- C pointer arithmetic is expressed with slice indices and subslicing:
  `param_1 + k` / `param_2 + p` become `&str_[k..]` / `&expected[p..]`; the recursive
  call passes those subslices, matching the binary's recursion on advanced pointers.
- The `*`-run collapse (`do { pcVar2 = pcVar1; pcVar1++; } while (*pcVar2 == '*')`)
  becomes `let mut p = i + 1; while expected[p] == b'*' { p += 1; }`, which lands on
  the same first-non-`*` byte.

## How key quantities were recovered
- **Integer widths / signedness:** `char` comparisons are byte (`u8`) comparisons;
  the loop counter `lVar4` is a `long` index -> `usize`. The result is `i32` (see
  above). No buffers of fixed size exist in this function — it operates purely on
  caller-provided NUL-terminated strings, so there is no "N-byte buffer" to size.
- **Loop bounds:** none are numeric; both loops are driven solely by NUL terminators
  and wildcard logic, reproduced verbatim.
- **String model:** the original walks NUL-terminated C strings via raw pointers.
  Each argument is modelled as a `&[u8]` that **includes its trailing `0` byte** —
  exactly the bytes the C code is entitled to read (it does read the terminator,
  e.g. `param_2[lVar4]` landing on the NUL). A `cstr()` helper appends the NUL in
  the harness.

## Memory-safety analysis (the Q2 question)
- **Unsafe operation in the original:** every access (`*param_2`, `param_1[lVar4]`,
  `param_2[lVar4]`, `*pcVar2`, `pcVar1[1]`) is an unchecked pointer dereference that
  trusts a NUL terminator to exist within each argument's allocation. If a caller
  passes a non-NUL-terminated (or shorter-than-assumed) buffer, C reads out of
  bounds — an over-read / potential information disclosure. There is also a narrowing
  `(int)lVar4` cast used for the `*`-branch pointer offset, which could truncate on
  strings longer than 2 GiB.
- **What happens in the Rust port:** **neutralized (yes)** for the over-read class.
  All accesses go through bounds-checked slice indexing. Given well-formed
  (NUL-terminated) inputs, behavior is identical to the binary (verified by the
  harness). Given a malformed input that would make the C version run off the end,
  the Rust version performs a checked index that **panics (controlled abort)** instead
  of reading adjacent memory — the out-of-bounds read cannot occur. The `(int)`
  truncation is also removed: indices are `usize`, so no narrowing happens.
- **No `unsafe` is used.** The control/data flow does not require it; raw pointers
  were deliberately avoided so the safety guarantees are not opted out of. This is
  the intended demonstration for Q2: the port preserves observable behavior on valid
  inputs while removing the memory-unsafe dereference.

## Assumptions, uncertainties, differences from Ghidra output
- **Assumption:** callers supply NUL-terminated byte slices (the C contract). The
  harness enforces this via `cstr()`.
- **Difference:** `i32` return vs Ghidra's `ulong`/`0xffffffff`; `usize` indices vs a
  truncating `(int)` cast. Both are observably equivalent for in-range inputs and are
  documented above.
- **Behavioral divergence only off the happy path:** panic (Rust) vs silent OOB read
  (C) when an input is not properly terminated — this is the neutralization, not a
  logic change.
- Nothing in the slice was omitted; the translation is complete for the target and
  its (empty) non-recursive closure.
