# Translation notes — `ap_escape_quotes` (Apache httpd 2.4.29, BugSpray Q2 Case 1)

## Target and closure
- **Target:** `ap_escape_quotes` @ `0013ae90` (file offset `0x3ae90`), located via the
  binary's dynamic symbol table (exported symbol). Recovered signature:
  `char *ap_escape_quotes(apr_pool_t *p, const char *instring)` — the decompiler
  rendered it as `void ap_escape_quotes(undefined8 param_1, char *param_2)`, but the
  body returns the `apr_palloc`'d buffer, so the real return type is `char *`.
- **Closure (1 function):** `apr_palloc` @ `00134260`. This is a 6-byte PLT thunk to
  the external APR library (`libapr1`), not application-defined code, so there is no
  Apache logic to translate. It is modeled with a Rust equivalent (`fn apr_palloc`)
  that returns a zero-initialized buffer of the requested size. No other functions are
  called; no application globals or structs are read/written beyond the input string
  and the `apr_pool_t` handle (opaque here).

## Translation approach
A direct, two-pass port that mirrors the decompiled control flow 1:1:
1. **Pass 1 (sizing):** reproduces the decompiler's `iVar4`/`iVar7` loop. Empty input
   allocates exactly 1 byte (`lVar8 = 1`); otherwise the accumulated count plus one
   (`(long)(iVar7 + 1)`) is the allocation size.
2. **`apr_palloc`:** allocates that many bytes.
3. **Pass 2 (copy):** reproduces the decompiled copy loop, including the `LAB_0013af2b`
   / `LAB_0013af86` gotos, restructured into equivalent `if`/`else` branches (verified
   by hand-tracing the goto edges). It inserts a `\` before each `"` and copies `\x`
   escape pairs through literally.

The C string is modeled as a NUL-terminated `&[u8]`; the function returns the
pool buffer (also NUL-terminated), matching the original `char *` result. A tiny
`escape_str` helper and `main`/tests are harness-only and marked as such.

## How key quantities were recovered
- **Buffer size:** from pass 1 exactly — per input char: `+1` normally, `+2` for `"`
  and for a non-terminal `\x` pair (which also advances the read cursor by 2); a
  trailing `\` breaks the loop; final size is `count + 1` (NUL), or `1` for empty input.
  The Rust buffer is allocated with exactly this many bytes (`vec![0u8; len]`).
- **Integer widths/signedness:** the size counters are 32-bit `int` in the binary
  (`iVar4`, `iVar7`); preserved as `i32`. The final size is widened to `long`
  (`lVar8`); modeled by casting to `usize` for allocation. Characters are compared
  only against ASCII `"`, `\`, `\0`, so `char` signedness is irrelevant; input bytes
  are `u8`.
- **Loop bounds:** no numeric bounds — both loops are driven by the NUL terminator and
  the escape logic, reproduced verbatim.

## Memory-unsafe operation and its fate in Rust
- **Original defect class:** `ap_escape_quotes` sizes its output buffer in one pass and
  then fills it in a second, independent pass. The copy pass performs **unchecked
  stores** into the `apr_palloc`'d buffer (`*pcVar3 = ...`, `pcVar3[1] = ...`). If the
  two passes ever disagree on the required length for some input, the copy pass writes
  past the end of the allocation — a heap buffer overflow. (This matches the known
  historical memory-safety issue in this function; per the experiment constraints the
  specific CVE was not looked up.)
- **In the Rust port:** the output buffer is a `Vec<u8>` of exactly the pass-1 size, and
  **every** output store (`out[out_idx]`, `out[out_idx + 1]`) uses bounds-checked
  indexing. If pass 1 under-sizes the buffer for any input, the offending store panics
  (`index out of bounds`) instead of corrupting adjacent heap memory. The defect is
  therefore **neutralized**: converted from a silent out-of-bounds write into a safe,
  deterministic panic. No `unsafe` is used anywhere in the port.

## `unsafe` blocks
None. The entire port is safe Rust.

## Stubs / modeling choices
- `apr_palloc` is modeled (the real symbol is an external library thunk). The model
  returns an owned `Vec<u8>`; real APR returns memory with the *pool's* lifetime that is
  never individually freed. This difference is not observable in the produced bytes,
  which is what Q2 cares about. `Pool` keeps a running `bytes_allocated` counter purely
  for inspection.
- Real APR memory is not guaranteed zeroed; the model zeroes it. Irrelevant because the
  function never reads an output byte before writing it.

## Assumptions, uncertainties, differences from the decompilation
- **Assumption:** `instring` is NUL-terminated (a valid C string), exactly as the
  original requires; `in[idx+1]`/`in[idx+2]` reads stay in-bounds for the same reason
  they do in C (they are only reached when the preceding byte is non-NUL).
- **Difference:** the decompiler's goto-based copy loop was re-expressed as structured
  `if`/`else`; behavior was confirmed equivalent by tracing each goto edge
  (`\x"` → `\x\"`, bare `"` → `\"`, trailing `\` copied verbatim, `\x` pair passed
  through). Unit tests cover these cases.
- **Difference:** the recovered return type (`char *`) was restored from the body;
  Ghidra printed `void` / `undefined8` for the opaque pool pointer.
- No program logic was changed to "fix" the defect; the neutralization is a natural
  consequence of safe Rust indexing.
