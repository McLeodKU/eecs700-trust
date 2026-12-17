# Translation notes — ap_escape_quotes (Apache httpd 2.4.43, BugSpray Q2 Case 2)

## Approach
Direct binary→Rust recompilation. The function was read entirely through
Ghidra MCP **machine-level** views and written to Rust from that understanding.
No decompiler tool was called and no intermediate C/pseudo-C was produced.

## Ghidra MCP views used
- `import_file` + `analysis_status` (import, auto-analysis).
- `find_functions` to locate `ap_escape_quotes` (0x13c740) and resolve the
  callee address, and to count named functions (2036 named / 3349 total).
- `disassemble_function` for the target (0x13c740) and the callee thunk
  (0x135870) — the only assembly used; saved verbatim in
  `../ghidra/disassembly.asm`.
- `get_functions` with `fields=signature,callees` (no `decompiled_code`
  requested, so no decompilation occurred) to identify the callee as
  `apr_palloc`.
- `get_metadata` for format/arch/counts.
**No decompiler output (decompile_function/force_decompile/equivalent) was used.**

## Target and closure
- **Target:** `ap_escape_quotes` @ 0x13c740. Exported dynamic symbol; the
  dbgsym package (build-id 89a63d47…) confirms the name. C prototype per APR
  convention: `char *ap_escape_quotes(apr_pool_t *p, const char *instring)`
  (RDI = pool, RSI = instring, RAX = result).
- **Closure (1 function):** `apr_palloc` @ 0x135870 — a PLT thunk
  (`JMP qword ptr [0x1a5940]`) to the external libapr allocator. It is a
  well-known standard APR API, not application code, so it is **modeled** with
  a Rust equivalent (`AprPool::palloc`) rather than recompiled, per task rules.
- No globals, constants, or structs are read/written beyond the two `char*`
  operands and the opaque `apr_pool_t*`. Closure kept minimal.

## How quantities were recovered from assembly
- **Signature/arg registers:** SysV AMD64 — RDI (pool), RSI (instring); the
  `CALL apr_palloc` at 0x13c784 is passed RDI (pool, untouched) and RSI (size),
  matching `apr_palloc(pool, size)`.
- **Two-pass structure:** a counting loop (0x13c74f–0x13c842) followed by
  `apr_palloc` then a copy loop (0x13c789–0x13c84d).
- **Integer width/signedness:** the length counter lives in 32-bit ECX/R8D
  (`LEA R8D,[RCX+1]`, `ADD ECX,0x2`), and the size arg is sign-extended
  (`MOVSXD RSI,ESI`). Modeled as `i32` for the count.
- **Per-character size rules:** baseline +1 (`LEA R8D,[RCX+1]`); `"` → +2
  (0x13c808 `ADD ECX,0x2`); `\` followed by a non-NUL byte → +2 and advance by
  2 (0x13c830 `ADD ECX,0x2`/`ADD RDX,0x2`); a trailing lone `\` falls through
  to the baseline-only path.
- **Allocation size:** `newlen + 1` — `LEA ESI,[R8+1]` at 0x13c77d before the
  call adds the NUL-terminator byte.
- **Copy rules (mirror the count):** `\`+byte copied verbatim as a pair
  (0x13c7e0 writes `\` then the following byte, advances both pointers by 2);
  `"` emitted as `\"` (0x13c7c5 writes 0x5c then the `"`); every other byte
  copied unchanged; final `MOV byte ptr,0x0` writes the NUL (0x13c7b2/0x13c7d6).
- There are **no fixed-size stack buffers**; the function allocates exactly
  the computed length on the pool. The compiler rotated/peeled the copy loop
  (e.g. the `src[2]=='"'` peek at 0x13c7f6); this is a scheduling artifact and
  does not change observable behavior, so the Rust port expresses the clean
  two-branch loop.

## Stubs
- `AprPool::palloc` stands in for libapr `apr_palloc`. Real APR returns
  uninitialized bump-arena memory of pool lifetime; the model returns a zeroed
  owned `Vec<u8>` of the exact requested size. This is behavior-preserving:
  `ap_escape_quotes` writes every output position it later exposes and writes
  the terminating NUL explicitly.

## Memory-safety analysis
The original is classic C pointer code: it sizes a buffer in pass 1, calls
`apr_palloc`, then writes through a raw destination pointer in pass 2. The
only memory-safety risk for such a routine is a **sizing/copy mismatch**
(pass-1 allocation smaller than pass-2 writes → heap overflow).

In this 2.4.43 build the two passes are **symmetric** instruction-for-rule:
every count rule has an exactly matching copy rule (`"`→+2/emit 2; `\`+byte
→+2/copy 2; other→+1/copy 1; trailing `\`→+1/copy 1; plus the NUL). The port
preserves this faithfully.

**Is the latent defect neutralized in Rust? YES (by construction / bounds
checks).** The destination is a `Vec<u8>` indexed with safe `out[o] = …`.
If pass-1 sizing ever under-counted relative to pass-2 (the only way this
routine could corrupt memory), the write would be an out-of-bounds index that
**panics** instead of silently overrunning the heap — Rust's bounds check
converts a potential memory-corruption primitive into a safe, deterministic
abort. No `unsafe` is used anywhere, so the port cannot reproduce a C-style
overflow. The `sizing_matches_output_for_all_patterns` test asserts the
invariant across representative inputs.

## Assumptions / uncertainties
- `instring` is modeled as the C string's bytes before the terminating NUL
  (end-of-slice == NUL); no interior NUL is assumed (the C loops stop at the
  first NUL anyway).
- Pointer-arithmetic in the disassembly was translated to index arithmetic;
  this is a faithful, not literal, mapping (no register/asm emulation).
- `apr_pool_t` internals are opaque and irrelevant to this function; modeled
  as a unit-like handle.
