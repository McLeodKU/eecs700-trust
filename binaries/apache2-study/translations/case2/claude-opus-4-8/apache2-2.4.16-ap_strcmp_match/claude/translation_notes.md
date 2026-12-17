# Translation notes — apache2 2.4.16 `ap_strcmp_match` (Q2 Case 2)

## Approach
Read the target purely through Ghidra MCP machine-level views and wrote idiomatic
Rust directly from control/data-flow understanding of the x86-64 instructions. No
decompiler tool was called and no intermediate C text was written (in files or in
reasoning). The result is an independent Rust re-expression of the recovered
algorithm, not a transliteration of registers/instructions.

## Ghidra MCP views used
- `find_functions` — located `ap_strcmp_match` at `0x00139c70` (file offset 0x39c70
  with image base 0x100000), from the `.dynsym` export table.
- `get_functions` (fields: signature, entry_point, body_start/end, callees, callers,
  refs, **disassembly**) — instruction listing, call targets, and referenced
  addresses.
- `get_metadata` — format/arch/endianness/function count.
- No `decompile_function` / `force_decompile` / inline-script decompilation was used.

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x00139c70`, 245 bytes.
- **Closure:** the target function only. Its sole `CALL` target is its own entry
  (`0x00139c70`) — it is self-recursive. It calls no application-defined functions,
  references no globals/strings/structs, and imports no libc routines. `refs` are all
  internal code addresses (branch targets). Closure size = 1.

## ABI / signature recovered from assembly
- Prologue `PUSH RBP / PUSH RBX / SUB RSP,8`; three distinct epilogues returning in
  EAX. System V AMD64: `RDI` = arg1, `RSI` = arg2, `EAX` = `int` return.
- `MOVZX ECX,[RSI]` and `MOVZX EAX,[RDI]` read single bytes → both args are
  `const char *`. Recovered prototype:
  `int ap_strcmp_match(const char *str /*RDI*/, const char *expected /*RSI*/)`.
- Return values (observed at the RET sites):
  - `MOV EAX,0xffffffff; RET` → **-1** (str exhausted vs. non-`*` pattern; `*`-suffix
    could not consume remaining str).
  - `XOR EAX,EAX` paths / `0` → **0** (match; trailing `*`; or `str[x]==0` at end).
  - `MOV EAX,1; RET` and the `SETNZ`/`str[x]!=0` tail → **1** (char mismatch, or
    `str[x] != '\0'` at normal end of pattern).

## Key quantities recovered from the disassembly
- **Character literals:** `CMP CL,0x2a` = `'*'`, `CMP CL,0x3f` = `'?'`. NUL tests via
  `TEST reg,reg` on the zero-extended bytes.
- **Integer widths/signedness:** indices held in 32-bit `EAX`/`R8D` and widened with
  `MOVSXD`/`CDQE` (`movslq`) before being used as pointer displacements → the C index
  is a **signed `int`** extended to 64-bit for addressing. Chars are read with `MOVZX`
  → **unsigned 8-bit** compares. Modeled in Rust as `usize` indices over `u8` slices;
  values never go negative on well-formed (NUL-terminated) input, so signedness is
  observationally identical.
- **Single merged index:** the source keeps `x` and `y` equal (`for (x=0,y=0; ...;
  ++x,++y)`), so the compiler uses one counter (`R8`/`EAX` in the match loop, `RDX`
  for the star base, with `RBX=&str[x]`, `RBP=&expected[y']`). Kept as two lock-step
  variables in Rust for readability.
- **No buffers:** the function operates only on caller-supplied NUL-terminated
  strings; there are no fixed-size stack buffers (`SUB RSP,8` is just alignment for
  the two saved callee-saved regs). So "N-byte buffer stays N bytes" is vacuous here.
- **Loop/recursion structure recovered:**
  - outer `while (expected[y])` compare loop (`0x139ca8` body);
  - `*` handling (`0x139cc9`): skip the run of `*` (`while expected[y]=='*') ++y`),
    `return 0` if pattern ends, else the inner `while (str[x])` loop
    (`0x139d24`/`0x139d10`) that recurses `ap_strcmp_match(&str[x++], &expected[y])`
    and returns the first non-`1` result, else `-1`;
  - `?` / exact-char matching and the `return 1` mismatch exit (`0x139d4b`).

## Recovered algorithm (prose, not an intermediate reconstruction)
Walk `expected`; while a pattern char remains: if `str` ended and the pattern char is
not `*`, return -1. On `*`, collapse consecutive stars; if the pattern then ends,
return 0; otherwise try to match the post-star pattern against every suffix of the
remaining `str` via recursion (first non-`1` result wins), returning -1 if no suffix
matches. `?` matches any single non-NUL char; any other char must match exactly else
return 1. At pattern end, return whether `str` still has characters (`str[x] != 0`).

## Memory-safety operation and what happens in Rust
- **Original unsafe operation:** raw `const char *` traversal — `byte ptr [RSI+R8+1]`,
  `byte ptr [RDI+RAX]`, `byte ptr [RBX]` — with **no length argument**. Safety depends
  entirely on the caller supplying genuinely NUL-terminated strings; a non-terminated
  or truncated buffer yields an out-of-bounds read in the C/binary version. (The
  self-recursion over `*` also allows deep recursion on adversarial patterns, a
  separate stack-exhaustion concern; logic preserved, not altered.)
- **In the Rust port:** inputs are `&[u8]` slices and every byte access is a
  bounds-checked index. Traversal that would read past the buffer now **panics
  (defined, memory-safe abort) instead of reading out of bounds** — the out-of-bounds
  *read* defect is **neutralized** by Rust's slice bounds checks. On well-formed
  NUL-terminated input the index never exceeds the terminator, so observable behavior
  (the -1/0/1 results) is preserved exactly (verified by the harness/tests).
- **`unsafe` blocks:** none. The control/data flow does not require `unsafe`; the
  pointer walks map cleanly onto bounds-checked slice indexing, so none was used.

## Stubs
None. The closure is self-contained; the only non-function helper added is `cstr`
(builds a NUL-terminated buffer for the demo/tests) and `main`, both clearly marked as
harness-only and not part of the recompiled function.

## Assumptions / uncertainties
- Argument order (str=RDI, expected=RSI) and the meaning of `*`/`?` were inferred from
  the branch structure and literals, consistent with the three return codes; no source
  or external advisory was consulted.
- The index type is signed `int` in the original (sign-extended for addressing); the
  Rust `usize` model is equivalent for all in-bounds (NUL-terminated) inputs, which is
  the domain the function is defined over.
- Behavior on a non-NUL-terminated input differs by construction: C = OOB read, Rust =
  panic. This is the intended, recorded consequence of safe translation, not a logic
  change.
