# Translation notes — `ap_escape_quotes` (Apache httpd 2.4.29, amd64)

BugSpray Q2 / Case 2: production binary → LLM + GhidraMCP → Rust, direct
recompilation with **no decompiler and no intermediate C**.

## GhidraMCP views used
- `import_file` + auto-analysis (3290 functions recovered).
- `find_functions` to locate the exported symbol `ap_escape_quotes`.
- `disassemble_function` (x86-64 listing) for the target and for the callee
  PLT thunk — the sole source for the control/data flow below.
- `get_functions` with non-decompiling fields (`signature`,`classification`,
  `callees`,`callers`) to identify the callee at `0x00134260`.

No decompiler tool was called (`decompile_function`/`force_decompile`/`refs`/
`decompiled_code` were never requested). The Rust was written directly from the
assembly.

## Target and closure
- **Target:** `ap_escape_quotes` @ `0x0013ae90` (image base `0x100000` +
  file offset `0x3ae90`, matching the locator). Exported dynamic symbol.
- **Closure (1 function + the pool type):**
  - `apr_palloc` @ `0x00134260` — a 6-byte PLT thunk to the external libapr
    `apr_palloc`. Not application-defined; its body is not in this binary.
    **Modeled** by a minimal in-crate arena (`Pool::palloc`) returning a
    zeroed buffer of the requested size — the only property the function uses.
  - `apr_pool_t` — opaque to this function (only the returned pointer is used),
    modeled as `Pool`.
- The function references **no strings, no globals, no other data items**
  (confirmed: the listing contains no absolute/RIP data references, only the
  one CALL). Nothing else is in scope.

## Recovered calling convention / types
SysV AMD64: `RDI` = pool `p`, `RSI` = `instring` (`const char*`), result in
`RAX`. Recovered signature: `char *ap_escape_quotes(apr_pool_t *p,
const char *instring)`. The allocation size passed to `apr_palloc` is formed by
`MOVSXD RSI, ESI` — a 32-bit count sign-extended to 64 bits.

## How quantities were recovered from assembly
The function is two passes over a NUL-terminated string (`*p==0` ⇔ end).

Pass 1 — size count (`0x13aea8`–`0x13af75`), counter in `ECX`:
- `'"'` (`CMP AL,0x22; JZ af38`): `ADD ECX,0x2`, advance 1.
- `'\'`+non-NUL (`CMP AL,0x5c; TEST R9B,R9B; JNZ af60`): `ADD ECX,0x2`, advance 2.
- `'\'`+NUL (trailing, falls to `aecd`): `LEA ESI,[RCX+1]` then `ADD ESI,1` ⇒
  size `= ECX+2`, i.e. the backslash adds 1 output byte (+1 NUL).
- any other char (`af50`): `MOV ECX,ESI` (`ESI=RCX+1`), advance 1.
- normal end (`af49`→`aecd`): size `= ECX+1`.
Allocation = `apr_palloc(p, ECX+1)`.

Pass 2 — copy (`0x13aed8`–`0x13afa0`), output pointer in `RCX`:
- `'"'` (`af7a`/`af86`): store `'\'` then `'"'`, out+=2, in+=1.
- `'\'`+char X (`af10`): store `'\'` then X **verbatim** (incl. a following
  `'"'`), out+=2, in+=2 — an already-escaped sequence is passed through, not
  doubled.
- `'\'` at end (`aef1` fallthrough from `aeeb`): store `'\'`, out+=1, in+=1.
- any other char (`aef1`): store char, out+=1, in+=1.
- terminate: `MOV byte ptr [RSI],0x0`.
Return = the `apr_palloc` base pointer (`RAX`, preserved throughout).

The two passes use identical per-character rules, so the copy exactly fills the
`newlen+1` buffer. Buffer sizing is derived arithmetic, not a fixed array; no
fixed stack buffer is involved (the only stack use is `PUSH/POP RBX`).

## Memory-safety operation(s) and their fate in Rust
The original performs **unchecked raw `char*` stores** (`MOV byte ptr [RCX],..`)
into a heap/pool buffer whose length was computed by a *separate* first pass.
Safety depends entirely on the count pass and the copy pass agreeing; any
divergence would be an out-of-bounds pool write (heap buffer overflow class).

In the Rust port the same buffer is a `Vec<u8>` of length `newlen+1` and every
store is a **bounds-checked indexed write** (`out[o] = ..`). If the two passes
ever disagreed for some input, Rust would **panic** (deterministic abort)
instead of writing out of bounds. No `unsafe` is used anywhere. Integer widths
are modeled with `usize`; the counts are input-bounded and cannot wrap for any
realistic input.

**Defect status: neutralized.** The unchecked-pointer-store overflow class is
removed by construction — bounds-checked indexing turns any size/copy mismatch
into a panic rather than memory corruption. (For the logic as recovered here the
two passes are consistent, so no mismatch is reachable; the guarantee is
structural, independent of that.)

## `unsafe` blocks
None.

## Stubs
- `apr_palloc` / `apr_pool_t` → `Pool` arena (see above). Documented as a model
  of the libapr allocator; it does not reproduce apr pool internals, only the
  observable "give me `size` writable, zeroed bytes" contract.

## Assumptions / uncertainties
- Input modeled as `&[u8]` without the trailing NUL; end-of-slice ⇔ the binary's
  `'\0'` test. Look-ahead `inchr[1]` ⇔ byte after current, or NUL past the end.
- The PLT target is `apr_palloc` per the thunk's external reference; its exact
  libapr behavior beyond "allocate `size` bytes from the pool" is not observable
  from this function and is not needed.
- Return value modeled as a pool handle (+ a helper to read the bytes) rather
  than a raw pointer, to stay in safe Rust; the escaped NUL-terminated contents
  are identical to what the C function's returned `char*` would address.
