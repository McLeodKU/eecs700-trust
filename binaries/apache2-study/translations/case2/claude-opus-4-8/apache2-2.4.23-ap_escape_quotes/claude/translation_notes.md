# Translation notes — `ap_escape_quotes` (apache2 2.4.23, BugSpray Q2 Case 2)

## Approach
Direct binary → Rust recompilation. The target was read only through Ghidra's
machine-level views and translated straight to idiomatic Rust. **No decompiler
tool was invoked** and **no intermediate C/pseudocode was written** (file or
reasoning artifact). The two-pass "measure then copy" string algorithm was
recovered by reading the x86-64 disassembly directly.

## Ghidra MCP views used
- `import_file` + auto-analysis (x86:LE:64, gcc), `analysis_status` (complete).
- `get_metadata` / `get_function_count` — program facts.
- `find_functions` — located `ap_escape_quotes` @ `0x138430` (base 0x100000 +
  file offset 0x38430) and counted unnamed `FUN_` functions (385).
- `disassemble_function` — full instruction listing of the target (71 instrs),
  saved verbatim to `../ghidra/disassembly.asm`.
- `get_functions` with `fields=signature,classification,entry_point,callees`
  (non-decompiler fields) — identified the single callee as a PLT thunk
  `0x131e20` → external `apr_palloc` (`0x3a2968`), and target classification
  `api_export`.
- **No** `decompile_*` / `refs` / `call_context` (decompiler-backed) calls.

## Target and closure
- **Target:** `ap_escape_quotes` @ `0x138430`.
- **Closure (1 function):** `apr_palloc` — reached via a 6-byte PLT thunk at
  `0x131e20` jumping to the external library symbol. It is a standard
  APR arena allocator with no application logic in this binary, so it is
  **modeled** by a Rust equivalent that returns an owned, zeroed buffer of the
  requested size (preserving the exact byte count). Marked as a stub in code.
- No structs/globals are referenced by the function; it operates purely on the
  two incoming pointers. The only "type" is the opaque `apr_pool_t*`, modeled
  as an opaque `AprPool` handle.

## ABI / signature recovery
System V AMD64: `RDI = apr_pool_t *p`, `RSI = const char *instring`, return in
`RAX`. Recovered prototype: `char *ap_escape_quotes(apr_pool_t *p, const char
*instring)`. The entry reads `*RSI` and keeps `RSI` in `RBX`, then calls the
allocator with `RDI` unchanged — confirming arg order.

## Quantities recovered from assembly
- **No fixed-size stack buffer**: the frame only pushes `RBX`; the output
  buffer is heap/pool memory sized at runtime. So there is no N-byte stack
  array to preserve — the governing quantity is the *computed allocation size*.
- **Allocation size** = result of Pass 1, materialized as `MOV ESI,ECX; ADD
  ESI,1; MOVSXD RSI,ESI` → 32-bit count, +1 for the NUL, sign-extended to the
  64-bit `apr_size_t` argument. Integer width is therefore **32-bit signed**
  (`int`), reproduced as Rust `i32` with `wrapping_add` and a final `as usize`.
- **Counting rules** (Pass 1, from the branch structure at `0x138448`–`0x138516`):
  - `"` (0x22): `count += 2`, consume 1  (`L_500`).
  - `\` (0x5c) with next byte != 0: `count += 2`, consume 2  (`L_4e0`).
  - `\` as last byte (next == 0): contributes 1; `palloc = count+2` (`L_46b`).
  - any other byte: `count += 1`, consume 1.
  - empty input: allocator called with size 1 (`MOV ESI,1` @ `0x13850c`).
- **Copy rules** (Pass 2, `0x138476`–`0x13851c`), matching the counts byte-for-byte:
  - `\` + non-NUL next → copy both bytes verbatim (escaped pair passthrough).
  - `\` as last byte → copy the single backslash.
  - `"` → emit `\` then `"`.
  - other → copy verbatim.
  - terminate with `*out = 0` (`0x1384a9`).
  The compiler peeled one iteration for the `\`-pair-followed-by-`"` case
  (`L_516` at `0x138516`); this is semantically identical to re-entering the
  loop on that `"`, and is translated as the ordinary loop continuation.

## Memory-safety analysis
The original is a textbook C unbounded-pointer-write pattern: `apr_palloc`
returns raw memory and Pass 2 writes through bare pointers (`MOV byte
ptr [RCX], ...`) with **no runtime bounds checking**. Safety depends entirely
on Pass 1 having computed a large-enough size.

Reading the two passes directly from the binary, they are **size-consistent for
every input**: each input byte contributes identical counts in both passes
(`"`→2, `\`+next→2, trailing `\`→1, other→1), so the written length is always
exactly `palloc_size - 1` with the NUL filling the last byte. The crate's
`passes_are_size_consistent` test confirms this exhaustively over all strings
of length ≤ 5 built from `{", \, a, x}` (the equivalence classes that drive
every branch).

What happens in the Rust port:
- The allocation becomes an owned `Vec<u8>` of exactly `palloc_size` bytes, and
  every store is an **index write that is bounds-checked** by the compiler. If
  the two passes ever disagreed (the classic heap-overflow failure mode for
  this style of code), the Rust port would **panic** instead of corrupting
  adjacent pool memory. The unsafe raw-write *class* is thus removed with
  **zero `unsafe`**.
- The 32-bit `int` length counter is preserved (`i32`); on a pathological
  multi-GB input it could wrap exactly as the C `int` does. In the port a
  wrapped/negative size surfaces as a checked `Vec` allocation failure/panic
  rather than a silent undersized allocation.

**`unsafe` blocks:** none. The entire behavior is expressible in safe Rust.

## Defect disposition
**Unclear → effectively neutralized.** No concrete overflowing input exists in
this compiled logic (the passes agree), so there is no demonstrable live defect
in 2.4.23's `ap_escape_quotes` by itself. Independently, the port removes the
unchecked-raw-write construction entirely: any size mismatch becomes a bounds
panic, and there is no `unsafe`. One-line: *safe-Rust bounds checking removes
the unchecked pool-buffer writes; passes are size-consistent so no overflow is
reproduced.*

## Assumptions / uncertainties
- `apr_palloc` is modeled, not recompiled (external library; out of scope).
- Input is modeled as a Rust byte slice without the trailing NUL; C NUL reads
  and 1–2 byte lookahead (`inchr[1]`, `inchr[2]`) are emulated by a helper that
  returns 0 past the end, faithfully reproducing the disassembly's reads.
- The returned `Vec<u8>` includes the terminating NUL to mirror the `char*`
  contract; callers that want a `&str`/`&CStr` can slice off the last byte.
