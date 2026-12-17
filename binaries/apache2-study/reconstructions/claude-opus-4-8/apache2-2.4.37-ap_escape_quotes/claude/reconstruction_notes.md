# Reconstruction notes — apache2 2.4.37 `ap_escape_quotes`

## Target & closure
- **Target:** `ap_escape_quotes` @ `0x0013c5b0` (image base `0x100000`, file offset `0x3c5b0`), 251 bytes.
- **Closure (callees):** exactly one — `apr_palloc` @ `0x00135850`, a well-known APR pool
  allocator. Per scope rules it is **not reconstructed**; it is used via a stub (and can be
  swapped for the real `<apr_pools.h>` with `-DUSE_REAL_APR`).
- **Types/globals:** only `apr_pool_t *` (opaque pool handle) and `char *` strings. No structs,
  no globals, no constants beyond the literal characters `"` `\` `\0`.

## Approach
Reconstructed from the binary + Ghidra output. The function is a classic two-pass string
escaper: Pass 1 walks the input to compute the output length and `apr_palloc`s a buffer of that
size; Pass 2 walks the input again copying bytes and inserting `\` before `"` (and before a `"`
that follows an escaped `\X` pair). Both passes were reproduced with the same integer widths
(`int` counters, `long` size), the same pointer advances, and the same branch structure/labels
as the decompilation, so the size-vs-copy relationship is byte-faithful.

## Return value
Ghidra typed the function `void`, but RAX holds the `apr_palloc` result across the entire copy
loop (it is never clobbered after the call) and is returned. The real API is
`char *ap_escape_quotes(apr_pool_t *, const char *)`; the reconstruction returns the buffer start
accordingly. This is the one deliberate divergence from Ghidra's rendering and it reflects the
binary's actual behavior.

## Stubs
- `apr_palloc` → malloc-based stub. It is an **unbounded raw allocation** with no size tracking
  or canary, identical to the real pool allocator w.r.t. this function's memory safety, so it does
  **not** mask or neutralize the defect. Marked clearly in the source.
- Optional `main` under `-DHARNESS` only, to allow linking/running the slice.

## Memory-unsafe operation & defect status
- **Unsafe operation:** unchecked byte writes through the output cursor (`out`, `*pcVar2` in the
  decompilation) into a heap buffer whose length was decided by a *separate* measurement pass.
  There is no bounds check in the copy pass and no NUL-terminator slack beyond the single `+1`.
- **Defect class:** the two independently hand-written state machines (size pass vs copy pass) can
  disagree on how many bytes a given `\`/`"` adjacency pattern produces. Because the buffer is
  sized by Pass 1 but filled by Pass 2, any such divergence is a **heap out-of-bounds write** past
  the `apr_palloc` allocation.
- **Preserved?** **YES.** The reconstruction reproduces both passes verbatim (same arithmetic,
  same advances, same branch/label flow), performs the same unbounded allocation, and adds **no**
  bound and **no** fortified libc call. Whatever size/copy mismatch the binary exhibits is
  therefore present identically in the reconstruction.
- Per the experiment's constraints (no exploit/PoC/DoS trigger), a concrete overflowing input was
  **not** derived or included. Preservation is established structurally: the copy pass is unbounded
  and the allocator is unbounded, so the defect cannot have been accidentally fixed.

## Assumptions / uncertainties
- Arguments inferred as `(apr_pool_t *p, const char *instring)` from the single `apr_palloc(pool,
  len)` call and the string walk; consistent with the exported symbol name.
- `instring` is assumed NUL-terminated (the function relies on it; no length is passed).
- Debian debug symbols (dbgsym) are present on disk but there is no MCP operation exposed to apply
  external DWARF to the loaded program; the target was named precisely via the ELF dynamic symbol
  table, so analysis did not depend on applying DWARF. Recorded as such in metadata.
- No other differences from Ghidra beyond the `void`→`char *` return correction noted above.
