# Reconstruction notes — ap_escape_quotes (Apache httpd 2.4.9)

## Target and closure
- **Target:** `ap_escape_quotes` @ Ghidra `0013b9a0` (image base `0x100000`;
  file/dynamic-symbol offset `0x3b9a0`). Exported in the dynamic symbol table,
  so identification is unambiguous.
- **Closure (1 function):** `apr_palloc` @ `00133fe0`, reached via a PLT thunk.
  It is a well-known APR pool allocator (not application code), so it is used
  through its APR declaration rather than reconstructed. No other callees; the
  function references no application-defined globals, structs, or constants —
  it operates purely on the `const char *` argument and a freshly allocated
  buffer.

## Approach
Reconstructed independently from the binary + Ghidra output, then retyped and
renamed into coherent C. The binary's two passes are preserved verbatim in
logic: (1) a sizing pass over the input, (2) an allocate-and-fill pass. The
escaping contract matches the binary: an unescaped `"` is emitted as `\"`
(2 bytes); a `\` followed by any non-NUL char is copied as that 2-byte pair
unchanged (an existing escape is preserved, not doubled); a lone trailing `\`
is emitted as a single `\`.

## Signature
`char *ap_escape_quotes(apr_pool_t *p, const char *instring)`.
- RDI = pool, RSI = input string (confirmed in disassembly).
- Return type: the disassembly keeps the untouched `apr_palloc` result in RAX
  (`MOV RCX,RAX`; only RCX is advanced) and `RET`s with it, i.e. it returns
  the start of the new buffer → `char *`. **Ghidra typed the return as `void`**
  (it did not model the RAX-passthrough); the reconstruction uses `char *`,
  which is the behavior the binary actually exhibits.

## Stubs / harness
- `apr_pool_t` is declared opaque and `apr_size_t` = `size_t` (matching APR).
- Library-slice mode (default): `apr_palloc` is an `extern` declaration,
  resolved at link time — nothing is faked.
- Harness mode (`-DAP_ESCAPE_QUOTES_HARNESS`): a **clearly marked stub**
  backs `apr_palloc` with `malloc` (same "allocate exactly N bytes, no bounds
  tracking" semantics) plus a `main` for a compile/smoke check. The stub does
  not alter the slice's logic or memory behavior.

## Integer widths (preserved exactly)
The length accumulators `count`/`newcount` are 32-bit `int` (binary: ECX/ESI).
The final size is `(long)(newcount + 1)` — a **sign-extending** widen to 64 bits
(binary: `MOVSXD RSI, ESI`) before being passed to `apr_palloc`
(`apr_size_t`, 64-bit). Both the 32-bit width and the sign extension are kept.

## Memory-unsafe operation and defect status
**Unsafe operation:** the fill pass writes into the `apr_palloc` buffer through
raw moving pointers with **no bounds checks at all** — correctness depends
entirely on the separate sizing pass having computed a large-enough length,
and the length is accumulated in a **32-bit signed int** that is then
sign-extended into the 64-bit allocation size. This is the classic
compute-size-then-copy pattern with a width-mismatched counter: for an input
whose escaped length reaches/exceeds `INT_MAX`, the `int` accumulator overflows
to a negative value, `MOVSXD`/`(long)` sign-extends it to a huge or wrong
`apr_size_t`, and the fill pass then writes the true (larger) length into an
under-sized allocation → heap buffer overflow. There are no guards against this
in the binary.

**Reconstruction status: DEFECT PRESERVED (yes).** Mechanism preserved
identically — same two-pass structure, same `int` accumulator width, same
sign-extending cast to the 64-bit `apr_palloc` size, the real (non-fortified,
non-bounds-checked) pool allocator, and no added length checks or clamping in
the fill loop. Nothing was neutralized: no fortified libc call, no added bound,
no narrowing/widening change.

## Verification detail / assumptions
- I traced the escaping cases by hand (empty string, lone `"`, `\"`, `\\"`,
  `""`, trailing `\`, pairs with trailing text). For all ordinary inputs the
  sizing pass and the fill pass agree byte-for-byte, so the exploitable
  condition is specifically the 32-bit counter overflow described above, not an
  everyday off-by-one. The reconstruction reproduces this exact arithmetic.
- No new defect was intentionally introduced; the reconstruction is behavior-
  preserving relative to the binary.

## Differences from Ghidra's decompilation
- Return type corrected from Ghidra's `void` to `char *` (RAX passthrough;
  see above). This is a typing difference only; control/data flow is unchanged.
- `goto` into the shared quote-escape block is retained (it mirrors the
  binary's merged control flow at `LAB_0013ba10`); variable names/types were
  cleaned for readability. No logic was simplified away.
