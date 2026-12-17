# Translation notes — `ap_strcmp_match` (apache2 2.4.23, Case 2)

## Recompilation approach
Direct binary → Rust. The function was read entirely through Ghidra's
machine-level views; Rust was written from that understanding of the control
and data flow. No decompiler tool was invoked and no intermediate C
reconstruction was produced (in a file or as reasoning).

## Ghidra MCP views used
- `import_file` + auto-analysis (3123 functions; Debian dbgsym applied from the
  rootfs `usr/lib/debug` tree, 2738 functions named).
- `find_functions` to locate `ap_strcmp_match` → `0x00135e50`
  (image base `0x00100000`; file offset `0x35e50`, matching the locator).
- `disassemble_function` for the full 71-instruction listing (saved verbatim to
  `../ghidra/disassembly.asm`).
- Call/xref inspection of the disassembly: the only `CALL` target is
  `0x00135e50` (itself); no other callees, no referenced strings, globals, or
  struct fields.
**No `decompile_function` / `force_decompile` / equivalent was called.**

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x00135e50`.
- **Closure:** the target only. It is self-recursive and calls nothing else; it
  references no application globals, strings, or structs. Both arguments are
  `const char *` (NUL-terminated byte strings), passed in `RDI` (`str`) and
  `RSI` (`expected`) per the SysV AMD64 ABI. No stubs were required.

## How quantities were recovered from assembly
- **Signature / arg roles:** `RDI` is indexed as the subject string, `RSI` as
  the pattern (`'*'`/`'?'` tested only against `RSI` bytes). Return in `EAX`.
- **Return values:** three literals set into `EAX`/`RAX` before `RET`:
  `0` (match), `0x1` (byte mismatch / str longer), `0xffffffff` = `-1`
  (str exhausted before a required expected byte). The tail
  `SETNZ AL; MOVZX EAX,AL` computes `(str[x] != 0)` → 0 or 1.
- **Wildcards:** `CMP DL,0x2a` = `'*'`, `CMP DL,0x3f` = `'?'`.
- **Integer widths/signedness:** index held in `EAX` and sign-extended with
  `MOVSXD R8,EAX` before pointer arithmetic (`LEA [RSI+R8+1]`), i.e. a signed
  32-bit index used as the recursion split point → modeled as `usize` offsets.
- **`'*'` handler:** collapses a run of `'*'` (`CMP DL,0x2a; JZ` loop at
  `0x135ea7`), returns `0` immediately if the pattern is all-stars to the end
  (`XOR EAX,EAX` at `0x135eb7` when the post-star byte is `0`), otherwise walks
  every remaining position of `str` and recurses on
  `ap_strcmp_match(&str[x], &expected[y])`, incrementing `x` each time
  (`ADD RBX,0x1`); if a recursion returns `!= 1` that value is propagated,
  and if `str` is exhausted it returns `-1` (`0x135ef9`).
No register emulation or instruction-by-instruction transliteration was done;
the recovered logic is the general glob-match form (the compiler specialized the
first `x=0,y=0` iteration, which is behaviorally identical).

## Memory-unsafe operation and its fate in Rust
The original performs **unbounded pointer reads** (`str[x]`, `expected[y]`)
that are safe only because the inputs are NUL-terminated C strings; a caller
supplying a non-terminated buffer would read out of bounds.

In the Rust port the two arguments are `&[u8]` slices that **include** their
terminating `0` byte, and all reads are ordinary bounds-checked slice indexing.
Consequently:
- With well-formed (NUL-terminated) inputs, behavior is identical — indexing
  stops at the `0` exactly as the C loop does.
- With a malformed, non-terminated input, the out-of-bounds read is
  **neutralized**: Rust performs a bounds check and **panics** (safe, defined
  termination) instead of reading adjacent memory.

So the defect is **neutralized by safe Rust's bounds checking / panic**, not
reproduced. No `unsafe` is used anywhere in the port — the control/data flow
does not require it, so none was introduced to recreate the unsafe read.

## Assumptions / uncertainties
- Argument names (`str`, `expected`) follow the standard httpd prototype; the
  disassembly fixes their roles unambiguously via wildcard tests on `RSI`.
- Slices are assumed NUL-terminated (the C contract). The `matches()` helper
  enforces this by appending `0`.
- Nothing in the closure was ambiguous; the single `CALL` self-reference and the
  absence of other memory references were read directly from the disassembly.
