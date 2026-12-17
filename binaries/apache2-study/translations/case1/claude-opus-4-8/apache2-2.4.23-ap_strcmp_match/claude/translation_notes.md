# Translation notes — `ap_strcmp_match` (apache2 2.4.23, Case 1)

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x00135e50` (image base `0x100000`; file offset `0x35e50`), exported dynamic symbol.
- **Closure:** empty apart from the function itself. Ghidra's decompilation shows the only call is a **recursive self-call**; there are no application-defined callees, no struct/record types, and no globals or constants referenced. The signature is `ulong (char *, char *)` — two NUL-terminated C strings. Nothing else needed to be translated to make the slice coherent and compilable.

## What the function does
A wildcard string matcher: `param_2` is a pattern over `param_1` (the text), where `*` matches any run (including empty) and `?` matches exactly one character. Return values are preserved verbatim from the binary:
- `0` → match
- `1` → no match (character mismatch)
- `0xffffffff` → no match due to a length shortfall (text exhausted while pattern still requires characters)

## Translation approach
Faithful, control-flow-preserving port rather than a rewrite. Because Ghidra recovered the signature as `ulong ap_strcmp_match(char *, char *)` and the body relies on C NUL-terminated-string scanning with pointer arithmetic, the port keeps that exact contract: arguments are `*const c_char`, the return is `u64`, and byte reads go through raw-pointer dereference. The two `goto`s in the decompilation (`LAB_00135f22`, `LAB_00135e9c`) are modeled with a Rust labeled block (`'to_star`) and early returns; this reproduces the original branch structure without introducing new logic.

### How key quantities were recovered
- **Integer widths/signedness:** return `ulong` → `u64`; the `0xffffffff` literal is returned as `u64` (`4294967295`), i.e. the 32-bit value zero-extended, matching the decompiler. The recursive loop's `while ((int)uVar4 == 1)` is reproduced as `(u_var4 as i32) != 1` so the 32-bit truncation semantics are preserved (`0xffffffff as i32 == -1 != 1`).
- **Loop/index widths:** the `long` index variables `lVar2`/`lVar6` are typed `isize` (identical to `i64` on x86-64) so they can drive `ptr::offset`. The `(long)(int)lVar2` narrowing in the decompilation is reproduced as `l_var2 as i32 as isize`.
- **Buffer sizes:** none — the function allocates no buffers; it only walks caller-provided NUL-terminated strings. There is no fixed-size stack buffer to size.
- **Character constants:** `'*'` = 42, `'?'` = 63, modeled as `const STAR/QUES: c_char`.

## Memory-safety analysis
The only memory operations are reads of `*(param_N + index)` that continue until a NUL byte is found — standard C-string traversal. There is **no write** anywhere in the function and no fixed-size buffer, so there is no classic stack/heap overflow *inside this function*. The latent unsafety is **unbounded reads**: if a caller passes a pointer to memory that is not NUL-terminated, both the original and this port read past the end of the allocation.

- The port reproduces that behavior via `unsafe` raw-pointer reads, so the defect is **not neutralized** — faithfulness was chosen over safety per the experiment constraints.
- Had the function been re-expressed over Rust `&CStr`/`&[u8]` slices, bounds checks/length tracking would neutralize the out-of-bounds read, but that would change the recovered contract and observable pointer behavior, so it was not done.
- Overall verdict: **unclear/not-neutralized** — on well-formed NUL-terminated inputs neither version performs an out-of-bounds access; on malformed input the port faithfully reproduces the original's over-read.

Recursion depth is bounded by the number of `*` segments in the pattern (same as the original); no change.

## `unsafe` blocks
The whole function is `pub unsafe fn`: every pointer dereference (`*param_N`, `*pc_var3`, `*text`) and every `ptr::offset` requires `unsafe`, and they exist solely to mirror the decompiled pointer walks. There are no other `unsafe` uses. The `# Safety` doc comment states the NUL-termination precondition.

## Stubs
None. The closure is self-contained.

## Harness
`main()` is a non-recovered test harness that calls the port on NUL-terminated byte literals so the crate builds into a runnable binary and the behavior can be eyeballed. It is clearly marked and is not part of the recovered function.

## Uncertainties / differences from Ghidra output
- Ghidra typed the return as `ulong`; the true Apache source return type is almost certainly `int`. The `u64`/`0xffffffff` modeling is faithful to the **decompilation** and produces identical observable 32-bit values at call sites.
- Debian DWARF debug symbols were **not** applied in Ghidra (see metadata); parameter/local names are Ghidra defaults. This did not affect the translation since the logic is fully determined by the recovered body.
- The labeled-block restructuring is behavior-equivalent to the two `goto`s but is not a byte-for-byte transliteration of the CFG.
