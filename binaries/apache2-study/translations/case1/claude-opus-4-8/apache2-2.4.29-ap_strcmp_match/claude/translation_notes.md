# Translation notes — `ap_strcmp_match` (Apache httpd 2.4.29, Q2 Case 1)

## Target and closure
- **Target:** `ap_strcmp_match` @ `0x1387a0` (image base `0x100000`; file offset
  `0x387a0`), exported dynamic symbol in `/usr/sbin/apache2`.
- **Closure:** empty. The function's only callee is **itself** (self-recursion).
  It references no application-defined functions, no structs, and no globals —
  it operates purely on two `char *` arguments. The minimal compilable slice is
  therefore the single function. `function_inventory.csv` lists exactly this one
  function (role `target`).

## What the function does
`ap_strcmp_match(str, expected)` is Apache's wildcard string matcher. The second
argument is a pattern that may contain `*` (matches any run of characters,
including empty) and `?` (matches exactly one character). Return values,
preserved exactly:

| value        | meaning                                                      |
|--------------|--------------------------------------------------------------|
| `0`          | match                                                        |
| `1`          | mismatch                                                     |
| `0xffffffff` | abort — the subject ran out while the pattern still required characters |

Ghidra typed the return as `ulong`; the assembly only ever writes the 32-bit
`EAX` (e.g. `MOV EAX, 0xffffffff`, which zero-extends into `RAX`), and the
recursion site tests `(int)uVar3 == 1`. The observable 64-bit result for the
abort case is the bit pattern `0x00000000_ffffffff`, reproduced here as the
`u64` value `0xffffffff`.

## Translation approach
Faithful, idiomatic safe Rust translated from Ghidra's decompilation
(`../ghidra/decompiled.c`), not a transliteration. Control flow, wildcard
semantics, the index variable `lVar7` (→ `l7`), the inner scan loop (`lVar1`),
the consecutive-`*` skip, and the recursive suffix scan are all mirrored
one-to-one. The three decompiler `goto` edges into the star phase
(`LAB_0013880d` / fall-through from `LAB_00138808`) are expressed with a
labeled `loop` that `break`s out the computed `l7` value, so the port remains a
**single recursive function** exactly like the binary (no helper functions were
introduced into the closure).

### Key quantities and how they were recovered
- **Argument roles / order:** `param_1` = subject, `param_2` = pattern — recovered
  from the data flow (only `param_2` is tested against `*`/`?`).
- **Integer widths / signedness:** byte reads are `char` (modeled as `u8`); the
  comparison to literals `'*'`(0x2a) `'?'`(0x3f) and NUL confirmed from the
  disassembly (`CMP DL, 0x2a` / `0x3f`). The return/compare width is 32-bit
  (`CMP EAX, 0x1`) carried in a 64-bit register → `u64` with an `as i32` compare
  in the recursion guard, matching `(int)uVar3 == 1`.
- **Loop bounds:** none are fixed constants — both loops are driven by NUL
  terminators and the `*` byte, recovered directly from the branch structure.
- **Buffer sizes:** the function allocates no buffers; it only reads through two
  caller-provided NUL-terminated strings. No sizes to recover.

## Memory-safety analysis (Q2)
**Original defect:** the function walks both `char *` arguments byte-by-byte,
relying entirely on the presence of a NUL terminator to stop. During the `*`
phase it recurses over successive subject suffixes. If an input string is not
NUL-terminated (or the pattern isn't), the unchecked pointer dereferences read
**past the end of the buffer** — an out-of-bounds read (CWE-125). There is no
write and no buffer allocation, so this is a read-only over-read, not a
write overflow.

**In the Rust port:** inputs are modeled as `&[u8]` slices that include the NUL
terminator (the natural Rust analogue of the C `char *` contract). Every byte
access is bounds-checked slice indexing (`p[i]`, `s[k]`, `&s[k..]`,
`&p[tail..]`). Consequently:

- For well-formed, NUL-terminated inputs the behavior is **identical** to the
  binary (verified by the harness/tests).
- For a malformed input lacking a terminator, the over-read becomes a **bounds-
  check panic** (a controlled abort) instead of reading adjacent memory.

**Verdict: the defect is NEUTRALIZED.** The out-of-bounds read is converted into
a deterministic panic by Rust's slice bounds checks. This happened *naturally*
from choosing safe slice types; no logic was changed to "fix" the bug.

### `unsafe` usage
**None.** The recovered control/data flow is fully expressible in safe Rust, so
no `unsafe` block was needed or used.

## Assumptions, uncertainties, differences
- **Interface change (deliberate):** C `char *` → Rust `&[u8]` that must include
  the trailing `0`. This is the one structural deviation from the decompilation;
  it is what enables the bounds checks. Callers in the harness pass explicit
  `b"...\0"` slices.
- **Behavioral quirk preserved:** when a `*` is followed by a pattern tail that
  never matches and the subject is exhausted during the recursive scan, the
  function returns `0xffffffff` (abort), not `1` (mismatch) — e.g.
  `ap_strcmp_match("abcde", "a*x") == 0xffffffff`. This non-obvious behavior is
  reproduced faithfully (one unit test documents it).
- **Debug symbols:** the Debian `apache2-dbg` DWARF was present on disk but was
  **not** separately loaded into Ghidra — the Ghidra MCP surface exposes no
  external-debug-file load operation, and `run_script_inline` was disallowed for
  this run. The target was nonetheless identified precisely: `ap_strcmp_match`
  is an exported dynamic symbol and Ghidra placed it at the exact expected
  offset `0x387a0`. No naming ambiguity resulted.
- **No omissions** relative to the decompiled function: all branches, both
  return-value producers, the star-skip, and the recursion are translated.
