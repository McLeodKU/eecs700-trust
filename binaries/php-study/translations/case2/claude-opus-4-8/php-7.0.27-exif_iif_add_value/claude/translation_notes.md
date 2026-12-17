# Translation notes — `exif_iif_add_value` (php-7.0.27 exif.so, Q2 Case 2)

## Approach
Direct binary → Rust. The target and its application-defined closure were read
only through Ghidra MCP **non-decompiler** views: `disassemble_function`,
`search_strings`, `read_memory` (jump tables / format-size table / rodata
strings), `find_functions`, and `get_functions` (callees/callers only). **No
Ghidra decompiler tool was called and no C/pseudo-C intermediate was written**
(the `decompiled_code`/`refs` fields were never requested). Rust was produced
from the assembly-level model directly.

## Ghidra views used
- `disassemble_function` for FUN_00106520, FUN_00105630, FUN_00105670 (saved
  verbatim in `ghidra/disassembly.asm`).
- `search_strings` to find `exif_read_data`/`zif_exif_read_data` (handler entry).
- `get_functions` (callees/callers) to walk the call graph from
  `zif_exif_read_data` to the value-append helper.
- `read_memory` for the three dispatch/data tables and the `""` rodata string.

## Target identification
The registered function `exif_read_data` → handler `zif_exif_read_data`
(0x109400). Its parse closure (FUN_00108880 reader, FUN_00106b10 IFD-tag
processor) all converge on **FUN_00106520**, which: reallocs a per-section list
to `count+1` entries of stride `0x20`, `_estrdup`s a name, then dispatches on a
`type` arg via a jump table, copying a caller-supplied `(type, length, data
ptr)` tuple into the list. That signature and structure match
`exif_iif_add_value`. Module is stripped of internal symbols, so the name is
assigned by structure/behaviour, not recovered. Exported `zif_*`/`zm_*` names
*were* present in the dynamic symbol table and anchored the search.

## Recovered signature (System V AMD64)
`exif_iif_add_value(image_info /*rdi*/, section_index /*esi*/, name /*rdx*/,`
`tag /*ecx*/, format /*r8d*/, length /*r9d*/, value /*stack+0x60*/,`
`motorola_intel /*stack+0x68*/)`.

## Quantities recovered from assembly
- `sizeof(image_info_data) = 0x20` — realloc size imm `0x20` (0x106567) and
  `SHL RCX,0x5` element index (0x106592).
- `image_info_list` stride `0x10`: `MOVSXD R8,ESI; SHL R8,0x4` (0x10653b).
- Field offsets in `image_info_data`: tag u16 @+0x00, format u16 @+0x02, length
  u32 @+0x04, name ptr @+0x10, 8-byte value union @+0x18 (writes at 0x1065a7–
  0x1065b1, 0x1065bd, 0x10660d).
- `image_info`: `sections_found` u32 @+0x118 (`OR [R12+0x118]`), `info_list[]`
  @+0x120 (count) / +0x128 (list ptr) per 0x10 element.
- `length` is a **signed int**: `TEST R9D,R9D; JS` returns on negative (0x106520).
- Format dispatch: jump table @0x10b748 (13 entries, format 0..12; else
  default) and inner per-element table @0x10b77c (index = format-3).
- Element sizes: table @0x10b920 = `[0,1,1,2,4,8,1,1,2,4,8,4,8]` for formats
  0..12 (`FORMAT_SIZE`).
- Numeric buffer = `safe_emalloc(count, 8, 0)` → `count*8` bytes, 8-byte slots
  (0x106800–0x10680f); `count==1` is stored inline in the 8-byte union.
- Integer widths/signedness: USHORT zero-extends u16→u32 (`MOVZX`), SSHORT
  sign-extends (`CWDE`), (U/S)LONG are 32-bit via `php_ifd_get32`,
  (U/S)RATIONAL = two 32-bit words (num@+0, den@+4). Motorola order = byte-swap
  (`ROL r16,8` / `BSWAP`), selected by `motorola_intel != 0`.
- MakerNote: `CMP R15D,0x927c` (0x1065f3) → copy `min(strlen(value), length)`.

## Closure included (and why)
- **FUN_00105630** (`exif_strnlen`): NUL-bounded length used by the STRING path.
- **FUN_00105670** (`php_ifd_get32`): LE u32 read with optional byte-swap; used
  by (U/S)LONG and (U/S)RATIONAL element decode.
- Engine/libc routines `_safe_erealloc`, `_safe_emalloc`, `_estrdup`,
  `_estrndup`, `strlen` are **imports/thunks**, not recompiled. They are modeled
  with Rust std equivalents (`Vec` growth/copy, slice copy, NUL scan). This is
  the minimal closure needed to make the target coherent and compilable.

## Per-format behaviour (jump table 0x10b748)
- `1 BYTE`, `6 SBYTE` → byte path, skip when `length==0`.
- `2 STRING` → NUL-bounded copy via `exif_strnlen`.
- `7 UNDEFINED` → byte path, **no** `length==0` skip.
- `3,4,5,8,9,10,11,12` → numeric element decode.
- `0`, negative, or `>12` → default: overwrite the +0x00 field with `7`, then
  byte path. (The binary writes `7` to the offset-0 field, nominally `tag`;
  reproduced faithfully even though it is an unusual write — see `main.rs`.)

## Faithful quirks reproduced
- SINGLE/DOUBLE handlers (0x1067a0/0x1067ae) read the float/double from the
  **base** `value` pointer (offset 0) on every iteration, with no per-element
  advance and no byte-swap — reproduced exactly.
- Numeric multi-element slots are 8 bytes; 2-/4-byte elements leave the upper
  slot bytes untouched. The binary's `emalloc` leaves them *uninitialized*;
  safe Rust cannot expose uninitialized memory, so the slots are zero-filled.
  Documented deviation (observable only if a consumer reads the padding).
- The numeric path performs **no NULL check** on `value` (only byte/string do);
  modeled as `.expect(...)` so a NULL deref surfaces as a panic, not invented
  data.

## Memory-safety defect and its fate in Rust
The original unsafe operation is an **unchecked copy of `length` units from the
caller-supplied `value` pointer**: byte/string paths call
`estrndup(value, length)` and the numeric path reads `length * elem_size` bytes
from `value`, trusting an attacker-influenced EXIF `length`/`format` with no
validation that `value` actually holds that many bytes → out-of-bounds **read**
of the source buffer. The MakerNote `strlen(value)` and `exif_strnlen` reads are
likewise unbounded against the real buffer in C.

In this Rust port every source read goes through bounds-checked slice indexing
(`src[..n]`, `src[off..off+k]`, `exif_strnlen`/`c_strlen` bounded to the slice).
An over-long `length`/`format` therefore triggers a **panic** (safe fault)
instead of reading out of bounds. **Neutralized: yes** — the OOB read is turned
into a deterministic panic by Rust's bounds checks, without changing the control
or data flow.

## `unsafe`
None. No `unsafe` block was required; all recovered behaviour is expressible in
safe Rust.

## Assumptions / uncertainties
- `SECTION_COUNT` set to 16 (array bound); the binary does not range-check
  `section_index` here (caller guarantees it). `1 << section_index` requires
  `section_index < 32`.
- Field at +0x00 is treated as `tag` and +0x02 as `format`; both are stored as
  16-bit by the binary. The default-case write of `7` to +0x00 is reproduced
  verbatim regardless of the field's nominal name.
- Engine heap semantics (estrdup/estrndup NUL terminator, safe_emalloc overflow
  guards) are modeled only to the extent observable at this function's boundary.
- Not built in this run (no Rust toolchain; isolation forbids podman/network);
  see `validation/compilation.txt`.
