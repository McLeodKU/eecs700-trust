# exif_iif_add_value — binary→Rust recompilation notes

**Binary:** `exif.so` (PHP 7.0.12, Debian era 2.4.23), x86-64 LE shared object.
**Target:** `exif_iif_add_value` @ `0x00105df0` (unnamed/stripped; Ghidra `FUN_00105df0`).
**Decompiler used: NO.** Everything below was recovered from GhidraMCP
machine-level views only: `disassemble_function`, `find_functions`,
`get_functions` (signature/callers/callees — never `decompiled_code`),
`search_strings`, and `read_memory` for the jump tables and the size table.
No C/pseudo-C intermediate was produced.

## How the target was identified
Stripped module; exported `zif_*` handlers keep dynamic-symbol names but
internal helpers do not. Located the registered function via the ASCII string
`exif_read_data` (handler `zif_exif_read_data` @ `0x001096a0`). The value-append
helper was then identified **by structure**, not by name:
- it is the single internal function that calls all of `_estrdup` (name dup),
  `_estrndup` (string/undefined dup), and `_safe_erealloc` (list growth); the
  caller-set intersection left `FUN_00105df0` and `FUN_00106ca0`, and only
  `FUN_00105df0` also carries the 13-way format jump table + per-element reader
  loop that defines `exif_iif_add_value`;
- recovered 8-arg prototype (SysV AMD64, args 7–8 on the stack at `rsp+0x80` /
  `rsp+0x88`): `(image_info, section_index, name, tag, format, length, value,
  motorola_intel)` — matches "value type, length, data pointer".

## Closure included (and why)
- **`php_strnlen` @ `0x00104f40`** — bounds a STRING value by NUL/`length`
  (called from the STRING case). Short → recompiled faithfully.
- **`php_ifd_get32` @ `0x00104f80`** — 32-bit load with `BSWAP` when
  `motorola_intel != 0`; used for (U/S)LONG and both rational halves. Faithful.
- Inlined **16-bit readers** (`MOVZX word` + optional `ROL AX,8`, zero- vs
  sign-extend) live inside the target; ported as `php_ifd_get16u/16s`.
- **Engine allocator/string thunks** `_safe_erealloc` `_estrdup` `_estrndup`
  `_safe_emalloc` `strlen` — standard-library/engine behavior, **modeled** with
  Rust `Vec`/slice ops (growth, copy-with-NUL, length scan). Marked as stubs in
  the inventory; they carry no program logic worth re-deriving.
- **Types modeled:** `image_info_data` (32 bytes: `u16 tag`@0, `u16 format`@2,
  `u32 length`@4, 8 reserved bytes@8, `char* name`@0x10, 8-byte value union@0x18),
  the 16-byte `info_list` entry `{i32 count; data* list}` at `+0x120`, and the
  `sections_found` bitmask at `+0x118`. Offsets read directly from the stores.

## Quantities recovered from assembly
- **Element sizes** from `php_tiff_bytes_per_format[]` @ `0x0010bb40`
  (`int32[13] = {0,1,1,2,4,8,1,1,2,4,8,4,8}`); loop advances `value` by this.
- **Control flow** from two jump tables: `#1` @ `0x0010b928` (on `format`,
  0..12) routes STRING / BYTE+SBYTE+default / UNDEFINED / numeric; `#2` @
  `0x0010b95c` (on `format-3`) selects the per-element numeric reader.
- **Struct field widths/signedness** from the store widths (`MOV word`/`dword`)
  and from zero- vs sign-extension (`MOVZX` vs `CWDE`).
- **Entry size 0x20** from `safe_erealloc(count+1, 0x20)`; **cell size 8** from
  `safe_emalloc(length, 8, 0)`.
- **length < 0 → early return** from `TEST R9D,R9D / JS`.
- **MakerNote clamp**: `CMP R13D,0x927C` then `strlen`→`min(length,strlen)`.
- **Float/double quirk**: `MOVSS/MOVSD` read fixed `R14 = value` (base), never
  the advancing element pointer — so SINGLE/DOUBLE always read `value[0..]`.
  Reproduced exactly.

## Memory-safety defect and its fate in Rust
The original trusts `length` (an EXIF component count taken from the parsed
file) and reads `length * tiff_bytes_per_format[format]` bytes out of `value`
with **no check tying `length` to the real size of the `value` buffer**; the
UNDEFINED/BYTE path likewise does `estrndup(value, length)` for `length` bytes.
This is the historical **out-of-bounds read** (there is no `value_len`
parameter in this build to bound it).

In the port, `value` is a `&[u8]` and every access (`php_ifd_get16/32`,
`estrndup`, the float/double loads) is slice-indexed. An over-long `length`
therefore triggers a **deterministic bounds-check panic** rather than reading
out of bounds. **The defect is neutralized** (UB → safe panic), as the natural
consequence of safe Rust — not by changing the program logic. The
`overlong_length_panics_instead_of_oob` unit test demonstrates this.

## `unsafe`
**None.** No `unsafe` block is used; the recovered behavior is fully expressible
in safe Rust, so none was introduced to reproduce the bug.

## Assumptions / uncertainties
- `name` is treated as a NUL-terminated C string; `value == NULL` modeled as
  `Option::None`.
- The 8 reserved bytes at `+0x08` of `image_info_data` are zeroed and never
  read by the target; modeled as unused.
- The default/`format==0` path writes `7` into the `+0x00` (tag-position) field
  before the UNDEFINED body; this is reproduced verbatim even though it is the
  tag slot per the recovered layout (noted as a faithful byte-for-byte port).
- `c_strlen`/`php_strnlen` stop at the slice end, standing in for where
  unbounded C `strlen` would run past a non-terminated buffer.
- Allocator thunks are modeled by Rust ownership; no engine heap semantics
  (emalloc pools) are reproduced, only observable value construction.
