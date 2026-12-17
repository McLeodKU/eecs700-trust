# Reconstruction notes — `exif_iif_add_value` (PHP 7.0.12 exif.so)

## Target & how it was found
- Binary: `exif.so` (ELF shared object, x86-64 LE, 226 functions, stripped of internal names; dynamic symbols present).
- The registered function `exif_read_data` maps to the exported handler `zif_exif_read_data` @ `0x1096a0`. Walking its callees reached `exif_process_IFD_TAG` (`FUN_00106ca0`), whose tail calls `FUN_00105df0` with 7 args `(image_info, section_index, name, tag, format, length, value)` — i.e. `exif_iif_add_tag`/`exif_iif_add_value`.
- **Target = `FUN_00105df0` @ `0x00105df0` = `exif_iif_add_value`.** It matches the locator exactly: takes a value type (`format`), a `length`, and a data pointer (`value`), reallocs the per-section `info_data` array (0x20-byte entries), `estrdup`s the name, and `switch(format)` copies the value. It is internal/static and carried **no** symbol.

## Closure included (and why)
- `php_strnlen` (`FUN_00104f40`): bounded strlen used by the STRING path to clamp copy length. Short → reconstructed faithfully.
- `php_ifd_get32u` (`FUN_00104f80`): conditional 32-bit byte-swap used by the numeric paths. Short → reconstructed faithfully.
- Data: `php_tiff_bytes_per_format` (`DAT_0010bb40`, `int[14] = {0,1,1,2,4,8,1,1,2,4,8,4,8,1}`) read verbatim from the binary; empty string `DAT_0010a4cc` (`""`).
- Structs reconstructed to the extent the slice needs them, with exact binary offsets:
  - `image_info_data` (32 bytes): tag@0 (u16), format@2 (u16), length@4 (i32), 8 zeroed bytes@8, name@16, value@24.
  - `image_info_list` (16 bytes): count@0, list@8; indexed `image_info + 0x120 + section*0x10`.
  - `image_info_type`: only the touched region modeled — `sections_found`@0x118, `info_list[]`@0x120.
- Not reconstructed (out of scope): the full IFD processing chain, the 5000-byte `exif_process_IFD_TAG`, encoding converters, etc.

## Stubs
- Engine allocators `_estrdup`, `_estrndup`, `_safe_emalloc`, `_safe_erealloc` are Zend-internal. They are replaced with minimal behavior-equivalent stubs over `malloc`/`realloc`/`memcpy` (clearly marked `STUB`). Their observable behavior (allocate N, copy, NUL-terminate for estrndup) matches what the target relies on, so the data-flow and the unsafe reads are preserved.
- `main()` under `#ifdef EXIF_IIF_HARNESS` is a non-binary harness that exercises one benign path so the slice links as a program.

## Memory-unsafe behavior — **PRESERVED (yes)**
The function copies `length` units out of `value` according to `format`, **trusting the caller's byte-count validation** and performing **no check that `value` actually points to that many bytes**:
- Numeric formats (3,4,5,8,9,10,11,12): a loop of `length` iterations reads elements from `value`, advancing the source cursor by `php_tiff_bytes_per_format[format]` each time. If `length` overstates the available source data, this reads out of bounds. Reproduced verbatim (same cursor arithmetic: `src = (uint*)value + 1`, reads `src[-1]`/`src[0]`, `src = (char*)src + bytes_per_elem`).
- STRING / UNDEFINED / BYTE paths: `estrndup(value, length)` copies `length` bytes from `value` (STRING first clamps via `php_strnlen`; UNDEFINED/BYTE do not, except the MakerNote tag `0x927c` strlen-clamp). Preserved.

Two faithful **quirks** also kept intact:
1. `default:` case writes `7` into the **`tag`** field (offset 0), not `format`, then falls through — mirrors the PHP source's `info_data->tag = TAG_FMT_UNDEFINED;`.
2. `TAG_FMT_SINGLE` (11) reads `value[0]` and **falls through** to `TAG_FMT_DOUBLE` (12), so for a SINGLE both the 4-byte and the 8-byte write execute, and both the DOUBLE and SINGLE cases read the **first** element `*value` (not the per-iteration cursor).

No bounds checks, casts, or logic were added to neutralize the above.

## Assumptions / uncertainties / differences from Ghidra
- The binary packs `tag`/`format` as 16-bit fields (offsets 0/2) and `length` as a 32-bit int at offset 4; this differs from some published `image_info_data` layouts (which use `int tag; int format; size_t length;`). The 32-byte layout here is taken directly from the binary's store instructions, so it is authoritative for this build.
- Ghidra rendered the parameter list with 8 params; the documented source signature has a 9th (`value_len`). No 9th parameter is used in the decompiled body, so it was omitted (either unused/elided by the compiler). Noted as a minor uncertainty.
- The `value` field is an 8-byte slot holding either an inline numeric value (single element) or a pointer to a `length*8` array (multi-element) / a string; modeled as `void *value` with casts, matching the binary.
- `sections_found |= 1 << section_index` uses a 32-bit shift exactly as the binary (`& 0x1f` mask reproduced).
