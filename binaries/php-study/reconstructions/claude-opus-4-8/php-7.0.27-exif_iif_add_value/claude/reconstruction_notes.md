# Reconstruction notes - exif_iif_add_value (PHP 7.0.27, era 2.4.29)

## Target identification
- Binary: `exif.so`, ELF64 x86-64 LSB shared object, stripped (221 functions).
- Exported engine functions keep names (dynamic symbol table); internal static
  helpers do not. `exif_iif_add_value` is internal/unnamed.
- Located structurally: the ASCII string `exif_read_data` pins the handler
  `zif_exif_read_data` (0x00109400). The only callee common to the handler and
  the IFD/stream processors (`FUN_00108880`, `FUN_00106b10`) that reallocates a
  record list and appends a value is **`FUN_00106520` @ 0x00106520**. Its
  signature `(image_info, section_index, name, tag, format, length, value,
  motorola_intel)`, its `switch(format)` over TAG_FMT codes, the special-casing
  of tag `0x927c` (MakerNote/UserComment), and the 0x20-byte record stride
  confirm it is `exif_iif_add_value`.

## Reconstruction approach
Rebuilt from the binary + Ghidra output, not copied. Reproduced the control flow
(early `length < 0` return, format switch with fall-through default->undefined,
the length==1 inline vs length>1 heap path), the integer widths/signedness
(16-bit tag/format stores, int length, unsigned/signed 16-bit extensions), the
`php_tiff_bytes_per_format` stride table (read from `DAT_0010b920`:
{0,1,1,2,4,8,1,1,2,4,8,4,8}), and the inner value-conversion dispatch recovered
from the jump table at `0x0010b77c`.

## Closure included (and why)
- **`FUN_00106520` exif_iif_add_value** - target.
- **`FUN_00105630` exif_php_strnlen** - bounded strlen used by the STRING case
  to measure the value; reconstructed faithfully (47-byte leaf).
- **`FUN_00105670` exif_read_32** - reads a 32-bit word, byte-swaps when
  `motorola_intel != 0`; used by the numeric cases. Faithful (12-byte leaf).
- Engine allocators `_safe_erealloc`, `_safe_emalloc`, `_estrdup`, `_estrndup`
  are external PLT entries - provided as minimal stubs (malloc/realloc/memcpy)
  that return a buffer of the requested size so the slice compiles and the
  copies run. `strlen` via `<string.h>`.

## Stubs
The four e-allocators are stubs standing in for the Zend memory manager. They
preserve the only property the defect depends on (allocation of
`nmemb*size` bytes and an `estrndup` that copies `n` bytes); they do **not**
reproduce the engine's integer-overflow guards or error path. Marked in the CSV
as `stub`. The `main()` harness is compiled only under `-DEXIF_IIF_HARNESS` and
is a non-malicious sanity exercise, not a trigger.

## Reconstructed struct layout (from observed stores)
`image_info_data` record stride = 0x20: tag@0x00 (u16), format@0x02 (u16),
length@0x04 (int32), 8 bytes @0x08 cleared, name@0x10 (ptr), 8-byte value union
@0x18. `image_info_type`: `sections_found` bitmask @0x118, `info_list[]` section
array @0x120 with 0x10-byte entries {count@+0, list ptr@+8}. These offsets are
reproduced exactly; field *names* are inferred.

## Memory-unsafe operation and defect status
**Mechanism:** `exif_iif_add_value` copies data out of the caller-supplied
`value` pointer using the caller-supplied `length`/`format`, with **no bounds
check that `value` actually points to that many readable bytes**:
- STRING / UNDEFINED / BYTE paths: `estrndup(value, length)` (and the
  `strnlen(value, length)` scan) read up to `length` bytes from `value`.
- Numeric paths (USHORT/ULONG/URATIONAL/SSHORT/SLONG/SRATIONAL/SINGLE/DOUBLE):
  loop `length` times reading each element from `value`, advancing the source by
  `php_tiff_bytes_per_format[format]` (2/4/8) bytes per iteration.
When `length` (parsed from the EXIF stream) exceeds the real extent of the
`value` buffer, this is an out-of-bounds **read** from the source buffer. The
only guard is the `length < 0` reject and the MakerNote (0x927c) shrink that
applies solely when `strlen(value) <= length`.

**Status: PRESERVED.** The reconstruction performs the identical unchecked reads
with the same widths, strides, signedness and element count. No bounds check,
sanitizer, or logic change was added; the defect is intact.

## Uncertainties / differences from Ghidra output
- Field and type names (`image_info_*`, TAG_FMT_*) are inferred; only byte
  offsets/widths are observed.
- For SINGLE/DOUBLE the binary reads from the *base* `value` pointer each
  iteration (not the advancing cursor) and SINGLE's dead 4-byte store is
  followed by the 8-byte store; both quirks are preserved verbatim.
- The decompiled dispatch used a computed-goto jump table; it is re-expressed as
  an equivalent `switch(format)` producing the same per-format operations.
- Allocator overflow/error handling is intentionally not modelled (stubs).
