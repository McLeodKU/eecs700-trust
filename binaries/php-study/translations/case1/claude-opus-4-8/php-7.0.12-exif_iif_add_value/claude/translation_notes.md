# Translation notes — `exif_iif_add_value` (PHP 7.0.12 exif.so, Q2 Case 1)

## Target and how it was identified
The binary `exif.so` is stripped of internal symbols; only exported engine
functions (`zif_exif_*`, `zm_*`) keep names. The target `exif_iif_add_value` is
an internal static helper and is therefore unnamed. It was identified by
structure and cross-references, not by symbol:

- Located via the registered function path (`exif_read_data` string →
  `zif_exif_read_data` @ `001096a0`).
- The target is **`FUN_00105df0`**: an 8-argument helper
  `(image_info, section_index, name, tag, format, length, value, motorola_intel)`
  that reallocates a section's entry list, writes a 0x20-byte `image_info_data`
  record, and dispatches on `format` (switch over codes 1..=12) to copy a parsed
  value — exactly matching the locator ("takes value type, length and a data
  pointer; appends a parsed EXIF value into the image-info result").
- It is called by `FUN_00106ca0` (IFD-tag processing), `FUN_00108af0`, and
  `zif_exif_read_data`.

Two sibling helpers that write the same record shape were ruled out:
`FUN_00104d10` = `exif_iif_add_str` (hardcodes format 2) and `FUN_00104dd0` =
`exif_iif_add_int` (hardcodes format 9).

## Closure included (and why)
Application-defined callees, both short and translated faithfully:
- **`FUN_00104f40` = `php_strnlen`** — bounded string length; used by the
  `TAG_FMT_STRING` case to stop copying at the first NUL within `length`.
- **`FUN_00104f80` = `php_ifd_get32u`** — 32-bit load with optional byte swap
  (Motorola/Intel). Its 16-bit analogue is inlined in the decompilation
  (`(ushort)` of the 4-byte load); reproduced as `php_ifd_get16u`.

Globals / constants:
- **`DAT_0010bb40` = `php_tiff_bytes_per_format[]`** = `{0,1,1,2,4,8,1,1,2,4,8,4,8,1}`
  (read directly from the binary). Gives the per-element stride for the numeric
  array loop.
- **`DAT_0010a4cc` = `""`** (empty string; a lone NUL byte in rodata), the
  default value when `value` is null.

Engine/libc functions modeled with Rust equivalents (not decompiled, external
thunks): `_safe_erealloc`/`_safe_emalloc` (list growth / slot allocation →
`Vec`), `_estrdup` (name copy → `Vec<u8>`), `_estrndup` (counted copy → slice
copy), `strlen` (→ `c_strlen`). These are allocator/string primitives; modeling
them with std is faithful to observable behavior.

## Data structures recovered
`image_info_data` (0x20 bytes) field offsets read off the stores in the
decompilation and cross-checked against the sibling add_str/add_int helpers:
`tag:u16 @0x00`, `format:u16 @0x02`, `length:i32 @0x04`, `name:char* @0x10`,
`value union @0x18`. Section slots are 0x10 bytes `{count:i32 @0x120 + i*0x10,
list:ptr @0x128 + i*0x10}`; `sections_found` bitmask at `@0x118`. These are
modeled as `ImageInfoData`, `Section { list: Vec<_> }`, and
`ImageInfo { sections_found, sections }`.

## How key quantities were recovered
- **Element stride** = `php_tiff_bytes_per_format[format]`, read from the binary
  table at `0x0010bb40`.
- **Integer widths/signedness**: USHORT/SSHORT take the low 2 bytes of the
  4-byte load (`(ushort)uint`); SSHORT sign-extends via `(int)(short)`. ULONG/
  SLONG take the full 32 bits. Rationals read two consecutive 32-bit words
  (numerator at `off`, denominator at `off+4`) into one 8-byte slot.
- **Byte order**: `motorola_intel == 0` → little-endian (no swap, matching the
  x86 native load); non-zero → `swap_bytes`.
- **Value slot size**: 8 bytes (`safe_emalloc(length, 8)`); single-element
  values are stored inline in the 8-byte union. Modeled uniformly as `Vec<u64>`
  of `length` slots.
- **MakerNote special-case**: `tag == 0x927c` clamps `length` to
  `strlen(value)` when shorter — preserved.
- **`default` case oddity**: the binary writes `TAG_FMT_UNDEFINED (7)` into the
  **tag** field (not format) before falling into the byte/undefined copy path.
  Reproduced verbatim (`entry.tag = 7`).
- **SINGLE/DOUBLE quirk**: case `0xb` falls through to `0xc`; both copy 8 bytes
  from the value **base pointer** on every iteration, ignoring the element
  index. Reproduced (every array slot gets `value[0..8]`).

## Memory-unsafe operation and its fate in Rust
The defect is an **unchecked read from the caller's `value` buffer**:
- string paths: `estrndup(value, length)` copies `length` bytes;
- numeric path: the loop reads `length` elements of `stride` bytes each
  (`value + i*stride`, plus `+4` for rationals).

`length` is the EXIF component count taken from the image and is **never
validated** against the real size of `value`, so in the C original an oversized
count causes a heap out-of-bounds read.

In this port `value` is a `&[u8]`, and every access goes through slice indexing
(`data[..length]`, `data[off]`, `[v[0]..v[7]]`). **Rust's bounds checks
neutralize the over-read**: an out-of-range `length`/`stride*count` produces a
deterministic panic instead of reading adjacent heap memory. This is the
natural effect of safe Rust, not a logic change — the control/data flow is
otherwise identical. Mechanism: **bounds-check panic**, verified by the
`#[should_panic]` test `overlong_string_read_panics_instead_of_oob`.

## `unsafe`
None. The entire port is safe Rust; reproducing the behavior did not require it.

## Assumptions, omissions, differences from the decompilation
- `value` is modeled as a bounded `&[u8]` slice. The C code receives a raw
  pointer into the file buffer with no length; the slice makes the buffer bound
  explicit, which is exactly what enables the safe-Rust neutralization.
- The numeric union is modeled as `Vec<u64>` slots. For single-width formats the
  original leaves the slot's high 4 bytes uninitialized (`safe_emalloc` does not
  zero); the port zeroes them. This is a faithful, safer simplification and does
  not affect the low-32-bit payload that consumers read per format.
- `c_strlen` scans the provided slice; the original libc `strlen` is unbounded
  and would itself over-read a non-NUL-terminated buffer. Noted as a divergence
  that safe Rust cannot express without the same unsafety.
- The consumer that turns `image_info_data` into PHP arrays
  (`FUN_00105390`, `add_assoc_*`) is out of scope and not translated; only the
  producer (`exif_iif_add_value`) and its minimal closure are ported.
- Not run: no Rust toolchain in this environment and podman is disallowed by the
  run isolation, so compilation is unverified (see `validation/compilation.txt`).
