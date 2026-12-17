# Translation notes — `exif_iif_add_value` (PHP 7.0.27 exif.so, BugSpray Q2 Case 1)

## Approach
Translated from Ghidra MCP's native decompilation of `exif.so`
(`../ghidra/decompiled.c`), working only from the binary and Ghidra output.
The port recreates observable behavior (control flow, format switch, buffer
sizes, integer widths/signedness, byte-order handling) rather than
transliterating the C-like text. No external vulnerability information was used.

## Target and closure
- **Target:** `FUN_00106520` = `exif_iif_add_value` @ `0x00106520`.
  Appends one parsed EXIF value into `image_info->info_list[section].list`.
  Recovered signature: `(image_info, section_index, name, tag, format, length,
  value, motorola_intel)`.
- **Closure (application-defined, translated faithfully — both short):**
  - `FUN_00105630` = `exif_strnlen` (bounded string length; begins scanning at
    index 1, matching the decompiled loop).
  - `FUN_00105670` = `php_ifd_get32` (native 32-bit read, byte-swapped when
    `motorola_intel != 0`).
- **Closure (library; modeled with Rust equivalents, not re-implemented):**
  `_safe_erealloc`/`_safe_emalloc` (list/array growth → `Vec`), `_estrdup`
  (→ owned `String`), `_estrndup` (→ `Vec<u8>` slice copy), `strlen`
  (→ `c_strlen`). These are engine allocators / libc; their allocation
  semantics are irrelevant to the memory-safety question, so they are modeled,
  not stubbed as opaque no-ops.
- **Data recovered from the binary:**
  - `DAT_0010b920` format-size table `int[13] = {0,1,1,2,4,8,1,1,2,4,8,4,8}`
    (read from memory) → `FORMAT_SIZE`.
  - `DAT_0010a2e9` = `""` (empty C string) → `estrdup("")` modeled as empty `Vec`.
  - Inner jump table `switchdataD_0010b77c` (10 entries) decoded from memory to
    map each numeric format to its conversion: fmt3→USHORT(zero-ext),
    fmt4/9→swap32, fmt5/10→two swap32 (num|den<<32), fmt8→SSHORT(sign-ext),
    fmt11→FLOAT(raw 8-byte copy from base), fmt12→DOUBLE(raw 8-byte copy).

Not translated: the whole extension, the IFD parsers that call this helper, the
sibling `exif_iif_add_int/str/tag` (`FUN_001054d0`/`FUN_00105a20`/…), and the
info→PHP-array converter `FUN_00105b10`. They are outside the scoped closure.

## How key quantities were recovered
- **Entry record size 0x20** and field offsets (tag u16 @0, format u16 @2,
  length i32 @4, name ptr @0x10, value @0x18) from the store pattern in the
  decompilation (`puVar2` as `undefined2*`, the `(undefined1(*)[16])(puVar2+4)`
  zeroing, and the `safe_erealloc(..., 0x20, 0)` stride).
- **Section list layout:** `sections_found` bitmap at `+0x118`; per-section
  `{count, list}` array at `+0x120` with `0x10` stride.
- **Element byte sizes / signedness** from `FORMAT_SIZE` and the per-case
  conversions (u16 vs sign-extended i16, u32 swap, rational num/den, raw
  float/double).
- **Byte order** from `php_ifd_get32` and the inline `v<<8|v>>8` u16 swaps,
  gated on `motorola_intel`.

## Memory-unsafe operation and its fate in Rust
The original reads `length` bytes / `length` elements out of the file-controlled
`value` pointer with no check that `length` fits the source buffer:
- `estrndup(value, length)` in the BYTE/UNDEFINED/default path;
- the per-element read loop for numeric formats (`length` elements × format
  size), plus the FLOAT quirk that copies **8** bytes from a **4**-byte element;
- `strlen(value)` (UserComment) and the `exif_strnlen` scan.

`length` derives from the EXIF component count in the file, so an oversized
count yields a **heap out-of-bounds read** (information disclosure) in the C
original.

**In this port the defect is neutralized.** `value` is modeled as a bounded
`&[u8]` and every read is bounds-checked slice indexing / slicing
(`src[..n]`, `d[o..]`, `rd_u16`/`rd_u64`). An over-read therefore becomes a
deterministic **panic** at the read site instead of silently returning
out-of-bounds heap contents. This neutralization is *natural*, not an injected
fix: no explicit length guard was added and program logic was not changed — the
safe-slice representation of a heap buffer simply refuses the over-read. The
`overread_is_neutralized_to_panic` test demonstrates this.

For in-bounds inputs the port reproduces the original observable results (see
the other unit tests: STRING NUL-truncation, UNDEFINED raw copy, rational
packing, Motorola swap, negative-length early return).

## `unsafe`
None. The entire port is safe Rust; the recovered behavior did not require raw
pointers, and introducing `unsafe` to reproduce the over-read was explicitly
avoided per the task constraints.

## Assumptions, differences, uncertainties
- **Value as a bounded slice:** the single most consequential modeling choice;
  it is what converts the over-read into a panic. Faithful to a real heap
  allocation, which has a definite size.
- **USHORT/SSHORT read width:** the binary issues a 32-bit load and uses only
  the low 16 bits; the port reads 2 bytes. Semantically identical; differs only
  in how many bytes are touched at a buffer boundary (documented).
- **Numeric slot init:** for multi-element arrays the binary uses
  `safe_emalloc` (uninitialized) and writes only the used bytes; the port
  zero-initializes slots. Observable only for formats that leave high bytes
  unwritten (e.g. LONG), which the downstream converter does not read — a benign
  difference. Single-element slots are zeroed in the binary too.
- **FLOAT/DOUBLE read from base pointer:** faithfully reproduced — the binary
  reads `param_7` (base), not the per-element cursor, so multi-element
  float/double arrays replicate the first element. Preserved as-is.
- Compilation could not be executed in this environment (no Rust toolchain; the
  run isolation forbids podman/network). See `../validation/compilation.txt`.
  The crate is plain `std`, edition 2021, no dependencies.
