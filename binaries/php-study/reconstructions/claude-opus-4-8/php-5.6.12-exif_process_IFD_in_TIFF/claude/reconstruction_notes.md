# exif_process_IFD_in_TIFF — reconstruction notes (BugSpray Q1)

- **Binary:** `libphp5.so` (PHP 5.6.12 engine, exif statically linked, stripped of internal symbols)
- **Target:** `exif_process_IFD_in_TIFF` = `FUN_002b2500` @ `0x002b2500`, x86-64 LE ELF .so
- **Model:** claude-opus-4-8

## Identification
The target carries no symbol. It was reached from the ASCII string `exif_read_data` /
`zif_exif_read_data` → the named PHP handler `zif_exif_read_data` (0x002b3bf0) → its
file-reading wrapper `FUN_002b2fd0` → the self-recursive, stream-reading routine with the
3-argument signature `(image_info_type*, size_t dir_offset, int section_index)` that parses
the TIFF IFD. Confirmed by its TIFF-only diagnostic strings (`"Error in TIFF: filesize(x%04X)
less than start of IFD dir(x%04X)"`, `"... less than size of IFD dir"`, `"Read from TIFF:
tag(...)"`), its thumbnail handling, and its recursion into EXIF(0x8769)/Interop(0xa005)/
GPS(0x8825)/SubIFD(0x14a) via re-entry with section indices 7/10/9/4.

## Approach
Independent C reconstruction from the binary + Ghidra output. Instead of raw offset casts,
a reconstructed `image_info_type` is used whose field byte-offsets are pinned with
`_Static_assert(offsetof(...)==...)` (all pass), so the reproduced pointer arithmetic matches
the binary exactly. The two-pass IFD parse, integer widths/signedness, the `12*num+6`
directory-size formula, the out-of-line extent arithmetic, the (weak) bounds checks, the
nesting-depth guard (`< 0x65`), the thumbnail read, and sub-IFD recursion are preserved.

## Closure included (and why)
Direct application-defined callees of the target only:

| func | identity | treatment | reason |
|------|----------|-----------|--------|
| FUN_002af580 | `php_ifd_get32u`/`get32s` | **reconstructed** | tiny; central to data flow (offset/count reads) |
| FUN_002b0170 | `exif_file_sections_add` | **reconstructed** | short; allocates the IFD section buffer |
| FUN_002af9d0 | `exif_file_sections_realloc` | **reconstructed** | short; resizes the buffer that is then stream-read into |
| FUN_002b1160 | `exif_process_IFD_TAG` | **stub** | 4919 bytes, own closure (multibyte, makernote, IFD-in-JPEG); sibling parser, not the target |
| FUN_002b0230 | TIFF thumbnail builder | **stub** | 1515 bytes; secondary post-processing of the thumbnail |
| FUN_002af110 | `exif_error_docref` (variadic) | **stub** | logging only; no memory effect on the slice |
| FUN_002aeed0 | `exif_get_tagname` | **stub** | only formats error-message text |

`php_ifd_get16u` is added as a small helper: the binary performs 16-bit directory reads
inline (byte-swapped) rather than through a called function; the helper yields identical
values and collapses the duplicated endian branches. Standard-library calls
(`memcpy`/`memmove`/`malloc`/`realloc`) and the engine stream API
(`php_stream_read`/`php_stream_seek`/`safe_emalloc`) are used via externs; trivial harness
stubs for them are provided under `#ifdef EXIF_SLICE_HARNESS` only.

## Memory-unsafe operation(s) and whether the defect is preserved
Primary memory-unsafe behaviour in the target, derived purely from analysis:

1. **Out-of-line value extent from attacker-controlled fields (first pass).** For every
   directory entry whose value exceeds 4 bytes, `value_offset = php_ifd_get32u(entry+8)` and
   `byte_count = components * format_size` are read straight from the directory. The running
   IFD extent becomes `value_end - dir_offset` (`value_end = value_offset + byte_count`), and
   is left unchanged **only** in the exactly-contiguous, in-range case
   (`value_offset == dir_offset + extent && value_end <= dir_offset + extent`). The resulting
   `extent` is then (a) used to grow the section buffer and stream-read `extent - ifd_size`
   more bytes, and (b) passed as the `IFDlength` bound together with `offset_base =
   dir - dir_offset` into `exif_process_IFD_TAG`, which governs that function's subsequent
   pointer/`php_stream_read` of `byte_count` bytes from `offset_base + value_offset`. The
   checks here are weak (filesize comparison + a narrow contiguity test), permitting
   out-of-bounds reads against the mapped directory buffer. This is the classic EXIF TIFF
   IFD out-of-bounds read.

2. **Thumbnail fetch.** `Thumbnail_offset`/`Thumbnail_size` come from directory tags
   (0x111/0x117 or 0x201/0x202). The code does `safe_emalloc(Thumbnail_size)` then
   `php_stream_seek(Thumbnail_offset); php_stream_read(Thumbnail_size)`, validating the
   offset/size relationship to the file only *after* the read (by checking the returned
   count), not before seeking.

3. **Format-size table index.** The format-code guard admits codes `0..13` while the
   `php_tiff_bytes_per_format` table is defined through code 12; index 13 reads past the
   source table (reproduced faithfully with a padded table).

**Preservation: YES.** The arithmetic, the exact (weak) bounds tests, the directory-size
formula, the buffer-growth-then-stream-read sequence, and the thumbnail read are reproduced
verbatim with matching integer widths/signedness and struct offsets; nothing was sanitized or
reordered. Caveat on *dynamic* reachability: because `exif_process_IFD_TAG` and the thumbnail
builder are documented stubs, an end-to-end OOB is not triggerable by executing this slice
alone — the **target-side contribution to the defect (the offset/length computation and the
unchecked values it forwards) is preserved exactly**; only the stubbed sink functions would
need full reconstruction to observe a crash at runtime.

## Assumptions / uncertainties / differences from Ghidra output
- Field *names* (Width/Height/photometric/Thumbnail_*/sections_*) are inferred from tag
  handling and offsets; their byte offsets are exact (static-asserted). Several structure
  fields outside the target's use are represented only as padding.
- `php_tiff_bytes_per_format` values follow the standard EXIF format-size table (binary
  `DAT_00581ca0`); the table contents were not byte-read from the binary, only its indexing
  pattern and stride (4-byte dwords) were.
- The three opaque tag-name tables (`bc5140`/`bc5360`/`bc50c0`) are represented as opaque
  symbols selected by the same section-index logic as the binary; their contents are not
  reconstructed (only passed to the stubbed `exif_process_IFD_TAG`).
- Endian handling: the binary duplicates each read into Intel/Motorola branches with inline
  byte swaps; the reconstruction routes these through `php_ifd_get16u`/`php_ifd_get32u`,
  producing identical values (behaviour-preserving simplification).
- `exif_error_docref` format-string argument lists are shortened in a few call sites (the
  logger is a no-op stub); this does not affect data/control flow of the target.
