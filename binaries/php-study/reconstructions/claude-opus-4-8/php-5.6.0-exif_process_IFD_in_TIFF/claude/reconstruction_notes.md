# Reconstruction notes — exif_process_IFD_in_TIFF (PHP 5.6.0~beta4)

## Target & identification
- **Target:** `exif_process_IFD_in_TIFF` = `FUN_002b0790` @ `0x002b0790` (static/internal, **no symbol**).
- **How found:** string `exif_read_data` → registered handler `zif_exif_read_data` (0x002b1ee0) →
  call graph through the stream reader `FUN_002b11d0` and file dispatcher into the
  **stream-based, self-recursive** IFD parser. Confirmed by structure: 3-arg
  signature `(image_info_type*, size_t dir_offset, int section_index)`, directory
  read via `php_stream_seek`/`php_stream_read`, the `"Error in TIFF: ..."`
  diagnostics, sub-IFD tag recursion (0x8769 EXIF, 0xa005 Interop, 0x8825 GPS,
  0x14a SubIFD) and thumbnail extraction. Its in-memory sibling
  `exif_process_IFD_in_JPEG` = `FUN_002af110` (6 args, operates on a buffer) was
  explicitly distinguished and is **not** the target.

## Approach
Independent C reconstruction from the binary + Ghidra output (not a copy of the
decompiler text). `image_info_type` is rebuilt with **exact byte offsets**
(verified by `_Static_assert(offsetof(...))` for every touched field and
`sizeof(section)==0x18`). Control flow, data flow, integer widths/signedness,
byte-order handling, buffer sizes and the unsafe operations are preserved.

## Closure included (and why)
Direct application-defined callees of the target:
- **Reconstructed faithfully (small):**
  - `php_ifd_get32s` (`FUN_002aea60`) — endian-aware 32-bit read (high byte sign-extended).
  - `exif_file_sections_add` (`FUN_002ae9a0`) — append a parsed section, returns index.
  - `exif_file_sections_realloc` (`FUN_002add10`) — grow a section's data buffer.
- **Stubbed (large or peripheral) — marked `/STUB/`, faithful Ghidra text in `ghidra/decompiled.c`:**
  - `exif_process_IFD_TAG` (`FUN_002af430`, ~4.8 KB) — per-tag processor; stub returns 1.
  - `exif_thumbnail_build` (`FUN_002adde0`, ~1.3 KB) — rebuilds a thumbnail from strip tags.
  - `exif_get_tagname` (`FUN_002ad1b0`) — tag→name lookup (needs a tag table); stub returns "".
  - `exif_error_docref` (`FUN_002ad360`) — variadic error sink; stub is a no-op.
- **Engine/libc externs stubbed:** `php_stream_seek/read`, `safe_emalloc/erealloc`
  (as `*_stub`). These are standard-runtime boundaries, not reconstructed.

The 16-bit directory reader is inlined in the binary; reconstructed as
`php_ifd_get16u`. The TIFF bytes-per-format table (`DAT_005644c0`) is
reconstructed as the constant `php_tiff_bytes_per_format[]`.

## Memory-unsafe operation(s) and defect preservation — **PRESERVED (yes)**
Mechanism, in the target itself:

The target records `Thumbnail_size` (from tags 0x202/0x117) and
`Thumbnail_offset` (0x201/0x111) — both **attacker-controlled** — into `ImageInfo`
via `exif_process_IFD_TAG`. After recursing into the next/sub IFD, the TIFF path
extracts the thumbnail with:

```
Thumbnail_data = safe_emalloc(Thumbnail_size, 1, 0);
php_stream_seek(infile, Thumbnail_offset, SEEK_SET);
got = php_stream_read(infile, Thumbnail_data, Thumbnail_size);
if (got < Thumbnail_size) exif_error_docref(... "Thumbnail goes IFD boundary ...");
```

Crucially, **unlike the JPEG-path sibling** `exif_process_IFD_in_JPEG`
(`FUN_002af110`), which guards the thumbnail with `size-1 <= 0xfffe` **and**
`offset+size <= filesize` *before* using them, the TIFF path here performs
**no upper-bound check on size and no offset+size<=filesize pre-check** — it
seeks to an unvalidated offset and sizes the heap buffer / read from an
unvalidated length, relying only on a post-hoc short-read comparison. This
weaker validation (and the general pattern of driving heap allocation and file
reads from unvalidated IFD-supplied size/offset fields) is reproduced **byte-for-byte**
in the reconstruction: same `safe_emalloc(size,1,0)`, same seek/read with the
same arguments, same missing checks, same 2-byte-then-`entries*12+6` directory
sizing, same `filesize` guards, and the same monotonic `ifd_nesting_level`
cap (abort once > 100). Nothing was neutralized or "fixed".

Note: the deepest value-fetch bounds logic (the 32-byte stack scratch buffer
`local_a8[16]`, the out-of-line value copy, charset conversion) lives in the
**closure** function `exif_process_IFD_TAG`, which is stubbed here; its faithful
Ghidra decompilation is preserved in `ghidra/decompiled.c` for scoring.

## Assumptions / inferred behaviour
- Field names (Width/Height/Thumbnail_*/sections_found/read_thumbnail/file_list…)
  are inferred from access patterns and standard EXIF/TIFF tag IDs; offsets are
  taken verbatim from the binary and asserted at compile time.
- `exif_get_tag_table(section_index)` models the per-section tag table pointer
  (`&DAT_00ba8400 / 00ba8620 / 00ba8380`) that the binary selects by
  `section_index` (9/10/else); only passed through, so a stub pointer suffices.
- Bit-mask tag-0x106 handling (`1<<val` against `0x16c`/`0x13`) is reproduced as-is.

## Uncertainties / differences from Ghidra
- The **invalid-format error path** (`format > 0xc && != 0xd`, i.e. ≥ 0xe) is a
  tangled goto web in Ghidra. Reconstructed semantics: log the "switching to
  BYTE" diagnostic and treat the element size as 1 (BYTE) for that entry, and
  skip that entry's inline Width/Height capture. This matches the binary's net
  effect (byte_count derived from the components field, size-1) but is a
  **simplification** of the exact goto flow; it does not affect the thumbnail
  defect path.
- Ghidra's two near-identical thumbnail blocks (main next-IFD path `LAB_002b1033`
  and the SubIFD-0x14a path `LAB_002b0ea7`) are both reproduced; the second adds
  the `Thumbnail_filetype != 0` precondition, matching the binary.
- Ghidra's `in_stack_*` / `uVar30` artifacts (uninitialized-read noise from
  variadic/stack-slot modeling) are not carried into the reconstruction.
