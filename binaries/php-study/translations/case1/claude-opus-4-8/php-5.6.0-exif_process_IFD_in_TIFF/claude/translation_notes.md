# Translation notes — exif_process_IFD_in_TIFF (PHP Case 1, Q2)

Binary: `libphp5.so` (era 2.4.9, PHP 5.6.0~beta4), x86-64 LE ELF shared object.
Target: `exif_process_IFD_in_TIFF` == `FUN_002b0790` @ `0x002b0790`.
Source of truth for the port: `../ghidra/decompiled.c` (GhidraMCP native output).

## Translation approach
Function-scoped, binary → Ghidra C-like → independent Rust. The target is the
recursive TIFF image-file-directory (IFD) parser. I reconstructed the struct
fields and constants it actually touches, translated the target and its short
helpers faithfully, and stubbed the three large/out-of-scope callees. No
`unsafe`, no external crates, Rust 2021.

The decompiler renders the target as one large function with an interleaved
measurement loop and dispatch loop sharing labels (`LAB_002b09d0` …
`LAB_002b0dc2`). I expressed the same computation as two sequential passes over
the directory entries plus the trailing next-IFD/thumbnail epilogue. This is a
structural re-expression, not a behavior change: pass 1 extracts inline
ImageWidth/ImageLength/PhotometricInterpretation and computes the directory's
true extent from external (offset) values exactly as the binary does; pass 2
performs the sub-IFD recursion and per-tag dispatch.

## Target and closure (why each is included)
Target `FUN_002b0790` is the TIFF IFD parser. Its direct application-defined
callees form the minimal closure:

| Ghidra | Role | Rust |
|--------|------|------|
| FUN_002aea60 | `php_ifd_get32` (4-byte reader, motorola/intel) | translated |
| FUN_002ae9a0 | `exif_file_sections_add` | translated |
| FUN_002add10 | `exif_file_section_realloc` | translated |
| FUN_002ad1b0 | `exif_get_tagname` | translated |
| FUN_002ad360 | `exif_error_docref` (varargs logger) | **stub** |
| FUN_002adde0 | `exif_thumbnail_build` (1274 B) | **stub** |
| FUN_002af430 | `exif_process_IFD_TAG` (4870 B) | **stub** |

Engine/libc routines (`php_stream_seek/read/tell`, `safe_emalloc/erealloc`,
`efree`, `memmove`, `strlen`, …) are modeled with Rust `std` equivalents (the
`PhpStream`/`ImageInfoType` in-memory stream and `Vec`), which the prompt
permits. They are not counted in the closure.

## Stubs and what they stand in for
- `exif_process_IFD_TAG` — the giant per-tag processor (its own deep closure:
  FUN_002aec40/002aeab0/002aedf0/002af110/002add90…). Out of the IFD-parser
  scope; stubbed to set the EXIF "section seen" bit (0x4) and return success
  (1), its dominant result, so the target's control flow is preserved. Its own
  nesting guard (`>100`) is kept in summary form.
- `exif_thumbnail_build` — rebuilds a TIFF thumbnail; tangential to the IFD
  parse and depends on further helpers. Stubbed; records that a build was
  requested under the same guard (`thumbnail_filetype` in {7,8}).
- `exif_error_docref` — the engine error sink (`php_verror`). Stubbed to push
  the message onto `ImageInfoType::error_log`, preserving the observable
  "an error was reported" effect.

## How key quantities were recovered
- **IFD entry stride = 12 bytes**, directory layout
  `[count:2][entry:12]×n[next_ifd:4]`, so `dir_size = n*12 + 6` — from the
  `uVar18 * 0xc + 6` expression and the `lVar16 += 0xc` entry step.
- **Section record = 0x18 (24) bytes** `{u32 type; size_t size; void* data}` —
  from `iVar3 * 0x18` indexing and the `+8`/`+0x10` field offsets in
  `exif_file_sections_add`/`realloc`.
- **Nesting guard = 101** — `if (*(int*)(param_1+0x41) < 0x65)` wraps the body;
  `exif_process_IFD_TAG` uses the sibling `> 100`.
- **Endianness** — `motorola_intel` at struct offset 0x70 (`param_1+0xe`);
  flag 0 ⇒ little-endian (inline `*puVar19`), nonzero ⇒ big-endian (inline
  `CONCAT11(b0,b1)`), confirmed by both inline 16-bit reads and
  `php_ifd_get32`.
- **Integer widths/signedness** — SHORT (fmt 3) read unsigned u16; SSHORT
  (fmt 8) sign-extended via `(short)`; LONG/SLONG (fmt 4/9) via the 32-bit
  reader. `components` is signed `(long)iVar5`; `byte_count` is
  `components * format_size`.
- **Bytes-per-format table** `DAT_005644c0` read from the binary (52 bytes):
  `[0,1,1,2,4,8,1,1,2,4,8,4,8]` (standard TIFF). Reproduced as `FORMAT_BYTES`.
- **Struct field offsets** recovered from use sites (byte offsets): FileSize
  0x18, file_type 0x20, motorola_intel 0x70, Thumbnail.height 0x24,
  Thumbnail.width 0x28, is_color 0x2c, thumbnail filetype 0xe8, Thumbnail.size
  0x100, .offset 0x108, .data 0x110, sections_found 0x118, read_thumbnail
  0x200, ifd_nesting_level 0x208, sections count 0x210 / list 0x218. The Rust
  struct is semantic (not ABI-identical); it models only these fields.
- **Sub-IFD tag set / section indices**: 0x8769 EXIF→7 (bit 0x80), 0xa005
  Interop→10 (0x400), 0x8825 GPS→9 (0x200), 0x14a SubIFD→4 (0x10); the next-IFD
  link recurses with section index 4 and is skipped when already index 4.

## Memory-safety: original defect vs. Rust outcome — NEUTRALIZED (yes)
The original reads the IFD count, allocates `n*12+6` bytes, and then walks
entries and their value fields with raw pointers (`puVar19`,
`*(long*)(...)+offset`). External values are fetched at a file `value_offset`
whose validity is expressed only as arithmetic comparisons against `FileSize`;
the format code indexes a fixed 13-entry size table. These are the classic
exif-IFD memory-unsafe shapes: an out-of-range `value_offset`, an
overflowing/odd `byte_count`, or a format code at the table edge can drive an
out-of-bounds read, and the deep recursion is bounded only by the 101 counter.

In the Rust port the equivalent accesses become **bounds-checked slice reads**
(`read16u`, `php_ifd_get32`, directory/section slicing) and **length-checked
stream reads** (`PhpStream::read` returns a short count at EOF rather than
over-reading). The mechanism of neutralization is therefore:
- **slice bounds check / panic** for any entry, value, or extended-region read
  that would go past the buffer (replacing a silent OOB read);
- an explicit **bounds-aware `fmt_bytes()`** accessor that returns 0 for a
  format code outside the table instead of reading adjacent memory (the C code
  indexes the fixed table directly, a latent OOB for code 13);
- the **101-level nesting guard is preserved verbatim**, so unbounded
  recursion is not introduced or removed.

No `unsafe` was needed to reproduce the behavior, because the recovered
control/data flow is ordinary buffer parsing — it maps cleanly onto safe
indexing. Consequently the original's potential out-of-bounds *read* is
converted into a deterministic panic (safe failure), i.e. the memory-safety
defect is neutralized while observable parsing behavior on well-formed input is
preserved.

## `unsafe` blocks
None. The entire port is safe Rust.

## Assumptions, uncertainties, omissions, differences from Ghidra output
- The per-section `tag_table` pointers (`DAT_00ba8400/00ba8620/00ba8380`) feed
  only `exif_get_tagname` inside error strings; the table contents were not
  materialized, so error strings use inline tag hex rather than resolved names.
- `exif_process_IFD_TAG`'s full tag semantics (it is where most EXIF values are
  stored) are not reproduced — it is stubbed. The target's own extraction of
  width/height/photometric and its recursion/thumbnail logic are faithful.
- The illegal-format-code fallback in pass 1 keeps the binary's quirk that the
  running inline `val` (C `local_b8`) is **not** reset per entry (it is zeroed
  once before the loop), matching the decompilation.
- The two-pass restructuring and the use of an owned `dir` clone are behavior-
  preserving conveniences (the C keeps re-fetching the section data pointer
  after each realloc; the bytes are identical).
- Compilation is **unverified**: no Rust toolchain was available and podman/
  network are forbidden by this run's isolation. See
  `../validation/compilation.txt` for the manual static review.
