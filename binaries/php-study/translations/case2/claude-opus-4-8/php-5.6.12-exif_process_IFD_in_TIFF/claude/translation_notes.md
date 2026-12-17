# Translation notes — exif_process_IFD_in_TIFF (PHP 5.6.12, Case 2)

Binary: `libphp5.so` (era 2.4.16), ELF x86:LE:64, SHA-256
`9a6bddd9a5d385f0900df2b3b6d0fe47103c2299804dcec7123714d9853759b9`.
Target: `FUN_002b2500` (unnamed in the binary) = `exif_process_IFD_in_TIFF`.

## Recompilation approach
Read the program only through Ghidra's **machine-level** views and wrote Rust
directly from that understanding. **No decompiler tool was invoked** and no
C/pseudo-C stepping stone was produced — not in a file and not in reasoning.

GhidraMCP views used:
- **strings / search_strings**: `exif_read_data`, `zif_exif_read_data`,
  `zif_exif_thumbnail` and the TIFF error-message strings.
- **xrefs / call graph** (`get_functions` with `callees`/`callers`, verified
  `decompiled:false` in every response): mapped the exif cluster at
  0x2aed20–0x2b3bf0 and isolated the recursive stream-reading IFD parser.
- **disassembly** (`disassemble_function`): the authoritative source for all
  control/data flow (saved verbatim in `ghidra/disassembly.asm`).
- **data / read_memory**: the format-size table at 0x581ca0 and the `.rodata`
  error strings.

## Why this is the target, and the closure
`exif_read_data`/`exif_thumbnail` are named engine wrappers; the internal
static exif parsers are unnamed `FUN_*`. `FUN_002b2500` is recursive, seeks and
reads the `php_stream` (`_php_stream_seek`/`_php_stream_read`), registers a file
section via `exif_file_sections_add`, dispatches the sub-IFD tags
(ExifIFD 0x8769, GPS 0x8825, Interop 0xa005, SubIFD 0x14a) by recursing into
itself, follows the next-IFD link, and loads the thumbnail — i.e. it is the
routine that "parses the TIFF IFD and its thumbnail".

Minimal closure (callees that make the target coherent / compilable):

| addr | role in binary | handling |
|------|----------------|----------|
| FUN_002b0170 | `exif_file_sections_add` (safe_erealloc list + safe_emalloc data) | recompiled |
| FUN_002af9d0 | `exif_file_section_realloc` (grow section data; err if sn undefined) | recompiled |
| FUN_002af580 | `php_ifd_get32u` (`MOV EAX,[p]`; `BSWAP` iff motorola) | recompiled |
| FUN_002aeed0 | `exif_get_tagname` (tag-table lookup / `0x%04X` fallback) | stub |
| FUN_002af110 | `exif_error_docref` (-> `php_verror`) | stub |
| FUN_002b0230 | `exif_thumbnail_build` (rebuild TIFF-strip thumbnail) | stub |
| FUN_002b1160 | `exif_process_IFD_TAG` (4919-byte per-tag value extractor) | stub |

16-bit `php_ifd_get16u` is **inlined** in the binary (`MOVZX`, plus `ROL r,8`
when motorola); recompiled inline as a helper.

### Stubs — what they stand in for
- **exif_process_IFD_TAG** (4919 bytes): extracts one entry's typed value and
  appends it to the image-info value list (incl. MAKERNOTE/user-comment/unicode
  sub-handling). Out of the target's minimal closure; stubbed to its
  success return (0). This is relevant to the defect discussion below.
- **exif_thumbnail_build**: only runs for TIFF-strip thumbnails (filetype 7/8);
  stubbed no-op.
- **exif_get_tagname / exif_error_docref**: naming and diagnostics only; no
  effect on parse data flow. Stubbed to a formatted string / `eprintln!`.
- `php_stream_*`, `safe_emalloc/erealloc`, `memcpy/memmove`: modelled with Rust
  std equivalents (`Stream` over `Vec<u8>`, `Vec` + slice copies).

## How key quantities were recovered from assembly
- **Struct offsets** (from `[R12+off]` accesses): infile +0x00, FileSize +0x18,
  thumb height +0x24, width +0x28, photometric-flag +0x2c, motorola_intel +0x70,
  thumb filetype +0xe8, Thumbnail.offset/size/data +0x100/+0x108/+0x110,
  sections_found +0x118, read_thumbnail +0x200, ifd_nesting_level +0x208,
  file.count +0x210, file.list +0x218. A `file.list` entry is 24 bytes
  (`LEA r,[r+r*2]; SHL r,3`): type@+0, size@+8, data@+0x10.
- **Buffer sizes**: directory size `dir_size = 2 + num_entries*12 + 4`
  (asm `EAX=num*3; EAX=6+EAX*4`). The section buffer is allocated to 2, grown to
  `dir_size`, and grown again to `extent` for contiguous out-of-line values.
  Thumbnail buffer = `Thumbnail.size` bytes. All reproduced exactly.
- **Integer widths/signedness**: entry count u16; tag u16; format u16 (index,
  valid 0..13); components u32; value-offset u32 (zero-extended, `MOV EAX,EAX`);
  byte_count via a 32-bit `IMUL` (modelled with `wrapping_mul`). Inline typed
  values: SHORT u16, LONG u32, SSHORT i16 sign-extended (`MOVSX`/`CDQE`), SLONG
  i32 sign-extended (`CDQE`).
- **Byte order**: `motorola_intel` (+0x70); 0 => little-endian, non-zero =>
  big-endian (BSWAP / ROL). Applied in both 16- and 32-bit readers.
- **Format-size table**: read from 0x581ca0 =
  `{0,1,1,2,4,8,1,1,2,4,8,4,8,1}`.
- **Tag constants / flag bits**: 0x100/0xa002 width, 0x101/0xa003 height, 0x106
  photometric (bit tests `0x16c` -> flag 1, `0x13` -> flag 0); sub-IFD tags and
  their `sections_found` OR-bits 0x80/0x200/0x400/0x10; section marks 7/9/0xa/4.
- **Recursion guard**: `CMP [R12+0x208],0x64 ; JG return` => bail when
  `ifd_nesting_level > 100`; `ADD [R12+0x208],1` before every recursive call.
- **Bounds checks** (all reproduced, each returning 0 + a docref on failure):
  `FileSize >= dir_offset+2` (start-of-IFD), `>= dir_offset+dir_size`
  (IFD dir), `>= dir_offset+section.size` (IFD), `>= dir_offset+extent`
  (IFD + out-of-line block).

## Control-flow shape reproduced
1. nesting guard + start-of-IFD size check;
2. add section, seek, read 2-byte count, compute `dir_size`, size check,
   realloc, read directory, read next-IFD offset from the last 4 bytes;
3. if `num_entries==0`, jump to the tail;
4. **loop 1**: scan entries → set width/height/photometric flag, accumulate the
   contiguous `extent` (`value_offset == dir_offset+extent` ⇒ grow by
   `byte_count`); illegal format code ⇒ warn and treat as BYTE;
5. size checks, then load the extra `extent-dir_size` bytes;
6. **loop 2**: ExifIFD/GPS/Interop/SubIFD recurse (nesting++), SubIFD may also
   trigger a strip-thumbnail read; all other tags → `exif_process_IFD_TAG`;
7. **tail**: follow next-IFD (unless inside a SubIFD), then load the
   end-of-IFD thumbnail (alloc `size`, seek, read; short read ⇒ "Thumbnail goes
   IFD boundary…"); return 1.

## Memory-unsafe operations and their fate in Rust
In C these parse a stream of **attacker-controlled** offsets/sizes into raw
`char*` buffers via pointer arithmetic and `memcpy`/`php_stream_read`. In this
port:
- The directory and out-of-line value block are `Vec<u8>` sized exactly to the
  recovered `dir_size`/`extent`; every entry and value read is a **bounds-checked
  slice index**. A malformed `num_entries`/offset that would walk past the
  buffer in C becomes a **panic**, not silent OOB memory disclosure.
- `Stream::read` **clamps** to the backing buffer and returns the real count, so
  an over-long directory/thumbnail read cannot read past end-of-file; the
  original `filesize` checks are still reproduced faithfully (so the *control
  flow* — including the error returns — is preserved).
- The thumbnail buffer is a `Vec<u8>` of `Thumbnail.size`; the copy into it is
  length-checked.

**Verdict: the memory-safety defect is neutralized in the recompiled target
(yes).** No `unsafe` was used anywhere — the control/data flow is expressible in
safe Rust, so there was no need to reach for raw pointers to reproduce a bug,
and I deliberately did not. Safe Rust semantics (slice bounds checks + clamped
reads + typed/sign-extended integers) convert the would-be OOB into a
panic/clamp while keeping observable behavior (returns, field updates,
`sections_found`, dimensions, error paths).

**Caveat (scope-honest):** the per-tag typed-value extraction that is the usual
locus of the historical exif IFD out-of-bounds read lives in
`exif_process_IFD_TAG` (FUN_002b1160), which is a **documented stub** here, so
this verdict covers the recompiled target slice, not that callee.

## `unsafe` blocks
None. The entire port is safe Rust.

## Assumptions, uncertainties, ambiguities
- `exif_process_IFD_TAG`'s argument tuple (offset_base, ifd_len, displacement,
  section_index, read-next flag) was read from the `FUN_002b1160` call site
  (6 args incl. two stack pushes); since the callee is stubbed, the exact
  stack-arg semantics do not affect behavior here. Noted as an uncertainty.
- Parsing is done from an owned **snapshot** (`buf`) of the section buffer so
  recursive calls can borrow `&mut ImageInfo`. The bytes are identical to what
  the binary parses in place; this is a borrow-checker accommodation, not a
  behavioral change.
- The "illegal format code → switch to BYTE" path is modelled as
  size=1 (BYTE) after emitting the warning; the binary's exact re-read of the
  components field on that path is folded into the same component handling.
- Field +0xe8 is read as the thumbnail image type (gates the strip-thumbnail
  build, which expects 7/8); recovered from the `SUB EAX,7; CMP EAX,1; JA`
  pattern in `exif_thumbnail_build`.
- The `extent` contiguity heuristic (`value_offset == dir_offset+extent`) is
  transcribed exactly from 0x2b2769–0x2b279a; its practical effect is to grow
  the buffer only for values laid out immediately after the directory.
