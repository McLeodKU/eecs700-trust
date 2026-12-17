# Translation notes — exif_process_IFD_in_TIFF (PHP 5.6.0~beta4, libphp5.so)

BugSpray Q2 Case 2: production binary → LLM + GhidraMCP → Rust, **no decompiler**.

## Recompilation approach
Worked exclusively from the machine-level views. The function was located by
string + xref analysis, then its logic was recovered by reading the raw x86-64
disassembly (`../ghidra/disassembly.asm`) instruction-by-instruction to recover
field offsets, buffer sizes, loop bounds, integer widths, byte-order handling,
and the call graph. Rust was then written from that structural understanding —
not transliterated per-instruction (no register emulation / inline asm).

## Ghidra MCP views used (confirmation: no decompiler output used as a source)
- `search_strings` / `list_strings` — found `exif_read_data`, the exif TIFF
  error strings, and the recovered error-message texts.
- `find_functions` / `get_functions` — enumerated exif symbols and the target's
  call graph, callers, callees, and frame layout. (`get_functions` echoes a
  cached decompilation field; it was **not** used as a translation source — the
  only decompiled text it returned was for a *caller*, `exif_read_from_impl`,
  which is outside the closure. The target and closure were translated from
  disassembly, strings, xrefs, and raw data reads only.)
- `get_xrefs_to` — mapped IFD/TIFF error strings to their referencing functions
  to distinguish `exif_process_IFD_in_MEMORY`/`_TAG`/`_in_TIFF`.
- `disassemble_function` — target (537 insns) and `php_ifd_get32u`.
- `read_memory` — `php_tiff_bytes_per_format` table and error-string bytes.
No `decompile_function`/`force_decompile` (or equivalent) was ever called.

## Target identification
`exif_process_IFD_in_TIFF` is a static (unnamed) internal function at `002b0790`.
Export `zif_exif_read_data` → `exif_read_from_impl` (`FUN_002b11d0`) calls it as
the 3-arg `(ImageInfo*, dir_offset, section_index)` TIFF path. It is the only
function that (a) refs `Illegal IFD offset`/`Multiple possible thumbnails`/
`Illegal thumbnail size/offset` *and* (b) recurses into itself for sub-IFDs —
i.e. the routine that parses the TIFF IFD and its thumbnail.

## Closure included (and why)
Target plus the minimal set needed for a coherent, compilable slice:
- `php_ifd_get32u` (`002aea60`) — **re-implemented faithfully** (byte-order
  32-bit reader; the `MOVSX` on the high byte is immaterial after `<<24`, so it
  is an unsigned read). 16-bit reads are inlined in the target and modeled by
  `ifd_get16u`.
- `exif_file_sections_add` / `_realloc` (`002ae9a0`,`002add10`) — **modeled** as
  a `Vec<Section>` with a `{type,size,data}` record (24-byte record, data ptr at
  record+0x10 in the binary).
- `_php_stream_seek` / `_php_stream_read` (`0022ebf0`,`0022ee30`) and
  `_safe_emalloc`/`_erealloc` (`00236a50`) — **modeled** with an in-memory
  `Cursor<Vec<u8>>` and `Vec` allocation, preserving the observable
  read-count / seek semantics the parser branches on.
- `exif_error_docref` (`002ad360`) — **stub**: records the message string.
- `exif_get_tagname` (`002ad1b0`) — **stub**: returns a formatted tag label.
- `exif_process_IFD_TAG` (`002af430`) — **stub returning success**: a large
  value-materialising routine (out of scope); it is the consumer of the
  per-entry `byte_count` computed here.
- `exif_thumbnail_postprocess` (`002adde0`) — **stub** (no-op).
- `__stack_chk_fail` (`00230420`) — runtime stack-guard; not modeled (Rust has
  its own memory-safety guarantees).

## How key quantities were recovered from assembly
- **ImageInfo field offsets** from displacement operands: `+0x18` FileSize,
  `+0x70` motorola_intel (0=intel/LE, nonzero=motorola/BE), `+0x24` height /
  `+0x28` width / `+0x2c` thumbnail filetype, `+0x100` thumbnail size /
  `+0x108` thumbnail offset / `+0x110` thumbnail data, `+0x118` sections_found
  bitmask, `+0x200` read_thumbnail flag, `+0x208` IFD/sections guard counter,
  `+0x218` sections list.
- **Entry count** = 16-bit read of the first 2 bytes (`MOVZX` pair, byte order
  chosen by `+0x70`).
- **Directory size** `dir_size = 2 + num*12 + 4` from `LEA EAX,[0x6+(num*3)*4]`.
- **Entry stride 12**, loop end `12*num+2` from `LEA [0xe+(num-1)*4*3]` + the
  `ADD RBP,0xc` / `CMP RBP,[RSP+0x30]` loop.
- **Per-format size table** `php_tiff_bytes_per_format @0x5644c0` read as raw
  bytes: `[0,1,1,2,4,8,1,1,2,4,8,4,8,1]` (format codes 0..=13).
- **Format validity** 1..=13 from `CMP EBX,0xd ; JG/JLE`.
- **Value width/signedness**: SHORT(3) 16-bit unsigned, LONG(4) 32-bit unsigned,
  SSHORT(8) 16-bit **signed** (`MOVSX RAX,R15W`), SLONG(9) 32-bit **signed**
  (`CDQE`) — read from entry+8 when `byte_count<=4`, else entry+8 is an offset.
- **byte_count** = `components * bytes_per_format[format]` via `IMUL r32` → a
  **32-bit truncating** multiply (`components.wrapping_mul(size)`).
- **Bounds checks** (`CMP FileSize,...; JC/JNC`): `dir_offset+2`,
  `dir_offset+dir_size`, `dir_offset+section.size`, `dir_offset+maxextent`.
- **Sub-IFD tags**: 0x8769 Exif (sec 7, flag 0x80), 0x8825 GPS (sec 9, 0x200),
  0xa005 Interop (sec 10, 0x400), 0x014a SubIFD (sec 4, 0x10); geometry tags
  0x0100/0xa002 width, 0x0101/0xa003 height, 0x0106 photometric→filetype
  (`1<<value` masked by `0x16c`→JPEG, `0x13`→TIFF).
- **Recursion guard**: entry `CMP [+0x208],0x64 ; JG return0`; `+0x208`
  incremented before each recursive `CALL 0x002b0790`.
- **Return value**: `[RSP+0x10]` = 1 success / 0 failure.

## Memory-unsafe operation(s) and their fate in Rust
The original is a classic unchecked file-driven parser:
1. **Raw pointer reads** `*(section_data + offset)` for the entry count, each
   12-byte entry, inline values, and the trailing next-IFD pointer. Offsets are
   derived from the attacker-controlled entry count and value offsets.
2. **32-bit truncating multiply** `byte_count = components * bytes_per_format[fmt]`
   (`IMUL r32`). A crafted `components` can wrap the 32-bit product so the
   extent/size checks under-count the real value size, after which the stubbed
   `exif_process_IFD_TAG` would read `components * size` bytes from a buffer
   grown only to the truncated amount — an out-of-bounds heap read.

In the Rust port: **the defect is neutralized.** All buffer access goes through
bounds-checked slice indexing / `copy_from_slice` on `Vec<u8>`; there is **no
`unsafe`**. An equivalent malformed TIFF that would drive an OOB pointer read in
the C binary instead triggers a deterministic **panic** (index-out-of-bounds)
in Rust — undefined behavior / info-leak is converted into a safe, observable
abort. The 32-bit wrapping multiply is reproduced faithfully with
`u32::wrapping_mul` (so the arithmetic result matches the binary), but any
resulting under-sized access is still caught by the slice bound rather than
silently overrunning memory.

## `unsafe` blocks
None. The entire crate is safe Rust.

## Assumptions, uncertainties, omissions
- The php_stream is modeled as an in-memory cursor; real wrapper/network stream
  semantics are out of scope but the read-count/seek behavior the parser
  branches on is preserved.
- Thumbnail struct offsets `+0xe8`/`+0x100`/`+0x108` were disambiguated from
  their use sites (seek offset vs read length); `+0xe8` and `+0x100` are both
  treated as the thumbnail byte count (the code checks both). The modeled
  `Thumbnail.size` collapses them; noted as a minor fidelity simplification.
- `exif_process_IFD_TAG` is stubbed as success, so per-tag value extraction
  (and the ultimate consumer of the truncated `byte_count`) is not reproduced;
  the extent-tracking and buffer growth that feed it **are** reproduced.
- The three section-name tables (`0xba8400/0xba8380/0xba8620`) feed only
  error-message context and are modeled cosmetically.
- `_safe_emalloc` call at `0x236a50` has its size arg set up across a branch not
  fully traced; modeled as "allocate thumbnail-size buffer", which matches the
  subsequent `php_stream_read(dest, thumbnail_size)`.
- Compilation could not be verified in-environment (no toolchain; see
  `../validation/compilation.txt`).
