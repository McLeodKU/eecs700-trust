# Translation notes — `exif_process_IFD_in_TIFF` (PHP 5.6.12, BugSpray Q2 Case 1)

## Target and how it was identified
- **Binary:** `libphp5.so` (ELF x86-64 shared object, era tag apache2 2.4.16), PHP 5.6.12 engine with the `exif` extension statically linked. Stripped of internal symbols; exported `zif_*`/`zm_*` engine functions retain dynamic symbols.
- **Target:** `FUN_002b2500` @ `0x002b2500` == **`exif_process_IFD_in_TIFF`**.
- **Location method:** `zif_exif_read_data` (dynamic symbol) → file reader `FUN_002b2fd0` (opens the stream, `__xstat`/`php_basename`/`php_stream_*`) → `FUN_002b2500`. Confirmed by structure: reads a TIFF IFD at a byte offset, 2-byte entry count with `motorola_intel` byte-swap, 12-byte directory entries, tag dispatch (0x100/0x101/0x106/0x8769/0xa005/0x8825/0x14a), thumbnail offset/size/data fields, and self-recursion for sub/next IFDs. No symbol on the function; name assigned from structure + xref, not read from a table.

## Closure included (and why)
Direct application-defined callees of the target:

| Ghidra | Role | Rust status |
|---|---|---|
| `FUN_002af580` `php_ifd_get32u` | byte-order 32-bit read | translated |
| `FUN_002b0170` `exif_file_sections_add` | append a pseudo file-section | translated |
| `FUN_002af9d0` `exif_file_sections_realloc` | resize a section buffer | translated |
| `FUN_002aeed0` `exif_get_tagname` | tag-name lookup for warnings | translated (name table modelled as empty — see below) |
| `FUN_002af110` `exif_error_docref` | warning logger (variadic) | **stub** (side-effect model) |
| `FUN_002b0230` `exif_thumbnail_build` | rebuild TIFF thumbnail from maker-note parts (1515 B) | **stub** |
| `FUN_002b1160` `exif_process_IFD_TAG` | per-tag value parser (4919 B) | **stub** |

The three stubs are large callees outside the minimal translatable closure; per the task they are faithful stubs with documented stand-in behaviour. `exif_process_IFD_TAG` returns TRUE (the loop-continue path); `exif_thumbnail_build` is a no-op; `exif_error_docref` records the formatted message in `ImageInfo.errors`. `exif_get_tagname` reproduces the formatting/truncation contract but, because the per-section tag-name tables (`DAT_00bc5140/5360/50c0`) are outside the closure, its lookup is modelled as "always undefined" (returns `UndefinedTag:0xNNNN`). None of these affect the control/data flow of the target itself.

## Data structures recovered
- **`ImageInfo`** (`image_info_type`): modelled only at the offsets the target touches — `infile` (`@0x0`), `file_size` (`@0x18`), `motorola_intel` (`@0x70`), `width` (`@0x28`, tags 0x100/0xa002), `height` (`@0x24`, tags 0x101/0xa003), `photometric_flag` (`@0x2c`, tag 0x106), `thumb_filetype` (`@0xe8`), `thumbnail_size/offset/data` (`@0x100/0x108/0x110`), `sections_found` (`@0x118`), `read_thumbnail` gate (`@0x200`), `ifd_nesting_level` (`@0x208`), and `file.count/list` (`@0x210/0x218`).
- **`FileSection`** = `{type:u16, size:usize, data:Vec<u8>}` (binary stride 0x18: `{type@0, size@8, ptr@0x10}`). In C the *array* is `realloc`'d; here it is a `Vec<FileSection>`, and since each section owns its own `Vec<u8>` the directory buffer is never invalidated by appending sections (equivalent to the C `data` being a separate `malloc`).
- **`PhpStream`** = byte buffer + cursor, modelling only `seek(SEEK_SET)` and `read -> count`.

## Key quantities recovered
- **Directory size:** `dir_size0 = num_entries*12 + 6` (2 count + 12·n + 4 next-offset), matching `uVar17*0xc + 6`. Initial section alloc is **2 bytes**, then realloc to `dir_size0`; these exact sizes are preserved.
- **Directory-window growth:** the first pass reproduces the `local_d0` logic — if an offset-form entry's value offset equals `dir_offset + current_size` and its data runs past that, the window grows to `offset+byte_count-dir_offset`, and the extra bytes are read contiguously.
- **Format sizes:** `php_tiff_bytes_per_format` read verbatim from `DAT_00581ca0` = `{0,1,1,2,4,8,1,1,2,4,8,4,8,1}` (14 × int32 LE).
- **Integer widths/signedness:** entry count u16; component count u32; `byte_count = comps * bytes_per` computed with 32-bit wrapping and compared `< 5` unsigned (inline-vs-offset). Inline value capture: type 3 (SHORT) zero-extended, 4 (LONG) zero-extended, 8 (SSHORT) **sign**-extended, 9 (SLONG) **sign**-extended — matching `(ulong)`, `(ulong)(short)`, `(ulong)iVar` in the decompilation.
- **Byte order:** `motorola_intel == 0` ⇒ little-endian (native), else byte-swapped, exactly as `FUN_002af580` and the inline 16-bit reads.
- **Nesting guard:** top-of-function `ifd_nesting_level >= 0x65 (101) ⇒ FALSE`; `ifd_nesting_level += 1` before every recursive descent (next IFD section 4, and sub-IFDs 7/9/10 for 0x8769/0x8825/0xa005, 4 for 0x14a).
- **Thumbnail read:** reproduced at both decompiled sites (0x14a sub-IFD branch; post next-IFD block) with the same guard conjunction (`data==NULL && offset && size && gate`), including the "Thumbnail goes IFD boundary or end of file reached" warning on short read and the subsequent `exif_thumbnail_build` call.

## Memory-safety analysis (Q2)
- **Original unsafe operations in the target:** raw C pointer reads into the heap directory buffer (`*(ushort*)(dir_data+off)`, `php_ifd_get16u/32u` on `dir_data+off`) and the thumbnail `php_stream_read` into a freshly `emalloc`'d buffer. The buffer is sized to hold all `num_entries`, so in-directory reads are in-bounds for well-formed input; the classic EXIF out-of-bounds arises from **offset-referenced** tag values, whose validation lives in `exif_process_IFD_TAG`.
- **What happens in Rust:** every directory/buffer read is bounds-checked slice indexing (`&dir[off..]` via `get16u`/`get32u`). Any access the original would have performed out of bounds becomes a **deterministic panic** rather than a silent OOB read. The thumbnail buffer is a `Vec<u8>` of exactly `thumbnail_size`; `read_into` can never overrun it. **No `unsafe` is used** — the recovered control/data flow is fully expressible in safe Rust, so the bug was not reproduced via `unsafe`.
- **Verdict (target scope):** memory-unsafe reads **neutralized** (converted to panics / bounds checks) within the translated target.
- **Verdict (overall): unclear.** The principal historical memory-safety defect of this EXIF path is the pointer-offset handling in `exif_process_IFD_TAG`, which is included only as a documented stub and therefore not translated or exercised here. A full-fidelity statement would require translating that callee too.

## Assumptions, uncertainties, differences from the decompilation
- `exif_error_docref`/`exif_thumbnail_build`/`exif_process_IFD_TAG` are stubs (above); their internal effects are not modelled.
- Ghidra artifacts (`extraout_RDX`, the single-arg `FUN_002af580(puVar1+4)` call missing its `motorola` operand) are decompiler noise; the recovered semantics (4-byte offset read respecting byte order) were used.
- Field names at offsets `@0x2c` (photometric flag), `@0xe8`, `@0x200` are inferred from use, not from symbols; their exact PHP identifiers are uncertain but their observable behaviour is preserved.
- The `main()` harness builds one benign little-endian TIFF (single SHORT `ImageWidth`) purely to exercise the slice; it is **not** an exploit or PoC.

## Build
Rust 2021, std only, no dependencies, no `unsafe`. See `../validation/compilation.txt` — no host `cargo`/`rustc` was available and this run's isolation forbids podman, so `cargo build` was not executed; the crate was reviewed by hand for buildability.
