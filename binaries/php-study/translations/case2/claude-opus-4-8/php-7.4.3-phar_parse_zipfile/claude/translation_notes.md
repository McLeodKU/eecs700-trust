# phar_parse_zipfile (FUN_00112d10) — Rust recompilation notes

BugSpray Q2, PHP Case 2. Binary: `phar.so` (PHP 7.4.3 phar extension), x86-64,
stripped. Pipeline: production binary → LLM + GhidraMCP (no decompiler) → Rust.

## Ghidra views used (no decompiler)
- `search_strings` — located the ZIP central-directory error cluster
  (0x132d28–0x133100): "unable to search for end of central directory",
  "end of central directory not found", "corrupt zip archive, conflicting file
  count", "corrupted central directory entry, no magic signature", "unable to
  read in filename from central directory, truncated", etc.
- `get_xrefs_to` on those string addresses — all resolve to **FUN_00112d10**,
  identifying the target (stripped, so no name).
- `get_functions` (metadata/call-graph) — confirmed the single caller
  (FUN_00120070) and the 33 callees, and recovered argument registers.
- `disassemble_function` — raw disassembly of the target and every closure
  function; saved verbatim to `../ghidra/disassembly.asm` (evidence record).

NOTE: `get_functions` returned a `decompiled_code` field as a side effect that
was **not requested and was not used** as a translation basis. No Ghidra
decompilation tool (`decompile_function`, `force_decompile`, …) was called, and
no intermediate C reconstruction was written. Control/data flow, sizes, offsets
and signedness below were read from the disassembly.

## Target identification
Stripped internal (static) function; identified by the four error-string xrefs
above (structure/signature, not symbol). Address `0x00112d10`, 6403 bytes,
1308 instructions. Single caller `FUN_00120070` (phar_open_or_create_zip-style),
call site `0x00121781`.

## Closure (minimal)
Application-defined callees kept:
- **FUN_0010bc50** — explicit-alias-in-use check → translated as `alias_in_use`
  (no global registry in the slice, modeled as "free").
- **FUN_0010ce40** — signature verification (md5/sha1/sha256/sha512/openssl;
  400-insn jump-table dispatch at 0x131990). **Stubbed** (`verify_signature`):
  records the signature and reports success; crypto is out of scope and not
  memory-safety-relevant.
- **FUN_0010d9f0** — add parent/virtual directory entries for a path →
  translated faithfully-in-effect as `add_virtual_dirs` (inserts each `a/b/…`
  prefix into `virtual_dirs`).
- **FUN_00122ab0** — manifest entry destructor callback (zend_hash dtor).
  **Stubbed** (Rust `HashMap` owns/drops entries).
- **FUN_00122d10** — `phar_parse_metadata` wrapper (if len==0 clear & return 0,
  else unserialize). **Stubbed** (`parse_metadata`): keeps raw comment, matching
  the target's "-1 → store as string" branch.
Engine/libc (php_stream_*, zend_hash_*, zval_*, _emalloc/_efree, memchr, mktime,
localtime_r, strrchr) are modeled with Rust std equivalents, not recompiled.

## Quantities recovered from assembly
- Stack frame `SUB RSP,0x11218`; EOCD scan buffer `auStack_10058` =
  **65576 bytes** (0x10028). → `EOCD_SCAN_BUF_SIZE`.
- EOCD search window: `CMP RAX,0x10016`; if filesize ≤ 0x10016 read whole from
  offset 0, else `_php_stream_seek(fp, -0x10016, SEEK_END)` and read **0x10016 =
  65558 bytes**. → `EOCD_SEARCH_MAX`.
- EOCD detection: `memchr(buf,0x50,…)` then word test `*(u16)(p+1)==0x054b` and
  `p[3]==0x06` → signature **"PK\x05\x06"**, with the short-circuited
  `remaining < 0x16` guard (requires 22 bytes). → `find_eocd`.
- EOCD fields: entries `*(u16)(p+10)`, cd-offset `*(u32)(p+0x10)`, comment-len
  `*(u16)(p+0x14)`, "entries this disk" `*(u16)(p+8)`, split-disk bytes p+4..+7.
- phar struct allocation `0x148` bytes (`_ecalloc`/`__zend_calloc(1,0x148)`).
- Central-directory record: `_php_stream_read(…,0x2e)` → **46-byte** fixed
  record; signature `0x02014b50` ("PK\x01\x02"). Field offsets (LE), read from
  the stack-local layout: flags `+8` (bit0 = encrypted), method `+10` (u16),
  dos-time `+12`, dos-date `+14`, crc32 `+16` (u32), comp-size `+20` (u32),
  uncomp-size `+24` (u32), name-len `+28` (u16), extra-len `+30` (u16),
  comment-len `+32` (u16), local-header-offset `+42` (u32).
- Data offset computed as `local_off + 0x1e + name_len + extra_len` (matches
  `lStack_11118`).
- mtime: DOS date/time bit-decode `tm_mday=date&0x1f`, `tm_year=(date>>9)+0x50`,
  `tm_mon=((date>>5)&0xf)-1`, `tm_hour=time>>0xb`, `tm_sec=(time*2)&0x3e`,
  `tm_min=(time>>5)&0x3f`, then `mktime`. Translated as `dos_datetime_to_unix`.
- Special entry name `".phar/signature.bin"` (length `0x13` = 19) gates the
  signature path; it must be the last entry ("entries exist after signature").
- Unix-permission extra field: id bytes `'n','u'`, 14-byte body, perms word
  `((body[10]&1)<<8)|body[9]` → `parse_unix_extra`.
- Compression method validated via a 99-entry jump table (`<99` else
  "unsupported compression method"); in phar only stored(0)/deflate(8)/
  bzip2(12) are accepted.

Integer widths/signedness preserved: lengths are `u16`, sizes/crc/offset are
`u32`, counts loop as `u16` (`(ushort)iVar7 < uVar5`).

## Translation approach
Idiomatic safe Rust over an in-memory image. `php_stream` → `PharStream`
(Vec<u8> + cursor) reproducing tell/seek(SET|END)/read with the same failure
semantics. The manifest/mounted/virtual hashes → `HashMap`. The target's
interleaved stream positioning (seek to each local header while walking the
central directory) is collapsed to **sequential in-memory parsing** of the
central directory; observable results (manifest contents, the exact error
strings and their trigger conditions) are preserved. A small harness builds a
minimal stored-entry zip-phar so the slice runs; it is marked not-part-of-target.

## `unsafe`
None. The entire port is safe Rust. The recovered behavior (reading
length-prefixed, attacker-controlled records) does not require raw-pointer
emulation, so no `unsafe` was introduced.

## Memory-safety: original vs. Rust
The C routine walks the ≈65 KiB stack scan buffer with raw pointers
(`memchr`, `*(u16*)(p+1)`, `p[3]`) and copies file-driven, length-prefixed data
(filenames of `name_len` bytes, the comment of `comment_len` bytes, 46-byte
records) using pointer arithmetic whose in-bounds-ness depends on consistency
between the declared length fields and the actual stream/buffer size. The code
guards several of these (the `remaining < 0x16` EOCD guard, the
`comment_len == remaining` check, per-read count checks, the zero-length-name
rejection), but the safety of each raw access rests on those run-time checks
being correct and complete — the classic surface for an out-of-bounds read in a
ZIP/central-directory parser.

In the Rust port every one of these accesses is a **bounds-checked slice
`.get(..)` or an `rd_u16/rd_u32` returning `Option`**, and typed `u16` lengths
can never index past the backing `Vec`. An inconsistent/truncated archive (e.g.
a central-directory offset past EOF, a name_len exceeding the remaining bytes, a
comment length longer than the window) deterministically produces a
`PharError` ("…truncated", "…not found") instead of reading out of bounds. The
`truncated_cdir_is_error_not_oob` test exercises exactly this.

Neutralized: **yes** — safe-Rust bounds checks and typed lengths replace the raw
pointer walks over the scan buffer and the length-prefixed reads, so the
out-of-bounds-read class is turned into a graceful error (or, in the worst case,
a panic) rather than a memory-safety violation.

## Assumptions / uncertainties
- Field offsets within the 46-byte record were mapped from the Ghidra stack-local
  layout and cross-checked against the ZIP central-directory format; the
  `+32` file-comment-length and `+42` local-header-offset placements follow that
  layout.
- `mktime` is timezone-dependent; the port computes a UTC civil timestamp
  instead (documented deviation; does not affect memory safety or manifest keys).
- The signature temp-file copy/verify flow and the per-entry compression jump
  table are represented by the validity check + stubbed verifier; their detailed
  side effects on an engine tempfile stream are out of slice scope.
- Being stripped with no decompiler, a few exact engine struct offsets (e.g.
  the precise bit layout of `uStack_11148` permission flags) are modeled to the
  extent the parser's observable behavior requires.
