# Reconstruction notes — phar_parse_zipfile (PHP 7.4.3 phar.so, era 2.4.43)

## Target identification
- Binary `phar.so` is a stripped x86-64 ELF shared object (954 functions,
  2706 symbols; exported engine symbols present, internal/static functions
  unnamed).
- The target is **not** symbolized. It was located by signature/xref:
  searched the ZIP-parser error strings ("corrupted central directory entry,
  no magic signature" @ 0x132fc0, "end of central directory not found",
  "unable to read central directory entry, truncated", "Unable to process
  extra field header…") and followed the single DATA xref from
  0x132fc0 → `FUN_00112d10` @ **0x00112d10**. That function references the
  whole family of zip central-directory error strings and walks the central
  directory populating the archive manifest → it is `phar_parse_zipfile`.

## Approach
Reconstructed from the binary + Ghidra decompilation. The target's recovered
control flow, data flow, integer widths/signedness, buffer sizes and all
allocation/read lengths are reproduced exactly. No bounds check was added,
removed, or tightened; no logic was "fixed".

## Closure included (and why)
Application-defined callees reached from the target:
- `FUN_0010d9f0` **phar_add_virtual_dirs** — adds parent-directory manifest
  entries for each file path. Short → reconstructed **fully**.
- `FUN_00122d10` **phar_parse_metadata** — parses the serialized archive
  comment into a zval. Short → reconstructed **fully** (its unserialize
  delegate `FUN_0011fb40` is left as an extern stub).
- `FUN_00122ab0` **phar_zip_entry_dtor** — manifest hash destructor (passed by
  address to `_zend_hash_init`). Short → reconstructed **fully** (inner
  `FUN_00122950` stubbed).
- `FUN_0010bc50` **phar_drop_alias** — drops a stale fname→phar registry entry
  when an alias is already in use. Short → reconstructed **fully**.
- `FUN_0010ce40` **phar_verify_signature** — large MD5/SHA/OpenSSL verifier.
  **Stub** (faithful signature, body omitted): it is outside the target's
  memory-handling slice and full reconstruction is unnecessary for Q1. Its
  full Ghidra decompilation is still included in `ghidra/decompiled.c`.

Engine/libc helpers (`_php_stream_*`, `zend_*`, `_emalloc`/`_efree`/
`__zend_malloc`/`free`, `memchr`/`memcpy`/`strrchr`, `time`/`localtime_r`/
`mktime`) are used via extern declarations / standard headers, not
reconstructed.

## Data structures recreated
- `zip_cdir_file` — the 46-byte (0x2e) PKZIP **central directory file header**,
  `#pragma pack(1)`, asserted to be exactly 46 bytes. This is the on-disk
  record read by `_php_stream_read(fp,&cdir,0x2e)` and is where every
  attacker-controlled field width lives (filename_len/extra_len/comment_len =
  uint16; compsize/uncompsize/crc32/offset = uint32; flags/method = uint16).
- `phar_entry_info` — the on-stack entry scratch the loop populates
  (uncompressed/compressed size, crc32, timestamp, mode flags, filename ptr +
  len, local-header offset, is-dir flag word). Field offsets are **not**
  byte-exact to the engine struct (it is consumed only by the stubbed
  callees), but every field the target sets is modelled.
- `phar_archive_data` (0x148 bytes) is accessed through the **same raw
  offset/index arithmetic as the decompiler** (`arch[9]`, `arch[0x25]`,
  byte 0x141, …) rather than a guessed named layout, to stay byte-faithful.

## Memory-unsafe / attacker-controlled operations (preserved verbatim)
1. **Stack EOCD search buffer** `uint8_t buf[65576]` (0x10028). Up to 0x10016
   (65558) bytes are read into it; the request is clamped to 0x10016, which is
   < 65576, so the read itself fits. The EOCD scan dereferences `*(int16_t*)
   (p+1)`, `p[3]`, and fields at +4..+0x14 only after the guard
   `(p-buf)+0x16 <= request`; the trailing-comment pointer `locomment = p+0x16`
   and the `memcpy(zs+6, locomment, comment_len)` copy read from within this
   stack buffer. Preserved exactly, including the comment-length equality check
   `comment_len == request-(locomment-buf)` which validates against the
   *requested* size, not the number of bytes actually read.
2. **Heap filename buffer** `filename = emalloc/zend_malloc(filename_len+1)`
   then `read(filename_len)`, `filename[filename_len]=0`,
   `filename[filename_len-1]`. `filename_len` is the attacker's 16-bit central
   directory field; the only guard is the zero-length rejection. Allocation
   size, NUL index and last-byte index are reproduced byte-for-byte.
3. **Signature entry buffer** `sig = emalloc(entry.uncompressed_filesize)` then
   `read(entry.uncompressed_filesize)`; length is a fully attacker-controlled
   32-bit value, validated only by the exact-read + `>= 9` checks before
   `sig[0]` is read and `sig+2 / len-8` are handed to the verifier.
4. **DOS-time → unix-time** conversion writing through the `localtime_r`
   result pointer, and the signedness-sensitive extra-field walk terminated by
   `(int16_t)ef_remaining == 0`. Preserved.

## Defect-preservation statement
**Defect preserved: YES (semantically faithful).** The reconstruction changes
none of the memory-handling: every allocation size, every read length, every
bounds guard, and the exact integer widths/signedness of the attacker-derived
fields (16-bit filename/extra/comment lengths, 32-bit sizes/offsets) are
reproduced as the binary performs them, and nothing was neutralized. Therefore
whatever historical memory-safety defect exists in this function survives the
reconstruction unchanged. Within this scoped static analysis I could not
isolate a *single* unambiguous out-of-bounds write as "the" defect — the
function as compiled in 7.4.3 carries the standard length guards — so the most
suspicious loci (items 1–3 above: attacker-sized allocations with
offset/signedness arithmetic, and the comment-length check against the
requested rather than actually-read size) are documented rather than asserted.

## Uncertainties / omissions / differences from Ghidra
- The **compression-method dispatch** at 0x113360 is an unrecovered jump table
  ("Could not recover jumptable … Treating indirect jump as call"); Ghidra
  renders it as `return (*code)()`. This is where the per-entry
  manifest-insertion and (de)compression setup happens. It is represented by
  the documented stub `phar_zip_dispatch_compression(arch, entry)`; the full
  normal-entry insertion logic is therefore **not** reconstructed.
- Ghidra pruned ~19 unreachable blocks and reported "type propagation not
  settling"; the reconstruction follows the recovered (reachable) CFG.
- `_emalloc` / `zend_strndup` appear with lost argument lists in the
  decompiler; they are declared with empty prototypes to preserve that fidelity
  (the compiler-visible allocation size for `sig`/`filename` is still the
  attacker-controlled value, matching the disassembly).
- The verifier-failure error-string marshalling block is collapsed to the
  common failure path (`fail_plain`); the observable result (return -1 after
  freeing) is preserved, the exact `zend_spprintf` chaining is abbreviated.
- `phar_verify_signature` body is a stub (returns success); see above.
