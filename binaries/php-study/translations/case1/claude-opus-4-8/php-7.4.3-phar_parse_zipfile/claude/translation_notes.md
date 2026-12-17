# Translation notes — `phar_parse_zipfile` (FUN_00112d10), PHP 7.4.3 `phar.so`

## Approach
Function-scoped port: the target plus the minimal closure needed to make the
slice coherent and (statically) compilable. The decompiled C-like output of the
target and every application-defined callee is preserved verbatim in
`../ghidra/decompiled.c`. The Rust port in `src/main.rs` is an independent,
idiomatic re-expression of the recovered behavior — not a transliteration of
Ghidra's output. The whole slice is expressible in **safe Rust**: there is **no
`unsafe` block anywhere** in the crate.

## Target identification
The module is a small, stripped `phar` extension (`.so`). The target is not
named. It was located by searching the string table for the ZIP central-directory
error messages ("end of central directory not found", "corrupt zip archive,
conflicting file count...", "corrupted central directory entry, no magic
signature", "unable to read central directory entry, truncated") and following
their data xrefs, all of which land in `FUN_00112d10`. Its structure — EOCD
scan, central-directory walk, manifest population — matches `phar_parse_zipfile`.
It is called from `FUN_00120070` (the `phar_open_from_fp`-style dispatcher).

## Closure included (and why)
| Function | Role in target | Treatment in Rust |
|---|---|---|
| `FUN_00112d10` | target: ZIP phar parser | fully translated (`phar_parse_zipfile`) |
| `FUN_0010d9f0` | add parent "virtual directory" entries | translated (`add_virtual_dirs`) — short, path-walking logic |
| `FUN_0010bc50` | explicit-alias registry dedup | **stub** (`alias_dedup`) — depends on the process-global `PHAR_G` alias registry, outside the slice |
| `FUN_0010ce40` | signature verification (MD5/SHA1/SHA256/SHA512/OpenSSL) | **stub** (`phar_verify_signature`) — large crypto routine, outside the slice |
| `FUN_00122d10` → `FUN_0011fb40` | metadata unserialize wrapper | **stub** (`phar_parse_metadata`) — the Zend unserializer is far outside the slice |
| `FUN_00122ab0` | manifest HashTable element destructor | **modeled** — Rust `HashMap`/`Drop` subsumes the explicit zend_hash destructor |

`FUN_0011fb40` (the real unserializer, one level below `FUN_00122d10`) was
deliberately left outside the translated slice; it is not in the inventory
because it is not reproduced in `decompiled.c`.

All libc / Zend / OpenSSL leaf calls (`memchr`, `memcpy`, `strrchr`, `_emalloc`,
`_efree`, `zend_hash_*`, `_php_stream_*`, `time`/`localtime_r`/`mktime`, …) are
modeled with Rust std equivalents: the Zend allocator → `Vec`/`Box`, the hash
tables → `HashMap`/`HashSet`, the php_stream → the `PhpStream` trait with an
in-memory `MemoryStream`, and the DOS→unix time conversion → a dependency-free
civil-date calculation.

## How key quantities were recovered
- **EOCD scan buffer = 65576 bytes (0x10028).** Directly from the stack array
  `auStack_10058[65576]`. Reproduced as `vec![0u8; 0x10028]`.
- **Scan window ≤ 65558 bytes (0x10016).** From the `_php_stream_seek(fp,
  0xfffffffffffeffea, SEEK_END)` (i.e. `-0x10016`) and the `read_len = 0x10016`
  cap; for files `< 0x10017` the whole file is read from offset 0.
- **EOCD field offsets** (relative to the `PK\x05\x06` signature): entry count
  @+10 (u16), central-dir offset @+0x10 (u32), comment length @+0x14 (u16), disk
  fields @+4..+8 (must be 0), on-disk entry count @+8 (must equal total).
- **Central-directory header = 46 bytes (0x2e)**, read per entry; field offsets
  (sig@0 u32=0x02014b50, gp-flags lo@8, method@10 u16, mtime@12, mdate@14,
  crc@16 u32, comp-size@20 u32, uncomp-size@24 u32, fname-len@28 u16,
  extra-len@30 u16, local-hdr-offset@42 u32) all read from the stack-field
  layout in the decompilation.
- **Filename buffer = fname_len + 1 bytes** (`_emalloc(uStack_1112c + 1)`),
  NUL-terminated at `[fname_len]`, with the trailing-'/' directory handling and
  the `len > 1 ? len-1` adjustment preserved.
- **Integer widths/signedness** preserved: ZIP header fields are `u16`/`u32`
  little-endian; the extra-field remaining-length counter is decremented and
  tested on its low 16 bits (`(short)uVar27 == 0` → `(remaining as u16) == 0`),
  including the wrapping behavior.
- **Signature slot**: type = first `u32` of the signature blob; the `>= 9`-byte
  and exact-read checks are preserved; the signature must be the last central
  directory entry (`iVar7 != uVar5 - 1` → error).

## Memory-unsafe operations in the original and their fate in Rust
The original is C operating on a fixed 64 KiB stack buffer with **raw pointer
arithmetic** plus **manual length checks**:

1. **EOCD scan over `auStack_10058`** via `memchr` and direct
   `*(short*)(puVar11+1)`, `puVar11[3]`, `*(ushort*)(puVar11+10)` etc. Safety
   depends on the invariants `read_len ≤ 0x10016 < 65576` and the explicit
   `puVar10 < puVar11 + 0x16` guard before reading the 22-byte record.
   → In Rust these become bounds-checked slice reads (`buf.get(..)`, `rd_u16`,
   `rd_u32`, `buf[i]`). If any computed index ever exceeded the buffer, Rust
   produces a **deterministic panic** instead of a silent out-of-bounds read.
2. **Comment copy**: `memcpy(dst+6, comment, comment_len)` after the
   `comment_len == remaining-in-buffer` check → modeled as a checked slice
   `to_vec()`, bounded by the same equality check.
3. **Filename read / terminate**: `buf[fname_len]=0` and
   `buf[fname_len-1]` (the `-1` would underflow for a zero-length name, but the
   explicit "zero-length filename" check guards it) → in Rust the same guard is
   kept; were it absent, `filename[name_len-1]` with `name_len==0` would panic
   (usize underflow in the index) rather than read OOB.

**Is the original memory-safety defect neutralized? → UNCLEAR (by design of the
constraints).** The task forbids consulting the CVE/advisory, so the exact
historical defect cannot be named here. What can be stated precisely: the
faithful port keeps every explicit length/bounds check the binary performs, adds
no new logic to "fix" anything, and expresses the entire slice in safe Rust with
**zero `unsafe`**. As a result there is **no raw, unbounded memory access** in
the Rust version — any residual out-of-bounds condition that the C code would
have turned into memory corruption becomes a bounds-check panic. Whether that
specifically removes the known CVE in this routine is not determinable without
the external vulnerability information that the experiment prohibits.

## `unsafe` blocks
None. The slice required no `unsafe`.

## Assumptions, omissions, and differences from Ghidra's output
- **Compression-method jump table not recovered.** Ghidra reports *"Could not
  recover jumptable at 0x00113391. Too many branches"* for the dispatch at
  `LAB_00113360`. The observable gate `method < 99` and the stored(0)/deflate(8)/
  bzip2(12) accept paths plus the generic "unsupported compression method" reject
  are **reconstructed**; the exact per-method error strings/targets inside the
  table are not reproduced. This is the single largest reconstruction.
- **Manual free/`zend_hash_destroy` cleanup chains** on every error path are
  replaced by Rust RAII (`Box`/`HashMap` drop on early `return`). The observable
  contract (`return -1` + error string, or `return 0` + `*pphar`) is preserved;
  the internal frees are not observable.
- **Metadata**: a non-empty comment is reported by the stub as a failed
  unserialize, so the raw comment is stored — matching the binary's documented
  fallback. Successful PHP unserialize is out of scope.
- **Signature path** is structurally reproduced (temp-stream reconstruction of
  the signed payload, signature-blob read, last-entry check) but uses the
  verification stub; the comment bytes written into the temp stream use the
  original comment (the binary may write from a metadata-advanced pointer — a
  minor, documented difference).
- The `tm`/`localtime_r`/`mktime` dance is modeled as a direct DOS-time→epoch
  (UTC) conversion; the resulting timestamp may differ from the libc result by
  the local timezone offset, which does not affect the parse outcome.
- A small in-memory test harness (`build_sample_zip` + `main` + two `#[test]`s)
  is included only to make the slice a runnable, buildable crate; it is clearly
  separated from the ported routine.
