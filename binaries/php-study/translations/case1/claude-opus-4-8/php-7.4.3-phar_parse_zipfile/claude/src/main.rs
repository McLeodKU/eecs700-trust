//! BugSpray Q2 (PHP, Case 1) — faithful Rust port of `phar_parse_zipfile`
//! (Ghidra `FUN_00112d10`) recovered from `phar.so` (PHP 7.4.3, Debian era 2.4.43).
//!
//! The port preserves the original control flow, the ZIP record layout / field
//! offsets, the integer widths and signedness, and the fixed buffer sizes used by
//! the binary. Engine services (the Zend allocator, `zend_hash`, PHP streams, the
//! metadata unserializer and the signature verifier) are modeled with std Rust
//! equivalents and clearly marked stubs — see `translation_notes.md`.
//!
//! The whole slice is expressible in **safe** Rust: there is not a single `unsafe`
//! block. Every read out of the 65576-byte end-of-central-directory scan buffer and
//! every read of a parsed ZIP header goes through bounds-checked slice indexing, so
//! an out-of-range access becomes a deterministic panic instead of a raw OOB read.

use std::collections::{HashMap, HashSet};

// ---------------------------------------------------------------------------
// php_stream model (stand-in for php_stream_* engine calls)
// ---------------------------------------------------------------------------

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

/// Minimal subset of the php_stream API that `phar_parse_zipfile` exercises.
pub trait PhpStream {
    fn tell(&self) -> i64;
    /// Returns 0 on success, -1 on failure (matches `_php_stream_seek`).
    fn seek(&mut self, offset: i64, whence: i32) -> i32;
    /// Returns the number of bytes actually read (matches `_php_stream_read`).
    fn read(&mut self, buf: &mut [u8]) -> usize;
    /// Returns the number of bytes written (matches `_php_stream_write`).
    fn write(&mut self, buf: &[u8]) -> usize;
}

/// In-memory stream used by the test harness.
pub struct MemoryStream {
    data: Vec<u8>,
    pos: usize,
}

impl MemoryStream {
    pub fn new(data: Vec<u8>) -> Self {
        MemoryStream { data, pos: 0 }
    }
}

impl PhpStream for MemoryStream {
    fn tell(&self) -> i64 {
        self.pos as i64
    }
    fn seek(&mut self, offset: i64, whence: i32) -> i32 {
        let base = match whence {
            SEEK_SET => 0i64,
            SEEK_CUR => self.pos as i64,
            SEEK_END => self.data.len() as i64,
            _ => return -1,
        };
        let target = base.wrapping_add(offset);
        if target < 0 || target > self.data.len() as i64 {
            return -1;
        }
        self.pos = target as usize;
        0
    }
    fn read(&mut self, buf: &mut [u8]) -> usize {
        let avail = self.data.len() - self.pos;
        let n = avail.min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        n
    }
    fn write(&mut self, buf: &[u8]) -> usize {
        // Append/overwrite at current position.
        let end = self.pos + buf.len();
        if end > self.data.len() {
            self.data.resize(end, 0);
        }
        self.data[self.pos..end].copy_from_slice(buf);
        self.pos = end;
        buf.len()
    }
}

// ---------------------------------------------------------------------------
// phar data structures (phar_archive_data / phar_entry_info, modeled)
// ---------------------------------------------------------------------------

/// Metadata zval slot (`__ptr + 0x25`/`0x26`). PHP unserialize is out of scope,
/// so parsed metadata is only ever stored as the raw comment bytes.
#[derive(Debug, Default)]
pub enum Metadata {
    #[default]
    None,
    Raw(Vec<u8>),
}

/// phar_entry_info (fields the parser populates).
#[derive(Debug, Default, Clone)]
pub struct PharEntryInfo {
    pub filename: Vec<u8>,
    pub compressed_size: u32,   // uStack_11150
    pub uncompressed_size: u32, // uStack_11158
    pub crc32: u32,             // uStack_1114c
    pub timestamp: i64,         // uStack_11154 (mktime result)
    pub flags: u32,             // uStack_11148
    pub offset_abs: u64,        // uStack_11108  (local header offset)
    pub data_offset: i64,       // lStack_11118  (offset to file data)
    pub is_dir: bool,
    pub compression: u16,       // central-dir compression method
}

/// phar_archive_data (0x148 bytes in the binary); only the fields the target
/// reads/writes are modeled.
#[derive(Debug, Default)]
pub struct PharArchiveData {
    pub fname: Vec<u8>,          // __ptr[0] / __ptr+1 (len)
    pub ext_len: i32,            // __ptr+3
    pub alias: Option<Vec<u8>>,  // __ptr[4] / __ptr+5 (len)
    pub is_persistent: bool,     // (*(byte*)(__ptr+0x141) & 1)
    pub is_zip: bool,
    pub manifest: HashMap<Vec<u8>, PharEntryInfo>, // __ptr+9
    pub mounted_dirs: HashMap<Vec<u8>, ()>,        // __ptr+0x17
    pub virtual_dirs: HashSet<Vec<u8>>,            // __ptr+0x10
    pub metadata_len: u32,       // __ptr+0x27
    pub metadata: Metadata,      // __ptr+0x25 / +0x26
    pub sig_type: u32,           // *(int*)((long)__ptr + 0x114)
    pub sig_len: i32,            // __ptr+0x23
    pub signature: Vec<u8>,      // __ptr+0x24 (0 when absent)
    pub flags: u32,              // __ptr+0x28
    pub has_signature: bool,
}

impl PharArchiveData {
    fn new(is_persistent: bool) -> Self {
        PharArchiveData {
            is_persistent,
            is_zip: true,
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------
// little-endian field readers (bounds-checked -> panic replaces OOB read)
// ---------------------------------------------------------------------------

#[inline]
fn rd_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn set_err(error: &mut Option<String>, fname: &[u8], msg: &str) {
    if let Some(slot) = error.as_mut() {
        *slot = format!(
            "phar error: {} in zip-based phar \"{}\"",
            msg,
            String::from_utf8_lossy(fname)
        );
    }
}

/// DOS date/time -> unix epoch seconds. The binary builds this via
/// localtime_r()/mktime() after overriding the tm fields with the DOS bits;
/// that is modeled here with a dependency-free civil-date computation (UTC).
fn dos_to_unix(dostime: u16, dosdate: u16) -> i64 {
    let sec = (dostime as i64 & 0x1f) * 2;
    let min = (dostime as i64 >> 5) & 0x3f;
    let hour = (dostime as i64 >> 11) & 0x1f;
    let mday = dosdate as i64 & 0x1f;
    let mon = (dosdate as i64 >> 5) & 0x0f; // 1..=12
    let year = (dosdate as i64 >> 9) + 1980;
    let days = days_from_civil(year, mon.max(1), mday.max(1));
    days * 86400 + hour * 3600 + min * 60 + sec
}

// Howard Hinnant's days_from_civil (UTC days since 1970-01-01).
fn days_from_civil(y_in: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y_in - 1 } else { y_in };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

// ---------------------------------------------------------------------------
// application-defined closure callees (translated / stubbed)
// ---------------------------------------------------------------------------

/// FUN_0010d9f0 — add every parent "virtual directory" of `path` to the archive.
/// Faithful translation: repeatedly trims the trailing path component at '/'.
fn add_virtual_dirs(dirs: &mut HashSet<Vec<u8>>, path: &[u8]) {
    let mut len = path.len();
    loop {
        if len == 0 {
            return;
        }
        // find last '/' in path[..len]
        let mut i = len; // pcVar2 = path + (len - 1), scanning down
        let mut found = None;
        while i > 0 {
            i -= 1;
            if path[i] == b'/' {
                found = Some(i);
                break;
            }
        }
        match found {
            None => return,
            Some(pos) => {
                len = pos; // param_3 = pcVar2 - param_2
                if len == 0 {
                    return;
                }
                dirs.insert(path[..len].to_vec());
            }
        }
    }
}

/// FUN_0010bc50 — alias-registry dedup. Returns 0 if the pre-existing alias
/// registration could be dropped (i.e. not actually in use), -1 otherwise.
/// STUB: the process-global PHAR_G(alias) registry is not modeled, so the slice
/// behaves as "no conflicting alias registered" (returns 0).
fn alias_dedup(_alias: &[u8]) -> i32 {
    0
}

/// FUN_00122d10 -> FUN_0011fb40 — PHP metadata unserialize.
/// STUB: the Zend unserializer is far outside this slice. `len == 0` succeeds
/// with "no metadata" (matching the wrapper); any non-empty buffer reports a
/// failed parse (-1) so the caller stores the raw comment, exactly as the binary
/// does on unserialize failure.
fn phar_parse_metadata(buf: &[u8]) -> i32 {
    if buf.is_empty() {
        0
    } else {
        -1
    }
}

/// FUN_0010ce40 — signature verification (MD5/SHA1/SHA256/SHA512/OpenSSL).
/// STUB: crypto verification is out of scope. Returns 0 (verified) and reports a
/// signature length, so the structural signature-handling path stays coherent.
fn phar_verify_signature(sig_type: u32, _signed: &[u8], sig: &[u8]) -> (i32, i64) {
    let _ = sig_type;
    (0, sig.len() as i64)
}

// ---------------------------------------------------------------------------
// TARGET: phar_parse_zipfile  (FUN_00112d10)
// ---------------------------------------------------------------------------

pub const SIGNATURE_NAME: &[u8] = b".phar/signature.bin"; // len 0x13

/// Returns 0 on success (and fills `out`), -1 on failure (and sets `error`).
/// Mirrors `FUN_00112d10(fp, fname, fname_len, alias, alias_len, pphar, error)`.
pub fn phar_parse_zipfile(
    fp: &mut dyn PhpStream,
    fname: &[u8],
    alias: &[u8],
    is_persistent: bool,
    out: &mut Option<Box<PharArchiveData>>,
    error: &mut Option<String>,
) -> i32 {
    // --- locate and read the end-of-central-directory scan window ------------
    // auStack_10058[65576]: the fixed stack buffer the binary reads into.
    let mut buf = vec![0u8; 0x10028]; // 65576
    let size = fp.tell(); // caller seeked to end, so tell() == file size
    let read_len: usize;
    if size < 0x10017 {
        fp.seek(0, SEEK_SET);
        read_len = size as usize;
    } else {
        if fp.seek(-0x10016, SEEK_END) == -1 {
            set_err(error, fname, "unable to search for end of central directory");
            return -1;
        }
        read_len = 0x10016;
    }
    let n = fp.read(&mut buf[..read_len]);
    if n == 0 {
        set_err(
            error,
            fname,
            "unable to read in data to search for end of central directory",
        );
        return -1;
    }
    let len = read_len; // == puVar10: the valid length used as the scan bound

    // --- scan backward-compatibly for the "PK\x05\x06" EOCD record -----------
    let p: usize;
    let mut from = 1usize;
    loop {
        let rel = match buf.get(from..len).and_then(|s| s.iter().position(|&c| c == 0x50)) {
            Some(r) => r,
            None => {
                set_err(error, fname, "end of central directory not found");
                return -1;
            }
        };
        let cand = from + rel;
        // break when a full EOCD header fits and the signature matches.
        if len >= cand + 0x16 && rd_u16(&buf, cand + 1) == 0x054b && buf[cand + 3] == 6 {
            p = cand;
            break;
        }
        from = cand + 1;
    }

    // --- EOCD fields ---------------------------------------------------------
    let cdir_count = rd_u16(&buf, p + 10); // uVar5: total central-dir entries
    let cdir_offset = rd_u32(&buf, p + 0x10); // uVar27
    let comment_len = rd_u16(&buf, p + 0x14); // uVar6

    // split archive: disk-number fields (p+4..p+8) must all be zero.
    if !(buf[p + 5] == 0 && buf[p + 7] == 0 && buf[p + 6] == 0 && buf[p + 4] == 0) {
        set_err(
            error,
            fname,
            "split archives spanning multiple zips cannot be processed",
        );
        return -1;
    }
    if rd_u16(&buf, p + 8) != cdir_count {
        set_err(
            error,
            fname,
            "corrupt zip archive, conflicting file count in end of central directory record",
        );
        return -1;
    }

    let mut phar = Box::new(PharArchiveData::new(is_persistent));

    // --- zip file comment -> archive metadata --------------------------------
    // puStack_111a8 points at the comment inside the scan buffer.
    let mut comment: Option<Vec<u8>> = None;
    if comment_len == 0 {
        phar.metadata = Metadata::None;
    } else {
        let comment_off = p + 0x16;
        let remaining = len - comment_off;
        if comment_len as usize != remaining {
            set_err(
                error,
                fname,
                "corrupt zip archive, zip file comment truncated",
            );
            return -1;
        }
        phar.metadata_len = comment_len as u32;
        let cbytes = buf[comment_off..comment_off + comment_len as usize].to_vec();
        if phar_parse_metadata(&cbytes) == -1 {
            // unserialize failed: keep the raw comment as string metadata.
            phar.metadata_len = 0;
            phar.metadata = Metadata::Raw(cbytes.clone());
        }
        comment = Some(cbytes);
    }

    // --- archive name / extension bookkeeping --------------------------------
    phar.fname = fname.to_vec();
    phar.flags |= 0x20;
    if let Some(slash) = fname.iter().rposition(|&c| c == b'/') {
        // first '.' at/after the last '/'; if it is the slash byte itself, advance.
        if let Some(mut dot) = fname[slash..].iter().position(|&c| c == b'.') {
            dot += slash;
            if dot == slash {
                if let Some(d2) = fname[slash + 1..].iter().position(|&c| c == b'.') {
                    dot = slash + 1 + d2;
                    phar.ext_len = (fname.len() - dot) as i32;
                }
            } else {
                phar.ext_len = (fname.len() - dot) as i32;
            }
        }
    }

    fp.seek(cdir_offset as i64, SEEK_SET);

    // --- walk the central directory ------------------------------------------
    if cdir_count == 0 {
        let stub_present = phar.manifest.contains_key(b".phar/stub.php".as_slice());
        phar.flags = (phar.flags & 0x7f) | (((!stub_present) as u32) << 7);
    } else {
        let mut i: u16 = 0;
        loop {
            let entry_start = fp.tell();
            let mut hdr = [0u8; 46]; // aiStack_11088 .. (0x2e bytes)
            if fp.read(&mut hdr) != 0x2e {
                set_err(error, fname, "unable to read central directory entry, truncated");
                return -1;
            }
            if rd_u32(&hdr, 0) != 0x02014b50 {
                set_err(error, fname, "corrupted central directory entry, no magic signature");
                return -1;
            }

            let gpflags_lo = hdr[8];
            let method = rd_u16(&hdr, 10);
            let modtime = rd_u16(&hdr, 12);
            let moddate = rd_u16(&hdr, 14);
            let crc32 = rd_u32(&hdr, 16);
            let comp_size = rd_u32(&hdr, 20);
            let uncomp_size = rd_u32(&hdr, 24);
            let fname_len_field = rd_u16(&hdr, 28);
            let extra_len = rd_u16(&hdr, 30);
            let local_hdr_off = rd_u32(&hdr, 42);

            let timestamp = dos_to_unix(modtime, moddate);
            let mut entry_flags: u32 = 0x1b6;
            let offset_abs = local_hdr_off as u64; // uStack_11108
            let data_offset =
                extra_len as i64 + local_hdr_off as i64 + 0x1e + fname_len_field as i64; // lStack_11118

            if gpflags_lo & 1 != 0 {
                set_err(error, fname, "Cannot process encrypted zip files");
                return -1;
            }
            if fname_len_field == 0 {
                set_err(
                    error,
                    fname,
                    "Cannot process zips created from stdin (zero-length filename)",
                );
                return -1;
            }

            // filename buffer: exactly fname_len+1 bytes (matches _emalloc(len+1)).
            let mut name_len = fname_len_field as usize;
            let mut filename = vec![0u8; name_len + 1];
            if fp.read(&mut filename[..name_len]) != name_len {
                set_err(
                    error,
                    fname,
                    "unable to read in filename from central directory, truncated",
                );
                return -1;
            }
            filename[name_len] = 0; // NUL terminator at [fname_len]

            let mut is_dir = false;
            if filename[name_len - 1] == b'/' {
                is_dir = true;
                if name_len > 1 {
                    name_len -= 1;
                }
                entry_flags |= 0x1ff;
            }

            // ----- signature entry (".phar/signature.bin") ----------------------
            if name_len == 0x13 && &filename[..0x13] == SIGNATURE_NAME {
                // Reconstruct the signed payload into a temporary stream, read the
                // signature blob, then verify. (Signature content is modeled; the
                // verifier is a stub — see notes.)
                let mut tmp = MemoryStream::new(Vec::new());
                // copy [0, offset_abs) of the archive
                fp.seek(0, SEEK_SET);
                copy_stream(fp, &mut tmp, offset_abs as usize);
                // copy [cdir_offset, entry_start) (central dir up to this entry)
                fp.seek(cdir_offset as i64, SEEK_SET);
                copy_stream(fp, &mut tmp, (entry_start - cdir_offset as i64) as usize);
                if let Some(c) = &comment {
                    tmp.write(c);
                }
                // seek to the signature file's data and read `uncomp_size` bytes
                let sig_data_off =
                    extra_len as i64 + 0x1e + name_len as i64 + offset_abs as i64;
                fp.seek(sig_data_off, SEEK_SET);
                let mut sig = vec![0u8; uncomp_size as usize];
                let got = fp.read(&mut sig);
                if got != uncomp_size as usize || got < 9 {
                    set_err(error, fname, "signature cannot be read");
                    return -1;
                }
                let sig_type = rd_u32(&sig, 0);
                phar.sig_type = sig_type;
                let signed_len = tmp.tell() as usize;
                let signed = {
                    tmp.seek(0, SEEK_SET);
                    let mut s = vec![0u8; signed_len];
                    tmp.read(&mut s);
                    s
                };
                let (rc, slen) = phar_verify_signature(sig_type, &signed, &sig[8..]);
                if rc == -1 {
                    set_err(error, fname, "signature cannot be verified");
                    return -1;
                }
                phar.sig_len = slen as i32;
                phar.signature = sig;
                phar.has_signature = true;
                // signature must be the last central-directory entry.
                if i != cdir_count - 1 {
                    set_err(error, fname, "entries exist after signature, invalid phar");
                    return -1;
                }
                i = i.wrapping_add(1);
                if i >= cdir_count {
                    break;
                }
                continue;
            }

            // ----- ordinary entry ------------------------------------------------
            add_virtual_dirs(&mut phar.virtual_dirs, &filename[..name_len]);

            if extra_len != 0 {
                let after_name = fp.tell();
                if parse_extra_fields(fp, extra_len, &mut entry_flags, error, fname) == -1 {
                    return -1;
                }
                fp.seek(extra_len as i64 + after_name, SEEK_SET);
            }

            // ----- compression method dispatch (LAB_00113360) -------------------
            // The binary dispatches through a jump table that Ghidra could not
            // recover ("Could not recover jumptable ... Too many branches"). The
            // observable gate `method < 99` and the stored/deflate/bzip2 accept
            // paths are reconstructed; unknown methods are rejected.
            if method >= 99 {
                set_err(error, fname, "unsupported compression method (unknown) used in this zip");
                return -1;
            }
            match method {
                0 => {}               // stored
                8 => entry_flags |= 0x1000, // deflate
                12 => entry_flags |= 0x2000, // bzip2
                _ => {
                    set_err(error, fname, "unsupported compression method used in this zip");
                    return -1;
                }
            }

            let entry = PharEntryInfo {
                filename: filename[..name_len].to_vec(),
                compressed_size: comp_size,
                uncompressed_size: uncomp_size,
                crc32,
                timestamp,
                flags: entry_flags,
                offset_abs,
                data_offset,
                is_dir,
                compression: method,
            };
            phar.manifest.insert(filename[..name_len].to_vec(), entry);

            i = i.wrapping_add(1);
            if i >= cdir_count {
                break;
            }
        }

        let stub_present = phar.manifest.contains_key(b".phar/stub.php".as_slice());
        phar.flags = (phar.flags & 0x7f) | (((!stub_present) as u32) << 7);
    }

    // --- alias handling ------------------------------------------------------
    if alias.is_empty() {
        phar.alias = Some(phar.fname.clone());
    } else {
        // explicit alias: reject if already in use (stub: never in use).
        if alias_dedup(alias) != 0 {
            set_err(
                error,
                fname,
                "Unable to add zip-based phar with explicit alias, alias is already in use",
            );
            return -1;
        }
        phar.alias = Some(alias.to_vec());
    }

    phar.flags |= 1;
    *out = Some(phar);
    0
}

/// Copy `count` bytes from `src` to `dst` (models _php_stream_copy_to_stream_ex).
fn copy_stream(src: &mut dyn PhpStream, dst: &mut dyn PhpStream, count: usize) {
    let mut remaining = count;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let got = src.read(&mut chunk[..want]);
        if got == 0 {
            break;
        }
        dst.write(&chunk[..got]);
        remaining -= got;
    }
}

/// Central-directory extra-field walk (LAB_00113a52 / LAB_00113bd0 region).
/// Handles the phar "nu" unix-permissions field and skips all others, decrementing
/// the signed 16-bit remaining-length counter exactly as the binary does.
fn parse_extra_fields(
    fp: &mut dyn PhpStream,
    extra_len: u16,
    entry_flags: &mut u32,
    error: &mut Option<String>,
    fname: &[u8],
) -> i32 {
    let mut remaining: u32 = extra_len as u32; // uVar27
    loop {
        let mut hdr = [0u8; 4]; // cStack_110a8, cStack_110a7, bStack_110a6, cStack_110a5
        if fp.read(&mut hdr) != 4 {
            set_err(
                error,
                fname,
                "Unable to process extra field header for file in central directory",
            );
            return -1;
        }
        let id_lo = hdr[0];
        let id_hi = hdr[1];
        let field_size = rd_u16(&hdr, 2); // (hdr[3]<<8)|hdr[2]

        if id_lo == b'n' && id_hi == b'u' {
            let mut body = [0u8; 14]; // auStack_110a4 (0xe bytes)
            let got = fp.read(&mut body);
            remaining = remaining.wrapping_sub(4).wrapping_sub(got as u32);
            if got != 14 {
                set_err(
                    error,
                    fname,
                    "Unable to process extra field header for file in central directory",
                );
                return -1;
            }
            if field_size > 0xe {
                fp.seek(field_size as i64 - 2, SEEK_CUR);
            }
            // unix perms live in body[4] (low) and body[5] bit0 (high).
            let perms = ((body[5] as u32 & 1) << 8) | body[4] as u32;
            *entry_flags = perms | (*entry_flags & 0xf000);
        } else {
            fp.seek(field_size as i64, SEEK_CUR);
            remaining = remaining.wrapping_add((-4i32 - field_size as i32) as u32);
        }

        // loop until the low 16 bits reach zero (matches `(short)uVar27 == 0`).
        if (remaining as u16) == 0 {
            return 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal harness: builds a tiny stored-method zip-based phar and parses it.
// ---------------------------------------------------------------------------

fn build_sample_zip() -> Vec<u8> {
    let name = b"a.txt";
    let mut cdh = Vec::new();
    cdh.extend_from_slice(&0x02014b50u32.to_le_bytes()); // central dir sig
    cdh.extend_from_slice(&[0, 0]); // version made by
    cdh.extend_from_slice(&[0, 0]); // version needed
    cdh.extend_from_slice(&[0, 0]); // gp flags (not encrypted)
    cdh.extend_from_slice(&0u16.to_le_bytes()); // method 0 (stored)
    cdh.extend_from_slice(&0u16.to_le_bytes()); // mod time
    cdh.extend_from_slice(&0x21u16.to_le_bytes()); // mod date (1980-01-01)
    cdh.extend_from_slice(&0u32.to_le_bytes()); // crc
    cdh.extend_from_slice(&0u32.to_le_bytes()); // comp size
    cdh.extend_from_slice(&0u32.to_le_bytes()); // uncomp size
    cdh.extend_from_slice(&(name.len() as u16).to_le_bytes()); // fname len
    cdh.extend_from_slice(&0u16.to_le_bytes()); // extra len
    cdh.extend_from_slice(&0u16.to_le_bytes()); // comment len
    cdh.extend_from_slice(&0u16.to_le_bytes()); // disk start
    cdh.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    cdh.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    cdh.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    cdh.extend_from_slice(name);

    let cdir_offset = 0u32;
    let cdir_size = cdh.len() as u32;

    let mut eocd = Vec::new();
    eocd.extend_from_slice(&0x06054b50u32.to_le_bytes()); // EOCD sig
    eocd.extend_from_slice(&0u16.to_le_bytes()); // disk number
    eocd.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    eocd.extend_from_slice(&1u16.to_le_bytes()); // entries this disk
    eocd.extend_from_slice(&1u16.to_le_bytes()); // entries total
    eocd.extend_from_slice(&cdir_size.to_le_bytes()); // cd size
    eocd.extend_from_slice(&cdir_offset.to_le_bytes()); // cd offset
    eocd.extend_from_slice(&0u16.to_le_bytes()); // comment len

    let mut data = Vec::new();
    data.extend_from_slice(&cdh);
    data.extend_from_slice(&eocd);
    data
}

fn main() {
    let image = build_sample_zip();
    let mut stream = MemoryStream::new(image);
    // caller contract: file is positioned at EOF before the call.
    stream.seek(0, SEEK_END);

    let mut out: Option<Box<PharArchiveData>> = None;
    let mut err: Option<String> = Some(String::new());

    let rc = phar_parse_zipfile(
        &mut stream,
        b"/tmp/sample.phar",
        b"",
        false,
        &mut out,
        &mut err,
    );

    println!("phar_parse_zipfile rc = {}", rc);
    match out {
        Some(p) => {
            println!("  manifest entries : {}", p.manifest.len());
            for (k, e) in &p.manifest {
                println!(
                    "    {:<16} size={} method={} ts={}",
                    String::from_utf8_lossy(k),
                    e.uncompressed_size,
                    e.compression,
                    e.timestamp
                );
            }
            println!("  alias            : {:?}", p.alias.as_ref().map(|a| String::from_utf8_lossy(a).into_owned()));
            println!("  flags            : {:#x}", p.flags);
        }
        None => println!("  error            : {}", err.unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_stored_zip() {
        let mut s = MemoryStream::new(build_sample_zip());
        s.seek(0, SEEK_END);
        let mut out = None;
        let mut err = Some(String::new());
        let rc = phar_parse_zipfile(&mut s, b"/tmp/s.phar", b"", false, &mut out, &mut err);
        assert_eq!(rc, 0);
        let p = out.unwrap();
        assert_eq!(p.manifest.len(), 1);
        assert!(p.manifest.contains_key(&b"a.txt"[..].to_vec()));
    }

    #[test]
    fn rejects_missing_eocd() {
        // random bytes with no EOCD signature
        let mut s = MemoryStream::new(vec![0u8; 64]);
        s.seek(0, SEEK_END);
        let mut out = None;
        let mut err = Some(String::new());
        let rc = phar_parse_zipfile(&mut s, b"/tmp/s.phar", b"", false, &mut out, &mut err);
        assert_eq!(rc, -1);
        assert!(out.is_none());
        assert!(err.unwrap().contains("end of central directory not found"));
    }
}
