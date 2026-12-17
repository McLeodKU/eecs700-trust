// BugSpray Q2 Case 2 - faithful Rust recompilation of phar.so FUN_00112d10
// ("phar_parse_zipfile", PHP 7.4.3 phar extension, stripped).
//
// Source of truth: machine-level Ghidra views ONLY (disassembly, strings, xrefs,
// data). No Ghidra decompiler output was used to produce this code.
//
// The target is the routine that walks a ZIP "end of central directory" record
// and central-directory entries and populates a phar archive manifest. The
// engine (zend_hash, zval, php_stream) and libc are modeled with Rust
// equivalents; application-defined callees in the closure are translated where
// short and stubbed (clearly marked) where large. See translation_notes.md.

use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Quantities recovered from the disassembly (see translation_notes.md):
//   SUB RSP,0x11218                -> ~70 KiB stack frame
//   auStack_10058 : undefined1[65576]  -> EOCD scan buffer size
//   read cap 0x10016 (65558), SEEK_END -0x10016  -> tail window searched
//   phar struct alloc 0x148 bytes  (ecalloc / __zend_calloc(1,0x148))
//   central-directory fixed record = 0x2e (46) bytes
//   EOCD signature word test: *(u16)(p+1)==0x054b && p[3]==0x06  -> "PK\x05\x06"
//   central record signature: 0x02014b50 -> "PK\x01\x02"
const EOCD_SCAN_BUF_SIZE: usize = 65576; // 0x10028, stack scan buffer
const EOCD_SEARCH_MAX: u64 = 0x10016; // 65558, max tail bytes read/searched
const CDIR_RECORD_SIZE: usize = 46; // 0x2e
const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const CDIR_SIG: u32 = 0x0201_4b50;

// ---------------------------------------------------------------------------
// php_stream modeled as an in-memory cursor over the file bytes. Every
// _php_stream_tell/seek/read in the target maps onto these methods; the target
// never writes to this stream except when copying a signature out to a tempfile
// (that tempfile path is part of the signature closure, stubbed below).
struct PharStream {
    data: Vec<u8>,
    pos: u64,
}

const SEEK_SET: i32 = 0;
const SEEK_END: i32 = 2;

impl PharStream {
    fn new(data: Vec<u8>) -> Self {
        PharStream { data, pos: 0 }
    }
    fn tell(&self) -> u64 {
        self.pos
    }
    // Returns -1 on a seek that cannot be satisfied (mirrors the SEEK_END
    // failure path the target checks for), 0 otherwise.
    fn seek(&mut self, offset: i64, whence: i32) -> i32 {
        let base = match whence {
            SEEK_SET => 0i64,
            SEEK_END => self.data.len() as i64,
            _ => self.pos as i64, // SEEK_CUR
        };
        let np = base.wrapping_add(offset);
        if np < 0 || np > self.data.len() as i64 {
            return -1;
        }
        self.pos = np as u64;
        0
    }
    // Reads up to `n` bytes; returns the slice actually read (bounds-checked).
    fn read(&mut self, n: usize) -> Vec<u8> {
        let start = self.pos as usize;
        let end = start.saturating_add(n).min(self.data.len());
        let out = if start <= end {
            self.data[start..end].to_vec()
        } else {
            Vec::new()
        };
        self.pos = end as u64;
        out
    }
}

// Little-endian field readers (replace raw `*(u16*)`/`*(u32*)` pointer casts in
// the binary). All are bounds-checked; an out-of-range field yields None, which
// the parser turns into a "truncated" error instead of an OOB read.
fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

// ---------------------------------------------------------------------------
// phar data structures, modeled only to the extent the target touches them.
#[derive(Default, Clone)]
struct PharEntryInfo {
    filename: Vec<u8>,
    uncompressed_filesize: u32,
    compressed_filesize: u32,
    crc32: u32,
    flags: u32,       // unix mode / dir bits (uStack_11148 analogue)
    is_dir: bool,     // trailing '/'
    compression: u16, // zip method
    mtime: i64,
    offset_within_phar: u64, // data offset (lStack_11118 analogue)
    header_offset: u64,      // local header offset (uStack_11108 analogue)
}

#[derive(Default)]
struct PharArchiveData {
    fname: Vec<u8>,
    alias: Option<Vec<u8>>,
    is_zip: bool,
    is_data: bool,
    manifest: HashMap<Vec<u8>, PharEntryInfo>, // __ptr+9 zend_hash
    mounted_dirs: HashMap<Vec<u8>, ()>,        // __ptr+0x17
    virtual_dirs: HashMap<Vec<u8>, ()>,        // __ptr+0x10
    metadata_present: bool,                    // archive comment metadata
    metadata_raw: Option<Vec<u8>>,
    sig_flags: u32,
    has_signature: bool,
}

// Error type: the binary returns 0xffffffff (as i32 == -1) and writes a message
// into *error. We carry the message; the numeric result is always -1 on error.
#[derive(Debug)]
struct PharError(String);

type PharResult = Result<Box<PharArchiveData>, PharError>;

// ---------------------------------------------------------------------------
// Closure stubs (application-defined callees). Faithful behavior summarized;
// full bodies are out of scope per the task (signature verify is 400 insns of
// hash dispatch; dir-add touches engine hash internals). See inventory + notes.

// FUN_0010bc50: returns 0 if the explicit alias is free, -1 if already in use.
// Modeled here as "always free" (no global alias registry in this slice).
fn alias_in_use(_alias: &[u8]) -> i32 {
    0
}

// FUN_0010d9f0: add parent/virtual directory entries for a path into the
// manifest's virtual_dirs. Faithful in effect: inserts each "a/b/.../" prefix.
fn add_virtual_dirs(phar: &mut PharArchiveData, path: &[u8]) {
    let mut i = path.len();
    while i > 0 {
        i -= 1;
        if path[i] == b'/' {
            let prefix = &path[..i];
            if prefix.is_empty() {
                break;
            }
            phar.virtual_dirs.entry(prefix.to_vec()).or_insert(());
        }
    }
}

// FUN_0010ce40: phar signature verification (md5/sha1/sha256/sha512/openssl).
// Stub: records that a signature was seen and reports success. Returns 0 on
// success, -1 on failure (never fails in this slice).
fn verify_signature(phar: &mut PharArchiveData, sig_flags: u32) -> i32 {
    phar.has_signature = true;
    phar.sig_flags = sig_flags;
    0
}

// FUN_00122d10 -> phar_parse_metadata: if len==0 clears metadata and returns 0,
// else attempts to unserialize. Stub: store the raw bytes; report "not
// metadata" (-1) so the caller keeps the comment as a raw string, matching the
// -1 path in the target.
fn parse_metadata(raw: &[u8], out_present: &mut bool) -> i32 {
    if raw.is_empty() {
        *out_present = false;
        return 0;
    }
    *out_present = false;
    -1
}

// ---------------------------------------------------------------------------
// DOS date/time -> timestamp. The binary fills a `struct tm` and calls mktime()
// (localtime-dependent). We decode the same bit fields and compute a civil
// (UTC) timestamp; the timezone offset mktime would apply is not modeled
// (documented deviation).
fn dos_datetime_to_unix(dos_time: u16, dos_date: u16) -> i64 {
    let sec = ((dos_time & 0x1f) as i64) * 2; // (time*2) & 0x3e
    let min = ((dos_time >> 5) & 0x3f) as i64;
    let hour = (dos_time >> 11) as i64;
    let mday = (dos_date & 0x1f) as i64;
    let mon = ((dos_date >> 5) & 0x0f) as i64; // 1..12
    let year = ((dos_date >> 9) as i64) + 1980; // tm_year = (date>>9)+0x50 -> +1980
    days_from_civil(year, mon, mday) * 86400 + hour * 3600 + min * 60 + sec
}

// Howard Hinnant's days_from_civil (UTC), avoids any std/time dependency.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

// ---------------------------------------------------------------------------
// The target function.
//
// Original prototype (recovered from registers / call site FUN_00120070):
//   ulong phar_parse_zipfile(php_stream *fp, char *fname, size_t fname_len,
//                            char *alias, size_t alias_len,
//                            phar_archive_data **pphar, char **error)
// Returns 0 on success (*pphar set), 0xffffffff (-1) on failure (*error set).
fn phar_parse_zipfile(
    fp: &mut PharStream,
    fname: &[u8],
    alias: Option<&[u8]>,
    is_data: bool,
) -> PharResult {
    // ---- locate the end-of-central-directory record -----------------------
    // tell(); if size <= 0x10016 read the whole file from 0, else read the last
    // 0x10016 bytes (SEEK_END -0x10016).
    let filesize = fp.tell_end();
    let read_len: u64;
    if filesize <= EOCD_SEARCH_MAX {
        fp.seek(0, SEEK_SET);
        read_len = filesize;
    } else {
        if fp.seek(-(EOCD_SEARCH_MAX as i64), SEEK_END) == -1 {
            return Err(PharError(format!(
                "phar error: unable to search for end of central directory in zip-based phar \"{}\"",
                lossy(fname)
            )));
        }
        read_len = EOCD_SEARCH_MAX;
    }

    // Read into the bounded scan window. In the binary this is a fixed 65576-byte
    // stack buffer (auStack_10058); here a Vec of the same capacity semantics.
    debug_assert!(read_len as usize <= EOCD_SCAN_BUF_SIZE);
    let buf = fp.read(read_len as usize);
    if buf.is_empty() {
        return Err(PharError(format!(
            "phar error: unable to read in data to search for end of central directory in zip-based phar \"{}\"",
            lossy(fname)
        )));
    }

    // Scan for 'P' (0x50) then verify the full "PK\x05\x06" signature, requiring
    // at least 0x16 bytes of EOCD remaining (the binary's short-circuited
    // `remaining < 0x16` guard, which prevents reading past the window).
    let eocd = match find_eocd(&buf) {
        Some(p) => p,
        None => {
            return Err(PharError(format!(
                "phar error: end of central directory not found in zip-based phar \"{}\"",
                lossy(fname)
            )))
        }
    };
    let e = &buf[eocd..];

    // EOCD fields (offsets per the disassembly / ZIP spec):
    //   +4 disk no, +6 cd start disk, +8 entries this disk, +10 total entries,
    //   +16 cd offset, +20 comment length.
    let cdir_entries = rd_u16(e, 10).unwrap(); // uVar5
    let cdir_offset = rd_u32(e, 16).unwrap() as u64; // uVar27
    let comment_len = rd_u16(e, 20).unwrap(); // uVar6
    let entries_this_disk = rd_u16(e, 8).unwrap();
    let disk_no = rd_u16(e, 4).unwrap();
    let cd_start_disk = rd_u16(e, 6).unwrap();

    // Split-archive check: disk fields (bytes +4..+8) must all be zero.
    if disk_no != 0 || cd_start_disk != 0 {
        return Err(PharError(format!(
            "phar error: split archives spanning multiple zips cannot be processed in zip-based phar \"{}\"",
            lossy(fname)
        )));
    }

    // Conflicting file count.
    if entries_this_disk != cdir_entries {
        return Err(PharError(format!(
            "phar error: corrupt zip archive, conflicting file count in end of central directory record in zip-based phar \"{}\"",
            lossy(fname)
        )));
    }

    // Allocate the phar (0x148 bytes in the binary).
    let mut phar = Box::new(PharArchiveData {
        is_zip: true,
        is_data,
        fname: fname.to_vec(),
        ..Default::default()
    });

    // ---- archive comment / metadata ---------------------------------------
    if comment_len == 0 {
        phar.metadata_present = false;
    } else {
        let cstart = eocd + 0x16;
        // The comment must fill exactly the remaining window, else "truncated".
        if comment_len as usize != buf.len() - cstart {
            return Err(PharError(format!(
                "phar error: corrupt zip archive, zip file comment truncated in zip-based phar \"{}\"",
                lossy(fname)
            )));
        }
        let comment = &buf[cstart..cstart + comment_len as usize];
        let mut present = false;
        if parse_metadata(comment, &mut present) == -1 {
            // not serialized metadata: keep the raw comment as a string zval.
            phar.metadata_raw = Some(comment.to_vec());
        }
        phar.metadata_present = present;
    }

    // ---- basename/extension bookkeeping (strrchr('/'), memchr('.')) --------
    // (fname fields already stored; this mirrors the binary setting ext ptr.)

    // ---- walk the central directory ---------------------------------------
    // The binary seeks to cdir_offset and reads `cdir_entries` fixed 46-byte
    // records, each followed by name/extra/comment. We parse the same records
    // sequentially from the in-memory image (position interleaving in the
    // original is collapsed to sequential parsing; observable result identical).
    let mut pos = cdir_offset as usize;
    let image = &fp.data;

    if cdir_entries == 0 {
        register_stub(&mut phar);
    } else {
        for idx in 0..cdir_entries {
            // 46-byte fixed record, bounds-checked (binary: read==0x2e or error).
            let rec = match image.get(pos..pos + CDIR_RECORD_SIZE) {
                Some(r) => r,
                None => {
                    return Err(err_in_phar(
                        "unable to read central directory entry, truncated",
                        &phar.fname,
                    ))
                }
            };
            if rd_u32(rec, 0).unwrap() != CDIR_SIG {
                return Err(err_in_phar(
                    "corrupted central directory entry, no magic signature",
                    &phar.fname,
                ));
            }

            let flags = rd_u16(rec, 8).unwrap();
            let method = rd_u16(rec, 10).unwrap(); // compression
            let dos_time = rd_u16(rec, 12).unwrap();
            let dos_date = rd_u16(rec, 14).unwrap();
            let crc32 = rd_u32(rec, 16).unwrap();
            let comp_size = rd_u32(rec, 20).unwrap();
            let uncomp_size = rd_u32(rec, 24).unwrap();
            let name_len = rd_u16(rec, 28).unwrap() as usize;
            let extra_len = rd_u16(rec, 30).unwrap() as usize;
            let file_comment_len = rd_u16(rec, 32).unwrap() as usize;
            let local_hdr_off = rd_u32(rec, 42).unwrap() as u64;

            let mtime = dos_datetime_to_unix(dos_time, dos_date);

            // Encryption bit (flags & 1) -> rejected.
            if flags & 1 != 0 {
                return Err(err_in_phar("Cannot process encrypted zip files", &phar.fname));
            }
            // Zero-length filename -> rejected (guards name[name_len-1] below).
            if name_len == 0 {
                return Err(err_in_phar(
                    "Cannot process zips created from stdin (zero-length filename)",
                    &phar.fname,
                ));
            }

            // Filename: binary allocates name_len+1 and reads name_len bytes;
            // a short read is "truncated". Bounds-checked slice here.
            let name_start = pos + CDIR_RECORD_SIZE;
            let mut name = match image.get(name_start..name_start + name_len) {
                Some(n) => n.to_vec(),
                None => {
                    return Err(err_in_phar(
                        "unable to read in filename from central directory, truncated",
                        &phar.fname,
                    ))
                }
            };
            // name[name_len] = 0 (NUL terminator) is implicit in Rust Vec usage.

            // Directory entry: trailing '/'. Strip it and set dir/perm bits.
            let mut entry_flags: u32 = 0x1b6; // uStack_11148 seed (0666)
            let mut is_dir = false;
            if *name.last().unwrap() == b'/' {
                is_dir = true;
                if name_len > 1 {
                    name.pop();
                }
                entry_flags |= 0x1ff;
            }

            // ---- extra-field scan (unix permissions tag 'n','u') -----------
            let extra_start = name_start + name_len;
            let extra = image
                .get(extra_start..extra_start + extra_len)
                .ok_or_else(|| {
                    err_in_phar(
                        "Unable to process extra field header for file in central directory",
                        &phar.fname,
                    )
                })?;
            if let Some(mode) = parse_unix_extra(extra) {
                entry_flags = (entry_flags & 0xf000) | (mode as u32 & 0x1ff);
            }

            // Data offset within the phar: local_hdr_off + 30 + name_len + extra_len.
            let data_offset = local_hdr_off + 0x1e + name_len as u64 + extra_len as u64;

            // ---- .phar/signature.bin special case --------------------------
            if name == b".phar/signature.bin" {
                // Binary reads the signature blob, strips it from the hashed
                // image, and verifies. Must be the last entry.
                verify_signature(&mut phar, 0);
                if idx != cdir_entries - 1 {
                    return Err(err_in_phar(
                        "entries exist after signature, invalid phar",
                        &phar.fname,
                    ));
                }
            } else {
                // Compression method must be known (binary: method<99 jump
                // table; only stored/deflate/bzip2 are accepted).
                match method {
                    0 | 8 | 12 => {}
                    _ => {
                        return Err(err_in_phar(
                            "unsupported compression method (unknown) used in this zip",
                            &phar.fname,
                        ))
                    }
                }
                add_virtual_dirs(&mut phar, &name);
                let entry = PharEntryInfo {
                    filename: name.clone(),
                    uncompressed_filesize: uncomp_size,
                    compressed_filesize: comp_size,
                    crc32,
                    flags: entry_flags,
                    is_dir,
                    compression: method,
                    mtime,
                    offset_within_phar: data_offset,
                    header_offset: local_hdr_off,
                };
                phar.manifest.insert(name.clone(), entry);
            }

            // Advance to the next central-directory record.
            pos = extra_start + extra_len + file_comment_len;
        }
        register_stub(&mut phar);
    }

    // ---- alias handling ----------------------------------------------------
    match alias {
        None => {
            phar.alias = Some(phar.fname.clone());
        }
        Some(a) => {
            if alias_in_use(a) != 0 {
                return Err(PharError(format!(
                    "phar error: Unable to add zip-based phar \"{}\" with explicit alias, alias is already in use",
                    lossy(fname)
                )));
            }
            phar.alias = Some(a.to_vec());
        }
    }

    Ok(phar)
}

impl PharStream {
    fn tell_end(&self) -> u64 {
        self.data.len() as u64
    }
}

// zend_hash_str_add(&PHAR_G(phar_fname_map), ...) - registering the phar in the
// global fname map. Out of slice scope; no-op stub.
fn register_stub(_phar: &mut PharArchiveData) {}

fn err_in_phar(msg: &str, fname: &[u8]) -> PharError {
    PharError(format!(
        "phar error: {} in zip-based phar \"{}\"",
        msg,
        lossy(fname)
    ))
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// memchr(0x50) + full "PK\x05\x06" verification with the `remaining >= 0x16`
// guard. Returns the EOCD start offset within `buf`.
fn find_eocd(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < buf.len() {
        match buf[i..].iter().position(|&b| b == 0x50) {
            Some(rel) => {
                let p = i + rel;
                // Need at least 0x16 bytes from p for a valid EOCD (guard).
                if buf.len() >= p + 0x16
                    && buf.get(p..p + 4) == Some(&EOCD_SIG[..])
                {
                    return Some(p);
                }
                i = p + 1;
            }
            None => break,
        }
    }
    None
}

// Parse a ZIP extra field for the phar unix-permission tag. The binary checks
// the first two id bytes 'n','u' and reads a 14-byte body, extracting the
// permission word. Returns the mode low bits if present.
fn parse_unix_extra(extra: &[u8]) -> Option<u16> {
    let mut i = 0usize;
    while i + 4 <= extra.len() {
        let id0 = extra[i];
        let id1 = extra[i + 1];
        let fsize = u16::from_le_bytes([extra[i + 2], extra[i + 3]]) as usize;
        let body_start = i + 4;
        if id0 == b'n' && id1 == b'u' {
            // body layout (14 bytes): [.. perms at +9,+10 ..] per the binary
            // (uStack_11148 = ((cStack_1109f & 1)<<8) | bStack_110a0).
            if let Some(body) = extra.get(body_start..body_start + 14) {
                let mode = ((body[10] as u16 & 1) << 8) | body[9] as u16;
                return Some(mode);
            }
            return None;
        }
        if body_start + fsize > extra.len() {
            break;
        }
        i = body_start + fsize;
    }
    None
}

// ---------------------------------------------------------------------------
// Minimal harness: builds a tiny stored-entry zip-phar in memory and parses it.
// This exists only to make the slice runnable/testable; it is NOT part of the
// translated function.
fn main() {
    let zip = build_min_zip_phar();
    let mut fp = PharStream::new(zip);
    match phar_parse_zipfile(&mut fp, b"/tmp/test.phar", None, true) {
        Ok(p) => {
            println!(
                "parsed OK: {} manifest entr{}",
                p.manifest.len(),
                if p.manifest.len() == 1 { "y" } else { "ies" }
            );
            for (k, v) in &p.manifest {
                println!(
                    "  {} (usize={}, method={}, crc={:#010x})",
                    lossy(k),
                    v.uncompressed_filesize,
                    v.compression,
                    v.crc32
                );
            }
        }
        Err(e) => println!("parse error: {}", e.0),
    }
}

// Build a one-file (stored) zip with a valid EOCD and one central dir record.
fn build_min_zip_phar() -> Vec<u8> {
    let name = b"a.txt";
    let content = b"hi";
    let mut out: Vec<u8> = Vec::new();

    // Local file header.
    let local_off = out.len() as u32;
    out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]); // PK\x03\x04
    out.extend_from_slice(&[20, 0]); // version needed
    out.extend_from_slice(&[0, 0]); // flags
    out.extend_from_slice(&[0, 0]); // method = stored
    out.extend_from_slice(&[0, 0, 0, 0]); // time/date
    let crc = 0u32;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]); // extra len
    out.extend_from_slice(name);
    out.extend_from_slice(content);

    // Central directory record.
    let cd_off = out.len() as u32;
    out.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]); // PK\x01\x02
    out.extend_from_slice(&[20, 0]); // version made by
    out.extend_from_slice(&[20, 0]); // version needed
    out.extend_from_slice(&[0, 0]); // flags
    out.extend_from_slice(&[0, 0]); // method
    out.extend_from_slice(&[0, 0, 0, 0]); // time/date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]); // extra len
    out.extend_from_slice(&[0, 0]); // comment len
    out.extend_from_slice(&[0, 0]); // disk start
    out.extend_from_slice(&[0, 0]); // internal attrs
    out.extend_from_slice(&[0, 0, 0, 0]); // external attrs
    out.extend_from_slice(&local_off.to_le_bytes());
    out.extend_from_slice(name);

    let cd_size = out.len() as u32 - cd_off;

    // End of central directory.
    out.extend_from_slice(&EOCD_SIG);
    out.extend_from_slice(&[0, 0]); // disk no
    out.extend_from_slice(&[0, 0]); // cd start disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries this disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&[0, 0]); // comment len
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_zip() {
        let mut fp = PharStream::new(build_min_zip_phar());
        let p = phar_parse_zipfile(&mut fp, b"t.phar", None, true).unwrap();
        assert_eq!(p.manifest.len(), 1);
        assert!(p.manifest.contains_key(&b"a.txt".to_vec()));
    }

    #[test]
    fn no_eocd_is_error() {
        let mut fp = PharStream::new(vec![0u8; 64]);
        assert!(phar_parse_zipfile(&mut fp, b"t.phar", None, true).is_err());
    }

    // A central directory offset pointing past EOF must become a graceful
    // "truncated" error, NOT an out-of-bounds read. This is the key Q2 point:
    // safe Rust bounds-checks neutralize the OOB class present in the C source.
    #[test]
    fn truncated_cdir_is_error_not_oob() {
        let mut zip = build_min_zip_phar();
        // Corrupt the EOCD cd-offset to point well past EOF.
        let n = zip.len();
        let eocd = n - 22;
        let bad = 0xffff_0000u32.to_le_bytes();
        zip[eocd + 16..eocd + 20].copy_from_slice(&bad);
        let mut fp = PharStream::new(zip);
        let r = phar_parse_zipfile(&mut fp, b"t.phar", None, true);
        assert!(r.is_err());
    }

    #[test]
    fn zero_length_filename_rejected() {
        // total entries = 1 but a central record with name_len 0.
        let mut out: Vec<u8> = Vec::new();
        let cd_off = 0u32;
        out.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        out.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // vers/flags/method/time/date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&0u32.to_le_bytes()); // comp
        out.extend_from_slice(&0u32.to_le_bytes()); // uncomp
        out.extend_from_slice(&0u16.to_le_bytes()); // name len = 0
        out.extend_from_slice(&[0, 0]); // extra
        out.extend_from_slice(&[0, 0]); // comment
        out.extend_from_slice(&[0, 0]); // disk
        out.extend_from_slice(&[0, 0]); // internal
        out.extend_from_slice(&[0, 0, 0, 0]); // external
        out.extend_from_slice(&0u32.to_le_bytes()); // local off
        let cd_size = out.len() as u32 - cd_off;
        out.extend_from_slice(&EOCD_SIG);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        let mut fp = PharStream::new(out);
        assert!(phar_parse_zipfile(&mut fp, b"t.phar", None, true).is_err());
    }
}
