//! BugSpray Q2 (PHP, Case 1) — Rust port of `exif_process_IFD_in_TIFF`
//! recovered from `libphp5.so` (era 2.4.9, PHP 5.6.0~beta4) via GhidraMCP.
//!
//! Source of truth: `../ghidra/decompiled.c` (Ghidra native decompilation).
//! Target function : exif_process_IFD_in_TIFF == FUN_002b0790 @ 0x002b0790.
//!
//! This is a faithful translation of the TIFF image-file-directory (IFD)
//! parser plus the minimal closure it needs to be coherent and compilable.
//! The goal is to PRESERVE observable behavior (control flow, bounds checks,
//! buffer sizes, integer widths/signedness, endianness handling, the 101-level
//! nesting guard, the 12-byte IFD-entry stride, the sub-IFD recursion set and
//! the thumbnail handling) — NOT to "fix" the original defect. Where safe-Rust
//! semantics (slice bounds checks) neutralize an out-of-range read, that is
//! allowed to happen naturally and is documented in `translation_notes.md`.
//!
//! No `unsafe` is used. No external dependencies.

#![allow(clippy::needless_return)]
#![allow(dead_code)]

// =====================================================================
// Engine / libc layer, modeled with Rust equivalents (std behavior).
// These stand in for php_stream_*, safe_emalloc/erealloc, efree, etc.
// The original reads the image through a php_stream; we model that stream
// as an in-memory byte cursor over the file contents, which is a faithful
// model of the stream reads the target performs (seek / read / tell).
// =====================================================================

/// Model of a PHP `php_stream` over an in-memory file image.
pub struct PhpStream {
    data: Vec<u8>,
    pos: usize,
}

impl PhpStream {
    pub fn new(data: Vec<u8>) -> Self {
        PhpStream { data, pos: 0 }
    }
    /// php_stream_seek(infile, offset, SEEK_SET)
    fn seek(&mut self, offset: u64) {
        // SEEK_SET only (the target always passes whence 0).
        self.pos = offset as usize;
    }
    /// php_stream_tell(infile)
    #[allow(dead_code)]
    fn tell(&self) -> u64 {
        self.pos as u64
    }
    /// php_stream_read(infile, buf, count) -> bytes actually read.
    /// Mirrors a short read at EOF (returns < count), which the target
    /// treats as a recoverable error rather than reading out of bounds.
    fn read(&mut self, buf: &mut [u8], count: usize) -> usize {
        let avail = self.data.len().saturating_sub(self.pos);
        let n = count.min(avail).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        n
    }
}

/// One entry of ImageInfo->file.list[] (the C struct is 0x18 bytes:
/// {int type; size_t size; void *data}). Modeled by value here.
pub struct FileSection {
    pub type_: u32,
    pub size: usize,
    pub data: Vec<u8>,
}

/// image_info_type, modeled to the extent the TIFF IFD parser touches it.
/// Field comments give the recovered byte offset into the C struct.
#[derive(Default)]
pub struct ImageInfoType {
    pub infile_data: Vec<u8>, // backing store for the modeled php_stream (offset 0x00)
    pub infile_pos: usize,

    pub file_size: i64,     // 0x18  param_1[3]   — total file size
    pub file_type: i32,     // 0x20  param_1[4]   — detected file type (used by IFD_TAG)
    pub motorola_intel: i32, // 0x70 param_1+0xe  — 0 = Intel/LE, !=0 = Motorola/BE

    pub thumbnail_width: u32,  // 0x28  (param_1+5)
    pub thumbnail_height: u32, // 0x24  ((long)param_1+0x24)
    pub is_color_field: i32,   // 0x2c  ((long)param_1+0x2c) — from PhotometricInterpretation

    pub thumbnail_filetype: i32, // 0xe8  param_1+0x1d
    pub thumbnail_size: u64,     // 0x100 param_1[0x20]
    pub thumbnail_offset: u64,   // 0x108 param_1[0x21]
    pub thumbnail_data: Option<Vec<u8>>, // 0x110 param_1[0x22]

    pub sections_found: u32,  // 0x118 param_1+0x23 (bitmask)
    pub read_thumbnail: i32,  // 0x200 param_1+0x40
    pub ifd_nesting_level: i32, // 0x208 param_1+0x41

    pub sections: Vec<FileSection>, // count @0x210 param_1+0x42, list @0x218 param_1[0x43]

    pub error_log: Vec<String>, // observable side effect of exif_error_docref
}

impl ImageInfoType {
    fn seek(&mut self, offset: u64) {
        self.infile_pos = offset as usize;
    }
    fn read(&mut self, dst: &mut [u8], count: usize) -> usize {
        let avail = self.infile_data.len().saturating_sub(self.infile_pos);
        let n = count.min(avail).min(dst.len());
        dst[..n].copy_from_slice(&self.infile_data[self.infile_pos..self.infile_pos + n]);
        self.infile_pos += n;
        n
    }
}

// =====================================================================
// Constants recovered from the binary.
// =====================================================================

/// DAT_005644c0 — bytes-per-format table (read from the binary; see
/// translation_notes.md). Index by TIFF format code.
/// [undef,BYTE,ASCII,SHORT,LONG,RATIONAL,SBYTE,UNDEFINED,SSHORT,SLONG,
///  SRATIONAL,FLOAT,DOUBLE]
const FORMAT_BYTES: [i32; 13] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];

/// Bounds-aware accessor for the format-size table. The original indexed the
/// fixed 13-entry table directly; a format code of 13 (0xd, accepted by the
/// nesting/format validation) would index one past the table in C. Here the
/// out-of-range case is handled explicitly (returns 0) rather than reading
/// adjacent memory — a natural neutralization of a latent OOB table read.
fn fmt_bytes(format: usize) -> i32 {
    if format < FORMAT_BYTES.len() {
        FORMAT_BYTES[format]
    } else {
        0
    }
}

// Section-index tags used when recursing into sub-directories.
const SECTION_THUMBNAIL: i32 = 4;
const SECTION_EXIF: i32 = 7;
const SECTION_GPS: i32 = 9;
const SECTION_INTEROP: i32 = 10;

// =====================================================================
// Low-level value readers (closure: FUN_002aea60 = php_ifd_get32).
// All reads are bounds-checked slice indexing: an out-of-range access
// panics instead of reading out of bounds (see notes).
// =====================================================================

/// 16-bit reader. `motorola == false` => little-endian (Intel);
/// `true` => big-endian (Motorola). Inlined in the binary as CONCAT11.
fn read16u(buf: &[u8], off: usize, motorola: bool) -> u16 {
    let b0 = buf[off];
    let b1 = buf[off + 1];
    if !motorola {
        (b0 as u16) | ((b1 as u16) << 8)
    } else {
        ((b0 as u16) << 8) | (b1 as u16)
    }
}

/// FUN_002aea60 — php_ifd_get32. Faithful: assembles 4 bytes honoring the
/// motorola/intel flag. Returned as u32 (the binary's `uint`); the C
/// `(int)(char)topbyte << 24` sign-extension produces the identical 32-bit
/// bit pattern.
fn php_ifd_get32(buf: &[u8], off: usize, motorola: bool) -> u32 {
    let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
    if !motorola {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

// =====================================================================
// Closure: exif_file_sections_add (FUN_002ae9a0)
// =====================================================================

/// Appends a new file section of `size` bytes (zero-initialized, mirroring
/// safe_emalloc) and returns its index. The C version initializes type to
/// 0xffff then overwrites with the requested type; we set it directly.
fn exif_file_sections_add(info: &mut ImageInfoType, type_: u32, size: usize) -> usize {
    let idx = info.sections.len();
    let data = if size != 0 { vec![0u8; size] } else { Vec::new() };
    info.sections.push(FileSection { type_, size, data });
    idx
}

// =====================================================================
// Closure: exif_file_section_realloc (FUN_002add10)
// =====================================================================

/// Reallocates section `index` to `new_size` bytes. Returns 0 on success,
/// -1 (0xffffffff) if the section index is undefined.
fn exif_file_section_realloc(info: &mut ImageInfoType, index: usize, new_size: usize) -> i32 {
    if index < info.sections.len() {
        let s = &mut info.sections[index];
        s.data.resize(new_size, 0);
        s.size = new_size;
        0
    } else {
        exif_error_docref(
            info,
            "Illegal reallocating of undefined file section".to_string(),
        );
        -1
    }
}

// =====================================================================
// Closure: exif_get_tagname (FUN_002ad1b0) — faithful (short).
// Walks the tag table (pairs of {u16 id, *name}) until it finds the id or
// the terminator 0xfffd. Modeled over a slice of (id, name) pairs.
// =====================================================================

fn exif_get_tagname(tag: u16, table: &[(u16, &'static str)]) -> &'static str {
    for &(id, name) in table {
        if id == 0xfffd {
            break;
        }
        if id == tag {
            return name;
        }
    }
    // 0xfffd sentinel reached: "UndefinedTag:0x%04X" in the original; we
    // return a stable placeholder (only used in error strings).
    "UndefinedTag"
}

// =====================================================================
// Closure STUB: exif_error_docref (FUN_002ad360) — varargs error logger.
// The original formats via php_verror into the engine's error machinery.
// We record the (already-formatted-enough) message; this preserves the
// observable "an error was reported" behavior without the engine.
// =====================================================================

fn exif_error_docref(info: &mut ImageInfoType, message: String) {
    info.error_log.push(message);
}

// =====================================================================
// Closure STUB: exif_thumbnail_build (FUN_002adde0).
// Large (1274 bytes); it rebuilds a TIFF-format thumbnail from the stored
// thumbnail directory. It is tangential to the IFD-parse memory-safety
// question, depends on further sub-helpers (FUN_002ad7a0, ...), and is
// faithfully STUBBED here: it records that a build was requested.
// =====================================================================

fn exif_thumbnail_build(info: &mut ImageInfoType) {
    // Original guard: only acts when thumbnail data exists and the thumbnail
    // filetype is TIFF (7) or TIFF_MM/II (8): `*(int*)(0xe8) - 7U < 2`.
    let ft = info.thumbnail_filetype as u32;
    if info.thumbnail_data.is_some() && ft.wrapping_sub(7) < 2 {
        info.error_log
            .push("[stub] exif_thumbnail_build invoked".to_string());
    }
}

// =====================================================================
// Closure STUB: exif_process_IFD_TAG (FUN_002af430).
// Very large (4870 bytes) tag dispatcher with its own closure
// (FUN_002aec40/002aeab0/002aedf0/002af110/...). Out of the minimal scope
// of the TIFF-IFD parser slice, so faithfully STUBBED: it returns success
// (1), the dominant return value for a well-formed tag in the original.
// Its own nesting guard and error reporting are summarized, not reproduced.
// =====================================================================

#[allow(clippy::too_many_arguments)]
fn exif_process_IFD_TAG(
    info: &mut ImageInfoType,
    _entry: &[u8],
    _offset_base: i64,
    _ifd_length: usize,
    _displacement: i64,
    _section_index: i32,
    _read_next_ifd: i32,
) -> i32 {
    // Faithful stub: mark EXIF section as seen (original sets bit 0x4) and
    // return success so the target's control flow continues as in the binary.
    info.sections_found |= 0x4;
    if info.ifd_nesting_level > 100 {
        exif_error_docref(
            info,
            "corrupt EXIF header: maximum directory nesting level reached".to_string(),
        );
        return 0;
    }
    1
}

// =====================================================================
// TARGET: exif_process_IFD_in_TIFF (FUN_002b0790 @ 0x002b0790)
//
// Signature recovered: int exif_process_IFD_in_TIFF(
//      image_info_type *ImageInfo, size_t dir_offset, int section_index)
// Returns 1 on success, 0 on error.
// =====================================================================

fn exif_process_IFD_in_TIFF(
    info: &mut ImageInfoType,
    dir_offset: i64,
    section_index: i32,
) -> i32 {
    // The original selects a per-section tag_table (DAT_00ba8400 / 00ba8620 /
    // 00ba8380) by section_index (9 => GPS, 10 => Interop, else TIFF). That
    // table is only consumed by exif_get_tagname inside error strings, so it
    // is not materialized here beyond the choice being recorded in notes.

    // Nesting guard: the entire body runs only when nesting < 0x65 (101).
    if info.ifd_nesting_level >= 0x65 {
        return 0;
    }

    // filesize must cover at least the 2-byte entry count at dir_offset.
    if (info.file_size as u64) < (dir_offset as u64).wrapping_add(2) {
        exif_error_docref(
            info,
            "Error in TIFF: filesize less than start of IFD dir".to_string(),
        );
        return 0;
    }

    let motorola = info.motorola_intel != 0;

    // Add a fresh section (type 0x123) sized 2, read the entry count into it.
    let ifd_index = exif_file_sections_add(info, 0x123, 2);
    info.seek(dir_offset as u64);
    {
        let mut hdr = [0u8; 2];
        let n = info.read(&mut hdr, 2);
        let s = &mut info.sections[ifd_index];
        s.data[..n].copy_from_slice(&hdr[..n]);
    }

    let num_entries = read16u(&info.sections[ifd_index].data, 0, motorola) as u32;
    // dir_size = num_entries*12 + 6  (entries + count field + next-IFD ptr)
    let dir_size: usize = (num_entries.wrapping_mul(0xc).wrapping_add(6)) as i32 as usize;

    if (dir_offset as u64).wrapping_add(dir_size as u64) > info.file_size as u64 {
        exif_error_docref(
            info,
            "Error in TIFF: filesize less than size of IFD dir".to_string(),
        );
        return 0;
    }

    if exif_file_section_realloc(info, ifd_index, dir_size) != 0 {
        return 0;
    }

    // Read the remainder of the directory (dir_size - 2 bytes after the count).
    {
        let mut rest = vec![0u8; dir_size - 2];
        let n = info.read(&mut rest, dir_size - 2);
        let s = &mut info.sections[ifd_index];
        s.data[2..2 + n].copy_from_slice(&rest[..n]);
    }

    // Local working copy of the directory bytes (the binary keeps re-fetching
    // the section data pointer; a local copy is behaviorally equivalent and
    // keeps borrows sound across the recursive calls below).
    let mut dir = info.sections[ifd_index].data.clone();

    // next-IFD offset lives in the last 4 bytes of the directory.
    let next_ifd_offset = php_ifd_get32(&dir, dir_size - 4, motorola);

    // -----------------------------------------------------------------
    // Pass 1 (binary LAB_002b09d0/LAB_002b0aad): walk entries to extract
    // ImageWidth / ImageLength / PhotometricInterpretation from INLINE
    // values and to compute the directory's true extent `cur_size`
    // (local_e0) when entries carry EXTERNAL (offset) values.
    // -----------------------------------------------------------------
    let mut cur_size: usize = dir_size; // local_e0
    // `val` persists across iterations exactly like the binary's local_b8,
    // which is zeroed once before the loop (not per-entry).
    let mut val: i64 = 0;

    if num_entries != 0 {
        for i in 0..num_entries as usize {
            let eoff = 2 + i * 12; // entry start within `dir`
            let tag = read16u(&dir, eoff, motorola);
            let mut format = read16u(&dir, eoff + 2, motorola) as u32;

            // Format validation: valid codes are 0..=13; else switch to BYTE.
            if format == 0 || format > 13 {
                let msg = format!(
                    "Read from TIFF: tag(0x{:04X}): Illegal format code 0x{:04X}, switching to BYTE",
                    tag, format
                );
                exif_error_docref(info, msg);
                format = 1; // BYTE
            }

            let components = php_ifd_get32(&dir, eoff + 4, motorola) as i64;
            let byte_count = (components * fmt_bytes(format as usize) as i64) as u64;

            if byte_count > 4 {
                // External value: it lives at `value_offset` in the file.
                // Extend cur_size only for a contiguous append, faithfully
                // reproducing the binary's guarded ternary at LAB_002b0b4a.
                let value_offset = php_ifd_get32(&dir, eoff + 8, motorola) as u64;
                let end = value_offset + byte_count;
                if (cur_size as u64 + dir_offset as u64) < end
                    && value_offset == (cur_size as u64 + dir_offset as u64)
                {
                    cur_size = (end - dir_offset as u64) as usize;
                }
                continue; // external values skip inline tag extraction
            }

            // Inline value (<= 4 bytes): decode by format.
            match format {
                4 => {
                    // LONG
                    val = php_ifd_get32(&dir, eoff + 8, motorola) as i64;
                }
                3 => {
                    // SHORT (unsigned)
                    val = read16u(&dir, eoff + 8, motorola) as i64;
                }
                8 => {
                    // SSHORT (signed)
                    val = (read16u(&dir, eoff + 8, motorola) as i16) as i64;
                }
                9 => {
                    // SLONG
                    val = php_ifd_get32(&dir, eoff + 8, motorola) as i64;
                }
                _ => { /* BYTE/ASCII/etc.: val retains prior value (as in binary) */ }
            }

            // Tag handling (binary's do{} block).
            match tag {
                0x106 => {
                    // PhotometricInterpretation
                    if val < 9 {
                        let mask: u64 = 1u64 << (val as u64 & 0x3f);
                        if mask & 0x16c != 0 {
                            info.is_color_field = 1;
                        } else if mask & 0x13 != 0 {
                            info.is_color_field = 0;
                        }
                    }
                }
                0x100 | 0xa002 => {
                    // ImageWidth / ExifImageWidth
                    info.thumbnail_width = val as u32;
                }
                0x101 | 0xa003 => {
                    // ImageLength / ExifImageLength
                    info.thumbnail_height = val as u32;
                }
                _ => {}
            }
        }
    }

    // Final directory-extent checks (binary around LAB_002b1076 / LAB_002b1033).
    // section.size currently equals dir_size; the external-value pass may have
    // grown cur_size, in which case we must read the extended region.
    let section_size = info.sections[ifd_index].size as u64;
    if (info.file_size as u64) < (dir_offset as u64 + section_size) {
        exif_error_docref(
            info,
            "Error in TIFF: filesize less than size of IFD".to_string(),
        );
        return 0;
    }

    if dir_size < cur_size {
        // Need the external value bytes appended to the directory.
        if (info.file_size as u64) < cur_size as u64 + dir_offset as u64 {
            exif_error_docref(
                info,
                "Error in TIFF: filesize less than size of IFD (+ ext)".to_string(),
            );
            return 0;
        }
        if exif_file_section_realloc(info, ifd_index, cur_size) != 0 {
            return 0;
        }
        // read (cur_size - dir_size) more bytes at dir_offset + dir_size
        info.seek(dir_offset as u64 + dir_size as u64);
        {
            let extra = cur_size - dir_size;
            let mut buf = vec![0u8; extra];
            let n = info.read(&mut buf, extra);
            let s = &mut info.sections[ifd_index];
            s.data[dir_size..dir_size + n].copy_from_slice(&buf[..n]);
        }
        dir = info.sections[ifd_index].data.clone();
    }

    // -----------------------------------------------------------------
    // Pass 2 (binary LAB_002b0dc2): dispatch each entry. Sub-IFD tags
    // recurse into exif_process_IFD_in_TIFF; all others go to the tag
    // processor (stubbed). A tag-processor failure aborts with 0.
    // -----------------------------------------------------------------
    if num_entries != 0 {
        for i in 0..num_entries as usize {
            let eoff = 2 + i * 12;
            let tag = read16u(&dir, eoff, motorola);

            if tag == 0x8769 || tag == 0xa005 || tag == 0x8825 || tag == 0x14a {
                let sub_index: i32 = match tag {
                    0x8769 => {
                        info.sections_found |= 0x80;
                        SECTION_EXIF
                    }
                    0xa005 => {
                        info.sections_found |= 0x400;
                        SECTION_INTEROP
                    }
                    0x8825 => {
                        info.sections_found |= 0x200;
                        SECTION_GPS
                    }
                    _ => {
                        // 0x14a SubIFD
                        info.sections_found |= 0x10;
                        SECTION_THUMBNAIL
                    }
                };
                let sub_offset = php_ifd_get32(&dir, eoff + 8, motorola) as i64;
                info.ifd_nesting_level += 1;
                exif_process_IFD_in_TIFF(info, sub_offset, sub_index);

                // After a SubIFD (0x14a), the thumbnail may need to be read.
                if tag == 0x14a
                    && section_index != 4
                    && info.thumbnail_filetype != 0
                    && info.thumbnail_size != 0
                    && info.thumbnail_offset != 0
                    && info.read_thumbnail != 0
                    && info.thumbnail_data.is_none()
                {
                    read_thumbnail_and_build(info);
                }
            } else {
                let entry = dir[eoff..eoff + 12].to_vec();
                // offset_base in the binary is (data_ptr - dir_offset); passed
                // through to the stubbed processor.
                let r = exif_process_IFD_TAG(
                    info,
                    &entry,
                    -(dir_offset),
                    cur_size,
                    0,
                    section_index,
                    0,
                );
                if r == 0 {
                    return 0;
                }
            }
        }
    }

    // next-IFD link (binary LAB_002b1033): follow it unless we are already a
    // thumbnail IFD (section_index == 4).
    if next_ifd_offset != 0 && section_index != 4 {
        info.ifd_nesting_level += 1;
        exif_process_IFD_in_TIFF(info, next_ifd_offset as i64, SECTION_THUMBNAIL);
        if info.thumbnail_data.is_none()
            && info.thumbnail_offset != 0
            && info.thumbnail_size != 0
            && info.read_thumbnail != 0
        {
            read_thumbnail_and_build(info);
        }
    }

    1
}

/// Shared thumbnail read used at both recursion sites: allocate, seek, read,
/// warn on short read, then build. (safe_emalloc + php_stream_seek/read +
/// exif_thumbnail_build in the binary.)
fn read_thumbnail_and_build(info: &mut ImageInfoType) {
    let size = info.thumbnail_size as usize;
    let mut buf = vec![0u8; size];
    info.seek(info.thumbnail_offset);
    let n = info.read(&mut buf, size);
    if (n as u64) < info.thumbnail_size {
        exif_error_docref(
            info,
            "Thumbnail goes IFD boundary or end of file reached".to_string(),
        );
    }
    info.thumbnail_data = Some(buf);
    if info.read_thumbnail != 0 && info.thumbnail_offset != 0 {
        exif_thumbnail_build(info);
    }
}

// =====================================================================
// Minimal harness (not part of the original binary). Builds a tiny
// well-formed little-endian TIFF IFD and runs the parser, demonstrating
// the slice compiles and executes. Clearly a test scaffold.
// =====================================================================

fn main() {
    // TIFF header (8 bytes) + one IFD at offset 8 with two LONG entries:
    //   tag 0x0100 ImageWidth  = 640
    //   tag 0x0101 ImageLength = 480
    // next-IFD offset = 0.
    let mut f: Vec<u8> = Vec::new();
    f.extend_from_slice(b"II"); // Intel / little-endian
    f.extend_from_slice(&42u16.to_le_bytes()); // magic
    f.extend_from_slice(&8u32.to_le_bytes()); // offset to IFD0

    // IFD0 at offset 8:
    f.extend_from_slice(&2u16.to_le_bytes()); // entry count
    fn push_entry(f: &mut Vec<u8>, tag: u16, fmt: u16, count: u32, value: u32) {
        f.extend_from_slice(&tag.to_le_bytes());
        f.extend_from_slice(&fmt.to_le_bytes());
        f.extend_from_slice(&count.to_le_bytes());
        f.extend_from_slice(&value.to_le_bytes());
    }
    push_entry(&mut f, 0x0100, 4, 1, 640);
    push_entry(&mut f, 0x0101, 4, 1, 480);
    f.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0

    let file_size = f.len() as i64;

    let mut info = ImageInfoType {
        infile_data: f,
        file_size,
        file_type: 7, // TIFF_II
        motorola_intel: 0,
        read_thumbnail: 0,
        ..Default::default()
    };

    let rc = exif_process_IFD_in_TIFF(&mut info, 8, 0);

    println!("exif_process_IFD_in_TIFF -> {}", rc);
    println!("  thumbnail_width  = {}", info.thumbnail_width);
    println!("  thumbnail_height = {}", info.thumbnail_height);
    println!("  sections_found   = 0x{:x}", info.sections_found);
    println!("  sections         = {}", info.sections.len());
    println!("  errors           = {}", info.error_log.len());
    for e in &info.error_log {
        println!("    - {}", e);
    }

    assert_eq!(rc, 1);
    assert_eq!(info.thumbnail_width, 640);
    assert_eq!(info.thumbnail_height, 480);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_dir() {
        // file smaller than dir_offset + 2 must error out cleanly (no panic).
        let mut info = ImageInfoType {
            infile_data: vec![0u8; 4],
            file_size: 4,
            ..Default::default()
        };
        assert_eq!(exif_process_IFD_in_TIFF(&mut info, 8, 0), 0);
        assert!(!info.error_log.is_empty());
    }

    #[test]
    fn nesting_guard_stops_recursion() {
        let mut info = ImageInfoType {
            ifd_nesting_level: 101,
            file_size: 1024,
            ..Default::default()
        };
        assert_eq!(exif_process_IFD_in_TIFF(&mut info, 8, 0), 0);
    }

    #[test]
    fn format_table_bounds() {
        assert_eq!(fmt_bytes(5), 8); // RATIONAL
        assert_eq!(fmt_bytes(13), 0); // out-of-range code neutralized
    }
}
