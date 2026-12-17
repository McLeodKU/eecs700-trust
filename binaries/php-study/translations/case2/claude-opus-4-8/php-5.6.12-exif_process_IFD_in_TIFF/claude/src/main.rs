//! Faithful Rust recompilation of PHP 5.6.12 `exif_process_IFD_in_TIFF`.
//!
//! Source of truth: Ghidra machine-level views (disassembly / strings / xrefs /
//! data) of `FUN_002b2500` and its closure in `libphp5.so`
//! (era apache2-study 2.4.16, PHP 5.6.12, x86:LE:64 ELF shared object).
//! **No decompiler output was used.** All control/data flow, buffer sizes,
//! integer widths/signedness, byte-order handling, tag constants and the
//! TIFF-format-size table were recovered directly from assembly.
//!
//! Scope (function-closure, see translation_notes.md):
//!   target : exif_process_IFD_in_TIFF  (FUN_002b2500)
//!   recompiled closure:
//!     exif_file_sections_add          (FUN_002b0170)
//!     exif_file_section_realloc       (FUN_002af9d0)
//!     php_ifd_get32u / php_ifd_get16u (FUN_002af580 + inlined 16-bit reads)
//!   documented stubs (closure, see notes):
//!     exif_process_IFD_TAG            (FUN_002b1160, 4919 bytes)
//!     exif_thumbnail_build            (FUN_002b0230)
//!     exif_get_tagname                (FUN_002aeed0)
//!     exif_error_docref               (FUN_002af110)
//!
//! `php_stream_*` are modelled with an in-memory byte buffer (Rust std
//! equivalent). This is defensive research: no exploit / PoC is produced.

#![allow(dead_code)]

// ---------------------------------------------------------------------------
// Recovered constants
// ---------------------------------------------------------------------------

/// php_tiff_bytes_per_format[], read from .rodata at 0x00581ca0 (14 dwords).
/// index = TIFF format code; element = size in bytes of one component.
const BYTES_PER_FORMAT: [u32; 14] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 1];

/// Recursion guard limit: `CMP dword[ImageInfo+0x208], 0x64 ; JG return`.
const MAX_IFD_NESTING_LEVEL: i32 = 0x64; // 100

// sections_found flag bits (recovered from `OR dword[ImageInfo+0x118], imm`)
const FOUND_EXIF_IFD: u32 = 0x80; // tag 0x8769
const FOUND_GPS_IFD: u32 = 0x200; // tag 0x8825
const FOUND_INTEROP_IFD: u32 = 0x400; // tag 0xa005
const FOUND_SUB_IFD: u32 = 0x10; // tag 0x14a

// section_index / "mark" values used on recursion (from immediates)
const SECTION_SUBIFD: i32 = 4;
const SECTION_EXIF: i32 = 7;
const SECTION_GPS: i32 = 9;
const SECTION_INTEROP: i32 = 0xa;

// section type passed to exif_file_sections_add for a TIFF IFD (EDX=0x123)
const M_SOFN_IFD_TYPE: i32 = 0x123;

// Recovered error-message format strings (used only by exif_error_docref stub).
const ERR_START_OF_IFD: &str =
    "Error in TIFF: filesize(x%04X) less than start of IFD dir(x%04X)"; // 0x582118
const ERR_IFD_DIR: &str =
    "Error in TIFF: filesize(x%04X) less than size of IFD dir(x%04X)"; // 0x5820d8
const ERR_IFD: &str = "Error in TIFF: filesize(x%04X) less than size of IFD(x%04X)"; // 0x582098
const ERR_IFD_PLUS: &str =
    "Error in TIFF: filesize(x%04X) less than size of IFD(x%04X + x%04X)"; // 0x582050
const ERR_ILLEGAL_FORMAT: &str =
    "Read from TIFF: tag(0x%04X,%12s): Illegal format code 0x%04X, switching to BYTE"; // 0x582000
const ERR_THUMB_BOUNDARY: &str = "Thumbnail goes IFD boundary or end of file reach"; // 0x581de0

// ---------------------------------------------------------------------------
// Minimal engine types (modelled only as far as the target touches them)
// ---------------------------------------------------------------------------

/// In-memory stand-in for `php_stream *ImageInfo->infile`.
/// Only the behaviour the target relies on (seek/read/returned count) is kept.
struct Stream {
    data: Vec<u8>,
    pos: usize,
}

impl Stream {
    fn new(data: Vec<u8>) -> Self {
        Stream { data, pos: 0 }
    }
    /// php_stream_seek(infile, off, SEEK_SET)
    fn seek_set(&mut self, off: usize) {
        self.pos = off;
    }
    /// php_stream_read(infile, buf, n) -> bytes actually copied.
    /// Safe-Rust bounds: never reads past the backing buffer.
    fn read(&mut self, buf: &mut [u8], n: usize) -> usize {
        let avail = self.data.len().saturating_sub(self.pos);
        let count = n.min(buf.len()).min(avail);
        buf[..count].copy_from_slice(&self.data[self.pos..self.pos + count]);
        self.pos += count;
        count
    }
}

/// One entry of ImageInfo->file.list (24 bytes in the binary:
/// +0x00 int type, +0x08 size_t size, +0x10 char* data).
struct ExifSection {
    section_type: i32,
    size: usize,
    data: Vec<u8>,
}

/// image_info_type, modelled with exactly the fields the target reads/writes.
/// Field comments give the recovered struct offset.
struct ImageInfo {
    infile: Stream,         // +0x000 php_stream*
    file_size: usize,       // +0x018 FileSize
    thumb_height: i32,      // +0x024 (tag 0x101/0xa003)
    thumb_width: i32,       // +0x028 (tag 0x100/0xa002)
    thumb_ftype_flag: i32,  // +0x02c (set from tag 0x106 PhotometricInterpretation)
    motorola_intel: i32,    // +0x070 byte order: 0 => Intel/LE, !=0 => Motorola/BE
    thumb_filetype: i32,    // +0x0e8 thumbnail image type (7/8 => TIFF strips)
    thumb_offset: usize,    // +0x100 Thumbnail.offset
    thumb_size: usize,      // +0x108 Thumbnail.size
    thumb_data: Option<Vec<u8>>, // +0x110 Thumbnail.data (NULL until read)
    sections_found: u32,    // +0x118 flag bitset
    read_thumbnail: i32,    // +0x200 read_thumbnail request flag
    ifd_nesting_level: i32, // +0x208 recursion counter
    sections_count: i32,    // +0x210 file.count
    sections: Vec<ExifSection>, // +0x218 file.list
}

// ---------------------------------------------------------------------------
// Byte-order readers (FUN_002af580 and the inlined 16-bit loads)
// ---------------------------------------------------------------------------

/// php_ifd_get32u: `MOV EAX,[ptr]` then `BSWAP` iff motorola (FUN_002af580).
#[inline]
fn php_ifd_get32u(b: &[u8], motorola: bool) -> u32 {
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    if motorola {
        v.swap_bytes()
    } else {
        v
    }
}

/// php_ifd_get16u: inlined in the binary as `MOVZX` (+ `ROL r,8` when motorola).
#[inline]
fn php_ifd_get16u(b: &[u8], motorola: bool) -> u16 {
    let v = u16::from_le_bytes([b[0], b[1]]);
    if motorola {
        v.swap_bytes()
    } else {
        v
    }
}

// ---------------------------------------------------------------------------
// exif_file_sections_add  (FUN_002b0170)
// Appends a new section (type, size, freshly-allocated data) to file.list and
// returns the index of the new entry (the old count).
// ---------------------------------------------------------------------------
fn exif_file_sections_add(ii: &mut ImageInfo, stype: i32, size: usize) -> i32 {
    let idx = ii.sections_count; // return value = old count
    ii.sections.push(ExifSection {
        section_type: stype,
        size,
        data: vec![0u8; size], // safe_emalloc(1, size, 0)
    });
    ii.sections_count += 1;
    idx
}

// ---------------------------------------------------------------------------
// exif_file_section_realloc  (FUN_002af9d0)
// Grows section[sn].data to `size`; returns 0 on success, -1 if sn out of range
// (the "Illegal reallocating of undefined file section" path).
// ---------------------------------------------------------------------------
fn exif_file_section_realloc(ii: &mut ImageInfo, sn: i32, size: usize) -> i32 {
    if sn >= ii.sections_count || sn < 0 {
        exif_error_docref(ii, "Illegal reallocating of undefined file section");
        return -1;
    }
    let s = &mut ii.sections[sn as usize];
    s.data.resize(size, 0u8);
    s.size = size;
    0
}

// ---------------------------------------------------------------------------
// Closure stubs (documented in translation_notes.md)
// ---------------------------------------------------------------------------

/// exif_get_tagname (FUN_002aeed0): look up a tag's name; stubbed to a formatted
/// hex string, matching the "0x%04X" fallback the binary uses for unknown tags.
fn exif_get_tagname(tag: u16) -> String {
    format!("0x{:04X}", tag)
}

/// exif_error_docref (FUN_002af110 -> php_verror): error/warning reporting.
/// Stubbed to stderr; has no effect on the parse's data flow.
fn exif_error_docref(_ii: &ImageInfo, msg: &str) {
    eprintln!("[exif] {}", msg);
}

/// exif_process_IFD_TAG (FUN_002b1160, 4919 bytes): processes one non-sub-IFD
/// directory entry (extracts the typed value, handles MAKERNOTE / user-comment
/// / unicode, adds it to the image_info value list). Faithfully recompiling it
/// is out of this function's minimal closure; stubbed to the success return (0)
/// it produces for well-formed entries. See translation_notes.md.
#[allow(clippy::too_many_arguments)]
fn exif_process_ifd_tag(
    _ii: &mut ImageInfo,
    _entry: &[u8],
    _offset_base: &[u8],
    _ifd_len: usize,
    _displacement: usize,
    _section_index: i32,
) -> i32 {
    0
}

/// exif_thumbnail_build (FUN_002b0230): rebuilds a TIFF-format thumbnail from
/// its strips (only when thumb_filetype is 7/8). Stubbed; see translation_notes.
fn exif_thumbnail_build(_ii: &mut ImageInfo) {
    // no-op stub
}

// ---------------------------------------------------------------------------
// Target: exif_process_IFD_in_TIFF  (FUN_002b2500)
//
// Reads the TIFF IFD at `dir_offset` from the stream, scans its entries for
// image dimensions, loads the contiguous out-of-line value block, dispatches
// sub-IFD tags recursively and ordinary tags to exif_process_IFD_TAG, follows
// the next-IFD link and finally loads the thumbnail. Returns 1 on success,
// 0 on any bounds/validation failure (matching the binary's R15D return).
// ---------------------------------------------------------------------------
fn exif_process_ifd_in_tiff(ii: &mut ImageInfo, dir_offset: usize, section_index: i32) -> i32 {
    // Recursion guard: if already too deep, bail (return 0). (addr 002b2557)
    if ii.ifd_nesting_level > MAX_IFD_NESTING_LEVEL {
        return 0;
    }

    // filesize must cover at least the 2-byte entry count. (002b2562)
    if ii.file_size < dir_offset + 2 {
        exif_error_docref(ii, ERR_START_OF_IFD);
        return 0;
    }

    let motorola = ii.motorola_intel != 0;

    // Register a section for this IFD, seek and read the 2-byte entry count.
    let sn = exif_file_sections_add(ii, M_SOFN_IFD_TYPE, 2); // (002b25da)
    ii.infile.seek_set(dir_offset); // (002b25ee)
    {
        let mut hdr = [0u8; 2];
        let got = ii.infile.read(&mut hdr, 2); // (002b2614)
        if got >= 2 {
            ii.sections[sn as usize].data[0] = hdr[0];
            ii.sections[sn as usize].data[1] = hdr[1];
        }
    }

    let num_entries = php_ifd_get16u(&ii.sections[sn as usize].data[0..2], motorola) as usize;

    // dir_size = 2 + num_entries*12 + 4   (002b2636/002b263e: 6 + num*3*4)
    let dir_size: usize = 6 + num_entries * 12;

    // filesize must cover the whole directory. (002b2651 -> err 0x5820d8)
    if ii.file_size < dir_offset + dir_size {
        exif_error_docref(ii, ERR_IFD_DIR);
        return 0;
    }

    // Grow the section buffer to dir_size and read the rest of the directory.
    if exif_file_section_realloc(ii, sn, dir_size) != 0 {
        return 0; // (002b2669)
    }
    {
        // read (dir_size - 2) bytes into data[2..] from offset dir_offset+2.
        let mut tmp = vec![0u8; dir_size - 2];
        let got = ii.infile.read(&mut tmp, dir_size - 2); // (002b2692)
        let dst = &mut ii.sections[sn as usize].data;
        dst[2..2 + got].copy_from_slice(&tmp[..got]);
    }

    // next-IFD offset lives in the last 4 bytes of the directory. (002b26c5)
    let next_ifd_offset = php_ifd_get32u(
        &ii.sections[sn as usize].data[dir_size - 4..dir_size],
        motorola,
    ) as usize;

    if num_entries == 0 {
        // skip both entry loops; jump straight to next-IFD handling. (002b26d0 -> 002b2d41)
        return finish_ifd(ii, dir_offset, section_index, dir_size, next_ifd_offset, sn);
    }

    // Work on a snapshot of the directory buffer so the recursive calls below
    // can take &mut self freely. The byte content is identical to the section
    // buffer the binary parses in place (documented in translation_notes.md).
    let buf = ii.sections[sn as usize].data.clone();

    // ---- Loop 1: scan entries for dimensions + compute contiguous extent ----
    // [RSP+0x18] extent (starts at dir_size); [RSP+0x30] dim_value (persistent).
    let mut extent: usize = dir_size;
    let mut dim_value: i64 = 0;

    for k in 0..num_entries {
        let e = 2 + k * 12;
        let entry = &buf[e..e + 12];
        let tag = php_ifd_get16u(&entry[0..2], motorola);
        let mut format = php_ifd_get16u(&entry[2..4], motorola) as usize;

        // Illegal format code -> warn and treat as BYTE. (002b273d -> 002b27da)
        let fmt_size = if format > 13 {
            exif_error_docref(ii, ERR_ILLEGAL_FORMAT);
            format = 1;
            1u32
        } else {
            BYTES_PER_FORMAT[format]
        };

        let components = php_ifd_get32u(&entry[4..8], motorola);
        // 32-bit multiply, as in the binary (IMUL EAX). Wrapping is faithful.
        let byte_count = fmt_size.wrapping_mul(components);

        if byte_count > 4 {
            // value stored out of line at `value_offset`. (002b2767..002b279a)
            let value_offset = php_ifd_get32u(&entry[8..12], motorola) as usize;
            let rsi = value_offset.wrapping_add(byte_count as usize);
            let rdi = dir_offset.wrapping_add(extent);
            if value_offset == rdi {
                if rsi > rdi {
                    extent = rsi.wrapping_sub(dir_offset);
                }
            }
        } else {
            // inline value: decode for the dimension tags. (002b2860 switch)
            match format {
                3 => {
                    // SHORT
                    dim_value = php_ifd_get16u(&entry[8..10], motorola) as i64;
                }
                4 => {
                    // LONG
                    dim_value = php_ifd_get32u(&entry[8..12], motorola) as i64;
                }
                8 => {
                    // SSHORT
                    dim_value = (php_ifd_get16u(&entry[8..10], motorola) as i16) as i64;
                }
                9 => {
                    // SLONG
                    dim_value = (php_ifd_get32u(&entry[8..12], motorola) as i32) as i64;
                }
                _ => {}
            }
        }

        // Dimension-tag dispatch. (002b2894)
        match tag {
            0x100 | 0xa002 => ii.thumb_width = dim_value as i32, // ImageWidth
            0x101 | 0xa003 => ii.thumb_height = dim_value as i32, // ImageLength
            0x106 => {
                // PhotometricInterpretation -> thumbnail filetype flag. (002b2940)
                if (dim_value as u64) <= 8 {
                    let bit: u32 = 1u32 << (dim_value as u32);
                    if bit & 0x16c != 0 {
                        ii.thumb_ftype_flag = 1; // (002b2da0)
                    } else if bit & 0x13 != 0 {
                        ii.thumb_ftype_flag = 0; // (002b296c)
                    }
                }
            }
            _ => {}
        }
    }

    // ---- Load the contiguous out-of-line value block if it extends the IFD ----
    // (002b2a08..002b2a99)
    // filesize must cover dir_offset + dir_size (section.size). (002b2a23 -> err 0x582098)
    if ii.file_size < dir_offset + ii.sections[sn as usize].size {
        exif_error_docref(ii, ERR_IFD);
        return 0;
    }
    if extent > dir_size {
        // filesize must cover dir_offset + extent. (002b2a3e -> err 0x582050)
        if ii.file_size < dir_offset + extent {
            exif_error_docref(ii, ERR_IFD_PLUS);
            return 0;
        }
        if exif_file_section_realloc(ii, sn, extent) != 0 {
            return 0;
        }
        // read (extent - dir_size) more bytes appended after the directory.
        let add = extent - dir_size;
        let mut tmp = vec![0u8; add];
        let got = ii.infile.read(&mut tmp, add); // (002b2a7e)
        let dst = &mut ii.sections[sn as usize].data;
        dst[dir_size..dir_size + got].copy_from_slice(&tmp[..got]);
    }

    // refreshed buffer snapshot (now includes the out-of-line values)
    let buf = ii.sections[sn as usize].data.clone();

    // ---- Loop 2: sub-IFD recursion + ordinary-tag processing ----
    // (002b2b69..002b2d60)
    for k in 0..num_entries {
        let e = 2 + k * 12;
        let entry = &buf[e..e + 12];
        let tag = php_ifd_get16u(&entry[0..2], motorola);

        match tag {
            0x8769 => {
                // ExifIFD
                ii.sections_found |= FOUND_EXIF_IFD;
                let sub = php_ifd_get32u(&entry[8..12], motorola) as usize;
                ii.ifd_nesting_level += 1;
                exif_process_ifd_in_tiff(ii, sub, SECTION_EXIF);
            }
            0x8825 => {
                // GPS IFD
                ii.sections_found |= FOUND_GPS_IFD;
                let sub = php_ifd_get32u(&entry[8..12], motorola) as usize;
                ii.ifd_nesting_level += 1;
                exif_process_ifd_in_tiff(ii, sub, SECTION_GPS);
            }
            0xa005 => {
                // Interoperability IFD
                ii.sections_found |= FOUND_INTEROP_IFD;
                let sub = php_ifd_get32u(&entry[8..12], motorola) as usize;
                ii.ifd_nesting_level += 1;
                exif_process_ifd_in_tiff(ii, sub, SECTION_INTEROP);
            }
            0x14a => {
                // SubIFD (JPEGInterchangeFormat thumbnail pointer in TIFF)
                ii.sections_found |= FOUND_SUB_IFD;
                let sub = php_ifd_get32u(&entry[8..12], motorola) as usize;
                ii.ifd_nesting_level += 1;
                exif_process_ifd_in_tiff(ii, sub, SECTION_SUBIFD);

                // Extra TIFF-strip thumbnail read, only when not already in a
                // SubIFD and a thumbnail is pending. (002b2be4..002b2cc1)
                if section_index != SECTION_SUBIFD
                    && ii.thumb_filetype != 0
                    && ii.thumb_offset != 0
                    && ii.thumb_size != 0
                    && ii.read_thumbnail != 0
                    && ii.thumb_data.is_none()
                {
                    if read_thumbnail_block(ii) {
                        if ii.read_thumbnail != 0 && ii.thumb_size != 0 {
                            exif_thumbnail_build(ii);
                        }
                    }
                }
            }
            _ => {
                // ordinary tag -> exif_process_IFD_TAG (stub). (002b2d10)
                let displacement = 0usize;
                let ifd_len = ii.sections[sn as usize].size;
                let off_base = ii.sections[sn as usize].data.clone();
                if exif_process_ifd_tag(ii, entry, &off_base, ifd_len, displacement, section_index)
                    != 0
                {
                    // non-zero => continue to next entry (JNZ 0x002b2b4f),
                    // matching the binary's per-entry error tolerance.
                }
            }
        }
    }

    finish_ifd(ii, dir_offset, section_index, dir_size, next_ifd_offset, sn)
}

/// Shared tail: follow the next-IFD link and load the end-of-IFD thumbnail.
/// (002b2d41 / 002b2d60 .. 002b2e98)
fn finish_ifd(
    ii: &mut ImageInfo,
    dir_offset: usize,
    section_index: i32,
    dir_size: usize,
    next_ifd_offset: usize,
    _sn: i32,
) -> i32 {
    // For the zero-entry entry path the binary re-checks filesize >= off+size.
    if ii.file_size < dir_offset + dir_size {
        exif_error_docref(ii, ERR_IFD);
        return 0;
    }

    // Follow the next IFD (thumbnail IFD) unless we are inside a SubIFD. (002b2d60)
    if next_ifd_offset != 0 && section_index != SECTION_SUBIFD {
        ii.ifd_nesting_level += 1;
        exif_process_ifd_in_tiff(ii, next_ifd_offset, SECTION_SUBIFD);
    }

    // End-of-IFD thumbnail load. (002b2d86 / 002b2dfc)
    if ii.thumb_data.is_none()
        && ii.thumb_offset != 0
        && ii.thumb_size != 0
        && ii.read_thumbnail != 0
    {
        if read_thumbnail_block(ii) && ii.read_thumbnail != 0 && ii.thumb_size != 0 {
            exif_thumbnail_build(ii);
        }
    }

    1 // success (R15D = 1)
}

/// Allocate `thumb_size`, seek to `thumb_offset`, read the thumbnail.
/// Returns true if the full thumbnail was read. (002b2c4c.. / 002b2e28..)
fn read_thumbnail_block(ii: &mut ImageInfo) -> bool {
    let size = ii.thumb_size;
    let mut buf = vec![0u8; size]; // safe_emalloc(1, size, 0)
    ii.infile.seek_set(ii.thumb_offset);
    let got = ii.infile.read(&mut buf, size);
    ii.thumb_data = Some(buf);
    if got < size {
        // "Thumbnail goes IFD boundary or end of file reached"
        exif_error_docref(ii, ERR_THUMB_BOUNDARY);
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Minimal build harness (not part of the original binary).
// Constructs a tiny, well-formed little-endian TIFF IFD and runs the parser
// once so the slice links/compiles. No malformed/exploit input is used.
// ---------------------------------------------------------------------------
fn main() {
    // Build a 1-entry IFD at offset 8 of a synthetic TIFF buffer:
    //   [0..8]  TIFF header placeholder
    //   [8..10] entry count = 1 (LE)
    //   [10..22] entry: tag=0x0100 ImageWidth, format=4 LONG, comp=1, value=16
    //   [22..26] next IFD offset = 0
    let mut file = vec![0u8; 8];
    file.extend_from_slice(&1u16.to_le_bytes()); // num entries
    file.extend_from_slice(&0x0100u16.to_le_bytes()); // tag ImageWidth
    file.extend_from_slice(&4u16.to_le_bytes()); // format LONG
    file.extend_from_slice(&1u32.to_le_bytes()); // components
    file.extend_from_slice(&16u32.to_le_bytes()); // inline value = 16
    file.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0

    let file_size = file.len();
    let mut ii = ImageInfo {
        infile: Stream::new(file),
        file_size,
        thumb_height: 0,
        thumb_width: 0,
        thumb_ftype_flag: 0,
        motorola_intel: 0, // Intel / little-endian
        thumb_filetype: 0,
        thumb_offset: 0,
        thumb_size: 0,
        thumb_data: None,
        sections_found: 0,
        read_thumbnail: 0,
        ifd_nesting_level: 0,
        sections_count: 0,
        sections: Vec::new(),
    };

    let rc = exif_process_ifd_in_tiff(&mut ii, 8, 0);
    println!(
        "exif_process_IFD_in_TIFF -> {} ; width={} sections_found=0x{:x}",
        rc, ii.thumb_width, ii.sections_found
    );
}

// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    fn mk(file: Vec<u8>, motorola: bool) -> ImageInfo {
        let n = file.len();
        ImageInfo {
            infile: Stream::new(file),
            file_size: n,
            thumb_height: 0,
            thumb_width: 0,
            thumb_ftype_flag: 0,
            motorola_intel: if motorola { 1 } else { 0 },
            thumb_filetype: 0,
            thumb_offset: 0,
            thumb_size: 0,
            thumb_data: None,
            sections_found: 0,
            read_thumbnail: 0,
            ifd_nesting_level: 0,
            sections_count: 0,
            sections: Vec::new(),
        }
    }

    fn one_entry_tiff(tag: u16, format: u16, value: u32) -> Vec<u8> {
        let mut f = vec![0u8; 8];
        f.extend_from_slice(&1u16.to_le_bytes());
        f.extend_from_slice(&tag.to_le_bytes());
        f.extend_from_slice(&format.to_le_bytes());
        f.extend_from_slice(&1u32.to_le_bytes());
        f.extend_from_slice(&value.to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        f
    }

    #[test]
    fn parses_image_width() {
        let mut ii = mk(one_entry_tiff(0x0100, 4, 32), false);
        assert_eq!(exif_process_ifd_in_tiff(&mut ii, 8, 0), 1);
        assert_eq!(ii.thumb_width, 32);
    }

    #[test]
    fn parses_image_length_short() {
        let mut ii = mk(one_entry_tiff(0x0101, 3, 200), false);
        assert_eq!(exif_process_ifd_in_tiff(&mut ii, 8, 0), 1);
        assert_eq!(ii.thumb_height, 200);
    }

    #[test]
    fn rejects_offset_past_filesize() {
        // dir_offset so large that filesize < dir_offset+2 -> error, returns 0.
        let mut ii = mk(one_entry_tiff(0x0100, 4, 1), false);
        assert_eq!(exif_process_ifd_in_tiff(&mut ii, 10_000, 0), 0);
    }

    #[test]
    fn recursion_guard_returns_zero() {
        let mut ii = mk(one_entry_tiff(0x0100, 4, 1), false);
        ii.ifd_nesting_level = MAX_IFD_NESTING_LEVEL + 1;
        assert_eq!(exif_process_ifd_in_tiff(&mut ii, 8, 0), 0);
    }

    #[test]
    fn motorola_byte_order() {
        // Big-endian IFD: build bytes in BE.
        let mut f = vec![0u8; 8];
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(&0x0100u16.to_be_bytes());
        f.extend_from_slice(&4u16.to_be_bytes());
        f.extend_from_slice(&1u32.to_be_bytes());
        f.extend_from_slice(&48u32.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        let mut ii = mk(f, true);
        assert_eq!(exif_process_ifd_in_tiff(&mut ii, 8, 0), 1);
        assert_eq!(ii.thumb_width, 48);
    }
}
