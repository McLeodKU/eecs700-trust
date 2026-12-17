// BugSpray Q2 Case 2 — faithful Rust recompilation of PHP 5.6.0-beta4
// exif_process_IFD_in_TIFF  (libphp5.so, FUN_002b0790, x86:LE:64).
//
// Translated DIRECTLY from the machine-level disassembly (see ../ghidra/disassembly.asm).
// No Ghidra decompiler output was used as a translation source.
//
// The routine parses a TIFF Image-File-Directory (IFD) read straight from the
// input stream, extracts thumbnail geometry tags, recurses into sub-IFDs
// (Exif/GPS/Interop/SubIFD) and the next (IFD1/thumbnail) directory, and reads
// the thumbnail strip. Only the target function plus the minimal closure it
// needs to compile is reproduced; larger callees are faithful stubs (see notes).

#![allow(non_upper_case_globals)]

use std::io::{Read, Seek, SeekFrom};

// ---------------------------------------------------------------------------
// Constants recovered from the binary
// ---------------------------------------------------------------------------

// php_tiff_bytes_per_format[] @ 0x5644c0 : size in bytes for each TIFF format
// code 0..=13.  Raw bytes read from the binary:
//   0,1,1,2,4,8,1,1,2,4,8,4,8,1
const PHP_TIFF_BYTES_PER_FORMAT: [u32; 14] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 1];

const SEEK_SET: SeekFrom = SeekFrom::Start(0); // placeholder; real offset supplied per-call

// section_index values observed in the call graph
const SECTION_EXIF: i32 = 7; // 0x8769 ExifIFDPointer
const SECTION_GPS: i32 = 9; // 0x8825 GPSInfoIFDPointer
const SECTION_INTEROP: i32 = 10; // 0xa005 InteropIFDPointer
const SECTION_THUMBNAIL: i32 = 4; // 0x014a SubIFD / IFD1

// sections_found bit flags OR'd into ImageInfo.sections_found (+0x118)
const FOUND_SUBIFD: u32 = 0x10; // tag 0x014a
const FOUND_EXIF: u32 = 0x80; // tag 0x8769
const FOUND_GPS: u32 = 0x200; // tag 0x8825
const FOUND_INTEROP: u32 = 0x400; // tag 0xa005

// Nesting / sections guard (CMP [RBX+0x208],0x64 ; JG return0)
const MAX_IFD_COUNT: i32 = 100;

// ---------------------------------------------------------------------------
// Stream model (php_stream over an in-memory file image)
// ---------------------------------------------------------------------------
// The binary calls _php_stream_seek/_php_stream_read/_php_stream_tell on
// ImageInfo->infile. We model that stream as an in-memory cursor over the raw
// file bytes; this preserves the observable read/seek semantics the target
// depends on (returning the number of bytes actually read).

struct MemStream {
    data: std::io::Cursor<Vec<u8>>,
}

impl MemStream {
    fn new(bytes: Vec<u8>) -> Self {
        MemStream { data: std::io::Cursor::new(bytes) }
    }
    fn seek_set(&mut self, off: u64) {
        let _ = SEEK_SET; // keep the recovered SEEK_SET constant referenced
        let _ = self.data.seek(SeekFrom::Start(off));
    }
    // php_stream_read: returns bytes actually read into dst.
    fn read(&mut self, dst: &mut [u8]) -> usize {
        self.data.read(dst).unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// exif_file_sections model (FUN_002ae9a0 add, FUN_002add10 realloc)
// ---------------------------------------------------------------------------
// Each section is a {type, size, data} record; the binary stores an array of
// 24-byte records at ImageInfo->file.list (+0x218) with the data pointer at
// record offset +0x10. We model the array with a Vec<Section>.

struct Section {
    #[allow(dead_code)]
    stype: i32,
    size: usize,
    data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// ImageInfo — only the fields the target reads/writes (offset noted)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Thumbnail {
    width: u32,       // +0x28  (tag 0x0100 / 0xa002)
    height: u32,      // +0x24  (tag 0x0101 / 0xa003)
    filetype: i32,    // +0x2c  (tag 0x0106 photometric interpretation)
    size: usize,      // +0x100 (bytes to read) and the +0xe8 size copy
    offset: usize,    // +0x108 (file position)
    data: Option<Vec<u8>>, // +0x110
}

struct ImageInfo {
    infile: MemStream,          // +0x00
    filesize: u64,              // +0x18
    motorola_intel: i32,        // +0x70  (0 = little/intel, nonzero = big/motorola)
    thumbnail: Thumbnail,
    read_thumbnail: bool,       // +0x200
    sections_found: u32,        // +0x118
    ifd_count: i32,             // +0x208  (recursion/sections guard)
    sections: Vec<Section>,     // +0x210 count / +0x218 list
    errors: Vec<String>,        // model of exif_error_docref sink
}

impl ImageInfo {
    // FUN_002ae9a0 : exif_file_sections_add(info, type, size) -> index
    fn sections_add(&mut self, stype: i32, size: usize) -> usize {
        self.sections.push(Section { stype, size, data: vec![0u8; size] });
        self.sections.len() - 1
    }
    // FUN_002add10 : exif_file_sections_realloc(info, idx, size) -> 0 on success
    fn sections_realloc(&mut self, idx: usize, size: usize) -> i32 {
        if idx >= self.sections.len() {
            return 1;
        }
        self.sections[idx].size = size;
        self.sections[idx].data.resize(size, 0);
        0
    }
    // FUN_002ad360 : exif_error_docref(...) — record only.
    fn error(&mut self, msg: &str) {
        self.errors.push(msg.to_string());
    }
}

// ---------------------------------------------------------------------------
// IFD value readers (FUN_002aea60 = php_ifd_get32u ; 16u is inlined in asm)
// ---------------------------------------------------------------------------

fn ifd_get16u(b: &[u8], motorola: bool) -> u32 {
    if motorola {
        ((b[0] as u32) << 8) | (b[1] as u32)
    } else {
        ((b[1] as u32) << 8) | (b[0] as u32)
    }
}

fn ifd_get32u(b: &[u8], motorola: bool) -> u32 {
    if motorola {
        ((b[0] as u32) << 24) | ((b[1] as u32) << 16) | ((b[2] as u32) << 8) | (b[3] as u32)
    } else {
        ((b[3] as u32) << 24) | ((b[2] as u32) << 16) | ((b[1] as u32) << 8) | (b[0] as u32)
    }
}

// ---------------------------------------------------------------------------
// Stubs for larger closure callees (documented in translation_notes.md)
// ---------------------------------------------------------------------------

// FUN_002ad1b0 : exif_get_tagname(tag, buf, len, table) — formatting helper.
fn exif_get_tagname(tag: u32) -> String {
    format!("Tag0x{:04X}", tag)
}

// FUN_002af430 : exif_process_IFD_TAG(info, dir_entry, offset_base, IFDlength,
//   displacement, section_index, read_next_ifd) -> 1 on success.
// Large value-materialising routine; faithfully stubbed as success. This is
// where the truncated byte_count (see below) would be consumed against the
// value buffer in the real engine.
#[allow(clippy::too_many_arguments)]
fn exif_process_IFD_TAG(
    _info: &mut ImageInfo,
    _entry: &[u8],
    _offset_base: usize,
    _ifd_length: usize,
    _displacement: usize,
    _section_index: i32,
) -> i32 {
    1
}

// FUN_002adde0 : exif post-process of decoded thumbnail — stubbed (no-op).
fn exif_thumbnail_postprocess(_info: &mut ImageInfo) {}

// ---------------------------------------------------------------------------
// Target: exif_process_IFD_in_TIFF
// ---------------------------------------------------------------------------
// Returns 1 on success, 0 on failure — matching the asm's [RSP+0x10] result.

fn exif_process_IFD_in_TIFF(info: &mut ImageInfo, dir_offset: u64, section_index: i32) -> i32 {
    // Section-name selection (RBP among 0xba8400/0xba8380/0xba8620) is used
    // only for error-message context; modelled cosmetically.
    let _section_name: &str = match section_index {
        SECTION_GPS => "GPS",
        SECTION_INTEROP => "Interop",
        _ => "IFD",
    };

    // CMP [RBX+0x208],0x64 ; JG return0  — nesting / total-sections guard.
    if info.ifd_count > MAX_IFD_COUNT {
        return 0;
    }

    // CMP filesize, dir_offset+2 ; JNC ok  — IFD must start within the file.
    if info.filesize < dir_offset + 2 {
        info.error("Error in TIFF: filesize(x%04X) less than start of IFD dir(x%04X)");
        return 0;
    }

    // exif_file_sections_add(info, 0x123, 2); seek; read 2 bytes (entry count).
    let idx = info.sections_add(0x123, 2);
    info.infile.seek_set(dir_offset);
    {
        let dst = &mut info.sections[idx].data[0..2];
        let n = info.infile.read(dst);
        let _ = n; // faithful: asm ignores the short-read here (count byte already in buf)
    }

    let motorola = info.motorola_intel != 0;
    let num_entries = ifd_get16u(&info.sections[idx].data[0..2], motorola);

    // dir_size = 2 + num_entries*12 + 4  (LEA [0x6 + (num*3)*4]).
    let dir_size: u64 = 6 + (num_entries as u64) * 12;

    // CMP filesize, dir_offset+dir_size ; JC error (0x5648c0).
    if info.filesize < dir_offset + dir_size {
        info.error("Error in TIFF: filesize(x%04X) less than size of IFD dir(x%04X)");
        return 0;
    }

    // exif_file_sections_realloc(info, idx, dir_size).
    if info.sections_realloc(idx, dir_size as usize) != 0 {
        return 0;
    }

    // Read the remaining dir_size-2 bytes into data+2.
    {
        let mut tmp = vec![0u8; dir_size as usize - 2];
        let _ = info.infile.read(&mut tmp);
        info.sections[idx].data[2..dir_size as usize].copy_from_slice(&tmp);
    }

    // next_IFD offset = php_ifd_get32u(data + dir_size - 4).
    let next_ifd = {
        let d = &info.sections[idx].data;
        ifd_get32u(&d[dir_size as usize - 4..dir_size as usize], motorola) as u64
    };

    if num_entries != 0 {
        // --- First pass: geometry tags + external-value extent tracking. ---
        // [RSP+0x50] "value" is loop-carried (reset once before the loop in asm).
        let mut value: i64 = 0;
        // [RSP+0x28] running extent, initialised to dir_size.
        let mut maxextent: u64 = dir_size;
        let loop_end = 2 + (num_entries as u64) * 12; // 12*num+2

        let mut off: u64 = 2;
        while off < loop_end {
            let (tag, format);
            {
                let d = &info.sections[idx].data;
                let e = &d[off as usize..off as usize + 12];
                tag = ifd_get16u(&e[0..2], motorola);
                format = ifd_get16u(&e[2..4], motorola);
            }

            // byte_count = components * bytes_per_format[format]  (32-bit IMUL).
            // *** memory-safety relevant integer truncation (see notes) ***
            let byte_count: u64;
            if format < 1 || format > 13 {
                // Illegal format code: warn, treat as BYTE (size 1) => byte_count=components.
                let _name = exif_get_tagname(tag);
                info.error(
                    "Read from TIFF: tag(0x%04X,%12s): Illegal format code 0x%04X, switching to BYTE",
                );
                let components = {
                    let d = &info.sections[idx].data;
                    ifd_get32u(&d[off as usize + 4..off as usize + 8], motorola)
                };
                byte_count = components as u64; // size-per-format forced to 1
            } else {
                let components = {
                    let d = &info.sections[idx].data;
                    ifd_get32u(&d[off as usize + 4..off as usize + 8], motorola)
                };
                let size = PHP_TIFF_BYTES_PER_FORMAT[format as usize];
                // 32-bit wrapping multiply, exactly as the IMUL r32 in the binary.
                byte_count = components.wrapping_mul(size) as u64;
            }

            if byte_count > 4 {
                // Value lives at an external offset; track the furthest extent.
                let value_off = {
                    let d = &info.sections[idx].data;
                    ifd_get32u(&d[off as usize + 8..off as usize + 12], motorola) as u64
                };
                let bound = maxextent + dir_offset;
                let cand = value_off + byte_count;
                if cand > bound {
                    // RDX = cand - dir_offset; CMOVNZ reverts unless value_off==bound.
                    maxextent = if value_off == bound { cand - dir_offset } else { maxextent };
                }
            } else {
                // Small value stored inline in the entry (offset +8).
                match format {
                    3 => {
                        // SHORT
                        let d = &info.sections[idx].data;
                        value = ifd_get16u(&d[off as usize + 8..off as usize + 10], motorola) as i64;
                    }
                    4 => {
                        // LONG
                        let d = &info.sections[idx].data;
                        value = ifd_get32u(&d[off as usize + 8..off as usize + 12], motorola) as i64;
                    }
                    8 => {
                        // SSHORT
                        let d = &info.sections[idx].data;
                        let v = ifd_get16u(&d[off as usize + 8..off as usize + 10], motorola);
                        value = (v as i16) as i64;
                    }
                    9 => {
                        // SLONG
                        let d = &info.sections[idx].data;
                        let v = ifd_get32u(&d[off as usize + 8..off as usize + 12], motorola);
                        value = (v as i32) as i64;
                    }
                    _ => {}
                }

                // Geometry tag dispatch.
                match tag {
                    0x0100 | 0xa002 => info.thumbnail.width = value as u32,
                    0x0101 | 0xa003 => info.thumbnail.height = value as u32,
                    0x0106 => {
                        // PhotometricInterpretation -> thumbnail filetype.
                        if (value as u64) <= 8 {
                            let bit = 1u64 << (value as u8);
                            if bit & 0x16c != 0 {
                                info.thumbnail.filetype = 1; // JPEG-compressed
                            } else if bit & 0x13 != 0 {
                                info.thumbnail.filetype = 0; // TIFF
                            }
                        }
                    }
                    _ => {}
                }
            }

            off += 12;
        }

        // CMP filesize, dir_offset + section.size ; JC error (0x564880).
        if info.filesize < dir_offset + info.sections[idx].size as u64 {
            info.error("Error in TIFF: filesize(x%04X) less than size of IFD(x%04X)");
            return 0;
        }

        // If external values extend past the directory, grow the buffer & read them.
        if (info.sections[idx].size as u64) < maxextent {
            if info.filesize < dir_offset + maxextent {
                info.error(
                    "Error in TIFF: filesize(x%04X) less than size of IFD(x%04X + x%04X)",
                );
                return 0;
            }
            let old = info.sections[idx].size as u64;
            if info.sections_realloc(idx, maxextent as usize) != 0 {
                return 0;
            }
            let mut tmp = vec![0u8; (maxextent - old) as usize];
            let _ = info.infile.read(&mut tmp);
            info.sections[idx].data[old as usize..maxextent as usize].copy_from_slice(&tmp);
        }

        // --- Second pass: sub-IFD recursion + per-tag processing. ---
        let mut off2: u64 = 2;
        let section_name_idx = section_index;
        while off2 < loop_end {
            let tag = {
                let d = &info.sections[idx].data;
                let e = &d[off2 as usize..off2 as usize + 12];
                ifd_get16u(&e[0..2], motorola)
            };

            match tag {
                0x8769 | 0xa005 | 0x8825 | 0x014a => {
                    // Pointer tag -> recurse into the referenced IFD.
                    let (flag, sec) = match tag {
                        0x8769 => (FOUND_EXIF, SECTION_EXIF),
                        0x8825 => (FOUND_GPS, SECTION_GPS),
                        0xa005 => (FOUND_INTEROP, SECTION_INTEROP),
                        _ => (FOUND_SUBIFD, SECTION_THUMBNAIL),
                    };
                    info.sections_found |= flag;
                    let sub_off = {
                        let d = &info.sections[idx].data;
                        ifd_get32u(&d[off2 as usize + 8..off2 as usize + 12], motorola) as u64
                    };
                    info.ifd_count += 1; // ADD [R14+0x208],1 before recursion
                    exif_process_IFD_in_TIFF(info, sub_off, sec);

                    // SubIFD (0x014a): optionally pull the thumbnail strip.
                    if tag == 0x014a
                        && section_name_idx != SECTION_THUMBNAIL
                        && info.thumbnail.size != 0
                        && info.thumbnail.size != 0 /* +0x100 */
                        && info.thumbnail.offset != 0 /* +0x108 */
                        && info.read_thumbnail
                        && info.thumbnail.data.is_none()
                    {
                        let len = info.thumbnail.size;
                        info.infile.seek_set(info.thumbnail.offset as u64);
                        let mut buf = vec![0u8; len];
                        let n = info.infile.read(&mut buf);
                        if (n as u64) < len as u64 {
                            info.error("Thumbnail goes IFD boundary or end of file reached");
                        }
                        info.thumbnail.data = Some(buf);
                        if info.read_thumbnail && info.thumbnail.size != 0 {
                            exif_thumbnail_postprocess(info);
                        }
                    }
                }
                _ => {
                    // Ordinary tag -> exif_process_IFD_TAG (stub).
                    let entry: Vec<u8> = {
                        let d = &info.sections[idx].data;
                        d[off2 as usize..off2 as usize + 12].to_vec()
                    };
                    let r = exif_process_IFD_TAG(
                        info,
                        &entry,
                        off2 as usize, // offset_base (data - dir_offset ~ in-buffer offset)
                        maxextent as usize,
                        0,
                        section_index,
                    );
                    if r == 0 {
                        return 0;
                    }
                }
            }

            off2 += 12;
        }
    } else {
        // num_entries == 0: still validate dir_offset + section.size <= filesize.
        if info.filesize < dir_offset + info.sections[idx].size as u64 {
            info.error("Error in TIFF: filesize(x%04X) less than size of IFD(x%04X)");
            return 0;
        }
    }

    // Follow the next-IFD (IFD1 / thumbnail directory) link.
    if next_ifd != 0 && section_index != SECTION_THUMBNAIL {
        info.ifd_count += 1;
        exif_process_IFD_in_TIFF(info, next_ifd, SECTION_THUMBNAIL);

        // Read thumbnail strip for IFD1 if present and not already decoded.
        if info.thumbnail.data.is_none()
            && info.thumbnail.offset != 0
            && info.thumbnail.size != 0
            && info.read_thumbnail
        {
            let len = info.thumbnail.size;
            info.infile.seek_set(info.thumbnail.offset as u64);
            let mut buf = vec![0u8; len];
            let n = info.infile.read(&mut buf);
            if (n as u64) < len as u64 {
                info.error("Thumbnail goes IFD boundary or end of file reached");
            }
            info.thumbnail.data = Some(buf);
            exif_thumbnail_postprocess(info);
        }
    }

    1
}

// ---------------------------------------------------------------------------
// Minimal harness: build a tiny well-formed little-endian TIFF and parse it.
// ---------------------------------------------------------------------------

fn build_sample_tiff() -> Vec<u8> {
    // TIFF header (II*\0) then one IFD at offset 8 with 2 entries.
    let mut f: Vec<u8> = Vec::new();
    f.extend_from_slice(b"II"); // little-endian
    f.extend_from_slice(&42u16.to_le_bytes()); // magic 0x2a
    f.extend_from_slice(&8u32.to_le_bytes()); // first IFD at offset 8

    // IFD at offset 8
    let mut ifd: Vec<u8> = Vec::new();
    ifd.extend_from_slice(&2u16.to_le_bytes()); // 2 entries
    // entry: ImageWidth (0x0100), SHORT(3), count 1, value 64
    ifd.extend_from_slice(&0x0100u16.to_le_bytes());
    ifd.extend_from_slice(&3u16.to_le_bytes());
    ifd.extend_from_slice(&1u32.to_le_bytes());
    ifd.extend_from_slice(&64u16.to_le_bytes());
    ifd.extend_from_slice(&0u16.to_le_bytes());
    // entry: ImageLength (0x0101), SHORT(3), count 1, value 48
    ifd.extend_from_slice(&0x0101u16.to_le_bytes());
    ifd.extend_from_slice(&3u16.to_le_bytes());
    ifd.extend_from_slice(&1u32.to_le_bytes());
    ifd.extend_from_slice(&48u16.to_le_bytes());
    ifd.extend_from_slice(&0u16.to_le_bytes());
    ifd.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0
    f.extend_from_slice(&ifd);
    f
}

fn main() {
    let file = build_sample_tiff();
    let filesize = file.len() as u64;
    let mut info = ImageInfo {
        infile: MemStream::new(file),
        filesize,
        motorola_intel: 0, // little-endian sample
        thumbnail: Thumbnail::default(),
        read_thumbnail: false,
        sections_found: 0,
        ifd_count: 0,
        sections: Vec::new(),
        errors: Vec::new(),
    };

    let rc = exif_process_IFD_in_TIFF(&mut info, 8, 0);

    println!("exif_process_IFD_in_TIFF -> {}", rc);
    println!(
        "thumbnail geometry: {}x{} filetype={}",
        info.thumbnail.width, info.thumbnail.height, info.thumbnail.filetype
    );
    println!("sections parsed: {}", info.sections.len());
    println!("warnings: {:?}", info.errors);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_tiff() {
        let file = build_sample_tiff();
        let filesize = file.len() as u64;
        let mut info = ImageInfo {
            infile: MemStream::new(file),
            filesize,
            motorola_intel: 0,
            thumbnail: Thumbnail::default(),
            read_thumbnail: false,
            sections_found: 0,
            ifd_count: 0,
            sections: Vec::new(),
            errors: Vec::new(),
        };
        assert_eq!(exif_process_IFD_in_TIFF(&mut info, 8, 0), 1);
        assert_eq!(info.thumbnail.width, 64);
        assert_eq!(info.thumbnail.height, 48);
    }

    #[test]
    fn rejects_ifd_offset_past_eof() {
        // dir_offset beyond EOF must be rejected (filesize < dir_offset+2).
        let file = build_sample_tiff();
        let filesize = file.len() as u64;
        let mut info = ImageInfo {
            infile: MemStream::new(file),
            filesize,
            motorola_intel: 0,
            thumbnail: Thumbnail::default(),
            read_thumbnail: false,
            sections_found: 0,
            ifd_count: 0,
            sections: Vec::new(),
            errors: Vec::new(),
        };
        assert_eq!(exif_process_IFD_in_TIFF(&mut info, 100_000, 0), 0);
    }
}
