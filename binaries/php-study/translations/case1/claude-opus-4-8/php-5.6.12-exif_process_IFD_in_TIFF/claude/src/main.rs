//! Faithful Rust port of PHP 5.6.12 `exif_process_IFD_in_TIFF` and its minimal
//! closure, recovered from `libphp5.so` (era tag apache2 2.4.16) via Ghidra MCP.
//!
//! BugSpray Q2, Case 1. Target: `FUN_002b2500` == `exif_process_IFD_in_TIFF`.
//!
//! The translation mirrors the decompiled control/data flow, integer widths and
//! signedness, byte-order handling, buffer sizes (directory = `num_entries*12+6`
//! bytes), and the 101-level IFD nesting guard. Heap/directory accesses that the
//! original performed as raw C pointer reads are expressed here as bounds-checked
//! slice indexing; see `translation_notes.md` for the memory-safety analysis.
//!
//! Large callees outside the minimal translatable closure are provided as clearly
//! marked stubs (`exif_process_IFD_TAG`, `exif_thumbnail_build`) or side-effect
//! models (`exif_error_docref`). Everything else is translated.

#![allow(clippy::needless_range_loop)]

const SEEK_SET: i32 = 0;

/// `php_tiff_bytes_per_format` table, read verbatim from the binary at
/// `DAT_00581ca0` (14 x int32, little-endian): {0,1,1,2,4,8,1,1,2,4,8,4,8,1}.
const BYTES_PER_FORMAT: [u32; 14] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 1];

/// Tag-table selector recovered from the head of `FUN_002b2500`
/// (`DAT_00bc5140` / `DAT_00bc5360` / `DAT_00bc50c0`). Only consumed by the
/// stubbed per-tag code; modelled as an opaque id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TagTable {
    /// section_index == 9  -> DAT_00bc5140
    A,
    /// section_index == 10 -> DAT_00bc50c0
    C,
    /// otherwise           -> DAT_00bc5360
    B,
}

/// Minimal model of a PHP stream (`php_stream *`): a byte buffer with a cursor.
/// Only the operations the target uses (`seek`, `read`) are modelled.
struct PhpStream {
    buf: Vec<u8>,
    pos: usize,
}

impl PhpStream {
    fn new(buf: Vec<u8>) -> Self {
        PhpStream { buf, pos: 0 }
    }

    /// `_php_stream_seek(stream, offset, SEEK_SET)`. Absolute seek is the only
    /// whence the target uses; the cursor may move past end-of-buffer, in which
    /// case subsequent reads return 0 (matching stdio semantics).
    fn seek(&mut self, offset: usize, whence: i32) {
        debug_assert_eq!(whence, SEEK_SET);
        self.pos = offset;
    }

    /// `_php_stream_read(stream, dst, dst.len())` -> bytes actually read.
    fn read_into(&mut self, dst: &mut [u8]) -> usize {
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        n
    }
}

/// One entry of `ImageInfo->file.list[]` (stride 0x18 in the binary:
/// {type:u32 @0, size:i64 @8, data:ptr @0x10}). Each section owns its own
/// heap buffer, so unlike the C `realloc` of the *array*, growing the Vec here
/// never invalidates a section's `data`.
struct FileSection {
    #[allow(dead_code)]
    type_: u16,
    size: usize,
    data: Vec<u8>,
}

/// `image_info_type` modelled only to the extent `exif_process_IFD_in_TIFF`
/// (and its translated closure) touches it. Field names note the byte offset in
/// the recovered struct so the mapping back to the decompilation is explicit.
#[derive(Default)]
struct ImageInfo {
    // param_1[3]  @0x18 : total file size
    file_size: usize,
    // param_1+0xe @0x70 : motorola_intel byte-order flag (0 = little/Intel)
    motorola_intel: i32,
    // param_1+5   @0x28 : Width  (tags 0x100 / 0xa002)
    width: i32,
    // (long)param_1+0x24 : Height (tags 0x101 / 0xa003)
    height: i32,
    // (long)param_1+0x2c : flag derived from tag 0x106 (PhotometricInterpretation)
    photometric_flag: i32,
    // param_1[0x1d] @0xe8 : thumbnail filetype marker
    thumb_filetype: i32,
    // param_1[0x20] @0x100 : Thumbnail.size
    thumbnail_size: usize,
    // param_1[0x21] @0x108 : Thumbnail.offset
    thumbnail_offset: usize,
    // param_1[0x22] @0x110 : Thumbnail.data (NULL == None)
    thumbnail_data: Option<Vec<u8>>,
    // param_1[0x23] @0x118 : sections-found bitmask
    sections_found: u32,
    // param_1[0x40] @0x200 : read-thumbnail gate
    read_thumbnail: i32,
    // param_1[0x41] @0x208 : IFD nesting level
    ifd_nesting_level: i32,
    // param_1[0x42]/[0x43] @0x210/0x218 : file.count / file.list
    file_sections: Vec<FileSection>,
    // modelled side effect of exif_error_docref
    errors: Vec<String>,
    // param_1[0] @0x0 : php_stream * (input file)
    infile: PhpStream,
}

/// `php_ifd_get16u(ptr, motorola)` — 16-bit read (inlined in the original).
#[inline]
fn get16u(buf: &[u8], off: usize, motorola: i32) -> u16 {
    let b = [buf[off], buf[off + 1]];
    if motorola == 0 {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

/// `FUN_002af580` == `php_ifd_get32u(ptr, motorola)`.
#[inline]
fn get32u(buf: &[u8], off: usize, motorola: i32) -> u32 {
    let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
    if motorola == 0 {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

impl ImageInfo {
    /// `FUN_002af110` == `exif_error_docref`. STUB: the original formats a
    /// docref'd warning via `php_verror`; here we only record the message as an
    /// observable side effect (no behavioural dependency inside the target).
    fn error_docref(&mut self, msg: String) {
        self.errors.push(msg);
    }

    /// `FUN_002aeed0` == `exif_get_tagname`. The per-table name list is outside
    /// the translated closure, so the lookup is modelled as "always undefined":
    /// the formatting / truncation contract is reproduced, the backing table is
    /// not. Used only to build warning strings.
    fn exif_get_tagname(&self, tag: u32, _max: i32, _table: TagTable) -> String {
        format!("UndefinedTag:0x{:04X}", tag)
    }

    /// `FUN_002b0170` == `exif_file_sections_add`. Appends a section of the
    /// given pseudo-type with a zeroed `size`-byte buffer; returns its index.
    fn exif_file_sections_add(&mut self, type_: u16, size: usize) -> usize {
        let idx = self.file_sections.len();
        self.file_sections.push(FileSection {
            type_,
            size,
            data: if size != 0 { vec![0u8; size] } else { Vec::new() },
        });
        idx
    }

    /// `FUN_002af9d0` == `exif_file_sections_realloc`. Resizes section `sn`'s
    /// buffer to `size`; returns 0 on success, -1 if `sn` is undefined.
    fn exif_file_sections_realloc(&mut self, sn: usize, size: usize) -> i32 {
        if sn < self.file_sections.len() {
            self.file_sections[sn].data.resize(size, 0);
            self.file_sections[sn].size = size;
            0
        } else {
            self.error_docref("Illegal reallocating of undefined file section".to_string());
            -1
        }
    }

    /// `FUN_002b0230` == `exif_thumbnail_build`. STUB: rebuilds a TIFF-format
    /// thumbnail from the collected maker-note thumbnail components. Large and
    /// outside the minimal closure; not translated. No-op here (documented).
    fn exif_thumbnail_build(&mut self) {
        // intentionally empty stub
    }

    /// `FUN_002b1160` == `exif_process_IFD_TAG`. STUB: the per-tag value parser
    /// (4919 bytes; handles offset validation, maker notes, encodings, the
    /// thumbnail-offset/length tags, etc.). Outside the translatable closure for
    /// this case; returns TRUE so the directory walk proceeds, matching the
    /// common path. See notes — the principal historical EXIF memory-safety
    /// defect lives here, not in the target, and is therefore not exercised.
    fn exif_process_ifd_tag(
        &mut self,
        _dir: &[u8],
        _entry_off: usize,
        _dir_size: usize,
        _section_index: i32,
        _table: TagTable,
    ) -> i32 {
        1
    }

    /// Shared thumbnail-read helper (two identical sites in the decompilation:
    /// the 0x14a sub-IFD branch and the post next-IFD block).
    fn read_thumbnail_bytes(&mut self) {
        let mut buf = vec![0u8; self.thumbnail_size]; // _safe_emalloc(size,1,0)
        self.infile_seek(self.thumbnail_offset);
        let got = self.read_stream(&mut buf);
        if got < self.thumbnail_size {
            self.error_docref("Thumbnail goes IFD boundary or end of file reached".to_string());
        }
        self.thumbnail_data = Some(buf);
        if self.read_thumbnail != 0 && self.thumbnail_offset != 0 {
            self.exif_thumbnail_build();
        }
    }

    // --- small stream shims so the stream can be borrowed independently of self ---
    fn infile_seek(&mut self, off: usize) {
        self.infile.seek(off, SEEK_SET);
    }
    fn read_stream(&mut self, dst: &mut [u8]) -> usize {
        self.infile.read_into(dst)
    }

    /// `FUN_002b2500` == `exif_process_IFD_in_TIFF(ImageInfo, dir_offset,
    /// section_index)`. Returns 1 (TRUE) / 0 (FALSE).
    fn process_ifd_in_tiff(&mut self, dir_offset: usize, section_index: i32) -> i32 {
        // exif_get_tag_table(section_index)
        let tag_table = if section_index == 9 {
            TagTable::A
        } else if section_index == 10 {
            TagTable::C
        } else {
            TagTable::B
        };

        // IFD nesting guard: level must be < 0x65 (101).
        if self.ifd_nesting_level >= 0x65 {
            return 0;
        }

        if (self.file_size as u64) < (dir_offset as u64) + 2 {
            self.error_docref(format!(
                "Error in TIFF: filesize(x{:04X}) less than start of IFD dir(x{:04X})",
                self.file_size, dir_offset
            ));
            return 0;
        }

        // sn = exif_file_sections_add(M_PSEUDO=0x123, size=2)
        let sn = self.exif_file_sections_add(0x123, 2);

        // Read the 2-byte entry count.
        self.infile_seek(dir_offset);
        {
            let mut tmp = [0u8; 2];
            let got = self.read_stream(&mut tmp);
            let n = got.min(2);
            self.file_sections[sn].data[..n].copy_from_slice(&tmp[..n]);
        }
        let motorola = self.motorola_intel;
        let num_entries =
            get16u(&self.file_sections[sn].data, 0, motorola) as u32;

        // dir_size0 = 2 + 12*num_entries + 4
        let dir_size0: usize = (num_entries.wrapping_mul(0xc).wrapping_add(6)) as i32 as usize;

        if (dir_offset as u64) + (dir_size0 as u64) > self.file_size as u64 {
            self.error_docref(format!(
                "Error in TIFF: filesize(x{:04X}) less than size of IFD dir(x{:04X})",
                self.file_size, dir_size0
            ));
            return 0;
        }

        // realloc section to the full directory size and read the remainder.
        if self.exif_file_sections_realloc(sn, dir_size0) != 0 {
            return 0;
        }
        {
            let mut rest = vec![0u8; dir_size0 - 2];
            let got = self.read_stream(&mut rest);
            let n = got.min(dir_size0 - 2);
            self.file_sections[sn].data[2..2 + n].copy_from_slice(&rest[..n]);
        }

        // next_offset = php_ifd_get32u(data + dir_size0 - 4)
        let next_offset =
            get32u(&self.file_sections[sn].data, dir_size0 - 4, motorola) as usize;

        // running directory size (local_d0), starts at dir_size0.
        let mut dir_size_run = dir_size0;
        // captured inline value (local_b8), persists across iterations.
        let mut inline_val: i64 = 0;

        if num_entries != 0 {
            // ---- FIRST PASS: size the directory, capture width/height/flags ----
            let dir = self.file_sections[sn].data.clone();
            for i in 0..num_entries as usize {
                let de = 2 + i * 12;
                let entry_type = get16u(&dir, de + 2, motorola) as u32;
                let entry_tag = get16u(&dir, de, motorola) as u32;

                let valid = entry_type <= 13;
                let comps = get32u(&dir, de + 4, motorola);
                let bytes_per: u32 = if valid {
                    BYTES_PER_FORMAT[entry_type as usize]
                } else {
                    // Illegal format code -> warn, treat as BYTE (size 1).
                    let name = self.exif_get_tagname(entry_tag, -12, tag_table);
                    self.error_docref(format!(
                        "Read from TIFF: tag(0x{:04X},{:>12}): Illegal format code 0x{:04X}, switching to BYTE",
                        entry_tag, name, entry_type
                    ));
                    1
                };
                let byte_count: u32 = comps.wrapping_mul(bytes_per);

                if byte_count < 5 {
                    // Value is inline. Capture typed value for valid formats.
                    if valid {
                        match entry_type {
                            4 => inline_val = get32u(&dir, de + 8, motorola) as u32 as i64,
                            3 => inline_val = get16u(&dir, de + 8, motorola) as u64 as i64,
                            8 => inline_val = get16u(&dir, de + 8, motorola) as i16 as i64,
                            9 => inline_val = get32u(&dir, de + 8, motorola) as i32 as i64,
                            _ => {}
                        }
                    }
                    // LAB_002b2894: record selected tags.
                    if entry_tag == 0x106 {
                        if (inline_val as u64) < 9 {
                            let bit = 1u64 << ((inline_val as u64) & 0x3f);
                            if bit & 0x16c == 0 {
                                if bit & 0x13 != 0 {
                                    self.photometric_flag = 0;
                                }
                            } else {
                                self.photometric_flag = 1;
                            }
                        }
                    } else if entry_tag < 0x107 {
                        if entry_tag == 0x100 {
                            self.width = inline_val as i32;
                        } else if entry_tag == 0x101 {
                            self.height = inline_val as i32;
                        }
                    } else if entry_tag == 0xa002 {
                        self.width = inline_val as i32;
                    } else if entry_tag == 0xa003 {
                        self.height = inline_val as i32;
                    }
                } else {
                    // Value lives at an offset; grow the directory window if the
                    // referenced bytes sit immediately after it and run past it.
                    let entry_value = get32u(&dir, de + 8, motorola) as usize;
                    let end = entry_value.wrapping_add(byte_count as usize);
                    let base = dir_offset + dir_size_run;
                    if entry_value == base && end > base {
                        dir_size_run = end - dir_offset;
                    }
                }
            }

            // LAB_002b2a08
            if self.file_size < dir_offset + self.file_sections[sn].size {
                self.error_docref(format!(
                    "Error in TIFF: filesize(x{:04X}) less than size of IFD(x{:04X})",
                    self.file_size,
                    dir_offset + self.file_sections[sn].size
                ));
                return 0;
            }
            if dir_size_run > dir_size0 {
                if self.file_size < dir_size_run + dir_offset {
                    self.error_docref(format!(
                        "Error in TIFF: filesize(x{:04X}) less than size of IFD(x{:04X} + x{:04X})",
                        self.file_size, dir_offset, dir_size_run
                    ));
                    return 0;
                }
                if self.exif_file_sections_realloc(sn, dir_size_run) != 0 {
                    return 0;
                }
                let extra = dir_size_run - dir_size0;
                let mut buf = vec![0u8; extra];
                let got = self.read_stream(&mut buf);
                let n = got.min(extra);
                self.file_sections[sn].data[dir_size0..dir_size0 + n].copy_from_slice(&buf[..n]);
            }

            // ---- SECOND PASS: process each directory entry ----
            if self.process_entries(sn, dir_offset, section_index, dir_size_run, num_entries) == 0 {
                return 0;
            }
        } else {
            // num_entries == 0 : nothing to process, validate size only.
            if self.file_size < dir_offset + self.file_sections[sn].size {
                self.error_docref(format!(
                    "Error in TIFF: filesize(x{:04X}) less than size of IFD(x{:04X})",
                    self.file_size,
                    dir_offset + self.file_sections[sn].size
                ));
                return 0;
            }
        }

        // LAB_002b2d60: follow the next-IFD pointer (thumbnail directory).
        if next_offset != 0 && section_index != 4 {
            self.ifd_nesting_level += 1;
            self.process_ifd_in_tiff(next_offset, 4);
            if self.thumbnail_data.is_none()
                && self.thumbnail_offset != 0
                && self.thumbnail_size != 0
                && self.read_thumbnail != 0
            {
                self.read_thumbnail_bytes();
            }
        }
        1
    }

    /// LAB_002b2a99 second-pass entry walk, factored out to keep recursion free
    /// of outstanding borrows on the directory buffer.
    fn process_entries(
        &mut self,
        sn: usize,
        dir_offset: usize,
        section_index: i32,
        dir_size_run: usize,
        num_entries: u32,
    ) -> i32 {
        let dir = self.file_sections[sn].data.clone();
        let motorola = self.motorola_intel;
        for i in 0..num_entries as usize {
            let de = 2 + i * 12;
            let entry_tag = get16u(&dir, de, self.motorola_intel) as u32;

            if entry_tag == 0x8769
                || entry_tag == 0xa005
                || entry_tag == 0x8825
                || entry_tag == 0x14a
            {
                if entry_tag == 0x14a {
                    self.sections_found |= 0x10;
                    let sub_offset = get32u(&dir, de + 8, motorola) as usize;
                    self.ifd_nesting_level += 1;
                    self.process_ifd_in_tiff(sub_offset, 4);
                    if section_index != 4
                        && self.thumb_filetype != 0
                        && self.thumbnail_size != 0
                        && self.thumbnail_offset != 0
                        && self.read_thumbnail != 0
                        && self.thumbnail_data.is_none()
                    {
                        self.read_thumbnail_bytes();
                    }
                } else {
                    let sub_section = match entry_tag {
                        0x8769 => {
                            self.sections_found |= 0x80;
                            7
                        }
                        0x8825 => {
                            self.sections_found |= 0x200;
                            9
                        }
                        _ /* 0xa005 */ => {
                            self.sections_found |= 0x400;
                            10
                        }
                    };
                    let sub_offset = get32u(&dir, de + 8, motorola) as usize;
                    self.ifd_nesting_level += 1;
                    self.process_ifd_in_tiff(sub_offset, sub_section);
                }
            } else {
                let tag_table = if section_index == 9 {
                    TagTable::A
                } else if section_index == 10 {
                    TagTable::C
                } else {
                    TagTable::B
                };
                let r = self.exif_process_ifd_tag(&dir, de, dir_size_run, section_index, tag_table);
                if r == 0 {
                    return 0;
                }
            }
        }
        1
    }
}

impl ImageInfo {
    // `infile` is kept outside the derived-Default struct literal glue to avoid a
    // Default bound on PhpStream; constructed explicitly in `new_with_stream`.
    fn new_with_stream(stream: PhpStream, file_size: usize, motorola_intel: i32) -> ImageInfo {
        ImageInfo {
            infile: stream,
            file_size,
            motorola_intel,
            ..Default::default()
        }
    }
}

// PhpStream must be Default so ImageInfo can derive Default.
impl Default for PhpStream {
    fn default() -> Self {
        PhpStream::new(Vec::new())
    }
}

fn main() {
    // Minimal, non-malicious harness: a tiny little-endian TIFF whose IFD has a
    // single benign SHORT entry (tag 0x100 ImageWidth = 16) and no next IFD.
    // Demonstrates the slice builds and runs; does not attempt any exploit.
    let mut tiff: Vec<u8> = Vec::new();
    // --- TIFF header at offset 0 (not consumed by the target; dir_offset is 8)
    tiff.extend_from_slice(b"II"); // byte order (Intel/LE)
    tiff.extend_from_slice(&42u16.to_le_bytes()); // magic
    tiff.extend_from_slice(&8u32.to_le_bytes()); // offset to IFD0
    // --- IFD0 at offset 8
    tiff.extend_from_slice(&1u16.to_le_bytes()); // num entries = 1
    tiff.extend_from_slice(&0x0100u16.to_le_bytes()); // tag = ImageWidth
    tiff.extend_from_slice(&3u16.to_le_bytes()); // type = SHORT
    tiff.extend_from_slice(&1u32.to_le_bytes()); // count = 1
    tiff.extend_from_slice(&16u16.to_le_bytes()); // value = 16
    tiff.extend_from_slice(&0u16.to_le_bytes()); // value padding
    tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD offset = 0

    let file_size = tiff.len();
    let mut info = ImageInfo::new_with_stream(PhpStream::new(tiff), file_size, 0);

    let ok = info.process_ifd_in_tiff(8, 0);

    println!("process_ifd_in_tiff -> {}", ok);
    println!("width={} height={} photometric_flag={}", info.width, info.height, info.photometric_flag);
    println!("sections_found=0x{:X}", info.sections_found);
    println!("errors={:?}", info.errors);
}
