//! BugSpray Q2 Case 2 — direct binary->Rust port of `exif_iif_add_value`
//! from PHP 7.0.12 `exif.so` (Debian era 2.4.23), x86-64.
//!
//! Source of truth: GhidraMCP machine-level views only (disassembly, strings,
//! xrefs, read_memory). No decompiler output was used at any stage.
//!
//! The target appends one parsed EXIF value into an `image_info_type` section
//! list. Recovered 8-arg signature (SysV AMD64; args 7/8 on the stack):
//!   exif_iif_add_value(image_info, section_index, name, tag, format,
//!                      length, value, motorola_intel)
//!
//! Memory-safety note: the original reads `length` components of
//! `tiff_bytes_per_format[format]` bytes each straight out of `value`, and
//! `estrndup(value, length)` copies `length` bytes, with NO bound tying
//! `length` (an attacker-influenced EXIF component count) to the real size of
//! `value`. That is the out-of-bounds read. Here `value` is a `&[u8]`; every
//! read is slice-indexed and bounds-checked, so an over-long `length` turns the
//! OOB read into a deterministic Rust panic instead of undefined behavior.
//! See translation_notes.md.

#![allow(dead_code)]

// ---------------------------------------------------------------------------
// EXIF format constants (TAG_FMT_*). Element byte sizes come from the
// php_tiff_bytes_per_format[] table read at 0x0010bb40: {0,1,1,2,4,8,1,1,2,4,8,4,8}.
// ---------------------------------------------------------------------------
const TAG_FMT_BYTE: i32 = 1;
const TAG_FMT_STRING: i32 = 2;
const TAG_FMT_USHORT: i32 = 3;
const TAG_FMT_ULONG: i32 = 4;
const TAG_FMT_URATIONAL: i32 = 5;
const TAG_FMT_SBYTE: i32 = 6;
const TAG_FMT_UNDEFINED: i32 = 7;
const TAG_FMT_SSHORT: i32 = 8;
const TAG_FMT_SLONG: i32 = 9;
const TAG_FMT_SRATIONAL: i32 = 10;
const TAG_FMT_SINGLE: i32 = 11;
const TAG_FMT_DOUBLE: i32 = 12;

/// php_tiff_bytes_per_format[] @ 0x0010bb40 (index = format, 0..=12).
const TIFF_BYTES_PER_FORMAT: [usize; 13] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];

/// MakerNote tag (0x927C): the UNDEFINED path clamps length to strlen(value).
const TAG_MAKERNOTE: i32 = 0x927C;

// ---------------------------------------------------------------------------
// Engine data structures (modeled only to the extent the target touches them).
// Recovered offsets within the 32-byte image_info_data entry:
//   +0x00 u16 tag       +0x02 u16 format     +0x04 u32 length
//   +0x08 (8 bytes, zeroed, unused here)     +0x10 char* name   +0x18 value(8)
// image_info_type: +0x118 u32 sections_found; info_list[] at +0x120,
//   each entry 16 bytes { +0x00 i32 count ; +0x08 image_info_data* list }.
// ---------------------------------------------------------------------------

/// One 8-byte `image_info_value` cell (the `value` union at +0x18 of an entry).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cell {
    U(u32),          // unsigned short/long
    I(i32),          // signed short/long
    URational(u32, u32),
    SRational(i32, i32),
    F(f32),
    D(f64),
}

/// The value payload of an entry.
#[derive(Clone, Debug, PartialEq)]
enum IValue {
    None,
    /// estrdup/estrndup result: byte buffer that is implicitly NUL-terminated.
    Str(Vec<u8>),
    /// length == 1: single inline cell (stored directly in the +0x18 field).
    Scalar(Cell),
    /// length > 1: safe_emalloc'd array of cells (the +0x18 field is a pointer).
    List(Vec<Cell>),
}

#[derive(Clone, Debug)]
struct ImageInfoData {
    tag: u16,
    format: u16,
    length: u32,
    name: Vec<u8>,
    value: IValue,
}

#[derive(Clone, Debug, Default)]
struct InfoListEntry {
    count: i32,
    list: Vec<ImageInfoData>,
}

/// Number of EXIF sections (SECTION_FILE .. SECTION_MAKERNOTE).
const SECTION_COUNT: usize = 14;

struct ImageInfoType {
    sections_found: u32,                 // +0x118
    info_list: Vec<InfoListEntry>,       // +0x120, SECTION_COUNT entries
}

impl ImageInfoType {
    fn new() -> Self {
        let mut info_list = Vec::with_capacity(SECTION_COUNT);
        for _ in 0..SECTION_COUNT {
            info_list.push(InfoListEntry::default());
        }
        ImageInfoType { sections_found: 0, info_list }
    }
}

// ---------------------------------------------------------------------------
// Closure helpers recovered from the binary.
// ---------------------------------------------------------------------------

/// php_strnlen @ 0x00104f40: bytes before the first NUL, capped at `maxlen`.
/// Safe-Rust model of C `strlen`-style scan bounded by both NUL and the slice.
fn php_strnlen(s: &[u8], maxlen: usize) -> usize {
    let mut n = 0usize;
    while n < maxlen {
        match s.get(n) {
            Some(0) | None => break,
            Some(_) => n += 1,
        }
    }
    n
}

/// C `strlen` over a byte slice (used for the MakerNote clamp @ 0x00104228).
/// Stops at NUL or slice end; the slice end stands in for where unbounded C
/// `strlen` would run off the buffer.
fn c_strlen(s: &[u8]) -> usize {
    s.iter().position(|&b| b == 0).unwrap_or(s.len())
}

/// php_ifd_get32 @ 0x00104f80: little-endian 32-bit load, BSWAP if motorola.
/// Slice-indexed => OOB becomes a panic. `off` = byte offset into `value`.
fn php_ifd_get32(value: &[u8], off: usize, motorola_intel: i32) -> u32 {
    let b = [value[off], value[off + 1], value[off + 2], value[off + 3]];
    let v = u32::from_le_bytes(b);
    if motorola_intel != 0 { v.swap_bytes() } else { v }
}

/// Inlined 16-bit reader (MOVZX word + optional `ROL AX,8`). Unsigned result.
fn php_ifd_get16u(value: &[u8], off: usize, motorola_intel: i32) -> u16 {
    let v = u16::from_le_bytes([value[off], value[off + 1]]);
    if motorola_intel != 0 { v.rotate_left(8) } else { v }
}

/// Inlined 16-bit reader, signed result (trailing `CWDE`).
fn php_ifd_get16s(value: &[u8], off: usize, motorola_intel: i32) -> i32 {
    (php_ifd_get16u(value, off, motorola_intel) as i16) as i32
}

/// estrndup(s, n): copy `n` bytes then NUL-terminate. Slice-indexed copy.
fn estrndup(s: &[u8], n: usize) -> Vec<u8> {
    let mut out = s[..n].to_vec(); // bounds-checked: panics if n > s.len()
    out.push(0);
    out
}

/// estrdup over a NUL-terminated byte slice (copies up to and incl. the NUL).
fn estrdup_cstr(s: &[u8]) -> Vec<u8> {
    let n = c_strlen(s);
    let mut out = s[..n].to_vec();
    out.push(0);
    out
}

// ---------------------------------------------------------------------------
// Target function.
// ---------------------------------------------------------------------------

/// Faithful port of exif_iif_add_value @ 0x00105df0.
///
/// * `name` is a NUL-terminated C string (duplicated via estrdup).
/// * `value` is the raw tag payload, or `None` when the original pointer is NULL.
/// * `tag`/`format` are passed as `int` and stored truncated to `u16`.
#[allow(clippy::too_many_arguments)]
fn exif_iif_add_value(
    image_info: &mut ImageInfoType,
    section_index: i32,
    name: &[u8],
    tag: i32,
    format: i32,
    length: i32,
    value: Option<&[u8]>,
    motorola_intel: i32,
) {
    // 0x105df0: TEST R9D,R9D / JS -> return if length < 0 (signed).
    if length < 0 {
        return;
    }

    let sec = section_index as usize;

    // 0x105e2a..0x105e63: grow info_list[section].list by one (safe_erealloc for
    // count+1 x 32 bytes), then populate the new trailing entry (pushed below).
    let mut data = ImageInfoData {
        tag: tag as u16,       // +0x00  (word store of R13W)
        format: format as u16, // +0x02  (word store of BP)
        length: length as u32, // +0x04
        name: estrdup_cstr(name), // +0x10
        value: IValue::None,   // +0x18 (zeroed)
    };

    let len = length as usize;

    // 0x105e91: switch on format, range-checked CMP format,0xc / JA default.
    // Branch targets are grouped exactly as in switch table #1 @ 0x0010b928.
    let in_range = (0..=12).contains(&format);

    if !in_range || format == 0 {
        // default (format>12) and fmt0 both set the +0x00 field to 7 before the
        // UNDEFINED-style body (0x105eb0 -> 0x105eb9).
        data.tag = TAG_FMT_UNDEFINED as u16;
        add_undefined(&mut data, len, value, tag, motorola_intel, /*skip_len0=*/ false);
    } else {
        match format {
            TAG_FMT_BYTE | TAG_FMT_SBYTE => {
                // 0x105eb9: honor length==0 skip, then UNDEFINED-style body.
                add_undefined(&mut data, len, value, tag, motorola_intel, false);
            }
            TAG_FMT_UNDEFINED => {
                // 0x105ebd: UNDEFINED body WITHOUT the length==0 early-skip.
                add_undefined(&mut data, len, value, tag, motorola_intel, true);
            }
            TAG_FMT_STRING => {
                // 0x106000
                match value {
                    None => {
                        data.length = 0;
                        data.value = IValue::Str(estrdup_cstr(b"\0")); // estrdup("")
                    }
                    Some(v) => {
                        let n = php_strnlen(v, len);
                        data.length = n as u32;
                        data.value = IValue::Str(estrndup(v, n));
                    }
                }
            }
            _ => {
                // numeric: USHORT/ULONG/URATIONAL/SSHORT/SLONG/SRATIONAL/SINGLE/DOUBLE
                add_numeric(&mut data, format, len, value, motorola_intel);
            }
        }
    }

    // 0x105f19: sections_found |= 1 << section_index ; count += 1.
    image_info.sections_found |= 1u32 << (section_index as u32 & 31);
    let entry = &mut image_info.info_list[sec];
    entry.list.push(data);
    entry.count += 1;
}

/// UNDEFINED / BYTE / SBYTE / default body (0x105eb9..0x105f15).
/// `skip_len0 == false` reproduces the `TEST length / JZ finalize` guard;
/// `true` (the UNDEFINED entry) runs the body even when length == 0.
fn add_undefined(
    data: &mut ImageInfoData,
    len: usize,
    value: Option<&[u8]>,
    tag: i32,
    _motorola_intel: i32,
    skip_len0: bool,
) {
    if !skip_len0 && len == 0 {
        return; // value stays None
    }
    match value {
        None => {
            // 0x106140: length = 0 ; value = estrdup("").
            data.length = 0;
            data.value = IValue::Str(estrdup_cstr(b"\0"));
        }
        Some(v) => {
            let mut eff = len;
            if tag == TAG_MAKERNOTE {
                // 0x105ecc: eff = min(length, strlen(value)); update length field.
                let sl = c_strlen(v);
                if len >= sl {
                    eff = sl;
                    data.length = sl as u32;
                }
            }
            data.value = IValue::Str(estrndup(v, eff));
        }
    }
}

/// Numeric array body (0x105f48..0x10608f + per-format cases).
fn add_numeric(
    data: &mut ImageInfoData,
    format: i32,
    len: usize,
    value: Option<&[u8]>,
    motorola_intel: i32,
) {
    // 0x105f48: TEST length / JZ finalize.
    if len == 0 {
        return;
    }
    let v = match value {
        Some(v) => v,
        // Numeric paths dereference `value` unconditionally in the binary; a NULL
        // here would be a wild read. Model that as the equivalent panic.
        None => panic!("exif_iif_add_value: NULL value for numeric format {format}"),
    };

    let size = TIFF_BYTES_PER_FORMAT[format as usize];
    let count = len; // R13 = length (==1 kept inline; >1 => list)

    let read_cell = |idex: usize| -> Cell {
        let off = idex * size; // vptr = value + idex*size
        match format {
            TAG_FMT_USHORT => Cell::U(php_ifd_get16u(v, off, motorola_intel) as u32),
            TAG_FMT_ULONG => Cell::U(php_ifd_get32(v, off, motorola_intel)),
            TAG_FMT_URATIONAL => Cell::URational(
                php_ifd_get32(v, off, motorola_intel),
                php_ifd_get32(v, off + 4, motorola_intel),
            ),
            TAG_FMT_SSHORT => Cell::I(php_ifd_get16s(v, off, motorola_intel)),
            TAG_FMT_SLONG => Cell::I(php_ifd_get32(v, off, motorola_intel) as i32),
            TAG_FMT_SRATIONAL => Cell::SRational(
                php_ifd_get32(v, off, motorola_intel) as i32,
                php_ifd_get32(v, off + 4, motorola_intel) as i32,
            ),
            // NOTE: binary quirk — SINGLE/DOUBLE read the *base* `value`, not vptr
            // (R14 is never advanced), so every element copies value[0..].
            TAG_FMT_SINGLE => {
                Cell::F(f32::from_le_bytes([v[0], v[1], v[2], v[3]]))
            }
            TAG_FMT_DOUBLE => Cell::D(f64::from_le_bytes([
                v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7],
            ])),
            _ => unreachable!("non-numeric format in add_numeric"),
        }
    };

    if count == 1 {
        data.value = IValue::Scalar(read_cell(0));
    } else {
        let mut list = Vec::with_capacity(count);
        for idex in 0..count {
            list.push(read_cell(idex));
        }
        data.value = IValue::List(list);
    }
}

// ---------------------------------------------------------------------------
// Minimal harness (stub). Exercises representative formats; not part of the
// engine. Demonstrates the faithful behavior and the safe-Rust neutralization.
// ---------------------------------------------------------------------------
fn main() {
    let mut info = ImageInfoType::new();

    // USHORT scalar, little-endian (intel): 0x0102.
    exif_iif_add_value(&mut info, 4, b"Orientation\0", 0x0112, TAG_FMT_USHORT, 1,
        Some(&[0x02, 0x01]), 0);

    // ULONG, big-endian (motorola): bytes 00 00 01 00 -> 0x00000100.
    exif_iif_add_value(&mut info, 4, b"XResolution\0", 0x011A, TAG_FMT_ULONG, 1,
        Some(&[0x00, 0x00, 0x01, 0x00]), 1);

    // STRING, bounded by embedded NUL.
    exif_iif_add_value(&mut info, 3, b"Make\0", 0x010F, TAG_FMT_STRING, 10,
        Some(b"Canon\0\0\0\0\0"), 0);

    // URATIONAL array of 2 (intel).
    exif_iif_add_value(&mut info, 4, b"GPSLatitude\0", 0x0002, TAG_FMT_URATIONAL, 2,
        Some(&[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]), 0);

    // UNDEFINED with NULL value -> empty string.
    exif_iif_add_value(&mut info, 5, b"UserComment\0", 0x9286, TAG_FMT_UNDEFINED, 0,
        None, 0);

    for (si, entry) in info.info_list.iter().enumerate() {
        if entry.count == 0 {
            continue;
        }
        println!("section {si}: count={}", entry.count);
        for d in &entry.list {
            let name = String::from_utf8_lossy(
                &d.name[..d.name.iter().position(|&b| b == 0).unwrap_or(d.name.len())],
            );
            println!(
                "  tag=0x{:04x} fmt={} len={} name={:?} value={:?}",
                d.tag, d.format, d.length, name, d.value
            );
        }
    }
    println!("sections_found=0x{:04x}", info.sections_found);
}

// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ushort_intel_vs_motorola() {
        assert_eq!(php_ifd_get16u(&[0x02, 0x01], 0, 0), 0x0102);
        assert_eq!(php_ifd_get16u(&[0x02, 0x01], 0, 1), 0x0201);
        assert_eq!(php_ifd_get16s(&[0xfe, 0xff], 0, 0), -2);
    }

    #[test]
    fn ulong_bswap() {
        assert_eq!(php_ifd_get32(&[1, 0, 0, 0], 0, 0), 1);
        assert_eq!(php_ifd_get32(&[0, 0, 0, 1], 0, 1), 1);
    }

    #[test]
    fn strnlen_bounded() {
        assert_eq!(php_strnlen(b"abc\0def", 7), 3);
        assert_eq!(php_strnlen(b"abcdef", 3), 3);
        assert_eq!(php_strnlen(b"", 5), 0);
    }

    #[test]
    fn string_entry_bounded_by_nul() {
        let mut info = ImageInfoType::new();
        exif_iif_add_value(&mut info, 3, b"Make\0", 0x010F, TAG_FMT_STRING, 10,
            Some(b"Canon\0\0\0\0\0"), 0);
        let d = &info.info_list[3].list[0];
        assert_eq!(d.length, 5);
        assert_eq!(d.value, IValue::Str(b"Canon\0".to_vec()));
    }

    #[test]
    #[should_panic]
    fn overlong_length_panics_instead_of_oob() {
        // The historical OOB: length claims more components than `value` holds.
        let mut info = ImageInfoType::new();
        exif_iif_add_value(&mut info, 4, b"X\0", 0x0001, TAG_FMT_ULONG, 100,
            Some(&[0u8; 4]), 0); // 100*4 bytes demanded from a 4-byte buffer
    }
}
