//! BugSpray Q2 Case 1 — Rust port of PHP 7.0.12 `exif.so` `exif_iif_add_value`.
//!
//! Source of truth: Ghidra decompilation of the stripped internal helper
//! `FUN_00105df0` (target) plus its application-defined closure
//! `FUN_00104f40` (bounded strlen) and `FUN_00104f80` (`php_ifd_get32u`),
//! the `php_tiff_bytes_per_format` table (`DAT_0010bb40`), and the empty-string
//! constant (`DAT_0010a4cc`).
//!
//! This is a faithful behavioral port, NOT a C transliteration and NOT a "fixed"
//! version. The original memory-unsafe operation is the unchecked read of
//! `length` elements (string bytes, or `length * stride` bytes for numeric
//! arrays) from the caller-supplied `value` buffer, whose size is never
//! validated against `length`. Here `value` is modeled as a `&[u8]` and every
//! read goes through slice indexing, so an over-length read is caught by Rust's
//! bounds check and panics instead of reading out of bounds. See
//! `translation_notes.md`.

use std::process;

/// `DAT_0010bb40` — `php_tiff_bytes_per_format[]`. Indexed by the EXIF tag
/// format code; gives the on-disk byte size of one element of that format.
/// Index 0 is unused (format codes are 1..=12; index 13 is padding/spare).
const PHP_TIFF_BYTES_PER_FORMAT: [i32; 14] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 1];

// EXIF format codes (recovered from the switch cases in FUN_00105df0).
const TAG_FMT_BYTE: i32 = 1; // case 1
const TAG_FMT_STRING: i32 = 2; // case 2
const TAG_FMT_USHORT: i32 = 3; // case 3
const TAG_FMT_ULONG: i32 = 4; // case 4
const TAG_FMT_URATIONAL: i32 = 5; // case 5
const TAG_FMT_SBYTE: i32 = 6; // case 6
const TAG_FMT_UNDEFINED: i32 = 7; // case 7
const TAG_FMT_SSHORT: i32 = 8; // case 8
const TAG_FMT_SLONG: i32 = 9; // case 9
const TAG_FMT_SRATIONAL: i32 = 10; // case 10
const TAG_FMT_SINGLE: i32 = 11; // case 0xb (float)
const TAG_FMT_DOUBLE: i32 = 12; // case 0xc (double)

/// Tag id for MakerNote (compared as `param_4 == 0x927c`).
const TAG_MAKER_NOTE: i32 = 0x927c;

/// The value union of an `image_info_data` entry (`puVar2 + 0xc`, 8 bytes in
/// the binary). Modeled as a Rust enum. `Numbers` holds the 8-byte value slots;
/// `Str` holds the `estrndup`'d byte string.
#[derive(Debug, Clone, PartialEq)]
enum ImageInfoValue {
    /// `estrdup("")` — the empty-string default (`DAT_0010a4cc`).
    Empty,
    /// `info_value->s` — string/byte payload copied by `estrndup`.
    Str(Vec<u8>),
    /// Numeric payload: `length` slots of 8 bytes each (`safe_emalloc(length, 8)`),
    /// or a single inline slot when `length == 1`.
    Numbers(Vec<u64>),
}

/// One `image_info_data` entry (0x20 bytes in the binary).
///   tag:    u16  @ 0x00
///   format: u16  @ 0x02
///   length: i32  @ 0x04
///   name:   char* @ 0x10  (estrdup'd)
///   value:  union @ 0x18
#[derive(Debug, Clone)]
struct ImageInfoData {
    tag: u16,
    format: u16,
    length: i32,
    name: Vec<u8>,
    value: ImageInfoValue,
}

/// One section's entry list. In the binary each section slot is 0x10 bytes:
/// `count` (i32 @ +0x120) and `list` pointer (@ +0x128). `safe_erealloc` grows
/// the array and `count` is incremented; `Vec::push` models both.
#[derive(Debug, Default)]
struct Section {
    list: Vec<ImageInfoData>,
}

/// The `image_info_type` result, modeled only to the extent the target needs:
/// a bitmask of populated sections (`+0x118`) and the section array (`+0x120`).
#[derive(Debug, Default)]
struct ImageInfo {
    sections_found: u32,
    sections: Vec<Section>,
}

impl ImageInfo {
    fn new(num_sections: usize) -> Self {
        let mut sections = Vec::with_capacity(num_sections);
        sections.resize_with(num_sections, Section::default);
        ImageInfo {
            sections_found: 0,
            sections,
        }
    }
}

/// `FUN_00104f80` == `php_ifd_get32u`: little-endian 32-bit load, byte-swapped
/// when `motorola_intel != 0`. The native `*param_1` load reads 4 bytes LE on
/// x86; the slice index bounds-checks the read.
#[inline]
fn php_ifd_get32u(data: &[u8], off: usize, motorola_intel: i32) -> u32 {
    let v = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    if motorola_intel == 0 {
        v
    } else {
        v.swap_bytes()
    }
}

/// 16-bit counterpart used inline for the USHORT/SSHORT cases: `(ushort)uint`
/// takes the low 2 bytes of the 4-byte little-endian load, then byte-swaps when
/// `motorola_intel != 0`.
#[inline]
fn php_ifd_get16u(data: &[u8], off: usize, motorola_intel: i32) -> u16 {
    let v = u16::from_le_bytes([data[off], data[off + 1]]);
    if motorola_intel == 0 {
        v
    } else {
        v.swap_bytes()
    }
}

/// `FUN_00104f40` — bounded string length (php_strnlen-style). Returns the
/// index of the first NUL within `maxlen`, or `maxlen` if none/empty-guarded.
fn php_strnlen(data: &[u8], maxlen: i64) -> i64 {
    if maxlen == 0 || data.is_empty() || data[0] == 0 {
        return 0;
    }
    let mut i: i64 = 1;
    while i != maxlen {
        if data[i as usize] == 0 {
            return i;
        }
        i += 1;
    }
    i
}

/// Faithful `strlen` over the EXIF buffer (used only for `TAG_MAKER_NOTE`).
/// In the original binary this is libc `strlen` on `value`, an UNBOUNDED read
/// that would run past the buffer if it contains no NUL. Here it scans the
/// provided slice; reaching the end returns `slice.len()` (documented
/// divergence: safe Rust cannot express the out-of-bounds continuation).
fn c_strlen(data: &[u8]) -> usize {
    data.iter().position(|&b| b == 0).unwrap_or(data.len())
}

/// `estrndup(value, length)` — copy `length` bytes out of the value buffer.
/// **This is the memory-unsafe operation of the original.** `length` is derived
/// from the EXIF component count and is never checked against the real buffer
/// size, so in C this is a heap over-read. Slicing `data[..length]` bounds-checks
/// and panics instead.
#[inline]
fn estrndup(data: &[u8], length: usize) -> Vec<u8> {
    data[..length].to_vec()
}

/// TARGET: `exif_iif_add_value` (`FUN_00105df0`).
///
/// Appends one parsed EXIF value into `image_info.sections[section_index]`.
/// Parameter mapping from the decompilation:
///   param_1 image_info, param_2 section_index, param_3 name, param_4 tag,
///   param_5 format, param_6 length, param_7 value, param_8 motorola_intel.
fn exif_iif_add_value(
    image_info: &mut ImageInfo,
    section_index: usize,
    name: &[u8],
    tag: i32,
    format: i32,
    length: i32,
    value: Option<&[u8]>,
    motorola_intel: i32,
) {
    // if (param_6 < 0) return;
    if length < 0 {
        return;
    }

    // Allocate/initialize the new entry (safe_erealloc + zeroing of value slot).
    let mut entry = ImageInfoData {
        tag: tag as u16,            // *puVar2       = (short)param_4
        format: format as u16,      // puVar2[1]     = (short)param_5
        length,                     // *(int*)(puVar2+2) = param_6
        name: name.to_vec(),        // _estrdup(param_3)
        value: ImageInfoValue::Empty,
    };

    match format {
        TAG_FMT_STRING => {
            // case 2
            if let Some(v) = value {
                let n = php_strnlen(v, length as i64) as usize;
                entry.value = ImageInfoValue::Str(estrndup(v, n));
                entry.length = n as i32;
            } else {
                // LAB_00106140: length = 0; estrdup("")
                entry.length = 0;
                entry.value = ImageInfoValue::Empty;
            }
        }

        TAG_FMT_BYTE | TAG_FMT_SBYTE | TAG_FMT_UNDEFINED => {
            // cases 1, 6, 7 (and the `default:` which first sets tag = 7)
            add_string_like(&mut entry, tag, length, value);
        }

        TAG_FMT_USHORT | TAG_FMT_ULONG | TAG_FMT_URATIONAL | TAG_FMT_SSHORT | TAG_FMT_SLONG
        | TAG_FMT_SRATIONAL | TAG_FMT_SINGLE | TAG_FMT_DOUBLE => {
            // cases 3,4,5,8,9,10,0xb,0xc
            if length != 0 {
                entry.value = ImageInfoValue::Numbers(read_numbers(format, length, value, motorola_intel));
            }
        }

        _ => {
            // default: info_data->tag = TAG_FMT_UNDEFINED (7)  [note: writes TAG, per the binary]
            entry.tag = TAG_FMT_UNDEFINED as u16;
            add_string_like(&mut entry, tag, length, value);
        }
    }

    // LAB_00105f19: mark section found and append (count++).
    image_info.sections_found |= 1u32 << (section_index as u32 & 0x1f);
    image_info.sections[section_index].list.push(entry);
}

/// Shared tail for the BYTE / SBYTE / UNDEFINED / default string-like paths
/// (switchD_00105eaa_caseD_1 -> caseD_7).
fn add_string_like(entry: &mut ImageInfoData, tag: i32, length: i32, value: Option<&[u8]>) {
    if length == 0 {
        return; // bytes need no buffer when length == 0
    }
    match value {
        None => {
            // LAB_00106140
            entry.length = 0;
            entry.value = ImageInfoValue::Empty;
        }
        Some(v) => {
            let mut len = length as usize;
            // if (tag == 0x927c && strlen(value) <= length) length = strlen(value)
            if tag == TAG_MAKER_NOTE {
                let sl = c_strlen(v);
                if sl <= len {
                    len = sl;
                }
            }
            // estrndup(value, length) — the unchecked over-read in the original.
            entry.value = ImageInfoValue::Str(estrndup(v, len));
            entry.length = len as i32;
        }
    }
}

/// Numeric array path (cases 3,4,5,8,9,10,0xb,0xc). Reads `length` elements of
/// `stride = php_tiff_bytes_per_format[format]` bytes each from `value`,
/// producing one 8-byte slot per element. Mirrors the inner `do { } while`
/// loop, including the quirk that SINGLE/DOUBLE read the value base (`param_7`)
/// on every iteration rather than advancing.
fn read_numbers(format: i32, length: i32, value: Option<&[u8]>, motorola_intel: i32) -> Vec<u64> {
    let count = length as usize;
    let mut out: Vec<u64> = Vec::with_capacity(count);

    // In the binary `value` (param_7) is dereferenced unconditionally in this
    // path; a null value here would be a null deref in C. We require Some.
    let v = value.expect("numeric EXIF value path reached with null value pointer (matches C null deref)");

    let stride = PHP_TIFF_BYTES_PER_FORMAT[format as usize] as usize;

    for i in 0..count {
        let off = i * stride; // element i at value + i*stride (local_68[-1])
        let slot: u64 = match format {
            TAG_FMT_USHORT => php_ifd_get16u(v, off, motorola_intel) as u32 as u64,
            TAG_FMT_ULONG | TAG_FMT_SLONG => php_ifd_get32u(v, off, motorola_intel) as u64,
            TAG_FMT_URATIONAL | TAG_FMT_SRATIONAL => {
                let num = php_ifd_get32u(v, off, motorola_intel);
                let den = php_ifd_get32u(v, off + 4, motorola_intel);
                // *local_60 = num (low 32), local_60[1] = den (high 32)
                (num as u64) | ((den as u64) << 32)
            }
            TAG_FMT_SSHORT => {
                // (int)(short)value  — sign-extend, stored in low 32 bits
                let s = php_ifd_get16u(v, off, motorola_intel) as i16 as i32;
                s as u32 as u64
            }
            TAG_FMT_SINGLE | TAG_FMT_DOUBLE => {
                // case 0xb falls through to 0xc: both copy 8 bytes from the
                // value BASE (param_7), ignoring the element index.
                u64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]])
            }
            _ => unreachable!("read_numbers called with non-numeric format"),
        };
        out.push(slot);
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal harness: exercises the slice on benign, in-bounds inputs so the crate
// builds and runs as a `bin`. Not part of the original binary.
// ---------------------------------------------------------------------------
fn main() {
    let mut info = ImageInfo::new(2);

    // A USHORT scalar (format 3), intel byte order, one component.
    let ushort_val = [0x34u8, 0x12, 0x00, 0x00];
    exif_iif_add_value(&mut info, 0, b"Orientation", 0x0112, TAG_FMT_USHORT, 1, Some(&ushort_val), 0);

    // A string (format 2).
    let s = b"Canon\0padding";
    exif_iif_add_value(&mut info, 1, b"Make", 0x010f, TAG_FMT_STRING, 5, Some(s), 0);

    // A URATIONAL (format 5), two 32-bit words = numerator/denominator.
    let rat = [0x48u8, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00];
    exif_iif_add_value(&mut info, 0, b"XResolution", 0x011a, TAG_FMT_URATIONAL, 1, Some(&rat), 0);

    println!("sections_found = 0x{:x}", info.sections_found);
    for (si, sec) in info.sections.iter().enumerate() {
        for d in &sec.list {
            println!(
                "section {} tag=0x{:04x} fmt={} len={} name={:?} value={:?}",
                si,
                d.tag,
                d.format,
                d.length,
                String::from_utf8_lossy(&d.name),
                d.value
            );
        }
    }

    // Guard against accidental emptiness so the harness is self-checking.
    if info.sections_found == 0 {
        eprintln!("no sections populated");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ushort_scalar() {
        let mut info = ImageInfo::new(1);
        let v = [0x34u8, 0x12, 0, 0];
        exif_iif_add_value(&mut info, 0, b"t", 1, TAG_FMT_USHORT, 1, Some(&v), 0);
        let d = &info.sections[0].list[0];
        assert_eq!(d.value, ImageInfoValue::Numbers(vec![0x1234]));
        assert_eq!(info.sections_found, 1);
    }

    #[test]
    fn ushort_motorola_swaps() {
        let mut info = ImageInfo::new(1);
        let v = [0x12u8, 0x34, 0, 0];
        exif_iif_add_value(&mut info, 0, b"t", 1, TAG_FMT_USHORT, 1, Some(&v), 1);
        let d = &info.sections[0].list[0];
        assert_eq!(d.value, ImageInfoValue::Numbers(vec![0x1234]));
    }

    #[test]
    fn string_strnlen_truncates_at_nul() {
        let mut info = ImageInfo::new(1);
        let v = b"ab\0cd";
        exif_iif_add_value(&mut info, 0, b"t", 1, TAG_FMT_STRING, 5, Some(v), 0);
        let d = &info.sections[0].list[0];
        assert_eq!(d.value, ImageInfoValue::Str(b"ab".to_vec()));
        assert_eq!(d.length, 2);
    }

    #[test]
    fn rational_num_den() {
        let mut info = ImageInfo::new(1);
        let v = [0x48u8, 0, 0, 0, 0x0a, 0, 0, 0];
        exif_iif_add_value(&mut info, 0, b"t", 1, TAG_FMT_URATIONAL, 1, Some(&v), 0);
        let d = &info.sections[0].list[0];
        assert_eq!(d.value, ImageInfoValue::Numbers(vec![0x0000_000a_0000_0048]));
    }

    #[test]
    fn negative_length_is_noop() {
        let mut info = ImageInfo::new(1);
        exif_iif_add_value(&mut info, 0, b"t", 1, TAG_FMT_USHORT, -1, None, 0);
        assert!(info.sections[0].list.is_empty());
        assert_eq!(info.sections_found, 0);
    }

    #[test]
    #[should_panic] // the original heap over-read is neutralized into a bounds-check panic
    fn overlong_string_read_panics_instead_of_oob() {
        let mut info = ImageInfo::new(1);
        let v = [0u8; 4];
        // length (64) far exceeds the 4-byte buffer: C reads OOB, Rust panics.
        exif_iif_add_value(&mut info, 0, b"t", 1, TAG_FMT_UNDEFINED, 64, Some(&v), 0);
    }
}
