//! BugSpray Q2, Case 2 — direct binary->Rust recompilation (no decompiler).
//!
//! Target: `exif_iif_add_value` (FUN_00106520) from php-7.0.27 `exif.so`
//! (Debian era apache2 2.4.29). Reconstructed solely from Ghidra MCP
//! machine-level views (disassembly, strings, data, xrefs). No C/pseudo-C
//! intermediate was produced.
//!
//! This helper appends one parsed EXIF value into the per-section result list
//! `image_info->info_list[section_index]`. See `translation_notes.md` for the
//! assembly->Rust derivation of every struct offset, buffer size, integer
//! width and loop bound.

// ---------------------------------------------------------------------------
// EXIF value-format constants (TAG_FMT_*). Indices match the binary's jump
// tables and the format-size table at 0x10b920:
//   idx:   0 1 2 3 4 5 6 7 8 9 10 11 12
//   size:  0 1 1 2 4 8 1 1 2 4  8  4  8
// ---------------------------------------------------------------------------
const FMT_BYTE: i32 = 1;
const FMT_STRING: i32 = 2;
const FMT_USHORT: i32 = 3;
const FMT_ULONG: i32 = 4;
const FMT_URATIONAL: i32 = 5;
const FMT_SBYTE: i32 = 6;
const FMT_UNDEFINED: i32 = 7;
const FMT_SSHORT: i32 = 8;
const FMT_SLONG: i32 = 9;
const FMT_SRATIONAL: i32 = 10;
const FMT_SINGLE: i32 = 11;
const FMT_DOUBLE: i32 = 12;

/// Bytes per element for formats 0..=12 (table 0x10b920).
const FORMAT_SIZE: [usize; 13] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];

/// MakerNote tag (0x927c) — triggers the strlen-capped copy path.
const TAG_MAKERNOTE: u16 = 0x927c;

/// Number of EXIF sections (SECTION_FILE..SECTION_MAKERNOTE). `section_index`
/// also feeds `1 << section_index` into `sections_found`, so it must be < 32.
pub const SECTION_COUNT: usize = 16;

// ---------------------------------------------------------------------------
// Engine structs, modeled only to the extent the target touches them.
//
// image_info_data is 0x20 (32) bytes in the binary (realloc stride, see
// MOVSXD/SHL 0x5 at 0x106577/0x106592):
//   +0x00 u16 tag      +0x02 u16 format   +0x04 u32 length
//   +0x08 .. 0x0f      (zeroed "dummy" padding, not read here)
//   +0x10 char* name   (estrdup)          +0x18 value union (8 bytes)
// ---------------------------------------------------------------------------

/// Decoded contents of the 8-byte value union at +0x18.
#[derive(Debug, Clone, PartialEq)]
pub enum ValueStore {
    /// Initial zeroed state (NULL pointer).
    None,
    /// estrndup / estrdup result (STRING / BYTE / UNDEFINED / empty-string).
    Str(Vec<u8>),
    /// Numeric buffer: `count * 8` bytes (safe_emalloc(count,8,0)), or the
    /// inline 8-byte union slot when count == 1.
    Numeric(Vec<u8>),
}

impl Default for ValueStore {
    fn default() -> Self {
        ValueStore::None
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ImageInfoData {
    pub tag: u16,     // +0x00
    pub format: u16,  // +0x02
    pub length: u32,  // +0x04
    pub name: Vec<u8>, // +0x10 (estrdup of the C string name)
    pub value: ValueStore, // +0x18
}

/// image_info_list element (16-byte stride in the binary: count@+0, list@+8).
#[derive(Debug, Clone, Default)]
pub struct ImageInfoList {
    pub count: i32,
    pub list: Vec<ImageInfoData>,
}

/// Only the fields the target reads/writes: `sections_found` (+0x118) and the
/// `info_list` array (+0x120, 16-byte stride).
#[derive(Debug, Clone)]
pub struct ImageInfoType {
    pub sections_found: u32,
    pub info_list: Vec<ImageInfoList>,
}

impl Default for ImageInfoType {
    fn default() -> Self {
        ImageInfoType {
            sections_found: 0,
            info_list: vec![ImageInfoList::default(); SECTION_COUNT],
        }
    }
}

// ---------------------------------------------------------------------------
// Closure helpers (application-defined, recompiled faithfully).
// ---------------------------------------------------------------------------

/// FUN_00105670 — php_ifd_get32: read a little-endian u32, byte-swap it when
/// `motorola_intel != 0` (big-endian / "Motorola" order).
#[inline]
fn php_ifd_get32(src: &[u8], off: usize, motorola_intel: i32) -> u32 {
    // Bounds-checked slice read: an over-long `length` makes this panic
    // instead of reading out of bounds (see translation notes).
    let v = u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
    if motorola_intel != 0 {
        v.swap_bytes()
    } else {
        v
    }
}

/// Read a 16-bit value with optional Motorola byte-swap (ROL r16,8 in the
/// per-element handlers at 0x1067c0 / 0x1067e0).
#[inline]
fn ifd_get16(src: &[u8], off: usize, motorola_intel: i32) -> u16 {
    let v = u16::from_le_bytes([src[off], src[off + 1]]);
    if motorola_intel != 0 {
        v.swap_bytes()
    } else {
        v
    }
}

/// FUN_00105630 — bounded "strlen": index of the first NUL in `src`, capped at
/// `cap`. The binary reads up to `cap` bytes unconditionally; a `cap` larger
/// than the real buffer is an out-of-bounds read there. Here the scan is bound
/// by the slice length, so no OOB occurs (neutralized).
fn exif_strnlen(src: &[u8], cap: usize) -> usize {
    if src.is_empty() || cap == 0 || src[0] == 0 {
        return 0;
    }
    let mut n = 1usize;
    while n != cap {
        // C: byte[n] == 0  ->  return n.
        if n >= src.len() || src[n] == 0 {
            return n;
        }
        n += 1;
    }
    n
}

/// C strlen over a provided slice. Faithful strlen would read past the slice
/// if there is no NUL; here it is bounded to the slice (neutralized).
fn c_strlen(src: &[u8]) -> usize {
    src.iter().position(|&b| b == 0).unwrap_or(src.len())
}

/// _estrdup of a C string (models engine heap duplication).
#[inline]
fn estrdup(bytes: &[u8]) -> Vec<u8> {
    bytes.to_vec()
}

/// _estrndup(src, n): copy exactly `n` bytes (engine appends a NUL, omitted
/// from the stored length). Slicing `src[..n]` panics if `n > src.len()`,
/// which is exactly where the original's unchecked copy would read OOB.
#[inline]
fn estrndup(src: &[u8], n: usize) -> Vec<u8> {
    src[..n].to_vec()
}

// ---------------------------------------------------------------------------
// Target function.
// ---------------------------------------------------------------------------

/// `exif_iif_add_value(image_info, section_index, name, tag, format, length,
///  value, motorola_intel)` — FUN_00106520.
///
/// `value == None` models a NULL value pointer (7th arg).
#[allow(clippy::too_many_arguments)]
pub fn exif_iif_add_value(
    image_info: &mut ImageInfoType,
    section_index: usize,
    name: &[u8],
    tag: u16,
    format: i32,
    length: i32,
    value: Option<&[u8]>,
    motorola_intel: i32,
) {
    // 0x106520: TEST R9D,R9D / JS -> negative (signed) length returns at once.
    if length < 0 {
        return;
    }

    // Build the new info_data entry (binary: safe_erealloc then zero +0x08..).
    let mut data = ImageInfoData {
        tag,                        // [R13+0x00] = R15W
        format: (format & 0xffff) as u16, // [R13+0x02] = BP
        length: length as u32,      // [R13+0x04] = EBX
        name: estrdup(name),        // [R13+0x10] = _estrdup(name)
        value: ValueStore::None,    // [R13+0x18] zeroed
    };

    // switch(format) — jump table 0x10b748 (indices 0..=12), else default.
    match format {
        FMT_BYTE | FMT_SBYTE => {
            // 0x1065e3: byte path, with the length==0 fast-skip.
            byte_path(&mut data, value, length, tag, true);
        }
        FMT_STRING => {
            // 0x1066b0: string path (NUL-bounded via exif_strnlen).
            string_path(&mut data, value, length);
        }
        FMT_UNDEFINED => {
            // 0x1065e7: byte path WITHOUT the length==0 fast-skip.
            byte_path(&mut data, value, length, tag, false);
        }
        FMT_USHORT | FMT_ULONG | FMT_URATIONAL | FMT_SSHORT | FMT_SLONG
        | FMT_SRATIONAL | FMT_SINGLE | FMT_DOUBLE => {
            // 0x106650: numeric element path.
            numeric_path(&mut data, value, format, length, motorola_intel);
        }
        _ => {
            // format == 0, negative, or > 12 (unsigned CMP EBP,0xc / JA).
            // 0x1065d8: overwrite the +0x00 field with 7, then byte path.
            data.tag = 7;
            byte_path(&mut data, value, length, tag, true);
        }
    }

    // 0x106619: sections_found |= 1 << section_index; count++.
    image_info.sections_found |= 1u32 << section_index;
    let list = &mut image_info.info_list[section_index];
    list.list.push(data);
    list.count += 1;
}

/// BYTE / SBYTE / UNDEFINED / invalid-format tail (0x1065e3 / 0x1065e7).
fn byte_path(
    data: &mut ImageInfoData,
    value: Option<&[u8]>,
    length: i32,
    tag: u16,
    skip_if_zero: bool,
) {
    // 0x1065e3/0x1065e5: BYTE/SBYTE/default skip storing when length == 0.
    if skip_if_zero && length == 0 {
        return;
    }
    match value {
        None => {
            // 0x1066e8: value == NULL -> estrdup("") and length field = 0.
            data.length = 0;
            data.value = ValueStore::Str(estrdup(b""));
        }
        Some(v) => {
            let n: usize;
            if tag == TAG_MAKERNOTE {
                // 0x106708: MakerNote -> copy min(strlen(value), length).
                let sl = c_strlen(v);
                let len = length as usize;
                n = sl.min(len);
                data.length = n as u32; // length field updated to the copy size
            } else {
                // 0x106603: ordinary copy of exactly `length` bytes.
                n = length as usize;
                // length field already == length.
            }
            data.value = ValueStore::Str(estrndup(v, n));
        }
    }
}

/// STRING path (0x1066b0): copy up to the first NUL, bounded by `length`.
fn string_path(data: &mut ImageInfoData, value: Option<&[u8]>, length: i32) {
    match value {
        None => {
            data.length = 0;
            data.value = ValueStore::Str(estrdup(b""));
        }
        Some(v) => {
            let n = exif_strnlen(v, length as usize);
            data.length = n as u32;
            data.value = ValueStore::Str(estrndup(v, n));
        }
    }
}

/// Numeric element path (0x106650): decode `length` elements of `format` into
/// a `length * 8` byte buffer (8-byte slots), with per-element Motorola swap.
fn numeric_path(
    data: &mut ImageInfoData,
    value: Option<&[u8]>,
    format: i32,
    length: i32,
    motorola_intel: i32,
) {
    // 0x106650: length == 0 skips the whole numeric body.
    if length == 0 {
        return;
    }
    // The numeric path performs NO NULL check on `value` (unlike the byte/
    // string paths). The binary would dereference a NULL pointer; here we
    // surface that as a panic rather than silently inventing data.
    let v = value.expect("numeric path: value pointer was NULL (binary would deref NULL)");

    let count = length as usize;
    let elem_size = FORMAT_SIZE[format as usize];

    // safe_emalloc(count, 8, 0): count 8-byte slots. For count == 1 the binary
    // writes the single slot inline in the value union; same 8-byte content.
    let mut buf = vec![0u8; count * 8];

    for i in 0..count {
        let slot = &mut buf[i * 8..i * 8 + 8];
        let src_off = i * elem_size; // R10 advances by elem_size each iteration
        match format {
            FMT_USHORT => {
                // 0x1067e0: zero-extend u16 -> u32.
                let val = ifd_get16(v, src_off, motorola_intel) as u32;
                slot[..4].copy_from_slice(&val.to_le_bytes());
            }
            FMT_SSHORT => {
                // 0x1067c0: sign-extend (CWDE) i16 -> i32.
                let val = ifd_get16(v, src_off, motorola_intel) as i16 as i32;
                slot[..4].copy_from_slice(&val.to_le_bytes());
            }
            FMT_ULONG | FMT_SLONG => {
                // 0x106780: 32-bit value via php_ifd_get32.
                let val = php_ifd_get32(v, src_off, motorola_intel);
                slot[..4].copy_from_slice(&val.to_le_bytes());
            }
            FMT_URATIONAL | FMT_SRATIONAL => {
                // 0x106738: numerator @ +0, denominator @ +4.
                let num = php_ifd_get32(v, src_off, motorola_intel);
                let den = php_ifd_get32(v, src_off + 4, motorola_intel);
                slot[..4].copy_from_slice(&num.to_le_bytes());
                slot[4..8].copy_from_slice(&den.to_le_bytes());
            }
            FMT_SINGLE => {
                // 0x1067a0: reads the float from the BASE pointer (offset 0)
                // every iteration — no per-element advance, no byte-swap.
                let f = f32::from_le_bytes([v[0], v[1], v[2], v[3]]);
                slot[..4].copy_from_slice(&f.to_le_bytes());
            }
            FMT_DOUBLE => {
                // 0x1067ae: reads the double from the BASE pointer (offset 0).
                let d = f64::from_le_bytes([
                    v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7],
                ]);
                slot[..8].copy_from_slice(&d.to_le_bytes());
            }
            _ => {} // unreachable for the formats routed here
        }
    }

    data.value = ValueStore::Numeric(buf);
}

// ---------------------------------------------------------------------------
// Minimal harness: exercises the main paths so the slice builds and runs.
// ---------------------------------------------------------------------------
fn main() {
    let mut info = ImageInfoType::default();

    // STRING (ASCII) value.
    exif_iif_add_value(&mut info, 3, b"Make", 0x010f, FMT_STRING, 6, Some(&b"Canon\0"[..]), 0);
    // USHORT array, intel order.
    exif_iif_add_value(&mut info, 3, b"Orientation", 0x0112, FMT_USHORT, 1, Some(&[0x01u8, 0x00][..]), 0);
    // URATIONAL, motorola order.
    let rat: [u8; 8] = [0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x01];
    exif_iif_add_value(&mut info, 3, b"XResolution", 0x011a, FMT_URATIONAL, 1, Some(&rat[..]), 1);
    // Invalid format -> field 0 becomes 7, bytes copied.
    exif_iif_add_value(&mut info, 3, b"Weird", 0x9999, 99, 3, Some(&b"abc"[..]), 0);

    println!("sections_found = {:#06x}", info.sections_found);
    println!("section 3 count = {}", info.info_list[3].count);
    for d in &info.info_list[3].list {
        println!(
            "  tag={:#06x} format={} length={} name={:?} value={:?}",
            d.tag,
            d.format,
            d.length,
            String::from_utf8_lossy(&d.name),
            d.value
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_length_returns_without_append() {
        let mut info = ImageInfoType::default();
        exif_iif_add_value(&mut info, 1, b"x", 1, FMT_BYTE, -1, Some(&b"abc"[..]), 0);
        assert_eq!(info.info_list[1].count, 0);
        assert_eq!(info.sections_found, 0);
    }

    #[test]
    fn string_stops_at_nul() {
        let mut info = ImageInfoType::default();
        exif_iif_add_value(&mut info, 2, b"Make", 0x010f, FMT_STRING, 10, Some(&b"Ni\0kon"[..]), 0);
        let d = &info.info_list[2].list[0];
        assert_eq!(d.length, 2);
        assert_eq!(d.value, ValueStore::Str(b"Ni".to_vec()));
        assert_eq!(info.sections_found, 1 << 2);
    }

    #[test]
    fn ushort_intel_vs_motorola() {
        let mut info = ImageInfoType::default();
        exif_iif_add_value(&mut info, 0, b"a", 1, FMT_USHORT, 1, Some(&[0x12u8, 0x34][..]), 0);
        exif_iif_add_value(&mut info, 0, b"b", 1, FMT_USHORT, 1, Some(&[0x12u8, 0x34][..]), 1);
        if let ValueStore::Numeric(b0) = &info.info_list[0].list[0].value {
            assert_eq!(u32::from_le_bytes([b0[0], b0[1], b0[2], b0[3]]), 0x3412);
        } else {
            panic!();
        }
        if let ValueStore::Numeric(b1) = &info.info_list[0].list[1].value {
            assert_eq!(u32::from_le_bytes([b1[0], b1[1], b1[2], b1[3]]), 0x1234);
        } else {
            panic!();
        }
    }

    #[test]
    fn invalid_format_sets_field0_to_seven() {
        let mut info = ImageInfoType::default();
        exif_iif_add_value(&mut info, 1, b"w", 0x9999, 99, 3, Some(&b"abc"[..]), 0);
        let d = &info.info_list[1].list[0];
        assert_eq!(d.tag, 7); // +0x00 overwritten with 7
        assert_eq!(d.value, ValueStore::Str(b"abc".to_vec()));
    }

    #[test]
    fn multi_element_buffer_is_count_times_eight() {
        let mut info = ImageInfoType::default();
        exif_iif_add_value(
            &mut info, 0, b"arr", 1, FMT_USHORT, 3,
            Some(&[1u8, 0, 2, 0, 3, 0][..]), 0,
        );
        if let ValueStore::Numeric(b) = &info.info_list[0].list[0].value {
            assert_eq!(b.len(), 3 * 8);
        } else {
            panic!();
        }
    }

    #[test]
    #[should_panic]
    fn oob_source_read_panics() {
        // length claims 8 bytes but value has 2 -> estrndup slice panics,
        // demonstrating the original OOB read is neutralized.
        let mut info = ImageInfoType::default();
        exif_iif_add_value(&mut info, 1, b"x", 1, FMT_BYTE, 8, Some(&b"ab"[..]), 0);
    }
}
