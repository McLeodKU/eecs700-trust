//! Faithful Rust port of PHP 7.0.27 exif extension `exif_iif_add_value`
//! (Ghidra `FUN_00106520`) plus its application-defined closure:
//!   * `exif_strnlen`    (Ghidra `FUN_00105630`)
//!   * `php_ifd_get32`   (Ghidra `FUN_00105670`, 32-bit read w/ optional swap)
//!
//! Source of truth: Ghidra MCP decompilation of
//! `/binaries/php-study/build/2.4.29/exif.so` (x86-64 LE). See
//! `../ghidra/decompiled.c`. This is scoped behavioral translation, not a
//! reconstruction of the whole engine. See `translation_notes.md`.
//!
//! The function appends one parsed EXIF value into an image-info result list.
//! The memory-unsafe operation in the original is the unchecked copy of
//! `length` bytes / `length` elements out of the file-controlled `value`
//! pointer (e.g. `estrndup(value, length)` and the per-element read loop),
//! where `length` comes from the EXIF component count and may exceed the
//! actual source buffer -> heap out-of-bounds read. In this port, `value`
//! is modeled as a bounded `&[u8]`; every such read is bounds-checked slice
//! indexing, so an over-read becomes a deterministic panic instead of a
//! silent out-of-bounds read.

// ---------------------------------------------------------------------------
// EXIF tag-format codes (TAG_FMT_*) and the per-format element byte-size table
// (DAT_0010b920 in the binary: int[13]).
// ---------------------------------------------------------------------------
const TAG_FMT_STRING: i32 = 2;
const TAG_FMT_USHORT: i32 = 3;
const TAG_FMT_ULONG: i32 = 4;
const TAG_FMT_URATIONAL: i32 = 5;
const TAG_FMT_UNDEFINED: i32 = 7;
const TAG_FMT_SSHORT: i32 = 8;
const TAG_FMT_SLONG: i32 = 9;
const TAG_FMT_SRATIONAL: i32 = 10;
const TAG_FMT_SINGLE: i32 = 11;
const TAG_FMT_DOUBLE: i32 = 12;

/// DAT_0010b920: bytes per format, indexed by format code 0..=12.
const FORMAT_SIZE: [i32; 13] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];

/// TAG_USERCOMMENT, the one tag special-cased in the UNDEFINED/BYTE path.
const TAG_USERCOMMENT: i32 = 0x927c;

// ---------------------------------------------------------------------------
// Data structures the slice touches (modeled only to the extent needed).
//
// In the binary, each list entry (`image_info_data`) is a 0x20-byte record:
//   +0x00 u16 tag, +0x02 u16 format, +0x04 i32 length,
//   +0x10 char* name, +0x18 value (union pointer/inline).
// `image_info` holds `sections_found` bitmap and an array of per-section lists.
// ---------------------------------------------------------------------------

/// The value slot of one entry. The binary stores either a byte buffer
/// (STRING / UNDEFINED / BYTE via estrndup) or a heap array of 8-byte slots
/// for numeric formats.
#[derive(Debug, Clone, PartialEq)]
enum InfoValue {
    /// estrndup / estrdup("") result: `length` bytes copied out of `value`.
    Bytes(Vec<u8>),
    /// numeric array: one 8-byte slot per element (rationals pack num|den<<32).
    Numeric(Vec<u64>),
}

#[derive(Debug, Clone)]
struct ImageInfoData {
    tag: u16,
    format: u16,
    length: i32,
    name: String,
    value: InfoValue,
}

#[derive(Debug, Default, Clone)]
struct InfoList {
    count: i32,
    list: Vec<ImageInfoData>,
}

#[derive(Debug)]
struct ImageInfo {
    /// `sections_found` bitmap at binary offset +0x118.
    sections_found: u32,
    /// per-section lists (binary: array at +0x120, 0x10 stride).
    info_list: Vec<InfoList>,
}

impl ImageInfo {
    fn new(num_sections: usize) -> Self {
        ImageInfo {
            sections_found: 0,
            info_list: vec![InfoList::default(); num_sections],
        }
    }
}

// ---------------------------------------------------------------------------
// Closure: application-defined helpers (translated faithfully).
// ---------------------------------------------------------------------------

/// Ghidra `FUN_00105670`: read a native 32-bit little-endian word and, when
/// `motorola_intel != 0`, byte-swap it (big-endian interpretation). On the
/// bounded slice this panics if `off + 4` exceeds the source (OOB read -> panic).
fn php_ifd_get32(data: &[u8], off: usize, motorola_intel: i32) -> u32 {
    let v = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    if motorola_intel != 0 {
        v.swap_bytes()
    } else {
        v
    }
}

/// Ghidra `FUN_00105630`: bounded string length. Equivalent to: if the buffer
/// is empty or starts with NUL, return 0; otherwise return the index of the
/// first NUL in `data[1..]`, capped at `max`. Mirrors the decompiled loop
/// exactly (it begins scanning at index 1). Indexing panics if it would read
/// past the source before reaching `max` (the original over-reads here).
fn exif_strnlen(data: &[u8], max: i64) -> i64 {
    if max == 0 || data.is_empty() || data[0] == 0 {
        return 0;
    }
    let mut lvar1: i64 = 1;
    loop {
        let lvar2 = lvar1;
        if max == lvar2 {
            return lvar2;
        }
        lvar1 = lvar2 + 1;
        if data[lvar2 as usize] == 0 {
            return lvar2;
        }
    }
}

/// Models C `strlen` on the file-controlled `value` buffer (used only for the
/// UserComment special case). The original reads until a NUL with no bound; on
/// the bounded slice, absence of a NUL becomes a panic (faithful neutralization
/// of that over-read).
fn c_strlen(data: &[u8]) -> usize {
    let mut i = 0usize;
    while data[i] != 0 {
        i += 1;
    }
    i
}

// Small native-read helpers over the bounded source slice. All panic on OOB,
// which is the mechanism that neutralizes the original heap over-read.
#[inline]
fn rd_u16(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
#[inline]
fn rd_u64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        d[o], d[o + 1], d[o + 2], d[o + 3], d[o + 4], d[o + 5], d[o + 6], d[o + 7],
    ])
}

// ---------------------------------------------------------------------------
// TARGET: exif_iif_add_value  (Ghidra FUN_00106520)
//
// Signature recovered from the decompilation and call sites:
//   (image_info, section_index, name, tag, format, length, value, motorola_intel)
// `value == None` models the original NULL `value` pointer; otherwise it is the
// bounded source buffer the original would read `length` bytes/elements from.
// ---------------------------------------------------------------------------
fn exif_iif_add_value(
    image_info: &mut ImageInfo,
    section_index: usize,
    name: &str,
    tag: i32,
    format: i32,
    length: i32,
    value: Option<&[u8]>,
    motorola_intel: i32,
) {
    // `if (param_6 < 0) return;`
    if length < 0 {
        return;
    }

    // Build the fresh entry (binary: safe_erealloc + memset(0) + field stores;
    // estrdup(name) at +0x10). `format` field may be overridden to 7 below.
    let mut entry = ImageInfoData {
        tag: tag as u16,
        format: format as u16,
        length,
        name: name.to_string(),
        value: InfoValue::Bytes(Vec::new()),
    };

    // Closure replicating the caseD_7 value-copy block for BYTE/UNDEFINED/default.
    let copy_bytes = |entry: &mut ImageInfoData| {
        match value {
            None => {
                // LAB_001066e8: length = 0; value = estrdup("")
                entry.length = 0;
                entry.value = InfoValue::Bytes(Vec::new());
            }
            Some(src) => {
                let mut len = length;
                let mut n = length as usize;
                // UserComment special case: cap to strlen(value) if shorter.
                if tag == TAG_USERCOMMENT {
                    let sl = c_strlen(src);
                    if sl <= n {
                        len = sl as i32;
                        n = sl;
                    }
                }
                // estrndup(value, n): copy n bytes out of the source.
                // OOB (n > src.len()) -> panic here, neutralizing the over-read.
                entry.value = InfoValue::Bytes(src[..n].to_vec());
                entry.length = len;
            }
        }
    };

    match format {
        TAG_FMT_STRING => {
            // case 2
            match value {
                Some(src) => {
                    let eff = exif_strnlen(src, length as i64) as i32;
                    entry.value = InfoValue::Bytes(src[..eff as usize].to_vec());
                    entry.length = eff;
                }
                None => {
                    // goto LAB_001066e8
                    entry.length = 0;
                    entry.value = InfoValue::Bytes(Vec::new());
                }
            }
        }
        1 | 6 => {
            // BYTE / SBYTE -> caseD_1: guarded by length != 0
            if length != 0 {
                copy_bytes(&mut entry);
            }
        }
        TAG_FMT_UNDEFINED => {
            // case 7 jumps straight to caseD_7: copy unconditionally (no length guard)
            copy_bytes(&mut entry);
        }
        TAG_FMT_USHORT | TAG_FMT_ULONG | TAG_FMT_URATIONAL | TAG_FMT_SSHORT | TAG_FMT_SLONG
        | TAG_FMT_SRATIONAL | TAG_FMT_SINGLE | TAG_FMT_DOUBLE => {
            // Numeric formats: one 8-byte slot per element.
            if length != 0 {
                let size = FORMAT_SIZE[format as usize] as usize;
                let src = value.expect("numeric format with length != 0 requires a value buffer");
                let mut slots = vec![0u64; length as usize];
                for (i, slot) in slots.iter_mut().enumerate() {
                    let off = i * size; // puVar11 advances by format size each element
                    *slot = match format {
                        TAG_FMT_USHORT => {
                            // zero-extend a (swapped) u16
                            let mut v = rd_u16(src, off);
                            if motorola_intel != 0 {
                                v = v << 8 | v >> 8;
                            }
                            v as u64
                        }
                        TAG_FMT_SSHORT => {
                            // sign-extend a (swapped) u16
                            let mut v = rd_u16(src, off);
                            if motorola_intel != 0 {
                                v = v << 8 | v >> 8;
                            }
                            (v as i16 as i32 as u32) as u64
                        }
                        TAG_FMT_ULONG | TAG_FMT_SLONG => {
                            // single swapped u32 in the low 32 bits
                            php_ifd_get32(src, off, motorola_intel) as u64
                        }
                        TAG_FMT_URATIONAL | TAG_FMT_SRATIONAL => {
                            // num in low 32, den in high 32
                            let num = php_ifd_get32(src, off, motorola_intel) as u64;
                            let den = php_ifd_get32(src, off + 4, motorola_intel) as u64;
                            num | (den << 32)
                        }
                        TAG_FMT_SINGLE => {
                            // Faithful quirk: the binary reads from the BASE pointer
                            // (param_7), not the per-element cursor, and copies 8 raw
                            // bytes (the 4-byte store is immediately overwritten by the
                            // 8-byte store). float element size is 4, so this reads 8
                            // bytes at offset 0 -> may over-read (panic) on a tiny buffer.
                            let _lo = rd_u16(src, 0); // models *puVar13 = *param_7 low write (overwritten)
                            rd_u64(src, 0)
                        }
                        TAG_FMT_DOUBLE => {
                            // 8 raw bytes copied from the BASE pointer (param_7)
                            rd_u64(src, 0)
                        }
                        _ => unreachable!(),
                    };
                }
                entry.value = InfoValue::Numeric(slots);
            }
            // length == 0: value slot stays empty (binary leaves it zeroed)
        }
        _ => {
            // default: format field forced to UNDEFINED(7), then caseD_1 (guarded)
            entry.format = 7;
            if length != 0 {
                copy_bytes(&mut entry);
            }
        }
    }

    // LAB_00106619: mark section found and append (realloc index == old count).
    image_info.sections_found |= 1u32 << (section_index as u32 & 0x1f);
    let sec = &mut image_info.info_list[section_index];
    sec.list.push(entry);
    sec.count += 1;
}

// ---------------------------------------------------------------------------
// Minimal harness (STUB): exercises each translated path so the crate builds
// and the behavior can be observed. Not part of the engine; illustrative only.
// ---------------------------------------------------------------------------
fn main() {
    let mut info = ImageInfo::new(12);

    // STRING: stops at NUL within the given length.
    exif_iif_add_value(&mut info, 0, "Make", 0x010f, TAG_FMT_STRING, 6, Some(b"Nik\0on"), 0);

    // UNDEFINED/BYTE: raw copy of `length` bytes.
    exif_iif_add_value(&mut info, 1, "Comp", 0x9000, TAG_FMT_UNDEFINED, 4, Some(b"0210"), 0);

    // USHORT single element, Intel (no swap).
    exif_iif_add_value(&mut info, 2, "Orient", 0x0112, TAG_FMT_USHORT, 1, Some(&[0x06, 0x00]), 0);

    // URATIONAL single element: num=72, den=1 (Intel order).
    let rat = [72u8, 0, 0, 0, 1, 0, 0, 0];
    exif_iif_add_value(&mut info, 2, "XRes", 0x011a, TAG_FMT_URATIONAL, 1, Some(&rat), 0);

    // SLONG, Motorola byte order (swap applied).
    exif_iif_add_value(&mut info, 2, "SL", 0x0001, TAG_FMT_SLONG, 1, Some(&[0, 0, 0, 5]), 1);

    println!("sections_found = {:#x}", info.sections_found);
    for (s, l) in info.info_list.iter().enumerate() {
        for e in &l.list {
            println!(
                "section {} tag={:#06x} fmt={} len={} name={} value={:?}",
                s, e.tag, e.format, e.length, e.name, e.value
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: behavioral checks + demonstration that the over-read is neutralized
// (bounds-checked slice access panics instead of reading out of bounds).
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_stops_at_nul() {
        let mut info = ImageInfo::new(4);
        exif_iif_add_value(&mut info, 0, "Make", 0x010f, TAG_FMT_STRING, 6, Some(b"Nik\0on"), 0);
        let e = &info.info_list[0].list[0];
        assert_eq!(e.length, 3);
        assert_eq!(e.value, InfoValue::Bytes(b"Nik".to_vec()));
    }

    #[test]
    fn undefined_copies_length_bytes() {
        let mut info = ImageInfo::new(4);
        exif_iif_add_value(&mut info, 1, "C", 0x9000, TAG_FMT_UNDEFINED, 4, Some(b"0210"), 0);
        let e = &info.info_list[1].list[0];
        assert_eq!(e.value, InfoValue::Bytes(b"0210".to_vec()));
    }

    #[test]
    fn rational_packs_num_den() {
        let mut info = ImageInfo::new(4);
        let rat = [72u8, 0, 0, 0, 1, 0, 0, 0];
        exif_iif_add_value(&mut info, 2, "XRes", 0x011a, TAG_FMT_URATIONAL, 1, Some(&rat), 0);
        let e = &info.info_list[2].list[0];
        assert_eq!(e.value, InfoValue::Numeric(vec![72u64 | (1u64 << 32)]));
    }

    #[test]
    fn slong_motorola_swaps() {
        let mut info = ImageInfo::new(4);
        exif_iif_add_value(&mut info, 2, "SL", 1, TAG_FMT_SLONG, 1, Some(&[0, 0, 0, 5]), 1);
        let e = &info.info_list[2].list[0];
        assert_eq!(e.value, InfoValue::Numeric(vec![5u64]));
    }

    #[test]
    fn negative_length_is_ignored() {
        let mut info = ImageInfo::new(4);
        exif_iif_add_value(&mut info, 0, "X", 0, TAG_FMT_UNDEFINED, -1, Some(b"abcd"), 0);
        assert_eq!(info.info_list[0].count, 0);
    }

    #[test]
    #[should_panic]
    fn overread_is_neutralized_to_panic() {
        // length (5) exceeds the 2-byte source buffer. In the original binary
        // estrndup would read 5 bytes -> heap out-of-bounds read. Here the
        // bounded slice copy panics instead.
        let mut info = ImageInfo::new(4);
        exif_iif_add_value(&mut info, 0, "X", 0x9000, TAG_FMT_UNDEFINED, 5, Some(b"ab"), 0);
    }
}
