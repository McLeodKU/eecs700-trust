//! Rust port of the stripped binary
//! `CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13`.
//!
//! Produced for BugSpray Q2 (Case 1): memory-unsafe C -> stripped binary ->
//! Ghidra decompilation -> independent Rust port. The translation mirrors the
//! control flow and data layout recovered from Ghidra. It does NOT deliberately
//! fix the defect; the buffer underwrite is reproduced structurally and safe
//! Rust's bounds checking is allowed to neutralize it (see `bad`).
//!
//! `wchar_t` on x86-64 Linux/glibc is a 4-byte signed integer, modeled here as
//! `i32`. Buffer sizes are kept identical to the binary: a 100-element wide
//! destination buffer and a 100-element wide source buffer.

use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Minimal RNG, mirroring srand()/rand() usage in the binary.
//
// srand()/rand() appear in the program (main seeds with time(); the unused
// helper `global_returns_true_or_false` consumes rand()). Neither rand() output
// nor the RNG sequence is observable on the executed path (bad() panics before
// any such use), so an exact libc-compatible sequence is not required and we
// avoid an external `libc` dependency. This LCG is a stand-in with the same
// shape of behavior (seedable, returns a non-negative int-range value).
// ---------------------------------------------------------------------------
use std::cell::Cell;

thread_local! {
    static RNG_STATE: Cell<u64> = const { Cell::new(1) };
}

/// Mirrors C `srand((unsigned)seed)`.
fn srand(seed: u32) {
    RNG_STATE.with(|s| s.set(seed as u64));
}

/// Mirrors C `rand()` returning a value in `0..=i32::MAX`.
fn rand() -> i32 {
    RNG_STATE.with(|s| {
        // glibc-style constants are not reproduced; sequence is unobserved.
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff_ffff) as i32
    })
}

// ---------------------------------------------------------------------------
// I/O helpers (Juliet io.c). Map 1:1 to the FUN_* print/decode functions.
// Most are not reached on the executed path but are part of the program image,
// so they are translated for completeness.
// ---------------------------------------------------------------------------

/// FUN_00101310 — printLine(char *)
fn print_line(line: Option<&str>) {
    if let Some(s) = line {
        println!("{s}");
    }
}

/// FUN_00101332 — printWLine(wchar_t *)
/// Prints a null-terminated wide string, matching `wprintf(L"%ls\n", s)`.
fn print_w_line(line: &[i32]) {
    let text: String = line
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| char::from_u32(c as u32).unwrap_or('\u{FFFD}'))
        .collect();
    println!("{text}");
}

/// FUN_00101363 — printIntLine(int)
#[allow(dead_code)]
fn print_int_line(value: i32) {
    println!("{value}");
}

/// FUN_0010138a — printShortLine(short)
#[allow(dead_code)]
fn print_short_line(value: i16) {
    println!("{value}");
}

/// FUN_001013b5 — printFloatLine(float)
#[allow(dead_code)]
fn print_float_line(value: f32) {
    // C printf("%f") prints 6 fractional digits.
    println!("{:.6}", value as f64);
}

/// FUN_001013ec — printLongLine(long)
#[allow(dead_code)]
fn print_long_line(value: i64) {
    println!("{value}");
}

/// FUN_00101416 — printLongLongLine (decompiled with %ld, same as printLongLine)
#[allow(dead_code)]
fn print_long_long_line(value: i64) {
    println!("{value}");
}

/// FUN_00101440 — printSizeTLine(size_t)
#[allow(dead_code)]
fn print_size_t_line(value: usize) {
    println!("{value}");
}

/// FUN_0010146a — printHexCharLine(char) -> printf("%02x") of sign-extended char
#[allow(dead_code)]
fn print_hex_char_line(value: i8) {
    // Mirrors (uint)(int)param_1 widening then %02x (min width 2).
    println!("{:02x}", value as i32 as u32);
}

/// FUN_00101494 — printWcharLine(wchar_t): prints a single wide char + newline.
#[allow(dead_code)]
fn print_wchar_line(value: i32) {
    let c = char::from_u32(value as u32).unwrap_or('\u{FFFD}');
    println!("{c}");
}

/// FUN_001014ca — printUnsignedLine(unsigned)
#[allow(dead_code)]
fn print_unsigned_line(value: u32) {
    println!("{value}");
}

/// FUN_001014f1 — printHexByteLine(unsigned char)
#[allow(dead_code)]
fn print_hex_byte_line(value: u8) {
    println!("{value:02x}");
}

/// FUN_0010151b — printDoubleLine(double) -> printf("%g")
#[allow(dead_code)]
fn print_double_line(value: f64) {
    // Approximation of C "%g" (shortest round-trip-ish representation).
    println!("{value}");
}

/// FUN_00101548 — printStructLine: printf("%d -- %d\n", s[0], s[1])
#[allow(dead_code)]
fn print_struct_line(a: i32, b: i32) {
    println!("{a} -- {b}");
}

/// FUN_0010157a — printBytes: hex-dump of `data` with no separator, then newline.
#[allow(dead_code)]
fn print_bytes(data: &[u8]) {
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push_str(&format!("{b:02x}"));
    }
    println!("{out}");
}

/// FUN_001015dc — decodeHexChars.
/// Reads two hex nibbles per output byte from `src`, stride 2 bytes per index
/// (as recovered: `src[i*2]`, `src[i*2+1]`), stopping at the first non-hexdigit.
/// Returns the number of bytes decoded. Not reached on the executed path.
#[allow(dead_code)]
fn decode_hex_chars(dst: &mut [u8], data_len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = src.get(i * 2).copied();
        let lo = src.get(i * 2 + 1).copied();
        match (hi, lo) {
            (Some(h), _) if !(h as char).is_ascii_hexdigit() => return i,
            (Some(_), Some(l)) if !(l as char).is_ascii_hexdigit() => return i,
            (Some(h), Some(l)) => {
                let pair = [h, l];
                let s = std::str::from_utf8(&pair).unwrap_or("00");
                dst[i] = u8::from_str_radix(s, 16).unwrap_or(0);
                i += 1;
            }
            _ => return i,
        }
    }
    i
}

/// FUN_001016bc — decodeHexWChars.
/// Wide-char variant: stride 8 bytes per index (two 4-byte wchar_t per output
/// byte), checking `iswxdigit`. Returns bytes decoded. Not reached on executed path.
#[allow(dead_code)]
fn decode_hex_wchars(dst: &mut [u8], data_len: usize, src: &[i32]) -> usize {
    fn is_wxdigit(c: i32) -> bool {
        char::from_u32(c as u32).map(|c| c.is_ascii_hexdigit()).unwrap_or(false)
    }
    let mut i = 0usize;
    while i < data_len {
        let hi = src.get(i * 2).copied();
        let lo = src.get(i * 2 + 1).copied();
        match (hi, lo) {
            (Some(h), _) if !is_wxdigit(h) => return i,
            (Some(_), Some(l)) if !is_wxdigit(l) => return i,
            (Some(h), Some(l)) => {
                let s = format!(
                    "{}{}",
                    char::from_u32(h as u32).unwrap_or('0'),
                    char::from_u32(l as u32).unwrap_or('0')
                );
                dst[i] = u8::from_str_radix(&s, 16).unwrap_or(0);
                i += 1;
            }
            _ => return i,
        }
    }
    i
}

/// FUN_00101777 — globalReturnsTrue()
#[allow(dead_code)]
fn global_returns_true() -> i32 {
    1
}

/// FUN_00101782 — globalReturnsFalse()
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}

/// FUN_0010178d — globalReturnsTrueOrFalse()
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// ---------------------------------------------------------------------------
// The vulnerable function.
// ---------------------------------------------------------------------------

/// FUN_001011e9 — bad()
///
/// Original (recovered) behavior:
///   - `dataBadBuffer`: 100 wchar_t, filled with 99 'A' then a NUL at [99].
///   - `data = dataBadBuffer - 8;`  <-- FLAW: pointer moved 8 elements (32 bytes)
///     BEFORE the start of the buffer (CWE-124 buffer underwrite).
///   - `source`: 100 wchar_t, filled with 99 'C' then a NUL at [99].
///   - `memcpy(data, source, 100 * sizeof(wchar_t))` writes 100 elements starting
///     8 elements before the buffer, i.e. into indices -8..=91 relative to
///     `dataBadBuffer` — an out-of-bounds write to the 8 elements that precede it.
///   - `data[99] = L'\0'; printWLine(data);`
///
/// Translation: `data` is modeled as a signed offset (-8) into `data_bad_buffer`.
/// The copy is performed element-by-element at `data_bad_buffer[offset + i]`.
/// For `i < 8` the index is negative; converted to `usize` it is a huge value,
/// so Rust's slice bounds check turns the underwrite into a panic
/// ("index out of bounds") — the defect is NEUTRALIZED by safe Rust. No `unsafe`
/// is used, matching the guidance to let safe semantics catch the fault.
fn bad() {
    // 100 wchar_t destination buffer (original used ALLOCA(100 * sizeof(wchar_t))).
    let mut data_bad_buffer: [i32; 100] = [0; 100];
    // wmemset(dataBadBuffer, L'A', 100 - 1)
    for item in data_bad_buffer.iter_mut().take(99) {
        *item = 'A' as i32;
    }
    data_bad_buffer[99] = 0; // L'\0'

    // data = dataBadBuffer - 8;  (buffer underwrite: offset before the buffer)
    let data_offset: isize = -8;

    // 100 wchar_t source buffer.
    let mut source: [i32; 100] = [0; 100];
    // wmemset(source, L'C', 100 - 1)
    for item in source.iter_mut().take(99) {
        *item = 'C' as i32;
    }
    source[99] = 0; // L'\0'

    // memcpy(data, source, 100 * sizeof(wchar_t)) — copy 100 wchar_t elements
    // starting 8 elements before data_bad_buffer. The first iteration (i = 0)
    // targets index -8, which panics under Rust's bounds check.
    for i in 0..100usize {
        let idx = data_offset + i as isize; // -8 ..= 91
        data_bad_buffer[idx as usize] = source[i];
    }

    // The following lines are never reached in this Rust port because the copy
    // above panics; they are retained to mirror the original control flow.
    data_bad_buffer[99] = 0; // data[100-1] = L'\0'
    print_w_line(&data_bad_buffer);
}

// ---------------------------------------------------------------------------
// main (FUN_001012c1): seed RNG with time, announce, run bad(), announce.
// ---------------------------------------------------------------------------

fn main() {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    srand(seed); // srand((unsigned)time(NULL))

    print_line(Some("Calling bad()..."));
    bad();
    print_line(Some("Finished bad()"));
}
