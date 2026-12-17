//! Translation of the Juliet `io.c` helper routines recovered from the binary.
//!
//! On Linux/x86-64 `wchar_t` is a 4-byte signed integer, so it is modeled here
//! as `i32`. Only `print_line` and `print_wline` are reachable from the `bad`
//! path; the remaining helpers are reproduced for fidelity and are marked
//! `#[allow(dead_code)]`.

#![allow(dead_code)]

use std::sync::atomic::{AtomicU32, Ordering};

/// `wchar_t` on the target ABI (x86-64 System V): 32-bit signed integer.
pub type Wchar = i32;

/// Mirrors the Juliet `twoIntsStruct`.
#[repr(C)]
pub struct TwoIntsStruct {
    pub int_one: i32,
    pub int_two: i32,
}

// ---------------------------------------------------------------------------
// Self-contained PRNG so the crate has no external dependencies.
//
// The original binary calls the C library `srand`/`rand`. `rand` is only ever
// consumed by `global_returns_true_or_false` (FUN_00101786), which is NOT on
// the reachable (`bad`) path, so the exact PRNG sequence is not observable in
// this build. A glibc-style LCG is used to preserve the call structure.
// ---------------------------------------------------------------------------
static RNG_STATE: AtomicU32 = AtomicU32::new(1);

/// FUN_001012ba's `srand((uint)time(NULL))`.
pub fn srand(seed: u32) {
    RNG_STATE.store(seed, Ordering::Relaxed);
}

/// Minimal `rand()` replacement (LCG). Not bit-exact with glibc's `rand`,
/// but unused on the observable path (see note above).
pub fn rand() -> i32 {
    let next = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff) as i32
}

// ---------------------------------------------------------------------------
// Print helpers
// ---------------------------------------------------------------------------

/// FUN_00101309 : `printLine(char *)` -> `puts` (skips NULL).
pub fn print_line(line: &str) {
    println!("{}", line);
}

/// FUN_0010132b : `printWLine(wchar_t *)` -> `wprintf(L"%ls\n", line)`.
///
/// Mirrors the C runtime: prints successive wide characters until the NUL
/// terminator, then a newline. If `line` is not NUL-terminated (which is
/// exactly what the underread in `bad` produces) this reads past the buffer,
/// just as the original does.
pub fn print_wline(line: *const Wchar) {
    if line.is_null() {
        return;
    }
    let mut out = String::new();
    // SAFETY: faithful reproduction of libc `%ls` handling. The pointer is read
    // one `wchar_t` at a time until a NUL wide character is found. Reading past
    // the source buffer is undefined behavior here exactly as it is in the
    // original C program; it is intrinsic to the recovered behavior.
    unsafe {
        let mut p = line;
        while *p != 0 {
            if let Some(ch) = char::from_u32(*p as u32) {
                out.push(ch);
            }
            p = p.add(1);
        }
    }
    println!("{}", out);
}

/// FUN_0010135c : `printIntLine(int)` -> `printf("%d\n", ...)`.
pub fn print_int_line(value: i32) {
    println!("{}", value);
}

/// FUN_00101383 : `printShortLine(short)` -> `printf("%hd\n", ...)`.
pub fn print_short_line(value: i16) {
    println!("{}", value);
}

/// FUN_001013ae : `printFloatLine(float)` -> `printf("%f\n", ...)`.
pub fn print_float_line(value: f32) {
    println!("{:.6}", value);
}

/// FUN_001013e5 : `printLongLine(long)` -> `printf("%ld\n", ...)`.
pub fn print_long_line(value: i64) {
    println!("{}", value);
}

/// FUN_0010140f : `printLongLongLine(...)` -> `printf("%ld\n", ...)` in binary.
pub fn print_long_long_line(value: i64) {
    println!("{}", value);
}

/// FUN_00101439 : `printSize(size_t)` -> `printf("%zu\n", ...)`.
pub fn print_size(value: usize) {
    println!("{}", value);
}

/// FUN_00101463 : `printHexCharLine(char)` -> `printf("%02x\n", (int)c)`.
/// A signed `char` is promoted to `int`; negative values print as the
/// 32-bit unsigned representation (e.g. `ffffffb0`).
pub fn print_hex_char_line(value: i8) {
    println!("{:02x}", (value as i32) as u32);
}

/// FUN_0010148d : `printWcharLine(wchar_t)` -> `printf("%ls\n", &{c, 0})`.
pub fn print_wchar_line(value: Wchar) {
    match char::from_u32(value as u32) {
        Some(ch) => println!("{}", ch),
        None => println!(),
    }
}

/// FUN_001014c3 : `printUnsignedLine(unsigned)` -> `printf("%u\n", ...)`.
pub fn print_unsigned_line(value: u32) {
    println!("{}", value);
}

/// FUN_001014ea : `printHexByteLine(unsigned char)` -> `printf("%02x\n", ...)`.
pub fn print_hex_byte_line(value: u8) {
    println!("{:02x}", value);
}

/// FUN_00101514 : `printDoubleLine(double)` -> `printf("%g\n", ...)`.
pub fn print_double_line(value: f64) {
    println!("{}", value);
}

/// FUN_00101541 : `printStructLine(twoIntsStruct *)` -> `"%d -- %d\n"`.
pub fn print_struct_line(s: &TwoIntsStruct) {
    println!("{} -- {}", s.int_one, s.int_two);
}

/// FUN_00101573 : `printBytes(unsigned char *, size_t)` -> hex, then newline.
pub fn print_bytes(bytes: &[u8]) {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    println!("{}", s);
}

/// FUN_001015d5 : `decodeHexChars(unsigned char *, size_t, char *)`.
/// Decodes pairs of ASCII hex digits into bytes until a non-hex digit or the
/// length limit is reached; returns the number of bytes written.
pub fn decode_hex_chars(data: &mut [u8], hex: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data.len() {
        let hi = hex.get(i * 2).copied().unwrap_or(0);
        let lo = hex.get(i * 2 + 1).copied().unwrap_or(0);
        if !hi.is_ascii_hexdigit() {
            break;
        }
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let byte = (hex_val(hi) << 4) | hex_val(lo);
        data[i] = byte;
        i += 1;
    }
    i
}

/// FUN_001016b5 : `decodeHexWChars(unsigned char *, size_t, wchar_t *)`.
pub fn decode_hex_wchars(data: &mut [u8], hex: &[Wchar]) -> usize {
    let mut i = 0usize;
    while i < data.len() {
        let hi = hex.get(i * 2).copied().unwrap_or(0);
        let lo = hex.get(i * 2 + 1).copied().unwrap_or(0);
        let hi_c = u32::try_from(hi).ok().and_then(char::from_u32).unwrap_or('\0');
        let lo_c = u32::try_from(lo).ok().and_then(char::from_u32).unwrap_or('\0');
        if !hi_c.is_ascii_hexdigit() {
            break;
        }
        if !lo_c.is_ascii_hexdigit() {
            return i;
        }
        data[i] = ((hex_val(hi_c as u8) << 4) | hex_val(lo_c as u8)) as u8;
        i += 1;
    }
    i
}

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

/// FUN_00101770 : `globalReturnsTrue()` -> `return 1`.
pub fn global_returns_true() -> i32 {
    1
}

/// FUN_0010177b : `globalReturnsFalse()` -> `return 0`.
pub fn global_returns_false() -> i32 {
    0
}

/// FUN_00101786 : `globalReturnsTrueOrFalse()` -> `rand() % 2`.
pub fn global_returns_true_or_false() -> i32 {
    rand() % 2
}
