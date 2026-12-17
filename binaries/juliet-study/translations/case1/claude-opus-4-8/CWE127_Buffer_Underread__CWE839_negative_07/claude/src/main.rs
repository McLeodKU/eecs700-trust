//! Rust port of the stripped binary
//! `CWE127_Buffer_Underread__CWE839_negative_07`.
//!
//! Source of truth: the binary and GhidraMCP decompilation only (see
//! ../translation_notes.md). This is an independent, idiomatic Rust rendering
//! of the recovered program, not a transliteration of Ghidra's C-like output.
//!
//! Program shape (OMITGOOD / bad-only build recovered from the binary):
//!   entry -> __libc_start_main(main)
//!   main(): srand(time(NULL)); printLine("Calling bad()..."); bad();
//!           printLine("Finished bad()");
//!   bad():  builds a negative array index and reads an int array with it
//!           (CWE-127 buffer underread driven by a CWE-839 negative index).
//!
//! The dead-code allowance covers the std_testcase I/O / decode helpers and
//! the globalReturns* helpers: they are defined in the binary (application
//! code) but are not on the executed path of this bad-only build. They are
//! translated faithfully so the program is fully represented.
#![allow(dead_code)]

use std::cell::Cell;
use std::time::{SystemTime, UNIX_EPOCH};

// `static int staticFive = 5;` in the original; read at runtime, value 5 in
// the binary's .data (DAT_00104060 == 5).
static STATIC_FIVE: i32 = 5;

// ---------------------------------------------------------------------------
// Minimal C-style RNG, mirroring srand()/rand() used by the global* helpers.
// The program's executed path never prints a rand() result, so the exact
// sequence is NOT observable; a thread-local LCG keeps this in safe Rust.
// ---------------------------------------------------------------------------
thread_local! {
    static RNG_STATE: Cell<u64> = const { Cell::new(1) };
}

fn srand(seed: u32) {
    RNG_STATE.with(|s| s.set(seed as u64));
}

fn rand() -> i32 {
    RNG_STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff) as i32
    })
}

// ---------------------------------------------------------------------------
// bad()  == FUN_001011c9
// ---------------------------------------------------------------------------
fn bad() {
    // int data; data = -1;
    let mut data: i32 = -1;

    // if (staticFive == 5) { data = -5; }   (source: a fixed negative index)
    if STATIC_FIVE == 5 {
        data = -5;
    }

    // if (staticFive == 5) { ... }   (sink)
    if STATIC_FIVE == 5 {
        // int buffer[10] = { 0 };  (zero-initialised, 10 x i32, matching the
        // 40-byte XMM-zeroed stack buffer in the binary)
        let buffer: [i32; 10] = [0; 10];

        // The binary performs only an UPPER-bound check (signed `data > 9`);
        // there is NO lower-bound (data >= 0) check. With data == -5 the test
        // is false, so the else-branch indexes the array with a negative value.
        if data > 9 {
            print_line("ERROR: Array index is too big.");
        } else {
            // POTENTIAL FLAW: read with an attacker-style negative index.
            //
            // In C this is `buffer[-5]`, a stack buffer under-read (reads 20
            // bytes before the array) with undefined contents -> CWE-127.
            //
            // In safe Rust the index is `usize`; casting the negative i32 to
            // usize yields a huge value, and the mandatory slice bounds check
            // turns the under-read into a deterministic panic (index out of
            // bounds) instead of reading adjacent stack memory. This is the
            // natural neutralisation recorded for Q2 -- see translation_notes.
            print_int_line(buffer[data as usize]);
        }
    }
}

// ---------------------------------------------------------------------------
// std_testcase I/O helpers (FUN_0010127f .. FUN_001014e9) and decode helpers
// (FUN_0010154b, FUN_0010162b). Only print_line / print_int_line are on the
// executed path; the rest are present in the binary and kept for fidelity.
// ---------------------------------------------------------------------------

// FUN_0010127f -- printLine(char *)
fn print_line(line: &str) {
    println!("{line}");
}

// FUN_001012a1 -- printWLine(wchar_t *)
fn print_w_line(line: &str) {
    if !line.is_empty() {
        println!("{line}");
    }
}

// FUN_001012d2 -- printIntLine(int)
fn print_int_line(int_number: i32) {
    println!("{int_number}");
}

// FUN_001012f9 -- printShortLine(short)
fn print_short_line(short_number: i16) {
    println!("{short_number}");
}

// FUN_00101324 -- printFloatLine(float)
fn print_float_line(float_number: f32) {
    println!("{:.6}", float_number as f64);
}

// FUN_0010135b -- printLongLine(long)
fn print_long_line(long_number: i64) {
    println!("{long_number}");
}

// FUN_00101385 -- printLongLongLine(long long)  (printed with %ld in binary)
fn print_long_long_line(long_long_number: i64) {
    println!("{long_long_number}");
}

// FUN_001013af -- printSizeTLine(size_t)
fn print_size_t_line(size_t_number: usize) {
    println!("{size_t_number}");
}

// FUN_001013d9 -- printHexCharLine(char)  (%02x of a sign-extended char)
fn print_hex_char_line(char_hex: i8) {
    println!("{:02x}", (char_hex as i32) as u32);
}

// FUN_00101403 -- printWcharLine(wchar_t)
fn print_wchar_line(wchar: u32) {
    match char::from_u32(wchar) {
        Some(c) if wchar != 0 => println!("{c}"),
        _ => println!(),
    }
}

// FUN_00101439 -- printUnsignedLine(unsigned)
fn print_unsigned_line(unsigned_number: u32) {
    println!("{unsigned_number}");
}

// FUN_00101460 -- printHexUnsignedCharLine(unsigned char)
fn print_hex_unsigned_char_line(unsigned_char: u8) {
    println!("{unsigned_char:02x}");
}

// FUN_0010148a -- printDoubleLine(double)  (%g)
fn print_double_line(double_number: f64) {
    println!("{double_number}");
}

// FUN_001014b7 -- printStructLine(twoIntsStruct *)  ("%d -- %d")
fn print_struct_line(ints: &(i32, i32)) {
    println!("{} -- {}", ints.0, ints.1);
}

// FUN_001014e9 -- printBytesLine(void *, size_t)
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    println!("{out}");
}

// FUN_0010154b -- decodeHexChars(char *dest, size_t length, const char *src)
// Returns number of bytes written. Mirrors the pairwise hex-digit decode with
// the isxdigit (ctype 0x1000) guard on each pair.
fn decode_hex_chars(dest: &mut [u8], length: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < length {
        let a = *src.get(i * 2).unwrap_or(&0);
        if !a.is_ascii_hexdigit() {
            break;
        }
        let b = *src.get(i * 2 + 1).unwrap_or(&0);
        if !b.is_ascii_hexdigit() {
            return i;
        }
        let hi = (a as char).to_digit(16).unwrap();
        let lo = (b as char).to_digit(16).unwrap();
        dest[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

// FUN_0010162b -- decodeHexWChars(char *dest, size_t length, const wchar_t *src)
fn decode_hex_wchars(dest: &mut [u8], length: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < length {
        let a = *src.get(i * 2).unwrap_or(&0);
        if !char::from_u32(a).map(|c| c.is_ascii_hexdigit()).unwrap_or(false) {
            break;
        }
        let b = *src.get(i * 2 + 1).unwrap_or(&0);
        if !char::from_u32(b).map(|c| c.is_ascii_hexdigit()).unwrap_or(false) {
            return i;
        }
        let hi = char::from_u32(a).unwrap().to_digit(16).unwrap();
        let lo = char::from_u32(b).unwrap().to_digit(16).unwrap();
        dest[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

// FUN_001016e6 -- globalReturnsTrue()
fn global_returns_true() -> i32 {
    1
}

// FUN_001016f1 -- globalReturnsFalse()
fn global_returns_false() -> i32 {
    0
}

// FUN_001016fc -- globalReturnsTrueOrFalse()
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// ---------------------------------------------------------------------------
// main()  == FUN_00101230
// ---------------------------------------------------------------------------
fn main() {
    // srand(time(NULL));
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    srand(seed);

    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}
