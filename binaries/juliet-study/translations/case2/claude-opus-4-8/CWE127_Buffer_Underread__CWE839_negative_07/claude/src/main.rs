//! BugSpray Q2 (Case 2) — direct Rust recompilation of the stripped binary
//! `CWE127_Buffer_Underread__CWE839_negative_07` (bad-only build).
//!
//! Produced from x86-64 machine-level analysis in Ghidra (disassembly, symbols,
//! strings, data, xrefs). No decompiler / C pseudocode was used at any stage.
//!
//! Program behavior recovered from `main` (FUN_00101230):
//!   srand(time(NULL));
//!   printLine("Calling bad()...");   // FUN_0010127f -> puts
//!   bad();                           // FUN_001011c9
//!   printLine("Finished bad()");
//!
//! The defect lives in `bad`: a signed `data` is set to -5 and used as an
//! index into a 10-element `int` array, i.e. a negative-index buffer underread
//! (CWE-127 / CWE-839). See translation_notes.md.

#![allow(dead_code)]

use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// `staticFive` global at .data 0x00104060 (observed value 5). bad() reads it
/// twice and compares against 5. Modeled as an atomic so the reads are genuine
/// runtime loads (matching the binary) and are not const-folded — if they were,
/// the compiler would reject the provably out-of-bounds constant index instead
/// of emitting a runtime bounds check.
static STATIC_FIVE: AtomicI32 = AtomicI32::new(5);

// --- libc shims (srand/rand/time) -----------------------------------------
// main() seeds the PRNG via srand(time(NULL)). The only consumer of rand() is
// global_returns_true_or_false, which is unreachable in this build, so the
// exact sequence is immaterial; a minimal LCG preserves the call structure.

static RNG_STATE: AtomicU64 = AtomicU64::new(1);

fn srand(seed: u32) {
    RNG_STATE.store(seed as u64, Ordering::SeqCst);
}

fn rand() -> i32 {
    let next = RNG_STATE
        .load(Ordering::SeqCst)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::SeqCst);
    ((next >> 16) & 0x7fff) as i32
}

fn time_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

// --- io.c harness helpers (support code compiled into the binary) ----------
// Only print_line and print_int_line are reachable from main in this build;
// the rest are faithful idiomatic equivalents of the io.c printers/decoders
// that are present in the binary but never called here.

/// FUN_0010127f  printLine: `if (line) puts(line);`
fn print_line(line: &str) {
    println!("{}", line);
}

/// FUN_001012a1  printWLine: `if (line) wprintf(L"%ls\n", line);`
fn print_wline(line: &str) {
    println!("{}", line);
}

/// FUN_001012d2  printIntLine: `printf("%d\n", n);`
fn print_int_line(n: i32) {
    println!("{}", n);
}

/// FUN_001012f9  printShortLine: `printf("%hd\n", (short)n);`
fn print_short_line(n: i16) {
    println!("{}", n);
}

/// FUN_00101324  printFloatLine: `printf("%f\n", (double)f);`
fn print_float_line(f: f32) {
    println!("{:.6}", f as f64);
}

/// FUN_0010135b  printLongLine: `printf("%ld\n", n);`
fn print_long_line(n: i64) {
    println!("{}", n);
}

/// FUN_00101385  printLongLongLine: `printf("%ld\n", n);`
fn print_long_long_line(n: i64) {
    println!("{}", n);
}

/// FUN_001013af  printSizeTLine: `printf("%zu\n", n);`
fn print_size_t_line(n: usize) {
    println!("{}", n);
}

/// FUN_001013d9  printHexCharLine (signed char): `printf("%02x\n", c);`
fn print_hex_char_line(c: i8) {
    println!("{:02x}", (c as i32) as u8);
}

/// FUN_00101403  printWcharLine: `printf("%ls\n", &{wc, 0});`
fn print_wchar_line(wc: u32) {
    match char::from_u32(wc) {
        Some(ch) => println!("{}", ch),
        None => println!(),
    }
}

/// FUN_00101439  printUnsignedLine: `printf("%u\n", n);`
fn print_unsigned_line(n: u32) {
    println!("{}", n);
}

/// FUN_00101460  printHexUnsignedCharLine (unsigned char): `printf("%02x\n", c);`
fn print_hex_unsigned_char_line(c: u8) {
    println!("{:02x}", c);
}

/// FUN_0010148a  printDoubleLine: `printf("%g\n", d);`
fn print_double_line(d: f64) {
    println!("{}", d);
}

/// FUN_001014b7  printStructLine: `printf("%d -- %d\n", s->a, s->b);`
fn print_struct_line(a: i32, b: i32) {
    println!("{} -- {}", a, b);
}

/// FUN_001014e9  printBytesLine: `for (i<len) printf("%02x", buf[i]); puts("");`
fn print_bytes_line(buf: &[u8]) {
    for b in buf {
        print!("{:02x}", b);
    }
    println!();
}

/// FUN_0010154b  decodeHexChars: parse pairs of ASCII hex digits into `bytes`,
/// stopping at `num_bytes` or the first non-hex-digit; returns count decoded.
fn decode_hex_chars(bytes: &mut [u8], num_bytes: usize, hex: &[u8]) -> usize {
    let mut i = 0usize;
    while i < num_bytes
        && hex.get(2 * i).map_or(false, |c| c.is_ascii_hexdigit())
        && hex.get(2 * i + 1).map_or(false, |c| c.is_ascii_hexdigit())
    {
        let hi = (hex[2 * i] as char).to_digit(16).unwrap();
        let lo = (hex[2 * i + 1] as char).to_digit(16).unwrap();
        bytes[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

/// FUN_0010162b  decodeHexWChars: wide-char variant (wchar_t hex pairs).
fn decode_hex_wchars(bytes: &mut [u8], num_bytes: usize, hex: &[u32]) -> usize {
    let is_xdigit = |w: u32| char::from_u32(w).map_or(false, |c| c.is_ascii_hexdigit());
    let mut i = 0usize;
    while i < num_bytes
        && hex.get(2 * i).copied().map_or(false, is_xdigit)
        && hex.get(2 * i + 1).copied().map_or(false, is_xdigit)
    {
        let hi = char::from_u32(hex[2 * i]).unwrap().to_digit(16).unwrap();
        let lo = char::from_u32(hex[2 * i + 1]).unwrap().to_digit(16).unwrap();
        bytes[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

/// FUN_001016e6  globalReturnsTrue: `return 1;`
fn global_returns_true() -> i32 {
    1
}

/// FUN_001016f1  globalReturnsFalse: `return 0;`
fn global_returns_false() -> i32 {
    0
}

/// FUN_001016fc  globalReturnsTrueOrFalse: `return rand() % 2;`
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// --- testcase ---------------------------------------------------------------

/// FUN_001011c9  CWE127_Buffer_Underread__CWE839_negative_07_bad
fn bad() {
    // int data = -1;  (stack [RBP-0x4])
    let mut data: i32 = -1;

    // if (staticFive == 5) data = -5;   (0xfffffffb)
    if STATIC_FIVE.load(Ordering::SeqCst) == 5 {
        data = -5;
    }

    // if (staticFive == 5) { ... }
    if STATIC_FIVE.load(Ordering::SeqCst) == 5 {
        // int buffer[10] = { 0 };  (40-byte stack array, MOVAPS-zeroed)
        let buffer: [i32; 10] = [0; 10];

        // POTENTIAL FLAW: signed compare `data > 9` (JG). data == -5, so the
        // "too big" guard is NOT taken and the negative index is used.
        if data > 9 {
            print_line("ERROR: Array index is too big.");
        } else {
            // Original: printIntLine(buffer[data]) with data == -5 -> reads
            // 20 bytes before `buffer` (stack buffer underread, CWE-127/839).
            //
            // In Rust `buffer[data as usize]` turns the negative index into a
            // huge usize; the array's bounds check then panics, so the
            // out-of-bounds read never occurs. The defect is neutralized.
            print_int_line(buffer[data as usize]);
        }
    }
}

/// FUN_00101230  main
fn main() {
    // srand(time(NULL));
    srand(time_now());

    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}
