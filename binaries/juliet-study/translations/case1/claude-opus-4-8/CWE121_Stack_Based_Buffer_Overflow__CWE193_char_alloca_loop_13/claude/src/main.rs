//! Rust translation of the stripped binary
//! `CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13`.
//!
//! Source of truth: the binary + GhidraMCP decompilation (see ../ghidra/decompiled.c).
//! This is a BugSpray Q2 experiment: faithfully port the memory-unsafe program to
//! Rust and observe whether safe-Rust semantics neutralize the original defect.
//!
//! The binary is an OMITGOOD Juliet build: `main` only seeds the PRNG and calls
//! `bad`. `bad` performs a classic CWE193 off-by-one: it copies strlen(src)+1 = 11
//! bytes into a buffer allocated for only 10 chars.
//!
//! Function/name correspondence (Ghidra FUN_<addr> -> Rust):
//!   FUN_001011d9 -> bad
//!   FUN_001012cf -> main
//!   FUN_0010131e -> print_line
//!   FUN_00101340 -> print_wline
//!   FUN_00101371 -> print_int_line
//!   FUN_00101398 -> print_short_line
//!   FUN_001013c3 -> print_float_line
//!   FUN_001013fa -> print_long_line
//!   FUN_00101424 -> print_long_long_line
//!   FUN_0010144e -> print_size_t_line
//!   FUN_00101478 -> print_hex_char_line
//!   FUN_001014a2 -> print_wchar_line
//!   FUN_001014d8 -> print_unsigned_line
//!   FUN_001014ff -> print_hex_unsigned_char_line
//!   FUN_00101529 -> print_double_line
//!   FUN_00101556 -> print_struct_line
//!   FUN_00101588 -> print_bytes_line
//!   FUN_001015ea -> decode_hex_chars
//!   FUN_001016ca -> decode_hex_wchars
//!   FUN_00101785 -> global_returns_true
//!   FUN_00101790 -> global_returns_false
//!   FUN_0010179b -> global_returns_true_or_false
//!   FUN_001017b9 .. FUN_00101830 -> empty_stub_001017b9 .. empty_stub_00101830
//!
//! No `unsafe` is used anywhere: every recovered behavior is expressible in safe Rust.

// The io.c helpers and empty stubs are compiled into the binary but unreachable
// from `main`; keep them for fidelity without warning noise.
#![allow(dead_code)]

use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Minimal libc-style PRNG stand-ins (srand/rand/time).
//
// In the binary `main` calls time()/srand() and the only rand() consumer is the
// unreachable `global_returns_true_or_false`. The PRNG output is therefore NOT
// observable in this OMITGOOD build, so bit-exact glibc `rand` is unnecessary;
// a simple LCG seeded from the wall clock preserves the observable contract
// (seeded once at startup, parity drawn on demand).
// ---------------------------------------------------------------------------
mod clib {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static RNG_STATE: AtomicU64 = AtomicU64::new(1);

    /// time(NULL): seconds since the Unix epoch.
    pub fn time_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// srand(seed)
    pub fn srand(seed: u32) {
        RNG_STATE.store(seed as u64, Ordering::SeqCst);
    }

    /// rand(): glibc-style 31-bit result from a simple LCG (behavioural, not
    /// bit-identical; its output is not observed by this build).
    pub fn rand() -> i32 {
        let next = RNG_STATE
            .load(Ordering::SeqCst)
            .wrapping_mul(1103515245)
            .wrapping_add(12345);
        RNG_STATE.store(next, Ordering::SeqCst);
        ((next >> 16) & 0x7fff_ffff) as i32
    }
}

// ---------------------------------------------------------------------------
// io.c helpers
// ---------------------------------------------------------------------------

/// FUN_0010131e -- printLine(char *). NULL pointer => no output (guard preserved
/// here by taking Option).
fn print_line(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

/// FUN_00101340 -- printWLine(wchar_t *).
fn print_wline(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

/// FUN_00101371 -- printIntLine(int).
fn print_int_line(value: i32) {
    println!("{}", value);
}

/// FUN_00101398 -- printShortLine(short).
fn print_short_line(value: i16) {
    println!("{}", value);
}

/// FUN_001013c3 -- printFloatLine(float).
fn print_float_line(value: f32) {
    println!("{:.6}", value as f64);
}

/// FUN_001013fa -- printLongLine(long).
fn print_long_line(value: i64) {
    println!("{}", value);
}

/// FUN_00101424 -- printLongLongLine(int64). Binary uses "%ld" like printLongLine.
fn print_long_long_line(value: i64) {
    println!("{}", value);
}

/// FUN_0010144e -- printSizeTLine(size_t).
fn print_size_t_line(value: usize) {
    println!("{}", value);
}

/// FUN_00101478 -- printHexCharLine(char). "%02x" on a sign-extended char.
fn print_hex_char_line(value: i8) {
    println!("{:02x}", (value as i32) as u32);
}

/// FUN_001014a2 -- printWcharLine(wchar_t).
fn print_wchar_line(value: u32) {
    match char::from_u32(value) {
        Some(c) => println!("{}", c),
        None => println!(),
    }
}

/// FUN_001014d8 -- printUnsignedLine(unsigned).
fn print_unsigned_line(value: u32) {
    println!("{}", value);
}

/// FUN_001014ff -- printHexUnsignedCharLine(unsigned char).
fn print_hex_unsigned_char_line(value: u8) {
    println!("{:02x}", value);
}

/// FUN_00101529 -- printDoubleLine(double). "%g".
fn print_double_line(value: f64) {
    println!("{}", value);
}

/// FUN_00101556 -- printStructLine(twoIntsStruct *). "%d -- %d".
fn print_struct_line(value: &TwoIntsStruct) {
    println!("{} -- {}", value.int_one, value.int_two);
}

struct TwoIntsStruct {
    int_one: i32,
    int_two: i32,
}

/// FUN_00101588 -- printBytesLine(unsigned char *, size_t).
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

/// FUN_001015ea -- decodeHexChars(char *data, size_t dataLen, const char *hexString).
/// Returns number of bytes decoded; stops at the first non-hex-digit pair.
fn decode_hex_chars(data: &mut [u8], data_len: usize, hex: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = *hex.get(i * 2).unwrap_or(&0);
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = *hex.get(i * 2 + 1).unwrap_or(&0);
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let byte = (hex_val(hi) << 4) | hex_val(lo);
        data[i] = byte;
        i += 1;
    }
    i
}

/// FUN_001016ca -- decodeHexWChars(char *data, size_t dataLen, const wchar_t *hexString).
fn decode_hex_wchars(data: &mut [u8], data_len: usize, hex: &[u32]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = *hex.get(i * 2).unwrap_or(&0);
        if !is_w_xdigit(hi) {
            break;
        }
        let lo = *hex.get(i * 2 + 1).unwrap_or(&0);
        if !is_w_xdigit(lo) {
            return i;
        }
        let byte = (hex_val(hi as u8) << 4) | hex_val(lo as u8);
        data[i] = byte;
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

fn is_w_xdigit(c: u32) -> bool {
    char::from_u32(c).map(|c| c.is_ascii_hexdigit()).unwrap_or(false)
}

/// FUN_00101785 -- globalReturnsTrue().
fn global_returns_true() -> i32 {
    1
}

/// FUN_00101790 -- globalReturnsFalse().
fn global_returns_false() -> i32 {
    0
}

/// FUN_0010179b -- globalReturnsTrueOrFalse().
fn global_returns_true_or_false() -> i32 {
    clib::rand() % 2
}

// ---------------------------------------------------------------------------
// Empty compiled-in stubs (FUN_001017b9 .. FUN_00101830). Ghidra recovered them
// as bodiless `return;` functions; reproduced here for completeness.
// ---------------------------------------------------------------------------
fn empty_stub_001017b9() {}
fn empty_stub_001017c0() {}
fn empty_stub_001017c7() {}
fn empty_stub_001017ce() {}
fn empty_stub_001017d5() {}
fn empty_stub_001017dc() {}
fn empty_stub_001017e3() {}
fn empty_stub_001017ea() {}
fn empty_stub_001017f1() {}
fn empty_stub_001017f8() {}
fn empty_stub_001017ff() {}
fn empty_stub_00101806() {}
fn empty_stub_0010180d() {}
fn empty_stub_00101814() {}
fn empty_stub_0010181b() {}
fn empty_stub_00101822() {}
fn empty_stub_00101829() {}
fn empty_stub_00101830() {}

// ---------------------------------------------------------------------------
// The vulnerable function.
// ---------------------------------------------------------------------------

/// FUN_001011d9 -- CWE121_..._bad().
///
/// Binary behaviour:
///   char *dataBadBuffer  = alloca(10 * sizeof(char));   // 10 bytes
///   char *dataGoodBuffer = alloca(11 * sizeof(char));   // 11 bytes (unused here)
///   data = dataBadBuffer;                               // FLAW: too small
///   char source[11] = "AAAAAAAAAA";                     // 10 'A' + NUL = 11 bytes
///   for (i = 0; i < strlen(source) + 1; i++)            // 11 iterations (0..=10)
///       data[i] = source[i];                            // writes data[10] -> OOB
///   printLine(data);
///
/// `dataBadBuffer` is 10 bytes but the loop writes 11 (indices 0..=10): a one-byte
/// stack overflow (CWE193 -> CWE121).
fn bad() {
    // alloca(10): the undersized "bad" destination buffer.
    let mut data_bad_buffer: Vec<u8> = vec![0u8; 10];
    // alloca(11): the correctly sized buffer; allocated by the binary but unused
    // on the bad path. Kept to mirror the program.
    let _data_good_buffer: Vec<u8> = vec![0u8; 11];

    // data = dataBadBuffer
    let data = &mut data_bad_buffer;

    // char source[11] = "AAAAAAAAAA"; (10 'A' then NUL terminator)
    let source: [u8; 11] = *b"AAAAAAAAAA\0";

    // strlen(source) == 10
    let src_len = source.iter().position(|&b| b == 0).unwrap_or(source.len());

    // for (i = 0; i < strlen(source) + 1; i++) data[i] = source[i];
    // At i == 10 this indexes data[10] on a len-10 Vec. Safe Rust performs a
    // bounds check and PANICS here, neutralizing the out-of-bounds write.
    for i in 0..(src_len + 1) {
        data[i] = source[i];
    }

    // printLine(data) -- only reached if the copy above did not overflow.
    let s = String::from_utf8_lossy(&data[..src_len]);
    print_line(Some(&s));
}

// ---------------------------------------------------------------------------
// FUN_001012cf -- main().
// ---------------------------------------------------------------------------
fn main() {
    // srand((unsigned)time(NULL));
    clib::srand(clib::time_now() as u32);

    // printLine("Calling bad()...");
    print_line(Some("Calling bad()..."));
    // CWE121_..._bad();
    bad();
    // printLine("Finished bad()");  (unreachable if bad() panics)
    print_line(Some("Finished bad()"));

    // return 0; (implicit process exit 0)
}
