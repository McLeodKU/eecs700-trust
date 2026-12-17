//! Rust port of the stripped binary `CWE126_Buffer_Overread__malloc_char_memcpy_31`.
//!
//! Source of truth: GhidraMCP decompilation (see ../../ghidra/decompiled.c) plus the
//! binary itself. The program is a Juliet-style, "bad only" build: `main` seeds the RNG,
//! announces the sink, runs `bad()`, then announces completion.
//!
//! The memory-safety defect (CWE-126 buffer over-read) lives in `bad()`
//! (Ghidra `FUN_00101329`): a 99-byte `memcpy` reads from a 50-byte source
//! allocation. See translation_notes.md for how safe Rust changes the outcome.
//!
//! Dead helpers (the std_testcase io.c family and empty stubs) are compiled into the
//! binary but never reached from `main`; they are translated for completeness.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// libc-style PRNG shim.
//
// `main` calls srand(time(NULL)); the only consumer of rand() is
// global_returns_true_or_false (FUN_00101904), which is NOT on the reachable
// path from `main`. glibc's actual PRNG is not reproduced because its output is
// never observed; a simple LCG preserves the call structure faithfully.
// ---------------------------------------------------------------------------
static RAND_STATE: AtomicU64 = AtomicU64::new(1);

fn srand(seed: u32) {
    RAND_STATE.store(seed as u64, Ordering::Relaxed);
}

fn rand() -> i32 {
    let next = RAND_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RAND_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff_ffff) as i32
}

/// C `strlen` over a byte buffer: length up to the first NUL (or full length).
fn c_strlen(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

// ---------------------------------------------------------------------------
// Core testcase logic
// ---------------------------------------------------------------------------

/// `bad()` — Ghidra `FUN_00101329`. The CWE-126 sink.
///
/// Faithful translation of the decompiled data flow:
///   data = malloc(50); memset(data,'A',49); data[49] = 0;   // 50-byte heap string
///   char dest[100]; memset(dest,'C',99); dest[99] = 0;      // 100-byte stack string
///   memcpy(dest, data, strlen(dest));                       // copies 99 bytes
///   printLine(dest); free(data);
///
/// `strlen(dest)` is 99, but `data` is only 50 bytes: the memcpy reads 49 bytes
/// past the source allocation. In safe Rust the equivalent slice copy is
/// bounds-checked, so `&data[..99]` panics instead of over-reading.
fn bad() {
    // char *data = (char *)malloc(50 * sizeof(char));  (0x32 bytes)
    let mut data: Vec<u8> = vec![0u8; 50];
    // malloc success is implicit here (Vec allocation aborts on OOM rather than
    // returning null); the binary's `if (data == NULL) exit(-1);` guard has no
    // safe-Rust analogue and is therefore unreachable.

    // memset(data, 'A', 50 - 1); data[50 - 1] = '\0';
    for b in data.iter_mut().take(49) {
        *b = b'A';
    }
    data[49] = 0;

    // char dest[100]; memset(dest, 'C', 100 - 1); dest[100 - 1] = '\0';
    let mut dest = [0u8; 100];
    for b in dest.iter_mut().take(99) {
        *b = b'C';
    }
    dest[99] = 0;

    // memcpy(dest, data, strlen(dest) * sizeof(char));
    let n = c_strlen(&dest); // 99
    // Faithful copy of the recovered operation. `data` has len 50, so slicing
    // `..n` (==99) panics: the over-read is neutralized by the bounds check.
    dest[..n].copy_from_slice(&data[..n]);

    // printLine(dest);  (unreached in Rust: the line above panics)
    print_line_bytes(&dest);
    // free(data): Vec is dropped automatically at scope end.
}

/// `main()` — Ghidra `FUN_001013e8`.
fn main() {
    // srand((unsigned)time(NULL));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as u32;
    srand(now);

    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}

// ---------------------------------------------------------------------------
// std_testcase io helpers (compiled into the binary; unused by main)
// ---------------------------------------------------------------------------

/// printLine — Ghidra `FUN_0010143b`. `if (s) puts(s);`
fn print_line(line: &str) {
    println!("{}", line);
}

/// printLine over a raw byte buffer, up to its first NUL (puts semantics).
fn print_line_bytes(buf: &[u8]) {
    let n = c_strlen(buf);
    println!("{}", String::from_utf8_lossy(&buf[..n]));
}

/// printWLine — Ghidra `FUN_00101461`. `wprintf(L"%ls\n", s)`.
fn print_wline(line: &str) {
    println!("{}", line);
}

/// printIntLine — Ghidra `FUN_00101496`. `printf("%d\n", n)`.
fn print_int_line(int_number: i32) {
    println!("{}", int_number);
}

/// printShortLine — Ghidra `FUN_001014c1`. `printf("%hd\n", n)`.
fn print_short_line(short_number: i16) {
    println!("{}", short_number);
}

/// printFloatLine — Ghidra `FUN_001014f0`. `printf("%f\n", (double)f)` (6 decimals).
fn print_float_line(float_number: f32) {
    println!("{:.6}", float_number as f64);
}

/// printLongLine — Ghidra `FUN_0010152b`. `printf("%ld\n", n)`.
fn print_long_line(long_number: i64) {
    println!("{}", long_number);
}

/// printLongLongLine — Ghidra `FUN_00101559`. Same "%ld\n" format in the binary.
fn print_long_long_line(long_long_number: i64) {
    println!("{}", long_long_number);
}

/// printSizeTLine — Ghidra `FUN_00101587`. `printf("%zu\n", n)`.
fn print_size_t_line(size_t_number: usize) {
    println!("{}", size_t_number);
}

/// printHexCharLine — Ghidra `FUN_001015b5`. `printf("%02x\n", (unsigned)(int)c)`.
/// The signed char is sign-extended to int before formatting, matching the binary.
fn print_hex_char_line(char_hex: i8) {
    println!("{:02x}", char_hex as i32 as u32);
}

/// printWcharLine — Ghidra `FUN_001015e3`. Prints a single wide char via "%ls".
fn print_wchar_line(wchar: u32) {
    match char::from_u32(wchar) {
        Some(c) => println!("{}", c),
        None => println!(),
    }
}

/// printUnsignedLine — Ghidra `FUN_0010161d`. `printf("%u\n", n)`.
fn print_unsigned_line(unsigned_number: u32) {
    println!("{}", unsigned_number);
}

/// printHexByteLine — Ghidra `FUN_00101648`. `printf("%02x\n", (unsigned)b)`.
fn print_hex_byte_line(byte_hex: u8) {
    println!("{:02x}", byte_hex);
}

/// printDoubleLine — Ghidra `FUN_00101676`. `printf("%g\n", d)`.
/// Rust lacks a direct `%g`; `{}` is used as a close approximation.
fn print_double_line(double_number: f64) {
    println!("{}", double_number);
}

/// printStructLine — Ghidra `FUN_001016a7`. `printf("%d -- %d\n", s->a, s->b)`.
fn print_struct_line(struct_two_ints: &[u32; 2]) {
    println!("{} -- {}", struct_two_ints[0], struct_two_ints[1]);
}

/// printBytesLine — Ghidra `FUN_001016dd`. Prints each byte as "%02x", then a newline.
fn print_bytes_line(bytes: &[u8]) {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    println!("{}", s);
}

/// decodeHexChars — Ghidra `FUN_00101743`. Parses stride-2 ASCII hex-digit pairs
/// into `dest`, stopping at the first non-hex position. Returns count decoded.
fn decode_hex_chars(dest: &mut [u8], count: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < count {
        let hi = src[i * 2];
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = src[i * 2 + 1];
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let byte = u8::from_str_radix(
            std::str::from_utf8(&src[i * 2..i * 2 + 2]).unwrap_or("00"),
            16,
        )
        .unwrap_or(0);
        dest[i] = byte;
        i += 1;
    }
    i
}

/// decodeHexWChars — Ghidra `FUN_00101827`. Wide-char counterpart of
/// `decode_hex_chars` (iswxdigit + swscanf("%02x")), stride-2 over wide chars.
fn decode_hex_wchars(dest: &mut [u8], count: usize, src: &[u32]) -> usize {
    let is_wx = |w: u32| char::from_u32(w).map_or(false, |c| c.is_ascii_hexdigit());
    let mut i = 0usize;
    while i < count {
        if !is_wx(src[i * 2]) {
            break;
        }
        if !is_wx(src[i * 2 + 1]) {
            return i;
        }
        let hi = char::from_u32(src[i * 2]).unwrap_or('0');
        let lo = char::from_u32(src[i * 2 + 1]).unwrap_or('0');
        let pair: String = [hi, lo].iter().collect();
        dest[i] = u8::from_str_radix(&pair, 16).unwrap_or(0);
        i += 1;
    }
    i
}

// ---------------------------------------------------------------------------
// Global flag helpers
// ---------------------------------------------------------------------------

/// globalReturnsTrue — Ghidra `FUN_001018e6`. `return 1;`
fn global_returns_true() -> i32 {
    1
}

/// globalReturnsFalse — Ghidra `FUN_001018f5`. `return 0;`
fn global_returns_false() -> i32 {
    0
}

/// globalReturnsTrueOrFalse — Ghidra `FUN_00101904`. `return rand() % 2;`
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// ---------------------------------------------------------------------------
// Empty support stubs (0x101926 .. 0x1019e1): eighteen 11-byte `return;` bodies.
// They have no observable behavior and are not referenced by reachable code.
// ---------------------------------------------------------------------------
fn stub_101926() {}
fn stub_101931() {}
fn stub_10193c() {}
fn stub_101947() {}
fn stub_101952() {}
fn stub_10195d() {}
fn stub_101968() {}
fn stub_101973() {}
fn stub_10197e() {}
fn stub_101989() {}
fn stub_101994() {}
fn stub_10199f() {}
fn stub_1019aa() {}
fn stub_1019b5() {}
fn stub_1019c0() {}
fn stub_1019cb() {}
fn stub_1019d6() {}
fn stub_1019e1() {}
