//! BugSpray Q2 (Case 2) — direct Rust recompilation of the stripped x86-64 ELF
//! `CWE126_Buffer_Overread__malloc_char_memcpy_31` (gcc 13.3.0, little-endian).
//!
//! Produced from Ghidra MACHINE-LEVEL views only: disassembly, symbols, strings
//! and cross-references. No decompiler / pseudocode output was used at any point.
//!
//! Address -> Rust correspondence (application-defined functions):
//!   0x001013e8  main                     -> fn main
//!   0x00101329  CWE126_..._bad           -> fn bad
//!   0x0010143b  printLine                -> fn print_line
//!   0x00101461  printWLine               -> fn print_wline
//!   0x00101496  printIntLine             -> fn print_int_line
//!   0x001014c1  printShortLine           -> fn print_short_line
//!   0x001014f0  printFloatLine           -> fn print_float_line
//!   0x0010152b  printLongLine            -> fn print_long_line
//!   0x00101559  printLongLongLine        -> fn print_long_long_line
//!   0x00101587  printSizeTLine (%lu)     -> fn print_unsigned_long_line
//!   0x001015b5  printHexCharLine (signed)-> fn print_hex_char_line_signed
//!   0x001015e3  printIntLine (by addr)   -> fn print_int_line_addr
//!   0x0010161d  printUnsignedLine        -> fn print_unsigned_line
//!   0x00101648  printHexCharLine (uchar) -> fn print_hex_char_line_unsigned
//!   0x00101676  printDoubleLine          -> fn print_double_line
//!   0x001016a7  printStructLine          -> fn print_struct_line
//!   0x001016dd  printBytesLine           -> fn print_bytes_line
//!   0x00101743  decodeHexChars           -> fn decode_hex_chars
//!   0x00101827  decodeHexWChars          -> fn decode_hex_wchars
//!   0x001018e6  globalReturnsTrue        -> fn global_returns_true
//!   0x001018f5  globalReturnsFalse       -> fn global_returns_false
//!   0x00101904  globalReturnsTrueOrFalse -> fn global_returns_true_or_false
//!   0x00101926..0x001019e1  empty no-op stubs -> fns stub_<addr>
//!
//! Only `main`, `bad` and `print_line` are reachable; the remaining helpers are
//! the standard Juliet `std_testcase.h` I/O routines, present in the binary but
//! never called in this bad-only build. They are translated for completeness and
//! marked dead_code.

#![allow(dead_code)]

use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Minimal C-runtime shims recovered from imported-symbol usage.
// ---------------------------------------------------------------------------

// srand/rand global state (time()-seeded in main, exactly as the binary does).
// Only reached through global_returns_true_or_false, which is itself unreachable.
use std::cell::Cell;
thread_local!(static RAND_STATE: Cell<u64> = const { Cell::new(1) });

fn c_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn c_srand(seed: u64) {
    RAND_STATE.with(|r| r.set(seed));
}

fn c_rand() -> i32 {
    // glibc-style LCG; value is only used mod 2, so exact constants are immaterial.
    RAND_STATE.with(|r| {
        let x = r.get().wrapping_mul(1103515245).wrapping_add(12345);
        r.set(x);
        ((x >> 16) & 0x7fff) as i32
    })
}

/// strlen over a NUL-terminated byte buffer (used to recover the memcpy count).
fn c_strlen(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

/// Render a NUL-terminated byte buffer as text up to the first NUL (puts semantics).
fn cstr(buf: &[u8]) -> String {
    let n = c_strlen(buf);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

// ---------------------------------------------------------------------------
// 0x00101329  CWE126_Buffer_Overread__malloc_char_memcpy_31_bad
// ---------------------------------------------------------------------------
//
// Recovered control/data flow:
//   data = malloc(50);                 // EDI=0x32 -> malloc
//   if (data == NULL) exit(-1);
//   memset(data, 'A', 49);             // ESI=0x41 ('A'), EDX=0x31 (49)
//   data[49] = '\0';                   // store at data+0x31
//   // dataCopy = data; data = dataCopy;  (variant _31: copy within same function)
//   char dest[100];
//   memset(dest, 'C', 99);             // ESI=0x43 ('C'), EDX=0x63 (99)
//   dest[99] = '\0';                   // store at dest+0x63
//   memcpy(dest, data, strlen(dest));  // strlen(dest)==99  >  alloc size 50  ==> OVERREAD
//   dest[99] = '\0';
//   printLine(dest);
//   free(data);
//
// `data` is a 50-byte heap allocation; `dest` is a 100-byte stack buffer.
fn bad() {
    // data = malloc(50 * sizeof(char))
    let mut data: Vec<u8> = vec![0u8; 50];
    // The binary checks malloc for NULL and exit(-1)s; a Vec allocation cannot be
    // null (it aborts on OOM), so this branch is kept only for fidelity of intent.
    if data.capacity() < 50 {
        exit(-1);
    }

    // memset(data, 'A', 50-1); data[50-1] = '\0';
    for b in data.iter_mut().take(49) {
        *b = b'A';
    }
    data[49] = 0;

    // dataCopy = data; data = dataCopy;  -> pointer value unchanged.

    // char dest[100]; memset(dest, 'C', 100-1); dest[100-1] = '\0';
    let mut dest = [0u8; 100];
    for b in dest.iter_mut().take(99) {
        *b = b'C';
    }
    dest[99] = 0;

    // memcpy(dest, data, strlen(dest));
    //
    // strlen(dest) == 99, but `data` is only 50 bytes long. In the original binary
    // this reads 49 bytes past the end of the heap allocation (CWE-126 overread).
    // In safe Rust the source slice `&data[..n]` is bounds-checked, so this copy
    // PANICS ("range end index 99 out of range for slice of length 50") instead of
    // silently over-reading. The defect is therefore neutralized/detected, not
    // reproduced. No `unsafe` is used (the control/data flow does not require it).
    let n = c_strlen(&dest); // 99
    dest[..n].copy_from_slice(&data[..n]);

    dest[99] = 0;
    print_line(Some(&cstr(&dest)));

    // free(data) -> Vec dropped here.
}

// ---------------------------------------------------------------------------
// 0x001013e8  main
// ---------------------------------------------------------------------------
//
//   srand(time(NULL));
//   printLine("Calling bad()...");
//   bad();
//   printLine("Finished bad()");
//   return 0;
fn main() {
    c_srand(c_time());

    print_line(Some("Calling bad()...")); // rodata @ 0x102004
    bad();
    print_line(Some("Finished bad()")); // rodata @ 0x102015
}

// ---------------------------------------------------------------------------
// std_testcase.h I/O helpers (present in the binary, unreachable in this build).
// ---------------------------------------------------------------------------

/// 0x0010143b  printLine: if (line != NULL) puts(line);
fn print_line(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

/// 0x00101461  printWLine: if (line != NULL) wprintf(L"%ls\n", line);
fn print_wline(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

/// 0x00101496  printIntLine: printf("%d\n", intNumber);
fn print_int_line(int_number: i32) {
    println!("{}", int_number);
}

/// 0x001014c1  printShortLine: printf("%d\n", (int)shortNumber);
fn print_short_line(short_number: i16) {
    println!("{}", short_number as i32);
}

/// 0x001014f0  printFloatLine: printf("%f\n", (double)floatNumber);
fn print_float_line(float_number: f32) {
    println!("{:.6}", float_number as f64);
}

/// 0x0010152b  printLongLine: printf("%ld\n", longNumber);
fn print_long_line(long_number: i64) {
    println!("{}", long_number);
}

/// 0x00101559  printLongLongLine: printf("%lld\n", longLongIntNumber);
fn print_long_long_line(long_long_number: i64) {
    println!("{}", long_long_number);
}

/// 0x00101587  printSizeTLine / unsigned long: printf("%lu\n", value);
fn print_unsigned_long_line(value: u64) {
    println!("{}", value);
}

/// 0x001015b5  printHexCharLine (signed char): printf(fmt, (int)(signed char)c);
fn print_hex_char_line_signed(c: i8) {
    println!("{}", c as i32);
}

/// 0x001015e3  printIntLine variant (builds {int,0}, passes &value): printf("%d\n", value);
fn print_int_line_addr(value: i32) {
    println!("{}", value);
}

/// 0x0010161d  printUnsignedLine: printf("%u\n", value);
fn print_unsigned_line(value: u32) {
    println!("{}", value);
}

/// 0x00101648  printHexCharLine (unsigned char): printf(fmt, (int)(unsigned char)c);
fn print_hex_char_line_unsigned(c: u8) {
    println!("{}", c as u32);
}

/// 0x00101676  printDoubleLine: printf("%f\n", doubleNumber);
fn print_double_line(double_number: f64) {
    println!("{:.6}", double_number);
}

/// 0x001016a7  printStructLine: printf("%d -- %d\n", s->x, s->y);  (rodata @ 0x102062)
fn print_struct_line(x: i32, y: i32) {
    println!("{} -- {}", x, y);
}

/// 0x001016dd  printBytesLine: for i in 0..len { printf("%02x", bytes[i]); } puts("");
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for &b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

/// 0x00101743  decodeHexChars(dest, length, src):
///   for (i=0; i<length; i++) {
///       sscanf(&src[2*i], "%02x", &tmp); dest[i] = (char)tmp;
///       if (!isxdigit(src[2*i]) || !isxdigit(src[2*i+1])) break;   // loop guard
///   }
fn decode_hex_chars(dest: &mut [u8], length: usize, src: &[u8]) {
    let mut i = 0usize;
    while i < length {
        let hi = *src.get(2 * i).unwrap_or(&0);
        let lo = *src.get(2 * i + 1).unwrap_or(&0);
        let byte = hex2(hi, lo);
        dest[i] = byte;
        if !is_xdigit(hi) || !is_xdigit(lo) {
            break;
        }
        i += 1;
    }
}

/// 0x00101827  decodeHexWChars: wide-char analogue of decode_hex_chars (swscanf/iswxdigit).
fn decode_hex_wchars(dest: &mut [u32], length: usize, src: &[u32]) {
    let mut i = 0usize;
    while i < length {
        let hi = *src.get(2 * i).unwrap_or(&0);
        let lo = *src.get(2 * i + 1).unwrap_or(&0);
        let byte = hex2(hi as u8, lo as u8);
        dest[i] = byte as u32;
        if !is_xdigit(hi as u8) || !is_xdigit(lo as u8) {
            break;
        }
        i += 1;
    }
}

fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn hex2(hi: u8, lo: u8) -> u8 {
    let h = (hi as char).to_digit(16).unwrap_or(0);
    let l = (lo as char).to_digit(16).unwrap_or(0);
    ((h << 4) | l) as u8
}

/// 0x001018e6  globalReturnsTrue -> return 1;
fn global_returns_true() -> i32 {
    1
}

/// 0x001018f5  globalReturnsFalse -> return 0;
fn global_returns_false() -> i32 {
    0
}

/// 0x00101904  globalReturnsTrueOrFalse -> return rand() % 2;
fn global_returns_true_or_false() -> i32 {
    c_rand() % 2
}

// Empty no-op functions at 0x00101926..0x001019e1
// (ENDBR64; push rbp; mov rbp,rsp; nop; pop rbp; ret).
fn stub_1926() {}
fn stub_1931() {}
fn stub_193c() {}
fn stub_1947() {}
fn stub_1952() {}
fn stub_195d() {}
fn stub_1968() {}
fn stub_1973() {}
fn stub_197e() {}
fn stub_1989() {}
fn stub_1994() {}
fn stub_199f() {}
fn stub_19aa() {}
fn stub_19b5() {}
fn stub_19c0() {}
fn stub_19cb() {}
fn stub_19d6() {}
fn stub_19e1() {}
