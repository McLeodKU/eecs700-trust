// BugSpray Q2 (Case 2): direct Rust recompilation of a stripped x86-64 binary,
// produced from machine-level Ghidra views only (disassembly / strings / data /
// xrefs). No decompiler output was used.
//
// Program: CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07
// This is a Juliet "bad-only" build. Observable behavior is produced entirely by
// main -> bad -> print_line. The remaining functions are standard Juliet io.c
// support helpers and empty stubs that are present in the binary but never
// reached from main (dead code); they are reproduced faithfully for completeness
// and marked dead_code.

#![allow(dead_code)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Global at 0x104088: `static int staticFive = 5;` (read in bad() and compared
// to 5). Writable in .data in the binary but never modified, value 0x00000005.
// ---------------------------------------------------------------------------
static STATIC_FIVE: i32 = 5;

// ---------------------------------------------------------------------------
// libc shims used on the reachable path.
//   time(NULL) @0x1010a0, srand @0x101080, puts @0x101040, strlen @0x101060.
// srand/time seed a PRNG that is only ever consumed by the dead
// global_returns_true_or_false(); it has no effect on observable output. The
// PRNG below is NOT bit-compatible with glibc rand() (not needed: dead code).
// ---------------------------------------------------------------------------
static RNG_STATE: AtomicU32 = AtomicU32::new(1);

fn time_null() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn srand(seed: u32) {
    RNG_STATE.store(seed, Ordering::Relaxed);
}

fn rand() -> i32 {
    // Simple LCG; only drives dead code.
    let next = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    (next >> 16) as i32 & 0x7fff_ffff
}

// strlen over a NUL-terminated byte buffer (libc strlen @0x101060).
fn c_strlen(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

// FUN_001012f5  printLine(char* line): if line != NULL puts(line).
// `line` is modeled as a NUL-terminated byte slice; puts prints up to the NUL
// then a newline.
fn print_line(line: Option<&[u8]>) {
    if let Some(buf) = line {
        let end = c_strlen(buf);
        let s = String::from_utf8_lossy(&buf[..end]);
        println!("{}", s);
    }
}

// ---------------------------------------------------------------------------
// FUN_00101219  bad()
//   data = NULL;
//   if (staticFive == 5) { data = malloc(10); if (!data) exit(-1); }
//   char source[11] = "AAAAAAAAAA";            // 10 'A' + '\0'
//   memmove(data, source, (strlen(source)+1)); // copies 11 bytes into 10-byte buf
//   printLine(data);
//   free(data);
//
// The off-by-one (CWE-193): strlen(source)+1 == 11 is copied into a 10-byte heap
// buffer -> 1-byte heap overflow (CWE-122).
// ---------------------------------------------------------------------------
fn bad() {
    // data (RBP-0x8), initialized to NULL.
    let mut data: Option<Vec<u8>> = None;

    if STATIC_FIVE == 5 {
        // malloc(10 * sizeof(char)) == malloc(10).
        data = Some(vec![0u8; 10]);
        if data.is_none() {
            std::process::exit(-1i32 as i32);
        }
    }
    let data = data.expect("malloc returned non-NULL on the staticFive==5 path");

    // source[11]: qword 0x4141414141414141 at [RBP-0x13] (8 'A'),
    // dword 0x00414141 at [RBP-0xc] (overlaps to give bytes 'A','A','A','\0').
    // Net: 10 'A' followed by a NUL terminator.
    let mut source = [0u8; 11];
    for b in source.iter_mut().take(10) {
        *b = b'A';
    }
    source[10] = 0;

    // n = strlen(source) + 1 == 11.
    let n = c_strlen(&source) + 1;

    // memmove(data, source, n). Faithful copy of `n` bytes into `data`.
    // data.len() == 10 but n == 11: safe Rust bounds-checks the destination
    // slice and panics ("range end index 11 out of range for slice of length
    // 10"). This is where the original heap overflow is NEUTRALIZED: the write
    // past the allocation cannot occur.
    let mut data = data;
    data[..n].copy_from_slice(&source[..n]);

    print_line(Some(&data));

    // free(data) -> Vec dropped here.
    drop(data);
}

// ---------------------------------------------------------------------------
// FUN_001012a6  main()
// ---------------------------------------------------------------------------
fn main() {
    srand(time_null() as u32); // srand(time(NULL))
    print_line(Some(b"Calling bad()...\0"));
    bad();
    print_line(Some(b"Finished bad()\0"));
    // return 0 (implicit exit status 0 if reached).
}

// ===========================================================================
// Dead code below: Juliet io.c helpers and empty stubs present in the binary
// but never reached from main(). Reproduced for completeness; formats taken
// from .rodata.
// ===========================================================================

// FUN_00101317  printWLine(wchar_t*): wprintf(L"%ls\n", s).
fn print_w_line(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

// FUN_00101348  printIntLine(int): printf("%d\n").
fn print_int_line(x: i32) {
    println!("{}", x);
}

// FUN_0010136f  printShortLine(short): printf("%hd\n").
fn print_short_line(x: i16) {
    println!("{}", x);
}

// FUN_0010139a  printFloatLine(float): printf("%f\n") (float promoted to double).
fn print_float_line(x: f32) {
    println!("{:.6}", x as f64);
}

// FUN_001013d1  printLongLine(long): printf("%ld\n").
fn print_long_line(x: i64) {
    println!("{}", x);
}

// FUN_001013fb  printLongLongLine(long long): printf("%ld\n") (format as in binary).
fn print_long_long_line(x: i64) {
    println!("{}", x);
}

// FUN_00101425  printSizeTLine(size_t): printf("%zu\n").
fn print_size_t_line(x: usize) {
    println!("{}", x);
}

// FUN_0010144f  printHexCharLine(signed char): MOVSX -> printf("%02x\n", (int)c).
fn print_hex_char_line_signed(c: i8) {
    println!("{:02x}", (c as i32) as u32);
}

// FUN_00101479  printWcharLine(wchar_t): builds {c,0} and printf("%ls\n").
fn print_wchar_line(c: u32) {
    match char::from_u32(c) {
        Some(ch) => println!("{}", ch),
        None => println!(),
    }
}

// FUN_001014af  printUnsignedLine(unsigned): printf("%u\n").
fn print_unsigned_line(x: u32) {
    println!("{}", x);
}

// FUN_001014d6  printHexCharLine(unsigned char): MOVZX -> printf("%02x\n", (int)c).
fn print_hex_char_line(c: u8) {
    println!("{:02x}", c as u32);
}

// FUN_00101500  printDoubleLine(double): printf("%g\n"). (Rust {} approximates %g.)
fn print_double_line(x: f64) {
    println!("{}", x);
}

// FUN_0010152d  printStructLine(twoIntsStruct*): printf("%d -- %d\n", a, b).
struct TwoIntsStruct {
    int_one: i32,
    int_two: i32,
}
fn print_struct_line(s: &TwoIntsStruct) {
    println!("{} -- {}", s.int_one, s.int_two);
}

// FUN_0010155f  printBytesLine(unsigned char* bytes, size_t len):
//   for i in 0..len printf("%02x", bytes[i]); puts("")  // trailing newline.
fn print_bytes_line(bytes: &[u8], len: usize) {
    for i in 0..len {
        print!("{:02x}", bytes[i]);
    }
    println!();
}

// FUN_001015c1  decodeHexChars(char* dst, size_t dst_len, const char* src):
//   parse up to dst_len hex byte pairs ("%02x") while both chars are hex digits;
//   returns number of bytes written.
fn decode_hex_chars(dst: &mut [u8], dst_len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < dst_len {
        let hi = src.get(2 * i).copied().unwrap_or(0);
        let lo = src.get(2 * i + 1).copied().unwrap_or(0);
        if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
            break;
        }
        let byte = (hex_val(hi) << 4) | hex_val(lo);
        dst[i] = byte;
        i += 1;
    }
    i
}

// FUN_001016a1  decodeHexWChars: wide-char analogue of decodeHexChars.
fn decode_hex_wchars(dst: &mut [u8], dst_len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < dst_len {
        let hi = src.get(2 * i).copied().unwrap_or(0);
        let lo = src.get(2 * i + 1).copied().unwrap_or(0);
        if !is_wx_hexdigit(hi) || !is_wx_hexdigit(lo) {
            break;
        }
        let byte = (hex_val(hi as u8) << 4) | hex_val(lo as u8);
        dst[i] = byte;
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

fn is_wx_hexdigit(c: u32) -> bool {
    char::from_u32(c).map(|ch| ch.is_ascii_hexdigit()).unwrap_or(false)
}

// FUN_0010175c  globalReturnsTrue(): return 1.
fn global_returns_true() -> i32 {
    1
}

// FUN_00101767  globalReturnsFalse(): return 0.
fn global_returns_false() -> i32 {
    0
}

// FUN_00101772  globalReturnsTrueOrFalse(): return rand() % 2 (sign-corrected).
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// FUN_00101790..FUN_00101807 : 18 empty void stubs.
fn fun_00101790() {}
fn fun_00101797() {}
fn fun_0010179e() {}
fn fun_001017a5() {}
fn fun_001017ac() {}
fn fun_001017b3() {}
fn fun_001017ba() {}
fn fun_001017c1() {}
fn fun_001017c8() {}
fn fun_001017cf() {}
fn fun_001017d6() {}
fn fun_001017dd() {}
fn fun_001017e4() {}
fn fun_001017eb() {}
fn fun_001017f2() {}
fn fun_001017f9() {}
fn fun_00101800() {}
fn fun_00101807() {}
