//! BugSpray Q2 (Case 1) — Rust translation of a stripped, memory-unsafe binary.
//!
//! Source: CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07
//! Reconstructed solely from the binary and Ghidra's decompilation.
//!
//! Program shape (bad-only build): `main` seeds the C RNG, prints a banner,
//! calls `bad()`, then prints a trailer. `bad()` contains the defect: it
//! allocates a 10-byte heap buffer but `memmove`s 11 bytes (10 'A' chars plus
//! the NUL terminator) into it — a one-byte heap buffer overflow
//! (CWE-122 / CWE-193 off-by-one).
//!
//! The remaining application-defined functions are Juliet support/IO helpers
//! (`std_testcase` family) that are present in the binary but never reached
//! from `main`. They are translated for completeness and marked dead_code.

use std::io::Write;
use std::process;

/// Original: `static int staticFive = 5;` observed as DAT_00104088 == 5 (int,
/// little-endian 05 00 00 00). Gates the allocation in `bad()`; the guard is
/// always true at runtime, matching the binary.
static STATIC_FIVE: i32 = 5;

/// C `strlen`: count bytes up to (not including) the first NUL.
fn c_strlen(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

/// FUN_001012a6 — `main`.
fn bugspray_main() -> i32 {
    // tVar1 = time(NULL); srand((uint)tVar1);
    // Faithful RNG seeding; the seed value is never observed on stdout.
    let seed = current_time_secs();
    seed_rand(seed);

    print_line(Some(b"Calling bad()..."));
    bad();
    print_line(Some(b"Finished bad()"));
    0
}

/// FUN_00101219 — `bad`.
///
/// Off-by-one heap overflow: `data` is a 10-byte heap allocation, but the
/// `memmove` copies `strlen(source) + 1 == 11` bytes into it.
fn bad() {
    // void *data = NULL;
    let mut data: Option<Vec<u8>> = None;

    // if (staticFive == 5) { data = malloc(10); if (!data) exit(-1); }
    if STATIC_FIVE == 5 {
        // malloc(10): a heap buffer of exactly 10 bytes (matches the binary).
        data = Some(vec![0u8; 10]);
        if data.is_none() {
            // if (data == NULL) exit(-1);
            process::exit(-1);
        }
    }

    // char source[11] = "AAAAAAAAAA" (10 'A' + NUL) — builtin_strncpy(...,0xb).
    let source: [u8; 11] = *b"AAAAAAAAAA\0";

    // sVar1 = strlen(source);           -> 10
    let len = c_strlen(&source);
    // memmove(data, source, sVar1 + 1); -> copies 11 bytes
    let n = len + 1;

    let data = data.as_mut().expect("data must be allocated when staticFive == 5");

    // Faithful byte-wise memmove of `n` bytes into the 10-byte `data` buffer.
    // In the C binary this silently writes 1 byte past the end of the heap
    // allocation. In safe Rust, the indexed write `data[i]` is bounds-checked,
    // so the out-of-bounds write at i == 10 panics instead of corrupting the
    // heap. This is the natural neutralization of the defect; no `unsafe` is
    // used to reproduce the overflow (see translation_notes.md).
    for i in 0..n {
        data[i] = source[i];
    }

    // printLine((char *)data);
    print_line(Some(data));
    // free(data); — handled by Rust's Drop when `data`'s owner goes out of scope.
}

/// FUN_001012f5 — `printLine`. `if (line != NULL) puts(line);`
/// Prints bytes up to the first NUL, followed by a newline.
fn print_line(line: Option<&[u8]>) {
    if let Some(bytes) = line {
        let end = c_strlen(bytes);
        let s = String::from_utf8_lossy(&bytes[..end]);
        println!("{}", s);
    }
}

// --- Seeding / RNG helpers (faithful to time()/srand(); unused output) -------

fn current_time_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// FUN maps to C `srand`. The value is consumed only to mirror control/data
/// flow; no reachable code reads the RNG in this bad-only build.
fn seed_rand(seed: u64) {
    // Keep the seed observable to the optimizer so the call is not elided.
    let _ = std::hint::black_box(seed);
    let _ = std::io::stdout().flush();
}

// --- Unused Juliet std_testcase helpers (present in binary, never reached) ---
// Translated for completeness so the translated-function count matches the
// decompiled-function count. All are dead code in this build.

/// FUN_00101317 — printWLine (`wprintf(L"%ls\n", line)`).
#[allow(dead_code)]
fn print_wline(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

/// FUN_00101348 — printIntLine (`printf("%d\n", n)`).
#[allow(dead_code)]
fn print_int_line(n: i32) {
    println!("{}", n);
}

/// FUN_0010136f — printShortLine (`printf("%hd\n", n)`).
#[allow(dead_code)]
fn print_short_line(n: i16) {
    println!("{}", n);
}

/// FUN_0010139a — printFloatLine (`printf("%f\n", (double)n)`).
#[allow(dead_code)]
fn print_float_line(n: f32) {
    println!("{:.6}", n as f64);
}

/// FUN_001013d1 — printLongLine (`printf("%ld\n", n)`).
#[allow(dead_code)]
fn print_long_line(n: i64) {
    println!("{}", n);
}

/// FUN_001013fb — printLongLongLine (identical body: `printf("%ld\n", n)`).
#[allow(dead_code)]
fn print_long_long_line(n: i64) {
    println!("{}", n);
}

/// FUN_00101425 — printSizeTLine (`printf("%zu\n", n)`).
#[allow(dead_code)]
fn print_size_t_line(n: usize) {
    println!("{}", n);
}

/// FUN_0010144f — printHexCharLine (`printf("%02x\n", (char)c)`).
#[allow(dead_code)]
fn print_hex_char_line(c: i8) {
    println!("{:02x}", c as u8);
}

/// FUN_00101479 — printWcharLine (`printf("%ls\n", &wc)` over a single wchar).
#[allow(dead_code)]
fn print_wchar_line(wc: u32) {
    match char::from_u32(wc) {
        Some(c) => println!("{}", c),
        None => println!(),
    }
}

/// FUN_001014af — printUnsignedLine (`printf("%u\n", n)`).
#[allow(dead_code)]
fn print_unsigned_line(n: u32) {
    println!("{}", n);
}

/// FUN_001014d6 — printHexByteLine (`printf("%02x\n", (byte)b)`).
#[allow(dead_code)]
fn print_hex_byte_line(b: u8) {
    println!("{:02x}", b);
}

/// FUN_00101500 — printDoubleLine (`printf("%g\n", d)`).
#[allow(dead_code)]
fn print_double_line(d: f64) {
    println!("{}", d);
}

/// FUN_0010152d — printStructLine (`printf("%d -- %d\n", s[0], s[1])`).
#[allow(dead_code)]
fn print_struct_line(s: &[u32; 2]) {
    println!("{} -- {}", s[0], s[1]);
}

/// FUN_0010155f — printBytes (hex dump of `len` bytes, then newline).
#[allow(dead_code)]
fn print_bytes(bytes: &[u8], len: usize) {
    for &b in bytes.iter().take(len) {
        print!("{:02x}", b);
    }
    println!();
}

/// FUN_001015c1 — decodeHexChars. Parses pairs of hex digits (ASCII `char`
/// input) into `dst` until a non-hex-digit is seen or `data_len` reached.
#[allow(dead_code)]
fn decode_hex_chars(dst: &mut [u8], data_len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = src.get(i * 2).copied().unwrap_or(0);
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = src.get(i * 2 + 1).copied().unwrap_or(0);
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        // sscanf(..., "%02x", &byte)
        let byte = (hex_val(hi) << 4) | hex_val(lo);
        dst[i] = byte;
        i += 1;
    }
    i
}

/// FUN_001016a1 — decodeHexWChars. As above but over wide chars (`u32`).
#[allow(dead_code)]
fn decode_hex_wchars(dst: &mut [u8], data_len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = src.get(i * 2).copied().unwrap_or(0);
        if !is_wxdigit(hi) {
            break;
        }
        let lo = src.get(i * 2 + 1).copied().unwrap_or(0);
        if !is_wxdigit(lo) {
            return i;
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

fn is_wxdigit(wc: u32) -> bool {
    char::from_u32(wc).map(|c| c.is_ascii_hexdigit()).unwrap_or(false)
}

/// FUN_0010175c — globalReturnsTrue (`return 1`).
#[allow(dead_code)]
fn global_returns_true() -> i32 {
    1
}

/// FUN_00101767 — globalReturnsFalse (`return 0`).
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}

/// FUN_00101772 — globalReturnsTrueOrFalse (`return rand() % 2`).
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    // Faithful to `rand() % 2`. A small LCG stands in for libc rand(); the
    // result is unused in this build.
    (pseudo_rand() % 2) as i32
}

fn pseudo_rand() -> u32 {
    use std::cell::Cell;
    thread_local!(static STATE: Cell<u32> = const { Cell::new(1) });
    STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        (next >> 16) & 0x7fff
    })
}

// FUN_00101790..FUN_00101807 — eighteen empty functions (`void f(void){}`).
#[allow(dead_code)] fn fun_00101790() {}
#[allow(dead_code)] fn fun_00101797() {}
#[allow(dead_code)] fn fun_0010179e() {}
#[allow(dead_code)] fn fun_001017a5() {}
#[allow(dead_code)] fn fun_001017ac() {}
#[allow(dead_code)] fn fun_001017b3() {}
#[allow(dead_code)] fn fun_001017ba() {}
#[allow(dead_code)] fn fun_001017c1() {}
#[allow(dead_code)] fn fun_001017c8() {}
#[allow(dead_code)] fn fun_001017cf() {}
#[allow(dead_code)] fn fun_001017d6() {}
#[allow(dead_code)] fn fun_001017dd() {}
#[allow(dead_code)] fn fun_001017e4() {}
#[allow(dead_code)] fn fun_001017eb() {}
#[allow(dead_code)] fn fun_001017f2() {}
#[allow(dead_code)] fn fun_001017f9() {}
#[allow(dead_code)] fn fun_00101800() {}
#[allow(dead_code)] fn fun_00101807() {}

fn main() {
    // entry/_start -> __libc_start_main(main, ...) -> exit(main()).
    process::exit(bugspray_main());
}
