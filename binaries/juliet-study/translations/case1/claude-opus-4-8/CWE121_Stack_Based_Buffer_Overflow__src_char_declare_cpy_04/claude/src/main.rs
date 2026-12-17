//! BugSpray Q2 (Case 1) — Rust port of
//! CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04
//!
//! Source of truth: the stripped x86-64 ELF binary and its GhidraMCP
//! decompilation (see ../../ghidra/decompiled.c). Function names below map to
//! the Ghidra `FUN_<addr>` names; see ../translation_notes.md for the table.
//!
//! The program is a "bad-only" Juliet build: `main` seeds the RNG, prints a
//! banner, runs `bad()`, then prints a trailing banner. `bad()` is the CWE-121
//! stack buffer overflow: a 99-byte 'A' string (held in a 100-byte source
//! buffer) is `strcpy`-ed into a 50-byte destination buffer.
//!
//! There are zero `unsafe` blocks in this port. The overflow is reproduced
//! faithfully as a byte-by-byte copy into a fixed-size `[u8; 50]`; Rust's
//! bounds checking turns the out-of-bounds write into a clean panic instead of
//! silent stack corruption. See translation_notes.md, "Defect disposition".

#![allow(dead_code)]

use std::cell::Cell;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

// Buffer sizes taken directly from the binary's `bad()` (FUN_001011e9).
const SOURCE_CAP: usize = 100; // source buffer: 99 'A' bytes + NUL terminator
const DATA_CAP: usize = 50; // destination buffer (zero-initialized in binary)

// ---------------------------------------------------------------------------
// libc helpers reproduced with the standard library
// ---------------------------------------------------------------------------

/// Faithful reproduction of C `strcpy(dst, src)`: copy bytes from `src` into
/// `dst` up to and including the terminating NUL. Each store is index-based so
/// that, exactly like the C version, it keeps writing past the end of a short
/// destination — except that in Rust the slice index is bounds-checked and the
/// over-run write panics instead of corrupting adjacent stack memory.
fn strcpy(dst: &mut [u8], src: &[u8]) {
    let mut i = 0usize;
    loop {
        let c = src[i];
        dst[i] = c; // bounds-checked: panics when i >= dst.len()
        if c == 0 {
            break;
        }
        i += 1;
    }
}

/// printLine (FUN_001012e2): `if (s != NULL) puts(s);`
/// Prints the NUL-terminated C string followed by a newline.
fn print_line(s: &[u8]) {
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    let stdout = std::io::stdout();
    let mut h = stdout.lock();
    let _ = h.write_all(&s[..end]);
    let _ = h.write_all(b"\n");
}

/// printLine overload for &str literals (as called from `main`).
fn print_line_str(s: &str) {
    println!("{}", s);
}

// ---------------------------------------------------------------------------
// CWE-121 sink — FUN_001011e9 (bad)
// ---------------------------------------------------------------------------

fn bad() {
    // char source[100]; (local_78 — binary reserves 104 bytes of stack)
    let mut source = [0u8; SOURCE_CAP];
    // memset(source, 'A', 99); source[99] = '\0';
    for b in source.iter_mut().take(99) {
        *b = b'A';
    }
    source[99] = 0;

    // char data[50]; zero-initialized (binary clears bytes [0..50)).
    let mut data = [0u8; DATA_CAP];

    // strcpy(data, source): copies 99 'A's + NUL (100 bytes) into a 50-byte
    // buffer -> overflow. In safe Rust this panics at index 50.
    strcpy(&mut data, &source);

    // printLine(source): the binary calls printLine with the source pointer
    // (local_10). After a successful copy both buffers hold the same string,
    // so this is observationally equivalent to printing `data`. Unreachable
    // here because the strcpy above panics first.
    print_line(&source);
}

// ---------------------------------------------------------------------------
// main — FUN_00101293
// ---------------------------------------------------------------------------

fn main() {
    // time_t t = time(NULL); srand((unsigned)t);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    srand(t);

    print_line_str("Calling bad()...");
    bad();
    print_line_str("Finished bad()");
}

// ---------------------------------------------------------------------------
// std_testcase support functions (present in the binary, off the live path)
// ---------------------------------------------------------------------------

// Minimal RNG state representing srand/rand. glibc's exact PRNG sequence is not
// reproduced; `rand` is never called on the live (bad) path, so this has no
// observable effect. Provided only to represent the seeding side effect.
thread_local! {
    static RNG_STATE: Cell<u32> = const { Cell::new(1) };
}

/// srand (libc) — store the seed.
fn srand(seed: u32) {
    RNG_STATE.with(|s| s.set(seed));
}

/// rand (libc) — simple LCG stand-in (sequence not bit-compatible with glibc).
fn rand() -> i32 {
    RNG_STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff) as i32
    })
}

/// globalReturnsTrue (FUN_00101749)
fn global_returns_true() -> i32 {
    1
}

/// globalReturnsFalse (FUN_00101754)
fn global_returns_false() -> i32 {
    0
}

/// globalReturnsTrueOrFalse (FUN_0010175f): `return rand() % 2;`
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

/// printWLine (FUN_00101304)
fn print_w_line(s: &[char]) {
    if !s.is_empty() {
        let text: String = s.iter().collect();
        println!("{}", text);
    }
}

/// printIntLine (FUN_00101335)
fn print_int_line(v: i32) {
    println!("{}", v);
}

/// printShortLine (FUN_0010135c)
fn print_short_line(v: i16) {
    println!("{}", v);
}

/// printFloatLine (FUN_00101387)
fn print_float_line(v: f32) {
    println!("{:.6}", v as f64);
}

/// printLongLine (FUN_001013be)
fn print_long_line(v: i64) {
    println!("{}", v);
}

/// printLongLongLine (FUN_001013e8)
fn print_long_long_line(v: i64) {
    println!("{}", v);
}

/// printSize_tLine (FUN_00101412)
fn print_size_t_line(v: usize) {
    println!("{}", v);
}

/// printHexCharLine (FUN_0010143c)
fn print_hex_char_line(v: i8) {
    println!("{:02x}", (v as i32) as u32);
}

/// printWcharLine (FUN_00101466)
fn print_wchar_line(c: char) {
    println!("{}", c);
}

/// printUnsignedLine (FUN_0010149c)
fn print_unsigned_line(v: u32) {
    println!("{}", v);
}

/// printHexUnsignedCharLine (FUN_001014c3)
fn print_hex_unsigned_char_line(v: u8) {
    println!("{:02x}", v);
}

/// printDoubleLine (FUN_001014ed)
fn print_double_line(v: f64) {
    println!("{}", v);
}

/// printStructLine (FUN_0010151a)
fn print_struct_line(pair: &[u32; 2]) {
    println!("{} -- {}", pair[0], pair[1]);
}

/// printBytesLine (FUN_0010154c)
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

/// decodeHexChars (FUN_001015ae): parse pairs of hex digit chars into bytes.
fn decode_hex_chars(data: &mut [u8], data_len: usize, hex: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = hex[i * 2];
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = hex[i * 2 + 1];
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let byte = u8::from_str_radix(
            std::str::from_utf8(&hex[i * 2..i * 2 + 2]).unwrap_or("0"),
            16,
        )
        .unwrap_or(0);
        data[i] = byte;
        i += 1;
    }
    i
}

/// decodeHexWChars (FUN_0010168e): wide-char variant of decodeHexChars.
fn decode_hex_wchars(data: &mut [u8], data_len: usize, hex: &[char]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = hex[i * 2];
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = hex[i * 2 + 1];
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let pair: String = [hi, lo].iter().collect();
        data[i] = u8::from_str_radix(&pair, 16).unwrap_or(0);
        i += 1;
    }
    i
}

// Empty do-nothing functions FUN_0010177d .. FUN_001017f4 (18 total).
fn empty_fn_0010177d() {}
fn empty_fn_00101784() {}
fn empty_fn_0010178b() {}
fn empty_fn_00101792() {}
fn empty_fn_00101799() {}
fn empty_fn_001017a0() {}
fn empty_fn_001017a7() {}
fn empty_fn_001017ae() {}
fn empty_fn_001017b5() {}
fn empty_fn_001017bc() {}
fn empty_fn_001017c3() {}
fn empty_fn_001017ca() {}
fn empty_fn_001017d1() {}
fn empty_fn_001017d8() {}
fn empty_fn_001017df() {}
fn empty_fn_001017e6() {}
fn empty_fn_001017ed() {}
fn empty_fn_001017f4() {}
