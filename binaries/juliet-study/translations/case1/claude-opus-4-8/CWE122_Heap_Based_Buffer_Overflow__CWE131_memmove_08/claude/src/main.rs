//! Rust translation of the stripped binary
//! `CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08`.
//!
//! Translated solely from the binary and Ghidra's decompilation (see
//! ../ghidra/decompiled.c). Function names below map 1:1 to the Ghidra
//! FUN_* addresses; see ../claude/translation_notes.md for the table.
//!
//! The program's observable behaviour on its single executed path:
//!   main -> prints "Calling bad()..." -> bad() -> prints "Finished bad()".
//! bad() allocates a 10-byte heap buffer and then copies a 40-byte (0x28)
//! zero source into it (the CWE-122/CWE-131 defect: the allocation is
//! undersized for the copy).

#![allow(dead_code)] // most print/decode helpers are compiled in but never reached

use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Minimal libc-style RNG shim. rand() is NOT reached on the executed path
// (bad() takes the staticReturnsTrue branch and never calls rand), so this
// need not be glibc-bit-identical; it exists only to mirror srand/rand and
// globalReturnsTrueOrFalse faithfully in structure.
// ---------------------------------------------------------------------------
mod clib {
    use std::sync::atomic::{AtomicU64, Ordering};

    static STATE: AtomicU64 = AtomicU64::new(1);

    pub fn srand(seed: u32) {
        STATE.store(seed as u64, Ordering::Relaxed);
    }

    pub fn rand() -> i32 {
        // Simple LCG; range [0, RAND_MAX=0x7fffffff]. Not glibc-identical.
        let next = STATE
            .load(Ordering::Relaxed)
            .wrapping_mul(1103515245)
            .wrapping_add(12345);
        STATE.store(next, Ordering::Relaxed);
        ((next >> 16) & 0x7fff_ffff) as i32
    }

    pub fn time_seconds() -> u32 {
        super::SystemTime::now()
            .duration_since(super::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Guard helpers (FUN_00101209 / FUN_00101214 / FUN_00101757 / FUN_00101762 /
// FUN_0010176d). These return fixed values in the binary.
// ---------------------------------------------------------------------------

/// FUN_00101209 — staticReturnsTrue(): always 1.
fn static_returns_true() -> bool {
    true
}

/// FUN_00101214 — staticReturnsFalse(): always 0.
fn static_returns_false() -> bool {
    false
}

/// FUN_00101757 — globalReturnsTrue(): always 1.
fn global_returns_true() -> bool {
    true
}

/// FUN_00101762 — globalReturnsFalse(): always 0.
fn global_returns_false() -> bool {
    false
}

/// FUN_0010176d — globalReturnsTrueOrFalse(): rand() % 2.
fn global_returns_true_or_false() -> bool {
    clib::rand() % 2 != 0
}

// ---------------------------------------------------------------------------
// io.c print helpers. Format strings reproduced from the decompilation.
// ---------------------------------------------------------------------------

/// FUN_001012f0 — printLine(char*): puts() when non-null.
fn print_line(line: Option<&str>) {
    if let Some(s) = line {
        println!("{s}");
    }
}

/// FUN_00101312 — printWLine(wchar_t*): wprintf(L"%ls\n") when non-null.
fn print_w_line(line: Option<&str>) {
    if let Some(s) = line {
        println!("{s}");
    }
}

/// FUN_00101343 — printIntLine(int): printf("%d\n").
fn print_int_line(value: i32) {
    println!("{value}");
}

/// FUN_0010136a — printShortLine(short): printf("%hd\n").
fn print_short_line(value: i16) {
    println!("{value}");
}

/// FUN_00101395 — printFloatLine(float): printf("%f\n") (6 decimals).
fn print_float_line(value: f32) {
    println!("{:.6}", value);
}

/// FUN_001013cc — printLongLine(long): printf("%ld\n").
fn print_long_line(value: i64) {
    println!("{value}");
}

/// FUN_001013f6 — printLongLongLine(long long): printf("%ld\n") in the binary.
fn print_long_long_line(value: i64) {
    println!("{value}");
}

/// FUN_00101420 — printSizeTLine(size_t): printf("%zu\n").
fn print_size_t_line(value: usize) {
    println!("{value}");
}

/// FUN_0010144a — printHexCharLine(char): printf("%02x\n", (uint)(int)c).
fn print_hex_char_line(value: i8) {
    // sign-extend to i32 then interpret as u32, matching (ulong)(uint)(int)c.
    println!("{:02x}", (value as i32) as u32);
}

/// FUN_00101474 — printWcharLine(wchar_t): printf("%ls\n") of a 1-char string.
fn print_wchar_line(value: u32) {
    match char::from_u32(value) {
        Some(c) => println!("{c}"),
        None => println!(),
    }
}

/// FUN_001014aa — printUnsignedLine(unsigned): printf("%u\n").
fn print_unsigned_line(value: u32) {
    println!("{value}");
}

/// FUN_001014d1 — printHexByteLine(unsigned char): printf("%02x\n").
fn print_hex_byte_line(value: u8) {
    println!("{:02x}", value);
}

/// FUN_001014fb — printDoubleLine(double): printf("%g\n") (approximated).
fn print_double_line(value: f64) {
    // C's %g is not reproduced exactly; {} is a close, shortest-form default.
    println!("{value}");
}

/// FUN_00101528 — printStructLine(twoIntsStruct*): printf("%d -- %d\n").
fn print_struct_line(value: &[i32; 2]) {
    println!("{} -- {}", value[0], value[1]);
}

/// FUN_0010155a — printBytes(void*, size_t): "%02x" per byte, then newline.
fn print_bytes(bytes: &[u8]) {
    for b in bytes {
        print!("{:02x}", b);
    }
    println!();
}

/// FUN_001015bc — decodeHexChars(char* dst, size_t len, const char* src):
/// parse pairs of hex ASCII digits into bytes until a non-hexdigit or len.
fn decode_hex_chars(dst: &mut [u8], len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < len {
        let hi = src.get(i * 2).copied().unwrap_or(0);
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = src.get(i * 2 + 1).copied().unwrap_or(0);
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        // sscanf("%02x") -> low byte of the parsed int.
        let byte = ((hex_val(hi) << 4) | hex_val(lo)) as u8;
        dst[i] = byte;
        i += 1;
    }
    i
}

/// FUN_0010169c — decodeHexWChars(char* dst, size_t len, const wchar_t* src):
/// wide-char counterpart of decode_hex_chars.
fn decode_hex_wchars(dst: &mut [u8], len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < len {
        let hi = src.get(i * 2).copied().unwrap_or(0);
        if !is_w_xdigit(hi) {
            break;
        }
        let lo = src.get(i * 2 + 1).copied().unwrap_or(0);
        if !is_w_xdigit(lo) {
            return i;
        }
        let byte = ((hex_val(hi as u8) << 4) | hex_val(lo as u8)) as u8;
        dst[i] = byte;
        i += 1;
    }
    i
}

fn hex_val(c: u8) -> u32 {
    (c as char).to_digit(16).unwrap_or(0)
}

fn is_w_xdigit(c: u32) -> bool {
    char::from_u32(c).map(|ch| ch.is_ascii_hexdigit()).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// The vulnerable routine. FUN_0010121f — bad().
// ---------------------------------------------------------------------------

/// FUN_0010121f — bad().
///
/// Original behaviour (from the decompilation):
///   data = NULL;
///   if (staticReturnsTrue())           // always taken
///       data = malloc(10);             // 10-byte heap buffer (CWE-131: too small)
///   char source[40] = {0};             // local_38[16] + local_28[16] + local_18[8]
///   memmove(data, source, 40);         // copies 40 bytes -> heap overflow (CWE-122)
///   printIntLine(*(int*)data);
///   free(data);
fn bad() {
    // malloc(10): a 10-byte heap allocation.
    let mut data: Vec<u8> = if static_returns_true() {
        vec![0u8; 10]
    } else {
        Vec::new()
    };

    // 40-byte (0x28) zero-initialised source, matching the binary's stack layout.
    let source = [0u8; 40];

    // memmove(data, source, 0x28). The original copies 40 bytes into a 10-byte
    // buffer. In safe Rust this slice copy is bounds-checked: the destination
    // range `..40` exceeds len()==10, so this PANICS instead of corrupting the
    // heap. The out-of-bounds write is thereby neutralised.
    data[..source.len()].copy_from_slice(&source);

    // *(int*)data — first 4 bytes of the buffer as a native-endian i32.
    let first = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    print_int_line(first);

    // free(data): implicit when `data` is dropped.
}

// ---------------------------------------------------------------------------
// FUN_001012a1 — main().
// ---------------------------------------------------------------------------
fn main() {
    // srand(time(NULL)); — seeded for fidelity though rand() is never reached.
    clib::srand(clib::time_seconds());

    print_line(Some("Calling bad()..."));
    bad();
    print_line(Some("Finished bad()"));
}
