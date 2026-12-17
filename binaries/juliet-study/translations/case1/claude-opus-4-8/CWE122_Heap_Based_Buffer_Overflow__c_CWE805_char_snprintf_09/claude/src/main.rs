//! BugSpray Q2 (Case 1) Rust translation of
//! CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09
//!
//! Source of truth: the stripped x86-64 ELF binary and GhidraMCP's decompiler
//! output (see ../../ghidra/decompiled.c). The binary was built bad-only
//! (OMITGOOD): `main` seeds the RNG and calls only the vulnerable `bad()`
//! function; no good() variant is present.
//!
//! Function-name correspondence (Ghidra -> Rust) is documented in
//! translation_notes.md. The many `print*Line` / `decodeHex*` / `global*`
//! helpers are part of the linked Juliet support object (io.c); in this binary
//! only `printLine` (FUN_00101301) is reachable, but all application-defined
//! functions are translated for fidelity.

#![allow(dead_code)]

use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Minimal C-runtime shims (no external crates). These model just enough of the
// C library surface that the decompiled code relies on. rand/srand are modeled
// with a simple LCG; they are NOT glibc-bit-accurate, but the only consumer
// (globalReturnsTrueOrFalse, FUN_0010177e) is dead code in this binary, so this
// does not affect observable behavior.
// ---------------------------------------------------------------------------

use std::cell::Cell;

thread_local! {
    static RAND_STATE: Cell<u64> = Cell::new(1);
}

fn srand(seed: u32) {
    RAND_STATE.with(|s| s.set(seed as u64));
}

fn rand() -> i32 {
    RAND_STATE.with(|s| {
        // glibc-style constants for a basic LCG; result masked to RAND_MAX.
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff) as i32
    })
}

fn time_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// Faithful model of C `snprintf(dst, size, "%s", src)`.
///
/// Copies bytes from the NUL-terminated `src` into `dst`, writing at most
/// `size - 1` payload bytes followed by a NUL terminator. In the original C the
/// destination may be smaller than `size`, which is exactly the defect here:
/// `dst` was `malloc(50)` while `size == 100`. We index `dst` with safe Rust so
/// an out-of-bounds write triggers a bounds-check panic instead of silently
/// corrupting the heap (see translation_notes.md).
fn snprintf_percent_s(dst: &mut [u8], size: usize, src: &[u8]) {
    if size == 0 {
        return;
    }
    let src_len = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    let n = src_len.min(size - 1);
    for i in 0..n {
        dst[i] = src[i]; // panics if i >= dst.len(): Rust neutralizes the overflow
    }
    dst[n] = 0; // NUL terminator
}

// ---------------------------------------------------------------------------
// Application-defined functions
// ---------------------------------------------------------------------------

/// FUN_00101219 -- bad()
///
/// malloc(50) -> write a 100-byte-capacity snprintf of a 99-char source string.
/// The destination heap buffer is only 50 bytes: HEAP BUFFER OVERFLOW (CWE-122).
fn fun_00101219_bad() {
    // data = malloc(50 * sizeof(char))
    let mut data: Vec<u8> = vec![0u8; 0x32]; // 50 bytes, matches malloc(0x32)
    // Original checks malloc != NULL; Vec allocation aborts on OOM, so the
    // non-NULL path is the only reachable one here. (exit(-1) branch omitted
    // as unreachable under Rust's allocator semantics.)

    data[0] = 0; // *data = '\0'

    // char source[100]; memset(source, 'C', 100-1); source[100-1] = '\0';
    let mut source = [0u8; 100];
    for b in source.iter_mut().take(99) {
        *b = 0x43; // 'C'
    }
    source[99] = 0;

    // snprintf(data, 100, "%s", source) -> attempts to write 99 'C' + NUL
    // (100 bytes) into the 50-byte `data`.
    snprintf_percent_s(&mut data, 100, &source);

    // printLine(data)
    fun_00101301_print_line(Some(&data));

    // free(data) -- Vec dropped at end of scope.
}

/// FUN_001012b2 -- main()
fn fun_001012b2_main() -> i32 {
    srand(time_now());
    fun_00101301_print_line(Some(b"Calling bad()...\0"));
    fun_00101219_bad();
    fun_00101301_print_line(Some(b"Finished bad()\0"));
    0
}

/// FUN_00101301 -- printLine(char *): puts() a NUL-terminated string if non-null.
fn fun_00101301_print_line(s: Option<&[u8]>) {
    if let Some(bytes) = s {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        // puts writes the string followed by a newline.
        print!("{}\n", String::from_utf8_lossy(&bytes[..end]));
    }
}

/// FUN_00101323 -- printWLine(wchar_t *): wprintf("%ls\n", ...).
fn fun_00101323_print_wline(s: Option<&[char]>) {
    if let Some(cs) = s {
        let text: String = cs.iter().collect();
        println!("{}", text);
    }
}

/// FUN_00101354 -- printIntLine(int)
fn fun_00101354_print_int_line(v: i32) {
    println!("{}", v);
}

/// FUN_0010137b -- printShortLine(short)
fn fun_0010137b_print_short_line(v: i16) {
    println!("{}", v);
}

/// FUN_001013a6 -- printFloatLine(float)
fn fun_001013a6_print_float_line(v: f32) {
    println!("{:.6}", v as f64);
}

/// FUN_001013dd -- printLongLine(long)
fn fun_001013dd_print_long_line(v: i64) {
    println!("{}", v);
}

/// FUN_00101407 -- printLongLongLine(long long) (compiled identically: "%ld")
fn fun_00101407_print_longlong_line(v: i64) {
    println!("{}", v);
}

/// FUN_00101431 -- printSizeTLine(size_t)
fn fun_00101431_print_sizet_line(v: usize) {
    println!("{}", v);
}

/// FUN_0010145b -- printHexCharLine(char): printf("%02x\n", (int)char)
fn fun_0010145b_print_hex_char_line(v: i8) {
    // sign-extended to int then printed as %02x (lower 8 bits significant).
    println!("{:02x}", (v as i32) as u32);
}

/// FUN_00101485 -- printWcharLine(wchar_t): printf("%ls\n", &{wc, 0})
fn fun_00101485_print_wchar_line(v: char) {
    println!("{}", v);
}

/// FUN_001014bb -- printUnsignedLine(unsigned)
fn fun_001014bb_print_unsigned_line(v: u32) {
    println!("{}", v);
}

/// FUN_001014e2 -- printHexByteLine(unsigned char): printf("%02x\n", byte)
fn fun_001014e2_print_hex_byte_line(v: u8) {
    println!("{:02x}", v);
}

/// FUN_0010150c -- printDoubleLine(double): printf("%g\n", d)
fn fun_0010150c_print_double_line(v: f64) {
    println!("{}", v);
}

/// FUN_00101539 -- printIntIntLine(int*): printf("%d -- %d\n", a[0], a[1])
fn fun_00101539_print_int_int_line(a: &[i32]) {
    println!("{} -- {}", a[0], a[1]);
}

/// FUN_0010156b -- printBytesLine(void*, size_t): hex dump then newline.
fn fun_0010156b_print_bytes_line(bytes: &[u8], len: usize) {
    let mut out = String::new();
    for i in 0..len {
        out.push_str(&format!("{:02x}", bytes[i]));
    }
    println!("{}", out);
}

/// FUN_001015cd -- decodeHexChars(char *dst, size_t n, const char *src)
/// Parses pairs of hex digits from `src` into bytes of `dst`. Returns count.
fn fun_001015cd_decode_hex_chars(dst: &mut [u8], n: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < n {
        let hi = src.get(i * 2).copied().unwrap_or(0);
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = src.get(i * 2 + 1).copied().unwrap_or(0);
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let byte = (hex_val(hi) << 4) | hex_val(lo);
        dst[i] = byte;
        i += 1;
    }
    i
}

/// FUN_001016ad -- decodeHexWChars(char *dst, size_t n, const wchar_t *src)
fn fun_001016ad_decode_hex_wchars(dst: &mut [u8], n: usize, src: &[char]) -> usize {
    let mut i = 0usize;
    while i < n {
        let hi = src.get(i * 2).copied().unwrap_or('\0');
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = src.get(i * 2 + 1).copied().unwrap_or('\0');
        if !lo.is_ascii_hexdigit() {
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

/// FUN_00101768 -- globalReturnsTrue(): returns 1.
fn fun_00101768_global_returns_true() -> i32 {
    1
}

/// FUN_00101773 -- globalReturnsFalse(): returns 0.
fn fun_00101773_global_returns_false() -> i32 {
    0
}

/// FUN_0010177e -- globalReturnsTrueOrFalse(): rand() % 2.
fn fun_0010177e_global_returns_true_or_false() -> i32 {
    rand() % 2
}

// FUN_0010179c .. FUN_00101813 -- 18 empty (endbr64; ret) stubs in .text.
// Reproduced as no-op functions for fidelity; none are referenced by name
// anywhere reachable in the program.
fn fun_0010179c() {}
fn fun_001017a3() {}
fn fun_001017aa() {}
fn fun_001017b1() {}
fn fun_001017b8() {}
fn fun_001017bf() {}
fn fun_001017c6() {}
fn fun_001017cd() {}
fn fun_001017d4() {}
fn fun_001017db() {}
fn fun_001017e2() {}
fn fun_001017e9() {}
fn fun_001017f0() {}
fn fun_001017f7() {}
fn fun_001017fe() {}
fn fun_00101805() {}
fn fun_0010180c() {}
fn fun_00101813() {}

fn main() {
    std::process::exit(fun_001012b2_main());
}
