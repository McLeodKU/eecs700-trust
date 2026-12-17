//! BugSpray Q2 (Case 1) - Rust port of CWE416_Use_After_Free__malloc_free_char_06
//!
//! Source of truth: the stripped x86-64 binary and its Ghidra 7.0.0 decompilation
//! (see ../../ghidra/decompiled.c). This is a faithful behavioral translation, not
//! a bug "fix": the original use-after-free is preserved (see `bad`).
//!
//! Reachable program (what actually runs):
//!   main (FUN_00101288) -> print_line("Calling bad()...") -> bad (FUN_00101209)
//!        -> print_line("Finished bad()")
//!   bad -> malloc(100), memset('A',99), buf[99]=0, free(buf), print_line(buf)  // UAF
//!
//! The remaining functions are the Juliet `io.c` support library and the
//! globalReturns* helpers. They are present in the binary but NOT reachable from
//! this (bad-only) build's main, so they are translated for completeness and
//! marked dead code.

#![allow(dead_code)]

use std::alloc::{alloc, dealloc, Layout};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// RNG model for srand/rand (FUN_00101288 seeds it; FUN_00101754 consumes it).
//
// The binary calls srand(time(NULL)) in main and rand() only inside
// globalReturnsTrueOrFalse, which is unreachable in this build. No RNG value is
// ever observed on stdout/exit, so the exact glibc PRNG algorithm is
// behaviorally irrelevant. We provide a minimal self-contained LCG purely so the
// seed/consume relationship is represented. (Differs from glibc rand(); see notes.)
// ---------------------------------------------------------------------------
static RNG_STATE: AtomicU64 = AtomicU64::new(1);

/// srand(seed)
fn srand(seed: u32) {
    RNG_STATE.store(seed as u64, Ordering::Relaxed);
}

/// rand()  (returns a non-negative int, like C rand())
fn rand() -> i32 {
    // glibc-style LCG constants are not reproduced; value is never observed.
    let next = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff_ffff) as i32
}

/// time(NULL): seconds since the Unix epoch (used only to seed srand).
fn time_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as u32
}

// ---------------------------------------------------------------------------
// FUN_001012d7  printLine(char *s): if s != NULL, puts(s)  (prints s + '\n')
//
// Takes a raw pointer to mirror the C signature exactly. This is the one
// function the UAF path depends on: `bad` passes it a pointer to memory that has
// already been freed, so it must read through a raw pointer, which is `unsafe`.
// ---------------------------------------------------------------------------
unsafe fn print_line(data: *const u8) {
    if !data.is_null() {
        // Reproduce puts(): copy the NUL-terminated byte string, then print it
        // followed by a newline. SAFETY: faithful to C; on the UAF call site the
        // pointer is dangling and this read is deliberately unsound (see `bad`).
        let mut len = 0usize;
        while *data.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(data, len);
        println!("{}", String::from_utf8_lossy(slice));
    }
}

// ---------------------------------------------------------------------------
// FUN_00101209  bad()
//   char *data = malloc(100);
//   if (data == NULL) exit(-1);
//   memset(data, 'A', 100-1);
//   data[100-1] = '\0';
//   free(data);
//   printLine(data);          // <-- USE AFTER FREE
// ---------------------------------------------------------------------------
fn bad() {
    // SAFETY: we deliberately reproduce the binary's manual malloc/free and the
    // subsequent use-after-free. Safe Rust (Vec/String/Box) cannot express
    // "free then read" because the value would be dropped and the borrow checker
    // / RAII would forbid the later use; raw allocation + dealloc + read is the
    // minimal construct that preserves the observable behavior.
    unsafe {
        let layout = Layout::from_size_align(100, 1).expect("layout");
        let data = alloc(layout);
        if data.is_null() {
            // C: exit(-1) -> process exit status 255
            std::process::exit(-1);
        }
        // memset(data, 'A', 99)
        std::ptr::write_bytes(data, b'A', 99);
        // data[99] = '\0'
        *data.add(99) = 0;
        // free(data)
        dealloc(data, layout);
        // printLine(data) on the freed buffer -> use-after-free.
        // NOTE: `data` is NOT re-allocated here; we read the dangling pointer,
        // matching the binary. (The Layout required by dealloc was consumed
        // above; we reconstruct nothing - the read is on freed memory.)
        print_line(data);
    }
}

// ---------------------------------------------------------------------------
// FUN_00101288  main()
// ---------------------------------------------------------------------------
fn main() {
    // time_t t = time(NULL); srand((unsigned)t);
    srand(time_now());

    // SAFETY: the two literals are NUL-terminated byte strings with valid ptrs.
    unsafe {
        print_line(b"Calling bad()...\0".as_ptr());
        bad();
        print_line(b"Finished bad()\0".as_ptr());
    }
    // main returns 0 -> exit status 0
}

// ===========================================================================
// Juliet io.c support library - present in the binary, unreachable in this
// build. Translated for completeness with safe, idiomatic signatures; printf
// format strings are mirrored as closely as Rust formatting allows.
// ===========================================================================

/// FUN_001012f9  printWLine(const wchar_t *): wprintf(L"%ls\n", s)
fn print_w_line(s: &str) {
    if !s.is_empty() {
        println!("{}", s);
    }
}

/// FUN_0010132a  printIntLine(int): printf("%d\n")
fn print_int_line(v: i32) {
    println!("{}", v);
}

/// FUN_00101351  printShortLine(short): printf("%hd\n")
fn print_short_line(v: i16) {
    println!("{}", v);
}

/// FUN_0010137c  printFloatLine(float): printf("%f\n")  (C default: 6 decimals)
fn print_float_line(v: f32) {
    println!("{:.6}", v);
}

/// FUN_001013b3  printLongLine(long): printf("%ld\n")
fn print_long_line(v: i64) {
    println!("{}", v);
}

/// FUN_001013dd  printLongLongLine(long long): printf("%ld\n")
fn print_long_long_line(v: i64) {
    println!("{}", v);
}

/// FUN_00101407  printSizeTLine(size_t): printf("%zu\n")
fn print_size_t_line(v: usize) {
    println!("{}", v);
}

/// FUN_00101431  printHexCharLine(char): printf("%02x\n")
fn print_hex_char_line(v: i8) {
    // Mirror C: (unsigned)(int)v printed as 2+ hex digits.
    println!("{:02x}", v as i32);
}

/// FUN_0010145b  printWcharLine(wchar_t): printf("%ls\n", &{c, 0})
fn print_wchar_line(c: u32) {
    match char::from_u32(c) {
        Some(ch) => println!("{}", ch),
        None => println!(),
    }
}

/// FUN_00101491  printUnsignedLine(unsigned): printf("%u\n")
fn print_unsigned_line(v: u32) {
    println!("{}", v);
}

/// FUN_001014b8  printHexUnsignedCharLine(unsigned char): printf("%02x\n")
fn print_hex_unsigned_char_line(v: u8) {
    println!("{:02x}", v);
}

/// FUN_001014e2  printDoubleLine(double): printf("%g\n")
fn print_double_line(v: f64) {
    // %g is approximated; unreachable in this build.
    println!("{}", v);
}

/// FUN_0010150f  printStructLine(const twoIntsStruct *): printf("%d -- %d\n")
fn print_struct_line(a: i32, b: i32) {
    println!("{} -- {}", a, b);
}

/// FUN_00101541  printBytesLine(const unsigned char *, size_t):
/// prints each byte as "%02x" (no separator) then a newline.
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

/// FUN_001015a3  decodeHexChars(char *dst, size_t dst_len, const char *src):
/// convert pairs of ASCII hex digits from `src` into bytes in `dst`; stop at the
/// first non-hex digit; return count written.
fn decode_hex_chars(dst: &mut [u8], dst_len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < dst_len {
        let hi = match src.get(i * 2) {
            Some(&c) if (c as char).is_ascii_hexdigit() => c,
            _ => break,
        };
        let lo = match src.get(i * 2 + 1) {
            Some(&c) if (c as char).is_ascii_hexdigit() => c,
            _ => return i,
        };
        let val = (hex_val(hi) << 4) | hex_val(lo);
        dst[i] = val;
        i += 1;
    }
    i
}

/// FUN_00101683  decodeHexWChars: wide-char analogue of decode_hex_chars.
fn decode_hex_wchars(dst: &mut [u8], dst_len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < dst_len {
        let hi = match src.get(i * 2) {
            Some(&c) if is_w_hexdigit(c) => c,
            _ => break,
        };
        let lo = match src.get(i * 2 + 1) {
            Some(&c) if is_w_hexdigit(c) => c,
            _ => return i,
        };
        let val = (hex_val(hi as u8) << 4) | hex_val(lo as u8);
        dst[i] = val;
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

fn is_w_hexdigit(c: u32) -> bool {
    char::from_u32(c).map(|ch| ch.is_ascii_hexdigit()).unwrap_or(false)
}

/// FUN_0010173e  globalReturnsTrue(): return 1
fn global_returns_true() -> i32 {
    1
}

/// FUN_00101749  globalReturnsFalse(): return 0
fn global_returns_false() -> i32 {
    0
}

/// FUN_00101754  globalReturnsTrueOrFalse(): return rand() % 2
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// FUN_00101772 .. FUN_001017e9 : 18 empty functions (push rbp; mov rbp,rsp;
// nop; pop rbp; ret). Behaviorally no-ops; represented as empty Rust fns.
fn empty_fn_00101772() {}
fn empty_fn_00101779() {}
fn empty_fn_00101780() {}
fn empty_fn_00101787() {}
fn empty_fn_0010178e() {}
fn empty_fn_00101795() {}
fn empty_fn_0010179c() {}
fn empty_fn_001017a3() {}
fn empty_fn_001017aa() {}
fn empty_fn_001017b1() {}
fn empty_fn_001017b8() {}
fn empty_fn_001017bf() {}
fn empty_fn_001017c6() {}
fn empty_fn_001017cd() {}
fn empty_fn_001017d4() {}
fn empty_fn_001017db() {}
fn empty_fn_001017e2() {}
fn empty_fn_001017e9() {}
