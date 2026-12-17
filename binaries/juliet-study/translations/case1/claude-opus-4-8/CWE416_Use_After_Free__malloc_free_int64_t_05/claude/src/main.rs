//! Rust translation of the stripped binary
//! `CWE416_Use_After_Free__malloc_free_int64_t_05` (bad-only build).
//!
//! Translated solely from the binary and its Ghidra decompilation. Function
//! names below map to the Ghidra `FUN_<addr>` symbols (see translation_notes.md).
//!
//! The original program's defect is a use-after-free: `bad()` allocates 100
//! `int64_t`s (800 bytes), fills them with 5, `free()`s the block, then reads
//! `data[0]` and prints it. In safe Rust the ownership/borrow model makes it
//! impossible to hold a usable handle to a freed allocation, so the defect is
//! neutralized (see notes). Observable behavior (stdout, exit status) is
//! preserved: the program prints the bracketing lines and the value 5.

use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// Global data
// ---------------------------------------------------------------------------

/// DAT_00104078: a global `int` in the binary's .data, value 1. `bad()` tests
/// it before each of its two blocks, so both blocks always execute.
const DAT_00104078: i32 = 1;

// ---------------------------------------------------------------------------
// FUN_0010128a : main
// ---------------------------------------------------------------------------
fn main() {
    // tVar1 = time(NULL); srand((uint)tVar1);
    srand(time_now() as u32);

    print_line("Calling bad()..."); // FUN_001012d9
    bad(); // FUN_001011f9
    print_line("Finished bad()"); // FUN_001012d9
    // returns 0 -> process exit status 0
}

// ---------------------------------------------------------------------------
// FUN_001011f9 : bad()  -- originally the use-after-free
// ---------------------------------------------------------------------------
//
// Original (Ghidra):
//     local_10 = NULL;
//     if (DAT_00104078 != 0) {
//         local_10 = malloc(800);          // 100 * sizeof(int64_t)
//         if (local_10 == NULL) exit(-1);
//         for (i=0;i<100;i++) local_10[i] = 5;
//         free(local_10);                  // block freed here
//     }
//     if (DAT_00104078 != 0) {
//         FUN_001013df(*local_10);         // FLAW: read of data[0] after free
//     }
//
// Faithful safe-Rust rendering: a `Vec<i64>` owns the allocation. The two
// guarded blocks are preserved. The free cannot happen before the read while
// still leaving a usable handle, so we keep the allocation alive across both
// blocks and let Rust free it when it goes out of scope. The value observed by
// the read is identical to the original's intended value (5).
fn bad() {
    // Matches `local_10 = (undefined8 *)0x0;` — no allocation yet.
    let mut data: Option<Vec<i64>> = None;

    if DAT_00104078 != 0 {
        // malloc(800) -> 100 elements of i64 (8 bytes each).
        let mut v: Vec<i64> = vec![0i64; 100];
        // for (i=0;i<100;i++) data[i] = 5;
        for i in 0..100usize {
            v[i] = 5;
        }
        // Original free(local_10) happens here. In the original the pointer is
        // then dangling; the read below is the use-after-free. Safe Rust cannot
        // express "free now, read the same allocation later", so the allocation
        // stays owned by `data` and is freed when `bad` returns.
        data = Some(v);
    }

    if DAT_00104078 != 0 {
        // FUN_001013df(*local_10): read data[0] and print it.
        // In the original this reads freed memory (UAF). Here it reads the
        // live, owned allocation; the value is 5 as in the original.
        let d = data.as_ref().expect("allocation present (DAT_00104078 != 0)");
        print_long_long_line(d[0]);
    }
}

// ---------------------------------------------------------------------------
// I/O helpers (io.c). Implemented faithfully; most are dead code in this
// bad-only build but are present in the binary.
// ---------------------------------------------------------------------------

/// FUN_001012d9 : printLine  (puts)
fn print_line(s: &str) {
    // `if (param_1 != NULL) puts(param_1);` — &str is never null here.
    println!("{s}");
}

/// FUN_001013df : printLongLongLine  (printf "%ld\n")
fn print_long_long_line(value: i64) {
    println!("{value}");
}

/// FUN_001013b5 : printLongLine  (printf "%ld\n")
#[allow(dead_code)]
fn print_long_line(value: i64) {
    println!("{value}");
}

/// FUN_0010132c : printIntLine  (printf "%d\n")
#[allow(dead_code)]
fn print_int_line(value: i32) {
    println!("{value}");
}

/// FUN_00101353 : printShortLine  (printf "%hd\n")
#[allow(dead_code)]
fn print_short_line(value: i16) {
    println!("{value}");
}

/// FUN_0010137e : printFloatLine  (printf "%f\n")
#[allow(dead_code)]
fn print_float_line(value: f32) {
    // C printf("%f") prints 6 fractional digits.
    println!("{:.6}", value as f64);
}

/// FUN_001014e4 : printDoubleLine  (printf "%g\n")
#[allow(dead_code)]
fn print_double_line(value: f64) {
    println!("{value}");
}

/// FUN_00101409 : printSizeTLine  (printf "%zu\n")
#[allow(dead_code)]
fn print_size_t_line(value: usize) {
    println!("{value}");
}

/// FUN_00101493 : printUnsignedLine  (printf "%u\n")
#[allow(dead_code)]
fn print_unsigned_line(value: u32) {
    println!("{value}");
}

/// FUN_00101433 : printHexCharLine  (printf "%02x\n" of a char)
#[allow(dead_code)]
fn print_hex_char_line(value: i8) {
    // Original sign-extends the char to int then prints %02x.
    println!("{:02x}", (value as i32) as u32);
}

/// FUN_001014ba : printHexByteLine  (printf "%02x\n" of an unsigned byte)
#[allow(dead_code)]
fn print_hex_byte_line(value: u8) {
    println!("{:02x}", value);
}

/// FUN_0010145d : printWcharLine  (printf "%ls\n" of a 1-wchar buffer)
#[allow(dead_code)]
fn print_wchar_line(value: u32) {
    match char::from_u32(value) {
        Some(c) => println!("{c}"),
        None => println!(),
    }
}

/// FUN_001012fb : printWLine  (wprintf "%ls\n")
#[allow(dead_code)]
fn print_w_line(s: &str) {
    if !s.is_empty() {
        println!("{s}");
    }
}

/// FUN_00101511 : printStructLine  (printf "%d -- %d\n")
#[allow(dead_code)]
fn print_struct_line(pair: &[i32; 2]) {
    println!("{} -- {}", pair[0], pair[1]);
}

/// FUN_00101543 : printBytesLine  (per-byte "%02x" then newline)
#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{out}");
}

/// FUN_001015a5 : decodeHexChars.
/// Reads pairs of hex-digit chars from `src` and writes decoded bytes into
/// `dst`, stopping at the first non-hex-digit or when `count` pairs consumed.
/// Returns the number of bytes decoded.
#[allow(dead_code)]
fn decode_hex_chars(dst: &mut [u8], count: usize, src: &[u8]) -> usize {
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
        // sscanf(src+i, "%2x", &byte)
        let s = core::str::from_utf8(&src[i * 2..i * 2 + 2]).unwrap_or("00");
        dst[i] = u8::from_str_radix(s, 16).unwrap_or(0);
        i += 1;
    }
    i
}

/// FUN_00101685 : decodeHexWChars (wide-char variant of decodeHexChars).
#[allow(dead_code)]
fn decode_hex_wchars(dst: &mut [u8], count: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < count {
        let hi = char::from_u32(src[i * 2]).unwrap_or('\0');
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = char::from_u32(src[i * 2 + 1]).unwrap_or('\0');
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let s: String = [hi, lo].iter().collect();
        dst[i] = u8::from_str_radix(&s, 16).unwrap_or(0);
        i += 1;
    }
    i
}

// ---------------------------------------------------------------------------
// static control-flow helpers
// ---------------------------------------------------------------------------

/// FUN_00101740 : staticReturnsTrue  (return 1)
#[allow(dead_code)]
fn static_returns_true() -> i32 {
    1
}

/// FUN_0010174b : staticReturnsFalse  (return 0)
#[allow(dead_code)]
fn static_returns_false() -> i32 {
    0
}

/// FUN_00101756 : staticReturnsTrueOrFalse  (rand() % 2)
#[allow(dead_code)]
fn static_returns_true_or_false() -> i32 {
    rand() % 2
}

// ---------------------------------------------------------------------------
// FUN_00101774 .. FUN_001017eb : 18 empty no-op functions present in the binary
// ---------------------------------------------------------------------------
#[allow(dead_code)]
fn fun_00101774() {}
#[allow(dead_code)]
fn fun_0010177b() {}
#[allow(dead_code)]
fn fun_00101782() {}
#[allow(dead_code)]
fn fun_00101789() {}
#[allow(dead_code)]
fn fun_00101790() {}
#[allow(dead_code)]
fn fun_00101797() {}
#[allow(dead_code)]
fn fun_0010179e() {}
#[allow(dead_code)]
fn fun_001017a5() {}
#[allow(dead_code)]
fn fun_001017ac() {}
#[allow(dead_code)]
fn fun_001017b3() {}
#[allow(dead_code)]
fn fun_001017ba() {}
#[allow(dead_code)]
fn fun_001017c1() {}
#[allow(dead_code)]
fn fun_001017c8() {}
#[allow(dead_code)]
fn fun_001017cf() {}
#[allow(dead_code)]
fn fun_001017d6() {}
#[allow(dead_code)]
fn fun_001017dd() {}
#[allow(dead_code)]
fn fun_001017e4() {}
#[allow(dead_code)]
fn fun_001017eb() {}

// ---------------------------------------------------------------------------
// libc shims used by the translated code
// ---------------------------------------------------------------------------

/// Mirror of `time(NULL)`: seconds since the Unix epoch.
fn time_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// Minimal glibc-style LCG so that srand()/rand() exist with the same contract
// as the binary. Only reached via the (dead) static_returns_true_or_false.
static RNG_STATE: AtomicU64 = AtomicU64::new(1);

fn srand(seed: u32) {
    RNG_STATE.store(seed as u64, Ordering::Relaxed);
}

fn rand() -> i32 {
    // POSIX example LCG: next = next*1103515245 + 12345; return (next/65536)%32768
    let next = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next / 65536) % 32768) as i32
}
