//! Rust translation of the stripped x86-64 binary
//! `CWE124_Buffer_Underwrite__CWE839_negative_08`.
//!
//! Source of truth: the binary + Ghidra's decompilation
//! (see ../../ghidra/decompiled.c). This is a Juliet "bad-only" build:
//! `main` calls only `bad()`; no `good()` variant is present in the binary.
//!
//! The program allocates `int buffer[10]`, computes a NEGATIVE index
//! (`data = -5`), checks only the UPPER bound (`data < 10`), and writes
//! `buffer[data] = 1`. In C this is a stack buffer underwrite
//! (CWE-124 / CWE-839). See `bad()` and translation_notes.md for how Rust's
//! bounds check changes the outcome.

use std::os::raw::{c_int, c_uint};

// ---------------------------------------------------------------------------
// libc bindings (no external crate; std already links libc).
// Used only to reproduce the binary's RNG seeding and its rand()-based helper
// faithfully. None of these affect the observable output of the reachable path.
// ---------------------------------------------------------------------------
extern "C" {
    fn time(tloc: *mut i64) -> i64;
    fn srand(seed: c_uint);
    fn rand() -> c_int;
}

// ===========================================================================
// Juliet io.c helpers (module `io`). Most are unreferenced by the reachable
// path but are genuine application-defined functions in the binary, so they
// are translated here for fidelity.
// ===========================================================================
#[allow(dead_code)]
mod io {
    use super::rand;

    /// FUN_001012bb  printLine: puts(line) when non-null.
    pub fn print_line(line: &str) {
        // In the binary the null check guards a possibly-null char*; a Rust
        // &str is always valid, so the guard is unconditionally true here.
        println!("{line}");
    }

    /// FUN_001012dd  printWLine: wprintf(L"%ls\n", line) when non-null.
    pub fn print_w_line(line: &str) {
        println!("{line}");
    }

    /// FUN_0010130e  printIntLine: printf("%d\n", n).
    pub fn print_int_line(n: i32) {
        println!("{n}");
    }

    /// FUN_00101335  printShortLine: printf("%hd\n", n).
    pub fn print_short_line(n: i16) {
        println!("{n}");
    }

    /// FUN_00101360  printFloatLine: printf("%f\n", (double)n).
    pub fn print_float_line(n: f32) {
        // C "%f" prints 6 fractional digits.
        println!("{:.6}", n as f64);
    }

    /// FUN_00101397  printLongLine: printf("%ld\n", n).
    pub fn print_long_line(n: i64) {
        println!("{n}");
    }

    /// FUN_001013c1  printLongLongLine: printf("%ld\n", n) in the binary.
    pub fn print_long_long_line(n: i64) {
        println!("{n}");
    }

    /// FUN_001013eb  printSizeTLine: printf("%zu\n", n).
    pub fn print_size_t_line(n: usize) {
        println!("{n}");
    }

    /// FUN_00101415  printHexCharLine: printf("%02x\n", (int)(signed char)c).
    pub fn print_hex_char_line(c: i8) {
        // Sign-extend to int then mask to byte, matching "%02x" on a promoted
        // signed char (C prints at least two lowercase hex digits).
        println!("{:02x}", (c as i32) & 0xff);
    }

    /// FUN_0010143f  printWcharLine: printf("%ls\n", &wc) with NUL terminator.
    pub fn print_wchar_line(wc: u32) {
        match char::from_u32(wc) {
            Some(ch) => println!("{ch}"),
            None => println!(),
        }
    }

    /// FUN_00101475  printUnsignedLine: printf("%u\n", n).
    pub fn print_unsigned_line(n: u32) {
        println!("{n}");
    }

    /// FUN_0010149c  printHexByteLine: printf("%02x\n", (unsigned char)b).
    pub fn print_hex_byte_line(b: u8) {
        println!("{b:02x}");
    }

    /// FUN_001014c6  printDoubleLine: printf("%g\n", n).
    pub fn print_double_line(n: f64) {
        // Approximate C "%g" (shortest of %e/%f, up to 6 significant digits).
        println!("{n}");
    }

    /// FUN_001014f3  printStructLine: printf("%d -- %d\n", s.a, s.b).
    pub fn print_struct_line(int_one: i32, int_two: i32) {
        println!("{int_one} -- {int_two}");
    }

    /// FUN_00101525  printBytesLine: hex dump, no separators, trailing newline.
    pub fn print_bytes_line(bytes: &[u8]) {
        let mut out = String::new();
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        println!("{out}");
    }

    /// FUN_00101587  decodeHexChars: parse pairs of ASCII hex digits from
    /// `src` into `dst`, stopping at `count`, at a non-hex digit, or at a
    /// dangling single digit. Returns the number of bytes written.
    pub fn decode_hex_chars(dst: &mut [u8], count: usize, src: &[u8]) -> usize {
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
            let val = (hex_val(hi) << 4) | hex_val(lo);
            dst[i] = val;
            i += 1;
        }
        i
    }

    /// FUN_00101667  decodeHexWChars: wide-char variant of `decode_hex_chars`.
    pub fn decode_hex_wchars(dst: &mut [u8], count: usize, src: &[u32]) -> usize {
        let mut i = 0usize;
        while i < count {
            let hi = src[i * 2];
            if !is_w_xdigit(hi) {
                break;
            }
            let lo = src[i * 2 + 1];
            if !is_w_xdigit(lo) {
                return i;
            }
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

    fn is_w_xdigit(wc: u32) -> bool {
        (wc as u8 as u32 == wc) && (wc as u8).is_ascii_hexdigit()
    }

    /// FUN_00101722  globalReturnsTrue.
    pub fn global_returns_true() -> i32 {
        1
    }

    /// FUN_0010172d  globalReturnsFalse.
    pub fn global_returns_false() -> i32 {
        0
    }

    /// FUN_00101738  globalReturnsTrueOrFalse: rand() % 2 (libc RNG).
    pub fn global_returns_true_or_false() -> i32 {
        // SAFETY: calling libc rand(); no preconditions, no aliasing. Kept to
        // match the binary's exact RNG rather than substituting another one.
        unsafe { rand() % 2 }
    }
}

// ===========================================================================
// Static helpers used by the testcase control flow.
// ===========================================================================

/// FUN_001011c9  staticReturnsTrue.
fn static_returns_true() -> i32 {
    1
}

/// FUN_001011d4  staticReturnsFalse (present in the binary, unused by `bad`).
#[allow(dead_code)]
fn static_returns_false() -> i32 {
    0
}

// ===========================================================================
// FUN_001011df  bad()
//
// Original decompiled logic:
//   data = -1;
//   if (staticReturnsTrue()) data = -5;        // negative index source
//   if (staticReturnsTrue()) {
//       int buffer[10] = {0};
//       if (data < 10) {                        // ONLY the upper bound checked
//           buffer[data] = 1;                   // CWE-124/CWE-839 underwrite
//           for (i=0..10) printIntLine(buffer[i]);
//       } else {
//           printLine("ERROR: Array index is negative.");
//       }
//   }
// ===========================================================================
fn bad() {
    let mut data: i32 = -1;

    // First guard: staticReturnsTrue() is always true, so data becomes -5.
    if static_returns_true() != 0 {
        data = -5;
    }

    // Second guard: always true.
    if static_returns_true() != 0 {
        // `int buffer[10]` zero-initialized: exactly 10 x 4 bytes, matching the
        // 40-byte stack region (local_38[16] + local_28[16] + local_18[8]).
        let mut buffer: [i32; 10] = [0; 10];

        // The binary checks ONLY `data < 10` (signed), never a lower bound.
        // With data = -5 this is true, so the write below is reached.
        if data < 10 {
            // Faithful transcription of `buffer[data] = 1`.
            //
            // In C this indexes 5 ints BEFORE the buffer (a stack underwrite).
            // In safe Rust, arrays index by usize, so the negative value is
            // converted with `as usize`, becoming a huge out-of-range index;
            // the compiler-inserted bounds check then panics deterministically
            // instead of silently corrupting adjacent stack memory.
            buffer[data as usize] = 1;

            for i in 0..10 {
                io::print_int_line(buffer[i]);
            }
        } else {
            io::print_line("ERROR: Array index is negative.");
        }
    }
}

// ===========================================================================
// FUN_0010126c  main(): seed RNG, announce, run bad(), announce.
// ===========================================================================
fn main() {
    // SAFETY: reproduce the binary's `srand(time(NULL))` seeding exactly.
    // These calls have no observable effect on this program's output (the
    // reachable path never consumes the RNG), but are translated for fidelity.
    unsafe {
        let t = time(std::ptr::null_mut());
        srand(t as c_uint);
    }

    io::print_line("Calling bad()...");
    bad();
    io::print_line("Finished bad()");
}
