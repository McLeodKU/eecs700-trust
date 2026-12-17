//! Direct Rust recompilation of the stripped binary
//! `CWE124_Buffer_Underwrite__CWE839_negative_08` (ELF x86-64 PIE).
//!
//! Produced for BugSpray Q2, Case 2: binary -> (Ghidra machine-level views only)
//! -> Rust. No decompiler output was used; this was written from disassembly,
//! strings, data and xrefs only.
//!
//! Function/address correspondence (see ghidra/function_inventory.csv):
//!   FUN_001011df  -> bad
//!   FUN_0010126c  -> main (entry logic)
//!   FUN_001011c9  -> static_returns_true
//!   FUN_001011d4  -> static_returns_false
//!   FUN_001012bb  -> print_line
//!   FUN_0010130e  -> print_int_line
//!   ... (remaining print/decode/global helpers below)
//!
//! Most helpers are unreferenced by the executed path (only main, bad,
//! static_returns_true, print_line and print_int_line run) but are present in
//! the binary's .text and are reproduced for completeness.

#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// C runtime shims (rand/srand/time) recovered from calls in main() and
// global_returns_true_or_false(). Implemented with std only. The RNG is a
// simplified LCG; it is only ever consumed by global_returns_true_or_false(),
// which this program never calls, so its exact sequence is not observable.
// ---------------------------------------------------------------------------

static RNG_STATE: AtomicU64 = AtomicU64::new(1);

fn c_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn c_srand(seed: u64) {
    RNG_STATE.store(seed.wrapping_add(1) & 0xffff_ffff, Ordering::Relaxed);
}

fn c_rand() -> i32 {
    // glibc-style LCG step producing a non-negative 31-bit value.
    let next = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff_ffff) as i32
}

// ---------------------------------------------------------------------------
// FUN_001011c9 / FUN_001011d4: staticReturnsTrue / staticReturnsFalse
// Return int 1 / 0. Kept as i32 so the `!= 0` test mirrors `TEST EAX,EAX`.
// ---------------------------------------------------------------------------

fn static_returns_true() -> i32 {
    1
}

fn static_returns_false() -> i32 {
    0
}

// ---------------------------------------------------------------------------
// FUN_00101722 / FUN_0010172d / FUN_00101738
// globalReturnsTrue / globalReturnsFalse / globalReturnsTrueOrFalse
// ---------------------------------------------------------------------------

fn global_returns_true() -> i32 {
    1
}

fn global_returns_false() -> i32 {
    0
}

fn global_returns_true_or_false() -> i32 {
    c_rand() % 2
}

// ---------------------------------------------------------------------------
// std_testcase_io print helpers (FUN_001012bb .. FUN_001014f3, FUN_00101525)
// ---------------------------------------------------------------------------

/// FUN_001012bb printLine(const char *): puts() when non-NULL.
fn print_line(line: &str) {
    println!("{}", line);
}

/// FUN_001012dd printWLine(const wchar_t *): wprintf(L"%ls\n", ...).
fn print_w_line(line: &str) {
    println!("{}", line);
}

/// FUN_0010130e printIntLine(int): printf("%d\n", n).
fn print_int_line(n: i32) {
    println!("{}", n);
}

/// FUN_00101335 printShortLine(short): printf("%hd\n", n).
fn print_short_line(n: i16) {
    println!("{}", n);
}

/// FUN_00101360 printFloatLine(float): printf("%f\n", (double)n).
fn print_float_line(n: f32) {
    println!("{:.6}", n as f64);
}

/// FUN_00101397 printLongLine(long): printf("%ld\n", n).
fn print_long_line(n: i64) {
    println!("{}", n);
}

/// FUN_001013c1 printLongLongLine: printf("%ld\n", n) in this binary.
fn print_long_long_line(n: i64) {
    println!("{}", n);
}

/// FUN_001013eb printSize_tLine: printf("%zu\n", n).
fn print_size_t_line(n: u64) {
    println!("{}", n);
}

/// FUN_00101415 printHexCharLine(char): printf("%02x\n", (signed char)c).
fn print_hex_char_line(c: i8) {
    println!("{:02x}", (c as i32) & 0xff);
}

/// FUN_0010143f printWcharLine(int): builds {value, 0} and printf("%ls\n", &it).
fn print_wchar_line(c: i32) {
    match char::from_u32(c as u32) {
        Some(ch) => println!("{}", ch),
        None => println!(),
    }
}

/// FUN_00101475 printUnsignedLine(unsigned): printf("%u\n", n).
fn print_unsigned_line(n: u32) {
    println!("{}", n);
}

/// FUN_0010149c printHexUnsignedCharLine(unsigned char): printf("%02x\n", c).
fn print_hex_unsigned_char_line(c: u8) {
    println!("{:02x}", c);
}

/// FUN_001014c6 printDoubleLine(double): printf("%g\n", n).
fn print_double_line(n: f64) {
    println!("{}", n);
}

/// FUN_001014f3 printStructLine(const twoIntsStruct *): printf("%d -- %d\n", a, b).
fn print_struct_line(a: i32, b: i32) {
    println!("{} -- {}", a, b);
}

/// FUN_00101525 printBytesLine(const unsigned char *, size_t):
/// printf("%02x", b) for each byte, then puts("").
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for &b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

// ---------------------------------------------------------------------------
// FUN_00101587 decodeHexChars / FUN_00101667 decodeHexWChars
// Parse pairs of hex digits from `src` into bytes of `dst` while both
// characters are hex digits and the destination is not full. Returns the
// number of bytes written. Reproduced from the disassembly; unreferenced by
// the executed path.
// ---------------------------------------------------------------------------

fn decode_hex_chars(dst: &mut [u8], src: &[u8]) -> usize {
    let dst_len = dst.len();
    let mut i = 0usize;
    loop {
        if i >= dst_len {
            break;
        }
        let c0 = src.get(2 * i).copied().unwrap_or(0);
        let c1 = src.get(2 * i + 1).copied().unwrap_or(0);
        if !c0.is_ascii_hexdigit() || !c1.is_ascii_hexdigit() {
            break;
        }
        let hi = (c0 as char).to_digit(16).unwrap();
        let lo = (c1 as char).to_digit(16).unwrap();
        dst[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

fn decode_hex_wchars(dst: &mut [u8], src: &[char]) -> usize {
    let dst_len = dst.len();
    let mut i = 0usize;
    loop {
        if i >= dst_len {
            break;
        }
        let c0 = src.get(2 * i).copied().unwrap_or('\0');
        let c1 = src.get(2 * i + 1).copied().unwrap_or('\0');
        if !c0.is_ascii_hexdigit() || !c1.is_ascii_hexdigit() {
            break;
        }
        let hi = c0.to_digit(16).unwrap();
        let lo = c1.to_digit(16).unwrap();
        dst[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

// ---------------------------------------------------------------------------
// Empty .text stub functions (FUN_00101756 .. FUN_001017cd): each is just
// `push rbp; nop; pop rbp; ret` in the binary, i.e. an empty-bodied function.
// ---------------------------------------------------------------------------

fn stub_00101756() {}
fn stub_0010175d() {}
fn stub_00101764() {}
fn stub_0010176b() {}
fn stub_00101772() {}
fn stub_00101779() {}
fn stub_00101780() {}
fn stub_00101787() {}
fn stub_0010178e() {}
fn stub_00101795() {}
fn stub_0010179c() {}
fn stub_001017a3() {}
fn stub_001017aa() {}
fn stub_001017b1() {}
fn stub_001017b8() {}
fn stub_001017bf() {}
fn stub_001017c6() {}
fn stub_001017cd() {}

// ---------------------------------------------------------------------------
// FUN_001011df: bad()
//
// Recovered control flow:
//   int data = -1;                       // MOV [rbp-4], 0xffffffff
//   if (static_returns_true()) data = -5;// 0xfffffffb
//   if (static_returns_true()) {
//       int buffer[10] = {0};            // 40-byte stack buffer, zeroed
//       if (data > 9) {                  // CMP data,9 ; JG  (signed)
//           print_line("ERROR: Array index is negative.");
//       } else {
//           buffer[data] = 1;            // SINK: no minimum-bound check
//           for (j=0; j<=9; j++) print_int_line(buffer[j]);
//       }
//   }
//
// CWE839/CWE124: `data` is -5 at the sink; only the upper bound (data > 9) is
// checked, so the original C writes buffer[-5] -> stack buffer underwrite.
// ---------------------------------------------------------------------------

fn bad() {
    let mut data: i32 = -1;
    if static_returns_true() != 0 {
        data = -5;
    }
    if static_returns_true() != 0 {
        // int buffer[10] = { 0 };  (exactly 10 i32 elements, matching the
        // 40-byte zeroed stack region at [rbp-0x30..rbp-0x08] in the binary)
        let mut buffer: [i32; 10] = [0; 10];
        if data > 9 {
            print_line("ERROR: Array index is negative.");
        } else {
            // Faithful translation of `buffer[data] = 1;` with signed `data`.
            // In the binary `data` is sign-extended (CDQE) and used as a
            // negative array offset -> out-of-bounds write below `buffer`.
            // In safe Rust the index is `data as usize`; for data = -5 this is
            // a huge value, so the bounds check panics instead of silently
            // corrupting memory. The defect is NEUTRALIZED here (see notes).
            buffer[data as usize] = 1;
            for j in 0..10 {
                print_int_line(buffer[j]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// FUN_0010126c: main()
//   srand(time(0));
//   print_line("Calling bad()...");
//   bad();
//   print_line("Finished bad()");
//   return 0;
// ---------------------------------------------------------------------------

fn main() {
    c_srand(c_time());
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}
