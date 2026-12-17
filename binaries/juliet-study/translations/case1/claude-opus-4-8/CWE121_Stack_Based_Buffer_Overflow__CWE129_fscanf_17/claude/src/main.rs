//! Rust translation of the stripped x86-64 binary
//! `CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_17`.
//!
//! Source of truth: the binary + Ghidra decompilation only (see ../ghidra/decompiled.c).
//! The binary is a "bad-only" Juliet build: `main` (FUN_0010128d) calls only `bad`
//! (FUN_001011d9). The remaining functions are the Juliet io.c helper routines that
//! are linked in but never reached; they are translated for completeness and marked
//! `#[allow(dead_code)]`.
//!
//! Vulnerability (CWE-121 / CWE-129): `bad` reads an array index from stdin with
//! `fscanf("%d")`, validates only that it is non-negative, then writes
//! `data[index] = 1` into a 10-element stack array. An index >= 10 overflows the
//! stack buffer in the original C. See translation_notes.md for how Rust handles it.

use std::io::{self, Read, Write};

// ---------------------------------------------------------------------------
// io.c print helpers
// ---------------------------------------------------------------------------

/// printLine (FUN_001012dc): `if (s) puts(s);` — prints the line to stdout.
fn print_line(s: &str) {
    println!("{s}");
}

/// printWLine (FUN_001012fe): wide-string line. Rust strings are already Unicode.
#[allow(dead_code)]
fn print_w_line(s: &str) {
    if !s.is_empty() {
        println!("{s}");
    }
}

/// printIntLine (FUN_0010132f): `printf("%d\n", v)`.
fn print_int_line(v: i32) {
    println!("{v}");
}

/// printShortLine (FUN_00101356): `printf("%hd\n", v)`.
#[allow(dead_code)]
fn print_short_line(v: i16) {
    println!("{v}");
}

/// printFloatLine (FUN_00101381): `printf("%f\n", v)` (C "%f" => 6 decimals).
#[allow(dead_code)]
fn print_float_line(v: f32) {
    println!("{:.6}", v as f64);
}

/// printLongLine (FUN_001013b8): `printf("%ld\n", v)`.
#[allow(dead_code)]
fn print_long_line(v: i64) {
    println!("{v}");
}

/// printLongLongLine (FUN_001013e2): `printf("%ld\n", v)` (same format as long).
#[allow(dead_code)]
fn print_long_long_line(v: i64) {
    println!("{v}");
}

/// printSizeTLine (FUN_0010140c): `printf("%zu\n", v)`.
#[allow(dead_code)]
fn print_size_t_line(v: usize) {
    println!("{v}");
}

/// printHexCharLine (FUN_00101436): `printf("%02x\n", (char)v)`.
#[allow(dead_code)]
fn print_hex_char_line(v: i8) {
    // C promotes (char) through int, so a negative char prints 8 hex digits.
    println!("{:02x}", v as i32 as u32);
}

/// printWcharLine (FUN_00101460): `printf("%ls\n", &wchar)` for a single wchar_t.
#[allow(dead_code)]
fn print_wchar_line(v: u32) {
    match char::from_u32(v) {
        Some(c) => println!("{c}"),
        None => println!(),
    }
}

/// printUnsignedLine (FUN_00101496): `printf("%u\n", v)`.
#[allow(dead_code)]
fn print_unsigned_line(v: u32) {
    println!("{v}");
}

/// printHexByteLine (FUN_001014bd): `printf("%02x\n", (unsigned char)v)`.
#[allow(dead_code)]
fn print_hex_byte_line(v: u8) {
    println!("{v:02x}");
}

/// printDoubleLine (FUN_001014e7): `printf("%g\n", v)`.
#[allow(dead_code)]
fn print_double_line(v: f64) {
    // Approximation of C "%g" default (6 significant digits, trimmed).
    println!("{v}");
}

/// printStructLine (FUN_00101514): `printf("%d -- %d\n", a, b)`.
#[allow(dead_code)]
fn print_struct_line(a: i32, b: i32) {
    println!("{a} -- {b}");
}

/// printBytes (FUN_00101546): print `len` bytes as lowercase hex, then a newline.
#[allow(dead_code)]
fn print_bytes(bytes: &[u8]) {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    println!("{out}");
}

/// decodeHexChars (FUN_001015a8): decode pairs of hex chars from `src` into `dst`
/// until a non-hex char is seen or `count` bytes are produced; returns bytes written.
/// Dead code in this binary (never called by `bad`). Translated faithfully from the
/// decompilation's structure using safe slice access.
#[allow(dead_code)]
fn decode_hex_chars(dst: &mut [u8], count: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < count {
        let hi = match src.get(i * 2) {
            Some(&c) if (c as char).is_ascii_hexdigit() => c,
            _ => break,
        };
        let lo = match src.get(i * 2 + 1) {
            Some(&c) if (c as char).is_ascii_hexdigit() => c,
            _ => return i,
        };
        let byte = (hex_val(hi) << 4) | hex_val(lo);
        dst[i] = byte;
        i += 1;
    }
    i
}

/// decodeHexWChars (FUN_00101688): wide-char analogue of `decode_hex_chars`.
/// Dead code; translated from the decompilation structure.
#[allow(dead_code)]
fn decode_hex_wchars(dst: &mut [u8], count: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < count {
        let hi = match src.get(i * 2) {
            Some(&c) if is_wx_digit(c) => c as u8,
            _ => break,
        };
        let lo = match src.get(i * 2 + 1) {
            Some(&c) if is_wx_digit(c) => c as u8,
            _ => return i,
        };
        let byte = (hex_val(hi) << 4) | hex_val(lo);
        dst[i] = byte;
        i += 1;
    }
    i
}

#[allow(dead_code)]
fn hex_val(c: u8) -> u8 {
    (c as char).to_digit(16).unwrap_or(0) as u8
}

#[allow(dead_code)]
fn is_wx_digit(c: u32) -> bool {
    char::from_u32(c).map(|c| c.is_ascii_hexdigit()).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// global predicate helpers (io.c)
// ---------------------------------------------------------------------------

/// globalReturnsTrue (FUN_00101743).
#[allow(dead_code)]
fn global_returns_true() -> i32 {
    1
}

/// globalReturnsFalse (FUN_0010174e).
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}

/// globalReturnsTrueOrFalse (FUN_00101759): `rand() % 2`.
/// Uses a minimal LCG seeded from the clock (see `srand`). Dead code here; the exact
/// glibc `rand()` sequence is not reproduced and is not observable in this build.
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    (rand() % 2) as i32
}

// ---------------------------------------------------------------------------
// minimal rand/srand stand-ins (main seeds the RNG like the original)
// ---------------------------------------------------------------------------

use std::cell::Cell;
thread_local! {
    static RNG_STATE: Cell<u64> = const { Cell::new(1) };
}

#[allow(dead_code)]
fn srand(seed: u32) {
    RNG_STATE.with(|s| s.set(seed as u64));
}

#[allow(dead_code)]
fn rand() -> i32 {
    // Not glibc's rand(); only feeds dead code. Deterministic LCG.
    RNG_STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff_ffff) as i32
    })
}

// ---------------------------------------------------------------------------
// empty io.c functions (FUN_00101777 .. FUN_001017ee, 18 total)
// Each decompiles to `void f(void) { return; }`; never referenced by `bad`.
// Translated as empty no-op functions to preserve the 1:1 function mapping.
// ---------------------------------------------------------------------------

#[rustfmt::skip]
mod empty_fns {
    #![allow(dead_code)]
    pub fn fn_00101777() {}
    pub fn fn_0010177e() {}
    pub fn fn_00101785() {}
    pub fn fn_0010178c() {}
    pub fn fn_00101793() {}
    pub fn fn_0010179a() {}
    pub fn fn_001017a1() {}
    pub fn fn_001017a8() {}
    pub fn fn_001017af() {}
    pub fn fn_001017b6() {}
    pub fn fn_001017bd() {}
    pub fn fn_001017c4() {}
    pub fn fn_001017cb() {}
    pub fn fn_001017d2() {}
    pub fn fn_001017d9() {}
    pub fn fn_001017e0() {}
    pub fn fn_001017e7() {}
    pub fn fn_001017ee() {}
}

// ---------------------------------------------------------------------------
// the vulnerable routine
// ---------------------------------------------------------------------------

/// bad (FUN_001011d9).
///
/// Mirrors the decompilation:
///   int data[10];                       // 40-byte stack array
///   int index = -1;
///   fscanf(stdin, "%d", &index);        // read index token
///   data = {0};                         // zero all elements
///   if (index < 0) printLine("ERROR: Array index is negative.");
///   else { data[index] = 1; for i in 0..10 { printIntLine(data[i]); } }
///
/// The only bounds check is `index < 0`; there is NO upper-bound check, so an
/// `index >= 10` is the CWE-121/CWE-129 defect.
fn bad() {
    let mut index: i32 = -1;

    // for(i=0;i<1;i++) fscanf(stdin,"%d",&index);  -- a single read
    for _ in 0..1 {
        if let Some(v) = scanf_int() {
            index = v;
        }
        // On a failed/absent match fscanf leaves `index` unchanged (stays -1).
    }

    // for(j=0;j<1;j++) { ... }  -- single iteration
    for _ in 0..1 {
        let mut data: [i32; 10] = [0; 10];

        if index < 0 {
            print_line("ERROR: Array index is negative.");
        } else {
            // data[index] = 1;
            // Faithful write with the original's validation (only `index >= 0`).
            // In safe Rust this is a bounds-checked index: if `index >= 10` the
            // program panics instead of corrupting the stack (see translation_notes.md).
            data[index as usize] = 1;

            for k in 0..10 {
                print_int_line(data[k]);
            }
        }
    }
}

/// Emulates `fscanf(stdin, "%d", &x)`: skip leading whitespace, read an optional
/// sign and decimal digits, parse as i32. Returns None if no integer is matched
/// (matching fscanf leaving the target unchanged).
fn scanf_int() -> Option<i32> {
    let mut input = String::new();
    // Read the whole of stdin; the original performs a single %d conversion, so only
    // the first integer token matters.
    if io::stdin().read_to_string(&mut input).is_err() {
        return None;
    }
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i] as char).is_whitespace() {
        i += 1;
    }
    let start = i;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return None; // no digits => no conversion
    }
    input[start..i].parse::<i32>().ok()
}

// ---------------------------------------------------------------------------
// entry point
// ---------------------------------------------------------------------------

/// main (FUN_0010128d): seed RNG, announce and run bad(), return 0.
fn main() {
    // time(NULL) -> srand(...)
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    srand(seed);

    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");

    // Flush to mirror normal program termination with exit status 0.
    let _ = io::stdout().flush();
    std::process::exit(0);
}
