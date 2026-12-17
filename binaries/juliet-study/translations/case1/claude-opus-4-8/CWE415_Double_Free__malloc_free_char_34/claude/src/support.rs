//! Application-defined helper functions recovered from the binary (Juliet
//! `io.c`). Only `print_line` and the PRNG seed are reached from `main`; the
//! rest are dead code on this build's execution path and are ported for
//! completeness. `#![allow(dead_code)]` documents that fact.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// PRNG (srand/rand) and time(NULL)
//
// The binary calls srand(time(NULL)) and rand() (via globalReturnsTrueOrFalse).
// glibc's rand() is not bit-reproducible in portable safe Rust; since no
// rand()-dependent value is observable on the reachable path, a simple LCG is
// used. This difference is noted in translation_notes.md.
// ---------------------------------------------------------------------------

static RNG_STATE: AtomicU64 = AtomicU64::new(1);

/// `time((time_t *)0)` — seconds since the Unix epoch.
pub fn time_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `srand(seed)`
pub fn srand(seed: u32) {
    RNG_STATE.store(seed as u64, Ordering::Relaxed);
}

/// `rand()` — returns a value in [0, RAND_MAX]; LCG stand-in (not glibc-exact).
pub fn rand() -> i32 {
    // glibc-style constants for a basic LCG; result masked to 31 bits.
    let next = RNG_STATE.load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff_ffff) as i32
}

// ---------------------------------------------------------------------------
// print* helpers
// ---------------------------------------------------------------------------

/// FUN_001012a2 — `printLine`: `if (s) puts(s);`
pub fn print_line(line: &str) {
    // In C the guard is `if (param_1 != NULL)`; a Rust `&str` is never null.
    println!("{line}");
}

/// FUN_001012c4 — `printWLine`: `if (s) wprintf(L"%ls\n", s);`
pub fn print_w_line(line: &str) {
    println!("{line}");
}

/// FUN_001012f5 — `printIntLine`: `printf("%d\n", n);`
pub fn print_int_line(n: i32) {
    println!("{n}");
}

/// FUN_0010131c — `printShortLine`: `printf("%hd\n", n);`
pub fn print_short_line(n: i16) {
    println!("{n}");
}

/// FUN_00101347 — `printFloatLine`: `printf("%f\n", (double)f);` (6 decimals)
pub fn print_float_line(f: f32) {
    println!("{:.6}", f as f64);
}

/// FUN_0010137e — `printLongLine`: `printf("%ld\n", l);`
pub fn print_long_line(l: i64) {
    println!("{l}");
}

/// FUN_001013a8 — `printLongLongLine`: `printf("%ld\n", l);`
pub fn print_long_long_line(l: i64) {
    println!("{l}");
}

/// FUN_001013d2 — `printSizeTLine`: `printf("%zu\n", s);`
pub fn print_size_t_line(s: usize) {
    println!("{s}");
}

/// FUN_001013fc — `printHexCharLine`: `printf("%02x\n", (uint)(int)(char)c);`
///
/// A signed `char` is sign-extended to `int` then reinterpreted as `unsigned`,
/// so e.g. -1 prints as "ffffffff". Reproduced faithfully.
pub fn print_hex_char_line(c: i8) {
    let v = (c as i32) as u32;
    println!("{v:02x}");
}

/// FUN_00101426 — `printWcharLine`: builds `{wc, 0}` and `printf("%ls\n", &buf)`.
/// Approximate: prints the single wide character (note in translation_notes.md).
pub fn print_wchar_line(wc: u32) {
    match char::from_u32(wc) {
        Some(ch) => println!("{ch}"),
        None => println!(),
    }
}

/// FUN_0010145c — `printUnsignedLine`: `printf("%u\n", u);`
pub fn print_unsigned_line(u: u32) {
    println!("{u}");
}

/// FUN_00101483 — `printHexUnsignedCharLine`: `printf("%02x\n", (uchar)b);`
pub fn print_hex_unsigned_char_line(b: u8) {
    println!("{b:02x}");
}

/// FUN_001014ad — `printDoubleLine`: `printf("%g\n", d);`
/// `%g` has no direct Rust equivalent; `{}` is a close idiomatic approximation.
pub fn print_double_line(d: f64) {
    println!("{d}");
}

/// FUN_001014da — `printStructLine`: `printf("%d -- %d\n", p[0], p[1]);`
pub fn print_struct_line(a: u32, b: u32) {
    println!("{a} -- {b}");
}

/// FUN_0010150c — `printBytesLine`: hex-dump `len` bytes then a newline.
pub fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    println!("{out}");
}

// ---------------------------------------------------------------------------
// decode* helpers
// ---------------------------------------------------------------------------

/// `isxdigit` over a byte (C `__ctype_b_loc()[c] & 0x1000` test).
fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// FUN_0010156e — `decodeHexChars`.
///
/// Reads up to `data_len` bytes from `src` (two hex chars per output byte via
/// `sscanf("%02x")`) into `dst`, stopping at the first non-hex-digit. Returns
/// the number of bytes decoded. Faithful port of the recovered loop.
pub fn decode_hex_chars(dst: &mut [u8], data_len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = match src.get(2 * i) {
            Some(&b) if is_xdigit(b) => b,
            _ => return i, // non-hex (or end of input) in first position -> stop
        };
        let lo = match src.get(2 * i + 1) {
            Some(&b) if is_xdigit(b) => b,
            _ => return i, // second position not a hex digit -> stop
        };
        let byte = ((hex_val(hi) << 4) | hex_val(lo)) as u8;
        dst[i] = byte;
        i += 1;
    }
    i
}

/// FUN_0010164e — `decodeHexWChars`: wide-char analog of `decodeHexChars`.
pub fn decode_hex_w_chars(dst: &mut [u8], data_len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = match src.get(2 * i) {
            Some(&w) if w <= 0x7f && is_xdigit(w as u8) => w as u8,
            _ => return i,
        };
        let lo = match src.get(2 * i + 1) {
            Some(&w) if w <= 0x7f && is_xdigit(w as u8) => w as u8,
            _ => return i,
        };
        let byte = ((hex_val(hi) << 4) | hex_val(lo)) as u8;
        dst[i] = byte;
        i += 1;
    }
    i
}

fn hex_val(c: u8) -> u32 {
    match c {
        b'0'..=b'9' => (c - b'0') as u32,
        b'a'..=b'f' => (c - b'a' + 10) as u32,
        b'A'..=b'F' => (c - b'A' + 10) as u32,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// globalReturns* helpers
// ---------------------------------------------------------------------------

/// FUN_00101709 — `globalReturnsTrue`
pub fn global_returns_true() -> i32 {
    1
}

/// FUN_00101714 — `globalReturnsFalse`
pub fn global_returns_false() -> i32 {
    0
}

/// FUN_0010171f — `globalReturnsTrueOrFalse`: `return rand() % 2;`
pub fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// ---------------------------------------------------------------------------
// FUN_0010173d .. FUN_001017b4 — 18 empty functions (no observable behavior,
// no reachable callers). Ported as empty no-ops for completeness.
// ---------------------------------------------------------------------------

pub fn fn_0010173d() {}
pub fn fn_00101744() {}
pub fn fn_0010174b() {}
pub fn fn_00101752() {}
pub fn fn_00101759() {}
pub fn fn_00101760() {}
pub fn fn_00101767() {}
pub fn fn_0010176e() {}
pub fn fn_00101775() {}
pub fn fn_0010177c() {}
pub fn fn_00101783() {}
pub fn fn_0010178a() {}
pub fn fn_00101791() {}
pub fn fn_00101798() {}
pub fn fn_0010179f() {}
pub fn fn_001017a6() {}
pub fn fn_001017ad() {}
pub fn fn_001017b4() {}
