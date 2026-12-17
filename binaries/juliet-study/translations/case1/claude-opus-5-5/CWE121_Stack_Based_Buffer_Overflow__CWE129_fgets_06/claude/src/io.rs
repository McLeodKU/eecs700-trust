//! Rust port of the 38-function support block that every binary in this study carries
//! (print wrappers, hex decoders, constant predicates and 18 empty functions).
//! Function names are descriptive names chosen from observed behaviour; the
//! FUN_xxxxxxxx correspondence for this binary is in `translation_notes.md`.
#![allow(dead_code)]

use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};

/// C `wchar_t` on x86-64 Linux/glibc is a signed 32-bit integer.
pub type WChar = i32;

// ---------------------------------------------------------------------------
// stdout orientation (C stdio semantics)
//
// The binary writes to the same `stdout` FILE with both narrow (`puts`/`printf`) and wide
// (`wprintf`) functions. glibc fixes a stream's orientation at the first write; afterwards,
// writes of the other orientation fail and print nothing. This is observable (wide lines
// vanish after a narrow line), so the port models it explicitly.
// ---------------------------------------------------------------------------
const ORIENT_NONE: u8 = 0;
const ORIENT_BYTE: u8 = 1;
const ORIENT_WIDE: u8 = 2;
static ORIENTATION: AtomicU8 = AtomicU8::new(ORIENT_NONE);

/// Claims the requested orientation; returns false if the stream already has the other one.
fn orient(want: u8) -> bool {
    match ORIENTATION.compare_exchange(ORIENT_NONE, want, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => true,
        Err(cur) => cur == want,
    }
}

fn out_bytes(bytes: &[u8]) {
    if orient(ORIENT_BYTE) {
        let mut so = std::io::stdout().lock();
        let _ = so.write_all(bytes);
    }
}

fn out_str(s: &str) {
    out_bytes(s.as_bytes());
}

/// Wide write in the "C" locale: each wide char must be ASCII to convert; conversion stops
/// at the first unconvertible character (EILSEQ), as wcrtomb fails for it.
fn out_wide(chars: &[WChar]) {
    if !orient(ORIENT_WIDE) {
        return;
    }
    let mut buf = Vec::with_capacity(chars.len());
    for &c in chars {
        if (0..0x80).contains(&c) {
            buf.push(c as u8);
        } else {
            break;
        }
    }
    let mut so = std::io::stdout().lock();
    let _ = so.write_all(&buf);
}

/// Length of a NUL-terminated wide string held in a slice (stops at the slice end).
pub fn wcslen(s: &[WChar]) -> usize {
    s.iter().position(|&c| c == 0).unwrap_or(s.len())
}

/// Length of a NUL-terminated byte string held in a slice (stops at the slice end).
pub fn strlen(s: &[u8]) -> usize {
    s.iter().position(|&c| c == 0).unwrap_or(s.len())
}

// ---------------------------------------------------------------------------
// C number formatting helpers
// ---------------------------------------------------------------------------
fn c_nonfinite(v: f64) -> Option<String> {
    if v.is_nan() {
        Some(if v.is_sign_negative() { "-nan" } else { "nan" }.to_string())
    } else if v.is_infinite() {
        Some(if v < 0.0 { "-inf" } else { "inf" }.to_string())
    } else {
        None
    }
}

/// printf("%f")
fn c_fmt_f(v: f64) -> String {
    c_nonfinite(v).unwrap_or_else(|| format!("{:.6}", v))
}

/// printf("%g") with the default precision of 6.
fn c_fmt_g(v: f64) -> String {
    if let Some(s) = c_nonfinite(v) {
        return s;
    }
    const P: i32 = 6;
    if v == 0.0 {
        return if v.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    let e_form = format!("{:.*e}", (P - 1) as usize, v);
    let (mant, exp) = e_form.split_once('e').expect("exponent");
    let x: i32 = exp.parse().expect("exponent value");
    let strip = |s: &str| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    };
    if x < P && x >= -4 {
        strip(&format!("{:.*}", (P - 1 - x) as usize, v))
    } else {
        let sign = if x < 0 { '-' } else { '+' };
        format!("{}e{}{:02}", strip(mant), sign, x.abs())
    }
}

// ---------------------------------------------------------------------------
// Support functions (same order as in the binary)
// ---------------------------------------------------------------------------

/// puts(line) when non-NULL.
pub fn print_line(line: Option<&[u8]>) {
    if let Some(l) = line {
        let mut v = l[..strlen(l)].to_vec();
        v.push(b'\n');
        out_bytes(&v);
    }
}

/// wprintf(L"%ls\n", line) when non-NULL.
pub fn print_wline(line: Option<&[WChar]>) {
    if let Some(l) = line {
        let mut v = l[..wcslen(l)].to_vec();
        if v.iter().all(|&c| (0..0x80).contains(&c)) {
            v.push(b'\n' as WChar);
        }
        out_wide(&v);
    }
}

/// printf("%d\n", i)
pub fn print_int_line(i: i32) {
    out_str(&format!("{}\n", i));
}

/// printf("%hd\n", s)
pub fn print_short_line(s: i16) {
    out_str(&format!("{}\n", s));
}

/// printf("%f\n", (double)f)
pub fn print_float_line(f: f32) {
    out_str(&format!("{}\n", c_fmt_f(f as f64)));
}

/// printf("%ld\n", l)
pub fn print_long_line(l: i64) {
    out_str(&format!("{}\n", l));
}

/// printf("%ld\n", l) -- the binary uses "%ld" here as well.
pub fn print_long_long_line(l: i64) {
    out_str(&format!("{}\n", l));
}

/// printf("%zu\n", n)
pub fn print_size_t_line(n: usize) {
    out_str(&format!("{}\n", n));
}

/// printf("%02x\n", (int)c) -- `char` is signed, so it is sign-extended first.
pub fn print_hex_char_line(c: i8) {
    out_str(&format!("{:02x}\n", c as i32 as u32));
}

/// wchar_t buf[2] = {wc, 0}; printf("%ls\n", buf)  (narrow printf of a wide string).
pub fn print_wchar_line(wc: WChar) {
    if !orient(ORIENT_BYTE) {
        return;
    }
    if wc == 0 {
        out_bytes(b"\n");
    } else if (0..0x80).contains(&wc) {
        out_bytes(&[wc as u8, b'\n']);
    }
    // Non-ASCII in the "C" locale: the %ls conversion fails and nothing is printed.
}

/// printf("%u\n", u)
pub fn print_unsigned_line(u: u32) {
    out_str(&format!("{}\n", u));
}

/// printf("%02x\n", b)
pub fn print_hex_unsigned_char_line(b: u8) {
    out_str(&format!("{:02x}\n", b));
}

/// printf("%g\n", d)
pub fn print_double_line(d: f64) {
    out_str(&format!("{}\n", c_fmt_g(d)));
}

/// Two-int struct printed as "%d -- %d\n".
#[derive(Clone, Copy, Default, Debug)]
#[repr(C)]
pub struct TwoInts {
    pub int_one: i32,
    pub int_two: i32,
}

pub fn print_struct_line(s: &TwoInts) {
    out_str(&format!("{} -- {}\n", s.int_one, s.int_two));
}

/// Each byte as "%02x", then puts("").
pub fn print_bytes_line(bytes: &[u8]) {
    let mut s = String::with_capacity(bytes.len() * 2 + 1);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s.push('\n');
    out_str(&s);
}

fn hex_val(c: u32) -> Option<u32> {
    char::from_u32(c).and_then(|ch| ch.to_digit(16))
}

/// Decodes pairs of hex chars from `hex` into `bytes`, up to `num_bytes` pairs; stops at the
/// first pair that is not two hex digits. Returns the number of bytes written.
pub fn decode_hex_chars(bytes: &mut [u8], num_bytes: usize, hex: &[u8]) -> usize {
    let mut n = 0;
    while n < num_bytes {
        let (hi, lo) = (hex[n * 2], hex[n * 2 + 1]);
        if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
            break;
        }
        // sscanf("%02x") of two hex digits, low byte stored.
        bytes[n] = (hex_val(hi as u32).unwrap() * 16 + hex_val(lo as u32).unwrap()) as u8;
        n += 1;
    }
    n
}

/// Wide-character variant of `decode_hex_chars` (iswxdigit / swscanf(L"%02x")).
pub fn decode_hex_wchars(bytes: &mut [u8], num_bytes: usize, hex: &[WChar]) -> usize {
    let mut n = 0;
    while n < num_bytes {
        let (hi, lo) = (hex[n * 2] as u32, hex[n * 2 + 1] as u32);
        match (hex_val(hi).filter(|_| hi < 0x80), hex_val(lo).filter(|_| lo < 0x80)) {
            (Some(h), Some(l)) => bytes[n] = (h * 16 + l) as u8,
            _ => break,
        }
        n += 1;
    }
    n
}

/// Returns 1.
pub fn global_returns_true() -> i32 {
    1
}

/// Returns 0.
pub fn global_returns_false() -> i32 {
    0
}

extern "C" {
    fn rand() -> i32;
    fn srand(seed: u32);
}

/// Seeds the C library PRNG, as `main` does with `srand((uint)time(NULL))`.
pub fn seed_c_rand(seed: u32) {
    // SAFETY: srand has no preconditions; FFI is used so that `global_returns_true_or_false`
    // draws from the same libc PRNG state that the binary uses.
    unsafe { srand(seed) }
}

/// Returns rand() % 2.
pub fn global_returns_true_or_false() -> i32 {
    // SAFETY: rand has no preconditions; this program is single-threaded.
    unsafe { rand() % 2 }
}

/// 18 empty functions (each `void f(void) { return; }`, 7 bytes, no callers in the binary).
pub fn empty_01() {}
pub fn empty_02() {}
pub fn empty_03() {}
pub fn empty_04() {}
pub fn empty_05() {}
pub fn empty_06() {}
pub fn empty_07() {}
pub fn empty_08() {}
pub fn empty_09() {}
pub fn empty_10() {}
pub fn empty_11() {}
pub fn empty_12() {}
pub fn empty_13() {}
pub fn empty_14() {}
pub fn empty_15() {}
pub fn empty_16() {}
pub fn empty_17() {}
pub fn empty_18() {}

/// `main`'s prologue: srand((uint)time(NULL)).
pub fn seed_from_time() {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    seed_c_rand(t as u32);
}

/// C `atoi`: skips leading whitespace, optional sign, decimal digits; stops at the first
/// non-digit. Accumulates in a wrapping 32-bit int (glibc's strtol saturates to long and
/// then truncates to int; for inputs in the 13-char fgets buffer both agree except where
/// noted in translation_notes.md).
pub fn atoi(s: &[u8]) -> i32 {
    let s = &s[..strlen(s)];
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    // strtol semantics: compute in i64 with saturation, then truncate to int.
    let mut acc: i64 = 0;
    let mut overflow = false;
    while i < s.len() && s[i].is_ascii_digit() {
        let d = (s[i] - b'0') as i64;
        match acc.checked_mul(10).and_then(|a| a.checked_add(d)) {
            Some(a) => acc = a,
            None => overflow = true,
        }
        i += 1;
    }
    let v: i64 = if overflow {
        if neg { i64::MIN } else { i64::MAX }
    } else if neg {
        -acc
    } else {
        acc
    };
    v as i32
}

/// C `fgets(buf, n, stdin)` on a byte buffer: reads at most n-1 bytes, stopping after '\n',
/// then NUL-terminates. Returns false on EOF with nothing read (C returns NULL).
pub fn fgets_stdin(buf: &mut [u8], n: usize) -> bool {
    use std::io::Read;
    let mut stdin = std::io::stdin().lock();
    let mut i = 0;
    let mut byte = [0u8; 1];
    while i + 1 < n {
        match stdin.read(&mut byte) {
            Ok(1) => {
                buf[i] = byte[0];
                i += 1;
                if byte[0] == b'\n' {
                    break;
                }
            }
            _ => break,
        }
    }
    if i == 0 {
        return false;
    }
    buf[i] = 0;
    true
}
