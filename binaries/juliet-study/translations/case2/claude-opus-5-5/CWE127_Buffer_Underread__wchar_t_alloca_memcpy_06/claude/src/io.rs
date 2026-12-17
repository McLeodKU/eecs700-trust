//! Support helper block shared by every binary in this study (20 I/O and utility
//! routines plus 18 empty routines), recompiled from their disassembly.
//! Format strings were read from `.rodata` with Ghidra `read_memory`.
#![allow(dead_code)]

use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

// ---------------------------------------------------------------------------
// stdout model. Narrow calls (`puts`, `printf`) and the wide call (`wprintf`)
// share one C stream; glibc fixes its orientation on first use and a call of
// the other width then writes nothing. Locale is the default "C" locale (the
// binaries never call setlocale), so only ASCII wide characters convert.
// ---------------------------------------------------------------------------
const UNSET: u8 = 0;
const NARROW: u8 = 1;
const WIDE: u8 = 2;
static ORIENTATION: AtomicU8 = AtomicU8::new(UNSET);

fn claim(want: u8) -> bool {
    match ORIENTATION.compare_exchange(UNSET, want, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => true,
        Err(cur) => cur == want,
    }
}

fn emit(bytes: &[u8]) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(bytes);
}

/// Narrow `printf`/`puts` output.
fn narrow(bytes: &[u8]) {
    if claim(NARROW) {
        emit(bytes);
    }
}

/// C string view: bytes up to (not including) the first NUL.
pub fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// Wide string view: elements up to the first L'\0'.
pub fn wcstr(s: &[i32]) -> &[i32] {
    match s.iter().position(|&c| c == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// Converts a wide string to bytes under the "C" locale; `None` on a character
/// that cannot be represented (glibc then reports EILSEQ and prints nothing).
fn wide_to_c_locale(s: &[i32]) -> Option<Vec<u8>> {
    s.iter()
        .map(|&c| if (0..0x80).contains(&c) { Some(c as u8) } else { None })
        .collect()
}

// ---------------------------------------------------------------------------
// The 20 helpers (addresses differ per binary; order is the same everywhere).
// ---------------------------------------------------------------------------

/// helper #1: `if (s != NULL) puts(s)`.
pub fn print_line(s: Option<&[u8]>) {
    if let Some(s) = s {
        let mut v = cstr(s).to_vec();
        v.push(b'\n');
        narrow(&v);
    }
}

/// helper #2: `if (s != NULL) wprintf(L"%ls\n", s)`.
pub fn print_wline(s: Option<&[i32]>) {
    if let Some(s) = s {
        if claim(WIDE) {
            if let Some(mut v) = wide_to_c_locale(wcstr(s)) {
                v.push(b'\n');
                emit(&v);
            }
        }
    }
}

/// helper #3: `printf("%d\n", int)`.
pub fn print_int_line(v: i32) {
    narrow(format!("{v}\n").as_bytes());
}

/// helper #4: `printf("%hd\n", (int)short)`.
pub fn print_short_line(v: i16) {
    narrow(format!("{v}\n").as_bytes());
}

/// helper #5: float widened to double, `printf("%f\n")`.
pub fn print_float_line(v: f32) {
    narrow(format!("{}\n", fmt_f(v as f64)).as_bytes());
}

/// helper #6: `printf("%ld\n", long)`.
pub fn print_long_line(v: i64) {
    narrow(format!("{v}\n").as_bytes());
}

/// helper #7: also `printf("%ld\n")` (same format string as #6).
pub fn print_long_long_line(v: i64) {
    narrow(format!("{v}\n").as_bytes());
}

/// helper #8: `printf("%zu\n", size_t)`.
pub fn print_size_t_line(v: usize) {
    narrow(format!("{v}\n").as_bytes());
}

/// helper #9: char sign-extended (MOVSX) then `printf("%02x\n")`.
pub fn print_hex_char_line(c: u8) {
    let v = c as i8 as i32 as u32;
    narrow(format!("{v:02x}\n").as_bytes());
}

/// helper #10: builds `wchar_t s[2] = {c, 0}` and calls narrow `printf("%ls\n", s)`.
pub fn print_wchar_line(c: i32) {
    if let Some(mut v) = wide_to_c_locale(wcstr(&[c, 0])) {
        v.push(b'\n');
        narrow(&v);
    } else {
        // printf fails with EILSEQ before writing anything, but the stream is
        // still oriented narrow.
        claim(NARROW);
    }
}

/// helper #11: `printf("%u\n", unsigned)`.
pub fn print_unsigned_line(v: u32) {
    narrow(format!("{v}\n").as_bytes());
}

/// helper #12: unsigned char zero-extended (MOVZX), `printf("%02x\n")`.
pub fn print_hex_unsigned_char_line(c: u8) {
    narrow(format!("{c:02x}\n").as_bytes());
}

/// helper #13: `printf("%g\n", double)`.
pub fn print_double_line(v: f64) {
    narrow(format!("{}\n", fmt_g(v)).as_bytes());
}

/// Two consecutive 32-bit ints (offsets +0 and +4) as read by helper #14.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TwoInts {
    pub a: i32,
    pub b: i32,
}

/// helper #14: `printf("%d -- %d\n", p->a, p->b)`.
pub fn print_struct_line(p: &TwoInts) {
    narrow(format!("{} -- {}\n", p.a, p.b).as_bytes());
}

/// helper #15: `for i < n: printf("%02x", bytes[i]); puts("")`.
pub fn print_bytes_line(bytes: &[u8], n: usize) {
    let mut s = String::new();
    for b in &bytes[..n] {
        s.push_str(&format!("{b:02x}"));
    }
    s.push('\n');
    narrow(s.as_bytes());
}

/// C-locale `isxdigit` on a (possibly sign-extended) char.
fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// helper #16: decode pairs of hex characters while both are hex digits
/// (`__ctype_b_loc` mask 0x1000) and fewer than `num_bytes` are done; each pair
/// parsed with `sscanf("%02x")`. Returns the number of bytes written.
pub fn decode_hex_chars(bytes: &mut [u8], num_bytes: usize, hex: &[u8]) -> usize {
    let mut i = 0usize;
    while i < num_bytes && is_hex(hex[2 * i]) && is_hex(hex[2 * i + 1]) {
        let pair = std::str::from_utf8(&hex[2 * i..2 * i + 2]).unwrap_or("0");
        bytes[i] = u32::from_str_radix(pair, 16).unwrap_or(0) as u8;
        i += 1;
    }
    i
}

/// helper #17: wide variant (stride 8 bytes = two `wchar_t`), `iswxdigit`,
/// `swscanf(L"%02x")`.
pub fn decode_hex_wchars(bytes: &mut [u8], num_bytes: usize, hex: &[i32]) -> usize {
    let w_hex = |c: i32| (0..0x80).contains(&c) && (c as u8).is_ascii_hexdigit();
    let mut i = 0usize;
    while i < num_bytes && w_hex(hex[2 * i]) && w_hex(hex[2 * i + 1]) {
        let hi = (hex[2 * i] as u8 as char).to_digit(16).unwrap_or(0);
        let lo = (hex[2 * i + 1] as u8 as char).to_digit(16).unwrap_or(0);
        bytes[i] = (hi * 16 + lo) as u8;
        i += 1;
    }
    i
}

/// helper #18: returns 1.
pub fn global_returns_true() -> i32 {
    1
}

/// helper #19: returns 0.
pub fn global_returns_false() -> i32 {
    0
}

/// helper #20: `rand() % 2` (signed remainder, SAR/SHR/AND sequence).
pub fn global_returns_true_or_false() -> i32 {
    c_rand() % 2
}

/// 18 empty routines (`PUSH RBP; MOV RBP,RSP; NOP; POP RBP; RET`), no callers.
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

// ---------------------------------------------------------------------------
// libc pieces called from `main`/test logic, reimplemented in safe Rust.
// ---------------------------------------------------------------------------

/// glibc `random()` TYPE_3 additive generator state (what `srand`/`rand` use).
static RAND_STATE: Mutex<Option<(Vec<u32>, usize)>> = Mutex::new(None);

/// `srand(seed)` with glibc's seeding (LCG 16807 mod 2^31-1, 310 discards).
pub fn c_srand(seed: u32) {
    let seed = if seed == 0 { 1 } else { seed };
    let mut r = vec![0i64; 34];
    r[0] = seed as i32 as i64;
    for i in 1..31 {
        let hi = r[i - 1] / 127773;
        let lo = r[i - 1] % 127773;
        let mut w = 16807 * lo - 2836 * hi;
        if w < 0 {
            w += 2147483647;
        }
        r[i] = w;
    }
    let mut st: Vec<u32> = r[..31].iter().map(|&v| v as u32).collect();
    let mut k = 0usize;
    // 310 outputs discarded during seeding.
    for _ in 0..310 {
        next(&mut st, &mut k);
    }
    *RAND_STATE.lock().unwrap() = Some((st, k));
}

fn next(st: &mut [u32], k: &mut usize) -> i32 {
    // fptr = k, rptr = k + 28 (mod 31) => r[i] = r[i-31] + r[i-3]
    let f = (*k + 3) % 31;
    let v = st[f].wrapping_add(st[*k]);
    st[f] = v;
    *k = (*k + 1) % 31;
    (v >> 1) as i32
}

/// `rand()`; an unseeded generator behaves like `srand(1)`.
pub fn c_rand() -> i32 {
    let mut g = RAND_STATE.lock().unwrap();
    if g.is_none() {
        drop(g);
        c_srand(1);
        g = RAND_STATE.lock().unwrap();
    }
    let (st, k) = g.as_mut().expect("seeded");
    next(st, k)
}

/// `srand(time(NULL))` as done at the top of `main`.
pub fn seed_from_time() {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    c_srand(t as u32);
}

/// `fgets(buf, n, stdin)`: reads at most n-1 bytes, stopping after '\n';
/// NUL-terminates. Returns false on EOF before any byte (or read error).
pub fn fgets_stdin(buf: &mut [u8], n: usize) -> bool {
    use std::io::Read;
    let mut stdin = std::io::stdin().lock();
    let mut i = 0usize;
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

/// `atoi` = `(int)strtol(s, NULL, 10)`: skip C-locale whitespace, optional
/// sign, decimal digits; saturate at the 64-bit long range, then truncate to 32 bits.
pub fn atoi(s: &[u8]) -> i32 {
    let s = cstr(s);
    let mut i = 0usize;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut acc: i128 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        acc = (acc * 10 + (s[i] - b'0') as i128).min(1i128 << 64);
        i += 1;
    }
    let v = if neg { -acc } else { acc };
    let v = v.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    v as i32
}

/// `strlen` on a NUL-terminated byte buffer (reads until the first NUL;
/// a buffer without NUL is a bounds-check panic, as the C read would run off).
pub fn strlen(s: &[u8]) -> usize {
    let mut n = 0usize;
    while s[n] != 0 {
        n += 1;
    }
    n
}

/// `wcslen` on a NUL-terminated wide buffer.
pub fn wcslen(s: &[i32]) -> usize {
    let mut n = 0usize;
    while s[n] != 0 {
        n += 1;
    }
    n
}

/// Converts ASCII text to a `wchar_t`-style array (no terminator added).
pub fn wide(s: &str) -> Vec<i32> {
    s.chars().map(|c| c as i32).collect()
}

// ---------------------------------------------------------------------------
// C number formatting for %f and %g.
// ---------------------------------------------------------------------------

fn nonfinite(v: f64) -> Option<String> {
    if v.is_nan() {
        Some(if v.is_sign_negative() { "-nan".into() } else { "nan".into() })
    } else if v.is_infinite() {
        Some(if v < 0.0 { "-inf".into() } else { "inf".into() })
    } else {
        None
    }
}

/// `%f` (precision 6).
pub fn fmt_f(v: f64) -> String {
    nonfinite(v).unwrap_or_else(|| format!("{v:.6}"))
}

/// `%g` (precision 6, trailing zeros removed).
pub fn fmt_g(v: f64) -> String {
    if let Some(s) = nonfinite(v) {
        return s;
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    let e = format!("{v:.5e}");
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let x: i32 = exp.parse().unwrap_or(0);
    let strip = |s: String| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s
        }
    };
    if (-4..6).contains(&x) {
        strip(format!("{:.*}", (5 - x) as usize, v))
    } else {
        let m = strip(mant.to_string());
        let sign = if x < 0 { '-' } else { '+' };
        format!("{m}e{sign}{:02}", x.abs())
    }
}
