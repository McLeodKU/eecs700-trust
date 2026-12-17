// Rust translation of the stripped binary CWE126_Buffer_Overread__CWE129_fgets_11
// (BugSpray Q2, Case 1). Ghidra function names (FUN_xxxxxxxx) are preserved as
// Rust fn names so the mapping to ghidra/decompiled.c is 1:1; a doc comment on
// each gives the inferred Juliet role.
//
// Translation is behavioral, from the binary + Ghidra output only. The program
// is the "bad only" build: entry -> __libc_start_main(main) -> main() -> bad().
//
// The CWE-126 (buffer over-read) site lives in `fun_001011e9` (bad): a 10-int
// buffer is indexed by an attacker-controlled `data` that is only checked for
// `data < 0`, never for an upper bound. See translation_notes.md.

#![allow(dead_code)] // many io.c helpers are present in the binary but unreachable

use std::io::Read;
use std::sync::atomic::{AtomicU32, Ordering};

// ---------------------------------------------------------------------------
// libc-equivalent helpers (seeded RNG, atoi, fgets) kept dependency-free.
// ---------------------------------------------------------------------------

// rand()/srand() stand-ins. Only ever consumed by fun_00101768
// (globalReturnsTrueOrFalse), which is unreachable from main/bad, so the exact
// bit sequence is unobservable; a simple LCG preserves the structure.
static RAND_STATE: AtomicU32 = AtomicU32::new(1);

fn srand(seed: u32) {
    RAND_STATE.store(seed, Ordering::Relaxed);
}

fn rand() -> i32 {
    // glibc-style constants for a minimal LCG; value is never observed.
    let next = RAND_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RAND_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff) as i32
}

fn time_seconds() -> u32 {
    // Equivalent of time(NULL) truncated to srand's unsigned argument.
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// C `atoi`: skip leading ASCII whitespace, optional sign, then decimal digits;
/// stop at the first non-digit; return 0 if no digits. Wrapping on overflow
/// mirrors the undefined-but-typical glibc behavior closely enough for inputs
/// of the 13-char fgets buffer.
fn atoi(s: &[u8]) -> i32 {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || (s[i] >= 0x09 && s[i] <= 0x0d)) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut val: i32 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        val = val
            .wrapping_mul(10)
            .wrapping_add((s[i] - b'0') as i32);
        i += 1;
    }
    if neg { val.wrapping_neg() } else { val }
}

/// C `fgets(buf, size, stdin)` emulation: read at most `size - 1` bytes from
/// stdin, stop after a newline (newline retained), NUL-terminate. Returns the
/// bytes read, or None (NULL) when EOF is hit before any byte is read.
fn fgets_stdin(size: usize) -> Option<Vec<u8>> {
    let mut stdin = std::io::stdin();
    let mut out: Vec<u8> = Vec::new();
    let mut one = [0u8; 1];
    while out.len() + 1 < size {
        match stdin.read(&mut one) {
            Ok(0) => break, // EOF
            Ok(_) => {
                out.push(one[0]);
                if one[0] == b'\n' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

// ---------------------------------------------------------------------------
// Application-defined functions (mapped from ghidra/decompiled.c)
// ---------------------------------------------------------------------------

/// FUN_001011e9 == bad()  -- CWE-126 buffer over-read sink.
fn fun_001011e9() {
    let mut data: i32 = -1;

    // if (globalReturnsTrue())
    if fun_00101752() != 0 {
        // char inputBuffer[14]; fgets(inputBuffer, 14, stdin);
        match fgets_stdin(14) {
            Some(buf) => {
                data = atoi(&buf);
            }
            None => {
                fun_001012eb(Some("fgets() failed."));
            }
        }
    }

    // if (globalReturnsTrue())
    if fun_00101752() != 0 {
        // int buffer[10] = {0};  (40 bytes, matches local_48/local_38/local_28)
        let buffer: [i32; 10] = [0; 10];
        if data < 0 {
            fun_001012eb(Some("ERROR: Array index is negative"));
        } else {
            // POTENTIAL FLAW: `data` is only lower-bound checked (>= 0); its
            // upper bound against the array length (10) is never verified.
            // In C this performs an out-of-bounds read of buffer[data].
            // In safe Rust the index expression is bounds-checked and will
            // panic ("index out of bounds") for data >= 10 instead of reading
            // adjacent memory -- the over-read is neutralized (see notes).
            fun_0010133e(buffer[data as usize] as u32);
        }
    }
}

/// FUN_0010129c == main()  (the symbol handed to __libc_start_main).
fn fun_0010129c() -> i32 {
    srand(time_seconds());
    fun_001012eb(Some("Calling bad()..."));
    fun_001011e9();
    fun_001012eb(Some("Finished bad()"));
    0
}

/// FUN_001012eb == printLine(char*) : puts if non-null.
fn fun_001012eb(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

/// FUN_0010130d == printWLine(wchar_t*) : wprintf("%ls\n") if non-null.
fn fun_0010130d(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

/// FUN_0010133e == printIntLine(int) : printf("%d\n").
fn fun_0010133e(int_number: u32) {
    println!("{}", int_number as i32);
}

/// FUN_00101365 == printShortLine(short) : printf("%hd\n").
fn fun_00101365(short_number: i16) {
    println!("{}", short_number);
}

/// FUN_00101390 == printFloatLine(float) : printf("%f\n") (6 decimals).
fn fun_00101390(float_number: f32) {
    println!("{:.6}", float_number as f64);
}

/// FUN_001013c7 == printLongLine(long) : printf("%ld\n").
fn fun_001013c7(long_number: i64) {
    println!("{}", long_number);
}

/// FUN_001013f1 == printLongLongLine(long long) : printf("%ld\n") in binary.
fn fun_001013f1(long_long_number: i64) {
    println!("{}", long_long_number);
}

/// FUN_0010141b == printSizeTLine(size_t) : printf("%zu\n").
fn fun_0010141b(size: u64) {
    println!("{}", size);
}

/// FUN_00101445 == printHexCharLine(char) : printf("%02x\n", (int)(signed char)).
fn fun_00101445(char_hex: i8) {
    println!("{:02x}", (char_hex as i32) as u32);
}

/// FUN_0010146f == printWcharLine(wchar_t) : printf("%ls\n", &{wc,0}).
fn fun_0010146f(wide_char: u32) {
    match char::from_u32(wide_char) {
        Some(c) => println!("{}", c),
        None => println!(),
    }
}

/// FUN_001014a5 == printUnsignedLine(unsigned) : printf("%u\n").
fn fun_001014a5(unsigned_number: u32) {
    println!("{}", unsigned_number);
}

/// FUN_001014cc == printHexByteLine(unsigned char) : printf("%02x\n").
fn fun_001014cc(byte_hex: u8) {
    println!("{:02x}", byte_hex as u32);
}

/// FUN_001014f6 == printDoubleLine(double) : printf("%g\n").
/// `%g` is approximated; this helper is unreachable (see notes).
fn fun_001014f6(double_number: f64) {
    println!("{}", double_number);
}

/// FUN_00101523 == printStructLine(const twoIntsStruct*) : printf("%d -- %d\n").
fn fun_00101523(int_one: i32, int_two: i32) {
    println!("{} -- {}", int_one, int_two);
}

/// FUN_00101555 == printBytesLine(const unsigned char*, size_t) : hex dump.
fn fun_00101555(bytes: &[u8]) {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    println!("{}", s);
}

/// FUN_001015b7 == decodeHexChars(char* data, size_t len, const char* hex).
/// Parses pairs of hex-digit chars into bytes while both are xdigits; returns
/// the number of bytes written. Faithful behavioral port on byte slices.
/// Unreachable from main/bad.
fn fun_001015b7(data: &mut [u8], data_len: usize, hex: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = hex.get(i * 2).copied();
        let lo = hex.get(i * 2 + 1).copied();
        match (hi, lo) {
            (Some(h), _) if !(h as char).is_ascii_hexdigit() => return i,
            (Some(_), Some(l)) if !(l as char).is_ascii_hexdigit() => return i,
            (Some(h), Some(l)) => {
                let byte = ((h as char).to_digit(16).unwrap() as u8) << 4
                    | (l as char).to_digit(16).unwrap() as u8;
                data[i] = byte;
                i += 1;
            }
            _ => return i,
        }
    }
    i
}

/// FUN_00101697 == decodeHexWChars(char* data, size_t len, const wchar_t* hex).
/// Wide-char analogue of decodeHexChars. Unreachable from main/bad.
fn fun_00101697(data: &mut [u8], data_len: usize, hex: &[u32]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = hex.get(i * 2).and_then(|&c| char::from_u32(c));
        let lo = hex.get(i * 2 + 1).and_then(|&c| char::from_u32(c));
        match (hi, lo) {
            (Some(h), _) if !h.is_ascii_hexdigit() => return i,
            (Some(_), Some(l)) if !l.is_ascii_hexdigit() => return i,
            (Some(h), Some(l)) => {
                let byte = (h.to_digit(16).unwrap() as u8) << 4
                    | l.to_digit(16).unwrap() as u8;
                data[i] = byte;
                i += 1;
            }
            _ => return i,
        }
    }
    i
}

/// FUN_00101752 == globalReturnsTrue() : return 1.
fn fun_00101752() -> i32 {
    1
}

/// FUN_0010175d == globalReturnsFalse() : return 0.
fn fun_0010175d() -> i32 {
    0
}

/// FUN_00101768 == globalReturnsTrueOrFalse() : return rand() % 2.
fn fun_00101768() -> i32 {
    rand() % 2
}

// The following are empty 7-byte functions in the binary (endbr64; ret). They
// are not reachable from main/bad and carry no observable behavior; translated
// as empty fns for a 1:1 function-count match with the decompilation.
fn fun_00101786() {}
fn fun_0010178d() {}
fn fun_00101794() {}
fn fun_0010179b() {}
fn fun_001017a2() {}
fn fun_001017a9() {}
fn fun_001017b0() {}
fn fun_001017b7() {}
fn fun_001017be() {}
fn fun_001017c5() {}
fn fun_001017cc() {}
fn fun_001017d3() {}
fn fun_001017da() {}
fn fun_001017e1() {}
fn fun_001017e8() {}
fn fun_001017ef() {}
fn fun_001017f6() {}
fn fun_001017fd() {}

fn main() {
    std::process::exit(fun_0010129c());
}
