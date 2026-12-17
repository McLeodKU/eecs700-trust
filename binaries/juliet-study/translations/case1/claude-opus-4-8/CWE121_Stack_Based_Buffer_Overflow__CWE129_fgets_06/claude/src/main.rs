// BugSpray Q2 (Case 1) — Rust port of
// CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06
//
// Source: stripped x86-64 ELF -> GhidraMCP decompilation -> this Rust port.
// Function names below map to the Ghidra FUN_<addr> labels; see translation_notes.md.
//
// The program's real behavior lives in `bad` (FUN_001011e9): it reads an index
// from stdin and writes into a fixed 10-element i32 array using only a
// lower-bound (>= 0) check. In the C binary an index >= 10 overflows the stack
// (CWE-121 via CWE-129). In safe Rust the array index is bounds-checked, so the
// same out-of-range index triggers a panic instead of memory corruption.

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

// ----- RNG emulating srand/rand (only used by unused helpers; output-irrelevant) -----
static RNG_STATE: AtomicU64 = AtomicU64::new(1);

fn srand(seed: u32) {
    RNG_STATE.store(seed as u64, Ordering::Relaxed);
}

fn rand() -> i32 {
    // glibc-style LCG is not reproduced exactly; a simple LCG suffices because
    // no observable output depends on rand() in this (bad-only) program.
    let next = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff_ffff) as i32
}

// ----- atoi: parse leading optional sign + decimal digits (C atoi semantics) -----
fn atoi(bytes: &[u8]) -> i32 {
    let mut i = 0;
    while i < bytes.len() && (bytes[i] as char).is_whitespace() {
        i += 1;
    }
    let mut sign: i64 = 1;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        if bytes[i] == b'-' {
            sign = -1;
        }
        i += 1;
    }
    let mut val: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        val = val.wrapping_mul(10).wrapping_add((bytes[i] - b'0') as i64);
        i += 1;
    }
    (sign * val) as i32
}

// ----- fgets(buf, 14, stdin): read up to 13 bytes, stop after newline, NUL-term implicit.
// Returns None on immediate EOF (fgets returns NULL), matching FUN_001011e9's pcVar1 == NULL.
fn fgets_line(max: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let stdin = std::io::stdin();
    let mut handle = stdin.lock();
    let mut byte = [0u8; 1];
    while buf.len() < max - 1 {
        match handle.read(&mut byte) {
            Ok(0) => break, // EOF
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if buf.is_empty() {
        None
    } else {
        Some(buf)
    }
}

// ===== FUN_001011e9 : bad() =====
fn bad() {
    // local_c = -1
    let mut data: i32 = -1;

    // char local_1e[14]; fgets(local_1e, 0xe=14, stdin)
    match fgets_line(14) {
        None => print_line("fgets() failed."),
        Some(input) => {
            // local_c = atoi(local_1e)
            data = atoi(&input);
        }
    }

    // int data_buffer[10]  (40 bytes: local_48[16] + local_38[16] + local_28[8]), zeroed.
    let mut data_buffer: [i32; 10] = [0; 10];

    if data < 0 {
        // only the lower bound is checked — CWE-129: no upper-bound validation
        print_line("ERROR: Array index is negative.");
    } else {
        // Original C: *(int*)(data_buffer + data) = 1;  // unchecked -> CWE-121 overflow
        // Safe Rust: this index is bounds-checked. If `data` >= 10 the program
        // panics (index out of bounds) rather than corrupting the stack.
        data_buffer[data as usize] = 1;
        for i in 0..10 {
            print_int_line(data_buffer[i]);
        }
    }
}

// ===== FUN_001012b4 : main() =====
fn main() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    srand(now); // srand((uint)time(NULL))
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
    // returns 0 (implicit success exit)
}

// ===== FUN_00101303 : printLine (puts) =====
fn print_line(s: &str) {
    println!("{}", s);
}

// ===== FUN_00101356 : printIntLine (printf "%d\n") =====
fn print_int_line(n: i32) {
    println!("{}", n);
}

// --------------------------------------------------------------------------
// The following application-defined functions exist in the binary but are not
// reached from main() in this bad-only build. They are translated faithfully
// for completeness (count parity with decompilation). Some printf format
// specifics (wide chars, %g/%f widths) are approximated; see translation_notes.md.
// --------------------------------------------------------------------------

#[allow(dead_code)]
fn print_w_line(s: &str) {
    // FUN_00101325: wprintf(L"%ls\n", s) for non-NULL
    if !s.is_empty() {
        println!("{}", s);
    }
}

#[allow(dead_code)]
fn print_short_line(n: i16) {
    // FUN_0010137d: printf("%hd\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_float_line(f: f32) {
    // FUN_001013a8: printf("%f\n", (double)f) -> 6 decimals
    println!("{:.6}", f as f64);
}

#[allow(dead_code)]
fn print_long_line(n: i64) {
    // FUN_001013df: printf("%ld\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_long_long_line(n: i64) {
    // FUN_00101409: printf("%ld\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_size_t_line(n: usize) {
    // FUN_00101433: printf("%zu\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_hex_char_line(c: i8) {
    // FUN_0010145d: printf("%02x\n", (unsigned)(int)c)
    println!("{:02x}", c as u32);
}

#[allow(dead_code)]
fn print_wchar_line(c: u32) {
    // FUN_00101487: printf("%ls\n", &{c, 0}) — print single wide char
    if let Some(ch) = char::from_u32(c) {
        println!("{}", ch);
    } else {
        println!();
    }
}

#[allow(dead_code)]
fn print_unsigned_line(n: u32) {
    // FUN_001014bd: printf("%u\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_hex_unsigned_char_line(b: u8) {
    // FUN_001014e4: printf("%02x\n", b)
    println!("{:02x}", b);
}

#[allow(dead_code)]
fn print_double_line(d: f64) {
    // FUN_0010150e: printf("%g\n", d)
    println!("{}", d);
}

#[allow(dead_code)]
fn print_struct_line(a: u32, b: u32) {
    // FUN_0010153b: printf("%d -- %d\n", a, b)
    println!("{} -- {}", a, b);
}

#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    // FUN_0010156d: for each byte printf("%02x"); then puts("")
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    println!("{}", s);
}

#[allow(dead_code)]
fn decode_hex_chars(dst: &mut [u8], src: &[u8]) -> usize {
    // FUN_001015cf: consume pairs of hex-digit chars; stop on non-hexdigit.
    let n = dst.len();
    let mut i = 0;
    while i < n {
        if 2 * i + 1 >= src.len() {
            return i;
        }
        if !src[2 * i].is_ascii_hexdigit() {
            break;
        }
        if !src[2 * i + 1].is_ascii_hexdigit() {
            return i;
        }
        let hi = (src[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (src[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    i
}

#[allow(dead_code)]
fn decode_hex_wchars(dst: &mut [u8], src: &[u32]) -> usize {
    // FUN_001016af: same as decode_hex_chars but over wide chars.
    let n = dst.len();
    let mut i = 0;
    while i < n {
        if 2 * i + 1 >= src.len() {
            return i;
        }
        let c0 = char::from_u32(src[2 * i]).filter(|c| c.is_ascii_hexdigit());
        if c0.is_none() {
            break;
        }
        let c1 = char::from_u32(src[2 * i + 1]).filter(|c| c.is_ascii_hexdigit());
        if c1.is_none() {
            return i;
        }
        let hi = c0.unwrap().to_digit(16).unwrap() as u8;
        let lo = c1.unwrap().to_digit(16).unwrap() as u8;
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    i
}

// FUN_0010176a
#[allow(dead_code)]
fn global_returns_true() -> i32 {
    1
}

// FUN_00101775
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}

// FUN_00101780
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// Empty/trivial application stubs: FUN_0010179e .. FUN_00101815 (18 functions).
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
#[allow(dead_code)]
fn fun_001017f2() {}
#[allow(dead_code)]
fn fun_001017f9() {}
#[allow(dead_code)]
fn fun_00101800() {}
#[allow(dead_code)]
fn fun_00101807() {}
#[allow(dead_code)]
fn fun_0010180e() {}
#[allow(dead_code)]
fn fun_00101815() {}
