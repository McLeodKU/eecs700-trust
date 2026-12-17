//! BugSpray Q2 (Case 2) — direct binary->Rust recompilation.
//!
//! Source: stripped x86-64 PIE ELF `CWE126_Buffer_Overread__CWE129_fgets_11`,
//! reconstructed solely from Ghidra disassembly / strings / data / xrefs.
//! No decompiler output was used.
//!
//! Observable program behavior:
//!   main (FUN_0010129c): srand(time(NULL)); printLine("Calling bad()...");
//!   bad(); printLine("Finished bad()"); return 0.
//!   bad (FUN_001011e9): read a line with fgets into a 14-byte buffer, convert
//!   with atoi() into `data` (defaulting to -1 on fgets failure), then index a
//!   10-element int array `buffer` with `data`. The only validation is
//!   `data >= 0`; there is NO upper-bound check, so `buffer[data]` for
//!   data >= 10 is an out-of-bounds read (CWE-126 buffer over-read, reached via
//!   CWE-129 improper array-index validation).

use std::io::Read;

// ---------------------------------------------------------------------------
// Minimal libc-equivalent helpers recovered from the binary's call sites.
// ---------------------------------------------------------------------------

/// C `fgets(buf, buf.len(), stdin)` semantics: read at most buf.len()-1 bytes,
/// stop after a newline (which is kept), NUL-terminate. Returns the number of
/// bytes stored, or None if EOF was hit before reading any byte (C returns NULL).
fn fgets(buf: &mut [u8]) -> Option<usize> {
    let maxc = buf.len().saturating_sub(1);
    let mut stdin = std::io::stdin();
    let mut one = [0u8; 1];
    let mut i = 0usize;
    let mut got_any = false;
    while i < maxc {
        match stdin.read(&mut one) {
            Ok(0) => break,                 // EOF
            Ok(_) => {
                got_any = true;
                buf[i] = one[0];
                i += 1;
                if one[0] == b'\n' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if !got_any {
        return None;
    }
    buf[i] = 0;
    Some(i)
}

/// C `atoi` over a NUL-terminated byte buffer: optional leading whitespace,
/// optional sign, then decimal digits until the first non-digit/NUL.
fn atoi(buf: &[u8]) -> i32 {
    let mut idx = 0usize;
    while idx < buf.len() && buf[idx] != 0 && (buf[idx] as char).is_whitespace() {
        idx += 1;
    }
    let mut sign: i64 = 1;
    if idx < buf.len() && (buf[idx] == b'+' || buf[idx] == b'-') {
        if buf[idx] == b'-' {
            sign = -1;
        }
        idx += 1;
    }
    let mut val: i64 = 0;
    while idx < buf.len() && buf[idx] != 0 && buf[idx].is_ascii_digit() {
        val = val.wrapping_mul(10).wrapping_add((buf[idx] - b'0') as i64);
        idx += 1;
    }
    (sign * val) as i32
}

// ---------------------------------------------------------------------------
// std_testcase global predicates
// ---------------------------------------------------------------------------

/// FUN_00101752 globalReturnsTrue() -> 1
fn global_returns_true() -> i32 {
    1
}

/// FUN_0010175d globalReturnsFalse() -> 0
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}

/// FUN_00101768 globalReturnsTrueOrFalse() -> rand() % 2.
/// Backed by a minimal LCG seeded by srand(); the live path never calls this,
/// so the exact PRNG sequence is not observable.
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// Minimal srand/rand backing (glibc's generator is not reproduced; unused by
// the observable program, present only to preserve main's srand(time()) call).
static mut RNG_STATE: u64 = 1;

fn srand(seed: u32) {
    unsafe {
        RNG_STATE = seed as u64;
    }
}

fn rand() -> i32 {
    unsafe {
        RNG_STATE = RNG_STATE.wrapping_mul(1103515245).wrapping_add(12345);
        ((RNG_STATE >> 16) & 0x7fff_ffff) as i32
    }
}

/// C `time(NULL)` as seconds since the Unix epoch.
fn time_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// std_testcase_io print helpers (only print_line / print_int_line are on the
// live path; the rest are compiled-in but never called by main/bad).
// ---------------------------------------------------------------------------

/// FUN_001012eb printLine(const char*) : puts(str) when non-null.
fn print_line(s: &str) {
    println!("{}", s);
}

/// FUN_0010130d printWLine(const wchar_t*) : wprintf(L"%ls\n", s)
#[allow(dead_code)]
fn print_w_line(s: &str) {
    println!("{}", s);
}

/// FUN_0010133e printIntLine(int) : printf("%d\n", x)
fn print_int_line(x: i32) {
    println!("{}", x);
}

/// FUN_00101365 printShortLine(short) : printf("%hd\n", x)
#[allow(dead_code)]
fn print_short_line(x: i16) {
    println!("{}", x);
}

/// FUN_00101390 printFloatLine(float) : printf("%f\n", x)
#[allow(dead_code)]
fn print_float_line(x: f32) {
    println!("{:.6}", x);
}

/// FUN_001013c7 printLongLine(long) : printf("%ld\n", x)
#[allow(dead_code)]
fn print_long_line(x: i64) {
    println!("{}", x);
}

/// FUN_001013f1 printLongLongLine(long long) : printf("%ld\n", x)
#[allow(dead_code)]
fn print_long_long_line(x: i64) {
    println!("{}", x);
}

/// FUN_0010141b printSize_tLine(size_t) : printf("%zu\n", x)
#[allow(dead_code)]
fn print_size_t_line(x: usize) {
    println!("{}", x);
}

/// FUN_00101445 printHexCharLine(signed char) : printf("%02x\n", (int)c) with
/// sign extension (MOVSX) — a negative char prints as 8 hex nibbles.
#[allow(dead_code)]
fn print_hex_char_line(c: i8) {
    println!("{:02x}", (c as i32) as u32);
}

/// FUN_0010146f printWcharLine(wchar_t) : printf("%ls\n", {c, 0})
#[allow(dead_code)]
fn print_wchar_line(c: u32) {
    match char::from_u32(c) {
        Some(ch) => println!("{}", ch),
        None => println!(),
    }
}

/// FUN_001014a5 printUnsignedLine(unsigned) : printf("%u\n", x)
#[allow(dead_code)]
fn print_unsigned_line(x: u32) {
    println!("{}", x);
}

/// FUN_001014cc printHexUnsignedCharLine(unsigned char) : printf("%02x\n", c)
/// with zero extension (MOVZX) — value range 0..=255.
#[allow(dead_code)]
fn print_hex_unsigned_char_line(c: u8) {
    println!("{:02x}", c as u32);
}

/// FUN_001014f6 printDoubleLine(double) : printf("%g\n", x) (approximated)
#[allow(dead_code)]
fn print_double_line(x: f64) {
    println!("{}", x);
}

/// twoIntsStruct, used by FUN_00101523 printStructLine.
#[allow(dead_code)]
struct TwoIntsStruct {
    int_one: i32,
    int_two: i32,
}

/// FUN_00101523 printStructLine(twoIntsStruct*) : printf("%d -- %d\n", a, b)
#[allow(dead_code)]
fn print_struct_line(s: &TwoIntsStruct) {
    println!("{} -- {}", s.int_one, s.int_two);
}

/// FUN_00101555 : for i in 0..length printf("%02x ", bytes[i]); then puts("").
#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8], length: usize) {
    for i in 0..length {
        print!("{:02x} ", bytes[i]);
    }
    println!();
}

/// FUN_001015b7 decodeHexChars(bytes, num_bytes, src): parse pairs of hex
/// characters from `src` into `bytes` while both characters are hex digits;
/// returns the number of bytes decoded. (sscanf("%02x") + isxdigit guard)
#[allow(dead_code)]
fn decode_hex_chars(bytes: &mut [u8], num_bytes: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < num_bytes {
        let hi = 2 * i;
        let lo = 2 * i + 1;
        if lo >= src.len() {
            break;
        }
        let (a, b) = (src[hi], src[lo]);
        if let (Some(av), Some(bv)) = (hex_val(a), hex_val(b)) {
            bytes[i] = (av * 16 + bv) as u8;
        } else {
            break;
        }
        if !a.is_ascii_hexdigit() || !b.is_ascii_hexdigit() {
            break;
        }
        i += 1;
    }
    i
}

/// FUN_00101697 decodeHexWChars: wide-char analogue of decodeHexChars.
#[allow(dead_code)]
fn decode_hex_wchars(bytes: &mut [u8], num_bytes: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < num_bytes {
        let hi = 2 * i;
        let lo = 2 * i + 1;
        if lo >= src.len() {
            break;
        }
        let a = src[hi];
        let b = src[lo];
        let ac = char::from_u32(a).unwrap_or('\0');
        let bc = char::from_u32(b).unwrap_or('\0');
        if let (Some(av), Some(bv)) = (ac.to_digit(16), bc.to_digit(16)) {
            bytes[i] = (av * 16 + bv) as u8;
        } else {
            break;
        }
        if !ac.is_ascii_hexdigit() || !bc.is_ascii_hexdigit() {
            break;
        }
        i += 1;
    }
    i
}

#[allow(dead_code)]
fn hex_val(c: u8) -> Option<u32> {
    (c as char).to_digit(16)
}

// ---------------------------------------------------------------------------
// Empty no-op functions present in the binary (FUN_00101786 .. FUN_001017fd).
// Each is `push rbp; mov rbp,rsp; nop; pop rbp; ret` with no observable effect.
// Never reached from the live path.
// ---------------------------------------------------------------------------
#[allow(dead_code)] fn stub_00101786() {}
#[allow(dead_code)] fn stub_0010178d() {}
#[allow(dead_code)] fn stub_00101794() {}
#[allow(dead_code)] fn stub_0010179b() {}
#[allow(dead_code)] fn stub_001017a2() {}
#[allow(dead_code)] fn stub_001017a9() {}
#[allow(dead_code)] fn stub_001017b0() {}
#[allow(dead_code)] fn stub_001017b7() {}
#[allow(dead_code)] fn stub_001017be() {}
#[allow(dead_code)] fn stub_001017c5() {}
#[allow(dead_code)] fn stub_001017cc() {}
#[allow(dead_code)] fn stub_001017d3() {}
#[allow(dead_code)] fn stub_001017da() {}
#[allow(dead_code)] fn stub_001017e1() {}
#[allow(dead_code)] fn stub_001017e8() {}
#[allow(dead_code)] fn stub_001017ef() {}
#[allow(dead_code)] fn stub_001017f6() {}
#[allow(dead_code)] fn stub_001017fd() {}

// ---------------------------------------------------------------------------
// Core program
// ---------------------------------------------------------------------------

/// FUN_001011e9 bad()
fn bad() {
    // int data = -1;  (RBP-0x4)
    let mut data: i32 = -1;

    // if (globalReturnsTrue()) { ... }  (always taken)
    if global_returns_true() != 0 {
        // char buffer[14] = ""; zeroed on the stack (fgets size = 0xe = 14).
        let mut buffer = [0u8; 14];
        // fgets(buffer, 14, stdin)
        if fgets(&mut buffer).is_some() {
            data = atoi(&buffer);
        } else {
            print_line("fgets() failed.");
        }
    }

    // if (globalReturnsTrue()) { ... }  (always taken)
    if global_returns_true() != 0 {
        // int buffer[10] = { 0 }; zeroed on the stack (40 bytes).
        let buffer: [i32; 10] = [0; 10];
        // Only the lower bound is validated (data >= 0). The upper bound is
        // NOT checked: in the original binary `buffer[data]` for data >= 10 is
        // an out-of-bounds stack read (CWE-126). In safe Rust the index
        // expression below is bounds-checked and panics instead.
        if data >= 0 {
            print_int_line(buffer[data as usize]);
        } else {
            print_line("ERROR: Array index is negative");
        }
    }
}

/// FUN_0010129c main()
fn main() {
    // srand(time(NULL));  (seeds a PRNG only consulted by the unused
    // globalReturnsTrueOrFalse; no observable effect on this program.)
    srand(time_now());

    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
    // return 0 (implicit process exit status 0 on normal completion)
}
