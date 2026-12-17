//! BugSpray Q2 (Case 2): direct Rust recompilation of the stripped binary
//! `CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09`.
//!
//! Produced solely from Ghidra machine-level views (disassembly, strings,
//! data, cross-references). No decompiler output was used.
//!
//! Reachable program (from the binary's call graph):
//!   main -> srand(time(NULL)); printLine("Calling bad()..."); bad();
//!           printLine("Finished bad()");
//!   bad  -> malloc(50); memset(source,'C',99); source[99]=0;
//!           snprintf(data, 100, "%s", source); printLine(data); free(data);
//!
//! The original memory-safety defect: `data` is a 50-byte heap allocation but
//! snprintf is invoked with a size argument of 100 over a 99-char source, so
//! up to 100 bytes are written into the 50-byte buffer (heap overflow).
//!
//! All other application-defined functions (the std_testcase io.c helpers, the
//! decode helpers, globalReturns*, and 18 empty no-op functions) are present in
//! the binary but NOT reachable from main in this build. They are translated
//! faithfully for completeness and marked dead_code.

#![allow(dead_code)]

use std::io::Write;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Globals
// ---------------------------------------------------------------------------

/// dword at 0x0010208c, read by bad(); its initialized value is 1.
/// Corresponds to Juliet's GLOBAL_CONST_TRUE used by control-flow variant 09.
const GLOBAL_CONST_TRUE: i32 = 1;
const GLOBAL_CONST_FALSE: i32 = 0;

// ---------------------------------------------------------------------------
// libc-equivalent helpers (modelled from the imported PLT calls)
// ---------------------------------------------------------------------------

/// Length of a C string (bytes up to the first NUL).
fn c_strlen(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

/// Faithful model of C `snprintf(dst, size, "%s", src)` as used at 0x101292.
///
/// `dst`  : the actual heap allocation. Its length is the real capacity.
/// `size` : the C `size` argument (here 100). It bounds how many bytes the
///          formatted output occupies, INDEPENDENTLY of `dst`'s real capacity.
/// `src`  : the NUL-terminated source string.
///
/// Returns the number of characters that would have been written had the
/// buffer been large enough (C return-value semantics).
///
/// In C this writes `min(strlen(src), size-1)` characters plus a NUL into
/// `dst`, with no regard for `dst`'s true size -> heap overflow when
/// `size-1 >= dst.len()`. Here every write is a bounds-checked slice index, so
/// the first out-of-bounds write (at offset == dst.len()) panics instead of
/// corrupting the heap.
fn snprintf_s(dst: &mut [u8], size: usize, src: &[u8]) -> i32 {
    let srclen = c_strlen(src);
    if size != 0 {
        let limit = core::cmp::min(srclen, size - 1);
        for i in 0..limit {
            dst[i] = src[i]; // bounds-checked: panics when i >= dst.len()
        }
        dst[limit] = 0; // NUL terminator (also bounds-checked)
    }
    srclen as i32
}

// Minimal deterministic rand()/srand() to mirror the seeding main() performs.
// Only globalReturnsTrueOrFalse() consumes it, and that function is unreachable
// here, so the exact sequence is irrelevant to observable behavior.
static RAND_STATE: AtomicU32 = AtomicU32::new(1);

fn srand(seed: u32) {
    RAND_STATE.store(seed, Ordering::SeqCst);
}

fn rand() -> i32 {
    let next = RAND_STATE
        .load(Ordering::SeqCst)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RAND_STATE.store(next, Ordering::SeqCst);
    ((next >> 16) & 0x7fff) as i32
}

fn time_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// std_testcase io.c print helpers (FUN_00101301 .. FUN_0010156b)
// ---------------------------------------------------------------------------

/// FUN_00101301 printLine: `if (line) puts(line);`
fn print_line(line: &[u8]) {
    let n = c_strlen(line);
    let stdout = std::io::stdout();
    let mut h = stdout.lock();
    let _ = h.write_all(&line[..n]);
    let _ = h.write_all(b"\n");
}

/// FUN_00101323 printWLine: `wprintf(L"%ls\n", line)` (modelled over bytes)
fn print_w_line(line: &[u8]) {
    let n = c_strlen(line);
    println!("{}", String::from_utf8_lossy(&line[..n]));
}

/// FUN_00101354 printIntLine: `printf("%d\n", i)`
fn print_int_line(i: i32) {
    println!("{}", i);
}

/// FUN_0010137b printShortLine: `printf("%hd\n", s)`
fn print_short_line(s: i16) {
    println!("{}", s);
}

/// FUN_001013a6 printFloatLine: `printf("%f\n", (double)f)`
fn print_float_line(f: f32) {
    println!("{:.6}", f as f64);
}

/// FUN_001013dd printLongLine: `printf("%ld\n", l)`
fn print_long_line(l: i64) {
    println!("{}", l);
}

/// FUN_00101407 printLongLongLine: `printf("%ld\n", ll)`
fn print_long_long_line(ll: i64) {
    println!("{}", ll);
}

/// FUN_00101431 printSizeTLine: `printf("%zu\n", n)`
fn print_size_t_line(n: usize) {
    println!("{}", n);
}

/// FUN_0010145b printHexCharLine: `printf("%02x\n", (signed char)c)`
fn print_hex_char_line(c: i8) {
    // %02x promotes the (sign-extended) char through an int argument.
    println!("{:02x}", (c as i32) as u32);
}

/// FUN_00101485 printWcharLine: builds {wc, 0} and `printf("%ls\n", s)`
fn print_wchar_line(wc: i32) {
    match char::from_u32(wc as u32) {
        Some(ch) => println!("{}", ch),
        None => println!(),
    }
}

/// FUN_001014bb printUnsignedLine: `printf("%u\n", u)`
fn print_unsigned_line(u: u32) {
    println!("{}", u);
}

/// FUN_001014e2 printHexUnsignedCharLine: `printf("%02x\n", (unsigned char)c)`
fn print_hex_unsigned_char_line(c: u8) {
    println!("{:02x}", c);
}

/// FUN_0010150c printDoubleLine: `printf("%g\n", d)`
fn print_double_line(d: f64) {
    println!("{}", d);
}

/// FUN_00101539 printStructLine: `printf("%d -- %d\n", s->a, s->b)`
fn print_struct_line(s: &(i32, i32)) {
    println!("{} -- {}", s.0, s.1);
}

/// FUN_0010156b printBytesLine: per-byte `printf("%02x")` then `puts("")`
fn print_bytes_line(bytes: &[u8]) {
    let stdout = std::io::stdout();
    let mut h = stdout.lock();
    for &b in bytes {
        let _ = write!(h, "{:02x}", b);
    }
    let _ = writeln!(h);
}

// ---------------------------------------------------------------------------
// decode helpers (FUN_001015cd, FUN_001016ad) - unreachable in this build
// ---------------------------------------------------------------------------

fn hex_val(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'a'..=b'f' => Some((c - b'a' + 10) as u32),
        b'A'..=b'F' => Some((c - b'A' + 10) as u32),
        _ => None,
    }
}

/// FUN_001015cd decodeHexChars(dst, dst_len, src): parse pairs of hex digits
/// while both are xdigits and i < dst_len; returns count decoded.
fn decode_hex_chars(dst: &mut [u8], dst_len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < dst_len {
        let (Some(hi), Some(lo)) = (
            src.get(2 * i).copied().and_then(hex_val),
            src.get(2 * i + 1).copied().and_then(hex_val),
        ) else {
            break;
        };
        dst[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

/// FUN_001016ad decodeHexWChars(dst, dst_len, src): wide-char analogue over a
/// slice of 32-bit wchar_t values; returns count decoded.
fn decode_hex_wchars(dst: &mut [u8], dst_len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < dst_len {
        let (Some(hi), Some(lo)) = (
            src.get(2 * i)
                .and_then(|&w| u8::try_from(w).ok())
                .and_then(hex_val),
            src.get(2 * i + 1)
                .and_then(|&w| u8::try_from(w).ok())
                .and_then(hex_val),
        ) else {
            break;
        };
        dst[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

// ---------------------------------------------------------------------------
// global constant predicates (FUN_00101768 .. FUN_0010177e)
// ---------------------------------------------------------------------------

fn global_returns_true() -> i32 {
    1
}

fn global_returns_false() -> i32 {
    0
}

fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// ---------------------------------------------------------------------------
// 18 empty no-op functions (FUN_0010179c .. FUN_00101813), `void f(void){}`.
// Present in the binary, unreferenced in the reachable call graph.
// ---------------------------------------------------------------------------

fn sub_0010179c() {}
fn sub_001017a3() {}
fn sub_001017aa() {}
fn sub_001017b1() {}
fn sub_001017b8() {}
fn sub_001017bf() {}
fn sub_001017c6() {}
fn sub_001017cd() {}
fn sub_001017d4() {}
fn sub_001017db() {}
fn sub_001017e2() {}
fn sub_001017e9() {}
fn sub_001017f0() {}
fn sub_001017f7() {}
fn sub_001017fe() {}
fn sub_00101805() {}
fn sub_0010180c() {}
fn sub_00101813() {}

// ---------------------------------------------------------------------------
// FUN_00101219  bad
// ---------------------------------------------------------------------------

fn bad() {
    // char * data = NULL;
    let mut data: Vec<u8> = Vec::new();

    // if (GLOBAL_CONST_TRUE)  -- always taken (global == 1)
    if GLOBAL_CONST_TRUE != 0 {
        // data = (char*)malloc(50 * sizeof(char));
        // The malloc==NULL -> exit(-1) branch cannot occur with Vec allocation.
        data = vec![0u8; 50];
        // data[0] = '\0';
        data[0] = 0;
    }

    // char source[100];
    let mut source = [0u8; 100];
    // memset(source, 'C', 100 - 1);
    for b in source.iter_mut().take(99) {
        *b = b'C';
    }
    // source[100 - 1] = '\0';
    source[99] = 0;

    // POTENTIAL FLAW: snprintf is given size 100 but data holds only 50 bytes.
    // snprintf(data, 100, "%s", source);
    snprintf_s(&mut data, 100, &source);

    // printLine(data);
    print_line(&data);

    // free(data);  -> `data` (Vec) is dropped here.
}

// ---------------------------------------------------------------------------
// FUN_001012b2  main
// ---------------------------------------------------------------------------

fn main() {
    // srand(time(NULL));
    srand(time_now());

    // printLine("Calling bad()...");
    print_line(b"Calling bad()...\0");

    // bad();
    bad();

    // printLine("Finished bad()");
    print_line(b"Finished bad()\0");

    // return 0;
}
