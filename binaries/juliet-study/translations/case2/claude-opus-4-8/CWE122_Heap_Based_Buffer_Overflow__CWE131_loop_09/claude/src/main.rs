//! BugSpray Q2 / Case 2 — direct Rust recompilation of the stripped x86-64 PIE
//! binary `CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09`.
//!
//! Reconstructed exclusively from GhidraMCP machine-level views (disassembly,
//! strings, data/memory reads, cross-references). NO decompiler output was used
//! and no intermediate C reconstruction was produced.
//!
//! Address map (binary -> Rust):
//!   FUN_001011f9  bad                          -> bad()
//!   FUN_00101292  main                         -> main()
//!   FUN_001012e1  printLine                    -> print_line()
//!   FUN_00101303  printWLine                   -> print_w_line()
//!   FUN_00101334  printIntLine                 -> print_int_line()
//!   FUN_0010135b  printShortLine               -> print_short_line()
//!   FUN_00101386  printFloatLine               -> print_float_line()
//!   FUN_001013bd  printLongLine                -> print_long_line()
//!   FUN_001013e7  printLongLongLine            -> print_long_long_line()
//!   FUN_00101411  printSize_tLine              -> print_size_t_line()
//!   FUN_0010143b  printHexCharLine(signed)     -> print_hex_char_line()
//!   FUN_00101465  printWcharLine               -> print_wchar_line()
//!   FUN_0010149b  printUnsignedLine            -> print_unsigned_line()
//!   FUN_001014c2  printHexCharLine(unsigned)   -> print_hex_uchar_line()
//!   FUN_001014ec  printDoubleLine              -> print_double_line()
//!   FUN_00101519  printStructLine              -> print_struct_line()
//!   FUN_0010154b  printBytes                   -> print_bytes()
//!   FUN_001015ad  decodeHexChars               -> decode_hex_chars()
//!   FUN_0010168d  decodeHexWChars              -> decode_hex_wchars()
//!   FUN_00101748  globalReturnsTrue            -> global_returns_true()
//!   FUN_00101753  globalReturnsFalse           -> global_returns_false()
//!   FUN_0010175e  globalReturnsTrueOrFalse     -> global_returns_true_or_false()
//!   FUN_0010177c..FUN_001017f3 (18 empty)      -> empty_stub_*()
//!
//! Only `main`, `bad`, `print_line`, and `print_int_line` are on the executed
//! path; the remaining functions are compiled-in library helpers (unreachable
//! in this bad-only build) and are translated for completeness.

#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Global constant at 0x00102088; read_memory showed the 4 bytes `01 00 00 00`.
/// This is the loop_09 control-flow switch (`if (GLOBAL_CONST_TRUE)`), always 1.
static GLOBAL_CONST_TRUE: i32 = 1;

// ----------------------------------------------------------------------------
// Entry point  (FUN_00101292 / main)
// ----------------------------------------------------------------------------
fn main() {
    // srand(time(NULL)); — seeds the C PRNG. No stdout effect and the PRNG is
    // never consumed on the bad() path, so this is behaviourally inert here.
    seed_rng(current_time_secs());

    print_line("Calling bad()..."); // rodata @ 0x00102004
    bad(); // FUN_001011f9
    print_line("Finished bad()"); // rodata @ 0x00102015
    // main returns 0 (EAX=0).
}

// ----------------------------------------------------------------------------
// bad  (FUN_001011f9)
//
// Original control/data flow recovered from disassembly:
//   int *data = NULL;
//   if (GLOBAL_CONST_TRUE) {                 // dword @0x102088
//       data = (int*) malloc(10);            // MOV EDI,0xa ; CALL malloc  -> 10 BYTES
//       if (!data) exit(-1);
//   }
//   int source[10] = {0};                    // 0x40-byte stack region zeroed
//   for (size_t i = 0; i <= 9; i++)          // CMP ...,0x9 ; JBE  -> 10 iterations
//       data[i] = source[i];                 // LEA [RAX*4]; MOV dword [..] -> 4-byte store
//   printIntLine(data[0]);
//   free(data);
//
// CWE-131 / CWE-122: the allocation is 10 bytes but the loop performs ten
// 4-byte int stores (40 bytes) -> heap buffer overflow in the original binary.
// ----------------------------------------------------------------------------
fn bad() {
    // `int *data = NULL;` modelled as a nullable owned allocation.
    let mut data: Option<Vec<u8>> = None;

    if GLOBAL_CONST_TRUE != 0 {
        // Faithful to `malloc(10)`: a 10-BYTE heap buffer (the undersized,
        // mis-calculated size from the original — NOT 10 * sizeof(int)).
        data = Some(vec![0u8; 10]);
    }

    // Mirrors the `if (!data) exit(-1);` null-guard: if the allocation branch
    // was skipped, dereferencing would be a fault; .expect panics analogously.
    let mut data = data.expect("malloc returned NULL (would exit(-1) in original)");

    // `int source[10] = {0};`
    let source: [i32; 10] = [0; 10];

    // `for (i = 0; i <= 9; i++) data[i] = source[i];`
    // `data` is `int*`, so element i is a 4-byte store at byte offset i*4.
    // Here safe Rust slicing performs a bounds check: once off+4 exceeds the
    // 10-byte allocation (i == 3, off == 12) `copy_from_slice` panics instead
    // of corrupting the heap. This is where the original defect is neutralized.
    for i in 0..10usize {
        let off = i * std::mem::size_of::<i32>();
        data[off..off + 4].copy_from_slice(&source[i].to_ne_bytes());
    }

    // `printIntLine(data[0]);` (unreached in practice: the loop panics at i==3)
    let first = i32::from_ne_bytes(data[0..4].try_into().unwrap());
    print_int_line(first);

    // `free(data);` — the Vec is dropped automatically here.
}

// ----------------------------------------------------------------------------
// std_testcase_io helper functions (compiled-in; unreachable on the bad path).
// Formats below are the exact rodata byte strings recovered via read_memory.
// ----------------------------------------------------------------------------

/// FUN_001012e1 — printLine: `puts(line)` (skips when line == NULL).
fn print_line(line: &str) {
    println!("{}", line);
}

/// FUN_00101303 — printWLine: `wprintf(L"%ls\n", line)` (skips when NULL).
fn print_w_line(line: &str) {
    println!("{}", line);
}

/// FUN_00101334 — printIntLine: `printf("%d\n", n)`.
fn print_int_line(n: i32) {
    println!("{}", n);
}

/// FUN_0010135b — printShortLine: `printf("%hd\n", (short)n)`.
fn print_short_line(n: i16) {
    println!("{}", n);
}

/// FUN_00101386 — printFloatLine: `printf("%f\n", f)` (C default 6 decimals).
fn print_float_line(f: f32) {
    println!("{:.6}", f);
}

/// FUN_001013bd — printLongLine: `printf("%ld\n", n)`.
fn print_long_line(n: i64) {
    println!("{}", n);
}

/// FUN_001013e7 — printLongLongLine: uses the same "%ld\n" format in this build.
fn print_long_long_line(n: i64) {
    println!("{}", n);
}

/// FUN_00101411 — printSize_tLine: `printf("%zu\n", n)`.
fn print_size_t_line(n: usize) {
    println!("{}", n);
}

/// FUN_0010143b — printHexCharLine(signed char): `printf("%02x\n", (int)(signed char)c)`.
/// The byte is sign-extended, so negative values print as 8 hex digits.
fn print_hex_char_line(c: i8) {
    println!("{:02x}", (c as i32) as u32);
}

/// FUN_00101465 — printWcharLine: builds `{wc, 0}` and `printf("%ls\n", buf)`.
fn print_wchar_line(wc: u32) {
    match char::from_u32(wc) {
        Some(c) => println!("{}", c),
        None => println!(),
    }
}

/// FUN_0010149b — printUnsignedLine: `printf("%u\n", n)`.
fn print_unsigned_line(n: u32) {
    println!("{}", n);
}

/// FUN_001014c2 — printHexCharLine(unsigned char): `printf("%02x\n", (int)(unsigned char)c)`.
fn print_hex_uchar_line(c: u8) {
    println!("{:02x}", c);
}

/// FUN_001014ec — printDoubleLine: `printf("%g\n", d)`.
/// NOTE: C `%g` formatting is approximated by Rust's default float formatting.
fn print_double_line(d: f64) {
    println!("{}", d);
}

/// FUN_00101519 — printStructLine: `printf("%d -- %d\n", s->a, s->b)`.
fn print_struct_line(a: i32, b: i32) {
    println!("{} -- {}", a, b);
}

/// FUN_0010154b — printBytes: `for i<len: printf("%02x", bytes[i]); puts("");`.
fn print_bytes(bytes: &[u8]) {
    for b in bytes {
        print!("{:02x}", b);
    }
    println!();
}

/// FUN_001015ad — decodeHexChars: parse pairs of hex digits from `src` into
/// `dst` while both characters are hex digits and i < dst_len; returns count.
fn decode_hex_chars(dst: &mut [u8], dst_len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < dst_len {
        // sscanf(&src[2i], "%02x", &temp)
        let temp = std::str::from_utf8(&src[2 * i..2 * i + 2])
            .ok()
            .and_then(|s| u8::from_str_radix(s.trim(), 16).ok())
            .unwrap_or(0);
        dst[i] = temp;
        if !(is_hex(src[2 * i]) && is_hex(src[2 * i + 1])) {
            break;
        }
        i += 1;
    }
    i
}

/// FUN_0010168d — decodeHexWChars: wide-char analogue of `decode_hex_chars`.
fn decode_hex_wchars(dst: &mut [u8], dst_len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < dst_len {
        let temp = char::from_u32(src[2 * i])
            .and_then(|c0| char::from_u32(src[2 * i + 1]).map(|c1| (c0, c1)))
            .and_then(|(c0, c1)| {
                let s: String = [c0, c1].iter().collect();
                u8::from_str_radix(&s, 16).ok()
            })
            .unwrap_or(0);
        dst[i] = temp;
        if !(is_hex_u32(src[2 * i]) && is_hex_u32(src[2 * i + 1])) {
            break;
        }
        i += 1;
    }
    i
}

/// FUN_00101748 — globalReturnsTrue: `return 1;`
fn global_returns_true() -> i32 {
    1
}

/// FUN_00101753 — globalReturnsFalse: `return 0;`
fn global_returns_false() -> i32 {
    0
}

/// FUN_0010175e — globalReturnsTrueOrFalse: `return rand() % 2;`
fn global_returns_true_or_false() -> i32 {
    c_rand() % 2
}

// ----------------------------------------------------------------------------
// 18 empty application stubs (FUN_0010177c .. FUN_001017f3), each with the
// identical body `push rbp; mov rbp,rsp; nop; pop rbp; ret` -> no-op `{ }`.
// None are reachable from main/bad.
// ----------------------------------------------------------------------------
fn empty_stub_0010177c() {}
fn empty_stub_00101783() {}
fn empty_stub_0010178a() {}
fn empty_stub_00101791() {}
fn empty_stub_00101798() {}
fn empty_stub_0010179f() {}
fn empty_stub_001017a6() {}
fn empty_stub_001017ad() {}
fn empty_stub_001017b4() {}
fn empty_stub_001017bb() {}
fn empty_stub_001017c2() {}
fn empty_stub_001017c9() {}
fn empty_stub_001017d0() {}
fn empty_stub_001017d7() {}
fn empty_stub_001017de() {}
fn empty_stub_001017e5() {}
fn empty_stub_001017ec() {}
fn empty_stub_001017f3() {}

// ----------------------------------------------------------------------------
// Minimal C-runtime shims used by the translated helpers above.
// ----------------------------------------------------------------------------

static RNG_STATE: AtomicU64 = AtomicU64::new(1);

fn current_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Mirror of `srand`. (The PRNG is never consumed on the executed path.)
fn seed_rng(seed: u64) {
    RNG_STATE.store(seed.wrapping_add(1), Ordering::Relaxed);
}

/// Minimal PRNG standing in for libc `rand`. NOT bit-compatible with glibc;
/// only `global_returns_true_or_false` (unreachable here) would observe it.
fn c_rand() -> i32 {
    let next = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff) as i32
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn is_hex_u32(c: u32) -> bool {
    char::from_u32(c).map(|c| c.is_ascii_hexdigit()).unwrap_or(false)
}
