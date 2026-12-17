//! BugSpray Q2 Case 2 — direct Rust recompilation of the stripped x86-64 ELF
//! `CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13`.
//!
//! Reconstructed exclusively from Ghidra machine-level views (disassembly,
//! strings, data reads, cross-references). No decompiler output was used.
//!
//! Program behaviour (recovered from `main` @0x1012c1 and `bad` @0x11e9):
//!   main(): srand(time(NULL)); printLine("Calling bad()..."); bad();
//!           printLine("Finished bad()"); return 0;
//!   bad():  allocates a 100-element wchar_t (u32) buffer, fills it with L'A',
//!           then sets `data = dataBadBuffer - 8` (8 wchar_t BEFORE the buffer,
//!           the CWE-124 flaw, guarded by GLOBAL_CONST_FIVE==5), memcpy's 100
//!           wchar_t of L'C' into `data`, NUL-terminates, and printWLine(data).
//!
//! wchar_t on this target is 4 bytes (confirmed: wmemset count 0x63=99, element
//! stride 4, terminator at byte offset 0x18c=396 => index 99, memcpy size
//! 0x190=400 = 100*4).

#![allow(dead_code)]

use std::cell::Cell;

/// Read-only global at 0x00102090; raw bytes read via Ghidra = 05 00 00 00.
static GLOBAL_CONST_FIVE: i32 = 5;

// ---------------------------------------------------------------------------
// Minimal libc rand/srand/time model.
// rand() is referenced only by globalReturnsTrueOrFalse() (dead code here), so
// its exact sequence is not observable; a simple LCG is sufficient and faithful
// to "srand seeds a PRNG, rand draws from it".
// ---------------------------------------------------------------------------
thread_local! {
    static RAND_STATE: Cell<u64> = const { Cell::new(1) };
}

fn srand(seed: u32) {
    RAND_STATE.with(|s| s.set(seed as u64));
}

fn rand() -> i32 {
    RAND_STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff) as i32
    })
}

/// time(NULL): seconds since the Unix epoch, as the binary passes to srand.
fn time_seed() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

// ===========================================================================
// io.c support functions
// ===========================================================================

/// FUN_00101310  printLine: `if (line) puts(line);`  (puts appends '\n').
fn print_line(line: Option<&str>) {
    if let Some(s) = line {
        println!("{}", s);
    }
}

/// FUN_00101332  printWLine: `if (line) wprintf(L"%ls\n", line);`
/// `line` is a NUL-terminated wchar_t buffer.
fn print_w_line(line: Option<&[u32]>) {
    if let Some(buf) = line {
        let s: String = buf
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| char::from_u32(c).unwrap_or('\u{FFFD}'))
            .collect();
        println!("{}", s);
    }
}

/// FUN_00101363  printIntLine: printf("%d\n", x)
fn print_int_line(x: i32) {
    println!("{}", x);
}

/// FUN_0010138a  printShortLine: printf("%hd\n", (short)x)
fn print_short_line(x: i16) {
    println!("{}", x);
}

/// FUN_001013b5  printFloatLine: printf("%f\n", (double)x)
fn print_float_line(x: f32) {
    println!("{:.6}", x as f64);
}

/// FUN_001013ec  printLongLongLine: printf("%ld\n", x)
fn print_long_long_line(x: i64) {
    println!("{}", x);
}

/// FUN_00101416  second long-value printer: printf("%ld\n", x)
fn print_long_line(x: i64) {
    println!("{}", x);
}

/// FUN_00101440  printSize_tLine: printf("%zu\n", x)
fn print_size_t_line(x: usize) {
    println!("{}", x);
}

/// FUN_0010146a  printHexCharLine: printf("%02x\n", (signed char)x as int)
fn print_hex_char_line(x: i8) {
    // C: printf("%02x", (int)(signed char)x) -> sign-extended, unsigned hex.
    println!("{:02x}", (x as i32) as u32);
}

/// FUN_00101494  printWcharLine: wc[2] = {x, 0}; printf("%ls\n", wc)
fn print_wchar_line(x: u32) {
    let s: String = char::from_u32(x).map(String::from).unwrap_or_default();
    println!("{}", s);
}

/// FUN_001014ca  printUnsignedLine: printf("%u\n", x)
fn print_unsigned_line(x: u32) {
    println!("{}", x);
}

/// FUN_001014f1  printHexByteLine: printf("%02x\n", (unsigned char)x)
fn print_hex_byte_line(x: u8) {
    println!("{:02x}", x);
}

/// FUN_0010151b  printDoubleLine: printf("%g\n", x)
fn print_double_line(x: f64) {
    println!("{}", x);
}

/// FUN_00101548  printStructLine: printf("%d -- %d\n", s.a, s.b)
fn print_struct_line(s: &TwoIntsStruct) {
    println!("{} -- {}", s.a, s.b);
}

struct TwoIntsStruct {
    a: i32, // [ptr + 0]
    b: i32, // [ptr + 4]
}

/// FUN_0010157a  printBytesLine: for i in 0..len printf("%02x", p[i]); puts("")
fn print_bytes_line(p: &[u8], len: usize) {
    for i in 0..len {
        print!("{:02x}", p[i]);
    }
    println!();
}

/// FUN_001015dc  decodeHexChars: parse up to `data_len` pairs of hex ASCII from
/// `hex`, writing bytes into `data`; stop at the first non-hex nibble; returns
/// the number of bytes written.
fn decode_hex_chars(data: &mut [u8], data_len: usize, hex: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        if !is_ascii_hex(hex.get(2 * i).copied().unwrap_or(0))
            || !is_ascii_hex(hex.get(2 * i + 1).copied().unwrap_or(0))
        {
            break;
        }
        let hi = hex_val(hex[2 * i]);
        let lo = hex_val(hex[2 * i + 1]);
        data[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

/// FUN_001016bc  decodeHexWChars: wide-char analogue of decodeHexChars.
fn decode_hex_wchars(data: &mut [u8], data_len: usize, hex: &[u32]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let c0 = hex.get(2 * i).copied().unwrap_or(0);
        let c1 = hex.get(2 * i + 1).copied().unwrap_or(0);
        if !is_wide_hex(c0) || !is_wide_hex(c1) {
            break;
        }
        let hi = hex_val(c0 as u8);
        let lo = hex_val(c1 as u8);
        data[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

fn is_ascii_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}
fn is_wide_hex(c: u32) -> bool {
    char::from_u32(c).map(|ch| ch.is_ascii_hexdigit()).unwrap_or(false)
}
fn hex_val(c: u8) -> u32 {
    (c as char).to_digit(16).unwrap_or(0)
}

/// FUN_00101777  globalReturnsTrue: return 1
fn global_returns_true() -> i32 {
    1
}
/// FUN_00101782  globalReturnsFalse: return 0
fn global_returns_false() -> i32 {
    0
}
/// FUN_0010178d  globalReturnsTrueOrFalse: return rand() % 2
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// FUN_001017ab .. FUN_00101822 — 18 empty no-op functions (7 bytes each in the
// binary: prologue + NOP + epilogue). They have no callers and no effect.
fn stub_1017ab() {}
fn stub_1017b2() {}
fn stub_1017b9() {}
fn stub_1017c0() {}
fn stub_1017c7() {}
fn stub_1017ce() {}
fn stub_1017d5() {}
fn stub_1017dc() {}
fn stub_1017e3() {}
fn stub_1017ea() {}
fn stub_1017f1() {}
fn stub_1017f8() {}
fn stub_1017ff() {}
fn stub_101806() {}
fn stub_10180d() {}
fn stub_101814() {}
fn stub_10181b() {}
fn stub_101822() {}

// ===========================================================================
// FUN_001011e9  bad() — the CWE-124 buffer-underwrite function
// ===========================================================================
fn bad() {
    // wchar_t *dataBadBuffer = (wchar_t *)ALLOCA(100 * sizeof(wchar_t));
    // Modelled as exactly 100 u32 elements (400 bytes), matching the binary.
    let mut data_bad_buffer: Vec<u32> = vec![0u32; 100];

    // wmemset(dataBadBuffer, L'A', 100 - 1);  (ESI=0x41, EDX=0x63=99)
    for e in data_bad_buffer.iter_mut().take(99) {
        *e = 0x41; // L'A'
    }
    // dataBadBuffer[100 - 1] = L'\0';  (offset 0x18c = 99*4)
    data_bad_buffer[99] = 0;

    // `data` is a wchar_t* into dataBadBuffer, represented as a signed element
    // offset from the buffer base so the pre-buffer pointer is expressible.
    let data_offset: isize;
    if GLOBAL_CONST_FIVE == 5 {
        // FLAW (0x125f: SUB RAX,0x20): data = dataBadBuffer - 8 wchar_t.
        data_offset = -8;
    } else {
        // Unreachable: GLOBAL_CONST_FIVE is 5. In the binary `data` would be
        // uninitialised on this path; we never take it.
        data_offset = 0;
    }

    // wchar_t source[100]; wmemset(source, L'C', 100 - 1); source[99] = L'\0';
    let mut source: Vec<u32> = vec![0u32; 100];
    for e in source.iter_mut().take(99) {
        *e = 0x43; // L'C'
    }
    source[99] = 0;

    // memcpy(data, source, 100 * sizeof(wchar_t));  -> copy 100 u32 elements.
    // Each destination index is (data_offset + i). For data_offset = -8 the
    // first iteration targets index -8, i.e. 8 wchar_t BEFORE the buffer.
    for i in 0..100usize {
        let idx = data_offset + i as isize;
        // Safe indexing: Rust bounds-checks this write. A negative `idx`
        // becomes a huge usize and the Vec index panics, so the underwrite
        // cannot corrupt memory outside the allocation.
        data_bad_buffer[idx as usize] = source[i];
    }

    // data[100 - 1] = L'\0';
    let term_idx = data_offset + 99;
    data_bad_buffer[term_idx as usize] = 0;

    // printWLine(data);
    let start = data_offset as usize;
    print_w_line(Some(&data_bad_buffer[start..]));
}

// ===========================================================================
// FUN_001012c1  main()
// ===========================================================================
fn main() {
    // srand(time(NULL));
    srand(time_seed());

    // printLine("Calling bad()...");   string @0x102004
    print_line(Some("Calling bad()..."));

    // bad();
    bad();

    // printLine("Finished bad()");     string @0x102015
    print_line(Some("Finished bad()"));

    // main returns 0 (binary: MOV EAX,0 / LEAVE / RET).
    std::process::exit(0);
}
