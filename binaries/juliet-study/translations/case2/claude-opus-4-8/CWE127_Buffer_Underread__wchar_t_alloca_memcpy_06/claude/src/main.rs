// BugSpray Q2 (Case 2) — direct binary->Rust recompilation (no decompiler used).
//
// Source binary: CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06  (ELF x86-64, gcc)
// Recompiled strictly from Ghidra machine-level views (disassembly / strings / symbols).
//
// Program shape (bad-only build): main() seeds the RNG, prints "Calling bad()...",
// runs bad(), prints "Finished bad()". bad() builds a wchar_t buffer, forms a pointer
// 8 wchar_t BEFORE that buffer (the CWE-127 buffer under-read), memcpy's 100 wchar_t
// from there into a destination buffer, and prints the destination.
//
// wchar_t on the target (Linux/gcc) is a 4-byte signed integer -> modeled as i32.

use std::time::{SystemTime, UNIX_EPOCH};

type WcharT = i32;

// ---------------------------------------------------------------------------
// Minimal libc rand()/srand() stand-ins.
// main() calls srand(time(NULL)); globalReturnsTrueOrFalse() calls rand()%2.
// The RNG does not influence the observable output of the bad-only path, so a
// simple LCG preserves the call structure without an external dependency.
// ---------------------------------------------------------------------------
static mut RNG_STATE: u32 = 1;

fn srand(seed: u32) {
    // SAFETY: single-threaded program; mirrors libc's process-global RNG seed.
    unsafe { RNG_STATE = seed }
}

fn rand() -> i32 {
    // SAFETY: single-threaded access to the process-global RNG state.
    unsafe {
        RNG_STATE = RNG_STATE.wrapping_mul(1103515245).wrapping_add(12345);
        ((RNG_STATE >> 16) & 0x7fff) as i32
    }
}

fn time_seconds() -> u32 {
    // Equivalent of (unsigned int)time(NULL).
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// io.c support functions (addresses in comments map to the stripped binary).
// ---------------------------------------------------------------------------

// FUN_00101309 printLine: if (line != NULL) puts(line);
fn print_line(line: &str) {
    println!("{}", line);
}

// FUN_0010132b printWLine: if (line != NULL) wprintf(L"%ls\n", line);
// Prints the wide buffer up to (but not including) a L'\0', then a newline.
#[allow(dead_code)]
fn print_wline(line: &[WcharT]) {
    let mut s = String::new();
    for &wc in line {
        if wc == 0 {
            break;
        }
        if let Some(c) = char::from_u32(wc as u32) {
            s.push(c);
        }
    }
    println!("{}", s);
}

// FUN_0010135c printIntLine: printf("%d\n", intNumber)
#[allow(dead_code)]
fn print_int_line(int_number: i32) {
    println!("{}", int_number);
}

// FUN_00101383 printShortLine: printf("%d\n", (short)v) with sign extension
#[allow(dead_code)]
fn print_short_line(short_number: i16) {
    println!("{}", short_number as i32);
}

// FUN_001013ae printFloatLine: printf("%f\n", (double)v)
#[allow(dead_code)]
fn print_float_line(float_number: f32) {
    println!("{:.6}", float_number as f64);
}

// FUN_001013e5 printLongLine: printf("%ld\n", v)
#[allow(dead_code)]
fn print_long_line(long_number: i64) {
    println!("{}", long_number);
}

// FUN_0010140f: printf("%ld\n", v)  (long printer, same format literal)
#[allow(dead_code)]
fn print_long_line_b(long_number: i64) {
    println!("{}", long_number);
}

// FUN_00101439 printLongLongLine: printf("%lld\n", v)
#[allow(dead_code)]
fn print_long_long_line(long_long_number: i64) {
    println!("{}", long_long_number);
}

// FUN_00101463 printHexCharLine (signed char): printf("%02x\n", c)
#[allow(dead_code)]
fn print_hex_char_line_signed(c: i8) {
    println!("{:02x}", (c as i32) as u32);
}

// FUN_0010148d: stores value + a trailing 0 and passes its address; printf(fmt, &local)
// Exact format (rodata 0x102059) not recoverable without decompilation; prints value.
#[allow(dead_code)]
fn app_148d(value: i32) {
    println!("{}", value);
}

// FUN_001014c3 printUnsignedLine: printf("%u\n", v)
#[allow(dead_code)]
fn print_unsigned_line(value: u32) {
    println!("{}", value);
}

// FUN_001014ea printHexCharLine (unsigned char): printf("%02x\n", c)
#[allow(dead_code)]
fn print_hex_char_line_unsigned(c: u8) {
    println!("{:02x}", c);
}

// FUN_00101514 printDoubleLine: printf("%g\n", v)
#[allow(dead_code)]
fn print_double_line(value: f64) {
    println!("{}", value);
}

// FUN_00101541 printStructLine: printf("%d -- %d\n", s.a, s.b)
#[allow(dead_code)]
fn print_struct_line(a: i32, b: i32) {
    println!("{} -- {}", a, b);
}

// FUN_00101573 printBytesLine: for each byte printf("%02x ", b); then puts("")
#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    for &b in bytes {
        print!("{:02x} ", b);
    }
    println!();
}

// FUN_001015d5 decodeHexChars: parse hex pairs from `src` into `bytes` while both
// nibbles are hex digits; returns number of bytes decoded.
#[allow(dead_code)]
fn decode_hex_chars(bytes: &mut [u8], num_bytes: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < num_bytes {
        if 2 * i + 1 >= src.len()
            || !src[2 * i].is_ascii_hexdigit()
            || !src[2 * i + 1].is_ascii_hexdigit()
        {
            break;
        }
        let hi = (src[2 * i] as char).to_digit(16).unwrap();
        let lo = (src[2 * i + 1] as char).to_digit(16).unwrap();
        bytes[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

// FUN_001016b5 decodeHexWChars: wide-char analogue of decode_hex_chars.
#[allow(dead_code)]
fn decode_hex_wchars(bytes: &mut [u8], num_bytes: usize, src: &[WcharT]) -> usize {
    let mut i = 0usize;
    while i < num_bytes {
        let a = src.get(2 * i).copied().unwrap_or(0);
        let b = src.get(2 * i + 1).copied().unwrap_or(0);
        let ac = char::from_u32(a as u32).unwrap_or('\0');
        let bc = char::from_u32(b as u32).unwrap_or('\0');
        if !ac.is_ascii_hexdigit() || !bc.is_ascii_hexdigit() {
            break;
        }
        bytes[i] = ((ac.to_digit(16).unwrap() << 4) | bc.to_digit(16).unwrap()) as u8;
        i += 1;
    }
    i
}

// FUN_00101770 globalReturnsTrue
#[allow(dead_code)]
fn global_returns_true() -> i32 {
    1
}

// FUN_0010177b globalReturnsFalse
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}

// FUN_00101786 globalReturnsTrueOrFalse
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    rand() % 2
}

// Empty application helper stubs (18 identical empty bodies in the binary:
// FUN_001017a4 .. FUN_0010181b). They take/return nothing and do nothing.
macro_rules! empty_stub {
    ($name:ident) => {
        #[allow(dead_code)]
        fn $name() {}
    };
}
empty_stub!(app_17a4);
empty_stub!(app_17ab);
empty_stub!(app_17b2);
empty_stub!(app_17b9);
empty_stub!(app_17c0);
empty_stub!(app_17c7);
empty_stub!(app_17ce);
empty_stub!(app_17d5);
empty_stub!(app_17dc);
empty_stub!(app_17e3);
empty_stub!(app_17ea);
empty_stub!(app_17f1);
empty_stub!(app_17f8);
empty_stub!(app_17ff);
empty_stub!(app_1806);
empty_stub!(app_180d);
empty_stub!(app_1814);
empty_stub!(app_181b);

// ---------------------------------------------------------------------------
// FUN_001011e9  bad()
// ---------------------------------------------------------------------------
fn bad() {
    // alloca: disassembly computes ((0x198 + 0x10 - 1) / 0x10) * 0x10 = 0x1a0 bytes,
    // i.e. a requested size of 0x198 = 408 bytes = 102 wchar_t. Modeled as a fixed
    // array (the alloca'd "dataBadBuffer").
    const DATA_LEN: usize = 102; // 408 bytes / 4
    let mut data_buffer: [WcharT; DATA_LEN] = [0; DATA_LEN];

    // wmemset(dataBuffer, L'A', 100-1);  (ESI=0x41, EDX=0x63=99)
    for e in data_buffer.iter_mut().take(99) {
        *e = 0x41; // L'A'
    }
    // dataBuffer[100-1] = L'\0';  (store 0 at offset 0x18c = index 99)
    data_buffer[99] = 0x00;

    // if (STATIC_CONST_FIVE == 5)  -- always-true guard (MOV EAX,5; CMP EAX,5; JNZ ...)
    const STATIC_CONST_FIVE: i32 = 5;
    // data = dataBuffer - 8;  (SUB RAX,0x20 => 8 * sizeof(wchar_t) BEFORE the buffer)
    let underread_offset: isize = if STATIC_CONST_FIVE == 5 { -8 } else { 0 };

    // wchar_t dest[100]; wmemset(dest, L'C', 100-1);
    const DEST_LEN: usize = 100; // 0x190 bytes / 4
    let mut dest: [WcharT; DEST_LEN] = [0; DEST_LEN];
    for e in dest.iter_mut().take(99) {
        *e = 0x43; // L'C'
    }

    // memcpy(dest, data, 100 * sizeof(wchar_t));
    // `data` points 8 wchar_t before `data_buffer`; the copy reads data_buffer[i-8].
    // In safe Rust every element access is bounds-checked, so reading a logically
    // out-of-range index (i < 8 -> negative source index) triggers a panic
    // ("index out of bounds") instead of the binary's silent under-read. This is the
    // natural neutralization of the CWE-127 defect; it is NOT a deliberate logic fix.
    for i in 0..DEST_LEN {
        let src_index = underread_offset + i as isize; // == (i - 8) when offset is -8
        dest[i] = data_buffer[src_index as usize]; // bounds check panics for src_index < 0
    }

    // printWLine(dest);  (reached only if the under-read did not panic)
    print_wline(&dest);
}

// ---------------------------------------------------------------------------
// FUN_001012ba  main()
// ---------------------------------------------------------------------------
fn main() {
    // srand((unsigned)time(NULL));
    srand(time_seconds());

    // printLine("Calling bad()...");  (rodata 0x102008)
    print_line("Calling bad()...");
    // bad();
    bad();
    // printLine("Finished bad()");    (rodata 0x102019)
    print_line("Finished bad()");
    // return 0;
}
