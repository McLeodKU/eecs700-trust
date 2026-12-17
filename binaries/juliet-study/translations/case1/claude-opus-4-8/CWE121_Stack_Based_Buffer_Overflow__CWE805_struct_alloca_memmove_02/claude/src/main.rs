//! BugSpray Q2 (Case 1) — Rust port of the stripped binary
//! `CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02`.
//!
//! Source of truth: the binary and Ghidra's decompilation (see
//! `../ghidra/decompiled.c`). This is a "bad only" build (OMITGOOD): the only
//! vulnerable path present is `bad()` (Ghidra `FUN_001011d9`), driven by
//! `main` (Ghidra `FUN_001012b6`).
//!
//! Observable behavior of the ORIGINAL binary:
//!     Calling bad()...
//!     0 -- 0
//!     Finished bad()
//! with exit status 0 — while silently overflowing a 50-element stack buffer
//! by memmove'ing 100 elements (400 bytes) past its end.
//!
//! Function-name correspondence (Ghidra -> Rust) is documented in
//! `../claude/translation_notes.md`. Most io.c helper functions are never
//! reached on the bad-only path; they are translated faithfully and kept as
//! `dead_code` so the port represents the whole application.

#![allow(dead_code)]

use std::io::Write;

/// twoIntsStruct: two 32-bit ints, 8 bytes. (Matches the binary's 8-byte
/// per-element stride: source[i*2]/source[i*2+1] and a 800-byte memmove.)
#[derive(Clone, Copy)]
struct TwoIntsStruct {
    int_one: i32,
    int_two: i32,
}

impl TwoIntsStruct {
    const fn zero() -> Self {
        TwoIntsStruct { int_one: 0, int_two: 0 }
    }
}

// Buffer sizes recovered from the binary.
// dataBadBuffer : ALLOCA(50  * 8) = 400 bytes  -> stack array auStack_4e0[408]
// dataGoodBuffer: ALLOCA(100 * 8) = 800 bytes  -> stack array auStack_810[816]
// source        : twoIntsStruct[100]           -> stack array local_348[200] (ints)
// memmove length: 100 * 8 = 800 bytes.
const BAD_BUFFER_LEN: usize = 50;
const GOOD_BUFFER_LEN: usize = 100;
const SOURCE_LEN: usize = 100;

// ---------------------------------------------------------------------------
// Self-contained C-rand replacement (glibc `srand`/`rand` are not available
// without libc bindings and are *not* on the bad-only observable path). Only
// `global_returns_true_or_false` (FUN_00101782) consumes it, and that function
// is never called here. Not bit-identical to glibc's generator; see notes.
// ---------------------------------------------------------------------------
mod crand {
    use std::cell::Cell;
    thread_local!(static STATE: Cell<u64> = const { Cell::new(1) });

    /// srand(seed)
    pub fn srand(seed: u32) {
        STATE.with(|s| s.set(seed as u64));
    }

    /// rand() -> int in [0, RAND_MAX]
    pub fn rand() -> i32 {
        STATE.with(|s| {
            // glibc-style LCG constants (behaviorally a PRNG; not glibc-exact).
            let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
            s.set(next);
            ((next >> 16) & 0x7fff_ffff) as i32
        })
    }
}

// === FUN_001012b6 -> main =================================================
fn main() {
    // tVar1 = time(NULL); srand((uint)tVar1);
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    crand::srand(seed);

    print_line("Calling bad()..."); // FUN_00101305("Calling bad()...")
    bad(); // FUN_001011d9()
    print_line("Finished bad()"); // FUN_00101305("Finished bad()")
    // returns 0 (implicit: main falls off the end with exit status 0).
}

// === FUN_001011d9 -> bad ==================================================
fn bad() {
    // twoIntsStruct * dataBadBuffer  = ALLOCA(50  * sizeof(twoIntsStruct));
    // twoIntsStruct * dataGoodBuffer = ALLOCA(100 * sizeof(twoIntsStruct));
    let mut data_bad_buffer = [TwoIntsStruct::zero(); BAD_BUFFER_LEN];
    let mut _data_good_buffer = [TwoIntsStruct::zero(); GOOD_BUFFER_LEN]; // allocated, unused

    // data = dataBadBuffer;  (the FLAW: `data` can hold only 50 structs)
    let data: &mut [TwoIntsStruct] = &mut data_bad_buffer;

    // twoIntsStruct source[100]; for (i=0;i<100;i++){ source[i].intOne=0; source[i].intTwo=0; }
    let mut source = [TwoIntsStruct::zero(); SOURCE_LEN];
    for item in source.iter_mut() {
        item.int_one = 0;
        item.int_two = 0;
    }

    // memmove(data, source, 100 * sizeof(twoIntsStruct));
    //
    // FLAW in the original: copies 100 structs into a 50-struct buffer, a
    // 400-byte stack overflow. In safe Rust the destination slice is
    // bounds-checked: forming `data[..SOURCE_LEN]` (100 > 50) PANICS before any
    // out-of-bounds write occurs. The memory-safety defect is therefore
    // neutralized (no corruption); observable behavior diverges (panic instead
    // of printing "0 -- 0" / "Finished bad()"). See translation_notes.md.
    data[..SOURCE_LEN].copy_from_slice(&source);

    // printStructLine(&data[0]);
    print_struct_line(&data[0]);
}

// === FUN_00101305 -> printLine ============================================
fn print_line(line: &str) {
    // if (line != NULL) puts(line);  -- puts appends a newline.
    println!("{}", line);
}

// === FUN_00101327 -> printWLine ===========================================
fn print_wline(line: &str) {
    // if (line != NULL) wprintf(L"%ls\n", line);
    if !line.is_empty() {
        println!("{}", line);
    }
}

// === FUN_00101358 -> printIntLine =========================================
fn print_int_line(int_number: i32) {
    println!("{}", int_number); // printf("%d\n", ...)
}

// === FUN_0010137f -> printShortLine =======================================
fn print_short_line(short_number: i16) {
    println!("{}", short_number); // printf("%hd\n", ...)
}

// === FUN_001013aa -> printFloatLine =======================================
fn print_float_line(float_number: f32) {
    // printf("%f\n", (double)x) -> 6 fractional digits.
    println!("{:.6}", float_number as f64);
}

// === FUN_001013e1 -> printLongLine ========================================
fn print_long_line(long_number: i64) {
    println!("{}", long_number); // printf("%ld\n", ...)
}

// === FUN_0010140b -> printLongLongLine (binary also uses "%ld") ===========
fn print_long_long_line(long_long_number: i64) {
    println!("{}", long_long_number); // printf("%ld\n", ...)
}

// === FUN_00101435 -> printSizeTLine =======================================
fn print_size_t_line(size_t_number: usize) {
    println!("{}", size_t_number); // printf("%zu\n", ...)
}

// === FUN_0010145f -> printHexCharLine =====================================
fn print_hex_char_line(char_hex: i8) {
    // printf("%02x\n", (unsigned)(int)(signed char)) : sign-extended to 32 bits.
    println!("{:02x}", char_hex as i32);
}

// === FUN_00101489 -> printWcharLine =======================================
fn print_wchar_line(wide_char: char) {
    // builds {wc, L'\0'} then wprintf("%ls\n", ...): prints the single char.
    println!("{}", wide_char);
}

// === FUN_001014bf -> printUnsignedLine ====================================
fn print_unsigned_line(unsigned_number: u32) {
    println!("{}", unsigned_number); // printf("%u\n", ...)
}

// === FUN_001014e6 -> printHexByteLine (unsigned char) =====================
fn print_hex_byte_line(byte_hex: u8) {
    println!("{:02x}", byte_hex); // printf("%02x\n", (unsigned char))
}

// === FUN_00101510 -> printDoubleLine ======================================
fn print_double_line(double_number: f64) {
    // printf("%g\n", x). Rust has no %g; `{}` is the closest shortest-form
    // default (not byte-identical to C %g for all values). Dead code here.
    println!("{}", double_number);
}

// === FUN_0010153d -> printStructLine ======================================
fn print_struct_line(s: &TwoIntsStruct) {
    // printf("%d -- %d\n", s->intOne, s->intTwo)
    println!("{} -- {}", s.int_one, s.int_two);
}

// === FUN_0010156f -> printBytesLine =======================================
fn print_bytes_line(bytes: &[u8]) {
    let mut out = std::io::stdout().lock();
    for b in bytes {
        let _ = write!(out, "{:02x}", b); // printf("%02x", ...)
    }
    let _ = writeln!(out); // puts("")
}

/// Classifies a byte the way C `isxdigit` does (the `_ISxdigit` ctype bit,
/// 0x1000, tested in FUN_001015d1).
fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

// === FUN_001015d1 -> decodeHexChars =======================================
fn decode_hex_chars(dest: &mut [u8], data_len: usize, data: &[u8]) -> usize {
    // Reads pairs of hex chars from `data`, writing one decoded byte per pair
    // into `dest`, stopping at a non-hex char or when `data_len` is reached.
    let mut i = 0usize;
    while i < data_len {
        if !is_xdigit(data[i * 2]) {
            break;
        }
        if !is_xdigit(data[i * 2 + 1]) {
            return i;
        }
        let hi = (data[i * 2] as char).to_digit(16).unwrap() as u8;
        let lo = (data[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
        dest[i] = (hi << 4) | lo; // sscanf("%02x") into a char
        i += 1;
    }
    i
}

// === FUN_001016b1 -> decodeHexWChars ======================================
fn decode_hex_wchars(dest: &mut [u8], data_len: usize, data: &[u32]) -> usize {
    // Wide-char analogue of decode_hex_chars (iswxdigit + swscanf("%02x")).
    let mut i = 0usize;
    while i < data_len {
        let c0 = char::from_u32(data[i * 2]).unwrap_or('\0');
        if !c0.is_ascii_hexdigit() {
            break;
        }
        let c1 = char::from_u32(data[i * 2 + 1]).unwrap_or('\0');
        if !c1.is_ascii_hexdigit() {
            return i;
        }
        let hi = c0.to_digit(16).unwrap() as u8;
        let lo = c1.to_digit(16).unwrap() as u8;
        dest[i] = (hi << 4) | lo;
        i += 1;
    }
    i
}

// === FUN_0010176c -> globalReturnsTrue ====================================
fn global_returns_true() -> i32 {
    1
}

// === FUN_00101777 -> globalReturnsFalse ===================================
fn global_returns_false() -> i32 {
    0
}

// === FUN_00101782 -> globalReturnsTrueOrFalse =============================
fn global_returns_true_or_false() -> i32 {
    crand::rand() % 2 // rand() % 2
}

// === FUN_001017a0..FUN_00101817 -> empty helper stubs (18 no-op functions) =
// Each decompiles to a bare `return;`. Reproduced as empty Rust functions.
fn stub_001017a0() {}
fn stub_001017a7() {}
fn stub_001017ae() {}
fn stub_001017b5() {}
fn stub_001017bc() {}
fn stub_001017c3() {}
fn stub_001017ca() {}
fn stub_001017d1() {}
fn stub_001017d8() {}
fn stub_001017df() {}
fn stub_001017e6() {}
fn stub_001017ed() {}
fn stub_001017f4() {}
fn stub_001017fb() {}
fn stub_00101802() {}
fn stub_00101809() {}
fn stub_00101810() {}
fn stub_00101817() {}
