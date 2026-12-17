//! BugSpray Q2 / Case 2 — direct Rust recompilation of a stripped x86-64 binary.
//!
//! Binary:  CWE415_Double_Free__malloc_free_char_34  (ELF64, x86-64, PIE, stripped)
//! Method:  written straight from Ghidra machine-level views (disassembly, strings,
//!          data/read_memory, xrefs). NO decompiler output was used.
//!
//! Observable program: main() seeds the C RNG, prints "Calling bad()...", runs
//! bad(), then prints "Finished bad()".  bad() allocates a 100-byte buffer, frees
//! it, aliases the pointer through a union, and frees it again (a DOUBLE FREE in
//! the original). See `bad()` and translation_notes.md for how safe Rust handles
//! that second free.
//!
//! Every application-defined function recovered from the binary is reproduced
//! below. Most of the print/decode/global helpers are linked-in Juliet support
//! code that the reachable program (main -> printLine/bad) never calls; they are
//! translated faithfully and marked `#[allow(dead_code)]`.

#![allow(dead_code)]

use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// bad()  — FUN_001011f9
//
// Original (from disassembly):
//     void *data = NULL;
//     data = malloc(100);              ; EDI=0x64 -> malloc
//     if (data == NULL) exit(-1);
//     free(data);                      ; first free
//     unionType u; u.a = data; data = u.b;   ; alias through a union (the "_34" flow)
//     free(data);                      ; SECOND free == double free
// ---------------------------------------------------------------------------
fn bad() {
    // malloc(0x64): a 100-byte char buffer. Rust's allocator aborts on OOM, so
    // the original `if (!data) exit(-1)` null-guard is preserved implicitly.
    let data: Vec<u8> = vec![0u8; 100];

    // free(data): first release. Dropping the Vec runs the allocator free().
    drop(data);

    // Original union aliasing (dataCopy = data; data = dataCopy) followed by a
    // second free(data). In safe Rust `data` was *moved* into drop() above and
    // no longer exists, so the aliased second free cannot be expressed. Writing
    //     drop(data);          // <-- would be: error[E0382]: use of moved value
    // fails to compile. Ownership statically prevents the double free, so the
    // defect is neutralized (see translation_notes.md). The aliasing step is a
    // no-op at the value level and carries no observable behavior, so nothing is
    // emitted here.
}

// ---------------------------------------------------------------------------
// main()  — FUN_00101253
//     srand(time(NULL)); printLine("Calling bad()..."); bad();
//     printLine("Finished bad()"); return 0;
// ---------------------------------------------------------------------------
fn main() {
    // srand(time(NULL)): seeds glibc's RNG. bad() never calls rand() on this
    // path, so the seed has no observable effect; we still compute time(NULL)
    // to mirror the call and feed the emulated RNG state.
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    crt::srand(seed);

    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
}

// ===========================================================================
// Juliet io.c support helpers (dead code on the reachable path; reproduced
// faithfully from the recovered printf/puts/wprintf format strings).
// ===========================================================================

/// printLine — FUN_001012a2: `if (line != NULL) puts(line);`
fn print_line(line: &str) {
    // &str is never null; the original NULL check is always-true here.
    println!("{}", line); // puts() appends a newline
}

/// printWLine — FUN_001012c4: `if (line) wprintf(L"%ls\n", line);`
fn print_wline(line: &str) {
    println!("{}", line);
}

/// printIntLine — FUN_001012f5: `printf("%d\n", intNumber);`
fn print_int_line(int_number: i32) {
    println!("{}", int_number);
}

/// printShortLine — FUN_0010131c: `printf("%hd\n", shortNumber);` (sign-extended)
fn print_short_line(short_number: i16) {
    println!("{}", short_number);
}

/// printFloatLine — FUN_00101347: `printf("%f\n", (double)floatNumber);`
fn print_float_line(float_number: f32) {
    // C "%f" prints 6 fractional digits by default.
    println!("{:.6}", float_number as f64);
}

/// printLongLine — FUN_0010137e: `printf("%ld\n", longNumber);`
fn print_long_line(long_number: i64) {
    println!("{}", long_number);
}

/// printLongLongLine — FUN_001013a8: `printf("%ld\n", longLongIntNumber);`
fn print_long_long_line(ll: i64) {
    println!("{}", ll);
}

/// printSizeTLine — FUN_001013d2: `printf("%zu\n", sizeTNumber);`
fn print_size_t_line(size_t_number: usize) {
    println!("{}", size_t_number);
}

/// printHexCharLine — FUN_001013fc: `printf("%02x\n", (signed char)charHex);`
/// The char is sign-extended to int, so 0x80..0xFF print as 8 hex digits.
fn print_hex_char_line(char_hex: i8) {
    println!("{:02x}", (char_hex as i32) as u32);
}

/// printWcharLine — FUN_00101426: build {wc, L'\0'} and `printf("%ls\n", arr);`
fn print_wchar_line(wide_char: u32) {
    match char::from_u32(wide_char) {
        Some(c) => println!("{}", c),
        None => println!(),
    }
}

/// printUnsignedLine — FUN_0010145c: `printf("%u\n", unsignedNumber);`
fn print_unsigned_line(unsigned_number: u32) {
    println!("{}", unsigned_number);
}

/// printHexUnsignedCharLine — FUN_00101483: `printf("%02x\n", (unsigned char)c);`
fn print_hex_unsigned_char_line(c: u8) {
    println!("{:02x}", c);
}

/// printDoubleLine — FUN_001014ad: `printf("%g\n", doubleNumber);`
fn print_double_line(double_number: f64) {
    // "%g" trims trailing zeros; Rust's default float Display is a close match.
    println!("{}", double_number);
}

#[repr(C)]
struct TwoIntsStruct {
    int_one: i32,
    int_two: i32,
}

/// printStructLine — FUN_001014da: `printf("%d -- %d\n", s->intOne, s->intTwo);`
fn print_struct_line(s: &TwoIntsStruct) {
    println!("{} -- {}", s.int_one, s.int_two);
}

/// printBytesLine — FUN_0010150c:
///     for (i=0;i<len;i++) printf("%02x", data[i]); puts("");
fn print_bytes_line(data: &[u8]) {
    let mut out = String::new();
    for &b in data {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out); // trailing puts("") -> newline
}

/// decodeHexChars — FUN_0010156e:
/// For each i < dst.len() while src[2i] and src[2i+1] are hex digits, parse the
/// two hex chars and store the byte in dst[i]. Returns number of bytes decoded.
fn decode_hex_chars(dst: &mut [u8], src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < dst.len() {
        let p0 = 2 * i;
        let p1 = 2 * i + 1;
        if p1 >= src.len()
            || !(src[p0] as char).is_ascii_hexdigit()
            || !(src[p1] as char).is_ascii_hexdigit()
        {
            break;
        }
        // sscanf(&src[2i], "%02x", &tmp): parse exactly two hex chars.
        let s = core::str::from_utf8(&src[p0..=p1]).unwrap_or("");
        let tmp = u32::from_str_radix(s, 16).unwrap_or(0);
        dst[i] = tmp as u8;
        i += 1;
    }
    i
}

/// decodeHexWChars — FUN_0010164e: wide-char analogue of decodeHexChars.
/// swscanf(&src[2i], L"%02x", &tmp); dst byte-store; while iswxdigit pairs.
fn decode_hex_wchars(dst: &mut [u8], src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < dst.len() {
        let p0 = 2 * i;
        let p1 = 2 * i + 1;
        if p1 >= src.len() || !is_wxdigit(src[p0]) || !is_wxdigit(src[p1]) {
            break;
        }
        let c0 = char::from_u32(src[p0]).unwrap_or('\0');
        let c1 = char::from_u32(src[p1]).unwrap_or('\0');
        let s: String = [c0, c1].iter().collect();
        let tmp = u32::from_str_radix(&s, 16).unwrap_or(0);
        dst[i] = tmp as u8; // original performs a byte store into dst
        i += 1;
    }
    i
}

fn is_wxdigit(wc: u32) -> bool {
    char::from_u32(wc).map(|c| c.is_ascii_hexdigit()).unwrap_or(false)
}

/// globalReturnsTrue — FUN_00101709: `return 1;`
fn global_returns_true() -> i32 {
    1
}

/// globalReturnsFalse — FUN_00101714: `return 0;`
fn global_returns_false() -> i32 {
    0
}

/// globalReturnsTrueOrFalse — FUN_0010171f: `return rand() % 2;` (abs modulo)
fn global_returns_true_or_false() -> i32 {
    (crt::rand() % 2).abs()
}

// ---------------------------------------------------------------------------
// Minimal glibc-style RNG emulation so srand()/rand() behave deterministically.
// Only used by the (dead) globalReturnsTrueOrFalse helper; main() seeds it.
// ---------------------------------------------------------------------------
mod crt {
    use std::cell::Cell;
    thread_local!(static STATE: Cell<u64> = Cell::new(1));

    pub fn srand(seed: u32) {
        STATE.with(|s| s.set(seed as u64));
    }

    /// POSIX example rand(): state = state*1103515245 + 12345; return (state>>16)&0x7fff.
    pub fn rand() -> i32 {
        STATE.with(|s| {
            let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
            s.set(next);
            ((next >> 16) & 0x7fff) as i32
        })
    }
}

// ===========================================================================
// Empty no-op functions FUN_0010173d and FUN_00101744..FUN_001017b4.
// Each is `push rbp; mov rbp,rsp; nop; pop rbp; ret` in the binary (confirmed
// by read_memory: the 7-byte pattern 55 48 89 e5 90 5d c3 repeated). They are
// unreferenced and have no observable behavior; reproduced as empty fns so the
// translated-function count matches the disassembled-function count.
// ===========================================================================
fn empty_stub_0010173d() {}
fn empty_stub_00101744() {}
fn empty_stub_0010174b() {}
fn empty_stub_00101752() {}
fn empty_stub_00101759() {}
fn empty_stub_00101760() {}
fn empty_stub_00101767() {}
fn empty_stub_0010176e() {}
fn empty_stub_00101775() {}
fn empty_stub_0010177c() {}
fn empty_stub_00101783() {}
fn empty_stub_0010178a() {}
fn empty_stub_00101791() {}
fn empty_stub_00101798() {}
fn empty_stub_0010179f() {}
fn empty_stub_001017a6() {}
fn empty_stub_001017ad() {}
fn empty_stub_001017b4() {}
