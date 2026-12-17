//! Rust recompilation of the stripped x86-64 binary
//! `CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08`.
//!
//! Produced directly from Ghidra MCP machine-level views (disassembly, strings,
//! memory bytes, call targets). No decompiler output was used.
//!
//! Observable program (from `main` @ 0x1012a1):
//!   srand(time(NULL)); printLine("Calling bad()..."); bad(); printLine("Finished bad()");
//!
//! The defect lives in `bad` (@ 0x10121f): a 10-byte heap buffer receives a
//! 40-byte `memmove` (CWE131 incorrect size calculation -> CWE122 heap overflow).
//! See translation_notes.md for how safe Rust handles this.

use std::cell::Cell;

// ---------------------------------------------------------------------------
// staticReturnsTrue @ 0x101209  -> always 1
// staticReturnsFalse @ 0x101214 -> always 0
// ---------------------------------------------------------------------------
fn static_returns_true() -> bool {
    true
}

#[allow(dead_code)]
fn static_returns_false() -> bool {
    false
}

// ---------------------------------------------------------------------------
// printLine @ 0x1012f0 : if arg != NULL puts(arg)
// (puts appends a newline, matching libc behaviour)
// ---------------------------------------------------------------------------
fn print_line(s: &str) {
    println!("{}", s);
}

// ---------------------------------------------------------------------------
// printIntLine @ 0x101343 : printf("%d\n", v)
// ---------------------------------------------------------------------------
fn print_int_line(v: i32) {
    println!("{}", v);
}

// ---------------------------------------------------------------------------
// bad @ 0x10121f
//
// C-equivalent recovered from assembly:
//   char *data = NULL;
//   if (staticReturnsTrue())           // 0x101234
//       data = malloc(10);             // 0x101242, EDI = 0xa bytes
//       if (!data) exit(-1);           // 0x101252/0x101257
//   char source[40] = {0};             // local zeroed via PXOR/MOVAPS, 0x30..0x08
//   memmove(data, source, 40);         // 0x101280, EDX = 0x28 = 40 bytes
//   printIntLine(*(int*)data);         // 0x10128d
//   free(data);                        // 0x101299
//
// FLAW: the destination holds only 10 bytes, but 40 bytes are moved into it.
// ---------------------------------------------------------------------------
fn bad() {
    // data = NULL
    let mut data: Option<Vec<u8>> = None;

    if static_returns_true() {
        // data = malloc(10)  -- allocate exactly the 10 bytes the binary requests.
        // The binary checks for a NULL result and calls exit(-1); Rust's Vec
        // allocation aborts the process on allocation failure instead, which is
        // the faithful analogue of that error path.
        data = Some(vec![0u8; 10]);
    }

    // The binary unconditionally dereferences `data` after the if-block; if
    // staticReturnsTrue ever returned false, the original would crash on NULL.
    let mut data = data.expect("data was NULL (matches NULL-deref path of binary)");

    // source: 40-byte buffer, zero-initialised (binary zeroes [rbp-0x30..rbp-0x08]).
    let source: [u8; 40] = [0u8; 40];

    // memmove(data, source, 40). Faithful byte copy of all 40 source bytes into
    // the 10-byte destination. In safe Rust the indexing bounds check fires at
    // i == 10 and panics, neutralising the heap overflow (see notes).
    for i in 0..source.len() {
        data[i] = source[i];
    }

    // printIntLine(*(int*)data): read the first 4 bytes as a native-endian i32.
    let first = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    print_int_line(first);

    // free(data): handled by Vec's Drop.
}

// ---------------------------------------------------------------------------
// main @ 0x1012a1
// ---------------------------------------------------------------------------
fn main() {
    // srand(time(NULL)) @ 0x1012b5/0x1012bc. Only seeds the RNG consumed by the
    // (unused) globalReturnsTrueOrFalse helper; no observable effect here.
    srand(time_now());

    print_line("Calling bad()..."); // 0x102004
    bad(); // 0x1012d5
    print_line("Finished bad()"); // 0x102015
    // return 0
}

// ===========================================================================
// Support-library helpers present in the binary but NOT reached from main/bad
// (dead code in this "bad-only" build). Translated faithfully for completeness
// and marked dead_code so the crate builds cleanly.
// ===========================================================================

// printWLine @ 0x101312 : wprintf(L"%ls\n", arg)
#[allow(dead_code)]
fn print_w_line(s: &str) {
    println!("{}", s);
}

// printShortLine @ 0x10136a : printf("%hd\n", arg)
#[allow(dead_code)]
fn print_short_line(v: i16) {
    println!("{}", v);
}

// printFloatLine @ 0x101395 : printf("%f\n", (double)arg)
#[allow(dead_code)]
fn print_float_line(v: f32) {
    println!("{:.6}", v as f64);
}

// printLongLine @ 0x1013cc : printf("%ld\n", arg)
#[allow(dead_code)]
fn print_long_line(v: i64) {
    println!("{}", v);
}

// printLongLongLine @ 0x1013f6 : printf("%ld\n", arg)
#[allow(dead_code)]
fn print_long_long_line(v: i64) {
    println!("{}", v);
}

// printSizeTLine @ 0x101420 : printf("%zu\n", arg)
#[allow(dead_code)]
fn print_size_t_line(v: usize) {
    println!("{}", v);
}

// printHexCharLine @ 0x10144a : printf("%02x\n", (signed char)arg)
#[allow(dead_code)]
fn print_hex_char_line(v: i8) {
    println!("{:02x}", v as u8);
}

// printWcharLine @ 0x101474 : printf("%ls\n", &{wc,0})
#[allow(dead_code)]
fn print_wchar_line(wc: u32) {
    if let Some(c) = char::from_u32(wc) {
        println!("{}", c);
    }
}

// printUnsignedLine @ 0x1014aa : printf("%u\n", arg)
#[allow(dead_code)]
fn print_unsigned_line(v: u32) {
    println!("{}", v);
}

// printHexUnsignedCharLine @ 0x1014d1 : printf("%02x\n", (unsigned char)arg)
#[allow(dead_code)]
fn print_hex_unsigned_char_line(v: u8) {
    println!("{:02x}", v);
}

// printDoubleLine @ 0x1014fb : printf("%g\n", arg)
#[allow(dead_code)]
fn print_double_line(v: f64) {
    println!("{}", v);
}

// printStructLine @ 0x101528 : printf("%d -- %d\n", s.a, s.b)
#[allow(dead_code)]
fn print_struct_line(a: i32, b: i32) {
    println!("{} -- {}", a, b);
}

// printBytesLine @ 0x10155a : for i in 0..len printf("%02x", bytes[i]); puts("")
#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for &b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

// decodeHexChars @ 0x1015bc : parse "%02x" hex pairs until a non-hex digit.
#[allow(dead_code)]
fn decode_hex_chars(dest: &mut [u8], src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < dest.len() {
        if i * 2 + 1 >= src.len()
            || !src[i * 2].is_ascii_hexdigit()
            || !src[i * 2 + 1].is_ascii_hexdigit()
        {
            break;
        }
        let hi = (src[i * 2] as char).to_digit(16).unwrap();
        let lo = (src[i * 2 + 1] as char).to_digit(16).unwrap();
        dest[i] = ((hi << 4) | lo) as u8;
        i += 1;
    }
    i
}

// decodeHexWChars @ 0x10169c : wide analogue of decode_hex_chars.
#[allow(dead_code)]
fn decode_hex_wchars(dest: &mut [u8], src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < dest.len() {
        if i * 2 + 1 >= src.len() {
            break;
        }
        let c0 = char::from_u32(src[i * 2]);
        let c1 = char::from_u32(src[i * 2 + 1]);
        match (c0, c1) {
            (Some(a), Some(b)) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
                dest[i] = ((a.to_digit(16).unwrap() << 4) | b.to_digit(16).unwrap()) as u8;
                i += 1;
            }
            _ => break,
        }
    }
    i
}

// globalReturnsTrue @ 0x101757 -> 1
#[allow(dead_code)]
fn global_returns_true() -> bool {
    true
}

// globalReturnsFalse @ 0x101762 -> 0
#[allow(dead_code)]
fn global_returns_false() -> bool {
    false
}

// globalReturnsTrueOrFalse @ 0x10176d -> rand() % 2
#[allow(dead_code)]
fn global_returns_true_or_false() -> bool {
    (rand() % 2) != 0
}

// 18 byte-identical empty void stubs @ 0x10178b..0x101802.
#[allow(dead_code)]
fn empty_stub_1() {}
#[allow(dead_code)]
fn empty_stub_2() {}
#[allow(dead_code)]
fn empty_stub_3() {}
#[allow(dead_code)]
fn empty_stub_4() {}
#[allow(dead_code)]
fn empty_stub_5() {}
#[allow(dead_code)]
fn empty_stub_6() {}
#[allow(dead_code)]
fn empty_stub_7() {}
#[allow(dead_code)]
fn empty_stub_8() {}
#[allow(dead_code)]
fn empty_stub_9() {}
#[allow(dead_code)]
fn empty_stub_10() {}
#[allow(dead_code)]
fn empty_stub_11() {}
#[allow(dead_code)]
fn empty_stub_12() {}
#[allow(dead_code)]
fn empty_stub_13() {}
#[allow(dead_code)]
fn empty_stub_14() {}
#[allow(dead_code)]
fn empty_stub_15() {}
#[allow(dead_code)]
fn empty_stub_16() {}
#[allow(dead_code)]
fn empty_stub_17() {}
#[allow(dead_code)]
fn empty_stub_18() {}

// ---------------------------------------------------------------------------
// Minimal libc shims (time/srand/rand) so the seeding call and the dead RNG
// helper are faithfully represented. The LCG is NOT bit-identical to glibc's
// rand(); it is irrelevant to observable behaviour because no reachable code
// consumes rand() in this build.
// ---------------------------------------------------------------------------
thread_local! {
    static RNG_STATE: Cell<u32> = Cell::new(1);
}

fn time_now() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn srand(seed: u32) {
    RNG_STATE.with(|s| s.set(seed));
}

#[allow(dead_code)]
fn rand() -> i32 {
    RNG_STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff) as i32
    })
}
