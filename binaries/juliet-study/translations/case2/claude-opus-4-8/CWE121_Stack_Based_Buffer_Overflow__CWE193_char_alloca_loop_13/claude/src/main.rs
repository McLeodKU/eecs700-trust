// BugSpray Q2 Case 2 - direct binary->Rust recompilation (no decompiler used).
// Test: CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13
//
// Recovered entirely from Ghidra machine-level views (disassembly, strings,
// data, xrefs). Function/address correspondence is documented in
// ../translation_notes.md and mirrored by the `// @0x....` tags below.
//
// Program behavior (from main @0x1012cf):
//   srand(time(NULL)); printLine("Calling bad()..."); bad(); printLine("Finished bad()");
//
// The sink in bad() copies strlen(source)+1 == 11 bytes into a 10-byte buffer
// (CWE193 off-by-one feeding CWE121 stack overflow). In safe Rust the 11th
// write (index 10 into a 10-element buffer) is a bounds-checked panic, which
// neutralizes the out-of-bounds write instead of silently corrupting memory.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ---- global data recovered from the binary --------------------------------

// dword at 0x00102090, read value 0x00000005 (GLOBAL_CONST_FIVE).
const GLOBAL_CONST_FIVE: i32 = 5;

// ---- minimal libc shims (observable behavior only) ------------------------

static RAND_STATE: AtomicU64 = AtomicU64::new(1);

fn c_time() -> i64 {
    // time(NULL): seconds since the epoch.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn c_srand(seed: u32) {
    RAND_STATE.store(seed as u64, Ordering::Relaxed);
}

fn c_rand() -> i32 {
    // Simple LCG; only feeds global_returns_true_or_false (unreached). The exact
    // sequence is not observable in this program, so an LCG suffices.
    let mut x = RAND_STATE.load(Ordering::Relaxed);
    x = x.wrapping_mul(1103515245).wrapping_add(12345);
    RAND_STATE.store(x, Ordering::Relaxed);
    ((x >> 16) & 0x7fff) as i32
}

/// strlen over a NUL-terminated byte buffer (strlen @PLT 0x101050).
fn c_strlen(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

// ---- std_testcase_io.c helpers (application-defined, see notes) -----------

/// printLine(char*) @0x0010131e : if (s) puts(s);
/// Takes a NUL-terminated byte buffer; prints bytes up to the first NUL + '\n'
/// (matches puts). The C NULL guard is a no-op for a Rust slice.
fn print_line(s: &[u8]) {
    let n = c_strlen(s);
    println!("{}", String::from_utf8_lossy(&s[..n]));
}

/// printWLine(wchar_t*) @0x00101340 : wprintf(L"%ls\n", s)
#[allow(dead_code)]
fn print_wline(s: &[u32]) {
    let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    let txt: String = s[..n]
        .iter()
        .map(|&c| char::from_u32(c).unwrap_or('\u{FFFD}'))
        .collect();
    println!("{}", txt);
}

/// printIntLine(int) @0x00101371 : printf("%d\n", x)
#[allow(dead_code)]
fn print_int_line(x: i32) {
    println!("{}", x);
}

/// printShortLine(short) @0x00101398 : printf("%hd\n", x)
#[allow(dead_code)]
fn print_short_line(x: i16) {
    println!("{}", x);
}

/// printFloatLine(float) @0x001013c3 : printf("%f\n", (double)x)
#[allow(dead_code)]
fn print_float_line(x: f32) {
    println!("{:.6}", x as f64);
}

/// printLongLine(long) @0x001013fa : printf("%ld\n", x)
#[allow(dead_code)]
fn print_long_line(x: i64) {
    println!("{}", x);
}

/// printLongLongLine(long long) @0x00101424 : printf("%ld\n", x)
#[allow(dead_code)]
fn print_long_long_line(x: i64) {
    println!("{}", x);
}

/// printSize_tLine(size_t) @0x0010144e : printf("%zu\n", x)
#[allow(dead_code)]
fn print_size_t_line(x: usize) {
    println!("{}", x);
}

/// printHexCharLine(signed char) @0x00101478 : printf("%02x\n", (int)(signed char))
/// A negative signed char is sign-extended to int, so "%02x" of e.g. -1 prints
/// "ffffffff"; reproduce that by printing the int bit pattern.
#[allow(dead_code)]
fn print_hex_char_line(x: i8) {
    println!("{:02x}", (x as i32) as u32);
}

/// printWcharLine(wchar_t) @0x001014a2 : wchar_t s[2]={c,0}; printf("%ls\n", s)
#[allow(dead_code)]
fn print_wchar_line(c: i32) {
    let s = [c as u32, 0];
    print_wline(&s);
}

/// printUnsignedLine(unsigned) @0x001014d8 : printf("%u\n", x)
#[allow(dead_code)]
fn print_unsigned_line(x: u32) {
    println!("{}", x);
}

/// printHexUnsignedCharLine(unsigned char) @0x001014ff : printf("%02x\n", x)
#[allow(dead_code)]
fn print_hex_unsigned_char_line(x: u8) {
    println!("{:02x}", x);
}

/// printDoubleLine(double) @0x00101529 : printf("%g\n", x)
#[allow(dead_code)]
fn print_double_line(x: f64) {
    println!("{}", x);
}

#[allow(dead_code)]
struct TwoIntsStruct {
    int_one: i32,
    int_two: i32,
}

/// printStructLine(twoIntsStruct*) @0x00101556 : printf("%d -- %d\n", s->a, s->b)
#[allow(dead_code)]
fn print_struct_line(s: &TwoIntsStruct) {
    println!("{} -- {}", s.int_one, s.int_two);
}

/// printBytesLine(ptr,len) @0x00101588 : for i<len printf("%02x", b[i]); puts("")
#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for &b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

fn is_xdigit(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// decodeHexChars(dst,len,src) @0x001015ea
/// while i<len && isxdigit(src[2i]) && isxdigit(src[2i+1]): dst[i]=hex(src[2i..2i+2]); i++
/// returns i.
#[allow(dead_code)]
fn decode_hex_chars(dst: &mut [u8], len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < len
        && src.len() > 2 * i + 1
        && is_xdigit(src[2 * i])
        && is_xdigit(src[2 * i + 1])
    {
        let hi = (src[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (src[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    i
}

/// decodeHexWChars(dst,len,src) @0x001016ca : wide analogue of decode_hex_chars.
#[allow(dead_code)]
fn decode_hex_wchars(dst: &mut [u8], len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    let xd = |c: u32| char::from_u32(c).map_or(false, |ch| ch.is_ascii_hexdigit());
    while i < len && src.len() > 2 * i + 1 && xd(src[2 * i]) && xd(src[2 * i + 1]) {
        let hi = char::from_u32(src[2 * i]).unwrap().to_digit(16).unwrap() as u8;
        let lo = char::from_u32(src[2 * i + 1]).unwrap().to_digit(16).unwrap() as u8;
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    i
}

/// globalReturnsTrue() @0x00101785 : return 1
#[allow(dead_code)]
fn global_returns_true() -> i32 {
    1
}

/// globalReturnsFalse() @0x00101790 : return 0
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}

/// globalReturnsTrueOrFalse() @0x0010179b : return rand() % 2
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    c_rand() % 2
}

// Empty void() functions present in the binary (7 bytes each, no body).
// @0x17b9 0x17c0 0x17c7 0x17ce 0x17d5 0x17dc 0x17e3 0x17ea 0x17f1 0x17f8
// @0x17ff 0x1806 0x180d 0x1814 0x181b 0x1822 0x1829 0x1830
#[allow(dead_code)] fn empty_fn_17b9() {}
#[allow(dead_code)] fn empty_fn_17c0() {}
#[allow(dead_code)] fn empty_fn_17c7() {}
#[allow(dead_code)] fn empty_fn_17ce() {}
#[allow(dead_code)] fn empty_fn_17d5() {}
#[allow(dead_code)] fn empty_fn_17dc() {}
#[allow(dead_code)] fn empty_fn_17e3() {}
#[allow(dead_code)] fn empty_fn_17ea() {}
#[allow(dead_code)] fn empty_fn_17f1() {}
#[allow(dead_code)] fn empty_fn_17f8() {}
#[allow(dead_code)] fn empty_fn_17ff() {}
#[allow(dead_code)] fn empty_fn_1806() {}
#[allow(dead_code)] fn empty_fn_180d() {}
#[allow(dead_code)] fn empty_fn_1814() {}
#[allow(dead_code)] fn empty_fn_181b() {}
#[allow(dead_code)] fn empty_fn_1822() {}
#[allow(dead_code)] fn empty_fn_1829() {}
#[allow(dead_code)] fn empty_fn_1830() {}

// ---- the vulnerable sink --------------------------------------------------

/// bad() @0x001011d9
fn bad() {
    // alloca #1: dataBadBuffer, logical size 10 (CWE121 sink buffer).
    let mut data_bad_buffer: [u8; 10] = [0u8; 10];
    // alloca #2: dataGoodBuffer, logical size 11 (allocated by the binary but
    // never used by the sink; kept to preserve structure).
    let mut _data_good_buffer: [u8; 11] = [0u8; 11];

    // source = "AAAAAAAAAA\0" : 10 'A' bytes then NUL (built in-binary via an
    // 8-byte then a 3-byte immediate store at [RBP-0x33]/[RBP-0x2c]).
    let mut source: [u8; 11] = [b'A'; 11];
    source[10] = 0;

    // GLOBAL_CONST_FIVE is 5 in the binary, so the branch is always taken and
    // `data` aliases dataBadBuffer. (If it were not 5, `data` would stay an
    // uninitialized pointer in the original C -- unreachable here.)
    if GLOBAL_CONST_FIVE == 5 {
        data_bad_buffer[0] = 0; // data[0] = '\0'
    }

    let srclen = c_strlen(&source); // == 10

    // POTENTIAL FLAW: loop runs i in 0..=srclen (0..=10 -> 11 iterations),
    // writing data_bad_buffer[10] which is out of bounds for a 10-byte buffer.
    // Safe Rust bounds-checks this indexed write and PANICS on i == 10,
    // neutralizing the original silent stack overflow.
    for i in 0..=srclen {
        data_bad_buffer[i] = source[i];
    }

    // Unreachable in Rust (panic above). In the binary this printed the buffer.
    print_line(&data_bad_buffer);
}

// ---- entry point ----------------------------------------------------------

/// main() @0x001012cf
fn main() {
    c_srand(c_time() as u32); // srand(time(NULL))
    print_line(b"Calling bad()...\0");
    bad();
    print_line(b"Finished bad()\0");
}
