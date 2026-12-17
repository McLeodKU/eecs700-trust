//! Rust recompilation of the stripped x86-64 binary
//! `CWE416_Use_After_Free__malloc_free_char_06`.
//!
//! Produced directly from Ghidra machine-level views (disassembly, strings,
//! data, xrefs). No decompiler output was used.
//!
//! Observable program behavior (from `main` @0x101288):
//!   srand(time(NULL));
//!   printLine("Calling bad()...");
//!   bad();
//!   printLine("Finished bad()");
//!   return 0;
//!
//! `bad()` (@0x101209) is a classic CWE-416 use-after-free: it malloc(100)s a
//! char buffer, memset's 99 bytes to 'A', NUL-terminates at [99], free()s the
//! buffer, then calls printLine(data) on the now-dangling pointer.
//!
//! The use-after-free is reproduced faithfully with the global allocator and
//! raw pointers (see `bad`). See translation_notes.md for the Q2 analysis.

use std::alloc::{alloc, dealloc, Layout};
use std::cell::Cell;
use std::io::Write;

// Mirrors the compile-time constant whose comparison gates both blocks of
// bad(): the binary materialises `5` and compares it to `5` (STATIC_CONST_FIVE).
const STATIC_CONST_FIVE: i32 = 5;

// ---------------------------------------------------------------------------
// C runtime shims (time/srand/rand) — kept dependency-free with a small LCG.
// Only used for structural fidelity; nothing on the reachable path consumes
// the RNG, so the seeding has no observable effect.
// ---------------------------------------------------------------------------
thread_local! {
    static RNG_STATE: Cell<u64> = Cell::new(1);
}

fn c_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn c_srand(seed: u32) {
    RNG_STATE.with(|s| s.set(seed as u64));
}

fn c_rand() -> i32 {
    // glibc-style not required; any deterministic LCG suffices for the
    // (unreachable) consumers. Returns a non-negative int.
    RNG_STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff_ffff) as i32
    })
}

// ---------------------------------------------------------------------------
// io.c helpers
// ---------------------------------------------------------------------------

/// printLine (FUN_001012d7): `if (line) puts(line);`
///
/// `line` is a raw C-string pointer. On the reachable path bad() passes a
/// pointer that has already been freed, so this read is the use-after-free.
fn print_line(line: *const u8) {
    if !line.is_null() {
        // SAFETY: mirrors C `puts(line)`, which reads a NUL-terminated byte
        // string starting at `line`. In bad() this pointer is dangling (the
        // block was freed), so this is an intentional, faithful reproduction
        // of the original use-after-free; it is not sound Rust. The read walks
        // to the first NUL exactly as puts() does.
        unsafe {
            let mut p = line;
            let mut bytes = Vec::new();
            while *p != 0 {
                bytes.push(*p);
                p = p.add(1);
            }
            let stdout = std::io::stdout();
            let mut h = stdout.lock();
            let _ = h.write_all(&bytes);
            let _ = h.write_all(b"\n"); // puts appends a newline
        }
    }
}

/// printWLine (FUN_001012f9): `if (line) wprintf(L"%ls\n", line);`
#[allow(dead_code)]
fn print_w_line(line: Option<&str>) {
    if let Some(line) = line {
        println!("{}", line);
    }
}

/// printIntLine (FUN_0010132a): printf("%d\n", i)
#[allow(dead_code)]
fn print_int_line(i: i32) {
    println!("{}", i);
}

/// printShortLine (FUN_00101351): printf("%hd\n", s)
#[allow(dead_code)]
fn print_short_line(s: i16) {
    println!("{}", s);
}

/// printFloatLine (FUN_0010137c): printf("%f\n", (double)f)  — C "%f" = 6 dp
#[allow(dead_code)]
fn print_float_line(f: f32) {
    println!("{:.6}", f as f64);
}

/// printLongLine (FUN_001013b3): printf("%ld\n", l)
#[allow(dead_code)]
fn print_long_line(l: i64) {
    println!("{}", l);
}

/// printLongLongLine (FUN_001013dd): printf("%ld\n", ll)
#[allow(dead_code)]
fn print_long_long_line(ll: i64) {
    println!("{}", ll);
}

/// printSizeTLine (FUN_00101407): printf("%zu\n", st)
#[allow(dead_code)]
fn print_size_t_line(st: usize) {
    println!("{}", st);
}

/// printHexCharLine signed (FUN_00101431): printf("%02x\n", (signed char)c)
/// C sign-extends the char to int before %02x, so negative chars print 8 digits.
#[allow(dead_code)]
fn print_hex_char_line_signed(c: i8) {
    println!("{:02x}", (c as i32) as u32);
}

/// printWcharLine (FUN_0010145b): printf("%ls\n", {wc,0})
#[allow(dead_code)]
fn print_wchar_line(wc: i32) {
    match char::from_u32(wc as u32) {
        Some(ch) => println!("{}", ch),
        None => println!(),
    }
}

/// printUnsignedLine (FUN_00101491): printf("%u\n", u)
#[allow(dead_code)]
fn print_unsigned_line(u: u32) {
    println!("{}", u);
}

/// printHexCharLine unsigned (FUN_001014b8): printf("%02x\n", (unsigned char)c)
#[allow(dead_code)]
fn print_hex_char_line_unsigned(c: u8) {
    println!("{:02x}", c);
}

/// printDoubleLine (FUN_001014e2): printf("%g\n", d)  — approximated ("%g" has
/// no exact Rust equivalent; uses shortest round-trippable form).
#[allow(dead_code)]
fn print_double_line(d: f64) {
    println!("{}", d);
}

/// printTwoIntsLine (FUN_0010150f): printf("%d -- %d\n", p[0], p[1])
#[allow(dead_code)]
fn print_two_ints_line(p: &[i32; 2]) {
    println!("{} -- {}", p[0], p[1]);
}

/// printBytesLine (FUN_00101541): for i in 0..count: printf("%02x", b[i]); puts(tail)
#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for &b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

/// decodeHexChars (FUN_001015a3): parse pairs of hex digits from `hex` into
/// `bytes` (capacity `num_bytes`), stopping when the next pair is not two hex
/// digits. Returns the number of bytes decoded. Mirrors the sscanf("%02x") +
/// isxdigit loop. Safe Rust equivalent.
#[allow(dead_code)]
fn decode_hex_chars(bytes: &mut [u8], num_bytes: usize, hex: &[u8]) -> usize {
    let mut i = 0usize;
    while i < num_bytes {
        let hi = hex.get(i * 2).copied().unwrap_or(0);
        let lo = hex.get(i * 2 + 1).copied().unwrap_or(0);
        // sscanf("%02x") into bytes[i]
        if let Some(v) = parse_hex_pair(hi, lo) {
            bytes[i] = v;
        }
        if !is_xdigit(hi) || !is_xdigit(lo) {
            break;
        }
        i += 1;
    }
    i
}

/// decodeHexWChars (FUN_00101683): wide-char analogue of decode_hex_chars.
#[allow(dead_code)]
fn decode_hex_wchars(bytes: &mut [u8], num_bytes: usize, hex: &[u32]) -> usize {
    let mut i = 0usize;
    while i < num_bytes {
        let hi = hex.get(i * 2).copied().unwrap_or(0);
        let lo = hex.get(i * 2 + 1).copied().unwrap_or(0);
        if let Some(v) = parse_hex_pair(hi as u8, lo as u8) {
            bytes[i] = v;
        }
        if !is_xdigit_w(hi) || !is_xdigit_w(lo) {
            break;
        }
        i += 1;
    }
    i
}

fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}
fn is_xdigit_w(c: u32) -> bool {
    u8::try_from(c).map(|b| b.is_ascii_hexdigit()).unwrap_or(false)
}
fn parse_hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let h = (hi as char).to_digit(16)?;
    let l = (lo as char).to_digit(16)?;
    Some(((h << 4) | l) as u8)
}

/// globalReturnsTrue (FUN_0010173e): return 1
#[allow(dead_code)]
fn global_returns_true() -> i32 {
    1
}
/// globalReturnsFalse (FUN_00101749): return 0
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}
/// globalReturnsTrueOrFalse (FUN_00101754): return rand() % 2
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    c_rand() % 2
}

// 18 empty functions (FUN_00101772 .. FUN_001017e9), each `void f(){}`.
// Reproduced as empty no-op functions; none are referenced by the program.
#[allow(dead_code)]
fn empty_fn_00() {}
#[allow(dead_code)]
fn empty_fn_01() {}
#[allow(dead_code)]
fn empty_fn_02() {}
#[allow(dead_code)]
fn empty_fn_03() {}
#[allow(dead_code)]
fn empty_fn_04() {}
#[allow(dead_code)]
fn empty_fn_05() {}
#[allow(dead_code)]
fn empty_fn_06() {}
#[allow(dead_code)]
fn empty_fn_07() {}
#[allow(dead_code)]
fn empty_fn_08() {}
#[allow(dead_code)]
fn empty_fn_09() {}
#[allow(dead_code)]
fn empty_fn_10() {}
#[allow(dead_code)]
fn empty_fn_11() {}
#[allow(dead_code)]
fn empty_fn_12() {}
#[allow(dead_code)]
fn empty_fn_13() {}
#[allow(dead_code)]
fn empty_fn_14() {}
#[allow(dead_code)]
fn empty_fn_15() {}
#[allow(dead_code)]
fn empty_fn_16() {}
#[allow(dead_code)]
fn empty_fn_17() {}

// ---------------------------------------------------------------------------
// bad (FUN_00101209) — CWE-416 use-after-free
// ---------------------------------------------------------------------------
fn bad() {
    // char *data = NULL;
    let mut data: *mut u8 = std::ptr::null_mut();
    // malloc(100): 1-byte-aligned, exactly 100 bytes as in the binary (EDI=0x64).
    let layout = Layout::from_size_align(100, 1).expect("valid layout");

    if STATIC_CONST_FIVE == 5 {
        // SAFETY: data = malloc(100). Allocating uninitialised bytes via the
        // global allocator mirrors C malloc.
        data = unsafe { alloc(layout) };
        if data.is_null() {
            // exit(-1): the binary passes 0xffffffff to exit() => status 255.
            std::process::exit(-1);
        }
        // SAFETY: memset(data,'A',99) then data[99]='\0'. Within the 100-byte
        // allocation (indices 0..=99).
        unsafe {
            std::ptr::write_bytes(data, b'A', 99);
            *data.add(99) = 0;
        }
        // SAFETY: free(data). The pointer `data` is NOT cleared afterwards, so
        // it remains dangling — exactly as in the source/binary.
        unsafe {
            dealloc(data, layout);
        }
    }

    if STATIC_CONST_FIVE == 5 {
        // printLine(data): reads through the freed pointer. USE AFTER FREE.
        print_line(data);
    }
}

// ---------------------------------------------------------------------------
// main (FUN_00101288)
// ---------------------------------------------------------------------------
fn main() {
    // srand(time(NULL));
    c_srand(c_time() as u32);

    // printLine("Calling bad()...");
    print_c_str("Calling bad()...\0");
    // bad();
    bad();
    // printLine("Finished bad()");
    print_c_str("Finished bad()\0");
    // return 0 (implicit).
}

/// Helper: call print_line with a &'static str literal (NUL-terminated),
/// mirroring the `LEA rodata; CALL printLine` pattern in the binary for the
/// two fixed messages.
fn print_c_str(s: &'static str) {
    print_line(s.as_ptr());
}
