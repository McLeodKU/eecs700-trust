//! Rust port of the stripped x86-64 binary `CWE415_Double_Free__malloc_free_char_10`.
//!
//! Source of truth: the Ghidra decompilation in ../ghidra/decompiled.c. Function
//! names below correspond to the Ghidra `FUN_<addr>` symbols (see translation_notes.md).
//!
//! The program is a Juliet-style test case: `main` seeds the CRT RNG, prints a
//! banner, runs `bad()`, and prints a trailer. `bad()` allocates a 100-byte heap
//! buffer, frees it, then (guarded by the same always-true global constant) frees
//! it again — a classic double free (CWE-415) in the original C.
//!
//! See translation_notes.md for how the defect is handled in safe Rust.

use std::cell::Cell;
use std::time::{SystemTime, UNIX_EPOCH};

/// `DAT_00104078` in the binary: a global constant whose stored value is 1.
/// It is Juliet's "always true" guard; both `if` blocks in `bad()` test it, so
/// both the first free and the second free always execute.
const GLOBAL_CONST_TRUE: bool = true; // DAT_00104078 == 1

// ---------------------------------------------------------------------------
// FUN_001011f9 : bad()  — the vulnerable function (double free in the C binary)
// ---------------------------------------------------------------------------
fn bad() {
    // C: `void *local_10 = NULL;`
    // The heap allocation is modelled as an owning `Option<Vec<u8>>`. `None`
    // is the null pointer; `Some(buf)` is a live allocation.
    let mut data: Option<Vec<u8>> = None;

    if GLOBAL_CONST_TRUE {
        // C: `local_10 = malloc(100);`  — a 100-byte heap buffer.
        data = Some(vec![0u8; 100]);

        // C: `if (local_10 == NULL) exit(-1);`
        // In safe Rust `vec!` aborts on allocation failure rather than yielding
        // a null pointer, so this guard can never fire. Preserved in spirit:
        if data.is_none() {
            std::process::exit(-1);
        }

        // C: `free(local_10);` — release the allocation. `take()` moves the Vec
        // out and drops it at end of statement; `data` becomes `None`.
        drop(data.take());
    }

    if GLOBAL_CONST_TRUE {
        // C: `free(local_10);` a SECOND time. In the binary `local_10` still
        // holds the now-dangling address, so this is the double free that glibc
        // detects and aborts on. In Rust, ownership of the buffer was already
        // moved out above, leaving `data == None`; this frees nothing and is a
        // safe no-op. The memory-safety defect is neutralized (see notes).
        drop(data.take());
    }
}

// ---------------------------------------------------------------------------
// FUN_001012a6 : printLine(char *) — puts() when the pointer is non-null.
// ---------------------------------------------------------------------------
fn print_line(line: Option<&str>) {
    if let Some(s) = line {
        println!("{s}");
    }
}

// ---------------------------------------------------------------------------
// The remaining application-defined functions are part of the Juliet support
// surface but are NOT reachable from `main` in this build. They are translated
// for completeness / name correspondence and marked dead-code.
// ---------------------------------------------------------------------------

/// FUN_001012c8 : printWLine — `wprintf(L"%ls\n", s)`.
#[allow(dead_code)]
fn print_wline(line: Option<&str>) {
    if let Some(s) = line {
        println!("{s}");
    }
}

/// FUN_001012f9 : printIntLine — `printf("%d\n", n)`.
#[allow(dead_code)]
fn print_int_line(n: i32) {
    println!("{n}");
}

/// FUN_00101320 : printShortLine — `printf("%hd\n", n)`.
#[allow(dead_code)]
fn print_short_line(n: i16) {
    println!("{n}");
}

/// FUN_0010134b : printFloatLine — `printf("%f\n", (double)f)`.
#[allow(dead_code)]
fn print_float_line(f: f32) {
    println!("{:.6}", f as f64);
}

/// FUN_00101382 : printLongLine — `printf("%ld\n", n)`.
#[allow(dead_code)]
fn print_long_line(n: i64) {
    println!("{n}");
}

/// FUN_001013ac : printLongLongLine — `printf("%ld\n", n)`.
#[allow(dead_code)]
fn print_long_long_line(n: i64) {
    println!("{n}");
}

/// FUN_001013d6 : printSizeTLine — `printf("%zu\n", n)`.
#[allow(dead_code)]
fn print_size_t_line(n: usize) {
    println!("{n}");
}

/// FUN_00101400 : printHexCharLine — `printf("%02x\n", (signed char)c)`.
#[allow(dead_code)]
fn print_hex_char_line(c: i8) {
    // Match C's sign-extension-then-%02x behaviour for the low byte.
    println!("{:02x}", (c as i32) as u32 & 0xff);
}

/// FUN_0010142a : printWcharLine — `printf("%ls\n", &wc)`.
#[allow(dead_code)]
fn print_wchar_line(wc: u32) {
    if let Some(ch) = char::from_u32(wc) {
        println!("{ch}");
    } else {
        println!();
    }
}

/// FUN_00101460 : printUnsignedLine — `printf("%u\n", n)`.
#[allow(dead_code)]
fn print_unsigned_line(n: u32) {
    println!("{n}");
}

/// FUN_00101487 : printHexByteLine — `printf("%02x\n", b)`.
#[allow(dead_code)]
fn print_hex_byte_line(b: u8) {
    println!("{b:02x}");
}

/// FUN_001014b1 : printDoubleLine — `printf("%g\n", d)`.
#[allow(dead_code)]
fn print_double_line(d: f64) {
    println!("{d}");
}

/// FUN_001014de : printStructLine — `printf("%d -- %d\n", s[0], s[1])`.
#[allow(dead_code)]
fn print_struct_line(s: &[u32; 2]) {
    println!("{} -- {}", s[0], s[1]);
}

/// FUN_00101510 : printBytesLine — hex dump of `len` bytes, then newline.
#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    println!("{out}");
}

/// FUN_00101572 : decodeHexChars — parse pairs of hex digits (narrow chars)
/// into bytes, stopping at the first non-hex-digit. Returns count decoded.
#[allow(dead_code)]
fn decode_hex_chars(dst: &mut [u8], src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < dst.len() {
        let hi = match src.get(2 * i) {
            Some(&c) if c.is_ascii_hexdigit() => c,
            _ => break,
        };
        let lo = match src.get(2 * i + 1) {
            Some(&c) if c.is_ascii_hexdigit() => c,
            _ => return i,
        };
        let s = [hi, lo];
        // SAFETY-free parse: both bytes verified ASCII above.
        let v = u8::from_str_radix(std::str::from_utf8(&s).unwrap(), 16).unwrap_or(0);
        dst[i] = v;
        i += 1;
    }
    i
}

/// FUN_00101652 : decodeHexWChars — wide-char variant of decode_hex_chars.
#[allow(dead_code)]
fn decode_hex_wchars(dst: &mut [u8], src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < dst.len() {
        let hi = match src.get(2 * i).and_then(|&c| char::from_u32(c)) {
            Some(c) if c.is_ascii_hexdigit() => c,
            _ => break,
        };
        let lo = match src.get(2 * i + 1).and_then(|&c| char::from_u32(c)) {
            Some(c) if c.is_ascii_hexdigit() => c,
            _ => return i,
        };
        let v = u8::from_str_radix(&format!("{hi}{lo}"), 16).unwrap_or(0);
        dst[i] = v;
        i += 1;
    }
    i
}

/// FUN_0010170d : globalReturnsTrue — `return 1;`
#[allow(dead_code)]
fn global_returns_true() -> bool {
    true
}

/// FUN_00101718 : globalReturnsFalse — `return 0;`
#[allow(dead_code)]
fn global_returns_false() -> bool {
    false
}

/// FUN_00101723 : globalReturnsTrueOrFalse — `return rand() % 2;`
#[allow(dead_code)]
fn global_returns_true_or_false() -> bool {
    rand() % 2 != 0
}

// ---------------------------------------------------------------------------
// 18 empty 7-byte stubs (FUN_00101741 .. FUN_001017b8). Each decompiled to an
// empty `return;`. Translated as empty functions for completeness.
// ---------------------------------------------------------------------------
#[allow(dead_code)] fn stub_00101741() {}
#[allow(dead_code)] fn stub_00101748() {}
#[allow(dead_code)] fn stub_0010174f() {}
#[allow(dead_code)] fn stub_00101756() {}
#[allow(dead_code)] fn stub_0010175d() {}
#[allow(dead_code)] fn stub_00101764() {}
#[allow(dead_code)] fn stub_0010176b() {}
#[allow(dead_code)] fn stub_00101772() {}
#[allow(dead_code)] fn stub_00101779() {}
#[allow(dead_code)] fn stub_00101780() {}
#[allow(dead_code)] fn stub_00101787() {}
#[allow(dead_code)] fn stub_0010178e() {}
#[allow(dead_code)] fn stub_00101795() {}
#[allow(dead_code)] fn stub_0010179c() {}
#[allow(dead_code)] fn stub_001017a3() {}
#[allow(dead_code)] fn stub_001017aa() {}
#[allow(dead_code)] fn stub_001017b1() {}
#[allow(dead_code)] fn stub_001017b8() {}

// ---------------------------------------------------------------------------
// Minimal CRT RNG shim so `srand`/`rand` have faithful counterparts. `rand`
// is never called on the `main`->`bad` path, so this has no observable effect
// on this build; it exists only for name/behaviour correspondence.
// ---------------------------------------------------------------------------
thread_local! {
    static RNG_STATE: Cell<u32> = const { Cell::new(1) };
}

#[allow(dead_code)]
fn srand(seed: u32) {
    RNG_STATE.with(|s| s.set(seed));
}

#[allow(dead_code)]
fn rand() -> i32 {
    // Simple LCG; stand-in for the CRT RNG (unused on the executed path).
    RNG_STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff) as i32
    })
}

// ---------------------------------------------------------------------------
// FUN_00101257 : main
// ---------------------------------------------------------------------------
fn main() {
    // C: `srand((unsigned)time(NULL));`
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    srand(now);

    // C: `printLine("Calling bad()...");`
    print_line(Some("Calling bad()..."));

    // C: `bad();`
    bad();

    // C: `printLine("Finished bad()");`
    print_line(Some("Finished bad()"));
}
