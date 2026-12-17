//! Rust translation of the stripped binary
//! `CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09` (BugSpray Q2, Case 1).
//!
//! Source of truth: the binary and Ghidra's decompilation (see ../ghidra/decompiled.c).
//! This is a "bad-only" build: `main` (FUN_00101292) only exercises the vulnerable
//! `bad` function (FUN_001011f9); the `good*` variants are not present in the binary.
//!
//! Function-name correspondence (Ghidra FUN_<addr> -> Rust):
//!   FUN_001011f9 -> bad                       FUN_0010149b -> print_unsigned_line
//!   FUN_00101292 -> main                      FUN_001014c2 -> print_hex_byte_line
//!   FUN_001012e1 -> print_line                FUN_001014ec -> print_double_line
//!   FUN_00101303 -> print_wline               FUN_00101519 -> print_struct_line
//!   FUN_00101334 -> print_int_line            FUN_0010154b -> print_bytes_line
//!   FUN_0010135b -> print_short_line          FUN_001015ad -> decode_hex_chars
//!   FUN_00101386 -> print_float_line          FUN_0010168d -> decode_hex_wchars
//!   FUN_001013bd -> print_long_line           FUN_00101748 -> global_returns_true
//!   FUN_001013e7 -> print_long_long_line      FUN_00101753 -> global_returns_false
//!   FUN_00101411 -> print_size_t_line         FUN_0010175e -> global_returns_true_or_false
//!   FUN_0010143b -> print_hex_char_line       FUN_0010177c..FUN_001017f3 -> stub_<addr> (18 empty fns)
//!   FUN_00101465 -> print_wchar_line
//!
//! Only `main`, `bad`, `print_line`, and `print_int_line` are reachable at runtime;
//! the remaining io.c helpers / globals / stubs are present in the binary but dead code
//! in this build. They are translated to keep function parity with the decompilation.

#![allow(dead_code)]
#![allow(unused_variables)]

use std::mem::size_of;

// ---------------------------------------------------------------------------
// Minimal RNG to mirror srand()/rand(). Its output is never observed in this
// build (no reachable caller consumes rand()), so it need not be bit-identical
// to glibc. It exists only so srand()/rand() call sites translate faithfully.
// ---------------------------------------------------------------------------
mod rng {
    use std::cell::Cell;
    thread_local!(static STATE: Cell<u64> = Cell::new(1));
    pub fn srand(seed: u32) {
        STATE.with(|s| s.set(seed as u64));
    }
    pub fn rand() -> i32 {
        // Classic LCG; low bits masked to a non-negative 31-bit value.
        STATE.with(|s| {
            let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
            s.set(next);
            ((next >> 16) & 0x7fff_ffff) as i32
        })
    }
}

// ===== FUN_001011f9 -> bad =================================================
// Original decompiled C:
//   data = malloc(10);                 // CWE-131: 10 *bytes*, not 10*sizeof(int)
//   if (data == NULL) exit(-1);
//   int source[10] = {0};
//   for (i = 0; i < 10; i++) data[i] = source[i];   // CWE-122 heap overflow
//   printIntLine(data[0]);
//   free(data);
fn bad() {
    // `malloc(10)` returns a 10-byte region. We model it as exactly 10 bytes so
    // the allocation size matches the binary. (10 bytes = room for 2 full i32s.)
    let mut data: Vec<u8> = vec![0u8; 10];

    // Mirror the `if (data == NULL) exit(-1);` guard. A 10-byte Vec allocation
    // does not yield an empty/null buffer here, so this branch is effectively
    // never taken, exactly as in the binary on a healthy allocator.
    if data.is_empty() {
        std::process::exit(-1);
    }

    // `int source[10] = {0};`
    let source: [i32; 10] = [0; 10];

    // `for (i = 0; i < 10; i++) data[i] = source[i];`
    // Each int write is 4 bytes. The buffer only holds 10 bytes (2 full ints),
    // so i == 2 writes bytes [8, 12) and already leaves the allocation.
    // In C this silently corrupts the heap (CWE-122). In safe Rust the slice
    // write is bounds-checked and panics at i == 2 -> the defect is neutralized.
    for i in 0..10usize {
        let off = i * size_of::<i32>();
        data[off..off + size_of::<i32>()].copy_from_slice(&source[i].to_ne_bytes());
    }

    // `printIntLine(data[0]);`  (read the first int back)
    let first = i32::from_ne_bytes(data[0..size_of::<i32>()].try_into().unwrap());
    print_int_line(first);

    // `free(data);` is handled by Vec's Drop when `data` goes out of scope.
}

// ===== FUN_00101292 -> main ================================================
fn main() {
    // srand((unsigned)time(NULL));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    rng::srand(now);

    // printLine("Calling bad()...");
    print_line("Calling bad()...");
    // bad();   -> panics here (neutralized overflow); subsequent lines are unreached.
    bad();
    // printLine("Finished bad()");
    print_line("Finished bad()");
    // return 0;  (implicit)
}

// ===== io.c helper functions ===============================================

// FUN_001012e1 -> print_line : puts(s) when s != NULL
fn print_line(line: &str) {
    // The original guards against a NULL pointer; a &str is always valid, so we
    // always print. puts() appends a newline, matching println!.
    println!("{}", line);
}

// FUN_00101303 -> print_wline : wprintf(L"%ls\n", s) when s != NULL
fn print_wline(line: &str) {
    println!("{}", line);
}

// FUN_00101334 -> print_int_line : printf("%d\n", x)
fn print_int_line(value: i32) {
    println!("{}", value);
}

// FUN_0010135b -> print_short_line : printf("%hd\n", x)
fn print_short_line(value: i16) {
    println!("{}", value);
}

// FUN_00101386 -> print_float_line : printf("%f\n", (double)x)
fn print_float_line(value: f32) {
    println!("{:.6}", value as f64);
}

// FUN_001013bd -> print_long_line : printf("%ld\n", x)
fn print_long_line(value: i64) {
    println!("{}", value);
}

// FUN_001013e7 -> print_long_long_line : printf("%ld\n", x)
fn print_long_long_line(value: i64) {
    println!("{}", value);
}

// FUN_00101411 -> print_size_t_line : printf("%zu\n", x)
fn print_size_t_line(value: usize) {
    println!("{}", value);
}

// FUN_0010143b -> print_hex_char_line : printf("%02x\n", (signed char)x)
fn print_hex_char_line(value: i8) {
    // Match C's promotion of a signed char through "%02x" (reads the full int).
    println!("{:02x}", value as u32);
}

// FUN_00101465 -> print_wchar_line : printf("%ls\n", &wc) with wc then L'\0'
fn print_wchar_line(value: u32) {
    if let Some(c) = char::from_u32(value) {
        println!("{}", c);
    } else {
        println!();
    }
}

// FUN_0010149b -> print_unsigned_line : printf("%u\n", x)
fn print_unsigned_line(value: u32) {
    println!("{}", value);
}

// FUN_001014c2 -> print_hex_byte_line : printf("%02x\n", (unsigned char)x)
fn print_hex_byte_line(value: u8) {
    println!("{:02x}", value);
}

// FUN_001014ec -> print_double_line : printf("%g\n", x)
fn print_double_line(value: f64) {
    // "%g" trims trailing zeros; Rust's default float formatting is the closest
    // dependency-free match.
    println!("{}", value);
}

// FUN_00101519 -> print_struct_line : printf("%d -- %d\n", s.a, s.b)
fn print_struct_line(pair: &[u32; 2]) {
    println!("{} -- {}", pair[0], pair[1]);
}

// FUN_0010154b -> print_bytes_line : print each byte as %02x, then newline
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

// FUN_001015ad -> decode_hex_chars
// Faithful to the decompiled control flow: walk `src` two narrow chars at a time,
// require both to be hex digits, parse the pair as a byte into `dst`, stop early
// otherwise. Returns the number of bytes decoded. (Unreachable in this build; the
// exact sscanf format string was not recovered, the hex-pair semantics are inferred.)
fn decode_hex_chars(dst: &mut [u8], count: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < count {
        let hi_idx = i * 2;
        let lo_idx = i * 2 + 1;
        if lo_idx >= src.len() {
            break;
        }
        if !(src[hi_idx] as char).is_ascii_hexdigit() {
            break;
        }
        if !(src[lo_idx] as char).is_ascii_hexdigit() {
            return i;
        }
        let hi = (src[hi_idx] as char).to_digit(16).unwrap() as u8;
        let lo = (src[lo_idx] as char).to_digit(16).unwrap() as u8;
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    i
}

// FUN_0010168d -> decode_hex_wchars (wide-char analogue of the above).
fn decode_hex_wchars(dst: &mut [u8], count: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < count {
        let hi_idx = i * 2;
        let lo_idx = i * 2 + 1;
        if lo_idx >= src.len() {
            break;
        }
        let hi_c = char::from_u32(src[hi_idx]).unwrap_or('\0');
        let lo_c = char::from_u32(src[lo_idx]).unwrap_or('\0');
        if !hi_c.is_ascii_hexdigit() {
            break;
        }
        if !lo_c.is_ascii_hexdigit() {
            return i;
        }
        let hi = hi_c.to_digit(16).unwrap() as u8;
        let lo = lo_c.to_digit(16).unwrap() as u8;
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    i
}

// FUN_00101748 -> global_returns_true
fn global_returns_true() -> i32 {
    1
}

// FUN_00101753 -> global_returns_false
fn global_returns_false() -> i32 {
    0
}

// FUN_0010175e -> global_returns_true_or_false : rand() % 2
fn global_returns_true_or_false() -> i32 {
    rng::rand() % 2
}

// FUN_0010177c .. FUN_001017f3 -> 18 empty stub functions present in the binary.
fn stub_0010177c() {}
fn stub_00101783() {}
fn stub_0010178a() {}
fn stub_00101791() {}
fn stub_00101798() {}
fn stub_0010179f() {}
fn stub_001017a6() {}
fn stub_001017ad() {}
fn stub_001017b4() {}
fn stub_001017bb() {}
fn stub_001017c2() {}
fn stub_001017c9() {}
fn stub_001017d0() {}
fn stub_001017d7() {}
fn stub_001017de() {}
fn stub_001017e5() {}
fn stub_001017ec() {}
fn stub_001017f3() {}
