// BugSpray Q2, Case 2 — direct binary -> Rust recompilation.
// Target: CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31 (x86-64, GCC -O0, stripped).
//
// Recompiled from Ghidra machine-level views only (disassembly, strings, memory,
// xrefs). NO decompiler output was used and no C/pseudo-C intermediate was written.
//
// Function address -> Rust name map (application-defined functions):
//   0x101219 bad                       -> bad()
//   0x10133d main                      -> main()
//   0x10138c printLine                 -> print_line()
//   0x1013ae printWLine                -> print_wline()
//   0x1013df printIntLine              -> print_int_line()
//   0x101406 printShortLine            -> print_short_line()
//   0x101431 printFloatLine            -> print_float_line()
//   0x101468 printLongLine             -> print_long_line()
//   0x101492 printLongLongLine         -> print_long_long_line()
//   0x1014bc printSizeTLine            -> print_size_t_line()
//   0x1014e6 printHexCharLine          -> print_hex_char_line()
//   0x101510 printWcharLine            -> print_wchar_line()
//   0x101546 printUnsignedLine         -> print_unsigned_line()
//   0x10156d printHexUnsignedCharLine  -> print_hex_unsigned_char_line()
//   0x101597 printDoubleLine           -> print_double_line()
//   0x1015c4 printStructLine           -> print_struct_line()
//   0x1015f6 printBytesLine            -> print_bytes_line()
//   0x101658 decodeHexChars           -> decode_hex_chars()
//   0x101738 decodeHexWChars          -> decode_hex_wchars()
//   0x1017f3 globalReturnsTrue        -> global_returns_true()
//   0x1017fe globalReturnsFalse       -> global_returns_false()
//   0x101809 globalReturnsTrueOrFalse -> global_returns_true_or_false()
//   0x101827..0x10189e (18 fns)        -> empty_fn_* (empty, never referenced)
//
// Only main(), bad(), print_line() and print_int_line() are reachable at run time;
// everything else is application-defined support code compiled into the binary but
// not called from the executed path (marked #[allow(dead_code)]).

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// libc rand()/srand() stand-in. srand(time(NULL)) IS executed by main, but the
// only consumer of rand() (global_returns_true_or_false) is never called, so the
// exact glibc sequence is not observable. A small LCG keeps the port std-only.
// ---------------------------------------------------------------------------
static RNG_STATE: AtomicU64 = AtomicU64::new(1);

fn c_srand(seed: u32) {
    RNG_STATE.store(seed as u64, Ordering::Relaxed);
}

#[allow(dead_code)]
fn c_rand() -> i32 {
    // POSIX-style LCG; not bit-identical to glibc (result is unobserved here).
    let next = RNG_STATE
        .load(Ordering::Relaxed)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff) as i32
}

// ---------------------------------------------------------------------------
// Faithful helpers for the C library calls used by bad().
// ---------------------------------------------------------------------------

/// Emulates `fgets(buf, 14, stdin)`: reads at most 13 bytes, stopping after a
/// newline (which is kept), into a 14-byte NUL-terminated buffer. Returns the
/// buffer, or None when EOF is hit with no bytes read (fgets returns NULL).
fn fgets_14() -> Option<[u8; 14]> {
    let mut buf = [0u8; 14]; // char data[14], zero-initialised like the binary
    let mut stdin = std::io::stdin();
    let mut one = [0u8; 1];
    let mut i = 0usize;
    let mut any = false;
    while i < 13 {
        match stdin.read(&mut one) {
            Ok(0) => break, // EOF
            Ok(_) => {
                any = true;
                buf[i] = one[0];
                i += 1;
                if one[0] == b'\n' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if any {
        Some(buf) // buf[i] remains 0 -> NUL terminator
    } else {
        None
    }
}

/// Emulates C `atoi`: skip leading whitespace, optional sign, decimal digits,
/// stop at the first non-digit (NUL/newline included). No digits => 0.
fn atoi(buf: &[u8]) -> i32 {
    let mut i = 0usize;
    while i < buf.len() && (buf[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    let mut sign: i64 = 1;
    if i < buf.len() && (buf[i] == b'+' || buf[i] == b'-') {
        if buf[i] == b'-' {
            sign = -1;
        }
        i += 1;
    }
    let mut val: i64 = 0;
    while i < buf.len() && buf[i].is_ascii_digit() {
        val = val.wrapping_mul(10).wrapping_add((buf[i] - b'0') as i64);
        i += 1;
    }
    (sign * val) as i32
}

// ---------------------------------------------------------------------------
// Print helpers (std_testcase io.c family).
// ---------------------------------------------------------------------------

/// 0x10138c printLine: `if (line) puts(line);`
fn print_line(line: &str) {
    println!("{}", line);
}

/// 0x1013df printIntLine: `printf("%d\n", n);`
fn print_int_line(n: i32) {
    println!("{}", n);
}

#[allow(dead_code)]
fn print_wline(line: Option<&str>) {
    // 0x1013ae printWLine: `if (line) wprintf(L"%ls\n", line);`
    if let Some(s) = line {
        println!("{}", s);
    }
}

#[allow(dead_code)]
fn print_short_line(n: i16) {
    // 0x101406 printShortLine: printf("%hd\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_float_line(n: f32) {
    // 0x101431 printFloatLine: printf("%f\n", (double)n)
    println!("{:.6}", n as f64);
}

#[allow(dead_code)]
fn print_long_line(n: i64) {
    // 0x101468 printLongLine: printf("%ld\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_long_long_line(n: i64) {
    // 0x101492 printLongLongLine: printf("%ld\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_size_t_line(n: usize) {
    // 0x1014bc printSizeTLine: printf("%zu\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_hex_char_line(c: i8) {
    // 0x1014e6 printHexCharLine: printf("%02x\n", (signed char)c)
    println!("{:02x}", (c as i32) & 0xffff_ffffu32 as i32);
}

#[allow(dead_code)]
fn print_wchar_line(c: i32) {
    // 0x101510 printWcharLine: printf("%ls\n", &wc)
    if let Some(ch) = char::from_u32(c as u32) {
        println!("{}", ch);
    }
}

#[allow(dead_code)]
fn print_unsigned_line(n: u32) {
    // 0x101546 printUnsignedLine: printf("%u\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_hex_unsigned_char_line(c: u8) {
    // 0x10156d printHexUnsignedCharLine: printf("%02x\n", c)
    println!("{:02x}", c);
}

#[allow(dead_code)]
fn print_double_line(n: f64) {
    // 0x101597 printDoubleLine: printf("%g\n", n)
    println!("{}", n);
}

#[allow(dead_code)]
fn print_struct_line(int_one: i32, int_two: i32) {
    // 0x1015c4 printStructLine: printf("%d -- %d\n", s->intOne, s->intTwo)
    println!("{} -- {}", int_one, int_two);
}

#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    // 0x1015f6 printBytesLine: for i<count printf("%02x", b[i]); puts("")
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    println!("{}", s);
}

#[allow(dead_code)]
fn decode_hex_chars(dst: &mut [u8], n: usize, src: &[u8]) -> usize {
    // 0x101658 decodeHexChars
    let mut i = 0usize;
    while i < n {
        let a = src.get(2 * i).copied().unwrap_or(0);
        let b = src.get(2 * i + 1).copied().unwrap_or(0);
        if !a.is_ascii_hexdigit() || !b.is_ascii_hexdigit() {
            break;
        }
        let hi = (a as char).to_digit(16).unwrap() as u8;
        let lo = (b as char).to_digit(16).unwrap() as u8;
        dst[i] = (hi << 4) | lo;
        i += 1;
    }
    i
}

#[allow(dead_code)]
fn decode_hex_wchars(dst: &mut [u8], n: usize, src: &[u32]) -> usize {
    // 0x101738 decodeHexWChars (wchar_t source)
    let mut i = 0usize;
    while i < n {
        let a = src.get(2 * i).copied().unwrap_or(0);
        let b = src.get(2 * i + 1).copied().unwrap_or(0);
        let ca = char::from_u32(a).filter(|c| c.is_ascii_hexdigit());
        let cb = char::from_u32(b).filter(|c| c.is_ascii_hexdigit());
        match (ca, cb) {
            (Some(ca), Some(cb)) => {
                let hi = ca.to_digit(16).unwrap() as u8;
                let lo = cb.to_digit(16).unwrap() as u8;
                dst[i] = (hi << 4) | lo;
                i += 1;
            }
            _ => break,
        }
    }
    i
}

#[allow(dead_code)]
fn global_returns_true() -> i32 {
    // 0x1017f3
    1
}

#[allow(dead_code)]
fn global_returns_false() -> i32 {
    // 0x1017fe
    0
}

#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    // 0x101809: rand() % 2
    c_rand() % 2
}

// 0x101827..0x10189e: 18 empty application-defined functions, never referenced.
#[allow(dead_code)] fn empty_fn_101827() {}
#[allow(dead_code)] fn empty_fn_10182e() {}
#[allow(dead_code)] fn empty_fn_101835() {}
#[allow(dead_code)] fn empty_fn_10183c() {}
#[allow(dead_code)] fn empty_fn_101843() {}
#[allow(dead_code)] fn empty_fn_10184a() {}
#[allow(dead_code)] fn empty_fn_101851() {}
#[allow(dead_code)] fn empty_fn_101858() {}
#[allow(dead_code)] fn empty_fn_10185f() {}
#[allow(dead_code)] fn empty_fn_101866() {}
#[allow(dead_code)] fn empty_fn_10186d() {}
#[allow(dead_code)] fn empty_fn_101874() {}
#[allow(dead_code)] fn empty_fn_10187b() {}
#[allow(dead_code)] fn empty_fn_101882() {}
#[allow(dead_code)] fn empty_fn_101889() {}
#[allow(dead_code)] fn empty_fn_101890() {}
#[allow(dead_code)] fn empty_fn_101897() {}
#[allow(dead_code)] fn empty_fn_10189e() {}

// ---------------------------------------------------------------------------
// bad() — 0x101219
// ---------------------------------------------------------------------------
fn bad() {
    let mut data: i32 = -1; // int data = -1;

    // fgets(data, 14, stdin); data = atoi(data);  else printLine("fgets() failed.")
    match fgets_14() {
        Some(buf) => {
            data = atoi(&buf);
        }
        None => {
            print_line("fgets() failed.");
        }
    }

    // data copied twice within the function (variant _31 data flow).
    let data_copy = data; // [RBP-0xc]
    let data2 = data_copy; // [RBP-0x10]

    // int *array = (int*)malloc(10 * sizeof(int));  // malloc(40)
    // if (!array) exit(-1);   -- vec![] cannot fail the way malloc can; on OOM
    // Rust aborts, which matches the exit-on-failure intent.
    let mut array: Vec<i32> = vec![0i32; 10];

    if data2 >= 0 {
        // array[data2] = 1;
        //
        // Original defect (CWE-129 unvalidated array index -> CWE-122 heap
        // buffer overflow): `data2` comes straight from atoi(fgets(...)) with no
        // upper-bound check, yet indexes a 10-element heap array. In C, data2 >= 10
        // writes past the allocation. Here the index is a safe Vec subscript:
        // Rust bounds-checks it and panics ("index out of bounds") instead of
        // corrupting the heap. The defect is neutralised; no `unsafe` is used.
        array[data2 as usize] = 1;

        for i in 0..10usize {
            print_int_line(array[i]);
        }
    } else {
        print_line("ERROR: Array index is negative.");
    }
    // free(array): Vec is dropped here.
}

// ---------------------------------------------------------------------------
// main() — 0x10133d
// ---------------------------------------------------------------------------
fn main() {
    // srand(time(NULL));
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    c_srand(seed);

    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
    // return 0 (implicit process exit status 0)
}
