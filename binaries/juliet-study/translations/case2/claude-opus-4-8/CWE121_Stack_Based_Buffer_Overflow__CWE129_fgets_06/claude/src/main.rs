//! Direct Rust recompilation of the stripped binary
//! CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_06
//!
//! Reconstructed from Ghidra machine-level views (disassembly, strings, data,
//! xrefs). NO decompiler output was used.
//!
//! Observable program:
//!   main()  = FUN_001012b4 : seed RNG, printLine("Calling bad()..."),
//!             bad(), printLine("Finished bad()"), return 0
//!   bad()   = FUN_001011e9 : read an index from stdin via fgets+atoi, then
//!             write 1 into a 10-element int stack buffer at that index with
//!             NO upper-bound check (only a `< 0` check). Classic CWE-129
//!             improper-array-index -> CWE-121 stack buffer overflow.
//!
//! Only main/bad/printLine/printIntLine are reachable. The remaining
//! application-defined functions (io.c print/decode helpers, the three global
//! predicate functions, and 18 empty stub functions) are translated faithfully
//! for completeness but are never called; they are marked `#[allow(dead_code)]`.

use std::io::{Read, Write};

// ---------------------------------------------------------------------------
// libc-faithful helpers
// ---------------------------------------------------------------------------

/// Emulate `fgets(buf, buf.len(), stdin)`.
/// Reads at most buf.len()-1 bytes, stops after a newline (which is kept),
/// NUL-terminates. Returns false if EOF was hit before any byte was read
/// (i.e. fgets would have returned NULL).
fn fgets_stdin(buf: &mut [u8]) -> bool {
    let cap = buf.len();
    if cap == 0 {
        return false;
    }
    let mut stdin = std::io::stdin();
    let mut n = 0usize;
    let mut one = [0u8; 1];
    while n < cap - 1 {
        match stdin.read(&mut one) {
            Ok(0) => break, // EOF
            Ok(_) => {
                buf[n] = one[0];
                n += 1;
                if one[0] == b'\n' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if n == 0 {
        return false;
    }
    buf[n] = 0; // NUL terminator
    true
}

/// Emulate C `atoi` over a NUL-terminated byte buffer: skip leading ASCII
/// whitespace, optional sign, consume decimal digits. Result truncated to i32,
/// matching `(int)strtol`.
fn c_atoi(buf: &[u8]) -> i32 {
    let mut i = 0usize;
    while i < buf.len() && buf[i] != 0 && (buf[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < buf.len() && (buf[i] == b'+' || buf[i] == b'-') {
        neg = buf[i] == b'-';
        i += 1;
    }
    let mut val: i64 = 0;
    while i < buf.len() && buf[i].is_ascii_digit() {
        val = val.wrapping_mul(10).wrapping_add((buf[i] - b'0') as i64);
        i += 1;
    }
    if neg {
        val = -val;
    }
    val as i32
}

// ---------------------------------------------------------------------------
// io.c print helpers
// ---------------------------------------------------------------------------

/// FUN_00101303 : printLine -- if(line) puts(line)
fn print_line(line: &str) {
    println!("{}", line);
}

/// FUN_00101356 : printIntLine -- printf("%d\n", i)
fn print_int_line(i: i32) {
    println!("{}", i);
}

// ---- unused io.c / support helpers (faithful ports, never called) ----------

/// FUN_00101325 : printWLine -- wprintf(L"%ls\n", line)
#[allow(dead_code)]
fn print_w_line(line: &str) {
    println!("{}", line);
}

/// FUN_0010137d : printShortLine -- printf("%hd\n", s)
#[allow(dead_code)]
fn print_short_line(s: i16) {
    println!("{}", s);
}

/// FUN_001013a8 : printFloatLine -- printf("%f\n", (double)f)
#[allow(dead_code)]
fn print_float_line(f: f32) {
    println!("{:.6}", f as f64);
}

/// FUN_001013df : printLongLine -- printf("%ld\n", l)
#[allow(dead_code)]
fn print_long_line(l: i64) {
    println!("{}", l);
}

/// FUN_00101409 : printLongLongLine -- printf("%ld\n", ll)
#[allow(dead_code)]
fn print_long_long_line(ll: i64) {
    println!("{}", ll);
}

/// FUN_00101433 : printSize_tLine -- printf("%zu\n", size)
#[allow(dead_code)]
fn print_size_t_line(size: usize) {
    println!("{}", size);
}

/// FUN_0010145d : printHexCharLine -- printf("%02x\n", (signed char)c)
#[allow(dead_code)]
fn print_hex_char_line(c: i8) {
    println!("{:02x}", (c as i32) & 0xffff_ffffu32 as i32);
}

/// FUN_00101487 : printWcharLine -- printf("%ls\n", &wc)
#[allow(dead_code)]
fn print_wchar_line(wc: u32) {
    if let Some(ch) = char::from_u32(wc) {
        println!("{}", ch);
    } else {
        println!();
    }
}

/// FUN_001014bd : printUnsignedLine -- printf("%u\n", u)
#[allow(dead_code)]
fn print_unsigned_line(u: u32) {
    println!("{}", u);
}

/// FUN_001014e4 : printHexUnsignedCharLine -- printf("%02x\n", (unsigned char)c)
#[allow(dead_code)]
fn print_hex_unsigned_char_line(c: u8) {
    println!("{:02x}", c);
}

/// FUN_0010150e : printDoubleLine -- printf("%g\n", d)
#[allow(dead_code)]
fn print_double_line(d: f64) {
    println!("{}", d);
}

/// FUN_0010153b : printStructLine -- printf("%d -- %d\n", s.a, s.b)
#[allow(dead_code)]
fn print_struct_line(s: &TwoIntsStruct) {
    println!("{} -- {}", s.int_one, s.int_two);
}

/// FUN_0010156d : printBytesLine -- for i<len printf("%02x", p[i]); puts("")
#[allow(dead_code)]
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

/// FUN_001015cf : decodeHexChars -- parse up to `data_len` hex byte pairs from
/// `src` while both nibble chars are hex digits. Returns number decoded.
#[allow(dead_code)]
fn decode_hex_chars(data: &mut [u8], data_len: usize, src: &[u8]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = src.get(2 * i).copied().unwrap_or(0);
        let lo = src.get(2 * i + 1).copied().unwrap_or(0);
        if !(hi as char).is_ascii_hexdigit() || !(lo as char).is_ascii_hexdigit() {
            break;
        }
        let s = core::str::from_utf8(&src[2 * i..2 * i + 2]).unwrap_or("00");
        data[i] = u8::from_str_radix(s, 16).unwrap_or(0);
        i += 1;
    }
    i
}

/// FUN_001016af : decodeHexWChars -- wide-char analogue of decode_hex_chars.
#[allow(dead_code)]
fn decode_hex_wchars(data: &mut [u8], data_len: usize, src: &[u32]) -> usize {
    let mut i = 0usize;
    while i < data_len {
        let hi = src.get(2 * i).copied().unwrap_or(0);
        let lo = src.get(2 * i + 1).copied().unwrap_or(0);
        let hic = char::from_u32(hi).unwrap_or('\0');
        let loc = char::from_u32(lo).unwrap_or('\0');
        if !hic.is_ascii_hexdigit() || !loc.is_ascii_hexdigit() {
            break;
        }
        let pair: String = [hic, loc].iter().collect();
        data[i] = u8::from_str_radix(&pair, 16).unwrap_or(0);
        i += 1;
    }
    i
}

/// FUN_0010176a : globalReturnsTrue -- return 1
#[allow(dead_code)]
fn global_returns_true() -> i32 {
    1
}

/// FUN_00101775 : globalReturnsFalse -- return 0
#[allow(dead_code)]
fn global_returns_false() -> i32 {
    0
}

/// FUN_00101780 : globalReturnsTrueOrFalse -- return rand() % 2
#[allow(dead_code)]
fn global_returns_true_or_false() -> i32 {
    (rand_c() % 2) as i32
}

/// A struct matching the {int,int} layout used by print_struct_line.
#[allow(dead_code)]
struct TwoIntsStruct {
    int_one: i32,
    int_two: i32,
}

// 18 empty stub functions FUN_0010179e .. FUN_00101815 (bodies: `{ }`).
// Never called; reproduced for completeness.
#[allow(dead_code)] fn empty_fn_00() {}
#[allow(dead_code)] fn empty_fn_01() {}
#[allow(dead_code)] fn empty_fn_02() {}
#[allow(dead_code)] fn empty_fn_03() {}
#[allow(dead_code)] fn empty_fn_04() {}
#[allow(dead_code)] fn empty_fn_05() {}
#[allow(dead_code)] fn empty_fn_06() {}
#[allow(dead_code)] fn empty_fn_07() {}
#[allow(dead_code)] fn empty_fn_08() {}
#[allow(dead_code)] fn empty_fn_09() {}
#[allow(dead_code)] fn empty_fn_10() {}
#[allow(dead_code)] fn empty_fn_11() {}
#[allow(dead_code)] fn empty_fn_12() {}
#[allow(dead_code)] fn empty_fn_13() {}
#[allow(dead_code)] fn empty_fn_14() {}
#[allow(dead_code)] fn empty_fn_15() {}
#[allow(dead_code)] fn empty_fn_16() {}
#[allow(dead_code)] fn empty_fn_17() {}

// Minimal self-contained rand()/srand() stand-in (used only by the unused
// global_returns_true_or_false). glibc's PRNG is not reproduced; this only
// needs to compile and have no observable effect on this program's output.
use std::sync::atomic::{AtomicU64, Ordering};
static RNG_STATE: AtomicU64 = AtomicU64::new(1);

#[allow(dead_code)]
fn srand_c(seed: u32) {
    RNG_STATE.store(seed as u64, Ordering::Relaxed);
}

#[allow(dead_code)]
fn rand_c() -> i32 {
    // Simple LCG; range mimics RAND_MAX (0..=0x7fffffff).
    let prev = RNG_STATE.load(Ordering::Relaxed);
    let next = prev.wrapping_mul(1103515245).wrapping_add(12345);
    RNG_STATE.store(next, Ordering::Relaxed);
    ((next >> 16) & 0x7fff_ffff) as i32
}

// ---------------------------------------------------------------------------
// Core program
// ---------------------------------------------------------------------------

/// FUN_001011e9 : bad()
fn bad() {
    // int data = -1;
    let mut data: i32 = -1;

    // if (5 == 5)  -- constant-true guard, inlined in the binary.
    if 5 == 5 {
        // char dataBuffer[14]; fgets(dataBuffer, 14, stdin); -- ESI = 0xe = 14.
        let mut data_buffer = [0u8; 14];
        if fgets_stdin(&mut data_buffer) {
            // data = atoi(dataBuffer);
            data = c_atoi(&data_buffer);
        } else {
            // printLine("fgets() failed.");
            print_line("fgets() failed.");
        }
    }

    // if (5 == 5)  -- second constant-true guard.
    if 5 == 5 {
        // int buffer[10] = { 0 };  (40-byte stack array, zeroed in binary)
        let mut buffer = [0i32; 10];

        if data < 0 {
            // printLine("ERROR: Array index is negative.");
            print_line("ERROR: Array index is negative.");
        } else {
            // VULNERABILITY (CWE-129/CWE-121): buffer[data] = 1 with NO upper
            // bound check -- the binary only verifies `data >= 0`. In C this is
            // an out-of-bounds stack write when data >= 10. In safe Rust the
            // index is bounds-checked, so data >= 10 panics instead of
            // corrupting the stack (defect neutralized).
            buffer[data as usize] = 1;

            // for (i = 0; i <= 9; i++) printIntLine(buffer[i]);
            for i in 0..10usize {
                print_int_line(buffer[i]);
            }
        }
    }
}

/// FUN_001012b4 : main()
fn main() {
    // srand(time(NULL)); -- seeds libc RNG; no effect on this program's output.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    srand_c(now);

    // printLine("Calling bad()...");
    print_line("Calling bad()...");

    // bad();
    bad();

    // printLine("Finished bad()");
    print_line("Finished bad()");

    // return 0;  (flush stdout to mirror normal process exit)
    let _ = std::io::stdout().flush();
}
