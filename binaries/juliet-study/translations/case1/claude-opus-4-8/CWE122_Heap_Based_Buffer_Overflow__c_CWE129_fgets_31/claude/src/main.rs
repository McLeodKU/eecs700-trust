// BugSpray Q2 (Case 1) Rust translation of
// CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31
//
// Source of truth: the stripped binary and Ghidra's decompilation
// (see ../../ghidra/decompiled.c). Function names below use the Juliet
// support-library names inferred from behavior; Ghidra address names are
// given in comments and in function_inventory.csv.
//
// Program behavior (bad-only build): main() seeds the RNG, prints
// "Calling bad()...", runs bad(), then prints "Finished bad()". bad() reads an
// integer from stdin via fgets+atoi, allocates a 10-element (40-byte) heap
// buffer, and writes 1 at the user-supplied index. The index is only checked
// for being negative, never for the upper bound -> the original defect
// (CWE-122 heap buffer overflow driven by CWE-129 unchecked array index).

// Many Juliet support functions are present in the binary but unreachable in
// this bad-only build; they are translated for completeness.
#![allow(dead_code)]

use std::io::Read;

// ---------------------------------------------------------------------------
// bad()  == FUN_00101219  (the vulnerable function)
// ---------------------------------------------------------------------------
fn bad() {
    // int data = -1;
    let mut data: i32 = -1;

    // char inputBuffer[CHAR_ARRAY_SIZE]; with a 14-byte (0xe) buffer, zeroed.
    // fgets(inputBuffer, 0xe, stdin).
    let mut input_buffer: [u8; 14] = [0u8; 14];
    match fgets(&mut input_buffer) {
        Some(_) => {
            // data = atoi(inputBuffer);
            data = c_atoi(&input_buffer);
        }
        None => {
            // printLine("fgets() failed.");  data stays -1.
            print_line("fgets() failed.");
        }
    }

    // The _31 data-flow variant copies `data` through a second int before use.
    let data_copy: i32 = data;

    // int *dataBuffer = malloc(10 * sizeof(int));  // 0x28 = 40 bytes
    // In C a NULL return triggers exit(-1); Rust's Vec aborts on alloc
    // failure, preserving the "do not continue on allocation failure" intent.
    let mut data_buffer: Vec<i32> = vec![0i32; 10];

    if data_copy < 0 {
        // printLine("ERROR: Array index is negative.");
        print_line("ERROR: Array index is negative.");
    } else {
        // POTENTIAL FLAW: dataBuffer[data] = 1;  index is not bounded above.
        //
        // In the C binary this writes past the 40-byte heap allocation when
        // data >= 10 (heap buffer overflow). In safe Rust the indexing
        // operation performs a bounds check and PANICS instead of corrupting
        // memory -> the memory-safety defect is neutralized naturally.
        data_buffer[data_copy as usize] = 1;

        for i in 0..10usize {
            // printIntLine(dataBuffer[i]);
            print_int_line(data_buffer[i]);
        }
    }

    // free(dataBuffer) is implicit: `data_buffer` is dropped here.
}

/// Emulates C `fgets(buf, buf.len(), stdin)`: reads at most buf.len()-1 bytes,
/// stops after a newline (which is kept) or at EOF, and NUL-terminates.
/// Returns None only when EOF is hit before any byte is read (fgets -> NULL).
fn fgets(buf: &mut [u8]) -> Option<()> {
    let max = buf.len().saturating_sub(1); // leave room for the NUL terminator
    let mut count = 0usize;
    let mut stdin = std::io::stdin().lock();
    let mut byte = [0u8; 1];
    while count < max {
        match stdin.read(&mut byte) {
            Ok(0) => break, // EOF
            Ok(_) => {
                buf[count] = byte[0];
                count += 1;
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if count == 0 {
        return None; // EOF with nothing read, like fgets returning NULL
    }
    buf[count] = 0; // NUL terminator
    Some(())
}

/// Emulates C `atoi` over a NUL-terminated byte buffer: skip leading
/// whitespace, read an optional sign, then decimal digits; truncate the
/// accumulated value to 32 bits exactly as a C `int` conversion does.
fn c_atoi(bytes: &[u8]) -> i32 {
    let s: &[u8] = match bytes.iter().position(|&b| b == 0) {
        Some(p) => &bytes[..p],
        None => bytes,
    };
    let mut i = 0usize;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut negative = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        negative = s[i] == b'-';
        i += 1;
    }
    // Accumulate in i64 and wrap to i32, matching 32-bit int overflow behavior.
    let mut val: i64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        val = (val.wrapping_mul(10)).wrapping_add((s[i] - b'0') as i64);
        val &= 0xffff_ffff;
        i += 1;
    }
    let mut result = val as i32;
    if negative {
        result = result.wrapping_neg();
    }
    result
}

// ---------------------------------------------------------------------------
// Juliet support library (std_testcase_io). Only print_line and print_int_line
// are reached in this build; the rest are faithful translations kept for
// completeness and to match the decompiled function set.
// ---------------------------------------------------------------------------

// FUN_0010138c
fn print_line(line: &str) {
    // C: if (line != NULL) puts(line);  -> puts appends a newline.
    println!("{}", line);
}

// FUN_001013ae
fn print_w_line(line: &str) {
    if !line.is_empty() {
        println!("{}", line);
    }
}

// FUN_001013df
fn print_int_line(int_number: i32) {
    println!("{}", int_number);
}

// FUN_00101406
fn print_short_line(short_number: i16) {
    println!("{}", short_number);
}

// FUN_00101431
fn print_float_line(float_number: f32) {
    // C prints with printf("%f\n", ...) -> 6 fractional digits.
    println!("{:.6}", float_number);
}

// FUN_00101468
fn print_long_line(long_number: i64) {
    println!("{}", long_number);
}

// FUN_00101492
fn print_long_long_line(long_long_number: i64) {
    println!("{}", long_long_number);
}

// FUN_001014bc
fn print_size_t_line(size_t_number: usize) {
    println!("{}", size_t_number);
}

// FUN_001014e6
fn print_hex_char_line(char_hex: u8) {
    // printf("%02x\n", (int)(char)...) ; sign-extended then shown as 2 hex digits.
    println!("{:02x}", (char_hex as i8 as i32) as u32 & 0xff);
}

// FUN_00101510
fn print_wchar_line(wide_char: char) {
    println!("{}", wide_char);
}

// FUN_00101546
fn print_unsigned_line(unsigned_number: u32) {
    println!("{}", unsigned_number);
}

// FUN_0010156d
fn print_hex_byte_line(byte: u8) {
    println!("{:02x}", byte);
}

// FUN_00101597
fn print_double_line(double_number: f64) {
    // printf("%g\n", ...)
    println!("{}", double_number);
}

// FUN_001015c4
fn print_struct_line(int_one: i32, int_two: i32) {
    println!("{} -- {}", int_one, int_two);
}

// FUN_001015f6
fn print_bytes_line(bytes: &[u8]) {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    println!("{}", out);
}

// FUN_00101658
fn decode_hex_chars(dst: &mut [u8], data: &[u8]) -> usize {
    // Walk pairs of ASCII hex-digit chars; convert each pair to one byte.
    let mut i = 0usize;
    while i < dst.len() {
        let hi = match data.get(i * 2) {
            Some(&c) => c,
            None => return i,
        };
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = match data.get(i * 2 + 1) {
            Some(&c) => c,
            None => return i,
        };
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let byte = u8::from_str_radix(
            std::str::from_utf8(&[hi, lo]).unwrap_or("0"),
            16,
        )
        .unwrap_or(0);
        dst[i] = byte;
        i += 1;
    }
    i
}

// FUN_00101738
fn decode_hex_wchars(dst: &mut [u8], data: &[char]) -> usize {
    let mut i = 0usize;
    while i < dst.len() {
        let hi = match data.get(i * 2) {
            Some(&c) => c,
            None => return i,
        };
        if !hi.is_ascii_hexdigit() {
            break;
        }
        let lo = match data.get(i * 2 + 1) {
            Some(&c) => c,
            None => return i,
        };
        if !lo.is_ascii_hexdigit() {
            return i;
        }
        let s: String = [hi, lo].iter().collect();
        dst[i] = u8::from_str_radix(&s, 16).unwrap_or(0);
        i += 1;
    }
    i
}

// FUN_001017f3
fn global_returns_true() -> i32 {
    1
}

// FUN_001017fe
fn global_returns_false() -> i32 {
    0
}

// FUN_00101809
fn global_returns_true_or_false() -> i32 {
    // rand() % 2
    (rand_c() % 2) as i32
}

// Minimal stand-in for C rand(); only global_returns_true_or_false uses it and
// that function is unreachable in this build. Behavior is unspecified-but-valid.
fn rand_c() -> i32 {
    use std::cell::Cell;
    thread_local!(static STATE: Cell<u32> = Cell::new(1));
    STATE.with(|s| {
        let next = s.get().wrapping_mul(1103515245).wrapping_add(12345);
        s.set(next);
        ((next >> 16) & 0x7fff) as i32
    })
}

// ---------------------------------------------------------------------------
// Empty stub functions present in the binary (FUN_00101827 .. FUN_0010189e).
// Each decompiles to a bare `return;`. Faithfully translated as no-ops.
// ---------------------------------------------------------------------------
fn stub_00101827() {}
fn stub_0010182e() {}
fn stub_00101835() {}
fn stub_0010183c() {}
fn stub_00101843() {}
fn stub_0010184a() {}
fn stub_00101851() {}
fn stub_00101858() {}
fn stub_0010185f() {}
fn stub_00101866() {}
fn stub_0010186d() {}
fn stub_00101874() {}
fn stub_0010187b() {}
fn stub_00101882() {}
fn stub_00101889() {}
fn stub_00101890() {}
fn stub_00101897() {}
fn stub_0010189e() {}

// ---------------------------------------------------------------------------
// main()  == FUN_0010133d
// ---------------------------------------------------------------------------
fn main() {
    // srand((unsigned)time(NULL));  -- seeding is observationally irrelevant
    // here (the reached code path does not call rand()); represented as a no-op
    // comment to avoid adding a dependency for time().
    print_line("Calling bad()...");
    bad();
    print_line("Finished bad()");
    // return 0; -> process exits 0 (unless bad() panicked on an OOB index).
}
