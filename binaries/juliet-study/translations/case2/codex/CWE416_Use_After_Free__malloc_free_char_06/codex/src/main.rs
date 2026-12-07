use std::io::{self, Write};

/// Equivalent to FUN_001012d7 @ 0x001012d7: puts(char *).
fn puts_text(s: &str) {
    println!("{s}");
}

/// Equivalent to FUN_00101209 @ 0x00101209.
///
/// The binary allocates 0x64 bytes, writes 0x63 'A' bytes and a NUL at
/// offset 0x63, frees the allocation, and then calls puts with the stale
/// pointer. Safe Rust retains the observable string before releasing storage.
fn bad() {
    let mut buffer = vec![0u8; 0x64];
    buffer[..0x63].fill(b'A');
    buffer[0x63] = 0;
    let text = String::from_utf8_lossy(&buffer[..0x63]).into_owned();
    drop(buffer);
    puts_text(&text);
}

/// Equivalent to FUN_001012f9 @ 0x001012f9: wprintf("%s", char *).
fn print_wide_like(s: &str) {
    print!("{s}");
    let _ = io::stdout().flush();
}

/// Equivalent to FUN_0010132a @ 0x0010132a: printf("%d").
fn print_i32(value: i32) {
    print!("{value}");
}

/// Equivalent to FUN_00101351 @ 0x00101351: printf("%hd").
fn print_i16(value: i32) {
    print!("{}", value as i16);
}

/// Equivalent to FUN_0010137c @ 0x0010137c: printf("%f").
fn print_f32(value: f32) {
    print!("{value}");
}

/// Equivalent to FUN_001013b3/FUN_001013dd @ 0x001013b3/0x001013dd.
fn print_pointer(value: usize) {
    print!("{value}");
}

/// Equivalent to FUN_00101407 @ 0x00101407: printf("%ld").
fn print_i64(value: i64) {
    print!("{value}");
}

/// Equivalent to FUN_00101431/FUN_001014b8 @ 0x00101431/0x001014b8.
fn print_byte(value: i32) {
    print!("{:02x}\n", value as u8);
}

/// Equivalent to FUN_0010145b @ 0x0010145b.
fn print_two_i32(value: i32) {
    println!("{value} -- 0");
}

/// Equivalent to FUN_00101491 @ 0x00101491.
fn print_uint(value: i32) {
    print!("{value}");
}

/// Equivalent to FUN_001014e2 @ 0x001014e2.
fn print_f64(value: f64) {
    print!("{value}");
}

/// Equivalent to FUN_0010150f @ 0x0010150f.
fn print_pair(pair: &[i32; 2]) {
    println!("{} -- {}", pair[0], pair[1]);
}

/// Equivalent to FUN_00101541 @ 0x00101541.
fn print_bytes(bytes: &[u8]) {
    for byte in bytes {
        print!("{byte}");
    }
    println!();
}

/// Equivalent to FUN_001015a3 @ 0x001015a3.
fn parse_hex_bytes(dst: &mut [u8], count: usize, input: &[u8]) -> usize {
    let mut i = 0;
    while i < count && i * 2 + 1 < input.len() {
        let hi = (input[i * 2] as char).to_digit(16);
        let lo = (input[i * 2 + 1] as char).to_digit(16);
        if let (Some(hi), Some(lo)) = (hi, lo) {
            dst[i] = ((hi << 4) | lo) as u8;
            i += 1;
        } else {
            break;
        }
    }
    i
}

/// Equivalent to FUN_00101683 @ 0x00101683.
fn parse_wide_hex_bytes(dst: &mut [u8], count: usize, input: &[u32]) -> usize {
    let mut i = 0;
    while i < count && i < input.len() {
        let c = char::from_u32(input[i]).unwrap_or('\0');
        if let Some(v) = c.to_digit(16) {
            dst[i] = v as u8;
            i += 1;
        } else {
            break;
        }
    }
    i
}

/// Equivalent to FUN_00101288 @ 0x00101288, the program entry's main target.
fn program_main() -> i32 {
    println!("Calling bad()...");
    bad();
    println!("Finished bad()");
    0
}

fn main() {
    std::process::exit(program_main());
}

