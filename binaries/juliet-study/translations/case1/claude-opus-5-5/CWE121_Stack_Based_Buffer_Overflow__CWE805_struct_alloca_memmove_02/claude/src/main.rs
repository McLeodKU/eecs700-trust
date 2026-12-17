//! Rust port of CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02 (from Ghidra output).
mod io;
use io::TwoInts;

/// FUN_001011d9: memmoves 100 two-int structs (800 bytes) into a 50-struct (400-byte)
/// alloca buffer.
fn bad() {
    // Two alloca blocks of 0x190 (400) and 0x320 (800) bytes (disassembly constants
    // 0x198 / 0x328 = n + 8). The 400-byte one (50 structs) becomes `data`.
    let mut bad_buffer = [TwoInts::default(); 50];
    let _good_buffer = [TwoInts::default(); 100];
    let data = &mut bad_buffer[..];
    let mut source = [TwoInts::default(); 100]; // local_348[200] ints
    for s in source.iter_mut() {
        s.int_one = 0;
        s.int_two = 0;
    }
    // memmove(data, source, 800) = 100 structs; destination range 0..100 of a 50-element
    // slice -> the range check panics before copying.
    data[..100].copy_from_slice(&source[..100]);
    io::print_struct_line(&data[0]);
}

/// FUN_001012b6 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
