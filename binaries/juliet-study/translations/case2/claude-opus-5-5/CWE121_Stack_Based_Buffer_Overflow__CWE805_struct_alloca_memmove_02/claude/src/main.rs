//! Rust recompilation of CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_memmove_02,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

use io::TwoInts;

/// FUN_001011d9: the test routine.
fn bad() {
    // Two alloca blocks; rounding constants 0x198 and 0x328 = (n + 8) for
    // alloca(400) and alloca(800), i.e. 50 and 100 eight-byte two-int records.
    let mut data_bad_buffer = vec![TwoInts::default(); 50]; // [RBP-0x10]
    let _data_good_buffer = vec![TwoInts::default(); 100]; // [RBP-0x18], unused
    let data = &mut data_bad_buffer[..]; // [RBP-0x20] = bad buffer (no guard emitted)

    // [RBP-0x340]: 100 records (800 bytes); loop i <= 0x63 zeroes both fields.
    let mut source = [TwoInts::default(); 100];
    for rec in source.iter_mut() {
        rec.a = 0;
        rec.b = 0;
    }
    // memmove(data, source, 0x320): 800 bytes into a 400-byte block. The safe
    // destination slice of 100 records panics (length 50).
    data[..100].copy_from_slice(&source);
    io::print_struct_line(&data[0]);
}

/// FUN_001012b6: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}
