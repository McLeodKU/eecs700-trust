//! Rust recompilation of CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// FUN_00101219: the test routine.
fn bad() {
    let mut data: i32 = -1; // [RBP-0x4]
    // [RBP-0x26]: 14-byte input buffer (fgets size argument 0xe), zero-filled.
    let mut input = [0u8; 14];
    if io::fgets_stdin(&mut input, 14) {
        data = io::atoi(&input);
    } else {
        io::print_line(Some(b"fgets() failed.")); // .rodata 0x102008
    }
    // Copied twice through stack slots ([RBP-0xc], [RBP-0x10]).
    let data_copy = data;
    let data = data_copy;

    // malloc(0x28) = ten 32-bit ints; exit(-1) on NULL.
    let mut buffer: Vec<i32> = Vec::new();
    if buffer.try_reserve_exact(10).is_err() {
        std::process::exit(-1);
    }
    buffer.resize(10, 0); // for (i = 0; i <= 9; i++) buffer[i] = 0
    if data >= 0 {
        // Only the lower bound is checked (`JS`). buffer[data] = 1 writes past
        // the heap block for data >= 10 in the binary; the safe index panics.
        buffer[data as usize] = 1;
        for v in &buffer {
            io::print_int_line(*v);
        }
    } else {
        io::print_line(Some(b"ERROR: Array index is negative.")); // .rodata 0x102018
    }
    drop(buffer); // free(buffer)
}

/// FUN_0010133d: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102038
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102049
}
