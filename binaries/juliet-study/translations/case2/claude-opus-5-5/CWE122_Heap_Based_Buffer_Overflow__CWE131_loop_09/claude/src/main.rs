//! Rust recompilation of CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.rodata` 0x00102088: 32-bit constant 1 (read_memory), tested with TEST/JZ.
static GLOBAL_CONST_TRUE: i32 = 1;

/// FUN_001011f9: the test routine.
fn bad() {
    // The heap block is sized in bytes (malloc(0xa) = 10 bytes) but is used as
    // an array of 32-bit ints (stores at data + i*4). It is modelled as raw bytes.
    let mut data: Option<Vec<u8>> = None; // [RBP-0x8] = 0
    if GLOBAL_CONST_TRUE != 0 {
        let mut v = Vec::new();
        if v.try_reserve_exact(10).is_err() {
            std::process::exit(-1);
        }
        v.resize(10, 0);
        data = Some(v);
    }
    // [RBP-0x40..-0x18]: source int[10], zeroed.
    let source = [0i32; 10];
    let block = data.as_mut().expect("NULL heap block");
    // for (i = 0; i <= 9; i++) data[i] = source[i];  (4-byte stores)
    // Bytes 8..12 are past the 10-byte block: the safe slice panics at i == 2.
    for (i, v) in source.iter().enumerate() {
        block[i * 4..i * 4 + 4].copy_from_slice(&v.to_ne_bytes());
    }
    let first = i32::from_ne_bytes([block[0], block[1], block[2], block[3]]);
    io::print_int_line(first);
    drop(data.take()); // free(data)
}

/// FUN_00101292: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}
