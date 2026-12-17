//! Rust recompilation of CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_08,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// FUN_00101209: file-local predicate, returns 1.
fn static_returns_true() -> i32 {
    1
}

/// FUN_00101214: file-local predicate, returns 0 (no callers in the binary).
#[allow(dead_code)]
fn static_returns_false() -> i32 {
    0
}

/// FUN_0010121f: the test routine.
fn bad() {
    // malloc(0xa): 10 bytes, later treated as an int array. Modelled as bytes.
    let mut data: Option<Vec<u8>> = None; // [RBP-0x8] = 0
    if static_returns_true() != 0 {
        let mut v = Vec::new();
        if v.try_reserve_exact(10).is_err() {
            std::process::exit(-1);
        }
        v.resize(10, 0);
        data = Some(v);
    }
    // [RBP-0x30..-0x8]: source int[10] = 40 zeroed bytes.
    let source = [0u8; 40];
    let block = data.as_mut().expect("NULL heap block");
    // memmove(data, source, 0x28): 40 bytes into a 10-byte block.
    // The destination slice 0..40 is bounds-checked and panics.
    block[..40].copy_from_slice(&source);
    let first = i32::from_ne_bytes([block[0], block[1], block[2], block[3]]);
    io::print_int_line(first); // printIntLine(data[0])
    drop(data.take()); // free(data)
}

/// FUN_001012a1: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}
