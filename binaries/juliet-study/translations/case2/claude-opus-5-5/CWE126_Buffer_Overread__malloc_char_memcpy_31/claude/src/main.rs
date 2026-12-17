//! Rust recompilation of CWE126_Buffer_Overread__malloc_char_memcpy_31, written
//! directly from Ghidra disassembly (no decompiler output used).
mod io;

/// FUN_00101229: the test routine.
fn bad() {
    // malloc(0x32) = 50 bytes; exit(-1) on NULL.
    let mut block = Vec::new();
    if block.try_reserve_exact(50).is_err() {
        std::process::exit(-1);
    }
    block.resize(50, 0u8);
    block[..49].fill(b'A'); // memset(data, 'A', 0x31)
    block[49] = 0; // data[0x31] = 0
    let data: Vec<u8> = block; // [RBP-0x8]
    // The pointer is copied through two stack slots ([RBP-0x10], [RBP-0x18]).
    let data_copy = data;
    let data = data_copy;

    // [RBP-0x80..-0x1c]: 100-byte destination; memset(dest, 'C', 99); dest[99] = 0.
    let mut dest = [0u8; 100];
    dest[..99].fill(b'C');
    dest[99] = 0;
    // memcpy(dest, data, strlen(dest)): copies 99 bytes from a 50-byte block.
    // The safe source slice 0..99 panics instead of reading past the block.
    let n = io::strlen(&dest);
    dest[..n].copy_from_slice(&data[..n]);
    dest[99] = 0;
    io::print_line(Some(&dest));
    drop(data); // free(data)
}

/// FUN_001012e4: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}
