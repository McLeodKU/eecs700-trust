//! Rust recompilation of CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.rodata` 0x00102090: 32-bit constant 5, loaded from memory and compared with 5.
static GLOBAL_CONST_FIVE: i32 = 5;

/// FUN_001011d9: the test routine.
fn bad() {
    // Two dynamic stack allocations. The rounding sequences use 0x12 and 0x13,
    // i.e. GCC's (n + 8) form for alloca(10) and alloca(11).
    let mut data_bad_buffer = vec![0u8; 10]; // [RBP-0x18]
    let _data_good_buffer = vec![0u8; 11]; // [RBP-0x20], never used afterwards

    let mut data: Option<&mut [u8]> = None; // [RBP-0x8], uninitialised if guard false
    if GLOBAL_CONST_FIVE == 5 {
        let d = data_bad_buffer.as_mut_slice();
        d[0] = 0; // data[0] = '\0'
        data = Some(d);
    }
    let data = data.expect("uninitialised data pointer");

    // [RBP-0x33]: qword of 'A' then dword 0x00414141 at [RBP-0x2c] overlapping
    // the qword's last byte => "AAAAAAAAAA" (10 chars) + NUL.
    let mut source = [0u8; 11];
    source[..10].fill(b'A');
    let source_len = io::strlen(&source); // 10

    // for (i = 0; i < source_len + 1; i++) data[i] = source[i];
    // Copies 11 bytes into a 10-byte buffer (off-by-one). The safe index
    // panics at i == 10 instead of writing past the allocation.
    for i in 0..source_len + 1 {
        data[i] = source[i];
    }
    io::print_line(Some(&*data));
}

/// FUN_001012cf: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}
