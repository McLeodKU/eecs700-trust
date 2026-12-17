//! Rust recompilation of CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.data` 0x00104088: 32-bit global, initial value 5 (read_memory).
static STATIC_FIVE: i32 = 5;

/// FUN_00101219: the test routine.
fn bad() {
    let mut data: Option<Vec<u8>> = None; // [RBP-0x8] = 0
    if STATIC_FIVE == 5 {
        // malloc(0xa); exit(-1) on NULL
        let mut v = Vec::new();
        if v.try_reserve_exact(10).is_err() {
            std::process::exit(-1);
        }
        v.resize(10, 0);
        data = Some(v);
    }
    // Stack source at [RBP-0x13]: qword 0x4141414141414141 then dword 0x00414141
    // at [RBP-0xc] (overlapping the qword's last byte) => 10 x 'A' + NUL = 11 bytes.
    let mut source = [0u8; 11];
    source[..10].fill(b'A');
    let n = io::strlen(&source) + 1; // memmove length = strlen(source) + 1 = 11

    // memmove(data, source, 11) into the 10-byte heap block. With the global
    // false `data` would be NULL; here that is an unwrap panic.
    let dest = data.as_mut().expect("NULL destination");
    // Slicing 0..11 of a 10-byte buffer: bounds-checked, panics (off-by-one overflow).
    dest[..n].copy_from_slice(&source[..n]);

    io::print_line(data.as_deref());
    drop(data.take()); // free(data)
}

/// FUN_001012a6: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x102004
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x102015
}
