//! Rust recompilation of CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04,
//! written directly from Ghidra disassembly (no decompiler output used).
mod io;

/// `.rodata` 0x00102004 holds 1; the guard is compiled as `MOV EAX,0x1; TEST EAX,EAX`.
const STATIC_CONST_TRUE: i32 = 1;

/// `strcpy(dest, src)`: copies src up to and including its NUL terminator.
fn strcpy(dest: &mut [u8], src: &[u8]) {
    let n = io::strlen(src) + 1;
    // Destination range is bounds-checked: panics when dest is too small.
    dest[..n].copy_from_slice(&src[..n]);
}

/// FUN_001011e9: the test routine.
fn bad() {
    let mut data_buffer = [0u8; 100]; // [RBP-0x70] .. [RBP-0xc]
    let data = &mut data_buffer[..]; // [RBP-0x8]
    if STATIC_CONST_TRUE != 0 {
        data[..99].fill(b'A'); // memset(data, 'A', 0x63)
        data[99] = 0; // data[0x63] = '\0'
    }
    // [RBP-0xb0]: 6 qwords + 1 word zeroed = 50-byte destination.
    let mut dest = [0u8; 50];
    // strcpy of a 99-char string (100 bytes) into 50 bytes: the binary
    // overflows the stack array; the safe copy panics.
    strcpy(&mut dest, data);
    io::print_line(Some(&*data));
}

/// FUN_00101293: srand(time(NULL)); print; bad(); print; return 0.
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()...")); // .rodata 0x10200c
    bad();
    io::print_line(Some(b"Finished bad()")); // .rodata 0x10201d
}
