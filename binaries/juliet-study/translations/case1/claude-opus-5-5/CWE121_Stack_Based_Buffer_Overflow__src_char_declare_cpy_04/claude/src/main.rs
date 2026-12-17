//! Rust port of CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_04 (from Ghidra output).
mod io;

/// C `strcpy(dst, src)`: copies the C string in `src` including its NUL terminator.
fn strcpy(dst: &mut [u8], src: &[u8]) {
    let n = io::strlen(src) + 1;
    // Bounds-checked: panics if the string does not fit in `dst`.
    dst[..n].copy_from_slice(&src[..n]);
}

/// FUN_001011e9: strcpy of a 99-char string into a 50-byte stack buffer.
fn bad() {
    let mut data_buffer = [0u8; 100]; // local_78 (100-byte string buffer)
    let data = &mut data_buffer[..];
    data[..99].fill(b'A'); // memset(data, 'A', 99)
    data[99] = 0;
    // dest: Ghidra shows local_b8[64] (frame slot), but only 50 bytes (0x00..0x31) are
    // zero-initialised -> char dest[50].
    let mut dest = [0u8; 50];
    strcpy(&mut dest, data); // 100 bytes into 50 -> panics
    io::print_line(Some(data));
}

/// FUN_00101293 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
