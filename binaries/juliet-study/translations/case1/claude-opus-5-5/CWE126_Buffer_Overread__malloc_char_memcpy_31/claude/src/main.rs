//! Rust port of CWE126_Buffer_Overread__malloc_char_memcpy_31 (from Ghidra output).
mod io;

/// FUN_00101229: memcpy of strlen(dest) = 99 bytes out of a 50-byte heap string.
fn bad() {
    // malloc(0x32); exit(-1) on NULL in the binary (Rust aborts on allocation failure).
    let mut data: Vec<u8> = vec![0u8; 0x32];
    data[..0x31].fill(b'A'); // memset(data, 'A', 49)
    data[0x31] = 0;
    // dataCopy = data; data = dataCopy;  (ownership passes through the copy unchanged)
    let data_copy = data;
    let data = data_copy;
    let mut dest = [0u8; 100]; // local_88[99] + local_25
    dest[..99].fill(b'C'); // memset(dest, 'C', 99)
    dest[99] = 0;
    let n = io::strlen(&dest); // 99
    // memcpy(dest, data, strlen(dest)): source range 0..99 of a 50-byte Vec -> panics here.
    dest[..n].copy_from_slice(&data[..n]);
    dest[99] = 0;
    io::print_line(Some(&dest));
    drop(data); // free(data)
}

/// FUN_001012e4 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
