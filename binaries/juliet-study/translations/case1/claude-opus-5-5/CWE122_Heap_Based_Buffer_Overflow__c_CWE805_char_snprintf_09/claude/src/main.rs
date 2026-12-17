//! Rust port of CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_snprintf_09 (from Ghidra output).
mod io;

/// `snprintf(dst, n, "%s", src)`: copies at most n-1 bytes of the C string `src` and
/// NUL-terminates. `dst` is the real destination; `n` is the size the caller claims.
fn snprintf_str(dst: &mut [u8], n: usize, src: &[u8]) -> usize {
    let src_len = io::strlen(src);
    if n > 0 {
        let k = src_len.min(n - 1);
        // Bounds-checked: panics if the claimed size n exceeds the real destination.
        dst[..k].copy_from_slice(&src[..k]);
        dst[k] = 0;
    }
    src_len
}

/// FUN_00101219: snprintf of a 99-char string into a 50-byte heap block with size 100.
fn bad() {
    // malloc(0x32); exit(-1) on NULL in the binary (Rust aborts on allocation failure).
    let mut data: Vec<u8> = vec![0u8; 0x32];
    data[0] = 0;
    let mut source = [0u8; 100]; // local_78[99] + local_15
    source[..99].fill(b'C'); // memset(source, 'C', 99)
    source[99] = 0;
    snprintf_str(&mut data, 100, &source);
    io::print_line(Some(&data));
    drop(data); // free(data)
}

/// FUN_001012b2 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
