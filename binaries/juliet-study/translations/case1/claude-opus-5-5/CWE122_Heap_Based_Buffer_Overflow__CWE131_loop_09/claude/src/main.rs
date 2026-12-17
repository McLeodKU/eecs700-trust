//! Rust port of CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_09 (from Ghidra output).
mod io;

/// Writes `value` as the `index`-th 32-bit int of a raw byte allocation
/// (the binary indexes its `malloc(10)` block as `int *`).
fn store_int(block: &mut [u8], index: usize, value: i32) {
    block[index * 4..index * 4 + 4].copy_from_slice(&value.to_ne_bytes());
}

fn load_int(block: &[u8], index: usize) -> i32 {
    i32::from_ne_bytes(block[index * 4..index * 4 + 4].try_into().unwrap())
}

/// FUN_001011f9: allocates 10 bytes, then copies a 10-int (40-byte) array into it.
fn bad() {
    // malloc(10): the byte count, not 10 * sizeof(int). On NULL the binary calls exit(-1);
    // a failed Rust allocation aborts instead (cannot happen for 10 bytes in practice).
    let mut data: Vec<u8> = vec![0u8; 10];
    let source = [0i32; 10]; // local_48/local_38/local_28: 40 zeroed bytes
    for (i, v) in source.iter().enumerate() {
        // Original: data[i] = source[i] for i < 10 -> writes 40 bytes into 10.
        // The slice range check in store_int panics at i == 2 (bytes 8..12 of 10).
        store_int(&mut data, i, *v);
    }
    io::print_int_line(load_int(&data, 0));
    drop(data); // free(data)
}

/// FUN_00101292 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
