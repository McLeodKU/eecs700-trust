//! Rust port of CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_31 (from Ghidra output).
mod io;

/// FUN_00101219: reads an index from stdin and writes 1 into a 10-int heap array at it.
fn bad() {
    let mut data: i32 = -1;
    let mut input_buf = [0u8; 14]; // local_2e[14], fgets(.., 0xe, stdin)
    if !io::fgets_stdin(&mut input_buf, 14) {
        io::print_line(Some(b"fgets() failed."));
    } else {
        data = io::atoi(&input_buf);
    }
    let data_copy = data; // local_14
    let data = data_copy; // local_18
    // malloc(0x28) = 10 ints; exit(-1) on NULL in the binary (Rust aborts on OOM).
    let mut buffer: Vec<i32> = vec![0; 10];
    for v in buffer.iter_mut() {
        *v = 0;
    }
    if data < 0 {
        io::print_line(Some(b"ERROR: Array index is negative."));
    } else {
        // Original: buffer[data] = 1 with only a lower-bound check. The Vec index is
        // bounds-checked and panics for data >= 10.
        buffer[data as usize] = 1;
        for v in buffer.iter() {
            io::print_int_line(*v);
        }
    }
    drop(buffer); // free(buffer)
}

/// FUN_0010133d (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
