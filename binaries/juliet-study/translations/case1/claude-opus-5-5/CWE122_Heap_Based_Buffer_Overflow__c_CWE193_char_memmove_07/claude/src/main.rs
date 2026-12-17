//! Rust port of CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memmove_07 (from Ghidra output).
mod io;

/// File-scope int at 0x00104088 (.data, initial value 5, never written).
static STATIC_FIVE: i32 = 5;

/// FUN_00101219: memmoves an 11-byte string (10 chars + NUL) into a 10-byte heap block.
fn bad() {
    let mut data: Option<Vec<u8>> = None; // char *data = NULL
    if STATIC_FIVE == 5 {
        // malloc(10); exit(-1) on NULL in the binary (Rust aborts on allocation failure).
        data = Some(vec![0u8; 10]);
    }
    let source: [u8; 11] = *b"AAAAAAAAAA\0"; // local_1b[11]
    let n = io::strlen(&source) + 1; // 11
    // memmove(data, source, strlen(source) + 1): 11 bytes into 10 -> range check panics.
    // (A NULL data would fault in the original; unreachable because STATIC_FIVE == 5.)
    let dst = data.as_mut().expect("data is NULL");
    dst[..n].copy_from_slice(&source[..n]);
    io::print_line(Some(dst));
    drop(data); // free(data)
}

/// FUN_001012a6 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
