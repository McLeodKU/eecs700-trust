//! Rust port of CWE121_Stack_Based_Buffer_Overflow__CWE193_char_alloca_loop_13 (from Ghidra output).
mod io;

/// Read-only global at 0x00102090 (value 5, read via Ghidra MCP); compared against 5.
static GLOBAL_CONST_FIVE: i32 = 5;

/// FUN_001011d9: copies an 11-byte string (10 chars + NUL) into a 10-byte alloca buffer.
fn bad() {
    // Two alloca blocks: sizes 10 and 11 (from GCC's (n + 8 + 15)/16*16 rounding,
    // constants 0x12 and 0x13 in the disassembly). Only the 10-byte one is used.
    let mut bad_buffer = [0u8; 10];
    let _good_buffer = [0u8; 11];
    let mut data: Option<&mut [u8]> = None;
    if GLOBAL_CONST_FIVE == 5 {
        let d = &mut bad_buffer[..];
        d[0] = 0;
        data = Some(d);
    }
    let data = data.expect("data uninitialised"); // original would use an indeterminate pointer
    let source: [u8; 11] = *b"AAAAAAAAAA\0"; // local_3b[11]
    let len = io::strlen(&source);
    // Copy strlen + 1 = 11 bytes; data[10] is out of bounds -> the index check panics.
    for i in 0..len + 1 {
        data[i] = source[i];
    }
    io::print_line(Some(data));
}

/// FUN_001012cf (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
