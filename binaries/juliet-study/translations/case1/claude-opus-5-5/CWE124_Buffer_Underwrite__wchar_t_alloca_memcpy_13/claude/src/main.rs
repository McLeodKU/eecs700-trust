//! Rust port of CWE124_Buffer_Underwrite__wchar_t_alloca_memcpy_13 (from Ghidra output).
mod io;
use io::WChar;

/// FUN_001011e9: points `data` 8 wide chars before a 100-wchar alloca buffer, then memcpys
/// 100 wide chars (400 bytes) to it.
fn bad() {
    // alloca'd buffer of 100 wchar_t (400 bytes) on the stack -> fixed array here.
    let mut data_buffer: [WChar; 100] = [0; 100];
    data_buffer[..99].fill('A' as WChar); // wmemset(dataBuffer, L'A', 99)
    data_buffer[99] = 0;
    // data = dataBuffer - 8: modelled as a signed element offset into data_buffer.
    let data_offset: isize = -8;
    let mut source: [WChar; 100] = [0; 100]; // local_1a8[99] + local_1c (terminator)
    source[..99].fill('C' as WChar); // wmemset(source, L'C', 99)
    source[99] = 0;
    // memcpy(data, source, 400). The offset is converted to an index the way pointer
    // arithmetic would wrap; the slice range check then rejects it (panic) before writing.
    let start = data_offset as usize;
    let dst = &mut data_buffer[start..][..100];
    dst.copy_from_slice(&source);
    dst[99] = 0;
    io::print_wline(Some(dst));
}

/// FUN_001012c1 (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
