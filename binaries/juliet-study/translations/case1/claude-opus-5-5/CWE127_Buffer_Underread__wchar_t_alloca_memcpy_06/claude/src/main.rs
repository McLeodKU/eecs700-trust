//! Rust port of CWE127_Buffer_Underread__wchar_t_alloca_memcpy_06 (from Ghidra output).
mod io;
use io::WChar;

/// FUN_001011e9: memcpys 100 wide chars starting 8 wide chars *before* a 100-wchar alloca
/// buffer into a local buffer, then prints it with wprintf.
fn bad() {
    // alloca'd buffer of 100 wchar_t (400 bytes) on the stack -> fixed array here.
    let mut data_buffer: [WChar; 100] = [0; 100];
    data_buffer[..99].fill('A' as WChar); // wmemset(dataBuffer, L'A', 99)
    data_buffer[99] = 0;
    // data = dataBuffer - 8: modelled as a signed element offset into data_buffer.
    let data_offset: isize = -8;
    let mut dest: [WChar; 100] = [0; 100]; // local_1a8[99] + local_1c
    dest[..99].fill('C' as WChar); // wmemset(dest, L'C', 99)
    dest[99] = 0;
    // memcpy(dest, data, 400). The offset is converted to an index the way pointer
    // arithmetic would wrap; the slice range check rejects it (panic) before reading.
    let start = data_offset as usize;
    dest.copy_from_slice(&data_buffer[start..][..100]);
    dest[99] = 0;
    io::print_wline(Some(&dest));
}

/// FUN_001012ba (main)
fn main() {
    io::seed_from_time();
    io::print_line(Some(b"Calling bad()..."));
    bad();
    io::print_line(Some(b"Finished bad()"));
}
