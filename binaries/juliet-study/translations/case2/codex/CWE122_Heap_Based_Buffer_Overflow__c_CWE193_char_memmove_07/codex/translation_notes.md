Recompilation was performed directly from Ghidra machine-level listings, strings, data and program metadata. No decompiler output or C-like intermediate was used.

The program is an x86-64 little-endian ELF. The observed application routines are recorded in ghidra/function_inventory.csv; FUN_001012a6 is the startup-called application entry that prints the two status strings and calls FUN_00101219 (bad). FUN_00101219 allocates 0x0a bytes, constructs an A-filled stack source, computes a source length, calls memmove, prints the destination, and frees it. The other listed routines are startup/teardown helpers, character/format helpers, and compiler/runtime stubs recovered from .text.

Key assembly quantities: SUB RSP,0x20 in FUN_00101219 gives the local frame; malloc receives 0x0a; the source is initialized by an 8-byte A constant followed by a 4-byte A constant. The call sequence is strlen, memmove(destination, source, strlen(source)+1), print, and free. Exact termination beyond the visible source bytes is stack-dependent and therefore uncertain.

Rust represents the allocation as Vec<u8> with length 10 and the visible source as 12 bytes. The attempted copy uses safe slice operations, so Rust bounds checking panics instead of reproducing the original heap overwrite. No unsafe blocks are used.

The port keeps the observed status messages and bad-path control flow. Exact libc formatting, allocator layout, startup constructors, locale behavior, and stack-dependent strlen termination are not reproducible from the machine-level evidence alone.
