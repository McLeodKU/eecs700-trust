# Translation notes

Direct Rust recompilation from Ghidra machine-level views only: disassembly, strings, data-item/xref results, and function enumeration. No decompiler output was used.

The ELF is x86:LE:64. Entry 0x00101120 passes 0x001012a1 to __libc_start_main. The observable path is entry (0x00101120) -> test_case (0x001012a1) -> bad (0x0010121f). bad allocates 0x0a bytes, zeroes a 0x28-byte stack object, and calls memmove with length 0x28, then reads the first dword and frees. Strings at 0x00102004 and 0x00102015 are the calling/finished messages.

Rust uses Vec<u8> length 10 and [u8; 40]. copy_from_slice retains the attempted 40-byte copy as safe Rust and panics on the mismatch before the original post-copy behavior. The heap overflow is neutralized by a safe slice-length check; there are no unsafe blocks.

Function mapping is recorded in function_inventory.csv. The 49 application-defined functions all disassembled successfully. Initialization/finalization and import-stub bodies are simplified because they have no observable effect in the tested path.

