Direct recompilation from Ghidra machine-level output only. The binary is an x86-64 little-endian ELF, with entry 0x00101110 and the application entry passed to libc_start_main at 0x0010128a. The reachable behavior prints “Calling bad()...”, allocates 0x320 bytes, stores 5 into 100 int64_t slots, frees the allocation, prints the first post-free value as a pointer, then prints “Finished bad()”.

Used Ghidra disassembly, strings, imports, metadata, entry points, and function inventory. No decompiler output was used.

Function/address mapping: 0x0010128a is translated_main; 0x001011f9 is bad; the remaining 45 application-defined functions are represented by Rust support/startup stubs in src/main.rs, with their observed addresses retained in ghidra/function_inventory.csv.

The allocation size comes from MOV EDI,0x320; the loop writes offsets 0 through 99 inclusive (CMP ...,0x63 followed by JBE), with eight-byte stores. The freed value is loaded from offset zero and passed to a %p print helper.

Rust uses a 100-element Vec<i64> (800 bytes) and safe indexing. The original use-after-free is not reproduced with unsafe; Rust copies the observed value before drop, so safe ownership prevents dereferencing freed storage while preserving the observed output value. No unsafe blocks are present.

Startup/teardown and unused helper routines are represented as minimal safe stubs because they are not reached by the program’s normal application path. Their exact runtime-library side effects are not modeled.
