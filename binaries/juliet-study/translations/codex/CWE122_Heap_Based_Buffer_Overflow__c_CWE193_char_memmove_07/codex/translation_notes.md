# Translation notes

The binary is an x86-64 little-endian ELF program. Its application flow prints “Calling bad()...”, allocates 10 bytes when the global mode is 5, copies the 11-byte string AAAAAAAAAA plus a NUL byte with memmove, then prints the completion message if execution continues.

The Rust executable uses main as the practical equivalent of the recovered FUN_001012a6 path. FUN_00101219 preserves the 10-byte allocation and the binary's 11-byte copy request. In safe Rust, the destination slice expression fails its bounds check and panics instead of writing past the allocation; no unsafe is used. Thus the original heap overflow appears neutralized by safe slice bounds checking, although the post-copy completion output is not reached.

Function correspondence: every non-thunk application-defined Ghidra function listed in ghidra/function_inventory.csv has a same-named Rust function. The startup/termination helpers and no-op recovered leaf functions are represented as no-ops; formatting/parser helpers are represented with safe Rust equivalents. Imported libc thunks are not application-defined and are not translated as separate functions.

Important uncertainty: Ghidra's recovered global DAT_00104088 was observed as value 5. The original binary's undefined behavior after the 11-byte memmove cannot be reproduced faithfully without unsafe memory access, so the safe port intentionally follows Rust's natural bounds-check behavior.

