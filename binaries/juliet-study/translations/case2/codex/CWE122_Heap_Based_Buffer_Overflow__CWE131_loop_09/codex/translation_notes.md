# Translation notes

The ELF x86-64 little-endian binary has a runtime entry wrapper at `0x00101110` that calls the application routine at `0x00101292`. That routine prints the two observed status strings and calls `0x001011f9`. The latter allocates 10 bytes, zeroes a 40-byte local source area, and loops while the index is `<= 9`, storing 4 bytes at `heap + index*4`, then prints the first 32-bit value and frees the allocation.

Ghidra MCP views used were program metadata, auto-analysis status, entry points, function inventory, raw disassembly, strings, globals, raw memory bytes, and call/cross-reference fields. No decompiler output was used; `decompiled: false` was confirmed in function metadata.

Application-defined functions are represented by Rust functions corresponding to the addresses in `ghidra/function_inventory.csv`. Runtime/linker stubs are retained as no-op or wrapper functions. The application path is translated directly in `fun_00101292` and `fun_001011f9`; the remaining helper functions preserve the observed small-format-printing or loop behavior where their machine-level arguments made that behavior clear, and retain no-op bodies for empty stubs.

The vulnerable allocation is exactly 10 bytes (`malloc(0xa)`). The loop bound is inclusive (`0..=9`), and each store is a 32-bit store at a 4-byte stride. Rust uses `Vec<u8>` of length 10 and safe slice indexing, so the third store (`start == 8`, requiring bytes 8..12) panics on bounds checking rather than writing outside the allocation. No `unsafe` blocks are used. This neutralizes the original heap overflow while preserving the allocation size and loop condition.

The original compiler is observed in `.comment` as GCC (Debian 14.2.0-19); original flags are unknown. The binary's 98 total functions include 47 non-external, non-thunk application-defined functions. Some linker/CRT functions and exact unused helper prototypes were ambiguous from machine-level evidence; those are represented with minimal Rust equivalents and documented here rather than inferred from source.
