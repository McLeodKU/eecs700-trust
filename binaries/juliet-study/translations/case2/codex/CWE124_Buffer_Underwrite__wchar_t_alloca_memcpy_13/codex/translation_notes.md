# Translation notes

This is a direct Rust recompilation from Ghidra machine-level evidence. The program prints `Calling bad()...`, processes the wide-character buffer path, prints the resulting wide string, then prints `Finished bad()` and exits zero.

Ghidra views used: import/analysis status, function inventory, raw disassembly, strings, function references/callees, and entry-point information. No decompiled text was used as a translation artifact.

Function mapping: `FUN_001012c1` -> `fun_001012c1` (driver); `FUN_001011e9` -> `fun_001011e9` (buffer operation); `FUN_00101310` and `FUN_00101332` -> marker and wide-string output helpers; `FUN_00101363` through `FUN_001016bc` -> scalar/hex helper equivalents; `FUN_00101777`, `FUN_00101782`, and `FUN_0010178d` -> small return helpers. Loader, init/fini, and registration leaves are represented by no-op Rust functions. The entry path calls the translated driver.

Assembly quantities: the bad path reserves a dynamic aligned region, calls `wmemset` with count `0x63` and fill `0x41`, initializes a second 99-element region with `0x43`, conditionally subtracts `0x20` bytes from the source pointer when data at `0x00102090` equals 5, and calls `memcpy` with length `0x190` bytes. The source is therefore 99 four-byte wide elements and the destination is 99 four-byte elements; the destination terminator is explicitly zeroed before printing.

The original operation is an underwrite: the source pointer is one-past the initialized source, or eight wide elements before that only under the conditional global state, while 400 bytes are copied into the 99-element destination. Rust uses slices and a checked valid-overlap copy; no `unsafe` blocks are present, so the invalid memory operation is neutralized rather than reproduced.

Important assumptions: the observed global at `0x00102090` is treated as zero because the binary's relevant data reference is not set to 5; libc locale formatting and the exact undefined bytes produced by the original `memcpy` are not reproducible safely. The port preserves the driver markers, exit status, buffer sizes, and valid initialized contents.

No application-defined function failed disassembly. Trivial loader/finalization leaves are retained as no-op functions; PLT/import thunks are not application-defined and are omitted from the Rust inventory.

