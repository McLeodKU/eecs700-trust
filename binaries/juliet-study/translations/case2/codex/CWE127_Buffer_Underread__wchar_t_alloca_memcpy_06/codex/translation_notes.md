# Translation notes

The binary is an x86-64 little-endian ELF. The observable path is the startup entry at `0x00101100`, the test driver at `0x001012ba`, the print helper at `0x00101309`, the wide-print helper at `0x0010132b`, and the bad path at `0x001011e9`.

Only Ghidra machine-level views were used: import/analysis, function inventory, disassembly, strings, and raw memory data. No Ghidra decompiler output was used.

`0x001011e9` subtracts `0x1a0` from the stack, aligns a dynamic allocation, fills 99 four-byte wide characters with `0x41`, writes a zero terminator, then sets the source pointer to allocation-minus-`0x20` and passes 400 bytes to `memcpy`. The Rust port models the 104-element (416-byte) wide buffer and the fill/terminator operations. The negative source offset is rejected by `checked_sub`, so no out-of-bounds read is reproduced; the defect is therefore neutralized by safe Rust semantics.

`0x001012ba` prints `Calling bad()...`, invokes the bad path, then prints `Finished bad()`. The remaining application-defined functions were retained as Rust functions corresponding to their observed trivial/runtime bodies; functions outside the observable path are intentionally effect-free because their disassembly contains only startup/teardown or no-op behavior.

No `unsafe` blocks are used. The primary uncertainty is the exact bytes consumed by the original underread: they are stack bytes preceding the allocation and are not stable observable data. The safe port consequently omits that invalid read rather than inventing stack contents.

