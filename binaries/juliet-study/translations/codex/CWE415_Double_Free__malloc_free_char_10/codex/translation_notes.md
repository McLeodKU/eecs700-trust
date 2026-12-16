Translation approach: the 47 non-thunk, non-external Ghidra functions were represented in a Rust 2021 crate. The executable's observable test path is `main` -> `FUN_00101257` -> `FUN_001011f9`, printing the two status lines around the bad operation.

Function correspondence: Ghidra names are retained for all translated application functions; `entry` is represented by Rust `main`. Startup/termination helpers are retained as no-op or state-update helpers, and the formatting wrappers use Rust printing.

The original defect is a double free in `FUN_001011f9`: a 100-byte allocation is freed, then the same local pointer is freed again when `DAT_00104078 != 0`. Rust uses `Option<Vec<u8>>`; `take()` transfers and drops the allocation once, and the second `take()` is a safe no-op. No `unsafe` blocks are used for the memory operation. The two `static mut` declarations are only used to mirror Ghidra globals and require `unsafe` access; they do not reproduce the invalid free.

The decompiler leaves several helper signatures unresolved and shows startup/runtime stubs. Those are represented with the observed control-flow effects where relevant and otherwise as empty Rust functions. The exact libc formatting, locale behavior, and process-entry ABI are not reproduced; no external crate was required.
