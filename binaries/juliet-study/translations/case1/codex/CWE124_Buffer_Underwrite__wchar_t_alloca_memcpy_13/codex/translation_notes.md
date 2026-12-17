Translation approach: the Rust crate models all 47 application-defined Ghidra functions and calls the recovered program entry logic from `main`. Runtime helpers are represented with standard-library equivalents and no external dependencies.

Function correspondence: Ghidra names map to lower-case Rust identifiers (`FUN_001012c1` to `fun_001012c1`, `_DT_INIT` to `_dt_init`, and so on). The recovered `entry` startup shim is represented but is not used because Rust supplies process startup.

The defect is in `FUN_001011e9`: `local_10 = local_18 + -8` followed by a 400-byte `memcpy` writes before the `awStack_340` allocation. Rust uses `checked_sub(8)` on the buffer index; it panics before any out-of-bounds write, so safe Rust neutralizes the underwrite through a bounds check. No `unsafe` blocks are present.

The decompiler shows `wchar_t` and libc wide I/O; the port uses `u32` for recovered wide elements and omits libc locale formatting details. Several compiler/runtime helper functions are no-op stubs because their decompiled bodies are empty or startup-only. The binary's exact undefined behavior cannot be reproduced in safe Rust.
