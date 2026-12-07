Translation approach: the application-defined functions were mapped to Rust functions, with the recovered entry path represented by `main` -> `fun_00101288` -> `fun_00101209`. The observable normal-path messages are preserved.

Function correspondence: Ghidra `FUN_00101288` maps to `fun_00101288`; `FUN_00101209` to `fun_00101209`; `FUN_001012d7` to `fun_001012d7`; the remaining helper functions retain their address-derived names (with Rust-compatible spelling). Startup/finalization helpers are represented by `entry`, `dt_init`, `fini_0`, and `dt_fini`.

The original defect is a use-after-free: `FUN_00101209` allocates 100 bytes, fills it, frees it, then passes the freed pointer to `FUN_001012d7`. Safe Rust prevents retaining a dereferenceable reference after `drop`; the port therefore drops the `Vec<u8>` and passes `None`, so the invalid `puts` operation is neutralized rather than reproduced. No `unsafe` blocks are used.

The decompiler exposed several libc-oriented conversion/printing helpers whose unusual wide-character and pointer semantics are not exercised by the recovered entry path. They are represented with safe typed Rust signatures and conservative behavior. The original compiler flags and exact Ghidra build were unavailable.
