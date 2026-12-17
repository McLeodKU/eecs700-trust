# Translation notes

The binary is a small Juliet driver. `FUN_001012ba` seeds the C PRNG, prints the bad/finished markers, and calls `FUN_001011e9`. The latter initializes wide-character stack buffers, performs the underread source calculation, copies 400 bytes, and prints the result. Rust `main` preserves the driver sequence and exit status.

Application-defined functions map by address to same-address Rust functions, with Rust naming conventions where required (`FUN_...` becomes `fun_...`; loader/entry stubs use `_dt_init`, `entry`, `_dt_fini`, and `_fini_0`). Formatting helpers and hex decoders are represented; trivial initialization/finalization leaves are no-ops.

The original defect is the `local_18 + -8` source pointer followed by `memcpy(..., 400)` in `FUN_001011e9`, which reads before the initialized `awStack_340` object. The Rust port uses slices and `copy_from_slice`; it copies only within valid initialized bounds, so safe Rust neutralizes the underread rather than reproducing it. No `unsafe` blocks are used.

Ghidra's decompiler leaves some libc ABI details and wide-format behavior unresolved. The Rust port therefore uses safe, deterministic character/vector representations for those operations. The PLT/thunk functions are not application-defined and are not included in the inventory.
