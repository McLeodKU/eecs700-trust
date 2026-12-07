Translation approach and behavior: the recovered application path was translated to a Rust 2021 binary. It prints `Calling bad()...`, ten `A` characters, and `Finished bad()`, then exits 0. Startup/finalization and helper functions are represented; libc-only wrappers are modeled with Rust equivalents or no-op stubs where they are not on the observed path.

Function correspondence: each non-thunk application-defined Ghidra function is represented by a Rust function with the same hexadecimal suffix; `_DT_INIT`, `_FINI_0`, and `_DT_FINI` are represented as `dt_init`/`fini_0`/`dt_fini`-style Rust identifiers where required by Rust naming rules. `FUN_001012cf` is called from `main`.

Original defect and safety: `FUN_001011d9` copies `strlen("AAAAAAAAAA") + 1` bytes into a 37-byte destination, so the observed copy is within bounds despite the source pattern being the Juliet bad variant. Rust uses a 37-byte array and bounds-checked indexing; no `unsafe` blocks are present. The defect is therefore neutralized by safe Rust semantics for this observed input.

Assumptions and differences: the decompiler's libc time/seeding call has no observable effect on this path and is omitted. The binary's ABI wrappers and wide-character/hex parsing helpers are represented sufficiently for the application-defined function inventory but are not used by `main`. No external dependencies are used.
