# Translation notes

The binary is a stripped x86-64 little-endian ELF analyzed by Ghidra. The Rust crate recreates the analyzed entry path: print “Calling bad()...”, allocate 100 i64 values initialized to 5, release the allocation, print the recovered first value, then print “Finished bad()”.

Application-defined functions are represented with the recovered Ghidra names. The startup/termination and no-op compiler scaffolding functions are retained as Rust stubs. The primary path is entry -> FUN_0010128a -> FUN_001011f9 -> FUN_001013df.

The original defect is a use-after-free in FUN_001011f9: the native code calls free(local_10) and then evaluates *local_10. Safe Rust cannot dereference a released Vec; the translation reads the first element before dropping the vector and passes that value to the recovered print helper. No unsafe blocks are used, so the defect is neutralized by Rust ownership semantics, with a possible output difference from the native allocator's post-free contents.

The decompiled input helpers and formatting wrappers are retained with safe slice/reference types. Their exact libc locale and wide-character behavior is not reproduced because those paths are not reached by the recovered main path. Native time/srand setup and the global guard are omitted from observable Rust behavior because the analyzed path has a constant enabled guard and the random seed is not used by the path.

