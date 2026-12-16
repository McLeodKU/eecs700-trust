use std::io::{self, Write};

fn fun_001011f9(flag: bool) {
    let allocation = if flag { Some(Box::new([0u8; 100])) } else { None };
    drop(allocation);
    // The binary frees the same malloc result a second time when the flag is nonzero.
    // Option ownership makes the second release a no-op in safe Rust.
}

fn fun_001012a6(message: &str) { if !message.is_empty() { println!("{message}"); } }
fn fun_00101257(_argc: i32, _argv: *const *const u8) -> i32 {
    let _ = io::stdout().flush();
    fun_001012a6("Calling bad()...");
    fun_001011f9(false);
    fun_001012a6("Finished bad()");
    0
}

#[allow(dead_code)] fn dt_init() {}
#[allow(dead_code)] fn fun_00101020() {}
#[allow(dead_code)] fn entry_shim() {}
#[allow(dead_code)] fn fun_00101140() {}
#[allow(dead_code)] fn fun_00101170() {}
#[allow(dead_code)] fn fini_0() {}
#[allow(dead_code)] fn fun_001012c8() {}
#[allow(dead_code)] fn fun_001012f9() {}
#[allow(dead_code)] fn fun_00101320() {}
#[allow(dead_code)] fn fun_0010134b() {}
#[allow(dead_code)] fn fun_00101382() {}
#[allow(dead_code)] fn fun_001013ac() {}
#[allow(dead_code)] fn fun_001013d6() {}
#[allow(dead_code)] fn fun_00101400() {}
#[allow(dead_code)] fn fun_0010142a() {}
#[allow(dead_code)] fn fun_00101460() {}
#[allow(dead_code)] fn fun_00101487() {}
#[allow(dead_code)] fn fun_001014b1() {}
#[allow(dead_code)] fn fun_001014de() {}
#[allow(dead_code)] fn fun_00101510() {}
#[allow(dead_code)] fn fun_00101572() {}
#[allow(dead_code)] fn fun_00101652() {}
#[allow(dead_code)] fn fun_0010170d() {}
#[allow(dead_code)] fn fun_00101718() {}
#[allow(dead_code)] fn fun_00101723() {}
#[allow(dead_code)] fn fun_00101741() {}
#[allow(dead_code)] fn fun_00101748() {}
#[allow(dead_code)] fn fun_0010174f() {}
#[allow(dead_code)] fn fun_00101756() {}
#[allow(dead_code)] fn fun_0010175d() {}
#[allow(dead_code)] fn fun_00101764() {}
#[allow(dead_code)] fn fun_0010176b() {}
#[allow(dead_code)] fn fun_00101772() {}
#[allow(dead_code)] fn fun_00101779() {}
#[allow(dead_code)] fn fun_00101780() {}
#[allow(dead_code)] fn fun_00101787() {}
#[allow(dead_code)] fn fun_0010178e() {}
#[allow(dead_code)] fn fun_00101795() {}
#[allow(dead_code)] fn fun_0010179c() {}
#[allow(dead_code)] fn fun_001017a3() {}
#[allow(dead_code)] fn fun_001017aa() {}
#[allow(dead_code)] fn fun_001017b1() {}
#[allow(dead_code)] fn fun_001017b8() {}
#[allow(dead_code)] fn dt_fini() {}
fn main() { std::process::exit(fun_00101257(0, std::ptr::null())); }

