#![forbid(unsafe_code)]

fn main() {
    #[cfg(target_os = "linux")]
    if stit_sandbox::vm::is_guest_init(std::env::args_os().next().as_ref()) {
        stit_sandbox::vm::guest_main();
    }
    let code = stit_sandbox::cli::main_from(std::env::args_os().skip(1));
    std::process::exit(code);
}
