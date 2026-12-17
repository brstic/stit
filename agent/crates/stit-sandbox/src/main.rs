#![forbid(unsafe_code)]

fn main() {
    let code = stit_sandbox::cli::main_from(std::env::args_os().skip(1));
    std::process::exit(code);
}
