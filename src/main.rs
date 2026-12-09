use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

pub mod cmd;
pub mod config;
pub mod crack;
pub mod jwe_attacks;
pub mod jwt;
pub mod output;
pub mod payload;
pub mod printing;
pub mod utils;

fn main() {
    if let Err(e) = printing::setup_logger() {
        eprintln!("Logger initialization error: {e}");
    }

    let args: Vec<_> = std::env::args_os().collect();
    let show_banner = args.len() <= 1
        || args.iter().any(|a| a == "-h" || a == "--help")
        || args.get(1).is_some_and(|a| a == "help");
    if show_banner {
        printing::banner();
    }

    cmd::execute();
}
