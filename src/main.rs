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

    if std::env::args_os().len() <= 1 {
        printing::banner();
    }

    cmd::execute();
}
