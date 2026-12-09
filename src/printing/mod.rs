pub mod theme;
pub mod version;

use colored::Colorize;
use log::{Level, LevelFilter, Metadata, Record};
use std::io::Write;

pub use version::VERSION;

pub struct PrettyLogger;

impl log::Log for PrettyLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Info
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            let timestamp = chrono::Local::now().format("%H:%M:%S");
            let glyph = match record.level() {
                Level::Error => theme::G_ERR.red(),
                Level::Warn => theme::G_WARN.yellow(),
                Level::Info => theme::G_INFO.cyan(),
                Level::Debug => theme::G_DEBUG.dimmed(),
                Level::Trace => theme::G_TRACE.dimmed(),
            };

            let message = match record.level() {
                Level::Error => record.args().to_string().red(),
                Level::Warn => record.args().to_string().yellow(),
                Level::Debug => record.args().to_string().dimmed(),
                Level::Info | Level::Trace => record.args().to_string().normal(),
            };

            let _ = writeln!(
                std::io::stderr(),
                "{}  {} {}",
                timestamp.to_string().dimmed(),
                glyph,
                message
            );
        }
    }

    fn flush(&self) {}
}

pub fn setup_logger() -> Result<(), log::SetLoggerError> {
    log::set_logger(&PrettyLogger).map(|()| log::set_max_level(LevelFilter::Info))
}

pub fn banner() {
    const JWT: [&str; 3] = [
        "    █ █  █  █ ████",
        "    █  █ █ █   ██",
        "   ██  ██ █    ██",
    ];
    const HACK: [&str; 3] = [
        "  █ █   █   █   ███",
        "  █ █  ███  █   ██",
        "  █ █ █   █  ██ █ █",
    ];
    const ART_COL: usize = 20;

    let meta = [
        "JSON Web Token Hack Toolkit".dimmed().to_string(),
        format!(
            "{}  {}  {}",
            VERSION.green().bold(),
            "·".dimmed(),
            "@hahwul".red().bold()
        ),
        "https://github.com/hahwul/jwt-hack".dimmed().to_string(),
    ];

    eprintln!();
    for (art, info) in JWT.iter().zip(meta.iter()) {
        // Pad the plain text before applying ANSI colors to keep the metadata aligned.
        let padded = format!("{art:<ART_COL$}");
        eprintln!("{}   {}", padded.red().bold(), info);
    }
    eprintln!();
    for row in HACK {
        eprintln!("{}", row.red().bold());
    }
    eprintln!();
}
