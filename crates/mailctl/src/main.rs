#![forbid(unsafe_code)]

//! Binary entry point for `mailctl`.

use std::io;
use std::process::ExitCode;

use clap::Parser;
use mailctl::{Cli, run_cli};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut stdout = io::stdout().lock();
    match run_cli(cli, &mut stdout).await {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}
