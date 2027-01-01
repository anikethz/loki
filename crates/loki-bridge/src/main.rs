//! `loki-bridge`: what AI clients and browsers talk to. It holds no keys and
//! makes no decisions; it passes requests to the Loki app.

mod app;
mod install;
mod mcp;
mod native;

use std::process::ExitCode;

const USAGE: &str = "usage: loki-bridge mcp | install-browser [--uninstall]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // A relative data directory would mean another one in every process.
    if let Err(error) = loki_core::paths::check_environment() {
        eprintln!("loki-bridge: {error}");
        return ExitCode::FAILURE;
    }
    let result = match args.as_slice() {
        ["mcp"] => mcp::run(),
        ["install-browser"] => install::run(false),
        ["install-browser", "--uninstall"] => install::run(true),
        // Started by a browser. On Windows `--parent-window` follows.
        [origin, ..] if origin.starts_with("chrome-extension://") => {
            if native::is_our_extension(origin) {
                native::run()
            } else {
                Err(anyhow::anyhow!("this extension may not use Loki"))
            }
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("loki-bridge: {e:#}");
            ExitCode::FAILURE
        }
    }
}
