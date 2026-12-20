mod cli;
#[cfg(feature = "gui")]
mod gui;

#[cfg(not(feature = "gui"))]
use clap::CommandFactory;
use clap::Parser;
use cli::{Cli, Commands};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = Cli::parse();

    match args.command {
        None => launch_gui_or_help(None),
        Some(Commands::Gui { file }) => launch_gui_or_help(file),
        Some(cmd) => match cli::run_command(cmd) {
            Ok(code) => ExitCode::from(code as u8),
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(feature = "gui")]
fn launch_gui_or_help(initial_file: Option<PathBuf>) -> ExitCode {
    let has_display = std::env::var_os("DISPLAY")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
        || std::env::var_os("WAYLAND_DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false);

    if !has_display {
        eprintln!(
            "No graphical display detected (DISPLAY/WAYLAND_DISPLAY unset).\n\
             Run `ios-app-signer --help` for CLI usage."
        );
        return ExitCode::FAILURE;
    }

    gui::run(initial_file)
}

#[cfg(not(feature = "gui"))]
fn launch_gui_or_help(_initial_file: Option<PathBuf>) -> ExitCode {
    let mut cmd = Cli::command();
    let _ = cmd.print_help();
    println!();
    ExitCode::SUCCESS
}
