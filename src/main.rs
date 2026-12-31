mod clone;
mod report;
mod rules;
mod scanner;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "agent-guard",
    version,
    about = "Fast security scanner for malicious AI coding agent configs, poisoned rules, prompt injections, and dangerous MCP/IDE hooks",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Directory or file path to scan (shortcut for `agent-guard scan [PATH]`)
    path: Option<PathBuf>,

    /// Output findings as structured JSON (for CI/CD integration)
    #[arg(long, global = true)]
    json: bool,

    /// Exit with code 1 on MEDIUM severity findings and above (default: HIGH and CRITICAL only)
    #[arg(long, global = true)]
    strict: bool,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a local directory or file for AI coding agent threats
    Scan {
        /// Directory or file path to scan
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Safely clone a Git repository into quarantine, scan it, and block if threats are found
    Clone {
        /// Git repository URL or local path to clone
        repo_url: String,

        /// Destination directory (defaults to repository name)
        target_dir: Option<PathBuf>,

        /// Move repository to destination even if HIGH or CRITICAL threats are detected
        #[arg(long)]
        force: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Scan { path }) => run_scan(&path, cli.json, cli.strict),
        Some(Commands::Clone {
            repo_url,
            target_dir,
            force,
        }) => clone::run_clone(&repo_url, target_dir, force, cli.json, cli.strict),
        None => {
            let path = cli.path.unwrap_or_else(|| PathBuf::from("."));
            run_scan(&path, cli.json, cli.strict)
        }
    }
}

fn run_scan(path: &PathBuf, json: bool, strict: bool) -> ExitCode {
    let scan_report = match scanner::scan_path(path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("agent-guard error: {err}");
            return ExitCode::from(2);
        }
    };

    if json {
        if let Err(err) = report::print_json(&scan_report) {
            eprintln!("agent-guard JSON serialization error: {err}");
            return ExitCode::from(2);
        }
    } else {
        report::print_human(&scan_report);
    }

    let should_fail = if strict {
        scan_report.summary.critical + scan_report.summary.high + scan_report.summary.medium > 0
    } else {
        scan_report.summary.critical + scan_report.summary.high > 0
    };

    if should_fail {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
