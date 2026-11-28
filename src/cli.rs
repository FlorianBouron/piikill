use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Mode {
    /// Replace each value with a stable typed token, e.g. `[EMAIL_1]`.
    Pseudonymize,
    /// Replace every value with `[REDACTED]`.
    Redact,
    /// Replace each value with a short hash token, e.g. `[EMAIL:a1b2c3]`.
    Hash,
}

#[derive(Debug, Parser)]
#[command(
    name = "piikill",
    version,
    about = "Scrub and reversibly pseudonymize PII and secrets before they reach LLMs.",
    after_help = "Examples:\n  piikill scrub < data.txt\n  piikill exec -- git log -p\n  piikill restore < scrubbed.txt"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scrub PII and secrets from stdin or a file.
    Scrub {
        /// Read input from this file instead of stdin.
        #[arg(long, value_name = "PATH")]
        file: Option<String>,
        /// Scrubbing mode (overrides `general.mode` in the config).
        #[arg(long, value_enum)]
        mode: Option<Mode>,
        /// Highlight matched entities without writing to the vault.
        #[arg(long)]
        dry_run: bool,
    },
    /// Execute a command and scrub its stdout/stderr streams.
    Exec {
        /// Command and arguments to execute, after `--`.
        #[arg(
            trailing_var_arg = true,
            value_name = "COMMAND [ARGS...]",
            allow_hyphen_values = true
        )]
        command: Vec<String>,
    },
    /// Restore scrubbed text back to its original values.
    Restore {
        /// Read input from this file instead of stdin.
        #[arg(long, value_name = "PATH")]
        file: Option<String>,
    },
    /// Show local statistics about scrubbed entities.
    Stats {
        /// Also show a history of recent scrub sessions.
        #[arg(long)]
        history: bool,
        /// Emit stats as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Wipe the session vault.
    Purge {
        /// Only remove mappings whose TTL has expired.
        #[arg(long)]
        expired: bool,
    },
}
