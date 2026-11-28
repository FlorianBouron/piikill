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
    after_help = "Examples:\n  piikill scrub < data.txt\n  piikill exec -- git log -p\n  piikill restore < scrubbed.txt\n  piikill init -g\n  piikill rewrite git log -p"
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
    /// Patch agent configurations to intercept and scrub commands.
    Init {
        /// Patch global agent configs (~/.claude, ~/.codex, ...) instead of
        /// project-scoped ones.
        #[arg(short = 'g', long)]
        global: bool,
        /// Also patch Codex CLI.
        #[arg(long)]
        codex: bool,
        /// Also install the OpenCode plugin.
        #[arg(long)]
        opencode: bool,
        /// Additional agents to patch (repeatable).
        #[arg(long, value_enum, value_name = "AGENT")]
        agent: Vec<crate::agents::AgentKind>,
        /// Patch every supported agent.
        #[arg(long)]
        all: bool,
        /// Show the hook status across all supported agents.
        #[arg(long)]
        show: bool,
        /// Remove what a previous `init` installed.
        #[arg(long)]
        uninstall: bool,
    },
    /// Rewrite a shell command into its scrubbed `piikill exec -- ...` form.
    ///
    /// With arguments, prints the rewritten command. With no arguments, reads
    /// a Claude Code `PreToolUse` hook payload from stdin and emits the hook
    /// response with `updatedInput.command` rewritten (fail-open on anything
    /// unexpected).
    Rewrite {
        /// Command arguments; pass one quoted argument for raw shell syntax.
        #[arg(
            trailing_var_arg = true,
            value_name = "COMMAND [ARGS...]",
            allow_hyphen_values = true
        )]
        command: Vec<String>,
    },
}
