//! `piikill` — scrub and reversibly pseudonymize PII and secrets before they
//! reach LLMs. Phase 1: `scrub`, `exec`, `restore`, `stats`, `purge`.

mod agents;
mod cli;
mod config;
mod detector;
mod paths;
mod rewrite;
mod vault;

use std::io::{BufRead, IsTerminal, Read, Write};
use std::process::{Command as ChildCommand, Stdio};

use anyhow::{Context, Result, bail};
use clap::Parser;

use crate::agents::AgentKind;
use crate::cli::{Cli, Command, Mode};
use crate::config::{Config, GeneralMode};
use crate::detector::{LineScrubber, Scrubber};
use crate::vault::{Vault, restore_text};

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("piikill: {err:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Scrub { file, mode, dry_run } => run_scrub(file, mode, dry_run),
        Command::Exec { command } => run_exec(command),
        Command::Restore { file } => run_restore(file),
        Command::Stats { history, json } => run_stats(history, json),
        Command::Purge { expired } => run_purge(expired),
        Command::Init {
            global,
            codex,
            opencode,
            agent,
            all,
            show,
            uninstall,
        } => run_init(InitArgs {
            global,
            codex,
            opencode,
            agent,
            all,
            show,
            uninstall,
        }),
        Command::Rewrite { command } => run_rewrite(command),
    }
}

/// Agent selection for `init`.
struct InitArgs {
    global: bool,
    codex: bool,
    opencode: bool,
    agent: Vec<AgentKind>,
    all: bool,
    show: bool,
    uninstall: bool,
}

impl InitArgs {
    fn selected(&self) -> Vec<AgentKind> {
        if self.all {
            return AgentKind::ALL.to_vec();
        }
        let mut kinds = vec![AgentKind::Claude];
        if self.codex {
            kinds.push(AgentKind::Codex);
        }
        if self.opencode {
            kinds.push(AgentKind::Opencode);
        }
        for kind in &self.agent {
            if !kinds.contains(kind) {
                kinds.push(*kind);
            }
        }
        kinds
    }
}

fn run_init(args: InitArgs) -> Result<()> {
    let home = agents::resolve_home()?;
    let project = agents::project_dir();
    let scope = args.global;

    if args.show {
        println!("piikill agent integrations ({} scope):", if scope { "global" } else { "project" });
        for kind in AgentKind::ALL {
            let status = agents::status(*kind, &home, &project, scope);
            println!("{}", status.render(kind.label()));
        }
        return Ok(());
    }

    let action = if args.uninstall { "uninstall" } else { "install" };
    let mut touched = false;
    for kind in args.selected() {
        let summary = if args.uninstall {
            agents::uninstall(kind, &home, &project, scope)?
        } else {
            agents::install(kind, &home, &project, scope)?
        };
        touched = true;
        println!("{action} {summary}");
    }
    if !touched {
        bail!("init: no agents selected");
    }
    if !args.uninstall {
        println!(
            "\npiikill is wired up. Restart your agent session so it picks up the new \
             configuration, then run `piikill init --show` to verify."
        );
    }
    Ok(())
}

fn run_rewrite(args: Vec<String>) -> Result<()> {
    let config = load_config()?;
    if !args.is_empty() {
        // Argv mode: print the (possibly rewritten) command for the caller.
        let raw = if args.len() == 1 {
            args[0].clone()
        } else {
            args.iter()
                .map(|arg| rewrite::shell_quote(arg))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let rewritten = match rewrite::decide_argv(&args, &config) {
            rewrite::Decision::Wrap(command) => command,
            rewrite::Decision::Keep => raw,
        };
        println!("{rewritten}");
        return Ok(());
    }
    // Hook mode: read a PreToolUse payload from stdin; fail open on anything
    // unexpected so a malformed payload never blocks the agent.
    if std::io::stdin().is_terminal() {
        bail!(
            "rewrite: pass a command as arguments (e.g. `piikill rewrite git log -p`), \
             or pipe a PreToolUse hook payload to stdin"
        );
    }
    let mut payload = String::new();
    std::io::stdin()
        .read_to_string(&mut payload)
        .context("failed to read hook payload from stdin")?;
    let payload = payload.trim();
    if payload.is_empty() {
        return Ok(());
    }
    let parsed: serde_json::Value = match serde_json::from_str(payload) {
        Ok(value) => value,
        Err(_) => return Ok(()),
    };
    if let Some(response) = rewrite::rewrite_hook_payload(&parsed, &config) {
        println!("{response}");
    }
    Ok(())
}

fn load_config() -> Result<Config> {
    Config::load().context("failed to load the configuration")
}

fn open_vault() -> Result<Vault> {
    let ttl = load_config()?.general.vault_ttl_hours;
    Vault::open_default(ttl).with_context(|| "failed to open the local vault")
}

fn read_input(file: Option<&String>) -> Result<String> {
    match file {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {path}")),
        None => {
            use std::io::Read;
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .context("failed to read stdin (binary input is not supported)")?;
            Ok(buf)
        }
    }
}

fn mode_from_cli(mode: Option<Mode>) -> Option<GeneralMode> {
    mode.map(|m| match m {
        Mode::Pseudonymize => GeneralMode::Pseudonymize,
        Mode::Redact => GeneralMode::Redact,
        Mode::Hash => GeneralMode::Hash,
    })
}

fn print_output(text: &str) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|_| stdout.flush())
        .context("failed to write output")
}

fn run_scrub(file: Option<String>, mode: Option<Mode>, dry_run: bool) -> Result<()> {
    let input = read_input(file.as_ref())?;
    let vault = if dry_run { None } else { Some(open_vault()?) };
    let scrubber = Scrubber::new(load_config()?, vault, mode_from_cli(mode), dry_run)?;
    let output = scrubber.scrub_text(&input)?;
    print_output(&output)?;
    if let Some(vault) = scrubber.vault() {
        let source = if file.is_some() { "file" } else { "stdin" };
        let summary = format!("{} entities masked ({source})", scrubber.masked_count());
        vault.record_event("scrub", &summary)?;
    }
    Ok(())
}

/// Splits raw child output into `(line body, line ending)`, preserving the
/// original ending so `exec` output keeps CRLFs and unterminated last lines.
fn split_line_ending(buf: &[u8]) -> (String, String) {
    let (body_end, ending): (usize, &str) = match buf.last() {
        Some(b'\n') => {
            if buf.len() >= 2 && buf[buf.len() - 2] == b'\r' {
                (buf.len() - 2, "\r\n")
            } else {
                (buf.len() - 1, "\n")
            }
        }
        _ => (buf.len(), ""),
    };
    (
        String::from_utf8_lossy(&buf[..body_end]).into_owned(),
        ending.to_string(),
    )
}

fn run_exec(command: Vec<String>) -> Result<()> {
    if command.is_empty() {
        bail!("exec requires a command after `--`");
    }
    let vault = open_vault()?;
    let scrubber = Scrubber::new(load_config()?, Some(vault), None, false)?;
    let mut child = ChildCommand::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {}", command[0]))?;

    let stdout = child
        .stdout
        .take()
        .context("child stdout unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("child stderr unavailable")?;

    enum Msg {
        Line { is_stderr: bool, body: String, ending: String },
        ReadError { is_stderr: bool, message: String },
        Done,
    }
    let (tx, rx) = std::sync::mpsc::channel::<Msg>();
    let spawn_reader = |reader: Box<dyn BufRead + Send>, is_stderr: bool| {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut reader = reader;
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {
                        // Lossy conversion keeps the stream flowing when the
                        // child emits non-UTF-8 bytes; read errors must not
                        // masquerade as EOF.
                        let (body, ending) = split_line_ending(&buf);
                        if tx.send(Msg::Line { is_stderr, body, ending }).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Msg::ReadError {
                            is_stderr,
                            message: err.to_string(),
                        });
                        break;
                    }
                }
            }
            let _ = tx.send(Msg::Done);
        })
    };
    spawn_reader(Box::new(std::io::BufReader::new(stdout)), false);
    spawn_reader(Box::new(std::io::BufReader::new(stderr)), true);
    drop(tx);

    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    let mut stdout_scrubber = LineScrubber::new(&scrubber);
    let mut stderr_scrubber = LineScrubber::new(&scrubber);
    let mut done = 0usize;
    let mut had_read_error = false;
    for msg in rx.iter() {
        match msg {
            Msg::Line { is_stderr, body, ending } => {
                let line_scrubber = if is_stderr {
                    &mut stderr_scrubber
                } else {
                    &mut stdout_scrubber
                };
                if let Some(text) = line_scrubber.feed(&body)? {
                    let target: &mut dyn Write = if is_stderr { &mut err } else { &mut out };
                    write!(target, "{text}{ending}")?;
                    target.flush()?;
                }
            }
            Msg::ReadError { is_stderr, message } => {
                had_read_error = true;
                eprintln!(
                    "piikill: failed to read child {}: {message}",
                    if is_stderr { "stderr" } else { "stdout" }
                );
            }
            Msg::Done => done += 1,
        }
    }
    if done < 2 {
        bail!("child output readers terminated early");
    }

    // End-of-stream: emit any unterminated PEM block instead of dropping it.
    if let Some(text) = stdout_scrubber.flush()? {
        writeln!(out, "{text}")?;
        out.flush()?;
    }
    if let Some(text) = stderr_scrubber.flush()? {
        writeln!(err, "{text}")?;
        err.flush()?;
    }
    if had_read_error {
        eprintln!("piikill: warning: some child output could not be read");
    }

    let status = child.wait().context("failed to wait for child")?;
    if let (Some(vault), Some(summary_command)) = (
        scrubber.vault(),
        command.first().and_then(|c| {
            std::path::Path::new(c).file_name().map(|f| f.to_string_lossy().into_owned())
        }),
    ) {
        let summary =
            format!("exec: {summary_command}: {} entities masked", scrubber.masked_count());
        vault.record_event("exec", &summary)?;
    }
    if !status.success() {
        // Preserve the child's exit code.
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

fn run_restore(file: Option<String>) -> Result<()> {
    let input = read_input(file.as_ref())?;
    let vault = open_vault()?;
    let output = restore_text(&vault, &input)?;
    print_output(&output)?;
    Ok(())
}

fn run_stats(history: bool, json: bool) -> Result<()> {
    let vault = open_vault()?;
    let sessions = vault.event_count()?;
    let stats = vault.stats()?;
    if json {
        let payload = serde_json::json!({
            "sessions_protected": sessions,
            "entities_masked": stats
                .iter()
                .map(|(kind, count)| serde_json::json!({ "kind": kind, "count": count }))
                .collect::<Vec<_>>(),
        });
        println!("{payload}");
        return Ok(());
    }
    println!("piikill vault");
    println!("  sessions protected: {sessions}");
    if stats.is_empty() {
        println!("  no entities masked yet");
    } else {
        println!("  entities masked by category:");
        for (kind, count) in stats {
            println!("    {kind}: {count}");
        }
    }
    if history {
        println!("  recent sessions:");
        for (ts, kind, summary) in vault.history(20)? {
            let time = chrono::DateTime::from_timestamp_millis(ts)
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| ts.to_string());
            println!("    [{time}] {kind}: {summary}");
        }
    }
    Ok(())
}

fn run_purge(expired: bool) -> Result<()> {
    let vault = open_vault()?;
    let (count, scope) = if expired {
        (vault.purge_expired()?, "expired")
    } else {
        (vault.purge_all()?, "all")
    };
    println!("Purged {count} {scope} mapping(s).");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_mapping_is_complete() {
        assert_eq!(mode_from_cli(Some(Mode::Pseudonymize)), Some(GeneralMode::Pseudonymize));
        assert_eq!(mode_from_cli(Some(Mode::Redact)), Some(GeneralMode::Redact));
        assert_eq!(mode_from_cli(Some(Mode::Hash)), Some(GeneralMode::Hash));
        assert_eq!(mode_from_cli(None), None);
    }
}
