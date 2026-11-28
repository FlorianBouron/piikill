//! `piikill` — scrub and reversibly pseudonymize PII and secrets before they
//! reach LLMs. Phase 1: `scrub`, `exec`, `restore`, `stats`, `purge`.

mod cli;
mod config;
mod detector;
mod paths;
mod vault;

use std::io::{BufRead, Write};
use std::process::{Command as ChildCommand, Stdio};

use anyhow::{Context, Result, bail};
use clap::Parser;

use crate::cli::{Cli, Command, Mode};
use crate::config::{Config, GeneralMode};
use crate::detector::Scrubber;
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
    }
}

fn open_vault() -> Result<Vault> {
    let ttl = Config::load().general.vault_ttl_hours;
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
    let scrubber = Scrubber::new(Config::load(), vault, mode_from_cli(mode), dry_run)?;
    let output = scrubber.scrub_text(&input)?;
    print_output(&output)?;
    if let Some(vault) = scrubber.vault() {
        let source = if file.is_some() { "file" } else { "stdin" };
        let summary = format!("{} entities masked ({source})", scrubber.masked_count());
        vault.record_event("scrub", &summary)?;
    }
    Ok(())
}

fn run_exec(command: Vec<String>) -> Result<()> {
    if command.is_empty() {
        bail!("exec requires a command after `--`");
    }
    let vault = open_vault()?;
    let scrubber = Scrubber::new(Config::load(), Some(vault), None, false)?;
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
        Line { is_stderr: bool, line: String },
        Done,
    }
    let (tx, rx) = std::sync::mpsc::channel::<Msg>();
    let spawn_reader = |reader: Box<dyn BufRead + Send>, is_stderr: bool| {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut reader = reader;
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        while line.ends_with(['\n', '\r']) {
                            line.pop();
                        }
                        if tx.send(Msg::Line { is_stderr, line: line.clone() }).is_err() {
                            break;
                        }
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
    let mut done = 0usize;
    for msg in rx.iter() {
        match msg {
            Msg::Line { is_stderr, line } => {
                let scrubbed = scrubber.feed_line(&line)?;
                if let Some(text) = scrubbed {
                    let target: &mut dyn Write = if is_stderr { &mut err } else { &mut out };
                    writeln!(target, "{text}")?;
                    target.flush()?;
                }
            }
            Msg::Done => done += 1,
        }
    }
    if done < 2 {
        bail!("child output readers terminated early");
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
