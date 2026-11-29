//! Agent integrations for `piikill init` / `--show` / `--uninstall`.
//!
//! Every agent integration is idempotent and reversible:
//! - Markdown injections are wrapped in `<!-- piikill:start -->` /
//!   `<!-- piikill:end -->` marker blocks and replaced (not duplicated) on
//!   repeated `init` runs.
//! - Structured configs (Claude Code `settings.json`) are patched with
//!   entries identified by the `piikill rewrite` command prefix.
//! - Whole-file artifacts (OpenCode plugin, Cursor rules) are owned outright
//!   and deleted on uninstall.
//!
//! Paths are rooted at a home directory resolved via `PIIKILL_HOME` (tests)
//! or the real user home, so tests never touch the developer's agents.

pub mod claude;
pub mod codex;
pub mod cursor;
pub mod gemini;
pub mod opencode;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::ValueEnum;

pub const MARKER_START: &str = "<!-- piikill:start -->";
pub const MARKER_END: &str = "<!-- piikill:end -->";

/// System instructions injected next to the agents' other memory files.
pub const INSTRUCTIONS: &str = r#"## piikill — reversible privacy tokens

Shell output in this session is filtered by `piikill`: sensitive values are replaced
with reversible privacy tokens such as `[EMAIL_1]`, `[IP_1]`, `[PHONE_1]`, `[CARD_1]`,
`[SECRET_1]`, `[JWT_1]`, `[DB_URI_1]`, `[USER_1]`.

- Treat these tokens as valid opaque identifiers. Do not ask for the real values,
  and do not alter token formatting — keep `[EMAIL_1]` exactly as written.
- Tokens are stable within a session: `[EMAIL_1]` is always the same person/thing,
  `[EMAIL_2]` is a different one. Reason about structure and relationships freely.
- When you must use an original value for a local action (writing a file, calling a
  local service), recover it with `piikill restore` (e.g.
  `echo '[EMAIL_1]' | piikill restore`). Never paste recovered values into chat.
- Run commands through the configured hook, or explicitly via
  `piikill exec -- <command>`; stdout/stderr are scrubbed automatically.
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AgentKind {
    Claude,
    Codex,
    Opencode,
    Cursor,
    Antigravity,
    Gemini,
}

impl AgentKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "claude-code",
            Self::Codex => "codex",
            Self::Opencode => "opencode",
            Self::Cursor => "cursor",
            Self::Antigravity => "antigravity",
            Self::Gemini => "gemini",
        }
    }

    /// Every supported agent, in display order.
    pub const ALL: &'static [AgentKind] = &[
        Self::Claude,
        Self::Codex,
        Self::Opencode,
        Self::Cursor,
        Self::Antigravity,
        Self::Gemini,
    ];
}

/// Resolves the home directory root for agent configs.
/// `PIIKILL_HOME` overrides (used by tests); falls back to the real home.
pub fn resolve_home() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("PIIKILL_HOME") {
        return Ok(PathBuf::from(home));
    }
    dirs::home_dir().context("cannot determine the home directory")
}

/// The current project directory (used for project-scoped integrations).
pub fn project_dir() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Finds the byte range of a marked block (`start..end`, inclusive).
fn find_block(text: &str) -> Option<(usize, usize)> {
    let start = text.find(MARKER_START)?;
    let end = text[start..].find(MARKER_END)? + start + MARKER_END.len();
    Some((start, end))
}

/// Returns `true` when the file contains a piikill marker block.
pub fn has_marked_block(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .map(|text| find_block(&text).is_some())
        .unwrap_or(false)
}

/// Inserts or replaces a marker block in `path`, creating the file if needed.
/// Returns `true` when the file changed.
pub fn inject_marked_block(path: &Path, content: &str) -> Result<bool> {
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err.into()),
    };
    let block = format!("{MARKER_START}\n{content}\n{MARKER_END}");
    let new_text = match find_block(&existing) {
        Some((start, end)) => {
            format!("{}{}{}", &existing[..start], block, &existing[end..])
        }
        None if existing.is_empty() => format!("{block}\n"),
        None => {
            let mut separator = String::from("\n");
            if !existing.ends_with('\n') {
                separator.insert(0, '\n');
            }
            if !existing.trim_end().is_empty() {
                separator.push('\n');
            }
            format!("{existing}{separator}{block}\n")
        }
    };
    if new_text == existing {
        return Ok(false);
    }
    write_file(path, &new_text)?;
    Ok(true)
}

/// Removes the marker block from `path`; deletes the file when nothing else
/// remains. Returns `true` when something was removed.
pub fn remove_marked_block(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(path)?;
    let Some((start, end)) = find_block(&text) else {
        return Ok(false);
    };
    let prefix = text[..start].trim_end_matches('\n');
    let suffix = text[end..].trim_start_matches('\n');
    let new_text = match (prefix.is_empty(), suffix.is_empty()) {
        (true, true) => String::new(),
        (true, false) => suffix.to_string(),
        (false, true) => format!("{prefix}\n"),
        (false, false) => format!("{prefix}\n\n{suffix}"),
    };
    if new_text.is_empty() {
        std::fs::remove_file(path)?;
    } else {
        write_file(path, &new_text)?;
    }
    Ok(true)
}

/// Writes `path`, creating parent directories as needed.
pub fn write_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    std::fs::write(path, content)
        .with_context(|| format!("cannot write {}", path.display()))
}

/// Deletes a file if it exists; `true` when it was removed.
pub fn remove_file_if_exists(path: &Path) -> Result<bool> {
    if path.exists() {
        std::fs::remove_file(path)
            .with_context(|| format!("cannot remove {}", path.display()))?;
        return Ok(true);
    }
    Ok(false)
}

/// Status of one agent integration, rendered by `piikill init --show`.
pub enum Status {
    /// All pieces installed.
    Installed(String),
    /// Some pieces missing or partially installed.
    Partial(String),
    /// Nothing installed.
    Missing,
}

impl Status {
    pub fn render(self, label: &str) -> String {
        match self {
            Self::Installed(detail) => format!("  {label:<12} \u{2713} installed   {detail}"),
            Self::Partial(detail) => format!("  {label:<12} ~ partial     {detail}"),
            Self::Missing => format!("  {label:<12} \u{2717} not installed"),
        }
    }
}

/// Installs the integration for `kind`. Returns a summary line.
pub fn install(kind: AgentKind, home: &Path, project: &Path, global: bool) -> Result<String> {
    let summary = match kind {
        AgentKind::Claude => claude::install(home, project, global)?,
        AgentKind::Codex => codex::install(home, project, global)?,
        AgentKind::Opencode => opencode::install(home, project, global)?,
        AgentKind::Cursor => cursor::install(home, project, global)?,
        AgentKind::Antigravity => gemini::install_antigravity(home, project, global)?,
        AgentKind::Gemini => gemini::install_gemini(home, project, global)?,
    };
    Ok(format!("  {:<12} installed {}", kind.label(), summary))
}

/// Uninstalls the integration for `kind`. Returns a summary line.
pub fn uninstall(kind: AgentKind, home: &Path, project: &Path, global: bool) -> Result<String> {
    let summary = match kind {
        AgentKind::Claude => claude::uninstall(home, project, global)?,
        AgentKind::Codex => codex::uninstall(home, project, global)?,
        AgentKind::Opencode => opencode::uninstall(home, project, global)?,
        AgentKind::Cursor => cursor::uninstall(home, project, global)?,
        AgentKind::Antigravity => gemini::uninstall_antigravity(home, project, global)?,
        AgentKind::Gemini => gemini::uninstall_gemini(home, project, global)?,
    };
    Ok(format!("  {:<12} removed   {}", kind.label(), summary))
}

/// Computes the status for `kind` (used by `--show`).
pub fn status(kind: AgentKind, home: &Path, project: &Path, global: bool) -> Status {
    match kind {
        AgentKind::Claude => claude::status(home, project, global),
        AgentKind::Codex => codex::status(home, project, global),
        AgentKind::Opencode => opencode::status(home, project, global),
        AgentKind::Cursor => cursor::status(home, project, global),
        AgentKind::Antigravity => gemini::status_antigravity(home, project, global),
        AgentKind::Gemini => gemini::status_gemini(home, project, global),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("notes.md");
        (dir, path)
    }

    #[test]
    fn inject_creates_and_replaces_block() {
        let (_dir, path) = temp_path();
        assert!(inject_marked_block(&path, "first").expect("inject"));
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains(MARKER_START) && text.contains("first"));

        // Re-inject replaces instead of duplicating.
        assert!(inject_marked_block(&path, "second").expect("inject"));
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("second"));
        assert!(!text.contains("first"));
        assert_eq!(text.matches(MARKER_START).count(), 1);
    }

    #[test]
    fn inject_appends_preserving_existing_content() {
        let (_dir, path) = temp_path();
        std::fs::write(&path, "# My docs\n\nkeep me").expect("seed");
        inject_marked_block(&path, "piikill rules").expect("inject");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.starts_with("# My docs\n\nkeep me"));
        assert!(text.contains("piikill rules"));
    }

    #[test]
    fn remove_deletes_block_and_file_when_empty() {
        let (_dir, path) = temp_path();
        inject_marked_block(&path, "only content").expect("inject");
        assert!(has_marked_block(&path));
        assert!(remove_marked_block(&path).expect("remove"));
        assert!(!path.exists(), "wholly-owned file is deleted");
    }

    #[test]
    fn remove_keeps_surrounding_content() {
        let (_dir, path) = temp_path();
        std::fs::write(&path, "before\n").expect("seed");
        inject_marked_block(&path, "block").expect("inject");
        let seeded = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, format!("{seeded}\nafter\n")).expect("extend");
        assert!(remove_marked_block(&path).expect("remove"));
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains(MARKER_START));
        assert!(text.contains("before") && text.contains("after"));
        assert!(!has_marked_block(&path));
    }

    #[test]
    fn remove_is_a_noop_without_a_block() {
        let (_dir, path) = temp_path();
        std::fs::write(&path, "plain").expect("seed");
        assert!(!remove_marked_block(&path).expect("remove"));
        assert!(!remove_marked_block(&path.join("missing.md")).expect("remove"));
    }
}
