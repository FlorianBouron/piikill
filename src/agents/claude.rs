//! Claude Code integration.
//!
//! - `PreToolUse` hook on `Bash` in `settings.json`, running `piikill rewrite`
//!   (which rewrites the tool call to `piikill exec -- <command>` via
//!   `updatedInput`).
//! - `PIIKILL.md` with the privacy-token system instructions.
//! - An `@PIIKILL.md` reference block in `CLAUDE.md`.

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::{Value, json};

use super::{INSTRUCTIONS, Status, inject_marked_block, remove_marked_block, write_file};

pub struct Locations {
    pub settings: PathBuf,
    pub piikill_md: PathBuf,
    pub claude_md: PathBuf,
}

pub fn locations(home: &Path, project: &Path, global: bool) -> Locations {
    if global {
        let base = home.join(".claude");
        Locations {
            settings: base.join("settings.json"),
            piikill_md: base.join("PIIKILL.md"),
            claude_md: base.join("CLAUDE.md"),
        }
    } else {
        Locations {
            settings: project.join(".claude").join("settings.json"),
            piikill_md: project.join("PIIKILL.md"),
            claude_md: project.join("CLAUDE.md"),
        }
    }
}

const HOOK_ENTRY: &str = "piikill rewrite";

/// `true` when the settings file already carries a piikill hook entry.
fn has_piikill_hook(root: &Value) -> bool {
    root.get("hooks")
        .and_then(|hooks| hooks.get("PreToolUse"))
        .and_then(Value::as_array)
        .is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry
                    .get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|hooks| {
                        hooks.iter().any(|hook| {
                            hook.get("command")
                                .and_then(Value::as_str)
                                .is_some_and(|c| c.trim_start().starts_with(HOOK_ENTRY))
                        })
                    })
            })
        })
}

/// Adds the `PreToolUse` hook entry, preserving all existing settings.
/// Returns `true` when the file changed.
pub fn patch_settings(settings_path: &Path) -> Result<bool> {
    let mut root: Value = if settings_path.exists() {
        let raw = std::fs::read_to_string(settings_path)?;
        serde_json::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("invalid {}: {e}", settings_path.display()))?
    } else {
        json!({})
    };
    if has_piikill_hook(&root) {
        return Ok(false);
    }
    let entry = json!({
        "matcher": "Bash",
        "hooks": [ { "type": "command", "command": HOOK_ENTRY } ]
    });
    {
        let obj = root.as_object_mut().ok_or_else(|| {
            anyhow::anyhow!("{} must contain a JSON object", settings_path.display())
        })?;
        let hooks = obj
            .entry("hooks")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("settings `hooks` must be an object"))?;
        let pre_tool_use = hooks
            .entry("PreToolUse")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("settings `hooks.PreToolUse` must be an array"))?;
        pre_tool_use.push(entry);
    }
    write_file(settings_path, &serde_json::to_string_pretty(&root)?)?;
    Ok(true)
}

/// Removes piikill hook entries. Returns `true` when the file changed.
pub fn unpatch_settings(settings_path: &Path) -> Result<bool> {
    if !settings_path.exists() {
        return Ok(false);
    }
    let raw = std::fs::read_to_string(settings_path)?;
    let mut root: Value = serde_json::from_str(&raw)
        .map_err(|e| anyhow::anyhow!("invalid {}: {e}", settings_path.display()))?;
    let Some(obj) = root.as_object_mut() else {
        return Ok(false);
    };
    let Some(hooks) = obj.get_mut("hooks").and_then(Value::as_object_mut) else {
        return Ok(false);
    };
    let Some(pre_tool_use) = hooks.get_mut("PreToolUse").and_then(Value::as_array_mut) else {
        return Ok(false);
    };
    let mut changed = false;
    pre_tool_use.retain_mut(|entry| {
        let Some(hook_list) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = hook_list.len();
        hook_list.retain(|hook| {
            !hook.get("command")
                .and_then(Value::as_str)
                .is_some_and(|c| c.trim_start().starts_with(HOOK_ENTRY))
        });
        let removed = hook_list.len() != before;
        changed |= removed;
        !(removed && hook_list.is_empty())
    });
    if !changed {
        return Ok(false);
    }
    if pre_tool_use.is_empty() {
        hooks.remove("PreToolUse");
    }
    if hooks.is_empty() {
        obj.remove("hooks");
    }
    write_file(settings_path, &serde_json::to_string_pretty(&root)?)?;
    Ok(true)
}

pub fn install(home: &Path, project: &Path, global: bool) -> Result<String> {
    let locs = locations(home, project, global);
    let scope = if global { "global" } else { "project" };
    let mut parts = Vec::new();
    if patch_settings(&locs.settings)? {
        parts.push("PreToolUse hook");
    }
    if inject_marked_block(&locs.piikill_md, INSTRUCTIONS)? {
        parts.push("PIIKILL.md");
    }
    if inject_marked_block(&locs.claude_md, "@PIIKILL.md")? {
        parts.push("CLAUDE.md reference");
    }
    if parts.is_empty() {
        Ok(format!("({scope}, already up to date)"))
    } else {
        Ok(format!("({scope}): {}", parts.join(", ")))
    }
}

pub fn uninstall(home: &Path, project: &Path, global: bool) -> Result<String> {
    let locs = locations(home, project, global);
    let mut parts = Vec::new();
    if unpatch_settings(&locs.settings)? {
        parts.push("hook");
    }
    // Codex shares this instruction file in project scope (and may have its
    // own global copy). Keep it while its AGENTS.md block is still installed.
    let codex_locs = super::codex::locations(home, project, global);
    let codex_still_uses_instructions = locs.piikill_md == codex_locs.piikill_md
        && super::codex::has_instructions(home, project, global);
    if !codex_still_uses_instructions && remove_marked_block(&locs.piikill_md)? {
        parts.push("PIIKILL.md");
    }
    if remove_marked_block(&locs.claude_md)? {
        parts.push("CLAUDE.md reference");
    }
    if parts.is_empty() {
        Ok("(nothing to remove)".to_string())
    } else {
        Ok(parts.join(", "))
    }
}

pub struct ClaudeStatus {
    pub hook: bool,
    pub piikill_md: bool,
    pub claude_md_ref: bool,
}

pub fn inspect(home: &Path, project: &Path, global: bool) -> ClaudeStatus {
    let locs = locations(home, project, global);
    let hook = locs
        .settings
        .exists()
        .then(|| std::fs::read_to_string(&locs.settings).ok())
        .flatten()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .is_some_and(|root| has_piikill_hook(&root));
    ClaudeStatus {
        hook,
        piikill_md: super::has_marked_block(&locs.piikill_md),
        claude_md_ref: super::has_marked_block(&locs.claude_md),
    }
}

pub fn uses_instructions(home: &Path, project: &Path, global: bool) -> bool {
    let status = inspect(home, project, global);
    status.hook || status.claude_md_ref
}

pub fn status(home: &Path, project: &Path, global: bool) -> Status {
    let s = inspect(home, project, global);
    let scope = if global { "global" } else { "project" };
    let count = [s.hook, s.piikill_md, s.claude_md_ref].iter().filter(|b| **b).count();
    match count {
        0 => Status::Missing,
        3 => Status::Installed(format!("({scope}) PreToolUse hook + PIIKILL.md + CLAUDE.md")),
        _ => Status::Partial(format!(
            "({scope}) {}",
            [
                ("hook", s.hook),
                ("PIIKILL.md", s.piikill_md),
                ("CLAUDE.md reference", s.claude_md_ref),
            ]
            .iter()
            .filter(|(_, ok)| *ok)
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
            .join(", ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::remove_file_if_exists;

    fn temp_paths() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&project).expect("project");
        std::fs::create_dir_all(project.join(".claude")).expect(".claude dir");
        let locs = locations(&home, &project, false);
        (dir, home, project, locs.settings, locs.piikill_md)
    }

    #[test]
    fn install_creates_hook_and_files() {
        let (_dir, home, project, settings, piikill_md) = temp_paths();
        install(&home, &project, false).expect("install");
        let raw = std::fs::read_to_string(&settings).expect("settings");
        let parsed: Value = serde_json::from_str(&raw).expect("valid json");
        let entry = &parsed["hooks"]["PreToolUse"][0];
        assert_eq!(entry["matcher"], "Bash");
        assert_eq!(entry["hooks"][0]["command"], HOOK_ENTRY);
        assert!(std::fs::read_to_string(&piikill_md)
            .expect("PIIKILL.md")
            .contains("[EMAIL_1]"));
    }

    #[test]
    fn install_is_idempotent() {
        let (_dir, home, project, settings, _) = temp_paths();
        install(&home, &project, false).expect("install 1");
        install(&home, &project, false).expect("install 2");
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&settings).expect("read"))
                .expect("valid json");
        assert_eq!(parsed["hooks"]["PreToolUse"].as_array().expect("arr").len(), 1);
    }

    #[test]
    fn patch_preserves_existing_settings() {
        let (_dir, _home, _project, settings, _) = temp_paths();
        std::fs::write(
            &settings,
            r#"{"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "echo hi"}]}]}}"#,
        )
        .expect("seed");
        patch_settings(&settings).expect("patch");
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&settings).expect("read"))
                .expect("valid json");
        assert_eq!(parsed["model"], "opus");
        let entries = parsed["hooks"]["PreToolUse"].as_array().expect("arr");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["matcher"], "Write");
        assert_eq!(entries[1]["matcher"], "Bash");
    }

    #[test]
    fn uninstall_removes_only_piikill_entries() {
        let (_dir, home, project, settings, _) = temp_paths();
        std::fs::write(
            &settings,
            r#"{"hooks": {"PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "echo hi"}]}]}}"#,
        )
        .expect("seed");
        install(&home, &project, false).expect("install");
        uninstall(&home, &project, false).expect("uninstall");
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&settings).expect("read"))
                .expect("valid json");
        let entries = parsed["hooks"]["PreToolUse"].as_array().expect("arr");
        assert_eq!(entries.len(), 1, "foreign hooks survive");
        assert_eq!(entries[0]["matcher"], "Write");
        assert!(matches!(
            status(&home, &project, false),
            Status::Missing
        ));
    }

    #[test]
    fn install_reports_already_up_to_date() {
        let (_dir, home, project, _, _) = temp_paths();
        install(&home, &project, false).expect("install");
        let summary = install(&home, &project, false).expect("install again");
        assert!(summary.contains("already up to date"), "{summary}");
    }

    #[test]
    fn remove_file_if_exists_reports() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("x.md");
        assert!(!remove_file_if_exists(&path).expect("remove missing"));
        write_file(&path, "hi").expect("write");
        assert!(remove_file_if_exists(&path).expect("remove present"));
    }
}
