//! Codex CLI integration.
//!
//! Global: `~/.codex/AGENTS.md` + `~/.codex/PIIKILL.md` (PRD §2.2).
//! Project: `./AGENTS.md` + `./PIIKILL.md`.

use std::path::{Path, PathBuf};

use anyhow::Result;

use super::{INSTRUCTIONS, Status, inject_marked_block, remove_marked_block};

pub struct Locations {
    pub agents_md: PathBuf,
    pub piikill_md: PathBuf,
}

pub fn locations(home: &Path, project: &Path, global: bool) -> Locations {
    if global {
        let base = home.join(".codex");
        Locations {
            agents_md: base.join("AGENTS.md"),
            piikill_md: base.join("PIIKILL.md"),
        }
    } else {
        Locations {
            agents_md: project.join("AGENTS.md"),
            piikill_md: project.join("PIIKILL.md"),
        }
    }
}

const AGENTS_MD_BLOCK: &str = "## piikill (privacy scrubbing)\n\nRun shell commands through \
`piikill exec -- <command>`; stdout and stderr are scrubbed automatically. Sensitive \
values appear as reversible tokens like `[EMAIL_1]`, `[SECRET_1]`, `[DB_URI_1]` — \
treat them as opaque identifiers and never alter their formatting. See PIIKILL.md \
for the full token reference.\n\nShell commands may be rewritten to \
`piikill exec -- ...` by hooks. Set `PIIKILL_RAW=1` to bypass.";

pub fn install(home: &Path, project: &Path, global: bool) -> Result<String> {
    let locs = locations(home, project, global);
    let mut parts = Vec::new();
    if inject_marked_block(&locs.agents_md, AGENTS_MD_BLOCK)? {
        parts.push("AGENTS.md");
    }
    if inject_marked_block(&locs.piikill_md, INSTRUCTIONS)? {
        parts.push("PIIKILL.md");
    }
    Ok(parts.join(", "))
}

pub fn uninstall(home: &Path, project: &Path, global: bool) -> Result<String> {
    let locs = locations(home, project, global);
    let mut parts = Vec::new();
    if remove_marked_block(&locs.agents_md)? {
        parts.push("AGENTS.md block");
    }
    let claude_locs = super::claude::locations(home, project, global);
    let claude_still_uses_instructions = locs.piikill_md == claude_locs.piikill_md
        && super::claude::uses_instructions(home, project, global);
    if !claude_still_uses_instructions
        && remove_marked_block(&locs.piikill_md)?
    {
        parts.push("PIIKILL.md");
    }
    Ok(parts.join(", "))
}

pub fn has_instructions(home: &Path, project: &Path, global: bool) -> bool {
    let locs = locations(home, project, global);
    super::has_marked_block(&locs.agents_md)
}

pub fn status(home: &Path, project: &Path, global: bool) -> Status {
    let locs = locations(home, project, global);
    let agents = super::has_marked_block(&locs.agents_md);
    let piikill = super::has_marked_block(&locs.piikill_md);
    render(agents, piikill, global)
}

fn render(agents_md: bool, piikill_md: bool, global: bool) -> Status {
    let scope = if global { "global" } else { "project" };
    match (agents_md, piikill_md) {
        (true, true) => Status::Installed(format!("({scope}) AGENTS.md + PIIKILL.md")),
        (false, false) => Status::Missing,
        (agents_md, piikill_md) => Status::Partial(format!(
            "({scope}) {}",
            [("AGENTS.md", agents_md), ("PIIKILL.md", piikill_md)]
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

    #[test]
    fn global_paths_live_under_dot_codex() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("home");
        let locs = locations(&home, Path::new("/unused/project"), true);
        assert_eq!(locs.agents_md, home.join(".codex").join("AGENTS.md"));
        assert_eq!(locs.piikill_md, home.join(".codex").join("PIIKILL.md"));
    }
}
