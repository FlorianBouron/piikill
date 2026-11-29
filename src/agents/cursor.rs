//! Cursor integration: a project-scoped or global rules file.
//!
//! Local: `./.cursor/rules/piikill.mdc`; global: `~/.cursor/rules/piikill.mdc`.

use std::path::{Path, PathBuf};

use anyhow::Result;

use super::{
    INSTRUCTIONS, Status, remove_file_if_exists, write_file,
};

pub fn locations(home: &Path, project: &Path, global: bool) -> (PathBuf, PathBuf) {
    let root = if global { home.join(".cursor") } else { project.join(".cursor") };
    (root.join("rules").join("piikill.mdc"), root)
}

const RULES_FILE: &str = concat!(
    "---\n",
    "description: piikill reversible privacy tokens\n",
    "alwaysApply: true\n",
    "---\n\n",
);

pub fn install(home: &Path, project: &Path, global: bool) -> Result<String> {
    let (rules_path, _) = locations(home, project, global);
    let existing = std::fs::read_to_string(&rules_path).unwrap_or_default();
    if existing.starts_with(RULES_FILE) {
        return Ok("(already up to date)".to_string());
    }
    write_file(&rules_path, &format!("{RULES_FILE}{}", INSTRUCTIONS))?;
    Ok("rules file".to_string())
}

pub fn uninstall(home: &Path, project: &Path, global: bool) -> Result<String> {
    let (rules_path, _) = locations(home, project, global);
    if remove_file_if_exists(&rules_path)? {
        Ok("rules file".to_string())
    } else {
        Ok("(nothing to remove)".to_string())
    }
}

pub fn status(home: &Path, project: &Path, global: bool) -> Status {
    let (rules_path, _) = locations(home, project, global);
    let scope = if global { "global" } else { "project" };
    if rules_path.exists() {
        Status::Installed(format!("({scope}) .cursor/rules/piikill.mdc"))
    } else {
        Status::Missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_writes_frontmatter_and_uninstall_removes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&project).expect("project");
        install(&home, &project, false).expect("install");
        let (rules_path, _) = locations(&home, &project, false);
        let text = std::fs::read_to_string(&rules_path).expect("read");
        assert!(text.starts_with("---\ndescription: piikill"));
        assert!(text.contains("[EMAIL_1]"));
        assert!(matches!(status(&home, &project, false), Status::Installed(_)));
        uninstall(&home, &project, false).expect("uninstall");
        assert!(!rules_path.exists());
        assert!(matches!(status(&home, &project, false), Status::Missing));
    }
}
