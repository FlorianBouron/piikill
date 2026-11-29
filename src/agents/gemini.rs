//! Gemini CLI / Google Antigravity integration.
//!
//! Both get a marked block injected into `GEMINI.md` (global:
//! `~/.gemini/GEMINI.md`, project: `./GEMINI.md`) plus a project-scoped
//! `.agents/rules/` file — `antigravity-piikill-rules.md` for Antigravity
//! and `piikill-rules.md` for Gemini (PRD §2.2).

use std::path::{Path, PathBuf};

use anyhow::Result;

use super::{INSTRUCTIONS, Status, inject_marked_block, remove_file_if_exists, remove_marked_block};

fn gemini_md(home: &Path, project: &Path, global: bool) -> PathBuf {
    if global {
        home.join(".gemini").join("GEMINI.md")
    } else {
        project.join("GEMINI.md")
    }
}

fn rules_file(kind: &str) -> PathBuf {
    PathBuf::from(".agents")
        .join("rules")
        .join(kind)
}

fn scope_marker(project: &Path, agent: &str, global: bool) -> PathBuf {
    let scope = if global { "global" } else { "project" };
    project
        .join(".agents")
        .join("rules")
        .join(format!(".piikill-scope-{agent}-{scope}"))
}

pub fn install_gemini(home: &Path, project: &Path, global: bool) -> Result<String> {
    install(home, project, global, "piikill-rules.md")
}

pub fn install_antigravity(home: &Path, project: &Path, global: bool) -> Result<String> {
    install(home, project, global, "antigravity-piikill-rules.md")
}

fn install(
    home: &Path,
    project: &Path,
    global: bool,
    rules_name: &str,
) -> Result<String> {
    let md = gemini_md(home, project, global);
    let rules_path = project.join(rules_file(rules_name));
    let mut parts = Vec::new();
    if inject_marked_block(&md, INSTRUCTIONS)? {
        parts.push("GEMINI.md");
    }
    let rules_body = format!("# piikill rules ({rules_name})\n\n{}", INSTRUCTIONS);
    let existing = std::fs::read_to_string(&rules_path).unwrap_or_default();
    if existing != rules_body {
        super::write_file(&rules_path, &rules_body)?;
        parts.push(rules_name);
    }
    let agent = if rules_name == "piikill-rules.md" {
        "gemini"
    } else {
        "antigravity"
    };
    super::write_file(&scope_marker(project, agent, global), "")?;
    Ok(parts.join(", "))
}

pub fn uninstall_gemini(home: &Path, project: &Path, global: bool) -> Result<String> {
    uninstall(home, project, global, "piikill-rules.md")
}

pub fn uninstall_antigravity(home: &Path, project: &Path, global: bool) -> Result<String> {
    uninstall(home, project, global, "antigravity-piikill-rules.md")
}

fn uninstall(
    home: &Path,
    project: &Path,
    global: bool,
    rules_name: &str,
) -> Result<String> {
    let md = gemini_md(home, project, global);
    let rules_path = project.join(rules_file(rules_name));
    let mut parts = Vec::new();
    let (agent, sibling) = if rules_name == "piikill-rules.md" {
        ("gemini", "antigravity")
    } else {
        ("antigravity", "gemini")
    };
    remove_file_if_exists(&scope_marker(project, agent, global))?;
    let sibling_installed = scope_marker(project, sibling, global).exists();
    let other_scope_installed = scope_marker(project, agent, !global).exists();
    if !sibling_installed && remove_marked_block(&md)? {
        parts.push("GEMINI.md block");
    }
    if !other_scope_installed && remove_file_if_exists(&rules_path)? {
        parts.push(rules_name);
    }
    Ok(parts.join(", "))
}

pub fn status_gemini(home: &Path, project: &Path, global: bool) -> Status {
    status(home, project, global, "piikill-rules.md")
}

pub fn status_antigravity(home: &Path, project: &Path, global: bool) -> Status {
    status(home, project, global, "antigravity-piikill-rules.md")
}

fn status(home: &Path, project: &Path, global: bool, rules_name: &str) -> Status {
    let md = gemini_md(home, project, global);
    let rules_path = project.join(rules_file(rules_name));
    let md_ok = crate::agents::has_marked_block(&md);
    let rules_ok = rules_path.exists();
    let scope = if global { "global" } else { "project" };
    match (md_ok, rules_ok) {
        (true, true) => Status::Installed(format!("({scope}) GEMINI.md + {rules_name}")),
        (false, false) => Status::Missing,
        (md_ok, rules_ok) => Status::Partial(format!(
            "({scope}) {}",
            [("GEMINI.md", md_ok), (rules_name, rules_ok)]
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

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&project).expect("project");
        (dir, home, project)
    }

    #[test]
    fn antigravity_writes_prd_named_rules_file() {
        let (_dir, home, project) = setup();
        install_antigravity(&home, &project, false).expect("install");
        assert!(project
            .join(".agents")
            .join("rules")
            .join("antigravity-piikill-rules.md")
            .exists());
        assert!(crate::agents::has_marked_block(&project.join("GEMINI.md")));
        assert!(matches!(
            status_antigravity(&home, &project, false),
            Status::Installed(_)
        ));
    }

    #[test]
    fn gemini_global_uses_home_dot_gemini() {
        let (_dir, home, project) = setup();
        install_gemini(&home, &project, true).expect("install");
        assert!(crate::agents::has_marked_block(&home.join(".gemini").join("GEMINI.md")));
        assert!(project.join(".agents").join("rules").join("piikill-rules.md").exists());
    }

    #[test]
    fn uninstall_round_trip() {
        let (_dir, home, project) = setup();
        install_gemini(&home, &project, false).expect("install");
        uninstall_gemini(&home, &project, false).expect("uninstall");
        assert!(matches!(status_gemini(&home, &project, false), Status::Missing));
    }

    #[test]
    fn global_uninstall_ignores_local_sibling_install() {
        let (_dir, home, project) = setup();
        install_gemini(&home, &project, true).expect("global Gemini install");
        install_antigravity(&home, &project, false).expect("local Antigravity install");

        uninstall_gemini(&home, &project, true).expect("global Gemini uninstall");

        assert!(!crate::agents::has_marked_block(
            &home.join(".gemini").join("GEMINI.md")
        ));
        assert!(crate::agents::has_marked_block(&project.join("GEMINI.md")));
        assert!(project
            .join(".agents")
            .join("rules")
            .join("antigravity-piikill-rules.md")
            .exists());
    }

    #[test]
    fn same_scope_sibling_keeps_shared_instructions_until_its_uninstall() {
        let (_dir, home, project) = setup();
        install_gemini(&home, &project, false).expect("Gemini install");
        install_antigravity(&home, &project, false).expect("Antigravity install");

        uninstall_gemini(&home, &project, false).expect("Gemini uninstall");
        assert!(crate::agents::has_marked_block(&project.join("GEMINI.md")));

        uninstall_antigravity(&home, &project, false).expect("Antigravity uninstall");
        assert!(!crate::agents::has_marked_block(&project.join("GEMINI.md")));
    }

    #[test]
    fn one_scope_keeps_rules_used_by_the_other_scope() {
        let (_dir, home, project) = setup();
        install_gemini(&home, &project, true).expect("global Gemini install");
        install_gemini(&home, &project, false).expect("project Gemini install");

        uninstall_gemini(&home, &project, true).expect("global Gemini uninstall");

        assert!(project
            .join(".agents")
            .join("rules")
            .join("piikill-rules.md")
            .exists());
        assert!(scope_marker(&project, "gemini", false).exists());
    }
}
