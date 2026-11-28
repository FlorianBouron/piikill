//! Phase 2 integration tests: `piikill init` / `--show` / `--uninstall` and
//! `piikill rewrite` (argv + hook modes).
//!
//! All tests isolate the filesystem: `PIIKILL_HOME` points at a temp home and
//! the project cwd is a temp dir, so the developer's real agent configs and
//! keychain are never touched.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TestEnv {
    _home_dir: tempfile::TempDir,
    _project_dir: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let home_dir = tempfile::tempdir().expect("home tempdir");
        let project_dir = tempfile::tempdir().expect("project tempdir");
        let env = Self {
            home: home_dir.path().join("home").to_path_buf(),
            project: project_dir.path().join("project").to_path_buf(),
            _home_dir: home_dir,
            _project_dir: project_dir,
        };
        fs::create_dir_all(&env.home).expect("create home");
        fs::create_dir_all(&env.project).expect("create project");
        env
    }

    fn piikill(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_piikill"));
        cmd.env("PIIKILL_HOME", &self.home).env("HOME", &self.home);
        cmd.current_dir(&self.project);
        cmd
    }

    fn run(&self, args: &[&str]) -> (String, String, i32) {
        let output = self.piikill().args(args).output().expect("run piikill");
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            output.status.code().unwrap_or(-1),
        )
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|_| panic!("read {}", path.display()))
}

#[test]
fn init_default_installs_claude_project_hooks() {
    let env = TestEnv::new();
    let (out, _, code) = env.run(&["init"]);
    assert_eq!(code, 0, "init must succeed");
    assert!(out.contains("claude-code"), "{out}");

    let settings = read(&env.project.join(".claude").join("settings.json"));
    let parsed: serde_json::Value = serde_json::from_str(&settings).expect("valid json");
    let entry = &parsed["hooks"]["PreToolUse"][0];
    assert_eq!(entry["matcher"], "Bash");
    assert_eq!(entry["hooks"][0]["command"], "piikill rewrite");

    let piikill_md = read(&env.project.join("PIIKILL.md"));
    assert!(piikill_md.contains("piikill:start"));
    assert!(piikill_md.contains("[EMAIL_1]"));
    assert!(piikill_md.contains("opaque identifiers"));

    let claude_md = read(&env.project.join("CLAUDE.md"));
    assert!(claude_md.contains("@PIIKILL.md"));
    assert!(claude_md.contains("piikill:start"));
}

#[test]
fn init_is_idempotent() {
    let env = TestEnv::new();
    env.run(&["init"]);
    let (out, _, code) = env.run(&["init"]);
    assert_eq!(code, 0);
    assert!(out.contains("already up to date"), "{out}");

    let claude_md = read(&env.project.join("CLAUDE.md"));
    assert_eq!(claude_md.matches("piikill:start").count(), 1);
    let settings = read(&env.project.join(".claude").join("settings.json"));
    let parsed: serde_json::Value = serde_json::from_str(&settings).expect("valid json");
    assert_eq!(parsed["hooks"]["PreToolUse"].as_array().expect("arr").len(), 1);
}

#[test]
fn init_preserves_existing_claude_md_content() {
    let env = TestEnv::new();
    fs::write(env.project.join("CLAUDE.md"), "# My project rules\n\nBe terse.\n")
        .expect("seed CLAUDE.md");
    env.run(&["init"]);
    let claude_md = read(&env.project.join("CLAUDE.md"));
    assert!(claude_md.starts_with("# My project rules\n\nBe terse."));
    assert!(claude_md.contains("@PIIKILL.md"));
}

#[test]
fn global_scope_writes_to_home() {
    let env = TestEnv::new();
    let (_, _, code) = env.run(&["init", "-g"]);
    assert_eq!(code, 0);
    let settings = read(&env.home.join(".claude").join("settings.json"));
    assert!(settings.contains("piikill rewrite"));
    assert!(env.home.join(".claude").join("PIIKILL.md").exists());
    assert!(env.home.join(".claude").join("CLAUDE.md").exists());
    assert!(!env.project.join(".claude").exists(), "project untouched in -g mode");
}

#[test]
fn show_reports_installed_and_missing() {
    let env = TestEnv::new();
    let (before, _, code) = env.run(&["init", "--show"]);
    assert_eq!(code, 0);
    assert!(before.contains("not installed"), "{before}");

    env.run(&["init"]);
    let (after, _, _) = env.run(&["init", "--show"]);
    assert!(after.contains("claude-code") && after.contains("installed"), "{after}");
}

#[test]
fn uninstall_returns_to_pristine_state() {
    let env = TestEnv::new();
    env.run(&["init"]);
    let (_, _, code) = env.run(&["init", "--uninstall"]);
    assert_eq!(code, 0);
    assert!(!env.project.join("PIIKILL.md").exists(), "owned file removed");
    assert!(!env.project.join(".claude").join("settings.json").exists() || {
        let settings = read(&env.project.join(".claude").join("settings.json"));
        let parsed: serde_json::Value = serde_json::from_str(&settings).expect("valid json");
        parsed.get("hooks").is_none()
    });
    assert!(!env.project.join("CLAUDE.md").exists());
    let (show, _, _) = env.run(&["init", "--show"]);
    assert!(show.contains("not installed"), "{show}");
}

#[test]
fn uninstall_preserves_foreign_content() {
    let env = TestEnv::new();
    fs::write(env.project.join("CLAUDE.md"), "user rules first\n").expect("seed");
    env.run(&["init"]);
    env.run(&["init", "--uninstall"]);
    let claude_md = read(&env.project.join("CLAUDE.md"));
    assert_eq!(claude_md.trim(), "user rules first", "{claude_md}");
}

#[test]
fn init_targets_codex_opencode_and_extra_agents() {
    let env = TestEnv::new();
    let (_, _, code) = env.run(&["init", "--codex", "--opencode", "--agent", "cursor", "--agent", "antigravity"]);
    assert_eq!(code, 0);

    assert!(env.project.join("AGENTS.md").exists(), "codex project AGENTS.md");
    assert!(read(&env.project.join("AGENTS.md")).contains("piikill exec --"));
    assert!(env.project.join("PIIKILL.md").exists());
    assert!(env.project.join(".opencode").join("plugins").join("piikill.ts").exists());
    assert!(env.project.join(".cursor").join("rules").join("piikill.mdc").exists());
    assert!(
        env.project
            .join(".agents")
            .join("rules")
            .join("antigravity-piikill-rules.md")
            .exists(),
        "PRD-named antigravity rules file"
    );
    // claude is always included by default
    assert!(env.project.join(".claude").join("settings.json").exists());
}

#[test]
fn init_all_installs_every_agent() {
    let env = TestEnv::new();
    let (out, _, code) = env.run(&["init", "--all", "-g"]);
    assert_eq!(code, 0);
    for label in ["claude-code", "codex", "opencode", "cursor", "antigravity", "gemini"] {
        assert!(out.contains(label), "{label} missing from: {out}");
    }
    assert!(env.home.join(".codex").join("AGENTS.md").exists());
    assert!(env.home.join(".config").join("opencode").join("plugins").join("piikill.ts").exists());
    assert!(env.home.join(".gemini").join("GEMINI.md").exists());
    assert!(
        env.project
            .join(".agents")
            .join("rules")
            .join("antigravity-piikill-rules.md")
            .exists(),
        "antigravity rules stay project-scoped even in -g mode"
    );
}

// ---- `piikill rewrite` ----

#[test]
fn rewrite_wraps_simple_and_compound_commands() {
    let env = TestEnv::new();
    let (out, _, code) = env.run(&["rewrite", "git", "log", "-p"]);
    assert_eq!(code, 0);
    assert_eq!(out.trim(), "piikill exec -- git log -p");

    let (out, _, _) = env.run(&["rewrite", "for", "i", "in", "1", "2;", "do", "echo", "$i;", "done"]);
    assert_eq!(out.trim(), "piikill exec -- sh -c 'for i in 1 2; do echo $i; done'");
}

#[test]
fn rewrite_keeps_allowlisted_and_piikill_commands() {
    let env = TestEnv::new();
    let (out, _, _) = env.run(&["rewrite", "cd", "/tmp"]);
    assert_eq!(out.trim(), "cd /tmp");
    let (out, _, _) = env.run(&["rewrite", "piikill", "exec", "--", "git", "log"]);
    assert_eq!(out.trim(), "piikill exec -- git log");
}

#[test]
fn rewrite_respects_piikill_raw() {
    let env = TestEnv::new();
    let output = env
        .piikill()
        .args(["rewrite", "git", "log", "-p"])
        .env("PIIKILL_RAW", "1")
        .output()
        .expect("run rewrite");
    let out = String::from_utf8_lossy(&output.stdout);
    assert_eq!(out.trim(), "git log -p");
}

#[test]
fn rewrite_wraps_rtk_for_composability() {
    let env = TestEnv::new();
    let (out, _, _) = env.run(&["rewrite", "rtk", "git", "log"]);
    assert_eq!(out.trim(), "piikill exec -- rtk git log");
}

#[test]
fn rewrite_hook_mode_rewrites_bash_payload() {
    let env = TestEnv::new();
    let payload = r#"{"tool_name":"Bash","tool_input":{"command":"git log -p","timeout":120}}"#;
    let output = env
        .piikill()
        .args(["rewrite"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(payload.as_bytes())
                .expect("write payload");
            child.wait_with_output()
        })
        .expect("wait");
    assert_eq!(output.status.code(), Some(0));
    let response: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&output.stdout)).expect("hook json");
    let out = &response["hookSpecificOutput"];
    assert_eq!(out["hookEventName"], "PreToolUse");
    assert_eq!(out["permissionDecision"], "allow");
    assert_eq!(out["updatedInput"]["command"], "piikill exec -- git log -p");
    assert_eq!(out["updatedInput"]["timeout"], 120, "other tool_input keys survive");
}

#[test]
fn rewrite_hook_mode_fails_open_on_unknown_payload() {
    let env = TestEnv::new();
    for payload in [
        r#"{"tool_name":"Read","tool_input":{"file_path":"/x"}}"#,
        r#"{"tool_name":"Bash","tool_input":{"command":"cd /tmp"}}"#,
        "not json at all",
        "",
    ] {
        let output = env
            .piikill()
            .args(["rewrite"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child
                    .stdin
                    .take()
                    .expect("stdin")
                    .write_all(payload.as_bytes())
                    .expect("write payload");
                child.wait_with_output()
            })
            .expect("wait");
        assert_eq!(
            output.status.code(),
            Some(0),
            "hook mode must never block: {payload}"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).trim().is_empty(),
            "fail-open means no output for: {payload}"
        );
    }
}

#[test]
fn rewrite_round_trips_through_exec() {
    // The rewritten command must actually work end to end.
    let env = TestEnv::new();
    let (rewritten, _, code) = env.run(&["rewrite", "echo", "mail alice@acme.com"]);
    assert_eq!(code, 0);
    let rewritten = rewritten.trim().to_string();
    assert_eq!(rewritten, "piikill exec -- echo mail alice@acme.com");

    // Feed the rewritten command to a real shell: echo is wrapped directly.
    // The rewritten command refers to `piikill` by name, so put the built
    // binary on PATH.
    let exe_dir = std::path::Path::new(env!("CARGO_BIN_EXE_piikill"))
        .parent()
        .expect("exe dir")
        .to_path_buf();
    let path_var = match std::env::join_paths(
        std::iter::once(exe_dir.clone()).chain(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        )),
    ) {
        Ok(paths) => paths,
        Err(_) => exe_dir.into_os_string(),
    };
    let output = Command::new("sh")
        .arg("-c")
        .arg(&rewritten)
        .env("PIIKILL_VAULT_DB", env.project.join("vault.db"))
        .env("PIIKILL_VAULT_KEY", "ab".repeat(32))
        .env("PIIKILL_HOME", &env.home)
        .env("HOME", &env.home)
        .env("PATH", path_var)
        .current_dir(&env.project)
        .output()
        .expect("run rewritten command");
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("[EMAIL_1]"), "{out}");
    assert!(!out.contains("alice@acme.com"), "{out}");
}
