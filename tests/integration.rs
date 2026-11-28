//! CLI integration tests. Every test isolates the vault via
//! `PIIKILL_VAULT_DB` + `PIIKILL_VAULT_KEY` so nothing touches the user's
//! Keychain or `~/.local/share/piikill`.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

struct TestEnv {
    dir: tempfile::TempDir,
}

impl TestEnv {
    fn new() -> Self {
        Self { dir: tempfile::tempdir().expect("tempdir") }
    }

    fn vault_db(&self) -> String {
        self.dir.path().join("vault.db").display().to_string()
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_piikill"));
        cmd.env("PIIKILL_VAULT_DB", self.vault_db())
            .env("PIIKILL_VAULT_KEY", "ab".repeat(32))
            // Isolate from any real ~/.config/piikill/config.toml.
            .env("XDG_CONFIG_HOME", self.dir.path());
        cmd
    }

    /// Runs `piikill <args>` with `stdin` piped in; returns (stdout, code).
    fn run(&self, args: &[&str], stdin: Option<&str>) -> (String, i32) {
        let mut child = self
            .command()
            .args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn piikill");
        if let Some(input) = stdin {
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(input.as_bytes())
                .expect("write stdin");
        }
        let output = child.wait_with_output().expect("wait");
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            output.status.code().unwrap_or(-1),
        )
    }
}

fn vault_db_exists(env: &TestEnv) -> bool {
    Path::new(&env.vault_db()).exists()
}

/// Writes `content` to `<tmp>/piikill/config.toml` (via XDG_CONFIG_HOME).
fn write_config(env: &TestEnv, content: &str) {
    let config_dir = env.dir.path().join("piikill");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::write(config_dir.join("config.toml"), content).expect("write config");
}

#[test]
fn scrub_then_restore_round_trips() {
    let env = TestEnv::new();
    let original = concat!(
        "DATABASE_URL=postgres://admin:s3cr3t@10.0.0.42:5432/prod\n",
        "STRIPE_KEY=sk_live_abcdefghijklmnop1234\n",
        "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n",
        "NOTIFY_EMAIL=alice@acme.com\n",
        "FALLBACK_HOST=10.0.0.42\n",
        "AUTH=Bearer abcdefghijklmnopqrstuvwxyz1234\n",
    );

    let (scrubbed, code) = env.run(&["scrub"], Some(original));
    assert_eq!(code, 0, "scrub exit code");
    assert!(!scrubbed.contains("s3cr3t"), "{scrubbed}");
    assert!(!scrubbed.contains("alice@acme.com"), "{scrubbed}");
    assert!(!scrubbed.contains("AKIA"), "{scrubbed}");
    assert!(!scrubbed.contains("sk_live_"), "{scrubbed}");
    assert!(!scrubbed.contains("10.0.0.42"), "{scrubbed}");
    assert!(scrubbed.contains("[DB_URI_1]"), "{scrubbed}");
    assert!(scrubbed.contains("[EMAIL_1]"), "{scrubbed}");

    let (restored, code) = env.run(&["restore"], Some(&scrubbed));
    assert_eq!(code, 0);
    assert_eq!(restored, original, "round-trip must be lossless");
}

#[test]
fn json_log_false_positive_resistance() {
    let env = TestEnv::new();
    let log = concat!(
        "{\"addr\": \"127.0.0.1:8080\", \"peer\": \"0.0.0.0\", \"v6\": \"::1\"}\n",
        "{\"version\": \"10.0.1.2\", \"tag\": \"v1.2.3\"}\n",
        "{\"sha\": \"a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\"}\n",
        "{\"id\": \"550e8400-e29b-41d4-a716-446655440000\"}\n",
        "{\"docs\": \"https://example.com/api\"}\n",
        "{\"note\": \"use @Override @ts-ignore @deprecated sparingly\"}\n",
        "{\"msg\": \"contact noreply@example.org for help\"}\n",
    );
    let (out, code) = env.run(&["scrub"], Some(log));
    assert_eq!(code, 0);
    assert_eq!(out, log, "JSON log with only safe values must pass through");
}

#[test]
fn sql_dump_is_scrubbed_and_restorable() {
    let env = TestEnv::new();
    let sql = concat!(
        "INSERT INTO customers (email, phone, card) VALUES\n",
        "  ('bob@corp.dev', '+1 (555) 123-4567', '4111 1111 1111 1111');\n",
        "-- host 192.168.1.50 is a real internal machine\n",
    );
    let (out, code) = env.run(&["scrub"], Some(sql));
    assert_eq!(code, 0);
    assert!(out.contains("[EMAIL_1]"), "{out}");
    assert!(out.contains("[PHONE_1]"), "{out}");
    assert!(out.contains("[CARD_1]"), "{out}");
    assert!(out.contains("[IP_1]"), "{out}");
    assert!(!out.contains("bob@corp.dev"), "{out}");
    assert!(!out.contains("192.168.1.50"), "{out}");

    let (restored, _) = env.run(&["restore"], Some(&out));
    assert_eq!(restored, sql);
}

#[test]
fn exec_scrubs_streams_and_preserves_exit_code() {
    let env = TestEnv::new();
    let output = env
        .command()
        .args(["exec", "--", "sh", "-c",
            "echo 'mail alice@acme.com'; echo 'err bob@corp.dev' >&2; exit 3"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run exec");
    assert_eq!(output.status.code(), Some(3), "child exit code must be preserved");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Token numbering across the two streams depends on line interleaving,
    // so assert masking (not specific indices).
    assert!(stdout.contains("[EMAIL_"), "{stdout}");
    assert!(!stdout.contains("@"), "{stdout}");
    assert!(stderr.contains("[EMAIL_"), "{stderr}");
    assert!(!stderr.contains("@"), "{stderr}");
}

#[test]
fn tokens_are_consistent_across_processes() {
    let env = TestEnv::new();
    let (first, _) = env.run(&["scrub"], Some("a@acme.dev\n"));
    let (second, _) = env.run(&["scrub"], Some("a@acme.dev\n"));
    assert_eq!(first.trim(), "[EMAIL_1]");
    assert_eq!(second.trim(), "[EMAIL_1]", "session-scoped mapping");
}

#[test]
fn dry_run_never_creates_the_vault() {
    let env = TestEnv::new();
    let (out, code) = env.run(&["scrub", "--dry-run"], Some("alice@acme.com\n"));
    assert_eq!(code, 0);
    assert!(out.contains("alice@acme.com"), "dry-run keeps raw values: {out}");
    assert!(out.contains("EMAIL"), "dry-run names the rule: {out}");
    assert!(!vault_db_exists(&env), "dry-run must not write the vault");
}

#[test]
fn purge_drops_mappings_so_restore_keeps_tokens() {
    let env = TestEnv::new();
    let (scrubbed, _) = env.run(&["scrub"], Some("alice@acme.com\n"));
    assert_eq!(scrubbed.trim(), "[EMAIL_1]");
    let (_, code) = env.run(&["purge"], None);
    assert_eq!(code, 0);
    let (restored, _) = env.run(&["restore"], Some(&scrubbed));
    assert_eq!(restored.trim(), "[EMAIL_1]", "purged mapping is not restored");
}

#[test]
fn scrub_file_flag_reads_files() {
    let env = TestEnv::new();
    let input_path = env.dir.path().join("input.env");
    std::fs::write(&input_path, "MAIL=alice@acme.com\n").expect("write input");
    let db = env.vault_db();
    let output = Command::new(env!("CARGO_BIN_EXE_piikill"))
        .args(["scrub", "--file", input_path.to_str().expect("path")])
        .env("PIIKILL_VAULT_DB", db)
        .env("PIIKILL_VAULT_KEY", "ab".repeat(32))
        .env("XDG_CONFIG_HOME", env.dir.path())
        .output()
        .expect("run scrub --file");
    let out = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success());
    assert!(out.contains("[EMAIL_1]"), "{out}");
}

#[test]
fn stats_reports_masked_categories() {
    let env = TestEnv::new();
    env.run(&["scrub"], Some("alice@acme.com 10.0.0.42\n"));
    let (out, code) = env.run(&["stats", "--json"], None);
    assert_eq!(code, 0);
    assert!(out.contains("\"sessions_protected\":1"), "{out}");
    assert!(out.contains("EMAIL"), "{out}");
    assert!(out.contains("IP"), "{out}");
}

#[test]
fn rust_code_with_safe_values_passes_through() {
    let env = TestEnv::new();
    let code_snippet = concat!(
        "fn main() {\n",
        "    let re = Regex::new(\"127.0.0.1:8080\").unwrap();\n",
        "    assert_eq!(version(), \"1.2.3\");\n",
        "    // see https://github.com/rust-lang/regex and crates.io\n",
        "    let uuid = \"550e8400-e29b-41d4-a716-446655440000\";\n",
        "    let sha = \"a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\";\n",
        "    std::vec::Vec::new();\n",
        "}\n",
    );
    let (out, code) = env.run(&["scrub"], Some(code_snippet));
    assert_eq!(code, 0);
    assert_eq!(out, code_snippet, "Rust code with safe values must pass through");
}

#[test]
fn pem_block_round_trips_through_cli() {
    let env = TestEnv::new();
    let input = concat!(
        "before the key\n",
        "-----BEGIN RSA PRIVATE KEY-----\n",
        "MIIEowIBAAKCAQEA7Q9x\n",
        "-----END RSA PRIVATE KEY-----\n",
        "after the key\n",
    );
    let (scrubbed, code) = env.run(&["scrub"], Some(input));
    assert_eq!(code, 0);
    assert!(scrubbed.contains("[PRIVATE_KEY_1]"), "{scrubbed}");
    assert!(!scrubbed.contains("MIIEow"), "{scrubbed}");
    let (restored, _) = env.run(&["restore"], Some(&scrubbed));
    assert_eq!(restored, input);
}

#[test]
fn hash_mode_is_not_restorable_and_redact_mode_collapses() {
    let env = TestEnv::new();
    let (hashed, _) = env.run(&["scrub", "--mode", "hash"], Some("alice@acme.com\n"));
    assert!(hashed.starts_with("[EMAIL:"), "{hashed}");
    let (restored, _) = env.run(&["restore"], Some(&hashed));
    assert_eq!(restored.trim(), hashed.trim(), "hash tokens are one-way");

    let (redacted, _) = env.run(&["scrub", "--mode", "redact"], Some("alice@acme.com 10.0.0.42\n"));
    assert_eq!(redacted, "[REDACTED] [REDACTED]\n");
}

#[test]
fn preexisting_token_text_round_trips() {
    let env = TestEnv::new();
    let original = "[EMAIL_1] mail alice@acme.com\n";
    let (scrubbed, code) = env.run(&["scrub"], Some(original));
    assert_eq!(code, 0);
    // The pre-existing `[EMAIL_1]` is escaped; the real email gets the token.
    assert!(scrubbed.contains("⟦T=EMAIL_1=⟧"), "{scrubbed}");
    assert_eq!(scrubbed.matches("[EMAIL_1]").count(), 1, "{scrubbed}");
    let (restored, code) = env.run(&["restore"], Some(&scrubbed));
    assert_eq!(code, 0);
    assert_eq!(restored, original, "pre-existing tokens must not be over-restored");

    // Pre-existing `⟦EMAIL_1⟧` marker text round-trips unchanged, as does
    // text shaped exactly like our own escape format.
    let original_marker = "⟦EMAIL_1⟧ mail alice@acme.com\n";
    let (scrubbed, code) = env.run(&["scrub"], Some(original_marker));
    assert_eq!(code, 0);
    assert!(scrubbed.contains("⟦⟦EMAIL_1⟧"), "{scrubbed}");
    let (restored, code) = env.run(&["restore"], Some(&scrubbed));
    assert_eq!(code, 0);
    assert_eq!(restored, original_marker, "marker text must round-trip");

    let original_tagged = "⟦T=EMAIL_1=⟧ mail alice@acme.com\n";
    let (scrubbed, code) = env.run(&["scrub"], Some(original_tagged));
    assert_eq!(code, 0);
    assert!(scrubbed.contains("⟦⟦T=EMAIL_1=⟧"), "{scrubbed}");
    let (restored, code) = env.run(&["restore"], Some(&scrubbed));
    assert_eq!(code, 0);
    assert_eq!(restored, original_tagged, "escape-format literals must round-trip");
}

#[test]
fn custom_rule_matching_empty_terminates() {
    // A custom rule whose regex can match empty (`.*`) must not hang scrub.
    let env = TestEnv::new();
    write_config(
        &env,
        "[custom_rules]\neverything = \".*\"\n",
    );
    let (out, code) = env.run(&["scrub"], Some("hello world\n"));
    assert_eq!(code, 0, "scrub must terminate");
    assert_eq!(out, "[EVERYTHING_1]\n", "{out}");
}

#[test]
fn custom_rule_matches_marker_text_before_escaping() {
    let env = TestEnv::new();
    write_config(&env, "[custom_rules]\nbracketed = \"^⟦[a-z]+⟧$\"\n");
    let original = "⟦secret⟧\n";

    let (scrubbed, code) = env.run(&["scrub"], Some(original));
    assert_eq!(code, 0, "scrub exit code");
    assert_eq!(scrubbed, "[BRACKETED_1]\n");

    let (restored, code) = env.run(&["restore"], Some(&scrubbed));
    assert_eq!(code, 0, "restore exit code");
    assert_eq!(restored, original, "custom value must be saved unescaped");
}

#[test]
fn broad_custom_rule_saves_marker_text_without_escape_doubling() {
    let env = TestEnv::new();
    write_config(&env, "[custom_rules]\neverything = \".+\"\n");
    let original = "⟦secret⟧\n";

    let (scrubbed, code) = env.run(&["scrub"], Some(original));
    assert_eq!(code, 0, "scrub exit code");
    assert_eq!(scrubbed, "[EVERYTHING_1]\n");

    let (restored, code) = env.run(&["restore"], Some(&scrubbed));
    assert_eq!(code, 0, "restore exit code");
    assert_eq!(restored, original, "restored value must not gain an extra opener");
}

#[test]
fn exec_preserves_crlf_and_unterminated_last_line() {
    let env = TestEnv::new();
    let output = env
        .command()
        .args(["exec", "--", "printf", "alice@acme.com\r\nplain"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run exec");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout, "[EMAIL_1]\r\nplain", "{stdout}");
}

#[test]
fn exec_flushes_unterminated_pem_block_at_eof() {
    let env = TestEnv::new();
    let output = env
        .command()
        .args(["exec", "--", "sh", "-c",
            "printf 'before\n-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nmore\n'"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run exec");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout.starts_with("before\n"), "leading text preserved: {stdout}");
    // The truncated block must never reach stdout in plaintext: it is
    // masked with a reversible token at end-of-stream.
    assert!(stdout.contains("[PRIVATE_KEY_1]"), "{stdout}");
    assert!(!stdout.contains("MIIEowIBAAKCAQEA"), "key body must be masked: {stdout}");
    assert!(!stdout.contains("more"), "trailing buffer must be masked: {stdout}");
    // ...and restore recovers the original block.
    let (restored, code) = env.run(&["restore"], Some(&stdout));
    assert_eq!(code, 0);
    assert!(restored.contains("-----BEGIN PRIVATE KEY-----"), "{restored}");
    assert!(restored.contains("MIIEowIBAAKCAQEA"), "{restored}");
}

#[test]
fn invalid_config_fails_loudly() {
    let env = TestEnv::new();
    write_config(&env, "[general\nmode = \"pseudonymize\"\n");
    let output = env
        .command()
        .args(["scrub"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child.stdin.take().expect("stdin").write_all(b"alice@acme.com\n")?;
            child.wait_with_output()
        })
        .expect("run scrub");
    assert_ne!(output.status.code(), Some(0), "invalid config must fail loudly");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("config"), "{stderr}");
}

#[test]
fn purge_keeps_token_numbers_increasing() {
    let env = TestEnv::new();
    let (first, _) = env.run(&["scrub"], Some("alice@acme.com\n"));
    assert_eq!(first.trim(), "[EMAIL_1]");
    env.run(&["purge"], None);
    let (second, _) = env.run(&["scrub"], Some("bob@corp.dev\n"));
    assert_eq!(second.trim(), "[EMAIL_2]", "counters survive purges");
    // The purged token stays unmapped instead of mapping to the new value.
    let (restored, _) = env.run(&["restore"], Some("[EMAIL_1]\n"));
    assert_eq!(restored.trim(), "[EMAIL_1]");
}
