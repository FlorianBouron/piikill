//! Streaming scrubber: turns raw text into pseudonymized text with
//! session-stable tokens (`[EMAIL_1]`, `[IP_2]`, ...) backed by the vault.

pub mod rules;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use anyhow::Result;
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::config::{Config, GeneralMode};
use crate::vault::Vault;
use rules::{Rule, RuleSet, Validator};

/// Scrubs text with the detectors, allowlists and mode from `config`.
///
/// `vault` may be `None` for dry runs and tests; in that case token numbers
/// are only stable within this `Scrubber` instance.
pub struct Scrubber {
    config: Config,
    mode: GeneralMode,
    dry_run: bool,
    vault: Option<Vault>,
    /// User-defined rules from `[custom_rules]`, applied first.
    custom_rules: Vec<Rule>,
    /// Current-username path rule, built at construction time.
    user_rule: Option<Rule>,
    ignore_patterns: Vec<Regex>,
    allow_domains: Vec<String>,
    allow_ips: Vec<String>,
    counters: RefCell<HashMap<String, u64>>,
    /// Fallback `(kind, raw) -> token` map when no vault is attached.
    seen: RefCell<HashMap<(String, String), String>>,
    masked: Cell<usize>,
    /// Partial PEM block being buffered across streaming lines.
    pem_buffer: RefCell<Option<String>>,
}

impl Scrubber {
    pub fn new(
        config: Config,
        vault: Option<Vault>,
        mode_override: Option<GeneralMode>,
        dry_run: bool,
    ) -> Result<Self> {
        let mut custom_rules = Vec::new();
        for (name, pattern) in &config.custom_rules.rules {
            let label: String = name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
                .collect();
            let label = if label.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                format!("_{label}")
            } else {
                label
            };
            let regex = Regex::new(pattern)
                .map_err(|e| anyhow::anyhow!("invalid custom rule {name:?}: {e}"))?;
            custom_rules.push(Rule {
                name: label,
                regex,
                capture: None,
                validate: Validator::Always,
            });
        }
        let mut ignore_patterns = Vec::new();
        for pattern in &config.allowlist.regex_ignore {
            let regex = Regex::new(pattern)
                .map_err(|e| anyhow::anyhow!("invalid ignore pattern {pattern:?}: {e}"))?;
            ignore_patterns.push(regex);
        }

        let user_rule = Self::build_user_rule(&config);
        let allow_domains = config
            .allowlist
            .domains
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();
        let allow_ips = config
            .allowlist
            .ips
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();

        let mode = mode_override.unwrap_or(config.general.mode);
        Ok(Self {
            config,
            mode,
            dry_run,
            vault,
            custom_rules,
            user_rule,
            ignore_patterns,
            allow_domains,
            allow_ips,
            counters: RefCell::new(HashMap::new()),
            seen: RefCell::new(HashMap::new()),
            masked: Cell::new(0),
            pem_buffer: RefCell::new(None),
        })
    }

    /// Builds the `[USER_N]` rule for the current OS username / home dir.
    fn build_user_rule(config: &Config) -> Option<Rule> {
        let home = dirs::home_dir()?;
        let username = home
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())?;
        if username.is_empty()
            || config
                .allowlist
                .paths
                .contains(&home.to_string_lossy().into_owned())
        {
            return None;
        }
        let pattern = format!(
            r"(?:/Users/|/home/|[A-Za-z]:\\Users\\)({})",
            regex::escape(&username)
        );
        let regex = Regex::new(&pattern).ok()?;
        Some(Rule {
            name: "USER".to_string(),
            regex,
            capture: Some(1),
            // Only mask path segments that really are the current user.
            validate: Validator::UserExact(username),
        })
    }

    pub fn masked_count(&self) -> usize {
        self.masked.get()
    }

    /// The attached vault, if any (used by the CLI to flush stats and record
    /// events on the same session's database).
    pub fn vault(&self) -> Option<&Vault> {
        self.vault.as_ref()
    }

    fn is_line_ignored(&self, line: &str) -> bool {
        self.ignore_patterns.iter().any(|re| re.is_match(line))
    }

    /// `true` when the detector group backing `rule_name` is enabled.
    fn rule_enabled(&self, name: &str) -> bool {
        let d = &self.config.detectors;
        match name {
            "EMAIL" => d.emails,
            "IP" => d.ip_addresses,
            "PHONE" => d.phone_numbers,
            "CARD" | "IBAN" | "SSN" => d.credit_cards,
            "SECRET" | "JWT" | "PRIVATE_KEY" => d.secrets_and_keys,
            "DB_URI" => d.db_uris,
            "USER" => d.system_paths,
            _ => true, // custom rules
        }
    }

    /// Pre-filtered static rule indices for this chunk.
    fn candidate_rules(&self, chunk: &str) -> Vec<usize> {
        let set: &RuleSet = rules::rules();
        set.candidates(chunk)
    }

    fn allow(&self, name: &str, value: &str, text: &str, match_start: usize) -> bool {
        match name {
            "EMAIL" => {
                let domain = value
                    .rsplit('@')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                !self.allow_domains.contains(&domain)
            }
            "IP" => {
                if self.allow_ips.contains(&value.to_ascii_lowercase()) {
                    return false;
                }
                // Suppress version-like contexts: `v1.2.3.4`, `version = "10.0.1.2"`.
                let before = &text[..match_start];
                let prefix = before.trim_end_matches(|c: char| !c.is_alphanumeric());
                let prefix = prefix.to_ascii_lowercase();
                !(prefix.ends_with("version")
                    || prefix.ends_with("vers")
                    || prefix.ends_with("ver")
                    || prefix.ends_with('v'))
            }
            "USER" => {
                // The regex capture already restricts to the current user;
                // also honor explicitly allowlisted paths.
                !self
                    .config
                    .allowlist
                    .paths
                    .iter()
                    .any(|p| text.contains(p.as_str()))
            }
            _ => true,
        }
    }

    /// Applies one rule to `text`, replacing every allowed match with a token.
    ///
    /// Uses position-based rescanning: an invalid candidate is skipped but
    /// must not swallow an overlapping valid match (e.g. a greedy phone
    /// candidate in front of a real credit-card number).
    fn apply_rule(&self, rule: &Rule, text: &mut String) -> Result<()> {
        if !self.rule_enabled(&rule.name) {
            return Ok(());
        }
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        let mut last = 0usize;
        let mut replaced = false;
        while let Some(caps) = rule.regex.captures_at(text, pos) {
            let whole = caps.get(0).expect("capture 0");
            let span = rule.capture.and_then(|i| caps.get(i)).unwrap_or(whole);
            let value = span.as_str();
            if !value.is_empty()
                && rule.validate.validate(value)
                && self.allow(&rule.name, value, text, whole.start())
            {
                let token = self.token_for(&rule.name, value)?;
                out.push_str(&text[last..span.start()]);
                out.push_str(&token);
                last = span.end();
                replaced = true;
                pos = span.end();
            } else {
                pos = whole.start() + 1;
            }
        }
        if replaced {
            out.push_str(&text[last..]);
            *text = out;
        }
        Ok(())
    }

    /// Returns the replacement token for one detected value.
    fn token_for(&self, kind: &str, raw: &str) -> Result<String> {
        self.masked.set(self.masked.get() + 1);
        if self.dry_run {
            return Ok(format!("\u{ab}{kind}:{raw}\u{bb}"));
        }
        match self.mode {
            GeneralMode::Redact => Ok("[REDACTED]".to_string()),
            GeneralMode::Hash => {
                let digest = Sha256::digest(raw.as_bytes());
                let hex: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
                Ok(format!("[{kind}:{hex}]"))
            }
            GeneralMode::Pseudonymize => {
                if let Some(vault) = &self.vault {
                    Ok(vault.get_or_insert(kind, raw)?)
                } else {
                    let key = (kind.to_string(), raw.to_string());
                    if let Some(token) = self.seen.borrow().get(&key) {
                        return Ok(token.clone());
                    }
                    let mut counters = self.counters.borrow_mut();
                    let entry = counters.entry(kind.to_string()).or_insert(0);
                    *entry += 1;
                    let token = format!("[{kind}_{entry}]");
                    self.seen.borrow_mut().insert(key, token.clone());
                    Ok(token)
                }
            }
        }
    }

    /// Scrubs one line (no PEM block buffering).
    fn scrub_line(&self, line: &str) -> Result<String> {
        if self.is_line_ignored(line) {
            return Ok(line.to_string());
        }
        let mut text = line.to_string();
        // Custom rules win over built-ins.
        for rule in &self.custom_rules {
            self.apply_rule(rule, &mut text)?;
        }
        for ri in self.candidate_rules(&text) {
            let rule: &Rule = &rules::rules().rules[ri];
            self.apply_rule(rule, &mut text)?;
        }
        if let Some(rule) = &self.user_rule {
            self.apply_rule(rule, &mut text)?;
        }
        Ok(text)
    }

    /// Scrubs a complete text blob (PEM blocks first, then line rules).
    pub fn scrub_text(&self, text: &str) -> Result<String> {
        // Pass 1: multi-line PEM blocks.
        let mut with_pem = String::with_capacity(text.len());
        let mut last = 0usize;
        for m in rules::pem_regex().find_iter(text) {
            let token = self.token_for("PRIVATE_KEY", m.as_str())?;
            with_pem.push_str(&text[last..m.start()]);
            with_pem.push_str(&token);
            last = m.end();
        }
        with_pem.push_str(&text[last..]);

        // Pass 2: per-line detectors, preserving original line endings.
        let mut out = String::with_capacity(with_pem.len());
        for chunk in with_pem.split_inclusive('\n') {
            let (body, ending) = match chunk.strip_suffix('\n') {
                Some(b) => match b.strip_suffix('\r') {
                    Some(b) => (b, "\r\n"),
                    None => (b, "\n"),
                },
                None => (chunk, ""),
            };
            out.push_str(&self.scrub_line(body)?);
            out.push_str(ending);
        }
        Ok(out)
    }

    /// Streams one output line; returns `None` while buffering a PEM block.
    pub fn feed_line(&self, line: &str) -> Result<Option<String>> {
        let mut buffer = self.pem_buffer.borrow_mut();
        if let Some(buf) = buffer.as_mut() {
            buf.push('\n');
            buf.push_str(line);
            if line.contains("-----END") && line.contains("PRIVATE KEY") {
                let block = buf.clone();
                *buffer = None;
                drop(buffer);
                return Ok(Some(self.token_for("PRIVATE_KEY", &block)?));
            }
            return Ok(None);
        }
        drop(buffer);
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
            if rules::pem_regex().is_match(line) {
                // BEGIN and END on the same line: scrub it as one unit.
                return Ok(Some(self.scrub_text(line)?));
            }
            *self.pem_buffer.borrow_mut() = Some(line.to_string());
            return Ok(None);
        }
        Ok(Some(self.scrub_line(line)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrubber(config: &Config) -> Scrubber {
        Scrubber::new(config.clone(), None, None, false).expect("scrubber")
    }

    fn scrub(config: &Config, text: &str) -> String {
        scrubber(config).scrub_text(text).expect("scrub")
    }

    #[test]
    fn pseudonymizes_common_entities() {
        let out = scrub(
            &Config::default(),
            "alice@acme.com 10.0.0.42 +48 501 234 567 4111 1111 1111 1111 123-45-6789",
        );
        assert!(out.contains("[EMAIL_1]"), "{out}");
        assert!(out.contains("[IP_1]"), "{out}");
        assert!(out.contains("[PHONE_1]"), "{out}");
        assert!(out.contains("[CARD_1]"), "{out}");
        assert!(out.contains("[SSN_1]"), "{out}");
        assert!(!out.contains("alice@acme.com"));
    }

    #[test]
    fn consistent_tokens_within_one_scrubber() {
        let s = scrubber(&Config::default());
        let out = s
            .scrub_text("alice@acme.com then alice@acme.com and bob@acme.com")
            .expect("scrub");
        assert_eq!(out, "[EMAIL_1] then [EMAIL_1] and [EMAIL_2]");
    }

    #[test]
    fn secrets_get_tokens() {
        let out = scrub(
            &Config::default(),
            concat!(
                "key AKIAIOSFODNN7EXAMPLE\n",
                "anthropic sk-ant-api03-1234567890abcdefghij\n",
                "openai sk-1234567890abcdefghij123456\n",
                "stripe sk_live_abcdefghijklmnop1234\n",
                "github ghp_1234567890abcdefABCDEF1234567890abcd\n",
                "auth Bearer abcdefghijklmnopqrstuvwxyz1234\n",
                "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c\n",
            ),
        );
        assert!(out.contains("[SECRET_1]"), "{out}");
        assert!(out.contains("[SECRET_2]"), "{out}");
        assert!(out.contains("[SECRET_3]"), "{out}");
        assert!(out.contains("[SECRET_4]"), "{out}");
        assert!(out.contains("[SECRET_5]"), "{out}");
        assert!(out.contains("[SECRET_6]"), "{out}");
        assert!(out.contains("[JWT_1]"), "{out}");
        assert!(!out.contains("AKIA"), "{out}");
        assert!(!out.contains("eyJ"), "{out}");
    }

    #[test]
    fn db_uri_masks_credentials_and_host() {
        let out = scrub(
            &Config::default(),
            "connect postgres://admin:s3cr3t@10.0.0.42:5432/prod for florian@piikill.com (v1.2.3)",
        );
        assert!(out.contains("[DB_URI_1]"), "{out}");
        assert!(out.contains("[EMAIL_1]"), "{out}");
        assert!(!out.contains("10.0.0.42"), "{out}");
        // The SemVer tail survives because of version-context suppression.
        assert!(out.contains("(v1.2.3)"), "{out}");
    }

    #[test]
    fn pem_block_masks_multiline() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let out = scrub(&Config::default(), &format!("before\n{pem}\nafter\n"));
        assert!(out.contains("[PRIVATE_KEY_1]"), "{out}");
        assert!(!out.contains("MIIEow"), "{out}");
        assert!(out.starts_with("before\n"));
        assert!(out.trim_end().ends_with("after"));
    }

    #[test]
    fn code_aware_allowlist_leaves_safe_values() {
        let code = concat!(
            "const endpoint = \"http://localhost:8080\";\n",
            "assert_eq!(addr, \"127.0.0.1\");\n",
            "let unspecified = \"0.0.0.0\";\n",
            "let v6 = \"::1\";\n",
            "contact@example.com // doc domain\n",
            "let version = \"1.2.3\";\n",
            "\"version\": \"10.0.1.2\",\n",
            "let sha = \"a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\";\n",
            "let id = \"550e8400-e29b-41d4-a716-446655440000\";\n",
            "@Override\n",
            "@ts-ignore\n",
            "std::vec::Vec::new();\n",
        );
        assert_eq!(scrub(&Config::default(), code), code);
    }

    #[test]
    fn user_path_is_masked() {
        let home = dirs::home_dir().expect("home");
        let input = format!("error at {}/src/main.rs:42", home.display());
        let out = scrub(&Config::default(), &input);
        assert!(out.contains("[USER_1]/src/main.rs:42"), "{out}");
        assert!(!out.contains(home.file_name().unwrap().to_string_lossy().as_ref()), "{out}");
    }

    #[test]
    fn custom_rules_apply_first() {
        let mut config = Config::default();
        config
            .custom_rules
            .rules
            .insert("customer_id".to_string(), "CUST-[0-9]{6}".to_string());
        let out = scrub(&config, "customer CUST-123456 ok");
        assert!(out.contains("[CUSTOMER_ID_1]"), "{out}");
    }

    #[test]
    fn regex_ignore_suppresses_lines() {
        let mut config = Config::default();
        config
            .allowlist
            .regex_ignore
            .push(r"^EMAIL=.*$".to_string());
        let out = scrub(&config, "EMAIL=alice@acme.com");
        assert_eq!(out, "EMAIL=alice@acme.com");
    }

    #[test]
    fn redact_mode() {
        let out = Scrubber::new(Config::default(), None, Some(GeneralMode::Redact), false)
            .expect("scrubber")
            .scrub_text("alice@acme.com 10.0.0.42")
            .expect("scrub");
        assert_eq!(out, "[REDACTED] [REDACTED]");
    }

    #[test]
    fn hash_mode_is_stable_and_short() {
        let out = Scrubber::new(Config::default(), None, Some(GeneralMode::Hash), false)
            .expect("scrubber")
            .scrub_text("alice@acme.com then alice@acme.com")
            .expect("scrub");
        let token = out.split(' ').next().expect("token").to_string();
        assert_eq!(out, format!("{token} then {token}"));
        assert!(token.starts_with("[EMAIL:") && token.ends_with(']'));
        assert_eq!(token.len(), "[EMAIL:aaaaaaaa]".len());
    }

    #[test]
    fn dry_run_highlights_without_tokens() {
        let s = Scrubber::new(Config::default(), None, None, true).expect("scrubber");
        let out = s.scrub_text("alice@acme.com").expect("scrub");
        assert!(out.contains("alice@acme.com"), "{out}");
        assert!(out.contains("EMAIL"), "{out}");
        assert!(!out.contains("[EMAIL_1]"), "{out}");
        assert_eq!(s.masked_count(), 1);
    }

    #[test]
    fn detector_toggles_disable_rules() {
        let mut config = Config::default();
        config.detectors.emails = false;
        let out = scrub(&config, "alice@acme.com");
        assert!(out.contains("alice@acme.com"), "{out}");
    }

    #[test]
    fn feed_line_buffers_pem_across_lines() {
        let s = Scrubber::new(Config::default(), None, None, false).expect("scrubber");
        assert_eq!(
            s.feed_line("-----BEGIN PRIVATE KEY-----").expect("feed"),
            None
        );
        assert_eq!(s.feed_line("MIIEowIBAAKCAQEA").expect("feed"), None);
        let token = s.feed_line("-----END PRIVATE KEY-----").expect("feed");
        assert_eq!(token.as_deref(), Some("[PRIVATE_KEY_1]"));
        let next = s.feed_line("alice@acme.com").expect("feed");
        assert_eq!(next.as_deref(), Some("[EMAIL_1]"));
    }

    #[test]
    fn feed_line_handles_inline_pem() {
        let s = Scrubber::new(Config::default(), None, None, false).expect("scrubber");
        let out = s
            .feed_line("key -----BEGIN RSA PRIVATE KEY-----abc-----END RSA PRIVATE KEY----- end")
            .expect("feed")
            .expect("some");
        assert!(out.contains("[PRIVATE_KEY_1]"), "{out}");
    }

    #[test]
    fn preserves_line_endings() {
        let input = "a@b.co\r\nplain\nlast";
        let out = scrub(&Config::default(), input);
        assert_eq!(out, "[EMAIL_1]\r\nplain\nlast");
    }
}
