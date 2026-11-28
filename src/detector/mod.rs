//! Streaming scrubber: turns raw text into pseudonymized text with
//! session-stable tokens (`[EMAIL_1]`, `[IP_2]`, ...) backed by the vault.

pub mod rules;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use anyhow::{bail, Result};
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::config::{Config, GeneralMode};
use crate::vault::Vault;
use rules::{Rule, RuleSet, Validator};

/// Token labels reserved by built-in detectors; custom rules must not use
/// them, or `restore`/detector toggles would act on the wrong tokens.
const BUILTIN_LABELS: &[&str] = &[
    "EMAIL",
    "IP",
    "PHONE",
    "CARD",
    "IBAN",
    "SSN",
    "USER",
    "SECRET",
    "JWT",
    "DB_URI",
    "PRIVATE_KEY",
    "REDACTED",
];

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
            let label = validate_custom_name(name)?;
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
        })
    }

    /// Builds the `[USER_N]` rule for the current user's actual home
    /// directory (works for `/Users/<name>`, `/home/<name>`, `/root`,
    /// `/var/home/<name>`, `C:\Users\<name>`, ...).
    fn build_user_rule(config: &Config) -> Option<Rule> {
        let home = dirs::home_dir()?;
        let home_str = home.to_string_lossy().into_owned();
        // A root-level or pathless home would match far too much.
        if home.parent().is_none() || home_str.is_empty() {
            return None;
        }
        if config.allowlist.paths.contains(&home_str) {
            return None;
        }
        // Match the exact home directory followed by a path separator, any
        // other non-word character, or end of line — so `/rootfs` never
        // matches a home of `/root`. The delimiter (capture 2) is preserved.
        let pattern = format!(r"(?i)({})([^0-9A-Za-z_]|$)", regex::escape(&home_str));
        let regex = Regex::new(&pattern).ok()?;
        Some(Rule {
            name: "USER".to_string(),
            regex,
            capture: Some(1),
            validate: Validator::Always,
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
    pub fn detector_enabled(&self, name: &str) -> bool {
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
                if value.contains(':') {
                    // IPv6: reject candidates embedded inside a larger
                    // identifier (e.g. `std::vec::Vec` yields `ec::`); real
                    // addresses are delimited by non-identifier characters.
                    !text[..match_start]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_alphanumeric)
                } else {
                    // IPv4: suppress version-like contexts, but only when the
                    // preceding word actually denotes a version
                    // (`v1.2.3.4`, `version = "10.0.1.2"`) — not any word
                    // that merely ends in `v`/`ver` (`dev`, `server`).
                    let before = &text[..match_start];
                    let trimmed = before.trim_end_matches(|c: char| !c.is_alphanumeric());
                    let last_word: String = trimmed
                        .chars()
                        .rev()
                        .take_while(|c| c.is_alphanumeric())
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    let last_word = last_word.to_ascii_lowercase();
                    !matches!(last_word.as_str(), "v" | "ver" | "version")
                }
            }
            _ => true,
        }
    }

    /// Byte position of the next character boundary at or after `pos`.
    fn next_boundary(text: &str, pos: usize) -> usize {
        if pos >= text.len() {
            return text.len();
        }
        pos + text[pos..].chars().next().map_or(1, char::len_utf8)
    }

    /// Applies one rule to `text`, replacing every allowed match with a token.
    ///
    /// Uses position-based rescanning: an invalid candidate is skipped but
    /// must not swallow an overlapping valid match (e.g. a greedy phone
    /// candidate in front of a real credit-card number).
    fn apply_rule(&self, rule: &Rule, text: &mut String) -> Result<()> {
        if !self.detector_enabled(&rule.name) {
            return Ok(());
        }
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        let mut last = 0usize;
        let mut replaced = false;
        while let Some(caps) = rule.regex.captures_at(text, pos) {
            let whole = caps.get(0).expect("capture 0");
            if whole.as_str().is_empty() {
                // Empty matches can never be tokenized. Skip past them, but
                // stop at end-of-text where rescanning would return the same
                // empty match forever.
                if whole.start() >= text.len() {
                    break;
                }
                pos = Self::next_boundary(text, whole.start());
                continue;
            }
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
                // Advance by a whole character: a mid-codepoint position
                // would make `captures_at` panic.
                pos = Self::next_boundary(text, whole.start());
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
            GeneralMode::Redact => {
                if let Some(vault) = &self.vault {
                    vault.bump_stats(kind);
                }
                Ok("[REDACTED]".to_string())
            }
            GeneralMode::Hash => {
                if let Some(vault) = &self.vault {
                    vault.bump_stats(kind);
                }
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

    /// Collects custom-rule match spans over the original text.
    ///
    /// Spans are resolved for overlaps *before* tokens are inserted, so one
    /// custom rule's token can never be re-matched by another custom rule
    /// (which would produce nested `[[BETA_1]_1]` tokens).
    fn collect_custom_spans(&self, text: &str) -> Result<Vec<PendingSpan>> {
        let mut spans = Vec::new();
        for rule in &self.custom_rules {
            if !self.detector_enabled(&rule.name) {
                continue;
            }
            let mut pos = 0usize;
            while let Some(caps) = rule.regex.captures_at(text, pos) {
                let whole = caps.get(0).expect("capture 0");
                if whole.as_str().is_empty() {
                    // Empty matches can never be tokenized. Skip past them,
                    // but stop at end-of-text where rescanning would return
                    // the same empty match forever (e.g. custom rule `.*`).
                    if whole.start() >= text.len() {
                        break;
                    }
                    pos = Self::next_boundary(text, whole.start());
                    continue;
                }
                let span = rule.capture.and_then(|i| caps.get(i)).unwrap_or(whole);
                let value = span.as_str();
                if value.is_empty() {
                    // Empty capture inside a nonempty match: skip it; the
                    // nonempty `whole` guarantees forward progress.
                    pos = Self::next_boundary(text, whole.start());
                    continue;
                }
                if rule.validate.validate(value)
                    && self.allow(&rule.name, value, text, whole.start())
                {
                    spans.push(PendingSpan {
                        start: span.start(),
                        end: span.end(),
                        name: rule.name.clone(),
                        value: value.to_string(),
                    });
                    pos = span.end();
                } else {
                    pos = Self::next_boundary(text, whole.start());
                }
            }
        }
        Ok(spans)
    }

    /// Scrubs one line (no PEM block buffering).
    fn scrub_line(&self, line: &str, generated_tokens: &[String]) -> Result<String> {
        if self.is_line_ignored(line) {
            return Ok(if self.dry_run {
                line.to_string()
            } else {
                escape_existing_tokens_except(line, generated_tokens)
            });
        }
        let mut text = line.to_string();
        // Custom rules win over built-ins and never nest into each other.
        // Match against the caller's original text so patterns and vault
        // values never contain scrub's marker-escaping syntax.
        let pending = self.collect_custom_spans(&text)?;
        if !pending.is_empty() {
            // Leftmost match wins; stable sort preserves config order for
            // equal starts.
            let mut sorted = pending;
            sorted.sort_by_key(|span| span.start);
            let mut picked: Vec<&PendingSpan> = Vec::new();
            let mut last_end = 0usize;
            for span in &sorted {
                if span.start >= last_end {
                    last_end = span.end;
                    picked.push(span);
                }
            }
            let mut out = String::with_capacity(text.len());
            let mut last = 0usize;
            for span in picked {
                let token = self.token_for(&span.name, &span.value)?;
                let literal = &text[last..span.start];
                if self.dry_run {
                    out.push_str(literal);
                } else {
                    out.push_str(&escape_existing_tokens_except(literal, generated_tokens));
                }
                out.push_str(&token);
                last = span.end;
            }
            let literal = &text[last..];
            if self.dry_run {
                out.push_str(literal);
            } else {
                out.push_str(&escape_existing_tokens_except(literal, generated_tokens));
            }
            text = out;
        } else if !self.dry_run {
            // No custom match owns any text, so escape the complete literal
            // line before built-in rules inspect or replace it.
            text = escape_existing_tokens_except(&text, generated_tokens);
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

    /// Scrubs a complete text blob (PEM blocks, then line rules).
    pub fn scrub_text(&self, text: &str) -> Result<String> {
        // Pass 1: multi-line PEM blocks (honors the secrets toggle).
        let mut with_pem = String::with_capacity(text.len());
        let mut last = 0usize;
        let mut pem_tokens = Vec::new();
        if self.detector_enabled("PRIVATE_KEY") {
            for m in rules::pem_regex().find_iter(text) {
                let token = self.token_for("PRIVATE_KEY", m.as_str())?;
                with_pem.push_str(&text[last..m.start()]);
                pem_tokens.push(token.clone());
                with_pem.push_str(&token);
                last = m.end();
            }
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
            out.push_str(&self.scrub_line(body, &pem_tokens)?);
            out.push_str(ending);
        }
        Ok(out)
    }
}

/// A match collected by [`Scrubber::collect_custom_spans`], tokenized only
/// after overlap resolution.
struct PendingSpan {
    start: usize,
    end: usize,
    name: String,
    value: String,
}

/// Escapes text that would otherwise be confused with scrub output during
/// `restore`, so that `restore_text` decodes *only* escapes introduced by
/// scrubbing:
///
/// 1. every literal `⟦` in the input is doubled (`⟦EMAIL_1⟧` →
///    `⟦⟦EMAIL_1⟧`), so a single-`⟦` opener in the output can only come
///    from scrub itself — including input that literally contains our own
///    escape format like `⟦T=EMAIL_1=⟧`;
/// 2. token-shaped literals (`[EMAIL_1]`) are then tagged `⟦T=EMAIL_1=⟧`
///    so `restore` returns them as-is instead of trying to decrypt them.
///
/// `restore_text` decodes both forms in one left-to-right scan and inserts
/// decrypted values verbatim (never re-processing them).
fn escape_existing_tokens_except(text: &str, generated_tokens: &[String]) -> String {
    static TOKEN_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    // Pass 1: double literal escape markers. Must run before tagging so the
    // tag pass's own `⟦` openers are never doubled.
    let doubled = text.replace('⟦', "⟦⟦");
    // Pass 2: tag token-shaped literals.
    let token_re = TOKEN_RE.get_or_init(|| {
        Regex::new(r"\[(?<label>[A-Z][A-Z0-9_]*)_(?<idx>[0-9]+)\]").expect("valid token regex")
    });
    token_re
        .replace_all(&doubled, |caps: &regex::Captures<'_>| {
            if generated_tokens.iter().any(|token| token == &caps[0]) {
                caps[0].to_string()
            } else {
                format!("⟦T={}_{}=⟧", &caps["label"], &caps["idx"])
            }
        })
        .into_owned()
}

/// Line-oriented wrapper around [`Scrubber`] for streaming a child's output.
///
/// Each stream (stdout/stderr) gets its own `LineScrubber` so PEM blocks on
/// one stream never swallow lines from the other. At end-of-stream, call
/// [`LineScrubber::flush`] to safely emit any unterminated PEM block.
pub struct LineScrubber<'a> {
    scrubber: &'a Scrubber,
    pem: Option<String>,
}

impl<'a> LineScrubber<'a> {
    pub fn new(scrubber: &'a Scrubber) -> Self {
        Self {
            scrubber,
            pem: None,
        }
    }

    /// Feeds one line (without its line ending); returns `None` while
    /// buffering a PEM block.
    pub fn feed(&mut self, line: &str) -> Result<Option<String>> {
        if let Some(buf) = self.pem.as_mut() {
            buf.push('\n');
            buf.push_str(line);
            if line.contains("-----END") && line.contains("PRIVATE KEY") {
                let block = self.pem.take().expect("buffer checked above");
                return Ok(Some(self.scrubber.scrub_text(&block)?));
            }
            return Ok(None);
        }
        if self.scrubber.detector_enabled("PRIVATE_KEY")
            && line.contains("-----BEGIN")
            && line.contains("PRIVATE KEY")
        {
            if rules::pem_regex().is_match(line) {
                // BEGIN and END on the same line: scrub it as one unit.
                return Ok(Some(self.scrubber.scrub_text(line)?));
            }
            self.pem = Some(line.to_string());
            return Ok(None);
        }
        Ok(Some(self.scrubber.scrub_text(line)?))
    }

    /// Emits any still-buffered PEM block at end-of-stream.
    ///
    /// An unterminated block may still contain key material, so it is masked
    /// wholesale with a reversible `[PRIVATE_KEY_N]` token instead of being
    /// printed unchanged — ordinary line rules cannot match a block whose
    /// closing marker never arrived.
    pub fn flush(&mut self) -> Result<Option<String>> {
        match self.pem.take() {
            Some(block) => Ok(Some(self.scrubber.token_for("PRIVATE_KEY", &block)?)),
            None => Ok(None),
        }
    }
}

/// Validates a custom rule name: `restore` and the detector toggles require
/// `[A-Za-z][A-Za-z0-9_]*` labels, and built-in token labels are reserved.
fn validate_custom_name(name: &str) -> anyhow::Result<String> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        bail!("invalid custom rule name {name:?}: must match [A-Za-z][A-Za-z0-9_]* (max 64 chars)");
    }
    let label = name.to_ascii_uppercase();
    if BUILTIN_LABELS.contains(&label.as_str()) {
        bail!("custom rule name {name:?} collides with the built-in {label} token label");
    }
    Ok(label)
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
        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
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
        assert!(
            !out.contains(home.file_name().unwrap().to_string_lossy().as_ref()),
            "{out}"
        );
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
        let mut ls = LineScrubber::new(&s);
        assert_eq!(ls.feed("-----BEGIN PRIVATE KEY-----").expect("feed"), None);
        assert_eq!(ls.feed("MIIEowIBAAKCAQEA").expect("feed"), None);
        let token = ls.feed("-----END PRIVATE KEY-----").expect("feed");
        assert_eq!(token.as_deref(), Some("[PRIVATE_KEY_1]"));
        let next = ls.feed("alice@acme.com").expect("feed");
        assert_eq!(next.as_deref(), Some("[EMAIL_1]"));
    }

    #[test]
    fn feed_line_handles_inline_pem() {
        let s = Scrubber::new(Config::default(), None, None, false).expect("scrubber");
        let mut ls = LineScrubber::new(&s);
        let out = ls
            .feed("key -----BEGIN RSA PRIVATE KEY-----abc-----END RSA PRIVATE KEY----- end")
            .expect("feed")
            .expect("some");
        assert!(out.contains("[PRIVATE_KEY_1]"), "{out}");
    }

    #[test]
    fn feed_flushes_unterminated_pem_at_eof() {
        let s = Scrubber::new(Config::default(), None, None, false).expect("scrubber");
        let mut ls = LineScrubber::new(&s);
        assert_eq!(ls.feed("-----BEGIN PRIVATE KEY-----").expect("feed"), None);
        // A truncated key must not be printed: it is masked reversibly.
        let flushed = ls.flush().expect("flush").expect("some");
        assert_eq!(flushed, "[PRIVATE_KEY_1]");
        // Subsequent lines scrub normally after the flush.
        let next = ls.feed("alice@acme.com").expect("feed");
        assert_eq!(next.as_deref(), Some("[EMAIL_1]"));
    }

    #[test]
    fn custom_rule_that_matches_empty_terminates() {
        // `.*` also produces an empty match at end-of-line; the scan must
        // terminate instead of hanging, and the nonempty match is tokenized.
        let mut config = Config::default();
        config
            .custom_rules
            .rules
            .insert("everything".to_string(), ".*".to_string());
        let out = scrub(&config, "abc");
        assert_eq!(out, "[EVERYTHING_1]");
        // Empty-only line terminates with no output change.
        assert_eq!(scrub(&config, "\n"), "\n");
    }

    #[test]
    fn optional_custom_rule_still_finds_later_matches() {
        // An optional group matches empty at the start of the line; the scan
        // must skip past it and still tokenize the real value later.
        let mut config = Config::default();
        config
            .custom_rules
            .rules
            .insert("cust_id".to_string(), "(?:CUST-[0-9]{6})?".to_string());
        let out = scrub(&config, "customer CUST-123456");
        assert!(out.contains("[CUST_ID_1]"), "{out}");
        assert!(!out.contains("CUST-123456"), "{out}");
        // A line with no real value passes through unchanged.
        assert_eq!(scrub(&config, "nothing here"), "nothing here");
    }

    #[test]
    fn pem_toggle_disables_private_key_detection() {
        let mut config = Config::default();
        config.detectors.secrets_and_keys = false;
        let out = scrub(
            &config,
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
        );
        assert!(out.contains("PRIVATE KEY"), "{out}");
        assert!(!out.contains("[PRIVATE_KEY_1]"), "{out}");
    }

    #[test]
    fn existing_token_text_is_escaped_and_restorable() {
        let out = scrub(&Config::default(), "[EMAIL_1] alice@acme.com");
        assert!(out.contains("⟦T=EMAIL_1=⟧"), "{out}");
        assert!(out.contains("[EMAIL_1]"), "{out}");
        assert_eq!(out.matches("[EMAIL_1]").count(), 1, "{out}");
        // Pre-existing `⟦EMAIL_1⟧` marker text: only its opener is doubled,
        // so it can never be mistaken for a scrub-introduced escape.
        let out = scrub(&Config::default(), "⟦EMAIL_1⟧ alice@acme.com");
        assert!(out.contains("⟦⟦EMAIL_1⟧"), "{out}");
        assert!(out.contains("[EMAIL_1]"), "{out}");
        // Literal text shaped exactly like our own escape format is doubled
        // too: restore can then decode only scrub-introduced escapes.
        let out = scrub(&Config::default(), "⟦T=EMAIL_1=⟧");
        assert_eq!(out, "⟦⟦T=EMAIL_1=⟧");
    }

    #[test]
    fn dry_run_does_not_escape_tokens() {
        let s = Scrubber::new(Config::default(), None, None, true).expect("scrubber");
        let out = s.scrub_text("[EMAIL_1] alice@acme.com").expect("scrub");
        assert!(
            out.contains("[EMAIL_1]") && out.contains("alice@acme.com"),
            "{out}"
        );
        assert!(!out.contains('⟦'), "{out}");
    }

    #[test]
    fn version_words_are_matched_exactly() {
        // Whole-word version annotations suppress masking...
        assert_eq!(scrub(&Config::default(), "v10.0.0.42"), "v10.0.0.42");
        assert_eq!(
            scrub(&Config::default(), "\"version\": \"10.0.1.2\","),
            "\"version\": \"10.0.1.2\","
        );
        // ...but words that merely end in `v`/`ver` do not.
        assert!(scrub(&Config::default(), "dev 10.0.0.42").contains("[IP_1]"));
        assert!(scrub(&Config::default(), "env=10.0.0.42").contains("[IP_1]"));
        assert!(scrub(&Config::default(), "server: 10.0.0.42").contains("[IP_1]"));
    }

    #[test]
    fn ipv6_short_forms_and_boundaries() {
        // Valid addresses not in the allowlist are masked...
        assert!(scrub(&Config::default(), "addr fd::1").contains("[IP_1]"));
        assert!(scrub(&Config::default(), "1:2:3:4:5:6::7").contains("[IP_1]"));
        // ...but Rust-style `::` paths embedded in identifiers are not.
        assert_eq!(
            scrub(&Config::default(), "std::vec::Vec::new();"),
            "std::vec::Vec::new();"
        );
        assert_eq!(
            scrub(&Config::default(), "use foo::bar::Baz;"),
            "use foo::bar::Baz;"
        );
    }

    #[test]
    fn custom_rules_never_nest_tokens() {
        let mut config = Config::default();
        config
            .custom_rules
            .rules
            .insert("alpha".to_string(), "foo".to_string());
        config
            .custom_rules
            .rules
            .insert("beta".to_string(), "ALPHA".to_string());
        // Sequential application would match `ALPHA` inside `[ALPHA_1]` and
        // produce `[[BETA_1]_1]`; the single pass must not.
        let out = scrub(&config, "foo");
        assert_eq!(out, "[ALPHA_1]");
    }

    #[test]
    fn custom_rule_names_are_validated() {
        let mut config = Config::default();
        config
            .custom_rules
            .rules
            .insert("2fa".to_string(), "TOTP-[0-9]{6}".to_string());
        assert!(Scrubber::new(config, None, None, false).is_err());

        let mut config = Config::default();
        config
            .custom_rules
            .rules
            .insert("email".to_string(), "foo".to_string());
        assert!(Scrubber::new(config, None, None, false).is_err());
    }

    #[test]
    fn preserves_line_endings() {
        let input = "a@b.co\r\nplain\nlast";
        let out = scrub(&Config::default(), input);
        assert_eq!(out, "[EMAIL_1]\r\nplain\nlast");
    }
}
