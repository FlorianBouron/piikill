//! Config loading for `piikill`.
//!
//! The canonical schema lives in `~/.config/piikill/config.toml` (Section 5 of
//! the PRD). A missing file falls back to the defaults below without crashing.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GeneralMode {
    #[default]
    Pseudonymize,
    Redact,
    Hash,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct General {
    /// "pseudonymize" | "redact" | "hash"
    pub mode: GeneralMode,
    /// How long vault mappings stay valid, in hours.
    pub vault_ttl_hours: u64,
    /// Optional local NER tier (Phase 1+: parsed but not yet enforced).
    pub ner_enabled: bool,
}

impl Default for General {
    fn default() -> Self {
        Self {
            mode: GeneralMode::Pseudonymize,
            vault_ttl_hours: 24,
            ner_enabled: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Detectors {
    pub emails: bool,
    pub ip_addresses: bool,
    pub phone_numbers: bool,
    pub credit_cards: bool,
    pub secrets_and_keys: bool,
    pub system_paths: bool,
    pub db_uris: bool,
}

impl Default for Detectors {
    fn default() -> Self {
        Self {
            emails: true,
            ip_addresses: true,
            phone_numbers: true,
            credit_cards: true,
            secrets_and_keys: true,
            system_paths: true,
            db_uris: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Allowlist {
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub paths: Vec<String>,
    /// Extra regexes; a match anywhere suppresses scrubbing of that input line.
    pub regex_ignore: Vec<String>,
}

impl Default for Allowlist {
    fn default() -> Self {
        Self {
            domains: vec![
                "example.com".to_string(),
                "example.org".to_string(),
                "localhost".to_string(),
                "github.com".to_string(),
                "crates.io".to_string(),
                "npmjs.org".to_string(),
            ],
            ips: vec![
                "127.0.0.1".to_string(),
                "0.0.0.0".to_string(),
                "::1".to_string(),
            ],
            paths: Vec::new(),
            regex_ignore: vec![r"^[0-9a-f]{40}$".to_string()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomRules {
    /// Named regex rules to mask: `customer_id = "CUST-[0-9]{6}"`.
    #[serde(flatten)]
    pub rules: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rewrite {
    /// Commands whose first word matches are never wrapped into
    /// `piikill exec` by `piikill rewrite` (shell builtins and no-ops).
    pub skip_commands: Vec<String>,
    /// Regexes; a command matching any of them is never wrapped.
    pub skip_patterns: Vec<String>,
}

impl Default for Rewrite {
    fn default() -> Self {
        Self {
            skip_commands: ["cd", "pwd", "exit", "export", "source", "alias", "unset"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            skip_patterns: Vec::new(),
        }
    }
}

/// Top-level config matching Section 5 of the PRD.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub general: General,
    pub detectors: Detectors,
    pub allowlist: Allowlist,
    pub custom_rules: CustomRules,
    pub rewrite: Rewrite,
}

impl Config {
    /// Load the config from `~/.config/piikill/config.toml`.
    ///
    /// A missing file falls back to defaults, but unreadable or invalid
    /// files are errors: a TOML typo must never silently drop the user's
    /// allowlists or custom rules before scrubbed output is produced.
    pub fn load() -> anyhow::Result<Self> {
        Self::load_from(crate::paths::config_file())
    }

    /// Load from an explicit path (used by tests and `--config` plumbing).
    pub fn load_from(path: Option<std::path::PathBuf>) -> anyhow::Result<Self> {
        let path = match path {
            Some(p) => p,
            None => return Ok(Self::default()),
        };
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
        Self::parse(&raw)
    }

    /// Parse a config string. Unknown keys are ignored (forward-compatible);
    /// invalid TOML surfaces an error.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(raw)
            .map_err(|e| anyhow::anyhow!("invalid config: {}", e.message()))?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_prd_section_5() {
        let config = Config::default();
        assert_eq!(config.general.mode, GeneralMode::Pseudonymize);
        assert_eq!(config.general.vault_ttl_hours, 24);
        assert!(!config.general.ner_enabled);
        assert!(config.detectors.emails);
        assert!(config.detectors.db_uris);
        assert!(config.allowlist.ips.contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn parses_partial_config_with_defaults() {
        let config = Config::parse(
            r#"
            [general]
            vault_ttl_hours = 48

            [allowlist]
            domains = ["internal.corp"]
        "#,
        )
        .expect("partial config parses");
        assert_eq!(config.general.vault_ttl_hours, 48);
        assert_eq!(config.general.mode, GeneralMode::Pseudonymize);
        assert!(config.detectors.emails);
        assert_eq!(config.allowlist.domains, vec!["internal.corp".to_string()]);
        // built-in IP allowlist preserved even when user sets domains
        assert!(config.allowlist.ips.contains(&"0.0.0.0".to_string()));
    }

    #[test]
    fn parses_custom_rules() {
        let config = Config::parse(
            r#"
            [custom_rules]
            customer_id = "CUST-[0-9]{6}"
        "#,
        )
        .expect("custom rule parses");
        assert_eq!(
            config.custom_rules.rules.get("customer_id").map(String::as_str),
            Some("CUST-[0-9]{6}")
        );
    }

    #[test]
    fn parses_rewrite_section() {
        let config = Config::parse(
            r#"
            [rewrite]
            skip_commands = ["cd"]
            skip_patterns = ["^docker .*$"]
        "#,
        )
        .expect("rewrite section parses");
        assert_eq!(config.rewrite.skip_commands, vec!["cd".to_string()]);
        assert_eq!(config.rewrite.skip_patterns, vec!["^docker .*$".to_string()]);
    }

    #[test]
    fn rewrite_defaults_include_shell_builtins() {
        let config = Config::default();
        assert!(config.rewrite.skip_commands.contains(&"cd".to_string()));
        assert!(config.rewrite.skip_commands.contains(&"export".to_string()));
    }

    #[test]
    fn rejects_invalid_toml() {
        assert!(Config::parse("mode = [").is_err());
    }

    #[test]
    fn missing_file_yields_defaults() {
        let config = Config::load_from(None).expect("no path is fine");
        assert_eq!(config, Config::default());
    }

    #[test]
    fn loads_from_existing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[general]\nmode = \"redact\"\n").expect("write");
        let config = Config::load_from(Some(path)).expect("load");
        assert_eq!(config.general.mode, GeneralMode::Redact);
    }
}
