//! Pre-compiled detection rules for the deterministic scrubbing tier.
//!
//! Each [`Rule`] pairs a compiled regex with a token label (e.g. `EMAIL`)
//! and a validator that eliminates false positives (Luhn, IBAN mod-97,
//! octet checks, E.164 digit counts, ...).
//!
//! [`rules()`] builds the [`RuleSet`] exactly once per process; candidate
//! rules for a chunk are prefiltered with [`aho_corasick`] so the expensive
//! regexes only run when their trigger substrings are present.

use std::net::Ipv4Addr;
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use regex::Regex;

/// Checks a regex match candidate; returning `false` suppresses masking.
pub enum Validator {
    Always,
    Ipv4,
    Ipv6,
    Email,
    Phone,
    Card,
    Ssn,
    Iban,
    /// Only matches the given username (used for the `[USER_N]` path rule).
    UserExact(String),
}

impl Validator {
    pub fn validate(&self, s: &str) -> bool {
        match self {
            Self::Always => true,
            Self::Ipv4 => valid_ipv4(s),
            Self::Ipv6 => valid_ipv6_candidate(s),
            Self::Email => valid_email(s),
            Self::Phone => valid_phone(s),
            Self::Card => valid_card(s),
            Self::Ssn => valid_ssn(s),
            Self::Iban => valid_iban(s),
            Self::UserExact(expected) => s.eq_ignore_ascii_case(expected),
        }
    }
}

pub struct Rule {
    /// Token label, e.g. `EMAIL` in `[EMAIL_1]`.
    pub name: String,
    pub regex: Regex,
    /// Capture group holding the sensitive value (`None` = whole match).
    pub capture: Option<usize>,
    pub validate: Validator,
}

pub struct RuleSet {
    pub rules: Vec<Rule>,
    ac: AhoCorasick,
    /// `(aho-corasick pattern index, rule index)`.
    trigger_map: Vec<(usize, usize)>,
    /// Rules whose regex must always run (no reliable trigger substring).
    always: Vec<usize>,
}

const PEM: &str = r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----";
const DB_URI: &str = r#"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql)://[^\s:@/]*:[^\s@/]+@[^\s,;)"'<>]+"#;
const JWT: &str = r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*";
const AWS: &str = r"\bAKIA[0-9A-Z]{16}\b";
const ANTHROPIC: &str = r"\bsk-ant-[A-Za-z0-9_-]{20,}";
const OPENAI: &str = r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}";
const STRIPE: &str = r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}";
const GITHUB: &str = r"\b(?:gh[posur]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})";
const CLOUDFLARE: &str =
    r#"(?i)\b(?:cf|cloudflare)[A-Za-z0-9_-]*[=:]\s*["']?([A-Za-z0-9_-]{40})["']?"#;
const BEARER: &str = r"\b[Bb]earer\s+([A-Za-z0-9\-_.~+/=]{16,})";
const EMAIL: &str = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+";
// Structured card layout (e.g. `4111 1111 1111 1111`, Amex 4-4-4-3). Being
// group-anchored, it cannot greedily swallow digits from an adjacent number,
// which a single greedy `(?:\d[ -]?){13,19}` pattern would do.
const CARD_GROUPED: &str = r"\b(?:[0-9]{4}[ -]){3}[0-9]{1,7}\b";
// Compact form (`4111111111111111`); Luhn validation filters false positives.
const CARD_COMPACT: &str = r"\b[0-9]{13,19}\b";
const IBAN: &str = r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7} ?[A-Z0-9]{1,3}\b";
const SSN: &str = r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b";
const PHONE: &str = r"\+[0-9]{1,3}(?:[ ().-]{0,2}[0-9]{1,4}){1,6}";
const IPV4: &str = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b";
const IPV6: &str = r"[0-9A-Fa-f:]{2,45}";

/// Single-line PEM regex reused by the streaming scrubber.
pub fn pem_regex() -> &'static Regex {
    static PEM_RE: OnceLock<Regex> = OnceLock::new();
    PEM_RE.get_or_init(|| Regex::new(PEM).expect("valid PEM regex"))
}

fn rule(name: &str, pattern: &str, capture: Option<usize>, validate: Validator) -> Rule {
    Rule {
        name: name.to_string(),
        regex: Regex::new(pattern).unwrap_or_else(|e| panic!("invalid regex for {name}: {e}")),
        capture,
        validate,
    }
}

fn valid_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

fn valid_ipv6_candidate(s: &str) -> bool {
    if !s.contains(':') {
        return false;
    }
    // `::`-compressed forms must be at least the length of `::1`, and must
    // contain at least one group of 3+ hex digits; full forms need 8 groups
    // (7 colons). This keeps code identifiers such as `d::` (from
    // `std::vec::Vec`) or `ec::` from being mistaken for IPv6 addresses.
    let colons = s.matches(':').count();
    if s.contains("::") {
        if s.len() < 4 {
            return false;
        }
        let longest_group = s
            .split(':')
            .filter(|g| !g.is_empty())
            .map(str::len)
            .max()
            .unwrap_or(0);
        if longest_group < 3 {
            return false;
        }
    } else if colons < 7 {
        return false;
    }
    s.parse::<std::net::Ipv6Addr>().is_ok()
}

fn valid_email(s: &str) -> bool {
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
}

fn digits_of(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn valid_phone(s: &str) -> bool {
    (7..=15).contains(&digits_of(s).len())
}

fn luhn_ok(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let Some(mut d) = ch.to_digit(10) else {
            return false;
        };
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn valid_card(s: &str) -> bool {
    let digits = digits_of(s);
    (13..=19).contains(&digits.len()) && luhn_ok(&digits)
}

fn valid_ssn(s: &str) -> bool {
    let mut parts = s.split('-');
    let (Some(area), Some(group)) = (parts.next(), parts.next()) else {
        return false;
    };
    let Some(serial) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    if area == "000" || area == "666" || area.starts_with('9') {
        return false;
    }
    group != "00" && serial != "0000"
}

/// IBAN mod-97 (ISO 7064) checksum validation.
fn valid_iban(s: &str) -> bool {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let rearranged: String = format!("{}{}", &compact[4..], &compact[..4]);
    let mut remainder: u32 = 0;
    for ch in rearranged.chars() {
        match ch {
            '0'..='9' => remainder = (remainder * 10 + (u32::from(ch) - u32::from('0'))) % 97,
            'A'..='Z' => {
                let v = u32::from(ch) - u32::from('A') + 10;
                remainder = (remainder * 100 + v) % 97;
            }
            _ => return false,
        }
    }
    remainder == 1
}

/// Trigger substrings per rule; an empty list means "always run".
const TRIGGERS: &[&[&str]] = &[
    &["-----BEGIN"],                       // PEM
    &["://"],                              // DB_URI
    &["eyJ"],                              // JWT
    &["AKIA"],                             // AWS
    &["sk-ant"],                           // ANTHROPIC
    &["sk-"],                              // OPENAI
    &["sk_", "rk_"],                       // STRIPE
    &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"], // GITHUB
    &["cf", "CF", "Cf", "cloudflare", "Cloudflare", "CLOUDFLARE"], // CLOUDFLARE
    &["earer"],                            // BEARER
    &["@"],                                // EMAIL
    &[],                                   // CARD (grouped)
    &[],                                   // CARD (compact)
    &[],                                   // IBAN
    &[],                                   // SSN
    &["+"],                                // PHONE
    &[],                                   // IPV4
    &[],                                   // IPV6
];

fn build() -> RuleSet {
    let rules = vec![
        rule("PRIVATE_KEY", PEM, None, Validator::Always),
        rule("DB_URI", DB_URI, None, Validator::Always),
        rule("JWT", JWT, None, Validator::Always),
        rule("SECRET", AWS, None, Validator::Always),
        rule("SECRET", ANTHROPIC, None, Validator::Always),
        rule("SECRET", OPENAI, None, Validator::Always),
        rule("SECRET", STRIPE, None, Validator::Always),
        rule("SECRET", GITHUB, None, Validator::Always),
        rule("SECRET", CLOUDFLARE, Some(1), Validator::Always),
        rule("SECRET", BEARER, Some(1), Validator::Always),
        rule("EMAIL", EMAIL, None, Validator::Email),
        rule("CARD", CARD_GROUPED, None, Validator::Card),
        rule("CARD", CARD_COMPACT, None, Validator::Card),
        rule("IBAN", IBAN, None, Validator::Iban),
        rule("SSN", SSN, None, Validator::Ssn),
        rule("PHONE", PHONE, None, Validator::Phone),
        rule("IP", IPV4, None, Validator::Ipv4),
        rule("IP", IPV6, None, Validator::Ipv6),
    ];
    debug_assert_eq!(TRIGGERS.len(), rules.len(), "trigger table out of sync");

    let mut patterns: Vec<&str> = Vec::new();
    let mut trigger_map = Vec::new();
    let mut always = Vec::new();
    for (ri, triggers) in TRIGGERS.iter().enumerate() {
        if triggers.is_empty() {
            always.push(ri);
        }
        for trigger in *triggers {
            trigger_map.push((patterns.len(), ri));
            patterns.push(trigger);
        }
    }
    let ac = AhoCorasick::new(patterns).expect("aho-corasick build");
    RuleSet { rules, ac, trigger_map, always }
}

pub fn rules() -> &'static RuleSet {
    static RULES: OnceLock<RuleSet> = OnceLock::new();
    RULES.get_or_init(build)
}

impl RuleSet {
    /// Indices of rules worth running on `chunk`, in priority order.
    pub fn candidates(&self, chunk: &str) -> Vec<usize> {
        let mut active = vec![false; self.rules.len()];
        for m in self.ac.find_iter(chunk) {
            let pattern = m.pattern().as_usize();
            for &(pi, ri) in &self.trigger_map {
                if pi == pattern {
                    active[ri] = true;
                }
            }
        }
        let mut out = self.always.clone();
        for (ri, on) in active.iter().enumerate() {
            if *on && !out.contains(&ri) {
                out.push(ri);
            }
        }
        out.sort_unstable();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_accepts_valid_test_cards() {
        assert!(luhn_ok("4111111111111111"));
        assert!(luhn_ok("5500005555555559"));
        assert!(!luhn_ok("4111111111111112"));
    }

    #[test]
    fn card_validator_rejects_luhn_failures_and_short_numbers() {
        assert!(valid_card("4111 1111 1111 1111"));
        assert!(!valid_card("4111 1111 1111 1112"));
        assert!(!valid_card("1234567890123"));
    }

    #[test]
    fn ipv4_validator_rejects_out_of_range_octets() {
        assert!(valid_ipv4("10.0.0.42"));
        assert!(!valid_ipv4("256.1.1.1"));
        assert!(!valid_ipv4("1.2.3"));
    }

    #[test]
    fn ipv6_validator_rejects_rust_paths_and_times() {
        // `::1` is a valid IPv6 address but has no 3+ digit group; it is kept
        // safe by the built-in allowlist (loopback is never masked).
        assert!(valid_ipv6_candidate("2001:db8::1"));
        assert!(valid_ipv6_candidate("fe80::1"));
        assert!(!valid_ipv6_candidate("::1"));
        assert!(valid_ipv6_candidate("2001:0db8:85a3:0000:0000:8a2e:0370:7334"));
        assert!(!valid_ipv6_candidate("d::")); // Rust module path fragment
        assert!(!valid_ipv6_candidate("ec::")); // from `std::vec::Vec`
        assert!(!valid_ipv6_candidate("10:22:33")); // timestamp
        assert!(!valid_ipv6_candidate("a1:b2:c3:d4:e5:f6")); // MAC address
        assert!(!valid_ipv6_candidate("ABCDEF::1")); // group too long
    }

    #[test]
    fn email_validator_requires_alphabetic_tld() {
        assert!(valid_email("alice@acme.com"));
        assert!(!valid_email("a@10.0.0.42"));
        assert!(!valid_email("@acme.com"));
    }

    #[test]
    fn phone_validator_checks_digit_count() {
        assert!(valid_phone("+48 501 234 567"));
        assert!(valid_phone("+1 (555) 123-4567"));
        assert!(!valid_phone("+1 234"));
    }

    #[test]
    fn ssn_validator_enforces_area_group_serial_rules() {
        assert!(valid_ssn("123-45-6789"));
        assert!(!valid_ssn("000-45-6789"));
        assert!(!valid_ssn("666-45-6789"));
        assert!(!valid_ssn("900-45-6789"));
        assert!(!valid_ssn("123-00-6789"));
        assert!(!valid_ssn("123-45-0000"));
    }

    #[test]
    fn iban_validator_passes_known_samples() {
        assert!(valid_iban("GB82WEST12345698765432"));
        assert!(valid_iban("DE89 3704 0044 0532 0130 00"));
        assert!(!valid_iban("GB82WEST12345698765433"));
        assert!(!valid_iban("ABCDEFGHIJKLMNOP"));
    }

    #[test]
    fn candidates_prefilter_skips_irrelevant_rules() {
        let set = rules();
        let candidates = set.candidates("plain text line");
        // Rules with empty trigger lists always run; others must not.
        for (ri, rule) in set.rules.iter().enumerate() {
            let always = matches!(
                rule.name.as_str(),
                "CARD" | "IBAN" | "SSN" | "IP"
            );
            assert_eq!(candidates.contains(&ri), always, "rule {}", rule.name);
        }
    }

    #[test]
    fn candidates_include_triggered_rules() {
        let set = rules();
        let names: Vec<&str> = set
            .candidates("mail me at a@b.co or run http://x")
            .into_iter()
            .map(|ri| set.rules[ri].name.as_str())
            .collect();
        assert!(names.contains(&"EMAIL"));
        assert!(names.contains(&"DB_URI"));
    }
}
