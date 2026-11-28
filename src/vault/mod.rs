//! Encrypted, session-scoped mapping vault.
//!
//! Raw values are stored in SQLite at `~/.local/share/piikill/vault.db`,
//! encrypted with XChaCha20-Poly1305 under a 256-bit key kept in the OS
//! keychain (fallback: a `0600` keyfile). Every decrypted buffer is wrapped
//! in [`Zeroizing`] and wiped on drop. The vault never performs network I/O.

mod error;
mod key;

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub use error::VaultError;

use chacha20poly1305::aead::generic_array::GenericArray;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::paths;

const NONCE_LEN: usize = 24;

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS mappings (
    kind       TEXT    NOT NULL,
    raw_hash   BLOB    NOT NULL,
    raw_enc    BLOB    NOT NULL,
    token      TEXT    NOT NULL,
    idx        INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (kind, raw_hash)
);
CREATE TABLE IF NOT EXISTS counters (
    kind TEXT PRIMARY KEY,
    last INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS stats (
    kind  TEXT PRIMARY KEY,
    count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    kind    TEXT    NOT NULL,
    summary TEXT    NOT NULL
);
"#;

/// Enforces unique token identities so two processes can never map the same
/// `[KIND_idx]` to different values. Applied separately so legacy databases
/// with (historically impossible) duplicates can still open.
const UNIQUE_IDX_SCHEMA: &str =
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_mappings_kind_idx ON mappings (kind, idx);";

pub struct Vault {
    conn: Connection,
    key: Zeroizing<Vec<u8>>,
    ttl_hours: u64,
    /// In-memory hot cache: `(kind, keyed_hash) -> (token, expires_at_millis)`.
    /// Avoids per-occurrence SQL round trips during streaming scrubs.
    seen: Cache,
    /// Occurrence counters buffered in memory and flushed to `stats` in bulk.
    stats_buf: RefCell<HashMap<String, u64>>,
}

type Cache = RefCell<HashMap<(String, Vec<u8>), (String, i64)>>;

impl Vault {
    /// Opens (or creates) the default vault with the default TTL.
    ///
    /// Overridable for tests and CI:
    /// - `PIIKILL_VAULT_DB` — explicit database path
    /// - `PIIKILL_VAULT_KEY` — 64 hex chars; skips keychain/keyfile entirely
    pub fn open_default(ttl_hours: u64) -> Result<Vault, VaultError> {
        let db_path = std::env::var_os("PIIKILL_VAULT_DB")
            .map(PathBuf::from)
            .or_else(|| paths::data_dir().map(|d| d.join("vault.db")))
            .ok_or_else(|| VaultError::Key("cannot determine data directory".to_string()))?;
        // A pre-existing vault must never be paired with a freshly generated
        // key: without the original key its values are undecryptable.
        let vault_exists = db_path.exists();
        let key = key::load_or_create(vault_exists)?;
        Self::open_with_key(&db_path, key.as_slice(), ttl_hours)
    }

    /// Opens a vault with an explicit, injected key. Tests use this with a
    /// temporary directory so the macOS Keychain is never touched.
    pub fn open_with_key(
        db_path: &Path,
        key: &[u8],
        ttl_hours: u64,
    ) -> Result<Vault, VaultError> {
        if key.len() != 32 {
            return Err(VaultError::Key("key must be exactly 32 bytes".to_string()));
        }
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(SCHEMA)?;
        if conn.execute_batch(UNIQUE_IDX_SCHEMA).is_err() {
            // Legacy database with duplicate (kind, idx) rows; keep going —
            // the IMMEDIATE-transaction allocation below prevents new ones.
        }
        Ok(Self {
            conn,
            key: Zeroizing::new(key.to_vec()),
            ttl_hours,
            seen: RefCell::new(HashMap::new()),
            stats_buf: RefCell::new(HashMap::new()),
        })
    }

    /// Returns the token for `raw`, creating a mapping on first sight.
    /// Identical values always map to the same token while the TTL holds.
    /// Hot values are served from an in-memory cache to keep streaming scrubs
    /// free of per-occurrence SQL round trips.
    ///
    /// New mappings are allocated inside a single `BEGIN IMMEDIATE`
    /// transaction (counter read + mapping insert + counter update), so
    /// concurrent `piikill` processes can never assign the same
    /// `[KIND_idx]` to different values.
    pub fn get_or_insert(&self, kind: &str, raw: &str) -> Result<String, VaultError> {
        let raw_hash = keyed_hash(&self.key, raw);
        let now = chrono::Utc::now().timestamp_millis();
        let cache_key = (kind.to_string(), raw_hash.clone());
        let expires = now.saturating_add((self.ttl_hours as i64).saturating_mul(3_600_000));

        if let Some((token, expires)) = self.seen.borrow().get(&cache_key)
            && *expires > now
        {
            self.bump_stats(kind);
            return Ok(token.clone());
        }

        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(VaultError::Sqlite)?;
        let outcome = self.allocate_token(kind, raw, &raw_hash, expires);
        if outcome.is_err() {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
        // Cache the mapping's *actual* expiry (a pre-existing row keeps its
        // own deadline), so a long-running scrub never keeps emitting a token
        // whose restore-side lookup has already expired.
        let (token, actual_expiry) = outcome?;
        self.seen
            .borrow_mut()
            .insert(cache_key, (token.clone(), actual_expiry));
        self.bump_stats(kind);
        Ok(token)
    }

    /// Counter read + mapping insert + counter update, all inside the open
    /// `BEGIN IMMEDIATE` transaction; commits before returning the token and
    /// its actual `expires_at` (existing mappings keep their own deadline).
    fn allocate_token(
        &self,
        kind: &str,
        raw: &str,
        raw_hash: &[u8],
        expires: i64,
    ) -> Result<(String, i64), VaultError> {
        let now = chrono::Utc::now().timestamp_millis();
        let existing: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT token, expires_at FROM mappings WHERE kind = ?1 AND raw_hash = ?2",
                params![kind, raw_hash],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((token, existing_expiry)) = existing {
            if existing_expiry > now {
                self.conn.execute_batch("COMMIT").map_err(VaultError::Sqlite)?;
                return Ok((token, existing_expiry));
            }
            self.conn.execute(
                "DELETE FROM mappings WHERE kind = ?1 AND raw_hash = ?2",
                params![kind, raw_hash],
            )?;
        }

        let next: i64 = self
            .conn
            .query_row("SELECT last FROM counters WHERE kind = ?1", params![kind], |row| {
                row.get(0)
            })
            .optional()?
            .unwrap_or(0);
        let idx = next + 1;
        let token = format!("[{kind}_{idx}]");
        let raw_enc = self.encrypt(raw)?;
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO mappings (kind, raw_hash, raw_enc, token, idx, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![kind, raw_hash, raw_enc, token, idx, now, expires],
        )?;
        if inserted == 0 {
            // Another process inserted this exact value between our cache
            // lookup and the transaction; adopt its token and expiry.
            let (token, existing_expiry): (String, i64) = self.conn.query_row(
                "SELECT token, expires_at FROM mappings WHERE kind = ?1 AND raw_hash = ?2",
                params![kind, raw_hash],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if existing_expiry > now {
                self.conn.execute_batch("COMMIT").map_err(VaultError::Sqlite)?;
                return Ok((token, existing_expiry));
            }
            // Unreachable inside an IMMEDIATE transaction: the only conflict
            // possible is the (kind, raw_hash) primary key, and an expired
            // row was deleted above.
            return Err(VaultError::Crypto);
        }
        self.conn.execute(
            "INSERT INTO counters (kind, last) VALUES (?1, ?2)
             ON CONFLICT(kind) DO UPDATE SET last = ?2",
            params![kind, idx],
        )?;
        self.conn.execute_batch("COMMIT").map_err(VaultError::Sqlite)?;
        Ok((token, expires))
    }

    /// Buffers one masked-entity occurrence in memory.
    pub fn bump_stats(&self, kind: &str) {
        *self.stats_buf.borrow_mut().entry(kind.to_string()).or_insert(0) += 1;
    }

    /// Persists buffered occurrence counters. Called before `stats` output,
    /// event recording and purges; also runs on drop.
    pub fn flush_stats(&self) {
        let buffered: HashMap<String, u64> = std::mem::take(&mut *self.stats_buf.borrow_mut());
        for (kind, count) in buffered {
            let _ = self.conn.execute(
                "INSERT INTO stats (kind, count) VALUES (?1, ?2)
                 ON CONFLICT(kind) DO UPDATE SET count = count + ?2",
                params![kind, count as i64],
            );
        }
    }

    /// Decrypts and returns the raw value behind `[KIND_idx]`, if mapped and
    /// still within its TTL.
    pub fn lookup(&self, kind: &str, idx: u64) -> Result<Option<Zeroizing<String>>, VaultError> {
        let now = chrono::Utc::now().timestamp_millis();
        let raw_enc: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT raw_enc FROM mappings WHERE kind = ?1 AND idx = ?2 AND expires_at > ?3",
                params![kind, idx as i64, now],
                |row| row.get(0),
            )
            .optional()?;
        match raw_enc {
            Some(blob) => Ok(Some(self.decrypt(&blob)?)),
            None => Ok(None),
        }
    }

    pub fn stats(&self) -> Result<Vec<(String, u64)>, VaultError> {
        self.flush_stats();
        let mut stmt = self
            .conn
            .prepare("SELECT kind, count FROM stats ORDER BY count DESC, kind ASC")?;
        let rows = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn event_count(&self) -> Result<u64, VaultError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
        Ok(n as u64)
    }

    /// Records one scrubbing run; summaries never contain raw PII.
    pub fn record_event(&self, kind: &str, summary: &str) -> Result<(), VaultError> {
        self.flush_stats();
        self.conn.execute(
            "INSERT INTO events (ts, kind, summary) VALUES (?1, ?2, ?3)",
            params![chrono::Utc::now().timestamp_millis(), kind, summary],
        )?;
        Ok(())
    }

    /// Most recent events, newest first: `(timestamp_millis, kind, summary)`.
    pub fn history(&self, limit: usize) -> Result<Vec<(i64, String, String)>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT ts, kind, summary FROM events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Deletes every mapping. Returns the number of rows removed.
    ///
    /// The `counters` table is deliberately kept so token numbers keep
    /// increasing across purges: a purged `[EMAIL_1]` in a previously saved
    /// document must never be reissued for a different value.
    pub fn purge_all(&self) -> Result<usize, VaultError> {
        self.flush_stats();
        let n = self.conn.execute("DELETE FROM mappings", [])?;
        Ok(n)
    }

    /// Deletes only mappings whose TTL has expired.
    pub fn purge_expired(&self) -> Result<usize, VaultError> {
        self.flush_stats();
        let now = chrono::Utc::now().timestamp_millis();
        Ok(self
            .conn
            .execute("DELETE FROM mappings WHERE expires_at <= ?1", params![now])?)
    }

    fn encrypt(&self, raw: &str) -> Result<Vec<u8>, VaultError> {
        let cipher = self.cipher();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, raw.as_bytes())
            .map_err(|_| VaultError::Crypto)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decrypt(&self, blob: &[u8]) -> Result<Zeroizing<String>, VaultError> {
        if blob.len() < NONCE_LEN {
            return Err(VaultError::Crypto);
        }
        let cipher = self.cipher();
        let nonce = XNonce::from_slice(&blob[..NONCE_LEN]);
        let plaintext = cipher
            .decrypt(nonce, &blob[NONCE_LEN..])
            .map_err(|_| VaultError::Crypto)?;
        Ok(Zeroizing::new(
            String::from_utf8(plaintext).map_err(|_| VaultError::Utf8)?,
        ))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(GenericArray::from_slice(&self.key))
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.flush_stats();
    }
}

/// SHA-256 over `key || raw`, so stored hashes never leak raw values.
fn keyed_hash(key: &[u8], raw: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(raw.as_bytes());
    hasher.finalize().to_vec()
}

/// Replaces `[KIND_n]` tokens in `text` with their original values.
///
/// Escapes introduced by scrubbing are decoded in the same left-to-right
/// scan, and decrypted values are inserted verbatim (never re-processed):
/// - `⟦⟦` was a literal `⟦` in the scrub input (doubled by the scrubber),
/// - `⟦T=X_n=⟧` was a literal `[X_n]` in the scrub input.
///
/// Unmapped, expired or non-pseudonymized tokens (e.g. `[REDACTED]`,
/// `[EMAIL:a1b2c3]`) are left untouched.
pub fn restore_text(vault: &Vault, text: &str) -> Result<String, VaultError> {
    static COMBINED_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let combined = COMBINED_RE.get_or_init(|| {
        Regex::new(concat!(
            r"⟦⟦",
            r"|⟦(?<kind>T)=(?<elabel>[A-Z][A-Z0-9_]*)_(?<eidx>[0-9]+)=⟧",
            r"|\[(?<rlabel>[A-Z][A-Z0-9_]*)_(?<ridx>[0-9]+)\]"
        ))
        .expect("valid restore regex")
    });
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in combined.captures_iter(text) {
        let whole = caps.get(0).expect("capture 0");
        out.push_str(&text[last..whole.start()]);
        if whole.as_str() == "⟦⟦" {
            // Doubled literal escape marker: half of it.
            out.push('⟦');
        } else if caps.name("kind").is_some() {
            // Tagged literal from the scrub input: decode verbatim.
            let label = caps
                .name("elabel")
                .map(|m| m.as_str())
                .expect("elabel is a named group");
            let idx = caps
                .name("eidx")
                .map(|m| m.as_str())
                .expect("eidx is a named group");
            out.push_str(&format!("[{label}_{idx}]"));
        } else {
            let label = caps
                .name("rlabel")
                .map(|m| m.as_str())
                .expect("rlabel is a named group");
            // Tokens with oversized indices cannot exist in the vault; leave
            // them unchanged instead of panicking on the u64 parse.
            let Some(idx) = caps.name("ridx").and_then(|m| m.as_str().parse::<u64>().ok()) else {
                out.push_str(whole.as_str());
                last = whole.end();
                continue;
            };
            match vault.lookup(label, idx)? {
                Some(raw) => out.push_str(raw.as_str()),
                None => out.push_str(whole.as_str()),
            }
        }
        last = whole.end();
    }
    out.push_str(&text[last..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault(ttl_hours: u64) -> (tempfile::TempDir, Vault) {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = Vault::open_with_key(&dir.path().join("vault.db"), &[7u8; 32], ttl_hours)
            .expect("vault");
        (dir, vault)
    }

    #[test]
    fn consistent_mapping_and_numbering() {
        let (_dir, vault) = temp_vault(24);
        assert_eq!(vault.get_or_insert("EMAIL", "a@b.co").unwrap(), "[EMAIL_1]");
        assert_eq!(vault.get_or_insert("EMAIL", "a@b.co").unwrap(), "[EMAIL_1]");
        assert_eq!(vault.get_or_insert("EMAIL", "c@d.co").unwrap(), "[EMAIL_2]");
        assert_eq!(vault.get_or_insert("IP", "10.0.0.1").unwrap(), "[IP_1]");
    }

    #[test]
    fn lookup_recovers_raw_value() {
        let (_dir, vault) = temp_vault(24);
        vault.get_or_insert("EMAIL", "a@b.co").unwrap();
        assert_eq!(
            vault.lookup("EMAIL", 1).unwrap().unwrap().as_str(),
            "a@b.co"
        );
        assert!(vault.lookup("EMAIL", 2).unwrap().is_none());
        assert!(vault.lookup("IP", 1).unwrap().is_none());
    }

    #[test]
    fn raw_values_never_stored_in_plaintext() {
        let (dir, vault) = temp_vault(24);
        vault.get_or_insert("EMAIL", "alice@acme.com").unwrap();
        let db = std::fs::read(dir.path().join("vault.db")).expect("read db");
        let as_text = String::from_utf8_lossy(&db);
        assert!(!as_text.contains("alice@acme.com"));
    }

    #[test]
    fn different_keys_cannot_decrypt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("vault.db");
        {
            let vault = Vault::open_with_key(&db_path, &[1u8; 32], 24).expect("vault");
            vault.get_or_insert("EMAIL", "a@b.co").unwrap();
        }
        let other = Vault::open_with_key(&db_path, &[2u8; 32], 24).expect("vault");
        assert!(matches!(other.lookup("EMAIL", 1), Err(VaultError::Crypto)));
    }

    #[test]
    fn key_length_is_enforced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let result = Vault::open_with_key(&dir.path().join("v.db"), &[1u8; 16], 24);
        assert!(matches!(result, Err(VaultError::Key(_))));
    }

    #[test]
    fn purge_all_and_expired() {
        let (dir, vault) = temp_vault(24);
        vault.get_or_insert("EMAIL", "a@b.co").unwrap();
        assert_eq!(vault.purge_all().unwrap(), 1);
        assert!(vault.lookup("EMAIL", 1).unwrap().is_none());
        // Counters are kept across purges so token numbers never repeat:
        // a purged `[EMAIL_1]` must not be reissued for a new value.
        assert_eq!(vault.get_or_insert("EMAIL", "c@d.co").unwrap(), "[EMAIL_2]");

        // ttl = 0 -> mapping expires immediately.
        let expired_vault =
            Vault::open_with_key(&dir.path().join("expired.db"), &[7u8; 32], 0).unwrap();
        expired_vault.get_or_insert("EMAIL", "a@b.co").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(expired_vault.purge_expired().unwrap(), 1);
        assert!(expired_vault.lookup("EMAIL", 1).unwrap().is_none());
    }

    #[test]
    fn lookup_respects_expiry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = Vault::open_with_key(&dir.path().join("v.db"), &[7u8; 32], 0).unwrap();
        vault.get_or_insert("EMAIL", "a@b.co").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        // Even without a purge, expired mappings must not be restored.
        assert!(vault.lookup("EMAIL", 1).unwrap().is_none());
    }

    #[test]
    fn restore_round_trip() {
        let (_dir, vault) = temp_vault(24);
        let original = "mail alice@acme.com from 10.0.0.42 with key AKIAIOSFODNN7EXAMPLE";
        let scrubbed_text = {
            let e1 = vault.get_or_insert("EMAIL", "alice@acme.com").unwrap();
            let i1 = vault.get_or_insert("IP", "10.0.0.42").unwrap();
            let s1 = vault.get_or_insert("SECRET", "AKIAIOSFODNN7EXAMPLE").unwrap();
            format!("mail {e1} from {i1} with key {s1}")
        };
        assert_eq!(restore_text(&vault, &scrubbed_text).unwrap(), original);
        // Unmapped tokens are left untouched.
        let unknown = restore_text(&vault, "nothing to see [JWT_9] here").unwrap();
        assert_eq!(unknown, "nothing to see [JWT_9] here");
    }

    #[test]
    fn restore_leaves_oversized_indices_unchanged() {
        let (_dir, vault) = temp_vault(24);
        let input = "huge [EMAIL_99999999999999999999] token";
        assert_eq!(restore_text(&vault, input).unwrap(), input);
    }

    #[test]
    fn restore_unescapes_preexisting_tokens() {
        let (_dir, vault) = temp_vault(24);
        // Scrub output where the input already contained `[EMAIL_1]`:
        // it was tagged `⟦T=EMAIL_1=⟧`, and the real email got `[EMAIL_1]`.
        vault.get_or_insert("EMAIL", "alice@acme.com").unwrap();
        let scrub_output = "⟦T=EMAIL_1=⟧ [EMAIL_1]";
        assert_eq!(
            restore_text(&vault, scrub_output).unwrap(),
            "[EMAIL_1] alice@acme.com"
        );
        // Pre-existing `⟦EMAIL_1⟧` marker text: its opener is doubled, and
        // restore reassembles it exactly (never to `[EMAIL_1]`).
        let marker_output = "⟦⟦EMAIL_1⟧ [EMAIL_1]";
        assert_eq!(
            restore_text(&vault, marker_output).unwrap(),
            "⟦EMAIL_1⟧ alice@acme.com"
        );
    }

    #[test]
    fn scrub_restore_round_trips_marker_literals() {
        let (_dir, vault) = temp_vault(24);
        let scrubber = crate::detector::Scrubber::new(
            crate::config::Config::default(),
            Some(vault),
            None,
            false,
        )
        .unwrap();
        // Literals that collide with scrub's own escape vocabulary must
        // round-trip exactly through scrub -> restore.
        for original in [
            "[EMAIL_1]",
            "⟦EMAIL_1⟧",
            "⟦T=EMAIL_1=⟧",
            "⟦[EMAIL_1]⟧",
            "⟦⟦",
            "⟧",
            "⟦",
            "a ⟦EMAIL_1⟧ b [EMAIL_1] c ⟦T=EMAIL_1=⟧ d",
        ] {
            let scrubbed = scrubber.scrub_text(original).unwrap();
            let restored = restore_text(
                scrubber.vault().expect("vault attached"),
                &scrubbed,
            )
            .unwrap();
            assert_eq!(restored, original, "round trip failed for {original:?}");
        }
    }

    #[test]
    fn restore_never_rescans_decrypted_values() {
        let (_dir, vault) = temp_vault(24);
        // The decrypted value itself contains marker text; it must be
        // inserted verbatim, not decoded.
        vault.get_or_insert("EMAIL", "weird ⟦T=JWT_1=⟧ value").unwrap();
        let scrub_output = "[EMAIL_1]";
        assert_eq!(
            restore_text(&vault, scrub_output).unwrap(),
            "weird ⟦T=JWT_1=⟧ value"
        );
    }

    #[test]
    fn redact_and_hash_modes_count_stats() {
        let (_dir, vault) = temp_vault(24);
        let stats = {
            let scrubber = crate::detector::Scrubber::new(
                crate::config::Config::default(),
                Some(vault),
                Some(crate::config::GeneralMode::Redact),
                false,
            )
            .unwrap();
            scrubber.scrub_text("alice@acme.com 10.0.0.42").unwrap();
            scrubber.vault().expect("vault attached").stats().unwrap()
        };
        assert!(stats.contains(&("EMAIL".to_string(), 1)), "{stats:?}");
        assert!(stats.contains(&("IP".to_string(), 1)), "{stats:?}");
    }

    #[test]
    fn stats_and_events() {
        let (_dir, vault) = temp_vault(24);
        vault.get_or_insert("EMAIL", "a@b.co").unwrap();
        vault.get_or_insert("EMAIL", "a@b.co").unwrap();
        vault.get_or_insert("IP", "10.0.0.1").unwrap();
        vault.record_event("scrub", "3 entities masked (stdin)").unwrap();
        let stats = vault.stats().unwrap();
        assert_eq!(stats[0], ("EMAIL".to_string(), 2));
        assert_eq!(stats[1], ("IP".to_string(), 1));
        assert_eq!(vault.event_count().unwrap(), 1);
        assert_eq!(vault.history(10).unwrap().len(), 1);
    }
}
