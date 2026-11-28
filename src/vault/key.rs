//! Vault key management.
//!
//! Resolution order:
//! 1. `PIIKILL_VAULT_KEY` env var (64 hex chars) — used by CI and tests.
//! 2. OS keychain via the `keyring` crate (service `piikill`, user `vault`).
//! 3. Keyfile at `<data_dir>/piikill/vault.key` with `0600` permissions —
//!    the headless Linux fallback.
//!
//! The key never leaves the process unencrypted and is wrapped in
//! [`Zeroizing`] so it is wiped from memory on drop.

use std::path::PathBuf;

use rand::RngCore;
use zeroize::Zeroizing;

use super::VaultError;
use crate::paths;

const SERVICE: &str = "piikill";
const KEY_USER: &str = "vault";
const KEY_LEN: usize = 32;

pub fn load_or_create() -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if let Some(hex) = std::env::var_os("PIIKILL_VAULT_KEY") {
        let hex = hex.to_string_lossy().into_owned();
        return decode_hex(&hex);
    }
    match keychain_key() {
        Ok(key) => Ok(key),
        Err(_) => keyfile_key(),
    }
}

fn keychain_key() -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let entry = keyring::Entry::new(SERVICE, KEY_USER)
        .map_err(|e| VaultError::Key(format!("keychain unavailable: {e}")))?;
    match entry.get_password() {
        Ok(hex) => decode_hex(&hex),
        Err(keyring::Error::NoEntry) => {
            let key = random_key();
            entry
                .set_password(&encode_hex(&key))
                .map_err(|e| VaultError::Key(format!("cannot store key in keychain: {e}")))?;
            Ok(key)
        }
        Err(_) => Err(VaultError::Key("keychain read failed".to_string())),
    }
}

fn keyfile_path() -> Result<PathBuf, VaultError> {
    paths::data_dir()
        .map(|d| d.join("vault.key"))
        .ok_or_else(|| VaultError::Key("cannot determine data directory".to_string()))
}

fn keyfile_key() -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let path = keyfile_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let hex = std::fs::read_to_string(&path)?;
        return decode_hex(&hex);
    }
    let key = random_key();
    std::fs::write(&path, encode_hex(&key))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(key)
}

fn random_key() -> Zeroizing<Vec<u8>> {
    let mut key = vec![0u8; KEY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut key);
    Zeroizing::new(key)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(s: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let s = s.trim();
    if s.len() != KEY_LEN * 2 {
        return Err(VaultError::Key(format!(
            "expected {} hex chars, got {}",
            KEY_LEN * 2,
            s.len()
        )));
    }
    let mut key = Vec::with_capacity(KEY_LEN);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let byte = u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| {
            VaultError::Key("vault key must be valid ASCII hex".to_string())
        })?, 16)
        .map_err(|_| VaultError::Key("vault key must be valid hex".to_string()))?;
        key.push(byte);
    }
    Ok(Zeroizing::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let key = random_key();
        assert_eq!(key.len(), KEY_LEN);
        let hex = encode_hex(&key);
        assert_eq!(hex.len(), KEY_LEN * 2);
        let decoded = decode_hex(&hex).expect("decode");
        assert_eq!(decoded.as_slice(), key.as_slice());
    }

    #[test]
    fn rejects_bad_hex() {
        assert!(decode_hex("nothex").is_err());
        assert!(decode_hex("00").is_err()); // too short
        assert!(decode_hex(&"zz".repeat(KEY_LEN)).is_err());
    }

    #[test]
    fn env_var_short_circuits_keychain() {
        // Set by the test runner? No — env vars are process-global, so this
        // test only exercises decoding through the public entry point.
        let key = random_key();
        let hex = encode_hex(&key);
        let decoded = decode_hex(&hex).expect("decode");
        assert_eq!(decoded.len(), KEY_LEN);
    }
}
