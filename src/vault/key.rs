//! Vault key management.
//!
//! Key resolution order (stable across headless and desktop runs on the same
//! machine):
//! 1. `PIIKILL_VAULT_KEY` env var (64 hex chars) — used by CI and tests.
//! 2. Keyfile at `<data_dir>/piikill/vault.key` — reused whenever it exists,
//!    so a keyfile created by a headless run is honored by desktop runs too.
//! 3. OS keychain via the `keyring` crate (service `piikill`, user `vault`).
//! 4. Otherwise: never silently generate a replacement key for an existing
//!    vault (its values would become undecryptable) — error out instead. For
//!    a fresh vault, create a keychain entry, or an exclusive `0600` keyfile
//!    when the keychain is unavailable (headless Linux fallback).
//!
//! The key never leaves the process unencrypted and is wrapped in
//! [`Zeroizing`] so it is wiped from memory on drop.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rand::RngCore;
use zeroize::Zeroizing;

use super::VaultError;
use crate::paths;

const SERVICE: &str = "piikill";
const KEY_USER: &str = "vault";
const KEY_LEN: usize = 32;

/// How often (and how long) a process that lost the exclusive-create race
/// waits for the winner to finish writing the keyfile.
const KEYFILE_READ_ATTEMPTS: usize = 10;
const KEYFILE_RETRY_DELAY: Duration = Duration::from_millis(20);

pub fn load_or_create(vault_exists: bool) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if let Some(hex) = std::env::var_os("PIIKILL_VAULT_KEY") {
        let hex = hex.to_string_lossy().into_owned();
        return decode_hex(&hex);
    }

    // 1. An existing keyfile is authoritative — key source stability across
    //    headless/desktop runs.
    let keyfile = keyfile_path()?;
    if keyfile.exists() {
        return read_keyfile(&keyfile);
    }

    let missing_key = VaultError::Key(
        "existing vault database but no vault key available; restore \
         ~/.local/share/piikill/vault.key (or the keychain entry) instead of \
         generating a new key"
            .to_string(),
    );

    // 2. An existing keychain entry.
    match keychain_entry() {
        Ok((_, Some(hex))) => decode_hex(&hex),
        Ok((entry, None)) => {
            // 3. No key anywhere: an existing vault must never be paired
            //    with a freshly generated key.
            if vault_exists {
                return Err(missing_key);
            }
            let key = random_key();
            match entry.set_password(&encode_hex(&key)) {
                Ok(()) => Ok(key),
                Err(_) => create_keyfile(&keyfile, &key),
            }
        }
        Err(_) => {
            if vault_exists {
                return Err(missing_key);
            }
            let key = random_key();
            create_keyfile(&keyfile, &key)
        }
    }
}

/// Returns `Some(hex)` when a keychain entry exists, `None` when there is
/// none, and an error when the keychain cannot be used at all.
fn keychain_entry() -> Result<(keyring::Entry, Option<String>), VaultError> {
    let entry = keyring::Entry::new(SERVICE, KEY_USER)
        .map_err(|e| VaultError::Key(format!("keychain unavailable: {e}")))?;
    match entry.get_password() {
        Ok(hex) => Ok((entry, Some(hex))),
        Err(keyring::Error::NoEntry) => Ok((entry, None)),
        Err(_) => Err(VaultError::Key("keychain read failed".to_string())),
    }
}

fn keyfile_path() -> Result<PathBuf, VaultError> {
    paths::data_dir()
        .map(|d| d.join("vault.key"))
        .ok_or_else(|| VaultError::Key("cannot determine data directory".to_string()))
}

fn prepare_keyfile_dir(keyfile: &Path) -> Result<(), VaultError> {
    let Some(parent) = keyfile.parent() else {
        return Err(VaultError::Key("keyfile has no parent directory".to_string()));
    };
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Reads and decodes the keyfile. An empty file (winner has not written yet)
/// surfaces as an error so the exclusive-create race loop can retry.
fn read_keyfile(path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let hex = std::fs::read_to_string(path)?;
    decode_hex(&hex)
}

/// Opens the keyfile for exclusive creation, owner-only on Unix.
fn open_exclusive(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .mode(0o600)
            .write(true)
            .create_new(true)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
}

/// Creates the keyfile exclusively with `0600` permissions so no other local
/// user can ever read the plaintext key, even before the first write. The
/// losing process of the create race adopts the winner's key.
fn create_keyfile(
    keyfile: &Path,
    key: &Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    prepare_keyfile_dir(keyfile)?;
    for attempt in 0..KEYFILE_READ_ATTEMPTS {
        match open_exclusive(keyfile) {
            Ok(mut file) => {
                file.write_all(encode_hex(key).as_bytes())?;
                file.sync_all()?;
                return Ok(key.clone());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                // Another process won the race; adopt its key (it may still
                // be writing, so retry a few times if the file reads empty).
                match read_keyfile(keyfile) {
                    Ok(winner) => return Ok(winner),
                    Err(_) if attempt + 1 < KEYFILE_READ_ATTEMPTS => {
                        std::thread::sleep(KEYFILE_RETRY_DELAY);
                    }
                    Err(_) => {
                        return Err(VaultError::Key(
                            "vault keyfile exists but could not be read".to_string(),
                        ));
                    }
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    Err(VaultError::Key(
        "could not create or read the vault keyfile".to_string(),
    ))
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
        let byte = u8::from_str_radix(
            std::str::from_utf8(pair)
                .map_err(|_| VaultError::Key("vault key must be valid ASCII hex".to_string()))?,
            16,
        )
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
    fn keyfile_round_trip_with_owner_only_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let keyfile = dir.path().join("vault.key");
        let key = random_key();
        let created = create_keyfile(&keyfile, &key).expect("create");
        assert_eq!(created.as_slice(), key.as_slice());
        assert_eq!(read_keyfile(&keyfile).expect("read").as_slice(), key.as_slice());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&keyfile)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "keyfile must be owner-only");
        }
    }

    #[test]
    fn keyfile_create_race_adopts_winner_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let keyfile = dir.path().join("vault.key");
        let winner = random_key();
        create_keyfile(&keyfile, &winner).expect("winner creates");
        let loser = random_key();
        let adopted = create_keyfile(&keyfile, &loser).expect("loser adopts");
        assert_eq!(adopted.as_slice(), winner.as_slice());
    }
}
