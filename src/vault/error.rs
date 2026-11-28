use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("vault I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("encryption/decryption failure")]
    Crypto,
    #[error("invalid vault key: {0}")]
    Key(String),
    #[error("decrypted value is not valid UTF-8")]
    Utf8,
}
