//! Platform paths following the PRD's Unix conventions:
//! config at `~/.config/piikill/config.toml`, data at `~/.local/share/piikill/`.
//! `XDG_CONFIG_HOME` / `XDG_DATA_HOME` win when set; on non-Unix platforms we
//! fall back to the system convention via [`dirs`].

use std::path::PathBuf;

pub fn config_file() -> Option<PathBuf> {
    let base = if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        PathBuf::from(x)
    } else if cfg!(unix) {
        dirs::home_dir()?.join(".config")
    } else {
        dirs::config_dir()?
    };
    Some(base.join("piikill").join("config.toml"))
}

pub fn data_dir() -> Option<PathBuf> {
    let base = if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        PathBuf::from(x)
    } else if cfg!(unix) {
        dirs::home_dir()?.join(".local").join("share")
    } else {
        dirs::data_dir()?
    };
    Some(base.join("piikill"))
}
