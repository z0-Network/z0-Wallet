//! Operating-system seams. Everything that differs between desktop and mobile, or between
//! desktop OSes, lives here so the rest of the GUI stays portable:
//!
//! * default locations (environment variables only, no OS-specific APIs);
//! * [`dialogs`]: native file pickers (desktop only; on mobile they return `None` and the
//!   user types or the app picks a path);
//! * [`node`]: how the GUI gets a z0d (it attaches to a running one).

pub mod dialogs;
pub mod node;
pub mod snapshot;

use std::path::PathBuf;

/// Override for all GUI directories (tests, portable installs): `Z0_WALLET_GUI_HOME`.
pub const HOME_ENV: &str = "Z0_WALLET_GUI_HOME";

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Opens `url` in the default browser.
pub fn open_url(url: &str) -> std::io::Result<()> {
    use std::process::{Command, Stdio};
    let mut c = if cfg!(windows) {
        let mut c = Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else if cfg!(target_os = "macos") {
        Command::new("open")
    } else {
        Command::new("xdg-open")
    };
    let mut child = c.arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// The user's home directory (falls back to the current directory).
pub fn home_dir() -> PathBuf {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    env_path(var).unwrap_or_else(|| PathBuf::from("."))
}

/// The test network keeps its own `test` directory beneath each of the main network's.
fn per_network(dir: PathBuf) -> PathBuf {
    match crate::network::Kind::of(crate::network()) {
        crate::network::Kind::Test => dir.join("test"),
        _ => dir,
    }
}

/// Where the GUI keeps its settings.
pub fn config_dir() -> PathBuf {
    per_network(base_config_dir())
}

fn base_config_dir() -> PathBuf {
    if let Some(h) = env_path(HOME_ENV) {
        return h;
    }
    if cfg!(windows) {
        env_path("APPDATA").unwrap_or_else(home_dir).join("z0")
    } else if cfg!(target_os = "macos") {
        home_dir().join("Library").join("Application Support").join("z0")
    } else {
        env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home_dir().join(".config")).join("z0")
    }
}

/// Where new wallets go by default.
pub fn data_dir() -> PathBuf {
    per_network(base_data_dir())
}

fn base_data_dir() -> PathBuf {
    if let Some(h) = env_path(HOME_ENV) {
        return h;
    }
    if cfg!(windows) {
        env_path("APPDATA").unwrap_or_else(home_dir).join("z0")
    } else if cfg!(target_os = "macos") {
        home_dir().join("Library").join("Application Support").join("z0")
    } else {
        env_path("XDG_DATA_HOME").unwrap_or_else(|| home_dir().join(".local").join("share")).join("z0")
    }
}

/// The built-in node's data directory (local, not roaming, on Windows: the chain is large).
pub fn node_dir() -> PathBuf {
    if env_path(HOME_ENV).is_none() && cfg!(windows) {
        if let Some(local) = env_path("LOCALAPPDATA") {
            return per_network(local.join("z0")).join("node");
        }
    }
    data_dir().join("node")
}

/// Where proving keys are cached (generated on first use of a shape).
pub fn cache_dir() -> PathBuf {
    node_dir().with_file_name("provers")
}

pub fn settings_path() -> PathBuf {
    config_dir().join("wallet-gui.json")
}

pub fn default_wallet_path() -> PathBuf {
    data_dir().join("wallet.json")
}

/// z0d's default data dir is `z0-data` relative to where it was started; the GUI assumes the
/// user's home. Settings can point anywhere.
pub fn default_token_file() -> PathBuf {
    home_dir().join("z0-data").join("rpc-token")
}

/// Backup and recovery-key paths suggested next to a wallet file.
pub fn default_backup_paths(wallet: &std::path::Path) -> (PathBuf, PathBuf) {
    let stem = wallet.file_stem().map_or_else(|| "wallet".into(), |s| s.to_string_lossy().into_owned());
    (wallet.with_file_name(format!("{stem}.backup.json")), wallet.with_file_name(format!("{stem}.recovery-key.txt")))
}

/// Where a view key is suggested: next to the wallet file.
pub fn default_view_key_path(wallet: &std::path::Path) -> PathBuf {
    let stem = wallet.file_stem().map_or_else(|| "wallet".into(), |s| s.to_string_lossy().into_owned());
    wallet.with_file_name(format!("{stem}.view-key.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_names() {
        let (b, k) = default_backup_paths(std::path::Path::new("dir/wallet.json"));
        assert_eq!(b, PathBuf::from("dir/wallet.backup.json"));
        assert_eq!(k, PathBuf::from("dir/wallet.recovery-key.txt"));
    }

    #[test]
    fn paths_are_absolute_or_relative_to_home() {
        assert!(settings_path().ends_with("wallet-gui.json"));
        assert!(default_wallet_path().ends_with("wallet.json"));
        assert!(default_token_file().ends_with(std::path::Path::new("z0-data").join("rpc-token")));
    }
}
