//! Native file pickers. Desktop: `rfd` (Win32 / AppKit / XDG desktop portal over D-Bus, so
//! Linux needs no GTK). Mobile: not available yet; callers fall back to typed paths.
//! Must be called on the UI thread (macOS requires it).

use std::path::{Path, PathBuf};

/// What a picker is for: sets its title and filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    OpenWallet,
    NewWallet,
    OpenBackup,
    OpenRecoveryKey,
    SaveBackup,
    SaveRecoveryKey,
    TokenFile,
    /// Where to write a view key file.
    SaveViewKey,
    /// Where to write a voter setup file.
    SaveVoterSetup,
    /// Any existing file (prover executable, openvm.toml, guest program).
    OpenFile,
}

impl Purpose {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "open-wallet" => Self::OpenWallet,
            "new-wallet" => Self::NewWallet,
            "open-backup" => Self::OpenBackup,
            "open-recovery-key" => Self::OpenRecoveryKey,
            "save-backup" => Self::SaveBackup,
            "save-recovery-key" => Self::SaveRecoveryKey,
            "token-file" => Self::TokenFile,
            "save-view-key" => Self::SaveViewKey,
            "save-voter-setup" => Self::SaveVoterSetup,
            "open-file" => Self::OpenFile,
            _ => return None,
        })
    }

    fn title(self) -> &'static str {
        match self {
            Self::OpenWallet => "Open wallet file",
            Self::NewWallet => "New wallet file",
            Self::OpenBackup => "Open backup file",
            Self::OpenRecoveryKey => "Open recovery key file",
            Self::SaveBackup => "Save backup file",
            Self::SaveRecoveryKey => "Save recovery key file",
            Self::TokenFile => "z0d RPC token file (rpc-token)",
            Self::SaveViewKey => "Save view key file",
            Self::SaveVoterSetup => "Save voter setup file",
            Self::OpenFile => "Choose a file",
        }
    }

    fn saves(self) -> bool {
        matches!(self, Self::NewWallet | Self::SaveBackup | Self::SaveRecoveryKey | Self::SaveViewKey | Self::SaveVoterSetup)
    }

    fn json(self) -> bool {
        matches!(self, Self::OpenWallet | Self::NewWallet | Self::OpenBackup | Self::SaveBackup | Self::SaveViewKey | Self::SaveVoterSetup)
    }
}

/// Show a picker starting from `current` (a path the field holds). `None` if cancelled or
/// unsupported on this platform.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn pick(purpose: Purpose, current: &Path) -> Option<PathBuf> {
    let mut d = rfd::FileDialog::new().set_title(purpose.title());
    if let Some(dir) = current.parent().filter(|p| p.is_dir()) {
        d = d.set_directory(dir);
    }
    if let Some(name) = current.file_name() {
        d = d.set_file_name(name.to_string_lossy());
    }
    if purpose.json() {
        d = d.add_filter("JSON", &["json"]).add_filter("All files", &["*"]);
    }
    if purpose.saves() {
        d.save_file()
    } else {
        d.pick_file()
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn pick(_purpose: Purpose, _current: &Path) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_parse() {
        for (s, p) in [("open-wallet", Purpose::OpenWallet), ("save-recovery-key", Purpose::SaveRecoveryKey), ("token-file", Purpose::TokenFile)] {
            assert_eq!(Purpose::parse(s), Some(p));
        }
        assert_eq!(Purpose::parse("nope"), None);
        assert!(Purpose::SaveBackup.saves() && !Purpose::OpenBackup.saves());
    }
}
