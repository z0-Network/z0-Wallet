//! GUI settings (`<config dir>/wallet-gui.json`). No secrets: the RPC token stays in z0d's
//! token file and is read from there each time; the passphrase is never stored.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use z0_wallet::store::write_private;
use z0_wallet::{ProverConfig, WalletError};

use crate::platform;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    /// Follow the operating system.
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn index(self) -> i32 {
        match self {
            Self::System => 0,
            Self::Light => 1,
            Self::Dark => 2,
        }
    }

    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Self::Light,
            2 => Self::Dark,
            _ => Self::System,
        }
    }
}

/// Where the node is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub url: String,
    /// z0d's `<data_dir>/rpc-token`.
    pub token_file: PathBuf,
    /// Light wallet: reach the chain through `public_urls` instead of the own node. Sending and
    /// receiving work; staking needs an own node.
    #[serde(default)]
    pub public: bool,
    /// Public light-wallet nodes (`z0d --public-rpc`), tried in order.
    #[serde(default)]
    pub public_urls: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub node: NodeConfig,
    /// The wallet opened last (offered on the sign-in screen).
    pub wallet_path: Option<PathBuf>,
    pub theme: ThemeMode,
    /// The external OpenVM prover (Send is enabled only when it is configured).
    pub prover: ProverConfig,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            node: NodeConfig {
                url: crate::DEFAULT_NODE_URL.into(),
                token_file: platform::default_token_file(),
                public: false,
                public_urls: z0_wallet::light::DEFAULT_PUBLIC_NODES.iter().map(|s| (*s).to_string()).collect(),
            },
            wallet_path: None,
            theme: ThemeMode::System,
            prover: ProverConfig::default(),
        }
    }
}

impl Settings {
    /// Load from `path`; a missing file gives the defaults, an unreadable one the defaults plus
    /// a message for the user (the bad file is left alone until the next save).
    pub fn load(path: &Path) -> (Self, Option<String>) {
        match std::fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Self::default(), None),
            Err(e) => (Self::default(), Some(format!("Could not read settings ({e}). Using defaults."))),
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(s) => (s, None),
                Err(e) => (Self::default(), Some(format!("Settings file is damaged ({e}). Using defaults."))),
            },
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        write_private(path, &serde_json::to_vec_pretty(self).expect("settings serialize"))
    }
}

/// Normalise a node URL typed by the user: trims, adds `http://` when no scheme is given.
pub fn normalize_url(url: &str) -> Result<String, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("Enter the node's RPC URL, for example http://127.0.0.1:9930.".into());
    }
    if url.chars().any(char::is_whitespace) {
        return Err("The node URL must not contain spaces.".into());
    }
    let full = if url.contains("://") { url.to_string() } else { format!("http://{url}") };
    if !(full.starts_with("http://") || full.starts_with("https://")) {
        return Err("The node URL must start with http:// or https://.".into());
    }
    Ok(full)
}

/// The host part of an `http(s)://host[:port][/path]` URL.
fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or(rest);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or(v6);
    }
    authority.split(':').next().unwrap_or(authority)
}

/// Whether the URL points at this computer. A remote node over plain HTTP would see the RPC
/// token in transit, so the settings screen warns about it.
pub fn is_local(url: &str) -> bool {
    let h = host(url).to_ascii_lowercase();
    h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The warning to show for `url`, if any.
pub fn node_url_warning(url: &str) -> Option<String> {
    let url = normalize_url(url).ok()?;
    if is_local(&url) {
        None
    } else if url.starts_with("http://") {
        Some("This node is not on this computer and the connection is not encrypted: the RPC token travels in clear. Prefer a local z0d.".into())
    } else {
        Some("This node is not on this computer. The wallet trusts its node for block validity. Use a node you run.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_normalisation() {
        assert_eq!(normalize_url(" 127.0.0.1:9930 ").unwrap(), "http://127.0.0.1:9930");
        assert_eq!(normalize_url("https://node.example:9930").unwrap(), "https://node.example:9930");
        assert!(normalize_url("").is_err());
        assert!(normalize_url("ftp://x").is_err());
        assert!(normalize_url("http://a b").is_err());
    }

    #[test]
    fn local_detection() {
        assert!(is_local("http://127.0.0.1:9930"));
        assert!(is_local("http://localhost:9930/"));
        assert!(is_local("http://[::1]:9930"));
        assert!(!is_local("http://10.0.0.2:9930"));
        assert!(!is_local("http://127.0.0.1.evil.example:9930"), "a hostname that only starts with 127. digits");
        assert!(node_url_warning("http://127.0.0.1:9930").is_none());
        assert!(node_url_warning("http://192.168.1.5:9930").unwrap().contains("not encrypted"));
        assert!(node_url_warning("https://node.example").unwrap().contains("not on this computer"));
    }

    #[test]
    fn theme_index_roundtrip() {
        for m in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
            assert_eq!(ThemeMode::from_index(m.index()), m);
        }
        assert_eq!(ThemeMode::from_index(99), ThemeMode::System);
    }

    #[test]
    fn load_save_and_damaged_file() {
        let d = std::env::temp_dir().join(format!("z0-gui-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = d.join("sub").join("wallet-gui.json");
        let (s, warn) = Settings::load(&p);
        assert_eq!(s, Settings::default());
        assert!(warn.is_none());
        let s2 = Settings { wallet_path: Some(d.join("w.json")), theme: ThemeMode::Dark, ..Settings::default() };
        s2.save(&p).unwrap();
        assert_eq!(Settings::load(&p).0, s2);
        // Missing fields take defaults (forward compatible).
        std::fs::write(&p, br#"{"theme":"light"}"#).unwrap();
        let (s3, _) = Settings::load(&p);
        assert_eq!(s3.theme, ThemeMode::Light);
        assert_eq!(s3.node.url, crate::DEFAULT_NODE_URL);
        std::fs::write(&p, b"{not json").unwrap();
        let (s4, warn) = Settings::load(&p);
        assert_eq!(s4, Settings::default());
        assert!(warn.is_some());
        let _ = std::fs::remove_dir_all(&d);
    }
}
