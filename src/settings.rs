//! GUI settings (`<config dir>/wallet-gui.json`). No secrets: the RPC token stays in z0d's
//! token file and is read from there each time; the passphrase is never stored.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use z0_wallet::store::write_private;
use z0_wallet::sa2_prover::Sa2Config;
use z0_wallet::{ProverConfig, WalletError};

use crate::bundle::Bundle;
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
    /// Light wallet: reach the chain through `public_urls` instead of the own node.
    #[serde(default)]
    pub public: bool,
    /// Public light-wallet nodes (`z0d --public-rpc`), tried in order.
    #[serde(default)]
    pub public_urls: Vec<String>,
    /// The built-in node: the wallet runs the z0d it ships with and uses the public nodes until
    /// that node has synced. Takes precedence over `public`.
    #[serde(default)]
    pub builtin: bool,
    /// Accept incoming peers: the built-in node accepts a few connections from other nodes and
    /// asks the router to open its port; it advertises its address only once a peer reached it.
    #[serde(default = "accept_peers_default")]
    pub accept_peers: bool,
}

fn accept_peers_default() -> bool {
    true
}

/// How the wallet reaches the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeMode {
    Builtin,
    Public,
    Own,
}

impl NodeConfig {
    pub fn mode(&self) -> NodeMode {
        match (self.builtin, self.public) {
            (true, _) => NodeMode::Builtin,
            (false, true) => NodeMode::Public,
            _ => NodeMode::Own,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub node: NodeConfig,
    /// The wallet opened last (offered on the sign-in screen).
    pub wallet_path: Option<PathBuf>,
    pub theme: ThemeMode,
    /// The payment prover (Send is enabled only when it is configured).
    pub prover: ProverConfig,
    /// The stake prover (`sa2-prover`) for staking on a network with stake suites.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stake_prover: Option<Sa2Config>,
    /// The payment prover of the suite a fork adds (from the bundle; [`z0_wallet::follow_node`]
    /// swaps it with the configured one once the node accepts it).
    #[serde(skip)]
    pub fork_pa2: Vec<z0_wallet::Pa2Config>,
    /// Register the short address with the first funds the wallet holds the keys for (sign-in,
    /// or a payment), paying the registry burn and the fee floor.
    pub auto_register: bool,
    /// Display language code (`de`, `zh`, ...); empty follows the operating system.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub language: String,
    /// Minutes without use before the open wallet signs itself out; 0 never.
    pub auto_lock_minutes: u32,
    /// Merging small received payments in the background ([`crate::tidy`]).
    pub tidy: crate::tidy::TidySettings,
    /// The one-time note that the built-in node now accepts peers, for a wallet upgraded from
    /// settings without that choice; cleared once the user closes it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub peers_notice: bool,
    /// The note that auto attest turned itself on; cleared once the user closes it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub attest_notice: bool,
    /// The wallet whose auto attest was turned off while a stake or a merge had it open, until
    /// the choice is in its file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attest_off: Option<PathBuf>,
    /// The block explorer that payment ids open in.
    pub explorer: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            node: NodeConfig {
                url: crate::default_node_url(),
                token_file: platform::default_token_file(),
                public: false,
                public_urls: crate::public_nodes(),
                builtin: true,
                accept_peers: true,
            },
            wallet_path: None,
            theme: ThemeMode::System,
            prover: ProverConfig::default(),
            stake_prover: None,
            fork_pa2: Vec::new(),
            auto_register: true,
            language: String::new(),
            auto_lock_minutes: crate::AUTO_LOCK_MINUTES,
            tidy: crate::tidy::TidySettings::default(),
            peers_notice: false,
            attest_notice: false,
            attest_off: None,
            explorer: crate::EXPLORER_URL.into(),
        }
    }
}

impl Settings {
    /// The idle time before the open wallet signs itself out.
    pub fn idle_lock(&self) -> Option<std::time::Duration> {
        (self.auto_lock_minutes > 0).then(|| std::time::Duration::from_secs(u64::from(self.auto_lock_minutes) * 60))
    }

    /// Use the provers shipped with the wallet where the settings name none that exists (a first
    /// start, or a wallet moved to another folder) or one with other proving keys (an earlier
    /// release's). Proving keys are cached under `cache`.
    pub fn with_bundle(mut self, bundle: &Bundle, cache: &Path) -> Self {
        let kind = crate::network::Kind::of(crate::network());
        self.fork_pa2 = bundle.fork_payment_provers(kind, cache);
        if let Some(p) = bundle.payment_prover(kind, cache) {
            let keys = |c: &ProverConfig| c.pa2.as_ref().map(|x| x.manifest_sha3_512.clone());
            let (old, new) = (keys(&self.prover), keys(&p));
            let fork = self.fork_pa2.iter().any(|x| Some(&x.manifest_sha3_512) == old.as_ref());
            if old.is_some() && old != new && !fork {
                // Proving keys cached for other key packages are only rebuilt work.
                if let Some(x) = &p.pa2 {
                    let _ = std::fs::remove_dir_all(&x.cache);
                }
            }
            let moved = match (&self.prover.pa2, &p.pa2) {
                (Some(a), Some(b)) => in_other_wallet(&a.exe, &b.exe),
                _ => false,
            };
            if self.prover.check().is_err() || old != new || moved {
                self.prover = p;
            }
        }
        if let Some(sp) = bundle.stake_prover(kind, cache) {
            let other = self.stake_prover.as_ref().is_some_and(|s| s.manifest_sha3_512 != sp.manifest_sha3_512);
            if other {
                let _ = std::fs::remove_dir_all(&sp.cache);
            }
            let moved = self.stake_prover.as_ref().is_some_and(|s| in_other_wallet(&s.exe, &sp.exe));
            if other || moved || self.stake_prover.as_ref().is_none_or(|s| s.check().is_err()) {
                self.stake_prover = Some(sp);
            }
        }
        self
    }

    /// Load from `path`; a missing file gives the defaults, an unreadable one the defaults plus
    /// a message for the user (the bad file is left alone until the next save).
    pub fn load(path: &Path) -> (Self, Option<String>) {
        match std::fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Self::default(), None),
            Err(e) => (Self::default(), Some(format!("Could not read settings ({e}). Using defaults."))),
            Ok(bytes) => match serde_json::from_slice::<Self>(&bytes) {
                Ok(mut s) => {
                    // Files from before the built-in node: the old default local node becomes the
                    // built-in one, and an empty public list takes the defaults.
                    let raw: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
                    let n = &mut s.node;
                    if raw["node"].get("builtin").is_none() && !n.public && n.url == crate::DEFAULT_NODE_URL {
                        n.builtin = true;
                    }
                    if n.public_urls.is_empty() {
                        n.public_urls = crate::public_nodes();
                    }
                    // Settings from before the incoming peers setting: it is on now, say so once.
                    if raw["node"].get("accept_peers").is_none() {
                        s.peers_notice = true;
                    }
                    (s, None)
                }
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

/// Whether `exe` is a prover shipped in another wallet's folder than `ours` (an earlier release
/// still unpacked next to this one). A prover the user keeps elsewhere is left alone.
fn in_other_wallet(exe: &Path, ours: &Path) -> bool {
    match (exe.parent(), ours.parent()) {
        (Some(dir), Some(own)) => dir != own && Bundle::at(dir).z0d.is_some(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_defaults_and_links() {
        assert_eq!(Settings::default().explorer, crate::EXPLORER_URL);
        let old: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(old.explorer, crate::EXPLORER_URL);
        let id = "AB".repeat(64);
        let page = format!("https://explorer.z0.network/tx/{}", "ab".repeat(64));
        assert_eq!(crate::explorer_link("", &id).as_deref(), Some(page.as_str()));
        assert_eq!(crate::explorer_link("https://explorer.z0.network/", &id).as_deref(), Some(page.as_str()));
        assert_eq!(crate::explorer_link("http://127.0.0.1:8080", &id), Some(format!("http://127.0.0.1:8080/tx/{}", "ab".repeat(64))));
        assert_eq!(crate::explorer_link("explorer.z0.network", &id), None);
        assert_eq!(crate::explorer_link("https://", &id), None);
        assert_eq!(crate::explorer_link("https://a b", &id), None);
        assert_eq!(crate::explorer_link("https://x\"&calc", &id), None);
        assert_eq!(crate::explorer_link("", "1234"), None);
        assert_eq!(crate::explorer_link("", &format!("{}&x", "ab".repeat(64))), None);
    }

    /// A saved prover with an earlier release's keys gives way to the shipped one, and the
    /// proving keys cached for it go; a first start just takes the shipped one.
    #[test]
    fn provers_of_other_keys_are_replaced_by_the_shipped_ones() {
        use crate::bundle::{exe, PA2_KEYS, SA2_KEYS};
        let d = std::env::temp_dir().join(format!("z0-gui-provers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let wallet = |name: &str, manifest: &str| {
            let w = d.join(name);
            for k in [PA2_KEYS, SA2_KEYS] {
                std::fs::create_dir_all(w.join("network").join(k)).unwrap();
                std::fs::write(w.join("network").join(k).join("manifest.txt"), manifest).unwrap();
            }
            for t in ["z0d", "pa2-prover", "sa2-prover"] {
                std::fs::write(w.join(exe(t)), b"").unwrap();
            }
            Bundle::at(&w)
        };
        let (old, new, cache) = (wallet("old", "old keys\n"), wallet("new", "new keys\n"), d.join("cache"));
        let first = Settings::default().with_bundle(&new, &cache);
        assert!(first.prover.pa2.as_ref().unwrap().exe.starts_with(d.join("new")));

        let s = Settings::default().with_bundle(&old, &cache);
        std::fs::create_dir_all(cache.join("pa2-cache")).unwrap();
        std::fs::write(cache.join("pa2-cache").join("pk2_1x2.bin"), "old").unwrap();
        let s = s.with_bundle(&new, &cache);
        assert!(s.prover.pa2.as_ref().unwrap().keys.starts_with(d.join("new")));
        assert!(s.stake_prover.as_ref().unwrap().keys.starts_with(d.join("new")));
        assert!(!cache.join("pa2-cache").exists());

        std::fs::create_dir_all(cache.join("pa2-cache")).unwrap();
        let again = s.clone().with_bundle(&new, &cache);
        assert!(cache.join("pa2-cache").exists(), "same keys: the cache stays");
        assert_eq!(again.prover.pa2.unwrap().exe, s.prover.pa2.as_ref().unwrap().exe);

        // The same keys unpacked again as the next release: the provers follow the new folder.
        let next = wallet("next", "new keys\n");
        let moved = s.clone().with_bundle(&next, &cache);
        assert!(moved.prover.pa2.as_ref().unwrap().exe.starts_with(d.join("next")));
        assert!(moved.stake_prover.as_ref().unwrap().keys.starts_with(d.join("next")));
        assert!(cache.join("pa2-cache").exists(), "same keys: the cache stays");

        // A prover kept outside any wallet folder stays.
        std::fs::create_dir_all(d.join("mine")).unwrap();
        std::fs::write(d.join("mine").join(exe("pa2-prover")), b"").unwrap();
        let mut own = moved.clone();
        own.prover.pa2.as_mut().unwrap().exe = d.join("mine").join(exe("pa2-prover"));
        let kept = own.with_bundle(&next, &cache);
        assert!(kept.prover.pa2.unwrap().exe.starts_with(d.join("mine")));
        let _ = std::fs::remove_dir_all(&d);
    }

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
        assert_eq!(s3.node.mode(), NodeMode::Builtin, "a new install runs the built-in node");
        assert_eq!(s3.node.public_urls, ["https://node1.z0.network", "https://node2.z0.network:9443"]);
        // A settings file from before the built-in node: the old default moves to the built-in
        // node, any other node stays the user's own.
        std::fs::write(&p, br#"{"node":{"url":"http://127.0.0.1:9930","token_file":"t","public":false}}"#).unwrap();
        let old = Settings::load(&p).0.node;
        assert_eq!(old.mode(), NodeMode::Builtin);
        assert_eq!(old.public_urls.len(), 2);
        std::fs::write(&p, br#"{"node":{"url":"http://10.0.0.2:9930","token_file":"t","public":false}}"#).unwrap();
        assert_eq!(Settings::load(&p).0.node.mode(), NodeMode::Own);
        std::fs::write(&p, br#"{"node":{"url":"http://127.0.0.1:9930","token_file":"t","builtin":false}}"#).unwrap();
        assert_eq!(Settings::load(&p).0.node.mode(), NodeMode::Own);
        // From before the incoming peers setting: it is on, and the wallet says so once. A new install
        // has nothing to announce.
        let up = Settings::load(&p).0;
        assert!(up.node.accept_peers && up.peers_notice);
        up.save(&p).unwrap();
        assert!(Settings::load(&p).0.peers_notice, "kept until the user closes it");
        Settings { peers_notice: false, ..up }.save(&p).unwrap();
        let later = Settings::load(&p).0;
        assert!(later.node.accept_peers && !later.peers_notice);
        assert!(!Settings::default().peers_notice && Settings::default().node.accept_peers);
        std::fs::write(&p, b"{not json").unwrap();
        let (s4, warn) = Settings::load(&p);
        assert_eq!(s4, Settings::default());
        assert!(warn.is_some());
        let _ = std::fs::remove_dir_all(&d);
    }
}
