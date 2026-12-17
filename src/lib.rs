//! z0 desktop wallet: the toolkit-independent half of the GUI.
//!
//! The GUI is a thin shell over the `z0-wallet` core crate. This library holds the parts of the
//! shell that are not drawing code, so they can be unit-tested without a display:
//!
//! * [`bundle`]: z0d, the provers and the network bundle shipped next to the wallet;
//! * [`instance`]: one wallet per user, a second launch raises the first;
//! * [`log`]: the `wallet.log` next to the settings file;
//! * [`format`]: how amounts, notes, heights and ages are shown;
//! * [`i18n`]: display languages for the text made in Rust;
//! * [`secret`]: the passphrase buffer (zeroizing) and the per-action key scope;
//! * [`schedule`]: when to auto-sync (every 30 s, with backoff while the node is down);
//! * [`settings`]: the GUI settings file (node URL, token file, wallet path, theme);
//! * [`tray`]: the tray icon and what closing the window does;
//! * [`model`]: the view model: snapshots of the wallet and node/sync status for the UI;
//! * [`qr`]: the QR code of the wallet's z0 address (Receive page);
//! * [`updater`]: verified automatic updates from GitHub Releases (the About page);
//! * [`worker`]: the background thread that owns the wallet and talks to z0d;
//! * [`platform`]: small OS seams (default paths, file dialogs, how the node is obtained).
//!
//! `src/main.rs` and `ui/*.slint` are the only Slint-specific code.

#![forbid(unsafe_code)]

pub mod bundle;
pub mod format;
pub mod i18n;
pub mod instance;
pub mod log;
pub mod model;
pub mod network;
pub mod platform;
pub mod qr;
pub mod schedule;
pub mod secret;
pub mod settings;
pub mod tray;
pub mod updater;
pub mod worker;

/// Held by tests that start processes and by tests of file locks: a process being started
/// holds a copy of every open file of the test binary until it runs its program.
#[cfg(test)]
pub(crate) static PROCESS_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The network the GUI creates wallets for.
pub const DEFAULT_NETWORK: &str = "z0-main";
/// The test network, chosen with `--test` or `Z0_WALLET_NETWORK=test`.
pub const TEST_NETWORK: &str = "z0-test";
pub const NETWORK_ENV: &str = "Z0_WALLET_NETWORK";
/// Default z0d RPC URL on the main network.
pub const DEFAULT_NODE_URL: &str = "http://127.0.0.1:9930";
/// Seed nodes the built-in node keeps connected, pinned to their identities: a seed that shows
/// another identity is not used, the other one still is. The test network's are the same servers.
pub const SEED_NODES: &[&str] = &[
    "seed1.z0.network:9931#046abab4f4ff9fd8d494b9a8edee4dae69d51da753406020c064d5b470fcfe43",
    "seed2.z0.network:9931#45afacfa78de89d4cdebde41898beedc074e0b4a9027f25534728162dac4ef08",
];
/// The built-in node's RPC and P2P ports on main, beside a z0d of the user's own on 9930 and
/// 9931. Both bind to 127.0.0.1 only. The test network adds 10000, as z0d's own defaults do.
pub const BUILTIN_RPC_PORT: u16 = 9934;
pub const BUILTIN_P2P_PORT: u16 = 9935;

/// The network this run of the GUI is for: main, or the test network when started with
/// `--test` or with `Z0_WALLET_NETWORK=test`.
pub fn network() -> &'static str {
    static NETWORK: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    NETWORK.get_or_init(|| {
        let flag = std::env::args().skip(1).any(|a| a == "--test");
        let env = std::env::var(NETWORK_ENV).is_ok_and(|v| v == "test" || v == TEST_NETWORK);
        if flag || env {
            TEST_NETWORK
        } else {
            DEFAULT_NETWORK
        }
    })
}

/// Added to the local ports on the test network.
pub fn port_offset() -> u16 {
    match network::Kind::of(network()) {
        network::Kind::Test => 10000,
        _ => 0,
    }
}

pub fn default_node_url() -> String {
    format!("http://127.0.0.1:{}", 9930 + port_offset())
}

pub fn seed_nodes() -> &'static [&'static str] {
    SEED_NODES
}

/// Public nodes offered by default, the same servers on main and test.
pub fn public_nodes() -> Vec<String> {
    z0_wallet::light::DEFAULT_PUBLIC_NODES.iter().map(|s| (*s).to_string()).collect()
}
/// Default auto-sync interval in seconds.
pub const AUTO_SYNC_SECS: u64 = 30;
/// Sign out (wiping the in-memory wallet data key) after this many minutes without a user
/// command, unless Settings say otherwise. Not while a payment is being proved.
pub const AUTO_LOCK_MINUTES: u32 = 30;
/// The idle times Settings offers, in minutes; 0 never signs out.
pub const AUTO_LOCK_CHOICES: [u32; 6] = [15, 30, 60, 120, 240, 0];
