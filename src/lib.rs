//! z0 desktop wallet: the toolkit-independent half of the GUI.
//!
//! The GUI is a thin shell over the `z0-wallet` core crate. This library holds the parts of the
//! shell that are not drawing code, so they can be unit-tested without a display:
//!
//! * [`format`]: how amounts, notes, heights and ages are shown;
//! * [`secret`]: the passphrase buffer (zeroizing) and the per-action key scope;
//! * [`schedule`]: when to auto-sync (every 30 s, with backoff while the node is down);
//! * [`settings`]: the GUI settings file (node URL, token file, wallet path, theme);
//! * [`model`]: the view model: snapshots of the wallet and node/sync status for the UI;
//! * [`qr`]: the QR code of the wallet's z0 address (Receive page);
//! * [`worker`]: the background thread that owns the wallet and talks to z0d;
//! * [`platform`]: small OS seams (default paths, file dialogs, how the node is obtained).
//!
//! `src/main.rs` and `ui/*.slint` are the only Slint-specific code.

#![forbid(unsafe_code)]

pub mod format;
pub mod model;
pub mod network;
pub mod platform;
pub mod qr;
pub mod schedule;
pub mod secret;
pub mod settings;
pub mod worker;

/// The network the GUI creates wallets for.
pub const DEFAULT_NETWORK: &str = "z0-main";
/// Default z0d RPC URL.
pub const DEFAULT_NODE_URL: &str = "http://127.0.0.1:9930";
/// Default auto-sync interval in seconds.
pub const AUTO_SYNC_SECS: u64 = 30;
/// Sign out (wiping the in-memory wallet data key) after this many seconds without a user
/// command. Not while a payment is being proved.
pub const AUTO_LOCK_SECS: u64 = 15 * 60;
