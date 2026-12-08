//! What a wallet release ships next to its executable: z0d, the payment and stake provers, and
//! the network bundle (`genesis.json` once published, `payment-suites/`, `stake-suites/`). The
//! test network's key packages sit beside the main ones, its `genesis.json` in `test/`.
//!
//! Layouts: the Windows zip keeps everything beside `z0 Wallet.exe` with the bundle in
//! `network/`; the Linux tarball has the programs in `bin/` and the bundle in
//! `share/z0-wallet/network/`; a macOS app has it in `Contents/Resources/network/`.

use std::path::{Path, PathBuf};

use sha3::{Digest, Sha3_512};
use z0_wallet::sa2_prover::Sa2Config;
use z0_wallet::{Pa2Config, ProverConfig};

use crate::network::{Kind, MAIN_PAYMENT_SUITE, MAIN_STAKE_SUITE};

/// Key packages inside the network bundle, where z0d's genesis pins them.
pub const PA2_KEYS: &str = "payment-suites/pa2-main";
pub const SA2_KEYS: &str = "stake-suites/sa2-main";
pub const PA2_TEST_KEYS: &str = "payment-suites/pa2-test";
pub const SA2_TEST_KEYS: &str = "stake-suites/sa2-test";

/// The payment and stake key packages of a network, `None` on dev networks.
pub fn key_packages(kind: Kind) -> Option<(&'static str, &'static str)> {
    match kind {
        Kind::Main => Some((PA2_KEYS, SA2_KEYS)),
        Kind::Test => Some((PA2_TEST_KEYS, SA2_TEST_KEYS)),
        Kind::Dev => None,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bundle {
    pub z0d: Option<PathBuf>,
    pub pa2: Option<PathBuf>,
    pub sa2: Option<PathBuf>,
    /// The network bundle directory.
    pub network: Option<PathBuf>,
}

/// `name` with the platform's executable suffix.
pub fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

fn manifest_digest(keys: &Path) -> Option<String> {
    let m = std::fs::read(keys.join("manifest.txt")).ok()?;
    Some(hex::encode(Sha3_512::digest(&m)))
}

impl Bundle {
    /// The bundle next to the running executable.
    pub fn find() -> Self {
        let exe = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok());
        exe.as_deref().and_then(Path::parent).map(Self::at).unwrap_or_default()
    }

    /// The bundle of a wallet whose executable is in `dir`.
    pub fn at(dir: &Path) -> Self {
        let tool = |n: &str| Some(dir.join(exe(n))).filter(|p| p.is_file());
        let network = [dir.join("network"), dir.join("../share/z0-wallet/network"), dir.join("../Resources/network")].into_iter().find(|p| p.is_dir());
        Self { z0d: tool("z0d"), pa2: tool("pa2-prover"), sa2: tool("sa2-prover"), network }
    }

    /// Where the `genesis.json` of `kind` is: the bundle itself, `test/` in it for the test
    /// network.
    pub fn chain_dir(&self, kind: Kind) -> Option<PathBuf> {
        let n = self.network.as_ref()?;
        Some(if kind == Kind::Test { n.join("test") } else { n.clone() })
    }

    fn keys(&self, rel: &str) -> Option<PathBuf> {
        self.network.as_ref().map(|n| n.join(rel)).filter(|k| k.join("manifest.txt").is_file())
    }

    /// The payment prover for the suite of `kind`, caching proving keys under `cache`.
    pub fn payment_prover(&self, kind: Kind, cache: &Path) -> Option<ProverConfig> {
        let (exe, keys) = (self.pa2.clone()?, self.keys(key_packages(kind)?.0)?);
        let manifest_sha3_512 = manifest_digest(&keys)?;
        let (suite, kind) = MAIN_PAYMENT_SUITE;
        Some(ProverConfig::pa2(Pa2Config { exe, suite, kind: kind.into(), keys, manifest_sha3_512, cache: cache.join("pa2-cache") }))
    }

    /// The stake prover for the stake suite of `kind`.
    pub fn stake_prover(&self, kind: Kind, cache: &Path) -> Option<Sa2Config> {
        let (exe, keys) = (self.sa2.clone()?, self.keys(key_packages(kind)?.1)?);
        let manifest_sha3_512 = manifest_digest(&keys)?;
        Some(Sa2Config { exe, suite: MAIN_STAKE_SUITE.0, keys, manifest_sha3_512, cache: cache.join("sa2-cache"), nice: Some(10), work_dir: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_windows_and_linux_layouts() {
        let d = std::env::temp_dir().join(format!("z0-gui-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let win = d.join("win");
        std::fs::create_dir_all(win.join("network").join(PA2_KEYS)).unwrap();
        std::fs::create_dir_all(win.join("network").join(SA2_KEYS)).unwrap();
        std::fs::write(win.join("network").join(PA2_KEYS).join("manifest.txt"), b"params\n").unwrap();
        std::fs::write(win.join("network").join(SA2_KEYS).join("manifest.txt"), b"params\n").unwrap();
        for t in ["z0d", "pa2-prover", "sa2-prover"] {
            std::fs::write(win.join(exe(t)), b"").unwrap();
        }
        let b = Bundle::at(&win);
        assert!(b.z0d.is_some() && b.pa2.is_some() && b.sa2.is_some());
        let p = b.payment_prover(Kind::Main, &d.join("cache")).unwrap();
        p.check().unwrap();
        let pa2 = p.pa2.unwrap();
        assert_eq!((pa2.suite, pa2.kind.as_str()), (2, "pa2-d2-pqzk"));
        assert_eq!(pa2.manifest_sha3_512, hex::encode(Sha3_512::digest(b"params\n")));
        b.stake_prover(Kind::Main, &d.join("cache")).unwrap().check().unwrap();
        assert!(b.payment_prover(Kind::Test, &d).is_none() && b.stake_prover(Kind::Test, &d).is_none(), "no test keys");
        for k in [PA2_TEST_KEYS, SA2_TEST_KEYS] {
            std::fs::create_dir_all(win.join("network").join(k)).unwrap();
            std::fs::write(win.join("network").join(k).join("manifest.txt"), b"maturity 2880\n").unwrap();
        }
        let pa2 = b.payment_prover(Kind::Test, &d).unwrap().pa2.unwrap();
        assert!(pa2.keys.ends_with(PA2_TEST_KEYS));
        assert_eq!(pa2.manifest_sha3_512, hex::encode(Sha3_512::digest(b"maturity 2880\n")));
        assert!(b.stake_prover(Kind::Test, &d).unwrap().keys.ends_with(SA2_TEST_KEYS));
        assert_eq!(b.chain_dir(Kind::Test), Some(win.join("network").join("test")));
        assert!(b.payment_prover(Kind::Dev, &d).is_none());

        let linux = d.join("linux");
        std::fs::create_dir_all(linux.join("bin")).unwrap();
        std::fs::create_dir_all(linux.join("share/z0-wallet/network")).unwrap();
        let b = Bundle::at(&linux.join("bin"));
        assert!(b.network.is_some() && b.z0d.is_none());
        assert!(b.payment_prover(Kind::Main, &d).is_none(), "no prover, no keys");
        assert_eq!(Bundle::at(&d.join("nothing")), Bundle::default());
        let _ = std::fs::remove_dir_all(&d);
    }
}
