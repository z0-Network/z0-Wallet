//! What the UI says about the network the wallet is on: the badge in the bar, the window title,
//! the notices, and the address prefix in hints. Everything is derived from the network name, so
//! the main network shows no badge and no network notice.

/// The kind of network, from its name (`z0-main`, `z0-test...`, anything else: dev).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Main,
    Test,
    Dev,
}

impl Kind {
    pub fn of(network: &str) -> Self {
        match network {
            "z0" | "z0-main" | "z0-mainnet" => Self::Main,
            n if n.starts_with("z0-test") => Self::Test,
            _ => Self::Dev,
        }
    }
}

/// The network-dependent text the UI shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub kind: Kind,
    /// The network name (`z0-main`).
    pub name: String,
    /// The badge in the bar and on the welcome screen: empty on main.
    pub badge: String,
    /// The window title: `z0 Wallet`, plus the network on other networks.
    pub title: String,
    /// A short warning (title, text) shown on Welcome, Balance and About: empty on main.
    pub notice_title: String,
    pub notice: String,
    /// The address prefix, with the separator (`z01`, `z0t1`, `z0dev1`).
    pub prefix: String,
    /// One line about the prefix, for Receive (empty on main: there is only one prefix to know).
    pub prefix_note: String,
    /// What is not final about the proofs of this build (About page; the same on every
    /// network, main included).
    pub proof_notice: String,
}

impl Profile {
    pub fn new(network: &str) -> Self {
        let kind = Kind::of(network);
        let hrp = z0_wallet::address::hrp_for_network(network);
        let prefix = format!("{hrp}1");
        let (badge, title, notice_title, notice) = match kind {
            Kind::Main => ("", "z0 Wallet".to_string(), "", String::new()),
            Kind::Test => ("TEST", "z0 Wallet (test network)".to_string(), "Test network", "Coins on the test network have no value. Use them to try things out.".to_string()),
            Kind::Dev => ("DEV", format!("z0 Wallet ({network})"), "Developer network", format!("Network {network}, for development only. Coins have no value.")),
        };
        let prefix_note = match kind {
            Kind::Main => String::new(),
            _ => format!("{prefix} addresses work only on {network}. A main-network address starts with z01, so a payment can never cross networks by mistake."),
        };
        Self { kind, name: network.to_string(), badge: badge.into(), title, notice_title: notice_title.into(), notice, prefix, prefix_note, proof_notice: z0_wallet::stake::PROOF_NOTICE.to_string() }
    }

    pub fn is_main(&self) -> bool {
        self.kind == Kind::Main
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn main_has_no_badge_and_no_network_notice() {
        let p = Profile::new("z0-main");
        assert!(p.is_main());
        assert_eq!(p.badge, "");
        assert_eq!(p.title, "z0 Wallet");
        assert!(p.notice.is_empty() && p.notice_title.is_empty() && p.prefix_note.is_empty());
        assert_eq!(p.prefix, "z01");
        // The proof notice is not a network notice: it is stated on main too.
        assert!(p.proof_notice.contains("zero-knowledge, PQ128"));
    }

    #[test]
    fn other_networks_are_marked() {
        let test = Profile::new("z0-test");
        assert_eq!((test.badge.as_str(), test.prefix.as_str()), ("TEST", "z0t1"));
        assert!(test.title.contains("test"));
        let dev = Profile::new("z0-dev");
        assert_eq!((dev.badge.as_str(), dev.prefix.as_str()), ("DEV", "z0dev1"));
        assert!(dev.notice.contains("development only"));
        for p in [test, dev] {
            assert!(!p.is_main() && !p.notice.is_empty() && !p.prefix_note.is_empty());
        }
    }
}
