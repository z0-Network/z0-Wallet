//! How the GUI obtains a z0d node. The provider here attaches to a node the user runs, like
//! Bitcoin-Qt pointed at a running bitcoind; one that starts z0d itself would be another
//! [`NodeProvider`].

use std::sync::Arc;

use z0_wallet::{HttpNode, NodeRpc, WalletError};

use crate::settings::NodeConfig;

/// Opens one RPC client per call, from any thread (a long job on a thread of its own).
pub type Connector = Arc<dyn Fn() -> Result<Box<dyn NodeRpc>, WalletError> + Send + Sync>;

pub trait NodeProvider: Send {
    /// Make sure a node is available (start it if this provider manages one).
    fn ensure_running(&mut self, cfg: &NodeConfig) -> Result<(), WalletError>;

    /// An RPC client for one sync or status check. The token is read from the token file
    /// each time, so a restarted node with a new token is picked up.
    fn connect(&mut self, cfg: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
        self.ensure_running(cfg)?;
        Ok(http_client(cfg))
    }

    /// A [`Connector`] for a job on another thread (consolidating notes). The node is started
    /// first if this provider manages one; each client then reaches `cfg` like [`Self::connect`].
    fn connector(&mut self, cfg: &NodeConfig) -> Result<Connector, WalletError> {
        self.ensure_running(cfg)?;
        let cfg = cfg.clone();
        Ok(Arc::new(move || Ok(http_client(&cfg))))
    }

    /// Short description for the settings screen.
    fn describe(&self) -> &'static str;
}

/// An HTTP client for `cfg`; the token is read from the token file each time. In public mode,
/// the public nodes with failover (no token).
fn http_client(cfg: &NodeConfig) -> Box<dyn NodeRpc> {
    if cfg.public {
        let choice = z0_wallet::NodeChoice::Public { urls: cfg.public_urls.clone() };
        return match z0_wallet::connect(&choice, None) {
            Ok(client) => Box::new(client),
            Err(e) => Box::new(Unavailable(e.to_string())),
        };
    }
    match std::fs::read_to_string(&cfg.token_file) {
        Ok(token) => {
            let token = zeroize::Zeroizing::new(token);
            Box::new(HttpNode::new(&cfg.url, &token))
        }
        // Still contact the node without a token, so an absent node reads as "offline"
        // and a running one as "token missing".
        Err(e) => Box::new(NoToken { inner: HttpNode::new(&cfg.url, ""), why: format!("cannot read the RPC token file {}: {e}", cfg.token_file.display()) }),
    }
}

/// A client used when the token file is unreadable: a refusal is reported as the token problem.
struct NoToken {
    inner: HttpNode,
    why: String,
}

impl NodeRpc for NoToken {
    fn call(&mut self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, WalletError> {
        match self.inner.call(method, params) {
            Err(WalletError::Node(m)) if m.contains("unauthorized") => Err(WalletError::Node(self.why.clone())),
            other => other,
        }
    }
}

/// A client for a node setting that cannot work (an empty or invalid public node list).
struct Unavailable(String);

impl NodeRpc for Unavailable {
    fn call(&mut self, _method: &str, _params: serde_json::Value) -> Result<serde_json::Value, WalletError> {
        Err(WalletError::Node(self.0.clone()))
    }

    fn third_party(&self) -> bool {
        true
    }
}

/// v0: use a z0d that is already running.
pub struct AttachToRunning;

impl NodeProvider for AttachToRunning {
    fn ensure_running(&mut self, _cfg: &NodeConfig) -> Result<(), WalletError> {
        Ok(())
    }

    fn describe(&self) -> &'static str {
        "Attach to a running z0d"
    }
}
