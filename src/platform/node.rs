//! How the GUI reaches the chain. [`BuiltinNode`] runs the z0d shipped with the wallet in the
//! background and lets the wallet use the public nodes until
//! that node has caught up. [`AttachToRunning`] only talks to a node the user runs.

use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use z0_wallet::{HttpNode, NodeRpc, WalletError};

use crate::settings::{NodeConfig, NodeMode};

/// Opens one RPC client per call, from any thread (a long job on a thread of its own).
pub type Connector = Arc<dyn Fn() -> Result<Box<dyn NodeRpc>, WalletError> + Send + Sync>;

/// The built-in node as the status line shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalNode {
    /// `Node starting`, `Node syncing 42%`, or empty.
    pub text: String,
    /// It has caught up and the wallet uses it.
    pub ready: bool,
}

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

    /// Check the built-in node (start it, measure its sync). Nothing for other providers.
    fn local(&mut self, _cfg: &NodeConfig) -> LocalNode {
        LocalNode::default()
    }

    /// Stop what this provider started.
    fn shutdown(&mut self) {}

    /// Short description for the settings screen.
    fn describe(&self) -> &'static str;
}

/// The network's rules from the shipped bundle (`genesis.json`), read once. With them the
/// wallet checks the header chain of public nodes itself (`z0_wallet::headers`).
fn light_rules() -> Option<z0_wallet::headers::LightRules> {
    static RULES: std::sync::OnceLock<Option<z0_wallet::headers::LightRules>> = std::sync::OnceLock::new();
    let kind = crate::network::Kind::of(crate::network());
    RULES.get_or_init(|| crate::bundle::Bundle::find().chain_dir(kind).and_then(|dir| z0_wallet::headers::LightRules::load(&dir).ok())).clone()
}

fn public_client(urls: &[String]) -> Box<dyn NodeRpc> {
    let choice = z0_wallet::NodeChoice::Public { urls: urls.to_vec() };
    match z0_wallet::light::connect_checked(&choice, None, light_rules()) {
        Ok(client) => Box::new(client),
        Err(e) => Box::new(Unavailable(e.to_string())),
    }
}

/// An HTTP client for `cfg`; the token is read from the token file each time. In public mode
/// (and for the built-in node until it has synced), the public nodes with failover.
fn http_client(cfg: &NodeConfig) -> Box<dyn NodeRpc> {
    if cfg.mode() != NodeMode::Own {
        return public_client(&cfg.public_urls);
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

    fn request(&mut self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, z0_wallet::node::CallFailure> {
        self.inner.request(method, params)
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

/// Use a z0d that is already running (no built-in node: that mode uses the public nodes).
pub struct AttachToRunning;

impl NodeProvider for AttachToRunning {
    fn ensure_running(&mut self, _cfg: &NodeConfig) -> Result<(), WalletError> {
        Ok(())
    }

    fn describe(&self) -> &'static str {
        "Attach to a running z0d"
    }
}

/// Where the built-in node runs and what it starts from.
#[derive(Clone, Debug)]
pub struct BuiltinSetup {
    /// The shipped z0d (`None`: the wallet has none, the public nodes serve it).
    pub exe: Option<PathBuf>,
    /// The shipped network bundle, copied into `data` before the first start.
    pub bundle: Option<PathBuf>,
    pub data: PathBuf,
    /// z0d's `--network` (`main`, `test`, `dev`).
    pub network: &'static str,
    /// Seeds: z0d dials them only until it has found other peers.
    pub peers: Vec<String>,
    pub rpc_port: u16,
    pub p2p_port: u16,
}

/// The seeds to dial: `Z0_SEED_NODES` (comma separated) when set, else `default`. A seed may
/// be pinned to its identity, `host:port#<fingerprint>`, with the fingerprint the seed's z0d
/// prints at start ("P2P identity").
fn seeds(default: &[String]) -> Vec<String> {
    match std::env::var("Z0_SEED_NODES") {
        Ok(v) if !v.trim().is_empty() => v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        _ => default.to_vec(),
    }
}

/// Inbound peers the built-in node accepts when incoming peers are on.
pub const WALLET_INBOUND: u16 = 16;

/// The status text while a node has no peers yet.
pub fn connecting(peers: u64) -> String {
    format!("Connecting to peers ({peers})")
}

/// z0d's arguments after the data directory and the RPC address: the P2P address, seeds,
/// and with `accept` a few inbound peers, a router mapping and the address advertised once a
/// peer reached it; without, loopback only and nothing advertised.
fn node_args(s: &BuiltinSetup, accept: bool) -> Vec<String> {
    let host = if accept { "0.0.0.0" } else { "127.0.0.1" };
    let mut a = vec![format!("{host}:{}", s.p2p_port)];
    for p in seeds(&s.peers) {
        a.extend(["--seed".to_string(), p]);
    }
    if accept {
        a.extend(["--max-inbound".into(), WALLET_INBOUND.to_string(), "--upnp".into(), "--advertise".into(), "auto".into()]);
    } else {
        a.extend(["--advertise".into(), "off".into()]);
    }
    a
}

/// Blocks a node may trail the public nodes and still count as caught up, and when the chain's
/// height can only be estimated from the clock.
const BEHIND_EXACT: u64 = 2;
const BEHIND_ESTIMATE: u64 = 240;

/// z0d writes this to its log right before it binds the RPC port, and exits at once when the
/// bind fails.
const RPC_LINE: &str = "z0d: RPC on http://";
/// How long z0d must outlive that line before the port counts as its own.
const BIND_GRACE: Duration = Duration::from_secs(2);

pub struct BuiltinNode {
    setup: BuiltinSetup,
    child: Option<Child>,
    /// The process id of a z0d this wallet started in an earlier run and that still runs (the
    /// wallet did not quit cleanly).
    adopted: Option<u32>,
    /// When the running z0d's log first showed [`RPC_LINE`] for the RPC port.
    announced: Option<Instant>,
    grace: Duration,
    /// How long a z0d of an earlier run gets to exit after the `stop` RPC.
    stop_wait: Duration,
    /// Why it cannot run (no z0d, no genesis.json yet, it exited). The public nodes carry on.
    off: Option<String>,
    ready: Arc<AtomicBool>,
    /// Whether the z0d this wallet started accepts peers (`None`: adopted, not known).
    accepting: Option<bool>,
    /// Why the running z0d is not used yet, as last written to the wallet log.
    waiting: String,
    /// The chain snapshot a new main chain node starts from.
    fetch: Option<super::snapshot::Fetch>,
}

/// Whether process `pid` of this user runs a program with the file name of `exe`. Any copy
/// counts, so the z0d of another wallet version is found as well.
fn runs_program(pid: u32, exe: &Path) -> bool {
    let Some(name) = exe.file_name() else { return false };
    if cfg!(windows) {
        tasklist_shows(pid, exe)
    } else if Path::new("/proc/self").exists() {
        // Only this user's processes have a readable link here.
        std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| p.file_name() == Some(name))
    } else {
        ps_shows(pid, name)
    }
}

/// Without /proc (macOS): `ps` lists `pid` under this user's id with the program `name`.
fn ps_shows(pid: u32, name: &std::ffi::OsStr) -> bool {
    static UID: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let uid = UID.get_or_init(|| {
        let out = std::process::Command::new("id").arg("-u").stdin(Stdio::null()).output().ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|u| !u.is_empty())
    });
    let Some(uid) = uid else { return false };
    let Ok(out) = std::process::Command::new("ps").args(["-o", "uid=,comm=", "-p", &pid.to_string()]).stdin(Stdio::null()).output() else {
        return false;
    };
    ps_row(&String::from_utf8_lossy(&out.stdout), uid, name)
}

/// Whether `ps -o uid=,comm=` output has a row with user id `uid` and program `name`.
fn ps_row(text: &str, uid: &str, name: &std::ffi::OsStr) -> bool {
    text.lines().any(|line| {
        line.trim().split_once(char::is_whitespace).is_some_and(|(u, comm)| u == uid && Path::new(comm.trim()).file_name() == Some(name))
    })
}

/// Stop process `pid` at once (a z0d that ignored the `stop` RPC).
fn kill(pid: u32) {
    let mut cmd = if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let mut c = z0_wallet::prover::command(root.join("System32").join("taskkill.exe"));
        c.args(["/PID", &pid.to_string(), "/F"]);
        c
    } else {
        let mut c = std::process::Command::new("kill");
        c.args(["-9", &pid.to_string()]);
        c
    };
    let _ = cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

/// What identifies the z0d a wallet started: its path, size and modification time. Another
/// wallet version ships another binary, so its node is not taken over.
fn fingerprint(exe: &Path) -> String {
    let meta = std::fs::metadata(exe).ok();
    let len = meta.as_ref().map_or(0, |m| m.len());
    let modified = meta.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    format!("{} {len} {modified}", exe.display())
}

/// `z0d.pid`: the process id, then the fingerprint of the program (absent in files of
/// earlier wallets).
fn read_pid_file(text: &str) -> (Option<u32>, Option<&str>) {
    let mut lines = text.lines();
    let pid = lines.next().and_then(|l| l.trim().parse().ok());
    (pid, lines.next().map(str::trim).filter(|l| !l.is_empty()))
}

/// Windows: `tasklist` lists `pid` under this user with the image name of `exe`.
fn tasklist_shows(pid: u32, exe: &Path) -> bool {
    let (Some(name), Some(root), Ok(user)) = (exe.file_name().and_then(|n| n.to_str()), std::env::var_os("SystemRoot"), std::env::var("USERNAME")) else {
        return false;
    };
    let mut cmd = z0_wallet::prover::command(PathBuf::from(root).join("System32").join("tasklist.exe"));
    cmd.args(["/FI", &format!("PID eq {pid}"), "/FI", &format!("USERNAME eq {user}"), "/FO", "CSV", "/NH"]).stdin(Stdio::null());
    cmd.output().is_ok_and(|o| tasklist_row(&String::from_utf8_lossy(&o.stdout), name, pid))
}

/// Whether `tasklist /FO CSV /NH` output has a row with image `name` and process id `pid`.
fn tasklist_row(text: &str, name: &str, pid: u32) -> bool {
    text.lines().any(|line| {
        let mut fields = line.split(',').map(|f| f.trim().trim_matches('"'));
        fields.next().is_some_and(|n| n.eq_ignore_ascii_case(name)) && fields.next() == Some(pid.to_string().as_str())
    })
}

/// Windows: the process listening on 127.0.0.1:`port`, from `netstat -ano`.
fn port_listener(port: u16) -> Option<u32> {
    if !cfg!(windows) {
        return None;
    }
    let root = std::env::var_os("SystemRoot")?;
    let mut cmd = z0_wallet::prover::command(PathBuf::from(root).join("System32").join("NETSTAT.EXE"));
    cmd.args(["-ano", "-p", "TCP"]).stdin(Stdio::null()).stderr(Stdio::null());
    let out = cmd.output().ok()?;
    netstat_listener(&String::from_utf8_lossy(&out.stdout), port)
}

/// The process id on the `netstat -ano` row listening on 127.0.0.1:`port`. The state column
/// is translated, so a listening row is told by its empty remote end.
fn netstat_listener(text: &str, port: u16) -> Option<u32> {
    let local = format!("127.0.0.1:{port}");
    text.lines().find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 5 && f[0].eq_ignore_ascii_case("TCP") && f[1] == local && f[2] == "0.0.0.0:0" {
            f[f.len() - 1].parse().ok()
        } else {
            None
        }
    })
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let target = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &target)?;
        } else {
            std::fs::copy(e.path(), &target)?;
        }
    }
    Ok(())
}

/// A node folder started from another genesis (an earlier chain of the network) is renamed to
/// `<folder>-previous-<n>`, so the node starts the shipped chain from an empty folder.
fn set_aside_other_chain(data: &Path, shipped: &Path) -> Result<(), String> {
    let (Ok(ours), Ok(found)) = (std::fs::read(shipped), std::fs::read(data.join("genesis.json"))) else { return Ok(()) };
    if ours == found {
        return Ok(());
    }
    let old = (1..)
        .map(|n| {
            let mut p = data.as_os_str().to_owned();
            p.push(format!("-previous-{n}"));
            PathBuf::from(p)
        })
        .find(|p| !p.exists())
        .expect("a free name");
    std::fs::rename(data, &old).map_err(|e| format!("{} holds an earlier chain and cannot be moved aside ({e}); stop the z0d that uses it", data.display()))?;
    std::fs::create_dir_all(data).map_err(|e| format!("{}: {e}", data.display()))
}

impl BuiltinNode {
    pub fn new(setup: BuiltinSetup) -> Self {
        let off = setup.exe.is_none().then(|| "this wallet has no built-in node".to_string());
        Self { setup, child: None, adopted: None, announced: None, grace: BIND_GRACE, stop_wait: Duration::from_secs(30), off, ready: Arc::new(AtomicBool::new(false)), accepting: None, waiting: String::new(), fetch: None }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.setup.rpc_port)
    }

    fn local_client(&self) -> Result<HttpNode, WalletError> {
        HttpNode::from_token_file(&self.url(), &self.setup.data.join("rpc-token"))
    }

    fn pid_file(&self) -> PathBuf {
        self.setup.data.join("z0d.pid")
    }

    /// Whether z0d is running (started by this wallet or adopted).
    pub fn is_running(&mut self) -> bool {
        if let Some(c) = &mut self.child {
            if let Ok(Some(status)) = c.try_wait() {
                self.child = None;
                self.announced = None;
                self.ready.store(false, Ordering::Relaxed);
                self.off = Some(format!("z0d stopped ({status}), see {}", self.setup.data.join("z0d.log").display()));
            }
        }
        if let (Some(pid), Some(exe)) = (self.adopted, &self.setup.exe) {
            if !runs_program(pid, exe) {
                self.adopted = None;
                self.announced = None;
                self.ready.store(false, Ordering::Relaxed);
            }
        }
        self.child.is_some() || self.adopted.is_some()
    }

    /// Whether the RPC port is held by this wallet's z0d, so that the RPC token may be sent
    /// there. z0d announces the port in its log right before it binds it and exits when the
    /// bind fails, so a z0d still running [`BIND_GRACE`] after the announcement holds the port.
    /// Whatever else listens there (a process that took the port first) is never contacted.
    fn owns_port(&mut self) -> bool {
        if !self.is_running() {
            return false;
        }
        if self.announced.is_none() && (self.log_announces() || self.listens()) {
            self.announced = Some(Instant::now());
        }
        self.announced.is_some_and(|t| t.elapsed() >= self.grace) && self.is_running()
    }

    /// Whether this wallet's z0d is the process listening on the RPC port. Asked of the
    /// system where the node log cannot be read (Windows only; elsewhere the log is used).
    fn listens(&self) -> bool {
        let pid = self.child.as_ref().map(Child::id).or(self.adopted);
        pid.is_some_and(|pid| port_listener(self.setup.rpc_port) == Some(pid))
    }

    /// Whether the node log shows z0d announcing this wallet's RPC port.
    fn log_announces(&self) -> bool {
        let line = format!("{RPC_LINE}127.0.0.1:{} ", self.setup.rpc_port);
        std::fs::read(self.setup.data.join("z0d.log")).is_ok_and(|log| String::from_utf8_lossy(&log).contains(&line))
    }

    /// Stop a z0d of an earlier run that is not taken over: the `stop` RPC when its log
    /// announced this port, a kill if it is still running after that.
    fn retire(&mut self, pid: u32, exe: &Path) {
        crate::log::line(&format!("built-in node: stopping z0d {pid} of an earlier run"));
        if self.log_announces() {
            if let Ok(mut n) = self.local_client() {
                let _ = n.call("stop", json!({}));
            }
        }
        let gone = |wait: Duration| {
            let deadline = Instant::now() + wait;
            while runs_program(pid, exe) {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            true
        };
        if !gone(self.stop_wait) {
            kill(pid);
            if !gone(Duration::from_secs(10)) {
                crate::log::line(&format!("built-in node: z0d {pid} is still running"));
            }
        }
        let _ = std::fs::remove_file(self.pid_file());
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    /// Why the built-in node is not running, if it cannot.
    pub fn problem(&self) -> Option<&str> {
        self.off.as_deref()
    }

    /// Copy what the node starts from (chain parameters, suite keys) into its data directory.
    fn prepare(&self) -> Result<(), String> {
        let data = &self.setup.data;
        std::fs::create_dir_all(data).map_err(|e| format!("{}: {e}", data.display()))?;
        if let Some(b) = &self.setup.bundle {
            let kind = match self.setup.network {
                "main" => crate::network::Kind::Main,
                "test" => crate::network::Kind::Test,
                _ => crate::network::Kind::Dev,
            };
            let chain = if kind == crate::network::Kind::Test { b.join("test") } else { b.clone() };
            set_aside_other_chain(data, &chain.join("genesis.json"))?;
            for name in ["genesis.json", "network.json"] {
                if chain.join(name).is_file() && !data.join(name).exists() {
                    std::fs::copy(chain.join(name), data.join(name)).map_err(|e| format!("{name}: {e}"))?;
                }
            }
            let mut keys = crate::bundle::key_packages(kind).map_or(vec!["payment-suites", "stake-suites"], |(p, s)| vec![p, s]);
            keys.extend(crate::bundle::fork_key_package(kind));
            keys.extend(crate::bundle::batch_key_package(kind));
            for dir in keys {
                if b.join(dir).is_dir() {
                    copy_dir(&b.join(dir), &data.join(dir)).map_err(|e| format!("{dir}: {e}"))?;
                }
            }
        }
        if self.setup.network != "dev" && !data.join("genesis.json").is_file() {
            return Err("no genesis.json yet".into());
        }
        Ok(())
    }

    fn start(&mut self, accept: bool) {
        // A changed incoming peers setting takes a restart.
        if self.child.is_some() && self.accepting.is_some_and(|a| a != accept) {
            self.stop();
        }
        if self.off.is_some() || self.is_running() {
            return;
        }
        self.announced = None;
        // A z0d of an earlier run is found by the process id this wallet recorded, never by
        // what answers on the port. It is taken back only when it runs the same program and its
        // log, the one it has been writing since, announced the port; any other is stopped.
        let recorded = std::fs::read_to_string(self.pid_file()).unwrap_or_default();
        if let (Some(pid), Some(exe)) = (read_pid_file(&recorded).0, self.setup.exe.clone()) {
            if runs_program(pid, &exe) {
                if read_pid_file(&recorded).1 == Some(fingerprint(&exe).as_str()) && self.log_announces() {
                    crate::log::line(&format!("built-in node: using z0d {pid} of the last run"));
                    self.adopted = Some(pid);
                    return;
                }
                self.retire(pid, &exe);
            }
        }
        if let Err(e) = self.prepare() {
            crate::log::line(&format!("built-in node: {e}"));
            self.off = Some(e);
            return;
        }
        // A new main chain node starts from the snapshot; one behind a proxy syncs from peers.
        if self.setup.network == "main" && !self.setup.data.join("blocks.z0").exists() && !self.proxied() {
            let data = self.setup.data.clone();
            if !self.fetch.get_or_insert_with(|| super::snapshot::start(data)).finished() {
                return;
            }
        }
        let s = &self.setup;
        let log = std::fs::File::create(s.data.join("z0d.log"));
        let mut cmd = z0_wallet::prover::command(s.exe.as_ref().expect("checked in new"));
        cmd.arg("--network").arg(s.network).arg(&s.data).arg(format!("127.0.0.1:{}", s.rpc_port));
        cmd.args(node_args(s, accept)).stdin(Stdio::null()).stdout(Stdio::null());
        cmd.stderr(log.map_or_else(|_| Stdio::null(), Stdio::from));
        match cmd.spawn() {
            Ok(c) => {
                let _ = std::fs::write(self.pid_file(), format!("{}\n{}\n", c.id(), fingerprint(s.exe.as_ref().expect("checked in new"))));
                self.child = Some(c);
                self.accepting = Some(accept);
            }
            Err(e) => {
                crate::log::line(&format!("built-in node: cannot start z0d: {e}"));
                self.off = Some(format!("cannot start z0d: {e}"));
            }
        }
    }

    /// Stop z0d: the `stop` RPC (it exits between block writes), then a kill if it lingers.
    pub fn stop(&mut self) {
        // Asked over RPC only when the port is z0d's; a z0d that has not opened it is killed.
        let asked = self.owns_port();
        self.ready.store(false, Ordering::Relaxed);
        if self.child.is_none() && self.adopted.is_none() {
            return;
        }
        if asked {
            if let Ok(mut n) = self.local_client() {
                let _ = n.call("stop", json!({}));
            }
        }
        self.adopted = None;
        self.announced = None;
        if let Some(mut c) = self.child.take() {
            let deadline = Instant::now() + if asked { Duration::from_secs(15) } else { Duration::ZERO };
            let mut exited = false;
            while !exited && Instant::now() < deadline {
                exited = matches!(c.try_wait(), Ok(Some(_)));
                if !exited {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            if !exited {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = std::fs::remove_file(self.pid_file());
        }
    }

    /// Whether the node's `z0d.json` sends its peer connections through a proxy.
    fn proxied(&self) -> bool {
        std::fs::read(self.setup.data.join("z0d.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|c| c["proxy"].as_str().is_some_and(|p| !p.trim().is_empty()))
    }

    /// The chain height to catch up with: the public nodes', or one estimated from the clock
    /// (`exact` false). A node behind a proxy does not have the wallet ask the public nodes
    /// past it.
    fn reference(cfg: &NodeConfig, info: &Value, proxied: bool) -> Option<(u64, bool)> {
        if !cfg.public_urls.is_empty() && !proxied {
            if let Some(h) = public_client(&cfg.public_urls).call("getinfo", json!({})).ok().and_then(|v| v["height"].as_u64()) {
                return Some((h, true));
            }
        }
        let genesis = info["genesis_time"].as_u64()?;
        let spacing = info["block_target_seconds"].as_u64().filter(|s| *s > 0)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        Some((now.saturating_sub(genesis) / spacing, false))
    }
}

impl Drop for BuiltinNode {
    fn drop(&mut self) {
        self.stop();
    }
}

impl NodeProvider for BuiltinNode {
    fn ensure_running(&mut self, cfg: &NodeConfig) -> Result<(), WalletError> {
        if cfg.mode() == NodeMode::Builtin {
            self.start(cfg.accept_peers);
        }
        Ok(())
    }

    fn connect(&mut self, cfg: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
        self.ensure_running(cfg)?;
        if cfg.mode() == NodeMode::Builtin && self.is_ready() && self.owns_port() {
            if let Ok(n) = self.local_client() {
                return Ok(Box::new(n));
            }
        }
        Ok(http_client(cfg))
    }

    fn connector(&mut self, cfg: &NodeConfig) -> Result<Connector, WalletError> {
        self.ensure_running(cfg)?;
        let cfg = cfg.clone();
        let (ready, url, token) = (self.ready.clone(), self.url(), self.setup.data.join("rpc-token"));
        Ok(Arc::new(move || {
            if cfg.mode() == NodeMode::Builtin && ready.load(Ordering::Relaxed) {
                if let Ok(n) = HttpNode::from_token_file(&url, &token) {
                    return Ok(Box::new(n) as Box<dyn NodeRpc>);
                }
            }
            Ok(http_client(&cfg))
        }))
    }

    fn local(&mut self, cfg: &NodeConfig) -> LocalNode {
        if cfg.mode() != NodeMode::Builtin {
            self.stop();
            return LocalNode::default();
        }
        self.start(cfg.accept_peers);
        if let Some(f) = self.fetch.as_ref().filter(|f| !f.finished()) {
            return LocalNode { text: f.status(), ready: false };
        }
        if !self.is_running() {
            return LocalNode::default();
        }
        let info = if self.owns_port() {
            self.local_client().and_then(|mut n| n.call("getinfo", json!({}))).map_err(|e| format!("getinfo failed: {e}"))
        } else if self.log_announces() {
            Err("waiting for the RPC port".to_string())
        } else {
            let log = self.setup.data.join("z0d.log");
            Err(match std::fs::read(&log) {
                Err(e) => format!("cannot read {}: {e}", log.display()),
                Ok(_) => format!("no RPC line in {} yet", log.display()),
            })
        };
        let info = match info {
            Ok(info) => info,
            Err(why) => {
                if why != self.waiting {
                    crate::log::line(&format!("built-in node: {why}"));
                    self.waiting = why;
                }
                self.ready.store(false, Ordering::Relaxed);
                return LocalNode { text: "Node starting".into(), ready: false };
            }
        };
        if self.is_ready() {
            return LocalNode { text: String::new(), ready: true };
        }
        let height = info["height"].as_u64().unwrap_or(0);
        let peers = info["peers"]["count"].as_u64().unwrap_or(0);
        let Some((target, exact)) = Self::reference(cfg, &info, self.proxied()) else {
            return LocalNode { text: "Node syncing".into(), ready: false };
        };
        let margin = if exact { BEHIND_EXACT } else { BEHIND_ESTIMATE };
        if peers > 0 && height + margin >= target {
            self.ready.store(true, Ordering::Relaxed);
            return LocalNode { text: String::new(), ready: true };
        }
        if peers == 0 {
            return LocalNode { text: connecting(peers), ready: false };
        }
        let pct = (height.saturating_mul(100) / target.max(1)).min(99);
        LocalNode { text: format!("Node syncing {pct}%"), ready: false }
    }

    fn shutdown(&mut self) {
        self.stop();
    }

    fn describe(&self) -> &'static str {
        "Built-in node"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::sync::Mutex;

    #[test]
    fn netstat_rows() {
        let text = "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n  TCP    0.0.0.0:9935           0.0.0.0:0              LISTENING       16244\r\n  TCP    127.0.0.1:9934         127.0.0.1:50211        ESTABLISHED     16244\r\n  TCP    127.0.0.1:9934         0.0.0.0:0              ABH\u{d6}REN         16244\r\n  TCP    127.0.0.1:19934        0.0.0.0:0              LISTENING       77\r\n";
        assert_eq!(netstat_listener(text, 9934), Some(16244));
        assert_eq!(netstat_listener(text, 9930), None);
        assert_eq!(netstat_listener(text, 19934), Some(77));
    }

    #[test]
    fn the_node_accepts_peers_only_when_the_user_helps_the_network() {
        let s = BuiltinSetup { exe: None, bundle: None, data: PathBuf::from("d"), network: "main", peers: vec!["seed1.z0.network:9931".into()], rpc_port: 1, p2p_port: 9931 };
        let on = node_args(&s, true);
        assert_eq!(on[0], "0.0.0.0:9931");
        assert!(on.windows(2).any(|w| w == ["--seed", "seed1.z0.network:9931"]));
        assert!(on.windows(2).any(|w| w == ["--max-inbound", "16"]) && on.contains(&"--upnp".to_string()));
        assert!(on.windows(2).any(|w| w == ["--advertise", "auto"]));
        let off = node_args(&s, false);
        assert_eq!(off[0], "127.0.0.1:9931");
        assert!(off.windows(2).any(|w| w == ["--advertise", "off"]) && !off.contains(&"--upnp".to_string()));
        assert_eq!(connecting(0), "Connecting to peers (0)");
    }

    #[test]
    fn the_compiled_seeds_are_pinned() {
        for s in crate::SEED_NODES {
            let (addr, fp) = s.split_once('#').expect("pinned");
            assert!(addr.ends_with(":9931"), "{s}");
            assert!(fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "{s}");
        }
        let args = node_args(&BuiltinSetup { exe: None, bundle: None, data: PathBuf::from("d"), network: "main", peers: crate::SEED_NODES.iter().map(|s| s.to_string()).collect(), rpc_port: 1, p2p_port: 9931 }, false);
        assert!(crate::SEED_NODES.iter().all(|s| args.windows(2).any(|w| w[0] == "--seed" && w[1] == *s)));
    }

    #[test]
    fn pid_files_and_ps_rows() {
        assert_eq!(read_pid_file("4312\n/opt/z0/bin/z0d 100 200\n"), (Some(4312), Some("/opt/z0/bin/z0d 100 200")));
        assert_eq!(read_pid_file("4312"), (Some(4312), None));
        assert_eq!(read_pid_file(""), (None, None));
        let name = std::ffi::OsStr::new("z0d");
        assert!(ps_row("  501 /Applications/z0 Wallet.app/Contents/MacOS/z0d\n", "501", name));
        assert!(!ps_row("  0 /Applications/z0 Wallet.app/Contents/MacOS/z0d\n", "501", name));
        assert!(!ps_row("  501 /usr/bin/sleep\n", "501", name) && !ps_row("", "501", name));
    }

    #[test]
    fn tasklist_rows() {
        let out = "\"z0d.exe\",\"4312\",\"Console\",\"1\",\"181,204 K\"\r\n";
        assert!(tasklist_row(out, "z0d.exe", 4312) && tasklist_row(out, "Z0D.EXE", 4312));
        assert!(!tasklist_row(out, "z0d.exe", 431) && !tasklist_row(out, "other.exe", 4312));
        assert!(!tasklist_row("INFO: No tasks are running which match the specified criteria.\r\n", "z0d.exe", 4312));
    }

    /// Something on a local port that answers every request like a node and keeps what it got.
    #[cfg(unix)]
    fn listener() -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let n = c.read(&mut buf).unwrap_or(0);
                s.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = r#"{"result":{"height":1,"peers":{"count":0}}}"#;
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        (port, seen)
    }

    #[cfg(unix)]
    fn data_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z0-gui-node-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // The token of an earlier run.
        std::fs::write(d.join("rpc-token"), "00112233445566778899aabbccddeeff0011223344556677").unwrap();
        d
    }

    /// A stand-in for z0d: announces its RPC port as z0d does, then does `then`.
    #[cfg(unix)]
    fn fake_z0d(dir: &Path, then: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let exe = dir.join("z0d.sh");
        std::fs::write(&exe, format!("#!/bin/sh\necho \"z0d: RPC on http://$4 (token in $3/rpc-token)\" >&2\n{then}\n")).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        exe
    }

    #[cfg(unix)]
    fn builtin(exe: PathBuf, data: &Path, port: u16) -> (BuiltinNode, NodeConfig) {
        let mut node = BuiltinNode::new(BuiltinSetup { exe: Some(exe), bundle: None, data: data.to_path_buf(), network: "dev", peers: vec![], rpc_port: port, p2p_port: port });
        node.grace = Duration::from_millis(300);
        node.stop_wait = Duration::from_millis(500);
        let mut cfg = crate::settings::Settings::default().node;
        cfg.public_urls = vec![];
        assert_eq!(cfg.mode(), NodeMode::Builtin);
        (node, cfg)
    }

    /// Another process holds the RPC port: z0d announces, fails to bind and exits. The wallet
    /// sends that process nothing, with a token of an earlier run on disk.
    #[cfg(unix)]
    #[test]
    fn a_port_held_by_another_process_never_gets_the_token() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("squat");
        let (port, seen) = listener();
        let (mut node, cfg) = builtin(fake_z0d(&d, "exit 1"), &d, port);
        for _ in 0..12 {
            assert!(!node.local(&cfg).ready);
            assert!(!node.owns_port());
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(node.problem().is_some_and(|p| p.contains("z0d stopped")), "{:?}", node.problem());
        node.stop();
        assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock().unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// z0d that keeps running after its announcement holds the port: the wallet talks to it,
    /// and only after the grace time.
    #[cfg(unix)]
    #[test]
    fn the_own_node_is_used_once_it_holds_the_port() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("own");
        let (port, seen) = listener();
        let (mut node, cfg) = builtin(fake_z0d(&d, "exec sleep 5"), &d, port);
        assert_eq!(node.local(&cfg).text, "Node starting");
        assert!(seen.lock().unwrap().is_empty());
        let pid_file = std::fs::read_to_string(d.join("z0d.pid")).unwrap();
        assert_eq!(read_pid_file(&pid_file), (Some(node.child.as_ref().unwrap().id()), Some(fingerprint(&d.join("z0d.sh")).as_str())));
        let started = Instant::now();
        while node.local(&cfg).text == "Node starting" {
            assert!(started.elapsed() < Duration::from_secs(4), "never used");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(seen.lock().unwrap().iter().all(|r| r.contains("Bearer 00112233")) && !seen.lock().unwrap().is_empty());
        node.stop();
        assert!(!d.join("z0d.pid").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_folder_of_an_earlier_chain_is_set_aside() {
        let root = std::env::temp_dir().join(format!("z0-gui-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (bundle, data) = (root.join("bundle"), root.join("node"));
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(bundle.join("genesis.json"), "new").unwrap();
        std::fs::write(data.join("genesis.json"), "new").unwrap();
        set_aside_other_chain(&data, &bundle.join("genesis.json")).unwrap();
        assert!(data.join("genesis.json").is_file());

        std::fs::write(data.join("genesis.json"), "old").unwrap();
        std::fs::write(data.join("blocks.z0"), "old blocks").unwrap();
        set_aside_other_chain(&data, &bundle.join("genesis.json")).unwrap();
        assert!(!data.join("genesis.json").exists() && !data.join("blocks.z0").exists());
        assert_eq!(std::fs::read_to_string(root.join("node-previous-1").join("blocks.z0")).unwrap(), "old blocks");

        std::fs::write(data.join("genesis.json"), "older").unwrap();
        set_aside_other_chain(&data, &bundle.join("genesis.json")).unwrap();
        assert!(root.join("node-previous-2").join("genesis.json").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A z0d left by an earlier run is taken back by its recorded process id only.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_left_over_node_is_adopted_by_process_id_not_by_port() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("adopt");
        let (port, seen) = listener();
        let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
        let (mut node, cfg) = builtin(sleep.clone(), &d, port);
        // Something answers on the port and no process is recorded: not adopted. The wallet
        // starts its own (here a program that exits at once) and sends nothing.
        node.local(&cfg);
        assert!(node.adopted.is_none());
        std::thread::sleep(Duration::from_millis(400));
        node.local(&cfg);
        assert!(seen.lock().unwrap().is_empty());
        node.stop();

        // A recorded process that runs another program is not z0d either.
        let (mut node, cfg) = builtin(sleep.clone(), &d, port);
        std::fs::write(d.join("z0d.pid"), std::process::id().to_string()).unwrap();
        node.local(&cfg);
        assert!(node.adopted.is_none());
        node.stop();

        // The recorded process runs the node program and its log announced the port: adopted.
        let mut left = std::process::Command::new(&sleep).arg("30").spawn().unwrap();
        std::fs::write(d.join("z0d.pid"), format!("{}\n{}\n", left.id(), fingerprint(&sleep))).unwrap();
        std::fs::write(d.join("z0d.log"), format!("z0d: RPC on http://127.0.0.1:{port} (token in x)\n")).unwrap();
        let (mut node, cfg) = builtin(sleep.clone(), &d, port);
        assert_eq!(node.local(&cfg).text, "Node starting");
        assert_eq!(node.adopted, Some(left.id()));
        assert!(seen.lock().unwrap().is_empty());
        std::thread::sleep(Duration::from_millis(400));
        assert_ne!(node.local(&cfg).text, "Node starting");
        assert!(!seen.lock().unwrap().is_empty());
        // Once it is gone the port is no longer the wallet's.
        left.kill().unwrap();
        left.wait().unwrap();
        assert!(!node.owns_port() && node.adopted.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A z0d left by another wallet version (no fingerprint, or another one) is stopped, not
    /// taken over, and the wallet starts its own.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_node_of_another_wallet_version_is_replaced() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("replace");
        let (port, _seen) = listener();
        let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
        for pid_line in ["", "\n/other/z0d 1 2"] {
            let mut old = std::process::Command::new(&sleep).arg("30").spawn().unwrap();
            // Until its exec completes the new process still shows the test program.
            let started = Instant::now();
            while !runs_program(old.id(), &sleep) {
                assert!(started.elapsed() < Duration::from_secs(5), "the old node never started");
                std::thread::sleep(Duration::from_millis(10));
            }
            std::fs::write(d.join("z0d.pid"), format!("{}{pid_line}\n", old.id())).unwrap();
            std::fs::write(d.join("z0d.log"), "z0d: RPC on http://127.0.0.1:1 (token in x)\n").unwrap();
            let (mut node, cfg) = builtin(sleep.clone(), &d, port);
            node.local(&cfg);
            assert!(node.adopted.is_none());
            assert!(old.try_wait().unwrap().is_some(), "the old node still runs");
            assert!(node.child.is_some());
            node.stop();
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
