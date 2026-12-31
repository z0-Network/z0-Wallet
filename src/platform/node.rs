//! How the GUI reaches the chain. [`BuiltinNode`] runs the z0d shipped with the wallet in the
//! background and lets the wallet use the public nodes until
//! that node has caught up. [`AttachToRunning`] only talks to a node the user runs.

use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use z0_wallet::{HttpNode, NodeRpc, WalletError};

use crate::settings::{NodeConfig, NodeMode};

/// Opens one RPC client per call, from any thread (a long job on a thread of its own).
pub type Connector = Arc<dyn Fn() -> Result<Box<dyn NodeRpc>, WalletError> + Send + Sync>;

/// The built-in node as the status line shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalNode {
    /// `Node starting`, `Loading chain 37%`, `Node syncing 42.0%, 32000 blocks left`, `No new blocks for 6 min, ...`,
    /// or empty.
    pub text: String,
    /// It has caught up and the wallet uses it.
    pub ready: bool,
}

impl LocalNode {
    /// It is behind and gets no blocks.
    pub fn is_stuck(&self) -> bool {
        self.text.starts_with("No new blocks for")
    }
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

    /// Stop the built-in node until [`Self::resume`], without waiting for it to exit.
    fn rest(&mut self) {}

    /// Let the built-in node run again.
    fn resume(&mut self) {}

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

/// Longest a call to the user's own node may take, submissions apart: the worker waits for it.
const OWN_CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// The same for the built-in node's status and its stop: it may be busy loading.
const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
/// Once it is in use a slow answer is waited for, so that a busy moment does not send the
/// wallet back to the public nodes.
const READY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long z0d gets to exit once asked, then it is killed.
const STOP_WAIT: Duration = Duration::from_secs(30);
/// How long a z0d of an earlier run gets to answer before it is replaced.
const ANSWER_WAIT: Duration = Duration::from_secs(60);

/// An HTTP client for `cfg`; the token is read from the token file each time. In public mode
/// (and for the built-in node until it has synced), the public nodes with failover.
fn http_client(cfg: &NodeConfig) -> Box<dyn NodeRpc> {
    if cfg.mode() != NodeMode::Own {
        return public_client(&cfg.public_urls);
    }
    match std::fs::read_to_string(&cfg.token_file) {
        Ok(token) => {
            let token = zeroize::Zeroizing::new(token);
            Box::new(HttpNode::new(&cfg.url, &token).with_call_timeout(OWN_CALL_TIMEOUT))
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

/// Blocks whose proofs the built-in node keeps: one day, the least z0d allows. Older blocks keep
/// their ids, statements and rewards only, so the data directory stops growing with the chain's
/// proofs.
pub const WALLET_PRUNE_DEPTH: u64 = 2_880;
/// Outbound peers of a synced wallet node besides its seed: few, so that slots stay free for
/// nodes that are catching up.
const SETTLED_PEERS: usize = 4;

/// The status text before z0d answers: the share of its blocks it has loaded once it says.
pub fn starting(loaded: Option<u64>) -> String {
    match loaded {
        Some(p) => format!("Loading chain {p}%"),
        None => "Node starting".into(),
    }
}

/// Rounded down, so it says 100% only at the tip.
fn syncing(height: u64, target: u64) -> String {
    let left = target.saturating_sub(height);
    let share = u128::from(height.min(target)) * 1000 / u128::from(target.max(1));
    format!("Node syncing {}.{}%, {left} blocks left", share / 10, share % 10)
}

/// The status text while the node is behind and gets no blocks.
pub fn no_new_blocks(waited: Duration) -> String {
    format!("No new blocks for {} min, reconnecting", waited.as_secs() / 60)
}

/// The status text while another program holds the node's RPC port.
pub fn port_in_use(port: u16) -> String {
    format!("Port {port} is used by another program")
}

/// The status text while a z0d runs that may be the one of the last run.
pub fn already_running(pid: u32) -> String {
    format!("z0d is already running (process {pid})")
}

/// The status text while a node has no peers yet.
pub fn connecting(peers: u64) -> String {
    format!("Connecting to peers ({peers})")
}

/// z0d's arguments after the data directory and the RPC address: the P2P address, seeds,
/// and with `accept` a few inbound peers, a router mapping and the address advertised once a
/// peer reached it; without, loopback only and nothing advertised.
fn node_args(s: &BuiltinSetup, accept: bool) -> Vec<String> {
    let host = if accept { "0.0.0.0" } else { "127.0.0.1" };
    let mut a = vec![format!("{host}:{}", s.p2p_port), "--prune-depth".into(), WALLET_PRUNE_DEPTH.to_string(), "--outbound-settled".into(), SETTLED_PEERS.to_string()];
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
/// A node that is behind and gets no block for this long is shown as stuck, and the wallet uses
/// the public nodes until it has caught up.
const NO_BLOCKS_WAIT: Duration = Duration::from_secs(300);

/// z0d writes this to its log right before it binds the RPC port, and exits at once when the
/// bind fails.
const RPC_LINE: &str = "z0d: RPC on http://";
/// z0d writes this, with the share done ("37%"), while it loads its block store at start.
const LOADING_LINE: &str = "z0d: loading blocks ";
/// How long z0d must outlive that line before the port counts as its own.
const BIND_GRACE: Duration = Duration::from_secs(2);
/// How long after a process lookup without an answer the next one is made.
const LOOKUP_RETRY: Duration = Duration::from_secs(10);
/// What the Windows lookup prints when the process id is not in use.
const NO_PROCESS: &str = "none";

/// A z0d to stop: one this wallet started, or one left by an earlier run.
enum Running {
    Child(Child),
    Left(u32, PathBuf),
}

impl Running {
    fn id(&self) -> u32 {
        match self {
            Self::Child(c) => c.id(),
            Self::Left(pid, _) => *pid,
        }
    }

    fn exits_within(&mut self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        loop {
            let runs = match self {
                Self::Child(c) => matches!(c.try_wait(), Ok(None)),
                Self::Left(pid, exe) => runs_program(*pid, exe),
            };
            if !runs || Instant::now() >= deadline {
                return !runs;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Ask it to stop, over RPC (`rpc`) and by closing its standard input, and kill it when it
    /// is still there after `wait`.
    fn end(mut self, rpc: Option<HttpNode>, wait: Duration, pid_file: &Path) {
        let was = if let Self::Left(pid, _) = &self { process(*pid) } else { None };
        if let Some(mut n) = rpc {
            let _ = n.call("stop", json!({}));
        }
        if let Self::Child(c) = &mut self {
            drop(c.stdin.take());
        }
        if !self.exits_within(wait) {
            crate::log::line(&format!("built-in node: z0d {} did not stop in time, killing it", self.id()));
            match &mut self {
                Self::Child(c) => drop(c.kill()),
                Self::Left(pid, _) if was.is_some() && process(*pid) == was => kill(*pid),
                Self::Left(..) => return,
            }
            if !self.exits_within(Duration::from_secs(10)) {
                crate::log::line(&format!("built-in node: z0d {} is still running", self.id()));
                return;
            }
        }
        if std::fs::read_to_string(pid_file).is_ok_and(|t| read_pid_file(&t).0 == Some(self.id())) {
            let _ = std::fs::remove_file(pid_file);
        }
    }
}

pub struct BuiltinNode {
    setup: BuiltinSetup,
    child: Option<Child>,
    /// The process id of a z0d this wallet started in an earlier run and that still runs (the
    /// wallet did not quit cleanly).
    adopted: Option<u32>,
    /// When that z0d was adopted, until it first answers.
    unanswered: Option<Instant>,
    /// The z0d being stopped. No other starts before it is gone: they would share its files.
    leaving: Option<JoinHandle<()>>,
    /// Stopped until a wallet is opened.
    resting: bool,
    /// Another program holds the RPC port.
    blocked: bool,
    /// The recorded z0d while the system does not tell whether it is the wallet's own, and when it
    /// was last asked.
    unsure: Option<(u32, Instant)>,
    lookup: fn(u32) -> Lookup,
    taken: fn(u16) -> bool,
    answer_wait: Duration,
    /// When the running z0d's log first showed [`RPC_LINE`] for the RPC port.
    announced: Option<Instant>,
    grace: Duration,
    /// How long a z0d gets to exit once asked.
    stop_wait: Duration,
    /// Why it cannot run (no z0d, no genesis.json yet, it exited). The public nodes carry on.
    off: Option<String>,
    ready: Arc<AtomicBool>,
    /// Whether the z0d this wallet started accepts peers (`None`: adopted, not known).
    accepting: Option<bool>,
    /// Why the running z0d is not used yet, as last written to the wallet log.
    waiting: String,
    /// The node's height and since when it is unchanged.
    moved: Option<(u64, Instant)>,
    no_blocks_wait: Duration,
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
        proc_program(pid).is_some_and(|p| p.file_name() == Some(name))
    } else {
        ps_shows(pid, name)
    }
}

/// Linux: the program of process `pid`, also when its file was replaced meanwhile.
fn proc_program(pid: u32) -> Option<PathBuf> {
    let link = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let text = link.to_string_lossy();
    Some(text.strip_suffix(" (deleted)").map_or_else(|| link.clone(), PathBuf::from))
}

/// A running process as the system describes it: when it started, in the system's own form
/// (with the process id it names one process), and its program's full path.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Process {
    start: String,
    program: PathBuf,
}

/// What the system answers about a process id.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Lookup {
    Found(Process),
    /// Not in use, or the process of another user.
    Gone,
    /// No answer (PowerShell is missing or blocked, say): the process may be any.
    Unknown,
}

fn lookup(pid: u32) -> Lookup {
    if cfg!(windows) {
        let Some(root) = std::env::var_os("SystemRoot") else { return Lookup::Unknown };
        let mut cmd = z0_wallet::prover::command(PathBuf::from(root).join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe"));
        let script = format!(
            "[Console]::OutputEncoding = [Text.Encoding]::UTF8; try {{ $p = Get-Process -Id {pid} -ErrorAction Stop; $p.StartTime.ToFileTimeUtc(); $p.Path }} \
             catch {{ if ($_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenId*') {{ '{NO_PROCESS}' }} }}"
        );
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]).stdin(Stdio::null()).stderr(Stdio::null());
        return cmd.output().map_or(Lookup::Unknown, |out| powershell_answer(&String::from_utf8_lossy(&out.stdout)));
    }
    if Path::new("/proc/self").exists() {
        let Ok(boot) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") else { return Lookup::Unknown };
        let ticks = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok().and_then(|t| stat_start(&t));
        return match ticks.zip(proc_program(pid)) {
            Some((ticks, program)) => Lookup::Found(Process { start: format!("{} {ticks}", boot.trim()), program }),
            None => Lookup::Gone,
        };
    }
    let mut cmd = std::process::Command::new("ps");
    cmd.args(["-o", "lstart=,comm=", "-p", &pid.to_string()]).env("LC_ALL", "C").env("TZ", "UTC").stdin(Stdio::null());
    match cmd.output() {
        Ok(out) if out.status.code().is_some() => ps_answer(&String::from_utf8_lossy(&out.stdout)),
        _ => Lookup::Unknown,
    }
}

/// Process `pid`, when the system describes it.
fn process(pid: u32) -> Option<Process> {
    match lookup(pid) {
        Lookup::Found(p) => Some(p),
        Lookup::Gone | Lookup::Unknown => None,
    }
}

fn powershell_answer(text: &str) -> Lookup {
    if text.trim_start_matches('\u{feff}').trim() == NO_PROCESS {
        return Lookup::Gone;
    }
    process_lines(text).map_or(Lookup::Unknown, Lookup::Found)
}

/// `ps` prints nothing for a process id that is not in use.
fn ps_answer(text: &str) -> Lookup {
    if text.trim().is_empty() {
        return Lookup::Gone;
    }
    ps_process(text).map_or(Lookup::Unknown, Lookup::Found)
}

/// The start time (field 22, clock ticks since boot) of `/proc/<pid>/stat`. The program name
/// before it is in brackets and may hold spaces and brackets itself.
fn stat_start(text: &str) -> Option<u64> {
    text.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

/// A process from the start time and the path, a line each.
fn process_lines(text: &str) -> Option<Process> {
    let mut lines = text.trim_start_matches('\u{feff}').lines().map(str::trim).filter(|l| !l.is_empty());
    let start = lines.next().filter(|l| l.bytes().all(|b| b.is_ascii_digit()))?;
    Some(Process { start: start.to_string(), program: PathBuf::from(lines.next()?) })
}

/// A process from `ps -o lstart=,comm=`: five words of start time, then the path.
fn ps_process(text: &str) -> Option<Process> {
    let mut rest = text.lines().next()?.trim();
    let mut start = Vec::new();
    for _ in 0..5 {
        let (word, tail) = rest.split_once(char::is_whitespace)?;
        start.push(word);
        rest = tail.trim_start();
    }
    (!rest.is_empty()).then(|| Process { start: start.join(" "), program: PathBuf::from(rest) })
}

fn same_program(a: &Path, b: &Path) -> bool {
    let full = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (a, b) = (full(a), full(b));
    a == b || (cfg!(windows) && a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()))
}

/// Whether the process `found` is the z0d of the record `recorded` (`z0d.pid`): it started when the
/// recorded one did. A record of an earlier wallet has no start time: then the process must run
/// the recorded program or this wallet's own z0d, by full path. A z0d the user runs from
/// another folder is neither. `None` when the system gave no answer.
fn is_recorded(found: Lookup, recorded: &str, exe: &Path) -> Option<bool> {
    let p = match found {
        Lookup::Found(p) => p,
        Lookup::Gone => return Some(false),
        Lookup::Unknown => return None,
    };
    if let Some(start) = recorded_start(recorded) {
        return Some(p.start == start);
    }
    let path = read_pid_file(recorded).1.and_then(|f| f.rsplitn(3, ' ').nth(2));
    Some(same_program(&p.program, exe) || path.is_some_and(|r| same_program(&p.program, Path::new(r))))
}

/// Add the start time of `pid` to its record, if that is still the one in `pid_file`.
fn record_start(pid_file: &Path, pid: u32) {
    let Some(p) = process(pid) else { return };
    if std::fs::read_to_string(pid_file).is_ok_and(|t| read_pid_file(&t).0 == Some(pid) && recorded_start(&t).is_none()) {
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(pid_file) {
            let _ = std::io::Write::write_all(&mut f, format!("{}\n", p.start).as_bytes());
        }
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

/// `z0d.pid`: the process id, the fingerprint of the program and the start time of the process
/// (the last two absent in files of earlier wallets).
fn read_pid_file(text: &str) -> (Option<u32>, Option<&str>) {
    let mut lines = text.lines();
    let pid = lines.next().and_then(|l| l.trim().parse().ok());
    (pid, lines.next().map(str::trim).filter(|l| !l.is_empty()))
}

/// The start time in a `z0d.pid`.
fn recorded_start(text: &str) -> Option<&str> {
    text.lines().nth(2).map(str::trim).filter(|l| !l.is_empty())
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

/// Whether something accepts connections on 127.0.0.1:`port`.
fn port_taken(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(500)).is_ok()
}

/// The process listening on 127.0.0.1:`port`: from `netstat -ano` on Windows, /proc on Linux.
fn port_listener(port: u16) -> Option<u32> {
    if !cfg!(windows) {
        return proc_listener(port);
    }
    let root = std::env::var_os("SystemRoot")?;
    let mut cmd = z0_wallet::prover::command(PathBuf::from(root).join("System32").join("NETSTAT.EXE"));
    cmd.args(["-ano", "-p", "TCP"]).stdin(Stdio::null()).stderr(Stdio::null());
    let out = cmd.output().ok()?;
    netstat_listener(&String::from_utf8_lossy(&out.stdout), port)
}

/// Linux: the process of this user whose socket listens on 127.0.0.1:`port`.
fn proc_listener(port: u16) -> Option<u32> {
    let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let local = format!("0100007F:{port:04X}");
    let inode = table.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() > 9 && f[1] == local && f[3] == "0A").then(|| f[9].to_string())
    })?;
    let socket = PathBuf::from(format!("socket:[{inode}]"));
    std::fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
        let pid = e.file_name().to_str()?.parse().ok()?;
        let mut fds = std::fs::read_dir(e.path().join("fd")).ok()?.flatten();
        fds.any(|fd| std::fs::read_link(fd.path()).is_ok_and(|l| l == socket)).then_some(pid)
    })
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
        Self { setup, child: None, adopted: None, unanswered: None, leaving: None, resting: false, blocked: false, unsure: None, lookup, taken: port_taken, answer_wait: ANSWER_WAIT, announced: None, grace: BIND_GRACE, stop_wait: STOP_WAIT, off, ready: Arc::new(AtomicBool::new(false)), accepting: None, waiting: String::new(), moved: None, no_blocks_wait: NO_BLOCKS_WAIT, fetch: None }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.setup.rpc_port)
    }

    fn local_client(&self, timeout: Duration) -> Result<HttpNode, WalletError> {
        HttpNode::from_token_file(&self.url(), &self.setup.data.join("rpc-token")).map(|n| n.with_call_timeout(timeout))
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
                self.unanswered = None;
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

    /// Whether this wallet's z0d is the process listening on the RPC port, asked of the system
    /// while the node log does not say so.
    fn listens(&self) -> bool {
        let pid = self.child.as_ref().map(Child::id).or(self.adopted);
        pid.is_some_and(|pid| port_listener(self.setup.rpc_port) == Some(pid))
    }

    /// The share of its block store z0d has loaded, from the last loading line of its log.
    fn loading(&self) -> Option<u64> {
        let log = std::fs::read(self.setup.data.join("z0d.log")).ok()?;
        String::from_utf8_lossy(&log).lines().rev().find_map(|l| l.strip_prefix(LOADING_LINE)?.strip_suffix('%')?.parse().ok())
    }

    /// Whether the node log shows z0d announcing this wallet's RPC port.
    fn log_announces(&self) -> bool {
        let line = format!("{RPC_LINE}127.0.0.1:{} ", self.setup.rpc_port);
        std::fs::read(self.setup.data.join("z0d.log")).is_ok_and(|log| String::from_utf8_lossy(&log).contains(&line))
    }

    /// Stop a z0d of an earlier run that is not taken over.
    fn retire(&mut self, pid: u32, exe: PathBuf) {
        crate::log::line(&format!("built-in node: stopping z0d {pid} of an earlier run"));
        let rpc = if self.log_announces() { self.local_client(STATUS_TIMEOUT).ok() } else { None };
        self.leave(Running::Left(pid, exe), rpc);
    }

    /// End `z0d` on a thread of its own: it may take a while to write its checkpoint.
    fn leave(&mut self, z0d: Running, rpc: Option<HttpNode>) {
        let (wait, pid_file) = (self.stop_wait, self.pid_file());
        self.leaving = Some(std::thread::spawn(move || z0d.end(rpc, wait, &pid_file)));
    }

    fn is_leaving(&mut self) -> bool {
        if self.leaving.as_ref().is_some_and(JoinHandle::is_finished) {
            self.leaving = None;
        }
        self.leaving.is_some()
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
            keys.extend(crate::bundle::rows_key_package(kind));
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
            self.begin_stop();
        }
        if self.resting || self.is_leaving() || self.off.is_some() || self.is_running() {
            return;
        }
        if self.unsure.is_some_and(|(_, asked)| asked.elapsed() < LOOKUP_RETRY) {
            return;
        }
        let unsure = self.unsure.take().map(|(pid, _)| pid);
        self.announced = None;
        // A z0d of an earlier run is found by the process this wallet recorded, never by what
        // answers on the port. It is taken back only when it runs the same program and its log,
        // the one it has been writing since, announced the port; else it is stopped. A process
        // that only has the recorded id by now is left alone. While the system does not tell which
        // of them it is, the record stays and no other z0d starts.
        let recorded = std::fs::read_to_string(self.pid_file()).unwrap_or_default();
        if let (Some(pid), Some(exe)) = (read_pid_file(&recorded).0, self.setup.exe.clone()) {
            let runs = runs_program(pid, &exe);
            let own = if runs { is_recorded((self.lookup)(pid), &recorded, &exe) } else { Some(false) };
            if own.is_none() {
                if unsure != Some(pid) {
                    crate::log::line(&format!("built-in node: cannot tell whether process {pid} is the z0d of the last run, leaving it alone"));
                }
                self.unsure = Some((pid, Instant::now()));
                return;
            }
            if runs && own == Some(false) {
                crate::log::line(&format!("built-in node: process {pid} is not the z0d of the last run, leaving it alone"));
                let _ = std::fs::remove_file(self.pid_file());
            } else if runs {
                if read_pid_file(&recorded).1 == Some(fingerprint(&exe).as_str()) && self.log_announces() {
                    crate::log::line(&format!("built-in node: using z0d {pid} of the last run"));
                    self.adopted = Some(pid);
                    self.unanswered = Some(Instant::now());
                    self.blocked = false;
                    return;
                }
                self.retire(pid, exe);
                return;
            }
        }
        // The port is in use by a program this wallet has no record of, a z0d of the user's
        // perhaps: it is left alone and named.
        let taken = (self.taken)(self.setup.rpc_port);
        if taken && !self.blocked {
            crate::log::line(&format!("built-in node: {}", port_in_use(self.setup.rpc_port)));
        }
        self.blocked = taken;
        if taken {
            return;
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
        cmd.args(node_args(s, accept)).arg("--parent-stdin").stdin(Stdio::piped()).stdout(Stdio::null());
        cmd.stderr(log.map_or_else(|_| Stdio::null(), Stdio::from));
        match cmd.spawn() {
            Ok(c) => {
                let (pid, pid_file) = (c.id(), self.pid_file());
                let _ = std::fs::write(&pid_file, format!("{pid}\n{}\n", fingerprint(s.exe.as_ref().expect("checked in new"))));
                if cfg!(target_os = "linux") {
                    record_start(&pid_file, pid);
                } else {
                    // Another program is asked there, which takes a moment.
                    std::thread::spawn(move || record_start(&pid_file, pid));
                }
                self.child = Some(c);
                self.accepting = Some(accept);
            }
            Err(e) => {
                crate::log::line(&format!("built-in node: cannot start z0d: {e}"));
                self.off = Some(format!("cannot start z0d: {e}"));
            }
        }
    }

    /// Tell z0d to stop and go on; [`Self::start`] waits until it is gone.
    fn begin_stop(&mut self) {
        // Asked over RPC only when the port is z0d's.
        let asked = self.owns_port();
        self.ready.store(false, Ordering::Relaxed);
        self.announced = None;
        self.unanswered = None;
        self.blocked = false;
        self.unsure = None;
        // A node that failed is tried again when the user comes back to it.
        if self.setup.exe.is_some() {
            self.off = None;
        }
        let z0d = match (self.child.take(), self.adopted.take(), &self.setup.exe) {
            (Some(c), _, _) => Running::Child(c),
            (None, Some(pid), Some(exe)) => Running::Left(pid, exe.clone()),
            _ => return,
        };
        let rpc = if asked { self.local_client(STATUS_TIMEOUT).ok() } else { None };
        self.leave(z0d, rpc);
    }

    /// Stop z0d and wait until it is gone.
    pub fn stop(&mut self) {
        self.begin_stop();
        if let Some(t) = self.leaving.take() {
            let _ = t.join();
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
            if let Ok(n) = self.local_client(OWN_CALL_TIMEOUT) {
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
                    return Ok(Box::new(n.with_call_timeout(OWN_CALL_TIMEOUT)) as Box<dyn NodeRpc>);
                }
            }
            Ok(http_client(&cfg))
        }))
    }

    fn local(&mut self, cfg: &NodeConfig) -> LocalNode {
        if cfg.mode() != NodeMode::Builtin {
            self.begin_stop();
            return LocalNode::default();
        }
        self.start(cfg.accept_peers);
        if self.resting {
            return LocalNode::default();
        }
        if self.is_leaving() {
            return LocalNode { text: starting(None), ready: false };
        }
        if let Some((pid, _)) = self.unsure {
            return LocalNode { text: already_running(pid), ready: false };
        }
        if self.blocked {
            return LocalNode { text: port_in_use(self.setup.rpc_port), ready: false };
        }
        if let Some(f) = self.fetch.as_ref().filter(|f| !f.finished()) {
            return LocalNode { text: f.status(), ready: false };
        }
        if !self.is_running() {
            return LocalNode::default();
        }
        let info = if self.owns_port() {
            let timeout = if self.is_ready() { READY_TIMEOUT } else { STATUS_TIMEOUT };
            self.local_client(timeout).and_then(|mut n| n.call("getinfo", json!({}))).map_err(|e| format!("getinfo failed: {e}"))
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
            Ok(info) => {
                self.unanswered = None;
                info
            }
            Err(why) => {
                if self.unanswered.is_some_and(|t| t.elapsed() >= self.answer_wait) {
                    crate::log::line("built-in node: the z0d of the last run does not answer, starting a new one");
                    self.begin_stop();
                }
                if why != self.waiting {
                    crate::log::line(&format!("built-in node: {why}"));
                    self.waiting = why;
                }
                self.ready.store(false, Ordering::Relaxed);
                self.moved = None;
                return LocalNode { text: starting(self.loading()), ready: false };
            }
        };
        let height = info["height"].as_u64().unwrap_or(0);
        let since = match self.moved {
            Some((h, at)) if h == height => at,
            _ => self.moved.insert((height, Instant::now())).1,
        };
        let still = since.elapsed();
        let stuck = still >= self.no_blocks_wait;
        if self.is_ready() && !stuck {
            return LocalNode { text: String::new(), ready: true };
        }
        let peers = info["peers"]["count"].as_u64().unwrap_or(0);
        let Some((target, exact)) = Self::reference(cfg, &info, self.proxied()) else {
            return LocalNode { text: if self.is_ready() { String::new() } else { "Node syncing".into() }, ready: self.is_ready() };
        };
        let margin = if exact { BEHIND_EXACT } else { BEHIND_ESTIMATE };
        if height + margin >= target && (peers > 0 || self.is_ready()) {
            self.ready.store(true, Ordering::Relaxed);
            return LocalNode { text: String::new(), ready: true };
        }
        if self.ready.swap(false, Ordering::Relaxed) {
            crate::log::line(&format!("built-in node: at height {height} of {target} and no new block for {} min, using the public nodes", still.as_secs() / 60));
        }
        if stuck {
            return LocalNode { text: no_new_blocks(still), ready: false };
        }
        if peers == 0 {
            return LocalNode { text: connecting(peers), ready: false };
        }
        LocalNode { text: syncing(height, target), ready: false }
    }

    fn rest(&mut self) {
        self.resting = true;
        self.begin_stop();
    }

    fn resume(&mut self) {
        self.resting = false;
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
        assert!([&on, &off].iter().all(|a| a.windows(2).any(|w| w == ["--prune-depth", "2880"])));
        assert!([&on, &off].iter().all(|a| a.windows(2).any(|w| w == ["--outbound-settled", "4"])));
        assert_eq!((starting(None).as_str(), starting(Some(37)).as_str()), ("Node starting", "Loading chain 37%"));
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
        assert_eq!(recorded_start("4312\n/opt/z0/bin/z0d 100 200\nMon Dec 28 09:01:02 2026\n"), Some("Mon Dec 28 09:01:02 2026"));
        assert!(recorded_start("4312\n/opt/z0/bin/z0d 100 200\n").is_none());
    }

    #[test]
    fn process_descriptions() {
        let p = |start: &str, program: &str| Some(Process { start: start.into(), program: program.into() });
        assert_eq!(ps_process("Mon Dec 28 09:01:02 2026     /Applications/z0 Wallet.app/Contents/MacOS/z0d\n"), p("Mon Dec 28 09:01:02 2026", "/Applications/z0 Wallet.app/Contents/MacOS/z0d"));
        assert_eq!(ps_process("Tue Dec  1 09:01:02 2026 /opt/z0d\n"), p("Tue Dec 1 09:01:02 2026", "/opt/z0d"));
        assert!(ps_process("").is_none() && ps_process("Tue Dec  1 09:01:02 2026\n").is_none());
        assert_eq!(process_lines("\u{feff}134115048620000000\r\nC:\\Program Files\\z0\\z0d.exe\r\n"), p("134115048620000000", "C:\\Program Files\\z0\\z0d.exe"));
        assert!(process_lines("").is_none() && process_lines("Get-Process : no process\r\nx\r\n").is_none());
        let stat = "77 (a (b) c) S 1 77 77 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 2 3";
        assert_eq!(stat_start(stat), Some(987_654));
    }

    /// Only an answer that the process id is not in use counts as gone.
    #[test]
    fn a_lookup_without_an_answer_is_unknown() {
        assert_eq!(powershell_answer("\u{feff}none\r\n"), Lookup::Gone);
        assert!(matches!(powershell_answer("134115048620000000\r\nC:\\z0\\z0d.exe\r\n"), Lookup::Found(_)));
        for text in ["", "\r\n", "134115048620000000\r\n", "This program is blocked by group policy.\r\n"] {
            assert_eq!(powershell_answer(text), Lookup::Unknown, "{text:?}");
        }
        assert_eq!(ps_answer(""), Lookup::Gone);
        assert!(matches!(ps_answer("Tue Dec  1 09:01:02 2026 /opt/z0d\n"), Lookup::Found(_)));
        assert_eq!(ps_answer("Tue Dec  1\n"), Lookup::Unknown);
        let record = "4312\n/opt/z0/bin/z0d 100 200\nMon Dec 28 09:01:02 2026\n";
        assert_eq!(is_recorded(Lookup::Unknown, record, Path::new("/opt/z0/bin/z0d")), None);
        assert_eq!(is_recorded(Lookup::Gone, record, Path::new("/opt/z0/bin/z0d")), Some(false));
    }

    /// While the system does not tell whose z0d runs, its record stays, it is neither stopped nor
    /// taken over and no other one starts. It is taken back once the system answers.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_left_over_node_keeps_its_record_until_the_system_answers() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("unsure");
        let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
        let mut left = std::process::Command::new(&sleep).arg("30").spawn().unwrap();
        let started = Instant::now();
        while !runs_program(left.id(), &sleep) {
            assert!(started.elapsed() < Duration::from_secs(5), "it never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let record = format!("{}\n{}\n", left.id(), fingerprint(&sleep));
        std::fs::write(d.join("z0d.pid"), &record).unwrap();
        std::fs::write(d.join("z0d.log"), "z0d: RPC on http://127.0.0.1:1 (token in x)\n").unwrap();
        let (mut node, cfg) = builtin(sleep.clone(), &d, 1);
        node.lookup = |_| Lookup::Unknown;
        for _ in 0..2 {
            assert_eq!(node.local(&cfg), LocalNode { text: already_running(left.id()), ready: false });
            assert!(node.adopted.is_none() && node.leaving.is_none() && node.child.is_none());
            assert_eq!(std::fs::read_to_string(d.join("z0d.pid")).unwrap(), record);
        }
        node.stop();
        assert!(left.try_wait().unwrap().is_none(), "it still runs");
        node.lookup = lookup;
        assert_eq!(node.local(&cfg).text, "Node starting");
        assert_eq!(node.adopted, Some(left.id()));
        left.kill().unwrap();
        left.wait().unwrap();
        drop(node);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A z0d the user runs from another folder is neither stopped nor taken over: not by the
    /// process id of an old record, not by the port it holds, not by a record of another start.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_node_the_user_runs_is_left_alone() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("users");
        let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
        let mine = d.join("mine");
        std::fs::create_dir_all(&mine).unwrap();
        let theirs = mine.join(sleep.file_name().unwrap());
        std::fs::copy(&sleep, &theirs).unwrap();
        let mut user = std::process::Command::new(&theirs).arg("30").spawn().unwrap();
        let pid = user.id();
        let started = Instant::now();
        while !runs_program(pid, &sleep) || process(pid).is_none_or(|p| p.program != theirs) {
            assert!(started.elapsed() < Duration::from_secs(5), "it never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::write(d.join("z0d.log"), "z0d: RPC on http://127.0.0.1:1 (token in x)\n").unwrap();
        let start = process(pid).unwrap().start;
        for record in [format!("{pid}\n"), format!("{pid}\n{}\n", fingerprint(&sleep)), format!("{pid}\n{}\n{start}1\n", fingerprint(&sleep))] {
            assert_eq!(is_recorded(lookup(pid), &record, &sleep), Some(false), "{record}");
            std::fs::write(d.join("z0d.pid"), &record).unwrap();
            let (mut node, cfg) = builtin(sleep.clone(), &d, 1);
            node.taken = |_| true;
            assert_eq!(node.local(&cfg).text, port_in_use(1));
            assert!(node.adopted.is_none() && node.leaving.is_none() && node.child.is_none());
            assert!(!d.join("z0d.pid").exists());
            node.stop();
        }
        assert!(user.try_wait().unwrap().is_none(), "it still runs");
        // The record of this very process, wherever its program is, is the wallet's own.
        assert_eq!(is_recorded(lookup(pid), &format!("{pid}\n{}\n{start}\n", fingerprint(&sleep)), &sleep), Some(true));
        assert_eq!(is_recorded(lookup(pid), &format!("{pid}\n{}\n", fingerprint(&theirs)), &sleep), Some(true));
        user.kill().unwrap();
        user.wait().unwrap();
        assert_eq!(lookup(pid), Lookup::Gone);
        let _ = std::fs::remove_dir_all(&d);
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
        listener_with(|| json!({"height": 1, "peers": {"count": 0}}))
    }

    #[cfg(unix)]
    fn listener_with(info: impl Fn() -> Value + Send + 'static) -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let n = c.read(&mut buf).unwrap_or(0);
                s.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = json!({"result": info()}).to_string();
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
        // The listener of these tests stands in for z0d's own port.
        node.taken = |_| false;
        let mut cfg = crate::settings::Settings::default().node;
        cfg.public_urls = vec![];
        assert_eq!(cfg.mode(), NodeMode::Builtin);
        (node, cfg)
    }

    /// Another program holds the RPC port: it is named, z0d is not started and nothing is sent
    /// there. The node starts once the port is free.
    #[cfg(unix)]
    #[test]
    fn a_port_held_by_another_program_is_named() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("held");
        let (port, seen) = listener();
        let (mut node, cfg) = builtin(fake_z0d(&d, "exec sleep 5"), &d, port);
        node.taken = port_taken;
        for _ in 0..3 {
            assert_eq!(node.local(&cfg), LocalNode { text: port_in_use(port), ready: false });
            assert!(node.child.is_none());
        }
        assert!(seen.lock().unwrap().iter().all(String::is_empty), "{:?}", seen.lock().unwrap());
        node.taken = |_| false;
        assert_eq!(node.local(&cfg).text, "Node starting");
        assert!(node.child.is_some());
        node.stop();
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The port is taken while z0d starts: z0d announces, fails to bind and exits. The wallet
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

    /// z0d gets the end of its standard input when the wallet stops it (or is gone) and exits.
    #[cfg(unix)]
    #[test]
    fn a_node_still_loading_stops_when_its_input_closes() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("pipe");
        let (mut node, cfg) = builtin(fake_z0d(&d, "cat > /dev/null; echo ended > \"$3/ended\""), &d, 1);
        node.grace = Duration::from_secs(60);
        node.stop_wait = Duration::from_secs(20);
        assert_eq!(node.local(&cfg).text, "Node starting");
        let t = Instant::now();
        node.stop();
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        assert!(d.join("ended").exists(), "it ended by itself");
        assert!(!d.join("z0d.pid").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Leaving the built-in node does not wait for z0d, and no second z0d starts before the
    /// first is gone, killed when it does not stop.
    #[cfg(unix)]
    #[test]
    fn switching_nodes_does_not_wait_for_a_node_that_hangs() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("switch");
        let (mut node, cfg) = builtin(fake_z0d(&d, "exec sleep 60"), &d, 1);
        node.grace = Duration::from_secs(60);
        node.stop_wait = Duration::from_millis(1500);
        node.local(&cfg);
        let public = NodeConfig { builtin: false, public: true, ..cfg.clone() };
        let t = Instant::now();
        assert_eq!(node.local(&public), LocalNode::default());
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        // Back at once: it waits for the old one.
        assert_eq!(node.local(&cfg).text, "Node starting");
        assert!(node.child.is_none());
        while node.child.is_none() {
            assert!(t.elapsed() < Duration::from_secs(15), "never started again");
            std::thread::sleep(Duration::from_millis(50));
            node.local(&cfg);
        }
        assert!(t.elapsed() >= Duration::from_millis(1400));
        // At rest it stays off, whatever asks for it.
        node.rest();
        node.leaving.take().unwrap().join().unwrap();
        assert_eq!(node.local(&cfg), LocalNode::default());
        node.ensure_running(&cfg).unwrap();
        assert!(node.child.is_none());
        node.resume();
        node.local(&cfg);
        assert!(node.child.is_some());
        node.stop_wait = Duration::ZERO;
        node.stop();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_listener_of_a_port_is_found() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(port_taken(port));
        assert_eq!(port_listener(port), Some(std::process::id()));
        drop(l);
        assert_eq!(port_listener(port), None);
    }

    /// A z0d of the last run that never answers is replaced.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_left_over_node_that_does_not_answer_is_replaced() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("silent");
        let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
        let mut left = std::process::Command::new(&sleep).arg("60").spawn().unwrap();
        std::fs::write(d.join("z0d.pid"), format!("{}\n{}\n", left.id(), fingerprint(&sleep))).unwrap();
        std::fs::write(d.join("z0d.log"), "z0d: RPC on http://127.0.0.1:1 (token in x)\n").unwrap();
        let (mut node, cfg) = builtin(sleep, &d, 1);
        node.answer_wait = Duration::from_secs(1);
        let t = Instant::now();
        node.local(&cfg);
        assert_eq!(node.adopted, Some(left.id()));
        while node.accepting.is_none() {
            assert!(t.elapsed() < Duration::from_secs(20), "never replaced");
            std::thread::sleep(Duration::from_millis(50));
            node.local(&cfg);
        }
        assert!(left.try_wait().unwrap().is_some(), "the old node still runs");
        assert!(node.adopted.is_none());
        node.stop();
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
        #[cfg(target_os = "linux")]
        assert_eq!(recorded_start(&pid_file).map(str::to_string), process(node.child.as_ref().unwrap().id()).map(|p| p.start));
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

    /// A node in use that falls behind and gets no blocks is shown as such and not used until it
    /// has caught up. One at the tip of a quiet chain stays in use.
    #[cfg(unix)]
    #[test]
    fn the_share_synced_is_rounded_down() {
        assert_eq!(syncing(56_174, 56_705), "Node syncing 99.0%, 531 blocks left");
        assert_eq!(syncing(56_704, 56_705), "Node syncing 99.9%, 1 blocks left");
        assert_eq!(syncing(0, 56_705), "Node syncing 0.0%, 56705 blocks left");
        assert_eq!(syncing(5, 0), "Node syncing 0.0%, 0 blocks left");
    }

    #[test]
    fn a_node_in_use_that_gets_stuck_is_left_until_it_catches_up() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = data_dir("stuck");
        // The height and how many blocks the clock says there should be.
        let chain = Arc::new(Mutex::new((1_000u64, 1_000u64)));
        let c = chain.clone();
        let (port, _) = listener_with(move || {
            let (height, target) = *c.lock().unwrap();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            json!({"height": height, "peers": {"count": 3}, "genesis_time": now - target * 30, "block_target_seconds": 30})
        });
        let (mut node, cfg) = builtin(fake_z0d(&d, "exec sleep 20"), &d, port);
        node.no_blocks_wait = Duration::from_millis(400);
        let started = Instant::now();
        while !node.local(&cfg).ready {
            assert!(started.elapsed() < Duration::from_secs(8), "never used");
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(500));
        assert!(node.local(&cfg).ready, "at the tip");

        *chain.lock().unwrap() = (1_000, 2_000);
        let stuck = node.local(&cfg);
        assert!(stuck.is_stuck() && !stuck.ready && !node.is_ready(), "{stuck:?}");
        *chain.lock().unwrap() = (1_100, 2_000);
        let moving = node.local(&cfg);
        assert!(!moving.is_stuck() && !moving.ready, "{moving:?}");
        *chain.lock().unwrap() = (2_000, 2_000);
        assert_eq!(node.local(&cfg), LocalNode { text: String::new(), ready: true });
        node.stop();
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
            let started = Instant::now();
            while node.accepting.is_none() {
                assert!(started.elapsed() < Duration::from_secs(20), "never replaced");
                node.local(&cfg);
                assert!(node.adopted.is_none());
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(old.try_wait().unwrap().is_some(), "the old node still runs");
            node.stop();
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
