//! Sign-in and send timings of the desktop wallet's worker with the real payment prover, against
//! an embedded z0d (dev network with note version 3, the address registry and a fee floor). The
//! wallet holds two mature notes and no short address: the sign-in registers it with its funds,
//! and the user sends 1 Z0 to another wallet at once, then a second time once that is final.
//!
//! The node runs without the pqzk verifier and accepts any proof bytes: the harness answers
//! `getpaymentsuites` with the key package's pin and submits as the dev suite. `pa2-prover`
//! verifies each proof against the pinned keys before handing it out. Ignored by default:
//!
//!   Z0_PA2_PROVER=<pa2-prover>  Z0_PA2_KEYS=<pa2 key package, maturity at most 10,080>
//!   Z0_PA2_CACHE_SEED=<dir>     optional: proving keys copied into the empty cache first
//!   Z0_SPEED_REPORT=<file>      optional: one JSON line per run
//!   cargo test --release -p z0-wallet-gui --test wallet_speed -- --ignored --nocapture

#[path = "wallet_flow/mod.rs"]
mod wallet_flow;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use wallet_flow::{dir, mine, params, PASS};
use z0_ledger::PaymentProofVerifier;
use z0_node::params::{FeeFloorPins, RegistryPins};
use z0_node::{rpc, Node};
use z0_relation::TransportContext;
use z0_wallet::node::unwrap_response;
use z0_wallet::{sync, CapabilityForm, KdfParams, NodeRpc, Pa2Config, ProverConfig, Wallet, WalletError};
use z0_wallet_gui::model::SendStatus;
use z0_wallet_gui::platform::node::{Connector, NodeProvider};
use z0_wallet_gui::secret::Secret;
use z0_wallet_gui::settings::{NodeConfig, Settings};
use z0_wallet_gui::worker::{Command, Core, Event, Op};

const KIND: &str = "pa2-d2-pqzk";

struct AnyProof;
impl PaymentProofVerifier for AnyProof {
    fn verify(&self, _: &[u8], p: &[u8], _: &TransportContext) -> Result<(), String> {
        (!p.is_empty()).then_some(()).ok_or_else(|| "empty proof".into())
    }
}

/// The pqzk suite the wallet proves for, as a pqzk node would list it.
static SUITE: std::sync::OnceLock<Value> = std::sync::OnceLock::new();

struct Shared(Arc<Mutex<Node>>);
impl NodeRpc for Shared {
    fn call(&mut self, method: &str, mut params: Value) -> Result<Value, WalletError> {
        if let (Some(suite), "getpaymentsuites") = (SUITE.get(), method) {
            let next = self.0.lock().unwrap().height() + 1;
            return Ok(json!({"next_height": next, "suites": [suite]}));
        }
        if method == "submitpayment" {
            if let Some(o) = params.as_object_mut() {
                o.remove("proof_suite");
            }
        }
        unwrap_response(rpc::handle(&self.0, &json!({"method": method, "params": params})))
    }
}

struct Local(Arc<Mutex<Node>>);
impl NodeProvider for Local {
    fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
        Ok(())
    }
    fn connect(&mut self, _: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
        Ok(Box::new(Shared(self.0.clone())))
    }
    fn connector(&mut self, _: &NodeConfig) -> Result<Connector, WalletError> {
        let n = self.0.clone();
        Ok(Arc::new(move || Ok(Box::new(Shared(n.clone())) as Box<dyn NodeRpc>)))
    }
    fn describe(&self) -> &'static str {
        "in-process"
    }
}

fn var(name: &str) -> PathBuf {
    std::env::var_os(name).map(PathBuf::from).unwrap_or_else(|| panic!("set {name}"))
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg").unwrap_or_default().split_whitespace().take(3).collect::<Vec<_>>().join(" ")
}

fn status_kib(pid: &str, key: &str) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines().find_map(|l| l.strip_prefix(key))?.trim().trim_end_matches("kB").trim().parse().ok()
}

/// Peak memory of the `pa2-prover` processes seen, and of those plus this process.
struct Sampler {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<(u64, u64)>,
}

impl Sampler {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut hwm: HashMap<String, u64> = HashMap::new();
            let mut both = 0;
            while !s.load(Ordering::Relaxed) {
                let mut rss = 0;
                for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
                    let pid = e.file_name().to_string_lossy().into_owned();
                    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
                    if comm.starts_with("pa2-prover") && status_kib(&pid, "PPid:").is_some_and(|pp| pp == u64::from(std::process::id())) {
                        if let Some(h) = status_kib(&pid, "VmHWM:") {
                            hwm.insert(pid.clone(), h);
                        }
                        rss += status_kib(&pid, "VmRSS:").unwrap_or(0);
                    }
                }
                both = both.max(rss + status_kib("self", "VmRSS:").unwrap_or(0));
                std::thread::sleep(Duration::from_millis(200));
            }
            (hwm.values().copied().max().unwrap_or(0), both)
        });
        Self { stop, thread }
    }

    /// (prover peak, prover + this process peak), KiB.
    fn stop(self) -> (u64, u64) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.join().unwrap()
    }
}

struct Setup {
    dir: PathBuf,
    node: Arc<Mutex<Node>>,
    path: PathBuf,
    to: String,
    prover: ProverConfig,
}

/// Two notes of 5 Z0 for `to`, paid by a mining wallet: a block reward would register `to`
/// for free, and a user's wallet is mostly paid by others.
fn fund(node: &Mutex<Node>, m: &Wallet, miner: &Path, to: &Wallet) {
    mine(node, m.capability_hex());
    mine(node, m.capability_hex());
    while node.lock().unwrap().height() < 10_100 {
        mine(node, "someone-else");
    }
    let mut m = Wallet::open(miner, PASS).unwrap();
    let keys = m.unlock(PASS).unwrap();
    let mut rpc = wallet_flow::InProcess(node);
    for _ in 0..2 {
        sync(&mut m, &mut rpc).unwrap();
        let fee = z0_wallet::FEE_FLOOR.0 + 3 * z0_wallet::FEE_FLOOR.1;
        let req = z0_wallet::SendRequest { recipient: to.capability().to_vec(), label: "A".into(), amount: 5 * z0_wallet::ATOMS_PER_COIN, fee };
        let p = z0_wallet::prepare_send(&m, &keys, &mut rpc, &req).unwrap();
        let s = z0_wallet::submit(&mut rpc, &p, &[1]).unwrap();
        z0_wallet::record_pending(&mut m, &p, &s, 0);
        assert_eq!(mine(node, "someone-else"), 1);
    }
    for _ in 0..30 {
        mine(node, "someone-else");
    }
}

fn setup(tag: &str) -> Setup {
    let d = dir(tag);
    let exe = var("Z0_PA2_PROVER");
    let keys = var("Z0_PA2_KEYS");
    let manifest = hex::encode(Sha3_512::digest(std::fs::read(keys.join("manifest.txt")).unwrap()));
    let mut p = params();
    p.note_version = Some(3);
    p.registry = Some(RegistryPins { activation_height: 0, burn: z0_wallet::REGISTRY_BURN, max_per_block: 4 });
    p.fee_floor = Some(FeeFloorPins { base: z0_wallet::FEE_FLOOR.0, per_item: z0_wallet::FEE_FLOOR.1 });
    let params_id = z0_node::params::payment_kind_params_id(KIND).unwrap();
    let _ = SUITE.set(json!({"suite": 2, "kind": KIND, "manifest_sha3_512": manifest, "params_id": params_id, "active_next": true}));
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), p.with_dev_development(), Arc::new(AnyProof)).unwrap().0));

    let binding = |pk: &[u8]| z0_wallet::prover::owner_binding(&exe, KIND, pk);
    let make = |path: &Path| {
        let (w, _) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(Some((KIND, &binding)))).unwrap();
        w.save_new(path).unwrap();
        w
    };
    std::fs::create_dir_all(&d).unwrap();
    let path = d.join("a.json");
    let (a, b) = (make(&path), make(&d.join("b.json")));
    let t = Instant::now();
    fund(&node, &make(&d.join("m.json")), &d.join("m.json"), &a);
    eprintln!("chain of 10,100 blocks in {:.1} s", t.elapsed().as_secs_f64());
    // A wallet used before: synced to the tip, its two notes found.
    let mut w = Wallet::open(&path, PASS).unwrap();
    let keys_a = w.unlock(PASS).unwrap();
    sync(&mut w, &mut Shared(node.clone())).unwrap();
    z0_wallet::receive(&mut w, &keys_a, &mut Shared(node.clone())).unwrap();
    w.save(&path).unwrap();
    assert_eq!(w.scan().notes.len(), 2);

    let cache = d.join("pa2-cache");
    std::fs::create_dir_all(&cache).unwrap();
    if let Some(seed) = std::env::var_os("Z0_PA2_CACHE_SEED") {
        for e in std::fs::read_dir(seed).unwrap().flatten() {
            std::fs::copy(e.path(), cache.join(e.file_name())).unwrap();
        }
    }
    let prover = ProverConfig::pa2(Pa2Config { exe, suite: 2, kind: KIND.into(), keys, manifest_sha3_512: manifest, cache });
    Setup { dir: d, node, path, to: b.capability_hex().to_string(), prover }
}

fn pass() -> Secret {
    Secret::new(std::str::from_utf8(PASS).unwrap())
}

/// Ticks until the payment being proved is submitted, mining a block every 30 s meanwhile.
fn until_submitted(c: &mut Core, node: &Mutex<Node>, statuses: &mut Vec<String>) -> u64 {
    let t = Instant::now();
    let mut last_block = Instant::now();
    loop {
        assert!(t.elapsed() < Duration::from_secs(1800), "nothing submitted: {statuses:?}");
        for e in c.tick(Instant::now()) {
            match e {
                Event::Send(SendStatus::Submitted { prove_secs, .. }) => return prove_secs,
                Event::Send(s @ (SendStatus::Failed(_) | SendStatus::Cancelled)) => panic!("{s:?}; {statuses:?}"),
                Event::Send(SendStatus::Proving { .. }) => {}
                Event::Send(s) => statuses.push(format!("{:.1}s {s:?}", t.elapsed().as_secs_f64())),
                _ => {}
            }
        }
        if last_block.elapsed() > Duration::from_secs(30) {
            mine(node, "someone-else");
            last_block = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn report(line: Value) {
    eprintln!("{line}");
    if let Some(p) = std::env::var_os("Z0_SPEED_REPORT") {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
        writeln!(f, "{line}").unwrap();
    }
}

#[test]
#[ignore = "real payment proofs (see the module docs)"]
fn sign_in_then_send() {
    let s = setup("speed");
    let mut settings = Settings::default();
    settings.prover = s.prover.clone();
    settings.auto_register = true;
    let load_before = loadavg();
    let sampler = Sampler::start();
    let mut c = Core::new(settings, None, Box::new(Local(s.node.clone())), KdfParams::insecure_for_tests(), Duration::from_secs(30))
        .with_network("z0-dev")
        .with_idle_lock(None);
    c.start(Instant::now());
    // The sign-in screen: the user types the passphrase.
    std::thread::sleep(Duration::from_secs(5));

    let t = Instant::now();
    let ev = c.handle(Command::SignIn { path: s.path.clone(), pass: pass() }, Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::SignIn, result: Ok(_) })), "{ev:?}");
    let sign_in = t.elapsed();
    let t = Instant::now();
    c.tick(Instant::now());
    let first_sync = t.elapsed();
    let registering = c.is_proving();

    // The user sends at once. A wallet busy proving refuses, and the user tries again.
    let mut statuses = Vec::new();
    let send = || Command::Send { recipient: s.to.clone(), amount: "1".into(), fee: String::new(), pass: pass() };
    let clicked = Instant::now();
    let mut refused = 0;
    let mut registration_done = None;
    loop {
        assert!(clicked.elapsed() < Duration::from_secs(1800), "the send was never taken: {statuses:?}");
        let ev = c.handle(send(), Instant::now());
        match ev.iter().find_map(|e| if let Event::Send(SendStatus::Failed(m)) = e { Some(m.clone()) } else { None }) {
            Some(m) if m.contains("already being proved") => refused += 1,
            Some(m) => panic!("send failed: {m}"),
            None => break,
        }
        for e in c.tick(Instant::now()) {
            match e {
                Event::Send(SendStatus::Submitted { prove_secs, .. }) => registration_done = Some((clicked.elapsed(), prove_secs)),
                Event::Send(s @ SendStatus::Failed(_)) => panic!("registration: {s:?}"),
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(1000));
    }
    let taken = clicked.elapsed();
    let send_prove = until_submitted(&mut c, &s.node, &mut statuses);
    let send_total = clicked.elapsed();

    // Mined and final; the address is registered.
    for _ in 0..26 {
        mine(&s.node, "someone-else");
    }
    let mut w = Wallet::open(&s.path, PASS).unwrap();
    sync(&mut w, &mut Shared(s.node.clone())).unwrap();
    let registered = z0_wallet::is_registered(&w, &mut Shared(s.node.clone())).unwrap();
    drop(w);

    // A second payment in the same session.
    c.handle(Command::SyncNow, Instant::now());
    c.tick(Instant::now());
    let clicked2 = Instant::now();
    let ev = c.handle(send(), Instant::now());
    assert!(!ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Failed(_)))), "{ev:?}");
    let send2_prove = until_submitted(&mut c, &s.node, &mut statuses);
    let send2_total = clicked2.elapsed();
    c.shutdown();
    drop(c);
    z0_wallet::prover::stop_pa2_server();
    let (prover_peak, both_peak) = sampler.stop();

    report(json!({
        "prover": s.prover.pa2.as_ref().unwrap().exe,
        "cache_seeded": std::env::var_os("Z0_PA2_CACHE_SEED").is_some(),
        "sign_in_s": sign_in.as_secs_f64(),
        "first_sync_s": first_sync.as_secs_f64(),
        "registration_started_at_sign_in": registering,
        "send_refused": refused,
        "send_taken_after_s": taken.as_secs_f64(),
        "registration_submitted_after_s": registration_done.map(|r| r.0.as_secs_f64()),
        "registration_prove_s": registration_done.map(|r| r.1),
        "send_prove_s": send_prove,
        "send_total_s": send_total.as_secs_f64(),
        "registered": registered,
        "send2_prove_s": send2_prove,
        "send2_total_s": send2_total.as_secs_f64(),
        "prover_peak_mib": prover_peak / 1024,
        "prover_plus_wallet_peak_mib": both_peak / 1024,
        "load_before": load_before,
        "load_after": loadavg(),
        "statuses": statuses,
    }));
    assert!(registered, "the short address is registered");
    let _ = std::fs::remove_dir_all(&s.dir);
}
