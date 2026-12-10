//! Live timing run: the desktop wallet's worker without a window, against a running z0d.
//!
//! `e2e_live <wallet> <pass-file> <rpc-url> <token-file> <cpu-bundle> <gpu-bundle> <script>`
//!
//! The script has one step per line (see `step`). Every event is printed as a JSON line with the
//! time since start and the node height; passphrases and keys are never printed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use z0_wallet::KdfParams;
use z0_wallet_gui::bundle::Bundle;
use z0_wallet_gui::model::{SendStatus, WalletView};
use z0_wallet_gui::network::Kind;
use z0_wallet_gui::platform::node::{AttachToRunning, NodeProvider};
use z0_wallet_gui::secret::Secret;
use z0_wallet_gui::settings::{NodeConfig, Settings};
use z0_wallet_gui::worker::{Command, Core, Event, Op};

const COIN: u64 = z0_wallet::ATOMS_PER_COIN;

struct Run {
    core: Core,
    rpc: AttachToRunning,
    node: NodeConfig,
    pass: String,
    wallet: PathBuf,
    bundles: (PathBuf, PathBuf),
    t0: Instant,
    height: u64,
    polled: Instant,
    view: Option<WalletView>,
    prep: String,
    bonds: String,
    max_lag: u64,
    // payment commitment -> (label, press time, node height at press)
    tracked: BTreeMap<String, (String, f64, u64)>,
    presses: Vec<(String, f64, u64)>,
    mode: String,
    // events a command returned at once, seen by the next pump
    early: Vec<Event>,
}

impl Run {
    fn t(&self) -> f64 {
        self.t0.elapsed().as_secs_f64()
    }

    fn log(&self, v: Value) {
        let mut v = v;
        v["t"] = json!((self.t() * 1000.0).round() / 1000.0);
        v["h"] = json!(self.height);
        v["load"] = json!(std::fs::read_to_string("/proc/loadavg").unwrap_or_default().split(' ').take(3).collect::<Vec<_>>().join(" "));
        println!("{v}");
    }

    fn pass(&self) -> Secret {
        Secret::new(self.pass.as_str())
    }

    fn poll_height(&mut self) {
        if self.polled.elapsed() < Duration::from_millis(1000) {
            return;
        }
        self.polled = Instant::now();
        let h = self.rpc.connect(&self.node).and_then(|mut r| r.call("getinfo", json!({}))).ok().and_then(|v| v.get("height").and_then(Value::as_u64));
        if let Some(h) = h {
            if h != self.height {
                self.height = h;
                self.log(json!({"ev": "block"}));
                let ev = self.core.handle(Command::SyncNow, Instant::now());
                self.events(ev);
                self.check_included();
            }
        }
    }

    /// Payments the node has put in a block since the last check (`gettxstatus`).
    fn check_included(&mut self) {
        let ids: Vec<String> = self.tracked.keys().cloned().collect();
        for id in ids {
            let st = self.rpc.connect(&self.node).and_then(|mut r| r.call("gettxstatus", json!({"id": id}))).ok();
            let Some(h) = st.as_ref().and_then(|v| v.get("height")).and_then(Value::as_u64) else { continue };
            if let Some((label, at, ph)) = self.tracked.remove(&id) {
                self.log(json!({"ev": "included", "case": label, "mode": self.mode, "press_to_block_s": self.t() - at, "pressed_at_h": ph, "block": h, "blocks": h.saturating_sub(ph)}));
            }
        }
    }

    fn events(&mut self, ev: Vec<Event>) -> Vec<Event> {
        for e in &ev {
            match e {
                Event::Wallet(Some(v)) => {
                    let tip = v.tip.unwrap_or(0);
                    self.max_lag = self.max_lag.max(self.height.saturating_sub(tip));
                    let sending = v.notes.iter().filter(|n| n.kind == 6 && n.badge == "Sending").count();
                    let confirming = v.notes.iter().filter(|n| n.kind == 7).count();
                    self.log(json!({"ev": "view", "tip": tip, "total": v.total, "spendable": v.spendable, "confirming": v.confirming_text, "sending": sending, "change_rows": confirming}));
                    self.view = Some(v.clone());
                }
                Event::Send(s) => {
                    let mut v = json!({"ev": "send", "code": s.code(), "label": s.label()});
                    match s {
                        SendStatus::Submitted { id, prove_secs, .. } => {
                            v["prove_secs"] = json!(prove_secs);
                            if !self.presses.is_empty() {
                                let p = self.presses.remove(0);
                                self.tracked.insert(id.clone(), p);
                            }
                        }
                        SendStatus::Unconfirmed { id, .. } => {
                            if !self.presses.is_empty() {
                                let p = self.presses.remove(0);
                                self.tracked.insert(id.clone(), p);
                            }
                        }
                        SendStatus::Failed(_) | SendStatus::Cancelled if !self.presses.is_empty() => {
                            self.presses.remove(0);
                        }
                        _ => {}
                    }
                    if !matches!(s, SendStatus::Proving { .. }) {
                        self.log(v);
                    }
                }
                Event::StakePrep(p) => {
                    if *p != self.prep {
                        self.prep = p.clone();
                        self.log(json!({"ev": "prep", "text": p}));
                    }
                }
                Event::StakeProgress(p) => self.log(json!({"ev": "stake_progress", "text": p})),
                Event::Stake(s) => {
                    let b: Vec<String> = s.bonds.iter().map(|b| format!("{} {} {} u={} w={}", b.index, b.amount, b.status, b.can_unstake, b.can_withdraw)).collect();
                    let b = b.join("; ");
                    if b != self.bonds {
                        self.bonds = b.clone();
                        self.log(json!({"ev": "bonds", "bonds": b, "queued": s.queued}));
                    }
                }
                Event::Done { op, result } => self.log(json!({"ev": "done", "op": format!("{op:?}"), "result": format!("{result:?}")})),
                Event::Sync(s) => {
                    let s = format!("{s:?}");
                    if s.contains("rror") {
                        self.log(json!({"ev": "sync", "status": s}));
                    }
                }
                _ => {}
            }
        }
        ev
    }

    fn cmd(&mut self, c: Command) -> Vec<Event> {
        let ev = self.core.handle(c, Instant::now());
        let ev = self.events(ev);
        self.early.extend(ev.iter().cloned());
        ev
    }

    /// Tick until `done` holds for an event (or for the run), at most `limit`.
    fn pump(&mut self, limit: Duration, mut done: impl FnMut(&Run, Option<&Event>) -> bool) -> bool {
        let start = Instant::now();
        let early = std::mem::take(&mut self.early);
        if early.iter().any(|e| done(self, Some(e))) {
            return true;
        }
        loop {
            if done(self, None) {
                return true;
            }
            if start.elapsed() > limit {
                self.log(json!({"ev": "timeout"}));
                return false;
            }
            self.poll_height();
            let ev = self.core.tick(Instant::now());
            let ev = self.events(ev);
            if ev.iter().any(|e| done(self, Some(e))) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn prover(&self, gpu: bool) -> Settings {
        let dir = if gpu { &self.bundles.1 } else { &self.bundles.0 };
        let b = Bundle::at(dir);
        let cache = dir.join("cache");
        let kind = Kind::of(z0_wallet_gui::network());
        let mut s = Settings { node: self.node.clone(), ..Settings::default() };
        s.prover = b.payment_prover(kind, &cache).expect("payment prover in bundle");
        s.stake_prover = b.stake_prover(kind, &cache);
        s
    }

    fn spendable_notes(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.view.iter().flat_map(|v| v.notes.iter()).filter(|n| n.badge == "Spendable").filter_map(|n| z0_wallet::send::parse_amount(&n.amount.replace(',', "")).ok()).collect();
        v.sort_unstable_by(|a, b| b.cmp(a));
        v
    }

    fn send(&mut self, label: &str, to: &str, amount: u64) {
        let a = z0_wallet_gui::format::amount(amount).replace(',', "");
        let at = self.t();
        self.log(json!({"ev": "press", "case": label, "mode": self.mode, "amount": a, "spendable_notes": self.spendable_notes().len()}));
        self.presses.push((label.to_string(), at, self.height));
        self.cmd(Command::Send { recipient: to.into(), amount: a, fee: String::new(), pass: self.pass() });
        let mut queued = false;
        let ok = self.pump(Duration::from_secs(900), |_, e| match e {
            Some(Event::Send(SendStatus::Queued { .. })) => {
                queued = true;
                true
            }
            Some(Event::Send(s)) => matches!(s, SendStatus::Submitted { .. } | SendStatus::Failed(_) | SendStatus::Unconfirmed { .. } | SendStatus::Cancelled),
            _ => false,
        });
        let dt = self.t() - at;
        self.log(json!({"ev": "step", "case": label, "mode": self.mode, "press_to_mempool_s": if queued { Value::Null } else { json!(dt) }, "queued": queued, "ok": ok}));
        if queued {
            // the queued payment goes out by itself once its note is spendable
            let ok = self.pump(Duration::from_secs(3600), |_, e| matches!(e, Some(Event::Send(SendStatus::Submitted { .. } | SendStatus::Failed(_)))));
            self.log(json!({"ev": "step", "case": label, "mode": self.mode, "queued_press_to_mempool_s": self.t() - at, "ok": ok}));
        }
    }

    fn step(&mut self, line: &str) {
        let w: Vec<&str> = line.split_whitespace().collect();
        let Some(&op) = w.first() else { return };
        let arg = |i: usize| w.get(i).copied().unwrap_or("");
        let num = |i: usize| arg(i).parse::<f64>().unwrap_or(0.0);
        self.log(json!({"ev": "begin", "step": line}));
        self.early.clear();
        let at = self.t();
        match op {
            "signin" => {
                self.cmd(Command::SignIn { path: self.wallet.clone(), pass: self.pass() });
                self.pump(Duration::from_secs(600), |r, _| r.view.as_ref().is_some_and(|v| v.tip.is_some_and(|t| t + 1 >= r.height)));
            }
            "mode" => {
                self.mode = arg(1).to_string();
                let s = self.prover(arg(1) == "gpu");
                self.cmd(Command::SaveProver(s.prover));
                self.pump(Duration::from_secs(120), |_, e| matches!(e, Some(Event::Done { op: Op::Prover, .. })));
            }
            "newaddr" => {
                self.cmd(Command::NewAddress { label: "e2e".into(), pass: self.pass() });
                self.pump(Duration::from_secs(120), |_, e| matches!(e, Some(Event::Done { op: Op::Address, .. })));
            }
            "send1" | "sendself" | "send2" => {
                let v = self.view.clone().expect("signed in");
                let to = v.addresses[0].address.clone();
                let amount = if op == "send2" {
                    let n = self.spendable_notes();
                    if n.len() < 2 {
                        self.log(json!({"ev": "skip", "why": "fewer than two spendable notes"}));
                        return;
                    }
                    (n[0] + n[1] / 2) / (COIN / 100) * (COIN / 100)
                } else {
                    (num(1) * COIN as f64) as u64
                };
                let label = arg(2).to_string();
                let label = if label.is_empty() { op.to_string() } else { label };
                self.send(&label, &to, amount);
            }
            "prepare" => {
                self.cmd(Command::PrepareStake { amount: Some((num(1) * COIN as f64) as u64) });
                self.pump(Duration::from_secs(900), |r, _| !r.core.is_proving() && r.prep.starts_with("Preparing"));
                self.log(json!({"ev": "step", "case": "stake prep", "mode": self.mode, "prep_submitted_s": self.t() - at}));
            }
            "ready" => {
                self.pump(Duration::from_secs(3600), |r, _| r.prep == "Ready");
                self.log(json!({"ev": "step", "case": "stake ready", "wait_s": self.t() - at}));
            }
            "stake" => {
                self.cmd(Command::Stake { amount: Some((num(1) * COIN as f64) as u64), pass: self.pass() });
                self.pump(Duration::from_secs(3600), |_, e| matches!(e, Some(Event::Done { op: Op::Stake, .. })));
                self.log(json!({"ev": "step", "case": "stake", "mode": self.mode, "press_to_mempool_s": self.t() - at}));
            }
            "unstake" | "withdraw" => {
                let index = arg(1).parse().unwrap_or(0);
                let c = if op == "unstake" { Command::Unstake { index, pass: self.pass() } } else { Command::Withdraw { index, pass: self.pass() } };
                self.cmd(c);
                self.pump(Duration::from_secs(3600), |_, e| matches!(e, Some(Event::Done { op: Op::Stake, .. })));
                self.log(json!({"ev": "step", "case": op, "mode": self.mode, "press_to_mempool_s": self.t() - at}));
            }
            "mined" => {
                self.pump(Duration::from_secs(3600), |r, _| r.tracked.is_empty() && r.presses.is_empty());
            }
            "spendable" => {
                let want = (num(1) * COIN as f64) as u64;
                let n = arg(2).parse::<usize>().unwrap_or(1);
                self.pump(Duration::from_secs(3600), |r, _| {
                    let s = r.spendable_notes();
                    s.len() >= n && s.iter().take(n).sum::<u64>() >= want
                });
            }
            "blocks" => {
                let until = self.height + arg(1).parse::<u64>().unwrap_or(1);
                self.pump(Duration::from_secs(7200), |r, _| r.height >= until);
            }
            "bondwait" => {
                // until a bond can be unstaked or withdrawn
                let w = arg(1).to_string();
                self.pump(Duration::from_secs(3 * 86400), |r, _| r.bonds.contains(&w));
            }
            _ => self.log(json!({"ev": "unknown", "step": line})),
        }
        self.log(json!({"ev": "end", "step": line, "s": self.t() - at, "max_sync_lag": self.max_lag}));
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert!(a.len() == 8, "usage: e2e_live <wallet> <pass-file> <rpc-url> <token-file> <cpu-bundle> <gpu-bundle> <script>");
    let pass = std::fs::read_to_string(&a[2]).expect("pass file").trim_end_matches(['\n', '\r']).to_string();
    let node = NodeConfig { url: a[3].clone(), token_file: PathBuf::from(&a[4]), public: false, public_urls: vec![], builtin: false };
    let cpu = Bundle::at(Path::new(&a[5]));
    let kind = Kind::of(z0_wallet_gui::network());
    let cache = Path::new(&a[5]).join("cache");
    let settings = Settings {
        node: node.clone(),
        auto_register: false,
        prover: cpu.payment_prover(kind, &cache).expect("payment prover in the cpu bundle"),
        stake_prover: cpu.stake_prover(kind, &cache),
        ..Settings::default()
    };
    let core = Core::new(settings, None, Box::new(AttachToRunning), KdfParams::default(), Duration::from_secs(z0_wallet_gui::AUTO_SYNC_SECS));
    let mut r = Run {
        core,
        rpc: AttachToRunning,
        node,
        pass,
        wallet: PathBuf::from(&a[1]),
        bundles: (PathBuf::from(&a[5]), PathBuf::from(&a[6])),
        t0: Instant::now(),
        height: 0,
        polled: Instant::now() - Duration::from_secs(5),
        view: None,
        prep: String::new(),
        bonds: String::new(),
        max_lag: 0,
        tracked: BTreeMap::new(),
        presses: Vec::new(),
        mode: "cpu".into(),
        early: Vec::new(),
    };
    let ev = r.core.start(Instant::now());
    r.events(ev);
    r.poll_height();
    let script = std::fs::read_to_string(Path::new(&a[7])).expect("script");
    for line in script.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        r.step(line);
    }
    let ev = r.core.handle(Command::Shutdown, Instant::now());
    r.events(ev);
    r.log(json!({"ev": "finished", "max_sync_lag": r.max_lag}));
}
