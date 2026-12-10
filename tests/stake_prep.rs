//! Stake notes prepared ahead: the Stake page's amount starts a payment to this wallet of
//! exactly one bond, which pays nobody else, and a Stake pressed once it is final is one bond
//! creation. Embedded z0d with the context-bound test double verifier (as registration_send.rs)
//! and dev-native stake transports; one block a second, so the timings count blocks.

#[path = "wallet_flow/mod.rs"]
mod wallet_flow;

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use wallet_flow::{dir, mine, params, PASS};
use z0_ledger::PaymentProofVerifier;
use z0_node::params::FeeFloorPins;
use z0_node::{rpc, Node};
use z0_relation::TransportContext;
use z0_wallet::node::unwrap_response;
use z0_wallet::prover::ProofOutput;
use z0_wallet::stake::{self, STAKE_PREP_LABEL};
use z0_wallet::{sync, CapabilityForm, KdfParams, NodeRpc, PreparedSend, SendRequest, Wallet, WalletError, ATOMS_PER_COIN};
use z0_wallet_gui::model::SendStatus;
use z0_wallet_gui::platform::node::{Connector, NodeProvider};
use z0_wallet_gui::secret::Secret;
use z0_wallet_gui::settings::{NodeConfig, Settings};
use z0_wallet_gui::worker::{Command, Core, Event, Op};

struct ContextBound;
fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}
impl PaymentProofVerifier for ContextBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

struct Shared(Arc<Mutex<Node>>);
impl NodeRpc for Shared {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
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

const COIN: u64 = ATOMS_PER_COIN;
const FEE: u64 = z0_wallet::FEE_FLOOR.0 + 7 * z0_wallet::FEE_FLOOR.1;

fn pay(node: &Mutex<Node>, m: &mut Wallet, keys: &z0_wallet::WalletKeys, to: &[u8], amount: u64) {
    let mut rpc = wallet_flow::InProcess(node);
    sync(m, &mut rpc).unwrap();
    z0_wallet::receive(m, keys, &mut rpc).unwrap();
    let req = SendRequest { recipient: to.to_vec(), label: "fund".into(), amount, fee: FEE };
    let p = z0_wallet::send::prepare_send_inputs(m, keys, &mut rpc, &req, 2).unwrap();
    let s = z0_wallet::submit(&mut rpc, &p, &proof_for(&p.statement, &p.context)).unwrap();
    z0_wallet::record_pending(m, &p, &s, 0);
}

/// Two notes of 120 Z0 for `to`, paid by a mining wallet: its block rewards merged two by two
/// (the dev payment shape has at most two inputs).
fn fund(node: &Mutex<Node>, miner: &Path, to: &Wallet) {
    let mut m = Wallet::open(miner, PASS).unwrap();
    for _ in 0..32 {
        mine(node, m.capability_hex());
    }
    while node.lock().unwrap().height() < 10_120 {
        mine(node, "someone-else");
    }
    let keys = m.unlock(PASS).unwrap();
    let own = m.capability().to_vec();
    for (merges, amount) in [(16, 19 * COIN), (8, 37 * COIN), (4, 73 * COIN)] {
        for _ in 0..merges {
            pay(node, &mut m, &keys, &own, amount);
        }
        assert_eq!(mine(node, "someone-else"), merges);
        for _ in 0..25 {
            mine(node, "someone-else");
        }
    }
    for _ in 0..2 {
        pay(node, &mut m, &keys, to.capability(), 120 * COIN);
    }
    assert_eq!(mine(node, "someone-else"), 2);
    for _ in 0..25 {
        mine(node, "someone-else");
    }
}

fn setup(tag: &str) -> (std::path::PathBuf, Arc<Mutex<Node>>) {
    let d = dir(tag);
    let mut p = params();
    p.note_version = Some(3);
    p.dev_stake_native = true;
    p.fee_floor = Some(FeeFloorPins { base: z0_wallet::FEE_FLOOR.0, per_item: z0_wallet::FEE_FLOOR.1 });
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), p.with_dev_development(), Arc::new(ContextBound)).unwrap().0));
    std::fs::create_dir_all(&d).unwrap();
    for name in ["a.json", "m.json"] {
        let (w, _) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
        w.save_new(&d.join(name)).unwrap();
    }
    let a = Wallet::open(&d.join("a.json"), PASS).unwrap();
    fund(&node, &d.join("m.json"), &a);
    (d, node)
}

fn core(node: &Arc<Mutex<Node>>) -> Core {
    let mut s = Settings::default();
    s.node.builtin = false;
    s.auto_register = false;
    let prove = Arc::new(|p: &PreparedSend, _: &AtomicBool| Ok(ProofOutput { proof: proof_for(&p.statement, &p.context), elapsed: Duration::ZERO, proof_suite: 1 }));
    Core::new(s, None, Box::new(Local(node.clone())), KdfParams::insecure_for_tests(), Duration::from_secs(1))
        .with_network("z0-dev")
        .with_idle_lock(None)
        .with_merge_poll(Duration::from_secs(1))
        .with_prove_override(prove)
}

fn pass(p: &str) -> Secret {
    Secret::new(p)
}

fn prep_text(ev: &[Event]) -> Option<String> {
    ev.iter().rev().find_map(|e| if let Event::StakePrep(t) = e { Some(t.clone()) } else { None })
}

/// Tick until the Stake is over, mining a block a second. Returns (seconds, blocks, result).
fn until_staked(c: &mut Core, node: &Mutex<Node>) -> (f64, u64, Result<String, String>) {
    let (t, h0) = (Instant::now(), node.lock().unwrap().height());
    let mut block = Instant::now();
    loop {
        assert!(t.elapsed() < Duration::from_secs(300), "the stake never ended");
        for e in c.tick(Instant::now()) {
            if let Event::Done { op: Op::Stake, result } = e {
                return (t.elapsed().as_secs_f64(), node.lock().unwrap().height() - h0, result);
            }
        }
        if block.elapsed() >= Duration::from_secs(1) {
            mine(node, "someone-else");
            block = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_prepared_note_pays_only_this_wallet_and_stakes_at_once() {
    let (d, node) = setup("gui-stake-prep");
    let path = d.join("a.json");
    let pw = std::str::from_utf8(PASS).unwrap();
    let mut c = core(&node);
    c.start(Instant::now());
    let ev = c.handle(Command::SignIn { path: path.clone(), pass: pass(pw) }, Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::SignIn, result: Ok(_) })), "{ev:?}");
    c.tick(Instant::now());

    // The page's amount: the note of exactly 100 Z0 is prepared without the passphrase, and
    // the Send page hears nothing of it.
    let ev = c.handle(Command::PrepareStake { amount: Some(100 * COIN) }, Instant::now());
    assert!(c.is_proving(), "{ev:?}");
    assert!(prep_text(&ev).is_some_and(|t| t.starts_with("Preparing, ready in about")), "{ev:?}");
    let t = Instant::now();
    while c.is_proving() {
        assert!(t.elapsed() < Duration::from_secs(30));
        let ev = c.tick(Instant::now());
        assert!(!ev.iter().any(|e| matches!(e, Event::Send(_))), "{ev:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(mine(&node, "someone-else"), 1, "the preparation");

    // It paid this wallet alone: every output of the payment is one of its notes.
    let mut w = Wallet::open(&path, PASS).unwrap();
    let keys = w.unlock(PASS).unwrap();
    sync(&mut w, &mut Shared(node.clone())).unwrap();
    z0_wallet::receive(&mut w, &keys, &mut Shared(node.clone())).unwrap();
    let preps: Vec<_> = w.scan().pending.iter().filter(|p| p.to == STAKE_PREP_LABEL).cloned().collect();
    assert_eq!(preps.len(), 1);
    assert_eq!(preps[0].amount, 100 * COIN);
    for out in &preps[0].outputs {
        assert!(w.scan().notes.iter().any(|n| &n.commitment == out), "output {out} is not this wallet's");
    }
    // The preparation has no recipient to choose, whatever the wallet holds.
    let p = stake::prepare_bond_note(&w, &keys, &mut Shared(node.clone()), 7 * COIN, 0, &[], stake::BOND_NOTE_INPUTS).unwrap().unwrap();
    assert_eq!(p.recipient, w.capability());
    assert_eq!(p.to, STAKE_PREP_LABEL);
    assert!(p.outputs.contains(&p.recipient_commitment));
    drop((w, keys));

    // Final: the page says Ready.
    let mut texts = Vec::new();
    for blocks in 1.. {
        assert!(blocks < 80, "{texts:?}");
        mine(&node, "someone-else");
        c.handle(Command::SyncNow, Instant::now());
        let t = prep_text(&c.tick(Instant::now())).unwrap_or_default();
        texts.push(format!("{blocks}: {t}"));
        if t == "Ready" {
            break;
        }
    }
    assert!(texts.iter().all(|t| t.contains(": Preparing, ready in about ") || t.ends_with(": Ready")), "{texts:?}");
    assert_eq!(texts.len(), 20, "final 20 blocks after it was mined: {texts:?}");

    // Stake asks for the passphrase: a wrong one is refused, the right one is checked against
    // the keys held since sign-in.
    let ev = c.handle(Command::Stake { amount: Some(100 * COIN), pass: pass("wrong") }, Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::Stake, result: Err(_) })), "{ev:?}");
    let t = Instant::now();
    let ev = c.handle(Command::Stake { amount: Some(100 * COIN), pass: pass(pw) }, Instant::now());
    assert!(!ev.iter().any(|e| matches!(e, Event::Done { op: Op::Stake, result: Err(_) })), "{ev:?}");
    // The page clears the amount after Stake.
    c.handle(Command::PrepareStake { amount: None }, Instant::now());
    let (_, blocks, r) = until_staked(&mut c, &node);
    let secs = t.elapsed().as_secs_f64();
    assert_eq!(r.as_deref(), Ok("1 bond submitted. Turn on auto attest to earn rewards."));
    eprintln!("{}", json!({"case": "prepared", "press_to_submitted_s": secs, "blocks_waited": blocks, "load": wallet_load()}));
    assert_eq!(blocks, 0, "no wait for a note");

    // Without a prepared note: the Stake makes it, waits for it to be final, then bonds.
    let t = Instant::now();
    c.handle(Command::Stake { amount: Some(100 * COIN), pass: pass(pw) }, Instant::now());
    let (_, blocks, r) = until_staked(&mut c, &node);
    assert_eq!(r.as_deref(), Ok("1 bond submitted. Turn on auto attest to earn rewards."));
    eprintln!("{}", json!({"case": "not prepared", "press_to_submitted_s": t.elapsed().as_secs_f64(), "blocks_waited": blocks, "load": wallet_load()}));
    assert!(blocks >= 20, "the note waited for finality ({blocks} blocks)");
    drop(c);
    let _ = std::fs::remove_dir_all(&d);
}

/// A wallet of small pool payouts (8 notes of 17 Z0, none near a bond): Stake merges them
/// first, then makes the exact note and the bond, with no step for the user.
#[test]
fn stake_merges_small_notes_first() {
    let d = dir("gui-stake-merge");
    let mut p = params();
    p.note_version = Some(3);
    p.dev_stake_native = true;
    p.fee_floor = Some(FeeFloorPins { base: z0_wallet::FEE_FLOOR.0, per_item: z0_wallet::FEE_FLOOR.1 });
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), p.with_dev_development(), Arc::new(ContextBound)).unwrap().0));
    std::fs::create_dir_all(&d).unwrap();
    for name in ["a.json", "m.json"] {
        let (w, _) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
        w.save_new(&d.join(name)).unwrap();
    }
    let a = Wallet::open(&d.join("a.json"), PASS).unwrap();
    let mut m = Wallet::open(&d.join("m.json"), PASS).unwrap();
    for _ in 0..32 {
        mine(&node, m.capability_hex());
    }
    while node.lock().unwrap().height() < 10_120 {
        mine(&node, "someone-else");
    }
    let keys = m.unlock(PASS).unwrap();
    let own = m.capability().to_vec();
    for _ in 0..16 {
        pay(&node, &mut m, &keys, &own, 19 * COIN);
    }
    assert_eq!(mine(&node, "someone-else"), 16);
    for _ in 0..25 {
        mine(&node, "someone-else");
    }
    for _ in 0..8 {
        pay(&node, &mut m, &keys, a.capability(), 17 * COIN);
    }
    assert_eq!(mine(&node, "someone-else"), 8);
    for _ in 0..25 {
        mine(&node, "someone-else");
    }
    drop((a, m, keys));

    let path = d.join("a.json");
    let pw = std::str::from_utf8(PASS).unwrap();
    let mut c = core(&node);
    c.start(Instant::now());
    let ev = c.handle(Command::SignIn { path: path.clone(), pass: pass(pw) }, Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::SignIn, result: Ok(_) })), "{ev:?}");
    c.tick(Instant::now());
    let ev = c.handle(Command::Stake { amount: Some(100 * COIN), pass: pass(pw) }, Instant::now());
    assert!(!ev.iter().any(|e| matches!(e, Event::Done { op: Op::Stake, result: Err(_) })), "{ev:?}");
    let (_, _, r) = until_staked(&mut c, &node);
    assert_eq!(r.as_deref(), Ok("1 bond submitted. Turn on auto attest to earn rewards."));
    drop(c);
    let _ = std::fs::remove_dir_all(&d);
}

/// Pool payouts of every size (0.01 to 10.37 Z0): Stake merges them for a bond, then a Send
/// above the largest notes merges what is left and pays.
#[test]
fn stake_and_send_merge_mixed_amounts() {
    let d = dir("gui-mixed-merge");
    let mut p = params();
    p.note_version = Some(3);
    p.dev_stake_native = true;
    p.fee_floor = Some(FeeFloorPins { base: z0_wallet::FEE_FLOOR.0, per_item: z0_wallet::FEE_FLOOR.1 });
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), p.with_dev_development(), Arc::new(ContextBound)).unwrap().0));
    std::fs::create_dir_all(&d).unwrap();
    for name in ["a.json", "b.json", "m.json"] {
        let (w, _) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
        w.save_new(&d.join(name)).unwrap();
    }
    let a = Wallet::open(&d.join("a.json"), PASS).unwrap();
    let to = Wallet::open(&d.join("b.json"), PASS).unwrap().address();
    let mut m = Wallet::open(&d.join("m.json"), PASS).unwrap();
    for _ in 0..32 {
        mine(&node, m.capability_hex());
    }
    while node.lock().unwrap().height() < 10_120 {
        mine(&node, "someone-else");
    }
    let keys = m.unlock(PASS).unwrap();
    let own = m.capability().to_vec();
    for _ in 0..16 {
        pay(&node, &mut m, &keys, &own, 19 * COIN);
    }
    assert_eq!(mine(&node, "someone-else"), 16);
    for _ in 0..25 {
        mine(&node, "someone-else");
    }
    let cents = COIN / 100;
    let mut payouts = vec![1037 * cents; 12];
    payouts.extend([cents, 5 * cents, 10 * cents, 50 * cents]);
    for amount in &payouts {
        pay(&node, &mut m, &keys, a.capability(), *amount);
    }
    assert_eq!(mine(&node, "someone-else"), payouts.len());
    for _ in 0..25 {
        mine(&node, "someone-else");
    }
    drop((a, m, keys));

    let path = d.join("a.json");
    let pw = std::str::from_utf8(PASS).unwrap();
    let mut c = core(&node);
    c.start(Instant::now());
    let ev = c.handle(Command::SignIn { path: path.clone(), pass: pass(pw) }, Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::SignIn, result: Ok(_) })), "{ev:?}");
    c.tick(Instant::now());
    c.handle(Command::Stake { amount: Some(100 * COIN), pass: pass(pw) }, Instant::now());
    let (_, _, r) = until_staked(&mut c, &node);
    assert_eq!(r.as_deref(), Ok("1 bond submitted. Turn on auto attest to earn rewards."));
    for _ in 0..30 {
        mine(&node, "someone-else");
    }
    c.handle(Command::SyncNow, Instant::now());
    c.tick(Instant::now());

    let ev = c.handle(Command::Send { recipient: to, amount: "21.75".into(), fee: "0".into(), pass: pass(pw) }, Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Consolidating(_)))), "merges first: {ev:?}");
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < Duration::from_secs(300), "no payment");
        mine(&node, "someone-else");
        let ev = c.tick(Instant::now());
        if let Some(m) = ev.iter().find_map(|e| if let Event::Send(SendStatus::Failed(m)) = e { Some(m.clone()) } else { None }) {
            panic!("failed: {m}");
        }
        if ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Submitted { .. }))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(c);
    let _ = std::fs::remove_dir_all(&d);
}

/// After a send the total drops by amount and fee at once and the change counts as
/// confirming; a payment that only confirming change covers is queued, survives a restart and
/// is sent once the change is spendable; a queued payment can be cancelled.
#[test]
fn a_send_never_hides_funds_and_queues_on_change() {
    let (d, node) = setup("gui-send-queue");
    let path = d.join("a.json");
    let pw = std::str::from_utf8(PASS).unwrap();
    let to = Wallet::open(&d.join("m.json"), PASS).unwrap().capability_hex().to_string();
    let send = |amount: &str| Command::Send { recipient: to.clone(), amount: amount.into(), fee: String::new(), pass: pass(pw) };
    let sign_in = |c: &mut Core| {
        c.start(Instant::now());
        let ev = c.handle(Command::SignIn { path: path.clone(), pass: pass(pw) }, Instant::now());
        assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::SignIn, result: Ok(_) })), "{ev:?}");
        c.tick(Instant::now());
    };
    let view = |ev: &[Event]| ev.iter().rev().find_map(|e| if let Event::Wallet(Some(v)) = e { Some(v.clone()) } else { None });
    let until_sent = |c: &mut Core| {
        let t = Instant::now();
        loop {
            assert!(t.elapsed() < Duration::from_secs(60), "not submitted");
            let ev = c.tick(Instant::now());
            assert!(!ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Failed(_)))), "{ev:?}");
            if let Some(v) = ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Submitted { .. }))).then(|| view(&ev)).flatten() {
                return v;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let mut c = core(&node);
    sign_in(&mut c);

    // Two sends, one from each 120 Z0 note: the total is down by amount and fee at once, the
    // change is confirming, and Activity shows both payments and both changes.
    let atoms = |s: &str| z0_wallet::send::parse_amount(&s.replace(',', "")).unwrap();
    let fees = || Wallet::open(&path, PASS).unwrap().scan().pending.iter().map(|p| p.fee).sum::<u64>();
    c.handle(send("115"), Instant::now());
    let v = until_sent(&mut c);
    assert_eq!(atoms(&v.total), 125 * COIN - fees(), "{v:?}");
    assert_eq!(atoms(&v.confirming), 5 * COIN - fees());
    assert!(v.confirming_text.starts_with("Confirming, spendable at block "), "{}", v.confirming_text);
    c.handle(send("116"), Instant::now());
    let v = until_sent(&mut c);
    assert_eq!((atoms(&v.total), atoms(&v.confirming), v.spendable_atoms), (9 * COIN - fees(), 9 * COIN - fees(), 0));
    let total = v.total.clone();
    assert_eq!(v.notes.iter().filter(|n| n.kind == 6 && n.badge == "Sending").count(), 2, "{:?}", v.notes);
    assert_eq!(v.notes.iter().filter(|n| n.kind == 7 && n.badge == "Confirming").count(), 2);
    assert!(v.queue_largest > 0 && v.queue_at > 0);

    // Mined: the change is found at once (keys held), still confirming, total unchanged.
    assert_eq!(mine(&node, "someone-else"), 2);
    c.handle(Command::SyncNow, Instant::now());
    let v = view(&c.tick(Instant::now())).unwrap();
    assert_eq!((v.total.as_str(), v.confirming.as_str()), (total.as_str(), total.as_str()));
    assert_eq!(v.notes.iter().filter(|n| n.kind == 7 && n.badge == "Confirming").count(), 2, "{:?}", v.notes);

    // Only confirming change covers 2 Z0: the send is queued, not refused, and a wrong
    // passphrase still is.
    let ev = c.handle(Command::Send { recipient: to.clone(), amount: "2".into(), fee: String::new(), pass: pass("wrong") }, Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Failed(_)))), "{ev:?}");
    let ev = c.handle(send("2"), Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Queued { at }) if *at > 0)), "{ev:?}");
    assert!(!c.is_proving());
    // A queued payment can be cancelled; queue it again.
    let ev = c.handle(Command::CancelSend, Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Cancelled))), "{ev:?}");
    assert!(Wallet::open(&path, PASS).unwrap().scan().queued_sends.is_empty());
    let ev = c.handle(send("2"), Instant::now());
    assert!(ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Queued { .. }))), "{ev:?}");

    // The wallet closes; at the next sign-in the queued payment is sent once the change is
    // spendable.
    drop(c);
    let mut c = core(&node);
    sign_in(&mut c);
    let mut blocks = 0;
    let t = Instant::now();
    loop {
        assert!(blocks < 40 && t.elapsed() < Duration::from_secs(120), "the queued payment never went out");
        mine(&node, "someone-else");
        blocks += 1;
        c.handle(Command::SyncNow, Instant::now());
        let ev = c.tick(Instant::now());
        assert!(!ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Failed(_)))), "{ev:?}");
        if c.is_proving() || ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Submitted { .. }))) {
            break;
        }
    }
    until_sent(&mut c);
    assert_eq!(mine(&node, "someone-else"), 1, "the queued payment");
    eprintln!("{}", json!({"case": "queued send", "blocks_after_queue": blocks}));

    // Without signing in again, the change of the queued payment becomes spendable once it
    // is deep enough, and Activity lists the payments sent.
    c.handle(Command::SyncNow, Instant::now());
    let total = view(&c.tick(Instant::now())).unwrap().total;
    let mut v = None;
    for _ in 0..40 {
        mine(&node, "someone-else");
        c.handle(Command::SyncNow, Instant::now());
        if let Some(w) = view(&c.tick(Instant::now())) {
            if w.spendable_atoms > 0 && w.confirming_text.is_empty() {
                v = Some(w);
                break;
            }
        }
    }
    let v = v.expect("the change never became spendable without a new sign-in");
    assert_eq!(v.total, total);
    assert_eq!(v.spendable_atoms, atoms(&total));
    assert_eq!(v.notes.iter().filter(|n| n.kind == 6 && n.badge == "Sent").count(), 3, "{:?}", v.notes);
    drop(c);
    let _ = std::fs::remove_dir_all(&d);
}

fn wallet_load() -> String {
    std::fs::read_to_string("/proc/loadavg").unwrap_or_default().split_whitespace().take(3).collect::<Vec<_>>().join(" ")
}
