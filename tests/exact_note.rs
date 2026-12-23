//! "Send myself exactly" (Stake) with many small notes, end to end against an embedded z0d: the
//! GUI worker merges notes in rounds on its merge thread (4 -> 1 shapes, as `z0-wallet send
//! --to self`), reports each step, waits until the merges are final, then proves and submits the
//! exact payment; once that is final the wallet holds one note of exactly the amount.
//!
//! The node runs the context-bound TEST DOUBLE verifier (a "proof" is SHA3-512 over the
//! statement and the ledger context, as in z0-node's wallet_send.rs); everything else (witness
//! RPCs, the pinned relation checked natively while preparing, admission, mining, finality,
//! trial decryption) is the production path.

#[path = "wallet_flow/mod.rs"]
mod wallet_flow;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use wallet_flow::{dir, mine, params, wallet, PASS};
use z0_ledger::PaymentProofVerifier;
use z0_node::{rpc, Node};
use z0_relation::TransportContext;
use z0_wallet::node::unwrap_response;
use z0_wallet::prover::ProofOutput;
use z0_wallet::stake::{find_exact_note, ExactNote};
use z0_wallet::{sync, KdfParams, NodeRpc, PreparedSend, Wallet, WalletError};
use z0_wallet_gui::model::SendStatus;
use z0_wallet_gui::platform::node::{Connector, NodeProvider};
use z0_wallet_gui::secret::Secret;
use z0_wallet_gui::settings::{NodeConfig, Settings};
use z0_wallet_gui::worker::{Command, Core, Event, Op, EXACT_MAX_INPUTS};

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

/// The node's RPC handler, in-process, usable from any thread.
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

#[test]
fn many_small_notes_become_one_exact_note() {
    let d = dir("gui-exact");
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), params(), Arc::new(ContextBound)).unwrap().0));
    let path = d.join("w.json");
    let w = wallet(&path);
    // Eight block rewards pay the wallet: eight small notes, mature after 10,080 blocks.
    for _ in 0..8 {
        mine(&node, w.capability_hex());
    }
    while node.lock().unwrap().height() < 10_100 {
        mine(&node, "someone-else");
    }
    let mut amounts: Vec<u64> = {
        let mut w = Wallet::open(&path, PASS).unwrap();
        sync(&mut w, &mut Shared(node.clone())).unwrap();
        w.scan().notes.iter().map(|n| n.amount).collect()
    };
    assert_eq!(amounts.len(), 8);
    amounts.sort_unstable_by(|a, b| b.cmp(a));
    // One atom more than the largest four notes hold: more notes than one payment may spend.
    let exact = amounts[..EXACT_MAX_INPUTS].iter().sum::<u64>() + 1;
    drop(w);

    let prove = Arc::new(|p: &PreparedSend, _: &AtomicBool| Ok(ProofOutput { proof: proof_for(&p.statement, &p.context), elapsed: Duration::ZERO, proof_suite: 1 }));
    let mut c = Core::new(Settings::default(), None, Box::new(Local(node.clone())), KdfParams::insecure_for_tests(), Duration::from_secs(30))
        .with_network("z0-dev")
        .with_idle_lock(None)
        .with_prove_override(prove)
        .with_merge_poll(Duration::from_secs(1));
    let t0 = Instant::now();
    c.start(t0);
    let ev = c.handle(Command::SignIn { path: path.clone(), pass: Secret::new(std::str::from_utf8(PASS).unwrap()) }, t0);
    assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::SignIn, result: Ok(_) })), "{ev:?}");
    c.tick(t0);

    let ev = c.handle(Command::MakeExactNote { amount: exact, pass: Secret::new(std::str::from_utf8(PASS).unwrap()) }, t0);
    assert!(ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Consolidating(_)))), "merges first: {ev:?}");
    assert!(c.is_proving());

    // The chain moves on (merges mined and final) while the worker reports each step.
    let mut steps = Vec::new();
    let started = Instant::now();
    let submitted = loop {
        assert!(started.elapsed() < Duration::from_secs(300), "no exact payment; steps: {steps:#?}");
        mine(&node, "someone-else");
        let mut done = None;
        for e in c.tick(Instant::now()) {
            match e {
                Event::Send(SendStatus::Consolidating(m)) => steps.push(m),
                Event::Send(SendStatus::Failed(m)) => panic!("failed: {m}; steps: {steps:#?}"),
                Event::Send(s @ SendStatus::Submitted { .. }) => done = Some(s),
                _ => {}
            }
        }
        if let Some(s) = done {
            break s;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(steps.iter().any(|m| m.starts_with("Round 1: combining")), "{steps:#?}");
    assert!(steps.iter().any(|m| m.contains("small payments, step 1 of")), "{steps:#?}");
    assert!(steps.iter().any(|m| m.contains("confirmed")), "{steps:#?}");
    assert!(matches!(submitted, SendStatus::Submitted { .. }));
    assert!(!c.is_proving());

    // Mined and final: one note of exactly the amount.
    for _ in 0..60 {
        mine(&node, "someone-else");
    }
    let mut w = Wallet::open(&path, PASS).unwrap();
    let keys = w.unlock(PASS).unwrap();
    let mut rpc = Shared(node.clone());
    sync(&mut w, &mut rpc).unwrap();
    z0_wallet::receive(&mut w, &keys, &mut rpc).unwrap();
    match find_exact_note(w.scan(), exact) {
        ExactNote::Found(n) => assert_eq!(n.amount, exact),
        other => panic!("no exact note: {other:?}; steps: {steps:#?}"),
    }
    drop(c);
    let _ = std::fs::remove_dir_all(&d);
}

/// A Send above what one payment of four notes pays (dev), to another wallet: the Send page merges the
/// small notes first, then pays, with no step for the user.
#[test]
fn send_above_the_largest_notes_merges_first() {
    let d = dir("gui-send-merge");
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), params(), Arc::new(ContextBound)).unwrap().0));
    let path = d.join("w.json");
    let w = wallet(&path);
    let to = wallet(&d.join("to.json")).address();
    for _ in 0..8 {
        mine(&node, w.capability_hex());
    }
    while node.lock().unwrap().height() < 10_100 {
        mine(&node, "someone-else");
    }
    let mut amounts: Vec<u64> = {
        let mut w = Wallet::open(&path, PASS).unwrap();
        sync(&mut w, &mut Shared(node.clone())).unwrap();
        w.scan().notes.iter().map(|n| n.amount).collect()
    };
    amounts.sort_unstable_by(|a, b| b.cmp(a));
    let amount = amounts[..6].iter().sum::<u64>();
    drop(w);

    let prove = Arc::new(|p: &PreparedSend, _: &AtomicBool| Ok(ProofOutput { proof: proof_for(&p.statement, &p.context), elapsed: Duration::ZERO, proof_suite: 1 }));
    let mut c = Core::new(Settings::default(), None, Box::new(Local(node.clone())), KdfParams::insecure_for_tests(), Duration::from_secs(30))
        .with_network("z0-dev")
        .with_idle_lock(None)
        .with_prove_override(prove)
        .with_merge_poll(Duration::from_secs(1));
    let t0 = Instant::now();
    c.start(t0);
    let pass = || Secret::new(std::str::from_utf8(PASS).unwrap());
    let ev = c.handle(Command::SignIn { path: path.clone(), pass: pass() }, t0);
    assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::SignIn, result: Ok(_) })), "{ev:?}");
    c.tick(t0);
    let amount = z0_wallet_gui::format::amount(amount).replace(',', "");
    let ev = c.handle(Command::Send { recipient: to, amount, fee: "0".into(), pass: pass() }, t0);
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
