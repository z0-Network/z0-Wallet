//! The short-address registration the sign-in starts gives way to a payment the user sends: the
//! registration proof is stopped and the payment registers the address itself, so the user waits
//! for one proof, not two, and the registration does not lock a note first. Embedded z0d with the
//! context-bound test double verifier (as exact_note.rs).

#[path = "wallet_flow/mod.rs"]
mod wallet_flow;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
use z0_wallet::prover::ProofOutput;
use z0_wallet::{sync, CapabilityForm, KdfParams, NodeRpc, PreparedSend, SendRequest, Wallet, WalletError};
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

/// Pay `to` notes of 5 Z0 from a mining wallet: a block reward would register `to` for free.
fn fund(node: &Mutex<Node>, miner: &std::path::Path, to: &Wallet, notes: usize) {
    let mut m = Wallet::open(miner, PASS).unwrap();
    for _ in 0..notes {
        mine(node, m.capability_hex());
    }
    while node.lock().unwrap().height() < 10_100 {
        mine(node, "someone-else");
    }
    let keys = m.unlock(PASS).unwrap();
    let mut rpc = wallet_flow::InProcess(node);
    for _ in 0..notes {
        sync(&mut m, &mut rpc).unwrap();
        let fee = z0_wallet::FEE_FLOOR.0 + 3 * z0_wallet::FEE_FLOOR.1;
        let req = SendRequest { recipient: to.capability().to_vec(), label: "A".into(), amount: 5 * z0_wallet::ATOMS_PER_COIN, fee };
        let p = z0_wallet::prepare_send(&m, &keys, &mut rpc, &req).unwrap();
        let s = z0_wallet::submit(&mut rpc, &p, &proof_for(&p.statement, &p.context)).unwrap();
        z0_wallet::record_pending(&mut m, &p, &s, 0);
        assert_eq!(mine(node, "someone-else"), 1);
    }
    for _ in 0..30 {
        mine(node, "someone-else");
    }
}

#[test]
fn a_payment_sent_during_the_sign_in_registration_registers_instead() {
    let d = dir("gui-reg-send");
    let mut p = params();
    p.note_version = Some(3);
    p.registry = Some(RegistryPins { activation_height: 0, burn: z0_wallet::REGISTRY_BURN, max_per_block: 4 });
    p.fee_floor = Some(FeeFloorPins { base: z0_wallet::FEE_FLOOR.0, per_item: z0_wallet::FEE_FLOOR.1 });
    let node = Arc::new(Mutex::new(Node::open_with_verifier(&d.join("node"), p.with_dev_development(), Arc::new(ContextBound)).unwrap().0));
    std::fs::create_dir_all(&d).unwrap();
    let make = |name: &str| {
        let (w, _) = Wallet::create_with_phrase_as("z0-dev", PASS, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
        w.save_new(&d.join(name)).unwrap();
        w
    };
    let (a, b) = (make("a.json"), make("b.json"));
    make("m.json");
    fund(&node, &d.join("m.json"), &a, 1);

    // The first proof (the registration) runs until it is stopped; the next ones are quick.
    let calls = Arc::new(AtomicUsize::new(0));
    let n = calls.clone();
    let prove = Arc::new(move |p: &PreparedSend, cancel: &AtomicBool| {
        if n.fetch_add(1, Ordering::SeqCst) == 0 {
            assert!(p.registration);
            while !cancel.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(10));
            }
            return Err(WalletError::Format("proving cancelled".into()));
        }
        Ok(ProofOutput { proof: proof_for(&p.statement, &p.context), elapsed: Duration::ZERO, proof_suite: 1 })
    });
    let mut c = Core::new(Settings::default(), None, Box::new(Local(node.clone())), KdfParams::insecure_for_tests(), Duration::from_secs(30))
        .with_network("z0-dev")
        .with_idle_lock(None)
        .with_prove_override(prove);
    let t0 = Instant::now();
    c.start(t0);
    let pass = || Secret::new(std::str::from_utf8(PASS).unwrap());
    let ev = c.handle(Command::SignIn { path: d.join("a.json"), pass: pass() }, t0);
    assert!(ev.iter().any(|e| matches!(e, Event::Done { op: Op::SignIn, result: Ok(_) })), "{ev:?}");
    c.tick(t0);
    assert!(c.is_proving(), "the sign-in registers the address");

    let ev = c.handle(Command::Send { recipient: b.capability_hex().into(), amount: "1".into(), fee: String::new(), pass: pass() }, Instant::now());
    assert!(!ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Failed(_) | SendStatus::Cancelled))), "{ev:?}");
    assert!(c.is_proving());
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < Duration::from_secs(60), "the payment was not submitted");
        let ev = c.tick(Instant::now());
        assert!(!ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Failed(_) | SendStatus::Cancelled))), "{ev:?}");
        if ev.iter().any(|e| matches!(e, Event::Send(SendStatus::Submitted { .. }))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2, "the registration proof and the payment's");
    assert_eq!(mine(&node, "someone-else"), 1, "one payment: the user's, carrying the registration");
    for _ in 0..25 {
        mine(&node, "someone-else");
    }
    let mut w = Wallet::open(&d.join("a.json"), PASS).unwrap();
    sync(&mut w, &mut Shared(node.clone())).unwrap();
    assert!(z0_wallet::is_registered(&w, &mut Shared(node.clone())).unwrap());
    let mut b = Wallet::open(&d.join("b.json"), PASS).unwrap();
    let keys = b.unlock(PASS).unwrap();
    sync(&mut b, &mut Shared(node.clone())).unwrap();
    z0_wallet::receive(&mut b, &keys, &mut Shared(node.clone())).unwrap();
    assert_eq!(b.scan().notes.iter().map(|n| n.amount).sum::<u64>(), z0_wallet::ATOMS_PER_COIN);
    drop(c);
    let _ = std::fs::remove_dir_all(&d);
}
