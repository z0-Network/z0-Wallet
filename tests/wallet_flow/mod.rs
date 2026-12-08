//! Shared wallet send flow for `wallet_send.rs` (test-double proofs), `wallet_send_pa2.rs` and
//! the exchange and recovery tests: an embedded z0d with easy PoW, a reward note paying wallet A matured
//! for 10080 blocks, A sends to B (one input -> recipient + change), the payment is submitted
//! over the node's RPC handler, mined, and both wallets see the result.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::{rpc, NetworkParams, Node};
use z0_wallet::node::unwrap_response;
use z0_wallet::{
    prepare_send, receive, record_pending, submit_suite, sync, KdfParams, NodeRpc, NoteRole, PreparedSend, SendRequest, Wallet, WalletError,
};

pub const T0: u64 = 1_900_000_000;
pub const PASS: &[u8] = b"wallet flow passphrase";
/// The fee of every test send: the standard `low` wallet tier (`z0_wallet::FEE_TIERS`).
pub const FEE: u64 = 1_000;

pub fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-walletflow-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Dev network with easy SHA256d PoW (only that family is mined).
pub fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.qpow_target_bits = 255;
    p
}

/// The node's RPC handler called in-process (the same code path as HTTP).
pub struct InProcess<'a>(pub &'a Mutex<Node>);

impl NodeRpc for InProcess<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        unwrap_response(rpc::handle(self.0, &json!({"method": method, "params": params})))
    }
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

/// Mine one block on the tip (template includes admitted payments) paying `payout`.
pub fn mine(node: &Mutex<Node>, payout: &str) -> usize {
    let mut n = node.lock().unwrap();
    let time = T0 + 120 * (n.height() + 1);
    let t = n.template(ProofFamily::Sha256dAuxPow, payout, time).unwrap();
    let payments = t.body.payments.len();
    assert_eq!(n.submit(&t.header.to_bytes(), &seal_for(&t).to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
    payments
}

pub fn wallet(path: &Path) -> Wallet {
    let w = Wallet::create("z0-dev", PASS, KdfParams::insecure_for_tests()).unwrap();
    w.save_new(path).unwrap();
    w
}

/// Block 1 pays `a`; blocks up to `tip` pay a dev label. Returns the elapsed time.
pub fn mature_chain(node: &Mutex<Node>, a: &Wallet, tip: u64) -> Duration {
    let t = Instant::now();
    mine(node, a.capability_hex());
    while node.lock().unwrap().height() < tip {
        mine(node, "someone-else");
    }
    t.elapsed()
}

pub struct Sent {
    pub prepared: PreparedSend,
    pub prove_time: Duration,
}

/// A builds a payment of `amount` to `b` (fee [`FEE`]), `prove` turns it into proof bytes, a few
/// blocks pass (proving takes a while on a live chain), A submits it and records it pending.
pub fn send_and_submit(
    node: &Mutex<Node>,
    a: &mut Wallet,
    a_path: &Path,
    b: &Wallet,
    amount: u64,
    blocks_while_proving: u64,
    prove: &mut dyn FnMut(&PreparedSend) -> Vec<u8>,
) -> Sent {
    send_and_submit_suite(node, a, a_path, b, amount, blocks_while_proving, z0_ledger::DEFAULT_PROOF_SUITE, prove)
}

/// As [`send_and_submit`] for a proof of payment suite `suite`.
#[allow(clippy::too_many_arguments)]
pub fn send_and_submit_suite(
    node: &Mutex<Node>,
    a: &mut Wallet,
    a_path: &Path,
    b: &Wallet,
    amount: u64,
    blocks_while_proving: u64,
    suite: u16,
    prove: &mut dyn FnMut(&PreparedSend) -> Vec<u8>,
) -> Sent {
    let mut rpc = InProcess(node);
    let keys = a.unlock(PASS).unwrap();
    let req = SendRequest { recipient: b.capability().to_vec(), label: "B".into(), amount, fee: FEE };
    let t = Instant::now();
    let prepared = prepare_send(a, &keys, &mut rpc, &req).unwrap();
    eprintln!("witness prepared and checked locally in {:?} (reference {}, anchor {})", t.elapsed(), prepared.reference_height, prepared.anchor_height);
    drop(keys);
    let t = Instant::now();
    let proof = prove(&prepared);
    let prove_time = t.elapsed();
    for _ in 0..blocks_while_proving {
        mine(node, "someone-else");
    }
    let t = Instant::now();
    let submitted = submit_suite(&mut rpc, &prepared, &proof, suite).unwrap();
    eprintln!("submitted (admission incl. verification) in {:?}: {}", t.elapsed(), &submitted.id[..16]);
    assert_eq!(submitted.reference_height, prepared.reference_height);
    record_pending(a, &prepared, &submitted, 0);
    a.save(a_path).unwrap();
    Sent { prepared, prove_time }
}

/// After the payment is mined: A sees its note spent and finds its change; B finds its payment.
pub fn check_after_mining(node: &Mutex<Node>, a: &mut Wallet, b: &mut Wallet, sent: &Sent, input_amount: u64) {
    let mut rpc = InProcess(node);
    let r = sync(a, &mut rpc).unwrap();
    assert_eq!(r.spent_notes, 1, "A's input note seen spent by its nullifier");
    let mined = a.scan().pending[0].mined_height.expect("pending send seen mined");
    assert_eq!(a.scan().notes.iter().find(|n| n.commitment == sent.prepared.inputs[0]).unwrap().spent_height, Some(mined));
    let keys = a.unlock(PASS).unwrap();
    let ra = receive(a, &keys, &mut rpc).unwrap();
    let p = &sent.prepared;
    assert_eq!(p.change, input_amount - p.amount - p.fee);
    assert_eq!((ra.new_notes, ra.received), (usize::from(p.change > 0), p.change), "A finds its change by trial decryption");
    sync(b, &mut rpc).unwrap();
    let kb = b.unlock(PASS).unwrap();
    let rb = receive(b, &kb, &mut rpc).unwrap();
    assert_eq!((rb.new_notes, rb.received), (1, p.amount), "B finds the payment by trial decryption");
    let note = b.scan().notes.iter().find(|n| n.role == NoteRole::Payment).unwrap();
    assert_eq!(note.height, mined);
    assert!(p.outputs.contains(&note.commitment));
    // The node agrees the nullifier is spent.
    let s = rpc.call("isspent", json!({"nullifiers": [p.nullifiers[0]]})).unwrap();
    assert_eq!(s["spent"], json!([true]));
    // Balances: A holds only the change (not final yet), B the payment (not final yet).
    let (ba, bb) = (a.balance(), b.balance());
    assert_eq!((ba.total, ba.received, ba.pending_out, ba.spendable), (p.change, p.change, 0, 0));
    assert_eq!((bb.total, bb.received, bb.spendable), (p.amount, p.amount, 0));
}

/// Mine past the anchor depth: B's note and A's change become spendable. Depth makes nothing
/// final (this chain has no stake checkpoints), so A's send stays pending, mined.
pub fn settle(node: &Mutex<Node>, a: &mut Wallet, b: &mut Wallet) {
    let depth = node.lock().unwrap().params().finality_depth.unwrap();
    for _ in 0..depth {
        mine(node, "someone-else");
    }
    let mut rpc = InProcess(node);
    assert_eq!(sync(a, &mut rpc).unwrap().completed_pending, 0);
    assert_eq!(a.scan().finalized, 0);
    assert!(matches!(a.scan().pending.as_slice(), [p] if p.mined_height.is_some()));
    sync(b, &mut rpc).unwrap();
    assert_eq!(b.balance().spendable, b.balance().received);
    assert_eq!(a.balance().spendable, a.balance().received);
}
