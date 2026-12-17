//! The background worker: owns the open wallet, its address book and the settings, runs
//! every slow or blocking call (Argon2id, file I/O, node RPC) off the UI thread, and
//! auto-syncs on a [`SyncScheduler`].
//!
//! [`Core`] is the testable state machine (`handle` a command, `tick` the clock, both return
//! events). [`spawn`] wraps it in a thread fed by a channel. All wallet logic is the
//! `z0-wallet` core's; this module only sequences calls and reports results.
//!
//! Sending: the witness is built on the worker (keys unlocked only for that), then the external
//! prover runs on its own thread (about 20 minutes) so the worker keeps syncing and answering;
//! `tick` polls it about once a second, reports progress, and submits the proof when it is done.
//! `CancelSend` (or signing out) kills the prover; its private input file is wiped.
//!
//! Exact notes (`MakeExactNote`): when no `EXACT_MAX_INPUTS` notes cover the
//! amount, the wallet first merges notes to itself in rounds
//! ([`z0_wallet::consolidate::consolidate_for_payment`], as `z0-wallet send --to self`) on a
//! thread of its own that holds the open wallet and its keys until the merges are final, then
//! builds the exact payment and proves it like any other. Each round is reported as
//! [`SendStatus::Consolidating`]; `CancelSend` stops it between proofs.
//!
//! Keys: the wallet file is encrypted at rest. Signing in derives its data key from the
//! passphrase and the open [`Wallet`] keeps it in memory so sync progress and contact edits can
//! be saved; it is zeroized when the wallet is dropped: on sign-out, and on the idle auto-lock
//! ([`AUTO_LOCK_MINUTES`](crate::AUTO_LOCK_MINUTES) by default, without a command, not while proving). The
//! spending keys are unsealed at sign-in and held for the session ([`Held`]): queued payments
//! and stake preparations use them without asking. They are wiped with the open wallet. Every
//! action the user starts still asks for the passphrase, checked against the held keys.
//! Payments queued more than [`QUEUE_RECONFIRM_SECS`] before a sign-in wait for the passphrase
//! again before they run.
//!
//! Stake: the amount is split into open-ended bonds and queued in the wallet
//! ([`stake::queue_stake`]), then [`stake::run_stake_queue`] prepares their exact notes and
//! creates them on a thread of its own that holds the open wallet and its keys until the queue
//! is empty. `CancelStake` stops it and drops what is left. A queue left by a restart or a
//! sign-out is resumed by a Stake without an amount.
//!
//! Staking: with auto-attest on, the worker runs the wallet's staking daemon
//! ([`z0_wallet::stake_daemon`]) in its tick, holding only the staking keystore key `K_s` (hot
//! keys: they attest, they cannot spend). Signing out (by hand or by the idle auto-lock) keeps
//! the daemon running, so attestations continue while the wallet is locked or in the tray;
//! turning auto-attest off, signing in to another wallet or quitting stops it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use z0_wallet::prover::ProofOutput;
use z0_wallet::send::{prepare_send_with, resolve_address, resolve_recipient, submit_and_record, SendOptions, SubmitOutcome, MAX_INPUTS};
use z0_wallet::store::{refuse_existing, write_private};
use z0_wallet::viewkey::{ViewKey, ViewLevel};
use z0_wallet::consolidate::{consolidate_for_payment, plan_for_payment};
use z0_wallet::prover_slot::ProverSlot;
use z0_wallet::{
    check_suite, node::node_info, parse_amount, payproof, prove, receive, sync, AddressBook,
    BackupFile, KdfParams, PreparedSend, ProveProgress, ProverConfig, SendRequest, Wallet, WalletError,
};
use zeroize::Zeroizing;

use crate::model::{contact_rows, ContactRow, DaemonStatus, NodeStatus, ProverStatus, RegState, RegistrationView, SendStatus, StakeView, SyncStatus, WalletView};
use z0_wallet::stake::{self, StakingInfo};
use z0_wallet::stake_prover;
use z0_wallet::stake_daemon::{DaemonConfig, StakingDaemon};
use crate::platform::node::{Connector, LocalNode, NodeProvider};
use crate::schedule::SyncScheduler;
use crate::secret::{AutoLock, Secret};
use crate::settings::{NodeConfig, NodeMode, Settings, ThemeMode};

#[derive(Debug)]
pub enum Command {
    /// New wallet at `path`, optionally writing the backup and recovery key files too.
    Create { path: PathBuf, pass: Secret, backup: Option<(PathBuf, PathBuf)> },
    Restore { path: PathBuf, backup: PathBuf, recovery_key: PathBuf, pass: Secret },
    /// New wallet at `path` from the 24-word recovery phrase, scanning from `birthday`.
    RestorePhrase { path: PathBuf, phrase: Secret, birthday: u64, pass: Secret },
    /// Show the open wallet's recovery phrase (needs the passphrase).
    ShowPhrase { pass: Secret },
    /// Open (decrypt) an existing wallet file; the spending keys are dropped after the initial
    /// receive, the data key stays until sign-out or auto-lock.
    SignIn { path: PathBuf, pass: Secret },
    SignOut,
    SyncNow,
    ExportBackup { pass: Secret, backup: PathBuf, recovery_key: PathBuf },
    SaveSettings { node: NodeConfig, theme: ThemeMode },
    /// Register the short address with the first funds (on by default).
    SetAutoRegister(bool),
    /// Minutes of idle time before the open wallet signs out; 0 never.
    SetAutoLock(u32),
    /// Let other nodes connect to the built-in node (it restarts with the new setting).
    SetAcceptPeers(bool),
    /// Check GitHub Releases for automatic updates (the About page).
    SetAutoUpdate(bool),
    /// Display language code, empty for the system's.
    SetLanguage(String),
    /// The user closed the incoming peers note.
    DismissPeersNotice,
    AddContact { label: String, capability: String },
    UpdateContact { index: usize, label: String, capability: String },
    DeleteContact { index: usize },
    SearchContacts(String),
    /// Derive the next subaddress (Receive, "New address"; the keys are unlocked for this only).
    NewAddress { label: String, pass: Secret },
    /// Send `amount` Z0 (+ `fee`) to `recipient` (contact label or hex identity).
    Send { recipient: String, amount: String, fee: String, pass: Secret },
    /// Register this wallet's capability for its short address: a payment to itself that
    /// burns the registry fee (note version 3 chains).
    Register { pass: Secret },
    CancelSend,
    /// Confirm again the queued payments a sign-in held back as too old.
    ResumeQueue { pass: Secret },
    SaveProver(ProverConfig),
    /// Stake `amount` atoms as open-ended bonds (`None`: resume the stake queue).
    Stake { amount: Option<u64>, pass: Secret },
    /// Stop a running Stake and drop the bonds still queued.
    CancelStake,
    /// The amount typed on the Stake page: its bond notes are prepared ahead (`None`: stop).
    PrepareStake { amount: Option<u64> },
    /// Unstake bond `index`: its unbonding period starts.
    Unstake { index: u32, pass: Secret },
    /// Withdraw bond `index` once its unbonding period is over.
    Withdraw { index: u32, pass: Secret },
    /// Turn auto-attest (the staking daemon) on (with the passphrase: explicit opt-in, once per
    /// session) or off.
    SetAutoAttest { on: bool, pass: Option<Secret> },
    /// Send exactly `amount` atoms to this wallet's own address, to make one note of that
    /// amount (a normal payment: about 20 minutes of proving).
    MakeExactNote { amount: u64, pass: Secret },
    /// A payment proof (`z0pay1...`) for this wallet's note `commitment` (full hex): shows a
    /// payer or a shop that the payment arrived.
    ProvePayment { commitment: String },
    /// Check a payment proof someone gave you against your node.
    VerifyPayment { proof: String },
    /// Check the payment prover (files; for the fast prover its GPU / CPU build and its keys
    /// against the node's `getpaymentsuites`).
    CheckProver,
    /// Write a view key file (incoming-only or full; never spends). Needs the passphrase.
    ExportViewKey { full: bool, path: PathBuf, pass: Secret },
    /// The test network wallet's mainnet address (needs the passphrase and the payment prover).
    MainnetAddress { pass: Secret },
    Shutdown,
}

/// Which action a [`Event::Done`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Create,
    Restore,
    SignIn,
    Backup,
    Settings,
    Contact,
    Prover,
    /// Stake, unstake, withdraw, auto-attest.
    Stake,
    /// Signed out by the idle auto-lock.
    AutoLock,
    /// A new receive address.
    Address,
    /// A view key file written.
    ViewKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The signed-in wallet changed (`None`: signed out).
    Wallet(Option<WalletView>),
    /// Address book rows matching the search, and all rows (for the Send picker).
    Contacts { shown: Vec<ContactRow>, all: Vec<ContactRow> },
    Node(NodeStatus),
    Sync(SyncStatus),
    Settings(Settings),
    /// Progress of a payment being sent.
    Send(SendStatus),
    /// The recovery phrase to show: after Create (with the quiz) or from Settings.
    Phrase { words: Vec<String>, quiz: bool },
    /// The Stake screen.
    Stake(StakeView),
    /// The last step of a running Stake (`None` once it is over).
    StakeProgress(Option<String>),
    /// When the bond notes for the Stake page's amount are ready (empty: nothing prepared).
    StakePrep(String),
    /// The short address and its registration.
    Registration(RegistrationView),
    /// A payment proof for one of this wallet's notes (the text), or why not.
    PaymentProof(Result<String, String>),
    /// The result of checking someone's payment proof.
    ProofCheck { ok: bool, text: String },
    /// The payment prover's status (Settings, Send).
    Prover(ProverStatus),
    /// The built-in node: its sync progress, and whether the wallet uses it yet.
    Local(LocalNode),
    /// The mainnet address of a test network wallet, or why not.
    MainnetAddress(Result<crate::model::MainnetAddress, String>),
    /// Whether the queued payments wait for a fresh confirmation (see [`Command::ResumeQueue`]).
    QueueHeld(bool),
    /// An action finished: a message for the user, or an error.
    Done { op: Op, result: Result<String, String> },
}

struct Open {
    path: PathBuf,
    wallet: Wallet,
    book: AddressBook,
    /// The spending keys from sign-in, until the first sync has used them.
    keys: Option<Arc<z0_wallet::WalletKeys>>,
}

/// The spending keys while a wallet is signed in, wiped at sign-out and at the idle lock, with
/// a quick check of the passphrase. Without asking they only make stake preparations, which
/// pay this wallet alone; every action the user starts still needs the passphrase.
#[derive(Clone)]
struct Held {
    keys: Arc<z0_wallet::WalletKeys>,
    check: [u8; 32],
}

impl Held {
    fn new(wallet: &Wallet, keys: z0_wallet::WalletKeys, pass: &[u8]) -> Self {
        Self { keys: Arc::new(keys), check: pass_check(wallet, pass) }
    }

    fn opens(&self, wallet: &Wallet, pass: &[u8]) -> bool {
        let c = pass_check(wallet, pass);
        c.iter().zip(self.check.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

fn pass_check(wallet: &Wallet, pass: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"z0.gui.pass-check.v1");
    h.update((wallet.capability().len() as u32).to_be_bytes());
    h.update(wallet.capability());
    h.update(pass);
    h.finalize().into()
}

/// The keys for one action the user confirmed with `pass`: the held ones when it matches,
/// else unsealed from the wallet file.
fn unlock_with(held: Option<&Held>, wallet: &Wallet, pass: &[u8]) -> Result<Arc<z0_wallet::WalletKeys>, WalletError> {
    match held {
        Some(h) if h.opens(wallet, pass) => Ok(h.keys.clone()),
        _ => wallet.unlock(pass).map(Arc::new),
    }
}

/// Queued payments confirmed longer ago than this before a sign-in need the passphrase again.
pub const QUEUE_RECONFIRM_SECS: u64 = 48 * 3600;

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Seconds per block on main and test (three families, 60 s each).
const BLOCK_SECS: u64 = 20;

/// The bonds the Stake page's amount makes, as Stake would queue them.
fn prep_bonds(amount: u64) -> Option<Vec<u64>> {
    let (menu, _) = stake::menu_for(true);
    stake::plan_stake(amount, &menu, stake::MAX_BONDS_PER_STAKE).ok().map(|p| p.split.bonds).filter(|b| !b.is_empty())
}

fn about_minutes(secs: u64) -> String {
    format!("Preparing, ready in about {} min", secs.div_ceil(60).max(1))
}

/// A new wallet's address format: note version, and the payment prover and suite kind that
/// compute a d2 owner binding.
type NewWalletForm = (u16, Option<(PathBuf, String)>);

/// Run `f` with the capability form `form` describes (as the CLI's `--note-version 3
/// --binding-prover --binding-kind`).
fn with_form<T>(form: &NewWalletForm, f: impl FnOnce(z0_wallet::CapabilityForm<'_>) -> Result<T, WalletError>) -> Result<T, WalletError> {
    match form {
        (3, Some((exe, kind))) => f(z0_wallet::CapabilityForm::V3(Some((kind, &|pk: &[u8]| z0_wallet::prover::owner_binding(exe, kind, pk))))),
        (3, None) => f(z0_wallet::CapabilityForm::V3(None)),
        (2, None) => f(z0_wallet::CapabilityForm::V2),
        (v, _) => Err(WalletError::Format(format!("this wallet cannot make addresses for note version {v}"))),
    }
}

/// Notes an exact note (a bond's) may be built from, and notes per merge when there are more:
/// 4 -> 2 and 4 -> 1 are pinned by every payment-air key package (dev and main).
pub const EXACT_MAX_INPUTS: usize = 4;
pub const EXACT_MERGE_INPUTS: usize = 4;
/// Notes per merge on main and test, whose key packages pin the 8 -> 2 shape, when the
/// prover's memory allows it.
pub const MAIN_MERGE_INPUTS: usize = 8;

/// Proves a prepared payment instead of the configured external prover (tests, embedders).
pub type ProveOverride = Arc<dyn Fn(&PreparedSend, &AtomicBool) -> Result<ProofOutput, WalletError> + Send + Sync>;

/// Merging notes for an exact note on a thread of its own. The thread holds the open wallet
/// (and its keys) until the merges are final and the exact payment is built, then hands both
/// back.
struct MergeJob {
    thread: JoinHandle<(Open, Result<PreparedSend, WalletError>)>,
    cancel: Arc<AtomicBool>,
    notices: mpsc::Receiver<String>,
    /// Signed out meanwhile: the wallet is dropped when the thread returns it.
    discard: bool,
}

/// A Stake running its queue on a thread of its own, holding the open wallet like [`MergeJob`].
struct StakeJob {
    thread: JoinHandle<(Open, Result<Vec<stake::CreatedBond>, WalletError>)>,
    cancel: Arc<AtomicBool>,
    notices: mpsc::Receiver<String>,
    discard: bool,
}

/// What a [`ProveOverride`] gets on the prover thread: the payment with its private input
/// (the copy kept for submitting has none).
fn proving_copy(p: &PreparedSend, prover_input: Zeroizing<Vec<u8>>) -> PreparedSend {
    PreparedSend {
        statement: p.statement.clone(),
        prover_input,
        context: p.context.clone(),
        reference_height: p.reference_height,
        valid_until_height: p.valid_until_height,
        anchor_height: p.anchor_height,
        inputs: p.inputs.clone(),
        nullifiers: p.nullifiers.clone(),
        outputs: p.outputs.clone(),
        amount: p.amount,
        fee: p.fee,
        change: p.change,
        to: p.to.clone(),
        recipient: p.recipient.clone(),
        recipient_commitment: p.recipient_commitment.clone(),
        recipient_opening: p.recipient_opening.clone(),
        registration: p.registration,
    }
}

/// A payment whose proof is being made on the prover thread.
struct ProveJob {
    thread: JoinHandle<Result<ProofOutput, WalletError>>,
    cancel: Arc<AtomicBool>,
    progress: Arc<Mutex<Option<ProveProgress>>>,
    /// Statement, context and bookkeeping (the private input moved to the prover thread).
    prepared: PreparedSend,
    last_report: u64,
    /// The registration the sign-in started on its own: a payment the user sends meanwhile
    /// replaces it and carries the registration itself.
    automatic: bool,
    /// A stake preparation: shown on the Stake page, and a Stake waits for it.
    prep: bool,
}

pub struct Core {
    settings: Settings,
    /// `None` in tests: settings are not persisted.
    settings_path: Option<PathBuf>,
    provider: Box<dyn NodeProvider>,
    kdf: KdfParams,
    open: Option<Open>,
    sched: SyncScheduler,
    lock: AutoLock,
    query: String,
    job: Option<ProveJob>,
    /// Idle time after which the open wallet is signed out (`None`: never).
    idle_lock: Option<Duration>,
    last_activity: Option<Instant>,
    /// The staking daemon (auto-attest), independent of the open wallet.
    daemon: Option<StakingDaemon>,
    daemon_status: DaemonStatus,
    daemon_due: Option<Instant>,
    daemon_poll: Duration,
    /// Whether the daemon runs, for the UI thread (Quit warns then).
    attesting: Arc<AtomicBool>,
    stake_info: Option<StakingInfo>,
    /// The network new and restored wallets are made for ([`crate::network`]).
    network: String,
    merging: Option<MergeJob>,
    stake_job: Option<StakeJob>,
    /// How often the merge and stake threads check whether their payments are final.
    merge_poll: Duration,
    prove_override: Option<ProveOverride>,
    local: LocalNode,
    /// The short address last seen final in the registry: it stays so while the node is away.
    reg_ready: Option<String>,
    held: Option<Held>,
    /// The queued payments wait for the passphrase again (old when the wallet was signed in).
    queue_held: bool,
    /// The amount on the Stake page whose bond notes are prepared ahead.
    prep: Option<u64>,
    /// A Stake pressed while its note was being prepared: it starts once that is sent.
    stake_after: Option<(Vec<u64>, Arc<z0_wallet::WalletKeys>)>,
}

/// Write the backup file and recovery key as `z0-wallet backup` does (same formats: backup
/// JSON, recovery key as 64 hex characters and a newline; both 0600 on unix).
pub fn write_backup_files(wallet: &Wallet, pass: &[u8], backup: &Path, recovery_key: &Path) -> Result<(), WalletError> {
    if backup == recovery_key {
        return Err(WalletError::Format("the backup and the recovery key must be different files".into()));
    }
    refuse_existing(backup)?;
    refuse_existing(recovery_key)?;
    let (file, key) = wallet.export_backup(pass)?;
    for p in [backup, recovery_key] {
        if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
    }
    write_private(backup, &file.to_json())?;
    let key_hex = Zeroizing::new(format!("{}\n", hex::encode(*key)));
    write_private(recovery_key, key_hex.as_bytes())
}

/// Read a recovery key file written by [`write_backup_files`] or the CLI.
pub fn read_recovery_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let text = Zeroizing::new(std::fs::read_to_string(path)?);
    let mut key = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text.trim(), key.as_mut_slice()).map_err(|_| WalletError::Format("recovery key: expected 64 hex characters".into()))?;
    Ok(key)
}

fn contacts_event(book: &AddressBook, query: &str) -> Event {
    Event::Contacts { shown: contact_rows(book, query), all: contact_rows(book, "") }
}

/// On a chain whose payment suite has the d2 owner binding, give `wallet` the binder of the
/// payment-air prover `pa2` (its staking claims need it). Best effort: without it, the staking
/// step that needs a claim reports the missing prover.
fn bind_owner(wallet: &mut Wallet, rpc: &mut dyn z0_wallet::NodeRpc, pa2: Option<&Path>) {
    let _ = z0_wallet::node::attach_owner_binder(wallet, rpc, pa2);
}

/// Network fee of the registration payment in atoms, on top of the registry burn.
pub const REGISTRATION_FEE: u64 = 0;

/// The short address `short` of `wallet` as the node's registry has it, with the cost of
/// creating it. An error is "status unavailable": the node did not answer, serves another
/// chain, reports a burn that is not the profile's, or holds another address under the handle.
fn registration_view(wallet: &Wallet, rpc: &mut dyn z0_wallet::NodeRpc, short: &str) -> Result<RegistrationView, WalletError> {
    let info = node_info(rpc)?;
    if info.chain_id != wallet.chain_id() {
        return Err(WalletError::WrongChain { wallet: wallet.network().into(), node: info.network });
    }
    let Some(burn) = z0_wallet::registry_burn(wallet, &info)? else {
        return Ok(RegistrationView::default());
    };
    let entry = rpc.call("resolveaddress", serde_json::json!({ "address": short }))?;
    let flag = |k: &str| entry.get(k).and_then(serde_json::Value::as_bool);
    let found = flag("found").ok_or_else(|| WalletError::Format("node: resolveaddress answer".into()))?;
    if found && entry.get("capability").and_then(serde_json::Value::as_str) != Some(wallet.capability_hex()) {
        return Err(WalletError::Node("the node answered another address for this short address".into()));
    }
    let state = match (found, flag("final") == Some(true)) {
        (true, true) => RegState::Ready,
        (true, false) => RegState::Confirming,
        (false, _) if wallet.scan().registration_pending() => RegState::Confirming,
        (false, _) => RegState::NotCreated,
    };
    // The payment's fee floor is burned too.
    let fee = REGISTRATION_FEE.checked_add(z0_wallet::fee_floor(wallet, &info, 1)?);
    let (fee, total) = fee.and_then(|f| Some((f, burn.checked_add(f)?))).ok_or_else(|| WalletError::Format("registration cost overflows".into()))?;
    // One input per payment: a single spendable note has to cover the whole cost.
    let scan = wallet.scan();
    let funded = scan.notes.iter().any(|n| scan.is_spendable(n) && n.amount >= total);
    let amount = crate::format::amount;
    Ok(RegistrationView { supported: true, short: short.to_string(), state, burn: amount(burn), fee: amount(fee), total: amount(total), funded })
}

/// The status text when the user's own node answers but has no peer yet (it is still
/// looking for some), `None` otherwise or for a public node.
fn peerless(rpc: &mut dyn z0_wallet::NodeRpc) -> Option<String> {
    if rpc.third_party() {
        return None;
    }
    let v = rpc.call("getinfo", serde_json::json!({})).ok()?;
    let n = v.get("peers")?.get("count")?.as_u64()?;
    (n == 0).then(|| crate::platform::node::connecting(n))
}

/// The payment that registers the short address, when the wallet's funds allow it
/// ([`z0_wallet::auto_register_when_funded`], best effort). `suite`: a prover whose keys must
/// be the ones the node pins.
fn registration_with_funds(wallet: &Wallet, keys: &z0_wallet::WalletKeys, rpc: &mut dyn z0_wallet::NodeRpc, suite: Option<&ProverConfig>, fork: &Option<z0_wallet::Pa2Config>) -> Option<PreparedSend> {
    let (req, opts, _) = z0_wallet::auto_register_when_funded(wallet, rpc).ok()??;
    if let Some(cfg) = suite {
        let (mut cfg, mut fork) = (cfg.clone(), fork.clone());
        let _ = z0_wallet::follow_node(&mut cfg, &mut fork, rpc);
        check_suite(&cfg, rpc).ok()?;
    }
    prepare_send_with(wallet, keys, rpc, &req, MAX_INPUTS, &opts).ok()
}

/// Extend the claim keys of open-ended bonds while the spending keys are unlocked (best effort).
fn top_up_claims(wallet: &mut Wallet, rpc: &mut dyn z0_wallet::NodeRpc, top_up: impl FnOnce(&mut Wallet, u64) -> Result<usize, WalletError>) {
    if wallet.staking().bonds.iter().any(|b| b.is_open()) {
        if let Ok(info) = stake::staking_info(rpc) {
            let _ = top_up(wallet, info.epoch);
        }
    }
}

/// A stake queue notice ("bond 2 of 3: preparing a note ...") as the Stake page shows it.
fn stake_step(notice: &str) -> String {
    match notice.split_once(':') {
        Some((head, rest)) if head.starts_with("bond ") => {
            let n = head.trim_start_matches("bond ");
            if rest.contains("preparing") {
                format!("Bond {n}, preparing its note")
            } else {
                format!("Bond {n}, creating it")
            }
        }
        _ => "Staking".into(),
    }
}

/// Amount and fee as typed (an empty fee is none).
fn parse_amounts(amount: &str, fee: &str) -> Result<(u64, u64), WalletError> {
    Ok((parse_amount(amount)?, parse_amount(if fee.trim().is_empty() { "0" } else { fee })?))
}

fn ensure_parent(path: &Path) -> Result<(), WalletError> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

impl Core {
    pub fn new(settings: Settings, settings_path: Option<PathBuf>, provider: Box<dyn NodeProvider>, kdf: KdfParams, interval: Duration) -> Self {
        let idle_lock = settings.idle_lock();
        Self {
            settings,
            settings_path,
            provider,
            kdf,
            open: None,
            sched: SyncScheduler::new(interval),
            lock: AutoLock::new(),
            query: String::new(),
            job: None,
            idle_lock,
            last_activity: None,
            daemon: None,
            daemon_status: DaemonStatus::default(),
            daemon_due: None,
            daemon_poll: Duration::from_secs(10),
            attesting: Arc::new(AtomicBool::new(false)),
            stake_info: None,
            network: crate::network().into(),
            merging: None,
            stake_job: None,
            merge_poll: Duration::from_secs(15),
            prove_override: None,
            local: LocalNode::default(),
            reg_ready: None,
            held: None,
            queue_held: false,
            prep: None,
            stake_after: None,
        }
    }

    /// Prove payments with `prove` instead of the configured external prover (tests).
    pub fn with_prove_override(mut self, prove: ProveOverride) -> Self {
        self.prove_override = Some(prove);
        self
    }

    /// How often merges for an exact note are checked for finality (default 15 s).
    pub fn with_merge_poll(mut self, poll: Duration) -> Self {
        self.merge_poll = poll;
        self
    }

    /// Make new and restored wallets for `network` instead of [`crate::network`]
    /// (tests and dev networks).
    pub fn with_network(mut self, network: &str) -> Self {
        self.network = network.into();
        self
    }

    /// Change how often the staking daemon steps (tests).
    pub fn with_daemon_poll(mut self, poll: Duration) -> Self {
        self.daemon_poll = poll;
        self
    }

    /// Whether the staking daemon (auto-attest) runs.
    pub fn is_staking(&self) -> bool {
        self.daemon.is_some()
    }

    /// Set while the staking daemon runs; read on other threads.
    pub fn attesting(&self) -> Arc<AtomicBool> {
        self.attesting.clone()
    }

    /// The daemon's last status line.
    pub fn daemon_status(&self) -> &DaemonStatus {
        &self.daemon_status
    }

    fn stake_event(&self) -> Option<Event> {
        let o = self.open.as_ref()?;
        Some(Event::Stake(StakeView::new(&o.wallet, self.stake_info.as_ref(), &self.daemon_status)))
    }

    /// Start the daemon with the open wallet's keystore key (the wallet stays open; the daemon
    /// keeps only `K_s`).
    fn start_daemon(&mut self, now: Instant) -> Result<String, WalletError> {
        if self.daemon.is_some() {
            return Ok("Auto attest is already on.".into());
        }
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let key = stake::keystore_key(&mut o.wallet)?;
        o.wallet.staking_mut().auto_attest = true;
        o.wallet.save(&o.path)?;
        let chain = o.wallet.chain_id();
        let mut rpc = self.provider.connect(&self.settings.node)?;
        let (mut daemon, start) = StakingDaemon::start(&o.path, key, chain, rpc.as_mut(), DaemonConfig { poll: self.daemon_poll, ..Default::default() })?;
        daemon.set_prover(self.stake_prover());
        self.daemon_status = DaemonStatus { running: true, text: format!("Auto attest on. {}.", start.note), problem: false };
        self.daemon = Some(daemon);
        self.daemon_due = Some(now);
        self.attesting.store(true, Ordering::Relaxed);
        Ok(format!("Auto attest is on. {}.", start.note))
    }

    fn stop_daemon(&mut self) {
        self.attesting.store(false, Ordering::Relaxed);
        self.daemon = None;
        self.daemon_due = None;
        self.daemon_status = DaemonStatus::default();
    }

    /// One daemon step when due (also while the wallet is locked).
    fn step_daemon(&mut self, now: Instant, out: &mut Vec<Event>) {
        let (Some(daemon), Some(due)) = (self.daemon.as_mut(), self.daemon_due) else { return };
        if now < due {
            return;
        }
        let r = self.provider.connect(&self.settings.node).and_then(|mut rpc| daemon.step(rpc.as_mut()));
        self.daemon_status = DaemonStatus::from_step(&r, daemon.barrier());
        self.daemon_due = Some(now + self.daemon_poll);
        out.extend(self.stake_event());
    }

    /// Refresh the node's staking info and the bonds' registry state after a sync.
    fn refresh_staking(&mut self, rpc: &mut dyn z0_wallet::NodeRpc, out: &mut Vec<Event>) {
        let Some(o) = self.open.as_mut() else { return };
        match stake::staking_info(rpc) {
            Ok(info) => self.stake_info = Some(info),
            Err(_) => self.stake_info = None,
        }
        if stake::refresh_bonds(&mut o.wallet, rpc).is_ok_and(|n| n > 0) {
            let _ = o.wallet.save(&o.path);
        }
        out.extend(self.stake_event());
    }

    /// The stake prover from the settings (the bundled `sa2-prover` unless overridden).
    fn stake_prover(&self) -> Option<stake_prover::StakeProver> {
        self.settings.stake_prover.clone().map(stake_prover::StakeProver::sa2)
    }

    /// Whether the wallet reaches the chain through the public nodes now, where staking is off.
    fn on_public_nodes(&self) -> bool {
        match self.settings.node.mode() {
            NodeMode::Public => true,
            NodeMode::Builtin => !self.local.ready,
            NodeMode::Own => false,
        }
    }

    fn refuse_public_staking(&self) -> Result<(), WalletError> {
        match self.settings.node.mode() {
            _ if !self.on_public_nodes() => Ok(()),
            NodeMode::Builtin => Err(WalletError::Format("staking starts when your node has synced".into())),
            _ => Err(WalletError::Format("staking needs your own node".into())),
        }
    }

    /// Queue `amount` as bonds (or resume the queue) and run the queue on the stake thread.
    fn start_stake(&mut self, amount: Option<u64>, pass: Secret, out: &mut Vec<Event>) -> Result<(), WalletError> {
        self.yield_registration(true, out);
        let prepping = self.job.as_ref().is_some_and(|j| j.prep) && self.merging.is_none() && self.stake_job.is_none();
        if self.is_proving() && !prepping {
            return Err(WalletError::Refused("a payment is still being proved. Stake again once it is sent".into()));
        }
        let o = self.open.as_ref().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        self.refuse_public_staking()?;
        let info = stake::staking_info(self.provider.connect(&self.settings.node)?.as_mut())?;
        if !info.enabled || !info.open_bonds {
            return Err(WalletError::Node("this node does not accept open stakes".into()));
        }
        let bonds = match amount {
            Some(a) => {
                let (menu, _) = stake::menu_for(true);
                let plan = stake::plan_stake(a, &menu, stake::MAX_BONDS_PER_STAKE)?;
                let spendable = o.wallet.balance().spendable;
                if plan.split.staked > spendable {
                    return Err(WalletError::Format(format!("only {} {} is spendable", crate::format::amount(spendable), z0_wallet::TICKER)));
                }
                plan.split.bonds
            }
            None if o.wallet.staking().stake_queue.is_empty() => return Err(WalletError::Format("nothing is queued to stake".into())),
            None => Vec::new(),
        };
        let held = self.held.clone();
        let keys = self.lock.run(pass, |p| unlock_with(held.as_ref(), &o.wallet, p))?;
        if prepping {
            self.stake_after = Some((bonds, keys));
            out.push(Event::StakeProgress(Some("Preparing its note".into())));
            return Ok(());
        }
        self.launch_stake(bonds, keys, out)
    }

    /// Run the stake queue (with `bonds` added) on its own thread.
    fn launch_stake(&mut self, bonds: Vec<u64>, keys: Arc<z0_wallet::WalletKeys>, out: &mut Vec<Event>) -> Result<(), WalletError> {
        let connector = self.provider.connector(&self.settings.node)?;
        let mut open = self.open.take().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let prove_one = self.prove_fn();
        let pa2 = self.settings.prover.pa2.as_ref().map(|c| c.exe.clone());
        let sp = self.stake_prover();
        let timing = stake::StakeTiming { poll_secs: self.merge_poll.as_secs().clamp(1, 3), ..stake::StakeTiming::immediate() };
        let bond_inputs = EXACT_MAX_INPUTS.min(self.settings.prover.max_inputs()).max(1);
        let merge_inputs = self.merge_inputs();
        let (tx, notices) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        let cancelled = || WalletError::Format("cancelled".into());
        let spawned = std::thread::Builder::new().name("z0-wallet-stake".into()).spawn(move || {
            let r = (|| {
                let mut rpc = connector()?;
                let (wallet, path) = (&mut open.wallet, open.path.clone());
                bind_owner(wallet, rpc.as_mut(), pa2.as_deref());
                {
                    stake::queue_stake(wallet, &bonds);
                    wallet.save(&path)?;
                    top_up_claims(wallet, rpc.as_mut(), |w, e| stake::top_up_open_bonds(w, &keys, &path, e));
                    stake::run_stake_queue(
                        wallet,
                        &keys,
                        rpc.as_mut(),
                        &path,
                        0,
                        stake::DEFAULT_STAKE_FEE,
                        0,
                        bond_inputs,
                        merge_inputs,
                        sp.as_ref(),
                        &timing,
                        &mut |prepared| {
                            if c.load(Ordering::Relaxed) {
                                return Err(cancelled());
                            }
                            let out = prove_one(prepared, &c)?;
                            Ok((out.proof, out.proof_suite))
                        },
                        &mut |_| {},
                        &mut |m| {
                            let _ = tx.send(m.to_string());
                        },
                        &mut |w| if c.load(Ordering::Relaxed) { Err(cancelled()) } else { w.save(&path) },
                    )
                }
            })();
            (open, r)
        });
        match spawned {
            Ok(thread) => {
                self.stake_job = Some(StakeJob { thread, cancel, notices, discard: false });
                out.push(Event::StakeProgress(Some("Starting".into())));
                Ok(())
            }
            Err(e) => Err(WalletError::Io(e)),
        }
    }

    /// Report the stake thread's last step; when it is done, take the wallet back.
    fn poll_stake(&mut self, out: &mut Vec<Event>) {
        let Some(job) = &self.stake_job else { return };
        let last = job.notices.try_iter().last();
        if !job.thread.is_finished() {
            if let Some(m) = last {
                out.push(Event::StakeProgress(Some(stake_step(&m))));
            }
            return;
        }
        let job = self.stake_job.take().expect("job present");
        let cancelled = job.cancel.load(Ordering::Relaxed);
        out.push(Event::StakeProgress(None));
        let Ok((mut open, r)) = job.thread.join() else {
            out.push(Event::Wallet(None));
            out.push(Event::Done { op: Op::Stake, result: Err("the stake thread panicked. Sign in again".into()) });
            return;
        };
        if cancelled && !job.discard {
            stake::clear_stake_queue(&mut open.wallet);
        }
        let _ = open.wallet.save(&open.path);
        if job.discard {
            return;
        }
        out.push(Event::Wallet(Some(WalletView::new(&open.wallet, &open.path))));
        self.open = Some(open);
        out.extend(self.stake_event());
        if r.is_ok() {
            // the typed amount is staked: nothing more to prepare for it
            self.prep = None;
            out.push(Event::StakePrep(String::new()));
        }
        let result = match r {
            Ok(made) => Ok(match (made.len(), self.daemon.is_some()) {
                (1, true) => "1 bond submitted.".to_string(),
                (1, false) => "1 bond submitted. Turn on auto attest to earn rewards.".to_string(),
                (n, true) => format!("{n} bonds submitted."),
                (n, false) => format!("{n} bonds submitted. Turn on auto attest to earn rewards."),
            }),
            Err(_) if cancelled => Ok("Stake stopped.".into()),
            Err(e) => Err(e.to_string()),
        };
        out.push(Event::Done { op: Op::Stake, result });
    }

    fn unstake_action(&mut self, index: u32, pass: Secret) -> Result<String, WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let mut rpc = self.provider.connect(&self.settings.node)?;
        let (wallet, path) = (&mut o.wallet, &o.path);
        bind_owner(wallet, rpc.as_mut(), self.settings.prover.pa2.as_ref().map(|c| c.exe.as_path()));
        let sp = self.settings.stake_prover.clone().map(stake_prover::StakeProver::sa2);
        let held = self.held.clone();
        let done = self.lock.run(pass, |p| {
            let keys = unlock_with(held.as_ref(), wallet, p)?;
            sync(wallet, rpc.as_mut())?;
            top_up_claims(wallet, rpc.as_mut(), |w, e| stake::top_up_open_bonds(w, &keys, path, e));
            let timing = stake::StakeTiming::immediate();
            stake::request_unstake(wallet, &keys, rpc.as_mut(), stake::UnstakeTarget::Bond(index), sp.as_ref(), &timing, &mut |_| {}, &mut |_| {})
        })?;
        o.wallet.save(&o.path)?;
        let exit = done.first().map_or(0, |r| r.exit_epoch);
        Ok(format!("Unstaking bond #{index}. Withdraw from epoch {exit}."))
    }

    fn withdraw_action(&mut self, index: u32, pass: Secret) -> Result<String, WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let mut rpc = self.provider.connect(&self.settings.node)?;
        let wallet = &mut o.wallet;
        bind_owner(wallet, rpc.as_mut(), self.settings.prover.pa2.as_ref().map(|c| c.exe.as_path()));
        let sp = self.settings.stake_prover.clone().map(stake_prover::StakeProver::sa2);
        let held = self.held.clone();
        self.lock.run(pass, |p| {
            let keys = unlock_with(held.as_ref(), wallet, p)?;
            sync(wallet, rpc.as_mut())?;
            stake::refresh_bonds(wallet, rpc.as_mut())?;
            stake::exit_bond_proven(wallet, &keys, rpc.as_mut(), index, stake::DEFAULT_STAKE_FEE, sp.as_ref(), &mut |_| {})
        })?;
        o.wallet.save(&o.path)?;
        Ok(format!("Withdrawing bond #{index}. It returns to your balance once final."))
    }

    /// Change the idle auto-lock (`None` disables it).
    pub fn with_idle_lock(mut self, idle: Option<Duration>) -> Self {
        self.idle_lock = idle;
        self
    }

    /// Drop the open wallet (its data key is zeroized with it) and the address book. The
    /// staking daemon is not touched here (the idle auto-lock keeps it running).
    fn sign_out(&mut self, out: &mut Vec<Event>) {
        self.cancel_job();
        if let Some(m) = self.merging.as_mut() {
            m.discard = true;
        }
        if let Some(j) = self.stake_job.as_mut() {
            j.cancel.store(true, Ordering::Relaxed);
            j.discard = true;
        }
        self.open = None;
        self.held = None;
        if std::mem::take(&mut self.queue_held) {
            out.push(Event::QueueHeld(false));
        }
        self.prep = None;
        self.stake_after = None;
        self.query.clear();
        out.push(Event::Wallet(None));
        out.push(Event::Contacts { shown: Vec::new(), all: Vec::new() });
        out.push(Event::Sync(SyncStatus::Idle));
    }

    /// Sign out if no command arrived for the idle period (never while proving: the job needs
    /// the open wallet to record the payment).
    fn auto_lock(&mut self, now: Instant, out: &mut Vec<Event>) {
        let (Some(idle), Some(last)) = (self.idle_lock, self.last_activity) else { return };
        if self.open.is_none() || self.is_proving() || now.saturating_duration_since(last) < idle {
            return;
        }
        self.sign_out(out);
        let mins = idle.as_secs() / 60;
        out.push(Event::Done {
            op: Op::AutoLock,
            result: Ok(format!("Signed out after {mins} minutes without activity. The wallet's decryption key was wiped from memory. Sign in to continue.")),
        });
    }

    /// Start the payment prover and load the keys of the payments this wallet likely makes.
    fn warm_prover(&self) {
        if self.prove_override.is_some() {
            return;
        }
        let notes = self.open.as_ref().map_or(0, |o| {
            let scan = o.wallet.scan();
            scan.notes.iter().filter(|n| n.spent_height.is_none() && !scan.is_pending(n)).count()
        });
        z0_wallet::prover::warm_pa2_server(&self.settings.prover, notes);
    }

    /// Whether a payment is being proved or a stake is running.
    pub fn is_proving(&self) -> bool {
        self.job.is_some() || self.merging.is_some() || self.stake_job.is_some()
    }

    /// Whether a sign-in may register the short address with the wallet's funds: the setting is
    /// on, nothing is being proved and the prover is usable. Inside: the prover whose keys must
    /// match the node's first.
    fn register_at_sign_in(&self) -> Option<Option<ProverConfig>> {
        if !self.settings.auto_register || self.is_proving() {
            return None;
        }
        if self.prove_override.is_some() {
            return Some(None);
        }
        self.settings.prover.check().ok()?;
        Some(self.settings.prover.pa2.is_some().then(|| self.settings.prover.clone()))
    }

    /// Build the payment (keys unlocked for this only) and start the prover thread.
    fn start_send(&mut self, recipient: &str, amount: &str, fee: &str, pass: Secret, out: &mut Vec<Event>) -> Result<(), WalletError> {
        self.yield_registration(false, out);
        let (req, mut opts) = self.send_request(recipient, amount, fee)?;
        if self.settings.auto_register && !opts.register {
            if let (Some(o), Ok(mut rpc)) = (self.open.as_ref(), self.provider.connect(&self.settings.node)) {
                opts.register = matches!(z0_wallet::auto_register(&o.wallet, rpc.as_mut(), &req), Ok(Some(_)));
            }
        }
        if self.queue_covers(req.amount.saturating_add(req.fee)) {
            self.confirm(pass)?;
            return self.queue_send(&req, &opts, amount, fee, out);
        }
        let inputs = crate::model::SEND_INPUTS.min(self.settings.prover.max_inputs()).max(1);
        if let Some(need) = self.merge_need(&req, inputs)? {
            let connector = self.provider.connector(&self.settings.node)?;
            return self.start_merges(req, need, inputs, opts, connector, pass, out);
        }
        let keys = self.confirm(pass)?;
        self.prepare_and_prove_with(&req, inputs, &opts, keys, out)
    }

    /// What `inputs` notes must cover for `req` (its fee floor included) when small notes have to
    /// be merged first, or `None` when they already cover it.
    fn merge_need(&mut self, req: &SendRequest, inputs: usize) -> Result<Option<u64>, WalletError> {
        if inputs < 2 {
            return Ok(None);
        }
        let info = node_info(self.provider.connect(&self.settings.node)?.as_mut())?;
        let o = self.open.as_ref().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let floor = z0_wallet::fee_floor(&o.wallet, &info, inputs)?;
        let need = req.amount.saturating_add(req.fee).saturating_add(floor);
        let merge = plan_for_payment(o.wallet.scan(), need, inputs, self.merge_inputs()).is_ok_and(|p| !p.groups.is_empty());
        Ok(merge.then_some(need))
    }

    /// Notes per merge: 8 on main and test when the prover has the memory, else 4 (dev pins 4).
    fn merge_inputs(&self) -> usize {
        let cap = if self.network == "z0-dev" { EXACT_MERGE_INPUTS } else { MAIN_MERGE_INPUTS };
        cap.min(self.settings.prover.max_inputs()).max(2)
    }

    /// Check the passphrase of an action the user started: against the keys held since
    /// sign-in, else by unsealing the wallet file. Returns the keys.
    fn confirm(&self, pass: Secret) -> Result<Arc<z0_wallet::WalletKeys>, WalletError> {
        let o = self.open.as_ref().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let held = self.held.clone();
        self.lock.run(pass, |p| unlock_with(held.as_ref(), &o.wallet, p))
    }

    /// Whether a payment of `total` (amount + fee) has to wait for a confirming note: nothing
    /// spendable covers it and a confirming note or change will (keys held, so it can run).
    fn queue_covers(&self, total: u64) -> bool {
        let (Some(o), Some(_)) = (self.open.as_ref(), self.held.as_ref()) else { return false };
        let need = total.saturating_add(crate::model::QUEUE_MARGIN);
        let v = WalletView::new(&o.wallet, &o.path);
        // Behind payments already queued, a new one waits its turn even if a note covers it.
        (v.largest_spendable < need || v.queued_sends > 0) && v.queue_largest >= need
    }

    /// Keep a confirmed payment until a note covers it ([`Self::run_queued`]). The recipient is
    /// stored as `req` resolved it: what the user confirmed is what gets paid.
    fn queue_send(&mut self, req: &SendRequest, opts: &SendOptions, amount: &str, fee: &str, out: &mut Vec<Event>) -> Result<(), WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        o.wallet.scan_mut().queued_sends.push(z0_wallet::scan::QueuedSend {
            to: hex::encode(&req.recipient),
            tag: hex::encode(opts.tag),
            label: req.label.clone(),
            amount: amount.into(),
            fee: fee.into(),
            created_unix: unix_now(),
        });
        o.wallet.save(&o.path)?;
        let at = WalletView::new(&o.wallet, &o.path).queue_at;
        out.push(Event::Send(SendStatus::Queued { at }));
        Ok(())
    }

    /// The payment a queued entry stands for, to exactly the recipient stored with it.
    fn queued_request(&mut self, q: &z0_wallet::scan::QueuedSend) -> Result<(SendRequest, SendOptions), WalletError> {
        self.ready_to_send()?;
        let o = self.open.as_ref().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let lost = || WalletError::Format("its recipient was not kept with it, send it again".into());
        if q.to.is_empty() {
            return Err(lost());
        }
        let cap = z0_wallet::address_book::check_capability(&q.to, o.wallet.chain_id()).map_err(|_| lost())?;
        let recipient = hex::decode(cap).map_err(|_| lost())?;
        let tag: [u8; 4] = match q.tag.as_str() {
            "" => [0; 4],
            t => hex::decode(t).ok().and_then(|v| v.try_into().ok()).ok_or_else(lost)?,
        };
        let (amount, fee) = parse_amounts(&q.amount, &q.fee)?;
        Ok((SendRequest { recipient, label: q.label.clone(), amount, fee }, SendOptions { tag, register: false, others: vec![] }))
    }

    /// Send the first queued payment once the wallet can pay it (the user confirmed it with
    /// the passphrase when it was queued; the keys are held since sign-in). One that nothing
    /// will cover any more is dropped.
    fn run_queued(&mut self, out: &mut Vec<Event>) {
        if self.is_proving() || self.queue_held {
            return;
        }
        let (Some(o), Some(held)) = (self.open.as_ref(), self.held.clone()) else { return };
        let Some(q) = o.wallet.scan().queued_sends.first().cloned() else { return };
        let req = self.queued_request(&q);
        let o = self.open.as_mut().expect("checked");
        let b = o.wallet.balance();
        let failed = match &req {
            Err(e) => Some(e.to_string()),
            Ok((r, _)) => {
                let need = r.amount.saturating_add(r.fee);
                if b.spendable < need && b.spendable.saturating_add(b.confirming) >= need {
                    return;
                }
                (b.spendable < need).then(|| "the confirming notes no longer cover this payment".to_string())
            }
        };
        o.wallet.scan_mut().queued_sends.remove(0);
        let _ = o.wallet.save(&o.path);
        if let Some(e) = failed {
            out.push(Event::Send(SendStatus::Failed(format!("queued payment not sent: {e}"))));
            return;
        }
        let Ok((req, opts)) = req else { return };
        let inputs = crate::model::SEND_INPUTS.min(self.settings.prover.max_inputs()).max(1);
        if let Err(e) = self.prepare_and_prove_with(&req, inputs, &opts, held.keys, out) {
            out.push(Event::Send(SendStatus::Failed(e.to_string())));
        }
    }

    /// Make way for what the user asked for (a payment, a stake): the registration the sign-in
    /// started is stopped (or submitted, if its proof is done). A payment registers the address
    /// instead; otherwise a later payment does.
    fn yield_registration(&mut self, keep_prep: bool, out: &mut Vec<Event>) {
        self.poll_job(out);
        let Some(job) = self.job.take_if(|j| j.automatic && !(keep_prep && j.prep)) else { return };
        job.cancel.store(true, Ordering::Relaxed);
        let _ = job.thread.join();
    }

    /// Register the short address: a zero payment to this wallet that burns the registry fee.
    fn start_registration(&mut self, pass: Secret, out: &mut Vec<Event>) -> Result<(), WalletError> {
        let o = self.open.as_ref().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        // One burn only: a registration that is not mined yet must not be followed by another.
        if o.wallet.scan().registration_pending() {
            return Err(WalletError::Format("the short address is already being created".into()));
        }
        let own = o.wallet.address();
        let (mut req, _) = self.send_request(&own, "0", "0")?;
        req.fee = REGISTRATION_FEE;
        let keys = self.confirm(pass)?;
        self.prepare_and_prove_with(&req, 1, &SendOptions { tag: [0; 4], register: true, others: vec![] }, keys, out)
    }

    /// Report this wallet's short address as the node's registry has it (`rpc` `None`: no node
    /// could be reached). Without a usable answer the state is "status unavailable", never
    /// "not created", except that an address already seen final stays final.
    fn refresh_registration(&mut self, rpc: Option<&mut dyn z0_wallet::NodeRpc>, out: &mut Vec<Event>) {
        let Some(o) = self.open.as_ref() else { return };
        let Some(short) = o.wallet.short_address(0) else { return };
        let view = match rpc.map(|rpc| registration_view(&o.wallet, rpc, &short)) {
            Some(Ok(v)) => v,
            _ if self.reg_ready.as_deref() == Some(short.as_str()) => return,
            _ => RegistrationView { supported: true, short, state: RegState::Unavailable, ..RegistrationView::default() },
        };
        self.reg_ready = (view.state == RegState::Ready).then(|| view.short.clone());
        out.push(Event::Registration(view));
    }

    /// Nothing is being proved and the prover is usable.
    fn ready_to_send(&mut self) -> Result<(), WalletError> {
        if self.is_proving() {
            return Err(WalletError::Format("a payment is already being proved".into()));
        }
        if self.prove_override.is_none() {
            self.settings.prover.check()?;
            self.follow_fork();
            // The fast prover's keys must be the ones the node pins (before any witness is built).
            if self.settings.prover.pa2.is_some() {
                let mut rpc = self.provider.connect(&self.settings.node)?;
                check_suite(&self.settings.prover, rpc.as_mut())?;
            }
        }
        Ok(())
    }

    /// The payment request to `recipient` (contact label or identity), checked against nothing
    /// running yet and a usable prover.
    fn send_request(&mut self, recipient: &str, amount: &str, fee: &str) -> Result<(SendRequest, SendOptions), WalletError> {
        self.ready_to_send()?;
        let (amount, fee) = parse_amounts(amount, fee)?;
        // A short address is resolved by the node's registry (and checked against its handle).
        if z0_wallet::address::short::is_short_address(recipient.trim()) {
            let mut rpc = self.provider.connect(&self.settings.node)?;
            let o = self.open.as_ref().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
            let (to, label, tag) = resolve_address(rpc.as_mut(), &o.book, o.wallet.chain_id(), recipient)?;
            return Ok((SendRequest { recipient: to, label, amount, fee }, SendOptions { tag, register: false, others: vec![] }));
        }
        let o = self.open.as_ref().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let (to, label) = resolve_recipient(&o.book, o.wallet.chain_id(), recipient)?;
        Ok((SendRequest { recipient: to, label, amount, fee }, SendOptions::default()))
    }

    /// Build the payment from up to `max_inputs` notes (keys unlocked for this only) and start
    /// the prover thread.
    fn prepare_and_prove(&mut self, req: &SendRequest, max_inputs: usize, keys: Arc<z0_wallet::WalletKeys>, out: &mut Vec<Event>) -> Result<(), WalletError> {
        self.prepare_and_prove_with(req, max_inputs, &SendOptions::default(), keys, out)
    }

    /// [`Self::prepare_and_prove`] with send options (a subaddress tag, a registration).
    fn prepare_and_prove_with(&mut self, req: &SendRequest, max_inputs: usize, opts: &SendOptions, keys: Arc<z0_wallet::WalletKeys>, out: &mut Vec<Event>) -> Result<(), WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        out.push(Event::Send(SendStatus::Preparing));
        let mut rpc = self.provider.connect(&self.settings.node)?;
        let wallet = &mut o.wallet;
        bind_owner(wallet, rpc.as_mut(), self.settings.prover.pa2.as_ref().map(|c| c.exe.as_path()));
        let prepared = (|| {
            sync(wallet, rpc.as_mut())?;
            receive(wallet, &keys, rpc.as_mut())?;
            prepare_send_with(wallet, &keys, rpc.as_mut(), req, max_inputs.max(MAX_INPUTS), opts)
        })();
        // Saved after a failed attempt too: the set asked of a public node is kept.
        let _ = o.wallet.save(&o.path);
        let prepared = prepared?;
        out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
        self.start_prove(prepared, out)
    }

    /// The prover for one payment: the override, or the configured external prover.
    fn prove_fn(&self) -> ProveOverride {
        match &self.prove_override {
            Some(p) => p.clone(),
            None => {
                let cfg = self.settings.prover.clone();
                Arc::new(move |p: &PreparedSend, cancel: &AtomicBool| prove(&cfg, &p.prover_input, &mut |_| {}, cancel))
            }
        }
    }

    /// Prove with the suite the node accepts now: after a payment suite fork that is the new one.
    fn follow_fork(&mut self) {
        if self.settings.fork_pa2.is_none() || self.prove_override.is_some() {
            return;
        }
        if let Ok(mut rpc) = self.provider.connect(&self.settings.node) {
            let _ = z0_wallet::follow_node(&mut self.settings.prover, &mut self.settings.fork_pa2, rpc.as_mut());
        }
    }

    /// Start the prover thread for a prepared payment.
    fn start_prove(&mut self, mut prepared: PreparedSend, out: &mut Vec<Event>) -> Result<(), WalletError> {
        self.follow_fork();
        let input = std::mem::replace(&mut prepared.prover_input, Zeroizing::new(Vec::new()));
        let (cancel, progress) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(None)));
        let (c, pr, cfg) = (cancel.clone(), progress.clone(), self.settings.prover.clone());
        let thread = match self.prove_override.clone() {
            Some(over) => {
                // the override sees the statement and context too (a test double binds both)
                let job = proving_copy(&prepared, input);
                std::thread::Builder::new().name("z0-wallet-prover".into()).spawn(move || over(&job, &c))
            }
            None => std::thread::Builder::new()
                .name("z0-wallet-prover".into())
                .spawn(move || prove(&cfg, &input, &mut |p| *pr.lock().unwrap() = Some(p.clone()), &c)),
        }
        .map_err(WalletError::Io)?;
        self.job = Some(ProveJob { thread, cancel, progress, prepared, last_report: 0, automatic: false, prep: false });
        out.push(Event::Send(SendStatus::Proving { elapsed_secs: 0, percent: 0 }));
        Ok(())
    }

    /// Make a note of exactly `amount` atoms by paying this wallet. When more than
    /// [`EXACT_MAX_INPUTS`] notes (fewer when the prover's memory is smaller) would be needed,
    /// merge notes first on the merge thread.
    fn make_exact_note(&mut self, amount: u64, pass: Secret, out: &mut Vec<Event>) -> Result<(), WalletError> {
        let own = self.open.as_ref().map(|o| o.wallet.address()).ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let (req, _) = self.send_request(&own, &crate::format::amount(amount).replace(',', ""), "0")?;
        let info = node_info(self.provider.connect(&self.settings.node)?.as_mut())?;
        let o = self.open.as_ref().expect("checked");
        let inputs = EXACT_MAX_INPUTS.min(self.settings.prover.max_inputs());
        // The fee floor of the largest exact payment, so that the merges leave room for it.
        let floor = z0_wallet::fee_floor(&o.wallet, &info, inputs)?;
        let need = req.amount.saturating_add(req.fee).saturating_add(floor);
        let merge_first = plan_for_payment(o.wallet.scan(), need, inputs, self.merge_inputs()).is_ok_and(|p| !p.groups.is_empty());
        if !merge_first {
            let keys = self.confirm(pass)?;
            return self.prepare_and_prove(&req, inputs, keys, out);
        }
        let connector = self.provider.connector(&self.settings.node)?;
        self.start_merges(req, need, inputs, SendOptions::default(), connector, pass, out)
    }

    /// Hand the open wallet to the merge thread: rounds of merges until the payment fits in
    /// `inputs` notes, then the payment's witness. `need`: what those notes must cover, the
    /// payment's fee floor included.
    #[allow(clippy::too_many_arguments)]
    fn start_merges(&mut self, req: SendRequest, need: u64, inputs: usize, opts: SendOptions, connector: Connector, pass: Secret, out: &mut Vec<Event>) -> Result<(), WalletError> {
        let mut open = self.open.take().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let (lock, prove_one, poll) = (self.lock.clone(), self.prove_fn(), self.merge_poll.as_secs().max(1));
        let merge_inputs = self.merge_inputs();
        let held = self.held.clone();
        let (tx, notices) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        let cancelled = || WalletError::Format("cancelled".into());
        let spawned = std::thread::Builder::new().name("z0-wallet-merges".into()).spawn(move || {
            let r = (|| {
                let mut rpc = connector()?;
                let (wallet, path) = (&mut open.wallet, open.path.clone());
                lock.run(pass, |p| {
                    let keys = unlock_with(held.as_ref(), wallet, p)?;
                    consolidate_for_payment(
                        wallet,
                        &keys,
                        rpc.as_mut(),
                        need,
                        inputs,
                        merge_inputs,
                        0,
                        &ProverSlot::from_env(),
                        &mut |prepared| {
                            if c.load(Ordering::Relaxed) {
                                return Err(cancelled());
                            }
                            let out = prove_one(prepared, &c)?;
                            Ok((out.proof, out.proof_suite))
                        },
                        &mut |m| {
                            let _ = tx.send(m.to_string());
                        },
                        // called between polls too: the place to stop while waiting for finality
                        &mut |w| if c.load(Ordering::Relaxed) { Err(cancelled()) } else { w.save(&path) },
                        poll,
                        3 * 3600,
                    )?;
                    let _ = tx.send("The merged notes are final: building the payment.".into());
                    sync(wallet, rpc.as_mut())?;
                    receive(wallet, &keys, rpc.as_mut())?;
                    prepare_send_with(wallet, &keys, rpc.as_mut(), &req, inputs, &opts)
                })
            })();
            (open, r)
        });
        match spawned {
            Ok(thread) => {
                self.merging = Some(MergeJob { thread, cancel, notices, discard: false });
                out.push(Event::Send(SendStatus::Consolidating("Merging small notes first: several payment proofs, then the exact note.".into())));
                Ok(())
            }
            Err(e) => Err(WalletError::Io(e)),
        }
    }

    /// Report the merge thread's progress; when it is done, take the wallet back and prove the
    /// exact payment.
    fn poll_merges(&mut self, out: &mut Vec<Event>) {
        let Some(job) = &self.merging else { return };
        while let Ok(m) = job.notices.try_recv() {
            out.push(Event::Send(SendStatus::Consolidating(m)));
        }
        if !job.thread.is_finished() {
            return;
        }
        let job = self.merging.take().expect("job present");
        while let Ok(m) = job.notices.try_recv() {
            out.push(Event::Send(SendStatus::Consolidating(m)));
        }
        let cancelled = job.cancel.load(Ordering::Relaxed);
        let Ok((open, r)) = job.thread.join() else {
            // the wallet was on that thread: signed out
            out.push(Event::Wallet(None));
            out.push(Event::Send(SendStatus::Failed("the merge thread panicked. Sign in again".into())));
            return;
        };
        if job.discard {
            return;
        }
        out.push(Event::Wallet(Some(WalletView::new(&open.wallet, &open.path))));
        self.open = Some(open);
        match r {
            Ok(prepared) => {
                if let Err(e) = self.start_prove(prepared, out) {
                    out.push(Event::Send(SendStatus::Failed(e.to_string())));
                }
            }
            Err(_) if cancelled => out.push(Event::Send(SendStatus::Cancelled)),
            Err(e) => out.push(Event::Send(SendStatus::Failed(e.to_string()))),
        }
    }

    /// Report the prover's progress; when it finished, submit the payment.
    fn poll_job(&mut self, out: &mut Vec<Event>) {
        let Some(job) = &mut self.job else { return };
        if !job.thread.is_finished() {
            if job.prep {
                return;
            }
            if let Some(p) = job.progress.lock().unwrap().clone() {
                if p.elapsed.as_secs() != job.last_report {
                    job.last_report = p.elapsed.as_secs();
                    out.push(Event::Send(SendStatus::Proving { elapsed_secs: p.elapsed.as_secs(), percent: (p.estimate * 100.0) as u8 }));
                }
            }
            return;
        }
        let job = self.job.take().expect("job present");
        let cancelled = job.cancel.load(Ordering::Relaxed);
        let result = job.thread.join().unwrap_or_else(|_| Err(WalletError::Format("the prover thread panicked".into())));
        let status = match result {
            Err(_) if cancelled => SendStatus::Cancelled,
            Err(e) => SendStatus::Failed(e.to_string()),
            Ok(proof) => {
                if !job.prep {
                    out.push(Event::Send(SendStatus::Submitting));
                }
                match self.submit_proof(&job.prepared, &proof) {
                    Ok(o) => {
                        let (id, valid_until) = (o.submitted().id.clone(), o.submitted().valid_until_height);
                        match o.unconfirmed() {
                            None => SendStatus::Submitted { id, valid_until, prove_secs: proof.elapsed.as_secs() },
                            Some(_) => SendStatus::Unconfirmed { id, valid_until },
                        }
                    }
                    Err(e) => SendStatus::Failed(e.to_string()),
                }
            }
        };
        if let Some(o) = &self.open {
            out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
        }
        if job.prep {
            self.after_prep(out);
            return;
        }
        out.push(Event::Send(status));
        // A registration just sent shows as confirming at once.
        if job.prepared.registration {
            let mut conn = self.provider.connect(&self.settings.node);
            self.refresh_registration(conn.as_mut().ok().map(|rpc| rpc.as_mut() as &mut dyn z0_wallet::NodeRpc), out);
        }
    }

    /// A preparation was sent (or failed): a Stake that waited for it starts now (it makes any
    /// note still missing itself), else the next note is prepared.
    fn after_prep(&mut self, out: &mut Vec<Event>) {
        if let Some((bonds, keys)) = self.stake_after.take() {
            if let Err(e) = self.launch_stake(bonds, keys, out) {
                out.push(Event::StakeProgress(None));
                out.push(Event::Done { op: Op::Stake, result: Err(e.to_string()) });
            }
            return;
        }
        self.try_prepare(out);
    }

    /// Start the self-payment for the next missing bond note of the Stake page's amount, when
    /// the wallet can make it now: keys held, nothing else proving, its own node, staking open
    /// and one spendable note that covers the bond and the fee.
    fn try_prepare(&mut self, out: &mut Vec<Event>) {
        out.push(Event::StakePrep(self.prep_text()));
        let (Some(amount), Some(held)) = (self.prep, self.held.clone()) else { return };
        if self.open.as_ref().is_some_and(|o| !o.wallet.scan().queued_sends.is_empty()) {
            return;
        }
        if self.is_proving() || self.on_public_nodes() || (self.settings.prover.pa2.is_none() && self.prove_override.is_none()) {
            return;
        }
        if !self.stake_info.as_ref().is_some_and(|i| i.enabled && i.open_bonds) {
            return;
        }
        let (Some(o), Some(bonds)) = (self.open.as_ref(), prep_bonds(amount)) else { return };
        let fee = stake::DEFAULT_STAKE_FEE;
        let reserved: Vec<u64> = bonds.iter().filter_map(|b| b.checked_add(fee)).collect();
        let scan = o.wallet.scan();
        let missing = reserved.iter().enumerate().find(|(i, n)| stake::exact_supply(scan, **n) < reserved[..=*i].iter().filter(|x| x == n).count());
        let Some((_, &need)) = missing else { return };
        let Ok(mut rpc) = self.provider.connect(&self.settings.node) else { return };
        if let Ok(Some(p)) = stake::prepare_bond_note(&o.wallet, &held.keys, rpc.as_mut(), need, 0, &reserved, 0) {
            if self.start_prove(p, &mut Vec::new()).is_ok() {
                if let Some(j) = self.job.as_mut() {
                    j.automatic = true;
                    j.prep = true;
                }
                out.push(Event::StakePrep(self.prep_text()));
            }
        }
    }

    /// The Stake page's line under the amount: when its bond notes are ready.
    fn prep_text(&self) -> String {
        let (Some(amount), Some(o), Some(_)) = (self.prep, self.open.as_ref(), self.held.as_ref()) else { return String::new() };
        let Some(bonds) = prep_bonds(amount) else { return String::new() };
        let scan = o.wallet.scan();
        let lag = scan.cursor().map_or(0, |c| c.height).saturating_sub(scan.spendable_height());
        match stake::bond_notes_ready_in(scan, &bonds, stake::DEFAULT_STAKE_FEE) {
            Some(0) => "Ready".into(),
            Some(blocks) => about_minutes(blocks * BLOCK_SECS),
            None if self.job.as_ref().is_some_and(|j| j.prep) => about_minutes(60 + (lag + 1) * BLOCK_SECS),
            None => String::new(),
        }
    }

    /// Submit and record the payment. A lost answer records it too, so its inputs stay locked.
    fn submit_proof(&mut self, prepared: &PreparedSend, proof: &ProofOutput) -> Result<SubmitOutcome, WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("the wallet was closed while proving".into()))?;
        let mut rpc = self.provider.connect(&self.settings.node)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let outcome = submit_and_record(&mut o.wallet, rpc.as_mut(), prepared, &proof.proof, proof.proof_suite, now)?;
        o.wallet.save(&o.path)?;
        Ok(outcome)
    }

    fn cancel_job(&mut self) {
        if let Some(job) = &self.job {
            job.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(m) = &self.merging {
            m.cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Stop proving, the staking daemon and the built-in node.
    pub fn shutdown(&mut self) {
        self.held = None;
        self.cancel_job();
        self.stop_daemon();
        self.provider.shutdown();
    }

    /// The built-in node as last checked.
    pub fn local_node(&self) -> &LocalNode {
        &self.local
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn is_signed_in(&self) -> bool {
        self.open.is_some()
    }

    /// True only while an action holds the passphrase (never between commands). The spending
    /// keys held for the session are [`Self::keys_held`].
    pub fn keys_unlocked(&self) -> bool {
        self.lock.is_unlocked()
    }

    /// Whether the spending keys from sign-in are held (signed in, until sign-out or the idle
    /// lock).
    pub fn keys_held(&self) -> bool {
        self.held.is_some()
    }

    /// Whether queued payments wait for a fresh confirmation.
    pub fn queue_held(&self) -> bool {
        self.queue_held
    }

    pub fn scheduler(&self) -> &SyncScheduler {
        &self.sched
    }

    /// First events: settings, and start checking the node.
    pub fn start(&mut self, now: Instant) -> Vec<Event> {
        self.sched.request_now(now);
        // The prover starts while the user signs in, not when the first payment needs it.
        self.warm_prover();
        vec![
            Event::Settings(self.settings.clone()),
            Event::Wallet(None),
            Event::Node(NodeStatus::Unknown),
            Event::Sync(SyncStatus::Idle),
            Event::Prover(self.prover_status()),
            Event::Local(self.local.clone()),
        ]
    }

    /// Check the configured payment prover: its files, and for the fast prover its build (GPU
    /// or CPU, refused if a GPU build does not wipe its memory) and its keys against the node.
    pub fn prover_status(&mut self) -> ProverStatus {
        self.follow_fork();
        let cfg = self.settings.prover.clone();
        if !cfg.is_configured() {
            return ProverStatus::not_set_up();
        }
        let Some(p) = &cfg.pa2 else {
            return match cfg.check() {
                Ok(()) => ProverStatus::openvm(),
                Err(e) => ProverStatus::problem("OpenVM prover", &e.to_string()),
            };
        };
        if let Err(e) = cfg.check() {
            return ProverStatus::problem("Fast prover", &e.to_string());
        }
        let info = match z0_wallet::prover::prover_info(p) {
            Ok(i) => i,
            Err(e) => return ProverStatus::problem("Fast prover", &e.to_string()),
        };
        let gpu = info.backend == "cuda";
        let keys = self.provider.connect(&self.settings.node).and_then(|mut rpc| check_suite(&cfg, rpc.as_mut()));
        match keys {
            Ok(()) => ProverStatus::fast(gpu, true, ""),
            // The node is down: the keys are compared again before each payment.
            Err(e @ WalletError::Node(_)) => ProverStatus::fast(gpu, false, &e.to_string()),
            Err(e) => ProverStatus::problem(if gpu { "Fast prover, graphics card" } else { "Fast prover, processor" }, &e.to_string()),
        }
    }

    fn persist(&self) -> Result<(), WalletError> {
        match &self.settings_path {
            Some(p) => self.settings.save(p),
            None => Ok(()),
        }
    }

    /// Make `wallet` the open wallet. Returns what was upgraded from the v1 format, if anything.
    fn open_wallet(&mut self, path: PathBuf, wallet: Wallet, now: Instant, out: &mut Vec<Event>) -> Result<Vec<String>, WalletError> {
        // The daemon attests for one wallet: another one signed in stops it.
        if self.daemon.as_ref().is_some_and(|d| d.wallet_path() != path.as_path()) {
            self.stop_daemon();
        }
        self.held = None;
        self.prep = None;
        let book = AddressBook::load_or_new(&path, &wallet)?;
        let notices: Vec<String> = wallet.migration_notice().into_iter().map(str::to_string).collect();
        out.push(Event::Wallet(Some(WalletView::new(&wallet, &path))));
        self.settings.wallet_path = Some(path.clone());
        // The wallet is open even if the settings file cannot be written.
        let _ = self.persist();
        self.query.clear();
        out.push(contacts_event(&book, ""));
        out.push(Event::Sync(SyncStatus::Idle));
        self.open = Some(Open { path, wallet, book, keys: None });
        self.sched.request_now(now);
        self.last_activity = Some(now);
        Ok(notices)
    }

    pub fn handle(&mut self, cmd: Command, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        self.last_activity = Some(now);
        match cmd {
            Command::Create { path, pass, backup } => {
                let r = self.create(path, pass, backup, now, &mut out);
                out.push(Event::Done { op: Op::Create, result: r.map_err(|e| e.to_string()) });
            }
            Command::Restore { path, backup, recovery_key, pass } => {
                let r = self.restore(path, &backup, &recovery_key, pass, now, &mut out);
                out.push(Event::Done { op: Op::Restore, result: r.map_err(|e| e.to_string()) });
            }
            Command::RestorePhrase { path, phrase, birthday, pass } => {
                let r = (|| {
                    refuse_existing(&path)?;
                    ensure_parent(&path)?;
                    let kdf = self.kdf;
                    let network = self.network.clone();
                    let form = self.new_wallet_form()?;
                    let (provider, node) = (&mut self.provider, &self.settings.node);
                    let pa2 = self.settings.prover.pa2.as_ref().map(|c| c.exe.clone());
                    let (wallet, bonds) = self.lock.run(pass, |p| {
                        let mut w = with_form(&form, |f| Wallet::restore_from_phrase_as(&network, phrase.as_str(), p, kdf, birthday, f))?;
                        // Bond keys derive from the phrase's keys: re-find bonds in the public
                        // registry (best effort; `recover-bonds` can run later).
                        let mut bonds = 0;
                        if let (Ok(mut rpc), Ok(keys)) = (provider.connect(node), w.unlock(p)) {
                            bind_owner(&mut w, rpc.as_mut(), pa2.as_deref());
                            bonds = stake::recover_bonds(&mut w, &keys, rpc.as_mut(), &path).unwrap_or(0);
                        }
                        w.save_new(&path)?;
                        Ok::<_, WalletError>((w, bonds))
                    })?;
                    self.open_wallet(path, wallet, now, &mut out)?;
                    let staked = if bonds > 0 { if bonds == 1 { " 1 bond recovered.".to_string() } else { format!(" {bonds} bonds recovered.") } } else { String::new() };
                    Ok::<_, WalletError>(format!("Wallet restored from its recovery phrase.{staked} Signing in again finds its payments."))
                })();
                out.push(Event::Done { op: Op::Restore, result: r.map_err(|e| e.to_string()) });
            }
            Command::ShowPhrase { pass } => {
                let r = match &self.open {
                    None => Err(WalletError::Format("no wallet is open".into())),
                    Some(o) => self.lock.run(pass, |p| o.wallet.recovery_phrase(p)),
                };
                match r {
                    Ok(Some(words)) => out.push(Event::Phrase { words: words.split(' ').map(str::to_string).collect(), quiz: false }),
                    Ok(None) => out.push(Event::Done { op: Op::Backup, result: Err("this wallet has no recovery phrase".into()) }),
                    Err(e) => out.push(Event::Done { op: Op::Backup, result: Err(e.to_string()) }),
                }
            }
            Command::SignIn { path, pass } => {
                let r = (|| {
                    // Decrypts the wallet file (a v1 file is upgraded here) and unseals the
                    // keys with one Argon2id run. Nothing touches the node here: the first
                    // sync after sign-in uses the keys to find new payments, then drops them.
                    let (wallet, held) = self.lock.run(pass, |p| Wallet::open_with_keys(&path, p).map(|(w, k)| {
                        let h = Held::new(&w, k, p);
                        (w, h)
                    }))?;
                    let auto = wallet.staking().auto_attest;
                    let notices = self.open_wallet(path, wallet, now, &mut out)?;
                    if let Some(o) = self.open.as_mut() {
                        o.keys = Some(held.keys.clone());
                    }
                    self.held = Some(held);
                    self.warm_prover();
                    let mut msg = if notices.is_empty() { "Signed in.".to_string() } else { format!("Signed in. {}.", notices.join(". ")) };
                    // Payments queued long ago wait until the user confirms them again.
                    let old = |q: &z0_wallet::scan::QueuedSend| q.created_unix.saturating_add(QUEUE_RECONFIRM_SECS) < unix_now();
                    self.queue_held = self.open.as_ref().is_some_and(|o| o.wallet.scan().queued_sends.iter().any(old));
                    if self.queue_held {
                        out.push(Event::QueueHeld(true));
                    }
                    // Auto-attest was on: the sign-in is the once-per-session unlock.
                    if auto && self.daemon.is_none() {
                        match self.start_daemon(now) {
                            Ok(_) => msg.push_str(" Auto attest resumed."),
                            Err(e) => msg.push_str(&format!(" Auto attest could not start: {e}.")),
                        }
                    }
                    Ok::<_, WalletError>(msg)
                })();
                out.push(Event::Done { op: Op::SignIn, result: r.map_err(|e| e.to_string()) });
            }
            Command::SignOut => self.sign_out(&mut out),
            Command::SyncNow => self.sched.request_now(now),
            Command::ExportBackup { pass, backup, recovery_key } => {
                let r = match &self.open {
                    None => Err(WalletError::Format("no wallet is open".into())),
                    Some(o) => self.lock.run(pass, |p| write_backup_files(&o.wallet, p, &backup, &recovery_key)).map(|()| {
                        format!("Backup written to {} and recovery key to {}. Store them offline, in different places.", backup.display(), recovery_key.display())
                    }),
                };
                out.push(Event::Done { op: Op::Backup, result: r.map_err(|e| e.to_string()) });
            }
            Command::SaveSettings { node, theme } => {
                self.settings.node = node;
                self.settings.theme = theme;
                let r = self.persist().map(|()| "Settings saved.".to_string());
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Node(NodeStatus::Unknown));
                self.sched.request_now(now);
                out.push(Event::Done { op: Op::Settings, result: r.map_err(|e| e.to_string()) });
            }
            Command::SetLanguage(code) => {
                self.settings.language = code;
                if let Err(e) = self.persist() {
                    out.push(Event::Done { op: Op::Settings, result: Err(e.to_string()) });
                }
                self.sched.request_now(now);
            }
            Command::SetAutoRegister(on) => {
                self.settings.auto_register = on;
                let r = self.persist().map(|()| "Settings saved.".to_string());
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Done { op: Op::Settings, result: r.map_err(|e| e.to_string()) });
            }
            Command::SetAutoLock(minutes) => {
                self.settings.auto_lock_minutes = minutes;
                self.idle_lock = self.settings.idle_lock();
                let r = self.persist().map(|()| "Settings saved.".to_string());
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Done { op: Op::Settings, result: r.map_err(|e| e.to_string()) });
            }
            Command::SetAcceptPeers(on) => {
                self.settings.node.accept_peers = on;
                let r = self.persist().map(|()| "Settings saved.".to_string());
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Done { op: Op::Settings, result: r.map_err(|e| e.to_string()) });
                self.sched.request_now(now);
            }
            Command::SetAutoUpdate(on) => {
                self.settings.auto_update = on;
                let r = self.persist().map(|()| "Settings saved.".to_string());
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Done { op: Op::Settings, result: r.map_err(|e| e.to_string()) });
            }
            Command::DismissPeersNotice => {
                self.settings.peers_notice = false;
                if let Err(e) = self.persist() {
                    out.push(Event::Done { op: Op::Settings, result: Err(e.to_string()) });
                }
                out.push(Event::Settings(self.settings.clone()));
            }
            Command::AddContact { label, capability } => {
                let r = self.edit_book(|book, chain| book.add(&label, &capability, chain).map(|_| "Contact added.".to_string()));
                self.after_book(r, &mut out);
            }
            Command::UpdateContact { index, label, capability } => {
                let r = self.edit_book(|book, _| book.update(index, &label, &capability).map(|()| "Contact saved.".to_string()));
                self.after_book(r, &mut out);
            }
            Command::DeleteContact { index } => {
                let r = self.edit_book(|book, _| book.remove(index).map(|c| format!("Deleted {}.", c.label)));
                self.after_book(r, &mut out);
            }
            Command::SearchContacts(q) => {
                self.query = q;
                if let Some(o) = &self.open {
                    out.push(contacts_event(&o.book, &self.query));
                }
            }
            Command::NewAddress { label, pass } => {
                let r = match self.open.as_mut() {
                    None => Err(WalletError::Format("no wallet is open".into())),
                    Some(o) => {
                        let (wallet, path) = (&mut o.wallet, &o.path);
                        let held = self.held.clone();
                        self.lock
                            .run(pass, |p| {
                                let keys = unlock_with(held.as_ref(), wallet, p)?;
                                wallet.new_address(Some(&keys), &label)
                            })
                            .and_then(|e| wallet.save(path).map(|()| e))
                            .map(|e| format!("New address #{} ready. Payments to it arrive in this wallet.", e.index))
                    }
                };
                if let Some(o) = &self.open {
                    out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
                }
                out.push(Event::Done { op: Op::Address, result: r.map_err(|e| e.to_string()) });
            }
            Command::Send { recipient, amount, fee, pass } => {
                if let Err(e) = self.start_send(&recipient, &amount, &fee, pass, &mut out) {
                    out.push(Event::Send(SendStatus::Failed(e.to_string())));
                }
            }
            Command::Register { pass } => {
                if let Err(e) = self.start_registration(pass, &mut out) {
                    out.push(Event::Send(SendStatus::Failed(e.to_string())));
                }
            }
            Command::CancelSend => {
                self.cancel_job();
                if let Some(o) = self.open.as_mut().filter(|o| !o.wallet.scan().queued_sends.is_empty()) {
                    o.wallet.scan_mut().queued_sends.clear();
                    let _ = o.wallet.save(&o.path);
                    out.push(Event::Send(SendStatus::Cancelled));
                }
                if std::mem::take(&mut self.queue_held) {
                    out.push(Event::QueueHeld(false));
                }
            }
            Command::ResumeQueue { pass } => {
                let r = self.confirm(pass).and_then(|_| {
                    let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
                    let now = unix_now();
                    for q in &mut o.wallet.scan_mut().queued_sends {
                        q.created_unix = now;
                    }
                    o.wallet.save(&o.path)?;
                    Ok(())
                });
                match r {
                    Ok(()) => {
                        self.queue_held = false;
                        out.push(Event::QueueHeld(false));
                        self.run_queued(&mut out);
                    }
                    Err(e) => out.push(Event::Send(SendStatus::Failed(e.to_string()))),
                }
            }
            Command::SaveProver(cfg) => {
                self.settings.prover = cfg;
                let r = self.persist().and_then(|()| self.settings.prover.check()).map(|()| "Prover saved. Send is available.".to_string());
                if r.is_ok() {
                    self.warm_prover();
                }
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Prover(self.prover_status()));
                out.push(Event::Done { op: Op::Prover, result: r.map_err(|e| e.to_string()) });
            }
            Command::Stake { amount, pass } => {
                if let Err(e) = self.start_stake(amount, pass, &mut out) {
                    out.extend(self.stake_event());
                    out.push(Event::Done { op: Op::Stake, result: Err(e.to_string()) });
                }
            }
            Command::CancelStake => {
                if let Some(j) = &self.stake_job {
                    j.cancel.store(true, Ordering::Relaxed);
                }
                if self.stake_after.take().is_some() {
                    out.push(Event::StakeProgress(None));
                    out.push(Event::Done { op: Op::Stake, result: Ok("Stake stopped.".into()) });
                }
            }
            Command::PrepareStake { amount } => {
                self.prep = amount;
                self.try_prepare(&mut out);
            }
            Command::Unstake { index, pass } => {
                self.yield_registration(false, &mut out);
                let r = self.unstake_action(index, pass);
                out.extend(self.stake_event());
                out.push(Event::Done { op: Op::Stake, result: r.map_err(|e| e.to_string()) });
            }
            Command::Withdraw { index, pass } => {
                self.yield_registration(false, &mut out);
                let r = self.withdraw_action(index, pass);
                out.extend(self.stake_event());
                if let Some(o) = &self.open {
                    out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
                }
                out.push(Event::Done { op: Op::Stake, result: r.map_err(|e| e.to_string()) });
            }
            Command::SetAutoAttest { on: true, pass } => {
                let r = (|| {
                    self.refuse_public_staking()?;
                    let pass = pass.ok_or_else(|| WalletError::Refused("type your passphrase in the field above, then turn on auto attest".into()))?;
                    let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
                    let (wallet, path) = (&mut o.wallet, &o.path);
                    // The explicit opt-in: check the passphrase, and (re)build the keystore of the
                    // hot staking keys from the spending keys if it is missing.
                    let held = self.held.clone();
                    self.lock.run(pass, |p| {
                        let keys = unlock_with(held.as_ref(), wallet, p)?;
                        if !stake::keystore_path(path).exists() && !wallet.staking().bonds.is_empty() {
                            stake::rebuild_keystore(wallet, &keys, path)?;
                        }
                        Ok::<_, WalletError>(())
                    })?;
                    self.start_daemon(now)
                })();
                out.extend(self.stake_event());
                out.push(Event::Done { op: Op::Stake, result: r.map_err(|e| e.to_string()) });
            }
            Command::SetAutoAttest { on: false, .. } => {
                self.stop_daemon();
                if let Some(o) = self.open.as_mut() {
                    o.wallet.staking_mut().auto_attest = false;
                    let _ = o.wallet.save(&o.path);
                }
                out.extend(self.stake_event());
                out.push(Event::Done { op: Op::Stake, result: Ok("Auto attest is off.".into()) });
            }
            Command::MakeExactNote { amount, pass } => {
                if let Err(e) = self.make_exact_note(amount, pass, &mut out) {
                    out.push(Event::Send(SendStatus::Failed(e.to_string())));
                }
            }
            Command::ProvePayment { commitment } => {
                let r = match &self.open {
                    None => Err(WalletError::Format("no wallet is open".into())),
                    Some(o) => payproof::prove_received(&o.wallet, &commitment),
                };
                out.push(Event::PaymentProof(r.map_err(|e| e.to_string())));
            }
            Command::MainnetAddress { pass } => {
                let exe = self.settings.prover.pa2.as_ref().map(|c| c.exe.clone());
                let r = match (&self.open, exe) {
                    (None, _) => Err(WalletError::Format("no wallet is open".into())),
                    (Some(_), None) => Err(WalletError::Format("The mainnet address needs the payment prover. Set it up in Settings first".into())),
                    (Some(o), Some(exe)) => {
                        let kind = z0_wallet::node::MAIN_PAYMENT_KIND;
                        self.lock.run(pass, |p| {
                            let keys = unlock_with(self.held.as_ref(), &o.wallet, p)?;
                            crate::model::mainnet_address(&o.wallet, &keys, &|pk: &[u8]| z0_wallet::prover::owner_binding(&exe, kind, pk))
                        })
                    }
                };
                out.push(Event::MainnetAddress(r.map_err(|e| e.to_string())));
            }
            Command::VerifyPayment { proof } => {
                let r = self.provider.connect(&self.settings.node).and_then(|mut rpc| payproof::verify(rpc.as_mut(), &proof, None));
                out.push(match r {
                    Ok(v) => Event::ProofCheck { ok: true, text: crate::model::verified_text(&v) },
                    Err(e) => Event::ProofCheck { ok: false, text: format!("Not a valid payment: {e}") },
                });
            }
            Command::CheckProver => out.push(Event::Prover(self.prover_status())),
            Command::ExportViewKey { full, path, pass } => {
                let r = match &self.open {
                    None => Err(WalletError::Format("no wallet is open".into())),
                    Some(o) => (|| {
                        refuse_existing(&path)?;
                        ensure_parent(&path)?;
                        let level = if full { ViewLevel::Full } else { ViewLevel::Incoming };
                        let key = self.lock.run(pass, |p| {
                            let keys = unlock_with(self.held.as_ref(), &o.wallet, p)?;
                            ViewKey::from_wallet(&o.wallet, &keys, level)
                        })?;
                        write_private(&path, &key.to_json())?;
                        Ok(format!(
                            "{} view key saved to {}. It shows your payment history to whoever holds it. It can never spend.",
                            if full { "Full" } else { "Incoming" },
                            path.display()
                        ))
                    })(),
                };
                out.push(Event::Done { op: Op::ViewKey, result: r.map_err(|e| e.to_string()) });
            }
            Command::Shutdown => self.shutdown(),
        }
        out
    }

    /// Apply an edit to the open address book and save it; on a failed save the in-memory
    /// book is restored so screen and disk agree.
    fn edit_book(&mut self, f: impl FnOnce(&mut AddressBook, [u8; 32]) -> Result<String, WalletError>) -> Result<String, WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let before = o.book.clone();
        let msg = f(&mut o.book, o.wallet.chain_id())?;
        if let Err(e) = o.book.save(&o.path, &o.wallet) {
            o.book = before;
            return Err(e);
        }
        Ok(msg)
    }

    fn after_book(&self, r: Result<String, WalletError>, out: &mut Vec<Event>) {
        if let Some(o) = &self.open {
            out.push(contacts_event(&o.book, &self.query));
        }
        out.push(Event::Done { op: Op::Contact, result: r.map_err(|e| e.to_string()) });
    }

    /// The address format a new wallet on this network needs: the note version, and on a note
    /// version 3 chain whose payment suite proves the d2 owner binding, the payment prover that
    /// computes it. The node says which; without one, main and test take the form their rules
    /// fix (crate::network) and a dev network gets version 2 addresses.
    fn new_wallet_form(&mut self) -> Result<NewWalletForm, WalletError> {
        let mut rpc = self.provider.connect(&self.settings.node).ok();
        let (note_version, kind) = z0_wallet::node::new_wallet_form(&self.network, rpc.as_deref_mut().map(|r| r as &mut dyn z0_wallet::NodeRpc))?;
        let d2 = match kind {
            None => None,
            Some(kind) => {
                let exe = self.settings.prover.pa2.as_ref().map(|c| c.exe.clone()).ok_or_else(|| {
                    WalletError::Format("This network needs the payment prover to make a wallet, and none was found next to the wallet. Reinstall the wallet to restore it".into())
                })?;
                Some((exe, kind))
            }
        };
        Ok((note_version, d2))
    }

    fn create(&mut self, path: PathBuf, pass: Secret, backup: Option<(PathBuf, PathBuf)>, now: Instant, out: &mut Vec<Event>) -> Result<String, WalletError> {
        refuse_existing(&path)?;
        if let Some((b, k)) = &backup {
            refuse_existing(b)?;
            refuse_existing(k)?;
        }
        ensure_parent(&path)?;
        let network = self.network.clone();
        let kdf = self.kdf;
        let form = self.new_wallet_form()?;
        let (wallet, backup_result, phrase) = self.lock.run(pass, |p| {
            let (w, phrase) = with_form(&form, |f| Wallet::create_with_phrase_as(&network, p, kdf, f))?;
            w.save_new(&path)?;
            let b = backup.as_ref().map(|(b, k)| write_backup_files(&w, p, b, k).map(|()| (b.clone(), k.clone())));
            Ok::<_, WalletError>((w, b, phrase))
        })?;
        self.open_wallet(path, wallet, now, out)?;
        // "Write down your 24 words", with a short quiz (shown once; Settings shows it again).
        out.push(Event::Phrase { words: phrase.split(' ').map(str::to_string).collect(), quiz: true });
        Ok(match backup_result {
            None => "Wallet created. Export a backup from Settings and store it offline.".into(),
            Some(Ok((b, k))) => format!("Wallet created. Backup written to {} and recovery key to {}. Store them offline, in different places.", b.display(), k.display()),
            Some(Err(e)) => format!("Wallet created, but the backup was not written ({e}). Export one from Settings."),
        })
    }

    fn restore(&mut self, path: PathBuf, backup: &Path, recovery_key: &Path, pass: Secret, now: Instant, out: &mut Vec<Event>) -> Result<String, WalletError> {
        refuse_existing(&path)?;
        let file = BackupFile::from_json(&std::fs::read(backup)?)?;
        let key = read_recovery_key(recovery_key)?;
        ensure_parent(&path)?;
        let kdf = self.kdf;
        let (provider, node) = (&mut self.provider, &self.settings.node);
        let pa2 = self.settings.prover.pa2.as_ref().map(|c| c.exe.clone());
        let (wallet, bonds) = self.lock.run(pass, |p| {
            let mut w = Wallet::restore(&file, key, p, kdf)?;
            // Bonds are derived from the restored keys: find them in the public registry
            // (best effort: the node may be offline; `recover-bonds` can run later).
            let mut bonds = 0;
            if let Ok(mut rpc) = provider.connect(node) {
                bind_owner(&mut w, rpc.as_mut(), pa2.as_deref());
                if let Ok(keys) = w.unlock(p) {
                    if let Ok(n) = stake::recover_bonds(&mut w, &keys, rpc.as_mut(), &path) {
                        bonds = n;
                    }
                }
            }
            w.save_new(&path)?;
            Ok::<_, WalletError>((w, bonds))
        })?;
        self.open_wallet(path, wallet, now, out)?;
        Ok(if bonds > 0 {
            if bonds == 1 {
                "Wallet restored with 1 bond. Syncing to find its notes and claims".to_string()
            } else {
                format!("Wallet restored with {bonds} bonds. Syncing to find its notes and claims")
            }
        } else {
            "Wallet restored. Syncing to find its notes".into()
        })
    }

    /// Run whatever is due: a sync when a wallet is open, otherwise a node status check.
    pub fn tick(&mut self, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        self.poll_job(&mut out);
        self.poll_merges(&mut out);
        self.poll_stake(&mut out);
        self.auto_lock(now, &mut out);
        self.step_daemon(now, &mut out);
        if !self.sched.is_due(now) {
            return out;
        }
        self.sched.started();
        let local = self.provider.local(&self.settings.node);
        if local != self.local {
            self.local = local;
            out.push(Event::Local(self.local.clone()));
        }
        // While the built-in node starts or syncs, a public node that cannot answer is no error.
        let quiet = self.settings.node.mode() == NodeMode::Builtin && !self.local.ready;
        let register = if self.open.as_ref().is_some_and(|o| o.keys.is_some()) { self.register_at_sign_in() } else { None };
        let pa2 = self.settings.prover.pa2.as_ref().map(|c| c.exe.clone());
        let held = self.held.as_ref().map(|h| h.keys.clone());
        let mut registration = None;
        let fork = self.settings.fork_pa2.clone();
        let mut new_chain = false;
        let ok = match self.open.as_mut() {
            None => {
                let r = self.provider.connect(&self.settings.node).and_then(|mut rpc| Ok((node_info(rpc.as_mut())?, peerless(rpc.as_mut()))));
                match r {
                    Ok((_, Some(text))) => {
                        out.push(Event::Node(NodeStatus::Problem(text)));
                        true
                    }
                    Ok((info, None)) => {
                        out.push(Event::Node(NodeStatus::Online { network: info.network, height: info.height }));
                        true
                    }
                    Err(_) if quiet => {
                        out.push(Event::Node(NodeStatus::Unknown));
                        false
                    }
                    Err(e) => {
                        crate::log::line(&format!("node check failed: {e}"));
                        out.push(Event::Node(NodeStatus::from_error(&e)));
                        false
                    }
                }
            }
            Some(o) => {
                out.push(Event::Sync(SyncStatus::Syncing));
                // One try with the sign-in keys, like the sign-in itself did before.
                let keys = o.keys.take();
                let mut conn = self.provider.connect(&self.settings.node);
                let r = match conn.as_mut() {
                    Ok(rpc) => sync(&mut o.wallet, rpc.as_mut()),
                    Err(e) => Err(std::mem::replace(e, WalletError::Format(String::new()))),
                };
                match r {
                    Ok(rep) => {
                        new_chain = rep.new_chain;
                        let mut changed = rep.scanned_blocks > 0 || rep.rewound_blocks > 0 || rep.new_chain;
                        if let (Some(keys), Ok(rpc)) = (&keys, conn.as_mut()) {
                            let (w, path, rpc) = (&mut o.wallet, &o.path, rpc.as_mut());
                            bind_owner(w, rpc, pa2.as_deref());
                            let _ = receive(w, keys, rpc);
                            top_up_claims(w, rpc, |w, e| stake::top_up_open_bonds(w, keys, path, e));
                            if let Some(prover) = &register {
                                registration = registration_with_funds(w, keys, rpc, prover.as_ref(), &fork);
                            }
                            changed = true;
                        } else if let (Some(keys), Ok(rpc)) = (&held, conn.as_mut()) {
                            // Signed in: payments and change show up at each sync.
                            if receive(&mut o.wallet, keys, rpc.as_mut()).is_ok_and(|r| r.new_notes > 0 || r.spent_found > 0 || r.nullifiers_learned > 0) {
                                changed = true;
                            }
                        }
                        let saved = if changed { o.wallet.save(&o.path) } else { Ok(()) };
                        match conn.as_mut().ok().and_then(|rpc| peerless(rpc.as_mut())) {
                            Some(text) => out.push(Event::Node(NodeStatus::Problem(text))),
                            None => out.push(Event::Node(NodeStatus::Online { network: o.wallet.network().into(), height: rep.tip_height })),
                        }
                        out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
                        match saved {
                            Ok(()) => out.push(Event::Sync(SyncStatus::Synced { tip: rep.tip_height, new_notes: rep.new_notes, rewound: rep.rewound_blocks })),
                            Err(e) => out.push(Event::Sync(SyncStatus::Failed(format!("could not save the wallet file: {e}")))),
                        }
                        if let Ok(rpc) = conn.as_mut() {
                            self.refresh_staking(rpc.as_mut(), &mut out);
                            self.refresh_registration(Some(rpc.as_mut()), &mut out);
                        }
                        true
                    }
                    Err(_) if quiet => {
                        out.push(Event::Node(NodeStatus::Unknown));
                        out.push(Event::Sync(SyncStatus::Idle));
                        self.refresh_registration(None, &mut out);
                        false
                    }
                    Err(e) => {
                        crate::log::line(&format!("sync failed: {e}"));
                        let status = NodeStatus::from_error(&e);
                        let msg = match &status {
                            NodeStatus::Offline(_) => "node offline".to_string(),
                            NodeStatus::Problem(m) => m.clone(),
                            _ => e.to_string(),
                        };
                        out.push(Event::Node(status));
                        out.push(Event::Sync(SyncStatus::Failed(msg)));
                        self.refresh_registration(None, &mut out);
                        false
                    }
                }
            }
        };
        if new_chain {
            // The staking journals belong to the earlier chain too.
            self.stop_daemon();
            if let Some(o) = &self.open {
                let _ = stake::set_aside_chain_files(&o.path);
            }
        }
        if let Some(prepared) = registration {
            if self.start_prove(prepared, &mut out).is_ok() {
                if let Some(job) = self.job.as_mut() {
                    job.automatic = true;
                }
            }
        }
        self.sched.finished(Instant::now().max(now), ok);
        if ok {
            self.run_queued(&mut out);
        }
        if ok && self.prep.is_some() {
            self.try_prepare(&mut out);
        }
        out
    }

    /// How long the worker thread may wait for a command before calling [`tick`](Self::tick).
    pub fn wait(&self, now: Instant) -> Duration {
        let mut wait = self.sched.wait(now).unwrap_or(Duration::from_secs(3600));
        if let (Some(idle), Some(last), Some(_)) = (self.idle_lock, self.last_activity, &self.open) {
            wait = wait.min((last + idle).saturating_duration_since(now));
        }
        if let Some(due) = self.daemon_due {
            wait = wait.min(due.saturating_duration_since(now));
        }
        // While proving, wake up every second for progress and the result.
        if self.is_proving() { wait.min(Duration::from_secs(1)) } else { wait }
    }
}

/// Handle to the worker thread.
pub struct Worker {
    tx: Sender<Command>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub fn send(&self, cmd: Command) {
        // If the worker is gone the app is closing; nothing to do.
        let _ = self.tx.send(cmd);
    }

    /// Ask the worker to stop and wait up to `timeout` (a sync in progress may hold it; the
    /// wallet file is written atomically, so exiting during one is safe).
    pub fn shutdown(mut self, timeout: Duration) {
        let _ = self.tx.send(Command::Shutdown);
        if let Some(t) = self.thread.take() {
            let deadline = Instant::now() + timeout;
            while !t.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if t.is_finished() {
                let _ = t.join();
            }
        }
    }
}

/// Start the worker thread. `emit` receives each event on the worker thread (the GUI forwards
/// them to the UI thread).
pub fn spawn(mut core: Core, mut emit: impl FnMut(Event) + Send + 'static) -> Worker {
    let (tx, rx) = mpsc::channel::<Command>();
    let thread = std::thread::Builder::new()
        .name("z0-wallet-worker".into())
        .spawn(move || {
            for e in core.start(Instant::now()) {
                emit(e);
            }
            loop {
                match rx.recv_timeout(core.wait(Instant::now())) {
                    Ok(Command::Shutdown) | Err(RecvTimeoutError::Disconnected) => {
                        core.shutdown();
                        break;
                    }
                    Ok(cmd) => {
                        for e in core.handle(cmd, Instant::now()) {
                            emit(e);
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                }
                for e in core.tick(Instant::now()) {
                    emit(e);
                }
            }
        })
        .expect("spawn worker thread");
    Worker { tx, thread: Some(thread) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use z0_wallet::NodeRpc;

    /// A node provider that is always offline, like a z0d that is not running.
    struct Offline;
    impl NodeProvider for Offline {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, cfg: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            Err(WalletError::Node(format!("cannot reach {}: Connection Failed", cfg.url)))
        }
        fn describe(&self) -> &'static str {
            "offline"
        }
    }

    /// Counts how often the node was stopped.
    struct Stops(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl NodeProvider for Stops {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, cfg: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            Offline.connect(cfg)
        }
        fn shutdown(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn describe(&self) -> &'static str {
            "stops"
        }
    }

    #[test]
    fn hidden_window_keeps_the_node_and_quit_stops_it() {
        use std::sync::atomic::Ordering;
        let stops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let core = core(Box::new(Stops(stops.clone()))).with_idle_lock(None);
        let events = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let e = events.clone();
        let w = spawn(core, move |_| *e.lock().unwrap() += 1);
        // Closing the window sends the worker nothing: it keeps ticking and the node runs on.
        w.send(Command::SyncNow);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(stops.load(Ordering::SeqCst), 0);
        assert!(*events.lock().unwrap() > 0, "the worker still reports while hidden");
        // Quit from the tray.
        w.shutdown(Duration::from_secs(5));
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    /// An empty dev network: only genesis.
    struct Genesis;
    struct GenesisRpc;
    impl NodeRpc for GenesisRpc {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            let chain = hex::encode(z0_wallet::chain_id_for_network("z0-dev"));
            match method {
                "getinfo" => Ok(serde_json::json!({"network": "z0-dev", "chain_id": chain, "protocol_version": 1, "height": 0})),
                "getblocks" if params["from"] == 0 => Ok(serde_json::json!({"tip_height": 0, "tip": "11".repeat(64), "blocks": [{
                    "height": 0, "id": "11".repeat(64), "parent": "00".repeat(64), "family": null, "time": 0,
                    "reward_outputs": [], "reward_openings": [], "payments": []}]})),
                "getblocks" => Ok(serde_json::json!({"tip_height": 0, "tip": "11".repeat(64), "blocks": []})),
                _ => Err(WalletError::Node("unknown method".into())),
            }
        }
    }
    impl NodeProvider for Genesis {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, _: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            Ok(Box::new(GenesisRpc))
        }
        fn describe(&self) -> &'static str {
            "genesis"
        }
    }

    /// A dev node at genesis that accepts stake transactions (nothing staked yet), with
    /// open-ended bonds or fixed-term ones.
    struct StakeGenesis {
        open: bool,
    }
    struct StakeGenesisRpc {
        open: bool,
    }
    impl NodeRpc for StakeGenesisRpc {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            match method {
                "getstakinginfo" => Ok(serde_json::json!({
                    "enabled": true, "height": 0, "attestation_window": {"epoch": 0, "first_height": 60, "last_height": 1439},
                    "eligible_weight": 0, "next_epoch_eligible_weight": 0, "attestation_context": null, "open_epochs": [],
                    "open_bonds": self.open})),
                "getinfo" => {
                    let mut v = GenesisRpc.call(method, params)?;
                    v["genesis_time"] = serde_json::json!(u64::MAX / 2);
                    Ok(v)
                }
                _ => GenesisRpc.call(method, params),
            }
        }
    }
    impl NodeProvider for StakeGenesis {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, _: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            Ok(Box::new(StakeGenesisRpc { open: self.open }))
        }
        fn describe(&self) -> &'static str {
            "stake genesis"
        }
    }

    #[test]
    fn auto_attest_survives_sign_out_and_stops_on_quit() {
        let d = dir("stake");
        let t0 = Instant::now();
        let pass = "correct horse battery";
        let path = d.join("w.json");
        let mut c = core(Box::new(StakeGenesis { open: true })).with_idle_lock(Some(Duration::from_secs(60))).with_daemon_poll(Duration::from_secs(5));
        c.start(t0);
        assert!(done(&c.handle(Command::Create { path: path.clone(), pass: Secret::new(pass), backup: None }, t0), Op::Create).is_ok());
        let ev = c.tick(t0);
        let view = ev.iter().find_map(|e| match e {
            Event::Stake(v) => Some(v.clone()),
            _ => None,
        });
        let view = view.expect("a sync refreshes the Stake view");
        assert!(view.dev_native && view.enabled && !view.auto_attest && view.bonds.is_empty());

        // Opting in needs the passphrase (explicit, once per session); a wrong one is refused.
        assert!(done(&c.handle(Command::SetAutoAttest { on: true, pass: None }, t0), Op::Stake).is_err());
        assert!(done(&c.handle(Command::SetAutoAttest { on: true, pass: Some(Secret::new("wrong passphrase")) }, t0), Op::Stake).is_err());
        assert!(!c.is_staking());
        let ev = c.handle(Command::SetAutoAttest { on: true, pass: Some(Secret::new(pass)) }, t0);
        assert!(done(&ev, Op::Stake).is_ok(), "{ev:?}");
        assert!(c.is_staking() && !c.keys_unlocked() && !c.keys_held(), "the daemon holds only K_s. The spending keys are dropped");
        assert!(ev.iter().any(|e| matches!(e, Event::Stake(v) if v.auto_attest)));
        assert!(z0_wallet::stake::journal_path(&path).exists(), "anti-double-sign journal created");

        // The idle auto-lock signs the wallet out but the daemon keeps stepping.
        let t1 = t0 + Duration::from_secs(61);
        c.tick(t1);
        assert!(!c.is_signed_in() && c.is_staking());
        c.tick(t1 + Duration::from_secs(6));
        assert!(c.daemon_status().text.starts_with("Auto attest on."), "{:?}", c.daemon_status());
        assert!(c.wait(t1 + Duration::from_secs(6)) <= Duration::from_secs(5), "wakes up for the daemon while locked");

        // Signing out by hand keeps it too (the wallet in the tray, bonds still attesting).
        let attesting = c.attesting();
        c.handle(Command::SignIn { path: path.clone(), pass: Secret::new(pass) }, t1);
        c.handle(Command::SignOut, t1);
        assert!(!c.is_signed_in() && c.is_staking() && attesting.load(Ordering::Relaxed));
        // Quit stops it; the opt-in is remembered and resumes at the next sign-in.
        c.shutdown();
        assert!(!attesting.load(Ordering::Relaxed));
        let mut c = core(Box::new(StakeGenesis { open: true })).with_daemon_poll(Duration::from_secs(5));
        c.start(t1);
        let ev = c.handle(Command::SignIn { path: path.clone(), pass: Secret::new(pass) }, t1);
        assert!(done(&ev, Op::SignIn).unwrap().contains("Auto attest resumed"));
        assert!(c.is_staking());
        let attesting = c.attesting();
        // Turning it off stops it and is remembered.
        c.handle(Command::SetAutoAttest { on: false, pass: None }, t1);
        assert!(!c.is_staking() && !attesting.load(Ordering::Relaxed));
        c.handle(Command::SignOut, t1);
        let ev = c.handle(Command::SignIn { path, pass: Secret::new(pass) }, t1);
        assert!(!done(&ev, Op::SignIn).unwrap().contains("Auto attest") && !c.is_staking());
        // A stake above the spendable balance, below the minimum, or a resume with nothing
        // queued is refused before any key is unlocked or anything is queued.
        let stake = |c: &mut Core, amount| done(&c.handle(Command::Stake { amount, pass: Secret::new(pass) }, t1), Op::Stake).unwrap_err();
        assert!(stake(&mut c, Some(1_000 * 100_000_000)).contains("only 0.00000000 Z0 is spendable"));
        assert!(stake(&mut c, Some(50 * 100_000_000)).contains("minimum stake"));
        assert!(stake(&mut c, None).contains("nothing is queued"));
        assert!(!c.is_proving() && c.is_signed_in());
    }

    #[test]
    fn stake_needs_a_node_with_open_stakes() {
        let d = dir("stake-fixed");
        let t0 = Instant::now();
        let pass = "correct horse battery";
        let mut c = core(Box::new(StakeGenesis { open: false }));
        c.start(t0);
        assert!(done(&c.handle(Command::Create { path: d.join("w.json"), pass: Secret::new(pass), backup: None }, t0), Op::Create).is_ok());
        let e = done(&c.handle(Command::Stake { amount: Some(100 * 100_000_000), pass: Secret::new(pass) }, t0), Op::Stake).unwrap_err();
        assert!(e.contains("does not accept open stakes"), "{e}");
    }

    #[test]
    fn stake_steps_for_the_page() {
        assert_eq!(stake_step("bond 2 of 3: preparing a note of exactly 100.00000000 (a payment to this wallet)"), "Bond 2 of 3, preparing its note");
        assert_eq!(stake_step("bond 1 of 1: 1,000.00000000"), "Bond 1 of 1, creating it");
        assert_eq!(stake_step("another proof holds the prover slot: waiting for it"), "Staking");
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z0-gui-worker-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn core(p: Box<dyn NodeProvider>) -> Core {
        // The fake nodes serve a dev network, as the user's own node.
        let mut s = Settings::default();
        s.node.builtin = false;
        Core::new(s, None, p, KdfParams::insecure_for_tests(), Duration::from_secs(30)).with_network("z0-dev")
    }

    /// A payment prover whose `binding` prints a fixed d2 binding (the real `pa2-prover` with
    /// Z0_TEST_PA2_PROVER).
    fn binding_prover(d: &Path) -> ProverConfig {
        let exe = match std::env::var_os("Z0_TEST_PA2_PROVER") {
            Some(p) => PathBuf::from(p),
            None => {
                let p = d.join("pa2-prover");
                let check = z0_wallet::recovery::keys_from_entropy(&[0; 32]).unwrap().authorization_key().public_key();
                let script = format!(
                    "#!/bin/sh\nif [ \"$5\" = \"{}\" ]; then echo '{{\"binding\":\"{}\"}}'; else echo '{{\"binding\":\"{}\"}}'; fi\n",
                    hex::encode(check),
                    z0_wallet::store::MAIN_CHECK_BINDING,
                    "5a".repeat(64)
                );
                std::fs::write(&p, script).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
                }
                p
            }
        };
        let keys = d.join("keys");
        ProverConfig::pa2(z0_wallet::Pa2Config { exe, suite: 2, kind: "pa2-d2-pqzk".into(), keys: keys.clone(), manifest_sha3_512: "ab".repeat(64), cache: keys })
    }

    #[cfg(unix)]
    #[test]
    fn main_wallet_without_a_node_takes_its_form_from_the_profile() {
        let d = dir("main-offline");
        let t0 = Instant::now();
        let pass = "a good passphrase";
        let main = |s: Settings| Core::new(s, None, Box::new(Offline), KdfParams::insecure_for_tests(), Duration::from_secs(30)).with_network("z0-main");

        // No prover: the d2 binding cannot be made, and the user is told what is missing.
        let mut c = main(Settings::default());
        let e = done(&c.handle(Command::Create { path: d.join("none.json"), pass: Secret::new(pass), backup: None }, t0), Op::Create).unwrap_err();
        assert!(e.contains("payment prover"), "{e}");

        // With the (bundled) prover: created on z0-main, nothing on the first screens is an error.
        let mut c = main(Settings { prover: binding_prover(&d), ..Settings::default() });
        let ev = c.start(t0);
        assert!(ev.contains(&Event::Node(NodeStatus::Unknown)));
        let ev = c.handle(Command::Create { path: d.join("w.json"), pass: Secret::new(pass), backup: None }, t0);
        assert!(done(&ev, Op::Create).is_ok(), "{ev:?}");
        let view = ev.iter().find_map(|e| if let Event::Wallet(Some(v)) = e { Some(v.clone()) } else { None }).unwrap();
        assert_eq!(view.network, "z0-main");
        assert!(view.address.starts_with("z01"), "{}", view.address);
        assert!(crate::qr::address_qr(&view.address).is_ok(), "Receive shows it as a QR code");
        let w = Wallet::open(&d.join("w.json"), pass.as_bytes()).unwrap();
        assert_eq!(w.address(), view.address);
        let cap = w.capability();
        assert!(cap.windows(35).any(|x| x == b"z0.relation.recipient-capability.v3"), "a note version 3 capability");
        if std::env::var_os("Z0_TEST_PA2_PROVER").is_none() {
            assert!(cap.windows(64).any(|x| x == [0x5a; 64]), "carries the d2 binding the prover made");
        }

        // The built-in node is still starting and the public nodes are down: quiet, not failed.
        let ev = c.tick(t0);
        assert!(ev.contains(&Event::Sync(SyncStatus::Idle)) && ev.contains(&Event::Node(NodeStatus::Unknown)), "{ev:?}");
        assert!(!ev.iter().any(|e| matches!(e, Event::Sync(SyncStatus::Failed(_)) | Event::Node(NodeStatus::Offline(_) | NodeStatus::Problem(_)))));
        let e = done(&c.handle(Command::Stake { amount: Some(100 * 100_000_000), pass: Secret::new(pass) }, t0), Op::Stake).unwrap_err();
        assert!(e.contains("when your node has synced"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    fn done(ev: &[Event], op: Op) -> Result<String, String> {
        ev.iter()
            .find_map(|e| match e {
                Event::Done { op: o, result } if *o == op => Some(result.clone()),
                _ => None,
            })
            .expect("a Done event")
    }

    #[test]
    fn node_offline_is_reported_not_fatal() {
        let t0 = Instant::now();
        let mut c = core(Box::new(Offline));
        let ev = c.start(t0);
        assert!(ev.contains(&Event::Wallet(None)));
        let ev = c.tick(t0);
        assert!(matches!(&ev[..], [Event::Node(NodeStatus::Offline(m))] if m.starts_with("Node offline: z0d is not reachable (nothing accepts connections at ")), "{ev:?}");
        assert_eq!(c.scheduler().failures(), 1);
        // Nothing more until the retry is due.
        assert!(c.tick(t0 + Duration::from_secs(1)).is_empty());
    }

    #[test]
    fn create_sign_out_sign_in_backup_restore_contacts() {
        let d = dir("flow");
        let t0 = Instant::now();
        let mut c = core(Box::new(Offline));
        c.start(t0);
        let wp = d.join("sub").join("wallet.json");
        let (bp, kp) = (d.join("w.backup.json"), d.join("w.key"));

        // Create with backup files.
        let ev = c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: Some((bp.clone(), kp.clone())) }, t0);
        assert!(done(&ev, Op::Create).unwrap().contains("Backup written"), "{ev:?}");
        assert!(c.is_signed_in());
        assert!(!c.keys_unlocked(), "auto-lock after create");
        assert!(!c.keys_held(), "a new wallet holds no spending keys until it is signed in");
        assert!(bp.exists() && kp.exists());
        assert_eq!(std::fs::read_to_string(&kp).unwrap().trim().len(), 64);
        let view = ev.iter().find_map(|e| if let Event::Wallet(Some(v)) = e { Some(v.clone()) } else { None }).unwrap();
        assert_eq!(c.settings().wallet_path.as_deref(), Some(wp.as_path()));
        assert_eq!(view.addresses.len(), 1, "the primary address only");
        // New receive address: refused with the wrong passphrase, then derived and saved.
        let ev = c.handle(Command::NewAddress { label: "Shop".into(), pass: Secret::new("not the passphrase") }, t0);
        assert!(done(&ev, Op::Address).is_err());
        let ev = c.handle(Command::NewAddress { label: "Shop".into(), pass: Secret::new("a good passphrase") }, t0);
        assert!(done(&ev, Op::Address).unwrap().contains("#1"), "{ev:?}");
        assert!(!c.keys_unlocked() && !c.keys_held());
        let v2 = ev.iter().find_map(|e| if let Event::Wallet(Some(v)) = e { Some(v.clone()) } else { None }).unwrap();
        assert_eq!((v2.addresses.len(), v2.addresses[1].label.as_str()), (2, "Shop"));
        assert_ne!(v2.addresses[1].address, view.address);
        // Refuses to overwrite.
        let ev = c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        assert!(done(&ev, Op::Create).unwrap_err().contains("already exists"));

        // Sync with the node offline: failure, not a panic; wallet stays open.
        let ev = c.tick(t0);
        assert!(ev.contains(&Event::Sync(SyncStatus::Failed("node offline".into()))), "{ev:?}");
        assert!(c.is_signed_in());

        // Address book: add, search, edit, delete; persisted next to the wallet.
        let friend = Wallet::create("z0-dev", b"friend passphrase", KdfParams::insecure_for_tests()).unwrap();
        let ev = c.handle(Command::AddContact { label: "Friend".into(), capability: friend.capability_hex().into() }, t0);
        assert_eq!(done(&ev, Op::Contact), Ok("Contact added.".into()));
        let book_text = String::from_utf8(std::fs::read(AddressBook::path_for(&wp)).unwrap()).unwrap();
        assert!(!book_text.contains("Friend") && !book_text.contains(friend.capability_hex()), "address book is encrypted");
        let ev = c.handle(Command::AddContact { label: "Bad".into(), capability: "abcd".into() }, t0);
        assert!(done(&ev, Op::Contact).is_err());
        let ev = c.handle(Command::SearchContacts("fri".into()), t0);
        assert!(matches!(&ev[..], [Event::Contacts { shown: rows, .. }] if rows.len() == 1 && rows[0].fingerprint == friend.fingerprint()));
        let ev = c.handle(Command::SearchContacts("zzz".into()), t0);
        assert!(matches!(&ev[..], [Event::Contacts { shown: rows, all }] if rows.is_empty() && all.len() == 1));
        c.handle(Command::SearchContacts(String::new()), t0);
        let ev = c.handle(Command::UpdateContact { index: 0, label: "Best friend".into(), capability: friend.capability_hex().into() }, t0);
        assert!(done(&ev, Op::Contact).is_ok());

        // Backup export: wrong passphrase refused, right one works, keys locked afterwards.
        let ev = c.handle(Command::ExportBackup { pass: Secret::new("not the passphrase"), backup: d.join("b2.json"), recovery_key: d.join("k2") }, t0);
        assert!(done(&ev, Op::Backup).unwrap_err().contains("wrong passphrase"));
        assert!(!d.join("b2.json").exists());
        let ev = c.handle(Command::ExportBackup { pass: Secret::new("a good passphrase"), backup: d.join("b2.json"), recovery_key: d.join("k2") }, t0);
        assert!(done(&ev, Op::Backup).is_ok());
        assert!(!c.keys_unlocked() && !c.keys_held());

        // Sign out, then sign in: wrong passphrase refused.
        let ev = c.handle(Command::SignOut, t0);
        assert!(ev.contains(&Event::Wallet(None)));
        let ev = c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("wrong wrong wrong") }, t0);
        assert!(done(&ev, Op::SignIn).is_err());
        assert!(!c.is_signed_in());
        let ev = c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0);
        assert!(done(&ev, Op::SignIn).is_ok());
        // Signed in, the spending keys are held for the session; no action holds the passphrase.
        assert!(c.keys_held() && !c.keys_unlocked());
        assert!(ev.iter().any(|e| matches!(e, Event::Contacts { shown: rows, .. } if rows.len() == 1 && rows[0].label == "Best friend")));
        let ev = c.handle(Command::DeleteContact { index: 0 }, t0);
        assert!(done(&ev, Op::Contact).is_ok());

        // Restore from the backup into a new file: same identity.
        c.handle(Command::SignOut, t0);
        assert!(!c.keys_held(), "sign-out wipes the held keys");
        let rp = d.join("restored.json");
        let ev = c.handle(Command::Restore { path: rp.clone(), backup: bp.clone(), recovery_key: kp.clone(), pass: Secret::new("another passphrase") }, t0);
        assert!(done(&ev, Op::Restore).is_ok(), "{ev:?}");
        let restored = ev.iter().find_map(|e| if let Event::Wallet(Some(v)) = e { Some(v.clone()) } else { None }).unwrap();
        assert_eq!(restored.fingerprint, view.fingerprint);
        assert!(!c.keys_unlocked() && !c.keys_held());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A note version 3 node with an address registry and a fee floor. `resolve`: its
    /// `resolveaddress` answer (`None`: the call fails).
    struct Registry {
        network: &'static str,
        burn: u64,
        floor: (u64, u64),
        resolve: Option<Value>,
    }

    impl NodeRpc for Registry {
        fn call(&mut self, method: &str, _: Value) -> Result<Value, WalletError> {
            match method {
                "getinfo" => Ok(serde_json::json!({"network": self.network, "chain_id": hex::encode(z0_wallet::chain_id_for_network(self.network)), "protocol_version": 1,
                    "height": 50, "note_version": 3, "registry": {"burn": self.burn, "activation_height": 0},
                    "fee_floor": {"base": self.floor.0, "per_item": self.floor.1}})),
                "resolveaddress" => self.resolve.clone().ok_or_else(|| WalletError::Node("cannot reach node: timed out".into())),
                _ => Err(WalletError::Node("unknown method".into())),
            }
        }
    }

    fn v3_wallet(network: &str) -> Wallet {
        Wallet::create_with_phrase_as(network, b"a good passphrase", KdfParams::insecure_for_tests(), z0_wallet::CapabilityForm::main_for_tests()).unwrap().0
    }

    #[test]
    fn registration_states_and_cost() {
        let mut w = v3_wallet("z0-main");
        let short = w.short_address(0).unwrap();
        let burn = z0_wallet::REGISTRY_BURN;
        let node = |resolve: Option<Value>| Registry { network: "z0-main", burn, floor: z0_wallet::FEE_FLOOR, resolve };
        let not_found = serde_json::json!({"found": false});
        let mine = |fin: bool| serde_json::json!({"found": true, "final": fin, "capability": w.capability_hex()});

        // Not registered: the cost is the burn plus the fee the registration is sent with and
        // the fee floor of a payment with one input and two outputs.
        let v = registration_view(&w, &mut node(Some(not_found.clone())), &short).unwrap();
        assert_eq!((v.supported, v.state, v.funded), (true, RegState::NotCreated, false));
        let fee = REGISTRATION_FEE + 400_000;
        assert_eq!((v.burn.as_str(), v.fee.as_str(), v.total.as_str()), ("0.01000000", crate::format::amount(fee).as_str(), crate::format::amount(burn + fee).as_str()));
        assert_eq!(registration_view(&w, &mut node(Some(mine(false))), &short).unwrap().state, RegState::Confirming);
        assert_eq!(registration_view(&w, &mut node(Some(mine(true))), &short).unwrap().state, RegState::Ready);

        // No answer, an answer without the flag, another capability under the handle, another
        // burn or fee floor than the profile's, another chain: no state, and so nothing to create.
        assert!(registration_view(&w, &mut node(None), &short).is_err());
        assert!(registration_view(&w, &mut node(Some(serde_json::json!({}))), &short).is_err());
        assert!(registration_view(&w, &mut node(Some(serde_json::json!({"found": true, "final": true, "capability": "00"}))), &short).is_err());
        assert!(registration_view(&w, &mut Registry { network: "z0-main", burn: burn * 100, floor: z0_wallet::FEE_FLOOR, resolve: Some(not_found.clone()) }, &short).is_err());
        assert!(registration_view(&w, &mut Registry { network: "z0-main", burn, floor: (0, 0), resolve: Some(not_found.clone()) }, &short).is_err());
        assert!(registration_view(&w, &mut Registry { network: "z0-dev", burn, floor: z0_wallet::FEE_FLOOR, resolve: Some(not_found.clone()) }, &short).is_err());

        // A registration that was sent shows as confirming before the node lists it, and only
        // a pending send marked as one counts.
        let pending = |registration| z0_wallet::PendingSpend {
            id: "aa".into(),
            inputs: vec![],
            nullifiers: vec![],
            outputs: vec![],
            amount: 0,
            fee: burn,
            change: 0,
            to: "self".into(),
            reference_height: 1,
            valid_until_height: 300,
            created_unix: 0,
            mined_height: None,
            registration,
        };
        w.scan_mut().pending.push(pending(false));
        assert_eq!(registration_view(&w, &mut node(Some(not_found.clone())), &short).unwrap().state, RegState::NotCreated);
        w.scan_mut().pending.push(pending(true));
        assert_eq!(registration_view(&w, &mut node(Some(not_found)), &short).unwrap().state, RegState::Confirming);
    }

    #[test]
    fn registration_status_is_unavailable_without_the_node() {
        let d = dir("regstate");
        let mut c = core(Box::new(Offline));
        let w = v3_wallet("z0-main");
        let short = w.short_address(0).unwrap();
        c.open = Some(Open { path: d.join("w.json"), book: AddressBook::load_or_new(&d.join("w.json"), &w).unwrap(), wallet: w, keys: None });
        let states = |ev: &[Event]| ev.iter().filter_map(|e| if let Event::Registration(v) = e { Some((v.supported, v.state, v.short.clone())) } else { None }).collect::<Vec<_>>();

        // The node cannot be reached: "status unavailable", which offers nothing to create.
        let mut out = Vec::new();
        c.refresh_registration(None, &mut out);
        assert_eq!(states(&out), vec![(true, RegState::Unavailable, short.clone())]);
        // The same when it answers getinfo and not the registry lookup.
        let mut out = Vec::new();
        c.refresh_registration(Some(&mut Registry { network: "z0-main", burn: z0_wallet::REGISTRY_BURN, floor: z0_wallet::FEE_FLOOR, resolve: None }), &mut out);
        assert_eq!(states(&out), vec![(true, RegState::Unavailable, short.clone())]);
        // A sync that fails reports it too.
        c.handle(Command::SyncNow, Instant::now());
        let ev = c.tick(Instant::now());
        assert_eq!(states(&ev), vec![(true, RegState::Unavailable, short.clone())], "{ev:?}");

        // Once seen final, the address stays shown while the node is away.
        let fin = serde_json::json!({"found": true, "final": true, "capability": c.open.as_ref().unwrap().wallet.capability_hex()});
        let mut out = Vec::new();
        c.refresh_registration(Some(&mut Registry { network: "z0-main", burn: z0_wallet::REGISTRY_BURN, floor: z0_wallet::FEE_FLOOR, resolve: Some(fin) }), &mut out);
        assert_eq!(states(&out), vec![(true, RegState::Ready, short)]);
        let mut out = Vec::new();
        c.refresh_registration(None, &mut out);
        assert!(out.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sync_against_a_node_updates_view_and_schedules_next() {
        let d = dir("sync");
        let t0 = Instant::now();
        let mut c = core(Box::new(Genesis));
        c.start(t0);
        let ev = c.tick(t0);
        assert_eq!(ev, vec![Event::Node(NodeStatus::Online { network: "z0-dev".into(), height: 0 })]);
        let wp = d.join("w.json");
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        let ev = c.tick(t0);
        assert_eq!(ev[0], Event::Sync(SyncStatus::Syncing));
        assert!(ev.contains(&Event::Sync(SyncStatus::Synced { tip: 0, new_notes: 0, rewound: 0 })), "{ev:?}");
        let v = ev.iter().find_map(|e| if let Event::Wallet(Some(v)) = e { Some(v.clone()) } else { None }).unwrap();
        assert_eq!(v.tip, Some(0));
        // Saved: reloading shows the cursor.
        assert!(Wallet::open(&wp, b"a good passphrase").unwrap().scan().cursor().is_some());
        // ...and the file on disk is encrypted: the capability is not in it.
        let w = Wallet::open(&wp, b"a good passphrase").unwrap();
        assert!(!String::from_utf8(std::fs::read(&wp).unwrap()).unwrap().contains(w.capability_hex()));
        // Next auto-sync in ~30 s, not before; a manual sync is immediate.
        assert!(c.tick(t0 + Duration::from_secs(10)).is_empty());
        c.handle(Command::SyncNow, t0 + Duration::from_secs(11));
        assert!(!c.tick(t0 + Duration::from_secs(11)).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Genesis, counting connections.
    struct Counted(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl NodeProvider for Counted {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, cfg: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Genesis.connect(cfg)
        }
        fn describe(&self) -> &'static str {
            "counted"
        }
    }

    #[test]
    fn sign_in_does_not_wait_for_the_node() {
        use std::sync::atomic::Ordering;
        let d = dir("signin-fast");
        let wp = d.join("w.json");
        let t0 = Instant::now();
        let mut c = core(Box::new(Offline));
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut c = core(Box::new(Counted(calls.clone())));
        let ev = c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0);
        assert!(done(&ev, Op::SignIn).is_ok());
        assert!(ev.iter().any(|e| matches!(e, Event::Wallet(Some(_)))), "{ev:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "sign-in reached the node");
        assert!(c.open.as_ref().unwrap().keys.is_some());
        // The first sync uses the keys and drops them.
        let ev = c.tick(t0);
        assert!(ev.contains(&Event::Sync(SyncStatus::Synced { tip: 0, new_notes: 0, rewound: 0 })), "{ev:?}");
        assert!(calls.load(Ordering::SeqCst) > 0);
        assert!(c.open.as_ref().unwrap().keys.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn idle_auto_lock_signs_out() {
        let d = dir("autolock");
        let t0 = Instant::now();
        let mut c = core(Box::new(Offline)).with_idle_lock(Some(Duration::from_secs(600)));
        c.start(t0);
        let wp = d.join("w.json");
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        assert!(c.is_signed_in());
        // The worker wakes up in time for the lock.
        assert!(c.wait(t0) <= Duration::from_secs(600));
        // Activity (any command) restarts the idle clock.
        c.tick(t0 + Duration::from_secs(500));
        c.handle(Command::SearchContacts(String::new()), t0 + Duration::from_secs(500));
        assert!(c.tick(t0 + Duration::from_secs(1000)).iter().all(|e| !matches!(e, Event::Done { op: Op::AutoLock, .. })));
        assert!(c.is_signed_in());
        let ev = c.tick(t0 + Duration::from_secs(1101));
        assert!(!c.is_signed_in(), "{ev:?}");
        assert!(ev.contains(&Event::Wallet(None)));
        assert!(done(&ev, Op::AutoLock).unwrap().contains("Signed out after 10 minutes"));
        // Signing in again works; the file was not touched by the lock.
        let ev = c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0 + Duration::from_secs(1200));
        assert!(done(&ev, Op::SignIn).is_ok());
        // Disabled: never locks.
        let mut c = core(Box::new(Offline)).with_idle_lock(None);
        c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0);
        c.tick(t0 + Duration::from_secs(100_000));
        assert!(c.is_signed_in());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The idle lock follows the setting: 30 minutes by default, 0 never.
    #[test]
    fn the_idle_lock_follows_the_setting() {
        assert_eq!(Settings::default().auto_lock_minutes, 30);
        assert_eq!(serde_json::from_str::<Settings>("{}").unwrap().idle_lock(), Some(Duration::from_secs(1800)));
        let t0 = Instant::now();
        let mut c = core(Box::new(Offline));
        assert_eq!(c.idle_lock, Some(Duration::from_secs(1800)));
        let ev = c.handle(Command::SetAutoLock(240), t0);
        assert!(ev.iter().any(|e| matches!(e, Event::Settings(s) if s.auto_lock_minutes == 240)), "{ev:?}");
        assert_eq!(c.idle_lock, Some(Duration::from_secs(4 * 3600)));
        c.handle(Command::SetAutoLock(0), t0);
        assert_eq!(c.idle_lock, None);
        assert!(crate::AUTO_LOCK_CHOICES.contains(&crate::AUTO_LOCK_MINUTES));
    }

    #[test]
    fn automatic_update_checks_are_on_by_default_and_follow_the_setting() {
        assert!(Settings::default().auto_update);
        assert!(serde_json::from_str::<Settings>("{}").unwrap().auto_update);
        let t0 = Instant::now();
        let mut c = core(Box::new(Offline));
        let ev = c.handle(Command::SetAutoUpdate(false), t0);
        assert!(ev.iter().any(|e| matches!(e, Event::Settings(s) if !s.auto_update)), "{ev:?}");
        assert!(!c.settings().auto_update);
        let ev = c.handle(Command::SetAutoUpdate(true), t0);
        assert!(ev.iter().any(|e| matches!(e, Event::Settings(s) if s.auto_update)), "{ev:?}");
        assert!(c.settings().auto_update);
    }

    #[test]
    fn send_needs_a_configured_prover() {
        let d = dir("send");
        let t0 = Instant::now();
        let mut c = core(Box::new(Genesis));
        c.start(t0);
        c.handle(Command::Create { path: d.join("w.json"), pass: Secret::new("a good passphrase"), backup: None }, t0);
        let send = || Command::Send { recipient: "friend".into(), amount: "1".into(), fee: String::new(), pass: Secret::new("a good passphrase") };
        let ev = c.handle(send(), t0);
        assert!(matches!(&ev[..], [Event::Send(SendStatus::Failed(m))] if m.contains("prover is not configured")), "{ev:?}");
        assert!(!c.is_proving());
        // Saving a prover whose files do not exist: saved, but reported.
        let ev = c.handle(Command::SaveProver(ProverConfig::new("/nonexistent/prover".into(), "/nonexistent/t".into(), "/nonexistent/v".into())), t0);
        assert!(done(&ev, Op::Prover).unwrap_err().contains("not found"), "{ev:?}");
        assert_eq!(c.settings().prover.prover, PathBuf::from("/nonexistent/prover"));
        // With existing files the recipient is checked next (no such contact, not hex).
        let f = d.join("f");
        std::fs::write(&f, b"").unwrap();
        let ev = c.handle(Command::SaveProver(ProverConfig::new(f.clone(), f.clone(), f.clone())), t0);
        assert!(done(&ev, Op::Prover).is_ok());
        let ev = c.handle(send(), t0);
        assert!(matches!(&ev[..], [Event::Send(SendStatus::Failed(m))] if m.contains("neither a contact label nor a receive identity")), "{ev:?}");
        // Cancel with nothing running is harmless.
        assert!(c.handle(Command::CancelSend, t0).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Registration with the first funds is on by default, also for settings files from before
    /// it, needs a usable prover and stops with the setting.
    #[test]
    fn short_address_registration_at_sign_in_follows_the_setting() {
        assert!(Settings::default().auto_register);
        assert!(serde_json::from_str::<Settings>("{}").unwrap().auto_register);
        let t0 = Instant::now();
        let c = core(Box::new(Genesis));
        assert!(c.register_at_sign_in().is_none(), "no prover is configured");
        let never: ProveOverride = Arc::new(|_, _| Err(WalletError::Format("no prover in this test".into())));
        let mut c = core(Box::new(Genesis)).with_prove_override(never);
        assert!(matches!(c.register_at_sign_in(), Some(None)));
        let ev = c.handle(Command::SetAutoRegister(false), t0);
        assert!(ev.iter().any(|e| matches!(e, Event::Settings(s) if !s.auto_register)), "{ev:?}");
        assert!(!c.settings().auto_register && c.register_at_sign_in().is_none());
        c.handle(Command::SetAutoRegister(true), t0);
        assert!(matches!(c.register_at_sign_in(), Some(None)));
    }

    #[test]
    fn worker_thread_runs_and_stops() {
        let (tx, rx) = mpsc::channel();
        let w = spawn(core(Box::new(Offline)), move |e| {
            let _ = tx.send(e);
        });
        // Start events then an offline status, without blocking the caller.
        let mut saw_offline = false;
        while let Ok(e) = rx.recv_timeout(Duration::from_secs(5)) {
            if matches!(e, Event::Node(NodeStatus::Offline(_))) {
                saw_offline = true;
                break;
            }
        }
        assert!(saw_offline);
        w.shutdown(Duration::from_secs(5));
    }
}
