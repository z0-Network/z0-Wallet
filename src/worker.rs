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
//! spending keys are unsealed at sign-in, and when a wallet is created or restored, and held
//! for the session ([`Held`]): queued payments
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
//! Received funds: while the wallet is signed in and idle, small notes are merged in the
//! background as soon as one payment could no longer spend them all ([`crate::tidy`]), the
//! merges of a round proved side by side as far as the memory allows, each on a prover of its
//! own with its share of the cores; anything the user starts stops them first.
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

use z0_wallet::prover::{Pa2Seat, ProofOutput};
use z0_wallet::send::{prepare_send_with, resolve_address, resolve_recipient, submit_and_record, SendOptions, SubmitOutcome, MAX_INPUTS};
use z0_wallet::store::{refuse_existing, write_private};
use z0_wallet::viewkey::{ViewKey, ViewLevel};
use z0_wallet::voter::{pairing_path, Pairing, PairingCode, PairingFile, VoterSetup};
use z0_wallet::consolidate::{consolidate_for_payment_with, merge_request, plan_for_payment, several_notes_blocked};
use z0_wallet::prover_slot::{ProverSlot, SlotGuard};
use z0_wallet::{
    check_suite, node::node_info, parse_amount, payproof, prove, receive, receive_until, sync, sync_until, AddressBook,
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

/// Longest stretch of one automatic sync; a longer catch-up goes on in the next.
const SYNC_STEP: Duration = Duration::from_secs(20);
/// A payment asked for while the wallet still has blocks to catch up with.
const STILL_CHECKING: &str = "Still checking earlier payments. Try again when the sync is done";
/// How often the built-in node is checked while it is used.
const LOCAL_POLL: Duration = Duration::from_secs(5);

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
    /// Turn the background merges of small notes on or off.
    SetTidy(bool),
    /// Minutes of idle time before the open wallet signs out; 0 never.
    SetAutoLock(u32),
    /// Let other nodes connect to the built-in node (it restarts with the new setting).
    SetAcceptPeers(bool),
    /// Display language code, empty for the system's.
    SetLanguage(String),
    /// The block explorer's address, empty for the default.
    SetExplorer(String),
    /// The user closed the incoming peers note.
    DismissPeersNotice,
    /// The user closed the note that auto attest turned itself on.
    DismissAttestNotice,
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
    /// Pair with a voter: its code, or the path of its pairing file.
    PairVoter { code: String, pass: Secret },
    /// Forget the paired voter.
    UnpairVoter { pass: Secret },
    /// Make a new voter key, write it to `path` for the voter at `address`, and pair with it.
    CreateVoterSetup { address: String, path: PathBuf, pass: Secret },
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
    /// Signed out by the user.
    SignOut,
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
    /// The background merges of small notes, one line for the Balance page (empty: none).
    Tidy(String),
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

/// Shown once, when auto attest turns itself on for a wallet with a stake.
pub const ATTEST_NOTICE: &str = "Auto attest is on. Don't run this wallet on two computers at the same time.";
/// The status line when the chain shows another installation attesting for this wallet's bonds.
pub const ATTEST_ELSEWHERE: &str = "Another computer attests for this wallet. Turn auto attest on here only if it is off there.";

/// The spending keys while a wallet is signed in, wiped at sign-out and at the idle lock, with
/// a quick check of the passphrase. Without asking they only make stake preparations and
/// background merges, which pay this wallet alone; every action the user starts still needs
/// the passphrase.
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

/// The status line after a full sync: a failed search for payments (`received`), or, without
/// the keys, the blocks whose payments wait for a sign-in.
fn sync_status(rep: &z0_wallet::SyncReport, received: &Result<(), WalletError>, signed_in: bool, undecrypted: usize) -> SyncStatus {
    match received {
        Err(e) => SyncStatus::ReceiveFailed { tip: rep.tip_height, error: receive_error(e) },
        Ok(()) if !signed_in && undecrypted > 0 => SyncStatus::Unchecked { tip: rep.tip_height, blocks: undecrypted },
        Ok(()) => SyncStatus::Synced { tip: rep.tip_height, new_notes: rep.new_notes, rewound: rep.rewound_blocks },
    }
}

/// Queued payments confirmed longer ago than this before a sign-in need the passphrase again.
pub const QUEUE_RECONFIRM_SECS: u64 = 48 * 3600;

/// What the user reads about a failed payment search.
fn receive_error(e: &WalletError) -> String {
    match e {
        WalletError::Format(m) if m.contains(stake::NO_BINDER) => {
            "pa2-prover is missing from the wallet's folder. Restore it from your antivirus's quarantine or unpack the wallet again".into()
        }
        e => e.to_string(),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// How long the background merges wait after one could not be made.
const TIDY_RETRY: Duration = Duration::from_secs(600);

/// Seconds per block on main and test: the chain's block target.
const BLOCK_SECS: u64 = 30;

/// The bonds the Stake page's amount makes, as Stake would queue them.
fn prep_bonds(amount: u64) -> Option<Vec<u64>> {
    let (menu, _) = stake::menu_for(true);
    stake::plan_stake(amount, &menu, stake::MAX_BONDS_PER_STAKE).ok().map(|p| p.split.bonds).filter(|b| !b.is_empty())
}

/// The exact note of any bond size, which the background merges leave as it is.
fn bond_notes() -> Vec<u64> {
    stake::menu_for(true).0.iter().map(|d| d.saturating_add(stake::DEFAULT_STAKE_FEE)).collect()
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
        more: p.more.clone(),
        own_outputs: p.own_outputs.clone(),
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
    /// The prover of its own a background merge runs on ([`Core::tidy_seats`]).
    seat: Option<usize>,
    /// The queued payment this proves: it goes back to the front of the queue when the wallet
    /// signs out first ([`Core::requeue_proving`]).
    queued: Option<z0_wallet::scan::QueuedSend>,
    /// The wallet signed out meanwhile: the proof is never submitted.
    discard: bool,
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
    /// Auto attest turned itself on: the notice goes out with the next tick.
    attest_notice: bool,
    /// The epoch in which the chain showed another computer attesting for the open wallet.
    elsewhere: Option<u64>,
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
    /// When the built-in node is checked next, apart from the syncs.
    local_due: Instant,
    /// The last sync stopped short of the tip; the next one follows at once.
    catching_up: bool,
    /// The last sync stopped in the middle of its search for payments.
    checking: bool,
    /// [`SYNC_STEP`]; shorter in tests.
    sync_step: Duration,
    /// The short address last seen final in the registry: it stays so while the node is away.
    reg_ready: Option<String>,
    /// The free registration running on another thread, and the short address it was started
    /// for this session (one try per session).
    free_reg: Option<FreeRegRun>,
    free_reg_tried: Option<String>,
    held: Option<Held>,
    /// The keystore of the open wallet was checked this session.
    bonds_searched: bool,
    /// The registry size when the open wallet was last matched against it.
    registry_seen: Option<usize>,
    /// Bond indices of the open wallet's phrase with two bonds in the registry.
    reused: Vec<u32>,
    /// The last error of the search for bonds, logged once.
    registry_error: Option<String>,
    /// The last error of the search for payments, logged once.
    receive_error: Option<String>,
    /// The queued payments wait for the passphrase again (old when the wallet was signed in).
    queue_held: bool,
    /// Unix seconds now (a test sets its own clock).
    unix_clock: fn() -> u64,
    /// The amount on the Stake page whose bond notes are prepared ahead.
    prep: Option<u64>,
    /// A Stake pressed while its note was being prepared: it starts once that is sent.
    stake_after: Option<(Vec<u64>, Arc<z0_wallet::WalletKeys>)>,
    /// No background merge starts before this (after one failed).
    tidy_pause: Option<Instant>,
    /// Background merges being proved ([`crate::tidy`]).
    tidy: Vec<ProveJob>,
    /// This machine's prover slot, held while background merges are proved.
    tidy_slot: Option<SlotGuard>,
    /// Provers of their own for merges proved side by side, kept while a round is proved.
    tidy_seats: Vec<Arc<Pa2Seat>>,
    /// Logical cores: merges proved side by side share them.
    cores: usize,
    /// Memory free for proofs now, when the prover settings set no limit.
    free_memory: fn() -> Option<u64>,
    /// Seconds the last background merge took to prove on this machine.
    tidy_secs: Option<u64>,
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
    let entry = z0_wallet::send::own_registry_entry(wallet, rpc)?;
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

/// A free registration in progress: set `cancel` to stop it; `result` holds its outcome.
struct FreeRegRun {
    cancel: Arc<AtomicBool>,
    result: Arc<Mutex<Option<Result<Option<String>, String>>>>,
}

/// The payment that registers the short address, when the wallet's funds allow it
/// ([`z0_wallet::auto_register_when_funded`], best effort). `suite`: a prover whose keys must
/// be the ones the node pins.
fn registration_with_funds(wallet: &Wallet, keys: &z0_wallet::WalletKeys, rpc: &mut dyn z0_wallet::NodeRpc, suite: Option<&ProverConfig>, fork: &[z0_wallet::Pa2Config]) -> Option<PreparedSend> {
    let (req, opts, _) = z0_wallet::auto_register_when_funded(wallet, rpc).ok()??;
    if let Some(cfg) = suite {
        let (mut cfg, mut fork) = (cfg.clone(), fork.to_vec());
        let _ = z0_wallet::follow_node_among(&mut cfg, &mut fork, rpc);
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

/// The keystore key of an open wallet, in its file before anything is sealed with it.
fn saved_keystore_key(o: &mut Open) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let new = stake::stored_keystore_key(&o.wallet)?.is_none();
    let key = stake::keystore_key(&mut o.wallet)?;
    if new {
        o.wallet.save(&o.path)?;
    }
    Ok(key)
}

/// A stake queue notice ("bond 2 of 3: preparing a note ...") as the Stake page shows it.
/// A pairing code, or the path of a pairing file.
fn voter_code(text: &str) -> Result<PairingCode, WalletError> {
    let text = text.trim();
    if text.starts_with("z0v1:") {
        return PairingCode::parse(text);
    }
    let f: PairingFile = serde_json::from_slice(&std::fs::read(text)?).map_err(|e| WalletError::Format(format!("pairing file: {e}")))?;
    f.code()
}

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
            attest_notice: false,
            elsewhere: None,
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
            local_due: Instant::now(),
            catching_up: false,
            checking: false,
            sync_step: SYNC_STEP,
            reg_ready: None,
            free_reg: None,
            free_reg_tried: None,
            held: None,
            bonds_searched: false,
            registry_seen: None,
            reused: Vec::new(),
            registry_error: None,
            receive_error: None,
            queue_held: false,
            unix_clock: unix_now,
            prep: None,
            stake_after: None,
            tidy_pause: None,
            tidy: Vec::new(),
            tidy_slot: None,
            tidy_seats: Vec::new(),
            cores: std::thread::available_parallelism().map_or(1, |n| n.get()),
            free_memory: z0_wallet::prover::available_memory,
            tidy_secs: None,
        }
    }

    /// Size the background merges for `cores` cores instead of this machine's (tests).
    pub fn with_cores(mut self, cores: usize) -> Self {
        self.cores = cores.max(1);
        self
    }

    /// How the free memory is read where the prover settings set no limit (the system's own
    /// call on Windows; tests).
    pub fn with_free_memory(mut self, free_memory: fn() -> Option<u64>) -> Self {
        self.free_memory = free_memory;
        self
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
        let mut v = StakeView::new(&o.wallet, self.stake_info.as_ref(), &self.daemon_status);
        let key = stake::stored_keystore_key(&o.wallet).ok().flatten();
        v.voter = key.and_then(|k| Pairing::load(&o.path, &k).ok().flatten()).map(|p| p.address).unwrap_or_default();
        v.reused = crate::model::reused_warning(&self.reused);
        v.notice = self.settings.attest_notice && v.auto_attest;
        Some(Event::Stake(v))
    }

    /// Start the daemon with the open wallet's keystore key (the wallet stays open; the daemon
    /// keeps only `K_s`).
    fn start_daemon(&mut self, now: Instant) -> Result<String, WalletError> {
        if self.daemon.is_some() {
            return Ok("Auto attest is already on.".into());
        }
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let key = saved_keystore_key(o)?;
        let chain = o.wallet.chain_id();
        let mut rpc = self.provider.connect(&self.settings.node)?;
        let cfg = DaemonConfig { poll: self.daemon_poll, checked_height: o.wallet.scan().cursor().map(|c| c.height), ..Default::default() };
        let (mut daemon, start) = StakingDaemon::start(&o.path, key, chain, rpc.as_mut(), cfg)?;
        // Kept only once it runs: a first start that failed is tried again as the first one.
        o.wallet.staking_mut().auto_attest = true;
        o.wallet.staking_mut().auto_attest_off = false;
        o.wallet.save(&o.path)?;
        if self.settings.attest_off.take().is_some() {
            self.persist()?;
        }
        daemon.set_prover(self.stake_prover());
        self.elsewhere = None;
        self.daemon_status = DaemonStatus { running: true, text: format!("Auto attest on. {}.", start.note), problem: false };
        self.daemon = Some(daemon);
        self.daemon_due = Some(now);
        self.attesting.store(true, Ordering::Relaxed);
        Ok(format!("Auto attest is on. {}.", start.note))
    }

    /// Turn auto attest on for a wallet with a stake whose user never turned it off, unless the
    /// chain shows another computer attesting for it. `None` when nothing was tried: that is not
    /// the case, or the node is not one that staking uses. Tried again after every sync.
    fn default_attest(&mut self, now: Instant) -> Option<Result<(), WalletError>> {
        let o = self.open.as_ref()?;
        let st = o.wallet.staking();
        if self.daemon.is_some() || st.auto_attest_off || !(st.auto_attest || stake::staked(&o.wallet) > 0) || self.refuse_public_staking().is_err() {
            return None;
        }
        // Found elsewhere: another look with the next epoch.
        if self.elsewhere.is_some_and(|e| self.stake_info.as_ref().is_none_or(|i| i.epoch == e)) {
            return None;
        }
        let keys = self.held.as_ref()?.keys.clone();
        let r = self.start_unless_elsewhere(&keys, now);
        if let Err(e) = &r {
            self.daemon_status = DaemonStatus { running: false, text: format!("Auto attest: {e}"), problem: true };
        }
        Some(r)
    }

    fn start_unless_elsewhere(&mut self, keys: &z0_wallet::WalletKeys, now: Instant) -> Result<(), WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let mut rpc = self.provider.connect(&self.settings.node)?;
        if !stake::keystore_path(&o.path).exists() {
            bind_owner(&mut o.wallet, rpc.as_mut(), self.settings.prover.pa2.as_ref().map(|c| c.exe.as_path()));
            stake::rebuild_keystore(&mut o.wallet, keys, &o.path)?;
        }
        let key = saved_keystore_key(o)?;
        self.elsewhere = z0_wallet::stake_daemon::attested_elsewhere(&o.path, &key, &o.wallet.chain_id(), rpc.as_mut())?;
        if self.elsewhere.is_some() {
            self.daemon_status = DaemonStatus { running: false, text: ATTEST_ELSEWHERE.into(), problem: true };
            return Ok(());
        }
        let first = !o.wallet.staking().auto_attest || !stake::daemon_log_path(&o.path).exists();
        self.start_daemon(now)?;
        if first {
            self.attest_notice = true;
            self.settings.attest_notice = true;
            if let Err(e) = self.persist() {
                crate::log::line(&format!("settings not saved: {e}"));
            }
        }
        Ok(())
    }

    /// Put a choice to turn auto attest off that was made while another thread had the wallet at
    /// `path` into `wallet`. Returns whether there was one.
    fn apply_attest_off(&mut self, path: &Path, wallet: &mut Wallet) -> bool {
        if self.settings.attest_off.as_deref() != Some(path) {
            return false;
        }
        wallet.staking_mut().auto_attest = false;
        wallet.staking_mut().auto_attest_off = true;
        true
    }

    /// The choice of [`Self::apply_attest_off`] is in the wallet file. A stake or merge of an
    /// earlier session may still write its own copy: then it is kept for the next sign-in.
    fn attest_off_saved(&mut self) {
        if self.stake_job.is_none() && self.merging.is_none() {
            self.settings.attest_off = None;
        }
        let _ = self.persist();
    }

    fn attest_off(&mut self) -> Result<String, WalletError> {
        let open = self.open.as_ref().map(|o| o.path.clone());
        let path = open.or_else(|| self.daemon.as_ref().map(|d| d.wallet_path().to_path_buf())).or_else(|| self.settings.wallet_path.clone());
        self.stop_daemon();
        self.elsewhere = None;
        self.settings.attest_notice = false;
        self.settings.attest_off = path;
        match self.open.take() {
            Some(mut o) => {
                self.apply_attest_off(&o.path, &mut o.wallet);
                let saved = o.wallet.save(&o.path);
                self.open = Some(o);
                saved?;
                self.attest_off_saved();
            }
            // A stake or a merge has the wallet: the settings keep the choice until it is back.
            None => self.persist()?,
        }
        Ok("Auto attest is off.".into())
    }

    fn stop_daemon(&mut self) {
        self.attesting.store(false, Ordering::Relaxed);
        self.daemon = None;
        self.daemon_due = None;
        self.daemon_status = DaemonStatus::default();
    }

    /// Start and watch the built-in node on its own clock, so a long sync never holds it back.
    /// Once it has caught up, a sync is due at once to move over to it.
    fn check_local(&mut self, now: Instant, out: &mut Vec<Event>) {
        if now < self.local_due {
            return;
        }
        let local = self.provider.local(&self.settings.node);
        if local != self.local {
            if local.ready && !self.local.ready {
                self.sched.request_now(now);
            }
            self.local = local;
            out.push(Event::Local(self.local.clone()));
        }
        let builtin = self.settings.node.mode() == NodeMode::Builtin;
        self.local_due = Instant::now() + if builtin { LOCAL_POLL } else { self.sched.interval() };
    }

    /// One daemon step when due (also while the wallet is locked).
    fn step_daemon(&mut self, now: Instant, out: &mut Vec<Event>) {
        let (Some(daemon), Some(due)) = (self.daemon.as_mut(), self.daemon_due) else { return };
        // A stake proof waits for a background merge's proof: one proof at a time.
        if now < due || !self.tidy.is_empty() {
            return;
        }
        daemon.set_held_bonds(self.open.as_ref().map(|o| stake::HeldBonds::of(&o.wallet)));
        if let Some(c) = self.open.as_ref().and_then(|o| o.wallet.scan().cursor()) {
            daemon.set_checked_height(c.height);
        }
        let r = self.provider.connect(&self.settings.node).and_then(|mut rpc| daemon.step(rpc.as_mut()));
        self.daemon_status = DaemonStatus::from_step(&r, daemon.barrier());
        self.daemon_due = Some(now + self.daemon_poll);
        out.extend(self.stake_event());
    }

    /// Refresh the node's staking info and the bonds' registry state after a sync.
    fn refresh_staking(&mut self, rpc: &mut dyn z0_wallet::NodeRpc, out: &mut Vec<Event>) {
        let public = self.on_public_nodes();
        let Some(o) = self.open.as_mut() else { return };
        match stake::staking_info(rpc) {
            Ok(info) => self.stake_info = Some(info),
            Err(_) => self.stake_info = None,
        }
        // Bonds this phrase made elsewhere (another computer, an older restore): matched against
        // the whole registry once a session, then against what is new whenever it grows. Only the
        // public list is read and matched here, so a public node learns nothing it would not
        // from any wallet.
        if let Some(size) = stake::registry_size(rpc).ok().filter(|s| Some(*s) != self.registry_seen) {
            if let Some(keys) = self.held.as_ref().map(|h| h.keys.clone()) {
                let from = self.registry_seen.filter(|s| *s <= size).unwrap_or(0);
                let found = stake::recover_bonds_from(&mut o.wallet, &keys, rpc, &o.path, from);
                let error = found.as_ref().err().map(ToString::to_string);
                if let Some(e) = error.as_ref().filter(|_| error != self.registry_error) {
                    crate::log::line(&format!("staking: search for bonds failed: {e}"));
                }
                self.registry_error = error;
                if let Ok(n) = found {
                    self.registry_seen = Some(size);
                    if let Ok(reused) = stake::reused_indices(&o.wallet, &keys, rpc) {
                        if !reused.is_empty() && reused != self.reused {
                            crate::log::line(&format!("staking: bond index used twice: {reused:?}"));
                        }
                        self.reused = reused;
                    }
                    if n > 0 {
                        let _ = stake::rebuild_keystore(&mut o.wallet, &keys, &o.path);
                        o.wallet.scan_mut().reset();
                        let _ = o.wallet.save(&o.path);
                        crate::log::line(&format!("staking: {n} bond(s) found in the registry, rescanning"));
                        self.sched.request_now(Instant::now());
                    }
                }
            }
        }
        // A wallet file copied without its keystore: derive the bonds' keys again.
        if !self.bonds_searched && !public && !o.wallet.staking().bonds.is_empty() && !stake::keystore_path(&o.path).exists() {
            if let Some(keys) = self.held.as_ref().map(|h| h.keys.clone()) {
                if stake::rebuild_keystore(&mut o.wallet, &keys, &o.path).is_ok() {
                    self.bonds_searched = true;
                    let _ = o.wallet.save(&o.path);
                    crate::log::line("staking: keystore rebuilt for this wallet file");
                }
            }
        }
        if stake::refresh_bonds(&mut o.wallet, rpc, &o.path).is_ok_and(|n| n > 0) {
            let _ = o.wallet.save(&o.path);
            out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
        }
        let _ = self.default_attest(Instant::now());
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

    /// Change the voter pairing of the open wallet once `pass` opens its keys, as a payment
    /// does: `f` gets the wallet, its path and its keystore key, which authenticates the pairing.
    fn change_pairing(&mut self, pass: Secret, f: impl FnOnce(&Wallet, &Path, &[u8; 32]) -> Result<String, WalletError>) -> Result<String, WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let held = self.held.clone();
        self.lock.run(pass, |p| unlock_with(held.as_ref(), &o.wallet, p).map(drop))?;
        let key = saved_keystore_key(o)?;
        f(&o.wallet, &o.path, &key)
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
        let bond_inputs = self.settings.prover.several_inputs(EXACT_MAX_INPUTS);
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
        let off = !job.discard && self.apply_attest_off(&open.path, &mut open.wallet);
        let saved = open.wallet.save(&open.path);
        if job.discard {
            return;
        }
        if off && saved.is_ok() {
            self.attest_off_saved();
        }
        out.push(Event::Wallet(Some(WalletView::new(&open.wallet, &open.path))));
        self.open = Some(open);
        out.extend(self.stake_event());
        if r.is_ok() {
            // the typed amount is staked: nothing more to prepare for it
            self.prep = None;
            out.push(Event::StakePrep(String::new()));
        }
        if r.is_ok() {
            let _ = self.default_attest(Instant::now());
            // The page shows the note; a toast would hide the result of the stake.
            self.attest_notice = false;
            out.extend(self.stake_event());
        }
        let result = match r {
            Ok(made) => Ok(match (made.len(), self.daemon.is_some() || self.elsewhere.is_some()) {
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
            stake::request_unstake(wallet, &keys, rpc.as_mut(), path, stake::UnstakeTarget::Bond(index), sp.as_ref(), &timing, &mut |_| {}, &mut |_| {})
        })?;
        o.wallet.save(&o.path)?;
        let exit = done.first().map_or(0, |r| r.exit_epoch);
        Ok(format!("Unstaking bond #{index}. Withdraw from epoch {exit}."))
    }

    fn withdraw_action(&mut self, index: u32, pass: Secret) -> Result<String, WalletError> {
        let o = self.open.as_mut().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let mut rpc = self.provider.connect(&self.settings.node)?;
        let (wallet, path) = (&mut o.wallet, &o.path);
        bind_owner(wallet, rpc.as_mut(), self.settings.prover.pa2.as_ref().map(|c| c.exe.as_path()));
        let sp = self.settings.stake_prover.clone().map(stake_prover::StakeProver::sa2);
        let held = self.held.clone();
        self.lock.run(pass, |p| {
            let keys = unlock_with(held.as_ref(), wallet, p)?;
            sync(wallet, rpc.as_mut())?;
            stake::refresh_bonds(wallet, rpc.as_mut(), path)?;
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
        if let Some(run) = self.free_reg.take() {
            run.cancel.store(true, Ordering::Relaxed);
        }
        self.yield_tidy();
        self.requeue_proving();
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
        out.push(Event::Tidy(String::new()));
        out.push(Event::Wallet(None));
        out.push(Event::Contacts { shown: Vec::new(), all: Vec::new() });
        out.push(Event::Sync(SyncStatus::Idle));
    }

    /// Put the queued payment being proved back at the front of the queue, saved, and make sure
    /// its proof is never submitted. One whose inputs this wallet already saw spent or pending
    /// reached the node and stays sent.
    fn requeue_proving(&mut self) {
        let (Some(job), Some(o)) = (self.job.as_mut(), self.open.as_mut()) else { return };
        let Some(q) = job.queued.take() else { return };
        job.discard = true;
        let scan = o.wallet.scan_mut();
        let sent = job.prepared.inputs.iter().any(|c| {
            scan.pending.iter().any(|p| p.inputs.contains(c)) || scan.notes.iter().any(|n| &n.commitment == c && n.spent_height.is_some())
        });
        if sent {
            return;
        }
        scan.queued_sends.insert(0, q);
        if let Err(e) = o.wallet.save(&o.path) {
            crate::log::line(&format!("queued payment not saved at sign-out: {e}"));
        }
    }

    /// Whether the idle lock waits: while a payment is proved (the job needs the open wallet to
    /// record it) and while queued payments wait to go out with the keys held since sign-in, until
    /// the oldest has waited [`QUEUE_RECONFIRM_SECS`]. The queue stays for the next sign-in.
    fn lock_waits(&self) -> bool {
        let now = (self.unix_clock)();
        let queued = self.held.is_some()
            && !self.queue_held
            && self.open.as_ref().is_some_and(|o| {
                let q = &o.wallet.scan().queued_sends;
                !q.is_empty() && q.iter().all(|s| s.created_unix.saturating_add(QUEUE_RECONFIRM_SECS) > now)
            });
        self.user_proving() || queued
    }

    /// Sign out if no command arrived for the idle period, unless [`Self::lock_waits`]: then
    /// right after the last queued payment is submitted.
    fn auto_lock(&mut self, now: Instant, out: &mut Vec<Event>) {
        let (Some(idle), Some(last)) = (self.idle_lock, self.last_activity) else { return };
        if self.open.is_none() || self.lock_waits() || now.saturating_duration_since(last) < idle {
            return;
        }
        self.yield_tidy();
        self.sign_out(out);
        let mins = idle.as_secs() / 60;
        out.push(Event::Done {
            op: Op::AutoLock,
            result: Ok(format!("Signed out after {mins} minutes without activity. The wallet's decryption key was wiped from memory. Sign in to continue.")),
        });
    }

    /// Hold the keys unsealed for the open wallet for the session, as every sign-in does: the
    /// first sync finds new payments with them, sign-out and the idle lock wipe them. Auto attest
    /// resumes when it was on. Returns what to add to the message.
    fn hold(&mut self, held: Held, now: Instant, out: &mut Vec<Event>) -> String {
        let Some(o) = self.open.as_mut() else { return String::new() };
        o.keys = Some(held.keys.clone());
        let foreign = stake::set_aside_foreign_files(&o.wallet, &o.path);
        if !matches!(foreign, Ok(false)) {
            crate::log::line(&format!("staking: files of another wallet file set aside: {foreign:?}"));
        }
        // It ran here before; in a wallet file from elsewhere the choice counts as the default.
        let resume = o.wallet.staking().auto_attest && stake::daemon_log_path(&o.path).exists() && !matches!(foreign, Ok(true));
        if matches!(foreign, Ok(true)) {
            self.stop_daemon();
            // Without its files the wallet may have missed rewards.
            if let Some(o) = self.open.as_mut().filter(|o| !o.wallet.staking().bonds.is_empty()) {
                o.wallet.scan_mut().reset();
            }
        }
        self.held = Some(held);
        self.warm_prover();
        // Payments queued long ago wait until the user confirms them again.
        let old = |q: &z0_wallet::scan::QueuedSend| q.created_unix.saturating_add(QUEUE_RECONFIRM_SECS) < unix_now();
        self.queue_held = self.open.as_ref().is_some_and(|o| o.wallet.scan().queued_sends.iter().any(old));
        if self.queue_held {
            out.push(Event::QueueHeld(true));
        }
        if !resume || self.daemon.is_some() {
            return match self.default_attest(now) {
                Some(Err(e)) => format!(" Auto attest could not start: {e}."),
                _ => String::new(),
            };
        }
        match self.start_daemon(now) {
            Ok(_) => " Auto attest resumed.".into(),
            Err(e) => format!(" Auto attest could not start: {e}."),
        }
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

    /// Whether a payment is being proved or a stake is running, background merges included.
    pub fn is_proving(&self) -> bool {
        self.user_proving() || !self.tidy.is_empty()
    }

    /// [`Self::is_proving`] apart from the background merges.
    fn user_proving(&self) -> bool {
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
        let inputs = self.send_inputs();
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
        let info = node_info(self.provider.connect(&self.settings.node)?.as_mut())?;
        let o = self.open.as_ref().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let floor = z0_wallet::fee_floor(&o.wallet, &info, inputs)?;
        let need = req.amount.saturating_add(req.fee).saturating_add(floor);
        if inputs < 2 {
            let blocked = self.settings.prover.merge_blocked().and_then(|why| several_notes_blocked(o.wallet.scan(), need, &why));
            return blocked.map_or(Ok(None), Err);
        }
        let merge = plan_for_payment(o.wallet.scan(), need, inputs, self.merge_inputs()).is_ok_and(|p| !p.groups.is_empty());
        Ok(merge.then_some(need))
    }

    /// Notes per merge: 8 on main and test when the prover has the memory, else 4 (dev pins 4);
    /// at least 2 ([`ProverConfig::several_inputs`]).
    fn merge_inputs(&self) -> usize {
        self.send_inputs().max(2)
    }

    /// Notes one payment may spend before small notes are merged for it: as many as a merge.
    fn send_inputs(&self) -> usize {
        self.settings.prover.several_inputs(crate::model::merge_inputs_for(&self.network))
    }

    /// The open wallet's views with what Send can send in merges of this machine's size (the
    /// view assumes the network's full merges).
    fn fit_views(&self, out: &mut [Event]) {
        let Some(o) = &self.open else { return };
        let m = self.merge_inputs();
        if m == crate::model::merge_inputs_for(o.wallet.network()) {
            return;
        }
        let amount = crate::model::mergeable(o.wallet.scan(), o.wallet.network(), m);
        let largest = crate::model::payable(o.wallet.scan(), self.send_inputs());
        for e in out.iter_mut() {
            if let Event::Wallet(Some(v)) = e {
                v.mergeable = amount;
                v.largest_spendable = largest;
            }
        }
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
        let inputs = self.send_inputs();
        match self.prepare_and_prove_with(&req, inputs, &opts, held.keys, out) {
            Ok(()) => {
                if let Some(j) = self.job.as_mut() {
                    j.queued = Some(q);
                }
            }
            Err(e) => out.push(Event::Send(SendStatus::Failed(e.to_string()))),
        }
    }

    /// Make way for what the user asked for (a payment, a stake): the registration the sign-in
    /// started is stopped (or submitted, if its proof is done). A payment registers the address
    /// instead; otherwise a later payment does.
    fn yield_registration(&mut self, keep_prep: bool, out: &mut Vec<Event>) {
        self.yield_tidy();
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

    /// Register the short address with proof of work while the wallet has no coins to pay for
    /// it: once a session, on another thread, with automatic registration on. A wallet with
    /// spendable notes registers with its first payment instead.
    fn tick_free_registration(&mut self) {
        if let Some(run) = &self.free_reg {
            let done = run.result.lock().unwrap_or_else(|e| e.into_inner()).take();
            match done {
                None => return,
                Some(Ok(Some(id))) => crate::log::line(&format!("free registration submitted: {id}")),
                Some(Ok(None)) => {}
                Some(Err(e)) => crate::log::line(&format!("free registration failed: {e}")),
            }
            self.free_reg = None;
            return;
        }
        if !self.settings.auto_register {
            return;
        }
        let Some(o) = self.open.as_ref() else { return };
        let Some(short) = o.wallet.short_address(0) else { return };
        if self.free_reg_tried.as_deref() == Some(short.as_str()) || self.reg_ready.as_deref() == Some(short.as_str()) {
            return;
        }
        let scan = o.wallet.scan();
        if scan.notes.iter().any(|n| scan.is_spendable(n)) {
            return;
        }
        let Ok(connector) = self.provider.connector(&self.settings.node) else { return };
        let (chain, capability, headers) = (o.wallet.chain_id(), o.wallet.capability().to_vec(), scan.headers.clone());
        let run = FreeRegRun { cancel: Arc::new(AtomicBool::new(false)), result: Arc::new(Mutex::new(None)) };
        let (cancel, result) = (run.cancel.clone(), run.result.clone());
        std::thread::spawn(move || {
            let r = connector().and_then(|mut rpc| z0_wallet::free_register_checked(&chain, &capability, &headers, rpc.as_mut(), &cancel, &mut |_, _| {}));
            *result.lock().unwrap_or_else(|e| e.into_inner()) = Some(r.map_err(|e| e.to_string()));
        });
        self.free_reg = Some(run);
        self.free_reg_tried = Some(short);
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

    /// Nothing is being proved and the prover is usable (a background merge stops for it).
    fn ready_to_send(&mut self) -> Result<(), WalletError> {
        self.yield_tidy();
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
        // A short address is resolved by the node's registry (and checked against its handle),
        // also when it is saved as a contact.
        let short = |a: &str| z0_wallet::address::short::is_short_address(a.trim());
        let saved_short = self.open.as_ref().is_some_and(|o| o.book.contacts().iter().any(|c| c.label.eq_ignore_ascii_case(recipient.trim()) && short(&c.capability)));
        if short(recipient) || saved_short {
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
        let end = Some(Instant::now() + self.sync_step);
        let mut behind = false;
        let prepared = (|| {
            behind = sync_until(wallet, rpc.as_mut(), end)?.partial || receive_until(wallet, &keys, rpc.as_mut(), end)?.left > 0;
            if behind {
                return Err(WalletError::Format(STILL_CHECKING.into()));
            }
            prepare_send_with(wallet, &keys, rpc.as_mut(), req, max_inputs.max(MAX_INPUTS), opts)
        })();
        // Saved after a failed attempt too: the set asked of a public node is kept.
        let _ = o.wallet.save(&o.path);
        if behind {
            self.sched.request_now(Instant::now());
        }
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
                Arc::new(move |p: &PreparedSend, cancel: &AtomicBool| prove(&cfg, &p.prover_input, &mut |_| {}, cancel).map_err(|e| cfg.explain_failure(e, p.inputs.len())))
            }
        }
    }

    /// Prove with the suite the node accepts now: after a payment suite fork that is the new one.
    fn follow_fork(&mut self) {
        if self.settings.fork_pa2.is_empty() || self.prove_override.is_some() {
            return;
        }
        if let Ok(mut rpc) = self.provider.connect(&self.settings.node) {
            let _ = z0_wallet::follow_node_among(&mut self.settings.prover, &mut self.settings.fork_pa2, rpc.as_mut());
        }
    }

    /// Start the prover thread for a prepared payment.
    fn start_prove(&mut self, prepared: PreparedSend, out: &mut Vec<Event>) -> Result<(), WalletError> {
        self.job = Some(self.spawn_prove(prepared, None)?);
        out.push(Event::Send(SendStatus::Proving { elapsed_secs: 0, percent: 0 }));
        Ok(())
    }

    /// The prover thread of `prepared`: on `seat`, else on this process's prover.
    fn spawn_prove(&mut self, mut prepared: PreparedSend, seat: Option<Arc<Pa2Seat>>) -> Result<ProveJob, WalletError> {
        self.follow_fork();
        let input = std::mem::replace(&mut prepared.prover_input, Zeroizing::new(Vec::new()));
        let (cancel, progress) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(None)));
        let (c, pr, cfg, inputs) = (cancel.clone(), progress.clone(), self.settings.prover.clone(), prepared.inputs.len());
        let thread = match self.prove_override.clone() {
            Some(over) => {
                // the override sees the statement and context too (a test double binds both)
                let job = proving_copy(&prepared, input);
                std::thread::Builder::new().name("z0-wallet-prover".into()).spawn(move || over(&job, &c))
            }
            None => std::thread::Builder::new().name("z0-wallet-prover".into()).spawn(move || {
                let mut report = |p: &ProveProgress| *pr.lock().unwrap() = Some(p.clone());
                match seat {
                    Some(seat) => seat.prove(&input, &mut report, &c),
                    None => prove(&cfg, &input, &mut report, &c),
                }
                .map_err(|e| cfg.explain_failure(e, inputs))
            }),
        }
        .map_err(WalletError::Io)?;
        Ok(ProveJob { thread, cancel, progress, prepared, last_report: 0, automatic: false, prep: false, seat: None, queued: None, discard: false })
    }

    /// Make a note of exactly `amount` atoms by paying this wallet. When more than
    /// [`EXACT_MAX_INPUTS`] notes (fewer when the prover's memory is smaller) would be needed,
    /// merge notes first on the merge thread.
    fn make_exact_note(&mut self, amount: u64, pass: Secret, out: &mut Vec<Event>) -> Result<(), WalletError> {
        let own = self.open.as_ref().map(|o| o.wallet.address()).ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let (req, _) = self.send_request(&own, &crate::format::amount(amount).replace(',', ""), "0")?;
        let info = node_info(self.provider.connect(&self.settings.node)?.as_mut())?;
        let o = self.open.as_ref().expect("checked");
        let inputs = self.settings.prover.several_inputs(EXACT_MAX_INPUTS);
        // The fee floor of the largest exact payment, so that the merges leave room for it.
        let floor = z0_wallet::fee_floor(&o.wallet, &info, inputs)?;
        let need = req.amount.saturating_add(req.fee).saturating_add(floor);
        if let Some(e) = self.settings.prover.merge_blocked().filter(|_| inputs < 2).and_then(|why| several_notes_blocked(o.wallet.scan(), need, &why)) {
            return Err(e);
        }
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
        let merge_inputs = self.merge_inputs();
        let warning = self.settings.prover.memory_warning(merge_inputs.max(inputs));
        let mut open = self.open.take().ok_or_else(|| WalletError::Format("no wallet is open".into()))?;
        let exact = open.wallet.capability() == req.recipient.as_slice();
        let (lock, prove_one, poll) = (self.lock.clone(), self.prove_fn(), self.merge_poll.as_secs().max(1));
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
                    let mut round_notes = 0;
                    consolidate_for_payment_with(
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
                        &mut |e| {
                            let _ = tx.send(crate::model::merge_step(e, &mut round_notes));
                        },
                        // called between polls too: the place to stop while waiting for finality
                        &mut |w| if c.load(Ordering::Relaxed) { Err(cancelled()) } else { w.save(&path) },
                        poll,
                        3 * 3600,
                    )?;
                    let _ = tx.send("The combined payments are confirmed: building the payment.".into());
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
                let mut text = if exact {
                    "Combining smaller payments first to make the exact note. Each step is one proof.".to_string()
                } else {
                    "No single payment you received covers this amount, so the wallet first combines smaller ones. Each step is one proof; the payment is sent once they confirm.".to_string()
                };
                if let Some(w) = warning {
                    text.push_str(&format!(" This computer is short of memory: {w}."));
                }
                out.push(Event::Send(SendStatus::Consolidating(text)));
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
        let Ok((mut open, r)) = job.thread.join() else {
            // the wallet was on that thread: signed out
            out.push(Event::Wallet(None));
            out.push(Event::Send(SendStatus::Failed("the merge thread panicked. Sign in again".into())));
            return;
        };
        if job.discard {
            return;
        }
        if self.apply_attest_off(&open.path, &mut open.wallet) && open.wallet.save(&open.path).is_ok() {
            self.attest_off_saved();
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
            Ok(_) if job.discard => SendStatus::Cancelled,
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

    /// Stop the background merges (their proofs are dropped; nothing was submitted) and let
    /// their provers and the prover slot go.
    fn yield_tidy(&mut self) {
        for job in std::mem::take(&mut self.tidy) {
            job.cancel.store(true, Ordering::Relaxed);
            let _ = job.thread.join();
        }
        self.end_tidy_round();
    }

    fn end_tidy_round(&mut self) {
        self.tidy_seats.clear();
        self.tidy_slot = None;
    }

    /// Submit the background merges whose proofs are made, and start the next ones at once.
    fn poll_tidy(&mut self, now: Instant, out: &mut Vec<Event>) {
        if !self.tidy.iter().any(|j| j.thread.is_finished()) {
            return;
        }
        let (done, proving): (Vec<ProveJob>, Vec<ProveJob>) = std::mem::take(&mut self.tidy).into_iter().partition(|j| j.thread.is_finished());
        self.tidy = proving;
        for job in done {
            let cancelled = job.cancel.load(Ordering::Relaxed);
            let r = job.thread.join().unwrap_or_else(|_| Err(WalletError::Format("the prover thread panicked".into())));
            let r = match r {
                Ok(_) if cancelled || job.discard => Ok(()),
                Ok(proof) => {
                    self.tidy_secs = Some(proof.elapsed.as_secs().max(1));
                    self.submit_proof(&job.prepared, &proof).map(|_| ())
                }
                Err(_) if cancelled => Ok(()),
                Err(e) => Err(e),
            };
            if let Err(e) = r {
                crate::log::line(&format!("background merge failed: {e}"));
                self.tidy_pause = Some(now + TIDY_RETRY);
            }
        }
        if let Some(o) = &self.open {
            out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
        }
        self.try_tidy(now, out);
        if self.tidy.is_empty() {
            self.end_tidy_round();
        }
        out.push(Event::Tidy(self.tidy_text()));
    }

    /// Background merges of `inputs` notes proved at once ([`crate::tidy::parallel`]): by the
    /// free memory and the cores, one on a graphics card and with the OpenVM prover.
    fn tidy_width(&self, inputs: usize) -> usize {
        let cpu = self.prove_override.is_some()
            || self.settings.prover.pa2.as_ref().is_some_and(|p| self.settings.prover.device.as_deref() == Some("cpu") || z0_wallet::prover::prover_info(p).is_ok_and(|i| i.backend == "cpu"));
        if !cpu {
            return 1;
        }
        crate::tidy::parallel(self.settings.prover.memory_limit.or_else(self.free_memory), self.cores, inputs)
    }

    /// Provers of their own for `n` merges side by side, each with its share of the cores
    /// (none for one merge: it runs on this process's prover with all of them).
    fn seats_for(&self, n: usize) -> Vec<Arc<Pa2Seat>> {
        if n < 2 || self.prove_override.is_some() {
            return Vec::new();
        }
        let cfg = ProverConfig { threads: Some((self.cores / n).max(1)), device: Some("cpu".into()), ..self.settings.prover.clone() };
        Pa2Seat::seats(&cfg, n, &[], Duration::ZERO, &ProverSlot::none()).unwrap_or_default()
    }

    /// Start the next background merges ([`crate::tidy`]), as many as may be proved at once,
    /// when the wallet is signed in with its keys held, nobody used it for the idle time,
    /// nothing else is proved, queued or prepared, and the prover slot is free.
    fn try_tidy(&mut self, now: Instant, out: &mut Vec<Event>) {
        let s = self.settings.tidy.clone();
        let idle = Duration::from_secs(u64::from(s.idle_secs));
        let (Some(o), Some(held)) = (self.open.as_ref(), self.held.clone()) else { return };
        if !s.enabled || self.user_proving() || self.prep.is_some() || self.tidy_pause.is_some_and(|t| now < t) {
            return;
        }
        if self.last_activity.is_some_and(|t| now.saturating_duration_since(t) < idle) || (self.settings.prover.pa2.is_none() && self.prove_override.is_none()) {
            return;
        }
        if !o.wallet.scan().queued_sends.is_empty() || !o.wallet.staking().stake_queue.is_empty() {
            return;
        }
        let reserved = bond_notes();
        let merge_inputs = self.merge_inputs();
        let proving: Vec<Vec<String>> = self.tidy.iter().map(|j| j.prepared.inputs.clone()).collect();
        let groups = crate::tidy::next_merges(o.wallet.scan(), &reserved, merge_inputs, &proving);
        // The width of a round is set when it starts, with the memory free then.
        let width = if self.tidy.is_empty() { self.tidy_width(merge_inputs) } else { self.tidy_seats.len().max(1) };
        let room = width.saturating_sub(self.tidy.len());
        if groups.is_empty() || room == 0 {
            return;
        }
        let Ok(mut rpc) = self.provider.connect(&self.settings.node) else { return };
        if self.tidy.is_empty() {
            let Ok(Some(slot)) = ProverSlot::from_env().try_acquire() else { return };
            self.tidy_slot = Some(slot);
            self.tidy_seats = self.seats_for(width);
        }
        let pa2 = self.settings.prover.pa2.as_ref().map(|c| c.exe.clone());
        let o = self.open.as_mut().expect("checked");
        bind_owner(&mut o.wallet, rpc.as_mut(), pa2.as_deref());
        for group in groups.into_iter().take(room) {
            let o = self.open.as_mut().expect("checked");
            let prepared = (|| {
                let floor = z0_wallet::fee_floor(&o.wallet, &node_info(rpc.as_mut())?, group.len())?;
                let req = merge_request(&o.wallet, &group, 0, floor)?;
                z0_wallet::send::prepare_send_notes(&o.wallet, &held.keys, rpc.as_mut(), &req, group.clone())
            })();
            let seat = (0..self.tidy_seats.len()).find(|i| !self.tidy.iter().any(|j| j.seat == Some(*i)));
            match prepared.and_then(|p| self.spawn_prove(p, seat.map(|i| self.tidy_seats[i].clone()))) {
                Ok(mut job) => {
                    job.automatic = true;
                    job.seat = seat;
                    self.tidy.push(job);
                }
                Err(e) => {
                    crate::log::line(&format!("background merge not started: {e}"));
                    self.tidy_pause = Some(now + TIDY_RETRY);
                    break;
                }
            }
        }
        if let Some(o) = &self.open {
            let _ = o.wallet.save(&o.path);
        }
        if self.tidy.is_empty() {
            self.end_tidy_round();
        }
        out.push(Event::Tidy(self.tidy_text()));
    }

    /// The Balance page's line about the background merges: what they combine into what, and
    /// about how long that takes with this machine's proof time and the wait for each round
    /// to be final.
    fn tidy_text(&self) -> String {
        let Some(o) = &self.open else { return String::new() };
        let scan = o.wallet.scan();
        let merge_inputs = self.merge_inputs();
        let proving: Vec<usize> = self.tidy.iter().map(|j| j.prepared.inputs.len()).collect();
        let lag = scan.cursor().map_or(0, |c| c.height).saturating_sub(scan.spendable_height());
        let pace = crate::tidy::Pace {
            parallel: if self.tidy.is_empty() { self.tidy_width(merge_inputs) } else { self.tidy_seats.len().max(self.tidy.len()) },
            prove_secs: self.tidy_secs.unwrap_or(crate::tidy::MERGE_PROVE_SECS),
            confirm_secs: (lag + 1) * BLOCK_SECS,
        };
        crate::tidy::status(crate::tidy::outlook(scan, &bond_notes(), self.settings.tidy.enabled, merge_inputs, &proving, &pace))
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
        self.requeue_proving();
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
    fn open_wallet(&mut self, path: PathBuf, mut wallet: Wallet, now: Instant, out: &mut Vec<Event>) -> Result<Vec<String>, WalletError> {
        // The daemon attests for one wallet: another one signed in stops it.
        if self.daemon.as_ref().is_none_or(|d| d.wallet_path() != path.as_path()) {
            self.stop_daemon();
        }
        self.elsewhere = None;
        if self.apply_attest_off(&path, &mut wallet) && wallet.save(&path).is_ok() {
            self.attest_off_saved();
        }
        self.provider.resume();
        self.local_due = now;
        self.held = None;
        self.prep = None;
        self.bonds_searched = false;
        self.registry_seen = None;
        self.registry_error = None;
        self.reused.clear();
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
        let mut out = self.handle_command(cmd, now);
        self.fit_views(&mut out);
        out
    }

    fn handle_command(&mut self, cmd: Command, now: Instant) -> Vec<Event> {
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
                    let (wallet, held, bonds) = self.lock.run(pass, |p| {
                        let mut w = with_form(&form, |f| Wallet::restore_from_phrase_as(&network, phrase.as_str(), p, kdf, birthday, f))?;
                        let keys = w.unlock(p)?;
                        // Bond keys derive from the phrase's keys: re-find bonds in the public
                        // registry (best effort; `recover-bonds` can run later).
                        let mut bonds = 0;
                        if let Ok(mut rpc) = provider.connect(node) {
                            bind_owner(&mut w, rpc.as_mut(), pa2.as_deref());
                            bonds = stake::recover_bonds(&mut w, &keys, rpc.as_mut(), &path).unwrap_or(0);
                        }
                        w.save_new(&path)?;
                        let held = Held::new(&w, keys, p);
                        Ok::<_, WalletError>((w, held, bonds))
                    })?;
                    self.open_wallet(path, wallet, now, &mut out)?;
                    let mut msg = match bonds {
                        0 => "Wallet restored from its recovery phrase. Syncing to find its payments.".to_string(),
                        1 => "Wallet restored from its recovery phrase. 1 bond recovered. Syncing to find its payments.".to_string(),
                        n => format!("Wallet restored from its recovery phrase. {n} bonds recovered. Syncing to find its payments."),
                    };
                    msg.push_str(&self.hold(held, now, &mut out));
                    Ok::<_, WalletError>(msg)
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
                    let notices = self.open_wallet(path, wallet, now, &mut out)?;
                    let mut msg = if notices.is_empty() { "Signed in.".to_string() } else { format!("Signed in. {}.", notices.join(". ")) };
                    msg.push_str(&self.hold(held, now, &mut out));
                    Ok::<_, WalletError>(msg)
                })();
                out.push(Event::Done { op: Op::SignIn, result: r.map_err(|e| e.to_string()) });
            }
            Command::SignOut => {
                self.requeue_proving();
                let queued = self.open.as_ref().is_some_and(|o| !o.wallet.scan().queued_sends.is_empty());
                self.sign_out(&mut out);
                // Bonds that attest go on without the wallet, and need the node.
                if self.daemon.is_none() {
                    self.provider.rest();
                    self.local = LocalNode::default();
                    out.push(Event::Local(self.local.clone()));
                }
                if queued {
                    out.push(Event::Done { op: Op::SignOut, result: Ok("Signed out. The queued payments wait for the next sign-in.".into()) });
                }
            }
            Command::SyncNow => {
                // Search the whole registry again too.
                self.registry_seen = None;
                self.sched.request_now(now);
            }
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
            Command::SetTidy(on) => {
                self.settings.tidy.enabled = on;
                if !on {
                    self.yield_tidy();
                    out.push(Event::Tidy(self.tidy_text()));
                }
                let r = self.persist().map(|()| "Settings saved.".to_string());
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Done { op: Op::Settings, result: r.map_err(|e| e.to_string()) });
            }
            Command::SetAutoRegister(on) => {
                self.settings.auto_register = on;
                let r = self.persist().map(|()| "Settings saved.".to_string());
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Done { op: Op::Settings, result: r.map_err(|e| e.to_string()) });
            }
            Command::SetExplorer(url) => {
                let url = url.trim().trim_end_matches('/');
                let r = if crate::explorer_link(url, &"0".repeat(64)).is_none() {
                    Err("The explorer address must start with https:// or http://".to_string())
                } else {
                    self.settings.explorer = if url.is_empty() { crate::EXPLORER_URL.into() } else { url.into() };
                    self.persist().map(|()| "Settings saved.".to_string()).map_err(|e| e.to_string())
                };
                out.push(Event::Settings(self.settings.clone()));
                out.push(Event::Done { op: Op::Settings, result: r });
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
            Command::DismissPeersNotice => {
                self.settings.peers_notice = false;
                if let Err(e) = self.persist() {
                    out.push(Event::Done { op: Op::Settings, result: Err(e.to_string()) });
                }
                out.push(Event::Settings(self.settings.clone()));
            }
            Command::DismissAttestNotice => {
                self.settings.attest_notice = false;
                if let Err(e) = self.persist() {
                    out.push(Event::Done { op: Op::Settings, result: Err(e.to_string()) });
                }
                out.extend(self.stake_event());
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
                let r = self.attest_off();
                out.extend(self.stake_event());
                out.push(Event::Done { op: Op::Stake, result: r.map_err(|e| e.to_string()) });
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
            Command::PairVoter { code, pass } => {
                let r = self.change_pairing(pass, |_, wallet, key| {
                    let c = voter_code(&code)?;
                    Pairing::new(&c).save(wallet, key)?;
                    Ok(format!("Paired with the voter at {}. It votes from the next week.", c.address))
                });
                out.push(Event::Done { op: Op::Stake, result: r.map_err(|e| e.to_string()) });
                out.extend(self.stake_event());
            }
            Command::UnpairVoter { pass } => {
                let r = self.change_pairing(pass, |_, wallet, _| match std::fs::remove_file(pairing_path(wallet)) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                    _ => Ok("Voter removed. This wallet votes with its own keys from the next week.".to_string()),
                });
                out.push(Event::Done { op: Op::Stake, result: r.map_err(|e| e.to_string()) });
                out.extend(self.stake_event());
            }
            Command::CreateVoterSetup { address, path, pass } => {
                let r = self.change_pairing(pass, |w, wallet, key| {
                    refuse_existing(&path)?;
                    ensure_parent(&path)?;
                    let (setup, pairing) = VoterSetup::create(&w.chain_id(), &address)?;
                    setup.write(&path)?;
                    drop(setup);
                    pairing.save(wallet, key)?;
                    Ok(format!("Voter setup saved to {}. Start z0d with --voter {address} --voter-setup and this file; z0d removes it.", path.display()))
                });
                out.push(Event::Done { op: Op::Stake, result: r.map_err(|e| e.to_string()) });
                out.extend(self.stake_event());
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
        let (wallet, held, backup_result, phrase) = self.lock.run(pass, |p| {
            let (mut w, phrase) = with_form(&form, |f| Wallet::create_with_phrase_as(&network, p, kdf, f))?;
            w.scan_mut().created_unix = z0_wallet::node::now_unix();
            w.save_new(&path)?;
            let b = backup.as_ref().map(|(b, k)| write_backup_files(&w, p, b, k).map(|()| (b.clone(), k.clone())));
            let held = Held::new(&w, w.unlock(p)?, p);
            Ok::<_, WalletError>((w, held, b, phrase))
        })?;
        self.open_wallet(path, wallet, now, out)?;
        // "Write down your 24 words", with a short quiz (shown once; Settings shows it again).
        out.push(Event::Phrase { words: phrase.split(' ').map(str::to_string).collect(), quiz: true });
        let mut msg = match backup_result {
            None => "Wallet created. Export a backup from Settings and store it offline.".into(),
            Some(Ok((b, k))) => format!("Wallet created. Backup written to {} and recovery key to {}. Store them offline, in different places.", b.display(), k.display()),
            Some(Err(e)) => format!("Wallet created, but the backup was not written ({e}). Export one from Settings."),
        };
        msg.push_str(&self.hold(held, now, out));
        Ok(msg)
    }

    fn restore(&mut self, path: PathBuf, backup: &Path, recovery_key: &Path, pass: Secret, now: Instant, out: &mut Vec<Event>) -> Result<String, WalletError> {
        refuse_existing(&path)?;
        let file = BackupFile::from_json(&std::fs::read(backup)?)?;
        let key = read_recovery_key(recovery_key)?;
        ensure_parent(&path)?;
        let kdf = self.kdf;
        let (provider, node) = (&mut self.provider, &self.settings.node);
        let pa2 = self.settings.prover.pa2.as_ref().map(|c| c.exe.clone());
        let (wallet, held, bonds) = self.lock.run(pass, |p| {
            let mut w = Wallet::restore(&file, key, p, kdf)?;
            let keys = w.unlock(p)?;
            // Bonds are derived from the restored keys: find them in the public registry
            // (best effort: the node may be offline; `recover-bonds` can run later).
            let mut bonds = 0;
            if let Ok(mut rpc) = provider.connect(node) {
                bind_owner(&mut w, rpc.as_mut(), pa2.as_deref());
                if let Ok(n) = stake::recover_bonds(&mut w, &keys, rpc.as_mut(), &path) {
                    bonds = n;
                }
            }
            w.save_new(&path)?;
            let held = Held::new(&w, keys, p);
            Ok::<_, WalletError>((w, held, bonds))
        })?;
        self.open_wallet(path, wallet, now, out)?;
        let mut msg = match bonds {
            0 => "Wallet restored. Syncing to find its notes".to_string(),
            1 => "Wallet restored with 1 bond. Syncing to find its notes and claims".to_string(),
            n => format!("Wallet restored with {n} bonds. Syncing to find its notes and claims"),
        };
        msg.push_str(&self.hold(held, now, out));
        Ok(msg)
    }

    /// Run whatever is due: a sync when a wallet is open, otherwise a node status check.
    pub fn tick(&mut self, now: Instant) -> Vec<Event> {
        let mut out = self.tick_events(now);
        self.fit_views(&mut out);
        out
    }

    fn tick_events(&mut self, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        self.poll_job(&mut out);
        self.poll_tidy(now, &mut out);
        self.poll_merges(&mut out);
        self.poll_stake(&mut out);
        if std::mem::take(&mut self.attest_notice) {
            out.push(Event::Done { op: Op::Stake, result: Ok(ATTEST_NOTICE.into()) });
        }
        self.auto_lock(now, &mut out);
        self.step_daemon(now, &mut out);
        self.check_local(now, &mut out);
        if !self.sched.is_due(now) {
            return out;
        }
        self.sched.started();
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
                let step_end = Some(Instant::now() + self.sync_step);
                self.checking = false;
                let r = match conn.as_mut() {
                    Ok(rpc) => sync_until(&mut o.wallet, rpc.as_mut(), step_end),
                    Err(e) => Err(std::mem::replace(e, WalletError::Format(String::new()))),
                };
                match r {
                    Ok(rep) if rep.partial => {
                        // Caught up part of the way: keep it and go on at once.
                        new_chain = rep.new_chain;
                        o.keys = keys;
                        if let Err(e) = o.wallet.save(&o.path) {
                            out.push(Event::Sync(SyncStatus::Failed(format!("could not save the wallet file: {e}"))));
                        }
                        out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
                        self.catching_up = true;
                        true
                    }
                    Ok(rep) => {
                        new_chain = rep.new_chain;
                        let mut changed = rep.scanned_blocks > 0 || rep.rewound_blocks > 0 || rep.new_chain;
                        let mut received = Ok(());
                        // Search for payments first, a step at a time: a wallet away for long, or
                        // a restored one, has thousands of blocks to download for it.
                        if let (Some(k), Ok(rpc)) = (keys.as_ref().or(held.as_ref()), conn.as_mut()) {
                            bind_owner(&mut o.wallet, rpc.as_mut(), pa2.as_deref());
                            match receive_until(&mut o.wallet, k, rpc.as_mut(), step_end) {
                                Ok(r) if r.left > 0 => {
                                    o.keys = keys;
                                    let status = match o.wallet.save(&o.path) {
                                        Ok(()) => SyncStatus::Checking { blocks: r.left },
                                        Err(e) => SyncStatus::Failed(format!("could not save the wallet file: {e}")),
                                    };
                                    out.push(Event::Node(NodeStatus::Online { network: o.wallet.network().into(), height: rep.tip_height }));
                                    out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
                                    out.push(Event::Sync(status));
                                    self.checking = true;
                                    self.sched.finished(Instant::now().max(now), true);
                                    self.sched.request_now(Instant::now());
                                    if new_chain {
                                        self.drop_chain_files();
                                    }
                                    return out;
                                }
                                Ok(r) => changed |= r.new_notes > 0 || r.spent_found > 0 || r.nullifiers_learned > 0,
                                // What was found before the error counts.
                                Err(e) => {
                                    changed = true;
                                    received = Err(e);
                                }
                            }
                        }
                        if let (Some(keys), Ok(rpc)) = (&keys, conn.as_mut()) {
                            let (w, path, rpc) = (&mut o.wallet, &o.path, rpc.as_mut());
                            top_up_claims(w, rpc, |w, e| stake::top_up_open_bonds(w, keys, path, e));
                            if let Some(prover) = &register {
                                registration = registration_with_funds(w, keys, rpc, prover.as_ref(), &fork);
                            }
                            changed = true;
                        }
                        let signed_in = keys.is_some() || held.is_some();
                        let status = sync_status(&rep, &received, signed_in, o.wallet.scan().undecrypted.len());
                        if let Err(e) = &received {
                            let line = format!("receive failed: {e}");
                            if self.receive_error.as_deref() != Some(line.as_str()) {
                                crate::log::line(&line);
                            }
                            self.receive_error = Some(line);
                        } else {
                            self.receive_error = None;
                        }
                        let saved = if changed { o.wallet.save(&o.path) } else { Ok(()) };
                        match conn.as_mut().ok().and_then(|rpc| peerless(rpc.as_mut())) {
                            Some(text) => out.push(Event::Node(NodeStatus::Problem(text))),
                            None => out.push(Event::Node(NodeStatus::Online { network: o.wallet.network().into(), height: rep.tip_height })),
                        }
                        out.push(Event::Wallet(Some(WalletView::new(&o.wallet, &o.path))));
                        match saved {
                            Ok(()) => out.push(Event::Sync(status)),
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
            self.drop_chain_files();
        }
        if ok && registration.is_none() {
            self.tick_free_registration();
        }
        if let Some(prepared) = registration {
            if self.start_prove(prepared, &mut out).is_ok() {
                if let Some(job) = self.job.as_mut() {
                    job.automatic = true;
                }
            }
        }
        self.sched.finished(Instant::now().max(now), ok);
        if std::mem::take(&mut self.catching_up) {
            self.sched.request_now(Instant::now());
            return out;
        }
        if ok {
            self.run_queued(&mut out);
        }
        if ok && self.prep.is_some() {
            self.try_prepare(&mut out);
        }
        if ok {
            self.try_tidy(now, &mut out);
            if self.open.is_some() && self.tidy.is_empty() {
                out.push(Event::Tidy(self.tidy_text()));
            }
        }
        out
    }

    /// The staking journals belong to the earlier chain too.
    fn drop_chain_files(&mut self) {
        self.stop_daemon();
        if let Some(o) = &self.open {
            let _ = stake::set_aside_chain_files(&o.path);
        }
    }

    /// Whether the next [`tick`](Self::tick) syncs the open wallet, which can take a while: to
    /// be shown before it runs. Steps of a payment search keep their own status.
    fn sync_begins(&self, now: Instant) -> bool {
        self.open.is_some() && !self.checking && self.sched.is_due(now)
    }

    /// How long the worker thread may wait for a command before calling [`tick`](Self::tick).
    pub fn wait(&self, now: Instant) -> Duration {
        let mut wait = self.sched.wait(now).unwrap_or(Duration::from_secs(3600));
        if let (Some(idle), Some(last), Some(_), false) = (self.idle_lock, self.last_activity, &self.open, self.lock_waits()) {
            wait = wait.min((last + idle).saturating_duration_since(now));
        }
        if let Some(due) = self.daemon_due {
            wait = wait.min(due.saturating_duration_since(now));
        }
        wait = wait.min(self.local_due.saturating_duration_since(now));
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

fn work(core: &mut Core, rx: &mpsc::Receiver<Command>, emit: &mut impl FnMut(Event)) {
    core.start(Instant::now()).into_iter().for_each(&mut *emit);
    loop {
        let mut next = match rx.recv_timeout(core.wait(Instant::now())) {
            Ok(cmd) => Some(cmd),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => Some(Command::Shutdown),
        };
        // Everything the user asked for meanwhile comes before the next step of a long sync.
        while let Some(cmd) = next {
            if matches!(cmd, Command::Shutdown) {
                core.shutdown();
                return;
            }
            core.handle(cmd, Instant::now()).into_iter().for_each(&mut *emit);
            next = rx.try_recv().ok();
        }
        if core.sync_begins(Instant::now()) {
            emit(Event::Sync(SyncStatus::Syncing));
        }
        core.tick(Instant::now()).into_iter().for_each(&mut *emit);
    }
}

/// Start the worker thread. `emit` receives each event on the worker thread (the GUI forwards
/// them to the UI thread).
pub fn spawn(mut core: Core, mut emit: impl FnMut(Event) + Send + 'static) -> Worker {
    let (tx, rx) = mpsc::channel::<Command>();
    let thread = std::thread::Builder::new()
        .name("z0-wallet-worker".into())
        .spawn(move || {
            let run = std::panic::AssertUnwindSafe(|| work(&mut core, &rx, &mut emit));
            if std::panic::catch_unwind(run).is_err() {
                emit(Event::Sync(SyncStatus::Failed("the wallet stopped on an internal error. Close and open it again".into())));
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

    /// Whether the node was told to rest.
    struct Rests(std::sync::Arc<AtomicBool>);
    impl NodeProvider for Rests {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, cfg: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            Offline.connect(cfg)
        }
        fn rest(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
        fn resume(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
        fn shutdown(&mut self) {
            self.rest();
        }
        fn describe(&self) -> &'static str {
            "rests"
        }
    }

    #[test]
    fn the_node_runs_on_through_the_idle_lock_and_stops_at_sign_out() {
        let d = dir("node-rest");
        let t0 = Instant::now();
        let resting = std::sync::Arc::new(AtomicBool::new(false));
        let mut c = core(Box::new(Rests(resting.clone()))).with_idle_lock(Some(Duration::from_secs(600)));
        let wp = d.join("w.json");
        let pass = "a good passphrase";
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new(pass), backup: None }, t0);
        let ev = c.tick(t0 + Duration::from_secs(601));
        assert!(done(&ev, Op::AutoLock).is_ok() && !c.is_signed_in());
        c.tick(t0 + Duration::from_secs(700));
        assert!(!resting.load(Ordering::SeqCst), "the lock leaves the node running");
        let t1 = t0 + Duration::from_secs(701);
        c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new(pass) }, t1);
        assert!(!resting.load(Ordering::SeqCst));
        let ev = c.handle(Command::SignOut, t1);
        assert!(resting.load(Ordering::SeqCst) && ev.contains(&Event::Local(LocalNode::default())));
        c.handle(Command::SignIn { path: wp, pass: Secret::new(pass) }, t1);
        assert!(c.is_signed_in() && !resting.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&d);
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
        assert!(c.is_staking() && !c.keys_unlocked() && c.keys_held(), "the daemon holds only K_s; the session holds the spending keys");
        assert!(ev.iter().any(|e| matches!(e, Event::Stake(v) if v.auto_attest)));
        assert!(z0_wallet::stake::journal_path(&path).exists(), "anti-double-sign journal created");

        // The idle auto-lock signs the wallet out but the daemon keeps stepping.
        let t1 = t0 + Duration::from_secs(61);
        c.tick(t1);
        assert!(!c.is_signed_in() && !c.keys_held() && c.is_staking());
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

    /// A node in epoch 20 for a wallet with a stake, watched as the built-in one or used as the
    /// user's own.
    #[derive(Clone)]
    struct Staked(std::sync::Arc<Shown>);
    struct Shown {
        /// The built-in node has synced.
        ready: AtomicBool,
        /// Another computer's votes are on the chain.
        foreign: AtomicBool,
        /// The node lists its bonds (none).
        registry: AtomicBool,
        epoch: std::sync::atomic::AtomicU64,
    }
    impl Staked {
        fn new(ready: bool, foreign: bool) -> Self {
            Self(std::sync::Arc::new(Shown { ready: ready.into(), foreign: foreign.into(), registry: false.into(), epoch: 20.into() }))
        }
    }
    impl NodeRpc for Staked {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            let epoch = self.0.epoch.load(Ordering::Relaxed);
            match method {
                "getstakinginfo" => Ok(serde_json::json!({
                    "enabled": true, "height": epoch * 1440 + 5, "attestation_window": {"epoch": epoch, "first_height": epoch * 1440 + 60, "last_height": epoch * 1440 + 1439},
                    "eligible_weight": 0, "next_epoch_eligible_weight": 0, "attestation_context": null, "open_epochs": [], "open_bonds": true})),
                "getvote" if self.0.foreign.load(Ordering::Relaxed) => Ok(serde_json::json!({"height": 1})),
                "getvote" => Ok(Value::Null),
                "getbonds" if self.0.registry.load(Ordering::Relaxed) => Ok(serde_json::json!({"bonds": [], "total": 0, "slashed": [], "forfeited": []})),
                _ => GenesisRpc.call(method, params),
            }
        }
        fn third_party(&self) -> bool {
            !self.0.ready.load(Ordering::Relaxed)
        }
    }
    impl NodeProvider for Staked {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, _: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            Ok(Box::new(self.clone()))
        }
        fn local(&mut self, _: &NodeConfig) -> LocalNode {
            LocalNode { text: String::new(), ready: self.0.ready.load(Ordering::Relaxed) }
        }
        fn describe(&self) -> &'static str {
            "staked"
        }
    }

    const STAKER: &str = "correct horse battery";

    /// A wallet file with one bond, without the files auto attest keeps next to it.
    fn staked_wallet(d: &Path) -> PathBuf {
        let path = d.join("w.json");
        let mut w = Wallet::create_with_phrase_as("z0-dev", STAKER.as_bytes(), KdfParams::insecure_for_tests(), z0_wallet::CapabilityForm::V3(None)).unwrap().0;
        w.staking_mut().next_index = 1;
        w.staking_mut().bonds.push(stake::BondEntry {
            index: 0,
            denomination: 100 * 100_000_000,
            term_epochs: 0,
            creation_epoch: 8,
            activation_epoch: 10,
            unlock_epoch: u64::MAX,
            commitment: "11".repeat(64),
            exit_tag: "12".repeat(64),
            creation: None,
            registered_height: Some(0),
            exit: None,
            exited_height: None,
            slashed: false,
            ejected: false,
            unlock_lag_epochs: 7,
        });
        w.save_new(&path).unwrap();
        path
    }

    fn staker(node: &Staked, d: &Path, builtin: bool) -> Core {
        let file = d.join("settings.json");
        let mut s = Settings::load(&file).0;
        s.node.builtin = builtin;
        s.node.public = false;
        s.auto_register = false;
        let mut c = Core::new(s, Some(file), Box::new(node.clone()), KdfParams::insecure_for_tests(), Duration::from_secs(30)).with_network("z0-dev").with_idle_lock(None);
        c.start(Instant::now());
        c
    }

    fn sign_in(c: &mut Core, path: &Path) -> String {
        done(&c.handle(Command::SignIn { path: path.to_path_buf(), pass: Secret::new(STAKER) }, Instant::now()), Op::SignIn).unwrap()
    }

    fn synced(c: &mut Core) -> Vec<Event> {
        let ev = c.handle(Command::SyncNow, Instant::now());
        assert!(ev.iter().all(|e| !matches!(e, Event::Done { result: Err(_), .. })), "{ev:?}");
        c.tick(Instant::now() + Duration::from_secs(1))
    }

    fn stake_view(ev: &[Event]) -> StakeView {
        ev.iter().rev().find_map(|e| if let Event::Stake(v) = e { Some(v.clone()) } else { None }).expect("a Stake view")
    }

    fn saved_choice(path: &Path) -> (bool, bool) {
        let w = Wallet::open(path, STAKER.as_bytes()).unwrap();
        (w.staking().auto_attest, w.staking().auto_attest_off)
    }

    #[test]
    fn auto_attest_does_not_start_where_another_computer_attests() {
        for copied_on in [false, true] {
            let d = dir(if copied_on { "elsewhere-on" } else { "elsewhere" });
            let path = staked_wallet(&d);
            if copied_on {
                // The file of a wallet that attests on the other computer, without its journal.
                let mut w = Wallet::open(&path, STAKER.as_bytes()).unwrap();
                w.staking_mut().auto_attest = true;
                w.save(&path).unwrap();
            }
            let node = Staked::new(true, true);
            let mut c = staker(&node, &d, false);
            let said = sign_in(&mut c, &path);
            assert!(!said.contains("Auto attest"), "{said}");
            let v = stake_view(&synced(&mut c));
            assert!(!c.is_staking() && !v.auto_attest && !v.notice);
            assert_eq!((v.daemon.text.as_str(), v.daemon.problem), (ATTEST_ELSEWHERE, true));
            assert_eq!(saved_choice(&path), (copied_on, false));
            // The other computer went quiet: the next epoch's look starts it.
            node.0.foreign.store(false, Ordering::Relaxed);
            synced(&mut c);
            assert!(!c.is_staking(), "one look an epoch");
            node.0.epoch.store(21, Ordering::Relaxed);
            let v = stake_view(&synced(&mut c));
            assert!(c.is_staking() && v.auto_attest && v.notice, "{v:?}");
            c.shutdown();

            // By hand it starts whatever the chain shows.
            let d = dir(if copied_on { "elsewhere-hand-on" } else { "elsewhere-hand" });
            let path = staked_wallet(&d);
            let mut c = staker(&Staked::new(true, true), &d, false);
            sign_in(&mut c, &path);
            assert!(!c.is_staking());
            let ev = c.handle(Command::SetAutoAttest { on: true, pass: Some(Secret::new(STAKER)) }, Instant::now());
            assert!(done(&ev, Op::Stake).is_ok() && c.is_staking(), "{ev:?}");
            assert_eq!(saved_choice(&path), (true, false));
        }
    }

    #[test]
    fn auto_attest_starts_over_the_staking_files_of_a_replaced_wallet() {
        let d = dir("replaced");
        let path = staked_wallet(&d);
        let node = Staked::new(true, false);
        for key in [None, Some("07".repeat(32))] {
            let mut c = staker(&node, &d, false);
            sign_in(&mut c, &path);
            synced(&mut c);
            assert!(c.is_staking());
            c.shutdown();
            let mut w = Wallet::open(&path, STAKER.as_bytes()).unwrap();
            w.staking_mut().keystore_key = key;
            w.save(&path).unwrap();

            let mut c = staker(&node, &d, false);
            let said = sign_in(&mut c, &path);
            assert!(!said.contains("could not start"), "{said}");
            let v = stake_view(&synced(&mut c));
            assert!(c.is_staking() && !v.daemon.problem, "{v:?}");
            c.shutdown();
            let w = Wallet::open(&path, STAKER.as_bytes()).unwrap();
            let key = stake::stored_keystore_key(&w).unwrap().unwrap();
            assert_eq!(stake::read_keystore(&path, &key, &w.chain_id()).unwrap().bonds.len(), 1);
        }
    }

    #[test]
    fn a_failed_search_for_bonds_is_repeated() {
        let d = dir("search-again");
        let path = staked_wallet(&d);
        let node = Staked::new(true, false);
        node.0.registry.store(true, Ordering::Relaxed);
        // A folder in place of the keystore: it can be neither read nor written.
        std::fs::create_dir(stake::keystore_path(&path)).unwrap();
        let mut c = staker(&node, &d, false);
        sign_in(&mut c, &path);
        c.tick(Instant::now() + Duration::from_secs(1));
        assert!(c.registry_error.is_some() && c.registry_seen.is_none());

        std::fs::remove_dir(stake::keystore_path(&path)).unwrap();
        synced(&mut c);
        assert!(c.registry_error.is_none() && c.registry_seen.is_some());
        c.handle(Command::SyncNow, Instant::now());
        assert!(c.registry_seen.is_none(), "Sync now searches the whole registry");
    }

    #[test]
    fn auto_attest_starts_once_the_built_in_node_is_ready() {
        let d = dir("attest-ready");
        let path = staked_wallet(&d);
        let node = Staked::new(false, false);
        let mut c = staker(&node, &d, true);
        assert!(!sign_in(&mut c, &path).contains("Auto attest"));
        synced(&mut c);
        assert!(!c.is_staking(), "not through the public nodes");
        node.0.ready.store(true, Ordering::Relaxed);
        c.tick(Instant::now() + Duration::from_secs(12));
        assert!(c.is_staking(), "{:?}", c.daemon_status());
        assert_eq!(saved_choice(&path), (true, false));
    }

    #[test]
    fn the_auto_attest_notice_stays_until_it_is_closed() {
        let d = dir("attest-notice");
        let path = staked_wallet(&d);
        let node = Staked::new(true, false);
        let mut c = staker(&node, &d, false);
        // The first start fails (its log cannot be read): nothing is decided or announced.
        let log = stake::daemon_log_path(&path);
        std::fs::create_dir(&log).unwrap();
        assert!(sign_in(&mut c, &path).contains("Auto attest could not start"));
        let toast = |ev: &[Event]| ev.iter().any(|e| matches!(e, Event::Done { op: Op::Stake, result: Ok(m) } if m == ATTEST_NOTICE));
        assert!(!toast(&synced(&mut c)) && !c.is_staking());
        assert_eq!(saved_choice(&path), (false, false));
        assert!(!c.settings().attest_notice);
        c.shutdown();

        std::fs::remove_dir(&log).unwrap();
        let mut c = staker(&node, &d, false);
        sign_in(&mut c, &path);
        let ev = synced(&mut c);
        assert!(toast(&ev) && stake_view(&ev).notice, "{ev:?}");
        c.shutdown();
        // Not closed yet: the next sign-in still shows it on the page, without the toast.
        let mut c = staker(&node, &d, false);
        assert!(sign_in(&mut c, &path).contains("Auto attest resumed"));
        let ev = synced(&mut c);
        assert!(!toast(&ev) && stake_view(&ev).notice, "{ev:?}");
        assert!(!stake_view(&c.handle(Command::DismissAttestNotice, Instant::now())).notice);
        assert!(!Settings::load(&d.join("settings.json")).0.attest_notice);
    }

    /// Put the open wallet on a stake or a merge thread that ends once the sender is dropped.
    fn wallet_away(c: &mut Core, merge: bool) -> mpsc::Sender<()> {
        let open = c.open.take().unwrap();
        let (end, wait) = mpsc::channel::<()>();
        let (cancel, notices) = (Arc::new(AtomicBool::new(false)), mpsc::channel().1);
        if merge {
            let thread = std::thread::spawn(move || {
                let _ = wait.recv();
                (open, Err(WalletError::Format("not enough".into())))
            });
            c.merging = Some(MergeJob { thread, cancel, notices, discard: false });
        } else {
            let thread = std::thread::spawn(move || {
                let _ = wait.recv();
                (open, Ok(Vec::new()))
            });
            c.stake_job = Some(StakeJob { thread, cancel, notices, discard: false });
        }
        end
    }

    #[test]
    fn auto_attest_turned_off_while_a_job_has_the_wallet_stays_off() {
        for (merge, signed_out) in [(false, false), (false, true), (true, false), (true, true)] {
            let d = dir(&format!("off-{merge}-{signed_out}"));
            let path = staked_wallet(&d);
            let node = Staked::new(true, false);
            let mut c = staker(&node, &d, false);
            sign_in(&mut c, &path);
            assert!(c.is_staking());
            let end = wallet_away(&mut c, merge);
            let ev = c.handle(Command::SetAutoAttest { on: false, pass: None }, Instant::now());
            assert_eq!(done(&ev, Op::Stake).unwrap(), "Auto attest is off.");
            if signed_out {
                c.handle(Command::SignOut, Instant::now());
            }
            drop(end);
            while c.is_proving() {
                c.tick(Instant::now());
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!c.is_staking());
            c.shutdown();

            let mut c = staker(&node, &d, false);
            assert!(!sign_in(&mut c, &path).contains("Auto attest"));
            synced(&mut c);
            assert!(!c.is_staking());
            assert_eq!(saved_choice(&path), (false, true));
            assert_eq!(c.settings().attest_off, None);
        }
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
        assert!(!c.keys_unlocked(), "no action holds the passphrase after create");
        assert!(c.keys_held(), "a new wallet is signed in with its keys, as after a sign-in");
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
        assert!(!c.keys_unlocked() && c.keys_held());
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
        assert!(!c.keys_unlocked() && c.keys_held());

        // Sign out, then sign in: wrong passphrase refused.
        let ev = c.handle(Command::SignOut, t0);
        assert!(ev.contains(&Event::Wallet(None)));
        assert!(!c.keys_held(), "sign-out wipes the keys held since create");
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
        assert!(!c.keys_unlocked() && c.keys_held(), "a restored wallet is signed in with its keys");
        c.handle(Command::SignOut, t0);
        assert!(!c.keys_held());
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

    /// A built-in node that catches up at its third check.
    struct Starting(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl NodeProvider for Starting {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, _: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            Ok(Box::new(GenesisRpc))
        }
        fn local(&mut self, _: &NodeConfig) -> LocalNode {
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if n >= 3 { LocalNode { text: String::new(), ready: true } } else { LocalNode { text: "Node starting".into(), ready: false } }
        }
        fn describe(&self) -> &'static str {
            "starting"
        }
    }

    #[test]
    fn the_built_in_node_is_watched_between_syncs() {
        let checks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = || checks.load(std::sync::atomic::Ordering::SeqCst);
        let mut s = Settings::default();
        s.node.builtin = true;
        let mut c = Core::new(s, None, Box::new(Starting(checks.clone())), KdfParams::insecure_for_tests(), Duration::from_secs(30)).with_network("z0-dev");
        let t0 = Instant::now();
        c.start(t0);
        c.tick(t0);
        assert_eq!(count(), 1);
        // No sync is due for 30 s; the node is checked all the same.
        let ev = c.tick(Instant::now() + Duration::from_secs(6));
        assert_eq!(count(), 2);
        assert!(ev.is_empty(), "{ev:?}");
        assert!(c.wait(Instant::now()) <= LOCAL_POLL);
        // Caught up: shown at once, and a sync moves over to it in the same step.
        let ev = c.tick(Instant::now() + Duration::from_secs(12));
        assert_eq!(count(), 3);
        assert!(ev.contains(&Event::Local(LocalNode { text: String::new(), ready: true })), "{ev:?}");
        assert!(ev.iter().any(|e| matches!(e, Event::Node(NodeStatus::Online { .. }))), "{ev:?}");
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

    /// A new wallet at `path` and its recovery phrase, signed out again.
    fn phrase_wallet(c: &mut Core, path: &Path, t0: Instant) -> String {
        let ev = c.handle(Command::Create { path: path.to_path_buf(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        let words = ev.iter().find_map(|e| if let Event::Phrase { words, .. } = e { Some(words.join(" ")) } else { None });
        c.handle(Command::SignOut, t0);
        words.expect("a recovery phrase")
    }

    #[test]
    fn a_restored_wallet_finds_its_payments_without_signing_in_again() {
        let d = dir("restore-receive");
        let t0 = Instant::now();
        let mut c = core(Box::new(Genesis));
        let phrase = phrase_wallet(&mut c, &d.join("a.json"), t0);
        let wp = d.join("b.json");
        let ev = c.handle(Command::RestorePhrase { path: wp.clone(), phrase: Secret::new(&phrase), birthday: 0, pass: Secret::new("another passphrase") }, t0);
        assert_eq!(done(&ev, Op::Restore), Ok("Wallet restored from its recovery phrase. Syncing to find its payments.".into()));
        assert!(c.is_signed_in() && c.keys_held() && !c.keys_unlocked());
        assert!(c.open.as_ref().unwrap().keys.is_some());
        // A block whose payments are not read yet: the first sync reads it with the keys.
        c.open.as_mut().unwrap().wallet.scan_mut().undecrypted = vec![0];
        let ev = c.tick(t0);
        assert!(ev.contains(&Event::Sync(SyncStatus::Synced { tip: 0, new_notes: 0, rewound: 0 })), "{ev:?}");
        assert!(c.open.as_ref().unwrap().wallet.scan().undecrypted.is_empty());
        assert!(c.open.as_ref().unwrap().keys.is_none());
        // Later syncs read new blocks with the held keys.
        c.open.as_mut().unwrap().wallet.scan_mut().undecrypted = vec![0];
        c.handle(Command::SyncNow, t0);
        let ev = c.tick(t0);
        assert!(ev.contains(&Event::Sync(SyncStatus::Synced { tip: 0, new_notes: 0, rewound: 0 })), "{ev:?}");
        assert!(c.open.as_ref().unwrap().wallet.scan().undecrypted.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A node with a long chain of payments, slow to serve blocks.
    struct Slow(Duration);
    struct SlowRpc(Duration);
    const SLOW_TIP: u64 = 1_200;
    impl NodeRpc for SlowRpc {
        fn call(&mut self, method: &str, p: Value) -> Result<Value, WalletError> {
            let id = |h: u64| format!("{:0128x}", h + 1);
            match method {
                "getinfo" => GenesisRpc.call(method, p).map(|mut v| {
                    v["height"] = SLOW_TIP.into();
                    v
                }),
                "getblocks" => {
                    std::thread::sleep(self.0);
                    let from = p["from"].as_u64().unwrap();
                    let to = (from + p["count"].as_u64().unwrap()).min(SLOW_TIP + 1);
                    let blocks: Vec<Value> = (from..to)
                        .map(|h| {
                            let parent = if h == 0 { "00".repeat(64) } else { id(h - 1) };
                            serde_json::json!({"height": h, "id": id(h), "parent": parent, "family": null, "time": 0,
                                "reward_outputs": [], "reward_openings": [], "payments": [], "payment_statements": ["00"]})
                        })
                        .collect();
                    Ok(serde_json::json!({"tip_height": SLOW_TIP, "tip": id(SLOW_TIP), "blocks": blocks}))
                }
                _ => Err(WalletError::Node("unknown method".into())),
            }
        }
    }
    impl NodeProvider for Slow {
        fn ensure_running(&mut self, _: &NodeConfig) -> Result<(), WalletError> {
            Ok(())
        }
        fn connect(&mut self, _: &NodeConfig) -> Result<Box<dyn NodeRpc>, WalletError> {
            Ok(Box::new(SlowRpc(self.0)))
        }
        fn describe(&self) -> &'static str {
            "slow"
        }
    }

    #[test]
    fn a_long_payment_search_is_saved_and_lets_commands_through() {
        let d = dir("long-search");
        let t0 = Instant::now();
        let mut c = core(Box::new(Slow(Duration::from_millis(30))));
        c.sync_step = Duration::from_millis(100);
        let wp = d.join("w.json");
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        let (mut left, mut longest) = (Vec::new(), Duration::ZERO);
        for _ in 0..200 {
            let t = Instant::now();
            let ev = c.tick(t);
            longest = longest.max(t.elapsed());
            match ev.iter().rev().find_map(|e| if let Event::Sync(s) = e { Some(s.clone()) } else { None }) {
                Some(SyncStatus::Checking { blocks }) => {
                    left.push(blocks);
                    let saved = Wallet::open(&wp, b"a good passphrase").unwrap();
                    assert_eq!(saved.scan().undecrypted.len() as u64, blocks, "each step is in the file");
                }
                Some(SyncStatus::Synced { tip, .. }) => {
                    assert_eq!(tip, SLOW_TIP);
                    break;
                }
                s => assert!(matches!(s, Some(SyncStatus::Syncing)), "{s:?}"),
            }
        }
        assert!(left.len() > 2 && left.windows(2).all(|w| w[1] < w[0]), "{left:?}");
        assert!(longest < Duration::from_secs(2), "{longest:?}");
        assert!(Wallet::open(&wp, b"a good passphrase").unwrap().scan().undecrypted.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_prover_is_named() {
        let e = WalletError::Format(stake::NO_BINDER.into());
        assert!(receive_error(&e).starts_with("pa2-prover is missing from the wallet's folder"));
        let e = WalletError::Node("busy".into());
        assert_eq!(receive_error(&e), e.to_string());
    }

    #[test]
    fn the_idle_lock_drops_the_keys_of_a_restored_wallet() {
        let d = dir("restore-lock");
        let t0 = Instant::now();
        let mut c = core(Box::new(Offline)).with_idle_lock(Some(Duration::from_secs(600)));
        c.start(t0);
        let (bp, kp) = (d.join("a.backup.json"), d.join("a.key"));
        let ev = c.handle(Command::Create { path: d.join("a.json"), pass: Secret::new("a good passphrase"), backup: Some((bp.clone(), kp.clone())) }, t0);
        assert!(done(&ev, Op::Create).is_ok());
        c.handle(Command::SignOut, t0);
        let wp = d.join("b.json");
        let ev = c.handle(Command::Restore { path: wp.clone(), backup: bp, recovery_key: kp, pass: Secret::new("another passphrase") }, t0);
        assert!(done(&ev, Op::Restore).is_ok(), "{ev:?}");
        assert!(c.keys_held() && !c.keys_unlocked());
        let file = std::fs::read(&wp).unwrap();
        assert!(c.wait(t0) <= Duration::from_secs(600), "the lock is timed from the restore");
        assert!(c.tick(t0 + Duration::from_secs(599)).iter().all(|e| !matches!(e, Event::Done { op: Op::AutoLock, .. })));
        assert!(c.keys_held());
        let ev = c.tick(t0 + Duration::from_secs(601));
        assert!(done(&ev, Op::AutoLock).unwrap().contains("Signed out after 10 minutes"), "{ev:?}");
        assert!(!c.is_signed_in() && !c.keys_held() && !c.keys_unlocked());
        assert_eq!(std::fs::read(&wp).unwrap(), file, "the lock does not touch the file");
        // The same after a restore from the recovery phrase.
        let phrase = phrase_wallet(&mut c, &d.join("c.json"), t0);
        let t1 = t0 + Duration::from_secs(700);
        let ev = c.handle(Command::RestorePhrase { path: d.join("e.json"), phrase: Secret::new(&phrase), birthday: 0, pass: Secret::new("another passphrase") }, t1);
        assert!(done(&ev, Op::Restore).is_ok(), "{ev:?}");
        assert!(c.keys_held());
        let ev = c.tick(t1 + Duration::from_secs(601));
        assert!(done(&ev, Op::AutoLock).is_ok(), "{ev:?}");
        assert!(!c.is_signed_in() && !c.keys_held());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_sync_status_names_a_failed_or_waiting_payment_search() {
        let rep = z0_wallet::SyncReport { tip_height: 900, new_notes: 2, ..Default::default() };
        let failed: Result<(), WalletError> = Err(WalletError::Node("getblocks: busy".into()));
        assert_eq!(sync_status(&rep, &failed, true, 4), SyncStatus::ReceiveFailed { tip: 900, error: failed.as_ref().unwrap_err().to_string() });
        assert_eq!(sync_status(&rep, &Ok(()), false, 4), SyncStatus::Unchecked { tip: 900, blocks: 4 });
        assert_eq!(sync_status(&rep, &Ok(()), false, 0), SyncStatus::Synced { tip: 900, new_notes: 2, rewound: 0 });
        assert_eq!(sync_status(&rep, &Ok(()), true, 4), SyncStatus::Synced { tip: 900, new_notes: 2, rewound: 0 });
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

    /// A queued payment to `to` of 2 Z0, as Send keeps it.
    fn queue_one(c: &mut Core, to: &str) {
        let o = c.open.as_mut().unwrap();
        o.wallet.scan_mut().queued_sends.push(z0_wallet::scan::QueuedSend {
            to: to.into(),
            tag: String::new(),
            label: String::new(),
            amount: "2".into(),
            fee: String::new(),
            created_unix: unix_now(),
        });
        o.wallet.save(&o.path).unwrap();
    }

    #[test]
    fn the_idle_lock_waits_for_queued_payments_and_locks_once_they_are_sent() {
        let d = dir("autolock-queue");
        let t0 = Instant::now();
        let wp = d.join("w.json");
        let mut c = core(Box::new(Offline));
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        let mut c = core(Box::new(Offline)).with_idle_lock(Some(Duration::from_secs(600)));
        c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0);
        let to = c.open.as_ref().unwrap().wallet.capability_hex().to_string();
        queue_one(&mut c, &to);
        queue_one(&mut c, &to);

        // Idle long past the lock: still signed in with the keys, and the lock that is past due
        // does not wake the worker over and over.
        let late = t0 + Duration::from_secs(3600);
        let ev = c.tick(late);
        assert!(c.is_signed_in() && c.keys_held(), "{ev:?}");
        assert!(!ev.iter().any(|e| matches!(e, Event::Done { op: Op::AutoLock, .. })));
        let wait = c.wait(late);
        c.idle_lock = None;
        assert_eq!(c.wait(late), wait);
        c.idle_lock = Some(Duration::from_secs(600));

        // One payment is submitted: the other still holds the lock back.
        c.open.as_mut().unwrap().wallet.scan_mut().queued_sends.remove(0);
        c.tick(late + Duration::from_secs(30));
        assert!(c.is_signed_in());

        // The last one is submitted: the wallet locks at once.
        c.open.as_mut().unwrap().wallet.scan_mut().queued_sends.remove(0);
        let ev = c.tick(late + Duration::from_secs(31));
        assert!(!c.is_signed_in() && !c.keys_held(), "{ev:?}");
        assert!(done(&ev, Op::AutoLock).unwrap().contains("Signed out after 10 minutes"));

        // A queue that waits for the passphrase again does not keep the keys.
        let mut c = core(Box::new(Offline)).with_idle_lock(Some(Duration::from_secs(600)));
        c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0);
        queue_one(&mut c, &to);
        c.queue_held = true;
        c.tick(late);
        assert!(!c.is_signed_in());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn queued_payments_hold_the_idle_lock_back_for_two_days_at_most() {
        let d = dir("autolock-queue-cap");
        let t0 = Instant::now();
        let wp = d.join("w.json");
        let mut c = core(Box::new(Offline));
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        let mut c = core(Box::new(Offline)).with_idle_lock(Some(Duration::from_secs(600)));
        c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0);
        let to = c.open.as_ref().unwrap().wallet.capability_hex().to_string();
        queue_one(&mut c, &to);

        // No node takes the payment: idle long past the lock, a minute short of two days.
        c.unix_clock = || unix_now() + QUEUE_RECONFIRM_SECS - 60;
        let ev = c.tick(t0 + Duration::from_secs(3600));
        assert!(c.is_signed_in() && c.keys_held(), "{ev:?}");
        assert!(!ev.iter().any(|e| matches!(e, Event::Done { op: Op::AutoLock, .. })));

        // Two days: the wallet signs out, the payment stays queued for the next sign-in.
        c.unix_clock = || unix_now() + QUEUE_RECONFIRM_SECS + 60;
        assert_eq!(c.wait(t0 + Duration::from_secs(3660)), Duration::ZERO);
        let ev = c.tick(t0 + Duration::from_secs(3660));
        assert!(!c.is_signed_in() && !c.keys_held(), "{ev:?}");
        assert!(done(&ev, Op::AutoLock).unwrap().contains("Signed out after 10 minutes"));
        assert_eq!(Wallet::open(&wp, b"a good passphrase").unwrap().scan().queued_sends.len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pairing_with_a_voter_or_removing_it_needs_the_passphrase() {
        let d = dir("voter-pass");
        let t0 = Instant::now();
        let wp = d.join("w.json");
        let mut c = core(Box::new(Offline));
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        assert!(c.is_signed_in());
        let v = z0_wallet::voter::VoterKey::generate().unwrap();
        let at = "203.0.113.5:39771";
        let code = PairingCode { address: at.into(), fingerprint: v.fingerprint().unwrap(), secret: v.pairing(at) }.to_string();
        for pass in ["", "not the passphrase"] {
            let ev = c.handle(Command::PairVoter { code: code.clone(), pass: Secret::new(pass) }, t0);
            assert!(done(&ev, Op::Stake).is_err(), "{ev:?}");
            assert!(!pairing_path(&wp).exists());
        }
        let ev = c.handle(Command::PairVoter { code: code.clone(), pass: Secret::new("a good passphrase") }, t0);
        assert!(done(&ev, Op::Stake).unwrap().starts_with("Paired with the voter at 203.0.113.5:39771"), "{ev:?}");
        assert!(ev.iter().any(|e| matches!(e, Event::Stake(s) if s.voter == at)));

        let ev = c.handle(Command::UnpairVoter { pass: Secret::new("") }, t0);
        assert!(done(&ev, Op::Stake).is_err() && pairing_path(&wp).exists());
        let ev = c.handle(Command::UnpairVoter { pass: Secret::new("a good passphrase") }, t0);
        assert!(done(&ev, Op::Stake).is_ok() && !pairing_path(&wp).exists());

        let setup = d.join("voter-setup.json");
        let ev = c.handle(Command::CreateVoterSetup { address: at.into(), path: setup.clone(), pass: Secret::new("not the passphrase") }, t0);
        assert!(done(&ev, Op::Stake).is_err() && !setup.exists() && !pairing_path(&wp).exists());
        let ev = c.handle(Command::CreateVoterSetup { address: at.into(), path: setup.clone(), pass: Secret::new("a good passphrase") }, t0);
        assert!(done(&ev, Op::Stake).is_ok() && setup.exists() && pairing_path(&wp).exists());

        // A pairing file changed without the wallet's keys is not taken.
        let theirs = z0_wallet::voter::VoterKey::generate().unwrap();
        let mut file: serde_json::Value = serde_json::from_slice(&std::fs::read(pairing_path(&wp)).unwrap()).unwrap();
        file["fingerprint"] = serde_json::json!(hex::encode(theirs.fingerprint().unwrap()));
        std::fs::write(pairing_path(&wp), serde_json::to_vec(&file).unwrap()).unwrap();
        assert!(matches!(c.stake_event(), Some(Event::Stake(s)) if s.voter.is_empty()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn signing_out_keeps_the_queue_for_the_next_sign_in() {
        let d = dir("signout-queue");
        let t0 = Instant::now();
        let wp = d.join("w.json");
        let mut c = core(Box::new(Offline));
        c.handle(Command::Create { path: wp.clone(), pass: Secret::new("a good passphrase"), backup: None }, t0);
        c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0);
        let to = c.open.as_ref().unwrap().wallet.capability_hex().to_string();
        queue_one(&mut c, &to);
        let ev = c.handle(Command::SignOut, t0);
        assert!(!c.is_signed_in() && ev.contains(&Event::Wallet(None)));
        assert_eq!(done(&ev, Op::SignOut).unwrap(), "Signed out. The queued payments wait for the next sign-in.");
        assert_eq!(Wallet::open(&wp, b"a good passphrase").unwrap().scan().queued_sends.len(), 1);
        // Nothing queued: signing out says nothing more.
        c.handle(Command::SignIn { path: wp.clone(), pass: Secret::new("a good passphrase") }, t0);
        c.open.as_mut().unwrap().wallet.scan_mut().queued_sends.clear();
        let ev = c.handle(Command::SignOut, t0);
        assert!(!ev.iter().any(|e| matches!(e, Event::Done { .. })), "{ev:?}");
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
    fn the_explorer_address_is_checked_before_it_is_saved() {
        let t0 = Instant::now();
        let mut c = core(Box::new(Offline));
        let ev = c.handle(Command::SetExplorer("http://127.0.0.1:8080/ ".into()), t0);
        assert!(ev.iter().any(|e| matches!(e, Event::Settings(s) if s.explorer == "http://127.0.0.1:8080")), "{ev:?}");
        let ev = c.handle(Command::SetExplorer("explorer.example".into()), t0);
        assert!(done(&ev, Op::Settings).is_err(), "{ev:?}");
        assert_eq!(c.settings.explorer, "http://127.0.0.1:8080");
        c.handle(Command::SetExplorer(String::new()), t0);
        assert_eq!(c.settings.explorer, crate::EXPLORER_URL);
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
