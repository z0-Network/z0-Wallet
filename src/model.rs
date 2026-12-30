//! The view model: plain data the UI shows, built from the core's types. No Slint here; the
//! binary copies these into Slint properties.

use std::path::Path;

use z0_wallet::stake::{self, BondStatus, StakingInfo};
use z0_wallet::stake_daemon::{AttestEvent, StepReport};
use z0_wallet::{AddressBook, Wallet, WalletError, WalletKeys};

use crate::format;
use crate::qr::{address_qr, QrMatrix};

/// One reward note row (Balance screen).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteRow {
    pub height: String,
    pub role: String,
    pub amount: String,
    pub mature: bool,
    pub status: String,
    pub commitment: String,
    /// 0 miner reward, 1 development reward, 2 staking claim, 3 payment received, 6 payment
    /// sent, 7 change, 8 queued payment (`height` is then its place in the queue and
    /// `commitment` its recipient).
    pub kind: i32,
    /// Short status for the activity list: `Spendable`, `Maturing`, `Confirming`, `Sending`,
    /// `Spent`, `Queued`.
    pub badge: String,
    /// What is left until spendable (`10,077 blocks, ~7 days`), empty when nothing is.
    pub eta: String,
    /// How far along maturity (or confirmation) is, in thousandths (1,000 once spendable or
    /// spent).
    pub progress: u16,
    /// The full note commitment (hex): what a payment proof is made for. A sent payment
    /// carries its payment id instead.
    pub id: String,
}

/// One of the wallet's receive addresses (index 0 is the primary address).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressRow {
    pub index: u32,
    pub label: String,
    pub address: String,
    pub fingerprint: String,
}

/// A standard fee step for the Send page: the label, the amount the Send form passes on, and a
/// note (the public fee is the same for everyone who picks the tier).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeTier {
    pub label: String,
    pub amount: String,
    pub note: String,
}

/// One address book row. `index` is the position in the core's book (for edit / delete).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactRow {
    pub index: usize,
    pub label: String,
    /// First letter of the label, upper case (avatar).
    pub initial: String,
    /// Short form of the address.
    pub fingerprint: String,
    /// The full z0 address.
    pub capability: String,
}

/// Everything the signed-in screens show about the wallet. Contains public data only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletView {
    pub path: String,
    pub network: String,
    /// Short form of the address (`z0dev1abcdefgh...stuvwxyz`).
    pub fingerprint: String,
    /// The z0 address.
    pub address: String,
    /// Its QR code (`None` only if it could not be made; the page then shows no code).
    pub qr: Option<QrMatrix>,
    pub capability_hex: String,
    pub capability_bytes: usize,
    /// The notes and the stakes together.
    pub total: String,
    pub spendable: String,
    pub immature: String,
    /// In stakes, until they are withdrawn (empty: none).
    pub staked: String,
    pub miner: String,
    pub development: String,
    pub staking: String,
    /// Emission v2 founders' reward and genesis premine (launch reserve) notes.
    pub founder: String,
    pub launch_reserve: String,
    pub received: String,
    pub pending_out: String,
    /// Payment notes and change waiting for confirmations, and the line that says when.
    pub confirming: String,
    pub confirming_text: String,
    /// The largest confirming note or change (atoms) and the height it can be spent from: a
    /// payment it covers is queued until then.
    pub queue_largest: u64,
    pub queue_at: u64,
    /// Payments waiting for confirming notes, sent in order, and what they take in all.
    pub queued_sends: usize,
    pub queued_out: String,
    /// Spendable and confirming together, less the queued payments.
    pub after_queue: String,
    /// Submitted payments not mined yet (their inputs are locked).
    pub pending: usize,
    /// Synced tip height (`None` before the first sync).
    pub tip: Option<u64>,
    /// Newest first.
    pub notes: Vec<NoteRow>,
    /// Whether the wallet has a 24-word recovery phrase (Settings can show it).
    pub has_phrase: bool,
    /// The most one payment can spend in atoms: the largest spendable note, or the largest notes
    /// together less the fee of each further input (the Send page's "Max" and its check).
    pub largest_spendable: u64,
    /// The spendable balance in atoms (Stake: Max and the quick amounts).
    pub spendable_atoms: u64,
    /// What one payment can spend once small notes are merged first ([`mergeable`]; the Send
    /// page's "Max" and its check above `largest_spendable`).
    pub mergeable: u64,
    /// Spendable share of the total in thousandths (the Balance bar; 0 when the total is 0).
    pub spendable_share: u16,
    /// The primary address and the generated subaddresses, oldest first.
    pub addresses: Vec<AddressRow>,
    /// How long rewards take to mature on this wallet's chain ("a day", "about a week").
    pub maturity_span: String,
}

impl WalletView {
    pub fn new(wallet: &Wallet, path: &Path) -> Self {
        let b = wallet.balance();
        let staked = stake::staked(wallet);
        let total = b.total.saturating_add(staked);
        let synced = wallet.scan().cursor().is_some();
        let mut notes: Vec<_> = wallet.scan().notes.iter().collect();
        notes.sort_by(|a, b| b.height.cmp(&a.height).then(a.index.cmp(&b.index)));
        let scan = wallet.scan();
        let own = wallet.capability_hex();
        let block_seconds = wallet.chain_timing().block_seconds;
        let lag = b.tip.saturating_sub(scan.spendable_height());
        let spendable_at = |at: u64| format!("spendable at block {} (about {})", format::count(at), blocks_duration(at.saturating_sub(b.tip).max(1), block_seconds).trim_start_matches('~'));
        let change: Vec<&str> = scan.sent.iter().flat_map(|s| s.change_outputs.iter().map(String::as_str)).collect();
        let mut rows = Vec::new();
        for s in scan.sent.iter().filter(|s| s.recipient != own && s.to != z0_wallet::stake::STAKE_PREP_LABEL) {
            let unmined = scan.pending.iter().any(|p| p.id == s.id && p.mined_height.is_none());
            let mined = scan.pending.iter().find(|p| p.id == s.id).and_then(|p| p.mined_height);
            let spent = scan.notes.iter().filter(|n| s.inputs.contains(&n.commitment)).find_map(|n| n.spent_height);
            let at = mined.or(spent).filter(|_| !unmined);
            let badge = if unmined { "Sending" } else { "Sent" };
            let id = if s.id.is_empty() { &s.commitment } else { &s.id };
            rows.push((if unmined { u64::MAX } else { at.unwrap_or(0) }, NoteRow {
                height: if unmined { "Pending".into() } else { at.map_or_else(String::new, format::count) },
                role: "Payment sent".into(),
                amount: format::amount(s.amount),
                mature: !unmined,
                status: badge.into(),
                commitment: format::short_hex(id, 8),
                kind: 6,
                badge: badge.into(),
                eta: String::new(),
                progress: 1000,
                id: id.clone(),
            }));
        }
        let unfound = scan.unfound_outputs(own);
        for (amount, at) in &unfound {
            rows.push((u64::MAX, NoteRow {
                height: "Pending".into(),
                role: "Change".into(),
                amount: format::amount(*amount),
                mature: false,
                status: "Confirming".into(),
                commitment: String::new(),
                kind: 7,
                badge: "Confirming".into(),
                eta: format!("Spendable at block {}", format::count(*at)),
                progress: 500,
                id: String::new(),
            }));
        }
        let waiting = scan.notes.iter().filter(|n| n.spent_height.is_none() && !n.is_reward() && !scan.is_pending(n) && !scan.is_spendable(n)).map(|n| (n.amount, n.height + lag));
        let (queue_largest, queue_at) = unfound.iter().copied().chain(waiting).max_by_key(|(a, at)| (*a, std::cmp::Reverse(*at))).unwrap_or((0, 0));
        // Each queued payment spends the change of the one before it, so the next one in line
        // can take what the largest confirming note has left after them.
        let queued_out = queued_total(scan);
        let queue_largest = queue_largest.saturating_sub(queued_out + scan.queued_sends.len() as u64 * QUEUE_MARGIN);
        let heights: Vec<u64> = notes.iter().map(|n| n.height).collect();
        let notes = notes
            .into_iter()
            .map(|n| {
                let (mature, status, badge, eta, progress) = if n.spent_height.is_some() {
                    (false, "Spent".to_string(), "Spent", String::new(), 1000)
                } else if scan.is_pending(n) {
                    (false, "Sending".to_string(), "Sending", String::new(), 1000)
                } else if !n.is_reward() {
                    if n.height <= scan.spendable_height() {
                        (true, "Spendable".to_string(), "Spendable", String::new(), 1000)
                    } else {
                        (false, "Confirming".to_string(), "Confirming", format!("Spendable at block {}", format::count(n.height + lag)), 500)
                    }
                } else {
                    let timing = wallet.chain_timing();
                    let m = format::maturity(n.height, b.tip, timing.reward_maturity);
                    let eta = if m.mature { String::new() } else { format!("{} blocks, {}", format::count(m.blocks_left), blocks_duration(m.blocks_left, timing.block_seconds)) };
                    (m.mature, m.label(), if m.mature { "Spendable" } else { "Maturing" }, eta, format::maturity_permille(m.blocks_left, timing.reward_maturity))
                };
                NoteRow {
                    height: format::count(n.height),
                    role: format::role(n.role).into(),
                    amount: format::amount(n.amount),
                    mature,
                    status,
                    commitment: format::short_hex(&n.commitment, 8),
                    kind: match n.role {
                        z0_wallet::NoteRole::Miner => 0,
                        z0_wallet::NoteRole::Development => 1,
                        z0_wallet::NoteRole::Staking => 2,
                        z0_wallet::NoteRole::Payment if change.contains(&n.commitment.as_str()) => 7,
                        z0_wallet::NoteRole::Payment => 3,
                        z0_wallet::NoteRole::Founder => 4,
                        z0_wallet::NoteRole::LaunchReserve => 5,
                    },
                    badge: badge.into(),
                    eta,
                    progress,
                    id: n.commitment.clone(),
                }
            });
        rows.extend(heights.into_iter().zip(notes));
        rows.sort_by(|a, b| b.0.cmp(&a.0));
        // Queued payments lead the list, so nobody sends one again unaware.
        let notes: Vec<NoteRow> = queued_rows(scan, queue_at).into_iter().chain(rows.into_iter().map(|r| r.1)).collect();
        let address = wallet.address();
        let largest_spendable = payable(scan, merge_inputs_for(wallet.network()));
        let mergeable = mergeable(scan, wallet.network(), merge_inputs_for(wallet.network()));
        let mut addresses = vec![AddressRow { index: 0, label: "Primary address".into(), address: address.clone(), fingerprint: wallet.fingerprint() }];
        for a in wallet.addresses() {
            if let Some(addr) = wallet.address_of(a.index) {
                let label = if a.label.is_empty() { format!("Address #{}", a.index) } else { a.label.clone() };
                addresses.push(AddressRow { index: a.index, label, fingerprint: z0_wallet::address::short_form(&addr), address: addr });
            }
        }
        Self {
            path: path.display().to_string(),
            network: wallet.network().into(),
            fingerprint: wallet.fingerprint(),
            qr: address_qr(&address).ok(),
            address,
            capability_hex: wallet.capability_hex().into(),
            capability_bytes: wallet.capability().len(),
            total: format::amount(total),
            spendable: format::amount(b.spendable),
            immature: format::amount(b.immature),
            staked: if staked == 0 { String::new() } else { format::amount(staked) },
            miner: format::amount(b.miner),
            development: format::amount(b.development),
            staking: format::amount(b.staking),
            founder: format::amount(b.founder),
            launch_reserve: format::amount(b.launch_reserve),
            received: format::amount(b.received),
            pending_out: format::amount(b.pending_out),
            confirming: format::amount(b.confirming),
            confirming_text: if b.confirming == 0 { String::new() } else { format!("Confirming, {}", spendable_at(b.confirming_at)) },
            queue_largest,
            queue_at,
            queued_sends: scan.queued_sends.len(),
            queued_out: format::amount(queued_out),
            after_queue: format::amount(b.spendable.saturating_add(b.confirming).saturating_sub(queued_out)),
            has_phrase: wallet.has_phrase(),
            pending: scan.pending.iter().filter(|p| p.mined_height.is_none()).count(),
            tip: synced.then_some(b.tip),
            notes,
            largest_spendable,
            mergeable,
            spendable_atoms: b.spendable,
            spendable_share: if total == 0 { 0 } else { (u128::from(b.spendable) * 1000 / u128::from(total)) as u16 },
            addresses,
            maturity_span: {
                let t = wallet.chain_timing();
                format::maturity_span(t.reward_maturity, t.block_seconds)
            },
        }
    }
}

/// One stake row (Stake screen).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondRow {
    pub index: u32,
    pub amount: String,
    pub status: String,
    /// 1 good, 2 waiting, 3 danger, 4 done.
    pub tone: i32,
    /// "3 claims, 12.34567890 Z0", or when a new stake starts earning.
    pub claims: String,
    /// While unbonding: "~2 days left".
    pub left: String,
    pub can_unstake: bool,
    pub can_withdraw: bool,
}

/// One claim row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimRow {
    pub epoch: String,
    pub bond: String,
    pub amount: String,
    pub status: String,
    pub mature: bool,
}

/// Auto-attest (staking daemon) state as the screen shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DaemonStatus {
    pub running: bool,
    /// Last report, for the status line.
    pub text: String,
    /// The last step failed (node down, refused...).
    pub problem: bool,
}

impl DaemonStatus {
    pub fn from_step(r: &Result<StepReport, WalletError>, barrier: Option<u64>) -> Self {
        match r {
            Err(e) => Self { running: true, text: format!("Auto attest: {}", NodeStatus::from_error(e).label()), problem: true },
            Ok(s) => {
                // One short line; the per-bond votes are counted, only failures are named.
                let (mut voted, mut short_keys) = (0, false);
                let mut issues = Vec::new();
                for m in &s.messages {
                    // `pending`: the node already holds this epoch's vote of the bond.
                    if m.ends_with(" vote: voted") || m.ends_with(" vote: pending") {
                        voted += 1;
                    } else if m.ends_with(z0_wallet::stake_daemon::ATTESTED_ELSEWHERE) || m.ends_with(z0_wallet::stake_daemon::ATTESTED_BEFORE_RESTORE) {
                        continue;
                    } else if m.contains("per-period keys") {
                        short_keys = true;
                    } else {
                        issues.push(m.replacen(" vote: ", " did not vote: ", 1));
                    }
                }
                if s.messages.iter().any(|m| m == z0_wallet::stake_daemon::AHEAD_OF_WALLET) {
                    return Self { running: true, text: "Auto attest goes on when the wallet has synced.".into(), problem: false };
                }
                let mut parts = vec!["Auto attest on.".to_string()];
                if !s.submitted.is_empty() {
                    parts.push(format!("Attested {} in epoch {}.", if s.submitted.len() == 1 { "1 bond".to_string() } else { format!("{} bonds", s.submitted.len()) }, s.epoch));
                }
                if let Some((_, h)) = s.waiting.first() {
                    parts.push(format!("Next attestation around height {}.", format::count(*h)));
                }
                if s.active_bonds == 0 && s.submitted.is_empty() {
                    parts.push("No active bond this epoch.".into());
                }
                let votes = voted + issues.iter().filter(|m| m.contains(" did not vote: ")).count();
                if votes > 0 {
                    parts.push(format!("{voted} of {votes} bonds voted this epoch."));
                }
                if short_keys {
                    parts.push("Voting with 3-hour keys until next week's key.".into());
                }
                if s.skipped.iter().any(|(_, e)| *e == s.epoch) {
                    parts.push(format!("Restore barrier: epoch {} is skipped.", s.epoch));
                } else if let Some(b) = barrier.filter(|b| *b >= s.epoch) {
                    parts.push(format!("Restore check on epoch {b}: attested late in its window unless it is already on chain."));
                }
                if !s.elsewhere.is_empty() {
                    let bonds = s.elsewhere.iter().map(|b| format!("#{b}")).collect::<Vec<_>>().join(", ");
                    parts.push(format!("Another computer also attests bond {bonds}. Keep auto attest on one computer only."));
                }
                if let Some(first) = issues.first() {
                    crate::log::line(&format!("auto attest: {}", issues.join("; ")));
                    let more = if issues.len() > 1 { format!(" (and {} more)", issues.len() - 1) } else { String::new() };
                    parts.push(format!("Warning: {first}{more}."));
                }
                let text = parts.iter().map(|p| crate::i18n::t(p)).collect::<Vec<_>>().join(" ");
                Self { running: true, text, problem: !issues.is_empty() || !s.elsewhere.is_empty() }
            }
        }
    }
}

/// Where a short address stands in the node's address registry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RegState {
    /// Not registered, and no registration of this wallet is under way.
    #[default]
    NotCreated,
    /// A registration was sent or is mined, and is not final yet.
    Confirming,
    /// Final: payable by the short form.
    Ready,
    /// The node did not say, or said something the wallet does not accept. Nothing can be
    /// created from this state.
    Unavailable,
}

impl RegState {
    /// 0 not created, 1 confirming, 2 ready, 3 status unavailable.
    pub fn code(self) -> i32 {
        match self {
            Self::NotCreated => 0,
            Self::Confirming => 1,
            Self::Ready => 2,
            Self::Unavailable => 3,
        }
    }
}

/// This wallet's short address and its state in the node's address registry (note version 3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistrationView {
    /// The chain has a registry and the wallet a version 3 capability.
    pub supported: bool,
    pub short: String,
    pub state: RegState,
    /// The registry burn, the network fee of the registration payment and their sum,
    /// formatted: exactly what the payment spends.
    pub burn: String,
    pub fee: String,
    pub total: String,
    /// A spendable note covers the total.
    pub funded: bool,
}

/// Everything the Stake screen shows. Public data only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakeView {
    /// The node verifies stake transactions with the dev-native verifier (NOT private).
    pub dev_native: bool,
    /// The node accepts open-ended stakes.
    pub enabled: bool,
    pub height: String,
    /// Epoch of the next block.
    pub epoch: i32,
    /// "Window open, closes at height 14,399 (in 512 blocks, ~8 h 32 min)" or "Next window
    /// opens at ...".
    pub window: String,
    pub window_open: bool,
    /// Blocks until the next window opens (0 while open).
    pub blocks_to_window: i32,
    pub bonded: String,
    pub unbonding: String,
    pub claimed: String,
    pub estimate: String,
    pub bonds: Vec<BondRow>,
    /// Newest first.
    pub claims: Vec<ClaimRow>,
    /// Bonds left in the stake queue of an unfinished Stake.
    pub queued: usize,
    pub auto_attest: bool,
    pub daemon: DaemonStatus,
    /// Auto attest turned itself on and the user has not closed the note yet.
    pub notice: bool,
    /// The paired voter's address (empty: none).
    pub voter: String,
    /// Bond numbers this phrase used twice ([`reused_warning`]; empty: none).
    pub reused: String,
}

/// The Stake page's warning for bond numbers with two bonds in the registry, made by wallet
/// files of one phrase that did not see each other's bonds.
pub fn reused_warning(indices: &[u32]) -> String {
    if indices.is_empty() {
        return String::new();
    }
    let bonds = indices.iter().map(|i| format!("#{i}")).collect::<Vec<_>>().join(", ");
    format!("Bond {bonds} was made twice from this recovery phrase. Both share one vote, and only one of them can be withdrawn.")
}

/// About how long `blocks` take at `block_seconds` per block (60 s dev, 30 s main and test).
pub fn blocks_duration(blocks: u64, block_seconds: u64) -> String {
    let mins = blocks.saturating_mul(block_seconds) / 60;
    if mins < 60 {
        format!("~{mins} min")
    } else if mins < 48 * 60 {
        format!("~{} h {} min", mins / 60, mins % 60)
    } else {
        format!("~{} days", mins / (24 * 60))
    }
}

impl StakeView {
    pub fn new(wallet: &Wallet, info: Option<&StakingInfo>, daemon: &DaemonStatus) -> Self {
        let none = StakingInfo::default();
        let info = info.unwrap_or(&none);
        let next = info.height + 1;
        // The chain's epoch length, block time and maturity: the network's on main and test, the
        // node's epoch_blocks on a dev network (the wallet's learned maturity when it has not
        // answered).
        let timing = match z0_wallet::ChainTiming::for_network(wallet.network()) {
            None if info.epoch_blocks > 0 => z0_wallet::ChainTiming::for_epoch_blocks(info.epoch_blocks),
            _ => wallet.chain_timing(),
        };
        let secs = timing.block_seconds;
        let (window, blocks_to_window) = if info.context.is_some() {
            let left = info.window_last.saturating_sub(info.height);
            (format!("Attestation window open, closes at height {} (in {} blocks, {})", format::count(info.window_last), format::count(left), blocks_duration(left, secs)), 0)
        } else if next < info.window_first {
            let n = info.window_first - next;
            (format!("Next attestation window opens at height {} (in {} blocks, {})", format::count(info.window_first), format::count(n), blocks_duration(n, secs)), n as i32)
        } else {
            ("No attestation window (epoch 0)".into(), 0)
        };
        let views = stake::bond_views(wallet, info);
        let tip_scan = wallet.scan().cursor().map_or(0, |c| c.height);
        let unbonds = &wallet.staking().unbonds;
        let phase = |v: &stake::BondView| match v.status {
            BondStatus::Slashed => Phase::Slashed,
            BondStatus::Exited => Phase::Withdrawn,
            BondStatus::Exiting => Phase::Withdrawing,
            BondStatus::Exitable => Phase::Withdrawable,
            BondStatus::Unlocking => Phase::Unbonding,
            _ if v.unstake_requested || v.unbond_epoch.is_some() => Phase::Unbonding,
            BondStatus::Submitted | BondStatus::PendingActivation => Phase::Starting,
            BondStatus::Active => Phase::Active,
            BondStatus::Ejected => Phase::Ejected,
        };
        let bonds = views
            .iter()
            .map(|v| {
                let p = phase(v);
                // An unbond request not mined yet: assume it is mined in its request epoch.
                let pending = unbonds.get(&v.index).filter(|_| v.unstake_requested).map(|u| {
                    let lag = wallet.staking().bond(v.index).map_or(info.unlock_lag_epochs, |b| b.unlock_lag_epochs);
                    (u.request_epoch + 1 + lag) * timing.epoch_blocks
                });
                let left = match v.exit_height.or(pending) {
                    Some(h) if p == Phase::Unbonding => format!("{} left", blocks_duration(h.saturating_sub(next), secs)),
                    _ => String::new(),
                };
                let (status, tone) = match p {
                    Phase::Starting => ("Starting", 2),
                    Phase::Active => ("Active", 1),
                    Phase::Unbonding => ("Unbonding", 2),
                    Phase::Withdrawable => ("Withdrawable", 1),
                    Phase::Withdrawing => ("Withdrawing", 2),
                    Phase::Withdrawn => ("Withdrawn", 4),
                    Phase::Slashed => ("Slashed", 3),
                    Phase::Ejected => ("Removed from staking", 3),
                };
                BondRow {
                    index: v.index,
                    amount: format::amount(v.denomination),
                    status: status.into(),
                    tone,
                    claims: if p == Phase::Starting {
                        format!("Earns from epoch {}", v.activation_epoch)
                    } else {
                        if v.claims == 1 {
                            format!("1 claim, {} {}", format::amount(v.claimed), z0_wallet::TICKER)
                        } else {
                            format!("{} claims, {} {}", v.claims, format::amount(v.claimed), z0_wallet::TICKER)
                        }
                    },
                    left,
                    can_unstake: matches!(p, Phase::Active | Phase::Ejected) && v.open,
                    can_withdraw: p == Phase::Withdrawable,
                }
            })
            .collect();
        let mut claims: Vec<&z0_wallet::Note> = wallet.scan().notes.iter().filter(|n| n.key.as_deref().and_then(stake::parse_claim_note_key).is_some()).collect();
        claims.sort_by(|a, b| b.height.cmp(&a.height));
        let claims = claims
            .into_iter()
            .map(|n| {
                let (bond, epoch) = n.key.as_deref().and_then(stake::parse_claim_note_key).unwrap_or_default();
                let m = format::maturity(n.height, tip_scan, timing.reward_maturity);
                ClaimRow {
                    epoch: format!("Epoch {epoch}"),
                    bond: format!("Bond #{bond}"),
                    amount: format::amount(n.amount),
                    status: if n.spent_height.is_some() { "Spent".into() } else { m.label() },
                    mature: m.mature && n.spent_height.is_none(),
                }
            })
            .collect();
        let sum = |f: &dyn Fn(Phase) -> bool| views.iter().filter(|v| f(phase(v))).map(|v| v.denomination).sum();
        Self {
            dev_native: info.dev_native,
            enabled: info.enabled && info.open_bonds,
            height: format::count(info.height),
            epoch: info.epoch as i32,
            window,
            window_open: info.context.is_some(),
            blocks_to_window,
            bonded: format::amount(sum(&|p| matches!(p, Phase::Starting | Phase::Active))),
            unbonding: format::amount(sum(&|p| matches!(p, Phase::Unbonding | Phase::Withdrawable | Phase::Withdrawing))),
            claimed: format::amount(views.iter().map(|v| v.claimed).sum()),
            estimate: format::amount(views.iter().filter(|v| v.status == BondStatus::Active).map(|v| v.estimate_per_epoch).sum()),
            bonds,
            claims,
            queued: wallet.staking().stake_queue.len(),
            auto_attest: wallet.staking().auto_attest && daemon.running,
            daemon: daemon.clone(),
            notice: false,
            voter: String::new(),
            reused: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Starting,
    Active,
    Unbonding,
    Withdrawable,
    Withdrawing,
    Withdrawn,
    Slashed,
    Ejected,
}

/// The live check of the Stake page's amount: how it splits into bonds, or why it cannot.
pub fn check_stake(amount: &str) -> RecipientCheck {
    if amount.trim().is_empty() {
        return RecipientCheck { ok: false, text: String::new() };
    }
    let Ok(a) = z0_wallet::send::parse_amount(amount) else {
        return RecipientCheck { ok: false, text: "Enter a number such as 250".into() };
    };
    let (menu, _) = stake::menu_for(true);
    match stake::plan_stake(a, &menu, stake::MAX_BONDS_PER_STAKE) {
        Ok(plan) => {
            let n = plan.split.bonds.len();
            let (staked, liquid, t) = (format::amount(plan.split.staked), format::amount(plan.split.liquid), z0_wallet::TICKER);
            let text = match (n, plan.split.liquid > 0) {
                (1, false) => format!("{staked} {t} in 1 bond"),
                (1, true) => format!("{staked} {t} in 1 bond, {liquid} {t} stays liquid"),
                (_, false) => format!("{staked} {t} in {n} bonds"),
                (_, true) => format!("{staked} {t} in {n} bonds, {liquid} {t} stays liquid"),
            };
            RecipientCheck { ok: true, text }
        }
        Err(_) => RecipientCheck { ok: false, text: format!("Minimum {} {}", format::amount(menu.iter().copied().min().unwrap_or(0)), z0_wallet::TICKER) },
    }
}

/// The most a new stake can take from `spendable` atoms, less the bond fees (a plain decimal
/// for the amount field, empty below the smallest bond), and that in whole Z0.
pub fn stake_max(spendable: u64) -> (String, u64) {
    let (menu, _) = stake::menu_for(true);
    let bonds = stake::split_amount(spendable, &menu, stake::MAX_BONDS_PER_STAKE).bonds.len() as u64;
    let max = spendable.saturating_sub(bonds.saturating_mul(stake::DEFAULT_STAKE_FEE));
    if stake::plan_stake(max, &menu, stake::MAX_BONDS_PER_STAKE).is_err() {
        return (String::new(), 0);
    }
    (format::plain_amount(max), max / z0_wallet::send::parse_amount("1").unwrap_or(1))
}

/// The newest daemon events, for a status list (newest first).
pub fn recent_events(events: &[AttestEvent], n: usize) -> Vec<String> {
    events.iter().rev().take(n).map(|e| format!("Epoch {}, bond #{}, {}{}", e.epoch, e.bond, e.status, if e.detail.is_empty() { String::new() } else { format!(", {}", e.detail) })).collect()
}

/// The Send screen's progress (the long part is the proof, about 20 minutes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendStatus {
    Idle,
    /// Building and checking the witness with the node.
    Preparing,
    /// Combining small notes (rounds of payments to this wallet) before a payment or an exact
    /// note: the current round or step, in plain words ([`merge_step`]).
    Consolidating(String),
    /// The external prover runs; `percent` is a time-based estimate.
    Proving { elapsed_secs: u64, percent: u8 },
    Submitting,
    Submitted { id: String, valid_until: u64, prove_secs: u64 },
    /// Sent, and the node's answer was lost: the payment stays pending until it is mined or
    /// its window passes.
    Unconfirmed { id: String, valid_until: u64 },
    /// Confirmed by the user while only confirming notes cover it: it is sent from block `at`.
    Queued { at: u64 },
    Cancelled,
    Failed(String),
}

impl SendStatus {
    /// 0 idle, 1 preparing, 2 proving, 3 submitting, 4 submitted, 5 cancelled, 6 failed,
    /// 7 sent without the node's confirmation, 8 queued.
    pub fn code(&self) -> i32 {
        match self {
            Self::Idle => 0,
            Self::Preparing | Self::Consolidating(_) => 1,
            Self::Proving { .. } => 2,
            Self::Submitting => 3,
            Self::Submitted { .. } => 4,
            Self::Cancelled => 5,
            Self::Failed(_) => 6,
            Self::Unconfirmed { .. } => 7,
            Self::Queued { .. } => 8,
        }
    }

    /// The payment id once the payment has gone to the node.
    pub fn payment_id(&self) -> &str {
        match self {
            Self::Submitted { id, .. } | Self::Unconfirmed { id, .. } => id,
            _ => "",
        }
    }

    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Preparing | Self::Consolidating(_) | Self::Proving { .. } | Self::Submitting)
    }

    pub fn label(&self) -> String {
        match self {
            Self::Idle => String::new(),
            Self::Preparing => "Building the payment and checking it with your node".into(),
            Self::Consolidating(step) => step.clone(),
            Self::Proving { elapsed_secs, percent } => format!(
                "Proving the payment: {}m{:02}s elapsed (about {percent}%). You can keep using the wallet.",
                elapsed_secs / 60,
                elapsed_secs % 60
            ),
            Self::Submitting => "Submitting the proven payment to your node".into(),
            Self::Submitted { id, valid_until, prove_secs } => format!(
                "Payment {} submitted after {}m{:02}s of proving. It can be mined until height {}. The sent note is locked until then.",
                format::short_hex(id, 6),
                prove_secs / 60,
                prove_secs % 60,
                format::count(*valid_until)
            ),
            Self::Queued { at } => format!(
                "Queued, sends at block {}. Your change is confirming; the wallet builds, proves and submits the payment then, also after a restart once you sign in.",
                format::count(*at)
            ),
            Self::Unconfirmed { id, valid_until } => format!(
                "Payment {} was sent and the node did not confirm it. It stays pending until it is mined or height {} passes. Do not send it again before then.",
                format::short_hex(id, 6),
                format::count(*valid_until)
            ),
            Self::Cancelled => "Payment cancelled. Nothing was submitted.".into(),
            Self::Failed(m) => format!("Payment failed: {m}"),
        }
    }
}

/// `text` as markdown, with its first `short` turned into a link to `target`.
pub fn linked_markdown(text: &str, short: &str, target: &str) -> String {
    let esc = |s: &str| {
        s.chars().fold(String::new(), |mut out, c| {
            if c.is_ascii_punctuation() {
                out.push('\\');
            }
            out.push(c);
            out
        })
    };
    match text.split_once(short) {
        Some((head, tail)) if !short.is_empty() => format!("{}[{}]({target}){}", esc(head), esc(short), esc(tail)),
        _ => esc(text),
    }
}

/// The Send result line as markdown: the payment's short id links to it.
pub fn send_markdown(text: &str, payment_id: &str) -> String {
    if payment_id.is_empty() {
        return linked_markdown(text, "", "");
    }
    linked_markdown(text, &format::short_hex(payment_id, 6), "payment")
}

/// Address book rows matching `query`, in label order.
pub fn contact_rows(book: &AddressBook, query: &str) -> Vec<ContactRow> {
    book.search(query)
        .into_iter()
        .map(|i| {
            let c = &book.contacts()[i];
            ContactRow {
                index: i,
                label: c.label.clone(),
                initial: c.label.chars().next().map(|ch| ch.to_uppercase().collect::<String>()).unwrap_or_default(),
                fingerprint: c.fingerprint(),
                capability: c.capability.clone(),
            }
        })
        .collect()
}

/// The live check of a pasted recipient (Send page, address book editor).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientCheck {
    pub ok: bool,
    /// The fingerprint (and contact) when ok, else why not; empty for empty input.
    pub text: String,
}

/// Check `text` as a recipient on `network`: a contact's label (exact, any case), a z0 address
/// or a legacy hex identity. Labels are only matched when `contacts` is given.
pub fn check_recipient(text: &str, network: &str, contacts: &[ContactRow]) -> RecipientCheck {
    let t = text.trim();
    if t.is_empty() {
        return RecipientCheck { ok: false, text: String::new() };
    }
    if let Some(c) = contacts.iter().find(|c| c.label.eq_ignore_ascii_case(t)) {
        return RecipientCheck { ok: true, text: format!("Contact {}, {}", c.label, c.fingerprint) };
    }
    let chain = z0_wallet::chain_id_for_network(network);
    if z0_wallet::address::short::is_short_address(t) {
        return match z0_wallet::address::short::ShortAddress::decode(t, &chain) {
            Ok(_) => RecipientCheck { ok: true, text: format!("Short address {}, your node resolves it", z0_wallet::address::short_form(t)) },
            Err(e) => RecipientCheck { ok: false, text: format!("Short address: {e}") },
        };
    }
    match z0_wallet::address_book::check_address(t, chain) {
        Ok(address) => {
            let fp = z0_wallet::address::short_form(&address);
            let saved = contacts.iter().find(|c| c.capability == address).map(|c| format!(", saved as {}", c.label)).unwrap_or_default();
            RecipientCheck { ok: true, text: format!("{fp}{saved}") }
        }
        Err(e) => {
            let m = match e {
                WalletError::Format(m) => m,
                other => other.to_string(),
            };
            let mut c = m.chars();
            RecipientCheck { ok: false, text: c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default() }
        }
    }
}

/// Contacts whose label, fingerprint or address contains `query` (any case), for the Send
/// page's recipient picker. An empty query lists them all.
pub fn filter_contacts(contacts: &[ContactRow], query: &str) -> Vec<ContactRow> {
    let q = query.trim().to_lowercase();
    contacts
        .iter()
        .filter(|c| q.is_empty() || c.label.to_lowercase().contains(&q) || c.fingerprint.to_lowercase().contains(&q) || c.capability.to_lowercase().starts_with(&q))
        .cloned()
        .collect()
}

/// The label of the contact whose address (or label) `text` is, or empty. Addresses are
/// compared after the same check as [`check_recipient`] (any case, legacy hex accepted).
pub fn saved_contact(text: &str, network: &str, contacts: &[ContactRow]) -> String {
    let t = text.trim();
    if t.is_empty() {
        return String::new();
    }
    if let Some(c) = contacts.iter().find(|c| c.label.eq_ignore_ascii_case(t)) {
        return c.label.clone();
    }
    match z0_wallet::address_book::check_address(t, z0_wallet::chain_id_for_network(network)) {
        Ok(address) => contacts.iter().find(|c| c.capability == address).map(|c| c.label.clone()).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// The bond sizes of an open stake ([`stake::menu_for`], the list the amount check uses), in
/// whole Z0 and as the quick buttons show them.
pub fn stake_sizes() -> Vec<(u64, String)> {
    let one = z0_wallet::ATOMS_PER_COIN;
    stake::menu_for(true).0.iter().map(|d| (d / one, format::count(d / one))).collect()
}

/// The fee floor of one stake preparation (a payment to this wallet: one input, two outputs).
pub fn stake_prep_fee() -> String {
    let (base, item) = z0_wallet::FEE_FLOOR;
    format!("Preparing uses a {} {} fee", format::amount(base + 3 * item), z0_wallet::TICKER)
}

/// The standard fee steps ([`z0_wallet::send::FEE_TIERS`]) for the Send page's fee chips.
pub fn fee_tiers() -> Vec<FeeTier> {
    z0_wallet::send::FEE_TIERS
        .iter()
        .map(|(name, atoms)| {
            let label = match *name {
                "zero" => "No fee".to_string(),
                "low" => "Low".to_string(),
                "normal" => "Normal".to_string(),
                "high" => "High".to_string(),
                n => format::capitalized(n),
            };
            FeeTier { label, amount: format::plain_amount(*atoms), note: if *atoms == 0 { "Free".into() } else { format::plain_amount(*atoms) } }
        })
        .collect()
}

/// The live check of the Send page's amount: `ok` with the total (amount + fee, with ticker), or why the
/// payment cannot be made. `largest` is the largest single spendable note in atoms (one note
/// pays one payment). Empty input gives ok = false and an empty text.
pub fn check_amount(amount: &str, fee: &str, largest: u64, maturity_span: &str) -> RecipientCheck {
    check_amount_queued(amount, fee, largest, (0, 0), maturity_span)
}

/// [`check_amount`] when `queue` (the largest confirming note or change and the height it is
/// spendable from) can pay it later: the payment is queued until then.
pub fn check_amount_queued(amount: &str, fee: &str, largest: u64, queue: (u64, u64), maturity_span: &str) -> RecipientCheck {
    if amount.trim().is_empty() {
        return RecipientCheck { ok: false, text: String::new() };
    }
    let a = match z0_wallet::send::parse_amount(amount) {
        Ok(0) => return RecipientCheck { ok: false, text: "Enter an amount above zero.".into() },
        Ok(a) => a,
        Err(_) => return RecipientCheck { ok: false, text: "Enter a number such as 12.5 (up to 8 decimals).".into() },
    };
    let f = z0_wallet::send::parse_fee(fee).unwrap_or(0);
    match a.checked_add(f) {
        Some(total) if total <= largest => RecipientCheck { ok: true, text: format!("{} {}", format::amount(total), z0_wallet::TICKER) },
        Some(total) if total < queue.0 => RecipientCheck { ok: true, text: format!("{} {}. Queued, sends at block {}", format::amount(total), z0_wallet::TICKER, format::count(queue.1)) },
        _ if largest == 0 => RecipientCheck { ok: false, text: format!("Nothing is spendable yet: rewards mature {maturity_span} after their block.") },
        _ => RecipientCheck { ok: false, text: format!("Above what one payment can spend now ({} {}).", format::amount(largest), z0_wallet::TICKER) },
    }
}

/// The Activity rows of the queued payments, in the order they go out: the first once the
/// confirming note spendable at `queue_at` is, each later one after the one before it.
fn queued_rows(scan: &z0_wallet::ScanState, queue_at: u64) -> Vec<NoteRow> {
    scan.queued_sends
        .iter()
        .enumerate()
        .map(|(i, q)| {
            let to = match q.label.as_str() {
                "" => hex::decode(&q.to).map(|c| z0_wallet::fingerprint(&c)).unwrap_or_default(),
                label => label.to_string(),
            };
            let eta = match i {
                0 if queue_at > 0 => format!("Sends at block {}", format::count(queue_at)),
                0 => String::new(),
                _ => "After the payment before it".to_string(),
            };
            NoteRow {
                height: (i + 1).to_string(),
                role: "Payment queued".into(),
                amount: z0_wallet::send::parse_amount(&q.amount).map_or_else(|_| q.amount.clone(), format::amount),
                mature: false,
                status: "Queued".into(),
                commitment: to,
                kind: 8,
                badge: "Queued".into(),
                eta,
                progress: 0,
                id: String::new(),
            }
        })
        .collect()
}

/// Fee room kept per queued payment: its own fee floor and three inputs.
pub const QUEUE_MARGIN: u64 = z0_wallet::FEE_FLOOR.0 + 3 * z0_wallet::FEE_FLOOR.1;

/// What the queued payments take: their amounts and fees.
pub fn queued_total(scan: &z0_wallet::ScanState) -> u64 {
    scan.queued_sends
        .iter()
        .map(|q| z0_wallet::send::parse_amount(&q.amount).unwrap_or(0).saturating_add(z0_wallet::send::parse_fee(&q.fee).unwrap_or(0)))
        .fold(0u64, u64::saturating_add)
}

/// The most one payment of up to `inputs` notes can spend: the largest note alone, or the
/// largest notes at the largest pinned input count less the fee of each further input.
pub fn payable(scan: &z0_wallet::ScanState, inputs: usize) -> u64 {
    let mut notes: Vec<u64> = scan.notes.iter().filter(|n| scan.is_spendable(n)).map(|n| n.amount).collect();
    notes.sort_unstable_by(|a, b| b.cmp(a));
    let one = notes.first().copied().unwrap_or(0);
    let k = z0_wallet::send::INPUT_SHAPES.iter().rev().copied().find(|&s| s <= inputs.max(1) && s <= notes.len()).unwrap_or(0);
    let more = notes[..k].iter().sum::<u64>().saturating_sub((k as u64).saturating_sub(1) * z0_wallet::FEE_FLOOR.1);
    one.max(more)
}

/// What one payment from the Send page can send once small notes are merged first, in merges
/// of `merge_inputs` notes and a payment of as many: the spendable notes less the fee floor of
/// every merge and of the payment ([`z0_wallet::consolidate::sendable_after_merges`]).
pub fn mergeable(scan: &z0_wallet::ScanState, network: &str, merge_inputs: usize) -> u64 {
    let floor = z0_wallet::send::profile_fee_floor(network).unwrap_or(z0_wallet::FEE_FLOOR);
    z0_wallet::consolidate::sendable_after_merges(scan, merge_inputs, merge_inputs, floor)
}

/// Notes per payment and per merge on `network` when the prover has the memory: 8 on main and
/// test, 4 on dev. A payment spends up to this many notes before it needs merges.
pub fn merge_inputs_for(network: &str) -> usize {
    if network == "z0-dev" {
        crate::worker::EXACT_MERGE_INPUTS
    } else {
        crate::worker::MAIN_MERGE_INPUTS
    }
}

/// [`check_amount_queued`] on the Send page: an amount above what the largest notes pay, within
/// `mergeable`, is sent after merging small notes.
pub fn check_send_amount(amount: &str, fee: &str, largest: u64, queue: (u64, u64), mergeable: u64, maturity_span: &str) -> RecipientCheck {
    let c = check_amount_queued(amount, fee, largest, queue, maturity_span);
    if c.ok || largest == 0 {
        return c;
    }
    let (Ok(a), f) = (z0_wallet::send::parse_amount(amount), z0_wallet::send::parse_fee(fee).unwrap_or(0)) else { return c };
    match a.checked_add(f) {
        Some(total) if a > 0 && total <= mergeable => RecipientCheck {
            ok: true,
            text: format!("{} {}. No single payment you received covers it, so the wallet combines smaller ones first. This takes a few minutes", format::amount(total), z0_wallet::TICKER),
        },
        _ if mergeable > largest => RecipientCheck { ok: false, text: format!("Above what this wallet can send now ({} {}).", format::amount(mergeable), z0_wallet::TICKER) },
        _ => c,
    }
}

/// A step of the merges before a payment ([`z0_wallet::consolidate::MergeEvent`]) in plain
/// words. `notes` keeps the notes of the current round from its `Round` event.
pub fn merge_step(e: &z0_wallet::consolidate::MergeEvent, notes: &mut usize) -> String {
    use z0_wallet::consolidate::MergeEvent;
    match e {
        MergeEvent::Round { round, merges, notes: n, .. } => {
            *notes = *n;
            format!("Round {round}: combining {n} small payments into {merges} larger {}.", if *merges == 1 { "one" } else { "ones" })
        }
        MergeEvent::Merge { step, steps, notes: k, .. } => format!("Combining {} small payments, step {step} of {steps}.", (*notes).max(*k)),
        MergeEvent::SlotBusy => "Waiting for another proof on this computer to finish.".into(),
        MergeEvent::Rebuild(_) => "A step took longer than the payment window allows, proving it again.".into(),
        MergeEvent::Waiting => "Waiting for the combined payments to confirm. The payment follows on its own.".into(),
    }
}

/// The most this wallet can send in one payment with `fee` (a plain decimal for the amount
/// field), or empty if nothing is spendable.
pub fn max_amount(fee: &str, largest: u64) -> String {
    let f = z0_wallet::send::parse_fee(fee).unwrap_or(0);
    match largest.checked_sub(f) {
        Some(m) if m > 0 => format::plain_amount(m),
        _ => String::new(),
    }
}

/// The payment prover, as Settings and Send show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProverStatus {
    /// 1 ready, 2 problem, 3 not set up.
    pub state: i32,
    /// "Fast prover, graphics card", "OpenVM prover", ...
    pub kind: String,
    /// One line: what was checked, or what is wrong.
    pub text: String,
    /// How long one payment proof takes ("about 1 minute"), for Send.
    pub estimate: String,
    /// The fast (payment-air) prover: no paths to set in Settings.
    pub fast: bool,
}

impl ProverStatus {
    pub fn not_set_up() -> Self {
        Self {
            state: 3,
            kind: "Not set up".into(),
            text: "Sending needs a payment prover on this computer. Release builds include one. A development build points at it here.".into(),
            estimate: String::new(),
            fast: false,
        }
    }

    pub fn openvm() -> Self {
        Self {
            state: 1,
            kind: "OpenVM prover".into(),
            text: "Files found. The node accepts only proofs of the pinned program.".into(),
            estimate: "about 20 minutes and 4 GB of memory".into(),
            fast: false,
        }
    }

    pub fn fast(gpu: bool, keys_checked: bool, node_error: &str) -> Self {
        let kind = if gpu { "Fast prover, graphics card" } else { "Fast prover, processor" };
        let text = if keys_checked {
            "Ready. Its keys match the ones your node pins.".to_string()
        } else {
            format!("Ready. Its keys are compared with your node before each payment (not reachable now: {node_error}).")
        };
        Self { state: 1, kind: kind.into(), text, estimate: if gpu { "a few seconds" } else { "about 1 minute" }.into(), fast: true }
    }

    pub fn problem(kind: &str, error: &str) -> Self {
        Self { state: 2, kind: kind.into(), text: sentence(error), estimate: String::new(), fast: kind.starts_with("Fast") }
    }
}

/// One line about a verified payment proof (Settings, "Check a payment proof").
pub fn verified_text(v: &z0_wallet::payproof::Verified) -> String {
    format!(
        "Valid: {} {} to {} in block {} ({}, {}).",
        format::amount(v.amount),
        z0_wallet::TICKER,
        z0_wallet::address::short_form(&v.address),
        format::count(v.height),
        if v.confirmations == 1 { "1 confirmation".to_string() } else { format!("{} confirmations", format::count(v.confirmations)) },
        if v.is_final { "final" } else { "not final yet" }
    )
}

/// A pasted `z0:` payment-request link, as the Send page shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestView {
    /// The text is a `z0:` link (whether or not it is valid).
    pub is_link: bool,
    pub ok: bool,
    /// Why the link is refused (when `is_link && !ok`).
    pub error: String,
    pub address: String,
    /// The requested amount as a plain decimal for the amount field, or empty.
    pub amount: String,
    pub label: String,
    pub message: String,
}

/// Read `text` as a `z0:` payment request (Send: "paste a link"). The address is checked for
/// `network` like a pasted address; label and message are display text only.
pub fn parse_request(text: &str, network: &str) -> RequestView {
    if !z0_wallet::uri::is_uri(text) {
        return RequestView::default();
    }
    let refuse = |m: String| RequestView { is_link: true, error: m, ..Default::default() };
    let req = match z0_wallet::uri::parse(text) {
        Ok(r) => r,
        Err(e) => return refuse(sentence(&error_text(e))),
    };
    if let Err(e) = z0_wallet::address_book::check_address(&req.address, z0_wallet::chain_id_for_network(network)) {
        return refuse(sentence(&error_text(e)));
    }
    RequestView {
        is_link: true,
        ok: true,
        error: String::new(),
        address: req.address,
        amount: req.amount.map(format::plain_amount).unwrap_or_default(),
        label: req.label.unwrap_or_default(),
        message: req.message.unwrap_or_default(),
    }
}

/// Receive: the `z0:` link asking for a payment to `address`, with an optional amount, label
/// (who asks) and message (what for). `ok` with the link, or why the input is refused.
pub fn request_link(address: &str, amount: &str, label: &str, message: &str) -> RecipientCheck {
    let amount = match amount.trim() {
        "" => None,
        a => match z0_wallet::send::parse_amount(a) {
            Ok(0) => return RecipientCheck { ok: false, text: "The amount must be above zero, or empty to let the payer choose.".into() },
            Ok(v) => Some(v),
            Err(_) => return RecipientCheck { ok: false, text: "Enter the amount as a number such as 12.5 (up to 8 decimals).".into() },
        },
    };
    let text = |t: &str| {
        let t = t.trim();
        (!t.is_empty()).then(|| t.to_string())
    };
    let req = z0_wallet::uri::PaymentRequest { address: address.to_string(), amount, label: text(label), message: text(message) };
    let link = z0_wallet::uri::format(&req);
    // The same rules the payer's wallet applies (length, control characters).
    match z0_wallet::uri::parse(&link) {
        Ok(_) => RecipientCheck { ok: true, text: link },
        Err(e) => RecipientCheck { ok: false, text: sentence(&error_text(e)) },
    }
}

fn error_text(e: WalletError) -> String {
    match e {
        WalletError::Format(m) => m,
        other => other.to_string(),
    }
}

/// Upper-case first letter.
fn sentence(m: &str) -> String {
    let mut c = m.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

/// The offline text, with what the transport reported when the message names an address.
fn offline_label(m: &str) -> String {
    const BASE: &str = "Node offline: z0d is not reachable";
    let Some((_, rest)) = m.split_once("cannot reach ") else { return BASE.into() };
    let cause = match rest.rsplit_once(": ") {
        Some(("node", why)) => why.to_string(),
        Some((url, "Connection Failed")) => format!("nothing accepts connections at {url}"),
        Some((url, "Dns Failed")) => format!("{url} was not found"),
        Some((url, why)) => format!("{url}: {why}"),
        None => return BASE.into(),
    };
    format!("{BASE} ({cause})")
}

/// Connection to z0d, for the indicator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeStatus {
    /// Not checked yet.
    Unknown,
    Online { network: String, height: u64 },
    /// Could not reach the node (not running, wrong URL).
    Offline(String),
    /// Reached, but refused or unusable (bad token, wrong chain, bad data).
    Problem(String),
}

impl NodeStatus {
    /// Map a core error from talking to the node.
    pub fn from_error(e: &WalletError) -> Self {
        match e {
            WalletError::Node(m) if m.starts_with("no public node") => Self::Offline("Public nodes not reachable".into()),
            WalletError::Node(m) if m.contains("cannot reach") => Self::Offline(offline_label(m)),
            WalletError::Node(m) if m.contains("unauthorized") => Self::Problem("Node refused the RPC token".into()),
            WalletError::Node(m) if m.contains("RPC token file") => Self::Problem("No RPC token: check the token file in Settings".into()),
            WalletError::Node(m) if m.starts_with("the node is syncing") => Self::Problem("Node syncing, balance kept".into()),
            WalletError::WrongChain { node, .. } => Self::Problem(format!("Wrong network: node serves {node}")),
            WalletError::Node(m) => Self::Problem(format!("Node error: {m}")),
            other => Self::Problem(other.to_string()),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Unknown => "Connecting".into(),
            Self::Online { network, height } => format!("Online, {network}, height {}", format::count(*height)),
            Self::Offline(m) | Self::Problem(m) => m.clone(),
        }
    }

    pub fn is_online(&self) -> bool {
        matches!(self, Self::Online { .. })
    }
}

/// The wallet's sync state, for the Balance screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncStatus {
    Idle,
    Syncing,
    Synced { tip: u64, new_notes: usize, rewound: u64 },
    /// At the tip, with `blocks` blocks still to search for this wallet's payments.
    Checking { blocks: u64 },
    /// Synced without the keys: `blocks` blocks with payments wait for a sign-in.
    Unchecked { tip: u64, blocks: usize },
    /// Synced, but the search for incoming payments failed.
    ReceiveFailed { tip: u64, error: String },
    Failed(String),
}

impl SyncStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Idle => "Not synced yet".into(),
            Self::Syncing => "Syncing".into(),
            Self::Synced { tip, new_notes: 0, rewound: 0 } => format!("Up to date at height {}", format::count(*tip)),
            Self::Synced { tip, new_notes, rewound } => {
                let mut s = format!("Synced to height {}", format::count(*tip));
                if *new_notes > 0 {
                    s.push_str(&format!(", {new_notes} new note{}", if *new_notes == 1 { "" } else { "s" }));
                }
                if *rewound > 0 {
                    s.push_str(&format!(", {rewound} blocks rewound (reorg)"));
                }
                s
            }
            Self::Checking { blocks } => format!("Checking payments, {} blocks left", format::count(*blocks)),
            Self::Unchecked { blocks, .. } => format!("{} blocks with payments not checked yet: sign in to see incoming payments", format::count(*blocks as u64)),
            Self::ReceiveFailed { tip, error } => format!("Up to date at height {}, incoming payments not checked: {error}", format::count(*tip)),
            Self::Failed(m) => format!("Sync failed: {m}"),
        }
    }
}

/// A test network wallet's address on the main network: what `z0-wallet address --network
/// main` prints for the same words, so an allocation can be handed over from the test wallet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MainnetAddress {
    pub address: String,
    pub short: String,
    pub capability_hex: String,
    pub fingerprint: String,
}

/// [`MainnetAddress`] of `wallet`, with the owner binding of `binder` (the payment prover's).
/// Only on the test network: the main network never shows another network's address.
pub fn mainnet_address(wallet: &Wallet, keys: &WalletKeys, binder: &dyn Fn(&[u8]) -> Result<[u8; 64], WalletError>) -> Result<MainnetAddress, WalletError> {
    if crate::network::Kind::of(wallet.network()) != crate::network::Kind::Test {
        return Err(WalletError::Format("only a test network wallet shows its mainnet address".into()));
    }
    let a = wallet.address_on(keys, "main", binder)?;
    Ok(MainnetAddress { fingerprint: z0_wallet::fingerprint(&a.capability), capability_hex: hex::encode(&a.capability), address: a.address, short: a.short })
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_wallet::KdfParams;

    /// The mainnet address a test wallet shows is the golden vector of its words on z0-main,
    /// and what `z0-wallet address --network main` derives (`Wallet::address_on`).
    #[test]
    fn mainnet_address_of_a_test_wallet() {
        use sha3::{Digest, Sha3_256};
        let golden: serde_json::Value = serde_json::from_str(include_str!("../tests/data/address-golden.json")).unwrap();
        let binder = |pk: &[u8]| -> Result<[u8; 64], WalletError> {
            let id = hex::encode(Sha3_256::digest(pk));
            golden["seeds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["ml_dsa_pk_sha3_256"] == id.as_str())
                .and_then(|s| hex::decode(s["d2_binding"].as_str()?).ok()?.try_into().ok())
                .ok_or_else(|| WalletError::Format("no pinned binding".into()))
        };
        let pass = b"mainnet address test";
        for seed in golden["seeds"].as_array().unwrap() {
            let phrase = seed["phrase"].as_str().unwrap();
            let main = &seed["networks"]["z0-main"];
            let form = || z0_wallet::CapabilityForm::V3(Some((z0_wallet::node::MAIN_PAYMENT_KIND, &binder)));
            let w = Wallet::restore_from_phrase_as("z0-test", phrase, pass, KdfParams::insecure_for_tests(), 0, form()).unwrap();
            let keys = w.unlock(pass).unwrap();
            let a = mainnet_address(&w, &keys, &binder).unwrap();
            assert_eq!(a.address, main["address"].as_str().unwrap());
            assert_eq!(a.short, main["short"].as_str().unwrap());
            let cap = hex::decode(&a.capability_hex).unwrap();
            assert_eq!(hex::encode(Sha3_256::digest(&cap)), main["capability_sha3_256"].as_str().unwrap());
            assert_eq!(a.fingerprint, z0_wallet::fingerprint(&cap));
            let cli = w.address_on(&keys, "main", &binder).unwrap();
            assert_eq!((cli.address, cli.short, cli.capability), (a.address.clone(), a.short.clone(), cap));
            assert_ne!(a.address, w.address());
            // A main wallet never shows another network's address.
            let m = Wallet::restore_from_phrase_as("z0-main", phrase, pass, KdfParams::insecure_for_tests(), 0, form()).unwrap();
            assert_eq!(m.address(), a.address);
            let mkeys = m.unlock(pass).unwrap();
            assert!(mainnet_address(&m, &mkeys, &binder).is_err());
        }
    }

    #[test]
    fn request_links_round_trip() {
        let w = Wallet::create("z0-dev", b"request link test", KdfParams::insecure_for_tests()).unwrap();
        let link = request_link(&w.address(), "2.5", "Test shop", "Order 42");
        assert!(link.ok, "{}", link.text);
        assert!(link.text.starts_with("z0:z0dev1") && link.text.contains("amount=2.5") && link.text.contains("label=Test%20shop"));
        let r = parse_request(&link.text, "z0-dev");
        assert!(r.is_link && r.ok, "{}", r.error);
        assert_eq!((r.address.as_str(), r.amount.as_str(), r.label.as_str(), r.message.as_str()), (w.address().as_str(), "2.5", "Test shop", "Order 42"));
        // No amount: the payer chooses.
        assert!(request_link(&w.address(), "", "", "").text.find('?').is_none());
        assert!(!request_link(&w.address(), "0", "", "").ok);
        assert!(!request_link(&w.address(), "abc", "", "").ok);
        // Another network's wallet refuses the link; a bare address is not a link.
        let other = parse_request(&link.text, "z0-main");
        assert!(other.is_link && !other.ok && !other.error.is_empty());
        assert!(!parse_request(&w.address(), "z0-dev").is_link);
    }

    #[test]
    fn sent_payment_row_carries_its_payment_id() {
        let mut w = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let friend = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let sent = |id: &str| z0_wallet::scan::SentPayment {
            id: id.into(),
            commitment: "cd".repeat(64),
            opening: String::new(),
            recipient: friend.capability_hex().into(),
            to: "Exchange".into(),
            amount: 150_000_000,
            fee: 401_000,
            inputs: Vec::new(),
            change_outputs: Vec::new(),
            created_unix: 0,
        };
        w.scan_mut().sent = vec![sent(&"e5".repeat(64)), sent("")];
        let v = WalletView::new(&w, Path::new("w.json"));
        assert_eq!(v.notes.len(), 2);
        assert_eq!(v.notes[0].kind, 6);
        assert_eq!(v.notes[0].id, "e5".repeat(64));
        assert_eq!(v.notes[0].commitment, format::short_hex(&"e5".repeat(64), 8));
        assert_eq!(v.notes[1].id, "cd".repeat(64));
        let st = SendStatus::Submitted { id: "ab".repeat(64), valid_until: 36_250, prove_secs: 12 };
        assert_eq!(st.payment_id(), "ab".repeat(64));
        assert_eq!(SendStatus::Queued { at: 9 }.payment_id(), "");
        let md = send_markdown(&st.label(), st.payment_id());
        assert!(md.starts_with("Payment [ababab\u{2026}ababab](payment) submitted after 0m12s"), "{md}");
        assert!(md.contains("height 36\\,250\\."), "{md}");
        assert_eq!(linked_markdown("a_b *c* [d]", "", ""), "a\\_b \\*c\\* \\[d\\]");
    }

    #[test]
    fn activity_shows_each_queued_payment_first_in_queue_order() {
        let mut w = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let friend = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let queued = |label: &str, amount: &str| z0_wallet::scan::QueuedSend {
            to: friend.capability_hex().into(),
            tag: String::new(),
            label: label.into(),
            amount: amount.into(),
            fee: String::new(),
            created_unix: 0,
        };
        w.scan_mut().queued_sends = vec![queued("Payee", "2"), queued("", "3.5")];
        let v = WalletView::new(&w, Path::new("w.json"));
        assert_eq!(v.queued_sends, 2);
        assert_eq!(v.notes.len(), 2);
        let row = |n: &NoteRow| (n.kind, n.height.clone(), n.commitment.clone(), n.amount.clone(), n.badge.clone(), n.eta.clone());
        assert_eq!(row(&v.notes[0]), (8, "1".into(), "Payee".into(), "2.00000000".into(), "Queued".into(), String::new()));
        assert_eq!(row(&v.notes[1]), (8, "2".into(), friend.fingerprint(), "3.50000000".into(), "Queued".into(), "After the payment before it".into()));
        assert_eq!(v.notes[0].role, "Payment queued");
        assert!(queued_rows(w.scan(), 24_534)[0].eta == "Sends at block 24,534");
    }

    #[test]
    fn fresh_wallet_view() {
        let w = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let v = WalletView::new(&w, Path::new("w.json"));
        assert_eq!(v.network, "z0-dev");
        assert_eq!(v.total, "0.00000000");
        assert_eq!(v.spendable, "0.00000000");
        assert!(v.staked.is_empty());
        assert_eq!(v.tip, None);
        assert!(v.notes.is_empty());
        assert_eq!(v.fingerprint, w.fingerprint());
        assert!(v.fingerprint.starts_with("z0dev1") && v.fingerprint.contains('\u{2026}'));
        assert_eq!(v.address, w.address());
        assert!(v.address.starts_with("z0dev1"));
        assert!(v.qr.as_ref().is_some_and(|q| q.version <= 40));
        assert_eq!(v.capability_hex.len(), v.capability_bytes * 2);
    }

    #[test]
    fn recipient_checks() {
        let me = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let friend = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let other = Wallet::create_with_phrase_as("z0-test", b"view model test", KdfParams::insecure_for_tests(), z0_wallet::CapabilityForm::main_for_tests()).unwrap().0;
        let mut book = AddressBook::new(&me);
        book.add("Friend", &friend.address(), me.chain_id()).unwrap();
        let rows = contact_rows(&book, "");
        assert_eq!(rows[0].capability, friend.address());
        assert_eq!(rows[0].fingerprint, friend.fingerprint());
        assert_eq!(check_recipient("  ", "z0-dev", &rows), RecipientCheck { ok: false, text: String::new() });
        let by_label = check_recipient("friend", "z0-dev", &rows);
        assert!(by_label.ok && by_label.text.contains("Contact Friend"), "{by_label:?}");
        let by_address = check_recipient(&friend.address(), "z0-dev", &rows);
        assert!(by_address.ok && by_address.text.starts_with(&friend.fingerprint()) && by_address.text.contains("saved as Friend"), "{by_address:?}");
        let by_hex = check_recipient(other.capability_hex(), "z0-test", &[]);
        assert_eq!(by_hex, RecipientCheck { ok: true, text: other.fingerprint() });
        let wrong_net = check_recipient(&other.address(), "z0-dev", &rows);
        assert!(!wrong_net.ok && wrong_net.text.contains("different network"), "{wrong_net:?}");
        let mut typo = friend.address();
        typo.truncate(typo.len() - 1);
        let t = check_recipient(&typo, "z0-dev", &rows);
        assert!(!t.ok && t.text.contains("checksum"), "{t:?}");
        assert!(!check_recipient("bob", "z0-dev", &rows).ok);
        assert_eq!(saved_contact(&friend.address(), "z0-dev", &rows), "Friend");
        assert_eq!(saved_contact(&friend.address().to_uppercase(), "z0-dev", &rows), "Friend");
        assert_eq!(saved_contact("FRIEND", "z0-dev", &rows), "Friend");
        assert_eq!(saved_contact(&other.address(), "z0-dev", &rows), "");
        assert_eq!(saved_contact("", "z0-dev", &rows), "");
    }

    #[test]
    fn send_helpers() {
        let rows = vec![
            ContactRow { index: 0, label: "Alice".into(), initial: "A".into(), fingerprint: "z0dev1aaaa\u{2026}bbbb".into(), capability: "z0dev1aaaaxyz".into() },
            ContactRow { index: 1, label: "Bob's pool".into(), initial: "B".into(), fingerprint: "z0dev1cccc\u{2026}dddd".into(), capability: "z0dev1ccccxyz".into() },
        ];
        assert_eq!(filter_contacts(&rows, "").len(), 2);
        assert_eq!(filter_contacts(&rows, "POOL")[0].label, "Bob's pool");
        assert_eq!(filter_contacts(&rows, "dddd")[0].index, 1);
        assert!(filter_contacts(&rows, "carol").is_empty());

        let tiers = fee_tiers();
        assert_eq!(tiers.len(), 4);
        assert_eq!((tiers[0].label.as_str(), tiers[0].amount.as_str()), ("No fee", "0"));
        assert_eq!((tiers[2].label.as_str(), tiers[2].amount.as_str()), ("Normal", "0.0001"));
        for t in &tiers {
            assert!(z0_wallet::send::is_standard_fee(z0_wallet::send::parse_fee(&t.amount).unwrap()));
        }

        let largest = 100_000_000_000; // 1,000 Z0
        assert_eq!(check_amount("", "0", largest, "a day"), RecipientCheck { ok: false, text: String::new() });
        assert!(check_amount("12.5", "0.0001", largest, "a day").ok);
        assert!(check_amount("12.5", "0.0001", largest, "a day").text.contains("12.50010000"));
        assert!(!check_amount("1000", "0.0001", largest, "a day").ok);
        assert!(check_amount("1000", "0", largest, "a day").ok);
        assert!(!check_amount("abc", "0", largest, "a day").ok);
        assert!(!check_amount("0", "0", largest, "a day").ok);
        assert!(check_amount("1", "0", 0, "a day").text.contains("mature a day after"));
        assert_eq!(max_amount("0.0001", largest), "999.9999");
        assert_eq!(max_amount("0", largest), "1000");
        let coin = z0_wallet::ATOMS_PER_COIN;
        let merge = check_send_amount("150", "0", 63 * coin, (0, 0), 200 * coin, "a day");
        assert!(merge.ok && merge.text.contains("combines smaller ones first"), "{merge:?}");
        assert!(check_send_amount("50", "0", 63 * coin, (0, 0), 200 * coin, "a day").text.ends_with("Z0"));
        let over = check_send_amount("250", "0", 63 * coin, (0, 0), 200 * coin, "a day");
        assert!(!over.ok && over.text.contains("can send now"), "{over:?}");
        assert_eq!(max_amount("0", 0), "");
    }

    #[test]
    fn merge_steps_read_as_plain_words() {
        use z0_wallet::consolidate::MergeEvent;
        let mut notes = 0;
        let round = MergeEvent::Round { round: 1, merges: 6, notes: 43, need: 1, max_inputs: 2, merge_inputs: 8, more: true };
        assert_eq!(merge_step(&round, &mut notes), "Round 1: combining 43 small payments into 6 larger ones.");
        assert_eq!(notes, 43);
        assert_eq!(merge_step(&MergeEvent::Merge { step: 2, steps: 6, notes: 8, amount: 1 }, &mut notes), "Combining 43 small payments, step 2 of 6.");
        let one = MergeEvent::Round { round: 2, merges: 1, notes: 6, need: 1, max_inputs: 2, merge_inputs: 8, more: false };
        assert_eq!(merge_step(&one, &mut notes), "Round 2: combining 6 small payments into 1 larger one.");
        assert!(merge_step(&MergeEvent::Waiting, &mut notes).contains("confirm"));
        assert!(merge_step(&MergeEvent::SlotBusy, &mut notes).contains("another proof"));
        assert_eq!(SendStatus::Consolidating("Combining 3 small payments, step 1 of 1.".into()).label(), "Combining 3 small payments, step 1 of 1.");
    }

    #[test]
    fn node_status_mapping() {
        let off = NodeStatus::from_error(&WalletError::Node("cannot reach http://127.0.0.1:9930: Connection Failed".into()));
        assert_eq!(off, NodeStatus::Offline("Node offline: z0d is not reachable (nothing accepts connections at http://127.0.0.1:9930)".into()));
        assert!(!off.is_online());
        let bare = NodeStatus::from_error(&WalletError::Node("cannot reach node".into()));
        assert_eq!(bare, NodeStatus::Offline("Node offline: z0d is not reachable".into()));
        let slow = NodeStatus::from_error(&WalletError::Node("cannot reach node: timed out".into()));
        assert_eq!(slow, NodeStatus::Offline("Node offline: z0d is not reachable (timed out)".into()));
        assert!(matches!(NodeStatus::from_error(&WalletError::Node("unauthorized (check the RPC token file)".into())), NodeStatus::Problem(m) if m.contains("refused")));
        let nt = NodeStatus::from_error(&WalletError::Node("cannot read the RPC token file x: not found".into()));
        assert!(matches!(nt, NodeStatus::Problem(m) if m.starts_with("No RPC token")));
        let wc = NodeStatus::from_error(&WalletError::WrongChain { wallet: "z0-dev".into(), node: "other (protocol 1)".into() });
        assert!(wc.label().contains("Wrong network"));
        let behind = NodeStatus::from_error(&WalletError::Node("the node is syncing: at height 900, this wallet is at 1200".into()));
        assert_eq!(behind.label(), "Node syncing, balance kept");
        let on = NodeStatus::Online { network: "z0-dev".into(), height: 12_345 };
        assert_eq!(on.label(), "Online, z0-dev, height 12,345");
        assert!(on.is_online());
    }

    #[test]
    fn stake_view_of_a_fresh_wallet_and_a_dev_node() {
        let w = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let info = StakingInfo {
            enabled: true,
            height: 8_640,
            epoch: 6,
            window_first: 6 * 1440 + 60,
            window_last: 7 * 1440 - 1,
            dev_native: true,
            reward_budget: 1440 * 288_000_000,
            open_bonds: true,
            ..Default::default()
        };
        let v = StakeView::new(&w, Some(&info), &DaemonStatus::default());
        assert!(v.dev_native && v.enabled && !v.window_open);
        assert!(v.window.contains("opens at height 8,700"), "{}", v.window);
        assert_eq!(v.blocks_to_window, 59);
        assert!(v.bonds.is_empty() && v.claims.is_empty());
        assert_eq!((v.bonded.as_str(), v.unbonding.as_str(), v.queued), ("0.00000000", "0.00000000", 0));
        assert!(!v.auto_attest);
        let fixed = StakingInfo { open_bonds: false, ..info };
        assert!(!StakeView::new(&w, Some(&fixed), &DaemonStatus::default()).enabled, "fixed term chains are not staked from here");
    }

    #[test]
    fn bond_numbers_used_twice_are_named_in_one_warning() {
        assert_eq!(reused_warning(&[]), "");
        assert_eq!(reused_warning(&[3]), "Bond #3 was made twice from this recovery phrase. Both share one vote, and only one of them can be withdrawn.");
        assert_eq!(reused_warning(&[0, 2]), "Bond #0, #2 was made twice from this recovery phrase. Both share one vote, and only one of them can be withdrawn.");
    }

    #[test]
    fn stake_amount_check() {
        assert_eq!(check_stake(""), RecipientCheck { ok: false, text: String::new() });
        assert!(!check_stake("abc").ok);
        let low = check_stake("99");
        assert!(!low.ok && low.text == "Minimum 100.00000000 Z0", "{}", low.text);
        let c = check_stake("1250");
        assert!(c.ok && c.text == "1,200.00000000 Z0 in 3 bonds, 50.00000000 Z0 stays liquid", "{}", c.text);
        assert_eq!(check_stake("100").text, "100.00000000 Z0 in 1 bond");
    }

    #[test]
    fn stake_max_and_quick_amounts() {
        let z0 = |n: u64| n * z0_wallet::send::parse_amount("1").unwrap();
        assert_eq!(stake_max(0), (String::new(), 0));
        assert_eq!(stake_max(z0(99)), (String::new(), 0));
        let (max, whole) = stake_max(z0(12_345) + 5);
        assert_eq!(whole, 12_345);
        assert!(check_stake(&max).ok, "{max}");
        let fees = stake::DEFAULT_STAKE_FEE * stake::MAX_BONDS_PER_STAKE as u64;
        assert!((z0(12_345) + 5 - fees..=z0(12_345) + 5).contains(&z0_wallet::send::parse_amount(&max).unwrap()), "{max}");
        // The quick amounts that fit: 100, 1,000 and 10,000, not 100,000.
        let sizes = stake_sizes();
        assert_eq!(sizes.iter().map(|s| s.1.as_str()).collect::<Vec<_>>(), ["100", "1,000", "10,000", "100,000"]);
        assert_eq!(sizes.iter().filter(|s| s.0 <= whole).count(), 3);
        assert!(sizes.iter().all(|s| check_stake(&s.0.to_string()).ok));
        assert!(!check_stake("99").ok);
    }

    #[test]
    fn stake_view_rows_through_unbonding() {
        use z0_wallet::stake::{BondEntry, UnbondEntry};
        let mut w = Wallet::create("z0-dev", b"view model test", KdfParams::insecure_for_tests()).unwrap();
        let bond = |index, slashed, registered, unlock_epoch| BondEntry {
            index,
            denomination: 1_000 * 100_000_000,
            term_epochs: 0,
            creation_epoch: 7,
            activation_epoch: 9,
            unlock_epoch,
            commitment: "ab".repeat(64),
            exit_tag: "cd".repeat(64),
            unlock_lag_epochs: 7,
            creation: None,
            registered_height: registered,
            exit: None,
            exited_height: None,
            slashed,
            ejected: false,
        };
        let open = u64::MAX;
        w.staking_mut().bonds = vec![
            bond(0, false, Some(10_100), open),
            bond(1, true, Some(10_100), open),
            bond(2, false, None, open),
            bond(3, false, Some(10_100), 10),
            bond(4, false, Some(10_100), open),
        ];
        let unbond = |mined| UnbondEntry { id: "ee".repeat(32), reference_height: 9 * 1440, request_epoch: 9, created_unix: 0, mined_height: mined };
        w.staking_mut().unbonds.insert(3, unbond(Some(9 * 1440 + 50)));
        w.staking_mut().unbonds.insert(4, unbond(None));
        w.staking_mut().auto_attest = true;
        let ctx = z0_wallet::stake::sample_context(9);
        let info = StakingInfo {
            enabled: true,
            height: 9 * 1440 + 100,
            epoch: 9,
            epoch_blocks: 1440,
            window_first: 9 * 1440 + 60,
            window_last: 10 * 1440 - 1,
            dev_native: true,
            reward_budget: 100,
            eligible_weight: 2_000 * 100_000_000,
            context: Some(ctx),
            open_bonds: true,
            ..Default::default()
        };
        let running = DaemonStatus { running: true, text: "Checked".into(), problem: false };
        let v = StakeView::new(&w, Some(&info), &running);
        assert!(v.window_open && v.window.contains("closes at height 14,399"), "{}", v.window);
        let row = |i: usize| (v.bonds[i].status.as_str(), v.bonds[i].tone, v.bonds[i].can_unstake, v.bonds[i].can_withdraw);
        assert_eq!(row(0), ("Active", 1, true, false));
        assert_eq!(row(1), ("Slashed", 3, false, false));
        assert_eq!(row(2), ("Starting", 2, false, false));
        assert_eq!(v.bonds[2].claims, "Earns from epoch 9");
        assert_eq!(row(3), ("Unbonding", 2, false, false));
        assert_eq!(row(4), ("Unbonding", 2, false, false));
        assert_eq!(v.bonds[3].left, "~7 days left");
        assert_eq!(v.bonds[4].left, "~7 days left");
        assert!(v.bonds[0].left.is_empty() && v.bonds[0].claims == "0 claims, 0.00000000 Z0", "{:?}", v.bonds[0]);
        assert_eq!(v.bonded, "2,000.00000000", "slashed and unbonding stakes are not counted as staked");
        assert_eq!(v.unbonding, "2,000.00000000");
        assert!(v.auto_attest);
        // The Balance page counts what is starting, staked or unbonding. A creation that never
        // was mined has its coins back in the notes, a forfeited bond has none.
        let b = WalletView::new(&w, Path::new("w.json"));
        assert_eq!((b.staked.as_str(), b.total.as_str(), b.spendable.as_str()), ("3,000.00000000", "3,000.00000000", "0.00000000"));
        w.scan_mut().pending.push(z0_wallet::scan::PendingSpend {
            id: "aa".repeat(32),
            inputs: vec!["12".repeat(64)],
            nullifiers: Vec::new(),
            outputs: vec!["ab".repeat(64)],
            amount: 1_000 * 100_000_000,
            fee: 0,
            change: 0,
            to: "bond #2".into(),
            reference_height: 1,
            valid_until_height: 100,
            created_unix: 0,
            mined_height: None,
            registration: false,
        });
        assert_eq!(WalletView::new(&w, Path::new("w.json")).staked, "4,000.00000000");
        // A withdrawal leaves the stakes when its note is in the balance, not before.
        w.staking_mut().bonds[3].exit = Some(z0_wallet::stake::StakeSubmission { id: String::new(), reference_height: 0, fee: 0, created_unix: 0, output: Some("ef".repeat(64)) });
        w.staking_mut().bonds[3].exited_height = Some(20_000);
        assert_eq!(WalletView::new(&w, Path::new("w.json")).staked, "4,000.00000000");
        w.scan_mut().notes.push(z0_wallet::Note {
            height: 20_000,
            block_id: String::new(),
            index: 0,
            role: z0_wallet::NoteRole::Payment,
            amount: 1_000 * 100_000_000 - 1_000,
            commitment: "ef".repeat(64),
            serial: String::new(),
            blinding: String::new(),
            opening: None,
            spent_height: None,
            key: None,
        });
        let b = WalletView::new(&w, Path::new("w.json"));
        assert_eq!((b.staked.as_str(), b.total.as_str()), ("3,000.00000000", "3,999.99999000"));
        w.staking_mut().bonds[3].exit = None;
        w.staking_mut().bonds[3].exited_height = None;
        // Once the unbonding is over the stake can be withdrawn.
        let late = StakingInfo { height: 17 * 1440, epoch: 17, context: None, ..info };
        let v = StakeView::new(&w, Some(&late), &running);
        assert_eq!((v.bonds[3].status.as_str(), v.bonds[3].can_withdraw, v.bonds[3].left.as_str()), ("Withdrawable", true, ""));
        // Daemon status lines.
        let r: Result<StepReport, WalletError> = Ok(StepReport { height: 13_000, epoch: 9, submitted: vec![(0, 9, 123_456_789)], ..Default::default() });
        let d = DaemonStatus::from_step(&r, Some(9));
        assert_eq!(d.text, "Auto attest on. Attested 1 bond in epoch 9. Restore check on epoch 9: attested late in its window unless it is already on chain.");
        assert!(!d.problem);
        let skipped = DaemonStatus::from_step(&Ok(StepReport { epoch: 9, active_bonds: 1, skipped: vec![(0, 9)], ..Default::default() }), Some(9));
        assert_eq!(skipped.text, "Auto attest on. Restore barrier: epoch 9 is skipped.");
        let votes = |msgs: &[&str]| StepReport {
            height: 11_846,
            epoch: 9,
            active_bonds: 3,
            waiting: vec![(18, 12_268)],
            messages: msgs.iter().map(|m| m.to_string()).collect(),
            ..Default::default()
        };
        let ok = DaemonStatus::from_step(&Ok(votes(&["bond #18 vote: voted", "bond #19 vote: voted"])), None);
        assert_eq!(ok.text, "Auto attest on. Next attestation around height 12,268. 2 of 2 bonds voted this epoch.");
        assert!(!ok.problem);
        let held = DaemonStatus::from_step(&Ok(votes(&["bond #18 vote: voted", "bond #19 vote: pending"])), None);
        assert_eq!(held.text, ok.text);
        assert!(!held.problem);
        let bad = DaemonStatus::from_step(&Ok(votes(&["bond #18 vote: voted", "bond #19 vote: not accepted: late"])), None);
        assert_eq!(
            bad.text,
            "Auto attest on. Next attestation around height 12,268. 1 of 2 bonds voted this epoch. Warning: bond #19 did not vote: not accepted: late."
        );
        assert!(bad.problem);
        let fallback = DaemonStatus::from_step(
            &Ok(votes(&[
                "bond #18: its weekly key for week 3 was ejected; it votes with per-period keys until the week ends, and with a new weekly key from week 4",
                "bond #18: still votes with per-period keys; weekly keys take over from its next weekly registration",
                "bond #18 vote: voted",
            ])),
            None,
        );
        assert_eq!(
            fallback.text,
            "Auto attest on. Next attestation around height 12,268. 1 of 1 bonds voted this epoch. Voting with 3-hour keys until next week's key."
        );
        assert!(!fallback.problem);
        let twice = StepReport {
            elsewhere: vec![18],
            messages: vec![format!("bond #18 epoch 9: {}", z0_wallet::stake_daemon::ATTESTED_ELSEWHERE), "bond #18 vote: voted".into()],
            ..votes(&[])
        };
        let twice = DaemonStatus::from_step(&Ok(twice), None);
        assert_eq!(
            twice.text,
            "Auto attest on. Next attestation around height 12,268. 1 of 1 bonds voted this epoch. Another computer also attests bond #18. Keep auto attest on one computer only."
        );
        assert!(twice.problem);
        let off = DaemonStatus::from_step(&Err(WalletError::Node("cannot reach x".into())), None);
        assert!(off.problem && off.text.contains("offline"), "{}", off.text);
        assert_eq!(blocks_duration(30, 60), "~30 min");
        assert_eq!(blocks_duration(512, 60), "~8 h 32 min");
        assert_eq!(blocks_duration(1440 * 31, 60), "~31 days");
        // Main: 30 s blocks, 2880-block epochs.
        assert_eq!(blocks_duration(60, 30), "~30 min");
        assert_eq!(blocks_duration(2880 * 31, 30), "~31 days");
    }

    #[test]
    fn sync_labels() {
        assert_eq!(SyncStatus::Synced { tip: 1000, new_notes: 0, rewound: 0 }.label(), "Up to date at height 1,000");
        assert_eq!(SyncStatus::Synced { tip: 7, new_notes: 1, rewound: 2 }.label(), "Synced to height 7, 1 new note, 2 blocks rewound (reorg)");
        assert_eq!(SyncStatus::Checking { blocks: 5_120 }.label(), "Checking payments, 5,120 blocks left");
        assert!(SyncStatus::Failed("x".into()).label().starts_with("Sync failed"));
        assert_eq!(
            SyncStatus::Unchecked { tip: 7, blocks: 1_204 }.label(),
            "1,204 blocks with payments not checked yet: sign in to see incoming payments"
        );
        assert_eq!(
            SyncStatus::ReceiveFailed { tip: 7, error: "node offline".into() }.label(),
            "Up to date at height 7, incoming payments not checked: node offline"
        );
    }
}
