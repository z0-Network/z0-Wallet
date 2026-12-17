//! z0 Wallet desktop app: wires the Slint UI (`ui/*.slint`) to the worker. Every wallet
//! operation is in the `z0-wallet` core; everything testable is in this crate's library.
//! This file only copies view-model data into Slint properties and turns UI callbacks into
//! worker commands.

// Slint's generated code uses unsafe internally (it allows it locally), so this file can only
// deny it; the library (all hand-written logic) forbids it.
#![deny(unsafe_code)]
// No console window for release builds on Windows.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

slint::include_modules!();

use std::cell::RefCell;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::Sender;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use z0_wallet::KdfParams;
use z0_wallet_gui::format;
use z0_wallet_gui::i18n;
use z0_wallet_gui::model::{self, NodeStatus, SendStatus, StakeView, SyncStatus, WalletView};
use z0_wallet_gui::qr::QrMatrix;
use z0_wallet_gui::bundle::Bundle;
use z0_wallet_gui::platform::{self, dialogs, node::BuiltinNode, node::BuiltinSetup, node::NodeProvider};
use z0_wallet_gui::secret::Secret;
use z0_wallet_gui::settings::{normalize_url, node_url_warning, NodeConfig, NodeMode, Settings, ThemeMode};
use z0_wallet_gui::tray::{self, CloseAction, TrayAction};
use z0_wallet_gui::updater::{self, StagedUpdate, UpdateCommand, UpdateEvent, UpdateInfo};
use z0_wallet_gui::worker::{self, Command, Core, Event, Op};

/// The recovery words on the Windows clipboard, kept out of clipboard history, cloud sync and
/// clipboard monitors.
#[cfg(windows)]
mod secret_clipboard {
    use arboard::{Clipboard, SetExtWindows};

    pub fn copy(text: &str) -> bool {
        Clipboard::new().and_then(|mut c| c.set().exclude_from_monitoring().exclude_from_cloud().exclude_from_history().text(text)).is_ok()
    }

    /// Clear the clipboard if it still holds `text` (not what the user copied since).
    pub fn clear_if(text: &str) {
        if let Ok(mut c) = Clipboard::new() {
            let now = c.get_text().map(zeroize::Zeroizing::new);
            if now.is_ok_and(|t| t.as_str() == text) {
                let _ = c.clear();
            }
        }
    }
}

/// UI-thread state that is not in Slint properties.
#[derive(Default)]
struct Local {
    settings: Settings,
    last_sync: Option<Instant>,
    toast_serial: i32,
    /// The signed-in wallet's network and contacts, for checking pasted recipients.
    network: String,
    contacts: Vec<model::ContactRow>,
    /// The wallet's addresses (primary first) and the one Receive shows.
    addresses: Vec<model::AddressRow>,
    receive_index: u32,
    /// The short address once its registration is final: Receive shows it for the primary.
    short_final: Option<String>,
    /// The largest spendable note in atoms (Send: Max and the amount check).
    largest: u64,
    /// What a payment can spend after merging small notes (Send: Max and the amount check).
    mergeable: u64,
    /// The largest confirming note and its spendable height (Send queues what it covers).
    queue: (u64, u64),
    /// How long rewards take to mature on the wallet's chain.
    maturity_span: String,
    /// The node status line and the built-in node's progress, shown together.
    node_label: String,
    local: z0_wallet_gui::platform::node::LocalNode,
    /// The release offered by the last successful update check.
    latest_update: Option<UpdateInfo>,
    /// The unpacked update ready to install on restart.
    staged_update: Option<StagedUpdate>,
    /// Created after the event loop and built-in node have stopped, so the new copy can install.
    update_restart_marker: Option<PathBuf>,
    /// The About page's update status in English, so it can be translated again on a language change.
    update_status: String,
}

thread_local! {
    static LOCAL: RefCell<Local> = RefCell::new(Local::default());
}

fn toast(ui: &AppWindow, text: &str, error: bool) {
    let s = ui.global::<WalletState>();
    let serial = LOCAL.with(|l| {
        let mut l = l.borrow_mut();
        l.toast_serial = l.toast_serial.wrapping_add(1);
        l.toast_serial
    });
    s.set_toast(i18n::t(&text).into());
    s.set_toast_error(error);
    s.set_toast_serial(serial);
    let weak = ui.as_weak();
    Timer::single_shot(Duration::from_secs(if error { 9 } else { 6 }), move || {
        if let Some(ui) = weak.upgrade() {
            let s = ui.global::<WalletState>();
            if s.get_toast_serial() == serial {
                s.set_toast(SharedString::new());
            }
        }
    });
}

fn show_update_status(s: &WalletState, status: &str) {
    LOCAL.with(|l| l.borrow_mut().update_status = status.to_string());
    s.set_update_status(i18n::t(status).into());
}

/// Whether an automatic check should start from this update state (idle, up to date, or a
/// previous check failure). Downloads, staged updates and an install in progress are left alone.
fn can_auto_check(state: i32) -> bool {
    matches!(state, 0 | 2 | 6)
}

/// Put the About page into its checking state and ask the update service for the latest release.
fn request_update_check(ui: &AppWindow, tx: &Sender<UpdateCommand>, automatic: bool) {
    let s = ui.global::<WalletState>();
    if automatic && (!can_auto_check(s.get_update_state()) || s.get_update_retry() != 0) {
        return;
    }
    s.set_update_state(1);
    s.set_update_retry(0);
    s.set_update_progress(0.0);
    s.set_update_progress_indeterminate(false);
    show_update_status(&s, "Checking GitHub Releases for a newer version.");
    let _ = tx.send(UpdateCommand::Check { current: env!("CARGO_PKG_VERSION").to_string(), automatic });
}

/// Apply one result from the update service on the UI thread.
fn apply_update(ui: &AppWindow, ev: UpdateEvent) {
    let s = ui.global::<WalletState>();
    match ev {
        UpdateEvent::UpToDate => {
            LOCAL.with(|l| {
                let mut l = l.borrow_mut();
                l.latest_update = None;
                l.staged_update = None;
            });
            s.set_update_state(2);
            s.set_update_retry(0);
            s.set_update_version(SharedString::new());
            s.set_update_progress(0.0);
            s.set_update_progress_indeterminate(false);
            show_update_status(&s, "You are using the latest release.");
        }
        UpdateEvent::Available(info) => {
            s.set_update_version(info.version.as_str().into());
            s.set_update_state(3);
            s.set_update_retry(0);
            s.set_update_progress(0.0);
            s.set_update_progress_indeterminate(false);
            show_update_status(&s, "A newer version is available from GitHub Releases.");
            LOCAL.with(|l| {
                let mut l = l.borrow_mut();
                l.latest_update = Some(info);
                l.staged_update = None;
            });
        }
        UpdateEvent::Downloading { downloaded, total } => {
            let progress = total.filter(|t| *t > 0).map_or(0.0, |t| (downloaded as f64 / t as f64).clamp(0.0, 1.0) as f32);
            s.set_update_state(4);
            s.set_update_retry(0);
            s.set_update_progress(progress);
            s.set_update_progress_indeterminate(total.is_none());
            show_update_status(&s, "Downloading and verifying the update.");
        }
        UpdateEvent::Ready(staged) => {
            s.set_update_version(staged.version.as_str().into());
            s.set_update_state(5);
            s.set_update_retry(0);
            s.set_update_progress(1.0);
            s.set_update_progress_indeterminate(false);
            show_update_status(&s, "Downloaded and verified. Restart to install the new version.");
            LOCAL.with(|l| l.borrow_mut().staged_update = Some(staged));
        }
        UpdateEvent::InstallStarted(wait_file) => {
            s.set_update_state(7);
            s.set_update_retry(0);
            show_update_status(&s, "Closing z0 Wallet and reopening the new version.");
            LOCAL.with(|l| l.borrow_mut().update_restart_marker = Some(wait_file));
            // Let the restarting state paint once, then close. The helper waits for the marker
            // written after the event loop and the built-in node have both stopped.
            let weak = ui.as_weak();
            Timer::single_shot(Duration::from_millis(250), move || {
                if let Some(ui) = weak.upgrade() {
                    let _ = ui.hide();
                }
                let _ = slint::quit_event_loop();
            });
        }
        UpdateEvent::CheckFailed { automatic: _, message } => {
            LOCAL.with(|l| l.borrow_mut().latest_update = None);
            s.set_update_state(6);
            s.set_update_retry(0);
            s.set_update_version(SharedString::new());
            s.set_update_progress(0.0);
            s.set_update_progress_indeterminate(false);
            show_update_status(&s, &message);
        }
        UpdateEvent::DownloadFailed(message) => {
            s.set_update_state(6);
            s.set_update_retry(1);
            s.set_update_progress(0.0);
            s.set_update_progress_indeterminate(false);
            show_update_status(&s, &message);
        }
        UpdateEvent::InstallFailed(message) => {
            s.set_update_state(6);
            s.set_update_retry(2);
            show_update_status(&s, &message);
        }
    }
}

fn strings(v: impl IntoIterator<Item = String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(v.into_iter().map(SharedString::from).collect::<Vec<_>>()))
}

/// Copy the Stake view into the UI.
fn show_stake(s: &WalletState, v: &StakeView) {
    s.set_stake_dev_native(v.dev_native);
    s.set_stake_enabled(v.enabled && !s.get_node_light());
    s.set_stake_height(v.height.as_str().into());
    s.set_stake_epoch(v.epoch);
    s.set_stake_window(i18n::t(v.window.as_str()).into());
    s.set_stake_window_open(v.window_open);
    s.set_stake_bonded(v.bonded.as_str().into());
    s.set_stake_unbonding(v.unbonding.as_str().into());
    s.set_stake_claimed(v.claimed.as_str().into());
    s.set_stake_estimate(i18n::t(v.estimate.as_str()).into());
    s.set_bonds(ModelRc::new(VecModel::from(
        v.bonds
            .iter()
            .map(|b| BondRow {
                index: b.index as i32,
                amount: b.amount.as_str().into(),
                status: i18n::t(b.status.as_str()).into(),
                tone: b.tone,
                claims: i18n::t(b.claims.as_str()).into(),
                left: i18n::t(b.left.as_str()).into(),
                can_unstake: b.can_unstake,
                can_withdraw: b.can_withdraw,
            })
            .collect::<Vec<_>>(),
    )));
    s.set_claims(ModelRc::new(VecModel::from(
        v.claims
            .iter()
            .map(|c| ClaimRow { epoch: i18n::t(c.epoch.as_str()).into(), bond: i18n::t(c.bond.as_str()).into(), amount: c.amount.as_str().into(), status: i18n::t(c.status.as_str()).into(), mature: c.mature })
            .collect::<Vec<_>>(),
    )));
    s.set_stake_queued(v.queued as i32);
    s.set_auto_attest(v.auto_attest);
    s.set_daemon_text(i18n::t(v.daemon.text.as_str()).into());
    s.set_daemon_problem(v.daemon.problem);
}

thread_local! {
    /// How the built-in node is obtained, in English (translated when shown).
    static PROVIDER: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Select the display language (empty: the system's) and show the text set once at start in it.
/// Text from the worker follows with its next update.
fn apply_language(ui: &AppWindow, code: &str) {
    let code = i18n::set_language(if code.is_empty() { i18n::system_language() } else { code });
    // Fails only without bundled translations; the screens then stay in English.
    let _ = slint::select_bundled_translation(if code == "en" { "" } else { code });
    let s = ui.global::<WalletState>();
    s.set_language_index(i18n::languages().iter().position(|(c, _)| *c == code).unwrap_or(0) as i32);
    show_network(&s, z0_wallet_gui::network());
    s.set_node_provider(PROVIDER.with(|p| i18n::t(&p.borrow())).into());
    let update_status = LOCAL.with(|l| l.borrow().update_status.clone());
    if !update_status.is_empty() {
        s.set_update_status(i18n::t(&update_status).into());
    }
    s.set_stake_prep_fee(i18n::t(&model::stake_prep_fee()).into());
    s.set_fee_tiers(ModelRc::new(VecModel::from(
        model::fee_tiers()
            .into_iter()
            .map(|t| FeeTier { label: i18n::t(&t.label).into(), amount: t.amount.into(), note: i18n::t(&t.note).into() })
            .collect::<Vec<_>>(),
    )));
}

/// Network-dependent text: badge, title, notices, address prefix (no badge and no network
/// notice on main), and the proof notice of this build.
fn show_network(s: &WalletState, network: &str) {
    let p = z0_wallet_gui::network::Profile::new(network);
    s.set_network(p.name.as_str().into());
    s.set_network_main(p.is_main());
    s.set_network_badge(i18n::t(p.badge.as_str()).into());
    s.set_window_title(i18n::t(p.title.as_str()).into());
    s.set_network_notice_title(i18n::t(p.notice_title.as_str()).into());
    s.set_network_notice(i18n::t(p.notice.as_str()).into());
    s.set_address_prefix(p.prefix.as_str().into());
    s.set_prefix_note(i18n::t(p.prefix_note.as_str()).into());
    s.set_proof_notice(i18n::t(p.proof_notice.as_str()).into());
    s.set_show_mainnet(p.kind == z0_wallet_gui::network::Kind::Test);
}

fn show_mainnet(s: &WalletState, a: &model::MainnetAddress, error: &str) {
    s.set_mainnet_address(a.address.as_str().into());
    s.set_mainnet_short(a.short.as_str().into());
    s.set_mainnet_hex(a.capability_hex.as_str().into());
    s.set_mainnet_fingerprint(a.fingerprint.as_str().into());
    s.set_mainnet_error(i18n::t(&error).into());
}

/// The payment prover's status (Settings, Send).
fn show_prover(s: &WalletState, p: &model::ProverStatus) {
    s.set_prover_state(p.state);
    s.set_prover_kind(i18n::t(p.kind.as_str()).into());
    s.set_prover_text(i18n::t(p.text.as_str()).into());
    if !p.estimate.is_empty() {
        s.set_prove_estimate(i18n::t(p.estimate.as_str()).into());
    }
    s.set_prover_fast(p.fast);
}

fn contact_model(rows: &[model::ContactRow]) -> ModelRc<ContactRow> {
    ModelRc::new(VecModel::from(
        rows.iter()
            .map(|c| ContactRow {
                index: c.index as i32,
                label: c.label.as_str().into(),
                initial: c.initial.as_str().into(),
                fingerprint: c.fingerprint.as_str().into(),
                capability: c.capability.as_str().into(),
            })
            .collect::<Vec<_>>(),
    ))
}

/// Show address `index` on Receive (the primary address if there is no such index).
fn show_receive(s: &WalletState, index: u32) {
    let row = LOCAL.with(|l| {
        let mut l = l.borrow_mut();
        let mut row = l.addresses.iter().find(|a| a.index == index).or_else(|| l.addresses.first()).cloned();
        l.receive_index = row.as_ref().map_or(0, |r| r.index);
        // The primary address in its short form once the registry holds it for good.
        if let (Some(r), Some(short)) = (row.as_mut(), l.short_final.as_ref()) {
            if r.index == 0 {
                r.fingerprint = z0_wallet::address::short_form(short);
                r.address = short.clone();
            }
        }
        row
    });
    let Some(row) = row else { return };
    s.set_receive_short(z0_wallet::address::short::is_short_address(&row.address));
    if s.get_receive_address().as_str() == row.address && s.get_receive_index() == row.index as i32 {
        s.set_receive_label(i18n::t(row.label.as_str()).into());
        return;
    }
    let qr = z0_wallet_gui::qr::address_qr(&row.address).ok();
    s.set_receive_index(row.index as i32);
    s.set_receive_label(i18n::t(row.label.as_str()).into());
    s.set_receive_address(row.address.as_str().into());
    s.set_receive_chunked(format::chunk(&row.address, 5).into());
    s.set_receive_fingerprint(format::chunk_fingerprint(&row.fingerprint).into());
    s.set_address_qr(qr.as_ref().map(qr_image).unwrap_or_default());
    s.set_address_qr_info(qr.as_ref().map(QrMatrix::describe).unwrap_or_default().into());
}

/// The QR code as an image, one pixel per module (the page scales it without smoothing).
fn qr_image(m: &QrMatrix) -> slint::Image {
    let n = m.image_size() as u32;
    let mut buf = slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(n, n);
    for (d, g) in buf.make_mut_slice().iter_mut().zip(m.grey_pixels()) {
        *d = slint::Rgb8Pixel { r: g, g, b: g };
    }
    slint::Image::from_rgb8(buf)
}

/// The short address and its registration (Receive).
fn show_registration(s: &WalletState, v: &model::RegistrationView) {
    s.set_reg_supported(v.supported);
    s.set_reg_state(v.state.code());
    s.set_reg_burn(v.burn.as_str().into());
    s.set_reg_fee(v.fee.as_str().into());
    s.set_reg_total(v.total.as_str().into());
    s.set_reg_funded(v.funded);
    s.set_short_address(v.short.as_str().into());
    let short_final = (v.supported && v.state == model::RegState::Ready).then(|| v.short.clone());
    let (changed, index) = LOCAL.with(|l| {
        let mut l = l.borrow_mut();
        let changed = l.short_final != short_final;
        l.short_final = short_final;
        (changed, l.receive_index)
    });
    if changed {
        s.set_receive_address(SharedString::new());
        show_receive(s, index);
    }
}

fn show_wallet(ui: &AppWindow, v: Option<WalletView>) {
    let s = ui.global::<WalletState>();
    let Some(v) = v else {
        show_mainnet(&s, &model::MainnetAddress::default(), "");
        s.set_signed_in(false);
        s.set_fingerprint(SharedString::new());
        s.set_fingerprint_chunked(SharedString::new());
        s.set_address(SharedString::new());
        s.set_address_chars(0);
        s.set_address_qr(slint::Image::default());
        s.set_address_qr_info(SharedString::new());
        s.set_addresses(ModelRc::default());
        s.set_receive_index(0);
        s.set_receive_label(SharedString::new());
        s.set_receive_address(SharedString::new());
        s.set_receive_chunked(SharedString::new());
        s.set_receive_fingerprint(SharedString::new());
        LOCAL.with(|l| {
            let mut l = l.borrow_mut();
            l.addresses.clear();
            l.receive_index = 0;
            l.largest = 0;
            l.queue = (0, 0);
            l.short_final = None;
        });
        show_registration(&s, &model::RegistrationView::default());
        s.set_capability_hex(SharedString::new());
        s.set_capability_bytes(0);
        s.set_wallet_path(SharedString::new());
        s.set_notes(ModelRc::default());
        s.set_tip_height("".into());
        s.set_last_sync(SharedString::new());
        LOCAL.with(|l| l.borrow_mut().last_sync = None);
        ui.set_page(0);
        return;
    };
    show_network(&s, &v.network);
    s.set_has_phrase(v.has_phrase);
    s.set_wallet_path(v.path.as_str().into());
    s.set_fingerprint(v.fingerprint.as_str().into());
    s.set_fingerprint_chunked(format::chunk_fingerprint(&v.fingerprint).into());
    let new_wallet = s.get_address().as_str() != v.address;
    if new_wallet {
        s.set_address(v.address.as_str().into());
        s.set_address_chars(v.address.len() as i32);
        s.set_primary_chunked(format::chunk(&v.address, 5).into());
    }
    s.set_addresses(ModelRc::new(VecModel::from(
        v.addresses.iter().map(|a| AddressRow { index: a.index as i32, label: i18n::t(a.label.as_str()).into(), fingerprint: a.fingerprint.as_str().into() }).collect::<Vec<_>>(),
    )));
    let added = LOCAL.with(|l| {
        let mut l = l.borrow_mut();
        let added = v.addresses.len() > l.addresses.len() && !l.addresses.is_empty();
        l.network = v.network.clone();
        l.addresses = v.addresses.clone();
        l.largest = v.largest_spendable;
        l.mergeable = v.mergeable;
        l.queue = (v.queue_largest, v.queue_at);
        l.maturity_span = v.maturity_span.clone();
        if new_wallet {
            l.receive_index = 0;
        }
        added
    });
    // A new address was just derived: show it.
    let index = if added { v.addresses.last().map_or(0, |a| a.index) } else { LOCAL.with(|l| l.borrow().receive_index) };
    show_receive(&s, index);
    s.set_largest_note(format::amount(v.largest_spendable).into());
    let (stake_max, whole) = model::stake_max(v.spendable_atoms);
    s.set_stake_max(stake_max.into());
    s.set_stake_max_whole(i32::try_from(whole).unwrap_or(i32::MAX));
    s.set_maturity_span(i18n::t(v.maturity_span.as_str()).into());
    s.set_spendable_share(f32::from(v.spendable_share) / 1000.0);
    s.set_capability_hex(v.capability_hex.as_str().into());
    s.set_capability_bytes(v.capability_bytes as i32);
    s.set_total(v.total.as_str().into());
    s.set_spendable(v.spendable.as_str().into());
    s.set_immature(v.immature.as_str().into());
    s.set_miner(v.miner.as_str().into());
    s.set_development(v.development.as_str().into());
    s.set_staking(v.staking.as_str().into());
    s.set_received(v.received.as_str().into());
    s.set_pending_out(v.pending_out.as_str().into());
    s.set_confirming(v.confirming.as_str().into());
    s.set_confirming_text(i18n::t(v.confirming_text.as_str()).into());
    s.set_pending_count(v.pending as i32);
    s.set_queued_count(v.queued_sends as i32);
    s.set_queued_out(v.queued_out.as_str().into());
    s.set_after_queue(v.after_queue.as_str().into());
    s.set_tip_height(v.tip.map_or_else(|| "".to_string(), format::count).into());
    let notes: Vec<NoteRow> = v
        .notes
        .iter()
        .map(|n| NoteRow {
            height: n.height.as_str().into(),
            role: i18n::t(n.role.as_str()).into(),
            amount: n.amount.as_str().into(),
            mature: n.mature,
            status: i18n::t(n.status.as_str()).into(),
            commitment: n.commitment.as_str().into(),
            kind: n.kind,
            badge: i18n::t(n.badge.as_str()).into(),
            eta: i18n::t(n.eta.as_str()).into(),
            progress: f32::from(n.progress) / 1000.0,
            id: n.id.as_str().into(),
        })
        .collect();
    s.set_notes(ModelRc::new(VecModel::from(notes)));
    if !s.get_signed_in() {
        s.set_signed_in(true);
        ui.set_page(0);
    }
}

/// The status line: the node's state, and the built-in node's progress while it syncs.
fn show_node_text(s: &WalletState) {
    let (label, local) = LOCAL.with(|l| {
        let l = l.borrow();
        (l.node_label.clone(), l.local.text.clone())
    });
    let text = match (local.is_empty(), s.get_node_state()) {
        (true, _) => label,
        (false, NodeState::Unknown) => local,
        (false, _) => format!("{label}. {local}"),
    };
    s.set_node_text(i18n::t(&text).into());
}

/// Whether the wallet uses the public nodes now (staking is off there).
fn show_node_mode(s: &WalletState) {
    let (mode, ready) = LOCAL.with(|l| {
        let l = l.borrow();
        (l.settings.node.mode(), l.local.ready)
    });
    s.set_node_builtin(mode == NodeMode::Builtin);
    s.set_node_public(mode == NodeMode::Public);
    s.set_node_light(mode == NodeMode::Public || (mode == NodeMode::Builtin && !ready));
}

fn refresh_age(ui: &AppWindow) {
    let age = LOCAL.with(|l| l.borrow().last_sync.map(|t| format::age(t.elapsed().as_secs())));
    ui.global::<WalletState>().set_last_sync(i18n::t(&age.unwrap_or_default()).into());
}

/// Apply one worker event on the UI thread.
fn apply(ui: &AppWindow, ev: Event) {
    let s = ui.global::<WalletState>();
    match ev {
        Event::Wallet(v) => show_wallet(ui, v),
        Event::Contacts { shown, all } => {
            s.set_contacts(contact_model(&shown));
            s.set_contact_labels(strings(all.iter().map(|c| format!("{}    {}", c.label, c.fingerprint))));
            s.set_all_contacts(contact_model(&all));
            LOCAL.with(|l| l.borrow_mut().contacts = all);
        }
        Event::Node(n) => {
            s.set_node_state(match n {
                NodeStatus::Unknown => NodeState::Unknown,
                NodeStatus::Online { .. } => NodeState::Online,
                NodeStatus::Offline(_) => NodeState::Offline,
                NodeStatus::Problem(_) => NodeState::Problem,
            });
            LOCAL.with(|l| l.borrow_mut().node_label = n.label());
            show_node_text(&s);
        }
        Event::Local(n) => {
            LOCAL.with(|l| l.borrow_mut().local = n);
            show_node_text(&s);
            show_node_mode(&s);
        }
        Event::Sync(st) => {
            s.set_sync_state(match st {
                SyncStatus::Idle => SyncState::Idle,
                SyncStatus::Syncing => SyncState::Syncing,
                SyncStatus::Synced { .. } => SyncState::Synced,
                SyncStatus::Failed(_) => SyncState::Failed,
            });
            if matches!(st, SyncStatus::Synced { .. }) {
                LOCAL.with(|l| l.borrow_mut().last_sync = Some(Instant::now()));
                refresh_age(ui);
            }
            s.set_sync_text(i18n::t(&st.label()).into());
        }
        Event::Settings(set) => {
            s.set_node_url(set.node.url.as_str().into());
            s.set_token_file(set.node.token_file.display().to_string().into());
            s.set_public_urls(set.node.public_urls.join(", ").into());
            s.set_theme_mode(set.theme.index());
            s.set_auto_register(set.auto_register);
            s.set_auto_lock_index(z0_wallet_gui::AUTO_LOCK_CHOICES.iter().position(|m| *m == set.auto_lock_minutes).unwrap_or(1) as i32);
            s.set_accept_peers(set.node.accept_peers);
            s.set_update_auto(set.auto_update);
            s.set_peers_notice(set.peers_notice);
            if let Some(p) = &set.wallet_path {
                s.set_last_wallet_path(p.display().to_string().into());
            }
            s.set_prover_path(set.prover.prover.display().to_string().into());
            s.set_openvm_toml(set.prover.openvm_toml.display().to_string().into());
            s.set_vmexe(set.prover.vmexe.display().to_string().into());
            s.set_prover_configured(set.prover.check().is_ok());
            LOCAL.with(|l| l.borrow_mut().settings = set);
            show_node_mode(&s);
        }
        Event::Send(st) => {
            s.set_send_state(st.code());
            s.set_send_text(i18n::t(&st.label()).into());
            if let SendStatus::Proving { percent, .. } = st {
                s.set_send_progress(f32::from(percent) / 100.0);
            }
            match &st {
                SendStatus::Submitted { .. } => toast(ui, "Payment sent.", false),
                SendStatus::Failed(m) => toast(ui, &capitalize(m), true),
                _ => {}
            }
        }
        Event::Phrase { words, quiz } => {
            s.set_busy(false);
            s.set_busy_text(SharedString::new());
            // Three distinct quiz positions, drawn from the OS RNG.
            let mut pos: Vec<i32> = Vec::new();
            let seed = z0_wallet::mnemonic::generate_entropy().map(|e| *e).unwrap_or([0u8; 32]);
            for b in seed {
                let p = i32::from(b) % (words.len().max(1) as i32);
                if !pos.contains(&p) && pos.len() < 3 {
                    pos.push(p);
                }
            }
            while pos.len() < 3 {
                pos.push(pos.len() as i32);
            }
            pos.sort_unstable();
            s.set_phrase_quiz(quiz);
            s.set_phrase_quiz_positions(ModelRc::new(VecModel::from(pos)));
            let words: Vec<SharedString> = words.iter().map(|w| w.as_str().into()).collect();
            s.set_phrase_words(ModelRc::new(VecModel::from(words)));
        }
        Event::QueueHeld(h) => s.set_queued_held(h),
        Event::Stake(v) => show_stake(&s, &v),
        Event::StakePrep(t) => s.set_stake_prep(i18n::t(&t).into()),
        Event::StakeProgress(p) => {
            s.set_stake_running(p.is_some());
            s.set_stake_progress(i18n::t(&p.unwrap_or_default()).into());
        }
        Event::Registration(v) => show_registration(&s, &v),
        Event::Prover(p) => show_prover(&s, &p),
        Event::PaymentProof(Ok(proof)) => {
            ui.invoke_copy_to_clipboard(proof.into());
            toast(ui, "Payment proof copied. It shows this one payment (amount, address, block) and nothing else. Anyone can check it in their wallet.", false);
        }
        Event::PaymentProof(Err(e)) => toast(ui, &format!("No payment proof: {e}"), true),
        Event::MainnetAddress(Ok(a)) => show_mainnet(&s, &a, ""),
        Event::MainnetAddress(Err(e)) => show_mainnet(&s, &model::MainnetAddress::default(), &e),
        Event::ProofCheck { ok, text } => {
            s.set_proof_checking(false);
            s.set_proof_check(if ok { 1 } else { 2 });
            s.set_proof_check_text(i18n::t(&text).into());
        }
        Event::Done { op, result } => {
            s.set_busy(false);
            s.set_busy_text(SharedString::new());
            match (op, result) {
                (Op::Create | Op::Restore | Op::SignIn, Ok(m)) => {
                    s.set_form_error(SharedString::new());
                    toast(ui, &m, false);
                }
                (Op::Create | Op::Restore | Op::SignIn, Err(e)) => s.set_form_error(i18n::t(&capitalize(&e)).into()),
                (Op::Contact, Ok(m)) => {
                    s.set_contact_error(SharedString::new());
                    s.set_contact_editor_open(false);
                    toast(ui, &m, false);
                }
                (Op::Contact, Err(e)) if s.get_contact_editor_open() => s.set_contact_error(i18n::t(&capitalize(&e)).into()),
                (_, Ok(m)) => toast(ui, &m, false),
                (_, Err(e)) => toast(ui, &capitalize(&e), true),
            }
        }
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().collect::<String>() + c.as_str())
}

fn path(s: &SharedString) -> PathBuf {
    PathBuf::from(s.trim())
}

/// Lets the wallet that is already running come to the front when this launch asks it to.
#[cfg(windows)]
#[allow(unsafe_code)]
fn allow_foreground() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};
    // Only grants what this process, just started by the user, may already do.
    unsafe {
        AllowSetForegroundWindow(ASFW_ANY);
    }
}

thread_local! {
    static WINDOW: RefCell<Option<slint::Weak<AppWindow>>> = const { RefCell::new(None) };
}

/// Quit now, or with auto attest running show the window and ask first.
fn quit(attesting: bool) {
    if !attesting {
        let _ = slint::quit_event_loop();
        return;
    }
    show_window();
    if let Some(ui) = WINDOW.with(|w| w.borrow().as_ref().and_then(|w| w.upgrade())) {
        ui.global::<WalletState>().set_quit_confirm(true);
    }
}

/// Show the window again and bring it to the front (tray click, second launch).
fn show_window() {
    let Some(ui) = WINDOW.with(|w| w.borrow().as_ref().and_then(|w| w.upgrade())) else { return };
    let _ = ui.show();
    use slint::winit_030::WinitWindowAccessor;
    ui.window().with_winit_window(|w| {
        w.set_minimized(false);
        w.focus_window();
    });
}

/// A new executable started by the update helper waits for this wallet to close, installs the
/// unpacked files and starts the wallet again. It never opens a window or claims the single
/// instance lock.
fn update_plan_arg() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(OsStr::new("--apply-update")) {
        args.next().map(PathBuf::from)
    } else {
        None
    }
}

fn main() -> Result<(), slint::PlatformError> {
    if let Some(plan) = update_plan_arg() {
        let _ = updater::apply_staged_update(&plan);
        return Ok(());
    }
    #[cfg(windows)]
    allow_foreground();
    let mut instance = match z0_wallet_gui::instance::claim(&platform::data_dir()) {
        z0_wallet_gui::instance::Claim::First(i) => i,
        z0_wallet_gui::instance::Claim::Running { .. } => return Ok(()),
    };

    let ui = AppWindow::new()?;
    let s = ui.global::<WalletState>();
    WINDOW.with(|w| *w.borrow_mut() = Some(ui.as_weak()));

    let settings_path = platform::settings_path();
    z0_wallet_gui::log::open(settings_path.with_file_name("wallet.log"));
    z0_wallet_gui::log::line(&format!("wallet {} started", env!("CARGO_PKG_VERSION")));
    let update_cache = platform::cache_dir();
    let last_update_error = updater::take_last_error(&update_cache);
    updater::cleanup_cache(&update_cache);
    if let Some(detail) = &last_update_error {
        z0_wallet_gui::log::line(&format!("update install failed: {detail}"));
    }
    let (settings, settings_warning) = Settings::load(&settings_path);
    let bundle = Bundle::find();
    let settings = settings.with_bundle(&bundle, &platform::cache_dir());
    let provider = BuiltinNode::new(BuiltinSetup {
        exe: bundle.z0d.clone(),
        bundle: bundle.network.clone(),
        data: platform::node_dir(),
        network: z0_wallet_gui::network::Kind::of(z0_wallet_gui::network()).z0d_name(),
        peers: z0_wallet_gui::seed_nodes().iter().map(|p| (*p).to_string()).collect(),
        rpc_port: z0_wallet_gui::BUILTIN_RPC_PORT + z0_wallet_gui::port_offset(),
        p2p_port: z0_wallet_gui::BUILTIN_P2P_PORT + z0_wallet_gui::port_offset(),
    });
    s.set_app_version(env!("CARGO_PKG_VERSION").into());
    s.set_update_auto(settings.auto_update);
    show_network(&s, z0_wallet_gui::network());
    s.set_settings_path(settings_path.display().to_string().into());
    PROVIDER.with(|p| *p.borrow_mut() = provider.describe().to_string());
    s.set_new_wallet_path(platform::default_wallet_path().display().to_string().into());
    s.set_last_wallet_path(settings.wallet_path.clone().unwrap_or_else(platform::default_wallet_path).display().to_string().into());
    ui.invoke_apply_theme(settings.theme.index());
    s.set_language_names(strings(i18n::languages().iter().map(|(_, name)| (*name).to_string())));
    apply_language(&ui, &settings.language);
    LOCAL.with(|l| l.borrow_mut().settings = settings.clone());

    let core = Core::new(settings, Some(settings_path), Box::new(provider), KdfParams::default(), Duration::from_secs(z0_wallet_gui::AUTO_SYNC_SECS));
    let attesting = core.attesting();
    let weak = ui.as_weak();
    let worker = Rc::new(worker::spawn(core, move |ev| {
        let weak = weak.clone();
        // Fails only once the event loop has quit; nothing left to update then.
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                apply(&ui, ev);
            }
        });
    }));
    let update_cancel = Arc::new(AtomicBool::new(false));
    let (update_tx, update_thread) = updater::spawn_service(update_cache, update_cancel.clone(), {
        let weak = ui.as_weak();
        move |ev| {
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    apply_update(&ui, ev);
                }
            });
        }
    });

    // Pure helpers.
    s.on_strength(|p| {
        let st = format::strength(&p);
        Strength { score: i32::from(st.score), label: i18n::t(&st.label).into() }
    });
    s.on_backup_path_for(|p| platform::default_backup_paths(&path(&p)).0.display().to_string().into());
    s.on_key_path_for(|p| platform::default_backup_paths(&path(&p)).1.display().to_string().into());
    s.on_url_warning(|u| node_url_warning(&u).unwrap_or_default().into());
    let sizes = model::stake_sizes();
    s.set_stake_sizes(ModelRc::new(VecModel::from(sizes.iter().map(|s| i32::try_from(s.0).unwrap_or(i32::MAX)).collect::<Vec<_>>())));
    s.set_stake_size_labels(strings(sizes.into_iter().map(|s| s.1)));
    s.on_check_amount(|a, f| {
        let c = LOCAL.with(|l| {
            let l = l.borrow();
            model::check_send_amount(&a, &f, l.largest, l.queue, l.mergeable, &l.maturity_span)
        });
        RecipientCheck { ok: c.ok, contact: c.text.starts_with("Contact "), text: i18n::t(&c.text).into() }
    });
    s.on_max_amount(|f| model::max_amount(&f, LOCAL.with(|l| l.borrow().largest.max(l.borrow().mergeable))).into());
    s.on_filter_contacts(|q| contact_model(&LOCAL.with(|l| model::filter_contacts(&l.borrow().contacts, &q))));
    s.on_saved_contact(|t| {
        LOCAL.with(|l| {
            let l = l.borrow();
            let network = if l.network.is_empty() { z0_wallet_gui::network() } else { l.network.as_str() };
            model::saved_contact(&t, network, &l.contacts).into()
        })
    });
    s.on_check_recipient(|t| {
        let c = LOCAL.with(|l| {
            let l = l.borrow();
            let network = if l.network.is_empty() { z0_wallet_gui::network() } else { l.network.as_str() };
            model::check_recipient(&t, network, &l.contacts)
        });
        RecipientCheck { ok: c.ok, contact: c.text.starts_with("Contact "), text: i18n::t(&c.text).into() }
    });
    s.on_request_link(|address, amount, label, message| {
        let c = model::request_link(&address, &amount, &label, &message);
        RecipientCheck { ok: c.ok, contact: c.text.starts_with("Contact "), text: i18n::t(&c.text).into() }
    });
    s.on_parse_request(|t| {
        let r = LOCAL.with(|l| {
            let l = l.borrow();
            let network = if l.network.is_empty() { z0_wallet_gui::network() } else { l.network.as_str() };
            model::parse_request(&t, network)
        });
        PaymentRequestView {
            is_link: r.is_link,
            ok: r.ok,
            error: i18n::t(&r.error).into(),
            address: r.address.into(),
            amount: r.amount.into(),
            label: r.label.into(),
            message: r.message.into(),
        }
    });
    s.on_view_key_path_for(|p| platform::default_view_key_path(&path(&p)).display().to_string().into());
    {
        let weak = ui.as_weak();
        s.on_clear_form_error(move || {
            if let Some(ui) = weak.upgrade() {
                ui.global::<WalletState>().set_form_error(SharedString::new());
            }
        });
    }

    // Welcome.
    let busy = |ui: &AppWindow, text: &str| {
        let s = ui.global::<WalletState>();
        s.set_form_error(SharedString::new());
        s.set_busy(true);
        s.set_busy_text(i18n::t(&text).into());
    };
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_create_wallet(move |p, pass, confirm, write_backup, b, k| {
            let Some(ui) = weak.upgrade() else { return };
            if let Err(e) = format::check_new_passphrase(&pass, &confirm) {
                ui.global::<WalletState>().set_form_error(i18n::t(&e).into());
                return;
            }
            if p.trim().is_empty() {
                ui.global::<WalletState>().set_form_error(i18n::t("Choose where to save the wallet file.").into());
                return;
            }
            let backup = write_backup.then(|| (path(&b), path(&k)));
            busy(&ui, "Creating the wallet and sealing its keys (Argon2id)");
            w.send(Command::Create { path: path(&p), pass: Secret::new(&pass), backup });
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_sign_in(move |p, pass| {
            let Some(ui) = weak.upgrade() else { return };
            busy(&ui, "Checking the passphrase");
            w.send(Command::SignIn { path: path(&p), pass: Secret::new(&pass) });
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_restore_wallet(move |p, b, k, pass, confirm| {
            let Some(ui) = weak.upgrade() else { return };
            if let Err(e) = format::check_new_passphrase(&pass, &confirm) {
                ui.global::<WalletState>().set_form_error(i18n::t(&e).into());
                return;
            }
            busy(&ui, "Restoring the wallet and sealing its keys (Argon2id)");
            w.send(Command::Restore { path: path(&p), backup: path(&b), recovery_key: path(&k), pass: Secret::new(&pass) });
        });
    }

    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_restore_phrase(move |p, words, birthday, pass, confirm| {
            let Some(ui) = weak.upgrade() else { return };
            if let Err(e) = format::check_new_passphrase(&pass, &confirm) {
                ui.global::<WalletState>().set_form_error(i18n::t(&e).into());
                return;
            }
            let birthday = match birthday.trim() {
                "" => 0,
                b => match b.parse::<u64>() {
                    Ok(h) => h,
                    Err(_) => {
                        ui.global::<WalletState>().set_form_error(i18n::t("The start height must be a whole number (or empty).").into());
                        return;
                    }
                },
            };
            busy(&ui, "Deriving the keys from the 24 words and sealing them (Argon2id)");
            w.send(Command::RestorePhrase { path: path(&p), phrase: Secret::new(&words), birthday, pass: Secret::new(&pass) });
        });
    }

    // Signed in.
    {
        let w = worker.clone();
        s.on_sign_out(move || w.send(Command::SignOut));
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_show_phrase(move |pass| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_busy(true);
            ui.global::<WalletState>().set_busy_text(i18n::t("Checking the passphrase").into());
            w.send(Command::ShowPhrase { pass: Secret::new(&pass) });
        });
    }
    {
        let weak = ui.as_weak();
        s.on_phrase_done(move || {
            let Some(ui) = weak.upgrade() else { return };
            // Forget the words in the UI model.
            ui.global::<WalletState>().set_phrase_words(ModelRc::default());
        });
    }
    {
        let w = worker.clone();
        s.on_sync_now(move || w.send(Command::SyncNow));
    }
    {
        let weak = ui.as_weak();
        s.on_copy_phrase(move || {
            let Some(ui) = weak.upgrade() else { return };
            let words: Vec<String> = slint::Model::iter(&ui.global::<WalletState>().get_phrase_words()).map(|w| w.to_string()).collect();
            if words.is_empty() {
                return;
            }
            let phrase = zeroize::Zeroizing::new(words.join(" "));
            #[cfg(windows)]
            {
                if !secret_clipboard::copy(&phrase) {
                    toast(&ui, "Could not copy the words. Write them down instead.", true);
                    return;
                }
                toast(&ui, "Words copied. The clipboard is cleared in one minute.", false);
                slint::Timer::single_shot(std::time::Duration::from_secs(60), move || secret_clipboard::clear_if(&phrase));
            }
            #[cfg(not(windows))]
            {
                ui.invoke_copy_to_clipboard(phrase.as_str().into());
                toast(&ui, "Words copied. The clipboard is cleared in one minute.", false);
                let weak = ui.as_weak();
                slint::Timer::single_shot(std::time::Duration::from_secs(60), move || {
                    if let Some(ui) = weak.upgrade() {
                        ui.invoke_copy_to_clipboard(SharedString::new());
                    }
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        s.on_copy_text(move |t| {
            if let Some(ui) = weak.upgrade() {
                ui.invoke_copy_to_clipboard(t);
                toast(&ui, "Copied to the clipboard.", false);
            }
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_export_backup(move |pass, b, k| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_busy(true);
            ui.global::<WalletState>().set_busy_text(i18n::t("Exporting the backup").into());
            w.send(Command::ExportBackup { pass: Secret::new(&pass), backup: path(&b), recovery_key: path(&k) });
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_save_settings(move |url, token| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_node_edit(false);
            match normalize_url(&url) {
                Err(e) => toast(&ui, &e, true),
                Ok(url) => {
                    let theme = LOCAL.with(|l| l.borrow().settings.theme);
                    let public_urls = LOCAL.with(|l| l.borrow().settings.node.public_urls.clone());
                    w.send(Command::SaveSettings { node: NodeConfig { url, token_file: path(&token), public: false, public_urls, builtin: false, accept_peers: LOCAL.with(|l| l.borrow().settings.node.accept_peers) }, theme });
                }
            }
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_save_public(move |text| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_node_edit(false);
            match z0_wallet::light::parse_node_list(&text) {
                Err(e) => toast(&ui, &e.to_string(), true),
                Ok(urls) if urls.is_empty() => toast(&ui, "Add at least one public node.", true),
                Ok(urls) => {
                    let (node, theme) = LOCAL.with(|l| {
                        let l = l.borrow();
                        (l.settings.node.clone(), l.settings.theme)
                    });
                    w.send(Command::SaveSettings { node: NodeConfig { public: true, public_urls: urls, builtin: false, ..node }, theme });
                }
            }
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_save_builtin(move || {
            if let Some(ui) = weak.upgrade() {
                ui.global::<WalletState>().set_node_edit(false);
            }
            let (node, theme) = LOCAL.with(|l| {
                let l = l.borrow();
                (l.settings.node.clone(), l.settings.theme)
            });
            w.send(Command::SaveSettings { node: NodeConfig { builtin: true, public: false, ..node }, theme });
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_set_theme(move |i| {
            let Some(ui) = weak.upgrade() else { return };
            ui.invoke_apply_theme(i);
            ui.global::<WalletState>().set_theme_mode(i);
            let node = LOCAL.with(|l| {
                let mut l = l.borrow_mut();
                l.settings.theme = ThemeMode::from_index(i);
                l.settings.node.clone()
            });
            w.send(Command::SaveSettings { node, theme: ThemeMode::from_index(i) });
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_set_language(move |i| {
            let Some(ui) = weak.upgrade() else { return };
            let code = i18n::languages().get(usize::try_from(i).unwrap_or(0)).map_or("en", |(c, _)| *c);
            apply_language(&ui, code);
            LOCAL.with(|l| l.borrow_mut().settings.language = code.to_string());
            w.send(Command::SetLanguage(code.to_string()));
            w.send(Command::CheckProver);
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_set_auto_register(move |on| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_auto_register(on);
            LOCAL.with(|l| l.borrow_mut().settings.auto_register = on);
            w.send(Command::SetAutoRegister(on));
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_set_accept_peers(move |on| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_accept_peers(on);
            LOCAL.with(|l| l.borrow_mut().settings.node.accept_peers = on);
            w.send(Command::SetAcceptPeers(on));
        });
    }
    {
        let (weak, w, tx) = (ui.as_weak(), worker.clone(), update_tx.clone());
        s.on_set_auto_update(move |on| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_update_auto(on);
            LOCAL.with(|l| l.borrow_mut().settings.auto_update = on);
            w.send(Command::SetAutoUpdate(on));
            if on {
                request_update_check(&ui, &tx, true);
            }
        });
    }
    {
        let (weak, tx) = (ui.as_weak(), update_tx.clone());
        s.on_check_update(move || {
            let Some(ui) = weak.upgrade() else { return };
            let state = ui.global::<WalletState>().get_update_state();
            if matches!(state, 1 | 4 | 5 | 7) {
                return;
            }
            request_update_check(&ui, &tx, false);
        });
    }
    {
        let (weak, tx) = (ui.as_weak(), update_tx.clone());
        s.on_download_update(move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(info) = LOCAL.with(|l| l.borrow().latest_update.clone()) else {
                let s = ui.global::<WalletState>();
                s.set_update_state(6);
                s.set_update_retry(0);
                show_update_status(&s, "Could not start the update installer.");
                return;
            };
            let s = ui.global::<WalletState>();
            if matches!(s.get_update_state(), 1 | 4 | 5 | 7) {
                return;
            }
            s.set_update_state(4);
            s.set_update_retry(0);
            s.set_update_progress(0.0);
            s.set_update_progress_indeterminate(true);
            show_update_status(&s, "Downloading and verifying the update.");
            if tx.send(UpdateCommand::Download(info)).is_err() {
                s.set_update_state(6);
                s.set_update_retry(1);
                show_update_status(&s, "Could not download or prepare the update. Check your internet connection and try again.");
            }
        });
    }
    {
        let (weak, tx) = (ui.as_weak(), update_tx.clone());
        s.on_restart_update(move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(staged) = LOCAL.with(|l| l.borrow().staged_update.clone()) else {
                let s = ui.global::<WalletState>();
                s.set_update_state(6);
                s.set_update_retry(0);
                show_update_status(&s, "Could not start the update installer.");
                return;
            };
            let s = ui.global::<WalletState>();
            s.set_update_state(7);
            s.set_update_retry(0);
            show_update_status(&s, "Closing z0 Wallet and reopening the new version.");
            if tx.send(UpdateCommand::Install(staged)).is_err() {
                s.set_update_state(6);
                s.set_update_retry(2);
                show_update_status(&s, "Could not start the update installer.");
            }
        });
    }

    {
        let w = worker.clone();
        s.on_set_auto_lock(move |i| {
            let minutes = usize::try_from(i).ok().and_then(|i| z0_wallet_gui::AUTO_LOCK_CHOICES.get(i)).copied().unwrap_or(z0_wallet_gui::AUTO_LOCK_MINUTES);
            LOCAL.with(|l| l.borrow_mut().settings.auto_lock_minutes = minutes);
            w.send(Command::SetAutoLock(minutes));
        });
    }

    // Send.
    {
        let w = worker.clone();
        s.on_send_payment(move |to, amount, fee, pass| {
            w.send(Command::Send { recipient: to.to_string(), amount: amount.to_string(), fee: fee.to_string(), pass: Secret::new(&pass) });
        });
    }
    {
        let w = worker.clone();
        s.on_cancel_send(move || w.send(Command::CancelSend));
    }
    {
        let w = worker.clone();
        s.on_resume_queue(move |pass| w.send(Command::ResumeQueue { pass: Secret::new(&pass) }));
    }
    {
        let w = worker.clone();
        s.on_dismiss_peers_notice(move || w.send(Command::DismissPeersNotice));
    }
    {
        // Back to an idle Send page once a payment is done (UI state only).
        let weak = ui.as_weak();
        s.on_send_reset(move || {
            if let Some(ui) = weak.upgrade() {
                let s = ui.global::<WalletState>();
                if !matches!(s.get_send_state(), 1..=3) {
                    s.set_send_state(0);
                    s.set_send_text(SharedString::new());
                    s.set_send_progress(0.0);
                }
            }
        });
    }
    // Receive: pick the address to show, or derive a new one.
    {
        let weak = ui.as_weak();
        s.on_select_address(move |i| {
            if let Some(ui) = weak.upgrade() {
                show_receive(&ui.global::<WalletState>(), u32::try_from(i).unwrap_or(0));
            }
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_new_address(move |label, pass| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_busy(true);
            ui.global::<WalletState>().set_busy_text(i18n::t("Deriving a new address").into());
            w.send(Command::NewAddress { label: label.to_string(), pass: Secret::new(&pass) });
        });
    }
    {
        let w = worker.clone();
        s.on_register_address(move |pass| w.send(Command::Register { pass: Secret::new(&pass) }));
    }
    {
        let w = worker.clone();
        s.on_mainnet_address_show(move |pass| w.send(Command::MainnetAddress { pass: Secret::new(&pass) }));
    }
    {
        let w = worker.clone();
        s.on_stake(move |amount, pass| {
            let amount = match amount.trim() {
                "" => None,
                a => match z0_wallet::send::parse_amount(a) {
                    Ok(a) => Some(a),
                    Err(_) => return,
                },
            };
            w.send(Command::Stake { amount, pass: Secret::new(&pass) });
        });
    }
    {
        let w = worker.clone();
        s.on_cancel_stake(move || w.send(Command::CancelStake));
    }
    {
        let w = worker.clone();
        s.on_prepare_stake(move |amount| {
            let amount = z0_wallet::send::parse_amount(amount.trim()).ok().filter(|a| *a > 0);
            w.send(Command::PrepareStake { amount });
        });
    }
    {
        let w = worker.clone();
        s.on_unstake(move |i, pass| w.send(Command::Unstake { index: i as u32, pass: Secret::new(&pass) }));
    }
    {
        let w = worker.clone();
        s.on_withdraw(move |i, pass| w.send(Command::Withdraw { index: i as u32, pass: Secret::new(&pass) }));
    }
    {
        let w = worker.clone();
        s.on_set_auto_attest(move |on, pass| w.send(Command::SetAutoAttest { on, pass: (on && !pass.is_empty()).then(|| Secret::new(&pass)) }));
    }
    s.on_check_stake(|a| {
        let c = model::check_stake(&a);
        RecipientCheck { ok: c.ok, contact: c.text.starts_with("Contact "), text: i18n::t(&c.text).into() }
    });
    {
        let w = worker.clone();
        s.on_save_prover(move |p, t, v| {
            let mut cfg = LOCAL.with(|l| l.borrow().settings.prover.clone());
            (cfg.prover, cfg.openvm_toml, cfg.vmexe) = (path(&p), path(&t), path(&v));
            w.send(Command::SaveProver(cfg));
        });
    }

    // Payment proofs, the prover's status, view keys.
    {
        let w = worker.clone();
        s.on_prove_payment(move |id| w.send(Command::ProvePayment { commitment: id.to_string() }));
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_verify_payment(move |proof| {
            let Some(ui) = weak.upgrade() else { return };
            let s = ui.global::<WalletState>();
            // Editing the proof clears the last result.
            s.set_proof_check(0);
            s.set_proof_check_text(SharedString::new());
            if !proof.trim().is_empty() {
                s.set_proof_checking(true);
                w.send(Command::VerifyPayment { proof: proof.trim().to_string() });
            }
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_check_prover(move || {
            if let Some(ui) = weak.upgrade() {
                ui.global::<WalletState>().set_prover_state(0);
            }
            w.send(Command::CheckProver);
        });
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_export_view_key(move |full, p, pass| {
            let Some(ui) = weak.upgrade() else { return };
            ui.global::<WalletState>().set_busy(true);
            ui.global::<WalletState>().set_busy_text(i18n::t("Exporting the view key").into());
            w.send(Command::ExportViewKey { full, path: path(&p), pass: Secret::new(&pass) });
        });
    }

    // Contacts (the address book).
    {
        let w = worker.clone();
        s.on_search_contacts(move |q| w.send(Command::SearchContacts(q.to_string())));
    }
    {
        let (weak, w) = (ui.as_weak(), worker.clone());
        s.on_save_contact(move |index, label, identity| {
            if let Some(ui) = weak.upgrade() {
                ui.global::<WalletState>().set_contact_error(SharedString::new());
            }
            let (label, capability) = (label.to_string(), identity.to_string());
            w.send(match usize::try_from(index) {
                Ok(index) => Command::UpdateContact { index, label, capability },
                Err(_) => Command::AddContact { label, capability },
            });
        });
    }
    {
        let w = worker.clone();
        s.on_delete_contact(move |i| {
            if let Ok(index) = usize::try_from(i) {
                w.send(Command::DeleteContact { index });
            }
        });
    }

    // Native file pickers (desktop).
    s.on_browse(|purpose, current| match dialogs::Purpose::parse(&purpose) {
        Some(p) => dialogs::pick(p, &path(&current)).map_or(current, |c| c.display().to_string().into()),
        None => current,
    });

    if let Some(w) = settings_warning {
        toast(&ui, &w, true);
    }
    if last_update_error.is_some() {
        toast(&ui, "The update could not be installed. z0 Wallet reopened without changes.", true);
    }

    // "Last sync 12 s ago" ticks on the UI thread.
    let age_timer = Timer::default();
    {
        let weak = ui.as_weak();
        age_timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            if let Some(ui) = weak.upgrade() {
                refresh_age(&ui);
            }
        });
    }
    // Update checks: once shortly after start, then every six hours while the setting is on.
    // The service runs off the UI thread and the timers only enqueue a check when the About page
    // is not already downloading or waiting to restart.
    let auto_update_timer = Timer::default();
    {
        let (weak, tx) = (ui.as_weak(), update_tx.clone());
        auto_update_timer.start(TimerMode::Repeated, Duration::from_secs(updater::UPDATE_CHECK_INTERVAL_SECS), move || {
            if let Some(ui) = weak.upgrade() {
                if ui.global::<WalletState>().get_update_auto() {
                    request_update_check(&ui, &tx, true);
                }
            }
        });
    }
    {
        let (weak, tx) = (ui.as_weak(), update_tx.clone());
        Timer::single_shot(Duration::from_secs(8), move || {
            if let Some(ui) = weak.upgrade() {
                if ui.global::<WalletState>().get_update_auto() {
                    request_update_check(&ui, &tx, true);
                }
            }
        });
    }

    // Closing the window hides it while the tray icon can bring it back; Quit in the tray menu
    // ends the app. Signed out or hidden, the node and auto attest keep running; Quit stops
    // them, so it asks first while bonds attest.
    ui.global::<WalletState>().on_quit_now(|| {
        let _ = slint::quit_event_loop();
    });
    let tray = {
        let attesting = attesting.clone();
        tray::create(move |a| {
            let attesting = attesting.load(Ordering::Relaxed);
            let _ = slint::invoke_from_event_loop(move || match a {
                TrayAction::Show => show_window(),
                TrayAction::Quit => quit(attesting),
            });
        })
    };
    let has_tray = tray.is_some();
    ui.window().on_close_requested(move || {
        if tray::on_close(has_tray) == CloseAction::Quit {
            if attesting.load(Ordering::Relaxed) {
                quit(true);
                return slint::CloseRequestResponse::KeepWindowShown;
            }
            let _ = slint::quit_event_loop();
        }
        slint::CloseRequestResponse::HideWindow
    });
    instance.listen(|| {
        let _ = slint::invoke_from_event_loop(show_window);
    });

    ui.show()?;
    let r = slint::run_event_loop_until_quit();
    let _ = ui.hide();
    drop(tray);
    drop(age_timer);
    drop(auto_update_timer);
    // The UI callbacks hold the other handles: once the window is gone the worker can be
    // stopped and waited for (it stops the built-in node).
    drop(ui);
    // Stop any in-flight download. A check already waiting on the network is left to exit with
    // the process instead of delaying a quit. An install helper has already been spawned before
    // the UI enters the restarting state.
    update_cancel.store(true, Ordering::Relaxed);
    let _ = update_tx.send(UpdateCommand::Shutdown);
    drop(update_tx);
    drop(update_thread);
    match Rc::try_unwrap(worker) {
        Ok(w) => w.shutdown(Duration::from_secs(20)),
        Err(w) => w.send(Command::Shutdown),
    }
    // The helper started by "Restart & update" waits for this marker. It is written only after
    // the event loop is gone and the worker has stopped z0d, so replacing files cannot hit a
    // running executable or a still-open built-in node.
    if let Some(marker) = LOCAL.with(|l| l.borrow_mut().update_restart_marker.take()) {
        let _ = updater::signal_ready(&marker);
    }
    r
}
