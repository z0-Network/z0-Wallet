//! Design preview: shows the screens with sample data and no node or worker.
//!
//! `cargo run -p z0-wallet-gui --example preview -- <page 0..7> [dark|light] [options] [--size WxH]
//!  [--png out.png]`
//! (0 Balance, 1 Send, 2 Receive, 3 Vault, 4 Contacts, 5 Stake, 6 Settings, 7 About)
//!
//! Options (one screen state each):
//! * `splash=MS`: the opening splash at MS milliseconds
//! * `welcome`, `wmode=N` (0 choose, 1 create, 2 sign in, 3 backup, 4 words), `cstep=1`
//!   (create: backup step), `phrase` (the 24 words), `quiz` (the word check);
//! * `sent` (Balance right after a payment: its change confirming), `nostake` (no bonds), `staking` (a stake in progress), `empty` (synced, no activity), `loading`
//!   (first sync), `failed`;
//! * `net=main|test|dev`: the network profile (default main): badge, title, notices;
//! * `lang=CODE`: the display language (`de`, `zh`, ...);
//! * Send: `compose` (a filled draft), `link` (a pasted z0: payment link), `picker` (contact
//!   picker), `review`, `proving`, `submitted`, `sendfailed`, `noprover`;
//! * Receive: `newaddr` (the new-address form), `sub` (a subaddress selected), `request` (a
//!   payment request with amount, name and message), `reg=0|1` (short address registration),
//!   `short` (registered short address);
//! * Settings: `provercpu`, `proverbad`, `noprover` (prover status), `proofok`, `proofbad`;
//! * Contacts: `editor` (the add-contact form), `nocontacts`;
//! * About: `update=off|checking|uptodate|available|downloading|ready|failed|retry|restarting`;
//! * `toast`, `toasterr`, `quit` (Quit asks while auto attest runs).
//!
//! With `--png` nothing is shown: the window is rendered offscreen with Slint's software
//! renderer at the given size (default 1180x780) and written as a PNG, for screenshots.

slint::include_modules!();

use std::rc::Rc;

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use z0_wallet::{KdfParams, Wallet};
use z0_wallet_gui::format;
use z0_wallet_gui::qr::{address_qr, QrMatrix};

/// A platform whose only window is an offscreen software-rendered buffer.
struct Offscreen(Rc<MinimalSoftwareWindow>);

impl Platform for Offscreen {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
}

fn qr_image(m: &QrMatrix) -> slint::Image {
    let n = m.image_size() as u32;
    let mut buf = slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(n, n);
    for (d, g) in buf.make_mut_slice().iter_mut().zip(m.grey_pixels()) {
        *d = slint::Rgb8Pixel { r: g, g, b: g };
    }
    slint::Image::from_rgb8(buf)
}

fn arg_after<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn arg_value(args: &[String], key: &str) -> Option<i32> {
    args.iter().find_map(|a| a.strip_prefix(key).and_then(|v| v.strip_prefix('=')).and_then(|v| v.parse().ok()))
}

fn arg_str<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter().find_map(|a| a.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
}

fn write_png(path: &str, w: u32, h: u32, pixels: &[slint::Rgb8Pixel]) -> std::io::Result<()> {
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut enc = png::Encoder::new(file, w, h);
    enc.set_color(png::ColorType::Rgb);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().map_err(std::io::Error::other)?;
    let bytes: Vec<u8> = pixels.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    writer.write_image_data(&bytes).map_err(std::io::Error::other)
}

fn strings(v: &[&str]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(v.iter().map(|s| SharedString::from(*s)).collect::<Vec<_>>()))
}

/// Text made in Rust, in the selected language, as the app shows it.
fn tr(text: &str) -> String {
    z0_wallet_gui::i18n::t(text)
}

fn main() -> Result<(), slint::PlatformError> {
    let args: Vec<String> = std::env::args().collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let page: i32 = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(0);
    let png_out = arg_after(&args, "--png").map(str::to_string);
    let (width, height) = arg_after(&args, "--size")
        .and_then(|s| s.split_once('x'))
        .and_then(|(w, h)| Some((w.parse::<u32>().ok()?, h.parse::<u32>().ok()?)))
        .unwrap_or((1180, 780));

    let offscreen = png_out.as_ref().map(|_| {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(Offscreen(window.clone()))).expect("no platform set yet");
        window
    });

    let ui = AppWindow::new()?;
    let theme = if has("dark") { 2 } else if has("light") { 1 } else { 0 };
    ui.invoke_apply_theme(theme);
    let s = ui.global::<WalletState>();
    s.set_theme_mode(theme);
    s.on_strength(|p| if p.is_empty() { Strength { score: 0, label: "".into() } } else { Strength { score: 3, label: "Good".into() } });
    s.on_backup_path_for(|p| format!("{p}.backup.json").into());
    s.on_key_path_for(|p| format!("{p}.recovery-key.txt").into());
    s.on_url_warning(|_| Default::default());
    s.on_browse(|_, c| c);
    s.set_app_version(env!("CARGO_PKG_VERSION").into());
    // `lang=CODE`: the display language (de, zh, ...).
    let code = args.iter().find_map(|a| a.strip_prefix("lang=")).unwrap_or("en");
    let lang = z0_wallet_gui::i18n::set_language(code);
    let _ = slint::select_bundled_translation(if lang == "en" { "" } else { lang });
    s.set_language_names(ModelRc::new(VecModel::from(
        z0_wallet_gui::i18n::languages().iter().map(|(_, n)| SharedString::from(*n)).collect::<Vec<_>>(),
    )));
    s.set_language_index(z0_wallet_gui::i18n::languages().iter().position(|(c, _)| *c == lang).unwrap_or(0) as i32);
    // `welcome`: show the welcome flow instead (no wallet).
    s.set_signed_in(!has("welcome"));
    s.set_quit_confirm(has("quit"));
    // `splash=MS`: the opening splash at MS milliseconds; otherwise it is skipped.
    match arg_value(&args, "splash") {
        Some(ms) => ui.set_splash_time(ms.max(0) as i64),
        None => ui.set_splash(false),
    }
    ui.set_welcome_mode(arg_value(&args, "wmode").unwrap_or(0));
    s.set_new_wallet_path("D:\\z0\\wallet.json".into());
    s.set_last_wallet_path("D:\\z0\\wallet.json".into());
    s.set_wallet_path("D:\\z0\\wallet.json".into());
    s.set_settings_path("D:\\z0\\wallet-gui.json".into());
    s.set_node_url("http://127.0.0.1:9930".into());
    s.set_token_file("D:\\z0\\rpc-token".into());
    s.set_node_provider("Attach to a running z0d".into());
    s.set_has_phrase(true);

    // The network profile: badge, title, notices and address prefix.
    let network = match arg_str(&args, "net").unwrap_or("main") {
        "test" => "z0-test",
        "dev" => "z0-dev",
        _ => "z0-main",
    };
    let profile = z0_wallet_gui::network::Profile::new(network);
    s.set_network(profile.name.as_str().into());
    s.set_network_main(profile.is_main());
    s.set_network_badge(tr(profile.badge.as_str()).into());
    s.set_window_title(profile.title.as_str().into());
    s.set_network_notice_title(tr(profile.notice_title.as_str()).into());
    s.set_network_notice(tr(profile.notice.as_str()).into());
    s.set_proof_notice(profile.proof_notice.as_str().into());
    s.set_address_prefix(profile.prefix.as_str().into());
    s.set_prefix_note(profile.prefix_note.as_str().into());
    s.on_view_key_path_for(|p| z0_wallet_gui::platform::default_view_key_path(std::path::Path::new(p.as_str())).display().to_string().into());
    s.on_request_link(|address, amount, label, message| {
        let c = z0_wallet_gui::model::request_link(&address, &amount, &label, &message);
        RecipientCheck { ok: c.ok, contact: c.text.starts_with("Contact "), text: c.text.into() }
    });
    s.on_parse_request(move |t| {
        let r = z0_wallet_gui::model::parse_request(&t, network);
        PaymentRequestView { is_link: r.is_link, ok: r.ok, error: r.error.into(), address: r.address.into(), amount: r.amount.into(), label: r.label.into(), message: r.message.into() }
    });
    // Prover status (the fast prover on a graphics card unless an option says otherwise).
    let prover = if has("noprover") {
        z0_wallet_gui::model::ProverStatus::not_set_up()
    } else if has("proverbad") {
        z0_wallet_gui::model::ProverStatus::problem("Fast prover, graphics card", "payment suite 2: the node pins another key manifest than this wallet")
    } else {
        z0_wallet_gui::model::ProverStatus::fast(!has("provercpu"), true, "")
    };
    s.set_prover_state(prover.state);
    s.set_prover_kind(tr(prover.kind.as_str()).into());
    s.set_prover_text(tr(prover.text.as_str()).into());
    s.set_prove_estimate(if prover.estimate.is_empty() { "about 1 minute".into() } else { prover.estimate.as_str().into() });
    s.set_prover_fast(prover.fast);
    if has("proofok") {
        s.set_proof_check(1);
        s.set_proof_check_text("Valid: 250.00000000 Z0 to z0dev1v0rxxm02\u{2026}gshyfd36 in block 24,412 (102 confirmations, final).".into());
    } else if has("proofbad") {
        s.set_proof_check(2);
        s.set_proof_check_text("Not a valid payment: payment proof: the commitment is not on the best chain at height 24,412".into());
    }

    // A real (throwaway) wallet, so the address, fingerprint and QR code are genuine.
    let form = || match z0_wallet::node::mainnet_rules(network) {
        true => z0_wallet::CapabilityForm::main_for_tests(),
        false => z0_wallet::CapabilityForm::V2,
    };
    let sample = |pass: &[u8]| Wallet::create_with_phrase_as(network, pass, KdfParams::insecure_for_tests(), form()).expect("sample wallet").0;
    let me = sample(b"preview passphrase");
    let shop = sample(b"preview shop passphrase");
    let address = me.address();
    let fp = me.fingerprint();
    s.set_fingerprint(fp.as_str().into());
    s.set_fingerprint_chunked(format::chunk_fingerprint(&fp).into());
    s.set_address(address.as_str().into());
    s.set_address_chars(address.len() as i32);
    s.set_addresses(ModelRc::new(VecModel::from(vec![
        AddressRow { index: 0, label: "Primary address".into(), fingerprint: fp.as_str().into() },
        AddressRow { index: 1, label: "Shop".into(), fingerprint: shop.fingerprint().into() },
    ])));
    let (shown, label, index) = if has("sub") { (shop.address(), "Shop", 1) } else { (address.clone(), "Primary address", 0) };
    s.set_receive_index(index);
    s.set_receive_label(label.into());
    s.set_receive_address(shown.as_str().into());
    s.set_receive_chunked(format::chunk(&shown, 5).into());
    s.set_receive_fingerprint(format::chunk_fingerprint(&z0_wallet::address::short_form(&shown)).into());
    if let Ok(qr) = address_qr(&shown) {
        s.set_address_qr(qr_image(&qr));
        s.set_address_qr_info(qr.describe().into());
    }
    s.set_capability_bytes(me.capability().len() as i32);
    s.set_capability_hex(me.capability_hex().into());
    ui.set_receive_new(has("newaddr"));
    // Short address: `reg=0` (not registered), `reg=1` (confirming), `short` (final: Receive
    // shows the short address, the full one under Advanced).
    let short = {
        let cap = me.capability();
        let mut handle = [0u8; 32];
        handle.copy_from_slice(&cap[cap.len() - 32..]);
        z0_wallet::address::short::ShortAddress { handle, tag: None }.encode_with_hrp("z0")
    };
    if let Some(r) = arg_value(&args, "reg") {
        s.set_reg_supported(true);
        s.set_reg_state(r);
        s.set_reg_burn("0.01".into());
        s.set_short_address(short.as_str().into());
    }
    if has("short") {
        s.set_reg_supported(true);
        s.set_reg_state(2);
        s.set_short_address(short.as_str().into());
        s.set_receive_short(true);
        s.set_primary_chunked(format::chunk(&address, 5).into());
        s.set_receive_address(short.as_str().into());
        s.set_receive_chunked(format::chunk(&short, 5).into());
        s.set_receive_fingerprint(format::chunk_fingerprint(&z0_wallet::address::short_form(&short)).into());
        if let Ok(qr) = address_qr(&short) {
            s.set_address_qr(qr_image(&qr));
            s.set_address_qr_info(qr.describe().into());
        }
    }

    let contacts: Vec<ContactRow> = if has("nocontacts") {
        vec![]
    } else {
        ["Alice", "Bob's mining pool", "Carol", "Dmitri"]
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let w = sample(format!("{l} preview passphrase").as_bytes());
                ContactRow { index: i as i32, label: (*l).into(), initial: l[..1].into(), fingerprint: w.fingerprint().into(), capability: w.address().into() }
            })
            .collect()
    };
    let rows: Vec<z0_wallet_gui::model::ContactRow> = contacts
        .iter()
        .map(|c| z0_wallet_gui::model::ContactRow {
            index: c.index as usize,
            label: c.label.to_string(),
            initial: c.initial.to_string(),
            fingerprint: c.fingerprint.to_string(),
            capability: c.capability.to_string(),
        })
        .collect();
    {
        // Live checks as in the app.
        let network = me.network().to_string();
        let rows2 = rows.clone();
        s.on_check_recipient(move |t| {
            let c = z0_wallet_gui::model::check_recipient(&t, &network, &rows2);
            RecipientCheck { ok: c.ok, contact: c.text.starts_with("Contact "), text: c.text.into() }
        });
        let largest = 100_000_000_000;
        let span = format::maturity_span(z0_wallet::REWARD_MATURITY, 30);
        s.set_maturity_span(tr(span.as_str()).into());
        s.on_check_amount(move |a, f| {
            let c = z0_wallet_gui::model::check_amount(&a, &f, largest, &span);
            RecipientCheck { ok: c.ok, contact: c.text.starts_with("Contact "), text: c.text.into() }
        });
        s.on_max_amount(move |f| z0_wallet_gui::model::max_amount(&f, largest).into());
        s.on_check_stake(|a| {
            let c = z0_wallet_gui::model::check_stake(&a);
            RecipientCheck { ok: c.ok, contact: c.text.starts_with("Contact "), text: c.text.into() }
        });
        let (rows4, net2) = (rows.clone(), me.network().to_string());
        s.on_saved_contact(move |t| z0_wallet_gui::model::saved_contact(&t, &net2, &rows4).into());
        let rows3 = rows.clone();
        s.on_filter_contacts(move |q| {
            let found = z0_wallet_gui::model::filter_contacts(&rows3, &q);
            ModelRc::new(VecModel::from(
                found
                    .iter()
                    .map(|c| ContactRow { index: c.index as i32, label: c.label.as_str().into(), initial: c.initial.as_str().into(), fingerprint: c.fingerprint.as_str().into(), capability: c.capability.as_str().into() })
                    .collect::<Vec<_>>(),
            ))
        });
    }
    s.set_fee_tiers(ModelRc::new(VecModel::from(
        z0_wallet_gui::model::fee_tiers().into_iter().map(|t| FeeTier { label: tr(&t.label).into(), amount: t.amount.into(), note: tr(&t.note).into() }).collect::<Vec<_>>(),
    )));
    s.set_contact_labels(ModelRc::new(VecModel::from(contacts.iter().map(|c| format!("{}    {}", c.label, c.fingerprint).into()).collect::<Vec<SharedString>>())));
    s.set_all_contacts(ModelRc::new(VecModel::from(contacts.clone())));
    s.set_contacts(ModelRc::new(VecModel::from(contacts)));
    if has("editor") {
        s.set_contact_editor_open(true);
    }

    let loading = has("loading");
    let empty = has("empty") || loading || has("failed");
    s.set_total(if empty { "0.00000000" } else { "1,234.56789012" }.into());
    s.set_spendable(if empty { "0.00000000" } else { "1,000.00000000" }.into());
    s.set_immature(if empty { "0.00000000" } else { "234.56789012" }.into());
    s.set_spendable_share(if empty { 0.0 } else { 0.81 });
    s.set_largest_note(if empty { "0.00000000" } else { "1,000.00000000" }.into());
    s.set_miner("1,111.11111111".into());
    s.set_development("123.45677901".into());
    s.set_staking("0.00000000".into());
    s.set_tip_height(if loading { "" } else { "24,513" }.into());
    s.set_last_sync(tr(&if loading { "" } else { "12 s ago" }).into());
    if has("failed") {
        s.set_node_state(NodeState::Offline);
        s.set_node_text(tr("Offline, cannot reach http://127.0.0.1:9930").into());
        s.set_sync_state(SyncState::Failed);
        s.set_sync_text(tr("Sync failed: the node did not answer").into());
        s.set_tip_height("".into());
    } else if loading {
        s.set_node_state(NodeState::Online);
        s.set_node_text(tr(&format!("Online, {network}, height 24,513")).into());
        s.set_sync_state(SyncState::Syncing);
        s.set_sync_text(tr("Syncing the first blocks").into());
    } else {
        s.set_node_state(NodeState::Online);
        s.set_node_text(tr(&format!("Online, {network}, height 24,513")).into());
        s.set_sync_state(SyncState::Synced);
        s.set_sync_text(tr("Up to date at height 24,513").into());
    }
    s.set_prover_configured(!has("noprover"));
    let notes: Vec<NoteRow> = if empty {
        vec![]
    } else {
        (0..9)
            .map(|i| {
                let height = 24_510 - i * 1700;
                let m = format::maturity(height as u64, 24_513, z0_wallet::REWARD_MATURITY);
                let kind = match i % 4 {
                    2 => 1,
                    3 => 3,
                    _ => 0,
                };
                let roles = ["Miner", "Development", "Staking", "Payment"];
                NoteRow {
                    height: format::count(height as u64).into(),
                    role: tr(&roles[kind as usize]).into(),
                    amount: if kind == 3 { "250.00000000" } else { "61.72839506" }.into(),
                    mature: m.mature || kind == 3,
                    status: tr(&m.label()).into(),
                    commitment: "9d0c41a2\u{2026}77e03b1f".into(),
                    kind,
                    badge: tr(if m.mature || kind == 3 { "Spendable" } else { "Maturing" }).into(),
                    eta: tr(&if m.mature || kind == 3 {
                        String::new()
                    } else {
                        format!("{} blocks, {}", format::count(m.blocks_left), z0_wallet_gui::model::blocks_duration(m.blocks_left, 60))
                    })
                    .into(),
                    progress: f32::from(format::maturity_permille(m.blocks_left, z0_wallet::REWARD_MATURITY)) / 1000.0,
                    id: "9d0c41a2".into(),
                }
            })
            .collect()
    };
    let mut notes = notes;
    if has("sent") {
        s.set_total("984.56189012".into());
        s.set_spendable("0.00000000".into());
        s.set_spendable_share(0.0);
        s.set_confirming("749.99400000".into());
        s.set_confirming_text(tr("Confirming, spendable at block 24,534 (about 10 min)").into());
        s.set_pending_out("1,000.00000000".into());
        s.set_pending_count(1);
        let row = |role: &str, amount: &str, kind: i32, badge: &str, eta: &str| NoteRow {
            height: "Pending".into(),
            role: tr(&role).into(),
            amount: amount.into(),
            mature: false,
            status: tr(&badge).into(),
            commitment: "4be1907c\u{2026}c02d5e81".into(),
            kind,
            badge: tr(&badge).into(),
            eta: tr(&eta).into(),
            progress: if kind == 6 { 1.0 } else { 0.5 },
            id: "4be1907c".into(),
        };
        notes.insert(0, row("Change", "749.99400000", 7, "Confirming", "Spendable at block 24,534"));
        notes.insert(0, row("Payment sent", "250.00000000", 6, "Sending", ""));
    }
    s.set_notes(ModelRc::new(VecModel::from(notes)));

    // Stake: a dev node (dev-native verifier), four bonds, auto-attest on.
    // `nostake`: a fresh wallet with no bonds and auto-attest off.
    let no_stake = has("nostake");
    s.set_stake_dev_native(network == "z0-dev");
    s.set_stake_enabled(true);
    s.set_stake_height("24,513".into());
    s.set_stake_epoch(17);
    s.set_stake_window_open(true);
    s.set_stake_window(tr("Attestation window open, closes at height 25,919 (in 1,406 blocks, ~23 h 26 min)").into());
    s.set_stake_bonded(if no_stake { "0.00000000" } else { "11,000.00000000" }.into());
    s.set_stake_unbonding(if no_stake { "0.00000000" } else { "1,100.00000000" }.into());
    s.set_stake_claimed(if no_stake { "0.00000000" } else { "1,975.31688888" }.into());
    s.set_stake_estimate(if no_stake { "0.00000000" } else { "246.91358024" }.into());
    s.set_stake_running(has("staking"));
    s.set_stake_progress(if has("staking") { "Bond 2 of 3, preparing its note" } else { "" }.into());
    s.set_stake_prep(tr(&arg_str(&args, "prep").unwrap_or("").replace('_', " ")).into());
    s.set_stake_max("1,000".into());
    s.set_auto_attest(!no_stake);
    s.set_daemon_text((if no_stake { "" } else { "Checked at height 24,513, attested bond #0 for epoch 17 (claim 22.44669002 Z0), bond #1 attests at height 24,977 (random time in the window)" }).split(", ").map(tr).collect::<Vec<_>>().join(", ").into());
    let bond = |index: i32, amount: &str, status: &str, tone: i32, claims: &str, left: &str, unstake: bool, withdraw: bool| BondRow {
        index,
        amount: amount.into(),
        status: tr(&status).into(),
        tone,
        claims: claims.into(),
        left: left.into(),
        can_unstake: unstake,
        can_withdraw: withdraw,
    };
    let bonds = if no_stake {
        vec![]
    } else {
        vec![
            bond(0, "1,000.00000000", "Active", 1, "8 claims, 179.57352016 Z0", "", true, false),
            bond(1, "10,000.00000000", "Starting", 2, "Earns from epoch 19", "", false, false),
            bond(2, "1,000.00000000", "Unbonding", 2, "29 claims, 1,795.74336872 Z0", "~5 days left", false, false),
            bond(3, "100.00000000", "Withdrawable", 1, "12 claims, 26.93602802 Z0", "", false, true),
        ]
    };
    s.set_bonds(ModelRc::new(VecModel::from(bonds)));
    let claims: Vec<ClaimRow> = if no_stake {
        vec![]
    } else {
        (0..5)
            .map(|i| ClaimRow {
                epoch: format!("Epoch {}", 16 - i).into(),
                bond: "Bond #0".into(),
                amount: "22.44669002".into(),
                status: if i < 4 { format!("Immature, {} blocks left", 8_640 - i * 1440).into() } else { "Mature".into() },
                mature: i >= 4,
            })
            .collect()
    };
    s.set_claims(ModelRc::new(VecModel::from(claims)));

    // Send states.
    if has("link") {
        let req = z0_wallet::uri::PaymentRequest { address: shop.address(), amount: Some(12_500_000_000), label: Some("Alex".into()), message: Some("Order 42: two loaves".into()) };
        ui.set_send_to(z0_wallet::uri::format(&req).into());
    }
    if has("request") {
        ui.set_request_amount("125".into());
        ui.set_request_label("Alex".into());
        ui.set_request_message("Order 42".into());
    }
    if has("compose") || has("review") || has("picker") {
        ui.set_send_amount("120.5".into());
        if !has("picker") {
            ui.set_send_to(shop.address().into());
        }
    }
    if has("review") {
        ui.set_send_step(1);
    }
    ui.set_send_picker(has("picker"));
    ui.set_create_step(arg_value(&args, "cstep").unwrap_or(0));
    ui.set_phrase_step(i32::from(has("quiz")));
    if has("proving") {
        s.set_send_state(2);
        s.set_send_progress(0.42);
        s.set_send_text(tr("Proving the payment: 8m24s elapsed (about 42%). Proving takes about 20 minutes and 4 GB of memory. You can keep using the wallet.").into());
    } else if has("submitted") {
        s.set_send_state(4);
        s.set_send_text(tr("Payment 9d0c41\u{2026}77e03b submitted after 19m42s of proving. It can be mined until height 24,873. The sent note is locked until then.").into());
    } else if has("sendfailed") {
        s.set_send_state(6);
        s.set_send_text(tr("Payment failed: no single spendable note covers 1,200.00000000 Z0 (largest 1,000.00000000 Z0, total 1,234.56789012 Z0)").into());
    }

    // Recovery phrase sheet.
    if has("phrase") || has("quiz") {
        let words = "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual";
        s.set_phrase_quiz(true);
        s.set_phrase_quiz_positions(ModelRc::new(VecModel::from(vec![2, 11, 19])));
        s.set_phrase_words(strings(&words.split(' ').collect::<Vec<_>>()));
    }
    if has("toast") || has("toasterr") {
        s.set_toast(if has("toasterr") { "Wrong passphrase: the wallet file could not be opened." } else { "Contact added." }.into());
        s.set_toast_error(has("toasterr"));
    }
    if let Some(kind) = arg_str(&args, "update") {
        s.set_update_auto(kind != "off");
        match kind {
            "checking" => {
                s.set_update_state(1);
                s.set_update_status(tr("Checking GitHub Releases for a newer version.").into());
            }
            "uptodate" => {
                s.set_update_state(2);
                s.set_update_status(tr("You are using the latest release.").into());
            }
            "available" => {
                s.set_update_version("1.2.0".into());
                s.set_update_state(3);
                s.set_update_status(tr("A newer version is available from GitHub Releases.").into());
            }
            "downloading" => {
                s.set_update_version("1.2.0".into());
                s.set_update_state(4);
                s.set_update_progress(0.42);
                s.set_update_status(tr("Downloading and verifying the update.").into());
            }
            "ready" => {
                s.set_update_version("1.2.0".into());
                s.set_update_state(5);
                s.set_update_progress(1.0);
                s.set_update_status(tr("Downloaded and verified. Restart to install the new version.").into());
            }
            "failed" => {
                s.set_update_state(6);
                s.set_update_status(tr("Could not check for updates. Check your internet connection and try again.").into());
            }
            "retry" => {
                s.set_update_version("1.2.0".into());
                s.set_update_state(6);
                s.set_update_retry(1);
                s.set_update_status(tr("Could not download or prepare the update. Check your internet connection and try again.").into());
            }
            "restarting" => {
                s.set_update_version("1.2.0".into());
                s.set_update_state(7);
                s.set_update_status(tr("Closing z0 Wallet and reopening the new version.").into());
            }
            _ => {}
        }
    }
    ui.set_page(page);

    let (Some(window), Some(out)) = (offscreen, png_out) else {
        return ui.run();
    };
    ui.show()?;
    window.set_size(slint::PhysicalSize::new(width, height));
    // Two passes: the first lays out and starts image loads, the second draws the settled frame.
    let mut pixels = vec![slint::Rgb8Pixel::default(); (width * height) as usize];
    for _ in 0..2 {
        slint::platform::update_timers_and_animations();
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, width as usize);
        });
    }
    write_png(&out, width, height, &pixels).map_err(|e| slint::PlatformError::Other(format!("{out}: {e}")))?;
    println!("wrote {out} ({width}x{height})");
    Ok(())
}
