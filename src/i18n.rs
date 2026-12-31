//! Display languages.
//!
//! The Slint screens translate their own text (`@tr`) from the catalogs in `lang/`, bundled at
//! build time. Text made in Rust (status lines, errors, payment progress) is translated where it
//! is handed to the UI: [`t`] looks the finished string up in the same catalogs, either as a
//! whole or against a template such as `Synced to height {}`, and fills the translated template
//! with the values it took from the English one.
//!
//! The recovery phrase words are never translated: they are the BIP-39 English list.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

/// The languages offered in Settings, in menu order: code and native name (`lang/LINGUAS`).
/// English is the source text.
pub fn languages() -> &'static [(&'static str, &'static str)] {
    static LIST: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    LIST.get_or_init(|| {
        include_str!("../lang/LINGUAS")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .filter_map(|l| l.split_once(' '))
            .collect()
    })
}

macro_rules! catalog {
    ($lang:literal) => {
        include_str!(concat!("../lang/", $lang, "/LC_MESSAGES/z0-wallet-gui.po"))
    };
}

const CATALOGS: &[(&str, &str)] = &[
    ("de", catalog!("de")),
    ("es", catalog!("es")),
    ("fr", catalog!("fr")),
    ("id", catalog!("id")),
    ("it", catalog!("it")),
    ("ja", catalog!("ja")),
    ("ko", catalog!("ko")),
    ("pl", catalog!("pl")),
    ("pt", catalog!("pt")),
    ("ru", catalog!("ru")),
    ("tr", catalog!("tr")),
    ("uk", catalog!("uk")),
    ("vi", catalog!("vi")),
    ("zh", catalog!("zh")),
];

/// One language: whole strings, and templates with `{}` slots tried in order.
#[derive(Default)]
struct Catalog {
    exact: HashMap<String, String>,
    templates: Vec<(Vec<String>, String)>,
}

static CURRENT: AtomicUsize = AtomicUsize::new(0);

fn catalogs() -> &'static [Catalog] {
    static ALL: OnceLock<Vec<Catalog>> = OnceLock::new();
    ALL.get_or_init(|| {
        languages()
            .iter()
            .map(|(code, _)| CATALOGS.iter().find(|(c, _)| c == code).map(|(_, po)| Catalog::parse(po)).unwrap_or_default())
            .collect()
    })
}

/// Select a language by code. An empty or unknown code selects English. Returns the code used.
pub fn set_language(code: &str) -> &'static str {
    let i = languages().iter().position(|(c, _)| *c == code).unwrap_or(0);
    CURRENT.store(i, Ordering::Relaxed);
    languages()[i].0
}

/// The code of the selected language.
pub fn language() -> &'static str {
    languages()[CURRENT.load(Ordering::Relaxed).min(languages().len() - 1)].0
}

/// The offered language matching a locale such as `de-AT` or `pt_BR.UTF-8`, else English.
pub fn from_locale(locale: &str) -> &'static str {
    let base = locale.split(['-', '_', '.', '@']).next().unwrap_or("").to_ascii_lowercase();
    languages().iter().find(|(c, _)| *c == base).map_or("en", |(c, _)| c)
}

/// The language of the operating system, when one of the offered ones.
pub fn system_language() -> &'static str {
    sys_locale::get_locale().map_or("en", |l| from_locale(&l))
}

/// `text` in the selected language. Text with no translation comes back unchanged.
pub fn t(text: &str) -> String {
    let i = CURRENT.load(Ordering::Relaxed);
    if i == 0 || text.is_empty() {
        return text.to_string();
    }
    catalogs().get(i).map_or_else(|| text.to_string(), |c| c.translate(text))
}

impl Catalog {
    fn parse(po: &str) -> Self {
        let mut cat = Catalog::default();
        for (id, s) in entries(po) {
            if id.is_empty() || s.is_empty() {
                continue;
            }
            if id.contains("{}") {
                let pieces: Vec<String> = id.split("{}").map(unbrace).collect();
                if pieces.iter().any(|p| p.chars().any(char::is_alphabetic)) {
                    cat.templates.push((pieces, s.clone()));
                }
            }
            cat.exact.insert(unbrace(&id), unbrace_keep_slots(&s));
        }
        // The template with the most fixed text wins when two match.
        cat.templates.sort_by_key(|(p, _)| std::cmp::Reverse(p.iter().map(String::len).sum::<usize>()));
        cat
    }

    fn translate(&self, text: &str) -> String {
        self.lookup(text).unwrap_or_else(|| text.to_string())
    }

    /// The translation of `text`, when the catalog has one.
    fn lookup(&self, text: &str) -> Option<String> {
        if let Some(s) = self.exact.get(text) {
            return Some(s.clone());
        }
        self.templates.iter().find_map(|(pieces, s)| {
            let args: Vec<String> = matches(pieces, text)?.iter().map(|a| self.translate(a)).collect();
            Some(fill(s, &args))
        })
    }
}

/// The values in `text` for the slots between `pieces`, when it has their shape.
fn matches<'a>(pieces: &[String], text: &'a str) -> Option<Vec<&'a str>> {
    let (first, rest) = pieces.split_first()?;
    let mut tail = text.strip_prefix(first.as_str())?;
    let mut args = Vec::with_capacity(rest.len());
    for (i, p) in rest.iter().enumerate() {
        let last = i + 1 == rest.len();
        let at = if last {
            if !tail.ends_with(p.as_str()) {
                return None;
            }
            tail.len() - p.len()
        } else if p.is_empty() {
            return None;
        } else {
            tail.find(p.as_str())?
        };
        if at == 0 {
            return None;
        }
        args.push(&tail[..at]);
        tail = &tail[at + p.len()..];
    }
    Some(args)
}

/// A translated template with its slots filled: `{}` in order, or `{0}`, `{1}` by position.
fn fill(template: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut next = 0;
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(stripped) = after.strip_prefix('{') {
            out.push('{');
            rest = stripped;
            continue;
        }
        let Some(close) = after.find('}') else {
            out.push_str(&rest[open..]);
            return out;
        };
        let slot = &after[..close];
        let idx = if slot.is_empty() {
            next += 1;
            Some(next - 1)
        } else {
            slot.parse::<usize>().ok()
        };
        match idx.and_then(|i| args.get(i)) {
            Some(a) => out.push_str(a),
            None => out.push_str(&rest[open..open + close + 2]),
        }
        rest = &after[close + 1..];
    }
    out.push_str(&rest.replace("}}", "}"));
    out
}

fn unbrace(s: &str) -> String {
    s.replace("{{", "{").replace("}}", "}")
}

/// A whole-string translation keeps `{` and `}` as written, except escaped pairs.
fn unbrace_keep_slots(s: &str) -> String {
    if s.contains("{}") || s.contains("{0}") {
        s.to_string()
    } else {
        unbrace(s)
    }
}

/// `msgid` and `msgstr` pairs of a gettext catalog (no plural forms, no context).
fn entries(po: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let (mut id, mut s) = (String::new(), String::new());
    let mut field: Option<bool> = None;
    let mut skip = false;
    let flush = |id: &mut String, s: &mut String, skip: bool, out: &mut Vec<(String, String)>| {
        if !skip && !id.is_empty() {
            out.push((std::mem::take(id), std::mem::take(s)));
        }
        id.clear();
        s.clear();
    };
    for line in po.lines().map(str::trim) {
        if let Some(v) = line.strip_prefix("msgid ") {
            flush(&mut id, &mut s, skip, &mut out);
            skip = false;
            id = unquote(v);
            field = Some(true);
        } else if line.starts_with("msgid_plural") || line.starts_with("msgctxt") {
            skip = true;
            field = None;
        } else if let Some(v) = line.strip_prefix("msgstr ") {
            s = unquote(v);
            field = Some(false);
        } else if line.starts_with("msgstr[") {
            field = None;
        } else if line.starts_with('"') {
            match field {
                Some(true) => id.push_str(&unquote(line)),
                Some(false) => s.push_str(&unquote(line)),
                None => {}
            }
        } else if line.is_empty() {
            field = None;
        }
    }
    flush(&mut id, &mut s, skip, &mut out);
    out
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    let s = s.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(s);
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PO: &str = r#"
msgid ""
msgstr "Content-Type: text/plain; charset=UTF-8\n"

msgid "Not synced yet"
msgstr "Noch nicht synchronisiert"

msgid "Synced to height {}"
msgstr "Synchronisiert bis Hoehe {}"

msgid "Sync failed: {}"
msgstr "Synchronisierung fehlgeschlagen: {}"

msgid "{} of {} words"
msgstr "{1} Woerter, davon {0}"

msgid "Node offline: z0d is not reachable"
msgstr "Node offline: z0d ist nicht erreichbar"
"#;

    #[test]
    fn whole_strings_and_templates() {
        let c = Catalog::parse(PO);
        assert_eq!(c.translate("Not synced yet"), "Noch nicht synchronisiert");
        assert_eq!(c.translate("Synced to height 12,345"), "Synchronisiert bis Hoehe 12,345");
        assert_eq!(c.translate("3 of 24 words"), "24 Woerter, davon 3");
        assert_eq!(
            c.translate("Sync failed: Node offline: z0d is not reachable"),
            "Synchronisierung fehlgeschlagen: Node offline: z0d ist nicht erreichbar"
        );
        assert_eq!(c.translate("Something new"), "Something new");
    }

    #[test]
    fn locales() {
        assert_eq!(from_locale("de-AT"), "de");
        assert_eq!(from_locale("pt_BR.UTF-8"), "pt");
        assert_eq!(from_locale("zh-Hans-CN"), "zh");
        assert_eq!(from_locale("nl-NL"), "en");
    }

    #[test]
    fn every_catalog_parses_and_keeps_its_slots() {
        for (code, po) in CATALOGS {
            for (id, s) in entries(po) {
                if id.is_empty() || s.is_empty() {
                    continue;
                }
                let slots = |t: &str| t.matches("{}").count() + (0..9).filter(|i| t.contains(&format!("{{{i}}}"))).count();
                assert_eq!(slots(&id), slots(&s), "{code}: {id:?} -> {s:?}");
            }
        }
    }

    #[test]
    fn accept_incoming_peers_text_is_translated_everywhere() {
        let ids = [
            "Accept incoming peers",
            "Your wallet now helps the network by accepting connections from other wallets. Payments stay private. You can turn this off in Settings.",
            "Confirm your queued payments",
            "They were confirmed more than two days ago. Enter your passphrase to send them, or cancel them.",
            "Copy full address",
        ];
        for (code, po) in CATALOGS {
            let all = entries(po);
            for id in ids {
                let found = all.iter().find(|(i, _)| i == id);
                assert!(found.is_some_and(|(_, t)| !t.is_empty() && t != id), "{code}: {id:?} is not translated");
            }
        }
    }

    #[test]
    fn queued_payment_text_is_translated_everywhere() {
        let ids = [
            "Queued",
            "Waits for your passphrase on Send",
            "Payment queued, {0} {1} to {2}, {3} of {4} in the queue",
            "{0} of {1} in the queue, to {2}",
            "After the payment before it",
            "The wallet stays signed in until the queued payments are sent, for at most 48 hours.",
            "Signed out. The queued payments wait for the next sign-in.",
            "The wallet signs itself out after this long without use, also while it runs in the tray (never while a payment is being proved, and for at most 48 hours while queued payments wait to be sent). The passphrase is asked for each payment, stake and backup.",
            "{0} queued, {1} {2}",
        ];
        for (code, po) in CATALOGS {
            let all = entries(po);
            for id in ids {
                let found = all.iter().find(|(i, _)| i == id);
                assert!(found.is_some_and(|(_, t)| !t.is_empty() && t != id), "{code}: {id:?} is not translated");
            }
        }
        for (i, (code, _)) in languages().iter().enumerate().skip(1) {
            assert!(catalogs()[i].lookup("Sends at block 24,534").is_some_and(|t| t.contains("24,534")), "{code}");
            assert!(catalogs()[i].lookup("2 queued, 4.5 Z0").is_some_and(|t| t.contains("2") && t.contains("4.5 Z0")), "{code}");
        }
    }

    #[test]
    fn background_merge_text_is_translated_everywhere() {
        let ids = ["Combining {} payments into {} notes (about {} min)", "Combining {} payments into one note (about {} min)"];
        for (code, po) in CATALOGS {
            let all = entries(po);
            for id in ids {
                let found = all.iter().find(|(i, _)| i == id);
                assert!(found.is_some_and(|(_, t)| !t.is_empty() && t != id), "{code}: {id:?} is not translated");
            }
        }
        let many = crate::tidy::status(Some(crate::tidy::Outlook { payments: 41, notes: 6, secs: 1020 }));
        let one = crate::tidy::status(Some(crate::tidy::Outlook { payments: 9, notes: 1, secs: 61 }));
        for (i, (code, _)) in languages().iter().enumerate().skip(1) {
            assert!(catalogs()[i].lookup(&many).is_some_and(|t| t.contains("41") && t.contains('6') && t.contains("17")), "{code}: {many:?}");
            assert!(catalogs()[i].lookup(&one).is_some_and(|t| t.contains('9') && t.contains('2')), "{code}: {one:?}");
        }
    }

    #[test]
    fn app_text_reaches_every_catalog() {
        use crate::model::{NodeStatus, SendStatus, SyncStatus};
        let texts = [
            SendStatus::Proving { elapsed_secs: 504, percent: 42 }.label(),
            SyncStatus::Synced { tip: 24_513, new_notes: 0, rewound: 0 }.label(),
            SyncStatus::Unchecked { tip: 24_513, blocks: 99 }.label(),
            SyncStatus::Checking { blocks: 5_120 }.label(),
            "Still checking earlier payments. Try again when the sync is done".into(),
            "pa2-prover is missing from the wallet's folder. Restore it from your antivirus's quarantine or unpack the wallet again".into(),
            "the wallet stopped on an internal error. Close and open it again".into(),
            SyncStatus::ReceiveFailed { tip: 24_513, error: "node offline".into() }.label(),
            "Wallet restored from its recovery phrase. Syncing to find its payments.".into(),
            "Wallet restored from its recovery phrase. 1 bond recovered. Syncing to find its payments.".into(),
            "Wallet restored from its recovery phrase. 3 bonds recovered. Syncing to find its payments.".into(),
            NodeStatus::Online { network: "z0-main".into(), height: 24_513 }.label(),
            crate::format::age(12),
            crate::platform::node::connecting(3),
            crate::platform::node::no_new_blocks(std::time::Duration::from_secs(400)),
            "Node offline".into(),
            "No new blocks".into(),
            crate::platform::node::port_in_use(9934),
            crate::platform::node::already_running(4711),
            crate::format::maturity_span(z0_wallet::REWARD_MATURITY, 30),
            crate::network::Profile::new(crate::DEFAULT_NETWORK).proof_notice,
            "Confirming, spendable at block 24,534 (about 10 min)".into(),
            "Immature, 8,640 blocks left".into(),
            "~5 days left".into(),
            "Primary address".into(),
            "Address #3".into(),
            "Epoch 16".into(),
            "Bond #0".into(),
            "Another computer also attests bond #0, #2. Keep auto attest on one computer only.".into(),
            crate::worker::ATTEST_NOTICE.into(),
            crate::worker::ATTEST_ELSEWHERE.into(),
            "Auto attest goes on when the wallet has synced.".into(),
            crate::model::reused_warning(&[0, 2]),
            "Another wallet with this recovery phrase took bond #3 while this one was proving; sync and stake again".into(),
            "8 claims, 179.57352016 Z0".into(),
            "Earns from epoch 19".into(),
            "Low".into(),
            "Staked".into(),
            "Loading chain 37%".into(),
            "Restore check on epoch 9: attested late in its window unless it is already on chain.".into(),
        ];
        for (i, (code, _)) in languages().iter().enumerate().skip(1) {
            for text in &texts {
                assert!(catalogs()[i].lookup(text).is_some(), "{code}: {text:?} is not translated");
            }
        }
    }
}
