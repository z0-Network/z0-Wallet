//! Display formatting. Amount arithmetic comes from the core (`z0_wallet::format_amount`);
//! this module only lays the result out for the screen.

use z0_wallet::store::MIN_PASSPHRASE_BYTES;
use z0_wallet::{format_amount, NoteRole, TICKER};
#[cfg(test)]
use z0_wallet::REWARD_MATURITY;

/// `atoms` as Z0 with 8 decimals and thousands separators, without the ticker:
/// `1234567800000000` -> `"12,345,678.00000000"`.
pub fn amount(atoms: u64) -> String {
    let full = format_amount(atoms);
    let number = full.strip_suffix(TICKER).map_or(full.as_str(), str::trim_end);
    match number.split_once('.') {
        Some((int, frac)) => format!("{}.{frac}", group(int)),
        None => group(number),
    }
}

/// `amount` followed by the ticker.
pub fn amount_with_ticker(atoms: u64) -> String {
    format!("{} {TICKER}", amount(atoms))
}

/// Thousands separators for a string of ASCII digits (`"1234567"` -> `"1,234,567"`).
pub fn group(digits: &str) -> String {
    let n = digits.len();
    let mut out = String::with_capacity(n + n / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (n - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A height or count with separators.
pub fn count(n: u64) -> String {
    group(&n.to_string())
}

/// `atoms` as a plain decimal without separators or ticker, trailing zeros trimmed
/// (`1000.5`): what the amount field accepts.
pub fn plain_amount(atoms: u64) -> String {
    let full = format_amount(atoms);
    let number = full.strip_suffix(TICKER).map_or(full.as_str(), str::trim_end);
    match number.split_once('.') {
        Some((int, frac)) => {
            let frac = frac.trim_end_matches('0');
            if frac.is_empty() {
                int.to_string()
            } else {
                format!("{int}.{frac}")
            }
        }
        None => number.to_string(),
    }
}

/// First letter upper case.
pub fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().collect::<String>() + c.as_str())
}

/// Groups of `n` characters separated by spaces, for reading long strings
/// (`z0dev1lk92d4` -> `z0de v1lk 92d4`).
pub fn chunk(s: &str, n: usize) -> String {
    let n = n.max(1);
    let chars: Vec<char> = s.chars().collect();
    chars.chunks(n).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")
}

/// A fingerprint (`z0dev1lk92d47d...pk2sput2`) for display: the prefix up to and including the
/// `1` separator, then groups of four on each side of the ellipsis
/// (`z0dev1 lk92 d47d ... pk2s put2`).
pub fn chunk_fingerprint(fp: &str) -> String {
    let Some(i) = fp.find('1') else { return chunk(fp, 4) };
    let (prefix, rest) = fp.split_at(i + 1);
    match rest.split_once('\u{2026}') {
        Some((a, b)) => format!("{prefix} {} \u{2026} {}", chunk(a, 4), chunk(b, 4)),
        None => format!("{prefix} {}", chunk(rest, 4)),
    }
}

/// How far a reward note is through its maturity of `maturity_blocks` (the chain's: 10,080 dev,
/// 20,160 main), in thousandths (0 to 1,000), from the blocks still left.
/// How long rewards take to mature, in words: "a day" on test, "about a week" on main and the
/// dev (from the maturity in blocks and the block time, never a fixed text).
pub fn maturity_span(maturity_blocks: u64, block_seconds: u64) -> String {
    let secs = maturity_blocks.saturating_mul(block_seconds);
    let hours = secs.saturating_add(1_800) / 3_600;
    match hours {
        _ if secs < 3_600 => "less than an hour".into(),
        1 => "about an hour".into(),
        2..=23 => format!("about {hours} hours"),
        24 => "a day".into(),
        25..=155 => format!("about {} days", hours.div_ceil(24)),
        156..=180 => "about a week".into(),
        _ => format!("about {} days", hours / 24),
    }
}

pub fn maturity_permille(blocks_left: u64, maturity_blocks: u64) -> u16 {
    if maturity_blocks == 0 || blocks_left >= maturity_blocks {
        0
    } else {
        ((maturity_blocks - blocks_left) * 1000 / maturity_blocks) as u16
    }
}

/// `abcdef12...7890abcd`: the first and last `keep` characters of a long hex string.
pub fn short_hex(hex: &str, keep: usize) -> String {
    if hex.len() <= keep * 2 + 1 || !hex.is_ascii() {
        return hex.to_string();
    }
    format!("{}\u{2026}{}", &hex[..keep], &hex[hex.len() - keep..])
}

pub fn role(r: NoteRole) -> &'static str {
    match r {
        NoteRole::Miner => "Miner",
        NoteRole::Development => "Development",
        NoteRole::Staking => "Staking",
        NoteRole::Payment => "Payment",
        NoteRole::Founder => "Founder",
        NoteRole::LaunchReserve => "Launch reserve",
    }
}

/// Maturity of a reward note at the wallet's synced tip (the core's rule: mature when
/// `height + maturity <= tip`, the maturity being the chain's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Maturity {
    pub mature: bool,
    /// Blocks until mature (0 when mature).
    pub blocks_left: u64,
}

pub fn maturity(note_height: u64, tip: u64, maturity_blocks: u64) -> Maturity {
    let mature = z0_wallet::is_mature_after(note_height, tip, maturity_blocks);
    let blocks_left = if mature { 0 } else { note_height.saturating_add(maturity_blocks).saturating_sub(tip) };
    Maturity { mature, blocks_left }
}

impl Maturity {
    pub fn label(&self) -> String {
        if self.mature {
            "Mature".into()
        } else if self.blocks_left == 1 {
            "Immature, 1 block left".into()
        } else {
            format!("Immature, {} blocks left", count(self.blocks_left))
        }
    }
}

/// How long ago, in words: `just now`, `42 s ago`, `5 min ago`, `3 h ago`, `2 d ago`.
pub fn age(secs: u64) -> String {
    match secs {
        0..=4 => "just now".into(),
        5..=59 => format!("{secs} s ago"),
        60..=3599 => format!("{} min ago", secs / 60),
        3600..=86_399 => format!("{} h ago", secs / 3600),
        _ => format!("{} d ago", secs / 86_400),
    }
}

/// A rough passphrase strength hint for the create/restore forms. It is a hint, not an
/// entropy estimate: length dominates, character variety helps a little.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Strength {
    /// 0 = empty or too short (refused), 1 weak, 2 fair, 3 good, 4 strong.
    pub score: u8,
    pub label: &'static str,
}

pub fn strength(pass: &str) -> Strength {
    let len = pass.len();
    if len == 0 {
        return Strength { score: 0, label: "" };
    }
    if len < MIN_PASSPHRASE_BYTES {
        return Strength { score: 0, label: "Too short (at least 8 characters)" };
    }
    let classes = [
        pass.chars().any(|c| c.is_ascii_lowercase()),
        pass.chars().any(|c| c.is_ascii_uppercase()),
        pass.chars().any(|c| c.is_ascii_digit()),
        pass.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    let distinct = {
        let mut cs: Vec<char> = pass.chars().collect();
        cs.sort_unstable();
        cs.dedup();
        cs.len()
    };
    let mut score: u8 = match len {
        8..=11 => 1,
        12..=15 => 2,
        16..=23 => 3,
        _ => 4,
    };
    if classes >= 3 && score < 4 {
        score += 1;
    }
    if distinct < 5 {
        score = 1;
    }
    let label = match score {
        1 => "Weak: use a longer passphrase",
        2 => "Fair",
        3 => "Good",
        _ => "Strong",
    };
    Strength { score, label }
}

/// Checks for a new passphrase (create / restore): the core's minimum length, and the two
/// entries match.
pub fn check_new_passphrase(pass: &str, confirm: &str) -> Result<(), String> {
    if pass.len() < MIN_PASSPHRASE_BYTES {
        return Err(format!("The passphrase must be at least {MIN_PASSPHRASE_BYTES} bytes."));
    }
    if pass != confirm {
        return Err("The two passphrases do not match.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    #[test]
    fn display_helpers() {
        assert_eq!(plain_amount(100_000_000_000), "1000");
        assert_eq!(plain_amount(1_000), "0.00001");
        assert_eq!(plain_amount(0), "0");
        assert_eq!(capitalized("normal"), "Normal");
        assert_eq!(chunk("abcdefghij", 4), "abcd efgh ij");
        assert_eq!(chunk_fingerprint("z0dev1lk92d47d\u{2026}pk2sput2"), "z0dev1 lk92 d47d \u{2026} pk2s put2");
        assert_eq!(chunk_fingerprint("abcdefgh"), "abcd efgh");
        assert_eq!(maturity_permille(REWARD_MATURITY, REWARD_MATURITY), 0);
        assert_eq!(maturity_permille(0, REWARD_MATURITY), 1000);
        assert_eq!(maturity_permille(REWARD_MATURITY / 2, REWARD_MATURITY), 500);
        // Main: 20,160 blocks.
        assert_eq!(maturity_permille(10_080, 20_160), 500);
        assert_eq!(maturity(100, 100 + 10_080, 20_160).blocks_left, 10_080);
        assert!(maturity(100, 100 + 20_160, 20_160).mature);
    }

    use super::*;

    #[test]
    fn amounts() {
        assert_eq!(amount(0), "0.00000000");
        assert_eq!(amount(1), "0.00000001");
        assert_eq!(amount(123_456_789), "1.23456789");
        assert_eq!(amount(1_234_567_800_000_000), "12,345,678.00000000");
        assert_eq!(amount_with_ticker(150_000_000), "1.50000000 Z0");
        assert_eq!(amount(u64::MAX), "184,467,440,737.09551615");
    }

    #[test]
    fn grouping_and_counts() {
        assert_eq!(group(""), "");
        assert_eq!(group("1"), "1");
        assert_eq!(group("123"), "123");
        assert_eq!(group("1234"), "1,234");
        assert_eq!(group("123456"), "123,456");
        assert_eq!(group("1234567"), "1,234,567");
        assert_eq!(count(10_080), "10,080");
    }

    #[test]
    fn short_hex_keeps_ends() {
        let h = "00112233445566778899aabbccddeeff";
        assert_eq!(short_hex(h, 4), "0011\u{2026}eeff");
        assert_eq!(short_hex("abcd", 4), "abcd");
        assert_eq!(short_hex("abcdefghi", 4), "abcdefghi");
    }

    #[test]
    fn maturity_spans() {
        let span = |t: z0_wallet::ChainTiming| maturity_span(t.reward_maturity, t.block_seconds);
        assert_eq!(span(z0_wallet::ChainTiming::for_network("z0-main").unwrap()), if cfg!(feature = "one-day") { "a day" } else { "about a week" });
        assert_eq!(span(z0_wallet::ChainTiming::for_network("z0-test").unwrap()), "a day");
        assert_eq!(span(z0_wallet::ChainTiming::dev()), "about a week");
        assert_eq!(maturity_span(60, 30), "less than an hour");
        assert_eq!(maturity_span(150, 30), "about an hour");
        assert_eq!(maturity_span(5_760, 30), "about 2 days");
    }

    #[test]
    fn maturity_labels() {
        let m = maturity(100, 100, REWARD_MATURITY);
        assert!(!m.mature);
        assert_eq!(m.blocks_left, REWARD_MATURITY);
        assert_eq!(m.label(), "Immature, 10,080 blocks left");
        let m = maturity(100, 100 + REWARD_MATURITY - 1, REWARD_MATURITY);
        assert_eq!(m, Maturity { mature: false, blocks_left: 1 });
        assert_eq!(m.label(), "Immature, 1 block left");
        let m = maturity(100, 100 + REWARD_MATURITY, REWARD_MATURITY);
        assert_eq!(m, Maturity { mature: true, blocks_left: 0 });
        assert_eq!(m.label(), "Mature");
        // Tip below the note (wallet not synced that far): still immature, no underflow.
        assert_eq!(maturity(500, 0, REWARD_MATURITY).blocks_left, 500 + REWARD_MATURITY);
        assert_eq!(maturity(u64::MAX, 0, REWARD_MATURITY).blocks_left, u64::MAX);
        assert_eq!(role(NoteRole::Staking), "Staking");
    }

    #[test]
    fn ages() {
        assert_eq!(age(0), "just now");
        assert_eq!(age(42), "42 s ago");
        assert_eq!(age(60), "1 min ago");
        assert_eq!(age(7200), "2 h ago");
        assert_eq!(age(3 * 86_400 + 5), "3 d ago");
    }

    #[test]
    fn passphrase_strength_hint() {
        assert_eq!(strength("").score, 0);
        assert_eq!(strength("short").score, 0);
        assert_eq!(strength("aaaaaaaaaaaaaaaaaaaaaaaa").score, 1, "repetitive");
        assert_eq!(strength("abcdefgh").score, 1);
        assert_eq!(strength("abcdefghijkl").score, 2);
        assert_eq!(strength("Abcdefgh1jkl").score, 3);
        assert_eq!(strength("correct horse battery staple").score, 4);
        // Monotone-ish in length for the same character mix.
        assert!(strength("abcdefghijklmnopq").score >= strength("abcdefghij").score);
    }

    #[test]
    fn new_passphrase_checks() {
        assert!(check_new_passphrase("1234567", "1234567").is_err());
        assert!(check_new_passphrase("12345678", "12345679").is_err());
        assert!(check_new_passphrase("12345678", "12345678").is_ok());
        // Bytes, not characters: 4 two-byte characters are 8 bytes.
        assert!(check_new_passphrase("\u{e9}\u{e9}\u{e9}\u{e9}", "\u{e9}\u{e9}\u{e9}\u{e9}").is_ok());
    }
}
