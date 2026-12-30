//! The wallet's log file: one line per problem worth a bug report, next to the settings file.
//!
//! Nothing secret is written: the lines carry node addresses and error texts, never keys,
//! passphrases or amounts, and the user and password of a node URL are masked. The file is
//! cut to a second copy when it passes [`LIMIT`] bytes.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const LIMIT: u64 = 512 * 1024;

static PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Log to `path` from now on.
pub fn open(path: PathBuf) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    rotate(&path);
    *PATH.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
}

/// Log where a thread panicked (not the message: it could hold wallet data).
pub fn log_panics() {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let at = info.location().map_or_else(String::new, |l| format!(" at {}:{}", l.file(), l.line()));
        line(&format!("panic in {}{at}", std::thread::current().name().unwrap_or("a thread")));
        before(info);
    }));
}

/// Append one line, stamped with the UTC time. Without [`open`] nothing is written.
pub fn line(text: &str) {
    let guard = PATH.lock().unwrap_or_else(|e| e.into_inner());
    let Some(path) = guard.as_ref() else { return };
    rotate(path);
    let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) else { return };
    let text = redact(&text.replace(['\r', '\n'], " "));
    let _ = writeln!(f, "{} {text}", stamp(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())));
}

/// Move a full log aside (one older copy is kept).
fn rotate(path: &Path) {
    if std::fs::metadata(path).is_ok_and(|m| m.len() > LIMIT) {
        let _ = std::fs::rename(path, path.with_extension("log.1"));
    }
}

/// `text` with the user and password of every URL in it masked: `http://***@host`.
fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let end = tail.find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>')).unwrap_or(tail.len());
        let authority = &tail[..end];
        match authority.rfind('@') {
            Some(at) => {
                out.push_str("***@");
                out.push_str(&authority[at + 1..]);
            }
            None => out.push_str(authority),
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// `2026-12-16 09:30:05Z` for Unix seconds.
fn stamp(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps() {
        assert_eq!(stamp(0), "1970-01-01 00:00:00Z");
        assert_eq!(stamp(1_781_602_205), "2026-06-16 09:30:05Z");
        assert_eq!(stamp(951_782_400), "2000-02-29 00:00:00Z");
    }

    #[test]
    fn url_credentials_are_masked() {
        assert_eq!(redact("node http://alice:s3cret@10.0.0.2:9334/rpc failed"), "node http://***@10.0.0.2:9334/rpc failed");
        assert_eq!(redact("https://user@host and socks5h://a:b@proxy:1080"), "https://***@host and socks5h://***@proxy:1080");
        assert_eq!(redact("http://u:p@ss@host/x"), "http://***@host/x");
        assert_eq!(redact("http://127.0.0.1:9334 user@example"), "http://127.0.0.1:9334 user@example");
        assert_eq!(redact("no url here"), "no url here");
    }

    #[test]
    fn lines_are_appended_and_the_file_is_cut() {
        let _g = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("z0-gui-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = d.join("wallet.log");
        open(p.clone());
        line("first\nsecond");
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.trim_end().ends_with("first second") && text.lines().count() == 1, "{text}");
        std::fs::write(&p, vec![b'x'; LIMIT as usize + 1]).unwrap();
        open(p.clone());
        assert!(!p.exists() && d.join("wallet.log.1").exists());
        line("again");
        assert_eq!(std::fs::read_to_string(&p).unwrap().lines().count(), 1);
        // A file that grows past the limit while open is cut at the next line.
        std::fs::write(&p, vec![b'y'; LIMIT as usize + 1]).unwrap();
        line("after");
        assert_eq!(std::fs::read_to_string(&p).unwrap().lines().count(), 1);
        assert!(std::fs::read(d.join("wallet.log.1")).unwrap().starts_with(b"y"));
        *PATH.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&d);
    }
}
