//! First start of the built-in node from a chain snapshot (`z0_node::snapshot`): a new data
//! directory gets the main chain's first blocks in one download instead of fetching them from
//! peers one batch at a time. The file is checked block by block against the checkpoints the
//! node ships with before the node uses it; if anything fails, the node syncs from its peers.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const URLS: &[&str] = &[
    "https://github.com/z0-Network/z0-Wallet/releases/download/v3.0.2/z0-main-blocks-56400.z0",
    "https://github.com/z0-Network/z0-Wallet/releases/download/v3.0.1/z0-main-blocks-53000.z0",
];
/// Override for the download addresses (comma separated): `Z0_SNAPSHOT_URL`.
const URL_ENV: &str = "Z0_SNAPSHOT_URL";
const PART: &str = "blocks.z0.download";
const ATTEMPTS: usize = 3;
const MAX_SIZE: u64 = 8 << 30;

/// A snapshot download running on a thread of its own.
pub struct Fetch {
    percent: Arc<AtomicU64>,
    handle: JoinHandle<()>,
}

impl Fetch {
    pub fn finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// The status line while it runs.
    pub fn status(&self) -> String {
        match self.percent.load(Ordering::Relaxed) {
            100 => "Checking chain".into(),
            p => format!("Downloading chain {p}%"),
        }
    }
}

fn urls() -> Vec<String> {
    match std::env::var(URL_ENV) {
        Ok(v) if !v.trim().is_empty() => v.split(',').map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect(),
        _ => URLS.iter().map(|u| u.to_string()).collect(),
    }
}

/// Download a snapshot into the data directory `data` and make it the node's block store.
pub fn start(data: PathBuf) -> Fetch {
    let percent = Arc::new(AtomicU64::new(0));
    let p = percent.clone();
    let handle = std::thread::spawn(move || {
        let part = data.join(PART);
        let installed = fetch(&urls(), &part, &p, |url| match z0_node::snapshot::install(&part, &data) {
            Ok(h) => {
                crate::log::line(&format!("built-in node: started from the chain snapshot, blocks 1 to {h}"));
                true
            }
            Err(e) => {
                crate::log::line(&format!("built-in node: chain snapshot {url} refused: {e}"));
                false
            }
        });
        if !installed {
            crate::log::line("built-in node: no chain snapshot, syncing from peers");
        }
    });
    Fetch { percent, handle }
}

/// Download from the first of `urls` whose file `install` takes. A partial file is continued
/// from its own address only: each address has another file.
fn fetch(urls: &[String], part: &Path, percent: &AtomicU64, mut install: impl FnMut(&str) -> bool) -> bool {
    for url in urls {
        for _ in 0..ATTEMPTS {
            if let Err(e) = download(url, part, percent) {
                crate::log::line(&format!("built-in node: chain snapshot {url}: {e}"));
                continue;
            }
            percent.store(100, Ordering::Relaxed);
            if install(url) {
                return true;
            }
            break;
        }
        let _ = std::fs::remove_file(part);
    }
    false
}

/// Download `url` to `part`, continuing a partial file where the server allows it.
fn download(url: &str, part: &Path, percent: &AtomicU64) -> Result<(), String> {
    let have = std::fs::metadata(part).map_or(0, |m| m.len());
    let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(15)).timeout_read(Duration::from_secs(60)).build();
    let mut req = agent.get(url);
    if have > 0 {
        req = req.set("Range", &format!("bytes={have}-"));
    }
    let resp = req.call().map_err(|e| e.to_string())?;
    let resumed = have > 0 && resp.status() == 206;
    let rest: u64 = resp.header("Content-Length").and_then(|v| v.parse().ok()).ok_or("no length")?;
    let total = rest.checked_add(if resumed { have } else { 0 }).filter(|t| *t <= MAX_SIZE).ok_or("the file is too large")?;
    let mut file = if resumed { OpenOptions::new().append(true).open(part) } else { File::create(part) }.map_err(|e| e.to_string())?;
    let mut done = if resumed { have } else { 0 };
    let mut reader = resp.into_reader();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if n as u64 > total - done {
            return Err(format!("more than the {total} bytes announced"));
        }
        file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        done += n as u64;
        percent.store((done * 100 / total.max(1)).min(99), Ordering::Relaxed);
    }
    file.sync_all().map_err(|e| e.to_string())?;
    if done != total {
        return Err(format!("cut short at {done} of {total} bytes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// Serve `answer(path, range)` (the whole response) to every request; returns the address.
    fn serve(answer: impl Fn(&str, Option<&str>) -> Vec<u8> + Send + 'static) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let mut s = s.unwrap();
                let lines: Vec<String> = BufReader::new(&s).lines().map_while(Result::ok).take_while(|l| !l.is_empty()).collect();
                let Some(path) = lines.first().and_then(|l| l.split(' ').nth(1)) else { continue };
                let range = lines.iter().find_map(|l| l.strip_prefix("Range: "));
                let _ = s.write_all(&answer(path, range));
            }
        });
        at
    }

    fn part(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z0-gui-snapshot-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join(PART)
    }

    #[test]
    fn the_second_address_starts_from_a_clean_file() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        // The first address always breaks off, the second has a shorter file.
        let at = serve(move |path, range| {
            seen.lock().unwrap().push((path.to_string(), range.map(str::to_string)));
            match (path, range) {
                ("/a", None) => [b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n".as_slice(), &[b'a'; 40]].concat(),
                ("/a", _) => b"HTTP/1.1 206 Partial Content\r\nContent-Length: 60\r\nConnection: close\r\n\r\n".to_vec(),
                (_, None) => [b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\nConnection: close\r\n\r\n".as_slice(), &[b'b'; 30]].concat(),
                _ => b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            }
        });
        let part = part("fallback");
        let mut got = Vec::new();
        assert!(fetch(&[format!("{at}/a"), format!("{at}/b")], &part, &AtomicU64::new(0), |_| {
            got = std::fs::read(&part).unwrap();
            true
        }));
        assert_eq!(got, [b'b'; 30]);
        let range = |r: &str| Some(r.to_string());
        let a = |r| ("/a".to_string(), r);
        assert_eq!(*asked.lock().unwrap(), [a(None), a(range("bytes=40-")), a(range("bytes=40-")), ("/b".to_string(), None)]);
        let _ = std::fs::remove_dir_all(part.parent().unwrap());
    }

    #[test]
    fn a_length_past_the_cap_is_refused() {
        let at = serve(|_, _| format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\nabc", u64::MAX - 1).into_bytes());
        let part = part("length");
        std::fs::write(&part, b"0123456789").unwrap();
        let e = download(&at, &part, &AtomicU64::new(0)).unwrap_err();
        assert!(e.contains("too large"), "{e}");
        assert_eq!(std::fs::read(&part).unwrap(), b"0123456789");
        let _ = std::fs::remove_dir_all(part.parent().unwrap());
    }
}
