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

const URLS: &[&str] = &["https://github.com/z0-Network/z0-Wallet/releases/download/v2.0.0/z0-main-blocks-28700.z0"];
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
        for url in urls() {
            for _ in 0..ATTEMPTS {
                if let Err(e) = download(&url, &part, &p) {
                    crate::log::line(&format!("built-in node: chain snapshot {url}: {e}"));
                    continue;
                }
                p.store(100, Ordering::Relaxed);
                match z0_node::snapshot::install(&part, &data) {
                    Ok(h) => {
                        crate::log::line(&format!("built-in node: started from the chain snapshot, blocks 1 to {h}"));
                        return;
                    }
                    Err(e) => {
                        crate::log::line(&format!("built-in node: chain snapshot {url} refused: {e}"));
                        let _ = std::fs::remove_file(&part);
                        break;
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&part);
        crate::log::line("built-in node: no chain snapshot, syncing from peers");
    });
    Fetch { percent, handle }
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
    let total = if resumed { have + rest } else { rest };
    if total > MAX_SIZE {
        return Err(format!("{total} bytes is too large"));
    }
    let mut file = if resumed { OpenOptions::new().append(true).open(part) } else { File::create(part) }.map_err(|e| e.to_string())?;
    let mut done = if resumed { have } else { 0 };
    let mut reader = resp.into_reader();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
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
