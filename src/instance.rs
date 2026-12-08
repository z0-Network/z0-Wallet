//! One wallet per user. The first instance holds a file lock and listens on a loopback port
//! written next to it; a second launch finds the lock taken, asks the first to show its window
//! and exits. The lock goes with the process, so a crash leaves nothing to clean up.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LOCK: &str = "wallet.lock";
const PORT: &str = "wallet.port";
const SHOW: &str = "z0-wallet show";
const OK: &str = "z0-wallet ok";

pub enum Claim {
    /// This is the only instance. Keep it alive for the life of the app.
    First(Instance),
    /// Another instance runs. `shown` tells whether it answered.
    Running { shown: bool },
}

pub struct Instance {
    _lock: Option<File>,
    listener: Option<TcpListener>,
}

impl Instance {
    /// Call `show` (on a background thread) each time another launch asks for the window.
    pub fn listen(&mut self, show: impl Fn() + Send + 'static) {
        let Some(listener) = self.listener.take() else { return };
        let _ = std::thread::Builder::new().name("z0-wallet-instance".into()).spawn(move || {
            for conn in listener.incoming().flatten() {
                if answer(conn) {
                    show();
                }
            }
        });
    }
}

fn answer(conn: TcpStream) -> bool {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
    if read_line(&conn).map_or(true, |l| l.trim_end() != SHOW) {
        return false;
    }
    let _ = (&conn).write_all(format!("{OK}\n").as_bytes());
    true
}

fn read_line(conn: &TcpStream) -> std::io::Result<String> {
    let mut line = String::new();
    BufReader::new(conn.take(64)).read_line(&mut line)?;
    Ok(line)
}

/// Claim the instance lock in `dir`. Any trouble other than a running instance lets this
/// launch go on as the first: a lock that cannot be made must not keep the wallet from opening.
pub fn claim(dir: &Path) -> Claim {
    claim_within(dir, Duration::from_secs(3))
}

fn claim_within(dir: &Path, wait: Duration) -> Claim {
    let _ = std::fs::create_dir_all(dir);
    let lock = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(LOCK));
    let lock = match lock {
        Ok(f) => match f.try_lock() {
            Ok(()) => Some(f),
            Err(TryLockError::WouldBlock) => return Claim::Running { shown: ask_to_show(dir, wait) },
            Err(TryLockError::Error(_)) => None,
        },
        Err(_) => None,
    };
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).ok();
    if let Some(port) = listener.as_ref().and_then(|l| l.local_addr().ok()).map(|a| a.port()) {
        let _ = std::fs::write(port_file(dir), port.to_string());
    }
    Claim::First(Instance { _lock: lock, listener })
}

fn port_file(dir: &Path) -> PathBuf {
    dir.join(PORT)
}

/// The first instance may still be starting: retry until `wait` runs out.
fn ask_to_show(dir: &Path, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        if try_show(dir).unwrap_or(false) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn try_show(dir: &Path) -> std::io::Result<bool> {
    let port: u16 = std::fs::read_to_string(port_file(dir))?.trim().parse().map_err(std::io::Error::other)?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut conn = TcpStream::connect_timeout(&addr, Duration::from_secs(1))?;
    conn.set_read_timeout(Some(Duration::from_secs(2)))?;
    conn.write_all(format!("{SHOW}\n").as_bytes())?;
    Ok(read_line(&conn)?.trim_end() == OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z0-gui-instance-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn second_launch_shows_the_first() {
        let d = temp("two");
        let Claim::First(mut first) = claim(&d) else { panic!("first launch is first") };
        let shown = Arc::new(AtomicUsize::new(0));
        let s = shown.clone();
        first.listen(move || {
            s.fetch_add(1, Ordering::SeqCst);
        });
        for _ in 0..2 {
            assert!(matches!(claim(&d), Claim::Running { shown: true }));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while shown.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(shown.load(Ordering::SeqCst), 2);
        // A stray connection does not show the window.
        let port: u16 = std::fs::read_to_string(port_file(&d)).unwrap().trim().parse().unwrap();
        let mut c = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        c.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        drop(c);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(shown.load(Ordering::SeqCst), 2);
        drop(first);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_lock_goes_with_the_instance() {
        let _alone = crate::PROCESS_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = temp("free");
        let first = claim(&d);
        assert!(matches!(first, Claim::First(_)));
        drop(first);
        assert!(matches!(claim(&d), Claim::First(_)), "a closed or crashed instance leaves the lock free");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_silent_instance_is_reported() {
        let d = temp("silent");
        let Claim::First(first) = claim(&d) else { panic!() };
        // Not listening: the second launch gets no answer and says so.
        drop(first.listener);
        let Claim::Running { shown } = claim_within(&d, Duration::from_millis(300)) else { panic!("lock still held") };
        assert!(!shown);
        drop(first._lock);
        let _ = std::fs::remove_dir_all(&d);
    }
}
