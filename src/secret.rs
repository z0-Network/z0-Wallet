//! Passphrase handling and auto-lock.
//!
//! The passphrase arrives from a Slint text field (a `SharedString`, which is not zeroized:
//! the UI clears the field right after submitting). It is copied once into a [`Secret`]
//! (`Zeroizing<String>`), moved to the worker, used for exactly one action inside
//! [`AutoLock::run`] and dropped (wiped) when that action returns. The worker never keeps a
//! passphrase or unlocked keys between actions, and nothing here is ever logged.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use zeroize::Zeroizing;

/// A passphrase in a buffer that is wiped on drop. `Debug` never shows the contents.
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: &str) -> Self {
        Self(Zeroizing::new(s.to_owned()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Tracks whether wallet keys are unlocked. Keys are only ever unlocked inside [`run`],
/// which consumes the passphrase and re-locks when the action returns, fails or panics.
///
/// [`run`]: AutoLock::run
#[derive(Clone, Default)]
pub struct AutoLock {
    unlocked: Arc<AtomicBool>,
}

struct Relock<'a>(&'a AtomicBool);

impl Drop for Relock<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl AutoLock {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run one action that needs the passphrase. The passphrase is dropped (wiped) and the
    /// lock state reset before this returns; the action gets only a borrowed byte slice.
    pub fn run<R>(&self, pass: Secret, action: impl FnOnce(&[u8]) -> R) -> R {
        self.unlocked.store(true, Ordering::SeqCst);
        let _relock = Relock(&self.unlocked);
        let out = action(pass.as_bytes());
        drop(pass);
        out
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = Secret::new("hunter2hunter2");
        assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
        assert_eq!(s.len(), 14);
        assert_eq!(s.as_bytes(), b"hunter2hunter2");
    }

    #[test]
    fn auto_lock_relocks_after_success_error_and_panic() {
        let lock = AutoLock::new();
        assert!(!lock.is_unlocked());
        let seen = lock.run(Secret::new("passphrase"), |p| {
            assert!(lock.is_unlocked());
            p.len()
        });
        assert_eq!(seen, 10);
        assert!(!lock.is_unlocked());

        let r: Result<(), &str> = lock.run(Secret::new("passphrase"), |_| Err("wrong passphrase"));
        assert!(r.is_err());
        assert!(!lock.is_unlocked());

        let l2 = lock.clone();
        let caught = std::panic::catch_unwind(move || l2.run(Secret::new("passphrase"), |_| panic!("boom")));
        assert!(caught.is_err());
        assert!(!lock.is_unlocked());
    }
}
