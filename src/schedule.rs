//! When to sync. Pure logic over `Instant`s so it can be tested without waiting.
//!
//! After a successful sync the next one is due `interval` later (30 s by default). After a
//! failure (node offline, bad token, ...) the delay doubles per consecutive failure, capped at
//! [`MAX_BACKOFF`], so an absent node is not hammered; a manual "Sync" is always immediate.

use std::time::{Duration, Instant};

/// Longest wait between retries while the node keeps failing.
pub const MAX_BACKOFF: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub struct SyncScheduler {
    interval: Duration,
    next: Option<Instant>,
    running: bool,
    failures: u32,
}

impl SyncScheduler {
    /// Nothing is scheduled until [`now`](Self::request_now) or a finished sync.
    pub fn new(interval: Duration) -> Self {
        Self { interval, next: None, running: false, failures: 0 }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Make a sync due immediately (manual Sync, wallet opened, settings changed).
    pub fn request_now(&mut self, now: Instant) {
        self.next = Some(now);
    }

    /// Stop auto-syncing (no wallet / no node to talk to).
    pub fn stop(&mut self) {
        self.next = None;
        self.failures = 0;
    }

    pub fn is_due(&self, now: Instant) -> bool {
        !self.running && self.next.is_some_and(|t| t <= now)
    }

    /// How long the worker may sleep before something is due (`None`: nothing scheduled).
    pub fn wait(&self, now: Instant) -> Option<Duration> {
        self.next.map(|t| t.saturating_duration_since(now))
    }

    pub fn started(&mut self) {
        self.running = true;
        self.next = None;
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Record the outcome and schedule the next automatic sync.
    pub fn finished(&mut self, now: Instant, ok: bool) {
        self.running = false;
        self.failures = if ok { 0 } else { self.failures.saturating_add(1) };
        let next = now + self.delay();
        // A manual request made while running keeps its earlier time.
        self.next = Some(self.next.map_or(next, |t| t.min(next)));
    }

    /// Delay after the current run of results.
    pub fn delay(&self) -> Duration {
        if self.failures == 0 {
            return self.interval;
        }
        let factor = 1u32 << (self.failures - 1).min(16);
        self.interval.saturating_mul(factor).min(MAX_BACKOFF.max(self.interval))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn nothing_until_requested() {
        let t0 = Instant::now();
        let s = SyncScheduler::new(30 * S);
        assert!(!s.is_due(t0 + 1000 * S));
        assert_eq!(s.wait(t0), None);
    }

    #[test]
    fn periodic_after_success() {
        let t0 = Instant::now();
        let mut s = SyncScheduler::new(30 * S);
        s.request_now(t0);
        assert!(s.is_due(t0));
        s.started();
        assert!(s.is_running());
        assert!(!s.is_due(t0 + 100 * S), "never due while running");
        s.finished(t0 + 2 * S, true);
        assert!(!s.is_due(t0 + 31 * S));
        assert!(s.is_due(t0 + 32 * S));
        assert_eq!(s.wait(t0 + 12 * S), Some(20 * S));
        assert_eq!(s.wait(t0 + 40 * S), Some(Duration::ZERO));
    }

    #[test]
    fn backoff_on_failure_then_reset() {
        let t0 = Instant::now();
        let mut s = SyncScheduler::new(30 * S);
        let mut delays = vec![];
        for _ in 0..6 {
            s.started();
            s.finished(t0, false);
            delays.push(s.delay());
        }
        assert_eq!(delays, vec![30 * S, 60 * S, 120 * S, 120 * S, 120 * S, 120 * S]);
        assert_eq!(s.failures(), 6);
        // A manual sync is immediate even during backoff.
        s.request_now(t0 + S);
        assert!(s.is_due(t0 + S));
        s.started();
        s.finished(t0 + 2 * S, true);
        assert_eq!(s.failures(), 0);
        assert_eq!(s.delay(), 30 * S);
    }

    #[test]
    fn manual_request_during_run_is_kept() {
        let t0 = Instant::now();
        let mut s = SyncScheduler::new(30 * S);
        s.request_now(t0);
        s.started();
        s.request_now(t0 + S);
        s.finished(t0 + 5 * S, true);
        assert!(s.is_due(t0 + 5 * S), "the request made during the run fires right after it");
    }

    #[test]
    fn stop_clears() {
        let t0 = Instant::now();
        let mut s = SyncScheduler::new(30 * S);
        s.request_now(t0);
        s.stop();
        assert!(!s.is_due(t0 + 100 * S));
    }
}
