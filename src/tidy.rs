//! Keeping received funds ready to send: while the wallet is signed in and nobody uses it, small
//! received payments (pool payouts, bonuses) are merged as soon as one payment could no longer
//! spend all the free notes ([`plan_payable_skipping`]). These are the merges a payment of
//! everything would need first, made ahead of it, so the chain carries none extra and a later
//! payment goes out at once.
//!
//! A merge is a payment to this wallet itself with up to 8 inputs (the zero fee tier plus the
//! chain's fee floor). The merges of a round are proved side by side when the memory allows
//! ([`parallel`]). They never take the exact note of a queued or prepared bond, never run while
//! payments are queued or another proof is made, and they give way to anything the user starts.

use serde::{Deserialize, Serialize};
use z0_wallet::consolidate::{plan_payable_skipping, round_sizes, unsettled_merges};
use z0_wallet::scan::{Note, ScanState};

/// Settings of the background merges (`tidy` in the settings file). Other fields found
/// there are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TidySettings {
    pub enabled: bool,
    /// Seconds without use before merges start.
    pub idle_secs: u32,
}

impl Default for TidySettings {
    fn default() -> Self {
        Self { enabled: true, idle_secs: 30 }
    }
}

/// Merges submitted and not mined above which no new one starts until some are.
pub const MAX_IN_FLIGHT: usize = 12;

/// Notes smaller than this cost about as much to merge as they hold, and are left as they are.
pub const DUST: u64 = 3 * z0_wallet::FEE_FLOOR.1;

/// Most merges proved at once.
pub const MAX_PARALLEL: usize = 4;

/// Seconds one merge takes to prove until this machine has made one.
pub const MERGE_PROVE_SECS: u64 = 150;

/// Whether `n` may be merged: not the exact note of a bond (`reserved` amounts) and not dust.
fn free(n: &Note, reserved: &[u64]) -> bool {
    n.amount > DUST && !reserved.contains(&n.amount)
}

/// Spendable notes the background merges may take.
pub fn free_notes(scan: &ScanState, reserved: &[u64]) -> usize {
    scan.notes.iter().filter(|n| scan.is_spendable(n) && free(n, reserved)).count()
}

/// The merges to start now, each of up to `merge_inputs` notes, smallest notes first, so that
/// one payment of `merge_inputs` notes spends all the free ones again. `proving`: the notes of
/// merges being proved, which count as the one note each of those becomes, like the merges
/// that wait to be final.
pub fn next_merges(scan: &ScanState, reserved: &[u64], merge_inputs: usize, proving: &[Vec<String>]) -> Vec<Vec<Note>> {
    let unmined = scan.pending.iter().filter(|p| p.to == z0_wallet::consolidate::MERGE_LABEL && p.mined_height.is_none()).count();
    if unmined + proving.len() >= MAX_IN_FLIGHT {
        return Vec::new();
    }
    let busy = |n: &Note| proving.iter().any(|g| g.contains(&n.commitment));
    let to_come = unsettled_merges(scan).count() + proving.len();
    plan_payable_skipping(scan, merge_inputs, merge_inputs, to_come, &|n| !free(n, reserved) || busy(n))
}

/// Merges of `inputs` notes to prove at once: as many as `memory` bytes hold (one when that is
/// not known), at most one per four cores and [`MAX_PARALLEL`].
pub fn parallel(memory: Option<u64>, cores: usize, inputs: usize) -> usize {
    let by_memory = memory.map_or(1, |m| usize::try_from(m / z0_wallet::prover::peak_bytes(inputs)).unwrap_or(usize::MAX));
    by_memory.min(cores / 4).clamp(1, MAX_PARALLEL)
}

/// How fast merges go on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pace {
    /// Merges proved at once.
    pub parallel: usize,
    /// Seconds per proof (several at once each take this long).
    pub prove_secs: u64,
    /// Seconds from a submitted merge to its note being spendable.
    pub confirm_secs: u64,
}

/// What the background merges still have to do: `payments` notes become `notes` in about
/// `secs` seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outlook {
    pub payments: usize,
    pub notes: usize,
    pub secs: u64,
}

/// The rounds left: the merges being proved (`proving`, their input counts), those waiting to
/// be final, and the rounds still to come when merges are on (`enabled`). `None`: nothing.
pub fn outlook(scan: &ScanState, reserved: &[u64], enabled: bool, merge_inputs: usize, proving: &[usize], pace: &Pace) -> Option<Outlook> {
    let confirming: Vec<_> = unsettled_merges(scan).collect();
    let free = free_notes(scan, reserved).saturating_sub(proving.iter().sum());
    let mut count = free + confirming.len() + proving.len();
    let payments = free + confirming.iter().map(|p| p.inputs.len()).sum::<usize>() + proving.iter().sum::<usize>();
    let round = |free: usize, count: usize| if enabled { round_sizes(free, count, merge_inputs, merge_inputs) } else { Vec::new() };
    let proofs = |n: usize| n.div_ceil(pace.parallel.max(1)) as u64 * pace.prove_secs;
    let mut sizes = round(free, count);
    if sizes.is_empty() && proving.is_empty() && confirming.is_empty() {
        return None;
    }
    let mut secs = proofs(proving.len() + sizes.len()) + pace.confirm_secs;
    // Later rounds merge what the earlier ones made, once it is final.
    for _ in 0..16 {
        count -= sizes.iter().map(|s| s - 1).sum::<usize>();
        sizes = round(count, count);
        if sizes.is_empty() {
            break;
        }
        secs += proofs(sizes.len()) + pace.confirm_secs;
    }
    Some(Outlook { payments, notes: count, secs })
}

/// The Balance page's line about the background merges (empty: nothing to say).
pub fn status(outlook: Option<Outlook>) -> String {
    let Some(o) = outlook else { return String::new() };
    let mins = o.secs.div_ceil(60).max(1);
    match o.notes {
        1 => format!("Combining {} payments into one note (about {mins} min)", o.payments),
        n => format!("Combining {} payments into {n} notes (about {mins} min)", o.payments),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_wallet::scan::{BlockRef, NoteRole, PendingSpend};

    const COIN: u64 = z0_wallet::ATOMS_PER_COIN;

    fn scan(amounts: &[u64]) -> ScanState {
        let mut s = ScanState::default();
        s.notes = amounts
            .iter()
            .enumerate()
            .map(|(i, a)| Note {
                commitment: format!("{i:0128x}"),
                height: 10,
                block_id: String::new(),
                index: 0,
                role: NoteRole::Payment,
                amount: *a,
                serial: String::new(),
                blinding: String::new(),
                spent_height: None,
                opening: Some(String::new()),
                key: None,
            })
            .collect();
        s.finalized = 100;
        s.recent.push(BlockRef { height: 100, id: "00".repeat(64) });
        s
    }

    fn submit(s: &mut ScanState, group: &[Note]) {
        s.pending.push(PendingSpend {
            id: format!("merge-{}", group[0].commitment),
            inputs: group.iter().map(|n| n.commitment.clone()).collect(),
            nullifiers: vec![],
            outputs: vec![],
            amount: group.iter().map(|n| n.amount).sum(),
            fee: 0,
            change: 0,
            to: z0_wallet::consolidate::MERGE_LABEL.into(),
            reference_height: 100,
            valid_until_height: 200,
            created_unix: 0,
            mined_height: None,
            registration: false,
        });
    }

    fn ids(g: &[Note]) -> Vec<String> {
        g.iter().map(|n| n.commitment.clone()).collect()
    }

    const PACE: Pace = Pace { parallel: 1, prove_secs: 120, confirm_secs: 420 };

    #[test]
    fn many_small_payouts_merge_eight_at_a_time_until_one_payment_spends_them() {
        let mut amounts: Vec<u64> = (0..40).map(|i| COIN / 10 + i * COIN / 100).collect();
        amounts.push(500 * COIN);
        let mut w = scan(&amounts);
        let round = next_merges(&w, &[], 8, &[]);
        // 41 notes: five merges of the 40 smallest leave six.
        assert_eq!(round.iter().map(Vec::len).collect::<Vec<_>>(), vec![8; 5]);
        assert!(round.iter().flatten().all(|n| n.amount < COIN), "the smallest notes first");
        let o = outlook(&w, &[], true, 8, &[], &PACE).unwrap();
        assert_eq!((o.payments, o.notes), (41, 6));
        assert_eq!(o.secs, 5 * 120 + 420);
        assert_eq!(status(Some(o)), "Combining 41 payments into 6 notes (about 17 min)");
        // Two proved at once: the rest of the round, nothing twice.
        let proving: Vec<Vec<String>> = round[..2].iter().map(|g| ids(g)).collect();
        let rest = next_merges(&w, &[], 8, &proving);
        assert_eq!(rest.len(), 3);
        assert!(rest.iter().flatten().all(|n| !proving.iter().flatten().any(|c| *c == n.commitment)));
        let o = outlook(&w, &[], true, 8, &[8, 8], &Pace { parallel: 2, ..PACE }).unwrap();
        assert_eq!((o.payments, o.notes, o.secs), (41, 6, 3 * 120 + 420));
        for g in &round {
            submit(&mut w, g);
        }
        assert!(next_merges(&w, &[], 8, &[]).is_empty(), "the merges are confirming");
        let o = outlook(&w, &[], true, 8, &[], &PACE).unwrap();
        assert_eq!((o.payments, o.notes, o.secs), (41, 6, 420));
        assert_eq!(status(outlook(&scan(&[COIN; 8]), &[], true, 8, &[], &PACE)), "");
    }

    #[test]
    fn rounds_to_come_are_part_of_the_estimate() {
        // 100 notes: twelve merges, then two of what they made.
        let w = scan(&[COIN; 100]);
        let o = outlook(&w, &[], true, 8, &[], &Pace { parallel: 4, ..PACE }).unwrap();
        assert_eq!((o.payments, o.notes), (100, 2));
        assert_eq!(o.secs, 3 * 120 + 420 + 120 + 420);
        assert_eq!(status(Some(Outlook { payments: 9, notes: 1, secs: 61 })), "Combining 9 payments into one note (about 2 min)");
        // Turned off: only what is already on its way.
        assert!(outlook(&w, &[], false, 8, &[], &PACE).is_none());
    }

    #[test]
    fn few_notes_bond_notes_and_dust_are_left_alone() {
        assert!(next_merges(&scan(&[COIN; 8]), &[], 8, &[]).is_empty(), "one payment spends eight");
        assert_eq!(next_merges(&scan(&[COIN; 9]), &[], 8, &[]).iter().map(Vec::len).collect::<Vec<_>>(), vec![8]);
        assert!(next_merges(&scan(&[COIN; 4]), &[], 4, &[]).is_empty());
        assert_eq!(next_merges(&scan(&[COIN; 5]), &[], 4, &[]).iter().map(Vec::len).collect::<Vec<_>>(), vec![4]);
        // The exact notes of queued bonds stay; so do notes too small to be worth a merge.
        let bond = 1_000 * COIN + 400_000;
        let mut amounts = vec![bond; 10];
        amounts.extend([DUST; 10]);
        amounts.extend([COIN; 8]);
        let w = scan(&amounts);
        assert_eq!(free_notes(&w, &[bond]), 8);
        assert!(next_merges(&w, &[bond], 8, &[]).is_empty());
        let g = next_merges(&w, &[], 8, &[]);
        assert!(g.iter().flatten().all(|n| n.amount > DUST));
        let mut amounts = amounts.clone();
        amounts.extend([2 * COIN; 2]);
        let g = next_merges(&scan(&amounts), &[bond], 8, &[]);
        assert_eq!(g.iter().map(Vec::len).collect::<Vec<_>>(), vec![8]);
        assert!(g[0].iter().all(|n| n.amount == COIN));
        // No more than MAX_IN_FLIGHT merges wait at once.
        let mut w = scan(&[COIN; 200]);
        for g in next_merges(&w, &[], 8, &[]).iter().take(MAX_IN_FLIGHT) {
            submit(&mut w, g);
        }
        assert!(next_merges(&w, &[], 8, &[]).is_empty());
    }

    #[test]
    fn proofs_at_once_follow_memory_and_cores() {
        let gib = 1u64 << 30;
        assert_eq!(parallel(None, 20, 8), 1, "memory not known");
        assert_eq!(parallel(Some(16 * gib), 20, 8), 4);
        assert_eq!(parallel(Some(5 * gib), 20, 8), 2, "2.4 GB each");
        assert_eq!(parallel(Some(2 * gib), 20, 8), 1);
        assert_eq!(parallel(Some(16 * gib), 8, 8), 2, "one per four cores");
        assert_eq!(parallel(Some(16 * gib), 2, 8), 1);
        assert_eq!(parallel(Some(64 * gib), 64, 8), MAX_PARALLEL);
        assert_eq!(parallel(Some(4 * gib), 20, 4), 3, "4 -> 2 needs 1.35 GB");
    }

    #[test]
    fn old_settings_files_get_the_defaults() {
        let s: TidySettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, TidySettings::default());
        let s: TidySettings = serde_json::from_str(r#"{"enabled":false,"above":16,"down_to":6,"idle_minutes":2}"#).unwrap();
        assert_eq!(s, TidySettings { enabled: false, idle_secs: 30 });
        assert!(!serde_json::to_string(&s).unwrap().contains("above"));
    }
}
