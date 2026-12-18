// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⛔ A-F148 (class S-REASON-DROPPED, `scratchpad/secure.py census_reason_dropped`; lane eco 2026-12-03) — A REFUSAL SAYS WHY,
//! ONCE. A door that refuses must name its cause: on the bridge proof (72c98649, 2026-11-29) the pool door kept only
//! `.is_some()` of `canon_absence_refusal` and a refused custody bond answered `NullifierWitnessRejected` eight times with no
//! cause on either node. Where the refusal answers no one in particular (a relayed wrapper, the fold's verdict on one tag, a
//! slot's state, a pool prune, a pool door whose reply is one error word), the node says each DISTINCT `(door, reason)` once
//! per process.
//!
//! SCALE: the set this keeps is bounded by the distinct `(door, reason)` pairs the code's constant strings can form, never by
//! traffic (the O(1) guard's "a refusal may say so once": a hostile peer that sends a million refused wrappers writes one
//! line). After a year of reorgs, restarts and joins nothing accumulates: the set lives in the process and holds at most the
//! code's constants. PRIVACY (DIGITAL-CASH-PRIVACY-REVIEWED): both strings are constants of a door; no tag, key, note, amount or
//! peer is ever said. AI RESISTANT: (b) code; a refusal is decided by its door, this only names it.
//!
//! ⛔ STILL-REFUSING (lane eco, 2026-12-08, A-F275's measurement) — A CAUSE SAID ONCE CANNOT SAY IT STILL HOLDS. MEASURED (lap
//! 19b, fd27 a5a76a46c, rig eco-cs27): `ui-live-coin-swaps` stood 906 s on one unbatched order while custodian node 0 had said
//! four sit-out causes once each (no epoch key, no cover output, a slot whose wrapper was missing, another send's wrapper);
//! nothing on record told which of them still held when the run ended, so the run decided nothing about its own red. So every
//! cause keeps a COUNT, and the causes whose counts moved are said again with them in one line, at most once per
//! [`STILL_EVERY_SECS`] and only from inside a refusal (a node that refuses nothing says nothing). SCALE: the set is still the
//! code's constant pairs (each with two counters); the log grows by at most one line per [`STILL_EVERY_SECS`] of wall time
//! whatever the traffic (a flood of a million refusals writes the first line and one count a period). BORROWED: syslog's "last
//! message repeated N times" and Bitcoin Core's rate-limited log categories.

use std::sync::Mutex;

/// The least wall time between two "still refusing" lines.
pub const STILL_EVERY_SECS: u64 = 300;

/// Every `(door, why)` this process met, its count, and its count when it was last said; the time of the last summary.
struct Said {
    causes: Vec<(&'static str, &'static str, u64, u64)>,
    summary_at: Option<std::time::Instant>,
}

static SAID: Mutex<Said> = Mutex::new(Said { causes: Vec::new(), summary_at: None });

/// What one refusal adds to `s` at `now`: `(first, summary)` — `first` when the pair is new (said now), `summary` the causes
/// whose counts moved since they were last said, once [`STILL_EVERY_SECS`] has passed since the last summary.
fn note(s: &mut Said, door: &'static str, why: &'static str, now: std::time::Instant) -> (bool, Option<String>) {
    let first = match s.causes.iter_mut().find(|(d, w, _, _)| *d == door && *w == why) {
        Some(c) => {
            c.2 += 1;
            false
        }
        None => {
            s.causes.push((door, why, 1, 1));
            true
        }
    };
    let since = *s.summary_at.get_or_insert(now);
    if now.saturating_duration_since(since).as_secs() < STILL_EVERY_SECS {
        return (first, None);
    }
    s.summary_at = Some(now);
    let moved: Vec<String> = s
        .causes
        .iter_mut()
        .filter(|c| c.2 > c.3)
        .map(|c| {
            let line = format!("{}: {} ×{} ({} in all)", c.0, c.1, c.2 - c.3, c.2);
            c.3 = c.2;
            line
        })
        .collect();
    (first, (!moved.is_empty()).then(|| moved.join(" · ")))
}

/// Say `why` for `door` the first time this process meets that pair; while it keeps refusing, its count is said again at most
/// once per [`STILL_EVERY_SECS`] ([`note`]). `true` when the pair was said for the first time now.
pub fn once(door: &'static str, why: &'static str) -> bool {
    let (first, still) = {
        let mut said = SAID.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        note(&mut said, door, why, std::time::Instant::now())
    };
    if first {
        eprintln!("[refused] ⛔ {door}: {why} (said once per process; its count is said again while it still refuses)");
    }
    if let Some(still) = still {
        eprintln!("[refused] still refusing over the last {STILL_EVERY_SECS} s or more: {still}");
    }
    first
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_refusal_is_said_once_per_cause_and_a_new_cause_is_said_again() {
        assert!(super::once("test door", "cause one"), "the first refusal for a cause is said");
        assert!(!super::once("test door", "cause one"), "⛔ a repeated cause was said again: the log grows with traffic");
        assert!(super::once("test door", "cause two"), "a new cause is said");
        assert!(super::once("another door", "cause one"), "the same cause at another door is said");
    }

    /// ⛔ STILL-REFUSING: a cause that keeps refusing is said again with its count once a period, never more often, and a cause
    /// that refused nothing since it was said is not named. RED before (the once-only set): no second line ever named a cause.
    #[test]
    fn still_refusing_a_cause_that_keeps_refusing_is_said_again_with_its_count_once_a_period() {
        let mut s = super::Said { causes: Vec::new(), summary_at: None };
        let t0 = std::time::Instant::now();
        let at = |secs: u64| t0 + std::time::Duration::from_secs(secs);
        assert_eq!(super::note(&mut s, "door", "held", at(0)), (true, None), "the first refusal is said, no summary yet");
        assert_eq!(super::note(&mut s, "door", "gone", at(1)), (true, None));
        for k in 2..50 {
            assert_eq!(super::note(&mut s, "door", "held", at(k)), (false, None), "⛔ a summary inside the period: the log grows with traffic");
        }
        let (first, still) = super::note(&mut s, "door", "held", at(super::STILL_EVERY_SECS));
        assert!(!first);
        let still = still.expect("⛔ a cause still refusing after a whole period was not said again");
        assert!(still.contains("door: held ×49"), "⛔ the summary does not carry the count since it was said: {still}");
        assert!(!still.contains("gone"), "⛔ a cause that refused nothing since it was said was named as still refusing: {still}");
        // the next period names only what moved in it
        assert_eq!(super::note(&mut s, "door", "gone", at(super::STILL_EVERY_SECS + 1)), (false, None));
        let (_, again) = super::note(&mut s, "door", "gone", at(2 * super::STILL_EVERY_SECS + 1));
        let again = again.expect("the next period's mover is said");
        assert!(again.contains("door: gone ×2") && !again.contains("held"), "⛔ the second summary is not the period's movers: {again}");
    }
}
