// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! ⛔ IN-FLIGHT ACTIONS — EVERY VALUE-MOVING ACTION IS SEEN FROM THE TAP TO ITS BLOCK (user 2026-11-28: "when i select stake the
//! staking still doesnt work and stays stuck on proving/staking. If i sent out stake tx it should show in my activity as a pending
//! stake not dissapear when swicthing pages").
//!
//! MEASURED why: the stake's only progress was one status line on the Earn page ("Proving + staking…"), redrawn away by any page
//! switch; its tray item and its Activity row did not exist until the node answered (up to 300 s later), and the stake path logged
//! nothing until its last step, so a wait could not be named. Now the command registers the action the moment the person confirms
//! it, moves its phase at every step (waiting for approval, proving, proving the note is yours, sending), and records the outcome
//! (published, refused or failed with the reason). Activity and the tray read this ONE record, so a page switch or a restart never
//! loses it.
//!
//! The record is the wallet's own, in its own data folder, keyed by the wallet's log key (one file a wallet, never shared between
//! wallets on one machine). It holds what the person did (kind, amount, time, phase, outcome) and, for a landed check, a blake3
//! FINGERPRINT of the new note's seed — never a seed, key, nullifier or address. Bounded: the newest `KEEP` actions.
//! SCALE: a constant per wallet. PRIVACY: local only, nothing sent anywhere.

use std::sync::Mutex;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Action {
    pub id: u64,
    pub kind: String,
    pub label: String,
    pub usdm: f64,
    pub phase: String,
    /// "in_flight" (the wallet is still working on it), "published" (the network took it; waiting for its block), "landed",
    /// "refused" (the network refused it: nothing moved) or "failed" (the wallet stopped before sending: nothing moved).
    pub outcome: String,
    pub why: String,
    pub started_ms: u64,
    pub ended_ms: u64,
    /// blake3 of the seed of the note this action creates for the wallet (a stake's staked note): Activity reads "confirmed"
    /// once a scanned note with that seed has a block height.
    #[serde(default)]
    pub note_fp: String,
}

static ACTIONS: Mutex<Option<(String, Vec<Action>)>> = Mutex::new(None);
const KEEP: usize = 64;

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn file_of(key_hex: &str) -> std::path::PathBuf {
    crate::node_data_dir().join(format!("actions-{}.json", &key_hex[..16.min(key_hex.len())]))
}

/// Run `f` over this wallet's action list (loaded from its file on first use, or when another wallet is now open), then save.
fn with<R>(f: impl FnOnce(&mut Vec<Action>) -> R) -> Option<R> {
    let key = crate::current_key_id_hex()?;
    let mut g = ACTIONS.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().map(|(k, _)| k != &key).unwrap_or(true) {
        let list: Vec<Action> = std::fs::read_to_string(file_of(&key)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        *g = Some((key.clone(), list));
    }
    let (_, list) = g.as_mut()?;
    let r = f(list);
    if list.len() > KEEP {
        let drop = list.len() - KEEP;
        list.drain(..drop);
    }
    if let Ok(s) = serde_json::to_string(list) {
        let _ = std::fs::write(file_of(&key), s);
    }
    Some(r)
}

/// Register an action the person just confirmed; returns its id (0 when no wallet is open: nothing is recorded).
pub fn begin(kind: &str, label: &str, usdm: f64, phase: &str) -> u64 {
    let id = now_ms();
    eprintln!("[action] {kind} #{id}: {phase}"); // DIGITAL-CASH-PRIVACY-REVIEWED: the kind, a time id and a phase; no amount, key or note
    with(|l| {
        l.push(Action { id, kind: kind.into(), label: label.into(), usdm, phase: phase.into(), outcome: "in_flight".into(), why: String::new(), started_ms: id, ended_ms: 0, note_fp: String::new() });
    })
    .map_or(0, |_| id)
}

/// Move an action to its next phase (what it is waiting on now).
pub fn phase(id: u64, phase: &str) {
    if id == 0 {
        return;
    }
    eprintln!("[action] #{id}: {phase}"); // DIGITAL-CASH-PRIVACY-REVIEWED: a phase only
    with(|l| {
        if let Some(a) = l.iter_mut().find(|a| a.id == id) {
            a.phase = phase.into();
        }
    });
}

std::thread_local! {
    /// The action the command running on THIS thread is working on (set by the command, read by the shared steps it calls).
    static CURRENT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Make `id` this thread's current action (0 clears it).
pub fn set_current(id: u64) {
    CURRENT.with(|c| c.set(id));
}

/// This thread's current action (0: none).
#[must_use]
pub fn current() -> u64 {
    CURRENT.with(std::cell::Cell::get)
}

/// Move this thread's current action to `p` (a shared step — proving, the member leg, the submit — names its own phase).
pub fn step(p: &str) {
    phase(current(), p);
}

/// Record the note this action created for the wallet (its seed's fingerprint), so its landing can be read.
pub fn note(id: u64, seed_bytes: &[u8]) {
    if id == 0 {
        return;
    }
    let fp = hex::encode(blake3::hash(seed_bytes).as_bytes());
    with(|l| {
        if let Some(a) = l.iter_mut().find(|a| a.id == id) {
            a.note_fp = fp;
        }
    });
}

/// Record the outcome: "published", "refused" or "failed", with the plain reason for a refusal or failure.
pub fn end(id: u64, outcome: &str, why: &str) {
    if id == 0 {
        return;
    }
    eprintln!("[action] #{id}: {outcome} {why}"); // DIGITAL-CASH-PRIVACY-REVIEWED: an outcome and its fixed reason
    with(|l| {
        if let Some(a) = l.iter_mut().find(|a| a.id == id) {
            a.outcome = outcome.into();
            a.why = why.into();
            a.phase = match outcome {
                "published" => "sent — waiting for its block".into(),
                "refused" => "refused by the network — nothing moved".into(),
                _ => "stopped — nothing moved".into(),
            };
            a.ended_ms = now_ms();
        }
    });
}

/// This wallet's actions, newest first, with "published" ones whose note has landed read as "landed" (`landed_fps`: the
/// fingerprints of this wallet's scanned notes that have a block height).
#[must_use]
pub fn list(landed_fps: &std::collections::HashSet<String>) -> Vec<Action> {
    let mut v = with(|l| {
        for a in l.iter_mut() {
            if a.outcome == "published" && !a.note_fp.is_empty() && landed_fps.contains(&a.note_fp) {
                a.outcome = "landed".into();
                a.phase = "in a block".into();
            }
        }
        l.clone()
    })
    .unwrap_or_default();
    v.reverse();
    v
}
