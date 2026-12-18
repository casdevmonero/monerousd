// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐⭐⭐ §BR-10 U1–U4 (DB-392, owner decisions 2026-10-05) — SIGNALLED DEPLOYMENTS: how every rule change after launch ships.
//!
//! The Bitcoin model: every node chooses the release it runs; there is no installer and no update key. A rule change is a
//! DEPLOYMENT in the compiled table [`DEPLOYMENTS`] (empty at genesis: everything that ships at launch is active at height 1).
//! Borrowed shapes, cited: BIP9 version bits in `header.version` (top bits `001`, bits 0–28 signal); Kaspa's blue-score
//! clock for the windows; BIP90 burial once active. MonerousD's own rule (owner decision): BICAMERAL activation — a window
//! LOCKS IN only when ≥ 90 % of its folded blue blocks signal (miners) AND ≥ 2/3 of custody bond signalled (validators, by a
//! vote-key-signed [`crate::deployment_signal_tx`] object). One window = one reward epoch (`params.reward_epoch_blocks`).
//!
//! State is a function of the chain: the canonical fold counts every folded block in canonical order (`Node::deployment_
//! fold_step`), the ledger lives in the peg ledger (journaled with the fold step, persisted, certified), so every node reaches
//! the same state from the same chain. The rule-set id ([`rule_set_id`]) names the active deployments; it rides `/get_info`
//! and the handshake, so two nodes on different rule sets know it at once (EIP-2124's fork id).
//! cons: one counter per deployment and one validator set per open window (bounded by the seat set); zero at genesis.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// BIP9: a version whose top three bits are `001` carries signal bits.
pub const VERSION_TOP_MASK: u32 = 0xE000_0000;
pub const VERSION_TOP_BITS: u32 = 0x2000_0000;
/// The highest usable signal bit.
pub const MAX_BIT: u8 = 28;
/// The miners' threshold: signalling blue blocks per 10 000 of a window's folded blue blocks.
pub const MINER_THRESHOLD_BPS: u64 = 9_000;

/// ⭐ §BR-10 THE EMERGENCY LANE (spec §8 item 2): an emergency deployment counts in its OWN short window — FIVE MINUTES OF CHAIN
/// TIME — instead of a reward epoch, with the same bicameral thresholds.
/// ⭐⭐ AT A MOMENT'S NOTICE (lane speed5-tests, 2026-12-11; user that day: "the goal for upgrades is for the chain to be easily and
/// quickly upgraded in a decentralized manner. Therefore in the case of an exploit or crypto math breakthrough the protocol can update
/// at a moments notice"). An emergency deployment is Started at the first window boundary past its `start`, LockedIn at the close of
/// the first window in which ≥ 90 % of folded blocks AND ≥ 2/3 of bond signalled, and Active one window later: from the moment 2/3 of
/// bond runs the fix, it is in force within THREE windows. READ why (deployment.rs window logic): one-hour windows left the hole
/// open 2 to 3 hours. Five minutes keeps every threshold (the decision is still 2/3 of bond and 90 % of blocks, never fewer) and makes it 10 to
/// 15 minutes; a window that falls short is simply counted again (no timeout), so a shorter window never decides with fewer
/// signers, it only decides sooner. The normal lane is unchanged. Proven end to end on the simulator by
/// `harness::netsim::journey_tests::sim_upgrade_emergency_…` (validators signal by themselves; both nodes activate together). Bitcoin Core's per-deployment BIP9 `period` (each
/// deployment names its own signalling window length), cited. Tighten-only is a property of the RELEASE, proven before it
/// ships by `scratchpad/emergency_replay_check.sh` (the chain cannot judge what a rule refuses).
/// ⭐ A-F60 (user 2026-11-15: "there should be no assumptions in our blockchain"): the hour is a TIME, so the lane's windows
/// are counted in CHAIN TICKS ([`FAST_WINDOW_TICKS`], `Node::chain_tick_at`), never in blocks at the target pace — an hour
/// of target blocks is several hours on a mesh slower than its target, and an emergency fix would wait that long. Its
/// thresholds stay fractions of the blocks the window actually folded, so the pace never moves a verdict; an emergency
/// deployment's `start` and `timeout` are chain ticks (BIP9's own clock for them is median time past).
/// The normal lane keeps BIP8's shape: windows of `reward_epoch_blocks` BLOCKS and heights for `start`/`timeout` — a count
/// of blocks is what it means there (a signalling sample), never a time.
pub const EMERGENCY_WINDOW_MS: u64 = 300_000;

/// The emergency window in chain ticks: five minutes of chain time (A-F60).
pub const FAST_WINDOW_TICKS: u64 = crate::params::blocks_for_ms(EMERGENCY_WINDOW_MS);

/// A validator signal for the FAST (emergency) window carries this bit (bit 31 — above every signal bit, `MAX_BIT` = 28): the
/// class is named by the object itself, so its one-time id never depends on which deployments a release knows.
pub const FAST_SIGNAL: u32 = 1 << 31;

/// One deployment, as a release compiles it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub name: &'static str,
    pub bit: u8,
    /// The first blue score whose window may start signalling.
    pub start: u64,
    /// Past this blue score a deployment that never locked in fails.
    pub timeout: u64,
    /// ⭐ An EMERGENCY deployment (a tighten-only security fix): counted in the fast window ([`EMERGENCY_WINDOW_MS`]).
    pub emergency: bool,
    /// ⭐ PERIOD (BIP9's per-deployment `period`, cited at the top): the normal lane's signalling window for this deployment, in
    /// blue blocks; `0` is the reward epoch (a week of target blocks), the lane's length before any deployment named its own.
    /// Every non-emergency deployment of one release's table shares one period ([`normal_window_len`]; a release ships one
    /// planned upgrade at a time, as [`DEPLOYMENTS`] does). MEASURED why (2026-11-29): a week of target blocks is 2–4 weeks on
    /// the live testnet's real pace (6.6 s a block against a ~3 s target), so an upgrade would wait a month for one window.
    pub period: u64,
}

/// The deployments this release knows — EMPTY at genesis (every launch rule is active at height 1). A release adds one here
/// with a start in the future; it never signals for anything outside its own table.
pub const DEPLOYMENTS: &[Deployment] = &[SOLSTICE_1_0];

/// The normal lane's window length in blue blocks: the period the table's non-emergency deployments name, else the reward epoch
/// (`reward_epoch_blocks`, the lane's length before any deployment named its own). One length for the lane, read by the fold's
/// count ([`DeploymentLedger::observe_block_at`]) and by every reader of a deployment's height ([`DeploymentLedger::active_at`],
/// [`DeploymentLedger::halted_at`]), so the two never disagree on where a window ends.
#[must_use]
pub fn normal_window_len(reward_epoch_blocks: u64) -> u64 {
    deployments().iter().filter(|d| !d.emergency && d.period > 0).map(|d| d.period).next().unwrap_or(reward_epoch_blocks).max(1)
}

/// ⭐⭐ SH5b (docs/SOLSTICE-UPGRADE-SH5-DEEP-AUDIT-20261125.md REFINED; user 2026-11-25: "SH5 is very important and must be a part
/// of the soltice 1.0 upgrade") — SOLSTICE 1.0 as this release KNOWS it: the same entry the Solstice release carries (bit 0, start 0,
/// no timeout), so this release counts its bicameral lock-in exactly as every node does — but this release does NOT implement it
/// ([`NOT_IMPLEMENTED`]): it is the BRIDGE release — it signals it, and from the height it is in force this node stops producing and
/// folding and says why ([`DeploymentLedger::halted_at`]), and the Solstice release carries its state across (SH5c).
/// DORMANT until the Solstice release is ready (`start` = `u64::MAX`: nothing signals and nothing counts, so no height H can arrive
/// before a release exists to run after it — a handoff with nobody to hand to would stop the testnet). The bridge release that
/// schedules the handoff sets `start` to its first window; the Solstice release carries the same entry.
/// ⭐⭐ SCHEDULED 2026-11-29 (user: "do the second network upgrade … release a v1 version of solstice"): `start` is a blue score the
/// live testnet reaches hours after the bridge release ships (46,494 at 05:57 UTC on 2026-11-29, ~545 blocks an hour), and the
/// PERIOD is one hour of target blocks ([`crate::params::blocks_for_ms`]): Started at the first window boundary at or past
/// `start`, LockedIn at the close of the first window where ≥ 90 % of blue blocks and ≥ 2/3 of bond signal, Active one window
/// later — H = (that window + 2) · period, a same-day upgrade at the testnet's real pace. No timeout (BIP8 LOT = false: a window
/// that falls short is simply counted again). The bridge release on main carries THIS SAME entry, so every node counts one schedule.
/// ⛔ ONE SCHEDULE, IN BLOCKS, IN EVERY RELEASE (DEPLOY-LITERAL, lane o1, 2026-11-30; BORROWED: BIP9's period is a block count, 2,016,
/// never a duration each release converts): `start` and `period` are LITERAL blue-block counts. They were `params::blocks_for_ms(…)`,
/// which each release computes from ITS OWN target spacing, and this release changes that spacing (2,552 ms here, 1,953 ms in the
/// bridge release), so the two counted different windows over one ledger: an hour was 1,410 blocks here and 1,843 there, and this
/// release read the migrated window index × 1,410 as the activation height, far below the H the bridge release halts at — every
/// bridge block in between judged by rules that never made it. 1,843 is the bridge release's own value (3,600,000 / 1,953), the one
/// the live ledger has counted with since the entry was scheduled. A census refuses a derived value here (secure.py S-DEPLOY-LITERAL).
pub const SOLSTICE_1_0: Deployment =
    Deployment { name: SOLSTICE_1_0_NAME, bit: 0, start: 50_000, timeout: u64::MAX, emergency: false, period: 1_843 };
/// The deployment's name in the ledger (the Solstice release's own constant names it the same).
pub const SOLSTICE_1_0_NAME: &str = "solstice-1.0";
/// The deployments of [`DEPLOYMENTS`] this release is the BRIDGE to (it does not implement them): it SIGNALS them — this release
/// is the one that says "ready to hand off" (Bitcoin's shape: the release miners run signals the change) — counts their lock-in,
/// and stops at the height they take effect (`halted_at`), where the release that implements them starts from this node's state.
/// Without the signal nobody could signal before the height (the implementing release runs only from it), and it would never come.
/// ⭐⭐ MERGE (the Solstice release, lane speed5-b4 2026-11-25): THIS release implements Solstice 1.0, so it lists nothing — the
/// bridge release (the testnet channel's code) lists it. Both carry ONE `SOLSTICE_1_0` entry (dormant until the handoff is
/// scheduled: the commit that schedules it sets `start` to the handoff's first window in both releases at once), so every node
/// counts the deployment's lock-in alike.
pub const NOT_IMPLEMENTED: &[&str] = &[];

/// Test builds only: a stand-in for the [`NOT_IMPLEMENTED`] list in THIS process, so one build rehearses the bridge release's half of
/// an upgrade (signal → lock-in → stop at H) on the simulator (`upgrade`'s netsim form). Never compiled into a release.
#[cfg(test)]
pub static NOT_IMPLEMENTED_FOR_TEST: std::sync::Mutex<Option<Vec<&'static str>>> = std::sync::Mutex::new(None);

/// The deployments this release hands off to another release: the [`NOT_IMPLEMENTED`] list, or a test process's stand-in.
#[must_use]
pub fn not_implemented() -> Vec<&'static str> {
    #[cfg(test)]
    if let Some(v) = NOT_IMPLEMENTED_FOR_TEST.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return v;
    }
    NOT_IMPLEMENTED.to_vec()
}

/// ⭐ THE RIG NETWORK'S SCHEDULE (BORROWED: Bitcoin Core's per-network BIP9 parameters — mainnet's period is 2,016 blocks, regtest's
/// 144): the same deployment, signalling from blue score ~92 (three minutes of blocks: MEASURED run 8, 2026-11-29 — signalling from 0 at a
/// 15-block period locked in and halted both nodes at H−1 = 89 before the second operator's wallet held one spendable reward to bond
/// with, so the rehearsal's bonds never finished and its watchdog read the planned halt as a stopped chain) with a THIRTY-SECOND period (user 2026-11-29: "1 hour per test is extreme";
/// MEASURED run 7: a two-minute period made the rehearsal mine 244 blocks, 707 s, to reach H — the same mechanism holds at any period,
/// as BIP9's regtest shows), so a two-node rig rehearses the whole handoff
/// (signal → lock-in → the bridge nodes stop at H = 3 periods → the Solstice release resumes from their state) inside one check, at
/// the production thresholds (90 % of blocks, 2/3 of bond). Read only where `MONEROUSD_NET` names the rig (`process_network_is_rig`);
/// `scratchpad/net/upgrade.py` is the check.
/// ⛔ DEPLOY-LITERAL (lane o1, 2026-11-30): literal blocks, the same in both releases (above; the bridge release's start 92 =
/// 180,000 / 1,953, where this release's own spacing made it 70 and its period 11 against the bridge's 15). And the period is LONGER
/// THAN THE FOLD'S LAG: the ledger counts a window when the canonical record fold reaches its close, and a producer halts on what the
/// ledger knows, so lock-in at the close of window k is seen only once the fold reaches (k+1)·period; H = (k+2)·period. MEASURED
/// (upgrade rehearsal, bridge main 7da8f07c, 2026-11-30 05:20): at a 15-block period both bridge nodes read LockedIn with H = 150 while
/// their tips stood at 153 (finalized 134). 40 blocks is more than twice `FINAL_DEPTH` (19), asserted in node.rs.
pub const SOLSTICE_1_0_RIG: Deployment =
    Deployment { name: SOLSTICE_1_0_NAME, bit: 0, start: 92, timeout: u64::MAX, emergency: false, period: 40 };

/// The table this release compiles: the network's own schedule for the one deployment (the rig's from blue score 0 with its short
/// period, the testnet's and mainnet's [`DEPLOYMENTS`]).
#[must_use]
pub fn deployments() -> Vec<Deployment> {
    if crate::params::process_network_is_rig() {
        return vec![SOLSTICE_1_0_RIG];
    }
    DEPLOYMENTS.to_vec()
}

/// ⭐ STAGED UPGRADES (lane eco, 2026-12-02; docs/UPGRADABILITY-DEEP-AUDIT-20261202.md; user that day: "we want to keep ever user having
/// the choice to upgrade their node. But the chain itself must be easily upgradeable"). BORROWED: Cosmos SDK Cosmovisor — the next
/// release is STAGED ahead of the height by its owner's choice (their Install), and at the height the running release hands over to it
/// with one restart, so no person replaces the program by hand and an upgraded network never halts. The pieces:
///   [`note_halt`]   — the fold, at the SH5b halt (an upgrade this release does not implement is in force), notes which and from where;
///   [`implements`]  — what `usdmd-node --implements <deployment>` answers, so a supervisor trusts a staged binary only for what it runs;
///   [`UPGRADE_EXIT_CODE`] — the exit the binary's shutdown watcher takes, after its clean save, when a staged release implements the
///                     halting deployment; `usdmd-node supervise` (the supervisor) then moves the staged binary into place and starts it
///                     on the SAME data folder, which migrates the halted state at boot (SH5c/SH5d). With nothing staged the node waits at
///                     the halt and says so, as before: not upgrading stays each owner's choice.
/// CACHE-ONLY: [`HALTED_FOR`] is this process's note of what the fold already decided from the chain's signalled ledger
/// ([`DeploymentLedger::halted_at`]); no door, fold or vote reads it to judge a block. SCALE: one value per process.
pub static HALTED_FOR: std::sync::Mutex<Option<(&'static str, u64)>> = std::sync::Mutex::new(None);
/// The exit a node takes to hand over to its staged release (distinct from 75, the auto-port exit).
pub const UPGRADE_EXIT_CODE: i32 = 76;

/// The fold reached `h`, where deployment `name` (which this release does not implement) is in force: noted once, first wins.
pub fn note_halt(name: &'static str, h: u64) {
    let mut g = HALTED_FOR.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        *g = Some((name, h));
    }
}

/// The deployment this node's fold stopped for, and from what height (`None` while no un-implemented upgrade is in force).
#[must_use]
pub fn halted_for() -> Option<(&'static str, u64)> {
    *HALTED_FOR.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether THIS release implements deployment `name`: it names it in its table and does not list it as [`NOT_IMPLEMENTED`].
#[must_use]
pub fn implements(name: &str) -> bool {
    deployments().iter().any(|d| d.name == name) && !not_implemented().contains(&name)
}

/// A deployment name that may name a folder: 1–64 of `[a-z0-9.-]`, never `.` or `..` (a staged path can never leave `upgrades/`).
#[must_use]
pub fn valid_deployment_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// Where a release the owner staged for deployment `name` waits: `<state dir>/upgrades/<name>/usdmd-node` (one per deployment;
/// a staged binary is a program, shared by the nodes of one home as the installed one is).
#[must_use]
pub fn staged_binary(state_dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    state_dir.join("upgrades").join(name).join("usdmd-node")
}

/// The node on `port` is handing over to (or booting) the release staged for a deployment: `<state dir>/upgrades/handover-<port>`,
/// holding `<name>` (written by the halted release just before it starts the staged one) or `<name> booting` (rewritten by the staged
/// release as the first thing it does, so a crash after it is told apart from a crash before it).
#[must_use]
pub fn handover_file(state_dir: &std::path::Path, port: u16) -> std::path::PathBuf {
    state_dir.join("upgrades").join(format!("handover-{port}"))
}

/// The newest deployment the node on `port` has CROSSED (its data folder is in that release's format): `<state dir>/upgrades/current-<port>`.
/// Written by the staged release once it has loaded (and so migrated) the halted state; read by every later boot. BORROWED: the
/// `current` link Cosmovisor keeps beside a node's home.
#[must_use]
pub fn current_file(state_dir: &std::path::Path, port: u16) -> std::path::PathBuf {
    state_dir.join("upgrades").join(format!("current-{port}"))
}

/// What a node does with its staged-upgrade files the moment `serve` starts, before it reads its data folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootStep {
    /// Run this release.
    RunSelf,
    /// Start the staged release for this deployment in place of this one (same process, same arguments).
    Forward(String),
    /// The staged release for this deployment was started and failed before it settled: set it aside, run this release (it waits
    /// at the halt and says so). One attempt per staging, never a loop.
    RefuseStaged(String),
    /// This data folder has crossed this deployment, this release does not implement it, and no staged release does: refuse to
    /// start (an old release never reads a data folder written by a newer one).
    RefuseStart(String),
}

/// THE BOOT RULE (pure; [`BootStep`]). `current` / `handover` are the contents of [`current_file`] / [`handover_file`];
/// `staged_ok(name)` = a staged binary exists for it; `implements(name)` = [`implements`] for this release.
///   1. a handover in flight: this release implements it → RunSelf (it is the staged one, booting); it was marked `booting` and this
///      release does not implement it → the staged release failed after it began → RefuseStaged; not yet marked `booting` (a crash
///      between the halt's save and the start) → Forward again.
///   2. a crossed deployment this release does not implement → Forward to its staged release, or RefuseStart when none is staged.
///   3. else RunSelf (a release installed in place that implements `current` runs itself: a normal update wins over a staged one).
#[must_use]
pub fn boot_step(current: Option<&str>, handover: Option<&str>, staged_ok: impl Fn(&str) -> bool, implements: impl Fn(&str) -> bool) -> BootStep {
    if let Some(h) = handover.map(str::trim).filter(|h| !h.is_empty()) {
        let (name, booting) = match h.split_once(' ') {
            Some((n, rest)) => (n, rest.trim() == "booting"),
            None => (h, false),
        };
        if valid_deployment_name(name) {
            if implements(name) {
                return BootStep::RunSelf;
            }
            if booting || !staged_ok(name) {
                return BootStep::RefuseStaged(name.to_string());
            }
            return BootStep::Forward(name.to_string());
        }
    }
    if let Some(c) = current.map(str::trim).filter(|c| valid_deployment_name(c)) {
        if !implements(c) {
            return if staged_ok(c) { BootStep::Forward(c.to_string()) } else { BootStep::RefuseStart(c.to_string()) };
        }
    }
    BootStep::RunSelf
}

/// A deployment's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DeployState {
    #[default]
    Defined,
    Started,
    LockedIn,
    /// Active from the start of this window index.
    Active(u64),
    Failed,
}

/// ⭐ THE LEDGER — the open window's counts and every deployment's state, keyed by deployment NAME (a release that drops a
/// buried deployment from its table keeps its state readable). Lives inside the peg ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentLedger {
    /// The open window's index (`blue_score / window`), and whether any block has been counted in it.
    pub window: u64,
    pub opened: bool,
    /// Folded blue blocks counted in the open window.
    pub blocks: u64,
    /// Per deployment: signalling blocks in the open window.
    pub signals: BTreeMap<String, u64>,
    /// Per deployment: the validators that signalled in the open window (bounded by the seat set).
    pub signalled_validators: BTreeMap<String, BTreeSet<[u8; 32]>>,
    /// Per deployment: its state.
    pub states: BTreeMap<String, DeployState>,
    /// Folded blocks in the open window signalling a bit this release does not know (Bitcoin Core's unknown-version-bits
    /// warning).
    #[serde(default)]
    pub unknown_blocks: u64,
    /// ⭐ Set once a whole window's blocks (≥ 90 %) signalled a bit this release does not know: a deployment this node cannot
    /// enforce may be locking in. The node keeps following the one DAG; the wallet says "Update needed to keep validating
    /// new rules" (spec §8). Never cleared by this release.
    #[serde(default)]
    pub update_needed: bool,
    /// ⭐ §BR-10 the emergency lane's own window: emergency deployments are counted here and nowhere else.
    #[serde(default)]
    pub fast: FastWindow,
    /// Test builds only: a stand-in fast-window length (blue blocks) on THIS ledger. Never serialized.
    #[cfg(test)]
    #[serde(skip)]
    pub test_fast_window: Option<u64>,
    /// Test builds only: a stand-in table on THIS ledger (so a pin's nodes see it and no concurrent test does). Never
    /// serialized.
    #[cfg(test)]
    #[serde(skip)]
    pub test_table: Option<Vec<Deployment>>,
}

/// ⭐ The emergency lane's open window: its index (`blue_score / fast window`), the folded blue blocks counted in it, and per
/// emergency deployment the signalling blocks and the validators that signalled (bounded by the seat set).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastWindow {
    pub window: u64,
    pub opened: bool,
    pub blocks: u64,
    pub signals: BTreeMap<String, u64>,
    pub signalled_validators: BTreeMap<String, BTreeSet<[u8; 32]>>,
}

/// Step every deployment of `table` at the close of window `window` (scores `[window·len, (window+1)·len)`) for the NEXT
/// window, whose first score is `next = (window+1)·len`: Defined → Started once `next ≥ start`; Started → LockedIn on both
/// thresholds, else → Failed once `next ≥ timeout`; LockedIn → Active from the next window (index `window + 1`). ONE rule for
/// both lanes (the normal window and the emergency window), so the two can never disagree on what a threshold means.
#[allow(clippy::too_many_arguments)]
fn step_states(
    states: &mut BTreeMap<String, DeployState>,
    table: &[Deployment],
    window: u64,
    window_len: u64,
    blocks: u64,
    signals: &BTreeMap<String, u64>,
    validators: &BTreeMap<String, BTreeSet<[u8; 32]>>,
    total_bond: u128,
    bond_of_signalled: &dyn Fn(&BTreeSet<[u8; 32]>) -> u128,
) {
    let next = window.saturating_add(1).saturating_mul(window_len.max(1));
    for d in table {
        let name = d.name.to_string();
        // a deployment never seen is Defined (BIP9's initial state)
        let now = match states.get(d.name) {
            Some(s) => *s,
            None => DeployState::Defined,
        };
        let state = match now {
            DeployState::Defined if next >= d.timeout => DeployState::Failed,
            DeployState::Defined if next >= d.start => DeployState::Started,
            DeployState::Started => {
                // no signalling block counted in the window is zero signalling blocks
                let sig = match signals.get(&name) {
                    Some(n) => *n,
                    None => 0,
                };
                let miners = blocks > 0 && u128::from(sig) * 10_000 >= u128::from(blocks) * u128::from(MINER_THRESHOLD_BPS);
                // no validator signalled in the window: no bond signalled
                let vbond = match validators.get(&name) {
                    Some(set) => bond_of_signalled(set),
                    None => 0,
                };
                let validators = total_bond > 0 && vbond.saturating_mul(3) >= total_bond.saturating_mul(2);
                if miners && validators {
                    DeployState::LockedIn
                } else if next >= d.timeout {
                    DeployState::Failed
                } else {
                    DeployState::Started
                }
            }
            DeployState::LockedIn => DeployState::Active(window.saturating_add(1)),
            s => s,
        };
        states.insert(name, state);
    }
}

impl DeploymentLedger {
    /// The table this ledger counts against: the release's ([`deployments`]), or a test build's stand-in.
    #[must_use]
    pub fn table(&self) -> Vec<Deployment> {
        #[cfg(test)]
        if let Some(t) = &self.test_table {
            return t.clone();
        }
        deployments()
    }
    /// Whether any deployment can move this ledger (the release has one, or a state is already recorded).
    #[must_use]
    pub fn live(&self) -> bool {
        !self.table().is_empty() || !self.states.is_empty() || self.opened || self.fast.opened
    }
    /// The fast window's length in chain ticks: [`FAST_WINDOW_TICKS`] as the caller passes it, or a test build's stand-in
    /// on this ledger.
    #[must_use]
    pub fn fast_len(&self, given: u64) -> u64 {
        #[cfg(test)]
        if let Some(w) = self.test_fast_window {
            return w.max(1);
        }
        given.max(1)
    }
    /// Whether a block of `version` moves this ledger: while any deployment is live, or whenever the block signals bits.
    #[must_use]
    pub fn moved_by(&self, version: u32) -> bool {
        self.live() || version & VERSION_TOP_MASK == VERSION_TOP_BITS
    }
    /// A deployment's state (Defined if never seen).
    #[must_use]
    pub fn state(&self, name: &str) -> DeployState {
        self.states.get(name).copied().unwrap_or_default()
    }
    /// Whether `name` is active.
    #[must_use]
    pub fn is_active(&self, name: &str) -> bool {
        matches!(self.state(name), DeployState::Active(_))
    }

    /// ⭐⭐ SH5 — is `name` in force at blue score `h`? Active from window `w` means in force from height `w × window_len` (the first
    /// height of that window): a block is judged by the rules of ITS height. One function of the folded, certified ledger.
    /// ⛔ LOCK-IN DECIDES THE HEIGHT (2026-11-29; BIP9's shape: a period's state is a function of the period before it, so a
    /// LOCKED_IN period is followed by ACTIVE with no further vote). A normal-lane deployment LockedIn at the close of window `k` is
    /// in force from `(k + 2) × window_len`, known the moment it locks in: `(self.window + 1) × window_len`, the open window being
    /// `k + 1` (`observe_block_at` closes `k` and steps `window` to `k + 1` in one breath). The ledger records `Active` only when the
    /// fold counts a block PAST window `k + 1`, which lags production by the fold's depth — and a release that halts exactly at H
    /// never produces that block, so `Active` would never record. MEASURED why (upgrade rehearsal run 5, 2026-11-29, rig period 61):
    /// both bridge nodes read `halted_at` true only once the fold reached 183, by which time they had produced to height 188 — five
    /// blocks past H under rules the Solstice release does not run. The emergency lane keeps its own window and is read as before.
    #[must_use]
    pub fn active_at(&self, name: &str, h: u64, window_len: u64) -> bool {
        self.activation_height(name, window_len).is_some_and(|a| h >= a)
    }

    /// The height `name` is (or will be) in force from, once the chain has decided it: `Active(w)` → `w × window_len`; a normal-lane
    /// `LockedIn` → `(window + 1) × window_len` (lock-in decides, above). `None` while nothing is decided. Served by `/get_rule_set`
    /// (`activation_height`), so an operator and a check read the one height the node halts or switches at, never a log line.
    #[must_use]
    pub fn activation_height(&self, name: &str, window_len: u64) -> Option<u64> {
        let len = window_len.max(1);
        match self.state(name) {
            DeployState::Active(w) => Some(w.saturating_mul(len)),
            DeployState::LockedIn if self.table().iter().any(|d| d.name == name && !d.emergency) => Some(self.window.saturating_add(1).saturating_mul(len)),
            _ => None,
        }
    }

    /// ⭐⭐ SH5b — the deployment this release does NOT implement that is in force at height `h`, if any: from there this node
    /// stops producing and folding (its rules no longer judge the chain) and says which upgrade it needs.
    #[must_use]
    pub fn halted_at(&self, h: u64, window_len: u64) -> Option<&'static str> {
        not_implemented().into_iter().find(|n| self.active_at(n, h, window_len))
    }
    /// The header version a producer lays at blue score `score`: the BIP9 top bits plus the bit of every deployment in this
    /// release's table that is Started (or LockedIn) — a release signals only for what it implements. With nothing to signal
    /// the version stays 1, byte-identical to every block before deployments existed.
    #[must_use]
    pub fn version_for(&self, score: u64) -> u32 {
        let bits = self
            .table()
            .iter()
            .filter(|d| d.bit <= MAX_BIT && score >= d.start && score < d.timeout)
            .filter(|d| matches!(self.state(d.name), DeployState::Started | DeployState::LockedIn))
            .fold(0u32, |acc, d| acc | (1u32 << d.bit));
        if bits == 0 { 1 } else { VERSION_TOP_BITS | bits }
    }
    /// A fixture's door into [`Self::observe_block_at`] whose blocks sit one chain tick apart (tick = score). Tests only.
    #[cfg(test)]
    pub fn observe_block(
        &mut self,
        score: u64,
        version: u32,
        window_len: u64,
        fast_window_len: u64,
        total_bond: u128,
        bond_of_signalled: &dyn Fn(&BTreeSet<[u8; 32]>) -> u128,
    ) -> bool {
        self.observe_block_at(score, score, version, window_len, fast_window_len, total_bond, bond_of_signalled)
    }

    /// ⭐ COUNT one folded blue block (canonical order) at blue score `score` and chain tick `tick` with header `version`,
    /// closing an open window first when the block is past it: the normal lane by `score` (BIP8: windows of blocks), the
    /// emergency lane by `tick` (an hour of chain time, A-F60). `bond_of_signalled(name)` and `total_bond` are read at a
    /// close (the validator set the fold holds then). Returns whether anything moved.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_block_at(
        &mut self,
        score: u64,
        tick: u64,
        version: u32,
        window_len: u64,
        fast_window_len: u64,
        total_bond: u128,
        bond_of_signalled: &dyn Fn(&BTreeSet<[u8; 32]>) -> u128,
    ) -> bool {
        let all = self.table();
        let signalling = version & VERSION_TOP_MASK == VERSION_TOP_BITS;
        if all.is_empty() && self.states.is_empty() && !self.opened && !self.fast.opened && !signalling {
            return false; // nothing to deploy and nothing signalled: the ledger never moves (the launch state)
        }
        let known = all.iter().filter(|d| d.bit <= MAX_BIT).fold(0u32, |a, d| a | (1u32 << d.bit));
        let fast: Vec<Deployment> = all.iter().filter(|d| d.emergency).copied().collect();
        let table: Vec<Deployment> = all.iter().filter(|d| !d.emergency).copied().collect();
        // ⭐ the emergency lane: its own window, its own counts, the same rule
        if !fast.is_empty() || self.fast.opened {
            let fl = self.fast_len(fast_window_len);
            let fw = tick / fl;
            if !self.fast.opened {
                self.fast.window = fw;
                self.fast.opened = true;
            }
            while fw > self.fast.window {
                step_states(
                    &mut self.states,
                    &fast,
                    self.fast.window,
                    fl,
                    self.fast.blocks,
                    &self.fast.signals,
                    &self.fast.signalled_validators,
                    total_bond,
                    bond_of_signalled,
                );
                self.fast.blocks = 0;
                self.fast.signals.clear();
                self.fast.signalled_validators.clear();
                self.fast.window += 1;
            }
            self.fast.blocks += 1;
            for d in &fast {
                if signalling && d.bit <= MAX_BIT && version & (1u32 << d.bit) != 0 && self.state(d.name) == DeployState::Started {
                    *self.fast.signals.entry(d.name.to_string()).or_insert(0) += 1;
                }
            }
        }
        let w = score / window_len.max(1);
        if !self.opened {
            self.window = w;
            self.opened = true;
        }
        // a gap of several windows closes each one in turn (an empty window counts no block and never locks in)
        while w > self.window {
            self.close_window(&table, window_len, total_bond, bond_of_signalled);
            self.window += 1;
        }
        self.blocks += 1;
        if signalling && version & !VERSION_TOP_MASK & !known != 0 {
            self.unknown_blocks += 1;
        }
        for d in &table {
            if signalling && d.bit <= MAX_BIT && version & (1u32 << d.bit) != 0 && self.state(d.name) == DeployState::Started {
                *self.signals.entry(d.name.to_string()).or_insert(0) += 1;
            }
        }
        true
    }
    /// A validator's signal for the open window (the fold applies a verified `DeploymentSignal`): counted only for a
    /// deployment in this release's table that is Started, and only once per validator per window.
    /// A signal carrying [`FAST_SIGNAL`] is for the emergency window and counts only for emergency deployments; one without it
    /// is for the normal window and counts only for normal ones — neither lane's signal ever moves the other's counts.
    pub fn observe_validator_signal(&mut self, vid: [u8; 32], bits: u32, window: u64) -> bool {
        let fast = bits & FAST_SIGNAL != 0;
        let (opened, open_window) = if fast { (self.fast.opened, self.fast.window) } else { (self.opened, self.window) };
        if !opened || window != open_window {
            return false;
        }
        let named: Vec<String> = self
            .table()
            .iter()
            .filter(|d| d.emergency == fast && d.bit <= MAX_BIT && bits & (1u32 << d.bit) != 0)
            .filter(|d| self.state(d.name) == DeployState::Started)
            .map(|d| d.name.to_string())
            .collect();
        let sets = if fast { &mut self.fast.signalled_validators } else { &mut self.signalled_validators };
        let mut moved = false;
        for n in named {
            moved |= sets.entry(n).or_default().insert(vid);
        }
        moved
    }
    /// Close the open window (scores `[window·len, (window+1)·len)`) and step every deployment for the NEXT window, whose
    /// first score is `next = (window+1)·len`: Defined → Started once `next ≥ start`; Started → LockedIn on both
    /// thresholds, else → Failed once `next ≥ timeout`; LockedIn → Active from the next window (index `window + 1`).
    fn close_window(
        &mut self,
        table: &[Deployment],
        window_len: u64,
        total_bond: u128,
        bond_of_signalled: &dyn Fn(&BTreeSet<[u8; 32]>) -> u128,
    ) {
        if self.blocks > 0 && u128::from(self.unknown_blocks) * 10_000 >= u128::from(self.blocks) * u128::from(MINER_THRESHOLD_BPS) {
            self.update_needed = true;
        }
        self.unknown_blocks = 0;
        step_states(
            &mut self.states,
            table,
            self.window,
            window_len,
            self.blocks,
            &self.signals,
            &self.signalled_validators,
            total_bond,
            bond_of_signalled,
        );
        self.blocks = 0;
        self.signals.clear();
        self.signalled_validators.clear();
    }
}

/// ⭐ THE RULE-SET ID — `H(network ‖ every active deployment's name, sorted)`: the same on every node of one rule set, and it
/// changes the instant a deployment activates. Carried by `/get_info` and the handshake (EIP-2124's fork id).
#[must_use]
pub fn rule_set_id(network: &str, ledger: &DeploymentLedger) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"MUSD/rule-set/v1");
    h.update(network.as_bytes());
    let mut active: Vec<&String> = ledger.states.iter().filter(|(_, s)| matches!(s, DeployState::Active(_))).map(|(n, _)| n).collect();
    active.sort();
    for n in active {
        h.update(&(n.len() as u32).to_le_bytes());
        h.update(n.as_bytes());
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d() -> Deployment {
        Deployment { name: "test-rule", bit: 3, start: 100, timeout: 1_000, emergency: false, period: 0 }
    }

    /// ⭐ THE STATE MACHINE, BICAMERAL: a deployment starts in the first window at or past its start; a window where 90 % of
    /// blocks AND 2/3 of bond signalled locks it in; it is active one window later; the rule-set id changes then and only
    /// then. TAMPERS: 89 % of blocks with all the bond, all the blocks with half the bond, and a release with nothing to
    /// signal (the version stays 1) each never lock in; a deployment past its timeout fails.
    #[test]
    fn a_deployment_activates_only_on_90_percent_of_blocks_and_two_thirds_of_bond_one_window_after_lock_in() {
        let w = 100u64;
        let v = [1u8; 32];
        let run = |miner_pct: u64, bond_signalled: u128| -> DeploymentLedger {
            let mut l = DeploymentLedger { test_table: Some(vec![d()]), ..DeploymentLedger::default() };
            let bond = |set: &BTreeSet<[u8; 32]>| if set.contains(&v) { bond_signalled } else { 0 };
            for score in 0..400u64 {
                let signal = (score % 100) < miner_pct;
                let version = if signal { VERSION_TOP_BITS | (1 << 3) } else { 1 };
                l.observe_block(score, version, w, 10, 300, &bond);
                l.observe_validator_signal(v, 1 << 3, l.window);
            }
            l
        };
        let id0 = rule_set_id("testnet", &DeploymentLedger::default());
        let ok = run(90, 200);
        assert_eq!(ok.state("test-rule"), DeployState::Active(3), "Started in window 1, locked in at its close, active from window 3");
        assert_ne!(rule_set_id("testnet", &ok), id0, "the rule-set id changes when the deployment activates");
        assert_ne!(run(89, 300).state("test-rule"), DeployState::Active(3), "⛔ 89 % of blocks activated it");
        assert!(!run(89, 300).is_active("test-rule"));
        assert!(!run(100, 150).is_active("test-rule"), "⛔ half the bond activated it");
        let mut late = DeploymentLedger { test_table: Some(vec![d()]), ..DeploymentLedger::default() };
        for score in 0..1_300u64 {
            late.observe_block(score, 1, w, 10, 300, &|_| 0);
        }
        assert_eq!(late.state("test-rule"), DeployState::Failed, "a deployment that never locks in fails at its timeout");
        assert_eq!(late.version_for(1_200), 1, "nothing to signal: the version stays 1");
        let early = DeploymentLedger { test_table: Some(vec![d()]), ..DeploymentLedger::default() };
        assert_eq!(early.version_for(50), 1, "before its start a release does not signal");
        // FIXTURE-DEFECT (lane o1, 2026-11-30): `DeploymentLedger::default()` stopped being "no deployments" when the
        // release's own table gained SOLSTICE_1_0 (SH5b), so this premise read a table with one deployment and the ledger
        // counted the block, as it must. MEASURED red on main 075a941f and on the upgrade branch. The claim is about a
        // release that knows NO deployment, so the fixture names an empty table. No assertion is changed.
        let no_table = || DeploymentLedger { test_table: Some(Vec::new()), ..DeploymentLedger::default() };
        let mut none = no_table();
        assert!(!none.observe_block(5, 1, w, 10, 300, &|_| 0), "with no deployments the ledger never moves (the launch state)");
        assert_eq!(none, no_table());
        // a release that knows no deployment still sees others' bits: a window of ≥ 90 % unknown signals sets update_needed
        let mut old = DeploymentLedger::default();
        for score in 0..300u64 {
            old.observe_block(score, VERSION_TOP_BITS | (1 << 9), w, 10, 300, &|_| 0);
        }
        assert!(old.update_needed, "⛔ a release blind to a deployment others signal never says an update is needed");
        let mut quiet = DeploymentLedger::default();
        for score in 0..300u64 {
            quiet.observe_block(score, if score % 10 == 0 { VERSION_TOP_BITS | (1 << 9) } else { 1 }, w, 10, 300, &|_| 0);
        }
        assert!(!quiet.update_needed, "10 % of blocks signalling an unknown bit is not a lock-in");
    }

    /// ⭐⭐ §BR-10 THE EMERGENCY LANE — an emergency deployment locks in after ONE fast window and is active the window after,
    /// while a normal deployment fed the very same blocks and signals still waits for its reward-epoch window. TAMPERS: 80 %
    /// of the fast window's blocks, or half the bond, never lock the emergency deployment in; a FAST signal never counts for a
    /// normal deployment and a normal signal never counts for an emergency one; a normal and a fast signal by one validator in
    /// windows with the same index take two different one-time ids, and a normal signal's id is the id it always had.
    #[test]
    fn an_emergency_deployment_activates_in_one_fast_window_and_a_normal_one_waits_for_its_epoch() {
        let normal = Deployment { name: "normal-rule", bit: 3, start: 0, timeout: 1_000_000, emergency: false, period: 0 };
        let urgent = Deployment { name: "urgent-fix", bit: 4, start: 0, timeout: 1_000_000, emergency: true, period: 0 };
        let v = [7u8; 32];
        let (slow_w, fast_w) = (1_000u64, 10u64);
        let run = |miner_pct: u64, bond_signalled: u128, blocks: u64| -> DeploymentLedger {
            let mut l = DeploymentLedger { test_table: Some(vec![normal, urgent]), ..DeploymentLedger::default() };
            let bond = |set: &BTreeSet<[u8; 32]>| if set.contains(&v) { bond_signalled } else { 0 };
            for score in 0..blocks {
                let signal = (score % 10) * 10 < miner_pct;
                let version = if signal { VERSION_TOP_BITS | (1 << 3) | (1 << 4) } else { 1 };
                l.observe_block(score, version, slow_w, fast_w, 300, &bond);
                l.observe_validator_signal(v, 1 << 3, l.window);
                l.observe_validator_signal(v, (1 << 4) | FAST_SIGNAL, l.fast.window);
            }
            l
        };
        let ok = run(90, 200, 40);
        assert_eq!(ok.state("urgent-fix"), DeployState::Active(3), "Started at fast window 0's close, locked in at 1's, active from 3");
        assert_eq!(ok.state("normal-rule"), DeployState::Defined, "the normal deployment is still inside its first reward-epoch window");
        assert!(!run(80, 300, 40).is_active("urgent-fix"), "⛔ 80 % of the fast window's blocks activated the emergency fix");
        assert!(!run(100, 150, 40).is_active("urgent-fix"), "⛔ half the bond activated the emergency fix");
        // the lanes never cross
        let mut l = DeploymentLedger { test_table: Some(vec![normal, urgent]), test_fast_window: Some(fast_w), ..DeploymentLedger::default() };
        for score in 0..=(slow_w + fast_w) {
            l.observe_block(score, 1, slow_w, fast_w, 300, &|_| 0);
        }
        assert_eq!((l.state("normal-rule"), l.state("urgent-fix")), (DeployState::Started, DeployState::Started), "CALIBRATION: both Started");
        assert!(!l.observe_validator_signal(v, (1 << 3) | FAST_SIGNAL, l.fast.window), "⛔ a FAST signal counted for a normal deployment");
        assert!(!l.observe_validator_signal(v, 1 << 4, l.window), "⛔ a normal signal counted for an emergency deployment");
        assert!(l.observe_validator_signal(v, (1 << 4) | FAST_SIGNAL, l.fast.window), "the fast signal counts for the emergency fix");
        assert!(l.observe_validator_signal(v, 1 << 3, l.window), "the normal signal counts for the normal deployment");
        let nf_normal = crate::deployment_signal_tx::signal_nf(&v, 1 << 3, 5);
        let nf_fast = crate::deployment_signal_tx::signal_nf(&v, (1 << 4) | FAST_SIGNAL, 5);
        assert_ne!(nf_normal, nf_fast, "⛔ a normal and a fast signal in windows with one index share a one-time id");
        assert_eq!(nf_normal, crate::deployment_signal_tx::signal_nf(&v, 1 << 9, 5), "a normal signal's id does not depend on its bits");
        assert!(FAST_WINDOW_TICKS * crate::dag::MESH_TARGET_SPACING_MS >= EMERGENCY_WINDOW_MS && (FAST_WINDOW_TICKS - 1) * crate::dag::MESH_TARGET_SPACING_MS < EMERGENCY_WINDOW_MS, "⛔ the emergency window is not the first whole tick count covering one hour of chain time");
    }
    /// ⭐⭐ SH5b PIN — THE BRIDGE RELEASE SIGNALS SOLSTICE 1.0 AND STOPS FROM ITS HEIGHT: with the deployment
    /// Started this release's header version carries bit 0; once Active from window 3 (window 100), halted_at names it at
    /// height 300 and above and nothing below.
    #[test]
    fn sh5b_the_bridge_release_signals_the_upgrade_and_stops_the_node_from_its_height() {
        let mut l = DeploymentLedger::default();
        l.states.insert(SOLSTICE_1_0_NAME.to_string(), DeployState::Started);
        assert_eq!(l.version_for(50), 1, "⛔ SH5b: a DORMANT handoff (start u64::MAX) signalled before its release exists");
        l.states.insert(SOLSTICE_1_0_NAME.to_string(), DeployState::Active(3));
        assert_eq!(l.halted_at(299, 100), None, "⛔ SH5b: the node stopped before the upgrade's height");
        assert_eq!(l.halted_at(300, 100), Some(SOLSTICE_1_0_NAME), "⛔ SH5b: the node did not stop at the upgrade's height");
        assert!(l.active_at(SOLSTICE_1_0_NAME, 450, 100) && !l.active_at(SOLSTICE_1_0_NAME, 250, 100), "⛔ SH5: in force by height, not by state alone");
    }

    /// ⭐⭐ DEPLOY-LITERAL PIN (A-F168, lane o1, 2026-11-30) — THIS RELEASE READS THE BRIDGE'S H. The schedule is the bridge release's
    /// literal blocks (live 1,843; rig start 92, period 40), never a conversion from this release's own spacing (2,552 ms here made
    /// them 1,410 and 70/11). A ledger migrated from the bridge at lock-in in window k names H = (k + 2) × period here exactly as the
    /// bridge does: the bridge's H for window 3 at the rig period is 200, and the live one for window 30 is 32 × 1,843.
    #[test]
    fn deploy_literal_this_release_reads_the_activation_height_the_bridge_halts_at() {
        assert_eq!((SOLSTICE_1_0_RIG.start, SOLSTICE_1_0_RIG.period, SOLSTICE_1_0.period), (92, 40, 1_843), "⛔ DEPLOY-LITERAL: the schedule both releases carry moved");
        let mut l = DeploymentLedger { test_table: Some(vec![SOLSTICE_1_0_RIG]), ..DeploymentLedger::default() };
        l.states.insert(SOLSTICE_1_0_NAME.to_string(), DeployState::LockedIn);
        l.window = 4; // the bridge closed window 3 with lock-in and stepped to window 4
        assert_eq!(l.activation_height(SOLSTICE_1_0_NAME, SOLSTICE_1_0_RIG.period), Some(200), "⛔ A-F168: not the bridge's H");
        let mut live = DeploymentLedger { test_table: Some(vec![SOLSTICE_1_0]), ..DeploymentLedger::default() };
        live.states.insert(SOLSTICE_1_0_NAME.to_string(), DeployState::LockedIn);
        live.window = 31;
        assert_eq!(live.activation_height(SOLSTICE_1_0_NAME, SOLSTICE_1_0.period), Some(32 * 1_843), "⛔ A-F168: not the bridge's live H");
    }

    /// ⭐ STAGED UPGRADES — THE BOOT RULE (lane eco, 2026-12-02; docs/UPGRADABILITY-DEEP-AUDIT-20261202.md). Every case a data folder
    /// can be in when `serve` starts, with the release that starts it: the halted release forwards to the staged one; the staged one
    /// runs itself; a staged release that failed after it began is set aside once (never a loop); a release installed in place that
    /// implements the crossed deployment runs itself; an old release never opens a data folder a newer one wrote.
    #[test]
    fn staged_upgrade_boot_rule_forwards_runs_and_refuses_each_case() {
        let staged = |n: &str| n == "next-1";
        let old = |_: &str| false; // the halted release implements no pending deployment
        let new = |n: &str| n == "next-1"; // the staged release implements it
        assert_eq!(boot_step(None, None, staged, old), BootStep::RunSelf, "a folder that crossed nothing runs the installed release");
        assert_eq!(boot_step(None, Some("next-1\n"), staged, old), BootStep::Forward("next-1".into()), "a crash between the save and the start forwards again");
        assert_eq!(boot_step(None, Some("next-1 booting\n"), staged, old), BootStep::RefuseStaged("next-1".into()), "⛔ a staged release that failed after it began is started again");
        assert_eq!(boot_step(None, Some("next-1 booting"), staged, new), BootStep::RunSelf, "⛔ the staged release refused itself");
        assert_eq!(boot_step(None, Some("next-1"), |_: &str| false, old), BootStep::RefuseStaged("next-1".into()), "a handover whose binary is gone forwards to nothing");
        assert_eq!(boot_step(Some("next-1"), None, staged, old), BootStep::Forward("next-1".into()), "⛔ a reboot after the crossing ran the old release on the new folder");
        assert_eq!(boot_step(Some("next-1"), None, staged, new), BootStep::RunSelf, "⛔ a release installed in place that implements the crossing was skipped");
        assert_eq!(boot_step(Some("next-1"), None, |_: &str| false, old), BootStep::RefuseStart("next-1".into()), "⛔ an old release opened a folder a newer one wrote");
        assert_eq!(boot_step(Some("../x"), Some("../../bin booting"), staged, old), BootStep::RunSelf, "⛔ a name that leaves upgrades/ was followed");
        let long = "a".repeat(65);
        for bad in ["", ".", "..", "../x", "a/b", "A", "x y", long.as_str()] {
            assert!(!valid_deployment_name(bad), "⛔ {bad:?} may name a folder");
        }
        for good in [SOLSTICE_1_0_NAME, "next-1", "a.b-2"] {
            assert!(valid_deployment_name(good), "{good:?} is a deployment name");
        }
        let dir = std::path::Path::new("/s");
        assert_eq!(staged_binary(dir, "next-1"), std::path::PathBuf::from("/s/upgrades/next-1/usdmd-node"));
        assert_eq!(handover_file(dir, 27780), std::path::PathBuf::from("/s/upgrades/handover-27780"));
        assert_eq!(current_file(dir, 27780), std::path::PathBuf::from("/s/upgrades/current-27780"));
    }

    /// ⭐ STAGED UPGRADES — the halt note is first-wins and `implements` reads this release's own table: the bridge release implements no
    /// row it lists as not implemented.
    #[test]
    fn staged_upgrade_this_release_states_what_it_implements() {
        for n in NOT_IMPLEMENTED {
            assert!(!implements(n), "⛔ {n} is listed as not implemented, yet `--implements` would say yes");
        }
        for d in DEPLOYMENTS {
            assert_eq!(implements(d.name), !NOT_IMPLEMENTED.contains(&d.name), "{} is in the table", d.name);
        }
        assert!(!implements("no-such-deployment"), "⛔ a name in no table is implemented");
    }

}
