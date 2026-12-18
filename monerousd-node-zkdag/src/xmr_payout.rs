// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! DB-121x — THE MONERO PAYOUT LANE: how a burn of USDm becomes XMR at the redeemer's address, signed by the bonded
//! custodians' own wallets and observed confirmed by each of them (EXTERNAL-CHAIN code, the Monero twin of
//! `btc_payout`).
//!
//! THE SHAPE. Monero's k-of-n multisig signs in SEQUENCE: one wallet builds the transaction (`transfer`, never
//! relayed), each further signer adds its signature from its own wallet (`sign_multisig`), and whoever holds k
//! signatures relays it (`submit_multisig`). Before any of that the wallets must have exchanged their view of the
//! reserve's outputs (`export_multisig_info` → `import_multisig_info`). This lane automates all of it over the
//! mesh — nothing is done by hand — with the bond-weighted tally's rules from the Bitcoin lane kept intact:
//!   • an obligation exists only because a block carried the burn (`Class::PegOut`) and this custodian opened its
//!     sealed leg; the destination never rides the mesh (DB-110);
//!   • F1: a burn is paid only from a finalized block; F4: one signature per burn per custodian; F5: the release is
//!     recorded when THIS node's own wallet sees the payout confirmed (Monero's 10-block lock), never on a
//!     signature count; F7: a signer refuses a fee above `FEE_CEIL_MULTIPLE` × its own daemon's estimate;
//!   • the proposer rotates by finalized chain time (`btc_payout::PROPOSER_SLOT_MS`) so no one node's silence holds
//!     a payout; the signing order is the sorted member list rotated to the proposer, so k signers never fork the
//!     set in two directions;
//!   • every signer checks, on ITS OWN wallet (`describe_transfer`), that the set pays exactly what ITS OWN book
//!     owes — the addresses and amounts — and nothing else.
//! No caps, no throttles, no pause: a burn is paid as soon as it is finalized and the wallets agree. One Monero
//! transaction pays at most `XMR_LEGS_MAX` burns (Monero's own output limit); every further burn STAYS OWED in the
//! book and the next payout pays it — nothing is ever dropped. The book is this custodian's own file beside its
//! validator key; every collection in it is a function of the burns the chain still says are owed (removed when
//! settled or no longer pending) and of the member count — never history.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::node::Node;
use crate::protocol::WireMsg;
use crate::xmr_custody::{set_id, threshold, CustodyLane};
use crate::xmr_rpc::{DaemonRpc, WalletRpc};

/// The lane's poll — the Bitcoin lane's own cadence.
/// PAST-CHATS-CHECKED: `btc_payout::PAYOUT_POLL_MS`.
pub const XMR_PAYOUT_POLL_MS: u64 = crate::btc_payout::PAYOUT_POLL_MS;
/// How many burns ONE Monero transaction pays: Monero allows 16 outputs per transaction and one is the change.
/// Burns beyond it stay owed and ride the next transaction — a transaction size, never a limit on what is paid.
/// PAST-CHATS-CHECKED: Monero protocol constant (BULLETPROOF_MAX_OUTPUTS = 16), minus the change output.
pub const XMR_LEGS_MAX: usize = 15;
/// A signer refuses a fee above this many times its own daemon's per-byte estimate over the set's byte length —
/// the Bitcoin lane's own ceiling. The multisig set is longer than the transaction it carries, so the bound is
/// generous for the default priority and still refuses Monero's higher priority multipliers.
/// PAST-CHATS-CHECKED: `btc_payout::FEE_CEIL_MULTIPLE`.
pub const XMR_FEE_CEIL_MULTIPLE: u64 = crate::btc_payout::FEE_CEIL_MULTIPLE;

/// One burn's Monero obligation, as THIS custodian opened it from the block that carried the burn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmrObligation {
    pub release_atomic: u64,
    pub redeem_to: String,
    pub burn_height: u64,
    /// §BR-1: the sealed pay-after, chain-time ms (see `btc_payout::Obligation::pay_after`).
    #[serde(default)]
    pub pay_after: u64,
    /// ⭐ A-F244: keyed by a deposit's release key (`peg::deposit_release_key`), not a burn: a refund while `release_atomic` > 0,
    /// then (paid, or a mint's from the start) a key this custodian confirms EMPTY by its own release (`deposit_keys_tick`).
    #[serde(default)]
    pub deposit: bool,
    /// ⭐ A-F244: this custodian's own Monero daemon height when the key's hold began (0 = not read yet); an empty key is
    /// confirmed once the daemon is `XMR_SPEND_LOCK_BLOCKS` past it, the hold a refund's payout takes to confirm.
    #[serde(default)]
    pub booked_xmr_height: u64,
}

/// ⭐ XMR-DEPOSIT-BOOK — what a round's proposer builds: a payment to its destinations (`transfer`, the fee out of the
/// payouts), or the deposit sweep into the vault's own reserve address (`sweep_all` of the outputs the decider releases).
#[derive(Clone, Copy, Debug)]
pub enum Build<'a> {
    Pay(&'a [(String, u64)]),
    /// ⛔ A-F366 — a cash-out round: its sets spend the outputs its id is pinned to ([`XmrPin`])
    Burns(&'a [(String, u64)]),
    Sweep(&'a str),
}

/// ⭐ XMR-DEPOSIT-BOOK — what `XmrPayoutLane::hold_unminted` found in one custody wallet after bringing its freezes to the
/// decider. PROCESS-LOCAL: re-read at every call, never kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// the minted (or reclaimed) deposits whose outputs the wallet holds past Monero's lock: the deposit sweep's work
    pub sweepable: BTreeSet<[u8; 32]>,
    /// the spend tags of the reserve's own unspent outputs (no payment id)
    pub reserve: Vec<String>,
    /// how many unspent outputs the wallet now holds frozen (unminted deposits)
    pub frozen: usize,
}

/// The custodian's Monero book: the burns it owes and the one payout it signed for each (F4). Both maps hold one
/// row per burn the chain still says is owed and shed it at settlement.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct XmrBook {
    pub obligations: BTreeMap<[u8; 32], XmrObligation>,
    pub locks: BTreeMap<[u8; 32], [u8; 32]>,
}

impl XmrBook {
    /// ⭐ A-F244 — a confirmed payout's deposit legs: each paid refund becomes an EMPTY key whose hold is already served (the
    /// payout confirmed `XMR_SPEND_LOCK_BLOCKS` deep) and loses its lock; the legs returned are the burns this payout's own
    /// release names. A deposit key never rides a payout's release: it leaves by its own (`deposit_keys_tick`).
    pub fn settle_deposit_legs(&mut self, legs: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
        let mut burns = Vec::with_capacity(legs.len());
        for nf in legs {
            match self.obligations.get_mut(&nf) {
                Some(ob) if ob.deposit => {
                    ob.release_atomic = 0;
                    ob.booked_xmr_height = 1; // served: the hold began at the payout, which is ten blocks deep
                    self.locks.remove(&nf);
                }
                _ => burns.push(nf),
            }
        }
        burns
    }

    /// ⭐ A-F244 — is an empty deposit key's release due? `None` = no such empty key; otherwise `(due, changed)`. The hold starts
    /// at the first daemon height read once the deposit's block is payout-final (`booked_xmr_height`, 0 = not read) and is
    /// served `XMR_SPEND_LOCK_BLOCKS` later; with no daemon answer nothing is confirmed early.
    pub fn deposit_key_due(&mut self, key: &[u8; 32], finalized: u64, daemon_height: Option<u64>) -> Option<(bool, bool)> {
        let ob = self.obligations.get_mut(key).filter(|ob| ob.deposit && ob.release_atomic == 0)?;
        if ob.burn_height > finalized {
            return Some((false, false));
        }
        let Some(h) = daemon_height else { return Some((false, false)) };
        let mut changed = false;
        if ob.booked_xmr_height == 0 {
            ob.booked_xmr_height = h;
            changed = true;
        }
        Some((h >= ob.booked_xmr_height.saturating_add(crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS), changed))
    }
}

/// A custodian's exported multisig state for the set, signed with its chain identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMsg {
    pub set_id: [u8; 32],
    pub from: [u8; 32],
    pub info: String,
    pub signer_pk: Vec<u8>,
    pub sig: Vec<u8>,
}

/// A payout in progress: the burns it pays (nullifiers only, at most `XMR_LEGS_MAX`), the multisig set as signed so
/// far, the signers in order (the proposer first, at most the member count), the tx hashes once complete, and
/// whether it was relayed. Signed by the LAST signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutMsg {
    pub set_id: [u8; 32],
    pub legs: Vec<[u8; 32]>,
    pub txset: String,
    pub signers: Vec<[u8; 32]>,
    pub txids: Vec<String>,
    pub submitted: bool,
    /// A custodian's notice that ITS OWN wallet saw this payout confirmed — the resolution a node without a
    /// wallet sheds its relay memory on (a custodian settles only on its own observation, F5, never on this).
    pub settled: bool,
    pub signer_pk: Vec<u8>,
    pub sig: Vec<u8>,
    /// ⛔ A-F367 — which of its proposer's builds of the round this set is (0 the first; a rebuild is one higher). A member holding
    /// an earlier build's set short of its signatures takes the later one from the proposer ([`supersedes`]).
    pub build: u32,
    /// ⛔ A-F367 — the spend tags of the outputs every set of a cash-out round of several custodians spends (none for any other
    /// round). Each member checks them in its own wallet and signs with every other output held back, so Monero refuses a set
    /// spending anything else (M5) and two sets of one round never both land.
    pub inputs: Vec<String>,
}

impl PayoutMsg {
    /// One payout's identity across its signing rounds: the set, the proposer and the burns it pays.
    pub fn id(&self) -> [u8; 32] {
        round_id(&self.set_id, self.signers.first(), &self.legs)
    }

    fn statement(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(128 + 32 * (self.legs.len() + self.signers.len()));
        m.extend_from_slice(b"USDMD-XMR-PAYOUT-v1");
        m.extend_from_slice(&self.set_id);
        m.extend_from_slice(&(self.legs.len() as u32).to_le_bytes());
        for l in &self.legs {
            m.extend_from_slice(l);
        }
        m.extend_from_slice(blake3::hash(self.txset.as_bytes()).as_bytes());
        m.extend_from_slice(&(self.signers.len() as u32).to_le_bytes());
        for s in &self.signers {
            m.extend_from_slice(s);
        }
        for t in &self.txids {
            m.extend_from_slice(t.as_bytes());
        }
        m.push(self.submitted as u8);
        m.push(self.settled as u8);
        // a later build and the outputs a set names are signed too; a first build naming none signs as every earlier version did
        if self.build > 0 || !self.inputs.is_empty() {
            m.extend_from_slice(b"BUILD");
            m.extend_from_slice(&self.build.to_le_bytes());
            m.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
            for i in &self.inputs {
                m.extend_from_slice(&(i.len() as u32).to_le_bytes());
                m.extend_from_slice(i.as_bytes());
            }
        }
        m
    }
}

/// THE ONE DECIDER of a round's id (`PayoutMsg::id`): the set, the proposer and the legs, never the transaction set — so every
/// set a proposer builds for the same legs is one round, and a member may sign any of them (F4 locks the id). ⛔ A-F366: they
/// all spend the round's pinned outputs ([`XmrPin`]), so at most one of them lands.
fn round_id(set_id: &[u8; 32], proposer: Option<&[u8; 32]>, legs: &[[u8; 32]]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(64 + 32 * legs.len());
    pre.extend_from_slice(b"USDMD-XMR-PAYOUT-ID-v1");
    pre.extend_from_slice(set_id);
    if let Some(p) = proposer {
        pre.extend_from_slice(p);
    }
    for l in legs {
        pre.extend_from_slice(l);
    }
    *blake3::hash(&pre).as_bytes()
}

/// ⛔ A-F367 — A ROUND'S BYTES ON THE WIRE, the one encoding: a set of a first build naming no outputs (a sweep, a rebalance move,
/// a one-custodian round) drops its two trailing zero fields, so it reads exactly as every earlier version wrote it.
fn round_bytes(m: &PayoutMsg) -> Option<Vec<u8>> {
    let mut b = postcard::to_allocvec(m).ok()?;
    if m.build == 0 && m.inputs.is_empty() {
        b.truncate(b.len().checked_sub(2)?);
    }
    Some(b)
}

/// ⛔ A-F367 — a round from its bytes: this version's shape, or an earlier version's (no build, no named outputs).
fn round_from(bytes: &[u8]) -> Option<PayoutMsg> {
    crate::chain_object::decode_exact::<PayoutMsg>(bytes).or_else(|| {
        let mut b = bytes.to_vec();
        b.extend_from_slice(&[0, 0]);
        crate::chain_object::decode_exact::<PayoutMsg>(&b)
    })
}

/// ⛔ A-F368 — a set that may land: relayed, or holding k signatures and the transaction hashes Monero names only once a set is
/// complete (a set listing a signer Monero never saw stays one signature short, names none, and is not complete).
fn complete(m: &PayoutMsg, k: usize) -> bool {
    m.submitted || (m.signers.len() >= k && !m.txids.is_empty())
}

/// ⛔ A-F367 — THE ONE DECIDER of which of two sets of one round a node holds. A later build replaces a set short of its
/// signatures when its proposer alone sends it (a co-signer never raises a build: a member admits a co-signed set only of the build
/// its proposer announced, `inputs_ok`), and replaces a complete one only when it names other outputs (admitted only once the held
/// set's outputs read spent by another transaction for Monero's final depth). Within one build: more signatures, then relayed.
fn supersedes(m: &PayoutMsg, held: &PayoutMsg, k: usize) -> bool {
    if m.build != held.build {
        return m.build > held.build && m.signers.len() == 1 && (!complete(held, k) || m.inputs != held.inputs);
    }
    (m.signers.len(), m.submitted) > (held.signers.len(), held.submitted)
}

fn sync_statement(set_id: &[u8; 32], info: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(48 + 32);
    m.extend_from_slice(b"USDMD-XMR-SYNC-v1");
    m.extend_from_slice(set_id);
    m.extend_from_slice(blake3::hash(info.as_bytes()).as_bytes());
    m
}

fn signed_by_member(node: &Node, from: &[u8; 32], pk: &[u8], sig: &[u8], statement: &[u8]) -> bool {
    crate::pqauth::pubkey_id(pk) == *from
        && node.custodian_ids_sorted().contains(from)
        && crate::pqauth::ml_dsa_verify(statement, pk, sig)
}

fn h32(display: &[u8; 32]) -> String {
    crate::btc_tx::hex(&display[..8])
}

struct Slot {
    msg: PayoutMsg,
    /// when this node first held this set, on the lane's own poll clock (`tick`'s, never the wall clock: ⛔ A-F371, the simulator's
    /// clock starts at 0): an own proposal standing short of its signatures is rebuilt, and a later place signs, from it
    born_ms: u64,
}

/// Polls an own proposal may wait short of its signatures before the proposer drops it and builds a fresh one. Monero's
/// multisig refuses a transaction set made with state the other members have since moved past ("This signature was made
/// with stale data: export fresh multisig data"); the members re-share their state every poll, so a rebuilt set signs.
/// One refused set used to strand the payout for good (MEASURED 2026-11-08, real nodes: one proposal, one stale-data
/// refusal, no Monero ever paid). F4 still holds: the other member signs at most one set per leg (its lock).
const XMR_PROPOSAL_REBUILD_POLLS: u64 = 12;

/// ⛔ A-F366 — how long a pinned round's inputs must read gone (spent by a transaction that is not the round's) before its
/// proposer pins fresh ones: Monero's spend lock, 10 blocks of two minutes, so the spend that killed the round is final.
const XMR_PIN_GONE_MS: u64 = crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS * 120_000;

/// ⛔ A-F370 — how long each later place in the signing order waits on the places before it (`signing_rank`)
const XMR_SKIP_MS: u64 = 2 * XMR_PAYOUT_POLL_MS;

/// ⛔ A-F367 — the most outputs one cash-out round names (a Monero transaction's size bounds its inputs)
const XMR_INPUTS_MAX: usize = 64;

/// ⛔ A-F366 — ONE CASH-OUT ROUND THIS PROPOSER BUILT, kept beside the book until the round's last lock leaves: the round as
/// built, what it pays, and the outputs every set of the round spends. A round's id names its set, proposer and legs, never its
/// transaction set ([`round_id`]), so a member signs any set of one id — the proposer's rebuild of a stale set, or the same round
/// again after a restart. A Monero set never expires and the member that completes one submits it at once, so two sets of one
/// round that spent different outputs could both land (the proposer's rebuild after the completing member's broadcast was lost,
/// signed again by a member that restarted): every set of one round spends exactly these outputs, so at most one lands.
/// ⛔ A-F367: every custodian keeps one for each cash-out round it admits (its proposer's announcement of the build, the outputs
/// it names as this wallet reads them, what it pays), so it checks a later build against the round's outputs after a restart too.
/// O1-INFINITY-REVIEWED: one entry per round in flight in this custody set, each left with its round's last lock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmrPin {
    /// the proposer's announcement of the round's current build (its own signature alone)
    pub msg: PayoutMsg,
    pub dests: Vec<(String, u64)>,
    /// (spend tag, amount) of each output the round's sets spend; none for a one-custodian round (relayed at once, never rebuilt)
    pub inputs: Vec<(String, u64)>,
    /// when this node first read the inputs gone ([`PinNow::Gone`]); cleared when they no longer read so
    pub gone_since_ms: Option<u64>,
    /// ⛔ A-F369 — a complete set of the round this node holds (`complete`): kept, so a restart relays it again and settles it on
    /// its transaction hashes, whichever member relayed it
    pub done: Option<PayoutMsg>,
}

/// ⛔ A-F366 — what a pinned round's inputs read in this node's own wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinNow {
    /// every input is held, unspent and not frozen: a set may be built from them again
    Intact,
    /// an input is spent by a transaction that cannot be the round's: one of the round's sets spends every input in one
    /// transaction and leaves the change (inputs less what it pays) to this wallet, so an input is spent while another is not,
    /// or the change is nowhere in this wallet
    Gone,
    /// neither: the round may have landed, or an input is held back here — nothing is built
    Wait,
}

/// ⛔ A-F374 — how far back a payout lane looks among its wallet's own sends for a round's transaction that neither its set's ids
/// nor its change name (a round with no change whose last signer named another transaction): a day of Monero blocks.
const XMR_SENT_LOOKBACK_BLOCKS: u64 = 720;

/// The lane: the book, the payouts in flight (one slot per payout, shed at settlement), what this node last
/// imported from each member (one digest per member), and the poll clock.
pub struct XmrPayoutLane {
    book: XmrBook,
    book_path: PathBuf,
    slots: BTreeMap<[u8; 32], Slot>,
    imported: BTreeMap<[u8; 32], [u8; 32]>,
    last_poll_ms: u64,
    /// this wallet's last exported multisig state and the (balance, unlocked) it was exported at: re-shared as is every
    /// poll, exported afresh only when the wallet's outputs moved (see `tick`)
    exported: Option<(String, (u64, u64))>,
    /// spec §3g.1: the rebalance parts (by leg id) this custodian's own wallet showed arrived for its vault at its last
    /// poll (`check_rebalance_arrival`). PROCESS-LOCAL by design: re-read every poll. At most one (the carve door).
    rebalance_seen: BTreeSet<[u8; 32]>,
    /// spec §3g.1: the rebalance moves this custodian's own wallet received, by transaction: `(fee, the receiving set)`.
    /// A Monero payout's fee comes out of what it pays, so the part arrives less the fee and the receiving vault's ledger
    /// (which the take moves by the whole part) owes that fee to `Class::ReserveCost` — judged from these records and this
    /// wallet (`judge_rebalance_cost`), each written only while the slot that names the payment id stood on the chain.
    /// Kept in this lane's own file: a fee that left custody must reach the ledger whatever restarts in between (A-F21).
    /// O1-INFINITY-REVIEWED: an entry leaves once the chain books it; at most `crate::btc_payout::COSTS_PENDING_MAX`.
    rebalance_costs: BTreeMap<String, (u64, [u8; 32])>,
    rebalance_costs_path: PathBuf,
    /// ⛔ A-F366: the cash-out rounds this proposer built, by round id ([`XmrPin`]), in their own file beside the book (the
    /// book's encoding is unchanged); at start each comes back as an own slot, so a restart neither forgets a round nor builds it
    /// again from other outputs
    pins: BTreeMap<[u8; 32], XmrPin>,
    pins_path: PathBuf,
}

fn rebalance_costs_path() -> PathBuf {
    crate::persist::state_dir().join(format!("xmr-rebalance-{}.bin", crate::persist::lane_file_tag()))
}

fn pins_path() -> PathBuf {
    crate::persist::state_dir().join(format!("xmr-pins-{}.bin", crate::persist::lane_file_tag()))
}

/// A round's message as the pin file of the earlier version holds it (no build, no named outputs), field for field.
type MsgWas = ([u8; 32], Vec<[u8; 32]>, String, Vec<[u8; 32]>, Vec<String>, bool, bool, Vec<u8>, Vec<u8>);
/// A pin as the earlier version wrote it (no kept complete set).
type PinWas = (MsgWas, Vec<(String, u64)>, Vec<(String, u64)>, Option<u64>);

/// ⛔ A-F367 — the pin file in this version's shape, or in the earlier version's (read as a first build naming no outputs, with no
/// complete set kept; the next save writes this version's shape): an upgrade keeps every round in flight and its pinned outputs.
fn pins_from(bytes: &[u8]) -> Option<BTreeMap<[u8; 32], XmrPin>> {
    crate::chain_object::decode_exact(bytes).or_else(|| {
        let was: BTreeMap<[u8; 32], PinWas> = crate::chain_object::decode_exact(bytes)?;
        // O1-INFINITY-REVIEWED: one entry per round in flight, read once at start
        let pins = was.into_iter().map(|(id, ((set_id, legs, txset, signers, txids, submitted, settled, signer_pk, sig), dests, inputs, gone_since_ms))| {
            let msg = PayoutMsg { set_id, legs, txset, signers, txids, submitted, settled, signer_pk, sig, build: 0, inputs: Vec::new() };
            (id, XmrPin { msg, dests, inputs, gone_since_ms, done: None })
        });
        Some(pins.collect())
    })
}

/// The tag that tells a Monero rebalance move's cost evidence from a sweep's and a Bitcoin move's.
const XMR_REBALANCE_EVIDENCE_TAG: &[u8; 4] = b"XMRB";

/// The evidence a Monero rebalance move's cost signature carries: the receiving set, the move's transaction and its fee.
/// What makes it true is in each judge's own record and wallet (`XmrPayoutLane::judge_rebalance_cost`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmrRebalanceCost {
    pub set_id: [u8; 32],
    pub txid: String,
    pub fee: u64,
}

impl XmrRebalanceCost {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = XMR_REBALANCE_EVIDENCE_TAG.to_vec();
        out.extend_from_slice(&postcard::to_allocvec(self).unwrap_or_default());
        out
    }
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let e: Self = crate::chain_object::decode_exact(bytes.strip_prefix(XMR_REBALANCE_EVIDENCE_TAG)?)?;
        (e.txid.len() == 64 && e.fee > 0).then_some(e)
    }
}

fn book_path() -> PathBuf {
    // DB-341: a per-node file lives in the node's state directory under the port this process SERVES — an isolated
    // node (MONEROUSD_STATE_DIR) never reads or writes the operator's live book.
    crate::persist::state_dir().join(format!("xmr-book-{}.bin", crate::persist::lane_file_tag()))
}

impl XmrPayoutLane {
    pub fn new() -> Self {
        let book_path = book_path();
        // Through the custody keystore: sealed at rest under the operator passphrase when one is configured.
        // O1-INFINITY-REVIEWED: this custodian's own book, one file whose size is set by the obligations still open
        // (settled ones leave it); the read existed before and only the at-rest form changes.
        let book = match crate::keystore::read_key_file(&book_path) {
            Ok(bytes) => match crate::chain_object::decode_exact::<XmrBook>(&bytes) {
                Some(b) => b,
                None => {
                    eprintln!("[xmr-payout] ⛔ the Monero book on disk does not decode — starting from an empty book; obligations re-appear as this node re-applies its blocks");
                    XmrBook::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => XmrBook::default(),
            Err(e) => {
                eprintln!("[xmr-payout] ⛔ the Monero book on disk does not open ({e}) — starting from an empty book; obligations re-appear as this node re-applies its blocks");
                XmrBook::default()
            }
        };
        // spec §3g.1: this lane's own record of the rebalance moves it received (a separate file: the book's encoding is unchanged)
        let rebalance_costs_path = rebalance_costs_path();
        let rebalance_costs = crate::keystore::read_key_file(&rebalance_costs_path).ok().and_then(|b| crate::chain_object::decode_exact(&b)).unwrap_or_default();
        // ⛔ A-F366 + A-F369: the rounds this node kept come back in flight, each as it was last kept (a complete set with its
        // transactions, so it is relayed and settles; an own build goes stale and is built again from its own outputs)
        let pins_path = pins_path();
        let pins: BTreeMap<[u8; 32], XmrPin> = crate::keystore::read_key_file(&pins_path).ok().and_then(|b| pins_from(&b)).unwrap_or_default();
        let slots = pins.iter().map(|(id, p)| (*id, Slot { msg: p.done.clone().unwrap_or_else(|| p.msg.clone()), born_ms: 0 })).collect();
        XmrPayoutLane {
            book,
            book_path,
            slots,
            imported: BTreeMap::new(),
            last_poll_ms: 0,
            exported: None,
            rebalance_seen: BTreeSet::new(),
            rebalance_costs,
            rebalance_costs_path,
            pins,
            pins_path,
        }
    }

    fn save_rebalance_costs(&self) {
        match postcard::to_allocvec(&self.rebalance_costs) {
            Ok(bytes) => {
                if let Err(e) = crate::keystore::write_key_file(&self.rebalance_costs_path, &bytes) {
                    eprintln!("[xmr-payout] ⛔ the rebalance cost record was not written: {e}");
                }
            }
            Err(e) => eprintln!("[xmr-payout] ⛔ the rebalance cost record did not encode: {e}"),
        }
    }

    fn save_pins(&self) {
        match postcard::to_allocvec(&self.pins) {
            Ok(bytes) => {
                if let Err(e) = crate::keystore::write_key_file(&self.pins_path, &bytes) {
                    eprintln!("[xmr-payout] ⛔ the pinned rounds were not written: {e}");
                }
            }
            Err(e) => eprintln!("[xmr-payout] ⛔ the pinned rounds did not encode: {e}"),
        }
    }

    /// ⛔ A-F366 — THE OUTPUTS A NEW CASH-OUT ROUND SPENDS: unspent, unlocked and not frozen in this wallet, and no other pinned
    /// round's (`taken`); the largest first, until they cover `need`. No proper part of them covers it (all but the last fall
    /// short, and dropping any one drops at least the last's amount), so every set built from them alone spends them all
    /// (`subtract_fee_from_outputs`: the inputs cover the payments' sum, the fee comes out of the payments). None when they cannot
    /// cover it, or when an unspent output this wallet does not hold frozen has no spend tag yet (it could not be held back).
    /// O1-INFINITY-REVIEWED: one pass over this wallet's outputs, the read `hold_unminted` already makes each poll.
    fn pick_inputs(held: &[crate::xmr_rpc::HeldOutput], need: u64, taken: &BTreeSet<String>) -> Option<Vec<(String, u64)>> {
        let mut free: Vec<(String, u64)> = Vec::new();
        for o in held.iter().filter(|o| !o.spent && !o.frozen) {
            let id = o.out_id.clone()?;
            if o.unlocked && !taken.contains(&id) {
                free.push((id, o.amount));
            }
        }
        free.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut sum: u128 = 0;
        let mut chosen: Vec<(String, u64)> = Vec::new();
        for o in free {
            if sum >= u128::from(need) {
                break;
            }
            sum += u128::from(o.1);
            chosen.push(o);
        }
        if need == 0 || sum < u128::from(need) || chosen.len() > XMR_INPUTS_MAX {
            return None;
        }
        Some(chosen)
    }

    /// ⛔ A-F366 + A-F367 + A-F369 — THE ONE RECORD of a round this node keeps beside the book: its proposer's announcement of a
    /// build replaces the record's (other outputs: a fresh record), and a complete set of it is kept as `done`.
    fn keep_round(&mut self, id: [u8; 32], m: &PayoutMsg, k: usize, dests: &[(String, u64)], inputs: &[(String, u64)]) {
        let fresh = XmrPin { msg: m.clone(), dests: dests.to_vec(), inputs: inputs.to_vec(), gone_since_ms: None, done: None };
        let mut pin = self.pins.get(&id).cloned().unwrap_or_else(|| fresh.clone());
        if m.signers.len() == 1 {
            if pin.inputs == inputs {
                pin.msg = m.clone();
                pin.dests = dests.to_vec();
            } else {
                pin = fresh;
            }
        }
        if complete(m, k) {
            pin.done = Some(m.clone());
        }
        if self.pins.get(&id) != Some(&pin) {
            self.pins.insert(id, pin);
            self.save_pins();
        }
    }

    /// ⛔ A-F367 — read a recorded round's outputs in this wallet ([`PinNow`]) and keep when they first read gone; None for a round
    /// that names none.
    fn watch_pin(&mut self, id: &[u8; 32], held: &[crate::xmr_rpc::HeldOutput], now_ms: u64) -> Option<PinNow> {
        let p = self.pins.get_mut(id).filter(|p| !p.inputs.is_empty())?;
        let now = Self::pin_now(p, held);
        let changed = match now {
            PinNow::Gone if p.gone_since_ms.is_none() => {
                p.gone_since_ms = Some(now_ms);
                true
            }
            PinNow::Gone => false,
            _ => p.gone_since_ms.take().is_some(),
        };
        if changed {
            self.save_pins();
        }
        Some(now)
    }

    /// ⛔ A-F367 — a recorded round's outputs have read spent by another transaction for Monero's final depth: no set of it lands.
    fn pin_dead(pin: &XmrPin, now_ms: u64) -> bool {
        pin.gone_since_ms.is_some_and(|s| now_ms.saturating_sub(s) >= XMR_PIN_GONE_MS)
    }

    /// ⛔ A-F373 / A-F374 — WHERE TO LOOK FOR A ROUND'S OWN TRANSACTION, once every output the round recorded here reads spent in
    /// this wallet (`None` while one reads unspent, or the round records none): the ids its set names (its last signer's word),
    /// and the transactions that brought this wallet an output of exactly the round's change (the outputs less what it owes: the
    /// fee comes out of the payments). Only places to look: [`Self::spent_final`] decides each on the daemon's own reading, so an
    /// earlier payout's id, or an earlier output of the same amount, settles nothing.
    /// O1-INFINITY-REVIEWED: one pass over this wallet's outputs per input of the round (at most `XMR_INPUTS_MAX`).
    fn look_at(pin: &XmrPin, held: &[crate::xmr_rpc::HeldOutput], named_txids: &[String]) -> Option<BTreeSet<String>> {
        let named = |o: &crate::xmr_rpc::HeldOutput| pin.inputs.iter().any(|(k, _)| o.out_id.as_deref() == Some(k.as_str()));
        let spent = !pin.inputs.is_empty() && pin.inputs.iter().all(|(k, _)| held.iter().any(|o| o.spent && o.out_id.as_deref() == Some(k.as_str())));
        if !spent {
            return None;
        }
        let inputs: u128 = pin.inputs.iter().map(|(_, v)| u128::from(*v)).sum();
        let owed: u128 = pin.dests.iter().map(|(_, v)| u128::from(*v)).sum();
        let change = inputs.saturating_sub(owed);
        let mut look: BTreeSet<String> = named_txids.iter().cloned().collect();
        if change > 0 {
            look.extend(held.iter().filter(|o| u128::from(o.amount) == change && !named(o)).map(|o| o.tx_hash.clone()));
        }
        Some(look)
    }

    /// ⛔ A-F374 — THE ONE DECIDER OF WHETHER A ROUND THAT NAMES ITS OUTPUTS IS PAID FOR GOOD: one of `look` is a transaction
    /// (a) this node's own Monero daemon holds in a block [`crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS`] deep, (b) whose inputs are
    /// exactly the outputs the round names, and (c) that took from this wallet exactly what the round owes, as this wallet
    /// records it (`amount + fee`, its inputs less its own outputs: the fee comes out of the payments). An output's spend tag is in
    /// one transaction ever, so (b) passes no earlier payout and no id a set names falsely; (c) passes no other set that spent the
    /// round's outputs (a sweep to the vault takes only its fee; another move pays its own sum); (a) passes nothing waiting in the
    /// pool or under the depth, so a release never runs ahead of the round's own transaction, which the pool may still drop (the
    /// member that relayed it reads its outputs spent at once). A member whose wallet does not yet hold the outputs' whole spend
    /// tags reads no transaction as sent, and waits.
    /// O1-INFINITY-REVIEWED: two reads per transaction looked at (a payout's few, or at most a day of this wallet's sends).
    fn spent_final(pin: &XmrPin, daemon: &DaemonRpc, rpc: &WalletRpc, look: &BTreeSet<String>) -> bool {
        let Ok(tip) = daemon.height() else { return false };
        let named: BTreeSet<&str> = pin.inputs.iter().map(|(k, _)| k.as_str()).collect();
        let owed: u128 = pin.dests.iter().map(|(_, v)| u128::from(*v)).sum();
        look.iter().any(|t| {
            let spends = matches!(daemon.tx_spend_tags(t), Ok(Some((tags, Some(at)))) if tip.saturating_sub(at) >= crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS
                && tags.iter().map(String::as_str).collect::<BTreeSet<&str>>() == named);
            spends && matches!(rpc.sent_amount(t), Ok(Some((amount, fee))) if u128::from(amount) + u128::from(fee) == owed)
        })
    }

    /// ⛔ A-F374 — a round that names its outputs, read for its release: every output reads spent in this wallet, and its own
    /// transaction is final on the daemon ([`Self::spent_final`]) among the places [`Self::look_at`] names, or else among this
    /// wallet's sends of the last [`XMR_SENT_LOOKBACK_BLOCKS`] (a round with no change whose last signer named another
    /// transaction). SAFE-FALLBACK: with no daemon to read, nothing is released — the round waits, its locks held.
    fn round_paid(pin: &XmrPin, held: &[crate::xmr_rpc::HeldOutput], named_txids: &[String], rpc: &WalletRpc, daemon: &mut Option<Option<DaemonRpc>>) -> bool {
        let Some(look) = Self::look_at(pin, held, named_txids) else { return false };
        let Some(d) = daemon.get_or_insert_with(DaemonRpc::from_env).as_ref() else { return false };
        if Self::spent_final(pin, d, rpc, &look) {
            return true;
        }
        let since = d.height().map_or(0, |t| t.saturating_sub(XMR_SENT_LOOKBACK_BLOCKS));
        rpc.sent_since(since).is_ok_and(|sent| Self::spent_final(pin, d, rpc, &sent.into_iter().filter(|t| !look.contains(t)).collect()))
    }

    /// Every transaction `txids` names reads Monero-final in this wallet ([`crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS`] deep).
    /// O1-INFINITY-REVIEWED: over one payout's few transactions.
    fn all_final(rpc: &WalletRpc, txids: &[String]) -> bool {
        txids.iter().all(|txid| match rpc.tx_confirmations(txid) {
            Ok(Some(c)) => c >= crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS,
            Ok(None) => false,
            Err(e) => {
                eprintln!("[xmr-payout] this node's wallet did not answer for payout {txid}: {e}");
                false
            }
        })
    }

    /// ⛔ A-F366 — what a pinned round's inputs read in this wallet ([`PinNow`]).
    /// O1-INFINITY-REVIEWED: one pass over this wallet's outputs and the round's few inputs.
    fn pin_now(pin: &XmrPin, held: &[crate::xmr_rpc::HeldOutput]) -> PinNow {
        let by_id: BTreeMap<&str, &crate::xmr_rpc::HeldOutput> = held.iter().filter_map(|o| o.out_id.as_deref().map(|k| (k, o))).collect();
        let mine: Vec<Option<&&crate::xmr_rpc::HeldOutput>> = pin.inputs.iter().map(|(k, _)| by_id.get(k.as_str())).collect();
        if mine.iter().all(|o| o.is_some_and(|o| !o.spent && !o.frozen)) {
            return PinNow::Intact;
        }
        let spent = mine.iter().any(|o| o.is_some_and(|o| o.spent));
        let unspent = mine.iter().any(|o| o.is_some_and(|o| !o.spent));
        let inputs: u128 = pin.inputs.iter().map(|(_, v)| u128::from(*v)).sum();
        let paid: u128 = pin.dests.iter().map(|(_, v)| u128::from(*v)).sum();
        let change = inputs.saturating_sub(paid);
        let change_held = held.iter().any(|o| u128::from(o.amount) == change && !pin.inputs.iter().any(|(k, _)| o.out_id.as_deref() == Some(k.as_str())));
        if spent && (unspent || (change > 0 && !change_held)) {
            PinNow::Gone
        } else {
            PinNow::Wait
        }
    }

    /// ⛔ A-F366 — the inputs round `id` spends now, and the outputs to hold back while its set is built: the round's pinned ones
    /// while they stand; fresh ones for a round not pinned yet, or for one whose pinned inputs read gone for [`XMR_PIN_GONE_MS`]
    /// (no set of it can ever land); else nothing is built.
    fn round_inputs(&mut self, rpc: &WalletRpc, id: [u8; 32], need: u64, now_ms: u64) -> Result<(Vec<(String, u64)>, Vec<crate::xmr_rpc::HeldOutput>), String> {
        let held = rpc.held_outputs()?;
        let dead = |s: &Self| s.pins.get(&id).is_some_and(|p| Self::pin_dead(p, now_ms));
        let inputs = match self.watch_pin(&id, &held, now_ms) {
            Some(PinNow::Intact) => self.pins.get(&id).map(|p| p.inputs.clone()).unwrap_or_default(),
            Some(PinNow::Gone) if !dead(self) => return Err("the round's pinned outputs read spent by another transaction; waiting until that spend is final".into()),
            Some(PinNow::Wait) => return Err("the round's pinned outputs are not all spendable here, and not shown spent by another transaction".into()),
            _ => {
                // O1-INFINITY-REVIEWED: over the rounds in flight in this custody set (each recorded round's outputs are kept off)
                let taken: BTreeSet<String> = self.pins.iter().filter(|(k, _)| **k != id).flat_map(|(_, p)| p.inputs.iter().map(|(o, _)| o.clone())).collect();
                Self::pick_inputs(&held, need, &taken).ok_or("no set of this wallet's spendable outputs covers the round with every output's spend tag known")?
            }
        };
        Ok((inputs, held))
    }

    /// ⛔ A-F366 + A-F367 — hold back every output of this wallet but `keep` for one build or one signature: Monero then neither
    /// chooses nor signs for any of them (M5). The outputs held, to release after; Err, with nothing left held, when one could not
    /// be (no spend tag yet, or the wallet refused).
    fn hold_back(rpc: &WalletRpc, held: &[crate::xmr_rpc::HeldOutput], keep: &[String]) -> Result<Vec<String>, String> {
        let mut back = Vec::new();
        // O1-INFINITY-REVIEWED: one pass over this wallet's outputs
        for o in held.iter().filter(|o| !o.spent && !o.frozen) {
            let tag = match &o.out_id {
                Some(t) if keep.contains(t) => continue,
                Some(t) => rpc.set_frozen(t, true).map(|_| t.clone()),
                None => Err("an output has no spend tag yet".to_string()),
            };
            match tag {
                Ok(t) => back.push(t),
                Err(e) => {
                    Self::let_go(rpc, &back);
                    return Err(format!("an output could not be held back: {e}"));
                }
            }
        }
        Ok(back)
    }

    fn let_go(rpc: &WalletRpc, back: &[String]) {
        for t in back {
            if let Err(e) = rpc.set_frozen(t, false) {
                eprintln!("[xmr-payout] an output held back was not released: {e} — the next poll releases it");
            }
        }
    }

    /// ⛔ A-F367 — THE OUTPUTS A CASH-OUT ROUND OF SEVERAL CUSTODIANS NAMES, as this member's own wallet reads them: (spend tag,
    /// amount) of each, when they are distinct, held here unspent, cover what the round pays (`owed`) and no proper part of them
    /// does, so every set spending only them spends them all and at most one lands. When this node records the round they are
    /// its outputs, other ones only once those read spent by another transaction for Monero's final depth. ⛔ A-F373: no other
    /// round recorded here names any of them, so only this round's sets spend this round's outputs (what `spent_final` reads). A
    /// co-signed set is admitted only of the build its proposer announced here, naming the same outputs, so no co-signer moves a
    /// round's build.
    fn inputs_ok(&self, m: &PayoutMsg, owed: u128, held: &[crate::xmr_rpc::HeldOutput], now_ms: u64) -> Result<Vec<(String, u64)>, &'static str> {
        let record = self.pins.get(&m.id());
        if m.signers.len() > 1 {
            return match record {
                Some(p) if p.msg.signers.len() == 1 && p.msg.build == m.build && p.msg.inputs == m.inputs => Ok(p.inputs.clone()),
                _ => Err("its proposer's announcement of this build has not reached this node"),
            };
        }
        if m.inputs.is_empty() || m.inputs.len() > XMR_INPUTS_MAX {
            return Err("it names no outputs, or more than one round may");
        }
        let mut amounts: Vec<(String, u64)> = Vec::with_capacity(m.inputs.len());
        for (i, tag) in m.inputs.iter().enumerate() {
            if m.inputs[..i].contains(tag) {
                return Err("it names an output twice");
            }
            let o = held.iter().find(|o| !o.spent && o.out_id.as_deref() == Some(tag.as_str())).ok_or("it names an output this wallet does not hold unspent")?;
            amounts.push((tag.clone(), o.amount));
        }
        let sum: u128 = amounts.iter().map(|a| u128::from(a.1)).sum();
        let least = amounts.iter().map(|a| u128::from(a.1)).min().unwrap_or(0);
        if sum < owed || sum - least >= owed {
            return Err("its outputs do not cover the round, or a part of them does");
        }
        // O1-INFINITY-REVIEWED: over the rounds recorded here, each left with its round's last lock
        if self.pins.iter().any(|(k, p)| *k != m.id() && p.msg.set_id == m.set_id && !Self::pin_dead(p, now_ms) && p.inputs.iter().any(|(t, _)| m.inputs.contains(t))) {
            return Err("it names an output another round recorded here spends");
        }
        match record {
            Some(p) if !p.inputs.iter().map(|a| &a.0).eq(m.inputs.iter()) && !Self::pin_dead(p, now_ms) => Err("it names other outputs than the round's, and those still stand"),
            _ => Ok(amounts),
        }
    }

    /// ⭐ spec §3g.1 — THE ONE LEG ID OF A REBALANCE'S MONERO MOVE out of vault `from`: derived from the slot's own coin seed,
    /// so a payout round names the part it moves (it is no burn), and this custodian's lock under it records that it signed
    /// one (`rebalance_signed`).
    #[must_use]
    pub fn rebalance_leg_id(node: &Node, from: u32) -> Option<[u8; 32]> {
        let seed = node.rebalance_coin_seed(from, "XMR")?;
        let mut h = blake3::Hasher::new_derive_key("musdm.xmr.rebalance-leg.v1");
        h.update(&seed);
        Some(*h.finalize().as_bytes())
    }

    /// The payment id vault `from`'s part is sent under, and the integrated address of key `key`'s wallet it goes to —
    /// both derived by both vaults from the chain alone.
    fn rebalance_dest(node: &Node, from: u32, key: &crate::peg::VaultKeyRow) -> Option<([u8; 8], String)> {
        let seed = node.rebalance_coin_seed(from, "XMR")?;
        let mut pid = [0u8; 8];
        pid.copy_from_slice(&seed[..8]);
        let (_, main) = Node::vault_key_monero(key)?;
        Some((pid, crate::bridge::xmr_integrated_address(main, &pid)?))
    }

    /// ⭐ A-F362 (Monero) — IS `set` THE WALLET OF THE KEY THAT CARVED vault `from`'s part? `set` is a round's set id (this
    /// custodian's custody wallet's, `xmr_custody::set_id`); the carve's key is `PegLedger::vault_part_row`. The cancel counts two
    /// thirds of that key's members; Monero signs with two thirds of a wallet's members (`xmr_custody::threshold`); two such
    /// thirds of ONE set always share a member, whose lock keeps it off the other statement. A wallet built for seats that changed
    /// while the carve's key stayed current is another set, so no move is proposed or signed from it (the part is cancelled).
    fn rebalance_set_is_carve_key(node: &Node, from: u32, set: &[u8; 32]) -> bool {
        node.peg().vault_part_row(from).is_some_and(|r| set_id(&r.members) == *set)
    }

    /// The part's piconero: the reserve of the part this custodian holds of vault `from`'s Monero bridge leg.
    fn rebalance_atomic(node: &Node, from: u32) -> Option<u64> {
        let p = node.rebalance_part_held(from, crate::peg::XMR_PEG_ASSET_ID)?;
        u64::try_from(p.0).ok().filter(|v| *v > 0)
    }

    /// Has THIS custodian's own lane signed a Monero move of vault `from`'s part? (A custodian signs a part's move or its
    /// cancel, never both.)
    #[must_use]
    pub fn rebalance_signed(&self, node: &Node, from: u32) -> bool {
        Self::rebalance_leg_id(node, from).is_some_and(|id| self.book.locks.contains_key(&id))
    }

    /// Did THIS custodian's own wallet show vault `from`'s part arrive (`check_rebalance_arrival`, read each poll)?
    #[must_use]
    pub fn rebalance_arrived(&self, node: &Node, from: u32) -> bool {
        Self::rebalance_leg_id(node, from).is_some_and(|id| self.rebalance_seen.contains(&id))
    }

    /// The poll's look for a part FOR this custodian's vault on its own wallet: an incoming transfer under the slot's
    /// payment id, past Monero's lock, whose amount and public fee add to exactly the part (a Monero payout's fee comes
    /// out of what it pays). Found: the part arrived, and the transfer's fee is recorded for the cost lane.
    /// CACHE-ONLY: this custodian's own view of Monero; it decides only what THIS custodian signs.
    fn check_rebalance_arrival(&mut self, node: &Node, rpc: &WalletRpc, sid: &[u8; 32]) {
        self.rebalance_seen.clear();
        let here = node.vault_here();
        let incoming: Vec<u32> = node.peg().vault_parts_all().filter(|(_, p)| p.into == here && p.legs.iter().any(|l| l.asset == crate::peg::XMR_PEG_ASSET_ID)).map(|(f, _)| f).collect();
        if incoming.is_empty() {
            return;
        }
        let Ok(transfers) = rpc.incoming() else { return };
        for from in incoming {
            let (Some(key), Some(want), Some(id)) = (node.rebalance_consented_key(from), Self::rebalance_atomic(node, from), Self::rebalance_leg_id(node, from)) else { continue };
            let Some((pid, _)) = Self::rebalance_dest(node, from, &key) else { continue };
            let pid_hex = crate::btc_tx::hex(&pid);
            for t in transfers.iter().filter(|t| t.payment_id == pid_hex) {
                let Ok(Some((amount, fee, confs, _))) = rpc.transfer_fee(&t.txid) else { continue };
                if confs >= crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS && fee > 0 && amount.checked_add(fee) == Some(want) {
                    self.rebalance_seen.insert(id);
                    if !self.rebalance_costs.contains_key(&t.txid) && self.rebalance_costs.len() < crate::btc_payout::COSTS_PENDING_MAX {
                        self.rebalance_costs.insert(t.txid.clone(), (fee, *sid));
                        self.save_rebalance_costs();
                        // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line and a public Monero fee — custody's own move between vaults.
                        eprintln!("[xmr-payout] a rebalance's part arrived in this vault's wallet (less its {fee} piconero fee, owed to the ledger)");
                    }
                }
            }
        }
    }

    /// The rebalance moves this custodian's own wallet received whose fee the chain has not booked, as cost evidence.
    #[must_use]
    pub fn rebalance_cost_evidence(&self) -> Vec<Vec<u8>> {
        self.rebalance_costs.iter().map(|(txid, (fee, sid))| XmrRebalanceCost { set_id: *sid, txid: txid.clone(), fee: *fee }.encode()).collect()
    }

    /// The fees of rebalance moves this custodian's wallet received and the chain has not booked yet, dropping the ones it
    /// has: counted back into the Monero solvency reading, as a sweep's are.
    pub fn rebalance_fees_in_flight(&mut self, node: &Node) -> u64 {
        let ledger = node.ledger_here(crate::peg::XMR_PEG_ASSET_ID);
        let before = self.rebalance_costs.len();
        self.rebalance_costs.retain(|txid, _| crate::btc_tx::unhex(txid).and_then(|b| <[u8; 32]>::try_from(b).ok()).is_some_and(|t| !node.reserve_cost_booked(ledger, &t)));
        if self.rebalance_costs.len() != before {
            self.save_rebalance_costs();
        }
        self.rebalance_costs.values().fold(0u64, |a, (fee, _)| a.saturating_add(*fee))
    }

    /// ⭐⭐ JUDGE A MONERO REBALANCE MOVE'S FEE (A-F21: the ledger follows every coin) from THIS node's own record and wallet —
    /// `(ledger asset, fee, transaction)` when, here and now: the set the evidence names is this custodian's own vault's
    /// current set; its own record holds that transaction at that fee (written only while the slot naming the payment id
    /// stood on its chain); and its own wallet shows that transaction arriving, at that public fee, past Monero's lock.
    /// AI RESISTANT: (b) bounded by the receiving vault's quorum and the cost door's own bound: a false cost needs two thirds
    /// of the vault to have recorded a transfer that never came at the slot's payment id.
    #[must_use]
    pub fn judge_rebalance_cost(&self, evidence: &[u8], node: &Node, rpc: &WalletRpc) -> Option<(u32, u64, [u8; 32])> {
        let e = XmrRebalanceCost::decode(evidence)?;
        node.custodian_id()?;
        if e.set_id != set_id(&node.custody_set_here()) || self.rebalance_costs.get(&e.txid) != Some(&(e.fee, e.set_id)) {
            return None;
        }
        let (_, fee, confs, _) = rpc.transfer_fee(&e.txid).ok().flatten()?;
        let id: [u8; 32] = crate::btc_tx::unhex(&e.txid)?.try_into().ok()?;
        (fee == e.fee && confs >= crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS).then_some((crate::peg::XMR_PEG_ASSET_ID, e.fee, id))
    }

    /// ⭐⭐ spec §3g.1 — A REBALANCE'S MONERO MOVE: one round whose one leg is this vault's part (`rebalance_leg_id`). A custodian
    /// signs it only when, on ITS OWN chain, record and wallet: its own vault has a part at rest with a Monero leg; two thirds
    /// of the receiving vault consented to a key the chain records as that vault's CURRENT key (`Node::rebalance_send_key`);
    /// and the set pays exactly one recipient — that key's wallet at the slot's payment id — the part less at most the fee it
    /// carries, the fee inside F7. The common round checks (set, signers, the last signer's signature, F4's lock) are the
    /// cash-out's own.
    /// §9.6 and the pillar answers: as `btc_payout::PayoutLane::verify_rebalance_move` (the same rule on Monero).
    /// A-F360: only inside the first half of the cancel's wait (`Node::rebalance_move_open`); a round this custodian already
    /// locked is settled and arrives on its own wallet's observation, never through this judgement.
    fn verify_rebalance(&self, m: &PayoutMsg, node: &Node, rpc: &WalletRpc) -> Option<Vec<(String, u64)>> {
        let from = node.vault_here();
        if !node.rebalance_move_open(from) {
            eprintln!("[xmr-payout] not signing the rebalance move: half the cancel's wait has passed, this custodian may sign its cancel (A-F360)");
            return None;
        }
        if !Self::rebalance_set_is_carve_key(node, from, &m.set_id) {
            eprintln!("[xmr-payout] ⛔ not signing the rebalance move: the round's wallet is not the key current at the carve (A-F362)");
            return None;
        }
        let (Some(key), Some(part)) = (node.rebalance_send_key(from), Self::rebalance_atomic(node, from)) else {
            eprintln!("[xmr-payout] not signing the rebalance move: no consent of the receiving vault to its current key, or no opening of the part here");
            return None;
        };
        let (_, dest) = Self::rebalance_dest(node, from, &key)?;
        if let Some(locked) = self.book.locks.get(&m.legs[0]) {
            if *locked != m.id() {
                eprintln!("[xmr-payout] ⛔ not signing: this custodian already signed another move of this part (F4)");
                return None;
            }
        }
        let (recipients, fee) = match rpc.describe_multisig(&m.txset) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("[xmr-payout] not signing: this node's wallet could not read the proposed set: {e}");
                return None;
            }
        };
        let ok = recipients.len() == 1 && recipients[0].address == dest && u128::from(recipients[0].amount) + u128::from(fee) == u128::from(part);
        if !ok {
            eprintln!("[xmr-payout] ⛔ not signing: the set does not pay exactly the part, less its fee, to the key the receiving vault consented to");
            return None;
        }
        // the move is custody's own, its fee the receiving vault's to book: signed only on a fee the part itself carries
        if !Self::fee_ok(fee, &m.txset) || !node.rebalance_fee_carried(from, crate::peg::XMR_PEG_ASSET_ID, fee) {
            return None;
        }
        Some(vec![(dest, part)])
    }

    /// NetSim only. The release uses the round ID, while the payee sees
    /// a transaction hash. Read that association before the lane prunes it.
    #[cfg(feature = "test-hooks")]
    pub fn observed_rounds_for_test(&self) -> &BTreeMap<[u8; 32], XmrPin> {
        &self.pins
    }

    pub fn book(&self) -> &XmrBook {
        &self.book
    }

    /// How many payouts this node is tracking (the status door and the journeys read it).
    pub fn proposals_in_flight(&self) -> usize {
        self.slots.len()
    }

    /// Through the custody keystore (atomic: a temp name renamed into place; sealed when a passphrase is configured).
    fn save(&self) {
        match postcard::to_allocvec(&self.book) {
            Ok(bytes) => {
                if let Err(e) = crate::keystore::write_key_file(&self.book_path, &bytes) {
                    eprintln!("[xmr-payout] ⛔ the Monero book was not written: {e}");
                }
            }
            Err(e) => eprintln!("[xmr-payout] ⛔ the Monero book did not encode: {e}"),
        }
    }

    /// OWED, the hand-over — the burns a payout round names (empty for bytes that are not one round): what the runtime
    /// checks this custodian's legs against before the round is judged.
    #[must_use]
    pub fn legs_named(bytes: &[u8]) -> Vec<[u8; 32]> {
        round_from(bytes).map(|m| m.legs).unwrap_or_default()
    }

    /// OWED, the hand-over — does this lane's book hold the obligation of the cash-out that burned `nf`?
    #[must_use]
    pub fn holds_leg(&self, nf: &[u8; 32]) -> bool {
        self.book.obligations.contains_key(nf)
    }

    /// A burn this custodian opened owes Monero. CHAIN-OBJECT: `Class::PegOut` — the runtime hands this over from
    /// the block's own event, and only while the chain still says the release is pending.
    pub fn book_obligation(&mut self, node: &Node, nf: [u8; 32], release_atomic: u64, redeem_to: String, burn_height: u64, pay_after: u64) {
        // CACHE-ONLY: owed by the chain and not paid by this custodian (`Node::payout_owed_here`): a block window read again after a
        // restart never books a burn whose payout this custodian watched confirm (A-F375)
        if release_atomic == 0 || !node.payout_owed_here(&nf) {
            return;
        }
        self.book.obligations.entry(nf).or_insert(XmrObligation { release_atomic, redeem_to, burn_height, pay_after, deposit: false, booked_xmr_height: 0 });
        self.save();
        // DB-375: the burn's nullifier is NOT logged (beside the amount it links a USDm spend to an external payout).
        eprintln!("[xmr-payout] obligation booked ({} atomic, height {})", release_atomic, burn_height);
    }

    /// ⭐ A-F244 — A MONERO DEPOSIT'S RELEASE KEY, from this custodian's own leg at the deposit's apply (`Node::book_deposit_refund`):
    /// a refund (paid once by the ordinary payout round, to the destination the deposit address commits to) or a mint's key
    /// (confirmed empty). Booked only while the chain says the key is owed, so a re-fold after its release books nothing.
    /// CHAIN-OBJECT: the `PegIn` object the block carried. SAFE AT SCALE: one row per Monero deposit in flight, shed when the
    /// chain releases its key — a constant per deposit in flight, never per deposit ever.
    pub fn book_deposit_key(&mut self, node: &Node, ev: crate::peg_attest::DepositKeyEvent) {
        // CACHE-ONLY: owed by the chain and not paid by this custodian (`Node::payout_owed_here`, A-F375)
        if !node.payout_owed_here(&ev.key) {
            return;
        }
        let refund = ev.release_atomic > 0;
        self.book.obligations.entry(ev.key).or_insert(XmrObligation {
            release_atomic: ev.release_atomic,
            redeem_to: ev.refund_to,
            burn_height: ev.burn_height,
            pay_after: 0,
            deposit: true,
            booked_xmr_height: 0,
        });
        self.save();
        // DB-375: neither the key nor the destination is logged
        eprintln!("[xmr-payout] A-F244: a deposit's release booked ({})", if refund { "a refund to pay" } else { "a mint's key to confirm" });
    }

    /// ⭐ A-F244 — EVERY EMPTY DEPOSIT KEY LEAVES BY ITS OWN RELEASE (`Class::ReleaseConfirm`, txid = the key, one key), the one
    /// shape a refund's key takes after its payout, so a reader cannot tell a refund from a mint. A key is confirmed once its
    /// deposit's block is payout-final and this custodian's own Monero daemon is `XMR_SPEND_LOCK_BLOCKS` past the hold's start
    /// (a refund's payout waits the same ten blocks to confirm); it is queued again every poll until the chain shows it released
    /// (a lost round costs one poll), then shed. Work: one pass over the book's deposit rows, one daemon read.
    fn deposit_keys_tick(&mut self, node: &mut Node) {
        // CACHE-ONLY: this custodian's own book and daemon decide only which release IT signs; the key leaves the chain's
        // owed set only by the `Class::ReleaseConfirm` CHAIN-OBJECT a block carries, under the vault threshold.
        let finalized = node.payout_final_height();
        let mut changed = false;
        let ledger = node.ledger_here(crate::peg::COIN_XMR_ASSET_ID);
        let keys: Vec<[u8; 32]> = self.book.obligations.iter().filter(|(_, ob)| ob.deposit && ob.release_atomic == 0).map(|(k, _)| *k).collect();
        // one daemon read per poll, and only when an empty key's deposit is payout-final (no answer: nothing is confirmed early)
        let any_final = keys.iter().any(|k| self.book.obligations.get(k).is_some_and(|ob| ob.burn_height <= finalized));
        let daemon_height = if any_final { DaemonRpc::from_env().and_then(|d| d.height().ok()) } else { None };
        for key in keys {
            if !node.peg().release_pending(&key) {
                self.book.obligations.remove(&key);
                self.book.locks.remove(&key);
                changed = true;
                continue;
            }
            let Some((due, moved)) = self.book.deposit_key_due(&key, finalized, daemon_height) else { continue };
            changed |= moved;
            if due {
                node.queue_own_release(ledger, key, vec![key], Vec::new());
            }
        }
        if changed {
            self.save();
        }
    }

    fn sign(signer: Option<(&[u8], &[u8])>, statement: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let (pk, sk) = signer?;
        let sig = crate::pqauth::ml_dsa_sign(statement, sk)?;
        Some((pk.to_vec(), sig))
    }

    fn am_proposer(node: &Node) -> bool {
        let Some(me) = node.custodian_id() else { return false };
        // SAFE AT SCALE: the rotation is over THIS custodian's vault (the whole bonded set on a one-vault chain)
        let ids = node.custody_set_here();
        if ids.is_empty() {
            return false;
        }
        let slot = (node.payout_final_time_ms() / crate::btc_payout::PROPOSER_SLOT_MS) as usize % ids.len();
        ids[slot] == me
    }

    /// ⭐ XMR-DEPOSIT-BOOK — the one leg a DEPOSIT SWEEP round names: one per custody set, so one sweep is in flight at a time
    /// (F4's lock holds it) and no payout or rebalance round can be read as one (no burn and no part has this id).
    pub fn deposit_sweep_leg(sid: &[u8; 32]) -> [u8; 32] {
        *blake3::Hasher::new().update(b"USDMD-XMR-DEPOSIT-SWEEP-v1").update(sid).finalize().as_bytes()
    }

    /// ⭐⭐ XMR-DEPOSIT-BOOK — WHAT AN OUTPUT OF A CUSTODY WALLET IS, from the payment id of the transfer that brought it and
    /// the wallet's own main address: `Ok(None)` the reserve (no payment id: change, a sweep's or a rebalance's arrival),
    /// `Ok(Some(d))` the deposit `d` (the id of the integrated address `main` + payment id, `peg::deposit_id_for_reserve_address`,
    /// as `Node::xmr_reserve_address_for_nonce` issued it), `Err` a payment id no deposit address carries.
    pub fn deposit_of_output(payment_id_hex: &str, main: &str) -> Result<Option<[u8; 32]>, ()> {
        if payment_id_hex.is_empty() || payment_id_hex.bytes().all(|b| b == b'0') {
            return Ok(None);
        }
        let pid: [u8; 8] = crate::btc_tx::unhex(payment_id_hex).and_then(|b| b.try_into().ok()).ok_or(())?;
        let addr = crate::bridge::xmr_integrated_address(main, &pid).ok_or(())?;
        Ok(Some(crate::peg::deposit_id_for_reserve_address(&addr)))
    }

    /// ⭐⭐ XMR-DEPOSIT-BOOK — THE ONE DECIDER of whether a custody wallet may spend an output (docs/XMR-DEPOSIT-BOOK-DEEP-AUDIT-
    /// 20261208.md §3 shape 4): the reserve's may; a deposit's may only once the chain holds it minted or reclaimed
    /// (`PegLedger::deposit_minted`: a reclaim is the same `PegIn` minting zero and enters the same set); nothing else may.
    /// Every reader (`hold_unminted`, and through it every build and every signature of this lane and the rotation sweep)
    /// calls this. AI RESISTANT: (c) the custody threshold — a proposer that puts an unminted deposit's output in a set gets no
    /// honest signature: each signer's OWN wallet holds that output frozen and Monero refuses to sign it (MEASURED M5).
    pub fn output_may_spend(payment_id_hex: &str, main: &str, minted: &dyn Fn(&[u8; 32]) -> bool) -> bool {
        match Self::deposit_of_output(payment_id_hex, main) {
            Ok(None) => true,
            Ok(Some(d)) => minted(&d),
            Err(()) => false,
        }
    }

    /// ⭐ XMR-DEPOSIT-BOOK — BRING THIS CUSTODIAN'S OWN WALLET TO THE DECIDER: freeze every unspent output it may not spend,
    /// thaw every one it may. Called every poll and again immediately before every set this wallet builds or signs, so a
    /// member's state imported between two polls never puts an unminted deposit's output under this wallet's signature.
    /// Returns what it found (`Held`): the minted deposits whose outputs this wallet holds past Monero's lock (the sweep's
    /// work), the spend tags of the reserve's own unspent outputs, and how many outputs it holds frozen (a rotation keeps
    /// visiting an old wallet while any is, so an unminted deposit there is still read, minted or reclaimed).
    /// ⛔ Err, and the caller builds and signs NOTHING this time (fail-closed), when the wallet does not answer or an unspent
    /// output's spend tag is not known yet (before the members' state is imported, MEASURED M7): such an output cannot be
    /// frozen, so this wallet signs nothing until the import completes it (the proposer already waits on the same import).
    /// SAFE AT SCALE: per poll, two wallet reads and one call per output whose freeze must change; no node state.
    pub fn hold_unminted(node: &Node, rpc: &WalletRpc) -> Result<Held, String> {
        let main = rpc.address()?;
        let records = rpc.incoming()?;
        let by_tx: BTreeMap<&str, (&str, u64)> = records.iter().map(|t| (t.txid.as_str(), (t.payment_id.as_str(), t.confirmations))).collect();
        let minted = |d: &[u8; 32]| node.peg().deposit_minted(d);
        let refund_pending = |d: &[u8; 32]| node.peg().release_pending(&crate::peg::deposit_release_key(d));
        let mut sweepable = BTreeSet::new();
        let mut reserve = Vec::new();
        let mut frozen = 0usize;
        for o in rpc.held_outputs()? {
            if o.spent {
                continue;
            }
            let Some(id) = o.out_id.as_deref() else {
                return Err("an unspent output's spend tag is not known until the members' multisig state is imported".to_string());
            };
            // an output no incoming record names is the wallet's own change: the reserve's
            let (pid, confs) = by_tx.get(o.tx_hash.as_str()).copied().unwrap_or(("", 0));
            let may = Self::output_may_spend(pid, &main, &minted);
            if may == o.frozen {
                rpc.set_frozen(id, !may)?;
            }
            frozen += usize::from(!may);
            match Self::deposit_of_output(pid, &main) {
                Ok(None) => reserve.push(id.to_string()),
                Ok(Some(d)) if Self::deposit_sweepable(may, confs, refund_pending(&d)) => {
                    sweepable.insert(d);
                }
                _ => {}
            }
        }
        Ok(Held { sweepable, reserve, frozen })
    }

    /// ⭐ A-F280 — THE ONE DECIDER of whether a deposit's outputs go into the sweep: the chain lets them be spent (`may`), they
    /// are past Monero's lock (`confs`), and the deposit's OWN refund is not still owed (`refund_pending`: a reclaim booked and
    /// not yet released, `PegLedger::release_pending(deposit_release_key(d))`). A reclaimed deposit is `deposit_minted` (the
    /// same `PegIn` minting zero), so without the third term the sweep moved its output into the reserve before the refund was
    /// payable (it waits for the burn height to be final), and the refund then waited behind the swept output's fresh 10-block
    /// lock: MEASURED lap 19 `ui-live-xmr-reclaim` (fd29 03210c26d), "DEPOSIT SWEEP SETTLED — 1 minted deposit(s)" then
    /// "not paying … not enough money" ×137 and the person held 0 XMR after 1,800 s. Kept out of the sweep, the refund pays
    /// from the deposit's own output; once it is paid the output is spent and its change is the reserve's. Nothing waits for
    /// ever on this: the output stays spendable by the refund the whole time. AI RESISTANT: (b) code — the sweep moves only
    /// custody's own outputs to custody's own address; this rule only keeps one out longer.
    #[must_use]
    pub fn deposit_sweepable(may: bool, confs: u64, refund_pending: bool) -> bool {
        may && confs >= crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS && !refund_pending
    }

    /// ⭐ XMR-DEPOSIT-BOOK — the deposits a confirmed sweep let go, read from THIS custodian's own wallet: every deposit the
    /// chain still holds as minted whose outputs here are all spent (at least one). Sorted, at most `MAX_RELEASED` (the
    /// rest are named by the next sweep's release: the read is the wallet's, re-made at every settle).
    pub(crate) fn swept_deposits(node: &Node, rpc: &WalletRpc) -> Result<Vec<[u8; 32]>, String> {
        let main = rpc.address()?;
        let pid_of: BTreeMap<String, String> = rpc.incoming()?.into_iter().map(|t| (t.txid, t.payment_id)).collect();
        let mut held: BTreeMap<[u8; 32], bool> = BTreeMap::new();
        for o in rpc.held_outputs()? {
            let Some(pid) = pid_of.get(&o.tx_hash) else { continue };
            if let Ok(Some(d)) = Self::deposit_of_output(pid, &main) {
                *held.entry(d).or_insert(false) |= !o.spent;
            }
        }
        Ok(held
            .into_iter()
            .filter(|(d, still)| !*still && node.peg().deposit_minted(d))
            .map(|(d, _)| d)
            .take(crate::release_confirm_tx::MAX_RELEASED)
            .collect())
    }

    /// ⭐ XMR-DEPOSIT-BOOK — a DEPOSIT SWEEP round, judged on this node's own wallet: exactly one recipient, this wallet's own
    /// main address (the reserve, no payment id), the fee within F7, and F4's lock. Which outputs it spends is guarded by the
    /// freeze, not by this read (`describe_transfer` names no input, MEASURED M3): this wallet signs it only after
    /// `hold_unminted` froze every output the decider refuses, and Monero then refuses to sign one of them (M5).
    fn verify_sweep(&self, m: &PayoutMsg, rpc: &WalletRpc) -> Option<Vec<(String, u64)>> {
        if let Some(locked) = self.book.locks.get(&m.legs[0]) {
            if *locked != m.id() {
                eprintln!("[xmr-payout] ⛔ not signing: this custodian already signed another deposit sweep (F4)");
                return None;
            }
        }
        let main = rpc.address().ok()?;
        let (recipients, fee) = match rpc.describe_multisig(&m.txset) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("[xmr-payout] not signing: this node's wallet could not read the proposed sweep: {e}");
                return None;
            }
        };
        if recipients.len() != 1 || recipients[0].address != main {
            eprintln!("[xmr-payout] ⛔ not signing: a deposit sweep pays anywhere but this vault's own reserve address");
            return None;
        }
        if !Self::fee_ok(fee, &m.txset) {
            return None;
        }
        Some(vec![(main, recipients[0].amount)])
    }

    /// ⛔ A-F370 — THIS MEMBER'S PLACE AMONG THOSE STILL TO SIGN: the sorted members rotated to start just past the set's LAST
    /// signer, those not yet signed (the proposer's rotation while nobody is passed over; a member passed over goes to the end,
    /// so it holds a round back one wait at most). Place 0 signs at once, each later place [`XMR_SKIP_MS`] after the one before:
    /// a member that does not sign (offline, or its wallet refused) never stalls the round. None for a signer, or a stranger.
    fn signing_rank(members: &[[u8; 32]], signers: &[[u8; 32]], me: &[u8; 32]) -> Option<usize> {
        let last = signers.last()?;
        let start = members.iter().position(|m| m == last)?;
        (1..=members.len()).map(|i| members[(start + i) % members.len()]).filter(|m| !signers.contains(m)).position(|m| m == *me)
    }

    /// ⛔ A-F370 — how long an own proposal may stand without a new signature before it is built again: the polls a refused set
    /// needs to show, and one skip for each member the round can do without (n − k)
    fn rebuild_wait_ms(n: usize, k: usize) -> u64 {
        XMR_PROPOSAL_REBUILD_POLLS * XMR_PAYOUT_POLL_MS + n.saturating_sub(k) as u64 * XMR_SKIP_MS
    }

    /// F7 for Monero: the fee a set carries against this node's own daemon estimate over the set's byte length.
    pub fn fee_ok(fee: u64, txset: &str) -> bool {
        let Some(daemon) = DaemonRpc::from_env() else {
            eprintln!("[xmr-payout] not signing: this node has no Monero daemon (MONEROUSD_XMR_DAEMON_URL) to judge the proposal's fee against");
            return false;
        };
        let Ok(per_byte) = daemon.fee_per_byte() else {
            eprintln!("[xmr-payout] not signing: this node's Monero daemon gave no fee estimate");
            return false;
        };
        let set_bytes = (txset.len() / 2) as u64;
        let ceiling = per_byte.saturating_mul(set_bytes).saturating_mul(XMR_FEE_CEIL_MULTIPLE);
        if fee == 0 || fee > ceiling {
            eprintln!("[xmr-payout] ⛔ not signing: the fee {fee} is outside (0, {XMR_FEE_CEIL_MULTIPLE}× this node's own estimate over the set's length] (F7)");
            return false;
        }
        true
    }

    /// The burns this node pays in the NEXT transaction: owed, finalized, on this node's Monero network, not in
    /// flight and locked to no round — the first `XMR_LEGS_MAX` by nullifier; every other payable burn stays in the book and
    /// the next transaction pays it. ⛔ A-F366: a locked burn belongs to the round this custodian signed (a slot a restart lost
    /// keeps its lock): only that round, built again from its own outputs, ever pays it.
    /// CACHE-ONLY: this custodian's own signing record and book decide only what it proposes; a burn leaves custody's owed set
    /// only by the `Class::ReleaseConfirm` chain object its payout's confirmation queues.
    fn payable_legs(&self, node: &Node) -> Vec<([u8; 32], XmrObligation)> {
        let finalized = node.payout_final_height(); // SPEED L7 + FINALITY OVERLAY (2026-11-17): vote-final OR 64 levels deep (Node::payout_final_height)
        let net = crate::bridge::xmr_net_byte();
        let in_flight: BTreeSet<[u8; 32]> = self.slots.values().flat_map(|s| s.msg.legs.iter().copied()).collect();
        self.book
            .obligations
            .iter()
            .filter(|(nf, ob)| {
                !in_flight.contains(*nf)
                    && !self.book.locks.contains_key(*nf)
                    // CACHE-ONLY: the chain's owed book less this custodian's own kept releases (`Node::payout_owed_here`)
                    && node.payout_owed_here(nf)
                    && ob.release_atomic > 0 // ⭐ A-F244: an empty deposit key leaves by its own release, never by a payout
                    && ob.burn_height <= finalized
                    && crate::bridge::xmr_address_net(&ob.redeem_to) == Some(net)
            })
            .map(|(nf, ob)| (*nf, ob.clone()))
            .take(XMR_LEGS_MAX)
            .collect()
    }

    /// Verify a payout message against THIS node's book, wallet and chain; the recipients it must pay.
    /// What the round pays, as this custodian's own book owes it, and the outputs it names as this wallet reads them (none for a
    /// round of one custodian, a sweep or a rebalance move); None when this custodian does not sign it.
    #[allow(clippy::type_complexity)]
    fn verify(&self, m: &PayoutMsg, node: &Node, rpc: &WalletRpc, members: &[[u8; 32]], sid: &[u8; 32]) -> Option<(Vec<(String, u64)>, Vec<(String, u64)>)> {
        if m.set_id != *sid || m.legs.is_empty() || m.legs.len() > XMR_LEGS_MAX || m.signers.is_empty() {
            return None;
        }
        // R7, coins first: while this vault's merge is due its Monero is leaving for the receiving vault's key (the
        // sweep lane empties this wallet) — no cash-out is signed from coins that are leaving; the receiving vault's
        // custodians pay it once the ledgers have followed. The Bitcoin lane holds the same rule.
        // CACHE-ONLY: read from the chain-derived set and ledgers; it decides only what THIS custodian signs.
        if node.own_vault_coins_leaving() {
            eprintln!("[xmr-payout] not signing: this vault's merge is due — its Monero moves to the receiving vault before any cash-out is paid from it");
            return None;
        }
        let last = m.signers.last()?;
        if !signed_by_member(node, last, &m.signer_pk, &m.sig, &m.statement()) {
            return None;
        }
        let mut seen = BTreeSet::new();
        for s in &m.signers {
            if !members.contains(s) || !seen.insert(*s) {
                return None;
            }
        }
        // XMR-DEPOSIT-BOOK: a round whose one leg is this set's sweep leg is the DEPOSIT SWEEP, judged by its own rule
        if m.legs.len() == 1 && m.legs[0] == Self::deposit_sweep_leg(sid) {
            return self.verify_sweep(m, rpc).map(|w| (w, Vec::new()));
        }
        // spec §3g.1: a round whose one leg is this vault's part at rest is the REBALANCE MOVE, judged by its own rule
        if m.legs.len() == 1 && Self::rebalance_leg_id(node, node.vault_here()) == Some(m.legs[0]) {
            return self.verify_rebalance(m, node, rpc).map(|w| (w, Vec::new()));
        }
        let finalized = node.payout_final_height(); // SPEED L7 + FINALITY OVERLAY (2026-11-17): vote-final OR 64 levels deep (Node::payout_final_height)
        let mut want: Vec<(String, u64)> = Vec::with_capacity(m.legs.len());
        for (i, nf) in m.legs.iter().enumerate() {
            // CACHE-ONLY: the chain's owed book less this custodian's own kept releases (`Node::payout_owed_here`); it decides only
            // this signature
            if m.legs[..i].contains(nf) || !node.payout_owed_here(nf) {
                eprintln!("[xmr-payout] not signing: a leg is not an owed burn on this node's chain, or this custodian paid it");
                return None;
            }
            let Some(ob) = self.book.obligations.get(nf) else {
                eprintln!("[xmr-payout] not signing: this custodian holds no sealed leg for a proposed burn");
                return None;
            };
            if ob.release_atomic == 0 {
                // ⭐ A-F244: a deposit key with nothing left to pay is confirmed by its own release; a payout that names
                // it pays nobody and is refused (parity with payable_legs).
                eprintln!("[xmr-payout] not signing: a proposed leg is an empty deposit key, not a payment");
                return None;
            }
            if ob.burn_height > finalized {
                eprintln!("[xmr-payout] not signing yet: the burn's block is not finalized on this node (F1)");
                return None;
            }
            if ob.pay_after > node.payout_final_time_ms() {
                eprintln!("[xmr-payout] not signing yet: the piece's sealed pay-after is past the finalized chain clock (§BR-1)");
                return None;
            }
            if let Some(locked) = self.book.locks.get(nf) {
                if *locked != m.id() {
                    eprintln!("[xmr-payout] ⛔ not signing: this custodian already signed another payout for a leg (F4)");
                    return None;
                }
            }
            want.push((ob.redeem_to.clone(), ob.release_atomic));
        }
        let (recipients, fee) = match rpc.describe_multisig(&m.txset) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("[xmr-payout] not signing: this node's wallet could not read the proposed set: {e}");
                return None;
            }
        };
        let mut got: Vec<(String, u64)> = recipients.into_iter().map(|r| (r.address, r.amount)).collect();
        got.sort();
        let mut want_sorted = want.clone();
        want_sorted.sort();
        // ⛔ every leg is paid to its own address, less at most its share of the fee, and the fee comes WHOLLY out of the legs
        // (`subtract_fee_from_outputs`): the reserve falls by exactly what the book owes — never by the fee on top, which
        // would leave the custody wallet below Monero's committed reserve after every payout
        let owed: u128 = want_sorted.iter().map(|(_, v)| u128::from(*v)).sum();
        let paid: u128 = got.iter().map(|(_, v)| u128::from(*v)).sum();
        let legs_ok = got.len() == want_sorted.len()
            && got.iter().zip(&want_sorted).all(|((ga, gv), (wa, wv))| ga == wa && gv <= wv && wv - gv <= fee);
        if !legs_ok || paid + u128::from(fee) != owed {
            eprintln!("[xmr-payout] ⛔ not signing: the set does not pay exactly the legs this custodian's own book owes, less the fee it carries");
            return None;
        }
        if !Self::fee_ok(fee, &m.txset) {
            return None;
        }
        if members.len() == 1 {
            return Some((want, Vec::new()));
        }
        let held = match rpc.held_outputs() {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[xmr-payout] not signing: this node's wallet did not list its outputs: {e}");
                return None;
            }
        };
        match self.inputs_ok(m, owed, &held, self.last_poll_ms) {
            Ok(inputs) => Some((want, inputs)),
            Err(why) => {
                eprintln!("[xmr-payout] ⛔ not signing: {why}");
                None
            }
        }
    }

    fn broadcast(&self, m: &PayoutMsg) -> Option<WireMsg> {
        round_bytes(m).map(WireMsg::XmrPayoutRound)
    }

    /// Settle payouts this node's own wallet sees confirmed (F5); drop obligations the chain no longer owes.
    /// Returns this custodian's settled notices, one per payout it just settled, for the nodes that relay.
    /// CACHE-ONLY: what this marks (`settle_reserve_release_observed`) mirrors a payout THIS node's own wallet
    /// watched confirm on the foreign chain; the burn it releases was applied from `Class::PegOut` long before.
    fn settle(&mut self, node: &mut Node, rpc: &WalletRpc, signer: Option<(&[u8], &[u8])>, k: usize) -> Vec<WireMsg> {
        let mut notices = Vec::new();
        let ids: Vec<[u8; 32]> = self.slots.keys().copied().collect();
        let mut held: Option<Vec<crate::xmr_rpc::HeldOutput>> = None;
        let mut daemon: Option<Option<DaemonRpc>> = None;
        for id in ids {
            let Some(slot) = self.slots.get(&id) else { continue };
            // CACHE-ONLY: a complete set is read here on THIS wallet's own sight of its transactions (F5), whichever member relayed
            // it; the release it queues below is the `Class::ReleaseConfirm` CHAIN-OBJECT, as before
            if !complete(&slot.msg, k) || slot.msg.txids.is_empty() {
                continue;
            }
            // a cash-out round of several custodians is read on its own outputs and the one transaction that spends them, ten deep
            // on this node's daemon (`round_paid`), never on the transaction ids its last signer named
            let confirmed = if slot.msg.inputs.is_empty() {
                Self::all_final(rpc, &slot.msg.txids)
            } else {
                if held.is_none() {
                    held = rpc.held_outputs().ok();
                }
                self.pins.get(&id).zip(held.as_deref()).is_some_and(|(p, h)| Self::round_paid(p, h, &slot.msg.txids, rpc, &mut daemon))
            };
            if !confirmed {
                continue;
            }
            let legs = slot.msg.legs.clone();
            let txids = slot.msg.txids.clone();
            let mut notice = slot.msg.clone();
            // spec §3g.1: a rebalance move names its part, not a burn — nothing to release, and its lock stays (the cancel
            // rule reads it) until the part's slot closes
            // (read from this lane's own book: a leg that is no obligation it holds and no burn the chain owes)
            let sweep = legs.len() == 1 && legs[0] == Self::deposit_sweep_leg(&notice.set_id);
            let rebalance = !sweep && legs.len() == 1 && !self.book.obligations.contains_key(&legs[0]) && !node.peg().release_pending(&legs[0]);
            if sweep {
                // ⭐ XMR-DEPOSIT-BOOK: the sweep is Monero-final in THIS custodian's own wallet. Its fee left custody: it is
                // recorded for the cost door exactly as a rebalance move's (`judge_rebalance_cost`, then `Class::ReserveCost`,
                // the bonders' debt — no reserve or pool pays). The deposits it let go are named by this custodian's own
                // `Class::ReleaseConfirm` (`swept`), read from its own wallet, so the minted book holds a Monero deposit only
                // from its mint to its sweep (A-F114) — and a re-mint then reads 0 held (`xmr_watch::sweep_once`).
                // CACHE-ONLY: the release is a chain object the block carries; this queues only this custodian's signature.
                for txid in &txids {
                    let fee = rpc.sent_fee(txid).ok().flatten().map(|(f, _)| f).or_else(|| rpc.transfer_fee(txid).ok().flatten().map(|(_, f, _, _)| f));
                    if let Some(fee) = fee {
                        self.rebalance_costs.insert(txid.clone(), (fee, notice.set_id));
                    }
                }
                self.save_rebalance_costs();
                match (Self::swept_deposits(node, rpc), txids.first().and_then(|t| crate::btc_tx::unhex(t)).and_then(|b| <[u8; 32]>::try_from(b).ok())) {
                    (Ok(swept), Some(tb)) if !swept.is_empty() => {
                        let ledger = node.ledger_here(crate::peg::COIN_XMR_ASSET_ID);
                        // DIGITAL-CASH-PRIVACY-REVIEWED: a count only, to this node's own log; no deposit id, address or amount.
                        eprintln!("[xmr-payout] ⭐ DEPOSIT SWEEP SETTLED — {} minted deposit(s) left custody's deposit account; releasing them from the minted book", swept.len());
                        node.queue_own_release(ledger, tb, Vec::new(), swept);
                    }
                    (Err(e), _) => eprintln!("[xmr-payout] the settled sweep's deposits were not read from this node's wallet: {e} — the next sweep names them"),
                    _ => {}
                }
                self.slots.remove(&id);
                self.book.locks.remove(&legs[0]);
                self.save();
                // the settled notice lets wallet-less relays shed the round, as a payout's does
                notice.settled = true;
                if let Some((pk, sig)) = Self::sign(signer, &notice.statement()) {
                    notice.signer_pk = pk;
                    notice.sig = sig;
                    if let Some(w) = self.broadcast(&notice) {
                        notices.push(w);
                    }
                }
                continue;
            }
            // ⭐ A-F114: from the network upgrade the release is a CHAIN object (`Class::ReleaseConfirm`): this custodian
            // queues its signature over the burns this payout paid, as its own wallet watched it confirm. Keyed by the
            // payout's own id (one release per payout, however many transactions it spans). NOT CONFIRMED: which vault a
            // chain of several vaults maps the Monero ledger to (`ledger_vault`); on a one-vault chain it is the one vault.
            // ⭐ A-F244: a paid refund's deposit key becomes an EMPTY key whose hold is already served (its payout is ten deep):
            // it leaves by its own release (`deposit_keys_tick`), the one shape every Monero deposit's key takes, never inside
            // this payout's release, and it is never paid again (`payable_legs` pays no empty key)
            // CACHE-ONLY: the book's rows decide only what this custodian signs next; the chain's owed set moves only by the
            // `Class::ReleaseConfirm` CHAIN-OBJECT queued below and by the key's own release
            let legs: Vec<[u8; 32]> = self.book.settle_deposit_legs(legs);
            if !rebalance {
                let ledger = node.ledger_here(crate::peg::COIN_XMR_ASSET_ID);
                node.queue_own_release(ledger, id, legs.clone(), Vec::new());
            }
            for nf in legs.iter().filter(|_| !rebalance) {
                // CACHE-ONLY: the release recorded here mirrors a payout THIS node's own wallet watched confirm;
                // the burn was applied from `Class::PegOut` long before.
                let outcome = node.settle_reserve_release_observed(nf);
                // DB-375: no nullifier beside the payout txids (that pair IS the USDm↔XMR link).
                eprintln!("[xmr-payout] ⭐ SETTLED — payout {:?} confirmed ({outcome:?})", txids);
                self.book.obligations.remove(nf);
                self.book.locks.remove(nf);
            }
            self.slots.remove(&id);
            self.save();
            notice.settled = true;
            if let Some((pk, sig)) = Self::sign(signer, &notice.statement()) {
                notice.signer_pk = pk;
                notice.sig = sig;
                if let Some(w) = self.broadcast(&notice) {
                    notices.push(w);
                }
            }
        }
        // DB-125 (measured 2026-09-21, run 3): a burn a reorg or a jump takes off this node's selected chain for a
        // while is NOT "no longer owed" — it returns with its block, and the sealed leg it was booked with is the
        // only copy this custodian holds (the destination is blinded on the chain, DB-110). Pruning it on that
        // transient left the redeemer unpaid for good ("holds no sealed leg"). A-F377: only
        // a confirmed transition out of the owed book can retire a peer's payment here.
        let settled: Vec<[u8; 32]> = self
            .book
            .obligations
            .keys()
            .filter(|nf| node.payout_release_final(nf))
            .copied()
            .collect();
        if !settled.is_empty() {
            for nf in settled {
                self.book.obligations.remove(&nf);
                self.book.locks.remove(&nf);
            }
            self.save();
        }
        notices
    }

    /// The poll: settle what confirmed, share this wallet's state, propose when it is this node's turn, re-send
    /// what is in flight.
    pub fn tick(&mut self, node: &mut Node, custody: &CustodyLane, signer: Option<(&[u8], &[u8])>, now_ms: u64) -> Vec<WireMsg> {
        let mut out = Vec::new();
        if now_ms.saturating_sub(self.last_poll_ms) < XMR_PAYOUT_POLL_MS {
            return out;
        }
        self.last_poll_ms = now_ms;
        let Some(rpc) = custody.rpc() else { return out };
        let Some((sid, _address)) = custody.ready_address() else { return out };
        // SAFE AT SCALE: the payout set is THIS custodian's vault (the whole bonded set on a one-vault chain)
        let members = node.custody_set_here();
        if set_id(&members) != sid {
            return out;
        }
        let Some(me) = node.custodian_id() else { return out };
        let k = threshold(members.len()) as usize;
        // CACHE-ONLY: settlement mirrors what THIS node's own wallet saw confirm (F5); the burns were applied
        // from `Class::PegOut`, and the notices it returns only let wallet-less nodes shed relay memory.
        out.extend(self.settle(node, rpc, signer, k));
        // CHAIN-OBJECT: each key was authorized by the `Class::PegIn` object its block carried (`authorize_deposit_release`) and
        // leaves the owed book only by a `Class::ReleaseConfirm` object; this queues only this custodian's own signature.
        self.deposit_keys_tick(node);
        // spec §3g.1: a part for this vault arriving in its own wallet; and the lock of a part whose slot closed leaves (one at
        // most per part, never a growing set — a cash-out's lock stays while its burn is owed).
        // CACHE-ONLY: this custodian's own view of its wallet and its own signing record; the ledgers move only by the
        // `Class::VaultRebalance` and `Class::ReserveCost` objects blocks carry.
        self.check_rebalance_arrival(node, rpc, &sid);
        let here = node.vault_here();
        let part_id = Self::rebalance_leg_id(node, here);
        let before = self.book.locks.len();
        let owed = &self.book.obligations;
        // XMR-DEPOSIT-BOOK: the sweep leg's lock stays while its round is in flight here (one at most per set)
        let sweep_leg = Self::deposit_sweep_leg(&sid);
        let sweeping = self.slots.values().any(|s| s.msg.legs.first() == Some(&sweep_leg));
        self.book.locks.retain(|nf, _| owed.contains_key(nf) || node.peg().release_pending(nf) || Some(*nf) == part_id || (*nf == sweep_leg && sweeping));
        if self.book.locks.len() != before {
            self.save();
        }
        // ⛔ A-F366: a pinned round leaves with the last lock it holds (its legs settled, or no longer owed)
        let (pinned, locks) = (self.pins.len(), &self.book.locks);
        self.pins.retain(|id, p| p.msg.legs.iter().any(|l| locks.get(l) == Some(id)));
        if self.pins.len() != pinned {
            self.save_pins();
        }
        // and a round of this set none of whose legs this node still holds locked to it (the chain's release shed them) leaves its
        // slot: it settled without this node's sight of it
        self.slots.retain(|id, s| s.msg.set_id != sid || s.msg.legs.iter().any(|l| locks.get(l) == Some(id)));
        // A-F360: the proposer signs its own round first, so it proposes only inside the move's half of the cancel's wait
        let part_due = part_id.is_some_and(|id| !self.book.locks.contains_key(&id)) && Self::rebalance_atomic(node, here).is_some() && node.rebalance_send_key(here).is_some() && node.rebalance_move_open(here) && Self::rebalance_set_is_carve_key(node, here, &sid);
        // ⛔ every member shares its multisig state each poll, owed a payout or not: the proposer cannot build (and no member can
        // sign) without every member's state, so one custodian that holds no obligation here held every payout back
        // (MEASURED 2026-11-08, real nodes: node 1 "still needs the other members' multisig state" 45 polls running, node 0
        // silent — it had booked no obligation, and the poll returned before its export).
        if let Err(e) = rpc.refresh() {
            eprintln!("[xmr-payout] this node's wallet did not refresh: {e}");
        }
        // ⭐ XMR-DEPOSIT-BOOK: every poll, this wallet's freezes follow the decider (an unminted deposit's output is held, a
        // minted one's released); what it returns is the sweep's work. A wallet that cannot be judged sweeps nothing.
        let sweepable = match Self::hold_unminted(node, rpc) {
            Ok(h) => h.sweepable,
            Err(e) => {
                eprintln!("[xmr-payout] this wallet's deposit outputs were not judged this poll: {e}");
                BTreeSet::new()
            }
        };
        self.watch_pins(rpc, now_ms);
        let idle = self.book.obligations.is_empty() && self.slots.is_empty() && !part_due && sweepable.is_empty();
        // share this wallet's view of the reserve's outputs with the other members. Monero draws fresh signing nonces at every
        // export, and a transaction set built on an earlier export no longer signs ("This signature was made with stale data:
        // export fresh multisig data"), so the state is exported once and re-shared as is, and exported afresh only when this
        // wallet's outputs moved (its balance or unlocked balance changed: a deposit arrived or matured, a payout spent).
        // Exporting on every poll made almost every proposal stale before its signer reached it (MEASURED 2026-11-08, real
        // nodes: 9 of 9 signatures refused as stale data; the one run that paid had signed inside one poll).
        let state = rpc.balance().ok().map(|(b, u, _)| (b, u));
        let fresh = match (&self.exported, state) {
            (Some((info, at)), Some(now)) if *at == now => Some(Ok(info.clone())),
            (Some((info, _)), None) => Some(Ok(info.clone())),
            _ => None,
        };
        let exported = fresh.unwrap_or_else(|| {
            let r = rpc.export_multisig_info();
            if let (Ok(info), Some(now)) = (&r, state) {
                self.exported = Some((info.clone(), now));
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line to this node's own log, once per change of this custody wallet's
                // outputs; no amount, address, key or member identity.
                eprintln!("[xmr-payout] exported this wallet's multisig state afresh (its outputs moved); it is shared every poll");
            }
            r
        });
        match exported {
            Ok(info) => {
                if let Some((pk, sig)) = Self::sign(signer, &sync_statement(&sid, &info)) {
                    let msg = SyncMsg { set_id: sid, from: me, info, signer_pk: pk, sig };
                    if let Ok(bytes) = postcard::to_allocvec(&msg) {
                        out.push(WireMsg::XmrPayoutSync(bytes));
                    }
                }
            }
            Err(e) => eprintln!("[xmr-payout] this node's wallet exported no multisig state: {e}"),
        }
        // an own proposal that never gathered its signatures was built on state another member has moved past: drop it, so a fresh set is
        // built from the state every member just re-shared. ⛔ A-F365 + A-F366: its locks stay. The set it signed may have reached k
        // elsewhere (the last signer submits it, and its broadcast here can be lost), and a Monero set never expires: a cash-out round is
        // built again under the same id from the same pinned outputs (`XmrPin`), so at most one of its sets lands; a part's move is not
        // built again, and its lock keeps this custodian off the part's cancel until the part's slot closes, as every member's does
        let wait = Self::rebuild_wait_ms(members.len(), k);
        let stale: Vec<[u8; 32]> = self
            .slots
            .iter()
            .filter(|(_, s)| !complete(&s.msg, k) && s.msg.signers.first() == Some(&me) && now_ms.saturating_sub(s.born_ms) >= wait)
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            if self.slots.remove(&id).is_some() {
                eprintln!("[xmr-payout] an own proposal stood {wait} ms short of its signatures — rebuilding it from the members' fresh state");
            }
        }
        out.extend(self.relay_complete(rpc, signer, &sid, &me, k));
        out.extend(self.sign_waiting(node, rpc, signer, &members, &sid, &me, now_ms));
        if idle {
            return out;
        }
        // re-send what is in flight so a member that missed a round hears the latest state, with an own round's announcement of its
        // build beside a later set of it, so a member that missed the announcement admits the build's later sets
        for (id, slot) in &self.slots {
            if let Some(w) = self.broadcast(&slot.msg) {
                out.push(w);
            }
            let announce = self.pins.get(id).filter(|p| p.msg.signers.first() == Some(&me) && p.msg != slot.msg && !complete(&slot.msg, k));
            if let Some(w) = announce.and_then(|p| self.broadcast(&p.msg)) {
                out.push(w);
            }
        }
        if !Self::am_proposer(node) {
            return out;
        }
        // R7, coins first: a vault whose merge is due proposes no cash-out from a wallet the sweep lane is emptying
        if node.own_vault_coins_leaving() {
            return out;
        }
        // spec §3g.1: this vault's part, once the receiving vault consented to its current key — one round, before cash-outs
        let in_flight = part_id.is_some_and(|id| self.slots.values().any(|s| s.msg.legs.first() == Some(&id)));
        if part_due && !in_flight {
            if let (Some(id), Some(key), Some(part)) = (part_id, node.rebalance_send_key(here), Self::rebalance_atomic(node, here)) {
                if let Some((_, dest)) = Self::rebalance_dest(node, here, &key) {
                    let dests = [(dest, part)];
                    out.extend(self.propose_round(node, rpc, &members, sid, me, signer, now_ms, vec![id], Build::Pay(&dests), "the rebalance's Monero move"));
                    return out;
                }
            }
        }
        // ⛔ A-F366: a cash-out round this proposer pinned and no longer holds in flight (dropped stale, or a restart lost its slot) is
        // built again first: the same legs, so the same id, from its own outputs (`round_inputs`); its legs pay in no other round
        // O1-INFINITY-REVIEWED: over this proposer's pinned rounds, each left with its round's last lock
        let again = self.pins.iter().find(|(id, p)| {
            p.msg.set_id == sid && p.msg.signers.first() == Some(&me) && !p.inputs.is_empty() && p.done.is_none() && !self.slots.contains_key(*id) && p.msg.legs.iter().all(|l| node.peg().release_pending(l))
        });
        if let Some((legs, dests)) = again.map(|(_, p)| (p.msg.legs.clone(), p.dests.clone())) {
            out.extend(self.propose_round(node, rpc, &members, sid, me, signer, now_ms, legs, Build::Burns(&dests), "a Monero payout, built again"));
            return out;
        }
        let legs = self.payable_legs(node);
        if legs.is_empty() {
            // ⭐ XMR-DEPOSIT-BOOK: no cash-out due — sweep the minted deposits this wallet holds into the reserve, one round at a
            // time. Cash-outs go first: a sweep's output is locked for Monero's 10 blocks, so it never runs while one is due.
            let sweep_leg = Self::deposit_sweep_leg(&sid);
            let in_flight = self.slots.values().any(|s| s.msg.legs.first() == Some(&sweep_leg));
            if !sweepable.is_empty() && !in_flight {
                if let Ok(main) = rpc.address() {
                    out.extend(self.propose_round(node, rpc, &members, sid, me, signer, now_ms, vec![sweep_leg], Build::Sweep(&main), "a deposit sweep"));
                }
            }
            return out;
        }
        let dests: Vec<(String, u64)> = legs.iter().map(|(_, ob)| (ob.redeem_to.clone(), ob.release_atomic)).collect();
        let leg_ids: Vec<[u8; 32]> = legs.iter().map(|(nf, _)| *nf).collect();
        out.extend(self.propose_round(node, rpc, &members, sid, me, signer, now_ms, leg_ids, Build::Burns(&dests), "a Monero payout"));
        out
    }

    /// Build, sign, lock and offer ONE payout round paying `dests` for `leg_ids` — the cash-out's batch, or a rebalance's
    /// move (spec §3g.1). The founding custodian alone holds a plain wallet (Monero's multisig needs two members): it builds
    /// and relays the payment itself and the same observation rule settles it.
    #[allow(clippy::too_many_arguments)]
    fn propose_round(
        &mut self,
        node: &Node,
        rpc: &WalletRpc,
        members: &[[u8; 32]],
        sid: [u8; 32],
        me: [u8; 32],
        signer: Option<(&[u8], &[u8])>,
        now_ms: u64,
        leg_ids: Vec<[u8; 32]>,
        build: Build<'_>,
        what: &str,
    ) -> Vec<WireMsg> {
        let mut out = Vec::new();
        match rpc.balance() {
            Ok((_bal, _unlocked, import_needed)) if import_needed => {
                eprintln!("[xmr-payout] not proposing yet: this wallet still needs the other members' multisig state");
                return out;
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("[xmr-payout] not proposing: this node's wallet did not answer: {e}");
                return out;
            }
        }
        // ⭐ XMR-DEPOSIT-BOOK: this wallet's freezes follow the decider right before it builds, so its own coin selection never
        // takes an unminted deposit's output (its co-signers would refuse the set: M5)
        let reserve = match Self::hold_unminted(node, rpc) {
            Ok(h) => h.reserve,
            Err(e) => {
                eprintln!("[xmr-payout] not proposing: this wallet's deposit outputs were not judged: {e}");
                return out;
            }
        };
        let legs_atomic: u64 = match &build {
            Build::Pay(dests) | Build::Burns(dests) => dests.iter().map(|d| d.1).sum(),
            Build::Sweep(_) => 0,
        };
        // ⛔ A-F366: a cash-out round of several custodians spends its pinned outputs and only those (`round_inputs`)
        let pinned = match &build {
            Build::Burns(_) if members.len() > 1 => match self.round_inputs(rpc, round_id(&sid, Some(&me), &leg_ids), legs_atomic, now_ms) {
                Ok(x) => Some(x),
                Err(e) => {
                    eprintln!("[xmr-payout] not proposing {what}: {e}");
                    return out;
                }
            },
            _ => None,
        };
        // a sweep takes the minted deposits' outputs only: the reserve's own are held for this one build and released at once,
        // so a cash-out right after never waits on Monero's lock for coins the sweep had no reason to move; a pinned round holds
        // back every output but its own, and its set is made only when every one of them is held
        let tags: Vec<String> = pinned.as_ref().map(|(inputs, _)| inputs.iter().map(|(t, _)| t.clone()).collect()).unwrap_or_default();
        let held_back: Result<Vec<String>, String> = match (&build, &pinned) {
            (Build::Sweep(_), _) => Ok(reserve.iter().filter(|t| rpc.set_frozen(t, true).is_ok()).cloned().collect()),
            (_, Some((_, held))) => Self::hold_back(rpc, held, &tags),
            _ => Ok(Vec::new()),
        };
        let built = match (&build, &held_back) {
            (_, Err(e)) => Err(e.clone()),
            (Build::Pay(dests) | Build::Burns(dests), _) if members.len() == 1 => rpc.transfer_relay(dests),
            (Build::Pay(dests) | Build::Burns(dests), _) => rpc.transfer_multisig(dests),
            (Build::Sweep(dest), _) => rpc.sweep_to(dest, members.len() == 1),
        };
        if let Ok(back) = &held_back {
            Self::let_go(rpc, back);
        }
        if members.len() == 1 {
            let txids: Vec<String> = match built {
                Ok(t) => t.split(',').map(str::to_string).collect(),
                Err(e) => {
                    eprintln!("[xmr-payout] not paying: this node's wallet could not build {what}: {e}");
                    return out;
                }
            };
            let mut msg = PayoutMsg {
                set_id: sid,
                legs: leg_ids,
                txset: String::new(),
                signers: vec![me],
                txids,
                submitted: true,
                settled: false,
                signer_pk: Vec::new(),
                sig: Vec::new(),
                build: 0,
                inputs: Vec::new(),
            };
            if let Some((pk, sig)) = Self::sign(signer, &msg.statement()) {
                msg.signer_pk = pk;
                msg.sig = sig;
            }
            let id = msg.id();
            for nf in &msg.legs {
                self.book.locks.insert(*nf, id);
            }
            self.save();
            // ⛔ A-F366: kept with its transactions, so a restart settles it and never pays its legs again
            if let Build::Burns(dests) = &build {
                self.keep_round(id, &msg, 1, dests, &[]);
            }
            eprintln!("[xmr-payout] ⭐ PAYOUT BROADCAST {:?} ({what}: {} legs, {legs_atomic} atomic, one custodian)", msg.txids, msg.legs.len());
            self.slots.insert(id, Slot { msg, born_ms: now_ms });
            return out;
        }
        let txset = match built {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[xmr-payout] not proposing: this node's wallet could not build {what}: {e}");
                return out;
            }
        };
        // a rebuild of a kept round is its next build, naming the outputs it spends
        let id = round_id(&sid, Some(&me), &leg_ids);
        let build_no = match &pinned {
            Some(_) => self.pins.get(&id).map_or(0, |p| p.msg.build.saturating_add(1)),
            None => 0,
        };
        let mut msg = PayoutMsg {
            set_id: sid,
            legs: leg_ids,
            txset,
            signers: vec![me],
            txids: Vec::new(),
            submitted: false,
            settled: false,
            signer_pk: Vec::new(),
            sig: Vec::new(),
            build: build_no,
            inputs: tags,
        };
        let Some((pk, sig)) = Self::sign(signer, &msg.statement()) else { return out };
        msg.signer_pk = pk;
        msg.sig = sig;
        for nf in &msg.legs {
            self.book.locks.insert(*nf, id);
        }
        self.save();
        // ⛔ A-F366: kept before the set leaves this node, with the outputs every set of this round spends
        if let (Build::Burns(dests), Some((inputs, _))) = (&build, &pinned) {
            self.keep_round(id, &msg, threshold(members.len()) as usize, dests, inputs);
        }
        eprintln!("[xmr-payout] PROPOSING {what}: {} legs, {legs_atomic} atomic", msg.legs.len());
        if let Some(w) = self.broadcast(&msg) {
            out.push(w);
        }
        self.slots.insert(id, Slot { msg, born_ms: now_ms });
        out
    }

    /// A member's exported multisig state arrived; import it into this node's wallet when it is new.
    pub fn on_sync(&mut self, bytes: &[u8], node: &Node, custody: &CustodyLane) -> bool {
        let Some(m) = crate::chain_object::decode_exact::<SyncMsg>(bytes) else { return false };
        if m.info.is_empty() || !signed_by_member(node, &m.from, &m.signer_pk, &m.sig, &sync_statement(&m.set_id, &m.info)) {
            return false;
        }
        // SAFE AT SCALE: a member speaks for ITS OWN vault's wallet (the whole bonded set's on a one-vault chain); every
        // node relays each distinct state once, and only a custodian of THAT vault imports it into its wallet
        let Some(members) = node.custody_vault_of(&m.from) else { return false };
        if m.set_id != set_id(&members) {
            return false;
        }
        let digest = *blake3::hash(m.info.as_bytes()).as_bytes();
        let heard = self.imported.get(&m.from).is_some_and(|d| *d == digest);
        let mine = node.custodian_id().is_some_and(|me| me == m.from);
        if heard || mine {
            return false; // heard already, or this node's own state back through the relay
        }
        // each distinct state is relayed once by every node (one digest per member, overwritten by the next);
        // a custodian imports it into its own wallet first, and a refused import is heard again on the re-send
        self.imported.insert(m.from, digest);
        let in_my_vault = node.custodian_id().is_some_and(|me| members.contains(&me));
        if let Some(rpc) = custody.rpc().filter(|_| in_my_vault) {
            match rpc.import_multisig_info(&[m.info.clone()]) {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a count of outputs this node's own wallet completed, once per distinct member state.
                Ok(n) => eprintln!("[xmr-payout] imported a member's multisig state: {n} output(s) completed"),
                Err(e) => {
                    eprintln!("[xmr-payout] this node's wallet refused a member's multisig state: {e}");
                    self.imported.remove(&m.from);
                }
            }
        }
        true
    }

    /// A payout round arrived. Judge it on this node's own book and wallet; sign when it is this node's turn;
    /// relay it when it is new. Returns (fresh, messages to send).
    pub fn on_payout(&mut self, bytes: &[u8], node: &mut Node, custody: &CustodyLane, signer: Option<(&[u8], &[u8])>) -> (bool, Vec<WireMsg>) {
        let mut out = Vec::new();
        let Some(m) = round_from(bytes) else { return (false, out) };
        // SAFE AT SCALE: this custodian judges and signs the rounds of ITS OWN vault (the whole bonded set on a one-vault
        // chain). A round signed by a custodian of another vault is that vault's business: this node relays it exactly as
        // a node without a wallet does, so every vault's rounds cross the mesh whoever carries them.
        let members = node.custody_set_here();
        let sid = set_id(&members);
        let id = m.id();
        let other_vault = node.custody_vault_of(&crate::pqauth::pubkey_id(&m.signer_pk)).is_some_and(|v| v != members);
        // a node without a custody wallet cannot judge the set: it relays each well-signed round once (a round
        // with more signatures, or the broadcast, is a new round of the same payout) and holds one slot per
        // payout in flight — shed the moment a custodian's settled notice resolves it (relayed once itself)
        let Some(rpc) = custody.rpc().filter(|_| !other_vault) else {
            let from = crate::pqauth::pubkey_id(&m.signer_pk);
            if !signed_by_member(node, &from, &m.signer_pk, &m.sig, &m.statement()) {
                return (false, out);
            }
            if m.settled {
                let resolved = self.slots.remove(&id).is_some();
                return (resolved, out);
            }
            if m.signers.last() != Some(&from) {
                return (false, out);
            }
            let k = threshold(members.len()) as usize;
            let newer = self.slots.get(&id).is_none_or(|s| supersedes(&m, &s.msg, k));
            if newer {
                self.slots.insert(id, Slot { msg: m, born_ms: self.last_poll_ms });
            }
            return (newer, out);
        };
        if m.settled {
            return (false, out); // a custodian settles on its own wallet's observation only (F5)
        }
        let Some((want, inputs)) = self.verify(&m, node, rpc, &members, &sid) else { return (false, out) };
        let k = threshold(members.len()) as usize;
        if self.slots.get(&id).is_some_and(|s| !supersedes(&m, &s.msg, k)) {
            return (false, out);
        }
        for nf in &m.legs {
            self.book.locks.insert(*nf, id);
        }
        self.save();
        if !m.inputs.is_empty() {
            self.keep_round(id, &m, k, &want, &inputs);
        }
        self.slots.insert(id, Slot { msg: m, born_ms: self.last_poll_ms });
        out.extend(self.sign_held(node, rpc, signer, &members, id, self.last_poll_ms));
        (true, out)
    }

    /// ⛔ A-F370 — sign the set of round `id` this node holds, once its place in the signing order has come (`signing_rank`; each
    /// later place [`XMR_SKIP_MS`] after this node first held the set): with every output but the round's named ones held back, so
    /// Monero refuses a set spending another (M5), and the unminted deposits' outputs held as always (⭐ XMR-DEPOSIT-BOOK). The k-th
    /// signature relays it; the signed set is offered to every member. ⛔ A-F366: a refusal keeps the lock — a rebuilt set of the
    /// round spends the same outputs, and a node that restarted cannot tell a set it never signed from one it signed before.
    fn sign_held(&mut self, node: &Node, rpc: &WalletRpc, signer: Option<(&[u8], &[u8])>, members: &[[u8; 32]], id: [u8; 32], now_ms: u64) -> Vec<WireMsg> {
        let mut out = Vec::new();
        let k = threshold(members.len()) as usize;
        let (Some(me), Some(slot)) = (node.custodian_id(), self.slots.get(&id)) else { return out };
        let due = Self::signing_rank(members, &slot.msg.signers, &me).is_some_and(|r| now_ms.saturating_sub(slot.born_ms) >= r as u64 * XMR_SKIP_MS);
        if !due || complete(&slot.msg, k) || slot.msg.signers.len() >= k {
            return out;
        }
        let mut msg = slot.msg.clone();
        let signed = Self::hold_unminted(node, rpc).and_then(|_| rpc.held_outputs()).and_then(|held| {
            let back = if msg.inputs.is_empty() { Vec::new() } else { Self::hold_back(rpc, &held, &msg.inputs)? };
            let r = rpc.sign_multisig(&msg.txset);
            Self::let_go(rpc, &back);
            r
        });
        let (set, hashes) = match signed {
            Ok(x) => x,
            Err(e) => {
                eprintln!("[xmr-payout] this node's wallet did not sign the payout: {e}");
                return out;
            }
        };
        msg.txset = set;
        msg.signers.push(me);
        msg.txids = hashes;
        eprintln!("[xmr-payout] SIGNED payout {}… ({} of {} signatures)", h32(&id), msg.signers.len(), k);
        if msg.signers.len() >= k {
            match rpc.submit_multisig(&msg.txset) {
                Ok(hashes) => {
                    msg.txids = hashes;
                    msg.submitted = true;
                    eprintln!("[xmr-payout] ⭐ PAYOUT BROADCAST {:?} ({} legs)", msg.txids, msg.legs.len());
                }
                Err(e) => eprintln!("[xmr-payout] the signed payout did not relay from this node: {e} — every member holding the complete set relays it"),
            }
        }
        if let Some((pk, sig)) = Self::sign(signer, &msg.statement()) {
            msg.signer_pk = pk;
            msg.sig = sig;
        }
        if !msg.inputs.is_empty() && complete(&msg, k) {
            let (dests, inputs) = self.pins.get(&id).map(|p| (p.dests.clone(), p.inputs.clone())).unwrap_or_default();
            self.keep_round(id, &msg, k, &dests, &inputs);
        }
        if let Some(w) = self.broadcast(&msg) {
            out.push(w);
        }
        self.slots.insert(id, Slot { msg, born_ms: now_ms });
        out
    }

    /// ⛔ A-F370 — every set of this custody set this node holds and has not signed, signed once its place has come since (the
    /// members before it in the order did not sign).
    #[allow(clippy::too_many_arguments)]
    fn sign_waiting(&mut self, node: &Node, rpc: &WalletRpc, signer: Option<(&[u8], &[u8])>, members: &[[u8; 32]], sid: &[u8; 32], me: &[u8; 32], now_ms: u64) -> Vec<WireMsg> {
        let k = threshold(members.len()) as usize;
        // O1-INFINITY-REVIEWED: over the rounds in flight in this custody set
        let waiting: Vec<[u8; 32]> = self.slots.iter().filter(|(_, s)| s.msg.set_id == *sid && !complete(&s.msg, k) && !s.msg.signers.contains(me)).map(|(id, _)| *id).collect();
        waiting.into_iter().flat_map(|id| self.sign_held(node, rpc, signer, members, id, now_ms)).collect()
    }

    /// ⛔ A-F368 — a complete set this node holds that its wallet knows neither on the chain nor in the pool (the member that completed
    /// it could not relay it, or restarted): relayed from this node's own wallet. It is one transaction, so relaying it again lands
    /// it at most once; this node offers it relayed only as its last signer (the one whose signature the set carries).
    fn relay_complete(&mut self, rpc: &WalletRpc, signer: Option<(&[u8], &[u8])>, sid: &[u8; 32], me: &[u8; 32], k: usize) -> Vec<WireMsg> {
        let mut out = Vec::new();
        // O1-INFINITY-REVIEWED: over the rounds in flight in this custody set
        // ⛔ A-F373: a round that names its outputs is relayed until one of them reads spent here, whatever its last signer said
        // of it (a false "submitted" with another payout's id would leave it unrelayed); another, until it is submitted or this
        // wallet knows a transaction it names
        let due: Vec<[u8; 32]> = self.slots.iter().filter(|(_, s)| s.msg.set_id == *sid && (!s.msg.submitted || !s.msg.inputs.is_empty()) && complete(&s.msg, k)).map(|(id, _)| *id).collect();
        let mut held: Option<Vec<crate::xmr_rpc::HeldOutput>> = None;
        for id in due {
            let out_already = match self.pins.get(&id).filter(|p| !p.inputs.is_empty()) {
                Some(p) => {
                    if held.is_none() {
                        held = rpc.held_outputs().ok();
                    }
                    held.as_deref().is_none_or(|h| p.inputs.iter().any(|(t, _)| h.iter().any(|o| o.spent && o.out_id.as_deref() == Some(t.as_str()))))
                }
                None => self.slots.get(&id).is_some_and(|s| s.msg.txids.iter().any(|t| matches!(rpc.tx_confirmations(t), Ok(Some(_))))),
            };
            let Some(slot) = self.slots.get_mut(&id) else { continue };
            if out_already {
                continue;
            }
            let hashes = match rpc.submit_multisig(&slot.msg.txset) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("[xmr-payout] a complete set did not relay from this node: {e}");
                    continue;
                }
            };
            eprintln!("[xmr-payout] ⭐ PAYOUT BROADCAST {hashes:?} (a complete set relayed again)");
            if slot.msg.signers.last() != Some(me) {
                continue;
            }
            slot.msg.txids = hashes;
            slot.msg.submitted = true;
            if let Some((pk, sig)) = Self::sign(signer, &slot.msg.statement()) {
                slot.msg.signer_pk = pk;
                slot.msg.sig = sig;
            }
            let msg = slot.msg.clone();
            if !msg.inputs.is_empty() {
                let (dests, inputs) = self.pins.get(&id).map(|p| (p.dests.clone(), p.inputs.clone())).unwrap_or_default();
                self.keep_round(id, &msg, k, &dests, &inputs);
            }
            if let Some(w) = self.broadcast(&msg) {
                out.push(w);
            }
        }
        out
    }

    /// ⛔ A-F367 — every recorded round's outputs as this wallet reads them this poll: a member admits other outputs for a round
    /// only once its own wallet has read them spent by another transaction for Monero's final depth (`inputs_ok`). From then on
    /// none of the round's sets can land (their outputs are spent), so they leave this node, a complete one too: its proposer
    /// builds the round again from other outputs and every member admits that build. A round whose kept complete set's own
    /// transaction this wallet knows landed: its outputs are its own spend, never another's, so they never read gone (no member
    /// admits other outputs for it, `inputs_ok`), and it settles.
    fn watch_pins(&mut self, rpc: &WalletRpc, now_ms: u64) {
        if !self.pins.values().any(|p| !p.inputs.is_empty()) {
            return;
        }
        let held = match rpc.held_outputs() {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[xmr-payout] this node's wallet did not list its outputs for the rounds it keeps: {e}");
                return;
            }
        };
        // O1-INFINITY-REVIEWED: over the rounds in flight in this custody set
        let ids: Vec<[u8; 32]> = self.pins.keys().copied().collect();
        for id in ids {
            self.watch_pin(&id, &held, now_ms);
            let Some(p) = self.pins.get(&id) else { continue };
            let landed = p.done.iter().flat_map(|d| d.txids.iter()).any(|t| matches!(rpc.tx_confirmations(t), Ok(Some(_))));
            if landed {
                if self.pins.get_mut(&id).is_some_and(|p| p.gone_since_ms.take().is_some()) {
                    self.save_pins();
                }
                continue;
            }
            if !Self::pin_dead(p, now_ms) {
                continue;
            }
            let had = self.slots.remove(&id).is_some();
            if self.pins.get_mut(&id).is_some_and(|p| p.done.take().is_some()) {
                self.save_pins();
            }
            if had {
                eprintln!("[xmr-payout] a round's outputs read spent by another transaction past Monero's final depth — its sets can never land; it is built again from other outputs");
            }
        }
    }
}

#[cfg(all(test, feature = "pins-core"))]
mod tests {
    use super::*;

    #[test]
    fn the_signing_order_is_the_unsigned_members_rotated_past_the_last_signer() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        let members = [a, b, c];
        assert_eq!(XmrPayoutLane::signing_rank(&members, &[b], &c), Some(0));
        assert_eq!(XmrPayoutLane::signing_rank(&members, &[b], &a), Some(1));
        assert_eq!(XmrPayoutLane::signing_rank(&members, &[b, c], &a), Some(0));
        assert_eq!(XmrPayoutLane::signing_rank(&members, &[c], &a), Some(0));
        assert_eq!(XmrPayoutLane::signing_rank(&members, &[c], &c), None);
        assert_eq!(XmrPayoutLane::signing_rank(&members, &[a, b, c], &a), None);
        assert_eq!(XmrPayoutLane::signing_rank(&members, &[], &a), None);
    }

    #[test]
    fn a_payout_message_round_trips_and_its_id_is_stable_across_signing_rounds() {
        let mut m = PayoutMsg {
            set_id: [7u8; 32],
            legs: vec![[1u8; 32], [2u8; 32]],
            txset: "abcd".into(),
            signers: vec![[9u8; 32]],
            txids: vec![],
            submitted: false,
            settled: false,
            signer_pk: vec![1, 2, 3],
            sig: vec![4, 5, 6],
            build: 0,
            inputs: vec![],
        };
        let id0 = m.id();
        let bytes = postcard::to_allocvec(&m).expect("encodes");
        let back: PayoutMsg = postcard::from_bytes(&bytes).expect("decodes");
        assert_eq!(back, m);
        m.signers.push([8u8; 32]);
        m.txset = "abcdef".into();
        m.submitted = true;
        assert_eq!(m.id(), id0, "another signature does not make it another payout");
        let mut other = m.clone();
        other.legs.push([3u8; 32]);
        assert_ne!(other.id(), id0);
    }

    /// DB-341: the lane's two files sit in THIS node's state directory under its own lane tag, and the rebalance moves' cost
    /// evidence is its own file, never the book (a write of one never overwrites the other).
    /// TWO-PARTY-REVIEWED: one node's own files; the second party (another node on the same machine) is what the lane tag keeps apart.
    #[test]
    fn db341_the_rebalance_costs_sit_beside_the_book_never_in_it() {
        let (r, b) = (rebalance_costs_path(), book_path());
        let dir = crate::persist::state_dir();
        assert_eq!(r.parent(), Some(dir.as_path()), "the rebalance costs are this node's own");
        assert_eq!(b.parent(), Some(dir.as_path()), "the book is this node's own");
        let tag = crate::persist::lane_file_tag();
        assert_eq!(r.file_name().and_then(|f| f.to_str()), Some(format!("xmr-rebalance-{tag}.bin").as_str()));
        assert_ne!(r, b, "⛔ the rebalance costs would overwrite the book");
    }

    fn deposit_row(release_atomic: u64, burn_height: u64) -> XmrObligation {
        XmrObligation { release_atomic, redeem_to: "dest".into(), burn_height, pay_after: 0, deposit: true, booked_xmr_height: 0 }
    }

    /// ⭐ A-F244: a confirmed payout that paid a refund turns its deposit key EMPTY and served (never paid again, never inside
    /// the payout's own release, its lock dropped), and every burn it paid stays in the release.
    #[test]
    fn af244_a_paid_refund_leaves_the_payout_release_as_an_empty_served_key() {
        let (burn, refund, mint_key) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let mut book = XmrBook::default();
        book.obligations.insert(burn, XmrObligation { release_atomic: 500, redeem_to: "r".into(), burn_height: 4, pay_after: 0, deposit: false, booked_xmr_height: 0 });
        book.obligations.insert(refund, deposit_row(900, 4));
        book.obligations.insert(mint_key, deposit_row(0, 4));
        book.locks.insert(burn, [9u8; 32]);
        book.locks.insert(refund, [9u8; 32]);
        let released = book.settle_deposit_legs(vec![burn, refund]);
        assert_eq!(released, vec![burn], "⛔ A-F244: a deposit key rode a payout's release (or a burn was dropped from it)");
        let ob = &book.obligations[&refund];
        assert_eq!(ob.release_atomic, 0, "⛔ A-F244: a paid refund still owes Monero — the next round would pay it twice");
        assert_eq!(ob.booked_xmr_height, 1, "the paid refund's hold is served by its ten-deep payout");
        assert!(!book.locks.contains_key(&refund) && book.locks.contains_key(&burn));
        // the confirmed refund is due at once (its hold is served); a mint's key is not until the daemon has moved ten blocks
        assert_eq!(book.deposit_key_due(&refund, 10, Some(100)), Some((true, false)));
        assert_eq!(book.deposit_key_due(&burn, 10, Some(100)), None, "a burn is never an empty deposit key");
    }

    /// ⭐ A-F244: an empty deposit key waits for its deposit's block to be payout-final and for this custodian's own daemon to
    /// be `XMR_SPEND_LOCK_BLOCKS` past the hold's start; with no daemon answer nothing is confirmed early.
    #[test]
    fn af244_an_empty_deposit_key_is_due_only_after_finality_and_the_monero_hold() {
        let key = [5u8; 32];
        let mut book = XmrBook::default();
        book.obligations.insert(key, deposit_row(0, 20));
        assert_eq!(book.deposit_key_due(&key, 19, Some(100)), Some((false, false)), "⛔ due before its deposit was payout-final");
        assert_eq!(book.obligations[&key].booked_xmr_height, 0, "the hold starts only at finality");
        assert_eq!(book.deposit_key_due(&key, 20, None), Some((false, false)), "⛔ due with no daemon answer");
        assert_eq!(book.deposit_key_due(&key, 20, Some(100)), Some((false, true)), "the hold starts at the first height read");
        let lock = crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS;
        assert_eq!(book.deposit_key_due(&key, 20, Some(100 + lock - 1)), Some((false, false)), "⛔ due before the Monero hold");
        assert_eq!(book.deposit_key_due(&key, 20, Some(100 + lock)), Some((true, false)));
        // a refund still owed is never an empty key
        book.obligations.insert([6u8; 32], deposit_row(700, 1));
        assert_eq!(book.deposit_key_due(&[6u8; 32], 20, Some(1_000)), None, "⛔ a refund still owed was confirmed empty");
    }

    /// A real Monero address of the network this process pays on (network byte, two keys, Keccak checksum).
    fn xmr_addr(seed: u8) -> String {
        use sha3::Digest;
        let mut payload = vec![crate::bridge::xmr_net_byte()];
        payload.extend_from_slice(&[seed; 64]);
        let check = sha3::Keccak256::digest(&payload);
        payload.extend_from_slice(&check[..4]);
        crate::bridge::cn_base58_encode(&payload)
    }

    /// ⭐ XMR-DEPOSIT-BOOK — THE ONE DECIDER: an output with no payment id is the reserve's and may be spent; an output paid to
    /// an integrated address of THIS wallet's main address is the deposit of that address's id and may be spent only once the
    /// chain holds it minted; a payment id no deposit address carries may never be. RED if the decider read a deposit by any
    /// id but the one `Node::xmr_reserve_address_for_nonce` issues (`deposit_id_for_reserve_address` of the integrated address).
    #[test]
    fn xmr_deposit_book_an_output_may_be_spent_only_as_the_reserve_or_a_minted_deposit() {
        let main = xmr_addr(7);
        let pid = [0x5au8; 8];
        let addr = crate::bridge::xmr_integrated_address(&main, &pid).expect("an integrated address of this network");
        let dep = crate::peg::deposit_id_for_reserve_address(&addr);
        let pid_hex = crate::btc_tx::hex(&pid);
        assert_eq!(XmrPayoutLane::deposit_of_output("", &main), Ok(None), "change (no record) is the reserve's");
        assert_eq!(XmrPayoutLane::deposit_of_output("0000000000000000", &main), Ok(None), "a plain transfer is the reserve's");
        assert_eq!(XmrPayoutLane::deposit_of_output(&pid_hex, &main), Ok(Some(dep)), "⛔ a deposit output was read under another deposit id");
        assert_eq!(XmrPayoutLane::deposit_of_output("00ff", &main), Err(()), "a payment id no deposit address carries is unreadable");
        let none = |_: &[u8; 32]| false;
        let only = |d: &[u8; 32]| *d == dep;
        assert!(XmrPayoutLane::output_may_spend("0000000000000000", &main, &none), "the reserve may be spent");
        assert!(!XmrPayoutLane::output_may_spend(&pid_hex, &main, &none), "⛔ an UNMINTED deposit's output may be spent: one proposer could take it");
        assert!(XmrPayoutLane::output_may_spend(&pid_hex, &main, &only), "a minted deposit's output may be swept");
        assert!(!XmrPayoutLane::output_may_spend("00ff", &main, &|_| true), "⛔ an unreadable payment id may be spent");
        let other_main = xmr_addr(8);
        assert!(!XmrPayoutLane::output_may_spend(&pid_hex, &other_main, &only), "⛔ the deposit id did not bind the wallet's own main address");
    }

    /// ⭐ A-F244 — THE LANE ITSELF, on a node and a Monero daemon: `payable_legs` pays a payout-final burn and a refund still owed,
    /// and never a burn not yet final, a mint's empty key, or a refund ALREADY PAID (its key emptied by `settle_deposit_legs`, its
    /// destination still in the row: paying it again would send the reserve's Monero twice); `deposit_keys_tick` releases each
    /// empty key by its own release (txid = the key, one key, nothing swept) only once this custodian's daemon is
    /// `XMR_SPEND_LOCK_BLOCKS` past the hold's start, sheds a key the chain has released, and the book on disk says the same
    /// after a restart. RED without the A-F244 `release_atomic > 0` filter in `payable_legs` (the paid refund is a leg again).
    /// TWO-PARTY-REVIEWED: one custodian's own lane over its own node and its own daemon (the simulated Monero behind
    /// `DaemonRpc::from_env`); the second party, the chain that releases the key, is the node's own peg ledger here, and the
    /// two installs and two nodes are `net:ui-live-xmr-exit`'s.
    #[test]
    fn af244_the_lane_pays_no_empty_key_releases_each_after_its_hold_and_sheds_what_the_chain_released() {
        let _serial = crate::xmr_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("af244-xmr-lane-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temp datadir");
        crate::params::set_canon_live_for_test(Some(true));
        let sim = crate::xmr_sim::install(crate::xmr_sim::SimMonero::new(244));
        crate::persist::with_thread_node_files_for_test(Some((dir.clone(), 47_244)), || {
            let mut node = Node::new(crate::block::genesis_block()).expect("a genesis node");
            let (burn, late) = ([0xb1u8; 32], [0xb2u8; 32]);
            let (refund_dep, repaid_dep, mint_dep) = ([0xd1u8; 32], [0xd2u8; 32], [0xd3u8; 32]);
            let refund_key = crate::peg::deposit_release_key(&refund_dep);
            let repaid_key = crate::peg::deposit_release_key(&repaid_dep);
            let mint_key = crate::peg::deposit_release_key(&mint_dep);
            {
                let peg = node.peg_mut_for_test();
                assert!(peg.force_spent_burn_for_audit(burn) && peg.force_spent_burn_for_audit(late));
                for d in [&refund_dep, &repaid_dep, &mint_dep] {
                    peg.authorize_deposit_release(d);
                }
            }
            let home = xmr_addr(7);
            assert!(crate::bridge::xmr_address_net(&home) == Some(crate::bridge::xmr_net_byte()), "PRECONDITION: an address of this network");
            let mut lane = XmrPayoutLane::new();
            assert!(lane.book.obligations.is_empty(), "PRECONDITION: a fresh datadir holds no book");
            let final_h = node.payout_final_height();
            lane.book_obligation(&node, burn, 5_000, home.clone(), final_h, 0);
            lane.book_obligation(&node, late, 5_000, home.clone(), final_h + 9, 0);
            let key_row = |key, release_atomic, refund_to: &str| crate::peg_attest::DepositKeyEvent { key, release_atomic, refund_to: refund_to.into(), burn_height: final_h };
            lane.book_deposit_key(&node, key_row(refund_key, 7_000, &home));
            lane.book_deposit_key(&node, key_row(repaid_key, 6_000, &home));
            lane.book_deposit_key(&node, key_row(mint_key, 0, ""));
            assert_eq!(lane.book.obligations.len(), 5, "PRECONDITION: every row the chain says is owed was booked");
            // the repaid refund: a confirmed payout paid it (its key is empty and served, its destination still in the row)
            assert!(lane.book.settle_deposit_legs(vec![repaid_key]).is_empty());
            assert_eq!(lane.book.obligations[&repaid_key].redeem_to, home, "PRECONDITION: the paid refund keeps its destination");
            let legs: BTreeSet<[u8; 32]> = lane.payable_legs(&node).into_iter().map(|(nf, _)| nf).collect();
            assert!(!legs.contains(&repaid_key), "⛔ A-F244: a refund already paid is a payout leg again — the reserve's Monero would leave twice");
            assert!(!legs.contains(&mint_key), "⛔ A-F244: a mint's empty key is a payout leg");
            assert!(!legs.contains(&late), "⛔ a burn not yet payout-final is a payout leg");
            assert_eq!(legs, BTreeSet::from([burn, refund_key]), "a payout-final burn and a refund still owed are the legs");
            // the holds: the paid refund's is served by its payout (it starts at height 1); the mint key's starts at the daemon height
            // read once its deposit is payout-final
            let lock = crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS;
            sim.chain().mine(4); // the daemon stands past height 1, so the two holds end at different heights
            let h0 = sim.chain().block_count();
            lane.deposit_keys_tick(&mut node);
            assert_eq!(lane.book.obligations[&mint_key].booked_xmr_height, h0, "the mint key's hold starts at the daemon's height");
            let repaid_due = 1 + lock;
            assert!(1 < h0 && h0 < repaid_due, "PRECONDITION: the daemon stands between the two holds' starts and the served hold's end");
            assert!(node.release_own_pending.is_empty(), "⛔ a key was released before its Monero hold");
            sim.chain().mine(repaid_due - 1 - h0);
            lane.deposit_keys_tick(&mut node);
            assert!(node.release_own_pending.is_empty(), "⛔ released one block short of the hold");
            sim.chain().mine(1);
            lane.deposit_keys_tick(&mut node);
            let ledger = node.ledger_here(crate::peg::COIN_XMR_ASSET_ID);
            assert_eq!(node.release_own_pending, vec![(ledger, repaid_key, vec![repaid_key], Vec::new())], "the paid refund's key leaves by its own release, one key, nothing swept");
            // TWO-PARTY-REVIEWED: one guard of the simulated chain at a time (a second `chain()` inside the call deadlocked)
            let to_mint_due = h0 + lock - sim.chain().block_count();
            sim.chain().mine(to_mint_due);
            lane.deposit_keys_tick(&mut node);
            assert!(node.release_own_pending.iter().any(|r| *r == (ledger, mint_key, vec![mint_key], Vec::new())), "the mint key leaves after its own hold");
            assert!(node.release_own_pending.iter().all(|(_, k, _, _)| *k == repaid_key || *k == mint_key), "⛔ a key with Monero still owed, or a burn, was released by the key tick");
            // the chain releases both keys: the next tick sheds them; the refund still owed and the burns stay
            node.peg_mut_for_test().mark_released(repaid_key);
            node.peg_mut_for_test().mark_released(mint_key);
            lane.deposit_keys_tick(&mut node);
            let kept: BTreeSet<[u8; 32]> = lane.book.obligations.keys().copied().collect();
            assert_eq!(kept, BTreeSet::from([burn, late, refund_key]), "⛔ a released key stayed in the book, or a row still owed was shed");
            // a restart reads the same book
            let again = XmrPayoutLane::new();
            assert_eq!(again.book.obligations.keys().copied().collect::<BTreeSet<_>>(), kept, "⛔ the book on disk is not the book the lane kept");
        });
        crate::params::set_canon_live_for_test(None);
        drop(sim);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A-F280: a reclaimed deposit whose refund the chain still owes is NOT swept (its output pays the refund); once the
    /// refund is released it is, like any minted deposit; a minted deposit with no reclaim is swept at Monero's lock.
    /// TWO-PARTY-REVIEWED: one node's own peg ledger read by its own lane; no second party is involved in the rule.
    #[test]
    fn af280_a_reclaimed_deposit_is_not_swept_while_its_own_refund_is_still_owed() {
        let lock = crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS;
        let mut peg = crate::peg::PegLedger::new(15_000);
        let reclaimed = [0xA2u8; 32];
        let minted = [0xB3u8; 32];
        let owed = |p: &crate::peg::PegLedger, d: &[u8; 32]| p.release_pending(&crate::peg::deposit_release_key(d));
        // CALIBRATION: before any reclaim, both deposits past the lock are swept
        assert!(XmrPayoutLane::deposit_sweepable(true, lock, owed(&peg, &reclaimed)), "⛔ calibration: a minted deposit past the lock was not swept");
        peg.authorize_deposit_release(&reclaimed);
        assert!(owed(&peg, &reclaimed), "⛔ calibration: the booked reclaim is not read as owed");
        assert!(
            !XmrPayoutLane::deposit_sweepable(true, lock + 20, owed(&peg, &reclaimed)),
            "⛔ A-F280: a reclaimed deposit was swept while its own refund was still owed — the refund then waits behind the swept output's lock"
        );
        assert!(XmrPayoutLane::deposit_sweepable(true, lock, owed(&peg, &minted)), "⛔ a minted deposit with no reclaim stopped being swept");
        assert!(!XmrPayoutLane::deposit_sweepable(true, lock - 1, owed(&peg, &minted)), "⛔ a deposit under Monero's lock was swept");
        assert!(!XmrPayoutLane::deposit_sweepable(false, lock, owed(&peg, &minted)), "⛔ a deposit the chain does not let custody spend was swept");
        peg.mark_released(crate::peg::deposit_release_key(&reclaimed));
        assert!(XmrPayoutLane::deposit_sweepable(true, lock, owed(&peg, &reclaimed)), "⛔ a reclaimed deposit stayed out of the sweep after its refund was released");
    }

    /// PILLAR 11 (S-UNTESTED, lane speed5-tests, 2026-12-10): `propose_round` proposes NOTHING from a wallet that is not ready —
    /// one that still needs the other members' multisig state (`multisig_import_needed`), and one that does not answer: no
    /// message leaves, no slot is held, so no co-signer is ever handed a set built from a stale or unread wallet. A loopback
    /// wallet answers `get_balance` and counts it. The proposal from a ready wallet is the xmr-exit check.
    /// TWO-PARTY-REVIEWED: one proposer's refusal; the co-signers' side is the xmr-exit check.
    /// LOCAL-STORAGE-REQUIRED: a genesis node's own temp datadir, nothing read back as authority
    /// bound: one genesis node's files and one answer under 200 bytes, removed when the test ends
    #[test]
    fn a_wallet_that_is_not_ready_proposes_no_payout_round() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("usdm_xmr_propose_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        crate::persist::with_thread_node_files_for_test(Some((dir.clone(), 47_305)), || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
            let url = format!("http://{}", listener.local_addr().expect("its address"));
            let server = std::thread::spawn(move || {
                let Ok((mut s, _)) = listener.accept() else { return false };
                let mut buf = [0u8; 4096];
                let asked = s.read(&mut buf).map(|n| String::from_utf8_lossy(&buf[..n]).contains("get_balance")).unwrap_or(false);
                let body = r#"{"jsonrpc":"2.0","id":"0","result":{"balance":5000,"unlocked_balance":5000,"multisig_import_needed":true}}"#;
                asked && write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).is_ok()
            });
            let node = Node::new(crate::block::genesis_block()).expect("a genesis node");
            let mut lane = XmrPayoutLane::new();
            let dests = vec![("an address".to_string(), 1_000u64)];
            let me = [1u8; 32];
            let rpc = WalletRpc::at(&url).expect("a loopback wallet");
            let out = lane.propose_round(&node, &rpc, &[me], [7; 32], me, None, 1_000, vec![[2; 32]], Build::Pay(&dests), "a test payout");
            assert!(server.join().expect("the wallet ends"), "CALIBRATION: the wallet was asked its balance and answered");
            assert!(out.is_empty(), "⛔ a wallet still needing the members' multisig state proposed a round");
            let gone = WalletRpc::at(&url).expect("the same wallet, now closed");
            let out = lane.propose_round(&node, &gone, &[me], [7; 32], me, None, 1_000, vec![[2; 32]], Build::Pay(&dests), "a test payout");
            assert!(out.is_empty(), "⛔ a wallet that did not answer proposed a round");
            assert!(lane.slots.is_empty(), "⛔ a refused proposal held a slot");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
