// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! What `node` and the transport stack take from the runtime: the ingest and graft meters, the catch-up depth, the small-round ring and four pure page helpers.
//!
//! THE NODE CRATE SPLIT (docs/NODE-CRATE-SPLIT-DEEP-AUDIT-20261129.md): these items lived in `node_runtime.rs`. `node` and the
//! transport stack need them, and those sit in the crate BELOW the runtime and the RPC (`usdm-node-core`), which declares this
//! file AS `node_runtime`. `node_runtime.rs` re-exports it, so every path that named them still does. Nothing here was rewritten.
#![allow(unused_imports)]

use crate::block::Block;
use crate::hash::Hash32;
use crate::mempool::{MempoolError, PqTx};
use crate::node::Node;
use crate::protocol::WireMsg;
use crate::relay::RelayOutcome;
use crate::site::SiteGossip;
use crate::sync::AdoptOutcome;
use crate::transport::{CellChannel, CellTransport};
use crate::validator::VoteCert;

/// ⭐ PERMANENT INGEST PHASE PROBES — CUMULATIVE ms per phase of `Node::ingest_block` + a completed-
/// ingest counter, so ONE get_info read yields the per-phase average. MEASURED need 2026-08-23: one
/// ingested Block held the rt lock 1,123-1,732ms and that hold is the cross-merge ceiling by
/// arithmetic (0.72 blocks/s produced × ~1.3s hold ≈ the full lock), but nothing said WHERE inside
/// ingest the time went — the same blindness the produce-side probes ended (graft 2,434→35ms once
/// the stamp was seen). Phases: VERIFY (pow + settlement + nf-carrier + captures, pure per block),
/// GRAFT (relay.receive consensus+DAG), APPLY (record/tags/unspent/bond/nf-advance loop), SAVE
/// (autosave). Same class as the PRODUCE_* probes above: fixed-width counters of this node's OWN
/// scheduler; never a note, amount, key, owner or peer datum; no term in height, blocks or notes.
pub static ING_BLOCKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static ING_VERIFY_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Blocks verified off-lock (DB-70: the divisor of the average the `[preverify]` line reports).
pub static ING_VERIFY_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Sub-phases of ING_VERIFY_MS (same probe class): pow-bind verify / settlement-aggregate verify. MEASURED offline 2026-08-23: pow verify alone = 34.5ms, so ~515ms of
/// the live 519-574ms verify phase was unattributed — these name it on real gossiped blocks.
pub static ING_POW_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static ING_SETTLE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Gossiped Blocks that failed to postcard-decode on the pre-verifier worker (the old in-arm
/// `block_decode_fails` counter, moved with the decode). Same rate-limited [gossip-decode] line.
pub static ING_DECODE_FAILS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static ING_GRAFT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static ING_APPLY_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// ⭐ ORPHAN-PARK-COST (lane livewedge, 2026-11-26, docs/UX-DEEP-AUDIT-20261126.md U16): the LAST preverified ingest's two
/// stages no other stamp covers. Read by `[apply-slow]` only: (a) body rehydration + owed-span placement, (b) the relay's own
/// receive (structural + contextual checks, buffering, the cascade). MEASURED why: parked blocks held the lock 376 times, up to
/// 34.6 s, while the pre-receive span (≤ 143 ms) and the post-graft apply (≤ 941 ms) each log their own share.
/// DIGITAL-CASH-PRIVACY-REVIEWED: two durations of this node's own scheduler; no note, amount, key or owner.
pub static ING_STAGE_HYDRATE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// ⭐ A-F213F HYDRATE SPLIT (lane eco, 2026-12-07): the LAST rehydrate's parts, in ms — [0] the pool derive (`block_spendable_note_blobs`:
/// the mint-authority door per framed tx), [1] the credit set's carried notes (`credit_set_iter`), [2] the seed note and the note
/// roots, [3] the owed fold-span placement. Read by `[apply-slow]` only. MEASURED why (lap 16's plain rig, fd13, node 0): 93 slow
/// applies held the lock 159.0 s, 126.3 s of it in "hydrate+owed" (max 5,497 ms of a 6,619 ms apply), and no stamp split it.
/// DIGITAL-CASH-PRIVACY-REVIEWED: four durations of this node's own scheduler; no note, amount, key or owner.
pub static ING_STAGE_HYDRATE_PARTS: [std::sync::atomic::AtomicU64; 4] = [const { std::sync::atomic::AtomicU64::new(0) }; 4];

pub static ING_STAGE_RECEIVE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// ⭐ A-F213G APPLY TAIL (lane eco, 2026-12-07): the LAST preverified ingest's tail, in ms — [0] the post-graft apply's phases (the
/// total `[apply-phase]` prints past 100 ms), [1] the checkpoint save, [2] the fold the apply runs at its end. Zeroed when an apply
/// starts, so an apply that returns before its tail reads 0 there. Read by `[apply-slow]` only. MEASURED why (lap 16f's plain rig,
/// fd16, node 1): applies held the lock 7,662 ms (hydrate+owed 211 ms) and 5,319 ms (0 ms) with no `[apply-phase]` line; the rest
/// stood in no stage any stamp named.
/// DIGITAL-CASH-PRIVACY-REVIEWED: three durations of this node's own scheduler; no note, amount, key or owner.
pub static ING_STAGE_TAIL_MS: [std::sync::atomic::AtomicU64; 3] = [const { std::sync::atomic::AtomicU64::new(0) }; 3];

pub static ING_SAVE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Stage counters for the INLINE produce path — `Node::produce` has exactly three silent None
/// exits (template / mine / graft), and 122 consecutive silent Nones were just measured live with
/// every other signal healthy. One counter per stage names the guilty exit in one RPC read.
pub static INLINE_PRODUCE_ATTEMPTS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub static INLINE_TEMPLATE_NONE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub static INLINE_MINE_NONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static INLINE_GRAFT_NONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static GRAFT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// ⛔ P8-TIMELINE (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md "P8-TIMELINE"): the real payments the current template laid
/// and the wall clock it laid them at, set where `[p8]` prints (node/produce.rs) and taken by the serve loop when that block is
/// published (`[p8-t]`). MEASURED why: no node or wallet log line carries a time, so run 18's 105 s P8 split only into "pooled 15 s"
/// and "everything after". A diagnostic only: no decision reads either value.
pub static P8_LAID_REAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static P8_LAID_AT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Sub-split of the graft (measured 2,434ms total): relay receive (structural verify + DAG add,
/// including the block clone), the unspent-tree receive fold, the DA record write, bond apply.
pub static GRAFT_RELAY_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static GRAFT_UNSPENT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static GRAFT_RECORD_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static GRAFT_BOND_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// DB-105 (run 102j, 2026-09-19): prove the job's note transition off the runtime lock. `Ok(job)` carries
/// the laid transition (or none, when the template stated no spend); `Err(ids)` names the spends whose
/// transition this node's own verifier refused — the caller evicts them under the lock
/// (`NodeRuntime::evict_refused_spends`) and skips the slot, exactly what the inline path did. MEASURED
/// before: one balance poll waited 84 s behind thirteen back-to-back 2.3 s proves.
/// ⛔ A-F110 (lane af110, 2026-11-19) — THE GRIND IS THE PRODUCTION, the one grind of every producer (the daemon, `main.rs`; the
/// wallet's in-process node, `serve.rs`). It grinds `job` at the node's duty (`NodeRuntime::grind_duty_milli`: its share, slow-started)
/// until a digest meets the work; a new selected tip stops it, and the SAME proven job is rebound to the new tip (`rebind_parents`
/// recomputes the work from the new selected parent) and ground again — the grind is memoryless, so the stop costs nothing and the
/// prove is kept. `None` past the try cap (fail-closed: no block this attempt). The lock is held only to read the duty and the tip,
/// and for the rebind; a tip check every 64 hashes never blocks on it. SCALE: a constant per hash.
/// Wall-clock ms at which this process last mined a block of its own (0: never). Read by the transport's wedge ladder
/// (`arti_transport`): a node that is still producing is not cured by restarting, whatever its peers are doing.
pub static LAST_OWN_BLOCK_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// ⭐ lane agg: this node's last measured wall time of ONE leaf and of ONE merge (ms; 0 = never measured), written by
/// `node::prove_block_root`. The tree form's hold budget reads them (`NodeRuntime::agg_room`). CACHE-ONLY: this
/// process's own measurement.
pub static TREE_LEAF_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub static TREE_MERGE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// ⭐ PHONE-SHARE (2026-11-27, docs/PROOF-STACK-WASTE-DEEP-AUDIT-20261127.md) — this node's measured wall time to prove its OWN block's
/// root (ms, a running mean of the `[agg] laid` figure; 0 = never measured). CACHE-ONLY: this process's own measurement.
pub static ROOT_PROVE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// PHONE-SHARE — record one measured root prove (`ms`) into [`ROOT_PROVE_MS`]: a mean that weighs the newest a quarter.
pub fn note_root_prove_ms(ms: u64) {
    let old = ROOT_PROVE_MS.load(std::sync::atomic::Ordering::Relaxed);
    let new = if old == 0 { ms } else { (old.saturating_mul(3).saturating_add(ms)) / 4 };
    ROOT_PROVE_MS.store(new, std::sync::atomic::Ordering::Relaxed);
}

/// lane agg — how many spends this node's last template stated (its slot demand).
pub static LAST_STATED_SPENDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// SPEED L1/L2 — how many of its own measured relay rounds a node keeps, and how many it needs before it reads them.
pub const RELAY_ROUND_RING: usize = 16;

pub const RELAY_ROUND_MIN: usize = 4;

/// SPEED L1 — keep the newest RELAY_ROUND_RING samples.
pub fn push_relay_round(samples: &mut std::collections::VecDeque<u64>, took_ms: u64) {
    samples.push_back(took_ms);
    while samples.len() > RELAY_ROUND_RING {
        samples.pop_front();
    }
}

/// SPEED L2 — the longest of the NEWEST RELAY_ROUND_MIN relay rounds; `None` until that many exist.
/// "The longest, so one fast moment never shortens a wait" needs a few samples, and RELAY_ROUND_MIN is the count this
/// code already calls a measure. It read the longest of the WHOLE ring until 2026-11-10. MEASURED that day (two real
/// nodes, one of them cut off from the other for 616 s): the fetches that finished when the link healed measured 454
/// to 481 s (a sample runs from an id's first ask), the voter's wait became sixteen minutes, it signed at the constant
/// depth, and finality stood 7 to 8 levels behind the tip for the rest of the run — until SIXTEEN later fetches had
/// pushed those samples out, about eight minutes on a two-node network, for a link that was already healthy.
/// Over the newest four, a slow fetch still lifts the wait the moment it is measured, and a healed link is believed
/// after four fetches: the same four a node with no measure at all needs.
/// Voter policy (and the small-round measure beside it); the median the PRODUCER reads keeps the whole ring.
/// cons: a voter forgets a slow spell after four fetches instead of sixteen, so it may sign a level sooner after one;
/// a level signed too early is skipped and the next agreed level finalizes its past (the risk R2 carries; liveness only).
pub fn relay_round_max(samples: &std::collections::VecDeque<u64>) -> Option<u64> {
    if samples.len() < RELAY_ROUND_MIN {
        return None;
    }
    samples.iter().rev().take(RELAY_ROUND_MIN).copied().max()
}

/// ⭐ SPEED stage 2 — THIS PROCESS'S MEASURED SMALL ROUND TRIPS: the exchange time of each bulk-lane fetch whose answer
/// is under [`SMALL_ROUND_BYTES`] (an inventory, an empty page, a not-found) — an ask and a few bytes back over one
/// onion circuit, the cost of ANNOUNCING something as opposed to moving a block. Fed by the transport where it already
/// times every fetch (`arti_transport`, the "[bulk] page fetched" site); read by the voter's settle wait.
/// CACHE-ONLY: a measurement of this node's own transport; no chain rule reads it, and a restart starts it empty.
/// O1-FOOTPRINT-REVIEWED: a ring of [`RELAY_ROUND_RING`] durations.
pub static SMALL_ROUND_MS: std::sync::Mutex<std::collections::VecDeque<u64>> = std::sync::Mutex::new(std::collections::VecDeque::new());

/// An answer under this many bytes is a small round trip (one cell's worth; a block part is hundreds of kilobytes).
pub const SMALL_ROUND_BYTES: usize = 4096;

/// One finished bulk fetch: `bytes` answered in `exchange_ms`. A small one joins the ring.
pub fn note_bulk_exchange(bytes: usize, exchange_ms: u64) {
    if bytes >= SMALL_ROUND_BYTES || exchange_ms == 0 {
        return;
    }
    let mut ring = SMALL_ROUND_MS.lock().unwrap_or_else(|e| e.into_inner());
    push_relay_round(&mut ring, exchange_ms);
}

/// The LONGEST of this process's last measured small round trips (the longest, as the relay round's is, so one fast
/// moment never shortens a wait); `None` until [`RELAY_ROUND_MIN`] of them exist.
#[must_use]
pub fn small_round_max_ms() -> Option<u64> {
    relay_round_max(&SMALL_ROUND_MS.lock().unwrap_or_else(|e| e.into_inner()))
}

/// ⭐⭐ SOLSTICE LEAF-TO-PROVER (design §9.24) — the proving threads this node OFFERS the payments pushed to it, as its records
/// state them (`PeerRecord::prove_threads`, the mix record's `prove`): the operator's `MUSD_PROVER_THREADS` (its own proving
/// threads and the market workers it runs beside it on this machine, `bin/merge_worker` on loopback), at most
/// `peer_directory::PROVE_THREADS_MAX`; 0 (offers none, draws no aimed push) when unset. One setting, read once.
#[must_use]
pub fn offered_prove_threads() -> u32 {
    static T: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *T.get_or_init(|| {
        std::env::var("MUSD_PROVER_THREADS").ok().and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(0).min(crate::peer_directory::PROVE_THREADS_MAX)
    })
}

/// ⭐ DB-454 — the band step answer's tag: `BANDSTEP ‖ id(32)` alone is the `notfound`; `‖ len(u32 LE) ‖ BandTransition`
/// carries it (the tx fetch's frame shape, DB-444).
pub const BAND_STEP_TAG: &[u8; 8] = b"BANDSTEP";

/// ⭐ DB-444 — the tx body answer's tag: `TXBODIES ‖ id(32)` alone is the `notfound`; `‖ len(u32 LE) ‖ PqTx` carries it.
pub const TX_BODIES_TAG: &[u8; 8] = b"TXBODIES";

/// The #29 certified-bundle ask (kind 4).
pub const BUNDLE_ASK: [u8; 1] = [4];

/// ⭐ DB-339 part 5: the VOUCHED-ONLY bundle ask, from a caught-up node that holds no sparse pivot. A server that cannot
/// vouch for its own root answers it empty (`bundle_ask_refused_unvouched`). A server on an older binary serves it as the
/// plain ask, because its dispatch arm and `bulk_req_kind_slot` read the first byte only.
pub const BUNDLE_ASK_VOUCHED_ONLY: [u8; 2] = [4, 1];

/// ⭐ THE BUNDLE ASK'S `notfound`: its tag alone. Every refusal of a kind-4 ask (serve window, unvouched, building with no
/// servable install) answers this, never an empty frame — both transports drop an empty frame before the runtime sees it
/// (arti `deposit_bulk_page`, netsim's intake), so the asker's in-flight latch never cleared, and DB-166 refreshed it on
/// every unrelated page. MEASURED (lane b, scratchpad/night/sim-20261023-115408.log): joiner n2's 4th ask was refused at
/// line 12,764 ("inside the 5000ms serve window — empty frame") and it never asked again — 431 blocks behind, "an ask is
/// still in flight" for the rest of the run. BORROWED-FROM Bitcoin Core: a `getdata` it cannot serve answers `notfound`.
pub const DSYNC_BUNDLE_NOTFOUND: [u8; 9] = *b"DSYNCBNDL";

/// A live peer behind by up to this many blocks catches up on the block lanes (batch, by id, ladder)
/// — the bodies are held in the node's LIVE_LANE_DEPTH ring — and never jumps. The certified-bundle
/// jump is the door for JOINERS and real outages. MEASURED run 63 (2026-09-18): at a 32-block
/// threshold two live nodes over Tor jumped 17 times between them, the origin skipping 411 blocks
/// of note payload.
/// 2026-09-21 (the one-DAG rule): the depth is the MERGE DEPTH now that every whole block above the DAG's
/// horizon is held on disk (`crate::block_window`) — a peer behind by up to the merge depth is paged block
/// by block from a store every node keeps, and only a peer below it takes the certified bundle. It was
/// half of a 512-block RAM ring before, which a restart emptied.
/// DB-148 (2026-09-22 03:05, live joiner): the depth is FIVE MINUTES of blocks, not the merge depth. Set to the merge
/// depth (3,600) on 2026-09-21, it made every gap under 30 minutes a page-lane job; measured tonight, pages close a gap
/// at 1–2.6× production, so the live joiner paged 21,422 → 22,023 in 150 s against a 3,000-block gap the origin widened
/// at 2 blocks/s — hours of catch-up while serving nothing, and the stall rule read the bursts as "closing". Kaspa's
/// rule is IBD when materially behind: inside 600 blocks the page lane (DB-142's locator) closes a gap in under a
/// minute; beyond it the O(1) certified bundle is taken at once. A 20 s restart never sees a gap of 600 (DB-138 stays
/// closed) and DB-145 keeps a lagging node from building a branch a later jump would discard.
/// 2026-11-05: the depth is the span whose blocks still carry proofs (`crate::block_window::WHOLE_KEEP`). Below it no peer can
/// serve a verifiable block, because proofs are what filled every node's disk (about 6.8 GB at 0.87 MB a block), so a peer further
/// behind takes the bundle, the O(1) sync the chain promises. The jump's old cost, a node skipping note payload, ends with direct cash.
pub const LIVE_CATCH_UP_DEPTH: u64 = crate::block_window::WHOLE_KEEP;

/// ⭐ link 84 — THE BAND RELAY'S REACH, judged against a served bundle: does the bundle's band wait more fold steps past this
/// node's (`served` vs `ours`, each a `band_next_ordinal`) than any honest door's journal serves below its pointer (`reach`,
/// `BandDoor::journal_reach`)? Then the block lanes can bring this node every block and still no peer can relay the band
/// steps between: it proves each one ALONE while the mesh moves on — an O(history) catch-up wearing a live lane. MEASURED
/// (night/link83-real.txt): such a joiner verified 0 relayed steps and proved 396 itself in 2,200 simulated s, 74 fold
/// steps behind the mesh the whole time. BORROWED-FROM Kaspa's pruning-point sync: a node whose next needed data lies
/// below every peer's pruning point syncs from the pruning point, since no peer can serve what it pruned. Ordinals count
/// idle steps too (no proof, no journal slot), so a gap past the reach only MAY strand the node — one inside it never does.
/// Pure; pinned directly.
/// cons: a joined node whose band trails by more than the reach in ordinals but by fewer band-moving steps takes one
/// certified adopt (≈ 1.45 MB, the measured real-lane bundle) where the relay could have served it.
pub fn band_past_journal_reach(ours: u64, served: u64, reach: usize) -> bool {
    served.saturating_sub(ours) > reach as u64
}

/// Blocks per batch page — at the 34 KB block this is ~550 KB, a few seconds on a Tor circuit, and it
/// covers a second or two of two producers' output per round trip. A page never exceeds the bulk frame.
// DB-65c: a page is one Tor round trip. ⛔ DB-308: since DB-165 a whole block is ~29 KB framed, so 26 of 32 fit inside
// BLOCK_BATCH_BYTES_MAX, not all 32 — the serve cuts the rest at its byte rule and the asker keeps them wanted
// (`getdata_named`), so the cut costs no round trip.
// ⛔ A-F94 (2026-11-17): THAT FIGURE IS STALE — blocks are ~390-445 KB today (chain_timing::RELAY_BLOCK_BYTES 390,544; netsim
// "serving 1 of 32 named whole block(s) (444,871 byte(s))"), so a page carries ONE body; the catch-up rate comes from the by-id
// window beside the page (`catch_up_by_id_beside_the_page`), not from the page.
pub const BLOCK_BATCH_MAX: usize = 32;

/// DB-275: ids per inventory — 32 GETDATA pages' worth (32 KB of ids), so a catch-up costs one extra round trip per
/// 1,024 lacking blocks. Derived from the page size, not tuned.
pub const BLOCK_INV_MAX: usize = BLOCK_BATCH_MAX * 32;

/// ⭐ DB-446 — THE ONE PARSER of a follow page's inventory tail (the follower's intake, arti's GETDATA-host affinity and the
/// simulator's routing all read it, §9.5). `body` is the page after its 9-byte `BLOCKFOLW` tag (the 32-byte hint first).
/// Walks the body entries by their lengths (nothing is decoded); returns the ids when a well-formed tail follows them —
/// count in 1..=BLOCK_INV_MAX and exactly 2 + 32 × count bytes after the terminator — else `None` (a malformed tail is
/// ignored whole, never truncated into a guess).
pub fn follow_page_inventory(body: &[u8]) -> Option<&[u8]> {
    let mut off = 32usize;
    while off + 4 <= body.len() {
        let len = u32::from_le_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if len == 0 {
            if off + 2 > body.len() {
                return None;
            }
            let count = u16::from_le_bytes([body[off], body[off + 1]]) as usize;
            let ids = &body[off + 2..];
            return (count > 0 && count <= BLOCK_INV_MAX && ids.len() == 32 * count).then_some(ids);
        }
        if len > crate::arti_transport::BULK_FRAME_MAX || off + len > body.len() {
            return None; // a truncated body: no tail can be found past it
        }
        off += len;
    }
    None
}

/// ⭐ DB-433 — THE TAG OF ONE BY-RECORD-ID ASK (kind 2): the first eight bytes of blake3 over the ask's exact bytes, never 0.
/// The serve echoes it in the answer header's second word (`[0][tag][covered_upto = 0][peer tip]`), so the asker can tell
/// the answer to ITS outstanding ask from any other page — including an answer that names nothing (the peer holds none of
/// the ids) and one the drain had to shed. BORROWED-FROM Bitcoin's `getdata` → `block` | `notfound`: every ask ends in an
/// answer the asker sees. DIGITAL-CASH-PRIVACY-REVIEWED: a hash of the asker's own request, returned only to the asker
/// inside its own onion stream — it names no record, note, amount, key or owner the asker did not already send.
/// DB-434: kind 1 (a held block's record by its block id) carries the same tag, echoed by `serve_notes_by_id_bytes`.
pub fn record_ask_tag(req: &[u8]) -> u64 {
    u64::from_le_bytes(blake3::hash(req).as_bytes()[..8].try_into().unwrap_or([0u8; 8])).max(1)
}

/// ⭐ DB-433 — the by-record-id ask a received page answers: its header's second word, read only on a record page
/// (`covered_upto == 0`, the by-id lane's mark). 0 = none.
pub fn answered_record_ask(page: &[u8]) -> u64 {
    if page.len() < 32 || page[16..24] != [0u8; 8] {
        return 0;
    }
    u64::from_le_bytes(page[8..16].try_into().unwrap_or([0u8; 8]))
}

/// ⭐ link 64 — THE ANSWER THAT CARRIES NOTHING FOR ITS ASK, in the protocol's own words: an empty frame (`page` None), or
/// the by-id record lanes' `notfound` — a kind-1 (DB-434) or kind-2 (DB-433) answer that is its tagged header alone. The
/// transport marks that host TRIED for the ask either way (DB-348), so the same ask's next pick moves to the next
/// candidate. BORROWED-FROM Bitcoin Core's `TxRequestTracker`: a NOTFOUND moves the request to the next peer.
/// MEASURED why (link 64, netsim at n = 8 on arti's own host choice): DB-433 made a non-holder answer with the 32-byte
/// header instead of an empty frame, so DB-348 never saw an empty answer and `pick_bulk_host` (a hash of the ask's leading
/// bytes) sent every re-ask to the same host — node 0's fold waited 4,275 passes on a record six of its seven peers held,
/// and 18 of 72 funded notes never became spendable.
pub fn bulk_answer_carries_nothing(req: &[u8], page: Option<&[u8]>) -> bool {
    let Some(page) = page else { return true };
    // DB-444: a tx fetch's `notfound` is its tag and the asked id alone
    if crate::arti_transport::is_tx_fetch_ask(req) {
        return page.len() == 8 + 32 && &page[..8] == TX_BODIES_TAG && page[8..] == req[2..];
    }
    // §14: a bundle take's and a member ask's `notfound` are their tag and the asked id (and index) alone
    if crate::arti_transport::is_bundle_take_ask(req) {
        return page.len() == 8 + 32 && &page[..8] == crate::arti_transport::BUNDLE_HEAD_TAG && page[8..] == req[1..];
    }
    if crate::arti_transport::is_bundle_member_ask(req) {
        return page.len() == 8 + 34 && &page[..8] == crate::arti_transport::BUNDLE_MEMBER_TAG && page[8..] == req[1..];
    }
    // A-F114 U2: a canonical window pull's `notfound` is its tag alone
    if crate::canon_chain::parse_canon_page_ask(req).is_some() {
        return page.len() == 8 && &page[..8] == crate::canon_chain::CANON_PAGE_TAG;
    }
    // DB-454: a band step pull's `notfound` is its tag and the asked id alone
    if crate::arti_transport::is_band_step_ask(req) {
        return page.len() == 8 + 32 && &page[..8] == BAND_STEP_TAG && page[8..] == req[1..];
    }
    // SPEED: a sealed body pull's `notfound` is its tag and the asked id alone
    if crate::sealed_body::is_ask(req) {
        return crate::sealed_body::is_notfound(req, page);
    }
    // R4: a block part's `notfound` is its tag, the asked id and the part alone
    if let Some((_, _, compact)) = crate::block_part::parse_ask_any(req) {
        let tag = if compact { crate::block_part::BLOCK_PART_COMPACT_TAG } else { crate::block_part::BLOCK_PART_TAG };
        return page.len() == 8 + 33 && &page[..8] == tag && page[8..] == req[1..];
    }
    // a bundle ask's `notfound` is its tag alone
    if req == BUNDLE_ASK || req == BUNDLE_ASK_VOUCHED_ONLY {
        return page == DSYNC_BUNDLE_NOTFOUND;
    }
    let by_id_record_ask = req.len() != 12 && matches!(req.first(), Some(1u8) | Some(2u8)); // 12 bytes: the legacy range form
    by_id_record_ask && page.len() == 32 && answered_record_ask(page) == record_ask_tag(req)
}

/// Wall-clock milliseconds since the Unix epoch (0 if the clock is before it) — shared by the runtime's
/// peg-attest pacing and the RPC door that starts a gathering.
pub fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)




}

/// P7's TURN RULE, as a function of its three inputs (`NodeRuntime::p7_turn_is_mine` is this, by delegation): a lone prover, or
/// a node with no public id yet, holds every turn; otherwise the band step's owner does. Pure, so a pin of `node` judges it
/// without building a runtime.
pub fn p7_turn_is_mine(pointer: Option<u64>, provers: &[String], me: Option<&str>) -> bool {
    let (Some(p), Some(me)) = (pointer, me) else { return true };
    if provers.len() <= 1 {
        return true;
    }
    crate::nf_sparse::band_step_owner(p, provers, provers.len()).map_or(true, |o| o == me)
}
