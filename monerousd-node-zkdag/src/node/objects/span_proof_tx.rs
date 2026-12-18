// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ SOLSTICE V2 — the node half of `usdm_agg::span_fold_ssa::SpanProof` (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md V2):
//! the SUCCINCT STATE a node holds — the canonical chain's end `C`, the open epoch's tag tree `(I, n)` and the next span to
//! adopt — and the fold's apply of a block-carried span proof: verified against that state and the span's sixteen headers
//! (each record's block-root io and payment count, captured at the canon step, `note_record_head`), then adopted.
//!
//! WHY: a node that folds bodies holds the window of every record's tags (`canon_recent`); a node that adopts span proofs holds
//! 72 bytes and a ring of the open spans' headers, and needs no body to follow the chain (BORROWED: Mina's blockchain SNARK).
//! While both run (every node still folds its bodies until V5's custody relay), a proof whose end differs from the node's own
//! fold is named loudly (`[succinct] ⛔`), never silently preferred.
//! §9.6: (1) PoW — each block's own; (2) the proof by `span_fold_ssa::verify_span`, every leaf io derived from this node's state
//! and the headers; (3) value — none created here; (4) replay — a span is adopted once (`next_span`), and a tag twice is refused
//! inside the fold by the epoch tree; (5) one verification a span; (6) parity with the fold it replaces: `decide_at_fold`, the
//! canon step and the block roots, all inside the proof; (7) constant in the bonded set: one proof a span from any prover;
//! (8) AI resistance (a): a lying prover meets the SSA door.
//! SCALE: the state is 72 bytes; the header ring holds the records of [`HEAD_RING_SPANS`] spans (a fixed bound, the window a
//! proof may trail its span by), 16 × 40 bytes a span.

use crate::chain_object::{unframe, Class};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use usdm_agg::span_fold_ssa::{verify_span, SpanProof};
use usdm_decider::hiding_decider::Fa4;

/// The spans whose headers the ring keeps: a span's proof must land within this many spans of the span itself (a block
/// count that is STRUCTURE, like the fold depth: 64 spans = the canonical window's 1,024 records).
pub const HEAD_RING_SPANS: u64 = 64;

/// The succinct state.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Succinct {
    /// the chain's end after the last adopted span (`canon_chain::genesis` before the first)
    pub c: [u32; 8],
    /// the open epoch's tag tree after the last adopted span: its root and count
    pub imt: ([u32; 8], u64),
    /// the next span to adopt
    pub next_span: u64,
    /// per record of the open spans: (record index, its block root's io, its payment count, its objects digest, its ledger
    /// bind's length)
    pub heads: std::collections::VecDeque<(u64, [u32; 8], u32, [u32; 8], u32)>,
    /// ⭐ V3 WIDTH D5 (c4): each held head's record's part shape `(j, k)`, by record index (beside `heads`, its ring). `serde(default)`
    /// and LAST: a state encoded before it decodes with none (every record a whole block, today's).
    #[serde(default)]
    pub shapes: std::collections::VecDeque<(u64, (usize, usize))>,
    /// ⭐ SOLSTICE SC5 — each held head's LOCKSTEP context, by record index: its block's header part ios and whole payment count
    /// (`span_fold_ssa::Lockstep`), for a record of a block of k ≥ 2 parts; none for a one-part block. `serde(default)`, LAST.
    #[serde(default)]
    pub locks: std::collections::VecDeque<(u64, Vec<[u32; 8]>, u32)>,
    /// ⭐ SOLSTICE SC6d (A-F132) — the chain value at the OPEN epoch's start (its previous close `G`) and the open epoch's record
    /// leaf roots from the spans adopted so far (≤ 512, `SpanProof::ls`), so the epoch's LAST span is closed here from proven
    /// values (`epoch_chain::epoch_step_of(G, I_end, W, c'', e)`) instead of being left at its span step. `serde(default)`, LAST.
    #[serde(default)]
    pub g_epoch: [u32; 8],
    #[serde(default)]
    pub epoch_ls: Vec<[u32; 8]>,
    /// ⭐ SOLSTICE SC8b — each lockstep head's block LEDGER-TREE io (`tree_ssa::ledger_tree_io_of_ios` of its header's part ledger
    /// ios), by record index, beside `locks`: what a record below the last is tied to along its span-proof path. `serde(default)`, LAST.
    #[serde(default)]
    pub ledger_trees: std::collections::VecDeque<(u64, [u32; 8])>,
    /// ⭐⭐ SOLSTICE U1e-d — the MERGED state of every shard at once (`MergedSpan`: G over every shard's span state, E the combined
    /// epoch chain, the next span, and the span's record heads), moved only by chain objects at their canonical point: one merged
    /// proof a span at k ≥ 2 (`apply_chain_span_merge`), shard 0's own span proof at k = 1 (`advance_merged_one_shard`) — never by
    /// what a node happens to hold, so every node vouches the same value. `None`: the switch's genesis
    /// (`MergedSpan::at_genesis`). In the succinct state, so the join bundle vouches it and the sidecar keeps it. `serde(default)`,
    /// LAST.
    #[serde(default)]
    pub merged: Option<MergedSpan>,
    /// ⭐⭐ FIN-FOLD-WINDOW-FILL — each held head's record's CERTIFIED TAG SLOTS digest (`span_fold_ssa::cert_digest_of_items` of the
    /// part this node folded, from the one set `Node::certified_elsewhere_of` names), kept only where it is not the empty list's, by
    /// record index, beside `heads` (its ring). A record with none reads the empty list's digest (`cert_of`). `serde(default)`, LAST.
    /// SCALE: at most one entry a held head, a constant of the head ring.
    #[serde(default)]
    pub certs: std::collections::VecDeque<(u64, [u32; 8])>,
}

/// ⭐ U1e-d — one record's header binding as the merged state rings it (`usdm_agg::span_merge::RecordHead` in words): the block's
/// root io (zero when it carries no payment), its ledger bind's length, its parts' one payment count (`u32::MAX` when the parts'
/// counts differ: no merge form states it), its objects digest, its ledger-tree io (zero for a one-part block) and its width.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MergedHead {
    pub root_io: [u32; 8],
    pub ledger_bind: u32,
    pub payments: u32,
    pub objects: [u32; 8],
    pub ledger_tree: [u32; 8],
    pub parts: u32,
    /// ⭐ U1e-g — the record's epoch width as the canon step read it (`Node::k_of_epoch`), so a span's width is read from its own
    /// heads at adoption, never from a ring that may have moved past its epoch.
    pub k: u32,
    /// ⭐⭐ FIN-FOLD-WINDOW-FILL — shard 0's record's certified tag slots digest, as this node's own fold noted it (a word of H)
    pub cert: [u32; 8],
}

impl MergedHead {
    fn record_head(&self) -> usdm_agg::span_merge::RecordHead {
        usdm_agg::span_merge::RecordHead {
            root_io: lanes(&self.root_io),
            ledger_bind: self.ledger_bind,
            payments: self.payments,
            objects: lanes(&self.objects),
            ledger_tree: lanes(&self.ledger_tree),
            parts: self.parts,
            // FIN-FOLD-WINDOW-FILL: the certified slots this node's own fold noted (`Node::certified_elsewhere_of`)
            cert_d: lanes(&self.cert),
        }
    }
}

/// ⭐⭐ U1e-d — THE MERGED STATE a node follows every shard by: `g` = `span_merge::combine` of every shard's span state at the start
/// of `next_span`, `e` the combined epoch chain there, and the open spans' record heads (one a record, whatever the width).
/// SCALE: 72 bytes and the head ring of `HEAD_RING_SPANS` spans (16 × 108 B a span) — constant in the width, the bonded set and
/// height. AI RESISTANT (a): it moves only by a merged proof the SSA door checks, or by this node's own verification of every
/// shard's span proof.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MergedSpan {
    pub g: [u32; 8],
    pub e: [u32; 8],
    pub next_span: u64,
    pub heads: std::collections::VecDeque<(u64, MergedHead)>,
    /// ⭐ U1e-g — the width G is over (the last adopted span's; 1 at genesis): a span of a smaller width opens with a reshard proof
    pub k: u64,
}

impl MergedSpan {
    /// The merged state at the switch's genesis: every shard at the genesis epoch's close (one value, so its G is the same at
    /// every width: `bucket_root`'s runs), the combined chain's genesis, the succinct state's first span.
    #[must_use]
    pub fn at_genesis() -> Self {
        let s = Succinct::at_genesis();
        let st = usdm_agg::span_merge::ShardSpanState::at_epoch_start(&lanes(&s.c));
        let g = usdm_agg::span_merge::combine(&[st]).map_or([0; 8], |g| u32s(&g));
        Self { g, e: CombinedEpoch::at_genesis().c, next_span: s.next_span, heads: std::collections::VecDeque::new(), k: 1 }
    }

    /// Note record `index`'s head (a rewound record's re-step replaces it); the ring keeps `HEAD_RING_SPANS` spans from the span
    /// before the next to adopt.
    pub fn note_head(&mut self, index: u64, head: MergedHead) {
        let span_len = crate::canon_carrier_core::SPAN as u64;
        let floor = self.next_span.saturating_sub(1) * span_len;
        while self.heads.front().is_some_and(|x| x.0 < floor || self.heads.len() as u64 >= HEAD_RING_SPANS * span_len) {
            self.heads.pop_front();
        }
        self.heads.retain(|x| x.0 != index);
        self.heads.push_back((index, head));
    }

    /// The 16 record heads of `span`, when all are held.
    #[must_use]
    pub fn span_heads(&self, span: u64) -> Option<Vec<usdm_agg::span_merge::RecordHead>> {
        let span_len = crate::canon_carrier_core::SPAN as u64;
        (span * span_len..(span + 1) * span_len).map(|i| self.heads.iter().find(|x| x.0 == i).map(|x| x.1.record_head())).collect()
    }

    /// The width of `span` as its held heads name it (one width a span: the width is an epoch's); `None` unless all 16 are held
    /// and agree.
    #[must_use]
    pub fn span_k(&self, span: u64) -> Option<u64> {
        let span_len = crate::canon_carrier_core::SPAN as u64;
        let ks: Vec<u32> = (span * span_len..(span + 1) * span_len).map(|i| self.heads.iter().find(|x| x.0 == i).map(|x| x.1.k)).collect::<Option<_>>()?;
        ks.iter().all(|k| *k == ks[0]).then(|| u64::from(ks[0]))
    }
}

/// ⭐⭐ U1e-d3b — how many spans of a held shard a custodian keeps for a node taking custody of it: each span's state BEFORE its
/// adoption and the span-proof object adopted there (`Node::take_ring`), so a taker checks the state at its own merged span and
/// adopts the proofs since. A constant: the merge's latency is a span or two.
pub const TAKE_RING: usize = 4;

/// ⭐⭐ U1e-d3b — A SHARD's SPAN STATE CORE, what `G` commits of it (`span_merge::ShardSpanState`): its chain end, its open epoch's
/// tag tree, the epoch's start, the epoch's record-leaf roots so far, and the next span. A custodian serves it (route 5); a taker
/// checks it against `G` (`span_merge::state_takes`) and installs it (`Succinct` with no heads yet: they are noted from headers).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TakeCore {
    pub c: [u32; 8],
    pub imt: ([u32; 8], u64),
    pub g_epoch: [u32; 8],
    pub epoch_ls: Vec<[u32; 8]>,
    pub next_span: u64,
}

impl TakeCore {
    /// The core of a shard's succinct state.
    #[must_use]
    pub fn of(s: &Succinct) -> Self {
        Self { c: s.c, imt: s.imt, g_epoch: s.g_epoch, epoch_ls: s.epoch_ls.clone(), next_span: s.next_span }
    }

    /// Its span state, as `G` combines it. `None` for a core past its shape.
    #[must_use]
    pub fn state(&self) -> Option<usdm_agg::span_merge::ShardSpanState> {
        let ls: Vec<[Fa4; 8]> = self.epoch_ls.iter().map(lanes).collect();
        usdm_agg::span_merge::ShardSpanState::of_adopted(&lanes(&self.c), &(lanes(&self.imt.0), self.imt.1), &lanes(&self.g_epoch), &ls, self.next_span)
    }

    /// The succinct state a taker installs: this core, nothing else (heads, shapes and locks are noted from the headers it sees).
    #[must_use]
    pub fn install(&self) -> Succinct {
        Succinct { c: self.c, imt: self.imt, next_span: self.next_span, g_epoch: self.g_epoch, epoch_ls: self.epoch_ls.clone(), ..Succinct::at_genesis() }
    }
}

impl Succinct {
    /// The merged state (the switch's genesis until the first adoption).
    pub fn merged_mut(&mut self) -> &mut MergedSpan {
        self.merged.get_or_insert_with(MergedSpan::at_genesis)
    }

    /// ⭐ U1e-d — note record `index`'s merged head from its header and its parts' shapes and counts (the fold's, at the canon step).
    /// ⭐ U1h-B7: from shard 0's record shape and its count alone, O(1): in the stage-4 form every part has the same slots (a wide
    /// header with a k-long count list is the list form, whose counts may differ: no merge form states it, so its count is refused).
    pub fn note_merged_head(&mut self, index: u64, h: &crate::block::BlockHeader, shape0: (usize, usize), count0: u32, k: u64, cert0: &[usdm_decider::hiding_decider::Fa4; 8]) {
        let parts = shape0.1.max(1);
        let payments = if parts > 1 && !h.solstice_part_counts.is_empty() { u32::MAX } else { count0 };
        let ledger_tree = if parts <= 1 {
            [0u32; 8]
        } else if h.solstice_part_ledger_ios.is_empty() {
            words_of(&h.solstice_ledger_tree_io)
        } else {
            let lios: Vec<[Fa4; 8]> = h.solstice_part_ledger_ios.iter().map(|x| lanes(&words_of(x))).collect();
            usdm_agg::tree_ssa::ledger_tree_io_of_ios(&lios).map_or([0u32; 8], |l| u32s(&l))
        };
        let root_io = if count0 > 0 { header_root_io(h) } else { [0u32; 8] }; // every part the same count: shard 0's names it
        let head = MergedHead { root_io, ledger_bind: h.solstice_ledger_bind, payments, objects: words_of(&h.solstice_objects), ledger_tree, parts: parts as u32, k: k as u32, cert: u32s(cert0) };
        self.merged_mut().note_head(index, head);
    }
}

/// ⭐ SOLSTICE SC6 (a′) (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC6/SC7") — THE COMBINED EPOCH CHAIN every carrier will follow:
/// one close an epoch over EVERY shard's close, `G' = epoch_chain::epoch_step_of(G, bucket_root(I_end_j), bucket_root(W_j),
/// combine_tags(c''_j), e)` — each shard's (I_end, W, c'') as its epoch's LAST adopted span proof states them (SC6d: proven values
/// only), the first a (epoch, shard) wins. An epoch steps once all k of its shards are held, in order; nothing on the cash layer
/// waits on it while `SHARDED_SPENDS` is off. SCALE: ≤ `PENDING_EPOCHS` epochs pending and `KEPT_EPOCHS` kept, each k × 96 B,
/// and `KEPT_EPOCHS` ends — a named O(k) bound (k ≤ PARTS_CEILING, the carried width by A-F131), nothing in height.
/// AI RESISTANT (a): every input is a proven chain's own value.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CombinedEpoch {
    /// the combined chain's value after its last stepped close
    pub c: [u32; 8],
    /// the next epoch it closes
    pub next_epoch: u64,
    /// each epoch's shard count, noted where the fold steps its records (the chain's k of that epoch)
    pub ks: std::collections::VecDeque<(u64, u64)>,
    /// the pending epochs' closes, one slot a shard: (I_end, W, c'')
    #[allow(clippy::type_complexity)]
    /// ⭐ U1e-d3c: by shard, the closes this node holds only (a follower offers its held shards' closes; an epoch steps here once all
    /// k are held — on a node that folds or adopts every shard), so a pending epoch is O(held), never k slots
    pub pending: std::collections::BTreeMap<u64, std::collections::BTreeMap<usize, ([u32; 8], [u32; 8], [u32; 8])>>,
    /// the newest combined closes, `(epoch, end)`: the ends a carrier may end at
    pub ends: std::collections::VecDeque<(u64, [u32; 8])>,
    /// each stepped epoch's per-shard closes (shard j at j): what a carrier proving that epoch reads of every shard
    #[allow(clippy::type_complexity)]
    pub kept: std::collections::VecDeque<(u64, Vec<([u32; 8], [u32; 8], [u32; 8])>)>,
}

impl CombinedEpoch {
    /// Epochs held pending ahead of the next to close.
    pub const PENDING_EPOCHS: u64 = 4;
    /// Closes kept (and their inputs): the judged window's two epochs and two more.
    pub const KEPT_EPOCHS: usize = 4;

    /// The combined chain at the switch's genesis: the one chain's genesis-epoch close (`Succinct::at_genesis`), so the first
    /// combined close is epoch 1's.
    #[must_use]
    pub fn at_genesis() -> Self {
        let g = Succinct::at_genesis();
        Self {
            c: g.c,
            next_epoch: g.next_span / usdm_agg::span_chain::EPOCH_FIXED_SPANS as u64,
            ks: std::collections::VecDeque::new(),
            pending: std::collections::BTreeMap::new(),
            ends: std::collections::VecDeque::new(),
            kept: std::collections::VecDeque::new(),
        }
    }

    /// Note epoch `e`'s shard count `k` (first note wins).
    pub fn note_k(&mut self, e: u64, k: u64) {
        if e < self.next_epoch || self.ks.iter().any(|(x, _)| *x == e) {
            return;
        }
        self.ks.push_back((e, k.max(1)));
        while self.ks.len() > (Self::PENDING_EPOCHS as usize) + 2 {
            self.ks.pop_front();
        }
    }

    /// Offer shard `shard`'s proven close of epoch `e`; the first for an (epoch, shard) wins.
    pub fn offer(&mut self, e: u64, shard: usize, close: ([u32; 8], [u32; 8], [u32; 8])) {
        let Some(k) = self.ks.iter().find(|(x, _)| *x == e).map(|(_, k)| *k as usize) else { return };
        if e < self.next_epoch || e >= self.next_epoch + Self::PENDING_EPOCHS || shard >= k {
            return;
        }
        self.pending.entry(e).or_default().entry(shard).or_insert(close);
    }

    /// ⭐ an epoch's per-shard closes (shard j at j) and its combined end, while kept.
    #[allow(clippy::type_complexity)]
    #[must_use]
    pub fn epoch_inputs(&self, e: u64) -> Option<(&[([u32; 8], [u32; 8], [u32; 8])], [u32; 8])> {
        let ins = self.kept.iter().find(|(x, _)| *x == e)?;
        let end = self.ends.iter().find(|(x, _)| *x == e)?;
        Some((ins.1.as_slice(), end.1))
    }

    /// ⭐⭐ U1e-d3b (read from U1e-i (c)) — A COMBINED CLOSE FROM THE MERGED STATE: an adopted span merge that closes epoch `e`
    /// (`apply_chain_span_merge`, a chain object at its canonical point) names the combined chain's value there (`E` after it), so a
    /// node that does not hold every shard's close — a custodian of some — still knows the end a carrier may stand at
    /// (`Node::carrier_end_index` reads `ends`). An end this node already stepped natively is kept (both are the one chain's value);
    /// a later epoch also moves the chain value and the next epoch to step. SCALE: one end an epoch, `KEPT_EPOCHS` kept.
    /// CHAIN-OBJECT: the `Class::SpanMerge` object the block carries, verified against the merged state before this runs.
    pub fn note_merged_close(&mut self, e: u64, end: [u32; 8]) {
        if self.ends.iter().any(|(x, _)| *x == e) {
            return;
        }
        if e >= self.next_epoch {
            self.c = end;
            self.next_epoch = e + 1;
            self.pending.retain(|x, _| *x > e);
        }
        self.ends.push_back((e, end));
        let mut v: Vec<(u64, [u32; 8])> = self.ends.drain(..).collect();
        v.sort_unstable_by_key(|x| x.0);
        self.ends = v.into_iter().collect();
        while self.ends.len() > Self::KEPT_EPOCHS {
            self.ends.pop_front();
        }
    }

    /// Close every epoch whose k shards are all held, in order. Returns how many closed.
    pub fn advance(&mut self) -> usize {
        let mut n = 0;
        loop {
            let e = self.next_epoch;
            let Some(k) = self.ks.iter().find(|(x, _)| *x == e).map(|(_, k)| *k as usize) else { break };
            if self.pending.get(&e).is_none_or(|slot| slot.len() != k) {
                break; // not every shard's close is held here (a follower's epochs step by the merged state E)
            }
            let Some(slot) = self.pending.remove(&e) else { break };
            let slot: Vec<([u32; 8], [u32; 8], [u32; 8])> = slot.into_values().collect();
            let closes: Vec<([Fa4; 8], [Fa4; 8], [Fa4; 8])> = slot.iter().map(|x| (lanes(&x.0), lanes(&x.1), lanes(&x.2))).collect();
            let Some(c) = usdm_agg::epoch_chain::combined_close(&lanes(&self.c), &closes, e) else {
                // DIGITAL-CASH-PRIVACY-REVIEWED: an epoch number only.
                eprintln!("[combined] ⛔ epoch {e}: its shards' closes do not combine (k not a power of two)");
                break;
            };
            self.c = u32s(&c);
            self.ends.push_back((e, self.c));
            self.kept.push_back((e, slot));
            while self.ends.len() > Self::KEPT_EPOCHS {
                self.ends.pop_front();
            }
            while self.kept.len() > Self::KEPT_EPOCHS {
                self.kept.pop_front();
            }
            self.ks.retain(|(x, _)| *x > e);
            self.next_epoch += 1;
            n += 1;
        }
        n
    }
}

/// Write the combined epoch chain beside the snapshot (`<snapshot>.combined-epoch`), atomically.
pub fn save_combined(snapshot: &std::path::Path, c: &CombinedEpoch) -> std::io::Result<()> {
    let bytes = postcard::to_allocvec(c).map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut p = snapshot.as_os_str().to_owned();
    p.push(".combined-epoch");
    let path = std::path::PathBuf::from(p);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)
}

/// Read the combined epoch chain's sidecar, when one was written.
#[must_use]
pub fn load_combined(snapshot: &std::path::Path) -> Option<CombinedEpoch> {
    let mut p = snapshot.as_os_str().to_owned();
    p.push(".combined-epoch");
    postcard::from_bytes(&std::fs::read(std::path::PathBuf::from(p)).ok()?).ok()
}

/// ⭐⭐ SC9b: the empty epoch tree in its PUBLIC form (`span_fold_ssa::public_state`) — the form every held state takes.
fn empty_tree() -> ([u32; 8], u64) {
    let t = usdm_agg::epoch_imt::EpochImt::new();
    let (r, n) = usdm_agg::span_fold_ssa::public_state(&(t.root(), t.count()));
    (core::array::from_fn(|i| r[i].as_canonical_u32()), n)
}

impl Succinct {
    /// The state a chain begins in: under the switch every chain opens with its idle genesis epoch
    /// (`canon_chain::genesis_epoch`, records 0 … EPOCH − 1, the same on every node), so the first span a proof adopts is the
    /// first span of epoch 1 and `C` is the genesis epoch's end; before the switch, the chain's genesis and span 0.
    #[must_use]
    pub fn at_genesis() -> Self {
        let mut s = Self::default();
        if crate::canon_chain::canon_live() {
            if let Some(e) = crate::canon_chain::genesis_epoch().last() {
                s.c = u32s(&crate::canon_chain::to_lanes(&e.1));
                s.g_epoch = s.c; // ⭐ SC6d: the first adopted epoch starts at the genesis epoch's close
                s.next_span = (e.0 + 1) / crate::canon_carrier_core::SPAN as u64;
            }
        }
        s
    }
}

impl Default for Succinct {
    fn default() -> Self {
        Self {
            c: u32s(&crate::canon_chain::to_lanes(&crate::canon_chain::genesis())),
            imt: empty_tree(),
            next_span: 0,
            heads: std::collections::VecDeque::new(),
            shapes: std::collections::VecDeque::new(),
            locks: std::collections::VecDeque::new(),
            g_epoch: u32s(&crate::canon_chain::to_lanes(&crate::canon_chain::genesis())),
            epoch_ls: Vec::new(),
            ledger_trees: std::collections::VecDeque::new(),
            merged: None,
            certs: std::collections::VecDeque::new(),
        }
    }
}

impl Succinct {
    /// ⭐ SC5 (d) — a shard chain's succinct state as a reshard leaves it: its end `c`, an empty open-epoch tree (a reshard is at
    /// an epoch's first record, where the tree resets), and `next_span` the span it opens.
    #[must_use]
    pub fn at(c: &crate::spend_frontier::Digest4, next_span: u64) -> Self {
        let c = u32s(&crate::canon_chain::to_lanes(c));
        Self { c, g_epoch: c, next_span, ..Self::default() } // ⭐ SC6d: a reshard opens an epoch at this end
    }
}

fn lanes(u: &[u32; 8]) -> [Fa4; 8] {
    core::array::from_fn(|i| Fa4::from_u32(u[i]))
}

fn u32s(l: &[Fa4; 8]) -> [u32; 8] {
    core::array::from_fn(|i| l[i].as_canonical_u32())
}

/// 32 header bytes as eight u32 LE words (a digest's lanes).
#[must_use]
pub fn words_of(h: &crate::hash::Hash32) -> [u32; 8] {
    let b = h.as_bytes();
    core::array::from_fn(|i| u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]))
}

/// A header's block-root io as lanes (its `solstice_root`).
#[must_use]
pub fn header_root_io(h: &crate::block::BlockHeader) -> [u32; 8] {
    words_of(&h.solstice_root)
}

impl Succinct {
    /// ⭐ V3 WIDTH D5 (c4) — a record's head as a PART of its block: its shape `(j, k)`, its OWN payment count, and whether it is the
    /// block's last record (the one that carries the block's objects digest and the header's root io; a middle part's root slot
    /// is the subtree io its span proof carries, and its objects digest is the empty region's).
    /// ⭐⭐ FIN-FOLD-WINDOW-FILL — note record `index`'s certified tag slots digest beside its head (the empty list's is not kept).
    pub fn note_record_cert(&mut self, index: u64, cert: &[usdm_decider::hiding_decider::Fa4; 8]) {
        self.certs.retain(|x| x.0 != index);
        if *cert != usdm_agg::span_fold_ssa::cert_none_digest() {
            self.certs.push_back((index, u32s(cert)));
        }
        let floor = self.heads.front().map_or(index, |x| x.0);
        self.certs.retain(|x| x.0 >= floor || x.0 == index);
    }

    /// Record `index`'s certified tag slots digest as noted (the empty list's when none was).
    #[must_use]
    pub fn cert_of(&self, index: u64) -> [usdm_decider::hiding_decider::Fa4; 8] {
        self.certs.iter().find(|x| x.0 == index).map_or_else(|| usdm_agg::span_fold_ssa::cert_none_digest(), |x| lanes(&x.1))
    }

    pub fn note_record_part_head(&mut self, index: u64, h: &crate::block::BlockHeader, shape: (usize, usize), count: u32, last: bool) {
        self.note_record_head_with(index, h, shape, count, last, last);
    }

    /// ⭐ SC3p — [`Self::note_record_part_head`] with the record's two roles apart: `root_here` (it names its block's root io — the last
    /// non-empty part) and `objects_here` (it carries its block's objects — a lockstep block's shard 0, D5's last).
    pub fn note_record_head_with(&mut self, index: u64, h: &crate::block::BlockHeader, shape: (usize, usize), count: u32, root_here: bool, objects_here: bool) {
        let floor = (self.next_span.saturating_sub(1)) * crate::canon_carrier_core::SPAN as u64;
        while self.heads.front().is_some_and(|x| x.0 < floor || self.heads.len() as u64 >= HEAD_RING_SPANS * crate::canon_carrier_core::SPAN as u64) {
            self.heads.pop_front();
        }
        self.heads.retain(|x| x.0 != index); // a rewound record's re-step replaces its head
        let objs = if objects_here { words_of(&h.solstice_objects) } else { words_of(&crate::node::solstice_objects_hash(&[])) };
        let io = if root_here { header_root_io(h) } else { [0u32; 8] };
        self.heads.push_back((index, io, count, objs, h.solstice_ledger_bind));
        self.shapes.retain(|x| x.0 != index);
        self.shapes.push_back((index, shape));
        while self.shapes.len() > self.heads.len() {
            self.shapes.pop_front();
        }
        // ⭐ SC5: a lockstep block's part ios and whole count, beside its head
        self.locks.retain(|x| x.0 != index);
        // ⭐ SC8b stage 4: a lockstep header under a parts root lists no part io — its lock carries none, and each record's span proof
        // ties its part along the path it carries (`span_fold_ssa::span_leaves`)
        let paths_form = h.solstice_part_ios.is_empty() && h.solstice_parts_root != crate::hash::Hash32::ZERO && !crate::block::stated_part_counts(h).is_empty();
        if !h.solstice_part_ios.is_empty() || paths_form {
            self.locks.push_back((index, h.solstice_part_ios.iter().map(words_of).collect(), h.solstice_pay));
        }
        while self.locks.len() > self.heads.len() {
            self.locks.pop_front();
        }
        // ⭐ SC8b: the block's ledger-tree io beside its lockstep context
        self.ledger_trees.retain(|x| x.0 != index);
        let lios: Vec<[usdm_decider::hiding_decider::Fa4; 8]> = h.solstice_part_ledger_ios.iter().map(|x| lanes(&words_of(x))).collect();
        if lios.is_empty() && h.solstice_ledger_tree_io != crate::hash::Hash32::ZERO {
            self.ledger_trees.push_back((index, words_of(&h.solstice_ledger_tree_io))); // ⭐ SC8b stage 4: stated once
        } else if let Some(lio) = usdm_agg::tree_ssa::ledger_tree_io_of_ios(&lios) {
            self.ledger_trees.push_back((index, u32s(&lio)));
        }
        while self.ledger_trees.len() > self.heads.len() {
            self.ledger_trees.pop_front();
        }
    }
}

/// What the fold did with a blob offered to this class.
#[derive(Debug, PartialEq, Eq)]
pub enum SpanApply {
    /// Not this class's object.
    NotSpan,
    /// Adopted: the node's succinct state moved to the span's end.
    Adopted,
    /// Refused on the item (the block still grafts): it names no span this node can adopt now, or its proof does not verify.
    Refused(&'static str),
}

/// APPLY a block-carried span proof: FAIL-CLOSED on the item, never on the chain.
pub fn apply_chain_span_proof(node: &mut crate::node::Node, blob: &[u8]) -> SpanApply {
    let Some((Class::SpanProof, payload)) = unframe(blob) else { return SpanApply::NotSpan };
    if !crate::params::canon_live() {
        return SpanApply::Refused("before the network upgrade");
    }
    let Ok(sp) = postcard::from_bytes::<SpanProof>(payload) else { return SpanApply::Refused("not a span proof") };
    // ⭐ SC5 (d): each shard's proofs are adopted into ITS succinct state (shard 0: the one chain's)
    let shard = sp.shard as usize;
    let st = if shard == 0 {
        &node.succinct
    } else {
        match node.succinct_shards.get(shard) {
            Some(s) => s,
            // ⭐ U1e-d3: a shard followed by the merged state alone (no current end was held here at its reshard, or not a shard of the
            // width): nothing to step. A refusal moves nothing of the record (a span proof carries no tag of its own).
            None => return SpanApply::Refused("a shard this node follows by the merged state"),
        }
    };
    if sp.span != st.next_span {
        return SpanApply::Refused("not the next span this node adopts");
    }
    let span_len = crate::canon_carrier_core::SPAN as u64;
    let first = sp.span * span_len;
    // ⛔ only a span no reorg can rewrite: its last record stands `REWIND_RETAIN` records under the chain (the deepest this
    // node's ring rewinds; deeper is the stale-spine re-anchor) — the keeper's rule (SOLSTICE M6), so an adopted end is never
    // a dead branch's. BORROWED: Bitcoin's confirmation depth.
    if first + span_len + crate::node::Node::REWIND_RETAIN as u64 > node.canon_index {
        return SpanApply::Refused("the span is not yet past the rewind depth");
    }
    let mut counts = Vec::with_capacity(span_len as usize);
    let mut ios = Vec::with_capacity(span_len as usize);
    let mut objs = Vec::with_capacity(span_len as usize);
    let mut binds = Vec::with_capacity(span_len as usize);
    for i in first..first + span_len {
        let Some(h) = st.heads.iter().find(|x| x.0 == i) else { return SpanApply::Refused("a record of the span is not yet canonical here") };
        counts.push(h.2 as usize);
        ios.push(lanes(&h.1));
        objs.push(lanes(&h.3));
        binds.push(h.4 as usize);
    }
    // at an epoch's first span the tree starts empty (the epoch tree resets at each epoch close)
    let epoch_spans = usdm_agg::span_chain::EPOCH_FIXED_SPANS as u64;
    let imt = if sp.span % epoch_spans == 0 { empty_tree() } else { st.imt };
    let held = (lanes(&st.c), (lanes(&imt.0), imt.1));
    // ⭐ V3 WIDTH D5 (c4): each record's part shape as its head was noted (a whole block's (0, 1) where none was noted)
    let shapes: Vec<(usize, usize)> =
        (first..first + span_len).map(|i| st.shapes.iter().find(|x| x.0 == i).map_or((0, 1), |x| x.1)).collect();
    // ⭐ SC5: each record's lockstep context as its head was noted (none for a one-part block)
    let locks: Vec<usdm_agg::span_fold_ssa::Lockstep> = (first..first + span_len)
        .map(|i| {
            let lio = st.ledger_trees.iter().find(|x| x.0 == i).map(|x| lanes(&x.1));
            st.locks.iter().find(|x| x.0 == i).map(|x| (x.1.iter().map(lanes).collect(), x.2 as usize, lio))
        })
        .collect();
    // ⭐⭐ FIN-FOLD-WINDOW-FILL: each record's certified tag slots as this node's own fold noted them (`note_record_cert`) — a
    // followed shard's record this node did not fold reads the empty list's (k ≥ 2 is its own piece of the row)
    let cert_ds: Vec<[usdm_decider::hiding_decider::Fa4; 8]> = (first..first + span_len).map(|i| st.cert_of(i)).collect();
    let Some((c_span, (i_end, n_end))) = verify_span(&held, &sp, &counts, &binds, &ios, &objs, &cert_ds, &shapes, &locks) else {
        return SpanApply::Refused("the span proof does not verify against this node's state and the span's headers");
    };
    // ⭐ SOLSTICE SC6d (A-F132) — THE EPOCH CLOSE AT ADOPTION: the span fold ends a span at its span step (c''), and the canonical
    // chain takes the epoch step at an epoch's last record, so the epoch's LAST span is closed here from proven values only — the
    // epoch's start G (held), its tag tree's root I_end (the proof's last chain entry), W over its 512 record leaf roots (each
    // span's proven `ls`, gathered as the epoch's spans are adopted) and c'' (this span's proven end). Every other span ends at c''.
    let Some((span_ins, _)) = usdm_agg::span_fold_ssa::span_inputs_of(&sp) else {
        return SpanApply::Refused("the span proof's record inputs are not its chain's");
    };
    let st_ro = if shard == 0 {
        &node.succinct
    } else {
        let Some(s) = node.succinct_shards.get(shard) else { return SpanApply::Refused("a shard this node follows by the merged state") };
        s
    };
    // ⭐⭐ U1e-d3b: a held shard j ≥ 1's core before this span, kept with the proof for a node taking custody of it
    let take_before = (shard > 0).then(|| TakeCore::of(st_ro));
    // ⭐ U1e-d: the shard's span state at the span's start, for the merger (captured before the step below moves it)
    let start_state = {
        let ls: Vec<[Fa4; 8]> = st_ro.epoch_ls.iter().map(lanes).collect();
        usdm_agg::span_merge::ShardSpanState::of_adopted(&lanes(&st_ro.c), &(lanes(&st_ro.imt.0), st_ro.imt.1), &lanes(&st_ro.g_epoch), &ls, st_ro.next_span)
    };
    let opens = sp.span % epoch_spans == 0;
    let (g_epoch, mut epoch_ls) = if opens { (st_ro.c, Vec::new()) } else { (st_ro.g_epoch, st_ro.epoch_ls.clone()) };
    epoch_ls.extend(span_ins.iter().map(|(l, _)| u32s(l)));
    let closes = sp.span % epoch_spans == epoch_spans - 1;
    let (c_end, close_parts) = if closes {
        let ls: Vec<[Fa4; 8]> = epoch_ls.iter().map(lanes).collect();
        let Some(w) = usdm_agg::span_chain::window_root(&ls).filter(|_| ls.len() == usdm_agg::span_chain::EPOCH_FIXED_RECORDS) else {
            return SpanApply::Refused("the epoch's adopted spans do not make its record-leaf root");
        };
        let e = sp.span / epoch_spans;
        // ⭐⭐ SC9b: the epoch tree's root is the one the proof's epoch close states (its chain is in public form)
        let i_root = lanes(&sp.i_close);
        let g = usdm_agg::epoch_chain::close_single(&lanes(&g_epoch), &i_root, &w, &c_span, e); // ⭐ SC6c: the one close form
        (g, Some((u32s(&i_root), u32s(&w), u32s(&c_span), e)))
    } else {
        (c_span, None)
    };
    // ⛔ two folds, one answer: a node that folds bodies too compares (never prefers either silently)
    let last = first + span_len - 1;
    let own_ring = node.shard_recent(shard);
    if let Some(own) = own_ring.and_then(|ring| ring.range(last, 1).first().filter(|r| r.0 == last).map(|r| r.1)) {
        let mine: [Fa4; 8] = crate::canon_chain::to_lanes(&own);
        if mine != c_end {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a span number only.
            eprintln!("[succinct] ⛔ span {}: the proven end differs from this node's own fold — the proof is adopted; read the fold", sp.span);
        }
    }
    // ⭐ SC5 (d): a shard this node does not fold follows by the proof — its end is the proven one
    if shard > 0 && node.shard_recent(shard).is_none() {
        if let Some(s) = node.canon_shards.get_mut(shard) {
            s.c = Some(crate::canon_chain::of_lanes(&c_end)); // a proven end that trails the chain (no window: never a reshard's input)
        }
    }
    // ⭐⭐ SC9b / SC9-EPOCH-FEES: no span states its payments' count (its chain is in public form, `span_fold_ssa::public_state`), so
    // nothing is credited per span here: the epoch's fees reach the pools at its close (`advance_merged_one_shard` at k = 1,
    // `apply_chain_span_merge` at k ≥ 2), from the one count the proof states for the whole epoch
    let st = if shard == 0 {
        &mut node.succinct
    } else {
        let Some(s) = node.succinct_shards.get_mut(shard) else { return SpanApply::Refused("a shard this node follows by the merged state") };
        s
    };
    st.c = u32s(&c_end);
    st.imt = (u32s(&i_end), n_end);
    st.next_span += 1;
    if close_parts.is_some() {
        st.g_epoch = st.c; // the next epoch starts at this close
        st.epoch_ls.clear();
    } else {
        st.g_epoch = g_epoch;
        st.epoch_ls = epoch_ls;
    }
    // ⭐ SC6 (a′): a shard's epoch close feeds the COMBINED close (every shard's, custodied or not)
    if let Some((ie, w, cp, e)) = close_parts {
        node.combined.offer(e, shard, (ie, w, cp));
        node.combined.advance();
    }
    // ⭐ U1e-d: the merger gathers every shard's adopted proof of the span (a joiner, which holds no shard's succinct state past
    // shard 0, follows the shards by the merged proof it makes), BEFORE the native advance moves the merged state past the span
    if let Some(start) = start_state {
        let k = node.k_of_epoch(first / crate::canon_carrier_core::EPOCH as u64) as usize;
        let e_start = combined_before(node, sp.span / epoch_spans).map(|c| lanes(&c));
        let heads = node.succinct.merged_mut().span_heads(sp.span);
        // ⭐⭐ U1e-h piece 3: a node that custodies every shard proves the whole tree (the span merger); otherwise its subnets'
        // members are proven where their inputs are (`SubnetMerge`) — never both, and never a node gathering shards it does not hold
        let log = (k as usize).max(1).trailing_zeros();
        if node.custodied_tag_shards(log).1 >= k as usize || !usdm_ledger::chain_timing::PARTS_TO_CUSTODIANS {
            node.span_merger.offer(sp.span, k, shard, start, sp.clone(), e_start, heads);
        } else {
            node.subnet_merge.note(sp.span, k, shard, start, &sp, e_start, heads);
        }
    }
    // ⭐⭐ U1e-d3b: the custodian's take ring — this span's core before it and the proof adopted (TAKE_RING spans, O(held))
    if let Some(core) = take_before {
        let width = node.canon_shards.width;
        if node.take_ring.width != width {
            node.take_ring = crate::canon_chain::ShardMap::new(width);
        }
        if node.take_ring.get(shard).is_none() {
            node.take_ring.insert(shard, std::collections::VecDeque::new());
        }
        if let Some(r) = node.take_ring.get_mut(shard) {
            r.retain(|(c, _)| c.next_span != core.next_span);
            r.push_back((core, blob.to_vec()));
            while r.len() > TAKE_RING {
                r.pop_front();
            }
        }
    }
    // DIGITAL-CASH-PRIVACY-REVIEWED: a span number only.
    eprintln!("[succinct] span {} adopted from its proof", sp.span);
    if shard == 0 {
        advance_merged_one_shard(node, sp.span, close_parts.map(|c| (c, sp.w_close)));
    }
    SpanApply::Adopted
}

/// ⭐⭐ SOLSTICE SC9-EPOCH-FEES — CREDIT AN EPOCH'S PAYMENTS at its close: the epoch's paying count over every shard, as the adopted
/// proof states it (a closing span proof's `w_close` at k = 1, a closing merged proof's `fees_w` at k ≥ 2), joins this fold step's
/// fee split (`Node::objects_decide_at_fold`: `payers × F`, the proving share off first, then 40/25/25/10). Called only from an
/// adoption of an epoch's LAST span, which every node adopts at the same canonical point, so every node credits the same count once.
/// DIGITAL CASH: the one number an epoch is protocol-wide (no shard's, no block's, no span's); a block's traffic moves no pool word.
/// AI RESISTANT (a): the count is a public of the proof every node checks (`8·w + seeded = n` in the closing span's circuit, summed
/// in circuit down the span-merge tree); a lying prover meets the SSA door. SCALE: one add an epoch, constant in nodes and width.
fn credit_epoch_payers(node: &mut crate::node::Node, payers: u64) {
    // ⭐⭐ SC9-PADS-FEES, THE PRODUCER SHAPE (audit 'THE FEE COMMITTEE IS WITHDRAWN'): under the pads a part's fees are paid by its tie
    // — the producer fee note, the last listed leaf, worth F·W less the live proving shares (`usdm_agg::pad_tie::producer_fee_value`),
    // credited as a note by the span fold — and the pools are credited a fixed amount a block from the producer's reward (row
    // SC9-POOL-RATE), never from the epoch's count: every slot inserts its tags, so `8·w + seeded = n` counts pads too and a credit
    // read from it would be value from nothing. So this credit is OFF by design under the pads: no count reaches any public figure.
    if usdm_agg::span_fold_ssa::PADS_TIED {
        let _ = payers;
        return;
    }
    node.fold_step_epoch_payers = node.fold_step_epoch_payers.saturating_add(payers);
}

/// ⭐ U1e-d — the MERGED state moved by a ONE-SHARD span's own proof: at width 1 the span's one proof IS the whole span, so the
/// adoption that moved shard 0's succinct state moves G (`combine` of that one state) and, at an epoch's last span, E
/// (`combined_close` over that one close, the combined chain's own rule at one shard). It reads only what the adoption itself
/// proved, at the adoption's canonical point, so every node moves the same way (the merged state is in the join voucher's digest,
/// `sync::state_digest_parts`). At k ≥ 2 only a carried merged proof moves it (`apply_chain_span_merge`): never a node's own
/// holdings, which differ between a custodian and a joiner. SCALE: one state digest and one bucket root.
fn advance_merged_one_shard(node: &mut crate::node::Node, span: u64, close: Option<(([u32; 8], [u32; 8], [u32; 8], u64), u64)>) {
    let first = span * crate::canon_carrier_core::SPAN as u64;
    if node.k_of_epoch(first / crate::canon_carrier_core::EPOCH as u64) != 1 || node.succinct.merged_mut().next_span != span {
        return;
    }
    let st = &node.succinct;
    let ls: Vec<[Fa4; 8]> = st.epoch_ls.iter().map(lanes).collect();
    let Some(s) = usdm_agg::span_merge::ShardSpanState::of_adopted(&lanes(&st.c), &(lanes(&st.imt.0), st.imt.1), &lanes(&st.g_epoch), &ls, st.next_span) else { return };
    let Some(g) = usdm_agg::span_merge::combine(&[s]) else { return };
    let m = node.succinct.merged_mut();
    let (e, payers) = match close {
        Some(((ie, w, cp, ep), paid)) => match usdm_agg::epoch_chain::combined_close(&lanes(&m.e), &[(lanes(&ie), lanes(&w), lanes(&cp))], ep) {
            Some(e) => (u32s(&e), paid),
            None => return,
        },
        None => (m.e, 0),
    };
    m.g = u32s(&g);
    m.e = e;
    m.k = 1;
    m.next_span = span + 1;
    // ⭐⭐ SC9-EPOCH-FEES: at one shard the closing span's proven paying count IS the epoch's
    if payers > 0 {
        credit_epoch_payers(node, payers);
    }
}

/// ⭐ U1e-d — the combined epoch chain's value at the START of epoch `e` (the close of `e − 1`, or the switch's genesis value
/// before its first epoch), as this node's combined chain holds it; `None` when not held.
#[must_use]
pub fn combined_before(node: &crate::node::Node, e: u64) -> Option<[u32; 8]> {
    let g = CombinedEpoch::at_genesis();
    if e <= g.next_epoch {
        return Some(g.c);
    }
    node.combined.ends.iter().find(|(x, _)| *x + 1 == e).map(|(_, c)| *c)
}

/// ⭐⭐ SOLSTICE U1e-d — APPLY a block-carried MERGED span proof: FAIL-CLOSED on the item, never on the chain. The node checks the
/// span-merge tree's ONE root against the G and E it holds, the span's 16 record heads it rang at the canon step and the span's
/// width, and adopts G_end and E_end — no per-shard state and no per-shard verification.
/// §9.6: (1) PoW — each block's own; (2) the root by `span_merge::verify_span_merge_tree` (the SSA door; every statement word
/// derived here: G, E, the headers' digest, the span, k); (3) value: none created — it moves the follower state only, and each
/// shard's fold inside it is that shard's span proof verified in circuit; (4) replay — a span is adopted once (`next_span`);
/// (5) one root verification a span plus O(log k) cached program builds; (6) parity with `apply_chain_span_proof` for every shard:
/// the same rewind depth, the same headers, `step_shard` in circuit; (7) constant in the bonded set, O(log k) in the width;
/// (8) AI RESISTANT (a): a lying merger meets the SSA door at every level of the tree.
pub fn apply_chain_span_merge(node: &mut crate::node::Node, blob: &[u8]) -> SpanApply {
    let Some((Class::SpanMerge, payload)) = unframe(blob) else { return SpanApply::NotSpan };
    if !crate::params::canon_live() {
        return SpanApply::Refused("before the network upgrade");
    }
    let Ok(mp) = postcard::from_bytes::<usdm_agg::span_merge::SpanMergeProof>(payload) else { return SpanApply::Refused("not a span merge") };
    let span_len = crate::canon_carrier_core::SPAN as u64;
    let first = mp.span * span_len;
    // ⛔ the span proof's own depth rule: only a span no reorg can rewrite
    if first + span_len + crate::node::Node::REWIND_RETAIN as u64 > node.canon_index {
        return SpanApply::Refused("the span is not yet past the rewind depth");
    }
    let m = node.succinct.merged_mut().clone();
    if mp.span != m.next_span {
        return SpanApply::Refused("not the next span this node adopts");
    }
    let Some(heads) = m.span_heads(mp.span) else { return SpanApply::Refused("a record of the span is not yet canonical here") };
    // the span's width as its own heads name it (an epoch's width, noted at its canon step)
    let Some(k) = m.span_k(mp.span) else { return SpanApply::Refused("the span's records do not name one width") };
    if u64::from(mp.k) != k {
        return SpanApply::Refused("not the span's width");
    }
    // ⭐ U1e-g: a span of a SMALLER width than G's opens an epoch after a merge reshard: its proof carries the reshard's root from
    // the G held here (over the old width) to the G it starts from; at any other span it carries none (a split keeps G)
    let opens = mp.span % usdm_agg::span_chain::EPOCH_FIXED_SPANS as u64 == 0;
    let g = match (&mp.reshard, k < m.k) {
        (Some((g_new, root)), true) if opens => {
            if !usdm_agg::span_merge::verify_reshard_tree(&lanes(&m.g), m.k as usize, &lanes(g_new), k as usize, first, root) {
                return SpanApply::Refused("the reshard does not verify against this node's merged state");
            }
            lanes(g_new)
        }
        (None, false) => lanes(&m.g),
        _ => return SpanApply::Refused("a reshard proof where the width did not merge down, or none where it did"),
    };
    let (e, g_end, e_end) = (lanes(&m.e), lanes(&mp.g_end), lanes(&mp.e_end));
    // ⭐⭐ SC9-EPOCH-FEES: a span that closes no epoch states no paying count (the statement names zero there, so a nonzero refuses)
    let closes_epoch = (mp.span + 1) % usdm_agg::span_chain::EPOCH_FIXED_SPANS as u64 == 0;
    if !closes_epoch && mp.fees_w != 0 {
        return SpanApply::Refused("a paying count on a span that closes no epoch");
    }
    if !usdm_agg::span_merge::verify_span_merge_tree(&g, &e, &g_end, &e_end, mp.fees_w, mp.span, k as usize, &heads, &mp.root, usdm_agg::span_merge::MERGE_GROUP, usdm_agg::span_merge::MERGE_FAN) {
        return SpanApply::Refused("the span merge does not verify against this node's merged state and the span's headers");
    }
    let m = node.succinct.merged_mut();
    m.g = mp.g_end;
    m.e = mp.e_end;
    m.k = k;
    m.next_span += 1;
    // ⭐⭐ U1e-d3b: the merged span that closes an epoch names its combined end (E after it): every node knows it, a custodian of some
    // shards included, so a carrier ending at that close is judged everywhere (`Node::carrier_end_index`)
    // CHAIN-OBJECT: the `Class::SpanMerge` object, verified against the merged state just above
    if closes_epoch {
        let e_close = mp.span / usdm_agg::span_chain::EPOCH_FIXED_SPANS as u64;
        node.combined.note_merged_close(e_close, mp.e_end);
        // ⭐⭐ SC9-EPOCH-FEES: the epoch's paying count over every shard, proven by the root just verified
        credit_epoch_payers(node, mp.fees_w);
    }
    // DIGITAL-CASH-PRIVACY-REVIEWED: a span number and the chain's width only.
    eprintln!("[merged] span {} adopted from its merged proof (width {k})", mp.span);
    SpanApply::Adopted
}

/// The succinct state's sidecar beside the snapshot (`<snapshot>.succinct`): written at every checkpoint, read at boot, so a
/// restart resumes the adopted span (a RAM-only state is not state). Written to a temporary name and renamed (atomic on one
/// volume). SCALE: 72 bytes and the bounded head ring.
fn sidecar(snapshot: &std::path::Path) -> std::path::PathBuf {
    let mut p = snapshot.as_os_str().to_owned();
    p.push(".succinct");
    std::path::PathBuf::from(p)
}

/// Write the sidecar.
pub fn save(snapshot: &std::path::Path, s: &Succinct) -> std::io::Result<()> {
    let bytes = postcard::to_allocvec(s).map_err(|e| std::io::Error::other(e.to_string()))?;
    let path = sidecar(snapshot);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)
}

/// ⭐ SC5 (d) — the shards' succinct states beside the snapshot (`<snapshot>.succinct-shards`), written and read like the one above.
pub fn save_shards(snapshot: &std::path::Path, s: &crate::canon_chain::ShardMap<Succinct>) -> std::io::Result<()> {
    let bytes = postcard::to_allocvec(s).map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut p = snapshot.as_os_str().to_owned();
    p.push(".succinct-shards");
    let path = std::path::PathBuf::from(p);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)
}

/// Read the shards' sidecar, when one was written.
#[must_use]
pub fn load_shards(snapshot: &std::path::Path) -> Option<crate::canon_chain::ShardMap<Succinct>> { // O1-INFINITY-REVIEWED: this node's own resume file of its per-shard follow states, the same file as before this edit; one entry a HELD shard (U1e-d3c), never a term in height
    let mut p = snapshot.as_os_str().to_owned();
    p.push(".succinct-shards");
    postcard::from_bytes(&std::fs::read(std::path::PathBuf::from(p)).ok()?).ok()
}

/// Read the sidecar, when one was written.
#[must_use]
pub fn load(snapshot: &std::path::Path) -> Option<Succinct> {
    postcard::from_bytes(&std::fs::read(sidecar(snapshot)).ok()?).ok()
}

#[cfg(test)]
mod u1e_d3b_tests {
    use super::*;

    /// ⭐⭐ U1e-d3b PIN — A CUSTODIAN KNOWS THE COMBINED ENDS FROM THE MERGED STATE: a combined chain that holds no shard's close
    /// (a custodian of some, under custody) notes each epoch's end from the merged proof that closes it; a later end moves its chain
    /// value and next epoch, an earlier one is still kept in order, a repeat changes nothing, and only `KEPT_EPOCHS` stay.
    /// TWO-PARTY-REVIEWED: the merged proof is the merger's (a chain object every node adopts, `apply_chain_span_merge`) and the
    /// combined ends are this node's reading of it; the pin holds the reading to the proof's stated ends.
    #[test]
    fn u1e_d3b_a_custodian_notes_combined_ends_from_the_merged_state() {
        let mut c = CombinedEpoch::at_genesis();
        let end = |x: u32| -> [u32; 8] { [x; 8] };
        c.note_merged_close(3, end(30));
        assert_eq!((c.next_epoch, c.c), (4, end(30)), "⛔ the merged close did not move the combined chain");
        c.note_merged_close(3, end(99));
        assert_eq!(c.ends.iter().filter(|(e, _)| *e == 3).map(|(_, x)| *x).collect::<Vec<_>>(), vec![end(30)], "⛔ a repeat changed the end");
        c.note_merged_close(2, end(20));
        assert_eq!(c.next_epoch, 4, "⛔ an older close moved the chain back");
        for e in 4..10u64 {
            c.note_merged_close(e, end(e as u32 * 10));
        }
        assert!(c.ends.len() <= CombinedEpoch::KEPT_EPOCHS, "⛔ more than KEPT_EPOCHS ends kept");
        assert!(c.ends.iter().zip(c.ends.iter().skip(1)).all(|(a, b)| a.0 < b.0), "⛔ the ends are not in epoch order");
        assert_eq!(c.ends.back().copied(), Some((9, end(90))), "⛔ the newest end is not the last merged close");
    }
}
