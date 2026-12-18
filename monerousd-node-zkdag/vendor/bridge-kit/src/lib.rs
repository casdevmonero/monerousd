// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//! ⭐ A-F212 RESTORE HALF, P2 (lane eco, 2026-12-06; A-F237, A-F238; docs/UPGRADABILITY-DEEP-AUDIT-20261202.md §"A-F212 restore
//! half") — THE BRIDGE'S ABSENCE CARRIER, FROZEN, SO AN UPGRADED WALLET MAKES THE CARRY KIT THE BRIDGE WALLET WOULD HAVE MADE.
//!
//! A note made before the Solstice handoff crosses by ONE carry: the bridge release's own spend wrapper at the bridge chain's
//! end, judged by the bridge's door frozen in `bridge-carry-v76`. That door admits only the bridge's SPAN-form walk (a carrier
//! built record by record), so a kit is made only by walking the bridge's records with the bridge's carrier. Until this crate
//! only the bridge wallet could, and only while it ran to the halt: a person who restored from the phrase after the handoff, or
//! ran an older release and updated late, held no kit (pillar 5: money never depends on updating by a date). This crate is the
//! bridge's carrier exactly (`canon_carrier_core.rs`, byte for byte, sha256 in `FROZEN-FROM`; the bridge, the live release and
//! the frozen provers all ran that one file), over the bridge's prover crates frozen as `vendor/Plonky3-v76`, with the seven
//! record helpers it reads copied verbatim from the bridge's `canon_chain.rs`. BORROWED: zcashd kept the Sprout code compiled in
//! after Sapling.
//!
//! What it gives an upgraded wallet (plain integers in and out, so no frozen type meets a type of the current release):
//! - [`KitWalk::starting_at`] — a walk for ONE note from a span-aligned start, fed the bridge's kept records
//!   (`/canon/records-v76`): a note made inside the kept ring gets its kit with nothing saved (the seed-only restore).
//! - [`KitWalk::resume`] — the old release's own saved carrier (`<store>.canon-carrier`, which the bridge and the live release
//!   write in this layout): a late updater's note of ANY age gets its kit by walking only the records after where its wallet
//!   stopped (A-F237: the upgraded wallet must move that file aside before its own carrier overwrites it).
//! - [`padded_end`] — A-F238: the bridge end a carry is judged against is the frozen canon head PADDED to the next span close
//!   with the bridge's own idle records. A carrier's proven end moves only at a span close, so an end that is not one can never
//!   be reached by any kit; the migrating node keeps the padded end and every kit maker absorbs the same idle records
//!   ([`KitWalk::pad_to_span`]) before it proves.
//! What it does not do: decide anything for the chain. Every kit it makes is judged by every node's frozen door, so a wrong
//! record, end or note here only makes a kit that door refuses.
//! AI RESISTANT: (a) — the wrapper is a proof every node checks; a lying node serving forged records makes a walk that fails its
//! own end check here or a kit the door refuses.
//! SAFE AT SCALE: one walk per note, a carrier of the family's one size; work = the records from the note's making (or from where
//! its old carrier stopped) to the padded end, at most the bridge's kept ring, a set FIXED when the bridge chain stopped (it never
//! grows: no term in height, upgrades or users). [`padded_end`]: at most SPAN − 1 idle steps.
//! DISK: no growth term — this crate writes no file and keeps no store; [`KitWalk::wrapper`] returns one wrapper's bytes per note
//! held at the handoff, which the wallet puts in the kit file it already keeps (a closed set fixed at H: f(fixed constants)). A
//! walk lives in memory for one kit (one carrier of the family's one size) and is dropped.
//! After a year: nothing accumulates (a walk lives for one kit; the kept ring and the end never change after the handoff).
//! TIME: one SPAN-form leaf (~6.3 s, the bridge's figure, NOT MEASURED here) per 16 records from the note's making to the end, per
//! note, once; a note made before the kept ring with no old carrier cannot be walked (the A-F120 class, named, never hidden).

pub mod canon_carrier_core;

/// The bridge release's `params::SPINE_RING_LEN` (b7ecbb4ad params.rs:1420), read by the carrier's `REWIND_SPANS`.
pub mod params {
    pub const SPINE_RING_LEN: usize = 64; // PRODUCTION-SCALE-REVIEWED: the bridge release's own production value (b7ecbb4ad params.rs:1420), frozen verbatim — not a test count
}

/// The bridge release's fixed block sizes (b7ecbb4ad cover.rs:48, 55, 440), read by the record shape.
pub mod cover {
    pub const BLOCK_FIXED_TX_COUNT: usize = 256;
    pub const BLOCK_FIXED_NOTE_COUNT: usize = BLOCK_FIXED_TX_COUNT;
    pub const BLOCK_FIXED_NULLIFIER_COUNT: usize = BLOCK_FIXED_NOTE_COUNT;
}

/// The bridge release's chain value type (b7ecbb4ad spend_frontier.rs:80).
pub mod spend_frontier {
    pub type Digest4 = usdm_decider::poseidon2_compress::Digest;
}

/// The bridge release's record helpers, verbatim (b7ecbb4ad canon_chain.rs:211-262, 274-278, 307-330).
pub mod canon_chain {
    use crate::spend_frontier::Digest4;
    use p3_field::{PrimeCharacteristicRing, PrimeField32};
    use usdm_agg::absence_ssa::{filler_tag, out_aux, Chunk, Lanes, Record, CHUNK_TAGS};
    use usdm_decider::hiding_decider::Fa4;

    /// A tag's lanes as the carrier's circuit reads them: `nf_to_limbs` (Poseidon2 lanes, each < p) as field elements.
    #[must_use]
    pub fn tag_lanes(tag: &[u8; 32]) -> Lanes {
        let d = usdm_decider::nf_sparse_air::nf_to_limbs(tag);
        core::array::from_fn(|i| Fa4::from_u32(d[i] as u32))
    }

    #[must_use]
    pub fn to_lanes(d: &Digest4) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u32(d[i] as u32))
    }

    #[must_use]
    pub fn of_lanes(l: &Lanes) -> Digest4 {
        core::array::from_fn(|i| u64::from(l[i].as_canonical_u32()))
    }

    /// A chain value as 32 bytes (eight lanes, each a little-endian u32): the wire form of a record end.
    #[must_use]
    pub fn digest_bytes(d: &Digest4) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[4 * i..4 * i + 4].copy_from_slice(&(d[i] as u32).to_le_bytes());
        }
        out
    }

    /// The inverse of [`digest_bytes`]; `None` for a lane at or above the field's modulus (one value, one encoding).
    #[must_use]
    pub fn digest_of_bytes(b: &[u8; 32]) -> Option<Digest4> {
        let mut d = [0u64; 8];
        for i in 0..8 {
            let v = u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().ok()?);
            if Fa4::from_u32(v).as_canonical_u32() != v {
                return None;
            }
            d[i] = u64::from(v);
        }
        Some(d)
    }

    /// The chain before any record: a domain image, never zero.
    #[must_use]
    pub fn genesis() -> Digest4 {
        // "CANONCH2"
        let dom: Lanes = core::array::from_fn(|i| Fa4::from_u32([0x4341_4E4F, 0x4E43_4832, 0, 0, 0, 0, 0, 1][i]));
        of_lanes(&usdm_agg::absence_ssa::nfs_digest(&[(dom, [Fa4::ZERO; 8])]))
    }

    /// The END lane of record `index` (the chain's OWN record count, 0 first): the carrier's one definition.
    pub use usdm_agg::absence_ssa::end_aux;

    pub const RECORD_TAGS: usize = crate::cover::BLOCK_FIXED_NULLIFIER_COUNT;
    pub const RECORD_LEAVES: usize = crate::cover::BLOCK_FIXED_NOTE_COUNT;
    pub const RECORD_TAG_CHUNKS: usize = RECORD_TAGS / CHUNK_TAGS;
    pub const RECORD_OUT_CHUNKS: usize = RECORD_LEAVES / CHUNK_TAGS;

    fn whole_chunks(mut lanes: Vec<Lanes>, filler_from: u64, chunks: usize) -> Vec<Vec<Lanes>> {
        // the one shape; a caller that passed more than a record holds gets whole chunks of it (another shape, which every
        // carrier refuses), never a truncation that would drop a tag from the chain
        let target = (chunks * CHUNK_TAGS).max(lanes.len().div_ceil(CHUNK_TAGS) * CHUNK_TAGS);
        let mut i = filler_from;
        while lanes.len() < target {
            lanes.push(filler_tag(i));
            i += 1;
        }
        lanes.chunks(CHUNK_TAGS).map(<[Lanes]>::to_vec).collect()
    }

    /// Record `index` as the chain absorbs it: its tags in order (domain fillers to whole chunks, aux zero), then its output
    /// leaves (fillers from a disjoint range, aux `out_aux`, the last one [`end_aux`]). At least one chunk of each, so an idle
    /// record still steps the chain.
    #[must_use]
    pub fn record(tags: &[[u8; 32]], leaves: &[Digest4], index: u64) -> Record {
        let tags: Vec<Chunk> =
            whole_chunks(tags.iter().map(tag_lanes).collect(), 0, RECORD_TAG_CHUNKS).into_iter().map(|c| (c, [Fa4::ZERO; 8])).collect();
        let oc = whole_chunks(leaves.iter().map(to_lanes).collect(), 1 << 40, RECORD_OUT_CHUNKS);
        let n = oc.len();
        let outs: Vec<Chunk> = oc.into_iter().enumerate().map(|(k, c)| (c, if k + 1 == n { end_aux(index) } else { out_aux() })).collect();
        Record { tags, outs }
    }
}

use canon_carrier_core::{CanonCarrier, SPAN};
use canon_chain::{digest_of_bytes, of_lanes, record, tag_lanes, to_lanes};
use serde::{Deserialize, Serialize};
use usdm_agg::absence_ssa::Entry;

/// A chain value, a leaf or a blind as eight canonical lanes (the bridge's `Digest4`).
pub type Digest = [u64; 8];

/// The bridge's absence object as a kit's `wrapper_hex` holds it: postcard `Vec<{proof, end}>` (the bridge release's
/// `nf_sparse::CanonAbsence`, b7ecbb4ad nf_sparse.rs:4665; the upgraded wallet's `carry_kit::BridgeAbsence` reads it).
#[derive(Serialize, Deserialize)]
struct BridgeAbsence {
    proof: Vec<u8>,
    end: Digest,
}

/// ⭐ A-F238 — THE BRIDGE END A CARRY IS JUDGED AGAINST: the frozen canon head (`count` records, chain value `end`) stepped
/// through the bridge's own idle records (`record(&[], &[], i)`: fillers only, no tag, no leaf) up to the next span close, as
/// `(count, end)`. A head already on a span close is returned as it is. The idle records hold no note and no nullifier, so a
/// note's absence to the padded end is its absence to the head. `None` only for a malformed record (never for these).
/// SCALE: at most SPAN − 1 chain steps, once per migrating node and once per kit.
#[must_use]
pub fn padded_end(count: u64, end: &Digest) -> Option<(u64, Digest)> {
    let span = SPAN as u64;
    let mut c = to_lanes(end);
    let mut i = count;
    while i % span != 0 {
        c = usdm_agg::absence_u::step(&c, &record(&[], &[], i))?;
        i += 1;
    }
    Some((i, of_lanes(&c)))
}

/// ⭐ A-F237 — whether `saved` is a carrier file in the old releases' layout (`postcard(Vec<CanonCarrier>)` of the bridge and live
/// releases), read STRICTLY: the whole file decodes and nothing is left over. The upgraded wallet keeps such a file aside before its
/// own carrier, a different layout at the same path, reads or overwrites it.
#[must_use]
pub fn is_old_carrier(saved: &[u8]) -> bool {
    postcard::take_from_bytes::<Vec<CanonCarrier>>(saved).is_ok_and(|(lists, rest)| rest.is_empty() && !lists.is_empty())
}

/// The bridge chain's value before any record (its `canon_chain::genesis`), the start of a walk from record 0.
#[must_use]
pub fn bridge_genesis() -> Digest {
    canon_chain::genesis()
}

/// One note's walk over the bridge's records to the padded end: its carrier and the note's entry (the nullifier's tag lanes and
/// the leaf), exactly as the bridge wallet registers a note (`canon_carrier::entry_of`).
pub struct KitWalk {
    c: CanonCarrier,
    entry: Entry,
}

fn entry_of(nf: &[u8; 32], leaf: &Digest) -> Entry {
    (tag_lanes(nf), to_lanes(leaf))
}

impl KitWalk {
    /// A walk for the note `(nf, leaf)` (its nullifier's 32 bytes, its leaf) that starts right after record `start_index − 1`,
    /// whose chain value is `start_end` ([`bridge_genesis`] at index 0). The start must be a span close (a carrier's ends fall on
    /// global span closes, A-F114) at or before the note's making record; the note joins the carrier when the span that makes
    /// it is absorbed.
    pub fn starting_at(start_end: &Digest, start_index: u64, nf: &[u8; 32], leaf: &Digest) -> Result<Self, String> {
        if start_index % SPAN as u64 != 0 {
            return Err(format!("a walk starts on a span close: record {start_index} is not one"));
        }
        let mut c = CanonCarrier::starting_at(to_lanes(start_end), start_index);
        let entry = entry_of(nf, leaf);
        c.pending.push(entry);
        Ok(Self { c, entry })
    }

    /// ⭐ A-F237 — the walk the old release's wallet already made for the note `(nf, leaf)`: the list of its saved carrier file
    /// (`postcard(Vec<CanonCarrier>)`, the layout the bridge and the live release write) that holds the note in a slot or
    /// waiting for its span. `None` when the file is not that layout or holds no such list.
    #[must_use]
    pub fn resume(saved: &[u8], nf: &[u8; 32], leaf: &Digest) -> Option<Self> {
        let lists: Vec<CanonCarrier> = postcard::from_bytes(saved).ok()?;
        let entry = entry_of(nf, leaf);
        let c = lists.into_iter().find(|c| c.slots.contains(&entry) || c.pending.contains(&entry))?;
        Some(Self { c, entry })
    }

    /// The record index this walk reads next.
    #[must_use]
    pub fn expects(&self) -> u64 {
        self.c.expects()
    }

    /// Absorb record `index` as the bridge served it (`/canon/records-v76`: its end, its tags, its leaves, 32 bytes each). At a
    /// span close the carrier's own end must be the served end, so a node serving another chain is refused here.
    pub fn absorb(&mut self, index: u64, end: &[u8; 32], tags: &[[u8; 32]], leaves: &[[u8; 32]]) -> Result<(), String> {
        let leaves: Vec<Digest> = leaves.iter().map(|b| digest_of_bytes(b).ok_or("a non-canonical leaf")).collect::<Result<_, _>>()?;
        let want = digest_of_bytes(end).ok_or("a non-canonical chain value")?;
        self.c.absorb(index, &record(tags, &leaves, index))?;
        if self.c.buffer.is_empty() && of_lanes(&self.c.end) != want {
            return Err(format!("record {index}'s chain end is not the one this walk computes: the node serves another chain"));
        }
        Ok(())
    }

    /// ⭐ A-F238 — absorb the bridge's idle records from where the walk stands (one past the bridge's last record) to the next
    /// span close: the same records [`padded_end`] steps, so the walk ends where every node judges the carry.
    pub fn pad_to_span(&mut self) -> Result<(), String> {
        while self.c.expects() % SPAN as u64 != 0 {
            let i = self.c.expects();
            self.c.absorb(i, &record(&[], &[], i))?;
        }
        Ok(())
    }

    /// Whether the note holds a slot: made in the records walked and spent in none of them.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.c.slots.contains(&self.entry)
    }

    /// The kit's wrapper bytes (what a kit's `wrapper_hex` holds): the bridge's spend of the note, bound to its nullifier and
    /// the carry's leaf-commitment blind `lc_blind`, at the walk's end, which must be `end` (the padded bridge end).
    pub fn wrapper(&self, nf: &[u8; 32], lc_blind: &Digest, end: &Digest) -> Result<Vec<u8>, String> {
        if !self.c.buffer.is_empty() {
            return Err("the walk stands inside a span: pad it to the span close first".into());
        }
        if of_lanes(&self.c.end) != *end {
            return Err("the walk does not stand at the bridge's end".into());
        }
        let j = self.c.slots.iter().position(|s| *s == self.entry).ok_or("the note was not made in the records walked, or was spent in them")?;
        let binder = usdm_decider::poseidon2_compress::digest_from_bytes(nf).ok_or("the nullifier is not a canonical digest")?;
        let (w, e) = self.c.spend(j, to_lanes(&binder), to_lanes(lc_blind))?;
        postcard::to_allocvec(&vec![BridgeAbsence { proof: w, end: of_lanes(&e) }]).map_err(|e| e.to_string())
    }
}

/// One bridge record as the node serves it (`/canon/records-v76`): its index, its chain end, its tags and its leaves, 32 bytes each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    pub i: u64,
    pub end: [u8; 32],
    pub tags: Vec<[u8; 32]>,
    pub leaves: Vec<[u8; 32]>,
}

/// What one note's walk ends in: the kit's wrapper bytes, or the plain reason no walk can reach it (decided once, never retried).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KitOutcome {
    Wrapper(Vec<u8>),
    Unreachable(String),
}

/// ⭐ A-F212 RESTORE HALF, P2 (A-F237, A-F238; lane eco, 2026-12-06) — ONE NOTE'S KIT FROM THE BRIDGE'S KEPT RECORDS: the wrapper the
/// bridge wallet would have made for the note `(nf, leaf)` at the bridge's padded end `end_e`, with the carry's blind `lc_blind`.
/// The node keeps the bridge's records `[oldest, next)` (`page(from)` reads them, at most a page at a time, oldest first).
///
/// The walk is the old release's own carrier when `old_carrier` (the file that release saved, kept aside by the upgraded wallet)
/// holds the note: it goes on from where that wallet stopped. Otherwise it starts at the span close at or before the record that
/// made the note, from the chain value the record before it served (the bridge's genesis at record 0), exactly where the bridge
/// wallet's carrier could have stood. Either walk absorbs every record to `next`, the idle records to the span close
/// ([`KitWalk::pad_to_span`]), then proves. `Err` is a fault worth another try (the node did not answer, or served another chain:
/// each span close's end is checked against the walk's own); `Unreachable` is final: the note was made before the records the node
/// keeps and no saved carrier holds it, or in the first records of the kept ring before a span close the node keeps (the A-F120
/// class: an archive of the bridge's older records is the open piece), or it was spent on the bridge chain.
/// SCALE: one read of the kept records (a constant ring fixed at the handoff) and one proof a span from the note's making record
/// to the end, once per held pre-upgrade note, never per height or per later spend. AI RESISTANT: (a) — every span close is
/// checked against the served chain here, and the kit is judged by every node's frozen door at its own `end_e`, so a lying node
/// can only make a kit that is refused.
pub fn make_wrapper(
    old_carrier: Option<&[u8]>,
    oldest: u64,
    next: u64,
    end_e: &Digest,
    nf: &[u8; 32],
    leaf: &Digest,
    lc_blind: &Digest,
    mut page: impl FnMut(u64) -> Result<Vec<Served>, String>,
) -> Result<KitOutcome, String> {
    let span = SPAN as u64;
    let leaf_b = canon_chain::digest_bytes(leaf);
    let mut walk = old_carrier.and_then(|b| KitWalk::resume(b, nf, leaf));
    if let Some(w) = &walk {
        if w.expects() < oldest && w.expects() < next {
            return Ok(KitOutcome::Unreachable(format!(
                "this wallet's saved bridge carrier stops at record {}, and the node keeps the bridge's records from {oldest} only",
                w.expects()
            )));
        }
    }
    let mut at = walk.as_ref().map_or(oldest, KitWalk::expects);
    // the fresh walk's search: the chain value after the record before `at`, and the records since the last span close
    let mut prev_end: Option<Digest> = (at == 0).then(bridge_genesis);
    let (mut since_close, mut close_at): (Vec<Served>, Option<(u64, Digest)>) = (Vec::new(), None);
    while at < next {
        let recs = page(at)?;
        if recs.is_empty() {
            return Err(format!("the node's kept bridge records stop at {at}, before their end {next}"));
        }
        for r in recs {
            if r.i != at {
                return Err(format!("the node served record {} where record {at} was read", r.i));
            }
            at += 1;
            if let Some(w) = walk.as_mut() {
                w.absorb(r.i, &r.end, &r.tags, &r.leaves)?;
                continue;
            }
            if r.i % span == 0 {
                since_close.clear();
                close_at = prev_end.map(|e| (r.i, e));
            }
            prev_end = Some(digest_of_bytes(&r.end).ok_or("a non-canonical chain value")?);
            let made_here = r.leaves.contains(&leaf_b);
            since_close.push(r); // O1-INFINITY-REVIEWED: cleared at every span close, so at most SPAN records
            if made_here {
                let Some((s, start)) = close_at else {
                    return Ok(KitOutcome::Unreachable(
                        "made in the bridge's first kept records, before a span close whose chain value the node keeps".into(),
                    ));
                };
                let mut w = KitWalk::starting_at(&start, s, nf, leaf)?;
                for b in since_close.drain(..) {
                    w.absorb(b.i, &b.end, &b.tags, &b.leaves)?;
                }
                walk = Some(w);
            }
        }
    }
    let Some(mut w) = walk else {
        return Ok(KitOutcome::Unreachable("made before the bridge records the node keeps, and no saved bridge carrier holds it".into()));
    };
    w.pad_to_span()?;
    if !w.holds() {
        return Ok(KitOutcome::Unreachable("spent on the bridge chain before the upgrade: nothing is left to carry".into()));
    }
    w.wrapper(nf, lc_blind, end_e).map(KitOutcome::Wrapper)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bridge records `0..from + n`, served from `from` on: each carries one tag of its own; the note's leaf is made in record
    /// `made_at` and, when `spent_at` names a record, its nullifier is that record's second tag.
    fn records(from: u64, n: u64, nf: &[u8; 32], leaf: &Digest, made_at: u64, spent_at: Option<u64>) -> Vec<(u64, [u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>)> {
        let mut c = to_lanes(&bridge_genesis());
        let mut out = Vec::new();
        for i in 0..from + n {
            let mut tags = vec![*blake3::hash(&i.to_le_bytes()).as_bytes()];
            if spent_at == Some(i) {
                tags.push(*nf);
            }
            let leaves: Vec<Digest> = if i == made_at { vec![*leaf] } else { Vec::new() };
            c = usdm_agg::absence_u::step(&c, &record(&tags, &leaves, i)).expect("a bridge record steps");
            if i >= from {
                out.push((i, canon_chain::digest_bytes(&of_lanes(&c)), tags, leaves.iter().map(canon_chain::digest_bytes).collect()));
            }
        }
        out
    }

    fn note() -> ([u8; 32], Digest) {
        // a nullifier and a leaf in canonical form (each lane below the field's modulus)
        let nf_d: Digest = [11, 12, 13, 14, 15, 16, 17, 18];
        (usdm_decider::poseidon2_compress::digest_to_bytes(&nf_d), [21, 22, 23, 24, 25, 26, 27, 28])
    }

    fn leaf_commit(leaf: &Digest, nf: &[u8; 32], blind: &Digest) -> (Digest, Digest) {
        let binder = usdm_decider::poseidon2_compress::digest_from_bytes(nf).expect("a canonical nullifier");
        (binder, of_lanes(&usdm_agg::absence_ssa::leaf_commit(&to_lanes(leaf), &to_lanes(&binder), &to_lanes(blind))))
    }

    fn one_wrapper(bytes: &[u8]) -> BridgeAbsence {
        let mut list: Vec<BridgeAbsence> = postcard::from_bytes(bytes).expect("the kit's wrapper decodes");
        assert_eq!(list.len(), 1, "one wrapper a kit");
        list.remove(0)
    }

    /// ⭐ A-F238 + P2 — A RESTORED WALLET'S KIT FOR A NOTE OF A CHAIN THAT STOPPED OFF A SPAN CLOSE IS ACCEPTED BY THE FROZEN DOOR
    /// AT THE PADDED END, AND A KIT CAN NEVER END AT THE UNPADDED ONE. The bridge chain stops after 20 records (20 % 16 = 4); a
    /// note made in record 3 is walked from genesis with nothing saved. Padded with the bridge's idle records, the walk's kit is
    /// accepted by `bridge-carry-v76` (the door every Solstice node runs) at [`padded_end`]; refused at the head's own end (the
    /// value the migrating node kept before this fix), where no walk can stand at all (its end moves only at span closes).
    #[test]
    fn af238_a_restored_kit_is_accepted_at_the_padded_bridge_end_and_never_at_an_unaligned_one() {
        let (nf, leaf) = note();
        let recs = records(0, 20, &nf, &leaf, 3, None);
        let head_end = canon_chain::digest_of_bytes(&recs.last().expect("20 records").1).expect("a canonical end");
        let (count, e) = padded_end(20, &head_end).expect("the end pads");
        assert_eq!(count, 32, "the head of 20 records pads to the next span close");
        assert_ne!(e, head_end, "padding moves the end");
        let mut w = KitWalk::starting_at(&bridge_genesis(), 0, &nf, &leaf).expect("a walk from genesis");
        for (i, end, tags, leaves) in &recs {
            w.absorb(*i, end, tags, leaves).expect("a served record absorbs");
        }
        assert!(w.wrapper(&nf, &[1, 2, 3, 4, 5, 6, 7, 8], &head_end).is_err(), "no walk stands at an end off a span close");
        w.pad_to_span().expect("the idle records absorb");
        assert!(w.holds(), "the note was made and never spent");
        let blind: Digest = [31, 32, 33, 34, 35, 36, 37, 38];
        let ab = one_wrapper(&w.wrapper(&nf, &blind, &e).expect("the kit proves at the padded end"));
        assert_eq!(ab.end, e, "the kit ends at the padded end");
        let (binder, lc) = leaf_commit(&leaf, &nf, &blind);
        assert!(bridge_carry_v76::wrapper_holds(&ab.proof, &nf, &binder, &lc, &e), "the frozen door accepts the restored kit");
        assert!(!bridge_carry_v76::wrapper_holds(&ab.proof, &nf, &binder, &lc, &head_end), "⛔ the kit passed at the unpadded end");
    }

    /// ⭐ A-F237 — A LATE UPDATER'S OLD CARRIER IS RESUMED, AND A SPENT NOTE GETS NO KIT. A carrier the old release saved after 16
    /// records (the layout the bridge and live releases write) is found by the note's entry and walked on to the padded end:
    /// its kit is the door's. A note whose nullifier a later record carries holds no slot and makes no kit.
    #[test]
    fn af237_an_old_releases_saved_carrier_resumes_to_a_kit_and_a_spent_note_makes_none() {
        let (nf, leaf) = note();
        let recs = records(0, 40, &nf, &leaf, 5, None);
        let mut old = KitWalk::starting_at(&bridge_genesis(), 0, &nf, &leaf).expect("the old wallet's walk");
        for (i, end, tags, leaves) in &recs[..16] {
            old.absorb(*i, end, tags, leaves).expect("absorbs");
        }
        let saved = postcard::to_allocvec(&vec![old.c.clone()]).expect("the old release's file");
        assert!(is_old_carrier(&saved), "the old releases' file is read as theirs");
        assert!(!is_old_carrier(&[saved.as_slice(), &[0u8]].concat()), "a file with bytes left over is not theirs");
        assert!(!is_old_carrier(&saved[..saved.len() - 1]), "a cut file is not theirs");
        assert!(KitWalk::resume(&saved, &[9u8; 32], &leaf).is_none(), "another note's entry finds no list");
        let mut w = KitWalk::resume(&saved, &nf, &leaf).expect("the late updater's list");
        assert_eq!(w.expects(), 16, "it resumes where the old wallet stopped");
        for (i, end, tags, leaves) in &recs[16..] {
            w.absorb(*i, end, tags, leaves).expect("absorbs");
        }
        w.pad_to_span().expect("pads");
        let head_end = canon_chain::digest_of_bytes(&recs.last().expect("40").1).expect("canonical");
        let (_, e) = padded_end(40, &head_end).expect("pads");
        let blind: Digest = [41, 42, 43, 44, 45, 46, 47, 48];
        let ab = one_wrapper(&w.wrapper(&nf, &blind, &e).expect("the resumed kit proves"));
        let (binder, lc) = leaf_commit(&leaf, &nf, &blind);
        assert!(bridge_carry_v76::wrapper_holds(&ab.proof, &nf, &binder, &lc, &e), "the door accepts the resumed kit");

        let spent = records(0, 32, &nf, &leaf, 5, Some(20));
        let mut s = KitWalk::starting_at(&bridge_genesis(), 0, &nf, &leaf).expect("a walk");
        for (i, end, tags, leaves) in &spent {
            s.absorb(*i, end, tags, leaves).expect("absorbs");
        }
        assert!(!s.holds(), "a note spent in the bridge's records holds no slot");
        let end32 = canon_chain::digest_of_bytes(&spent.last().expect("32").1).expect("canonical");
        assert!(s.wrapper(&nf, &blind, &end32).is_err(), "⛔ a spent note made a kit");
    }

    type Rec = (u64, [u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>);

    /// The node's pages over `recs`: seven records a page, so pages cross span closes.
    fn pager(recs: &[Rec]) -> impl FnMut(u64) -> Result<Vec<Served>, String> + '_ {
        move |from| Ok(recs.iter().filter(|r| r.0 >= from).take(7).map(|(i, end, tags, leaves)| Served { i: *i, end: *end, tags: tags.clone(), leaves: leaves.clone() }).collect())
    }

    fn padded(recs: &[Rec], count: u64) -> Digest {
        let head = canon_chain::digest_of_bytes(&recs.last().expect("records").1).expect("a canonical end");
        padded_end(count, &head).expect("the end pads").1
    }

    /// The outcome for a note made in record `made` (and spent in `spent`) of a bridge chain of 45 records, the node keeping 5..45.
    fn kept_from_5(made: u64, spent: Option<u64>) -> KitOutcome {
        let (nf, leaf) = note();
        let r = records(5, 40, &nf, &leaf, made, spent);
        make_wrapper(None, 5, 45, &padded(&r, 45), &nf, &leaf, &[51, 52, 53, 54, 55, 56, 57, 58], pager(&r)).expect("the walk ends")
    }

    /// ⭐ A-F212 P2 — A WALLET RESTORED AFTER THE UPGRADE, WITH NOTHING SAVED, FINDS ITS NOTE IN THE BRIDGE RECORDS THE NODE KEEPS AND
    /// MAKES THE KIT THE FROZEN DOOR TAKES; WHAT NO WALK CAN REACH IS NAMED, NEVER GUESSED; A LYING NODE GETS NO KIT. The bridge chain
    /// stopped after 45 records (off a span close); the node keeps records 5..45. A note made in record 21 is found and proven at
    /// the padded end (48). One made in record 7 (before the ring's first span close), one made in record 2 (before the ring) and
    /// one spent in record 30 are each `Unreachable` with their reason. A node that serves record 31 (a span close) with another
    /// chain value is refused with an error, and no kit is made.
    #[test]
    fn p2_a_restored_wallet_makes_the_doors_kit_from_the_kept_records_and_names_what_it_cannot_reach() {
        let (nf, leaf) = note();
        let blind: Digest = [51, 52, 53, 54, 55, 56, 57, 58];
        let recs = records(5, 40, &nf, &leaf, 21, None);
        let e = padded(&recs, 45);
        let got = make_wrapper(None, 5, 45, &e, &nf, &leaf, &blind, pager(&recs)).expect("the walk ends");
        let bytes = match got {
            KitOutcome::Wrapper(b) => b,
            other => panic!("⛔ the note made in record 21 got no kit: {other:?}"),
        };
        let ab = one_wrapper(&bytes);
        assert_eq!(ab.end, e, "the kit ends at the padded end");
        let (binder, lc) = leaf_commit(&leaf, &nf, &blind);
        assert!(bridge_carry_v76::wrapper_holds(&ab.proof, &nf, &binder, &lc, &e), "the frozen door accepts the restored kit");

        let early = kept_from_5(7, None);
        assert!(matches!(&early, KitOutcome::Unreachable(w) if w.contains("first kept records")), "made at 7: {early:?}");
        let before = kept_from_5(2, None);
        assert!(matches!(&before, KitOutcome::Unreachable(w) if w.contains("made before")), "made at 2: {before:?}");
        let gone = kept_from_5(21, Some(30));
        assert!(matches!(&gone, KitOutcome::Unreachable(w) if w.contains("spent on the bridge chain")), "spent at 30: {gone:?}");

        let mut lie = recs.clone();
        let at31 = lie.iter_mut().find(|r| r.0 == 31).expect("record 31");
        at31.1 = canon_chain::digest_bytes(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(make_wrapper(None, 5, 45, &e, &nf, &leaf, &blind, pager(&lie)).is_err(), "⛔ a node serving another chain got a kit made");
    }

    /// ⭐ A-F237 through [`make_wrapper`] — A LATE UPDATER'S SAVED CARRIER IS GONE ON FROM, EVEN FOR A NOTE OLDER THAN THE KEPT RING;
    /// A CARRIER THAT STOPPED BEFORE THE RING IS NAMED. The old wallet saved its carrier after 16 records (the note made in record
    /// 3); the node keeps records 10..37. The kit is made from the saved carrier and the door takes it at the padded end (48),
    /// though no fresh walk could reach a note made in record 3. With the ring kept from 20, the saved carrier (it expects 16) is
    /// `Unreachable`.
    #[test]
    fn af237_make_wrapper_goes_on_from_a_late_updaters_carrier_and_names_one_that_stopped_before_the_ring() {
        let (nf, leaf) = note();
        let blind: Digest = [61, 62, 63, 64, 65, 66, 67, 68];
        let all = records(0, 37, &nf, &leaf, 3, None);
        let mut old = KitWalk::starting_at(&bridge_genesis(), 0, &nf, &leaf).expect("the old wallet's walk");
        for (i, end, tags, leaves) in &all[..16] {
            old.absorb(*i, end, tags, leaves).expect("absorbs");
        }
        let saved = postcard::to_allocvec(&vec![old.c.clone()]).expect("the old release's file");
        let kept: Vec<Rec> = all.iter().filter(|r| r.0 >= 10).cloned().collect();
        let e = padded(&all, 37);
        let got = make_wrapper(Some(&saved), 10, 37, &e, &nf, &leaf, &blind, pager(&kept)).expect("the walk ends");
        let bytes = match got {
            KitOutcome::Wrapper(b) => b,
            other => panic!("⛔ the late updater's note got no kit: {other:?}"),
        };
        let ab = one_wrapper(&bytes);
        let (binder, lc) = leaf_commit(&leaf, &nf, &blind);
        assert!(bridge_carry_v76::wrapper_holds(&ab.proof, &nf, &binder, &lc, &e), "the door accepts the resumed kit");
        assert_eq!(
            make_wrapper(None, 10, 37, &e, &nf, &leaf, &blind, pager(&kept)).expect("the walk ends"),
            KitOutcome::Unreachable("made before the bridge records the node keeps, and no saved bridge carrier holds it".into()),
            "without the saved carrier the note is out of reach"
        );
        let later: Vec<Rec> = all.iter().filter(|r| r.0 >= 20).cloned().collect();
        let out = make_wrapper(Some(&saved), 20, 37, &e, &nf, &leaf, &blind, pager(&later)).expect("the walk ends");
        assert!(matches!(&out, KitOutcome::Unreachable(w) if w.contains("stops at record 16")), "{out:?}");
    }
}
