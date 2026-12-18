// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! ⭐⭐ SOLSTICE SC8 g5 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC8 g3 + g5") — THE PART FETCH: once a wide block's parts
//! j ≥ 1 leave the common gossip (`block::parts_off_the_wire`, under `chain_timing::PARTS_TO_CUSTODIANS`), a node that custodies
//! part j of a block it received asks its peers for that part (`[37][block id 32][part u32 LE]`, 37 bytes), and keeps the answer
//! (`PARTBDY1 ‖ id ‖ part u32 ‖ postcard(block::PartBody)`) only when it hashes to the header's sidecar for the part, its pair
//! lane to the header's part DA root and its bodies number the header's count (`block::merge_part`). BORROWED: Bitcoin's getdata
//! (a block's pieces asked by id from whoever holds them), Ethereum PeerDAS (a column asked by its custodian).
//!
//! THE WAIT IS BOUNDED AND ITS EXPIRY DOES THE WORK (THE CASH LAYER ALWAYS WORKS): a block whose custodied parts are not all held
//! is held here at most [`PART_WAIT_MS`] (the slowest spacing a sharded chain targets, `chain_timing::SPACING_MAX_MS`), then
//! admitted with what it carries: the fold then follows each shard whose part it lacks by that shard's span proof (it gives up its
//! custody of the shard, `fold_block_lockstep`), so neither the chain, the node nor any other shard waits on a withheld part.
//!
//! §9.6 — the new ingress path: (1) PoW — none here: a part joins a block that already passed its door (PoW, the off-lock verify);
//! (2) the part's own binding — its header sidecar, DA root and count (`merge_part`); its ledger is the root's (R3, R4, R6b);
//! (3) value: a part cannot create value — it is bytes the block's id already commits, and the merged block's door rules are its
//! own; (4) replay: a part already held is refused by `merge_part` (one slot a part); (5) work bound: an answer is at most one
//! part's bytes (≤ the transport's frame), the ring holds at most [`PART_WAIT_RING`] blocks, the asks a tick are the ring's missing
//! parts; (6) parity: the same checks the block door makes of a carried part (`consensus.rs` sidecar and DA root); (7) SCALE: per
//! node a block costs the parts it custodies (constant at a fixed share), the asks are those parts', never a term in the nodes or
//! the height; (8) AI RESISTANT (a)/(b): the header binds every byte, so a lying answer is refused by a hash; a withheld part costs
//! its shard's custodians the wait, never a verdict.
//! DIGITAL-CASH-PRIVACY-REVIEWED: an ask names a block id and a part index — the custody that asks is node metadata (the custody
//! rule's, public by the g5b subnets), never a note, amount, key or owner.

use crate::block::{Block, PartBody};
use crate::hash::Hash32;

/// A restore read of the base lane of a single-part block. The ordinary
/// part fetch only assembles additional parts. The base lane has its own
/// commitment, so both readers derive the same fixed projection from the
/// already accepted local header. No new header, proof or ledger is admitted.
/// A first answer can complete the local record lookup once the same
/// checks as restart bind the body, row and candidate leaves. It cannot
/// credit a balance. The early cache is bounded and discarded on restart.
/// The derived index follows the main record. A fork selects different ids.
/// Neither history length nor validator count changes the work or space.
/// Local commitment equality decides the bytes. No remote verdict is used.
fn single_pair_read(h: &crate::block::BlockHeader, pair: Vec<u8>) -> Option<PartBody> {
    if h.solstice_parts > 1 || h.solstice_part_sidecars.len() > 1
        || h.solstice_part_counts.len() > 1
        || pair.len() != crate::cover::PAIR_LANE_BYTES
        || crate::cover::pair_notes_root_of(&pair) != h.pair_notes_root
    {
        return None;
    }
    Some(PartBody {
        part: 0,
        tags: Vec::new(),
        oli: Vec::new(),
        pair,
        ledger: None,
        bodies: Vec::new(),
        path: None,
        tie: None,
    })
}

/// The bulk-lane ask kind: `[37][id 32][part u32 LE]`.
pub const BULK_REQ_KIND_PART_BODY: u8 = 37;
/// The answer tag.
pub const PART_BODY_TAG: &[u8; 8] = b"PARTBDY1";
/// The blocks a node holds waiting for their custodied parts (a constant of the fold's reach, never of the chain).
pub const PART_WAIT_RING: usize = 64;
/// The bound on a part wait: the slowest spacing a sharded chain targets (a block has had its parts' custodians a whole spacing to
/// answer). Its expiry admits the block (the work), never drops it.
pub const PART_WAIT_MS: u64 = usdm_ledger::chain_timing::SPACING_MAX_MS;
/// ⭐ SC8 g5b — the producer's PUSH of one part to a subnet member: `[38] ‖ PARTBDY1 answer` (the answer frame, unasked).
pub const BULK_REQ_KIND_PART_PUSH: u8 = 38;
/// The subnet members a producer pushes each part to (each then serves the part to the rest of its subnet).
pub const PART_PUSH_FANOUT: usize = 2;
/// The subnet members a waiting block's missing part is asked of in one tick (each on a circuit of its own).
pub const PART_SUBNET_ASKS: usize = 3;
/// Parts held before their block arrives (a pushed part can outrun the block's gossip): a constant ring.
pub const PART_EARLY_RING: usize = 256;

/// ⭐ SC8 g5b — an onion's normalized key, the custody draw's material: the host of a `/dns/<host>/tcp/<port>` multiaddr or of a bare
/// address, lowercased, without its `.onion` suffix. One spelling for a node's own onion and a directory record's.
#[must_use]
pub fn onion_key(addr: &str) -> String {
    let host = addr.split('/').find(|t| t.contains(".onion")).unwrap_or(addr);
    let host = host.split(':').next().unwrap_or(host);
    host.trim_end_matches(".onion").to_ascii_lowercase()
}

/// The dialable `<host>.onion` of an onion key.
#[must_use]
pub fn onion_host(key: &str) -> String {
    format!("{key}.onion")
}

/// The ask for part `part` of block `id`.
#[must_use]
pub fn ask(id: &[u8; 32], part: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(37);
    v.push(BULK_REQ_KIND_PART_BODY);
    v.extend_from_slice(id);
    v.extend_from_slice(&part.to_le_bytes());
    v
}

/// Is `req` a part ask? `Some((id, part))`.
#[must_use]
pub fn parse_ask(req: &[u8]) -> Option<([u8; 32], u32)> {
    if req.len() != 37 || req[0] != BULK_REQ_KIND_PART_BODY {
        return None;
    }
    Some((req[1..33].try_into().ok()?, u32::from_le_bytes(req[33..37].try_into().ok()?)))
}

/// The answer frame for a held part.
#[must_use]
pub fn encode_answer(id: &[u8; 32], body: &PartBody) -> Vec<u8> {
    let mut v = PART_BODY_TAG.to_vec();
    v.extend_from_slice(id);
    v.extend_from_slice(&body.part.to_le_bytes());
    v.extend_from_slice(&postcard::to_allocvec(body).unwrap_or_default());
    v
}

/// `Some((id, part body))` for a part answer whose named part is its body's; `None` for any other frame.
#[must_use]
pub fn decode_answer(b: &[u8]) -> Option<([u8; 32], PartBody)> {
    let rest = b.strip_prefix(PART_BODY_TAG.as_slice())?;
    if rest.len() < 36 {
        return None;
    }
    let id: [u8; 32] = rest[..32].try_into().ok()?;
    let part = u32::from_le_bytes(rest[32..36].try_into().ok()?);
    let body: PartBody = postcard::from_bytes(&rest[36..]).ok()?;
    (body.part == part).then_some((id, body))
}

/// ⭐⭐ SC8-restore-by-part — the bulk kind of a LOCATOR FORWARD: `[39][route u8][body]` (route 1 the epoch's index parameters,
/// route 2 one shard's whole table, body the route's JSON), answered `OLIFWD01 ‖ blake3(ask) ‖ the route's JSON`. A restoring
/// wallet's node forwards it to a covering peer (a source), so a seed restore finds a note in a part its own node does not
/// custody. §9.6: (1)-(4) moves no state and admits nothing (the wallet checks every note it fetches against the chain); (5) one
/// route a frame, the answer cache bounded ([`OLI_FORWARD_RING`]); (6) the same answers the routes give locally.
/// DIGITAL-CASH-PRIVACY-REVIEWED: the trivial PIR — a source learns only which SHARD was fetched, as the local route does.
pub const BULK_REQ_KIND_OLI_FWD: u8 = 39;
/// The forward answer's tag.
pub const OLI_FWD_TAG: &[u8; 8] = b"OLIFWD01";
/// Forward answers held for the wallet's retry (a constant ring).
pub const OLI_FORWARD_RING: usize = 64;

/// The forward ask for `route` with the route's JSON `body`.
#[must_use]
pub fn oli_fwd_ask(route: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![BULK_REQ_KIND_OLI_FWD, route];
    v.extend_from_slice(body);
    v
}

/// Is `req` a forward ask? `Some((route, body))` for routes 1 and 2.
#[must_use]
pub fn parse_oli_fwd_ask(req: &[u8]) -> Option<(u8, &[u8])> {
    // ⭐⭐ U1e-i (c): route 3 a keeper's ask for an epoch's combined-close view of one shard (`Node::combined_view`); ⭐⭐ U1e-d3b:
    // route 4 a custody taker's ask for a shard's siblings in G at a span (`SpanMerger::state_siblings_at`)
    // route 5 / 6 a taker's ask of a custodian for a shard's core before a span / the span-proof object adopted there;
    // ⭐⭐ U1e-h piece 3: route 7 a parent's ask of a subnet for a span-merge member (`SubnetMerge::member_wire`)
    (req.len() >= 2 && req[0] == BULK_REQ_KIND_OLI_FWD && matches!(req[1], 1..=7) && req.len() <= 2 + 256).then(|| (req[1], &req[2..]))
}

/// The key an ask's answer is held under.
#[must_use]
pub fn oli_fwd_key(ask: &[u8]) -> [u8; 32] {
    *blake3::hash(ask).as_bytes()
}

/// The answer frame.
#[must_use]
pub fn encode_oli_fwd_answer(ask: &[u8], json: &str) -> Vec<u8> {
    let mut v = OLI_FWD_TAG.to_vec();
    v.extend_from_slice(&oli_fwd_key(ask));
    v.extend_from_slice(json.as_bytes());
    v
}

impl crate::node::Node {
    /// The parts j ≥ 1 of `b` this node custodies and its body does not carry (empty for a whole body or a one-part block).
    #[must_use]
    pub fn custodied_parts_missing(&self, b: &Block) -> Vec<usize> {
        if crate::block::is_whole(b) || crate::block::parts_of(b) <= 1 {
            return Vec::new();
        }
        let k = crate::block::parts_of(b) as u64;
        (1..crate::block::parts_of(b)).filter(|&j| self.custodies_shard(j, k) && !crate::block::holds_part(b, j)).collect()
    }

    /// ⭐⭐ SC8-restore-by-part — the restore's SOURCES: directory peers whose public custody runs together cover every part j ≥ 1
    /// this node does not custody at the current epoch's width (a greedy cover, each source the next peer covering the lowest part
    /// still uncovered), as dialable hosts. Empty at one part, or when this node custodies every part. A wallet restores from this
    /// node (source 0) and each of these (sources 1..).
    #[must_use]
    pub fn oli_sources(&self) -> Vec<String> {
        let k = self.k_of_epoch(self.canon_index / crate::canon_carrier_core::EPOCH as u64);
        if k <= 1 {
            return Vec::new();
        }
        let mut need: Vec<usize> = (1..k as usize).filter(|&j| !self.custodies_shard(j, k)).collect();
        let mut out: Vec<String> = Vec::new();
        while let Some(&j) = need.first() {
            let subnet = self.part_subnet(j, k);
            let Some(host) = subnet.into_iter().find(|h| !out.contains(h)) else {
                need.remove(0); // no peer known to hold it: a later restore asks again
                continue;
            };
            let log = 63 - k.next_power_of_two().leading_zeros();
            let s = 1usize << log;
            let (start, count) = Self::custody_run_of_onion(&onion_key(&host), log, self.visible_mesh_size());
            need.retain(|&q| (q + s - start % s) % s >= count);
            out.push(host);
        }
        out
    }

    /// ⭐ SC8-restore-by-part — the held answer to a forward ask, when one arrived.
    #[must_use]
    pub fn oli_forward_answer(&self, ask: &[u8]) -> Option<String> {
        let key = oli_fwd_key(ask);
        self.oli_forward.iter().find(|(k, _)| *k == key).map(|(_, j)| j.clone())
    }

    /// ⭐ SC8-restore-by-part — take a forward answer (`true` when the frame was one).
    pub fn take_oli_forward_answer(&mut self, page: &[u8]) -> bool {
        let Some(rest) = page.strip_prefix(OLI_FWD_TAG.as_slice()) else { return false };
        let (Some(key), Ok(json)) = (rest.get(..32).and_then(|k| <[u8; 32]>::try_from(k).ok()), std::str::from_utf8(rest.get(32..).unwrap_or(&[]))) else {
            return true;
        };
        self.oli_forward.retain(|(k, _)| *k != key);
        self.oli_forward.push_back((key, json.to_string()));
        while self.oli_forward.len() > OLI_FORWARD_RING {
            self.oli_forward.pop_front();
        }
        true
    }

    /// ⭐ SC8-restore-by-part — a note's lane this node does not hold: ask its part of block `id` from the part's subnet (kind 37),
    /// so the restore's next ask finds it in the early ring (`serve_part_body` / the pair-row route read it there). Returns the
    /// `(host, ask)` pairs to send.
    #[must_use]
    pub fn want_part_for_restore(&self, id: &Hash32, part: usize) -> Vec<(Option<String>, Vec<u8>)> {
        let k = self.full_block_by_id(id).map_or(1, |b| crate::block::parts_of(&b) as u64);
        let q = ask(&id.0, part as u32);
        let mut out: Vec<(Option<String>, Vec<u8>)> =
            self.part_subnet(part, k).into_iter().take(PART_SUBNET_ASKS).map(|h| (Some(h), q.clone())).collect();
        out.push((None, q));
        out
    }

    /// ⭐ SC8-restore-by-part — part `part`'s lane of block `id`, from a held body or the early ring.
    #[must_use]
    pub fn part_lane_held(&self, id: &Hash32, part: usize) -> Option<Vec<u8>> {
        if let Some(l) = self.full_block_by_id(id).and_then(|b| crate::block::part_pair(&b, part).map(<[u8]>::to_vec)) {
            return Some(l);
        }
        // ⭐ PAIR-ROWS (A-F171): a block past the window's whole span still carries its pair lanes (`strip_proofs` keeps every note)
        if let Some(l) = self.block_window.get(id).and_then(|b| crate::block::part_pair(&b, part).map(<[u8]>::to_vec)) {
            return Some(l);
        }
        self.part_early.iter().find(|(x, p)| *x == id.0 && p.part as usize == part).map(|(_, p)| p.pair.clone())
    }

    /// ⭐⭐ SC8 g5b — PART j's SUBNET: the directory peers whose public custody run (`custody_run_of_onion`, from their peer id, the
    /// onion they attest) holds shard j of k, as dialable hosts. Each node computes it from the same public directory.
    #[must_use]
    pub fn part_subnet(&self, j: usize, k: u64) -> Vec<String> {
        if k <= 1 {
            return Vec::new();
        }
        let log = 63 - k.next_power_of_two().leading_zeros();
        let s = 1usize << log;
        let mesh = self.visible_mesh_size();
        let own = self.own_onion.as_deref().map(onion_key);
        self.known_peers()
            .into_iter()
            .map(|p| onion_key(&p.peer_id))
            .filter(|key| own.as_deref() != Some(key.as_str()))
            .filter(|key| {
                let (start, count) = Self::custody_run_of_onion(key, log, mesh);
                (j + s - start % s) % s < count
            })
            .map(|key| onion_host(&key))
            .collect()
    }

    /// ⭐ SC8 R6c/R6d routing — the subnet host a DA sample ask of a PART lane goes to (its part's custodians hold the lane and answer
    /// from it, `Node::da_row`); `None` for any other ask (a record sample: the bulk lane's next peer, as before).
    #[must_use]
    pub fn part_sample_host(&self, req: &[u8], tick: u64) -> Option<String> {
        let (addr, index) = crate::protocol::decode_da_chunk_req(req)?;
        let (shard, low, _) = Self::part_record_coords(addr)?;
        let ci = self.unwrap_shard_index(low); // ⭐ U1d: the address carries the index mod 2^36
        let k = self.k_of_epoch(ci / crate::canon_carrier_core::EPOCH as u64);
        let subnet = self.part_subnet(usize::try_from(shard).ok()?, k);
        (!subnet.is_empty()).then(|| subnet[(tick as usize).wrapping_add(index as usize) % subnet.len()].clone())
    }

    /// ⭐ SC8 g5b — a producer's PUSHES of its own wide block's parts: each part j ≥ 1 to [`PART_PUSH_FANOUT`] of its subnet's members
    /// (picked by the block id, so different blocks spread over the subnet), as `(host, push frame)`. Empty while parts travel to
    /// every node, for a one-part block, or a body that is not whole.
    #[must_use]
    pub fn part_pushes(&self, b: &Block) -> Vec<(String, Vec<u8>)> {
        if !usdm_ledger::chain_timing::PARTS_TO_CUSTODIANS || !crate::block::wide_lanes(b) || !crate::block::is_whole(b) {
            return Vec::new();
        }
        let k = crate::block::parts_of(b);
        let id = b.id().0;
        let mut out = Vec::new();
        for j in 1..k {
            let Some(body) = crate::block::part_body_of(b, j) else { continue };
            let subnet = self.part_subnet(j, k as u64);
            if subnet.is_empty() {
                continue;
            }
            let mut frame = vec![BULK_REQ_KIND_PART_PUSH];
            frame.extend_from_slice(&encode_answer(&id, &body));
            let at = u64::from_le_bytes(id[..8].try_into().unwrap_or_default()) as usize;
            for n in 0..PART_PUSH_FANOUT.min(subnet.len()) {
                out.push((subnet[(at + n) % subnet.len()].clone(), frame.clone()));
            }
        }
        out
    }

    /// ⭐ SC8 g5b — take a producer's push (`[38] ‖ answer`): a part this node custodies, held until its block is (kept only by
    /// `merge_part`'s header checks then). `false` for any other frame.
    pub fn take_part_push(&mut self, req: &[u8]) -> bool {
        if req.first() != Some(&BULK_REQ_KIND_PART_PUSH) {
            return false;
        }
        let _ = self.apply_part_answer(&req[1..]);
        true
    }

    /// ⭐ SC8 g5 — a verified block, before it is applied: `Some(block)` to apply it now (it carries every part this node custodies),
    /// `None` when it is held here for its parts (asked by [`Self::part_fetch_asks`], applied by [`Self::parts_ready`]). A ring past
    /// its bound applies its oldest at once (the expiry's work, early), never drops one.
    pub fn park_for_parts(&mut self, b: Block, now_ms: u64) -> Option<Block> {
        if self.custodied_parts_missing(&b).is_empty() {
            return Some(b);
        }
        if self.part_wait.iter().any(|(x, _)| x.id() == b.id()) {
            return None; // already held: a second copy adds nothing
        }
        // parts that came before the block (a producer's push, an early answer): merged now (each held to the header)
        let mut b = b;
        let id = b.id().0;
        let early: Vec<PartBody> = self.part_early.iter().filter(|(x, _)| *x == id).map(|(_, p)| p.clone()).collect();
        self.part_early.retain(|(x, _)| *x != id);
        for p in early {
            let _ = crate::block::merge_part(&mut b, p);
        }
        if self.custodied_parts_missing(&b).is_empty() {
            return Some(b);
        }
        self.part_wait.push_back((b, now_ms));
        if self.part_wait.len() > PART_WAIT_RING {
            if let Some((old, _)) = self.part_wait.pop_front() {
                self.part_wait_overflow.push(old);
            }
        }
        None
    }

    /// ⭐ SC8 g5/g5b — the asks for every part a held block still lacks, as `(host, ask)`: each missing part asked of up to
    /// [`PART_SUBNET_ASKS`] members of its subnet (a different few each tick, `tick` rotating the pick) and once of any linked peer
    /// (`None`: the bulk lane's next peer — on a small mesh every peer holds every part).
    #[must_use]
    pub fn part_fetch_asks(&self, tick: u64) -> Vec<(Option<String>, Vec<u8>)> {
        let mut out = Vec::new();
        for (b, _) in &self.part_wait {
            let id = b.id().0;
            let k = crate::block::parts_of(b) as u64;
            for j in self.custodied_parts_missing(b) {
                let q = ask(&id, j as u32);
                let subnet = self.part_subnet(j, k);
                for n in 0..PART_SUBNET_ASKS.min(subnet.len()) {
                    out.push((Some(subnet[(tick as usize).wrapping_mul(PART_SUBNET_ASKS).wrapping_add(n) % subnet.len()].clone()), q.clone()));
                }
                out.push((None, q));
            }
        }
        out
    }

    /// ⭐ SC8 g5 — take a part answer into the block it belongs to (kept only when `merge_part` holds it to the header). `true` when
    /// the frame was a part answer (handled, kept or not).
    pub fn apply_part_answer(&mut self, resp: &[u8]) -> bool {
        if resp.starts_with(HISTORY_MAGIC) {
            let _ = self.accept_pair_history(resp);
            return true;
        }
        let Some((id, body)) = decode_answer(resp) else { return false };
        if body.part == 0 {
            // A recognized but unavailable answer is consumed without a cache entry.
            let Some(node) = self.dag().get(&Hash32(id)) else { return true };
            if body.pair.len() != crate::cover::PAIR_LANE_BYTES { return true; }
            let Some(expected) = single_pair_read(&node.header, body.pair.clone()) else { return true };
            if expected != body || self.part_wait.iter().any(|(b, _)| b.id().0 == id) {
                return true;
            }
        }
        if let Some((b, _)) = self.part_wait.iter_mut().find(|(b, _)| b.id().0 == id) {
            let _ = crate::block::merge_part(b, body);
        } else if !self.part_early.iter().any(|(x, p)| *x == id && p.part == body.part) {
            // before its block: held (bounded), merged when the block is (`park_for_parts`)
            let single = body.part == 0;
            self.part_early.push_back((id, body));
            while self.part_early.len() > PART_EARLY_RING {
                self.part_early.pop_front();
            }
            if single {
                if let Some(addr) = self.record_addr_for_block(&Hash32(id)) {
                    self.restore_local_pair_row(addr);
                }
            }
        }
        true
    }

    /// ⭐ SC8 g5 — the held blocks to apply now: every one whose custodied parts are all held, every one past [`PART_WAIT_MS`]
    /// (applied with what it carries: its missing shards follow by their span proofs), and any the ring's bound pushed out.
    pub fn parts_ready(&mut self, now_ms: u64) -> Vec<Block> {
        let mut out = std::mem::take(&mut self.part_wait_overflow);
        let mut keep = std::collections::VecDeque::with_capacity(self.part_wait.len());
        while let Some((b, began)) = self.part_wait.pop_front() {
            let expired = now_ms.saturating_sub(began) >= PART_WAIT_MS;
            if expired {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a count only.
                eprintln!("[part-fetch] a block's {} custodied part(s) were not fetched in its wait — applied; those shards follow by proof", self.custodied_parts_missing(&b).len());
            }
            if expired || self.custodied_parts_missing(&b).is_empty() {
                out.push(b);
            } else {
                keep.push_back((b, began));
            }
        }
        self.part_wait = keep;
        out
    }

    /// ⭐ SC8 g5 — answer a part ask from a block this node holds (its DAG's body, or one waiting here) that carries the part;
    /// `None` for any other frame, `Some(empty)` (silence) when the part is not held here.
    #[must_use]
    pub fn serve_part_body(&self, req: &[u8]) -> Option<Vec<u8>> {
        let (id, part) = parse_ask(req)?;
        if part == HISTORY_PART { return Some(self.serve_pair_history(Hash32(id))); }
        let j = usize::try_from(part).ok()?;
        if j == 0 {
            let bid = Hash32(id);
            let answer = self.dag().get(&bid)
                .and_then(|n| single_pair_read(&n.header, self.part_lane_held(&bid, 0)?));
            return Some(answer.map(|body| encode_answer(&id, &body)).unwrap_or_default());
        }
        let held = self
            .full_block_by_id(&Hash32(id))
            .and_then(|b| crate::block::part_body_of(&b, j))
            .or_else(|| self.part_wait.iter().find(|(b, _)| b.id().0 == id).and_then(|(b, _)| crate::block::part_body_of(b, j)))
            .or_else(|| self.part_early.iter().find(|(x, p)| *x == id && p.part == part).map(|(_, p)| p.clone()));
        Some(held.map(|body| encode_answer(&id, &body)).unwrap_or_default())
    }
}


// A-F171. A certified join may predate every optional ancestor in the
// bundle. Recover the public change index from its connected past. This is
// an index lookup, never a block admission, a balance or a vote. Bitcoin
// headers-first in reverse: each previous hash comes from a verified child.
// A page and a walk have fixed bounds, independent of the wallet and height.
const HISTORY_PART: u32 = u32::MAX;
const HISTORY_MAGIC: &[u8; 8] = b"PAIRHST1";
const HISTORY_ROWS: usize = 4;
const HISTORY_BYTES: usize = 8 + HISTORY_ROWS * (crate::cover::PAIR_LANE_BYTES + 32768);
const HISTORY_LIMIT: usize = crate::canon_chain::CANON_RECENT_RECORDS + crate::canon_chain::CANON_SERVE_MARGIN;
const HISTORY_RETRIES: u8 = 3;

#[derive(serde::Serialize, serde::Deserialize)]
struct LaneRead {
    header: crate::block::BlockHeader,
    ids: Vec<Hash32>,
    lane: Vec<u8>,
}

#[derive(Default)]
pub(super) struct PairHistory {
    // O1-FOOTPRINT-REVIEWED: each set and queue has at most HISTORY_LIMIT
    // full public block ids. A new certified anchor or rewind discards them.
    anchor: Option<(Hash32, u64)>,
    keys: std::collections::HashMap<u64, Option<Hash32>>,
    waiting: std::collections::VecDeque<(Hash32, u8, u64)>,
    pending: std::collections::HashSet<Hash32>,
    // A fixed public page may beat the separate ordinal or main row.
    // O1-FOOTPRINT-REVIEWED: one fixed lane and its checked main root
    // per named id, at most HISTORY_LIMIT. Discarded on rewind or rejoin.
    deferred: std::collections::BTreeMap<Hash32, (Hash32, Box<[u8]>)>,
    attempts: usize,
    missed: usize,
    wide: usize,
    accepted: usize,
    done: bool,
}

impl PairHistory {
    // Refuse a second identity for the same short record key. Keys never
    // authorize a lookup, only a full child link can schedule one.
    fn enqueue(&mut self, id: Hash32) {
        let key = crate::dag::Dag::record_key(&id);
        if let Some(prev) = self.keys.get_mut(&key) {
            if *prev != Some(id) { *prev = None; }
        } else if self.keys.len() < HISTORY_LIMIT {
            self.keys.insert(key, Some(id));
            self.waiting.push_back((id, 0, 0));
            self.done = false;
        }
    }

    fn names(&self, id: Hash32) -> bool {
        self.keys.get(&crate::dag::Dag::record_key(&id)) == Some(&Some(id))
    }

    fn defer(&mut self, id: Hash32, root: Hash32, lane: &[u8]) {
        if self.names(id) && lane.len() == crate::cover::PAIR_LANE_BYTES {
            self.deferred.entry(id).or_insert_with(|| (root, Box::from(lane)));
        }
    }

    // Take only ready entries. A late key conflict invalidates the entry.
    // Wake the local reader even after the network walk is complete.
    fn revisit(&mut self, ready: impl Fn(Hash32) -> bool) -> Option<(Hash32, Hash32, Box<[u8]>)> {
        loop {
            let id = self.deferred.keys().find(|&&id| !self.names(id) || ready(id)).copied()?;
            let (root, lane) = self.deferred.remove(&id)?;
            if self.names(id) { return Some((id, root, lane)); }
        }
    }

    fn next(&mut self, now: u64) -> Option<Vec<u8>> {
        if self.done { return None; }
        // Allow 15 seconds for a full page, then back off by elapsed
        // network time, never by the number of scheduling opportunities.
        // A silent route does not stop the other branches. Keep its
        // original challenge valid while the same anchor still stands.
        for _ in 0..self.waiting.len() {
            let (id, tries, sent) = self.waiting.pop_front()?;
            if !self.names(id) || (tries != 0 && !self.pending.contains(&id)) { continue; }
            let wait = 15_000u64 << tries.saturating_sub(1).min(HISTORY_RETRIES);
            if tries > 0 && now >= sent && now - sent < wait {
                self.waiting.push_back((id, tries, sent));
                continue;
            }
            if tries > HISTORY_RETRIES {
                // The holder can have pruned this ancestor. Stop asking
                // until the anchor changes, but still accept a late page.
                continue;
            }
            if tries == HISTORY_RETRIES {
                self.missed = self.missed.saturating_add(1);
                eprintln!("[pair-history] public history page overdue, other branches remain eligible");
            }
            self.waiting.push_back((id, tries.saturating_add(1), now));
            self.pending.insert(id);
            self.attempts = self.attempts.saturating_add(1);
            return Some(ask(&id.0, HISTORY_PART));
        }
        if !self.waiting.is_empty() { return None; }
        self.done = true;
        // Public, bounded sync work only. No query, slot, tag or amount.
        eprintln!("[pair-history] {} asks, {} checked headers, {} overdue, {} multi-part routes outside single-lane recovery", self.attempts, self.accepted, self.missed, self.wide);
        None
    }
}

// The same complete payload commitment used at block ingest. A verified
// ancestor supplies the root even when the local DAG no longer has a header.
// Recompute from complete local units only. Do not promote a provisional DA
// row, change a fold, or treat a locator as evidence of ownership or finality.
fn historical_payload_matches(notes: &[Vec<u8>], root: Hash32) -> bool {
    !notes.is_empty() && notes.len() <= crate::cover::BLOCK_FIXED_NOTE_COUNT
        && notes.iter().all(|n| n.len() == crate::cover::PQ_NOTE_BYTES)
        && crate::block::da_notes_root_of(&notes.concat()) == root
}

// A payment record orders the payee before its change. Only a committed
// main output and its OWN adjacent change can supply a locator. Ordered
// leaves come from the local, checked canonical window, never the answer.
fn historical_changes(
    leaves: &[crate::spend_frontier::Digest4],
    paid: &std::collections::HashSet<[u8; 32]>,
    lane: &[u8],
) -> std::collections::HashSet<[u8; 32]> {
    use crate::spend_frontier::leaf_to_cm_bytes;
    let changes: std::collections::HashSet<_> = leaves.chunks_exact(2)
        .filter(|p| paid.contains(&leaf_to_cm_bytes(p[0])))
        .map(|p| leaf_to_cm_bytes(p[1])).collect();
    crate::cover::pair_lane_reals(lane).into_iter()
        .filter_map(|n| <[u8; 32]>::try_from(n.get(..32)?).ok())
        .filter(|cm| changes.contains(cm)).collect()
}

impl crate::node::Node {
    /// The schedule is a function only of a certified join and public headers.
    /// No per-wallet request. Rebuild after restart from the persisted main
    /// rows and anchor. An ordinary live node has no jump to repair.
    pub fn historical_pair_ask(&mut self, now: u64) -> Option<Vec<u8>> {
        if !crate::canon_chain::canon_live() || self.spine_stale || self.canon_fill.is_some() { return None; }
        let anchor = self.certified_anchor?;
        if self.da_ord_rev_mem.is_empty() { return None; }
        let key = (anchor, self.fold_reorgs);
        if self.pair_history.anchor != Some(key) {
            let parents = self.dag().get(&anchor)?.header.parents.clone();
            self.pair_history = PairHistory { anchor: Some(key), ..Default::default() };
            for p in parents { self.pair_history.enqueue(p); }
        }
        // The history reader can finish before record sync. Revisit at most
        // one page worth per tick without issuing another transport ask.
        for _ in 0..HISTORY_ROWS {
            let Some((id, root, lane)) = self.pair_history.revisit(|id| {
                let seq = Self::da_record_id_for_block(&id, 0);
                self.da_ord_mem.get(&seq).is_some_and(|o| self.da_ord_rev_mem.get(o) == Some(&seq))
                    && self.da_mem.get(&seq).is_some_and(|r| !r.0.is_empty())
            }) else { break };
            self.index_historical_change(id, root, &lane);
        }
        self.pair_history.next(now)
    }

    // Only public headers, transaction ids and fixed, commitment-bound lane
    // bytes. Serve no proofless block, transaction body, raw locator list or
    // data from a wallet. No read runs past HISTORY_ROWS window entries.
    fn serve_pair_history(&self, mut id: Hash32) -> Vec<u8> {
        let mut rows = Vec::new();
        for _ in 0..HISTORY_ROWS {
            let Some(n) = self.dag().get(&id) else { break };
            if n.header.is_genesis() { break; }
            let lane = if n.header.solstice_parts <= 1 && n.header.pair_notes_root != Hash32::ZERO
                && n.header.pair_notes_root != crate::cover::pair_notes_root_of(&[]) {
                let Some(bytes) = self.part_lane_held(&id, 0) else { break };
                if bytes.len() != crate::cover::PAIR_LANE_BYTES
                    || crate::cover::pair_notes_root_of(&bytes) != n.header.pair_notes_root { break; }
                bytes
            } else { Vec::new() };
            rows.push(LaneRead { header: n.header.clone(), ids: n.tx_ids.clone(), lane });
            let Some(parent) = n.selected_parent else { break };
            id = parent;
        }
        if rows.is_empty() { return Vec::new(); }
        let Ok(data) = postcard::to_allocvec(&rows) else { return Vec::new() };
        if data.len() > HISTORY_BYTES - 8 { return Vec::new(); }
        let mut frame = HISTORY_MAGIC.to_vec();
        frame.extend_from_slice(&data);
        frame.resize(HISTORY_BYTES, 0);
        frame
    }

    /// This read never places a header. Like a certified ancestor shell, the
    /// work and structure are checked by the existing header door, the full
    /// id by the already verified child, and each single-part lane by its
    /// header root. No peer-supplied order or value. Check the entire page
    /// before consuming its in-flight id. Exact replay has no pending ask.
    /// Only the usual locator cache is written. It is persisted and pruned
    /// with the main row. Wallet ownership and finality remain independent.
    fn accept_pair_history(&mut self, frame: &[u8]) -> Option<()> {
        if frame.len() != HISTORY_BYTES || self.spine_stale || self.canon_fill.is_some()
            || self.pair_history.anchor != Some((self.certified_anchor?, self.fold_reorgs)) { return None; }
        let bytes = frame.strip_prefix(HISTORY_MAGIC)?;
        if !(1..=HISTORY_ROWS).contains(&usize::from(*bytes.first()?)) { return None; }
        let (rows, pad) = postcard::take_from_bytes::<Vec<LaneRead>>(bytes).ok()?;
        if rows.is_empty() || rows.len() > HISTORY_ROWS || pad.iter().any(|v| *v != 0) { return None; }
        let start = rows.first()?.header.id();
        if !self.pair_history.pending.contains(&start) || !self.pair_history.names(start) { return None; }
        let mut previous: Option<&crate::block::BlockHeader> = None;
        let mut distinct = std::collections::HashSet::new();
        for row in &rows {
            let h = &row.header;
            let id = h.id();
            let key = crate::dag::Dag::record_key(&id);
            if self.dag().block_ids().iter().any(|held| *held != id && crate::dag::Dag::record_key(held) == key) { return None; }
            if !distinct.insert(key) || h.is_genesis()
                || previous.is_some_and(|c| !c.parents.contains(&id))
                || self.pair_history.keys.get(&key).is_some_and(|k| *k != Some(id))
                || self.block_for_record_addr(Self::da_record_id_for_block(&id, 0)).is_some_and(|x| x != id)
                || !self.header_door_admits_witnessed(&Self::header_shell(h.clone(), row.ids.clone()),
                    None, crate::node::PowWitness::NotServable) { return None; }
            if h.solstice_parts <= 1 && h.pair_notes_root != Hash32::ZERO && h.pair_notes_root != crate::cover::pair_notes_root_of(&[]) {
                if row.lane.len() != crate::cover::PAIR_LANE_BYTES || crate::cover::pair_lane_count(&row.lane).is_none()
                    || crate::cover::pair_notes_root_of(&row.lane) != h.pair_notes_root { return None; }
            } else if !row.lane.is_empty() { return None; }
            previous = Some(h);
        }
        for row in &rows {
            let id = row.header.id();
            self.pair_history.accepted += 1;
            self.pair_history.pending.remove(&id);
            self.pair_history.waiting.retain(|(p, _, _)| *p != id);
            self.pair_history.wide += usize::from(row.header.solstice_parts > 1);
            for &parent in &row.header.parents {
                if self.dag().genesis() != Some(parent) { self.pair_history.enqueue(parent); }
            }
            if !row.lane.is_empty() && self.pair_history.names(id) {
                self.index_historical_change(id, row.header.output_notes_root, &row.lane);
            }
        }
        Some(())
    }

    fn index_historical_change(&mut self, id: Hash32, root: Hash32, lane: &[u8]) {
        let seq = Self::da_record_id_for_block(&id, 0);
        if !self.pair_history.names(id) || self.da_pair_rows.contains_key(&seq)
            || self.block_for_record_addr(seq).is_some_and(|other| other != id)
            || self.dag().block_ids().iter().any(|held| *held != id && crate::dag::Dag::record_key(held) == crate::dag::Dag::record_key(&id))
        { return; }
        let placed = self.da_ord_mem.get(&seq).is_some_and(|o| self.da_ord_rev_mem.get(o) == Some(&seq));
        let Some((notes, _, _, _)) = self.da_mem.get(&seq)
            .filter(|r| placed && !r.0.is_empty() && self.record_addr_for_block(&id) == Some(seq)) else {
            self.pair_history.defer(id, root, lane);
            return;
        };
        self.pair_history.deferred.remove(&id);
        // A fetched page can have an ordinal without a local header. Recheck
        // its actual bytes against this full block id's authenticated root.
        // Even an already marked row must match. Never trust the row itself.
        if !historical_payload_matches(notes, root) { return; }
        let paid: std::collections::HashSet<[u8; 32]> = notes.iter().enumerate().filter_map(|(i, n)| {
            let slot = u16::try_from(i).ok()?;
            if self.da_refused(seq).contains(&slot) { return None; }
            n.get(..32)?.try_into().ok()
        }).collect();
        let mut changes = std::collections::HashSet::new();
        for cm in &paid {
            let Some(leaves) = self.canon_recent.record_leaves_carrying(&crate::spend_frontier::note_leaf_of(cm)) else { continue };
            changes.extend(historical_changes(&leaves, &paid, lane));
            if changes.len() == paid.len() { break; }
        }
        if changes.is_empty() { return; }
        self.keep_pair_rows(seq, &id, lane, &[0]);
        self.file_folded_pair_tags(&id, lane, &[0], Some(&changes));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_anchor_without_a_new_adopt_starts_the_public_walk() {
        let b = crate::block::genesis_block();
        let id = b.id();
        let mut n = crate::node::Node::new(b).unwrap();
        n.certified_anchor = Some(id);
        n.da_store_ordinal(crate::node::Node::da_record_id_for_block(&id, 0), 1);
        assert_eq!(n.dsync_adopts, 0);
        assert!(n.historical_pair_ask(0).is_none());
        assert_eq!(n.pair_history.anchor, Some((id, n.fold_reorgs)));
        assert!(n.pair_history.done);
    }

    #[test]
    fn anchored_change_checks_parent_link_slot_and_request_budget() {
        use crate::spend_frontier::leaf_to_cm_bytes as cm;
        let id = Hash32([7; 32]);
        let mut walk = PairHistory::default();
        walk.enqueue(id);
        assert!(walk.next(0).is_some());
        let mut collision = id;
        collision.0[31] ^= 1;
        walk.enqueue(collision);
        assert!(!walk.names(id) && !walk.names(collision));
        let mut walk = PairHistory::default();
        walk.enqueue(id);
        assert!(walk.next(0).is_some());
        for t in [500, 1000, 1500, 14999] { assert!(walk.next(t).is_none()); }
        let peer = Hash32([9; 32]);
        walk.enqueue(peer);
        assert_eq!(walk.next(14999), Some(ask(&peer.0, HISTORY_PART)));
        for t in [15000, 45000, 105000] {
            walk.waiting.retain(|(p, _, _)| *p != peer);
            assert_eq!(walk.next(t), Some(ask(&id.0, HISTORY_PART)));
        }
        assert_eq!(walk.missed, 1);
        assert!(walk.pending.contains(&id) && !walk.done);
        assert!(walk.next(105500).is_none());
        assert!(walk.next(225000).is_none() && walk.done && walk.pending.contains(&id));
        let mut lane = vec![0; crate::cover::PAIR_LANE_BYTES];
        let mut notes = vec![vec![1; crate::cover::PQ_NOTE_BYTES]; 31];
        let root = crate::block::da_notes_root_of(&notes.concat());
        assert!(historical_payload_matches(&notes, root));
        assert!(!historical_payload_matches(&notes[..30], root));
        assert!(!historical_payload_matches(&notes, Hash32::ZERO));
        notes[30][33] ^= 1;
        assert!(!historical_payload_matches(&notes, root));
        notes[30].pop();
        assert!(!historical_payload_matches(&notes, root));
        assert!(!historical_payload_matches(&[], root));
        walk.defer(peer, root, &lane);
        walk.defer(peer, root, &lane);
        walk.defer(Hash32([25;32]), root, &lane);
        walk.defer(id, root, &lane[1..]);
        assert_eq!(walk.deferred.len(), 1);
        assert!(walk.revisit(|_| false).is_none());
        assert_eq!(walk.revisit(|k| k == peer), Some((peer, root, lane.clone().into_boxed_slice())));
        assert!(walk.revisit(|_| true).is_none());
        walk.defer(id, root, &lane);
        walk.enqueue(collision);
        assert!(walk.revisit(|_| true).is_none() && walk.deferred.is_empty());
        walk.enqueue(Hash32([31;32]));
        assert!(walk.next(225500).is_some());
        let end = crate::cover::BLOCK_FIXED_PAIR_COUNT * crate::faucet::PAIR_NOTE_BYTES;
        lane[end..end+2].copy_from_slice(&1u16.to_le_bytes());
        let (paid, change, other) = ([1u64;8], [2u64;8], [3u64;8]);
        let main = std::collections::HashSet::from([cm(paid)]);
        lane[..32].copy_from_slice(&cm(change));
        assert_eq!(historical_changes(&[paid,change], &main, &lane), std::collections::HashSet::from([cm(change)]));
        for leaves in [[change,paid], [other,change], [paid,other]] {
            assert!(historical_changes(&leaves, &main, &lane).is_empty());
        }
        assert!(historical_changes(&[paid,other,other,change], &main, &lane).is_empty());
        lane[0] ^= 1;
        assert!(historical_changes(&[paid,change], &main, &lane).is_empty());
    }

    #[test]
    fn single_lane_restore_uses_the_local_header_and_one_cache_entry() {
        let mut b = crate::block::genesis_block();
        let lane = vec![7; crate::cover::PAIR_LANE_BYTES];
        b.header.pair_notes_root = crate::cover::pair_notes_root_of(&lane);
        let id = b.id();
        let mut n = crate::node::Node::new(b).unwrap();
        let part = single_pair_read(&n.dag().get(&id).unwrap().header, lane.clone()).unwrap();
        let bytes = encode_answer(&id.0, &part);
        let mut different = part;
        different.pair[0] = 8;
        assert!(n.apply_part_answer(&encode_answer(&id.0, &different)));
        assert!(n.part_lane_held(&id, 0).is_none());
        assert!(n.apply_part_answer(&bytes));
        assert!(n.apply_part_answer(&bytes));
        assert_eq!(n.part_lane_held(&id, 0), Some(lane));
        assert_eq!(n.serve_part_body(&ask(&id.0, 0)), Some(bytes));
    }

    #[test]
    fn a_part_ask_and_answer_round_trip_and_a_foreign_frame_is_no_answer() {
        let id = [7u8; 32];
        assert_eq!(parse_ask(&ask(&id, 3)), Some((id, 3)));
        assert_eq!(parse_ask(&ask(&id, 3)[..36]), None, "⛔ a short ask parsed");
        let body = PartBody { part: 3, tags: vec![[1u8; 32]], oli: vec![2u8; 4], pair: vec![3u8; 5], ledger: None, bodies: vec![vec![4u8]], path: None, tie: None };
        let a = encode_answer(&id, &body);
        assert_eq!(decode_answer(&a), Some((id, body.clone())));
        let mut lie = a.clone();
        lie[PART_BODY_TAG.len() + 32] ^= 1; // the named part is not the body's
        assert_eq!(decode_answer(&lie), None, "⛔ an answer naming another part than its body was taken");
        assert_eq!(decode_answer(b"DAROWS1\0\0"), None, "⛔ a foreign frame read as a part answer");
    }

    #[test]
    fn an_onion_has_one_key_in_every_spelling() {
        let k = onion_key("/dns/AbCd2345.onion/tcp/27780");
        assert_eq!(k, "abcd2345");
        assert_eq!(onion_key("abcd2345.onion"), k);
        assert_eq!(onion_key("abcd2345.onion:27780"), k);
        assert_eq!(onion_key("abcd2345"), k);
        assert_eq!(onion_host(&k), "abcd2345.onion");
    }
}
