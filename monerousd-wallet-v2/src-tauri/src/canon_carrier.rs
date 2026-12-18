// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ THE WALLET'S ABSENCE CARRIER (A-F114 phase 3 step 3, lane speed5, 2026-11-22; docs/SPENT-SET-GROWTH-DEEP-AUDIT-20261122.md).
//!
//! User 2026-11-22: *"the memory shouldnt be growing with time"*. A node that holds no spent set needs the spender to prove
//! its note made in this chain and its nullifier unspent since, against the node's canonical tag chain. This keeps ONE
//! carrier for the wallet's notes, built from the universal family (`usdm_agg::absence_u`: one merge program, one claim):
//! * the wallet's notes live in a FIXED-LENGTH list of [`WALLET_SLOTS`] slots; an unused slot is `absence_u::empty_entry`;
//! * every record it follows (`/canon/records`, the same public stream for every caller) is proven as a LEAF and merged into
//!   the ONE running carrier, so the wallet holds one proof of the family's one size at any history length;
//! * a NEW note takes an empty slot (`prove_reshape`) before the record that makes it;
//! * a note this wallet SPENT leaves its slot (`prove_reshape`, back to empty) before the record that carries the spend, so
//!   that record's leaf never meets a created entry's nullifier among its tags;
//! * a SEND proves the spend WRAPPER (`prove_spend`), which exposes only the nullifier, binder, leaf commitment and end.
//! A wallet holding more unspent notes than [`WALLET_SLOTS`] keeps a further list (another carrier over the same records).
//! COST: one leaf and one merge a record followed (MEASURED in usdm-agg u1/u2: 2^15 rows each, ~341 KB a proof, ~2–3 s
//! each on this machine), one reshape per note received or spent; RAM is the family's fixed tables (absence_u's COST).
//! AI RESISTANT: (a) — every value the node accepts is a proof it checks; a forged carrier proves nothing.

// A-F114: the carrier itself lives in the node crate (`usdmd_node::canon_carrier_core`), one implementation for the
// wallet and for a node's custody cover carrier.
pub use usdmd_node::canon_carrier_core::{CanonCarrier, WALLET_SLOTS};
use usdm_agg::absence_ssa::Entry;
use usdm_agg::absence_u::empty_entry;

/// The wallet's carriers, in process (saved beside the wallet by [`save`], loaded by [`load`]): one LIST of
/// [`WALLET_SLOTS`] slots per sixteen notes held, every list following the same records (one chain end, one next index).
/// A list starts when every list is full, at the lists' shared end, which lies before the making record of any note
/// waiting to join (the follower never runs ahead of the scan); a list whose notes have all left is dropped (one is kept).
/// COST: a leaf and a merge a record for EACH list (MEASURED u3: ~341 KB, 2^15 rows each), so a wallet holding n notes
/// pays ⌈n/16⌉ of them a record; the bytes held are ⌈n/16⌉ carriers, a term in the notes the wallet HOLDS, never in height.
static CANON: std::sync::Mutex<Option<Vec<CanonCarrier>>> = std::sync::Mutex::new(None);

/// Retry the same public read only on CANON_UPDATING. A cursor page gets one
/// retry. The payment tip probe can span several busy folds before submission.
/// No wallet action, response bytes or state are replayed across a restart.
pub(super) fn record_page(agent: &ureq::Agent, base: &str, query: serde_json::Value) -> Result<serde_json::Value, String> {
    use std::io::Read;
    use std::time::Duration;
    let url = format!("{base}/canon/records");
    let mut reply = agent.post(&url).send_json(&query);
    for delay in [50, 100, 200, 400] {
        let Err(ureq::Error::Status(503, response)) = reply else { break };
        let mut body = Vec::new();
        response.into_reader().take(257).read_to_end(&mut body).map_err(|e| e.to_string())?;
        if body.len() > 256 || serde_json::from_slice::<serde_json::Value>(&body).ok()
            != Some(serde_json::json!({"status":"BUSY","reason":"CANON_UPDATING"}))
        {
            return Err("the node's records did not answer: status code 503".into());
        }
        crate::sim_clock::nap(Duration::from_millis(delay));
        reply = agent.post(&url).timeout(Duration::from_millis(450)).send_json(&query);
        if query != serde_json::json!({"from":u64::MAX,"count":1}) {
            break;
        }
    }
    let response = reply.map_err(|e| format!("the node's records did not answer: {e}"))?;
    if response.status() != 200 {
        return Err("the node did not return a complete record page".into());
    }
    let page: serde_json::Value = response.into_json().map_err(|e| format!("the node's records are not JSON: {e}"))?;
    if page["status"] != "OK" {
        return Err("the node did not confirm the record page".into());
    }
    Ok(page)
}

/// The exclusive bounds reported by the node for this page. Reject an
/// incomplete or inconsistent finality observation before moving any cursor.
/// Older peers without a rewind bound can supply settled open records, but
/// cannot authorize a first epoch close. Nothing is retained between reads.
fn record_bounds(page: &serde_json::Value) -> Result<(u64, u64, u64), String> {
    let next = page["next"].as_u64().ok_or("missing record tip")?;
    let settled = page["settled"].as_u64().ok_or("missing record finality")?;
    let close = match page.get("close_settled") {
        None => 0,
        Some(v) => v.as_u64().ok_or("invalid record rewind bound")?,
    };
    let ready = match page.get("spend_ready") {
        None => settled,
        Some(v) => v.as_u64().ok_or("invalid spending bound")?,
    };
    if page["status"] != "OK" || close > settled || settled > ready || ready > next {
        return Err("inconsistent record finality bounds".into());
    }
    Ok((ready, settled, close))
}

/// Only an already proven list may follow a reversible open record ahead of
/// finality. Closing still requires the original settlement and rewind rules.
/// A missing proof or a legacy page leaves the old decision unchanged.
fn follow_record(i: u64, ready: u64, settled: u64, close: u64, proven: bool) -> bool {
    use usdmd_node::canon_carrier_core::{carrier_takes, EPOCH};
    let open = i % (EPOCH as u64) != EPOCH as u64 - 1;
    let bound = if proven && open { ready } else { settled };
    i < bound && carrier_takes(i, bound, close, proven)
}

/// A checked end authenticates the whole ordered prefix. Only the portion
/// below the receipt floor can resolve a send, even if the tail is spendable.
fn receipt_prefix(mut c: CanonCarrier, settled: u64) -> Option<Vec<usdm_agg::span_chain::SpanRecord>> {
    c.buffer.retain(|r| r.index < settled);
    if c.buffer.is_empty() {
        return None;
    }
    Some(c.buffer.into_iter().map(std::sync::Arc::unwrap_or_clone).collect())
}

/// Verify the wallet's open record prefix against the accepting node, at the same public
/// cursor the follower uses. Recompute its end locally, outside the carrier lock. A lagging
/// node, a changed prefix or a missing carrier gives no verdict. The record buffer is
/// bounded by one epoch and discarded by the follower on a rewind or restart.
/// DIGITAL-CASH-PRIVACY-REVIEWED: no private id, epoch tag, output or per-send cursor on the wire.
pub(super) fn settled_records(agent: &ureq::Agent, base: &str) -> Option<Vec<usdm_agg::span_chain::SpanRecord>> {
    let c = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref()?.first()?.clone();
    let last = c.buffer.last()?.index;
    if last.checked_add(1)? != c.expects()
        || c.buffer.iter().enumerate().any(|(i, r)| c.next_index.checked_add(i as u64) != Some(r.index))
    {
        return None;
    }
    let end = c.open_end()?;
    let page = record_page(agent, base, serde_json::json!({"from": last, "count": 64})).ok()?;
    let (ready, settled, _) = record_bounds(&page).ok()?;
    let at = page["records"].as_array()?.first()?;
    if last >= ready
        || at["i"].as_u64()? != last || usdmd_node::canon_chain::to_lanes(&parse_digest(at["end"].as_str()?).ok()?) != end
    {
        return None;
    }
    receipt_prefix(c, settled)
}

/// ⛔ A REGISTRATION IS NEVER DROPPED (lane livewedge, 2026-11-26; main 3a00d90d). A note registered while no carrier stands
/// (before the first start, or after the carrier had to start again below every epoch it can undo) waits HERE and joins the first
/// carrier that starts ([`drain_prestart`], run by every start path); [`standing`] reads it as pending, so a send waits for its
/// epoch instead of being refused "in no carrier list". Lock order: `CANON`, then this. SCALE: the notes this wallet holds.
/// MEASURED why: testnet gate 20261126-030735, 7 wallets refused every send for good.
static PRESTART: std::sync::Mutex<Vec<Entry>> = std::sync::Mutex::new(Vec::new());

/// Move every note waiting in [`PRESTART`] into the carrier, once one stands. Every start path calls it.
fn drain_prestart() {
    if CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().is_none_or(Vec::is_empty) {
        return;
    }
    let waiting = std::mem::take(&mut *PRESTART.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    for e in waiting {
        register_entry(e);
    }
}

fn prestart_push(e: Entry) {
    let mut w = PRESTART.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !w.iter().any(|x| same(x, &e)) {
        w.push(e);
    }
}

/// START AGAIN from the node's window (the one general start path): every note the lists hold waits in [`PRESTART`] and joins the
/// carrier the next loop starts ([`drain_prestart`]); the lists and the passed records ([`PASSED`]) are dropped. Returns the notes
/// kept. The caller holds `CANON` (lock order: `CANON`, then `PRESTART`, then `PASSED`).
fn start_again(g: &mut Option<Vec<CanonCarrier>>) -> usize {
    let held: Vec<Entry> = g.as_deref().map(held_in_lists).unwrap_or_default();
    *g = None;
    let kept = held.len();
    for e in held {
        prestart_push(e);
    }
    PASSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    *LATE_REFUSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    kept
}

/// Every note the lists hold: each held slot and each pending note.
fn held_in_lists(lists: &[CanonCarrier]) -> Vec<Entry> {
    lists
        .iter()
        .flat_map(|c| (0..c.slots.len()).filter(|&j| c.slots[j] != empty_entry(j as u64)).map(|j| c.slots[j]).chain(c.pending.iter().copied()))
        .collect()
}

/// The records [`PASSED`] keeps: the node's whole window (`CANON_RECENT_RECORDS` and its serve margin). A start again begins
/// inside the window, so a record older than it could never be followed again whatever was kept.
const PASSED_FIXED_RECORDS: usize = usdmd_node::canon_chain::CANON_RECENT_RECORDS + usdmd_node::canon_chain::CANON_SERVE_MARGIN;

/// ⛔⛔ A-F171 LATE-FOUND (lane recovery-swaps, Claude, 2026-12-17) — THE RECORDS THIS PROCESS'S CARRIER ABSORBED, as one 64-bit print
/// a leaf (`(index, prints)`, ascending, at most [`PASSED_FIXED_RECORDS`]). A note joins a slot only at the close of the epoch whose
/// records make it (`CanonCarrier::absorb_span`), so a note registered AFTER the carrier passed its making record waits for a
/// record that never comes: owned, unspent on chain, and "confirming" for good. MEASURED (netsim `restart` T1.6 on 2eb4ee84, the
/// recipient restored on the newly joined node, `usdmw_restore_w1j_79446/wallet-stderr.log`): the joined node had not indexed its
/// change locators yet ("[detect-why] ZERO located candidates at cursor 492"), so the first passes registered the drip and the
/// return credit; the carrier followed from record 0 to 1024; the 21.999 USDm change was located three passes later and stayed
/// pending ("confirming_atomic": 2199900000) to the end. [`late_made`] reads this ring; [`restart_if_late_found`] acts on it.
/// SCALE: a FIXED window, never the history: at most `PASSED_FIXED_RECORDS` × `REC_LEAVES` prints (1536 × 256 × 8 B ≈ 3 MB); each record
/// filed evicts at most the one oldest. Reopen the hints with the same saved carrier.
/// A hint only requests re-enrollment. The carrier still proves the record.
/// Only public record prints are kept in the wallet's scoped cache.
static PASSED: std::sync::Mutex<std::collections::VecDeque<(u64, Vec<u64>)>> = std::sync::Mutex::new(std::collections::VecDeque::new());

/// A leaf's 64-bit print (its first two lanes): a collision can only cost a needless start again, never a note.
fn leaf_print(l: &usdm_agg::absence_ssa::Lanes) -> u64 {
    let k = leaf_key(l);
    (u64::from(k[0]) << 32) | u64::from(k[1])
}

/// File record `index`'s leaves in `ring`. A record at or under one already filed replaces it and every one above (a re-read after
/// a rewind, or a page absorbed again after an install lost a race), so the ring holds the stream the carrier now stands on. One
/// record in, at most the one oldest out: the ring never exceeds [`PASSED_FIXED_RECORDS`].
fn pass_record(ring: &mut std::collections::VecDeque<(u64, Vec<u64>)>, index: u64, leaves: &[usdm_agg::absence_ssa::Lanes]) {
    let keep = ring.partition_point(|(i, _)| *i < index);
    ring.truncate(keep);
    if ring.len() >= PASSED_FIXED_RECORDS {
        ring.pop_front();
    }
    ring.push_back((index, leaves.iter().map(leaf_print).collect()));
}

/// The lowest record of `ring` under the lists' closed position (`next_index`: every record under it closed an epoch the lists
/// absorbed) that carries the leaf of a held note no list made ([`made_in`]), and how many such notes there are. `None` while none:
/// a pending note whose record is ahead, or in the open epoch (it joins at that epoch's close), is never here. SCALE: the fixed
/// window times the notes this wallet holds unmade.
fn late_made(lists: &[CanonCarrier], ring: &std::collections::VecDeque<(u64, Vec<u64>)>) -> Option<(u64, usize)> {
    let closed = lists.first()?.next_index;
    let unmade: Vec<u64> = held_in_lists(lists).iter().filter(|e| !made_in(lists, e)).map(|e| leaf_print(&e.1)).collect();
    if unmade.is_empty() {
        return None;
    }
    let mut first = None;
    let mut found = std::collections::HashSet::new();
    for (i, prints) in ring.iter().take_while(|(i, _)| *i < closed) {
        for p in unmade.iter().filter(|p| prints.contains(*p)) {
            first.get_or_insert(*i);
            found.insert(*p);
        }
    }
    first.map(|i| (i, found.len()))
}

/// The lowest record of `ring` that makes a note the lists hold made ([`made_in`]) or made behind them ([`late_made`]): every such
/// note a start again must make again. `None` when a made note's record is not in the ring (made in an earlier process, or before
/// this carrier started): a start again could not make it again, so it must not run. A pending note whose record is ahead is not
/// counted (any start at or under the closed position reaches it).
fn remake_floor(lists: &[CanonCarrier], ring: &std::collections::VecDeque<(u64, Vec<u64>)>) -> Option<u64> {
    let closed = lists.first()?.next_index;
    let index_of = |p: u64| ring.iter().find(|(_, prints)| prints.contains(&p)).map(|(i, _)| *i);
    let mut floor = u64::MAX;
    for e in held_in_lists(lists) {
        let at = index_of(leaf_print(&e.1));
        if made_in(lists, &e) {
            floor = floor.min(at?);
        } else if let Some(i) = at.filter(|i| *i < closed) {
            floor = floor.min(i);
        }
    }
    Some(floor)
}

/// The record a carrier started NOW follows from, given the window's `oldest` record (`/canon/records`), and the margin a record
/// to be made again must keep above it: record 0 with no margin while the window still holds the chain's first record (the
/// genesis start, exact), else the record after the window's first EPOCH close ([`epoch_start`]'s rule) with one EPOCH of margin
/// (the window slides while the start waits for the scan and `REWIND_DEPTH`; a later start moves at most to the next close).
fn restart_floor(oldest: i64) -> u64 {
    let epoch = usdmd_node::canon_carrier_core::EPOCH as u64;
    match u64::try_from(oldest) {
        Ok(o) if o > 0 => (o + 1).div_ceil(epoch) * epoch + epoch,
        _ => 0,
    }
}

/// Rebuild only late, unanchored entries from the last complete epoch.
/// The empty template saved its prior proof at that boundary. Replay the
/// ordinary transition on detached copies and require the exact stored end.
/// A hint never supplies a leaf. Older slots, open records and outstanding
/// enrolments survive unchanged. No additional history is retained.
fn replay_late_epoch(lists: &mut [CanonCarrier], records: &[usdm_agg::span_chain::SpanRecord]) -> Option<usize> {
    let epoch = usdmd_node::canon_carrier_core::EPOCH;
    let mut blank = lists.first()?.clone();
    let (end, closed) = (blank.end, blank.next_index);
    if records.len() != epoch || !blank.rewind_prev() || blank.next_index.checked_add(epoch as u64)? != closed
        || blank.anchor.is_some() || !blank.pending.is_empty() || free_slots(&blank) != WALLET_SLOTS
    {
        return None;
    }
    let leaves: std::collections::HashSet<_> = records.iter().flat_map(|r| r.leaves.iter().map(leaf_key)).collect();
    let mut indices = Vec::new();
    let mut work = Vec::new();
    for (i, c) in lists.iter().enumerate().skip(1) {
        let [note] = c.pending.as_slice() else { continue };
        if c.end == end && c.next_index == closed && c.anchor.is_none()
            && c.slots.as_slice() == [empty_entry(0)] && leaves.contains(&leaf_key(&note.1))
        {
            let mut list = blank.clone();
            list.pending.push(*note);
            work.push(list);
            indices.push(i);
        }
    }
    if work.is_empty() {
        return None;
    }
    for r in records {
        CanonCarrier::absorb_checked(&mut work, r.index, r, end).ok()?;
    }
    if work.iter().any(|c| c.next_index != closed || c.end != end || !c.pending.is_empty() || c.carrier.is_none()) {
        return None;
    }
    for (&i, mut list) in indices.iter().zip(work) {
        list.buffer = lists[0].buffer.clone();
        lists[i] = list;
    }
    Some(indices.len())
}

fn page_record(r: &serde_json::Value, i: u64) -> Result<usdm_agg::span_chain::SpanRecord, String> {
    let tags = parse_list32(r["tags"].as_str().ok_or("missing tags")?)?;
    let leaves: Vec<Digest4> = parse_list32(r["leaves"].as_str().ok_or("missing leaves")?)?
        .iter()
        .map(|b| usdmd_node::canon_chain::digest_of_bytes(b).ok_or("a non-canonical leaf"))
        .collect::<Result<_, _>>()?;
    Ok(usdmd_node::canon_chain::record(&tags, &leaves, i))
}

/// Read one whole public epoch in normal page order. Never request a
/// particular note. A gap, changed close or concurrent update installs nothing.
fn recover_late_epoch(agent: &ureq::Agent, base: &str, closed: u64, scanned_below: u64) -> Option<u64> {
    let epoch = usdmd_node::canon_carrier_core::EPOCH as u64;
    let from = closed.checked_sub(epoch)?;
    let (before, mut lists) = lists_snapshot()?;
    let template = lists.first()?;
    let prev = template.prev.as_ref()?;
    if template.next_index != closed || prev.next_index != from || template.carrier.is_none() {
        return None;
    }
    let mut records = Vec::with_capacity(epoch as usize);
    while records.len() < epoch as usize {
        let at = from + records.len() as u64;
        let page = record_page(agent, base, serde_json::json!({"from": at, "count": 64})).ok()?;
        let (ready, settled, close) = record_bounds(&page).ok()?;
        let rows = page["records"].as_array()?;
        if rows.is_empty() || rows.len() > 64 { return None; }
        for r in rows {
            let i = r["i"].as_u64()?;
            if closed > settled || i != from + records.len() as u64 || r["score"].as_u64()? >= scanned_below
                || !follow_record(i, ready, settled, close, prev.carrier.is_some())
            {
                return None;
            }
            records.push(page_record(r, i).ok()?);
            if i + 1 == closed {
                if usdmd_node::canon_chain::to_lanes(&parse_digest(r["end"].as_str()?).ok()?) != template.end {
                    return None;
                }
                break;
            }
        }
    }
    replay_late_epoch(&mut lists, &records)?;
    install_if_unmoved(&before, lists).then_some(epoch)
}

/// A late note's start again that was refused (`(late record, closed position)`), so the same refusal is neither fetched nor
/// logged again until the lists move.
static LATE_REFUSED: std::sync::Mutex<Option<(u64, u64)>> = std::sync::Mutex::new(None);

/// ⛔⛔ A-F171 LATE-FOUND — a note [`late_made`] finds made behind the carrier makes the carrier START AGAIN from the node's window
/// ([`start_again`], the reorg path's start), keeping every note, so the re-follow absorbs its making record with the note pending
/// and the epoch close makes it. Nothing is stood without a record that made it (`standing_in`, `stands_by_leaf` unchanged).
/// ⛔ NEVER DISCARD A PROVEN SLOT (Codex's review, 03:05): the start again runs only when the re-follow makes every note again —
/// each made note's record and each late note's record is in the ring at or above [`restart_floor`] of the node's window now
/// ([`remake_floor`]). Otherwise (the window slid past one of them, or a made note came from an earlier process) the lists stay
/// as they are: the late note waits as pending, never spendable on a guess, and nothing already proven is dropped.
/// Return the number of records re-proven, or zero after a full reset. The
/// bounded last-epoch replay is tried once per pass before the full reset.
/// At k > 1 the keepers carry a passed note
/// (`keeper_step_all`), so this one-stream check does not run there. AI RESISTANT (b): the ring holds only records whose ends
/// the carrier stepped itself; a node that lies about `oldest` can make the carrier start again (each record end is checked again
/// on the re-follow, as on any start) or keep a late note waiting, never stand a note or drop one. cons: a start again re-proves the
/// window's epochs, as a reorg below the proven epoch already does; once a late note (the cleared ring finds nothing more until
/// the re-follow passes a record again). SCALE: one one-record page only when a late note is found, and once per refusal.
fn restart_if_late_found(agent: &ureq::Agent, base: &str, replay_scan: &mut Option<u64>) -> Option<u64> {
    if WIDTH.load(std::sync::atomic::Ordering::Relaxed) > 1 {
        return None;
    }
    let decide = || {
        let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let ring = PASSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        g.as_deref().and_then(|lists| late_made(lists, &ring).map(|(at, n)| (at, n, lists[0].next_index, remake_floor(lists, &ring))))
    };
    let Some((at, n, closed, floor)) = decide() else { return None };
    if at >= closed.saturating_sub(usdmd_node::canon_carrier_core::EPOCH as u64) {
        if let Some(limit) = replay_scan.take() {
            if let Some(count) = recover_late_epoch(agent, base, closed, limit) {
                return Some(count);
            }
        }
    }
    if *LATE_REFUSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) == Some((at, closed)) {
        return None;
    }
    let refuse = |why: String| {
        *LATE_REFUSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((at, closed));
        // DIGITAL-CASH-PRIVACY-REVIEWED: counts and the chain's public record indices only.
        eprintln!("[canon] A-F171 LATE-FOUND: {n} held note(s) were made at or after record {at}, behind this carrier (closed to {closed}); it keeps its lists: {why}");
        None
    };
    let Some(floor) = floor else { return refuse("a made note's record is not among the records this process absorbed".into()) };
    let Ok(head) = record_page(agent, base, serde_json::json!({ "from": 0, "count": 1 })) else { return None };
    // An unavailable or malformed window cannot authorize discarding a made slot.
    let Some(oldest) = head["oldest"].as_i64().filter(|&i| i >= 0) else { return None };
    let start = restart_floor(oldest);
    if floor < start {
        return refuse(format!("the node's window would start again at record {start}, above record {floor} a held note was made at"));
    }
    let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // the decision is taken again under the lock it acts under: a registration or a pass meanwhile is decided afresh next loop
    let same = {
        let ring = PASSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        g.as_deref().is_some_and(|lists| late_made(lists, &ring).map(|r| r.0) == Some(at) && lists[0].next_index == closed && remake_floor(lists, &ring) == Some(floor))
    };
    if !same {
        return None;
    }
    let kept = start_again(&mut g);
    // DIGITAL-CASH-PRIVACY-REVIEWED: counts and the chain's public record indices only — no leaf, nullifier, amount or owner.
    eprintln!(
        "[canon] ⛔ A-F171 LATE-FOUND: {n} held note(s) were made at or after record {at}, which this carrier passed (closed to {closed}) before they were registered: the carrier starts again from the node's window (record {start}), keeping {kept} note(s), every one made again at or above record {floor}"
    );
    Some(0)
}

/// ⭐⭐ A-F170 b — THE NOTES THIS CARRIER SAW SPENT (lane o1, 2026-11-30; docs/SOLSTICE-RESTORE-DEEP-AUDIT-20261130.md).
/// A note leaves the lists ONLY when a record the carrier absorbed spends it: its slot empties at the epoch close whose records
/// carry its tag (`CanonCarrier::absorb_span` / `absorb_epoch_rec`), a pending note made and spent inside one epoch leaves without
/// joining, and a received-while-away note whose bucket watch reads it spent is dropped (`list_from_watch` → `Ok(None)`). Before
/// this, a leave was reported to nothing: the restored wallet's spend mask (`nullifier_spend_mask_own_log`) answers a note the
/// node's nullifier carrier does not certify from the wallet's OWN spend log, which is empty after a restore, so the note read
/// unspent, the next registration put it back as pending, and the balance counted money the seed had spent. MEASURED (Solstice
/// run 2, f882c22f, `names`): the restored loser held 591,900,000 against the chain's 291,900,000, `[instant-mask] 2 note(s): 2
/// certified unspent`, `carrier: … 2 pending`.
/// SHAPE: every follow pass notes what the lists (and the pre-start queue) hold before it absorbs, and ends with [`observe_leaves`],
/// which files each of those notes that left into `SPENT_SEEN` and takes out of it any note the lists hold again (a reorg the
/// carrier undid, `rewind_prev`, brings a spend back: the record of it goes with it). Per pass, never against a remembered set: the
/// harness and a restarted app open a NEW process whose first pass may absorb the very epoch close a note leaves at.
/// Registration skips a note seen spent.
/// The record is a CACHE of what the carrier absorbed: it is saved beside the carrier ([`save`]) and rebuilt by following again.
/// After a year: one entry a note this wallet held and spent, pruned to the notes the wallet still owns (`retain_spent_seen`).
/// AI RESISTANT: (b) code — the carrier absorbs only records whose ends it steps itself and the node states settled; a node that
/// serves a false record makes the carrier refuse the chain (`follow`'s end check), never mark a note spent that the chain did not
/// spend. SCALE: the notes this wallet holds, never the height.
static SPENT_SEEN: std::sync::Mutex<Vec<Entry>> = std::sync::Mutex::new(Vec::new());

/// The notes the lists and the pre-start queue hold now. Lock order: `CANON`, then `PRESTART` (the caller holds `CANON`).
fn held_entries(lists: Option<&Vec<CanonCarrier>>) -> Vec<Entry> {
    let mut out: Vec<Entry> = lists
        .map(|ls| {
            ls.iter()
                .flat_map(|c| (0..c.slots.len()).filter(|&j| c.slots[j] != empty_entry(j as u64)).map(|j| c.slots[j]).chain(c.pending.iter().copied()))
                .collect()
        })
        .unwrap_or_default();
    out.extend(PRESTART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().copied());
    out
}

/// What the lists hold before a follow pass absorbs (A-F170 b).
fn held_before_pass() -> Vec<Entry> {
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    held_entries(g.as_ref())
}

/// A-F170 b — file every note of `before` that the pass took out of the lists as SEEN SPENT, and take back any the lists hold again.
/// Nothing is filed when no carrier stands and nothing waits for one (`reset` for another wallet, mid-pass): nothing was absorbed.
fn observe_leaves(before: &[Entry]) {
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if g.as_ref().is_none_or(Vec::is_empty) && PRESTART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty() {
        return;
    }
    let now = held_entries(g.as_ref());
    drop(g);
    let mut seen = SPENT_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for e in before {
        if !now.iter().any(|x| same(x, e)) && !seen.iter().any(|x| same(x, e)) {
            seen.push(*e);
        }
    }
    seen.retain(|x| !now.iter().any(|y| same(x, y)));
}

/// A-F170 b. Check absorbed spends and the open epoch of every list.
/// A balance can contain hundreds of rewards sharing the same records.
/// Take one view of those records and release the carrier lock before
/// deriving any epoch tags. Nothing is cached across a rewind or switch.
#[must_use]
pub fn seen_spent(nfs: &[[u8; 32]]) -> std::collections::HashSet<[u8; 32]> {
    let seen = SPENT_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let snapshot = {
        let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        spend_snapshot(g.as_deref().unwrap_or_default())
    };
    snapshot.spent(nfs, &seen)
}

// Temporary wallet data, bounded by the existing entries and open buffers.
// The same record at two epochs must be evaluated in both. Distinct copies
// at one index are both read, including while a list catches up after a fork.
struct SpendSnapshot {
    entries: std::collections::HashMap<Digest4, Entry>,
    epochs: std::collections::HashMap<u64, Vec<std::sync::Arc<usdm_agg::span_chain::SpanRecord>>>,
}

fn spend_snapshot(lists: &[CanonCarrier]) -> SpendSnapshot {
    let mut s = SpendSnapshot { entries: Default::default(), epochs: Default::default() };
    let mut copied = std::collections::HashSet::new();
    for list in lists {
        for en in list.slots.iter().chain(&list.pending) {
            s.entries.entry(usdmd_node::canon_chain::of_lanes(&en.0)).or_insert(*en);
        }
        let epoch = list.next_index / usdmd_node::canon_carrier_core::EPOCH as u64;
        for record in &list.buffer {
            if copied.insert((epoch, std::sync::Arc::as_ptr(record))) {
                s.epochs.entry(epoch).or_default().push(record.clone());
            }
        }
    }
    s
}

impl SpendSnapshot {
    fn spent(&self, nfs: &[[u8; 32]], seen: &[Entry]) -> std::collections::HashSet<[u8; 32]> {
        use std::collections::HashSet;
        use usdmd_node::canon_chain::{of_lanes, tag_lanes};
        let closed: HashSet<_> = seen.iter().map(|x| of_lanes(&x.0)).collect();
        let mut result = HashSet::new();
        let mut held = Vec::new();
        for nf in nfs {
            let key = of_lanes(&tag_lanes(nf));
            if closed.contains(&key) {
                result.insert(*nf);
            } else if let Some(en) = self.entries.get(&key) {
                held.push((*nf, en));
            }
        }
        if held.is_empty() { return result; }
        for (&epoch, records) in &self.epochs {
            let tags: HashSet<_> = records.iter().flat_map(|r| &r.tags).map(of_lanes).collect();
            for &(nf, en) in &held {
                let t = usdm_agg::absence_ssa::bucketed_lanes(&usdm_agg::epoch_tag::tag_lanes(&en.0, epoch), en.2);
                if tags.contains(&of_lanes(&t)) { result.insert(nf); }
            }
        }
        result
    }
}

/// A-F170 b — keep the seen-spent record to the notes the wallet still owns (`owned`: their nullifier bytes), so it never outgrows them.
pub fn retain_spent_seen(owned: &[[u8; 32]]) {
    let tags: Vec<usdm_agg::absence_ssa::Lanes> = owned.iter().map(usdmd_node::canon_chain::tag_lanes).collect();
    SPENT_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|x| tags.contains(&x.0));
    // ⭐⭐ A-F223: the conflicted marks keep to the same owned notes (bounded by what the wallet holds)
    CONFLICTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|x| tags.contains(&x.0));
}

/// ⭐⭐ U1e-i (d) — THE PART (= its shard, lockstep) THAT MADE EACH NOTE this wallet holds, from the lane of its located pair
/// position (`oli::pair_ordinal_parts`, recorded by the scan: [`note_made_in_part`]); a whole note's position names part 0. So a
/// spend of a note made in the OPEN epoch fetches that ONE shard's open records at spend time ([`open_records_of_shard`]) — never
/// every shard's, never continuously (a per-shard follow would tell the node which shards this wallet holds notes in; the spend
/// publishes its tags in its shard moments later anyway). Bounded: one entry a note held (pruned with the lists at each follow).
static MADE_PART: std::sync::Mutex<Option<std::collections::HashMap<[u32; 8], u64>>> = std::sync::Mutex::new(None);

/// ⭐⭐ U1e-i (d)(i) — the chain's width as the node last answered it (`/canon/combined`): past one shard a list holds ONE note, so
/// a keeper (one note a proof, `keeper_of`) can step it (`CanonCarrier::rejoin` relabels slot 0).
static WIDTH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The chain's shard count as this carrier last read it (1 before any read).
#[must_use]
pub fn width() -> u64 {
    WIDTH.load(std::sync::atomic::Ordering::Relaxed).max(1)
}

/// The node the follower reads (set by [`follow`]): where a spend-time fetch asks.
static NODE_BASE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
/// ⭐ CERT-SETTLE-CARRY T4 — the published outputs of the node's latest unfolded window (`/canon/window`), refreshed by [`follow`], so
/// [`standing`] (synchronous, under the carrier's lock) can tell a received note spendable once its parent's block grafts. A cache of a
/// broadcast every node serves alike: the spend itself fetches the window afresh (`wrapper_of`), and the door judges it.
/// O1-FOOTPRINT-REVIEWED: one window's outputs (its blocks × ≤ 2 a payment), replaced whole at each refresh.
static WINDOW_OUTS: std::sync::Mutex<Vec<usdm_agg::absence_ssa::Lanes>> = std::sync::Mutex::new(Vec::new());

/// ⭐⭐ A-F223 CONFLICTED (lane o1, 2026-12-05; docs/A-F223-CONFLICTED-NOTE-DEEP-AUDIT-20261205.md) — this wallet's registered notes
/// whose payment LOST at the fold: the node's window served the note's output DEAD (`/canon/window` `dead`, the fold's own rule,
/// node `Node::window_block_dead_outputs`). BORROWED: Bitcoin Core's CONFLICTED wallet transaction (a conflicting spend in the
/// active chain gives it a negative depth; it is in no balance and no coin selection; a reorg that removes the conflict counts it
/// again). Here the verdict is [`conflicted_in`]: filed here AND not made by a record, so a record that makes the note (a reorg
/// revived its payment) overrides the mark, and a window that serves the output alive again removes it
/// ([`conflicted_after_window`]). MEASURED why (eco lap 3 on 5daae00bd, `double-spend`): the losing payee was shown 2.5 USDm
/// spendable on both nodes while the winner's payment was FINAL; T4's `in_window` stood the dead output as a slot, and once its
/// block left the window nothing ever told the wallet the note would never be made.
/// A CACHE beside the carrier ([`save`]: `<carrier>.conflicted`, per seed like the carrier itself), repaired by the chain as above.
/// After a year: one entry a payment to this wallet that lost (a double spend aimed at it), pruned with the notes the wallet still
/// owns (`retain_spent_seen`'s caller's set). AI RESISTANT: (b) code, display and selection only — every spend is judged by the
/// node's door and fold; a node that lies "dead" hides a note only until a record makes it; one that never says dead is the
/// behaviour before. SCALE: the notes this wallet holds, never the height.
static CONFLICTED: std::sync::Mutex<Vec<Entry>> = std::sync::Mutex::new(Vec::new());

fn leaf_key(l: &usdm_agg::absence_ssa::Lanes) -> [u32; 8] {
    core::array::from_fn(|i| p3_field::PrimeField32::as_canonical_u32(&l[i]))
}

/// ⭐ U1e-i (d) — the scan located the note `cm` at pair lane `part` (0 for a whole note).
pub fn note_made_in_part(cm: [u8; 32], part: u64) {
    let leaf = usdmd_node::canon_chain::to_lanes(&usdmd_node::spend_frontier::note_leaf_of(&cm));
    MADE_PART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_or_insert_with(Default::default).insert(leaf_key(&leaf), part);
}

/// ⭐ U1e-i (d) — the open epoch `e`'s records of shard `s` so far (from its first) and the newest one's served end, fetched once,
/// at spend time. `None` when the node does not answer or serves none.
#[allow(clippy::type_complexity)]
fn open_records_of_shard(base: &str, e: u64, s: u64) -> Option<(Vec<usdm_agg::span_chain::SpanRecord>, usdm_agg::absence_ssa::Lanes)> {
    let ep = usdmd_node::canon_carrier_core::EPOCH as u64;
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();
    let (mut recs, mut now) = (Vec::new(), None);
    loop {
        let at = e * ep + recs.len() as u64;
        let Ok(v) = record_page(&agent, base, serde_json::json!({ "from": at, "count": 64, "shard": s })) else { break };
        let page = v["records"].as_array().cloned().unwrap_or_default();
        let mut took = 0;
        for rec in page {
            let i = rec["i"].as_u64().unwrap_or(u64::MAX);
            if i != e * ep + recs.len() as u64 || i >= (e + 1) * ep {
                break;
            }
            let (Ok(ts), Some(end)) = (parse_list32(rec["tags"].as_str().unwrap_or("")), rec["end"].as_str().and_then(|h| parse_digest(h).ok())) else { break };
            let lb = hex::decode(rec["leaves"].as_str().unwrap_or("")).unwrap_or_default();
            let ls: Vec<Digest4> = lb.chunks_exact(32).filter_map(|c| usdmd_node::canon_chain::digest_of_bytes(&c.try_into().ok()?)).collect();
            recs.push(usdmd_node::canon_chain::record(&ts, &ls, i));
            now = Some(usdmd_node::canon_chain::to_lanes(&end));
            took += 1;
        }
        if took == 0 {
            break;
        }
    }
    now.map(|n| (recs, n))
}

type Digest4 = usdmd_node::spend_frontier::Digest4;

/// ⭐ B4 layer 7 / ⭐ U1g': an entry carries its note's KEY WORD (`whir_rec_block::seed_key_word` of the note's SEED, the 13-bit
/// bucket on top): every key the carrier proves absent is the tag under it, the form the note's gate publishes. Lookups name a note
/// by `(nf, leaf)` alone ([`same`]). (The parameter keeps its name `bucket`; a keeper's watch is enrolled with the 13-bit
/// `seed_bucket` instead, `cover_recipient_note_blocking`.)
fn entry_of(leaf: Digest4, nf: Digest4, bucket: u64) -> Entry {
    (
        usdmd_node::canon_chain::tag_lanes(&usdmd_node::spend_frontier::leaf_to_cm_bytes(nf)),
        usdmd_node::canon_chain::to_lanes(&leaf),
        <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u64(bucket),
    )
}

/// The same note: its nullifier and leaf (its bucket follows from its opening).
fn same(a: &Entry, b: &Entry) -> bool {
    a.0 == b.0 && a.1 == b.1
}

/// ⛔ SOLSTICE M7 — the entry a list holds for the note `e` names (by nullifier and leaf, `same`): the REGISTERED one, with its bucket,
/// from a slot or the pending set. A lookup built by `entry_of(.., 0)` carries bucket 0 and is never proven.
fn registered_entry(lists: &[CanonCarrier], e: &Entry) -> Option<Entry> {
    lists.iter().flat_map(|c| c.slots.iter().chain(c.pending.iter())).find(|x| same(x, e)).copied()
}

fn free_slots(c: &CanonCarrier) -> usize {
    let empty = (0..WALLET_SLOTS).filter(|&j| c.slots[j] == empty_entry(j as u64)).count();
    empty.saturating_sub(c.pending.len())
}

/// ⭐ A-F114 — START the carrier if this process holds none, absorbing nothing: at the chain's own start (index 0, the genesis
/// end) while the node holds record 0, else right after the oldest span-closing record the node holds. `Ok(true)` when it
/// started one now. ⛔ MEASURED 2026-11-22 (testnet gate on 24189da6: `pay`, `change` FAIL, "this note is not in a carrier's
/// list yet"): `register` drops a note while no carrier exists, and `follow` started the carrier and absorbed in one call, so
/// a fresh process's notes were registered before the carrier existed (dropped) and their records absorbed after (missed).
/// Start, then register, then follow: a note always joins a list before the record that makes it is absorbed.
pub fn start(agent: &ureq::Agent, base: &str) -> Result<bool, String> {
    if CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().is_some_and(|l| !l.is_empty()) {
        return Ok(false);
    }
    let resp = record_page(agent, base, serde_json::json!({ "from": 0, "count": 64 }))?;
    let oldest = resp["oldest"].as_i64().unwrap_or(-1);
    let carrier = if oldest <= 0 {
        let genesis = parse_digest(resp["genesis"].as_str().unwrap_or(""))?;
        CanonCarrier::starting_at(usdmd_node::canon_chain::to_lanes(&genesis), 0)
    } else {
        let Some((end, next)) = epoch_start(agent, base, oldest as u64, None)? else {
            return Ok(false); // no epoch closes in the node's window yet: the next pass starts it
        };
        CanonCarrier::starting_at(usdmd_node::canon_chain::to_lanes(&end), next)
    };
    let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if g.as_ref().is_some_and(|l| !l.is_empty()) {
        return Ok(false); // another thread started it meanwhile
    }
    *g = Some(vec![carrier]);
    drop(g);
    drain_prestart();
    Ok(true)
}

/// Register a note this wallet received (its leaf and nullifier digest): it waits in the first list with a free slot (a new
/// list when all are full) and takes that slot before the record that makes it. A note already held or waiting is not
/// added twice.
/// ⭐⭐ CARRIER-FIRST-CLAIM (lane speed5-b4, 2026-11-29) — ONE RULE FOR A LIST'S FIRST CLAIM: a list with no proof whose slots are
/// all empty and that stands where the template stands (the first list, empty and proven: the same end, next record and open
/// records) takes the template's state, its own pending notes kept. Its proof is exactly the template's: both state empty slots
/// over the same records, and a pending note joins only by the next epoch's leaf, as any pending note does. A note made in the
/// open epoch is then spendable from the made tail at once (`standing`'s `in_open`), never after its own list's first epoch.
/// Run at every follow pass and on every registration, so it does not matter which came first, the note or the template's proof.
/// After a year: nothing accumulates (the lists are the ones held anyway; this replaces one list's `None` with a proof).
/// AI RESISTANT (a): every spend from the list is proven against its own claim by every node.
fn adopt_template_claims(lists: &mut [CanonCarrier]) {
    let all_empty = |c: &CanonCarrier| (0..WALLET_SLOTS).all(|j| c.slots[j] == empty_entry(j as u64));
    let Some(t) = lists.first() else { return };
    if t.carrier.is_none() || !t.pending.is_empty() || !all_empty(t) {
        return;
    }
    let t = t.clone();
    for c in lists.iter_mut().skip(1) {
        if c.carrier.is_none() && all_empty(c) && c.end == t.end && c.next_index == t.next_index && c.buffer.len() == t.buffer.len() {
            let pending = std::mem::take(&mut c.pending);
            *c = t.clone();
            c.pending = pending;
            c.anchor = None; // an enrolment belongs to its note (B4): the list enrols its own
        }
    }
}

/// ⭐⭐ A-F120 K1 — the OWNER of every note this process registered with one, by its entry: what its keeper enrolment proves
/// (`absence_u::prove_enrol`: a real note, its nullifier its owner's). PRIVACY: process memory only, never persisted, never sent (as
/// [`NF_OF`] and the wallet's keys). SCALE: one owner a note this wallet holds; pruned with the lists (the follower's retain).
static OWNER_OF: std::sync::Mutex<Vec<(Entry, KeepOwner)>> = std::sync::Mutex::new(Vec::new());

/// ⭐⭐ A-F120 K1 / K1d — what a held entry's keeper enrolment opens: a NOTE's owner, or a DeFi CLAIM's (each its own proof).
#[derive(Clone, Copy)]
enum KeepOwner {
    Note(usdm_agg::absence_u::EnrolOwner),
    Claim(usdm_agg::absence_u::ClaimOwner),
}

fn keep_owner(e: Entry, o: KeepOwner) {
    let mut m = OWNER_OF.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !m.iter().any(|(x, _)| same(x, &e)) {
        m.push((e, o));
    }
}

/// ⭐⭐ A-F120 K1 — register a note whose OWNER this wallet holds (an ordinary note, an escrow note): [`register`], and its owner for
/// the keeper enrolment's proof, so its keepers hold it until it is spent.
pub fn register_owned(leaf: Digest4, nf: Digest4, bucket: u64, owner: &usdm_decider::whir_rec_block::NoteOwner, amount: u64, asset: [u64; 3]) {
    register(leaf, nf, bucket);
    keep_owner(entry_of(leaf, nf, bucket), KeepOwner::Note(usdm_agg::absence_u::EnrolOwner::from_note(&owner.ask, &owner.nk, &owner.seed, amount, asset)));
}

/// ⭐⭐ A-F120 K1d — register a DeFi CLAIM entry with its opening (`br15_audit::ClaimWitness::enrol_opening`), so its keepers hold it
/// until it is spent, never for a term. A cover claim (value 0) has no opening and registers by [`register`] alone.
pub fn register_claim_owned(leaf: Digest4, nf: Digest4, bucket: u64, opening: Option<(u64, Digest4, u64, u64, u64, Digest4, u8)>) {
    register(leaf, nf, bucket);
    if let Some((amount, blind, code, entry, now, tick, domain)) = opening {
        keep_owner(entry_of(leaf, nf, bucket), KeepOwner::Claim(usdm_agg::absence_u::ClaimOwner::from_claim(amount, &blind, code, entry, now, &tick, domain)));
    }
}

/// Test hook (`cfg(test)` only): the key word and the claim opening this process registered for `(leaf, nf)`, from the lists or
/// from the set waiting for the carrier's start; `None` when nothing was registered for it.
#[cfg(test)]
pub(crate) fn registered_for_test(leaf: Digest4, nf: Digest4) -> Option<(u64, Option<usdm_agg::absence_u::ClaimOwner>)> {
    let probe = entry_of(leaf, nf, 0);
    let pre = PRESTART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().find(|x| same(x, &probe)).copied();
    let held = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().and_then(|l| registered_entry(l, &probe));
    let e = pre.or(held)?;
    let owner = match owner_of(&e) {
        Some(KeepOwner::Claim(c)) => Some(c),
        _ => None,
    };
    Some((u64::from(p3_field::PrimeField32::as_canonical_u32(&e.2)), owner))
}

fn owner_of(e: &Entry) -> Option<KeepOwner> {
    OWNER_OF.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().find(|(x, _)| same(x, e)).map(|(_, o)| *o)
}

pub fn register(leaf: Digest4, nf: Digest4, bucket: u64) {
    let e = entry_of(leaf, nf, bucket);
    register_entry(e);
    // ⛔ UX-1 PREPARE-STANDING-NF: the private nullifier of each registered note, so the preparer can build its wrapper ahead
    let mut m = NF_OF.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !m.iter().any(|(x, _)| same(x, &e)) {
        m.push((e, nf));
    }
}

/// ⛔⛔ UX-1 PREPARE-STANDING-NF (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md): the PRIVATE nullifier of every note this
/// process registered, by its entry. An [`Entry`]'s first field is the nullifier's public TAG (`entry_of`: `tag_lanes(cm(nf))`), which
/// cannot be inverted, so the preparer (which holds entries, not keys) could never name the note to `spend_epoch` / `wrapper_at`.
/// MEASURED why (Solstice run 14, e512dc55): every wallet logged "a standing note's wrapper was not prepared: this note is not in a
/// carrier's list yet" — the preparer passed the tag as the nullifier — and every send proved its wrapper on the tap (evidence fetch
/// 49.6-108.7 s under the run's load). PRIVACY: process memory only, never persisted, never sent (as the wallet's keys and V9's blinds).
/// SCALE: one entry a note this process holds; pruned with the lists ([`prepare_one`]'s retain).
static NF_OF: std::sync::Mutex<Vec<(Entry, Digest4)>> = std::sync::Mutex::new(Vec::new());

/// ⛔ UX-1 PREPARE-WAIT: the note whose wrapper the preparer is proving now (`None` between proves), and its signal. A send of that note
/// waits for the prove in flight and takes its result ([`take_prepared`]) instead of proving the same wrapper beside it on the same cores.
static PREPARING: std::sync::Mutex<Option<Entry>> = std::sync::Mutex::new(None);
static PREPARING_DONE: std::sync::Condvar = std::sync::Condvar::new();

/// The bound on a send's wait for the prove in flight of its own note: the prove ends by itself (one wrapper, 6 s unloaded, 25 s on a
/// loaded rig in run 13); past this the send proves its own wrapper (the expiry does the work).
const PREPARE_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(120);

/// Mark the prove in flight's end, waking every waiting send.
fn preparing_end() {
    *PREPARING.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    PREPARING_DONE.notify_all();
}

/// ⛔ UX-1 SEND-CLAIMS-NOTE (lane o1, 2026-12-01): the notes a send is proving its OWN wrapper for (it found none prepared), with when
/// it began; the preparer never proves one of them beside it. MEASURED why (Solstice run 15, 3f7a4dff): the pay check sent the moment
/// the funds showed, before the preparer's next pass, so the send and the preparer proved the same wrapper side by side — 12.5 s and
/// 11.9 s, each slowed by the other, and the preparer's wrapper was wasted. An entry expires after [`SEND_CLAIM_MAX`] (a send that
/// died). Lock order everywhere: PREPARING, then PREPARED, then SENDING. SCALE: at most the notes of the sends in flight.
static SENDING: std::sync::Mutex<Vec<(Entry, crate::sim_clock::Instant)>> = std::sync::Mutex::new(Vec::new());
const SEND_CLAIM_MAX: std::time::Duration = std::time::Duration::from_secs(300);

fn sending_holds(e: &Entry) -> bool {
    let mut s = SENDING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    s.retain(|(_, t)| t.elapsed() < SEND_CLAIM_MAX);
    s.iter().any(|(x, _)| same(x, e))
}

/// Begin the preparer's prove of `e` unless a send claimed it: `false` = skip it (the send proves it).
fn preparing_begin(e: Entry) -> bool {
    let mut p = PREPARING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if sending_holds(&e) {
        return false;
    }
    *p = Some(e);
    true
}

fn register_entry(e: Entry) {
    // A-F170 b: a note the carrier saw spent is never put back (a reorg that undoes the spend restores it through `rewind_prev`)
    if SPENT_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().any(|x| same(x, &e)) {
        return;
    }
    let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let lists = match g.as_mut() {
        Some(l) if !l.is_empty() => l,
        _ => {
            prestart_push(e);
            return;
        }
    };
    if lists.iter().any(|c| c.slots.iter().any(|x| same(x, &e)) || c.pending.iter().any(|x| same(x, &e))) {
        return;
    }
    // ⭐⭐ U1e-i (d)(i): past one shard a note takes a list of its OWN (an empty one, else a new one), so its keepers can step it
    let one_a_list = WIDTH.load(std::sync::atomic::Ordering::Relaxed) > 1;
    let empty = |c: &CanonCarrier| c.pending.is_empty() && (0..WALLET_SLOTS).all(|j| c.slots[j] == empty_entry(j as u64));
    // ⛔⛔ FRESH-LIST-CLAIM (lane speed5-b4, 2026-11-28; docs/SOLSTICE-RECEIVE-DEEP-AUDIT-20261127.md "the bridge proof meets
    // P8-SPEND-OPEN"): THE FIRST LIST, WHILE EMPTY, IS THE TEMPLATE every new list copies — its proven claim included. MEASURED
    // (own-network rig on e29894aa, carrier_probe.py): with `WALLET_SLOTS` = 1 every note took a NEW list started by `starting_at`
    // (no proof), and a note made in the open epoch is spendable only from a list holding a proven claim (`standing`'s `in_open`,
    // `wrapper_of`'s made tail), so every received note waited for its own list's first whole epoch (512 records, ~1 h at the rig's
    // pace): "58 list(s), 0 slot(s) held, 58 pending", the bridge proof's bond "span did not close within 300 s". An empty list still
    // proves every epoch (B1b, the cost the first list already pays), so its claim — empty slots at its end — is exactly the claim a
    // new list with no note holds: a copy at the same position with the note pending is a list with a proven claim from its first
    // record. SOUND: the copied proof states the copy's own slots (all empty) and end; the note joins only by the next epoch's leaf,
    // as any pending note does. SCALE: one list a note as before; no new proof (the template's leaf is the one B1b proves).
    // AI RESISTANT (a): every spend from the copy is proven against its own claim. cons: none — a copy instead of an unproven start.
    // ⭐⭐ CARRIER-FIRST-CLAIM (lane speed5-b4, 2026-11-29; AGENTS.md §2 RELIABLE): THE FIRST LIST IS NEVER GIVEN A NOTE WHILE IT IS
    // EMPTY, proven yet or not, so the template is never lost. MEASURED (carrier_probe.py, bridge proof on c482bff0 and e29894aa): a
    // wallet's first note arrived before its first list had a proof, took that list, and from then on no empty proven list existed,
    // so every later note started an unproven list and waited a whole epoch ("58 list(s), 0 slot(s) held, 58 pending"). Now the
    // first list stays the template; an unproven list that stands where it stands takes its claim the pass it is proven
    // ([`adopt_template_claims`]). SCALE: one list a note, as before; the template is the list every pass already proves.
    let template_free = lists.first().is_some_and(|c| empty(c) && c.carrier.is_some());
    let reserved = lists.first().is_some_and(|c| empty(c));
    if let Some(c) = lists
        .iter_mut()
        .enumerate()
        .filter(|(ix, _)| !(reserved && *ix == 0))
        .map(|(_, c)| c)
        .find(|c| if one_a_list { empty(c) } else { free_slots(c) > 0 })
    {
        c.pending.push(e);
        return;
    }
    let Some(first) = lists.first() else { return };
    let mut c = if template_free {
        let mut copy = first.clone();
        copy.anchor = None; // an enrolment belongs to its note (B4): the copy enrols its own
        copy
    } else {
        // a new list starts where the first stands, its span being gathered included, so every list absorbs one record stream
        let mut c = CanonCarrier::starting_at(first.end, first.next_index).with_span(first.span);
        c.buffer = first.buffer.clone();
        c
    };
    c.pending.push(e);
    lists.push(c);
    adopt_template_claims(lists);
}

/// ⭐ FOLLOW the node's canonical records (`/canon/records`, the same public stream for every caller) into every list, from
/// the record they expect. Not yet started, the carrier starts at the oldest record the node's window holds (its end is the
/// start). Every record's chain end is recomputed here and checked against the one the node served, so a node serving
/// another chain is refused. Returns how many records were absorbed. A carrier BEHIND the node's window cannot follow
/// (`Err`): an archive of older records is the open piece (audit, phase 3).
/// ⛔ IT NEVER RUNS AHEAD OF THE SCAN: a note joins a list only BEFORE the record that makes it, and the wallet learns a
/// note is its own by scanning that very record, so a record is absorbed only when its block's blue score is below
/// `scanned_below` (the scan's cursor: every block below it is scanned and its notes registered).
/// ⭐ SOLSTICE SC7 — the words of a served root (eight u32 LE words, hex) as lanes.
fn lanes_of_words(h: &str) -> Option<usdm_agg::absence_ssa::Lanes> {
    let b = hex::decode(h).ok()?;
    (b.len() == 32).then(|| {
        core::array::from_fn(|i| <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u32(u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])))
    })
}

/// ⭐ SC7 — shard `shard`'s records of epoch `e` from the node (`/canon/records` with `shard`): tags and leaves, in record order, and
/// whether every one of them is below the scan's cursor. `None` unless the whole epoch is served.
#[allow(clippy::type_complexity)]
fn shard_epoch(agent: &ureq::Agent, base: &str, shard: u64, e: u64, scanned_below: u64) -> Option<(Vec<usdm_agg::absence_ssa::Lanes>, Vec<Vec<usdm_agg::absence_ssa::Lanes>>, bool)> {
    let ep = usdmd_node::canon_carrier_core::EPOCH as u64;
    let (mut tags, mut records, mut scanned) = (Vec::new(), Vec::new(), true);
    let mut at = e * ep;
    while at < (e + 1) * ep {
        let resp = record_page(agent, base, serde_json::json!({ "from": at, "count": 64, "shard": shard })).ok()?;
        let recs = resp["records"].as_array()?.clone();
        if recs.is_empty() {
            return None;
        }
        for r in recs {
            if r["i"].as_u64()? != at || at >= (e + 1) * ep {
                break;
            }
            scanned &= r["score"].as_u64().unwrap_or(u64::MAX) < scanned_below;
            // the one spelling of a served record (`canon_chain::record`: tag_lanes of each tag, to_lanes of each leaf)
            let ts = parse_list32(r["tags"].as_str()?).ok()?;
            let lb = hex::decode(r["leaves"].as_str()?).ok()?;
            // ⛔ WALLET-EPOCH-LEAF (lane speed5-b4, 2026-11-26): a served leaf that does not decode REFUSES the epoch; it is never
            // dropped. A record short of one leaf roots elsewhere while the note's own leaf is still found, so the carrier's creation
            // walk can never reach the shard's W (A-F57's class: a silent discard). DIGITAL-CASH-PRIVACY-REVIEWED: an index and counts.
            let ls: Vec<Digest4> = lb.chunks_exact(32).filter_map(|c| usdmd_node::canon_chain::digest_of_bytes(&c.try_into().ok()?)).collect();
            if ls.len() * 32 != lb.len() {
                eprintln!("[canon] ⛔ record {at} of shard {shard}: {} of {} served leaves do not decode — the epoch is refused, never shortened", lb.len() / 32 - ls.len(), lb.len() / 32);
                return None;
            }
            let sr = usdmd_node::canon_chain::record(&ts, &ls, at);
            tags.extend(sr.tags);
            records.push(sr.leaves);
            at += 1;
        }
    }
    Some((tags, records, scanned))
}

/// ⭐ SC7 — EPOCH `e` BUILT ACROSS SHARDS (k > 1) for every list, from the node's combined close (`/canon/combined`) and the
/// records of every shard (the tags of the shards this wallet's notes are tagged on, and every shard's records, where a pending
/// note may have been made). `Ok(None)` while the epoch is not closed or not scanned (the caller waits); `Ok(Some(None))` at one
/// shard (the caller follows the one chain as today).
#[allow(clippy::type_complexity)]
fn combined_epoch(agent: &ureq::Agent, base: &str, e: u64, scanned_below: u64, buckets: &[u64]) -> Result<Option<Option<usdm_agg::epoch_chain::EpochRec>>, String> {
    let resp: serde_json::Value = match agent.post(&format!("{base}/canon/combined")).send_json(serde_json::json!({ "epoch": e })) {
        Ok(r) => r.into_json().map_err(|x| x.to_string())?,
        Err(ureq::Error::Status(404, r)) => {
            let v: serde_json::Value = r.into_json().unwrap_or_default();
            let k = v["k"].as_u64().unwrap_or(1);
            WIDTH.store(k.max(1), std::sync::atomic::Ordering::Relaxed); // ⭐ U1e-i (d)(i)
            return Ok(if k > 1 { None } else { Some(None) });
        }
        Err(x) => return Err(format!("the node's combined close did not answer: {x}")),
    };
    let shards: Vec<(usdm_agg::absence_ssa::Lanes, usdm_agg::absence_ssa::Lanes, usdm_agg::absence_ssa::Lanes)> = resp["shards"]
        .as_array()
        .ok_or("no shards")?
        .iter()
        .filter_map(|t| Some((lanes_of_words(t[0].as_str()?)?, lanes_of_words(t[1].as_str()?)?, lanes_of_words(t[2].as_str()?)?)))
        .collect();
    WIDTH.store((shards.len() as u64).max(1), std::sync::atomic::Ordering::Relaxed); // ⭐ U1e-i (d)(i)
    if shards.len() <= 1 {
        return Ok(Some(None));
    }
    let k = shards.len();
    let mut need: Vec<u64> = buckets.iter().map(|b| usdm_agg::epoch_chain::shard_of_bucket(*b, k)).collect();
    need.sort_unstable();
    need.dedup();
    let primary = need.first().copied().unwrap_or(0);
    let mut rec: Option<usdm_agg::epoch_chain::EpochRec> = None;
    let mut more = Vec::new();
    for s in 0..k as u64 {
        let Some((tags, records, scanned)) = shard_epoch(agent, base, s, e, scanned_below) else { return Ok(None) };
        if !scanned {
            return Ok(None); // never ahead of the scan
        }
        if s == primary {
            rec = Some(usdm_agg::epoch_chain::EpochRec {
                epoch: e,
                tags,
                records,
                c_pre: shards[s as usize].2,
                w: None,
                light: None,
                shards: shards.clone(),
                tags_shard: s,
                records_shard: s,
                more: Vec::new(),
                view: None, // ⭐ U1e-i: the wallet's own follow (every close) until its keeper's proofs replace it at k > 1
            });
        } else {
            more.push((s, if need.contains(&s) { tags } else { Vec::new() }, records));
        }
    }
    let mut rec = rec.ok_or("no primary shard")?;
    rec.more = more;
    Ok(Some(Some(rec)))
}

/// ⛔⛔ CARRIER-ONE-FOLLOWER (2026-11-29; AGENTS.md §2 RELIABLE, "one source of truth") — ONE FOLLOW PASS AT A TIME. A pass releases
/// `CANON` around every fetch, so two passes at once (the follower thread's and a send's wait, `canon_ready_for`, which runs
/// `canon_follow_once` beside the background detect pass) interleaved on one carrier: one cleared the open buffer while the other
/// had fetched a page for the buffer it asked with, and judged that page against the moved state.
/// MEASURED why (bridge proof on f67cf0cf, operator wallet, 2026-11-29): "CARRIER-DIVERGE: every buffered record 512..=670 matches
/// the node's served end NOW" then, in the same pass, "the chain reorganized across an epoch close: the carrier undid that epoch and
/// re-follows from record 0" — while both rig nodes' persisted rings hold record 511's end unchanged (f8c57a5e…) and identical. The
/// node never moved; the carrier did, under the other pass. Every note then waited at "0 slot(s) held, 59 pending" and the custody
/// bond never went out ("span did not close within 300 s").
/// SCALE: one process-wide lock, held for one pass (a page round trip); constant. cons: none — a second caller waits for the pass
/// that is already doing its work, then reads the fresher state.
static FOLLOWING: std::sync::Mutex<()> = std::sync::Mutex::new(());

// One pass owns the loaded lists from selection through observation and save.
// A wallet switch cannot replace them between the two reads of held_entries.
// No wallet state is copied into this guard or persisted across restarts.
pub(super) struct FollowPass {
    _guard: std::sync::MutexGuard<'static, ()>,
}

pub(super) fn begin_pass() -> FollowPass {
    FollowPass { _guard: FOLLOWING.lock().unwrap_or_else(std::sync::PoisonError::into_inner) }
}

/// ⭐ PROVE OFF THE LOCK (lane speed5-tests, 2026-12-09) — the follow pass absorbs records and epochs (a span's or an epoch's
/// close PROVES a leaf and a merge, `CanonCarrier::absorb` / `absorb_epoch_rec`) into a COPY of the lists taken here, never under
/// `CANON`, so every reader of the lists (`seen_spent`, the balance's carrier mask, a spend's leg) answers at once instead of
/// waiting out a proof. MEASURED (netsim `ui-live-names-and-letter`, cf26dd940, 12-09): one balance read waited 8,970 ms in its
/// carrier mask (`seen_spent` → `CANON.lock()`) while the pass held the lock across an epoch's leaf proof; the UX bar is 200 ms.
/// BORROWED: the copy-then-compare step `keeper_step_all` already takes (install only if the lists did not move). Returns the
/// lists' encoding (what [`install_if_unmoved`] compares) and the copy, or `None` with no lists.
fn lists_snapshot() -> Option<(Vec<u8>, Vec<CanonCarrier>)> {
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let lists = g.as_ref()?.clone();
    let bytes = postcard::to_allocvec(&lists).ok()?;
    Some((bytes, lists))
}

/// Install `work` (the lists [`lists_snapshot`] copied, advanced off the lock) only while `CANON` still encodes to `before`: a
/// note registered, a list started or a reset during the absorb leaves `work` unused and `false` (the pass reads the same records
/// again over the lists as they now stand), so nothing written meanwhile is ever overwritten. One pass runs at a time
/// (`FOLLOWING`), so the only writers it can meet are registrations and resets. SCALE: one encoding of the lists a step (a
/// handful of lists of `WALLET_SLOTS` slots and their proofs: a constant).
fn install_if_unmoved(before: &[u8], work: Vec<CanonCarrier>) -> bool {
    let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !still_encodes_to(before, g.as_ref()) {
        return false;
    }
    *g = Some(work);
    true
}

/// The one decision [`install_if_unmoved`] makes: the lists as they stand now encode to exactly the bytes the copy was taken from
/// (no lists, or lists that do not encode, never match).
fn still_encodes_to(before: &[u8], now: Option<&Vec<CanonCarrier>>) -> bool {
    now.and_then(|l| postcard::to_allocvec(l).ok()).as_deref() == Some(before)
}

pub fn follow(agent: &ureq::Agent, base: &str, scanned_below: u64) -> Result<u64, String> {
    follow_in_pass(&begin_pass(), agent, base, scanned_below)
}

pub(super) fn follow_in_pass(_pass: &FollowPass, agent: &ureq::Agent, base: &str, scanned_below: u64) -> Result<u64, String> {
    let before = held_before_pass();
    let out = follow_records(agent, base, scanned_below);
    observe_leaves(&before); // A-F170 b: whatever the pass absorbed, a note that left is filed as seen spent
    out
}

/// Validate the absorbed prefix before publishing any open records. A scan boundary
/// can end the pass here, so the next page's overlap cannot serve as this check.
/// This walks at most one open epoch, off the shared lock, without saving another cursor.
fn check_page_end(c: &CanonCarrier, want: usdm_agg::absence_ssa::Lanes) -> Result<(), String> {
    if c.open_end() != Some(want) {
        return Err("the wallet's record page does not reach the end reported by the node".into());
    }
    Ok(())
}

// A-F120. Publish a verified close before processing a following open record.
// Keep the 64-row request and its overlap. The next pass begins at that same
// close, so neither an interrupted scan nor a restart can skip the boundary.
fn page_through_close(from: u64) -> usize {
    let epoch = usdmd_node::canon_carrier_core::EPOCH as u64;
    let remaining = epoch - from % epoch;
    (remaining + u64::from(from != 0)).min(64) as usize
}

fn follow_records(agent: &ureq::Agent, base: &str, scanned_below: u64) -> Result<u64, String> {
    let mut absorbed = 0u64;
    let mut replay_scan = Some(scanned_below);
    // Reuse one verified walk only if every input is identical at the next overlap.
    // A reset, edit or rewind falls back to the local walk. Nothing survives this pass.
    let mut verified_page = None;
    *NODE_BASE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(base.to_string()); // ⭐ U1e-i (d): a spend's fetch asks here
    // ⭐ T4: the window's outputs, for `standing` (a fetch outside every lock; none served leaves the cache empty)
    // ⭐⭐ A-F223: only its LIVE outputs stand; a dead one (its payment lost at the fold) files its note as conflicted
    let (outs, dead) = window_fetch(base).map(|(_, bl, dead)| (bl.into_iter().flat_map(|(_, o)| o).collect::<Vec<_>>(), dead)).unwrap_or_default();
    let alive: Vec<usdm_agg::absence_ssa::Lanes> = outs.into_iter().filter(|o| !dead.contains(o)).collect();
    {
        let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lists) = g.as_ref() {
            conflicted_after_window(&mut CONFLICTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner), lists, &alive, &dead);
        }
    }
    *WINDOW_OUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = alive;
    // ⭐ U1e-i (d): the making parts of the notes no list holds any more leave with them (bounded by the notes held)
    {
        let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let (Some(lists), Some(m)) = (g.as_ref(), MADE_PART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_mut()) {
            let held: std::collections::HashSet<[u32; 8]> = lists.iter().flat_map(|c| c.slots.iter().chain(c.pending.iter()).map(|x| leaf_key(&x.1))).collect();
            m.retain(|k, _| held.contains(k));
        }
    }
    loop {
        #[cfg(feature = "sim-double")]
        let turn = std::time::Instant::now();
        drain_prestart(); // a carrier this loop just started takes every note waiting for one
        if let Some(replayed) = restart_if_late_found(agent, base, &mut replay_scan) {
            absorbed += replayed;
            verified_page = None;
            continue;
        }
        let from = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().and_then(|l| l.first()).map_or(0, CanonCarrier::expects);
        // ⭐ SOLSTICE SC7: at an epoch's start every list takes a k > 1 epoch whole, built across shards (the combined close the
        // judge holds); one shard follows the one record stream below, as today
        let ep_len = usdmd_node::canon_carrier_core::EPOCH as u64;
        let at_start = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().is_some_and(|l| !l.is_empty() && l.iter().all(|c| c.buffer.is_empty()));
        if from > 0 && from % ep_len == 0 && at_start {
            let buckets: Vec<u64> = CANON
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map(|l| l.iter().flat_map(|c| c.slots.iter().chain(c.pending.iter()).map(|x| u64::from(p3_field::PrimeField32::as_canonical_u32(&x.2)))).collect())
                .unwrap_or_default();
            // ⭐⭐ U1e-i (d)(i) step 2: past one shard, the closed epochs come from the lists' KEEPERS (one note a list, each a
            // relabel and a merge onto its anchor), every list moving to one common end — never every shard's records
            if WIDTH.load(std::sync::atomic::Ordering::Relaxed) > 1 {
                if let Some(n) = keeper_step_all(agent, base, from, scanned_below, None) {
                    absorbed += n;
                    continue;
                }
            }
            match combined_epoch(agent, base, from / ep_len, scanned_below, &buckets)? {
                None => {
                    // a k > 1 epoch not closed or not scanned yet: nothing more to absorb now. ⭐ U1e-i (d): its open records are
                    // fetched by a spend that needs them, for its note's making shard alone (`open_records_of_shard`), never paged
                    // here for every shard
                    return Ok(absorbed);
                }
                Some(Some(rec)) => {
                    // the epoch's leaf and merge are proven OFF the lists' lock (`lists_snapshot` / `install_if_unmoved`)
                    let (before, mut work) = lists_snapshot().ok_or("no carrier")?;
                    for c in work.iter_mut() {
                        c.absorb_epoch_rec(&rec)?;
                    }
                    if install_if_unmoved(&before, work) {
                        absorbed += ep_len;
                    }
                    continue;
                }
                Some(None) => {} // one shard: the record stream below
            }
        }
        // SOLSTICE M6: read one record behind the cursor and verify its end before absorption.
        let resp = record_page(agent, base, serde_json::json!({ "from": from.saturating_sub(1), "count": 64 }))?;
        // The open prefix follows the selected spend anchor. It is never
        // saved. An epoch close still waits for settlement, including the
        // rewind test for the first proof. A missing field on an older
        // page falls back to the stricter settlement boundary.
        #[cfg(feature = "sim-double")]
        let read_ms = turn.elapsed().as_millis();
        let (ready, settled, close_settled) = record_bounds(&resp)?;
        // CARRIER-CLOSE-SETTLED. The original close rule still applies.
        // Only a verified open list may step further. MEASURED
        // why (bridge proof on 92d21c07): the carrier closed epoch 0 at record 511, an 8-record re-fold from 497 rewrote it, and it
        // restarted from record 0 on every re-fold ("0 slot(s) held, 70 pending"); the rig re-folded 1 to 22 records deep while
        // `settled` sat 2 steps under the newest.
        // ⛔⛔ A-F229 (lane eco, 2026-12-06): a PROVEN carrier closes at `settled` (its next spend must state the open epoch the node
        // admits; held back to `close_settled` it stated the closed epoch and every send was refused for 128 of each 512 records, MEASURED
        // on real nodes); a carrier with no proven claim keeps waiting for `close_settled` (CARRIER-CLOSE-SETTLED). One rule:
        // `canon_carrier_core::carrier_takes`.
        let proven = CANON
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|l| !l.is_empty() && l.iter().all(|c| c.carrier.is_some()));
        let recs: Vec<serde_json::Value> = resp["records"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .take(page_through_close(from))
            .take_while(|r| r["i"].as_u64().is_some_and(|i| follow_record(i, ready, settled, close_settled, proven)))
            .collect();
        let oldest = resp["oldest"].as_i64().unwrap_or(-1);
        let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.as_ref().is_none_or(Vec::is_empty) {
            // start right after a record that CLOSES a global EPOCH (`(i + 1) % EPOCH == 0`, B1), the oldest such the window
            // holds and the scan has read: its end is the start. ⭐ A-F114 — epochs are aligned to the chain, so every carrier's
            // ends fall on global multiples of EPOCH and a DeFi batch's slots can name ONE end (A-F26's class: covers and real
            // slots must not partition by end; audit 13:30)
            // ⛔ A-F114 (MEASURED 2026-11-22, the testnet gate on af833a45: `pay` and `change` FAIL, "the absence carrier is not
            // started"): a carrier starts only after a span closes, and a note made before the carrier's start can never be
            // proven absent — so on a fresh chain nothing could be sent, and a note made in the chain's first span (genesis
            // funds) never could. While the node still holds the chain's FIRST record (`oldest` 0) or no record yet, the
            // carrier starts at the chain's own start: index 0, the genesis end, which is span-aligned by construction.
            if oldest <= 0 {
                let genesis = parse_digest(resp["genesis"].as_str().unwrap_or(""))?;
                *g = Some(vec![CanonCarrier::starting_at(usdmd_node::canon_chain::to_lanes(&genesis), 0)]);
                drop(g);
                continue;
            }
            // B1: right after the first EPOCH close the window holds and the scan has read (`epoch_start`, asked by index)
            drop(g);
            let Some((end, next)) = epoch_start(agent, base, oldest as u64, Some(scanned_below))? else {
                return Ok(absorbed); // no epoch closes yet where the scan has read: nothing is absorbed before an aligned start
            };
            let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.as_ref().is_none_or(Vec::is_empty) {
                *g = Some(vec![CanonCarrier::starting_at(usdmd_node::canon_chain::to_lanes(&end), next)]);
            }
            drop(g);
            continue;
        }
        let lists = g.as_mut().ok_or("no carrier")?;
        // ⛔⛔ CARRIER-ONE-FOLLOWER: a page is judged only against the state that asked for it. `from` was read before the fetch; a
        // registration or a start that moved the lists meanwhile makes this page someone else's — it is dropped and the next loop
        // asks again from where the lists stand now. Never a reorg verdict on a state this pass did not fetch for.
        if lists[0].expects() != from {
            continue;
        }
        // A re-fold can displace the spend anchor. Drop the unverified
        // tail and its discovery hints before comparing the overlap again.
        // Earlier observations used the name settled for that anchor.
        // MEASURED why (bridge proof on b41f7064, 2026-11-29, operator wallet): the carrier held
        // records 512..=918 while node 0 re-folded 8, 7 and 12 records from ordinal 403 (record 915) at one fork point; `settled` fell
        // under 918, so the page asked from 917 came back EMPTY (the filter above keeps only records under `settled`), the end check
        // never ran, and for 15 minutes every custody bond carried an end the node no longer held (`AnchorNotHeld`, answered 503 with
        // no reason). The divergence was found only by a full rescan at the end ("CARRIER-DIVERGE: record 915 is the first whose end
        // differs"). SCALE: one retain over ≤ EPOCH buffered records, a constant. cons: a deep reorg costs the carrier the re-read of
        // the records it undid (≤ 512), as a reorg inside the open epoch already does.
        let limit = if proven { ready } else { settled };
        if limit < from && lists.iter().any(|c| c.buffer.iter().any(|r| r.index >= limit)) {
            for c in lists.iter_mut() {
                c.buffer.retain(|r| r.index < limit);
            }
            forget_passed_from(limit);
            drop(g);
            continue;
        }
        let next = lists[0].next_index;
        if oldest >= 0 && (next as i64) < oldest {
            // A-F120. Restore the lists as a unit, including the empty template.
            // The same keeper proof and scan checks apply as for a sharded close.
            drop(g);
            let Some(n) = keeper_step_all(agent, base, from, scanned_below, Some(oldest as u64)) else {
                return Err(format!("this carrier expects record {next} but the node's window starts at {oldest}: no common verified keeper close yet"));
            };
            absorbed += n;
            continue;
        }
        // ⛔ SOLSTICE M6 (lane speed5-b4, 2026-11-23) — A REORG OF THE CANONICAL CHAIN UNDER THIS CARRIER IS UNDONE, NEVER FOLLOWED.
        // MEASURED (2-node rig on cac69c45): the node's fold re-ordered records this wallet had already absorbed (26 from ordinal 9,
        // then five more), its ring rewound, and the carrier kept the old ends: every spend was refused "the spend's newest record is
        // not a record end this node's window holds" (142 times) and the note never spent. The node's end of the record just behind
        // this carrier must be the carrier's own (`open_end`, stepped from its proven end, never the node's word): a mismatch inside
        // the open epoch drops the buffer (re-read from the epoch's start); one at an epoch close undoes that epoch's proof
        // (`rewind_prev`, which covers every rewind the node can make: 128 records < one epoch).
        // AI RESISTANT: (b) code — a node serving a forged end only makes the carrier re-read; the epoch close is still checked against
        // the carrier's own stepping before anything is proven. SCALE: one record more per pass, a constant.
        // cons: a reorg costs the carrier a re-read of its open epoch (≤ 512 records) or one epoch's proof again (~8 s MEASURED u7).
        if from > 0 {
            if let Some(r) = recs.iter().find(|r| r["i"].as_u64() == Some(from - 1)) {
                let node_end = usdmd_node::canon_chain::to_lanes(&parse_digest(r["end"].as_str().unwrap_or(""))?);
                let local_end = match verified_page.take() {
                    Some((start, records, end)) if start == lists[0].end && records == lists[0].buffer => Some(end),
                    _ => lists[0].open_end(),
                };
                if local_end != Some(node_end) {
                    if lists[0].buffer.is_empty() {
                        // every list undoes together (never `all`, which stops at the first list that cannot)
                        let undone = lists.iter_mut().map(CanonCarrier::rewind_prev).fold(true, |a, b| a && b);
                        if !undone {
                            // ⛔ NOTHING HALTS (lane livewedge, 2026-11-26; main 3a00d90d): below every saved state the carrier STARTS
                            // AGAIN from the node's window (the one general start path) and keeps every note it held, never refusing
                            // every later send for good (testnet gate 20261126-030735: 7 wallets).
                            let kept = start_again(&mut g);
                            eprintln!(
                                "[canon] the chain reorganized below this carrier's proven epoch (record {}): the carrier starts again from the node's window, keeping {kept} note(s)",
                                from - 1
                            );
                            drop(g);
                            continue;
                        }
                        forget_passed_from(lists[0].next_index);
                        eprintln!("[canon] the chain reorganized across an epoch close: the carrier undid that epoch and re-follows from record {}", lists[0].next_index);
                    } else {
                        // Clear the invalidated epoch atomically. Its old buffer is
                        // diagnostic only. Never hold the lists across a network read.
                        let (start, end) = (lists[0].next_index, lists[0].end);
                        let old = std::mem::take(&mut lists[0].buffer);
                        for c in lists.iter_mut().skip(1) {
                            c.buffer.clear();
                        }
                        forget_passed_from(start);
                        drop(g);
                        name_divergence(agent, base, start, end, &old);
                        eprintln!("[canon] the chain reorganized inside the open epoch: the carrier re-reads it from record {start}");
                        continue;
                    }
                    drop(g);
                    continue;
                }
            }
        }
        // the records are absorbed (a span's close is proven here) OFF the lists' lock, into a copy installed only over the lists it
        // was taken from (`lists_snapshot` / `install_if_unmoved`)
        let before = postcard::to_allocvec(&*lists).map_err(|e| format!("the lists do not encode: {e}"))?;
        let mut work = lists.clone();
        drop(g);
        let mut unscanned = false;
        let mut took = 0u64;
        let mut page_end = None;
        let mut accepted = Vec::with_capacity(recs.len());
        for r in &recs {
            let i = r["i"].as_u64().ok_or("a record without an index")?;
            if i < work[0].expects() {
                continue;
            }
            if r["score"].as_u64().is_none_or(|sc| sc >= scanned_below) {
                unscanned = true; // the scan has not read this record's block yet: its notes may be unregistered
                break;
            }
            let rec = page_record(r, i)?;
            #[cfg(feature = "sim-double")]
            let absorb_start = std::time::Instant::now();
            #[cfg(feature = "sim-double")]
            let cpu_start = usdmd_node::budget_clock::thread_cpu_us();
            let want = usdmd_node::canon_chain::to_lanes(&parse_digest(r["end"].as_str().unwrap_or(""))?);
            CanonCarrier::absorb_checked(&mut work, i, &rec, want)?;
            #[cfg(feature = "sim-double")]
            if absorb_start.elapsed().as_millis() > 200 {
                // Only elapsed times from the simulated process. Wall time
                // includes host scheduling. The charge clock is thread local.
                let cpu_ms = usdmd_node::budget_clock::thread_cpu_us().saturating_sub(cpu_start) / 1000;
                eprintln!("[sim-record] slow absorption {} ms, thread CPU {cpu_ms} ms", absorb_start.elapsed().as_millis());
            }
            accepted.push((i, rec.leaves));
            page_end = Some(want);
            took += 1;
        }
        // Every list follows the same records. Check the same representative used by
        // the overlap check, at the last record actually absorbed before the scan cut.
        if let Some(want) = page_end {
            check_page_end(&work[0], want)?;
            if !unscanned {
                verified_page = Some((work[0].end, work[0].buffer.clone(), want));
            }
        }
        if !install_if_unmoved(&before, work) {
            #[cfg(feature = "sim-double")]
            eprintln!("[sim-record] page changed during follow");
            continue; // the lists changed during this absorb (a note registered): the next turn reads this page over the new lists
        }
        #[cfg(feature = "sim-double")]
        eprintln!("[sim-record] page read {read_ms} ms through install {} ms", turn.elapsed().as_millis());
        // FollowPass excludes another follow or reset. Only publish history
        // for a validated page whose matching carrier was actually installed.
        if !accepted.is_empty() {
            let mut ring = PASSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            for (i, leaves) in accepted {
                pass_record(&mut ring, i, &leaves);
            }
        }
        absorbed += took;
        let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(lists) = g.as_mut() else { return Ok(absorbed) };
        // ⭐ B4b — every list whose note is made and proven at an epoch close is ENROLLED with the node's keeper once, so it can
        // rejoin after any time away (A-F120). A refusal (a full keeper) is tried again on the next pass.
        for c in lists.iter_mut() {
            // ⛔⛔ A-F229: a close taken at `settled` can still be undone by a re-fold (`rewind_prev`), so a keeper is given an end only
            // once the close is under the node's rewind reach (`close_settled`): a keeper never holds an end the node later drops
            // (the CARRIER-SETTLED-REGRESS failure, AnchorNotHeld). The note spends from the early close meanwhile.
            if c.anchor.is_none()
                && c.next_index != 0 && c.next_index <= close_settled
                && c.next_index % usdmd_node::canon_carrier_core::EPOCH as u64 == 0
                && c.f_end.as_slice() == [true] && c.carrier.as_ref().is_some_and(|p| !p.is_empty())
                && c.slots.len() == 1 && c.slots[0] != empty_entry(0)
            {
                let _ = enrol_with_keeper(agent, base, c, unscanned);
            } else if let Some(a) = c.anchor.as_ref().filter(|a| !unscanned && !a.proven && c.slots.len() == 1) {
                // ⭐⭐ A-F120 K1: an anchor its keepers hold for a TERM (enrolled before K1) is enrolled again WITH the owner's proof,
                // which lifts the term: its keepers then hold it until it is spent
                if let Some(owner) = owner_of(&c.slots[0]) {
                    start_proven_enrolment(base, c.slots[0], EnrolAt { carrier: a.carrier.clone(), end: a.end, next_index: a.next_index, f_end: a.f_end.clone() }, owner);
                }
            }
        }
        if unscanned {
            return Ok(absorbed);
        }
        // a list whose notes have all left (and none waits) is dropped; the first is kept, so the lists keep their end
        let mut keep_first = true;
        lists.retain(|c| {
            let k = keep_first || !c.pending.is_empty() || (0..WALLET_SLOTS).any(|j| c.slots[j] != empty_entry(j as u64));
            keep_first = false;
            k
        });
        {
            // ⭐⭐ A-F120 K1: owners keep to the notes the lists still hold (a spent note's go with it; every
            // pass registers the held notes again, so a note waiting before its first carrier gets its owner back)
            let held: Vec<Entry> = lists.iter().flat_map(|c| c.slots.iter().chain(c.pending.iter()).copied()).collect();
            OWNER_OF.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|(e, _)| held.iter().any(|h| same(h, e)));

        }
        adopt_template_claims(lists); // CARRIER-FIRST-CLAIM: an unproven empty list beside a proven template takes its claim
        if page_end.is_none() {
            return Ok(absorbed);
        }
    }
}

/// ⛔ CARRIER-DIVERGE (lane speed5-b4, 2026-11-27, docs/SOLSTICE-RECEIVE-DEEP-AUDIT-20261127.md 'CARRIER-DIVERGE') — NAME THE
/// FIRST RECORD WHOSE END THE CARRIER AND THE NODE STEP DIFFERENTLY, once, when the open-epoch check fails.
/// MEASURED (m27 rig at 8caee4d1, wallet ds0_fresh, 2026-11-27 14:24-14:34): 335 follow passes read "next record 0"; every pass
/// absorbed records from the genesis start, the page-start check passed at records 63 and 126 and failed at 189 (other passes
/// at 126, 378, 582, 586), the buffer was dropped and re-read, and the self-claim's span never closed (600 s, double-spend red).
/// The node logged no rewind, so whether the node RE-STEPPED a record after serving it or the carrier STEPS some record shape
/// differently is NOT CONFIRMED by reading; the check reads one page end only, so it cannot say which record. This steps the
/// buffer record by record against the node's served ends now (≤ 8 pages of 64, once per failed check) and prints the answer.
/// AI RESISTANT: (b) code — a diagnosis only; it changes nothing the carrier proves or holds. SCALE: ≤ EPOCH record steps and
/// ≤ EPOCH/64 pages, once per failed check (a constant).
fn name_divergence(
    agent: &ureq::Agent, base: &str, start: u64, mut e: usdm_agg::absence_ssa::Lanes,
    buffer: &[std::sync::Arc<usdm_agg::span_chain::SpanRecord>],
) {
    let Some(last) = buffer.last().map(|r| r.index) else { return };
    let mut served: std::collections::BTreeMap<u64, usdm_agg::absence_ssa::Lanes> = std::collections::BTreeMap::new();
    let mut at = start;
    while at <= last {
        let Ok(v) = record_page(agent, base, serde_json::json!({ "from": at, "count": 64 })) else { return };
        let recs = v["records"].as_array().cloned().unwrap_or_default();
        if recs.is_empty() {
            break;
        }
        for r in &recs {
            if let (Some(i), Ok(d)) = (r["i"].as_u64(), parse_digest(r["end"].as_str().unwrap_or(""))) {
                served.insert(i, usdmd_node::canon_chain::to_lanes(&d));
            }
        }
        at += recs.len() as u64;
    }
    let mut span_tags: Vec<usdm_agg::absence_ssa::Lanes> = Vec::new();
    for r in buffer {
        let Some(next) = usdm_agg::span_chain::record_step(&e, r) else { return };
        e = next;
        span_tags.extend(r.tags.iter().copied());
        let closes = usdm_agg::span_chain::closes(r.index);
        if closes {
            let Some(root) = usdm_agg::span_chain::span_root(&span_tags) else { return };
            e = usdm_agg::span_chain::span_step_of(&e, &root, usdm_agg::span_chain::span_of(r.index));
            span_tags.clear();
        }
        if let Some(node) = served.get(&r.index).filter(|n| **n != e) {
            let _ = node;
            // DIGITAL-CASH-PRIVACY-REVIEWED: a chain-public record index and shape counts only — no tag, leaf, key or amount.
            eprintln!(
                "[canon] ⛔ CARRIER-DIVERGE: record {} is the first whose end differs from the node's (tags {}, leaves {}, closes a span: {}; buffer {}..={}): the carrier and the node step it differently, or the node re-stepped it",
                r.index,
                r.tags.len(),
                r.leaves.len(),
                closes,
                start,
                last
            );
            return;
        }
    }
    // DIGITAL-CASH-PRIVACY-REVIEWED: chain-public record indexes only.
    eprintln!(
        "[canon] ⛔ CARRIER-DIVERGE: every buffered record {}..={} matches the node's served end NOW (of {} served): the node's end changed between two reads — a re-step without a rewind",
        start,
        last,
        served.len()
    );
}

/// ⭐ B4b — enrol a list's note with the node's keeper (`/keeper/enrol`): its nullifier lanes and this carrier's end. The
/// keeper never learns the note's leaf (`keeper.rs`). `Ok(true)` when enrolled.
fn enrol_with_keeper(_agent: &ureq::Agent, base: &str, c: &mut CanonCarrier, unscanned: bool) -> Result<bool, String> {
    // ⭐ B4 (plan §15) — ANONYMOUS ENROLMENT: a RANDOM DELAY (a pass enrols with probability 1/ENROL_ODDS, so an enrolment does not
    // land at the close that proved the note) and ITS OWN CONNECTION (a fresh agent: nothing pools an enrolment with this wallet's
    // other requests or its other notes' enrolments). What the transport does with the connection (its circuit) is the
    // transport's: the node URL is the wallet's own node or an onion. cons: a note waits ~ENROL_ODDS follower passes to enrol.
    const ENROL_ODDS: u32 = 4;
    if rand::random::<u32>() % ENROL_ODDS != 0 {
        return Ok(false);
    }
    // ⭐⭐ A-F120 K1: a note whose OWNER this wallet holds enrols WITH the owner's proof of a real note, off the follower; its keepers
    // then hold it until it is spent (no term)
    if c.slots.len() == 1 {
        if let (Some(owner), Some(carrier)) = (owner_of(&c.slots[0]), c.carrier.clone()) {
            start_proven_enrolment(base, c.slots[0], EnrolAt { carrier, end: c.end, next_index: c.next_index, f_end: c.f_end.clone() }, owner);
            return Ok(false);
        }
    }
    // Only the owned proof above can enrol from a sealed snapshot while the
    // next epoch is in progress. A term enrolment still calls enrol_here on
    // the live carrier and needs a completely scanned, empty buffer.
    if unscanned || !c.buffer.is_empty() {
        return Ok(false);
    }
    // ⛔ MONEY EXPIRES (K1d, open): an entry the proof does not cover yet (a DeFi claim) enrols UNPROVEN, held for the TERM its work
    // stamp pays (`keeper::stamp_pays`)
    let term = usdmd_node::keeper::TERM_DEFAULT;
    let stamp = usdmd_node::keeper::solve_stamp_on(&c.slots[0].0, &c.end, c.next_index, term, &crate::node_network_id());
    // ⭐ B4 layer 7: the note's bucket rides beside nf (the keeper keys its tags in it; it names ≈ 16 tags an epoch)
    let bucket = p3_field::PrimeField32::as_canonical_u32(&c.slots[0].2);
    let body = serde_json::json!({ "nf": enrol_hex(&c.slots[0].0), "start": enrol_hex(&c.end), "next": c.next_index, "term": term, "stamp": stamp, "bucket": bucket });
    let (id, took) = post_enrolment(base, &c.slots[0].0, u64::from(bucket), &body);
    let Some(id) = id else { return Ok(false) };
    c.enrol_here(id)?;
    if let Some(a) = c.anchor.as_mut() {
        a.keepers = took;
    }
    Ok(true)
}

fn enrol_hex(l: &usdm_agg::absence_ssa::Lanes) -> String {
    hex::encode(usdmd_node::canon_chain::digest_bytes(&usdmd_node::canon_chain::of_lanes(l)))
}

/// One enrolment `body` to every keeper that HOLDS the note's tag shard (⭐⭐ U1e-i (d): each node's public scope, so its proof is
/// from its own ring), each over ITS OWN connection: the slot id and the keepers that took it.
fn post_enrolment(base: &str, nf: &usdm_agg::absence_ssa::Lanes, word: u64, body: &serde_json::Value) -> (Option<[u8; 32]>, Vec<String>) {
    post_enrolment_to(&keeper_set_holding(base, nf, word), body)
}

/// [`post_enrolment`] to a keeper set already chosen.
fn post_enrolment_to(urls: &[String], body: &serde_json::Value) -> (Option<[u8; 32]>, Vec<String>) {
    let mut took = Vec::new();
    let mut id: Option<[u8; 32]> = None;
    for url in urls.iter().cloned() {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();
        let Ok(r) = agent.post(&format!("{url}/keeper/enrol")).send_json(body.clone()) else { continue };
        let Ok(resp) = r.into_json::<serde_json::Value>() else { continue };
        if resp["status"].as_str() != Some("OK") {
            continue;
        }
        if let Some(i) = resp["id"].as_str().and_then(|h| hex::decode(h).ok()).and_then(|v| <[u8; 32]>::try_from(v).ok()) {
            id = Some(i);
            took.push(url);
        }
    }
    (id, took)
}

/// The carrier state an enrolment proves and anchors: its proof, its end, its next record and its bits there.
struct EnrolAt {
    carrier: Vec<u8>,
    end: usdm_agg::absence_ssa::Lanes,
    next_index: u64,
    f_end: Vec<bool>,
}

/// ⭐⭐ A-F120 K1 — ONE PROVEN ENROLMENT AT A TIME, OFF THE FOLLOWER: its prove is a spend wrapper's size (the wrapper's is 15.6 s at
/// its rate, `v8w_the_wrapper_is_measured_at_each_rate`; the enrolment's own is NOT MEASURED), and the follower that makes a received
/// note spendable never waits on it. Only a finished proof waits for the pass lock.
static ENROL_PROVING: std::sync::Mutex<Option<Entry>> = std::sync::Mutex::new(None);

/// A completion belongs to the exact loaded wallet, note, bucket and already reached record.
/// A replacement list, spent note or newer proven enrolment wins over a late callback.
fn attach_enrolment(
    lists: &mut [CanonCarrier], entry: Entry, a: usdmd_node::canon_carrier_core::Anchor,
) -> bool {
    if !a.proven || a.carrier.is_empty() || a.f_end.as_slice() != [true] {
        return false;
    }
    let Some(c) = lists.iter_mut().find(|c| c.slots.as_slice() == [entry]) else { return false };
    if c.next_index < a.next_index || (c.next_index == a.next_index && c.end != a.end)
        || c.anchor.as_ref().is_some_and(|prior| prior.proven || prior.next_index > a.next_index)
    {
        return false;
    }
    c.anchor = Some(a);
    true
}

/// Serialize against wallet switches and the normal follow/save pair. Completion can
/// arrive after the last page of a session. No further block or refresh is needed.
/// Publish only a durable update, retaining one anchor per held list across reopens.
fn finish_enrolment(
    path: Option<std::path::PathBuf>, entry: Entry, a: usdmd_node::canon_carrier_core::Anchor,
) -> Result<bool, String> {
    let _pass = begin_pass();
    let loaded = loaded_path();
    let mut state = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lists) = state.as_mut() else { return Ok(false) };
    finish_enrolment_in_pass(loaded.as_deref(), path.as_deref(), lists, entry, a)
}

fn finish_enrolment_in_pass(
    loaded: Option<&std::path::Path>, path: Option<&std::path::Path>, lists: &mut Vec<CanonCarrier>,
    entry: Entry, a: usdmd_node::canon_carrier_core::Anchor,
) -> Result<bool, String> {
    if loaded != path { return Ok(false); }
    let mut updated = lists.clone();
    if !attach_enrolment(&mut updated, entry, a) { return Ok(false); }
    if let Some(path) = path { write_carriers(path, &updated)?; }
    *lists = updated;
    Ok(true)
}

/// A proven enrolment that did not complete is tried again after this long (its prove is a wrapper's; a keeper set that keeps
/// refusing must not hold a core proving every follower pass). The expiry does the work: the next pass after it proves again.
const ENROL_RETRY_SECS: u64 = 600;
static ENROL_FAILED: std::sync::Mutex<Vec<(Entry, crate::sim_clock::Instant)>> = std::sync::Mutex::new(Vec::new());

fn start_proven_enrolment(base: &str, e: Entry, at: EnrolAt, owner: KeepOwner) {
    {
        let mut f = ENROL_FAILED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f.retain(|(_, t)| t.elapsed().as_secs() < ENROL_RETRY_SECS);
        if f.iter().any(|(x, _)| same(x, &e)) {
            return;
        }
    }
    {
        let mut g = ENROL_PROVING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_some() {
            return; // one at a time: the next pass offers this note again
        }
        *g = Some(e);
    }
    let base = base.to_string();
    let path = loaded_path();
    std::thread::spawn(move || {
        match proven_enrol_blocking(&base, &e, &at, &owner) {
            Ok((keeper, keepers)) => {
                let a = usdmd_node::canon_carrier_core::Anchor { carrier: at.carrier, end: at.end, next_index: at.next_index, f_end: at.f_end, keeper, keepers, proven: true };
                if finish_enrolment(path, e, a).is_err() {
                    eprintln!("[keeper] could not save the completed enrollment. The next eligible pass will retry.");
                }
            }
            Err(why) => {
                eprintln!("[keeper] a proven enrolment did not complete (again in {ENROL_RETRY_SECS} s): {why}"); // DIGITAL-CASH-PRIVACY-REVIEWED: a reason only
                ENROL_FAILED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((e, crate::sim_clock::Instant::now()));
            }
        }
        *ENROL_PROVING.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    });
}

fn proven_enrol_blocking(base: &str, e: &Entry, at: &EnrolAt, owner: &KeepOwner) -> Result<([u8; 32], Vec<String>), String> {
    if at.carrier.is_empty() || !at.f_end.first().copied().unwrap_or(false) {
        return Err("only a carrier that holds its note made is enrolled".into());
    }
    let proof = match owner {
        KeepOwner::Note(o) => usdm_agg::absence_u::prove_enrol(std::slice::from_ref(e), &at.carrier, o),
        KeepOwner::Claim(o) => usdm_agg::absence_u::prove_enrol_claim(std::slice::from_ref(e), &at.carrier, o),
    }
    .ok_or("the enrolment's proof of a real entry did not prove")?;
    let stamp = usdmd_node::keeper::solve_enrol_stamp_on(&e.0, &at.end, at.next_index, &crate::node_network_id());
    let bucket = p3_field::PrimeField32::as_canonical_u32(&e.2);
    // ⭐⭐ A-F120 K3: the note's keepers learn each other (their onion addresses, from each node's own public peer record), so they
    // can repair the set without this wallet
    let urls = keeper_set_holding(base, &e.0, u64::from(bucket));
    let onions = keeper_onions(&urls);
    let body = serde_json::json!({ "nf": enrol_hex(&e.0), "start": enrol_hex(&at.end), "next": at.next_index, "stamp": stamp, "bucket": bucket, "proof": hex::encode(&proof), "keepers": onions });
    match post_enrolment_to(&urls, &body) {
        (Some(id), took) if id != [0u8; 32] => Ok((id, took)),
        _ => Err("no keeper took the proven enrolment".into()),
    }
}

/// ⭐⭐ A-F120 K3 — each keeper URL's onion address, read from that node's own public peer record (`/peer_record`: public node
/// metadata, its `addr`); a node that does not answer is left out. Each ask on its own connection. SCALE: k asks, k a constant.
fn keeper_onions(urls: &[String]) -> Vec<String> {
    urls.iter()
        .filter_map(|u| {
            let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(15)).build();
            let v: serde_json::Value = agent.get(&format!("{u}/peer_record")).call().ok()?.into_json().ok()?;
            (v["status"].as_str() == Some("OK")).then(|| v["addr"].as_str().map(str::to_string)).flatten()
        })
        .collect()
}

/// ⭐ B4 (plan §2.2: "fixed-size committees, sharded by carrier … each carrier is held by k committees") — THE NOTE'S KEEPERS: the
/// KEEPERS_PER_NOTE nodes this wallet knows (its node and its mesh, `MONEROUSD_NODE_MESH`) ranked by rendezvous hash of the note's
/// keeper id and the node, so every note has its own set, the sets spread as the mesh grows, and a note is never held by one node.
/// cons: a wallet that knows fewer nodes holds its notes with fewer keepers (one when it knows only its own node).
const KEEPERS_PER_NOTE: usize = 3;

/// ⭐⭐ PERFECT-CHAIN B4 layer 7 (docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md) — THE PAYER COVERS ITS RECIPIENT'S
/// NOTE FROM BIRTH: after a payment is accepted, on its own thread and after a random delay (never inside the paying
/// transaction's timing), it finds where the note was made in the node's recent canonical records, and enrols a BUCKET WATCH
/// for it with the note's keepers — each on its own fresh connection, each paid by the payer's work (`solve_bucket_stamp`):
/// `(β, leaf, record, position)`, β = the note's bucket from the opening the payer sealed. The payer never holds the
/// recipient's `nk`, so it cannot compute the note's tag; the keepers keep the epochs' light forms for β and the recipient,
/// returning after any time, proves its own carrier from them ([`rejoin_from_watch`]). Best effort: a payment never waits on it.
/// `made_tag`: one of the paying transaction's own published tags (every tag of a payment is in one bucket, o4), so its PART —
/// the shard whose record makes the recipient's note (`Node::part_counts_of`: a payment rides its tags' shard) — is the payer's
/// own knowledge, never asked of anyone.
pub fn cover_recipient_note(base: String, cm: [u8; 32], seed: Digest4, made_tag: [u8; 32]) {
    std::thread::spawn(move || {
        if let Err(e) = cover_recipient_note_blocking(&base, &cm, &seed, &made_tag) {
            eprintln!("[keeper] the recipient's note was not covered: {e}"); // DIGITAL-CASH-PRIVACY-REVIEWED: a reason only
        }
    });
}

fn cover_recipient_note_blocking(base: &str, cm: &[u8; 32], seed: &Digest4, made_tag: &[u8; 32]) -> Result<(), String> {
    crate::sim_clock::nap(std::time::Duration::from_secs(10 + rand::random::<u64>() % 590));
    let leaf = usdmd_node::spend_frontier::note_leaf_of(cm);
    // ⭐ U1g': the keeper is handed the 13-bit BUCKET of the note's SEED (the top of its key word), never the word itself
    let beta = usdm_decider::whir_rec_block::seed_bucket(seed);
    // ⭐⭐ U1e-i (d): the paying part's shard — its records are where the note is made (shard 0's stream at one shard)
    let made_shard = usdmd_node::canon_chain::shard_of_tag(made_tag, WIDTH.load(std::sync::atomic::Ordering::Relaxed)) as u64;
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();
    let mut found: Option<(u64, u32)> = None;
    for _ in 0..60 {
        let head = record_page(&agent, base, serde_json::json!({ "from": 0, "count": 1 }))?;
        let next = head["next"].as_u64().unwrap_or(0);
        let mut query = serde_json::json!({ "from": next.saturating_sub(64), "count": 64 });
        if made_shard > 0 {
            query["shard"] = made_shard.into();
        }
        let resp = record_page(&agent, base, query)?;
        for r in resp["records"].as_array().cloned().unwrap_or_default() {
            let Some(i) = r["i"].as_u64() else { continue };
            let leaves = parse_list32(r["leaves"].as_str().unwrap_or("")).unwrap_or_default();
            if let Some(p) = leaves.iter().position(|b| usdmd_node::canon_chain::digest_of_bytes(b) == Some(leaf)) {
                found = Some((i, p as u32));
            }
        }
        if found.is_some() {
            break;
        }
        crate::sim_clock::nap(std::time::Duration::from_secs(30));
    }
    let (record, pos) = found.ok_or("the note was not seen in the node's recent records")?;
    let lanes = usdmd_node::canon_chain::to_lanes(&leaf);
    let term = usdmd_node::keeper::TERM_DEFAULT;
    let id = usdmd_node::keeper::bucket_id_on(beta, &lanes, record, pos, &crate::node_network_id());
    let stamp = usdmd_node::keeper::solve_bucket_stamp(&id, term);
    let leaf_hex = hex::encode(usdmd_node::canon_chain::digest_bytes(&leaf));
    let body = serde_json::json!({ "beta": beta, "leaf": leaf_hex, "record": record, "pos": pos, "term": term, "stamp": stamp, "shard": made_shard });
    let mut any = false;
    // ⭐⭐ U1e-i (d): only keepers that hold the watch's shards (the bucket's range and the creation shard), by their public scope
    for url in keeper_set_watch(base, &lanes, beta, made_shard) {
        let a = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();
        if let Ok(r) = a.post(&format!("{url}/keeper/bucket_enrol")).send_json(body.clone()) {
            any |= r.into_json::<serde_json::Value>().ok().is_some_and(|v| v["status"].as_str() == Some("OK"));
        }
    }
    any.then_some(()).ok_or_else(|| "no keeper took the watch".to_string())
}

/// ⭐⭐ B4 layer 7 — A RECEIVED NOTE'S LIST FROM ITS BUCKET WATCH: the note's keepers' light epochs (`/keeper/bucket_fetch`, by its
/// bucket and leaf) prove its carrier from its creation to the lists' epoch close `(end, next)` with the ordinary absence step,
/// the owner alone computing its tag. `Ok(Some)` a one-note list at the lists' end; `Ok(None)` the note was spent; `Err` no
/// keeper's watch reaches the end yet (the note waits, never dropped).
fn list_from_watch(base: &str, e: Entry, end: usdm_agg::absence_ssa::Lanes, next: u64) -> Result<Option<CanonCarrier>, String> {
    // ⛔ A-F137's class (read 2026-11-24): an entry carries the note's 24-bit KEY WORD while its payer's watch is keyed by the 13-bit
    // seed BUCKET (`seed_bucket`, the word's top bits: `key_word_of`), so the owner asks by the bucket — asked by the word, no watch
    // past bucket 0's words ever matched (`keeper::bucket_fetch` compares `w.beta == beta`)
    let beta = u64::from(p3_field::PrimeField32::as_canonical_u32(&e.2)) >> usdm_decider::whir_rec_block::KEY_REFINE_BITS;
    let leaf_hex = hex::encode(usdmd_node::canon_chain::digest_bytes(&usdmd_node::canon_chain::of_lanes(&e.1)));
    let ep = usdmd_node::canon_carrier_core::EPOCH as u64;
    // ⭐⭐ U1e-i (d): the watch's keepers hold its bucket's shards and its creation shard (the part the scan located the note in)
    let made_shard = MADE_PART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().and_then(|m| m.get(&leaf_key(&e.1)).copied()).unwrap_or(0);
    for url in keeper_set_watch(base, &e.1, beta, made_shard) {
        let a = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(60)).build();
        let Ok(r) = a.post(&format!("{url}/keeper/bucket_fetch")).send_json(serde_json::json!({ "beta": beta, "leaf": leaf_hex })) else { continue };
        let Ok(v) = r.into_json::<serde_json::Value>() else { continue };
        let Some(bytes) = v["watch"].as_str().and_then(|h| hex::decode(h).ok()) else { continue };
        let Ok((g_start, epochs)) = postcard::from_bytes::<(usdm_agg::absence_ssa::Lanes, Vec<usdm_agg::epoch_chain::EpochRec>)>(&bytes) else { continue };
        let Some(first) = epochs.first().map(|x| x.epoch) else { continue };
        let mut c = CanonCarrier::starting_at(g_start, first * ep);
        c.slots = vec![e];
        c.f_end = vec![false];
        let upto: Vec<_> = epochs.into_iter().filter(|x| (x.epoch + 1) * ep <= next).collect();
        let mut ok = true;
        for chunk in upto.chunks(usdm_agg::epoch_chain::LEAF_EPOCHS) {
            match c.absorb_epochs(chunk) {
                Ok(true) => return Ok(None),
                Ok(false) => {}
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && c.next_index == next && c.end == end {
            return Ok(Some(c));
        }
    }
    Err("no keeper's watch brings this note to the lists' end yet".into())
}

/// ⭐⭐ U1e-i (d) — THE NOTE'S KEEPERS AT ANY WIDTH: this wallet's known nodes in the note's rendezvous order (as [`keeper_set`]),
/// kept only where the node's public scope (`/keeper/scope`: its width and held shard runs, `keeper::scope`) holds the tag shard
/// of the note's key word `word` (`keeper::scope_holds`), the first `KEEPERS_PER_NOTE` of them. The scope ask carries nothing of
/// the note (each over its own connection), so a node that does not hold the shard learns nothing. SCALE: one small ask a node this
/// wallet knows (its own node and its mesh list), never a term in the chain's nodes.
fn keeper_set_holding(base: &str, nf: &usdm_agg::absence_ssa::Lanes, word: u64) -> Vec<String> {
    keeper_set_by_scope(base, nf, &|k, runs| usdmd_node::keeper::scope_holds(k, runs, word))
}

/// ⭐⭐ U1e-i (d) — a BUCKET WATCH's keepers: as [`keeper_set_holding`], kept where the node's scope holds every shard of the bucket's
/// range and the note's creation shard (`keeper::scope_holds_bucket`, `scope_holds_shard`).
fn keeper_set_watch(base: &str, leaf: &usdm_agg::absence_ssa::Lanes, beta: u64, made_shard: u64) -> Vec<String> {
    keeper_set_by_scope(base, leaf, &|k, runs| usdmd_node::keeper::scope_holds_bucket(k, runs, beta) && usdmd_node::keeper::scope_holds_shard(k, runs, made_shard))
}

/// ⭐⭐ A-F120 K4 — EVERY node this wallet knows (its node and its mesh) that holds the note's shard, in the same rendezvous order:
/// where a returning wallet looks for a note its keepers handed on. SCALE: the wallet's own configured list, one small ask a node.
fn keeper_set_by_scope_all(base: &str, nf: &usdm_agg::absence_ssa::Lanes, holds: &dyn Fn(u64, &[(u64, u64)]) -> bool) -> Vec<String> {
    keeper_set_by_scope_n(base, nf, holds, usize::MAX)
}

/// The keepers this wallet knows in the rendezvous order of `id_of`'s keeper id, kept where `holds(k, runs)` of the node's scope.
fn keeper_set_by_scope(base: &str, nf: &usdm_agg::absence_ssa::Lanes, holds: &dyn Fn(u64, &[(u64, u64)]) -> bool) -> Vec<String> {
    keeper_set_by_scope_n(base, nf, holds, KEEPERS_PER_NOTE)
}

/// The first `n` known nodes, in the note's rendezvous order, whose scope `holds`.
fn keeper_set_by_scope_n(base: &str, nf: &usdm_agg::absence_ssa::Lanes, holds: &dyn Fn(u64, &[(u64, u64)]) -> bool, n: usize) -> Vec<String> {
    let mut urls: Vec<String> = std::iter::once(base.to_string()).chain(crate::node_mesh_urls()).collect();
    urls.sort();
    urls.dedup();
    let id = usdmd_node::keeper::key_id(nf);
    urls.sort_by_key(|u| {
        let mut h = blake3::Hasher::new_derive_key("MUSD/keeper-shard/v1");
        h.update(&id);
        h.update(u.as_bytes());
        *h.finalize().as_bytes()
    });
    let mut out = Vec::new();
    for u in urls {
        if out.len() >= n {
            break;
        }
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(15)).build();
        let Ok(r) = agent.post(&format!("{u}/keeper/scope")).send_json(serde_json::json!({})) else { continue };
        let Ok(v) = r.into_json::<serde_json::Value>() else { continue };
        let k = v["k"].as_u64().unwrap_or(1);
        let runs: Vec<(u64, u64)> = v["runs"].as_array().map(|a| a.iter().filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_u64()?))).collect()).unwrap_or_default();
        if holds(k, &runs) {
            out.push(u);
        }
    }
    out
}

// One note per list. The empty template has no note to enrol. It can
// restart only at the same verified close as the wallet's recovered lists.
// A mixed or missing position leaves the caller's snapshot unpublished.
fn keeper_close<I: Iterator<Item = CanonCarrier>>(
    lists: &mut [CanonCarrier],
    from: u64,
    outside: bool,
    mut replies: impl FnMut(CanonCarrier) -> I,
    mut usable: impl FnMut(usdm_agg::absence_ssa::Lanes, u64) -> bool,
) -> Option<Option<(usdm_agg::absence_ssa::Lanes, u64)>> {
    let mut positions = Vec::new();
    for (index, c) in lists.iter().enumerate() {
        if c.expects() != from || c.slots.len() != 1 {
            return None;
        }
        let held = c.slots[0] != empty_entry(0);
        if usize::from(held) + c.pending.len() > 1 {
            return None;
        }
        if !held && c.pending.is_empty() {
            continue;
        }
        if c.anchor.is_none() {
            if outside && held {
                return None; // never replace an unproven held note with an empty start
            }
            continue; // a pending receipt still needs its payer's watch
        }
        if !held { return None; }
        positions.push(index);
    }
    let Some((&first, tail)) = positions.split_first() else { return Some(None) };
    // Query each keeper at most once per note. A later keeper can reach an earlier common
    // close. Keep only the verified alternatives encountered during this one recovery pass.
    let mut others: Vec<_> = tail.iter().map(|&i| (replies(lists[i].clone()), Vec::<CanonCarrier>::new())).collect();
    let advances = |c: &CanonCarrier| c.next_index > from && c.next_index % usdmd_node::canon_carrier_core::EPOCH as u64 == 0;
    'candidate: for candidate in replies(lists[first].clone()).filter(&advances) {
        let (end, next) = (candidate.end, candidate.next_index);
        if !usable(end, next) { continue; }
        let matches = |c: &CanonCarrier| c.next_index == next && c.end == end;
        for (stream, seen) in &mut others {
            if seen.iter().any(matches) { continue; }
            for trial in stream.by_ref().filter(&advances) {
                let same = matches(&trial);
                if !seen.iter().any(|c| c.next_index == trial.next_index && c.end == trial.end) {
                    seen.push(trial);
                }
                if same { break; }
            }
            if !seen.iter().any(matches) { continue 'candidate; }
        }
        // Do not publish a partial choice even in the caller's working copy.
        for (&index, (_, seen)) in tail.iter().zip(others) {
            lists[index] = seen.into_iter().find(matches)?;
        }
        lists[first] = candidate;
        return Some(Some((end, next)));
    }
    None
}

/// Validate the closing record on the node serving the wallet before selecting a keeper reply.
fn keeper_close_visible(
    agent: &ureq::Agent, base: &str, from: u64, scanned_below: u64, oldest: Option<u64>,
    end: usdm_agg::absence_ssa::Lanes, next: u64,
) -> Option<()> {
    if next <= from || oldest.is_some_and(|first| next <= first) {
        return None;
    }
    // ⛔ NEVER AHEAD OF THE SCAN (the record follow's own rule): every block up to the step's last record is scanned, so no note this
    // wallet owns there is still unregistered — the closing record's blue score is below the scan's cursor
    let close = record_page(agent, base, serde_json::json!({ "from": next - 1, "count": 1 })).ok()?;
    let scored = close["records"].as_array().and_then(|a| a.first()).is_some_and(|r| r["i"].as_u64() == Some(next - 1) && r["score"].as_u64().is_some_and(|sc| sc < scanned_below));
    if !scored {
        return None;
    }
    // ⛔ SOLSTICE M6 (S-REORG-FOLLOW): a list starts at this close only when the chain stands `REWIND_DEPTH` records past it, the
    // deepest the node's canonical ring rewinds (`epoch_start`'s own rule), so no reorg erases the end a started list holds
    if close["next"].as_u64().is_none_or(|n| n.saturating_sub(next - 1) <= REWIND_DEPTH) {
        return None;
    }
    if oldest.is_some() {
        let row = close["records"].as_array()?.first()?;
        let digest = parse_digest(row["end"].as_str()?).ok()?;
        let (_, _, stable) = record_bounds(&close).ok()?;
        if stable < next || usdmd_node::canon_chain::to_lanes(&digest) != end {
            return None;
        }
    }
    Some(())
}

/// ⭐⭐ U1e-i (d)(i) step 2 — STEP EVERY LIST BY ITS KEEPERS from the epoch start `from`: each list that holds a note must be
/// anchored and rejoin (`rejoin_from_keeper`, outside the carrier's lock) to the SAME end past `from`, and a list holding nothing is
/// restarted there; then all lists stand at one end, the invariant the record follow keeps. `None` (nothing moves) when a list with
/// a note has no anchor yet (its making epoch: the combined path or its bucket watch), a keeper has nothing newer, or the ends
/// differ. Returns the records stepped. SCALE: one keeper fetch, relabel and merge a note an epoch, whatever the width.
fn keeper_step_all(agent: &ureq::Agent, base: &str, from: u64, scanned_below: u64, oldest: Option<u64>) -> Option<u64> {
    let (snapshot, mut lists) = lists_snapshot()?;
    let holds = |c: &CanonCarrier| !c.pending.is_empty() || c.slots.iter().enumerate().any(|(j, s)| *s != empty_entry(j as u64));
    let floor = oldest.unwrap_or(from).max(from);
    let at = keeper_close(&mut lists, from, oldest.is_some(),
        |c| rejoin_from_keeper(base, c, floor),
        |end, next| keeper_close_visible(agent, base, from, scanned_below, oldest, end, next).is_some(),
    )?;
    let (end, next) = if let Some(close) = at {
        close
    } else if let Some(first) = oldest {
        // Only empty lists or pending receipts. Pending entries must still
        // be proven from their own watch before the lists can be installed.
        let (digest, cursor) = epoch_start(agent, base, first, Some(scanned_below)).ok()??;
        (usdmd_node::canon_chain::to_lanes(&digest), cursor)
    } else {
        if !lists.iter().any(holds) {
            return None;
        }
        let ep = usdmd_node::canon_carrier_core::EPOCH as u64;
        let v: serde_json::Value = agent.post(&format!("{base}/canon/combined")).send_json(serde_json::json!({ "epoch": from / ep, "summary": true })).ok()?.into_json().ok()?;
        let end = usdmd_node::canon_chain::to_lanes(&parse_digest(v["end"].as_str()?).ok()?);
        (end, from.checked_add(ep)?)
    };
    if at.is_none() {
        keeper_close_visible(agent, base, from, scanned_below, oldest, end, next)?;
    }
    // ⭐⭐ U1e-i (d): each unanchored list's note from its bucket watch to the common end (`list_from_watch`: the watch's light
    // epochs, the owner proving its own absence) — a spent one leaves; one whose watch is not there yet stops the step
    let before = lists.len();
    let mut out: Vec<CanonCarrier> = Vec::with_capacity(before);
    for c in lists {
        if !holds(&c) {
            out.push(CanonCarrier::starting_at(end, next));
        } else if c.anchor.is_some() {
            out.push(c);
        } else {
            let note = c.slots.iter().enumerate().find(|(j, s)| **s != empty_entry(*j as u64)).map(|(_, s)| *s).or_else(|| c.pending.first().copied())?;
            match list_from_watch(base, note, end, next) {
                Ok(Some(l)) => out.push(l),
                Ok(None) => {} // spent: nothing to hold
                Err(_) => return None,
            }
        }
    }
    if out.is_empty() {
        out.push(CanonCarrier::starting_at(end, next)); // the lists keep one, at the end
    }
    install_if_unmoved(&snapshot, out).then_some(next - from)
}

/// Yield verified alternatives lazily. A keeper behind the window costs no proof merge.
/// The address set is bounded by the enrolled committee and configured mesh.
fn rejoin_from_keeper(base: &str, c: CanonCarrier, floor: u64) -> impl Iterator<Item = CanonCarrier> {
    let anchor = c.anchor.clone();
    let mut keepers = anchor.as_ref().map(|a| a.keepers.clone()).unwrap_or_default();
    if keepers.is_empty() { keepers.push(base.to_string()); }
    // ⭐⭐ A-F120 K4 — THE NOTE MAY HAVE MOVED: once a note's keepers repair their set (K3, `keeper::repair_asks`), an adopter the
    // wallet never enrolled with holds it. After the anchor's keepers, every node this wallet knows that holds the note's tag shard
    // is asked too (its own node and its mesh: a bounded list it configured, never a scan); a node that does not hold the note
    // answers "NO" (`/keeper/fetch` by id), a lying one fails the merge.
    if let Some(e) = c.slots.first() {
        let word = u64::from(p3_field::PrimeField32::as_canonical_u32(&e.2));
        for u in keeper_set_by_scope_all(base, &e.0, &|k, runs| usdmd_node::keeper::scope_holds(k, runs, word)) {
            if !keepers.contains(&u) {
                keepers.push(u);
            }
        }
    }
    keepers.into_iter().filter_map(move |url| {
        let a = anchor.as_ref()?;
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(60)).build();
        let response = agent.post(&format!("{url}/keeper/fetch")).send_json(serde_json::json!({ "id": hex::encode(a.keeper) })).ok()?;
        let resp = response.into_json::<serde_json::Value>().ok()?;
        let next = resp["next"].as_u64()?;
        if resp["status"] != "OK" || next <= floor || next % usdmd_node::canon_carrier_core::EPOCH as u64 != 0 {
            return None;
        }
        let end = parse_digest(resp["end"].as_str()?).ok()?;
        let wire = hex::decode(resp["proof"].as_str()?).ok()?;
        let proof = usdmd_node::keeper::unwire_proof(&wire)?;
        let mut trial = c.clone();
        trial.rejoin(proof, usdmd_node::canon_chain::to_lanes(&end), next).ok()?;
        Some(trial)
    })
}

fn parse_list32(h: &str) -> Result<Vec<[u8; 32]>, String> {
    let b = hex::decode(h).map_err(|e| format!("not hex: {e}"))?;
    if b.len() % 32 != 0 {
        return Err("a list that is not whole 32-byte items".into());
    }
    Ok(b.chunks(32).map(|c| c.try_into().expect("32 bytes")).collect())
}

/// ⛔ SOLSTICE M6 — the deepest the node's canonical ring rewinds (`Node::REWIND_RETAIN`, 2 × the spine ring): an epoch close
/// this many records under the node's next record is past every reorg the node makes.
const REWIND_DEPTH: u64 = 2 * usdmd_node::params::SPINE_RING_LEN as u64;

/// ⭐ B1 (plan §20) — WHERE A CARRIER STARTS when the node no longer holds the chain's first record: right after the FIRST
/// record at or above `oldest` that closes an EPOCH (`(i + 1) mod EPOCH = 0`), asked for by its own index (the node's first
/// page of 64 records need not hold one: an epoch is 512 records). Its end is the start. With `scanned_below`, only a record
/// the wallet's scan has read (its block below that blue score), so no note is absorbed before it is registered. `None`
/// while no such record is held yet; the next pass asks again.
fn epoch_start(agent: &ureq::Agent, base: &str, oldest: u64, scanned_below: Option<u64>) -> Result<Option<(Digest4, u64)>, String> {
    let epoch = usdmd_node::canon_carrier_core::EPOCH as u64;
    let e = (oldest + 1).div_ceil(epoch) * epoch - 1;
    let resp = record_page(agent, base, serde_json::json!({ "from": e, "count": 1 }))?;
    let Some(r) = resp["records"].as_array().and_then(|a| a.first()).cloned() else { return Ok(None) };
    if r["i"].as_u64() != Some(e) || scanned_below.is_some_and(|sb| r["score"].as_u64().is_none_or(|sc| sc >= sb)) {
        return Ok(None);
    }
    // ⛔ SOLSTICE M6: a carrier starts only at a close the chain stands `REWIND_DEPTH` records past — the deepest the node's
    // canonical ring ever rewinds — so no reorg can erase the end it starts from (a started carrier holds no snapshot before it)
    if resp["next"].as_u64().is_none_or(|n| n <= e + REWIND_DEPTH) {
        return Ok(None);
    }
    Ok(Some((parse_digest(r["end"].as_str().unwrap_or(""))?, e + 1)))
}

/// ⭐ CERT-SETTLE-CARRY T4 — THE NODE'S WINDOW (`/canon/window`): a recent block X0, its unfolded window's rows, and every window
/// block's published outputs (one constant broadcast: the wallet never names the block that paid it). ⛔ A-F228 (2026-12-06): no spend
/// states this anchor any more (each names the empty window); the wallet reads the window only for which notes are DEAD or conflicted.
type WindowBlocks = Vec<([u8; 32], Vec<usdm_agg::absence_ssa::Lanes>)>;

/// The node's window with its DEAD outputs beside it (⭐⭐ A-F223: each block's `dead`, the fold's verdict; a node that serves
/// none, such as the bridge release, answers an empty list and the wallet behaves as before). The blocks keep every output: the
/// spend's window statement hashes them all (`applied = false`), so only `standing` and the conflicted set read `dead`.
fn window_fetch(base: &str) -> Option<(usdmd_node::canon_carrier_core::WindowAnchor, WindowBlocks, Vec<usdm_agg::absence_ssa::Lanes>)> {
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();
    let v: serde_json::Value = agent.post(&format!("{base}/canon/window")).send_json(serde_json::json!({})).ok()?.into_json().ok()?;
    let id32 = |h: &str| -> Option<[u8; 32]> { hex::decode(h).ok()?.try_into().ok() };
    let x0 = id32(v["x0"].as_str()?)?;
    let mut rows = Vec::new();
    for r in v["rows"].as_array()? {
        let root = usdmd_node::canon_chain::to_lanes(&parse_digest(r["root"].as_str()?).ok()?);
        rows.push((id32(r["id"].as_str()?)?, root));
    }
    let lanes_of = |hexs: &str| -> Option<Vec<usdm_agg::absence_ssa::Lanes>> {
        let raw = hex::decode(hexs).ok()?;
        Some(raw.chunks_exact(32).filter_map(|c| usdmd_node::canon_chain::digest_of_bytes(&c.try_into().ok()?)).map(|d| usdmd_node::canon_chain::to_lanes(&d)).collect())
    };
    let mut blocks = Vec::new();
    let mut dead = Vec::new();
    for b in v["blocks"].as_array()? {
        let outs = lanes_of(b["outs"].as_str()?)?;
        if let Some(d) = b["dead"].as_str() {
            // a dead output is one of its own block's outputs, or the node's answer is not the fold's rule: none of it is read
            let d = lanes_of(d)?;
            if d.iter().all(|x| outs.contains(x)) {
                dead.extend(d);
            }
        }
        blocks.push((id32(b["id"].as_str()?)?, outs));
    }
    Some((usdmd_node::canon_carrier_core::WindowAnchor { x0, rows }, blocks, dead))
}

/// ⭐⭐ A-F223 — one window read's verdicts onto the conflicted set (pure, over explicit state): a REGISTERED note of `lists` (a slot
/// or pending) whose leaf is in `dead` joins `set`; a filed note whose leaf is in `alive` leaves it (a reorg revived its payment).
/// A leaf the window does not hold keeps its verdict (its block left the window: only a record that makes it changes it, and
/// [`conflicted_in`] reads that). SCALE: the window's outputs × this wallet's notes, a constant per pass.
fn conflicted_after_window(set: &mut Vec<Entry>, lists: &[CanonCarrier], alive: &[usdm_agg::absence_ssa::Lanes], dead: &[usdm_agg::absence_ssa::Lanes]) {
    set.retain(|e| !alive.contains(&e.1));
    for c in lists {
        for e in c.slots.iter().chain(c.pending.iter()) {
            if dead.contains(&e.1) && !set.iter().any(|x| same(x, e)) {
                set.push(*e);
            }
        }
    }
}

/// ⭐⭐ A-F223 — THE VERDICT: the note `e` is CONFLICTED (its payment lost; never money) when it is filed in `set` and no list holds it
/// MADE ([`made_in`]). Bitcoin Core's rule: the status is read from the chain each time, never kept as a fact.
fn conflicted_in(set: &[Entry], lists: &[CanonCarrier], e: &Entry) -> bool {
    set.iter().any(|x| same(x, e)) && !made_in(lists, e)
}

/// Is the note whose output leaf is `leaf` conflicted in this process's carrier ([`conflicted_in`])? The balance's one question.
#[must_use]
pub fn conflicted_by_leaf(leaf: Digest4) -> bool {
    let l = usdmd_node::canon_chain::to_lanes(&leaf);
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lists) = g.as_ref() else { return false };
    let set = CONFLICTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    set.iter().filter(|x| x.1 == l).any(|e| conflicted_in(&set, lists, e))
}

/// The same verdict keyed by the note's nullifier (its tag lanes, `Entry.0`): the send selector's question.
#[must_use]
pub fn conflicted_by_nf(nf: &[u8; 32]) -> bool {
    let t = usdmd_node::canon_chain::tag_lanes(nf);
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lists) = g.as_ref() else { return false };
    let set = CONFLICTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    set.iter().filter(|x| x.0 == t).any(|e| conflicted_in(&set, lists, e))
}

fn parse_digest(h: &str) -> Result<Digest4, String> {
    let b: [u8; 32] = hex::decode(h).map_err(|e| format!("not hex: {e}"))?.try_into().map_err(|_| "not 32 bytes")?;
    usdmd_node::canon_chain::digest_of_bytes(&b).ok_or_else(|| "a non-canonical chain value".to_string())
}

/// ⭐ THE SEND'S ABSENCE WITNESS (under `canon_chain::CANON_LIVE`): the spend wrapper of the note `leaf` (nullifier `nf`),
/// from the list that holds it, bound to the spend's own DB-363 blind `lc_blind` (the one its member leg and validity
/// carrier commit with), carried in the one `NfAbsenceWitness`'s proof bytes as `postcard(Vec<CanonAbsence>)`, hex for
/// `nullifier_absence_hex`.
/// ⭐⭐ SAT-PRIV step 5: a payment carries TWO wrappers — leg A's (this note's) and leg B's: here the DUMMY of a USDm payment (leg A pays
/// F), proven over the same list beside it ([`dummy_beside`]); `kw` is the payment's key word (the spent note's seed's).
pub fn absence_hex(nf: Digest4, leaf: Digest4, lc_blind: Digest4, epoch: u64, kw: u64) -> Result<String, String> {
    let a = wrapper_at(nf, leaf, lc_blind, epoch)?;
    let b = dummy_beside(&a, lc_blind, kw)?;
    let witness = usdmd_node::nf_sparse::NfAbsenceWitness { proof: postcard::to_allocvec(&vec![a, b]).map_err(|e| e.to_string())?, ..Default::default() };
    postcard::to_allocvec(&vec![witness]).map(hex::encode).map_err(|e| e.to_string())
}

/// ⭐⭐ SAT-PRIV step 5 — A USDm PAYMENT's DUMMY leg B wrapper, beside leg A's wrapper `a`: the dummy's parts from the send's own
/// `lc_blind` and key word `kw` (`whir_rec_block::dummy_leg_parts`, the one spelling the spend gate's row reads), proven over the list
/// whose end `a` states (`CanonCarrier::spend_dummy`) and stating `a`'s end, window root, epoch and anchor, so the node reads the two as
/// one payment's legs (`canon_chain::canon_payment_legs`). Its cross-bind `lc` is the dummy's `lc_b'`.
pub fn dummy_beside(a: &usdmd_node::nf_sparse::CanonAbsence, lc_blind: Digest4, kw: u64) -> Result<usdmd_node::nf_sparse::CanonAbsence, String> {
    let (nf_b, blind_b, lc_b) = usdm_decider::whir_rec_block::dummy_leg_parts(&lc_blind, kw);
    let tl = usdmd_node::canon_chain::to_lanes;
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let lists = g.as_ref().ok_or("the absence carrier is not started (follow the node's records first)")?;
    let c = lists
        .iter()
        .find(|c| c.carrier.is_some() && usdmd_node::canon_chain::of_lanes(&c.end) == a.end)
        .ok_or("no list ends where leg A's wrapper ends: the payment is proven again")?;
    let beta = <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::from_u64(kw);
    let proof = c.spend_dummy(tl(&nf_b), beta, tl(&blind_b), tl(&a.r))?;
    Ok(usdmd_node::nf_sparse::CanonAbsence { proof, end: a.end, now: a.now, r: a.r, epoch: a.epoch, window_of: a.window_of, lc: lc_b })
}

/// ⭐⭐ SAT-PRIV step 5 — A PAYMENT IN ANOTHER ASSET's leg B: its FEE STAMP's own wrapper (the stamp is a real note of this wallet's,
/// spent once like any), under the stamp's cross-bind blind `stamp_blind` (lane 0 = 0: no dummy), at leg A's wrapper `a`'s epoch;
/// refused when it names another end or window root than `a` (the node reads the two as one payment's legs only when they agree).
pub fn stamp_beside(a: &usdmd_node::nf_sparse::CanonAbsence, stamp_nf: Digest4, stamp_leaf: Digest4, stamp_blind: Digest4) -> Result<usdmd_node::nf_sparse::CanonAbsence, String> {
    let b = wrapper_at(stamp_nf, stamp_leaf, stamp_blind, a.epoch)?;
    if (b.end, b.r, b.window_of) != (a.end, a.r, a.window_of) {
        return Err("the fee stamp's wrapper names another chain end than the payment's: it is proven again".into());
    }
    Ok(b)
}

/// ⭐⭐ SAT-PRIV step 5 — the absence witness of a payment in another asset: leg A's wrapper and its stamp's ([`stamp_beside`]).
pub fn absence_hex_stamped(
    nf: Digest4,
    leaf: Digest4,
    lc_blind: Digest4,
    epoch: u64,
    stamp_nf: Digest4,
    stamp_leaf: Digest4,
    stamp_blind: Digest4,
) -> Result<String, String> {
    let [a, b] = match payment_legs_at([(nf, leaf, lc_blind), (stamp_nf, stamp_leaf, stamp_blind)], epoch)? {
        Some(legs) => legs,
        // a leg made on another shard's open records (SC7): each leg from its own path, agreeing or refused by `stamp_beside`
        None => {
            let a = wrapper_at(nf, leaf, lc_blind, epoch)?;
            let b = stamp_beside(&a, stamp_nf, stamp_leaf, stamp_blind)?;
            [a, b]
        }
    };
    let witness = usdmd_node::nf_sparse::NfAbsenceWitness { proof: postcard::to_allocvec(&vec![a, b]).map_err(|e| e.to_string())?, ..Default::default() };
    postcard::to_allocvec(&vec![witness]).map(hex::encode).map_err(|e| e.to_string())
}

/// ⭐⭐ ONE-POINT LEGS (lane eco, 2026-12-08) — A PAYMENT'S TWO NOTE LEGS `(nullifier, leaf, cross-bind blind)` PROVEN AT ONE POINT,
/// the statement the node reads them by (`canon_chain::canon_payment_legs`: one end, window root, epoch and anchor). Both lists are
/// copied under ONE hold of the carrier's lock, so no record absorbed between two proves moves one leg's point; the point is the
/// shortest open window holding every leg made in the open epoch (`CanonCarrier::open_upto` + `spend_note_open`), or, when every leg
/// is held, the empty window at the carriers' end (B7, `spend_note`). MEASURED why (lap 19f, ui-live-send-asset on 069c70a8b): the two
/// legs were proven one after the other from each note's own statement — the token note held (the empty window), the fee stamp minted
/// moments before (an open record end) — and the send refused "the fee stamp's wrapper names another chain end than the payment's";
/// no asset payment had ever passed on real nodes. `Ok(None)`: a leg is made on another shard's open records (SC7), which this
/// wallet's lists do not hold — the caller proves each leg by its own path. SCALE: two list copies (each a constant) and two proves, one
/// payment. AI RESISTANT (a): the node verifies each wrapper at its own window; agreeing here only lets an honest payment be read.
pub fn payment_legs_at(legs: [(Digest4, Digest4, Digest4); 2], epoch: u64) -> Result<Option<[usdmd_node::nf_sparse::CanonAbsence; 2]>, String> {
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let lists = g.as_ref().ok_or("the absence carrier is not started (follow the node's records first)")?;
    let picked = pick_legs(lists, &legs)?;
    drop(g); // ⛔ PROVE-OUTSIDE-CANON (LF-6-PACE): both proves run on the copies, never under the carrier's lock
    match picked {
        Some(p) => prove_legs(p, legs, epoch).map(Some),
        None => Ok(None),
    }
}

/// ONE-POINT LEGS — each leg's list (a copy), registered entry, and the open-buffer position of the record that made it (`None`:
/// held), read from `lists` in one pass (the caller holds the carrier's lock). `Ok(None)`: a leg is in no list this wallet holds as
/// held or open-made (made on another shard's open records, SC7).
fn pick_legs(lists: &[CanonCarrier], legs: &[(Digest4, Digest4, Digest4); 2]) -> Result<Option<Vec<(CanonCarrier, Entry, Option<usize>)>>, String> {
    let mut picked = Vec::with_capacity(2);
    for &(nf, leaf, _) in legs {
        let e = entry_of(leaf, nf, 0);
        let held = lists.iter().find(|c| (0..c.slots.len()).any(|j| same(&c.slots[j], &e) && c.f_end[j]));
        let open = lists.iter().find(|c| c.carrier.is_some() && c.made_at(&e.1).is_some());
        let (c, at) = match (held, open) {
            (Some(c), _) => (c, None),
            (None, Some(c)) => (c, c.made_at(&e.1)),
            (None, None) => return Ok(None),
        };
        let note = registered_entry(lists, &e).ok_or("this note's registered entry is not in any list")?;
        picked.push((c.clone(), note, at));
    }
    Ok(Some(picked))
}

/// ONE-POINT LEGS — prove the picked legs ([`pick_legs`]) at ONE point and refuse any pair that does not state it.
fn prove_legs(picked: Vec<(CanonCarrier, Entry, Option<usize>)>, legs: [(Digest4, Digest4, Digest4); 2], epoch: u64) -> Result<[usdmd_node::nf_sparse::CanonAbsence; 2], String> {
    let anchor = usdmd_node::canon_carrier_core::WindowAnchor::default();
    let (ol, tl) = (usdmd_node::canon_chain::of_lanes, usdmd_node::canon_chain::to_lanes);
    let upto = picked.iter().filter_map(|p| p.2).max().map(|p| p + 1);
    let mut out = Vec::with_capacity(2);
    for ((c, note, _), (nf, leaf, blind)) in picked.into_iter().zip(legs) {
        let bl = tl(&blind);
        let lc = ol(&usdm_agg::absence_ssa::leaf_commit(&tl(&leaf), &tl(&nf), &bl));
        let (w, end, now, r, ep) = match upto {
            Some(n) if c.buffer.len() >= n => c.open_upto(n).spend_note_open(note, bl, &anchor)?,
            Some(_) => return Err("a leg's list has not followed the record the other leg is made in: the payment is proven again".into()),
            None => c.spend_note(note, bl, &anchor)?,
        };
        if ep != epoch {
            return Err(format!("the chain moved to epoch {ep} while the spend was proven at {epoch}: it is proven again"));
        }
        out.push(usdmd_node::nf_sparse::CanonAbsence { proof: w, end: ol(&end), now: ol(&now), r: ol(&r), epoch: ep, window_of: anchor.x0, lc });
    }
    let [a, b]: [usdmd_node::nf_sparse::CanonAbsence; 2] = out.try_into().map_err(|_| "a payment has two legs".to_string())?;
    if (a.end, a.now, a.r, a.window_of) != (b.end, b.now, b.r, b.window_of) {
        return Err("the payment's two legs were proven at different chain points: it is proven again".into());
    }
    Ok([a, b])
}

/// ⭐ AN OBJECT'S ABSENCE WRAPPERS (under `canon_chain::CANON_LIVE`): one per note leg the object spends, in the order the
/// node reads its legs (`chain_object::object_tag_roles`), as `postcard(Vec<CanonAbsence>)` hex for an object route's
/// `canon_absence_hex` (the node carries it as the object's one `NfAbsenceWitness`'s proof bytes). Built from the running
/// carrier right before the post, so each ends at a chain value the node's window holds.
pub fn object_wrappers_hex(legs: &[(Digest4, Digest4, Digest4)], epoch: u64) -> Result<String, String> {
    let ca = legs.iter().map(|(nf, leaf, b)| wrapper_at(*nf, *leaf, *b, epoch)).collect::<Result<Vec<_>, String>>()?;
    postcard::to_allocvec(&ca).map(hex::encode).map_err(|e| e.to_string())
}

/// Where a note stands in the carrier: in a slot (spendable now), pending (its making record's span has not closed yet: it
/// joins a slot when that span is absorbed, at most `SPAN` records on), or in no list at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Slot,
    Pending,
    Absent,
}

#[must_use]
pub fn standing(nf: Digest4, leaf: Digest4) -> Standing {
    let e = entry_of(leaf, nf, 0); // a lookup: by (nf, leaf)
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if PRESTART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().any(|x| same(x, &e)) {
        return Standing::Pending; // registered, waiting for a carrier to start
    }
    let Some(lists) = g.as_ref() else { return Standing::Absent };
    standing_in(lists, &e)
}

/// ⛔⛔ UX-2 SHOWN-AS-IT-STANDS (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md): does the note whose output leaf is `leaf`
/// stand ([`standing`] = Slot) in this process's carrier — the one fact a send's door wait (`canon_ready_for`) reads? The balance
/// report reads it so a note it calls spendable is exactly a note a send can spend now. A lookup by leaf (a leaf is one note's).
#[must_use]
pub fn stands_by_leaf(leaf: Digest4) -> bool {
    let l = usdmd_node::canon_chain::to_lanes(&leaf);
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lists) = g.as_ref() else { return false };
    let Some(e) = lists.iter().flat_map(|c| c.slots.iter().chain(c.pending.iter())).find(|x| x.1 == l).copied() else { return false };
    standing_in(lists, &e) == Standing::Slot
}

/// Is the note `e` MADE in `lists`: a list holds it in a slot made (its F bit), or its making record is in the open epoch of a list
/// with a proven claim (⭐ B1b, the made tail, `CanonCarrier::spend_note` — a just-received note no longer waits for its epoch to
/// close). The one "a record made it" test: [`standing_in`]'s first half and [`conflicted_in`]'s override (⭐⭐ A-F223).
fn made_in(lists: &[CanonCarrier], e: &Entry) -> bool {
    if lists.iter().any(|c| (0..c.slots.len()).any(|j| same(&c.slots[j], e) && c.f_end[j])) {
        return true;
    }
    // absorb_checked shares each immutable record across lists. Once a
    // proven list has been searched, only a different allocation can add
    // a match at that position. A replacement, extra record or restored
    // copy gets its own search. No state survives this read.
    let mut proven = lists.iter().filter(|c| c.carrier.is_some());
    let Some(first) = proven.next() else { return false };
    first.buffer.iter().any(|r| r.leaves.contains(&e.1)) || proven.any(|c| {
        c.buffer.iter().enumerate().any(|(i, r)| {
            !first.buffer.get(i).is_some_and(|old| std::sync::Arc::ptr_eq(old, r)) && r.leaves.contains(&e.1)
        })
    })
}

/// [`standing`]'s verdict for the entry `e` (matched by `same`) over the running lists: one rule for every reader.
fn standing_in(lists: &[CanonCarrier], e: &Entry) -> Standing {
    // ⛔⛔ A-F228 (lane eco, 2026-12-06; net/findings.tsv): a note stands only once a record MADE it (a held slot, or a proven list's
    // open buffer). T4 stood an output of the node's unfolded window too, spent through the window half; that spend named X0's
    // window, stated optimistic and judged applied at the fold, so one lost item in the window made it lose (and every spend naming
    // that window), the cascade measured on real nodes from the first epoch close. Every spend now names the empty window
    // (`wrapper_of`), so a note of an unfolded block waits for its record, as a payment is complete only when final (user 12-02).
    if made_in(lists, e) {
        Standing::Slot
    } else if lists.iter().any(|c| c.pending.iter().any(|x| same(x, e)) || c.slots.iter().any(|x| same(x, e))) {
        Standing::Pending
    } else {
        Standing::Absent
    }
}

/// The carrier's shape as counts: `(lists, slots held, notes pending, the next record index)`. A diagnostic only: no leaf,
/// nullifier or amount.
#[must_use]
pub fn census() -> (usize, usize, usize, u64) {
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lists) = g.as_ref() else { return (0, 0, 0, 0) };
    let held = lists.iter().map(|c| (0..WALLET_SLOTS).filter(|&j| c.slots[j] != empty_entry(j as u64)).count()).sum();
    let pending = lists.iter().map(|c| c.pending.len()).sum();
    (lists.len(), held, pending, lists.first().map_or(0, |c| c.next_index))
}

/// ⛔ UX-SEND-WAIT diagnosis (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md): WHICH fast-path condition a pending note lacks.
/// `(lists with a proven claim, pending notes, of them in the node's window outputs, of them in a proven list's open buffer)`.
/// MEASURED why (Solstice run 11): a send's evidence fetch waited 69.6 s and 90.1 s in `canon_ready_for` with "0 slot(s) held, 1
/// pending" at every pass, while `standing`'s T4 (window) and B1b (open epoch) paths were meant to make such a note spendable at once;
/// which of their three conditions held was never printed. A diagnostic only: counts, no leaf, nullifier or amount.
#[must_use]
pub fn census_fast_path() -> (usize, usize, usize, usize) {
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lists) = g.as_ref() else { return (0, 0, 0, 0) };
    let outs = WINDOW_OUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let proven = lists.iter().filter(|c| c.carrier.is_some()).count();
    let pending: Vec<&Entry> = lists.iter().flat_map(|c| c.pending.iter()).collect();
    let in_window = pending.iter().filter(|e| outs.contains(&e.1)).count();
    let in_open = pending.iter().filter(|e| lists.iter().any(|c| c.carrier.is_some() && c.buffer.iter().any(|r| r.leaves.contains(&e.1)))).count();
    (proven, pending.len(), in_window, in_open)
}

/// ⭐ PERFECT-CHAIN B4 — THE EPOCH A SPEND OF THE NOTE `leaf` (private nullifier `nf`) STATES: the open epoch of the list
/// that would serve its wrapper ([`wrapper_of`]'s choice). Every carrier of the spend is proven at it (its public tag is
/// `τ_e(nf)`, `whir_rec_block::epoch_tag`) BEFORE the wrapper is built; the wrapper must then state the same epoch, or
/// the wallet refuses and re-proves (the carrier absorbed an epoch between the two). `Err` as [`wrapper_of`].
pub fn spend_epoch(nf: Digest4, leaf: Digest4) -> Result<u64, String> {
    let e = entry_of(leaf, nf, 0); // a lookup: by (nf, leaf)
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let lists = g.as_ref().ok_or("the absence carrier is not started (follow the node's records first)")?;
    let held = lists.iter().find(|c| (0..c.slots.len()).any(|j| same(&c.slots[j], &e) && c.f_end[j]));
    let open = lists.iter().find(|c| c.carrier.is_some() && c.buffer.iter().any(|r| r.leaves.contains(&e.1)));
    let slot = lists.iter().find(|c| c.slots.iter().any(|x| same(x, &e)));
    // ⭐ T4: a note received but made in no record yet (pending) spends through the window at a proven carrier's open epoch
    let pending = lists.iter().find(|c| c.carrier.is_some() && c.pending.iter().any(|x| same(x, &e)));
    held.or(open).or(slot).or(pending).map(CanonCarrier::open_epoch).ok_or_else(|| "this note is not in a carrier's list yet".into())
}

/// Check the followed branch after the one-time entry has left storage.
/// A stale entry loses both its inline bytes and its staged reference.
pub(super) fn prepared_on_followed_records(w: &usdmd_node::nf_sparse::CanonAbsence, epoch: u64) -> bool {
    use usdmd_node::canon_chain::to_lanes;
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    g.as_ref().and_then(|lists| lists.first()).is_some_and(|c| {
        w.epoch == epoch && c.open_epoch() == epoch &&
            c.contains_open_point(to_lanes(&w.end), to_lanes(&w.now))
    })
}

/// ⭐ B4 — the wrapper of a spend proven at `epoch` ([`spend_epoch`]): refused when the carrier has moved to another epoch
/// since (its tag would be for one epoch and its wrapper for another, which every door refuses — the epoch join).
fn wrapper_at(nf: Digest4, leaf: Digest4, lc_blind: Digest4, epoch: u64) -> Result<usdmd_node::nf_sparse::CanonAbsence, String> {
    let w = wrapper_of(nf, leaf, lc_blind)?;
    if w.epoch != epoch {
        return Err(format!("the chain moved to epoch {} while the spend was proven at {epoch}: it is proven again", w.epoch));
    }
    Ok(w)
}

/// The spend wrapper of the note `leaf` (private nullifier `nf`) from the list that holds it, bound to the spend's `lc_blind`.
/// ⭐ B4: the wrapper states `(lc, end, R)` and the epoch its end opens; the nullifier is in no statement.
/// ⛔⛔ PROVE-OUTSIDE-CANON (LF-6-PACE, lane o1, 2026-12-03): the carrier's lock is held only to READ the list (a copy of the one
/// carrier the prove needs and the note's registered entry); the prove itself runs on that copy after the lock is released.
/// MEASURED (run 35, fin-lock on our own network, payer wallet log): the background preparer proved a standing note's wrapper for
/// 65,463 ms while holding `CANON`; the send's detect pass, which registers notes into the same lists, waited the whole prove
/// ("delta-scanned ... in 65635ms"), so the tap reached its spend door 65,937 ms late though the balance had shown the money
/// spendable 9 ms after its poll. The copy is one carrier (its proof bytes, one epoch's records, one previous state: a constant);
/// a list that moves while the copy proves is caught where it always was (`wrapper_at`: "the chain moved to epoch …", proven
/// again). Same class as A-F215 (a proof under a lock every other path needs).
fn wrapper_of(nf: Digest4, leaf: Digest4, lc_blind: Digest4) -> Result<usdmd_node::nf_sparse::CanonAbsence, String> {
    let e = entry_of(leaf, nf, 0); // a lookup: by (nf, leaf)
    // ⛔ A-F228 (lane eco, 2026-12-06; net/findings.tsv): every spend states the EMPTY window, never the node's X0 — a statement
    // over X0's optimistic window loses at its fold once one output of that window is dead (an epoch-closed pad), and every pad
    // and spend naming X0 then lost with it (5,239 losses measured on the strand rig). The double-spend refusal stays the
    // records' (`ring.spent_after`) and the locks'. BORROWED: Zcash's anchor names a settled tree, never an unsettled one.
    let anchor = usdmd_node::canon_carrier_core::WindowAnchor::default();
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let lists = g.as_ref().ok_or("the absence carrier is not started (follow the node's records first)")?;
    let ol = usdmd_node::canon_chain::of_lanes;
    let bl = usdmd_node::canon_chain::to_lanes(&lc_blind);
    // ⭐⭐ SAT-PRIV step 4: the wrapper states its own leaf commitment (a payment's leg A `lc_a`; `CanonAbsence::lc`)
    let lc_own = ol(&usdm_agg::absence_ssa::leaf_commit(&usdmd_node::canon_chain::to_lanes(&leaf), &usdmd_node::canon_chain::to_lanes(&nf), &bl));
    // ⭐ B1b — a list that holds the note made (its F bit), else a list with a proven claim whose OPEN EPOCH made it (the made
    // tail): either way one wrapper shape, `(proof, end, now, R)`
    let held = lists.iter().find(|c| (0..c.slots.len()).any(|j| same(&c.slots[j], &e) && c.f_end[j]));
    let open = lists.iter().find(|c| c.carrier.is_some() && c.buffer.iter().any(|r| r.leaves.contains(&e.1)));
    // ⭐ SC7: at k > 1 a note made in the open epoch, on another shard, from that shard's open records. ⭐⭐ U1e-i (d): its MAKING
    // shard's alone (the part the scan located it in, `MADE_PART`), fetched now, at the spend, outside the carrier's lock
    if held.is_none() && open.is_none() {
        let ep_no = lists.iter().find(|c| c.carrier.is_some()).map(CanonCarrier::open_epoch);
        let part = MADE_PART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().and_then(|m| m.get(&leaf_key(&e.1)).copied());
        let base = NODE_BASE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let (Some(ep_no), Some(s), Some(base)) = (ep_no, part.filter(|&s| s > 0), base) {
            drop(g);
            let (recs, now) = open_records_of_shard(&base, ep_no, s).ok_or("the node did not serve the note's making shard's open records")?;
            if !recs.iter().any(|r| r.leaves.contains(&e.1)) {
                return Err("this note is not made in its shard's open epoch yet".into());
            }
            let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let lists = g.as_ref().ok_or("the absence carrier is not started (follow the node's records first)")?;
            let c = lists.iter().find(|c| c.carrier.is_some() && c.open_epoch() == ep_no).ok_or("the carrier moved to another epoch: the spend is proven again")?.clone();
            let note = registered_entry(lists, &e).ok_or("this note's registered entry is not in any list")?;
            drop(g); // ⛔ PROVE-OUTSIDE-CANON (LF-6-PACE): the prove runs on the list's copy, never under the carrier's lock
            let (w, end, now, r, epoch) = c.spend_note_in(note, bl, &recs, now, &anchor)?;
            return Ok(usdmd_node::nf_sparse::CanonAbsence { proof: w, end: ol(&end), now: ol(&now), r: ol(&r), epoch, window_of: anchor.x0, lc: lc_own });
        }
    }
    if let Some(c) = held.or(open) {
        // ⛔ SOLSTICE M7 (lane speed5-b4, 2026-11-23): the spend proves the REGISTERED entry — its bucket included — never the
        // lookup `e` (bucket 0). MEASURED (2-node rig on b6344ffc): a note made in the open epoch was proven with β = 0 while its
        // gate published its tag in the note's real bucket, and node 0 refused it 57 times ("the spend's absence proof does not
        // show its note made in this chain"); a held note's slot never equalled a β = 0 lookup at all.
        let note = registered_entry(lists, &e).ok_or("this note's registered entry is not in any list")?;
        let c = c.clone();
        drop(g); // ⛔ PROVE-OUTSIDE-CANON (LF-6-PACE): the prove runs on the list's copy, never under the carrier's lock
        let (w, end, now, r, epoch) = c.spend_note(note, bl, &anchor)?;
        return Ok(usdmd_node::nf_sparse::CanonAbsence { proof: w, end: ol(&end), now: ol(&now), r: ol(&r), epoch, window_of: anchor.x0, lc: lc_own });
    }
    // ⛔ A-F228: the T4 window path (a note no record carries yet, spent from the X0 window's optimistic rows) is OFF until a
    // cascade-free redesign (REDESIGN WINDOW-FAST-SPEND): such a note is spent once a record carries it, by the record path below.
    let Some((c, j)) = lists.iter().find_map(|c| c.slots.iter().position(|s| same(s, &e)).map(|j| (c, j))) else {
        // DIGITAL-CASH-PRIVACY-REVIEWED: counts and one flag only — no leaf, nullifier or amount.
        let pending = lists.iter().any(|c| c.pending.iter().any(|x| same(x, &e)));
        eprintln!(
            "[canon] lookup failed: the note is {} — {} list(s), next record index {}",
            if pending { "PENDING (its making record not absorbed yet)" } else { "in no list at all (never registered, or registered under another digest)" },
            lists.len(),
            lists.first().map_or(0, |c| c.next_index)
        );
        return Err("this note is not in a carrier's list yet".into());
    };
    if !c.f_end.get(j).copied().unwrap_or(false) {
        return Err("this note is not made in the carrier's epoch yet".into());
    }
    let c = c.clone();
    drop(g); // ⛔ PROVE-OUTSIDE-CANON (LF-6-PACE)
    let (w, end, now, r, epoch) = c.spend_note(c.slots[j], bl, &anchor)?;
    Ok(usdmd_node::nf_sparse::CanonAbsence { proof: w, end: ol(&end), now: ol(&now), r: ol(&r), epoch, window_of: anchor.x0, lc: lc_own })
}

/// ⭐ SOLSTICE V9 — PREPARED SPENDS (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md §9.1): the spend wrapper is the send's
/// slowest proof (5.94 s, audit 20261122:2245) and depends only on the note, the list and the spend's blind — never on the
/// recipient or the amount — and the node admits a wrapper whose `now` is ANY record end of the open epoch its window holds
/// (`canon_chain.rs` `canon_absence_window_refusal`). So each held note's wrapper is proven AHEAD, off the send path, once per
/// epoch, with a fresh blind drawn for it; the send TAKES the entry (once: an entry is removed when taken, so a blind never
/// serves two sends) and commits its validity carrier with that blind, and the tap no longer waits on the wrapper.
/// PRIVACY: the entries live in this process's memory only (DB-363: a blind is never persisted), nothing is sent until the
/// send; the node sees exactly the wrapper it sees today. SCALE: one entry per held note (≤ the lists' slots), one prove at a
/// time on one thread. AI RESISTANT: (a) — the node verifies the same wrapper by the same door; a stale entry (its epoch
/// closed) is refused there and dropped here. cons: a note made in the OPEN epoch (held through the list's buffer, not a
/// slot) is still proven at the tap; a process restart re-proves every held note once (5.94 s each, in the background).
/// ⛔⛔ PREPARED-ON-DISK (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md 'PREPARED-ACROSS-RESTART') — that restart cost is
/// gone: every entry is also kept in a TAKE-ONCE record beside the carriers ([`write_prepared`], owner-only, rewritten whole), loaded
/// at open ([`load`]), and a take removes its entry from the record DURABLY (written and synced) BEFORE the blind is handed out
/// ([`take_from`]), so a crash can lose an entry but never give one blind to two sends — DB-363's rule, kept. MEASURED why (Solstice
/// run 17): a send from a freshly opened wallet proved its wrapper on the tap, 12.7 s, beside 1.24 s for a prepared one. The blind
/// sits beside the seed phrase, which the wallet already keeps under owner-only permissions (lib.rs `persist_seed_phrase`): it
/// reveals nothing the seed does not. cons: up to `PREPARE_MAX` wrappers on disk (≈ 1.4 MB at 357 KB each); one synced write a send.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Prepared {
    note: Entry,
    epoch: u64,
    blind: Digest4,
    wrapper: usdmd_node::nf_sparse::CanonAbsence,
    /// ⭐ V9 piece 2: the reference the wallet's node returned when the wrapper was staged there ahead (`/stage_absence`), so
    /// the tap carries the reference, not the ~357 KB; `None` until staged (the send then carries the bytes, as before).
    staged: Option<[u8; 32]>,
    /// ⭐⭐ SAT-PRIV step 5 — the DUMMY leg B's wrapper of a USDm payment from this note, proven beside `wrapper` under the same blind
    /// ([`dummy_beside`]), so the tap carries both legs ready. `None` (an older record, or a dummy that did not prove): the send
    /// proves it then.
    #[serde(default)]
    dummy: Option<usdmd_node::nf_sparse::CanonAbsence>,
}

/// ⭐ V9 piece 2 — how this process stages a wrapper at its node (set by the wallet at start: a POST to its own node's
/// `/stage_absence`); `None` returned = not staged, the send carries the bytes.
pub static STAGER: std::sync::OnceLock<fn(&str) -> Option<[u8; 32]>> = std::sync::OnceLock::new();

/// Stage every prepared wrapper not yet staged (one POST each, outside the lock), off the send path.
pub fn stage_pending() {
    let Some(stager) = STAGER.get() else { return };
    // ⭐⭐ SAT-PRIV: a payment's witness is both legs, so only a record holding its dummy is staged
    let todo: Vec<(Entry, u64, usdmd_node::nf_sparse::CanonAbsence, usdmd_node::nf_sparse::CanonAbsence)> = PREPARED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|p| p.staged.is_none())
        .filter_map(|p| p.dummy.clone().map(|d| (p.note, p.epoch, p.wrapper.clone(), d)))
        .collect();
    for (note, epoch, w, d) in todo {
        let Ok(hex) = absence_hex_of(w, d) else { continue };
        let Some(r) = stager(&hex) else { continue };
        if let Some(p) = PREPARED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter_mut().find(|p| p.epoch == epoch && same(&p.note, &note)) {
            p.staged = Some(r);
        }
    }
}

static PREPARED: std::sync::Mutex<Vec<Prepared>> = std::sync::Mutex::new(Vec::new());

/// The carrier and prepared record share one wallet-scoped location selected at load.
static LOADED_PATH: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

fn loaded_path() -> Option<std::path::PathBuf> {
    LOADED_PATH.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
}

/// ⛔ PREPARED-ON-DISK — write `list` as the whole take-once record at `path`: a sibling written owner-only and synced, then renamed
/// over the record and the folder synced, so a reader finds the old record or the new one, never a torn one.
fn write_prepared(path: &std::path::Path, list: &[Prepared]) -> std::io::Result<()> {
    let bytes = postcard::to_allocvec(list).map_err(|e| std::io::Error::other(e.to_string()))?;
    write_scoped_bytes(path, "prepared-tmp", &bytes)
}

fn write_scoped_bytes(path: &std::path::Path, ext: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(ext);
    let mut o = std::fs::OpenOptions::new();
    o.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() { std::path::Path::new(".") } else { dir };
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// ⛔ PREPARED-ON-DISK — the take-once record at `path` (empty when absent or unreadable). A loaded entry is NOT staged at the node:
/// the node's stage may be gone with its own restart, so the send carries the bytes until `stage_pending` stages it again.
fn read_prepared(path: &std::path::Path) -> Vec<Prepared> {
    std::fs::read(path)
        .ok()
        .and_then(|b| postcard::from_bytes::<Vec<Prepared>>(&b).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|p| Prepared { staged: None, ..p })
        .collect()
}

/// Best effort: the record follows the list after a prepare or a prune (a lost write only costs a re-prove after a restart).
fn persist_prepared(list: &[Prepared]) {
    let path = loaded_path().map(|p| p.with_extension("prepared"));
    if let Some(p) = path {
        if let Err(e) = write_prepared(&p, list) {
            // DIGITAL-CASH-PRIVACY-REVIEWED: the OS error only.
            eprintln!("[canon] the prepared-spend record could not be written ({e}): a restart proves these wrappers again");
        }
    }
}

/// ⛔⛔ PREPARED-ON-DISK — TAKE the entry of note `e` from `list`, and when a record is kept (`path`), write the record WITHOUT it
/// (synced) BEFORE returning it: the blind leaves this function only once no reload can bring it back. If that write fails the
/// entry is NOT used (`None`: the send proves with a fresh blind) — it stays in the record, whole, for one later send.
fn take_from(list: &mut Vec<Prepared>, e: &Entry, path: Option<&std::path::Path>) -> Option<Prepared> {
    let i = list.iter().position(|p| same(&p.note, e))?;
    let p = list.swap_remove(i);
    if let Some(path) = path {
        if let Err(err) = write_prepared(path, list) {
            // DIGITAL-CASH-PRIVACY-REVIEWED: the OS error only.
            eprintln!("[send-wait] the prepared spend was not used: its removal from the record did not write ({err}); this send proves its own");
            return None;
        }
    }
    Some(p)
}

/// ⭐ SOLSTICE V9 (§9.4) — the wallet keeps at most this many notes prepared: a wrapper is a constant per note per epoch (the
/// tag `τ_e(nf)` changes with the epoch), so preparing EVERY held note would cost 5.94 s × notes an epoch, and at capacity-bound
/// epochs (≈ 260 s at 16 shards, §9.4) a wallet of 100 notes could not keep up. A constant few cover a send (it spends a
/// prepared note first, `prepared_notes`); the wallet's per-epoch proving is then ≤ PREPARE_MAX × 5.94 s ≈ 24 s whatever it holds.
/// cons: a send of a note outside the prepared few proves its wrapper at the tap (5.94 s), as before V9.
pub const PREPARE_MAX: usize = 4;

/// Is the note whose output leaf is `leaf` prepared now? (the transfer's coin choice spends a prepared note first)
#[must_use]
pub fn is_prepared_leaf(leaf: Digest4) -> bool {
    let l = usdmd_node::canon_chain::to_lanes(&leaf);
    PREPARED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().any(|p| p.note.1 == l)
}

/// Prove ONE held note's wrapper ahead (the first slot with its F bit and no entry at its list's open epoch), outside the
/// carrier lock (the list is cloned: `follow` never waits on a prove). `true` when one was proven (call again), `false` when
/// every held note is prepared, no carrier is started, or the OS refused a blind.
pub fn prepare_one() -> bool {
    let job = {
        let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(lists) = g.as_ref() else { return false };
        let mut prep = PREPARED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // an entry whose note left every list, or whose list moved past its epoch, is stale: dropped (the door would refuse it)
        // ⛔ UX-1 PREPARE-STANDING: a pending note's entry is kept while the note is pending in a list of that epoch (it stands by
        // the window or the open buffer, and its wrapper was proven that way)
        // ⛔ PREPARED-UNUSED diagnosis (lane o1, 2026-12-01): run 17's payer prepared its wrapper ("prepared ahead … in 8825 ms") and its
        // send found the list EMPTY (no PREPARED-UNUSED line, a 12 s prove on the tap): this prune is the only other remover. Which
        // condition dropped the entry. DIGITAL-CASH-PRIVACY-REVIEWED: two counts and an epoch only.
        for p in prep.iter() {
            let held_in = lists.iter().filter(|c| c.slots.iter().any(|s| same(s, &p.note)) || c.pending.iter().any(|s| same(s, &p.note))).count();
            let at_epoch = lists.iter().filter(|c| c.open_epoch() == p.epoch).count();
            if !lists.iter().any(|c| c.open_epoch() == p.epoch && (c.slots.iter().any(|s| same(s, &p.note)) || c.pending.iter().any(|s| same(s, &p.note)))) {
                eprintln!("[canon] PREPARED-UNUSED: a prepared wrapper (epoch {}) is dropped: its note is held in {held_in} list(s), {at_epoch} list(s) open at its epoch", p.epoch);
            }
        }
        let before = prep.len();
        prep.retain(|p| lists.iter().any(|c| c.open_epoch() == p.epoch && (c.slots.iter().any(|s| same(s, &p.note)) || c.pending.iter().any(|s| same(s, &p.note)))));
        if prep.len() != before {
            persist_prepared(&prep); // ⛔ PREPARED-ON-DISK: a stale entry leaves the record too
        }
        {
            // UX-1 PREPARE-STANDING-NF: a nullifier leaves with its note (bounded by the notes held)
            let pre = PRESTART.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            NF_OF.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|(e, _)| {
                pre.iter().any(|x| same(x, e)) || lists.iter().any(|c| c.slots.iter().chain(c.pending.iter()).any(|x| same(x, e)))
            });
        }
        if prep.len() >= PREPARE_MAX {
            return false;
        }
        let slotted = lists.iter().find_map(|c| {
            let ep = c.open_epoch();
            (0..c.slots.len())
                .find(|&j| c.f_end[j] && c.slots[j] != empty_entry(j as u64) && !prep.iter().any(|p| p.epoch == ep && same(&p.note, &c.slots[j])) && !sending_holds(&c.slots[j]))
                .map(|j| (c.clone(), c.slots[j], ep))
        });
        if slotted.is_none() {
            // ⛔⛔ UX-1 PREPARE-STANDING (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md): with no slotted note to prepare,
            // a PENDING note that already stands (its making record in a proven list's open buffer, B1b, or an output of the node's
            // window, T4) is prepared through the send's own builder (`wrapper_at`), so the tap carries its wrapper. MEASURED why
            // (Solstice run 13, ce95e02a): no note ever reached a slot on the rig ("0 slot(s) held": slots fill at an epoch's close),
            // so nothing was ever prepared and every send proved its wrapper on the tap path — 25.7 s and 25.9 s of a 72 s send.
            // ⛔⛔ A-F228: a pending note stands only by B1b (its making record in a proven list's open buffer); T4's window half is gone
            let standing = |e: &Entry| lists.iter().any(|c| c.carrier.is_some() && c.buffer.iter().any(|r| r.leaves.contains(&e.1)));
            let pending = lists
                .iter()
                .flat_map(|c| c.pending.iter().map(move |e| (c.open_epoch(), *e)))
                // ⛔ SEND-CLAIMS-NOTE + PREPARE-STANDING-NF: never a note a send is proving, nor one this process cannot name (no registered
                // nullifier: a pending entry it does not own) — MEASURED (run 15) the preparer stalled on such a note every pass
                .find(|(ep, e)| {
                    standing(e)
                        && !prep.iter().any(|p| p.epoch == *ep && same(&p.note, e))
                        && !sending_holds(e)
                        && NF_OF.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().any(|(x, _)| same(x, e))
                });
            if let Some((_, e)) = pending {
                drop(prep);
                drop(g);
                return prepare_standing(e);
            }
        }
        slotted
    };
    let Some((c, note, ep)) = job else { return false };
    let Some(blind) = usdm_decider::whir_rec_block::fresh_lc_blind() else { return false };
    let ol = usdmd_node::canon_chain::of_lanes;
    // ⛔ A-F228: a prepared wrapper states the EMPTY window, as every spend does (wrapper_of)
    let anchor = usdmd_node::canon_carrier_core::WindowAnchor::default();
    if !preparing_begin(note) {
        return false; // a send claimed it meanwhile: it proves the wrapper itself
    }
    let proved = c.spend_note(note, usdmd_node::canon_chain::to_lanes(&blind), &anchor);
    // ⭐⭐ SAT-PRIV step 4: the prepared wrapper states its own leaf commitment (`CanonAbsence::lc`)
    let lc_own = ol(&usdm_agg::absence_ssa::leaf_commit(&note.1, &note.0, &usdmd_node::canon_chain::to_lanes(&blind)));
    let out = match proved {
        Ok((w, end, now, r, epoch)) if epoch == ep => {
            let wrapper = usdmd_node::nf_sparse::CanonAbsence { proof: w, end: ol(&end), now: ol(&now), r: ol(&r), epoch, window_of: anchor.x0, lc: lc_own };
            // ⭐⭐ SAT-PRIV step 5: and its USDm payment's DUMMY leg B, over the same list (the lock is held: `c` itself), so the tap
            // carries both legs ready; the note's key word is its entry's β
            let kw = u64::from(p3_field::PrimeField32::as_canonical_u32(&note.2));
            let (nf_b, blind_b, lc_b) = usdm_decider::whir_rec_block::dummy_leg_parts(&blind, kw);
            let tl = usdmd_node::canon_chain::to_lanes;
            let dummy = c
                .spend_dummy(tl(&nf_b), note.2, tl(&blind_b), r)
                .ok()
                .map(|proof| usdmd_node::nf_sparse::CanonAbsence { proof, end: ol(&end), now: ol(&now), r: ol(&r), epoch, window_of: anchor.x0, lc: lc_b });
            let mut prep = PREPARED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            prep.push(Prepared { note, epoch, blind, wrapper, staged: None, dummy });
            persist_prepared(&prep); // ⛔ PREPARED-ON-DISK
            // DIGITAL-CASH-PRIVACY-REVIEWED: an epoch only. (a held note's prepare printed nothing; the standing note's did)
            eprintln!("[canon] a held note's wrapper was prepared ahead at epoch {epoch}");
            true
        }
        // DIGITAL-CASH-PRIVACY-REVIEWED: an epoch number and the carrier's own reason — no leaf, nullifier or amount.
        Ok((_, _, _, _, epoch)) => {
            eprintln!("[canon] a prepared wrapper came out at epoch {epoch}, not {ep}: dropped, proven again next pass");
            false
        }
        Err(e) => {
            eprintln!("[canon] a prepared wrapper was not proven: {e}");
            false
        }
    };
    preparing_end();
    out
}

/// ⛔⛔ UX-1 PREPARE-STANDING — prove ahead the wrapper of a PENDING note that already stands (B1b's open buffer or T4's window,
/// [`standing`]), through the send's own builder ([`wrapper_at`] at the note's [`spend_epoch`]) with a fresh blind, so its send
/// takes it ([`take_prepared`]) and the tap waits on no wrapper. The same entry shape and the same one-use rule as a held note's
/// ([`prepare_one`]). `true` when one was prepared. A refusal is named once per distinct reason (the preparer runs every 2 s).
/// PRIVACY: as V9 — the entry lives in this process's memory only and is sent nowhere until the tap. SCALE: at most
/// [`PREPARE_MAX`] entries, one prove a note an epoch.
fn prepare_standing(e: Entry) -> bool {
    let ol = usdmd_node::canon_chain::of_lanes;
    let said = |why: String| {
        static LAST: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
        let mut l = LAST.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *l != why {
            // DIGITAL-CASH-PRIVACY-REVIEWED: the carrier's own reason string — no leaf, nullifier or amount.
            eprintln!("[canon] a standing note's wrapper was not prepared: {why}");
            *l = why;
        }
    };
    // ⛔ UX-1 PREPARE-STANDING-NF: the note's PRIVATE nullifier, by its entry (an entry holds only the nullifier's public tag)
    let Some(nf) = NF_OF.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().find(|(x, _)| same(x, &e)).map(|(_, nf)| *nf) else {
        said("this note's nullifier was not registered by this process".into());
        return false;
    };
    let leaf = ol(&e.1);
    let epoch = match spend_epoch(nf, leaf) {
        Ok(ep) => ep,
        Err(why) => {
            said(why);
            return false;
        }
    };
    let Some(blind) = usdm_decider::whir_rec_block::fresh_lc_blind() else { return false };
    if !preparing_begin(e) {
        return false; // a send claimed it meanwhile: it proves the wrapper itself
    }
    let t = crate::sim_clock::Instant::now();
    let out = match wrapper_at(nf, leaf, blind, epoch) {
        Ok(wrapper) => {
            // ⭐⭐ SAT-PRIV step 5: its USDm payment's DUMMY leg B beside it (the note's key word is its entry's β)
            let dummy = dummy_beside(&wrapper, blind, u64::from(p3_field::PrimeField32::as_canonical_u32(&e.2))).ok();
            {
                let mut prep = PREPARED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                prep.push(Prepared { note: e, epoch, blind, wrapper, staged: None, dummy });
                persist_prepared(&prep); // ⛔ PREPARED-ON-DISK
            }
            // DIGITAL-CASH-PRIVACY-REVIEWED: an epoch and a duration — no leaf, nullifier or amount.
            eprintln!("[canon] a standing note's wrapper was prepared ahead at epoch {epoch} in {} ms", t.elapsed().as_millis());
            true
        }
        Err(why) => {
            said(why);
            false
        }
    };
    preparing_end();
    out
}

/// TAKE the prepared spend of the note `leaf` (private nullifier `nf`): `(epoch, blind, wrapper, staged reference)`, removed so
/// it serves one send only; `None` when none is prepared (the send draws a fresh blind and proves its wrapper as before).
/// ⛔ UX-1 PREPARE-WAIT: while the preparer is proving THIS note's wrapper, the send waits for that prove (bounded by
/// [`PREPARE_WAIT_MAX`]; past it the send proves its own) rather than proving the same wrapper beside it on the same cores.
#[allow(clippy::type_complexity)]
/// ⭐⭐ SAT-PRIV step 5: the fifth element is its USDm payment's prepared DUMMY leg B (`None`: the send proves it beside the wrapper).
pub fn take_prepared(nf: Digest4, leaf: Digest4) -> Option<(u64, Digest4, usdmd_node::nf_sparse::CanonAbsence, Option<[u8; 32]>, Option<usdmd_node::nf_sparse::CanonAbsence>)> {
    let e = entry_of(leaf, nf, 0); // a lookup: by (nf, leaf)
    let t = crate::sim_clock::Instant::now();
    let g = PREPARING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (_g, _) = PREPARING_DONE
        .wait_timeout_while(g, PREPARE_WAIT_MAX, |p| p.as_ref().is_some_and(|x| same(x, &e)))
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let waited = t.elapsed().as_millis();
    if waited > 50 {
        // DIGITAL-CASH-PRIVACY-REVIEWED: a duration only.
        eprintln!("[send-wait] the send waited {waited} ms for its note's wrapper the preparer was proving");
    }
    // still holding PREPARING: the preparer cannot begin this note between the look below and the claim
    let mut prep = PREPARED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = loaded_path().map(|p| p.with_extension("prepared"));
    let had = prep.iter().any(|p| same(&p.note, &e));
    // ⛔ PREPARED-ON-DISK: removed from the record durably before the blind is used (`take_from`)
    match take_from(&mut prep, &e, path.as_deref()) {
        Some(p) => Some((p.epoch, p.blind, p.wrapper, p.staged, p.dummy)),
        None => {
            // ⛔ PREPARED-UNUSED diagnosis (lane o1, 2026-12-01): run 16's payer had "a standing note's wrapper was prepared ahead" BEFORE
            // its send began, and the send still proved its own (evidence fetch 14.6 s). Which half failed: no entry at all, or entries
            // whose leaf matches but whose nullifier tag does not. DIGITAL-CASH-PRIVACY-REVIEWED: counts only. (`had`: the entry
            // existed and its removal did not write — named by `take_from`.)
            if !had && !prep.is_empty() {
                let by_leaf = prep.iter().filter(|p| p.note.1 == e.1).count();
                eprintln!("[send-wait] PREPARED-UNUSED: {} prepared wrapper(s) held, {by_leaf} for this note's leaf, 0 for its (tag, leaf)", prep.len());
            }
            // ⛔ SEND-CLAIMS-NOTE: this send proves the wrapper itself; the preparer skips the note while the claim stands
            let mut s = SENDING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            s.retain(|(_, t)| t.elapsed() < SEND_CLAIM_MAX);
            if !s.iter().any(|(x, _)| same(x, &e)) {
                s.push((e, crate::sim_clock::Instant::now()));
            }
            None
        }
    }
}

/// The absence witness hex of an already proven wrapper (a prepared one): the same encoding as [`absence_hex`].
/// A prepared payment's witness: leg A's prepared wrapper `w` and its dummy leg B `dummy` (prepared beside it, or proven now).
pub fn absence_hex_of(w: usdmd_node::nf_sparse::CanonAbsence, dummy: usdmd_node::nf_sparse::CanonAbsence) -> Result<String, String> {
    let witness = usdmd_node::nf_sparse::NfAbsenceWitness { proof: postcard::to_allocvec(&vec![w, dummy]).map_err(|e| e.to_string())?, ..Default::default() };
    postcard::to_allocvec(&vec![witness]).map(hex::encode).map_err(|e| e.to_string())
}

static PREPARER: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Start the one background preparer (idempotent): while the process lives, every 2 s it proves held notes' wrappers ahead
/// until each is prepared at its open epoch ([`prepare_one`]). Under the switch only.
pub fn ensure_preparer() {
    if !usdmd_node::canon_chain::canon_live() {
        return;
    }
    PREPARER.get_or_init(|| {
        let _ = std::thread::Builder::new().name("canon-prepare".into()).spawn(|| loop {
            crate::sim_clock::nap(std::time::Duration::from_secs(2));
            while prepare_one() {}
            stage_pending(); // ⭐ V9 piece 2: the wrapper goes up the wallet's link now, off the tap
        });
    });
}

/// Save the carriers beside the wallet (one file, rewritten whole).
pub fn save(path: &std::path::Path) -> Result<(), String> {
    save_in_pass(&begin_pass(), path)
}

type PassedRecords = std::collections::VecDeque<(u64, Vec<u64>)>;

// File scope, closed cursor and canonical end identify all records below
// the cursor. A new pending note or open record cannot change that prefix.
// Only this digest is remembered. It is invalidated on load or reset.
static SAVED_PREFIX: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);

fn passed_prefix(path: &std::path::Path, c: &CanonCarrier) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"wallet-closed-prefix-v1");
    h.update(&c.next_index.to_le_bytes());
    for limb in leaf_key(&c.end) { h.update(&limb.to_le_bytes()); }
    h.update(path.as_os_str().as_encoded_bytes());
    *h.finalize().as_bytes()
}

fn reset_passed() {
    PASSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    *SAVED_PREFIX.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

fn forget_passed_from(from: u64) {
    let mut ring = PASSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let keep = ring.partition_point(|(i, _)| *i < from);
    ring.truncate(keep);
}

// A fixed-size rolling cache for late discoveries across process restarts.
// Use the existing carrier encoding unchanged. A different closed prefix
// or a different scoped file leaves no usable hints. The checksum detects
// stale files and corruption. It is never evidence of ownership or finality.
fn passed_checksum(carrier: &[u8], records: &[u8]) -> [u8; 32] {
    let mut sum = blake3::Hasher::new();
    sum.update(b"passed-records-v1");
    sum.update(blake3::hash(carrier).as_bytes());
    sum.update(records);
    *sum.finalize().as_bytes()
}

fn encoded_passed(carrier: &[u8], closed: u64, ring: &PassedRecords) -> Option<Vec<u8>> {
    // The carrier already saves the open buffer. Persist only the closed prefix.
    let rows: Vec<_> = ring.iter().take_while(|(i, _)| *i < closed).collect();
    if rows.is_empty() || rows.len() > PASSED_FIXED_RECORDS
        || rows.iter().any(|(_, prints)| prints.len() > usdm_agg::span_chain::REC_LEAVES) {
        return None;
    }
    let mut bytes = postcard::to_allocvec(&rows).ok()?;
    bytes.extend_from_slice(&passed_checksum(carrier, &bytes));
    Some(bytes)
}

fn decoded_passed(carrier: &[u8], closed: u64, bytes: &[u8]) -> Option<PassedRecords> {
    let (data, checksum) = bytes.split_at(bytes.len().checked_sub(32)?);
    if checksum != passed_checksum(carrier, data) { return None; }
    let (ring, rest) = postcard::take_from_bytes::<PassedRecords>(data).ok()?;
    if !rest.is_empty() || ring.len() > PASSED_FIXED_RECORDS
        || ring.iter().any(|(i, row)| *i >= closed || row.len() > usdm_agg::span_chain::REC_LEAVES)
        || ring.iter().zip(ring.iter().skip(1)).any(|(a,b)| a.0 >= b.0) {
        return None;
    }
    Some(ring)
}

fn load_passed(path: &std::path::Path, carrier: &[u8], closed: u64) -> Option<PassedRecords> {
    use std::io::Read;
    // At most ten bytes per postcard u64 or length, plus the checksum.
    const LIMIT: usize = 42 + PASSED_FIXED_RECORDS * (20 + 10 * usdm_agg::span_chain::REC_LEAVES);
    let f = std::fs::File::open(path.with_extension("passed")).ok()?;
    let mut bytes = Vec::new();
    f.take((LIMIT + 1) as u64).read_to_end(&mut bytes).ok()?;
    if bytes.len() > LIMIT { return None; }
    decoded_passed(carrier, closed, &bytes)
}

fn write_carriers(path: &std::path::Path, lists: &[CanonCarrier]) -> Result<(), String> {
    crate::carry_kit::keep_old_carrier(path)?;
    let bytes = postcard::to_allocvec(lists).map_err(|e| e.to_string())?;
    write_scoped_bytes(path, "carrier-tmp", &bytes).map_err(|e| e.to_string())?;
    let Some(list) = lists.first() else { return Ok(()) };
    let prefix = passed_prefix(path, list);
    if *SAVED_PREFIX.lock().unwrap_or_else(std::sync::PoisonError::into_inner) == Some(prefix) {
        return Ok(());
    }
    let hints = {
        let ring = PASSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        encoded_passed(&prefix, list.next_index, &ring)
    };
    if let Some(data) = hints {
        // A hint write failure cannot undo an already durable carrier.
        // Leave the previous stamp unchanged so the next save retries.
        if write_scoped_bytes(&path.with_extension("passed"), "passed-tmp", &data).is_ok() {
            *SAVED_PREFIX.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(prefix);
        } else {
            eprintln!("[canon] could not save the late discovery cache");
        }
    }
    Ok(())
}

pub(super) fn save_in_pass(_pass: &FollowPass, path: &std::path::Path) -> Result<(), String> {
    let g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lists) = g.as_ref() else { return Ok(()) };
    write_carriers(path, lists)?;
    drop(g);
    // A-F170 b: the notes this carrier saw spent, beside it (a cache of what it absorbed; a lost file is rebuilt by following)
    let seen = SPENT_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let sbytes = postcard::to_allocvec(&seen).map_err(|e| e.to_string())?;
    let (sp, stmp) = (spent_seen_path(path), path.with_extension("spent-seen-tmp"));
    std::fs::write(&stmp, sbytes).map_err(|e| e.to_string())?;
    std::fs::rename(&stmp, sp).map_err(|e| e.to_string())?;
    // ⭐⭐ A-F223: the conflicted marks, beside it (a cache the chain repairs: a record that makes a note overrides its mark)
    let conflicted = CONFLICTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let cbytes = postcard::to_allocvec(&conflicted).map_err(|e| e.to_string())?;
    let ctmp = path.with_extension("conflicted-tmp");
    std::fs::write(&ctmp, cbytes).map_err(|e| e.to_string())?;
    std::fs::rename(&ctmp, path.with_extension("conflicted")).map_err(|e| e.to_string())
}

/// A-F170 b: where the seen-spent record of the carrier saved at `path` lives.
fn spent_seen_path(path: &std::path::Path) -> std::path::PathBuf {
    path.with_extension("spent-seen")
}

/// Forget the carriers in process (another wallet was opened).
pub fn reset() {
    reset_in_pass(&begin_pass())
}

pub(super) fn reset_in_pass(_pass: &FollowPass) {
    let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *g = None;
    PRESTART.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    *LATE_REFUSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    reset_passed();
    drop(g);
    SPENT_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    CONFLICTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear(); // ⭐⭐ A-F223: another wallet's marks are not this one's
    // ⛔ PREPARED-ON-DISK: another wallet's prepared spends and record are not this one's
    PREPARED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    *LOADED_PATH.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// Load the carriers saved beside the wallet, if any.
pub fn load(path: &std::path::Path) {
    load_in_pass(&begin_pass(), path)
}

pub(super) fn load_in_pass(_pass: &FollowPass, path: &std::path::Path) {
    reset_passed();
    if let Ok(b) = std::fs::read(path) {
        if let Ok(lists) = postcard::from_bytes::<Vec<CanonCarrier>>(&b) {
            let mut history = PassedRecords::new();
            if let Some(c) = lists.first() {
                let prefix = passed_prefix(path, c);
                if let Some(saved) = load_passed(path, &prefix, c.next_index) {
                    history = saved;
                    *SAVED_PREFIX.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(prefix);
                }
                // Records in the open epoch can close after this reopen.
                for record in &c.buffer {
                    pass_record(&mut history, record.index, &record.leaves);
                }
            }
            let mut g = CANON.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *g = Some(lists);
            *PASSED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = history;
        }
    }
    if let Ok(b) = std::fs::read(spent_seen_path(path)) {
        if let Ok(seen) = postcard::from_bytes::<Vec<Entry>>(&b) {
            *SPENT_SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = seen;
        }
    }
    // ⭐⭐ A-F223: a restart keeps its conflicted marks (none on disk: an empty set, the behaviour before)
    if let Ok(b) = std::fs::read(path.with_extension("conflicted")) {
        if let Ok(set) = postcard::from_bytes::<Vec<Entry>>(&b) {
            *CONFLICTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = set;
        }
    }
    // ⛔ PREPARED-ON-DISK: the take-once record beside the carriers; its entries rejoin the list (a stale one is pruned by the
    // preparer's own rule on its next pass, exactly as an entry that went stale in memory)
    let pp = path.with_extension("prepared");
    let loaded = read_prepared(&pp);
    *LOADED_PATH.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(path.to_path_buf());
    if !loaded.is_empty() {
        let mut prep = PREPARED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut added = 0usize;
        for p in loaded {
            if !prep.iter().any(|x| x.epoch == p.epoch && same(&x.note, &p.note)) {
                prep.push(p);
                added += 1;
            }
        }
        // DIGITAL-CASH-PRIVACY-REVIEWED: a count only.
        eprintln!("[canon] {added} prepared spend(s) reloaded from this wallet's record: a send right after the open does not prove its wrapper");
    }
}

// TWO-PARTY-REVIEWED: the carrier's second party is the node's door (`canon_absence_refusal`); this module's pin checks the
// wallet-built wrapper with the door's own verifier, and the cross-node run is the batch proof (audit phase 5).
#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;
    use usdm_agg::absence_ssa::Lanes;
    use usdm_agg::span_chain::{SpanRecord, EPOCH_FIXED_RECORDS, REC_LEAVES};
    use usdm_decider::hiding_decider::Fa4;

    #[cfg(feature = "sim-double")]
    #[test]
    fn late_epoch_keeps_older_slots_and_requires_the_saved_close() {
        use usdmd_node::canon_chain as chain;
        use usdm_agg::epoch_chain::{epoch_rec, step_g};
        usdm_agg::tree_ssa::arm_sim_double(true);
        let rows = chain::genesis_epoch();
        let leaf = |i: usize| chain::to_lanes(&rows[i].1);
        let entry = |i: usize| (leaf(i + 20), leaf(i), empty_entry(0).2);
        let mut lists = vec![CanonCarrier::starting_at(leaf(511), 512); 2];
        lists[1].pending.push(entry(1));
        let mut ring = PassedRecords::new();
        let mut records = Vec::new();
        for from in [512u64, 1024] {
            records = (from..from+512).map(|i| {
                let leaves = match i {
                    541 => vec![rows[1].1],
                    1530 => vec![rows[2].1, rows[3].1],
                    _ => Vec::new(),
                };
                chain::record(&[], &leaves, i)
            }).collect::<Vec<_>>();
            let start = lists[0].end;
            let end = step_g(&start, &epoch_rec(&start, &records).unwrap()).unwrap();
            for r in &records {
                CanonCarrier::absorb_checked(&mut lists, r.index, r, end).unwrap();
                pass_record(&mut ring, r.index, &r.leaves);
            }
        }
        for i in 2..=4 {
            let mut c = lists[0].clone();
            c.pending.push(entry(i));
            lists.push(c);
        }
        let saved = postcard::to_allocvec(&lists).unwrap();
        lists = postcard::from_bytes(&saved).unwrap();
        assert_eq!(late_made(&lists, &ring), Some((1530, 2)));
        assert_eq!(remake_floor(&lists, &ring), Some(541));
        assert_eq!(restart_floor(1), 1024);
        assert!(made_in(&lists, &entry(1)));
        assert!(!made_in(&lists, &entry(2)));
        let open = std::sync::Arc::new(chain::record(&[], &[], 1536));
        for c in &mut lists { c.buffer.push(open.clone()); }
        let old = postcard::to_allocvec(&lists[..2]).unwrap();
        let mut wrong = records.clone();
        wrong[506].leaves[0] = leaf(10);
        assert!(replay_late_epoch(&mut lists, &wrong).is_none());
        assert!(replay_late_epoch(&mut lists, &records[1..]).is_none());
        let mut gap = records.clone();
        gap[3].index += 1;
        assert!(replay_late_epoch(&mut lists, &gap).is_none());
        assert_eq!(postcard::to_allocvec(&lists).unwrap(), saved);
        assert_eq!(replay_late_epoch(&mut lists, &records), Some(2));
        assert_eq!(postcard::to_allocvec(&lists[..2]).unwrap(), old);
        assert!(lists.iter().all(|c| c.next_index == 1536 && c.buffer == [open.clone()]));
        assert!(made_in(&lists, &entry(2)) && made_in(&lists, &entry(3)));
        assert!(!made_in(&lists, &entry(4)));
        assert_eq!(late_made(&lists, &ring), None);
        assert!(std::sync::Arc::ptr_eq(&lists[2].buffer[0], &lists[0].buffer[0]));
        let mut undo = lists[2].clone();
        assert!(undo.rewind_prev());
        assert_eq!(undo.next_index, 1024);
        assert!(undo.pending.contains(&entry(2)));
        let mut earlier = lists[0].clone();
        earlier.pending.push(entry(1));
        lists.push(earlier);
        let after = postcard::to_allocvec(&lists).unwrap();
        assert!(replay_late_epoch(&mut lists, &records).is_none());
        assert_eq!(postcard::to_allocvec(&lists).unwrap(), after);
        usdm_agg::tree_ssa::arm_sim_double(false);
    }

    #[test]
    fn discovery_cache_identifies_the_scoped_closed_prefix_only() {
        let path = std::path::Path::new("one.carrier");
        let mut c = CanonCarrier::starting_at(lanes(10), 512);
        let first = passed_prefix(path, &c);
        c.buffer.push(rec(512).into());
        assert_eq!(first, passed_prefix(path, &c));
        assert_ne!(first, passed_prefix(std::path::Path::new("two.carrier"), &c));
        c.end = lanes(11);
        assert_ne!(first, passed_prefix(path, &c));
        c.end = lanes(10);
        c.next_index = 1024;
        assert_ne!(first, passed_prefix(path, &c));
    }

    #[test]
    fn only_the_same_closed_carrier_recovers_late_discovery_hints() {
        let rows = PassedRecords::from([(1, vec![11]), (2, vec![22]), (3, vec![33])]);
        let mut encoded = encoded_passed(b"current", 3, &rows).unwrap();
        let saved = decoded_passed(b"current", 3, &encoded).unwrap();
        assert_eq!(saved, PassedRecords::from([(1,vec![11]), (2,vec![22])]));
        assert!(decoded_passed(b"older", 3, &encoded).is_none());
        assert!(decoded_passed(b"current", 2, &encoded).is_none());
        assert!(decoded_passed(b"current", 3, &encoded[..10]).is_none());
        encoded[0] ^= 1;
        assert!(decoded_passed(b"current", 3, &encoded).is_none());
        let unordered = PassedRecords::from([(2,vec![22]),(1,vec![11])]);
        let bytes = encoded_passed(b"current", 3, &unordered).unwrap();
        assert!(decoded_passed(b"current", 3, &bytes).is_none());
    }

    #[test]
    fn late_enrolment_requires_the_original_wallet_record_and_durable_write() {
        use usdmd_node::canon_carrier_core::{Anchor, EPOCH};
        let at = EPOCH as u64;
        let end = usdmd_node::canon_chain::to_lanes(&usdmd_node::canon_chain::genesis());
        let entry = empty_entry(1);
        let mut c = CanonCarrier::starting_at(end, at);
        c.slots[0] = entry;
        let a = Anchor { carrier: vec![1], end, next_index: at, f_end: vec![true],
            keeper: [1; 32], keepers: vec![], proven: true };
        let refuses = |mut list: CanonCarrier, after: Anchor| {
            let before = postcard::to_allocvec(&list).unwrap();
            assert!(!attach_enrolment(std::slice::from_mut(&mut list), entry, after));
            assert_eq!(before, postcard::to_allocvec(&list).unwrap());
        };
        let mut spent = c.clone();
        spent.slots[0] = empty_entry(0);
        refuses(spent, a.clone());
        let mut replaced = c.clone();
        replaced.slots[0] = empty_entry(2);
        refuses(replaced, a.clone());
        refuses(c.clone(), Anchor { next_index: at * 2, ..a.clone() });
        refuses(c.clone(), Anchor { end: { let mut other = end; other.swap(0, 1); assert_ne!(other, end); other }, ..a.clone() });
        refuses(c.clone(), Anchor { proven: false, ..a.clone() });
        refuses(c.clone(), Anchor { f_end: vec![false], ..a.clone() });
        refuses(c.clone(), Anchor { carrier: Vec::new(), ..a.clone() });
        let mut newer = c.clone();
        newer.next_index = at * 3;
        newer.anchor = Some(Anchor { proven: false, next_index: at * 2, ..a.clone() });
        refuses(newer, a.clone());
        let mut proven = c.clone();
        proven.anchor = Some(a.clone());
        refuses(proven, a.clone());

        // Local state avoids racing a concurrent wallet test.
        let dir = std::env::temp_dir().join(format!("musd-callback-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("wallet.bin");
        let mut lists = vec![c];
        let finish = |active: &std::path::Path, lists: &mut Vec<CanonCarrier>| {
            finish_enrolment_in_pass(Some(active), Some(&path), lists, entry, a.clone())
        };
        assert!(!finish(&dir.join("other.bin"), &mut lists).unwrap());
        assert!(!path.exists() && lists[0].anchor.is_none());
        let tmp = path.with_extension("carrier-tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert!(finish(&path, &mut lists).is_err());
        assert!(!path.exists() && lists[0].anchor.is_none());
        std::fs::remove_dir(tmp).unwrap();
        assert!(finish(&path, &mut lists).unwrap());
        assert!(lists[0].anchor.as_ref().unwrap().proven);
        assert_eq!(std::fs::read(path).unwrap(), postcard::to_allocvec(&lists).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn offline_rejoin_requires_one_common_close_for_every_held_note() {
        use usdmd_node::canon_carrier_core::{Anchor, EPOCH};
        let at = EPOCH as u64;
        let end = usdmd_node::canon_chain::to_lanes(&usdmd_node::canon_chain::genesis());
        let template = CanonCarrier::starting_at(end, at);
        let mut note = template.clone();
        note.slots[0] = empty_entry(1);
        // Only test dispatch and agreement. No proof is decoded by this pin.
        note.anchor = Some(Anchor {
            carrier: vec![], end, next_index: at, f_end: vec![true],
            keeper: [1; 32], keepers: vec![], proven: true,
        });
        let mut lists = vec![template.clone(), note.clone()];
        let mut calls = 0;
        let at_close = |mut c: CanonCarrier, multiple| {
            c.next_index = multiple * at;
            c
        };
        let agreed = keeper_close(&mut lists, at, true, |c| {
            calls += 1;
            std::iter::once(at_close(c, 4))
        }, |_, _| true);
        assert_eq!(agreed, Some(Some((end, 4 * at))));
        assert_eq!(calls, 1);
        let mut two = vec![note.clone(), note.clone()];
        let mut n = 1u64;
        assert!(keeper_close(&mut two, at, true, |c| {
            n += 1;
            std::iter::once(at_close(c, n))
        }, |_, _| true).is_none());
        assert!(two.iter().all(|c| c.next_index == at));
        let mut sides = [vec![2, 5, 4], vec![4, 3]].into_iter();
        let common = keeper_close(&mut two, at, true, |c| {
            sides.next().unwrap().into_iter().map(move |i| at_close(c.clone(), i))
        }, |_, n| n > 3 * at);
        assert_eq!(common, Some(Some((end, 4 * at))));
        assert!(two.iter().all(|c| c.next_index == 4 * at));
        assert!(keeper_close(&mut [note.clone()], at, true, |_| std::iter::empty(), |_, _| true).is_none());
        assert!(keeper_close(&mut [note.clone()], at, true, std::iter::once, |_, _| true).is_none());
        note.anchor = None;
        assert!(keeper_close(&mut [template, note], at, true, std::iter::once, |_, _| true).is_none());
    }

    #[test]
    fn a_follow_page_keeps_its_overlap_and_publishes_each_close() {
        let epoch = usdmd_node::canon_carrier_core::EPOCH as u64;
        for from in 0..3 * epoch {
            let overlap = u64::from(from != 0);
            let count = page_through_close(from) as u64;
            assert!(count > overlap && count <= 64);
            let after = from + count - overlap;
            assert_eq!(from / epoch, (after - 1) / epoch);
            assert!(count == 64 || after % epoch == 0);
        }
        // This page used to cover indices 510..=573, missing the
        // enrollment opportunity after index 511.
        assert_eq!(page_through_close(epoch - 1), 2);
        assert_eq!(page_through_close(epoch), 64);
    }

    /// ⛔⛔ A-F171 LATE-FOUND pin (Claude, 2026-12-17; netsim `restart` T1.6 on 2eb4ee84): a held note no list made whose leaf sits
    /// in a record the carrier passed (under its closed position) is found, and only that note: one whose record is in the open
    /// epoch, one already made, and one whose record no ring holds (an earlier process, or past the window) are not. The ring keeps
    /// the window only and a re-read record replaces the stream above it. RED before the fix: the restored change of T1.6 stays
    /// pending (`confirming_atomic` 2199900000) because nothing looks behind the carrier.
    /// TWO-PARTY-REVIEWED: this pin decides one wallet's own carrier state (its lists and the records it absorbed), which crosses no
    /// boundary; the second party is the newly joined node serving `/canon/records` to the restored wallet, and that crossing is the
    /// netsim `restart` check T1.6 (two nodes, the joiner's serve, the restore in its own process, the balance settled).
    #[test]
    fn a_note_registered_after_the_carrier_passed_its_making_record_is_found_behind_it() {
        use usdmd_node::canon_carrier_core::EPOCH;
        let closed = 2 * EPOCH as u64; // two epochs closed: records 0..1024 passed
        let end = usdmd_node::canon_chain::to_lanes(&usdmd_node::canon_chain::genesis());
        // the ring as the follow files it: ascending, the records the carrier absorbed (only the ones this pin names)
        let mut ring = std::collections::VecDeque::new();
        pass_record(&mut ring, 300, &rec(300).leaves);
        pass_record(&mut ring, 469, &rec(469).leaves);
        pass_record(&mut ring, 1000, &rec(1000).leaves);
        pass_record(&mut ring, closed + 5, &rec(closed + 5).leaves);
        let note = |made_at: u64, k: u64| -> Entry { (held(k), rec(made_at).leaves[7], Fa4::from_u32(0)) };
        let mut c = CanonCarrier::starting_at(end, closed);
        // the late change: made at record 469, registered after the carrier closed through 1024
        c.pending.push(note(469, 1));
        assert_eq!(late_made(std::slice::from_ref(&c), &ring), Some((469, 1)), "⛔ a note made behind the carrier is not found");
        // A late note still asks for re-enrolment after a process restart.
        // Reopening the hints alone cannot make it spendable.
        let image = postcard::to_allocvec(&c).unwrap();
        let hints = encoded_passed(&image, closed, &ring).unwrap();
        let reopened = decoded_passed(&image, closed, &hints).unwrap();
        assert_eq!(late_made(std::slice::from_ref(&c), &reopened), Some((469, 1)));
        assert!(!made_in(std::slice::from_ref(&c), &c.pending[0]));
        // a second late note: the lowest record is named, both are counted
        c.pending.push(note(300, 2));
        assert_eq!(late_made(std::slice::from_ref(&c), &ring), Some((300, 2)));
        // the normal receive: its record is in the open epoch (at or past `closed`), which closes over it
        let mut open = CanonCarrier::starting_at(end, closed);
        open.pending.push(note(closed + 5, 3));
        assert_eq!(late_made(std::slice::from_ref(&open), &ring), None, "a note in the open epoch is not late");
        // a note already made (its slot and F bit) is never late, even though its record is behind
        let mut made = CanonCarrier::starting_at(end, closed);
        made.slots[0] = note(469, 4);
        made.f_end[0] = true;
        assert_eq!(late_made(std::slice::from_ref(&made), &ring), None, "a made note is not late");
        // a held slot WITHOUT its F bit is not made: late like a pending one
        made.f_end[0] = false;
        assert_eq!(late_made(std::slice::from_ref(&made), &ring), Some((469, 1)));
        // a ring that never held the record (a reloaded process, a reset) finds nothing
        assert_eq!(late_made(std::slice::from_ref(&c), &std::collections::VecDeque::new()), None);
        // ⛔ NEVER DISCARD A PROVEN SLOT (Codex 03:05): a start again must make every held note again. The floor is the lowest
        // record of a made or late note; a pending note ahead is not counted; a made note no ring holds refuses the start again.
        assert_eq!(remake_floor(std::slice::from_ref(&c), &ring), Some(300));
        let mut both = CanonCarrier::starting_at(end, closed);
        both.slots[0] = note(1000, 5);
        both.f_end[0] = true;
        both.pending.push(note(469, 6));
        both.pending.push(note(closed + 5, 7));
        assert_eq!(late_made(std::slice::from_ref(&both), &ring), Some((469, 1)));
        assert_eq!(remake_floor(std::slice::from_ref(&both), &ring), Some(469));
        // Each wallet list holds a single slot. Use a second list for the earlier credit.
        let mut earlier = CanonCarrier::starting_at(end, closed);
        earlier.slots[0] = note(700, 8);
        earlier.f_end[0] = true;
        assert_eq!(remake_floor(&[both.clone(), earlier], &ring), None,
            "a start again would drop a proven slot it cannot make again");
        // the start the window gives: record 0 while it holds the first record (exact), else after its first close plus one EPOCH
        let ep = EPOCH as u64;
        assert_eq!((restart_floor(-1), restart_floor(0)), (0, 0));
        let at = |i: u64| restart_floor(i64::try_from(i).expect("a record index"));
        assert_eq!((at(1), at(ep - 1), at(ep)), (2 * ep, 2 * ep, 3 * ep));
        // T1.6: the joined node still serves record 0, so the floor 469 is above the start and the start again runs; a window slid
        // to 600 would start at 1024 (margin to 1536), above 469, so the lists are kept and nothing proven is dropped
        assert!(remake_floor(std::slice::from_ref(&both), &ring).is_some_and(|f| f >= restart_floor(0)));
        assert!(remake_floor(std::slice::from_ref(&both), &ring).is_some_and(|f| f < restart_floor(600)));
        // a re-read at 469 (a rewind) replaces 469 and drops every record above it
        pass_record(&mut ring, 469, &rec(469).leaves);
        assert_eq!(ring.iter().map(|r| r.0).collect::<Vec<_>>(), vec![300, 469]);
        // the ring keeps the window only: one record in, at most the oldest out
        let mut window = std::collections::VecDeque::new();
        let leaf = [lanes(1)];
        for i in 0..(PASSED_FIXED_RECORDS as u64 + 10) {
            pass_record(&mut window, i, &leaf);
        }
        assert_eq!(window.len(), PASSED_FIXED_RECORDS);
        assert_eq!(window.front().map(|r| r.0), Some(10));
    }

    /// The production record: a full cover of tags.
    const TAGS_PER_RECORD: usize = 256;

    #[test]
    fn an_incomplete_record_page_cannot_advance_finality() {
        let page = serde_json::json!({"status":"OK","next":515,"settled":513,"close_settled":510});
        assert_eq!(record_bounds(&page).ok(), Some((513, 513, 510)));
        let mut open = page.clone();
        open["spend_ready"] = serde_json::json!(515);
        assert_eq!(record_bounds(&open).ok(), Some((515, 513, 510)));
        for bad in [serde_json::json!(512), serde_json::json!(516), serde_json::Value::Null] {
            open["spend_ready"] = bad;
            assert!(record_bounds(&open).is_err());
        }
        for key in ["settled", "next", "close_settled", "status"] {
            let mut bad = page.clone();
            bad[key] = serde_json::Value::Null;
            assert!(record_bounds(&bad).is_err());
        }
        let old = serde_json::json!({"status":"OK","next":515,"settled":513});
        assert_eq!(record_bounds(&old).ok(), Some((513, 513, 0)));
        for (field, value) in [("settled", 516), ("close_settled", 514)] {
            let mut bad = page.clone();
            bad[field] = serde_json::json!(value);
            assert!(record_bounds(&bad).is_err());
        }
    }

    #[test]
    fn reversible_credit_never_closes_an_epoch_or_resolves_a_send() {
        let end = usdmd_node::canon_carrier_core::EPOCH as u64;
        assert!(follow_record(7, 9, 7, 0, true));
        assert!(!follow_record(7, 9, 7, 0, false));
        assert!(!follow_record(9, 9, 7, 0, true));
        assert!(!follow_record(end - 1, end, end - 1, 0, true));
        assert!(follow_record(end - 1, end, end, 0, true));
        assert!(!follow_record(end - 1, end, end, 0, false));
        let mut c = CanonCarrier::starting_at(lanes(0), 0);
        for i in 0..3 {
            c.absorb(i, &rec(i)).expect("consecutive");
        }
        assert!(receipt_prefix(c.clone(), 0).is_none());
        let prefix = receipt_prefix(c.clone(), 2).expect("two settled records");
        assert_eq!(prefix.iter().map(|r| r.index).collect::<Vec<_>>(), vec![0, 1]);
        let bytes = postcard::to_allocvec(&c).expect("save");
        let read: CanonCarrier = postcard::from_bytes(&bytes).expect("load");
        assert!(read.buffer.is_empty(), "the open tail must be read again on restart");
    }

    #[test]
    fn a_refolded_open_credit_needs_its_new_leaf_and_leaves_no_late_hint() {
        let mut ring = std::collections::VecDeque::new();
        let mut c = CanonCarrier::starting_at(lanes(0), 0);
        c.carrier = Some(vec![1]);
        let note = (held(7), rec(1).leaves[7], Fa4::from_u32(0));
        c.pending.push(note);
        for i in 0..2 {
            c.absorb(i, &rec(i)).expect("original prefix");
            pass_record(&mut ring, i, &rec(i).leaves);
        }
        assert!(made_in(std::slice::from_ref(&c), &note));
        c.buffer.retain(|r| r.index < 1);
        assert!(!made_in(std::slice::from_ref(&c), &note));
        let mut replacement = rec(1);
        replacement.leaves[7] = lanes(91_777);
        c.absorb(1, &replacement).expect("replacement");
        pass_record(&mut ring, 1, &replacement.leaves);
        assert!(!made_in(std::slice::from_ref(&c), &note));
        let mut fork = c.clone();
        std::sync::Arc::make_mut(&mut fork.buffer[1]).leaves[7] = note.1;
        assert!(!made_in(&[c.clone(), c.clone()], &note));
        assert!(made_in(&[c.clone(), fork.clone()], &note));
        fork.carrier = None;
        assert!(!made_in(&[c.clone(), fork.clone()], &note));
        assert!(!made_in(&[fork, c.clone()], &note));
        assert!(!ring.back().expect("replacement").1.contains(&leaf_print(&note.1)));
        let mut moved = rec(2);
        moved.leaves[9] = note.1;
        c.absorb(2, &moved).expect("relocated note");
        pass_record(&mut ring, 2, &moved.leaves);
        assert!(made_in(std::slice::from_ref(&c), &note));
        assert!(late_made(&[c], &ring).is_none());
    }

    #[test]
    fn an_open_payment_page_must_match_before_installation() {
        use usdmd_node::canon_chain::{genesis, to_lanes};
        let mut c = CanonCarrier::starting_at(to_lanes(&genesis()), 0);
        for i in 0..17 {
            c.absorb(i, &rec(i)).expect("in-order record");
            if matches!(i, 0 | 14 | 15 | 16) {
                let end = c.open_end().expect("valid open record");
                assert!(check_page_end(&c, end).is_ok());
                let mut changed = c.clone();
                std::sync::Arc::make_mut(&mut changed.buffer[i as usize]).leaves[0] = lanes(99_999);
                assert!(check_page_end(&changed, end).is_err());
                assert!(check_page_end(&c, c.end).is_err());
            }
        }
    }

    #[test]
    fn payment_tip_retries_only_explicit_busy_pages_before_submission() {
        let query = serde_json::json!({"from":u64::MAX,"count":1});
        let busy = (503, r#"{"status":"BUSY","reason":"CANON_UPDATING"}"#.to_owned());
        let ok = (200, r#"{"status":"OK","next":277,"records":[]}"#.to_owned());
        let check = |script: Vec<(u16, String)>, expected: Option<u64>| {
            let count = script.len();
            let (url, seen) = crate::db284_spend_evidence_tests::recorder(script);
            let result = record_page(&ureq::Agent::new(), &url, query.clone());
            assert_eq!(result.as_ref().ok().and_then(|v| v["next"].as_u64()), expected);
            assert_eq!(result.is_ok(), expected.is_some());
            let calls = seen.lock().unwrap();
            assert_eq!(calls.len(), count);
            for (path, body) in calls.iter() {
                assert_eq!(path, "/canon/records");
                assert_eq!(serde_json::from_str::<serde_json::Value>(body).unwrap(), query);
            }
        };
        check(vec![busy.clone(), busy.clone(), ok.clone()], Some(277));
        check(vec![ok], Some(277));
        check(vec![busy.clone(); 5], None);
        check(vec![busy.clone(), (503, r#"{"status":"ERROR","reason":"CANON_UNAVAILABLE"}"#.into())], None);
        check(vec![busy.clone(), (503, " ".repeat(257))], None);
        check(vec![busy, (200, r#"{"status":"BUSY","next":277}"#.into())], None);
    }

    #[test]
    fn an_accepted_send_needs_the_wallets_matching_settled_record() {
        use usdmd_node::canon_chain::{digest_bytes, genesis, of_lanes, tag_lanes, to_lanes};
        let tag = usdmd_node::spend_frontier::leaf_to_cm_bytes(of_lanes(&lanes(99_998)));
        let mut c = CanonCarrier::starting_at(to_lanes(&genesis()), 0);
        let mut record = rec(0);
        record.tags[0] = tag_lanes(&tag);
        c.absorb(0, &record).expect("wallet follows the record");
        let end = hex::encode(digest_bytes(&of_lanes(&c.open_end().expect("local record end"))));
        let page = serde_json::json!({"status":"OK","settled":1,"next":1,"records":[{"i":0,"end":end}]});
        let (base, seen) = crate::db284_spend_evidence_tests::recorder(vec![(200, page.to_string())]);
        let prior = CANON.lock().unwrap().replace(vec![c]);
        let cm = |i: usize| usdmd_node::spend_frontier::leaf_to_cm_bytes(of_lanes(&record.leaves[i]));
        let row = crate::db279_own_log_tests::sent_row(base, tag, cm(0), cm(1));
        assert!(crate::admitted_send(&row, std::slice::from_ref(&record)));
        let rows = vec![row.clone()];
        let out = crate::sent_rows_spent_at_submit_node(&ureq::Agent::new(), &rows);
        // The node was replacing its records. Only an independently validated
        // answer for this same cursor can establish receipt after that interval.
        let busy = (503, r#"{"status":"BUSY","reason":"CANON_UPDATING"}"#.to_owned());
        let ask = |script| {
            let (url, requests) = crate::db284_spend_evidence_tests::recorder(script);
            let accepted = settled_records(&ureq::Agent::new(), &url).is_some();
            let requests = requests.lock().unwrap();
            let identical = requests.iter().all(|(path, body)| {
                path == "/canon/records" && serde_json::from_str::<serde_json::Value>(body).ok()
                    == Some(serde_json::json!({"from": 0, "count": 64}))
            });
            (accepted, requests.len(), identical)
        };
        let later = ask(vec![busy.clone(), (200, page.to_string())]);
        let mut changed = page.clone();
        changed["records"][0]["end"] = serde_json::json!(hex::encode([0; 32]));
        let rewound = ask(vec![busy.clone(), (200, changed.to_string())]);
        let still_busy = ask(vec![busy.clone(), busy]);
        let unavailable = ask(vec![(503, r#"{"status":"ERROR","reason":"CANON_UNAVAILABLE"}"#.into())]);
        let mut results = Vec::new();
        for field in ["end", "settled", "index", "missing"] {
            let mut bad = page.clone();
            match field {
                "end" => bad["records"][0]["end"] = serde_json::json!(hex::encode([0; 32])),
                "settled" => bad["settled"] = serde_json::json!(0),
                "index" => bad["records"][0]["i"] = serde_json::json!(1),
                _ => bad["records"] = serde_json::json!([]),
            }
            let (url, _) = crate::db284_spend_evidence_tests::recorder(vec![(200, bad.to_string())]);
            results.push(settled_records(&ureq::Agent::new(), &url).is_none());
        }
        *CANON.lock().unwrap() = prior;
        assert_eq!(results, vec![true; 4], "no certification from an inconsistent or provisional prefix");
        assert_eq!(later, (true, 2, true), "a busy fold must not discard a subsequently verified receipt");
        assert_eq!(rewound, (false, 2, true), "a changed prefix remains unverified");
        assert_eq!(still_busy, (false, 2, true), "a busy response never establishes a receipt");
        assert_eq!(unavailable, (false, 1, true), "a failed node is not a temporary fold");
        assert_eq!(out, vec![Some(false)], "payer sees the admitted tag from the settled carrier");
        let calls = seen.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "/canon/records");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&calls[0].1).unwrap(), serde_json::json!({"from":0, "count":64}));
        let mut bad = row.clone();
        bad.recipient_cm = cm(2);
        let mut conflict = record.clone();
        let _ = conflict.leaves.remove(2);
        assert!(!crate::admitted_send(&bad, &[conflict]));
        let mut bad = row.clone();
        bad.published_tag = [3; 32];
        assert!(!crate::admitted_send(&bad, std::slice::from_ref(&record)));
        bad.published_tag = [0xff; 32];
        let mut noncanonical = record.clone();
        noncanonical.tags[0] = tag_lanes(&bad.published_tag);
        assert!(!crate::admitted_send(&bad, &[noncanonical]), "a hashed fallback is no epoch tag");
        // Even the compatibility reader's alternate byte forms are not the original receipt.
        for field in ["tag", "payment", "change"] {
            let mut alternate = row.clone();
            match field {
                "tag" => alternate.published_tag[31] ^= 1,
                "payment" => alternate.recipient_cm[31] ^= 1,
                _ => {
                    let mut cm = cm(1);
                    cm[31] ^= 1;
                    alternate.change_cm_hex = hex::encode(cm);
                }
            }
            assert!(!crate::admitted_send(&alternate, std::slice::from_ref(&record)), "alternate {field}");
        }
        let mut bad = row.clone();
        bad.dropped = true;
        assert_eq!(crate::sent_rows_spent_at_submit_node(&ureq::Agent::new(), &[bad]), vec![None]);
        let mut bad = row.clone();
        bad.in_cms_hex.push(hex::encode([5; 32]));
        assert_eq!(crate::sent_rows_spent_at_submit_node(&ureq::Agent::new(), &[bad]), vec![None]);
        let mut bad = row.clone();
        bad.change_cm_hex = hex::encode([11; 32]);
        assert!(!crate::admitted_send(&bad, std::slice::from_ref(&record)));
        let mut other = rec(1);
        other.tags[0] = tag_lanes(&tag);
        let _ = record.tags.remove(0);
        assert!(!crate::admitted_send(&row, &[record, other]));
    }

    #[test]
    fn spent_snapshot_checks_all_epochs_and_keeps_distinct_same_index_records() {
        use usdmd_node::canon_chain::{digest_bytes, of_lanes, tag_lanes};
        let nf = |i| digest_bytes(&of_lanes(&held(i)));
        let entry = |i| (tag_lanes(&nf(i)), lanes(i), Fa4::from_u32(7));
        let tag = |i, e| usdm_agg::absence_ssa::bucketed_lanes(&usdm_agg::epoch_tag::tag_lanes(&entry(i).0, e), entry(i).2);
        let mut a = CanonCarrier::starting_at(lanes(1), 0);
        a.slots.push(entry(1));
        a.pending.push(entry(2));
        a.buffer.push(std::sync::Arc::new(SpanRecord { index: 0, tags: vec![tag(1, 1), tag(3, 0)], leaves: vec![] }));
        let mut b = a.clone();
        b.next_index = usdmd_node::canon_carrier_core::EPOCH as u64;
        let mut c = a.clone();
        std::sync::Arc::make_mut(&mut c.buffer[0]).tags = vec![tag(2, 0)];
        let want = [nf(1), nf(2), nf(3), nf(4)];
        let one = spend_snapshot(&[a.clone(), a.clone()]);
        assert_eq!(one.epochs[&0].len(), 1);
        assert!(one.spent(&want, &[]).is_empty());
        let all = spend_snapshot(&[a, b, c]);
        assert_eq!(all.spent(&want, &[entry(4)]), [nf(1), nf(2), nf(4)].into_iter().collect());
    }

    fn lanes(seed: u64) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u32(((seed.wrapping_mul(0x9E37_79B9).wrapping_add(i as u64 * 7919 + 1)) % 2_130_706_433) as u32))
    }
    /// A held note's nullifier: seeds far past every tag a record lays, so a list's nullifier is never one of the span's tags.
    fn held(s: u64) -> Lanes {
        lanes(7_000_000_000 + s)
    }
    /// Record `i` at the production shape (256 tags, 256 leaves), seeded apart.
    fn rec(i: u64) -> SpanRecord {
        SpanRecord {
            index: i,
            tags: (0..TAGS_PER_RECORD as u64).map(|t| lanes(i * 1_000_000 + t + 1)).collect(),
            leaves: (0..REC_LEAVES as u64).map(|t| lanes(i * 1_000_000 + 500_000 + t)).collect(),
        }
    }

    /// ⛔⛔ PREPARED-ON-DISK pin (lane o1, 2026-12-01): a TAKEN prepared spend never comes back from the record (its blind serves one
    /// send, DB-363), the untaken ones do (a reopened wallet sends without proving), a reloaded entry is not staged, and a spend whose
    /// removal cannot be written is not used. RED on the old take: a removal kept in memory leaves the record whole (the CALIBRATION).
    /// TWO-PARTY-REVIEWED: the record crosses no boundary between parties — its only reader is this same wallet after its own restart,
    /// which `read_prepared` on the written file plays here; the node sees the wrapper only at the send, through the door every spend
    /// meets (the run's `pay` reopen-then-send is the cross-process proof).
    #[test]
    fn prepared_on_disk_a_taken_spend_never_reloads_and_the_untaken_ones_do() {
        let dir = std::env::temp_dir().join(format!("prepared-pin-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("w.prepared");
        let d = |x: u64| -> Digest4 { core::array::from_fn(|i| x + i as u64) };
        let mk = |s: u64| Prepared {
            note: entry_of(d(100 + s), d(200 + s), 0),
            epoch: 3,
            blind: d(300 + s),
            wrapper: usdmd_node::nf_sparse::CanonAbsence { proof: vec![s as u8; 16], epoch: 3, ..Default::default() },
            staged: Some([s as u8; 32]),
            dummy: None,
        };
        let e0 = entry_of(d(100), d(200), 0);
        let mut list = vec![mk(0), mk(1)];
        write_prepared(&path, &list).expect("the record writes");
        let mut mem = list.clone();
        mem.retain(|p| !same(&p.note, &e0)); // the old take: removed in memory only
        assert_eq!(read_prepared(&path).len(), 2, "CALIBRATION: a removal kept in memory leaves the taken blind in the record");
        let taken = take_from(&mut list, &e0, Some(&path)).expect("the prepared spend is taken");
        assert_eq!(taken.blind, d(300), "the taken entry carries its own blind");
        let reloaded = read_prepared(&path);
        assert_eq!(reloaded.len(), 1, "⛔ a taken blind came back on reload: it could serve two sends");
        assert!(!reloaded.iter().any(|p| same(&p.note, &e0)), "⛔ the taken note's spend is still in the record");
        assert!(reloaded.iter().all(|p| p.staged.is_none()), "a reloaded entry is not staged (the node's stage may be gone)");
        let mut again = reloaded;
        assert!(take_from(&mut again, &e0, Some(&path)).is_none(), "⛔ a taken spend was taken twice");
        let unwritable = dir.join("no-such-folder").join("w.prepared");
        let mut l2 = vec![mk(5)];
        assert!(take_from(&mut l2, &entry_of(d(105), d(205), 0), Some(&unwritable)).is_none(), "⛔ a spend was used although its removal did not write");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ⭐ C1 (B1): two wallets follow three production spans; A is made in span 0, B in span 1; B refuses to spend before its
    /// span closes; each spends by a wrapper the door accepts at the node's shape and the carrier's end; the span that carries
    /// A's spend is followed after A's slot leaves; a skipped record and a carrier started off a span's first record are
    /// refused.
    #[test]
    fn c1_the_wallet_follows_whole_spans_and_spends_each_note() {
        let span = EPOCH_FIXED_RECORDS as u64;
        let mut rs: Vec<SpanRecord> = (0..3 * span).map(rec).collect();
        let a = (held(71), rs[1].leaves[3], <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO);
        let b = (held(72), rs[span as usize + 3].leaves[8], <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO);
        // span 2 carries A's spend: ⭐ B4 a record files A's EPOCH TAG for its epoch (2), never A's private nullifier
        rs[2 * span as usize + 5].tags[0] = usdm_agg::epoch_tag::tag_lanes(&a.0, 2);
        let g = lanes(1);
        let mut ca = CanonCarrier::starting_at(g, 0);
        let mut cb = CanonCarrier::starting_at(g, 0);
        ca.pending = vec![a];
        cb.pending = vec![b];
        for r in rs.iter().take(2 * span as usize) {
            ca.absorb(r.index, r).expect("each record follows");
            cb.absorb(r.index, r).expect("each record follows");
            if r.index == span + 3 {
                assert!(cb.spend(0, held(41)).is_err(), "B is not spendable before its span closes");
            }
        }
        for (j, (c, (nf, leaf, _))) in [(&ca, a), (&cb, b)].into_iter().enumerate() {
            let blind = held(50 + j as u64);
            let (w, end, _now, r, epoch) = c.spend(0, blind).expect("the note spends");
            assert_eq!(epoch, 2, "a carrier over two whole epochs opens the third");
            // ⭐ B4: the leaf commitment binds the note's own private nullifier; the wrapper states `(lc, end, R)`
            let lc = usdm_agg::absence_ssa::leaf_commit(&leaf, &nf, &blind);
            assert!(usdm_agg::absence_u::verify_spend(&w, usdmd_node::canon_chain::SPEND_SHAPE, &lc, &end, &r, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO), "the door accepts note {j}'s spend");
        }
        for r in rs.iter().skip(2 * span as usize) {
            ca.absorb(r.index, r).expect("the span carrying A's spend follows once A's slot has left");
        }
        assert!(!ca.slots.contains(&a), "A left the list");
        assert!(ca.absorb(3 * span + 2, &rec(3 * span + 2)).is_err(), "a skipped record is refused");
        let mut off = CanonCarrier::starting_at(g, 3);
        assert!(off.absorb(3, &rec(3)).is_err(), "a carrier started off a span's first record is refused");
    }

    /// ⭐⭐ ONE-POINT LEGS pin (lane eco, 2026-12-08; A-F272, lap 19f ui-live-send-asset on 069c70a8b: "the fee stamp's wrapper names
    /// another chain end than the payment's"): an asset payment's token note held since epoch 0 (list A) and its fee stamp made in the
    /// open epoch 1 (list B) are proven by `pick_legs` + `prove_legs` at ONE point — same end, now, root, epoch and anchor, the pair the
    /// node reads as one payment (`canon_chain::canon_payment_legs`) — and each wrapper verifies at it. CONTROL: each leg's own statement
    /// (`spend_note`, the path that stood) states two different points. A leg in no list is `Ok(None)` (the caller's per-leg path), and
    /// legs this process's carrier does not hold never form a payment through `payment_legs_at`.
    /// TWO-PARTY-REVIEWED: two lists built independently from one record stream; the cross-node claim (the node's door admits the
    /// pair) is ui-live-send-asset on real nodes.
    #[test]
    fn af272_an_asset_payments_held_note_and_fresh_stamp_are_proven_at_one_point() {
        let span = EPOCH_FIXED_RECORDS as u64;
        let rs: Vec<SpanRecord> = (0..span + 6).map(rec).collect();
        let zero = <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO;
        let a = (held(171), rs[1].leaves[3], zero); // the token note: made in epoch 0
        let b = (held(172), rs[span as usize + 3].leaves[8], zero); // the fee stamp: made in the open epoch 1
        let g = lanes(1);
        let mut ca = CanonCarrier::starting_at(g, 0);
        let mut cb = CanonCarrier::starting_at(g, 0);
        ca.pending = vec![a];
        cb.pending = vec![b];
        for r in &rs {
            ca.absorb(r.index, r).expect("list A follows");
            cb.absorb(r.index, r).expect("list B follows");
        }
        let ol = usdmd_node::canon_chain::of_lanes;
        let legs = [(ol(&a.0), ol(&a.1), ol(&held(150))), (ol(&b.0), ol(&b.1), ol(&held(151)))];
        let win = usdmd_node::canon_carrier_core::WindowAnchor::default();
        let (_, ea, na, ra, _) = ca.spend_note(a, held(150), &win).expect("CONTROL: A's own statement proves");
        let (_, eb, nb, rb, _) = cb.spend_note(b, held(151), &win).expect("CONTROL: B's own statement proves");
        assert!((ea, na, ra) != (eb, nb, rb), "CALIBRATION (the measured defect): the held note and the fresh stamp stated alone agree");
        let lists = vec![ca, cb];
        let picked = pick_legs(&lists, &legs).expect("the legs are read").expect("⛔ both legs are in this wallet's lists");
        let [la, lb] = prove_legs(picked, legs, 1).expect("⛔ ONE-POINT LEGS: the payment's two legs were not proven at one point");
        assert_eq!((la.end, la.now, la.r, la.epoch, la.window_of), (lb.end, lb.now, lb.r, lb.epoch, lb.window_of), "⛔ the node would read no payment");
        let tl = usdmd_node::canon_chain::to_lanes;
        for (w, nf, leaf, blind) in [(&la, a.0, a.1, held(150)), (&lb, b.0, b.1, held(151))] {
            let lc = usdm_agg::absence_ssa::leaf_commit(&leaf, &nf, &blind);
            assert_eq!(tl(&w.lc), lc, "⛔ a leg states another leaf commitment than its note's");
            assert!(usdm_agg::absence_u::verify_spend(&w.proof, usdmd_node::canon_chain::SPEND_SHAPE, &lc, &tl(&w.end), &tl(&w.r), zero), "⛔ a leg does not verify at the payment's point");
        }
        let stranger = [(ol(&held(901)), ol(&held(902)), ol(&held(903))), legs[1]];
        assert!(pick_legs(&lists, &stranger).expect("read").is_none(), "⛔ a leg in no list was picked");
        assert!(!matches!(payment_legs_at(stranger, 1), Ok(Some(_))), "⛔ legs this process's carrier does not hold formed a payment");
    }

    /// ⭐⭐ A-F223 CONFLICTED pin (lane o1, 2026-12-05; docs/A-F223-CONFLICTED-NOTE-DEEP-AUDIT-20261205.md): a registered note whose
    /// window output the node serves DEAD is filed conflicted and does not stand; a window that no longer holds it keeps the verdict;
    /// the window serving it alive again removes it; a record that makes it overrides the mark; a dead output that is not this
    /// wallet's is never filed.
    /// CONTROL (the code before, 2946c1eeb): the window's outputs installed as the old follow installed them (dead included) stand
    /// the note as a SLOT — the phantom eco's lap 3 measured (the loser shown 2.5 USDm spendable while the winner was final).
    /// TWO-PARTY-REVIEWED: the second party is the node's `/canon/window` `dead` (its own pin, `window_block_dead_outputs`); the cross-node
    /// proof is the real-node `double-spend` check judged by FINAL.
    #[test]
    fn af223_a_note_whose_payment_lost_is_conflicted_and_never_stands() {
        let span = EPOCH_FIXED_RECORDS as u64;
        let leaf = lanes(9_000_001); // the losing payment's output: in no record
        let other = lanes(9_000_002); // a window output that is not this wallet's
        let e = (held(81), leaf, Fa4::ZERO);
        let mut c = CanonCarrier::starting_at(lanes(1), 0);
        c.pending = vec![e];
        for r in (0..span).map(rec) {
            c.absorb(r.index, &r).expect("the span follows");
        }
        assert!(c.carrier.is_some(), "CALIBRATION: a proven carrier (the window half stands only beside one)");
        let mut lists = vec![c];
        // ⛔⛔ A-F228 (2026-12-06): a window output served ALIVE no longer stands either — only a record makes a note money (the
        // T4 window spend named X0's window and lost at its fold once any output there was dead). Before A-F228 this arm read Slot:
        // the CONTROL that is red on 2946c1eeb..ec48a8c6f (`standing_in` stood `in_window`).
        *WINDOW_OUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = vec![leaf, other];
        assert_ne!(standing_in(&lists, &e), Standing::Slot, "⛔ A-F228: an output of the unfolded window stood as money before a record made it");
        // the window serves the output dead: filed, and it no longer stands
        let mut set: Vec<Entry> = Vec::new();
        conflicted_after_window(&mut set, &lists, &[other], &[leaf]);
        *WINDOW_OUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = vec![other];
        assert_ne!(standing_in(&lists, &e), Standing::Slot, "⛔ A-F223: a note whose payment lost still stands as money");
        assert!(conflicted_in(&set, &lists, &e), "⛔ A-F223: a note whose payment lost is not filed conflicted");
        // a dead output that is not this wallet's is never filed
        let mut set2: Vec<Entry> = Vec::new();
        conflicted_after_window(&mut set2, &lists, &[], &[other]);
        assert!(set2.is_empty(), "⛔ A-F223: another person's lost output was filed in this wallet");
        // its block left the window: the verdict stays (only a record or a live window changes it)
        conflicted_after_window(&mut set, &lists, &[], &[]);
        assert!(conflicted_in(&set, &lists, &e), "⛔ A-F223: the verdict was forgotten when the block left the window");
        // a reorg revives the payment: the window serves it alive, the mark goes
        conflicted_after_window(&mut set, &lists, &[leaf], &[]);
        assert!(!conflicted_in(&set, &lists, &e), "⛔ A-F223: a payment the window serves alive again is still conflicted");
        // filed again, then a record makes it: made overrides the mark (Bitcoin Core's reorg rule)
        conflicted_after_window(&mut set, &lists, &[], &[leaf]);
        assert!(conflicted_in(&set, &lists, &e), "CALIBRATION: filed again");
        lists[0].pending.clear();
        lists[0].slots[0] = e;
        lists[0].f_end[0] = true;
        assert!(!conflicted_in(&set, &lists, &e), "⛔ A-F223: a note a record made is still shown lost");
        assert_eq!(standing_in(&lists, &e), Standing::Slot, "⛔ A-F228: a note a record made does not stand as money");
        WINDOW_OUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }

    /// ⭐ C2 (B1): a carrier gathers a span's first 15 records unproven, proves the span at its 16th, and spends its note after.
    #[test]
    fn c2_a_carrier_proves_a_span_at_its_close_and_spends_after_it() {
        let span = EPOCH_FIXED_RECORDS as u64;
        let rs: Vec<SpanRecord> = (0..span).map(rec).collect();
        let a = (held(73), rs[0].leaves[2], <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO);
        let mut c = CanonCarrier::starting_at(lanes(1), 0);
        c.pending = vec![a];
        for r in rs.iter().take(span as usize - 1) {
            c.absorb(r.index, r).expect("gathered");
        }
        assert!(c.carrier.is_none() && c.expects() == span - 1, "the span is gathered, not proven");
        assert!(c.spend(0, held(41)).is_err(), "a note is not spendable before its span closes");
        c.absorb(span - 1, &rs[span as usize - 1]).expect("the span closes");
        assert!(c.buffer.is_empty() && c.next_index == span, "the span proved");
        let blind = held(50);
        let (w, end, _now, r, epoch) = c.spend(0, blind).expect("the note spends after its epoch");
        assert_eq!(epoch, 1, "a carrier over one whole epoch opens the second");
        let lc = usdm_agg::absence_ssa::leaf_commit(&a.1, &a.0, &blind);
        assert!(usdm_agg::absence_u::verify_spend(&w, usdmd_node::canon_chain::SPEND_SHAPE, &lc, &end, &r, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO), "the door accepts the spend");
        assert!(!usdm_agg::absence_u::verify_spend(&w, (1, 8, 8, 16), &lc, &end, &r, <usdm_decider::hiding_decider::Fa4 as p3_field::PrimeCharacteristicRing>::ZERO), "the chunked shape is not the shape the node admits");
    }

    /// A-F170 b / pillar 6 (S-WALLET-SCOPE): the seen-spent record sits beside ITS carrier file — the same stem, which carries the
    /// seed's key id (the folder a rig wallet keeps reads `notes-<key id>-<chain>.canon-carrier` beside `….spent-seen`) — so two
    /// seeds on one device never share the record, and the record never overwrites its carrier.
    /// TWO-PARTY-REVIEWED: two seeds' files on one device, the boundary this pins; a pure path function, no network endpoint.
    #[test]
    fn the_lists_advanced_off_the_lock_install_only_over_the_lists_they_were_copied_from() {
        let lists = vec![CanonCarrier::starting_at(lanes(11), 0), CanonCarrier::starting_at(lanes(12), 0)];
        let before = postcard::to_allocvec(&lists).expect("the lists encode");
        assert!(still_encodes_to(&before, Some(&lists.clone())), "unmoved lists take the copy advanced off the lock");
        let mut registered = lists.clone();
        registered[0].pending.push((held(1), lanes(13), Fa4::from_u64(0)));
        assert!(!still_encodes_to(&before, Some(&registered)), "⛔ a note registered during the absorb would be overwritten");
        let mut started = lists.clone();
        started.push(CanonCarrier::starting_at(lanes(14), 0));
        assert!(!still_encodes_to(&before, Some(&started)), "⛔ a list started during the absorb would be overwritten");
        assert!(!still_encodes_to(&before, None), "⛔ lists reset during the absorb would be brought back");
    }

    #[test]
    fn a_f170b_the_seen_spent_record_sits_beside_its_own_seeds_carrier() {
        let a = std::path::Path::new("/w/notes-a6c613e1a288-fb17e7efa3b9459d.canon-carrier");
        let b = std::path::Path::new("/w/notes-0123456789ab-fb17e7efa3b9459d.canon-carrier");
        assert_eq!(spent_seen_path(a), std::path::PathBuf::from("/w/notes-a6c613e1a288-fb17e7efa3b9459d.spent-seen"));
        assert_ne!(spent_seen_path(a), spent_seen_path(b), "⛔ two seeds share one seen-spent record");
        assert_ne!(spent_seen_path(a).as_path(), a, "⛔ the record would overwrite its carrier");
    }
}
