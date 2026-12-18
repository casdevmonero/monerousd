// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ SH5-CARRY (A-F169, lane o1 2026-11-30; docs/SOLSTICE-HANDOFF-RESUME-DEEP-AUDIT-20261130.md) — THE CARRY KITS, READ.
//!
//! The bridge release's wallet made one KIT per note it held when the chain stopped at the Solstice handoff (its `carry_kit.rs`):
//! the bridge's own spend wrapper at the bridge chain's final end, and the blind its leaf commitment was made with. This release
//! reads them (the same file beside the note store, the same serde shape) and posts each as a CARRY (`wallet_carry_blocking`):
//! a whole-note self spend whose absence object ends at the bridge's end and names the bridge nullifier, judged by the node's
//! frozen bridge door (`canon_chain` `carry_refusal`). A kit carried is remembered beside it, so it is posted once.
//! O1-INFINITY-REVIEWED: both files hold at most one entry per note this wallet held at the handoff — a closed set fixed at H,
//! never a term in height, blocks or later spends; nothing is added after the kits are carried.
use serde::{Deserialize, Serialize};

/// One kit, as the bridge release wrote it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Kit {
    pub cm_hex: String,
    pub nf_hex: String,
    pub leaf_hex: String,
    pub lc_blind_hex: String,
    pub wrapper_hex: String,
}

/// The kit file beside the note store (`<stem>.carry-kits`). O1-INFINITY-REVIEWED: one kit per note held at H (a closed set).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KitFile {
    pub activation_height: u64,
    pub kits: Vec<Kit>,
    /// ⭐ A-F238: the bridge end every carry is judged against (the node's padded end, its 32-byte form in hex), learned from the
    /// node by this release's kit maker; empty until learned. A kit whose wrapper stands on another end is made again.
    #[serde(default)]
    pub end_hex: String,
    /// The node this wallet follows kept no bridge chain (a chain that had no handoff, Solstice from genesis): no kit to make.
    #[serde(default)]
    pub no_handoff: bool,
    /// Held pre-Solstice notes no walk can reach, as `(commitment hex, why)`: named once, never retried in a loop (the A-F120
    /// class: made before the bridge's kept ring, with no old carrier that holds it). O1-INFINITY-REVIEWED: at most one per note
    /// held at H, a closed set fixed at the handoff.
    #[serde(default)]
    pub unreachable: Vec<(String, String)>,
}

/// The bridge release's absence object, frozen: `postcard(Vec<{proof, end}>)` is what its kit's `wrapper_hex` holds.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeAbsence {
    pub proof: Vec<u8>,
    pub end: usdmd_node::spend_frontier::Digest4,
}

#[must_use]
pub fn path_for(store: &std::path::Path) -> std::path::PathBuf {
    let stem = store.file_stem().and_then(|s| s.to_str()).unwrap_or("notes").to_string();
    store.with_file_name(format!("{stem}.carry-kits"))
}

fn carried_path(store: &std::path::Path) -> std::path::PathBuf {
    let stem = store.file_stem().and_then(|s| s.to_str()).unwrap_or("notes").to_string();
    store.with_file_name(format!("{stem}.carried-kits"))
}

#[must_use]
pub fn load(store: &std::path::Path) -> KitFile {
    std::fs::read(path_for(store)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// The commitments of the kits this wallet already posted. O1-INFINITY-REVIEWED: at most one per kit (a closed set fixed at H).
#[must_use]
pub fn carried(store: &std::path::Path) -> Vec<String> {
    read_posted(store).unwrap_or_default()
}

/// The commitments of the notes this wallet holds a kit for and has not carried yet: pre-Solstice notes no Solstice send can
/// spend until their carry lands, so the balance offers them for the carry and coin selection never picks them.
/// O1-INFINITY-REVIEWED: at most one per kit, a closed set fixed at H.
#[must_use]
pub fn awaiting_carry(store: &std::path::Path) -> std::collections::HashSet<[u8; 32]> {
    let done = carried(store);
    load(store)
        .kits
        .iter()
        .filter(|k| !done.iter().any(|c| *c == k.cm_hex))
        .filter_map(|k| hex::decode(&k.cm_hex).ok().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()))
        .collect()
}

/// ⭐ A-F212 P2 — for each held note `(commitment, height)`, whether it waits for its carry: a kit for it is not carried yet, or it
/// was made below Solstice's activation height (as this file names it, once the bridge release or this release's kit maker learned
/// it) and is not carried. Kit or no kit, no Solstice send can spend such a note before its carry lands, so coin selection never
/// picks it (a restored wallet's pre-upgrade notes have no kit until the `sh5-kit` row makes one). O1-INFINITY-REVIEWED: one flag
/// per held note, from two files of at most one entry per note held at H.
/// ⭐ CARRY-HOLD-FIRST (lane eco, 2026-12-06): `h_learned` is Solstice's height as the balance itself learned it from the node this
/// session (0 = not learned), so the hold stands from the FIRST balance a restored wallet shows, not only once the `sh5-kit` row has
/// saved the height to this file. Before this, a wallet restored after the upgrade read its pre-Solstice SAT as spendable for the
/// pass or two before that row ran, and a send then picked the uncarried note and waited out the node's 300 s span bound.
pub fn awaiting_carry_of<'a>(store: &std::path::Path, h_learned: u64, held: impl Iterator<Item = (&'a [u8; 32], u64)>) -> Vec<bool> {
    carry_states(store, h_learned, held).into_iter().map(|s| s == CarryState::Awaiting).collect()
}

/// The old commitment is consumed by a self-spend. A posted input stops
/// waiting for submission but can never be the replacement credit. Only
/// a different, current note can pass the balance's usual finality checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CarryState {
    Current,
    Awaiting,
    Posted,
}

pub(super) fn carry_states<'a>(store: &std::path::Path, h_learned: u64, held: impl Iterator<Item = (&'a [u8; 32], u64)>) -> Vec<CarryState> {
    let file = load(store);
    let h = file.activation_height.max(h_learned);
    let decode = |s: &str| {
        let mut cm = [0; 32];
        hex::decode_to_slice(s, &mut cm).ok().map(|_| cm)
    };
    let posted: std::collections::HashSet<_> = carried(store).iter().filter_map(|s| decode(s)).collect();
    let kits: std::collections::HashSet<_> = file.kits.iter().filter_map(|k| decode(&k.cm_hex)).collect();
    held.map(|(cm, height)| {
        if posted.contains(cm) { CarryState::Posted }
        else if height < h || kits.contains(cm) { CarryState::Awaiting }
        else { CarryState::Current }
    }).collect()
}

/// Remember a posted kit (by its note's commitment), so it is never posted twice from this device.
/// O1-INFINITY-REVIEWED: the list gains one entry per kit at most, a closed set fixed at the handoff.
#[cfg(test)]
pub fn mark_carried(store: &std::path::Path, cm_hex: &str) -> Result<(), String> {
    save_submission(store, Submission::Legacy(cm_hex.to_string()))
}

/// Old wallets recorded only the input. Preserve their exclusion from
/// selection without crediting an unidentified replacement. The private
/// record stores no plaintext amount, asset or replacement identifier.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
enum Submission {
    Legacy(String),
    Linked { input: String, receipt: [u8; 32] },
}

impl Submission {
    fn input(&self) -> &str {
        match self {
            Self::Legacy(input) | Self::Linked { input, .. } => input,
        }
    }
}

fn replacement_receipt(output: &[u8; 32], asset: [u64; 3], amount: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MoneroUSD wallet carry receipt v1");
    h.update(output);
    for limb in asset { h.update(&limb.to_le_bytes()); }
    h.update(&amount.to_le_bytes());
    *h.finalize().as_bytes()
}

pub(super) fn record_submission(store: &std::path::Path, input: &str, output: &[u8; 32], asset: [u64; 3], amount: u64) -> Result<(), String> {
    let receipt = replacement_receipt(output, asset, amount);
    save_submission(store, Submission::Linked { input: input.to_owned(), receipt })
}

fn save_submission(store: &std::path::Path, entry: Submission) -> Result<(), String> {
    let path = carried_path(store);
    let _writer = writer(&path)?;
    let mut list = submissions(store)?;
    if let Some(existing) = list.iter().find(|s| s.input() == entry.input()) {
        return if existing == &entry { Ok(()) } else { Err("Conflicting carry receipt for this input.".into()) };
    }
    list.push(entry); // O1-INFINITY-REVIEWED: one row per note at the handoff
    let bytes = serde_json::to_vec(&list).map_err(|e| e.to_string())?;
    replace_locked(&path, &bytes)
}

/// A damaged record cannot establish that a payment was never submitted.
pub(super) fn read_posted(store: &std::path::Path) -> Result<Vec<String>, String> {
    Ok(submissions(store)?.iter().map(|r| r.input().to_owned()).collect())
}

fn submissions(store: &std::path::Path) -> Result<Vec<Submission>, String> {
    match std::fs::read(carried_path(store)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "cannot decode the carry submission record".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("cannot read the carry submission record: {e}")),
    }
}

use super::wallet_record::{replace_locked, writer};
#[cfg(test)]
use super::wallet_record::sibling;

/// Intersect receipts with the current balance's FINAL, spendable notes.
/// Never cache a settlement verdict. After a reorg, spend or restart each
/// reported total depends on this scan alone. No journal entry creates funds.
pub(super) fn final_replacements(
    store: &std::path::Path,
    eligible: impl Iterator<Item = ([u8; 32], [u64; 3], u64)>,
) -> Result<std::collections::BTreeMap<[u64; 3], u64>, String> {
    let mut remaining: std::collections::HashSet<_> = submissions(store)?.into_iter().filter_map(|e| match e {
        Submission::Legacy(_) => None,
        Submission::Linked { receipt, .. } => Some(receipt),
    }).collect();
    let mut totals = std::collections::BTreeMap::new();
    if !remaining.is_empty() {
        for (cm, asset, amount) in eligible {
            if amount > 0 && remaining.remove(&replacement_receipt(&cm, asset, amount)) {
                let total = totals.entry(asset).or_insert(0u64);
                *total = total.checked_add(amount).ok_or("Carry balance overflow.")?;
                if remaining.is_empty() { break; }
            }
        }
    }
    Ok(totals)
}

/// Save the kit file beside the note store, whole. O1-INFINITY-REVIEWED: one kit or one named reason per note held at H.
pub fn save(store: &std::path::Path, file: &KitFile) -> Result<(), String> {
    let bytes = serde_json::to_vec(file).map_err(|e| e.to_string())?;
    let path = path_for(store);
    let _writer = writer(&path)?;
    replace_locked(&path, &bytes)
}

/// ⭐ A-F237 — where the old releases' saved carrier is kept aside: `<carrier>-v76` beside it.
#[must_use]
pub fn old_carrier_path(carrier: &std::path::Path) -> std::path::PathBuf {
    let mut s = carrier.as_os_str().to_os_string();
    s.push("-v76");
    std::path::PathBuf::from(s)
}

/// ⭐ A-F237 — KEEP THE OLD RELEASES' CARRIER ASIDE, ONCE, BEFORE THIS RELEASE'S CARRIER READS OR OVERWRITES IT. Both write
/// `<stem>.canon-carrier`, in different layouts, so the first save of this release's carrier would destroy the walk a late
/// updater's notes need (the bridge wallet's own carrier, the only one that reaches a note older than the records the node keeps).
/// The first look decides for good: the file is copied aside when it reads strictly as the old layout
/// (`bridge_kit_v76::is_old_carrier`), and an empty file is written otherwise, so a later file of this release's own layout is
/// never mistaken for an old one. Called where the carrier is loaded (`canon_carrier_load_saved`), before anything reads it.
/// DISK: one file per seed on this device, the old carrier's own size, written once. O1-INFINITY-REVIEWED: a constant per wallet.
pub fn keep_old_carrier(carrier: &std::path::Path) -> Result<(), String> {
    let aside = old_carrier_path(carrier);
    let present = || match std::fs::symlink_metadata(&aside) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err("invalid carrier backup location".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    };
    if present()? { return Ok(()); }
    let _writer = writer(&aside)?;
    if present()? { return Ok(()); }
    let keep = match std::fs::read(carrier) {
        Ok(bytes) if bridge_kit_v76::is_old_carrier(&bytes) => bytes,
        Ok(_) => Vec::new(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("cannot read the previous carrier: {e}")),
    };
    replace_locked(&aside, &keep)
}

/// The bridge end a kit's wrapper stands on (`None` for a wrapper that does not decode).
#[must_use]
pub fn kit_end(kit: &Kit) -> Option<usdmd_node::spend_frontier::Digest4> {
    let bytes = hex::decode(&kit.wrapper_hex).ok()?;
    let list: Vec<BridgeAbsence> = postcard::from_bytes(&bytes).ok()?;
    match list.as_slice() {
        [w] => Some(w.end),
        _ => None,
    }
}

/// A 32-byte chain value in hex as a digest (`None` unless canonical).
#[must_use]
pub fn digest_of_hex(h: &str) -> Option<usdmd_node::spend_frontier::Digest4> {
    let b: [u8; 32] = hex::decode(h).ok()?.try_into().ok()?;
    usdmd_node::spend_frontier::cm_bytes_to_root(&b)
}

/// Solstice's activation height as the node names it (`/get_rule_set`): `Ok(None)` while the node lists the deployment undecided,
/// `Ok(Some(0))` when it lists none (a chain with no handoff to carry across), `Err` when the node does not answer.
pub fn activation_height(agent: &ureq::Agent, base: &str) -> Result<Option<u64>, String> {
    let v: serde_json::Value = agent
        .get(&format!("{base}/get_rule_set"))
        .call()
        .map_err(|e| format!("the node's rule set did not answer: {e}"))?
        .into_json()
        .map_err(|e| format!("the node's rule set is not JSON: {e}"))?;
    let listed = v.get("deployments").and_then(|d| d.as_array()).and_then(|a| a.iter().find(|d| d.get("name").and_then(|n| n.as_str()) == Some("solstice-1.0")).cloned());
    Ok(match listed {
        None => Some(0),
        Some(d) => d.get("activation_height").and_then(serde_json::Value::as_u64),
    })
}

/// One page of the bridge chain's kept records (`/canon/records-v76`): its padded end, its kept range and its records.
pub struct BridgePage {
    pub end_e: [u8; 32],
    pub oldest: u64,
    pub next: u64,
    pub records: Vec<bridge_kit_v76::Served>,
}

fn chunks32(h: &str) -> Result<Vec<[u8; 32]>, String> {
    let b = hex::decode(h).map_err(|e| format!("a record's bytes are not hex: {e}"))?;
    if b.len() % 32 != 0 {
        return Err("a record's bytes are not whole 32-byte values".into());
    }
    Ok(b.chunks_exact(32).filter_map(|c| <[u8; 32]>::try_from(c).ok()).collect())
}

fn bytes32(v: &serde_json::Value) -> Option<[u8; 32]> {
    hex::decode(v.as_str()?).ok()?.try_into().ok()
}

/// One bridge record from its JSON (`{i, end, tags, leaves}`).
fn served_of(r: &serde_json::Value) -> Result<bridge_kit_v76::Served, String> {
    Ok(bridge_kit_v76::Served {
        i: r["i"].as_u64().ok_or("a record without its index")?,
        end: bytes32(&r["end"]).ok_or("a record without its chain value")?,
        tags: chunks32(r["tags"].as_str().unwrap_or(""))?,
        leaves: chunks32(r["leaves"].as_str().unwrap_or(""))?,
    })
}

/// Read the bridge's kept records from `from` (at most 64, the route's own page). `Ok(None)` when the node keeps no bridge chain
/// (no handoff on it yet, or a chain that never had one).
pub fn bridge_page(agent: &ureq::Agent, base: &str, from: u64) -> Result<Option<BridgePage>, String> {
    let v: serde_json::Value = match agent.post(&format!("{base}/canon/records-v76")).send_json(serde_json::json!({ "from": from, "count": 64 })) {
        Ok(r) => r.into_json().map_err(|e| format!("the node's bridge records are not JSON: {e}"))?,
        Err(ureq::Error::Status(404, _)) => return Ok(None),
        Err(e) => return Err(format!("the node's bridge records did not answer: {e}")),
    };
    let end_e = bytes32(&v["end_e"]).ok_or("the node named no bridge end")?;
    let (oldest, next) = (v["oldest"].as_u64().ok_or("the node named no oldest record")?, v["next"].as_u64().ok_or("the node named no end record")?);
    let page = v["records"].as_array().cloned().unwrap_or_default();
    let records = page.iter().map(served_of).collect::<Result<Vec<_>, String>>()?;
    Ok(Some(BridgePage { end_e, oldest, next, records }))
}

/// Whether the node holds the bridge chain's kept records, i.e. the Solstice handoff HAPPENED on it (one record asked for, ~16 KB at
/// most): `false` before the chain reaches the activation height, while the height is only decided. `Err` when the node does not answer.
pub fn bridge_kept(agent: &ureq::Agent, base: &str) -> Result<bool, String> {
    match agent.post(&format!("{base}/canon/records-v76")).send_json(serde_json::json!({ "from": 0, "count": 1 })) {
        Ok(_) => Ok(true),
        Err(ureq::Error::Status(404, _)) => Ok(false),
        Err(e) => Err(format!("the node's bridge records did not answer: {e}")),
    }
}

/// What one note's kit making ended in.
pub enum Made {
    Kit(Kit),
    Unreachable(String),
}

/// ⭐ A-F212 RESTORE HALF, P2 (A-F237, A-F238; lane eco, 2026-12-06) — MAKE THE CARRY KIT the bridge wallet would have made for the
/// held pre-upgrade note `(cm, nf, leaf)`, from the bridge records the node keeps and this wallet's old carrier kept aside beside
/// `carrier` (`bridge_kit_v76::make_wrapper`: the frozen bridge carrier and its own provers), at the bridge end the node judges every
/// carry against. `Err` is tried again next pass; `Made::Unreachable` names why no walk reaches the note (decided once).
/// TIME: one read of the kept ring and one proof a span from the note's making record to the end (NOT MEASURED on this build: the
/// bridge release's wrapper was ~14 s, MEASURED u7). PRIVACY: the node is asked only for the bridge's public pages, the same for
/// every caller and in the same order for every note; nothing names this note. AI RESISTANT: (a) — the frozen door at every node.
pub fn make_kit(agent: &ureq::Agent, base: &str, carrier: &std::path::Path, cm: &[u8; 32], nf: &[u8; 32], leaf: usdmd_node::spend_frontier::Digest4) -> Result<Made, String> {
    let first = bridge_page(agent, base, 0)?.ok_or("the node keeps no bridge chain yet: the upgrade has not happened on it")?;
    let end_e = usdmd_node::spend_frontier::cm_bytes_to_root(&first.end_e).ok_or("the node's bridge end is not a canonical digest")?;
    keep_old_carrier(carrier)?;
    let saved = std::fs::read(old_carrier_path(carrier)).map_err(|e| format!("cannot read the previous carrier: {e}"))?;
    let lc_blind = usdm_decider::whir_rec_block::fresh_lc_blind().ok_or("no blind could be drawn for the carry")?;
    let (oldest, next) = (first.oldest, first.next);
    let mut held = Some(first);
    let page = |from: u64| -> Result<Vec<bridge_kit_v76::Served>, String> {
        if let Some(p) = held.take().filter(|p| p.records.first().is_some_and(|r| r.i == from)) {
            return Ok(p.records);
        }
        Ok(bridge_page(agent, base, from)?.map(|p| p.records).unwrap_or_default())
    };
    let hex32 = |d: usdmd_node::spend_frontier::Digest4| hex::encode(usdmd_node::spend_frontier::leaf_to_cm_bytes(d));
    Ok(match bridge_kit_v76::make_wrapper(Some(&saved), oldest, next, &end_e, nf, &leaf, &lc_blind, page)? {
        bridge_kit_v76::KitOutcome::Wrapper(w) => Made::Kit(Kit {
            cm_hex: hex::encode(cm),
            nf_hex: hex::encode(nf),
            leaf_hex: hex32(leaf),
            lc_blind_hex: hex32(lc_blind),
            wrapper_hex: hex::encode(w),
        }),
        bridge_kit_v76::KitOutcome::Unreachable(why) => Made::Unreachable(why),
    })
}

/// A kit's bridge wrapper as this release's absence object: `end` the bridge's final end, the window empty (`now = end`, `r` zero),
/// the stated `epoch`, and the bridge NULLIFIER in `window_of` (a carry has no window anchor; the node's carry door reads it there).
pub fn absence_hex(kit: &Kit, epoch: u64) -> Result<String, String> {
    let bytes = hex::decode(&kit.wrapper_hex).map_err(|e| format!("the kit's wrapper is not hex: {e}"))?;
    let list: Vec<BridgeAbsence> = postcard::from_bytes(&bytes).map_err(|e| format!("the kit's wrapper does not decode: {e}"))?;
    let [w] = list.as_slice() else { return Err("a kit holds exactly one wrapper".into()) };
    let nf: [u8; 32] = hex::decode(&kit.nf_hex).ok().and_then(|b| b.try_into().ok()).ok_or("the kit's nullifier is not 32 bytes")?;
    let ca = usdmd_node::nf_sparse::CanonAbsence { proof: w.proof.clone(), end: w.end, now: w.end, r: [0u64; 8], epoch, window_of: nf, lc: [0u64; 8] };
    postcard::to_allocvec(&vec![ca]).map(hex::encode).map_err(|e| e.to_string())
}

#[cfg(test)]
mod carry_hold_pins {
    use super::*;

    #[test]
    fn receipt_tracks_only_exact_final_replacements() {
        let dir = std::env::temp_dir().join(format!("carry-receipt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("store");
        let store = dir.join("notes.store");
        let asset = [2; 3];
        let cm = [5; 32];
        let read = |notes: Vec<_>| final_replacements(&store, notes.into_iter()).expect("scan");
        mark_carried(&store, "old").expect("legacy record");
        assert!(read(vec![(cm, asset, 40)]).is_empty());
        record_submission(&store, "new", &cm, asset, 40).expect("submission");
        assert!(record_submission(&store, "new", &[6; 32], asset, 40).is_err());
        assert_eq!(read_posted(&store).expect("reload"), ["old", "new"]);
        assert!(read(vec![([6; 32], asset, 40), (cm, asset, 41), (cm, [3; 3], 40)]).is_empty());
        assert_eq!(read(vec![(cm, asset, 40), (cm, asset, 40)]).get(&asset), Some(&40));
        assert!(read(vec![]).is_empty(), "prior finality survived a rewind");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn carry_updates_preserve_the_carrier_writer() {
        let dir = std::env::temp_dir().join(format!("carry-overlap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("separate test folder");
        let store = dir.join("seed.store");
        let staging = dir.join("seed.canon-carrier").with_extension("tmp");
        std::fs::write(&staging, b"other writer").expect("carrier save in flight");
        let _ = mark_carried(&store, "first");
        let _ = mark_carried(&store, "second");
        let _ = mark_carried(&store, "first");
        assert_eq!(carried(&store), ["first", "second"]);
        assert_eq!(std::fs::read(&staging).ok().as_deref(), Some(&b"other writer"[..]));
        std::fs::remove_dir_all(&dir).expect("test cleanup");
    }

    #[test]
    fn carrier_storage_refuses_a_busy_or_damaged_record() {
        let dir = std::env::temp_dir().join(format!("carry-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test folder");
        let store = dir.join("seed.store");
        let record = carried_path(&store);
        let busy = writer(&record).expect("first writer");
        assert!(mark_carried(&store, "late").is_err());
        assert!(!record.exists());
        drop(busy);
        std::fs::write(sibling(&record, ".carry-tmp"), b"interrupted").expect("unfinished write");
        mark_carried(&store, "one").expect("retry after exit");
        assert_eq!(read_posted(&store).expect("record"), ["one"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&record).expect("private").permissions().mode() & 0o077, 0);
        }
        std::fs::write(&record, b"[").expect("damaged existing record");
        assert!(mark_carried(&store, "two").is_err());
        assert_eq!(std::fs::read(&record).expect("original"), b"[");
        std::fs::remove_dir_all(&dir).expect("test cleanup");
    }

    #[test]
    fn unreadable_carrier_does_not_commit_an_empty_backup() {
        let dir = std::env::temp_dir().join(format!("carry-read-{}", std::process::id()));
        let path = dir.join("seed.canon-carrier");
        std::fs::create_dir_all(&path).expect("simulate a failed carrier read");
        let _ = keep_old_carrier(&path);
        assert!(!old_carrier_path(&path).exists(), "transient read error recorded as no previous carrier");
        std::fs::remove_dir_all(&dir).expect("test cleanup");
    }

    /// ⭐ CARRY-HOLD-FIRST: a pre-Solstice note waits for its carry from the FIRST balance a restored wallet shows — on the height the
    /// balance learned from the node, before the kit maker saved it — and a note made after the handoff, or one already carried, never
    /// waits. Red before the change: the learned height did not exist, so the first assertion that uses it read `[false, false]`.
    #[test]
    fn carry_hold_first_a_pre_solstice_note_waits_from_the_first_balance() {
        let dir = std::env::temp_dir().join(format!("carry-hold-first-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let store = dir.join("notes.store");
        let (pre, post) = ([1u8; 32], [2u8; 32]);
        let held = || [(&pre, 90u64), (&post, 150u64)].into_iter();
        assert_eq!(awaiting_carry_of(&store, 0, held()), vec![false, false], "no handoff known: nothing is held back");
        assert_eq!(awaiting_carry_of(&store, 100, held()), vec![true, false], "the height learned by the balance alone holds the pre-Solstice note");
        save(&store, &KitFile { activation_height: 100, ..Default::default() }).expect("save");
        assert_eq!(awaiting_carry_of(&store, 0, held()), vec![true, false], "the height the kit maker saved holds it too");
        mark_carried(&store, &hex::encode(pre)).expect("saved carry");
        assert_eq!(awaiting_carry_of(&store, 100, held()), vec![false, false], "a posted carry no longer waits for submission");
        assert_eq!(carry_states(&store, 100, held()), [CarryState::Posted, CarryState::Current]);
        assert_eq!(carry_states(&store, 0, [(&pre, 150), (&post, 100)].into_iter()), [CarryState::Posted, CarryState::Current],
            "a reloaded input cannot become a new output through a height change");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// PILLAR 11 (S-UNTESTED, lane eco 2026-12-06): the kit maker's three parsers of what a node serves. A kit's wrapper names its
    /// bridge end only when it holds exactly ONE decodable wrapper; a bridge record's value lists are whole 32-byte values; a record
    /// without its index or chain value is refused by name, never read as zero. Each refusal is asserted, so a lenient parser is red.
    #[test]
    fn kit_parsers_read_one_wrapper_whole_values_and_refuse_a_partial_record() {
        let end: usdmd_node::spend_frontier::Digest4 = [1, 2, 3, 4, 5, 6, 7, 8];
        let kit_of = |list: &Vec<BridgeAbsence>| Kit {
            cm_hex: String::new(),
            nf_hex: String::new(),
            leaf_hex: String::new(),
            lc_blind_hex: String::new(),
            wrapper_hex: hex::encode(postcard::to_allocvec(list).expect("postcard")),
        };
        let one = vec![BridgeAbsence { proof: vec![9; 4], end }];
        assert_eq!(kit_end(&kit_of(&one)), Some(end), "one wrapper names its end");
        let two = vec![one[0].clone(), BridgeAbsence { proof: vec![], end: [0; 8] }];
        assert_eq!(kit_end(&kit_of(&two)), None, "two wrappers are not a kit");
        assert_eq!(kit_end(&kit_of(&vec![])), None, "no wrapper is not a kit");
        let mut not_hex = kit_of(&one);
        not_hex.wrapper_hex = "zz".into();
        assert_eq!(kit_end(&not_hex), None, "a wrapper that is not hex names no end");

        assert_eq!(chunks32(&"ab".repeat(64)).expect("two values"), vec![[0xab; 32], [0xab; 32]]);
        assert_eq!(chunks32("").expect("none"), Vec::<[u8; 32]>::new(), "an empty list is no values");
        assert!(chunks32(&"ab".repeat(33)).is_err(), "33 bytes are not whole 32-byte values");
        assert!(chunks32("xy").is_err(), "not hex");

        let rec = serde_json::json!({ "i": 7, "end": "cd".repeat(32), "tags": "01".repeat(32), "leaves": "" });
        let s = served_of(&rec).expect("a whole record");
        assert_eq!((s.i, s.end, s.tags.len(), s.leaves.len()), (7, [0xcd; 32], 1, 0));
        assert!(served_of(&serde_json::json!({ "end": "cd".repeat(32) })).is_err(), "a record without its index");
        assert!(served_of(&serde_json::json!({ "i": 7 })).is_err(), "a record without its chain value");
        assert!(served_of(&serde_json::json!({ "i": 7, "end": "cd".repeat(31) })).is_err(), "a short chain value");
        assert!(served_of(&serde_json::json!({ "i": 7, "end": "cd".repeat(32), "tags": "01".repeat(31) })).is_err(), "a partial tag");
    }

    /// PILLAR 11 (S-UNTESTED, lane eco 2026-12-07): `bridge_page` and `make_kit` against a node that answers over the wire (a
    /// loopback node that answers each request in turn and records it). A node with no bridge chain (404) is `None`, and the kit
    /// maker refuses it by name; an answer that is not JSON, names no end, no kept range, or carries a partial record is refused by
    /// name, never read as an empty answer; a sound answer is read in full, asked from the index given, at most 64 at a time; a node
    /// that does not answer is an error tried again next pass. The kit maker: an end that is no canonical digest is refused; a node
    /// whose kept records stop before their own end is refused (the walk asks again from the index it needs); a note no kept record
    /// reaches is `Unreachable`, never a kit. Each answer is asserted with the requests the wallet sent.
    /// TWO-PARTY-REVIEWED: the node side is a scripted recorder of the node's own `/canon/records-v76` reply shape; the kit a real
    /// node's kept records make, and its carry, are the real-node Solstice upgrade check.
    #[test]
    fn the_bridge_page_and_the_kit_maker_read_the_node_whole_and_refuse_what_is_partial_by_name() {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(5)).build();
        let rec = crate::db284_spend_evidence_tests::recorder;
        let end_b = usdmd_node::spend_frontier::leaf_to_cm_bytes([1, 2, 3, 4, 5, 6, 7, 8]);
        let end_hex = hex::encode(end_b);
        let page = |oldest: u64, next: u64, records: &str| format!(r#"{{"end_e":"{end_hex}","oldest":{oldest},"next":{next},"records":[{records}]}}"#);
        let record = format!(r#"{{"i":5,"end":"{}","tags":"{}","leaves":""}}"#, "cd".repeat(32), "01".repeat(32));
        let asked = |seen: &std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>| -> Vec<(String, Option<u64>, Option<u64>)> {
            seen.lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|(path, body)| {
                    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
                    (path.clone(), v["from"].as_u64(), v["count"].as_u64())
                })
                .collect()
        };
        let one = |from: u64| ("/canon/records-v76".to_string(), Some(from), Some(64));

        let (base, _) = rec(vec![(404, "{}".into())]);
        assert!(matches!(bridge_page(&agent, &base, 0), Ok(None)), "a node with no bridge chain is None");
        let (base, seen) = rec(vec![(200, page(5, 6, &record))]);
        let Ok(Some(p)) = bridge_page(&agent, &base, 5) else { panic!("⛔ a sound answer was not read") };
        assert_eq!((p.end_e, p.oldest, p.next, p.records.len()), (end_b, 5, 6, 1));
        assert_eq!((p.records[0].i, p.records[0].end, p.records[0].tags.len(), p.records[0].leaves.len()), (5, [0xcd; 32], 1, 0));
        assert_eq!(asked(&seen), vec![one(5)], "asked from the index given, 64 at most");
        for (body, why) in [
            ("not json".to_string(), "not JSON"),
            (r#"{"oldest":0,"next":0,"records":[]}"#.to_string(), "named no bridge end"),
            (format!(r#"{{"end_e":"{}","oldest":0,"next":0}}"#, "ab".repeat(31)), "named no bridge end"),
            (format!(r#"{{"end_e":"{end_hex}","next":0}}"#), "named no oldest record"),
            (format!(r#"{{"end_e":"{end_hex}","oldest":0}}"#), "named no end record"),
            (page(5, 6, r#"{"i":5}"#), "a record without its chain value"),
        ] {
            let (base, _) = rec(vec![(200, body)]);
            match bridge_page(&agent, &base, 0) {
                Err(e) => assert!(e.contains(why), "{e} (wanted: {why})"),
                Ok(_) => panic!("⛔ a partial answer was read as sound: {why}"),
            }
        }
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a port");
            format!("http://{}", l.local_addr().expect("its address"))
        };
        match bridge_page(&agent, &closed, 0) {
            Err(e) => assert!(e.contains("did not answer"), "{e}"),
            Ok(_) => panic!("⛔ a node that does not answer was read as an answer"),
        }

        let dir = std::env::temp_dir().join(format!("carry-kit-make-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let carrier = dir.join("notes.canon-carrier");
        let cm = [0xC1u8; 32];
        let nf = usdmd_node::spend_frontier::leaf_to_cm_bytes([9, 9, 9, 9, 9, 9, 9, 9]);
        let leaf = usdmd_node::spend_frontier::note_leaf_of(&cm);
        let made = |script: Vec<(u16, String)>| {
            let (base, seen) = rec(script);
            let said = match make_kit(&agent, &base, &carrier, &cm, &nf, leaf) {
                Ok(Made::Kit(_)) => "kit".to_string(),
                Ok(Made::Unreachable(why)) => format!("unreachable: {why}"),
                Err(e) => format!("refused: {e}"),
            };
            (said, asked(&seen))
        };
        let (said, sent) = made(vec![(404, "{}".into())]);
        assert!(said.starts_with("refused: the node keeps no bridge chain yet"), "{said}");
        assert_eq!(sent, vec![one(0)]);
        let (said, _) = made(vec![(200, format!(r#"{{"end_e":"{}","oldest":0,"next":0,"records":[]}}"#, "ff".repeat(32)))]);
        assert!(said.starts_with("refused: the node's bridge end is not a canonical digest"), "{said}");
        let (said, sent) = made(vec![(200, page(0, 1, "")), (200, page(0, 1, ""))]);
        assert!(said.starts_with("refused: the node's kept bridge records stop at 0, before their end 1"), "{said}");
        assert_eq!(sent, vec![one(0), one(0)], "the walk asks again from the record it needs");
        let (said, sent) = made(vec![(200, page(0, 0, ""))]);
        assert!(said.starts_with("unreachable: made before the bridge records the node keeps"), "⛔ a note no record reaches: {said}");
        assert_eq!(sent, vec![one(0)]);
        std::fs::remove_dir_all(&dir).ok();
    }
}
