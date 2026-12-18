// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! What `node`, `member_witness` and `decode_doors` take from the RPC file: the letter relay's state, the three JSON field readers and the hex decoder.
//!
//! THE NODE CRATE SPLIT (docs/NODE-CRATE-SPLIT-DEEP-AUDIT-20261129.md): these items lived in `rpc_http.rs`. `node` and the
//! transport stack need them, and those sit in the crate BELOW the runtime and the RPC (`usdm-node-core`), which declares this
//! file AS `rpc_http`. `rpc_http.rs` re-exports it, so every path that named them still does. Nothing here was rewritten.
#![allow(unused_imports)]

use crate::fixed::FixedBytes;
use crate::mempool::PqTx;
use crate::transport::CellTransport;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

/// Process-wide Letter state — the node's own ML-KEM identity (self-custodial; the decapsulation secret never
/// leaves here) + the metadata-blind relay ring. Lazily initialised on first Letter request.
pub static LETTER: std::sync::OnceLock<
    std::sync::Mutex<(crate::letter::LetterIdentity, crate::letter::LetterRelay)>,
> = std::sync::OnceLock::new();

pub type LetterState = std::sync::Mutex<(crate::letter::LetterIdentity, crate::letter::LetterRelay)>;

pub fn letter_state() -> &'static LetterState {
    #[cfg(test)]
    if let Some(dir) = crate::persist::thread_node_dir_for_test() {
        return letter_state_of_simulated_process(dir);
    }
    LETTER.get_or_init(new_letter_state)
}

pub fn new_letter_state() -> LetterState {
    std::sync::Mutex::new((crate::letter::LetterIdentity::generate(), crate::letter::LetterRelay::new()))
}

/// TEST BUILDS ONLY — each simulated PROCESS's own Letter state (the twin of `persist::set_thread_node_files_for_test`):
/// a daemon is one process = one ring, but the journey simulator runs several nodes in one test process, where the one
/// static was SHARED — a letter admitted on node 0 sat in node 2's ring with no wire leg, whichever producer drained
/// `letter_pending_cms` first sealed it, and the identity's ML-KEM keygen ran on whichever node thread touched it first.
/// MEASURED (lane b 2026-10-24, replay-r8.log): that first touch moved node 1's seeded entropy stream on one run and not
/// the other, so one seed ran to two chains. Keyed by the simulated datadir; a boot ([`letter_new_process_for_test`])
/// starts a new process's empty ring, as a restart does. O1-FOOTPRINT-REVIEWED: test scaffold, one leaked slot per
/// simulated process boot.
#[cfg(test)]
pub fn letter_state_of_simulated_process(dir: std::path::PathBuf) -> &'static LetterState {
    let mut map = LETTER_PER_PROCESS_FOR_TEST.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    map.entry(dir).or_insert_with(|| Box::leak(Box::new(new_letter_state())))
}

#[cfg(test)]
pub static LETTER_PER_PROCESS_FOR_TEST: std::sync::Mutex<std::collections::BTreeMap<std::path::PathBuf, &'static LetterState>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// ⭐ Admit a gossiped/relayed sealed letter blob into the shared metadata-blind ring, CONTENT-DEDUPED.
/// Returns `true` iff NEW — the mesh handler re-gossips only new blobs (bounded flood). Shared by the
/// `/letter/send` RPC and the `WireMsg::Letter` gossip handler so a letter reaches its recipient on ANY node
/// and the recipient's wallet reads it from THIS node's `/letter/inbox`.
pub fn letter_relay_admit(blob: Vec<u8>) -> bool {
    let mut g = match letter_state().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(), // recover a poisoned lock; the ring is just opaque blobs
    };
    g.1.admit(blob)
}

/// The REAL letter commitments this node holds that still await a block ([`crate::letter::LetterRelay::
/// drain_pending_cms`]) — what the producer seals into [`crate::block::Block::letter_set`]'s front slots.
pub fn letter_pending_cms() -> Vec<[u8; 32]> {
    let g = match letter_state().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    g.1.drain_pending_cms()
}

/// Retire every pending commitment an ACCEPTED block's carried `letter_set` anchored — produce and ingest
/// both route here, so two producers never double-carry a letter and an echo is a no-op.
pub fn letter_mark_carried(letter_set: &[u8]) {
    let mut g = match letter_state().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    g.1.mark_carried(letter_set)
}

/// The sealed blob committed to by `cm`, if this node's ring currently holds it — the by-commitment fetch a
/// backfill answer and the record-lane writer read.
pub fn letter_blob_of(cm: &[u8; 32]) -> Option<Vec<u8>> {
    let g = match letter_state().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    g.1.blob_of(cm)
}

/// CONFIDENTIAL SOLVENCY (digital-cash pillar): value-hiding Poseidon commitments to the reserve + the circulating
/// liability + the proven backing ratio — NEVER an amount / supply / count. An observer learns the reserve backs the
/// liability at `ratio_bps`, never how much. `backed` holds BY CONSTRUCTION: every confidential mint required a
/// `reserve_commit >= ratio * liability_commit` ZK proof, and a peg-out that would break the invariant is unprovable →
/// rejected. Mirrors the `SolvencyProof` carrier's opaque commitment-only IO. ONE serializer for `/get_solvency`,
/// whether the runtime published the answer or a cold process read it under the lock.
pub fn solvency_body(
    rc: crate::spend_frontier::Digest4,
    mc: crate::spend_frontier::Digest4,
    ratio: u32,
) -> String {
    let hex4 = |l: crate::spend_frontier::Digest4| {
        let mut s = String::new();
        for x in l {
            s.push_str(&format!("{x:016x}"));
        }
        s
    };
    format!(
        "{{\"status\":\"OK\",\"model\":\"confidential-solvency\",\"backed\":true,\"ratio_bps\":{ratio},\"reserve_commit\":\"{}\",\"liability_commit\":\"{}\"}}",
        hex4(rc),
        hex4(mc)
    )
}

pub fn json_str_field(body: &str, field: &str) -> Option<String> {
    // REAL JSON decoding, not a scanner. The hand-rolled version consumed a backslash and pushed the next
    // char VERBATIM, so every `\uXXXX` escape decoded wrong (`` → the literal text `u001f`). A wallet
    // signs the true bytes, the node verified over the mangled ones, and the signature was refused — the
    // profile lane's topic carries `\u{1f}` and hit this on its FIRST live submit (measured 2026-08-24:
    // `[dir-submit] REFUSED — signature invalid`). serde_json gives the one canonical decode for the whole
    // class: \uXXXX, \n, \t, \\, \" and surrogate pairs, on every endpoint that reads a string field.
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    Some(v.get(field)?.as_str()?.to_string())
}

/// Extract a JSON unsigned-integer field. Sufficient for `"pow_stamp":<n>` in the fixed-shape body.
/// Read a JSON boolean field. Used where a caller must NAME which coordinate space a number is in, rather
/// than the node inferring it from magnitude (a heuristic that reads as a height gate and drifts as the chain
/// grows).
pub fn json_bool_field(body: &str, field: &str) -> Option<bool> {
    let key = format!("\"{field}\"");
    let at = body.find(&key)?;
    let rest = &body[at + key.len()..];
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub fn json_num_field(body: &str, field: &str) -> Option<u64> {
    let key = format!("\"{}\"", field);
    let after_key = &body[body.find(&key)? + key.len()..];
    let after_colon = &after_key[after_key.find(':')? + 1..];
    let digits: String = after_colon
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = hex_val(b[i])?;
        let lo = hex_val(b[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

pub fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
