// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐⭐ SOLSTICE V6b — THE DIRECT RECEIVE, WALLET SIDE (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md §9.9).
//!
//! The payee's charge names its node's RECEIVE onion (a hidden address apart from the node's peering identity). Two
//! messages travel there, each on a circuit of its own, through the payer's node (`/direct/send`):
//!   • STAGE, before the tap: `[34] ‖ sid ‖ AEAD_k(wrapper)` — the payer's prepared absence wrapper (the part of the payment
//!     that depends on neither the recipient nor the amount) under a ONE-TIME symmetric key `k`, `sid = H(k)`. The payee
//!     cannot open it: a cancelled payment leaves it a ciphertext, never the note's tag.
//!   • PAY, at the tap: `[35] ‖ sid ‖ seal(payee_ek, k ‖ tx)` — ML-KEM-768 to the payee's scan key, then the same AEAD. It
//!     carries `k` and the payment without its wrapper, so only the validity carrier and 32 bytes cross at the tap.
//! The seal is ANONYMOUS: no sender key or signature (a cash payment names no payer to its payee).
//! The payee's wallet reads its node's `/direct/inbox`, opens PAY with its own keys, opens STAGE with `k`, and submits the
//! whole payment to its OWN node through the ordinary door (its proofs are judged there like any relayed body).
//! AI RESISTANT: (a) for the payment (the node's door); (b) for the seal — a forged blob does not open (the MAC), and a
//! wrong `k` opens no stage (its `sid` and MAC). PQ: ML-KEM-768 + blake3 keyed MAC and keystream; nothing classical.
//! SCALE: two messages a payment, one read of the payee's own node.

/// The stage and pay kinds (the node's `arti_transport::BULK_REQ_KIND_DIRECT_*`).
pub const KIND_STAGE: u8 = 34;
pub const KIND_PAY: u8 = 35;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const CT_LEN: usize = 1088;
/// ⭐ V6b-early (3): every direct message leaves STRIPED over this many fresh circuits at once — the node's relay lanes
/// (`monerousd-node-zkdag/src/chain_timing.rs:32` `RELAY_LANES` = 4, each lane `RELAY_LANE_BYTES_PER_MS` = 100): one circuit is
/// one lane, so a message on one circuit crosses at a quarter of the rate the bandwidth model counts.
pub const STRIPES: usize = 4;
/// A stripe's header after the kind and sid: its index and the stripe count.
const STRIPE_HDR: usize = 2;

/// The message `body` of `kind` for stage `sid`, cut into [`STRIPES`] asks `[kind] ‖ sid ‖ idx ‖ count ‖ chunk`.
fn striped(kind: u8, sid: &[u8; 32], body: &[u8]) -> Vec<Vec<u8>> {
    let per = body.len().div_ceil(STRIPES).max(1);
    let chunks: Vec<&[u8]> = body.chunks(per).collect();
    let count = chunks.len() as u8;
    chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut a = vec![kind];
            a.extend_from_slice(sid);
            a.push(i as u8);
            a.push(count);
            a.extend_from_slice(c);
            a
        })
        .collect()
}

/// Every whole message of `kind` in `blobs`: `(sid, body)` for each sid whose stripes 0..count are all present (one copy each).
fn joined(blobs: &[Vec<u8>], kind: u8) -> Vec<([u8; 32], Vec<u8>)> {
    let mut by: std::collections::BTreeMap<[u8; 32], (u8, std::collections::BTreeMap<u8, &[u8]>)> = Default::default();
    for b in blobs.iter().filter(|b| b.len() > 33 + STRIPE_HDR && b[0] == kind) {
        let sid: [u8; 32] = b[1..33].try_into().unwrap_or([0u8; 32]);
        let (idx, count) = (b[33], b[34]);
        if count == 0 || idx >= count {
            continue;
        }
        let e = by.entry(sid).or_insert((count, Default::default()));
        if e.0 != count {
            continue; // a stripe naming another count than its sid's first: not this message
        }
        e.1.entry(idx).or_insert(&b[33 + STRIPE_HDR..]);
    }
    by.into_iter()
        .filter(|(_, (count, parts))| parts.len() == usize::from(*count))
        .map(|(sid, (_, parts))| (sid, parts.values().flat_map(|c| c.iter().copied()).collect()))
        .collect()
}

/// The submit body packed for the wire: its `*_hex` fields as raw bytes (hex doubles every proof's size), the rest as JSON.
#[must_use]
pub fn pack_body(body: &serde_json::Value) -> Option<Vec<u8>> {
    let obj = body.as_object()?;
    let mut raw: Vec<(String, Vec<u8>)> = Vec::new();
    let mut rest = serde_json::Map::new();
    for (k, v) in obj {
        if k.ends_with("_hex") {
            if let Some(b) = v.as_str().and_then(|h| hex::decode(h).ok()) {
                raw.push((k.clone(), b));
                continue;
            }
        }
        rest.insert(k.clone(), v.clone());
    }
    postcard::to_allocvec(&(serde_json::Value::Object(rest).to_string(), raw)).ok()
}

/// [`pack_body`]'s inverse.
#[must_use]
pub fn unpack_body(b: &[u8]) -> Option<serde_json::Value> {
    let (rest, raw): (String, Vec<(String, Vec<u8>)>) = postcard::from_bytes(b).ok()?;
    let mut v: serde_json::Value = serde_json::from_str(&rest).ok()?;
    let obj = v.as_object_mut()?;
    for (k, bytes) in raw {
        obj.insert(k, serde_json::Value::String(hex::encode(bytes)));
    }
    Some(v)
}

/// A stage's id from its one-time key.
#[must_use]
pub fn sid_of(k: &[u8; 32]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("MUSD-DIRECT1 sid").update(k).finalize().as_bytes()
}

fn aead_seal(key: &[u8; 32], nonce: &[u8], msg: &[u8]) -> Vec<u8> {
    let (k_enc, k_mac) = crate::letter::subkeys(key);
    let mut body = msg.to_vec();
    crate::letter::xor_keystream(&k_enc, nonce, &mut body);
    let mut mac_in = nonce.to_vec();
    mac_in.extend_from_slice(&body);
    let tag = blake3::keyed_hash(&k_mac, &mac_in);
    let mut out = nonce.to_vec();
    out.extend_from_slice(&tag.as_bytes()[..TAG_LEN]);
    out.extend_from_slice(&body);
    out
}

fn aead_open(key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let (nonce, rest) = sealed.split_at(NONCE_LEN);
    let (tag, body) = rest.split_at(TAG_LEN);
    let (k_enc, k_mac) = crate::letter::subkeys(key);
    let mut mac_in = nonce.to_vec();
    mac_in.extend_from_slice(body);
    let expect = blake3::keyed_hash(&k_mac, &mac_in);
    // constant-time compare of the tag
    if expect.as_bytes()[..TAG_LEN].iter().zip(tag).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0 {
        return None;
    }
    let mut out = body.to_vec();
    crate::letter::xor_keystream(&k_enc, nonce, &mut out);
    Some(out)
}

fn fresh32() -> Option<[u8; 32]> {
    use rand::RngCore as _;
    let mut b = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut b).ok()?;
    Some(b)
}

/// The STAGE asks (striped) for `wrapper` under a fresh one-time key; returns `(asks, k)`.
#[must_use]
pub fn stage(wrapper: &[u8]) -> Option<(Vec<Vec<u8>>, [u8; 32])> {
    stage_whole(wrapper, &[])
}

/// ⭐ V6c — the STAGE of a WHOLE payment proven before its approval: the wrapper and the packed body (`tx`) under one fresh key;
/// the PAY then carries only that key (`pay(.., &[])`).
#[must_use]
pub fn stage_whole(wrapper: &[u8], tx: &[u8]) -> Option<(Vec<Vec<u8>>, [u8; 32])> {
    let k = fresh32()?;
    let nonce = fresh32()?;
    let plain = postcard::to_allocvec(&(wrapper.to_vec(), tx.to_vec())).ok()?;
    Some((striped(KIND_STAGE, &sid_of(&k), &aead_seal(&k, &nonce[..NONCE_LEN], &plain)), k))
}

/// The PAY ask: `k` and `tx` sealed to the payee's scan key `to_ek` (ML-KEM-768), anonymous.
#[must_use]
pub fn pay(to_ek: &[u8], k: &[u8; 32], tx: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (shared, ct) = crate::letter::encaps(to_ek)?;
    let nonce = fresh32()?;
    let mut msg = k.to_vec();
    msg.extend_from_slice(tx);
    let mut body = ct.to_vec();
    body.extend_from_slice(&aead_seal(&shared, &nonce[..NONCE_LEN], &msg));
    Some(striped(KIND_PAY, &sid_of(k), &body))
}

/// What the payee's wallet rebuilds from its inbox: each PAY that opens with its key, joined to the STAGE its key opens.
/// `(wrapper, tx)` for each such pair; everything else (another payee's blob, a forgery, a stage with no pay) is nothing.
#[must_use]
pub fn open_inbox(blobs: &[Vec<u8>], dk: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let stages = joined(blobs, KIND_STAGE);
    for (sid, p) in joined(blobs, KIND_PAY).into_iter().filter(|(_, p)| p.len() > CT_LEN) {
        let Some(shared) = crate::letter::decaps(&p[..CT_LEN], dk) else { continue };
        let Some(msg) = aead_open(&shared, &p[CT_LEN..]) else { continue };
        if msg.len() < 32 {
            continue;
        }
        let k: [u8; 32] = msg[..32].try_into().unwrap_or([0u8; 32]);
        if sid_of(&k) != sid {
            continue; // the pay names another stage than its key
        }
        let Some(plain) = stages.iter().filter(|(s, _)| *s == sid).find_map(|(_, b)| aead_open(&k, b)) else {
            continue;
        };
        let Ok((wrapper, staged_tx)) = postcard::from_bytes::<(Vec<u8>, Vec<u8>)>(&plain) else { continue };
        // the body rides the PAY (staged before the tap: the wrapper alone) or the STAGE (V6c: the whole payment)
        let tx = if msg.len() > 32 { msg[32..].to_vec() } else { staged_tx };
        if tx.is_empty() {
            continue;
        }
        out.push((wrapper, tx));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (Vec<u8>, Vec<u8>) {
        use fips203::traits::{KeyGen as _, SerDes as _};
        let (ek, dk) = fips203::ml_kem_768::KG::keygen_from_seed(fresh32().expect("d"), fresh32().expect("z"));
        (ek.into_bytes().to_vec(), dk.into_bytes().to_vec())
    }

    /// V6b: a staged wrapper and its pay rebuild the payment at the payee only; the stage alone opens nothing; another payee,
    /// a flipped byte in either message, and a pay naming another stage all rebuild nothing.
    #[test]
    fn v6b_the_payee_alone_rebuilds_a_direct_payment_and_every_tamper_is_nothing() {
        let (ek, dk) = keys();
        let (_, dk_other) = keys();
        let wrapper = vec![7u8; 5_000];
        let tx = b"the payment without its wrapper".to_vec();
        let (st, k) = stage(&wrapper).expect("stages");
        let py = pay(&ek, &k, &tx).expect("pays");
        assert_eq!(st.len(), STRIPES, "⛔ the stage did not stripe over every lane");
        let all = |a: &[Vec<u8>], b: &[Vec<u8>]| a.iter().chain(b).cloned().collect::<Vec<_>>();
        let mut shuffled = all(&py, &st);
        shuffled.reverse(); // stripes arrive in any order
        assert_eq!(open_inbox(&shuffled, &dk), vec![(wrapper.clone(), tx.clone())], "⛔ the payee did not rebuild it");
        assert!(open_inbox(&st, &dk).is_empty(), "⛔ a stage with no pay opened (a cancelled payment leaked)");
        assert!(open_inbox(&all(&st, &py), &dk_other).is_empty(), "⛔ another payee rebuilt it");
        assert!(open_inbox(&all(&st[1..], &py), &dk).is_empty(), "⛔ a stage missing a stripe opened");
        let mut st2 = st.clone();
        let n = st2[0].len() - 1;
        st2[0][n] ^= 1;
        assert!(open_inbox(&all(&st2, &py), &dk).is_empty(), "⛔ a tampered stage opened");
        let mut py2 = py.clone();
        let n = py2[0].len() - 1;
        py2[0][n] ^= 1;
        assert!(open_inbox(&all(&st, &py2), &dk).is_empty(), "⛔ a tampered pay opened");
        let (st3, _) = stage(&wrapper).expect("another stage");
        assert!(open_inbox(&all(&st3, &py), &dk).is_empty(), "⛔ a pay opened another payment's stage");
        // V6c: the whole payment staged, the pay carrying only its key
        let (stw, kw) = stage_whole(&wrapper, &tx).expect("stages whole");
        let pyw = pay(&ek, &kw, &[]).expect("pays the key");
        assert!(pyw.iter().map(Vec::len).sum::<usize>() < 2_000, "⛔ the key-only pay is not small");
        assert_eq!(open_inbox(&all(&stw, &pyw), &dk), vec![(wrapper.clone(), tx.clone())], "⛔ the whole stage did not rebuild");
        assert!(open_inbox(&stw, &dk).is_empty(), "⛔ a whole stage opened without its pay (a declined charge leaked)");
        let body = serde_json::json!({ "a_hex": "00ff10", "n": 3, "s": "x" });
        assert_eq!(unpack_body(&pack_body(&body).expect("packs")), Some(body), "⛔ the packed body did not come back");
    }
}
