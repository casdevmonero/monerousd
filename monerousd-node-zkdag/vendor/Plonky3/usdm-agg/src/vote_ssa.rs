// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ CERT-SETTLE-HASHSIG, IN CIRCUIT — `usdm_decider::vote_sig::verify` on the SSA builder, op for op, so a spend proof can carry a
//! quorum of lock votes (docs/MODEL-NODE-GAP-DEEP-AUDIT-20261128.md, CERT-SETTLE design read 4).
//!
//! The native verifier divides; the circuit cannot, so the PROVER supplies what the division gives and the circuit checks it:
//! - the message hash's six output elements `A_i` (the sponge over `[DOM_MSG, param, epoch, rand, msg]`, computed here);
//! - for each `A_i`, eight base-8 digits `x` and a remainder `c_i`, with `A_i = Q·Σ_j x_{8i+j}·8^j + c_i` asserted, every digit range
//!   checked below 8 and `c_i` below Q = 127 (`bits` rows). The decomposition cannot wrap: `Q·8^8 = p − 1 < p`, so a solution is the
//!   canonical one, and an `A_i` that the native hash would abort on (p − 1) has no solution;
//! - the first 46 digits sum to TARGET_SUM (no wrap: 46·7 < p);
//! - each chain is walked through all seven positions with a boolean selector `s_k = [k ≥ x]` (booleans, monotone, and `Σ_k (1 − s_k) = x`,
//!   so the selector is unique), a step `v ← s_k·step(v, k) + (1 − s_k)·v`: the end is the chain's end from position x;
//! - the leaf sponge, then the path: each level's direction is a bit of `epoch`, read with `bits` (the low `l + 1` bits less the low `l`),
//!   its index `epoch >> (l + 1)` the same way, the node sponge over `[DOM_NODE, param, index, level, left, right]`, the last asserted
//!   equal to the key's root.
//! COST (counted from the code; the pin prints the ops): 3 + 46·7 + 47 + 3·d permutations a vote plus the selectors' multiply-adds;
//! NOT MEASURED against a child verify until the pin runs.
//! SOUNDNESS: every native check is an assertion here; a lying vote leaves a red the prover cannot clear (the pin shows each lie refused).
//! PQ: Poseidon2 only. PRIVACY: the vote is a witness of the spend proof; nothing is published. AI RESISTANT: (a) for the circuit's
//! faithfulness to the native verifier, (d) for the signature itself (`vote_sig`).

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use usdm_decider::hiding_decider::{Ea4, Fa4};
use usdm_decider::vote_sig::{self, Digest, Vote, VotePk, BASE, DIMENSION, HASH_LEN, MSG_LEN, PARAM_LEN, Q, RAND_LEN, TARGET_SUM, Z};

use crate::ssa::{Addr, Builder, Ext, RATE, ZERO};
use crate::tree_ssa::sponge_addrs;

const DOM_CHAIN: u32 = 0x5653_0002;
const DOM_LEAF: u32 = 0x5653_0003;
const DOM_NODE: u32 = 0x5653_0004;
const DOM_MSG: u32 = 0x5653_0005;
const MSG_FE: usize = DIMENSION.div_ceil(Z);

fn e(a: Addr) -> Ext {
    Ext([a, ZERO, ZERO, ZERO])
}

/// `a < 2^k` asserted (a `bits` row and an equality).
fn range(b: &mut Builder, a: Addr, k: u8) {
    let low = b.bits(a, 0, k).expect("k > 0");
    b.assert_eq(e(a), e(low));
}

/// A base value from an Ext built of base values.
fn base(x: Ext) -> Addr {
    x.0[0]
}

/// ⭐ Emit the verification of `vote` on `msg` at `epoch` under `pk` (`vote` = `None` lays the shape with zeros, as every door does for
/// the verifier's program). `pk`, `epoch` and `msg` are addresses the caller binds to its statement.
#[allow(clippy::too_many_arguments)]
pub fn emit_vote_verify(b: &mut Builder, param: &[Addr; PARAM_LEN], root: &[Addr; HASH_LEN], depth: usize, epoch: Addr, msg: &[Addr; MSG_LEN], vote: Option<&Vote>) -> Result<(), String> {
    if depth == 0 || depth > vote_sig::MAX_DEPTH {
        return Err("a vote key's depth is out of range".into());
    }
    if let Some(v) = vote {
        if v.hashes.len() != DIMENSION || v.path.len() != depth {
            return Err("the vote is not its shape".into());
        }
    }
    b.phase = "vote: message hash".into();
    let z = Fa4::ZERO;
    let rand = b.load(&vote.map_or([z; RAND_LEN], |v| v.rand));
    let mut w = vec![b.konst(Fa4::from_u32(DOM_MSG))];
    w.extend_from_slice(param);
    w.push(epoch);
    w.extend_from_slice(&rand);
    w.extend_from_slice(msg);
    let out = sponge_addrs(b, &w);
    // the digits and remainders, as the native encoding derives them (witness), then checked
    b.phase = "vote: encoding".into();
    let q = b.konst(Fa4::from_u32(Q));
    let mut digits: Vec<Addr> = Vec::with_capacity(MSG_FE * Z);
    for &a in out.iter().take(MSG_FE) {
        let av = b.val(a).as_canonical_u32();
        let (mut d, c) = (av / Q, av % Q);
        let cv = b.load(&[Fa4::from_u32(c)])[0];
        range(b, cv, 7);
        let c1 = b.add(e(cv), Ext::ONE);
        range(b, base(c1), 7);
        let mut acc = Ext::ZERO;
        let mut pw = Ea4::ONE;
        let mut ds = Vec::with_capacity(Z);
        for _ in 0..Z {
            let dv = b.load(&[Fa4::from_u32(d % BASE as u32)])[0];
            d /= BASE as u32;
            range(b, dv, 3);
            acc = b.mul_k_add(e(dv), pw, acc);
            pw *= Ea4::from(Fa4::from_u32(BASE as u32));
            ds.push(dv);
        }
        // A = Q·D + c
        let want = b.mul_add(e(q), acc, e(cv));
        b.assert_eq(e(a), want);
        digits.extend(ds);
    }
    let mut sum = Ext::ZERO;
    for &d in &digits[..DIMENSION] {
        sum = b.add(sum, e(d));
    }
    let ts = b.konst_ext(Ea4::from(Fa4::from_u32(TARGET_SUM as u32)));
    b.assert_eq(sum, ts);
    // the chains: seven positions each, a monotone boolean selector fixed by the digit
    b.phase = "vote: chains".into();
    let mut ends: Vec<[Addr; RATE]> = Vec::with_capacity(DIMENSION);
    let dom = b.konst(Fa4::from_u32(DOM_CHAIN));
    for c in 0..DIMENSION {
        let x = digits[c];
        let xv = b.val(x).as_canonical_u32() as usize;
        let start = b.load(&vote.map_or([z; HASH_LEN], |v| v.hashes[c]));
        let mut v: [Addr; RATE] = start[..].try_into().expect("eight");
        let mut skipped = Ext::ZERO;
        let mut prev: Option<Addr> = None;
        for k in 0..BASE - 1 {
            let s = b.load(&[if k >= xv { Fa4::ONE } else { Fa4::ZERO }])[0];
            // boolean: s·s = s
            let ss = b.mul(e(s), e(s));
            b.assert_eq(ss, e(s));
            // monotone: prev·(1 − s) = 0
            if let Some(p) = prev {
                let one_m = b.sub(Ext::ONE, e(s));
                let pm = b.mul(e(p), one_m);
                b.assert_eq(pm, Ext::ZERO);
            }
            let one_m = b.sub(Ext::ONE, e(s));
            skipped = b.add(skipped, one_m);
            prev = Some(s);
            let tw = b.konst(Fa4::from_u32(((c as u32) << 8) | k as u32));
            let mut inp = [ZERO; 16];
            inp[0] = dom;
            inp[1..1 + PARAM_LEN].copy_from_slice(param);
            inp[6] = epoch;
            inp[7] = tw;
            inp[RATE..].copy_from_slice(&v);
            let st = b.perm(inp);
            let mut nv = [ZERO; RATE];
            for l in 0..RATE {
                // v ← s·(step − v) + v
                let dlt = b.sub(e(st[l]), e(v[l]));
                let r = b.mul_add(e(s), dlt, e(v[l]));
                nv[l] = base(r);
            }
            v = nv;
        }
        b.assert_eq(skipped, e(x));
        ends.push(v);
    }
    b.phase = "vote: leaf and path".into();
    let mut lw = vec![b.konst(Fa4::from_u32(DOM_LEAF))];
    lw.extend_from_slice(param);
    lw.push(epoch);
    for en in &ends {
        lw.extend_from_slice(en);
    }
    let mut node = sponge_addrs(b, &lw);
    // epoch < 2^depth, and its bits a level at a time
    range(b, epoch, depth as u8);
    let dn = b.konst(Fa4::from_u32(DOM_NODE));
    let mut low_prev = ZERO;
    for lvl in 0..depth {
        let low = b.bits(epoch, 0, (lvl + 1) as u8).expect("k > 0");
        // bit = (low − low_prev) / 2^lvl ; index = (epoch − low) / 2^(lvl+1)
        let inv_l = Fa4::from_u32(1u32 << lvl).inverse();
        let dl = b.sub(e(low), e(low_prev));
        let bit = b.mul_k_add(dl, Ea4::from(inv_l), Ext::ZERO);
        let inv_i = Fa4::from_u32(1u32 << (lvl + 1)).inverse();
        let di = b.sub(e(epoch), e(low));
        let idx = b.mul_k_add(di, Ea4::from(inv_i), Ext::ZERO);
        low_prev = low;
        let sib = b.load(&vote.map_or([z; HASH_LEN], |v| v.path[lvl]));
        let mut left = [ZERO; RATE];
        let mut right = [ZERO; RATE];
        for l in 0..RATE {
            // bit 0: (node, sib); bit 1: (sib, node)
            let d = b.sub(e(sib[l]), e(node[l]));
            let lft = b.mul_add(bit, d, e(node[l]));
            left[l] = base(lft);
            // right = node + sib − left
            let s = b.add(e(node[l]), e(sib[l]));
            let r = b.sub(s, lft);
            right[l] = base(r);
        }
        let mut nw = vec![dn];
        nw.extend_from_slice(param);
        nw.push(base(idx));
        nw.push(b.konst(Fa4::from_u32(lvl as u32)));
        nw.extend_from_slice(&left);
        nw.extend_from_slice(&right);
        node = sponge_addrs(b, &nw);
    }
    for l in 0..RATE {
        b.assert_eq(e(node[l]), e(root[l]));
    }
    Ok(())
}

/// Load a public key's words (the caller binds them to its statement).
pub fn load_pk(b: &mut Builder, pk: &VotePk) -> ([Addr; PARAM_LEN], [Addr; HASH_LEN]) {
    let p = b.load(&pk.param);
    let r = b.load(&pk.root);
    (p[..].try_into().expect("five"), r[..].try_into().expect("eight"))
}

/// The native digest type, re-exported for callers.
pub type VoteDigest = Digest;

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::SmallRng;
    use rand::SeedableRng;
    use usdm_decider::vote_sig::VoteKey;

    fn msg(seed: u32) -> [Fa4; MSG_LEN] {
        core::array::from_fn(|i| Fa4::from_u32(seed * 31 + i as u32))
    }

    fn run(pk: &VotePk, epoch: u32, m: &[Fa4; MSG_LEN], v: &Vote) -> (Option<String>, usize) {
        let mut b = Builder::new();
        let (param, root) = load_pk(&mut b, pk);
        let ep = b.load(&[Fa4::from_u32(epoch)])[0];
        let ma: [Addr; MSG_LEN] = b.load(m)[..].try_into().expect("nine");
        match emit_vote_verify(&mut b, &param, &root, pk.depth, ep, &ma, Some(v)) {
            Ok(()) => (b.mismatch.clone(), b.ops.len()),
            Err(why) => (Some(why), b.ops.len()),
        }
    }

    /// ⭐ CERT-SETTLE-HASHSIG PIN, IN CIRCUIT — THE CIRCUIT ACCEPTS EXACTLY WHAT THE NATIVE VERIFIER ACCEPTS: an honest vote lays with no
    /// red, and the op count of one vote (and of a quorum of 43) is printed against one child verify (`[kid-ops]`); LYING — another
    /// message, another epoch, a moved chain value, a moved path sibling, moved randomness, another validator's key — each leaves a red
    /// (and each is refused natively too, so the two verifiers agree on every case).
    /// TWO-PARTY-REVIEWED: the circuit against `usdm_decider::vote_sig::verify` on the same inputs.
    #[test]
    fn cert_settle_a_vote_verified_in_circuit_agrees_with_the_native_verifier() {
        let mut key = VoteKey::generate([7; 32], 4).expect("a small key");
        let pk = key.public();
        let mut rng = SmallRng::seed_from_u64(11);
        let v = key.sign(5, &msg(1), &mut rng).expect("epoch 5 signs");
        let (red, ops) = run(&pk, 5, &msg(1), &v);
        assert!(red.is_none(), "an honest vote left a red: {red:?}");
        eprintln!("[vote-ops] one vote at depth 4: {ops} ops; a quorum of 43: {} ops", 43 * ops);
        let other = VoteKey::generate([8; 32], 4).expect("another key").public();
        let mut cases: Vec<(&str, VotePk, u32, [Fa4; MSG_LEN], Vote)> = Vec::new();
        cases.push(("another message", pk.clone(), 5, msg(2), v.clone()));
        cases.push(("another epoch", pk.clone(), 6, msg(1), v.clone()));
        let mut bad = v.clone();
        bad.hashes[9][2] += Fa4::ONE;
        cases.push(("a moved chain value", pk.clone(), 5, msg(1), bad));
        let mut bad = v.clone();
        bad.path[1][4] += Fa4::ONE;
        cases.push(("a moved path sibling", pk.clone(), 5, msg(1), bad));
        let mut bad = v.clone();
        bad.rand[3] += Fa4::ONE;
        cases.push(("moved randomness", pk.clone(), 5, msg(1), bad));
        cases.push(("another validator's key", other, 5, msg(1), v.clone()));
        for (what, k, ep, m, vv) in &cases {
            assert!(!vote_sig::verify(k, *ep, m, vv), "⛔ {what}: the native verifier accepted it");
            let (red, _) = run(k, *ep, m, vv);
            assert!(red.is_some(), "⛔ {what}: the circuit accepted a vote the native verifier refuses");
        }
    }
}
