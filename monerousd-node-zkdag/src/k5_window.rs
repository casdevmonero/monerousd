// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! K5d AT THE NODE — the issuance window every node runs over K5's note keys (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 v2,
//! R3 and R9; build row K5d in scratchpad/scope/build/k5.tsv).
//!
//! * **One source of truth:** the rules are usdm-k5's own — `issuance::Window` refusing `Stale`, `NoRoot`, `BadPath` and
//!   `BindReused`, with `Tree`, `fold_path`, `bind_tag` and `issuance_leaf` — instantiated here, never copied. This module supplies
//!   only what is the CHAIN's: [`ChainCompress`], the chain's two-to-one Poseidon2 (the decider's `poseidon2_compress::compress`),
//!   so the roots a node folds are the roots the circuits fold; and [`committee_constants`], the chain's production round constants
//!   in the committee's layout, so the `com` and markers a committee computes on shares are the chain's own values.
//! * **Not yet wired into a block door:** the window admits K5 note outputs, which arrive with K5c's owner block (lane eco); this is
//!   the node half of the rules that door calls. The certification of each epoch's root of committee roots is owed (K5d).
//! * **Scale and after a year:** the window holds one root per epoch and the bind tags of the last `D_use` epochs — a constant for a
//!   constant `D_use` and issuance rate — and `advance` drops the rest; nothing accumulates past `D_use` epochs.
//! * **What protects it (AI resistance):** (b) code over (a) certified roots; a lying payer gains nothing — an output whose
//!   `compress(com, H(b'))` is not under a held root is `BadPath`, a second use of a key is `BindReused`.

pub use usdm_k5::issuance::{Compress, Digest, Output, Refusal, Window};

/// The chain's compression as usdm-k5's [`Compress`].
pub struct ChainCompress;

impl Compress for ChainCompress {
    fn compress(l: &Digest, r: &Digest) -> Digest {
        usdm_decider::poseidon2_compress::compress(l, r)
    }
}

/// The chain's production Poseidon2 round constants (`sponge_chain_air::production_constants`, the decider's seed) in the
/// committee's layout (`usdm_k5::poseidon_mpc::Constants`): beginning full rounds, ending full rounds, partial rounds.
pub fn committee_constants() -> usdm_k5::poseidon_mpc::Constants {
    use p3_field::PrimeField32;
    let rc = usdm_decider::sponge_chain_air::production_constants();
    let u = |x: p3_koala_bear::KoalaBear| u64::from(x.as_canonical_u32());
    usdm_k5::poseidon_mpc::Constants {
        initial: rc.beginning_full_round_constants.map(|r| r.map(u)),
        terminal: rc.ending_full_round_constants.map(|r| r.map(u)),
        internal: rc.partial_round_constants.map(u),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use usdm_k5::issuance::{issuance_leaf, Tree};

    fn d(x: u64) -> Digest {
        [x, x + 1, 7, 7, 7, 7, 7, 7]
    }

    /// usdm-k5's own pin scenario (issuance::tests::setup), with the chain's compression: two committees issue in `epoch`;
    /// committee 1's leaf 2 is (com, hbs).
    fn setup(epoch: u64, com: Digest, hbs: Digest) -> (Window, Output) {
        let c0 = Tree::new::<ChainCompress>(&[d(10), d(11)]);
        let leaves = [d(20), d(21), issuance_leaf::<ChainCompress>(&com, &hbs), d(23), d(24)];
        let c1 = Tree::new::<ChainCompress>(&leaves);
        let top = Tree::new::<ChainCompress>(&[c0.root(), c1.root()]);
        let mut w = Window::new(4);
        w.add_epoch_root(epoch, top.root());
        let path = |t: &Tree, i: usize| t.path(i).unwrap_or_default();
        let out = Output { issued: epoch, com, hbs, committee_index: 1, committee_path: path(&top, 1), leaf_index: 2, leaf_path: path(&c1, 2) };
        (w, out)
    }

    #[test]
    fn the_node_window_admits_what_usdm_k5_admits() {
        // TWO-PARTY-REVIEWED: the window is a pure function of the outputs a block carries, which EVERY node runs on the same
        // bytes; the second side here is usdm-k5's own pins (the same scenario, the same verdict order). The two-node agreement is
        // the block door's real-node check once K5c's owner block carries K5 outputs (lane eco), not a unit pin.
        let (mut w, out) = setup(100, d(1), d(2));
        let mut lie = out.clone();
        lie.hbs = d(99); // R9: a key the payer asked for itself
        let mut forged = out.clone();
        forged.com = d(55); // a com never issued
        let mut unknown = out.clone();
        unknown.issued = 101;
        let got = [
            w.admit::<ChainCompress>(105, &out),
            w.admit::<ChainCompress>(99, &out),
            w.admit::<ChainCompress>(101, &unknown),
            w.admit::<ChainCompress>(100, &lie),
            w.admit::<ChainCompress>(100, &forged),
            w.admit::<ChainCompress>(103, &out),
            w.admit::<ChainCompress>(104, &out),
        ];
        let want = [
            Err(Refusal::Stale),
            Err(Refusal::Stale),
            Err(Refusal::NoRoot),
            Err(Refusal::BadPath),
            Err(Refusal::BadPath),
            Ok(()),
            Err(Refusal::BindReused),
        ];
        assert_eq!(got, want);
        // and the roots it folds are the chain's: a tree of two leaves is one chain compression
        let t = Tree::new::<ChainCompress>(&[d(1), d(2)]);
        assert_eq!(t.root(), usdm_decider::poseidon2_compress::compress(&d(1), &d(2)));
    }

    #[test]
    fn the_committees_com_is_the_chains_compression_under_the_production_constants() {
        // TWO-PARTY-REVIEWED: two independent sides — the committee's MPC over shares (seven members, usdm-k5) and the chain's own
        // compression (the decider) — and the assertion is that they agree on the same key.
        use usdm_k5::mpc::{Committee, Fp, Shared, Stream, P_KOALA};
        let c = Committee::new(7, 3);
        let f = Fp { p: P_KOALA };
        let mut rngs: Vec<Stream> = (0..7u64).map(|i| Stream::new(b"node-com", i)).collect();
        let key: Digest = core::array::from_fn(|i| (i as u64 * 91 + 5) % (1 << 30));
        let shared: [Shared; 8] = core::array::from_fn(|i| c.deal(&f, key[i], c.d, &mut rngs[0]));
        let k = committee_constants();
        let com_shared = usdm_k5::marker::com_shared(&c, &shared, &k, &mut rngs).unwrap();
        let com = usdm_k5::marker::open_digest(&c, &com_shared).unwrap();
        assert_eq!(com, ChainCompress::compress(&key, &[usdm_k5::marker::COM_DOMAIN, 0, 0, 0, 0, 0, 0, 0]));
    }
}
