// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ PERFECT-CHAIN B4 (design 1′) — THE EPOCH TAG (docs/PERFECT-CHAIN-B4-EVOLVING-TAGS-DEEP-AUDIT-20261122.md).
//!
//! A spend never reveals its note's nullifier `nf`. It reveals the tag `τ_e = P(P(nf, H(e)), L(e))` (the production
//! Poseidon2 compression, the one the spend gate's blocks run), for the epoch `e` its carrier's end opens, in the slot
//! the nullifier held. `H(e)` names `e >> 10`, `L(e)` names `e & 1023`.
//! * **Double spend.** A spend lands in its stated epoch, so its record carries `τ_e`. A later spend at `x > e` proves
//!   `τ_x'` absent from every closed epoch `x'`, epoch `e` included, which carries `τ_e`; one at `x = e` meets it in the
//!   node's window.
//! * **Delegation.** `P(nf, H(e))` is a key for the 1,024 epochs of its block; a holder of it derives those tags only.
//!   BORROWED: Tachyon's evolving nullifiers and the tree-PRF prefix key.
//! * **Wire form.** A tag's 32 bytes are its canonical digest form, and a canonical digest tag is its own span key
//!   (`canon_chain::tag_lanes`), so a leaf's in-circuit tag IS its absence key.
//! * **The epoch's words.** `e`'s first span index `32e` as the span aux words `(w0, w1, w2)`; `H = [DOM_HI, w0 − lo, w1,
//!   w2, 0…]`, `L = [DOM_LO, lo, 0…]`, `lo = w0 mod 2^15`. A leaf reads them from the chain-bound aux of its first span
//!   (and so asserts the leaf opens an epoch); a spend states them in its bind ([`epoch_lanes`]).
//!
//! SOUND: `H`/`L` are injective in `e >> 10` / `e & 1023`; no ceiling on `e` (the three aux words hold the span index).
//! SCALE: two compressions a tag: fixed constants only.
//! AI RESISTANT: (a) — derived in circuit by the spend gate and the leaf; the node recomputes the words from its chain.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use usdm_decider::hiding_decider::Fa4;
use usdm_decider::poseidon2_compress::{compress, Digest};

use crate::absence_ssa::{base, Lanes};
use crate::span_chain::{span_aux, EPOCH_FIXED_SPANS};
use crate::ssa::{Addr, Builder, Ext, RATE, ZERO};

/// The domain words: ONE definition, the spend gate's (`usdm_decider::whir_rec_block`).
pub use usdm_decider::whir_rec_block::{TAG_HI_DOMAIN, TAG_LO_DOMAIN};
const LO_WORD_BITS: u8 = 15;
const ALIGN_BITS: u8 = 5;
const _: () = assert!(1u64 << ALIGN_BITS == EPOCH_FIXED_SPANS as u64);
const _: () = assert!(usdm_decider::whir_rec_block::TAG_EPOCH_SPANS == EPOCH_FIXED_SPANS as u64);

/// `e`'s words: the spend gate's own ([`usdm_decider::whir_rec_block::epoch_words`]), what a spend states in its bind.
#[must_use]
pub fn epoch_lanes(e: u64) -> Digest {
    usdm_decider::whir_rec_block::epoch_words(e)
}

/// `(H, L)` of an epoch from its words.
#[must_use]
pub fn halves_of(w: &Digest) -> (Digest, Digest) {
    usdm_decider::whir_rec_block::epoch_halves(w)
}

/// The high key of `nf`'s block holding epoch `e`: `P(nf, H(e))`.
#[must_use]
pub fn high_key(nf: &Digest, e: u64) -> Digest {
    compress(nf, &halves_of(&epoch_lanes(e)).0)
}

/// `τ_e`, natively: the spend gate's own ([`usdm_decider::whir_rec_block::epoch_tag`]).
#[must_use]
pub fn tag(nf: &Digest, e: u64) -> Digest {
    usdm_decider::whir_rec_block::epoch_tag(nf, e)
}

/// [`tag`] over lanes (the carrier's form).
#[must_use]
pub fn tag_lanes(nf: &Lanes, e: u64) -> Lanes {
    let d: Digest = core::array::from_fn(|i| u64::from(nf[i].as_canonical_u32()));
    let t = tag(&d, e);
    core::array::from_fn(|i| Fa4::from_u64(t[i]))
}

/// IN CIRCUIT: `τ` of the epoch whose FIRST span's aux words are `w0, w1, w2` (chain-bound by the caller), for the note
/// nullifier `nf`. Asserts the span opens an epoch (its low 5 bits zero), so a leaf can never state another epoch's tag.
pub fn emit_tag(b: &mut Builder, nf: [Addr; RATE], w0: Addr, w1: Addr, w2: Addr) -> [Addr; RATE] {
    let lo = b.bits(w0, ALIGN_BITS, LO_WORD_BITS).expect("k > 0 writes the low bits");
    let hi1 = b.sub(base(w0), base(lo));
    let dh = Ext([b.konst(Fa4::from_u64(TAG_HI_DOMAIN)), ZERO, ZERO, ZERO]);
    let dl = Ext([b.konst(Fa4::from_u64(TAG_LO_DOMAIN)), ZERO, ZERO, ZERO]);
    let z = Ext::ZERO;
    let n8: [Ext; 8] = core::array::from_fn(|i| base(nf[i]));
    let h = [dh, hi1, base(w1), base(w2), z, z, z, z];
    let l = [dl, base(lo), z, z, z, z, z, z];
    let k = crate::prod_perm_ssa::production_compress(b, n8, h);
    let t = crate::prod_perm_ssa::production_compress(b, k, l);
    // ⛔ SOUND-SPENDGATE-FREE-PERM: the tag is its compression FOLDED (lane 1 = lanes 1 + 0), the one spelling of
    // `usdm_decider::whir_rec_block::fold_tag_lanes`
    let lane1 = b.add(t[1], t[0]).0[0];
    core::array::from_fn(|i| if i == 1 { lane1 } else { t[i].0[0] })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dig(s: u64) -> Digest {
        core::array::from_fn(|i| (s.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(i as u32 * 7)) % 0x7F00_0000)
    }

    /// The leaf's words are the chain-bound span aux's: `epoch_words(e)` equals the split of `span_aux(32e)` (one encoding for
    /// the spend gate and the carrier).
    #[test]
    fn b4_the_gate_words_are_the_span_aux_words() {
        for e in [0u64, 1, 1023, 1024, 70_001, 1 << 40] {
            let s = span_aux(e * EPOCH_FIXED_SPANS as u64);
            let w0 = u64::from(s[0].as_canonical_u32());
            let lo = w0 & 0x7FFF;
            assert_eq!(epoch_lanes(e), [w0 - lo, u64::from(s[1].as_canonical_u32()), u64::from(s[2].as_canonical_u32()), lo, 0, 0, 0, 0], "epoch {e}");
        }
        assert_eq!(high_key(&dig(1), 5), compress(&dig(1), &halves_of(&epoch_lanes(5)).0));
    }

    /// Two epochs of one note give two tags; one epoch of two notes gives two tags; the halves split at 1,024.
    #[test]
    fn b4_tags_differ_by_epoch_and_note() {
        let nf = dig(5);
        assert_ne!(tag(&nf, 9), tag(&nf, 10));
        assert_ne!(tag(&nf, 9), tag(&dig(6), 9));
        assert_eq!(halves_of(&epoch_lanes(1023)).0, halves_of(&epoch_lanes(0)).0, "one block shares the high half");
        assert_ne!(halves_of(&epoch_lanes(1024)).0, halves_of(&epoch_lanes(1023)).0, "the next block has its own");
        assert_eq!(high_key(&nf, 2047), high_key(&nf, 1024));
    }

    /// The circuit's tag is the native one, from an epoch's first span aux words; an unaligned span is refused.
    #[test]
    fn b4_circuit_tag_matches_native() {
        let nf = dig(11);
        let nfl: Lanes = core::array::from_fn(|i| Fa4::from_u64(nf[i]));
        for e in [0u64, 1, 1023, 1024, 70_001] {
            let mut b = Builder::new();
            let s = span_aux(e * EPOCH_FIXED_SPANS as u64);
            let wa = b.load(&s[..3]);
            let na: [Addr; RATE] = b.load(&nfl).try_into().expect("eight lanes");
            let t = emit_tag(&mut b, na, wa[0], wa[1], wa[2]);
            assert!(b.mismatch.is_none(), "{:?}", b.mismatch);
            let tv: Lanes = core::array::from_fn(|i| b.val(t[i]));
            assert_eq!(tv, tag_lanes(&nfl, e), "epoch {e}: the circuit's tag is the native one");
        }
        let mut b = Builder::new();
        let s = span_aux(3 * EPOCH_FIXED_SPANS as u64 + 1);
        let wa = b.load(&s[..3]);
        let na: [Addr; RATE] = b.load(&nfl).try_into().expect("eight lanes");
        let _ = emit_tag(&mut b, na, wa[0], wa[1], wa[2]);
        assert!(b.mismatch.is_some(), "a span that does not open an epoch must not state an epoch's tag");
    }
}
