// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! K5 — money received while its owner is away never expires and is never unreceivable
//! (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 v2).
//!
//! This crate holds the pieces that are pure functions of bytes, so each is proven by its own unit tests in seconds:
//! * [`ring`] — ML-KEM's ring R_q = Z_3329[X]/(X^256 + 1) and rank-3 vectors over it;
//! * [`shamir`] — t-of-n Shamir sharing over Z_q;
//! * [`mlwe`] — K5b: the one-time Module-LWE key a payer derives from a payee's address, and the committee's linear encryption of
//!   a note key from its members' shares.
//!
//! Nothing here holds state; after a year of use nothing accumulates.

pub mod issuance;
pub mod marker;
pub mod mlwe;
pub mod mpc;
pub mod pir;
pub mod pool;
pub mod poseidon_mpc;
pub mod ring;
pub mod shamir;
pub mod shuffle;
pub mod xof;

#[cfg(test)]
mod shake_pins {
    /// One u64 fingerprint of a sequence of values (FNV-1a over their little-endian bytes): a change of any SHAKE-derived value
    /// changes it.
    fn fp(values: impl IntoIterator<Item = u64>) -> u64 {
        values.into_iter().fold(0xcbf2_9ce4_8422_2325u64, |h, v| {
            v.to_le_bytes().iter().fold(h, |h, &b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3))
        })
    }

    /// Every value usdm-k5 draws from SHAKE, fingerprinted: the common matrix (SHAKE128), an address key and its one-time key
    /// (SHAKE256 noise), the key hash, the PIR public matrix and a member's stream. Pinned on the tiny-keccak build (lane k5,
    /// 2026-12-03) so a change of SHAKE implementation is shown to change no byte.
    #[test]
    fn every_shake_derived_value_is_pinned_byte_for_byte() {
        let a = crate::mlwe::common_matrix();
        let fa = fp(a.iter().flat_map(|row| row.iter().flat_map(|p| p.0.iter().map(|&c| c as u64))));
        let mut seed = [0u8; 32];
        seed[0] = 7;
        let addr = crate::mlwe::address_key(&a, &seed);
        let fb = fp(addr.b.iter().flat_map(|p| p.0.iter().map(|&c| c as u64)));
        let (bp, _) = crate::mlwe::one_time_key(&a, &addr.b, &seed);
        let fk = fp(crate::issuance::key_hash(&bp));
        let fpir = fp(crate::pir::public_matrix(3, &seed).into_iter().flatten().map(u64::from));
        let mut st = crate::mpc::Stream::new(b"pin", 7);
        let mut draws: Vec<u64> = (0..16).map(|_| st.below(1 << 32)).collect();
        draws.extend((0..16).map(|_| st.bit()));
        let fs = fp(draws);

        assert_eq!([fa, fb, fk, fpir, fs], PINNED);
    }

    /// Captured on the tiny-keccak build at 05:3x, 2026-12-03 (lane k5): common matrix, address key, key hash, PIR matrix, stream.
    const PINNED: [u64; 5] = [0xefb0_0a44_8cfc_b10f, 0x8888_a672_e73b_d0e9, 0x7418_159f_ebc8_2f52, 0x2017_3611_7f89_b1ed, 0xbf7b_a66d_92c7_81d0];
}
