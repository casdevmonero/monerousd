// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! The values the committee derives from a note key it holds only in shares, by the chain's own compression
//! (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 v2 items 2 and 5):
//! * [`com_shared`] — the note key's commitment `com = P(k_N, COM_DOMAIN)`, opened once when the key enters the pool (it goes into
//!   the issuance leaf and the note); hiding because `k_N` is 240 uniform secret bits (pool::KEY_BITS);
//! * [`marker_shared`] — a row's fresh marker after shuffle round `round`, `P(k_N, [POS_DOMAIN, round, 0…])`, opened for every row
//!   so a returning owner finds its row by computing its own marker — one lookup, no scan, and a marker of one round tells nothing
//!   about another round's (the round is inside the hash).
//! Both are `poseidon_mpc::compress` over shared lanes; the owner computes the same values in the clear with the chain's compression.
//! Cost: one permutation (296 multiplications) a value; nothing is kept but the opened digest.

use crate::mpc::{Committee, Fp, Shared, Stream, P_KOALA};
use crate::poseidon_mpc::{compress, Constants};

/// Domain of the note-key commitment ("K5co").
pub const COM_DOMAIN: u64 = 0x4b35_636f;
/// Domain of a shuffle round's row marker ("K5po").
pub const POS_DOMAIN: u64 = 0x4b35_706f;

const F: Fp = Fp { p: P_KOALA };

fn public(c: &Committee, lanes: [u64; 8]) -> [Shared; 8] {
    // a public constant is a sharing of degree 0: every member holds the value itself
    core::array::from_fn(|i| vec![lanes[i] % P_KOALA; c.n])
}

/// `com = P(k_N, COM_DOMAIN)` from the key's shared lanes.
pub fn com_shared(c: &Committee, key: &[Shared; 8], k: &Constants, rngs: &mut [Stream]) -> Result<[Shared; 8], usize> {
    compress(c, key, &public(c, [COM_DOMAIN, 0, 0, 0, 0, 0, 0, 0]), k, rngs)
}

/// A row's marker after shuffle round `round`.
pub fn marker_shared(c: &Committee, key: &[Shared; 8], round: u64, k: &Constants, rngs: &mut [Stream]) -> Result<[Shared; 8], usize> {
    compress(c, key, &public(c, [POS_DOMAIN, round % P_KOALA, 0, 0, 0, 0, 0, 0]), k, rngs)
}

/// Open a shared digest (all eight lanes, each checked as a Reed–Solomon word).
pub fn open_digest(c: &Committee, d: &[Shared; 8]) -> Result<[u64; 8], usize> {
    let mut out = [0u64; 8];
    for (i, lane) in d.iter().enumerate() {
        out[i] = crate::mpc::open_checked(c, &F, lane, c.d)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon_mpc::{HALF_FULL, PARTIAL, WIDTH};
    use p3_field::{PrimeCharacteristicRing, PrimeField32};
    use p3_koala_bear::KoalaBear;
    use p3_symmetric::Permutation;
    use rand::distr::StandardUniform;
    use rand::{RngExt, SeedableRng};

    fn chain(seed: u64) -> (Constants, p3_koala_bear::Poseidon2KoalaBear<WIDTH>) {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(seed);
        let initial: [[KoalaBear; WIDTH]; HALF_FULL] = core::array::from_fn(|_| rng.sample(StandardUniform));
        let terminal: [[KoalaBear; WIDTH]; HALF_FULL] = core::array::from_fn(|_| rng.sample(StandardUniform));
        let internal: [KoalaBear; PARTIAL] = core::array::from_fn(|_| rng.sample(StandardUniform));
        let u = |x: KoalaBear| u64::from(x.as_canonical_u32());
        let k = Constants { initial: initial.map(|r| r.map(u)), terminal: terminal.map(|r| r.map(u)), internal: internal.map(u) };
        (k, p3_koala_bear::Poseidon2KoalaBear::<WIDTH>::new_from_rng_128(&mut rand::rngs::SmallRng::seed_from_u64(seed)))
    }

    /// The chain's compression in the clear: one permutation over [left ‖ right], the first 8 lanes.
    fn plain(perm: &p3_koala_bear::Poseidon2KoalaBear<WIDTH>, l: [u64; 8], r: [u64; 8]) -> [u64; 8] {
        let mut s: [KoalaBear; WIDTH] = core::array::from_fn(|i| KoalaBear::from_u64(if i < 8 { l[i] } else { r[i - 8] }));
        perm.permute_mut(&mut s);
        core::array::from_fn(|i| u64::from(s[i].as_canonical_u32()))
    }

    #[test]
    fn the_committees_com_and_markers_are_what_the_owner_computes_in_the_clear() {
        let c = Committee::new(7, 3);
        let mut rngs: Vec<Stream> = (0..7u64).map(|i| Stream::new(b"marker", i)).collect();
        let (k, perm) = chain(0);
        let key: [u64; 8] = core::array::from_fn(|i| (i as u64 * 97_531 + 11) % (1 << 30));
        let shared: [Shared; 8] = core::array::from_fn(|i| c.deal(&F, key[i], c.d, &mut rngs[0]));
        let com = open_digest(&c, &com_shared(&c, &shared, &k, &mut rngs).unwrap()).unwrap();
        assert_eq!(com, plain(&perm, key, [COM_DOMAIN, 0, 0, 0, 0, 0, 0, 0]));
        let m1 = open_digest(&c, &marker_shared(&c, &shared, 1, &k, &mut rngs).unwrap()).unwrap();
        let m2 = open_digest(&c, &marker_shared(&c, &shared, 2, &k, &mut rngs).unwrap()).unwrap();
        assert_eq!(m1, plain(&perm, key, [POS_DOMAIN, 1, 0, 0, 0, 0, 0, 0]));
        assert_ne!(m1, m2, "a round's marker is not another round's");
        assert_ne!(m1, com, "a marker never repeats the commitment");
    }

    #[test]
    fn a_member_that_holds_a_wrong_key_share_is_named_when_com_is_computed_and_no_com_opens() {
        // the lie enters the whole permutation (the linear layer spreads it over every lane of that member), and the first
        // multiplication's Reed-Solomon check names the member: the committee gets Err(liar), never a wrong com and never a crash
        let c = Committee::new(7, 2);
        let mut rngs: Vec<Stream> = (0..7u64).map(|i| Stream::new(b"marker-liar", i)).collect();
        let (k, _) = chain(0);
        let key: [u64; 8] = core::array::from_fn(|i| (i as u64 * 7_919 + 3) % (1 << 30));
        let mut shared: [Shared; 8] = core::array::from_fn(|i| c.deal(&F, key[i], c.d, &mut rngs[0]));
        assert!(com_shared(&c, &shared, &k, &mut rngs).is_ok(), "the honest committee computes com");
        shared[3][4] = (shared[3][4] + 1) % P_KOALA;
        assert_eq!(com_shared(&c, &shared, &k, &mut rngs).map(|_| ()), Err(4));
        assert_eq!(marker_shared(&c, &shared, 9, &k, &mut rngs).map(|_| ()), Err(4));
    }

    fn key_of(seed: u64) -> [u64; 8] {
        core::array::from_fn(|i| (i as u64 * 104_729 + seed * 7_919 + 1) % (1 << 30))
    }

    #[test]
    fn a_gone_member_is_an_erasure_and_com_still_opens() {
        let mut c = Committee::new(9, 3);
        let mut rngs: Vec<Stream> = (0..9u64).map(|i| Stream::new(b"marker-gone", i)).collect();
        let (k, perm) = chain(0);
        let key = key_of(1);
        let shared: [Shared; 8] = core::array::from_fn(|i| c.deal(&F, key[i], c.d, &mut rngs[0]));
        c.active[6] = false; // stops answering mid-epoch, before anyone eliminates it
        let com = open_digest(&c, &com_shared(&c, &shared, &k, &mut rngs).unwrap()).unwrap();
        assert_eq!(com, plain(&perm, key, [COM_DOMAIN, 0, 0, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn an_adversary_that_silences_its_members_stops_nothing_and_privacy_holds() {
        // the adversary holds 3 of 13 seats (fewer than d + 1 = 6) and silences all of them; they are eliminated, the degree falls
        // with them, the key is reshared among the 10 left, and com is still the owner's com
        let mut c = Committee::new(13, 5);
        let mut rngs: Vec<Stream> = (0..13u64).map(|i| Stream::new(b"marker-silenced", i)).collect();
        let (k, perm) = chain(0);
        let key = key_of(2);
        let mut shared: [Shared; 8] = core::array::from_fn(|i| c.deal(&F, key[i], c.d, &mut rngs[0]));
        let corrupt = [2usize, 6, 11];
        let old = c.eliminate(&corrupt);
        for lane in shared.iter_mut() {
            *lane = c.lower(&F, lane, old, &mut rngs, None).unwrap();
        }
        assert_eq!(c.d, 2, "the degree fell by exactly the three removed");
        // privacy of what is left: every lowered lane is a FULL degree-2 sharing — no polynomial of degree 1 fits it, so no two
        // members' shares fix the key (a lowering that collapsed the degree would make this fail)
        for lane in &shared {
            assert!(crate::mpc::decode(&c, &F, lane, c.d - 1).is_err(), "a lowered lane fits a degree-1 polynomial");
        }
        let com = open_digest(&c, &com_shared(&c, &shared, &k, &mut rngs).unwrap()).unwrap();
        assert_eq!(com, plain(&perm, key, [COM_DOMAIN, 0, 0, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn the_committee_never_stops_in_a_seeded_sweep_of_eliminations() {
        // 12 seeds: 0..=5 of 13 members eliminated (any of them), every key lane lowered, com still the owner's com
        let (k, perm) = chain(0);
        for seed in 0..12u64 {
            let mut c = Committee::new(13, 5);
            let mut rngs: Vec<Stream> = (0..13u64).map(|i| Stream::new(b"marker-sweep", seed * 100 + i)).collect();
            let key = key_of(seed);
            let mut shared: [Shared; 8] = core::array::from_fn(|i| c.deal(&F, key[i], c.d, &mut rngs[0]));
            let mut pick = Stream::new(b"marker-sweep-pick", seed);
            let count = pick.below(6) as usize;
            let mut gone: Vec<usize> = Vec::new();
            while gone.len() < count {
                let g = pick.below(13) as usize;
                if !gone.contains(&g) {
                    gone.push(g);
                }
            }
            let old = c.eliminate(&gone);
            for lane in shared.iter_mut() {
                *lane = c.lower(&F, lane, old, &mut rngs, None).unwrap();
            }
            assert!(c.locating(), "seed {seed}: gone {gone:?}");
            let com = open_digest(&c, &com_shared(&c, &shared, &k, &mut rngs).unwrap()).unwrap();
            assert_eq!(com, plain(&perm, key, [COM_DOMAIN, 0, 0, 0, 0, 0, 0, 0]), "seed {seed}: gone {gone:?}");
        }
    }
}
