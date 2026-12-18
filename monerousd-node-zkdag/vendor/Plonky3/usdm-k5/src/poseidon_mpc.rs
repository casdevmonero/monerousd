// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! The chain's Poseidon2 (KoalaBear, width 16, x³ S-box) computed by the committee on SHARED state — what the note-key commitment
//! `com = P(k_N, r)` (K5a), the blind fold's tag (K5e) and the shuffle's fresh markers (K5f) need, with no member seeing an input or
//! an output (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 v2 items 2, 4, 5).
//!
//! * **Linear layers are free:** the external (MDS-light) and internal layers are linear maps, so every member applies the chain's
//!   OWN layers (`GenericPoseidon2LinearLayersKoalaBear`, the generic form the AIR also uses) to its own share vector; adding a round
//!   constant is adding a public constant to every share. Only the S-box costs: x³ = two multiplications.
//! * **One source of truth:** the round constants are a parameter ([`Constants`]); a node passes the decider's
//!   `constants_for_seed(REC_DECIDER_SEED)`, so this crate holds no copy of them. The pin
//!   `the_committees_permutation_is_the_chains_permutation` runs the committee's permutation on shares of a random state and checks
//!   it opens to the chain's own `Poseidon2KoalaBear::<16>` built from the same seed.
//! * **Cost:** (2 · 4 full rounds × 16 + 20 partial) S-boxes × 2 = 296 multiplications a permutation, in (8 + 20) × 2 = 56 rounds.
//! * A lying member is found at its multiplication's opening (mpc::open_checked) and excluded: `Err(i)`, never a crash.

use crate::mpc::{Committee, Fp, Shared, Stream, P_KOALA};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{GenericPoseidon2LinearLayersKoalaBear, KoalaBear};
use p3_poseidon2::GenericPoseidon2LinearLayers;

/// The width.
pub const WIDTH: usize = 16;
/// Full rounds on each side.
pub const HALF_FULL: usize = 4;
/// Partial rounds.
pub const PARTIAL: usize = 20;

/// The permutation's round constants as canonical u64 (the decider's `constants_for_seed` in production).
#[derive(Clone, Debug)]
pub struct Constants {
    pub initial: [[u64; WIDTH]; HALF_FULL],
    pub terminal: [[u64; WIDTH]; HALF_FULL],
    pub internal: [u64; PARTIAL],
}

const F: Fp = Fp { p: P_KOALA };

/// Apply a linear layer to every member's share vector.
fn linear(c: &Committee, state: &mut [Shared; WIDTH], external: bool) {
    for m in 0..c.n {
        let mut v: [KoalaBear; WIDTH] = core::array::from_fn(|lane| KoalaBear::from_u64(state[lane][m]));
        if external {
            GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut v);
        } else {
            GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut v);
        }
        for lane in 0..WIDTH {
            state[lane][m] = u64::from(v[lane].as_canonical_u32());
        }
    }
}

fn cube(c: &Committee, x: &Shared, rngs: &mut [Stream]) -> Result<Shared, usize> {
    let x2 = c.mul(&F, x, x, rngs, None)?;
    c.mul(&F, &x2, x, rngs, None)
}

/// The chain's Poseidon2 on shared state, in place. `Err(i)`: member i lied in a multiplication's opening.
pub fn permute(c: &Committee, state: &mut [Shared; WIDTH], k: &Constants, rngs: &mut [Stream]) -> Result<(), usize> {
    linear(c, state, true);
    for rc in &k.initial {
        for lane in 0..WIDTH {
            state[lane] = cube(c, &c.add_const(&F, &state[lane], rc[lane]), rngs)?;
        }
        linear(c, state, true);
    }
    for &rc in &k.internal {
        state[0] = cube(c, &c.add_const(&F, &state[0], rc), rngs)?;
        linear(c, state, false);
    }
    for rc in &k.terminal {
        for lane in 0..WIDTH {
            state[lane] = cube(c, &c.add_const(&F, &state[lane], rc[lane]), rngs)?;
        }
        linear(c, state, true);
    }
    Ok(())
}

/// The chain's two-to-one compression on shared digests: one permutation over `[left ‖ right]`, the first 8 lanes kept
/// (the decider's `poseidon2_compress::compress`, shared).
pub fn compress(c: &Committee, left: &[Shared; 8], right: &[Shared; 8], k: &Constants, rngs: &mut [Stream]) -> Result<[Shared; 8], usize> {
    let mut state: [Shared; WIDTH] = core::array::from_fn(|i| if i < 8 { left[i].clone() } else { right[i - 8].clone() });
    permute(c, &mut state, k, rngs)?;
    Ok(core::array::from_fn(|i| state[i].clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_symmetric::Permutation;
    use rand::distr::StandardUniform;
    use rand::{RngExt, SeedableRng};

    /// The constants the chain's permutation draws from `seed` (Poseidon2::new_from_rng_128's order: initial, terminal, internal).
    fn chain_constants(seed: u64) -> Constants {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(seed);
        let initial: [[KoalaBear; WIDTH]; HALF_FULL] = core::array::from_fn(|_| rng.sample(StandardUniform));
        let terminal: [[KoalaBear; WIDTH]; HALF_FULL] = core::array::from_fn(|_| rng.sample(StandardUniform));
        let internal: [KoalaBear; PARTIAL] = core::array::from_fn(|_| rng.sample(StandardUniform));
        let u = |x: KoalaBear| u64::from(x.as_canonical_u32());
        Constants {
            initial: initial.map(|r| r.map(u)),
            terminal: terminal.map(|r| r.map(u)),
            internal: internal.map(u),
        }
    }

    #[test]
    fn the_committees_permutation_is_the_chains_permutation() {
        let c = Committee::new(7, 3);
        let mut rngs: Vec<Stream> = (0..7u64).map(|i| Stream::new(b"poseidon-mpc", i)).collect();
        for seed in [0u64, 5] {
            let k = chain_constants(seed);
            let chain = p3_koala_bear::Poseidon2KoalaBear::<WIDTH>::new_from_rng_128(&mut rand::rngs::SmallRng::seed_from_u64(seed));
            let plain: [u64; WIDTH] = core::array::from_fn(|i| (i as u64 + 1) * 1_000_003 % P_KOALA);
            let mut shared: [Shared; WIDTH] = core::array::from_fn(|i| c.deal(&F, plain[i], c.d, &mut rngs[0]));
            permute(&c, &mut shared, &k, &mut rngs).unwrap();
            let mut want: [KoalaBear; WIDTH] = plain.map(KoalaBear::from_u64);
            chain.permute_mut(&mut want);
            for lane in 0..WIDTH {
                assert_eq!(c.open(&F, &shared[lane], c.d), u64::from(want[lane].as_canonical_u32()), "seed {seed} lane {lane}");
            }
        }
    }

    #[test]
    fn a_permutation_costs_296_multiplications() {
        // 4 + 4 full rounds × 16 lanes × a cube (2 multiplications) + 20 partial rounds × 2 = 256 + 40, whatever the committee size
        for (n, d) in [(7usize, 3usize), (13, 6)] {
            let c = Committee::new(n, d);
            let mut rngs: Vec<Stream> = (0..n as u64).map(|i| Stream::new(b"poseidon-cost", i)).collect();
            let k = chain_constants(0);
            let mut shared: [Shared; WIDTH] = core::array::from_fn(|i| c.deal(&F, i as u64 + 1, c.d, &mut rngs[0]));
            let before = crate::mpc::muls_on_this_thread();
            permute(&c, &mut shared, &k, &mut rngs).unwrap();
            assert_eq!(crate::mpc::muls_on_this_thread() - before, 296, "committee of {n}");
        }
    }

    #[test]
    fn a_lying_member_in_the_permutation_is_found_not_a_crash() {
        // the liar is caught at the first multiplication its share enters: mul's checked opening names it
        let c = Committee::new(7, 2);
        let mut rngs: Vec<Stream> = (0..7u64).map(|i| Stream::new(b"poseidon-liar", i)).collect();
        let x = c.deal(&F, 9, c.d, &mut rngs[0]);
        assert_eq!(c.mul(&F, &x, &x, &mut rngs, Some(4)), Err(4));
        assert_eq!(cube(&c, &x, &mut rngs).map(|s| c.open(&F, &s, c.d)), Ok(729));
    }
}
