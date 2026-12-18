// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! Pure arithmetic for the bidirectional peg — extracted so Kani can path-include this file with
//! zero crate dependencies. The shipping `peg.rs` re-exports everything here.

/// `num * 10_000 / den` without u128 overflow. When `num * 10_000` fits, exact; when it
/// overflows (both operands > ~3.4e34), the result is within ±1 bps of the true value.
fn bps_of_ratio(num: u128, den: u128) -> u128 {
    match num.checked_mul(10_000) {
        Some(product) => product / den,
        None => {
            let nk = num / 10_000;
            let dk = den / 10_000;
            if dk == 0 { 9_999 } else { nk * 10_000 / dk }
        }
    }
}

/// 0.25 % — a small redemption from a healthy, over-collateralised reserve.
pub const WITHDRAW_FEE_MIN_BPS: u32 = 25;
/// 90 % — a near-total drain (the reserve keeps >= the rest).
pub const WITHDRAW_FEE_MAX_BPS: u32 = 9_000;

/// The dynamic withdrawal fee (basis points) for drawing `draw_units` out of a reserve currently holding
/// `reserve_units`, as a CONVEX function of utilization `u = draw/reserve`: `fee = min + (max−min)·u²`. Convex in
/// `u` so ordinary small redemptions are near-free while a whale trying to drain the reserve pays an escalating,
/// self-defeating fee (the fee is retained → re-collateralises the reserve). Pure + total (div-safe): an empty
/// reserve returns `max_bps`; `u` is clamped to ≤1 so the fee is bounded by `max_bps`. The `[min_bps, max_bps]`
/// band is the LIVE governance-tunable withdraw-fee band (defaults 25 .. 9000), threaded here so a governance
/// retune of redemption cost takes effect at once — never a hardcoded fee.
pub fn withdrawal_fee_bps(
    reserve_units: u128,
    draw_units: u128,
    min_bps: u32,
    max_bps: u32,
) -> u32 {
    let max_bps = max_bps.min(10_000);
    let min_bps = min_bps.min(max_bps);
    if reserve_units == 0 || draw_units >= reserve_units {
        return max_bps;
    }
    let u_bps = bps_of_ratio(draw_units, reserve_units);
    let u_sq_bps = u_bps * u_bps / 10_000;
    let span = (max_bps - min_bps) as u128;
    (min_bps as u128 + span * u_sq_bps / 10_000) as u32
}

/// ⭐ SOLSTICE V8 PROVER MARKET (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md §9.7) — the share of every ordinary payment's flat
/// fee that pays the prover who aggregated it: 1,500 atomic (0.000015 USDm ≈ $0.000015), the MEASURED aggregation cost (≈ 1.0-1.4
/// core-seconds a payment at ≈ $0.04 a core-hour). The payer's fee is unchanged ($0.001, `PROTOCOL_FEE_ATOMIC`); this share is taken
/// FIRST and the rest splits 40/25/25/10 exactly as approved ([`fee_split_at`]). A consensus constant (set at Solstice, changed only
/// through the §8 deployment path). Security is paid by the secured: the payments being aggregated pay their aggregation.
pub const PROVING_SHARE_ATOMIC: u64 = 1_500;

/// ⭐ SOLSTICE V8 — split a block step's fees between its provers and the protocol: `(proving, protocol)` with `proving =
/// PROVING_SHARE_ATOMIC × proved_payments` capped at `fee`, and `protocol = fee − proving`, so the two sum to `fee` EXACTLY (no value
/// is created or lost; the protocol part then goes through [`fee_split_at`]). `proved_payments` counts the payments a carried bundle
/// proved; a payment no bundle covers (the producer's own root) pays its share to the producer's own payout, never to nobody.
/// AI RESISTANT: (b) arithmetic every node runs on public counts, bounded by conservation.
#[must_use]
pub fn proving_split(fee: u64, proved_payments: u64) -> (u64, u64) {
    let proving = PROVING_SHARE_ATOMIC.saturating_mul(proved_payments).min(fee);
    (proving, fee - proving)
}

/// ⭐ §BR-14 / spec §1 item 6 — split a protocol fee into (stakers 40 %, SAT bonders 25 %, surplus buffer 25 %, miner pool
/// 10 %), each rounded down, the rounding remainder to the surplus buffer, so the four parts sum to `fee` EXACTLY and none
/// overflows (Kani: `fee_split_conserves_and_keeps_its_shares`, refuted on a planted mutant). Zero-dep, path-included.
#[must_use]
pub fn fee_split(fee: u64) -> (u64, u64, u64, u64) {
    fee_split_at(fee, 0)
}

/// ⭐ §BR-3 17.1 / spec §1 item 6 — the split at halving `era`: the miner pool's share steps up as the block reward halves
/// (10 % in eras 0–1, 15 % in era 2, 20 % from era 3), taken from the stakers' share (40 % → 35 % → 30 %); bonders 25 % and
/// the surplus buffer 25 % throughout. Each share rounded down, the remainder to the surplus buffer, so the four parts sum to
/// `fee` exactly for every (fee, era) (Kani: `fee_split_at_conserves_at_every_era`). A function of the public era only.
#[must_use]
pub fn fee_split_at(fee: u64, era: u64) -> (u64, u64, u64, u64) {
    let (st_pct, mi_pct) = match era {
        0 | 1 => (40u64, 10u64),
        2 => (35, 15),
        _ => (30, 20),
    };
    let pct = |p: u64| fee / 100 * p + (fee % 100) * p / 100;
    let stakers = pct(st_pct);
    let bonders = fee / 4;
    let miner = pct(mi_pct);
    let surplus = fee - stakers - bonders - miner;
    (stakers, bonders, surplus, miner)
}

/// ⭐⭐ BRIDGE-COVER COVER-PENDULUM (lane eco, 2026-12-06; docs/BRIDGE-COVER-DEEP-AUDIT-20261202.md) — the percentage points of
/// each protocol fee one SHORT cover period moves from the surplus buffer's share to the bonders' share.
pub const COVER_STEP_PCT: u64 = 5;
/// The most short periods the pendulum counts: `COVER_STEP_MAX × COVER_STEP_PCT` = 25 points, the surplus buffer's whole share.
pub const COVER_STEP_MAX: u64 = 5;

/// ⭐⭐ BRIDGE-COVER COVER-PENDULUM — what moves from the surplus buffer's share `surplus` to the bonders' share of a protocol
/// `fee` while the bridge's cover has been short for `steps` periods: `steps × COVER_STEP_PCT` % of the fee (steps capped at
/// [`COVER_STEP_MAX`]), never more than `surplus`. So the four shares of [`fee_split_at`] still sum to the fee exactly; nothing
/// is minted, and no payer pays more. BORROWED: THORChain's incentive pendulum (system income shifts toward bonders while bond
/// is short of the pooled value), driven here by the chain's own proven cover bit instead of a public pool depth.
/// AI RESISTANT: (b) arithmetic every node runs over public words.
#[must_use]
pub fn cover_shift(fee: u64, surplus: u64, steps: u64) -> u64 {
    let pts = steps.min(COVER_STEP_MAX) * COVER_STEP_PCT;
    (fee / 100 * pts + (fee % 100) * pts / 100).min(surplus)
}

/// ⭐ §BR-11 — the miner pool's per-block payout for a quarter: the closed quarter's accrual divided by the number of blocks
/// it folded (at least one), rounded down, so `rate × blocks ≤ accrual` — the payouts can never overdraw what the quarter
/// credited (Kani: `miner_rate_never_overdraws`). Zero-dep, path-included.
#[must_use]
pub fn miner_rate(accrual: u64, blocks: u64) -> u64 {
    accrual / blocks.max(1)
}

#[cfg(test)]
mod solstice_proving_split {
    use super::*;

    /// ⭐ SOLSTICE V8 — the prover market's split conserves: proving + protocol = fee for every fee and count (a grid that includes
    /// zero, one payment, a block's worth, a count whose shares exceed the fee, and u64::MAX), and the protocol part's own split
    /// conserves after it; the proving part never exceeds the fee.
    #[test]
    fn v8_the_proving_split_conserves_every_fee() {
        for &fee in &[0u64, 1, 1_499, 1_500, 100_000, 3_200_000, u64::MAX] {
            for &n in &[0u64, 1, 2, 32, 66, 67, 2_000, u64::MAX] {
                let (proving, protocol) = proving_split(fee, n);
                assert_eq!(proving.checked_add(protocol), Some(fee), "fee {fee}, {n} payments");
                assert!(proving <= fee);
                let (a, b, c, d) = fee_split_at(protocol, 0);
                assert_eq!(a as u128 + b as u128 + c as u128 + d as u128, protocol as u128, "the approved split of the rest conserves");
            }
        }
        assert_eq!(proving_split(32 * 100_000, 32), (32 * PROVING_SHARE_ATOMIC, 32 * (100_000 - PROVING_SHARE_ATOMIC)), "a block of 32 payments");
    }
}

#[cfg(test)]
mod cover_pendulum {
    use super::*;

    /// ⭐⭐ BRIDGE-COVER COVER-PENDULUM — a short cover moves 5 points of the fee a period from the buffer's share to the bonders',
    /// up to the buffer's whole share; the four shares conserve the fee at every era, step and fee; a held cover moves nothing.
    #[test]
    fn bridge_cover_the_pendulum_moves_the_buffers_share_to_bonders_and_conserves_every_fee() {
        assert_eq!(cover_shift(10_000, 2_500, 0), 0, "a held cover moves nothing");
        assert_eq!(cover_shift(10_000, 2_500, 1), 500, "one short period: 5 % of the fee");
        assert_eq!(cover_shift(10_000, 2_500, 5), 2_500, "five: the buffer's whole quarter");
        assert_eq!(cover_shift(10_000, 2_500, 9), 2_500, "the steps are capped at five");
        assert_eq!(cover_shift(10_000, 300, 5), 300, "never more than the buffer's share");
        for &fee in &[0u64, 1, 99, 100, 101, 1_234_567, u64::MAX] {
            for era in 0..4 {
                for steps in 0..8 {
                    let (st, bo, su, mi) = fee_split_at(fee, era);
                    let m = cover_shift(fee, su, steps);
                    assert!(m <= su, "⛔ the shift took more than the buffer's share (fee {fee}, era {era}, steps {steps})");
                    let (bo2, su2) = (bo + m, su - m);
                    assert_eq!(st as u128 + bo2 as u128 + su2 as u128 + mi as u128, fee as u128, "⛔ the shares do not sum to the fee");
                    if steps >= COVER_STEP_MAX && fee >= 100 {
                        assert!(su2 <= su / 100 + 1, "CALIBRATION: at the cap the buffer keeps only rounding ({su2} of {su})");
                    }
                }
            }
        }
    }
}
