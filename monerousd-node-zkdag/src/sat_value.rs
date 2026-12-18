// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐⭐ A-F226 (lane eco, 2026-12-06; docs/FOUNDER-FREE-VAULT-DEEP-AUDIT-20261206.md §10 item 8) — SAT IS VALUED AT WHAT ITS BONDED
//! SUPPLY REALLY SELLS FOR, never at a price nobody can sell at.
//!
//! **What was wrong (read 2026-12-06).** `Node::priced_asset_ids` lists SAT and `own_price_quotes`' doc says SAT "is priced by the
//! chain's own batches", but its one source, `price_relay::quote`, answers `None` for SAT, so no SAT mark ever lands and
//! `PegLedger::repayment_sat_floor` is `None` in production. Every reader of it then fails closed: a vault carries nothing on its
//! own word (`vault_authority_usdm`), the cover multiple has no input, and the theft pot books nothing. Safe, but on a one-bond
//! launch it means the founding seat signs every deposit, and with it dark no deposit mints (A-F225, A-F226).
//!
//! **Why not the clearing price.** Each launch pool is ONE-SIDED from the donor's price with a virtual coin line it never pays
//! (`defi_launch.rs` module note, `F_Y = Y`), so no sale clears below the launch price: a pool nobody sells into reads the launch
//! price for ever, and a bond valued there lets a vault sign for coin nobody can realise.
//!
//! **What this computes.** The coin that selling `S` SAT (the whole bonded SAT) into ONE launch position returns, from public chain
//! state only: the position's own constant `k0 = X0 * Y0` (its public SAT size `X0` and its virtual coin line `Y0` at the launch
//! price), the pair's last settled tick (one clearing price per pair per batch: public by the separation clause), and `S`. With
//! `X = sqrt(k0 / p)`, `Y = sqrt(k0 * p)` the position's lines at price `p`, the sale moves `X` to `X + S` and the pool pays down to
//! `max(k0 / (X + S), Y0)`: `R(S) = Y - max(ceil(k0 / (X + S)), Y0)`, zero when `Y <= Y0`. Every rounding favours the forfeit's
//! creditors (lines floored, the pool's floor ceiled), so `R` never states more coin than the sale pays.
//!
//! What it decides, each pinned below:
//! - a pool nobody bought SAT from (its tick at or below the launch price) quotes NOTHING: no vault carries anything on its own word
//!   and the whole bonded set signs every deposit, exactly as before this module;
//! - only coin buyers really paid in counts (`R <= Y - Y0`), however much SAT is bonded;
//! - a sale of SAT into the pool lowers the quote at once (the price falls, `Y` falls);
//! - Earn depth is never counted: only the keyless position, which no key can withdraw (`k0` is the launch's alone).
//!
//! BORROWED: a liquidation's realisable value against the AMM's real depth (a lending market's slippage-aware collateral valuation),
//! Uniswap v2's constant-product arithmetic for the sale. NOT CLOSED, named: a large holder of UNBONDED SAT can sell it into the pool
//! before a theft, lowering what the slashed bond later realises. That is THORChain's RUNE exposure (its bonds are valued by its own
//! pools); it is bounded by the cover rule's drawdown multiple (COVER-M), never refused, and never called closed.
//! SCALE: a constant: two integer square roots and a handful of products per pool, whatever the bonded set, the deposits or height.
//! AI RESISTANT: (b) arithmetic over public chain state, recomputed by every validator that quotes it; a lying quote is one
//! signed number against the bonded two thirds' identical ones (the mark tally is unchanged).
//! TWO-PARTY-REVIEWED: these are pure functions of public numbers with one side each; the second party (a peer validator quoting
//! the same number from its own chain state, and the mark both nodes then stand on) is the real-node `price` check.

use crate::liquidation::PRICE_SCALE;

/// Integer square root, floored (Newton's method on `u128`).
#[must_use]
pub fn isqrt(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let y = (x + n / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// ⭐ The coin (the pair's coin atoms) that selling `s` SAT atoms into one launch position returns at the pair's last price
/// `(num, den)` (coin atoms per SAT atom), the position stated by its public SAT size `x0` and its virtual coin line `y0`. Zero when
/// the pool holds no coin a buyer paid in; `None` on an input whose arithmetic leaves 128 bits (fail closed: no quote).
#[must_use]
pub fn realizable_coin(x0: u128, y0: u128, price: (u128, u128), s: u128) -> Option<u128> {
    let (num, den) = price;
    if num == 0 || den == 0 || x0 == 0 {
        return None;
    }
    let k0 = x0.checked_mul(y0)?;
    // the position's lines at price p = num / den, floored: X = sqrt(k0 / p), Y = sqrt(k0 * p)
    let x = isqrt(k0.checked_mul(den)? / num);
    let y = isqrt(k0.checked_mul(num)? / den);
    if y <= y0 || x == 0 {
        return Some(0);
    }
    // the sale: SAT in to X + s, the pool pays down to its curve's line there, never below the virtual line it never pays
    let after = x.checked_add(s)?;
    let curve = k0.div_ceil(after);
    let floor = curve.max(y0);
    Some(y.saturating_sub(floor))
}

/// ⭐ SAT's quote, USDm atoms per SAT atom x `PRICE_SCALE`: the best of the launch positions, each valued as what selling ALL `s`
/// bonded SAT atoms into it alone returns, at its coin's mark (USDm atoms per coin atom x `PRICE_SCALE`), divided by `s`. `pools`
/// is `(x0, y0, last price (num, den), coin mark)`, one a launch pair. `None` when nothing is bonded or no pool returns any coin:
/// then no SAT mark is quoted and every reader fails closed as before.
#[must_use]
pub fn sat_quote(pools: &[(u128, u128, (u128, u128), u128)], s: u128) -> Option<u128> {
    if s == 0 {
        return None;
    }
    let best = pools
        .iter()
        .filter_map(|(x0, y0, price, mark)| realizable_coin(*x0, *y0, *price, s)?.checked_mul(*mark))
        .max()?;
    let q = best / s;
    // a quote below one unit of the scale states nothing a forfeit could repay
    (q >= 1 && q / PRICE_SCALE < u128::from(u64::MAX)).then_some(q)
}

#[cfg(test)]
mod tests {
    use super::*;

    const X0: u128 = 112_500 * 100_000_000; // one launch pool's public SAT, atoms
    const ONE: (u128, u128) = (1, 1); // the launch price: one coin atom per SAT atom

    #[test]
    fn af226_isqrt_is_the_floor_of_the_root() {
        for n in [0u128, 1, 2, 3, 4, 15, 16, 17, 1 << 40, (1 << 64) - 1, u128::MAX] {
            let r = isqrt(n);
            assert!(r.checked_mul(r).is_some_and(|sq| sq <= n), "the root squared is at most n ({n})");
            assert!((r + 1).checked_mul(r + 1).is_none_or(|sq| sq > n), "the next root squared is past n ({n})");
        }
    }

    /// ⛔ A pool nobody bought SAT from quotes nothing, however much SAT is bonded: the launch price alone values no bond (the hole
    /// the realisable value exists to close). CONTROL: the same pool after buyers paid coin in quotes something.
    #[test]
    fn af226_a_pool_nobody_bought_from_values_no_bond_and_one_with_buys_does() {
        let y0 = X0; // the virtual line at the launch price
        for s in [1u128, 100_000 * 100_000_000, 10_000_000 * 100_000_000] {
            assert_eq!(realizable_coin(X0, y0, ONE, s), Some(0), "⛔ A-F226: a pool at its launch price realised coin for {s} SAT atoms");
            assert_eq!(sat_quote(&[(X0, y0, ONE, 50_000 * PRICE_SCALE)], s), None, "⛔ A-F226: a pool nobody bought from quoted SAT");
        }
        // buyers took SAT out: the price is up 21 % (X fell 1/1.1, Y rose 1.1)
        let up = (121u128, 100u128);
        let r = realizable_coin(X0, y0, up, 100_000 * 100_000_000).expect("in range");
        assert!(r > 0, "CALIBRATION: a pool buyers paid coin into realises some of it");
    }

    /// ⛔ Only coin buyers really paid in can be realised: whatever S, R <= Y - Y0 (selling more SAT never conjures coin).
    #[test]
    fn af226_no_sale_realises_more_coin_than_buyers_paid_in() {
        let y0 = X0;
        let up = (121u128, 100u128);
        let y = isqrt(X0 * y0 * up.0 / up.1);
        let paid_in = y - y0;
        let mut last = 0u128;
        for s in [1u128, 1_000, 100_000_000, 10_000 * 100_000_000, 1_000_000 * 100_000_000, u128::from(u64::MAX)] {
            let r = realizable_coin(X0, y0, up, s).expect("in range");
            assert!(r <= paid_in, "⛔ A-F226: selling {s} SAT atoms realised {r}, past the {paid_in} buyers paid in");
            assert!(r >= last, "⛔ selling more SAT returned less coin ({last} -> {r})");
            last = r;
        }
        assert_eq!(last, paid_in, "CALIBRATION: a sale large enough takes the pool down to its virtual line, all the paid-in coin");
    }

    /// ⛔ A sale of SAT into the pool lowers the quote at once: the forfeit is valued at the pool as it now stands.
    #[test]
    fn af226_a_falling_price_lowers_the_quote() {
        let s = 100_000 * 100_000_000;
        let mark = 50_000 * PRICE_SCALE;
        let high = sat_quote(&[(X0, X0, (150, 100), mark)], s).expect("quotes");
        let low = sat_quote(&[(X0, X0, (110, 100), mark)], s).expect("quotes");
        assert!(low < high, "⛔ A-F226: a lower pool price did not lower SAT's quote ({high} -> {low})");
        assert_eq!(sat_quote(&[(X0, X0, (100, 100), mark)], s), None, "⛔ a pool sold back to its launch price still quoted SAT");
    }

    /// The best launch pool decides (the slasher sells where it realises most); nothing bonded quotes nothing; a degenerate input
    /// is refused, never read as a price.
    #[test]
    fn af226_the_best_pool_decides_and_degenerate_inputs_quote_nothing() {
        let s = 100_000 * 100_000_000;
        let btc = (X0, X0, (150u128, 100u128), 50_000 * PRICE_SCALE);
        let xmr = (X0, X0, (110u128, 100u128), 50_000 * PRICE_SCALE);
        assert_eq!(sat_quote(&[btc, xmr], s), sat_quote(&[btc], s), "the better pool's value is the quote");
        assert_eq!(sat_quote(&[btc], 0), None, "nothing bonded: no quote");
        assert_eq!(realizable_coin(X0, X0, (0, 1), s), None, "a zero price is no price");
        assert_eq!(realizable_coin(0, X0, ONE, s), None, "an empty position is no pool");
        assert_eq!(realizable_coin(u128::MAX, 2, ONE, s), None, "an overflowing position is refused, never wrapped");
    }
}
