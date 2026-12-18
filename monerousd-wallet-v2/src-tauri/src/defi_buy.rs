// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐⭐ §BR-15 + §18.14 — TRADING SAT: the wallet's half of the private DeFi layer, SAT against Bitcoin and against Monero.
//!
//! - **Book** (`wallet_defi_book`): whether the pool is open and taking orders, the last clearing price in the coin, and what an
//!   amount trades for at it — what the confirmation shows before anything is spent.
//! - **Chart** (`wallet_defi_prices`): the pair's price history the chain holds (§18.15).
//! - **Buy with coin held** (`wallet_buy_sat`): ONE sealed order spending a coin note of exactly its amount, the amount and the
//!   side dealt as Shamir shares to the custody roster, each share sealed to its custodian's ML-KEM key under the custody's
//!   released key of the previous epoch (`defi_custody::order_parts`).
//! - **Buy with a deposit** (`wallet_buy_sat_deposit`): a deposit that mints a coin note atom for atom, no backing ratio and no
//!   price read; the order is placed on its own the moment it mints.
//! - **Sell** (`wallet_sell_sat`): the same sealed order spending SAT; once its coin is claimed the payout burns it rung by rung
//!   and custody pays the seller's address on the coin's own chain. A batch whose pool cannot pay returns the SAT.
//! - **Progress** (`wallet_defi_progress`): each order's batch outcome, then the CLAIM: the owner proves its fill against the
//!   claim leaf the settlement put in the note set, and mints its note to itself. The claim names no order, no batch and no tick.
//!
//! The order's secret (the amount's blind, which is also its claim nullifier's preimage) is DERIVED from this wallet's
//! outgoing-record secret and the order's index — re-derivable from the 24 words with the order list; a copy of the list
//! alone claims nothing.
//!
//! cons: none — the order list is a DEVICE-LOCAL file (never node state) that holds only the orders in flight: one ≈ 160-byte
//! row per order placed and not yet claimed, dropped the moment its claim is admitted (its SAT is then an owned note like any
//! other). Its size is f(orders in flight) — a few rows — never f(the wallet's history): no growth term.
//! LOCAL-STORAGE-REQUIRED: an order's index, amount and batch live nowhere else — the chain holds the order only as a
//! commitment (that IS its privacy), and its owner needs the three to prove its claim; it is this wallet's own record of its
//! own action, as the cash-out plan list is.
//! bound: one ≈ 160-byte row per order in flight, dropped at its claim — a few hundred bytes, never a term in height, blocks
//! or notes.
//!
//! ROOT-LAYER: the wallet is where an order and its claim are PRODUCED — it alone holds the burned note, the order's secret
//! and the fill; the node relays, and every node decides each object at the fold. An absent order list reads as empty
//! (`read_defi`): every secret is re-derivable from the words, so nothing is lost by it.
//! MEASURED: the objects built here are the ones the two-node pin measured (`br15_an_order_settles_by_audit_and_its_claim_pays_
//! exactly_its_fill_on_both_nodes`: an order of 500 → tick 693 → 249 SAT claimed on both nodes; an expired order of 400
//! refunded on both); the wallet pins `br15_buy_sat_*` measure the order secret and the quote.
//! MUST-STAY-GREEN: the repayment-pot buy and every send (the shared note selection, change reservation and member leg).
//!
//! BORROWED: Penumbra's swap + SwapClaim (a sealed batch order claimed by its owner at the batch price); this wallet's own
//! repayment-pot buy (one covering note, change back under a reserved index) for the burn.
//! DIGITAL-CASH-PRIVACY-REVIEWED: the order's amount is a commitment and its shares are sealed; the claim names nothing that
//! links it to the order; every request goes to this wallet's own node only.

use super::*;
use usdm_decider::br15_audit as ba;
use usdm_decider::whir_rec_block as wr;
use usdmd_node::defi_batch as db;

/// One order this wallet placed and has not yet claimed.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct DefiOrder {
    // Wallet-local provenance. Never sent to the pool. Old rows remain unassigned.
    #[serde(default)]
    pub deposit_id: Option<String>,
    /// ⭐⭐ S1d (2026-11-28): a coin-to-coin swap's second leg — once this buy's SAT is claimed, sell exactly that SAT in pair `.0`
    /// with the payout to `.1` (the person's own address on the target coin's chain). `None`: a plain order.
    #[serde(default)]
    pub then_sell: Option<(u8, String)>,
    /// ⭐⭐ R-HOME (2026-11-28): this buy spends a coin that a deposit minted (the person's own coin, from their holding or a wallet
    /// they paid from). If it is refunded (above its maximum, no batch, a deposit that did not count), the coin goes home to the
    /// person's own key on its chain at once, never left as a custody note (docs/BRIDGE-REFUND-DEEP-AUDIT-20261128.md R1).
    #[serde(default)]
    pub home: bool,
    /// ⭐ §18.14 — the pool: 0 SAT/BTC, 1 SAT/XMR
    #[serde(default)]
    pub pair: u8,
    /// ⭐ §18.14 — true: it spends SAT for the pool's coin; false: it spends the coin for SAT
    #[serde(default)]
    pub sell: bool,
    /// a sell's address on the coin's own chain, where the coin goes once it is claimed
    #[serde(default)]
    pub payout: Option<String>,
    /// the order's index (its secret is derived from it)
    pub nonce: u64,
    pub batch: u64,
    /// the note this order spends, by nullifier: what lets it be sent again
    #[serde(default)]
    pub input_nf: Option<String>,
    /// the book's batch when this order was last handed to custody
    #[serde(default)]
    pub sent_batch: u64,
    /// the note spent, atomic: SAT for a sell, the coin for a buy
    pub amount: u64,
    pub created_ms: u64,
    /// open | filled | refunded | above_max | returned
    pub status: String,
    /// the batch's tick once known (None for a refund)
    #[serde(default)]
    pub tick: Option<i64>,
    /// the lowest bucket that filled at that tick (what the claim leaf names)
    #[serde(default)]
    pub j_min: u64,
    /// whether the batch's sells counted (what the claim leaf's sellers' price names)
    #[serde(default)]
    pub sells: bool,
    /// what the claim pays, atomic
    #[serde(default)]
    pub out: u64,
    /// the claim handed to custody (its bytes, its minted note's commitment, when) — resent until its note is owned
    #[serde(default)]
    pub claim_hex: Option<String>,
    #[serde(default)]
    pub claim_cm: Option<String>,
    #[serde(default)]
    pub claim_sent_ms: u64,
    /// ⭐ ORDER-RESEND (A-F275): the absence wrapper that rode with the claim's first send, handed again with every resend (a
    /// resend of the bytes alone never replaced a wrapper the mix dropped, so the claim waited two batches for its rebuild)
    #[serde(default)]
    pub claim_canon_hex: String,
    /// the book's batch when this claim was built, and the commitments of the claims it superseded (any of them may still
    /// land: the note is owned whichever one did — every copy spends the one claim nullifier, so at most one mints)
    #[serde(default)]
    pub claim_batch: u64,
    #[serde(default)]
    pub claim_prev: Vec<String>,
    /// ⭐ ORDER-RESEND (A-F275): the order as it was handed to custody (its bytes, the absence wrapper that rode with them) and
    /// when it was last handed — resent until a batch's slots carry it, as a claim is ([`resend_order_if_due`]). `None` for an
    /// order filed before this field (it goes again only when a batch passes it by, as before).
    #[serde(default)]
    pub order_hex: Option<String>,
    #[serde(default)]
    pub order_canon_hex: String,
    #[serde(default)]
    pub order_sent_ms: u64,
    /// the withdrawal's coin claim's wrapper, as `claim_canon_hex` is its first claim's
    #[serde(default)]
    pub claim2_canon_hex: String,
    /// ⭐ the order's maximum-price bucket (spec §18.10: +2 %, +10 %, +50 % over the batch's opening price, or none)
    #[serde(default = "default_bucket")]
    pub bucket: usize,
    /// ⭐ EARN — what the order is: "" a trade, "deposit" a SAT deposit into the pair's pool, "withdraw" a withdrawal of a
    /// position's units
    #[serde(default)]
    pub kind: String,
    /// a withdrawal's position (what it spends)
    #[serde(default)]
    pub position: Option<PositionRec>,
    /// the outcome's lanes: an Earn leaf, and the deposit batch's lane (the batch counted deposits and its sells cleared)
    #[serde(default)]
    pub earn: bool,
    #[serde(default)]
    pub dep: bool,
    /// ⭐ EARN STEP 3 — the income index the order's batch OPENED at (the book's `batch_index` when it was dealt): the order
    /// carries it, a deposit's limit commitment names it as its entry, a withdrawal's as its "now"
    #[serde(default)]
    pub index: u64,
    /// a withdrawal's second claim (its coin leg) — handed to custody like the first, resent until its note is owned
    #[serde(default)]
    pub claim2_hex: Option<String>,
    #[serde(default)]
    pub claim2_cm: Option<String>,
}

/// ⭐ EARN — A POSITION this wallet holds in a pair's pool: the order that made it (a SAT deposit that counted, or a
/// withdrawal whose batch paid nothing), and the leaf its batch inserted for it. Re-derivable from the words and the chain,
/// like every order secret; nothing about it is public.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PositionRec {
    // A requested exit keeps its original wallet receipt across later
    // withdrawal windows, even when its carried position changes.
    #[serde(default)]
    pub exit_ref: Option<String>,
    // Local correlation only, outside the pool witness. Older positions
    // have no originating receipt and cannot satisfy a new deposit.
    #[serde(default)]
    pub deposit_id: Option<String>,
    pub pair: u8,
    /// the making order's amount: a deposit's SAT, or a carried withdrawal's units
    pub x: u64,
    /// the making order's nonce (its blind is derived from it)
    pub nonce: u64,
    pub bucket: u64,
    pub from_withdrawal: bool,
    /// the index its units entered at: a deposit's batch's opening index, or a carried withdrawal's own entry
    pub entry: u64,
    pub tick: i64,
    pub j_min: u64,
    pub sells: bool,
    /// ⭐ EARN STEP 3 — a carried withdrawal's "now" (its batch's opening index, beside the entry in its limit commitment)
    #[serde(default)]
    pub now: u64,
    /// ⭐ EARN STEP 3 — its leaf's deposit-batch lane
    #[serde(default)]
    pub dep: bool,
    /// ⭐ E1c — a COIN deposit's position (the making order spent the pair's coin; `x` is that coin, atomic)
    #[serde(default)]
    pub coin: bool,
    /// "open" | "withdrawing" | "withdrawn"
    pub status: String,
    pub created_ms: u64,
}

fn default_bucket() -> usize {
    usdmd_node::defi_clear::DEFAULT_BUCKET
}

/// A buy waiting on a coin deposit: the order is placed once the swap's coin note mints.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct SatIntent {
    /// ⭐⭐ S1d (2026-11-28): a coin-to-coin swap's second leg — once this buy's SAT is claimed, sell exactly that SAT in pair `.0`
    /// with the payout to `.1` (the person's own address on the target coin's chain). `None`: a plain order.
    #[serde(default)]
    pub then_sell: Option<(u8, String)>,
    /// ⭐ E1c — a COIN DEPOSIT into the pair's pool (Earn): once the coin note mints, it is deposited (half bought into SAT that
    /// stays in the pool, the rest joining it), never bought with
    #[serde(default)]
    pub earn: bool,
    pub swap_id: String,
    pub pair: u8,
    /// the coin the deposit mints, atomic
    pub amount: u64,
    #[serde(default = "default_bucket")]
    pub bucket: usize,
    pub created_ms: u64,
    /// waiting | failed:<why>
    pub status: String,
}

/// ⭐ §18.14 — a sell's coin on its way out: one rung of the coin's ladder at a time, from the claimed coin note, each burn naming the seller's address.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct CoinPayout {
    #[serde(default)]
    pub purchase: Option<PoolPurchase>,
    pub pair: u8,
    pub to: String,
    /// atomic, still to burn
    pub left: u64,
    /// atomic, already handed to custody
    #[serde(default)]
    pub sent: u64,
    /// the burn in flight: its note's nullifier and rung
    #[serde(default)]
    pub burning: Option<(String, u64)>,
    /// A-F114: the burn in flight's leg `(nullifier, input leaf, lc_blind)` as lane bytes in hex, kept beside the escrow
    /// facts this file already holds, so every poll can hand the node a fresh absence wrapper (DELAYED PUBLICATION: the
    /// node relays the burn to custody and publishes it later). Empty before the network upgrade.
    #[serde(default)]
    pub burning_leg: Option<(String, String, String)>,
    /// ⭐ PERFECT-CHAIN B4: the epoch the burn in flight was proven at (`burning`'s nullifier is its note's tag for it); every
    /// refreshed wrapper is built at it
    #[serde(default)]
    pub burning_epoch: u64,
    pub created_ms: u64,
    /// ⭐ AUTO-OPSEC (user 2026-11-10), the wallet's one privacy setting as it stood when this payout started. On: every rung
    /// is paid to an address of its own where the coin's chain is public (this wallet's Bitcoin vault) and each in its own
    /// later payout slot, the sealed pay-after the cash-out lane draws. Off (the user passed the warning): the address
    /// given, at once. MEASURED (`swap_linkability`, both public chains read): every rung to one address at once names
    /// its deposit for 90 to 100 of 100 pieces; a fresh address and its own slot inside a day, about 2 of 100 at 100 users
    /// a day and 2 of 10,000 at 10,000.
    #[serde(default)]
    pub opsec: bool,
    /// the rung in flight or next: where it pays, its sealed pay-after (chain ms, 0 = at once) and its vault index — drawn
    /// once and kept until that rung's burn is on the chain, so a burn built again names the same address and delay
    #[serde(default)]
    pub next_to: Option<String>,
    #[serde(default)]
    pub next_pay_after: u64,
    #[serde(default)]
    pub next_vault: Option<u32>,
    /// the pay-afters of the rungs already handed to custody that are still ahead (a new rung never joins their slot)
    #[serde(default)]
    pub handed_after: Vec<u64>,
}

/// ⭐⭐ NW1-SPLIT-YIELD (lane eco, 2026-12-07) — A COIN'S PAYOUTS NEVER PLAN MORE THAN THE COIN THIS WALLET HOLDS. A sell's claimed
/// coin waits on this chain for its payout's rungs (`advance_payouts`), held meanwhile and shown as held; a swap may spend it, in
/// part (NW1-SPLIT). That spend is the person's choice, so the coin's payouts yield to it: after `spent` leaves `held` (every atomic
/// of the coin this wallet holds, `coin_held_for_plans`), the payouts of `pair` are cut, newest first, until together they plan no
/// more than what is left. A rung already burning keeps its rung (it is on its way to the chain). Returns the atomics cut.
/// WHY (read 2026-12-07): before this a payout kept planning coin a swap had spent: `burn_coin_rung` found no note for its rung on
/// every pass, and the page showed a payout that could never pay (the ui-live-coin-swaps G4c step spends half a payout's coin).
/// AFTER A YEAR: nothing accumulates (`left` is rewritten in place; `advance_payouts` drops a payout below the coin's smallest rung).
/// What can disagree: `held` read low (a burn's change not yet found) cuts more than needed, and that coin stays held on this chain,
/// shown, spendable and taken home by "Take home"; `held` is never read high (an order's leaf in flight is counted less its deal).
/// Pure: pinned directly (`nw1_split_yield_payouts_never_plan_more_than_the_coin_held`).
pub(crate) fn payouts_yield(payouts: &mut [CoinPayout], pair: u8, held: u64, spent: u64) -> u64 {
    // CACHE-ONLY: a payout's `left` is this wallet's own plan of which burns to build next; every burn is a `Class::PegOut` chain object
    let planned = coin_planned(payouts, pair);
    let want = planned.saturating_sub(held.saturating_sub(spent));
    let mut over = want;
    for p in payouts.iter_mut().rev().filter(|p| p.pair == pair) {
        if over == 0 {
            break;
        }
        let keep = p.burning.as_ref().map_or(0, |(_, rung)| *rung).min(p.left);
        let cut = over.min(p.left - keep);
        p.left -= cut;
        over -= cut;
    }
    want - over
}

/// ⭐⭐ NW1-SPLIT-YIELD — the atomics of `pair`'s coin this wallet's payouts still plan to take out: every payout's `left`, a rung
/// already burning included (its leaf is still held until the burn folds, and `coin_held_for_plans` counts it). Pure.
pub(crate) fn coin_planned(payouts: &[CoinPayout], pair: u8) -> u64 {
    payouts.iter().filter(|p| p.pair == pair).fold(0u64, |s, p| s.saturating_add(p.left))
}

/// ⭐⭐ NW1-SPLIT-YIELD — the room a NEW payout of `pair` has ("Take home", `coin_withdraw_blocking`): the coin held less what the
/// payouts already plan. WHY (read 2026-12-07): "Take home" checked only the coin held, so a sell's claimed coin, already planned by
/// that sell's payout, could be planned a second time: two payouts over one coin, and the later one finds no note for its rung on
/// every pass (the same never-paying payout `payouts_yield` ends after a swap). Read never high: `held` is never read high
/// (`coin_held_for_plans`), and every plan is subtracted. AFTER A YEAR: nothing kept. Pure: pinned directly
/// (`nw1_split_yield_a_withdrawal_plans_only_the_coin_no_payout_plans`).
pub(crate) fn coin_room(payouts: &[CoinPayout], pair: u8, held: u64) -> u64 {
    held.saturating_sub(coin_planned(payouts, pair))
}

/// Local attribution for a filled swap or direct SAT sale. Refunds and
/// older unassigned payouts cannot prove delivery of a new order.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PoolPurchase {
    id: String,
    pair: u8,
    gross: u64,
}

/// A rung this wallet's vault was paid by a sell: kept for good (the address is the user's coin; the index line never
/// hands it out again).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct VaultRung {
    #[serde(default)]
    pub purchase: Option<PoolPurchase>,
    pub index: u32,
    pub address: String,
    /// atomic units of the coin
    pub amount: u64,
    pub pay_after: u64,
    pub created_ms: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct DefiFile {
    orders: Vec<DefiOrder>,
    intents: Vec<SatIntent>,
    next_nonce: u64,
    /// ⭐ spec §18.12 — orders waiting for their exact-amount note (the payment to self that makes it is out)
    #[serde(default)]
    exact: Vec<ExactOrder>,
    #[serde(default)]
    payouts: Vec<CoinPayout>,
    /// every rung a sell paid to this wallet's own vault (bounded by what the user sold; each is one coin of theirs)
    #[serde(default)]
    vault_rungs: Vec<VaultRung>,
    /// ⭐ EARN — this wallet's positions in the pools (bounded by what the user deposited)
    #[serde(default)]
    positions: Vec<PositionRec>,
    // One private receipt per completed single-leg SAT purchase. Stored in
    // the same replacement that removes the active order. No node state.
    #[serde(default)]
    sat_purchases: Vec<SatPurchase>,
    #[serde(default)]
    earn_exits: Vec<EarnExit>,
}

// Both commitments are private wallet locators. Check them again against
// the current final spendable set before reporting any credit after a
// restart, reorganisation or later spend. No node-side history is added.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct EarnExit {
    reference: String,
    pair: u8,
    units: u64,
    share_sat: u64,
    income: u64,
    coin: u64,
    sat_cm: [u8;32],
    coin_cm: [u8;32],
}

fn completed_earn_exit(order: &DefiOrder, sat_cm: [u8;32]) -> Option<EarnExit> {
    if order.kind != "withdraw" || order.status != "withdrawn" || !order.earn { return None; }
    let p = order.position.as_ref()?;
    let reference = p.exit_ref.clone()?;
    let coin_cm = hex::decode(order.claim2_cm.as_deref()?).ok()?.try_into().ok()?;
    let units = order.amount;
    if p.pair != order.pair || units == 0 || sat_cm == coin_cm { return None; }
    let tick = order.tick.filter(|t| *t < i64::MAX)?;
    let (share_sat, coin) = usdmd_node::defi_earn::withdraw_terms(units, tick)?;
    let income = position_income(units, position_witness(p).entry_index(), Some(order.index))?;
    Some(EarnExit { reference, pair:p.pair, units, share_sat, income, coin, sat_cm, coin_cm })
}

fn final_earn_exit<'a>(
    exits: &'a [EarnExit], reference: &str, sat: [u64;3], coin: [u64;3],
    notes: impl Iterator<Item=([u8;32], [u64;3], u64, bool)> + Clone,
) -> Option<&'a EarnExit> {
    let mut matches = exits.iter().filter(|r| r.reference == reference);
    let r = matches.next()?;
    if matches.next().is_some() || reference.is_empty() || r.sat_cm == r.coin_cm || coin == sat ||
        r.sat_cm == [0;32] || r.coin_cm == [0;32] || r.units == 0 { return None; }
    let total = r.share_sat.checked_add(r.income)?;
    (crate::asset_receipt_final(&[r.sat_cm], sat, total, notes.clone()) &&
        crate::asset_receipt_final(&[r.coin_cm], coin, r.coin, notes)).then_some(r)
}

pub(crate) fn earn_delivery(
    reference: &str, owner: [u8;32], sat: [u64;3],
    notes: impl Iterator<Item=([u8;32], [u64;3], u64, bool)> + Clone,
) -> Option<serde_json::Value> {
    let key = hex::encode(owner);
    if current_key_id_hex().as_deref() != Some(&key) { return None; }
    let path = defi_path()?;
    let f = read_defi_at(&path).ok()?;
    let pair = f.earn_exits.iter().find(|r| r.reference == reference)?.pair;
    let asset = pool_coin(pair)?;
    let r = final_earn_exit(&f.earn_exits, reference, sat, db::pair_y_tag(pair), notes)?;
    if defi_path()? != path || current_key_id_hex().as_deref() != Some(&key) { return None; }
    Some(serde_json::json!({"position_ref":reference, "coin":asset.ticker, "coin_decimals":asset.decimals,
        "units_atomic":r.units.to_string(), "share_sat_atomic":r.share_sat.to_string(),
        "income_sat_atomic":r.income.to_string(), "coin_atomic":r.coin.to_string()}))
}

#[test]
fn withdrawal_requires_both_exact_final_outputs() {
    let r = EarnExit {reference:"this".into(), pair:0, units:24, share_sat:56, income:3,
        coin:7, sat_cm:[1;32], coin_cm:[2;32]};
    let sat = (r.sat_cm,[3;3],59,true);
    let coin = (r.coin_cm,[4;3],7,true);
    let rows = [r.clone()];
    let verified = |rs:&[EarnExit], id:&str, a, b| final_earn_exit(rs,id,[3;3],[4;3],[a,b].into_iter()).is_some();
    assert!(verified(&rows,"this",sat,coin));
    assert!(!verified(&rows,"other",sat,coin));
    assert!(!verified(&[r.clone(),r.clone()],"this",sat,coin));
    assert!(!verified(&rows,"this",(sat.0,sat.1,56,true),coin));
    assert!(!verified(&rows,"this",(sat.0,sat.1,59,false),coin));
    for wrong in [sat,([9;32],coin.1,7,true),(coin.0,sat.1,7,true),(coin.0,coin.1,6,true),(coin.0,coin.1,7,false)] {
        assert!(!verified(&rows,"this",sat,wrong));
    }
    assert!(!verified(&[EarnExit {share_sat:u64::MAX,..r}],"this",sat,coin));
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct SatPurchase {
    id: String,
    pair: u8,
    paid: u64,
    received: u64,
    fee: u64,
    cm: [u8; 32],
}

fn sat_purchase(order: &DefiOrder, cm: [u8; 32], fee: u64) -> Option<SatPurchase> {
    let id = order.deposit_id.as_ref()?;
    if id.trim().is_empty() || !order.home || order.sell || order.then_sell.is_some() ||
        !order.kind.is_empty() || order.status != "filled" || order.amount == 0 || order.out <= fee || cm == [0; 32] {
        return None;
    }
    Some(SatPurchase { id: id.clone(), pair: order.pair, paid: order.amount, received: order.out, fee, cm })
}

// A saved claim is a locator only. Recheck it against this wallet's
// current selectable final notes after every restart or reorganisation.
fn final_sat_purchase<'a>(
    purchases: &'a [SatPurchase], id: &str, sat: [u64; 3],
    notes: impl Iterator<Item = ([u8; 32], [u64; 3], u64, bool)>,
) -> Option<&'a SatPurchase> {
    let r = purchases.iter().find(|p| p.id == id)?;
    if id.trim().is_empty() || r.cm == [0; 32] || r.paid == 0 || r.received <= r.fee ||
        purchases.iter().filter(|p| p.id == id || p.cm == r.cm).count() != 1 ||
        !crate::asset_receipt_final(&[r.cm], sat, r.received, notes) {
        return None;
    }
    Some(r)
}

#[test]
fn final_sat_purchase_requires_the_order_and_its_current_note() {
    let fill = SatPurchase { id:"first".into(), pair:1, paid:7, received:1000, fee:2, cm:[1;32] };
    let rows = vec![fill.clone()];
    let sat = [1,2,3];
    let matched = |list: &[SatPurchase], id: &str, note| final_sat_purchase(list, id, sat, std::iter::once(note)).is_some();
    let note = (fill.cm, sat, fill.received, true);
    assert!(matched(&rows, "first", note));
    assert!(!matched(&rows, "another", note));
    assert!(!matched(&rows, "first", ([2;32], sat, 1000, true)));
    assert!(!matched(&rows, "first", (fill.cm, sat, 999, true)));
    assert!(!matched(&rows, "first", (fill.cm, sat, 1000, false)));
    assert!(!matched(&rows, "first", (fill.cm, [0;3], 1000, true)));
    assert!(!matched(&[fill.clone(), fill.clone()], "first", note));
    assert!(!matched(&[fill.clone(), SatPurchase { id:"other".into(), ..fill }], "first", note));
}

pub(crate) fn sat_delivery(
    id: &str, owner: [u8; 32], sat: [u64; 3],
    notes: impl Iterator<Item = ([u8; 32], [u64; 3], u64, bool)>,
) -> Option<serde_json::Value> {
    let key = hex::encode(owner);
    if current_key_id_hex().as_deref() != Some(key.as_str()) { return None; }
    let path = defi_path()?;
    let f = read_defi_at(&path).ok()?;
    let r = final_sat_purchase(&f.sat_purchases, id, sat, notes)?;
    if defi_path()? != path || current_key_id_hex().as_deref() != Some(key.as_str()) { return None; }
    Some(serde_json::json!({"swap_id":id, "source":pool_coin(r.pair)?.ticker,
        "paid_atomic":r.paid.to_string(), "sat_atomic":r.received.to_string(), "fee_due_atomic":r.fee.to_string()}))
}

// Credit only a whole purchase in the current scan. An observed difference
// can rule out an impossible payout. It cannot establish the actual miner fee.
fn matched_purchase(
    id: &str, rungs: &[VaultRung], denoms: &[u64],
    mut output: impl FnMut(&VaultRung) -> Option<u64>,
) -> Option<(u64, u64, u64)> {
    if id.trim().is_empty() || denoms.first().copied().unwrap_or(0) == 0 { return None; }
    let belongs = |r: &VaultRung| r.purchase.as_ref().is_some_and(|p| p.id == id);
    let source = rungs.iter().find(|r| belongs(r))?.purchase.as_ref()?;
    let (mut left, mut net) = (source.gross, 0u64);
    let mut slots = std::collections::HashMap::<_, usize>::new();
    for r in rungs { *slots.entry(r.index).or_default() += 1; }
    for r in rungs.iter().filter(|r| belongs(r)) {
        if r.purchase.as_ref() != Some(source) || slots.get(&r.index) != Some(&1) ||
            denoms.iter().rev().find(|&&d| d <= left) != Some(&r.amount) { return None; }
        let paid = output(r)?;
        if usdmd_node::btc_payout::leg_paid_sats(r.amount, r.amount.checked_sub(paid)?) != Some(paid) { return None; }
        left = left.checked_sub(r.amount)?;
        net = net.checked_add(paid)?;
    }
    (net > 0 && left < denoms[0]).then_some((source.gross, left, net))
}

pub(crate) fn vault_delivery(id: &str, output: impl FnMut(&VaultRung) -> Option<u64>) -> Option<serde_json::Value> {
    let path = defi_path()?;
    let f = read_defi_at(&path).ok()?;
    if f.payouts.iter().any(|p| p.purchase.as_ref().is_some_and(|a| a.id == id)) { return None; }
    let pair = f.vault_rungs.iter().filter_map(|r| r.purchase.as_ref()).find(|p| p.id == id)?.pair;
    let coin = pool_coin(pair)?;
    if coin.address_kind != usdmd_node::bridge_assets::AddressKind::NativeRest { return None; }
    let denoms = usdmd_node::peg_pool::coin_denoms(coin.coin_ledger);
    let (gross, retained, net) = matched_purchase(id, &f.vault_rungs, denoms, output)?;
    if defi_path()? != path { return None; }
    Some(serde_json::json!({"swap_id":id, "coin":coin.ticker, "gross_atomic":gross.to_string(),
        "retained_atomic":retained.to_string(), "credited_atomic":net.to_string()}))
}

#[test]
fn pool_purchase_needs_every_assigned_output() {
    let make = |index, amount| VaultRung { index, amount, address: format!("slot-{index}"), pay_after:0, created_ms:0,
        purchase:Some(PoolPurchase { id:"one".into(), pair:0, gross:31_234 }) };
    let a = make(1, 20_000);
    let b = make(2, 10_000);
    let check = |v: &[VaultRung]| matched_purchase("one", v, &[10_000,20_000], |r| Some(r.amount - 100));
    let both = [a.clone(), b.clone()];
    assert_eq!(check(&both), Some((31_234, 1_234, 29_800)));
    assert_eq!(check(&both[..1]), None);
    assert_eq!(check(&[a.clone(), VaultRung { index:1, ..b.clone() }]), None);
    assert_eq!(check(&[a, VaultRung { purchase:None, ..b }]), None);
    for paid in [None, Some(1), Some(30_000)] {
        assert_eq!(matched_purchase("one", &both, &[10_000,20_000], |_| paid), None);
    }
    assert_eq!(matched_purchase("two", &both, &[10_000,20_000], |r| Some(r.amount)), None);
}

/// The highest vault index a sell's payout ever drew (the vault's one index line, `vault_next_index`).
pub(crate) fn max_vault_index() -> Option<u32> {
    let f = read_defi().ok()?;
    f.vault_rungs.iter().map(|v| v.index).chain(f.payouts.iter().filter_map(|p| p.next_vault)).max()
}

/// An order waiting for a note of exactly its amount (spec §18.12: an order spends a note of exactly its amount).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ExactOrder {
    // Wallet-local provenance. Never sent to the pool. Old rows remain unassigned.
    #[serde(default)]
    pub deposit_id: Option<String>,
    /// ⭐⭐ S1d (2026-11-28): a coin-to-coin swap's second leg — once this buy's SAT is claimed, sell exactly that SAT in pair `.0`
    /// with the payout to `.1` (the person's own address on the target coin's chain). `None`: a plain order.
    #[serde(default)]
    pub then_sell: Option<(u8, String)>,
    /// ⭐⭐ R-HOME (2026-11-28): this buy spends a coin that a deposit minted (the person's own coin, from their holding or a wallet
    /// they paid from). If it is refunded (above its maximum, no batch, a deposit that did not count), the coin goes home to the
    /// person's own key on its chain at once, never left as a custody note (docs/BRIDGE-REFUND-DEEP-AUDIT-20261128.md R1).
    #[serde(default)]
    pub home: bool,
    pub pair: u8,
    pub sell: bool,
    #[serde(default)]
    pub payout: Option<String>,
    pub amount: u64,
    pub bucket: usize,
    pub created_ms: u64,
    /// whether the note exists or its payment to self is out; false: this order waited on the market first and still has to make it
    #[serde(default = "yes")]
    pub prepared: bool,
    /// ⭐ EARN — a SAT deposit waiting for its exact note
    #[serde(default)]
    pub deposit: bool,
}

fn yes() -> bool {
    true
}

/// The error an order without an exact-amount note returns (the caller makes one by a payment to itself).
const NEED_EXACT: &str = "NEED_EXACT_NOTE";

fn defi_path() -> Option<PathBuf> {
    let kid = current_key_id_hex()?;
    let cid = current_chain_id();
    let cid = if cid.is_empty() { "nochain".to_string() } else { cid };
    Some(node_data_dir().join(format!("v2wallet-defi-{}-{}.json", &kid[..kid.len().min(16)], &cid[..cid.len().min(16)])))
}
/// ⭐⭐ R-HOME — A REFUNDED COIN GOES HOME AT ONCE (docs/BRIDGE-REFUND-DEEP-AUDIT-20261128.md R1): a buy `o` that spent a deposit's
/// coin and did not fill (above its maximum, no batch, a deposit that did not count) has just claimed that coin back whole as a note;
/// it is burned and paid by custody to the person's own key on its chain (the same payout a sell takes, under the same address rule),
/// queued on `f.payouts`, never left as a custody IOU the person must find. Where the address rule refuses it (Auto-OPSEC and one
/// public account), the note stays held and the Assets row offers "Take home". Any other order is left alone.
fn send_refund_home(f: &mut DefiFile, o: &DefiOrder) {
    let (true, false, "above_max" | "refunded" | "returned") = (o.home, o.sell, o.status.as_str()) else { return };
    match crate::holdings::own_home_address(coin_name(o.pair)).and_then(|a| coin_payout_to(o.pair, &a)) {
        Ok(to) => {
            f.payouts.push(CoinPayout {
                purchase: None,
                pair: o.pair,
                to,
                left: o.amount,
                sent: 0,
                burning: None,
                burning_leg: None,
                burning_epoch: 0,
                created_ms: now_ms(),
                opsec: crate::auto_opsec_on(),
                next_to: None,
                next_pay_after: 0,
                next_vault: None,
                handed_after: Vec::new(),
            });
            // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; no amount, address or key.
            eprintln!("[defi] a refunded coin is on its way home to the person's own key");
        }
        Err(why) => eprintln!("[defi] a refunded coin stays held on this chain (Take home in Assets): {why}"),
    }
}

// A submitted plan changes state in one replacement of this wallet's file.
// A restart reads either the exact order (with its route) or its signed
// publication. It never needs to infer a customer from an amount.
fn stage_order(file: &mut DefiFile, order: &mut DefiOrder, queued: Option<&ExactOrder>) -> Result<(), String> {
    if order.order_hex.as_deref().unwrap_or_default().is_empty() {
        return Err("Missing signed order bytes. Nothing was submitted.".into());
    }
    if file.next_nonce != order.nonce || file.orders.iter().any(|o| o.nonce == order.nonce) {
        return Err("The order nonce is already in use.".into());
    }
    let next = order.nonce.checked_add(1).ok_or("No further order nonce is available.")?;
    if let Some(plan) = queued {
        if plan.pair != order.pair || plan.sell != order.sell || plan.payout != order.payout ||
            plan.amount != order.amount || plan.bucket != order.bucket || plan.deposit != (order.kind == "deposit") {
            return Err("The signed order does not match the saved request.".into());
        }
        let index = file.exact.iter().position(|e| e == plan).ok_or("The queued order has changed.")?;
        order.home = plan.home;
        order.deposit_id = plan.deposit_id.clone();
        order.then_sell = plan.then_sell.clone();
        file.exact.remove(index);
    }
    if let Some(position) = order.position.as_ref().filter(|_| order.kind == "withdraw") {
        let index = file.positions.iter().position(|p| p == position).ok_or("The withdrawing position has changed.")?;
        file.positions.remove(index);
    }
    file.next_nonce = next;
    file.orders.push(order.clone());
    Ok(())
}

fn read_defi_at(path: &std::path::Path) -> Result<DefiFile, String> {
    match std::fs::read(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DefiFile::default()),
        Err(_) => Err("Could not read the wallet's orders.".into()),
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "The wallet's orders could not be decoded.".into()),
    }
}

fn read_defi() -> Result<DefiFile, String> {
    let path = defi_path().ok_or("no wallet open")?;
    let f = read_defi_at(&path)?;
    note_order_inputs(&f);
    Ok(f)
}

fn write_defi_at(path: &std::path::Path, f: &DefiFile) -> Result<(), String> {
    let bytes = serde_json::to_vec(f).map_err(|_| "The order list could not be encoded.")?;
    crate::replace_wallet_data(path, &bytes).map_err(|_| "The order list could not be saved.".into())
}
fn write_defi(f: &DefiFile) -> Result<(), String> {
    let path = defi_path().ok_or("no wallet open")?;
    write_defi_at(&path, f)?;
    note_order_inputs(f);
    Ok(())
}

/// ⛔⛔ A-F306 ONE WRITER (lane speed5-tests, 2026-12-10) — THE ORDER FILE HAS ONE WRITER AT A TIME. Every function that reads the
/// file, changes it and writes it back holds [`defi_lock`] from its read to its write; the progress pass holds it for its whole run
/// ([`defi_progress_blocking`]). The lock is re-entrant on the thread that holds it (the pass places orders through the same
/// functions a person's tap does), so no holder ever waits on itself.
/// MEASURED why: netsim ui-live-coin-swaps 93b1a923b — the Earn screen starts a progress pass every 15 s while a pass took 30 s and
/// more (five book reads at a median 6.5 s), and each pass wrote back the whole file it had read before its slow calls: an order
/// the wallet had filed was read once ("a DeFi order waits for its outcome: no batch has carried it yet") and never again, so its
/// batch settled and no claim was ever built. A person's own swap filing its deposit while a pass ran was erased the same way.
/// BORROWED: a store's single-writer rule (SQLite's write lock: one writer, readers see a whole file).
/// Bound: one process-wide mutex; a writer waits at most one pass (every call in a pass has its own timeout).
static DEFI_FILE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
thread_local! {
    static DEFI_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// The order file's lock while it is held: released (and this thread's mark cleared) when it drops. `None` inside: this thread
/// already held it (a nested writer).
pub(crate) struct DefiTxn(Option<std::sync::MutexGuard<'static, ()>>);
impl Drop for DefiTxn {
    fn drop(&mut self) {
        if self.0.is_some() {
            DEFI_HELD.with(|h| h.set(false));
        }
    }
}
fn defi_txn_from(g: std::sync::MutexGuard<'static, ()>) -> DefiTxn {
    DEFI_HELD.with(|h| h.set(true));
    DefiTxn(Some(g))
}
/// Take the order file's one-writer lock (waits for a running pass), or ride the one this thread holds.
pub(crate) fn defi_lock() -> DefiTxn {
    if DEFI_HELD.with(std::cell::Cell::get) {
        return DefiTxn(None);
    }
    defi_txn_from(DEFI_FILE_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
}
/// The lock for a progress pass: `None` while another holder has it (a pass already runs, or a writer is mid-change), so passes
/// never queue behind each other.
fn defi_try_lock() -> Option<DefiTxn> {
    if DEFI_HELD.with(std::cell::Cell::get) {
        return Some(DefiTxn(None));
    }
    match DEFI_FILE_LOCK.try_lock() {
        Ok(g) => Some(defi_txn_from(g)),
        Err(std::sync::TryLockError::Poisoned(p)) => Some(defi_txn_from(p.into_inner())),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

/// ⭐ THE NOTES THIS WALLET'S OPEN ORDERS SPEND — no other spender may choose one (`spendable_now` reads this). An order spends
/// its note only when custody carries it into a batch's slots and a block shows that, so until then the note looked spendable
/// to every selection in this wallet. MEASURED 2026-11-10 (launch_trade.py round 21, real nodes): the BTC and the XMR sell of
/// 40 SAT each were placed in one pass, the second found the same first 40-SAT note the first had just committed, the BTC
/// sell's slot spent it, and every copy of the XMR sell since was refused at custody as spent (`NullifierSpent`) while its own
/// 40-SAT note sat unused — an order that could never complete. BORROWED: Bitcoin Core's wallet, where the inputs of its own
/// unconfirmed transactions are spent for coin selection the moment it accepts them (the wallet's transaction store is the
/// record, here the order file). Derived from the order file only, by its one reader and writer, so it survives a restart
/// exactly as the file does; reset with the rest of a wallet's state (`clear_order_inputs`). A RAM shape: nothing new is stored.
/// O1-FOOTPRINT-REVIEWED: one 32-byte value per open order of this wallet, the order list's own bound.
static ORDER_INPUTS: std::sync::Mutex<Option<std::collections::HashSet<[u8; 32]>>> = std::sync::Mutex::new(None);

fn note_order_inputs(f: &DefiFile) {
    let set = f
        .orders
        .iter()
        .filter_map(|o| o.input_nf.as_deref())
        .filter_map(|h| hex::decode(h).ok())
        .filter_map(|v| <[u8; 32]>::try_from(v).ok())
        .collect();
    *ORDER_INPUTS.lock().unwrap_or_else(|e| e.into_inner()) = Some(set);
}

/// The note an order spends, by its nullifier (`input_nf`, hex).
fn order_input_nf(o: &DefiOrder) -> Option<[u8; 32]> {
    o.input_nf.as_deref().and_then(|h| hex::decode(h).ok()).and_then(|v| <[u8; 32]>::try_from(v).ok())
}

/// ⛔ A-F317 (lane speed5-tests, 2026-12-11) — THE HANDOFF OF "THIS NOTE IS SPENT BY ONE OF THIS WALLET'S ORDERS". While an order
/// stands in the order file, [`ORDER_INPUTS`] (derived from the file) holds its input out of every selection and the balance. An
/// order leaves the file only after the chain carried it (a slotted book named it and its outcome was read: a deposit that became
/// a position, a claim that landed, a withdrawal rolled into a position), so its input's spend is on the chain; it is then held in
/// `PROVEN_SPENT` (DB-279 §7c, a chain-proven spend, never cleared), the same fact its change note's own record re-derives once
/// found (DB-288), with no moment between the two in which the spent note reads spendable. MEASURED (netsim ui-live-coin-swaps
/// a45415a8d): a 0.02 SAT note deposited half into the Bitcoin pool; the deposit became a position, the order left the file, and
/// the wallet read 0.02 SAT held (the change owed is 0.01): the spent note was back in the balance and every selection.
/// Returns how many inputs it newly held. A year of restarts: it adds one entry a carried order (the set `PROVEN_SPENT` already
/// bounds by this wallet's own spent notes); after a restart the change's record or the spent probe holds the same input again.
fn hold_inputs_of_orders_gone(before: &[[u8; 32]], after: &[DefiOrder]) -> usize {
    let still: std::collections::HashSet<[u8; 32]> = after.iter().filter_map(order_input_nf).collect();
    let mut held = PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner());
    before.iter().filter(|nf| !still.contains(*nf) && held.insert(**nf)).count()
}

/// Whether `nf` is the note one of this wallet's open orders spends (a leaf lock: no file, wallet or scan lock is taken).
pub(crate) fn is_order_input(nf: &[u8; 32]) -> bool {
    ORDER_INPUTS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|s| s.contains(nf))
}

/// Load the open orders' inputs of the wallet just opened (`reset_scan`, after its keys are installed).
pub(crate) fn prime_order_inputs() {
    let _ = read_defi();
}

/// A wallet's orders are its own: they leave with it (`reset_locator_state`).
pub(crate) fn clear_order_inputs() {
    *ORDER_INPUTS.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Test builds: file one open sell of `x` spending the note `input_nf` through the order file's one writer, as `deal_order`
/// does once the node admitted it.
#[cfg(test)]
pub(crate) fn file_open_order_for_tests(input_nf: [u8; 32], x: u64) -> Result<(), String> {
    let _one_writer = defi_lock();
    let mut f = read_defi()?;
    f.orders.push(DefiOrder {
        deposit_id: None,
        then_sell: None,
        home: false,
        pair: 1,
        sell: true,
        payout: None,
        nonce: f.next_nonce,
        batch: u64::MAX,
        input_nf: Some(hex::encode(input_nf)),
        sent_batch: 0,
        amount: x,
        created_ms: now_ms(),
        status: "open".into(),
        tick: None,
        j_min: 0,
        sells: false,
        out: 0,
        bucket: 0,
        kind: String::new(),
        position: None,
        earn: false,
        dep: false,
        index: 0,
        claim2_hex: None,
        claim2_cm: None,
        claim_hex: None,
        claim_cm: None,
        claim_sent_ms: 0,
        claim_canon_hex: String::new(),
        claim2_canon_hex: String::new(),
        claim_batch: 0,
        claim_prev: Vec::new(),
        order_hex: None,
        order_canon_hex: String::new(),
        order_sent_ms: 0,
    });
    f.next_nonce += 1;
    write_defi(&f)
}

/// A-F306 pin: a progress pass's shape — hold the order file's lock, read the file, wait `hold` (the pass's slow calls), write
/// back what was read.
#[cfg(test)]
pub(crate) fn pass_shaped_rewrite_for_tests(hold: std::time::Duration) {
    let _one_writer = defi_lock();
    let f = read_defi().expect("read orders for test");
    crate::sim_clock::nap(hold);
    let _ = write_defi(&f);
}
#[cfg(test)]
pub(crate) fn open_orders_for_tests() -> usize {
    read_defi().expect("read orders for test").orders.len()
}

/// ⭐ ORDER-RESEND (A-F275, lane eco, 2026-12-08) — AN ORDER IS HANDED TO CUSTODY AGAIN UNTIL A BATCH CARRIES IT, AS A CLAIM IS
/// (`claim_sent_ms`, every 30 s). An order reaches a custodian as TWO messages, each sent once: the order itself (the custody
/// lane's `Submit` gossip) and its absence wrapper (the node's `CanonWrappers` relay); the custodian's intake reads the slot live
/// only when it holds both halves of the SAME send (`canon_chain::Node::canon_slot_state`). The mix drops a cell when a leg's
/// outbound queue is full ("[send-cell] outbound FULL … dropping the oldest"), so one lost half left the order unbatched until a
/// batch passed it by — up to the batch's 45-minute expiry (`defi_batch::EXPIRE_MS`). MEASURED (lap 19b, fd27 a5a76a46c, rig
/// eco-cs27, 2026-12-08): the XMR buyer's order stood open with no batch for the whole 906 s set-up bound of
/// `ui-live-coin-swaps` and then of `ui-live-pot-buy`; custodian node 0 said "the wrapper held for its tag proves another send of
/// the slot" (it held one send's wrapper beside the other send's order) and both nodes logged dropped outbound cells. BORROWED:
/// a wallet rebroadcasts its unconfirmed transactions (Bitcoin Core's `ResendWalletTransactions`). The copy resent is byte for
/// byte the one in custody (the same tag, cross-bind and shares), so the intake's latest-wins stores reach one pair after any
/// loss and nothing new is revealed: custody and the mix see the same cell again. A copy re-dealt when a batch passes the order
/// by replaces the stored one first. COSTS: one post of one order (its bytes and one wrapper) every 30 s while it is unbatched,
/// a constant per open order; nothing is kept beyond the copy the order file already names. `true` when the copy was handed
/// again now. The interval runs from each try, answered or not, so a node that is down is never asked in a loop.
const ORDER_RESEND_MS: u64 = 30_000;

/// ⭐ A BATCH HAS PASSED AN ORDER BY (lane speed5-tests, 2026-12-10, A-F298) once the book stands at least TWO batches past the
/// one open when the order was sent (`sent_batch`), never one: an order sent after its batch's intake closed rides the NEXT batch
/// (`defi_lane`: "an order placed while batch 8 cleared is batch 9's once 8 closes"), and that batch's slots apply only as it
/// closes, so at `sent_batch + 1` a live order is often not in the book yet and its leaf not folded. Re-dealt then, the new copy
/// spends the SAME note: once the first copy lands, every copy is refused as spent ("1 slot(s) can never be carried … order
/// NullifierSpent"), and the wallet deals again each batch for ever. MEASURED (`ui-live-coin-swaps`, a59b16aad): 12 re-deals,
/// no claim, the person's SAT never came. One rule for every kind (a plain order, a deposit, a withdrawal): the index case the
/// old condition named (a re-deal at another income index) waited the same two batches. A lost order waits one batch more.
#[must_use]
fn batch_passed_by(book_batch: u64, sent_batch: u64) -> bool {
    book_batch > sent_batch.saturating_add(1)
}

fn resend_order_if_due(
    o: &mut DefiOrder,
    now: u64,
    send: impl FnOnce(serde_json::Value) -> Result<serde_json::Value, String>,
) -> bool {
    let Some(object_hex) = o.order_hex.clone() else { return false };
    if o.status != "open" || o.batch != u64::MAX || now.saturating_sub(o.order_sent_ms) < ORDER_RESEND_MS {
        return false;
    }
    o.order_sent_ms = now;
    match send(serde_json::json!({ "object_hex": object_hex, "canon_absence_hex": o.order_canon_hex })) {
        Ok(r) if r["verdict"].as_str() == Some("HANDED_TO_CUSTODY") => true,
        Ok(r) => {
            eprintln!("[defi] an order no batch has carried yet was not handed to custody again: {}", r["reason"].as_str().unwrap_or("no reason named"));
            false
        }
        Err(why) => {
            eprintln!("[defi] an order no batch has carried yet was not handed to custody again: {why}");
            false
        }
    }
}

/// The order's secret: its amount's blind (8 lanes below 2^30, field elements of the commitment), derived from this wallet's
/// outgoing-record secret and the order's index.
fn amount_blind_for(out_sk: &[u8; 32], nonce: u64) -> [u64; 8] {
    let mut h = blake3::Hasher::new_keyed(out_sk);
    h.update(b"MUSD/defi-order/amount-blind/v1");
    h.update(&nonce.to_le_bytes());
    let b = h.finalize();
    core::array::from_fn(|i| u64::from(u32::from_le_bytes(b.as_bytes()[4 * i..4 * i + 4].try_into().unwrap_or([0; 4]))) & ((1 << 30) - 1))
}

fn post(path: &str, body: serde_json::Value, secs: u64) -> Result<serde_json::Value, String> {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(secs))
        .build()
        .post(&format!("{}{path}", node_url()))
        .send_json(body)
        .map_err(|e| format!("the node did not answer: {}", node_refusal(e)))?
        .into_json()
        .map_err(|e| format!("the node's answer: {e}"))
}

/// The pool of a coin's name.
pub(crate) fn pair_of(coin: &str) -> Result<u8, String> {
    // the coin table decides (audit BRIDGE-ETH-WIRING B3-POOL): every coin with a SAT pool, by its row's ticker
    usdmd_node::bridge_assets::by_ticker(coin.trim().to_uppercase().as_str()).and_then(|c| c.pair).ok_or_else(|| {
        let pooled: Vec<&str> = usdmd_node::bridge_assets::COINS.iter().filter(|c| c.pair.is_some()).map(|c| c.ticker).collect();
        format!("SAT trades against {}", pooled.join(", "))
    })
}
/// The coin a pool trades. Every pair the chain keeps has a row (`bridge_assets` pins); a pair with none names no coin.
fn pool_coin(pair: u8) -> Option<&'static usdmd_node::bridge_assets::BridgeCoin> {
    usdmd_node::bridge_assets::by_pair(pair)
}
fn coin_name(pair: u8) -> &'static str {
    pool_coin(pair).map_or("?", |c| c.ticker)
}
/// The coin's ledger on this chain (`u32::MAX`, no ledger at all, for a pair with no row: nothing is found under it).
fn coin_ledger(pair: u8) -> u32 {
    pool_coin(pair).map_or(u32::MAX, |c| c.coin_ledger)
}
/// The coin's atoms per whole coin.
pub(crate) fn coin_unit(pair: u8) -> f64 {
    pool_coin(pair).map_or(f64::NAN, |c| 10f64.powi(c.decimals as i32))
}
/// Quote and submission use the same decimal amount at the coin's ledger
/// precision. Numeric callers must supply the exact units they reviewed.
pub(crate) fn pool_input_units(pair: u8, amount: f64) -> Result<u64, String> {
    let places = pool_coin(pair).ok_or("unavailable pool")?.decimals;
    crate::checkout::atomic_at_precision(&amount.to_string(), places)
        .filter(|n| *n < 1u64 << 53)
        .ok_or_else(|| format!("Enter a positive amount in whole base units with at most {places} decimal places."))
}

#[test]
fn native_quotes_and_orders_require_the_same_complete_units() {
    for row in usdmd_node::bridge_assets::COINS {
        let Some(pair) = row.pair else { continue };
        for n in [1, 29, 123, 9_999] {
            assert_eq!(pool_input_units(pair, n as f64 / coin_unit(pair)), Ok(n));
        }
        for f in [0.0, -1.0, f64::INFINITY, f64::NAN, 1.6 / coin_unit(pair)] {
            assert!(pool_input_units(pair, f).is_err());
        }
    }
}
const SAT_UNIT: f64 = 1e8;

/// The price at tick `t`, in whole coin per whole SAT.
fn coin_per_sat(pair: u8, t: i64) -> f64 {
    let (n, d) = usdmd_node::defi_clear::tick_ratio(t);
    n as f64 / d as f64 * SAT_UNIT / coin_unit(pair)
}

/// Mirror the claim in base units at the last tick. Only the batch decides the actual payout.
fn sale_estimate(x: u64, n: u128, d: u128) -> Result<(u64, serde_json::Value), String> {
    let paid = ba::sell_paid(x, n, d).ok_or("The sale estimate is outside the supported range.")?;
    let fee = ba::claim_fee(x);
    Ok((paid, serde_json::json!({
        "sat_atomic": x.to_string(), "fee_atomic": fee.to_string(), "net_atomic": (x - fee).to_string(),
        "coin_atomic": paid.to_string(), "price_num": n.to_string(), "price_den": d.to_string()
    })))
}

#[test]
fn sat_sale_estimates_preserve_units_and_round_claims() {
    let x = 9_007_199_254_740_993;
    let (paid, q) = sale_estimate(x, 1, 1).unwrap();
    assert_eq!(q["sat_atomic"], "9007199254740993");
    assert_eq!(paid, x - ba::claim_fee(x));
    assert_eq!(q["coin_atomic"], paid.to_string());
    assert_eq!(q["net_atomic"], paid.to_string());
    let (tiny, q) = sale_estimate(2, 1, 1).unwrap();
    assert_eq!(tiny, 1);
    assert_eq!(q["fee_atomic"], "1");
    assert_eq!(sale_estimate(5, 2, 3).unwrap().0, 2);
    assert!(sale_estimate(2, 1, 0).is_err());
    assert!(sale_estimate(u64::MAX, 2, 1).is_err());
}

fn coin_at(pair: u8, x: u64, t: i64) -> Result<(f64, serde_json::Value), String> {
    if x == 0 { return Ok((0.0, serde_json::Value::Null)); }
    let (n, d) = usdmd_node::defi_clear::tick_ratio(t);
    let (paid, estimate) = sale_estimate(x, n, d)?;
    Ok((paid as f64 / coin_unit(pair), estimate))
}

/// The SAT atoms `coin_atomic` buys at the batch tick `t`: its fill `g = ⌊y · d_{t+1} / n_{t+1}⌋` less the 0.2 % fee `⌈g·f⌉`
/// (Earn step 1, `br15_audit::buy_paid`) — exactly what the claim relation pays.
fn sat_at(coin_atomic: u64, t: i64) -> u64 {
    let (n1, d1) = usdmd_node::defi_clear::tick_ratio(t + 1);
    ba::buy_paid(coin_atomic, d1, n1).unwrap_or(0)
}

/// The maximum price of each bucket over a batch opened at tick `t`, in whole coin per SAT (`None` for the last: no maximum).
fn bucket_prices(pair: u8, t: i64) -> Vec<Option<f64>> {
    usdmd_node::defi_clear::BUCKET_TICKS.iter().map(|d| d.map(|d| coin_per_sat(pair, t + d))).collect()
}

/// ⭐ THE BOOK, for the trade screen: open, taking orders, the last price in the coin, what `quote_coin` whole coin buys at it and what `quote_sat` whole SAT sells for,
/// and the maximum-price choices a buy's confirmation offers.
pub(crate) fn defi_book_blocking(coin: String, quote_coin: f64, quote_sat: f64) -> Result<serde_json::Value, String> {
    let units = if quote_sat == 0.0 { 0 } else { validator_sat_units(&quote_sat.to_string())? };
    defi_book_units(coin, quote_coin, units)
}

pub(crate) fn defi_book_review(coin: String, quote_coin: f64, quote_sat: serde_json::Value) -> Result<serde_json::Value, String> {
    let units = match quote_sat {
        serde_json::Value::String(text) => validator_sat_units(&text)?,
        serde_json::Value::Number(n) if n.as_f64() == Some(0.0) => 0,
        _ => return Err("Enter the exact SAT amount in decimal form.".into()),
    };
    defi_book_units(coin, quote_coin, units)
}

fn defi_book_units(coin: String, quote_coin: f64, quote_sat: u64) -> Result<serde_json::Value, String> {
    let pair = pair_of(&coin)?;
    let input = if quote_coin == 0.0 { 0 } else { pool_input_units(pair, quote_coin)? };
    let b = post("/defi_book", serde_json::json!({ "pair": pair }), 10)?;
    let open = b["open"].as_bool() == Some(true);
    let t = b["last_tick"].as_i64().ok_or("the node's book names no tick")?;
    let buys = if input > 0 { sat_at(input, t) as f64 / SAT_UNIT } else { 0.0 };
    let (sells, sell) = coin_at(pair, quote_sat, t)?;
    let closes_at = b["closes_at"].as_u64().ok_or("the node's book names no close")?;
    let held = |tag: [u64; 3]| -> u64 {
        let spent = PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let s = SCAN.lock().unwrap_or_else(|e| e.into_inner());
        let plain: u64 = s.as_ref().map_or(0, |st| st.owned.iter().filter(|n| n.asset == tag && spendable_now(&st.spent, &st.pending_change, &spent, n.amount, n.seed, &n.nf)).map(|n| n.amount).sum());
        drop(s);
        // ⭐⭐ NW1-KIND-e: a coin held as ORDER LEAVES is held too (what "Take home" and a swap of a held coin spend first)
        let leaves: u64 = open_key_id().map_or(0, |kid| crate::order_leaves::balances(&kid, &spent).get(&tag).copied().unwrap_or(0));
        plain.saturating_add(leaves)
    };
    let sat_held = held(usdmd_node::satoshi::asset_tag());
    let coin_held = held(db::pair_y_tag(pair));
    Ok(serde_json::json!({
        "coin": coin_name(pair),
        "coin_decimals": pool_coin(pair).map(|c| c.decimals),
        "coin_held_atomic": coin_held.to_string(),
        "coin_held": coin_held as f64 / coin_unit(pair),
        "sat_held_atomic": sat_held.to_string(),
        "sat_held": sat_held as f64 / SAT_UNIT,
        "open": open,
        "taking_orders": b["taking_orders"].as_bool() == Some(true),
        "batch": b["batch"],
        "price_coin_per_sat": coin_per_sat(pair, t),
        "quote_input_atomic": input.to_string(),
        "quote_sat": buys,
        "quote_coin": sells,
        "sell": sell,
        "last_expired": b["last_expired"],
        "last_sells": b["last_sells"],
        // ⭐ EARN — the batch a withdrawal settles in (every EARN_EVERY-th) and the pool's public income index
        "earn_next": b["earn_next"],
        "earn_every": usdmd_node::defi_earn::EARN_EVERY,
        "closes_in_blocks": closes_at.saturating_sub(b["score"].as_u64().ok_or("the node's book names no score")?),
        "max_prices": bucket_prices(pair, t),
        "max_percent": [2, 10, 50, serde_json::Value::Null],
        "default_bucket": usdmd_node::defi_clear::DEFAULT_BUCKET,
        // spec §18.13: the launch pool is a PUBLIC donation, locked for ever (no key withdraws it) — what the Buy screen states
        "launch_donation_sat": usdmd_node::defi_launch::LAUNCH_DONATION_SAT,
    }))
}

/// ⭐ §18.15 THE CHART'S DATA: a pair's prices over the last `range_secs` (0 = all it holds), at the finest resolution that spans it, each `[seconds, whole coin per SAT]`, the live price last.
/// DIGITAL-CASH-PRIVACY-REVIEWED: asked of this wallet's own node only; the closed list's one price per batch, no volume, depth or order.
pub(crate) fn defi_prices_blocking(coin: String, range_secs: u64) -> Result<serde_json::Value, String> {
    let pair = pair_of(&coin)?;
    let r = post("/defi_prices", serde_json::json!({ "pair": pair }), 10)?;
    let live = r["last_tick"].as_i64().ok_or("the node's history names no tick")?;
    let now = now_ms() / 1000;
    let since = if range_secs == 0 { 0 } else { now.saturating_sub(range_secs) };
    let levels = r["levels"].as_array().cloned().unwrap_or_default();
    let spans = |ring: &serde_json::Value| ring.as_array().and_then(|a| a.first()).and_then(|p| p[0].as_u64()).is_some_and(|first| first <= since) || ring.as_array().is_some_and(|a| a.len() < usdmd_node::defi_batch::PRICE_POINTS);
    let ring = levels.iter().find(|l| spans(l)).or_else(|| levels.last());
    let mut points: Vec<serde_json::Value> = ring
        .and_then(|l| l.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|p| Some((p[0].as_u64()?, p[1].as_i64()?)))
                .filter(|(s, _)| *s >= since)
                .map(|(s, t)| serde_json::json!([s, coin_per_sat(pair, t)]))
                .collect()
        })
        .unwrap_or_default();
    points.push(serde_json::json!([now, coin_per_sat(pair, live)]));
    Ok(serde_json::json!({ "coin": coin_name(pair), "points": points, "price_coin_per_sat": coin_per_sat(pair, live) }))
}

/// The asset an order of this side spends.
fn spend_tag(pair: u8, sell: bool) -> [u64; 3] {
    if sell { usdmd_node::satoshi::asset_tag() } else { db::pair_y_tag(pair) }
}

/// ⭐ PLACE ONE ORDER of `x` atomic at maximum-price bucket `bucket` in the open batch of `pair`: the dealing, the note of exactly `x`, its member leg — relayed to this wallet's node.
/// The chain sees neither side nor amount (§18.14). Nothing is spent unless the node admits it.
fn place_order_kind(pair: u8, sell: bool, payout: Option<String>, x: u64, bucket: usize, id: Option<&str>, deposit: bool) -> Result<DefiOrder, String> {
    // A local sale reference never turns a trade into an Earn deposit.
    deal_order(pair, sell, payout, x, bucket, Placement::Direct(id), deposit)
}

/// ⭐ EARN — an order's limit commitment by its kind: a trade's side code, a deposit's code, a withdrawal's code with the entry
/// index its position carries (what the leaf of its batch names, and what its claim opens).
fn order_limit_commit(o: &DefiOrder, blind: &[u64; 8]) -> [u64; 8] {
    match (o.kind.as_str(), &o.position) {
        ("deposit", _) => ba::limit_commit_x(ba::kind_code(o.bucket as u64, o.sell, true), blind, o.index, 0),
        ("withdraw", Some(p)) => ba::limit_commit_x(o.bucket as u64 + ba::WITHDRAW_BUCKET_BASE, blind, position_witness(p).entry_index(), o.index),
        _ => ba::limit_commit(ba::side_bucket(o.bucket as u64, o.sell), blind),
    }
}

/// A position's witness for the order and claim relations (its blind re-derived from the words).
pub(crate) fn position_witness(p: &PositionRec) -> ba::PositionWitness {
    let out_sk = WALLET.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|w| w.out_sk).unwrap_or([0; 32]);
    let x_blind = amount_blind_for(&out_sk, p.nonce);
    let (p_num, p_den, j_min, s_num, s_den) = if p.j_min >= ba::ORDER_BUCKETS as u64 && !p.sells {
        (1, 1, ba::ORDER_BUCKETS as u64, 0, 1)
    } else {
        let (n1, d1) = usdmd_node::defi_clear::tick_ratio(p.tick + 1);
        let (sn, sd) = db::sell_price(p.tick, p.sells);
        (d1, n1, p.j_min, sn, sd)
    };
    ba::PositionWitness {
        x: p.x,
        x_blind,
        bucket: p.bucket,
        from_withdrawal: p.from_withdrawal,
        entry: p.entry,
        now: p.now,
        p_num,
        p_den,
        j_min,
        s_num,
        s_den,
        extra: ba::LeafExtra { earn: false, dep: p.dep },
        coin: p.coin,
    }
}

/// ⛔⛔ EARN-POSITION-ENTRY (lane eco, 2026-12-07; docs/POOL-BUY-STALL-DEEP-AUDIT-20261207.md §8a) — A POSITION JOINS THIS WALLET'S
/// ABSENCE CARRIER, WITH ITS OPENING FOR ITS KEEPERS. A position (a deposit that counted, or a withdrawal's rolled units) is a leaf
/// its owner spends later under `P(x_blind, POSITION_NF_DOMAIN)` (the withdrawal order); under the constant chain that spend's
/// wrapper is built from this carrier (`object_canon_hex` → `canon_ready_for`), and before this no position was ever registered,
/// so an Earn withdrawal could never prove its position unspent ("cannot prove it is unspent yet"), and no keeper held it.
/// Registered under its KEY WORD `key_word_of(x_blind[0])` — the word the withdrawal order publishes (A-F255:
/// `OrderDealing::key_lane`, the custodian's wrapper door reads the tag's bucket) — with its keeper opening (domain 2, the
/// third of `absence_u::claim_domains`), so its keepers hold it until it is spent: a position never expires (pillar 5).
/// Called at the pass that makes the position (the same pass a claim leaf registers, before the follower may pass its
/// settlement record: A-F114) and at the start of every pass after (a new process holds no entry; `register` keeps one an entry).
/// SCALE: one entry per position this wallet holds; nothing per node, per width or per height. AI RESISTANT: (a) — the keeper's
/// enrolment proves this opening hashes to the leaf and the nullifier; a wrong word only gets the owner's own wrapper refused.
fn register_position(p: &PositionRec) {
    if !usdmd_node::canon_chain::canon_live() {
        return;
    }
    let pw = position_witness(p);
    let now = if pw.from_withdrawal { pw.now } else { 0 };
    let tick = ba::claim_tick(pw.p_num, pw.p_den, pw.j_min, pw.s_num, pw.s_den, pw.extra);
    canon_carrier::register_claim_owned(pw.leaf(), pw.nullifier(), wr::key_word_of(pw.x_blind[0]), Some((pw.x, pw.x_blind, pw.code(), pw.entry, now, tick, 2)));
}

/// Whether a position still waits on its owner: held (`open`) or carried by a withdrawal that rolled (`withdrawing`).
fn position_held(p: &PositionRec) -> bool {
    p.status == "open" || p.status == "withdrawing"
}

enum Placement<'a> {
    Direct(Option<&'a str>),
    Again(u64, [u8; 32]),
    Prepared(&'a ExactOrder),
}

/// ⭐ One order dealt and handed to custody. `again` names an order already placed: the same secret and the same note, so its amount and limit commitments are the old ones, whichever copy is carried claims the same way, and the nullifier lets only one land.
fn deal_order(pair: u8, sell: bool, payout: Option<String>, x: u64, bucket: usize, source: Placement<'_>, deposit: bool) -> Result<DefiOrder, String> {
    let _one_writer = defi_lock();
    let (again, queued, direct_id) = match source {
        Placement::Direct(id) => (None, None, id),
        Placement::Again(nonce, nf) => (Some((nonce, nf)), None, None),
        Placement::Prepared(request) => (None, Some(request), None),
    };
    if bucket >= ba::ORDER_BUCKETS {
        return Err("that maximum price is not one of the choices — nothing was spent".into());
    }
    use rand::RngCore as _;
    let b = post("/defi_book", serde_json::json!({ "pair": pair }), 10)?;
    if b["open"].as_bool() != Some(true) {
        return Err("the SAT market is not open on this chain yet — nothing was spent".into());
    }
    if b["taking_orders"].as_bool() != Some(true) {
        return Err("the custody set is handing the pool over — orders resume in seconds; nothing was spent".into());
    }
    // ⭐ EARN — an Earn batch clears no trade and takes no deposit (each would come back): they wait for the next batch
    if b["batch"].as_u64().is_some_and(usdmd_node::defi_earn::is_earn_batch) {
        return Err("the pool's Earn batch is open (it pays withdrawals only) — this goes in the next batch, in seconds; nothing was spent".into());
    }
    // ⭐ EARN STEP 3 — a deposit counts only in the pool's DEPOSIT batch (the first to open after each hour's income posts):
    // anywhere else it would come back whole, so it waits here, nothing spent, and goes out the moment that batch opens
    if deposit && b["deposit_batch"].as_bool() != Some(true) {
        return Err("a deposit waits for the pool's next deposit batch (the first after each hour's income posts) — nothing was spent".into());
    }
    // ⭐ EARN STEP 3 — the order carries the index its batch opened at (the slots refuse it in a batch that opened at another)
    let index = b["batch_index"].as_u64().ok_or("the node's book names no batch index — nothing was spent")?;
    let t = b["t"].as_u64().and_then(|v| u32::try_from(v).ok()).ok_or("the node's book names no threshold")?;
    let eks: Vec<Vec<u8>> = b["eks_hex"]
        .as_array()
        .ok_or("the book names no custody keys")?
        .iter()
        .map(|k| k.as_str().and_then(|h| hex::decode(h).ok()).ok_or("a custody key is not hex"))
        .collect::<Result<_, _>>()?;
    // the custody epoch whose released key wraps the shares (forward secrecy: erased two epochs on)
    let seal = &b["seal_epoch"];
    let epoch = seal["epoch"].as_u64().ok_or("the custody's first key is still forming — try again in a minute; nothing was spent")?;
    let epoch_b = seal["b_hex"].as_str().and_then(|h| hex::decode(h).ok()).and_then(|v| usdmd_node::epoch_key::unpack_b(&v)).ok_or("the node's epoch key does not decode — nothing was spent")?;
    let epoch_pk = usdmd_node::epoch_key::EpochPublicKey {
        seed: usdmd_node::epoch_deal_tx::matrix_seed(epoch),
        b: epoch_b.b,
        contributors: seal["contributors"].as_u64().and_then(|c| u32::try_from(c).ok()).ok_or("the node's epoch key names no contributors")?,
    };
    let order_path = defi_path().ok_or("no wallet open")?;
    let (out_sk, keys, my_ek, loc_sk) = {
        let g = WALLET.lock().unwrap_or_else(|e| e.into_inner());
        let w = g.as_ref().ok_or_else(|| "no wallet open".to_string())?;
        (w.out_sk, w.note_keys(), w.scan_ek.clone(), w.loc_sk)
    };
    // ⭐⭐ A-F201 (lane o1, 2026-12-02): an order goes out whatever the device slot's state. A restored wallet's self-claim and this
    // order can never choose one note: the claim chooses through the one spendable rule (which excludes every open order's input,
    // `is_order_input`), and that rule excludes the claim's own input from the moment the claim records it (`spendable_now` →
    // `self_claim_input_in_flight`). The order writes no self-note (its reservation is of zero indices), and its payout's note is
    // filed where a seed-only restore finds it while the slot is undecided (`claim_order_tail` → `object_self_locator`). Before, it
    // refused "the device slot is still settling" until the slot decided, which CLAIM-APART (12/01) draws 1-24 h after a restore:
    // MEASURED run 30 launch30-defi (2d4d893a0acc), 368 refusals in 66 min with the claim drawn 894 min out.
    // ⭐ §18.12: the order spends ONE note of exactly its amount
    let tag = spend_tag(pair, sell);
    // ⭐⭐ NW1-KIND-b: a coin-side order spends the coin's ORDER LEAF of exactly its amount (the note the coin's deposit or a coin
    // claim laid, held by `order_leaves`, its kind bit hidden in the order's proof); a plain coin note minted before NW1-KIND is
    // still spent below as before (pillar 5). Re-dealing names the leaf it already spends.
    let leaf_in = order_leaf_input(sell, tag, x, again.map(|(_, nf)| nf));
    let (in_seed, input_nf, held_in) = match &leaf_in {
        Some(l) => (l.seed, l.nf, l.amount),
        None => plain_order_input(tag, x, again.map(|(_, nf)| nf)).ok_or(NEED_EXACT)?,
    };
    let mut file = read_defi_at(&order_path)?;
    let nonce = again.map_or(file.next_nonce, |(n, _)| n);
    let a_blind = amount_blind_for(&out_sk, nonce);
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let in_owner = keys.owner(in_seed);
    let owner = [in_owner.ask, in_owner.nk, in_owner.seed];
    let lc_blind = wr::fresh_lc_blind().ok_or("no entropy for the cross-bind blind — nothing was spent")?;
    // ⭐ PERFECT-CHAIN B4: the epoch the order states, read before its share proof is dealt (it publishes its note's tag for it)
    // ⭐⭐ NW1-SPLIT: a note is spent WHOLE (its own value `held_in`); the order deals `x` of it and lays the rest back below
    let in_leaf = if leaf_in.is_some() { wr::order_leaf_cm(held_in, tag, in_owner.opening()) } else { wr::asset_note_cm(held_in, tag, in_owner.opening()) };
    let nf_in = crate::pq_spend::cm_bytes_to_leaf(&input_nf);
    let tag_epoch = object_spend_epoch(&[(nf_in, in_leaf)], "order")?;
    // ⭐⭐ NW1-SPLIT — THE CHANGE: what the note holds beyond `x` comes back at the note's own kind (`order_change`)
    let kind = if leaf_in.is_some() { wr::ORDER_KIND } else { 0 };
    let (change, change_reservation) = order_change(&my_ek, &keys.spk, &loc_sk, held_in, x, tag, kind, input_nf)?.unzip();
    // ⭐ EARN — a SAT deposit is an order of its own kind (half sold through the batch, the rest joining the pool)
    // ⭐ E1c — a COIN deposit is a deposit of the pair's coin (`sell` false): its note is the coin's
    let kind = match (deposit, sell) {
        (true, true) => usdmd_node::defi_custody::OrderKind::Deposit,
        (true, false) => usdmd_node::defi_custody::OrderKind::CoinDeposit { order_leaf: leaf_in.is_some() },
        (false, _) => usdmd_node::defi_custody::OrderKind::Trade { sell, order_leaf: leaf_in.is_some() },
    };
    let (dealing, share_commits, epoch_ct, sealed, share_proof, change_note, change_clue) =
        usdmd_node::defi_custody::order_parts_change(pair, kind, &eks, t, epoch, &epoch_pk, x, bucket, a_blind, owner, lc_blind, index, &key, tag_epoch, change)
            .ok_or("the order's shares could not be dealt — nothing was spent")?;
    let (cm, nf, lc) = dealing.spend_publics();
    if leaf4_to_bytes(nf) != input_nf {
        return Err("refusing: the order does not spend the note it names — nothing was spent".into());
    }
    let reservation = if again.is_none() { Some(reserve_chg_indices(0, &[input_nf])?) } else { None };
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
    let (mem_hex, tip_hex) = defi_slot_leg(&agent, &leaf4_to_bytes(cm), nf, lc_blind)
        .map_err(|why| format!("the note's membership cannot be proved yet ({why}) — nothing was spent"))?;
    let order = db::DefiOrderTx {
        pair,
        amount_commit: dealing.amount_commit(),
        limit_commit: dealing.limit_commit(),
        share_commits,
        epoch,
        epoch_ct,
        sealed,
        share_proof,
        // ⭐ B4: the published value is the note's TAG for the stated epoch (the share proof's io); ⛔ A-F255: under the note's
        // seed key word, the word it was entered under in this wallet's carrier (was bucket 0: every custodian refused its wrapper)
        nullifier: dealing.published_tag(),
        leaf_commit: lc,
        member_carrier: hex::decode(&mem_hex).map_err(|e| format!("member leg hex: {e}"))?,
        member_tuple: hex::decode(&tip_hex).map_err(|e| format!("member tip hex: {e}"))?,
        index,
        tag_epoch,
        change_note,
        change_clue,
    };
    if let Some(why) = order.self_valid(t) {
        return Err(format!("refusing: the order does not verify against its own proofs ({why}) — nothing was spent"));
    }
    let bytes = order.encode().ok_or("the order did not encode — nothing was spent")?;
    // ⭐ A-F114 (audit D1): the order's absence wrapper rides the call; the node relays it to custody, which reads the slot by it
    let canon_absence_hex = object_canon_hex(&[(nf_in, in_leaf, lc_blind)], "order", tag_epoch)?;
    let order_hex = hex::encode(bytes);
    let order_sent_ms = now_ms();
    let mut o = DefiOrder {
        deposit_id: direct_id.map(str::to_owned),
        then_sell: None,
        home: false,
        pair,
        sell,
        payout,
        nonce,
        batch: u64::MAX,
        input_nf: Some(hex::encode(input_nf)),
        sent_batch: b["batch"].as_u64().unwrap_or(0),
        amount: x,
        created_ms: now_ms(),
        status: "open".into(),
        tick: None,
        j_min: 0,
        sells: false,
        out: 0,
        bucket,
        claim_hex: None,
        claim_cm: None,
        claim_sent_ms: 0,
        claim_canon_hex: String::new(),
        claim2_canon_hex: String::new(),
        claim_batch: 0,
        claim_prev: Vec::new(),
        kind: if deposit { "deposit".into() } else { String::new() },
        position: None,
        earn: false,
        dep: false,
        index,
        claim2_hex: None,
        claim2_cm: None,
        order_hex: Some(order_hex),
        order_canon_hex: canon_absence_hex,
        order_sent_ms,
    };
    // Save both direct and prepared orders before publication. A lost reply
    // leaves the same signed bytes, input and route available for the retry.
    if defi_path().as_ref() != Some(&order_path) {
        return Err("The active wallet or network changed. Nothing was submitted.".into());
    }
    if again.is_none() {
        stage_order(&mut file, &mut o, queued)?;
        write_defi_at(&order_path, &file)?;
        note_order_inputs(&file);
    }
    let result = post("/submit_defi_order", serde_json::json!({ "object_hex": o.order_hex, "canon_absence_hex": o.order_canon_hex }), 30);
    if let Some(r) = reservation {
        r.commit(input_nf);
    }
    // ⭐⭐ NW1-SPLIT: the change's index is this order's (a re-deal of the same input reuses it: `held_for_another`)
    if let Some(r) = change_reservation {
        r.commit(input_nf);
    }
    // ⭐⭐ NW1-KIND-b: the leaf this accepted order spends is selectable by no other object (its claim or refund lays the coin back)
    if let (Some(l), Some(kid)) = (&leaf_in, open_key_id()) {
        crate::order_leaves::mark_spending(&kid, l.nf);
    }
    if !result.is_ok_and(|reply| reply["verdict"] == "HANDED_TO_CUSTODY") {
        return Err("The signed order is still pending. Custody has not acknowledged it. Do not submit a second order.".into());
    }
    if again.is_some() {
        return Ok(o);
    }
    // ⭐⭐ NW1-SPLIT-YIELD: this order spends held coin, the person's choice over that coin's payout, so the coin's payouts plan no
    // more than what is now held (the filed order's deal already taken out by `coin_held_for_plans`). The order is placed whatever
    // this says: a file that does not save keeps the plan as it was, and the next coin-side order fits it again.
    // CACHE-ONLY: a payout's `left` is this wallet's own plan of which burns to build next, never a fact nodes agree on; every burn
    // it leads to is a `Class::PegOut` chain object (`burn_coin_rung`), and the coin held is read from the chain's notes.
    if !sell {
        let mut g = read_defi()?;
        let held = coin_held_for_plans(tag, &g.orders);
        if payouts_yield(&mut g.payouts, pair, held, 0) > 0 {
            match write_defi(&g) {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; no amount, address or key.
                Ok(()) => eprintln!("[defi] a swap spent held coin: that coin's payout now plans only what is left"),
                Err(why) => eprintln!("[defi] a payout's plan was not saved after a swap of held coin: {why}"),
            }
        }
    }
    Ok(o)
}

/// ⭐ SAT-WAIT-WORDS — whether this wallet holds a note of exactly `x` of `tag` an order may spend now: the selector's one rule, as
/// `deal_order` reads it (held set first, then the scan, the same lock order). O1-INFINITY-REVIEWED: a pure read of the wallet's own
/// notes; it keeps nothing.
/// The open wallet's key id: the order-leaf set is held under it (S-WALLET-SCOPE).
fn open_key_id() -> Option<[u8; 32]> {
    SCAN.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|st| st.key_id)
}

/// ⭐⭐ NW1-KIND-b — the coin ORDER LEAF a coin-side order spends: re-dealing (`again_nf`), the leaf it already names; else
/// (⭐⭐ NW1-SPLIT) the smallest spendable leaf of `tag` that holds at least `x` — one of exactly `x` when there is one; a bigger
/// one keeps the rest as the order's change, a leaf laid back by the order's own proof. Never on the SAT side (`sell`: an order
/// leaf is only ever a coin's, and the order circuit refuses one there). `None` when this wallet holds no such leaf.
fn order_leaf_input(sell: bool, tag: [u64; 3], x: u64, again_nf: Option<[u8; 32]>) -> Option<crate::order_leaves::OrderLeaf> {
    if sell {
        return None;
    }
    let kid = open_key_id()?;
    let held = PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match again_nf {
        Some(nf) => crate::order_leaves::leaf_by_nf(&kid, &nf).filter(|l| !held.contains(&l.nf)),
        None => crate::order_leaves::select_of(&crate::order_leaves::spendable(&kid, &held), tag, x),
    }
}

/// ⭐ A-F306 SAT-SPLIT (lane speed5-tests, 2026-12-10) — THE PLAIN NOTE AN ORDER OF `x` SPENDS, and what it holds: one of exactly `x`
/// first (no change), else the smallest plain note above `x`, whose rest the order lays back as its change at the note's own kind
/// (the order proof's `change_cm` at `spend_kind()`, 0 for a plain note: NW1-SPLIT's change, which the circuit refuses only for a SAT
/// order LEAF). A re-deal names the note it already spends. So a wallet holding only SAT sells or deposits any amount up to one of
/// its notes with no USDm and no payment to itself first. MEASURED why (netsim ui-live-coin-swaps 36fc549c7): a partial SAT deposit
/// needed an exact note, made by a payment to itself whose fee is USDm (SAT-PRIV), so a SAT-only holder could not deposit it.
fn plain_order_input(tag: [u64; 3], x: u64, again_nf: Option<[u8; 32]>) -> Option<(Digest4, [u8; 32], u64)> {
    let held = PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let s = SCAN.lock().unwrap_or_else(|e| e.into_inner());
    let st = s.as_ref()?;
    if let Some(nf) = again_nf {
        return st.owned.iter().find(|n| n.nf == nf && !held.contains(&nf)).map(|n| (n.seed, n.nf, n.amount));
    }
    pick_plain_input(&st.owned, tag, x, |n| spendable_now(&st.spent, &st.pending_change, &held, n.amount, n.seed, &n.nf)).map(|n| (n.seed, n.nf, n.amount))
}

/// [`plain_order_input`]'s choice over `owned`: a spendable note of `tag` of exactly `x`, else the smallest above `x`.
fn pick_plain_input(owned: &[OwnedNote], tag: [u64; 3], x: u64, spendable: impl Fn(&OwnedNote) -> bool) -> Option<&OwnedNote> {
    let free = || owned.iter().filter(|n| n.asset == tag && spendable(n));
    free().find(|n| n.amount == x).or_else(|| free().filter(|n| n.amount > x).min_by_key(|n| n.amount))
}

/// ⭐⭐ NW1-SPLIT + A-F306 SAT-SPLIT — THE ORDER'S CHANGE: what the spent note holds beyond `x` (`held_in − x`), sealed to this wallet's
/// own key at the spent note's `kind` (`ORDER_KIND` for a coin's order leaf, 0 for a plain note — the kind the order proof's
/// `change_cm` binds), its seed the KEM's (the proof binds it with this wallet's spend key: nobody else's note, never a payment's),
/// its clue at a fresh change index (a seed-only restore finds it there), and the index's reservation, committed when the order is
/// accepted. `None` for a note of exactly `x`. The node lays it beside the batch's claims when the slots fold.
fn order_change(
    my_ek: &[u8],
    spk: &Digest4,
    loc_sk: &[u8; 32],
    held_in: u64,
    x: u64,
    tag: [u64; 3],
    kind: u64,
    input_nf: [u8; 32],
) -> Result<Option<(usdmd_node::defi_custody::OrderChange, ChgReservation)>, String> {
    if held_in <= x {
        return Ok(None);
    }
    let keep = held_in - x;
    let (note, _opening, seed) =
        pq::seal_note_full_asset_kind_seeded(my_ek, spk, keep, tag, kind).ok_or("the swap's change could not be sealed — nothing was spent")?;
    let cm: [u8; 32] = note.get(..32).and_then(|c| <[u8; 32]>::try_from(c).ok()).ok_or("the change note has no commitment")?;
    let (dom, j, _no_self, reservation) = slot_send_locators(SlotSend::None, false, &[input_nf])?;
    let recs = self_note_clue_records_at(loc_sk, &[cm], &[Some((dom, j))]);
    let clue = recs.get(34..).filter(|c| !c.is_empty()).map(<[u8]>::to_vec).ok_or("the change clue could not be derived — nothing was spent")?;
    Ok(Some((usdmd_node::defi_custody::OrderChange { amount: keep, seed, note: note.to_vec(), clue }, reservation)))
}

/// ⭐⭐ NW1-SPLIT-YIELD — the atomics of `tag` this wallet holds for its payouts to plan against: its spendable plain notes, every
/// order leaf not proven spent (a burn's leaf in flight included: its rung is still in its payout's `left`), less what each order
/// in `orders` that spends one of those leaves deals (that coin leaves with the order; its change comes back as a leaf). Read never
/// high: a leaf counts once, at most its own value, and an order's deal is taken out only while its leaf is still held.
fn coin_held_for_plans(tag: [u64; 3], orders: &[DefiOrder]) -> u64 {
    let spent = PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let plain: u64 = {
        let s = SCAN.lock().unwrap_or_else(|e| e.into_inner());
        s.as_ref().map_or(0, |st| {
            st.owned
                .iter()
                .filter(|n| n.asset == tag && spendable_now(&st.spent, &st.pending_change, &spent, n.amount, n.seed, &n.nf))
                .fold(0u64, |a, n| a.saturating_add(n.amount))
        })
    };
    let leaves = open_key_id().map(|kid| crate::order_leaves::held_of(&kid, &spent, tag)).unwrap_or_default();
    let leaf_total = leaves.iter().fold(0u64, |a, (_, v)| a.saturating_add(*v));
    let dealing = orders
        .iter()
        .filter(|o| !o.sell && db::pair_y_tag(o.pair) == tag)
        .filter_map(|o| {
            let nf = o.input_nf.as_deref().and_then(|h| hex::decode(h).ok()).and_then(|v| <[u8; 32]>::try_from(v).ok())?;
            leaves.iter().find(|(l, _)| *l == nf).map(|(_, v)| o.amount.min(*v))
        })
        .fold(0u64, u64::saturating_add);
    plain.saturating_add(leaf_total.saturating_sub(dealing))
}

fn exact_note_held(tag: [u64; 3], x: u64) -> bool {
    // ⭐⭐ NW1-KIND-b + NW1-SPLIT: a coin's order leaf of at least `x` is a note a coin-side order spends (SAT never has one)
    if tag != usdmd_node::satoshi::asset_tag() && order_leaf_input(false, tag, x, None).is_some() {
        return true;
    }
    // ⭐ A-F306 SAT-SPLIT: a plain note of at least `x` is one too (the order lays the rest back as change)
    plain_order_input(tag, x, None).is_some()
}

/// ⭐ An order of `x` at `bucket`, or — with no note of exactly `x` — the payment to itself that makes one, the order then waiting for that note (`defi_progress_blocking` places it the moment it is owned).
fn place_or_prepare(pair: u8, sell: bool, payout: Option<String>, x: u64, bucket: usize) -> Result<serde_json::Value, String> {
    place_or_prepare_kind(pair, sell, payout, x, bucket, false, None)
}

// Local to the wallet. The existing origin field follows the order into its
// payout across restarts. Older rows and other routes never gain a sale ID.
fn sale_reference(id: Option<&str>) -> Option<&str> {
    id.filter(|s| s.strip_prefix("sale-").is_some_and(|suffix|
        suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit())))
}

// A wallet receipt identifies the same request across preparation, queue
// promotion and restart. It confers no authority and is never submitted.
fn order_receipt(mut state: serde_json::Value, id: Option<&str>, coin: &str, sell: bool, amount: u64) -> serde_json::Value {
    if let Some(id) = id {
        if let Some(sale) = sale_reference(Some(id)) {
            state["sale_id"] = sale.into();
            return state;
        }
        state["earn_id"] = id.into();
        state["coin"] = coin.into();
        state["side"] = (if sell { "sat" } else { "coin" }).into();
        state["amount_atomic"] = amount.to_string().into();
    }
    state
}

#[test]
fn deposit_receipts_keep_the_original_amount_and_phase() {
    let mut state = serde_json::json!({"placed":false,"preparing":true,"waiting":"deposit_batch"});
    assert_eq!(order_receipt(state.clone(), None, "BTC", true, 2), state);
    let sale = "sale-00000000000000000000000000000001";
    let reviewed = order_receipt(state.clone(), Some(sale), "BTC", true, 2);
    assert_eq!(reviewed["sale_id"], sale);
    assert!(reviewed.get("earn_id").is_none());
    assert_eq!(sale_reference(Some("sale-")), None);
    assert_eq!(sale_reference(Some("earn-00000000000000000000000000000001")), None);
    let receipt = order_receipt(state.clone(), Some("first"), "BTC", true, 9_007_199_254_740_993);
    assert_eq!(receipt["amount_atomic"], "9007199254740993");
    assert_eq!(receipt["waiting"], "deposit_batch");
    assert_eq!(receipt["side"], "sat");
    state = order_receipt(serde_json::json!({"placed":true}), Some("second"), "XMR", false, 3);
    assert_eq!(state, serde_json::json!({"placed":true,"earn_id":"second","coin":"XMR","side":"coin","amount_atomic":"3"}));
}

fn place_or_prepare_kind(pair: u8, sell: bool, payout: Option<String>, x: u64, bucket: usize, deposit: bool, reviewed_one_note: Option<bool>) -> Result<serde_json::Value, String> {
    let _one_writer = defi_lock();
    let id = if deposit || sell {
        let mut bytes = [0u8; 16];
        rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut bytes)
            .map_err(|_| "Could not create an order receipt. Nothing was submitted.")?;
        let kind = if deposit { "earn" } else { "sale" };
        Some(format!("{kind}-{}", hex::encode(bytes)))
    } else { None };
    // ⭐ SAT-WAIT-WORDS (lane o1, 2026-12-02): the exact note is asked FIRST, before any of the pool's own waits. READ: `deal_order` reads
    // the pool's key (`seal_epoch`, null for a young chain's first epochs) and its batch BEFORE it looks for the note, so every order on
    // a young chain answered "waiting" — a whole-note sell and a partial one alike — and the partial one made its note only on a later
    // pass (`defi_progress_blocking`, NEED_EXACT). Now an amount with no note of exactly it makes that note at once (the payment runs
    // while the pool's key forms) and answers `preparing`; "waiting" means truthfully that nothing was made and nothing spent. The
    // retry pass already places both kinds (`prepared` true or false). Cost: one walk of this wallet's own notes per order.
    let single = exact_note_held(spend_tag(pair, sell), x);
    check_sale_funding(reviewed_one_note, single)?;
    let placed = if single { place_order_kind(pair, sell, payout.clone(), x, bucket, id.as_deref(), deposit) } else { Err(NEED_EXACT.to_string()) };
    match placed {
        Ok(o) => Ok(order_receipt(serde_json::json!({ "placed": true }), o.deposit_id.as_deref(), coin_name(o.pair), o.sell, o.amount)),
        Err(why) if why == NEED_EXACT => {
            // A zero-fee review cannot authorize a paid join if the note changed.
            check_sale_funding(reviewed_one_note, false)?;
            // ⭐⭐ NW1-KIND-b + NW1-SPLIT: a bridge coin is an ORDER LEAF, never a payment. An order spends ONE leaf of at least its
            // amount and keeps the rest as a leaf (`order_leaf_input`), so this is reached only when every leaf of the coin is
            // smaller than the amount (one order never joins two): the answer names the largest piece, and the coin's own address
            // (`buy_sat_deposit_blocking` deposits exactly what the person chooses), never a payment to itself that has no coin note
            // to move.
            let largest = if sell {
                None
            } else {
                open_key_id().and_then(|kid| {
                    let held = PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    crate::order_leaves::spendable(&kid, &held).iter().filter(|l| l.asset == spend_tag(pair, sell)).map(|l| l.amount).max()
                })
            };
            if let Some(largest) = largest {
                return Err(format!(
                    "your {} in the bridge is held in pieces of at most {} {}: swap up to that, or swap from your own {} address. Nothing was spent.",
                    coin_name(pair),
                    largest as f64 / coin_unit(pair),
                    coin_name(pair),
                    coin_name(pair)
                ));
            }
            let me = wallet_address()?["address"].as_str().map(str::to_string).ok_or("this wallet has no address")?;
            wallet_send_asset_atomic_blocking(&me, spend_tag(pair, sell), x, if sell { "SAT" } else { coin_name(pair) })?;
            let mut f = read_defi()?;
            f.exact.push(ExactOrder { deposit_id: id.clone(), then_sell: None, pair, sell, payout, amount: x, bucket, created_ms: now_ms(), prepared: true, deposit, home: false });
            write_defi(&f)?;
            Ok(order_receipt(serde_json::json!({ "placed": false, "preparing": true }), id.as_deref(), coin_name(pair), sell, x))
        }
        // trading never stops for these: a handover or a key still forming lasts moments, so the order waits here and goes out on its own, nothing spent
        Err(why)
            if why.contains("handing the pool over")
                || why.contains("first key is still forming")
                || why.contains("membership cannot be proved yet")
                || why.contains("device slot is still settling")
                || why.contains("Earn batch is open")
                || why.contains("next deposit batch") =>
        {
            let mut f = read_defi()?;
            f.exact.push(ExactOrder { deposit_id: id.clone(), then_sell: None, pair, sell, payout, amount: x, bucket, created_ms: now_ms(), prepared: false, deposit, home: false });
            write_defi(&f)?;
            // ⭐ EARN STEP 3 — a deposit waiting for the pool's hourly deposit batch says so (the screen names the wait, not a note)
            let waiting = if why.contains("next deposit batch") { "deposit_batch" } else { "moment" };
            Ok(order_receipt(serde_json::json!({ "placed": false, "preparing": true, "waiting": waiting }), id.as_deref(), coin_name(pair), sell, x))
        }
        Err(why) => Err(why),
    }
}

/// ⭐ §18.14 BUY SAT WITH COIN THIS WALLET ALREADY HOLDS: one sealed order of `amount` whole coin at maximum-price bucket `max_bucket`.
pub(crate) fn buy_sat_blocking(coin: String, amount: f64, max_bucket: usize) -> Result<serde_json::Value, String> {
    let pair = pair_of(&coin)?;
    let x = pool_input_units(pair, amount)?;
    place_or_prepare(pair, false, None, x, max_bucket)
}

/// ⭐ §18.14 BUY SAT WITH BITCOIN OR MONERO: a deposit of `amount` whole coin that mints a coin note atom for atom (no backing ratio, no price read); the order is placed the moment it does (`defi_progress_blocking`).
/// ⭐⭐ S1d — A COIN-TO-COIN SWAP THROUGH THE SAT POOLS (docs/NATIVE-ASSETS-CEX-OBSOLETE-DEEP-AUDIT-20261128.md N14/S1d; BORROWED:
/// THORChain's continuous-liquidity swap with SAT in RUNE's place): a deposit of `coin` buys SAT in its batch (as
/// `buy_sat_deposit_blocking`), and once that SAT is claimed it is sold in `to_coin`'s batch with the payout to `payout_to` — no USDm
/// is minted, so no backing share is held. Each leg is a sealed batch order at that batch's clearing price; a batch that does not
/// fill refunds that leg's input to this wallet (the SAT, or the coin), never loses it.
pub(crate) fn swap_via_sat_deposit_blocking(coin: String, amount: f64, max_bucket: usize, to_coin: String, payout_to: String) -> Result<serde_json::Value, String> {
    let pair2 = pair_of(&to_coin)?;
    if pair_of(&coin)? == pair2 {
        return Err("a swap needs two different coins".into());
    }
    start_pool_deposit(coin, amount, max_bucket, false, Some((pair2, payout_to.trim().to_string())))
}

pub(crate) fn buy_sat_deposit_blocking(coin: String, amount: f64, max_bucket: usize) -> Result<serde_json::Value, String> {
    start_pool_deposit(coin, amount, max_bucket, false, None)
}

// Save both legs in the same intent before the holding can pay its deposit.
// A second write must never decide whether the customer receives the target asset.
fn start_pool_deposit(coin: String, amount: f64, bucket: usize, earn: bool, then_sell: Option<(u8, String)>) -> Result<serde_json::Value, String> {
    let _one_writer = defi_lock();
    let pair = pair_of(&coin)?;
    if bucket >= ba::ORDER_BUCKETS {
        return Err("that maximum price is not one of the choices".into());
    }
    let atomic = pool_input_units(pair, amount)?;
    if earn && atomic < 2 {
        return Err("An Earn deposit requires at least two base units.".into());
    }
    let mut f = read_defi()?;
    let path = defi_path().ok_or("no wallet open")?;
    let r = coin_deposit_start(coin_name(pair), atomic)?;
    let swap_id = r["swap_id"].as_str().filter(|id| !id.is_empty()).ok_or("the deposit has no id")?.to_string();
    if r["coin_atomic"].as_u64() != Some(atomic) || r["asset"].as_str() != Some(coin_name(pair)) ||
        f.intents.iter().any(|it| it.swap_id == swap_id) || defi_path().as_ref() != Some(&path) {
        return Err("The deposit does not match this wallet and order.".into());
    }
    f.intents.push(SatIntent { then_sell, earn, swap_id, pair, amount: atomic, bucket, created_ms: now_ms(), status: "waiting".into() });
    write_defi(&f)?;
    Ok(r)
}

// ───────────────────────────── EARN: deposits, positions, withdrawals ─────────────────────────────

/// ⭐ EARN — DEPOSIT `sat` whole SAT into `coin`'s pool (docs/COIN-POOL-DEPOSITS-SPEC-20261111.md): one sealed order of the
/// deposit kind — half of it is sold through the batch like any sell (its fee and price as a sell's), the rest joins the pool
/// with the coin that half earned. It counts exactly when its batch's sells do; then its batch's leaf is this wallet's
/// POSITION (`earn_positions_blocking`). Otherwise it comes back whole. It never rides an Earn batch (it would come back).
pub(crate) fn earn_deposit_blocking(coin: String, sat: String) -> Result<serde_json::Value, String> {
    let (pair, x) = earn_coin_ask(&coin, &sat, true)?;
    place_or_prepare_kind(pair, true, None, x, 0, true, None)
}

/// ⭐⭐ E1c — DEPOSIT `amount` whole COIN (a note of the pair's coin this wallet already holds on the chain) into `coin`'s pool: the
/// SAT deposit mirrored — half of it buys SAT in the batch like any buy with no maximum (that SAT stays in the pool), the rest joins
/// beside it. It counts exactly where a SAT deposit does, and its batch's leaf is then this wallet's position. In an EMPTY pool a SAT
/// deposit and a coin deposit in one deposit batch cross each other, so they set the pool's first price; alone, one side's deposit
/// there meets an edge tick and comes back whole (`defi_custody::run_party`).
pub(crate) fn earn_deposit_coin_blocking(coin: String, amount: String) -> Result<serde_json::Value, String> {
    let (pair, x) = earn_coin_ask(&coin, &amount, false)?;
    place_or_prepare_kind(pair, false, None, x, 0, true, None)
}

/// ⭐ EARN-COIN-ASK (lane speed5-tests, 2026-12-09) — the ONE decider of what an Earn deposit of a held coin may ask for: a coin with
/// a SAT pool (`pair_of`, the coin table) and at least two whole atomic units of the funding side.
/// The quote and the deposit call it first, before any node is asked. MEASURED why: the quote asked the node for its book before
/// it looked at the amount, and never applied the deposit's two-unit rule, so it priced a deposit the deposit then refused.
fn earn_coin_ask(coin: &str, amount: &str, sat: bool) -> Result<(u8, u64), String> {
    let pair = pair_of(coin)?;
    let places = if sat { 8 } else { pool_coin(pair).ok_or("unavailable pool")?.decimals };
    let x = crate::checkout::atomic_at_precision(amount, places).filter(|n| *n >= 2)
        .ok_or_else(|| format!("enter a positive amount of {} of at least two whole base units — nothing was spent",
            if sat { "SAT" } else { coin_name(pair) }))?;
    Ok((pair, x))
}

/// ⭐⭐ E1c — DEPOSIT a coin this wallet holds on its OWN chain into `coin`'s pool, through the bridge: a bridge deposit of exactly
/// `amount` whole coin mints a coin note atom for atom (no backing ratio), and the moment it is owned it is placed as a coin deposit
/// (`defi_progress_blocking`). Returns the deposit's address and exact amount for the holding to send to.
pub(crate) fn earn_deposit_coin_via_bridge_blocking(coin: String, amount: f64) -> Result<serde_json::Value, String> {
    start_pool_deposit(coin, amount, 0, true, None)
}

/// ⭐ EARN — what a deposit of `sat` SAT into `coin`'s pool would hold at the pool's LAST tick, before anything is spent: the
/// half sold and the coin it earns, the position's units, and what withdrawing those units would pay at that same tick (SAT
/// and coin, each at most the units' share). The gap between the deposit and that withdrawal is the deposit's whole cost
/// (the fee on its sold half, and the rounding toward the pool), so the screen shows it in dollars before the user acts.
/// Read only: the node's public book and this wallet's arithmetic (`defi_earn`), the same terms the decider proves.
pub(crate) fn earn_quote_blocking(coin: String, sat: String) -> Result<serde_json::Value, String> {
    let (pair, x) = earn_coin_ask(&coin, &sat, true)?;
    let b = post("/defi_book", serde_json::json!({ "pair": pair }), 10)?;
    let t = b["last_tick"].as_i64().ok_or("the node's book names no price yet")?;
    let d = usdmd_node::defi_earn::deposit_terms(x, t).ok_or("that deposit is too small to sell a unit")?;
    let (w_sat, w_coin) = usdmd_node::defi_earn::withdraw_terms(d.units, t).ok_or("No withdrawal estimate is available.")?;
    Ok(serde_json::json!({
        "coin": coin_name(pair),
        "side": "sat", "coin_decimals": pool_coin(pair).map(|c| c.decimals),
        "deposit_atomic":x.to_string(), "sold_atomic":d.sold.to_string(),
        "acquired_atomic":d.coin.to_string(), "refund_sat_atomic":d.refund.to_string(),
        "withdraw_sat_atomic":w_sat.to_string(), "withdraw_coin_atomic":w_coin.to_string(),
        "deposit_sat": x as f64 / SAT_UNIT,
        "sold_sat": d.sold as f64 / SAT_UNIT,
        "sold_for_coin": d.coin as f64 / coin_unit(pair),
        "units": d.units,
        "withdraw_sat": w_sat as f64 / SAT_UNIT,
        "withdraw_coin": w_coin as f64 / coin_unit(pair),
        "price_coin_per_sat": coin_per_sat(pair, t),
        "earn_next": b["earn_next"],
        "batch": b["batch"],
    }))
}

/// ⭐ E1c — what a COIN deposit of `amount` whole coin into `coin`'s pool would hold at the pool's LAST tick, before anything is
/// spent: the half sold and the SAT it buys, the position's units, and what withdrawing them would pay at that tick (the same terms
/// the claim relation proves, `defi_earn::coin_deposit_terms`). Read only.
pub(crate) fn earn_quote_coin_blocking(coin: String, amount: String) -> Result<serde_json::Value, String> {
    let (pair, q) = earn_coin_ask(&coin, &amount, false)?;
    let b = post("/defi_book", serde_json::json!({ "pair": pair }), 10)?;
    let t = b["last_tick"].as_i64().ok_or("the node's book names no price yet")?;
    let d = usdmd_node::defi_earn::coin_deposit_terms(q, t).ok_or("that deposit is too small to buy a unit of SAT")?;
    let (w_sat, w_coin) = usdmd_node::defi_earn::withdraw_terms(d.units, t).ok_or("No withdrawal estimate is available.")?;
    Ok(serde_json::json!({
        "coin": coin_name(pair),
        "side": "coin", "coin_decimals": pool_coin(pair).map(|c| c.decimals),
        "deposit_atomic":q.to_string(), "sold_atomic":d.sold.to_string(),
        "acquired_atomic":d.sat.to_string(), "refund_sat_atomic":"0",
        "withdraw_sat_atomic":w_sat.to_string(), "withdraw_coin_atomic":w_coin.to_string(),
        "deposit_coin": q as f64 / coin_unit(pair),
        "sold_coin": d.sold as f64 / coin_unit(pair),
        "sold_for_sat": d.sat as f64 / SAT_UNIT,
        "units": d.units,
        "withdraw_sat": w_sat as f64 / SAT_UNIT,
        "withdraw_coin": w_coin as f64 / coin_unit(pair),
        "price_coin_per_sat": coin_per_sat(pair, t),
        "earn_next": b["earn_next"],
        "batch": b["batch"],
    }))
}

/// The custody set's keys and epoch, as an order seals to them (the book, threshold, custody keys, epoch, epoch key).
fn custody_seal(pair: u8) -> Result<(serde_json::Value, u32, Vec<Vec<u8>>, u64, usdmd_node::epoch_key::EpochPublicKey), String> {
    let b = post("/defi_book", serde_json::json!({ "pair": pair }), 10)?;
    if b["open"].as_bool() != Some(true) {
        return Err("the SAT market is not open on this chain yet — nothing was spent".into());
    }
    if b["taking_orders"].as_bool() != Some(true) {
        return Err("the custody set is handing the pool over — orders resume in seconds; nothing was spent".into());
    }
    let t = b["t"].as_u64().and_then(|v| u32::try_from(v).ok()).ok_or("the node's book names no threshold")?;
    let eks: Vec<Vec<u8>> = b["eks_hex"]
        .as_array()
        .ok_or("the book names no custody keys")?
        .iter()
        .map(|k| k.as_str().and_then(|h| hex::decode(h).ok()).ok_or("a custody key is not hex"))
        .collect::<Result<_, _>>()?;
    let seal = &b["seal_epoch"];
    let epoch = seal["epoch"].as_u64().ok_or("the custody's first key is still forming — try again in a minute; nothing was spent")?;
    let epoch_b = seal["b_hex"].as_str().and_then(|h| hex::decode(h).ok()).and_then(|v| usdmd_node::epoch_key::unpack_b(&v)).ok_or("the node's epoch key does not decode — nothing was spent")?;
    let epoch_pk = usdmd_node::epoch_key::EpochPublicKey {
        seed: usdmd_node::epoch_deal_tx::matrix_seed(epoch),
        b: epoch_b.b,
        contributors: seal["contributors"].as_u64().and_then(|c| u32::try_from(c).ok()).ok_or("the node's epoch key names no contributors")?,
    };
    Ok((b, t, eks, epoch, epoch_pk))
}

/// ⭐ EARN — ONE WITHDRAWAL of a position's whole units: a sealed order of the withdrawal kind spending the position (its leaf,
/// under its position nullifier — no note), placed while the pair's EARN batch takes orders. Paid there in two claims (its SAT
/// with its income, and its coin); a batch that pays nothing leaves its units in a new position, withdrawn again next time.
fn place_withdrawal(rec: &PositionRec) -> Result<DefiOrder, String> {
    place_withdrawal_at(rec, None)
}

/// [`place_withdrawal`], or — `again` naming a withdrawal a batch passed by — the same withdrawal dealt again under its own
/// nonce (the same blind, so the same amount commitment and the same position nullifier: whichever copy lands, only one
/// spends the position, and this wallet's record finds its leaf).
fn place_withdrawal_at(rec: &PositionRec, again: Option<u64>) -> Result<DefiOrder, String> {
    use rand::RngCore as _;
    let _one_writer = defi_lock();
    let (b, t, eks, epoch, epoch_pk) = custody_seal(rec.pair)?;
    if !b["batch"].as_u64().is_some_and(usdmd_node::defi_earn::is_earn_batch) {
        return Err("a withdrawal waits for the pool's Earn batch (every eighth) — nothing was spent".into());
    }
    // ⭐ EARN STEP 3 — a window closed and its income not posted yet: a withdrawal now would be paid at the index before it
    // (the closed hour's income would stay in the pool), so it waits for the Earn batch after the income posts
    if b["raise_pending"].as_bool() == Some(true) {
        return Err("a withdrawal waits for the pool's Earn batch after this hour's income posts — nothing was spent".into());
    }
    let index = b["batch_index"].as_u64().ok_or("the node's book names no batch index — nothing was spent")?;
    let out_sk = WALLET.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|w| w.out_sk).ok_or("no wallet open")?;
    let order_path = defi_path().ok_or("no wallet open")?;
    let pw = position_witness(rec);
    let units = pw.units_max().filter(|u| *u > 0).ok_or("this position has nothing to withdraw")?;
    let mut file = read_defi_at(&order_path)?;
    let nonce = again.unwrap_or(file.next_nonce);
    let a_blind = amount_blind_for(&out_sk, nonce);
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let lc_blind = wr::fresh_lc_blind().ok_or("no entropy for the cross-bind blind — nothing was spent")?;
    // ⭐ PERFECT-CHAIN B4: the epoch the withdrawal states, read before its share proof is dealt (it publishes the position's
    // tag for it)
    let (pnf, pleaf) = (pw.nullifier(), pw.leaf());
    let tag_epoch = object_spend_epoch(&[(pnf, pleaf)], "withdrawal")?;
    // ⭐⭐ NW1-SPLIT: a withdrawal spends a position, never a note, so it keeps no change (its change of 0 is noise of the one width)
    let (dealing, share_commits, epoch_ct, sealed, share_proof, change_note, change_clue) =
        usdmd_node::defi_custody::order_parts_kind(rec.pair, usdmd_node::defi_custody::OrderKind::Withdraw(pw), &eks, t, epoch, &epoch_pk, units, 0, a_blind, [[0; 8]; 3], lc_blind, index, &key, tag_epoch)
            .ok_or("the withdrawal's shares could not be dealt — nothing was spent")?;
    let (cm, nf, lc) = dealing.spend_publics();
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
    let (mem_hex, tip_hex) = defi_slot_leg(&agent, &leaf4_to_bytes(cm), nf, lc_blind)
        .map_err(|why| format!("the position's membership cannot be proved yet ({why}) — nothing was spent"))?;
    let order = db::DefiOrderTx {
        pair: rec.pair,
        amount_commit: dealing.amount_commit(),
        limit_commit: dealing.limit_commit(),
        share_commits,
        epoch,
        epoch_ct,
        sealed,
        share_proof,
        // ⭐ B4: the position's TAG for the stated epoch; ⛔ A-F255: under its position blind's key word
        nullifier: dealing.published_tag(),
        leaf_commit: lc,
        member_carrier: hex::decode(&mem_hex).map_err(|e| format!("member leg hex: {e}"))?,
        member_tuple: hex::decode(&tip_hex).map_err(|e| format!("member tip hex: {e}"))?,
        index,
        tag_epoch,
        change_note,
        change_clue,
    };
    if let Some(why) = order.self_valid(t) {
        return Err(format!("refusing: the withdrawal does not verify against its own proofs ({why}) — nothing was spent"));
    }
    let bytes = order.encode().ok_or("the withdrawal did not encode — nothing was spent")?;
    // ⭐ A-F114 (audit D1): the position's absence wrapper rides the call (relayed to custody)
    let canon_absence_hex = object_canon_hex(&[(pnf, pleaf, lc_blind)], "withdrawal", tag_epoch)?;
    let order_hex = hex::encode(bytes);
    let order_sent_ms = now_ms();
    let mut o = DefiOrder {
        deposit_id: None,
        then_sell: None,
        home: false,
        pair: rec.pair,
        sell: false,
        payout: None,
        nonce,
        batch: u64::MAX,
        input_nf: Some(hex::encode(leaf4_to_bytes(nf))),
        sent_batch: b["batch"].as_u64().unwrap_or(0),
        amount: units,
        created_ms: now_ms(),
        status: "open".into(),
        tick: None,
        j_min: 0,
        sells: false,
        out: 0,
        bucket: 0,
        claim_hex: None,
        claim_cm: None,
        claim_sent_ms: 0,
        claim_canon_hex: String::new(),
        claim2_canon_hex: String::new(),
        claim_batch: 0,
        claim_prev: Vec::new(),
        kind: "withdraw".into(),
        position: Some(rec.clone()),
        earn: false,
        dep: false,
        index,
        claim2_hex: None,
        claim2_cm: None,
        order_hex: Some(order_hex),
        order_canon_hex: canon_absence_hex,
        order_sent_ms,
    };
    // The withdrawing position and its signed order move together. Replaying
    // a later batch uses the original nonce and never consumes the position twice.
    if defi_path().as_ref() != Some(&order_path) {
        return Err("The active wallet or network changed. Nothing was submitted.".into());
    }
    if again.is_none() {
        stage_order(&mut file, &mut o, None)?;
        write_defi_at(&order_path, &file)?;
        note_order_inputs(&file);
    }
    let reply = post("/submit_defi_order", serde_json::json!({ "object_hex": o.order_hex, "canon_absence_hex": o.order_canon_hex }), 30)
        .map_err(|_| "The withdrawal is still pending. Check the position for its result.")?;
    if reply["verdict"].as_str() != Some("HANDED_TO_CUSTODY") {
        return Err("The withdrawal is still pending. Custody has not acknowledged it.".into());
    }
    Ok(o)
}

/// ⭐ EARN — WITHDRAW position `index` (as `earn_positions_blocking` lists it): its whole units, at the pool's next Earn batch
/// (placed now if that batch is open, else the moment it is, by `defi_progress_blocking`).
pub(crate) fn earn_withdraw_blocking(index: usize, position_ref: String) -> Result<serde_json::Value, String> {
    let _one_writer = defi_lock();
    let path = defi_path().ok_or("no wallet open")?;
    let mut f = read_defi_at(&path)?;
    let p = f.positions.get_mut(index).ok_or("there is no such position")?;
    if p.status != "open" || p.exit_ref.is_some() || position_reference(&path,p).as_deref() != Some(position_ref.as_str()) {
        return Err("The position changed or is already withdrawing. Check your positions.".into());
    }
    let units = position_witness(p).units_max().filter(|n| *n > 0).ok_or("No position units are available.")?;
    p.exit_ref = Some(position_ref.clone());
    p.status = "withdrawing".into();
    let rec = p.clone();
    if defi_path().as_ref() != Some(&path) { return Err("The selected wallet changed.".into()); }
    write_defi_at(&path,&f)?;
    note_order_inputs(&f);
    if defi_path().as_ref() != Some(&path) { return Err("The selected wallet changed. Check the original position.".into()); }
    let receipt = |waiting:Option<String>| serde_json::json!({"placed":waiting.is_none(), "waiting":waiting,
        "position_ref":position_ref, "coin":coin_name(rec.pair), "units_atomic":units.to_string()});
    match place_withdrawal(&rec) {
        Ok(_) => Ok(receipt(None)),
        Err(why) if why.contains("waits for the pool's Earn batch") || why.contains("cannot be proved yet") || why.contains("handing the pool over") || why.contains("still forming") => {
            Ok(receipt(Some(why)))
        }
        Err(why) => Err(why),
    }
}

// The row number can be reused. Bind the review to this wallet and
// network's saved position, excluding transient estimates and prices.
fn position_reference(path:&std::path::Path, position:&PositionRec) -> Option<String> {
    let mut h = blake3::Hasher::new();
    h.update(b"wallet/earn-position/v1\0");
    h.update(path.file_name()?.as_encoded_bytes());
    h.update(&[0]);
    h.update(&serde_json::to_vec(position).ok()?);
    Some(h.finalize().to_hex().to_string())
}

#[test]
fn position_review_rejects_a_replaced_row_and_different_wallet() {
    let a = std::path::Path::new("a.json");
    let b = std::path::Path::new("b.json");
    let p:PositionRec = serde_json::from_value(serde_json::json!({"pair":0,"x":200,"nonce":1,"bucket":0,
        "from_withdrawal":false,"entry":0,"tick":1,"j_min":0,"sells":true,"status":"open","created_ms":1})).unwrap();
    let key = position_reference(a,&p);
    assert!(key.is_some());
    assert_eq!(key,position_reference(a,&p.clone()));
    assert_ne!(key,position_reference(b,&p));
    assert_ne!(key,position_reference(a,&PositionRec {nonce:2,..p.clone()}));
    assert_ne!(key,position_reference(a,&PositionRec {x:201,..p}));
}

// Same integer domain and rounding as ClaimWitness::income. A missing or
// regressed index cannot establish that a position has earned zero.
fn position_income(units: u64, entry: u64, now: Option<u64>) -> Option<u64> {
    let delta = now?.checked_sub(entry)?;
    u64::try_from((u128::from(units) * u128::from(delta)) >> ba::INCOME_SHIFT).ok()
}

#[test]
fn position_income_separates_missing_zero_and_single_units() {
    let step = 1u64 << ba::INCOME_SHIFT;
    assert_eq!(position_income(step, 10, None), None);
    assert_eq!(position_income(step, 10, Some(9)), None);
    assert_eq!(position_income(step, 10, Some(10)), Some(0));
    assert_eq!(position_income(step - 1, 10, Some(11)), Some(0));
    assert_eq!(position_income(step, 10, Some(11)), Some(1));
    let large = 9_007_199_254_740_993;
    assert_eq!(position_income(large, 10, Some(10 + step)), Some(large));
    assert_eq!(position_income(u64::MAX, 0, Some(u64::MAX)), None);
}

/// ⭐ EARN — THIS WALLET'S POSITIONS: each one's units, what a withdrawal pays now at the pool's last tick (SAT and coin, at
/// the two roots: each at most the units' share), and the income its units have earned since they entered (at the pair's
/// public income index). Nothing here is read from anyone but this wallet's own node.
pub(crate) fn earn_positions_blocking() -> Result<serde_json::Value, String> {
    let path = defi_path().ok_or("no wallet open")?;
    let f = read_defi_at(&path)?;
    note_order_inputs(&f);
    let mut rows = Vec::with_capacity(f.positions.len());
    // Share one observation per pool for this read only, including an unavailable book.
    let mut books = std::collections::BTreeMap::new();
    for (i, p) in f.positions.iter().enumerate() {
        let pw = position_witness(p);
        let units = pw.units_max().filter(|n| *n > 0);
        let book = books.entry(p.pair).or_insert_with(|| {
            post("/defi_book", serde_json::json!({ "pair": p.pair }), 10).ok()
        }).as_ref();
        let tick = book.and_then(|b| b["last_tick"].as_i64());
        let index_now = book.and_then(|b| b["income_index"].as_u64());
        let share = units.zip(tick).and_then(|(u, t)| usdmd_node::defi_earn::withdraw_terms(u, t));
        let income = units.and_then(|u| position_income(u, pw.entry_index(), index_now));
        rows.push(serde_json::json!({
            "index": i,
            "coin": coin_name(p.pair),
            "earn_id": p.deposit_id.as_deref().filter(|id| id.starts_with("earn-")),
            "position_ref": position_reference(&path,p),
            "units_atomic": units.map(|n| n.to_string()),
            "coin_decimals": pool_coin(p.pair).map(|c| c.decimals),
            "units": units,
            "status": p.status,
            "deposited_sat_atomic": (!p.from_withdrawal && !p.coin).then(|| p.x.to_string()),
            "deposited_coin_atomic": p.coin.then(|| p.x.to_string()),
            "withdraw_sat_atomic": share.map(|(sat, _)| sat.to_string()),
            "withdraw_coin_atomic": share.map(|(_, coin)| coin.to_string()),
            "income_sat_atomic": income.map(|v| v.to_string()),
            "deposited_sat": if p.from_withdrawal || p.coin { serde_json::Value::Null } else { serde_json::json!(p.x as f64 / SAT_UNIT) },
            // ⭐ E1c — a coin deposit's position names the coin it brought
            "deposited_coin": if p.coin { serde_json::json!(p.x as f64 / coin_unit(p.pair)) } else { serde_json::Value::Null },
            "withdraw_sat": share.map(|(sat, _)| sat as f64 / SAT_UNIT),
            "withdraw_coin": share.map(|(_, coin)| coin as f64 / coin_unit(p.pair)),
            "income_sat": income.map(|v| v as f64 / SAT_UNIT),
            "created_ms": p.created_ms,
        }));
    }
    if defi_path().as_ref() != Some(&path) { return Err("The selected wallet changed.".into()); }
    Ok(serde_json::json!({ "positions": rows, "earn_every": usdmd_node::defi_earn::EARN_EVERY }))
}

/// ⭐ §18.14 SELL SAT: one sealed order of `sat` whole SAT for `coin`, the coin paid to `payout_to` on its own chain once the batch clears. The address is checked before anything is spent.
pub(crate) fn sell_sat_blocking(coin: String, sat: String, payout_to: String, one_note: bool, pool_fee_atomic: String) -> Result<serde_json::Value, String> {
    let pair = pair_of(&coin)?;
    let x = validator_sat_units(&sat)?;
    check_sale_fee(x, &pool_fee_atomic)?;
    let to = coin_payout_to(pair, &payout_to)?;
    let result = place_or_prepare_kind(pair, true, Some(to), x, default_bucket(), false, Some(one_note))?;
    Ok(sale_receipt(result, coin_name(pair), x, payout_to.trim()))
}

fn check_sale_fee(x: u64, reviewed: &str) -> Result<(), String> {
    if ba::claim_fee(x).to_string() != reviewed {
        return Err("The pool fee differs from the reviewed amount. Review the sale again.".into());
    }
    Ok(())
}

fn check_sale_funding(reviewed: Option<bool>, single: bool) -> Result<(), String> {
    if reviewed.is_some_and(|expected| expected != single) {
        return Err("The notes covering this sale changed. Review the fee again.".into());
    }
    Ok(())
}

fn sale_receipt(mut state: serde_json::Value, coin: &str, amount: u64, destination: &str) -> serde_json::Value {
    state["coin"] = coin.into();
    state["amount_atomic"] = amount.to_string().into();
    state["fee_if_filled_atomic"] = ba::claim_fee(amount).to_string().into();
    state["payout_to"] = destination.into();
    state
}

#[test]
fn sat_sale_keeps_units_and_refuses_a_changed_fee_path() {
    let pending = serde_json::json!({"placed":false,"preparing":true,"waiting":"moment"});
    let result = sale_receipt(pending, "BTC", 9_007_199_254_740_993, "destination");
    assert_eq!(result["amount_atomic"], "9007199254740993");
    assert_eq!(result["fee_if_filled_atomic"], ba::claim_fee(9_007_199_254_740_993).to_string());
    assert!(check_sale_fee(2, "1").is_ok());
    assert!(check_sale_fee(2, "0").is_err());
    assert!(check_sale_fee(2, "01").is_err());
    assert_eq!(result["payout_to"], "destination");
    assert_eq!(result["waiting"], "moment");
    assert_eq!(result["placed"], false);
    for reviewed in [true, false] {
        assert!(check_sale_funding(Some(reviewed), reviewed).is_ok());
        assert!(check_sale_funding(Some(reviewed), !reviewed).is_err());
    }
}

pub(crate) fn sat_sale_terms(sat: &str) -> Result<(bool, String), String> {
    let x = validator_sat_units(sat)?;
    Ok((exact_note_held(usdmd_node::satoshi::asset_tag(), x), ba::claim_fee(x).to_string()))
}

/// ⭐ WHERE A COIN MAY BE PAID ON ITS OWN CHAIN — the one rule a sell and a withdrawal share: the coin's own address kind decides
/// what a payout address must be (the table, never "Bitcoin, else Monero"); Bitcoin with no address given is this wallet's own vault,
/// a fresh address a piece (the private default); on a public chain, Auto-OPSEC refuses every piece to one outside address.
/// Returns the address as given (empty for the own vault).
fn coin_payout_to(pair: u8, payout_to: &str) -> Result<String, String> {
    let row = pool_coin(pair).ok_or("that pool trades no coin")?;
    payout_rule(row, payout_to, || crate::holdings::own_home_address(row.ticker), crate::auto_opsec_on)
}

/// ⭐ ONE ROW — THE PAYOUT RULE ITSELF, over explicit inputs (lane eco, 2026-12-07; user that day: "the milestones MUST include all of
/// our supported assets and swaps … dont cut corners by just including btc and xmr"). No address given is the person's OWN holding of
/// the coin, for every coin: Bitcoin a fresh address of the own vault a piece (`rung_route`), every other coin the holding's own
/// address under the person's own key (`own`, `holdings::own_home_address`) — the payout a swap's second leg already takes
/// (`holdings::own_payout`), so a sell, a withdrawal and a swap pay one way. An own address is not "one OUTSIDE address": the
/// public-chain refusal below is for an address the person typed. MEASURED before: a Monero, Ether, SOL or Zcash payout with no
/// address was refused as "not a … address", and on a public chain (Ether, SOL) with Auto-OPSEC on (its default) every typed
/// address was refused too, so with the defaults SAT could not be sold for either. What an own Ether or SOL account shows its own
/// chain: the pieces custody pays it, as a swap's payout there already does (a fresh account a piece is that holding's open row).
/// Returns the address the payout goes to (empty for Bitcoin's own vault).
/// CHAIN-OBJECT: the address rides the payout the coin note's burn carries (`CoinPayout`, `advance_payouts`); this wallet-side rule
/// only chooses which of the person's addresses it names, a choice no node agrees on.
/// AI RESISTANT: (c) the own address is derived from the person's 24 words; nothing typed or received chooses it.
fn payout_rule(
    row: &usdmd_node::bridge_assets::BridgeCoin,
    payout_to: &str,
    own: impl FnOnce() -> Result<String, String>,
    opsec_on: impl FnOnce() -> bool,
) -> Result<String, String> {
    use usdmd_node::bridge_assets::AddressKind;
    let typed = payout_to.trim();
    let own_vault = row.address_kind == AddressKind::NativeRest && typed.is_empty();
    let own_key = typed.is_empty() && !own_vault;
    let to = if own_key { own()? } else { typed.to_string() };
    let payable = match row.address_kind {
        _ if own_vault => crate::vault_address_at(0).is_ok(),
        AddressKind::NativeRest => usdmd_node::btc_tx::script_pubkey_for_address(&to).is_some_and(|(net, _)| net == usdmd_node::bridge::btc_net()),
        AddressKind::Monero => usdmd_node::bridge::xmr_address_net(&to) == Some(usdmd_node::bridge::xmr_net_byte()),
        // UI-SWAP: an Ethereum account — the person's own (no address given) or one they typed, which auto-OPSEC refuses below
        // exactly as it does for Bitcoin
        AddressKind::Ethereum => usdmd_node::eth_vault::parse_address(&to).is_some(),
        // B4-ROW: a Solana account — the person's own, or a typed one auto-OPSEC refuses below as for every public chain
        AddressKind::Solana => usdmd_node::sol::parse_address(&to).is_some(),
        // B5-ROW: a Zcash unified address with an Orchard receiver (shielded, as Monero's: no public-chain refusal applies)
        AddressKind::Zcash => AddressKind::Zcash.claims(&to),
    };
    if !payable {
        return Err(if own_vault {
            "this wallet's Bitcoin vault needs its 24 words on this device (restore once more), or enter a Bitcoin address — nothing was spent".to_string()
        } else if own_key {
            format!("this wallet's own {} address did not read as one — nothing was spent", row.name)
        } else {
            format!("that is not a {} address on this network — nothing was spent", row.ticker)
        });
    }
    if row.view == usdmd_node::bridge_assets::ChainView::Public && !own_vault && !own_key {
        // A public chain (Bitcoin, Ether, SOL): every piece paid to ONE outside address is one cluster worth the whole sale, which names
        // the deposit behind it (measured: 90 to 100 of 100 pieces). Auto-OPSEC refuses it; switched off, the user was warned.
        if opsec_on() {
            return Err(opsec_refuses_one_address(row.name));
        }
        crate::refuse_deposit_sender(&to)?;
    }
    Ok(to)
}

/// What a sale to ONE outside address on a public chain is told while Auto-OPSEC is on, in the coin's own name.
fn opsec_refuses_one_address(name: &str) -> String {
    format!(
        "Auto-OPSEC is on: {name} is a public chain, and every piece of this sale paid to one outside address would add up to the sale \
         and point back at your deposit. Leave the address empty to receive in this wallet, under your own {name} key, or switch \
         Auto-OPSEC off in Settings if you do not need this sale to be private — nothing was spent"
    )
}

/// ⭐⭐ TAKE A HELD COIN HOME: `amount` whole coin of the coin notes this wallet holds on this chain (a refunded coin deposit, a coin a
/// trade paid, a deposit that minted), burned one standard piece at a time and paid by custody to `to` on the coin's own chain — the
/// same payout a sell's coin takes (`CoinPayout`, `advance_payouts`), under the same address rule (`coin_payout_to`). Before this a
/// coin note the wallet held had no way back to its chain but a trade.
/// ⭐⭐ NW1-SPLIT-YIELD: it plans only coin no payout already plans (`coin_room`), checked before any address is derived.
/// CACHE-ONLY: the payout list is this wallet's own plan of which burns to build; every burn is a `Class::PegOut` chain object.
pub(crate) fn coin_withdraw_blocking(coin: String, amount: f64, to: String) -> Result<serde_json::Value, String> {
    let _one_writer = defi_lock();
    let pair = pair_of(&coin)?;
    let atomic = pool_input_units(pair, amount)?;
    let mut f = read_defi()?;
    let held = coin_held_for_plans(db::pair_y_tag(pair), &f.orders);
    if coin_room(&f.payouts, pair, held) < atomic {
        let (u, planned) = (coin_unit(pair), coin_planned(&f.payouts, pair));
        let on_way = if planned > 0 { format!(", {} of it already on its way out", planned as f64 / u) } else { String::new() };
        return Err(format!("this wallet holds {} {} on this chain{on_way} — nothing was spent", held as f64 / u, coin_name(pair)));
    }
    // A direct request names the exact amount to withdraw. A sale can leave
    // change here, but silently paying less than a direct instruction cannot.
    let (_, pieces, retained) = usdmd_node::peg_pool::coin_payout_summary(coin_ledger(pair), atomic);
    if pieces == 0 || retained != 0 {
        return Err(format!("This withdrawal would leave {retained} {} base units in the wallet. Choose an exact combination of standard pieces. Nothing was queued.", coin_name(pair)));
    }
    let to = coin_payout_to(pair, &to)?;
    f.payouts.push(CoinPayout {
        purchase: None,
        pair,
        to,
        left: atomic,
        sent: 0,
        burning: None,
        burning_leg: None,
        burning_epoch: 0,
        created_ms: now_ms(),
        opsec: crate::auto_opsec_on(),
        next_to: None,
        next_pay_after: 0,
        next_vault: None,
        handed_after: Vec::new(),
    });
    write_defi(&f)?;
    Ok(serde_json::json!({ "coin": coin_name(pair), "withdrawing": atomic as f64 / coin_unit(pair),
        "withdraw_atomic": atomic.to_string(), "pieces": pieces, "queued": true }))
}

/// ⭐ BUY SAT WITH BITCOIN, PRIVATELY (Auto-OPSEC on, the default): the private deposit plan first (§BR-6's entry mix), each mixed deposit minting a Bitcoin note, then one sealed order per note, placed on its own
/// (`sat_buy_mix_tick`) the moment the last mixed deposit mints.
pub(crate) fn buy_sat_private_btc_blocking(max_bucket: usize) -> Result<serde_json::Value, String> {
    if max_bucket >= ba::ORDER_BUCKETS {
        return Err("that maximum price is not one of the choices".into());
    }
    crate::mix_client::sat_buy_mix_start(max_bucket)
}

/// The private Bitcoin buys whose deposits have all minted: each note becomes its own order — whatever screen is open (the wallet's background tick and the trade poll both run it).
pub(crate) fn sat_buy_mix_tick() {
    let _one_writer = defi_lock();
    for (plan, notes, bucket) in crate::mix_client::sat_buy_mix_ready() {
        let Ok(mut f) = read_defi() else { return };
        for atomic in &notes {
            f.exact.push(ExactOrder { deposit_id: None, then_sell: None, pair: 0, sell: false, payout: None, amount: *atomic, bucket, created_ms: now_ms(), prepared: true, deposit: false, home: false });
        }
        let done = write_defi(&f);
        crate::mix_client::sat_buy_mix_note(
            &plan,
            match done {
                Ok(()) => "Your private deposit minted · your SAT orders are sent and fill in the next batch".to_string(),
                Err(e) => format!("Your private deposit minted, but the SAT order could not start ({e}) — your Bitcoin note is safe in this wallet"),
            },
        );
    }
}

/// The outcome of `o`'s batch: `Some(Some((tick, j_min, sells)))` settled, `Some(None)` expired, `None` not yet known.
fn outcome_of(o: &DefiOrder, book: &serde_json::Value, out_sk: &[u8; 32]) -> Option<Option<(i64, u64, bool)>> {
    outcome_x_of(o, book, out_sk).map(|x| x.0)
}

/// ⭐ EARN — the outcome with the leaf's own lanes: `(outcome, earn, dep)` — an Earn leaf, and the deposit batch's lane (the
/// batch counted deposits and its sells cleared). A refund leaf carries neither.
fn outcome_x_of(o: &DefiOrder, book: &serde_json::Value, out_sk: &[u8; 32]) -> Option<(Option<(i64, u64, bool)>, bool, bool)> {
    // ⛔ A-F306 (lane speed5-tests, 2026-12-10; charter UX "failures speak plainly", S-WAIT): every wait of an order for its outcome
    // says its cause once per process — fixed text, no order, amount, note or batch. MEASURED why: netsim ui-live-coin-swaps
    // 276ad75c8, the BTC->SAT order's batch settled at sim ~560 s and for the rest of the run the wallet built no claim and said
    // nothing, so no reading could tell a book it never saw advance from a leaf its node did not hold.
    const WAITS: &str = "a DeFi order waits for its outcome";
    let Some(batch) = book["batch"].as_u64() else {
        usdmd_node::refusal_said::once(WAITS, "the node's book names no batch");
        return None;
    };
    if o.batch == u64::MAX {
        usdmd_node::refusal_said::once(WAITS, "no batch has carried it yet (its amount commitment is not in a slotted book this wallet saw)");
        return None;
    }
    if batch <= o.batch {
        usdmd_node::refusal_said::once(WAITS, "its batch is still open");
        return None;
    }
    if batch == o.batch + 1 && book["last_expired"].as_bool() == Some(true) {
        return Some((None, false, false));
    }
    // the node finds the order's leaf among the notes it holds — at the batch's known tick (the last one, when this is the
    // batch just closed), else across the range (a batch this wallet missed); the leaf names the lowest bucket that filled
    let hint = (batch == o.batch + 1).then(|| book["last_tick"].as_i64()).flatten();
    let blind = amount_blind_for(out_sk, o.nonce);
    let ac = ba::amount_commit(o.amount, &blind);
    let lc = order_limit_commit(o, &blind);
    let hx = |d: &[u64; 8]| hex::encode(usdmd_node::spend_frontier::digest_to_lane_bytes(d));
    let mut req = serde_json::json!({ "amount_commit_hex": hx(&ac), "limit_commit_hex": hx(&lc), "pair": o.pair });
    if let Some(t) = hint {
        req["tick"] = serde_json::Value::String(t.to_string());
    }
    let Ok(r) = post("/defi_fill", req, 30) else {
        usdmd_node::refusal_said::once(WAITS, "its node did not answer where its batch's leaf is (the fill query failed)");
        return None;
    };
    let (earn, dep) = (r["earn"].as_bool().unwrap_or(false), r["dep"].as_bool().unwrap_or(false));
    match (r["status"].as_str(), r["refund"].as_bool()) {
        (Some("OK"), Some(true)) => Some((None, false, false)),
        (Some("OK"), Some(false)) => Some((Some((r["tick"].as_i64()?, r["j_min"].as_u64()?, r["sells"].as_bool()?)), earn, dep)),
        _ => {
            usdmd_node::refusal_said::once(WAITS, "its batch closed but its node holds no leaf of it yet (the fill query answers NOT_YET)");
            None
        }
    }
}

/// ⭐ THE CLAIM of a known outcome: the claim relation's proof, the claim leaf's member leg at the node's newest root (NOT_YET
/// only until the leaf's record folds — one fold step — `Ok(None)`), the minted note sealed to this wallet under a reserved index: SAT for a buyer's fill or a seller's returned SAT, the coin for a seller's fill or a buyer's money back.
/// ⭐ A-F25 (2026-11-11): EPOCH ANCHOR ONLY. The node's `/defi_claim_member_leg` answers ONLY at an epoch anchor (~26 h kept).
/// `None` until the next anchor (≤ 10 min of chain time) holds the note. MEASURED: a ring-root leg (64 steps, ~13 min) aged
/// out while an order waited 25–40 min for its batch; the fold refused it on a peer. BORROWED: Zcash wallets' anchor depth.
/// ⭐ SLOT-LEG-WHY (lane eco, 2026-12-06; charter UX "failures speak plainly"): `Err` carries the node's own reason (its `why`, a
/// fixed sentence that names no note), so a waiting order says WHAT it waits on. MEASURED why: lap 7 founder-dark-mint (cov6) and
/// the 13:37 run both sat at "preparing" for 15+ min, the wallet logging only "the note's membership cannot be proved yet" 44
/// times while the node answered NOT_YET with a reason nobody could read.
fn defi_slot_leg(_agent: &ureq::Agent, cm: &[u8; 32], nf: Digest4, blind: Digest4) -> Result<(String, String), String> {
    match defi_slot_leg_ask(cm, nf, blind)? {
        SlotLeg::Bare => Ok((String::new(), String::new())),
        SlotLeg::Leg { carrier, tip, .. } => Ok((carrier, tip)),
        SlotLeg::NotYet(why) => Err(why),
    }
}

/// ⭐⭐ A-F240 — WHAT A DeFi SLOT (an order, a withdrawal, a claim) CARRIES AS ITS MEMBERSHIP, decided in ONE place for all three.
/// Under the constant chain a slot carries NO member leg: its absence wrapper (`canon_absence_hex`, sent with the slot) is its
/// membership, the DefiSlots door refuses a slot that carries a leg (chain_object.rs `Class::DefiSlots`: "one encoding") and the
/// custody lane's intake drops one (defi_lane.rs `slot_dead`), so the wallet asks the node for nothing (`Bare`). Before the switch,
/// the epoch-anchor leg as ever (A-F25). BORROWED: the cash-out claim's own rule (CASH-OUT-CANON, lib.rs, lane o1 2026-12-01).
/// MEASURED why (lap 7 5a founder-dark-mint on cov6, 2026-12-06; docs/DEFI-LEG-PATH-DEEP-AUDIT-20261206.md): the order asked
/// `/defi_claim_member_leg`, which under the switch can build no leg (the fold builds no member spine), so every DeFi order sat at
/// "preparing" for 15+ min (2,601 notes probed: "the path is incomplete") and no SAT buy through the pool has passed since the switch.
/// AI RESISTANT: (a) — the wrapper is judged by every node's canonical door; this chooses only what the wallet asks for.
enum SlotLeg {
    /// the slot carries no leg (the constant chain)
    Bare,
    /// the node's epoch-anchor leg, and the leaf commitment it binds (`None` when the node did not say)
    Leg { carrier: String, tip: String, leaf_commit: Option<String> },
    /// the node has no leg for the note yet, with its own reason
    NotYet(String),
}

fn defi_slot_leg_ask(cm: &[u8; 32], nf: Digest4, blind: Digest4) -> Result<SlotLeg, String> {
    if usdmd_node::canon_chain::canon_live() {
        return Ok(SlotLeg::Bare);
    }
    // ⭐ A-F25 (2026-11-11): EPOCH ANCHOR ONLY — the ring-root path (`membership_bind_for`) is removed. A DeFi
    // object's leg must survive until its batch settles (25–40 min at the real block rate); the ring (64 steps,
    // ~13 min) ages out and the fold refuses it on a peer. The node's `/defi_claim_member_leg` now answers ONLY
    // at an epoch anchor (kept ~26 h). NOT_YET until the next anchor holds the note (≤ 10 min).
    let leg = post(
        "/defi_claim_member_leg",
        serde_json::json!({
            "cm_hex": hex::encode(cm),
            "claim_nullifier": hex::encode(leaf4_to_bytes(nf)),
            "blind_hex": hex::encode(usdmd_node::spend_frontier::digest_to_lane_bytes(&blind)),
        }),
        60,
    )?;
    let field = |k: &str| leg[k].as_str().map(str::to_string);
    Ok(match (field("membership_carrier_hex"), field("membership_tip_hex")) {
        (Some(carrier), Some(tip)) => SlotLeg::Leg { carrier, tip, leaf_commit: field("leaf_commit_hex") },
        // DIGITAL-CASH-PRIVACY-REVIEWED: the node's reason is one of its fixed sentences (node.rs member_leg_at_epoch_anchor), no value
        _ => SlotLeg::NotYet(field("why").or_else(|| field("reason")).unwrap_or_else(|| "the node answered without a leg".into())),
    })
}

/// ⭐ EARN — the leaf an order's batch inserted for it, by its outcome and lanes: the prices, the lowest filling bucket and
/// the lanes (`defi_batch::settle_leaves`' own spelling: a refund leaf, an Earn leaf at the two withdrawal rates, or a trading
/// leaf at the tick).
fn leaf_terms(o: &DefiOrder, outcome: Option<(i64, u64, bool)>) -> (u128, u128, u64, u128, u128, ba::LeafExtra) {
    let x = ba::LeafExtra { earn: o.earn && outcome.is_some(), dep: o.dep && outcome.is_some() };
    match outcome {
        None => (1, 1, ba::ORDER_BUCKETS as u64, 0, 1, x),
        Some((t, _, _)) if x.earn => {
            let ((pn, pd), (sn, sd)) = db::earn_rates(t);
            (pn, pd, ba::ORDER_BUCKETS as u64, sn, sd, x)
        }
        Some((t, j, sells)) => {
            let (n1, d1) = usdmd_node::defi_clear::tick_ratio(t + 1);
            let (sn, sd) = db::sell_price(t, sells);
            (d1, n1, j, sn, sd, x)
        }
    }
}

fn claim_order(o: &DefiOrder, outcome: Option<(i64, u64, bool)>) -> Result<Option<(String, String, String)>, String> {
    claim_order_leg(o, outcome, 0)
}

/// One claim of an order: `leg` 0 for every order (a withdrawal's SAT and income), 1 for a withdrawal's coin. `Some((the claimed
/// note's commitment, the claim's bytes, the absence wrapper that rode with them))`: the last two are what a resend hands again.
fn claim_order_leg(o: &DefiOrder, outcome: Option<(i64, u64, bool)>, leg: u8) -> Result<Option<(String, String, String)>, String> {
    let (my_ek, loc_sk, out_sk, keys) = {
        let g = WALLET.lock().unwrap_or_else(|e| e.into_inner());
        let w = g.as_ref().ok_or_else(|| "no wallet open".to_string())?;
        (w.scan_ek.clone(), w.loc_sk, w.out_sk, w.note_keys())
    };
    let mut cw = claim_witness(o, outcome, leg, &out_sk)?;
    cw.out_blind = wr::fresh_lc_blind().ok_or("no entropy for the claim")?;
    cw.lc_blind = wr::fresh_lc_blind().ok_or("no entropy for the claim")?;
    // what the claim relation pays at this leaf, by its own native rule
    cw.out = cw.paid().ok_or("the fill does not fit")?;
    let out = cw.out;
    // ⭐ PERFECT-CHAIN B4: the epoch the claim states, read before it proves (it publishes the claim leaf's tag for it)
    let (leaf, nf_raw) = cw.spend_entry();
    cw.tag_epoch = object_spend_epoch(&[(nf_raw, leaf)], "claim")?;
    let (nf, lc, oc, pays_y) = cw.publics();
    claim_order_tail(o, cw, out, nf, lc, oc, pays_y, leaf, my_ek, loc_sk, out_sk, keys)
}

/// ⭐ ONE claim's witness, the one construction both the claim (`claim_order_leg`) and the carrier registration
/// (`claim_entry`) read, so the leaf the wallet registers is the leaf it claims. Its blinds are zero here; the claim draws
/// fresh ones (neither the leaf nor the claim nullifier reads them: `ClaimWitness::leaf`, `publics`).
fn claim_witness(o: &DefiOrder, outcome: Option<(i64, u64, bool)>, leg: u8, out_sk: &[u8; 32]) -> Result<ba::ClaimWitness, String> {
    let a_blind = amount_blind_for(out_sk, o.nonce);
    let (p_num, p_den, j_min, s_num, s_den, extra) = leaf_terms(o, outcome);
    let withdraw = o.kind == "withdraw";
    // ⭐ EARN STEP 3 — the order's two indices, as its limit commitment names them: a deposit's entry is its batch's opening
    // index; a withdrawal's entry is its position's, its "now" its batch's opening index; a trade's are zero
    let (entry, now) = match (o.kind.as_str(), &o.position) {
        ("deposit", _) => (o.index, 0),
        ("withdraw", Some(p)) => (position_witness(p).entry_index(), o.index),
        _ => (0, 0),
    };
    let mut cw = ba::ClaimWitness {
        cover: None,
        amount: o.amount,
        amount_blind: a_blind,
        bucket: o.bucket as u64,
        sell: o.sell && !withdraw,
        deposit: o.kind == "deposit",
        withdraw,
        leg,
        extra,
        entry,
        now,
        p_num,
        p_den,
        j_min,
        s_num,
        s_den,
        out: 0,
        out_blind: [0; 8],
        lc_blind: [0; 8],
        tag_epoch: 0,
    };
    Ok(cw)
}

/// ⭐⭐ A-F120 K1d — [`claim_entry`] with the claim's ENROLMENT OPENING (`ClaimWitness::enrol_opening`), so its keepers hold it until
/// it is spent (`canon_carrier::register_claim_owned`); `None` opening for a cover claim (value 0).
#[allow(clippy::type_complexity)]
fn claim_entry_opened(o: &DefiOrder, outcome: Option<(i64, u64, bool)>, leg: u8, out_sk: &[u8; 32]) -> Option<(Digest4, Digest4, Option<(u64, Digest4, u64, u64, u64, Digest4, u8)>)> {
    let cw = claim_witness(o, outcome, leg, out_sk).ok()?;
    // ⭐ B4: the carrier holds the claim by its PRIVATE nullifier (a record files only its tag)
    let (leaf, nf) = cw.spend_entry();
    Some((leaf, nf, cw.enrol_opening()))
}

/// ⭐ A-F114 — the blue score below which the wallet's absence carrier may absorb records while this wallet holds a DeFi
/// order whose batch has not settled (its claim leaf is not registered yet): the score the book stood at when it last showed
/// that batch still open, so the settlement record is above it. `u64::MAX` with no such order. Set by every pass of the
/// claim loop; read by the carrier follower (`ensure_canon_follower`).
pub(crate) static DEFI_FOLLOW_CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
/// Whether a claim pass has set [`DEFI_FOLLOW_CAP`] since this process started.
static DEFI_CAP_READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The follower's DeFi bound now: the last claim pass's cap; before any pass, `0` while this wallet holds an open order (a
/// settlement may have folded while it was away, and its leaf is registered only by that first pass), else no bound.
pub(crate) fn defi_follow_bound() -> u64 {
    use std::sync::atomic::Ordering::Relaxed;
    if !usdmd_node::canon_chain::canon_live() {
        return u64::MAX; // before the upgrade no wrapper is built from the carrier, so nothing waits on it
    }
    if DEFI_CAP_READY.load(Relaxed) {
        return DEFI_FOLLOW_CAP.load(Relaxed);
    }
    // ⛔⛔ EARN-POSITION-ENTRY: a held position is registered by that first pass too
    let Ok(f) = read_defi() else { return 0 };
    if f.orders.iter().any(|o| o.status == "open") || f.positions.iter().any(position_held) { 0 } else { u64::MAX }
}

#[allow(clippy::too_many_arguments)]
fn claim_order_tail(
    o: &DefiOrder,
    mut cw: ba::ClaimWitness,
    out: u64,
    nf: [u64; 8],
    lc: [u64; 8],
    oc: [u64; 8],
    pays_y: bool,
    leaf: [u64; 8],
    my_ek: Vec<u8>,
    loc_sk: [u8; 32],
    out_sk: [u8; 32],
    keys: pq::NoteKeys,
) -> Result<Option<(String, String, String)>, String> {
    // ⭐ A-F240: the claim's membership by the one rule every DeFi slot follows (`defi_slot_leg_ask`): bare under the constant chain
    let (mem, tip) = match defi_slot_leg_ask(&leaf4_to_bytes(leaf), nf, cw.lc_blind)? {
        SlotLeg::Bare => (String::new(), String::new()),
        SlotLeg::Leg { carrier, tip, leaf_commit } => {
            if leaf_commit.as_deref() != Some(hex::encode(leaf4_to_bytes(lc)).as_str()) {
                return Err("the claim leaf's member leg does not bind this claim".into());
            }
            (carrier, tip)
        }
        SlotLeg::NotYet(why) => {
            // DIGITAL-CASH-PRIVACY-REVIEWED: the node's fixed reason string, to this wallet's own log.
            eprintln!("[defi] a claim's member leg is not ready yet: {why}");
            return Ok(None);
        }
    };
    let claim_proof = usdmd_node::defi_custody::claim_proof(&cw).ok_or("the claim did not prove")?;
    let nf_bytes = leaf4_to_bytes(nf);
    let asset = if pays_y { db::pair_y_tag(o.pair) } else { usdmd_node::satoshi::asset_tag() };
    // ⭐⭐ A-F201 (lane o1, 2026-12-02): the claimed note's locator. A trade's or deposit's input is a NOTE this wallet held and the
    // order spent once, so while the slot is undecided the note goes at that input's prepare locator (leg 0) or its twin (leg 1),
    // which a seed-only restore probes (`object_self_locator`); decided, the next dense `chg` index as before. A withdrawal's input
    // is a position (a local record, never a scanned note), which no restore probe names: it keeps the dense index, and so waits for
    // a decided slot (a position this install opened while undecided; named in the A-F201 row).
    let order_input: Option<[u8; 32]> = (o.kind != "withdraw")
        .then(|| o.input_nf.as_deref().and_then(|h| hex::decode(h).ok()).and_then(|v| <[u8; 32]>::try_from(v).ok()))
        .flatten();
    let ((dom, j), reservation) = match order_input {
        Some(input) => object_self_locator(&input, cw.leg == 1, &nf_bytes)?,
        None => {
            let r = reserve_chg_indices(1, &[nf_bytes])?;
            let j = r.indices.first().copied().ok_or("no index reserved")?;
            ((chg_domain(), j), r)
        }
    };
    // ⭐⭐ NW1-KIND-c: a claim paying the pair's coin lays the coin's ORDER LEAF (the node's one rule, `claim_mint_kind`)
    let kind = db::claim_mint_kind(pays_y);
    let (note, opening) = pq::seal_self_note_with_record_kind(&my_ek, &keys.spk, out, asset, kind, &out_sk, &nf_bytes, &dom, j).ok_or("could not seal the claimed note")?;
    let (mint, cm, dc) = wr::prove_asset_mint_validity_committed_bytes(out, asset, kind, &opening, &cw.out_blind).ok_or("the claimed note's mint did not prove")?;
    if dc != oc || note[..32] != leaf4_to_bytes(cm)[..] {
        return Err("refusing: the minted note is not the claim's".into());
    }
    let recs = self_note_clue_records_at(&loc_sk, &[leaf4_to_bytes(cm)], &[Some((dom, j))]);
    let owner_clue = recs.get(34..).filter(|c| !c.is_empty()).map(<[u8]>::to_vec).ok_or("the claimed note's clue could not be derived")?;
    let claim = db::DefiClaimTx {
        pair: o.pair,
        nullifier: nf,
        leaf_commit: lc,
        out_commit: oc,
        pays_y,
        claim_proof,
        member_carrier: hex::decode(&mem).map_err(|e| format!("member leg hex: {e}"))?,
        member_tuple: hex::decode(&tip).map_err(|e| format!("member tip hex: {e}"))?,
        mint_carrier: mint,
        note: note.to_vec(),
        owner_clue,
        tag_epoch: cw.tag_epoch,
    };
    if let Some(why) = claim.self_valid() {
        return Err(format!("refusing: the claim does not verify ({why})"));
    }
    let bytes = hex::encode(claim.encode().ok_or("the claim did not encode")?);
    // ⭐ A-F114 (audit D1): the claim leaf's absence wrapper rides the call (relayed to custody)
    let (_, nf_raw) = cw.spend_entry();
    let canon_absence_hex = object_canon_hex(&[(nf_raw, leaf, cw.lc_blind)], "claim", cw.tag_epoch)?;
    let r = post("/submit_defi_claim", serde_json::json!({ "object_hex": bytes.clone(), "canon_absence_hex": canon_absence_hex }), 30)?;
    if r["verdict"].as_str() != Some("HANDED_TO_CUSTODY") {
        return Err(format!("the node refused the claim: {}", r["reason"].as_str().unwrap_or("no reason named")));
    }
    reservation.commit(nf_bytes);
    Ok(Some((hex::encode(&claim.note[..32]), bytes, canon_absence_hex)))
}

/// ⭐ §18.14 ONE RUNG OF A SELL'S PAYOUT: the committed burn of `rung` atoms from the smallest coin note that covers it, naming `to` under its ticket, sealed to the key custody already holds (§18.14), change back to this wallet.
/// `Ok(Some(nullifier))` the node holds the burn; `Ok(None)` not yet (no spendable note, or its member leg or the key is not ready). Nothing moves until the burn folds.
#[allow(clippy::type_complexity)]
fn burn_coin_rung(pair: u8, to: &str, rung: u64, pay_after: u64) -> Result<Option<(String, Option<(String, String, String)>, u64)>, String> {
    // CHAIN-OBJECT: the `Class::PegOut` object this builds and posts to the node's pool. The coin note is spent when a block
    // carries that object and every node applies it at the fold; this wallet only builds it and records what the node said.
    // ⭐ A-F201 (lane o1, 2026-12-02): a rung goes out whatever the device slot's state. Its coin note is chosen by the one spendable
    // rule (never the self-claim's input), and its change takes its locator from the one slot door a send takes (`slot_send_locators`:
    // decided, the next dense `chg` index; undecided, the burned note's input-owned prepare locator, which a seed-only restore probes).
    // Before, it returned "not yet" until the slot decided (up to a day after a restore, CLAIM-APART).
    let tag = db::pair_y_tag(pair);
    let (my_ek, loc_sk, keys) = {
        let g = WALLET.lock().unwrap_or_else(|e| e.into_inner());
        let w = g.as_ref().ok_or_else(|| "no wallet open".to_string())?;
        (w.scan_ek.clone(), w.loc_sk, w.note_keys())
    };
    // ⭐⭐ NW1-KIND-d: the coin's ORDER LEAF first — the smallest that covers the rung; the burn's hidden bit opens it and keeps its
    // change a leaf — else a plain coin note minted before NW1-KIND, burned as before (pillar 5)
    let leaf_in = open_key_id().and_then(|kid| {
        let held = PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
        crate::order_leaves::select_of(&crate::order_leaves::spendable(&kid, &held), tag, rung)
    });
    let note = if let Some(l) = &leaf_in {
        Some((l.amount, l.seed))
    } else {
        let held = PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let s = SCAN.lock().unwrap_or_else(|e| e.into_inner());
        s.as_ref().and_then(|st| {
            st.owned
                .iter()
                .filter(|n| n.asset == tag && n.amount >= rung && spendable_now(&st.spent, &st.pending_change, &held, n.amount, n.seed, &n.nf))
                .min_by_key(|n| n.amount)
                .map(|n| (n.amount, n.seed))
        })
    };
    let Some((value_in, in_seed)) = note else { return Ok(None) };
    let in_owner = keys.owner(in_seed);
    let nullifier = match &leaf_in {
        Some(l) => l.nf,
        None => pq_spend::note_nullifier_asset(value_in, &in_owner, tag),
    };
    // ⭐ PERFECT-CHAIN B4: the epoch the burn states, read before it proves; it publishes the coin note's TAG for it (what the
    // ticket binds, the chain files and every node ask names)
    let in_leaf = if leaf_in.is_some() { wr::order_leaf_cm(value_in, tag, in_owner.opening()) } else { wr::asset_note_cm(value_in, tag, in_owner.opening()) };
    let nf_in = crate::pq_spend::cm_bytes_to_leaf(&nullifier);
    let tag_epoch = object_spend_epoch(&[(nf_in, in_leaf)], "payout burn")?;
    let tag_b = leaf4_to_bytes(wr::epoch_tag_keyed(&nf_in, tag_epoch, &in_owner.seed)); // ⭐ U1g'
    let change = value_in - rung;
    // ⭐⭐ NW1-KIND-d: a leaf's change is a leaf (the burn row welds output 1 to the input's kind); a plain note's change is plain
    let change_kind = if leaf_in.is_some() { wr::ORDER_KIND } else { 0 };
    let (change_note, change_opening) =
        pq::seal_note_full_asset_kind(&my_ek, &keys.spk, change, tag, change_kind).ok_or("the burn's change could not be sealed — nothing was built")?;
    let change_cm: [u8; 32] = change_note.get(..32).and_then(|c| <[u8; 32]>::try_from(c).ok()).ok_or("the change note has no commitment")?;
    let (dom, j, _no_self, reservation) = slot_send_locators(SlotSend::None, false, &[nullifier])?;
    let recs = self_note_clue_records_at(&loc_sk, &[change_cm], &[Some((dom, j))]);
    let clue = recs.get(34..).filter(|c| !c.is_empty()).map(<[u8]>::to_vec).ok_or("the change clue could not be derived")?;
    let (ticketed, parts_hex, leg_blind) = match ticket_for(&tag_b, to, pay_after, rung, &clue, true) {
        Ok(t) => t,
        Err(why) if why.contains("custody key") => return Ok(None),
        Err(why) => return Err(why),
    };
    let lc_blind = wr::fresh_lc_blind().ok_or("no entropy for the cross-bind blind — nothing was built")?;
    let w = wr::AssetSpendValidityWitness {
        value_in,
        owner: in_owner,
        value_out: value_in,
        fee: 0,
        lc_blind,
        out0_value: rung,
        out0_opening: usdmd_node::cashout_ticket::burn_out_opening(&ticketed, &leg_blind),
        out1_value: change,
        out1_opening: change_opening,
        asset: tag,
        epoch: tag_epoch,
    };
    let (carrier, cms, nf, leaf_commit, burn_commit) =
        wr::prove_asset_burn_committed_bytes(&w, &usdmd_node::peg::peg_out_burn_blind(&leg_blind), leaf_in.is_some()).ok_or("the burn did not prove — nothing was built")?;
    if burn_commit != usdmd_node::peg::peg_out_burn_commit(u128::from(rung), &leg_blind)
        || !wr::verify_asset_burn_committed_bytes(&carrier, cms[0], cms[1], nf, leaf_commit, burn_commit, tag, tag_epoch)
        || leaf4_to_bytes(nf) != tag_b
        || leaf4_to_bytes(cms[1]) != change_cm
        || cms[0] != usdmd_node::cashout_ticket::burn_out_cm_of(coin_ledger(pair), rung, &ticketed, &leg_blind)
    {
        return Err("the burn did not verify against its own binding — nothing was relayed".into());
    }
    let cm_in = leaf4_to_bytes(in_leaf);
    // A-F114: the burned note's absence wrapper (empty before the upgrade); every later poll refreshes it (`burn_leg_canon_hex`)
    let canon_absence_hex = object_canon_hex(&[(nf_in, in_leaf, lc_blind)], "payout burn", tag_epoch)?;
    let lanes = |d: &Digest4| hex::encode(usdmd_node::spend_frontier::digest_to_lane_bytes(d));
    let leg = usdmd_node::canon_chain::canon_live().then(|| (lanes(&nf_in), lanes(&in_leaf), lanes(&lc_blind)));
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
    let Some((mem, tip)) = membership_bind_for(&agent, &cm_in, nf_in, lc_blind) else { return Ok(None) };
    let r = post(
        "/peg_out_execute",
        serde_json::json!({
            "canon_absence_hex": canon_absence_hex,
            "coin": 1,
            // ⭐ B4: the published tag and the epoch it is for
            "usdm_nullifier": hex::encode(tag_b),
            "tag_epoch": tag_epoch,
            "out0_cm": hex::encode(leaf4_to_bytes(cms[0])),
            "out1_cm": hex::encode(change_cm),
            "burn_carrier_hex": hex::encode(&carrier),
            "burn_amount": rung,
            "change_note_payload": hex::encode(change_note),
            "redeem_to": to,
            "pay_after": pay_after,
            "membership_carrier_hex": mem,
            "membership_tip_hex": tip,
            "membership_leaf_commit": hex::encode(leaf4_to_bytes(leaf_commit)),
            "note_clue_hex": hex::encode(&clue),
            "ticketed_commit": hex::encode(ticketed),
            "ticket_parts_hex": parts_hex,
            "leg_blind_hex": hex::encode(usdmd_node::spend_frontier::digest_to_lane_bytes(&leg_blind)),
        }),
        60,
    )?;
    let held = ["redeemed", "published", "gathering"].iter().any(|k| r[*k].as_bool() == Some(true));
    if !held {
        return Err(format!("the node refused the burn: {}", r["outcome"].as_str().unwrap_or("no reason named")));
    }
    reservation.commit(nullifier);
    // ⭐⭐ NW1-KIND-d: the leaf this held burn spends is selectable by no other object (its change comes back as a fresh leaf)
    if let (Some(l), Some(kid)) = (&leaf_in, open_key_id()) {
        crate::order_leaves::mark_spending(&kid, l.nf);
    }
    Ok(Some((hex::encode(tag_b), leg, tag_epoch)))
}

/// ⭐ A-F114 — a burn in flight's FRESH absence wrapper from its kept leg (empty before the upgrade or with no leg kept).
fn burn_leg_canon_hex(leg: Option<&(String, String, String)>, epoch: u64) -> String {
    let Some((nf, leaf, blind)) = leg else { return String::new() };
    let d = |h: &str| hex::decode(h).ok().and_then(|b| usdmd_node::spend_frontier::digest_from_lane_bytes(&b));
    match (d(nf), d(leaf), d(blind)) {
        (Some(nf), Some(leaf), Some(blind)) => object_canon_hex(&[(nf, leaf, blind)], "payout burn", epoch).unwrap_or_default(),
        _ => String::new(),
    }
}

/// ⭐ §18.14 — each sell's payout, one rung per note at a time: a burn in flight ends when its note is spent on the chain (the next rung takes its change), or is built again if this wallet's node forgot it. What is below the coin's smallest rung stays a coin note here.
fn advance_payouts(f: &mut DefiFile) {
    let chain_now = crate::node_chain_time_ms();
    // the vault's one index line, counted through this pass (two payouts in one pass never draw one index)
    let mut next_vault = crate::vault_next_index(&crate::read_cashouts())
        .max(f.vault_rungs.iter().map(|v| v.index + 1).max().unwrap_or(0))
        .max(f.payouts.iter().filter_map(|p| p.next_vault).map(|i| i + 1).max().unwrap_or(0));
    // every later moment a piece of this wallet already waits for, as offsets after now: its cash-out pieces and its sells' rungs
    let mut taken: Vec<u64> = crate::read_cashouts()
        .iter()
        .flat_map(|p| p.pieces.iter())
        .filter(|c| c.status == "pending" && c.pay_after > chain_now)
        .map(|c| c.pay_after - chain_now)
        .chain(f.payouts.iter().flat_map(|p| p.handed_after.iter().copied().chain(std::iter::once(p.next_pay_after))).filter(|t| *t > chain_now).map(|t| t - chain_now))
        .collect();
    let mut paid_to_vault: Vec<VaultRung> = Vec::new();
    for p in &mut f.payouts {
        p.handed_after.retain(|t| *t > chain_now);
        if let Some((nf_hex, rung)) = p.burning.clone() {
            if piece_burned(&nf_hex) == Some(true) {
                p.left = p.left.saturating_sub(rung);
                p.sent = p.sent.saturating_add(rung);
                p.burning = None;
                p.burning_leg = None; // A-F114: the burn folded; its blind is no longer needed
                // that rung is custody's to pay now: its address is this wallet's coin for good, its slot stays taken
                if let (Some(index), Some(address)) = (p.next_vault, p.next_to.clone()) {
                    paid_to_vault.push(VaultRung { purchase: p.purchase.clone(), index, address, amount: rung, pay_after: p.next_pay_after, created_ms: now_ms() });
                }
                if p.next_pay_after > chain_now {
                    p.handed_after.push(p.next_pay_after);
                }
                (p.next_to, p.next_pay_after, p.next_vault) = (None, 0, None);
            // A-F114: every poll hands the node a fresh wrapper for the burn it holds (`burn_leg_canon_hex`)
            } else if claim_held(&nf_hex, &burn_leg_canon_hex(p.burning_leg.as_ref(), p.burning_epoch)) == Some(false) {
                p.burning = None; // built again below, to the SAME address and delay
                p.burning_leg = None;
            } else {
                continue;
            }
        }
        let ledger = coin_ledger(p.pair);
        let Some(rung) = usdmd_node::peg_pool::coin_payout_summary(ledger, p.left).0 else { continue };
        // where this rung pays and when, drawn once
        if p.next_to.is_none() {
            match rung_route(p.pair, &p.to, p.opsec, chain_now, &taken, next_vault) {
                Ok(Some((to, pay_after, vault))) => {
                    if vault.is_some() {
                        next_vault += 1;
                    }
                    if pay_after > chain_now {
                        taken.push(pay_after - chain_now);
                    }
                    (p.next_to, p.next_pay_after, p.next_vault) = (Some(to), pay_after, vault);
                }
                Ok(None) => continue, // the chain's clock is not known yet: a paced rung is never sent without its delay
                Err(why) => {
                    eprintln!("[defi] a payout rung has no destination yet: {why}");
                    continue;
                }
            }
        }
        let Some(to) = p.next_to.clone() else { continue };
        // CHAIN-OBJECT: the rung leaves as a `Class::PegOut` object a block carries (`burn_coin_rung`); `p.burning` below is
        // CACHE-ONLY, this wallet's note of what it posted, cleared when the chain shows the object folded.
        match burn_coin_rung(p.pair, &to, rung, p.next_pay_after) {
            Ok(Some((nf, leg, e))) => {
                p.burning = Some((nf, rung));
                p.burning_leg = leg;
                p.burning_epoch = e;
            }
            Ok(None) => {}
            Err(why) => eprintln!("[defi] a payout rung was not taken yet: {why}"),
        }
    }
    f.vault_rungs.extend(paid_to_vault);
    let smallest = |pair: u8| usdmd_node::peg_pool::coin_denoms(coin_ledger(pair)).first().copied().unwrap_or(u64::MAX);
    f.payouts.retain(|p| p.burning.is_some() || p.left >= smallest(p.pair));
}

/// ⭐ WHERE ONE RUNG OF A SELL PAYS, AND WHEN (Auto-OPSEC, user 2026-11-10). `to` empty = this wallet's own Bitcoin vault: a
/// fresh address at `next_vault` for this rung alone. With Auto-OPSEC on, the rung's pay-after is its own later payout
/// slot, drawn the way a cash-out piece's is (`distinct_pay_after_slots`: uniform inside the lane's window, never a slot
/// another piece of this wallet waits in); `Ok(None)` while the chain's clock is unknown (a paced rung is never sent
/// without its delay). With it off: at once. Returns `(address, pay-after in chain ms, vault index)`.
fn rung_route(pair: u8, to: &str, opsec: bool, chain_now: u64, taken: &[u64], next_vault: u32) -> Result<Option<(String, u64, Option<u32>)>, String> {
    let own_btc_vault = pool_coin(pair).is_some_and(|c| c.address_kind == usdmd_node::bridge_assets::AddressKind::NativeRest);
    let (address, vault) = if own_btc_vault && to.is_empty() { (crate::vault_address_at(next_vault)?, Some(next_vault)) } else { (to.to_string(), None) };
    if !opsec {
        return Ok(Some((address, 0, vault)));
    }
    if chain_now == 0 {
        return Ok(None);
    }
    let delay = crate::distinct_pay_after_slots(1, taken, false, &mut rand::rngs::OsRng)
        .pop()
        .unwrap_or(usdmd_node::btc_payout::PROPOSER_SLOT_MS);
    Ok(Some((address, chain_now + delay, vault)))
}

/// ⭐ PROGRESS: place the orders whose deposits minted, learn each open order's outcome, claim each known one, start each sell's payout (a claimed order's row leaves the list: its note is now owned).
/// Returns the orders in flight, the claims made now, the deposits still waiting and the payouts on their way.
/// ⛔ A-F306 ONE WRITER: a pass holds the order file's lock for its whole run; while another holder has it, the screen gets the
/// file as it stands ([`progress_view`]) and nothing moves twice.
pub(crate) fn defi_progress_blocking() -> Result<serde_json::Value, String> {
    match defi_try_lock() {
        Some(_one_writer) => defi_progress_pass(),
        None => Ok(progress_view(&read_defi()?, Vec::new())),
    }
}

/// The pass itself, run only under the order file's lock ([`defi_progress_blocking`]).
fn defi_progress_pass() -> Result<serde_json::Value, String> {
    sat_buy_mix_tick();
    let mut f = read_defi()?;
    let initial_intents = f.intents.len();
    // the deposits that minted: their notes are exactly their amounts, so their orders are placed from here
    let mut i = 0;
    while i < f.intents.len() {
        if f.intents[i].status != "waiting" {
            i += 1;
            continue;
        }
        // the honest auto-mint runs here too, so a buy finishes on its own whatever screen is open
        let _ = wallet_try_mint_blocking(f.intents[i].swap_id.clone());
        let minted = wallet_swap_status_blocking(f.intents[i].swap_id.clone()).ok().and_then(|r| r["status"].as_str().map(|s| s == "minted")) == Some(true);
        if !minted {
            i += 1;
            continue;
        }
        let it = f.intents.remove(i);
        f.exact.push(ExactOrder { deposit_id: Some(it.swap_id), then_sell: it.then_sell.clone(), pair: it.pair, sell: false, payout: None, amount: it.amount, bucket: it.bucket, created_ms: it.created_ms, prepared: true, deposit: it.earn, home: true });
    }
    if f.intents.len() != initial_intents {
        write_defi(&f)?;
    }
    // ⭐ EARN — the positions waiting to be withdrawn: each placed the moment its pair's Earn batch takes orders
    let waiting_w: Vec<PositionRec> = f.positions.iter().filter(|p| p.status == "withdrawing").cloned().collect();
    for rec in waiting_w {
        match place_withdrawal(&rec) {
            Ok(_) => {
                // The placement already saved the position and order together.
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; no units, position or key.
                eprintln!("[earn] a withdrawal was handed to custody for the Earn batch");
            }
            Err(why) if why.contains("waits for the pool's Earn batch") => {}
            Err(why) => eprintln!("[earn] a withdrawal was not placed yet: {why}"),
        }
    }
    // the orders waiting for their exact-amount note: placed the moment it is owned; nothing here ever fails for good, the note stays this wallet's
    // Work from a snapshot, leaving every unplaced request on disk. Never
    // overwrite the order file with the version from before a withdrawal.
    let waiting = read_defi()?.exact;
    for e in waiting {
        match deal_order(e.pair, e.sell, e.payout.clone(), e.amount, e.bucket, Placement::Prepared(&e), e.deposit) {
            Ok(_) => {}
            Err(why) => {
                if why != NEED_EXACT {
                    eprintln!("[defi] a prepared order was not taken yet: {why}");
                } else if e.prepared {
                    // A prepared order whose exact note is still not usable waited here with no line for a whole run (MEASURED
                    // 2026-11-08, launch_trade.py: "preparing" for 30 minutes after its self-payment was published). Say which half
                    // is missing: the note, or its spendability. DIGITAL-CASH-PRIVACY-REVIEWED: counts of this wallet's own notes to
                    // its own log; no amount, commitment or key.
                    let tag = spend_tag(e.pair, e.sell);
                    let held = PROVEN_SPENT.lock().unwrap_or_else(|p| p.into_inner()).clone();
                    let (of_asset, exact, usable) = SCAN
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_ref()
                        .map(|st| {
                            let of: Vec<&OwnedNote> = st.owned.iter().filter(|n| n.asset == tag).collect();
                            let ex: Vec<&&OwnedNote> = of.iter().filter(|n| n.amount == e.amount).collect();
                            let us = ex.iter().filter(|n| spendable_now(&st.spent, &st.pending_change, &held, n.amount, n.seed, &n.nf)).count();
                            (of.len(), ex.len(), us)
                        })
                        .unwrap_or((0, 0, 0));
                    eprintln!("[defi] a prepared order waits for its exact note: {of_asset} note(s) of its asset, {exact} of its exact amount, {usable} spendable now");
                } else if !e.prepared {
                    let made = wallet_address().ok().and_then(|a| a["address"].as_str().map(str::to_string)).map(|me| wallet_send_asset_atomic_blocking(&me, spend_tag(e.pair, e.sell), e.amount, if e.sell { "SAT" } else { coin_name(e.pair) }));
                    if matches!(made, Some(Ok(_))) {
                        let mut saved = read_defi()?;
                        let item = saved.exact.iter_mut().find(|q| **q == e).ok_or("Prepared request changed.")?;
                        item.prepared = true;
                        write_defi(&saved)?;
                    }
                }
            }
        }
    }
    f = read_defi()?;
    let mut books = Vec::new();
    for pair in 0..db::PAIRS {
        books.push(post("/defi_book", serde_json::json!({ "pair": pair }), 10)?);
    }
    let out_sk = {
        let g = WALLET.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().ok_or_else(|| "no wallet open".to_string())?.out_sk
    };
    // ⛔⛔ EARN-POSITION-ENTRY: every position this wallet still holds is in its carrier (a new process holds none)
    for p in f.positions.iter().filter(|p| position_held(p)) {
        register_position(p);
    }
    let mut claimed = Vec::new();
    let mut in_flight = Vec::with_capacity(f.orders.len());
    // A-F114: the follower's bound this pass (`DEFI_FOLLOW_CAP`): lowered by every order whose batch the book still shows open
    let mut follow_cap = u64::MAX;
    let inputs_before: Vec<[u8; 32]> = f.orders.iter().filter_map(order_input_nf).collect();
    for mut o in std::mem::take(&mut f.orders) {
        let book = &books[usize::from(o.pair)];
        if o.batch == u64::MAX {
            // an order learns its batch when the book's slots carry its amount commitment
            let ac = hex::encode(usdmd_node::spend_frontier::digest_to_lane_bytes(&ba::amount_commit(o.amount, &amount_blind_for(&out_sk, o.nonce))));
            if book["order_commits_hex"].as_array().is_some_and(|a| a.iter().any(|v| v.as_str() == Some(ac.as_str()))) {
                o.batch = book["batch"].as_u64().unwrap_or(0);
            } else if o.status == "open" && book["batch"].as_u64().is_some_and(|b| batch_passed_by(b, o.sent_batch)) {
                // ⭐ A BATCH PASSED THIS ORDER BY. Custody may have lost it, or its member leg aged out; either way nothing here tells this wallet, so it never waits on silence. If the order landed and this wallet missed its window, its leaf says so; otherwise it goes again.
                let ba_blind = amount_blind_for(&out_sk, o.nonce);
                let hx = |d: &[u64; 8]| hex::encode(usdmd_node::spend_frontier::digest_to_lane_bytes(d));
                let req = serde_json::json!({
                    "amount_commit_hex": hx(&ba::amount_commit(o.amount, &ba_blind)),
                    "limit_commit_hex": hx(&order_limit_commit(&o, &ba_blind)),
                });
                if post("/defi_fill", req, 30).ok().and_then(|r| r["status"].as_str().map(|s| s == "OK")) == Some(true) {
                    o.batch = book["batch"].as_u64().unwrap_or(1).saturating_sub(1);
                } else if let (true, Some(p)) = (o.kind == "withdraw", o.position.clone()) {
                    // ⭐ EARN — a withdrawal a batch passed by goes again under its own nonce (the same position nullifier: only
                    // one copy spends the position), at the next Earn batch's opening index
                    match place_withdrawal_at(&p, Some(o.nonce)) {
                        Ok(sent) => {
                            o.sent_batch = sent.sent_batch;
                            o.index = sent.index;
                            // ⭐ ORDER-RESEND: the resend carries the copy now in custody, never the one this replaced
                            (o.order_hex, o.order_canon_hex, o.order_sent_ms) = (sent.order_hex, sent.order_canon_hex, sent.order_sent_ms);
                            eprintln!("[earn] a batch passed a withdrawal by: it was sent again");
                        }
                        Err(why) => eprintln!("[earn] a withdrawal a batch passed by was not sent again yet: {why}"),
                    }
                } else if let Some(nf) = o.input_nf.as_deref().and_then(|h| hex::decode(h).ok()).and_then(|v| <[u8; 32]>::try_from(v).ok()) {
                    match deal_order(o.pair, o.sell, o.payout.clone(), o.amount, o.bucket, Placement::Again(o.nonce, nf), o.kind == "deposit") {
                        Ok(sent) => {
                            o.sent_batch = sent.sent_batch;
                            // the copy carries the open batch's index (its limit commitment names it: a deposit's entry)
                            o.index = sent.index;
                            // ⭐ ORDER-RESEND: the resend carries the copy now in custody, never the one this replaced
                            (o.order_hex, o.order_canon_hex, o.order_sent_ms) = (sent.order_hex, sent.order_canon_hex, sent.order_sent_ms);
                            eprintln!("[defi] a batch passed an order by: it was sent again");
                        }
                        Err(why) => eprintln!("[defi] an order a batch passed by was not sent again yet: {why}"),
                    }
                }
            } else {
                // ⭐ ORDER-RESEND (A-F275): no batch has carried it and none has passed it by: the same copy goes again
                resend_order_if_due(&mut o, now_ms(), |body| post("/submit_defi_order", body, 30));
            }
        }
        // a claim handed to custody: done once its note is owned, resent if a batch's slots passed it by
        if let (Some(cm), Some(bytes)) = (o.claim_cm.clone(), o.claim_hex.clone()) {
            let mine: Vec<&str> = std::iter::once(cm.as_str()).chain(o.claim_prev.iter().map(String::as_str)).collect();
            let owned_cm = SCAN.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|st|
                st.owned.iter().filter_map(|n| <[u8; 32]>::try_from(n.note.get(..32)?).ok())
                    .find(|cm| mine.contains(&hex::encode(cm).as_str())));
            let owned = owned_cm.is_some();
            // ⭐ EARN — a withdrawal is done once BOTH its claims' notes are owned; its coin claim is built (or resent) here
            if owned && o.kind == "withdraw" {
                let leg1_owned = o.claim2_cm.as_deref().is_some_and(|c2| {
                    SCAN.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|st| st.owned.iter().any(|n| n.note.get(..32).map(hex::encode).as_deref() == Some(c2)))
                });
                if !leg1_owned {
                    match (o.claim2_hex.clone(), o.tick.map(|tk| (tk, o.j_min, o.sells))) {
                        (Some(b2), _) if now_ms().saturating_sub(o.claim_sent_ms) > 30_000 => {
                            let _ = post("/submit_defi_claim", serde_json::json!({ "object_hex": b2, "canon_absence_hex": o.claim2_canon_hex }), 30);
                            o.claim_sent_ms = now_ms();
                        }
                        (None, outcome2) => {
                            if let Ok(Some((cm2, b2, w2))) = claim_order_leg(&o, outcome2, 1) {
                                o.claim2_cm = Some(cm2);
                                o.claim2_hex = Some(b2);
                                o.claim2_canon_hex = w2;
                            }
                        }
                        _ => {}
                    }
                    in_flight.push(o);
                    continue;
                }
            }
            if owned {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line and the public batch number; no note, amount or key.
                eprintln!("[defi] a claim landed: its note is this wallet's (built at batch {})", o.claim_batch);
                claimed.push(serde_json::json!({ "sale_id": sale_reference(o.deposit_id.as_deref()), "coin": coin_name(o.pair), "sell": o.sell, "status": o.status, "paid": o.amount, "got": o.out, "got_coin": o.out as f64 / if pays_coin(&o) { coin_unit(o.pair) } else { SAT_UNIT }, "pays_coin": pays_coin(&o), "kind": if o.kind.is_empty() { "trade" } else { o.kind.as_str() } }));
                // ⭐⭐ S1d — a coin-to-coin swap's second leg: this buy's SAT, claimed as one note of exactly `o.out`, is sold in the
                // target pair with the payout to the person's own address there (the SAT/XMR batch pays Monero to their holding)
                // ⭐⭐ SF1 — a held coin's swap owes the wallet's swap fee in the SAT its first leg bought (AGENTS.md §2 SELF-FUNDING;
                // lib.rs `owe_swap_fee_sat`): a coin-to-coin swap sells that SAT less the fee (its exact note cut by a payment to
                // itself, inside the wait for the target batch), and the fee joins the weekly SAT lump; a swap to SAT keeps its SAT and
                // owes the fee the same way. A Earn deposit (`kind` "deposit") owes nothing: liquidity is never charged.
                let swap_fee = if o.home && !o.sell && o.kind.is_empty() && o.status == "filled" { crate::swap_fee_sat(o.out) } else { 0 };
                if let Some(receipt) = owned_cm.and_then(|cm| sat_purchase(&o, cm, swap_fee)) {
                    f.sat_purchases.push(receipt);
                }
                if let Some(receipt) = owned_cm.and_then(|cm| completed_earn_exit(&o, cm)) {
                    f.earn_exits.push(receipt);
                }
                if swap_fee > 0 {
                    crate::owe_swap_fee_sat(o.out);
                }
                if let (false, "filled", Some((pair2, to2))) = (o.sell, o.status.as_str(), o.then_sell.clone()) {
                    if o.out > swap_fee {
                        f.exact.push(ExactOrder { deposit_id: o.deposit_id.clone(), then_sell: None, pair: pair2, sell: true, payout: Some(to2), amount: o.out - swap_fee, bucket: default_bucket(), created_ms: now_ms(), prepared: swap_fee == 0, deposit: false, home: false });
                        // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; no amount, address or key.
                        eprintln!("[defi] a swap's second leg is queued: its SAT is sold in the target pair, paid to the person's own address");
                    }
                }
                if let (true, "filled", Some(to)) = (o.sell, o.status.as_str(), o.payout.clone()) {
                    f.payouts.push(CoinPayout {
                        purchase: o.deposit_id.as_ref().map(|id| PoolPurchase { id: id.clone(), pair: o.pair, gross: o.out }),
                        pair: o.pair,
                        to,
                        left: o.out,
                        sent: 0,
                        burning: None,
                        burning_leg: None,
                        burning_epoch: 0,
                        created_ms: now_ms(),
                        opsec: crate::auto_opsec_on(),
                        next_to: None,
                        next_pay_after: 0,
                        next_vault: None,
                        handed_after: Vec::new(),
                    });
                }
                send_refund_home(&mut f, &o);
                continue;
            }
            // ⭐ TWO BATCHES PASSED THIS CLAIM BY: its member leg is anchored to the ring root of when it was built, and a claim
            // waits in custody for a batch's slots, so a leg older than the ring is a slot custody drops as dead ("can never
            // be carried") — and re-sending the same bytes could never land. MEASURED 2026-11-09 (launch_trade.py, real nodes):
            // the launch account's returned sell waited over an hour for its refund while batches ran 15–25 min apart. Built
            // again with a fresh leg, as an order a batch passed by goes again; the old copy stays counted if it lands.
            if book["batch"].as_u64().is_some_and(|b| b >= o.claim_batch.saturating_add(2)) {
                eprintln!("[defi] a claim two batches passed by is built again with a fresh member leg");
                o.claim_prev.push(cm);
                o.claim_cm = None;
                o.claim_hex = None;
            } else {
                if now_ms().saturating_sub(o.claim_sent_ms) > 30_000 {
                    // ⭐ ORDER-RESEND (A-F275): with the wrapper that rode the first send, so a dropped wrapper is replaced too
                    let _ = post("/submit_defi_claim", serde_json::json!({ "object_hex": bytes, "canon_absence_hex": o.claim_canon_hex }), 30);
                    o.claim_sent_ms = now_ms();
                }
                in_flight.push(o);
                continue;
            }
        }
        let outcome = if o.status == "open" {
            match outcome_x_of(&o, book, &out_sk) {
                Some((t, earn, dep)) => {
                    o.tick = t.map(|(tk, _, _)| tk);
                    o.j_min = t.map_or(ba::ORDER_BUCKETS as u64, |(_, j, _)| j);
                    o.sells = t.is_some_and(|(_, _, s)| s);
                    o.earn = earn;
                    o.dep = dep;
                    // ⭐ EARN — a deposit that COUNTED is a position (its claim would mint 0: nothing to claim): its leaf's
                    // deposit lane is set (a deposit batch whose sells cleared). One that did not (an expired batch, the sells
                    // off, a batch that was no deposit batch) is refunded whole by its claim
                    if o.kind == "deposit" {
                        if let (Some((tk, j, true)), false, true) = (t, earn, dep) {
                            f.positions.push(PositionRec {
                                exit_ref: None,
                                deposit_id: o.deposit_id.clone(),
                                pair: o.pair,
                                x: o.amount,
                                nonce: o.nonce,
                                bucket: o.bucket as u64,
                                from_withdrawal: false,
                                entry: o.index,
                                tick: tk,
                                j_min: j,
                                sells: true,
                                now: 0,
                                dep: true,
                                coin: !o.sell,
                                status: "open".into(),
                                created_ms: now_ms(),
                            });
                            // ⛔⛔ EARN-POSITION-ENTRY: in the carrier this pass, as a claim leaf would be (A-F114)
                            if let Some(p) = f.positions.last() {
                                register_position(p);
                            }
                            // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line; no amount, position or key.
                            eprintln!("[earn] a deposit counted: it is a position of this wallet's");
                            continue;
                        }
                        o.status = "returned".into();
                        o.out = o.amount;
                    }
                    // ⭐ EARN — a withdrawal at an Earn leaf is paid (two claims); anywhere else its units ROLL into a position
                    // of its own leaf, withdrawn again at the next Earn batch
                    if o.kind == "withdraw" {
                        if !earn {
                            let entry = o.position.as_ref().map_or(0, |p| position_witness(p).entry_index());
                            let (tk, j, s) = t.unwrap_or((0, ba::ORDER_BUCKETS as u64, false));
                            // its own leaf names its entry (the withdrawn position's) and its "now" (its batch's opening index)
                            f.positions.push(PositionRec {
                                exit_ref: o.position.as_ref().and_then(|p| p.exit_ref.clone()),
                                deposit_id: o.position.as_ref().and_then(|p| p.deposit_id.clone()),
                                pair: o.pair,
                                x: o.amount,
                                nonce: o.nonce,
                                bucket: o.bucket as u64,
                                from_withdrawal: true,
                                entry,
                                tick: tk,
                                j_min: j,
                                sells: s,
                                now: o.index,
                                dep,
                                coin: false,
                                status: "withdrawing".into(),
                                created_ms: now_ms(),
                            });
                            // ⛔⛔ EARN-POSITION-ENTRY: the rolled units' own leaf, in the carrier this pass
                            if let Some(p) = f.positions.last() {
                                register_position(p);
                            }
                            eprintln!("[earn] a withdrawal met no Earn batch: its units roll on and go again at the next one");
                            continue;
                        }
                        o.status = "withdrawn".into();
                    }
                    if o.kind.is_empty() {
                        o.out = usdmd_node::defi_custody::claim_terms(o.amount, o.bucket, o.sell, t).map_or(0, |v| v.5);
                        o.status = match (t, o.sell) {
                            (Some((_, _, true)), true) => "filled".into(),
                            (_, true) => "returned".into(),
                            (Some((_, j, _)), false) if o.bucket as u64 >= j => "filled".into(),
                            (Some(_), false) => "above_max".into(),
                            (None, false) => "refunded".into(),
                        };
                    }
                    t
                }
                None => {
                    // A-F114: its batch is still open at the book's score, so its settlement record lies above it
                    follow_cap = follow_cap.min(book["score"].as_u64().unwrap_or(0));
                    in_flight.push(o);
                    continue;
                }
            }
        } else {
            o.tick.map(|tk| (tk, o.j_min, o.sells))
        };
        // A-F114: the claim's leaf joins the absence carrier before the follower may pass its settlement record
        if usdmd_node::canon_chain::canon_live() {
            for leg in if o.kind == "withdraw" { 0..2u8 } else { 0..1u8 } {
                if let Some((leaf, nf, opening)) = claim_entry_opened(&o, outcome, leg, &out_sk) {
                    // a DeFi claim entry: bucket 0; ⭐⭐ A-F120 K1d: with its opening, so its keepers hold it until it is spent
                    canon_carrier::register_claim_owned(leaf, nf, 0, opening);
                }
            }
        }
        // ⭐ EARN — a paid withdrawal's second claim, its coin leg, built beside its first
        if o.kind == "withdraw" && o.claim2_cm.is_none() {
            match claim_order_leg(&o, outcome, 1) {
                Ok(Some((cm2, b2, w2))) => {
                    o.claim2_cm = Some(cm2);
                    o.claim2_hex = Some(b2);
                    o.claim2_canon_hex = w2;
                }
                Ok(None) => {}
                Err(why) => eprintln!("[earn] a withdrawal's coin claim was not taken yet: {why}"),
            }
        }
        match claim_order(&o, outcome) {
            Ok(Some((cm, bytes, w))) => {
                o.claim_cm = Some(cm);
                o.claim_hex = Some(bytes);
                o.claim_canon_hex = w;
                o.claim_sent_ms = now_ms();
                o.claim_batch = book["batch"].as_u64().unwrap_or(0);
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line and the public batch number; no note, amount or key.
                eprintln!("[defi] a claim was built and handed to custody at batch {}", o.claim_batch);
                in_flight.push(o);
            }
            Ok(None) => in_flight.push(o),
            // a claim the node would not take stays owed and is built again on the next pass: nothing was spent, and a status of "failed" would have stranded the fill or the refund for good
            Err(why) => {
                eprintln!("[defi] a claim was not taken yet: {why}");
                in_flight.push(o);
            }
        }
    }
    f.orders = in_flight;
    hold_inputs_of_orders_gone(&inputs_before, &f.orders);
    DEFI_FOLLOW_CAP.store(follow_cap, std::sync::atomic::Ordering::Relaxed);
    DEFI_CAP_READY.store(true, std::sync::atomic::Ordering::Relaxed);
    advance_payouts(&mut f);
    write_defi(&f)?;
    Ok(progress_view(&f, claimed))
}

/// Whether the order file holds work a progress pass moves on (a deposit waiting to mint, an order waiting for its note, an order
/// or a payout in flight, a position waiting to be withdrawn): the background runner steps a pass only then.
pub(crate) fn progress_due() -> bool {
    let Ok(f) = read_defi() else { return false };
    !(f.intents.is_empty() && f.exact.is_empty() && f.orders.is_empty() && f.payouts.is_empty())
        || f.positions.iter().any(|p| p.status == "withdrawing")
}

/// What the screen shows of the order file: the orders in flight, the claims `claimed` made now, the deposits still waiting, the
/// orders preparing, the payouts on their way. Read only.
fn progress_view(f: &DefiFile, claimed: Vec<serde_json::Value>) -> serde_json::Value {
    let pending_sales: Vec<_> = f.exact.iter().filter(|e| e.sell && !e.deposit).filter_map(|e| {
        let id = sale_reference(e.deposit_id.as_deref())?;
        Some(serde_json::json!({"sale_id": id, "coin": coin_name(e.pair), "amount_atomic": e.amount.to_string()}))
    }).collect();
    let orders: Vec<serde_json::Value> = f
        .orders
        .iter()
        .rev()
        .map(|o| {
            serde_json::json!({
                "coin": coin_name(o.pair),
                "sale_id": sale_reference(o.deposit_id.as_deref()),
                "amount_atomic": o.amount.to_string(),
                "sell": o.sell,
                "batch": o.batch,
                // ⭐ EARN — a SAT deposit spends SAT and a withdrawal spends pool units (counted like SAT): both in SAT_UNIT; ⭐ E1c a
                // coin deposit spends the coin
                "paid": o.amount as f64 / if o.sell || o.kind == "withdraw" { SAT_UNIT } else { coin_unit(o.pair) },
                "status": o.status,
                "got": o.out as f64 / if pays_coin(o) { coin_unit(o.pair) } else { SAT_UNIT },
                "pays_coin": pays_coin(o),
                "kind": if o.kind.is_empty() { "trade" } else { o.kind.as_str() },
                "created_ms": o.created_ms,
            })
        })
        .collect();
    let chain_now = crate::node_chain_time_ms();
    let payouts: Vec<serde_json::Value> = f
        .payouts
        .iter()
        .map(|p| {
            let pieces_left = usdmd_node::peg_pool::coin_payout_summary(coin_ledger(p.pair), p.left).1;
            // the latest moment a rung already handed over (or in flight) waits for: when the money on its way is all there
            let last_after = p.handed_after.iter().copied().chain(std::iter::once(p.next_pay_after)).max().unwrap_or(0);
            serde_json::json!({
                "coin": coin_name(p.pair),
                "sale_id": sale_reference(p.purchase.as_ref().map(|s| s.id.as_str())),
                "gross_atomic": p.purchase.as_ref().map(|s| s.gross.to_string()),
                "left_atomic": p.left.to_string(),
                "sent_atomic": p.sent.to_string(),
                "to": p.to,
                "to_vault": pool_coin(p.pair).is_some_and(|c| c.address_kind == usdmd_node::bridge_assets::AddressKind::NativeRest) && p.to.is_empty(),
                "left": p.left as f64 / coin_unit(p.pair),
                "sent": p.sent as f64 / coin_unit(p.pair),
                "auto_opsec": p.opsec,
                "pieces_left": pieces_left,
                "on_its_way_ms": last_after.saturating_sub(chain_now),
            })
        })
        .collect();
    let vault_rungs: Vec<serde_json::Value> = f
        .vault_rungs
        .iter()
        .rev()
        .take(64)
        .map(|v| serde_json::json!({ "sale_id": sale_reference(v.purchase.as_ref().map(|s| s.id.as_str())), "address": v.address, "btc": v.amount as f64 / coin_unit(0), "arrives_in_ms": v.pay_after.saturating_sub(chain_now), "created_ms": v.created_ms }))
        .collect();
    // each waiting bridge deposit with its coin and whole amount from the coin table (the screen keeps no coin list of its own)
    let intents: Vec<serde_json::Value> = f
        .intents
        .iter()
        .map(|it| serde_json::json!({ "coin": coin_name(it.pair), "amount_coin": it.amount as f64 / coin_unit(it.pair), "earn": it.earn, "status": it.status, "swap_id": it.swap_id }))
        .collect();
    serde_json::json!({ "pending_sales": pending_sales, "orders": orders, "claimed": claimed, "intents": intents, "preparing": f.exact.len(), "payouts": payouts, "vault_rungs": vault_rungs })
}

/// Whether `o`'s claim mints the coin: a seller's fill, a buyer's money back.
fn pays_coin(o: &DefiOrder) -> bool {
    match o.status.as_str() {
        "filled" => o.sell,
        // ⭐ E1c — a coin deposit that did not count comes back as its coin (the claim relation's `pays_y`)
        "returned" => o.kind == "deposit" && !o.sell,
        "above_max" | "refunded" => !o.sell,
        _ => false,
    }
}

#[cfg(test)]
mod order_resend_tests {
    //! ⭐ ORDER-RESEND (A-F275) — the pins of [`super::resend_order_if_due`]. ROOT-LAYER: the resend is produced here and read
    //! by one reader (the node's `/submit_defi_order`, the same route the first send took). The two-party half (a custodian's
    //! intake reaching one pair after a lost half) is the real-node flow `ui-live-coin-swaps` (its XMR buyer's set-up step).
    //! MUST-STAY-GREEN: the claim resend beside it (`claim_sent_ms`), the passed-by re-deal.
    use super::*;

    #[test]
    fn direct_orders_refuse_an_unknown_price_before_placing_either_side() {
        for sell in [true, false] {
            for deposit in [true, false] {
                let error = place_order_kind(0, sell, None, 1, ba::ORDER_BUCKETS, deposit.then_some("test"), deposit).err().unwrap();
                assert!(error.contains("maximum price") && error.contains("nothing was spent"));
            }
        }
    }

    #[test]
    fn a_direct_order_requires_resendable_bytes_before_consuming_a_nonce() {
        let mut order = open_order(22);
        let mut file = DefiFile { next_nonce: order.nonce, ..Default::default() };
        let original = order.order_hex.take();
        for raw in [None, Some(String::new())] {
            order.order_hex = raw;
            assert!(stage_order(&mut file, &mut order, None).is_err());
            assert_eq!(file.next_nonce, order.nonce);
            assert!(file.orders.is_empty());
        }
        order.order_hex = original;
        stage_order(&mut file, &mut order, None).unwrap();
        let restored: DefiFile = serde_json::from_slice(&serde_json::to_vec(&file).unwrap()).unwrap();
        assert_eq!(restored.orders[0].order_hex, order.order_hex);
        assert_eq!(restored.orders[0].order_canon_hex, order.order_canon_hex);
        assert_eq!(restored.next_nonce, order.nonce + 1);
    }

    fn open_order(sent_ms: u64) -> DefiOrder {
        DefiOrder {
            deposit_id: None,
            then_sell: None,
            home: false,
            pair: 1,
            sell: false,
            payout: None,
            nonce: 7,
            batch: u64::MAX,
            input_nf: Some("11".repeat(32)),
            sent_batch: 3,
            amount: 1_000,
            created_ms: 0,
            status: "open".into(),
            tick: None,
            j_min: 0,
            sells: false,
            out: 0,
            bucket: 0,
            claim_hex: None,
            claim_cm: None,
            claim_sent_ms: 0,
            claim_canon_hex: String::new(),
            claim2_canon_hex: String::new(),
            claim_batch: 0,
            claim_prev: Vec::new(),
            order_hex: Some("ab01".into()),
            order_canon_hex: "cd02".into(),
            order_sent_ms: sent_ms,
            kind: String::new(),
            position: None,
            earn: false,
            dep: false,
            index: 0,
            claim2_hex: None,
            claim2_cm: None,
        }
    }

    #[test]
    fn only_direct_filled_sat_buys_leave_a_receipt() {
        let mut o = open_order(1);
        o.deposit_id = Some("first".into());
        o.home = true;
        o.sell = false;
        o.status = "filled".into();
        o.out = 900;
        o.amount = 10;
        assert!(sat_purchase(&o, [1; 32], 2).is_some());
        o.then_sell = Some((2, "elsewhere".into()));
        assert!(sat_purchase(&o, [1; 32], 2).is_none());
        o.then_sell = None;
        o.status = "refunded".into();
        assert!(sat_purchase(&o, [1; 32], 2).is_none());
    }

    #[test]
    fn a_wallet_restart_keeps_the_remaining_swaps_and_the_full_payout_route() {
        let dir = std::env::temp_dir().join(format!("musd-swap-journal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("orders.json");
        let mut order = open_order(22);
        let plan = ExactOrder { deposit_id: Some("source-order".into()), then_sell: Some((2, "destination".into())), home: true, pair: order.pair,
            sell: false, payout: None, amount: order.amount, bucket: order.bucket, created_ms: 12, prepared: true, deposit: false };
        let other = ExactOrder { then_sell: Some((3, "another".into())), ..plan.clone() };
        let initial = DefiFile { next_nonce: order.nonce, exact: vec![plan.clone(), other.clone()], ..Default::default() };
        write_defi_at(&path, &initial).unwrap();
        let mut working = read_defi_at(&path).unwrap();
        let wrong = ExactOrder { amount: 1, ..plan.clone() };
        assert!(stage_order(&mut working, &mut order, Some(&wrong)).is_err());
        assert_eq!(working.exact.len(), 2);
        stage_order(&mut working, &mut order, Some(&plan)).unwrap();
        // Before rename the old version still contains both complete orders.
        assert_eq!(read_defi_at(&path).unwrap().exact, initial.exact);
        write_defi_at(&path, &working).unwrap();
        let mut restored = read_defi_at(&path).unwrap();
        assert_eq!(restored.exact, vec![other]);
        assert_eq!(restored.orders.len(), 1);
        assert_eq!(restored.orders[0].deposit_id, plan.deposit_id);
        assert_eq!(restored.orders[0].then_sell, plan.then_sell);
        assert_eq!(restored.orders[0].order_hex, order.order_hex);
        assert!(restored.orders[0].home);
        assert!(stage_order(&mut restored, &mut order, Some(&plan)).is_err());
        std::fs::write(&path, b"{").unwrap();
        assert!(read_defi_at(&path).is_err(), "corruption must not become an empty queue");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// ⛔ A-F298 — a live order is never dealt again while it can still ride the batch after the one it was sent in: sent at
    /// batch 3 (its intake closed), it rides batch 4, whose slots apply only as 4 closes. The book standing at 4 has not passed
    /// it by; at 5 it has (its leaf, if it landed, folded in 4's settlement, and `/defi_fill` finds it before any re-deal).
    /// RED on the old rule: a plain order (`kind` empty) counted batch 4 as passing it by, and its copy re-spent the same note.
    /// ⛔ A-F317 — an order that LEFT the file (its outcome read: the chain carried it) leaves its input held spent, so the one
    /// spendable rule (`spendable_now`, what the balance and every selection read) never reads that note spendable again; an order
    /// still in the file keeps its input out through `ORDER_INPUTS` only. RED on the code before: nothing held the input once the
    /// order left the file (netsim ui-live-coin-swaps a45415a8d: '0.02 SAT held, 0.01 owed' after the deposit became a position).
    #[test]
    fn af317_an_order_that_left_the_file_holds_its_input_spent_so_the_note_never_reads_spendable_again() {
        let (gone, stays) = ([0xA3u8; 32], [0xA4u8; 32]);
        let mut a = open_order(0);
        a.input_nf = Some(hex::encode(gone));
        let mut b = open_order(0);
        b.input_nf = Some(hex::encode(stays));
        let before: Vec<[u8; 32]> = [&a, &b].iter().filter_map(|o| order_input_nf(o)).collect();
        let seed: Digest4 = Default::default();
        let none = std::collections::HashSet::new();
        let no_change = std::collections::HashMap::new();
        let held = || PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(!held().contains(&gone), "CALIBRATION: an open order's input is not held as chain-spent");
        assert_eq!(hold_inputs_of_orders_gone(&before, std::slice::from_ref(&b)), 1, "one order left the file");
        let h = held();
        assert!(h.contains(&gone), "⛔ A-F317: the input of an order the chain carried is held spent once the order leaves the file");
        assert!(!h.contains(&stays), "an order still in the file holds its input through ORDER_INPUTS, never as chain-spent");
        assert!(!spendable_now(&none, &no_change, &h, 1_000, seed, &gone), "⛔ A-F317: the spent note reads spendable again");
        assert_eq!(hold_inputs_of_orders_gone(&before, std::slice::from_ref(&b)), 0, "held once: a later pass adds nothing");
    }

    /// TWO-PARTY-REVIEWED: one wallet's own decision over the public book's batch number; the second side (the custodian that
    /// carries the order and refuses a re-spent copy) is the netsim flow `ui-live-coin-swaps`.
    #[test]
    fn af298_a_live_order_is_not_dealt_again_while_the_next_batch_can_still_carry_it() {
        let o = open_order(0);
        assert!(o.kind.is_empty(), "CALIBRATION: a plain swap order");
        assert!(!batch_passed_by(o.sent_batch, o.sent_batch), "the batch it was sent in has not passed it by");
        assert!(!batch_passed_by(o.sent_batch + 1, o.sent_batch), "⛔ A-F298: the batch after the one it was sent in can still carry it");
        assert!(batch_passed_by(o.sent_batch + 2, o.sent_batch), "two batches on, a lost order goes again (never waits on silence)");
        assert!(!batch_passed_by(0, u64::MAX), "no overflow at the top of the range");
    }

    /// The copy in custody goes again, byte for byte, once the interval has run; not before; never once a batch carries it.
    #[test]
    fn order_resend_an_unbatched_order_is_handed_again_with_the_same_bytes_and_wrapper() {
        let now = 1_000_000u64;
        let mut sent: Vec<serde_json::Value> = Vec::new();
        let ok = || -> Result<serde_json::Value, String> { Ok(serde_json::json!({ "status": "OK", "verdict": "HANDED_TO_CUSTODY" })) };

        let mut o = open_order(now - ORDER_RESEND_MS);
        assert!(resend_order_if_due(&mut o, now, |b| { sent.push(b); ok() }), "⛔ an order no batch carried was not handed again");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["object_hex"], "ab01", "⛔ the resend is not the copy in custody");
        assert_eq!(sent[0]["canon_absence_hex"], "cd02", "⛔ the resend dropped the wrapper that rode with the order");
        assert_eq!(o.order_sent_ms, now);

        // within the interval: nothing is sent
        assert!(!resend_order_if_due(&mut o, now + ORDER_RESEND_MS - 1, |b| { sent.push(b); ok() }));
        assert_eq!(sent.len(), 1, "⛔ an order was resent inside its interval");

        // a batch carries it: never again
        o.batch = 4;
        assert!(!resend_order_if_due(&mut o, now + 10 * ORDER_RESEND_MS, |b| { sent.push(b); ok() }));
        // a closed order and an order filed before the field (no copy kept): never
        let mut done = open_order(0);
        done.status = "claimed".into();
        assert!(!resend_order_if_due(&mut done, now, |b| { sent.push(b); ok() }));
        let mut old = open_order(0);
        old.order_hex = None;
        assert!(!resend_order_if_due(&mut old, now, |b| { sent.push(b); ok() }));
        assert_eq!(sent.len(), 1, "⛔ a carried, closed or copy-less order was resent");
    }

    /// A refused or unanswered resend still moves the interval on: a node that is down is never asked in a loop.
    #[test]
    fn order_resend_a_refused_or_unanswered_resend_waits_its_interval() {
        let now = 5_000_000u64;
        let mut o = open_order(0);
        assert!(!resend_order_if_due(&mut o, now, |_| Err("the node did not answer".into())));
        assert_eq!(o.order_sent_ms, now, "⛔ an unanswered resend did not move the interval on");
        let mut calls = 0;
        assert!(!resend_order_if_due(&mut o, now + 1, |_| { calls += 1; Err("x".into()) }));
        assert_eq!(calls, 0, "⛔ a down node was asked again inside the interval");
        assert!(!resend_order_if_due(&mut o, now + ORDER_RESEND_MS, |_| Ok(serde_json::json!({ "status": "REFUSED", "reason": "full" }))));
        assert_eq!(o.order_sent_ms, now + ORDER_RESEND_MS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // TWO-PARTY-REVIEWED: the payout rule is one wallet choosing which of its own addresses to name; it crosses no boundary. The
    // second party (custody paying that address on the coin's own chain) is proven by the real-node flow `ui-live-native-swaps`.
    // ROOT-LAYER: `payout_rule` is where a sell's and a withdrawal's payout address is PRODUCED; every reader (the coin note's burn,
    // `CoinPayout`) takes the address it returns.
    // MUST-STAY-GREEN: Bitcoin's empty address is the own vault (`rung_route`); a typed public-chain address is refused under
    // Auto-OPSEC; a funding address is refused (`a4_protection_tests`).
    // CHAIN-OBJECT: the address these tests choose rides the payout the coin note's burn carries (`CoinPayout`); no node agrees on
    // the wallet's choice.
    fn coin_row(ticker: &str) -> &'static usdmd_node::bridge_assets::BridgeCoin {
        usdmd_node::bridge_assets::by_ticker(ticker).expect("the coin table holds this row") // PANIC-REVIEWED: test-only lookup of a constant row
    }

    // one case throughout: a mixed-case Ether address must be EIP-55's checksum exactly (`eth_vault::parse_address`)
    const OWN_ETH: &str = "0x00000000000000000000000000000000000000aa";
    const TYPED_ETH: &str = "0x1111111111111111111111111111111111111111";
    const OWN_SOL: &str = "11111111111111111111111111111112";

    /// ⭐ ONE ROW — NO ADDRESS IS THE PERSON'S OWN HOLDING, ON EVERY COIN: an Ether or SOL sell with the address left empty and
    /// Auto-OPSEC on (its default) pays the address the person's own key holds there. RED on the rule before (2026-12-07): an empty
    /// address on a coin but Bitcoin was refused as "not a … address", so with the defaults SAT could not be sold for Ether or SOL.
    #[test]
    fn payout_rule_pays_the_own_holding_when_no_address_is_given() {
        let eth = payout_rule(coin_row("ETH"), "", || Ok(OWN_ETH.to_string()), || true);
        assert_eq!(eth, Ok(OWN_ETH.to_string()), "an empty Ether payout is the person's own Ether address");
        let eth_blank = payout_rule(coin_row("ETH"), "   ", || Ok(OWN_ETH.to_string()), || true);
        assert_eq!(eth_blank, Ok(OWN_ETH.to_string()), "blanks are no address");
        let sol = payout_rule(coin_row("SOL"), "", || Ok(OWN_SOL.to_string()), || true);
        assert_eq!(sol, Ok(OWN_SOL.to_string()), "an empty SOL payout is the person's own SOL account");
    }

    /// ⭐ A TYPED address on a public chain stays refused while Auto-OPSEC is on (one outside address adds every piece up to the
    /// sale), and the own key is never read for it.
    #[test]
    fn payout_rule_refuses_one_typed_public_address_under_auto_opsec() {
        let refused = payout_rule(coin_row("ETH"), TYPED_ETH, || Err("the own key must not be read".to_string()), || true);
        assert_eq!(refused, Err(opsec_refuses_one_address("Ether")), "a typed Ether address is refused while Auto-OPSEC is on");
        let refused_sol = payout_rule(coin_row("SOL"), OWN_SOL, || Err("the own key must not be read".to_string()), || true);
        assert_eq!(refused_sol, Err(opsec_refuses_one_address(coin_row("SOL").name)), "a typed SOL account is refused too");
        let off = payout_rule(coin_row("ETH"), TYPED_ETH, || Err("the own key must not be read".to_string()), || false);
        assert_eq!(off, Ok(TYPED_ETH.to_string()), "with Auto-OPSEC switched off (through its warning) the typed address is paid");
    }

    /// ⭐ Nothing is spent on a payout the wallet cannot name: the own key's own error is the answer, an own address that does not
    /// read as the coin's is refused in the coin's name, a typed one that is not the coin's is refused as typed, and a pool that
    /// trades no coin names no address.
    #[test]
    fn payout_rule_refuses_what_it_cannot_name() {
        let no_words = payout_rule(coin_row("XMR"), "", || Err("no words on this device".to_string()), || true);
        assert_eq!(no_words, Err("no words on this device".to_string()), "the own key's error is passed through");
        let bad_own = payout_rule(coin_row("ETH"), "", || Ok("not-an-address".to_string()), || true);
        assert_eq!(bad_own, Err("this wallet's own Ether address did not read as one — nothing was spent".to_string()));
        let bad_typed = payout_rule(coin_row("ETH"), "0x12", || Err("the own key must not be read".to_string()), || false);
        assert_eq!(bad_typed, Err("that is not a ETH address on this network — nothing was spent".to_string()));
        assert_eq!(coin_payout_to(99, ""), Err("that pool trades no coin".to_string()), "a pool with no coin row names no payout");
    }

    /// ⭐ THE ORDER'S SECRET IS THE WALLET'S, PER ORDER: two orders of one wallet draw different blinds, two wallets differ, and
    /// the same wallet re-derives the same blind (from its words); every lane is a field element of the commitment (< 2^30).
    #[test]
    fn br15_buy_sat_order_secrets_are_per_wallet_per_order_and_rederivable() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_ne!(amount_blind_for(&a, 0), amount_blind_for(&a, 1), "two orders share a secret");
        assert_ne!(amount_blind_for(&a, 0), amount_blind_for(&b, 0), "two wallets share a secret");
        assert_eq!(amount_blind_for(&a, 7), amount_blind_for(&a, 7), "the secret is not re-derivable");
        assert!(amount_blind_for(&a, 3).iter().all(|l| *l < (1 << 30)), "a lane is not a field element");
    }

    /// ⭐ A-F240 — UNDER THE CONSTANT CHAIN A DeFi SLOT (order, withdrawal, claim) ASKS THE NODE FOR NO MEMBER LEG AND CARRIES NONE:
    /// its absence wrapper is its membership, and the DefiSlots door refuses a slot with a leg. RED before A-F240: the slot asked
    /// `/defi_claim_member_leg` (here no node listens on the address, so the ask is an error; on a node under the switch the answer
    /// was "the path is incomplete" for ever — lap 7 5a, 2,601 notes probed), and every DeFi order waited at "preparing".
    #[test]
    fn af240_under_the_constant_chain_a_defi_slot_asks_no_member_leg_and_carries_none() {
        assert!(usdmd_node::canon_chain::canon_live(), "CALIBRATION: this build runs the constant chain");
        std::env::set_var("MONEROUSD_NODE_URL", "http://127.0.0.1:9"); // nothing listens here: any ask fails
        let digest = |v: u64| -> Digest4 { usdm_decider::poseidon2_compress::lanes_of(&[v, 0xF240]) };
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(2)).build();
        let (cm, nf, blind) = ([7u8; 32], digest(1), digest(2));
        assert_eq!(
            defi_slot_leg(&agent, &cm, nf, blind),
            Ok((String::new(), String::new())),
            "⛔ A-F240: an order's or withdrawal's slot asked the node for the retired member leg"
        );
        assert!(
            matches!(defi_slot_leg_ask(&cm, nf, blind), Ok(SlotLeg::Bare)),
            "⛔ A-F240: a claim's slot asked the node for the retired member leg"
        );
    }

    /// ⭐⭐ NW1-SPLIT-YIELD — A COIN'S PAYOUTS NEVER PLAN MORE THAN THE COIN HELD. G4c's shape: a sell's claimed 100,000 waits for its
    /// payout, all of it planned, and a swap spends 50,000 of it: the payout plans the 50,000 left. A spend of FREE coin cuts no
    /// payout; the newest payout yields first; another coin's payout is never touched; a rung already burning is never cut, and
    /// what could not be cut is not reported as cut. RED PLAN: the cut taken out (`p.left -= cut;`), and the payout keeps planning
    /// the spent coin (`nw1split_all2.sh`).
    /// CACHE-ONLY: a pure function over this wallet's own payout plan (`CoinPayout.left`), never a value nodes agree on; every burn
    /// the plan leads to is a `Class::PegOut` chain object.
    /// TWO-PARTY-REVIEWED: one wallet's own plan against its own holdings, with no second side; the two-party half (the burns the
    /// plan builds reaching custody and the peer) is `ui-live-coin-swaps` on a rig.
    #[test]
    fn nw1_split_yield_payouts_never_plan_more_than_the_coin_held() {
        let p = |pair: u8, left: u64, burning: Option<u64>| CoinPayout {
            purchase: None,
            pair,
            to: String::new(),
            left,
            sent: 0,
            burning: burning.map(|r| (String::new(), r)),
            burning_leg: None,
            burning_epoch: 0,
            created_ms: 0,
            opsec: true,
            next_to: None,
            next_pay_after: 0,
            next_vault: None,
            handed_after: Vec::new(),
        };
        // G4c: the whole claim planned, half of it spent by a swap
        let mut v = vec![p(0, 100_000, None)];
        assert_eq!(payouts_yield(&mut v, 0, 100_000, 50_000), 50_000, "⛔ the payout kept planning the coin the swap spent");
        assert_eq!(v[0].left, 50_000, "⛔ the payout does not plan the half left");
        // the same, with the order already filed (its deal taken out of `held`): the form `deal_order` calls
        let mut v = vec![p(0, 100_000, None)];
        assert_eq!(payouts_yield(&mut v, 0, 50_000, 0), 50_000);
        assert_eq!(v[0].left, 50_000);
        // FREE coin first: 30,000 held beyond the payout, a swap of 30,000 cuts nothing
        let mut v = vec![p(0, 100_000, None)];
        assert_eq!(payouts_yield(&mut v, 0, 130_000, 30_000), 0, "⛔ a spend of free coin cut a payout");
        assert_eq!(v[0].left, 100_000);
        // newest first, another coin untouched, a burning rung kept: 110,000 held (a 60,000 leaf burning a 40,000 rung, and 50,000)
        let mut v = vec![p(0, 60_000, Some(40_000)), p(1, 9_000, None), p(0, 50_000, None)];
        assert_eq!(payouts_yield(&mut v, 0, 110_000, 50_000), 50_000);
        assert_eq!((v[0].left, v[1].left, v[2].left), (60_000, 9_000, 0), "⛔ the cut took the oldest first or another coin's");
        // a burning rung is never cut: of 30,000 owed, only the 20,000 above the rung is cut, and only that is reported
        let mut v = vec![p(0, 60_000, Some(40_000))];
        assert_eq!(payouts_yield(&mut v, 0, 60_000, 30_000), 20_000, "⛔ more was reported cut than was cut");
        assert_eq!(v[0].left, 40_000, "⛔ a rung already burning was cut");
        // CALIBRATION: nothing spent, nothing over: nothing cut
        let mut v = vec![p(0, 100_000, None)];
        assert_eq!(payouts_yield(&mut v, 0, 100_000, 0), 0);
        assert_eq!(v[0].left, 100_000);
    }

    /// ⭐⭐ NW1-SPLIT-YIELD — "TAKE HOME" PLANS ONLY THE COIN NO PAYOUT PLANS. A sell's claimed 100,000 waits for its payout, all of
    /// it planned, and 30,000 more is held free: the room for a new payout is the 30,000, never the 130,000; a burning rung is still
    /// planned; another coin's payout takes no room; nothing planned leaves the whole held coin as room. And the command itself
    /// refuses an amount past the room BEFORE it derives any address, saying what is held and that nothing was spent. RED PLAN: the
    /// room read as the held coin whole (`held` for `held.saturating_sub(coin_planned(payouts, pair))`, `nw1split_rest.sh`).
    /// CACHE-ONLY: a pure function over this wallet's own payout plan (`CoinPayout.left`), never a value nodes agree on; every burn
    /// the plan leads to is a `Class::PegOut` chain object.
    /// TWO-PARTY-REVIEWED: one wallet's own plan against its own holdings, with no second side; the two-party half (the burns
    /// reaching custody and the coin's own chain) is `ui-live-cash-out` on a rig.
    #[test]
    fn nw1_split_yield_a_withdrawal_plans_only_the_coin_no_payout_plans() {
        let p = |pair: u8, left: u64, burning: Option<u64>| CoinPayout {
            purchase: None,
            pair,
            to: String::new(),
            left,
            sent: 0,
            burning: burning.map(|r| (String::new(), r)),
            burning_leg: None,
            burning_epoch: 0,
            created_ms: 0,
            opsec: true,
            next_to: None,
            next_pay_after: 0,
            next_vault: None,
            handed_after: Vec::new(),
        };
        // CALIBRATION: no payout, the whole held coin is room
        assert_eq!(coin_room(&[], 0, 130_000), 130_000);
        // a sell's 100,000 planned, 30,000 free: room 30,000
        let v = vec![p(0, 100_000, None)];
        assert_eq!(coin_planned(&v, 0), 100_000);
        assert_eq!(coin_room(&v, 0, 130_000), 30_000, "⛔ \"Take home\" may plan coin a sell's payout already plans");
        // a rung already burning is still planned; another coin's payout takes no room
        let v = vec![p(0, 60_000, Some(40_000)), p(1, 9_000, None)];
        assert_eq!(coin_room(&v, 0, 70_000), 10_000, "⛔ a burning rung or another coin's payout was read as room");
        // planned past held (a burn's change not yet found): no room, never an underflow
        assert_eq!(coin_room(&v, 0, 50_000), 0);
        // the command: past the room it refuses first, before any address (no wallet here: held 0, so any amount is past it)
        let e = coin_withdraw_blocking("BTC".into(), 1_000_000.0, String::new()).expect_err("⛔ a withdrawal past the room was planned");
        assert!(e.contains("this wallet holds") && e.contains("nothing was spent"), "⛔ the refusal is not the room's, or derived an address first: {e}");
    }

    /// ⭐ THE QUOTE IS THE CLAIM: what the screen shows a dollar amount buys at a tick is exactly what the claim relation pays.
    #[test]
    fn br15_buy_sat_quote_equals_the_claim_relation_payout() {
        for t in [-20_000i64, -9_000, 0, 693] {
            let x = 100 * 100_000_000u64;
            let no_max = ba::ORDER_BUCKETS - 1;
            let (p_num, p_den, _, _, _, out) = usdmd_node::defi_custody::claim_terms(x, no_max, false, Some((t, usdmd_node::defi_clear::j_min(t, t), true))).expect("fits");
            assert_eq!(sat_at(x, t), out, "the quote and the claim disagree at tick {t}");
            let g = ba::claim_out(x, p_num, p_den).expect("fits");
            assert_eq!(out, g - ba::claim_fee(g), "a filled buy is paid its fill less the fee on the SAT leg");
            // a +2 % order at a price 3 % above its batch's opening is refunded in full
            let (_, _, _, _, _, back) = usdmd_node::defi_custody::claim_terms(x, 0, false, Some((t + 30, usdmd_node::defi_clear::j_min(t, t + 30), true))).expect("fits");
            assert_eq!(back, x, "an order above its maximum is not refunded in full at tick {t}");
            // a sell pays the tick's own price, or its SAT back when the batch's sells did not count
            let (_, _, _, _, _, sold) = usdmd_node::defi_custody::claim_terms(x, no_max, true, Some((t, usdmd_node::defi_clear::j_min(t, t), true))).expect("fits");
            let (n, d) = usdmd_node::defi_clear::tick_ratio(t);
            assert_eq!(sold, ba::claim_out(x - ba::claim_fee(x), n, d).expect("fits"), "a sell's claim is not the tick's price over its SAT less the fee at tick {t}");
            let (shown, quote) = coin_at(0, x, t).unwrap();
            assert_eq!(shown, sold as f64 / coin_unit(0), "the sell quote and the claim disagree at tick {t}");
            assert_eq!(quote["coin_atomic"], sold.to_string());
            let (_, _, _, _, _, kept) = usdmd_node::defi_custody::claim_terms(x, no_max, true, Some((t, usdmd_node::defi_clear::j_min(t, t), false))).expect("fits");
            assert_eq!(kept, x, "a sell whose batch's sells did not count does not get its SAT back at tick {t}");
        }
    }

    /// ⛔⛔ EARN-POSITION-ENTRY pin (lane eco, 2026-12-07) — A HELD POSITION IS IN THIS WALLET'S CARRIER under the key word its
    /// withdrawal order publishes (A-F255: `key_word_of(x_blind[0])`), with the keeper opening of its OWN leaf and nullifier (the
    /// position domain, 2): a counted deposit and a rolled withdrawal (its own "now" in its limit) alike. Before this, no code path
    /// registered a position at all (`register_claim_owned` was reached only by claims), so `canon_ready_for` refused every Earn
    /// withdrawal's wrapper ("cannot prove it is unspent yet"). NEGATIVE CONTROL: a position never registered is not found.
    /// TWO-PARTY-REVIEWED: the registration is this wallet's own carrier; the second party (the keeper admitting the opening under
    /// domain 2) is `absence_u`'s `k1d_a_claim_enrols_by_its_own_opening_and_names_at_most_three_nullifiers`, and the custodian's
    /// wrapper door is the real-node flow `ui-live-earn`.
    #[test]
    fn earn_position_entry_a_held_position_is_registered_at_its_withdrawals_word_with_its_own_opening() {
        let rec = |nonce: u64, from_withdrawal: bool, now: u64| PositionRec {
            exit_ref: None,
            deposit_id: None,
            pair: 0,
            x: 1_000_000 + nonce,
            nonce,
            bucket: 3,
            from_withdrawal,
            entry: 9,
            tick: 2,
            j_min: 1,
            sells: true,
            now,
            dep: !from_withdrawal,
            coin: false,
            status: if from_withdrawal { "withdrawing".into() } else { "open".into() },
            created_ms: 0,
        };
        let never = position_witness(&rec(0xE4A0, false, 0));
        assert_eq!(canon_carrier::registered_for_test(never.leaf(), never.nullifier()), None, "CALIBRATION: an unregistered position is not found");
        for (nonce, from_withdrawal, now) in [(0xE4A1u64, false, 0u64), (0xE4A2, true, 77)] {
            let r = rec(nonce, from_withdrawal, now);
            assert!(position_held(&r), "a {} position waits on its owner", r.status);
            register_position(&r);
            let pw = position_witness(&r);
            let (word, owner) = canon_carrier::registered_for_test(pw.leaf(), pw.nullifier()).expect("⛔ a held position is not in the carrier: its withdrawal can never prove it unspent");
            assert_eq!(word, wr::key_word_of(pw.x_blind[0]), "⛔ A-F255: the entry's word is not the one the withdrawal order publishes");
            let tick = ba::claim_tick(pw.p_num, pw.p_den, pw.j_min, pw.s_num, pw.s_den, pw.extra);
            assert_eq!(
                owner,
                Some(usdm_agg::absence_u::ClaimOwner::from_claim(pw.x, &pw.x_blind, pw.code(), pw.entry, now, &tick, 2)),
                "the keeper opening is the position's own, under the position domain"
            );
            // the opening hashes to the entry's leaf and nullifier: what the keeper's claim enrolment lays
            let lim = ba::limit_commit_x(pw.code(), &pw.x_blind, pw.entry, now);
            assert_eq!(ba::claim_leaf_x(&ba::amount_commit(pw.x, &pw.x_blind), &lim, pw.p_num, pw.p_den, pw.j_min, pw.s_num, pw.s_den, pw.extra), pw.leaf());
            assert_eq!(wr::poseidon_pair(pw.x_blind, ba::POSITION_NF_DOMAIN), pw.nullifier());
        }
        let gone = PositionRec { status: "withdrawn".into(), ..rec(0xE4A3, false, 0) };
        assert!(!position_held(&gone), "a withdrawn position waits on nothing");
    }
}

#[cfg(test)]
mod sat_split_tests {
    use super::*;

    fn note(amount: u64, asset: [u64; 3], k: u64) -> OwnedNote {
        OwnedNote::scanned(&crate::test_note_keys().view(), amount, asset, 1, usdm_decider::poseidon2_compress::lanes_of(&[k, k + 1, k + 2, k + 3]), vec![0u8; 8])
    }

    /// ⛔ A-F306 SAT-SPLIT (lane speed5-tests, 2026-12-10) — AN ORDER OF ANY AMOUNT UP TO ONE NOTE SPENDS THAT NOTE AND KEEPS THE REST.
    /// RED on the code before: the plain-note path took only a note of exactly `x`, so a SAT-only wallet selling or depositing part
    /// of a note had to pay itself first, and that payment's fee is USDm (SAT-PRIV): with no USDm it could not (netsim
    /// ui-live-coin-swaps 36fc549c7). The order then lays `held − x` back as its change at the note's own kind (`order_change`,
    /// the order proof's `change_cm`; the node's own check of a SAT sell with change is
    /// `defi_custody::order_self_valid_an_order_built_as_the_wallet_builds_it_passes_its_own_check`).
    /// CONTROLS: an exact note wins over a larger one (no change when none is needed); the smallest note above `x` is taken (the
    /// least change); another asset's note, or a note not spendable now, is never taken; nothing above the largest note.
    /// TWO-PARTY-REVIEWED: the wallet's choice against the circuit's rule it feeds (`held = amount + change`, NW1-SPLIT pin
    /// `nw1_split_an_order_lays_its_change_at_its_own_owner_and_kind`).
    #[test]
    fn af306_a_sat_order_spends_the_smallest_note_that_covers_it_and_an_exact_one_first() {
        let sat = usdmd_node::satoshi::asset_tag();
        let owned = vec![note(5_000, sat, 1), note(9_000, sat, 5), note(3_000, sat, 9), note(100_000, pq::USDM_ASSET_TAG, 13)];
        let all = |_: &OwnedNote| true;
        let pick = |x: u64, f: &dyn Fn(&OwnedNote) -> bool| pick_plain_input(&owned, sat, x, f).map(|n| n.amount);
        assert_eq!(pick(4_000, &all), Some(5_000), "⛔ A-F306: a partial amount found no note (the smallest above it covers it)");
        assert_eq!(pick(9_000, &all), Some(9_000), "an exact note is taken first: no change");
        assert_eq!(pick(3_000, &all), Some(3_000), "an exact note is taken first, even the smallest");
        assert_eq!(pick(9_001, &all), None, "nothing covers more than the largest note (one order spends one note)");
        let five_spent = owned[0].seed;
        assert_eq!(pick(4_000, &|n: &OwnedNote| n.seed != five_spent), Some(9_000), "a note not spendable now is never taken");
        assert_eq!(pick_plain_input(&owned, pq::USDM_ASSET_TAG, 50_000, all).map(|n| n.amount), Some(100_000), "each asset's own notes only");
        assert!(pick_plain_input(&owned, sat, 200_000, all).is_none(), "the USDm note is never taken for SAT");
    }
}
