// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐⭐ §BR-4 — BORROW USDm AGAINST BITCOIN (R7 F8, ADOPTABLE A4): the wallet's half of the debt units
//! (docs/BR-4-7-PRIVATE-POSITIONS-SPEC-20261029.md §10.3–§10.4).
//!
//! - **Options** (`wallet_borrow_options`): every unit size at every band from the one just under the chain's price down six
//!   bands, each with its collateral in BTC and dollars, the price at which it is liquidated and how far away that is.
//! - **Open** (`wallet_borrow_open`): a deposit address exactly like "Add money", whose mint request carries the unit's half
//!   (its note, sealed to this wallet under the unit's tag, the note's carrier and clue). Custody mints `U` USDm and the unit
//!   note once the Bitcoin confirms; the half is rebuilt if the day or the band's epoch moved before the deposit confirmed.
//! - **Positions** (`wallet_borrow_positions`): each open unit with its debt today and its distance to liquidation.
//! - **Close** (`wallet_borrow_close`): burns the unit note and the debt (`U` plus interest) under one Bitcoin ticket; custody
//!   returns the collateral in payout-ladder pieces to the address the user names.
//!
//! BORROWED: Liquity's open/closeTrove on the chain's own peg-in, burn and payout doors.
//! DIGITAL-CASH-PRIVACY-REVIEWED: a unit's band, size and day are public by design (§10.3); the owner, the change and the
//! Bitcoin destination stay hidden; nothing here is sent to anyone but this wallet's own node.

use super::*;
use usdm_decider::whir_rec_block as wr;
use usdmd_node::debt_units as du;

/// The unit a borrow opens, kept with its deposit's swap record on this device only.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct UnitSwap {
    pub k: u8,
    pub l: u8,
    /// The unit half the mint request carries (postcard of `unit_open_tx::UnitPart`).
    pub part: Vec<u8>,
    /// The unit note's opening (what its carrier binds).
    pub opening: Digest4,
    /// Set once the close is relayed: the unit note's nullifier (the close's handle).
    #[serde(default)]
    pub close_nf: Option<[u8; 32]>,
}

/// A lock this module reads through: a poisoned lock still holds the same data (a panicking holder elsewhere does not change a
/// key or a scan), so it is read as it stands.
fn locked<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The public unit book this wallet's node answers.
fn unit_book() -> Result<serde_json::Value, String> {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .build()
        .post(&format!("{}/unit_book", node_url()))
        .send_json(serde_json::json!({}))
        .map_err(|e| format!("unit book: {}", node_refusal(e)))?
        .into_json()
        .map_err(|e| format!("unit book json: {e}"))
}

/// The chain's reference price word for Bitcoin (USDm atomic per sat × scale) and the scale, from the unit book.
fn book_price(b: &serde_json::Value) -> Result<(u128, u128), String> {
    let price = b["reference_price"].as_str().and_then(|p| p.parse::<u128>().ok()).filter(|p| *p > 0).ok_or("the chain has not priced Bitcoin yet — borrowing opens when it does")?;
    let scale = b["scale"].as_u64().map(u128::from).filter(|s| *s > 0).ok_or("the unit book names no price scale")?;
    Ok((price, scale))
}

fn band_epoch(b: &serde_json::Value, k: usize) -> Result<u64, String> {
    b["band_epochs"].get(k).and_then(serde_json::Value::as_u64).ok_or_else(|| "the unit book names no epoch for this band".to_string())
}

fn book_day(b: &serde_json::Value) -> Result<u64, String> {
    b["day"].as_u64().ok_or_else(|| "the unit book names no day".to_string())
}

/// The debt a unit owes on `today`: `U × I(today) / I(open day)`, rounded up (the fold's exact rule, `UnitBook::close_terms`).
fn debt_on(t: &du::UnitTerms, today: u64) -> Result<u64, String> {
    let u = t.unit_atomic().ok_or("no such unit size")?;
    let d = (u * du::interest_index(today)).checked_div(du::interest_index(t.day)).ok_or("the interest index is zero")?;
    let exact = d * du::interest_index(t.day) == u * du::interest_index(today);
    u64::try_from(if exact { d } else { d + 1 }).map_err(|_| "the debt does not fit".to_string())
}

// The Bitcoin deposit includes the sweep. The pledged collateral excludes
// it. The changing dollar mark is an estimate, the band floor is fixed.
fn borrow_offer(l: usize, k: usize, scale: u128) -> Result<(serde_json::Value, u64), String> {
    let unit = du::UNIT_ATOMIC.get(l).copied().ok_or("no such unit size")?;
    if k >= du::BANDS || scale == 0 {
        return Err("no such price band".into());
    }
    let principal = u64::try_from(unit).map_err(|_| "the principal does not fit")?;
    let sats = u64::try_from(du::collateral_sats(l, k)).map_err(|_| "the collateral does not fit")?;
    let deposit = sats.checked_add(SWEEP_FEE_SATS).ok_or("the Bitcoin deposit does not fit")?;
    Ok((serde_json::json!({
        "l": l, "k": k, "principal_atomic": principal.to_string(),
        "collateral_sats": sats.to_string(), "sweep_sats": SWEEP_FEE_SATS.to_string(),
        "deposit_sats": deposit.to_string(), "liquidation_word": du::band_price_word(k).to_string(),
        "scale": scale.to_string(), "rate_bps": du::UNIT_RATE_BPS, "cash_bps": FEE_BPS_CASH,
        "fee_atomic": interface_fee(principal, FEE_BPS_CASH).to_string(),
    }), deposit))
}

fn reviewed_borrow_offer(l: u8, k: u8, scale: u128, reviewed: &serde_json::Value) -> Result<u64, String> {
    let (terms, deposit) = borrow_offer(usize::from(l), usize::from(k), scale)?;
    if terms != *reviewed {
        return Err("the loan terms changed. Review the deposit again before continuing".into());
    }
    Ok(deposit)
}

#[cfg(test)]
#[test]
fn borrow_offer_rejects_a_different_deposit_or_band() {
    let (quote, deposit) = borrow_offer(0, 5, 1_000_000).unwrap();
    assert_eq!(deposit, u64::try_from(du::collateral_sats(0, 5)).unwrap() + SWEEP_FEE_SATS);
    assert_eq!(quote["fee_atomic"], "1000000");
    assert_eq!(reviewed_borrow_offer(0, 5, 1_000_000, &quote).unwrap(), deposit);
    for field in ["principal_atomic","deposit_sats","sweep_sats","collateral_sats","liquidation_word","fee_atomic"] {
        let mut other = quote.clone();
        other[field] = (quote[field].as_str().unwrap().parse::<u128>().unwrap() + 1).to_string().into();
        assert!(reviewed_borrow_offer(0, 5, 1_000_000, &other).is_err());
    }
    assert!(reviewed_borrow_offer(0, 6, 1_000_000, &quote).is_err());
    assert!(reviewed_borrow_offer(1, 5, 1_000_000, &quote).is_err());
    assert!(reviewed_borrow_offer(0, 5, 1, &quote).is_err());
    assert!(borrow_offer(0, du::BANDS, 1).is_err());
}

/// ⭐ THE OPTIONS — every size at the seven bands at and under the chain's price, each priced in dollars before anything moves.
pub(crate) fn borrow_options_blocking() -> Result<serde_json::Value, String> {
    let b = unit_book()?;
    let (price, scale) = book_price(&b)?;
    let usd = price as f64 / scale as f64; // a price word is USDm atomic per sat × scale: dollars per Bitcoin
    let top = du::band_of_price(price).ok_or("Bitcoin is priced under the lowest band — no unit can open")?;
    let lowest = top.saturating_sub(6);
    let mut options = Vec::new();
    for l in 0..du::UNIT_ATOMIC.len() {
        for k in (lowest..=top).rev() {
            let (offer, deposit) = borrow_offer(l, k, scale)?;
            let sats = du::collateral_sats(l, k);
            let floor = du::band_price_word(k) as f64 / scale as f64;
            let usdm = du::UNIT_ATOMIC[l] as f64 / 1e8;
            options.push(serde_json::json!({
                "l": l, "k": k, "usdm": usdm,
                "collateral_btc": sats as f64 / 1e8,
                "collateral_usd": sats as f64 / 1e8 * usd,
                "offer": offer, "deposit_btc": deposit as f64 / 1e8,
                "liquidation_usd": floor,
                "drop_pct": (1.0 - floor / usd) * 100.0,
                "ratio_pct": sats as f64 / 1e8 * usd / usdm * 100.0,
            }));
        }
    }
    // the default: 1,000 USDm at the first band that leaves Bitcoin at least 30 % of room to fall (the lowest offered if none)
    let safe = conservative_band(lowest, top, usd, scale);
    Ok(serde_json::json!({
        "usd_per_btc": usd, "price_word": price.to_string(),
        "day": book_day(&b)?,
        "rate_apr_pct": du::UNIT_RATE_BPS as f64 / 100.0,
        "cash_in_fee_pct": FEE_BPS_CASH as f64 / 100.0,
        "sweep_fee_btc": SWEEP_FEE_SATS as f64 / 1e8,
        "default": { "l": 2, "k": safe },
        "options": options,
    }))
}

/// Seal a fresh unit half for `(l, k)` at the book's day and band epoch, bound to the deposit at `reserve_address`.
fn fresh_unit_half(b: &serde_json::Value, l: u8, k: u8, reserve_address: &str) -> Result<(UnitSwap, usdmd_node::unit_open_tx::UnitPart), String> {
    let terms = du::UnitTerms { k, l, day: book_day(b)?, epoch: band_epoch(b, usize::from(k))? };
    let u = u64::try_from(terms.unit_atomic().ok_or("no such unit size or band")?).map_err(|_| "the unit does not fit")?;
    let (scan_ek, spk, loc_sk) = {
        let g = locked(&WALLET);
        let w = g.as_ref().ok_or("wallet locked")?;
        (w.scan_ek.clone(), w.note_spk, w.loc_sk)
    };
    let (note, opening) = pq::seal_note_full_asset(&scan_ek, &spk, u, terms.tag()).ok_or("could not seal the unit note — nothing was requested")?;
    let (carrier, cm) = wr::prove_asset_mint_validity_bytes(u, terms.tag(), &opening).ok_or("the unit note's carrier did not prove — nothing was requested")?;
    if leaf4_to_bytes(cm)[..] != note[..32] {
        return Err("refusing: the unit note is not its carrier's — nothing was requested".into());
    }
    let (clue, reservation) = fresh_self_note_clue(&loc_sk, &note)?;
    let base = usdmd_node::peg::deposit_id_for_reserve_address(reserve_address);
    let claim = usdmd_node::unit_open_tx::UnitClaim { base_deposit_id: base, terms, unit_cm: leaf4_to_bytes(cm) };
    let part = usdmd_node::unit_open_tx::UnitPart { claim, unit_note: note.to_vec(), unit_clue: clue, unit_carrier: carrier };
    if !part.verifies() {
        return Err("refusing: the unit half does not verify against itself — nothing was requested".into());
    }
    reservation.commit(claim.deposit_id());
    let bytes = postcard::to_allocvec(&part).map_err(|e| format!("the unit half does not encode: {e}"))?;
    Ok((UnitSwap { k, l, part: bytes, opening, close_nf: None }, part))
}

/// ⭐ OPEN — a deposit address whose mint opens one unit of size `l` at band `k`.
pub(crate) fn borrow_open_blocking(l: u8, k: u8, reviewed: serde_json::Value) -> Result<serde_json::Value, String> {
    let b = unit_book()?;
    let (price, scale) = book_price(&b)?;
    let top = du::band_of_price(price).ok_or("Bitcoin is priced under the lowest band — no unit can open")?;
    if usize::from(k) > top {
        return Err("this band's floor is above Bitcoin's price: the unit would be liquidated at once — pick a lower band".into());
    }
    let deposit = reviewed_borrow_offer(l, k, scale, &reviewed)?;
    let u = du::UNIT_ATOMIC.get(usize::from(l)).copied().ok_or("no such unit size")?;
    let swap = buy_swap_inner("BTC".to_string(), u as f64 / 1e8, false)?;
    let swap_id = swap["swap_id"].as_str().ok_or("the deposit record has no id")?.to_string();
    let reserve_address = swap["deposit_address"]
        .as_str()
        .filter(|a| !a.is_empty())
        .ok_or("the reserve has no deposit address yet (the custody quorum is still forming) — nothing was requested")?
        .to_string();
    let (unit, _part) = fresh_unit_half(&b, l, k, &reserve_address)?;
    let mut list = read_swaps();
    let idx = list.iter().position(|s| s.swap_id == swap_id).ok_or("the deposit record vanished")?;
    list[idx].unit = Some(unit);
    write_swaps(&list);
    Ok(serde_json::json!({
        "swap_id": swap_id,
        "deposit_address": reserve_address,
        "offer": reviewed, "deposit_btc": deposit as f64 / 1e8,
        "usdm": u as f64 / 1e8,
        "liquidation_usd": du::band_price_word(usize::from(k)) as f64 / scale as f64,
    }))
}

/// The unit half a mint poll must carry for swap `idx`: the stored one while the day and the band's epoch still match the
/// chain, else a fresh one (a unit is dated exactly at the fold; the deposit and its address are unchanged).
pub(crate) fn current_unit_half(list: &mut [SwapRec], idx: usize) -> Result<Option<usdmd_node::unit_open_tx::UnitPart>, String> {
    let Some(unit) = list[idx].unit.clone() else { return Ok(None) };
    let part: usdmd_node::unit_open_tx::UnitPart = postcard::from_bytes(&unit.part).map_err(|e| format!("the stored unit half does not decode: {e}"))?;
    let b = unit_book()?;
    if part.claim.terms.day == book_day(&b)? && part.claim.terms.epoch == band_epoch(&b, usize::from(unit.k))? {
        return Ok(Some(part));
    }
    let reserve_address = list[idx].deposit_address.clone();
    let (fresh, part) = fresh_unit_half(&b, unit.l, unit.k, &reserve_address)?;
    list[idx].unit = Some(fresh);
    list[idx].mint_note = None; // the mint request names the unit's deposit id: a fresh poll seals its note again
    list[idx].mint_clue = None;
    list[idx].mint_slot_tag = None; // MINT-CLAIM: the tag is derived with the clue, never kept apart from it
    list[idx].mint_claim_d = None;
    write_swaps(list);
    Ok(Some(part))
}

// Only the USDm leg pays a network fee. Preserve all units across the
// WebView boundary and check the same terms after native approval.
fn repayment_quote(principal: u64, debt: u64, fee: u64, collateral: u64) -> Result<(serde_json::Value, u64), String> {
    if principal == 0 || debt < principal || collateral == 0 {
        return Err("loan amounts unavailable".into());
    }
    let total = debt.checked_add(fee).ok_or("the debt and fee do not fit")?;
    Ok((serde_json::json!({
        "principal_atomic": principal.to_string(),
        "debt_atomic": debt.to_string(),
        "fee_atomic": fee.to_string(),
        "collateral_sats": collateral.to_string(),
    }), total))
}

fn reviewed_repayment(quote: (serde_json::Value, u64), reviewed: &serde_json::Value) -> Result<u64, String> {
    if quote.0 != *reviewed {
        return Err("repayment terms changed. Review this loan again. Nothing was submitted".into());
    }
    Ok(quote.1)
}

#[cfg(test)]
#[test]
fn repayment_keeps_every_unit_and_rejects_changed_terms() {
    let debt = 9_007_199_254_740_993;
    let quote = repayment_quote(debt - 1, debt, 100_000, 1_234_567).unwrap();
    let shown = &quote.0;
    assert_eq!(shown["debt_atomic"], "9007199254740993");
    assert_eq!(reviewed_repayment(quote.clone(), shown).unwrap(), debt + 100_000);
    for field in ["principal_atomic", "debt_atomic", "fee_atomic", "collateral_sats"] {
        let mut changed = shown.clone();
        changed[field] = (shown[field].as_str().unwrap().parse::<u64>().unwrap() + 1).to_string().into();
        assert!(reviewed_repayment(quote.clone(), &changed).is_err());
    }
    assert!(repayment_quote(1, u64::MAX, 100_000, 1).is_err());
    assert!(repayment_quote(2, 1, 100_000, 1).is_err());
    assert!(repayment_quote(1, 1, 100_000, 0).is_err());
}

/// ⭐ POSITIONS — each unit this wallet opened: its debt today, its collateral, the price at which it is liquidated and how
/// far Bitcoin is from it (A4: a warning under 15 %).
pub(crate) fn borrow_positions_blocking() -> Result<serde_json::Value, String> {
    let b = unit_book()?;
    let (price, scale) = book_price(&b)?;
    let usd = price as f64 / scale as f64;
    let today = book_day(&b)?;
    let mut out = Vec::new();
    for s in read_swaps() {
        let Some(unit) = s.unit.as_ref() else { continue };
        let Ok(part) = postcard::from_bytes::<usdmd_node::unit_open_tx::UnitPart>(&unit.part) else { continue };
        let t = part.claim.terms;
        let Some(ua) = t.unit_atomic() else { continue };
        let liquidated = s.status == "minted" && band_epoch(&b, usize::from(t.k))? > t.epoch;
        let floor = du::band_price_word(usize::from(t.k)) as f64 / scale as f64;
        let drop = (1.0 - floor / usd) * 100.0;
        let status = if unit.close_nf.is_some() {
            "closing"
        } else if liquidated {
            "liquidated"
        } else {
            s.status.as_str()
        };
        let debt = debt_on(&t, today)?;
        let collateral = du::collateral_sats(usize::from(t.l), usize::from(t.k));
        let repayment = u64::try_from(ua).ok().zip(u64::try_from(collateral).ok())
            .and_then(|(u, sats)| repayment_quote(u, debt, wr::PROTOCOL_FEE_ATOMIC, sats).ok())
            .map(|(quote, _)| quote);
        out.push(serde_json::json!({
            "swap_id": s.swap_id,
            "status": status,
            "repayment": repayment,
            "usdm": ua as f64 / 1e8,
            "debt_usdm": debt as f64 / 1e8,
            "collateral_btc": collateral as f64 / 1e8,
            "liquidation_usd": floor,
            "drop_pct": drop,
            "warning": !liquidated && drop < 15.0,
            "deposit_address": s.deposit_address,
        }));
    }
    Ok(serde_json::json!({ "usd_per_btc": usd, "positions": out }))
}

/// ⭐ CLOSE — burn the unit note and its debt under one Bitcoin ticket to `payout_to`; custody returns the collateral.
pub(crate) fn borrow_close_blocking(swap_id: String, payout_to: String, reviewed: serde_json::Value) -> Result<serde_json::Value, String> {
    let payout_to = payout_to.trim().to_string();
    if payout_to.is_empty() {
        return Err("enter the Bitcoin address your collateral returns to".into());
    }
    let mut list = read_swaps();
    let idx = list.iter().position(|s| s.swap_id == swap_id).ok_or("no such borrow")?;
    if list[idx].status != "minted" || list.iter().filter(|s| s.swap_id == swap_id).count() != 1 {
        return Err("cannot identify one open loan to repay".into());
    }
    let unit = list[idx].unit.clone().ok_or("this deposit opened no unit")?;
    if unit.close_nf.is_some() {
        return Err("this unit's close is already on its way".into());
    }
    let part: usdmd_node::unit_open_tx::UnitPart = postcard::from_bytes(&unit.part).map_err(|e| format!("the stored unit half does not decode: {e}"))?;
    let terms = part.claim.terms;
    let u = u64::try_from(terms.unit_atomic().ok_or("no such unit")?).map_err(|_| "the unit does not fit")?;
    let b = unit_book()?;
    let today = book_day(&b)?;
    if band_epoch(&b, usize::from(terms.k))? > terms.epoch {
        return Err("this unit's band was liquidated: its Bitcoin repaid the debt and there is nothing to close (you keep the USDm)".into());
    }
    let debt = debt_on(&terms, today)?;
    let collateral = u64::try_from(du::collateral_sats(usize::from(terms.l), usize::from(terms.k))).map_err(|_| "the collateral does not fit")?;
    let fee = wr::PROTOCOL_FEE_ATOMIC;
    let total = reviewed_repayment(repayment_quote(u, debt, fee, collateral)?, &reviewed)?;
    let (my_ek, loc_sk, out_sk, keys) = {
        let g = locked(&WALLET);
        let w = g.as_ref().ok_or_else(|| "no wallet open".to_string())?;
        (w.scan_ek.clone(), w.loc_sk, w.out_sk, w.note_keys())
    };
    // the unit note this wallet holds, and a USDm note that covers the debt and the network fee
    // ⭐ RELAYED-INPUT-HOLD (lane eco, 2026-12-07): the USDm note is chosen by the one spendable rule (`pot_buy_pick`, DB-305), so
    // the close never builds on a note the wallet spent, a remainder in flight, an order's or a self-claim's input, a note another
    // spend is building or another relayed request's input; both inputs are this close's while it builds (A-F263) and, once
    // relayed, while the wallet keeps re-sending it (`relayed_keep`'s inputs). MEASURED why (READ): the debt note was chosen from
    // every owned USDm note and nothing held either input after the relay.
    let (unit_in, debt_in) = {
        let held = locked(&PROVEN_SPENT).clone();
        let s = locked(&SCAN);
        let st = s.as_ref().ok_or("the wallet has not scanned yet")?;
        let unit_in = st
            .owned
            .iter()
            .find(|n| n.note.len() >= 32 && n.note[..32] == part.claim.unit_cm[..])
            .map(|n| (n.amount, n.seed, n.nf))
            .ok_or("this wallet does not hold the unit's note yet (it arrives when the deposit mints)")?;
        let debt_in = pot_buy_pick(st, &held, total)
            .map_err(|_| "no single USDm note spendable now covers the debt and the network fee — nothing was spent".to_string())?;
        (unit_in, debt_in)
    };
    let (unit_amount, unit_seed, unit_held_nf) = unit_in;
    let (value_in, in_seed, in_note, debt_held_nf) = debt_in;
    let _building = reserve_building_inputs(&[(unit_amount, unit_seed), (value_in, in_seed)])?;
    let unit_owner = keys.owner(unit_seed);
    let unit_nf = pq_spend::note_nullifier_asset(u, &unit_owner, terms.tag());
    let in_owner = keys.owner(in_seed);
    let input_nf = pq_spend::note_nullifier_asset(value_in, &in_owner, [0, 0, 0]);
    // ⭐ PERFECT-CHAIN B4: the ONE epoch the close states, read before either burn proves: both legs publish their notes' TAGS
    // for it, and the ticket and the debt burn bind the unit's tag (the value every node and custodian reads)
    let unit_leaf = wr::asset_note_cm(u, terms.tag(), unit_owner.opening());
    let debt_leaf = wr::asset_note_cm(value_in, [0, 0, 0], in_owner.opening());
    let (unf_in, dnf_in) = (pq_spend::cm_bytes_to_leaf(&unit_nf), pq_spend::cm_bytes_to_leaf(&input_nf));
    let tag_epoch = object_spend_epoch(&[(unf_in, unit_leaf), (dnf_in, debt_leaf)], "unit close")?;
    let unit_tag = leaf4_to_bytes(wr::epoch_tag_keyed(&unf_in, tag_epoch, &unit_owner.seed)); // ⭐ U1g'
    // the ticket over the unit note's tag (the node seals one share per custodian); the close clue tells this wallet's own node the
    // key it keeps is a close's, owed while any ladder piece is (A-F348)
    let (rc, parts_hex, _leg_blind) = cashout_ticket_for(&unit_tag, &payout_to, 0, collateral, usdmd_node::unit_close_tx::UNIT_CLOSE_CLUE)?;
    let ticket: usdmd_node::peg_out_tx::TicketParts =
        postcard::from_bytes(&hex::decode(&parts_hex).map_err(|e| format!("ticket hex: {e}"))?).map_err(|e| format!("the node's ticket does not decode: {e}"))?;
    // 1) the unit note dies: U of its tag into the output bound to this close, zero change
    let opening = usdmd_node::unit_close_tx::unit_burn_opening(&terms, &rc);
    let ulc_blind = wr::fresh_lc_blind().ok_or("no entropy for the cross-bind blind — nothing was spent")?;
    let aw = wr::AssetSpendValidityWitness {
        value_in: u,
        owner: unit_owner,
        value_out: u,
        fee: 0,
        lc_blind: ulc_blind,
        out0_value: u,
        out0_opening: opening,
        out1_value: 0,
        out1_opening: opening,
        asset: terms.tag(),
        epoch: tag_epoch,
    };
    let (unit_burn_carrier, _ucms, unf, ulc) = wr::prove_asset_bond_validity_carrier_bytes(&aw, u).ok_or("the unit burn did not prove — nothing was spent")?;
    if leaf4_to_bytes(unf) != unit_tag {
        return Err("refusing: the unit burn's nullifier is not the ticket's — nothing was spent".into());
    }
    let unit_cm_in = leaf4_to_bytes(unit_leaf);
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
    let (umem, utip) = membership_bind_for(&agent, &unit_cm_in, unf_in, ulc_blind).ok_or("the unit note's membership cannot be proved yet — nothing was spent")?;
    // 2) the debt burn: `debt` USDm into the output bound to this close and the unit's nullifier, change back to this wallet
    let change = value_in - fee - debt;
    // ⭐ A-F201-CLASS (lane o1, 2026-12-02): from the one slot-aware door (decided: a dense `chg` index as before; undecided: the input's
    // own input-owned locator, which a seed-only restore probes), so a restored install closes its loan at once
    let (locs, reservation) = self_note_locators(usize::from(change > 0), &[input_nf])?;
    let my_dk = own_scan_dk()?;
    let l_change = locs.into_iter().next();
    let (change_note, change_opening) = match &l_change {
        Some((d, j)) => pq::seal_change_with_record(&my_ek, &keys.spk, &in_note, &my_dk, change, &out_sk, &input_nf, d, *j),
        None => pq::seal_note_full_asset(&my_ek, &keys.spk, 0, [0, 0, 0]),
    }
    .ok_or("could not seal the change — nothing was spent")?;
    let dlc_blind = wr::fresh_lc_blind().ok_or("no entropy for the cross-bind blind — nothing was spent")?;
    let w = wr::SpendValidityWitness {
        value_in,
        owner: in_owner,
        value_out: value_in - fee,
        fee,
        lc_blind: dlc_blind,
        out0_value: debt,
        out0_opening: usdmd_node::unit_close_tx::debt_burn_opening(&terms, &rc, &unit_tag),
        out1_value: change,
        out1_opening: change_opening,
    };
    let (debt_burn_carrier, cms, dnf, dlc) = wr::prove_bond_validity_carrier_with_commit_bytes(&w, debt, tag_epoch).ok_or("the debt burn did not prove — nothing was spent")?;
    if !wr::tag_is_of(&dnf, &dnf_in, tag_epoch) || change_note[..32] != leaf4_to_bytes(cms[1])[..] {
        return Err("refusing: the debt burn's nullifier or change is not this close's — nothing was spent".into());
    }
    let cm_in = leaf4_to_bytes(debt_leaf);
    let (dmem, dtip) = membership_bind_for(&agent, &cm_in, dnf_in, dlc_blind).ok_or("the USDm note's membership cannot be proved yet — nothing was spent")?;
    let change_cm = leaf4_to_bytes(cms[1]);
    let recs = self_note_clue_records_at(&loc_sk, &[change_cm], &[l_change]);
    let change_clue = recs.get(34..).filter(|c| !c.is_empty()).map(<[u8]>::to_vec).ok_or("the change's clue could not be derived — nothing was spent")?;
    let z = [0; usdm_decider::poseidon2_compress::DIGEST_LANES];
    let req = usdmd_node::unit_close_tx::UnitCloseTx {
        terms,
        unit_nullifier: unit_tag,
        unit_leaf_commit: leaf4_to_bytes(ulc),
        unit_burn_carrier,
        unit_membership_carrier: hex::decode(&umem).map_err(|e| format!("member leg hex: {e}"))?,
        unit_membership_tip: hex::decode(&utip).map_err(|e| format!("member tip hex: {e}"))?,
        debt_atomic: debt,
        debt_nullifier: leaf4_to_bytes(dnf),
        debt_leaf_commit: leaf4_to_bytes(dlc),
        debt_burn_carrier,
        debt_membership_carrier: hex::decode(&dmem).map_err(|e| format!("member leg hex: {e}"))?,
        debt_membership_tip: hex::decode(&dtip).map_err(|e| format!("member tip hex: {e}"))?,
        change_note: change_note.to_vec(),
        change_clue,
        ticket,
        redeem_commit: rc,
        new_minted_commit: z,
        new_reserve_commit: z,
        retire_leg: Vec::new(),
        release_leg: Vec::new(),
        attestors: Vec::new(),
        tag_epoch,
    };
    if !req.carriers_verify() {
        return Err("refusing: the close does not verify against its own burns — nothing was spent".into());
    }
    let reply: serde_json::Value = agent
        .post(&format!("{}/unit_close", node_url()))
        .send_json(serde_json::json!({
            "request_hex": hex::encode(req.encode().ok_or("the close does not encode")?),
            // A-F114: both burns' absence wrappers, unit then debt (the order the node reads the close's legs); the node
            // relays them to the custodian that publishes (empty before the network upgrade)
            "canon_absence_hex": object_canon_hex(&[(unf_in, unit_leaf, ulc_blind), (dnf_in, debt_leaf, dlc_blind)], "unit close", tag_epoch)?,
        }))
        .map_err(|e| format!("the node refused the close: {}", node_refusal(e)))
        .and_then(|r| r.into_json().map_err(|e| format!("close reply json: {e}")))?;
    if reply.get("relayed").and_then(|v| v.as_bool()) != Some(true) {
        return Err(match reply.get("reason").and_then(|v| v.as_str()) {
            Some(why) => format!("the node did not relay the close: {why}"),
            None => "the node did not relay the close".to_string(),
        });
    }
    reservation.commit(input_nf);
    list[idx].unit = Some(UnitSwap { close_nf: Some(unit_tag), ..unit });
    write_swaps(&list);
    // A-F114: kept so both burns' fresh wrappers are re-sent while custody gathers (`relayed_send_again`)
    relayed_keep(
        "/unit_close",
        &hex::encode(req.encode().ok_or("the close does not encode")?),
        &[(unf_in, unit_leaf, ulc_blind), (dnf_in, debt_leaf, dlc_blind)],
        tag_epoch,
        &[unit_held_nf, debt_held_nf],
    );
    Ok(serde_json::json!({
        "relayed": true,
        "swap_id": swap_id, "payout_to": payout_to,
        "repayment": reviewed, "input_atomic": value_in.to_string(), "change_atomic": change.to_string(),
        "debt_usdm": debt as f64 / 1e8,
        "interest_usdm": (debt - u) as f64 / 1e8,
        "collateral_btc": collateral as f64 / 1e8,
    }))
}

/// The default band: the highest of `lowest..=top` whose floor leaves Bitcoin at least 30 % of room to fall from `usd` (the
/// lowest offered if none does) — a protection on by default (ADOPTABLE A4), pinned in `a4_protection_tests`.
pub(crate) fn conservative_band(lowest: usize, top: usize, usd: f64, scale: u128) -> usize {
    match (lowest..=top).rev().find(|k| du::band_price_word(*k) as f64 / scale as f64 <= usd * 0.7) {
        Some(k) => k,
        None => lowest,
    }
}
