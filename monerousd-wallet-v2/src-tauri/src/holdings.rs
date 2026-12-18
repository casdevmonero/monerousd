// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐⭐ NATIVE HOLDINGS — H1: BITCOIN THE PERSON HOLDS, SELF-CUSTODIALLY (AGENTS.md §1 TRUE NORTH STAR; user 2026-11-28: "someone
//! could simply deposit btc and hold it non custodially … Simply depositing and holding crypto in our wallet requires no 150% usdm
//! fee. The held assets must show up in the wallet with their exact correct logos and prices and be spendable";
//! docs/NATIVE-ASSETS-CEX-OBSOLETE-DEEP-AUDIT-20261128.md N1).
//!
//! WHAT THIS IS. The wallet's built-in Bitcoin vault (§BR-6: a single-key BIP-86 taproot output per index, its secret
//! `blake3("MUSD/btc-vault/v1", phrase ‖ index)`, `lib.rs::vault_keys_at`) was only ever a destination — cash-outs, reclaims, the
//! mixer and Auto-OPSEC sells paid into it, and nothing showed or spent it (audit N1). Here it becomes a HOLDING: the person
//! receives Bitcoin to a vault address, sees what the vault holds in BTC and dollars, and sends it on Bitcoin with a key-path
//! spend this wallet signs. Nothing is minted, no USDm is involved, no collateral is asked: the coin stays on its own chain under
//! the person's own key, and the only charge is Bitcoin's own network fee.
//!
//! BORROWED: BIP-44's gap limit (a restored wallet scans until [`GAP`] unused addresses in a row), BIP-86 key-path spends,
//! Bitcoin Core's coin selection shape (largest first, change to a fresh address, a change below dust goes to the fee).
//!
//! WHICH ADDRESSES ARE READ. Every vault index the wallet ever drew (plans, mixes, sells, reclaims: `vault_next_index`) plus the
//! receive indexes issued here, plus a gap of [`GAP`] past the highest, so a restore from the 24 words finds every coin. The
//! wallet asks ONLY its own node (`/btc_deposit_coin`, the reader the mixer already uses), which reads Bitcoin through its own
//! source (Bitcoin Core on this machine, or onion explorers over Tor — never a clearnet host: `btc_watch::btc_source`).
//! DIGITAL-CASH-PRIVACY-REVIEWED: these are Bitcoin addresses on Bitcoin's public chain, read by the person's own node; nothing
//! of the cash layer is linked to them (no note, nullifier or MonerousD address travels with the read).
//! LOCAL-STORAGE-REQUIRED: `holdings-btc.json` keeps the receive indexes issued (a few integers, f(addresses this wallet showed))
//! and the coins this wallet spent that its node still reports; both are rebuilt by the gap scan, so a lost file loses nothing.
//! bound: at most (highest index drawn + 1 + GAP) reads of the wallet's own node a refresh — f(the person's own addresses), a
//! constant in nodes, width, height and throughput (a wallet never slows as the chain grows).
//! AI RESISTANT: (c) the person's own key, on Bitcoin; the spend is checked by Bitcoin itself. A page cannot make it pay: every
//! send is behind the wallet's own approval (`off_ui_thread_approved!`), which names the amount, the address and the fee.
//! CLASSICAL-CRYPTO-EXEMPT: Bitcoin's own curve (BIP-340 signatures), spent on Bitcoin — the outside endpoint (AGENTS.md §2
//! pillar 2: an outside chain's own signature); nothing of the base layer rests on it.

use super::*;
use usdmd_node::btc_tx as bt;

fn holding_owner() -> Result<String, String> {
    open_wallet_short().ok_or_else(|| "Open a wallet before reading native balances.".into())
}

// Check the selected wallet on both sides of a slow native read. Keep integer
// balances exact through the webview, including wei above JavaScript's safe range.
pub(super) fn exact_holding(owner: &str, available: u128, unit: u128, mut display: serde_json::Value) -> Result<serde_json::Value, String> {
    if holding_owner()? != owner {
        return Err("The wallet changed while reading this balance. Refresh the holding.".into());
    }
    let fields = display.as_object_mut().ok_or("Missing native balance details.")?;
    fields.insert("spendable_atomic".into(), available.to_string().into());
    fields.insert("atomic_unit".into(), unit.to_string().into());
    Ok(display)
}

/// BIP-44's gap limit: a restore scans this many unused vault addresses past the highest one it knows.
const GAP: u32 = 20;
/// Bitcoin Core's dust threshold for a taproot output: change below it goes to the fee instead.
const DUST_SATS: u64 = 330;
/// One BIP-125 replaceable sequence, as Bitcoin Core sends by default.
const SEQ_RBF: u32 = 0xffff_fffd;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct BtcHoldingFile {
    /// vault indexes issued as receive addresses on the Holdings screen
    #[serde(default)]
    issued: Vec<u32>,
    /// coins (txid display hex, vout) this wallet spent; dropped once the node stops reporting them
    #[serde(default)]
    spent: Vec<(String, u32)>,
}

fn file_path() -> std::path::PathBuf {
    wallet_file("holdings-btc.json")
}
fn read_file(path: &std::path::Path) -> Result<BtcHoldingFile, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "Cannot decode the Bitcoin holding record.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BtcHoldingFile::default()),
        Err(e) => Err(format!("Cannot read the Bitcoin holding record: {e}")),
    }
}

/// The highest receive index issued here (so the vault's other users never draw it again: `vault_next_index` reads it).
pub(crate) fn max_issued() -> Option<u32> {
    read_file(&file_path()).ok()?.issued.iter().copied().max()
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(12)).build()
}

/// What the wallet's own node sees at `address`: (txid display hex, vout, sats, confirmations).
fn coins_at(address: &str) -> Result<Option<(bool, Vec<(String, u32, u64, u64)>)>, String> {
    let v: serde_json::Value = agent()
        .post(&format!("{}/btc_deposit_coin", node_url()))
        .send_json(serde_json::json!({ "address": address }))
        .map_err(|e| format!("your node's Bitcoin reader: {}", node_refusal(e)))?
        .into_json()
        .map_err(|e| format!("your node's Bitcoin reader: {e}"))?;
    bitcoin_discovery(&v)
}

// Address discovery has a different question from spendability. A past
// payment can extend the search, but only current outputs can fund a send.
fn bitcoin_discovery(v: &serde_json::Value) -> Result<Option<(bool, Vec<(String, u32, u64, u64)>)>, String> {
    let Some(coins) = bitcoin_rows(v)? else { return Ok(None) };
    let used = match v.get("activity_seen") {
        None => false,
        Some(flag) => flag.as_bool().ok_or("Invalid Bitcoin discovery observation.")?,
    };
    Ok(Some((used || !coins.is_empty(), coins)))
}

#[test]
fn spent_address_extends_the_scan_without_restoring_the_old_balance() {
    let mut row = serde_json::json!({"status":"OK","observed":true,"activity_seen":true,"coins":[]});
    assert_eq!(bitcoin_discovery(&row), Ok(Some((true, vec![]))));
    row["observed"] = false.into();
    assert_eq!(bitcoin_discovery(&row), Ok(None));
    row["observed"] = true.into();
    row["activity_seen"] = "stale".into();
    assert!(bitcoin_discovery(&row).is_err());
}

/// Reject the whole reply when any row is incomplete. A partial list would
/// erase pending spends and count a used address toward the restore gap.
fn bitcoin_rows(v: &serde_json::Value) -> Result<Option<Vec<(String, u32, u64, u64)>>, String> {
    let error = "The Bitcoin reader returned incomplete coin data.";
    if v["status"] != "OK" { return Err(error.into()); }
    let rows = v["coins"].as_array().ok_or(error)?;
    match v["observed"].as_bool() {
        Some(false) if rows.is_empty() => return Ok(None),
        Some(true) => (),
        Some(false) => return Err(error.into()),
        None => return Err("The local node did not report whether Bitcoin was scanned. Check the node version.".into()),
    }
    rows.iter().map(|c| {
        let tx = c["txid"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).ok_or(error)?;
        let index = u32::try_from(c["vout"].as_u64().ok_or(error)?).map_err(|_| error)?;
        Ok((tx.to_ascii_lowercase(), index, c["value_sats"].as_u64().ok_or(error)?, c["confirmations"].as_u64().ok_or(error)?))
    }).collect::<Result<Vec<_>, String>>().map(Some)
}

/// One coin the vault holds.
#[derive(Clone, Debug)]
struct VaultCoin {
    index: u32,
    txid: String,
    vout: u32,
    sats: u64,
    confs: u64,
}

/// A refresh is valid only against the wallet file it started with. Never
/// hold the writer across an address scan. A newer payment or address
/// invalidates the scan, including the coin selection and its gap count.
struct VaultScan {
    path: std::path::PathBuf,
    start: BtcHoldingFile,
    coins: Vec<VaultCoin>,
    next_free: u32,
    last_used: bool,
    still_reported: Vec<(String, u32)>,
}

impl VaultScan {
    fn check_current(&self, selected: &std::path::Path) -> Result<(), String> {
        if selected != self.path || read_file(&self.path)? != self.start {
            return Err("The Bitcoin wallet changed during the scan. Refresh the holding.".into());
        }
        Ok(())
    }

    fn writer(&self) -> Result<std::fs::File, String> {
        let guard = wallet_record::writer(&self.path)?;
        self.check_current(&file_path())?;
        Ok(guard)
    }

    /// Reuse only the last unused receive address. Change always gets a
    /// fresh index. The caller keeps the same writer through publication.
    fn receive_index(&mut self, fresh: bool) -> Result<u32, String> {
        let mut updated = self.start.clone();
        if !fresh { updated.spent.clone_from(&self.still_reported); }
        let last = updated.issued.iter().copied().max();
        let i = match last {
            Some(i) if !fresh && !self.last_used => i,
            _ => {
                let i = self.next_free.max(vault_next_index(&read_cashouts()));
                updated.issued.push(i);
                i
            }
        };
        if updated != self.start {
            self.save(&updated)?;
            self.start = updated;
        }
        Ok(i)
    }

    fn save(&self, updated: &BtcHoldingFile) -> Result<(), String> {
        wallet_record::replace_locked(&self.path, &serde_json::to_vec(updated).map_err(|e| e.to_string())?)
    }
}

fn vault_coins() -> Result<VaultScan, String> {
    let owner = holding_owner()?;
    let path = file_path();
    let f = read_file(&path)?;
    let last = f.issued.iter().copied().max();
    let mut last_used = false;
    let mut seen = HashSet::new();
    let mut total = 0u64;
    let upper = vault_next_index(&read_cashouts()).max(last.map_or(0, |i| i.saturating_add(1)));
    let mut coins = Vec::new();
    let mut still_reported = Vec::new();
    // Register the entire lookahead in one pass even on a cold node. An
    // unanswered read bounds work this pass but can never certify a gap.
    let mut pending = false;
    let (mut idx, mut lookahead, mut highest_used) = (0u32, 0u32, None::<u32>);
    // When this scan will issue an address, cover its gap now. Otherwise
    // the very next balance or quote would encounter a new cold address.
    while idx < upper || lookahead < GAP + u32::from(last.is_none() || last_used) {
        if owner != holding_owner()? { return Err("Bitcoin wallet changed during the scan.".into()); }
        let (_, _, addr) = vault_keys_at(idx)?;
        if owner != holding_owner()? { return Err("Bitcoin wallet changed during the scan.".into()); }
        let (used, here) = coins_at(&addr)?.unwrap_or_else(|| {
            pending = true;
            (false, Vec::new())
        });
        if !used {
            if idx >= upper {
                lookahead += 1;
            }
        } else {
            lookahead = 0;
            highest_used = Some(idx);
            last_used |= Some(idx) == last;
            for (txid, vout, sats, confs) in here {
                if !seen.insert((txid.clone(), vout)) {
                    return Err("The Bitcoin reader returned a duplicate output.".into());
                }
                total = total.checked_add(sats).filter(|n| *n <= 2_100_000_000_000_000).ok_or("Invalid Bitcoin total.")?;
                if f.spent.iter().any(|(t, v)| t.eq_ignore_ascii_case(&txid) && *v == vout) {
                    still_reported.push((txid, vout));
                } else {
                    coins.push(VaultCoin { index: idx, txid, vout, sats, confs });
                }
            }
        }
        idx = idx.checked_add(1).ok_or("Bitcoin address index exhausted.")?;
    }
    if pending { return Err("The node is still scanning Bitcoin addresses.".into()); }
    let scan = VaultScan { path, start: f, coins, next_free: highest_used.map_or(0, |h| h + 1).max(upper), last_used, still_reported };
    scan.check_current(&file_path())?;
    Ok(scan)
}

#[test]
fn bitcoin_refresh_respects_later_submissions_and_wallet_switches() {
    let dir = std::env::temp_dir().join(format!("holding-refresh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("isolated store");
    let path = dir.join("first.json");
    let scan = VaultScan {
        path: path.clone(), start: BtcHoldingFile::default(), coins: vec![], next_free: 0,
        last_used: false, still_reported: vec![],
    };
    assert!(scan.check_current(&path).is_ok());
    assert!(scan.check_current(&dir.join("second.json")).is_err());
    let lock = wallet_record::writer(&path).expect("publisher");
    assert!(wallet_record::writer(&path).is_err());
    let payment = BtcHoldingFile { spent: vec![("ab".repeat(32), 1)], issued: vec![5] };
    scan.save(&payment).expect("save payment");
    drop(lock);
    assert!(scan.check_current(&path).is_err());
    assert_eq!(read_file(&path).expect("read payment"), payment);
    std::fs::write(&path, b"{").expect("incomplete record");
    assert!(read_file(&path).is_err());
    assert!(scan.check_current(&path).is_err());
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn bitcoin_scan_distinguishes_empty_from_incomplete() {
    let valid = serde_json::json!({"txid":"AB".repeat(32),"vout":1,"value_sats":9,"confirmations":0});
    assert_eq!(bitcoin_rows(&serde_json::json!({"status":"OK","observed":true,"coins":[valid]})),
        Ok(Some(vec![("ab".repeat(32),1,9,0)])));
    assert_eq!(bitcoin_rows(&serde_json::json!({"status":"OK","observed":true,"coins":[]})), Ok(Some(vec![])));
    assert_eq!(bitcoin_rows(&serde_json::json!({"status":"OK","observed":false,"coins":[]})), Ok(None));
    assert!(bitcoin_rows(&serde_json::json!({"status":"OK","observed":false,"coins":[valid]})).is_err());
    assert!(bitcoin_rows(&serde_json::json!({"status":"OK","coins":[]})).is_err());
    for key in ["txid", "vout", "value_sats", "confirmations"] {
        let mut incomplete = valid.clone();
        incomplete[key] = serde_json::Value::Null;
        assert!(bitcoin_rows(&serde_json::json!({"status":"OK","observed":true,"coins":[valid,incomplete]})).is_err());
    }
    assert!(bitcoin_rows(&serde_json::json!({"status":"ERR","observed":true,"coins":[]})).is_err());
}

fn btc_usd() -> Option<f64> {
    wallet_asset_price_blocking("BTC".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE BITCOIN HOLDING — what the vault holds (confirmed and arriving), its dollars at the chain's own BTC price mark, and an
/// address to receive more.
pub(crate) fn btc_holding_blocking(swap_id: Option<String>) -> Result<serde_json::Value, String> {
    let owner = holding_owner()?;
    let mut scan = vault_coins()?;
    let ri = {
        let _writer = scan.writer()?;
        scan.receive_index(false)?
    };
    let coins = &scan.coins;
    let confirmed: u64 = coins.iter().filter(|c| c.confs >= 1).map(|c| c.sats).sum();
    let arriving: u64 = coins.iter().filter(|c| c.confs == 0).map(|c| c.sats).sum();
    let (_, _, receive) = vault_keys_at(ri)?;
    let usd = btc_usd();
    let delivery = swap_id.as_deref().and_then(|id| {
        let mut seen = std::collections::HashSet::new();
        defi_buy::vault_delivery(id, |r| {
            if crate::vault_address_at(r.index).ok()? != r.address { return None; }
            let mut matches = coins.iter().filter(|c| c.index == r.index);
            let c = matches.next()?;
            if c.confs == 0 || matches.next().is_some() || !seen.insert((&c.txid, c.vout)) { return None; }
            Some(c.sats)
        })
    });
    scan.check_current(&file_path())?;
    exact_holding(&owner, confirmed as u128, 100_000_000, serde_json::json!({
        "pool_delivery": delivery,
        "coin": "BTC",
        "name": "Bitcoin",
        "sats": confirmed + arriving,
        "spendable_sats": confirmed,
        "arriving_sats": arriving,
        "btc": (confirmed + arriving) as f64 / 1e8,
        "spendable_btc": confirmed as f64 / 1e8,
        "coins": coins.len(),
        "receive_address": receive,
        "usd_per_btc": usd,
        "usd": usd.map(|u| u * (confirmed + arriving) as f64 / 1e8),
        "network": format!("{:?}", usdmd_node::bridge::btc_net()),
    }))
}

/// The plan of one send: the coins it spends, what goes where, and the fee at the node's Bitcoin fee rate.
struct SendPlan {
    picked: Vec<VaultCoin>,
    scan: VaultScan,
    to_spk: Vec<u8>,
    send: u64,
    change: u64,
    fee: u64,
    rate: u64,
}

fn fee_rate() -> Result<u64, String> {
    let v: serde_json::Value = agent()
        .get(&format!("{}/btc_cashout_fee_quote", node_url()))
        .call()
        .map_err(|e| format!("Bitcoin fee rate: {}", node_refusal(e)))?
        .into_json()
        .map_err(|e| format!("Bitcoin fee rate: {e}"))?;
    v["fee_rate_sat_vb"].as_u64().filter(|r| *r > 0).ok_or_else(|| "your node has no Bitcoin fee rate right now (its Bitcoin source has not answered) — nothing was sent".to_string())
}

/// BIP-341 key-path inputs weigh 41 base bytes plus a 66-byte witness.
/// Use the actual recipient script and include a change output only when
/// one will be paid. Counts above 252 use Bitcoin's longer CompactSize.
fn transfer_fee(inputs: usize, script_bytes: usize, change: bool, rate: u64) -> Result<u64, String> {
    let n = u64::try_from(inputs).map_err(|e| e.to_string())?;
    if n == 0 || rate == 0 || script_bytes == 0 || script_bytes > bt::SCRIPT_PUBKEY_MAX {
        return Err("Invalid Bitcoin payment size or fee rate.".into());
    }
    let mut count = Vec::with_capacity(9);
    bt::compact_size(n, &mut count);
    // Version + lock time + input count + output count + outputs. The
    // two witness marker bytes each count for one unit of weight.
    let fixed = 8 + count.len() as u64 + 1 + 9 + script_bytes as u64 + if change { 43 } else { 0 };
    n.checked_mul(230).and_then(|w| w.checked_add(4 * fixed + 2))
        .and_then(|w| w.div_ceil(4).checked_mul(rate)).ok_or_else(|| "Bitcoin network fee overflow.".into())
}

fn bitcoin_units(btc: f64) -> Result<u64, String> {
    let sats = (btc * 1e8).round() as u64;
    if sats == 0 || sats > 2_100_000_000_000_000 || sats as f64 / 1e8 != btc {
        return Err("Enter a positive Bitcoin amount in whole satoshis.".into());
    }
    Ok(sats)
}

/// One largest-first selection for Max, review and approval. For Max keep
/// the best net prefix, since an additional small input may cost more than
/// it contributes. Each call starts from today's confirmed outputs.
struct BitcoinSelection {
    picked: Vec<VaultCoin>,
    send: u64,
    fee: u64,
    change: u64,
}

fn select_bitcoin(mut coins: Vec<VaultCoin>, script_bytes: usize, rate: u64, requested: Option<u64>) -> Result<BitcoinSelection, String> {
    coins.retain(|c| c.confs >= 1);
    coins.sort_by(|a, b| b.sats.cmp(&a.sats));
    let mut have = 0u64;
    let (mut take, mut send, mut fee, mut change) = (0, 0, 0, 0);
    for (i, coin) in coins.iter().enumerate() {
        have = have.checked_add(coin.sats).ok_or("Bitcoin input total overflow.")?;
        let minimum = transfer_fee(i + 1, script_bytes, false, rate)?;
        let capacity = have.saturating_sub(minimum);
        if capacity < DUST_SATS { continue; }
        if let Some(amount) = requested {
            if amount > capacity { continue; }
            take = i + 1;
            send = amount;
            let with_change = transfer_fee(take, script_bytes, true, rate)?;
            let surplus = have - amount;
            let remainder = surplus.saturating_sub(with_change);
            change = if remainder >= DUST_SATS { remainder } else { 0 };
            fee = surplus - change;
            break;
        }
        if capacity > send {
            (take, send, fee) = (i + 1, capacity, minimum);
        }
    }
    if requested.is_some() && take == 0 {
        return Err("Confirmed Bitcoin does not cover the payment and its network fee. Nothing was sent.".into());
    }
    coins.truncate(take);
    Ok(BitcoinSelection { picked: coins, send, change, fee })
}

fn bitcoin_max_terms(p: BitcoinSelection, pool: bool) -> Result<(u64, u64), String> {
    if !pool { return Ok((p.send, p.fee)); }
    let principal = p.send.saturating_sub(SWEEP_FEE_SATS);
    if principal == 0 || p.send < BTC_MIN_DEPOSIT_SATS { return Ok((0, 0)); }
    if coin_deposit_amount("BTC", principal)? != p.send { return Err("Bitcoin deposit terms changed.".into()); }
    Ok((principal, p.fee.checked_add(SWEEP_FEE_SATS).ok_or("Bitcoin fee overflow")?))
}

fn plan_send(to: &str, btc: f64) -> Result<SendPlan, String> {
    let send = bitcoin_units(btc)?;
    let (net, to_spk) = bt::script_pubkey_for_address(to.trim()).ok_or("that is not a Bitcoin address")?;
    if net != usdmd_node::bridge::btc_net() {
        return Err(format!("that address is on Bitcoin {net:?}; this wallet holds Bitcoin {:?} — nothing was sent", usdmd_node::bridge::btc_net()));
    }
    if send < DUST_SATS {
        return Err(format!("Bitcoin does not relay a payment below {DUST_SATS} sats"));
    }
    let rate = fee_rate()?;
    let mut scan = vault_coins()?;
    let BitcoinSelection { picked, send, change, fee } = select_bitcoin(std::mem::take(&mut scan.coins), to_spk.len(), rate, Some(send))?;
    Ok(SendPlan { picked, scan, to_spk, send, change, fee, rate })
}

fn bitcoin_publication(reply: &serde_json::Value, id: &[u8; 32]) -> Result<String, String> {
    let expected = bt::txid_display_hex(id);
    if reply["status"] != "OK" || !reply["txid"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(&expected)) {
        return Err("Bitcoin submission could not be confirmed. Check the payment before sending again.".into());
    }
    Ok(expected)
}

#[test]
fn bitcoin_maximum_and_approval_share_the_actual_output_count() {
    let coin = |sats, confs| VaultCoin { index: 0, txid: String::new(), vout: 0, sats, confs };
    let choose = |amount| select_bitcoin(vec![coin(100, 1), coin(1_000_000, 2), coin(9_000_000, 0)], 34, 2, amount);
    let maximum = choose(None).expect("confirmed balance");
    assert_eq!((maximum.send, maximum.fee, maximum.change, maximum.picked.len()), (999_778, 222, 0, 1));
    assert!(choose(Some(maximum.send + 1)).is_err());
    assert_eq!(bitcoin_max_terms(choose(None).expect("wallet max"), false), Ok((999_778, 222)));
    assert_eq!(bitcoin_max_terms(maximum, true), Ok((999_778 - SWEEP_FEE_SATS, 222 + SWEEP_FEE_SATS)));
    for (value, fee, change) in [(999_778, 222, 0), (999_362, 308, 330), (999_363, 637, 0), (400_000, 308, 599_692)] {
        let p = choose(Some(value)).expect("affordable");
        assert_eq!((p.send, p.fee, p.change), (value, fee, change));
        assert_eq!(p.picked.iter().map(|c| c.sats).sum::<u64>(), value + fee + change);
    }
    assert_eq!(transfer_fee(1, 22, false, 2), Ok(198));
    assert_eq!(transfer_fee(253, 34, false, 1), Ok(14_603));
    assert!(transfer_fee(1, 34, true, u64::MAX).is_err());
    assert!(bitcoin_units(0.004000001).is_err());
    assert!(bitcoin_units(f64::INFINITY).is_err());
    assert_eq!(bitcoin_units(0.00999778), Ok(999778));
}

#[test]
fn bitcoin_publication_requires_the_signed_transactions_id() {
    let mut id = [0xab; 32];
    id[0] = 1;
    let expected = bt::txid_display_hex(&id);
    let good = serde_json::json!({"status":"OK", "txid":expected});
    assert_eq!(bitcoin_publication(&good, &id), Ok(expected.clone()));
    for bad in [serde_json::json!({"status":"OK","txid":"ab".repeat(32)}), serde_json::json!({"txid":expected}),
                serde_json::json!({"status":"ERROR","txid":expected}), serde_json::Value::Null] {
        assert!(bitcoin_publication(&bad, &id).is_err());
    }
}

/// The confirmation's numbers, before anything is signed: the fee in sats and dollars at the node's live Bitcoin fee rate.
pub(crate) fn btc_send_quote_blocking(to: String, btc: f64) -> Result<serde_json::Value, String> {
    let p = plan_send(&to, btc)?;
    let usd = btc_usd();
    Ok(serde_json::json!({
        "send_sats": p.send, "fee_sats": p.fee, "change_sats": p.change, "fee_rate_sat_vb": p.rate, "inputs": p.picked.len(),
        "usd_per_btc": usd, "send_usd": usd.map(|u| u * p.send as f64 / 1e8), "fee_usd": usd.map(|u| u * p.fee as f64 / 1e8),
    }))
}

/// Rebuild once after approval and pass this same plan to the publisher.
/// A refresh, restart or changed selection cannot reuse a previous quote
/// with different payment, fee or change. No quote is stored.
pub(crate) fn btc_send_blocking(to: String, btc: f64, send_sats: u64, fee_sats: u64, change_sats: u64) -> Result<serde_json::Value, String> {
    let p = plan_send(&to, btc)?;
    require_reviewed_amounts((p.send, p.fee, p.change), (send_sats, fee_sats, change_sats))?;
    publish_btc_plan(p)
}

fn require_reviewed_amounts(actual: (u64, u64, u64), reviewed: (u64, u64, u64)) -> Result<(), String> {
    if actual != reviewed || actual.0 == 0 || actual.1 == 0 {
        return Err("The amount, network fee or change differs from the review. Nothing was sent.".into());
    }
    Ok(())
}

#[test]
fn bitcoin_review_binds_amount_fee_and_change_before_publication() {
    let approved = (400000, 308, 599692);
    assert!(require_reviewed_amounts(approved, approved).is_ok());
    for changed in [(400001, 308, 599692), (400000, 309, 599692), (400000, 308, 0)] {
        assert!(require_reviewed_amounts(changed, approved).is_err());
    }
    assert!(require_reviewed_amounts((400000, 0, 0), (400000, 0, 0)).is_err());
}

/// Publish exactly the planned transfer with change to a fresh vault address.
fn publish_btc_plan(mut p: SendPlan) -> Result<serde_json::Value, String> {
    // A concurrent refresh cannot release these inputs during the bounded
    // broadcast. Another publisher must review a fresh selection.
    let _writer = p.scan.writer()?;
    let mut inputs = Vec::with_capacity(p.picked.len());
    let mut secrets = Vec::with_capacity(p.picked.len());
    for c in &p.picked {
        let (secret, spk, _) = vault_keys_at(c.index)?;
        let txid = bt::txid_from_display_hex(&c.txid).ok_or("a vault coin's txid does not read")?;
        inputs.push(bt::TxIn { txid, vout: c.vout, value_sats: c.sats, script_pubkey: spk, sequence: SEQ_RBF });
        secrets.push(secret);
    }
    let mut outputs = vec![bt::TxOut { value_sats: p.send, script_pubkey: p.to_spk.clone() }];
    if p.change > 0 {
        let ci = p.scan.receive_index(true)?;
        let (_, cspk, _) = vault_keys_at(ci)?;
        outputs.push(bt::TxOut { value_sats: p.change, script_pubkey: cspk });
    }
    let tx = bt::Payout { inputs, outputs };
    let mut witnesses = Vec::with_capacity(secrets.len());
    for (i, secret) in secrets.iter().enumerate() {
        let m = tx.sighash_key_path(i).ok_or("the spend's sighash")?;
        let mut aux = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut aux);
        let sig = bt::sign_sighash(secret, &m, &aux).ok_or("the spend's signature")?; // CLASSICAL-CRYPTO-EXEMPT: BIP-340 on Bitcoin (outside endpoint)
        witnesses.push(vec![sig.to_vec()]);
    }
    let raw = tx.serialize_with_witness(&witnesses).ok_or("the spend does not serialize")?;
    p.scan.check_current(&file_path())?;
    let v: serde_json::Value = agent()
        .post(&format!("{}/btc_broadcast", node_url()))
        .send_json(serde_json::json!({ "raw_hex": hex::encode(&raw) }))
        .map_err(|e| format!("broadcast: {}", node_refusal(e)))?
        .into_json()
        .map_err(|e| format!("broadcast: {e}"))?;
    let txid = bitcoin_publication(&v, &tx.txid())?;
    let mut f = p.scan.start.clone();
    f.spent.extend(p.picked.iter().map(|c| (c.txid.clone(), c.vout)));
    p.scan.save(&f).map_err(|_| "Bitcoin payment submitted. The local record could not be saved. Check the payment before sending again.")?;
    Ok(serde_json::json!({ "txid": txid, "sent_sats": p.send, "fee_sats": p.fee, "change_sats": p.change, "verdict": "PUBLISHED" }))
}

/// ⭐⭐ S1 — SWAP BITCOIN THE PERSON HOLDS, over the bridge, from their own keys (AGENTS.md §1 TRUE NORTH STAR: "deposit btc and hold
/// it non custodially and then choose to swap it to monerousd, xmr, sat"). Each swap is an EXISTING bridge path paid from the
/// holding instead of from an outside wallet, so it is held to every check that path already makes (§2 SOUND: a deposit path is a
/// custody path):
/// - `USDm`: the private deposit (§BR-6 "Add money with Bitcoin": the entry mix rounds, then the peg mints USDm to this wallet) —
///   `mix_client::wallet_mix_start_blocking` names the private receive address; the holding pays it;
/// - `SAT`: the SAT market's deposit order (`defi_buy::buy_sat_deposit_blocking`): a deposit of exactly its amount mints a BTC note
///   and the sealed order goes out on its own, at most the protective price bucket the Buy page defaults to (1).
/// AI RESISTANT: (c) the person's key moves the coin, behind the wallet's approval; what is minted is decided by the bridge's own
/// proofs (a). bound: one Bitcoin transaction a swap; the reads are the holding's (f(own addresses)).
const SAT_DEFAULT_BUCKET: usize = 1;

/// ⭐⭐ SF1 — the wallet's swap fee on a held coin's swap, as every quote shows it before the swap (AGENTS.md §2 SELF-FUNDING and
/// ADOPTABLE: every cost in dollars first): FEE_BPS_SWAP of the SAT the first leg buys (lib.rs `swap_fee_sat`, the amount
/// `defi_buy` owes when that leg lands). Returns (SAT left to receive or to sell on, the fee in SAT).
fn net_of_swap_fee(sat: f64) -> (f64, f64) {
    let a = (sat * 1e8).round().max(0.0) as u64;
    let fee = crate::swap_fee_sat(a);
    ((a - fee) as f64 / 1e8, fee as f64 / 1e8)
}
/// The fee's dollar line on a quote worth `swap_usd`: the same 0.25 % of the swap's value.
fn swap_fee_usd(swap_usd: Option<f64>) -> Option<f64> {
    swap_usd.map(|u| u * crate::swap_fee_sat(1_000_000_000_000) as f64 / 1e12)
}

/// ⭐⭐ ANY-TO-ANY (lane o1, 2026-12-02; AGENTS.md §1: the wallet "SWAPS any held coin to USDm, XMR, SAT or any supported asset across the
/// native bridge and IonSwap pools"; user that day: "complete the bridge e2e … the exchange replacement plan"). THE ONE RULE for where a
/// swap's second leg pays: the person's OWN holding of the target coin, on its own chain. MEASURED before (this file, read that day):
/// Bitcoin's swap offered USDm, SAT and XMR only and Monero's SAT and BTC only, while every coin has its SAT pool
/// (`bridge_assets::COINS` pairs 0-4) and the two-leg engine (`defi_buy::swap_via_sat_deposit_blocking`) takes any pair; and Ether's
/// and SOL's swaps each kept their own copy of this match, with Bitcoin's payout written two ways ("" here, an explicit vault address in
/// Monero's). Now every swap reads this one rule, and Bitcoin's payout is one form: a fresh address of the wallet's own vault, taken
/// when the swap is made (call it once a piece for a fresh one a piece).
/// AI RESISTANT: (c) every address here is derived from the person's own 24 words; nothing typed or received chooses it.
pub(crate) fn own_payout(to: &str) -> Result<Option<String>, String> {
    Ok(match to {
        "SAT" => None,
        "BTC" => {
            let mut scan = vault_coins()?;
            let _writer = scan.writer()?;
            let (_, _, payout) = vault_keys_at(scan.receive_index(true)?)?;
            scan.check_current(&file_path())?;
            Some(payout)
        }
        "XMR" => Some(xmr_wallet()?.address()?),
        "ETH" => Some(eth_checksum(&eth_address()?)), // CLASSICAL-CRYPTO-EXEMPT: the person's own Ethereum address (outside chain)
        "SOL" => Some(usdmd_node::sol::address(&usdmd_node::sol::public_key(&sol_seed()?))), // CLASSICAL-CRYPTO-EXEMPT: Solana's own key (outside chain)
        "ZEC" => Some(zec_address()?),
        other => return Err(format!("{other} is not a coin this wallet holds (SAT, BTC, XMR, ETH, SOL or ZEC)")),
    })
}

/// The coins a held coin's swap pays through the SAT pools: SAT, and every coin the bridge holds other than the one swapped.
pub(crate) const POOLED_TARGETS: [&str; 5] = ["BTC", "XMR", "ETH", "SOL", "ZEC"];

/// Dollars per coin at the chain's mark, for any coin this wallet holds (`None` while the chain has no mark for it).
fn coin_usd(ticker: &str) -> Option<f64> {
    match ticker {
        "BTC" => btc_usd(),
        "XMR" => xmr_usd(),
        "ETH" => eth_usd(),
        "SOL" => sol_usd(),
        "ZEC" => zec_usd(),
        _ => None,
    }
}

/// ANY-TO-ANY — a two-leg quote's "you receive" fields for `to`: the coin's amount under its own key (`receive_<coin>`, the name every
/// page already reads for Monero and Bitcoin), the same amount as `receive_coin` with `receive_ticker`, and its dollars.
fn receive_fields(q: &mut serde_json::Value, to: &str, got: f64) {
    q[format!("receive_{}", to.to_lowercase())] = serde_json::json!(got);
    q["receive_coin"] = serde_json::json!(got);
    q["receive_ticker"] = serde_json::json!(to);
    q["receive_usd"] = serde_json::json!(coin_usd(to).map(|u| u * got));
}

/// ⛔ BTC-SWAP-ASK (lane speed5-tests, 2026-12-09): the ONE decider of what a Bitcoin swap may ask for — a target the holding offers
/// (USDm, SAT or a pooled coin other than BTC) and an amount of Bitcoin above zero — judged BEFORE anything is asked or started.
/// Both the quote and the swap call it first. MEASURED why: each matched the target only after a node read (the quote's BTC price),
/// and the swap to USDm STARTED a private-deposit plan (`wallet_mix_start_blocking`) before any amount was looked at, so a zero,
/// negative or non-number amount opened a plan the person never funds.
fn btc_swap_ask(to: &str, btc: f64) -> Result<&str, String> {
    let to = to.trim();
    if !(to == "USDm" || to == "SAT" || (POOLED_TARGETS.contains(&to) && to != "BTC")) {
        return Err(format!("{to} is not a swap the Bitcoin holding offers (USDm, SAT, XMR, ETH, SOL or ZEC)"));
    }
    if !btc.is_finite() || btc <= 0.0 {
        return Err("enter an amount of Bitcoin above zero — nothing was swapped".into());
    }
    Ok(to)
}

/// Keep one source receipt on the existing deposit row, including after a
/// restart. A publication never changes mint status. Serialize this step with
/// the mint poll and commit against the original wallet and row version.
/// An uncertain publication is never followed by an automatic second send.
fn fund_pool_order(
    asset: &str,
    quote: &serde_json::Value,
    send: impl FnOnce(String, u64) -> Result<serde_json::Value, String>,
) -> Result<serde_json::Value, String> {
    let invalid = "The pool deposit no longer matches this wallet and order. This transfer was not submitted.";
    let id = quote["swap_id"].as_str().filter(|s| !s.trim().is_empty()).ok_or(invalid)?;
    let _flight = crate::MintFlight::take(id).ok_or("The deposit is being checked. This transfer was not submitted.")?;
    let path = crate::swaps_path_scoped().ok_or(invalid)?;
    let mut rows = crate::swaps_at(&path)?;
    let mut matching = rows.iter_mut().filter(|row| row.swap_id == id);
    let row = matching.next().ok_or(invalid)?;
    let principal = quote["coin_atomic"].as_u64().filter(|n| *n > 0).ok_or(invalid)?;
    let exact = coin_deposit_amount(asset, principal)?;
    if matching.next().is_some() || quote["asset"].as_str() != Some(asset) || row.asset != asset ||
        row.coin_atomic != Some(principal) || row.deposit_atomic != Some(exact) ||
        quote["deposit_atomic"].as_u64() != Some(exact) || row.deposit_address.trim().is_empty() ||
        quote["deposit_address"].as_str() != Some(row.deposit_address.as_str()) ||
        row.status != "awaiting_deposit" || row.funded_txid.is_some() || row.then_pay.is_some() ||
        row.unit.is_some() || crate::current_key_id_hex().as_ref() != Some(&row.key_id_hex) ||
        crate::swaps_path_scoped().as_ref() != Some(&path) {
        return Err(invalid.into());
    }
    let sent = send(row.deposit_address.clone(), exact)?;
    let uncertain = "Pool transfer may have been submitted. Check the source wallet and order before retrying.";
    let txid = sent["txid"].as_str().filter(|s| !s.trim().is_empty()).ok_or(uncertain)?;
    row.funded_txid = Some(txid.to_owned());
    crate::commit_swap_rows(&path, std::slice::from_ref(row), None).map_err(|_| uncertain)?;
    Ok(sent)
}

fn btc_swap_deposit(to: &str, btc: f64) -> Result<(&str, u64, u64), String> {
    let target = btc_swap_ask(to, btc)?;
    let principal = bitcoin_units(btc)?;
    let deposit = if target == "USDm" { principal } else { coin_deposit_amount("BTC", principal)? };
    Ok((target, deposit, deposit - principal))
}

#[test]
fn bitcoin_swap_prices_the_sweep_only_for_pool_deposits() {
    for target in ["SAT", "XMR"] {
        assert_eq!(btc_swap_deposit(target, 0.01), Ok((target, 1_000_000 + SWEEP_FEE_SATS, SWEEP_FEE_SATS)));
    }
    assert_eq!(btc_swap_deposit("USDm", 0.01), Ok(("USDm", 1_000_000, 0)));
    assert!(btc_swap_deposit("SAT", 0.010000001).is_err());
    assert!(coin_deposit_amount("BTC", u64::MAX).is_err());
    assert!(btc_swap_blocking("SAT".into(), 0.01, 1_000_000, 308, 0).is_err());
}

pub(crate) fn btc_swap_quote_blocking(to: String, btc: f64) -> Result<serde_json::Value, String> {
    let (to, deposit, sweep) = btc_swap_deposit(&to, btc)?;
    let usd = btc_usd();
    let mut quote = match to {
        "USDm" => {
            let q = mix_client::wallet_mix_quote_blocking(btc)?;
            let fees = q["bitcoin_fees_btc"].as_f64().unwrap_or(0.0);
            let vault = q["left_in_vault_btc"].as_f64().unwrap_or(0.0);
            // what is MINTED, as the private deposit's own quote computes it: each deposited unit at the chain's BTC mark divided by
            // the backing ratio (governance `mint_ratio_bps`, 15,000 on the live chain 2026-11-28 — USDm's reserve backing). The
            // difference is shown as its own cost line, never hidden in a "you receive" (audit N14).
            let minted = q["usdm"].as_f64().unwrap_or(0.0);
            let deposited_usd = usd.map(|u| u * (btc - fees - vault).max(0.0));
            Ok(serde_json::json!({ "to": "USDm", "btc": btc, "usd_per_btc": usd, "send_usd": usd.map(|u| u * btc),
                "bridge_fees_btc": fees, "bridge_fees_usd": usd.map(|u| u * fees), "stays_btc": vault, "stays_usd": usd.map(|u| u * vault),
                "receive_usdm": minted, "backing_usd": deposited_usd.map(|d| (d - minted).max(0.0)), "minutes": q["minutes"] }))
        }
        "SAT" => {
            let b = defi_buy::defi_book_blocking("BTC".into(), btc, 0.0)?;
            if b["open"].as_bool() != Some(true) {
                return Err("the SAT market is not open on this chain yet — nothing was swapped".into());
            }
            let (net, fee) = net_of_swap_fee(b["quote_sat"].as_f64().unwrap_or(0.0));
            Ok(serde_json::json!({ "to": "SAT", "btc": btc, "usd_per_btc": usd, "send_usd": usd.map(|u| u * btc),
                "receive_sat": net, "app_fee_sat": fee, "app_fee_usd": swap_fee_usd(usd.map(|u| u * btc)), "price_btc_per_sat": b["price_coin_per_sat"] }))
        }
        // S1d + ANY-TO-ANY: through the SAT pools — buy SAT with the Bitcoin, sell it for the target coin at the next batches' prices
        c if POOLED_TARGETS.contains(&c) && c != "BTC" => {
            let b = defi_buy::defi_book_blocking("BTC".into(), btc, 0.0)?;
            let (sat, fee) = net_of_swap_fee(b["quote_sat"].as_f64().unwrap_or(0.0));
            let x = defi_buy::defi_book_blocking(c.into(), 0.0, sat)?;
            if b["open"].as_bool() != Some(true) || x["open"].as_bool() != Some(true) {
                return Err("the SAT markets are not both open on this chain yet — nothing was swapped".into());
            }
            let mut q = serde_json::json!({ "to": c, "btc": btc, "usd_per_btc": usd, "send_usd": usd.map(|u| u * btc),
                "via_sat": sat, "app_fee_sat": fee, "app_fee_usd": swap_fee_usd(usd.map(|u| u * btc)) });
            receive_fields(&mut q, c, x["quote_coin"].as_f64().unwrap_or(0.0));
            Ok(q)
        }
        other => Err(format!("{other} is not a swap the Bitcoin holding offers (USDm, SAT, XMR, ETH, SOL or ZEC)")),
    }?;
    quote["deposit_sats"] = deposit.into();
    quote["sweep_sats"] = sweep.into();
    Ok(quote)
}

pub(crate) fn btc_swap_blocking(to: String, btc: f64, send_sats: u64, fee_sats: u64, change_sats: u64) -> Result<serde_json::Value, String> {
    let (target, deposit, _) = btc_swap_deposit(&to, btc)?;
    if send_sats != deposit || fee_sats == 0 {
        return Err("The Bitcoin deposit or fee differs from the review. Nothing was sent.".into());
    }
    // Rebuild the source transfer at the actual destination. The same check
    // as a direct send precedes publication even if a fee or input changed.
    let send = |addr, amount: u64| btc_send_blocking(addr, amount as f64 / 1e8, send_sats, fee_sats, change_sats);
    match target {
        "USDm" => {
            let r = mix_client::wallet_mix_start_blocking()?;
            let addr = r["address"].as_str().ok_or("the private deposit named no address")?.to_string();
            let sent = send(addr, deposit)?;
            Ok(serde_json::json!({ "to": "USDm", "via": "private deposit", "plan": r["plan"], "txid": sent["txid"], "sent_sats": sent["sent_sats"], "fee_sats": sent["fee_sats"], "verdict": "PUBLISHED" }))
        }
        "SAT" => {
            let q = defi_buy::buy_sat_deposit_blocking("BTC".into(), btc, SAT_DEFAULT_BUCKET)?;
            let sent = fund_pool_order("BTC", &q, send)?;
            Ok(serde_json::json!({ "to": "SAT", "via": "SAT market deposit order", "swap_id": q["swap_id"], "txid": sent["txid"], "sent_sats": sent["sent_sats"], "fee_sats": sent["fee_sats"], "verdict": "PUBLISHED" }))
        }
        // S1d + ANY-TO-ANY: the SAT/BTC batch buys SAT with this deposit, then the target's batch pays the person's own holding of it
        c if POOLED_TARGETS.contains(&c) && c != "BTC" => {
            let payout = own_payout(c)?.ok_or("a pooled coin always has its own payout")?;
            let q = defi_buy::swap_via_sat_deposit_blocking("BTC".into(), btc, SAT_DEFAULT_BUCKET, c.into(), payout)?;
            let sent = fund_pool_order("BTC", &q, send)?;
            Ok(serde_json::json!({ "to": c, "via": format!("SAT pools (BTC to SAT, SAT to {c})"), "swap_id": q["swap_id"], "txid": sent["txid"], "sent_sats": sent["sent_sats"], "fee_sats": sent["fee_sats"], "verdict": "PUBLISHED" }))
        }
        other => Err(format!("{other} is not a swap the Bitcoin holding offers (USDm, SAT, XMR, ETH, SOL or ZEC)")),
    }
}

/// ⭐ B3-MIX / UI-SWAP — SWAP HELD ETHER, privately: the swap is cut into the coin's standard rungs (`BridgeCoin::coin_denoms`: 0.001 to
/// 100 ether, powers of ten), each rung is its own SAT deposit order with its own one-time deposit address (its own mint blind), and
/// each is sent from the person's own Ether key. On Ethereum a sender is public, so there is no Bitcoin-style CoinJoin to join; the
/// defence for an account chain is the cash-out ladder's own shape: every piece is a standard rung among everyone's rungs, its mint a
/// hidden note, and its swap a sealed order in a SAT batch, so no amount and no single deposit ties the person's Ether to what they
/// receive (BORROWED: the ladder of `peg_pool` and §BR-1). A remainder under the smallest rung stays held.
/// `to`: SAT, USDm, or a pooled coin (BTC, XMR, SOL, ZEC) paid to the person's own holding of it. The confirmation is every pieced
/// coin's one quote, read from Ether's row (`rungs_quote`).
pub(crate) fn eth_swap_quote_blocking(to: String, eth: f64) -> Result<serde_json::Value, String> {
    rungs_quote(held_row("ETH")?, eth, &to)
}

/// The splitter Ether's swap always cut with (gwei, Ether's coin ledger), called directly: the test oracle `rung_pieces` is held to.
#[cfg(test)]
pub(crate) fn eth_swap_pieces_for_test(eth: f64) -> Result<(Vec<u64>, u64), String> {
    let gwei = (eth * 1e9).round();
    if !gwei.is_finite() || gwei < 1.0 {
        return Err("enter an amount of Ether".into());
    }
    let (rungs, rest) = usdmd_node::peg_pool::split_to_coin_denoms(usdmd_node::peg::COIN_ETH_ASSET_ID, gwei as u64);
    if rungs.is_empty() {
        return Err("the smallest Ether swap is 0.001 ETH (one standard piece) — nothing was sent".into());
    }
    Ok((rungs, rest))
}

/// ⭐ ONE ROW — what a swap of `swap_amount` of a pieced coin to USDm is expected to mint: the pools' quotes for the coin to SAT and
/// that SAT to the reserve coin the hop pays (`usdm_hop_coin`, each leg at its next batch's price, as every two-leg quote), then the
/// reserve's own rule for that much of it (`held_usdm_plan`). The batches clear at their own prices, so the page says "about".
fn usdm_via_hop_quote(q: &mut serde_json::Value, row: &usdmd_node::bridge_assets::BridgeCoin, swap_amount: f64) -> Result<(), String> {
    let hop = usdm_hop_coin()?;
    let b = defi_buy::defi_book_blocking(row.ticker.into(), swap_amount, 0.0)?;
    let (sat, _) = net_of_swap_fee(b["quote_sat"].as_f64().unwrap_or(0.0));
    let x = defi_buy::defi_book_blocking(hop.ticker.into(), 0.0, sat)?;
    if b["open"].as_bool() != Some(true) || x["open"].as_bool() != Some(true) {
        return Err(format!("the SAT/{} and SAT/{} markets are not both open on this chain yet — nothing was swapped", row.ticker, hop.ticker));
    }
    let via = x["quote_coin"].as_f64().unwrap_or(0.0);
    let unit = 10f64.powi(hop.decimals as i32);
    let (usdm, deposit) = crate::held_usdm_plan(hop.ticker, (via * unit).floor() as u64)?;
    q["receive_usdm"] = serde_json::json!(usdm);
    q["via_coin"] = serde_json::json!(hop.name);
    q["via_amount"] = serde_json::json!(via);
    q["backing_usd"] = serde_json::json!(coin_usd(hop.ticker).map(|u| (u * deposit as f64 / unit - usdm).max(0.0)));
    Ok(())
}

pub(crate) fn eth_swap_blocking(to: String, eth: f64, piece_fee_atomic: String) -> Result<serde_json::Value, String> {
    rungs_swap(held_row("ETH")?, eth, &to, &piece_fee_atomic)
}

/// ⭐⭐ UI-SOL-SWAP — SWAP HELD SOL THROUGH THE SAT POOLS, the Ether swap's own shape (B3-MIX): the amount is cut into SOL's standard
/// pieces (`peg_pool::split_to_coin_denoms`, 0.01 to 1,000 SOL), each sent from the person's own key to its own one-time deposit
/// account (the vault key re-randomized by the deposit's tag), each minting a coin note and swapping as a sealed order among
/// everyone's pieces; a remainder under the smallest piece stays held. Payouts go to the person's own holding of the target coin.
/// bound: one deposit and one transfer a piece; f(this wallet's amount), never f(the chain).
/// AI RESISTANT: (c) the person's key on Solana, behind the wallet's approval naming the pieces and the fees in dollars.
/// The swap's confirmation before anything is signed is every pieced coin's one quote, read from Solana's row (`rungs_quote`: the
/// pieces, what stays held, and Solana's fee of 5,000 lamports a signature, one signature a piece, in dollars).
pub(crate) fn sol_swap_quote_blocking(to: String, sol: f64) -> Result<serde_json::Value, String> {
    rungs_quote(held_row("SOL")?, sol, &to)
}

/// ⭐⭐ UI-SOL-SWAP — the swap itself: each piece's deposit opened, then sent from the person's own key to that deposit's account.
pub(crate) fn sol_swap_blocking(to: String, sol: f64, piece_fee_atomic: String) -> Result<serde_json::Value, String> {
    rungs_swap(held_row("SOL")?, sol, &to, &piece_fee_atomic)
}

/// ⭐⭐ E1c — PROVIDE LIQUIDITY FROM A HELD COIN (Ether or SOL, on its own chain): the amount is cut into the coin's standard pieces
/// (`peg_pool::split_to_coin_denoms`, the swap's own shape: each piece from the person's own key to its own one-time deposit
/// address), each piece mints a coin note atom for atom and is deposited into the coin's pool the moment it is owned
/// (`defi_buy::earn_deposit_coin_via_bridge_blocking`): half buys SAT in the deposit batch, the rest joins beside it, and each piece
/// is a position of this wallet's. Nothing below the smallest piece is sent; the remainder stays held.
/// bound: one deposit and one transfer a piece; f(this wallet's amount), never f(the chain).
/// AI RESISTANT: (c) the person's key on the coin's chain, behind the wallet's approval naming the coin, the pieces and the fees.
fn coin_earn_pieces(coin: &str, amount: f64) -> Result<(Vec<u64>, u64, f64), String> {
    let (asset, unit) = match coin {
        "ETH" => (usdmd_node::peg::COIN_ETH_ASSET_ID, 1e9),
        "SOL" => (usdmd_node::peg::COIN_SOL_ASSET_ID, usdmd_node::sol::LAMPORTS_PER_SOL as f64),
        "ZEC" => (usdmd_node::peg::COIN_ZEC_ASSET_ID, ZAT),
        other => return Err(format!("{other} is not a held coin the Earn page provides from (Ether, SOL or Zcash)")),
    };
    let atomic = (amount * unit).round();
    if !atomic.is_finite() || atomic < 1.0 {
        return Err(format!("enter an amount of {coin}"));
    }
    let (rungs, rest) = usdmd_node::peg_pool::split_to_coin_denoms(asset, atomic as u64);
    if rungs.is_empty() {
        return Err(format!("that is below the smallest standard {coin} piece — nothing was sent"));
    }
    Ok((rungs, rest, unit))
}

/// The provider's confirmation before anything is signed: the pieces, what stays held, and the coin's own network fees in dollars.
/// One piece's fee is read once, by the row's kind (`piece_fee_atomic`, the swap's own reading), and named in the chain's units as the
/// figure the person approves (`piece_fee_atomic`, `piece_fee_is_max`), which bounds every piece the deposit sends.
pub(crate) fn coin_earn_quote_blocking(coin: String, amount: f64) -> Result<serde_json::Value, String> {
    let coin = coin.trim().to_uppercase();
    let (rungs, rest, unit) = coin_earn_pieces(&coin, amount)?;
    let row = held_row(&coin)?;
    let fee_atomic = piece_fee_atomic(row)?;
    let fee_coin = (fee_atomic * rungs.len() as u128) as f64 / 10f64.powi(native_decimals(row) as i32);
    let usd = coin_usd(row.ticker);
    let total = rungs.iter().sum::<u64>() as f64 / unit;
    Ok(serde_json::json!({
        "coin": coin, "pieces": rungs.iter().map(|g| *g as f64 / unit).collect::<Vec<_>>(), "pieces_n": rungs.len(),
        "deposit": total, "kept": rest as f64 / unit, "fee": fee_coin, "fee_usd": usd.map(|u| u * fee_coin), "deposit_usd": usd.map(|u| u * total),
        "piece_fee_atomic": fee_atomic.to_string(), "piece_fee_is_max": piece_fee_is_max(row),
    }))
}

/// ⭐⭐ E1c — the provide itself: each piece's deposit opened, then sent from the person's own key to that deposit's address, at no
/// more than the network fee the person approved (`piece_fee_atomic`, the quote's; `direct_piece_send`).
pub(crate) fn coin_earn_blocking(coin: String, amount: f64, piece_fee_atomic: String) -> Result<serde_json::Value, String> {
    let coin = coin.trim().to_uppercase();
    let (rungs, rest, unit) = coin_earn_pieces(&coin, amount)?;
    let row = held_row(&coin)?;
    let approved = native_units(&piece_fee_atomic).map_err(|_| "the deposit names no approved network fee — nothing was sent".to_string())?;
    let mut sent = Vec::new();
    for g in &rungs {
        let piece = *g as f64 / unit;
        let q = defi_buy::earn_deposit_coin_via_bridge_blocking(coin.clone(), piece)?;
        let r = fund_pool_order(row.ticker, &q, |addr, exact| direct_piece_send(row, &addr, exact, approved, || Ok(())))?;
        sent.push(serde_json::json!({ "swap_id": q["swap_id"], "piece": piece, "txid": r["txid"] }));
    }
    Ok(serde_json::json!({ "coin": coin, "via": "the pool's deposit batch, in standard pieces", "pieces": sent, "kept": rest as f64 / unit, "verdict": "PUBLISHED" }))
}

// ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// ⭐⭐ NATIVE HOLDINGS H3 — ETHER THE PERSON HOLDS, SELF-CUSTODIALLY (AGENTS.md §1 TRUE NORTH STAR; audit N2).
//
// The key: `blake3("MUSD/eth-holding/v1", phrase)` (re-hashed in the vanishing case it is not a valid key), its address by the
// node's one exempt Ethereum site (`eth_vault::address_of_secret`), restore-able from the 24 words. A send is one EIP-1559 transfer
// built and signed by the node's own envelope (`eth_tx::Tx1559::sign`, held to Foundry's own signed transactions), broadcast
// through `eth_rpc`. BORROWED: Ethereum's own transaction and fee market; a plain transfer is 21,000 gas.
// THE SOURCE: an Ethereum node on this machine or a .onion (`MONEROUSD_ETH_RPC_URL`, `eth_rpc::EthRpc::at` refuses a clearnet
// host), never a company's clearnet RPC. With none configured the row says so and nothing is read.
// Spendable = the balance at Ethereum's FINALIZED block; arriving = what the latest block shows above it.
// DIGITAL-CASH-PRIVACY-REVIEWED: an Ethereum address on Ethereum's public chain, read by the person's own private source; nothing of
// the cash layer travels with it.
// bound: two reads a refresh, one transaction a send; f(this wallet), never f(the MonerousD chain).
// AI RESISTANT: (c) the person's key, on Ethereum; every send is behind the wallet's approval naming amount, address and fee.
// CLASSICAL-CRYPTO-EXEMPT: Ethereum's keys and signatures, on Ethereum (an outside chain admits only its own primitive).
const WEI: f64 = 1e18;

fn eth_secret() -> Result<[u8; 32], String> {
    let phrase = open_saved_phrase()
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or("your Ether needs this device's persisted 24 words — restore once more to persist them")?;
    let mut h = blake3::Hasher::new_derive_key("MUSD/eth-holding/v1");
    h.update(phrase.as_bytes());
    let mut k = *h.finalize().as_bytes();
    while usdmd_node::eth_vault::address_of_secret(&k).is_none() {
        k = *blake3::hash(&k).as_bytes(); // a hash outside the curve order (probability ~2^-128): the next one
    }
    Ok(k)
}

fn eth_address() -> Result<usdmd_node::eth_vault::Address, String> {
    usdmd_node::eth_vault::address_of_secret(&eth_secret()?).ok_or_else(|| "the Ether key does not form an address".to_string()) // CLASSICAL-CRYPTO-EXEMPT: an Ethereum address from its key (outside chain)
}

/// EIP-55 mixed-case checksum (BORROWED: Ethereum's own address display rule).
fn eth_checksum(a: &usdmd_node::eth_vault::Address) -> String {
    use sha3::Digest;
    let lower = hex::encode(a);
    let h = sha3::Keccak256::digest(lower.as_bytes());
    let mut out = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        let nib = (h[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
        out.push(if c.is_ascii_alphabetic() && nib >= 8 { c.to_ascii_uppercase() } else { c });
    }
    out
}

fn eth_parse(s: &str) -> Result<usdmd_node::eth_vault::Address, String> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    let b = hex::decode(t).map_err(|_| "that is not an Ethereum address".to_string())?;
    let a: usdmd_node::eth_vault::Address = b.try_into().map_err(|_| "that is not an Ethereum address".to_string())?;
    // a mixed-case address must carry a valid EIP-55 checksum (a typo in one is caught before anything is signed)
    let raw = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if raw.chars().any(|c| c.is_ascii_uppercase()) && raw.chars().any(|c| c.is_ascii_lowercase()) && eth_checksum(&a)[2..] != *raw {
        return Err("that Ethereum address's checksum does not match — check it".into());
    }
    Ok(a)
}

fn eth_source() -> Result<usdmd_node::eth_rpc::EthRpc, String> {
    // the person's own source when one is set; else the vault's custodians, three agreeing, through Tor (H3-source)
    usdmd_node::eth_rpc::EthRpc::from_env()
        .or_else(|| crate::chain_proxy::url("eth").and_then(|u| usdmd_node::eth_rpc::EthRpc::at(&u)))
        .ok_or_else(|| "the wallet could not open its Ethereum reader on this device — your Ether is safe on its own chain; it shows once the reader starts".to_string())
}

fn eth_usd() -> Option<f64> {
    wallet_asset_price_blocking("ETH".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE ETHER HOLDING — spendable (finalized), arriving (latest above finalized), dollars when the chain has an ETH mark, and the
/// address to receive more.
// Use the same conservative balance for the display, Max and approval.
// A source can see an outgoing debit before finality. A provisional credit
// cannot raise the finalized allowance. Recompute on every read and reorg.
fn eth_available(finalized: u128, latest: u128, pending: u128) -> u128 {
    finalized.min(latest).min(pending)
}

fn eth_funds(rpc: &usdmd_node::eth_rpc::EthRpc, who: &usdmd_node::eth_vault::Address) -> Result<(u128,u128,u128), String> {
    let finalized = rpc.balance_finalized(who)?;
    let latest = rpc.balance_latest(who)?;
    let pending = rpc.balance_pending(who)?;
    Ok((eth_available(finalized, latest, pending), finalized, latest))
}

const ETH_TRANSFER_GAS: u64 = 21_000;
fn eth_fee_cap(price: u128) -> Result<u128, String> {
    u128::from(ETH_TRANSFER_GAS).checked_mul(price).ok_or_else(|| "the network fee overflows".into())
}

/// EthRpc::fees returns the latest base price and the suggested priority
/// price. Use the same two-base-fee allowance as the node's ETH payout.
/// Quote and rebuild from current prices on each review. The receipt
/// determines actual gas paid. No fee data survives a restart or reorg.
fn eth_gas_terms((base, priority): (u128, u128)) -> Result<(u128, u128, u128), String> {
    let cap = base.checked_mul(2).and_then(|v| v.checked_add(priority))
        .ok_or("Ether gas price overflow")?;
    let total = eth_fee_cap(cap)?;
    Ok((priority, cap, total))
}

#[test]
fn ether_send_max_and_swap_use_the_full_gas_ceiling() {
    let (priority, cap, total) = eth_gas_terms((2_000_000_000, 1_000_000_000)).unwrap();
    assert_eq!(priority, 1_000_000_000);
    assert_eq!(cap, 5_000_000_000);
    assert_eq!(total, 105_000_000_000_000);
    assert_eq!(eth_gas_terms((1, 3)).unwrap(), (3, 5, 105_000));
    assert_eq!(eth_gas_terms((1, 0)).unwrap(), (0, 2, 42_000));
    for pair in [(u128::MAX, 0), (1, u128::MAX), (0, u128::MAX / 21_000 + 1)] {
        assert!(eth_gas_terms(pair).is_err());
    }
}

pub(crate) fn eth_holding_blocking() -> Result<serde_json::Value, String> {
    let owner = holding_owner()?;
    let a = eth_address()?;
    let addr = eth_checksum(&a);
    let rpc = eth_source()?;
    let (available, fin, latest) = eth_funds(&rpc, &a)?;
    let usd = eth_usd();
    exact_holding(&owner, available, WEI as u128, serde_json::json!({
        "coin": "ETH", "name": "Ether",
        "eth": latest as f64 / WEI, "spendable_eth": available as f64 / WEI, "arriving_eth": latest.saturating_sub(fin) as f64 / WEI,
        "outgoing_pending": available < fin,
        "receive_address": addr, "usd_per_eth": usd, "usd": usd.map(|u| u * latest as f64 / WEI),
    }))
}

struct EthPlan {
    tx: usdmd_node::eth_tx::Tx1559,
    fee_wei: u128,
}

// Both wallet commands take decimal integers as strings. JS cannot carry
// every wei as a Number. The exact plan compared here is the one submitted.
fn native_units(text: &str) -> Result<u128, String> {
    text.parse::<u128>().ok().filter(|n| *n > 0 && n.to_string() == text)
        .ok_or_else(|| "Enter a positive amount in whole network units.".to_string())
}

fn reviewed_network_fee(actual: u128, approved: &str) -> Result<(), String> {
    if actual != native_units(approved)? {
        return Err("The network fee changed. Review the payment again.".into());
    }
    Ok(())
}

#[test]
fn native_review_preserves_integer_units_and_rejects_changed_fees() {
    assert_eq!(native_units("250000000000000001"), Ok(250000000000000001));
    for bad in ["", "0", "+1", "01", "1.5", "1e9", "340282366920938463463374607431768211456"] {
        assert!(native_units(bad).is_err());
    }
    assert!(reviewed_network_fee(5000, "5000").is_ok());
    assert!(reviewed_network_fee(5001, "5000").is_err());
    assert!(reviewed_network_fee(0, "0").is_err());
}

fn eth_plan(to: &str, value: u128) -> Result<(usdmd_node::eth_rpc::EthRpc, EthPlan), String> {
    if value == 0 {
        return Err("enter an Ether amount above 0".into());
    }
    let to = eth_parse(to)?;
    let rpc = eth_source()?;
    let from = eth_address()?;
    let chain_id = rpc.chain_id()?;
    let (tip, max_fee, fee_wei) = eth_gas_terms(rpc.fees()?)?;
    let tx = usdmd_node::eth_tx::Tx1559 {
        chain_id, nonce: rpc.nonce_pending(&from)?, max_priority_fee_per_gas: tip, max_fee_per_gas: max_fee,
        gas_limit: ETH_TRANSFER_GAS, to: Some(to), value, data: Vec::new(),
    };
    let (have, _, _) = eth_funds(&rpc, &from)?;
    let need = tx.max_cost_wei().ok_or("the transfer's cost overflows")?;
    if have < need {
        return Err(format!("Available Ether is {have} wei. This send needs up to {need} wei including the network fee. Nothing was sent."));
    }
    Ok((rpc, EthPlan { tx, fee_wei }))
}

/// The confirmation's numbers before anything is signed: the most this transfer can pay Ethereum (21,000 gas at the max fee).
pub(crate) fn eth_send_quote_blocking(to: String, send_atomic: String) -> Result<serde_json::Value, String> {
    let (_, p) = eth_plan(&to, native_units(&send_atomic)?)?;
    let eth = p.tx.value as f64 / WEI;
    let usd = eth_usd();
    let fee = p.fee_wei as f64 / WEI;
    Ok(serde_json::json!({ "send_atomic": p.tx.value.to_string(), "fee_atomic": p.fee_wei.to_string(),
        "send_eth": eth, "fee_eth": fee, "usd_per_eth": usd, "send_usd": usd.map(|u| u * eth), "fee_usd": usd.map(|u| u * fee) }))
}

/// ⭐ SEND ETHER THE PERSON HOLDS — one EIP-1559 transfer, signed with the key of their 24 words, sent through their private source.
pub(crate) fn eth_reviewed_send(to: String, send_atomic: String, fee_atomic: String) -> Result<serde_json::Value, String> {
    let (rpc, p) = eth_plan(&to, native_units(&send_atomic)?)?;
    reviewed_network_fee(p.fee_wei, &fee_atomic)?;
    publish_eth(rpc, p)
}

fn publish_eth(rpc: usdmd_node::eth_rpc::EthRpc, p: EthPlan) -> Result<serde_json::Value, String> {
    let raw = p.tx.sign(&eth_secret()?).ok_or("the transfer could not be signed")?; // CLASSICAL-CRYPTO-EXEMPT: Ethereum's own signature (outside chain)
    let h = rpc.send_raw(&raw)?;
    Ok(serde_json::json!({ "txid": format!("0x{}", hex::encode(h)), "fee_max_eth": p.fee_wei as f64 / WEI,
        "sent_atomic": p.tx.value.to_string(), "fee_atomic": p.fee_wei.to_string(), "verdict": "PUBLISHED" }))
}

// ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// ⭐⭐ NATIVE HOLDINGS H4 — SOL THE PERSON HOLDS, SELF-CUSTODIALLY (AGENTS.md §1 TRUE NORTH STAR; audit N2).
// The key: `blake3("MUSD/sol-holding/v1", phrase)` is an Ed25519 seed (the node's one exempt Solana site, `usdmd_node::sol`); a send
// is one System Program transfer in Solana's own wire format, signed with it, through the person's private Solana source
// (this machine or a .onion, `MONEROUSD_SOL_RPC_URL`). Spendable = the finalized balance; arriving = confirmed above it.
// Solana's rent rule is checked before signing: an account that would be left holding less than the rent-exempt minimum (and not
// zero), or a new recipient that would receive less than it, is refused with the reason, never sent to fail.
// DIGITAL-CASH-PRIVACY-REVIEWED: a Solana address on Solana's public chain, read by the person's own private source.
// AI RESISTANT: (c) the person's key, on Solana; every send is behind the wallet's approval naming amount, address and fee.
// CLASSICAL-CRYPTO-EXEMPT: Solana's keys and signatures, on Solana (an outside chain admits only its own primitive).
fn sol_seed() -> Result<[u8; 32], String> {
    let phrase = open_saved_phrase()
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or("your SOL needs this device's persisted 24 words — restore once more to persist them")?;
    let mut h = blake3::Hasher::new_derive_key("MUSD/sol-holding/v1");
    h.update(phrase.as_bytes());
    Ok(*h.finalize().as_bytes())
}

fn sol_source() -> Result<usdmd_node::sol::SolRpc, String> {
    // the person's own source when one is set; else the vault's custodians, three agreeing, through Tor (H4-source)
    usdmd_node::sol::SolRpc::from_env()
        .or_else(|| crate::chain_proxy::url("sol").and_then(|u| usdmd_node::sol::SolRpc::at(&u)))
        .ok_or_else(|| "the wallet could not open its Solana reader on this device — your SOL is safe on its own chain; it shows once the reader starts".to_string())
}

fn sol_usd() -> Option<f64> {
    wallet_asset_price_blocking("SOL".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

// As with Ether, a provisional credit cannot increase the allowance and a
// visible debit must reduce it. Recompute both sides after any restart or
// rollback. A missing observation cannot establish what is available.
fn sol_funds(rpc: &usdmd_node::sol::SolRpc, addr: &str) -> Result<(u64, u64, u64), String> {
    let finalized = rpc.balance(addr, "finalized")?;
    let confirmed = rpc.balance(addr, "confirmed")?;
    Ok((finalized.min(confirmed), finalized, confirmed))
}

pub(crate) fn sol_holding_blocking() -> Result<serde_json::Value, String> {
    let owner = holding_owner()?;
    let addr = usdmd_node::sol::address(&usdmd_node::sol::public_key(&sol_seed()?)); // CLASSICAL-CRYPTO-EXEMPT: Solana's own key (outside chain)
    let rpc = sol_source()?;
    let (available, fin, conf) = sol_funds(&rpc, &addr)?;
    let lps = usdmd_node::sol::LAMPORTS_PER_SOL as f64;
    let usd = sol_usd();
    exact_holding(&owner, available as u128, usdmd_node::sol::LAMPORTS_PER_SOL as u128, serde_json::json!({
        "coin": "SOL", "name": "SOL",
        "sol": conf as f64 / lps, "spendable_sol": available as f64 / lps, "arriving_sol": conf.saturating_sub(fin) as f64 / lps,
        "outgoing_pending": available < fin,
        "receive_address": addr, "usd_per_sol": usd, "usd": usd.map(|u| u * conf as f64 / lps),
    }))
}

fn sol_plan(to: &str, lamports: u64) -> Result<(usdmd_node::sol::SolRpc, Vec<u8>, u64), String> {
    if lamports == 0 {
        return Err("enter a SOL amount above 0".into());
    }
    let to_key = usdmd_node::sol::parse_address(to).ok_or("that is not a Solana address")?;
    let seed = sol_seed()?;
    let from = usdmd_node::sol::public_key(&seed); // CLASSICAL-CRYPTO-EXEMPT: Solana's own key (outside chain)
    if to_key == from {
        return Err("that is this wallet's own Solana address — nothing was sent".into());
    }
    let rpc = sol_source()?;
    let bh = rpc.latest_blockhash()?;
    let message = usdmd_node::sol::transfer_message(&from, &to_key, lamports, &bh);
    let fee = rpc.fee_for(&message)?;
    let (have, _, _) = sol_funds(&rpc, &usdmd_node::sol::address(&from))?;
    let rent = rpc.rent_exempt_min()?;
    let lps = usdmd_node::sol::LAMPORTS_PER_SOL as f64;
    let need = lamports.checked_add(fee).ok_or("the transfer's cost overflows")?;
    let left = have.checked_sub(need).ok_or_else(|| format!("your SOL covers {:.9} SOL finalized; this send needs {:.9} SOL with its fee — nothing was sent", have as f64 / lps, need as f64 / lps))?;
    if left > 0 && left < rent {
        return Err(format!("Solana would close this account below its minimum ({:.9} SOL would remain, the minimum is {:.9}): send all of it, or {:.9} SOL less", left as f64 / lps, rent as f64 / lps, (rent - left) as f64 / lps));
    }
    if rpc.balance(to, "finalized").unwrap_or(0) == 0 && lamports < rent {
        return Err(format!("that address holds no SOL yet, and Solana opens an account only with at least {:.9} SOL — nothing was sent", rent as f64 / lps));
    }
    Ok((rpc, message, fee))
}

/// The confirmation's numbers before anything is signed: Solana's own fee for this exact transfer.
pub(crate) fn sol_send_quote_blocking(to: String, send_atomic: String) -> Result<serde_json::Value, String> {
    let amount = u64::try_from(native_units(&send_atomic)?).map_err(|_| "SOL amount out of range")?;
    let (_, _, fee) = sol_plan(&to, amount)?;
    let sol = amount as f64 / usdmd_node::sol::LAMPORTS_PER_SOL as f64;
    let usd = sol_usd();
    let f = fee as f64 / usdmd_node::sol::LAMPORTS_PER_SOL as f64;
    Ok(serde_json::json!({ "send_atomic": send_atomic, "fee_atomic": fee.to_string(),
        "send_sol": sol, "fee_sol": f, "usd_per_sol": usd, "send_usd": usd.map(|u| u * sol), "fee_usd": usd.map(|u| u * f) }))
}

/// ⭐ SEND SOL THE PERSON HOLDS — one System Program transfer, signed with the key of their 24 words.
pub(crate) fn sol_reviewed_send(to: String, send_atomic: String, fee_atomic: String) -> Result<serde_json::Value, String> {
    let amount = u64::try_from(native_units(&send_atomic)?).map_err(|_| "SOL amount out of range")?;
    let (rpc, message, fee) = sol_plan(&to, amount)?;
    reviewed_network_fee(u128::from(fee), &fee_atomic)?;
    publish_sol(rpc, message, amount, fee)
}

fn publish_sol(rpc: usdmd_node::sol::SolRpc, message: Vec<u8>, amount: u64, fee: u64) -> Result<serde_json::Value, String> {
    let tx = usdmd_node::sol::sign_transaction(&sol_seed()?, &message); // CLASSICAL-CRYPTO-EXEMPT: Solana's own signature (outside chain)
    let sig = rpc.send(&tx)?;
    Ok(serde_json::json!({ "txid": sig, "sent_atomic": amount.to_string(), "fee_atomic": fee.to_string(), "verdict": "PUBLISHED" }))
}

/// ⭐⭐ S1b — SWAP MONERO THE PERSON HOLDS, from their own Monero keys, through the SAT pools: to SAT (the SAT/XMR deposit order) or to
/// Bitcoin (SAT/XMR then SAT/BTC, paid to a fresh address of the person's own Bitcoin vault). No USDm is minted.
pub(crate) fn xmr_swap_quote_blocking(to: String, xmr: f64) -> Result<serde_json::Value, String> {
    if to.trim() == "USDm" {
        return xmr_usdm_quote(xmr);
    }
    let b = defi_buy::defi_book_blocking("XMR".into(), xmr, 0.0)?;
    if b["open"].as_bool() != Some(true) {
        return Err("the SAT/XMR market is not open on this chain yet — nothing was swapped".into());
    }
    let (sat, fee) = net_of_swap_fee(b["quote_sat"].as_f64().unwrap_or(0.0));
    let usd = xmr_usd();
    let fee_usd = swap_fee_usd(usd.map(|u| u * xmr));
    match to.trim() {
        "SAT" => Ok(serde_json::json!({ "to": "SAT", "xmr": xmr, "send_usd": usd.map(|u| u * xmr), "receive_sat": sat, "app_fee_sat": fee, "app_fee_usd": fee_usd })),
        // ANY-TO-ANY: SAT/XMR, then the target coin's own batch, paid to the person's own holding of it
        c if POOLED_TARGETS.contains(&c) && c != "XMR" => {
            let x = defi_buy::defi_book_blocking(c.into(), 0.0, sat)?;
            if x["open"].as_bool() != Some(true) {
                return Err(format!("the SAT/{c} market is not open on this chain yet — nothing was swapped"));
            }
            let mut q = serde_json::json!({ "to": c, "xmr": xmr, "send_usd": usd.map(|u| u * xmr), "via_sat": sat, "app_fee_sat": fee, "app_fee_usd": fee_usd });
            receive_fields(&mut q, c, x["quote_coin"].as_f64().unwrap_or(0.0));
            Ok(q)
        }
        other => Err(format!("{other} is not a swap the Monero holding offers (USDm, SAT, BTC, ETH, SOL or ZEC)")),
    }
}

/// An amount of Monero in whole piconero; an amount under one piconero is refused.
fn xmr_units(xmr: f64) -> Result<u64, String> {
    let units = (xmr * XMR_ATOMIC).round();
    if !(units.is_finite() && units >= 1.0) {
        return Err("enter a Monero amount above 0".into());
    }
    Ok(units as u64)
}

/// ⭐⭐ ONE ROW — MONERO TO USDm FROM THE HOLDING, its confirmation before anything is relayed: the USDm the reserve mints for this
/// Monero at the chain's mark and backing ratio (`held_usdm_plan`, the custodians' own rule), the deposit that buys it, what stays
/// held, and Monero's own fee for that transfer (built, not relayed, to this wallet's own address: the same one-destination shape
/// the deposit has), every figure in dollars too.
fn xmr_usdm_quote(xmr: f64) -> Result<serde_json::Value, String> {
    let units = xmr_units(xmr)?;
    let (usdm, deposit) = crate::held_usdm_plan("XMR", units)?;
    let own = xmr_wallet()?.address()?;
    let fee = xmr_transfer(&own, deposit as f64 / XMR_ATOMIC, false)?["fee"].as_u64().unwrap_or(0) as f64 / XMR_ATOMIC;
    let usd = xmr_usd();
    let dep = deposit as f64 / XMR_ATOMIC;
    // the cash-in fee the mint owes (`owe_cash_in_fee`), shown before anything is relayed
    let cash_in = crate::interface_fee(crate::usdm_to_atomic(usdm)?, crate::FEE_BPS_CASH) as f64 / 1e8;
    Ok(serde_json::json!({
        "to": "USDm", "xmr": xmr, "usd_per_xmr": usd, "send_usd": usd.map(|u| u * dep), "deposit_xmr": dep,
        "receive_usdm": usdm, "backing_usd": usd.map(|u| (u * dep - usdm).max(0.0)), "cash_in_fee_usd": cash_in,
        "network_fee_xmr": fee, "network_fee_usd": usd.map(|u| u * fee), "stays_xmr": units.saturating_sub(deposit) as f64 / XMR_ATOMIC,
    }))
}

pub(crate) fn xmr_swap_blocking(to: String, xmr: f64) -> Result<serde_json::Value, String> {
    if to.trim() == "USDm" {
        // the Buy card's own deposit to Monero's reserve, paid from the person's own Monero keys
        return crate::held_coin_buy_usdm("XMR", xmr_units(xmr)?, false, |addr, exact| {
            let sent = xmr_send_blocking(addr.to_string(), exact as f64 / XMR_ATOMIC)?;
            sent["txid"].as_str().map(str::to_string).ok_or_else(|| "Monero named no transaction — nothing was sent".to_string())
        });
    }
    let q = match to.trim() {
        "SAT" => defi_buy::buy_sat_deposit_blocking("XMR".into(), xmr, SAT_DEFAULT_BUCKET)?,
        // ANY-TO-ANY: the one payout rule (`own_payout`): Bitcoin's own vault, or the person's Ether, SOL or Zcash
        c if POOLED_TARGETS.contains(&c) && c != "XMR" => {
            let payout = own_payout(c)?.ok_or("a pooled coin always has its own payout")?;
            defi_buy::swap_via_sat_deposit_blocking("XMR".into(), xmr, SAT_DEFAULT_BUCKET, c.into(), payout)?
        }
        other => return Err(format!("{other} is not a swap the Monero holding offers (USDm, SAT, BTC, ETH, SOL or ZEC)")),
    };
    let sent = fund_pool_order("XMR", &q, |addr, exact| xmr_send_blocking(addr, exact as f64 / XMR_ATOMIC))?;
    Ok(serde_json::json!({ "to": to, "via": "SAT pools", "swap_id": q["swap_id"], "txid": sent["txid"], "fee_xmr": sent["fee_xmr"], "fee_piconero":sent["fee_piconero"], "verdict": "PUBLISHED" }))
}

// ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// ⭐⭐ NATIVE HOLDINGS H2 — MONERO THE PERSON HOLDS, SELF-CUSTODIALLY (AGENTS.md §1 TRUE NORTH STAR; audit N2).
//
// The keys: 32 bytes `blake3("MUSD/xmr-holding/v1", phrase)` become Monero's standard deterministic wallet
// (`usdmd_node::bridge::monero_wallet_from_key`, the node's one exempt Monero-curve site): restore-able from the 24 words, and from
// the same spend key by any Monero wallet. Every scan, signature and range proof of the Monero chain is done by the MONERO PROJECT'S
// OWN `monero-wallet-rpc` (BORROWED: the custody lane runs the same binary, found the same way, `xmr_supervisor::find_binary`) —
// this code only starts it, opens the wallet and asks it for the balance, an address and a transfer.
// Its route: bound to 127.0.0.1 with no login; its daemon an ONION Monero daemon of the node's cross-check set through Tor
// (`--proxy`, `--untrusted-daemon`), or an operator's own daemon on this machine (`MONEROUSD_XMR_DAEMON_URL`, loopback only) —
// never a clearnet daemon. Its port is fixed per data folder, so a restarted wallet re-attaches instead of starting a second one.
// DIGITAL-CASH-PRIVACY-REVIEWED: Monero's own privacy carries the coin; nothing of the cash layer travels with it.
// LOCAL-STORAGE-REQUIRED: Monero's wallet file (`xmr-holding/holding`), a cache of what the words restore.
// bound: one wallet process (~100 MB, as a custodian's); reads f(this wallet's own Monero activity), never f(the MonerousD chain).
// AI RESISTANT: (c) the person's key, on Monero; every send is behind the wallet's approval naming amount, address and fee.
// CLASSICAL-CRYPTO-EXEMPT: Monero's keys and signatures, on Monero (an outside chain admits only its own primitive).
const XMR_FILE: &str = "holding";
const XMR_ATOMIC: f64 = 1e12;

fn xmr_dir() -> std::path::PathBuf {
    wallet_file("xmr-holding")
}

fn xmr_keys() -> Result<([u8; 32], [u8; 32], String), String> {
    let phrase = open_saved_phrase()
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or("your Monero needs this device's persisted 24 words — restore once more to persist them")?;
    let mut h = blake3::Hasher::new_derive_key("MUSD/xmr-holding/v1");
    h.update(phrase.as_bytes());
    Ok(usdmd_node::bridge::monero_wallet_from_key(h.finalize().as_bytes(), usdmd_node::bridge::xmr_net_byte())) // CLASSICAL-CRYPTO-EXEMPT: Monero's own keys (outside chain)
}

/// The daemon the holding follows and the proxy that reaches it: an operator's loopback daemon (no proxy), else an onion daemon of
/// the cross-check set through the node's Tor SOCKS. `Err` names what is missing; nothing starts on a clearnet daemon.
fn xmr_route() -> Result<(String, Option<String>), String> {
    if let Ok(u) = std::env::var("MONEROUSD_XMR_DAEMON_URL") {
        let u = u.trim().trim_end_matches('/').to_string();
        if is_loopback_url(&u) {
            return Ok((u, None));
        }
        if !u.contains(".onion") {
            return Err("MONEROUSD_XMR_DAEMON_URL names a clearnet host — your Monero is read only from this machine or an onion daemon".into());
        }
    }
    // ⭐ XMR-DAEMON-PICK (2026-11-29; the user's wallet sat on "Starting your Monero wallet…": monero-wallet-rpc logged
    // `no_connection_to_daemon` against the list's FIRST onion, and through Tor 4 of the first 5 did not answer at all, only plowsoff…
    // did). The daemons are tried in order, each through its own Tor forward, and the first that answers `/get_height` is used (kept
    // for the process; a dead one is skipped next start). An operator's own Tor SOCKS still names the first daemon as before.
    let daemons = usdmd_node::xmr_daemons::daemons();
    if daemons.is_empty() {
        return Err("no onion Monero daemon is known for this network".into());
    }
    if let Some(socks) = std::env::var("MONEROUSD_TOR_SOCKS").ok().filter(|s| !s.trim().is_empty()) {
        return Ok((daemons[0].clone(), Some(socks)));
    }
    static PICKED: Mutex<Option<String>> = Mutex::new(None);
    if let Some(p) = PICKED.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return Ok((p, Some(String::new())));
    }
    let probe = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(45)).build();
    let mut tried = 0usize;
    for (n, daemon) in daemons.iter().enumerate() {
        let hp = daemon.trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/');
        let Some((host, port)) = hp.rsplit_once(':') else { continue };
        let Ok(remote) = port.parse::<u16>() else { continue };
        let local = xmr_port().wrapping_add(1 + n as u16).max(1025);
        if !crate::tor::ensure_onion_forward(host, remote, local) {
            return Err("no private route to Monero yet (this device's Tor has not started) — your Monero is safe; it shows once the route is up".into());
        }
        tried += 1;
        let url = format!("http://127.0.0.1:{local}");
        if probe.get(&format!("{url}/get_height")).call().is_ok() {
            eprintln!("[xmr-holding] Monero daemon {} of {} answers through Tor: the wallet follows it", n + 1, daemons.len());
            *PICKED.lock().unwrap_or_else(|e| e.into_inner()) = Some(url.clone());
            return Ok((url, Some(String::new())));
        }
    }
    Err(format!("none of the {tried} Monero daemons this wallet knows answered through Tor yet — your Monero is safe on its own chain; the wallet keeps trying"))
}

/// Whether `url` names THIS machine: its host, parsed (never a substring, so `http://evil.example/127.0.0.1` is not), is
/// `127.0.0.1`, `localhost` or `[::1]`. The one decider for every loopback-only Monero setting.
fn is_loopback_url(url: &str) -> bool {
    let rest = url.trim().trim_start_matches("http://");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if authority.starts_with("[::1]") { "[::1]" } else { authority.rsplit_once(':').map_or(authority, |(h, _)| h) };
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

fn xmr_port() -> u16 {
    let h = blake3::hash(xmr_dir().to_string_lossy().as_bytes());
    20000 + (u16::from_le_bytes([h.as_bytes()[0], h.as_bytes()[1]]) % 20000)
}

static XMR_SPAWN: Mutex<bool> = Mutex::new(false);

/// ⛔ XMR-OPEN-RACE (lane speed5-b4, 2026-12-07): open-or-make the holding's wallet file is ONE step at a time in this process.
/// MEASURED (ui-live-xmr-exit, 704ac2c3e, holding wallet-rpc.log 15:33:53–15:34:01): the Holdings view and Buy's way back (A-F244)
/// both reached a fresh holding in the same second; both `open_wallet` calls failed (no file yet), both called `generate_from_keys`,
/// and the second failed `file_exists`, so Buy USDm with Monero ended with no deposit address. Under this lock the second caller
/// finds the file the first made and opens it. Held only across the open-or-make calls (each ≤ the RPC's own 120 s timeout).
static XMR_OPEN: Mutex<()> = Mutex::new(());

/// The holding's wallet process: re-attached when it already answers on its port, else started once and waited for (≤ 60 s).
fn xmr_wallet() -> Result<usdmd_node::xmr_rpc::WalletRpc, String> {
    // an operator's own monero-wallet-rpc already running on this machine (`MONEROUSD_XMR_WALLET_RPC_URL`, loopback only, as the
    // daemon's override is): attached, never started; a non-loopback value is ignored, never followed off this machine
    let url = std::env::var("MONEROUSD_XMR_WALLET_RPC_URL")
        .ok()
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| is_loopback_url(u))
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", xmr_port()));
    let rpc = usdmd_node::xmr_rpc::WalletRpc::at(&url).ok_or("the Monero wallet's local address was refused")?;
    if rpc.get_version().is_err() {
        let mut started = XMR_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        if !*started {
            // the app's own sidecar first (H2-bundle), then where the custody lane finds it (an operator's install)
            let bin = find_bundled_binary("monero-wallet-rpc")
                .or_else(usdmd_node::xmr_supervisor::find_binary)
                .ok_or("the Monero wallet program is not installed beside this app")?;
            let (daemon, socks) = xmr_route()?;
            std::fs::create_dir_all(xmr_dir()).map_err(|e| format!("Monero wallet folder: {e}"))?;
            let host_port = daemon.trim_start_matches("http://").trim_start_matches("https://").to_string();
            let mut cmd = std::process::Command::new(bin);
            cmd.args(["--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", &xmr_port().to_string(), "--disable-rpc-login", "--non-interactive"])
                .arg("--wallet-dir")
                .arg(xmr_dir())
                .args(["--daemon-address", &host_port])
                .arg("--log-file")
                .arg(xmr_dir().join("wallet-rpc.log"));
            match socks.as_deref() {
                // an operator's Tor SOCKS port: the daemon is reached through it, untrusted
                Some(s) if !s.is_empty() => {
                    cmd.args(["--proxy", s, "--untrusted-daemon"]);
                }
                // the wallet's own Tor forwards a loopback port to the onion daemon: untrusted, no proxy flag
                Some(_) => {
                    cmd.arg("--untrusted-daemon");
                }
                None => {
                    cmd.arg("--trusted-daemon"); // the operator's own daemon on this machine
                }
            }
            if let Some(f) = usdmd_node::xmr_supervisor::network_flag(usdmd_node::bridge::xmr_net_byte()) {
                cmd.arg(f);
            }
            // XMR-REGTEST-FORKS: the daemon names its network before the wallet program starts, so a regtest daemon gets the
            // flag its forks need; a daemon that has not answered starts nothing (the next read asks again)
            let info = xmr_daemon_info()
                .ok_or("Monero's daemon has not answered yet — your Monero is safe on its own chain; the wallet asks again")?;
            if let Some(f) = xmr_mismatch_flag_for(&info) {
                cmd.arg(f);
            }
            cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            cmd.spawn().map_err(|e| format!("the Monero wallet did not start: {e}"))?;
            *started = true;
        }
        drop(started);
        let t0 = crate::sim_clock::Instant::now();
        while rpc.get_version().is_err() {
            if t0.elapsed() > Duration::from_secs(60) {
                return Err("the Monero wallet did not answer within 60 s — nothing was read or sent".into());
            }
            crate::sim_clock::nap(Duration::from_millis(500));
        }
    }
    // A wallet still scanning can report a low height. Preserve its file and
    // account history across opens. Only a missing wallet needs a scan start.
    let _one = XMR_OPEN.lock().unwrap_or_else(|e| e.into_inner());
    let opened = rpc.call("open_wallet", serde_json::json!({ "filename": XMR_FILE, "password": "" })).is_ok();
    if !opened {
        let (spend, view, address) = xmr_keys()?;
        let mut p = xmr_restore_options(&address, xmr_daemon_info().as_ref());
        p["spendkey"] = serde_json::json!(hex::encode(spend)); // CLASSICAL-CRYPTO-EXEMPT: Monero's own spend key, handed to Monero's own wallet (outside chain)
        p["view".to_string() + "key"] = serde_json::json!(hex::encode(view)); // CLASSICAL-CRYPTO-EXEMPT: Monero's own view key, handed to Monero's own wallet (outside chain)
        rpc.call("generate_from_keys", p)?;
    }
    Ok(rpc)
}

/// ⭐ XMR-RESTORE-FLOOR — the Monero height no holding of this wallet can have received below: about eight days before the Monero
/// holding shipped (2026-11-28), read 2026-11-29 from an onion daemon at 3,816,917 (≈720 blocks a day).
const XMR_HOLDING_FLOOR: u64 = 3_811_000;

/// A newly restored wallet can already own change, refunds and payouts.
/// The latest block gives no lower bound on their age. Start at the
/// holding's earliest supported height on mainnet and at zero elsewhere.
/// An unknown network also scans from zero. The wallet file retains scan
/// progress across subsequent opens, including after long absences.
fn xmr_restore_options(address: &str, info: Option<&serde_json::Value>) -> serde_json::Value {
    serde_json::json!({
        "filename": XMR_FILE, "address": address, "password": "", "autosave_current": true,
        "restore_height": info.map_or(0, xmr_floor_for),
    })
}

/// The answering daemon's `get_info`, read once a process and kept (a network never changes under a running wallet; only its
/// `nettype` is read from the kept answer, never its height). `None` while no daemon answers: nothing is kept, the next call
/// asks again, each ask bounded by 45 s. One read serves the floor ([`xmr_floor_for`]) and the wallet program's flags
/// ([`xmr_mismatch_flag_for`]).
fn xmr_daemon_info() -> Option<serde_json::Value> {
    static INFO: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    if let Some(v) = INFO.get() {
        return Some(v.clone());
    }
    let v = xmr_route().ok().and_then(|(url, _)| {
        ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(45)).build().get(&format!("{url}/get_info")).call().ok()
            .and_then(|r| r.into_json::<serde_json::Value>().ok())
    })?;
    Some(INFO.get_or_init(|| v).clone())
}

/// ⛔ XMR-REGTEST-FORKS (lane eco, 2026-12-07): the flag Monero's own wallet program needs to follow this daemon (pure, for the
/// pin). A regtest daemon (`nettype` "fakechain") has every hard fork at height 1, and a wallet program started without
/// `--allow-mismatched-daemon-version` refuses every refresh against it ("Unexpected hard fork version v16 at height 120",
/// `wallet2.cpp:3536 incorrect_fork_version`), so the holding never answered and Receive never showed an address. MEASURED: lap 14a
/// (fd11 1d81063e0, 10:51) ui-live-native-swaps red at "Receive XMR shows the person's own address" (the holding's
/// `wallet-rpc.log`: that refusal at every refresh for 3 min), and ui-live-xmr-holding red at the same step on 2026-12-02. BORROWED:
/// Monero's own functional tests run `monero-wallet-rpc --allow-mismatched-daemon-version` against their regtest daemon, and this
/// node's regtest driver and every rig's custody wallets do the same (`xmr_regtest.rs`, measured 2026-09-21). Mainnet, stagenet
/// and testnet daemons, and an answer that names no network, get no flag: Monero's version check stays on wherever real coins
/// move (SAFE-FALLBACK: an unnamed network keeps the check, the stricter side).
fn xmr_mismatch_flag_for(info: &serde_json::Value) -> Option<&'static str> {
    (info["nettype"].as_str() == Some("fakechain")).then_some("--allow-mismatched-daemon-version")
}

/// The floor a daemon's `get_info` answer implies: the mainnet constant only for a daemon that says it is mainnet (pure, for the pin).
fn xmr_floor_for(info: &serde_json::Value) -> u64 {
    let mainnet = info["nettype"].as_str().map(|n| n == "mainnet").or_else(|| info["mainnet"].as_bool()).unwrap_or(false);
    if mainnet { XMR_HOLDING_FLOOR } else { 0 }
}

#[cfg(test)]
mod swap_earn_ask_tests {
    /// ⛔ BTC-SWAP-ASK — a swap or an Earn deposit the holding does not offer, or an amount that is no amount, is refused BEFORE anything
    /// is asked of the node or started (no node runs in this test: a call that reached the network would fail with a transport error,
    /// not these words). Red before: the Bitcoin swap to USDm started a private-deposit plan before it looked at the amount, and the
    /// quote read the node's BTC price before it looked at the target.
    /// TWO-PARTY-REVIEWED: a refusal decided by the wallet alone, before any other party; the crossing (the shipped wallet swapping
    /// held coins through the SAT pools on two simulated nodes) is the UI flow ui-live-coin-swaps.
    #[test]
    fn a_swap_or_earn_the_holding_does_not_offer_is_refused_before_anything_is_asked() {
        let refused = |r: Result<serde_json::Value, String>, words: &str, what: String| match r {
            Err(e) => assert!(e.contains(words), "⛔ {what}: refused for another reason ({e}), so it reached past the ask"),
            Ok(v) => panic!("⛔ {what}: was not refused: {v}"),
        };
        for amount in [0.0, -0.5, f64::NAN, f64::INFINITY] {
            refused(super::btc_swap_blocking("USDm".into(), amount, 0, 0, 0), "enter an amount of Bitcoin", format!("a BTC to USDm swap of {amount}"));
            refused(super::btc_swap_quote_blocking("SAT".into(), amount), "enter an amount of Bitcoin", format!("a BTC to SAT quote of {amount}"));
        }
        for to in ["DOGE", "BTC", "", "usdm"] {
            refused(super::btc_swap_blocking(to.into(), 0.01, 0, 0, 0), "is not a swap the Bitcoin holding offers", format!("a BTC swap to {to}"));
            refused(super::btc_swap_quote_blocking(to.into(), 0.01), "is not a swap the Bitcoin holding offers", format!("a BTC quote to {to}"));
        }
        for coin in ["BTC", "XMR", "DOGE"] {
            refused(super::coin_earn_quote_blocking(coin.into(), 1.0), "is not a held coin the Earn page provides from", format!("an Earn quote in {coin}"));
            refused(super::coin_earn_blocking(coin.into(), 1.0, "1".into()), "is not a held coin the Earn page provides from", format!("an Earn deposit in {coin}"));
        }
        refused(super::coin_earn_blocking("ETH".into(), 0.0, "1".into()), "enter an amount of ETH", "an Earn deposit of no Ether".to_string());
        refused(super::coin_earn_quote_blocking("SOL".into(), 1e-12), "enter an amount of SOL", "an Earn quote under one lamport".to_string());
        refused(super::coin_max_blocking("DOGE".into(), "swap".into()), "is not a coin this wallet holds on its own chain", "the most of DOGE".to_string());
        // CONTROL: every offered target with a real amount passes the ask (what follows it asks the node, which this test does not run)
        for to in ["USDm", "SAT", "XMR", "ETH", "SOL", "ZEC"] {
            assert_eq!(super::btc_swap_ask(to, 0.01), Ok(to), "CONTROL: a BTC swap to {to} is offered");
        }
    }
}

#[cfg(test)]
mod xmr_loopback_tests {
    /// The Monero settings that point at programs on THIS machine (`MONEROUSD_XMR_DAEMON_URL`, `MONEROUSD_XMR_WALLET_RPC_URL`) take a
    /// local host only, read by parsing the host. Red before: the daemon's check was a substring, so a clearnet URL whose path
    /// or user part named 127.0.0.1 was followed off the machine with no proxy.
    /// TWO-PARTY-REVIEWED: a pure parse of one setting string; the crossing (the shipped wallet attached to a separate Monero
    /// wallet program) is the UI flow ui-live-xmr-exit against `harness::xmr_holding_rpc`, a second process's server.
    #[test]
    fn only_a_local_host_counts_as_this_machine() {
        for ok in ["http://127.0.0.1:18081", "http://localhost:18082/", "http://[::1]:18083", "127.0.0.1:5"] {
            assert!(super::is_loopback_url(ok), "{ok} is this machine");
        }
        for bad in ["http://evil.example/127.0.0.1", "http://127.0.0.1@evil.example:80", "http://127.0.0.1.evil.example:80", "http://localhost.evil:1", "http://abc.onion:18081", ""] {
            assert!(!super::is_loopback_url(bad), "⛔ {bad} was taken for this machine");
        }
    }
}

#[cfg(test)]
mod xmr_floor_tests {
    /// XMR-FLOOR-NET: the mainnet floor never applies to a regtest ("fakechain"), stagenet or testnet daemon, and an answer that names
    /// no network gives no floor (nothing is deleted on a guess). Red before: the floor was the mainnet constant on every network.
    #[test]
    fn restored_monero_includes_old_change_even_after_a_long_absence() {
        use serde_json::json;
        let make = |info: &serde_json::Value| super::xmr_restore_options("holding-address", Some(info));
        let first = super::XMR_HOLDING_FLOOR;
        let change_at = first + 100;
        for age in [10, 11, 100, 10_000] {
            let tip = change_at + age;
            let main = make(&json!({"nettype":"mainnet", "height":tip}));
            assert_eq!(main["restore_height"], first);
            assert_eq!(main["address"], "holding-address");
            assert_eq!(main["filename"], super::XMR_FILE);
            assert_eq!(main["autosave_current"], true);
            assert_eq!(make(&json!({"nettype":"fakechain","height":tip}))["restore_height"], 0);
            assert_eq!(make(&json!({"height":tip}))["restore_height"], 0);
            if age > 10 {
                assert!(tip - 10 > change_at, "the previous scan would miss the change");
            }
        }
        assert_eq!(super::xmr_restore_options("holding-address", None)["restore_height"], 0);
    }

    /// TWO-PARTY-REVIEWED: the other side is monerod, whose `get_info` answer shapes are the input here; the crossing itself (the shipped
    /// wallet against a real regtest monerod) is the real-node check ui-live-xmr-holding.
    #[test]
    fn xmr_floor_applies_on_monero_mainnet_only() {
        let f = |v: serde_json::Value| super::xmr_floor_for(&v);
        assert_eq!(f(serde_json::json!({ "nettype": "mainnet", "height": 3_820_000 })), super::XMR_HOLDING_FLOOR);
        assert_eq!(f(serde_json::json!({ "nettype": "fakechain", "height": 312 })), 0, "⛔ a regtest daemon was given mainnet's floor");
        assert_eq!(f(serde_json::json!({ "nettype": "stagenet", "height": 1_900_000 })), 0);
        assert_eq!(f(serde_json::json!({ "nettype": "testnet" })), 0);
        assert_eq!(f(serde_json::json!({ "mainnet": true })), super::XMR_HOLDING_FLOOR, "an older daemon's boolean");
        assert_eq!(f(serde_json::json!({ "height": 5 })), 0, "no network named: no floor");
    }

    /// XMR-REGTEST-FORKS: the wallet program is told to follow a mismatched daemon only when that daemon names itself regtest
    /// ("fakechain"); every real network, and an answer naming none, keeps Monero's version check. Red before: the holding started
    /// its wallet program with no such flag on any network, so on a regtest daemon every refresh was refused.
    /// TWO-PARTY-REVIEWED: the other side is monerod's `get_info`; the crossing (the shipped wallet's Receive against a real
    /// regtest monerod) is the real-node check ui-live-xmr-holding.
    #[test]
    fn xmr_wallet_follows_a_regtest_daemon_and_keeps_the_version_check_everywhere_else() {
        let f = |v: serde_json::Value| super::xmr_mismatch_flag_for(&v);
        assert_eq!(f(serde_json::json!({ "nettype": "fakechain", "height": 120 })), Some("--allow-mismatched-daemon-version"));
        assert_eq!(f(serde_json::json!({ "nettype": "mainnet", "height": 3_820_000 })), None, "⛔ mainnet lost Monero's version check");
        assert_eq!(f(serde_json::json!({ "nettype": "stagenet" })), None);
        assert_eq!(f(serde_json::json!({ "nettype": "testnet" })), None);
        assert_eq!(f(serde_json::json!({ "mainnet": false, "height": 5 })), None, "no network named: the check stays");
    }
}

fn xmr_usd() -> Option<f64> {
    wallet_asset_price_blocking("XMR".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE MONERO HOLDING — balance, unlocked (spendable), its dollars at the chain's XMR mark, and the address to receive more.
pub(crate) fn xmr_holding_blocking() -> Result<serde_json::Value, String> {
    let owner = holding_owner()?;
    let rpc = xmr_wallet()?;
    rpc.refresh()?;
    let (bal, unlocked, _) = rpc.balance()?;
    let address = rpc.address()?;
    let usd = xmr_usd();
    exact_holding(&owner, unlocked as u128, XMR_ATOMIC as u128, serde_json::json!({
        "coin": "XMR", "name": "Monero",
        "xmr": bal as f64 / XMR_ATOMIC, "spendable_xmr": unlocked as f64 / XMR_ATOMIC,
        "arriving_xmr": bal.saturating_sub(unlocked) as f64 / XMR_ATOMIC,
        "receive_address": address, "usd_per_xmr": usd, "usd": usd.map(|u| u * bal as f64 / XMR_ATOMIC),
    }))
}

fn xmr_transfer(to: &str, xmr: f64, relay: bool) -> Result<serde_json::Value, String> {
    let amount = (xmr * XMR_ATOMIC).round();
    if !(amount >= 1.0) {
        return Err("enter a Monero amount above 0".into());
    }
    if !usdmd_node::bridge::is_monero_address(to.trim()) {
        return Err("that is not a Monero address".into());
    }
    let rpc = xmr_wallet()?;
    rpc.call("transfer", xmr_request(to, amount as u64, relay, false))
}

fn xmr_request(to: &str, amount: u64, relay: bool, metadata: bool) -> serde_json::Value {
    serde_json::json!({
        "destinations": [{ "address": to.trim(), "amount": amount }], "account_index": 0, "priority": 1,
        "get_tx_key": false, "do_not_relay": !relay, "get_tx_metadata": metadata,
    })
}

// Monero Wallet RPC transfer + relay_tx. A fresh plan may use different inputs
// after review. Check it before relay and submit only that plan. Never persist
// its metadata or return it to the webview. A lost reply is indeterminate.
fn xmr_review(
    to: &str, units: &str, approved: Option<&str>,
    mut call: impl FnMut(&str, serde_json::Value) -> Result<serde_json::Value, String>,
) -> Result<serde_json::Value, String> {
    let amount = u64::try_from(native_units(units)?).map_err(|_| "Monero amount out of range")?;
    let plan = call("transfer", xmr_request(to, amount, false, approved.is_some()))?;
    let fee = plan["fee"].as_u64().filter(|v| *v > 0).ok_or("Missing Monero fee.")?;
    if plan["amount"].as_u64() != Some(amount) || amount.checked_add(fee).is_none() {
        return Err("Monero did not confirm the requested amount.".into());
    }
    let Some(approved) = approved else {
        return Ok(serde_json::json!({"send_atomic":units, "fee_atomic":fee.to_string(),
            "send_xmr":amount as f64 / XMR_ATOMIC, "fee_xmr":fee as f64 / XMR_ATOMIC}));
    };
    reviewed_network_fee(fee.into(), approved)?;
    let hash = plan["tx_hash"].as_str().filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
        && h.bytes().any(|b| b != b'0')).ok_or("Missing Monero transaction id.")?;
    let metadata = plan["tx_metadata"].as_str().filter(|m| !m.is_empty() && m.len() % 2 == 0
        && m.bytes().all(|b| b.is_ascii_hexdigit())).ok_or("Missing Monero submission data.")?;
    let response = call("relay_tx", serde_json::json!({"hex":metadata}))
        .map_err(|_| "Monero submission uncertain. Check history before sending again.")?;
    if response["tx_hash"].as_str() != Some(hash) {
        return Err("Monero submission uncertain. Check history before sending again.".into());
    }
    Ok(serde_json::json!({"txid":hash, "sent_atomic":units, "fee_atomic":fee.to_string(), "verdict":"PUBLISHED"}))
}

#[test]
fn monero_direct_review_checks_the_plan_before_relay() {
    use serde_json::json;
    let hash = "ab".repeat(32);
    let amount = "9007199254740993";
    let plan = json!({"amount":9007199254740993_u64,"fee":19,"tx_hash":hash,"tx_metadata":"aabb"});
    let q = xmr_review("recipient", amount, None, |method, args| {
        assert_eq!(method, "transfer");
        assert_eq!(args["do_not_relay"], true);
        assert_eq!(args["get_tx_metadata"], false);
        assert_eq!(args["destinations"], json!([{"address":"recipient","amount":9007199254740993_u64}]));
        Ok(plan.clone())
    }).unwrap();
    assert_eq!(q["send_atomic"], amount);
    assert_eq!(q["fee_atomic"], "19");
    assert!(q.get("tx_metadata").is_none());
    for (key, bad) in [("amount",json!(1)), ("fee",json!(18)), ("fee",json!(0)), ("fee",json!(null)),
        ("tx_hash",json!("0".repeat(64))), ("tx_metadata",json!("xx")), ("tx_metadata",json!(null))] {
        let mut changed = plan.clone();
        changed[key] = bad;
        assert!(xmr_review("recipient", amount, Some("19"), |method, _| {
            assert_eq!(method, "transfer", "a mismatched plan cannot reach relay");
            Ok(changed.clone())
        }).is_err());
    }
    for reply in [Ok(json!({"tx_hash":hash})), Ok(json!({"tx_hash":"cd".repeat(32)})), Err("lost".to_string())] {
        let mut calls = 0;
        let r = xmr_review("recipient", amount, Some("19"), |method, args| {
            calls += 1;
            if calls == 1 {
                assert_eq!(method, "transfer");
                assert_eq!(args["do_not_relay"], true);
                assert_eq!(args["get_tx_metadata"], true);
                return Ok(plan.clone());
            }
            assert_eq!(method, "relay_tx");
            assert_eq!(args, json!({"hex":"aabb"}));
            reply.clone()
        });
        assert_eq!(calls, 2);
        if reply == Ok(json!({"tx_hash":hash})) {
            assert_eq!(r.unwrap(), json!({"txid":hash,"sent_atomic":amount,"fee_atomic":"19","verdict":"PUBLISHED"}));
        } else {
            assert!(r.is_err());
        }
    }
}

fn xmr_direct(to: &str, units: &str, approved: Option<&str>) -> Result<serde_json::Value, String> {
    if !usdmd_node::bridge::is_monero_address(to.trim()) {
        return Err("Enter a Monero address.".into());
    }
    let owner = holding_owner()?;
    let rpc = xmr_wallet()?;
    xmr_review(to, units, approved, |method, args| {
        if holding_owner()? != owner {
            return Err("The active wallet changed. Review the payment again.".into());
        }
        rpc.call(method, args)
    })
}

pub(crate) fn xmr_send_quote_blocking(to: String, send_atomic: String) -> Result<serde_json::Value, String> {
    let mut q = xmr_direct(&to, &send_atomic, None)?;
    let usd = xmr_usd();
    q["usd_per_xmr"] = serde_json::json!(usd);
    q["send_usd"] = serde_json::json!(q["send_xmr"].as_f64().zip(usd).map(|(a,p)| a * p));
    q["fee_usd"] = serde_json::json!(q["fee_xmr"].as_f64().zip(usd).map(|(a,p)| a * p));
    Ok(q)
}

pub(crate) fn xmr_reviewed_send(to: String, send_atomic: String, fee_atomic: String) -> Result<serde_json::Value, String> {
    xmr_direct(&to, &send_atomic, Some(&fee_atomic))
}

/// ⭐ SEND MONERO THE PERSON HOLDS — one Monero transaction, built, signed and relayed by Monero's own wallet.
pub(crate) fn xmr_send_blocking(to: String, xmr: f64) -> Result<serde_json::Value, String> {
    let r = xmr_transfer(&to, xmr, true)?;
    let txid = r["tx_hash"].as_str().ok_or("Monero did not accept the payment — nothing was sent")?;
    Ok(serde_json::json!({ "txid": txid, "fee_xmr": r["fee"].as_u64().unwrap_or(0) as f64 / XMR_ATOMIC, "fee_piconero":r["fee"].as_u64().map(|f| f.to_string()), "verdict": "PUBLISHED" }))
}

// ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// ⭐⭐ NATIVE HOLDINGS H5c — ZCASH THE PERSON HOLDS, SHIELDED, SELF-CUSTODIALLY (AGENTS.md §1 TRUE NORTH STAR;
// docs/ZCASH-HOLD-AND-BRIDGE-DEEP-AUDIT-20261128.md H5 REVISED, H5b's shape).
//
// The keys: 32 bytes `blake3("MUSD/zec-holding/v1", phrase)` are the account's ZIP 32 seed, handed to `zec-light` on `init` and
// `send` only, over loopback. Every scan, proof and signature of the Zcash chain is done by `zec-light` (`monerousd-zec-light/`),
// Zcash's own light-wallet stack (librustzcash) in a program of its own, shipped beside the app as monero-wallet-rpc is (BORROWED:
// H2). This code starts it, and asks it for the address, a sync, the balance, a fee quote and a send.
// Its source: the vault custodians' own zebrad light-wallet endpoints (H5a), each behind a local Tor forwarder
// (`chain_proxy::zec_servers`); `zec-light` counts a tip or a tree state only where three custodians agree, and trial-decrypts every
// compact block itself, so no custodian learns a note or an address.
// ORCHARD ONLY: the address carries an Orchard receiver alone; a send to an address with none is refused before anything is built.
// DIGITAL-CASH-PRIVACY-REVIEWED: Zcash's shielded pool carries the coin; nothing of the cash layer travels with it.
// LOCAL-STORAGE-REQUIRED: `zec-holding/zec-wallet.sqlite`, a cache of what the words restore (the account's viewing key and notes).
// bound: one helper process; its store grows with this person's own Zcash notes only, never with the MonerousD chain.
// AI RESISTANT: (c) the person's key, on Zcash; every send is behind the wallet's approval naming amount, address and fee.
// CLASSICAL-CRYPTO-EXEMPT: Zcash's keys, proofs and signatures, on Zcash (an outside chain admits only its own primitive).
const ZAT: f64 = 1e8;

fn zec_dir() -> std::path::PathBuf {
    wallet_file("zec-holding")
}

fn zec_seed_hex() -> Result<String, String> {
    let phrase = open_saved_phrase()
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or("your Zcash needs this device's persisted 24 words — restore once more to persist them")?;
    let mut h = blake3::Hasher::new_derive_key("MUSD/zec-holding/v1");
    h.update(phrase.as_bytes());
    Ok(hex::encode(h.finalize().as_bytes()))
}

/// The Zcash network the holding follows: `MONEROUSD_ZEC_NET` = `main` | `test` | `regtest`; unset, it follows `MONEROUSD_NET`
/// (testnet → Zcash's testnet, else mainnet), as the Monero holding's network does (`bridge::xmr_net_byte`).
fn zec_net() -> &'static str {
    match std::env::var("MONEROUSD_ZEC_NET").as_deref() {
        Ok("main") | Ok("mainnet") => return "main",
        Ok("test") | Ok("testnet") => return "test",
        Ok("regtest") => return "regtest",
        _ => {}
    }
    match std::env::var("MONEROUSD_NET").as_deref() {
        Ok("testnet") | Ok("test") => "test",
        Ok("regtest") => "regtest",
        _ => "main",
    }
}

fn zec_port() -> u16 {
    let h = blake3::hash(zec_dir().to_string_lossy().as_bytes());
    20000 + (u16::from_le_bytes([h.as_bytes()[2], h.as_bytes()[3]]) % 20000)
}

static ZEC_SPAWN: Mutex<bool> = Mutex::new(false);

// A missed reply can mean the helper already submitted the payment.
// Only repeat operations that do not create a transaction.
fn zec_startup_retry(method: &str) -> bool {
    matches!(method, "init" | "balance" | "sync" | "quote")
}

#[test]
fn zec_never_repeats_an_unanswered_submission() {
    assert!(zec_startup_retry("quote"));
    for method in ["send_reviewed", "send", "unknown"] {
        assert!(!zec_startup_retry(method));
    }
}

/// One call to the holding's `zec-light`, started once and waited for (≤ 30 s) when it does not answer.
fn zec_call(method: &str, params: serde_json::Value, timeout: Duration) -> Result<serde_json::Value, String> {
    let url = format!("http://127.0.0.1:{}", zec_port());
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let post = |a: &ureq::Agent| a.post(&url).send_json(body.clone()).ok().and_then(|r| r.into_json::<serde_json::Value>().ok());
    let mut got = post(&agent);
    if got.is_none() && !zec_startup_retry(method) {
        return Err("Zcash submission uncertain. Check your history before sending again.".into());
    }
    if got.is_none() {
        let mut started = ZEC_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        if !*started {
            let bin = std::env::var("MONEROUSD_ZEC_LIGHT_BIN")
                .ok()
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_file())
                .or_else(|| find_bundled_binary("zec-light"))
                .ok_or("the Zcash light wallet is not installed beside this app")?;
            std::fs::create_dir_all(zec_dir()).map_err(|e| format!("Zcash wallet folder: {e}"))?;
            let mut cmd = std::process::Command::new(bin);
            cmd.arg("--data").arg(zec_dir()).args(["--listen", &format!("127.0.0.1:{}", zec_port()), "--network", zec_net()]);
            for k in ["--nu5", "--nu6", "--nu6_1", "--nu7"] {
                // a regtest zebrad's activation heights, named by the rig (`MONEROUSD_ZEC_NU5` …)
                if let Ok(v) = std::env::var(format!("MONEROUSD_ZEC_{}", k.trim_start_matches("--").to_ascii_uppercase())) {
                    cmd.args([k, v.trim()]);
                }
            }
            let log = std::fs::File::create(zec_dir().join("zec-light.log")).map_err(|e| format!("Zcash wallet log: {e}"))?;
            cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(log);
            cmd.spawn().map_err(|e| format!("the Zcash light wallet did not start: {e}"))?;
            *started = true;
        }
        drop(started);
        let t0 = crate::sim_clock::Instant::now();
        while got.is_none() {
            if t0.elapsed() > Duration::from_secs(30) {
                return Err("the Zcash light wallet did not answer within 30 s — nothing was read or sent".into());
            }
            crate::sim_clock::nap(Duration::from_millis(300));
            got = post(&agent);
        }
    }
    let v = got.unwrap_or_default();
    match v.get("result") {
        Some(r) => Ok(r.clone()),
        None => Err(v["error"]["message"].as_str().unwrap_or("the Zcash light wallet gave no answer").to_string()),
    }
}

/// ⭐ ZEC-AGREE-ONE-RULE (lane eco, 2026-12-07) — the identical answers `zec-light` requires for a Zcash tip or tree state: ITS rule
/// (`monerousd-zec-light/src/main.rs` `AGREE`), read here, never the wallet's own count for the other chains (`chain_proxy::AGREE`,
/// two with a majority). The pin `zec_agree_is_zec_lights_own_rule…` fails the build's tests the day the two differ.
/// MEASURED why (lap 15h, fd12 40d81a7ad, ui-live-zec-holding): the wallet handed zec-light its own source `chain_proxy::AGREE` = 2
/// times and zec-light, needing 3, refused every read: "fewer than 3 of this vault's custodians agree on Zcash's tip (2 answered)" —
/// a person with their own Zcash node could never see their Zcash, and two reachable custodians passed this precheck only to fail
/// in zec-light.
pub(crate) const ZEC_LIGHT_AGREE: usize = 3;

/// The sources zec-light is handed for the person's OWN Zcash light-wallet source: that one source, once for each answer zec-light's
/// rule counts. It is the person's own node on this machine, so its one answer is theirs to trust (as `MONEROUSD_SOL_RPC_URL` is for
/// SOL); zec-light still asks it every time, so a source that stops answering shows nothing.
fn zec_own_sources(own: String) -> Vec<String> {
    vec![own; ZEC_LIGHT_AGREE]
}

fn zec_servers() -> Result<Vec<String>, String> {
    // the person's OWN Zcash light-wallet source when one is set (this machine only); otherwise the vault's custodians and the public
    // sources, three agreeing (H5a)
    if let Some(own) = std::env::var("MONEROUSD_ZEC_LWD_URL").ok().map(|u| u.trim().to_string()).filter(|u| u.starts_with("http://127.0.0.1:") || u.starts_with("http://localhost:")) {
        return Ok(zec_own_sources(own));
    }
    let s = crate::chain_proxy::zec_servers();
    if s.len() < ZEC_LIGHT_AGREE {
        return Err(format!("no private Zcash source yet ({} of the {ZEC_LIGHT_AGREE} agreeing sources reachable) — your Zcash is safe; it shows once {ZEC_LIGHT_AGREE} answer", s.len()));
    }
    Ok(s)
}

fn zec_usd() -> Option<f64> {
    wallet_asset_price_blocking("ZEC".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE ZCASH HOLDING — made from the words on first use (born at the agreed tip: a new holding has no history), synced to the tip
/// three custodians agree on, then spendable, arriving, dollars at the chain's ZEC mark, and the shielded address to receive more.
pub(crate) fn zec_holding_blocking() -> Result<serde_json::Value, String> {
    let owner = holding_owner()?;
    let servers = zec_servers()?;
    let a = zec_call("init", serde_json::json!({ "seed_hex": zec_seed_hex()?, "servers": servers }), Duration::from_secs(120))?;
    let sync = zec_call("sync", serde_json::json!({ "servers": servers }), Duration::from_secs(600))?;
    let b = zec_call("balance", serde_json::json!({}), Duration::from_secs(30))?;
    let available = b["spendable_zat"].as_u64().ok_or("The wallet did not report a spendable balance.")?;
    let spendable = available as f64 / ZAT;
    let arriving = b["arriving_zat"].as_u64().ok_or("The wallet did not report a pending balance.")? as f64 / ZAT;
    let usd = zec_usd();
    exact_holding(&owner, available as u128, ZAT as u128, serde_json::json!({
        "coin": "ZEC", "name": "Zcash",
        "zec": spendable + arriving, "spendable_zec": spendable, "arriving_zec": arriving,
        "receive_address": a["address"], "usd_per_zec": usd, "usd": usd.map(|u| u * (spendable + arriving)),
        "tip": sync["tip"], "scanned_height": b["scanned_height"],
    }))
}

/// The confirmation's numbers before anything is signed: Zcash's own ZIP 317 fee for this exact send.
pub(crate) fn zec_send_quote_blocking(to: String, send_atomic: String) -> Result<serde_json::Value, String> {
    let amount = zec_units(&send_atomic)?;
    let q = zec_call("quote", serde_json::json!({ "to": to.trim(), "zat": amount }), Duration::from_secs(60))?;
    let fee = q["fee_zat"].as_u64().filter(|n| *n > 0).ok_or("Missing Zcash fee.")?;
    let usd = zec_usd();
    Ok(serde_json::json!({ "send_atomic": send_atomic, "fee_atomic": fee.to_string(),
        "send_usd": usd.map(|u| u * amount as f64 / ZAT), "fee_usd": usd.map(|u| u * fee as f64 / ZAT) }))
}

fn zec_units(text: &str) -> Result<u64, String> {
    u64::try_from(native_units(text)?).map_err(|_| "The Zcash amount is out of range.".to_string())
}

pub(crate) fn zec_reviewed_send(to: String, send_atomic: String, fee_atomic: String) -> Result<serde_json::Value, String> {
    let amount = zec_units(&send_atomic)?;
    let fee = zec_units(&fee_atomic)?;
    let servers = zec_servers()?;
    let result = zec_call("send_reviewed", serde_json::json!({
        "to": to.trim(), "zat": amount, "fee_zat": fee, "seed_hex": zec_seed_hex()?, "servers": servers
    }), Duration::from_secs(300))?;
    zec_publication(&result, amount, fee)
}

fn zec_publication(result: &serde_json::Value, amount: u64, fee: u64) -> Result<serde_json::Value, String> {
    let uncertain = "Zcash submission uncertain. Check your history before sending again.";
    let ids = result["txids"].as_array().filter(|ids| ids.len() == 1).ok_or(uncertain)?;
    let txid = ids.first().and_then(|t| t.as_str()).ok_or(uncertain)?;
    if txid.len() != 64 || !txid.bytes().all(|c| c.is_ascii_hexdigit()) || txid.bytes().all(|c| c == b'0')
        || result["sent_zat"].as_u64() != Some(amount) || result["fee_zat"].as_u64() != Some(fee)
    {
        return Err(uncertain.into());
    }
    Ok(serde_json::json!({ "verdict": "PUBLISHED", "txid": txid, "sent_atomic": amount.to_string(), "fee_atomic": fee.to_string() }))
}

#[test]
fn zec_review_requires_one_matching_submission() {
    assert_eq!(zec_units("25000001"), Ok(25000001));
    assert!(zec_units("18446744073709551616").is_err());
    let mut receipt = serde_json::json!({ "txids": ["ab".repeat(32)], "sent_zat": 25000001, "fee_zat": 10000 });
    assert!(zec_publication(&receipt, 25000001, 10000).is_ok());
    assert!(zec_publication(&receipt, 25000000, 10000).is_err());
    assert!(zec_publication(&receipt, 25000001, 10001).is_err());
    for ids in [vec![], vec!["0".repeat(64)], vec!["ab".repeat(32), "cd".repeat(32)]] {
        receipt["txids"] = serde_json::json!(ids);
        assert!(zec_publication(&receipt, 25000001, 10000).is_err());
    }
}

/// ⭐ ZIP 317's fee for one piece: 5,000 zatoshis a logical action with a grace of two (a one-recipient Orchard send is two actions).
const ZEC_PIECE_FEE_ZAT: u64 = 10_000;

/// The person's own shielded Zcash address (the holding's), where a swap to ZEC pays.
fn zec_address() -> Result<String, String> {
    let servers = zec_servers()?;
    let a = zec_call("init", serde_json::json!({ "seed_hex": zec_seed_hex()?, "servers": servers }), Duration::from_secs(120))?;
    a["address"].as_str().map(str::to_string).ok_or_else(|| "the Zcash holding has no address yet".to_string())
}

/// ⭐⭐ R-HOME — THE PERSON'S OWN ADDRESS ON `coin`'s CHAIN, where a refund goes home (docs/BRIDGE-REFUND-DEEP-AUDIT-20261128.md R1):
/// Bitcoin `""` (this wallet's own vault, a fresh address a piece), Monero and Zcash the shielded holding's address, Ether and SOL
/// the holding's one account. Every swap's target payout above reads the same keys; this is their one spelling for a refund.
pub(crate) fn own_home_address(coin: &str) -> Result<String, String> {
    match coin {
        "BTC" => Ok(String::new()),
        "XMR" => xmr_wallet()?.address(),
        "ZEC" => zec_address(),
        "ETH" => Ok(eth_checksum(&eth_address()?)), // CLASSICAL-CRYPTO-EXEMPT: the person's own Ethereum address (outside chain)
        "SOL" => Ok(usdmd_node::sol::address(&usdmd_node::sol::public_key(&sol_seed()?))), // CLASSICAL-CRYPTO-EXEMPT: Solana's own key (outside chain)
        other => Err(format!("{other} has no holding in this wallet")),
    }
}

/// ⭐⭐ B5-WALLET — SWAP HELD ZCASH THROUGH THE SAT POOLS, the other held coins' shape: the amount is cut into Zcash's standard pieces
/// (`peg_pool::split_to_coin_denoms`, 0.01 to 1,000 ZEC), each sent shielded from the person's own key to its own diversified deposit
/// address of the vault (three custodians agreeing on it, `chain_proxy::zec_deposit_address`), each minting a coin note and swapping as
/// a sealed order among everyone's pieces; a remainder under the smallest piece stays held. Payouts go to the person's own holding.
/// bound: one deposit and one shielded send a piece; f(this wallet's amount), never f(the chain).
/// AI RESISTANT: (c) the person's key on Zcash, behind the wallet's approval naming the pieces and the fees in dollars.
/// The swap's confirmation before anything is signed is every pieced coin's one quote, read from Zcash's row (`rungs_quote`: the
/// pieces, what stays held, and Zcash's ZIP 317 fee for one shielded send a piece, in dollars).
pub(crate) fn zec_swap_quote_blocking(to: String, zec: f64) -> Result<serde_json::Value, String> {
    rungs_quote(held_row("ZEC")?, zec, &to)
}

/// ⭐⭐ B5-WALLET — the swap itself: each piece's deposit opened, then sent shielded from the person's own key to that deposit's address.
pub(crate) fn zec_swap_blocking(to: String, zec: f64, piece_fee_atomic: String) -> Result<serde_json::Value, String> {
    rungs_swap(held_row("ZEC")?, zec, &to, &piece_fee_atomic)
}

/// A coin's own row of the bridge's table.
fn held_row(ticker: &str) -> Result<&'static usdmd_node::bridge_assets::BridgeCoin, String> {
    usdmd_node::bridge_assets::by_ticker(ticker).ok_or_else(|| format!("{ticker} is not a coin the bridge holds"))
}

/// ⭐⭐ ONE ROW — A HELD COIN'S SWAP IN ITS STANDARD PIECES (lane eco, 2026-12-07; user that day: "make sure that adding new supported
/// assets is easy"). Ether's, SOL's and Zcash's swaps each kept their own copy of this loop (B3-MIX, UI-SOL-SWAP, B5-WALLET); one loop
/// now serves every coin a swap cuts into its standard pieces, read from its row: the amount in the row's decimals is cut into the
/// row's pieces (`peg_pool::split_to_coin_denoms` on its coin ledger), each piece is its own SAT deposit order with its own one-time
/// address, sent from the person's own key by the row's own chain (`direct_piece_send`, by address kind); a remainder under the smallest piece
/// stays held. `to`: SAT; a pooled coin, paid to the person's own holding of it (`own_payout`, asked once a piece: a fresh Bitcoin
/// address a piece); or USDm: from a coin with a reserve of its own, every piece is its own deposit to that reserve
/// (`usdm_direct_swap`, A-F357); from a coin with none, the pools pay a fresh address of the person's own Monero for this swap
/// alone, whose arrivals the runner deposits to Monero's reserve and mints (`usdm_hop_open`, `usdm_hops_tick`).
/// bound: one deposit and one transfer a piece; f(this wallet's amount), never f(the chain).
/// AI RESISTANT: (c) the person's key on the coin's chain, behind the wallet's approval naming the pieces and the fees.
/// ⭐ THE FEE THE PERSON APPROVED (Codex review of 786501c2b): `piece_fee_atomic` is the confirmation's own figure for one piece's
/// transfer, in the chain's units (`rungs_quote`), carried through the approval to here. Every piece is sent at no more than it
/// (`direct_piece_send`), whatever the chain's fee has become since: a fee that rose after the approval refuses the piece before it
/// is sent, never a figure the swap reads for itself.
fn rungs_swap(row: &'static usdmd_node::bridge_assets::BridgeCoin, amount: f64, to: &str, piece_fee_atomic: &str) -> Result<serde_json::Value, String> {
    let (rungs, rest) = rung_pieces(row, amount)?;
    let to = if to.trim().eq_ignore_ascii_case("USDm") { "USDm".to_string() } else { to.trim().to_uppercase() };
    let to = to.as_str();
    let pooled = POOLED_TARGETS.contains(&to) && to != row.ticker;
    if !(to == "SAT" || to == "USDm" || pooled) {
        let mut offers = vec!["SAT", "USDm"];
        offers.extend(POOLED_TARGETS.iter().filter(|t| **t != row.ticker));
        return Err(format!("{to} is not a swap the {} holding offers ({})", row.name, offers.join(", ")));
    }
    let approved = native_units(piece_fee_atomic).map_err(|_| "the swap names no approved network fee — nothing was sent".to_string())?;
    if to == "USDm" && usdm_direct(row) {
        return usdm_direct_swap(row, &rungs, rest, approved);
    }
    let hop = if to == "USDm" { Some(usdm_hop_open(row.ticker)?) } else { None };
    let target = match &hop {
        Some(_) => usdm_hop_coin()?.ticker,
        None => to,
    };
    let unit = 10f64.powi(row.decimals as i32);
    let mut sent = Vec::new();
    for g in &rungs {
        let piece = *g as f64 / unit;
        let payout = match &hop {
            Some(h) => Some(h.address.clone()),
            None => own_payout(to)?,
        };
        let q = match payout {
            None => defi_buy::buy_sat_deposit_blocking(row.ticker.into(), piece, SAT_DEFAULT_BUCKET)?,
            Some(p) => defi_buy::swap_via_sat_deposit_blocking(row.ticker.into(), piece, SAT_DEFAULT_BUCKET, target.into(), p)?,
        };
        let r = fund_pool_order(row.ticker, &q, |addr, exact| direct_piece_send(row, &addr, exact, approved, || Ok(())))?;
        sent.push(serde_json::json!({ "swap_id": q["swap_id"], "piece": piece, "txid": r["txid"] }));
    }
    let mut out = serde_json::json!({ "to": to, "via": "SAT pools, in standard pieces", "pieces": sent, "verdict": "PUBLISHED" });
    out[format!("kept_{}", row.ticker.to_lowercase())] = serde_json::json!(rest as f64 / unit);
    if let Some(h) = hop {
        out["via"] = serde_json::json!(format!("SAT pools to an address of your own {}, then its reserve mints the USDm", usdm_hop_coin()?.name));
        out["hop_index"] = serde_json::json!(h.index);
    }
    Ok(out)
}

/// The standard pieces of `amount` of a coin (its row's decimals and denominations), and the remainder they leave.
fn rung_pieces(row: &usdmd_node::bridge_assets::BridgeCoin, amount: f64) -> Result<(Vec<u64>, u64), String> {
    let atomic = (amount * 10f64.powi(row.decimals as i32)).round();
    if !(atomic.is_finite() && atomic >= 1.0) {
        return Err(format!("enter an amount of {}", row.name));
    }
    let (rungs, rest) = usdmd_node::peg_pool::split_to_coin_denoms(row.coin_ledger, atomic as u64);
    if rungs.is_empty() {
        let least = row.coin_denoms.iter().copied().filter(|d| *d > 0).min().unwrap_or(0) as f64 / 10f64.powi(row.decimals as i32);
        return Err(format!("the smallest {} swap is {least} {} (one standard piece) — nothing was sent", row.name, row.ticker));
    }
    Ok((rungs, rest))
}

/// ⭐⭐ ONE ROW — A PIECED COIN'S SWAP CONFIRMATION, before anything is signed (lane eco, 2026-12-07). Ether's, SOL's and Zcash's
/// quotes were three copies of one shape (B3-MIX, UI-SOL-SWAP, B5-WALLET) with their own words for the same refusal; one quote now
/// serves every coin `rungs_swap` sends, read from its row: the row's pieces of the amount (`rung_pieces`, which refuses before any
/// chain is asked), the coin chain's own fee for one transfer a piece (`piece_fee`, by address kind), the dollars at the chain's own
/// mark for the coin (`coin_usd`), the wallet's swap fee in dollars, and for USDm what the coin's own reserve mints for every piece
/// (`usdm_direct_quote`, A-F357) or, from a coin with no reserve, what the hop through the reserve coin is expected to mint
/// (`usdm_via_hop_quote`). The keys the page reads are the row's own (`swap_<ticker>`, `kept_<ticker>`, `fee_<ticker>`).
/// bound: one fee read a quote; f(this wallet's amount), never f(the chain).
/// AI RESISTANT: (c) nothing is signed here; the person approves the pieces and every cost in dollars before `rungs_swap` sends.
/// The fee is read ONCE and the quote names it in the chain's units (`piece_fee_atomic`): the figure the person approves and the
/// swap is bound by (`rungs_swap`), with whether it is a maximum (`piece_fee_is_max`: Ether's) or the fee itself.
fn rungs_quote(row: &'static usdmd_node::bridge_assets::BridgeCoin, amount: f64, to: &str) -> Result<serde_json::Value, String> {
    let (rungs, rest) = rung_pieces(row, amount)?;
    let fee_atomic = piece_fee_atomic(row)?;
    let mut q = rungs_quote_json(row, &rungs, rest, fee_atomic as f64 / 10f64.powi(native_decimals(row) as i32), coin_usd(row.ticker), to);
    q["piece_fee_atomic"] = serde_json::json!(fee_atomic.to_string());
    q["piece_fee_is_max"] = serde_json::json!(piece_fee_is_max(row));
    if to.trim().eq_ignore_ascii_case("USDm") {
        if usdm_direct(row) {
            usdm_direct_quote(&mut q, row, &rungs)?;
        } else {
            let swap = rungs.iter().sum::<u64>() as f64 / 10f64.powi(row.decimals as i32);
            usdm_via_hop_quote(&mut q, row, swap)?;
        }
    }
    Ok(q)
}

/// ⭐⭐ ONE ROW — WHETHER A HELD COIN'S USDm IS MINTED BY ITS OWN RESERVE (A-F357; user 2026-12-13: Ether, SOL and Zcash mint USDm
/// directly at the backing ratio, as Bitcoin and Monero do). A coin whose row names a USDm ledger deposits into that reserve; only a
/// coin with none goes through the pools to Monero's (`usdm_hop_open`). The quote, the swap and the approval's words all ask here.
fn usdm_direct(row: &usdmd_node::bridge_assets::BridgeCoin) -> bool {
    row.psm_ledger.is_some()
}

/// The route a pieced coin's swap to `to` takes, in the words its approval names (`wallet_eth_swap` and its siblings).
pub(crate) fn pieced_route(ticker: &str, to: &str) -> &'static str {
    match usdmd_node::bridge_assets::by_ticker(ticker) {
        Some(row) if to.trim().eq_ignore_ascii_case("USDm") && usdm_direct(row) => "through its own reserve",
        _ => "through the SAT pools",
    }
}

/// The USDm every standard piece mints from the coin's own reserve, each the most the whole piece covers at the chain's mark and
/// backing ratio (`held_usdm_plan`, the custodians' rule). Every piece is planned before any is sent: a piece that mints nothing
/// refuses the whole swap, and nothing was sent.
fn usdm_piece_plan(row: &usdmd_node::bridge_assets::BridgeCoin, rungs: &[u64]) -> Result<Vec<f64>, String> {
    rungs.iter().map(|g| crate::held_usdm_plan(row.ticker, *g).map(|(usdm, _)| usdm)).collect()
}

/// A-F357 — the USDm figures of a pieced coin's swap to its own reserve, from the same plan the swap mints by: what every piece mints,
/// the reserve's backing in dollars, and the wallet's cash-in fee (0.10 % of each piece's mint, owed when it mints,
/// `owe_cash_in_fee`) in place of the pools' swap fee, which this route never pays.
fn usdm_direct_quote(q: &mut serde_json::Value, row: &usdmd_node::bridge_assets::BridgeCoin, rungs: &[u64]) -> Result<(), String> {
    let minted = usdm_piece_plan(row, rungs)?;
    let usdm: f64 = minted.iter().sum();
    let mut fee = 0u64;
    for m in &minted {
        fee = fee.saturating_add(crate::interface_fee(crate::usdm_to_atomic(*m)?, crate::FEE_BPS_CASH));
    }
    let swap = rungs.iter().sum::<u64>() as f64 / 10f64.powi(row.decimals as i32);
    if let Some(o) = q.as_object_mut() {
        o.remove("app_fee_usd");
    }
    q["receive_usdm"] = serde_json::json!(usdm);
    q["piece_usdm"] = serde_json::json!(minted);
    q["via"] = serde_json::json!(format!("{}'s own reserve", row.name));
    q["cash_in_fee_usd"] = serde_json::json!(fee as f64 / 1e8);
    q["backing_usd"] = serde_json::json!(coin_usd(row.ticker).map(|u| (u * swap - usdm).max(0.0)));
    Ok(())
}

/// ⭐⭐ A-F357 — A HELD COIN TO USDm THROUGH ITS OWN RESERVE, in its standard pieces. Every piece is planned first
/// (`usdm_piece_plan`) and the whole order is saved before anything is sent (`UsdmDirect`). Then each piece is its own Buy-card
/// deposit with its own address bound to its mint's blind (`held_coin_buy_usdm`), deposited WHOLE so it leaves the person's key as
/// its standard amount, and sent by the row's own chain at no more than the network fee the order read (`direct_piece_send`). The
/// runner mints each (`runner_mints`). A remainder under the smallest piece stays held.
/// ⭐ A PIECE THAT FAILS STOPS THE SWAP, AND THE REPLY SAYS WHERE IT STOPPED (Codex review of a80ee4cdc). The reply is read back from
/// the saved order (`usdm_direct_report`): the pieces submitted, the pieces uncertain (a payment was asked and its answer was lost,
/// so it may have left the key; its record stays open in Swap history) and the pieces never sent (they stay held, and an open
/// record of one closes). When nothing was submitted and nothing is uncertain, the reply is a plain refusal. Reopening the swap
/// screen reads the same report (`usdm_direct_swaps_blocking`).
/// bound: one deposit record and one transfer a piece, one saved order per swap; f(this wallet's amount), never f(the chain).
/// AI RESISTANT: (c) the person's key on the coin's chain, behind the wallet's approval naming the pieces, the USDm and the fees.
/// `fee_ceiling`: the network fee a piece the person approved (`rungs_swap`), the order's bound on every piece.
fn usdm_direct_swap(row: &'static usdmd_node::bridge_assets::BridgeCoin, rungs: &[u64], rest: u64, fee_ceiling: u128) -> Result<serde_json::Value, String> {
    usdm_piece_plan(row, rungs)?;
    let opened_ms = crate::now_ms();
    let mut order = UsdmDirect {
        id: format!("{}-{opened_ms}", row.ticker),
        coin: row.ticker.to_string(),
        opened_ms,
        fee_ceiling: fee_ceiling.to_string(),
        pieces: rungs.iter().map(|g| DirectPiece { units: *g, state: "planned".into(), ..DirectPiece::default() }).collect(),
    };
    save_usdm_direct(&order).map_err(|e| format!("{e} — nothing was sent"))?;
    let mut stopped = None;
    for i in 0..rungs.len() {
        let paid = crate::held_coin_buy_usdm(row.ticker, rungs[i], true, |addr, exact| {
            order.pieces[i].address = Some(addr.to_string());
            let receipt = direct_piece_send(row, addr, exact, fee_ceiling, || {
                order.pieces[i].state = "sending".into();
                save_usdm_direct(&order).map_err(|e| format!("{e} — this piece was not sent"))
            })?;
            let txid = receipt["txid"].as_str().filter(|t| !t.trim().is_empty()).map(str::to_string)
                .ok_or_else(|| format!("{} named no transaction — check Swap history before trying again", row.name))?;
            let p = &mut order.pieces[i];
            p.state = "sent".into();
            p.txid = Some(txid.clone());
            p.sent_atomic = receipt["sent_atomic"].as_str().map(str::to_string);
            p.fee_atomic = receipt["fee_atomic"].as_str().map(str::to_string);
            // the payment has left: a save lost here leaves the piece `sending`, which its record's paid transaction settles
            let _ = save_usdm_direct(&order);
            Ok(txid)
        });
        if let Err(why) = paid {
            if order.pieces[i].state == "planned" {
                if let Some(addr) = order.pieces[i].address.clone() {
                    close_unpaid_record(&addr);
                }
            }
            stopped = Some(why);
            break;
        }
    }
    let saved = read_usdm_direct().into_iter().find(|o| o.id == order.id).unwrap_or(order);
    let mut out = usdm_direct_report(row, &saved, |a| direct_record(a, false));
    out["to"] = serde_json::json!("USDm");
    out["via"] = serde_json::json!(format!("{}'s own reserve, in standard pieces", row.name));
    out[format!("kept_{}", row.ticker.to_lowercase())] = serde_json::json!(rest as f64 / 10f64.powi(row.decimals as i32));
    match stopped {
        None => {
            out["verdict"] = serde_json::json!("PUBLISHED");
            Ok(out)
        }
        Some(why) if out["submitted_n"] == 0 && out["uncertain_n"] == 0 => {
            drop_usdm_direct(&saved.id);
            Err(why)
        }
        Some(why) => {
            out["verdict"] = serde_json::json!("PARTIAL");
            out["stopped"] = serde_json::json!(why);
            Ok(out)
        }
    }
}

/// ⭐ A-F357 — THE SAVED ORDER OF A SWAP TO USDm THROUGH A COIN'S OWN RESERVE: every piece and how far it got, written before
/// anything is sent and after each step, so a reply cut short and a wallet reopened later both read where the swap stands.
/// `planned` (nothing asked of the chain), `sending` (the payment was asked; its answer may be lost), `sent` (the chain named its
/// transaction, with the units and the network fee it reported). The network fee is bounded by `fee_ceiling`, the figure a piece the
/// person approved.
/// LOCAL-STORAGE-REQUIRED: `usdm-direct.json`, this seed's own file (`wallet_file`): what reopening the swap reads.
/// bound: one row per swap to USDm, dropped three days after it opened once nothing in it is pending or unresolved (an unresolved
/// piece keeps it for good); f(this person's own swaps).
/// CACHE-ONLY: the wallet's own account of what it asked and what the chain answered; each mint is the custodians' threshold object.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct DirectPiece {
    units: u64,
    #[serde(default)]
    state: String,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    sent_atomic: Option<String>,
    #[serde(default)]
    fee_atomic: Option<String>,
    /// What the transfer paid, where its chain states it only after the fact (Ether's receipt: gas used at the price paid), read
    /// once by reopening (`fill_paid_fees`); `fee_atomic` is then Ether's maximum.
    #[serde(default)]
    fee_paid_atomic: Option<String>,
    /// Older orders could store a mined fee before finality. Recheck those on reopen.
    #[serde(default)]
    fee_final: bool,
}

impl DirectPiece {
    fn confirmed_fee(&self) -> Option<&String> {
        self.fee_paid_atomic.as_ref().filter(|_| self.fee_final)
    }
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct UsdmDirect {
    id: String,
    coin: String,
    opened_ms: u64,
    fee_ceiling: String,
    pieces: Vec<DirectPiece>,
}

fn usdm_direct_path() -> std::path::PathBuf {
    wallet_file("usdm-direct.json")
}

fn read_usdm_direct() -> Vec<UsdmDirect> {
    std::fs::read(usdm_direct_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Written whole to a sibling file and renamed over the old one, so a crash mid-write leaves the old rows, never half a file.
fn write_usdm_direct(rows: &[UsdmDirect]) -> Result<(), String> {
    let path = usdm_direct_path();
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(rows).map_err(|e| format!("the USDm swap could not be saved: {e}"))?;
    std::fs::write(&tmp, bytes).map_err(|e| format!("the USDm swap could not be saved: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("the USDm swap could not be saved: {e}"))
}

fn save_usdm_direct(order: &UsdmDirect) -> Result<(), String> {
    let mut rows = read_usdm_direct();
    match rows.iter_mut().find(|o| o.id == order.id) {
        Some(o) => *o = order.clone(),
        None => rows.push(order.clone()),
    }
    write_usdm_direct(&rows)
}

fn drop_usdm_direct(id: &str) {
    let mut rows = read_usdm_direct();
    let before = rows.len();
    rows.retain(|o| o.id != id);
    if rows.len() != before {
        let _ = write_usdm_direct(&rows);
    }
}

/// A piece refused before its payment was asked (its network fee rose, its order could not be saved): the record it opened closes,
/// so Swap history shows no deposit waiting on a payment that never left.
fn close_unpaid_record(address: &str) {
    let Some(key) = crate::current_key_id_hex() else { return };
    let mut list = crate::read_swaps();
    let mut closed = false;
    for s in list.iter_mut().filter(|s| s.key_id_hex == key && s.deposit_address == address && s.funded_txid.is_none() && s.status == "awaiting_deposit") {
        s.status = "cancelled".into();
        closed = true;
    }
    if closed {
        crate::write_swaps(&list);
    }
}

/// What a piece's Buy-card record says (this wallet's own swap file), and, read live, whether its mint is credited for good: the
/// wallet's verified receipt of a settled note with the mint's own commitment and amount (`wallet_swap_status_blocking`).
#[derive(Clone, Debug, PartialEq)]
struct DirectRecord {
    swap_id: String,
    status: String,
    deposit_atomic: Option<u64>,
    funded_txid: Option<String>,
    usdm_out: f64,
    credit_final: bool,
}

fn direct_record(address: &str, live: bool) -> Option<DirectRecord> {
    let key = crate::current_key_id_hex()?;
    let s = crate::read_swaps().into_iter().find(|s| s.key_id_hex == key && s.deposit_address == address)?;
    let mut r = DirectRecord {
        swap_id: s.swap_id.clone(),
        status: s.status.clone(),
        deposit_atomic: s.deposit_atomic,
        funded_txid: s.funded_txid.clone(),
        usdm_out: s.usdm_out,
        credit_final: false,
    };
    if live {
        if let Ok(v) = crate::wallet_swap_status_blocking(s.swap_id.clone()) {
            if let Some(status) = v["status"].as_str() {
                r.status = status.to_string();
            }
            r.credit_final = v["credit_final"].as_bool() == Some(true);
        }
    }
    Some(r)
}

/// How a submitted piece differs from its order, if it does: the deposit its record states (the whole piece), the payment the record
/// names (the transaction the chain named), the units that left the key, the network fee (at most the order's), each where known.
fn direct_piece_mismatch(row: &usdmd_node::bridge_assets::BridgeCoin, p: &DirectPiece, rec: Option<&DirectRecord>, ceiling: Option<u128>) -> Vec<&'static str> {
    let Some(r) = rec else { return vec!["its deposit record is missing"] };
    let mut why = Vec::new();
    if r.deposit_atomic != Some(p.units) {
        why.push("its record states another deposit");
    }
    match (&p.txid, &r.funded_txid) {
        (Some(a), Some(b)) if a != b => why.push("its record names another payment"),
        (_, None) if !matches!(r.status.as_str(), "minted" | "redeemed") => why.push("its record does not name the payment, so it does not mint by itself"),
        _ => {}
    }
    if p.sent_atomic.as_ref().is_some_and(|s| s.parse::<u128>().ok() != Some(native_atomic(row, p.units))) {
        why.push("another amount left the key");
    }
    let above = |fee: Option<&String>| fee.is_some_and(|f| f.parse::<u128>().ok().zip(ceiling).map_or(true, |(f, c)| f > c));
    if above(p.fee_atomic.as_ref()) || above(p.confirmed_fee()) {
        why.push("its network fee is above the order's");
    }
    why
}

/// Where one piece of a swap to USDm ends, as an index of [`usdm_direct_report`]'s outcomes (final, pending, recovered, unresolved,
/// not sent), and, for an unresolved piece whose state and mismatches do not already say it, why. `k`: its state (submitted,
/// uncertain, not sent). Only a record saying the coins came back (`reclaimed`) recovers a piece; a record closed any other way
/// (`cancelled`, `expired`) with nothing minted leaves whatever was paid at its deposit address, which is unresolved.
/// CACHE-ONLY: the wallet's own reading of its records for its screen; every mint is the custodians' threshold object.
fn direct_piece_outcome(k: usize, rec: Option<&DirectRecord>, minted: bool, matches: bool) -> (usize, &'static str) {
    let status = rec.map_or("", |r| r.status.as_str());
    let closed = matches!(status, "cancelled" | "expired");
    match k {
        2 => (4, ""),
        _ if status == "reclaimed" => (2, ""),
        0 if !matches => (3, ""),
        0 if minted && rec.is_some_and(|r| r.credit_final) => (0, ""),
        0 if minted || !closed => (1, ""),
        0 => (3, "it was sent and its deposit record closed with nothing minted: its coins are at its deposit address"),
        _ if closed => (3, "its payment may have left your key and its deposit record closed with nothing minted: anything it paid is at its deposit address"),
        _ => (3, ""),
    }
}

/// ⭐ ONE REPORT OF A SWAP TO USDm, read from its saved order and each piece's record (the swap's own reply, and reopening). Each
/// piece has a `state`, what the wallet knows of its payment: `submitted` (the chain named its payment, or its record did, or it
/// minted), `uncertain` (a payment was asked and no answer is known) or `not_sent`; and an `outcome`, where it ends
/// ([`direct_piece_outcome`]): `final` (minted as its order says and credited for good), `pending` (submitted as its order says, its
/// USDm not credited for good yet), `recovered` (its coins came back), `unresolved` (anything else that may have left the key) or
/// `not_sent`. With the units of each state in the coin, the USDm the submitted pieces' records mint and how much is credited for
/// good, each submitted piece checked against its order, and the network fees: what each piece paid where known, and for an Ether
/// piece not yet mined its maximum.
/// ⛔ Codex review of 786501c2b: a piece never sent, or one whose record closed with nothing minted, is never a delivery. `delivered`
/// is every piece final; `settled` is nothing pending or unresolved (every piece final, recovered or never sent).
/// ⛔ Codex review of 3b2811635: `done` is settled AND every submitted piece's fee known (no Ether piece whose receipt is still
/// unread, `fee_open_n == 0`): the only order reopening may drop, so the fee evidence of a piece stays until its receipt is read.
/// CACHE-ONLY: the wallet's own account of its swap for its screen, from its saved order and records; no chain value moves here.
fn usdm_direct_report(row: &usdmd_node::bridge_assets::BridgeCoin, order: &UsdmDirect, record: impl Fn(&str) -> Option<DirectRecord>) -> serde_json::Value {
    const STATES: [&str; 3] = ["submitted", "uncertain", "not_sent"];
    const OUTCOMES: [&str; 5] = ["final", "pending", "recovered", "unresolved", "not_sent"];
    let unit = 10f64.powi(row.decimals as i32);
    let fee_unit = 10f64.powi(native_decimals(row) as i32);
    let ceiling = order.fee_ceiling.parse::<u128>().ok();
    let capped = piece_fee_is_max(row);
    let (mut units, mut n, mut m) = ([0u64; 3], [0u32; 3], [0u32; 5]);
    let (mut usdm, mut usdm_final, mut wrong) = (0f64, 0f64, 0u32);
    let (mut fee_paid, mut fee_open, mut fee_open_n) = (0u128, 0u128, 0u32);
    let mut pieces = Vec::new();
    for p in &order.pieces {
        let rec = p.address.as_deref().filter(|_| p.state != "planned").and_then(&record);
        let txid = p.txid.clone().or_else(|| rec.as_ref().and_then(|r| r.funded_txid.clone()));
        let minted = rec.as_ref().is_some_and(|r| matches!(r.status.as_str(), "minted" | "redeemed"));
        let k = if p.state == "planned" { 2 } else if txid.is_some() || minted { 0 } else { 1 };
        let why = if k == 0 { direct_piece_mismatch(row, p, rec.as_ref(), ceiling) } else { Vec::new() };
        let (o, note) = direct_piece_outcome(k, rec.as_ref(), minted, why.is_empty());
        let paid = if capped { p.confirmed_fee().cloned() } else { p.fee_atomic.clone() };
        units[k] += p.units;
        n[k] += 1;
        m[o] += 1;
        if k == 0 {
            usdm += rec.as_ref().map_or(0.0, |r| r.usdm_out);
            match (paid.as_deref().and_then(|f| f.parse::<u128>().ok()), p.fee_atomic.as_deref().and_then(|f| f.parse::<u128>().ok())) {
                (Some(f), _) => fee_paid += f,
                (None, Some(cap)) if capped => (fee_open, fee_open_n) = (fee_open + cap, fee_open_n + 1),
                _ => {}
            }
        }
        if o == 0 {
            usdm_final += rec.as_ref().map_or(0.0, |r| r.usdm_out);
        }
        let matches = why.is_empty();
        if !matches {
            wrong += 1;
        }
        pieces.push(serde_json::json!({
            "piece": p.units as f64 / unit, "state": STATES[k], "outcome": OUTCOMES[o], "swap_id": rec.as_ref().map(|r| r.swap_id.clone()),
            "txid": txid, "usdm": rec.as_ref().filter(|_| k == 0).map(|r| r.usdm_out), "fee_atomic": paid,
            "fee_max_atomic": p.fee_atomic.clone().filter(|_| capped), "minted": minted, "final": o == 0, "matches": matches,
            "why": if matches { note.to_string() } else { why.join("; ") },
        }));
    }
    let t = row.ticker.to_lowercase();
    let delivered = !order.pieces.is_empty() && m[0] as usize == order.pieces.len();
    let settled = m[1] == 0 && m[3] == 0;
    let mut out = serde_json::json!({
        "id": order.id, "coin": order.coin, "opened_ms": order.opened_ms, "pieces": pieces, "pieces_n": order.pieces.len(),
        "submitted_n": n[0], "uncertain_n": n[1], "not_sent_n": n[2], "usdm_submitted": usdm, "usdm_final": usdm_final,
        "final_n": m[0], "pending_n": m[1], "recovered_n": m[2], "unresolved_n": m[3], "mismatches": wrong,
        "delivered": delivered, "settled": settled, "done": settled && fee_open_n == 0, "fee_is_max": capped, "fee_open_n": fee_open_n,
    });
    for (k, s) in STATES.iter().enumerate() {
        out[format!("{s}_{t}")] = serde_json::json!(units[k] as f64 / unit);
    }
    out[format!("fee_paid_{t}")] = serde_json::json!(fee_paid as f64 / fee_unit);
    out[format!("fee_open_{t}")] = serde_json::json!(fee_open as f64 / fee_unit);
    out
}

/// ⭐ REOPENING A SWAP TO USDm (Codex review of a80ee4cdc): every saved order of this coin, each piece reconciled with its record
/// read live (`direct_record`), what was submitted, what is uncertain, what was never sent, and which mints are credited for good.
/// Only a done order (nothing pending or unresolved and every fee known, `usdm_direct_report`) is dropped, three days after it opened
/// (`HOP_OPEN_MS`): an order with a piece unresolved stays shown for good (Codex review of 786501c2b), and one with an Ether piece
/// whose receipt is still unread stays until it is read (Codex review of 3b2811635). Ether's paid fee is read here once a piece is
/// mined (`fill_paid_fees`) and kept in the order.
pub(crate) fn usdm_direct_swaps_blocking(coin: String) -> Result<serde_json::Value, String> {
    let row = held_row(coin.trim())?;
    let orders = read_usdm_direct();
    let now = crate::now_ms();
    let (mut keep, mut out, mut changed) = (Vec::new(), Vec::new(), false);
    for mut o in orders {
        if o.coin != row.ticker {
            keep.push(o);
            continue;
        }
        changed |= fill_paid_fees(row, &mut o);
        let report = usdm_direct_report(row, &o, |a| direct_record(a, true));
        if report["done"] == true && now.saturating_sub(o.opened_ms) > HOP_OPEN_MS {
            changed = true;
            continue;
        }
        out.push(report);
        keep.push(o);
    }
    if changed {
        write_usdm_direct(&keep)?;
    }
    Ok(serde_json::json!({ "coin": row.ticker, "swaps": out }))
}

/// What each sent piece paid, for a chain that states it only after the fact (Ether's receipt, `paid_fee_atomic`), read once a
/// piece is final and kept in the order. Whether anything was read.
fn fill_paid_fees(row: &usdmd_node::bridge_assets::BridgeCoin, order: &mut UsdmDirect) -> bool {
    if !piece_fee_is_max(row) {
        return false;
    }
    let mut read = false;
    for p in order.pieces.iter_mut().filter(|p| p.confirmed_fee().is_none()) {
        if let Some(paid) = p.txid.as_deref().and_then(|t| paid_fee_atomic(row, t)) {
            p.fee_paid_atomic = Some(paid.to_string());
            p.fee_final = true;
            read = true;
        }
    }
    read
}

/// Gas is charged even on a revert. Fee evidence alone never establishes delivery.
fn finalized_eth_fee(r: &usdmd_node::eth_rpc::Receipt, finalized: u64) -> Option<u128> {
    if r.block_number == 0 || r.block_number > finalized || r.gas_used == 0 || r.effective_gas_price == 0 {
        return None;
    }
    u128::from(r.gas_used).checked_mul(r.effective_gas_price)
}

#[test]
fn eth_fee_waits_for_finality_including_reopened_orders() {
    let mut r = usdmd_node::eth_rpc::Receipt { success: true, block_number: 12, gas_used: 21_000, effective_gas_price: 3_000_000_000 };
    assert_eq!(finalized_eth_fee(&r, 11), None);
    assert_eq!(finalized_eth_fee(&r, 12), Some(63_000_000_000_000));
    r.success = false;
    assert_eq!(finalized_eth_fee(&r, 13), Some(63_000_000_000_000));
    r.effective_gas_price = u128::MAX;
    assert_eq!(finalized_eth_fee(&r, 13), None);
    let mut p: DirectPiece = serde_json::from_str(r#"{"units":1,"fee_paid_atomic":"123"}"#).unwrap();
    assert!(p.confirmed_fee().is_none());
    p.fee_final = true;
    let reopened: DirectPiece = serde_json::from_value(serde_json::to_value(p).unwrap()).unwrap();
    assert_eq!(reopened.confirmed_fee().map(String::as_str), Some("123"));
}

/// What one sent transfer paid in network fees, where its chain states it after the fact: Ether's receipt (gas used at the price
/// paid per gas), from the person's own Ether source. `None` until final, or where the source cannot say.
fn paid_fee_atomic(row: &usdmd_node::bridge_assets::BridgeCoin, txid: &str) -> Option<u128> {
    use usdmd_node::bridge_assets::AddressKind;
    match row.address_kind {
        AddressKind::Ethereum => {
            let hash: [u8; 32] = hex::decode(txid.trim().trim_start_matches("0x")).ok()?.try_into().ok()?;
            let rpc = eth_source().ok()?;
            let finalized = rpc.finalized_block().ok()?;
            let r = rpc.receipt(&hash).ok()??;
            finalized_eth_fee(&r, finalized)
        }
        AddressKind::Solana | AddressKind::Zcash | AddressKind::Monero | AddressKind::NativeRest => None,
    }
}

/// One piece to its deposit address from the person's own key on the row's own chain, for exactly `units` and a network fee of at
/// most `fee_ceiling` (the figure a piece the person approved): planned first, refused with nothing sent when the fee rose, and
/// `before_publish` (a swap to USDm saves its order as `sending`) runs right before the transfer is handed to the chain. Zcash's
/// reviewed send builds and hands over in one step at exactly that fee, so its piece is `sending` from the start. Every pieced send
/// goes through here: the swap's (to USDm, SAT or a pooled coin) and Earn's deposit.
fn direct_piece_send(row: &usdmd_node::bridge_assets::BridgeCoin, to: &str, units: u64, fee_ceiling: u128, before_publish: impl FnOnce() -> Result<(), String>) -> Result<serde_json::Value, String> {
    use usdmd_node::bridge_assets::AddressKind;
    let native = native_atomic(row, units);
    let rose = || format!("the {} network fee rose after the swap began — this piece was not sent", row.name);
    match row.address_kind {
        AddressKind::Ethereum => {
            let (rpc, p) = eth_plan(to, native)?;
            if p.fee_wei > fee_ceiling {
                return Err(rose());
            }
            before_publish()?;
            publish_eth(rpc, p)
        }
        AddressKind::Solana => {
            let amount = u64::try_from(native).map_err(|_| "SOL amount out of range — nothing was sent")?;
            let (rpc, message, fee) = sol_plan(to, amount)?;
            if u128::from(fee) > fee_ceiling {
                return Err(rose());
            }
            before_publish()?;
            publish_sol(rpc, message, amount, fee)
        }
        AddressKind::Zcash => {
            before_publish()?;
            zec_reviewed_send(to.to_string(), native.to_string(), fee_ceiling.to_string())
        }
        AddressKind::Monero | AddressKind::NativeRest => Err(format!("{} is not swapped in standard pieces from this holding — nothing was sent", row.name)),
    }
}

/// The quote's figures from the pieces, one piece's fee (in the coin) and the coin's dollar mark: what is swapped, what stays held,
/// the chain fees for every piece, and each in dollars where the coin has a mark (none is invented without one).
fn rungs_quote_json(row: &usdmd_node::bridge_assets::BridgeCoin, rungs: &[u64], rest: u64, piece_fee: f64, usd: Option<f64>, to: &str) -> serde_json::Value {
    let unit = 10f64.powi(row.decimals as i32);
    let swap = rungs.iter().sum::<u64>() as f64 / unit;
    let fee = piece_fee * rungs.len() as f64;
    let t = row.ticker.to_lowercase();
    let mut q = serde_json::json!({
        "to": to.trim(), "pieces": rungs.iter().map(|g| *g as f64 / unit).collect::<Vec<_>>(), "pieces_n": rungs.len(),
        "fee_usd": usd.map(|u| u * fee), "swap_usd": usd.map(|u| u * swap), "app_fee_usd": swap_fee_usd(usd.map(|u| u * swap)),
    });
    q[format!("swap_{t}")] = serde_json::json!(swap);
    q[format!("kept_{t}")] = serde_json::json!(rest as f64 / unit);
    q[format!("fee_{t}")] = serde_json::json!(fee);
    q
}

/// One piece's transfer fee on the row's own chain, in the chain's own units (wei, lamports, zatoshis), chosen by the row's address
/// kind (never a ticker): Ethereum's plain transfer (21,000 gas at the chain's current max fee per gas, read from the person's own
/// Ether source), Solana's one signature (5,000 lamports), Zcash's ZIP 317 fee for one shielded send (`ZEC_PIECE_FEE_ZAT`). Monero's
/// swap is one whole transfer (`xmr_swap_quote_blocking`) and Bitcoin's a CoinJoin, so neither is quoted in pieces here. The quote
/// shows it, the person approves it, and every piece is sent at no more than it (`direct_piece_send`).
fn piece_fee_atomic(row: &usdmd_node::bridge_assets::BridgeCoin) -> Result<u128, String> {
    use usdmd_node::bridge_assets::AddressKind;
    match row.address_kind {
        AddressKind::Ethereum => {
            let (_, _, total) = eth_gas_terms(eth_source()?.fees()?)?;
            Ok(total)
        }
        AddressKind::Solana => Ok(5_000),
        AddressKind::Zcash => Ok(u128::from(ZEC_PIECE_FEE_ZAT)),
        AddressKind::Monero | AddressKind::NativeRest => Err(format!("{} is not swapped in standard pieces from this holding — nothing was sent", row.name)),
    }
}

/// Whether a piece's fee figure is a MAXIMUM (Ethereum's: 21,000 gas at the max fee per gas; the transfer pays the gas it used at
/// the block's price, never more, and its receipt says what: `paid_fee_atomic`) or the fee itself (Solana's signature fee, Zcash's
/// ZIP 317 fee). By the row's kind.
fn piece_fee_is_max(row: &usdmd_node::bridge_assets::BridgeCoin) -> bool {
    use usdmd_node::bridge_assets::AddressKind;
    match row.address_kind {
        AddressKind::Ethereum => true,
        AddressKind::Solana | AddressKind::Zcash | AddressKind::Monero | AddressKind::NativeRest => false,
    }
}

/// The decimals of the units the row's own chain transfers in: Ethereum's wei (18) under the row's gwei; every other row's own.
fn native_decimals(row: &usdmd_node::bridge_assets::BridgeCoin) -> u32 {
    match row.address_kind {
        usdmd_node::bridge_assets::AddressKind::Ethereum => 18,
        _ => u32::from(row.decimals),
    }
}

/// `units` of the row (its decimals) in the units its chain transfers in.
fn native_atomic(row: &usdmd_node::bridge_assets::BridgeCoin, units: u64) -> u128 {
    u128::from(units) * 10u128.pow(native_decimals(row).saturating_sub(u32::from(row.decimals)))
}


// ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// ⭐⭐ ONE ROW — A COIN WITH NO RESERVE OF ITS OWN, TO USDm THROUGH MONERO'S (lane eco, 2026-12-07; AGENTS.md §1: the wallet "SWAPS any
// held coin to USDm"). A coin whose row names no USDm ledger has its USDm minted against a reserve coin. Since 2026-12-13 every
// pieced coin (Ether, SOL, Zcash) has a reserve of its own and mints there (`usdm_direct_swap`, A-F357); this runner still finishes
// every hop opened before, and serves any coin added without a reserve. The swap's pools pay Monero to a FRESH SUBADDRESS of the person's own Monero wallet, opened
// for this swap alone (`create_address`); the background runner (`usdm_hops_tick`, from `ensure_coin_swap_runner`, at most once a
// minute) deposits what has unlocked there into Monero's reserve as the Buy card's own deposit, paid from that subaddress alone
// (`held_coin_buy_usdm`), and mints it (`runner_mints`). Monero hides amounts, senders and receivers: the hop gives an observer of
// Monero nothing to link, and the deposit's address is bound to the mint's blind as every reserve deposit's is.
// WHAT ACCUMULATES: one row a swap to USDm, dropped when its window ends (`HOP_OPEN_MS`, three days) with nothing waiting at its
// address: every piece the pools pay arrives within its batch's pay-after draw (at most a day, `PAY_AFTER_MAX_MS`; at once with
// Auto-OPSEC off). Monero that arrives after the row is dropped is simply the person's own Monero, shown in the holding: nothing is
// ever lost, it is only not turned into USDm.
// LOCAL-STORAGE-REQUIRED: `usdm-hops.json`, this seed's own file (`wallet_file`): what the runner reads to finish a swap the person asked for.
// bound: one row a swap to USDm inside its three-day window: f(this person's own swaps), never f(the chain).
// AI RESISTANT: (c) the person's own Monero key; the subaddress and every deposit are derived and paid by this wallet alone.
// CHAIN-OBJECT: each mint is the custodians' threshold peg-in object for its own reserve deposit; the hop only pays the deposit.
const HOP_OPEN_MS: u64 = 3 * 86_400_000;

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct UsdmHop {
    from: String,
    index: u32,
    address: String,
    opened_ms: u64,
    #[serde(default)]
    minted: Vec<String>,
}

fn usdm_hops_path() -> std::path::PathBuf {
    wallet_file("usdm-hops.json")
}

fn read_usdm_hops() -> Vec<UsdmHop> {
    std::fs::read(usdm_hops_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Written whole to a sibling file and renamed over the old one, so a crash mid-write leaves the old rows, never half a file.
fn write_usdm_hops(rows: &[UsdmHop]) -> Result<(), String> {
    let path = usdm_hops_path();
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(rows).map_err(|e| format!("the USDm swaps could not be written: {e}"))?;
    std::fs::write(&tmp, bytes).map_err(|e| format!("the USDm swaps could not be written: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("the USDm swaps could not be written: {e}"))
}

/// The reserve coin a coin with no reserve reaches USDm through: the coin with a USDm ledger whose wallet pays a deposit from an
/// address of its own (Monero's subaddresses: `AddressKind::Monero`).
fn usdm_hop_coin() -> Result<&'static usdmd_node::bridge_assets::BridgeCoin, String> {
    usdmd_node::bridge_assets::COINS
        .iter()
        .find(|c| c.psm_ledger.is_some() && c.address_kind == usdmd_node::bridge_assets::AddressKind::Monero)
        .ok_or_else(|| "no reserve coin takes a deposit from an address of this wallet's own — nothing was sent".to_string())
}

/// The Monero account every deposit's way back lives in. Account 0 is the holding (shown, spent, and shared with the USDm hops and
/// every receipt), so its indexes say nothing a seed can find again; account 1 holds only way backs, one minor index per deposit.
const XMR_WAY_BACK_ACCOUNT: u32 = 1;

/// ⭐ A-F244 — where a Monero deposit of seed index `index` comes back if it never mints: the subaddress (account 1, minor
/// `index`) of the person's own Monero wallet, the destination the deposit's address commits to (`peg_attest::refund_bound_blind`).
/// It is a function of the seed's Monero keys and the index, so a restore from the words alone names it again (audit §5e, R1);
/// each deposit has its own, so a refund links to nothing else the person holds. Monero's wallet makes account 1 once and every
/// minor index up to `index` (so the restored wallet scans it: Monero sees only subaddresses inside its lookahead). Costs: at most
/// `index + 2` wallet calls the first time, two after (`index` is the wallet's own swap count, `next_depositor_index`).
pub(crate) fn xmr_refund_address(index: u32) -> Result<String, String> {
    let rpc = xmr_wallet()?;
    let accounts = rpc.call("get_accounts", serde_json::json!({}))?;
    let have = accounts["subaddress_accounts"].as_array().map_or(0, Vec::len);
    for _ in have..=XMR_WAY_BACK_ACCOUNT as usize {
        rpc.call("create_account", serde_json::json!({ "label": "deposit way backs" }))?;
    }
    let made = rpc.call("get_address", serde_json::json!({ "account_index": XMR_WAY_BACK_ACCOUNT }))?;
    let made = made["addresses"].as_array().map_or(0, Vec::len);
    for _ in made..=index as usize {
        rpc.call("create_address", serde_json::json!({ "account_index": XMR_WAY_BACK_ACCOUNT, "label": "deposit way back" }))?;
    }
    let r = rpc.call("get_address", serde_json::json!({ "account_index": XMR_WAY_BACK_ACCOUNT, "address_index": [index] }))?;
    r["addresses"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["address_index"].as_u64() == Some(u64::from(index))))
        .and_then(|x| x["address"].as_str())
        .filter(|a| usdmd_node::bridge::is_monero_address(a))
        .map(str::to_string)
        .ok_or_else(|| "Monero named no address for the deposit's way back — nothing was asked of you".to_string())
}

static WAY_BACKS_LAST: std::sync::Mutex<u64> = std::sync::Mutex::new(0);

/// ⭐ A-F244 — a refund that came back to a way back (account 1) moves itself into the holding (account 0), where it is shown and
/// spent, at most once a minute while the app is open: every way back with unlocked Monero is swept to a fresh holding subaddress.
/// Monero's own network fee comes out of the swept amount (the Reclaim confirmation names it). An amount below that fee cannot
/// move on Monero at all and stays where it is. Nothing here waits: one refresh, one balance read, at most one sweep a tick.
pub(crate) fn xmr_way_backs_tick() {
    let now = crate::now_ms();
    {
        let mut last = WAY_BACKS_LAST.lock().unwrap_or_else(|e| e.into_inner());
        if now.saturating_sub(*last) < 60_000 {
            return;
        }
        *last = now;
    }
    // only a wallet that has asked for a way back has an account 1 to read; any other wallet never starts Monero's wallet here
    if !crate::read_swaps().iter().any(|s| s.xmr_way_back.is_some()) {
        return;
    }
    let Ok(rpc) = xmr_wallet() else { return };
    if rpc.refresh().is_err() {
        return;
    }
    let Ok(bal) = rpc.call("get_balance", serde_json::json!({ "account_index": XMR_WAY_BACK_ACCOUNT })) else { return };
    let ready = way_backs_to_sweep(&bal);
    if ready.is_empty() {
        return;
    }
    let to = match rpc.call("create_address", serde_json::json!({ "account_index": 0, "label": "deposit returned" })) {
        Ok(r) => match r["address"].as_str().filter(|a| usdmd_node::bridge::is_monero_address(a)) {
            Some(a) => a.to_string(),
            None => return,
        },
        Err(_) => return,
    };
    if let Err(e) = rpc.call(
        "sweep_all",
        serde_json::json!({ "address": to, "account_index": XMR_WAY_BACK_ACCOUNT, "subaddr_indices": ready, "priority": 1 }),
    ) {
        // DIGITAL-CASH-PRIVACY-REVIEWED: a reason string only; no amount, address or key.
        eprintln!("[way-back] a returned deposit did not move into the holding yet: {e}");
    }
}

/// The way backs (minor indexes of account 1) whose Monero is unlocked, from Monero's `get_balance` answer for that account.
fn way_backs_to_sweep(bal: &serde_json::Value) -> Vec<u64> {
    bal["per_subaddress"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|s| s["unlocked_balance"].as_u64().unwrap_or(0) > 0)
                .filter_map(|s| s["address_index"].as_u64())
                .collect()
        })
        .unwrap_or_default()
}

/// ⭐ A-F244 P14 — the TWO Monero transactions a reclaim costs (the custodians' payout to the way back, then the wallet's own
/// sweep of it into the holding), each priced as Monero's own wallet prices a one-input transaction: the daemon's live rate
/// (`get_fee_estimate`: piconero a byte and its rounding mask) times the weight `monero-wallet-rpc` itself gives for one input
/// and two outputs (Monero pads every transaction to two) at its own defaults (`estimate_tx_size_and_weight`). BORROWED: wallet2's
/// per-byte fee, rounded up to the quantization mask. `None` when the daemon or the wallet does not answer: the line then names
/// the fee without a dollar figure (SAFE-FALLBACK: no number is invented). Bound: two local calls, no state kept.
/// CLASSICAL-CRYPTO-EXEMPT: a fee read from Monero's own wallet and daemon (an outside chain); nothing of MonerousD's design.
pub(crate) fn xmr_reclaim_fee_piconero() -> Option<u64> {
    let (url, _) = xmr_route().ok()?;
    let est = usdmd_node::xmr_rpc::DaemonRpc::at(&url)?.call("get_fee_estimate", serde_json::json!({})).ok()?;
    let per_byte = est["fee"].as_u64().filter(|f| *f > 0)?;
    let mask = est["quantization_mask"].as_u64().unwrap_or(1);
    let size = xmr_wallet().ok()?.call("estimate_tx_size_and_weight", serde_json::json!({ "n_inputs": 1, "n_outputs": 2 })).ok()?;
    let weight = size["weight"].as_u64().filter(|w| *w > 0)?;
    Some(xmr_tx_fee(weight, per_byte, mask).saturating_mul(2))
}

/// One Monero transaction's fee: its weight times the rate, rounded UP to the daemon's quantization mask (wallet2's rule).
fn xmr_tx_fee(weight: u64, per_byte: u64, mask: u64) -> u64 {
    let m = mask.max(1);
    weight.saturating_mul(per_byte).div_ceil(m).saturating_mul(m)
}

/// A fresh Monero subaddress of the person's own wallet for one swap to USDm, recorded before any piece is sent (a payout is never
/// made to an address the runner does not follow).
fn usdm_hop_open(from: &str) -> Result<UsdmHop, String> {
    let r = xmr_wallet()?.call("create_address", serde_json::json!({ "account_index": 0, "label": "usdm" }))?;
    let index = r["address_index"].as_u64().and_then(|i| u32::try_from(i).ok()).ok_or("Monero named no new address — nothing was sent")?;
    let address = r["address"].as_str().filter(|a| usdmd_node::bridge::is_monero_address(a)).ok_or("Monero named no new address — nothing was sent")?;
    let hop = UsdmHop { from: from.to_string(), index, address: address.to_string(), opened_ms: crate::now_ms(), minted: Vec::new() };
    let mut rows = read_usdm_hops();
    rows.push(hop.clone());
    write_usdm_hops(&rows)?;
    Ok(hop)
}

/// ⭐ XMR-CASH-OUT (lane eco, 2026-12-07): a fresh Monero subaddress of the person's own Monero holding for ONE cash-out piece — the
/// Monero twin of the Bitcoin vault's fresh address a piece (`vault_address_at`). The pieces of a Monero cash-out the person sends to
/// their own wallet each land at an address opened for that piece alone, so no two payouts share a receiver even on Monero's own
/// chain, and the holding shows them the moment they unlock (they are its subaddresses: restoring the 24 words opens the same
/// wallet, which finds every subaddress of its first account within Monero's lookahead, 200 past the highest that received; each
/// piece's address receives its piece, so the addresses this opens never leave a gap that wide).
/// AI RESISTANT: (c) the person's own Monero key; the address is derived by this wallet's own Monero wallet and checked to be a
/// Monero address before any piece names it.
pub(crate) fn xmr_cash_out_address() -> Result<String, String> {
    let r = xmr_wallet()?.call("create_address", serde_json::json!({ "account_index": 0, "label": "cash-out" }))?;
    r["address"]
        .as_str()
        .filter(|a| usdmd_node::bridge::is_monero_address(a))
        .map(str::to_string)
        .ok_or_else(|| "your Monero wallet named no new address — nothing was set aside".to_string())
}

/// What the runner does with one row, over what Monero's wallet answered for its address: `Deposit(units)` while unlocked Monero
/// there covers twice the fee to move it (the rest of the fee room stays as change); `Drop` once the window has ended with nothing
/// locked there and too little to move; `Wait` otherwise.
#[derive(Debug, PartialEq)]
enum HopStep {
    Deposit(u64),
    Drop,
    Wait,
}

fn hop_step(opened_ms: u64, now_ms: u64, balance: u64, unlocked: u64, fee: u64) -> HopStep {
    let room = fee.saturating_mul(2);
    if unlocked > room {
        return HopStep::Deposit(unlocked - room);
    }
    if now_ms.saturating_sub(opened_ms) >= HOP_OPEN_MS && balance <= unlocked {
        return HopStep::Drop;
    }
    HopStep::Wait
}

static HOPS_LAST: std::sync::Mutex<u64> = std::sync::Mutex::new(0);

/// ⭐ THE RUNNER'S STEP for every open swap to USDm through Monero (at most once a minute: Monero's blocks are two minutes apart).
/// Each row's subaddress is read; unlocked Monero there is deposited to Monero's reserve and minted, and a row whose window ended
/// with nothing left to move is dropped. A failed deposit is tried again at the next step; one past its window is dropped and its
/// Monero stays in the person's holding.
pub(crate) fn usdm_hops_tick() {
    let now = crate::now_ms();
    {
        let mut last = HOPS_LAST.lock().unwrap_or_else(|e| e.into_inner());
        if now.saturating_sub(*last) < 60_000 {
            return;
        }
        *last = now;
    }
    let mut rows = read_usdm_hops();
    if rows.is_empty() {
        return;
    }
    let Ok(coin) = usdm_hop_coin() else { return };
    let Ok(rpc) = xmr_wallet() else { return };
    if let Err(e) = rpc.refresh() {
        // DIGITAL-CASH-PRIVACY-REVIEWED: a reason string only; no amount, address or key.
        eprintln!("[usdm-hop] Monero's wallet did not refresh: {e}");
        return;
    }
    let own = match rpc.address() {
        Ok(a) => a,
        Err(_) => return,
    };
    let mut keep = Vec::with_capacity(rows.len());
    for mut row in rows.drain(..) {
        let bal = rpc.call("get_balance", serde_json::json!({ "account_index": 0, "address_indices": [row.index] })).ok();
        let at = bal.as_ref().and_then(|b| b["per_subaddress"].as_array()?.iter().find(|s| s["address_index"].as_u64() == Some(u64::from(row.index))).cloned());
        let (balance, unlocked) = at.map_or((0, 0), |s| (s["balance"].as_u64().unwrap_or(0), s["unlocked_balance"].as_u64().unwrap_or(0)));
        // Monero's own fee to move everything unlocked at this address (built, not relayed)
        let fee = if unlocked > 0 {
            rpc.call("sweep_all", serde_json::json!({ "address": own, "account_index": 0, "subaddr_indices": [row.index], "do_not_relay": true }))
                .ok()
                .and_then(|r| r["fee_list"].as_array().map(|f| f.iter().filter_map(serde_json::Value::as_u64).sum::<u64>()))
                .unwrap_or(u64::MAX / 4)
        } else {
            0
        };
        match hop_step(row.opened_ms, now, balance, unlocked, fee) {
            HopStep::Deposit(units) => {
                let index = row.index;
                let paid = crate::held_coin_buy_usdm(coin.ticker, units, false, |addr, exact| {
                    let r = rpc.call("transfer", serde_json::json!({
                        "destinations": [{ "address": addr, "amount": exact }], "account_index": 0, "subaddr_indices": [index],
                        "priority": 1, "get_tx_key": false, "do_not_relay": false,
                    }))?;
                    r["tx_hash"].as_str().map(str::to_string).ok_or_else(|| "Monero did not accept the deposit — nothing was sent".to_string())
                });
                match paid {
                    Ok(v) => {
                        if let Some(id) = v["swap_id"].as_str() {
                            row.minted.push(id.to_string());
                        }
                        keep.push(row);
                    }
                    Err(e) => {
                        // DIGITAL-CASH-PRIVACY-REVIEWED: a reason string only; no amount, address or key.
                        eprintln!("[usdm-hop] the deposit to the reserve did not go: {e}");
                        if now.saturating_sub(row.opened_ms) < HOP_OPEN_MS {
                            keep.push(row);
                        }
                    }
                }
            }
            HopStep::Drop => {}
            HopStep::Wait => keep.push(row),
        }
    }
    if let Err(e) = write_usdm_hops(&keep) {
        eprintln!("[usdm-hop] {e}");
    }
}

// ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// ⭐ MAX-SEND — THE MOST A HELD COIN CAN SEND OR SWAP, MINUS ITS FEES (lane o1, 2026-12-02; user that day: "add a "max" button to the
// amount boxes for all assets that allows you to send the max for that asset minus fees"). A FIGURE for the amount box: it moves no
// value and decides nothing any node agrees on (the coin's own chain decides the send). Each figure is computed by the SAME rule the
// coin's own send or swap applies, so Max names an amount that door admits (one source: the plan functions above):
//   BTC uses the highest net confirmed prefix and one destination output.
//   ETH send: the available balance minus the same transfer fee cap as eth_plan, exact to one wei.
//   SOL send: the finalized balance minus Solana's own fee for the transfer (`fee_for`); sending all leaves 0, which the rent rule admits.
//   XMR (send and swap): Monero's own wallet builds the transfer to this wallet's own address, NOT relayed, until the fee it states is
//       the fee assumed (at most six builds), so the figure is one Monero itself built.
//   ZEC send: zec-light's ZIP 317 quote, to this wallet's own address, the same way.
//   ETH/SOL/ZEC swap or provide: standard pieces (`split_to_coin_denoms`) — the most whole pieces that fit with one transfer fee a
//       piece (`pieces_max`); what is below the smallest piece stays held, as the swap's own quote says.
// bound: one balance read and at most seven quote builds a press; f(this wallet's own coins), never f(the chain).
// DIGITAL-CASH-PRIVACY-REVIEWED: this wallet's own balances read through its own private sources; nothing is sent or relayed.
// AI RESISTANT: (b) a figure only — the send's own plan re-checks everything, and the approval names the amount and fee in dollars.

/// The most standard pieces of `asset` that `have` atomic units can send when each piece pays `fee_per_piece`: the largest
/// Σ pieces(x) with x = have − k·fee and pieces(x) ≤ k. Σ pieces(x) grows with x, so the first k that fits is the largest.
pub(crate) fn pieces_max(asset: u32, have: u64, fee_per_piece: u64) -> (u64, usize) {
    for k in 1..=256u64 {
        let Some(x) = have.checked_sub(k.saturating_mul(fee_per_piece)) else { break };
        let (rungs, _) = usdmd_node::peg_pool::split_to_coin_denoms(asset, x);
        if rungs.is_empty() {
            break;
        }
        if rungs.len() as u64 <= k {
            return (rungs.iter().sum(), rungs.len());
        }
    }
    (0, 0)
}

/// SOL permits an exact drain. Otherwise reserve the account minimum before
/// choosing pieces, so the last transfer can satisfy the same rule as sol_plan.
/// Recompute from the synced balance and current rent on every Max request.
fn sol_pieces_max(have: u64, fee: u64, rent: u64) -> (u64, usize) {
    let asset = usdmd_node::peg::COIN_SOL_ASSET_ID;
    let (amount, count) = pieces_max(asset, have, fee);
    let change = have - amount - fee * count as u64;
    if change > 0 && change < rent {
        pieces_max(asset, have.saturating_sub(rent), fee)
    } else {
        (amount, count)
    }
}

/// A rejected proposal can mean an underestimated fee or an unavailable wallet.
/// A larger reserve only selects the next probe. Max requires an actual quote
/// for the entire spendable balance less that proposal's own positive fee.
fn max_at_stated_fee(have: u64, first_fee: u64, quote: impl Fn(u64) -> Result<u64, String>) -> Result<(u64, u64), String> {
    if have <= 1 {
        return Ok((0, 0));
    }
    let mut reserve = first_fee.max(1).min(have - 1);
    let mut tried = [0; 6];
    for i in 0..tried.len() {
        if tried[..i].contains(&reserve) {
            break;
        }
        tried[i] = reserve;
        let amount = have - reserve;
        match quote(amount) {
            Ok(fee) if fee == reserve => return Ok((amount, fee)),
            Ok(fee) if fee > 0 && fee < have => reserve = fee,
            Ok(_) => break,
            Err(_) => reserve = reserve.saturating_mul(2).min(have - 1),
        }
    }
    Err("the coin's own wallet did not agree on a fee for sending all of it — enter an amount a little lower".into())
}

// Use the same synced account and exact spendable units as the Zcash card.
// The displayed total also includes arriving notes.
fn zec_max_source(h: &serde_json::Value) -> Result<(&str, u64), String> {
    let invalid = "Cannot verify the spendable Zcash balance.";
    if h["coin"] != "ZEC" || h["atomic_unit"] != (ZAT as u64).to_string() {
        return Err(invalid.into());
    }
    let own = h["receive_address"].as_str().filter(|a| !a.trim().is_empty()).ok_or(invalid)?;
    let raw = h["spendable_atomic"].as_str().ok_or(invalid)?;
    let have = raw.parse::<u64>().ok().filter(|n| n.to_string() == raw).ok_or(invalid)?;
    Ok((own, have))
}

pub(crate) fn coin_max_blocking(coin: String, purpose: String) -> Result<serde_json::Value, String> {
    let coin = coin.trim().to_uppercase();
    let swap = matches!(purpose.trim(), "swap" | "earn" | "pool");
    let (max, fee, unit, usd, pieces): (u64, u64, f64, Option<f64>, Option<usize>) = match coin.as_str() {
        "BTC" => {
            let rate = fee_rate()?;
            let coins = vault_coins()?.coins;
            // Max can be requested before the recipient has been entered.
            let p = select_bitcoin(coins, bt::SCRIPT_PUBKEY_MAX, rate, None)?;
            let (max, fee) = bitcoin_max_terms(p, purpose.trim() == "pool")?;
            (max, fee, 1e8, btc_usd(), None)
        }
        "ETH" => {
            let rpc = eth_source()?;
            let (have, _, _) = eth_funds(&rpc, &eth_address()?)?;
            let (_, _, fee) = eth_gas_terms(rpc.fees()?)?;
            if !swap {
                return Ok(coin_max_reply(&coin, false, have.saturating_sub(fee), fee, WEI as u128, eth_usd(), None));
            }
            let fee_gwei = u64::try_from(fee.div_ceil(1_000_000_000)).map_err(|_| "Ether fee out of range")?;
            let have_gwei = u64::try_from(have / 1_000_000_000).map_err(|_| "Ether amount out of range")?;
            let (m, n) = pieces_max(usdmd_node::peg::COIN_ETH_ASSET_ID, have_gwei, fee_gwei);
            (m, fee_gwei.checked_mul(n as u64).ok_or("Ether fees out of range")?, 1e9, eth_usd(), Some(n))
        }
        "SOL" => {
            let seed = sol_seed()?;
            let from = usdmd_node::sol::public_key(&seed); // CLASSICAL-CRYPTO-EXEMPT: Solana's own key (outside chain)
            let rpc = sol_source()?;
            let (have, _, _) = sol_funds(&rpc, &usdmd_node::sol::address(&from))?;
            let lps = usdmd_node::sol::LAMPORTS_PER_SOL as f64;
            if swap {
                // a System Program transfer's fee is Solana's base 5,000 lamports a signature (one signature a piece), as the swap quotes it
                let fee = 5_000;
                let (m, n) = sol_pieces_max(have, fee, rpc.rent_exempt_min()?);
                (m, fee * n as u64, lps, sol_usd(), Some(n))
            } else {
                let bh = rpc.latest_blockhash()?;
                let fee = rpc.fee_for(&usdmd_node::sol::transfer_message(&from, &from, have, &bh))?;
                (have.saturating_sub(fee), fee, lps, sol_usd(), None)
            }
        }
        "XMR" => {
            let rpc = xmr_wallet()?;
            rpc.refresh()?;
            let (_, unlocked, _) = rpc.balance()?;
            let own = rpc.address()?;
            let quote = |amount: u64| -> Result<u64, String> {
                let q = xmr_review(&own, &amount.to_string(), None, |method, args| rpc.call(method, args))?;
                q["fee_atomic"].as_str().and_then(|s| s.parse().ok()).ok_or_else(|| "no fee stated".to_string())
            };
            let first = quote((unlocked / 2).max(1)).unwrap_or(1);
            let (m, f) = max_at_stated_fee(unlocked, first, quote)?;
            (m, f, XMR_ATOMIC, xmr_usd(), None)
        }
        "ZEC" => {
            let owner = holding_owner()?;
            let h = zec_holding_blocking()?;
            let (own, have) = zec_max_source(&h)?;
            let usd = h["usd_per_zec"].as_f64();
            let terms = if swap {
                let (m, n) = pieces_max(usdmd_node::peg::COIN_ZEC_ASSET_ID, have, ZEC_PIECE_FEE_ZAT);
                (m, ZEC_PIECE_FEE_ZAT * n as u64, ZAT, usd, Some(n))
            } else if have <= ZEC_PIECE_FEE_ZAT {
                (0, 0, ZAT, usd, None)
            } else {
                let (m, f) = max_at_stated_fee(have, ZEC_PIECE_FEE_ZAT, |zat| {
                    zec_call("quote", serde_json::json!({ "to": own, "zat": zat }), Duration::from_secs(60))
                        .and_then(|q| q["fee_zat"].as_u64().ok_or_else(|| "no fee stated".to_string()))
                })?;
                (m, f, ZAT, usd, None)
            };
            if holding_owner()? != owner {
                return Err("The wallet changed. Check Max again.".into());
            }
            terms
        }
        other => return Err(format!("{other} is not a coin this wallet holds on its own chain")),
    };
    Ok(coin_max_reply(&coin, swap, max.into(), fee.into(), unit as u128, usd, pieces))
}

fn coin_max_reply(coin: &str, swap: bool, max: u128, fee: u128, unit: u128, usd: Option<f64>, pieces: Option<usize>) -> serde_json::Value {
    let (m, f) = (max as f64 / unit as f64, fee as f64 / unit as f64);
    // Preserve the older gwei field for Ether. The amount box reads only
    // decimal integer strings, never a floating point amount for a native send.
    let legacy = if unit == WEI as u128 { max / 1_000_000_000 } else { max };
    serde_json::json!({
        "coin": coin, "purpose": if swap { "swap" } else { "send" }, "max": m, "max_atomic": u64::try_from(legacy).ok(), "fee": f, "pieces_n": pieces,
        "max_units":max.to_string(), "fee_units":fee.to_string(), "atomic_unit":unit.to_string(),
        "usd_per": usd, "max_usd": usd.map(|u| u * m), "fee_usd": usd.map(|u| u * f),
    })
}

#[test]
fn ether_max_respects_outgoing_debits_and_every_wei() {
    let amount = 250_000_000_000_000_001u128;
    let fee = eth_fee_cap(20_000_000_000).unwrap();
    let have = amount + fee;
    assert_eq!(eth_available(have, have+1, have+2), have);
    assert_eq!(eth_available(have+1, have, have+2), have);
    assert_eq!(eth_available(have+2, have+1, have), have);
    assert_eq!(eth_available(have, 0, have), 0);
    assert!(eth_fee_cap(u128::MAX).is_err());
    let reply = coin_max_reply("ETH", false, have-fee, fee, WEI as u128, None, None);
    assert_eq!(reply["max_units"], "250000000000000001");
    assert_eq!(reply["fee_units"], "420000000000000");
    assert_eq!(reply["atomic_unit"], "1000000000000000000");
}

#[cfg(test)]
mod zec_agree_tests {
    use super::*;
    // TWO-PARTY-REVIEWED: the second side is zec-light's own source text (its `AGREE`), read at compile time; its own pin
    // `h5b_a_zcash_read_counts_only_what_three_custodians_agree_on` holds its rule, and ui-live-zec-holding crosses both on real nodes.
    #[test]
    fn zec_agree_is_zec_lights_own_rule_and_the_own_source_meets_it() {
        let src = include_str!("../../../monerousd-zec-light/src/main.rs");
        let line = format!("const AGREE: usize = {ZEC_LIGHT_AGREE};");
        assert!(src.lines().any(|l| l.trim() == line), "⛔ the wallet's Zcash agreement count ({ZEC_LIGHT_AGREE}) is not zec-light's own `AGREE`: every read would be refused or under-checked");
        let own = zec_own_sources("http://127.0.0.1:9067".into());
        assert_eq!(own.len(), ZEC_LIGHT_AGREE, "⛔ the person's own source is handed fewer times than zec-light counts: every read is refused");
        assert!(own.iter().all(|u| u == "http://127.0.0.1:9067"), "the own source alone, never another");
    }
}

#[cfg(test)]
mod way_back_tests {
    use super::*;
    // A-F244 §5e: only a way back holding UNLOCKED Monero is swept into the holding; a locked arrival, an empty way back and a
    // malformed answer move nothing. TWO-PARTY-REVIEWED: a pure read of Monero's own get_balance answer; the second side is
    // Monero's wallet moving the coin, crossed by the live flow (driver.mjs `live_xmr_exit` step 3, the holding shows the refund).
    #[test]
    fn af244_only_unlocked_way_backs_are_swept_into_the_holding() {
        let bal = serde_json::json!({ "per_subaddress": [
            { "address_index": 0, "balance": 0, "unlocked_balance": 0 },
            { "address_index": 3, "balance": 7, "unlocked_balance": 0 },
            { "address_index": 5, "balance": 9, "unlocked_balance": 9 },
            { "address_index": 8, "balance": 4, "unlocked_balance": 2 },
        ]});
        assert_eq!(way_backs_to_sweep(&bal), vec![5, 8], "only unlocked way backs move");
        assert!(way_backs_to_sweep(&serde_json::json!({ "per_subaddress": [] })).is_empty(), "nothing came back: nothing moves");
        assert!(way_backs_to_sweep(&serde_json::json!({ "error": "no wallet" })).is_empty(), "a malformed answer moves nothing");
        assert_eq!(XMR_WAY_BACK_ACCOUNT, 1, "the way backs never share the holding's account 0");
    }

    // A-F244 P14: one Monero transaction's fee is its weight times the daemon's rate, rounded UP to the quantization mask (never
    // down: a fee under the rule is refused by Monero), and a missing mask rounds nothing. TWO-PARTY-REVIEWED: pure arithmetic over
    // monerod's get_fee_estimate and the wallet's estimate_tx_size_and_weight answers; the crossing is the live reclaim's confirm.
    #[test]
    fn af244_a_monero_fee_is_weight_times_rate_rounded_up_to_the_mask() {
        assert_eq!(xmr_tx_fee(1_500, 20_000, 10_000), 30_000_000, "an exact multiple stays");
        assert_eq!(xmr_tx_fee(1_501, 20_000, 10_000_000), 40_000_000, "30,020,000 rounds UP to the next 10,000,000");
        assert_eq!(xmr_tx_fee(1_501, 20_000, 0), 30_020_000, "no mask: no rounding");
        assert_eq!(xmr_tx_fee(u64::MAX, 2, 1), u64::MAX, "saturates, never wraps to a tiny fee");
    }
}

#[cfg(test)]
mod coin_max_tests {
    use super::*;
    #[test]
    fn sol_max_checks_the_last_piece_against_the_account_minimum() {
        let fee = 5_000;
        let rent = 890_880;
        let exact = 110_000_000 + 2 * fee;
        assert_eq!(sol_pieces_max(exact, fee, rent), (110_000_000, 2));
        assert_eq!(sol_pieces_max(exact + 1, fee, rent), (100_000_000, 1));
        assert_eq!(sol_pieces_max(exact + rent - 1, fee, rent), (100_000_000, 1));
        assert_eq!(sol_pieces_max(exact + rent, fee, rent), (110_000_000, 2));
        assert_eq!(sol_pieces_max(10_000_000 + fee + 1, fee, rent), (0, 0));
    }

    // MAX-SEND: Max for a swap is whole standard pieces that, with one fee each, fit in what is held.
    // TWO-PARTY-REVIEWED: a pure rule over this wallet's own balance; the second side is the coin's own chain admitting the swap's
    // transfers, crossed by the live native-swap flow (driver.mjs `live_native_swaps`).
    #[test]
    fn pieces_max_fits_whole_pieces_and_their_fees_in_the_holding() {
        let asset = usdmd_node::peg::COIN_SOL_ASSET_ID;
        for have in [1_500_000_000u64, 12_345_678_901, 10_000_000, 9_999_999, 0] {
            let fee = 5_000;
            let (m, n) = pieces_max(asset, have, fee);
            assert!(m + fee * n as u64 <= have, "{have}: the pieces ({m}) and their {n} fees fit in the holding");
            if n > 0 {
                let (rungs, rest) = usdmd_node::peg_pool::split_to_coin_denoms(asset, m);
                assert_eq!((rungs.len(), rest), (n, 0), "{have}: Max is exactly {n} standard pieces, nothing left over");
                // one more of the smallest piece does not fit with its fee
                let s = *rungs.iter().min().unwrap();
                let (more, _) = usdmd_node::peg_pool::split_to_coin_denoms(asset, m + s);
                assert!(m + s + fee * more.len() as u64 > have, "{have}: Max left a whole piece unsent");
            }
        }
        // below the smallest piece, nothing can be swapped
        assert_eq!(pieces_max(asset, 9_999_999, 5_000).0, 0);
    }

    #[test]
    fn zec_max_uses_the_same_integer_holding_as_the_wallet_card() {
        let mut h = serde_json::json!({"coin":"ZEC", "atomic_unit":"100000000", "receive_address":"own",
            "zec":0.012, "arriving_zec":0.002, "spendable_atomic":"1000000"});
        assert_eq!(zec_max_source(&h), Ok(("own", 1_000_000)));
        for field in ["receive_address", "coin", "atomic_unit", "spendable_atomic"] {
            let mut changed = h.clone();
            changed[field] = serde_json::Value::Null;
            assert!(zec_max_source(&changed).is_err());
        }
        for raw in ["0.01", "-1", "0001", "18446744073709551616"] {
            h["spendable_atomic"] = raw.into();
            assert!(zec_max_source(&h).is_err());
        }
        h["spendable_atomic"] = "0".into();
        assert_eq!(zec_max_source(&h), Ok(("own", 0)));
    }

    #[test]
    fn max_requotes_the_entire_remainder_after_a_fee_estimate() {
        for have in [15_001, 19_000, 1_000_000, u64::MAX] {
            let quoted = std::cell::RefCell::new(Vec::new());
            let result = max_at_stated_fee(have, 10_000, |amount| {
                quoted.borrow_mut().push(amount);
                if have - amount < 15_000 { Err("insufficient".into()) } else { Ok(15_000) }
            });
            assert_eq!(result, Ok((have - 15_000, 15_000)));
            assert_eq!(quoted.borrow().last(), Some(&(have - 15_000)));
            assert!(quoted.borrow().len() <= 6);
        }
        assert_eq!(max_at_stated_fee(1_000, 200, |_| Ok(125)), Ok((875, 125)));
    }

    #[test]
    fn max_never_reports_a_failed_or_inconsistent_quote_as_a_balance() {
        assert!(max_at_stated_fee(19_000, 10_000, |_| Err("offline".into())).is_err());
        assert!(max_at_stated_fee(1_000, 100, |_| Ok(0)).is_err());
        let calls = std::cell::Cell::new(0);
        let unstable = max_at_stated_fee(1_000, 100, |amount| {
            calls.set(calls.get() + 1);
            Ok(if amount >= 900 { 150 } else { 100 })
        });
        assert!(unstable.is_err());
        assert!(calls.get() <= 2, "do not retry the same amount");
    }

    #[test]
    fn max_at_stated_fee_lands_on_a_fee_the_coins_own_wallet_stated() {
        // a wallet whose fee grows with the amount (100 up to 900, 140 above), refusing a build it cannot pay for
        let fee_of = |amt: u64| if amt > 900 { 140 } else { 100 };
        let quote = |amt: u64| -> Result<u64, String> { if amt + fee_of(amt) > 1_000 { Err("not enough money".into()) } else { Ok(fee_of(amt)) } };
        // started from the fee of a half transfer, as `coin_max_blocking` does
        let (m, f) = max_at_stated_fee(1_000, fee_of(500), quote).expect("agrees");
        assert_eq!((m, f), (900, 100), "the most the wallet can build, with the fee it stated");
        // started too low (a build refused), it doubles until a build succeeds and still lands on a figure the wallet built
        let (m2, f2) = max_at_stated_fee(1_000, 50, quote).expect("agrees");
        assert!(quote(m2) == Ok(f2) && m2 + f2 <= 1_000, "{m2} at {f2}");
        assert_eq!(max_at_stated_fee(0, 10, quote).unwrap().0, 0);
    }
}

/// ⭐ SF1 + ANY-TO-ANY pins (lane eco, 2026-12-06; pillar 11: every function a landing adds is reached by a test). The swap fee and
/// the standard pieces every held-coin quote shows BEFORE anything is signed (AGENTS.md ADOPTABLE: every cost in dollars first).
/// TWO-PARTY-REVIEWED: pure rules over this one wallet's own amounts, shown before anything leaves it; the second side (the
/// coin's chain and the bridge admitting each standard piece, `peg_pool::split_to_coin_denoms`'s rungs) is crossed by the live
/// native-swap and holding flows (`ui-live-native-swaps`, `ui-live-*-holding`, driver.mjs).
#[cfg(test)]
mod one_row_usdm_pins {
    use super::*;

    // TWO-PARTY-REVIEWED: these pin this wallet's own rules (its pieces, its hop's steps, its refusals before anything is sent);
    // the second parties (the pools, custody's payouts, Monero's reserve and its mint) are proven on real nodes by
    // `ui-live-native-swaps` (every coin → USDm from its own row).
    // CHAIN-OBJECT: nothing here moves value; every refusal pinned below answers before a deposit is opened or a coin is sent.

    /// ⭐ ONE ROW: every held coin's swap quote — and Monero's swap itself — refuses an amount it cannot send BEFORE it asks anything
    /// of a chain, a node or a wallet program, and says why: under one standard piece for Ether, SOL and Zcash (their quotes cut the
    /// amount into the row's pieces first), zero for Monero (`xmr_units` before the reserve's plan or the deposit). A quote that asked
    /// a chain first would answer with that chain's error instead (no RPC, no node), and this pin would be red.
    /// TWO-PARTY-REVIEWED: a refusal made by this wallet alone before any second party is contacted; the second parties (the coin's
    /// chain, the pools, Monero's reserve) are reached only past these refusals, and are proven by `ui-live-native-swaps`.
    #[test]
    fn every_coin_swap_refuses_what_it_cannot_send_before_any_chain_is_asked() {
        assert_eq!(eth_swap_quote_blocking("USDm".into(), 0.0001).err(), Some("the smallest Ether swap is 0.001 ETH (one standard piece) — nothing was sent".to_string()));
        // the quote's words are the row's, the same as the swap's own refusal (`rung_pieces`: "Solana", where the quote's old copy said "SOL")
        assert_eq!(sol_swap_quote_blocking("USDm".into(), 0.001).err(), Some("the smallest Solana swap is 0.01 SOL (one standard piece) — nothing was sent".to_string()));
        assert_eq!(zec_swap_quote_blocking("USDm".into(), 0.001).err(), Some("the smallest Zcash swap is 0.01 ZEC (one standard piece) — nothing was sent".to_string()));
        assert_eq!(xmr_swap_quote_blocking("USDm".into(), 0.0).err(), Some("enter a Monero amount above 0".to_string()));
        assert_eq!(xmr_swap_blocking("USDm".into(), 0.0).err(), Some("enter a Monero amount above 0".to_string()));
    }
    // ROOT-LAYER: `rungs_swap` is where every pieced coin's swap is PRODUCED (Ether, SOL and Zcash call it alone).
    // MUST-STAY-GREEN: the pieces Ether's swap always cut (`eth_swap_pieces`), the payout rule (`own_payout`), the swap fee pins.

    /// ⭐ ONE ROW: every pieced coin's swap cuts the amount by its own row, into the same pieces its own splitter always cut, and a
    /// swap under the smallest piece names that piece in the coin's own words and sends nothing.
    #[test]
    fn rung_pieces_are_the_rows_own_and_a_swap_under_one_piece_sends_nothing() {
        let eth = held_row("ETH").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rung_pieces(eth, 0.0123), eth_swap_pieces_for_test(0.0123), "Ether's pieces are the ones its own splitter cut");
        let sol = held_row("SOL").unwrap_or_else(|e| panic!("{e}"));
        let (r, rest) = rung_pieces(sol, 1.234).unwrap_or_default();
        assert_eq!((r.iter().sum::<u64>() + rest), 1_234_000_000, "nothing is created or lost by the cut");
        let zec = held_row("ZEC").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rung_pieces(zec, 0.001), Err("the smallest Zcash swap is 0.01 ZEC (one standard piece) — nothing was sent".to_string()));
        assert_eq!(rung_pieces(zec, 0.0), Err("enter an amount of Zcash".to_string()));
        // each coin's own swap reaches the one loop, and a swap under one piece answers before anything is opened or sent
        assert!(eth_swap_blocking("SAT".into(), 0.0001, "1".into()).is_err_and(|e| e.contains("smallest Ether swap")));
        assert!(sol_swap_blocking("USDm".into(), 0.001, "1".into()).is_err_and(|e| e.contains("smallest Solana swap")));
        assert!(zec_swap_blocking("XMR".into(), 0.0, "1".into()).is_err_and(|e| e.contains("enter an amount of Zcash")));
    }

    /// ⭐ A swap's target is SAT, USDm or another pooled coin, never the coin itself or one the pools do not trade; the refusal lists
    /// what the holding offers and comes before any deposit is opened.
    #[test]
    fn rungs_swap_refuses_a_target_it_does_not_offer_before_anything_is_sent() {
        let eth = held_row("ETH").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rungs_swap(eth, 0.01, "ETH", "1"), Err("ETH is not a swap the Ether holding offers (SAT, USDm, BTC, XMR, SOL, ZEC)".to_string()));
        assert!(rungs_swap(eth, 0.01, "DOGE", "1").is_err_and(|e| e.starts_with("DOGE is not a swap the Ether holding offers")));
        assert!(rungs_swap(eth, 0.01, "SAT", "0").is_err_and(|e| e.contains("approved network fee")), "a swap names the fee the person approved");
        let btc = held_row("BTC").unwrap_or_else(|e| panic!("{e}"));
        assert!(direct_piece_send(btc, "", 1, 1, || Ok(())).is_err(), "Bitcoin is never sent in standard pieces from this loop");
    }

    /// ⭐ ONE ROW: every pieced coin's confirmation carries the keys its page reads (`swap_`, `kept_`, `fee_` + the row's ticker,
    /// dist/app.js `coinSwapForm`), swapped plus kept is the whole amount, the chain fee is one piece's fee for every piece, and the
    /// dollars come only from a mark: with none, no dollar figure is invented.
    /// TWO-PARTY-REVIEWED: figures this wallet shows before anything is signed; the chains' real fees and the marks are read on real
    /// nodes by `ui-live-native-swaps` (each coin's quote before its swap).
    #[test]
    fn every_pieced_coin_quotes_its_own_keys_one_fee_a_piece_and_no_invented_dollars() {
        for (t, amount, fee) in [("ETH", 0.0123, 0.000_42), ("SOL", 1.234, 0.000_005), ("ZEC", 2.5, 0.000_1)] {
            let row = held_row(t).unwrap_or_else(|e| panic!("{e}"));
            let (rungs, rest) = rung_pieces(row, amount).unwrap_or_else(|e| panic!("{e}"));
            let k = t.to_lowercase();
            let q = rungs_quote_json(row, &rungs, rest, fee, Some(100.0), " SAT ");
            assert_eq!(q["to"], "SAT", "{t}: the target as the person chose it, trimmed");
            assert_eq!(q["pieces_n"].as_u64(), Some(rungs.len() as u64), "{t}: one line a piece");
            let swap = q[format!("swap_{k}")].as_f64().unwrap_or(-1.0);
            let kept = q[format!("kept_{k}")].as_f64().unwrap_or(-1.0);
            assert!(swap > 0.0 && kept >= 0.0 && (swap + kept - amount).abs() < 1e-9, "{t}: swapped {swap} + kept {kept} is the whole {amount}");
            let fees = q[format!("fee_{k}")].as_f64().unwrap_or(-1.0);
            assert!((fees - fee * rungs.len() as f64).abs() < 1e-12, "{t}: one chain fee a piece, got {fees}");
            assert!((q["fee_usd"].as_f64().unwrap_or(-1.0) - 100.0 * fees).abs() < 1e-9, "{t}: the fees in dollars");
            assert!((q["swap_usd"].as_f64().unwrap_or(-1.0) - 100.0 * swap).abs() < 1e-6, "{t}: the swap in dollars");
            assert_eq!(q["app_fee_usd"].as_f64(), swap_fee_usd(Some(100.0 * swap)), "{t}: the wallet's fee on the swap's dollars");
            let unpriced = rungs_quote_json(row, &rungs, rest, fee, None, "SAT");
            assert!(unpriced["fee_usd"].is_null() && unpriced["swap_usd"].is_null() && unpriced["app_fee_usd"].is_null(), "{t}: no mark, no dollars");
        }
        assert_eq!(piece_fee_atomic(held_row("SOL").unwrap_or_else(|e| panic!("{e}"))), Ok(5_000), "one Solana signature, 5,000 lamports");
        assert_eq!(piece_fee_atomic(held_row("ZEC").unwrap_or_else(|e| panic!("{e}"))), Ok(10_000), "one ZIP 317 shielded send, 10,000 zat");
        assert!(piece_fee_atomic(held_row("XMR").unwrap_or_else(|e| panic!("{e}"))).is_err(), "Monero's swap is one whole transfer, never pieces");
        assert!(piece_fee_atomic(held_row("BTC").unwrap_or_else(|e| panic!("{e}"))).is_err(), "Bitcoin's swap is a CoinJoin, never pieces");
        assert!(piece_fee_is_max(held_row("ETH").unwrap_or_else(|e| panic!("{e}"))), "Ether's piece fee is its maximum");
        assert!(!piece_fee_is_max(held_row("SOL").unwrap_or_else(|e| panic!("{e}"))), "SOL's piece fee is the fee itself");
    }

    /// ⭐ The hop's reserve coin is the one with a USDm ledger whose wallet pays from an address of its own (Monero's). A-F357:
    /// since Ether, SOL and Zcash have reserves of their own (2026-12-13), their USDm is minted there and never takes the hop.
    #[test]
    fn the_usdm_hop_goes_through_the_reserve_coin_with_addresses_of_its_own() {
        let hop = usdm_hop_coin().unwrap_or_else(|e| panic!("{e}"));
        assert!(hop.psm_ledger.is_some(), "the hop's coin has a USDm reserve");
        assert_eq!(hop.address_kind, usdmd_node::bridge_assets::AddressKind::Monero);
        for t in ["ETH", "SOL", "ZEC"] {
            assert!(usdm_direct(held_row(t).unwrap_or_else(|e| panic!("{e}"))), "{t} mints USDm by its own reserve");
            assert_eq!(pieced_route(t, "USDm"), "through its own reserve", "{t}'s approval names its own reserve");
            assert_eq!(pieced_route(t, "SAT"), "through the SAT pools");
        }
        let never = |_: &str, _: u64| -> Result<String, String> { Err("never paid".into()) };
        assert!(crate::held_coin_buy_usdm("BTC", 1_000_000, true, never).is_err_and(|e| e.contains("not deposited in whole pieces")),
            "a deposit that carries a sweep fee is never stated whole, refused before anything is asked");
        for row in usdmd_node::bridge_assets::COINS {
            assert_eq!(crate::deposit_sweep_fee(row.ticker).is_some(), row.psm_ledger.is_some());
            if row.psm_ledger.is_none() {
                assert!(crate::held_usdm_plan(row.ticker, 1_000_000).is_err_and(|e| e.contains("no USDm reserve")));
                assert!(crate::held_coin_buy_usdm(row.ticker, 1_000_000, false, |_, _| panic!("no payment without a reserve"))
                    .is_err_and(|e| e.contains("no USDm reserve")));
            }
        }
        assert!(crate::held_coin_buy_usdm("UNKNOWN", 1_000_000, false, |_, _| panic!("unknown coin sent")).is_err());
        assert_eq!(xmr_units(0.0), Err("enter a Monero amount above 0".to_string()));
        assert_eq!(xmr_units(0.123_456_789_012), Ok(123_456_789_012));
        assert!(xmr_usdm_quote(-1.0).is_err(), "a negative amount is refused before Monero's wallet is asked");
    }

    /// ⭐ THE HOP'S STEP, over what Monero's wallet answered: unlocked Monero that covers twice the fee is deposited (the fee room
    /// left as change); a row inside its window waits for what is still locked or still on its way; a row past its window with
    /// nothing locked and too little to move is dropped (that Monero stays the person's own); nothing locked is ever dropped.
    #[test]
    fn the_hop_deposits_what_unlocked_waits_for_what_is_locked_and_drops_only_an_empty_ended_row() {
        let t0 = 1_000_000u64;
        assert_eq!(hop_step(t0, t0 + 60_000, 5_000, 5_000, 1_000), HopStep::Deposit(3_000), "unlocked over twice the fee is moved");
        assert_eq!(hop_step(t0, t0 + 60_000, 0, 0, 0), HopStep::Wait, "inside the window, nothing yet: wait");
        assert_eq!(hop_step(t0, t0 + 60_000, 9_000, 0, 0), HopStep::Wait, "locked Monero waits for its unlock");
        assert_eq!(hop_step(t0, t0 + HOP_OPEN_MS, 0, 0, 0), HopStep::Drop, "an empty row past its window is dropped");
        assert_eq!(hop_step(t0, t0 + HOP_OPEN_MS, 9_000, 1_000, 1_000), HopStep::Wait, "a row with Monero still locked is never dropped");
        assert_eq!(hop_step(t0, t0 + HOP_OPEN_MS, 1_500, 1_500, 1_000), HopStep::Drop, "dust under the fee room past the window stays held");
        assert_eq!(hop_step(t0, t0 + 2 * HOP_OPEN_MS, 50_000, 50_000, 1_000), HopStep::Deposit(48_000), "a late arrival that moves is still moved");
        let row = UsdmHop { from: "ETH".into(), index: 7, address: "x".into(), opened_ms: t0, minted: vec!["SWP-1".into()] };
        let back: Vec<UsdmHop> = serde_json::from_slice(&serde_json::to_vec(&[row.clone()]).unwrap_or_default()).unwrap_or_default();
        assert_eq!(back, vec![row], "a row reads back as written");
        let old: UsdmHop = serde_json::from_value(serde_json::json!({ "from": "SOL", "index": 3, "address": "y", "opened_ms": 5 }))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(old.minted.is_empty(), "a row written before its deposits were listed reads with none");
    }
}

#[cfg(test)]
mod swap_quote_pins {
    use super::*;

    /// The fee is 0.25 % of the first leg's SAT, the person keeps the rest, nothing is created or lost by the split, and a
    /// negative or zero amount owes nothing.
    #[test]
    fn sf1_the_swap_fee_is_a_quarter_percent_and_fee_plus_kept_is_the_whole() {
        for sat in [0.0f64, 0.000_000_01, 0.5, 1.0, 12.345_678_9, 21_000_000.0] {
            let (kept, fee) = net_of_swap_fee(sat);
            let a = (sat * 1e8).round() as u64;
            assert_eq!(((kept * 1e8).round() as u64) + ((fee * 1e8).round() as u64), a, "{sat}: kept + fee is the whole");
            assert_eq!((fee * 1e8).round() as u64, crate::swap_fee_sat(a), "{sat}: the fee is the one rule's");
            assert!(fee <= sat * 0.0025 + 1e-8, "{sat}: never more than 0.25 %");
        }
        assert_eq!(net_of_swap_fee(-3.0), (0.0, 0.0), "a negative amount owes nothing and keeps nothing");
        let usd = swap_fee_usd(Some(1_000.0)).expect("a dollar line for a priced swap");
        assert!((usd - 2.5).abs() < 1e-9, "0.25 % of $1,000 is $2.50, got {usd}");
        assert_eq!(swap_fee_usd(None), None, "no mark, no invented dollar line");
    }

    /// SOL and Zcash are cut into the coin's standard pieces: every piece is a standard denomination, pieces plus what stays held
    /// is the whole amount, and nothing under the smallest piece (0.01) is ever sent.
    #[test]
    fn any_to_any_sol_and_zec_swaps_are_whole_standard_pieces_and_the_rest_stays_held() {
        // TWO-PARTY-REVIEWED: this wallet's own cut of its own amount; the bridge admitting each piece is `ui-live-native-swaps`'.
        // The swaps and their quotes cut by the row (`rung_pieces`) since the ONE ROW fold; the units and ledgers stay named here
        // independently of the row, so a row that drifted from its coin's ledger would be red.
        let sol_unit = usdmd_node::sol::LAMPORTS_PER_SOL as f64;
        for (pieces, unit, asset) in [
            ((|a| rung_pieces(held_row("SOL").unwrap_or_else(|e| panic!("{e}")), a)) as fn(f64) -> Result<(Vec<u64>, u64), String>, sol_unit, usdmd_node::peg::COIN_SOL_ASSET_ID),
            ((|a| rung_pieces(held_row("ZEC").unwrap_or_else(|e| panic!("{e}")), a)) as fn(f64) -> Result<(Vec<u64>, u64), String>, ZAT, usdmd_node::peg::COIN_ZEC_ASSET_ID),
        ] {
            let denoms = usdmd_node::peg_pool::coin_denoms(asset);
            for amount in [0.01f64, 0.015, 1.234_567, 2_500.75] {
                let (rungs, rest) = pieces(amount).expect("at least one standard piece");
                assert!(!rungs.is_empty() && rungs.iter().all(|r| denoms.contains(r)), "{amount}: standard pieces only");
                assert_eq!(rungs.iter().sum::<u64>() + rest, (amount * unit).round() as u64, "{amount}: pieces + kept = the whole");
                assert!(rest < denoms[0], "{amount}: what stays held is under the smallest piece");
            }
            assert!(pieces(0.0).is_err(), "nothing to swap is refused");
            assert!(pieces(0.009).is_err(), "under the smallest piece nothing is sent");
            assert!(pieces(f64::NAN).is_err(), "a non-number is refused");
        }
    }

    /// The Earn page's pieces: Ether, SOL and Zcash in their own units; any other coin is refused before anything is signed.
    #[test]
    fn e1c_earn_pieces_are_the_coins_own_standard_pieces_and_other_coins_are_refused() {
        let (rungs, rest, unit) = coin_earn_pieces("ETH", 1.5).expect("Ether provides");
        assert_eq!(unit, 1e9);
        assert_eq!(rungs.iter().sum::<u64>() + rest, 1_500_000_000);
        let (_, _, unit) = coin_earn_pieces("ZEC", 3.0).expect("Zcash provides");
        assert_eq!(unit, ZAT);
        let (_, _, unit) = coin_earn_pieces("SOL", 3.0).expect("SOL provides");
        assert_eq!(unit, usdmd_node::sol::LAMPORTS_PER_SOL as f64);
        assert!(coin_earn_pieces("BTC", 1.0).is_err(), "Bitcoin's Earn is the private deposit, not this path");
        assert!(coin_earn_pieces("ETH", 0.0).is_err(), "nothing to provide is refused");
    }

    /// The payout rule's offline branches: a SAT payout needs no address; a coin this wallet does not hold is refused by name.
    /// The quote's "you receive" fields carry the amount under the coin's own key and, with no dollar mark, no invented dollars.
    #[test]
    fn any_to_any_the_payout_rule_and_the_receive_fields() {
        assert_eq!(own_payout("SAT"), Ok(None), "a SAT payout stays in this wallet");
        assert!(own_payout("DOGE").is_err(), "a coin the wallet does not hold has no payout");
        assert_eq!(coin_usd("DOGE"), None, "no mark for a coin the chain does not price");
        let mut q = serde_json::json!({});
        receive_fields(&mut q, "SAT", 2.5);
        assert_eq!(q["receive_sat"], serde_json::json!(2.5));
        assert_eq!(q["receive_coin"], serde_json::json!(2.5));
        assert_eq!(q["receive_ticker"], serde_json::json!("SAT"));
        assert!(q["receive_usd"].is_null(), "SAT has no coin mark here: no dollars are invented");
    }
}
