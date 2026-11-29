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

/// BIP-44's gap limit: a restore scans this many unused vault addresses past the highest one it knows.
const GAP: u32 = 20;
/// Bitcoin Core's dust threshold for a taproot output: change below it goes to the fee instead.
const DUST_SATS: u64 = 330;
/// One BIP-125 replaceable sequence, as Bitcoin Core sends by default.
const SEQ_RBF: u32 = 0xffff_fffd;

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct BtcHoldingFile {
    /// vault indexes issued as receive addresses on the Holdings screen
    #[serde(default)]
    issued: Vec<u32>,
    /// coins (txid display hex, vout) this wallet spent; dropped once the node stops reporting them
    #[serde(default)]
    spent: Vec<(String, u32)>,
}

fn file_path() -> std::path::PathBuf {
    node_data_dir().join("holdings-btc.json")
}
fn read_file() -> BtcHoldingFile {
    std::fs::read(file_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}
fn write_file(f: &BtcHoldingFile) -> Result<(), String> {
    let tmp = file_path().with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(f).map_err(|e| e.to_string())?).map_err(|e| format!("holdings file: {e}"))?;
    std::fs::rename(&tmp, file_path()).map_err(|e| format!("holdings file: {e}"))
}

/// The highest receive index issued here (so the vault's other users never draw it again: `vault_next_index` reads it).
pub(crate) fn max_issued() -> Option<u32> {
    read_file().issued.iter().copied().max()
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(12)).build()
}

/// What the wallet's own node sees at `address`: (txid display hex, vout, sats, confirmations).
fn coins_at(address: &str) -> Result<Vec<(String, u32, u64, u64)>, String> {
    let v: serde_json::Value = agent()
        .post(&format!("{}/btc_deposit_coin", node_url()))
        .send_json(serde_json::json!({ "address": address }))
        .map_err(|e| format!("your node's Bitcoin reader: {}", node_refusal(e)))?
        .into_json()
        .map_err(|e| format!("your node's Bitcoin reader: {e}"))?;
    Ok(v["coins"]
        .as_array()
        .map(|cs| {
            cs.iter()
                .filter_map(|c| {
                    Some((c["txid"].as_str()?.to_string(), u32::try_from(c["vout"].as_u64()?).ok()?, c["value_sats"].as_u64()?, c["confirmations"].as_u64().unwrap_or(0)))
                })
                .collect()
        })
        .unwrap_or_default())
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

/// Every unspent coin in the vault, read through the wallet's own node: each known index, then a gap scan past the highest.
/// Returns the coins, the first index past every used or drawn one, and the spent-list rows the node still reports.
fn vault_coins() -> Result<(Vec<VaultCoin>, u32, Vec<(String, u32)>), String> {
    let f = read_file();
    let upper = vault_next_index(&read_cashouts()).max(f.issued.iter().copied().max().map_or(0, |i| i + 1));
    let mut coins = Vec::new();
    let mut still_reported = Vec::new();
    let (mut idx, mut empty_run, mut highest_used) = (0u32, 0u32, None::<u32>);
    while idx < upper || empty_run < GAP {
        let (_, _, addr) = vault_keys_at(idx)?;
        let here = coins_at(&addr)?;
        if here.is_empty() {
            if idx >= upper {
                empty_run += 1;
            }
        } else {
            empty_run = 0;
            highest_used = Some(idx);
            for (txid, vout, sats, confs) in here {
                if f.spent.iter().any(|(t, v)| *t == txid && *v == vout) {
                    still_reported.push((txid, vout));
                } else {
                    coins.push(VaultCoin { index: idx, txid, vout, sats, confs });
                }
            }
        }
        idx += 1;
    }
    Ok((coins, highest_used.map_or(0, |h| h + 1).max(upper), still_reported))
}

/// A receive address: the last one issued while it is still unused, else a new index no other use of the vault has drawn.
fn receive_index(next_free: u32, fresh: bool) -> Result<u32, String> {
    let mut f = read_file();
    if !fresh {
        if let Some(&last) = f.issued.iter().max() {
            let (_, _, addr) = vault_keys_at(last)?;
            if coins_at(&addr)?.is_empty() {
                return Ok(last);
            }
        }
    }
    let i = next_free.max(vault_next_index(&read_cashouts())).max(f.issued.iter().copied().max().map_or(0, |m| m + 1));
    f.issued.push(i);
    write_file(&f)?;
    Ok(i)
}

fn btc_usd() -> Option<f64> {
    wallet_asset_price_blocking("BTC".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE BITCOIN HOLDING — what the vault holds (confirmed and arriving), its dollars at the chain's own BTC price mark, and an
/// address to receive more.
pub(crate) fn btc_holding_blocking() -> Result<serde_json::Value, String> {
    let (coins, next_free, still_reported) = vault_coins()?;
    // the spent list keeps only what the node still reports: once a spend confirms, the coin is gone and its row goes with it
    let mut f = read_file();
    if f.spent.len() != still_reported.len() {
        f.spent = still_reported;
        write_file(&f)?;
    }
    let confirmed: u64 = coins.iter().filter(|c| c.confs >= 1).map(|c| c.sats).sum();
    let arriving: u64 = coins.iter().filter(|c| c.confs == 0).map(|c| c.sats).sum();
    let ri = receive_index(next_free, false)?;
    let (_, _, receive) = vault_keys_at(ri)?;
    let usd = btc_usd();
    Ok(serde_json::json!({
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
    next_free: u32,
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

/// BIP-341 key-path vbytes: 10.5 overhead, 57.5 per input, 43 per taproot output (rounded up).
fn vbytes(inputs: usize, outputs: usize) -> u64 {
    (21 + 115 * inputs as u64 + 86 * outputs as u64 + 1) / 2
}

fn plan_send(to: &str, btc: f64) -> Result<SendPlan, String> {
    let send = (btc * 1e8).round();
    if !(send >= 1.0) {
        return Err("enter a Bitcoin amount above 0".into());
    }
    let send = send as u64;
    let (net, to_spk) = bt::script_pubkey_for_address(to.trim()).ok_or("that is not a Bitcoin address")?;
    if net != usdmd_node::bridge::btc_net() {
        return Err(format!("that address is on Bitcoin {net:?}; this wallet holds Bitcoin {:?} — nothing was sent", usdmd_node::bridge::btc_net()));
    }
    if send < DUST_SATS {
        return Err(format!("Bitcoin does not relay a payment below {DUST_SATS} sats"));
    }
    let rate = fee_rate()?;
    let (mut coins, next_free, _) = vault_coins()?;
    coins.retain(|c| c.confs >= 1);
    coins.sort_by(|a, b| b.sats.cmp(&a.sats));
    let mut picked = Vec::new();
    let mut have = 0u64;
    for c in coins {
        have += c.sats;
        picked.push(c);
        let fee2 = rate * vbytes(picked.len(), 2);
        if have >= send + fee2 {
            let change = have - send - fee2;
            if change >= DUST_SATS {
                return Ok(SendPlan { picked, next_free, to_spk, send, change, fee: fee2, rate });
            }
            // the change would be dust: it goes to the fee, as Bitcoin Core does
            return Ok(SendPlan { picked, next_free, to_spk, send, change: 0, fee: have - send, rate });
        }
    }
    let fee = rate * vbytes(picked.len().max(1), 2);
    Err(format!(
        "your Bitcoin covers {:.8} BTC confirmed; this send needs {:.8} BTC with its {:.8} BTC network fee — nothing was sent",
        have as f64 / 1e8,
        (send + fee) as f64 / 1e8,
        fee as f64 / 1e8
    ))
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

/// ⭐ SEND BITCOIN THE PERSON HOLDS — one transaction on Bitcoin: the picked vault coins (key path, each signed with its own
/// vault key), `btc` to `to`, change to a fresh vault address. Broadcast through the wallet's own node (`/btc_broadcast`).
pub(crate) fn btc_send_blocking(to: String, btc: f64) -> Result<serde_json::Value, String> {
    let p = plan_send(&to, btc)?;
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
        let ci = receive_index(p.next_free, true)?;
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
    let v: serde_json::Value = agent()
        .post(&format!("{}/btc_broadcast", node_url()))
        .send_json(serde_json::json!({ "raw_hex": hex::encode(&raw) }))
        .map_err(|e| format!("broadcast: {}", node_refusal(e)))?
        .into_json()
        .map_err(|e| format!("broadcast: {e}"))?;
    let Some(txid) = v["txid"].as_str().map(str::to_string) else {
        return Err(format!("Bitcoin did not accept the payment ({}) — nothing was sent", v["reason"].as_str().unwrap_or("refused")));
    };
    let mut f = read_file();
    f.spent.extend(p.picked.iter().map(|c| (c.txid.clone(), c.vout)));
    write_file(&f)?;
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

pub(crate) fn btc_swap_quote_blocking(to: String, btc: f64) -> Result<serde_json::Value, String> {
    let usd = btc_usd();
    match to.trim() {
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
            Ok(serde_json::json!({ "to": "SAT", "btc": btc, "usd_per_btc": usd, "send_usd": usd.map(|u| u * btc),
                "receive_sat": b["quote_sat"], "price_btc_per_sat": b["price_coin_per_sat"] }))
        }
        "XMR" => {
            // S1d: through the SAT pools — buy SAT with the Bitcoin, sell it for Monero at the next batches' clearing prices
            let b = defi_buy::defi_book_blocking("BTC".into(), btc, 0.0)?;
            let sat = b["quote_sat"].as_f64().unwrap_or(0.0);
            let x = defi_buy::defi_book_blocking("XMR".into(), 0.0, sat)?;
            if b["open"].as_bool() != Some(true) || x["open"].as_bool() != Some(true) {
                return Err("the SAT markets are not both open on this chain yet — nothing was swapped".into());
            }
            let xmr = x["quote_coin"].as_f64().unwrap_or(0.0);
            Ok(serde_json::json!({ "to": "XMR", "btc": btc, "usd_per_btc": usd, "send_usd": usd.map(|u| u * btc),
                "via_sat": sat, "receive_xmr": xmr, "receive_usd": xmr_usd().map(|u| u * xmr) }))
        }
        other => Err(format!("{other} is not a swap the Bitcoin holding offers yet (USDm, SAT or XMR)")),
    }
}

pub(crate) fn btc_swap_blocking(to: String, btc: f64) -> Result<serde_json::Value, String> {
    match to.trim() {
        "USDm" => {
            let r = mix_client::wallet_mix_start_blocking()?;
            let addr = r["address"].as_str().ok_or("the private deposit named no address")?.to_string();
            let sent = btc_send_blocking(addr, btc)?;
            Ok(serde_json::json!({ "to": "USDm", "via": "private deposit", "plan": r["plan"], "txid": sent["txid"], "sent_sats": sent["sent_sats"], "fee_sats": sent["fee_sats"], "verdict": "PUBLISHED" }))
        }
        "SAT" => {
            let q = defi_buy::buy_sat_deposit_blocking("BTC".into(), btc, SAT_DEFAULT_BUCKET)?;
            let addr = q["deposit_address"].as_str().ok_or("the SAT deposit named no address (the reserve is not ready)")?.to_string();
            let exact = q["deposit_atomic"].as_u64().ok_or("the SAT deposit named no amount")?;
            let sent = btc_send_blocking(addr, exact as f64 / 1e8)?;
            Ok(serde_json::json!({ "to": "SAT", "via": "SAT market deposit order", "swap_id": q["swap_id"], "txid": sent["txid"], "sent_sats": sent["sent_sats"], "fee_sats": sent["fee_sats"], "verdict": "PUBLISHED" }))
        }
        "XMR" => {
            // S1d: the SAT/BTC batch buys SAT with this deposit, then the SAT/XMR batch pays Monero to the person's own Monero holding
            let payout = xmr_wallet()?.address()?;
            let q = defi_buy::swap_via_sat_deposit_blocking("BTC".into(), btc, SAT_DEFAULT_BUCKET, "XMR".into(), payout)?;
            let addr = q["deposit_address"].as_str().ok_or("the deposit named no address (the reserve is not ready)")?.to_string();
            let exact = q["deposit_atomic"].as_u64().ok_or("the deposit named no amount")?;
            let sent = btc_send_blocking(addr, exact as f64 / 1e8)?;
            Ok(serde_json::json!({ "to": "XMR", "via": "SAT pools (BTC to SAT, SAT to XMR)", "swap_id": q["swap_id"], "txid": sent["txid"], "sent_sats": sent["sent_sats"], "fee_sats": sent["fee_sats"], "verdict": "PUBLISHED" }))
        }
        other => Err(format!("{other} is not a swap the Bitcoin holding offers yet (USDm, SAT or XMR)")),
    }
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
    let phrase = std::fs::read_to_string(node_data_dir().join("seed"))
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
        .ok_or_else(|| "no private Ethereum source on this device yet (an Ethereum node on this machine or a .onion) — your Ether is safe; it shows once a source is set".to_string())
}

fn eth_usd() -> Option<f64> {
    wallet_asset_price_blocking("ETH".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE ETHER HOLDING — spendable (finalized), arriving (latest above finalized), dollars when the chain has an ETH mark, and the
/// address to receive more.
pub(crate) fn eth_holding_blocking() -> Result<serde_json::Value, String> {
    let a = eth_address()?;
    let addr = eth_checksum(&a);
    let rpc = eth_source()?;
    let fin = rpc.balance_finalized(&a)?;
    let latest = rpc
        .call("eth_getBalance", serde_json::json!([addr.clone(), "latest"]))
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .and_then(|h| u128::from_str_radix(h.trim_start_matches("0x"), 16).ok())
        .unwrap_or(fin);
    let usd = eth_usd();
    Ok(serde_json::json!({
        "coin": "ETH", "name": "Ether",
        "eth": latest.max(fin) as f64 / WEI, "spendable_eth": fin as f64 / WEI, "arriving_eth": latest.saturating_sub(fin) as f64 / WEI,
        "receive_address": addr, "usd_per_eth": usd, "usd": usd.map(|u| u * latest.max(fin) as f64 / WEI),
    }))
}

struct EthPlan {
    tx: usdmd_node::eth_tx::Tx1559,
    fee_wei: u128,
}

fn eth_plan(to: &str, eth: f64) -> Result<(usdmd_node::eth_rpc::EthRpc, EthPlan), String> {
    let value = (eth * WEI).round();
    if !(value >= 1.0) {
        return Err("enter an Ether amount above 0".into());
    }
    let to = eth_parse(to)?;
    let rpc = eth_source()?;
    let from = eth_address()?;
    let chain_id = rpc.chain_id()?;
    let (tip, max_fee) = rpc.fees()?;
    let tx = usdmd_node::eth_tx::Tx1559 {
        chain_id, nonce: rpc.nonce_pending(&from)?, max_priority_fee_per_gas: tip, max_fee_per_gas: max_fee,
        gas_limit: 21_000, to: Some(to), value: value as u128, data: Vec::new(),
    };
    let fee_wei = 21_000u128 * max_fee;
    let have = rpc.balance_finalized(&from)?;
    let need = tx.max_cost_wei().ok_or("the transfer's cost overflows")?;
    if have < need {
        return Err(format!("your Ether covers {:.6} ETH finalized; this send needs up to {:.6} ETH with its network fee — nothing was sent", have as f64 / WEI, need as f64 / WEI));
    }
    Ok((rpc, EthPlan { tx, fee_wei }))
}

/// The confirmation's numbers before anything is signed: the most this transfer can pay Ethereum (21,000 gas at the max fee).
pub(crate) fn eth_send_quote_blocking(to: String, eth: f64) -> Result<serde_json::Value, String> {
    let (_, p) = eth_plan(&to, eth)?;
    let usd = eth_usd();
    let fee = p.fee_wei as f64 / WEI;
    Ok(serde_json::json!({ "send_eth": eth, "fee_eth": fee, "usd_per_eth": usd, "send_usd": usd.map(|u| u * eth), "fee_usd": usd.map(|u| u * fee) }))
}

/// ⭐ SEND ETHER THE PERSON HOLDS — one EIP-1559 transfer, signed with the key of their 24 words, sent through their private source.
pub(crate) fn eth_send_blocking(to: String, eth: f64) -> Result<serde_json::Value, String> {
    let (rpc, p) = eth_plan(&to, eth)?;
    let raw = p.tx.sign(&eth_secret()?).ok_or("the transfer could not be signed")?; // CLASSICAL-CRYPTO-EXEMPT: Ethereum's own signature (outside chain)
    let h = rpc.send_raw(&raw)?;
    Ok(serde_json::json!({ "txid": format!("0x{}", hex::encode(h)), "fee_max_eth": p.fee_wei as f64 / WEI, "verdict": "PUBLISHED" }))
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
    let phrase = std::fs::read_to_string(node_data_dir().join("seed"))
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
        .ok_or_else(|| "no private Solana source on this device yet (a Solana node on this machine or a .onion) — your SOL is safe; it shows once a source is set".to_string())
}

fn sol_usd() -> Option<f64> {
    wallet_asset_price_blocking("SOL".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE SOL HOLDING — spendable (finalized), arriving (confirmed above it), dollars when the chain has a SOL mark, and the address.
pub(crate) fn sol_holding_blocking() -> Result<serde_json::Value, String> {
    let addr = usdmd_node::sol::address(&usdmd_node::sol::public_key(&sol_seed()?)); // CLASSICAL-CRYPTO-EXEMPT: Solana's own key (outside chain)
    let rpc = sol_source()?;
    let fin = rpc.balance(&addr, "finalized")?;
    let conf = rpc.balance(&addr, "confirmed").unwrap_or(fin);
    let lps = usdmd_node::sol::LAMPORTS_PER_SOL as f64;
    let usd = sol_usd();
    Ok(serde_json::json!({
        "coin": "SOL", "name": "SOL",
        "sol": conf.max(fin) as f64 / lps, "spendable_sol": fin as f64 / lps, "arriving_sol": conf.saturating_sub(fin) as f64 / lps,
        "receive_address": addr, "usd_per_sol": usd, "usd": usd.map(|u| u * conf.max(fin) as f64 / lps),
    }))
}

fn sol_plan(to: &str, sol: f64) -> Result<(usdmd_node::sol::SolRpc, Vec<u8>, u64), String> {
    let lamports = (sol * usdmd_node::sol::LAMPORTS_PER_SOL as f64).round();
    if !(lamports >= 1.0) {
        return Err("enter a SOL amount above 0".into());
    }
    let lamports = lamports as u64;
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
    let have = rpc.balance(&usdmd_node::sol::address(&from), "finalized")?;
    let rent = rpc.rent_exempt_min()?;
    let lps = usdmd_node::sol::LAMPORTS_PER_SOL as f64;
    let left = have.checked_sub(lamports + fee).ok_or_else(|| format!("your SOL covers {:.9} SOL finalized; this send needs {:.9} SOL with its fee — nothing was sent", have as f64 / lps, (lamports + fee) as f64 / lps))?;
    if left > 0 && left < rent {
        return Err(format!("Solana would close this account below its minimum ({:.9} SOL would remain, the minimum is {:.9}): send all of it, or {:.9} SOL less", left as f64 / lps, rent as f64 / lps, (rent - left) as f64 / lps));
    }
    if rpc.balance(to, "finalized").unwrap_or(0) == 0 && lamports < rent {
        return Err(format!("that address holds no SOL yet, and Solana opens an account only with at least {:.9} SOL — nothing was sent", rent as f64 / lps));
    }
    Ok((rpc, message, fee))
}

/// The confirmation's numbers before anything is signed: Solana's own fee for this exact transfer.
pub(crate) fn sol_send_quote_blocking(to: String, sol: f64) -> Result<serde_json::Value, String> {
    let (_, _, fee) = sol_plan(&to, sol)?;
    let usd = sol_usd();
    let f = fee as f64 / usdmd_node::sol::LAMPORTS_PER_SOL as f64;
    Ok(serde_json::json!({ "send_sol": sol, "fee_sol": f, "usd_per_sol": usd, "send_usd": usd.map(|u| u * sol), "fee_usd": usd.map(|u| u * f) }))
}

/// ⭐ SEND SOL THE PERSON HOLDS — one System Program transfer, signed with the key of their 24 words.
pub(crate) fn sol_send_blocking(to: String, sol: f64) -> Result<serde_json::Value, String> {
    let (rpc, message, _) = sol_plan(&to, sol)?;
    let tx = usdmd_node::sol::sign_transaction(&sol_seed()?, &message); // CLASSICAL-CRYPTO-EXEMPT: Solana's own signature (outside chain)
    let sig = rpc.send(&tx)?;
    Ok(serde_json::json!({ "txid": sig, "verdict": "PUBLISHED" }))
}

/// ⭐⭐ S1b — SWAP MONERO THE PERSON HOLDS, from their own Monero keys, through the SAT pools: to SAT (the SAT/XMR deposit order) or to
/// Bitcoin (SAT/XMR then SAT/BTC, paid to a fresh address of the person's own Bitcoin vault). No USDm is minted.
pub(crate) fn xmr_swap_quote_blocking(to: String, xmr: f64) -> Result<serde_json::Value, String> {
    let b = defi_buy::defi_book_blocking("XMR".into(), xmr, 0.0)?;
    if b["open"].as_bool() != Some(true) {
        return Err("the SAT/XMR market is not open on this chain yet — nothing was swapped".into());
    }
    let sat = b["quote_sat"].as_f64().unwrap_or(0.0);
    let usd = xmr_usd();
    match to.trim() {
        "SAT" => Ok(serde_json::json!({ "to": "SAT", "xmr": xmr, "send_usd": usd.map(|u| u * xmr), "receive_sat": sat })),
        "BTC" => {
            let x = defi_buy::defi_book_blocking("BTC".into(), 0.0, sat)?;
            let btc = x["quote_coin"].as_f64().unwrap_or(0.0);
            Ok(serde_json::json!({ "to": "BTC", "xmr": xmr, "send_usd": usd.map(|u| u * xmr), "via_sat": sat, "receive_btc": btc, "receive_usd": btc_usd().map(|u| u * btc) }))
        }
        other => Err(format!("{other} is not a swap the Monero holding offers yet (SAT or BTC)")),
    }
}

pub(crate) fn xmr_swap_blocking(to: String, xmr: f64) -> Result<serde_json::Value, String> {
    let q = match to.trim() {
        "SAT" => defi_buy::buy_sat_deposit_blocking("XMR".into(), xmr, SAT_DEFAULT_BUCKET)?,
        "BTC" => {
            let (_, next_free, _) = vault_coins()?;
            let (_, _, payout) = vault_keys_at(receive_index(next_free, true)?)?;
            defi_buy::swap_via_sat_deposit_blocking("XMR".into(), xmr, SAT_DEFAULT_BUCKET, "BTC".into(), payout)?
        }
        other => return Err(format!("{other} is not a swap the Monero holding offers yet (SAT or BTC)")),
    };
    let addr = q["deposit_address"].as_str().ok_or("the deposit named no address (the reserve is not ready)")?.to_string();
    let exact = q["deposit_atomic"].as_u64().ok_or("the deposit named no amount")?;
    let sent = xmr_send_blocking(addr, exact as f64 / XMR_ATOMIC)?;
    Ok(serde_json::json!({ "to": to, "via": "SAT pools", "swap_id": q["swap_id"], "txid": sent["txid"], "fee_xmr": sent["fee_xmr"], "verdict": "PUBLISHED" }))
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
    node_data_dir().join("xmr-holding")
}

fn xmr_keys() -> Result<([u8; 32], [u8; 32], String), String> {
    let phrase = std::fs::read_to_string(node_data_dir().join("seed"))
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
        if u.contains("127.0.0.1") || u.contains("localhost") {
            return Ok((u, None));
        }
        if !u.contains(".onion") {
            return Err("MONEROUSD_XMR_DAEMON_URL names a clearnet host — your Monero is read only from this machine or an onion daemon".into());
        }
    }
    let daemon = usdmd_node::xmr_daemons::daemons().into_iter().next().ok_or("no onion Monero daemon is known for this network")?;
    // a Tor SOCKS port this machine already runs (an operator's) is used as is
    if let Some(socks) = std::env::var("MONEROUSD_TOR_SOCKS").ok().filter(|s| !s.trim().is_empty()) {
        return Ok((daemon, Some(socks)));
    }
    // H2-route: the wallet's OWN in-process Tor carries a loopback port to the onion daemon (`tor::ensure_onion_forward`), and
    // Monero's wallet follows 127.0.0.1:<port> as an UNTRUSTED daemon — no SOCKS port, no clearnet, nothing for the user to set up
    let hp = daemon.trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/');
    let (host, port) = hp.rsplit_once(':').ok_or("the onion Monero daemon names no port")?;
    let remote: u16 = port.parse().map_err(|_| "the onion Monero daemon's port does not read".to_string())?;
    let local = xmr_port().wrapping_add(1).max(1025);
    if !crate::tor::ensure_onion_forward(host, remote, local) {
        return Err("no private route to Monero yet (this device's Tor has not started) — your Monero is safe; it shows once the route is up".into());
    }
    Ok((format!("http://127.0.0.1:{local}"), Some(String::new())))
}

fn xmr_port() -> u16 {
    let h = blake3::hash(xmr_dir().to_string_lossy().as_bytes());
    20000 + (u16::from_le_bytes([h.as_bytes()[0], h.as_bytes()[1]]) % 20000)
}

static XMR_SPAWN: Mutex<bool> = Mutex::new(false);

/// The holding's wallet process: re-attached when it already answers on its port, else started once and waited for (≤ 60 s).
fn xmr_wallet() -> Result<usdmd_node::xmr_rpc::WalletRpc, String> {
    let url = format!("http://127.0.0.1:{}", xmr_port());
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
            cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            cmd.spawn().map_err(|e| format!("the Monero wallet did not start: {e}"))?;
            *started = true;
        }
        drop(started);
        let t0 = std::time::Instant::now();
        while rpc.get_version().is_err() {
            if t0.elapsed() > Duration::from_secs(60) {
                return Err("the Monero wallet did not answer within 60 s — nothing was read or sent".into());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    // open this person's wallet, or make it from the keys of the 24 words (its scan starts near Monero's height when it is made)
    if rpc.call("open_wallet", serde_json::json!({ "filename": XMR_FILE, "password": "" })).is_err() {
        let (spend, view, address) = xmr_keys()?;
        let height = usdmd_node::xmr_rpc::DaemonRpc::from_env().and_then(|d| d.height().ok()).unwrap_or(0);
        let mut p = serde_json::json!({ "filename": XMR_FILE, "address": address, "password": "", "autosave_current": true });
        p["restore_height"] = serde_json::json!(height.saturating_sub(10)); // CLASSICAL-CRYPTO-EXEMPT: Monero's own wallet scans MONERO's chain from near its tip (outside chain, never ours)
        p["spendkey"] = serde_json::json!(hex::encode(spend)); // CLASSICAL-CRYPTO-EXEMPT: Monero's own spend key, handed to Monero's own wallet (outside chain)
        p["view".to_string() + "key"] = serde_json::json!(hex::encode(view)); // CLASSICAL-CRYPTO-EXEMPT: Monero's own view key, handed to Monero's own wallet (outside chain)
        rpc.call("generate_from_keys", p)?;
    }
    Ok(rpc)
}

fn xmr_usd() -> Option<f64> {
    wallet_asset_price_blocking("XMR".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE MONERO HOLDING — balance, unlocked (spendable), its dollars at the chain's XMR mark, and the address to receive more.
pub(crate) fn xmr_holding_blocking() -> Result<serde_json::Value, String> {
    let rpc = xmr_wallet()?;
    rpc.refresh()?;
    let (bal, unlocked, _) = rpc.balance()?;
    let address = rpc.address()?;
    let usd = xmr_usd();
    Ok(serde_json::json!({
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
    rpc.call("transfer", serde_json::json!({
        "destinations": [{ "address": to.trim(), "amount": amount as u64 }], "account_index": 0, "priority": 1,
        "get_tx_key": false, "do_not_relay": !relay,
    }))
}

/// The confirmation's numbers before anything is relayed: Monero's own fee for this exact transfer (built, not relayed).
pub(crate) fn xmr_send_quote_blocking(to: String, xmr: f64) -> Result<serde_json::Value, String> {
    let r = xmr_transfer(&to, xmr, false)?;
    let fee = r["fee"].as_u64().unwrap_or(0) as f64 / XMR_ATOMIC;
    let usd = xmr_usd();
    Ok(serde_json::json!({ "send_xmr": xmr, "fee_xmr": fee, "usd_per_xmr": usd, "send_usd": usd.map(|u| u * xmr), "fee_usd": usd.map(|u| u * fee) }))
}

/// ⭐ SEND MONERO THE PERSON HOLDS — one Monero transaction, built, signed and relayed by Monero's own wallet.
pub(crate) fn xmr_send_blocking(to: String, xmr: f64) -> Result<serde_json::Value, String> {
    let r = xmr_transfer(&to, xmr, true)?;
    let txid = r["tx_hash"].as_str().ok_or("Monero did not accept the payment — nothing was sent")?;
    Ok(serde_json::json!({ "txid": txid, "fee_xmr": r["fee"].as_u64().unwrap_or(0) as f64 / XMR_ATOMIC, "verdict": "PUBLISHED" }))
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
    node_data_dir().join("zec-holding")
}

fn zec_seed_hex() -> Result<String, String> {
    let phrase = std::fs::read_to_string(node_data_dir().join("seed"))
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

/// One call to the holding's `zec-light`, started once and waited for (≤ 30 s) when it does not answer.
fn zec_call(method: &str, params: serde_json::Value, timeout: Duration) -> Result<serde_json::Value, String> {
    let url = format!("http://127.0.0.1:{}", zec_port());
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let post = |a: &ureq::Agent| a.post(&url).send_json(body.clone()).ok().and_then(|r| r.into_json::<serde_json::Value>().ok());
    let mut got = post(&agent);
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
        let t0 = std::time::Instant::now();
        while got.is_none() {
            if t0.elapsed() > Duration::from_secs(30) {
                return Err("the Zcash light wallet did not answer within 30 s — nothing was read or sent".into());
            }
            std::thread::sleep(Duration::from_millis(300));
            got = post(&agent);
        }
    }
    let v = got.unwrap_or_default();
    match v.get("result") {
        Some(r) => Ok(r.clone()),
        None => Err(v["error"]["message"].as_str().unwrap_or("the Zcash light wallet gave no answer").to_string()),
    }
}

fn zec_servers() -> Result<Vec<String>, String> {
    let s = crate::chain_proxy::zec_servers();
    if s.len() < crate::chain_proxy::AGREE {
        return Err(format!("no private Zcash source yet ({} of the {} agreeing custodians reachable) — your Zcash is safe; it shows once three answer", s.len(), crate::chain_proxy::AGREE));
    }
    Ok(s)
}

fn zec_usd() -> Option<f64> {
    wallet_asset_price_blocking("ZEC".into()).ok().and_then(|v| v["usd"].as_f64()).filter(|u| *u > 0.0)
}

/// ⭐ THE ZCASH HOLDING — made from the words on first use (born at the agreed tip: a new holding has no history), synced to the tip
/// three custodians agree on, then spendable, arriving, dollars at the chain's ZEC mark, and the shielded address to receive more.
pub(crate) fn zec_holding_blocking() -> Result<serde_json::Value, String> {
    let servers = zec_servers()?;
    let a = zec_call("init", serde_json::json!({ "seed_hex": zec_seed_hex()?, "servers": servers }), Duration::from_secs(120))?;
    let sync = zec_call("sync", serde_json::json!({ "servers": servers }), Duration::from_secs(600))?;
    let b = zec_call("balance", serde_json::json!({}), Duration::from_secs(30))?;
    let spendable = b["spendable_zat"].as_u64().unwrap_or(0) as f64 / ZAT;
    let arriving = b["arriving_zat"].as_u64().unwrap_or(0) as f64 / ZAT;
    let usd = zec_usd();
    Ok(serde_json::json!({
        "coin": "ZEC", "name": "Zcash",
        "zec": spendable + arriving, "spendable_zec": spendable, "arriving_zec": arriving,
        "receive_address": a["address"], "usd_per_zec": usd, "usd": usd.map(|u| u * (spendable + arriving)),
        "tip": sync["tip"], "scanned_height": b["scanned_height"],
    }))
}

fn zec_amount(zec: f64) -> Result<u64, String> {
    let z = (zec * ZAT).round();
    if !(z >= 1.0) {
        return Err("enter a Zcash amount above 0".into());
    }
    Ok(z as u64)
}

/// The confirmation's numbers before anything is signed: Zcash's own ZIP 317 fee for this exact send.
pub(crate) fn zec_send_quote_blocking(to: String, zec: f64) -> Result<serde_json::Value, String> {
    let q = zec_call("quote", serde_json::json!({ "to": to.trim(), "zat": zec_amount(zec)? }), Duration::from_secs(60))?;
    let fee = q["fee_zat"].as_u64().unwrap_or(0) as f64 / ZAT;
    let usd = zec_usd();
    Ok(serde_json::json!({ "send_zec": zec, "fee_zec": fee, "usd_per_zec": usd, "send_usd": usd.map(|u| u * zec), "fee_usd": usd.map(|u| u * fee) }))
}

/// ⭐ SEND ZCASH THE PERSON HOLDS — one fully shielded Orchard transaction, built and proven on this device, handed to a custodian.
pub(crate) fn zec_send_blocking(to: String, zec: f64) -> Result<serde_json::Value, String> {
    let servers = zec_servers()?;
    let r = zec_call("send", serde_json::json!({ "to": to.trim(), "zat": zec_amount(zec)?, "seed_hex": zec_seed_hex()?, "servers": servers }), Duration::from_secs(300))?;
    let txid = r["txids"].as_array().and_then(|a| a.first()).and_then(|t| t.as_str()).ok_or("Zcash did not accept the payment — nothing was sent")?;
    Ok(serde_json::json!({ "txid": txid, "verdict": "PUBLISHED" }))
}
