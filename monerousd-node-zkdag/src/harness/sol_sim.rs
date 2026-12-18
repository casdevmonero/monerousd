// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ SOL-SIM — THE SIMULATED SOLANA a netsim test runs instead of a real `solana-test-validator` (lane speed5-tests, 2026-12-11;
//! user that day: "should have all real work replaced in the entire ecosystem"). The shape of `btc_sim` / `eth_sim`: ONE seam,
//! the JSON-RPC URL every node and the wallet read through `MONEROUSD_SOL_RPC_URL`, behind which Solana is a value in this process.
//!
//! WHAT RUNS. Every transaction is the legacy wire transaction the node and wallet build (`sol::transfer_message`,
//! `sol::transfers_message`, `sol::signed_with`): its message is parsed as Solana parses it, EVERY required signature is checked
//! with Ed25519 (`verify_strict`, as Solana's sigverify does), so a custody vault's FROST aggregate is checked exactly as the
//! validator checks it; the recent blockhash must be one of the last [`BLOCKHASH_SLOTS`] slots'; the fee (5,000 lamports a
//! signature) is the fee payer's; each instruction must be a System Program `Transfer` from a signer; and no touched account is
//! left between zero and the rent-exempt minimum (890,880 lamports for a data-less account). A transaction that fails after its
//! fee is payable still pays the fee and carries its error, as on Solana. A replayed signature is refused.
//!
//! WHAT IS NOT SOLANA. No wall clock: the slot advances by one with every request this chain answers (each request is a moment
//! of someone's polling), `confirmed` is one slot behind and `finalized` [`FINAL_LAG`] behind; no leader schedule, no forks.
//! Only System transfers run (the only instruction any node or wallet sends). `requestAirdrop` is the validator's faucet.
//!
//! TEST-ONLY (`harness`, a test build). AI RESISTANT: (b) a test instrument. Held to Solana by `sol_sim_tests`.
// CLASSICAL-CRYPTO-EXEMPT: the whole module is a test double of the FOREIGN Solana chain, whose only signature is its own Ed25519

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{json, Value};

use super::eth_sim::SimServer;

/// The System Program's id (all zeros, as `sol::transfer_message` names it).
const SYSTEM_PROGRAM: [u8; 32] = [0; 32];
/// A blockhash is valid this many slots (Solana's `MAX_PROCESSING_AGE`).
pub const BLOCKHASH_SLOTS: u64 = 150;
/// `finalized` trails the newest slot by this many (Tower BFT's 32-deep lockout).
pub const FINAL_LAG: u64 = 32;
/// The fee a signature costs.
pub const FEE_PER_SIG: u64 = 5_000;
/// The rent-exempt minimum of an account with no data.
pub const RENT_MIN: u64 = 890_880;

type Balances = BTreeMap<[u8; 32], u64>;

fn compact(b: &[u8], at: &mut usize) -> Option<usize> {
    let mut v = 0usize;
    for i in 0..3 {
        let byte = *b.get(*at)?;
        *at += 1;
        v |= usize::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn take<'a>(b: &'a [u8], at: &mut usize, n: usize) -> Option<&'a [u8]> {
    let s = b.get(*at..at.checked_add(n)?)?;
    *at += n;
    Some(s)
}

/// A parsed legacy transaction.
struct Tx {
    sigs: Vec<[u8; 64]>,
    message: Vec<u8>,
    required: usize,
    keys: Vec<[u8; 32]>,
    blockhash: [u8; 32],
    /// `(program index, account indexes, data)`
    ixs: Vec<(usize, Vec<usize>, Vec<u8>)>,
}

fn parse(wire: &[u8]) -> Result<Tx, String> {
    let mut at = 0;
    let n = compact(wire, &mut at).ok_or("no signature count")?;
    let mut sigs = Vec::with_capacity(n);
    for _ in 0..n {
        sigs.push(take(wire, &mut at, 64).ok_or("a short signature")?.try_into().map_err(|_| "sig")?);
    }
    let message = wire[at..].to_vec();
    let m = &message;
    let mut at = 0;
    if m.first().is_some_and(|b| b & 0x80 != 0) {
        return Err("a versioned (v0) message: the simulated Solana takes legacy messages only".into());
    }
    let header = take(m, &mut at, 3).ok_or("no header")?;
    let required = usize::from(header[0]);
    let nk = compact(m, &mut at).ok_or("no key count")?;
    let mut keys = Vec::with_capacity(nk);
    for _ in 0..nk {
        keys.push(take(m, &mut at, 32).ok_or("a short key")?.try_into().map_err(|_| "key")?);
    }
    let blockhash: [u8; 32] = take(m, &mut at, 32).ok_or("no blockhash")?.try_into().map_err(|_| "blockhash")?;
    let ni = compact(m, &mut at).ok_or("no instruction count")?;
    let mut ixs = Vec::with_capacity(ni);
    for _ in 0..ni {
        let prog = usize::from(*take(m, &mut at, 1).ok_or("no program index")?.first().ok_or("program")?);
        let na = compact(m, &mut at).ok_or("no account count")?;
        let accts = take(m, &mut at, na).ok_or("short accounts")?.iter().map(|x| usize::from(*x)).collect();
        let nd = compact(m, &mut at).ok_or("no data length")?;
        ixs.push((prog, accts, take(m, &mut at, nd).ok_or("short data")?.to_vec()));
    }
    if at != m.len() {
        return Err("trailing bytes after the message".into());
    }
    if sigs.len() != required || required == 0 || required > keys.len() {
        return Err("the signature count is not the message's signer count".into());
    }
    Ok(Tx { sigs, message, required, keys, blockhash, ixs })
}

/// Run every instruction over `bal` (the fee already taken): the balances after, or the transaction's error.
fn transfers(tx: &Tx, mut bal: Balances) -> Result<Balances, String> {
    let mut touched = Vec::new();
    for (prog, accts, data) in &tx.ixs {
        // ⭐ A-F339 v2: a transfer may name further read-only accounts (a payout's reference key, a hand-over's row archive), which
        // the System Program never reads, as on Solana
        if tx.keys.get(*prog) != Some(&SYSTEM_PROGRAM) || accts.len() < 2 || data.len() != 12 || data[..4] != 2u32.to_le_bytes() {
            return Err("the simulated Solana runs System transfers only".into());
        }
        let (from, to) = (accts[0], accts[1]);
        if from >= tx.required || to >= tx.keys.len() {
            return Err("a transfer from an account that did not sign".into());
        }
        let lamports = u64::from_le_bytes(data[4..].try_into().map_err(|_| "lamports")?);
        let (fk, tk) = (tx.keys[from], tx.keys[to]);
        let f = bal.get(&fk).copied().unwrap_or(0);
        let rest = f.checked_sub(lamports).ok_or("InstructionError: insufficient lamports")?;
        bal.insert(fk, rest);
        let t = bal.entry(tk).or_insert(0);
        *t = t.checked_add(lamports).ok_or("overflow")?;
        touched.extend([fk, tk]);
    }
    if touched.iter().any(|k| bal.get(k).is_some_and(|b| *b > 0 && *b < RENT_MIN)) {
        return Err("InsufficientFundsForRent".into());
    }
    Ok(bal)
}

fn blockhash_of(slot: u64) -> [u8; 32] {
    *blake3::hash(format!("sol-sim blockhash {slot}").as_bytes()).as_bytes()
}

/// The chain: balances after every slot that changed them, and every signature's outcome.
pub struct SolChain {
    slot: u64,
    /// `(slot, balances from that slot on)`, ascending
    states: Vec<(u64, Balances)>,
    /// signature → (slot, the outcome)
    seen: BTreeMap<[u8; 64], (u64, Result<(), String>)>,
    /// ⭐ A-F335: every transaction in the order it landed, with what `getTransaction` answers of it: its account keys, signer
    /// count and fee (an airdrop is the faucet's one-signer transfer); ⭐ A-F359 and each account's lamports before and after it
    log: Vec<([u8; 64], Vec<[u8; 32]>, usize, u64, Vec<(u64, u64)>)>,
    airdrops: u64,
}

impl Default for SolChain {
    fn default() -> Self {
        SolChain { slot: 1, states: vec![(0, BTreeMap::new())], seen: BTreeMap::new(), log: Vec::new(), airdrops: 0 }
    }
}

/// The faucet `requestAirdrop` pays from.
fn faucet() -> [u8; 32] {
    *blake3::hash(b"sol-sim faucet").as_bytes()
}

impl SolChain {
    fn head(&self) -> Balances {
        self.states.last().map(|(_, b)| b.clone()).unwrap_or_default()
    }

    fn at_commitment(&self, p: &Value) -> u64 {
        let c = p.as_array().and_then(|a| a.iter().find_map(|x| x.get("commitment").and_then(Value::as_str))).or_else(|| p.get("commitment").and_then(Value::as_str));
        match c.unwrap_or("finalized") {
            "processed" => self.slot,
            "confirmed" => self.slot.saturating_sub(1),
            _ => self.slot.saturating_sub(FINAL_LAG),
        }
    }

    fn balance_at(&self, slot: u64, a: &[u8; 32]) -> u64 {
        self.states.iter().rev().find(|(s, _)| *s <= slot).and_then(|(_, b)| b.get(a).copied()).unwrap_or(0)
    }

    fn commit(&mut self, next: Balances) {
        let slot = self.slot;
        match self.states.last_mut() {
            Some((s, b)) if *s == slot => *b = next,
            _ => self.states.push((slot, next)),
        }
    }

    /// Apply one wire transaction at the current slot.
    fn send(&mut self, wire: &[u8]) -> Result<[u8; 64], String> {
        let tx = parse(wire)?;
        for (i, sig) in tx.sigs.iter().enumerate() {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&tx.keys[i]).map_err(|_| "a signer key is not a curve point")?;
            vk.verify_strict(&tx.message, &ed25519_dalek::Signature::from_bytes(sig)).map_err(|_| format!("signature {i} does not verify"))?;
        }
        let sig0 = tx.sigs[0];
        if self.seen.contains_key(&sig0) {
            return Err("AlreadyProcessed: this transaction was processed".into());
        }
        if !(self.slot.saturating_sub(BLOCKHASH_SLOTS)..=self.slot).any(|s| blockhash_of(s) == tx.blockhash) {
            return Err("BlockhashNotFound".into());
        }
        let fee = FEE_PER_SIG * tx.required as u64;
        let mut bal = self.head();
        let before: Vec<u64> = tx.keys.iter().map(|k| bal.get(k).copied().unwrap_or(0)).collect();
        let payer = tx.keys[0];
        let rest = bal.get(&payer).copied().unwrap_or(0).checked_sub(fee).ok_or("InsufficientFundsForFee")?;
        bal.insert(payer, rest);
        let outcome = transfers(&tx, bal.clone());
        let after = outcome.as_ref().unwrap_or(&bal).clone(); // a failed transaction still pays its fee
        self.commit(after.clone());
        // ⭐ A-F359: what `getTransaction` answers as `meta.preBalances` / `meta.postBalances`, one pair an account key
        let balances = tx.keys.iter().zip(before).map(|(k, pre)| (pre, after.get(k).copied().unwrap_or(0))).collect();
        self.seen.insert(sig0, (self.slot, outcome.map(|_| ())));
        self.log.push((sig0, tx.keys.clone(), tx.required, fee, balances));
        Ok(sig0)
    }

    fn final_at(&self, sig: &[u8; 64]) -> Option<&(u64, Result<(), String>)> {
        self.seen.get(sig).filter(|(at, _)| self.slot.saturating_sub(*at) >= FINAL_LAG)
    }

    fn err_json(outcome: &Result<(), String>) -> Value {
        outcome.as_ref().err().map_or(Value::Null, |e| json!({ "InstructionError": e }))
    }

    /// `getSignaturesForAddress` at `finalized`: the finalized transactions naming `a`, newest first, older than `before`.
    fn history(&self, a: &[u8; 32], before: Option<[u8; 64]>, limit: usize) -> Vec<Value> {
        let newest_first = self.log.iter().rev().filter(|(s, keys, ..)| keys.contains(a) && self.final_at(s).is_some());
        let after_cursor = newest_first.skip_while(|(s, ..)| before.is_some_and(|b| b != *s)).skip(usize::from(before.is_some()));
        after_cursor
            .take(limit)
            .filter_map(|(s, ..)| {
                let (at, outcome) = self.final_at(s)?;
                Some(json!({ "signature": bs58::encode(s).into_string(), "slot": at, "err": Self::err_json(outcome), "confirmationStatus": "finalized" }))
            })
            .collect()
    }

    /// `getTransaction` at `finalized` (json encoding): `null` until the transaction is final.
    fn transaction(&self, sig: &[u8; 64]) -> Value {
        let Some((at, outcome)) = self.final_at(sig) else { return Value::Null };
        let Some((_, keys, required, fee, balances)) = self.log.iter().find(|(s, ..)| s == sig) else { return Value::Null };
        let keys: Vec<String> = keys.iter().map(crate::sol::address).collect();
        let (pre, post): (Vec<u64>, Vec<u64>) = balances.iter().copied().unzip();
        json!({
            "slot": at,
            "meta": { "err": Self::err_json(outcome), "fee": fee, "preBalances": pre, "postBalances": post },
            "transaction": { "signatures": [bs58::encode(sig).into_string()], "message": { "header": { "numRequiredSignatures": required }, "accountKeys": keys } },
        })
    }

    /// Answer one JSON-RPC method; every request is one slot of time.
    pub fn handle(&mut self, method: &str, p: &Value) -> Result<Value, String> {
        self.slot += 1;
        let ctx = |s: u64| json!({ "slot": s });
        let addr = |v: &Value| v.as_str().and_then(crate::sol::parse_address).ok_or_else(|| "an address".to_string());
        match method {
            "getHealth" => Ok(json!("ok")),
            "getSlot" => Ok(json!(self.at_commitment(p))),
            "getBalance" => {
                let s = self.at_commitment(p);
                let a = addr(&p[0])?;
                Ok(json!({ "context": ctx(s), "value": self.balance_at(s, &a) }))
            }
            "getLatestBlockhash" => {
                let s = self.at_commitment(p);
                Ok(json!({ "context": ctx(s), "value": { "blockhash": crate::sol::address(&blockhash_of(s)), "lastValidBlockHeight": s + BLOCKHASH_SLOTS } }))
            }
            "isBlockhashValid" => {
                // answered by the bank at the asked commitment, as Solana answers it (Codex REVIEW 15104f1bb9506bce): a blockhash
                // `finalized` calls valid may already be past at the processed slot, and the context is that bank's slot
                let h = addr(&p[0])?;
                let s = self.at_commitment(p);
                Ok(json!({ "context": ctx(s), "value": (s.saturating_sub(BLOCKHASH_SLOTS)..=s).any(|b| blockhash_of(b) == h) }))
            }
            "getFeeForMessage" => {
                let m = base64::engine::general_purpose::STANDARD.decode(p[0].as_str().ok_or("a message")?).map_err(|_| "base64")?;
                let n = u64::from(*m.first().ok_or("an empty message")?);
                Ok(json!({ "context": ctx(self.slot), "value": FEE_PER_SIG * n }))
            }
            "getMinimumBalanceForRentExemption" => {
                // 128 bytes of account overhead plus the data, at 3,480 lamports a byte-year for two years
                let len = p[0].as_u64().unwrap_or(0);
                Ok(json!((128 + len) * 3_480 * 2))
            }
            "requestAirdrop" => {
                let a = addr(&p[0])?;
                let lamports = p[1].as_u64().ok_or("lamports")?;
                let mut bal = self.head();
                let pre = bal.get(&a).copied().unwrap_or(0);
                *bal.entry(a).or_insert(0) += lamports;
                self.commit(bal);
                self.airdrops += 1;
                let mut sig = [0u8; 64];
                sig[..32].copy_from_slice(blake3::hash(format!("sol-sim airdrop {}", self.airdrops).as_bytes()).as_bytes());
                self.seen.insert(sig, (self.slot, Ok(())));
                self.log.push((sig, vec![faucet(), a, SYSTEM_PROGRAM], 1, FEE_PER_SIG, vec![(0, 0), (pre, pre + lamports), (0, 0)]));
                Ok(json!(bs58::encode(sig).into_string()))
            }
            "getMultipleAccounts" => {
                // one context slot for the whole answer; `minContextSlot` above it is refused, as Solana refuses it
                let s = self.at_commitment(p);
                if p[1].get("minContextSlot").and_then(Value::as_u64).is_some_and(|m| m > s) {
                    return Err("Minimum context slot has not been reached".into());
                }
                let list = p[0].as_array().ok_or("addresses")?;
                let vals: Result<Vec<Value>, String> = list.iter().map(|v| addr(v).map(|a| self.balance_at(s, &a)).map(|l| if l == 0 { Value::Null } else { json!({ "lamports": l }) })).collect();
                Ok(json!({ "context": ctx(s), "value": vals? }))
            }
            "getSignaturesForAddress" => {
                // a history asked no older than `minContextSlot` above the finalized slot is refused, as Solana refuses it
                if p[1].get("minContextSlot").and_then(Value::as_u64).is_some_and(|m| m > self.slot.saturating_sub(FINAL_LAG)) {
                    return Err("Minimum context slot has not been reached".into());
                }
                let a = addr(&p[0])?;
                let before = p[1].get("before").and_then(Value::as_str).map(|b| bs58::decode(b).into_vec().ok().and_then(|v| <[u8; 64]>::try_from(v).ok()).ok_or("before"));
                let limit = p[1].get("limit").and_then(Value::as_u64).unwrap_or(1_000) as usize;
                Ok(json!(self.history(&a, before.transpose()?, limit)))
            }
            "getTransaction" => {
                let sig: [u8; 64] = p[0].as_str().and_then(|t| bs58::decode(t).into_vec().ok()).and_then(|b| b.try_into().ok()).ok_or("a signature")?;
                Ok(self.transaction(&sig))
            }
            "sendTransaction" => {
                let enc = p[1].get("encoding").and_then(Value::as_str).unwrap_or("base58");
                let s = p[0].as_str().ok_or("a transaction")?;
                let wire = if enc == "base64" { base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| "base64")? } else { bs58::decode(s).into_vec().map_err(|_| "base58")? };
                Ok(json!(bs58::encode(self.send(&wire)?).into_string()))
            }
            "getSignatureStatuses" => {
                let list = p[0].as_array().ok_or("signatures")?;
                let out: Vec<Value> = list
                    .iter()
                    .map(|s| {
                        let sig: Option<[u8; 64]> = s.as_str().and_then(|t| bs58::decode(t).into_vec().ok()).and_then(|b| b.try_into().ok());
                        sig.and_then(|g| self.seen.get(&g)).map_or(Value::Null, |(at, outcome)| {
                            let deep = self.slot.saturating_sub(*at);
                            let status = if deep >= FINAL_LAG { "finalized" } else if deep >= 1 { "confirmed" } else { "processed" };
                            json!({
                                "slot": at,
                                "confirmations": if deep >= FINAL_LAG { Value::Null } else { json!(deep) },
                                "err": outcome.as_ref().err().map_or(Value::Null, |e| json!({ "InstructionError": e })),
                                "confirmationStatus": status,
                            })
                        })
                    })
                    .collect();
                Ok(json!({ "context": ctx(self.slot), "value": out }))
            }
            other => Err(format!("the simulated Solana does not serve {other}")),
        }
    }
}

/// The served Solana.
pub struct SolSim {
    pub url: String,
    pub chain: Arc<Mutex<SolChain>>,
    _server: SimServer,
}

impl SolSim {
    #[must_use]
    pub fn start() -> SolSim {
        let chain = Arc::new(Mutex::new(SolChain::default()));
        let c = chain.clone();
        let server = SimServer::serve(move |m, p| c.lock().unwrap_or_else(|e| e.into_inner()).handle(m, p));
        SolSim { url: server.url.clone(), chain, _server: server }
    }
}

#[cfg(test)]
mod sol_sim_tests {
    use super::*;

    fn bh(c: &mut SolChain) -> [u8; 32] {
        let v = c.handle("getLatestBlockhash", &json!([{ "commitment": "finalized" }])).unwrap();
        crate::sol::parse_address(v["value"]["blockhash"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn sol_sim_moves_a_signed_transfer_refuses_forgery_replay_and_rent_and_finalizes_after_its_lag() {
        let mut c = SolChain::default();
        let seed = [3u8; 32];
        let from = crate::sol::public_key(&seed);
        let to = crate::sol::public_key(&[4u8; 32]);
        c.handle("requestAirdrop", &json!([crate::sol::address(&from), 2_000_000_000u64])).unwrap();
        assert_eq!(c.handle("getMinimumBalanceForRentExemption", &json!([0])).unwrap(), json!(RENT_MIN), "⛔ the rent minimum is not Solana's");
        let h = bh(&mut c);
        let wire = crate::sol::sign_transaction(&seed, &crate::sol::transfer_message(&from, &to, 1_000_000_000, &h));
        let b64 = |w: &[u8]| base64::engine::general_purpose::STANDARD.encode(w);
        let sig = c.handle("sendTransaction", &json!([b64(&wire), { "encoding": "base64" }])).expect("a signed transfer is taken");
        // processed at once, finalized only FINAL_LAG slots later
        let fin = |c: &mut SolChain, a: &[u8; 32]| c.handle("getBalance", &json!([crate::sol::address(a), { "commitment": "finalized" }])).unwrap()["value"].as_u64().unwrap();
        assert_eq!(fin(&mut c, &to), 0, "⛔ finalized before its lag");
        for _ in 0..FINAL_LAG {
            c.handle("getHealth", &json!([])).unwrap();
        }
        assert_eq!(fin(&mut c, &to), 1_000_000_000);
        let st = c.handle("getSignatureStatuses", &json!([[sig], { "searchTransactionHistory": true }])).unwrap();
        assert_eq!(st["value"][0]["confirmationStatus"], "finalized");
        assert!(st["value"][0]["err"].is_null());
        // replay refused; a forged signature refused; a transfer that leaves dust under rent fails and pays only its fee
        assert!(c.handle("sendTransaction", &json!([b64(&wire), { "encoding": "base64" }])).is_err(), "⛔ a replay was taken");
        let mut forged = crate::sol::sign_transaction(&seed, &crate::sol::transfer_message(&from, &to, 5, &bh(&mut c)));
        forged[70] ^= 1;
        assert!(c.handle("sendTransaction", &json!([b64(&forged), { "encoding": "base64" }])).is_err(), "⛔ a forged transaction was taken");
        let before = c.head().get(&from).copied().unwrap();
        let dust = crate::sol::sign_transaction(&seed, &crate::sol::transfer_message(&from, &crate::sol::public_key(&[9u8; 32]), 1_000, &bh(&mut c)));
        let s2 = c.handle("sendTransaction", &json!([b64(&dust), { "encoding": "base64" }])).unwrap();
        let st2 = c.handle("getSignatureStatuses", &json!([[s2]])).unwrap();
        assert!(!st2["value"][0]["err"].is_null(), "⛔ an account was left under the rent minimum");
        assert_eq!(c.head().get(&from).copied().unwrap(), before - FEE_PER_SIG, "⛔ a failed transfer moved more than its fee");
        // a stale blockhash is refused
        let old = blockhash_of(0);
        for _ in 0..BLOCKHASH_SLOTS + 2 {
            c.handle("getHealth", &json!([])).unwrap();
        }
        let stale = crate::sol::sign_transaction(&seed, &crate::sol::transfer_message(&from, &to, 1_000_000, &old));
        assert!(c.handle("sendTransaction", &json!([b64(&stale), { "encoding": "base64" }])).is_err(), "⛔ an expired blockhash was taken");
    }
}
