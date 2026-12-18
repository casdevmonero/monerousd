// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐⭐ SOLANA, THE OUTSIDE-CHAIN ENDPOINT (NATIVE HOLDINGS H4, AGENTS.md §1 TRUE NORTH STAR; lane livediag 2026-11-28): what a
//! wallet needs to hold SOL under a key from its own words — the key's address, one signed system-program transfer, and a private
//! source to read and send through. Nothing of MonerousD's base layer touches any of it.
//!
//! BORROWED, byte for byte, from Solana's own wire format (the legacy transaction): `compact-u16 signatures ‖ message`; the
//! message is `header [1 required signer, 0 read-only signed, 1 read-only unsigned] ‖ compact-u16 keys ‖ keys ‖ recent blockhash
//! ‖ compact-u16 instructions ‖ instruction`; the System Program's `Transfer` is instruction index 2 (u32 LE) then the lamports
//! (u64 LE); the System Program's id is 32 zero bytes. A compact-u16 ("shortvec") is 7 bits a byte, the high bit set while more
//! follow. Ed25519 (RFC 8032) signs the message bytes, through the audited `ed25519-dalek`.
//! THE SOURCE: a Solana RPC on this machine or a .onion (`MONEROUSD_SOL_RPC_URL`), routed as every outside-chain source is
//! (`xmr_rpc::private_url_ok` / `agent_for`) — never a company's clearnet RPC.
//! bound: one message of three keys and one instruction (≈ 215 bytes signed); reads f(one address).
//! AI RESISTANT: (c) the person's key, on Solana; the wallet's approval names the amount, the address and the fee.
//! CLASSICAL-CRYPTO-EXEMPT / CLASSICAL-BRIDGE-ENDPOINT: Solana's own Ed25519, on Solana (an outside chain admits only its own primitive).

use serde_json::{json, Value};

/// One lamport is 10⁻⁹ SOL.
pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
/// The most accounts one `getMultipleAccounts` reads (Solana's own limit, A-F319).
pub const ONE_CALL_ACCOUNTS_MAX: usize = 100;
/// The System Program's id: 32 zero bytes (Base58 "11111111111111111111111111111111").
const SYSTEM_PROGRAM: [u8; 32] = [0; 32];

/// The public key (the address's bytes) of the Ed25519 key whose 32-byte seed is `seed`.
#[must_use]
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes() // CLASSICAL-CRYPTO-EXEMPT: Solana's own key (outside chain)
}

/// A Solana address as people write it: the public key in plain Base58.
#[must_use]
pub fn address(pubkey: &[u8; 32]) -> String {
    bs58::encode(pubkey).into_string()
}

/// A Solana address's 32 bytes, or `None` when it is not one.
#[must_use]
pub fn parse_address(s: &str) -> Option<[u8; 32]> {
    let b = bs58::decode(s.trim()).into_vec().ok()?;
    <[u8; 32]>::try_from(b.as_slice()).ok()
}

fn compact_u16(n: usize, out: &mut Vec<u8>) {
    let mut v = n;
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// The legacy message of one System Program transfer of `lamports` from `from` to `to`, at `recent_blockhash`.
#[must_use]
pub fn transfer_message(from: &[u8; 32], to: &[u8; 32], lamports: u64, recent_blockhash: &[u8; 32]) -> Vec<u8> {
    let mut m = vec![1u8, 0, 1]; // 1 signer (from), 0 read-only signers, 1 read-only non-signer (the System Program)
    compact_u16(3, &mut m);
    m.extend_from_slice(from); // 0: signer, writable
    m.extend_from_slice(to); // 1: writable
    m.extend_from_slice(&SYSTEM_PROGRAM); // 2: read-only program
    m.extend_from_slice(recent_blockhash);
    compact_u16(1, &mut m); // one instruction
    m.push(2); // program id index: the System Program
    compact_u16(2, &mut m);
    m.extend_from_slice(&[0, 1]); // accounts: from, to
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes()); // SystemInstruction::Transfer
    data.extend_from_slice(&lamports.to_le_bytes());
    compact_u16(data.len(), &mut m);
    m.extend_from_slice(&data);
    m
}

/// ⭐ B4-SIGN — the legacy message of System Program transfers from `from` (the one signer and fee payer) to each `(to, lamports)`, at
/// `recent_blockhash`: the accounts are `from`, each distinct recipient in first-seen order (writable), each reference (read-only),
/// then the System Program (read-only); one `Transfer` instruction per payout, in the order given. What a threshold signature is
/// made over, so every custodian rebuilds the same bytes from the same payouts, references and blockhash.
/// ⭐ A-F319 v13 — `refs` is empty (a sweep) or one REFERENCE KEY for each transfer, the `node_files::payout_tag` of its leg, added
/// to that `Transfer` as a third, read-only, non-signer account, the reference-key pattern of Solana Pay: the System Program reads
/// only its first two accounts, and every Solana source indexes the transaction under the reference, so the source's history of that
/// one key names the payment (`SolRpc::signatures_for`). Twelve transfers with twelve references and their recipients fill about
/// 1150 of the 1232 bytes Solana takes (`sol_payout::PAYOUTS_MAX`).
#[must_use]
pub fn transfers_message(from: &[u8; 32], payouts: &[([u8; 32], u64)], refs: &[[u8; 32]], recent_blockhash: &[u8; 32]) -> Vec<u8> {
    let mut keys: Vec<[u8; 32]> = vec![*from];
    for (to, _) in payouts {
        if !keys.contains(to) {
            keys.push(*to);
        }
    }
    let refs = if refs.len() == payouts.len() { refs } else { &[] };
    keys.extend_from_slice(refs);
    keys.push(SYSTEM_PROGRAM);
    let program = keys.len() - 1;
    // 1 signer (from), 0 read-only signers, then the read-only non-signers: each reference and the System Program
    let mut m = vec![1u8, 0, u8::try_from(refs.len() + 1).unwrap_or(u8::MAX)];
    compact_u16(keys.len(), &mut m);
    for k in &keys {
        m.extend_from_slice(k);
    }
    m.extend_from_slice(recent_blockhash);
    compact_u16(payouts.len(), &mut m);
    for (i, (to, lamports)) in payouts.iter().enumerate() {
        m.push(program as u8);
        compact_u16(if refs.is_empty() { 2 } else { 3 }, &mut m);
        m.push(0);
        m.push(keys.iter().position(|k| k == to).unwrap_or(0) as u8);
        if let Some(r) = refs.get(i) {
            m.push(keys.iter().rposition(|k| k == r).unwrap_or(0) as u8);
        }
        let mut data = Vec::with_capacity(12);
        data.extend_from_slice(&2u32.to_le_bytes()); // SystemInstruction::Transfer
        data.extend_from_slice(&lamports.to_le_bytes());
        compact_u16(data.len(), &mut m);
        m.extend_from_slice(&data);
    }
    m
}

/// ⭐ A-F339 v4 — A PAYOUT THAT NAMES A REPLACED ROW: the payouts of [`transfers_message`], each with its reference key, then one
/// more `Transfer`, of nothing, from `from` to `named` (the replaced row's vault account), carrying `notes` (the payer's find key,
/// then the named row's sealed archive) as read-only accounts the System Program does not read. Accounts: `from`, each distinct
/// recipient and then `named` (writable), each reference and note (read-only), the System Program. One signature and one fee, the
/// payouts' own; a transfer of nothing to an empty account leaves it empty, which Solana's rent rule allows. The notice costs one
/// recipient, three notes and an instruction (148 bytes), so a payout that names a row pays one leg fewer (`sol_payout::PAYOUTS_MAX`).
/// CACHE-ONLY: the bytes a vault's threshold signature is made over; it moves no chain state.
#[must_use]
pub fn payouts_naming_message(from: &[u8; 32], payouts: &[([u8; 32], u64)], refs: &[[u8; 32]], named: &[u8; 32], notes: &[[u8; 32]; 3], recent_blockhash: &[u8; 32]) -> Vec<u8> {
    let mut keys: Vec<[u8; 32]> = vec![*from];
    for to in payouts.iter().map(|(to, _)| to).chain(std::iter::once(named)) {
        if !keys.contains(to) {
            keys.push(*to);
        }
    }
    let refs = if refs.len() == payouts.len() { refs } else { &[] };
    keys.extend_from_slice(refs);
    keys.extend_from_slice(notes);
    keys.push(SYSTEM_PROGRAM);
    let index = |k: &[u8; 32], last: bool| u8::try_from(if last { keys.iter().rposition(|x| x == k) } else { keys.iter().position(|x| x == k) }.unwrap_or(0)).unwrap_or(u8::MAX);
    let program = u8::try_from(keys.len() - 1).unwrap_or(u8::MAX);
    // 1 signer (from), 0 read-only signers, then the read-only non-signers: each reference, each note and the System Program
    let mut m = vec![1u8, 0, u8::try_from(refs.len() + notes.len() + 1).unwrap_or(u8::MAX)];
    compact_u16(keys.len(), &mut m);
    for k in &keys {
        m.extend_from_slice(k);
    }
    m.extend_from_slice(recent_blockhash);
    compact_u16(payouts.len() + 1, &mut m);
    let mut transfer = |accounts: Vec<u8>, lamports: u64| {
        m.push(program);
        compact_u16(accounts.len(), &mut m);
        m.extend_from_slice(&accounts);
        compact_u16(12, &mut m);
        m.extend_from_slice(&2u32.to_le_bytes()); // SystemInstruction::Transfer
        m.extend_from_slice(&lamports.to_le_bytes());
    };
    for (i, (to, lamports)) in payouts.iter().enumerate() {
        let mut accounts = vec![0, index(to, false)];
        accounts.extend(refs.get(i).map(|r| index(r, true)));
        transfer(accounts, *lamports);
    }
    let mut accounts = vec![0, index(named, false)];
    accounts.extend(notes.iter().map(|n| index(n, true)));
    transfer(accounts, 0);
    m
}

/// ⭐ A-F339 v2 — the legacy message of ONE System Program transfer of `lamports` from `from` (the one signer and fee payer) to `to`,
/// at `recent_blockhash`, carrying `notes` as further read-only, non-signer accounts of that transfer (the System Program reads only
/// its first two): accounts `from`, `to`, each note, then the System Program. A replaced row's hand-over carries its row archive this
/// way (`sol_payout::handover_notes`), so the history of the receiving row's find key names it on every Solana source.
#[must_use]
pub fn noted_transfer_message(from: &[u8; 32], to: &[u8; 32], lamports: u64, notes: &[[u8; 32]], recent_blockhash: &[u8; 32]) -> Vec<u8> {
    let mut m = vec![1u8, 0, u8::try_from(notes.len() + 1).unwrap_or(u8::MAX)];
    compact_u16(notes.len() + 3, &mut m);
    m.extend_from_slice(from);
    m.extend_from_slice(to);
    for n in notes {
        m.extend_from_slice(n);
    }
    m.extend_from_slice(&SYSTEM_PROGRAM);
    m.extend_from_slice(recent_blockhash);
    compact_u16(1, &mut m);
    m.push(u8::try_from(notes.len() + 2).unwrap_or(u8::MAX)); // the System Program, last
    compact_u16(notes.len() + 2, &mut m);
    for i in 0..notes.len() + 2 {
        m.push(u8::try_from(i).unwrap_or(u8::MAX));
    }
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes()); // SystemInstruction::Transfer
    data.extend_from_slice(&lamports.to_le_bytes());
    compact_u16(data.len(), &mut m);
    m.extend_from_slice(&data);
    m
}

/// The wire transaction of `message` with its one signature (a threshold signature, made elsewhere).
#[must_use]
/// A-F319: a transaction's id on Solana: its first signature, Base58, computed from the exact bytes this node signs (never the
/// text a source's `sendTransaction` answers).
#[must_use]
pub fn signature_id(signature: &[u8; 64]) -> String {
    bs58::encode(signature).into_string()
}

pub fn signed_with(signature: &[u8; 64], message: &[u8]) -> Vec<u8> {
    let mut tx = Vec::with_capacity(1 + 64 + message.len());
    compact_u16(1, &mut tx);
    tx.extend_from_slice(signature);
    tx.extend_from_slice(message);
    tx
}

/// The signed transaction (wire bytes) for `message`, signed by the key of `seed`.
#[must_use]
pub fn sign_transaction(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let sig = ed25519_dalek::SigningKey::from_bytes(seed).sign(message); // CLASSICAL-CRYPTO-EXEMPT: Solana's own transaction signature (outside chain)
    let mut tx = Vec::with_capacity(1 + 64 + message.len());
    compact_u16(1, &mut tx);
    tx.extend_from_slice(&sig.to_bytes());
    tx.extend_from_slice(message);
    tx
}

/// ⭐ A-F335 — a finalized transaction as `SolRpc::transaction_move` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolMove {
    pub slot: u64,
    pub ok: bool,
    pub fee: u64,
    pub signers: u64,
    /// every account key the message names, the fee payer first (Base58)
    pub keys: Vec<String>,
    /// ⭐ A-F359 — what the transaction's second account (the first one it pays) gained, by Solana's own record of its balances
    /// (`meta.preBalances`, `meta.postBalances`); `None` when the answer carries no such record. A rebalance part's arrival reads it.
    pub received: Option<u64>,
    /// Total lamports spent by the first account, including the network fee.
    /// A missing balance or an increase cannot establish a payer debit.
    pub debited: Option<u64>,
}

/// The System Program's address (Base58): the program every transfer the vault signs runs.
#[must_use]
pub fn system_program() -> String {
    address(&SYSTEM_PROGRAM)
}

/// A Solana RPC on this machine or a .onion.
pub struct SolRpc {
    url: String,
    agent: ureq::Agent,
}

impl SolRpc {
    /// The source named by `MONEROUSD_SOL_RPC_URL`, or `None` (none set, or a clearnet host, which is refused).
    #[must_use]
    /// The Solana source at `url`, when it is this machine or a .onion this node can reach (`EthRpc::at`'s rule).
    #[must_use]
    pub fn at(url: &str) -> Option<SolRpc> {
        let url = url.trim().trim_end_matches('/').to_string();
        if !crate::xmr_rpc::private_url_ok(&url) {
            return None;
        }
        let agent = crate::xmr_rpc::agent_for(&url)?;
        Some(SolRpc { url, agent })
    }

    pub fn from_env() -> Option<SolRpc> {
        let url = crate::penv::var("MONEROUSD_SOL_RPC_URL").ok().filter(|u| !u.trim().is_empty())?;
        let url = url.trim().trim_end_matches('/').to_string();
        if !crate::xmr_rpc::private_url_ok(&url) {
            eprintln!("[sol-rpc] ⛔ MONEROUSD_SOL_RPC_URL names a clearnet host: a Solana source is this machine (127.0.0.1) or a .onion");
            return None;
        }
        let agent = crate::xmr_rpc::agent_for(&url)?;
        Some(SolRpc { url, agent })
    }

    /// One JSON-RPC 2.0 call; an RPC error or a transport failure is `Err`.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let v: Value = self
            .agent
            .post(&self.url)
            .set("Content-Type", "application/json")
            .send_string(&body.to_string())
            .map_err(|e| format!("{method}: no answer from the Solana source: {e}"))?
            .into_json()
            .map_err(|e| format!("{method}: unreadable answer: {e}"))?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            return Err(format!("{method}: {}", err["message"].as_str().unwrap_or("refused")));
        }
        Ok(v["result"].clone())
    }

    /// The lamports at `addr` at `commitment` ("finalized" for what is spendable, "confirmed" for what is arriving).
    pub fn balance(&self, addr: &str, commitment: &str) -> Result<u64, String> {
        self.call("getBalance", json!([addr, { "commitment": commitment }]))?["value"].as_u64().ok_or_else(|| "getBalance: no value".to_string())
    }

    /// The latest finalized blockhash (a transaction is valid for about 150 blocks after it).
    pub fn latest_blockhash(&self) -> Result<[u8; 32], String> {
        let r = self.call("getLatestBlockhash", json!([{ "commitment": "finalized" }]))?;
        r["value"]["blockhash"].as_str().and_then(parse_address).ok_or_else(|| "getLatestBlockhash: no blockhash".to_string())
    }

    /// What Solana charges for `message`, in lamports.
    pub fn fee_for(&self, message: &[u8]) -> Result<u64, String> {
        use base64::Engine;
        let m = base64::engine::general_purpose::STANDARD.encode(message);
        self.call("getFeeForMessage", json!([m, { "commitment": "finalized" }]))?["value"].as_u64().ok_or_else(|| "getFeeForMessage: no fee".to_string())
    }

    /// The fewest lamports an account must hold to exist (rent-exempt, no data).
    /// Whether `blockhash` is still valid for a transaction, as this node's source sees it at the finalized commitment.
    pub fn blockhash_valid(&self, blockhash: &[u8; 32]) -> Result<bool, String> {
        self.call("isBlockhashValid", json!([address(blockhash), { "commitment": "finalized" }]))?["value"].as_bool().ok_or_else(|| "isBlockhashValid: no value".to_string())
    }

    /// ⭐ A-F359 — [`Self::blockhash_valid`] with the slot the source answered at (`context.slot`): a transaction under a blockhash
    /// past at that slot landed below it, if at all, so a history asked no lower than it (`signatures_for`'s `min_slot`) holds it.
    /// An answer without either is incomplete (Err).
    pub fn blockhash_valid_at(&self, blockhash: &[u8; 32]) -> Result<(bool, u64), String> {
        let v = self.call("isBlockhashValid", json!([address(blockhash), { "commitment": "finalized" }]))?;
        Ok((v["value"].as_bool().ok_or("isBlockhashValid: no value")?, v["context"]["slot"].as_u64().ok_or("isBlockhashValid: no context slot")?))
    }

    /// ⭐ F5 for Solana: `Some((true, slot))` when the transaction with signature `sig` (Base58) is FINALIZED with no error in
    /// `slot`, `Some((false, slot))` when it finalized with an error, `None` while it is not final (or unknown). THE ONE STRICT
    /// READER: a finalized status carries `err` (null on success) and its `slot`; an answer without either is incomplete (Err),
    /// never a success.
    pub fn signature_finalized(&self, sig: &str) -> Result<Option<(bool, u64)>, String> {
        let v = self.call("getSignatureStatuses", json!([[sig], { "searchTransactionHistory": true }]))?;
        let st = &v["value"][0];
        if st.is_null() || st["confirmationStatus"].as_str() != Some("finalized") {
            return Ok(None);
        }
        let ok = st.get("err").ok_or("getSignatureStatuses: a finalized status has no err field")?.is_null();
        let slot = st["slot"].as_u64().ok_or("getSignatureStatuses: a finalized status has no slot")?;
        Ok(Some((ok, slot)))
    }

    /// ⭐ A-F319 v13 — ONE PAGE OF `addr`'s FINALIZED HISTORY, newest first, older than the signature `before` (`None`: from the
    /// newest): at most `limit` `(signature, succeeded, slot)`, read at a finalized slot no lower than `min_slot` (⭐ A-F334: a
    /// history at least as new as the balance it accounts for; `minContextSlot`). An entry without its signature, `err` field or
    /// slot is an incomplete answer (Err).
    pub fn signatures_for(&self, addr: &str, before: Option<&str>, limit: usize, min_slot: Option<u64>) -> Result<Vec<(String, bool, u64)>, String> {
        let mut opts = json!({ "commitment": "finalized", "limit": limit });
        if let Some(b) = before {
            opts["before"] = json!(b);
        }
        if let Some(m) = min_slot {
            opts["minContextSlot"] = json!(m);
        }
        let v = self.call("getSignaturesForAddress", json!([addr, opts]))?;
        v.as_array()
            .ok_or("getSignaturesForAddress: no list")?
            .iter()
            .map(|e| {
                let sig = e["signature"].as_str().ok_or("getSignaturesForAddress: an entry has no signature")?;
                let ok = e.get("err").ok_or("getSignaturesForAddress: an entry has no err field")?.is_null();
                let slot = e["slot"].as_u64().ok_or("getSignaturesForAddress: an entry has no slot")?;
                Ok((sig.to_string(), ok, slot))
            })
            .collect()
    }

    /// ⭐ A-F319 v13 — THE ONE ACCOUNT THAT SIGNED AND PAID FOR the finalized transaction `sig` (Base58), or `Some("")` when it names
    /// more than one signer (no vault payout does); `None` while it is not final here. Read from the transaction's own message,
    /// whose first account is its fee payer and whose signature Solana verified under it.
    pub fn fee_payer(&self, sig: &str) -> Result<Option<String>, String> {
        let v = self.call("getTransaction", json!([sig, { "commitment": "finalized", "encoding": "json", "maxSupportedTransactionVersion": 0 }]))?;
        if v.is_null() {
            return Ok(None);
        }
        let msg = &v["transaction"]["message"];
        let signers = msg["header"]["numRequiredSignatures"].as_u64().ok_or("getTransaction: no signer count")?;
        let payer = msg["accountKeys"][0].as_str().ok_or("getTransaction: no fee payer")?;
        Ok(Some(if signers == 1 { payer.to_string() } else { String::new() }))
    }

    /// ⭐ A-F335 — WHAT THE FINALIZED TRANSACTION `sig` (Base58) MOVED, as its own message and Solana's record of it show: the slot it
    /// landed in, whether it succeeded (a failed one still pays its fee), the fee it paid, how many signers it names, and every
    /// account key it touches (the first is its fee payer). `None` while it is not final here; an answer missing any of these is
    /// incomplete (Err), never a move.
    pub fn transaction_move(&self, sig: &str) -> Result<Option<SolMove>, String> {
        let v = self.call("getTransaction", json!([sig, { "commitment": "finalized", "encoding": "json", "maxSupportedTransactionVersion": 0 }]))?;
        if v.is_null() {
            return Ok(None);
        }
        let meta = &v["meta"];
        let msg = &v["transaction"]["message"];
        let keys: Option<Vec<String>> = msg["accountKeys"].as_array().map(|a| a.iter().filter_map(|k| k.as_str().map(str::to_string)).collect());
        // ⭐ A-F359: the second account's gain, from the balances Solana recorded before and after the transaction
        let received = meta["postBalances"][1].as_u64().zip(meta["preBalances"][1].as_u64()).map(|(post, pre)| post.saturating_sub(pre));
        if sig.is_empty() || v["transaction"]["signatures"][0].as_str() != Some(sig) {
            return Err("getTransaction: missing or unrelated transaction".into());
        }
        let debited = meta["preBalances"][0].as_u64().zip(meta["postBalances"][0].as_u64())
            .and_then(|(pre, post)| pre.checked_sub(post));
        Ok(Some(SolMove {
            received,
            debited,
            slot: v["slot"].as_u64().ok_or("getTransaction: no slot")?,
            ok: meta.get("err").ok_or("getTransaction: no err field")?.is_null(),
            fee: meta["fee"].as_u64().ok_or("getTransaction: no fee")?,
            signers: msg["header"]["numRequiredSignatures"].as_u64().ok_or("getTransaction: no signer count")?,
            keys: keys.filter(|k| !k.is_empty() && Some(k.len()) == msg["accountKeys"].as_array().map(Vec::len)).ok_or("getTransaction: no account keys")?,
        }))
    }

    /// ⭐ A-F319 — THE LAMPORTS OF EVERY ACCOUNT IN `addrs` (at most [`ONE_CALL_ACCOUNTS_MAX`], Solana's own limit for the call) at
    /// ONE finalized slot no lower than `min_slot`: one `getMultipleAccounts` answers at a single context slot, and `minContextSlot`
    /// keeps a chain of readings in slot order. `(that slot, lamports by position)`; an account that does not exist holds 0. An
    /// answer that is not whole (no slot, a count that does not match, an account with no lamports, a slot below `min_slot`) is Err.
    pub fn balances_from_slot(&self, addrs: &[String], min_slot: u64) -> Result<(u64, Vec<u64>), String> {
        if addrs.len() > ONE_CALL_ACCOUNTS_MAX {
            return Err("getMultipleAccounts: more accounts than one call reads".to_string());
        }
        let opts = json!({ "commitment": "finalized", "minContextSlot": min_slot, "encoding": "base64", "dataSlice": { "offset": 0, "length": 0 } });
        let v = self.call("getMultipleAccounts", json!([addrs, opts]))?;
        let slot = v["context"]["slot"].as_u64().filter(|s| *s >= min_slot).ok_or("getMultipleAccounts: no context slot at or above the one asked")?;
        let vals = v["value"].as_array().filter(|a| a.len() == addrs.len()).ok_or("getMultipleAccounts: the answer does not match the accounts asked")?;
        let lamports: Option<Vec<u64>> = vals.iter().map(|a| if a.is_null() { Some(0) } else { a["lamports"].as_u64() }).collect();
        Ok((slot, lamports.ok_or("getMultipleAccounts: an account has no lamports")?))
    }

    pub fn rent_exempt_min(&self) -> Result<u64, String> {
        self.call("getMinimumBalanceForRentExemption", json!([0]))?.as_u64().ok_or_else(|| "getMinimumBalanceForRentExemption: no value".to_string())
    }

    /// Send a signed transaction; its signature (Base58) is the transaction's id.
    pub fn send(&self, tx: &[u8]) -> Result<String, String> {
        use base64::Engine;
        let t = base64::engine::general_purpose::STANDARD.encode(tx);
        self.call("sendTransaction", json!([t, { "encoding": "base64", "preflightCommitment": "confirmed" }]))?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "sendTransaction: no signature".to_string())
    }
}

#[cfg(test)]
mod sol_tests {
    use super::*;

    /// The wire layout of one transfer, by hand from Solana's spec: header, three keys, the blockhash, one instruction whose data
    /// is `Transfer` (2) and the lamports; the signed form is one shortvec signature count, 64 bytes of signature, the message;
    /// the signature verifies under the key's public half. A message with another amount does not carry the same bytes.
    /// TWO-PARTY-REVIEWED: Solana's own validators are the other side (the live UI flow sends to a local Solana validator).
    #[test]
    fn a_transfer_is_laid_out_as_solanas_wire_format_and_its_signature_verifies() {
        let seed = [7u8; 32];
        let from = public_key(&seed);
        let to = [9u8; 32];
        let bh = [3u8; 32];
        let m = transfer_message(&from, &to, 1_234_567, &bh);
        assert_eq!(&m[..4], &[1, 0, 1, 3], "header, then three keys");
        assert_eq!(&m[4..36], &from[..]);
        assert_eq!(&m[36..68], &to[..]);
        assert_eq!(&m[68..100], &[0u8; 32][..], "the System Program");
        assert_eq!(&m[100..132], &bh[..]);
        assert_eq!(&m[132..138], &[1, 2, 2, 0, 1, 12], "one instruction, program 2, accounts 0 and 1, 12 data bytes");
        assert_eq!(&m[138..142], &2u32.to_le_bytes(), "Transfer");
        assert_eq!(&m[142..150], &1_234_567u64.to_le_bytes());
        assert_eq!(m.len(), 150);
        let tx = sign_transaction(&seed, &m);
        assert_eq!((tx[0], tx.len()), (1, 1 + 64 + 150));
        let sig = ed25519_dalek::Signature::from_bytes(&tx[1..65].try_into().unwrap()); // CLASSICAL-CRYPTO-EXEMPT: verifying Solana's own signature in a test
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&from).unwrap(); // CLASSICAL-CRYPTO-EXEMPT: Solana's own key in a test
        assert!(vk.verify_strict(&m, &sig).is_ok(), "the signature verifies under the sender's key");
        assert!(vk.verify_strict(&transfer_message(&from, &to, 1_234_568, &bh), &sig).is_err(), "⛔ a signature held for another amount");
        assert_eq!(parse_address(&address(&from)), Some(from), "an address reads back to its key");
    }
}
