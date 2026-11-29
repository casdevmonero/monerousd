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
/// `recent_blockhash`: the accounts are `from`, each distinct recipient in first-seen order (writable), then the System Program
/// (read-only); one `Transfer` instruction per payout, in the order given. What a threshold signature is made over, so every
/// custodian rebuilds the same bytes from the same payouts and blockhash.
#[must_use]
pub fn transfers_message(from: &[u8; 32], payouts: &[([u8; 32], u64)], recent_blockhash: &[u8; 32]) -> Vec<u8> {
    let mut keys: Vec<[u8; 32]> = vec![*from];
    for (to, _) in payouts {
        if !keys.contains(to) {
            keys.push(*to);
        }
    }
    keys.push(SYSTEM_PROGRAM);
    let program = keys.len() - 1;
    let mut m = vec![1u8, 0, 1]; // 1 signer (from), 0 read-only signers, 1 read-only non-signer (the System Program)
    compact_u16(keys.len(), &mut m);
    for k in &keys {
        m.extend_from_slice(k);
    }
    m.extend_from_slice(recent_blockhash);
    compact_u16(payouts.len(), &mut m);
    for (to, lamports) in payouts {
        m.push(program as u8);
        compact_u16(2, &mut m);
        m.push(0);
        m.push(keys.iter().position(|k| k == to).unwrap_or(0) as u8);
        let mut data = Vec::with_capacity(12);
        data.extend_from_slice(&2u32.to_le_bytes()); // SystemInstruction::Transfer
        data.extend_from_slice(&lamports.to_le_bytes());
        compact_u16(data.len(), &mut m);
        m.extend_from_slice(&data);
    }
    m
}

/// The wire transaction of `message` with its one signature (a threshold signature, made elsewhere).
#[must_use]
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
        let url = std::env::var("MONEROUSD_SOL_RPC_URL").ok().filter(|u| !u.trim().is_empty())?;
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

    /// ⭐ F5 for Solana: `Some(true)` when the transaction with signature `sig` (Base58) is FINALIZED with no error, `Some(false)` when
    /// it finalized with an error, `None` while it is not final (or unknown).
    pub fn signature_finalized(&self, sig: &str) -> Result<Option<bool>, String> {
        let v = self.call("getSignatureStatuses", json!([[sig], { "searchTransactionHistory": true }]))?;
        let st = &v["value"][0];
        if st.is_null() || st["confirmationStatus"].as_str() != Some("finalized") {
            return Ok(None);
        }
        Ok(Some(st["err"].is_null()))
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
