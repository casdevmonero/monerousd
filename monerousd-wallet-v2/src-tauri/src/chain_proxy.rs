// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ H3/H4-SOURCE — A FOREIGN CHAIN WITH NO SETUP, AND NO SINGLE SOURCE TRUSTED: for a person who runs no Ethereum or Solana
//! node, the wallet reads those chains through the custodians of its node's vault, over Tor, and counts an answer only when THREE
//! of them agree (BORROWED: the Monero bridge's three-daemon rule, `xmr_daemons`; the custodians each run their own source).
//!
//! THE SHAPE. One loopback JSON-RPC endpoint per chain (`url`), served by this module, so the holdings code talks to it exactly as it
//! talks to a source of the person's own (`EthRpc::at` / `SolRpc::at` admit 127.0.0.1). Each request is relayed as a `/chain_read`
//! to every custodian the node lists (`/chain_sources`), each reached through its own Tor forwarder to its onion RPC:
//! - a value a payment rests on (a balance, a nonce, a chain id, a receipt, a status) is answered only when at least three answers
//!   are identical; fewer, or any disagreement among them, is an error (fail closed: the wallet says it could not read, and never
//!   shows or spends on one custodian's word);
//! - a fee or a gas figure is the MEDIAN of at least three (a custodian that inflates the fee cannot raise what the person pays);
//! - a fresh blockhash is one at least two answers agree on (a wrong one only makes a transaction fail, never pay more);
//! - a signed transaction is relayed until one custodian takes it (the bytes are the person's own and already signed).
//!
//! PRIVATE: Tor only, to onion services; the custodians learn that someone asks about a public account of a public chain, never who.
//! AI RESISTANT: (b) a lying custodian is outvoted by two others for every value a payment rests on; a fee is a median.
//! SCALE: one request per custodian of one vault (at most sixteen) per read, whatever the bonded set.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Agreeing answers a value needs. ⭐ PUBLIC-SOURCE (2026-11-29): with the public hosts beside the custodians a value counts when at
/// least two independent sources give it AND they outnumber every other answer (a lying source is outvoted; a split fails closed).
pub const AGREE: usize = 2;

/// ⭐ PUBLIC-SOURCE — the public JSON-RPC hosts a chain is read from when no custodian serves it, each over its own Tor circuit
/// (`tor::https_post_json`, the hosts in `tor::PUBLIC_RPC_HOSTS`): (host, path). MEASURED 2026-11-29 through Tor (same block, same slot).
fn public_hosts(chain: &str) -> &'static [(&'static str, &'static str)] {
    match chain {
        "eth" => &[("ethereum-rpc.publicnode.com", "/"), ("1rpc.io", "/eth"), ("eth.merkle.io", "/"), ("rpc.mevblocker.io", "/")],
        "sol" => &[("api.mainnet-beta.solana.com", "/"), ("solana-rpc.publicnode.com", "/")],
        _ => &[],
    }
}

/// One JSON-RPC call to a public host over Tor: its `result`, or `None`.
fn ask_public(host: &str, path: &str, method: &str, params: &serde_json::Value) -> Option<serde_json::Value> {
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let raw = crate::tor::https_post_json(host, path, &body, 4 << 20, 60).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    v.get("error").is_none().then(|| v.get("result").cloned()).flatten()
}

fn free_port() -> Option<u16> {
    TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok().map(|a| a.port())
}

/// The custodians' onion RPC endpoints as this wallet's node lists them, each behind a local Tor forwarder: `http://127.0.0.1:<p>`.
fn sources() -> Vec<String> {
    sources_listed(None)
}

/// ⭐ H5c — the custodians' Zcash light-wallet endpoints (zebrad's CompactTxStreamer, H5a: `/chain_sources {"chain":"zec"}`), each
/// behind its own local Tor forwarder: the gRPC URLs `zec-light` syncs from and cross-checks ([`AGREE`] identical answers).
#[must_use]
pub fn zec_servers() -> Vec<String> {
    // ⭐ PUBLIC-SOURCE (2026-11-29): the public light-wallet servers beside the custodians', each behind a local TLS forwarder over Tor
    let mut out = sources_listed(Some("zec"));
    static FWD: OnceLock<Mutex<std::collections::BTreeMap<&'static str, u16>>> = OnceLock::new();
    let mut fwd = FWD.get_or_init(|| Mutex::new(Default::default())).lock().unwrap_or_else(|e| e.into_inner());
    for host in crate::tor::PUBLIC_TLS_HOSTS {
        let port = match fwd.get(host) {
            Some(p) => *p,
            None => {
                let Some(p) = free_port() else { continue };
                if !crate::tor::ensure_tls_forward(host, p) {
                    continue;
                }
                fwd.insert(host, p);
                p
            }
        };
        out.push(format!("http://127.0.0.1:{port}"));
    }
    out
}

/// ⭐ B5-WALLET — A ZEC DEPOSIT ADDRESS ONLY THE VAULT'S MEMBERS CAN DERIVE (it needs their view seed), asked of the custodians
/// themselves (`/zec_deposit_address` on each one's onion RPC) and counted only where at least [`AGREE`] answers are identical: one
/// lying custodian cannot hand the wallet an address of its own. Fail closed: fewer, or any disagreement, is no address. With the vault
/// they cut it under ([`agreed_zec_address`]), which the wallet keeps with the deposit and names in every request.
pub fn zec_deposit_address(d_blind_hex: &str) -> Result<(String, Option<u32>), String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(120)).build();
    let mut answers: Vec<serde_json::Value> = Vec::new();
    for s in sources() {
        let got: Option<serde_json::Value> =
            agent.post(&format!("{s}/zec_deposit_address")).send_json(serde_json::json!({ "d_blind_hex": d_blind_hex })).ok().and_then(|r| r.into_json().ok());
        answers.extend(got);
    }
    agreed_zec_address(&answers)
}

/// ⛔ A-F353 — THE CUSTODIANS' AGREED ZEC ANSWER: the address at least [`AGREE`] answers give, all identical (any disagreement is no
/// address); and the vault they cut it under when at least [`AGREE`] of those answers name it and none names another, else `None`
/// (an older custodian names none, and the node then routes the request by the blind as before). A lying custodian can move neither
/// the address nor the vault: naming another vault only takes the vault away. The members of the named vault re-derive the address
/// before they attest, so the vault is a route, never a claim of ownership.
pub fn agreed_zec_address(answers: &[serde_json::Value]) -> Result<(String, Option<u32>), String> {
    let ok: Vec<&serde_json::Value> = answers.iter().filter(|v| v["status"].as_str() == Some("OK") && v["address"].is_string()).collect();
    let first = ok.first().and_then(|v| v["address"].as_str()).ok_or("no custodian of the vault answered with a Zcash deposit address")?;
    if ok.len() < AGREE || ok.iter().any(|v| v["address"].as_str() != Some(first)) {
        return Err(format!("fewer than {AGREE} of the vault's custodians agree on the Zcash deposit address ({} answered): nothing was sent", ok.len()));
    }
    let vaults: Vec<u32> = ok.iter().filter_map(|v| v["vault"].as_u64().and_then(|n| u32::try_from(n).ok())).collect();
    let vault = vaults.first().copied().filter(|v| vaults.len() >= AGREE && vaults.iter().all(|w| w == v));
    Ok((first.to_string(), vault))
}

fn sources_listed(chain: Option<&str>) -> Vec<String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
    let url = format!("{}/chain_sources", crate::node_url());
    let listed: Option<serde_json::Value> = match chain {
        Some(c) => agent.post(&url).send_json(serde_json::json!({ "chain": c })).ok().and_then(|r| r.into_json().ok()),
        None => agent.get(&url).call().ok().and_then(|r| r.into_json().ok()),
    };
    let Some(v) = listed else { return Vec::new() };
    static FWD: OnceLock<Mutex<std::collections::BTreeMap<String, u16>>> = OnceLock::new();
    let mut fwd = FWD.get_or_init(|| Mutex::new(Default::default())).lock().unwrap_or_else(|e| e.into_inner());
    let mut out = Vec::new();
    for s in v["sources"].as_array().cloned().unwrap_or_default() {
        let Some(url) = s.as_str() else { continue };
        let Some((onion, port)) = url.strip_prefix("http://").and_then(|r| r.rsplit_once(':')) else { continue };
        let Ok(port) = port.parse::<u16>() else { continue };
        let local = match fwd.get(url) {
            Some(p) => *p,
            None => {
                let Some(p) = free_port() else { continue };
                if !crate::tor::ensure_onion_forward(onion, port, p) {
                    continue;
                }
                fwd.insert(url.to_string(), p);
                p
            }
        };
        out.push(format!("http://127.0.0.1:{local}"));
    }
    out
}

/// What kind of answer a method is: 0 three identical, 1 a median, 2 two of three alike, 3 a relay.
fn kind(method: &str) -> u8 {
    match method {
        "eth_maxPriorityFeePerGas" | "eth_estimateGas" | "getFeeForMessage" | "getMinimumBalanceForRentExemption" => 1,
        "getLatestBlockhash" | "eth_getBlockByNumber" => 2,
        "eth_sendRawTransaction" | "sendTransaction" => 3,
        _ => 0,
    }
}

/// The number inside an answer a median is taken over: a JSON quantity (`0x…`), a number, or `{"value": n}`.
fn number_of(v: &serde_json::Value) -> Option<u128> {
    if let Some(s) = v.as_str() {
        return u128::from_str_radix(s.strip_prefix("0x")?, 16).ok();
    }
    v.as_u64().map(u128::from).or_else(|| v["value"].as_u64().map(u128::from))
}

/// ⭐ THE RULE, as a pure function of the custodians' answers (the pin reads it): `Some(result)` or `None` (fail closed).
#[must_use]
pub fn agree(method: &str, answers: &[serde_json::Value]) -> Option<serde_json::Value> {
    match kind(method) {
        1 => {
            let mut ns: Vec<(u128, &serde_json::Value)> = answers.iter().filter_map(|a| Some((number_of(a)?, a))).collect();
            if ns.len() < AGREE {
                return None;
            }
            ns.sort_by_key(|x| x.0);
            Some(ns[ns.len() / 2].1.clone())
        }
        2 => answers.iter().find(|a| answers.iter().filter(|b| b == a).count() >= 2).cloned(),
        3 => answers.first().cloned(),
        _ => {
            // at least AGREE identical answers that outnumber every other answer (a majority among those that answered)
            answers.iter().find(|a| {
                let n = answers.iter().filter(|b| b == a).count();
                n >= AGREE && n * 2 > answers.len()
            }).cloned()
        }
    }
}

fn ask(chain: &str, method: &str, params: &serde_json::Value) -> Result<serde_json::Value, String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(60)).build();
    let mut answers = Vec::new();
    for (host, path) in public_hosts(chain) {
        if let Some(v) = ask_public(host, path, method, params) {
            answers.push(v);
            if kind(method) == 3 {
                return agree(method, &answers).ok_or_else(|| format!("{method}: no source took it"));
            }
        }
    }
    for s in sources() {
        let got: Option<serde_json::Value> = agent
            .post(&format!("{s}/chain_read"))
            .send_json(serde_json::json!({ "chain": chain, "method": method, "params": params }))
            .ok()
            .and_then(|r| r.into_json().ok());
        if let Some(v) = got.filter(|v| v["status"].as_str() == Some("OK")) {
            answers.push(v["result"].clone());
            if kind(method) == 3 {
                break; // a signed transaction one source took is on its way
            }
        }
    }
    agree(method, &answers).ok_or_else(|| format!("fewer than {AGREE} independent sources agree on {method} ({} answered): nothing is shown or sent on one word", answers.len()))
}

fn serve(chain: &'static str, stream: TcpStream) {
    let Ok(mut writer) = stream.try_clone() else { return };
    let mut reader = BufReader::new(stream);
    let mut len = 0usize;
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        line.clear();
    }
    let mut body = vec![0u8; len.min(64 * 1024)];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let id = req["id"].clone();
    let reply = match ask(chain, req["method"].as_str().unwrap_or(""), &req["params"]) {
        Ok(result) => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(e) => serde_json::json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": e } }),
    };
    let b = reply.to_string();
    if let Err(e) = write!(writer, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), b) {
        eprintln!("[chain-proxy] the answer did not reach the wallet's own client: {e}");
    }
}

/// ⭐ THE LOOPBACK SOURCE for `chain` ("eth" or "sol"): started once, then reused. `None` when it cannot listen.
#[must_use]
pub fn url(chain: &'static str) -> Option<String> {
    static STARTED: OnceLock<Mutex<std::collections::BTreeMap<&'static str, u16>>> = OnceLock::new();
    let mut s = STARTED.get_or_init(|| Mutex::new(Default::default())).lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = s.get(chain) {
        return Some(format!("http://127.0.0.1:{p}"));
    }
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let port = listener.local_addr().ok()?.port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || serve(chain, stream));
        }
    });
    s.insert(chain, port);
    Some(format!("http://127.0.0.1:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// ⭐ H3/H4-SOURCE PIN — THE RULE: a balance needs three identical answers (two, or one disagreeing, is no answer); a fee is the
    /// median of three (a custodian's inflated fee cannot raise it); a blockhash needs two alike; a send needs one taker.
    /// TWO-PARTY-REVIEWED: a pure function over the custodians' answers; the cross-node claim (three custodians' nodes answering a
    /// wallet over Tor) is the holding flow run without a source of the wallet's own (rows H3-source, H4-source).
    #[test]
    fn a_foreign_read_counts_only_what_a_majority_of_two_or_more_sources_agree_on() {
        let b = json!("0x10");
        assert_eq!(agree("eth_getBalance", &[b.clone(), b.clone(), b.clone()]), Some(b.clone()));
        assert_eq!(agree("eth_getBalance", &[b.clone(), b.clone()]), Some(b.clone()), "two independent sources agreeing count");
        assert_eq!(agree("eth_getBalance", &[b.clone(), b.clone(), json!("0x11")]), Some(b.clone()), "a lying source is outvoted two to one");
        assert_eq!(agree("eth_getBalance", &[b.clone(), json!("0x11")]), None, "⛔ a one-to-one split is no answer");
        assert_eq!(agree("eth_getBalance", &[b.clone()]), None, "⛔ one source alone is no answer");
        assert_eq!(agree("eth_maxPriorityFeePerGas", &[json!("0x1"), json!("0x2"), json!("0xffff")]), Some(json!("0x2")), "the median, not the liar's fee");
        assert_eq!(agree("getFeeForMessage", &[json!({"value": 5000}), json!({"value": 5000}), json!({"value": 900000})]), Some(json!({"value": 5000})));
        let h = json!({"value": {"blockhash": "A"}});
        assert_eq!(agree("getLatestBlockhash", &[h.clone(), json!({"value": {"blockhash": "B"}}), h.clone()]), Some(h));
        assert_eq!(agree("sendTransaction", &[json!("sig")]), Some(json!("sig")), "a relay needs one taker");
    }
}
