//! ⭐ THE PERSON'S OWN MONERO WALLET, IN THE SIMULATOR (lane speed5-tests, 2026-12-09) — a `monero-wallet-rpc` + `monerod` stand-in
//! on a loopback port, over the simulated Monero (`xmr_sim::SimMonero`), for the shipped wallet's Monero HOLDING (`holdings.rs`).
//!
//! WHY: the wallet holds Monero through Monero's own wallet program on this machine (`xmr_wallet`), reached by HTTP. The simulator's
//! nodes and custodians talk to simulated Monero in process, but the shipped wallet runs as its own process (`ui-harness`), so it
//! had no Monero at all: MEASURED ui-live-xmr-exit on 97af9016a, "Swap unavailable: no onion Monero daemon is known for this
//! network" at the step that shows the reserve deposit address (the deposit's way back is a holding subaddress, A-F244). The rig
//! ran a real regtest `monerod` + `monero-wallet-rpc`; this is the simulator's seam for the same two programs, and nothing else.
//! The wallet attaches through its operator settings (`MONEROUSD_XMR_WALLET_RPC_URL`, `MONEROUSD_XMR_DAEMON_URL`, loopback only),
//! exactly as it attaches to an operator's own programs.
//!
//! THE CONTRACT (each method answers the fields `holdings.rs` and `xmr_rpc::WalletRpc` read, in Monero's own shapes): wallet
//! `get_version`, `open_wallet` (error -1 "Failed to open wallet" when this wallet folder has none), `close_wallet`,
//! `generate_from_keys`, `get_height`, `refresh`, `store`, `get_accounts`, `create_account`, `get_address`, `create_address`,
//! `get_balance` (with `per_subaddress` and `multisig_import_needed`), `transfer`, `relay_tx`, `sweep_all`, `estimate_tx_size_and_weight`;
//! daemon `get_fee_estimate` (JSON-RPC), `/get_height`, `/get_info` (`nettype` "fakechain", so the wallet's mainnet floor is 0 as on
//! a regtest daemon). Anything else answers Monero's -32601 "Method not found", so a new call the wallet makes is seen, never
//! silently answered.
//!
//! What is NOT simulated, stated: Monero's keys (an address is what `generate_from_keys` was given; a subaddress is
//! `xmr_sim::holding_subaddress`), rings, key images, the wallet file (a wallet "exists" once made by this server; a restore in
//! another wallet process makes it again from the same address, and its subaddresses are a function of that address).
//! O1-FOOTPRINT-REVIEWED: a test scaffold's table of addresses made per wallet, bounded by the calls one test makes; no node state.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::xmr_sim::{holding_subaddress, SimMonero, SimTx};

/// How many addresses each account of a person's wallet has made, by its primary address — one table for every server in the
/// process, so the same words restored in another wallet process find the accounts the first made.
fn made() -> &'static Mutex<BTreeMap<String, Vec<u32>>> {
    static MADE: std::sync::OnceLock<Mutex<BTreeMap<String, Vec<u32>>>> = std::sync::OnceLock::new();
    MADE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// A transaction id as Monero's wallet names it: 64 lowercase hex digits.
fn tx_hex(txid: &[u8; 32]) -> String {
    txid.iter().map(|b| format!("{b:02x}")).collect()
}

/// The simulator uses an opaque reference to one immutable plan instead of
/// the external wallet's private serialization. An ordinary quote never
/// changes this slot. Replacing a plan makes older references fail.
struct PendingTransfer {
    primary: String,
    from: Vec<String>,
    tx: SimTx,
}

/// One wallet folder's Monero programs: the wallet it holds open (its primary address), once made.
pub struct HoldingRpc {
    chain: Arc<Mutex<SimMonero>>,
    primary: Mutex<Option<String>>,
    pending: Mutex<Option<PendingTransfer>>,
    pub url: String,
}

impl HoldingRpc {
    /// Serve one wallet folder's Monero programs on a free loopback port, over `chain`, for the life of the process.
    pub fn start(chain: Arc<Mutex<SimMonero>>) -> Result<Arc<HoldingRpc>, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("the simulated Monero wallet's port: {e}"))?;
        let port = listener.local_addr().map_err(|e| format!("the simulated Monero wallet's port: {e}"))?.port();
        let me = Arc::new(HoldingRpc { chain, primary: Mutex::new(None), pending: Mutex::new(None), url: format!("http://127.0.0.1:{port}") });
        let server = Arc::clone(&me);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let s = Arc::clone(&server);
                std::thread::spawn(move || s.handle(stream));
            }
        });
        Ok(me)
    }

    fn chain(&self) -> std::sync::MutexGuard<'_, SimMonero> {
        self.chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// One HTTP/1.1 exchange (the wallet's agent sends one request per connection or keeps it; both are served until it closes).
    fn handle(&self, stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(120)));
        let Ok(mut write) = stream.try_clone() else { return };
        let mut read = BufReader::new(stream);
        loop {
            let mut line = String::new();
            if read.read_line(&mut line).ok().filter(|n| *n > 0).is_none() {
                return;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if read.read_line(&mut h).ok().filter(|n| *n > 0).is_none() {
                    return;
                }
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0).min(1 << 20); // a bounded body: 1 MiB
                    }
                }
            }
            let mut body = vec![0u8; len];
            if read.read_exact(&mut body).is_err() {
                return;
            }
            let reply = self.answer(&path, &body).to_string();
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", reply.len());
            if write.write_all(head.as_bytes()).and_then(|()| write.write_all(reply.as_bytes())).is_err() {
                return;
            }
        }
    }

    fn answer(&self, path: &str, body: &[u8]) -> Value {
        let height = self.chain().block_count();
        match path.split('?').next().unwrap_or("") {
            "/get_height" => json!({ "height": height, "status": "OK" }),
            "/get_info" => json!({ "height": height, "nettype": "fakechain", "status": "OK", "synchronized": true }),
            "/json_rpc" => {
                let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let id = req.get("id").cloned().unwrap_or(json!("0"));
                let method = req["method"].as_str().unwrap_or("");
                match self.call(method, &req["params"]) {
                    Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                    Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
                }
            }
            other => json!({ "status": format!("no such endpoint {other}") }),
        }
    }

    /// The addresses of account `account` this wallet has made (index order).
    fn account_addresses(primary: &str, account: u32) -> Vec<String> {
        let n = made().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(primary).and_then(|a| a.get(account as usize).copied()).unwrap_or(0);
        (0..n).map(|i| holding_subaddress(primary, account, i)).collect()
    }

    fn call(&self, method: &str, p: &Value) -> Result<Value, (i64, String)> {
        let open = || self.primary.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone().ok_or((-13, "No wallet file".to_string()));
        let account = p["account_index"].as_u64().unwrap_or(0) as u32;
        match method {
            "get_version" => Ok(json!({ "version": 196_613, "release": true })),
            "get_fee_estimate" => Ok(json!({ "fee": self.chain().fee_per_byte(), "quantization_mask": 1, "status": "OK" })),
            "open_wallet" => open().map(|_| json!({})).map_err(|_| (-1, "Failed to open wallet".to_string())),
            "close_wallet" | "store" => Ok(json!({})),
            "generate_from_keys" => {
                let address = p["address"].as_str().filter(|a| crate::bridge::is_monero_address(a)).ok_or((-1, "Failed to parse public address".to_string()))?;
                made().lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(address.to_string()).or_insert_with(|| vec![1]);
                *self.primary.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(address.to_string());
                *self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                Ok(json!({ "address": address, "info": "Wallet has been generated successfully." }))
            }
            "get_height" => open().map(|_| json!({ "height": self.chain().block_count() })),
            "refresh" => open().map(|_| json!({ "blocks_fetched": 0, "received_money": false })),
            "estimate_tx_size_and_weight" => {
                let fee = self.chain().fee_for(p["n_inputs"].as_u64().unwrap_or(1), p["n_outputs"].as_u64().unwrap_or(2));
                let size = fee / self.chain().fee_per_byte().max(1);
                Ok(json!({ "size": size, "weight": size }))
            }
            "get_accounts" => {
                let primary = open()?;
                let n = made().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&primary).map_or(1, Vec::len) as u32;
                let chain = self.chain();
                let accounts: Vec<Value> = (0..n)
                    .map(|a| {
                        let (b, u) = chain.holding_balance(&Self::account_addresses(&primary, a));
                        json!({ "account_index": a, "base_address": holding_subaddress(&primary, a, 0), "balance": b, "unlocked_balance": u, "label": "", "tag": "" })
                    })
                    .collect();
                let (tb, tu) = accounts.iter().fold((0u64, 0u64), |(b, u), a| (b + a["balance"].as_u64().unwrap_or(0), u + a["unlocked_balance"].as_u64().unwrap_or(0)));
                Ok(json!({ "subaddress_accounts": accounts, "total_balance": tb, "total_unlocked_balance": tu }))
            }
            "create_account" => {
                let primary = open()?;
                let mut m = made().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let accts = m.entry(primary.clone()).or_insert_with(|| vec![1]);
                accts.push(1);
                let index = accts.len() as u32 - 1;
                Ok(json!({ "account_index": index, "address": holding_subaddress(&primary, index, 0) }))
            }
            "create_address" => {
                let primary = open()?;
                let mut m = made().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let accts = m.entry(primary.clone()).or_insert_with(|| vec![1]);
                let slot = accts.get_mut(account as usize).ok_or((-17, "account index is out of bound".to_string()))?;
                let index = *slot;
                *slot += 1;
                let address = holding_subaddress(&primary, account, index);
                Ok(json!({ "address": address, "address_index": index, "address_indices": [index], "addresses": [address] }))
            }
            "get_address" => {
                let primary = open()?;
                let all = Self::account_addresses(&primary, account);
                if all.is_empty() {
                    return Err((-17, "account index is out of bound".to_string()));
                }
                let want: Option<Vec<u64>> = p["address_index"].as_array().map(|a| a.iter().filter_map(Value::as_u64).collect());
                let addresses: Vec<Value> = all
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| want.as_ref().is_none_or(|w| w.contains(&(*i as u64))))
                    .map(|(i, a)| json!({ "address": a, "address_index": i, "label": "", "used": false }))
                    .collect();
                Ok(json!({ "address": all[0], "addresses": addresses }))
            }
            "get_balance" => {
                let primary = open()?;
                let all = Self::account_addresses(&primary, account);
                let want: Option<Vec<u64>> = p["address_indices"].as_array().map(|a| a.iter().filter_map(Value::as_u64).collect());
                let chain = self.chain();
                let per: Vec<Value> = all
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| want.as_ref().is_none_or(|w| w.contains(&(*i as u64))))
                    .map(|(i, a)| {
                        let (b, u) = chain.holding_balance(std::slice::from_ref(a));
                        json!({ "account_index": account, "address_index": i, "address": a, "balance": b, "unlocked_balance": u, "num_unspent_outputs": u64::from(b > 0) })
                    })
                    .collect();
                let (b, u) = per.iter().fold((0u64, 0u64), |(b, u), s| (b + s["balance"].as_u64().unwrap_or(0), u + s["unlocked_balance"].as_u64().unwrap_or(0)));
                Ok(json!({ "balance": b, "unlocked_balance": u, "multisig_import_needed": false, "per_subaddress": per, "blocks_to_unlock": 0 }))
            }
            "relay_tx" => {
                let current = self.primary.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut slot = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let plan = slot.as_ref().ok_or((-4, "No prepared transfer".into()))?;
                let id = tx_hex(&plan.tx.txid);
                if current.as_ref() != Some(&plan.primary) || p["hex"].as_str() != Some(id.as_str()) {
                    return Err((-4, "Transfer does not match the prepared wallet transaction".into()));
                }
                self.chain().relay_holding(&plan.from, &plan.tx).map_err(|e| (-4, e))?;
                *slot = None;
                Ok(json!({"tx_hash": id}))
            }
            "transfer" | "sweep_all" => {
                let primary = open()?;
                let all = Self::account_addresses(&primary, account);
                let want: Option<Vec<u64>> = p["subaddr_indices"].as_array().map(|a| a.iter().filter_map(Value::as_u64).collect());
                let from: Vec<String> = all.iter().enumerate().filter(|(i, _)| want.as_ref().is_none_or(|w| w.contains(&(*i as u64)))).map(|(_, a)| a.clone()).collect();
                let relay = match p.get("do_not_relay") {
                    None => true,
                    Some(v) => !v.as_bool().ok_or((-2, "Invalid relay option".to_string()))?,
                };
                if method == "sweep_all" {
                    let to = p["address"].as_str().ok_or((-2, "No destination".to_string()))?;
                    let (txid, fee, amount) = self.chain().holding_send(&from, None, to, relay).map_err(|e| (-4, e))?;
                    return Ok(json!({ "tx_hash_list": [tx_hex(&txid)], "amount_list": [amount], "fee_list": [fee] }));
                }
                let dests: Vec<(String, u64)> = p["destinations"]
                    .as_array()
                    .and_then(|d| d.iter().map(|x| Some((x["address"].as_str()?.to_string(), x["amount"].as_u64()?))).collect::<Option<Vec<_>>>())
                    .unwrap_or_default();
                if dests.is_empty() {
                    return Err((-2, "No destinations for this transfer".to_string()));
                }
                let change = all.first().ok_or((-17, "account index is out of bound".to_string()))?;
                if !relay && p["get_tx_metadata"] == true {
                    let (tx, amount) = self.chain().holding_plan(&from, Some(&dests), change).map_err(|e| (-4, e))?;
                    let id = tx_hex(&tx.txid);
                    let fee = tx.fee;
                    *self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(PendingTransfer { primary, from, tx });
                    return Ok(json!({"tx_hash": id, "fee": fee, "amount": amount, "tx_key": "", "tx_metadata": id}));
                }
                let (txid, fee, amount) = self.chain().holding_send(&from, Some(&dests), change, relay).map_err(|e| (-4, e))?;
                Ok(json!({ "tx_hash": tx_hex(&txid), "fee": fee, "amount": amount, "tx_key": "" }))
            }
            other => Err((-32601, format!("Method not found: {other}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewed_monero_payment_relays_only_the_exact_plan_once() {
        let mut local = SimMonero::new(7007);
        let mut peer = SimMonero::new(7007);
        let payer = local.open_wallet();
        let recipient = local.open_wallet();
        let from = local.w_address(payer).expect("payer");
        let to = local.w_address(recipient).expect("recipient");
        let value = 300_000_000_000u64;
        let start = 1_000_000_000_000u64;
        let fee = local.fee_for(1, 2);
        for chain in [&mut local, &mut peer] {
            chain.fund(&from, start).expect("fund");
            chain.mine(crate::xmr_sim::SPEND_LOCK_BLOCKS);
        }
        let rpc = HoldingRpc {
            chain: Arc::new(Mutex::new(local)), primary: Mutex::new(None), pending: Mutex::new(None), url: String::new(),
        };
        rpc.call("generate_from_keys", &json!({"address":from})).expect("open");
        let prepare = |dest: &str, amount| rpc.call("transfer", &json!({
            "destinations":[{"address":dest,"amount":amount}], "do_not_relay":true, "get_tx_metadata":true
        })).expect("prepared");
        let other = prepare(&from, value);
        let less = prepare(&to, value - 1);
        let plan = prepare(&to, value);
        assert_eq!(plan["amount"], value);
        assert_eq!(plan["fee"], fee);
        let submit = |p: &Value| rpc.call("relay_tx", &json!({"hex":p["tx_metadata"]}));
        assert!(submit(&other).is_err() && submit(&less).is_err());
        assert_eq!(rpc.chain().mempool_len(), 0);
        let tx = rpc.pending.lock().expect("slot").as_ref().expect("plan").tx.clone();
        assert_eq!(submit(&plan).expect("relay")["tx_hash"], plan["tx_hash"]);
        assert!(submit(&plan).is_err());
        assert_eq!(rpc.chain().mempool_len(), 1);
        assert_eq!(peer.mempool_len(), 0);
        let mut changed = tx.clone();
        changed.outputs[0].amount += 1;
        assert!(peer.relay_holding(std::slice::from_ref(&from), &changed).is_err());
        assert!(peer.relay_holding(std::slice::from_ref(&to), &tx).is_err());
        peer.relay_holding(std::slice::from_ref(&from), &tx).expect("independent inputs");
        assert!(peer.relay_holding(std::slice::from_ref(&from), &tx).is_err());
        let mut sender = rpc.chain();
        for chain in [&mut *sender, &mut peer] {
            chain.mine(1);
            assert_eq!(chain.holding_balance(std::slice::from_ref(&to)), (value, 0));
            chain.mine(crate::xmr_sim::SPEND_LOCK_BLOCKS - 1);
            assert_eq!(chain.holding_balance(std::slice::from_ref(&to)), (value, value));
            let change = start - value - fee;
            assert_eq!(chain.holding_balance(std::slice::from_ref(&from)), (change, change));
        }
    }

    /// Speak to the stand-in as `holdings.rs` does: over HTTP through `xmr_rpc::WalletRpc` (the production client) and the daemon's
    /// plain endpoints. Made from keys, a holding names its subaddresses, receives at one, waits Monero's lock, sends with its
    /// change and fee, and a second wallet process restored from the same address finds the same accounts; a method the
    /// wallet has never called is refused by name.
    #[test]
    fn the_holding_stand_in_answers_the_wallets_calls_over_http() {
        let _serial = crate::xmr_sim::serial().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let xmr = crate::xmr_sim::install(SimMonero::new(77));
        let id = xmr.chain().open_wallet();
        let primary = xmr.chain().w_address(id).expect("an address");
        let rpc = HoldingRpc::start(xmr.arc()).expect("the stand-in serves");
        let w = crate::xmr_rpc::WalletRpc::at(&rpc.url).expect("a loopback wallet address");
        assert!(w.get_version().is_ok());
        assert!(w.call("open_wallet", json!({ "filename": "holding" })).unwrap_err().contains("Failed to open wallet"), "no wallet yet");
        w.call("generate_from_keys", json!({ "filename": "holding", "address": primary })).expect("made");
        assert!(w.call("open_wallet", json!({ "filename": "holding" })).is_ok());
        w.call("create_account", json!({ "label": "deposit way backs" })).expect("account 1");
        let made = w.call("create_address", json!({ "account_index": 1 })).expect("a subaddress");
        let sub = made["address"].as_str().expect("its address").to_string();
        assert_eq!(made["address_index"], json!(1));
        let got = w.call("get_address", json!({ "account_index": 1, "address_index": [1] })).expect("read back");
        assert_eq!(got["addresses"][0]["address"], json!(sub));
        let to_me = w.call("create_address", json!({ "account_index": 0 })).expect("a receive address")["address"].as_str().expect("addr").to_string();
        xmr.chain().fund(&to_me, 3_000_000_000_000).expect("paid");
        xmr.chain().mine(crate::xmr_sim::SPEND_LOCK_BLOCKS + 1);
        assert_eq!(w.balance().expect("get_balance"), (3_000_000_000_000, 3_000_000_000_000, false));
        let dest = { let o = xmr.chain().open_wallet(); xmr.chain().w_address(o).expect("dest") };
        let sent = w.call("transfer", json!({ "destinations": [{ "address": dest, "amount": 1_000_000_000_000u64 }], "account_index": 0 })).expect("sent");
        assert!(sent["fee"].as_u64().is_some_and(|f| f > 0) && sent["tx_hash"].as_str().is_some_and(|h| h.len() == 64));
        xmr.chain().mine(1);
        assert_eq!(xmr.chain().received_atomic(&dest), Some(1_000_000_000_000), "the destination holds it on simulated Monero");
        let daemon: Value = ureq::get(&format!("{}/get_info", rpc.url)).call().expect("daemon").into_json().expect("json");
        assert_eq!(daemon["nettype"], json!("fakechain"));
        let again = HoldingRpc::start(xmr.arc()).expect("a second wallet process");
        let w2 = crate::xmr_rpc::WalletRpc::at(&again.url).expect("its address");
        w2.call("generate_from_keys", json!({ "filename": "holding", "address": primary })).expect("restored");
        let back = w2.call("get_address", json!({ "account_index": 1, "address_index": [1] })).expect("the restored wallet's account 1");
        assert_eq!(back["addresses"][0]["address"], json!(sub), "the same words find the same way-back address");
        assert!(w.call("incoming_transfers", json!({})).unwrap_err().contains("Method not found"), "an unserved method is named");
    }
}
