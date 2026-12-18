// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! DB-121x — THE CUSTODIAN'S OWN MONERO WALLET, over its JSON-RPC (EXTERNAL-CHAIN code, the Monero twin of the
//! Bitcoin Core source in `btc_watch`).
//!
//! Monero admits exactly one k-of-n custody primitive: its own multisig, implemented in `monero-wallet-rpc`. A
//! custodian node therefore runs ITS OWN wallet-rpc (this machine, or a .onion it operates) and drives it here: the
//! key-exchange rounds that form the k-of-n wallet, the deposit reads, the export/import of multisig state, the
//! sequential `sign_multisig` round and `submit_multisig`. No Monero cryptography is re-derived in this tree — the
//! wallet does it; this module only speaks its RPC. Every call is fail-closed: an unanswered or refused call, or an
//! answer missing the field a decision rests on, is `Err` — never a default that reads as a figure.
//!
//! A user is never asked to run any of this: a node WITHOUT a wallet-rpc still serves Monero deposit addresses
//! (from the custody set's signed announcements, `xmr_custody`) and still requests mints and redeems; only the
//! bonded custodians confirm deposits and sign payouts, from their own wallets.
//!
//! MEASURED 2026-09-21 against Monero v0.18.4.6 (`xmr_multisig_probe.sh`): a 2-of-3 set formed by
//! `prepare_multisig` → `make_multisig` → two `exchange_multisig_keys` rounds (message passing only), received a
//! deposit at an integrated address (payment id read back with its confirmations), and paid out with
//! `transfer(do_not_relay)` → `sign_multisig` → `submit_multisig`; the redeemer's wallet saw the exact amount
//! confirmed. Two facts of this build the code below carries: multisig SPENDING is off until the wallet CLI writes
//! `set enable-multisig-experimental 1` into the wallet's keys file (there is no RPC for it), and a wallet talking
//! to a regtest daemon needs `--allow-mismatched-daemon-version` (an operator flag, not ours).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

/// One Monero = 1e12 atomic units (piconero) — Monero's own unit.
pub const XMR_ATOMIC_PER_XMR: u64 = 1_000_000_000_000;

/// The Monero wallet-rpc this custodian owns.
pub struct WalletRpc {
    kind: WalletKind,
}

/// Where a wallet-rpc answers from: the custodian's own `monero-wallet-rpc` over JSON-RPC, or — in a pin or a netsim
/// journey only, never in a release daemon — the simulator's in-process Monero (`xmr_sim`, one wallet per
/// `from_env`), so every caller drives the same surface unchanged.
enum WalletKind {
    Http { url: String, agent: ureq::Agent },
    #[cfg(any(test, feature = "bridge-test-oracle"))]
    Sim(crate::xmr_sim::SimWallet),
}

/// One incoming transfer as the wallet reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    pub txid: String,
    pub amount: u64,
    pub payment_id: String,
    pub confirmations: u64,
}

/// One recipient of a multisig transaction set, as the wallet describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub address: String,
    pub amount: u64,
}

/// ⭐ XMR-DEPOSIT-BOOK — one output of the custody wallet's account 0 as `incoming_transfers` reads it, spent or not:
/// the transaction it arrived in, its amount, whether this wallet saw it spent, its spend tag (`None` while the multisig
/// wallet has not imported the members' state), and whether THIS wallet holds it frozen. A frozen output is never chosen
/// by this wallet's own builds and never signed for by it (MEASURED 2026-12-08, v0.18.4.6: `sign_multisig` answers -35
/// "Will not sign multisig tx containing frozen outputs", docs/XMR-DEPOSIT-BOOK-DEEP-AUDIT-20261208.md §4.1 M5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldOutput {
    pub tx_hash: String,
    pub amount: u64,
    pub spent: bool,
    pub out_id: Option<String>,
    pub frozen: bool,
    /// past Monero's spend lock (10 blocks), so a build may spend it. ⛔ A-F366: a cash-out round pins its inputs among these
    pub unlocked: bool,
}

fn held_outputs_from(outputs: &Value) -> Result<Vec<HeldOutput>, String> {
    let mut out = Vec::new();
    for o in outputs["transfers"].as_array().into_iter().flatten() {
        out.push(HeldOutput {
            tx_hash: field_str(o, "tx_hash", "incoming_transfers")?,
            amount: field_u64(o, "amount", "incoming_transfers")?,
            spent: o["spent"].as_bool().ok_or("incoming_transfers: the answer carries no `spent`")?,
            out_id: o["key_image"].as_str().filter(|k| !k.is_empty()).map(str::to_string), // CLASSICAL-CRYPTO-EXEMPT: Monero wallet RPC's own field name for an output's spend tag (foreign chain)
            frozen: o["frozen"].as_bool().unwrap_or(false),
            // SAFE-FALLBACK: an answer without the flag reads locked, so a round never pins an output whose maturity this wallet did
            // not confirm (Codex review of A-F366: read spendable, a still-locked larger output was chosen over a ready one, every
            // build failed until it matured); Monero's documented answer carries `unlocked` for every output
            unlocked: o["unlocked"].as_bool().unwrap_or(false),
        });
    }
    Ok(out)
}

/// Where a URL may point: this machine, or a Tor hidden service this node reaches through its own SOCKS route.
/// A clearnet host is refused — a custodian's wallet-rpc is never reached over the open internet.
/// ONE rule for every foreign-chain source a custodian runs (the Ethereum source reads it too, `eth_rpc`).
pub fn private_url_ok(url: &str) -> bool {
    let rest = match url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")) {
        Some(r) => r,
        None => return false,
    };
    let host = match rest.split('/').next() {
        Some(h) => h,
        None => return false,
    };
    let host = match host.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host,
    };
    host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1" || host.ends_with(".onion")
}

pub fn agent_for(url: &str) -> Option<ureq::Agent> {
    let mut b = ureq::AgentBuilder::new().timeout(Duration::from_secs(120));
    if url.contains(".onion") {
        let socks = match crate::penv::var("MONEROUSD_TOR_SOCKS") {
            Ok(s) if !s.is_empty() => s,
            _ => {
                eprintln!("[custody-rpc] ⛔ a custodian's foreign-chain RPC URL is a .onion but MONEROUSD_TOR_SOCKS is unset — no private route, so that chain's leg stays off");
                return None;
            }
        };
        // `socks5` in ureq resolves the host through the proxy, which is what a hidden service needs.
        let proxy = ureq::Proxy::new(format!("socks5://{socks}")).ok()?;
        b = b.proxy(proxy);
    }
    Some(b.build())
}

/// Each incoming transfer of a wallet's answers: its txid, payment id and confirmations from the transfer record
/// (`get_transfers`), and its AMOUNT from the wallet's own outputs in that transaction (`incoming_transfers`, every one,
/// spent or not) — the outputs the balance counts.
/// ⛔ A multisig wallet that has not imported every member's latest state records an incoming transfer's amount as 0
/// (`get_transfers` and `get_payments` alike) while its outputs and its balance hold the coin.
/// ROOT-LAYER: this is the one read every Monero deposit check takes its amount from (`xmr_watch::sweep_once`); the
/// record's 0 is produced by the wallet's multisig sync state, the outputs' amount by the coin itself.
/// MEASURED: before (2026-11-09, real nodes, launch_trade.py round 14) custodian 0's wallet, multisig_import_needed, read
/// the 1 XMR deposit as 0 for 35+ min at 133 confirmations while its outputs and balance held 1 XMR, so its node never
/// confirmed the deposit and the mint never had its second custodian -> after: the next real-node run of the check.
/// MUST-STAY-GREEN: the payment id and confirmations still come from the record (the watcher's matching and maturity are
/// unchanged); a transaction with no output in the list counts 0, so the deposit stays unconfirmed (fail-closed).
fn incoming_from(transfers: &Value, outputs: &Value) -> Result<Vec<Incoming>, String> {
    incoming_by(transfers, outputs, |_| true)
}

/// ⭐ XMR-DEPOSIT-BOOK (docs/XMR-DEPOSIT-BOOK-DEEP-AUDIT-20261208.md §3 shape 4) — each incoming transfer's amount counted
/// over the outputs this wallet STILL HOLDS: unspent, with its spend tag known. What a deposit check reads, so a deposit
/// swept into the reserve after its mint reads 0 and can never mint again, while every unminted deposit's outputs stay
/// frozen in every custodian's wallet and are never spent (`xmr_payout::hold_unminted`).
/// ⛔ An output whose spend tag the multisig wallet does not know yet (before the members' state is imported) counts 0:
/// its spend could not be seen, so it is never read as held (fail-closed: the deposit matures one import later).
fn held_incoming_from(transfers: &Value, outputs: &Value) -> Result<Vec<Incoming>, String> {
    incoming_by(transfers, outputs, |o| o["spent"].as_bool() == Some(false) && o["key_image"].as_str().is_some_and(|k| !k.is_empty())) // CLASSICAL-CRYPTO-EXEMPT: Monero wallet RPC's own field name for an output's spend tag (foreign chain)
}

/// ONE reader of an incoming transfer's amount: the record's txid, payment id and confirmations (`get_transfers`), the
/// amount summed over the wallet's outputs in that transaction that `count` admits (`incoming_transfers`).
fn incoming_by(transfers: &Value, outputs: &Value, count: impl Fn(&Value) -> bool) -> Result<Vec<Incoming>, String> {
    let mut held: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    // A wallet with no outputs answers with no `transfers` list at all.
    for o in outputs["transfers"].as_array().into_iter().flatten() {
        if !count(o) {
            continue;
        }
        let tx = field_str(o, "tx_hash", "incoming_transfers")?;
        let a = field_u64(o, "amount", "incoming_transfers")?;
        let slot = held.entry(tx).or_insert(0);
        *slot = slot.saturating_add(a);
    }
    let mut out = Vec::new();
    // A wallet with no incoming transfers answers with no `in` list at all.
    for t in transfers["in"].as_array().into_iter().flatten() {
        let txid = field_str(t, "txid", "get_transfers")?;
        out.push(Incoming {
            amount: held.get(&txid).copied().unwrap_or(0),
            payment_id: field_str(t, "payment_id", "get_transfers")?,
            confirmations: field_u64(t, "confirmations", "get_transfers")?,
            txid,
        });
    }
    Ok(out)
}

fn field_u64(v: &Value, key: &str, method: &str) -> Result<u64, String> {
    v[key].as_u64().ok_or_else(|| format!("{method}: the answer carries no `{key}`"))
}

fn field_str(v: &Value, key: &str, method: &str) -> Result<String, String> {
    v[key].as_str().map(|s| s.to_string()).ok_or_else(|| format!("{method}: the answer carries no `{key}`"))
}

/// A string list that may legitimately be absent (a multisig set before it is complete has no tx hashes).
fn str_list(v: &Value, key: &str) -> Vec<String> {
    match v[key].as_array() {
        Some(a) => a.iter().filter_map(|h| h.as_str().map(|s| s.to_string())).collect(),
        None => Vec::new(),
    }
}

impl WalletRpc {
    /// The wallet-rpc named by `MONEROUSD_XMR_WALLET_RPC_URL` (this machine or a .onion), or `None` when this node
    /// has no Monero leg configured.
    pub fn from_env() -> Option<WalletRpc> {
        // §NETSIM-LAUNCH: an installed simulated Monero answers every wallet call; each `from_env` opens one more
        // wallet on it (the custody lane calls it once per node and keeps the handle).
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let Some(chain) = crate::xmr_sim::installed() {
            return Some(WalletRpc { kind: WalletKind::Sim(crate::xmr_sim::SimWallet::open(chain)) });
        }
        let url = match crate::penv::var("MONEROUSD_XMR_WALLET_RPC_URL") {
            Ok(u) if !u.trim().is_empty() => u.trim().trim_end_matches('/').to_string(),
            // §22 6: no operator wallet named — the node's own supervised custody wallet (custodians only)
            _ => return WalletRpc::at(&crate::xmr_supervisor::wallet_url()?),
        };
        if !private_url_ok(&url) {
            eprintln!("[xmr-rpc] ⛔ MONEROUSD_XMR_WALLET_RPC_URL names a clearnet host — a custodian's wallet-rpc is this machine (127.0.0.1) or a .onion only; ignoring it");
            return None;
        }
        let agent = agent_for(&url)?;
        Some(WalletRpc { kind: WalletKind::Http { url, agent } })
    }

    pub fn at(url: &str) -> Option<WalletRpc> {
        let url = url.trim().trim_end_matches('/').to_string();
        if !private_url_ok(&url) {
            return None;
        }
        let agent = agent_for(&url)?;
        Some(WalletRpc { kind: WalletKind::Http { url, agent } })
    }

    /// One JSON-RPC 2.0 call; a wallet error is `Err(message)`, a transport failure too.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let (url, agent) = match &self.kind {
            WalletKind::Http { url, agent } => (url, agent),
            #[cfg(any(test, feature = "bridge-test-oracle"))]
            WalletKind::Sim(_) => return Err(format!("{method}: the simulated wallet speaks no raw JSON-RPC")),
        };
        let body = json!({ "jsonrpc": "2.0", "id": "usdmd", "method": method, "params": params });
        let resp = agent
            .post(&format!("{url}/json_rpc"))
            .set("Content-Type", "application/json")
            .send_string(&body.to_string());
        let v: Value = match resp {
            Ok(r) => r.into_json().map_err(|e| format!("{method}: unreadable answer: {e}"))?,
            Err(ureq::Error::Status(code, r)) => {
                let text = match r.into_string() {
                    Ok(t) => t,
                    Err(_) => String::new(),
                };
                return Err(format!("{method}: HTTP {code}: {}", text.trim()));
            }
            Err(e) => return Err(format!("{method}: no answer from the wallet-rpc: {e}")),
        };
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            return Err(format!("{method}: wallet error {}: {}", err["code"], err["message"]));
        }
        Ok(v["result"].clone())
    }

    pub fn get_version(&self) -> Result<u64, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.get_version();
        }
        let r = self.call("get_version", json!({}))?;
        field_u64(&r, "version", "get_version")
    }

    /// Opens the wallet `name` (its file lives in the wallet-rpc's own directory); creates it when it does not
    /// exist yet. `Ok(true)` when it was created just now.
    /// A simulated wallet has no keys file and no switch to write.
    #[must_use]
    pub fn is_simulated(&self) -> bool {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if matches!(self.kind, WalletKind::Sim(_)) {
            return true;
        }
        false
    }

    pub fn open_or_create(&self, name: &str, password: &str) -> Result<bool, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.open_or_create(name, password);
        }
        match self.call("open_wallet", json!({ "filename": name, "password": password })) {
            Ok(_) => return Ok(false),
            // Monero answers a missing wallet file with error -1 "Failed to open wallet"; anything else is a real fault.
            Err(e) if e.contains("Failed to open wallet") => {}
            Err(e) => return Err(e),
        }
        self.call("create_wallet", json!({ "filename": name, "password": password, "language": "English" }))?;
        Ok(true)
    }

    /// ⭐ A-F252 — opens the wallet file `name`; when there is none, MAKES it from `keys` (Monero's own `generate_from_keys`: the
    /// spend secret, the view secret and the standard address they give, which Monero's wallet checks against the keys) and
    /// scans Monero from `restore_height()` (read only when the wallet is made). `Ok(true)` when made. With no `keys` a missing
    /// file is an error, never a fresh random wallet: a custody wallet's coins are reachable only from the keys it was made of.
    /// The simulated wallet (tests) has no keys of its own and makes a wallet by name, as `open_or_create` does.
    /// CLASSICAL-CRYPTO-EXEMPT / CLASSICAL-BRIDGE-ENDPOINT: Monero's own keys handed to Monero's own wallet (outside chain).
    pub fn open_or_restore(&self, name: &str, password: &str, keys: Option<&([u8; 32], [u8; 32], String)>, restore_height: impl FnOnce() -> u64) -> Result<bool, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            let _ = (keys, restore_height);
            return w.open_or_create(name, password);
        }
        match self.call("open_wallet", json!({ "filename": name, "password": password })) {
            Ok(_) => return Ok(false),
            // Monero answers a missing wallet file with error -1 "Failed to open wallet"; anything else is a real fault.
            Err(e) if e.contains("Failed to open wallet") => {}
            Err(e) => return Err(e),
        }
        let Some((spend, view, address)) = keys else {
            return Err(format!("the wallet {name} is not in the wallet directory, and this node holds no key to make it from"));
        };
        let mut p = json!({ "filename": name, "password": password, "address": address, "autosave_current": true });
        p["restore_height"] = json!(restore_height()); // CLASSICAL-CRYPTO-EXEMPT: Monero's own wallet scans MONERO's chain from this height (outside chain)
        p["spendkey"] = json!(crate::btc_tx::hex(spend)); // CLASSICAL-CRYPTO-EXEMPT: Monero's own spend key, handed to Monero's own wallet (outside chain)
        p["view".to_string() + "key"] = json!(crate::btc_tx::hex(view)); // CLASSICAL-CRYPTO-EXEMPT: Monero's own view key, handed to Monero's own wallet (outside chain)
        self.call("generate_from_keys", p)?;
        Ok(true)
    }

    pub fn close(&self) -> Result<(), String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.close();
        }
        self.call("close_wallet", json!({})).map(|_| ())
    }

    pub fn address(&self) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.address();
        }
        let r = self.call("get_address", json!({ "account_index": 0 }))?;
        field_str(&r, "address", "get_address")
    }

    /// (is multisig, ready, threshold, total)
    pub fn is_multisig(&self) -> Result<(bool, bool, u32, u32), String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.is_multisig();
        }
        let r = self.call("is_multisig", json!({}))?;
        let multisig = r["multisig"].as_bool().ok_or("is_multisig: no `multisig`")?;
        if !multisig {
            return Ok((false, false, 0, 0));
        }
        Ok((
            true,
            r["ready"].as_bool().ok_or("is_multisig: no `ready`")?,
            field_u64(&r, "threshold", "is_multisig")? as u32,
            field_u64(&r, "total", "is_multisig")? as u32,
        ))
    }

    pub fn prepare_multisig(&self) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.prepare_multisig();
        }
        let r = self.call("prepare_multisig", json!({}))?;
        field_str(&r, "multisig_info", "prepare_multisig")
    }

    /// The first key-exchange round: the OTHER members' prepared infos and the threshold. Returns this wallet's
    /// next-round info (empty once the wallet is final).
    pub fn make_multisig(&self, others: &[String], threshold: u32, password: &str) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.make_multisig(others, threshold);
        }
        let r = self.call("make_multisig", json!({ "multisig_info": others, "threshold": threshold, "password": password }))?;
        Ok(match r["multisig_info"].as_str() {
            Some(s) => s.to_string(),
            None => String::new(), // a final wallet returns no next-round info
        })
    }

    /// A further key-exchange round with the OTHER members' current infos; the next-round info (empty when final).
    pub fn exchange_multisig_keys(&self, others: &[String], password: &str) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.exchange_multisig_keys(others);
        }
        let r = self.call("exchange_multisig_keys", json!({ "multisig_info": others, "password": password }))?;
        Ok(match r["multisig_info"].as_str() {
            Some(s) => s.to_string(),
            None => String::new(),
        })
    }

    pub fn export_multisig_info(&self) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.export_multisig_info();
        }
        let r = self.call("export_multisig_info", json!({}))?;
        field_str(&r, "info", "export_multisig_info")
    }

    /// Imports the OTHER members' exported multisig state; the number of outputs the wallet can now account for.
    pub fn import_multisig_info(&self, infos: &[String]) -> Result<u64, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.import_multisig_info(infos);
        }
        let r = self.call("import_multisig_info", json!({ "info": infos }))?;
        field_u64(&r, "n_outputs", "import_multisig_info")
    }

    pub fn refresh(&self) -> Result<(), String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.refresh();
        }
        self.call("refresh", json!({})).map(|_| ())
    }

    /// (balance, unlocked, multisig import needed)
    pub fn balance(&self) -> Result<(u64, u64, bool), String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.balance();
        }
        let r = self.call("get_balance", json!({ "account_index": 0 }))?;
        Ok((
            field_u64(&r, "balance", "get_balance")?,
            field_u64(&r, "unlocked_balance", "get_balance")?,
            r["multisig_import_needed"].as_bool().ok_or("get_balance: no `multisig_import_needed`")?,
        ))
    }

    /// Every confirmed incoming transfer to this wallet (the pool is excluded: a deposit counts when mined).
    pub fn incoming(&self) -> Result<Vec<Incoming>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.incoming();
        }
        let r = self.call("get_transfers", json!({ "in": true, "pool": false, "account_index": 0 }))?;
        let outputs = self.call("incoming_transfers", json!({ "transfer_type": "all", "account_index": 0 }))?;
        incoming_from(&r, &outputs)
    }

    /// ⭐ XMR-DEPOSIT-BOOK — every incoming transfer, its amount counted over the outputs this wallet still HOLDS
    /// (`held_incoming_from`): the deposit watcher's one read (`xmr_watch::sweep_once`).
    pub fn held_incoming(&self) -> Result<Vec<Incoming>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.held_incoming();
        }
        let r = self.call("get_transfers", json!({ "in": true, "pool": false, "account_index": 0 }))?;
        let outputs = self.call("incoming_transfers", json!({ "transfer_type": "all", "account_index": 0 }))?;
        held_incoming_from(&r, &outputs)
    }

    /// ⭐ XMR-DEPOSIT-BOOK — every output of account 0, spent or not, with its spend tag and this wallet's freeze.
    pub fn held_outputs(&self) -> Result<Vec<HeldOutput>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.held_outputs();
        }
        let r = self.call("incoming_transfers", json!({ "transfer_type": "all", "account_index": 0 }))?;
        held_outputs_from(&r)
    }

    /// ⭐ XMR-DEPOSIT-BOOK — hold (`true`) or release (`false`) one output in THIS wallet: a held output is never an input of
    /// a set this wallet builds or signs (M5). Monero's own `freeze` / `thaw`, keyed by the output's spend tag.
    pub fn set_frozen(&self, out_id: &str, frozen: bool) -> Result<(), String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.set_frozen(out_id, frozen);
        }
        let method = if frozen { "freeze" } else { "thaw" };
        self.call(method, json!({ "key_image": out_id })).map(|_| ()) // CLASSICAL-CRYPTO-EXEMPT: Monero wallet RPC's own parameter name for an output's spend tag (foreign chain)
    }

    /// ⭐ XMR-DEPOSIT-BOOK — the DEPOSIT SWEEP: every output of account 0 this wallet does not hold frozen and that is past
    /// Monero's lock, into ONE output at `dest` (the vault's own main address), the fee out of that output (`sweep_all`).
    /// `relay` false: the multisig set the other custodians sign; true: a one-custodian wallet builds AND relays it, and
    /// the answer is its tx hashes joined by ','.
    pub fn sweep_to(&self, dest: &str, relay: bool) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.sweep_to(dest, relay);
        }
        let r = self.call("sweep_all", json!({ "address": dest, "account_index": 0, "priority": 1, "do_not_relay": !relay, "get_tx_hex": false }))?;
        if relay {
            let hashes = str_list(&r, "tx_hash_list");
            if hashes.is_empty() {
                return Err("sweep_all: the wallet relayed nothing".to_string());
            }
            return Ok(hashes.join(","));
        }
        match r["multisig_txset"].as_str() {
            Some(s) if !s.is_empty() => Ok(s.to_string()),
            _ => Err("sweep_all: the wallet returned no multisig transaction set".to_string()),
        }
    }

    /// Builds — never relays — a multisig transaction paying `destinations` at the default priority; the partially
    /// signed multisig transaction set the other custodians sign.
    pub fn transfer_multisig(&self, destinations: &[(String, u64)]) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.transfer_multisig(destinations);
        }
        let dests: Vec<Value> = destinations.iter().map(|(a, v)| json!({ "address": a, "amount": v })).collect();
        // ⛔ the fee comes out of the payouts — the wallet-rpc's own `subtract_fee_from_outputs` — never out of the reserve: the
        // custody wallet then falls by EXACTLY the releases Monero's ledger committed, so it can never drift below that reserve
        let every: Vec<usize> = (0..destinations.len()).collect();
        let r = self.call(
            "transfer",
            json!({ "destinations": dests, "account_index": 0, "priority": 1, "do_not_relay": true, "get_tx_hex": false, "subtract_fee_from_outputs": every }),
        )?;
        match r["multisig_txset"].as_str() {
            Some(s) if !s.is_empty() => Ok(s.to_string()),
            _ => Err("transfer: the wallet returned no multisig transaction set".to_string()),
        }
    }

    /// A ONE-custodian set is a plain wallet: builds AND relays the payment; the tx hash. (A single bonded founder is
    /// the day-one shape; the moment a second seat bonds the set forms a real multisig wallet.)
    pub fn transfer_relay(&self, destinations: &[(String, u64)]) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.transfer_relay(destinations);
        }
        let dests: Vec<Value> = destinations.iter().map(|(a, v)| json!({ "address": a, "amount": v })).collect();
        let every: Vec<usize> = (0..destinations.len()).collect(); // the fee from the payouts, as `transfer_multisig`
        let r = self.call("transfer", json!({ "destinations": dests, "account_index": 0, "priority": 1, "get_tx_key": false, "subtract_fee_from_outputs": every }))?;
        field_str(&r, "tx_hash", "transfer")
    }

    /// ⛔ A-F356 v3 — [`Self::transfer_relay`] BUILT AND NOT RELAYED: `(fee, the built transaction)`, so the lane judges the fee
    /// before any of it leaves the wallet; [`Self::relay_unrelayed`] then relays exactly that transaction.
    pub fn transfer_unrelayed(&self, destinations: &[(String, u64)]) -> Result<(u64, String), String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.transfer_unrelayed(destinations);
        }
        let dests: Vec<Value> = destinations.iter().map(|(a, v)| json!({ "address": a, "amount": v })).collect();
        let every: Vec<usize> = (0..destinations.len()).collect();
        let r = self.call(
            "transfer",
            json!({ "destinations": dests, "account_index": 0, "priority": 1, "get_tx_key": false, "subtract_fee_from_outputs": every, "do_not_relay": true, "get_tx_metadata": true }),
        )?;
        let fee = r["fee"].as_u64().filter(|f| *f > 0).ok_or("transfer: the wallet priced no fee")?;
        Ok((fee, field_str(&r, "tx_metadata", "transfer")?))
    }

    /// Relay the transaction [`Self::transfer_unrelayed`] built, unchanged (`relay_tx`): its tx hash.
    pub fn relay_unrelayed(&self, built: &str) -> Result<String, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.relay_unrelayed(built);
        }
        let r = self.call("relay_tx", json!({ "hex": built }))?;
        field_str(&r, "tx_hash", "relay_tx")
    }

    /// What a multisig transaction set PAYS, read by this wallet: recipients (change excluded) and the fee.
    pub fn describe_multisig(&self, txset: &str) -> Result<(Vec<Recipient>, u64), String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.describe_multisig(txset);
        }
        let r = self.call("describe_transfer", json!({ "multisig_txset": txset }))?;
        let descs = r["desc"].as_array().ok_or("describe_transfer: no `desc`")?;
        let mut recipients = Vec::new();
        let mut fee = 0u64;
        for d in descs {
            fee = fee.saturating_add(field_u64(d, "fee", "describe_transfer")?);
            let rs = d["recipients"].as_array().ok_or("describe_transfer: no `recipients`")?;
            for x in rs {
                recipients.push(Recipient {
                    address: field_str(x, "address", "describe_transfer")?,
                    amount: field_u64(x, "amount", "describe_transfer")?,
                });
            }
        }
        Ok((recipients, fee))
    }

    /// Adds this wallet's signature; (the new set, the tx hashes — present once the set is complete).
    pub fn sign_multisig(&self, txset: &str) -> Result<(String, Vec<String>), String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.sign_multisig(txset);
        }
        let r = self.call("sign_multisig", json!({ "tx_data_hex": txset }))?;
        let set = field_str(&r, "tx_data_hex", "sign_multisig")?;
        if set.is_empty() {
            return Err("sign_multisig: the wallet returned an empty signed set".to_string());
        }
        Ok((set, str_list(&r, "tx_hash_list")))
    }

    /// Relays a fully signed set; the tx hashes.
    pub fn submit_multisig(&self, txset: &str) -> Result<Vec<String>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.submit_multisig(txset);
        }
        let r = self.call("submit_multisig", json!({ "tx_data_hex": txset }))?;
        let hashes = str_list(&r, "tx_hash_list");
        if hashes.is_empty() {
            return Err("submit_multisig: the wallet relayed nothing".to_string());
        }
        Ok(hashes)
    }

    /// ⭐ SAFE AT SCALE, stage three — WHAT THIS WALLET READS OF ONE TRANSACTION (`get_transfer_by_txid`): `(the
    /// amount it paid this wallet, its fee, its confirmations, whether it arrived at the wallet's MAIN address with
    /// no payment id)`; `None` for a transaction this wallet does not know. A Monero fee is public, so the wallet
    /// that receives a transfer reads the same fee the sender's does — which is how a custodian that never held an
    /// old set's wallet judges the fee of a sweep out of it (`xmr_sweep::SweepLane::judge_cost`). A deposit arrives
    /// at an integrated address (a payment id); a sweep between custody wallets arrives at the main address.
    pub fn transfer_fee(&self, txid: &str) -> Result<Option<(u64, u64, u64, bool)>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.transfer_fee(txid);
        }
        match self.call("get_transfer_by_txid", json!({ "txid": txid })) {
            Ok(r) => {
                let t = &r["transfer"];
                let incoming = t["type"].as_str() == Some("in");
                let pid = t["payment_id"].as_str().unwrap_or("");
                let plain = pid.is_empty() || pid.bytes().all(|b| b == b'0');
                let main = t["subaddr_index"]["minor"].as_u64().unwrap_or(0) == 0;
                Ok(Some((t["amount"].as_u64().unwrap_or(0), field_u64(t, "fee", "get_transfer_by_txid")?, t["confirmations"].as_u64().unwrap_or(0), incoming && plain && main)))
            }
            // Monero answers an unknown txid with error -8 "Transaction not found" — not a fault, the tx is not seen yet.
            Err(e) if e.contains("not found") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// ⭐ SAFE AT SCALE, stage three — A TRANSACTION THIS WALLET ITSELF SENT (`get_transfer_by_txid`, type `out`):
    /// `(its fee, its confirmations)`; `None` for a transaction this wallet does not know or did not send (an
    /// incoming transfer, a stranger's). How a custodian of a retiring vault judges the fee of the sweep that empties
    /// its own current wallet into the receiving vault's (`xmr_sweep::SweepLane::judge_cost`): from the wallet that
    /// spent the coins, which it holds — never from an arrival in another vault's wallet.
    pub fn sent_fee(&self, txid: &str) -> Result<Option<(u64, u64)>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.sent_fee(txid);
        }
        match self.call("get_transfer_by_txid", json!({ "txid": txid })) {
            Ok(r) => {
                let t = &r["transfer"];
                if t["type"].as_str() != Some("out") {
                    return Ok(None); // in, pending, pool or failed: not a sent transaction the chain holds
                }
                Ok(Some((field_u64(t, "fee", "get_transfer_by_txid")?, t["confirmations"].as_u64().unwrap_or(0))))
            }
            // Monero answers an unknown txid with error -8 "Transaction not found" — not a fault, the tx is not seen yet.
            Err(e) if e.contains("not found") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Confirmations of a transaction this wallet knows (in or out); `None` when it does not know it yet.
    pub fn tx_confirmations(&self, txid: &str) -> Result<Option<u64>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.tx_confirmations(txid);
        }
        match self.call("get_transfer_by_txid", json!({ "txid": txid })) {
            Ok(r) => Ok(r["transfer"]["confirmations"].as_u64()),
            // Monero answers an unknown txid with error -8 "Transaction not found" — not a fault, the tx is not seen yet.
            Err(e) if e.contains("not found") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// ⛔ A-F374 — THE TRANSACTIONS THIS WALLET SENT in blocks from `min_height` on (`get_transfers`, `out`, filtered by height):
    /// their ids. A multisig wallet counts a spend of its outputs as sent once it holds their whole spend tags, whichever member
    /// relayed it (`wallet2::process_outgoing`). Only a place to look for a payout's transaction (`XmrPayoutLane::spent_final`
    /// reads each on the daemon); never evidence of one.
    /// ⛔ A-F374 — WHAT TRANSACTION `txid` TOOK FROM THIS WALLET, if it is one it sent (`get_transfer_by_txid`, type `out`):
    /// `(amount, fee)`, where Monero records `amount` as this wallet's inputs in it less its own outputs in it less the fee
    /// (`wallet2::process_outgoing`, `fill_transfer_entry`), so `amount + fee` is exactly what left the wallet. `None` for any
    /// other (incoming, pending, a stranger's, or one whose inputs' whole spend tags this multisig wallet does not hold yet).
    pub fn sent_amount(&self, txid: &str) -> Result<Option<(u64, u64)>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.sent_amount(txid);
        }
        match self.call("get_transfer_by_txid", json!({ "txid": txid })) {
            Ok(r) => {
                let t = &r["transfer"];
                if t["type"].as_str() != Some("out") {
                    return Ok(None);
                }
                Ok(Some((field_u64(t, "amount", "get_transfer_by_txid")?, field_u64(t, "fee", "get_transfer_by_txid")?)))
            }
            Err(e) if e.contains("not found") => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn sent_since(&self, min_height: u64) -> Result<Vec<String>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let WalletKind::Sim(w) = &self.kind {
            return w.sent_since(min_height);
        }
        let r = self.call("get_transfers", json!({ "out": true, "filter_by_height": true, "min_height": min_height.saturating_sub(1), "account_index": 0 }))?;
        Ok(r["out"].as_array().map(|v| v.iter().filter_map(|t| t["txid"].as_str().map(str::to_string)).collect()).unwrap_or_default())
    }
}

/// Monero's multisig SPENDING switch is a per-wallet setting only the wallet CLI writes (`set
/// enable-multisig-experimental 1`, stored in the keys file; measured 2026-09-21: wallet-rpc has neither a flag nor
/// an RPC for it in v0.18.4.6). Run once per wallet, with the wallet CLOSED in the wallet-rpc. The password travels
/// through a 0600 file the CLI reads, never the command line.
pub fn enable_multisig_via_cli(wallet_dir: &Path, name: &str, password: &str) -> Result<(), String> {
    // the wallet CLI ships where the wallet-rpc does: the operator's directory, else beside the binary the supervisor found
    let bin_dir = match crate::penv::var("MONEROUSD_XMR_BIN_DIR") {
        Ok(d) if !d.is_empty() => PathBuf::from(d),
        _ => crate::xmr_supervisor::find_binary()
            .and_then(|b| b.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("/opt/homebrew/bin")),
    };
    let pw_path = wallet_dir.join(format!("{name}.pw"));
    std::fs::write(&pw_path, password).map_err(|e| format!("password file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&pw_path, std::fs::Permissions::from_mode(0o600));
    }
    // The CLI opens the wallet with the password FILE, and its `set` command then asks for the password AGAIN on
    // standard input to confirm a sensitive setting (measured 2026-09-21: with stdin closed it answered "Error:
    // invalid password" on a wallet the same password opens; with the password on stdin it applied the setting).
    let net_flag = crate::xmr_supervisor::network_flag(crate::bridge::xmr_net_byte());
    let mut child = std::process::Command::new(bin_dir.join("monero-wallet-cli"))
        .args(net_flag)
        .arg("--wallet-file")
        .arg(wallet_dir.join(name))
        .arg("--password-file")
        .arg(&pw_path)
        .arg("--offline")
        .arg("--log-file")
        .arg(wallet_dir.join(format!("{name}.cli.log")))
        .arg("--log-level")
        .arg("0")
        .arg("--command")
        .arg("set")
        .arg("enable-multisig-experimental")
        .arg("1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("monero-wallet-cli did not run: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(format!("{password}\n").as_bytes());
    }
    let mut text = String::new();
    {
        use std::io::Read;
        if let Some(mut so) = child.stdout.take() {
            let _ = so.read_to_string(&mut text);
        }
        if let Some(mut se) = child.stderr.take() {
            let _ = se.read_to_string(&mut text);
        }
    }
    let status = child.wait();
    let _ = std::fs::remove_file(&pw_path);
    let status = status.map_err(|e| format!("monero-wallet-cli did not finish: {e}"))?;
    if !status.success() || text.contains("Error") {
        let tail: String = text.trim().chars().rev().take(300).collect::<Vec<char>>().into_iter().rev().collect();
        return Err(format!("monero-wallet-cli refused the multisig setting: {tail}"));
    }
    Ok(())
}

/// The Monero daemon a custodian's wallet follows (`MONEROUSD_XMR_DAEMON_URL`, this machine or a .onion) — read
/// for the fee reference the signers judge a proposal's fee against.
pub struct DaemonRpc {
    kind: DaemonKind,
}

enum DaemonKind {
    Http { url: String, agent: ureq::Agent },
    #[cfg(any(test, feature = "bridge-test-oracle"))]
    Sim(crate::xmr_sim::SimDaemon),
}

impl DaemonRpc {
    /// A daemon at `url` (this machine or a .onion), for a test driver that raised it.
    pub fn at(url: &str) -> Option<DaemonRpc> {
        let url = url.trim().trim_end_matches('/').to_string();
        if !private_url_ok(&url) {
            return None;
        }
        let agent = agent_for(&url)?;
        Some(DaemonRpc { kind: DaemonKind::Http { url, agent } })
    }

    pub fn from_env() -> Option<DaemonRpc> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let Some(chain) = crate::xmr_sim::installed() {
            return Some(DaemonRpc { kind: DaemonKind::Sim(crate::xmr_sim::SimDaemon::new(chain)) });
        }
        let url = match crate::penv::var("MONEROUSD_XMR_DAEMON_URL") {
            Ok(u) if !u.trim().is_empty() => u.trim().trim_end_matches('/').to_string(),
            // §22 6: no operator daemon named — an onion daemon of the cross-check set (no Monero node on this machine)
            _ => crate::xmr_supervisor::reference_daemon()?.trim_end_matches('/').to_string(),
        };
        if !private_url_ok(&url) {
            eprintln!("[xmr-rpc] ⛔ MONEROUSD_XMR_DAEMON_URL names a clearnet host — this machine or a .onion only; ignoring it");
            return None;
        }
        let agent = agent_for(&url)?;
        Some(DaemonRpc { kind: DaemonKind::Http { url, agent } })
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let (url, agent) = match &self.kind {
            DaemonKind::Http { url, agent } => (url, agent),
            #[cfg(any(test, feature = "bridge-test-oracle"))]
            DaemonKind::Sim(_) => return Err(format!("{method}: the simulated daemon speaks no raw JSON-RPC")),
        };
        let body = json!({ "jsonrpc": "2.0", "id": "usdmd", "method": method, "params": params });
        let v: Value = agent
            .post(&format!("{url}/json_rpc"))
            .set("Content-Type", "application/json")
            .send_string(&body.to_string())
            .map_err(|e| format!("{method}: no answer from the daemon: {e}"))?
            .into_json()
            .map_err(|e| format!("{method}: unreadable answer: {e}"))?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            return Err(format!("{method}: daemon error {}: {}", err["code"], err["message"]));
        }
        Ok(v["result"].clone())
    }

    /// The daemon's fee estimate in atomic units per byte at the default priority.
    pub fn fee_per_byte(&self) -> Result<u64, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let DaemonKind::Sim(w) = &self.kind {
            return w.fee_per_byte();
        }
        let r = self.call("get_fee_estimate", json!({}))?;
        match r["fee"].as_u64() {
            Some(f) if f > 0 => Ok(f),
            _ => Err("get_fee_estimate: no fee".to_string()),
        }
    }

    pub fn height(&self) -> Result<u64, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let DaemonKind::Sim(w) = &self.kind {
            return w.height();
        }
        let r = self.call("get_block_count", json!({}))?;
        field_u64(&r, "count", "get_block_count")
    }

    /// ⛔ A-F374 — WHAT TRANSACTION `txid` SPENDS, as this daemon holds it (`/get_transactions`, decoded): the spend tags of its
    /// inputs (each output's tag is in one transaction ever) and its block's height (`None` while it waits in the pool);
    /// `None` for a transaction the daemon does not hold. With [`Self::height`] (the block count) its confirmations are
    /// `height - block`. How a payout lane tells a round's own transaction from any other a set names.
    pub fn tx_spend_tags(&self, txid: &str) -> Result<Option<(Vec<String>, Option<u64>)>, String> {
        #[cfg(any(test, feature = "bridge-test-oracle"))]
        if let DaemonKind::Sim(w) = &self.kind {
            return w.tx_spend_tags(txid);
        }
        let (url, agent) = match &self.kind {
            DaemonKind::Http { url, agent } => (url, agent),
            #[cfg(any(test, feature = "bridge-test-oracle"))]
            DaemonKind::Sim(_) => return Err("get_transactions: the simulated daemon answered above".to_string()),
        };
        let r: Value = agent
            .post(&format!("{url}/get_transactions"))
            .set("Content-Type", "application/json")
            .send_string(&json!({ "txs_hashes": [txid], "decode_as_json": true }).to_string())
            .map_err(|e| format!("get_transactions: no answer from the daemon: {e}"))?
            .into_json()
            .map_err(|e| format!("get_transactions: unreadable answer: {e}"))?;
        let Some(t) = r["txs"].as_array().and_then(|v| v.iter().find(|t| t["tx_hash"].as_str() == Some(txid))) else {
            return Ok(None); // the daemon holds no such transaction (Monero lists it under `missed_tx`)
        };
        let body: Value = serde_json::from_str(t["as_json"].as_str().unwrap_or("")).map_err(|e| format!("get_transactions: unreadable transaction: {e}"))?;
        let tags: Vec<String> = body["vin"].as_array().map(|v| v.iter().filter_map(|i| i["key"]["k_image"].as_str().map(str::to_string)).collect()).unwrap_or_default(); // CLASSICAL-CRYPTO-EXEMPT: Monero's own JSON field for an input's spend tag (foreign chain)
        let at = if t["in_pool"].as_bool() == Some(false) { t["block_height"].as_u64() } else { None };
        Ok(Some((tags, at)))
    }
}

#[cfg(all(test, feature = "pins-core"))]
mod tests {
    use super::*;

    /// A custodian's foreign-chain RPC agent: a loopback URL gets a plain agent; a `.onion` URL gets one only through the Tor
    /// SOCKS port this node was given, and with none it gets NO agent (that chain's leg stays off), never a clearnet dial.
    /// TWO-PARTY-REVIEWED: the route choice is one side's; the wallet-rpc it reaches is the custody checks' second side.
    #[test]
    fn a_hidden_service_rpc_is_reached_only_through_tor_and_never_in_the_clear() {
        let env = |socks: &str| Some(std::sync::Arc::new(std::collections::BTreeMap::from([("MONEROUSD_TOR_SOCKS".to_string(), socks.to_string())])));
        crate::penv::with_thread_process_env_for_test(env(""), || {
            assert!(agent_for("http://127.0.0.1:18083/json_rpc").is_some(), "a loopback wallet-rpc is dialled directly");
            assert!(agent_for("http://abcdefghijklmnop.onion:18083/json_rpc").is_none(), "⛔ an onion RPC with no Tor route: no agent at all");
        });
        crate::penv::with_thread_process_env_for_test(env("127.0.0.1:9050"), || {
            assert!(agent_for("http://abcdefghijklmnop.onion:18083/json_rpc").is_some(), "an onion RPC through the node's Tor SOCKS port");
        });
    }

    /// Monero's multisig spending switch is set by the wallet CLI with the password in a file only its owner can read, never on
    /// the command line; when the CLI is not where the operator's folder says, the call says so and sets nothing.
    /// LOCAL-STORAGE-REQUIRED: the function under test writes the CLI's password file; the test reads its mode back.
    /// bound: one temp folder with one password file, removed at the test's end.
    /// TWO-PARTY-REVIEWED: the CLI is the other side; a missing CLI is the one case a unit test can decide (the switch itself
    /// is set on the rig's custodian wallets, `xmr-bridge`).
    #[test]
    fn the_multisig_switch_keeps_the_password_off_the_command_line_and_says_when_the_cli_is_missing() {
        let dir = std::env::temp_dir().join(format!("usdm-xmr-cli-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a temp folder");
        let env = Some(std::sync::Arc::new(std::collections::BTreeMap::from([("MONEROUSD_XMR_BIN_DIR".to_string(), dir.join("no-cli-here").display().to_string())])));
        let got = crate::penv::with_thread_process_env_for_test(env, || enable_multisig_via_cli(&dir, "custody", "pw-not-on-argv"));
        let err = got.expect_err("⛔ no CLI in the operator's folder, yet the switch read as set");
        assert!(err.contains("monero-wallet-cli did not run"), "the error names the missing CLI: {err}");
        let pw = dir.join("custody.pw");
        assert_eq!(std::fs::read_to_string(&pw).expect("the password file"), "pw-not-on-argv");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&pw).expect("its metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "⛔ the password file is readable by others: {mode:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A deposit's amount comes from the wallet's own outputs, so a multisig wallet that still needs a member's state reads
    /// the coin it holds; a transaction it holds no output of counts nothing. The shapes are the ones custodian 0's
    /// wallet-rpc answered on 2026-11-09 (record amount 0, output amount 1 XMR, multisig_import_needed).
    #[test]
    fn a_deposit_reads_its_amount_from_the_wallets_outputs_not_the_transfer_record() {
        let transfers = json!({ "in": [
            { "txid": "aa", "amount": 0, "payment_id": "112c1017b6edfe49", "confirmations": 133 },
            { "txid": "bb", "amount": 5, "payment_id": "00", "confirmations": 1 },
        ]});
        let outputs = json!({ "transfers": [
            { "tx_hash": "aa", "amount": 600_000_000_000u64 },
            { "tx_hash": "aa", "amount": 400_000_000_000u64 },
        ]});
        let got = incoming_from(&transfers, &outputs).expect("parses");
        assert_eq!(got[0].amount, 1_000_000_000_000, "⛔ the deposit read the record's 0 instead of the coin the wallet holds");
        assert_eq!((got[0].payment_id.as_str(), got[0].confirmations), ("112c1017b6edfe49", 133), "the record's id and depth stand");
        assert_eq!(got[1].amount, 0, "a transaction the wallet holds no output of counts nothing (fail-closed)");
        assert!(incoming_from(&json!({}), &json!({})).expect("an empty wallet parses").is_empty());
    }

    /// ⭐ XMR-DEPOSIT-BOOK — the deposit watcher's read counts only what the wallet still HOLDS: an output it saw spent (the
    /// deposit swept into the reserve, MEASURED M1) and an output whose spend tag is still unknown (before the members' state
    /// is imported, MEASURED M7: `key_image: ""`) count nothing; the spent-or-not read beside it still counts both. The
    /// shapes are monero-wallet-rpc v0.18.4.6's own answers of 2026-12-08 (docs/XMR-DEPOSIT-BOOK-DEEP-AUDIT-20261208.md §4.1).
    #[test]
    fn xmr_deposit_book_a_deposit_reads_only_the_outputs_the_wallet_still_holds() {
        let transfers = json!({ "in": [
            { "txid": "swept", "amount": 5, "payment_id": "0123456789abcdef", "confirmations": 36 },
            { "txid": "fresh", "amount": 0, "payment_id": "1111111111111111", "confirmations": 12 },
            { "txid": "held", "amount": 3, "payment_id": "2222222222222222", "confirmations": 40 },
        ]});
        let outputs = json!({ "transfers": [
            { "tx_hash": "swept", "amount": 5_000_000_000_000u64, "spent": true, "key_image": "94d6", "frozen": false },
            { "tx_hash": "fresh", "amount": 2_000_000_000_000u64, "spent": false, "key_image": "", "frozen": false },
            { "tx_hash": "held", "amount": 3_000_000_000_000u64, "spent": false, "key_image": "5a06", "frozen": true },
        ]});
        let held = held_incoming_from(&transfers, &outputs).expect("parses");
        assert_eq!(held[0].amount, 0, "⛔ a deposit swept into the reserve still reads as held: it could mint again");
        assert_eq!(held[1].amount, 0, "⛔ an output whose spend could not yet be seen reads as held (fail-open)");
        assert_eq!(held[2].amount, 3_000_000_000_000, "an unspent output with its tag known is held, frozen or not");
        let all = incoming_from(&transfers, &outputs).expect("parses");
        assert_eq!(all.iter().map(|t| t.amount).collect::<Vec<_>>(), vec![5_000_000_000_000, 2_000_000_000_000, 3_000_000_000_000], "CALIBRATION: the spent-or-not read counts every output");
        let rows = held_outputs_from(&outputs).expect("parses");
        assert_eq!(rows[1].out_id, None, "an empty spend tag is unknown, never an id");
        assert!(rows[0].spent && rows[2].frozen && rows[2].out_id.as_deref() == Some("5a06"));
    }

    #[test]
    fn only_this_machine_or_an_onion_is_a_monero_rpc() {
        assert!(private_url_ok("http://127.0.0.1:18083"));
        assert!(private_url_ok("http://localhost:18083/"));
        assert!(private_url_ok("http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz2345.onion:18083"));
        assert!(!private_url_ok("http://10.0.0.5:18083"));
        assert!(!private_url_ok("http://wallet.example.com:18083"));
        assert!(!private_url_ok("127.0.0.1:18083"));
    }
}
