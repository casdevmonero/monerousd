// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ ETH-SIM — THE SIMULATED ETHEREUM a netsim test runs instead of a real `anvil` process (lane speed5-tests, 2026-12-11; user
//! that day: "isnt it supposed to be instant … should have all real work replaced in the entire ecosystem"). The shape of
//! `btc_sim` / `xmr_sim`: ONE seam (the JSON-RPC URL every node and the wallet read through `MONEROUSD_ETH_RPC_URL`), behind which
//! the foreign chain is a value in this test process.
//!
//! WHAT RUNS. The REAL EVM (revm 36, the interpreter anvil itself is built on) executes every call and transaction, so the vault
//! contract the custodians deploy is `IonVault`'s own compiled bytecode (`eth_vault::vault_creation_code`), deployed through the
//! real deterministic-deployment proxy's bytecode at its real address, and every signature the vault checks goes through the EVM's
//! own `ecrecover` precompile. A raw transaction is the EIP-1559 envelope the node and wallet sign (`eth_tx::Tx1559`); its sender is
//! recovered from its own signature (`eth_vault::recover`), never taken from the request. What is NOT a real Ethereum: no peers,
//! no reorgs, a constant base fee of one gwei, and anvil's own conventions: every transaction is mined in its own block at once
//! (automine), `finalized` is the head minus [`FINALIZED_LAG`] (anvil's two epochs of 32 slots), the first account is a prefunded
//! funder whose `eth_sendTransaction` needs no signature, and `anvil_mine` / `anvil_setBalance` exist. Those are the methods the
//! harness used on anvil; nothing else in the node or wallet can tell the two apart.
//!
//! TEST-ONLY: a dev-dependency of the test build (`revm` never links into a node or wallet release). No wall clock: a block's
//! timestamp is its number × 12 s. AI RESISTANT: (b) a test instrument; it proves the code that talks to Ethereum, never Ethereum.
//! Held to anvil by `eth_sim_tests` (the proxy's code is the one the node checks, a CREATE2 deployment lands at the address the
//! node derives, a signed transfer is mined with its receipt, a forged signature moves nothing).
// CLASSICAL-CRYPTO-EXEMPT: the whole module is a test double of the FOREIGN Ethereum chain, whose only signature is its own ECDSA

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use revm::context::{BlockEnv, CfgEnv, Context, TxEnv};
use revm::context_interface::result::ExecutionResult;
use revm::database::{CacheDB, EmptyDB};
use revm::primitives::{Address as RAddr, Bytes, TxKind, B256, KECCAK_EMPTY, U256};
use revm::state::{AccountInfo, Bytecode};
use revm::{DatabaseRef, ExecuteCommitEvm, ExecuteEvm, MainBuilder, MainContext};
use serde_json::{json, Value};

use crate::eth_rpc::hex0x;
use crate::eth_vault::{keccak, Address};

/// anvil's default chain id (the harness started anvil with `--chain-id 31337`).
pub const CHAIN_ID: u64 = 31_337;
/// `finalized` is the head minus two epochs of 32 slots, as anvil answers it.
pub const FINALIZED_LAG: u64 = 64;
/// The constant base fee: one gwei.
pub const BASE_FEE: u64 = 1_000_000_000;
/// The tip `eth_maxPriorityFeePerGas` suggests: one gwei.
pub const TIP: u128 = 1_000_000_000;
const BLOCK_GAS: u64 = 30_000_000;
/// The gas an `eth_call` or estimate runs with: under the per-transaction cap of EIP-7825 (2^24).
const CALL_GAS: u64 = 16_000_000;
/// The deterministic-deployment proxy's runtime code (Arachnid's), held to `eth_vault::CREATE2_PROXY_CODE_HASH` by the tests.
const CREATE2_PROXY_RUNTIME: &str = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

fn raddr(a: &Address) -> RAddr {
    RAddr::from_slice(a)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.len() % 2 != 0 {
        return None;
    }
    (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect()
}

fn qty(v: &Value) -> Option<u128> {
    let h = v.as_str()?.strip_prefix("0x")?;
    if h.is_empty() {
        return None;
    }
    u128::from_str_radix(h, 16).ok()
}

fn addr_of(v: &Value) -> Option<Address> {
    unhex(v.as_str()?)?.try_into().ok()
}

/// One RLP item: `(payload, is_list, bytes consumed)`.
fn rlp_item(b: &[u8]) -> Option<(&[u8], bool, usize)> {
    let p = *b.first()?;
    let len_of = |n: usize| -> Option<usize> {
        let bytes = b.get(1..1 + n)?;
        Some(bytes.iter().fold(0usize, |a, x| (a << 8) | usize::from(*x)))
    };
    let (start, len, list) = match p {
        0x00..=0x7f => return Some((&b[..1], false, 1)),
        0x80..=0xb7 => (1, usize::from(p - 0x80), false),
        0xb8..=0xbf => {
            let n = usize::from(p - 0xb7);
            (1 + n, len_of(n)?, false)
        }
        0xc0..=0xf7 => (1, usize::from(p - 0xc0), true),
        _ => {
            let n = usize::from(p - 0xf7);
            (1 + n, len_of(n)?, true)
        }
    };
    Some((b.get(start..start.checked_add(len)?)?, list, start + len))
}

fn rlp_list_items(payload: &[u8]) -> Option<Vec<(&[u8], bool)>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < payload.len() {
        let (p, l, used) = rlp_item(&payload[at..])?;
        out.push((p, l));
        at += used;
    }
    Some(out)
}

fn be_u128(b: &[u8]) -> Option<u128> {
    (b.len() <= 16).then(|| b.iter().fold(0u128, |a, x| (a << 8) | u128::from(*x)))
}

/// A decoded EIP-1559 transaction and the sender its own signature names.
struct Raw1559 {
    sender: Address,
    nonce: u64,
    tip: u128,
    max_fee: u128,
    gas: u64,
    to: Option<Address>,
    value: u128,
    data: Vec<u8>,
}

/// Decode `0x02 ‖ rlp([chain, nonce, tip, max_fee, gas, to, value, data, access, y, r, s])` and recover its sender.
fn decode_1559(raw: &[u8]) -> Result<Raw1559, String> {
    let body = raw.strip_prefix(&[0x02]).ok_or("only EIP-1559 (type 2) transactions are taken")?;
    let (payload, list, used) = rlp_item(body).ok_or("not RLP")?;
    if !list || used != body.len() {
        return Err("not one RLP list".into());
    }
    let f = rlp_list_items(payload).ok_or("a malformed RLP field")?;
    if f.len() != 12 {
        return Err(format!("{} fields, not 12", f.len()));
    }
    let u = |i: usize| be_u128(f[i].0).ok_or_else(|| format!("field {i} is not a number"));
    if u(0)? != u128::from(CHAIN_ID) {
        return Err("another chain's transaction".into());
    }
    let to = match f[5].0.len() {
        0 => None,
        20 => Some(f[5].0.try_into().map_err(|_| "to")?),
        _ => return Err("a recipient that is not 20 bytes".into()),
    };
    let word = |i: usize| -> Result<[u8; 32], String> {
        let b = f[i].0;
        if b.len() > 32 {
            return Err("a signature word over 32 bytes".into());
        }
        let mut w = [0u8; 32];
        w[32 - b.len()..].copy_from_slice(b);
        Ok(w)
    };
    let y = u(9)?;
    if y > 1 {
        return Err("a y parity that is neither 0 nor 1".into());
    }
    // the signed digest: keccak(0x02 ‖ rlp(the first nine fields)), rebuilt from the raw bytes themselves
    let mut nine = Vec::new();
    let mut at = 0;
    for _ in 0..9 {
        let (_, _, n) = rlp_item(&payload[at..]).ok_or("rlp")?;
        nine.extend_from_slice(&payload[at..at + n]);
        at += n;
    }
    let mut pre = vec![0x02];
    pre.extend_from_slice(&list_prefix(nine.len()));
    pre.extend_from_slice(&nine);
    let sender = crate::eth_vault::recover(&keccak(&pre), 27 + y as u8, &word(10)?, &word(11)?).ok_or("the signature recovers no key")?;
    Ok(Raw1559 {
        sender,
        nonce: u64::try_from(u(1)?).map_err(|_| "nonce")?,
        tip: u(2)?,
        max_fee: u(3)?,
        gas: u64::try_from(u(4)?).map_err(|_| "gas")?,
        to,
        value: u(6)?,
        data: f[7].0.to_vec(),
    })
}

fn list_prefix(len: usize) -> Vec<u8> {
    if len <= 55 {
        return vec![0xc0 + len as u8];
    }
    let be: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
    let mut p = vec![0xf7 + be.len() as u8];
    p.extend(be);
    p
}

#[derive(Clone, Copy)]
struct Receipt {
    sender: RAddr,
    recipient: Option<RAddr>,
    success: bool,
    block: u64,
    gas_used: u64,
    price: u128,
}

/// The chain: the head state, the state at every block that changed it, the receipts.
pub struct EthChain {
    head: CacheDB<EmptyDB>,
    /// `(first block it is current at, the state)`, ascending: the state at block `n` is the last entry at or below `n`.
    states: Vec<(u64, CacheDB<EmptyDB>)>,
    number: u64,
    receipts: BTreeMap<[u8; 32], Receipt>,
    funder: Address,
    sends: u64,
}

impl EthChain {
    /// A fresh chain: the proxy at its address, the funder holding 10,000 ether.
    #[must_use]
    pub fn new(funder: Address) -> EthChain {
        let mut head = CacheDB::new(EmptyDB::default());
        let code = Bytecode::new_raw(Bytes::from(unhex(CREATE2_PROXY_RUNTIME).unwrap_or_default()));
        let hash = code.hash_slow();
        head.insert_account_info(raddr(&crate::eth_vault::CREATE2_PROXY), AccountInfo::default().with_code_and_hash(code, hash));
        head.insert_account_info(raddr(&funder), AccountInfo::default().with_balance(U256::from(10_000u128 * 10u128.pow(18))));
        let states = vec![(0, head.clone())];
        EthChain { head, states, number: 0, receipts: BTreeMap::new(), funder, sends: 0 }
    }

    fn state_at(&self, tag: &Value) -> &CacheDB<EmptyDB> {
        let n = match tag.as_str().unwrap_or("latest") {
            "latest" | "pending" | "safe" => return &self.head,
            "finalized" => self.number.saturating_sub(FINALIZED_LAG),
            "earliest" => 0,
            h => qty(&Value::String(h.to_string())).and_then(|n| u64::try_from(n).ok()).unwrap_or(self.number),
        };
        self.states.iter().rev().find(|(at, _)| *at <= n).map_or(&self.head, |(_, s)| s)
    }

    fn account(db: &CacheDB<EmptyDB>, a: &Address) -> AccountInfo {
        db.basic_ref(raddr(a)).ok().flatten().unwrap_or_default()
    }

    fn block_env(&self, number: u64, basefee: u64) -> BlockEnv {
        let mut b = BlockEnv::default();
        b.number = U256::from(number);
        b.timestamp = U256::from(1_700_000_000u64 + number * 12);
        b.basefee = basefee;
        b.gas_limit = BLOCK_GAS;
        b.prevrandao = Some(B256::from(keccak(&number.to_le_bytes())));
        b
    }

    fn tx_env(caller: &Address, nonce: u64, gas: u64, price: u128, tip: Option<u128>, to: Option<&Address>, value: u128, data: &[u8]) -> TxEnv {
        let mut t = TxEnv::default();
        t.tx_type = 2;
        t.caller = raddr(caller);
        t.nonce = nonce;
        t.gas_limit = gas;
        t.gas_price = price;
        t.gas_priority_fee = tip;
        t.kind = to.map_or(TxKind::Create, |a| TxKind::Call(raddr(a)));
        t.value = U256::from(value);
        t.data = Bytes::from(data.to_vec());
        t.chain_id = Some(CHAIN_ID);
        t
    }

    fn cfg() -> CfgEnv {
        let mut c = CfgEnv::default();
        c.chain_id = CHAIN_ID;
        c
    }

    /// Mine one transaction in its own block (automine): committed whatever its outcome, refused only when invalid.
    fn mine(&mut self, hash: [u8; 32], tx: TxEnv, price: u128) -> Result<(), String> {
        let sender = tx.caller;
        let recipient = match tx.kind {
            TxKind::Call(address) => Some(address),
            TxKind::Create => None,
        };
        let number = self.number + 1;
        let db = std::mem::replace(&mut self.head, CacheDB::new(EmptyDB::default()));
        let mut evm = Context::mainnet().with_db(db).with_block(self.block_env(number, BASE_FEE)).with_cfg(Self::cfg()).build_mainnet();
        let out = evm.transact_commit(tx);
        self.head = evm.ctx.journaled_state.database;
        let r = out.map_err(|e| format!("invalid transaction: {e:?}"))?;
        self.number = number;
        self.states.push((number, self.head.clone()));
        self.receipts.insert(hash, Receipt { sender, recipient, success: r.is_success(), block: number, gas_used: r.gas_used(), price });
        Ok(())
    }

    fn call(&self, tag: &Value, from: &Address, to: Option<&Address>, value: u128, data: &[u8]) -> Result<ExecutionResult, String> {
        let db = self.state_at(tag).clone();
        let nonce = Self::account(&db, from).nonce;
        let tx = Self::tx_env(from, nonce, CALL_GAS, 0, Some(0), to, value, data);
        let mut evm = Context::mainnet().with_db(db).with_block(self.block_env(self.number + 1, 0)).with_cfg(Self::cfg()).build_mainnet();
        evm.transact_one(tx).map_err(|e| format!("{e:?}"))
    }

    fn block_json(&self, n: u64) -> Value {
        json!({
            "number": format!("0x{n:x}"),
            "hash": hex0x(&keccak(&n.to_be_bytes())),
            "timestamp": format!("0x{:x}", 1_700_000_000u64 + n * 12),
            "baseFeePerGas": format!("0x{BASE_FEE:x}"),
            "gasLimit": format!("0x{BLOCK_GAS:x}"),
            "transactions": [],
        })
    }

    /// Answer one JSON-RPC method.
    pub fn handle(&mut self, method: &str, p: &Value) -> Result<Value, String> {
        let arg = |i: usize| p.get(i).cloned().unwrap_or(Value::Null);
        match method {
            "eth_chainId" => Ok(json!(format!("0x{CHAIN_ID:x}"))),
            "eth_blockNumber" => Ok(json!(format!("0x{:x}", self.number))),
            "eth_accounts" => Ok(json!([hex0x(&self.funder)])),
            "eth_maxPriorityFeePerGas" => Ok(json!(format!("0x{TIP:x}"))),
            "eth_gasPrice" => Ok(json!(format!("0x{:x}", u128::from(BASE_FEE) + TIP))),
            "eth_getBlockByNumber" => {
                let n = match arg(0).as_str().unwrap_or("latest") {
                    "finalized" => self.number.saturating_sub(FINALIZED_LAG),
                    "earliest" => 0,
                    "latest" | "pending" | "safe" => self.number,
                    h => qty(&json!(h)).and_then(|n| u64::try_from(n).ok()).ok_or("a block number")?,
                };
                Ok(if n > self.number { Value::Null } else { self.block_json(n) })
            }
            "eth_getBalance" => {
                let a = addr_of(&arg(0)).ok_or("an address")?;
                Ok(json!(format!("0x{:x}", Self::account(self.state_at(&arg(1)), &a).balance)))
            }
            "eth_getTransactionCount" => {
                let a = addr_of(&arg(0)).ok_or("an address")?;
                Ok(json!(format!("0x{:x}", Self::account(self.state_at(&arg(1)), &a).nonce)))
            }
            "eth_getCode" => {
                let a = addr_of(&arg(0)).ok_or("an address")?;
                let db = self.state_at(&arg(1));
                let info = Self::account(db, &a);
                if info.code_hash == KECCAK_EMPTY || info.code_hash == B256::ZERO {
                    return Ok(json!("0x"));
                }
                let code = info.code.clone().or_else(|| db.code_by_hash_ref(info.code_hash).ok()).map(|c| c.original_bytes().to_vec()).unwrap_or_default();
                Ok(json!(hex0x(&code)))
            }
            "eth_call" | "eth_estimateGas" => {
                let t = arg(0);
                let from = t.get("from").and_then(addr_of).unwrap_or([0u8; 20]);
                let to = t.get("to").and_then(addr_of);
                let value = t.get("value").and_then(qty).unwrap_or(0);
                let data = t.get("data").or_else(|| t.get("input")).and_then(Value::as_str).and_then(unhex).unwrap_or_default();
                let tag = if method == "eth_call" { arg(1) } else { json!("latest") };
                if method == "eth_estimateGas" && data.is_empty() && to.is_some_and(|a| Self::account(&self.head, &a).code_hash == KECCAK_EMPTY) {
                    return Ok(json!("0x5208")); // a plain transfer: exactly 21,000
                }
                let r = self.call(&tag, &from, to.as_ref(), value, &data)?;
                match (method, r) {
                    ("eth_call", ExecutionResult::Success { output, .. }) => Ok(json!(hex0x(output.data()))),
                    ("eth_estimateGas", r @ ExecutionResult::Success { .. }) => {
                        // the spent gas before refunds, with the 63/64 headroom a nested call needs
                        let spent = r.gas().spent();
                        Ok(json!(format!("0x{:x}", spent + spent / 63 + 5_000)))
                    }
                    (_, ExecutionResult::Revert { output, .. }) => Err(format!("execution reverted: {}", hex0x(&output))),
                    (_, other) => Err(format!("execution halted: {other:?}")),
                }
            }
            "eth_sendRawTransaction" => {
                let raw = arg(0).as_str().and_then(unhex).ok_or("raw bytes")?;
                let t = decode_1559(&raw)?;
                let have = Self::account(&self.head, &t.sender);
                if t.nonce != have.nonce {
                    return Err(format!("nonce {} is not the sender's next ({})", t.nonce, have.nonce));
                }
                if t.max_fee < u128::from(BASE_FEE) {
                    return Err("max fee per gas below the base fee".into());
                }
                let price = t.max_fee.min(u128::from(BASE_FEE) + t.tip);
                let hash = keccak(&raw);
                let env = Self::tx_env(&t.sender, t.nonce, t.gas, t.max_fee, Some(t.tip), t.to.as_ref(), t.value, &t.data);
                self.mine(hash, env, price)?;
                Ok(json!(hex0x(&hash)))
            }
            "eth_sendTransaction" => {
                let t = arg(0);
                let from = t.get("from").and_then(addr_of).ok_or("from")?;
                if from != self.funder {
                    return Err("only the prefunded account is unlocked".into());
                }
                let to = t.get("to").and_then(addr_of);
                let value = t.get("value").and_then(qty).unwrap_or(0);
                let data = t.get("data").or_else(|| t.get("input")).and_then(Value::as_str).and_then(unhex).unwrap_or_default();
                let nonce = Self::account(&self.head, &from).nonce;
                self.sends += 1;
                let hash = keccak(format!("eth-sim unlocked send {}", self.sends).as_bytes());
                let price = u128::from(BASE_FEE) + TIP;
                let env = Self::tx_env(&from, nonce, 1_000_000, price, Some(TIP), to.as_ref(), value, &data);
                self.mine(hash, env, price)?;
                Ok(json!(hex0x(&hash)))
            }
            "eth_getTransactionReceipt" => {
                let h: [u8; 32] = arg(0).as_str().and_then(unhex).and_then(|b| b.try_into().ok()).ok_or("a hash")?;
                Ok(self.receipts.get(&h).map_or(Value::Null, |r| {
                    json!({
                        "transactionHash": hex0x(&h),
                        "from": hex0x(r.sender.as_slice()),
                        "to": r.recipient.map(|a| hex0x(a.as_slice())),
                        "blockHash": self.block_json(r.block)["hash"],
                        "status": if r.success { "0x1" } else { "0x0" },
                        "blockNumber": format!("0x{:x}", r.block),
                        "gasUsed": format!("0x{:x}", r.gas_used),
                        "effectiveGasPrice": format!("0x{:x}", r.price),
                    })
                }))
            }
            "anvil_mine" | "evm_mine" => {
                let n = u64::try_from(arg(0).as_str().map_or(Some(1), |_| qty(&arg(0))).unwrap_or(1)).unwrap_or(1).max(1);
                self.number += n;
                Ok(Value::Null)
            }
            "anvil_setBalance" => {
                let a = addr_of(&arg(0)).ok_or("an address")?;
                let wei = qty(&arg(1)).ok_or("a balance")?;
                // only the balance changes: the nonce, the code hash and the storage stay
                let mut info = Self::account(&self.head, &a);
                info.balance = U256::from(wei);
                self.head.insert_account_info(raddr(&a), info);
                self.number += 1;
                self.states.push((self.number, self.head.clone()));
                Ok(Value::Bool(true))
            }
            other => Err(format!("the simulated Ethereum does not serve {other}")),
        }
    }
}

/// A loopback JSON-RPC endpoint serving one simulated chain, stopped on drop. Shared by every simulated foreign chain (`sol_sim`
/// too): one request a connection, `Connection: close`, a batch answered item by item.
pub struct SimServer {
    pub url: String,
    stop: Arc<AtomicBool>,
    port: u16,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for SimServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        drop(TcpStream::connect(("127.0.0.1", self.port)));
        if let Some(t) = self.thread.take() {
            drop(t.join());
        }
    }
}

fn read_body(stream: &TcpStream) -> Option<Vec<u8>> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;
    let mut r = BufReader::new(stream.try_clone().ok()?);
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().ok()?;
        }
    }
    let mut body = vec![0u8; len.min(16 << 20)];
    r.read_exact(&mut body).ok()?;
    Some(body)
}

impl SimServer {
    /// Serve `handle(method, params)` on a free loopback port.
    pub fn serve<F>(handle: F) -> SimServer
    where
        F: FnMut(&str, &Value) -> Result<Value, String> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port for a simulated chain");
        Self::serve_listener(listener, handle)
    }

    /// Serve on the address a program was told to listen on (a wallet starts its own light client at a port it chose).
    pub fn serve_at<F>(addr: &str, handle: F) -> Result<SimServer, String>
    where
        F: FnMut(&str, &Value) -> Result<Value, String> + Send + 'static,
    {
        let listener = TcpListener::bind(addr).map_err(|e| format!("{addr}: {e}"))?;
        Ok(Self::serve_listener(listener, handle))
    }

    fn serve_listener<F>(listener: TcpListener, mut handle: F) -> SimServer
    where
        F: FnMut(&str, &Value) -> Result<Value, String> + Send + 'static,
    {
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if s.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut conn) = conn else { continue };
                let Some(body) = read_body(&conn) else { continue };
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let mut one = |r: &Value| -> Value {
                    match handle(r["method"].as_str().unwrap_or(""), &r["params"]) {
                        Ok(v) => json!({ "jsonrpc": "2.0", "id": r["id"], "result": v }),
                        Err(e) => json!({ "jsonrpc": "2.0", "id": r["id"], "error": { "code": -32000, "message": e } }),
                    }
                };
                let out = match &req {
                    Value::Array(batch) => Value::Array(batch.iter().map(&mut one).collect()),
                    r => one(r),
                };
                let text = out.to_string();
                let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", text.len());
                drop(conn.write_all(head.as_bytes()).and_then(|()| conn.write_all(text.as_bytes())));
            }
        });
        SimServer { url: format!("http://127.0.0.1:{port}"), stop, port, thread: Some(thread) }
    }
}

/// The served Ethereum.
pub struct EthSim {
    pub url: String,
    pub chain: Arc<Mutex<EthChain>>,
    _server: SimServer,
}

impl EthSim {
    /// Serve a fresh chain on a free loopback port. The funder's key is derived from `seed` (a test value).
    #[must_use]
    pub fn start(seed: u64) -> EthSim {
        let secret = keccak(format!("eth-sim funder {seed}").as_bytes());
        let funder = crate::eth_vault::address_of_secret(&secret).unwrap_or([0x11; 20]);
        let chain = Arc::new(Mutex::new(EthChain::new(funder)));
        let c = chain.clone();
        let server = SimServer::serve(move |m, p| c.lock().unwrap_or_else(|e| e.into_inner()).handle(m, p));
        EthSim { url: server.url.clone(), chain, _server: server }
    }
}

#[cfg(test)]
mod eth_sim_tests {
    use super::*;
    use crate::eth_tx::Tx1559;

    fn rpc(c: &mut EthChain, m: &str, p: Value) -> Result<Value, String> {
        c.handle(m, &p)
    }

    #[test]
    fn eth_sim_serves_the_proxy_a_create2_deployment_and_a_signed_transfer_as_anvil_does() {
        let secret = keccak(b"eth-sim test sender");
        let sender = crate::eth_vault::address_of_secret(&secret).expect("a key");
        let mut c = EthChain::new([0x22; 20]);
        // the proxy's code is the one the node checks before it deploys
        let code = unhex(rpc(&mut c, "eth_getCode", json!([hex0x(&crate::eth_vault::CREATE2_PROXY), "latest"])).unwrap().as_str().unwrap()).unwrap();
        assert_eq!(keccak(&code), crate::eth_vault::CREATE2_PROXY_CODE_HASH, "⛔ the simulated proxy is not the one the node names");
        rpc(&mut c, "eth_sendTransaction", json!([{ "from": hex0x(&[0x22; 20]), "to": hex0x(&sender), "value": "0xde0b6b3a7640000" }])).expect("the funder pays");
        // a signed CREATE2 deployment of a tiny contract (runtime `0x00`) through the proxy lands where the node derives it
        let init = unhex("6001600c60003960016000f300").unwrap(); // CODECOPY(0, 12, 1); RETURN(0, 1): the runtime is the one byte 0x00
        let salt = [7u8; 32];
        let mut data = salt.to_vec();
        data.extend_from_slice(&init);
        let tx = Tx1559 { chain_id: CHAIN_ID, nonce: 0, max_priority_fee_per_gas: TIP, max_fee_per_gas: 3 * u128::from(BASE_FEE), gas_limit: 200_000, to: Some(crate::eth_vault::CREATE2_PROXY), value: 0, data };
        let raw = tx.sign(&secret).expect("signed");
        let h = rpc(&mut c, "eth_sendRawTransaction", json!([hex0x(&raw)])).expect("mined");
        assert_eq!(h, json!(hex0x(&crate::eth_tx::tx_hash(&raw))), "⛔ the hash is not keccak of the raw bytes");
        let r = rpc(&mut c, "eth_getTransactionReceipt", json!([h])).unwrap();
        assert_eq!(r["status"], "0x1", "⛔ the deployment failed: {r}");
        assert_eq!(r["from"], hex0x(&sender));
        assert_eq!(r["to"], hex0x(&crate::eth_vault::CREATE2_PROXY));
        assert_eq!(r["blockHash"], rpc(&mut c, "eth_getBlockByNumber", json!([r["blockNumber"], false])).unwrap()["hash"]);
        let at = crate::eth_vault::create2_address(&crate::eth_vault::CREATE2_PROXY, &salt, &keccak(&init));
        let deployed = rpc(&mut c, "eth_getCode", json!([hex0x(&at), "latest"])).unwrap();
        assert_ne!(deployed, json!("0x"), "⛔ nothing was deployed at the CREATE2 address");
        // finalized lags 64 blocks: the code is not finalized until anvil_mine passes the lag
        assert_eq!(rpc(&mut c, "eth_getCode", json!([hex0x(&at), "finalized"])).unwrap(), json!("0x"));
        rpc(&mut c, "anvil_mine", json!(["0x46"])).unwrap();
        assert_eq!(rpc(&mut c, "eth_getCode", json!([hex0x(&at), "finalized"])).unwrap(), deployed);
        // a forged signature names another sender, who has no ether: refused, nothing moves
        let mut forged = raw.clone();
        let n = forged.len();
        forged[n - 1] ^= 1;
        assert!(rpc(&mut c, "eth_sendRawTransaction", json!([hex0x(&forged)])).is_err(), "⛔ a forged transaction was mined");
        // a replay is refused by the nonce
        assert!(rpc(&mut c, "eth_sendRawTransaction", json!([hex0x(&raw)])).is_err(), "⛔ a replayed transaction was mined twice");
    }

    #[test]
    fn eth_sim_answers_over_loopback_json_rpc() {
        let sim = EthSim::start(1);
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(5)).build();
        let v: Value = agent.post(&sim.url).send_json(json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": [] })).unwrap().into_json().unwrap();
        assert_eq!(v["result"], json!("0x7a69"));
    }
}
