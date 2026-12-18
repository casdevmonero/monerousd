// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ ZEC-SIM — THE SIMULATED ZCASH a netsim test runs instead of a real `zebrad` and real `zec-light` processes (lane speed5-tests,
//! 2026-12-11; user that day: "should have all real work replaced in the entire ecosystem"). MEASURED why: run 63543c8c6's load
//! peaked at 119.6 on 10 cores with a regtest zebrad holding 2.8 GB, and each zec-light builds Halo 2 proofs for every send.
//!
//! THE SEAM is zec-light's own JSON-RPC (BORROWED: `harness::xmr_holding_rpc` doubles monero-wallet-rpc the same way). Every party
//! reaches Zcash only through a zec-light: the wallet starts one from `MONEROUSD_ZEC_LIGHT_BIN` on a loopback port of its choosing,
//! and a custodian node reads its vault view at `MONEROUSD_ZEC_LIGHT_URL`. Here each of those is a SESSION of one in-process chain:
//! the wallet's program is a forwarder ([`ZecSim::light_bin`]) that asks this chain to serve the port it was told to listen on; a
//! node's view is a session URL. Each session answers zec-light's methods with zec-light's answer shapes (`init`, `address`, `sync`,
//! `balance`, `quote`, `send`, `send_reviewed`, `vault_address`, `vault_init`, `vault_sync`, `vault_received`, `vault_quote`, `vault_pczt`,
//! `vault_inspect`, `vault_tx`, `vault_finish`, `vault_tagged`), and the chain answers the zebrad calls the harness made (`generate`,
//! `getblockchaininfo`, `getblockcount`).
//!
//! WHAT IS REAL. A vault payout is signed by the custodians' FROST RedPallas exactly as on Zcash: each spend carries a fresh
//! randomizer `alpha`, its `rk = ak + [alpha]G` (`frost_zec::rk_bytes`), and `vault_finish` refuses a signature Zcash's own
//! spend-auth verifier (`reddsa`'s Orchard `SpendAuth`) refuses under that `rk` over the payout's sighash. A note is spent once,
//! confirmations are counted from the tip as zec-light counts them (10 for a received note, 3 for the sender's own change), fees are
//! ZIP 317's (5,000 zatoshis a logical action, at least two), and nothing is mined until something mines (the harness's `generate`).
//! WHAT IS NOT: no Orchard note encryption, no commitment tree, no Halo 2 proof, no network; an address is `uregtest1` and hex.
//! The Orchard-specific code of zec-light is held by its own tests (`monerousd-zec-light`), never by this double.
//!
//! TEST-ONLY (`harness`). AI RESISTANT: (b) a test instrument. Held by `zec_sim_tests`.
// CLASSICAL-CRYPTO-EXEMPT: the whole module is a test double of the FOREIGN Zcash chain, whose spend signature is its own RedPallas

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use reddsa_frost::frost::redpallas as frost;
use serde_json::{json, Value};

use super::eth_sim::SimServer;

/// zec-light's confirmations for a received note (`zec_watch::CONFIRMATIONS`).
const DEEP_RECEIVED: u64 = crate::zec_watch::CONFIRMATIONS;
/// zec-light's confirmations for the sender's own change.
const DEEP_CHANGE: u64 = 3;
/// ZIP 317's marginal fee.
const MARGINAL: u64 = 5_000;

fn h32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD zec-sim v1");
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    *h.finalize().as_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

fn unhex32(v: &Value) -> Result<[u8; 32], String> {
    v.as_str().and_then(unhex).and_then(|b| b.try_into().ok()).ok_or_else(|| "a 32-byte hex value".to_string())
}

fn zip317(spends: usize, outputs: usize) -> u64 {
    MARGINAL * spends.max(outputs).max(2) as u64
}

/// The vault's RedPallas group key from its `ak`.
fn vault_vk(ak: &[u8; 32]) -> Option<frost::VerifyingKey> {
    frost::VerifyingKey::deserialize(&ak[..]).ok()
}

/// Zcash's own spend-auth check: `sig` over `msg` under `rk`.
fn zcash_accepts(rk: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(sig) = <[u8; 64]>::try_from(sig) else { return false };
    let Ok(vk) = reddsa_frost::VerificationKey::<reddsa_frost::orchard::SpendAuth>::try_from(*rk) else { return false };
    vk.verify(msg, &reddsa_frost::Signature::<reddsa_frost::orchard::SpendAuth>::from(sig)).is_ok()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Owner {
    /// a person's wallet: its account key (a hash of its seed)
    Wallet([u8; 32]),
    /// a vault: a hash of (ak, vault seed)
    Vault([u8; 32]),
}

#[derive(Clone, Debug)]
struct Note {
    owner: Owner,
    diversifier: [u8; 11],
    zat: u64,
    txid: [u8; 32],
    /// made by a transaction this note's owner sent (change: 3 deep, not 10)
    change: bool,
    // The test observer must tie every debit to the transaction it measures.
    spent_by: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
struct Pending {
    outputs: Vec<(String, u64, bool)>,
    sender: Owner,
    /// ⭐ A-F359 v4 — the last height the transaction may be mined at, as Zcash's consensus holds it (0: none)
    expiry: u64,
}

/// ⭐ A-F359 v4 — how many blocks past the tip a PCZT built now may still be mined: zcash_primitives' default expiry delta, the one
/// zec-light's builder sets
const EXPIRY_DELTA: u64 = 40;

/// A vault payout awaiting its signatures: what `vault_pczt` returns as its bytes (hex of this JSON).
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct SimPczt {
    vault: [u8; 32],
    ak: [u8; 32],
    /// `(note index, alpha)`
    spends: Vec<(usize, [u8; 32])>,
    /// `(address, zat, own)`
    outputs: Vec<(String, u64, bool)>,
    fee: u64,
    nonce: u64,
    /// A-F319 v13: the payout output's memo (512 bytes, hex), as the vault's outgoing key recovers it
    #[serde(default)]
    memo: Option<String>,
    /// ⭐ A-F339 v4 ZEC: the change output's memo (512 bytes, hex): a payout's naming of a replaced key (`zec_payout::naming_memo`)
    #[serde(default)]
    change_memo: Option<String>,
    /// ⭐ A-F359 v4: the last height the transaction may be mined at (zec-light's `expiry_height`, from the PCZT's effects)
    #[serde(default)]
    expiry: u64,
}

impl SimPczt {
    fn sighash(&self) -> [u8; 32] {
        h32(&[b"sighash", &serde_json::to_vec(self).unwrap_or_default()])
    }

    /// ⭐ A-F359 v4 — the id the mined transaction carries, known from the PCZT before any signature (ZIP 244 keeps authorizing data out
    /// of a txid; zec-light's `vault_inspect` reports it): one PCZT, one txid, whoever hands it to Zcash
    fn txid(&self) -> [u8; 32] {
        h32(&[b"txid", b"pczt", &self.nonce.to_le_bytes()])
    }
}

/// The chain every session reads and writes.
#[derive(Default)]
pub struct ZecChain {
    tip: u64,
    notes: Vec<Note>,
    /// txid → its mined height, `None` while in the mempool
    txs: BTreeMap<[u8; 32], Option<u64>>,
    mempool: Vec<([u8; 32], Pending)>,
    /// address → (owner, diversifier)
    addresses: BTreeMap<String, (Owner, [u8; 11])>,
    sends: u64,
    /// A-F319 v13: each vault payout's memo (512 bytes, hex) and its txid, as zec-light's store holds them once `vault_sync`
    /// completed the vault's sends (`vault_tagged`)
    sent_memos: Vec<(String, [u8; 32])>,
    /// A-F319 v13 (Codex REVIEW c15bb5aaae88ebeb): each height's block time (ms) once a clock is set ([`ZecChain::set_clock`]); a
    /// height with none is later than any view's birth, so a view is then born at the first block (its whole history)
    times: BTreeMap<u64, u64>,
    clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    /// the most blocks one `vault_sync` scans (0: to the tip, as zec-light's `sync::run` does)
    scan_step: u64,
    /// A-F334: each vault send's fee and Orchard-family action count, as its raw transaction shows them (`vault_moved`)
    fees: BTreeMap<[u8; 32], (u64, u64)>,
    /// ⭐ A-F339 v4 ZEC: each vault payout's change memo (512 bytes, hex) and its txid, read back by the paying key's own view
    change_memos: Vec<(String, [u8; 32])>,
}

/// zec-light's `ENHANCE_MAX`: the sends one `vault_sync` completes.
const ENHANCE_MAX: usize = 64;

/// ⭐ A-F339 v4 ZEC (Codex's review of 70804d90d) — zec-light's `sends_page`, the same rule: of `rows` (the sends after the cursor
/// `at`, through the scanned height, ordered by height then txid, at most `most + 1`, each `(height, txid, whole)`), how many lead the
/// page (at most `most`, ending before the first send not completed), and the next page's cursor: the page's last send when it
/// stopped early (`at` when it lists none), else the end of the scanned height.
fn sends_page(rows: &[(u64, [u8; 32], bool)], most: usize, at: (u64, Option<[u8; 32]>), scanned: Option<u64>) -> (usize, (u64, Option<[u8; 32]>)) {
    let n = rows.iter().take(most).take_while(|(_, _, whole)| *whole).count();
    if n < rows.len() {
        return (n, n.checked_sub(1).map_or(at, |last| (rows[last].0, Some(rows[last].1))));
    }
    (n, scanned.filter(|s| *s >= at.0).map_or(at, |s| (s, None)))
}

/// A memo as zec-light stores it: the bytes given, zero-padded to Zcash's 512 (hex, lower case).
fn memo_512(h: &str) -> Option<String> {
    let mut b = unhex(h)?;
    (b.len() <= 512).then(|| {
        b.resize(512, 0);
        hex(&b)
    })
}

impl ZecChain {
    /// The one spelling of `owner`'s address at `div` (what zec-light's unified address of the receiver is here).
    fn address_text(owner: Owner, div: [u8; 11]) -> String {
        let (Owner::Wallet(key) | Owner::Vault(key)) = owner;
        format!("uregtest1{}{}", hex(&div), hex(&key))
    }

    fn address_of(&mut self, owner: Owner, div: [u8; 11]) -> String {
        let a = Self::address_text(owner, div);
        self.addresses.insert(a.clone(), (owner, div));
        a
    }

    fn mined_at(&self, n: &Note) -> Option<u64> {
        self.txs.get(&n.txid).copied().flatten()
    }

    fn spendable(&self, i: usize, owner: Owner) -> bool {
        let n = &self.notes[i];
        let deep = if n.change { DEEP_CHANGE } else { DEEP_RECEIVED };
        n.owner == owner && n.spent_by.is_none() && self.mined_at(n).is_some_and(|h| self.tip.saturating_sub(h) + 1 >= deep)
    }

    /// The fewest of `owner`'s spendable notes (largest first) that cover `need`, or `None`.
    fn select(&self, owner: Owner, need: u64) -> Option<Vec<usize>> {
        let mut mine: Vec<usize> = (0..self.notes.len()).filter(|i| self.spendable(*i, owner)).collect();
        mine.sort_by_key(|i| std::cmp::Reverse(self.notes[*i].zat));
        let mut got = 0u64;
        let mut out = Vec::new();
        for i in mine {
            if got >= need {
                break;
            }
            got = got.checked_add(self.notes[i].zat)?;
            out.push(i);
        }
        (got >= need).then_some(out)
    }

    /// The fee and the notes of a payment of `zat` from `owner` (one output and the change). The fee grows with the notes picked,
    /// and the notes with the fee: iterated until both stand (at most once per note the owner holds, since each pass adds notes).
    fn propose(&self, owner: Owner, zat: u64) -> Result<(u64, Vec<usize>), String> {
        let mut fee = zip317(1, 2);
        for _ in 0..=self.notes.len() {
            let need = zat.checked_add(fee).ok_or("overflow")?;
            let picked = self.select(owner, need).ok_or_else(|| format!("insufficient spendable funds for {zat} zatoshis and a {fee} fee"))?;
            let f = zip317(picked.len(), 2);
            if f == fee {
                return Ok((fee, picked));
            }
            fee = f;
        }
        Err("the fee did not settle".into())
    }

    /// ⭐ A-F334 — zec-light's `propose_sweep` selection: the notes of vault `k` its view `s` holds spendable (deep enough, and
    /// spent by no transaction that store knows of: one another custodian sent is unknown to it until it mines) worth more than
    /// `above` each, the largest first, at most `notes_max`; empty when their sum does not pay the fee and leave a zatoshi (the
    /// backend's `InsufficientFunds`), the fee of one output (`zip317`).
    fn sweep_pick(&self, s: &View, k: [u8; 32], above: u64, notes_max: usize) -> Vec<usize> {
        let mut mine: Vec<usize> = (0..self.notes.len())
            .filter(|i| {
                let n = &self.notes[*i];
                let deep = if n.change { DEEP_CHANGE } else { DEEP_RECEIVED };
                n.owner == Owner::Vault(k)
                    && n.zat > above
                    && self.seen_at(s, k, &n.txid).is_some()
                    && self.mined_at(n).is_some_and(|h| self.tip.saturating_sub(h) + 1 >= deep)
                    && n.spent_by.is_none_or(|t| !s.own.contains(&t) && self.seen_at(s, k, &t).is_none())
            })
            .collect();
        mine.sort_by_key(|i| std::cmp::Reverse(self.notes[*i].zat));
        mine.truncate(notes_max);
        let total: u64 = mine.iter().map(|i| self.notes[*i].zat).sum();
        if total <= zip317(mine.len(), 1) {
            mine.clear();
        }
        mine
    }

    /// Put a transaction in the mempool: its spends are spent at once (no double spend from the pool), its outputs land at mining.
    /// A transaction into the mempool: a wallet's send gets the next id; a vault's PCZT its own (`fixed`: refused once Zcash knows it)
    /// and its expiry (refused past it: Zcash takes no transaction whose expiry height is below the next block)
    fn submit(&mut self, sender: Owner, spends: &[usize], outputs: Vec<(String, u64, bool)>, fixed: Option<([u8; 32], u64)>) -> Result<[u8; 32], String> {
        if let Some((id, expiry)) = fixed {
            if self.txs.contains_key(&id) {
                return Err("Zcash already holds this transaction".into());
            }
            if expiry > 0 && expiry < self.tip + 1 {
                return Err("the transaction is past its expiry height".into());
            }
        }
        for (to, _, _) in &outputs {
            if !to.starts_with("uregtest1") || unhex(&to["uregtest1".len()..]).is_none() {
                return Err(format!("{to} is not a Zcash unified address with an Orchard receiver"));
            }
        }
        if spends.iter().any(|i| self.notes.get(*i).is_none_or(|n| n.spent_by.is_some() || n.owner != sender)) {
            return Err("a note is already spent, or is not the sender's".into());
        }
        self.sends += 1;
        let txid = fixed.map_or_else(|| h32(&[b"txid", &self.sends.to_le_bytes()]), |(id, _)| id);
        for i in spends {
            self.notes[*i].spent_by = Some(txid);
        }
        self.txs.insert(txid, None);
        self.mempool.push((txid, Pending { outputs, sender, expiry: fixed.map_or(0, |(_, e)| e) }));
        Ok(txid)
    }

    pub(super) fn generate(&mut self, n: u64) {
        let height = self.tip + 1;
        for (txid, p) in std::mem::take(&mut self.mempool) {
            // ⭐ A-F359 v4: a transaction past its expiry height is never mined; its notes are spendable again
            if p.expiry > 0 && p.expiry < height {
                self.notes.iter_mut().filter(|n| n.spent_by == Some(txid)).for_each(|n| n.spent_by = None);
                self.txs.remove(&txid);
                continue;
            }
            for (to, zat, _own) in p.outputs {
                let (owner, diversifier) = self.addresses.get(&to).copied().unwrap_or((Owner::Wallet([0; 32]), [0; 11]));
                self.notes.push(Note { owner, diversifier, zat, txid, change: owner == p.sender, spent_by: None });
            }
            self.txs.insert(txid, Some(height));
        }
        self.mine(n.max(1));
    }

    /// Raise the tip by `n` blocks, each stamped with the clock's time when one is set.
    fn mine(&mut self, n: u64) {
        let now = self.clock.as_ref().map(|c| c());
        for _ in 0..n {
            self.tip += 1;
            if let Some(t) = now {
                self.times.insert(self.tip, t);
            }
        }
    }

    /// A-F319 v13: block times from now on (ms; the simulated clock the node's chain reads), and the most blocks one `vault_sync`
    /// scans (0: to the tip)
    pub fn set_clock(&mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>, scan_step: u64) {
        self.clock = Some(clock);
        self.scan_step = scan_step;
    }

    /// zec-light's `birth_height_at`: the last height whose block time is at or before `ms` (the first block, 0, when none is)
    fn height_at(&self, ms: u64) -> u64 {
        self.times.iter().filter(|(h, t)| **h <= self.tip && **t <= ms).map(|(h, _)| *h).max().unwrap_or(0)
    }

    /// A-F319 v13 — the height a vault view (`s`, of vault `k`) shows transaction `t` mined at, as zec-light's store would: its own
    /// payout (stored at `vault_finish`), or one compact scanning found, a note to the vault or a spend of a note it already knew
    /// (none received before the view's birth), and only once its scan reached the block. `None` otherwise.
    fn seen_at(&self, s: &View, k: [u8; 32], t: &[u8; 32]) -> Option<u64> {
        let h = self.txs.get(t).copied().flatten()?;
        let mine = |n: &&Note| n.owner == Owner::Vault(k);
        let to_vault = self.notes.iter().filter(mine).any(|n| n.txid == *t);
        let spends: Vec<&Note> = self.notes.iter().filter(mine).filter(|n| n.spent_by == Some(*t)).collect();
        let found = to_vault || (!spends.is_empty() && spends.iter().all(|n| self.mined_at(n).is_some_and(|m| m >= s.birth)));
        (h >= s.birth && h <= s.scanned && (s.own.contains(t) || found)).then_some(h)
    }

    /// Credit `zat` to `address` in a mined coinbase (the harness's funder).
    pub fn coinbase(&mut self, address: &str, zat: u64) {
        let (owner, diversifier) = self.addresses.get(address).copied().unwrap_or((Owner::Wallet([0; 32]), [0; 11]));
        self.sends += 1;
        let txid = h32(&[b"coinbase", &self.sends.to_le_bytes()]);
        self.mine(1);
        self.txs.insert(txid, Some(self.tip));
        self.notes.push(Note { owner, diversifier, zat, txid, change: false, spent_by: None });
    }

    fn balance(&self, owner: Owner) -> Value {
        let (mut spendable, mut arriving) = (0u64, 0u64);
        for (i, n) in self.notes.iter().enumerate() {
            if n.owner != owner || n.spent_by.is_some() {
                continue;
            }
            if self.spendable(i, owner) {
                spendable += n.zat;
            } else {
                arriving += n.zat;
            }
        }
        for (_, p) in &self.mempool {
            arriving += p.outputs.iter().filter(|(to, _, _)| self.addresses.get(to).is_some_and(|(o, _)| *o == owner)).map(|(_, z, _)| z).sum::<u64>();
        }
        json!({ "spendable_zat": spendable, "arriving_zat": arriving, "scanned_height": self.tip })
    }

    // The funded reserve journey uses a wallet with change. Verify the
    // distinct vault note and sender change on the simulated Zcash ledger.
    #[cfg(feature = "pins-harness")]
    pub(super) fn reserve_deposit(&self, to: &str, txid: [u8; 32], amount: u64, fee: u64) -> bool {
        let Some(input) = self.notes.iter().find(|n| n.spent_by == Some(txid)) else { return false };
        if !matches!(input.owner, Owner::Wallet(_))
            || !matches!(self.addresses.get(to), Some((Owner::Vault(_), _)))
            || self.fees.get(&txid).map(|v| v.0) != Some(fee) { return false; }
        self.wallet_payment(&Self::address_text(input.owner, [0; 11]), to, txid, amount, fee)
    }

    // Only a mined vault payment can attest the reserve sale. Read the
    // actual fee and inputs independently of the custodian's obligation.
    #[cfg(feature = "pins-harness")]
    pub(super) fn vault_sale(&self, sale: &crate::zec_payout::FinalSale) -> bool {
        let Some(&(fee, actions)) = self.fees.get(&sale.txid) else { return false };
        if self.txs.get(&sale.txid) != Some(&Some(sale.mined)) || fee > sale.fee_limit
            || actions < 2 || actions.checked_mul(MARGINAL) != Some(fee) { return false; }
        let Some(input) = self.notes.iter().find(|n| n.spent_by == Some(sale.txid)) else { return false };
        if !matches!(input.owner, Owner::Vault(_)) { return false; }
        let from = Self::address_text(input.owner, [0; 11]);
        self.wallet_payment(&from, &sale.recipient, sale.txid, sale.amount, fee)
    }

    /// The reviewed wallet journey has a distinct recipient and positive change.
    /// Read only the simulated ledger. An unrelated deposit of the same amount,
    /// or a sender whose change matured first, cannot supply this observation.
    pub(super) fn wallet_payment(&self, from: &str, to: &str, txid: [u8; 32], amount: u64, fee: u64) -> bool {
        let (Some(&(sender, sd)), Some(&(payee, pd))) = (self.addresses.get(from), self.addresses.get(to)) else { return false };
        if sender == payee || amount == 0 || fee == 0 { return false; }
        let debit = self.notes.iter().filter(|n| n.spent_by == Some(txid)).try_fold(0u64, |total, n| {
            if n.owner != sender { return None; }
            total.checked_add(n.zat)
        });
        let Some(change) = debit.and_then(|n| n.checked_sub(amount)).and_then(|n| n.checked_sub(fee)) else { return false };
        // The simulated vault always emits a change output, even at zero.
        if change == 0 && !matches!(sender, Owner::Vault(_)) { return false; }
        let (mut received, mut returned) = (false, false);
        for (i, n) in self.notes.iter().enumerate().filter(|(_, n)| n.txid == txid) {
            if !self.spendable(i, n.owner) { return false; }
            if n.owner == payee && n.diversifier == pd && !n.change && n.zat == amount && !received {
                received = true;
            } else if n.owner == sender && n.diversifier == sd && n.change && n.zat == change && !returned {
                returned = true;
            } else {
                return false;
            }
        }
        received && returned
    }
}

/// One zec-light: a wallet (its account) or a vault view (its vault), both of the one chain.
#[derive(Default)]
struct Session {
    wallet: Option<[u8; 32]>,
    /// A-F319 v13 (Codex REVIEW 3482298e33b6d0cb) — one view per vault key (zec-light's `keyed` stores), by the vault's id
    views: BTreeMap<[u8; 32], View>,
}

/// A-F319 v13 — a vault key's view store: the height it was born at, the height its scan reached, the sends `vault_sync` completed
/// (their memos readable) and the payouts it finished itself.
#[derive(Default)]
struct View {
    birth: u64,
    scanned: u64,
    enhanced: std::collections::BTreeSet<[u8; 32]>,
    own: std::collections::BTreeSet<[u8; 32]>,
}

/// The view of the vault key a call names, and that vault's id; a key with no view answers as zec-light's `keyed` does.
fn view_for<'a>(s: &'a mut Session, p: &Value) -> Result<([u8; 32], &'a mut View), String> {
    let k = vault_key(p)?.0;
    s.views.get_mut(&k).map(|v| (k, v)).ok_or_else(|| "no Zcash account yet (init first)".to_string())
}

fn account_of(p: &Value) -> Result<[u8; 32], String> {
    let seed = p["seed_hex"].as_str().and_then(unhex).ok_or("a seed")?;
    Ok(h32(&[b"account", &seed]))
}

fn vault_key(v: &Value) -> Result<([u8; 32], [u8; 32]), String> {
    let ak = unhex32(&v["ak_hex"])?;
    let seed = unhex32(&v["vault_seed_hex"])?;
    vault_vk(&ak).ok_or("the ak is not a RedPallas key")?;
    Ok((h32(&[b"vault", &ak, &seed]), ak))
}

fn deposit_diversifier(tag: &[u8]) -> [u8; 11] {
    let h = h32(&[b"diversifier", tag]);
    let mut d = [0u8; 11];
    d.copy_from_slice(&h[..11]);
    d
}

/// A Pallas scalar (top two bits clear: below 2^254, under the Pallas group order), fresh for each spend.
fn alpha_for(nonce: u64, i: usize) -> [u8; 32] {
    let mut a = h32(&[b"alpha", &nonce.to_le_bytes(), &(i as u64).to_le_bytes()]);
    a[31] &= 0x3f;
    a
}

/// zec-light's `vault_inspect` view of a payout: one action a spend (to be signed), the outputs after them.
fn view_of(p: &SimPczt) -> Result<Value, String> {
    let vk = vault_vk(&p.ak).ok_or("the vault key")?;
    let mut actions = Vec::new();
    for (i, (_, alpha)) in p.spends.iter().enumerate() {
        let rk = crate::frost_zec::rk_bytes(&vk, alpha).ok_or("rk")?;
        actions.push(json!({ "index": i, "pool": "orchard", "pool_index": i, "alpha_hex": hex(alpha), "rk_hex": hex(&rk), "to": "", "own": true, "zat": 0, "spend_zat": 0, "needs_sig": true }));
    }
    for (j, (to, zat, own)) in p.outputs.iter().enumerate() {
        let i = p.spends.len() + j;
        let memo = if *own { p.change_memo.clone() } else { p.memo.clone() };
        actions.push(json!({ "index": i, "pool": "orchard", "pool_index": i, "alpha_hex": Value::Null, "rk_hex": "", "to": to, "own": own, "zat": zat, "spend_zat": 0, "needs_sig": false, "memo_hex": memo }));
    }
    // ⭐ A-F359 v4: and, as zec-light's `pczt_view` reports them from the PCZT's effects, the txid and the expiry height
    Ok(json!({ "sighash_hex": hex(&p.sighash()), "actions": actions, "fee_zat": p.fee, "txid": hex(&p.txid()), "expiry_height": p.expiry }))
}

fn pczt_of(v: &Value) -> Result<SimPczt, String> {
    let b = v["pczt_hex"].as_str().and_then(unhex).ok_or("no pczt")?;
    serde_json::from_slice(&b).map_err(|_| "not a payout of this vault view".to_string())
}

fn handle(chain: &Mutex<ZecChain>, s: &mut Session, method: &str, p: &Value) -> Result<Value, String> {
    let mut c = chain.lock().unwrap_or_else(|e| e.into_inner());
    let wallet = |s: &Session| s.wallet.map(Owner::Wallet).ok_or_else(|| "no account yet: call init".to_string());
    match method {
        "ping" => Ok(json!("pong")),
        "init" => {
            let acct = account_of(p)?;
            s.wallet = Some(acct);
            Ok(json!({ "address": c.address_of(Owner::Wallet(acct), [0; 11]) }))
        }
        "address" => {
            let o = wallet(s)?;
            Ok(json!({ "address": c.address_of(o, [0; 11]) }))
        }
        "sync" => Ok(json!({ "tip": c.tip })),
        // zec-light's `vault_sync`: the view's scan raised toward the tip (all of it, or `scan_step` blocks), then up to ENHANCE_MAX
        // of the vault's sends it found completed (their memos then readable by `vault_tagged`)
        "vault_sync" => {
            let (k, s) = view_for(s, p)?;
            s.scanned = if c.scan_step == 0 { c.tip } else { c.tip.min(s.scanned.saturating_add(c.scan_step)) };
            let todo: Vec<[u8; 32]> = c.sent_memos.iter().map(|(_, t)| *t).filter(|t| !s.enhanced.contains(t) && c.seen_at(s, k, t).is_some()).take(ENHANCE_MAX).collect();
            let enhanced = todo.len();
            s.enhanced.extend(todo);
            Ok(json!({ "tip": c.tip, "enhanced": enhanced }))
        }
        "balance" => Ok(c.balance(wallet(s)?)),
        "quote" => Ok(json!({ "fee_zat": c.propose(wallet(s)?, p["zat"].as_u64().ok_or("zat")?)?.0 })),
        "send" | "send_reviewed" => {
            let o = wallet(s)?;
            if Owner::Wallet(account_of(p)?) != o {
                return Err("the seed is not this wallet's".into());
            }
            let zat = p["zat"].as_u64().ok_or("zat")?;
            let to = p["to"].as_str().ok_or("to")?.to_string();
            let (fee, picked) = c.propose(o, zat)?;
            if method == "send_reviewed" && (zat == 0 || p["fee_zat"].as_u64() != Some(fee)) {
                return Err("Review the Zcash amount and current network fee again.".into());
            }
            let total: u64 = picked.iter().map(|i| c.notes[*i].zat).sum();
            let change = total - zat - fee;
            let me = c.address_of(o, [0; 11]);
            let mut outs = vec![(to, zat, false)];
            if change > 0 {
                outs.push((me, change, true));
            }
            let n_outs = outs.len();
            let txid = c.submit(o, &picked, outs, None)?;
            // every transaction's fee and actions are in its raw bytes (zec-light's `vault_moved` reads anyone's), and a wallet may
            // write any memo to its recipient (A-F334 v2: a stranger may send the hand-over's public memo to a deposit address)
            c.fees.insert(txid, (fee, picked.len().max(n_outs).max(2) as u64));
            if let Some(m) = p["memo_hex"].as_str() {
                c.sent_memos.push((memo_512(m).ok_or("the memo does not fit a Zcash memo")?, txid));
            }
            Ok(json!({ "txids": [hex(&txid)], "fee_zat": fee, "sent_zat": zat }))
        }
        "vault_address" => {
            let (k, _) = vault_key(p)?;
            let tag = p["tag_hex"].as_str().and_then(unhex).ok_or("a tag")?;
            let d = deposit_diversifier(&tag);
            Ok(json!({ "address": c.address_of(Owner::Vault(k), d), "diversifier_hex": hex(&d) }))
        }
        // zec-light's `vault_init`: the key's own view made once, born at the last block at or before `birth_ms` (else the tip); a
        // view of that key born later than that is made again (its store set aside); every other key's view is left as it is
        "vault_init" => {
            let k = vault_key(p)?.0;
            let want = p["birth_ms"].as_u64().map(|ms| c.height_at(ms));
            let fresh = s.views.get(&k).is_none_or(|v| want.is_some_and(|w| w < v.birth));
            if fresh {
                let birth = want.unwrap_or(c.tip);
                s.views.insert(k, View { birth, scanned: birth.saturating_sub(1), ..View::default() });
            }
            Ok(json!({ "ready": true, "birth_height": s.views.get(&k).map_or(0, |v| v.birth) }))
        }
        "vault_received" => {
            let (k, s) = view_for(s, p)?;
            let rows: Vec<Value> = c
                .notes
                .iter()
                .filter(|n| n.owner == Owner::Vault(k) && !n.change && (c.mined_at(n).is_none() || c.seen_at(s, k, &n.txid).is_some()))
                // ⭐ A-F351: and, asked with `addresses: true`, the address each note was paid to, as zec-light names it
                // (`vault_address`'s spelling; unasked, `null`)
                .map(|n| {
                    let address = (p["addresses"].as_bool() == Some(true)).then(|| ZecChain::address_text(Owner::Vault(k), n.diversifier));
                    json!({ "diversifier_hex": hex(&n.diversifier), "address": address, "zat": n.zat, "mined_height": c.mined_at(n) })
                })
                .collect();
            Ok(json!({ "notes": rows }))
        }
        // zec-light's A-F319 `vault_balance`: the vault's unspent notes that are spendable, plus its own change still confirming, as
        // the view's store holds them at the height its scan reached (a note spent by its own payout or a spend it found is spent)
        "vault_balance" => {
            let (k, s) = view_for(s, p)?;
            let held = c
                .notes
                .iter()
                .filter(|n| n.owner == Owner::Vault(k) && c.seen_at(s, k, &n.txid).is_some())
                .filter(|n| n.spent_by.is_none_or(|t| !s.own.contains(&t) && c.seen_at(s, k, &t).is_none()))
                .filter(|n| {
                    let deep = if n.change { DEEP_CHANGE } else { DEEP_RECEIVED };
                    n.change || c.mined_at(n).is_some_and(|h| c.tip.saturating_sub(h) + 1 >= deep)
                })
                .fold(0u64, |t, n| t.saturating_add(n.zat));
            // A-F334 — zec-light's `spending_count`: the key's notes worth more than `above_zat` that a spend this store holds unmined
            // spends (its own send, stored at `vault_finish`; a spend another custodian sent is unknown to it until it mines)
            let above = p["above_zat"].as_u64().unwrap_or(0);
            let spending = c
                .notes
                .iter()
                .filter(|n| n.owner == Owner::Vault(k) && n.zat > above && c.seen_at(s, k, &n.txid).is_some())
                .filter(|n| n.spent_by.is_some_and(|t| s.own.contains(&t) && c.txs.get(&t).copied().flatten().is_none()))
                .count();
            // A-F334 — zec-light's `sweep_zat`: what the sweep `vault_pczt` would build now delivers (0: nothing worth moving)
            let sweep = match p["sweep_to"].as_str() {
                Some(_) => {
                    let picked = c.sweep_pick(s, k, above, p["notes_max"].as_u64().ok_or("notes_max")? as usize);
                    let total: u64 = picked.iter().map(|i| c.notes[*i].zat).sum();
                    Some(total.saturating_sub(zip317(picked.len(), 1)))
                }
                None => None,
            };
            Ok(json!({ "held_zat": held, "spending_count": spending, "sweep_zat": sweep, "scanned_height": s.scanned, "tip": c.tip }))
        }
        "vault_quote" => {
            view_for(s, p)?; // zec-light builds from the named key's own view (`keyed`)
            let (k, _) = vault_key(p)?;
            Ok(json!({ "fee_zat": c.propose(Owner::Vault(k), p["zat"].as_u64().ok_or("zat")?)?.0 }))
        }
        "vault_pczt" => {
            let (k, ak) = vault_key(p)?;
            let to = p["to"].as_str().ok_or("to")?.to_string();
            let (fee, picked, outputs) = if p["sweep"].as_bool() == Some(true) {
                // A-F334 — zec-light's sweep: the notes worth moving, whole to `to`, no change
                let (_, s) = view_for(s, p)?;
                let picked = c.sweep_pick(s, k, p["above_zat"].as_u64().ok_or("above_zat")?, p["notes_max"].as_u64().ok_or("notes_max")? as usize);
                if picked.is_empty() {
                    return Err("nothing under this key is worth moving".into());
                }
                let fee = zip317(picked.len(), 1);
                let total: u64 = picked.iter().map(|i| c.notes[*i].zat).sum();
                (fee, picked, vec![(to, total - fee, false)])
            } else {
                view_for(s, p)?;
                let zat = p["zat"].as_u64().ok_or("zat")?;
                let (fee, picked) = c.propose(Owner::Vault(k), zat)?;
                let total: u64 = picked.iter().map(|i| c.notes[*i].zat).sum();
                let change = total - zat - fee;
                let own = c.address_of(Owner::Vault(k), [0; 11]);
                (fee, picked, vec![(to, zat, false), (own, change, true)])
            };
            c.sends += 1;
            let nonce = c.sends;
            let memo = match p["memo_hex"].as_str() {
                Some(h) => Some(memo_512(h).ok_or("the memo does not fit a Zcash memo")?),
                None => None,
            };
            // ⭐ A-F339 v4 ZEC: zec-light's `change_memo_hex`, on the output back to the paying key: its change, or a zero-value output
            // when the notes spent sum to the release (Codex's review of 7f7053bc1; this simulator always lays that output)
            let change_memo = match p["change_memo_hex"].as_str() {
                Some(h) if outputs.iter().any(|(_, _, own)| *own) => Some(memo_512(h).ok_or("the change memo does not fit a Zcash memo")?),
                _ => None,
            };
            let pz = SimPczt { vault: k, ak, spends: picked.iter().enumerate().map(|(i, n)| (*n, alpha_for(nonce, i))).collect(), outputs, fee, nonce, memo, change_memo, expiry: c.tip + EXPIRY_DELTA };
            let mut out = view_of(&pz)?;
            out["pczt_hex"] = json!(hex(&serde_json::to_vec(&pz).map_err(|e| e.to_string())?));
            Ok(out)
        }
        "vault_inspect" => {
            let (k, _) = vault_key(p)?;
            let pz = pczt_of(p)?;
            if pz.vault != k {
                return Err("the spend to sign is not under the vault's key".into());
            }
            view_of(&pz)
        }
        "vault_finish" => {
            view_for(s, p)?;
            let pz = pczt_of(p)?;
            let vk = vault_vk(&pz.ak).ok_or("the vault key")?;
            let sighash = pz.sighash();
            for (i, (_, alpha)) in pz.spends.iter().enumerate() {
                let sig = p["sigs"]
                    .as_array()
                    .and_then(|a| a.iter().find(|x| x["index"].as_u64() == Some(i as u64)))
                    .and_then(|x| x["sig_hex"].as_str())
                    .and_then(unhex)
                    .ok_or_else(|| format!("no signature for action {i}"))?;
                let rk = crate::frost_zec::rk_bytes(&vk, alpha).ok_or("rk")?;
                if !zcash_accepts(&rk, &sighash, &sig) {
                    return Err(format!("the signature for action {i} does not verify under its rk"));
                }
            }
            let spends: Vec<usize> = pz.spends.iter().map(|(n, _)| *n).collect();
            let txid = c.submit(Owner::Vault(pz.vault), &spends, pz.outputs.clone(), Some((pz.txid(), pz.expiry)))?;
            // A-F334: the transaction's fee and its actions as its raw bytes show them (zec-light's `vault_moved`)
            c.fees.insert(txid, (pz.fee, spends.len().max(pz.outputs.len()).max(2) as u64));
            if let Some(m) = pz.memo {
                c.sent_memos.push((m, txid));
            }
            if let Some(m) = pz.change_memo {
                c.change_memos.push((m, txid));
            }
            if let Some(v) = s.views.get_mut(&pz.vault) {
                v.own.insert(txid); // zec-light stores the payout it finished (`extract_and_store_transaction_from_pczt`)
            }
            Ok(json!({ "txid": hex(&txid) }))
        }
        // zec-light's A-F319 v13 `vault_tagged`: the vault's mined sends whose output carries exactly this memo, among those this
        // view's store holds whole (its own payouts, or sends `vault_sync` completed). ⭐ A-F359 v4: SENDS only, as zec-light reads its
        // `sent_notes` (the outputs this key's own spends made): a note anyone sent TO the vault with that memo is never listed
        "vault_tagged" => {
            let (k, s) = view_for(s, p)?;
            let m = p["memo_hex"].as_str().and_then(memo_512).ok_or("the memo does not fit a Zcash memo")?;
            let sent_by_key = |t: &[u8; 32]| s.own.contains(t) || c.notes.iter().any(|n| n.owner == Owner::Vault(k) && n.spent_by == Some(*t));
            let found: Vec<Value> = c
                .sent_memos
                .iter()
                .filter(|(memo, t)| *memo == m && (s.own.contains(t) || s.enhanced.contains(t)) && sent_by_key(t))
                .filter_map(|(_, t)| Some(json!({ "txid": hex(t), "mined_height": c.seen_at(s, k, t)? })))
                .collect();
            Ok(json!({ "found": found, "tip": c.tip }))
        }
        "vault_tx" => {
            let (k, s) = view_for(s, p)?;
            let t = unhex32(&p["txid"])?;
            Ok(json!({ "mined_height": c.seen_at(s, k, &t), "tip": c.tip, "scanned_height": s.scanned }))
        }
        // A-F334 — zec-light's `vault_moved`: the transaction's mined height as this view saw it, its fee and actions once this
        // store holds it whole (its own send, or one `vault_sync` completed), and each note this key received in it
        "vault_moved" => {
            let (k, s) = view_for(s, p)?;
            let t = unhex32(&p["txid"])?;
            let mined = c.seen_at(s, k, &t);
            let whole = mined.is_some() && (s.own.contains(&t) || s.enhanced.contains(&t));
            let (fee, actions) = c.fees.get(&t).copied().filter(|_| whole).map_or((None, None), |(f, a)| (Some(f), Some(a)));
            let memo = c.sent_memos.iter().find(|(_, x)| *x == t).map(|(m, _)| m.clone()).filter(|_| whole);
            let received: Vec<Value> = c
                .notes
                .iter()
                .filter(|n| mined.is_some() && n.owner == Owner::Vault(k) && n.txid == t)
                .map(|n| json!({ "diversifier_hex": hex(&n.diversifier), "zat": n.zat, "memo_hex": if n.change { None } else { memo.clone() } }))
                .collect();
            Ok(json!({ "mined_height": mined, "tip": c.tip, "scanned_height": s.scanned, "fee_zat": fee, "actions": actions, "received": received }))
        }
        // ⭐ A-F334 v2 — zec-light's `vault_received_tagged`: the mined transactions in which this key's view received a note (not
        // its own change) carrying exactly this memo, once this store holds them whole (its own send, or one `vault_sync` completed)
        // ⭐ A-F339 v2 — by its first bytes (`memo_prefix_hex`): each note so received in a transaction mined above `above_height`,
        // with its whole memo, and how far this view scanned
        "vault_received_tagged" if p.get("memo_prefix_hex").is_some() => {
            let (k, s) = view_for(s, p)?;
            let prefix = p["memo_prefix_hex"].as_str().map(str::to_ascii_lowercase).filter(|x| !x.is_empty() && x.len() <= 1024).ok_or("a memo prefix is 1 to 512 bytes")?;
            let above = p["above_height"].as_u64().unwrap_or(0);
            // ⭐ A-F339 v4 ZEC: a note received as change of this key's own spend (its memo the change memo) is flagged `change`
            let received = c.sent_memos.iter().map(|(m, t)| (m, t, false)).chain(c.change_memos.iter().map(|(m, t)| (m, t, true)));
            let found: Vec<Value> = received
                .filter(|(memo, t, _)| memo.starts_with(&prefix) && (s.own.contains(*t) || s.enhanced.contains(*t)))
                .flat_map(|(memo, t, change)| c.notes.iter().filter(move |n| n.owner == Owner::Vault(k) && n.txid == *t && n.change == change).map(move |_| (memo, t, change)))
                .filter_map(|(memo, t, change)| Some((memo, t, change, c.seen_at(s, k, t)?)))
                .filter(|(_, _, _, h)| *h > above)
                .map(|(memo, t, change, h)| json!({ "txid": hex(t), "mined_height": h, "memo_hex": memo, "change": change }))
                .collect();
            Ok(json!({ "found": found, "tip": c.tip, "scanned_height": s.scanned }))
        }
        // ⭐ A-F339 v4 ZEC — zec-light's `vault_sends`: this key's own mined sends (a transaction that spent its notes) through the
        // scanned height, ordered by height then txid, after the cursor (`above_height`, and `after_txid_hex` at that height), at
        // most `sends_max`, each with the memo of the output it paid away (a payout's tag or a hand-over's); how far this view
        // scanned, and the next page's cursor (`read_to`, `read_to_txid_hex`). A send this store does not hold whole yet
        // (`vault_sync` completes it) ends the page before it. ⭐ (Codex's review of 70804d90d) zec-light's `sends_page` decides the
        // page and the cursor, the same rule here.
        "vault_sends" => {
            let (k, s) = view_for(s, p)?;
            let above = p["above_height"].as_u64().unwrap_or(0);
            let after = match p.get("after_txid_hex").filter(|a| !a.is_null()) {
                Some(a) => Some(unhex32(a).map_err(|_| "after_txid_hex is not a 32-byte txid")?),
                None => None,
            };
            let most = usize::try_from(p["sends_max"].as_u64().unwrap_or(64).clamp(1, 1024)).unwrap_or(64);
            let sent: std::collections::BTreeSet<[u8; 32]> = c.notes.iter().filter(|n| n.owner == Owner::Vault(k)).filter_map(|n| n.spent_by).collect();
            // `seen_at`: mined at or below this view's scanned height
            let mut seen: Vec<(u64, [u8; 32])> = sent
                .iter()
                .filter_map(|t| Some((c.seen_at(s, k, t)?, *t)))
                .filter(|(h, t)| *h > above || (*h == above && after.is_some_and(|a| *t > a)))
                .collect();
            seen.sort();
            seen.truncate(most + 1);
            let rows: Vec<(u64, [u8; 32], bool)> = seen.iter().map(|(h, t)| (*h, *t, s.own.contains(t) || s.enhanced.contains(t))).collect();
            let (n, (read_to, next)) = sends_page(&rows, most, (above, after), Some(s.scanned));
            let found: Vec<Value> = rows
                .iter()
                .take(n)
                .map(|(h, t, _)| json!({ "txid": hex(t), "mined_height": h, "memo_hex": c.sent_memos.iter().find(|(_, x)| x == t).map(|(m, _)| m.clone()) }))
                .collect();
            Ok(json!({ "found": found, "tip": c.tip, "scanned_height": s.scanned, "read_to": read_to, "read_to_txid_hex": next.map(|x| hex(&x)) }))
        }
        "vault_received_tagged" => {
            let (k, s) = view_for(s, p)?;
            let m = p["memo_hex"].as_str().and_then(memo_512).ok_or("the memo does not fit a Zcash memo")?;
            let found: Vec<Value> = c
                .sent_memos
                .iter()
                .filter(|(memo, t)| *memo == m && (s.own.contains(t) || s.enhanced.contains(t)))
                .filter(|(_, t)| c.notes.iter().any(|n| n.owner == Owner::Vault(k) && n.txid == *t && !n.change))
                .filter_map(|(_, t)| Some(json!({ "txid": hex(t), "mined_height": c.seen_at(s, k, t)? })))
                .collect();
            Ok(json!({ "found": found, "tip": c.tip }))
        }
        // zebrad's own calls (the harness mines)
        "generate" => {
            c.generate(p.get(0).and_then(Value::as_u64).unwrap_or(1));
            Ok(json!([]))
        }
        "getblockchaininfo" => Ok(json!({ "blocks": c.tip, "chain": "regtest" })),
        "getblockcount" => Ok(json!(c.tip)),
        other => Err(format!("unknown method {other}")),
    }
}

/// The served chain: one URL for zebrad's calls (and `sim_attach`), and a session server per zec-light.
pub struct ZecSim {
    pub url: String,
    pub chain: Arc<Mutex<ZecChain>>,
    sessions: Arc<Mutex<Vec<SimServer>>>,
    _server: SimServer,
    dir: std::path::PathBuf,
}

impl ZecSim {
    #[must_use]
    pub fn start(dir: &std::path::Path) -> ZecSim {
        let chain = Arc::new(Mutex::new(ZecChain::default()));
        let sessions: Arc<Mutex<Vec<SimServer>>> = Arc::new(Mutex::new(Vec::new()));
        // per wallet folder, its session (a wallet's light client restarted on its folder keeps its account)
        let by_dir: Arc<Mutex<BTreeMap<String, Arc<Mutex<Session>>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let (c, ss) = (chain.clone(), sessions.clone());
        let mut chain_session = Session::default();
        let server = SimServer::serve(move |m, p| {
            if m == "sim_attach" {
                let data = p["data"].as_str().ok_or("data")?.to_string();
                let listen = p["listen"].as_str().ok_or("listen")?.to_string();
                let sess = by_dir.lock().unwrap_or_else(|e| e.into_inner()).entry(data).or_default().clone();
                let c2 = c.clone();
                let srv = SimServer::serve_at(&listen, move |m, p| handle(&c2, &mut sess.lock().unwrap_or_else(|e| e.into_inner()), m, p))?;
                ss.lock().unwrap_or_else(|e| e.into_inner()).push(srv);
                return Ok(json!({ "listening": listen }));
            }
            handle(&c, &mut chain_session, m, p)
        });
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!("[zec-sim] {}: {e}", dir.display());
        }
        ZecSim { url: server.url.clone(), chain, sessions, _server: server, dir: dir.to_path_buf() }
    }

    /// A new zec-light session of this chain (a funder, a payee, a custodian's vault view): its URL.
    pub fn session(&self) -> String {
        let c = self.chain.clone();
        let mut s = Session::default();
        let srv = SimServer::serve(move |m, p| handle(&c, &mut s, m, p));
        let url = srv.url.clone();
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).push(srv);
        url
    }

    /// The program a wallet starts as its zec-light (`MONEROUSD_ZEC_LIGHT_BIN`): it asks this chain (`MONEROUSD_ZEC_LWD_URL`, set
    /// for the whole test process and so inherited) to serve the `--listen` address for its `--data` folder, then stays alive while
    /// the wallet that started it does, as the real program would. Its own work: one `curl`, then a one-second liveness loop.
    pub fn light_bin(&self) -> std::path::PathBuf {
        let p = self.dir.join("zec-light-sim.sh");
        let script = r#"#!/bin/sh
data=""; listen=""
while [ $# -gt 0 ]; do case "$1" in --data) data="$2"; shift 2;; --listen) listen="$2"; shift 2;; *) shift;; esac; done
curl -s -m 5 -H 'Content-Type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sim_attach\",\"params\":{\"data\":\"$data\",\"listen\":\"$listen\"}}" "$MONEROUSD_ZEC_LWD_URL" >/dev/null
while kill -0 "$PPID" 2>/dev/null; do sleep 1; done
"#;
        if let Err(e) = std::fs::write(&p, script) {
            eprintln!("[zec-sim] the light client stand-in was not written: {e}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)) {
                eprintln!("[zec-sim] the light client stand-in is not executable: {e}");
            }
        }
        p
    }
}

#[cfg(test)]
mod zec_sim_tests {
    use super::*;
    use crate::frost_zec::{aggregate, dkg_part1, dkg_part2, dkg_part3, sign_commit, sign_share, slot_id, SLOTS};

    /// The production vault: sixty slots, threshold forty, dealerless (the B5 pin's flow).
    fn vault() -> (BTreeMap<frost::Identifier, frost::keys::KeyPackage>, frost::keys::PublicKeyPackage) {
        let (max, min) = (SLOTS, 40u16);
        let (mut first, mut round1) = (BTreeMap::new(), BTreeMap::new());
        for i in 0..max {
            let (s, p) = dkg_part1(i, max, min).unwrap();
            first.insert(slot_id(i).unwrap(), s);
            round1.insert(slot_id(i).unwrap(), p);
        }
        let mut second = BTreeMap::new();
        let mut inbox: BTreeMap<frost::Identifier, BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>> = BTreeMap::new();
        for (id, s) in first {
            let others: BTreeMap<_, _> = round1.iter().filter(|(k, _)| **k != id).map(|(k, v)| (*k, v.clone())).collect();
            let (sec, out) = dkg_part2(s, &others).unwrap();
            second.insert(id, sec);
            for (to, pkg) in out {
                inbox.entry(to).or_default().insert(id, pkg);
            }
        }
        let (mut keys, mut public) = (BTreeMap::new(), None);
        for (id, sec) in &second {
            let others: BTreeMap<_, _> = round1.iter().filter(|(k, _)| *k != id).map(|(k, v)| (*k, v.clone())).collect();
            let (kp, pp) = dkg_part3(sec, &others, &inbox[id]).unwrap();
            public = Some(pp);
            keys.insert(*id, kp);
        }
        (keys, public.unwrap())
    }

    fn sign(keys: &BTreeMap<frost::Identifier, frost::keys::KeyPackage>, public: &frost::keys::PublicKeyPackage, msg: &[u8], alpha: &[u8; 32]) -> [u8; 64] {
        let signers: Vec<frost::Identifier> = keys.keys().copied().take(40).collect();
        let (mut nonces, mut commits) = (BTreeMap::new(), BTreeMap::new());
        for id in &signers {
            let (n, c) = sign_commit(&keys[id]);
            nonces.insert(*id, n);
            commits.insert(*id, c);
        }
        let pkg = frost::SigningPackage::new(commits, msg);
        let shares = signers.iter().map(|id| (*id, sign_share(&pkg, &nonces[id], &keys[id], alpha).unwrap())).collect();
        aggregate(&pkg, &shares, public, alpha).unwrap()
    }

    fn call(c: &Mutex<ZecChain>, s: &mut Session, m: &str, p: Value) -> Result<Value, String> {
        handle(c, s, m, &p)
    }

    #[test]
    fn reviewed_wallet_send_matches_fee_and_both_mined_outputs() {
        let chain = Mutex::new(ZecChain::default());
        let (mut sender, mut receiver) = (Session::default(), Session::default());
        let from = call(&chain, &mut sender, "init", json!({"seed_hex":"11".repeat(32)})).unwrap()["address"].as_str().unwrap().to_owned();
        let to = call(&chain, &mut receiver, "init", json!({"seed_hex":"22".repeat(32)})).unwrap()["address"].as_str().unwrap().to_owned();
        assert_ne!(from, to);
        for address in [&from, &to] {
            assert!(address.strip_prefix("uregtest1").is_some_and(|v| v.len() >= 60 && v.bytes().all(|b| b.is_ascii_hexdigit())));
        }
        chain.lock().unwrap().coinbase(&from, 100_000_000);
        chain.lock().unwrap().generate(DEEP_RECEIVED - 1);
        let request = json!({"seed_hex":"11".repeat(32), "to":to, "zat":25_000_000, "fee_zat":10_000});
        let price = call(&chain, &mut sender, "quote", request.clone()).unwrap();
        assert_eq!(price["fee_zat"], request["fee_zat"]);
        for (field, bad) in [("fee_zat",json!(9999)), ("fee_zat",json!(10001)), ("fee_zat",Value::Null),
            ("fee_zat",json!("10000")), ("zat",json!(0)), ("seed_hex",json!("22".repeat(32)))] {
            let mut changed = request.clone();
            changed[field] = bad;
            assert!(call(&chain, &mut sender, "send_reviewed", changed).is_err());
            assert_eq!(chain.lock().unwrap().sends, 1);
            assert_eq!(call(&chain, &mut sender, "balance", json!({})).unwrap()["spendable_zat"], 100_000_000);
        }
        let sent = call(&chain, &mut sender, "send_reviewed", request.clone()).expect("one reviewed payment");
        assert_eq!(sent["sent_zat"], request["zat"]);
        assert_eq!(sent["fee_zat"], price["fee_zat"]);
        assert_eq!(sent["txids"].as_array().unwrap().len(), 1);
        let id = unhex32(&sent["txids"][0]).unwrap();
        assert!(call(&chain, &mut sender, "send_reviewed", request).is_err());
        let read = |s: &mut Session| call(&chain, s, "balance", json!({})).unwrap();
        assert_eq!(read(&mut receiver)["arriving_zat"], 25_000_000);
        assert_eq!(read(&mut receiver)["spendable_zat"], 0);
        chain.lock().unwrap().generate(DEEP_RECEIVED - 1);
        assert_eq!(read(&mut sender)["spendable_zat"], 74_990_000);
        assert_eq!(read(&mut receiver)["spendable_zat"], 0);
        assert!(!chain.lock().unwrap().wallet_payment(&from, &to, id, 25_000_000, 10_000));
        chain.lock().unwrap().generate(1);
        assert_eq!(read(&mut receiver)["spendable_zat"], 25_000_000);
        assert_eq!(read(&mut receiver)["arriving_zat"], 0);
        let c = chain.lock().unwrap();
        assert!(c.wallet_payment(&from, &to, id, 25_000_000, 10_000));
        assert!(!c.wallet_payment(&from, &to, [0; 32], 25_000_000, 10_000));
        assert!(!c.wallet_payment(&to, &from, id, 25_000_000, 10_000));
        assert!(!c.wallet_payment(&from, &to, id, 25_000_001, 9_999));
        assert!(!c.wallet_payment(&from, &to, id, 25_000_000, 10_001));
    }

    #[test]
    fn reviewed_wallet_send_reprices_before_touching_any_input() {
        let chain = Mutex::new(ZecChain::default());
        let (mut sender, mut payee) = (Session::default(), Session::default());
        let from = call(&chain, &mut sender, "init", json!({"seed_hex":"33".repeat(32)})).unwrap()["address"].as_str().unwrap().to_owned();
        let to = call(&chain, &mut payee, "init", json!({"seed_hex":"44".repeat(32)})).unwrap()["address"].as_str().unwrap().to_owned();
        for _ in 0..3 { chain.lock().unwrap().coinbase(&from, 100_000); }
        chain.lock().unwrap().generate(DEEP_RECEIVED - 1);
        let mut req = json!({"seed_hex":"33".repeat(32), "to":to, "zat":200_000, "fee_zat":10_000});
        let quote = call(&chain, &mut sender, "quote", req.clone()).unwrap();
        assert_eq!(quote["fee_zat"], 15_000);
        assert!(call(&chain, &mut sender, "send_reviewed", req.clone()).is_err());
        assert_eq!(call(&chain, &mut sender, "balance", json!({})).unwrap()["spendable_zat"], 300_000);
        req["fee_zat"] = quote["fee_zat"].clone();
        let sent = call(&chain, &mut sender, "send_reviewed", req).unwrap();
        let mut c = chain.lock().unwrap();
        c.generate(DEEP_RECEIVED);
        assert!(c.wallet_payment(&from, &to, unhex32(&sent["txids"][0]).unwrap(), 200_000, 15_000));
    }

    /// A person pays a vault deposit address; the vault's view counts it only 10 deep; the custodians' FROST signature pays it
    /// out under each spend's own rk; a forged signature is refused; a spent note is never spent again.
    #[test]
    fn zec_sim_moves_a_deposit_and_a_threshold_signed_payout_and_refuses_a_forged_one() {
        let chain = Mutex::new(ZecChain::default());
        let (mut person, mut view) = (Session::default(), Session::default());
        let seed = json!(hex(&[5u8; 32]));
        let addr = call(&chain, &mut person, "init", json!({ "seed_hex": seed })).unwrap()["address"].as_str().unwrap().to_string();
        chain.lock().unwrap().coinbase(&addr, 500_000_000);
        call(&chain, &mut view, "generate", json!([20])).unwrap();
        let (keys, public) = vault();
        let ak = crate::frost_zec::ak_bytes(public.verifying_key()).unwrap();
        let vargs = json!({ "ak_hex": hex(&ak), "vault_seed_hex": hex(&[9u8; 32]) });
        let mut a = vargs.clone();
        a["tag_hex"] = json!(hex(b"deposit-1"));
        let dep = call(&chain, &mut view, "vault_address", a).unwrap();
        call(&chain, &mut view, "vault_init", vargs.clone()).unwrap();
        call(&chain, &mut person, "send", json!({ "to": dep["address"], "zat": 200_000_000u64, "seed_hex": seed })).unwrap();
        call(&chain, &mut view, "generate", json!([1])).unwrap();
        let div = dep["diversifier_hex"].as_str().unwrap().to_string();
        // every vault call names its key (zec-light's `keyed` stores)
        let keyed = |extra: Value| {
            let mut v = vargs.clone();
            for (k, x) in extra.as_object().into_iter().flatten() {
                v[k] = x.clone();
            }
            v
        };
        let read = |chain: &Mutex<ZecChain>, view: &mut Session| {
            call(chain, view, "vault_sync", keyed(json!({}))).unwrap(); // a view reads what its scan reached (`zec_watch::sweep_now`'s order)
            let rows = call(chain, view, "vault_received", keyed(json!({}))).unwrap();
            let tip = chain.lock().unwrap().tip;
            crate::zec_watch::reading(0, tip, &div, rows["notes"].as_array().unwrap())
        };
        assert_eq!(read(&chain, &mut view), (0, 200_000_000), "⛔ a deposit counted before it is 10 deep");
        call(&chain, &mut view, "generate", json!([10])).unwrap();
        assert_eq!(read(&chain, &mut view).0, 200_000_000, "⛔ a 10-deep deposit is not counted");
        // the payout: the custodians sign the sighash under each spend's alpha
        let mut pa = vargs.clone();
        pa["to"] = json!(addr);
        pa["zat"] = json!(100_000_000u64);
        let built = call(&chain, &mut view, "vault_pczt", pa).unwrap();
        let sighash: [u8; 32] = unhex(built["sighash_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let mut sigs = Vec::new();
        for act in built["actions"].as_array().unwrap().iter().filter(|x| x["needs_sig"] == json!(true)) {
            let alpha: [u8; 32] = unhex(act["alpha_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
            sigs.push(json!({ "index": act["index"], "sig_hex": hex(&sign(&keys, &public, &sighash, &alpha)) }));
        }
        assert!(!sigs.is_empty(), "⛔ a payout with no spend to sign");
        // a signature over another sighash is refused
        let alpha0: [u8; 32] = unhex(built["actions"][0]["alpha_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let mut forged = sigs.clone();
        forged[0]["sig_hex"] = json!(hex(&sign(&keys, &public, b"another sighash", &alpha0)));
        assert!(call(&chain, &mut view, "vault_finish", keyed(json!({ "pczt_hex": built["pczt_hex"], "sigs": forged }))).is_err(), "⛔ a signature over another sighash paid out");
        let done = call(&chain, &mut view, "vault_finish", keyed(json!({ "pczt_hex": built["pczt_hex"], "sigs": sigs }))).expect("the threshold signature pays");
        assert!(call(&chain, &mut view, "vault_finish", keyed(json!({ "pczt_hex": built["pczt_hex"], "sigs": sigs }))).is_err(), "⛔ a spent note was spent twice");
        call(&chain, &mut view, "generate", json!([1])).unwrap();
        call(&chain, &mut view, "vault_sync", keyed(json!({}))).unwrap();
        let tx = call(&chain, &mut view, "vault_tx", keyed(json!({ "txid": done["txid"] }))).unwrap();
        assert!(tx["mined_height"].as_u64().is_some(), "⛔ the payout was never mined");
    }
}
