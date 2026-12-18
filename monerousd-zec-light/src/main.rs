// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐⭐ H5b — `zec-light`: THE WALLET'S ZCASH LIGHT CLIENT, ITS OWN PROGRAM (docs/ZCASH-HOLD-AND-BRIDGE-DEEP-AUDIT-20261128.md Z7–Z9 and
//! "H5b's shape"). The wallet drives it over a loopback JSON-RPC exactly as it drives monero-wallet-rpc (BORROWED: our own H2).
//!
//! THE STACK (BORROWED: Zcash's own mobile wallets): librustzcash's `zcash_client_backend` sync over the lightwalletd gRPC protocol,
//! `zcash_client_sqlite` as the store, at the NU7 versions Zallet v0.1.0-beta.4 locks. Compact blocks are trial-decrypted HERE, so the
//! serving custodian learns no note and no address (it serves every block's compact outputs to everyone).
//!
//! THE SOURCE: the custodians' own zebrad (≥ 7.0.0, its `rpc.lightwalletd_listen_addr`), reached through the wallet's Tor forwarders
//! (H5a), whose loopback URLs every call names. A chain tip the sync and a send rest on, and the tree state a new account is born at,
//! must be IDENTICAL from at least [`AGREE`] of them (H3-source's rule): one custodian's word moves nothing.
//!
//! THE KEYS: the wallet derives the ZIP 32 seed from its 24 words and passes it on `init` and `send` only, over loopback; this program
//! stores no secret (the store holds the account's viewing key, as every librustzcash wallet does).
//!
//! ORCHARD KEYS ONLY: the account's address carries an Orchard receiver alone (`UnifiedAddressRequest::ORCHARD`), and a send is
//! refused unless its recipient carries an Orchard receiver. So no Sapling proof is ever made and the program carries no Sapling
//! parameters ([`NoSapling`] fails closed if one were ever asked for: the builder gets `None` and builds nothing). From NU6.3 an
//! Orchard receiver takes notes in TWO pools, Orchard (frozen against new value) and Ironwood (where every newly shielded zatoshi
//! lands); the balance, the vault's deposits and the vault's payout read and spend both (⭐ A-F250, 2026-12-07), and the backend's
//! turnstile rule decides the change pool (the Orchard named in `propose` is only its starting preference).
//!
//! PRIVATE: loopback and Tor only. AI RESISTANT: (c) the person's key on Zcash; a value is read only where three custodians agree.
//! SCALE: one request per custodian of one vault per read; the store grows with this person's own notes only.

use std::convert::Infallible;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::path::PathBuf;

use zcash_client_backend::data_api::chain::{BlockCache, BlockSource};
use zcash_client_backend::data_api::scanning::{ScanPriority, ScanRange};
use zcash_client_backend::data_api::wallet::{create_proposed_transactions, propose_standard_transfer_to_address, ConfirmationsPolicy, SpendingKeys};
use zcash_client_backend::data_api::{AccountBirthday, WalletRead, WalletWrite};
use zcash_client_backend::fees::{zip317::Zip317FeeRule, StandardFeeRule};
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::{compact_tx_streamer_client::CompactTxStreamerClient, BlockId, ChainSpec, RawTransaction, TxFilter};
use zcash_client_backend::wallet::OvkPolicy;
use zcash_protocol::ShieldedProtocol;
use zcash_client_backend::util::SystemClock;
use zcash_client_sqlite::WalletDb;
use zcash_keys::address::Address;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
use zcash_protocol::consensus::{BlockHeight, Network, Parameters};
use zcash_protocol::value::Zatoshis;

/// Agreeing custodians a value needs (H3-source's rule).
const AGREE: usize = 3;
/// Blocks a sync step scans at once.
const BATCH: u32 = 1_000;
/// ⭐ A-F319 v13: the most vault transactions one `vault_sync` completes (`Wallet::vault_sync`).
const ENHANCE_MAX: i64 = 64;

/// The operating system's generator, as the rand 0.10 traits the NU7 crates take (`getrandom::SysRng`, infallible by `UnwrapErr`).
type Os = rand_core::UnwrapErr<getrandom::SysRng>;
fn os() -> Os {
    rand_core::UnwrapErr(getrandom::SysRng)
}

type Db<P> = WalletDb<rusqlite::Connection, P, SystemClock, Os>;

/// ⭐ NO SAPLING PROOF IS EVER MADE (see the module doc): the spend side answers `None`, so a builder asked for a Sapling spend
/// builds nothing; the output side is never reached, because a send is refused before its proposal unless its recipient carries an
/// Orchard receiver and change goes to Orchard. Were it reached, its all-zero proof makes a transaction every node refuses: fail closed.
struct NoSapling;
impl sapling::prover::SpendProver for NoSapling {
    type Proof = [u8; 192];
    #[allow(clippy::too_many_arguments)]
    fn prepare_circuit(
        _: sapling::ProofGenerationKey,
        _: sapling::Diversifier,
        _: sapling::Rseed,
        _: sapling::value::NoteValue,
        _: jubjub::Fr, // CLASSICAL-CRYPTO-EXEMPT: Zcash's own Sapling types on Zcash's chain; this prover only refuses (None)
        _: sapling::value::ValueCommitTrapdoor,
        _: bls12_381::Scalar, // CLASSICAL-CRYPTO-EXEMPT: Zcash's own Sapling types on Zcash's chain; this prover only refuses (None)
        _: sapling::MerklePath,
    ) -> Option<sapling::circuit::Spend> {
        None
    }
    fn create_proof<R: rand_core::Rng>(&self, _: sapling::circuit::Spend, _: &mut R) -> Self::Proof {
        [0; 192]
    }
    fn encode_proof(p: Self::Proof) -> sapling::bundle::GrothProofBytes {
        p
    }
}
impl sapling::prover::OutputProver for NoSapling {
    type Proof = [u8; 192];
    fn prepare_circuit(
        esk: &sapling::keys::EphemeralSecretKey,
        payment_address: sapling::PaymentAddress,
        rcm: jubjub::Fr, // CLASSICAL-CRYPTO-EXEMPT: Zcash's own Sapling types on Zcash's chain; never reached (Orchard-only sends)
        value: sapling::value::NoteValue,
        rcv: sapling::value::ValueCommitTrapdoor,
    ) -> sapling::circuit::Output {
        <sapling::circuit::OutputParameters as sapling::prover::OutputProver>::prepare_circuit(esk, payment_address, rcm, value, rcv)
    }
    fn create_proof<R: rand_core::Rng>(&self, _: sapling::circuit::Output, _: &mut R) -> Self::Proof {
        [0; 192]
    }
    fn encode_proof(p: Self::Proof) -> sapling::bundle::GrothProofBytes {
        p
    }
}

/// An in-memory block cache for one sync (BORROWED: `zcash_client_backend::data_api::chain`'s own documented example).
#[derive(Default)]
struct MemCache(std::sync::Mutex<Vec<CompactBlock>>);

impl BlockSource for MemCache {
    type Error = std::io::Error;
    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), zcash_client_backend::data_api::chain::error::Error<WalletErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), zcash_client_backend::data_api::chain::error::Error<WalletErrT, Self::Error>>,
    {
        let mut blocks: Vec<CompactBlock> = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        blocks.sort_by_key(|b| b.height);
        let from = from_height.map_or(0, u64::from);
        for b in blocks.into_iter().filter(|b| b.height >= from).take(limit.unwrap_or(usize::MAX)) {
            with_block(b)?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl BlockCache for MemCache {
    fn get_tip_height(&self, range: Option<&ScanRange>) -> Result<Option<BlockHeight>, Self::Error> {
        let blocks = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Ok(blocks
            .iter()
            .map(|b| BlockHeight::from_u32(b.height as u32))
            .filter(|h| range.is_none_or(|r| r.block_range().contains(h)))
            .max())
    }
    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
        let mut out: Vec<CompactBlock> = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|b| range.block_range().contains(&BlockHeight::from_u32(b.height as u32)))
            .cloned()
            .collect();
        out.sort_by_key(|b| b.height);
        Ok(out)
    }
    async fn insert(&self, mut blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).append(&mut blocks);
        Ok(())
    }
    async fn delete(&self, range: ScanRange) -> Result<(), Self::Error> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).retain(|b| !range.block_range().contains(&BlockHeight::from_u32(b.height as u32)));
        Ok(())
    }
}

type Client = CompactTxStreamerClient<tonic::transport::Channel>;

async fn connect(url: &str) -> Result<Client, String> {
    CompactTxStreamerClient::connect(url.to_string()).await.map_err(|e| format!("a custodian's Zcash source did not answer: {e}"))
}

/// Hand one transaction's bytes to the custodians' servers, in turn, until one takes it; `Err` when none did (built, never
/// broadcast: it expires on its own). The bytes only, so no store is held across the network.
async fn broadcast(data: &[u8], servers: &[String]) -> Result<(), String> {
    for s in servers {
        let Ok(mut c) = connect(s).await else { continue };
        if let Ok(r) = c.send_transaction(RawTransaction { data: data.to_vec(), height: 0 }).await {
            if r.into_inner().error_code == 0 {
                return Ok(());
            }
        }
    }
    Err("no custodian took the transaction; it was built but not broadcast (it expires on its own)".into())
}

/// ⭐ THE RULE, as a pure function (the pin reads it): the value at least [`AGREE`] answers are identical on, or none (fail closed).
fn agreed<T: PartialEq + Clone>(answers: &[T]) -> Option<T> {
    answers.iter().find(|a| answers.iter().filter(|b| b == a).count() >= AGREE).cloned()
}

/// The chain tip three custodians agree on (height and hash), and the first client that answered it.
async fn agreed_tip(servers: &[String]) -> Result<((u64, Vec<u8>), Client), String> {
    let mut answers = Vec::new();
    let mut first = None;
    for s in servers {
        let Ok(mut c) = connect(s).await else { continue };
        if let Ok(r) = c.get_latest_block(ChainSpec {}).await {
            let b = r.into_inner();
            answers.push((b.height, b.hash));
            first.get_or_insert(c);
        }
    }
    let tip = agreed(&answers).ok_or_else(|| format!("fewer than {AGREE} of this vault's custodians agree on Zcash's tip ({} answered): nothing is shown on one word", answers.len()))?;
    Ok((tip, first.ok_or("no custodian answered")?))
}

/// A missing account store may belong to a returning wallet. Its Orchard
/// receiver can already have notes in every block since NU5. With no usable
/// activation checkpoint, use the empty-chain branch in birthday_at. This
/// also avoids asking a new regtest chain for tree state at height zero.
fn holding_birth_start(tip: u64, activation: Option<u32>) -> u64 {
    match activation.map(u64::from) {
        Some(first) if first > 1 && first <= tip => first,
        _ => 0,
    }
}

/// Historical stores used the current tip as their first scan height.
/// Queue the missing range once. A stored birthday at or before the first
/// supported height remains valid, even after long absences and restarts.
fn holding_rescan_start(saved: u32, tip: u64, orchard: Option<u32>, sapling: u32) -> Option<u64> {
    let start = holding_birth_start(tip, orchard);
    let first = if start == 0 { u64::from(sapling) } else { start };
    (u64::from(saved) > first).then_some(start)
}

/// A scan near the tip can finish before its historical ranges. Require
/// contiguous coverage from the account birthday before reporting success.
fn require_holding_scan(tip: u64, scanned: Option<u64>) -> Result<(), String> {
    if tip > 0 && scanned.is_none_or(|height| height < tip) {
        return Err("Zcash history is still syncing. The balance is unavailable until it catches up.".into());
    }
    Ok(())
}

/// A NEW account's birthday on a chain at `tip`: the tree state three custodians agree on at `tip − 1` — or, on a chain that has no
/// block yet (a regtest just raised, `tip == 0`), Sapling activation, the birthday every wallet with no history is born at (the
/// library's own constructor). MEASURED 2026-11-29 (ui-live-zec-holding, run 8): a fresh zebrad served no tree state at 0 and the
/// three identical asks all failed, so "fewer than 3 custodians agree" ended the check before a block existed.
async fn birthday_at<P: Parameters>(params: &P, servers: &[String], tip: u64) -> Result<AccountBirthday, String> {
    if tip == 0 {
        // the library's own shape for a wallet with no history (its `from_activation`, test-gated there): the empty chain state
        // one block before Sapling's activation, with no "recover until" height
        let sapling = params
            .activation_height(zcash_protocol::consensus::NetworkUpgrade::Sapling)
            .ok_or_else(|| "this network names no Sapling activation height".to_string())?;
        return Ok(AccountBirthday::from_parts(
            zcash_client_backend::data_api::chain::ChainState::empty(sapling - 1, zcash_primitives::block::BlockHash([0u8; 32])),
            None,
        ));
    }
    let ts = agreed_tree_state(servers, tip.saturating_sub(1)).await?;
    AccountBirthday::from_treestate(ts, None).map_err(|_| "the custodians' tree state does not read as a birthday".to_string())
}

/// ⭐ A-F334 — THE NOTES WORTH MOVING THAT A SPEND STILL ON ITS WAY HOLDS (`vault_balance`'s `spending_count`), per pool: each note
/// of the account worth more than `?3` (the node passes Zcash's ZIP 317 marginal fee) that no MINED transaction spends but an
/// unmined one that can still be mined does (no expiry, or one above the scanned height `?2`): a hand-over or payout in flight.
/// Its notes are out of the sweep (`propose_sweep` draws only spendable ones), yet they are not gone until it mines, so a key
/// with any is never read as handed over. `?1` = the account's uuid as its 16 bytes (how the store keeps it).
const SPENDING_ORCHARD: &str = "SELECT COUNT(*) FROM orchard_received_notes n JOIN accounts a ON a.id = n.account_id \
     WHERE a.uuid = ?1 AND n.value > ?3 \
     AND EXISTS (SELECT 1 FROM orchard_received_note_spends s JOIN transactions st ON st.id_tx = s.transaction_id \
     WHERE s.orchard_received_note_id = n.id AND st.mined_height IS NULL AND (st.expiry_height IS NULL OR st.expiry_height = 0 OR st.expiry_height > ?2)) \
     AND NOT EXISTS (SELECT 1 FROM orchard_received_note_spends s JOIN transactions st ON st.id_tx = s.transaction_id \
     WHERE s.orchard_received_note_id = n.id AND st.mined_height IS NOT NULL)";
const SPENDING_IRONWOOD: &str = "SELECT COUNT(*) FROM ironwood_received_notes n JOIN accounts a ON a.id = n.account_id \
     WHERE a.uuid = ?1 AND n.value > ?3 \
     AND EXISTS (SELECT 1 FROM ironwood_received_note_spends s JOIN transactions st ON st.id_tx = s.transaction_id \
     WHERE s.ironwood_received_note_id = n.id AND st.mined_height IS NULL AND (st.expiry_height IS NULL OR st.expiry_height = 0 OR st.expiry_height > ?2)) \
     AND NOT EXISTS (SELECT 1 FROM ironwood_received_note_spends s JOIN transactions st ON st.id_tx = s.transaction_id \
     WHERE s.ironwood_received_note_id = n.id AND st.mined_height IS NOT NULL)";

/// ⭐ A-F319 v13 (Codex REVIEW 3482298e33b6d0cb) — THE STORE OF ONE VAULT KEY'S VIEW: one file a key, named by its `ak` (any case),
/// so after a rotation the old key's view and the new key's view are kept, synced and read apart, each with its own history and
/// balance; the whole key names it, so no two keys share a store. `None` for anything not a 32-byte key in hex.
fn vault_store_name(ak_hex: &str) -> Option<String> {
    (ak_hex.len() == 64 && ak_hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("zec-vault-{}.sqlite", ak_hex.to_ascii_lowercase()))
}

/// ⭐ A-F319 v13 — ONE STEP of finding a vault key's birth height by bisection: `lo` is a height at or before the birth time (or
/// the floor), `hi` the highest still possible. `None` once they meet (`lo` is the answer), else the height to read next.
fn birth_probe(lo: u64, hi: u64) -> Option<u64> {
    (lo < hi).then(|| lo + (hi - lo).div_ceil(2))
}

/// The search after reading block time `time_s` at `probe`: a block at or before `target_s` raises `lo` to it, a later one lowers
/// `hi` below it. Block times are not strictly ordered, so the answer is a height whose time is at or before the target with a
/// later one after it; the node's day of margin is far wider than Zcash lets a block's time stray from its neighbours'.
fn birth_narrow(lo: u64, hi: u64, probe: u64, time_s: u64, target_s: u64) -> (u64, u64) {
    if time_s <= target_s {
        (probe, hi)
    } else {
        (lo, probe.saturating_sub(1).max(lo))
    }
}

/// The last height at or below `tip` whose block time (in the tree state three custodians agree on) is at or before `target_s`,
/// searched from Orchard's activation (the vault's notes are Orchard-family, none older): about 21 reads on mainnet, once a view.
async fn birth_height_at<P: Parameters>(params: &P, servers: &[String], tip: u64, target_s: u64) -> Result<u64, String> {
    let floor = params.activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu5).map_or(0, |h| u64::from(u32::from(h))).min(tip);
    let (mut lo, mut hi) = (floor, tip);
    while let Some(probe) = birth_probe(lo, hi) {
        let t = agreed_tree_state(servers, probe).await?.time;
        (lo, hi) = birth_narrow(lo, hi, probe, u64::from(t), target_s);
    }
    Ok(lo)
}

/// The tree state at `height` three custodians agree on (what a new account is born at).
async fn agreed_tree_state(servers: &[String], height: u64) -> Result<zcash_client_backend::proto::service::TreeState, String> {
    let mut answers = Vec::new();
    for s in servers {
        let Ok(mut c) = connect(s).await else { continue };
        if let Ok(r) = c.get_tree_state(BlockId { height, hash: vec![] }).await {
            answers.push(r.into_inner());
        }
    }
    agreed(&answers).ok_or_else(|| format!("fewer than {AGREE} of this vault's custodians agree on Zcash's tree state at {height}"))
}

fn seed_of(v: &serde_json::Value) -> Result<secrecy::SecretVec<u8>, String> {
    let bytes = hex::decode(v["seed_hex"].as_str().ok_or("no seed")?).map_err(|_| "the seed is not hex")?;
    if bytes.len() != 32 {
        return Err("the seed is not 32 bytes".into());
    }
    Ok(secrecy::SecretVec::new(bytes))
}

fn servers_of(v: &serde_json::Value) -> Vec<String> {
    v["servers"].as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

struct Wallet<P: Parameters + Clone + Send + Sync + 'static> {
    params: P,
    path: PathBuf,
}

// Compare the complete fee of the proposal that will actually be constructed.
// A reorg or restart can change note selection. No quote is cached here.
fn proposal_fee(fees: impl Iterator<Item = u64>, reviewed: Option<u64>) -> Result<u64, String> {
    let mut fees = fees;
    let total = fees.try_fold(0u64, u64::checked_add).ok_or("Zcash fee overflow")?;
    if total == 0 || reviewed.is_some_and(|fee| fee != total) {
        return Err("The Zcash fee changed. Review the payment again.".into());
    }
    Ok(total)
}

#[test]
fn actual_proposal_fee_must_match() {
    assert_eq!(proposal_fee([10000, 5000].into_iter(), None), Ok(15000));
    assert_eq!(proposal_fee([10000, 5000].into_iter(), Some(15000)), Ok(15000));
    for budget in [0, 10000, 15001] {
        assert!(proposal_fee([10000, 5000].into_iter(), Some(budget)).is_err());
    }
    assert!(proposal_fee([u64::MAX, 1].into_iter(), None).is_err());
    assert!(proposal_fee([0].into_iter(), Some(0)).is_err());
}

impl<P: Parameters + Clone + Send + Sync + 'static> Wallet<P> {
    fn open(&self) -> Result<Db<P>, String> {
        let mut db = WalletDb::for_path(&self.path, self.params.clone(), SystemClock, os()).map_err(|e| format!("the Zcash store did not open: {e}"))?;
        zcash_client_sqlite::wallet::init::init_wallet_db(&mut db, None).map_err(|e| format!("the Zcash store did not initialize: {e}"))?;
        Ok(db)
    }

    /// ⭐ A-F319 v13 — SET A VIEW'S STORE ASIDE (renamed `<store>.young`, its `-wal` and `-shm` with it; an older one replaced) so
    /// the next `open` makes a new one: a view-only store holds nothing a rescan cannot make again, and nothing is deleted.
    fn set_aside(&self) -> Result<(), String> {
        for suffix in ["", "-wal", "-shm"] {
            let from = PathBuf::from(format!("{}{suffix}", self.path.display()));
            if from.exists() {
                let to = PathBuf::from(format!("{}.young{suffix}", self.path.display()));
                std::fs::rename(&from, &to).map_err(|e| format!("the young vault view was not set aside: {e}"))?;
            }
        }
        Ok(())
    }

    fn account(db: &Db<P>) -> Result<zcash_client_sqlite::AccountUuid, String> {
        db.get_account_ids().map_err(|e| e.to_string())?.into_iter().next().ok_or_else(|| "no Zcash account yet (init first)".to_string())
    }

    /// `init {seed_hex, servers}`: open the existing account or scan from the earliest supported receiver height.
    async fn init(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        if Self::account(&db).is_ok() {
            // ⭐ A-F341 v16: one store a seed, as `vault_init` keeps one store a key — a store holding another seed's account is
            // refused, never answered for: a wallet whose seed was made again (a custodian's witness wallet, `node_files::witness_seed`)
            // must not name, be funded at or send from the old one's address
            if v["seed_hex"].is_string() {
                let usk = {
                    use secrecy::ExposeSecret;
                    UnifiedSpendingKey::from_seed(&self.params, seed_of(v)?.expose_secret(), zip32::AccountId::ZERO).map_err(|e| format!("the key did not derive: {e:?}"))?
                };
                if db.get_account_for_ufvk(&usk.to_unified_full_viewing_key()).map_err(|e| e.to_string())?.is_none() {
                    return Err("this wallet's store holds another seed's account".into());
                }
            }
            return self.address();
        }
        let seed = seed_of(v)?;
        let servers = servers_of(v);
        let ((tip, _), _) = agreed_tip(&servers).await?;
        let orchard = self.params.activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu5);
        let start = holding_birth_start(tip, orchard.map(u32::from));
        let birthday = birthday_at(&self.params, &servers, start).await?;
        // the wallet must know the chain's height before it holds an account (run 8b: "Chain height unknown; please call
        // `update_chain_tip`" on a fresh chain): the tip three custodians agree on, never below the birthday
        db.update_chain_tip(zcash_protocol::consensus::BlockHeight::from_u32(u32::try_from(tip).unwrap_or(u32::MAX)).max(birthday.height())).map_err(|e| format!("the chain tip was not recorded: {e}"))?;
        db.create_account("zec", &seed, &birthday, None).map_err(|e| format!("the account was not created: {e}"))?;
        self.address()
    }

    fn address(&self) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        let id = Self::account(&db)?;
        let ua = match db.get_last_generated_address_matching(id, UnifiedAddressRequest::ORCHARD).map_err(|e| e.to_string())? {
            Some(ua) => ua,
            None => db.get_next_available_address(id, UnifiedAddressRequest::ORCHARD).map_err(|e| e.to_string())?.ok_or("no address")?.0,
        };
        Ok(serde_json::json!({ "address": ua.encode(&self.params) }))
    }

    /// `sync {servers}`: scan to the tip three custodians agree on.
    async fn sync(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let servers = servers_of(v);
        let ((tip, _), mut client) = agreed_tip(&servers).await?;
        let mut db = self.open()?;
        let id = Self::account(&db)?;
        let saved = db.get_account_birthday(id).map_err(|e| format!("Zcash account birthday: {e}"))?;
        let orchard = self.params.activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu5);
        let sapling = self.params.activation_height(zcash_protocol::consensus::NetworkUpgrade::Sapling)
            .ok_or("Zcash network lacks Sapling activation")?;
        if let Some(start) = holding_rescan_start(u32::from(saved), tip, orchard.map(u32::from), u32::from(sapling)) {
            let birthday = birthday_at(&self.params, &servers, start).await?;
            let first = if start == 0 { u64::from(u32::from(sapling)) } else { start };
            if u64::from(u32::from(birthday.height())) != first {
                return Err("Zcash history checkpoint does not match the requested scan height.".into());
            }
            // WalletWrite updates the birthday and the rescan queue in the
            // same SQLite transaction. Resume that queue after interruption.
            db.rewind_to_chain_state(birthday.prior_chain_state().clone(), std::collections::HashSet::from([id]))
                .map_err(|_| "Zcash history could not be scheduled for recovery.")?;
            if db.get_account_birthday(id).map_err(|e| e.to_string())? != birthday.height() {
                return Err("Zcash recovery did not retain the requested scan height.".into());
            }
        }
        let cache = MemCache::default();
        zcash_client_backend::sync::run(&mut client, &self.params, &cache, &mut db, BATCH).await.map_err(|e| format!("the Zcash sync stopped: {e}"))?;
        let scanned = db.block_fully_scanned().map_err(|e| e.to_string())?
            .map(|block| u64::from(u32::from(block.block_height())));
        require_holding_scan(tip, scanned)?;
        Ok(serde_json::json!({ "tip": tip }))
    }

    /// `balance`: what the account holds in BOTH pools its Orchard key receives in. ⭐ A-F250 (lane eco, 2026-12-07): from NU6.3 every
    /// newly shielded zatoshi lands in the Ironwood pool at the account's Orchard receiver (zebra-consensus 19 `check.rs:200-227`;
    /// zcash_client_backend 0.25 `input_selection.rs:1019-1033`), and this read took `orchard_balance()` alone, so 110 coinbases (687.5
    /// ZEC) read as 0 (MEASURED 07:3x, `zec_ironwood_probe.py`). The send path already spends both (the backend selects Ironwood
    /// inputs and routes change past the Orchard turnstile, `fees/common.rs:216-226`).
    fn balance(&self) -> Result<serde_json::Value, String> {
        let db = self.open()?;
        let id = Self::account(&db)?;
        let s = db.get_wallet_summary(ConfirmationsPolicy::default()).map_err(|e| e.to_string())?;
        let (spendable, pending, height) = match &s {
            Some(s) => {
                let (spendable, pending) = s.account_balances().get(&id).map_or((0, 0), |a| orchard_family_balance(&[*a.orchard_balance(), *a.ironwood_balance()]));
                (spendable, pending, u32::from(s.fully_scanned_height()))
            }
            None => (0, 0, 0),
        };
        Ok(serde_json::json!({ "spendable_zat": spendable, "arriving_zat": pending, "scanned_height": height }))
    }

    /// ⭐ A-F319 `vault_balance`: what the VAULT holds, for the node's reserve verdict (`zec_payout::report_solvency`): its unspent
    /// Orchard-family notes (Orchard and Ironwood) that are spendable plus its own change still confirming (the vault's money on
    /// its way back to itself), never value still arriving from others (a deposit not yet deep enough to mint, so not in the
    /// reserve). A spent note is not counted (the wallet summary's own rule). One summary: `scanned_height` is the height it
    /// holds and `tip` the chain tip it knows; the node takes a verdict only when the two agree. Never synced: an error.
    /// ⭐ A-F334 — for a key being handed over (`sweep_to`, `notes_max`, `above_zat`), also whether anything under it is still to
    /// move: `sweep_zat`, what the sweep `vault_pczt` would build now delivers (0 when nothing is worth moving: the one decider,
    /// `propose_sweep`, so the node's reading and the round it builds can never disagree; null without `sweep_to`), and
    /// `spending_count`, its notes worth moving that a spend still on its way holds (`SPENDING_ORCHARD`).
    fn vault_balance(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        let id = Self::account(&db)?;
        let s = db.get_wallet_summary(ConfirmationsPolicy::default()).map_err(|e| e.to_string())?.ok_or("the vault view has not synced")?;
        let held = s.account_balances().get(&id).map_or(0u64, |a| {
            [*a.orchard_balance(), *a.ironwood_balance()]
                .iter()
                .fold(0u64, |t, b| t.saturating_add(b.spendable_value().into_u64()).saturating_add(b.change_pending_confirmation().into_u64()))
        });
        let scanned = u32::from(s.fully_scanned_height());
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let above = i64::try_from(v["above_zat"].as_u64().unwrap_or(0)).map_err(|_| "the floor is out of range")?;
        let mut spending = 0u64;
        for q in [SPENDING_ORCHARD, SPENDING_IRONWOOD] {
            let n: i64 = conn.query_row(q, rusqlite::params![id.expose_uuid().as_bytes().to_vec(), scanned, above], |r| r.get(0)).map_err(|e| format!("the vault view could not be read: {e}"))?;
            spending = spending.checked_add(u64::try_from(n).map_err(|_| "the vault view holds a negative count")?).ok_or("the vault view's count overflows")?;
        }
        let sweep = match v["sweep_to"].as_str() {
            Some(to) => {
                let mut q = v.clone();
                q["to"] = serde_json::json!(to);
                let p = self.propose_sweep(&mut db, id, &q, None)?;
                let total = p.map(|p| p.steps().iter().try_fold(0u64, |t, s| Some(t.saturating_add(s.transaction_request().total().ok()??.into_u64()))));
                Some(match total {
                    None => 0,
                    Some(t) => t.ok_or("the sweep's output does not read")?,
                })
            }
            None => None,
        };
        Ok(serde_json::json!({ "held_zat": held, "spending_count": spending, "sweep_zat": sweep, "scanned_height": scanned, "tip": u32::from(s.chain_tip_height()) }))
    }

    fn propose(&self, db: &mut Db<P>, v: &serde_json::Value) -> Result<zcash_client_backend::proposal::Proposal<StandardFeeRule, zcash_client_sqlite::ReceivedNoteId>, String> {
        let to = v["to"].as_str().ok_or("no address")?.trim();
        let addr = Address::decode(&self.params, to).ok_or("that is not a Zcash address of this network")?;
        // ⭐ ORCHARD ONLY (the module doc): a recipient with no Orchard receiver is refused before anything is built
        match &addr {
            Address::Unified(ua) if ua.has_orchard() => {}
            _ => return Err("send to a Zcash unified address with an Orchard receiver (u1…): this wallet sends shielded through Orchard only".into()),
        }
        // ⭐ A-F319 v13: a vault payout's memo, its leg's tag (the node's `zec_payout::payout_memo`), which every custodian checks
        // before it signs (`view_bundle`) and finds the payout by afterwards (`vault_tagged`); a person's own send carries none
        let memo = match v["memo_hex"].as_str() {
            Some(h) => Some(
                zcash_protocol::memo::MemoBytes::from_bytes(&hex::decode(h).map_err(|_| "the memo is not hex")?).map_err(|e| format!("the memo does not fit a Zcash memo: {e:?}"))?,
            ),
            None => None,
        };
        // ⭐ A-F339 v4 ZEC: the change output's memo (the node's `zec_payout::naming_memo`), checked by every custodian before it signs
        // (`vault_inspect`, the node's `judge_reading`). The builder always lays a shielded change output, zero-valued when the notes
        // spent sum to the payout and its fee (zcash_client_backend's `single_pool_output_balance`), so it always carries it.
        let change_memo = match v["change_memo_hex"].as_str() {
            Some(h) => Some(
                zcash_protocol::memo::MemoBytes::from_bytes(&hex::decode(h).map_err(|_| "the change memo is not hex")?)
                    .map_err(|e| format!("the change memo does not fit a Zcash memo: {e:?}"))?,
            ),
            None => None,
        };
        let id = Self::account(db)?;
        if v["sweep"].as_bool() == Some(true) {
            return self.propose_sweep(db, id, v, memo)?.ok_or_else(|| "nothing under this key is worth moving".to_string());
        }
        let zat = Zatoshis::from_u64(v["zat"].as_u64().ok_or("no amount")?).map_err(|_| "the amount is out of range")?;
        propose_standard_transfer_to_address::<_, _, Infallible>(
            db,
            &self.params,
            StandardFeeRule::Zip317,
            id,
            ConfirmationsPolicy::default(),
            &addr,
            zat,
            memo,
            change_memo,
            ShieldedProtocol::Orchard,
            None,
            None,
        )
        .map_err(|e| format!("the send cannot be made: {e}"))
    }

    /// ⭐ A-F334 — A SWEEP (`{to, sweep: true, notes_max, above_zat, memo_hex}`): the key's spendable notes worth more than
    /// `above_zat` each (the node passes the ZIP 317 marginal fee), the largest first, at most `notes_max` (the spends one round
    /// signs), moved WHOLE to `to`: one output of their sum less the ZIP 317 fee, no change. A replaced key hands its notes to the
    /// current key a round at a time; dust (a note no bigger than the action that spends it) is never moved, so nobody can make the
    /// vault pay to move what they sent. The backend's own send-max builds it: every other note is locked for the call
    /// (`lock_outputs` under a fresh owner, `LockedInputPolicy::Exclude`) and unlocked again whatever the outcome. `None` when
    /// nothing is worth moving: no such note, or their sum does not pay the fee and leave a zatoshi (the backend's own
    /// `InsufficientFunds`). The ONE decider of "worth moving": `vault_pczt` builds by it and `vault_balance`'s `sweep_zat` reads it.
    fn propose_sweep(
        &self,
        db: &mut Db<P>,
        id: zcash_client_sqlite::AccountUuid,
        v: &serde_json::Value,
        memo: Option<zcash_protocol::memo::MemoBytes>,
    ) -> Result<Option<zcash_client_backend::proposal::Proposal<StandardFeeRule, zcash_client_sqlite::ReceivedNoteId>>, String> {
        use zcash_client_backend::data_api::locking::{LockFilter, LockOwner, LockedInputPolicy, OutputLockStore};
        use zcash_client_backend::data_api::{InputSource, MaxSpendMode, TargetValue};
        let to = v["to"].as_str().ok_or("no address")?.trim();
        let notes_max = v["notes_max"].as_u64().and_then(|m| usize::try_from(m).ok()).ok_or("a sweep names its most notes")?;
        let above_zat = v["above_zat"].as_u64().ok_or("a sweep names the value a note must exceed")?;
        let recipient = match Address::decode(&self.params, to) {
            Some(Address::Unified(ua)) if ua.has_orchard() => Address::Unified(ua).to_zcash_address(&self.params),
            _ => return Err("a sweep goes to a Zcash unified address of this network with an Orchard receiver".into()),
        };
        let pools = [zcash_protocol::ShieldedPool::Orchard, zcash_protocol::ShieldedPool::Ironwood];
        let (target, _) = db.get_target_and_anchor_heights(ConfirmationsPolicy::default().trusted()).map_err(|e| e.to_string())?.ok_or("the vault view has not synced")?;
        let notes = db
            .select_spendable_notes(id, TargetValue::AllFunds(MaxSpendMode::MaxSpendable), &pools, target, ConfirmationsPolicy::default(), &[], LockFilter::Policy(&LockedInputPolicy::Exclude))
            .map_err(|e| e.to_string())?;
        let mut all: Vec<(u64, zcash_client_backend::wallet::OutputRef)> = Vec::new();
        for n in notes.orchard() {
            all.push((n.note().value().inner(), zcash_client_backend::wallet::OutputRef::new(*n.txid(), zcash_protocol::PoolType::ORCHARD, u32::from(n.output_index()))));
        }
        for n in notes.ironwood() {
            all.push((n.note().value().inner(), zcash_client_backend::wallet::OutputRef::new(*n.txid(), zcash_protocol::PoolType::IRONWOOD, u32::from(n.output_index()))));
        }
        all.sort_by_key(|(zat, _)| std::cmp::Reverse(*zat));
        let moved = all.iter().take(notes_max).take_while(|(zat, _)| *zat > above_zat).count();
        if moved == 0 {
            return Ok(None);
        }
        let rest: Vec<zcash_client_backend::wallet::OutputRef> = all.iter().skip(moved).map(|(_, r)| *r).collect();
        let owner = LockOwner::random(&mut os());
        if !rest.is_empty() {
            db.lock_outputs(&rest, owner, BlockHeight::from(target) + 1).map_err(|e| format!("the notes left for a later sweep could not be set aside: {e:?}"))?;
        }
        let built = zcash_client_backend::data_api::wallet::propose_send_max_transfer::<_, _, _, Infallible>(
            db,
            &self.params,
            id,
            &pools,
            &StandardFeeRule::Zip317,
            recipient,
            memo,
            MaxSpendMode::MaxSpendable,
            ConfirmationsPolicy::default(),
            &LockedInputPolicy::Exclude,
            None,
        );
        for r in &rest {
            let _ = db.unlock_output(r, owner);
        }
        match built {
            Ok(p) => Ok(Some(p)),
            Err(zcash_client_backend::data_api::error::Error::InsufficientFunds { .. }) => Ok(None),
            Err(e) => Err(format!("the sweep cannot be made: {e}")),
        }
    }

    /// `quote {to, zat}`: the ZIP 317 fee of this exact send, before anything is signed.
    fn quote(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        let p = self.propose(&mut db, v)?;
        let fee = proposal_fee(p.steps().iter().map(|s| s.balance().fee_required().into_u64()), None)?;
        Ok(serde_json::json!({ "fee_zat": fee }))
    }

    /// `send {to, zat, seed_hex, servers}`: built, proven and signed here; handed to custodians until one takes it.
    async fn send(&self, v: &serde_json::Value, reviewed: Option<u64>) -> Result<serde_json::Value, String> {
        let seed = seed_of(v)?;
        let servers = servers_of(v);
        let mut db = self.open()?;
        let p = self.propose(&mut db, v)?;
        let fee = proposal_fee(p.steps().iter().map(|s| s.balance().fee_required().into_u64()), reviewed)?;
        if reviewed.is_some() && p.steps().len() != 1 {
            return Err("This payment requires more than one transaction. Review it again.".into());
        }
        let usk = {
            use secrecy::ExposeSecret;
            UnifiedSpendingKey::from_seed(&self.params, seed.expose_secret(), zip32::AccountId::ZERO).map_err(|e| format!("the key did not derive: {e:?}"))?
        };
        let txids = create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            &mut db,
            &self.params,
            &SystemClock,
            &mut os(),
            &NoSapling,
            &NoSapling,
            &SpendingKeys::from_unified_spending_key(usk),
            OvkPolicy::Sender,
            &p,
            None,
        )
        .map_err(|e| format!("the send was not built: {e}"))?;
        // ⭐ A-F341 v16 (Codex REVIEW 01d2dec7dc2bfdaa): `prepare` builds and stores without broadcasting, so the caller keeps the
        // txid before any server sees it and hands it over with `rebroadcast`; a prepared one never handed over expires on its own
        let prepare = v["prepare"].as_bool() == Some(true);
        let mut sent = Vec::new();
        for txid in txids {
            if !prepare {
                let tx = db.get_transaction(txid).map_err(|e| e.to_string())?.ok_or("the built transaction is not in the store")?;
                let mut data = Vec::new();
                tx.write(&mut data).map_err(|e| e.to_string())?;
                broadcast(&data, &servers).await?;
            }
            sent.push(txid.to_string());
        }
        Ok(serde_json::json!({ "txids": sent, "fee_zat": fee, "sent_zat": v["zat"] }))
    }

    /// ⭐ A-F341 v16 `rebroadcast {txid, servers}`: hand a transaction this wallet built (`send` with `prepare`) to the custodians'
    /// servers. Handing the same bytes over again pays nothing more.
    async fn rebroadcast(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let txid = zcash_protocol::TxId::from_hex(v["txid"].as_str().ok_or("no txid")?).ok_or("that is not a Zcash txid")?;
        let data = {
            let db = self.open()?;
            let tx = db.get_transaction(txid).map_err(|e| e.to_string())?.ok_or("that transaction is not in this wallet's store")?;
            let mut data = Vec::new();
            tx.write(&mut data).map_err(|e| e.to_string())?;
            data
        };
        broadcast(&data, &servers_of(v)).await?;
        Ok(serde_json::json!({ "txid": txid.to_string() }))
    }
}

// ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// ⭐⭐ B5-FVK / B5-WATCH — CUSTODIAN MODE: THE ZCASH VAULT'S VIEW (docs/ZCASH-HOLD-AND-BRIDGE-DEEP-AUDIT-20261128.md "B5, decided").
//
// The vault is an Orchard address whose spend authority `ak` is the custodians' FROST group key (the node's `frost_zec`, row
// B5-ENGINE). Its full viewing key is `(ak, nk, rivk)`: `nk` (a Pallas base element) and `rivk` (a Pallas scalar) are derived by
// every custodian from the vault's 32-byte seed (a value of the vault's key record that every node reads from its chain) under this
// module's domains, 64 uniform bytes reduced, so no secret beyond the threshold key exists, and every custodian derives the SAME
// incoming viewing key it scans with. A deposit's address is the vault's Orchard address at the diversifier index its tag names
// (`deposit_index`): one address per deposit, all of one vault key, unlinkable to each other on Zcash's chain.
// The vault's store is its own file (`zec-vault.sqlite`, a VIEW-ONLY account: it can see, never spend); a deposit is read from it by
// its diversifier (the node recomputes the tag's diversifier and matches), its value and its mined height.
// PRIVATE: compact blocks are trial-decrypted here; the serving zebrad learns no vault address. AI RESISTANT: (b)+(c) a deposit is
// counted by the node only where its custodians' own scans agree (the lane's quorum), and only past Zcash's confirmation depth.
// SCALE: one view-only account a vault; the store grows with the vault's own Zcash notes only, never with the MonerousD chain.
// CLASSICAL-CRYPTO-EXEMPT: Zcash's own keys (Pallas) on Zcash's chain, the foreign chain's endpoint.

/// The vault's Orchard full viewing key from its `ak` (the FROST group key) and its 32-byte seed.
fn vault_fvk(v: &serde_json::Value) -> Result<orchard::keys::FullViewingKey, String> { // CLASSICAL-CRYPTO-EXEMPT: the Zcash vault's viewing key (bridge endpoint)
    use ff::{FromUniformBytes, PrimeField};
    let ak = hex::decode(v["ak_hex"].as_str().ok_or("no ak")?).map_err(|_| "ak is not hex")?;
    let seed = hex::decode(v["vault_seed_hex"].as_str().ok_or("no vault seed")?).map_err(|_| "the vault seed is not hex")?;
    if ak.len() != 32 || seed.len() != 32 {
        return Err("ak and the vault seed are 32 bytes each".into());
    }
    let wide = |domain: &str| {
        let mut w = [0u8; 64];
        blake3::Hasher::new_derive_key(domain).update(&seed).finalize_xof().fill(&mut w);
        w
    };
    let nk = pasta_curves::pallas::Base::from_uniform_bytes(&wide("MUSD/zec-vault/nk/v1")); // CLASSICAL-CRYPTO-EXEMPT: Orchard's nk (bridge endpoint)
    let rivk = pasta_curves::pallas::Scalar::from_uniform_bytes(&wide("MUSD/zec-vault/rivk/v1")); // CLASSICAL-CRYPTO-EXEMPT: Orchard's rivk (bridge endpoint)
    let mut b = [0u8; 96];
    b[..32].copy_from_slice(&ak);
    b[32..64].copy_from_slice(&nk.to_repr());
    b[64..].copy_from_slice(&rivk.to_repr());
    orchard::keys::FullViewingKey::from_bytes(&b).ok_or_else(|| "that ak does not make an Orchard viewing key (not a valid ak)".to_string())
}

/// A deposit's diversifier index: 11 bytes of the tag under this module's domain (every Orchard index is a valid address).
fn deposit_index(tag: &[u8]) -> [u8; 11] {
    let h = blake3::Hasher::new_derive_key("MUSD/zec-vault/deposit-index/v1").update(tag).finalize();
    let mut d = [0u8; 11];
    d.copy_from_slice(&h.as_bytes()[..11]);
    d
}

/// `vault_address {ak_hex, vault_seed_hex, tag_hex}`: the deposit's unified address (an Orchard receiver alone) and its diversifier.
fn vault_address<P: Parameters>(params: &P, v: &serde_json::Value) -> Result<serde_json::Value, String> {
    let fvk = vault_fvk(v)?;
    let tag = hex::decode(v["tag_hex"].as_str().ok_or("no tag")?).map_err(|_| "the tag is not hex")?;
    let a = fvk.address_at(zip32::DiversifierIndex::from(deposit_index(&tag)), orchard::keys::Scope::External);
    let ua = zcash_keys::address::UnifiedAddress::from_receivers(Some(a), None, None, None, None).ok_or("no address")?;
    Ok(serde_json::json!({ "address": ua.encode(params), "diversifier_hex": hex::encode(a.diversifier().as_array()) }))
}

impl<P: Parameters + Clone + Send + Sync + 'static> Wallet<P> {
    /// `vault_init {ak_hex, vault_seed_hex, servers, birth_ms?}`: the vault's VIEW-ONLY account. ⭐ A-F319 v13 (Codex REVIEW
    /// c15bb5aaae88ebeb: a view made at the tip after a payout never sees that payout): born at the last Zcash height whose block
    /// time is at or before `birth_ms` (the node's `zec_watch::key_birth_ms`: the vault key's start on its own chain, less a day),
    /// found over block times three custodians agree on ([`birth_height_at`]), so a view made at any later moment, on a new machine
    /// or after its store was lost, scans every deposit to that key and every payout from it. A view of the same key born LATER than
    /// that (made at the tip by an older build) never saw what came before: its store is set aside ([`Self::set_aside`]) and the view
    /// made again at the right height. Without `birth_ms` it is born at the agreed tip, as before. Answers the account's birthday.
    async fn vault_init(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        let fvk = vault_fvk(v)?;
        let ufvk = zcash_keys::keys::UnifiedFullViewingKey::from_orchard_fvk(fvk).map_err(|e| format!("the vault's unified viewing key: {e:?}"))?;
        let servers = servers_of(v);
        let want = v["birth_ms"].as_u64();
        if let Ok(id) = Self::account(&db) {
            let birth = u64::from(u32::from(db.get_account_birthday(id).map_err(|e| format!("the vault view's birthday: {e}"))?));
            if db.get_account_for_ufvk(&ufvk).map_err(|e| e.to_string())?.is_none() {
                return Err("this vault view's store holds another key's account".into()); // one store a key (`keyed`)
            }
            let young = match want {
                Some(ms) => {
                    let ((tip, _), _) = agreed_tip(&servers).await?;
                    birth_height_at(&self.params, &servers, tip, ms / 1000).await? < birth
                }
                _ => false,
            };
            if !young {
                return Ok(serde_json::json!({ "ready": true, "birth_height": birth }));
            }
            drop(db);
            self.set_aside()?;
            db = self.open()?;
        }
        let ((tip, _), _) = agreed_tip(&servers).await?;
        let at = match want {
            Some(ms) => birth_height_at(&self.params, &servers, tip, ms / 1000).await?,
            None => tip,
        };
        let birthday = birthday_at(&self.params, &servers, at).await?;
        db.update_chain_tip(zcash_protocol::consensus::BlockHeight::from_u32(u32::try_from(tip).unwrap_or(u32::MAX)).max(birthday.height())).map_err(|e| format!("the chain tip was not recorded: {e}"))?;
        db.import_account_ufvk("zec-vault", &ufvk, &birthday, zcash_client_backend::data_api::AccountPurpose::ViewOnly, None)
            .map_err(|e| format!("the vault's view was not created: {e}"))?;
        Ok(serde_json::json!({ "ready": true, "birth_height": u32::from(birthday.height()) }))
    }

    /// `vault_received {}`: every note the vault's view holds at its Orchard receivers, in BOTH pools those receivers take (each row
    /// names its `pool`), with its diversifier, value and mined height (unmined: null), read from the store's own tables
    /// (zcash_client_sqlite 0.23's `orchard_received_notes`, `ironwood_received_notes` and `transactions`, `wallet/db.rs:555-578`).
    /// ⭐ A-F250 (lane eco, 2026-12-07): from NU6.3 a deposit shielded from anywhere but an Orchard note lands in Ironwood at the
    /// deposit's own address, and this read took Orchard alone, so the node's `zec_watch::reading` (which sums by diversifier) never
    /// saw it: the person's ZEC sat in the vault, never credited.
    /// ⭐ A-F351 (lane claude-bridge, 2026-12-15): asked with `addresses: true`, each note also names its `address`, the deposit
    /// address it was paid to in the spelling `vault_address` serves (the Orchard receiver alone, at the note's own diversifier and
    /// the key's external scope), so the node names the deposit a note was minted as (`zec_payout::minted_deposits`) and releases it
    /// once its key can mint no more. Unasked (the watcher's every poll), no address is derived: `null`.
    fn vault_received(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let fvk = if v["addresses"].as_bool() == Some(true) { Some(vault_fvk(v)?) } else { None };
        let address_of = |d: &[u8]| -> Option<String> {
            let fvk = fvk.as_ref()?;
            let d = orchard::keys::Diversifier::from_bytes(<[u8; 11]>::try_from(d).ok()?);
            let a = fvk.address(d, orchard::keys::Scope::External); // CLASSICAL-CRYPTO-EXEMPT: the vault's own Orchard receiver (bridge endpoint)
            zcash_keys::address::UnifiedAddress::from_receivers(Some(a), None, None, None, None).map(|u| u.encode(&self.params))
        };
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let mut st = conn
            .prepare(
                "SELECT 'orchard', n.diversifier, n.value, t.txid, t.mined_height, n.action_index FROM orchard_received_notes n \
                 JOIN transactions t ON t.id_tx = n.transaction_id WHERE n.is_change = 0 \
                 UNION ALL \
                 SELECT 'ironwood', n.diversifier, n.value, t.txid, t.mined_height, n.action_index FROM ironwood_received_notes n \
                 JOIN transactions t ON t.id_tx = n.transaction_id WHERE n.is_change = 0",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                let d = r.get::<_, Vec<u8>>(1)?;
                Ok(serde_json::json!({
                    "pool": r.get::<_, String>(0)?,
                    "diversifier_hex": hex::encode(&d),
                    "address": address_of(&d),
                    "zat": r.get::<_, i64>(2)?,
                    "txid_hex": hex::encode(r.get::<_, Vec<u8>>(3)?),
                    "mined_height": r.get::<_, Option<i64>>(4)?,
                    "action_index": r.get::<_, i64>(5)?,
                }))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "notes": rows }))
    }

    /// `vault_received_tagged {memo_hex}`: ⭐ A-F334 v2 — the MINED transactions in which this key's view received a note carrying
    /// exactly this memo, in either pool (each once, display txid, the height it was mined at), and the height the view knows: the
    /// receiving twin of `vault_tagged`. A replaced key's hand-over carries its pair's memo, so every custodian holding the receiving
    /// key's view finds it from the chain alone, whoever sent it, after a restart or with a store made again (`vault_sync` completes
    /// every mined transaction's bytes, so the memo is stored).
    fn vault_received_tagged(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        if let Some(prefix) = v["memo_prefix_hex"].as_str() {
            return self.vault_received_prefixed(prefix, v["above_height"].as_u64().unwrap_or(0));
        }
        let memo = zcash_protocol::memo::MemoBytes::from_bytes(&hex::decode(v["memo_hex"].as_str().ok_or("no memo")?).map_err(|_| "the memo is not hex")?)
            .map_err(|e| format!("the memo does not fit a Zcash memo: {e:?}"))?;
        let db = self.open()?;
        let tip = db.chain_height().map_err(|e| e.to_string())?.map(u32::from);
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let mut st = conn.prepare(RECEIVED_TAGGED).map_err(|e| e.to_string())?;
        let rows = st.query_map([memo.as_slice().to_vec()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))).map_err(|e| e.to_string())?;
        let mut found = Vec::new();
        for row in rows {
            let (id, h) = row.map_err(|e| e.to_string())?;
            let id: [u8; 32] = id.try_into().map_err(|_| "a stored txid is not 32 bytes")?;
            found.push(serde_json::json!({ "txid": zcash_protocol::TxId::from_bytes(id).to_string(), "mined_height": h }));
        }
        Ok(serde_json::json!({ "found": found, "tip": tip }))
    }

    /// `vault_received_tagged {memo_prefix_hex, above_height}`: ⭐ A-F339 v2 — every note (either pool) this key's view received in a
    /// transaction mined above `above_height` (0 when absent) whose memo begins with these bytes (1 to 512), with its transaction and
    /// its whole memo, and how far the view scanned every block: `{found: [{txid, mined_height, memo_hex}], tip, scanned_height}`. A
    /// hand-over's memo carries the giving key and its archive after the pair's head, so it is found by its head, or by its first
    /// byte when the giving key is the one sought; a reader that keeps the height it read to reads each note once.
    fn vault_received_prefixed(&self, prefix_hex: &str, above: u64) -> Result<serde_json::Value, String> {
        let prefix = hex::decode(prefix_hex).map_err(|_| "the memo prefix is not hex")?;
        if prefix.is_empty() || prefix.len() > 512 {
            return Err("a memo prefix is 1 to 512 bytes".into());
        }
        let db = self.open()?;
        let tip = db.chain_height().map_err(|e| e.to_string())?.map(u32::from);
        let scanned = db.block_fully_scanned().map_err(|e| e.to_string())?.map(|b| u32::from(b.block_height()));
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let mut st = conn.prepare(RECEIVED_PREFIXED).map_err(|e| e.to_string())?;
        let width = i64::try_from(prefix.len()).map_err(|_| "prefix width")?;
        let above = i64::try_from(above).map_err(|_| "the height is out of range")?;
        let rows = st
            .query_map(rusqlite::params![prefix, width, above], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?)))
            .map_err(|e| e.to_string())?;
        let mut found = Vec::new();
        for row in rows {
            let (id, h, memo, own) = row.map_err(|e| e.to_string())?;
            let id: [u8; 32] = id.try_into().map_err(|_| "a stored txid is not 32 bytes")?;
            // ⭐ A-F339 v4 ZEC: `change`, the note came back in a transaction that spent this key's notes (its own spend)
            found.push(serde_json::json!({ "txid": zcash_protocol::TxId::from_bytes(id).to_string(), "mined_height": h, "memo_hex": hex::encode(memo), "change": own != 0 }));
        }
        Ok(serde_json::json!({ "found": found, "tip": tip, "scanned_height": scanned }))
    }

    /// `vault_sends {above_height, after_txid_hex, sends_max}`: ⭐ A-F339 v4 ZEC — this key's own mined sends (transactions that spent
    /// its notes, either pool) through the height its view scanned every block, ordered by height then txid, after the cursor
    /// (`above_height`, 0 when absent; with `after_txid_hex`, the sends at that height after that txid too), at most `sends_max` (64
    /// when absent), each with the memo of the output it paid away (to an address not of this key: a payout's leg tag, a hand-over's
    /// memo), and where the next page starts: `read_to`, with `read_to_txid_hex` when the page ended inside that height (opaque: the
    /// store's own txid bytes, handed back as `after_txid_hex`). A send whose bytes the store does not hold yet (`vault_sync` completes
    /// them) ends the page before it. ⭐ (Codex's review of 70804d90d) a height split across pages, or holding more sends than a page,
    /// is read on and never listed again (`sends_page`); a send mined above the scanned height is not listed (a send in a block not
    /// yet scanned may come before it).
    fn vault_sends(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let above = v["above_height"].as_u64().unwrap_or(0);
        let after = match v["after_txid_hex"].as_str() {
            Some(h) => Some(hex::decode(h).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or("after_txid_hex is not a 32-byte txid")?),
            None => None,
        };
        let most = usize::try_from(v["sends_max"].as_u64().unwrap_or(64).clamp(1, 1024)).map_err(|_| "sends_max")?;
        let db = self.open()?;
        let tip = db.chain_height().map_err(|e| e.to_string())?.map(u32::from);
        let scanned = db.block_fully_scanned().map_err(|e| e.to_string())?.map(|b| u64::from(u32::from(b.block_height())));
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let mut st = conn.prepare(OWN_SENDS).map_err(|e| e.to_string())?;
        let (above_i, limit) = (i64::try_from(above).map_err(|_| "the height is out of range")?, i64::try_from(most + 1).map_err(|_| "sends_max")?);
        let scanned_i = scanned.map_or(Ok(-1), i64::try_from).map_err(|_| "the height is out of range")?;
        let rows = st
            .query_map(rusqlite::params![above_i, limit, scanned_i, after.map(|a| a.to_vec())], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<Vec<u8>>>(2)?, r.get::<_, i64>(3)?))
            })
            .map_err(|e| e.to_string())?;
        let mut listed: Vec<(u64, [u8; 32], bool, Option<Vec<u8>>)> = Vec::new();
        for row in rows {
            let (id, h, memo, whole) = row.map_err(|e| e.to_string())?;
            let h = u64::try_from(h).map_err(|_| "a stored height is negative")?;
            let id: [u8; 32] = id.try_into().map_err(|_| "a stored txid is not 32 bytes")?;
            listed.push((h, id, whole != 0, memo));
        }
        let keys: Vec<(u64, [u8; 32], bool)> = listed.iter().map(|(h, id, whole, _)| (*h, *id, *whole)).collect();
        let (n, (read_to, next)) = sends_page(&keys, most, (above, after), scanned);
        let found: Vec<serde_json::Value> = listed
            .into_iter()
            .take(n)
            .map(|(h, id, _, memo)| serde_json::json!({ "txid": zcash_protocol::TxId::from_bytes(id).to_string(), "mined_height": h, "memo_hex": memo.map(hex::encode) }))
            .collect();
        Ok(serde_json::json!({ "found": found, "tip": tip, "scanned_height": scanned, "read_to": read_to, "read_to_txid_hex": next.map(hex::encode) }))
    }
}

/// ⭐ A-F339 v4 ZEC (Codex's review of 70804d90d) — ONE PAGE OF A VIEW'S OWN SENDS: `rows` are the sends after the cursor `at`
/// (height, and the txid at that height after which they start, `None` for none), through the scanned height, ordered by height then
/// txid, at most `most + 1` of them, each `(height, txid, whole)`. How many lead the page (at most `most`, ending before the first
/// send its store has not completed), and the cursor the next page starts from: the page's last send when the page stopped early (or
/// `at` when it lists none), else the end of the scanned height. A height split across pages, or holding more sends than a page, is
/// so read on, never listed twice, and the cursor never moves back.
fn sends_page(rows: &[(u64, [u8; 32], bool)], most: usize, at: (u64, Option<[u8; 32]>), scanned: Option<u64>) -> (usize, (u64, Option<[u8; 32]>)) {
    let n = rows.iter().take(most).take_while(|(_, _, whole)| *whole).count();
    if n < rows.len() {
        return (n, n.checked_sub(1).map_or(at, |last| (rows[last].0, Some(rows[last].1))));
    }
    (n, scanned.filter(|s| *s >= at.0).map_or(at, |s| (s, None)))
}

/// ⭐ A-F339 v2 — every note (either pool) the view received in a transaction mined above height `?3` whose memo's first `?2` bytes
/// are `?1`: its txid, height, memo; ⭐ A-F339 v4 ZEC: and whether that transaction spent a note of this key (its own spend).
const RECEIVED_PREFIXED: &str = "SELECT t.txid, t.mined_height, n.memo, (EXISTS (SELECT 1 FROM orchard_received_note_spends s WHERE s.transaction_id = t.id_tx) \
     OR EXISTS (SELECT 1 FROM ironwood_received_note_spends s WHERE s.transaction_id = t.id_tx)) FROM transactions t \
     JOIN orchard_received_notes n ON n.transaction_id = t.id_tx WHERE t.mined_height > ?3 AND n.memo IS NOT NULL AND substr(n.memo, 1, ?2) = ?1 \
     UNION ALL SELECT t.txid, t.mined_height, n.memo, (EXISTS (SELECT 1 FROM orchard_received_note_spends s WHERE s.transaction_id = t.id_tx) \
     OR EXISTS (SELECT 1 FROM ironwood_received_note_spends s WHERE s.transaction_id = t.id_tx)) FROM transactions t \
     JOIN ironwood_received_notes n ON n.transaction_id = t.id_tx WHERE t.mined_height > ?3 AND n.memo IS NOT NULL AND substr(n.memo, 1, ?2) = ?1";

/// ⭐ A-F339 v4 ZEC — the view's own mined sends (transactions that spent a note of this key, either pool) through the scanned height
/// `?3`, after the cursor: mined above height `?1`, or at `?1` with a txid after `?4` (NULL: none at `?1`), ordered by height then
/// txid (the stored bytes), at most `?2`: txid, height, the memo of its first output to an address not of this store, and whether
/// the store holds its bytes (`vault_sync` completed it).
const OWN_SENDS: &str = "SELECT t.txid, t.mined_height, (SELECT s.memo FROM sent_notes s WHERE s.transaction_id = t.id_tx AND s.to_account_id IS NULL \
     ORDER BY s.output_pool, s.output_index LIMIT 1), t.raw IS NOT NULL FROM transactions t WHERE t.mined_height <= ?3 AND \
     (t.mined_height > ?1 OR (t.mined_height = ?1 AND t.txid > ?4)) AND \
     (EXISTS (SELECT 1 FROM orchard_received_note_spends s WHERE s.transaction_id = t.id_tx) \
     OR EXISTS (SELECT 1 FROM ironwood_received_note_spends s WHERE s.transaction_id = t.id_tx)) ORDER BY t.mined_height, t.txid LIMIT ?2";

/// ⭐ A-F334 v2 — the mined transactions in which the view received a note (either pool) carrying exactly memo `?1`, each once.
const RECEIVED_TAGGED: &str = "SELECT t.txid, t.mined_height FROM transactions t WHERE t.mined_height IS NOT NULL AND (\
     EXISTS (SELECT 1 FROM orchard_received_notes n WHERE n.transaction_id = t.id_tx AND n.memo = ?1) OR \
     EXISTS (SELECT 1 FROM ironwood_received_notes n WHERE n.transaction_id = t.id_tx AND n.memo = ?1))";

// ⭐⭐ B5-PAYOUT — THE VAULT'S PAYOUT AS A PCZT (ZIP 374), SIGNED BY THE CUSTODIANS' FROST ROUND (the node's `frost_zec`).
// One payout per transaction: the round's proposer builds and proves it (`vault_pczt`: Orchard's Halo 2, no trusted setup) and
// hands every custodian the PCZT; each custodian READS it (`vault_inspect`: the outputs it pays, the sighash, each action's
// `alpha` and `rk`) and signs only when the outputs are exactly the payout its own book rebuilt (the node's lane decides; never a
// message handed to it). The signatures come back as `(action index, 64-byte RedPallas signature)` and `vault_finish` applies them
// (`Signer::apply_orchard_signature` verifies each under the action's `rk`), extracts the transaction and hands it to a custodian's
// zebrad. `alpha` is read through the PCZT's own types (`orchard::pczt::Spend`'s public getters), the route ZIP 374 gives an
// external signer. SCALE: one transaction a payout, a constant of the payout, never of the vault's history.
// AI RESISTANT: (c) the threshold key; a PCZT whose outputs differ from a custodian's book is refused by that custodian before any
// share is made.
// CLASSICAL-CRYPTO-EXEMPT: Zcash's own transaction, proofs and signatures, on Zcash's chain.

fn pczt_of(v: &serde_json::Value) -> Result<pczt::Pczt, String> {
    let b = hex::decode(v["pczt_hex"].as_str().ok_or("no pczt")?).map_err(|_| "the pczt is not hex")?;
    pczt::Pczt::parse(&b).map_err(|e| format!("the pczt does not parse: {e:?}"))
}

/// The Orchard-family balance of an account: the sum over its pools (Orchard, Ironwood) of (spendable, arriving), in zatoshis.
/// Saturating: a sum past u64 cannot be a real Zcash amount (21 M ZEC is 2.1e15 zat).
fn orchard_family_balance(pools: &[zcash_client_backend::data_api::Balance]) -> (u64, u64) {
    pools.iter().fold((0u64, 0u64), |(s, p), b| {
        let arriving = (b.change_pending_confirmation() + b.value_pending_spendability()).map_or(0, |z| z.into_u64());
        (s.saturating_add(b.spendable_value().into_u64()), p.saturating_add(arriving))
    })
}

/// One Orchard-family bundle of a payout PCZT, VERIFIED, into the custodian's view: every action's value commitment opens to the
/// values it shows (`verify_cv_net`), every output is the note it shows (`verify_note_commitment`: recipient and value bind its
/// `cmx`), and every spend still to be signed is a note of the vault's own key (`verify_rk` and `verify_nullifier` under the
/// vault's FVK): what ZIP 374's Verifier role runs before a signer signs. `base` is the bundle's first index in the payout's one
/// index space (Orchard's actions first, then Ironwood's). Adds the bundle's spends and outputs to `spent` and `paid`.
fn view_bundle<P: Parameters>(
    params: &P,
    pool: &str,
    base: usize,
    bundle: &orchard::pczt::Bundle,
    fvk: Option<&orchard::keys::FullViewingKey>,
    actions: &mut Vec<serde_json::Value>,
    spent: &mut u64,
    paid: &mut u64,
) -> Result<(), String> {
    use ff::PrimeField;
    bundle.verify_cross_address_restriction().map_err(|e| format!("the payout's {pool} part breaks its pool's address rule: {e:?}"))?;
    for (i, a) in bundle.actions().iter().enumerate() {
        let tag = format!("the payout's {pool} action {i}");
        a.verify_cv_net().map_err(|e| format!("{tag}: its value commitment does not open to the values it shows ({e:?})"))?;
        a.output().verify_note_commitment(a.spend()).map_err(|e| format!("{tag}: its output is not the note it shows ({e:?})"))?;
        let needs_sig = a.spend().spend_auth_sig().is_none();
        if needs_sig {
            let f = fvk.ok_or_else(|| format!("{tag}: a spend to sign and no vault key to check it against"))?;
            a.spend().verify_rk(Some(f)).map_err(|e| format!("{tag}: the spend to sign is not under the vault's key ({e:?})"))?;
            a.spend().verify_nullifier(Some(f)).map_err(|e| format!("{tag}: the spend to sign is not a note of the vault's ({e:?})"))?;
        }
        // both values are present: verify_cv_net refused an action missing either
        let spend_zat = a.spend().value().map(|v| v.inner()).ok_or_else(|| format!("{tag}: no spend value"))?;
        let out_zat = a.output().value().map(|v| v.inner()).ok_or_else(|| format!("{tag}: no output value"))?;
        *spent = spent.checked_add(spend_zat).ok_or("the payout's spends overflow")?;
        *paid = paid.checked_add(out_zat).ok_or("the payout's outputs overflow")?;
        let to = a.output().recipient().map(|r| {
            zcash_keys::address::UnifiedAddress::from_receivers(Some(r), None, None, None, None).map(|u| u.encode(params)).unwrap_or_default()
        });
        // ⭐ A-F319 v13: the memo the output carries, as the vault's outgoing key recovers it (the payout is built with that key,
        // `OvkPolicy::Sender`), the same bytes the redeemer decrypts: a custodian signs only a payout whose memo is its leg's tag.
        // Recovery checks the note against the action's own commitment; an output the key did not make shows no memo.
        // ⭐ A-F339 v4 ZEC: an output to the vault itself (its change, built under `OvkPolicy::Sender` with no outgoing key) shows
        // the memo the vault's own store decrypts from it with its incoming keys, whatever outgoing key its builder chose, so a
        // custodian signs only change carrying no memo or the naming it forms itself (the node's `judge_reading`)
        let own = a.output().recipient().zip(fvk).is_some_and(|(r, f)| f.scope_for_address(&r).is_some());
        let memo = match fvk {
            Some(f) if own => [orchard::keys::Scope::External, orchard::keys::Scope::Internal]
                .iter()
                .map(|s| a.decrypt_output_with_ivk(&orchard::keys::PreparedIncomingViewingKey::new(&f.to_ivk(*s)), *bundle.bundle_version()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("{tag}: no note encryption is defined for its bundle ({e:?})"))?
                .into_iter()
                .flatten()
                .next()
                .map(|(_, _, m)| hex::encode(m)),
            Some(f) => a
                .recover_output_with_ovk(&f.to_ovk(orchard::keys::Scope::External), *bundle.bundle_version())
                .map_err(|e| format!("{tag}: no note encryption is defined for its bundle ({e:?})"))?
                .map(|(_, _, m)| hex::encode(m)),
            None => None,
        };
        actions.push(serde_json::json!({
            "memo_hex": memo,
            "index": base + i,
            "pool": pool,
            "pool_index": i,
            "alpha_hex": a.spend().alpha().map(|s| hex::encode(s.to_repr())),
            "rk_hex": hex::encode(<[u8; 32]>::from(a.spend().rk())),
            "to": to,
            "own": own,
            "zat": out_zat,
            "spend_zat": spend_zat,
            "needs_sig": needs_sig,
        }));
    }
    Ok(())
}

/// ⭐⭐ A-F250 VAULT-VIEW-COMPLETE (lane eco, 2026-12-07): what a custodian checks before it signs — the PCZT's sighash and EVERY
/// action of BOTH Orchard-family bundles, VERIFIED (`view_bundle`), in one index space (Orchard's first, then Ironwood's), each with
/// its pool, `alpha`, `rk`, whether its spend still needs a signature (`needs_sig`: a real vault spend; the IO finalizer already
/// signed the dummies), its output (recipient, value, `own`: change back to the vault by the vault's own key) and its spend value;
/// and `fee_zat`, what the payout leaves to the miner (Σ verified spends − Σ verified outputs, the whole fee: a PCZT with any
/// transparent or Sapling part is refused, the vault never makes one).
/// WHY: this view read the Orchard bundle alone and took each output's recipient and value as the proposer wrote them, while every
/// custodian's FROST share signs a sighash over the WHOLE transaction (zec_payout.rs `judge_reading`). One proposing custodian could
/// add a transparent, Sapling or Ironwood output, or show an Orchard output as the redeemer's while its `cmx` paid itself, and take
/// everything the spends carried beyond the payout. READ, not run (docs/ZEC-IRONWOOD-DEEP-AUDIT-20261207.md item 3).
/// AI RESISTANT: (a)+(c) a lying proposer's PCZT fails a check here (a commitment that does not open, a spend not of the vault, an
/// output the view does not list) before any share is made. SCALE: linear in the payout's own actions; nothing of the vault's history.
fn pczt_view<P: Parameters>(params: &P, p: pczt::Pczt, fvk: Option<&orchard::keys::FullViewingKey>) -> Result<serde_json::Value, String> {
    if !p.transparent().inputs().is_empty() || !p.transparent().outputs().is_empty() {
        return Err("the payout carries a transparent input or output, which the vault never makes: refused".into());
    }
    if !p.sapling().spends().is_empty() || !p.sapling().outputs().is_empty() {
        return Err("the payout carries a Sapling spend or output, which the vault never makes: refused".into());
    }
    let sighash = pczt::roles::signer::Signer::new(p.clone()).map_err(|e| format!("the pczt cannot be signed: {e:?}"))?.shielded_sighash();
    // ⭐ A-F319: the id the mined payout will carry, known to every custodian that reads the PCZT, whoever hands it to Zcash. ZIP 244
    // keeps authorizing data (signatures, proofs) out of the txid, and zcash_primitives computes a transaction's txid with this same
    // digester over its effects (`TxIdDigester` is generic over the authorization), so signing and extracting never change it.
    let effects = p.clone().into_effects().map_err(|e| format!("the payout's effects do not extract: {e:?}"))?;
    let txid = zcash_primitives::transaction::txid::to_txid(effects.version(), effects.consensus_branch_id(), &effects.digest(zcash_primitives::transaction::txid::TxIdDigester))
        .ok_or("the payout's transaction version has no ZIP 244 txid")?;
    let expiry = u32::from(effects.expiry_height());
    let mut actions = Vec::new();
    let (mut spent, mut paid) = (0u64, 0u64);
    use pczt::roles::verifier::{OrchardError, Verifier};
    let v = Verifier::new(p)
        .with_orchard::<String, _>(|b| view_bundle(params, "orchard", 0, b, fvk, &mut actions, &mut spent, &mut paid).map_err(OrchardError::Custom)) // CLASSICAL-CRYPTO-EXEMPT: verifying Zcash's own Orchard actions (bridge endpoint)
        .map_err(|e| format!("the payout's Orchard part is refused: {e:?}"))?;
    let base = actions.len();
    let _ = v
        .with_ironwood::<String, _>(|b| view_bundle(params, "ironwood", base, b, fvk, &mut actions, &mut spent, &mut paid).map_err(OrchardError::Custom)) // CLASSICAL-CRYPTO-EXEMPT: verifying Zcash's own Ironwood actions (bridge endpoint)
        .map_err(|e| format!("the payout's Ironwood part is refused: {e:?}"))?;
    let fee = spent.checked_sub(paid).ok_or("the payout's outputs exceed its spends")?;
    Ok(serde_json::json!({ "sighash_hex": hex::encode(sighash), "actions": actions, "fee_zat": fee, "txid": txid.to_string(), "expiry_height": expiry }))
}

impl<P: Parameters + Clone + Send + Sync + 'static> Wallet<P> {
    /// `vault_pczt {to, zat}`: the payout built from the vault's notes, PROVEN, as a PCZT, with what every custodian checks.
    fn vault_pczt(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        let proposal = self.propose(&mut db, v)?;
        let id = Self::account(&db)?;
        let p = zcash_client_backend::data_api::wallet::create_pczt_from_proposal::<_, _, Infallible, _, Infallible, _>(
            &mut db,
            &self.params,
            &SystemClock,
            &mut os(),
            id,
            OvkPolicy::Sender,
            &proposal,
            None,
            zcash_primitives::transaction::builder::BundlePadding::DEFAULT,
        )
        .map_err(|e| format!("the payout was not built: {e}"))?;
        // the circuit of the payout's own consensus branch (NU6.2's fixed circuit, NU6.3's), as Zcash's own builder picks it, for
        // EACH Orchard-family bundle the payout carries (⭐ A-F250: from NU6.3 the backend spends the vault's Ironwood notes in an
        // Ironwood bundle, which needs its own proof; a bundle with no action needs none)
        let branch = zcash_protocol::consensus::BranchId::for_height(&self.params, BlockHeight::from(proposal.min_target_height()));
        let pk_for = |pool| {
            zcash_primitives::transaction::components::orchard::bundle_version_for_branch(branch, pool)
                .map(|v| orchard::circuit::ProvingKey::build(v.circuit_version())) // CLASSICAL-CRYPTO-EXEMPT: Orchard's Halo 2 proving key (bridge endpoint)
                .ok_or("this Zcash height carries no such pool")
        };
        let mut prover = pczt::roles::prover::Prover::new(p);
        if prover.requires_orchard_proof() {
            prover = prover.create_orchard_proof(&mut os(), &pk_for(orchard::ValuePool::Orchard)?).map_err(|e| format!("the payout's Orchard proof failed: {e:?}"))?;
        }
        if prover.requires_ironwood_proof() {
            prover = prover.create_ironwood_proof(&mut os(), &pk_for(orchard::ValuePool::Ironwood)?).map_err(|e| format!("the payout's Ironwood proof failed: {e:?}"))?;
        }
        let proven = prover.finish();
        let mut out = pczt_view(&self.params, proven.clone(), Some(&vault_fvk(v)?))?;
        out["pczt_hex"] = serde_json::json!(hex::encode(proven.serialize().map_err(|e| format!("{e:?}"))?));
        Ok(out)
    }

    /// `vault_tx {txid}`: the height a payout the vault sent was mined at (null while unmined), the chain tip the view knows, and
    /// ⭐ A-F319 v13 (Codex REVIEW 917eb564b150bb80) `scanned_height`, the height below which this view has scanned EVERY block:
    /// the node takes absence only through it (a view still catching up has not looked), and depth only over blocks it scanned.
    /// A store that cannot be read is an error, never an absent payout.
    fn vault_tx(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let txid = zcash_protocol::TxId::from_hex(v["txid"].as_str().ok_or("no txid")?).ok_or("that is not a Zcash txid")?;
        let db = self.open()?;
        let tip = db.chain_height().map_err(|e| e.to_string())?.map(u32::from);
        let scanned = db.block_fully_scanned().map_err(|e| e.to_string())?.map(|b| u32::from(b.block_height()));
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let mined: Option<i64> = match conn.query_row("SELECT mined_height FROM transactions WHERE txid = ?1", [txid.as_ref().to_vec()], |r| r.get::<_, Option<i64>>(0)) {
            Ok(h) => h,
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(format!("the vault view could not be read: {e}")),
        };
        Ok(serde_json::json!({ "mined_height": mined, "tip": tip, "scanned_height": scanned }))
    }

    /// ⭐ A-F334 `vault_moved {txid}`: what one transaction did, read from THIS key's own store: the height it was mined at (null
    /// while unmined or unknown), how far this view has scanned every block, its fee and its Orchard-family action count read from
    /// its raw bytes (which `vault_sync` stores; null while it has not; null for a transaction with a transparent or Sapling part,
    /// whose fee this store cannot see whole), and each note THIS key received in it: its diversifier, value and memo. How every
    /// custodian of a vault's current key judges a hand-over's fee (the node's `zec_payout::judge_handover_cost`) without any view
    /// of the key that gave it. A store that cannot be read is an error, never an empty answer.
    fn vault_moved(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let txid = zcash_protocol::TxId::from_hex(v["txid"].as_str().ok_or("no txid")?).ok_or("that is not a Zcash txid")?;
        let db = self.open()?;
        let tip = db.chain_height().map_err(|e| e.to_string())?.map(u32::from);
        let scanned = db.block_fully_scanned().map_err(|e| e.to_string())?.map(|b| u32::from(b.block_height()));
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let (mined, raw): (Option<i64>, Option<Vec<u8>>) =
            match conn.query_row("SELECT mined_height, raw FROM transactions WHERE txid = ?1", [txid.as_ref().to_vec()], |r| Ok((r.get(0)?, r.get(1)?))) {
                Ok(row) => row,
                Err(rusqlite::Error::QueryReturnedNoRows) => (None, None),
                Err(e) => return Err(format!("the vault view could not be read: {e}")),
            };
        let (mut fee, mut actions): (Option<u64>, Option<u64>) = (None, None);
        if let (Some(h), Some(raw)) = (mined, raw) {
            let height = BlockHeight::from(u32::try_from(h).map_err(|_| "a stored height is out of range")?);
            let branch = zcash_protocol::consensus::BranchId::for_height(&self.params, height);
            let tx = zcash_primitives::transaction::Transaction::read(&raw[..], branch).map_err(|e| format!("a stored transaction does not read: {e}"))?;
            if tx.transparent_bundle().is_none() && tx.sapling_bundle().is_none() {
                let pools = [tx.orchard_bundle(), tx.ironwood_bundle()];
                fee = pools.iter().flatten().try_fold(0i64, |t, b| t.checked_add(i64::from(*b.value_balance()))).and_then(|f| u64::try_from(f).ok());
                actions = u64::try_from(pools.iter().flatten().map(|b| b.actions().len()).sum::<usize>()).ok();
            }
        }
        let mut received = Vec::new();
        for pool in ["orchard", "ironwood"] {
            let q = format!("SELECT n.diversifier, n.value, n.memo FROM {pool}_received_notes n JOIN transactions t ON t.id_tx = n.transaction_id WHERE t.txid = ?1");
            let mut st = conn.prepare(&q).map_err(|e| e.to_string())?;
            let rows = st
                .query_map([txid.as_ref().to_vec()], |r| {
                    Ok(serde_json::json!({
                        "diversifier_hex": hex::encode(r.get::<_, Vec<u8>>(0)?),
                        "zat": r.get::<_, i64>(1)?,
                        "memo_hex": r.get::<_, Option<Vec<u8>>>(2)?.map(hex::encode),
                    }))
                })
                .map_err(|e| e.to_string())?;
            for row in rows {
                received.push(row.map_err(|e| format!("the vault view could not be read: {e}"))?);
            }
        }
        Ok(serde_json::json!({ "mined_height": mined, "tip": tip, "scanned_height": scanned, "fee_zat": fee, "actions": actions, "received": received }))
    }

    /// `vault_sync {servers}`: the vault's view scanned to the agreed tip (as `sync`), then ⭐ A-F319 v13 its own sends completed:
    /// each mined transaction of the view whose full data the store lacks (a spend compact scanning found by its nullifier; compact
    /// blocks carry no memo) is fetched from the agreed server and decrypted with the vault's viewing key, the backend's own
    /// enhancement step (`decrypt_and_store_transaction`, which stores the raw transaction, so none is fetched twice), so every
    /// output the vault's outgoing key made, a payout's memo included, is in the store for `vault_tagged`. At most `ENHANCE_MAX` a
    /// call, picked at random, so one the server never gives can never hold back the rest (oldest first, 64 such would).
    async fn vault_sync(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let servers = servers_of(v);
        let ((tip, _), mut client) = agreed_tip(&servers).await?;
        let mut db = self.open()?;
        Self::account(&db)?; // A-F319 v13: a store that lost its view says so, and the node makes the view again (`vault_init`)
        let cache = MemCache::default();
        zcash_client_backend::sync::run(&mut client, &self.params, &cache, &mut db, BATCH).await.map_err(|e| format!("the Zcash sync stopped: {e}"))?;
        let want: Vec<(Vec<u8>, i64)> = {
            let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
            let mut st = conn
                .prepare("SELECT txid, mined_height FROM transactions WHERE raw IS NULL AND mined_height IS NOT NULL ORDER BY random() LIMIT ?1")
                .map_err(|e| e.to_string())?;
            let rows = st.query_map([ENHANCE_MAX], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))).map_err(|e| e.to_string())?;
            rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?
        };
        let mut enhanced = 0u32;
        for (txid, h) in want {
            let Ok(height) = u32::try_from(h).map(BlockHeight::from_u32) else { continue };
            let Ok(raw) = client.get_transaction(TxFilter { block: None, index: 0, hash: txid }).await else { continue };
            let branch = zcash_protocol::consensus::BranchId::for_height(&self.params, height);
            let Ok(tx) = zcash_primitives::transaction::Transaction::read(&raw.into_inner().data[..], branch) else { continue };
            zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(&self.params, &mut db, &tx, Some(height))
                .map_err(|e| format!("a vault transaction was not stored: {e}"))?;
            enhanced += 1;
        }
        Ok(serde_json::json!({ "tip": tip, "enhanced": enhanced }))
    }

    /// `vault_tagged {memo_hex}`: ⭐ A-F319 v13 — the vault's own mined sends with an output carrying exactly this memo (a payout's
    /// leg tag, `vault_sync` having completed them), each with the height it was mined at, and the height the view knows: what a
    /// custodian reads to find a released leg's payment on its own, whoever proposed it and whether or not this custodian was there.
    fn vault_tagged(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let memo = zcash_protocol::memo::MemoBytes::from_bytes(&hex::decode(v["memo_hex"].as_str().ok_or("no memo")?).map_err(|_| "the memo is not hex")?)
            .map_err(|e| format!("the memo does not fit a Zcash memo: {e:?}"))?;
        let db = self.open()?;
        let tip = db.chain_height().map_err(|e| e.to_string())?.map(u32::from);
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let mut st = conn
            .prepare("SELECT t.txid, t.mined_height FROM sent_notes s JOIN transactions t ON t.id_tx = s.transaction_id WHERE s.memo = ?1 AND t.mined_height IS NOT NULL")
            .map_err(|e| e.to_string())?;
        let rows = st.query_map([memo.as_slice().to_vec()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))).map_err(|e| e.to_string())?;
        let mut found = Vec::new();
        for row in rows {
            let (id, h) = row.map_err(|e| e.to_string())?;
            let id: [u8; 32] = id.try_into().map_err(|_| "a stored txid is not 32 bytes")?;
            found.push(serde_json::json!({ "txid": zcash_protocol::TxId::from_bytes(id).to_string(), "mined_height": h }));
        }
        Ok(serde_json::json!({ "found": found, "tip": tip }))
    }

    /// `vault_finish {pczt_hex, sigs: [{index, sig_hex}], servers}`: the custodians' signatures applied, each to its action in the
    /// payout's one index space (`pczt_view`: Orchard's actions first, then Ironwood's) and verified there under the action's `rk`,
    /// the transaction extracted (each bundle's proof verified under its own circuit) and handed to custodians until one takes it.
    async fn vault_finish(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let p = pczt_of(v)?;
        let orchard_actions = p.orchard().actions().len();
        let mut signer = pczt::roles::signer::Signer::new(p).map_err(|e| format!("the pczt cannot be signed: {e:?}"))?;
        for s in v["sigs"].as_array().ok_or("no signatures")? {
            let i = s["index"].as_u64().ok_or("a signature names no action")? as usize;
            let raw: [u8; 64] = hex::decode(s["sig_hex"].as_str().ok_or("no signature")?).map_err(|_| "a signature is not hex")?.try_into().map_err(|_| "a signature is not 64 bytes")?;
            let sig = orchard::primitives::redpallas::Signature::from(raw); // CLASSICAL-CRYPTO-EXEMPT: Zcash's own spend-auth signature (bridge endpoint)
            match i.checked_sub(orchard_actions) {
                None => signer.apply_orchard_signature(i, sig),
                Some(j) => signer.apply_ironwood_signature(j, sig),
            }
            .map_err(|e| format!("the signature for action {i} does not verify under its rk: {e:?}"))?;
        }
        let mut db = self.open()?;
        // no fixed key: the extractor verifies each Orchard-family bundle under the circuit its own bundle version names, which it
        // derives from the PCZT's consensus branch (pczt 0.10 `roles/tx_extractor/orchard.rs`), so an Ironwood bundle is checked
        // under its own circuit too
        let txid = zcash_client_backend::data_api::wallet::extract_and_store_transaction_from_pczt::<_, zcash_client_sqlite::ReceivedNoteId>(
            &mut db,
            &SystemClock,
            &mut os(),
            signer.finish(),
            None,
            None,
        )
        .map_err(|e| format!("the payout was not extracted: {e}"))?;
        let tx = db.get_transaction(txid).map_err(|e| e.to_string())?.ok_or("the extracted transaction is not in the store")?;
        let mut data = Vec::new();
        tx.write(&mut data).map_err(|e| e.to_string())?;
        for s in &servers_of(v) {
            let Ok(mut c) = connect(s).await else { continue };
            if let Ok(r) = c.send_transaction(RawTransaction { data: data.clone(), height: 0 }).await {
                if r.into_inner().error_code == 0 {
                    return Ok(serde_json::json!({ "txid": txid.to_string() }));
                }
            }
        }
        Err("no custodian's zebrad took the payout; it was built but not broadcast (it expires on its own)".into())
    }
}

async fn handle<P: Parameters + Clone + Send + Sync + 'static>(w: &Wallet<P>, vault: &Wallet<P>, req: &serde_json::Value) -> Result<serde_json::Value, String> {
    let p = &req["params"];
    match req["method"].as_str().unwrap_or("") {
        "init" => w.init(p).await,
        "address" => w.address(),
        "sync" => w.sync(p).await,
        "balance" => w.balance(),
        "quote" => w.quote(p),
        "send" => w.send(p, None).await,
        // Older helpers reject this method instead of silently ignoring a new field.
        "send_reviewed" => w.send(p, Some(p["fee_zat"].as_u64().ok_or("missing reviewed Zcash fee")?)).await,
        // ⭐ A-F341 v16 — one transaction of this wallet's own (a custodian's witness): mined height and how far it scanned, as a view's
        "tx" => w.vault_tx(p),
        // ⭐ A-F341 v16 — hand over a transaction this wallet built with `send`'s `prepare`
        "rebroadcast" => w.rebroadcast(p).await,
        // custodian mode: the vault's view (B5-FVK / B5-WATCH)
        "vault_address" => vault_address(&w.params, p),
        "vault_inspect" => pczt_view(&w.params, pczt_of(p)?, Some(&vault_fvk(p)?)),
        "vault_init" => vault.keyed(p, true)?.vault_init(p).await,
        "vault_sync" => vault.keyed(p, false)?.vault_sync(p).await,
        "vault_tagged" => vault.keyed(p, false)?.vault_tagged(p),
        "vault_received" => vault.keyed(p, false)?.vault_received(p),
        "vault_received_tagged" => vault.keyed(p, false)?.vault_received_tagged(p),
        "vault_sends" => vault.keyed(p, false)?.vault_sends(p),
        "vault_balance" => vault.keyed(p, false)?.vault_balance(p),
        "vault_moved" => vault.keyed(p, false)?.vault_moved(p),
        "vault_pczt" => vault.keyed(p, false)?.vault_pczt(p),
        "vault_quote" => vault.keyed(p, false)?.quote(p),
        "vault_tx" => vault.keyed(p, false)?.vault_tx(p),
        "vault_finish" => vault.keyed(p, false)?.vault_finish(p).await,
        other => Err(format!("unknown method {other}")),
    }
}

impl<P: Parameters + Clone + Send + Sync + 'static> Wallet<P> {
    /// ⭐ A-F319 v13 (Codex REVIEW 3482298e33b6d0cb) — THE VIEW OF THE VAULT KEY A CALL NAMES (`ak_hex`, `vault_seed_hex`): its own
    /// store, `zec-vault-<first 16 hex of ak>.sqlite` beside the one an older build kept, holding that key's account alone, so a
    /// rotated key is followed in its own view while every earlier key's view, and its history, stays as it was. An older build's
    /// one store becomes the key's own when its account is that key's (renamed, nothing rescanned). Only `vault_init` (`make`)
    /// makes a store; any other call for a key with no store answers "no Zcash account yet", so no reading stands for a view
    /// that does not exist yet.
    fn keyed(&self, v: &serde_json::Value, make: bool) -> Result<Wallet<P>, String> {
        let name = vault_store_name(v["ak_hex"].as_str().unwrap_or("")).ok_or("no vault key (ak_hex)")?;
        let view = Wallet { params: self.params.clone(), path: self.path.with_file_name(name) };
        if !view.path.exists() && self.path.exists() {
            let ufvk = zcash_keys::keys::UnifiedFullViewingKey::from_orchard_fvk(vault_fvk(v)?).map_err(|e| format!("the vault's unified viewing key: {e:?}"))?;
            let ours = self.open()?.get_account_for_ufvk(&ufvk).map_err(|e| e.to_string())?.is_some();
            if ours {
                for suffix in ["", "-wal", "-shm"] {
                    let from = PathBuf::from(format!("{}{suffix}", self.path.display()));
                    if from.exists() {
                        std::fs::rename(&from, PathBuf::from(format!("{}{suffix}", view.path.display()))).map_err(|e| format!("the older vault view was not taken over: {e}"))?;
                    }
                }
            }
        }
        if !make && !view.path.exists() {
            return Err("no Zcash account yet (init first)".into());
        }
        Ok(view)
    }
}

fn read_request(stream: &TcpStream) -> Option<serde_json::Value> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut len = 0usize;
    let mut line = String::new();
    while reader.read_line(&mut line).ok()? > 0 {
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        line.clear();
    }
    let mut body = vec![0u8; len.min(64 * 1024)];
    reader.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

fn serve<P: Parameters + Clone + Send + Sync + 'static>(params: P, data: PathBuf, listen: &str) -> Result<(), String> {
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let vault = Wallet { params: params.clone(), path: data.join("zec-vault.sqlite") };
    let w = Wallet { params, path: data.join("zec-wallet.sqlite") };
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    if !listener.local_addr().map_err(|e| e.to_string())?.ip().is_loopback() {
        return Err("zec-light listens on loopback only".into());
    }
    eprintln!("[zec-light] ready on {listen}");
    // one request at a time: the store has one writer
    for stream in listener.incoming().flatten() {
        let Some(req) = read_request(&stream) else { continue };
        let id = req["id"].clone();
        let reply = match rt.block_on(handle(&w, &vault, &req)) {
            Ok(result) => serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(e) => serde_json::json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": e } }),
        };
        let b = reply.to_string();
        let mut s = stream;
        if let Err(e) = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), b) {
            eprintln!("[zec-light] the answer did not reach the wallet: {e}");
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let (Some(data), Some(listen)) = (arg("--data"), arg("--listen")) else {
        eprintln!("usage: zec-light --data <dir> --listen 127.0.0.1:<port> --network main|test|regtest");
        std::process::exit(2);
    };
    let data = PathBuf::from(data);
    let r = match arg("--network").as_deref().unwrap_or("main") {
        "main" => serve(Network::MainNetwork, data, &listen),
        "test" => serve(Network::TestNetwork, data, &listen),
        // a regtest zebrad's activation heights, all at 1 unless named (`--nu7 <h>`): NOT MEASURED against zebrad's own regtest
        // defaults; the live UI flow's rig names them from its zebrad.toml
        "regtest" => {
            let h = |k: &str, d: u32| Some(BlockHeight::from_u32(arg(k).and_then(|v| v.parse().ok()).unwrap_or(d)));
            let local = zcash_protocol::local_consensus::LocalNetwork {
                overwinter: h("--overwinter", 1),
                sapling: h("--sapling", 1),
                blossom: h("--blossom", 1),
                heartwood: h("--heartwood", 1),
                canopy: h("--canopy", 1),
                nu5: h("--nu5", 1),
                nu6: h("--nu6", 1),
                nu6_1: h("--nu6_1", 1),
                nu6_2: h("--nu6_2", 1),
                nu6_3: h("--nu6_3", 1),
                nu7: arg("--nu7").and_then(|v| v.parse().ok()).map(BlockHeight::from_u32),
            };
            serve(local, data, &listen)
        }
        other => Err(format!("unknown network {other}")),
    };
    if let Err(e) = r {
        eprintln!("[zec-light] {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_holding_rescans_once_and_waits_for_contiguous_history() {
        assert_eq!(holding_rescan_start(1120, 1120, Some(100), 1), Some(100));
        for saved in [90, 100] {
            assert_eq!(holding_rescan_start(saved, 1120, Some(100), 1), None);
        }
        assert_eq!(holding_rescan_start(99, 100, Some(1), 1), Some(0));
        assert_eq!(holding_rescan_start(1, 100, Some(1), 1), None);
        assert_eq!(holding_rescan_start(10, 100, None, 10), None);
        for incomplete in [None, Some(99), Some(1119)] {
            assert!(require_holding_scan(1120, incomplete).is_err());
        }
        assert!(require_holding_scan(1120, Some(1120)).is_ok());
        assert!(require_holding_scan(0, None).is_ok());
    }

    #[test]
    fn restored_holding_includes_change_and_receipts_older_than_the_tip() {
        let first = 100;
        for tip in [100, 101, 1120, 2130, u64::MAX] {
            assert_eq!(holding_birth_start(tip, Some(first)), 100);
        }
        for (tip, activation) in [(99, Some(first)), (0, Some(1)), (100, Some(1)), (100, None)] {
            assert_eq!(holding_birth_start(tip, activation), 0);
        }
    }

    /// ⭐ H5b PIN — THE RULE: a tip, a tree state or any value a payment rests on is read only where three custodians' answers are
    /// identical; two, or three with one disagreeing, is no answer (fail closed); a majority of three among four is an answer.
    /// TWO-PARTY-REVIEWED: a pure function of the custodians' answers; the cross-node claim is the live UI flow (row H5c).
    #[test]
    fn h5b_a_zcash_read_counts_only_what_three_custodians_agree_on() {
        assert_eq!(agreed(&[7u64, 7, 7]), Some(7));
        assert_eq!(agreed(&[7u64, 7]), None, "⛔ two answers are not three");
        assert_eq!(agreed(&[7u64, 7, 8]), None, "⛔ one disagreeing answer voids the read");
        assert_eq!(agreed(&[7u64, 8, 7, 7]), Some(7), "three of four agree");
        assert_eq!(agreed::<u64>(&[]), None);
    }

    /// ⭐ B5-FVK PIN — THE VAULT'S DEPOSIT ADDRESSES: from a valid `ak` (here an Orchard spending key's own, standing in for the
    /// FROST group key the node's `frost_zec` pin proves even-y) and the vault's seed, one tag always gives the same unified address
    /// with an Orchard receiver, two tags give two, the address decodes back to that receiver, and an `ak` that is not a valid
    /// Orchard key is refused. TWO-PARTY-REVIEWED: a pure derivation every custodian runs alike; the cross-node claim (a deposit to
    /// this address seen by the custodians' scans) is the zec-bridge real-node check, row B5-RUN.
    #[test]
    fn b5_a_deposit_tag_names_one_orchard_address_of_the_vault() {
        let sk = orchard::keys::SpendingKey::from_bytes([7u8; 32]).unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let ak_hex = hex::encode(&fvk.to_bytes()[..32]);
        let seed_hex = hex::encode([9u8; 32]);
        let p = Network::TestNetwork;
        let at = |tag: &[u8]| vault_address(&p, &serde_json::json!({ "ak_hex": ak_hex, "vault_seed_hex": seed_hex, "tag_hex": hex::encode(tag) })).unwrap();
        let a = at(b"deposit-1");
        assert_eq!(a, at(b"deposit-1"), "one tag, one address, every time");
        assert_ne!(a["address"], at(b"deposit-2")["address"], "two tags, two addresses");
        let decoded = Address::decode(&p, a["address"].as_str().unwrap()).expect("the address decodes");
        assert!(matches!(&decoded, Address::Unified(ua) if ua.has_orchard()), "an Orchard receiver");
        let bad = vault_address(&p, &serde_json::json!({ "ak_hex": hex::encode([0xffu8; 32]), "vault_seed_hex": seed_hex, "tag_hex": "00" }));
        assert!(bad.is_err(), "⛔ an ak that is not an Orchard key is refused");
    }

    // ⭐⭐ A-F250 VAULT-VIEW-COMPLETE PINS (lane eco, 2026-12-07). Real PCZTs built by Zcash's own builder, creator and IO finalizer
    // (the route `create_pczt_from_proposal` takes), read by `pczt_view`, the view every custodian signs by. A regtest network with
    // every upgrade at 1; `nu6_3` decides whether new value goes to Ironwood (the rig's chain, `zec_bridge.py:72`) or Orchard (a
    // chain before NU6.3). The fee is the builder's own ZIP-317 fee for the transaction's actions (`get_fee`), never typed.

    const PAY: u64 = 600_000;

    fn regtest(nu6_3: bool) -> zcash_protocol::local_consensus::LocalNetwork {
        let one = Some(BlockHeight::from_u32(1));
        zcash_protocol::local_consensus::LocalNetwork {
            overwinter: one,
            sapling: one,
            blossom: one,
            heartwood: one,
            canopy: one,
            nu5: one,
            nu6: one,
            nu6_1: one,
            nu6_2: one,
            nu6_3: if nu6_3 { one } else { None },
            nu7: None,
        }
    }

    fn key(b: u8) -> orchard::keys::FullViewingKey {
        orchard::keys::FullViewingKey::from(&orchard::keys::SpendingKey::from_bytes([b; 32]).unwrap())
    }

    /// A note of `fvk`'s worth `zat`, in the pool `version` names, alone in its tree: the note, its path, the tree's anchor.
    fn held(fvk: &orchard::keys::FullViewingKey, zat: u64, version: orchard::note::NoteVersion, salt: u8) -> (orchard::Note, orchard::tree::MerklePath, orchard::Anchor) {
        use incrementalmerkletree::{Hashable, Level};
        let rho = orchard::note::Rho::from_bytes(&[salt; 32]).unwrap();
        let rseed = orchard::note::RandomSeed::from_bytes([salt.wrapping_add(100); 32], &rho).unwrap();
        let note = orchard::Note::from_parts(fvk.address_at(0u32, orchard::keys::Scope::External), orchard::value::NoteValue::from_raw(zat), rho, rseed, version).unwrap();
        let auth = core::array::from_fn(|i| orchard::tree::MerkleHashOrchard::empty_root(Level::from(i as u8)));
        let path = orchard::tree::MerklePath::from_parts(0, auth);
        let anchor = path.root(orchard::note::ExtractedNoteCommitment::from(note.commitment()));
        (note, path, anchor)
    }

    /// A PCZT in which the vault (`key(1)`) pays the redeemer (`key(2)`'s external address) `PAY` and takes its change back to its
    /// own internal address, plus a transparent output of `t_zat` when non-zero (what the vault never makes). After NU6.3 the vault
    /// spends one Orchard note (1,000,000) and one Ironwood note (500,000) and every output is Ironwood; before NU6.3 it spends one
    /// Orchard note (1,500,000) and every output is Orchard. Returns the IO-finalized PCZT, the network, the fee, the redeemer.
    fn pczt_paying(nu6_3: bool, t_zat: u64) -> (pczt::Pczt, zcash_protocol::local_consensus::LocalNetwork, u64, orchard::Address) {
        use orchard::note::NoteVersion;
        use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
        use zcash_primitives::transaction::fees::zip317;
        use zcash_protocol::{memo::MemoBytes, value::Zatoshis};
        let (vault, redeemer) = (key(1), key(2).address_at(0u32, orchard::keys::Scope::External));
        let change_to = vault.address_at(0u32, orchard::keys::Scope::Internal);
        let net = regtest(nu6_3);
        let build = |change: u64| {
            let (o, i) = if nu6_3 { (held(&vault, 1_000_000, NoteVersion::V2, 1), Some(held(&vault, 500_000, NoteVersion::V3, 2))) } else { (held(&vault, 1_500_000, NoteVersion::V2, 1), None) };
            let mut b = Builder::new(net.clone(), BlockHeight::from_u32(10), BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: Some(o.2),
                ironwood_anchor: i.as_ref().map(|i| i.2),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            });
            b.add_orchard_spend::<zip317::FeeRule>(vault.clone(), o.0, o.1).unwrap();
            if let Some(i) = i {
                b.add_ironwood_spend::<zip317::FeeRule>(vault.clone(), i.0, i.1).unwrap();
                b.add_ironwood_output::<zip317::FeeRule>(None, redeemer, Zatoshis::const_from_u64(PAY), MemoBytes::empty()).unwrap();
                b.add_ironwood_output::<zip317::FeeRule>(None, change_to, Zatoshis::const_from_u64(change), MemoBytes::empty()).unwrap();
            } else {
                b.add_orchard_output::<zip317::FeeRule>(None, redeemer, Zatoshis::const_from_u64(PAY), MemoBytes::empty()).unwrap();
                b.add_orchard_output::<zip317::FeeRule>(None, change_to, Zatoshis::const_from_u64(change), MemoBytes::empty()).unwrap();
            }
            if t_zat > 0 {
                let to = zcash_transparent::address::TransparentAddress::PublicKeyHash([7u8; 20]);
                b.add_transparent_output(&to, Zatoshis::const_from_u64(t_zat)).unwrap();
            }
            b
        };
        // the fee counts actions, never values: ask the builder with any change, then build with the change that balances
        let fee = build(0).get_fee(&zip317::FeeRule::standard()).unwrap().into_u64();
        let change = 1_500_000 - PAY - t_zat - fee;
        let parts = build(change).build_for_pczt(os(), &zip317::FeeRule::standard()).unwrap().pczt_parts;
        let p = pczt::roles::creator::Creator::build_from_parts(parts).unwrap();
        let p = pczt::roles::io_finalizer::IoFinalizer::new(p).finalize_io(os()).unwrap();
        (p, net, fee, redeemer)
    }

    /// ⭐⭐ A-F250 PIN — EVERY POOL, VERIFIED, AND THE FEE: after NU6.3 a vault transaction that spends one Orchard and one Ironwood
    /// note of the vault's and pays in Ironwood is shown whole: both pools' actions in one index space (Orchard's first), both vault
    /// spends to sign, the redeemer's output (not the vault's own) and the vault's change (its own), and `fee_zat` the builder's
    /// own fee. RED on the view before the fix: it listed the Orchard bundle alone and named no fee.
    #[test]
    fn af250_the_vault_view_shows_every_pool_and_the_fee() {
        let (p, net, fee, redeemer) = pczt_paying(true, 0);
        let v = pczt_view(&net, p, Some(&key(1))).expect("an honest vault transaction is shown");
        assert_eq!(v["fee_zat"].as_u64(), Some(fee), "⛔ the view names the whole fee: {v}");
        let acts = v["actions"].as_array().unwrap();
        for (k, a) in acts.iter().enumerate() {
            assert_eq!(a["index"].as_u64(), Some(k as u64), "one index space, in order");
        }
        let pool_of = |a: &serde_json::Value| a["pool"].as_str().map(str::to_owned);
        let first_ironwood = acts.iter().position(|a| pool_of(a).as_deref() == Some("ironwood")).expect("⛔ the Ironwood bundle is shown");
        assert!(first_ironwood > 0 && acts[..first_ironwood].iter().all(|a| pool_of(a).as_deref() == Some("orchard")), "Orchard's actions first: {v}");
        let to_sign: Vec<(Option<String>, u64)> = acts.iter().filter(|a| a["needs_sig"] == true).map(|a| (pool_of(a), a["spend_zat"].as_u64().unwrap())).collect();
        assert_eq!(to_sign, vec![(Some("orchard".into()), 1_000_000), (Some("ironwood".into()), 500_000)], "⛔ both vault spends, each in its pool");
        // the builder shuffles a bundle's actions (orchard's `Builder::build`), so the outputs are compared as a set
        let mut outs: Vec<(u64, bool, Option<String>)> = acts.iter().filter(|a| a["zat"].as_u64() > Some(0)).map(|a| (a["zat"].as_u64().unwrap(), a["own"] == true, pool_of(a))).collect();
        outs.sort();
        let mut want = vec![(PAY, false, Some("ironwood".into())), (1_500_000 - PAY - fee, true, Some("ironwood".into()))];
        want.sort();
        assert_eq!(outs, want, "the redeemer's output and the change: {v}");
        let ua = zcash_keys::address::UnifiedAddress::from_receivers(Some(redeemer), None, None, None, None).unwrap().encode(&net);
        assert!(acts.iter().any(|a| a["to"] == ua.as_str() && a["zat"].as_u64() == Some(PAY)), "the redeemer's output names the redeemer");
    }

    /// ⭐⭐ A-F250 PIN — A PART THE VIEW CANNOT SHOW IS REFUSED: the same vault transaction with a transparent output (what a lying
    /// proposer adds to take the change) is refused, whether the chain is past NU6.3 or not. RED before the fix: the view showed the
    /// Orchard actions and said nothing of the transparent output every custodian's share would sign.
    #[test]
    fn af250_a_vault_transaction_with_a_transparent_output_is_refused() {
        for nu6_3 in [true, false] {
            let (p, net, _, _) = pczt_paying(nu6_3, 300_000);
            let r = pczt_view(&net, p, Some(&key(1)));
            assert!(r.as_ref().is_err_and(|e| e.contains("transparent")), "⛔ nu6_3={nu6_3}: a transparent output is refused, got {r:?}");
        }
    }

    /// ⭐⭐ A-F250 PIN — A SHOWN RECIPIENT IS THE NOTE'S: a vault transaction before NU6.3 whose redeemer output's recipient bytes are
    /// swapped for another key's (the note commitment still the redeemer's) is refused, so a view can never show one recipient while
    /// the transaction pays another; the honest bytes are shown. RED before the fix: the view read the recipient as written.
    #[test]
    fn af250_a_recipient_that_is_not_the_notes_is_refused() {
        let (p, net, _, redeemer) = pczt_paying(false, 0);
        let bytes = p.clone().serialize().unwrap();
        let (honest, thief) = (redeemer.to_raw_address_bytes(), key(3).address_at(0u32, orchard::keys::Scope::External).to_raw_address_bytes());
        let at: Vec<usize> = bytes.windows(43).enumerate().filter(|(_, w)| *w == honest).map(|(i, _)| i).collect();
        assert_eq!(at.len(), 1, "pin precondition: the redeemer's address is written once, in its output");
        let mut forged = bytes.clone();
        forged[at[0]..at[0] + 43].copy_from_slice(&thief);
        let forged = pczt::Pczt::parse(&forged).expect("the forged PCZT parses");
        assert!(pczt_view(&net, p, Some(&key(1))).is_ok(), "the honest transaction is shown");
        let r = pczt_view(&net, forged, Some(&key(1)));
        assert!(r.is_err(), "⛔ a recipient that is not the note's is refused, got {r:?}");
    }
}
