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
//! ORCHARD ONLY: the account's address carries an Orchard receiver alone (`UnifiedAddressRequest::ORCHARD`), change goes to Orchard,
//! and a send is refused unless its recipient carries an Orchard receiver. So no Sapling proof is ever made and the program carries no
//! Sapling parameters ([`NoSapling`] fails closed if one were ever asked for: the builder gets `None` and builds nothing).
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
use zcash_client_backend::proto::service::{compact_tx_streamer_client::CompactTxStreamerClient, BlockId, ChainSpec, RawTransaction};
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

impl<P: Parameters + Clone + Send + Sync + 'static> Wallet<P> {
    fn open(&self) -> Result<Db<P>, String> {
        let mut db = WalletDb::for_path(&self.path, self.params.clone(), SystemClock, os()).map_err(|e| format!("the Zcash store did not open: {e}"))?;
        zcash_client_sqlite::wallet::init::init_wallet_db(&mut db, None).map_err(|e| format!("the Zcash store did not initialize: {e}"))?;
        Ok(db)
    }

    fn account(db: &Db<P>) -> Result<zcash_client_sqlite::AccountUuid, String> {
        db.get_account_ids().map_err(|e| e.to_string())?.into_iter().next().ok_or_else(|| "no Zcash account yet (init first)".to_string())
    }

    /// `init {seed_hex, servers}`: the account from the seed, born at the agreed tip's tree state (a new holding has no history).
    async fn init(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        if Self::account(&db).is_ok() {
            return self.address();
        }
        let seed = seed_of(v)?;
        let servers = servers_of(v);
        let ((tip, _), _) = agreed_tip(&servers).await?;
        let ts = agreed_tree_state(&servers, tip.saturating_sub(1)).await?;
        let birthday = AccountBirthday::from_treestate(ts, None).map_err(|_| "the custodians' tree state does not read as a birthday")?;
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
        let cache = MemCache::default();
        zcash_client_backend::sync::run(&mut client, &self.params, &cache, &mut db, BATCH).await.map_err(|e| format!("the Zcash sync stopped: {e}"))?;
        Ok(serde_json::json!({ "tip": tip }))
    }

    fn balance(&self) -> Result<serde_json::Value, String> {
        let db = self.open()?;
        let id = Self::account(&db)?;
        let s = db.get_wallet_summary(ConfirmationsPolicy::default()).map_err(|e| e.to_string())?;
        let (spendable, pending, height) = match &s {
            Some(s) => {
                let b = s.account_balances().get(&id).map(|a| *a.orchard_balance());
                (b.map_or(0, |b| b.spendable_value().into_u64()), b.map_or(0, |b| (b.change_pending_confirmation() + b.value_pending_spendability()).map_or(0, |z| z.into_u64())), u32::from(s.fully_scanned_height()))
            }
            None => (0, 0, 0),
        };
        Ok(serde_json::json!({ "spendable_zat": spendable, "arriving_zat": pending, "scanned_height": height }))
    }

    fn propose(&self, db: &mut Db<P>, v: &serde_json::Value) -> Result<zcash_client_backend::proposal::Proposal<StandardFeeRule, zcash_client_sqlite::ReceivedNoteId>, String> {
        let to = v["to"].as_str().ok_or("no address")?.trim();
        let addr = Address::decode(&self.params, to).ok_or("that is not a Zcash address of this network")?;
        // ⭐ ORCHARD ONLY (the module doc): a recipient with no Orchard receiver is refused before anything is built
        match &addr {
            Address::Unified(ua) if ua.has_orchard() => {}
            _ => return Err("send to a Zcash unified address with an Orchard receiver (u1…): this wallet sends shielded through Orchard only".into()),
        }
        let zat = Zatoshis::from_u64(v["zat"].as_u64().ok_or("no amount")?).map_err(|_| "the amount is out of range")?;
        let id = Self::account(db)?;
        propose_standard_transfer_to_address::<_, _, Infallible>(
            db,
            &self.params,
            StandardFeeRule::Zip317,
            id,
            ConfirmationsPolicy::default(),
            &addr,
            zat,
            None,
            None,
            ShieldedProtocol::Orchard,
            None,
            None,
        )
        .map_err(|e| format!("the send cannot be made: {e}"))
    }

    /// `quote {to, zat}`: the ZIP 317 fee of this exact send, before anything is signed.
    fn quote(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        let p = self.propose(&mut db, v)?;
        let fee: u64 = p.steps().iter().map(|s| s.balance().fee_required().into_u64()).sum();
        Ok(serde_json::json!({ "fee_zat": fee }))
    }

    /// `send {to, zat, seed_hex, servers}`: built, proven and signed here; handed to custodians until one takes it.
    async fn send(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let seed = seed_of(v)?;
        let servers = servers_of(v);
        let mut db = self.open()?;
        let p = self.propose(&mut db, v)?;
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
        let mut sent = Vec::new();
        for txid in txids {
            let tx = db.get_transaction(txid).map_err(|e| e.to_string())?.ok_or("the built transaction is not in the store")?;
            let mut data = Vec::new();
            tx.write(&mut data).map_err(|e| e.to_string())?;
            let mut taken = false;
            for s in &servers {
                let Ok(mut c) = connect(s).await else { continue };
                if let Ok(r) = c.send_transaction(RawTransaction { data: data.clone(), height: 0 }).await {
                    if r.into_inner().error_code == 0 {
                        taken = true;
                        break;
                    }
                }
            }
            if !taken {
                return Err("no custodian took the transaction; it was built but not broadcast (it expires on its own)".into());
            }
            sent.push(txid.to_string());
        }
        Ok(serde_json::json!({ "txids": sent }))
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
    /// `vault_init {ak_hex, vault_seed_hex, servers}`: the vault's VIEW-ONLY account, born at the tip three custodians agree on.
    async fn vault_init(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut db = self.open()?;
        if Self::account(&db).is_ok() {
            return Ok(serde_json::json!({ "ready": true }));
        }
        let fvk = vault_fvk(v)?;
        let ufvk = zcash_keys::keys::UnifiedFullViewingKey::from_orchard_fvk(fvk).map_err(|e| format!("the vault's unified viewing key: {e:?}"))?;
        let servers = servers_of(v);
        let ((tip, _), _) = agreed_tip(&servers).await?;
        let ts = agreed_tree_state(&servers, tip.saturating_sub(1)).await?;
        let birthday = AccountBirthday::from_treestate(ts, None).map_err(|_| "the custodians' tree state does not read as a birthday")?;
        db.import_account_ufvk("zec-vault", &ufvk, &birthday, zcash_client_backend::data_api::AccountPurpose::ViewOnly, None)
            .map_err(|e| format!("the vault's view was not created: {e}"))?;
        Ok(serde_json::json!({ "ready": true }))
    }

    /// `vault_received {}`: every Orchard note the vault's view holds, with its diversifier, value and mined height (unmined: null),
    /// read from the store's own tables (zcash_client_sqlite 0.23's `orchard_received_notes` and `transactions`).
    fn vault_received(&self) -> Result<serde_json::Value, String> {
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let mut st = conn
            .prepare("SELECT n.diversifier, n.value, t.txid, t.mined_height, n.action_index FROM orchard_received_notes n JOIN transactions t ON t.id_tx = n.transaction_id WHERE n.is_change = 0")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(serde_json::json!({
                    "diversifier_hex": hex::encode(r.get::<_, Vec<u8>>(0)?),
                    "zat": r.get::<_, i64>(1)?,
                    "txid_hex": hex::encode(r.get::<_, Vec<u8>>(2)?),
                    "mined_height": r.get::<_, Option<i64>>(3)?,
                    "action_index": r.get::<_, i64>(4)?,
                }))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "notes": rows }))
    }
}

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

/// The PCZT's sighash, and for every Orchard action its `alpha`, `rk`, whether its spend still needs a signature (`needs_sig`: a
/// real vault spend; the IO finalizer already signed the dummies) and its output (recipient, value, and `own`: change back to the
/// vault, recognised by the vault's own key when `fvk` is given): what a custodian checks before it signs.
fn pczt_view<P: Parameters>(params: &P, p: pczt::Pczt, fvk: Option<&orchard::keys::FullViewingKey>) -> Result<serde_json::Value, String> {
    use ff::PrimeField;
    let sighash = pczt::roles::signer::Signer::new(p.clone()).map_err(|e| format!("the pczt cannot be signed: {e:?}"))?.shielded_sighash();
    let mut actions = Vec::new();
    let _ = pczt::roles::low_level_signer::Signer::new(p)
        .sign_orchard_with::<pczt::roles::low_level_signer::OrchardParseError, _>(|_, bundle, _| { // CLASSICAL-CRYPTO-EXEMPT: reading Zcash's own Orchard actions (bridge endpoint)
            for (i, a) in bundle.actions().iter().enumerate() {
                let to = a.output().recipient().map(|r| {
                    zcash_keys::address::UnifiedAddress::from_receivers(Some(r), None, None, None, None).map(|u| u.encode(params)).unwrap_or_default()
                });
                actions.push(serde_json::json!({
                    "index": i,
                    "alpha_hex": a.spend().alpha().map(|s| hex::encode(s.to_repr())),
                    "rk_hex": hex::encode(<[u8; 32]>::from(a.spend().rk())),
                    "to": to,
                    "own": a.output().recipient().zip(fvk).is_some_and(|(r, f)| f.scope_for_address(&r).is_some()),
                    "zat": a.output().value().map(|v| v.inner()),
                    "needs_sig": a.spend().spend_auth_sig().is_none(),
                }));
            }
            Ok(())
        });
    Ok(serde_json::json!({ "sighash_hex": hex::encode(sighash), "actions": actions }))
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
        // the circuit of the payout's own consensus branch (NU6.2's fixed circuit, NU6.3's), as Zcash's own builder picks it
        let branch = zcash_protocol::consensus::BranchId::for_height(&self.params, BlockHeight::from(proposal.min_target_height()));
        let version = zcash_primitives::transaction::components::orchard::bundle_version_for_branch(branch, orchard::ValuePool::Orchard)
            .ok_or("this Zcash height carries no Orchard pool")?
            .circuit_version();
        let pk = orchard::circuit::ProvingKey::build(version); // CLASSICAL-CRYPTO-EXEMPT: Orchard's Halo 2 proving key (bridge endpoint)
        let proven = pczt::roles::prover::Prover::new(p).create_orchard_proof(&mut os(), &pk).map_err(|e| format!("the payout's proof failed: {e:?}"))?.finish();
        let mut out = pczt_view(&self.params, proven.clone(), Some(&vault_fvk(v)?))?;
        out["pczt_hex"] = serde_json::json!(hex::encode(proven.serialize().map_err(|e| format!("{e:?}"))?));
        Ok(out)
    }

    /// `vault_tx {txid}`: the height a payout the vault sent was mined at (null while unmined) and the height its view synced to:
    /// what a custodian reads before it confirms the payout's release.
    fn vault_tx(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let txid = zcash_protocol::TxId::from_hex(v["txid"].as_str().ok_or("no txid")?).ok_or("that is not a Zcash txid")?;
        let db = self.open()?;
        let tip = db.chain_height().map_err(|e| e.to_string())?.map(u32::from);
        let conn = rusqlite::Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let mined: Option<i64> = conn
            .query_row("SELECT mined_height FROM transactions WHERE txid = ?1", [txid.as_ref().to_vec()], |r| r.get(0))
            .unwrap_or(None);
        Ok(serde_json::json!({ "mined_height": mined, "tip": tip }))
    }

    /// `vault_finish {pczt_hex, sigs: [{index, sig_hex}], servers}`: the custodians' signatures applied (each verified under its
    /// action's `rk`), the transaction extracted and handed to custodians until one takes it.
    async fn vault_finish(&self, v: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut signer = pczt::roles::signer::Signer::new(pczt_of(v)?).map_err(|e| format!("the pczt cannot be signed: {e:?}"))?;
        for s in v["sigs"].as_array().ok_or("no signatures")? {
            let i = s["index"].as_u64().ok_or("a signature names no action")? as usize;
            let raw: [u8; 64] = hex::decode(s["sig_hex"].as_str().ok_or("no signature")?).map_err(|_| "a signature is not hex")?.try_into().map_err(|_| "a signature is not 64 bytes")?;
            signer
                .apply_orchard_signature(i, orchard::primitives::redpallas::Signature::from(raw)) // CLASSICAL-CRYPTO-EXEMPT: Zcash's own spend-auth signature (bridge endpoint)
                .map_err(|e| format!("the signature for action {i} does not verify under its rk: {e:?}"))?;
        }
        let mut db = self.open()?;
        let next = db.chain_height().map_err(|e| e.to_string())?.ok_or("the vault's store holds no chain yet")? + 1;
        let branch = zcash_protocol::consensus::BranchId::for_height(&self.params, next);
        let version = zcash_primitives::transaction::components::orchard::bundle_version_for_branch(branch, orchard::ValuePool::Orchard)
            .ok_or("this Zcash height carries no Orchard pool")?
            .circuit_version();
        let vk = orchard::circuit::VerifyingKey::build(version); // CLASSICAL-CRYPTO-EXEMPT: Orchard's Halo 2 verifying key (bridge endpoint)
        let txid = zcash_client_backend::data_api::wallet::extract_and_store_transaction_from_pczt::<_, zcash_client_sqlite::ReceivedNoteId>(
            &mut db,
            &SystemClock,
            &mut os(),
            signer.finish(),
            None,
            Some(&vk),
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
        "send" => w.send(p).await,
        // custodian mode: the vault's view (B5-FVK / B5-WATCH)
        "vault_address" => vault_address(&w.params, p),
        "vault_init" => vault.vault_init(p).await,
        "vault_sync" => vault.sync(p).await,
        "vault_received" => vault.vault_received(),
        "vault_pczt" => vault.vault_pczt(p),
        "vault_inspect" => pczt_view(&w.params, pczt_of(p)?, Some(&vault_fvk(p)?)),
        "vault_quote" => vault.quote(p),
        "vault_tx" => vault.vault_tx(p),
        "vault_finish" => vault.vault_finish(p).await,
        other => Err(format!("unknown method {other}")),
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
}
