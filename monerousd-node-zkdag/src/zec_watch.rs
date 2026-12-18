// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ B5-WATCH — THE ZCASH DEPOSIT WATCHER: a custodian reads what each diversified Orchard deposit address of its vault received from
//! ITS OWN Zcash source (EXTERNAL-CHAIN code, the twin of `sol_watch`, `eth_watch`, `xmr_watch` and `btc_watch`;
//! docs/ZCASH-HOLD-AND-BRIDGE-DEEP-AUDIT-20261128.md "B5, decided").
//!
//! WHAT THIS IS. The cache the deposit door reads for a Zcash deposit, filled by this node's own reading of its own Zcash view: the
//! custodian's `zec-light` in vault mode (`MONEROUSD_ZEC_LIGHT_URL`, loopback only), which trial-decrypts the custodians' own
//! zebrad's compact blocks with the vault's incoming viewing key and lists every Orchard note the vault received with its
//! diversifier. A deposit address names exactly one diversifier (its Orchard receiver's first 11 bytes, ZIP 316 / the Orchard spec),
//! so a note is credited to the deposit whose address carries its diversifier. Nothing here decides anything for the chain: a mint is
//! two thirds of the vault's bond, each from its own source, through the existing deposit door.
//!
//! "CONFIRMED" IS [`CONFIRMATIONS`] DEEP. The matured figure is the zatoshis of the notes mined at least [`CONFIRMATIONS`] blocks
//! below the tip the view last synced to (librustzcash's own default for an untrusted receipt, `ConfirmationsPolicy::default`'s
//! `untrusted: 10`), never below the last reading; a note mined shallower, or not yet mined, is PENDING: displayed, never minted on.
//!
//! §9.6 (a source, not a door). SCALE: one view sync and one note listing per sweep, whatever the number of open deposits; the set is
//! the open deposits this node issued or was asked to attest, removed at settlement. AI RESISTANT: (c) one machine, deliberately: a
//! lying view misleads only its own custodian, and one custodian mints nothing. PRIVATE: the view is the custodians' own (its keys
//! never leave the vault's members), its source the custodians' own zebrad over their onions; nothing here is published.
//! BORROWED: THORChain's Bifrost observers; librustzcash's confirmation policy.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// The sweep cadence: the other watchers' (8 s).
const SWEEP_EVERY: Duration = Duration::from_secs(8);
/// The depth at which a received note matures (librustzcash `ConfirmationsPolicy::default().untrusted`).
pub const CONFIRMATIONS: u64 = 10;

#[derive(Default)]
struct DepositCache {
    /// the vault keys whose views this node follows, by `ak`: (view seed, birth time [`key_birth_ms`]); a key enters when this node
    /// derives one of its addresses or its ZEC payout lane holds its row (`adopt_vault`), and leaves when the lane no longer does
    /// (`retain_vaults`)
    vaults: BTreeMap<[u8; 32], ([u8; 32], u64)>,
    /// A-F319 v13: the views this process already made or found (`vault_init` once a view, not every sweep)
    inited: BTreeSet<([u8; 32], [u8; 32], u64)>,
    /// open deposits by diversifier (hex), with the address that named it
    want: BTreeMap<String, String>,
    /// (matured, pending) zatoshis by diversifier
    seen: BTreeMap<String, (u64, u64)>,
}

fn cache() -> MutexGuard<'static, DepositCache> {
    // ⭐ ONE CACHE PER PROCESS (lane sim-mesh, 2026-12-08): in the mesh the SIMULATED process's own (`process_ctx::PerProcess`).
    static CACHE: crate::process_ctx::PerProcess<Mutex<DepositCache>> = crate::process_ctx::PerProcess::new();
    let m = CACHE.get_or_init(|| Mutex::new(DepositCache::default()));
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The diversifier (hex) a Zcash deposit address names: its Orchard receiver's first 11 bytes. `None` for anything else.
#[must_use]
pub fn key_of(address: &str) -> Option<String> {
    struct Orchard(Option<[u8; 43]>);
    impl zcash_address::TryFromAddress for Orchard {
        type Error = ();
        fn try_from_unified(
            _net: zcash_protocol::consensus::NetworkType,
            data: zcash_address::unified::Address,
        ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
            use zcash_address::unified::Container;
            Ok(Orchard(data.items().into_iter().find_map(|r| match r {
                zcash_address::unified::Receiver::Orchard(b) => Some(b),
                _ => None,
            })))
        }
    }
    let a = zcash_address::ZcashAddress::try_from_encoded(address.trim()).ok()?;
    let Orchard(r) = a.convert::<Orchard>().ok()?;
    r.map(|b| b[..11].iter().map(|x| format!("{x:02x}")).collect())
}

/// Register a deposit address for sweeping. Only a Zcash address with an Orchard receiver is sweep work.
pub fn watch_issued_reserve(address: &str) -> bool {
    let Some(k) = key_of(address) else {
        eprintln!("[zec-watch] ⛔ REFUSED a reserve-watch registration: not a Zcash address with an Orchard receiver. Nothing added.");
        return false;
    };
    cache().want.insert(k, address.trim().to_string());
    true
}

/// Retire a deposit once it settled.
pub fn retire_reserve_watch(address: &str) {
    if let Some(k) = key_of(address) {
        let mut c = cache();
        c.want.remove(&k);
        c.seen.remove(&k);
    }
}

/// (matured zatoshis, pending zatoshis) this node's own view last showed at `address`; `None` for a deposit never read.
#[must_use]
pub fn confirmed_pending_cached(address: &str) -> Option<(u64, u64)> {
    cache().seen.get(&key_of(address)?).copied()
}

/// ⭐ ONE READING of one deposit from the view's notes: every note of `diversifier` mined at least [`CONFIRMATIONS`] below `tip`
/// matures; a shallower or unmined one is pending; matured never falls below `before` (the vault spends a deposit's note only after
/// its mint).
#[must_use]
pub fn reading(before: u64, tip: u64, diversifier: &str, notes: &[serde_json::Value]) -> (u64, u64) {
    let (mut matured, mut pending) = (0u64, 0u64);
    for n in notes.iter().filter(|n| n["diversifier_hex"].as_str() == Some(diversifier)) {
        let zat = n["zat"].as_u64().unwrap_or(0);
        match n["mined_height"].as_u64() {
            Some(h) if tip.saturating_sub(h) + 1 >= CONFIRMATIONS => matured = matured.saturating_add(zat),
            _ => pending = pending.saturating_add(zat),
        }
    }
    (matured.max(before), pending)
}

fn call(url: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(600)).build();
    let v: serde_json::Value = agent
        .post(url)
        .send_json(serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
        .map_err(|e| format!("zec-light: {e}"))?
        .into_json()
        .map_err(|e| format!("zec-light: {e}"))?;
    v.get("result").cloned().ok_or_else(|| v["error"]["message"].as_str().unwrap_or("zec-light gave no answer").to_string())
}

/// The custodian's Zcash view: `MONEROUSD_ZEC_LIGHT_URL`, a loopback URL only (never another machine).
#[must_use]
pub fn view_url() -> Option<String> {
    let u = crate::penv::var("MONEROUSD_ZEC_LIGHT_URL").ok()?.trim().trim_end_matches('/').to_string();
    (u.starts_with("http://127.0.0.1:") || u.starts_with("http://localhost:")).then_some(u)
}

/// The custodians' zebrad light-wallet endpoints the view syncs from (`MONEROUSD_ZEC_LWD_URLS`, comma separated). The ONE reader of
/// that setting: the watcher's sync and the payout lane's finish (`zec_payout`) both ask here.
pub(crate) fn servers() -> Vec<String> {
    servers_of(&crate::penv::var("MONEROUSD_ZEC_LWD_URLS").unwrap_or_default())
}

/// A comma-separated endpoint list as its endpoints: each trimmed, an empty one dropped, the order kept.
fn servers_of(list: &str) -> Vec<String> {
    list.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// ⭐ B5-LANE — THE VAULT'S DEPOSIT ADDRESS for a tag, derived by this custodian's own Zcash view from the vault's `ak` (the chain's
/// recorded FROST key) and the members' view seed (`frost_lane::view_seed`, this custodian's keystore): `None` without a view.
/// The vault it names (key row `since_tick`) becomes the one this node's sweep follows.
#[must_use]
pub fn vault_address(ak: &[u8; 32], seed: &[u8; 32], since_tick: u64, tag: &[u8; 32]) -> Option<String> {
    let url = view_url()?;
    let r = call(&url, "vault_address", serde_json::json!({ "ak_hex": hex32(ak), "vault_seed_hex": hex32(seed), "tag_hex": hex32(tag) })).ok()?;
    adopt_vault(ak, seed, since_tick);
    r["address"].as_str().map(str::to_string)
}

/// A day: the margin a vault view is born before its key's start, far wider than Zcash lets a block's time stray from the
/// median of the blocks before it (90 minutes) or the chain's own median time lags a fold.
pub const BIRTH_MARGIN_MS: u64 = 24 * 60 * 60 * 1000;

/// ⭐ A-F319 v13 (Codex REVIEW c15bb5aaae88ebeb) — THE BIRTH TIME OF A VAULT KEY'S VIEW, the ONE decider: the start of the key row's
/// own chain tick (`since_tick`, a CHAIN-OBJECT: the median time of the fold that made the key, `Node::chain_tick_at`) less
/// [`BIRTH_MARGIN_MS`]. No deposit reaches a key, and no payout leaves it, before its row is on the chain, so a view born then sees
/// every one of them, whenever and wherever it is made: on the key's first day, after a store was lost, on a new machine.
#[must_use]
pub fn key_birth_ms(since_tick: u64) -> u64 {
    since_tick.saturating_mul(crate::dag::MESH_TARGET_SPACING_MS).saturating_sub(BIRTH_MARGIN_MS)
}

/// ⭐ A-F319 v13 — the vault's keys this node's view follows (from a deposit address it derived, or its ZEC payout lane holding the
/// key row `since_tick`), so the view exists, born at [`key_birth_ms`], and is synced on a quiet chain too (no deposit watched):
/// its own sends are then completed (`vault_sync`) and a released leg's payment is found by its memo with no new deposit,
/// payment or burn.
pub fn adopt_vault(ak: &[u8; 32], seed: &[u8; 32], since_tick: u64) {
    cache().vaults.insert(*ak, (*seed, key_birth_ms(since_tick)));
}

/// ⭐ A-F319 v13 (Codex REVIEW 3482298e33b6d0cb) — the keys the ZEC payout lane still holds rows for (every live row of the vault,
/// the current one and those not yet retired): a key no longer among them is no longer swept (its view's store stays on disk).
pub fn retain_vaults(aks: &[[u8; 32]]) {
    cache().vaults.retain(|ak, _| aks.contains(ak));
}

/// The parameters naming one vault key's view (zec-light keeps a store a key).
fn key_params(ak: &[u8; 32], seed: &[u8; 32]) -> serde_json::Value {
    serde_json::json!({ "ak_hex": hex32(ak), "vault_seed_hex": hex32(seed), "servers": servers() })
}

/// ONE sweep: sync EVERY followed key's view (each made once a process at its key's birth, and again after its sync fails: a lost
/// store), list their notes, and refresh every watched deposit's reading from all of them, confirmations counted from the lowest
/// tip they synced to. A sweep with any view unread keeps every reading as it was.
pub fn sweep_now(url: &str) {
    let (vaults, inited) = { let c = cache(); (c.vaults.clone(), c.inited.clone()) };
    let (mut notes, mut tip, mut whole) = (Vec::new(), None::<u64>, true);
    for (ak, (seed, birth_ms)) in vaults {
        let key = key_params(&ak, &seed);
        let id = (ak, seed, birth_ms);
        if !inited.contains(&id) {
            let mut p = key.clone();
            p["birth_ms"] = serde_json::json!(birth_ms);
            if call(url, "vault_init", p).is_err() {
                whole = false;
                continue;
            }
            cache().inited.insert(id);
        }
        let Ok(sync) = call(url, "vault_sync", key.clone()) else {
            cache().inited.remove(&id); // a view that lost its store is made again at the next sweep
            whole = false;
            continue;
        };
        let (Some(t), Ok(rows)) = (sync["tip"].as_u64(), call(url, "vault_received", key)) else {
            whole = false;
            continue;
        };
        notes.extend(rows["notes"].as_array().cloned().unwrap_or_default());
        tip = Some(tip.map_or(t, |m| m.min(t)));
    }
    let Some(tip) = tip.filter(|_| whole) else { return };
    let mut c = cache();
    let want: Vec<String> = c.want.keys().cloned().collect();
    for k in want {
        let before = c.seen.get(&k).map_or(0, |s| s.0);
        let r = reading(before, tip, &k, &notes);
        c.seen.insert(k, r);
    }
}

/// Whether a sweep is due: ⭐ A-F319 v13 the node follows a vault view (it derived one of the key's addresses, or its payout lane
/// holds the key), so a quiet chain with no deposit still syncs the view that finds a released leg's payment. Every reading comes
/// from a key's view (one store a key), so a watched deposit with no view followed yet has nothing to read it: its reading is
/// kept as it was until a key is followed.
fn sweep_due(c: &DepositCache) -> bool {
    !c.vaults.is_empty()
}

/// Start the self-maintaining sweep exactly once. A node with no Zcash view sweeps nothing. Idempotent.
pub fn start_deposit_watch() {
    // ⭐ ONE WATCHER PER PROCESS, running AS that process (lane sim-mesh, 2026-12-08; `process_ctx`): each simulated node its own view.
    static STARTED: crate::process_ctx::PerProcess<std::sync::atomic::AtomicBool> = crate::process_ctx::PerProcess::new();
    if STARTED.get_or_init(|| std::sync::atomic::AtomicBool::new(false)).swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let pctx = crate::process_ctx::ProcessCtx::capture();
    std::thread::spawn(move || loop {
        pctx.adopt(); // every pass runs as the process that started the watcher (idempotent; a daemon: no-op)
        if sweep_due(&cache()) {
            if let Some(url) = view_url() {
                sweep_now(&url);
            }
        }
        crate::process_ctx::nap(SWEEP_EVERY);
    });
}

/// TEST-ONLY: plant a reading.
#[cfg(any(test, feature = "bridge-test-oracle"))]
pub fn inject_confirmed_for_test(address: &str, zat: u64) {
    if let Some(k) = key_of(address) {
        let mut c = cache();
        c.want.insert(k.clone(), address.to_string());
        c.seen.insert(k, (zat, 0));
    }
}

/// The deposits this node watches (their addresses), for the sweep's own diagnostics.
#[must_use]
pub fn watched() -> BTreeSet<String> {
    cache().want.values().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ B5-WATCH PIN — WHAT A ZCASH DEPOSIT COUNTS IS WHAT ZCASH BURIED TEN DEEP: a note mined ten blocks below the tip (inclusive)
    /// matures; nine deep, or unmined, is pending; only its own diversifier's notes count; a spend after the mint keeps the matured
    /// figure; a non-Zcash address is not sweep work, and an unread deposit is unconfirmed, not zero.
    /// TWO-PARTY-REVIEWED: one custodian's cache by nature; the cross-node claim is the zec-bridge check (row B5-RUN).
    #[test]
    fn a_zcash_deposit_matures_only_ten_blocks_deep() {
        let d = "00112233445566778899aa";
        let notes = vec![
            serde_json::json!({ "diversifier_hex": d, "zat": 5, "mined_height": 91 }),
            serde_json::json!({ "diversifier_hex": d, "zat": 7, "mined_height": 92 }),
            serde_json::json!({ "diversifier_hex": d, "zat": 3, "mined_height": null }),
            serde_json::json!({ "diversifier_hex": "ffffffffffffffffffffff", "zat": 100, "mined_height": 1 }),
        ];
        assert_eq!(reading(0, 100, d, &notes), (5, 10), "ten deep matures; nine deep and unmined are pending; another diversifier's note is not this deposit's");
        assert_eq!(reading(20, 100, d, &[]), (20, 0), "a spend after the mint is not a vanished deposit");
        assert!(!watch_issued_reserve("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"), "⛔ not a Zcash address");
        assert_eq!(confirmed_pending_cached("not an address"), None, "unread is unconfirmed");
    }

    /// ⭐ PILLAR 11 PIN — ONE READER OF THE LIGHT-WALLET ENDPOINTS: the list is split on commas, each trimmed, an empty one dropped,
    /// the order kept; nothing set is no endpoint (the view then syncs from none and reads nothing, never a guessed default); and
    /// `servers` is exactly that parse of the setting the process holds (the payout lane's finish reads the same function).
    /// TWO-PARTY-REVIEWED: one process's configuration read; the endpoints' use is the zec-bridge check (row B5-RUN).
    #[test]
    fn pillar11_the_light_wallet_endpoints_are_one_parse_of_one_setting() {
        assert_eq!(servers_of(" http://127.0.0.1:9067 ,,http://127.0.0.1:9068,  "), vec!["http://127.0.0.1:9067".to_string(), "http://127.0.0.1:9068".to_string()]);
        assert!(servers_of("").is_empty(), "nothing set is no endpoint");
        assert!(servers_of(" , ,").is_empty(), "⛔ blanks are never an endpoint");
        assert_eq!(servers(), servers_of(&crate::penv::var("MONEROUSD_ZEC_LWD_URLS").unwrap_or_default()), "the process's own setting, parsed once");
    }
}
