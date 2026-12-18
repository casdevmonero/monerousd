// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ CERT-SETTLE-HASHSIG RL5 / RL5b (docs/ROUND-LOCK-WIRING-DEEP-AUDIT-20261128.md) — THIS VALIDATOR'S LOCK VOTE KEY, OFF THE PATH, AND
//! ITS ROTATION.
//!
//! Each validator generates its OWN hash-based vote key (`usdm_decider::vote_sig::VoteKey`) from its own secret, drawn from OS entropy
//! and kept beside its identity key (`validator::node_vote_key_path`, mode 0600), never shared. Generation hashes every leaf once
//! (2^[`LOCK_VOTE_DEPTH`] leaves; NOT MEASURED in seconds on this machine), so it runs on its own thread at boot; until it is done, and
//! until the chain holds the key (`Class::VoteKey`, RL1), the node signs ML-DSA locks (both forms are valid, RL3), so nothing waits on
//! it. When it is done the round signer is installed in the lock signer (RL4) and the delegation is published, again each minute until
//! the chain holds it.
//! THE ONE-TIME RULE ACROSS A RESTART: an epoch of a key signs once. The epoch the next round spends is written to that key's own epoch
//! file BEFORE the round's vote exists ([`write_next_epoch`], a renamed file, fsynced), and a restarted signer resumes past it
//! (`RoundSigner::resume`), so a restart never signs an epoch twice (the role `LockGuard`'s write-ahead record plays for ML-DSA locks).
//! ROTATION (RL5b): once a key has spent [`ROTATE_AT`] of its epochs, the next key's secret is drawn (serial + 1, the `next` file), the
//! key generated beside the working one and delegated; when the chain holds it the `next` secret is renamed over the current one, the
//! new signer installed, and the old key's epoch file removed. Every step is safe to interrupt: the old key's epochs stay in its own
//! file until it is retired, and a key is only ever resumed from its own file.
//! LOCAL-STORAGE-REQUIRED: the vote key's secret is this validator's private key material (no proof, DA record or wire field may hold
//! a secret), and the epoch record is the one-time-signature write-ahead (a restart must know which epochs are spent before it signs,
//! as `LockGuard`'s table does for ML-DSA locks); neither is chain state and neither is read as authority over anyone else's value.
//! bound: at most four files of constant size beside the identity key — two secrets of 72 B (current, next) and two epoch records of
//! 4 B (current, next) — whatever the height.
//! LONG-TERM: a key lasts ≥ 3.9 days of rounds (`vote_sig::MIN_ROUND_MS`) and is replaced from three quarters of its life on, so a
//! validator holds one working key and at most one being generated; nothing accumulates.
//! PQ: Poseidon2 inside the key, ML-DSA-65 over the delegation. PRIVACY: each public vote key is published once.

use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The vote key's Merkle depth: 2^24 epochs (rounds).
pub const LOCK_VOTE_DEPTH: usize = 24;
/// The epoch from which the next key is generated (three quarters of the key's life).
pub const ROTATE_AT: u32 = (1u32 << LOCK_VOTE_DEPTH) / 4 * 3;

fn secret_path(next: bool) -> PathBuf {
    crate::validator::node_vote_key_path().with_extension(if next { "lock-vote-secret-next" } else { "lock-vote-secret" })
}

fn epoch_path(serial: u64) -> PathBuf {
    // two serials are live at most (the working key and the one being generated); each keeps its own record
    crate::validator::node_vote_key_path().with_extension(if serial % 2 == 0 { "lock-vote-epoch-even" } else { "lock-vote-epoch-odd" })
}

fn read_secret(next: bool) -> Option<([u8; 32], [u8; 32], u64)> {
    let b = std::fs::read(secret_path(next)).ok()?;
    if b.len() != 72 {
        return None;
    }
    Some((b[..32].try_into().ok()?, b[32..64].try_into().ok()?, u64::from_le_bytes(b[64..72].try_into().ok()?)))
}

/// Draw a new secret at `serial` from OS entropy and write it (0600) to the `next` file (or the current one when `next` is false).
fn write_new_secret(next: bool, serial: u64) -> Option<([u8; 32], [u8; 32], u64)> {
    let mut buf = [0u8; 72];
    getrandom::getrandom(&mut buf[..64]).ok()?;
    buf[64..72].copy_from_slice(&serial.to_le_bytes());
    let p = secret_path(next);
    let tmp = p.with_extension("lock-vote-secret.tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(&buf).ok()?;
        f.sync_all().ok()?;
    }
    std::fs::rename(&tmp, &p).ok()?;
    Some((buf[..32].try_into().ok()?, buf[32..64].try_into().ok()?, serial))
}

/// The current secret, made the first time. A current file of another shape is never overwritten (the operator reads it).
fn load_or_create() -> Option<([u8; 32], [u8; 32], u64)> {
    if std::fs::metadata(secret_path(false)).is_ok() {
        return read_secret(false);
    }
    write_new_secret(false, 1)
}

/// The epoch key `serial`'s signer resumes at (0 for a key that never voted).
#[must_use]
pub fn read_next_epoch(serial: u64) -> u32 {
    std::fs::read(epoch_path(serial)).ok().and_then(|b| b.get(..4).and_then(|x| x.try_into().ok()).map(u32::from_le_bytes)).unwrap_or(0)
}

/// ⭐ THE WRITE-AHEAD: record that key `serial`'s epochs below `next` are spent, durably, BEFORE the vote at `next − 1` exists. `false`
/// when the record cannot be written (the caller then signs ML-DSA and spends no epoch).
#[must_use]
pub fn write_next_epoch(serial: u64, next: u32) -> bool {
    let p = epoch_path(serial);
    let tmp = p.with_extension("lock-vote-epoch.tmp");
    let ok = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&next.to_le_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &p)
    })();
    ok.is_ok()
}

/// A generated signer for one secret, resumed past its own epoch record, and its public key's bytes.
fn signer_of(secret: [u8; 32], seed: [u8; 32], serial: u64) -> Option<(usdm_decider::vote_sig::RoundSigner, Vec<u8>)> {
    let t0 = std::time::Instant::now();
    let key = usdm_decider::vote_sig::VoteKey::generate(secret, LOCK_VOTE_DEPTH)?;
    let rs = usdm_decider::vote_sig::RoundSigner::resume(key, seed, read_next_epoch(serial))?;
    let pk = postcard::to_allocvec(&rs.public()).ok()?;
    eprintln!("[lock-vote] vote key serial {serial} generated in {} s (2^{LOCK_VOTE_DEPTH} epochs)", t0.elapsed().as_secs());
    Some((rs, pk))
}

/// Publish `serial`'s delegation each minute until the chain holds `vote_pk` as this validator's vote key.
fn delegate_until_held<T: crate::transport::CellTransport + Send + 'static>(
    rt: &Arc<Mutex<crate::node_runtime::NodeRuntime<T>>>,
    pk: &[u8],
    sk: &[u8],
    serial: u64,
    vote_pk: &[u8],
    stale: &dyn Fn() -> bool,
) -> bool {
    let me = crate::pqauth::pubkey_id(pk);
    let Some(sig) = crate::pqauth::ml_dsa_sign(&crate::vote_key_tx::vote_key_msg(serial, vote_pk), sk) else { return false };
    let d = crate::vote_key_tx::VoteKeyDelegation { pubkey: pk.to_vec(), serial, vote_pk: vote_pk.to_vec(), sig };
    loop {
        if stale() {
            return false; // a provision replaced this identity: the new identity's own thread delegates for it
        }
        {
            let mut g = rt.lock().unwrap_or_else(|e| e.into_inner());
            let held = g.node().validators().vote_key_of(&me).and_then(|k| postcard::to_allocvec(&k).ok());
            if held.as_deref() == Some(vote_pk) {
                eprintln!("[lock-vote] the chain holds vote key serial {serial}");
                return true;
            }
            if g.node().validators().is_seated(&me) {
                let _ = g.node_mut().publish_vote_key(&d);
            }
        }
        crate::process_ctx::nap(std::time::Duration::from_secs(60));
    }
}

/// Install `rs` (key `serial`) as the lock signer's round signer. `false` when no lock signer is installed.
fn install<T: crate::transport::CellTransport + Send + 'static>(
    rt: &Arc<Mutex<crate::node_runtime::NodeRuntime<T>>>,
    rs: usdm_decider::vote_sig::RoundSigner,
    serial: u64,
) -> bool {
    let mut g = rt.lock().unwrap_or_else(|e| e.into_inner());
    match g.lock_signer.as_mut() {
        Some(ls) => {
            ls.round = Some(rs);
            ls.round_serial = serial;
            true
        }
        None => false,
    }
}

/// ⭐ Start this validator's vote key on its own thread: generate it (or regenerate it from the kept secret), resume past every epoch its
/// write-ahead record names, install the round signer, publish the delegation until the chain holds it, and rotate it from
/// [`ROTATE_AT`] on. `pk`/`sk`: the identity (ML-DSA-65) key the delegations are signed with.
/// `gen`: the identity generation `pk` was read at (`validator::identity_generation`); once a provision moves it this thread ends at
/// its next step, and the voter thread starts the new identity's own (`attach_identity`), so two identities never sign here at once.
pub fn start<T: crate::transport::CellTransport + Send + 'static>(rt: Arc<Mutex<crate::node_runtime::NodeRuntime<T>>>, pk: Vec<u8>, sk: Vec<u8>, gen: u64) {
    let stale = move || crate::validator::identity_generation() != gen;
    // the thread runs as the process that started it: its key files, and its clock for the 60 s retry (`process_ctx::nap`)
    let pctx = crate::process_ctx::ProcessCtx::capture();
    std::thread::spawn(move || {
        pctx.adopt();
        let Some((mut secret, mut seed, mut serial)) = load_or_create() else {
            eprintln!("[lock-vote] ⛔ no vote key secret could be read or made beside the identity key: locks stay ML-DSA");
            return;
        };
        // a rotation interrupted after its next secret was made finishes first: the chain may already hold that key, and it never
        // takes a lower serial again (`ValidatorSet::register_vote_key`), so the node goes forward to it, never back
        if let Some((ns, nseed, nserial)) = read_secret(true).filter(|(_, _, s)| *s == serial + 1) {
            if std::fs::rename(secret_path(true), secret_path(false)).is_ok() {
                let _ = std::fs::remove_file(epoch_path(serial));
                (secret, seed, serial) = (ns, nseed, nserial);
            }
        }
        let Some((rs, vote_pk)) = signer_of(secret, seed, serial) else {
            eprintln!("[lock-vote] ⛔ vote key serial {serial} did not generate or is spent: locks stay ML-DSA");
            return;
        };
        if stale() {
            return;
        }
        if !install(&rt, rs, serial) {
            eprintln!("[lock-vote] ⛔ no lock signer is installed: the vote key is not used");
            return;
        }
        if !delegate_until_held(&rt, &pk, &sk, serial, &vote_pk, &stale) {
            return;
        }
        let mut serial = serial;
        loop {
            // RL5b: wait for three quarters of the working key's life
            loop {
                let spent = {
                    let g = rt.lock().unwrap_or_else(|e| e.into_inner());
                    g.lock_signer.as_ref().and_then(|l| l.round.as_ref()).map_or(0, usdm_decider::vote_sig::RoundSigner::next_epoch)
                };
                if stale() {
                    return;
                }
                if spent >= ROTATE_AT {
                    break;
                }
                crate::process_ctx::nap(std::time::Duration::from_secs(60));
            }
            let next_serial = serial + 1;
            let fresh = match read_secret(true).filter(|(_, _, s)| *s == next_serial) {
                Some(x) => Some(x),
                None => write_new_secret(true, next_serial),
            };
            let Some((ns, nseed, _)) = fresh else {
                eprintln!("[lock-vote] ⛔ the next vote key's secret could not be made: the working key signs on, then ML-DSA");
                return;
            };
            let Some((nrs, npk)) = signer_of(ns, nseed, next_serial) else { return };
            if !delegate_until_held(&rt, &pk, &sk, next_serial, &npk, &stale) || stale() {
                return;
            }
            // the chain verifies round locks against the new key from here: make it current, install it, retire the old record
            if std::fs::rename(secret_path(true), secret_path(false)).is_err() || !install(&rt, nrs, next_serial) {
                eprintln!("[lock-vote] ⛔ the rotation to vote key serial {next_serial} could not complete: locks stay ML-DSA");
                return;
            }
            let _ = std::fs::remove_file(epoch_path(serial));
            eprintln!("[lock-vote] rotated to vote key serial {next_serial}");
            serial = next_serial;
        }
    });
}


/// ⭐⭐ BOND-REDESIGN (lane speed5-b4, 2026-11-29; AGENTS.md §2 RELIABLE "no user action restarts a process") — ATTACH THIS NODE'S
/// IDENTITY TO EVERY WORKER THAT SIGNS WITH IT, from the key file (the one source of truth), at the current identity generation:
/// the node's own validator id (what `/validator_id` answers and the producer and seat checks read), the payment-lock signer
/// (its write-ahead table beside the key), and the vote-key delegation thread ([`start`]). The voter thread calls it at its start
/// and again whenever `validator::identity_generation` moved (a `/provision_validator` installed a seed-derived identity), so a
/// bond's identity is live on the running node within one voter tick (200 ms), with no exit and no supervisor.
/// The previous identity's delegation thread ends at its next step (its generation is stale); the previous lock signer is
/// replaced under the runtime lock, its rows already on disk (`LockGuard::reserve` writes before it signs), so a tag either
/// identity locked stays refused by the table the new signer reads.
/// SCALE: one file read and one thread a provisioning (a handful in a node's life); constant in height, nodes and items.
/// AI RESISTANT (c→b): only the loopback route moves the generation, and it installs only a keypair that proves itself and never
/// one replacing an identity that holds weight (`validator::provision_identity_at`).
pub struct LiveIdentity {
    pub gen: u64,
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
}

impl LiveIdentity {
    /// Has a provision installed another identity since this one was attached?
    #[must_use]
    pub fn moved(&self) -> bool {
        crate::validator::identity_generation() != self.gen
    }
}

pub fn attach_identity<T: crate::transport::CellTransport + Send + 'static>(rt: &Arc<Mutex<crate::node_runtime::NodeRuntime<T>>>) -> LiveIdentity {
    let gen = crate::validator::identity_generation();
    let (pk, sk) = crate::validator::load_or_create_node_vote_key();
    {
        let mut g = rt.lock().unwrap_or_else(|e| e.into_inner());
        g.node_mut().set_own_validator_id(crate::pqauth::pubkey_id(&pk));
        g.install_lock_signer(crate::spend_lock::LockSigner {
            guard: crate::spend_lock::LockGuard::for_node_vote_key(),
            pk: pk.clone(),
            sk: sk.clone(),
            round: None,
            round_serial: 0,
        });
        // ⛔⛔ SIGNER-FOLLOWS-IDENTITY (lane o1, 2026-12-01; docs/NATIVE-ASSETS-CEX-OBSOLETE-DEEP-AUDIT-20261128.md 'Bridge laps') — A NODE THAT
        // ATTESTS ATTESTS WITH THE IDENTITY IT RUNS. The bridge signer (price quotes, peg attestations, liquidation signatures) and the custody
        // KEM were set once at boot from the boot identity (serve.rs, when MONEROUSD_VALIDATOR_BOND > 0); an operator's bond then provisions a
        // seed-derived identity and this node switches to it live, and the seat belongs to the NEW key — so every quote stayed signed by a key
        // no bond backs (`own_price_quotes`: `bond_of` 0 → no quote), and no mark ever formed. MEASURED (Solstice bridge lap, b0ef65cb): both
        // custody bonds seated, "[validator] … switches to it live", then 1,800 s with ZERO "[price-mark]" lines on either node, and the BTC
        // holding page read "No dollar price available". A node that never attested (no signer at boot) stays so: attesting is the operator's
        // choice. SOUND: the key moved to is the one this process just loaded as its validator identity (the provisioning door proved both
        // keypairs, validator.rs `provision_identity`); nothing here grants weight — the chain's seat does. SCALE: two key copies, once a switch.
        if g.bridge_signer().is_some() {
            g.set_bridge_signer(pk.clone(), sk.clone());
            if let Some((ek, dk)) = crate::bridge::node_own_custody_kem() {
                g.set_custody_kem(ek, dk);
            }
        }
    }
    start(rt.clone(), pk.clone(), sk.clone(), gen); // RL5: the vote key, off the path
    LiveIdentity { gen, pk, sk }
}
