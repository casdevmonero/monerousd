// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ SOLSTICE AGGREGATE L2 — THE OPEN MERGE-JOB MARKET (docs/SOLSTICE-AGGREGATE-DEEP-AUDIT-20261124.md).
//!
//! The binding bound of the built design is the aggregate: a block of n tree-form payments needs n − 1 two-child merges at
//! 3.82 s each (MEASURED, the audit's row), and a node proves them on its own cores only. 2,000 payments/s needs ~7,640
//! merge threads at once, far past what 10 nodes hold. Every merge is ALREADY paid one `peg_arith::PROVING_SHARE_ATOMIC` from
//! the prover pool to whoever proves it (`prover_payout_tx`, V8 piece 3) — so any machine may prove one, if a node hands
//! it out. This is that door, on the shape mining pools have used since 2010 (BORROWED: Bitcoin's `getwork` / Stratum
//! `mining.notify` + `mining.submit`): a holder hands out WORK, a worker returns a RESULT, the holder VERIFIES it alone.
//!
//! - `GET /agg/work` — the holder picks two free bundles of one size that no live job holds (`Node::offer_merge_job`) and
//!   hands out a [`MergeJob`]: an unguessable job id, each side's statements (the tree's own form), its root and the
//!   openings of the payouts its root already absorbed.
//! - the worker proves the merge with ITS OWN payout as the top ([`prove_job`]; its `ProverPayoutTx` sealed to its own
//!   operator wallet, so the share is paid to it by the root every node verifies).
//! - `POST /agg/merge {job, root, payout}` — the holder takes the job (one submission a job), recomputes every input from
//!   ITS OWN held payments, checks the payout opens to exactly one share (`credit_is_authorised`) and is no payout it
//!   already holds, verifies the merged root over the combined payouts (`agg_root::verify_root`), and only then records
//!   the bundle (`Node::finish_market_merge`). A stale job (a side merged or dropped meanwhile) records nothing.
//!
//! §9.6 THE DOOR: 1 work — the job id is 32 random bytes handed only to the requester, and a job is taken at its first
//! submission, so no submission is verified without a live job; 2 proof — the root proof, verified by this node under the
//! statements it holds itself (never the worker's copy) and the payouts it combined itself; 3 value — the payout is one
//! share by recomputation, the pool pays it only out of what the fold credited (`PegLedger::pay_prover_payout`, never more
//! than it holds), and a payout already in a held bundle is refused (a re-used one would only go unpaid at the fold:
//! `payout_nf` in the spent set, `pins.rs` MinerPayout × REPLAY); 4 replay — a job is removed at its first submission;
//! 5 bounded work — at most [`MARKET_JOBS_MAX`] jobs live, one market verify at a time on its own thread
//! (`MARKET_VERIFY_BUSY`: a second submission meanwhile is refused BUSY, never queued), so a flood of junk costs this node
//! one core at most and never its own merge thread; transport-level request floods are the onion service's own PoW defence
//! (BORROWED: Tor proposal 327); 6 parity with the node's own merge (`NodeRuntime::bundle_work_tick` +
//! `finish_bundle_merge`) — the same statements, the same `combine_payouts` order, the same `add_bundle`; the market path
//! adds the verify the own path does not need; 7 scale — a job is two bundles' statements (≤ `BUNDLE_MAX` statements) and
//! two roots, a constant per job; jobs live ≤ [`MARKET_JOBS_MAX`], a constant; nothing grows with height or the bonded set,
//! and capacity grows with every worker that joins; 8 AI RESISTANT (a): a lying worker (a well-formed root false in one
//! place, a payout opening to more, another node's payout) meets the root proof and a recomputation, never a person.
//! PRIVACY: a job carries exactly what a producer taking the bundle already receives (`BundleHead`: the tree bodies and the
//! root) and what the block later publishes (the statements, the roots, the payout openings); no owner, amount or link.
//! The worker reaches a remote holder only over its onion (SOCKS5h, [`worker_agent`]); a bare remote IP is refused.
//! INCENTIVE (MAXIMUM GREED): the holder gives up the share only for merges its own thread would not have reached (its own
//! loop takes the pair no job holds first, `Node::merge_pair_for_self`); bigger bundles lay more payments a block, and the
//! producer's fee share grows with them. A worker earns exactly the share the holder would have.
//! cons: one verify a market merge (one root check, 0.19 s MEASURED by lane agg 2026-11-16) on a thread the holder's own
//! merges never use; a job's statements cross the onion (≤ `BUNDLE_MAX` × ~1 KB).

use serde::{Deserialize, Serialize};

/// The most market jobs a holder keeps live at once: one a pair of a block's spend slots. A constant.
pub const MARKET_JOBS_MAX: usize = crate::node::BUNDLE_MAX / 2;

/// How long a handed-out job stays live (wall ms). A worker takes ~3.82 s a merge on four threads plus the onion's round
/// trip (~1.2 s, NOT MEASURED live); a job not returned within this is dropped and its bundles are offered again.
pub const MARKET_JOB_MS: u64 = 30_000;

/// One side of a merge job: its statements in carried order (the tree's own form), its root, and the openings of the
/// payouts its root absorbed in level order (zero bytes an unpaid merge; empty for a bundle of one).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSide {
    pub statements: Vec<usdm_agg::tree_ssa::PaymentStatement>,
    pub root: Vec<u8>,
    pub openings: Vec<[u8; 32]>,
}

/// ⭐ One merge job as the holder hands it out. Encoded with postcard; one encoding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MergeJob {
    pub job: [u8; 32],
    /// ⭐ FAN4: the bundles merged, in carried order — `tree_ssa::arity_for_size` of their one size (4 below 16, else 2)
    pub sides: Vec<JobSide>,
}

impl MergeJob {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).unwrap_or_default()
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<MergeJob> {
        let j: MergeJob = postcard::from_bytes(bytes).ok()?;
        let n = j.sides.first()?.statements.len();
        let ar = usdm_agg::tree_ssa::arity_for_size(n)?;
        (j.sides.len() == ar && j.sides.iter().all(|s| s.statements.len() == n) && ar * n <= crate::node::BUNDLE_MAX).then_some(j)
    }
}

/// A payout list's openings as the holder hands them out (zero bytes an unpaid merge).
#[must_use]
pub fn openings_of(payouts: &[Option<crate::prover_payout_tx::ProverPayoutTx>]) -> Vec<[u8; 32]> {
    payouts.iter().map(|p| p.as_ref().map_or([0u8; 32], |p| p.opening)).collect()
}

/// ⭐ THE WORKER'S STEP — prove `job`'s merge with `payout` as the new merge's payout. `None` when the job's sides do not
/// prove (a lying holder costs the worker its cores, never a share it was owed: it simply submits nothing).
#[must_use]
pub fn prove_job(job: &MergeJob, payouts: &[crate::prover_payout_tx::ProverPayoutTx]) -> Option<Vec<u8>> {
    // ⭐ FAN4: one payout a share the merge pays (c − 1)
    if payouts.len() + 1 != job.sides.len() {
        return None;
    }
    let tops: Vec<crate::agg_root::PayoutLanes> = payouts.iter().map(|p| p.opening_lanes()).collect::<Option<_>>()?;
    let side = |s: &JobSide| -> Option<(Vec<usdm_agg::tree_ssa::PaymentStatement>, Vec<u8>, Vec<crate::agg_root::PayoutLanes>)> {
        let lanes = if s.openings.iter().all(|o| *o == [0u8; 32]) { Vec::new() } else { crate::node::opening_lanes_of(&s.openings)? };
        Some((s.statements.clone(), s.root.clone(), lanes))
    };
    usdm_agg::tree_ssa::prove_merge_n(&job.sides.iter().map(side).collect::<Option<Vec<_>>>()?, &tops)
}

/// ⭐ THE HOLDER'S CHECK of a submitted merge (`POST /agg/merge`, between [`crate::node::Node::take_market_job`] and
/// [`crate::node::Node::finish_market_merge`]): the merged `root` must prove exactly `statements` (this node's own) under
/// `combined` (the payouts this node combined itself, the worker's last). One root check; nothing is recorded here.
#[must_use]
pub fn verify_market_merge(statements: &[crate::agg_root::PaymentStatement], combined: &[Option<crate::prover_payout_tx::ProverPayoutTx>], root: &[u8]) -> bool {
    crate::node::payout_lanes(combined).is_some_and(|lanes| crate::agg_root::verify_root(statements, &lanes, root))
}

/// ⭐ THE WORKER'S TRANSPORT — an HTTP agent that reaches a holder only over its onion (through the SOCKS5h proxy at
/// `socks`, so the name never resolves here) or on this machine's loopback; a bare remote host is refused (PILLAR 1:
/// onion-only, never bare IP/TCP).
pub fn worker_agent(holder: &str, socks: Option<&str>) -> Result<ureq::Agent, String> {
    let host = holder.trim_start_matches("http://").split(['/', ':']).next().unwrap_or_default().to_ascii_lowercase();
    let local = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
    if local {
        return Ok(ureq::AgentBuilder::new().build());
    }
    if !host.ends_with(".onion") {
        return Err(format!("⛔ a remote holder must be an onion address (got {host}): bare IP/TCP is never used"));
    }
    let socks = socks.ok_or("⛔ an onion holder needs --socks <host:port> (the local Tor's SOCKS port)")?;
    let proxy = ureq::Proxy::new(format!("socks5h://{socks}")).map_err(|e| e.to_string())?;
    Ok(ureq::AgentBuilder::new().proxy(proxy).build())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// ⭐ ONE WORKER LAP: ask `holder` for a job, prove it with a payout sealed to `recipient` at its next index, submit it.
/// Returns what happened (a holder's answer, or why nothing was submitted). The recipient's index advances only when a
/// payout was submitted, so the operator wallet's `"sat"` sweep finds every note it could be paid.
/// `persist` is handed the advanced index BEFORE the submission and must store it durably (`false` stops the lap with nothing
/// submitted), so a crash after a submission never seals the same locator again.
pub fn work_once(agent: &ureq::Agent, holder: &str, recipient: &mut crate::satoshi::RewardRecipient, mut persist: impl FnMut(u64) -> bool) -> Result<String, String> {
    let base = holder.trim_end_matches('/');
    let work: serde_json::Value = agent.get(&format!("{base}/agg/work")).call().map_err(|e| e.to_string())?.into_json().map_err(|e| e.to_string())?;
    let Some(job_hex) = work.get("job").and_then(|v| v.as_str()) else {
        return Ok(work.get("status").and_then(|v| v.as_str()).unwrap_or("NO_WORK").to_string());
    };
    let job = unhex(job_hex).and_then(|b| MergeJob::decode(&b)).ok_or("⛔ the holder's job does not decode")?;
    // ⭐ FAN4: one payout a share the merge pays (c − 1), each at the recipient's next index in turn
    let shares = job.sides.len().saturating_sub(1) as u64;
    let payouts: Vec<crate::prover_payout_tx::ProverPayoutTx> = (0..shares)
        .map(|i| crate::prover_payout_tx::ProverPayoutTx::seal(recipient, recipient.next_index.saturating_add(i), None))
        .collect::<Option<_>>()
        .ok_or("⛔ a payout did not seal")?;
    let root = prove_job(&job, &payouts).ok_or("⛔ the job's sides did not prove: nothing submitted")?;
    let next = recipient.next_index.saturating_add(shares);
    if !persist(next) {
        return Err("⛔ the worker's index did not persist: nothing submitted, so no locator is reused".into());
    }
    recipient.next_index = next;
    let list: Vec<String> = payouts.iter().map(|p| hex(&p.encode())).collect();
    let body = serde_json::json!({ "job": hex(&job.job), "root": hex(&root), "payouts": list.join(",") });
    // BUSY keeps the job live (the holder verifies one market merge at a time): submit again, bounded by the job's own life
    let started = std::time::Instant::now();
    loop {
        let answer: serde_json::Value = agent.post(&format!("{base}/agg/merge")).send_json(body.clone()).map_err(|e| e.to_string())?.into_json().map_err(|e| e.to_string())?;
        if answer.get("status").and_then(|v| v.as_str()) != Some("BUSY") || started.elapsed().as_millis() as u64 >= MARKET_JOB_MS {
            return Ok(answer.to_string());
        }
        crate::process_ctx::nap(std::time::Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⛔ ONION ONLY: a bare remote host is refused; loopback and an onion through SOCKS5h are admitted.
    #[test]
    fn a_worker_never_reaches_a_holder_over_a_bare_remote_ip() {
        assert!(worker_agent("http://203.0.113.7:27780", Some("127.0.0.1:9050")).is_err(), "⛔ a bare remote IP was admitted");
        assert!(worker_agent("http://example.com:27780", Some("127.0.0.1:9050")).is_err(), "⛔ a clearnet name was admitted");
        assert!(worker_agent("http://abcdefghijklmnop.onion:27780", None).is_err(), "⛔ an onion without a SOCKS proxy was admitted");
        assert!(worker_agent("http://abcdefghijklmnop.onion:27780", Some("127.0.0.1:9050")).is_ok(), "CALIBRATION: an onion through SOCKS5h");
        assert!(worker_agent("http://127.0.0.1:27780", None).is_ok(), "CALIBRATION: the worker's own machine");
    }

    /// ⛔ DISJOINT BY CONSTRUCTION: the operator's node (w = 0) and each worker seal under different keys, so the same index
    /// never names the same pair note or locator twice; the wallet's labels round-trip and no other domain reads as a worker.
    #[test]
    fn a_node_and_its_workers_never_share_a_locator_key() {
        let k = [0x33u8; 32];
        let keys: Vec<[u8; 32]> = (0..4).map(|w| crate::satoshi::worker_loc_key(&k, w)).collect();
        assert_eq!(keys[0], k, "CALIBRATION: w = 0 is the key as provisioned (the node)");
        for i in 0..keys.len() {
            for j in i + 1..keys.len() {
                assert_ne!(keys[i], keys[j], "⛔ sealers {i} and {j} share a locator key");
                assert_ne!(crate::satoshi::reward_pair(&keys[i]), crate::satoshi::reward_pair(&keys[j]), "⛔ sealers {i} and {j} share a pair key");
                assert_ne!(crate::satoshi::reward_clue(&keys[i], 5), crate::satoshi::reward_clue(&keys[j], 5), "⛔ sealers {i} and {j} share a locator at one index");
            }
        }
        for w in 0..4 {
            assert_eq!(crate::satoshi::sat_worker_of(&crate::satoshi::sat_worker_label(w)), Some(w), "⛔ worker {w}'s label does not round-trip");
        }
        for other in ["recv", "chg", "chg.1", "sat.", "sat.0", "sat.x", "satx"] {
            assert_eq!(crate::satoshi::sat_worker_of(other), None, "⛔ {other} read as a worker's domain");
        }
    }

    /// A job's decode refuses sides of unequal size, of a size that is no canonical node's, of another count than that size's
    /// arity (FAN4: four of 1 or 4, two from 16 up), and a merge past a block's slots.
    #[test]
    fn a_merge_job_decode_refuses_a_misshapen_job() {
        let z = [0u64; usdm_decider::poseidon2_compress::DIGEST_LANES];
        let st = usdm_agg::tree_ssa::PaymentStatement { c0: z, c1: z, nf: z, lc: z, d: z, t1: z, fee: 0, hours: 0, member: [z; 4], tags: Vec::new(), absence: None, epoch: 0, fee_cm: z, lc_b: None };
        let side = |n: usize| JobSide { statements: vec![st.clone(); n], root: vec![1], openings: Vec::new() };
        let ok = MergeJob { job: [7; 32], sides: vec![side(1); 4] };
        assert!(MergeJob::decode(&ok.encode()).is_some(), "CALIBRATION: an honest job decodes");
        let bad = [
            ("unequal sides", MergeJob { job: [7; 32], sides: vec![side(1), side(1), side(1), side(4)] }),
            ("two a side (no canonical node)", MergeJob { job: [7; 32], sides: vec![side(2); 2] }),
            ("two of one (arity four)", MergeJob { job: [7; 32], sides: vec![side(1); 2] }),
            ("three a side", MergeJob { job: [7; 32], sides: vec![side(3); 2] }),
        ];
        for (what, j) in bad {
            assert!(MergeJob::decode(&j.encode()).is_none(), "⛔ {what}: the job decoded");
        }
    }
}
