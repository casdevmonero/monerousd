// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! **THE SEED SWARM, ON THE SIMULATED NETWORK — faults drawn from a seed, invariants after the heal.**
//!
//! User 2026-11-29 ("yes lets do 1-6", item 1 of `docs/COMPLETION-GAP-DEEP-AUDIT-20261129.md`): of 147 holes found in 23 days,
//! 37 were a path nobody ran (a restart, a re-fold, a late or missing body, a late joiner, a gone peer) and 18 a wait with no
//! expiry. Each was found by an audit or a real-node run, after the piece was built. A swarm finds that class before either:
//! the schedule of faults is a function of a SEED, the network is netsim's (every party the real node — `Node::boot`, the
//! daemon's relay and producer loops, the DSYNC adopt, the fold — on a seeded clock), and what must be true after the faults
//! heal is checked the same way for every seed. A red prints its seed and its schedule and replays from the seed alone.
//!
//! BESIDE THE ENGINE SEARCH: `mesh_schedule_search_tests` draws logical events (deliver, drop, restart, jump, tamper, replay)
//! on the scenario engine, where there is no clock. This file draws what needs one: a partition that lasts, a link cut while
//! blocks relay, a restart with DOWNTIME from the files on disk, a fresh node that joins a chain already under faults.
//!
//! THE FAULTS (each ends healed): `restart(i, down)` · `partition(side, for)` · `sever(a, b, for)` · `isolate(victim, keep,
//! for)` · `quiet(for)`; one seed in two also holds the last node down from the start and joins it fresh mid-schedule.
//!
//! THE INVARIANTS (after every fault is healed and the mesh is given `SWARM_SETTLE_MS` simulated):
//!   I1 CONVERGE  every pair of nodes is one chain (`NetSim::one_chain_between`), every node's view is current, and no two
//!                nodes hold different values at a fold ordinal or member window they share (`NetSim::state_divergence`);
//!   I2 MOVES     over the next 60 s every node's tip grows and its fold serves further (NOTHING HALTS: a fault that leaves a
//!                node waiting for good is a red, however healthy its peers are);
//!   I3 NO WEDGE  no node reports `fold_wedged`;
//!   I4 BOOTS     every restart and every fresh join boots (`Node::boot` returns).
//! NOT CHECKED HERE YET, said plainly: value (no note lost or spent twice — the engine search's `Receive`/`Spend` covers it
//! without a clock), finality agreement, and a lying peer (the engine search's `Tamper`/`ForgeRows`/`Invalid`/`Replay`).
//!
//! CALIBRATION: every invocation first runs the same mesh with NO fault; if that does not converge and move inside the same
//! budgets the run is a calibration failure (the budgets or the build), never a finding.
//!
//! KNOBS: `SWARM_SEED0` (first seed, default 1) · `SWARM_SEEDS` (how many, default 2) · `SWARM_NODES` (default 3) ·
//! `SWARM_FAULTS` (a seed, default 5) · `SWARM_SETTLE_MS` (default 240000) · `SWARM_KEEP_GOING=1` (list every red seed
//! instead of ending at the first). Replay one seed: `SWARM_SEED0=<seed> SWARM_SEEDS=1`.
//!
//! SCALE (SAFE AT SCALE): a party costs memory, not cores (netsim, measured 2026-11-17: 3 parties 813 MB); the schedule's
//! cost is linear in its faults; nothing here is held across seeds. AI RESISTANT: (b) code — a test instrument, it protects
//! nothing by itself; what it finds is closed in the mechanism and by that class's census.
//!
//! ⛔ SCOPE: the consensus, relay, sync and fold mechanism on the simulated transport. Never the onion transport or a foreign
//! chain; a red here is a defect to fix and then to show refused on real nodes.

#[cfg(test)]
mod tests {
    use crate::harness::netsim::{NetSim, Physics};

    /// The schedule's only source of randomness: splitmix64 from the seed, so a schedule is one function of its seed.
    struct Draw(u64);

    impl Draw {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }

        fn span(&mut self, lo: u64, hi: u64) -> u64 {
            lo + self.below(hi - lo + 1)
        }
    }

    #[derive(Clone, Debug)]
    enum Fault {
        Restart(usize, u64),
        Partition(Vec<usize>, u64),
        Sever(usize, usize, u64),
        Isolate(usize, usize, u64),
        Quiet(u64),
    }

    fn env(key: &str, default: u64) -> u64 {
        std::env::var(key).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
    }

    fn info(sim: &NetSim, i: usize) -> serde_json::Value {
        let (_, body) = sim.rpc(i, "GET", "/get_info", "");
        serde_json::from_str(&body).unwrap_or(serde_json::Value::Null)
    }

    /// (tip height, fold served) of node `i`, read in one statement each (never held across a step).
    fn progress(sim: &NetSim, i: usize) -> (u64, u64) {
        let tip = sim.rt(i).node().tip_height();
        let served = sim.rt(i).node().served_seq();
        (tip, served)
    }

    fn diag(sim: &NetSim, n: usize) -> String {
        (0..n)
            .map(|i| {
                if sim.is_down(i) {
                    return format!("node {i}: DOWN");
                }
                let (tip, served) = progress(sim, i);
                let v = info(sim, i);
                format!(
                    "node {i}: tip {tip} fold-served {served} view-present {} view-matches {} wedged {}",
                    v["nf_view_present"], v["nf_view_matches_acc"], v["fold_wedged"]
                )
            })
            .collect::<Vec<_>>()
            .join(" | ")
    }

    fn converged(sim: &NetSim, n: usize) -> bool {
        let up: Vec<usize> = (0..n).filter(|&i| !sim.is_down(i)).collect();
        let tips: Vec<u64> = up.iter().map(|&i| progress(sim, i).0).collect();
        let top = tips.iter().copied().max().unwrap_or(0);
        up.len() == n
            && tips.iter().all(|&t| t + 8 >= top)
            && up.iter().all(|&i| {
                let v = info(sim, i);
                v["nf_view_present"] == true && v["nf_view_matches_acc"] == true && v["fold_wedged"] != true
            })
            && up.iter().enumerate().all(|(k, &a)| up[k + 1..].iter().all(|&b| sim.one_chain_between(a, b)))
    }

    /// I1–I3 on a healed mesh. `Err` names the invariant and every node's own state.
    fn judge_healed_mesh(sim: &mut NetSim, n: usize, settle_ms: u64) -> Result<(), String> {
        let mut waited = 0u64;
        while !converged(sim, n) {
            if waited >= settle_ms {
                return Err(format!("I1 CONVERGE: not one chain with a current view {settle_ms} ms after the heal — {}", diag(sim, n)));
            }
            sim.run(5_000, 10_000);
            waited += 5_000;
        }
        if let Some(why) = sim.state_divergence() {
            return Err(format!("I1 CONVERGE: two nodes hold different state at a point they share — {why}"));
        }
        let before: Vec<(u64, u64)> = (0..n).map(|i| progress(sim, i)).collect();
        sim.run(60_000, 10_000);
        for i in 0..n {
            let (tip, served) = progress(sim, i);
            if tip <= before[i].0 || served <= before[i].1 {
                return Err(format!(
                    "I2 MOVES: node {i} stood still for 60 s on a healed mesh (tip {} -> {tip}, fold-served {} -> {served}) — {}",
                    before[i].0,
                    before[i].1,
                    diag(sim, n)
                ));
            }
            if info(sim, i)["fold_wedged"] == true {
                return Err(format!("I3 NO WEDGE: node {i} reports its fold wedged — {}", diag(sim, n)));
            }
        }
        Ok(())
    }

    fn mesh(n: usize, seed: u64) -> NetSim {
        let mut sim = NetSim::testnet(n, Physics::from_env(), seed).with_band_double().with_template_double().with_agg_double();
        sim.make_replayable();
        let mut sim = sim.boot_from_disk();
        sim.step_census = false;
        sim
    }

    /// The seed's schedule: `faults` faults over the nodes that are up, each lasting 5–60 s simulated.
    fn schedule(seed: u64, n: usize, faults: usize, late: bool) -> Vec<Fault> {
        let mut d = Draw(seed ^ 0x5741_524D_5345_4544);
        let live = if late { n - 1 } else { n }; // the late joiner takes no fault before it exists
        (0..faults)
            .map(|_| {
                let (i, dur) = (d.below(live as u64) as usize, d.span(5_000, 60_000));
                let j = (i + 1 + d.below(live as u64 - 1) as usize) % live;
                match d.below(100) {
                    0..=29 => Fault::Restart(i, d.span(1_000, 45_000)),
                    30..=54 if live >= 2 => Fault::Partition(vec![i], dur),
                    55..=74 if live >= 2 => Fault::Sever(i, j, dur),
                    75..=84 if live >= 3 => Fault::Isolate(i, j, dur),
                    _ => Fault::Quiet(dur),
                }
            })
            .collect()
    }

    /// One seed: boot, apply the schedule (the late joiner, if any, joins fresh half way), heal, judge.
    fn one_seed(seed: u64, n: usize, faults: usize, settle_ms: u64) -> Result<String, String> {
        let late = n >= 3 && seed & 1 == 1;
        let plan = schedule(seed, n, faults, late);
        let shown = format!("late-joiner {late} schedule {plan:?}");
        let mut d = Draw(seed ^ 0x4741_5053);
        let mut sim = mesh(n, seed);
        if late {
            sim.hold_down(n - 1);
        }
        sim.run(20_000, 10_000);
        for (k, fault) in plan.iter().enumerate() {
            match fault {
                Fault::Restart(i, down) => {
                    sim.restart(*i, *down).map_err(|e| format!("I4 BOOTS: restart of node {i} after {down} ms down failed: {e} — {shown}"))?;
                }
                Fault::Partition(side, dur) => {
                    sim.partition(side);
                    sim.run(*dur, 10_000);
                    sim.heal(side);
                }
                Fault::Sever(a, b, dur) => {
                    sim.sever(*a, *b);
                    sim.run(*dur, 10_000);
                    sim.restore(*a, *b);
                }
                Fault::Isolate(victim, keep, dur) => {
                    sim.isolate(*victim, &[*keep]);
                    sim.run(*dur, 10_000);
                    for j in (0..n).filter(|j| j != victim) {
                        sim.restore(*victim, j);
                    }
                }
                Fault::Quiet(dur) => sim.run(*dur, 10_000),
            }
            if late && k + 1 == (faults + 1) / 2 {
                sim.join_fresh(n - 1).map_err(|e| format!("I4 BOOTS: the fresh joiner did not boot: {e} — {shown}"))?;
            }
            sim.run(d.span(2_000, 20_000), 10_000);
        }
        if late && faults == 0 {
            sim.join_fresh(n - 1).map_err(|e| format!("I4 BOOTS: the fresh joiner did not boot: {e} — {shown}"))?;
        }
        judge_healed_mesh(&mut sim, n, settle_ms).map_err(|why| format!("{why} — {shown}"))?;
        Ok(shown)
    }

    /// THE SWARM. Run by `scratchpad/net/sim_proof.py` (check `swarm`, a few seeds inside its budget) and, over fresh seed
    /// ranges, by `scratchpad/net/swarm.py`.
    #[test]
    #[ignore = "the seed swarm: scratchpad/net/sim_proof.py <lane> <tree> swarm, or scratchpad/net/swarm.py over seed ranges"]
    fn swarm_random_faults_from_a_seed_leave_every_node_converged_and_moving() {
        let (seed0, seeds) = (env("SWARM_SEED0", 1), env("SWARM_SEEDS", 2));
        let (n, faults, settle_ms) = (env("SWARM_NODES", 3) as usize, env("SWARM_FAULTS", 5) as usize, env("SWARM_SETTLE_MS", 240_000));
        let keep_going = env("SWARM_KEEP_GOING", 0) == 1;
        assert!(n >= 2, "SWARM_NODES: a mesh is two nodes or more");
        // CALIBRATION: the same mesh and budgets with no fault (an even seed, so no late joiner). A red here is the budgets
        // or the build, never a finding about a fault.
        if let Err(why) = one_seed(seed0.wrapping_mul(2) & !1, n, 0, settle_ms) {
            panic!("SWARM CALIBRATION: a mesh with NO fault did not converge and move inside the budgets — {why}");
        }
        println!("SWARM calibration ok: {n} nodes, no fault, settle {settle_ms} ms");
        let mut reds = Vec::new();
        for seed in seed0..seed0 + seeds {
            let t0 = std::time::Instant::now();
            match one_seed(seed, n, faults, settle_ms) {
                Ok(shown) => println!("SWARM-OK\tseed {seed}\tnodes {n}\t{:.0} s\t{shown}", t0.elapsed().as_secs_f64()),
                Err(why) => {
                    println!("SWARM-RED\tseed {seed}\tnodes {n}\t{:.0} s\t{why}", t0.elapsed().as_secs_f64());
                    println!("  replay: SWARM_SEED0={seed} SWARM_SEEDS=1 SWARM_NODES={n} SWARM_FAULTS={faults} SWARM_SETTLE_MS={settle_ms}");
                    reds.push(seed);
                    if !keep_going {
                        break;
                    }
                }
            }
        }
        assert!(reds.is_empty(), "SWARM: {} red seed(s) {reds:?} — each line above carries its schedule and its replay", reds.len());
    }

    /// THE NEGATIVE CONTROL (refutation before green): a mesh LEFT PARTITIONED must be red on I1. An instrument that has
    /// never been seen red proves nothing with its green, so this runs with the swarm: if a split mesh ever reads as
    /// converged and moving, the swarm's every green is void.
    /// TWO-PARTY-REVIEWED: `mesh(n, seed)` boots n >= 3 INDEPENDENT real nodes (`NetSim::testnet`), node 0 on one side of the
    /// cut and the rest on the other; what is asserted is that the two sides are SEEN to disagree (`one_chain_between`).
    #[test]
    #[ignore = "the seed swarm's negative control: scratchpad/net/sim_proof.py <lane> <tree> swarm"]
    fn swarm_negative_control_a_mesh_left_partitioned_is_red() {
        let n = (env("SWARM_NODES", 3) as usize).max(3);
        let mut sim = mesh(n, 0x4E45_4741_5449_5645);
        sim.run(20_000, 10_000);
        sim.partition(&[0]);
        sim.run(180_000, 10_000);
        match judge_healed_mesh(&mut sim, n, 60_000) {
            Err(why) if why.starts_with("I1 CONVERGE") => println!("SWARM-CONTROL\tred as it must be\t{why}"),
            Err(why) => panic!("NEGATIVE CONTROL: a partitioned mesh was red on the wrong invariant: {why}"),
            Ok(()) => panic!("NEGATIVE CONTROL: a mesh left partitioned read as converged and moving — the swarm cannot see a split"),
        }
    }

    /// ONE FAULT, ONE LENGTH: node 0 is cut off from a three-node mesh for `SWARM_CUT_MS` (default 51,000) and then healed;
    /// the mesh must be one chain again inside the swarm's own settle. The swarm's first red (net seed 2, main e52f47fa,
    /// 2026-11-29: node 0 at tip 123 against 152 four simulated minutes after the heal, the gap never closing) reduced to
    /// the one fault that reading named as its cause, so the cause is decided by one run a length:
    /// - `Node::refresh_work_final` floors the fork choice `FINAL_DEPTH` (19) selected-chain steps below THIS node's own
    ///   tip, monotone (`node.rs`, "FINALITY BY WORK"); its doc names the exposure: "a node partitioned for FINAL_DEPTH
    ///   steps can finalize a branch the rest did not";
    /// - `Dag::selected_tip` keeps that floor at any work, and `Dag::template_parents` leaves out every tip heavier than
    ///   the head (`order_key(t) >= sp_key`), so a node whose floor sits on its own branch never builds on the heavier one.
    /// A cut SHORTER than the floor's depth (`SWARM_CUT_MS=20000`, about 10 steps at the mesh's ~2 s round) leaves the
    /// fork point above the floor: that length is the control, and it must be green on the same binary.
    /// TWO-PARTY-REVIEWED: `mesh(3, seed)` boots three INDEPENDENT real nodes (`NetSim::testnet`); node 0 is one side of
    /// the cut and the other two are the other side, and what is asserted is what each side's own node holds after the heal.
    /// cons: one three-node mesh for the cut plus at most 240 s simulated; about a minute of one core.
    #[test]
    #[ignore = "a single-fault reduction of a swarm red: run it by name with SWARM_CUT_MS (the default is the red length)"]
    fn swarm_a_node_cut_off_longer_than_the_final_depth_is_one_chain_again_after_the_heal() {
        let cut_ms = env("SWARM_CUT_MS", 51_000);
        let wait_ms = env("SWARM_SETTLE_MS", 240_000);
        let mut sim = mesh(3, 0x4355_545F_4F4E_45);
        sim.run(20_000, 10_000);
        let before: Vec<(u64, u64)> = (0..3).map(|i| progress(&sim, i)).collect();
        sim.partition(&[0]);
        sim.run(cut_ms, 10_000);
        let at_heal: Vec<(u64, u64)> = (0..3).map(|i| progress(&sim, i)).collect();
        sim.heal(&[0]);
        let grown = at_heal[0].0.saturating_sub(before[0].0);
        println!(
            "SWARM-CUT\tcut {cut_ms} ms\tnode 0 grew {grown} step(s) alone (the floor is {} deep)\ttips at the heal {:?}",
            crate::node::FINAL_DEPTH,
            at_heal.iter().map(|p| p.0).collect::<Vec<_>>()
        );
        match judge_healed_mesh(&mut sim, 3, wait_ms) {
            Ok(()) => println!("SWARM-CUT-OK\tcut {cut_ms} ms\tone chain again\t{}", diag(&sim, 3)),
            Err(why) => panic!("SWARM-CUT-RED\tcut {cut_ms} ms\tnode 0 grew {grown} step(s) alone\t{why}"),
        }
    }
}
