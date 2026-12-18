// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ THE SIMULATED PROCESS THIS THREAD RUNS (lane sim-mesh, 2026-12-08). A daemon is one process: one network, one set of
//! per-node files, one environment, one stderr, one set of deposit watchers. The simulated mesh (`harness::sim_mesh`) runs every
//! node of a rig in ONE process, so each of those is a THREAD-LOCAL set beside the others (`params::set_thread_network_for_test`,
//! `node_files::set_thread_node_files_for_test`, `penv::set_thread_process_env_for_test`, `node_log::set_thread_log_for_test`) —
//! and a thread the node's code spawns for itself (a deposit watcher, a sweep) must run as the SAME process as the thread that
//! spawned it. [`ProcessCtx::capture`] on the spawning thread, [`ProcessCtx::adopt`] on the new one: that is the whole contract.
//! In a release build the struct is empty and both are no-ops (a process is a process).
//!
//! [`PerProcess`] is the matching shape for a per-process singleton (a deposit watcher's cache, its "started" flag): keyed by the
//! simulated process the thread runs ([`ProcessCtx::key`]: its datadir; `None` = the real process), ONE entry in production —
//! exactly the `OnceLock` it replaces — and one per simulated node in the mesh, each leaked once (bounded by the nodes a test runs).

/// The thread-locals of the simulated process a thread runs (empty in a release build).
#[derive(Clone, Default)]
pub struct ProcessCtx {
    #[cfg(test)]
    network: Option<crate::hash::Hash32>,
    #[cfg(test)]
    files: Option<(std::path::PathBuf, u16)>,
    #[cfg(test)]
    env: Option<crate::penv::ProcessEnv>,
    #[cfg(test)]
    log: Option<crate::node_log::LogSink>,
    /// the simulated clock this process reads (ms), for [`nap`]
    #[cfg(test)]
    clock: Option<SimClock>,
}

/// TEST BUILDS ONLY — a simulated process's clock: its simulated instant in ms (the netsim endpoint's clock).
#[cfg(test)]
pub type SimClock = std::sync::Arc<dyn Fn() -> u64 + Send + Sync>;

#[cfg(test)]
thread_local! {
    static THREAD_CLOCK: std::cell::RefCell<Option<SimClock>> = const { std::cell::RefCell::new(None) };
}

/// ⭐ NAP — EVERY TIMED WAIT OF A NODE THREAD RUNS ON ITS PROCESS'S CLOCK (lane speed5-tests, 2026-12-11; user that day: "the point
/// is for the entire ecosystem test to be on simulated clock so its instant"). A daemon has no simulated clock: `nap(d)` is
/// `std::thread::sleep(d)`, exactly as before. A thread running as a simulated process (it adopted a [`ProcessCtx`] the netsim made
/// with its endpoint's clock) waits until that clock has moved `d` forward, so a deposit watcher's 8 s sweep or a vote's 60 s
/// retry costs 8 or 60 SIMULATED seconds, which the simulator passes in milliseconds. MEASURED why: five deposit watchers, the lock
/// vote and the price relay slept in real time inside every quick proof, so a test waited 8 s of wall per deposit sweep while the
/// chain beside it ran 100x faster. Two bounds, both in real time: a nap never ends before `d / SIM_SPEED_CAP` (a 500 ms poll
/// loops at most 100x faster than a daemon's, never as fast as the simulator can step, which would flood the node it asks), and
/// a clock that does not move for `min(d, 2 s)` (the test ended, the mesh was dropped) ends it. The census
/// `scratchpad/sim_sleep_census.py` refuses a new timed `std::thread::sleep` on a node path.
pub fn nap(d: std::time::Duration) {
    #[cfg(test)]
    {
        if let Some(clock) = THREAD_CLOCK.with(|c| c.borrow().clone()) {
            sim_wait(&*clock, d);
            return;
        }
    }
    std::thread::sleep(d);
}

/// How many times faster than a daemon a simulated wait may end (see [`nap`]).
pub const SIM_SPEED_CAP: u32 = 100;

/// [`nap`]'s wait on a simulated clock `clock` (ms): until it has moved `d`, no sooner than `d / SIM_SPEED_CAP` of real time,
/// and no later than the clock standing still for `min(d, 2 s)` of real time.
#[cfg(test)]
fn sim_wait(clock: &(dyn Fn() -> u64 + Send + Sync), d: std::time::Duration) {
    let start = std::time::Instant::now();
    let due = clock().saturating_add(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let floor = d / SIM_SPEED_CAP;
    let stall = d.min(std::time::Duration::from_secs(2));
    let (mut last, mut moved) = (clock(), std::time::Instant::now());
    loop {
        let now = clock();
        if now != last {
            (last, moved) = (now, std::time::Instant::now());
        }
        if (now >= due && start.elapsed() >= floor) || moved.elapsed() >= stall {
            return;
        }
        // ⭐ FEW WAKES (lane speed5-tests, 2026-12-11): the simulated clock moves at most SIM_SPEED_CAP x wall, so the rest of the
        // nap needs at least (due - now) / SIM_SPEED_CAP of wall: sleep that (1 ms to 20 ms), never a fixed 200 µs–2 ms poll.
        // MEASURED why (ecosystem run of 32674985b, 07:15): ten sims at once, every napping thread polling every ≤ 2 ms, load 258
        // on 10 cores.
        let rest_ms = due.saturating_sub(now) / u64::from(SIM_SPEED_CAP);
        std::thread::sleep(std::time::Duration::from_millis(rest_ms.clamp(1, 20)));
    }
}

impl ProcessCtx {
    /// The simulated process THIS thread runs (none in a release build, or on a test's own thread).
    pub fn capture() -> ProcessCtx {
        #[cfg(test)]
        {
            ProcessCtx {
                network: crate::params::thread_network_for_test(),
                files: crate::node_files::thread_node_files_for_test(),
                env: crate::penv::thread_process_env_for_test(),
                log: crate::node_log::thread_log_for_test(),
                clock: THREAD_CLOCK.with(|c| c.borrow().clone()),
            }
        }
        #[cfg(not(test))]
        ProcessCtx {}
    }

    /// TEST BUILDS ONLY — a simulated process from its parts: the mesh builds one per node.
    #[cfg(test)]
    pub fn new(network: Option<&[u8]>, files: Option<(std::path::PathBuf, u16)>, env: Option<crate::penv::ProcessEnv>, log: Option<crate::node_log::LogSink>, clock: Option<SimClock>) -> ProcessCtx {
        ProcessCtx { network: network.filter(|n| !n.is_empty()).map(crate::hash::Hash32::hash), files, env, log, clock }
    }

    /// Run THIS thread as the captured process from here on (a spawned thread's first line). No-op in a release build.
    pub fn adopt(&self) {
        #[cfg(test)]
        {
            crate::params::adopt_thread_network_for_test(self.network);
            crate::node_files::set_thread_node_files_for_test(self.files.clone());
            crate::penv::set_thread_process_env_for_test(self.env.clone());
            crate::node_log::set_thread_log_for_test(self.log.clone());
            THREAD_CLOCK.with(|c| *c.borrow_mut() = self.clock.clone());
        }
    }

    /// Run `f` as this process on the current thread, then put the thread's own process back.
    pub fn run<R>(&self, f: impl FnOnce() -> R) -> R {
        let before = ProcessCtx::capture();
        self.adopt();
        let r = f();
        before.adopt();
        r
    }

    /// What names this process for a per-process singleton: its datadir (`None` = the real process).
    pub fn key(&self) -> Option<std::path::PathBuf> {
        #[cfg(test)]
        {
            self.files.as_ref().map(|(d, _)| d.clone())
        }
        #[cfg(not(test))]
        None
    }
}

/// A per-process singleton: `get_or_init` is the `OnceLock::get_or_init` of the process this thread runs. ONE entry in
/// production; one per simulated node in the mesh; each entry is leaked once and lives for the process (a `'static` the
/// callers already held).
pub struct PerProcess<T: 'static> {
    slots: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<Option<std::path::PathBuf>, &'static T>>>,
}

impl<T: 'static> PerProcess<T> {
    pub const fn new() -> PerProcess<T> {
        PerProcess { slots: std::sync::OnceLock::new() }
    }

    /// This process's value, made by `init` the first time this process asks.
    pub fn get_or_init(&'static self, init: impl FnOnce() -> T) -> &'static T {
        let key = ProcessCtx::capture().key();
        let slots = self.slots.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));
        let mut g = slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(v) = g.get(&key) {
            return v;
        }
        let v: &'static T = Box::leak(Box::new(init()));
        g.insert(key, v);
        v
    }
}

impl<T: 'static> Default for PerProcess<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static COUNTERS: PerProcess<std::sync::atomic::AtomicU64> = PerProcess::new();

    /// Two simulated processes hold two singletons; the real process a third; a spawned thread that adopts the captured
    /// process reads its parent's; the thread's own process is back after `run`.
    #[test]
    fn per_process_singletons_are_one_per_simulated_process_and_adopted_by_spawned_threads() {
        let tmp = std::env::temp_dir().join(format!("usdmd-process-ctx-pin-{}", std::process::id()));
        let a = ProcessCtx::new(Some(b"net-a"), Some((tmp.join("a"), 30_000)), None, None, None);
        let b = ProcessCtx::new(Some(b"net-a"), Some((tmp.join("b"), 30_001)), None, None, None);
        let real = COUNTERS.get_or_init(|| std::sync::atomic::AtomicU64::new(100));
        let in_a = a.run(|| {
            let c = COUNTERS.get_or_init(|| std::sync::atomic::AtomicU64::new(1));
            c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let captured = ProcessCtx::capture();
            let from_child = std::thread::spawn(move || {
                captured.adopt();
                COUNTERS.get_or_init(|| std::sync::atomic::AtomicU64::new(999)).load(std::sync::atomic::Ordering::Relaxed)
            })
            .join()
            .expect("the child thread");
            (c.load(std::sync::atomic::Ordering::Relaxed), from_child, ProcessCtx::capture().key())
        });
        assert_eq!(in_a, (2, 2, Some(tmp.join("a"))), "process a's singleton, read by a thread that adopted a");
        let in_b = b.run(|| COUNTERS.get_or_init(|| std::sync::atomic::AtomicU64::new(50)).load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(in_b, 50, "process b's own singleton");
        assert_eq!(real.load(std::sync::atomic::Ordering::Relaxed), 100, "the real process's is untouched");
        assert!(ProcessCtx::capture().key().is_none(), "the thread's own process is back after run");
        let again = a.run(|| COUNTERS.get_or_init(|| std::sync::atomic::AtomicU64::new(7)).load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(again, 2, "a's singleton is the same object the second time");
    }

    /// NAP: a thread of a simulated process waits on that process's clock (an 8 s nap ends as soon as the clock has moved 8 s,
    /// in milliseconds of wall), a thread that adopted it from a spawning thread does too, and a stopped clock ends the wait after
    /// the nap's own length in real time, never later.
    #[test]
    fn nap_waits_on_the_simulated_clock_and_a_stopped_clock_ends_it_at_its_own_length() {
        let now = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1_000));
        let read = now.clone();
        let sim = ProcessCtx::new(None, None, None, None, Some(std::sync::Arc::new(move || read.load(std::sync::atomic::Ordering::SeqCst))));
        let mover = now.clone();
        let ticker = std::thread::spawn(move || {
            for _ in 0..200 {
                mover.fetch_add(100, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
        let t = std::time::Instant::now();
        let ended_at = sim.run(|| {
            let captured = ProcessCtx::capture();
            std::thread::spawn(move || {
                captured.adopt();
                nap(std::time::Duration::from_secs(8));
            })
            .join()
            .expect("the watcher thread");
            now.load(std::sync::atomic::Ordering::SeqCst)
        });
        assert!(ended_at >= 9_000, "⛔ the nap ended before the simulated clock moved 8 s (clock {ended_at})");
        assert!(t.elapsed() >= std::time::Duration::from_millis(80), "⛔ an 8 s nap ended before 8 s / SIM_SPEED_CAP of wall");
        assert!(t.elapsed() < std::time::Duration::from_secs(4), "⛔ an 8 s nap on a running simulated clock took {:?} of wall", t.elapsed());
        ticker.join().expect("the clock");
        // the clock no longer moves: the nap ends at its own length in real time
        let t = std::time::Instant::now();
        sim.run(|| nap(std::time::Duration::from_millis(50)));
        let took = t.elapsed();
        assert!(took >= std::time::Duration::from_millis(50) && took < std::time::Duration::from_secs(2), "⛔ a nap on a stopped clock took {took:?}");
    }
}
