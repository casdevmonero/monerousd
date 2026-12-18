// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ THE WALLET WAITS ON THE SIMULATION'S CLOCK (lane speed5-tests, 2026-12-11; user that day: "the netsim was incorrectly built in
//! real time equivalence to the production so the wallet waits will be netsim waits").
//!
//! Every timed wait of the wallet core is [`nap`]. In a shipped build it IS `std::thread::sleep` (the `ui-harness` feature is a
//! test build's only). In a `ui-harness` build driven by the netsim, the simulation publishes its instant to an 8-byte file
//! (`harness::netsim::NetSim::publish_clock`, named by `MONEROUSD_SIM_CLOCK_FILE`), and a nap ends when THAT clock has moved
//! `d`: a 5 s poll costs 5 simulated seconds, which the simulator runs in milliseconds. Two bounds in real time, the node's own
//! (`process_ctx::nap`): never sooner than `d / SIM_SPEED_CAP` (a poll loop stays a poll, never a spin that floods the node it
//! asks), and a clock that stands still for `min(d, 2 s)` (the simulation ended) ends it. AI RESISTANT: (b) a test seam;
//! nothing here decides what the wallet accepts. SCALE: one 8-byte read a few ms while a nap runs.

use std::time::Duration;

/// The wallet's clock for every deadline, hold and retry stamp. A shipped build: `std::time::Instant` itself. A `ui-harness` build
/// with a published simulation clock: the SIMULATED instant (so a 600 s hold or a 60 s retry lapses in simulated time, the netsim's
/// whole point), with the real instant beside it for a process that names no clock.
#[cfg(not(feature = "ui-harness"))]
pub type Instant = std::time::Instant;

#[cfg(feature = "ui-harness")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant {
    sim_us: Option<u64>,
    real: std::time::Instant,
}

#[cfg(feature = "ui-harness")]
impl Instant {
    #[must_use]
    pub fn now() -> Instant {
        Instant { sim_us: read_sim_ms().map(|ms| ms.saturating_mul(1000)), real: std::time::Instant::now() }
    }
    #[must_use]
    pub fn duration_since(&self, earlier: Instant) -> Duration {
        match (self.sim_us, earlier.sim_us) {
            (Some(a), Some(b)) => Duration::from_micros(a.saturating_sub(b)),
            _ => self.real.saturating_duration_since(earlier.real),
        }
    }
    #[must_use]
    pub fn saturating_duration_since(&self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }
    #[must_use]
    pub fn checked_duration_since(&self, earlier: Instant) -> Option<Duration> {
        (*self >= earlier).then(|| self.duration_since(earlier))
    }
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        Instant::now().duration_since(*self)
    }
    #[must_use]
    pub fn checked_add(&self, d: Duration) -> Option<Instant> {
        let us = u64::try_from(d.as_micros()).ok()?;
        Some(Instant { sim_us: match self.sim_us { Some(s) => Some(s.checked_add(us)?), None => None }, real: self.real.checked_add(d)? })
    }
    #[must_use]
    pub fn checked_sub(&self, d: Duration) -> Option<Instant> {
        let us = u64::try_from(d.as_micros()).ok()?;
        Some(Instant { sim_us: match self.sim_us { Some(s) => Some(s.checked_sub(us)?), None => None }, real: self.real.checked_sub(d)? })
    }
}

#[cfg(feature = "ui-harness")]
impl std::ops::Add<Duration> for Instant {
    type Output = Instant;
    fn add(self, d: Duration) -> Instant {
        self.checked_add(d).unwrap_or(self) // SIM-CLOCK-REVIEWED: a deadline past u64 µs of simulated time is "never"
    }
}

#[cfg(feature = "ui-harness")]
impl std::ops::AddAssign<Duration> for Instant {
    fn add_assign(&mut self, d: Duration) {
        *self = *self + d;
    }
}

#[cfg(feature = "ui-harness")]
impl std::ops::Sub<Duration> for Instant {
    type Output = Instant;
    fn sub(self, d: Duration) -> Instant {
        self.checked_sub(d).unwrap_or(self)
    }
}

#[cfg(feature = "ui-harness")]
impl std::ops::Sub<Instant> for Instant {
    type Output = Duration;
    fn sub(self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }
}

/// The published simulation clock (ms), read from the file `MONEROUSD_SIM_CLOCK_FILE` names (the file kept open while the name
/// stands; `None` when no clock is named).
#[cfg(feature = "ui-harness")]
fn read_sim_ms() -> Option<u64> {
    static FILE: std::sync::Mutex<Option<(std::ffi::OsString, std::fs::File)>> = std::sync::Mutex::new(None);
    let name = std::env::var_os("MONEROUSD_SIM_CLOCK_FILE")?;
    let mut g = FILE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if g.as_ref().is_none_or(|(n, _)| *n != name) {
        *g = Some((name.clone(), std::fs::File::open(&name).ok()?));
    }
    use std::os::unix::fs::FileExt;
    let mut b = [0u8; 8];
    g.as_ref()?.1.read_exact_at(&mut b, 0).ok().map(|()| u64::from_le_bytes(b))
}

/// How many times faster than a person's wallet a simulated wait may end.
pub const SIM_SPEED_CAP: u32 = 100;

/// Wait `d`: real time in a shipped wallet, the simulation's time in a `ui-harness` build that names a clock.
pub fn nap(d: Duration) {
    #[cfg(feature = "ui-harness")]
    {
        if read_sim_ms().is_some() {
            sim_wait(&read_sim_ms, d);
            return;
        }
    }
    std::thread::sleep(d);
}

#[cfg(feature = "ui-harness")]
fn sim_wait(clock: &impl Fn() -> Option<u64>, d: Duration) {
    let Some(start_sim) = clock() else {
        return std::thread::sleep(d);
    };
    let start = std::time::Instant::now();
    let due = start_sim.saturating_add(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let floor = d / SIM_SPEED_CAP;
    let stall = d.min(Duration::from_secs(2));
    let (mut last, mut moved) = (start_sim, std::time::Instant::now());
    loop {
        let now = clock().unwrap_or(last);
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

#[cfg(all(test, feature = "ui-harness"))]
mod tests {
    use super::*;

    /// A nap of 8 s ends once the simulated clock has moved 8 s, in a small part of 8 s of wall, never before 8 s / the cap; a
    /// clock that stops ends it after 2 s of wall.
    #[test]
    fn a_nap_waits_on_the_published_clock_and_a_stopped_clock_ends_it() {
        let dir = std::env::temp_dir().join(format!("wallet-simclock-{}", std::process::id()));
        std::fs::write(&dir, 1_000u64.to_le_bytes()).expect("the clock file");
        let writer = {
            let dir = dir.clone();
            std::thread::spawn(move || {
                for t in 0..200u64 {
                    std::fs::write(&dir, (1_000 + t * 100).to_le_bytes()).expect("a tick");
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
        };
        std::env::set_var("MONEROUSD_SIM_CLOCK_FILE", &dir);
        let t = std::time::Instant::now();
        nap(Duration::from_secs(8));
        let took = t.elapsed();
        writer.join().expect("the writer");
        assert!(took >= Duration::from_millis(80), "⛔ an 8 s nap ended before 8 s / SIM_SPEED_CAP of wall ({took:?})");
        assert!(took < Duration::from_secs(4), "⛔ an 8 s nap on a running simulated clock took {took:?} of wall");
        let t = std::time::Instant::now();
        nap(Duration::from_secs(8));
        let took = t.elapsed();
        assert!(took >= Duration::from_secs(2) && took < Duration::from_secs(4), "⛔ a stopped clock held an 8 s nap {took:?}");
        std::env::remove_var("MONEROUSD_SIM_CLOCK_FILE");
        let _ = std::fs::remove_file(&dir);
    }
}
