//! ⛔ THE SIMULATOR'S REAL-WORK TRIPWIRE (lane speed5-tests, 2026-12-11; user: "The point of the netsim is so we dont have to do
//! real work on our device … lets take it all the way and make it limitless").
//!
//! Every real WHIR proof goes through [`crate::pcs::prover::WhirProver::prove_with_alpha`]. A simulator thread (or a simulator
//! process, the shipped wallet's harness) is FORBIDDEN real proving: its doors answer with the prover doubles
//! (`usdm_decider::sim_double`). A real prove on a forbidden thread is a door with no double — it would spend real CPU on the
//! machine the netsim exists to spare — so the tripwire stops it AT THE CALL, before the work, naming the door by its frames.
//! The simulator's arm (`usdm_decider::sim_double::arm` / `arm_process`) forbids; a contract pin that proves for real on purpose
//! runs on a thread that is not armed.
//!
//! Compiled only under the `sim-tripwire` feature (enabled by usdm-decider's `sim-double`, which no release binary carries): with
//! it off every function here is a no-op and the prover never reads a flag. AI RESISTANT: (b) a test instrument.

#[cfg(feature = "sim-tripwire")]
extern crate std;

#[cfg(feature = "sim-tripwire")]
std::thread_local! {
    static FORBIDDEN: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

#[cfg(feature = "sim-tripwire")]
static FORBIDDEN_PROCESS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Forbid (or allow) real proving on THIS thread.
pub fn forbid_thread(on: bool) {
    #[cfg(feature = "sim-tripwire")]
    FORBIDDEN.with(|f| f.set(on));
    #[cfg(not(feature = "sim-tripwire"))]
    let _ = on;
}

/// Forbid (or allow) real proving in this whole process.
pub fn forbid_process(on: bool) {
    #[cfg(feature = "sim-tripwire")]
    FORBIDDEN_PROCESS.store(on, core::sync::atomic::Ordering::SeqCst);
    #[cfg(not(feature = "sim-tripwire"))]
    let _ = on;
}

/// Whether real proving is forbidden here.
#[must_use]
pub fn forbidden() -> bool {
    #[cfg(feature = "sim-tripwire")]
    {
        FORBIDDEN.with(core::cell::Cell::get) || FORBIDDEN_PROCESS.load(core::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(feature = "sim-tripwire"))]
    {
        false
    }
}

/// Called at the top of every real WHIR prove. On a forbidden thread it stops the prove before any work and names the door.
pub fn note(door: &str) {
    #[cfg(feature = "sim-tripwire")]
    if forbidden() {
        let frames = std::format!("{}", std::backtrace::Backtrace::force_capture());
        let ours: std::vec::Vec<&str> =
            frames.lines().filter(|l| l.contains("usdm") || l.contains("harness")).take(24).collect();
        // SIM-TRIPWIRE-REVIEWED: compiled only in simulator builds (`sim-tripwire`); a release binary has no such line.
        std::panic!("[REAL-WORK] a real WHIR prove ran in the simulator at {door} — this door has no double:\n{}", ours.join("\n"));
    }
    #[cfg(not(feature = "sim-tripwire"))]
    let _ = door;
}
