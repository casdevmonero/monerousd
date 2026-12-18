//! ⛔⛔ THE SIMULATOR'S PROVER-DOUBLE ARM — one switch for every double below the node (lane speed5-tests, 2026-12-09).
//!
//! Moved here from `usdm_agg::tree_ssa` (which now delegates to it) so the decider's own doubles (the Spartan share-proof double,
//! [`crate::spartan_ccs`]) read the SAME arm as the agg's bound-tree, carrier and wrapper doubles: one fact, one decider of it.
//!
//! The arm is PER THREAD (the simulator arms its own step threads, so a real-proof pin running beside it in the same test binary
//! still proves and verifies for real), plus a PROCESS arm for a separate simulator process (the shipped wallet's `ui-harness`,
//! started by the netsim quick proofs with `USDM_SIM_DOUBLE=1`). Compiled only under the `sim-double` feature, which only the node
//! crate's TEST builds and the wallet's harness builds enable; without it every function here is a constant `false` / a no-op, so
//! no release binary carries a switch. A double proof read on a thread that is not armed meets the real verifier and is refused:
//! the arm fails closed. AI RESISTANT: (b) a test instrument; soundness is never claimed from it.

#[cfg(feature = "sim-double")]
thread_local! {
    static ARMED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(feature = "sim-double")]
static ARMED_PROCESS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Arm or disarm the doubles on THIS thread. Without the `sim-double` feature it does nothing.
pub fn arm(on: bool) {
    #[cfg(feature = "sim-double")]
    ARMED.with(|a| a.set(on));
    #[cfg(feature = "sim-double")]
    p3_whir::real_work::forbid_thread(on);
    #[cfg(not(feature = "sim-double"))]
    let _ = on;
}

/// Arm the doubles for EVERY thread of this process (a separate simulator process only). Without the feature it does nothing.
pub fn arm_process(on: bool) {
    #[cfg(feature = "sim-double")]
    ARMED_PROCESS.store(on, std::sync::atomic::Ordering::SeqCst);
    #[cfg(feature = "sim-double")]
    p3_whir::real_work::forbid_process(on);
    #[cfg(not(feature = "sim-double"))]
    let _ = on;
}

/// Are the doubles armed on this thread (its own arm or the process's)? Always `false` without the `sim-double` feature.
#[inline]
#[must_use]
pub fn armed() -> bool {
    #[cfg(feature = "sim-double")]
    {
        ARMED.with(std::cell::Cell::get) || ARMED_PROCESS.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(feature = "sim-double"))]
    {
        false
    }
}
