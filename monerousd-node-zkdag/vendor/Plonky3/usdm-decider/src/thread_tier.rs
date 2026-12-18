// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! MonerousD Protocol — A-F213e THREAD TIERS: the thread that holds the node's runtime lock runs before the proofs that share its
//! cores, for as long as it holds it.
//!
//! MEASURED 2026-12-06 (lap 4b on `~/.usdmd-net-eco-cash`; lap 7's epoch-close check on the coverage build): a node's own-block
//! graft holds the runtime lock for a few hundred ms of work (163 grafts: p50 276 ms, p90 582 ms), yet 5.5–8.2 s of wall when the
//! block proofs beside it took 39–101 s against a usual 13–16 s. The hold is the machine's share of that work, and every person's
//! RPC (a payment, a balance) waits it out. Three rounds of caches shrank the work (A-F213, A-F213b, A-F213d); none changed the share.
//!
//! Borrowed shape: the immediate priority-ceiling protocol (POSIX `PTHREAD_PRIO_PROTECT`): a thread runs at the lock's ceiling from
//! the moment it takes the lock until it lets it go, then at its own class again. One ordering for every thread of the process:
//! **SERVING** (a runtime-lock holder: [`Serving::enter`]) > **BLOCK** (rayon's global pool, where a block's proof runs:
//! [`init_block_pool`]) > **BACKGROUND** (`background_prove`, the certificates nothing waits on).
//!
//! - macOS: SERVING = `QOS_CLASS_USER_INITIATED`; BLOCK = `QOS_CLASS_DEFAULT`, set on each worker (MEASURED 2026-12-06 on macOS
//!   Darwin 27.2: a worker a SERVING thread starts reads DEFAULT with or without that handler, so the ceiling is not inherited
//!   there; the handler states the tier and is what sets it on Linux); BACKGROUND = `QOS_CLASS_UTILITY` (never BACKGROUND, which macOS confines to the
//!   efficiency cores). No class is lowered against other programs: a block proof keeps the share it has today.
//! - Linux: a thread cannot raise itself without `CAP_SYS_NICE`, so SERVING changes nothing; BLOCK = `SCHED_BATCH` (the same weight
//!   as today, and a waking lock holder preempts it); BACKGROUND = nice 19 (as before). On Linux a long hold under load is shortened
//!   only by the wake-up preemption; the share is unchanged (NOT MEASURED there).
//! - Anything else: nothing changes.
//!
//! A refused call (a clamped process, an older OS) leaves the thread where it was: slower for a person's RPC, never wrong. Proof bytes
//! never depend on a thread's class (`a_parallel_prove_is_byte_identical_to_a_one_thread_prove`).
//! cons: two system calls (~1 µs each) a hold; 0 B; while a holder runs, it preempts other programs' default-class threads for the
//! length of its hold (a few hundred ms of work a block).
//! After a year: nothing accumulates (a class is a per-thread flag the kernel keeps; a holder's is restored at the end of its hold).

/// Where a thread stands, read back from the kernel: macOS (qos class, relative priority), Linux (scheduling policy, nice),
/// elsewhere (0, 0).
pub type Standing = (u32, i32);

#[cfg(target_vendor = "apple")]
mod os {
    use libc::qos_class_t;

    pub fn this_thread() -> super::Standing {
        let mut class = qos_class_t::QOS_CLASS_UNSPECIFIED;
        let mut rel: libc::c_int = 0;
        // SAFETY: reads the calling thread's own class into two locals; `pthread_self` is always a live thread.
        unsafe { libc::pthread_get_qos_class_np(libc::pthread_self(), &mut class, &mut rel) };
        (class as u32, rel)
    }

    fn set(class: qos_class_t, rel: i32) -> bool {
        // SAFETY: changes only the calling thread's scheduling class; no pointers.
        unsafe { libc::pthread_set_qos_class_self_np(class, rel) == 0 }
    }

    pub fn raise_to_serving() -> Option<super::Standing> {
        let was = this_thread();
        // a thread already at or above the ceiling is left where it is
        if was.0 >= qos_class_t::QOS_CLASS_USER_INITIATED as u32 {
            return None;
        }
        set(qos_class_t::QOS_CLASS_USER_INITIATED, 0).then_some(was)
    }

    pub fn restore(was: super::Standing) {
        let class = match was.0 {
            0x21 => qos_class_t::QOS_CLASS_USER_INTERACTIVE,
            0x19 => qos_class_t::QOS_CLASS_USER_INITIATED,
            0x11 => qos_class_t::QOS_CLASS_UTILITY,
            0x09 => qos_class_t::QOS_CLASS_BACKGROUND,
            // an unspecified thread runs as DEFAULT, and UNSPECIFIED cannot be set back
            _ => qos_class_t::QOS_CLASS_DEFAULT,
        };
        set(class, was.1);
    }

    pub fn to_block() {
        set(qos_class_t::QOS_CLASS_DEFAULT, 0);
    }

    pub fn to_background() {
        set(qos_class_t::QOS_CLASS_UTILITY, 0);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod os {
    pub fn this_thread() -> super::Standing {
        // SAFETY: both read the calling thread's own scheduling (`0` = the calling thread on Linux); no pointers.
        unsafe {
            let policy = libc::sched_getscheduler(0);
            let nice = libc::getpriority(libc::PRIO_PROCESS, 0);
            (policy.max(0) as u32, nice)
        }
    }

    pub fn raise_to_serving() -> Option<super::Standing> {
        None
    }

    pub fn restore(_was: super::Standing) {}

    pub fn to_block() {
        let param = libc::sched_param { sched_priority: 0 };
        // SAFETY: changes only the calling thread's policy (`0` = the calling thread); `param` outlives the call.
        unsafe { libc::sched_setscheduler(0, libc::SCHED_BATCH, &param) };
    }

    pub fn to_background() {
        // SAFETY: on Linux, `who = 0` under PRIO_PROCESS is the calling thread; no pointers.
        unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
    }
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
mod os {
    pub fn this_thread() -> super::Standing {
        (0, 0)
    }
    pub fn raise_to_serving() -> Option<super::Standing> {
        None
    }
    pub fn restore(_was: super::Standing) {}
    pub fn to_block() {}
    pub fn to_background() {}
}

/// The calling thread's class as the kernel holds it now.
pub fn this_thread() -> Standing {
    os::this_thread()
}

/// A runtime-lock hold's ceiling: the calling thread runs at SERVING until this is dropped, then at the class it had. Take it on the
/// line before the lock, so it drops after the guard (Rust drops in reverse order): the class falls only once the lock is free.
#[must_use = "the ceiling lasts only while this value lives"]
pub struct Serving {
    was: Option<Standing>,
    // a ceiling belongs to the thread that took it: a raw pointer marker keeps the value on that thread
    _one_thread: std::marker::PhantomData<*const ()>,
}

impl Serving {
    pub fn enter() -> Self {
        Serving { was: os::raise_to_serving(), _one_thread: std::marker::PhantomData }
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        if let Some(was) = self.was.take() {
            os::restore(was);
        }
    }
}

/// Move the calling thread to the BACKGROUND tier (a proof nothing waits on).
pub fn enter_background_tier() {
    os::to_background();
}

/// The block prover pool's builder: every worker at the BLOCK tier, from its first instruction.
pub fn block_pool_builder() -> rayon::ThreadPoolBuilder {
    rayon::ThreadPoolBuilder::new().thread_name(|i| format!("block-prove-{i}")).start_handler(|_| os::to_block())
}

/// Build rayon's global pool (where a block's proof runs) at the BLOCK tier. Call it first in a process's `main`, before any parallel
/// loop builds the global pool with the default settings. `false` when the global pool was already built (it keeps its workers).
pub fn init_block_pool() -> bool {
    block_pool_builder().build_global().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The order the tiers stand in, read from the kernel: a larger number runs first.
    fn rank(s: Standing) -> i64 {
        #[cfg(target_vendor = "apple")]
        {
            let class = if s.0 == 0 { 0x15 } else { s.0 as i64 }; // unspecified runs as DEFAULT
            class * 100 + s.1 as i64
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // a normal thread over a batch one at the same nice; a lower nice over a higher one
            let batch = if s.0 == libc::SCHED_BATCH as u32 { 0 } else { 1 };
            -(s.1 as i64) * 10 + batch
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
        {
            let _ = s;
            0
        }
    }

    #[test]
    fn a_lock_holder_runs_above_the_block_pool_and_returns_to_its_class_after() {
        let before = this_thread();
        let (held, worker) = {
            let _ceiling = Serving::enter();
            let held = this_thread();
            // a block pool started BY a holder: its workers take the BLOCK tier, never the holder's ceiling
            let pool = block_pool_builder().num_threads(2).build().expect("a pool of 2");
            (held, pool.install(this_thread))
        };
        let after = this_thread();
        let background = crate::background_prove::run(this_thread);
        assert_eq!(after, before, "a holder's class returns to what it was once its ceiling drops");
        assert!(rank(worker) >= rank(background), "a block prover never stands below a background proof");
        #[cfg(target_vendor = "apple")]
        {
            assert_eq!(held.0, libc::qos_class_t::QOS_CLASS_USER_INITIATED as u32, "a holder runs at the ceiling: {held:?}");
            assert_eq!(worker.0, libc::qos_class_t::QOS_CLASS_DEFAULT as u32, "a block worker runs at DEFAULT: {worker:?}");
            assert_eq!(background.0, libc::qos_class_t::QOS_CLASS_UTILITY as u32, "a background proof runs at UTILITY");
            assert!(rank(held) > rank(worker) && rank(worker) > rank(background), "SERVING > BLOCK > BACKGROUND");
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let _ = held;
            assert_eq!(worker.0, libc::SCHED_BATCH as u32, "a block worker runs SCHED_BATCH: {worker:?}");
            assert_eq!(background.1, 19, "a background proof runs at nice 19");
            assert!(rank(worker) > rank(background));
        }
    }

    #[test]
    fn a_ceiling_inside_a_ceiling_leaves_the_outer_one_standing() {
        let before = this_thread();
        let outer = Serving::enter();
        let at_ceiling = this_thread();
        {
            let _inner = Serving::enter();
        }
        assert_eq!(this_thread(), at_ceiling, "an inner hold's end does not drop the outer hold's ceiling");
        drop(outer);
        assert_eq!(this_thread(), before);
    }
}
