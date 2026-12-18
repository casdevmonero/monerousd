// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ THE NODE'S PROCESS ENVIRONMENT — ONE READER (lane sim-mesh, 2026-12-08; user: "i need rig runs REPLACED. the code determines
//! how the rig runs" · "the entire ecosystem needs to be able to be run in the sim").
//!
//! A daemon reads its configuration (`MONEROUSD_*`: its Monero wallet-rpc, its Zcash view, its Bitcoin source, whether it is
//! supervised, its served port) from its own process environment. The simulated mesh (`harness::sim_mesh`) runs every node of a
//! rig as the real code in ONE process, so "this process's environment" must be the simulated process's: every `MONEROUSD_*`
//! read in the node goes through [`var`] / [`var_os`], which answer from the simulated process's environment when the thread
//! runs one ([`set_thread_process_env_for_test`], set beside the thread's network and node files by `process_ctx::ProcessCtx`)
//! and from the real process environment otherwise. A release build has no overlay: [`var`] IS `std::env::var`.
//!
//! One decider (pillar 11, ONE PATH): a configuration key is read here or it is read wrong in the mesh. The census of
//! `std::env::var("MONEROUSD_…")` sites outside this module is the landing gate's (`secure.py`); a key a check sets per node
//! (`NET_PER_NODE` in scratchpad/net) that is read around this module is a FIXTURE-DEFECT row the day it is seen.
//!
//! What it costs: one thread-local read per configuration read, a `BTreeMap` lookup when an overlay is set; no allocation on the
//! production path beyond `std::env::var`'s own. What accumulates: nothing (the overlay is the simulation's, dropped with its
//! thread). What a global observer learns: nothing (process-local).

#[cfg(test)]
use std::sync::Arc;

/// TEST BUILDS ONLY — the environment of the simulated PROCESS this thread runs: the keys a daemon's plist or `net.py spawn`
/// would have given it. `None` = the real process environment.
#[cfg(test)]
pub type ProcessEnv = Arc<std::collections::BTreeMap<String, String>>;

#[cfg(test)]
thread_local! {
    static THREAD_PROCESS_ENV_FOR_TEST: std::cell::RefCell<Option<ProcessEnv>> = const { std::cell::RefCell::new(None) };
}

/// TEST BUILDS ONLY — run this thread as the process whose environment is `env` (`None`: the test process's own).
#[cfg(test)]
pub fn set_thread_process_env_for_test(env: Option<ProcessEnv>) {
    THREAD_PROCESS_ENV_FOR_TEST.with(|c| *c.borrow_mut() = env);
}

/// TEST BUILDS ONLY — the simulated process environment this thread runs under, for a thread it spawns to adopt.
#[cfg(test)]
pub fn thread_process_env_for_test() -> Option<ProcessEnv> {
    THREAD_PROCESS_ENV_FOR_TEST.with(|c| c.borrow().clone())
}

/// TEST BUILDS ONLY — run `f` as the process whose environment is `env`, then restore this thread's own.
#[cfg(test)]
pub fn with_thread_process_env_for_test<R>(env: Option<ProcessEnv>, f: impl FnOnce() -> R) -> R {
    let before = THREAD_PROCESS_ENV_FOR_TEST.with(|c| c.replace(env));
    let r = f();
    THREAD_PROCESS_ENV_FOR_TEST.with(|c| *c.borrow_mut() = before);
    r
}

/// This process's configuration value for `key` — `std::env::var`, read for the simulated process when this thread runs one.
/// A key the simulated environment names decides (an empty value is a set, empty value, as a daemon's would be); a key it
/// does not name falls through to the real process environment, as the mesh's one process is every node's machine.
pub fn var(key: &str) -> Result<String, std::env::VarError> {
    #[cfg(test)]
    if let Some(v) = THREAD_PROCESS_ENV_FOR_TEST.with(|c| c.borrow().as_ref().and_then(|e| e.get(key).cloned())) {
        return Ok(v);
    }
    std::env::var(key)
}

/// `std::env::var_os`, read as [`var`] is.
pub fn var_os(key: &str) -> Option<std::ffi::OsString> {
    #[cfg(test)]
    if let Some(v) = THREAD_PROCESS_ENV_FOR_TEST.with(|c| c.borrow().as_ref().and_then(|e| e.get(key).cloned())) {
        return Some(std::ffi::OsString::from(v));
    }
    std::env::var_os(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The simulated process's environment decides a key it names; a key it does not name is the real process's; the thread's
    /// own environment is back when the scope ends; another thread never sees it.
    #[test]
    fn a_simulated_process_reads_its_own_environment_and_falls_through_for_the_rest() {
        const KEY: &str = "MONEROUSD_PENV_PIN_NEVER_SET_7f3a";
        assert_eq!(var(KEY), Err(std::env::VarError::NotPresent), "a key no environment names is absent");
        let env: ProcessEnv = Arc::new([(KEY.to_string(), "node-7".to_string()), ("MONEROUSD_PENV_EMPTY".to_string(), String::new())].into_iter().collect());
        with_thread_process_env_for_test(Some(env.clone()), || {
            assert_eq!(var(KEY).as_deref(), Ok("node-7"), "the simulated process's value");
            assert_eq!(var_os(KEY).as_deref(), Some(std::ffi::OsStr::new("node-7")));
            assert_eq!(var("MONEROUSD_PENV_EMPTY").as_deref(), Ok(""), "a set, empty value is a value");
            assert_eq!(var("MONEROUSD_PENV_UNNAMED_7f3a"), Err(std::env::VarError::NotPresent), "an unnamed key falls through");
            assert_eq!(thread_process_env_for_test().as_ref().map(Arc::as_ptr), Some(Arc::as_ptr(&env)));
            let other = std::thread::spawn(|| var(KEY)).join().expect("the other thread");
            assert_eq!(other, Err(std::env::VarError::NotPresent), "another thread is not this process");
        });
        assert_eq!(var(KEY), Err(std::env::VarError::NotPresent), "the thread's own environment is back");
        assert!(thread_process_env_for_test().is_none());
    }
}
