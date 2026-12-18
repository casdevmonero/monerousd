// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ THE NODE'S LOG LINE — ONE SINK (lane sim-mesh, 2026-12-08). A daemon logs to its process's stderr, which the rig keeps as
//! `n<i>/node.log`, and 70+ real-node checks read a NODE's log (a crash line, `[price-mark]`, `[persist] shutdown snapshot
//! WRITTEN`, a refusal). The simulated mesh (`harness::sim_mesh`) runs every node in ONE process, whose stderr is everyone's: so
//! every `eprintln!` in the three node crates expands (`log_shadow`, a crate-root `macro_rules!` that shadows the prelude's,
//! so no call site changed) to [`line`], which writes to the simulated process's log when the thread runs one
//! ([`set_thread_log_for_test`], set beside the thread's network, node files and environment by `process_ctx::ProcessCtx`) and to
//! the real stderr otherwise. A release build has no sink: [`line`] IS `eprintln!` (minus its panic on a closed stderr, which a
//! node never wants: pillar 11, no crash site).
//!
//! LOCAL-STORAGE-REQUIRED: TEST BUILDS ONLY — the sink is the simulated daemon's STDERR, the file the rig library already keeps a
//! real daemon's stderr in (`scratchpad/net/net.py spawn`: `n<i>/node.log`); in one process a file is the only stderr of its own a
//! simulated node can have. It is the operator's log, never node state: the node never reads it back, and a release build has no
//! sink and writes nothing here.
//! bound: exactly the bytes the daemon's stderr would have carried (the same lines, once each); the rig's own file, deleted with
//! the rig (`net.py wipe`), no term the node's state or proof depends on.
//!
//! What it costs: a thread-local read per line; the write is the same one syscall `eprintln!` makes (a `File` is unbuffered, as
//! stderr is). What accumulates: nothing in the node (the sink is the simulation's). What a global observer learns: nothing.

#[cfg(test)]
use std::io::Write;

#[cfg(test)]
use std::sync::{Arc, Mutex};

/// TEST BUILDS ONLY — the simulated process's log: the file its lines append to (its stderr).
#[cfg(test)]
pub type LogSink = Arc<Mutex<std::fs::File>>;

#[cfg(test)]
thread_local! {
    static THREAD_LOG_FOR_TEST: std::cell::RefCell<Option<LogSink>> = const { std::cell::RefCell::new(None) };
}

/// TEST BUILDS ONLY — this thread's lines go to `sink` (`None`: the test process's stderr).
#[cfg(test)]
pub fn set_thread_log_for_test(sink: Option<LogSink>) {
    THREAD_LOG_FOR_TEST.with(|c| *c.borrow_mut() = sink);
}

/// TEST BUILDS ONLY — the sink this thread writes, for a thread it spawns to adopt.
#[cfg(test)]
pub fn thread_log_for_test() -> Option<LogSink> {
    THREAD_LOG_FOR_TEST.with(|c| c.borrow().clone())
}

/// One log line: to the simulated process's log (its stderr) when this thread runs one, else to stderr. A write that fails (a
/// closed stderr, a full disk) loses the line and nothing else.
pub fn line(args: std::fmt::Arguments<'_>) {
    #[cfg(test)]
    {
        let sink = THREAD_LOG_FOR_TEST.with(|c| c.borrow().clone());
        if let Some(sink) = sink {
            let mut f = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = f.write_fmt(args);
            let _ = f.write_all(b"\n");
            return;
        }
    }
    // the std macro itself (by path, past the crate-root shadow): a daemon's stderr, and libtest's capture in a unit test
    ::std::eprintln!("{args}");
}

/// One stdout line (`println!` through the crate-root shadow): to the simulated process's log when this thread runs one — a
/// daemon's stdout and stderr land in one rig log — else to this process's stdout through the std macro, as before.
pub fn line_out(args: std::fmt::Arguments<'_>) {
    #[cfg(test)]
    {
        let sink = THREAD_LOG_FOR_TEST.with(|c| c.borrow().clone());
        if let Some(sink) = sink {
            let mut f = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = f.write_fmt(args);
            let _ = f.write_all(b"\n");
            return;
        }
    }
    ::std::println!("{args}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// A thread with a sink writes its `eprintln!` lines (through the crate-root shadow) to the sink, formatted as `eprintln!`
    /// formats them; a thread without one writes nothing there; the sink is gone when the thread resets it.
    #[test]
    fn a_simulated_process_logs_to_its_own_file_through_the_shadowed_eprintln() {
        let dir = std::env::temp_dir().join(format!("usdmd-node-log-pin-{}-{}", std::process::id(), std::time::SystemTime::now().elapsed().map(|d| d.as_nanos()).unwrap_or(0)));
        std::fs::create_dir_all(&dir).expect("a temp folder");
        let path = dir.join("node.log");
        let sink: LogSink = Arc::new(Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(&path).expect("the log opens")));
        set_thread_log_for_test(Some(sink.clone()));
        let height = 42u64;
        eprintln!("[pin] node at height {height} ({})", "sinked");
        eprintln!();
        set_thread_log_for_test(None);
        eprintln!("[pin] this line goes to stderr, not the file");
        let other = std::thread::spawn(|| {
            eprintln!("[pin] another thread, no sink");
            thread_log_for_test().is_none()
        });
        assert!(other.join().expect("the other thread"), "a sink is a thread's, never the process's");
        let mut got = String::new();
        std::fs::File::open(&path).expect("the log").read_to_string(&mut got).expect("read");
        assert_eq!(got, "[pin] node at height 42 (sinked)\n\n", "exactly the sinked lines, formatted as eprintln! formats them");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stdout line (`line_out`, what the crate-root `println!` calls) lands in the thread's sink beside its stderr lines, one line
    /// each, formatted as `println!` formats it; with the sink reset it goes to stdout and the file is unchanged.
    /// LOCAL-STORAGE-REQUIRED: the sink under test IS a simulated process's log file; the test reads back what the sink wrote.
    /// bound: one temp file of two lines, removed at the test's end.
    #[test]
    fn a_simulated_process_writes_its_stdout_lines_to_the_same_log() {
        let dir = std::env::temp_dir().join(format!("usdmd-node-log-out-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
        std::fs::create_dir_all(&dir).expect("a temp folder");
        let path = dir.join("node.log");
        let sink: LogSink = Arc::new(Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(&path).expect("the log opens")));
        set_thread_log_for_test(Some(sink));
        line_out(format_args!("[pin] stdout at height {}", 7));
        eprintln!("[pin] then stderr");
        set_thread_log_for_test(None);
        line_out(format_args!("[pin] this line goes to stdout, not the file"));
        let mut got = String::new();
        std::fs::File::open(&path).expect("the log").read_to_string(&mut got).expect("read");
        assert_eq!(got, "[pin] stdout at height 7\n[pin] then stderr\n", "stdout and stderr lines share the process's one log");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
