// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! ⭐ EVERY OS CALL THE NODE MAKES, THROUGH A SAFE AUDITED WRAPPER — the shipping tree holds no `unsafe`.
//!
//! The hole scanner's "memory-unsafe code" class (lane d 2026-10-27) counted nine hand-checked `unsafe { libc::… }`
//! blocks across `log_cap`, `budget_clock`, `arti_transport`, `main` and `serve`: a file path behind fd 2, a dup2, the
//! thread CPU clock, the owner-only umask, two copies of a SIGTERM/SIGINT flag handler, a mach task-info read, the
//! iOS syslog. Each is now ONE call here, by the crate the ecosystem already trusts for that call (BORROW, NEVER
//! RE-DERIVE): `nix` (the fd path, dup2, umask, the thread clock, syslog, a liveness `kill(pid, 0)`), `signal-hook`
//! (the TERM flag — `sigaction` through `signal-hook-registry`, the same registry tokio's own signal driver uses) and
//! `memory-stats` (the resident set). Memory safety then rests on wrappers thousands of crates measure, not on a
//! comment a reviewer must believe. cons: three locked crates (nix, signal-hook, memory-stats); none at run time.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// The file currently behind fd 2, or `None` when stderr is a terminal or a pipe (nothing to rotate).
#[must_use]
pub fn path_of_stderr() -> Option<PathBuf> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let mut path = PathBuf::new();
        nix::fcntl::fcntl(std::io::stderr(), nix::fcntl::FcntlArg::F_GETPATH(&mut path)).ok()?;
        if path.as_os_str().is_empty() {
            None
        } else {
            Some(path)
        }
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
    {
        std::fs::read_link("/proc/self/fd/2").ok().filter(|p| p.is_absolute())
    }
    // Windows (lane speed5 2026-11-18, wallet audit W4): a handle has no path the process can read back without more
    // APIs, so the starter names it: the wallet sets MONEROUSD_STDERR_PATH to the file it gave the node as stderr. Unset
    // (a console, a pipe) means nothing to rotate, as on the other systems.
    #[cfg(not(unix))]
    {
        crate::penv::var_os("MONEROUSD_STDERR_PATH").map(PathBuf::from).filter(|p| p.is_absolute() && p.is_file())
    }
}

/// Re-point fd 2 at `fresh` (dup2 onto stderr); `fresh` keeps its own descriptor and closes only that on drop.
pub fn replace_stderr_with(fresh: &std::fs::File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        nix::unistd::dup2_stderr(fresh).map_err(std::io::Error::from)
    }
    #[cfg(not(unix))]
    {
        let _ = fresh;
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no dup2 onto stderr on this platform"))
    }
}

/// This thread's CPU time in microseconds (`CLOCK_THREAD_CPUTIME_ID`); 0 when the clock is unavailable.
#[must_use]
pub fn thread_cpu_us() -> u64 {
    #[cfg(unix)]
    {
        match nix::time::clock_gettime(nix::time::ClockId::CLOCK_THREAD_CPUTIME_ID) {
            Ok(ts) => (ts.tv_sec() as u64).saturating_mul(1_000_000).saturating_add(ts.tv_nsec() as u64 / 1_000),
            Err(_) => 0,
        }
    }
    #[cfg(not(unix))]
    {
        0 // the clock is unavailable here: the documented answer
    }
}

/// Owner-only file creation for the whole process: every file this node creates is `-rw-------` from its first byte.
pub fn umask_owner_only() {
    // Windows has no umask: files take the user profile's ACL, which other accounts cannot read by default
    #[cfg(unix)]
    let _ = nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
}

/// A flag SIGTERM and SIGINT set (the handler stores `true` and nothing else). Registration is best-effort and
/// says so on stderr: the file-based shutdown (`shutdown-<port>`) stays the signal-free path either way.
#[must_use]
pub fn term_flag() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        if let Err(e) = signal_hook::flag::register(sig, Arc::clone(&flag)) {
            eprintln!("[term] ⛔ could not register signal {sig}: {e} — the shutdown file remains the stop path");
        }
    }
    flag
}

/// Resident set of THIS process in KiB — the phone-class figure a node must keep flat; `None` where unreadable.
#[must_use]
pub fn resident_kb() -> Option<u64> {
    memory_stats::memory_stats().map(|m| (m.physical_mem / 1024) as u64)
}

/// ⭐ ALLOC-CENSUS (2026-11-29; user: "runninng the wallet should be lean and constant time like the node") — THE ALLOCATOR'S OWN
/// ACCOUNT of this process, in bytes: what the program holds (`allocated`), the pages those live objects sit in (`active`), what
/// the allocator has mapped and kept (`resident`, `mapped`, `retained`) and its own metadata. Read through jemalloc's safe control
/// crate (`tikv-jemalloc-ctl`, the audited wrapper over `mallctl`; this file holds no `unsafe`). `None` on a build that does not
/// run jemalloc (MSVC, the `sysalloc` diagnostic build, a binary that declared no global allocator).
///
/// MEASURED why (the live origin, pid 5853, 2026-11-29 16:3x–16:5x): `/ram_census` accounted for 262 MB of stores while the
/// footprint read 2,388 → 2,195 → 2,883 → 2,046 → 1,562 MB across one hour, falling by 1.3 GB during and after 100 half-megabyte
/// requests; `vmmap` showed 16,915 anonymous extents (32–112 KB each), 2.7 GB, all swapped. The gigabytes were pages the allocator
/// kept after the program freed them, not chain state — the same holder §CR found on libmalloc (227 MB retained against a 10 MB
/// census), now on jemalloc with a 1 s decay that only ticks when its arena allocates. Without this census the growth alarm read
/// an allocator's retention as the node's. `resident − allocated` is the retention; `allocated` is the figure NO GROWTH binds.
/// DIGITAL-CASH-PRIVACY-REVIEWED: six byte counts of this process's own heap; nothing about any note, key or peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocatorCensus {
    pub allocated: u64,
    pub active: u64,
    pub metadata: u64,
    pub resident: u64,
    pub mapped: u64,
    pub retained: u64,
}

#[must_use]
pub fn allocator_census() -> Option<AllocatorCensus> {
    #[cfg(all(not(target_env = "msvc"), not(feature = "sysalloc")))]
    {
        use tikv_jemalloc_ctl::{epoch, stats};
        // the statistics are a snapshot the allocator refreshes on request: advance the epoch, then read
        epoch::advance().ok()?;
        Some(AllocatorCensus {
            allocated: stats::allocated::read().ok()? as u64,
            active: stats::active::read().ok()? as u64,
            metadata: stats::metadata::read().ok()? as u64,
            resident: stats::resident::read().ok()? as u64,
            mapped: stats::mapped::read().ok()? as u64,
            retained: stats::retained::read().ok()? as u64,
        })
    }
    #[cfg(not(all(not(target_env = "msvc"), not(feature = "sysalloc"))))]
    {
        None
    }
}

/// The allocator census as one JSON object (`{}` when the build runs no jemalloc), for `/ram_census` and the wallet's own line.
#[must_use]
pub fn allocator_census_json() -> String {
    match allocator_census() {
        Some(a) => format!(
            "{{\"allocated\":{},\"active\":{},\"metadata\":{},\"resident\":{},\"mapped\":{},\"retained\":{}}}",
            a.allocated, a.active, a.metadata, a.resident, a.mapped, a.retained
        ),
        None => "{}".to_string(),
    }
}

/// A user-facing notice in the platform's unified log (iOS: the only log an operator can read off a phone).
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn syslog_notice(msg: &str) -> nix::Result<()> {
    use nix::syslog::{Facility, Priority, Severity};
    nix::syslog::syslog(Priority::new(Severity::LOG_NOTICE, Facility::LOG_USER), msg)
}

/// Is `pid` a process this machine still runs? `EPERM` counts as ALIVE: the PID resolves, it just is not ours to
/// signal — and "someone else's live process" is precisely the case a sweeper must not touch.
#[must_use]
pub fn pid_is_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        match nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None) {
            Ok(()) => true,
            Err(nix::errno::Errno::EPERM) => true,
            Err(_) => false,
        }
    }
    // no signal-0 probe here: ALIVE, the conservative answer (a sweeper must never touch a process it cannot prove gone)
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// ⛔ A-F113 (lane speed5, 2026-11-19) — THE OS RANDOMNESS, WITHOUT A FILE DESCRIPTOR. Every reader opened `/dev/urandom`, which
/// needs a free descriptor: MEASURED on the live origin (~/.monerousd-v2/node.err.log, 2026-11-19), launchd's default soft limit of
/// 256 files ran out while Tor dialed offline peers, and the mix's randomness panicked ("the mix needs the OS randomness source …
/// Too many open files", pqmix/rng.rs:22), three times, so launchd restarted the network's only seed 30 times. `getrandom` reads the
/// kernel's CSPRNG through `getentropy` (macOS) or `getrandom(2)` (Linux), which take no descriptor (BORROWED: the crate the
/// ecosystem's `rand` stack uses). Still FAIL-CLOSED: an error is returned, never a predictable fill.
/// What protects it: (b) code, the OS's CSPRNG. SCALE: one syscall per call. cons: one locked crate, already in the lockfile.
pub fn os_random(buf: &mut [u8]) -> std::io::Result<()> {
    getrandom::getrandom(buf).map_err(|e| std::io::Error::other(e.to_string()))
}
