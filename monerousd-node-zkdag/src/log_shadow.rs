// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ THE NODE'S LOG LINES REACH THE NODE'S OWN LOG (lane sim-mesh, 2026-12-08; user: "the entire ecosystem needs to be able to be
//! run in the sim"). Declared `#[macro_use]` first in every crate root, so each `eprintln!` / `println!` of the node is
//! `node_log::line` / `node_log::line_out`: in the mesh (`harness::sim_mesh`, every node of a rig in one process) a thread that runs
//! a simulated process appends to THAT node's log file (the rig's `n<i>/node.log`, which 70+ checks read), and a daemon's lines go
//! to its stderr / stdout through the std macros exactly as before (one function call around them; no site changes, so no
//! function's body hash moves). `::std::eprintln!` names the std macro past this shadow where that is meant.
#[allow(unused_macros)] // a crate with no such site keeps the shadow so a later site is caught too
macro_rules! eprintln {
    () => { $crate::node_log::line(format_args!("")) };
    ($($arg:tt)+) => { $crate::node_log::line(format_args!($($arg)+)) };
}

#[allow(unused_macros)]
macro_rules! println {
    () => { $crate::node_log::line_out(format_args!("")) };
    ($($arg:tt)+) => { $crate::node_log::line_out(format_args!($($arg)+)) };
}
