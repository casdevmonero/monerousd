// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
// ⭐ R7 LAYER 2 — THE UI HARNESS: one process, one wallet core, the SHIPPED front end driven headless through one flow of
// `../ui-pins/driver.mjs` against the node at `--node <url>` (a simulated node's production RPC), with every value-moving
// command RUN. The simulator spawns it (as it spawns `wallet-harness`) and asserts the flow's effect on the node and its
// peer; this process prints one JSON line — `{"ok", "steps", "invoked", ...}` — and exits 0 when the driver's steps passed.
// Built only with `--features ui-harness` (DEV/TEST ONLY).

fn main() {
    eprintln!("[build-id] ui-harness wallet-src={}", env!("MONEROUSD_SRC_FINGERPRINT"));
    // ORPHAN-EXIT (lane speed5-tests, 2026-12-09): this process lives only while the test that started it does. MEASURED: a quick
    // proof killed at its bound left this harness (parent 1) and its driver's browser running 6 min at ~150 % CPU under load 36.
    // A watcher exits the moment the parent is gone (the driver, watching this process the same way, follows). Gone = re-parented to
    // launchd/init (pid 1): a test always starts this harness itself, so a parent of 1 — at start or later — is never a live test.
    std::thread::spawn(move || loop {
        monerousd_wallet_v2_lib::sim_clock::nap(std::time::Duration::from_millis(500));
        if std::os::unix::process::parent_id() == 1 {
            eprintln!("[ui-harness] the test that started this harness is gone: exiting");
            std::process::exit(3);
        }
    });
    // WRAP-DOUBLE: started by a netsim quick proof (`harness::ui_layer2`), whose simulated nodes verify the simulator's double, the
    // wallet proves with it too. Only this test binary reads the switch; a release wallet carries no `sim-double` code.
    if std::env::var("USDM_SIM_DOUBLE").as_deref() == Ok("1") {
        usdm_agg::tree_ssa::arm_sim_double_process(true);
    }
    let mut flow = None;
    let mut node = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--flow" => flow = args.next(),
            "--node" => node = args.next(),
            _ => {}
        }
    }
    let (Some(flow), Some(node)) = (flow, node) else {
        eprintln!("usage: ui-harness --flow <name> --node <http://127.0.0.1:port>");
        std::process::exit(2);
    };
    monerousd_wallet_v2_lib::ui_drive::isolate_core_with_node(Some(&node));
    let run = monerousd_wallet_v2_lib::ui_drive::drive_live(&flow);
    let mut out = run.report.clone();
    out["invoked"] = serde_json::json!(run.invoked);
    println!("{out}");
    std::process::exit(if run.ok() { 0 } else { 1 });
}
