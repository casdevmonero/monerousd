// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ SOLSTICE AGGREGATE L2 — A MERGE WORKER: any machine proves a holder's merge jobs for one proving share each
//! (`usdmd_node::agg_market`). It holds no chain state and no spend key: only its operator wallet's public reward recipient
//! (the `.reward` file a wallet provisions, `satoshi::provision_reward_recipient_at`), so every share it earns is sealed to
//! that wallet and found by its `"sat"` sweep. It reaches a remote holder only over the holder's onion through a local Tor
//! SOCKS port; a bare remote IP is refused.
//!
//! Worker `w` (≥ 1, `--worker`) seals under its OWN locator key (`satoshi::worker_loc_key`) with its own counter beside the
//! reward file (`<reward>.w<w>`), so the operator's node and each of its workers have disjoint index spaces by construction; the
//! wallet sweeps each worker's key. Give two machines two different `w`.
//!
//! usage: merge_worker --holder <http://host:port> --reward <path to .reward> --worker <w ≥ 1> [--socks <host:port>] [--laps <n>]

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let (Some(holder), Some(reward)) = (arg("--holder"), arg("--reward")) else {
        eprintln!("usage: merge_worker --holder <http://host:port> --reward <path> --worker <w ≥ 1> [--socks <host:port>] [--laps <n>]");
        std::process::exit(2);
    };
    let laps: u64 = arg("--laps").and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);
    let Some(w) = arg("--worker").and_then(|s| s.parse::<u64>().ok()).filter(|w| *w >= 1) else {
        eprintln!("⛔ --worker <w ≥ 1> is required: w = 0 is the operator's node, and two sealers on one key would collide");
        std::process::exit(2);
    };
    let Some(mut rc) = usdmd_node::satoshi::load_reward_recipient_at(std::path::Path::new(&reward)) else {
        eprintln!("⛔ no well-formed reward recipient at {reward}: provision one from the operator wallet first");
        std::process::exit(2);
    };
    rc.sat_loc_sk = usdmd_node::satoshi::worker_loc_key(&rc.sat_loc_sk, w);
    let counter = std::path::PathBuf::from(format!("{reward}.w{w}"));
    rc.next_index = std::fs::read(&counter).ok().and_then(|b| b.get(..8).and_then(|b| b.try_into().ok())).map(u64::from_le_bytes).unwrap_or(0);
    let agent = match usdmd_node::agg_market::worker_agent(&holder, arg("--socks").as_deref()) {
        Ok(a) => a,
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(2);
        }
    };
    for _ in 0..laps {
        // the index moves only FORWARD and is stored (write, then rename) BEFORE the submission that uses it
        let out = usdmd_node::agg_market::work_once(&agent, &holder, &mut rc, |next| {
            let tmp = counter.with_extension("tmp");
            std::fs::write(&tmp, next.to_le_bytes()).and_then(|()| std::fs::rename(&tmp, &counter)).is_ok()
        });
        match out {
            Ok(answer) if answer == "NO_WORK" => std::thread::sleep(std::time::Duration::from_millis(500)),
            // DIGITAL-CASH-PRIVACY-REVIEWED: the holder's fixed status string; no id, amount or owner.
            Ok(answer) => println!("[merge_worker] {answer}"),
            Err(why) => {
                eprintln!("[merge_worker] {why}");
                std::thread::sleep(std::time::Duration::from_millis(1_000));
            }
        }
    }
}
