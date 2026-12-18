//! ⭐⭐⭐ THE WHOLE ECOSYSTEM IN ONE PROCESS — THE RIG REPLACED (user 2026-12-08: "i need rig runs REPLACED. the code determines
//! how the rig runs" · "the entire ecosystem needs to be able to be run in the sim").
//!
//! `serve` is the rig's node processes, as ONE process: an `#[ignore]` test the rig library starts (scratchpad/net/net.py,
//! `NET_BACKEND=sim`) in place of `usdmd-node serve` per node. It boots `SIM_MESH_UP` real nodes from
//! `SIM_MESH_ROOT/n<i>/.usdmd-node` ([`NetSim::boot_from_dirs`]: the production `Node::boot`, the files a daemon keeps) and HOLDS
//! the rest of `SIM_MESH_NODES` (no process yet) for a check that adds a node later (`net.py spawn` → `start <i>`); runs the REAL
//! prover DOUBLES on every node by default (minutes a lap; `SIM_MESH_DOUBLES=0` runs the REAL prover: the per-release run); serves each node's PRODUCTION RPC
//! on `SIM_MESH_PORT_BASE + i` — the rig's own ports, so every check script, the shipped wallet (`wallet-harness`), the shipped UI
//! (`ui-harness`) and the foreign-chain daemons' watchers reach it as they reach a daemon; gives each node ITS OWN PROCESS
//! (`process_ctx::ProcessCtx`): its environment (`SIM_MESH_NODE_ENV`, the `MONEROUSD_*` keys `net.py spawn` gives a daemon, read by
//! `penv::var`), its log (`SIM_MESH_ROOT/n<i>/node.log`, every `eprintln!` of its threads), its node files and its deposit watchers;
//! paces the simulated clock at `SIM_MESH_SPEED` × wall from `SIM_MESH_NOW_MS`; writes `SIM_MESH_ROOT/sim-mesh.status` (JSON) every
//! second; and takes commands on `127.0.0.1:SIM_MESH_CONTROL` (one line in, one JSON line out):
//! `status` · `stop <i>` · `start <i> [{"KEY":"value",…}]` (= `spawn`; the JSON is the node's environment from this boot on) ·
//! `restart <i> [down_ms]` · `quit` (every up node persists, as a daemon's shutdown does).
//!
//! What is simulated, and what proves each: the wire (`SimEndpoint`: the live testnet's onion transport, probed every minute)
//! and the clock (every duration the chain reads is the chain's own tick, `scratchpad/pace_census.py`). Everything else is the
//! code a person installs. A verdict a check files from this mesh is a real-node verdict on the board (scratchpad/realfunds.py).
//! What a mesh cannot carry, by construction: a second BINARY beside the first (`rogue`), the transport's own behaviour (`eclipse`,
//! an onion seed, `fresh_tor`): those stay real-process checks.
use super::netsim::{NetSim, Physics};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key).ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(default)
}

/// One command from the control port, answered through `reply` by the step loop's thread (the one thread that owns the mesh).
struct Cmd {
    line: String,
    reply: mpsc::Sender<String>,
}

/// The control listener: each connection sends one line and is answered one JSON line.
fn control_thread(port: u16, tx: mpsc::Sender<Cmd>) -> std::io::Result<()> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let Ok(reader) = stream.try_clone() else { return };
                let mut line = String::new();
                if BufReader::new(reader).read_line(&mut line).is_err() {
                    return;
                }
                let (rtx, rrx) = mpsc::channel();
                if tx.send(Cmd { line: line.trim().to_string(), reply: rtx }).is_err() {
                    return;
                }
                let answer = rrx
                    .recv_timeout(Duration::from_secs(900))
                    .unwrap_or_else(|_| String::from("{\"error\":\"the mesh did not answer within 900 s\"}"));
                let _ = stream.write_all(answer.as_bytes());
                let _ = stream.write_all(b"\n");
            });
        }
    });
    Ok(())
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| String::from("\"\""))
}

/// The mesh's state as JSON: the simulated instant, this process, and each node's up/down and the body its own
/// production `/get_height` route answers (null while down).
fn status_json(sim: &NetSim, control: u16, speed: u64) -> String {
    let mut nodes = Vec::new();
    for i in 0..sim.node_count() {
        let up = !sim.is_down(i);
        let height = if up {
            let (code, body) = sim.rpc(i, "GET", "/get_height", "");
            let body = body.trim().to_string();
            if code == 200 && body.starts_with('{') { body } else { String::from("null") }
        } else {
            String::from("null")
        };
        nodes.push(format!("{{\"i\":{i},\"up\":{up},\"height\":{height}}}"));
    }
    format!(
        "{{\"now_ms\":{},\"speed\":{speed},\"control\":{control},\"pid\":{},\"nodes\":[{}]}}",
        sim.now_ms(),
        std::process::id(),
        nodes.join(",")
    )
}

fn write_status(sim: &NetSim, path: &std::path::Path, control: u16, speed: u64) {
    let tmp = path.with_extension("status.tmp");
    if std::fs::write(&tmp, status_json(sim, control, speed)).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// A node's environment from a control line's JSON object (`{"KEY":"value",…}`); `None` when the line carries none.
fn env_of(json: Option<&str>) -> Result<Option<crate::penv::ProcessEnv>, String> {
    let Some(j) = json.map(str::trim).filter(|j| j.starts_with('{')) else { return Ok(None) };
    let map: BTreeMap<String, String> = serde_json::from_str(j).map_err(|e| format!("the node's environment is not a JSON object of strings: {e}"))?;
    Ok(Some(Arc::new(map)))
}

/// Apply one control line to the mesh; the JSON answer.
fn apply(sim: &mut NetSim, line: &str, control: u16, speed: u64) -> String {
    let json_at = line.find('{');
    let head = &line[..json_at.unwrap_or(line.len())];
    let words: Vec<&str> = head.split_whitespace().collect();
    let verb = words.first().copied().unwrap_or("");
    let node = words.get(1).and_then(|s| s.parse::<usize>().ok()).filter(|&i| i < sim.node_count());
    let rest = json_at.map(|k| &line[k..]).or_else(|| words.get(2).copied());
    let answer = |r: Result<String, String>| match r {
        Ok(detail) => format!("{{\"ok\":true,\"report\":{}}}", json_str(&detail)),
        Err(e) => format!("{{\"error\":{}}}", json_str(&e)),
    };
    match (verb, node) {
        ("status", _) => status_json(sim, control, speed),
        ("stop", Some(i)) => answer(sim.stop_process(i).map(|()| String::from("stopped"))),
        ("start" | "spawn", Some(i)) => answer(env_of(rest).and_then(|env| {
            if let Some(env) = env {
                sim.set_node_env(i, Some(env));
            }
            sim.start_process(i).map(|report| format!("{report:?}"))
        })),
        ("restart", Some(i)) => {
            let down_ms = rest.and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            answer(sim.restart(i, down_ms).map(|report| format!("{report:?}")))
        }
        ("quit", _) => String::from("{\"ok\":true}"),
        _ => String::from("{\"error\":\"unknown command: status | stop <i> | start <i> [{json env}] | spawn <i> [{json env}] | restart <i> [down_ms] | quit\"}"),
    }
}

/// THE RIG, IN ONE PROCESS. Started by scratchpad/net/net.py (`NET_BACKEND=sim`), never by hand; serves until `quit`.
#[test]
#[ignore = "the rig replaced: net.py (NET_BACKEND=sim) runs it with SIM_MESH_* set; it serves until `quit` on its control port"]
fn serve() {
    let n = env_u64("SIM_MESH_NODES", 2) as usize;
    let up = (env_u64("SIM_MESH_UP", n as u64) as usize).min(n);
    let base = env_u64("SIM_MESH_PORT_BASE", 28_100) as u16;
    let root = std::path::PathBuf::from(std::env::var("SIM_MESH_ROOT").expect("SIM_MESH_ROOT names the rig folder"));
    let control = env_u64("SIM_MESH_CONTROL", u64::from(base) + 90) as u16;
    let speed = env_u64("SIM_MESH_SPEED", 1).max(1);
    let now0 = env_u64("SIM_MESH_NOW_MS", 0);
    let seed = env_u64("SIM_MESH_SEED", 0x5349_4D4D_4553_4821);
    // the prover DOUBLES are the default (user 2026-12-08: "weve already had a netsim … It should take a few minutes"): a block
    // proves in milliseconds, so a whole lap is minutes; the chain's logic (DAG, fold, notes, nullifiers, wallet, RPC, UI) runs
    // real either way. The REAL prover (`SIM_MESH_DOUBLES=0`) is the per-release run; MEASURED why it is not the default: with it,
    // two nodes made a block every ~50 s under four checks' wallets, the 16-block head start cost 194–744 s, and every lap of
    // 12-08 took 30–40 min to one red
    let doubles = std::env::var("SIM_MESH_DOUBLES").map(|v| v != "0").unwrap_or(true);
    let envs: BTreeMap<String, BTreeMap<String, String>> = std::env::var("SIM_MESH_NODE_ENV")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| serde_json::from_str(&s).expect("SIM_MESH_NODE_ENV is a JSON object {\"<i>\": {\"KEY\": \"value\"}}"))
        .unwrap_or_default();
    // the rig's wire: loopback, as a daemon rig's nodes talk (Physics::LOOPBACK); SIM_MESH_PHYSICS=tor asks for the Tor model
    // (Physics::TOR_Q13) for a scale question — a row from such a mesh names it
    let phys = match std::env::var("SIM_MESH_PHYSICS").ok().as_deref() {
        Some("tor") => Physics::from_env(),
        _ => Physics::loopback_from_env(),
    };
    // the REAL ledger always: only the PROVER is ever doubled. MEASURED (12-08 22:49, the first doubles run): with netsim's ledger
    // double the node refused to lay every real spend (`[ledger-lay] ⛔ the bound double's tag rows (31 stated spend(s)): the lay
    // answers none`, then `[evict-refused] 31 pooled tx(s)`), produced no block, and the chain stood at height 17 for 3 minutes
    let sim = NetSim::testnet(n, phys, seed);
    let mut sim = if doubles {
        // the bound band double, exactly as the UI flows (`harness::ui_layer2`) run the SHIPPED wallet against netsim; its arm is
        // per thread, so it proves inline on the step (milliseconds). MEASURED 12-08 23:05: the tree double beside the REAL ledger
        // refused every ledger (`[tag-ledger-door] … does not verify … armed true`), height stood at 7; the bare netsim ledger
        // double refused every real wallet spend (22:49)
        sim.with_band_double()
    } else {
        // the REAL prover on every node, on its own producer thread (as a daemon's): what a person's node runs
        sim.with_band_prover().with_real_ledger().with_off_thread_prove()
    };
    for i in 0..n {
        if let Some(env) = envs.get(&i.to_string()) {
            sim.set_node_env(i, Some(Arc::new(env.clone())));
        }
        sim.set_node_log(i, &root.join(format!("n{i}")).join("node.log")).expect("each node's log opens");
    }
    let dirs: Vec<std::path::PathBuf> = (0..n).map(|i| root.join(format!("n{i}")).join(".usdmd-node")).collect();
    let mut sim = sim.boot_from_dirs(dirs, now0, up).expect("the mesh boots from the rig's folders");
    for i in 0..n {
        let url = sim.serve_rpc_on(i, base + i as u16);
        eprintln!("[sim-mesh] node {i} {} its production RPC at {url}", if i < up { "serves" } else { "will serve" });
    }
    let (tx, rx) = mpsc::channel();
    control_thread(control, tx).expect("the control port binds");
    eprintln!(
        "[sim-mesh] {up} of {n} node(s) up · ports {base}.. · control 127.0.0.1:{control} · speed {speed}× · t={now0} ms · prover {} · pid {}",
        if doubles { "DOUBLES (not a real-node verdict)" } else { "REAL" },
        std::process::id()
    );
    let status_path = root.join("sim-mesh.status");
    write_status(&sim, &status_path, control, speed);
    let step_ms = 500u64;
    let mut last_status = Instant::now();
    let started = Instant::now(); // wall since this launch: the chain's clock is now0 + wall × speed (NetSim::skip_to)
    let mut last_skip_note = Instant::now() - Duration::from_secs(60);
    loop {
        while let Ok(cmd) = rx.try_recv() {
            let quit = cmd.line == "quit";
            let answer = apply(&mut sim, &cmd.line, control, speed);
            eprintln!("[sim-mesh] t={} ms · {} → {}", sim.now_ms(), cmd.line, answer.chars().take(200).collect::<String>());
            // the status file is current BEFORE the reply: a reader that acts on the answer (net.py `stop(i)` then `alive(i)`)
            // reads the state the command left, never the loop's once-a-second copy (MEASURED 2026-12-08 19:32: `stop 1` at
            // t=71500 ms, `alive(1)` read the 71000 ms file as up, `_sim_start` skipped it, the wait saw it gone)
            write_status(&sim, &status_path, control, speed);
            last_status = Instant::now();
            let _ = cmd.reply.send(answer);
            if quit {
                for i in 0..n {
                    if let Err(e) = sim.stop_process(i) {
                        eprintln!("[sim-mesh] node {i} did not persist at quit: {e}");
                    }
                }
                let _ = std::fs::remove_file(&status_path);
                eprintln!("[sim-mesh] quit at t={} ms: every node persisted", sim.now_ms());
                return;
            }
        }
        let tick = Instant::now();
        sim.run(step_ms, 10_000);
        // ⭐ the chain's clock follows WALL: a step that cost more wall than its 500 ms (a real prove, a loaded machine) moves the
        // simulated instant to where wall stands (× speed), as a daemon's clock would have moved meanwhile (NetSim::skip_to)
        let wall_target = now0 + (started.elapsed().as_millis() as u64) * speed;
        if wall_target > sim.now_ms() + step_ms {
            let behind = wall_target - sim.now_ms();
            sim.skip_to(wall_target);
            if behind >= 5_000 && last_skip_note.elapsed() >= Duration::from_secs(60) {
                eprintln!("[sim-mesh] the clock followed wall: +{behind} ms in one jump (a step took that long; t={} ms)", sim.now_ms());
                last_skip_note = Instant::now();
            }
        }
        if last_status.elapsed() >= Duration::from_secs(1) {
            write_status(&sim, &status_path, control, speed);
            last_status = Instant::now();
        }
        if let Some(rest) = Duration::from_millis(step_ms / speed).checked_sub(tick.elapsed()) {
            std::thread::sleep(rest); // the chain's real pace: 500 ms of simulated chain per 500 ms of wall (× speed)
        }
    }
}
