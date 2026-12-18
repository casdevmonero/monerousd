// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ R7 LAYER 2 — THE SHIPPED WALLET UI AGAINST A SIMULATED MESH. The wallet tree's `ui-harness` binary (built with
//! `--features ui-harness`) drives the shipped front end headless through one flow of `ui-pins/driver.mjs`, with the real
//! core talking to a simulated node's PRODUCTION RPC and every value-moving command RUN. The simulator keeps the mesh running
//! while the flow works (as it does for `wallet-harness`), reacts to the flow's live events (fund the address it reports),
//! and asserts the flow's effect on the PEER node — never what a call returned to the page.

use super::netsim::{asset_atomic, asset_final_command, sat_atomic, NetSim, Physics};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;

/// The `ui-harness` binary: `MONEROUSD_UI_HARNESS_BIN`, else the wallet tree's pin build.
fn ui_harness_bin() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("MONEROUSD_UI_HARNESS_BIN") {
        return p.into();
    }
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("monerousd-wallet-v2/src-tauri/target/pin/ui-harness");
    p
}

/// ⭐ THE WALLET'S OWN SITE HOST, IN THE SIMULATOR (lane speed5-tests, 2026-12-09). The shipped app runs its node's site server beside
/// the page, and the page draws every coin's mark from it (`assetLogo` → `/api/token-logo/<SYM>` at `__MONEROUSD_SITE_HOST__`, else
/// 127.0.0.1:27752). The rig starts one per flow (`net/ui_flow.py`, its FIXTURE-DEFECT note of 2026-11-30); the simulator ran none, so a
/// screen that draws a coin asked this machine's port 27752 and the driver failed "a request outside its own origin". MEASURED
/// ui-live-add-btc on 0d3d701b5: every money step passed (USDm 13.94 on the home screen), then six strays to
/// 127.0.0.1:27752/api/token-logo/BTC. FIXTURE-DEFECT: the simulator lacked the process the app runs beside the page. One server for
/// the test process, the production `SovereignServer::serve`, on a free loopback port; the driver admits exactly that origin
/// (`node_site`) and every other origin is still a stray.
fn sim_site_host() -> Option<String> {
    static HOST: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    HOST.get_or_init(|| {
        let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
        let server = std::sync::Arc::new(crate::sovereign::SovereignServer::new());
        std::thread::spawn(move || {
            if let Err(e) = server.serve(port) {
                eprintln!("[ui-layer2] the wallet's site host on 127.0.0.1:{port} stopped: {e}");
            }
        });
        // up when it answers a connection (bounded: 50 tries, 100 ms apart)
        (0..50).find(|_| {
            let up = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
            if !up {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            up
        })?;
        Some(format!("http://127.0.0.1:{port}"))
    })
    .clone()
}

/// One live UI flow process: every JSON line it prints arrives on `rx` (live events, core answers, then the verdict).
/// Where a UI pump's coupling started: (wall, simulated ms).
type SimPace = (std::time::Instant, u64);

fn sim_pace_start(sim: &NetSim) -> SimPace {
    (std::time::Instant::now(), sim.now_ms())
}

/// ⭐ THE ONE COUPLING of the simulation to a process outside it (the shipped wallet, its page): the simulated clock runs free,
/// up to `process_ctx::SIM_SPEED_CAP` times the wall since the pump started — the floor every wallet nap and page pause keeps — so
/// a wallet's "wait 5 s" is 5 simulated seconds and never fewer than the chain gave it. Never a 1x pace (the chain's real speed
/// is not a test's speed).
fn sim_pace(start: &SimPace, sim: &NetSim) {
    let sim_ms = sim.now_ms().saturating_sub(start.1);
    let floor = std::time::Duration::from_millis(sim_ms / u64::from(crate::process_ctx::SIM_SPEED_CAP));
    if let Some(rest) = floor.checked_sub(start.0.elapsed()) {
        std::thread::sleep(rest.min(std::time::Duration::from_millis(50)));
    }
}

struct UiProc {
    child: Child,
    rx: mpsc::Receiver<serde_json::Value>,
}

impl UiProc {
    fn start(flow: &str, node_url: &str, args: &serde_json::Value) -> Result<Self, String> {
        Self::start_with_clients(flow, node_url, args, crate::xmr_sim::installed(), None)
    }

    fn start_with_clients(
        flow: &str, node_url: &str, args: &serde_json::Value,
        monero: Option<std::sync::Arc<std::sync::Mutex<crate::xmr_sim::SimMonero>>>,
        zcash: Option<(&str, &std::path::Path)>,
    ) -> Result<Self, String> {
        let bin = ui_harness_bin();
        if !bin.exists() {
            return Err(format!(
                "the ui-harness is not built at {} — build it with `cargo build --profile pin --features ui-harness --bin ui-harness` \
                 in monerousd-wallet-v2/src-tauri (or name it in MONEROUSD_UI_HARNESS_BIN)",
                bin.display()
            ));
        }
        // The ui-harness compiles the wallet core the page calls: older than a change to its sources, the NEW page is judged
        // against an OLD core. MEASURED 2026-12-09 (A-F284, f642bf285): the page read "✓ Paid · final" while the core it called
        // answered with no `final` field — the ui-harness was 20 min older than wallet lib.rs and nothing refused it. The same
        // rule as the wallet-harness (`real_node_journey`, one fact for every journey binary). usdm-agg too: the carrier double
        // (CARRIER-DOUBLE, 1533c12ee) lives there, and a harness built before it proves every carrier for real.
        if let Some(why) = crate::harness::real_node_journey::binary_predates_landed_sources(
            &bin,
            &[
                "monerousd-wallet-v2/src-tauri/src",
                "monerousd-node-zkdag/src",
                "monerousd-node-zkdag/vendor/Plonky3/usdm-decider/src",
                "monerousd-node-zkdag/vendor/Plonky3/usdm-agg/src",
            ],
        ) {
            return Err(why);
        }
        // the site host the shipped app runs beside the page, unless the flow names its own (web3 flows do)
        let mut args = args.clone();
        if let (Some(o), Some(site)) = (args.as_object_mut(), sim_site_host()) {
            o.entry("node_site").or_insert(serde_json::Value::String(site));
        }
        // the person's own Monero programs on this machine, over the simulated Monero, when the run has one (each wallet process
        // its own wallet folder, as the app's `xmr_port` gives each folder its own; `harness::xmr_holding_rpc`)
        // ⭐ NO REAL MONERO, EVER (lane speed5-tests, 2026-12-11): a flow whose run installs no simulated Monero still gets one, an
        // empty chain of its own (a person who holds no Monero), so the shipped wallet's Holdings view never starts the real
        // `monero-wallet-rpc` (holdings.rs `xmr_wallet` spawns it when no operator URL is set). MEASURED (ecosystem run of
        // 32674985b, 07:15): ui-live-send and ui-live-restore stopped at the REAL-WORK tripwire on `monero-wallet-rpc`, and 73 of
        // them from earlier runs were still alive, orphaned, 1–2 days old.
        let chain = monero
            .unwrap_or_else(|| std::sync::Arc::new(std::sync::Mutex::new(crate::xmr_sim::SimMonero::new(0x5eed_0e3d))));
        let holding = Some(crate::harness::xmr_holding_rpc::HoldingRpc::start(chain)?);
        let mut cmd = Command::new(&bin);
        if let Some(h) = holding.as_ref() {
            cmd.env("MONEROUSD_XMR_WALLET_RPC_URL", &h.url).env("MONEROUSD_XMR_DAEMON_URL", &h.url);
        }
        // the core names the SAME site host the page is handed: the page re-learns its host from the core's network descriptor
        // (`learnSiteHost` ← `wallet_network_info.site_host` ← `sovereign_port()`), so a core left on its default port pointed the
        // page at 127.0.0.1:27752, an address no one serves here (MEASURED 12-09, ui-live-add-btc on d32756447: the money arrived
        // and the flow failed on 7 "stray" logo requests to :27752). In the app the core and its site host name one port.
        if let Some(port) = args.get("node_site").and_then(|s| s.as_str()).and_then(|s| s.rsplit(':').next()).and_then(|p| p.trim_end_matches('/').parse::<u16>().ok()) {
            cmd.env("MONEROUSD_SOVEREIGN_PORT", port.to_string());
        }
        if flow == "live_sol_holding" {
            let url = args["sol_sim"].as_str().filter(|u| u.starts_with("http://127.0.0.1:")).ok_or("missing local SolSim")?;
            cmd.env("MONEROUSD_SOL_RPC_URL", url);
        }
        if flow == "live_eth_holding" {
            let url = args["eth_sim"].as_str().filter(|u| u.starts_with("http://127.0.0.1:")).ok_or("missing local EthSim")?;
            cmd.env("MONEROUSD_ETH_RPC_URL", url);
        }
        if flow == "live_zec_holding" {
            // Only the two children in this journey see this local light
            // client. Each uses its own wallet directory and session.
            let (url, bin) = zcash.filter(|(u,b)| u.starts_with("http://127.0.0.1:") && b.is_file())
                .ok_or("missing local ZecSim")?;
            cmd.env("MONEROUSD_ZEC_LWD_URL", url).env("MONEROUSD_ZEC_LIGHT_BIN", bin).env("MONEROUSD_ZEC_NET", "regtest");
        }
        let mut child = cmd
            .args(["--flow", flow, "--node", node_url])
            .env("UI_PIN_ARGS", args.to_string())
            // WRAP-DOUBLE: the wallet process proves its spend wrappers with the simulator's double, as the simulated nodes it talks
            // to verify them (`usdm_agg::tree_ssa::arm_sim_double_process`; its `ui-harness` build carries `usdm-agg/sim-double`)
            .env("USDM_SIM_DOUBLE", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("the ui-harness did not start: {e}"))?;
        let out = child.stdout.take().ok_or("no stdout")?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    let _ = tx.send(v);
                }
            }
        });
        Ok(Self { child, rx })
    }

    fn exited(&mut self) -> bool {
        self.child.try_wait().ok().flatten().is_some()
    }
}

/// ⭐⭐ R7 F5 — SEND FROM THE SHIPPED WALLET, AND THE PEER NODE HOLDS IT. A new wallet in the shipped UI reports its address;
/// the faucet funds it through node 0's production RPC; the home screen shows the credit; the user pays 3 USDm through the
/// Send screen's one dollar confirmation; the core's real answer names the recipient's note, and node 1 — fed only by the
/// mesh — holds that note's record. Fails (never skips) when the ui-harness is not built.
/// TWO-PARTY-REVIEWED: the payment is asserted on the PEER node, through the simulated wire.
#[test]
fn sim_ui_send_from_the_shipped_wallet_lands_on_the_peer() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 11).with_band_double().with_measured_final_step().boot_from_disk(); // the doubles every UI flow runs (their contract tests hold them to the provers)
    assert!(sim.run_until_one_chain(0, 1), "PRECONDITION: one chain");
    pay_across(&mut sim);
}

/// A pass-through between the shipped wallet and a simulated node's production RPC that HOLDS each POST to `route` until
/// [`HoldProxy::stop_holding`]: its body arrives on `rx` with a sender, and the request is forwarded only when that sender is used
/// (or dropped). Everything else is
/// forwarded as it came. The port of `scratchpad/net/wire.py` (the forged-proof check's wire) into the quick proof.
struct HoldProxy {
    url: String,
    rx: mpsc::Receiver<(String, mpsc::Sender<()>)>,
    /// while set, EVERY POST to the route is held (a stale body released, the wallet's rebuilt one is held again); cleared by
    /// [`Self::stop_holding`] once the test has its judged body, so later submits pass through
    holding: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl HoldProxy {
    fn start(upstream: &str, route: &'static str) -> Self {
        let up = upstream.trim_start_matches("http://").to_string();
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port for the wire");
        let url = format!("http://{}", l.local_addr().expect("the wire's address"));
        let (tx, rx) = mpsc::channel();
        let holding = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let held = holding.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (up, tx, held) = (up.clone(), tx.clone(), held.clone());
                std::thread::spawn(move || {
                    let _ = proxy_one(s, &up, route, &tx, &held);
                });
            }
        });
        Self { url, rx, holding }
    }

    /// Pass every later POST through (the judged body is taken).
    fn stop_holding(&self) {
        self.holding.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// One request through the wire: read it, hold it when it is the first POST to `route`, forward it with `Connection: close`, and
/// answer with the upstream's reply (its own `Connection` header replaced by `close`, so the client never reuses this socket).
fn proxy_one(s: std::net::TcpStream, up: &str, route: &str, tx: &mpsc::Sender<(String, mpsc::Sender<()>)>, holding: &std::sync::atomic::AtomicBool) -> Option<()> {
    use std::io::{Read, Write};
    let mut out = s.try_clone().ok()?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut words = line.split_whitespace();
    let (method, path) = (words.next()?.to_string(), words.next()?.to_string());
    let (mut headers, mut len) = (Vec::new(), 0usize);
    loop {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        let t = h.trim_end();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().ok()?;
            }
            if !["connection", "host", "keep-alive"].iter().any(|x| k.eq_ignore_ascii_case(x)) {
                headers.push(t.to_string());
            }
        }
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    if method == "POST" && path == route && holding.load(std::sync::atomic::Ordering::SeqCst) {
        let (go, wait) = mpsc::channel();
        if tx.send((String::from_utf8_lossy(&body).into_owned(), go)).is_ok() {
            let _ = wait.recv_timeout(std::time::Duration::from_secs(600));
        }
    }
    let mut u = std::net::TcpStream::connect(up).ok()?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {up}\r\nConnection: close\r\n");
    for h in &headers {
        req.push_str(h);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    u.write_all(req.as_bytes()).ok()?;
    u.write_all(&body).ok()?;
    let mut resp = Vec::new();
    u.read_to_end(&mut resp).ok()?;
    let split = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&resp[..split]).into_owned();
    let mut lines: Vec<&str> = head.split("\r\n").filter(|l| !l.to_ascii_lowercase().starts_with("connection:")).collect();
    lines.push("Connection: close");
    out.write_all(format!("{}\r\n\r\n", lines.join("\r\n")).as_bytes()).ok()?;
    out.write_all(&resp[split + 4..]).ok()?;
    out.flush().ok()
}

/// `hex` with bit 0 of byte `at` (default its middle byte) flipped — one byte of a real spend, changed.
fn flip_hex(hex: &str, at: Option<usize>) -> Option<String> {
    let mut b = crate::rpc_http::hex_decode(hex)?;
    let i = at.unwrap_or(b.len() / 2);
    *b.get_mut(i)? ^= 1;
    Some(hex_of(&b))
}

/// ⛔ A-F277 (`attack_spend.py` `note_flips`): a note field is flipped in EVERY part of EVERY whole note it carries (cm 32 ‖ ML-KEM
/// ct 1,088 ‖ encrypted amount 32 ‖ view tag 1), any other width at its front, middle and last byte.
fn note_flips(field: &str, hex: &str) -> Vec<(String, String)> {
    let note = crate::cover::PQ_NOTE_BYTES;
    let n = hex.len() / 2;
    let at: Vec<(String, usize)> = if n > 0 && n % note == 0 {
        (0..n / note)
            .flat_map(|j| [("its cm", 0), ("its ciphertext", 32 + 544), ("its encrypted amount", 32 + 1088), ("its view tag", note - 1)].map(|(p, off)| (format!("{field} note {j} {p}"), j * note + off)))
            .collect()
    } else {
        let mut v: Vec<usize> = vec![0, n / 2, n.saturating_sub(1)];
        v.dedup();
        v.into_iter().filter(|_| n > 0).map(|i| (format!("{field} byte {i}"), i)).collect()
    };
    at.into_iter().filter_map(|(l, i)| Some((l, flip_hex(hex, Some(i))?))).collect()
}

fn postcard_varint(b: &[u8], mut i: usize) -> Option<(usize, usize)> {
    let (mut v, mut s) = (0usize, 0u32);
    loop {
        let x = *b.get(i)?;
        v |= usize::from(x & 0x7F).checked_shl(s)?;
        i += 1;
        if x & 0x80 == 0 {
            return Some((v, i));
        }
        s += 7;
        if s > 56 {
            return None;
        }
    }
}

/// `attack_spend.py` `canon_end_flipped`: the first canonical absence wrapper's `end` with one value bit flipped (every length kept,
/// so the bytes still decode and only the anchor lies), or `None` when the spend carries no wrapper.
fn canon_end_flipped(hex: &str) -> Option<String> {
    let mut b = crate::rpc_http::hex_decode(hex)?;
    let (n, i) = postcard_varint(&b, 0)?;
    let (plen, start) = postcard_varint(&b, i)?;
    let inner = b.get(start..start + plen)?.to_vec();
    let (m, j) = postcard_varint(&inner, 0)?;
    let (wlen, j) = postcard_varint(&inner, j)?;
    if n < 1 || m < 1 || j + wlen >= inner.len() {
        return None;
    }
    b[start + j + wlen] ^= 1;
    Some(hex_of(&b))
}

/// The recipient note commitment of the flow's ONE send, from the core's answer: `wallet_send` answers it directly when the
/// payment went out within the wallet's answer window, else answers `queued`, and the queued send's `sent` record (read by the
/// page through `wallet_queued_sends`, `ui_drive` forwards that answer) carries it. One send a flow: two distinct commitments in
/// the queue name no one send, and read as none.
// Local simulation evidence. The transaction ID and the entire sealed note
// digest stay in memory for this journey. Nothing identifying them is logged.
#[derive(Clone, Copy, PartialEq, Eq)]
struct WalletFunding {
    cm: [u8; 32],
    tx: crate::hash::Hash32,
    digest: crate::hash::Hash32,
}

// RPC acknowledges the full payment. A Solstice producer can subsequently
// replace it with the tree transaction returned by hold_for_aggregation.
// Record only actual successful conversions during this wallet journey.
// Neither a matching amount nor a note found in a block establishes this link.
#[derive(Default)]
pub(crate) struct PaymentConversions {
    restart: Option<Option<([u8; 32], [u8; 32])>>,
    rows: std::collections::BTreeMap<crate::hash::Hash32, (crate::hash::Hash32, Vec<crate::hash::Hash32>)>,
}

impl PaymentConversions {
    /// Observe the single post-restart conversion in memory. A second
    /// submission makes the attribution ambiguous. Only classifications
    /// enter the failure report, never a commitment, receipt or amount.
    pub(crate) fn begin_restart(sim: &NetSim) {
        for i in 0..sim.node_count() {
            sim.rt(i).payment_conversions = Some(Self { restart: Some(None), ..Self::default() });
        }
    }

    pub(crate) fn report_restart(sim: &NetSim) {
        let mut pairs = std::collections::BTreeSet::new();
        let mut submissions = std::collections::BTreeSet::new();
        for i in 0..sim.node_count() {
            if let Some(seen) = &sim.rt(i).payment_conversions {
                submissions.extend(seen.rows.keys().copied());
                if let Some(Some(pair)) = seen.restart { pairs.insert(pair); }
            }
        }
        let Some(&(paid, change)) = pairs.first().filter(|_| pairs.len() == 1 && submissions.len() == 1) else {
            eprintln!("[restart-receipts] no unique observed payment");
            return;
        };
        for i in 0..sim.node_count() {
            let rt = sim.rt(i);
            let node = rt.node();
            let ring = &node.canon_recent;
            let settled = node.canon_settled_next();
            let place = |cm| receipt_place(cm,
                ring.records_from(ring.judge_floor(), crate::canon_chain::CANON_RECENT_RECORDS), settled);
            let summary = restart_places(place(&paid), place(&change));
            eprintln!("[restart-receipts] n{i} recipient {} change {} same final record {}", summary.0, summary.1, summary.2);
        }
    }

    fn begin(sim: &NetSim) {
        for i in 0..sim.node_count() {
            sim.rt(i).payment_conversions = Some(Self::default());
        }
    }

    // Restore reads twice. Both reads need the witnessed full-to-tree
    // binding, even when only the submitting peer saw the conversion.
    fn snapshot(sim: &NetSim) -> Self {
        let mut conversions = Self::default();
        for i in 0..sim.node_count() {
            if let Some(seen) = &sim.rt(i).payment_conversions {
                for (id, row) in &seen.rows {
                    conversions.insert(*id, row.clone());
                }
            }
        }
        conversions
    }

    pub(crate) fn observe(&mut self, node: &crate::node::Node, submitted: crate::hash::Hash32, mined: crate::hash::Hash32) {
        let full = node.agg_held_full(&mined).expect("PAY: missing held submission");
        let tree = node.mempool_get(&mined).expect("PAY: missing aggregated transaction");
        self.observe_pair(submitted, mined, &full, &tree);
    }

    pub(crate) fn observe_pair(&mut self, submitted: crate::hash::Hash32, mined: crate::hash::Hash32,
                    full: &crate::mempool::PqTx, tree: &crate::mempool::PqTx) {
        assert!(full.id == submitted && tree.id == mined && submitted != mined
            && crate::mempool::PqTx::content_id(&full.blob) == submitted
            && crate::mempool::PqTx::content_id(&tree.blob) == mined
            && !crate::spend_evidence::is_tree_form(full) && crate::spend_evidence::is_tree_form(tree)
            && tree.blob[4..] == crate::spend_evidence::tree_statement_commit(full)
            && crate::spend_evidence::tree_statement_commit(tree) == crate::spend_evidence::tree_statement_commit(full)
            && full.output_notes == tree.output_notes && full.pair_notes == tree.pair_notes,
            "PAY: held transaction differs from the submission");
        if let Some(pair) = &mut self.restart {
            *pair = crate::node::Node::spend_tuple_of(full).map(|tx| (tx.out0_cm, tx.out1_cm));
        }
        let notes = full.output_notes.chunks_exact(crate::cover::PQ_NOTE_BYTES)
            .map(crate::hash::Hash32::hash).collect();
        self.insert(submitted, (mined, notes));
    }

    fn insert(&mut self, submitted: crate::hash::Hash32, row: (crate::hash::Hash32, Vec<crate::hash::Hash32>)) {
        if let Some(prior) = self.rows.get(&submitted) {
            assert!(*prior == row, "PAY: conflicting conversions of one payment");
        } else {
            assert!(self.rows.values().all(|(id, _)| *id != row.0), "PAY: two submissions share one tree transaction");
            self.rows.insert(submitted, row);
        }
    }

    fn for_block(&self, output: WalletFunding) -> Option<WalletFunding> {
        match self.rows.get(&output.tx) {
            Some((id, notes)) => notes.contains(&output.digest).then_some(WalletFunding { tx: *id, ..output }),
            None if self.rows.values().any(|(id, _)| *id == output.tx) => None,
            None => Some(output), // an ordinary direct inclusion must name the original transaction
        }
    }
}

#[test]
fn payment_uses_the_observed_conversion_only_for_its_sealed_output() {
    use crate::hash::Hash32;
    let (sent, mined, digest) = (Hash32([1; 32]), Hash32([2; 32]), Hash32([3; 32]));
    let output = WalletFunding { tx: sent, cm: [4; 32], digest };
    let mut seen = PaymentConversions::default();
    assert!(seen.for_block(output) == Some(output));
    seen.insert(sent, (mined, vec![digest]));
    seen.insert(sent, (mined, vec![digest]));
    let expected = WalletFunding { tx: mined, ..output };
    assert!(seen.for_block(output) == Some(expected));
    assert!(seen.for_block(expected).is_none());
    assert!(seen.for_block(WalletFunding { digest: Hash32([5; 32]), ..output }).is_none());
    let other = WalletFunding { tx: Hash32([6; 32]), ..output };
    assert!(seen.for_block(other) == Some(other));
}

#[test]
#[should_panic(expected = "conflicting conversions")]
fn payment_rejects_conflicting_peer_conversions() {
    use crate::hash::Hash32;
    let mut seen = PaymentConversions::default();
    seen.insert(Hash32([1; 32]), (Hash32([2; 32]), vec![Hash32([3; 32])]));
    seen.insert(Hash32([1; 32]), (Hash32([4; 32]), vec![Hash32([3; 32])]));
}

#[derive(Default)]
struct FundingBlocks {
    exact_rows: usize,
    named_rows: usize,
    // Block ID -> (round-tripped record ordinal, block score).
    folded: std::collections::BTreeMap<[u8; 32], (u64, u64)>,
    parallel_pair: bool,
}

impl FundingBlocks {
    fn counts(&self) -> [usize; 4] {
        [self.exact_rows, self.named_rows, self.folded.len(), usize::from(self.parallel_pair)]
    }

    fn unique_at(&self, position: ReceiptPlace) -> bool {
        let ReceiptPlace::Settled(_, _, score) = position else { return false };
        self.folded.len() == 1 && self.folded.values().all(|(_, s)| *s == score)
    }

    fn agrees(&self, peer: &Self, position: ReceiptPlace) -> bool {
        self.unique_at(position) && self.folded == peer.folded
    }
}

fn funding_blocks(sim: &NetSim, party: usize, funding: WalletFunding) -> FundingBlocks {
    let rt = sim.rt(party);
    let node = rt.node();
    let dag = node.dag();
    let mut seen = FundingBlocks::default();
    for (addr, bytes, _) in node.records_containing_cm(&funding.cm) {
        let refused = node.da_refused(addr);
        let exact = bytes.chunks_exact(crate::cover::PQ_NOTE_BYTES).enumerate().any(|(i, n)| {
            n.starts_with(&funding.cm) && crate::hash::Hash32::hash(n) == funding.digest
                && u16::try_from(i).is_ok_and(|slot| !refused.contains(&slot))
        });
        if !exact { continue; }
        seen.exact_rows += 1;
        let Some(id) = node.block_for_record_addr(addr) else { continue };
        let Some(block) = dag.get(&id) else { continue };
        if !block.tx_ids.contains(&funding.tx) { continue; }
        seen.named_rows += 1;
        let Some(ordinal) = node.da_record_ordinal(addr) else { continue };
        if node.da_addr_at_ordinal(ordinal) != Some(addr) || !node.block_record_folded_for_test(&id) {
            continue;
        }
        seen.folded.insert(id.0, (ordinal, block.blue_score));
    }
    if seen.folded.len() == 2 {
        let ids: Vec<_> = seen.folded.keys().copied().map(crate::hash::Hash32).collect();
        seen.parallel_pair = dag.which_in_past_of(&ids[0], &[ids[1]]).is_empty()
            && dag.which_in_past_of(&ids[1], &[ids[0]]).is_empty();
    }
    seen
}

#[test]
fn wallet_funding_requires_one_shared_folded_block_at_the_settled_score() {
    let pos = ReceiptPlace::Settled(4, [3; 8], 19);
    let mut a = FundingBlocks::default();
    let mut b = FundingBlocks::default();
    assert!(!a.agrees(&b, pos));
    a.folded.insert([1; 32], (7, 19));
    for (block, row) in [([2; 32], (7, 19)), ([1; 32], (8, 19)), ([1; 32], (7, 20))] {
        b.folded.clear();
        b.folded.insert(block, row);
        assert!(!a.agrees(&b, pos));
    }
    b.folded = a.folded.clone();
    assert!(a.agrees(&b, pos));
    assert!(!a.agrees(&b, ReceiptPlace::Provisional));
    assert!(!a.agrees(&b, ReceiptPlace::Settled(4, [3; 8], 20)));
    a.folded.insert([2; 32], (8, 19));
    b.folded = a.folded.clone();
    assert!(!a.agrees(&b, pos));
}

// The testnet endpoint can return HTTP 200 for a refusal. Publication
// identifies the opening note only. Wallet and peer settlement are separate.
fn faucet_publication(code: u16, body: &str, expected: u64) -> Option<WalletFunding> {
    #[derive(serde::Deserialize)]
    struct Reply {
        status: String,
        issued: u64,
        published: bool,
        settled: bool,
        tx_id: String,
        note: String,
    }
    if code != 200 || expected == 0 { return None; }
    let reply: Reply = serde_json::from_str(body).ok()?;
    if reply.status != "OK" || reply.issued != expected || !reply.published || reply.settled
        || reply.tx_id.len() != 64 || reply.note.len() != 2 * crate::cover::PQ_NOTE_BYTES {
        return None;
    }
    let receipt = sealed_receipt(&reply.tx_id, &reply.note)?;
    crate::spend_frontier::cm_bytes_to_root(&receipt.cm)?;
    Some(receipt)
}

fn sealed_receipt(transaction: &str, sealed: &str) -> Option<WalletFunding> {
    if transaction.len() != 64 || sealed.len() != 2 * crate::cover::PQ_NOTE_BYTES { return None; }
    let id: [u8; 32] = crate::rpc_http::hex_decode(transaction)?.try_into().ok()?;
    let note = crate::rpc_http::hex_decode(sealed)?;
    if id == [0; 32] || note.len() != crate::cover::PQ_NOTE_BYTES { return None; }
    let cm: [u8; 32] = note.get(..32)?.try_into().ok()?;
    (cm != [0; 32]).then_some(WalletFunding {
        cm, tx: crate::hash::Hash32(id), digest: crate::hash::Hash32::hash(&note),
    })
}

fn require_faucet_publication(code: u16, body: &str, expected: u64) -> WalletFunding {
    faucet_publication(code, body, expected).expect("wallet funding was not published with a valid opening note")
}

fn publish_wallet_credit(sim: &NetSim, node: usize, to: &str, amount: u64) -> WalletFunding {
    assert!(!to.trim().is_empty(), "wallet funding requires a recipient");
    let request = serde_json::json!({ "amount": amount, "to": to });
    let (code, body) = sim.rpc(node, "POST", "/faucet/drip", &request.to_string());
    require_faucet_publication(code, &body, amount)
}

#[test]
fn wallet_funding_requires_exact_publication_and_a_complete_note() {
    let cm = crate::spend_frontier::canonical_filler_bytes(0x45);
    let mut note = vec![5; crate::cover::PQ_NOTE_BYTES];
    note[..cm.len()].copy_from_slice(&cm);
    let good = serde_json::json!({
        "status": "OK", "published": true, "settled": false, "issued": 123,
        "tx_id": "ab".repeat(32), "note": hex_of(&note)
    });
    let body = good.to_string();
    assert!(faucet_publication(200, &body, 123) == Some(WalletFunding {
        cm, tx: crate::hash::Hash32([0xab; 32]), digest: crate::hash::Hash32::hash(&note),
    }));
    // A second publication or a changed ciphertext must remain distinguishable
    // even when the opening commitment is exactly the same.
    let mut another = good.clone();
    another["tx_id"] = "cd".repeat(32).into();
    let mut changed = good.clone();
    let mut changed_note = note.clone();
    changed_note[100] ^= 1;
    changed["note"] = hex_of(&changed_note).into();
    for different in [another, changed] {
        let second = faucet_publication(200, &different.to_string(), 123);
        assert!(second.is_some() && second != faucet_publication(200, &body, 123),
            "the opening commitment alone cannot identify its publication");
    }
    assert!(faucet_publication(503, &body, 123).is_none());
    assert!(faucet_publication(200, &body, 0).is_none());
    assert!(faucet_publication(200, &body, 122).is_none());
    assert!(faucet_publication(200, &body.replacen('{', r#"{"published":false,"#, 1), 123).is_none());
    for field in ["status", "published", "settled", "issued", "tx_id", "note"] {
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(faucet_publication(200, &missing.to_string(), 123).is_none(), "missing {field}");
    }
    for (field, value) in [
        ("status", serde_json::json!("REFUSED")), ("published", false.into()), ("settled", true.into()),
        ("issued", "123".into()), ("tx_id", "00".repeat(32).into()), ("tx_id", "xx".repeat(32).into()),
        ("tx_id", "ab".repeat(31).into()), ("note", hex_of(&note[1..]).into()),
        ("note", "00".repeat(note.len()).into()), ("note", "ff".repeat(note.len()).into()),
        ("note", format!("{}zz", hex_of(&note[..note.len() - 1])).into()),
    ] {
        let mut damaged = good.clone();
        damaged[field] = value;
        assert!(faucet_publication(200, &damaged.to_string(), 123).is_none(), "wrong {field}");
    }
}

#[test]
#[should_panic(expected = "wallet funding was not published")]
fn a_refused_credit_is_not_wallet_funding_even_at_http_success() {
    require_faucet_publication(200, r#"{"status":"REFUSED","issued":0,"published":false}"#, 3_000_000_000);
}

fn payment_note(r: &serde_json::Value) -> Option<[u8; 32]> {
    let bytes = crate::rpc_http::hex_decode(r["recipient_cm"].as_str()?)?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok().filter(|cm| *cm != [0; 32])
}

fn send_recipient_cm(core: &serde_json::Value) -> Option<[u8; 32]> {
    let cm = payment_note;
    match core.get("cmd").and_then(|c| c.as_str()) {
        Some("wallet_send") => cm(&core["value"]),
        Some("wallet_queued_sends") => {
            let sent: std::collections::BTreeSet<[u8; 32]> = core["value"]["sends"].as_array()?.iter()
                .filter(|e| e["state"].as_str() == Some("sent")).filter_map(|e| cm(&e["result"])).collect();
            (sent.len() == 1).then(|| sent.into_iter().next()).flatten()
        }
        _ => None,
    }
}

/// Accepted = the node answered 200 with `"status":"OK"` (`wire.py` `accepted`).
fn submit_accepted(code: u16, reply: &str) -> bool {
    code == 200 && serde_json::from_str::<serde_json::Value>(reply).ok().and_then(|v| v.get("status").and_then(|s| s.as_str()).map(|s| s == "OK")).unwrap_or(false)
}

/// The mesh's two nodes, each of which judges every lie (`attack_spend.py` sends each to both `PORTS`).
const BOTH_NODES: [usize; 2] = [0, 1];

/// Every lie `attack_spend.py` sends, built from the honest body: `(kind, label, body)`. The stamp-ground forgery is ground against
/// node 0 here (a forger grinds the anti-spam stamp too, so the tampered carrier itself is judged).
fn spend_lies(sim: &NetSim, honest: &serde_json::Map<String, serde_json::Value>) -> Vec<(&'static str, String, serde_json::Value)> {
    // ⛔ A STAGED WRAPPER IS JUDGED BY ITS BYTES: the shipped wallet names its staged absence wrapper by reference (V9 piece 2), so
    // the body it held carries no wrapper bytes and no carrier-end lie could be built (MEASURED 12-09: `stale-anchor` NOT PERFORMED,
    // 32 forged-proof lies judged). Every lie is built on the body the wallet sends any node that misses the stage: the bytes inline.
    let inlined = {
        let mut m = honest.clone();
        let staged = m.get("nullifier_absence_ref").and_then(|v| v.as_str()).and_then(crate::rpc_http::hex_decode)
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()).and_then(|id| crate::rpc_http::staged_absence(&id));
        if let Some(bytes) = staged {
            m.remove("nullifier_absence_ref");
            m.insert("nullifier_absence_hex".into(), hex_of(&bytes).into());
        }
        m
    };
    let honest = &inlined;
    let with = |k: &str, v: serde_json::Value| -> serde_json::Value {
        let mut m = honest.clone();
        m.insert(k.to_string(), v);
        serde_json::Value::Object(m)
    };
    let mut lies = Vec::new();
    let is_hex = |s: &str| s.len() >= 2 && s.len() % 2 == 0 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    for (k, v) in honest {
        let Some(s) = v.as_str().filter(|s| is_hex(s)) else { continue };
        if k == "output_notes_hex" || k == "pair_notes_hex" {
            for (label, forged) in note_flips(k, s) {
                lies.push(("forged-proof", label, with(k, forged.into())));
            }
        } else if let Some(forged) = flip_hex(s, None) {
            lies.push(("forged-proof", k.clone(), with(k, forged.into())));
        }
    }
    if let Some(forged) = honest.get("tx_as_hex").and_then(|v| v.as_str()).and_then(|s| flip_hex(s, None)) {
        let mut stamp = 0u64;
        while stamp < 4000 {
            let mut m = honest.clone();
            m.insert("tx_as_hex".into(), forged.clone().into());
            m.insert("pow_stamp".into(), stamp.into());
            let (_, reply) = sim.rpc(0, "POST", "/submit_pq_tx", &serde_json::Value::Object(m.clone()).to_string());
            if !reply.contains("anti-spam stamp") {
                lies.push(("forged-proof", "tx_as_hex with its stamp ground".into(), serde_json::Value::Object(m)));
                break;
            }
            stamp += 1;
        }
    }
    // a strip is a lie only of a field the honest spend carries: under the constant chain the wallet sends these EMPTY (the
    // spend's wrapper is its membership, `member_carrier_gather`), and "stripping" an empty field sends the honest bytes
    // (MEASURED: the honest tx id came back ACCEPTED under the strip's name)
    let carries = |k: &str| honest.get(k).and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty());
    if carries("spend_or_decoy_hex") {
        lies.push(("forged-proof", "the spend-or-decoy carrier stripped".into(), with("spend_or_decoy_hex", "".into())));
    }
    if carries("member_carrier_hex") || carries("member_tuple_hex") {
        let mut stripped = honest.clone();
        stripped.remove("member_carrier_hex");
        stripped.remove("member_tuple_hex");
        lies.push(("forged-proof", "the member leg stripped".into(), serde_json::Value::Object(stripped)));
    }
    lies.push(("forged-proof", "a junk membership tip".into(), with("membership_tip_hex", "ab".repeat(32).into())));
    let t = honest.get("member_tuple_hex").and_then(|v| v.as_str()).unwrap_or("");
    if t.len() >= 192 {
        lies.push(("stale-anchor", "an anchor no fold produced".into(), with("member_tuple_hex", format!("{}{}{}", &t[..128], "5a".repeat(32), &t[192..]).into())));
    }
    if let Some(forged) = honest.get("nullifier_absence_hex").and_then(|v| v.as_str()).and_then(canon_end_flipped) {
        lies.push(("stale-anchor", "a carrier end no fold produced".into(), with("nullifier_absence_hex", forged.into())));
    }
    lies
}

/// ⭐⭐ FORGED-PROOF · STALE-ANCHOR · REPLAY — THE SHIPPED WALLET'S REAL SPEND, TAMPERED, IS REFUSED BY BOTH NODES; THE HONEST ONE
/// LANDS ONCE (the `forged-proof`, `stale-anchor` and `replay` checks' claim: `scratchpad/net/attack_spend.py`, ported). A fresh
/// install on node 0 pays 3 USDm through the Send screen; its `/submit_pq_tx` body is HELD on the wire, and before it reaches any node
/// every lie is sent to BOTH nodes' production router: each hex field with one byte flipped, each part of each note flipped (A-F277),
/// the carrier forged past its ground stamp, the spend-or-decoy and member leg stripped, a junk membership tip, an anchor and a
/// canonical carrier end no fold produced. Each must be refused (a copy accepted under an id an EARLIER lie pooled decides nothing,
/// as in the script). Then the honest body is released: the flow's verdict is ok, node 1 (fed only by the mesh) holds the payment,
/// and the landed bytes sent again are refused by both. Fails (never skips) when the ui-harness is not built.
/// TWO-PARTY-REVIEWED: two nodes judge every lie; the honest payment is asserted on the PEER; the replay on both.
#[test]
fn sim_ui_forged_spend_bytes_are_refused_by_both_nodes_and_the_honest_spend_lands_once() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 19).with_band_double().with_measured_final_step().boot_from_disk();
    assert!(sim.run_until_one_chain(0, 1), "PRECONDITION: one chain");
    // the wallet proves at once (the wrapper double), so it must prove on one record ring: the held body is frozen, and an end
    // one judge never holds would make its verdict say nothing about the lies (`NetSim::canon_rings_agree`)
    assert!(sim.run_until_canon_rings_agree(0, 1), "PRECONDITION: both nodes hold one record ring at its tip");
    let url0 = sim.serve_rpc(0);
    let wire = HoldProxy::start(&url0, "/submit_pq_tx");
    let (ek, _dk) = crate::pqkem::keypair();
    let spk = crate::spend_frontier::cm_bytes_to_root(&crate::spend_frontier::canonical_filler_bytes(0x5f)).unwrap();
    let to = crate::harness::real_node_journey::journey_receive_address(0x5f5f, &ek, &spk);
    let mut ui = UiProc::start("live_send", &wire.url, &serde_json::json!({ "to": to, "amount": 3, "wait_ms": 900_000 })).unwrap_or_else(|e| panic!("⛔ forged-proof: {e}"));
    let (mut recipient_cm, mut verdict, mut honest) = (None::<[u8; 32]>, None::<serde_json::Value>, None::<String>);
    let mut judged: Vec<(&'static str, String, usize, Option<bool>, String)> = Vec::new();
    let wall = std::time::Instant::now();
    let mut stale_bodies = 0usize;
    while wall.elapsed().as_secs() < 1_500 {
        while let Ok(v) = ui.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                Some("emit") => {
                    if let Some(addr) = v.get("address").and_then(|a| a.as_str()) {
                        publish_wallet_credit(&sim, 0, addr, 3_000_000_000);
                    }
                }
                Some("core") => {
                    recipient_cm = recipient_cm.or_else(|| send_recipient_cm(&v));
                }
                _ if v.get("ok").is_some() => verdict = Some(v),
                _ => {}
            }
        }
        if let Ok((body, go)) = wire.rx.try_recv() {
            let map = serde_json::from_str::<serde_json::Value>(&body).ok().and_then(|v| v.as_object().cloned()).expect("the wallet's submit body is a JSON object");
            // both judges on the wallet's state: node 1 folds up to node 0's fold before any lie is sent (MEASURED: sent at once, node
            // 1 refused every lie MEMBERSHIP_PROOF_MISSING — it had not folded the funding note, so it would refuse the honest spend
            // too and its refusals proved nothing)
            // The judge is node 1's own dry verdict on the honest bytes (`send_verdict`: every proof of the send door, nothing pooled).
            let honest_tx = crate::rpc_http::pq_tx_from_submit_body(&body).expect("the wallet's submit body decodes");
            let mut caught_ms = 0u64;
            // ⛔ STALE-END: a body whose stated record end a re-fold replaced is refused by BOTH judges once their rings agree; the
            // honest wallet is answered, rebuilds fresh (its STALE-END retry) and submits again, and the next body is judged
            let stale = |sim: &NetSim| sim.canon_rings_agree(0, 1) && sim.rt(0).node().send_verdict(&honest_tx).is_err() && sim.rt(1).node().send_verdict(&honest_tx).is_err();
            while sim.rt(1).node().send_verdict(&honest_tx).is_err() && caught_ms < 120_000 && !(caught_ms >= 2_000 && stale(&sim)) {
                if caught_ms % 5_000 == 0 {
                    // which record window each judge holds: one index with node 0's newest end unheld by node 1 is a fold split
                    let (i0, top0) = {
                        let r = sim.rt(0);
                        let i = r.node().canon_recent.next_index();
                        (i, r.node().canon_recent.range(i.saturating_sub(1), 1).first().map(|x| x.1))
                    };
                    let (i1, held) = { let r = sim.rt(1); (r.node().canon_recent.next_index(), top0.and_then(|e| r.node().canon_recent.ordinal_of_end(&e))) };
                    eprintln!("[forged-wait] t+{caught_ms} ms: record window next index node 0 {i0}, node 1 {i1}; node 0's newest end on node 1: {held:?}");
                }
                sim.run(500, 10_000);
                caught_ms += 500;
            }
            if sim.rt(1).node().send_verdict(&honest_tx).is_err() && stale(&sim) && stale_bodies < 5 {
                stale_bodies += 1;
                eprintln!("[forged-wait] the held body is stale on both judges (its record end was re-folded out): released, the wallet rebuilds ({stale_bodies})");
                drop(go);
                continue;
            }
            assert!(sim.rt(1).node().send_verdict(&honest_tx).is_ok(), "PRECONDITION: node 1 admits the honest spend (dry verdict) before it judges the lies");
            wire.stop_holding();
            let mut pooled: std::collections::HashMap<String, String> = std::collections::HashMap::new();
            for (kind, label, lie) in spend_lies(&sim, &map) {
                for n in BOTH_NODES {
                    let (code, reply) = sim.rpc(n, "POST", "/submit_pq_tx", &lie.to_string());
                    let mut ok = Some(submit_accepted(code, &reply));
                    if ok == Some(true) {
                        let tx = serde_json::from_str::<serde_json::Value>(&reply).ok().and_then(|v| v["tx_hash"].as_str().map(str::to_string)).unwrap_or_default();
                        if !tx.is_empty() && pooled.entry(tx).or_insert_with(|| label.clone()) != &label {
                            ok = None;
                        }
                    }
                    eprintln!("[attack] {kind} {label} on node {n}: {} ({code}) {}", match ok { Some(true) => "ACCEPTED", Some(false) => "refused", None => "NOT DECIDED" }, reply.chars().take(110).collect::<String>());
                    judged.push((kind, label.clone(), n, ok, reply));
                }
            }
            honest = Some(body);
            let _ = go.send(());
        }
        if ui.exited() && verdict.is_some() {
            break;
        }
        sim.run(500, 10_000);
    }
    let hits: Vec<_> = judged.iter().filter(|j| j.3 == Some(true)).map(|j| (j.0, j.1.clone(), j.2)).collect();
    assert!(hits.is_empty(), "⛔ forged-proof: a lie was ACCEPTED: {hits:?}");
    for kind in ["forged-proof", "stale-anchor"] {
        let decided = judged.iter().filter(|j| j.0 == kind && j.3.is_some()).count();
        assert!(decided > 0, "⛔ {kind}: NOT PERFORMED — no lie of this kind was sent and decided");
        eprintln!("[attack] {kind}: {decided} attempt(s) refused by both nodes");
    }
    let verdict = verdict.unwrap_or_else(|| panic!("⛔ forged-proof: the shipped send flow did not finish (held body seen: {})", honest.is_some()));
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ forged-proof: after the lies the honest send failed: {verdict}");
    let cm = recipient_cm.unwrap_or_else(|| panic!("⛔ forged-proof: the core never answered the send with a recipient note: {verdict}"));
    // A REPLAY IS OF A LANDED SPEND: each node is asked only once IT holds the payment's record. MEASURED 36ec8fd63 (the slower
    // coverage build): node 1 held it while node 0 had not yet folded its block, so node 0's pool still held the transaction and
    // answered the same bytes `AlreadyKnown` (nothing admitted, `status OK`) — a pool's idempotent answer, not a replay admitted.
    let mut waited_ms = 0u64;
    while !BOTH_NODES.iter().all(|n| sim.rt(*n).node().holds_record_with_cm(&cm)) && waited_ms < 120_000 {
        sim.run(500, 10_000);
        waited_ms += 500;
    }
    assert!(sim.rt(1).node().holds_record_with_cm(&cm), "⛔ forged-proof: the peer does not hold the honest payment after the lies");
    assert!(sim.rt(0).node().holds_record_with_cm(&cm), "⛔ forged-proof: the sender's node does not hold its own honest payment after the lies");
    let honest = honest.expect("the honest body was held");
    for n in BOTH_NODES {
        let (code, reply) = sim.rpc(n, "POST", "/submit_pq_tx", &honest);
        assert!(!submit_accepted(code, &reply), "⛔ replay: node {n} ACCEPTED the landed spend's bytes again: {reply}");
    }
}

/// ⭐⭐ PAY — A PERSON PAYS USDm TO ANOTHER WALLET ON ANOTHER NODE; IT IS SPENDABLE THERE AND FINAL (the `pay` check's claim, in the
/// shipped screens; user 2026-12-02: "a payment isnt complete until its final"). The payee is a fresh install on node 1
/// (`live_receive_final`): it reports its address, sees the 3 USDm on home, then reads it FINAL (home shows nothing settling — its
/// own core's `final_atomic`). The payer is a fresh install on node 0 (`live_send`), funded 30 USDm by the faucet, paying through
/// the Send screen's dollar confirmation. Node 1 is fed only by the mesh. Fails (never skips) when the ui-harness is not built.
/// TWO-PARTY-REVIEWED: two wallets in two processes on two nodes; the payee's own wallet decides spendable and FINAL.
#[test]
fn sim_ui_pay_another_wallet_on_another_node_reads_spendable_then_final() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 17).with_band_double().with_measured_final_step().boot_from_disk();
    assert!(sim.run_until_one_chain(0, 1), "PRECONDITION: one chain");
    pay_across(&mut sim);
}

/// TWO-PARTY-REVIEWED: two wallet processes on separate nodes. The payer
/// taps Max on a single 30 USDm note. Require the same receipt pairing,
/// independent peer and finality checks as the ordinary payment.
#[test]
fn sim_ui_send_max_spends_the_note_and_delivers_the_exact_net_amount() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 17).with_band_double().with_measured_final_step().boot_from_disk();
    assert!(sim.run_until_one_chain(0, 1), "PRECONDITION: one chain");
    let fee = usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    assert_eq!(fee, 100_000, "the single-note fee displayed on the Max screen");
    pay_with_payee(&mut sim, PaymentNodes::Peers, "live_send_max", 3_000_000_000 - fee, 0, serde_json::json!({}));
}

/// ⭐⭐ PHONE — A WALLET ON THE MAC PAYS A WALLET ON THE PHONE, HELD THROUGH THE PHONE'S OWN NODE (the `phone` check's claim, `net/phone.py`,
/// ported; lane speed5-tests 2026-12-11). The iOS app runs its own in-process node that joins the network from genesis and serves its
/// wallet; here that node is node 2, reinstalled from an empty datadir after the chain has run (`join_fresh`: the same node code), and
/// it must stand on node 0's fold before the payment. The payee is the shipped page at an iPhone's viewport (390 x 844, touch, mobile)
/// on node 2 (`live_receive_final`, `viewport: phone`); the payer a desktop install on node 0 paying 3 USDm through the Send screen.
/// Passes only when the phone-sized wallet, through the phone's own node, reads the payment spendable and then FINAL. Not simulated:
/// the iOS shell itself (the Swift host, `devicectl` install, the device's Tor) — the same node and page code, not the device.
/// TWO-PARTY-REVIEWED: two wallets in two processes on two nodes; the payee's own wallet, through the joined node, decides.
#[test]
fn sim_ui_phone_a_phone_sized_wallet_on_its_own_freshly_joined_node_receives_a_payment_final() {
    let mut sim = NetSim::testnet(3, Physics::from_env(), 31).with_band_double().with_measured_final_step().boot_from_disk();
    assert!(sim.run_until_one_chain(0, 1) && sim.run_until_one_chain(0, 2), "PRECONDITION: one chain");
    sim.run(60_000, 10_000);
    sim.join_fresh(2).unwrap_or_else(|e| panic!("⛔ PHONE: the phone's node could not boot fresh: {e}"));
    let deadline = sim.now_ms() + 900_000;
    let mut joined = false;
    while !joined && sim.now_ms() < deadline {
        sim.run(5_000, 10_000);
        let (a, b) = (sim.rt(2).node().served_seq(), sim.rt(0).node().served_seq());
        joined = a > 0 && a == b && sim.one_chain_between(0, 2);
    }
    assert!(joined, "⛔ PHONE: the phone's fresh node never stood on node 0's chain and fold in 900 simulated seconds");
    pay_with_payee(&mut sim, PaymentNodes::Phone, "live_send", 300_000_000, 0, serde_json::json!({ "viewport": "phone" }));
}

/// ⭐⭐ CHANGE — A SECOND SEND SPENDS THE FIRST SEND'S CHANGE (the `change` check's claim, in the shipped screens; lane speed5-tests
/// 2026-12-11). The payer is a fresh install on node 0 holding ONE note (the faucet's 30 USDm); it pays 3 USDm, waits until its home
/// shows the change spendable with nothing settling, then pays 5 USDm more — out of the change alone, since no other note exists
/// (`live_send_change`). The payee, a fresh install on node 1 fed only by the mesh, must read the whole 8 USDm spendable and then
/// FINAL (`live_receive_final`): a change note the chain did not credit, or one the wallet could not spend, leaves it short of 8.
/// TWO-PARTY-REVIEWED: two wallets in two processes on two nodes; the payee's own wallet decides spendable and FINAL.
#[test]
fn sim_ui_a_second_send_spends_the_first_sends_change_and_the_payee_reads_both_final() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 23).with_band_double().with_measured_final_step().boot_from_disk();
    assert!(sim.run_until_one_chain(0, 1), "PRECONDITION: one chain");
    pay_with_payee(&mut sim, PaymentNodes::Peers, "live_send_change", 300_000_000, 500_000_000, serde_json::json!({}));
}

/// ⭐⭐ NAMES — A @USERNAME IS ONE NAME ON EVERY NODE, AND MONEY SENT TO IT REACHES ITS OWNER (the `names` check's claim, in the shipped
/// screens; lane speed5-tests 2026-12-11). The owner is a fresh install on node 1 (`live_name_owner`): funded by node 1's faucet, it
/// claims @bea and stays open. Once it reports the claim, a payer — a fresh install on node 0 funded by node 0's faucet — pays
/// "@bea" 2 USDm through the ordinary Send screen (`live_send`: the wallet resolves the name and asks its owner for a one-time
/// address by sealed letter). The owner must read the 2 USDm spendable and FINAL, and both nodes must resolve @bea to one address.
/// TWO-PARTY-REVIEWED: two wallets in two processes on two nodes; the owner's own wallet decides spendable and FINAL, and each node's
/// own `/resolve_username` answers for the name.
#[test]
fn sim_ui_money_sent_to_a_username_reaches_its_owner_on_the_other_node_final() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 29).with_band_double().with_measured_final_step().boot_from_disk();
    assert!(sim.run_until_one_chain(0, 1), "PRECONDITION: one chain");
    let (url0, url1) = (sim.serve_rpc(0), sim.serve_rpc(1));
    let mut owner = UiProc::start("live_name_owner", &url1, &serde_json::json!({ "name": "bea", "expect": 2, "wait_ms": 900_000 }))
        .unwrap_or_else(|e| panic!("⛔ NAMES: {e}"));
    let mut payer: Option<UiProc> = None;
    let (mut v_owner, mut v_payer) = (None::<serde_json::Value>, None::<serde_json::Value>);
    let wall = std::time::Instant::now();
    while wall.elapsed().as_secs() < 1_500 && (v_owner.is_none() || v_payer.is_none()) {
        while let Ok(v) = owner.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                Some("emit") => {
                    if let Some(addr) = v.get("address").and_then(|a| a.as_str()) {
                        publish_wallet_credit(&sim, 1, addr, 3_000_000_000);
                    }
                    if v.get("claimed").is_some() && payer.is_none() {
                        let args = serde_json::json!({ "to": "@bea", "amount": 2, "fee_atomic": usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC, "wait_ms": 900_000 });
                        payer = Some(UiProc::start("live_send", &url0, &args).unwrap_or_else(|e| panic!("⛔ NAMES: {e}")));
                    }
                }
                _ if v.get("ok").is_some() => v_owner = Some(v),
                _ => {}
            }
        }
        if let Some(ui) = payer.as_mut() {
            while let Ok(v) = ui.rx.try_recv() {
                match v.get("t").and_then(|x| x.as_str()) {
                    Some("emit") => {
                        if let Some(addr) = v.get("address").and_then(|a| a.as_str()) {
                            publish_wallet_credit(&sim, 0, addr, 3_000_000_000);
                        }
                    }
                    _ if v.get("ok").is_some() => v_payer = Some(v),
                    _ => {}
                }
            }
        }
        if v_owner.is_some() && payer.is_none() {
            break; // the owner's flow ended before it ever reported the claim: its verdict below names the step
        }
        sim.run(500, 10_000);
    }
    let v_owner = v_owner.unwrap_or_else(|| panic!("⛔ NAMES: the owner's flow did not finish (payer {v_payer:?})"));
    assert_eq!(v_owner["ok"], serde_json::json!(true), "⛔ NAMES: the owner did not read the payment to @bea spendable then FINAL: {v_owner}");
    let v_payer = v_payer.unwrap_or_else(|| panic!("⛔ NAMES: the payer's send flow did not finish"));
    assert_eq!(v_payer["ok"], serde_json::json!(true), "⛔ NAMES: the payer's send to @bea failed: {v_payer}");
    let resolve = |sim: &NetSim, n: usize| -> Option<String> {
        let (_, body) = sim.rpc(n, "POST", "/resolve_username", r#"{"name":"bea"}"#);
        serde_json::from_str::<serde_json::Value>(&body).ok().and_then(|v| v["address"].as_str().map(str::to_string))
    };
    let (a0, a1) = (resolve(&sim, 0), resolve(&sim, 1));
    assert!(a0.is_some() && a0 == a1, "⛔ NAMES: @bea is not ONE name on every node: node 0 {a0:?}, node 1 {a1:?}");
}

// Funding can have its own certificate. Only the recipient commitment
// read back by both wallets and folded by both peers identifies this pay.
fn certifies_paid_output(
    receipts: &std::collections::BTreeSet<[u8; 32]>,
    outputs: impl Iterator<Item = [u8; 32]>,
) -> bool {
    receipts.len() == 1 && outputs.filter(|cm| receipts.contains(cm)).count() == 1
}

// Read the held certificate at the first observation of this payment.
// Checking after the UI exits can cross its expiry. Both independent
// committee views verify the same private bytes, without publishing them.
fn observe_payment_lock(
    sim: &NetSim, payer: usize, peer: usize, receipts: &std::collections::BTreeSet<[u8; 32]>,
) -> Option<crate::spend_lock::LockCertificate> {
    if receipts.len() != 1 { return None; }
    assert_ne!(payer, peer, "FIN-LOCK: independent committee view required");
    let (key, cert, score) = {
        let rt = sim.rt(payer);
        let node = rt.node();
        let (key, cert) = node.certs_held.iter().find(|(_, c)| receipts.contains(&c.out0_cm))?;
        (*key, cert.clone(), node.selected_tip_blue_score().expect("missing committee height"))
    };
    assert_eq!(key, cert.statement(), "FIN-LOCK: held certificate and payment index disagree");
    let frame = crate::chain_object::frame(crate::chain_object::Class::LockCert, &cert.to_wire());
    for i in [payer, peer] {
        let rt = sim.rt(i);
        let local = rt.node().selected_tip_blue_score().expect("missing independent committee height");
        let verifies = |height| rt.node().verify_carried_lock_cert(&frame, height)
            .is_ok_and(|(s, tags, cm)| s == key && tags == cert.tags && cm == cert.out0_cm);
        assert!(verifies(score), "FIN-LOCK: committee view {i} did not verify this payment certificate");
        // Committee selection uses the epoch start. Keep the reference
        // check and require the local committee too across an epoch change.
        if crate::validator::epoch_start(local) != crate::validator::epoch_start(score) {
            assert!(verifies(local), "FIN-LOCK: peer's own committee did not verify the payment");
        }
    }
    Some(cert)
}

// Compare the statement of the exact transaction on each peer. A
// recipient alone cannot attest the sender's change or the input set.
fn folded_lock_matches(
    block: &crate::block::Block, transaction: crate::hash::Hash32, statement: [u8; 32],
    recipient: [u8; 32], change: [u8; 32],
) -> bool {
    let mut held = block.tx_bodies.iter()
        .filter_map(|raw| crate::chain_object::decode_exact::<crate::mempool::PqTx>(raw))
        .filter(|tx| tx.id == transaction);
    let Some(tx) = held.next() else { return false };
    if held.next().is_some() || change == recipient || change == [0; 32] {
        return false;
    }
    let Some(tuple) = crate::node::Node::spend_tuple_of(&tx) else { return false };
    tuple.out0_cm == recipient && tuple.out1_cm == change
        && crate::node::Node::lock_statement_of_tuple(&tuple).0 == statement
}

#[test]
fn fin_lock_requires_the_paid_output() {
    let paid = [1u8; 32];
    let other = [2u8; 32];
    let receipts = std::collections::BTreeSet::from([paid]);
    assert!(certifies_paid_output(&receipts, [paid].into_iter()));
    assert!(certifies_paid_output(&receipts, [other, paid].into_iter()));
    assert!(!certifies_paid_output(&receipts, [].into_iter()));
    assert!(!certifies_paid_output(&receipts, [other].into_iter()));
    assert!(!certifies_paid_output(&receipts, [paid, paid].into_iter()));
    assert!(!certifies_paid_output(&std::collections::BTreeSet::from([paid, other]), [paid].into_iter()));
}

/// ⭐⭐ FIN-LOCK — A PAYMENT'S LOCK CERTIFICATE FORMS, AND THE PAYEE READS IT FINAL (`fin_lock.py` ported onto the simulator; realfunds
/// "lock-cert" and "payee-cert"). Both nodes seat their operators (`one_chain_with_custody`); the payment waits until both lock signers
/// WEIGH (`lock_signer_status`, the lock tick's own predicate: a seat weighs from the finality epoch after its activation — simulated
/// time here); then the `pay` flow runs between two shipped wallets on two nodes. Passes only when the payer's node HOLDS a lock
/// certificate of ≥ ⅔ of the payment's committee (`certs_held`, assembled by `maybe_certify`) and the payee's wallet reads the payment
/// FINAL. CONTROL: no certificate is held before the payment. TWO-PARTY-REVIEWED: the payee's own wallet decides FINAL.
#[test]
fn sim_ui_fin_lock_a_payments_lock_certificate_forms_and_the_payee_reads_it_final() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 0xF1_2026_1209).with_band_double().with_measured_final_step().boot_from_disk();
    one_chain_with_custody(&mut sim);
    let mut t = 0u64;
    while !(0..2).all(|i| sim.rt(i).lock_signer_status() == (true, true)) && t < 3_600_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..2).all(|i| sim.rt(i).lock_signer_status() == (true, true)), "PRECONDITION: both nodes' lock signers weigh");
    assert!(sim.rt(0).node().certs_held.is_empty(), "CONTROL: no lock certificate is held before the payment");
    pay_with_payee(&mut sim, PaymentNodes::LockedPeers, "live_send", 300_000_000, 0, serde_json::json!({}));
    let held = sim.rt(0).node().certs_held.len();
    assert!(held >= 1, "⛔ FIN-LOCK: the payer's node holds no lock certificate for the payment its committee was asked to lock");
}

// This process starts with its own fresh data directory and is stopped
// before the first network step. It never receives a snapshot from the test.
const OUTAGE_PEER: usize = 2;

// Separate the continuously online payment node from the cold observer.
// A later recovery must never erase a rewind or a jump by the survivor.
#[derive(Clone, Copy)]
struct OutageSample {
    height: u64,
    settled: u64,
    adopts: u64,
}

impl OutageSample {
    fn follows(self, prior: Self) -> bool {
        self.adopts == prior.adopts && self.height >= prior.height && self.settled >= prior.settled
    }
}

fn outage_sample(sim: &NetSim) -> OutageSample {
    let rt = sim.rt(1);
    let node = rt.node();
    OutageSample { height: node.user_final_height(), settled: node.canon_settled_next(), adopts: node.dsync_adopts }
}

#[test]
fn outage_keeps_the_survivor_settled_even_when_the_observer_recovers() {
    let start = OutageSample { height: 99, settled: 80, adopts: 0 };
    let close = OutageSample { height: 112, settled: 101, adopts: 0 };
    assert!(close.follows(start) && close.follows(close));
    assert!(!OutageSample { settled: 79, ..close }.follows(start));
    assert!(!OutageSample { height: 98, ..close }.follows(start));
    assert!(!OutageSample { adopts: 1, ..close }.follows(start));
}

// The two endpoint samples alone miss a rewind followed by catch-up.
// Check the survivor after each driver step, including the last one.
fn payment_survivor(sim: &NetSim, prior: Option<(OutageSample, Option<crate::block::BlockId>)>)
    -> (OutageSample, Option<crate::block::BlockId>)
{
    assert!(sim.is_down(0) && sim.is_down(OUTAGE_PEER) && !sim.is_down(1),
        "ORIGIN-DARK: changed participants during payment");
    let sample = outage_sample(sim);
    let rt = sim.rt(1);
    let node = rt.node();
    let id = node.user_final_block();
    assert!(sample.height == 0 || id.is_some(), "ORIGIN-DARK: missing final block");
    if let Some((previous, anchor)) = prior {
        assert!(sample.follows(previous), "ORIGIN-DARK: survivor rewound or adopted during payment");
        if let Some(old) = anchor {
            assert!(id.is_some_and(|current| if sample.height == previous.height {
                current == old
            } else {
                current != old && node.dag().selected_chain_through(&current, &old)
            }), "ORIGIN-DARK: payment left the previous final branch");
        }
    }
    (sample, id)
}

fn recover_outage_peer(sim: &mut NetSim, last: u64) {
    // Both wallets used node 1. Compare the survivor before and during
    // observer startup without holding two runtime locks or ticking between reads.
    let survivor = |s: &NetSim, prior: Option<crate::block::BlockId>| {
        assert!(!s.is_down(1), "ORIGIN-DARK: survivor went offline");
        let rt = s.rt(1);
        let node = rt.node();
        assert!(node.canon_settled_next() > last, "ORIGIN-DARK: survivor lost the settled payment boundary");
        let (id, height) = crate::node::tests::observed_final(node).expect("ORIGIN-DARK: survivor final block left its folded history");
        // A higher score on another selected branch does not preserve the
        // previous final block, even when no snapshot was installed.
        if let Some(previous) = prior {
            assert!(node.dag().selected_chain_through(&id, &previous), "ORIGIN-DARK: survivor changed final ancestry");
        }
        (id, height, node.dsync_adopts, node.missing_record_count())
    };
    let (mut final_id, previous, initial_adopts, _) = survivor(sim, None);
    let mut checkpoint = OutageSample { height: previous, settled: sim.rt(1).node().canon_settled_next(), adopts: initial_adopts };
    sim.start_process(OUTAGE_PEER).expect("ORIGIN-DARK: independent peer boots on its own files");
    let mut observer_adopts = sim.rt(OUTAGE_PEER).node().dsync_adopts;
    eprintln!("[outage-start] survivor adopts {initial_adopts} observer adopts {observer_adopts}");
    let start = sim.now_ms();
    while sim.now_ms().saturating_sub(start) < NetSim::ONE_CHAIN_SPAN_MS {
        sim.run(500, 10_000);
        assert!(sim.is_down(0), "ORIGIN-DARK: origin came back during recovery");
        let (id, height, adopts, missing) = survivor(sim, Some(final_id));
        final_id = id;
        let current = OutageSample { height, settled: sim.rt(1).node().canon_settled_next(), adopts };
        assert!(current.follows(checkpoint), "ORIGIN-DARK: survivor changed state or rewound during observer recovery");
        checkpoint = current;
        if !sim.is_down(OUTAGE_PEER) {
            let rt = sim.rt(OUTAGE_PEER);
            let observer = rt.node();
            if observer.dsync_adopts != observer_adopts {
                observer_adopts = observer.dsync_adopts;
                eprintln!("[outage-sync] cold observer adopts {observer_adopts} missing {} survivor adopts {} missing {}",
                    observer.missing_record_count(), current.adopts, missing);
            }
        }
        // The first settled boundary beyond the saved records decides. Do
        // not poll for a matching hash, balance, receipt or block.
        if !sim.is_down(OUTAGE_PEER) && sim.rt(OUTAGE_PEER).node().canon_settled_next() > last {
            let rt = sim.rt(OUTAGE_PEER);
            let observer = rt.node();
            let owed = observer.missing_record_count();
            eprintln!("[outage-recovery] observer adopts {} missing records {} survivor missing records {}",
                observer.dsync_adopts, owed, missing);
            assert_eq!((missing, owed), (0, 0), "ORIGIN-DARK: missing records at first payment boundary");
            eprintln!("[outage-peer] independent peer reached the required boundary after {} simulated ms",
                sim.now_ms().saturating_sub(start));
            return;
        }
    }
    panic!("ORIGIN-DARK: independent peer never settled through the original payment with the origin offline");
}

/// ⭐⭐ ORIGIN-DARK — THE FOUNDING NODE GOES DARK AND NOTHING A PERSON SEES CHANGES (`origin_dark.py`'s cash half ported onto the
/// simulator; user 2026-12-06: "the origin node ... going down ... should have zero effect on the chains functionality when we have
/// other nodes"). Both nodes hold their seats; node 0 — the origin — is stopped and never started again. On node 1 alone: the chain
/// keeps producing, a person funded there pays another person there through the shipped screens, and the payee's own wallet reads the
/// payment spendable then FINAL (FINAL is by work: `user_final_height` waits on no seat). The custody half (mints and withdrawals with
/// the founding custodian dark) is churn-dead's. TWO-PARTY-REVIEWED: two wallets in two processes; the payee's wallet decides FINAL.
#[test]
fn sim_ui_origin_dark_the_other_node_keeps_producing_and_a_payment_there_is_final() {
    let mut sim = NetSim::testnet(3, Physics::from_env(), 0x0D_2026_1209).with_band_double().with_measured_final_step().boot_from_disk();
    sim.stop_process(OUTAGE_PEER).expect("the observer stops before the first network step");
    one_chain_with_custody(&mut sim);
    let online = outage_sample(&sim);
    sim.stop_process(0).expect("the origin stops");
    let h0 = sim.rt(1).node().tip_height();
    sim.run(120_000, 10_000);
    let h1 = sim.rt(1).node().tip_height();
    assert!(h1 > h0, "⛔ ORIGIN-DARK: with the origin dark node 1 produced nothing in two simulated minutes ({h0} → {h1})");
    let before = outage_sample(&sim);
    assert!(before.follows(online), "ORIGIN-DARK: survivor lost settlement when the origin stopped");
    pay_with_payee(&mut sim, PaymentNodes::Survivor, "live_send", 300_000_000, 0, serde_json::json!({}));
    assert!(outage_sample(&sim).follows(before), "ORIGIN-DARK: survivor lost settlement across payment");
    assert!(sim.is_down(0), "CONTROL: the origin stayed dark through the payment");
}

/// The `pay` claim between two shipped wallets: the payee is a fresh install on node 1 (`live_receive_final`), the payer a fresh
/// install on node 0 (`live_send`) funded 30 USDm by the faucet, paying 3 USDm through the Send screen. Panics unless the payer's
/// flow passes and the payee reads the payment spendable then FINAL.
fn pay_across(sim: &mut NetSim) {
    pay_with_payee(sim, PaymentNodes::Peers, "live_send", 300_000_000, 0, serde_json::json!({}));
}

/// The topology check has no shipped wallets. Here the partition spans
/// the actual first send and the spend of its change. Freeze both receipts
/// before reconnecting the third runtime. Never fund or submit again.
#[test]
fn sim_ui_split_heal_preserves_the_payment_and_the_spend_of_its_change() {
    let mut sim = NetSim::testnet(3, Physics::from_env(), 0x5917_1127_0000_0001)
        .with_band_double().with_measured_final_step().boot_from_disk();
    assert!(sim.run_until_one_chain(0, 1) && sim.run_until_one_chain(0, 2) && sim.one_chain_between(0, 1));
    let before = (0..3).map(|i| sim.rt(i).node().tip_height()).max().expect("three peers");
    sim.partition(&[2]);
    pay_with_payee(&mut sim, PaymentNodes::Partition(before), "live_send_change", 300_000_000, 500_000_000, serde_json::json!({}));
}

// Extract the second output from the exact transaction that paid the
// recipient. The change must be in the same settled row on every peer.
// A normal Solstice send encodes change in the compact pair lane. A vault
// take still uses a full note. Fix the slot from the sender's original block
// before any recovery, then require the same bytes from each peer.
#[derive(Clone, Copy)]
struct ChangeOutput {
    sealed: WalletFunding,
    pair: Option<(u64, u64)>,
}

fn pair_change_slot(bytes: &[u8], parts: &[usize], change: &[u8]) -> Option<(u64, u64)> {
    let lanes = crate::cover::pair_lanes(bytes)?;
    if lanes.len() != parts.len() || change.len() != crate::faucet::PAIR_NOTE_BYTES { return None; }
    let mut found = None;
    for (&part, lane) in parts.iter().zip(lanes) {
        for (slot, note) in crate::cover::pair_lane_reals(lane).into_iter().enumerate() {
            if note[..32] == change[..32] {
                if found.is_some() || note != change { return None; }
                found = Some((part as u64, slot as u64));
            }
        }
    }
    found
}

#[test]
fn sealed_change_uses_its_actual_part_and_unique_slot() {
    let w = crate::faucet::PAIR_NOTE_BYTES;
    let note = vec![3; w];
    let mut lanes = vec![0; 2 * crate::cover::PAIR_LANE_BYTES];
    let start = crate::cover::PAIR_LANE_BYTES + w;
    lanes[start..start + w].copy_from_slice(&note);
    assert_eq!(pair_change_slot(&lanes, &[0, 4], &note), Some((4, 1)));
    assert_eq!(pair_change_slot(&lanes, &[0], &note), None);
    assert_eq!(pair_change_slot(&lanes[..lanes.len() - 1], &[0, 4], &note), None);
    let mut other = note.clone();
    other[w - 1] ^= 1;
    assert_eq!(pair_change_slot(&lanes, &[0, 4], &other), None);
    lanes[..w].copy_from_slice(&note);
    assert_eq!(pair_change_slot(&lanes, &[0, 4], &note), None);
}

fn split_change_output(block: &crate::block::Block, paid: WalletFunding) -> Option<ChangeOutput> {
    let mut held = block.tx_bodies.iter()
        .filter_map(|raw| crate::chain_object::decode_exact::<crate::mempool::PqTx>(raw))
        .filter(|tx| tx.id == paid.tx);
    let tx = held.next()?;
    if held.next().is_some() { return None; }
    let tuple = crate::node::Node::spend_tuple_of(&tx)?;
    let notes = tx.output_units()?;
    let change = *notes.get(1)?;
    if tuple.out0_cm != paid.cm || tuple.out1_cm == paid.cm || tuple.out1_cm == [0; 32]
        || crate::hash::Hash32::hash(notes.first()?) != paid.digest {
        return None;
    }
    let pair = match change.len() {
        crate::cover::PQ_NOTE_BYTES => None,
        crate::faucet::PAIR_NOTE_BYTES => Some(pair_change_slot(
            &block.pair_notes, &crate::block::held_part_list(block), change)?),
        _ => return None,
    };
    let sealed = WalletFunding { cm: tuple.out1_cm, tx: paid.tx, digest: crate::hash::Hash32::hash(change) };
    Some(ChangeOutput { sealed, pair })
}

// The opening is the amount actually requested by this journey. Restore
// and network recovery fund different amounts. Each spend pays one fee.
fn recovery_change_agrees(change: WalletFunding, opening: u64, total: u64, count: usize, pairing: &serde_json::Value) -> bool {
    if !(1..=2).contains(&count) || total == 0 { return false; }
    let Some(fees) = usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC.checked_mul(count as u64) else { return false };
    let Some(remaining) = opening.checked_sub(total).and_then(|n| n.checked_sub(fees)) else { return false };
    remaining > 0 && cash_pairing_agrees(&PaidNotes::from([(change.cm, (remaining, change))]), pairing)
}

fn split_change_matches(sim: &NetSim, party: usize, output: ChangeOutput, block: &FundingBlocks, paid: ReceiptRead) -> bool {
    let change = output.sealed;
    if let Some((part, slot)) = output.pair {
        if !paid.stored || !block.unique_at(paid.place) { return false; }
        let Some((&hash, &(ordinal, _))) = block.folded.iter().next() else { return false };
        let id = crate::hash::Hash32(hash);
        let rt = sim.rt(party);
        let node = rt.node();
        let Some(addr) = node.da_addr_at_ordinal(ordinal) else { return false };
        if node.da_record_ordinal(addr) != Some(ordinal) || node.block_for_record_addr(addr) != Some(id)
            || !node.block_record_folded_for_test(&id)
            || !node.dag().get(&id).is_some_and(|b| b.tx_ids.contains(&change.tx)) { return false; }
        let Some((row, bytes)) = node.pair_row_note(addr, part, slot) else { return false };
        let ring = &node.canon_recent;
        return row == crate::node::Node::pair_record_id(&id) && bytes.starts_with(&change.cm)
            && crate::hash::Hash32::hash(&bytes) == change.digest
            && receipt_place(&change.cm, ring.records_from(ring.judge_floor(), crate::canon_chain::CANON_RECENT_RECORDS),
                node.canon_settled_next()) == paid.place;
    }
    let reads = payment_view(sim, party, &std::collections::BTreeSet::from([change.cm]));
    paid.stored && reads.as_slice() == [paid] && block.agrees(&funding_blocks(sim, party, change), paid.place)
}

fn split_payment_recovered(
    sim: &NetSim, before: u64, required: &[crate::block::BlockId],
    unchanged: impl Fn(usize) -> bool,
) -> bool {
    // One immutable sample. An unrelated common final block cannot attest
    // either debit. Every peer must still hold the original placements.
    required.len() == 3 && required[0] != required[1] && !required[..2].contains(&required[2])
        && sim.shared_final(&[0, 1, 2], required).is_some_and(|score| score > before)
        && sim.one_chain_between(0, 1) && sim.one_chain_between(0, 2) && sim.one_chain_between(1, 2)
        && (0..3).all(unchanged)
}

const RESTORE_OPENING: u64 = 2_500_000_000;

/// A restored sender uses only the original publication, never a second faucet.
enum PaymentNodes {
    Peers,
    Partition(u64),
    LockedPeers,
    Phone,
    Survivor,
    Restored { address: String, phrase: String, funding: WalletFunding },
}

impl PaymentNodes {
    fn endpoints(&self, origin_down: bool) -> Option<(usize, usize)> {
        match (self, origin_down) {
            (Self::Peers | Self::LockedPeers | Self::Partition(_), false) => Some((0, 1)),
            (Self::Phone, false) => Some((0, 2)),
            (Self::Restored { .. }, false) => Some((1, 0)),
            (Self::Survivor, true) => Some((1, 1)),
            _ => None,
        }
    }
}

#[test]
fn two_wallets_on_a_survivor_still_require_non_genesis_history() {
    let sim = NetSim::testnet(2, Physics::from_env(), 0x0D_2026_1209);
    let (payer, payee) = PaymentNodes::Survivor.endpoints(true).unwrap();
    assert!(!sim.one_chain_between(payer, payee), "genesis alone is not settled history");
    assert!(!sim.one_chain_between(0, 1), "two fresh peers cannot prove agreement either");
}

#[test]
fn independent_wallets_share_a_node_only_during_the_origin_outage() {
    assert_eq!(PaymentNodes::Peers.endpoints(false), Some((0, 1)));
    assert_eq!(PaymentNodes::Phone.endpoints(false), Some((0, 2)));
    assert_eq!(PaymentNodes::Survivor.endpoints(true), Some((1, 1)));
    assert!(PaymentNodes::Survivor.endpoints(false).is_none());
    assert!(PaymentNodes::Peers.endpoints(true).is_none());
    assert!(PaymentNodes::Phone.endpoints(true).is_none());
}

/// One payee (`live_receive_final`, on node `to`) and one payer flow (`flow`, on node `from`, funded 30 USDm by that node's faucet)
/// paying `amount` atomic and then, when `amount2` > 0, `amount2` more (the `change` flow pays it out of the first send's change). Panics
/// unless the payer's flow passes and the payee reads `amount + amount2` spendable then FINAL.
fn pay_with_payee(sim: &mut NetSim, nodes: PaymentNodes, flow: &str, amount: u64, amount2: u64, payee_extra: serde_json::Value) {
    pay_wallet_pair(sim, nodes, flow, amount, amount2, payee_extra, None);
}

// The site journey pauses after its first payment. Keep that payer open
// for the rest of the journey only after the ordinary cash proof finishes.
fn pay_wallet_pair(
    sim: &mut NetSim, nodes: PaymentNodes, flow: &str, amount: u64, amount2: u64,
    payee_extra: serde_json::Value, website: Option<(String, String, serde_json::Value)>,
) -> UiProc {
    let (from, to) = nodes.endpoints(sim.is_down(0)).expect("PAY: the intended nodes must be available");
    // A restored wallet published its opening in the prior process.
    // Keep that observation through the payment.
    if !matches!(&nodes, PaymentNodes::Restored { .. }) {
        PaymentConversions::begin(sim);
    }
    let site = website.is_some();
    assert_eq!(site, flow == "live_web3_connect");
    let command = if site { "dapp_provider_transfer" } else { "wallet_send" };
    let mut submitted = 0;
    let mut recipient = None;
    let count = if amount2 == 0 { 1 } else { 2 };
    let mut receipts = std::collections::BTreeSet::new();
    let mut payments = std::collections::BTreeMap::new();
    let mut held = std::collections::BTreeSet::new();
    let mut opening = std::collections::BTreeSet::new();
    let mut published = None;
    let mut funding_trace = PaymentTrace::default();
    let (url0, url1, mut payer_args) = website.unwrap_or_else(||
        (sim.serve_rpc(from), sim.serve_rpc(to), serde_json::json!({})));
    let split = match &nodes { PaymentNodes::Partition(before) => Some(*before), _ => None };
    let require_payment_lock = matches!(&nodes, PaymentNodes::LockedPeers);
    let mut active_lock = None;
    // Diagnostics only. No polling requests, history credit or extra simulated ticks.
    let mut receiver_held_lock = false;
    let mut receiver_lock_before_fold = false;
    let restored = matches!(&nodes, PaymentNodes::Restored { .. });
    let cash_opening = if restored { RESTORE_OPENING } else { 3_000_000_000u64 };
    // Every paired native transfer reports the sender's change. The web
    // provider has a separate receipt and does not emit this wallet tag.
    let recover_change = matches!(flow, "live_send" | "live_send_change" | "live_restore");
    assert_eq!(restored, flow == "live_restore", "a restore must retain its original funding");
    if let PaymentNodes::Restored { address, phrase, funding } = nodes {
        assert_eq!((from, to, amount, amount2), (1, 0, 100_000_000, 0));
        opening.insert(funding.cm);
        published = Some(funding);
        payer_args = serde_json::json!({
            "address": address, "phrase": phrase, "opening_atomic": RESTORE_OPENING
        });
    }
    let total = amount.checked_add(amount2).expect("payment total");
    assert!((1..=3_000_000_000).contains(&total), "payments must fit the starting note");
    let mut payee_args = serde_json::json!({ "amount": total as f64 / 1e8, "wait_ms": 900_000 });
    if let (Some(a), Some(x)) = (payee_args.as_object_mut(), payee_extra.as_object()) {
        a.extend(x.clone());
    }
    payee_args["credit_amounts"] = serde_json::json!(&[amount, amount2][..count]);
    let mut payee = UiProc::start("live_receive_final", &url1, &payee_args)
        .unwrap_or_else(|e| panic!("⛔ PAY: {e}"));
    let mut payer: Option<UiProc> = None;
    let (mut v_payee, mut v_payer) = (None::<serde_json::Value>, None::<serde_json::Value>);
    let wall = std::time::Instant::now();
    // A terminal error must be visible before the worker deadline. Never log the wallet payload.
    let progress = |side: &str, v: &serde_json::Value, now: u64| {
        let s = &v["step"];
        let name: String = s["name"].as_str().unwrap_or("").chars().take(120).filter(|c| !c.is_control()).collect();
        eprintln!("[ui-step] {flow} wall {} s sim {now} ms {} {side} {name}", wall.elapsed().as_secs(), if s["ok"] == true { "PASS" } else { "FAIL" });
    };
    let mut survivor = (from == to).then(|| payment_survivor(sim, None));
    let (mut prior, mut sample_at) = (PaymentTrace::default(), 0u64);
    while wall.elapsed().as_secs() < 1_500 && (v_payee.is_none() || v_payer.is_none()) {
        while let Ok(v) = payee.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                Some("emit") if v.get("step").is_some() => progress("receiver", &v, sim.now_ms()),
                Some("emit") => {
                    if let Some(address) = v.get("address").and_then(|a| a.as_str()) {
                        assert!(payer.is_none(), "PAY: more than one payee address");
                        recipient = Some(address.to_owned());
                        let mut args = payer_args.clone();
                        args["to"] = serde_json::json!(address);
                        args["amount"] = serde_json::json!(amount as f64 / 1e8);
                        args["amount2"] = serde_json::json!(amount2 as f64 / 1e8);
                        args["cash_opening_atomic"] = serde_json::json!(cash_opening);
                        args["fee_atomic"] = serde_json::json!(usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC);
                        if recover_change { args["recover_change"] = serde_json::json!(true); }
                        if !site { args["wait_ms"] = serde_json::json!(900_000); }
                        payer = Some(UiProc::start(flow, &url0, &args).unwrap_or_else(|e| panic!("⛔ PAY: {e}")));
                    }
                }
                _ if v.get("ok").is_some() => v_payee = Some(v),
                _ => {}
            }
        }
        if let Some(ui) = payer.as_mut() {
            while let Ok(v) = ui.rx.try_recv() {
                match v.get("t").and_then(|x| x.as_str()) {
                    Some("emit") if v.get("step").is_some() => progress("sender", &v, sim.now_ms()),
                    Some("emit") => {
                        if let Some(phase) = v.get("website_payment") {
                            assert!(site && v_payer.is_none() && phase["ok"] == true && submitted == 1,
                                "PAY: the website must submit one reviewed transfer");
                            v_payer = Some(phase.clone());
                        }
                        if let Some(addr) = v.get("address").and_then(|a| a.as_str()) {
                            assert!(recipient.as_deref().is_some_and(|payee| payee != addr), "PAY: the wallets must have distinct addresses");
                            assert!(opening.is_empty(), "PAY: duplicate funding");
                            let credit = publish_wallet_credit(sim, from, addr, 3_000_000_000);
                            opening.insert(credit.cm);
                            published = Some(credit);
                        }
                    }
                    Some("core") => {
                        if matches!(v["cmd"].as_str(), Some("wallet_send" | "dapp_provider_transfer")) {
                            assert!(v["cmd"] == command, "PAY: unexpected source of the payment");
                            submitted += 1;
                        }
                        collect_payment_notes(&v, &mut payments);
                        receipts.extend(payments.keys().copied());
                    }
                    _ if v.get("ok").is_some() => {
                        assert!(!site, "PAY: the website exited before the peer confirmed its payment");
                        v_payer = Some(v);
                    }
                    _ => {}
                }
            }
        }
        for cm in &receipts {
            if !held.contains(cm) && sim.rt(to).node().holds_record_with_cm(cm) {
                held.insert(*cm);
            }
        }
        if require_payment_lock && active_lock.is_none() {
            active_lock = observe_payment_lock(sim, from, to, &receipts);
        }
        if require_payment_lock && v_payee.is_none() && receipts.len() == 1 && !receiver_held_lock {
            let receiver = sim.rt(to);
            receiver_held_lock = certifies_paid_output(&receipts, receiver.node().certs_held.values().map(|c| c.out0_cm));
            receiver_lock_before_fold = receiver_held_lock && held.is_empty();
        }
        // Sampling never advances the mesh or extends the driver's deadline.
        if sim.now_ms() >= sample_at || receipts.len() != prior.rows.len() || (v_payee.is_some() && v_payer.is_some()) {
            // Before the first debit, follow the funding note across the same
            // two nodes. Its removal after a spend would not establish loss.
            if !opening.is_empty() {
                compare_payment_views(sim, from, to, &opening, &mut funding_trace, "funding");
            }
            compare_payment_views(sim, from, to, &receipts, &mut prior, "payment");
            sample_at = sim.now_ms().saturating_add(10_000);
        }
        if v_payer.as_ref().is_some_and(|v| v["ok"] != true) || v_payee.as_ref().is_some_and(|v| v["ok"] != true) {
            break;
        }
        sim.run(500, 10_000);
        survivor = survivor.map(|old| payment_survivor(sim, Some(old)));
    }
    let v_payer = v_payer.unwrap_or_else(|| panic!("⛔ PAY: the payer's send flow did not finish"));
    assert_eq!(v_payer["ok"], serde_json::json!(true), "⛔ PAY: the payer's send flow failed");
    let v_payee = v_payee.unwrap_or_else(|| panic!("⛔ PAY: the payee's flow did not finish"));
    assert_eq!(v_payee["ok"], serde_json::json!(true), "⛔ PAY: the payee did not read the payment spendable then FINAL");
    assert!(opening.len() == 1 && opening.is_disjoint(&receipts) && receipts.len() == count,
        "PAY: one distinct receipt is required per payment, separate from wallet funding");
    assert_eq!(v_payer["debits_verified"].as_u64(), Some(count as u64), "PAY: unconfirmed sender debit or fee");
    if restored {
        assert!(submitted == 1 && v_payer["sent_after_restore"] == true,
            "RESTORE: the fresh install must submit its first payment exactly once");
    }
    assert_eq!(v_payee["credit_verified"], true, "PAY: the receiver must independently verify the final balance");
    if recover_change {
        assert!(cash_pairing_agrees(&payments, &v_payer["sender_pairing"]),
            "PAY: the payer history, fees and final change must reconcile to every paid note");
    }
    assert!(cash_pairing_agrees(&payments, &v_payee["cash_pairing"]),
        "PAY: the recipient must own the exact final unspent output of each debit");
    // Capture the original settlement as soon as both wallets finish.
    let submitted_opening = published.expect("PAY: missing funding publication");
    let conversions = PaymentConversions::snapshot(sim);
    let receipt = conversions.for_block(submitted_opening).expect("PAY: sealed opening absent from held submission");
    let read = |sim: &NetSim, party| PaymentClose {
        party,
        paid: payment_view(sim, party, &receipts),
        opening: payment_view(sim, party, &opening)[0],
        blocks: funding_blocks(sim, party, receipt),
    };
    let sender = read(sim, from);
    // Both maps are ordered by commitment. Snapshot the sender before recovery
    // so a later synchronization cannot repair a missing original payment.
    assert!(payments.values().all(|(_, p)| p.tx != submitted_opening.tx), "PAY: payment reused the funding transaction");
    // Freeze the wallet-to-block identity before recovery. Each peer must
    // independently supply the exact block, ordinal and final receipt below.
    for i in 0..sim.node_count() {
        sim.rt(i).payment_conversions = None;
    }
    let outputs: Vec<_> = payments.values().map(|(_, output)|
        conversions.for_block(*output).expect("PAY: sealed payment absent from held submission")).collect();
    let mut distinct = std::collections::BTreeSet::from([receipt.tx]);
    assert!(outputs.iter().all(|p| distinct.insert(p.tx)), "PAY: payment reused a block transaction");
    let transactions = |sim: &NetSim, party| outputs.iter()
        .map(|output| funding_blocks(sim, party, *output)).collect::<Vec<_>>();
    let sent = transactions(sim, from);
    let agrees = |other: &[FundingBlocks]| sent.len() == sender.paid.len() && other.len() == sent.len()
        && !sent.is_empty() && sent.iter().zip(other).zip(&sender.paid)
            .all(|((a, b), read)| read.stored && a.agrees(b, read.place));
    // Freeze the final change before a peer is allowed to catch up. The
    // independent copy must retain the same ordinal, bytes and settled row.
    let original_change = recover_change.then(|| {
        let last = if amount2 == 0 { amount } else { amount2 };
        assert!(amount != amount2 && payments.len() == count);
        let i = payments.values().position(|(units, _)| *units == last).expect("last payment");
        let block = &sent[i];
        let id = crate::hash::Hash32(*block.folded.keys().next().expect("payment block"));
        let change = sim.rt(from).node().with_full_block(&id, |b| split_change_output(b, outputs[i]))
            .flatten().expect("missing sealed change from the last transaction");
        assert!(!receipts.contains(&change.sealed.cm) && !opening.contains(&change.sealed.cm)
            && recovery_change_agrees(change.sealed, cash_opening, total, count, &v_payer["sender_pairing"]["change"]),
            "sender change differs from the last transaction after fees");
        (i, change)
    });
    let change_held = |s: &NetSim, party| original_change.is_some_and(|(i, change)|
        split_change_matches(s, party, change, &sent[i], sender.paid[i]));
    if recover_change {
        assert!(change_held(sim, from), "missing original settled change");
    }
    // Both wallets really do pay through the only survivor. Preserve the
    // result before a new peer is allowed to boot, then demand a separate
    // copy through normal synchronization before reporting any outcome.
    let observer = if from == to {
        assert!(sim.is_down(0) && sim.is_down(OUTAGE_PEER) && !sim.is_down(from),
            "ORIGIN-DARK: the origin and the observer must stay offline throughout the payment");
        assert!(receipts == held && sim.one_chain_between(from, to),
            "ORIGIN-DARK: the survivor must already hold the receipts and non-genesis history");
        let last = sender.settled_through().expect("ORIGIN-DARK: the original payment or opening was not settled");
        recover_outage_peer(sim, last);
        let recovered = read(sim, from);
        assert!(change_held(sim, from) && change_held(sim, OUTAGE_PEER),
            "ORIGIN-DARK: the original sender change must remain final on the survivor and the returning peer");
        assert!(agrees(&transactions(sim, from)), "ORIGIN-DARK: payment block changed during recovery");
        assert!(sender.paid == recovered.paid && sender.same_opening(&recovered),
            "ORIGIN-DARK: the survivor's settlement changed during peer recovery");
        OUTAGE_PEER
    } else {
        to
    };
    assert!(from != observer && !sim.is_down(from) && !sim.is_down(observer),
        "PAY: independent online nodes are required for confirmation");
    let peer = read(sim, observer);
    let same_chain = sim.wallet_history_between(sender.party, peer.party, "close");
    eprintln!("[payment-close] sim {} ms all_held {} one_chain {same_chain} matching {}/{}",
        sim.now_ms(), receipts == held, matching_receipts(&sender.paid, &peer.paid), receipts.len());
    let (a, b) = (&sender.blocks, &peer.blocks);
    let shared = a.folded.iter().filter(|(id, row)| b.folded.get(*id) == Some(*row)).count();
    eprintln!("[funding-blocks] exact/named/folded/parallel_pair sender {:?} receiver {:?} shared {shared}",
        a.counts(), b.counts());
    let funding = matching_receipts(&[sender.opening], &[peer.opening]);
    eprintln!("[funding-close] sim {} ms matching {funding}/{}", sim.now_ms(), opening.len());
    let observed = transactions(sim, observer);
    for (a, b) in sent.iter().zip(&observed) {
        eprintln!("[payment-blocks] exact/named/folded/parallel_pair sender {:?} receiver {:?} same_rows {}",
            a.counts(), b.counts(), a.folded == b.folded);
    }
    assert!(sender.confirmed_by(&peer, receipts == held, same_chain),
        "PAY: the independent peer must confirm the same unique settled payments and exact opening transaction, note and folded block");
    assert!(agrees(&observed),
        "PAY: both peers must fold the same block naming each sender transaction and holding its exact sealed recipient note");
    let required: Vec<_> = sent.iter().chain(std::iter::once(&sender.blocks))
        .flat_map(|blocks| blocks.folded.keys().copied().map(crate::hash::Hash32)).collect();
    assert!(required.len() == receipts.len() + 1 && sim.shared_final(&[from, observer], &required).is_some(),
        "PAY: both peers must include funding and every paid block in one shared final past");
    assert!(!funding_trace.changed_settlement && !prior.changed_settlement,
        "PAY: a settled opening or payment changed during the journey");
    if recover_change {
        assert!(change_held(sim, observer),
            "PAY: the independent observer must retain the sender's final change after every fee");
    }
    if let Some(before) = split {
        assert!(!sim.one_chain_between(0, 2) && !agrees(&transactions(sim, 2)),
            "the isolated observer must not already attest the payment");
        sim.heal(&[2]);
        let mut recovered = false;
        for _ in 0..360 {
            sim.run(500, 10_000);
            if split_payment_recovered(sim, before, &required, |party| {
                let current = read(sim, party);
                current.paid == sender.paid && sender.same_opening(&current) && agrees(&transactions(sim, party))
                    && change_held(sim, party)
            }) {
                recovered = true;
                break;
            }
        }
        assert!(recovered, "split recovery lost the funding or one of the two settled sends");
    }
    if require_payment_lock {
        assert_eq!(v_payee["first_final_by_lock"], true,
            "FIN-LOCK: the receiving wallet did not first report this exact payment final by certificate. Receiver held a matching certificate during the wait {receiver_held_lock}, before observing its record {receiver_lock_before_fold}");
        let checked = active_lock.or_else(|| observe_payment_lock(sim, from, observer, &receipts))
            .expect("FIN-LOCK: no active certificate observed for the payment");
        let (statement, change) = {
            let runtime = sim.rt(from);
            let certs = &runtime.node().certs_held;
            assert!(certifies_paid_output(&receipts, certs.values().map(|cert| cert.out0_cm)),
                "FIN-LOCK: expected one certificate naming the independently settled recipient output");
            let (key, cert) = certs.iter().find(|(_, cert)| receipts.contains(&cert.out0_cm)).expect("paid certificate");
            assert!(cert == &checked, "FIN-LOCK: held certificate changed before the wallet settled");
            (*key, cert.out1_cm)
        };
        let [output] = outputs.as_slice() else { panic!("FIN-LOCK: expected a single payment") };
        let [paid_block] = sent.as_slice() else { panic!("FIN-LOCK: missing payment block") };
        let id = crate::hash::Hash32(*paid_block.folded.keys().next().expect("folded payment"));
        for party in [from, observer] {
            let runtime = sim.rt(party);
            assert!(runtime.node().with_full_block(&id, |block| {
                folded_lock_matches(block, output.tx, statement, output.cm, change)
            }) == Some(true), "FIN-LOCK: held statement differs from the settled transaction");
        }
        // A paired change is stored in the block's pair lane. Check its
        // exact bytes, ordinal and unique settled place on both nodes via
        // the same reader as every other send. For ordinary change this
        // also checks the main record. The lock must name that very output.
        let (i, retained) = original_change.expect("FIN-LOCK: no independently verified change");
        assert!(i == 0 && retained.sealed.tx == output.tx && retained.sealed.cm == change
            && same_chain && paid_block.unique_at(sender.paid[i].place)
            && change_held(sim, from) && change_held(sim, observer),
            "FIN-LOCK: change is not settled with the original payment on both peers");
    }
    if restored {
        // Emit the registered feature step only after independent final settlement.
        eprintln!("[ui-step] {flow} wall {} s sim {} ms PASS restored install's first payment is broadcast with no slot wait",
            wall.elapsed().as_secs(), sim.now_ms());
    }
    // The driver checked the opening balances, wallet status, fee rule and exact final balances.
    // Only the mesh can attest that the peer saw those notes and agreed with the sender's chain.
    for fact in ["debit", "fees", "credit", "final"] {
        eprintln!("[ui-step] {flow} wall {} s sim {} ms PASS outcome {command} {fact}", wall.elapsed().as_secs(), sim.now_ms());
    }
    payer.expect("the verified payer process")
}

// Raw receipt bytes can remain in a peer's store when a re-fold rejects the payment.
// Read each node's current canonical ring separately, including when both wallets use
// the single surviving node. The read cannot ask either wallet about its counterparty.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiptPlace {
    Missing,
    Provisional,
    Repeated { different_records: bool, both_settled: bool },
    Settled(u64, crate::spend_frontier::Digest4, u64),
}

fn restart_places(paid: ReceiptPlace, change: ReceiptPlace) -> (&'static str, &'static str, bool) {
    let label = |place| match place {
        ReceiptPlace::Missing => "missing",
        ReceiptPlace::Provisional => "provisional",
        ReceiptPlace::Repeated { .. } => "repeated",
        ReceiptPlace::Settled(..) => "final",
    };
    (label(paid), label(change), matches!(paid, ReceiptPlace::Settled(..)) && paid == change)
}

#[test]
fn restart_reports_separate_output_decisions_without_accepting_partial_or_repeated_records() {
    let paid = ReceiptPlace::Settled(10, [8; 8], 21);
    assert_eq!(restart_places(paid, paid), ("final", "final", true));
    assert_eq!(restart_places(paid, ReceiptPlace::Missing), ("final", "missing", false));
    assert!(!restart_places(paid, ReceiptPlace::Settled(11, [8; 8], 21)).2);
    for p in [ReceiptPlace::Missing, ReceiptPlace::Provisional,
        ReceiptPlace::Repeated { different_records: false, both_settled: true }] {
        assert!(!restart_places(p, p).2);
        assert!(!restart_places(p, paid).2);
    }
}

fn receipt_place<'a>(
    cm: &[u8; 32],
    records: impl IntoIterator<Item = &'a crate::canon_chain::RecentRecord>,
    settled: u64,
) -> ReceiptPlace {
    let leaf = crate::spend_frontier::note_leaf_of(cm);
    let mut first = None;
    for (index, end, _, leaves, score) in records {
        for item in leaves.iter() {
            if *item != leaf { continue; }
            if let Some((prior, _, _)) = first {
                return ReceiptPlace::Repeated {
                    different_records: prior != *index,
                    both_settled: prior < settled && *index < settled,
                };
            }
            first = Some((*index, *end, *score));
        }
    }
    match first {
        None => ReceiptPlace::Missing,
        Some((i, end, score)) if i < settled => ReceiptPlace::Settled(i, end, score),
        Some(_) => ReceiptPlace::Provisional,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ReceiptRead {
    stored: bool,
    place: ReceiptPlace,
}

fn payment_view(sim: &NetSim, node: usize, receipts: &std::collections::BTreeSet<[u8; 32]>) -> Vec<ReceiptRead> {
    let rt = sim.rt(node);
    let node = rt.node();
    let ring = &node.canon_recent;
    let floor = ring.judge_floor();
    let settled = node.canon_settled_next();
    receipts.iter().map(|cm| ReceiptRead {
        stored: node.holds_record_with_cm(cm),
        place: receipt_place(cm, ring.records_from(floor, crate::canon_chain::CANON_RECENT_RECORDS), settled),
    }).collect()
}

fn matching_receipts(left: &[ReceiptRead], right: &[ReceiptRead]) -> usize {
    left.iter().zip(right).filter(|(a, b)| a == b && a.stored && matches!(a.place, ReceiptPlace::Settled(..))).count()
}

fn pay_peer_evidence(ever_held: bool, same_chain: bool, left: &[ReceiptRead], right: &[ReceiptRead]) -> bool {
    ever_held && same_chain && !left.is_empty() && left.len() == right.len()
        && matching_receipts(left, right) == left.len()
}

// Keep the previous sample in this fixture only. Identity stays in memory:
// a second receipt can sort before the first. Never match by vector position
// across two different sets. Neither the log nor this cache grants credit.
struct PaymentClose {
    party: usize,
    paid: Vec<ReceiptRead>,
    opening: ReceiptRead,
    blocks: FundingBlocks,
}

impl PaymentClose {
    fn confirmed_by(&self, peer: &Self, held: bool, same_chain: bool) -> bool {
        self.party != peer.party
            && pay_peer_evidence(held, same_chain, &self.paid, &peer.paid)
            && self.same_opening(peer)
    }

    fn same_opening(&self, other: &Self) -> bool {
        matching_receipts(&[self.opening], &[other.opening]) == 1
            && self.blocks.agrees(&other.blocks, self.opening.place)
    }

    // A joining peer can only attest a payment which was already settled
    // on the sole survivor. Never wait for a missing or provisional receipt.
    fn settled_through(&self) -> Option<u64> {
        if self.paid.is_empty() || !self.blocks.unique_at(self.opening.place) {
            return None;
        }
        self.paid.iter().chain(std::iter::once(&self.opening)).try_fold(0, |last, r| {
            match (r.stored, r.place) {
                (true, ReceiptPlace::Settled(i, _, _)) => Some(last.max(i)),
                _ => None,
            }
        })
    }
}

#[test]
fn payment_close_requires_a_different_node_even_during_an_outage() {
    let view = |party| {
        let mut blocks = FundingBlocks::default();
        blocks.folded.insert([1; 32], (7, 19));
        PaymentClose {
            party,
            paid: vec![ReceiptRead { stored: true, place: ReceiptPlace::Settled(8, [4; 8], 21) }],
            opening: ReceiptRead { stored: true, place: ReceiptPlace::Settled(4, [3; 8], 19) },
            blocks,
        }
    };
    let original = view(1);
    assert!(original.confirmed_by(&view(2), true, true));
    assert!(!original.confirmed_by(&view(1), true, true), "two reads of node 1 cannot establish peer agreement");
    assert_eq!(original.settled_through(), Some(8));
    assert!(!original.confirmed_by(&view(2), false, true));
    assert!(!original.confirmed_by(&view(2), true, false));
    let mut moved = view(2);
    moved.paid[0].place = ReceiptPlace::Settled(8, [7; 8], 21);
    assert!(!original.confirmed_by(&moved, true, true));
    let mut changed = view(2);
    changed.blocks.folded.clear();
    changed.blocks.folded.insert([2; 32], (7, 19));
    assert!(!original.confirmed_by(&changed, true, true));
    for place in [ReceiptPlace::Missing, ReceiptPlace::Provisional,
        ReceiptPlace::Repeated { different_records: true, both_settled: true }] {
        let mut incomplete = view(1);
        incomplete.paid[0].place = place;
        assert!(incomplete.settled_through().is_none());
        incomplete = view(1);
        incomplete.opening.place = place;
        assert!(incomplete.settled_through().is_none());
    }
    let mut no_record = view(1);
    no_record.opening.stored = false;
    assert!(no_record.settled_through().is_none());
    let mut missing_block = view(1);
    missing_block.blocks.folded.clear();
    assert!(missing_block.settled_through().is_none());
    let mut empty = view(1);
    empty.paid.clear();
    assert!(empty.settled_through().is_none());
}

#[derive(Default)]
struct PaymentTrace {
    first_settled: std::collections::BTreeMap<[u8; 32], [Option<ReceiptPlace>; 2]>,
    changed_settlement: bool,
    views: Option<(Vec<ReceiptRead>, Vec<ReceiptRead>)>,
    rows: std::collections::BTreeMap<[u8; 32], [Option<u64>; 2]>,
    rewinds: [u64; 2],
    settled: [u64; 2],
}

impl PaymentTrace {
    // Receipt ordering can change when the second payment is added. Retain
    // the first settled position by note and node, never by vector offset.
    fn observe(&mut self, cm: [u8; 32], side: usize, place: ReceiptPlace) {
        let first = self.first_settled.entry(cm).or_default();
        match place {
            ReceiptPlace::Settled(..) => {
                self.changed_settlement |= first.iter().flatten().any(|p| *p != place);
                first[side].get_or_insert(place);
            }
            ReceiptPlace::Repeated { both_settled, .. } => {
                // A pending second copy alone says nothing about loss of the first.
                self.changed_settlement |= both_settled;
            }
            ReceiptPlace::Missing | ReceiptPlace::Provisional => {
                self.changed_settlement |= first[side].is_some();
            }
        }
    }
}

#[test]
fn payment_history_keeps_the_first_settlement_across_lag_reordering_and_recovery() {
    let a = ReceiptPlace::Settled(4, [7; 8], 19);
    let b = ReceiptPlace::Settled(7, [6; 8], 21);
    let mut trace = PaymentTrace::default();
    trace.observe([2; 32], 0, a);
    trace.observe([2; 32], 1, ReceiptPlace::Provisional);
    trace.observe([1; 32], 1, b);
    trace.observe([2; 32], 1, a);
    trace.observe([1; 32], 0, b);
    assert!(!trace.changed_settlement);
    trace.observe([2; 32], 1, ReceiptPlace::Repeated { different_records: true, both_settled: true });
    trace.observe([2; 32], 1, a);
    assert!(trace.changed_settlement);
    for lost in [ReceiptPlace::Missing, ReceiptPlace::Provisional, b,
        ReceiptPlace::Settled(4, [7; 8], 20), ReceiptPlace::Settled(4, [8; 8], 19)] {
        let mut trace = PaymentTrace::default();
        trace.observe([2; 32], 0, a);
        trace.observe([2; 32], 0, lost);
        trace.observe([2; 32], 0, a);
        assert!(trace.changed_settlement);
    }
    let mut split = PaymentTrace::default();
    split.observe([2; 32], 0, a);
    split.observe([2; 32], 1, b);
    assert!(split.changed_settlement);
}

fn payment_differences(left: &[ReceiptRead], right: &[ReceiptRead]) -> [usize; 3] {
    let mut diff = [0; 3];
    for (a, b) in left.iter().zip(right) {
        if let (ReceiptPlace::Settled(i, x, s), ReceiptPlace::Settled(j, y, t)) = (a.place, b.place) {
            diff[0] += usize::from(i != j);
            diff[1] += usize::from(x != y);
            diff[2] += usize::from(s != t);
        }
    }
    diff
}

fn compare_payment_views(sim: &NetSim, from: usize, to: usize, receipts: &std::collections::BTreeSet<[u8; 32]>,
    previous: &mut PaymentTrace, label: &'static str) {
    // Never take both runtime locks together. The outage journey shares one node.
    let sides = [from, to];
    let rewinds = sides.map(|i| sim.rt(i).node().fold_reorgs_for_test());
    let settled = sides.map(|i| sim.rt(i).node().canon_settled_next());
    let fell = [0, 1].map(|i| settled[i] < previous.settled[i]);
    let moved = previous.rewinds != rewinds || fell.contains(&true);
    previous.rewinds = rewinds;
    previous.settled = settled;
    let read = |i| if receipts.is_empty() { Vec::new() } else { payment_view(sim, i, receipts) };
    let left = read(from);
    // During the single-survivor phase the two screens share this read.
    // Only the separately booted peer can supply the independent confirmation.
    let right = if from == to { left.clone() } else { read(to) };
    let was_changed = previous.changed_settlement;
    for ((cm, a), b) in receipts.iter().zip(&left).zip(&right) {
        previous.observe(*cm, 0, a.place);
        if from != to {
            previous.observe(*cm, 1, b.place);
        }
    }
    if !was_changed && previous.changed_settlement {
        eprintln!("[{label}-history] settled placement changed at sim {} ms", sim.now_ms());
    }
    let changed = !receipts.is_empty() && previous.views.as_ref().is_none_or(|(a, b)| a != &left || b != &right);
    if !changed && !moved { return; }
    let tips = sides.map(|i| sim.rt(i).node().selected_tip());
    let peer = [0, 1].map(|i| {
        let rt = sim.rt(sides[i]);
        let dag = rt.node().dag();
        let Some(id) = tips[1-i] else { return "no-tip" };
        if dag.get(&id).is_none() { return "unknown"; }
        if dag.finality_admits(&id) != 1 { return "finality"; }
        if dag.availability_admits(&id) != 1 { return "availability"; }
        if tips[i] == Some(id) { "same" } else { "other-admitted" }
    });
    let mut locations = [Vec::new(), Vec::new()];
    for cm in receipts {
        let rows = previous.rows.entry(*cm).or_default();
        for i in 0..2 {
            let (addr, state) = crate::node::tests::payment_record_trace(sim.rt(sides[i]).node(), cm, rows[i]);
            rows[i] = addr;
            locations[i].push(state);
        }
    }
    // No ordering link between payments in the two wallets.
    for side in &mut locations { side.sort_unstable(); }
    eprintln!("[{label}-chain] sim {} ms rewinds {rewinds:?} settled_fell {fell:?} peer_tip {peer:?} one_chain {} storage {locations:?} unequal_index_end_score {:?}",
        sim.now_ms(), sim.wallet_history_between(from, to, label), payment_differences(&left, &right));
    if !changed { return; }
    let totals = |reads: &[ReceiptRead]| {
        let mut result = [0usize; 4];
        for r in reads {
            result[0] += usize::from(r.stored);
            result[1] += usize::from(matches!(r.place, ReceiptPlace::Provisional));
            result[2] += usize::from(matches!(r.place, ReceiptPlace::Settled(..)));
            result[3] += usize::from(matches!(r.place, ReceiptPlace::Repeated { .. }));
        }
        result
    };
    // Count the first two occurrences per receipt. No note IDs, positions or amounts.
    let mut repeats = [0usize; 4];
    for read in left.iter().chain(right.iter().filter(|_| from != to)) {
        if let ReceiptPlace::Repeated { different_records, both_settled } = read.place {
            repeats[2 * usize::from(different_records) + usize::from(both_settled)] += 1;
        }
    }
    if repeats != [0; 4] {
        eprintln!("[{label}-repeats] same pending/settled, different pending/settled {repeats:?}");
    }
    let aligned = matching_receipts(&left, &right);
    eprintln!("[{label}-views] sim {} ms stored/provisional/settled/repeated sender {:?} receiver {:?} matching {aligned}/{}",
        sim.now_ms(), totals(&left), totals(&right), receipts.len());
    previous.views = Some((left, right));
}

#[test]
fn payment_record_trace_tracks_the_actual_strip_undo_and_eviction() {
    crate::node::tests::check_payment_record_undo();
}

#[test]
fn payment_requires_the_same_unique_settled_receipt_even_after_a_rewind() {
    use crate::spend_frontier::{leaf_to_cm_bytes, note_leaf_of};
    let cm = leaf_to_cm_bytes([3; 8]);
    let record = |index, end, copies| (index, [end; 8], std::sync::Arc::new(Vec::new()),
        std::sync::Arc::new(vec![note_leaf_of(&cm); copies]), 19);
    let read = |rows: &[crate::canon_chain::RecentRecord], top| ReceiptRead {
        stored: true, place: receipt_place(&cm, rows, top)
    };
    let good = read(&[record(4, 6, 1)], 5);
    assert!(pay_peer_evidence(true, true, &[good], &[good]));
    for (rows, settled, different_records, both_settled) in [
        (vec![record(4, 6, 2)], 5, false, true),
        (vec![record(3, 6, 1), record(4, 7, 1)], 4, true, false),
        (vec![record(3, 6, 1), record(4, 7, 1)], 5, true, true),
    ] {
        let repeated = read(&rows, settled);
        assert!(repeated.place == ReceiptPlace::Repeated { different_records, both_settled });
        assert_eq!(matching_receipts(&[repeated], &[repeated]), 0, "equal duplicates cannot prove funding");
    }
    let mut shifted = record(4, 6, 1);
    shifted.4 += 1;
    let score_only = read(&[shifted], 5);
    assert!(!pay_peer_evidence(true, true, &[good], &[score_only]));
    assert_eq!(payment_differences(&[good], &[score_only]), [0, 0, 1]);
    assert_eq!(payment_differences(&[good], &[read(&[record(3, 7, 1)], 5)]), [1, 1, 0]);
    assert_eq!(payment_differences(&[good], &[read(&[record(3, 7, 1)], 3)]), [0; 3]);
    assert!(!pay_peer_evidence(false, true, &[good], &[good]));
    assert!(!pay_peer_evidence(true, false, &[good], &[good]));
    for lost in [
        read(&[], 5), read(&[record(4, 6, 1)], 4), read(&[record(4, 7, 1)], 5),
        read(&[record(3, 6, 1)], 5), read(&[record(4, 6, 2)], 5),
        read(&[record(3, 6, 1), record(4, 6, 1)], 5), ReceiptRead { stored: false, ..good },
    ] {
        assert!(!pay_peer_evidence(true, true, &[good], &[lost]), "earlier possession masked a conflicting or missing receipt");
        assert!(!pay_peer_evidence(true, true, &[lost], &[good]));
        assert!(!pay_peer_evidence(true, true, &[good, lost], &[good, good]));
    }
    let empty = read(&[], 0);
    assert!(!pay_peer_evidence(true, true, &[empty], &[empty]));
    assert!(!pay_peer_evidence(true, true, &[], &[]));
    assert!(!pay_peer_evidence(true, true, &[good, good], &[good]));
}

type PaidNotes = std::collections::BTreeMap<[u8; 32], (u64, WalletFunding)>;

// The wallet generates the nonce after it reads its own final notes. Only
// this private test pipe sees the comparison. Neither node sees the amounts.
fn cash_pairing_agrees(payments: &PaidNotes, pairing: &serde_json::Value) -> bool {
    let Ok(nonce) = serde_json::from_value::<[u8; 32]>(pairing["nonce"].clone()) else { return false };
    let Ok(tag) = serde_json::from_value::<[u8; 32]>(pairing["tag"].clone()) else { return false };
    if nonce == [0; 32] || payments.is_empty() { return false; }
    let mut hash = blake3::Hasher::new_keyed(&nonce);
    hash.update(b"netsim-final-cash-v1");
    for (cm, (amount, _)) in payments {
        hash.update(cm);
        hash.update(&amount.to_le_bytes());
    }
    hash.finalize().as_bytes() == &tag
}

// Queued payments are polled. Re-reading an earlier send cannot satisfy the next one.
fn collect_payment_notes(core: &serde_json::Value, notes: &mut PaidNotes) {
    let mut add = |result: &serde_json::Value| {
        let Some(cm) = payment_note(result) else { return };
        let dollars = result["sent_usdm"].as_f64().expect("PAY: missing receipt amount");
        let units = (dollars * 1e8).round() as u64;
        assert!(units > 0 && units as f64 / 1e8 == dollars, "PAY: invalid receipt amount");
        let output = sealed_receipt(result["tx_hash"].as_str().unwrap_or_default(),
            result["recipient_note_hex"].as_str().unwrap_or_default())
            .filter(|p| p.cm == cm).expect("PAY: missing or mismatched sealed transaction receipt");
        if let Some((prior, published)) = notes.get(&cm) {
            assert!(*prior == units, "PAY: repoll changed the amount of an output");
            assert!(*published == output, "PAY: repoll changed the transaction or sealed output");
        } else {
            assert!(notes.values().all(|(_, p)| p.tx != output.tx), "PAY: distinct sends reused a transaction");
            notes.insert(cm, (units, output));
        }
    };
    if core["cmd"] == "wallet_queued_sends" {
        for entry in core["value"]["sends"].as_array().into_iter().flatten() {
            if entry["state"] == "sent" {
                add(&entry["result"]);
            }
        }
    } else if matches!(core["cmd"].as_str(), Some("wallet_send" | "dapp_provider_transfer")) {
        add(&core["value"]);
    }
}

#[test]
#[should_panic(expected = "repoll changed the transaction or sealed output")]
fn payment_repoll_must_preserve_transaction() {
    let mut notes = std::collections::BTreeMap::new();
    for id in ["22", "33"] {
        let core = serde_json::json!({"cmd":"wallet_send","value":{
            "recipient_cm":"12".repeat(32),"sent_usdm":3,"tx_hash":id.repeat(32),
            "recipient_note_hex":"12".repeat(crate::cover::PQ_NOTE_BYTES)
        }});
        collect_payment_notes(&core, &mut notes);
    }
}

#[test]
fn website_payment_needs_a_private_receipt_and_its_exact_peer_credit() {
    let mut notes = PaidNotes::new();
    let cmd = "dapp_provider_transfer";
    for status in ["settling", "pending"] {
        collect_payment_notes(&serde_json::json!({"cmd":cmd,"value":{"status":status}}), &mut notes);
        assert!(notes.is_empty());
    }
    let result = serde_json::json!({
        "recipient_cm":"12".repeat(32), "sent_usdm":1.25,
        "tx_hash":"56".repeat(32), "recipient_note_hex":"12".repeat(crate::cover::PQ_NOTE_BYTES)
    });
    collect_payment_notes(&serde_json::json!({"cmd":cmd,"value":result}), &mut notes);
    assert_eq!(notes.len(), 1);
    let pairing = |amount: u64| {
        let nonce = [9u8;32];
        let mut hash = blake3::Hasher::new_keyed(&nonce);
        hash.update(b"netsim-final-cash-v1").update(&[0x12;32]).update(&amount.to_le_bytes());
        serde_json::json!({"nonce":nonce,"tag":hash.finalize().as_bytes()})
    };
    assert!(cash_pairing_agrees(&notes,&pairing(125_000_000)));
    assert!(!cash_pairing_agrees(&notes,&pairing(125_000_001)));
}

#[test]
fn payment_note_count_ignores_repolls_unsent_and_unrelated_answers() {
    let mut notes = std::collections::BTreeMap::new();
    let one = serde_json::json!({ "recipient_cm": "12".repeat(32), "sent_usdm": 3,
        "tx_hash":"56".repeat(32), "recipient_note_hex":"12".repeat(crate::cover::PQ_NOTE_BYTES) });
    let two = serde_json::json!({ "recipient_cm": "34".repeat(32), "sent_usdm": 5,
        "tx_hash":"78".repeat(32), "recipient_note_hex":"34".repeat(crate::cover::PQ_NOTE_BYTES) });
    let row = |state: &str| serde_json::json!({ "cmd": "wallet_queued_sends", "value": { "sends": [
        { "state": "sent", "result": one }, { "state": state, "result": two }
    ] } });
    collect_payment_notes(&serde_json::json!({"cmd":"wallet_balance", "value":one}), &mut notes);
    assert!(notes.is_empty());
    collect_payment_notes(&serde_json::json!({"cmd":"wallet_send", "value":one}), &mut notes);
    for state in ["sending", "failed", "interrupted"] {
        collect_payment_notes(&row(state), &mut notes);
        assert_eq!(notes.len(), 1);
    }
    collect_payment_notes(&row("sent"), &mut notes);
    assert_eq!(notes.len(), 2);
    let nonce = [8u8; 32];
    let mut h = blake3::Hasher::new_keyed(&nonce);
    h.update(b"netsim-final-cash-v1").update(&[0x12;32]).update(&300000000u64.to_le_bytes())
        .update(&[0x34;32]).update(&500000000u64.to_le_bytes());
    let proof = serde_json::json!({"nonce":nonce,"tag":h.finalize().as_bytes()});
    assert!(cash_pairing_agrees(&notes, &proof));
    assert!(!cash_pairing_agrees(&notes, &serde_json::Value::Null));
    notes.get_mut(&[0x12;32]).unwrap().0 = 500000000;
    notes.get_mut(&[0x34;32]).unwrap().0 = 300000000;
    assert!(!cash_pairing_agrees(&notes, &proof));
}

/// Run one live UI flow to its end while the mesh keeps running; `on_emit` handles each live event (e.g. fund an address).
/// Returns `(verdict, every core answer)`. Panics (never skips) when the flow does not finish within `wall_s`.
fn run_ui(sim: &mut NetSim, flow: &str, node: usize, args: serde_json::Value, wall_s: u64, on_emit: impl FnMut(&mut NetSim, &serde_json::Value)) -> (serde_json::Value, Vec<serde_json::Value>) {
    run_ui_ticking(sim, flow, node, args, wall_s, on_emit, |_| {})
}

/// [`run_ui`] with `on_tick` run once a pass of the loop as well, beside the mesh's own step: what the world outside the chain does
/// on its own while the flow runs (foreign chains mining, an operator funding a custodian's gas account).
fn run_ui_ticking(
    sim: &mut NetSim,
    flow: &str,
    node: usize,
    args: serde_json::Value,
    wall_s: u64,
    on_emit: impl FnMut(&mut NetSim, &serde_json::Value),
    on_tick: impl FnMut(&mut NetSim),
) -> (serde_json::Value, Vec<serde_json::Value>) {
    let url = sim.serve_rpc(node);
    let ui = UiProc::start(flow, &url, &args).unwrap_or_else(|e| panic!("⛔ R7 layer 2 ({flow}): {e}"));
    drive_started_ui(sim, flow, ui, wall_s, on_emit, on_tick)
}

fn drive_started_ui(
    sim: &mut NetSim,
    flow: &str,
    mut ui: UiProc,
    wall_s: u64,
    mut on_emit: impl FnMut(&mut NetSim, &serde_json::Value),
    mut on_tick: impl FnMut(&mut NetSim),
) -> (serde_json::Value, Vec<serde_json::Value>) {
    let (mut verdict, mut core) = (None::<serde_json::Value>, Vec::new());
    let wall = std::time::Instant::now();
    let mut last_speed = 0u64;
    let pace = sim_pace_start(sim);
    while wall.elapsed().as_secs() < wall_s {
        while let Ok(v) = ui.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                // each step the moment the page decides it, and the names of every other live event (never their values: an emit
                // may carry the recovery phrase), with the wall and simulated time — so a run past its bound shows where it stood
                Some("emit") if v.get("step").is_some() => {
                    let s = &v["step"];
                    let detail: String = s["detail"].as_str().unwrap_or("").chars().take(160).collect();
                    eprintln!("[ui-step] {flow} wall {} s sim {} ms {} {} — {detail}", wall.elapsed().as_secs(), sim.now_ms(), if s["ok"] == true { "PASS" } else { "FAIL" }, s["name"].as_str().unwrap_or(""));
                }
                Some("emit") => {
                    let keys: Vec<&str> = v.as_object().map(|o| o.keys().map(String::as_str).filter(|k| *k != "t").collect()).unwrap_or_default();
                    eprintln!("[ui-emit] {flow} wall {} s sim {} ms: {}", wall.elapsed().as_secs(), sim.now_ms(), keys.join(","));
                    on_emit(sim, &v);
                }
                Some("core") => core.push(v),
                _ if v.get("ok").is_some() => verdict = Some(v),
                _ => {}
            }
        }
        if ui.exited() && verdict.is_some() {
            break;
        }
        sim.run(500, 10_000);
        sim_pace(&pace, sim);
        on_tick(sim);
        // COIN-SWAPS-PROOF-SPEED (lane speed5-tests, 2026-12-10): the simulator's own pace every 20 s of wall (sim seconds per wall
        // second, the critical path's phases, the memos' hit counts), so a run ended at the ceiling still says where its wall went.
        // MEASURED why: ui-live-coin-swaps on 368c2a0c6 ended at 124 s with no speed line (it prints only when a run finishes).
        let s = wall.elapsed().as_secs();
        if s / 20 != last_speed / 20 {
            last_speed = s;
            eprintln!("[ui-speed] {flow} wall {s} s sim {} ms: {}", sim.now_ms(), crate::harness::netsim::speed_line());
            // ⭐ A-F318 S-NODE-AGREE: what each node's links carried TO it, fresh vs duplicate per lane (the inbound census,
            // PERF TIER P10), so a run whose nodes fell behind says which lane filled the link. MEASURED why (12-11, Earn on
            // bafdf21e7): n1 fell 24 blocks behind 6 times with gossip arriving 17-40 s late, and no line said which bytes the
            // link was carrying.
            for i in 0..sim.node_count() {
                let (bytes, bodies) = sim.inbound(i);
                let kinds: Vec<String> = crate::harness::netsim::RX_LABELS
                    .iter()
                    .zip(bytes.iter().zip(bodies.iter()))
                    .filter(|(_, (b, _))| **b > 0)
                    .map(|(l, (b, n))| format!("{l} {} KB/{n}", b / 1024))
                    .collect();
                eprintln!("[ui-rx] {flow} n{i} sim {} ms: {}", sim.now_ms(), kinds.join(" · "));
            }
            // and what the record/DA/sync pages are, by page tag (every node summed), largest first
            let mut other: Vec<(String, u64)> = sim.inbound_other().into_iter().collect();
            other.sort_by(|a, b| b.1.cmp(&a.1));
            let top: Vec<String> = other.iter().take(8).map(|(k, v)| format!("{k} {} KB", v / 1024)).collect();
            eprintln!("[ui-rx-pages] {flow} sim {} ms: {}", sim.now_ms(), top.join(" · "));
        }
    }
    (verdict.unwrap_or_else(|| panic!("⛔ R7 layer 2: the {flow} flow did not finish within {wall_s} s of wall")), core)
}

// The reader owns the channel's only sender. A disconnected channel has
// already delivered every buffered message. No mesh step can revive it.
fn payment_message(rx: &mpsc::Receiver<serde_json::Value>, done: bool, side: &str) -> Option<serde_json::Value> {
    match rx.try_recv() {
        Ok(message) => Some(message),
        Err(mpsc::TryRecvError::Empty) => None,
        Err(mpsc::TryRecvError::Disconnected) if done => None,
        Err(mpsc::TryRecvError::Disconnected) => panic!("PAY: {side} closed without a payment verdict"),
    }
}

// Each peer has three independent installations. Keep their masks alive
// across refreshes. A present -> absent transition is deliberately pending
// on its first poll. Never replace a terminal contradiction with a later read.
fn restored_cash_row(
    sim: &mut NetSim, wallets: [&super::real_node_journey::wallet::RealWallet; 3],
) -> [serde_json::Value; 3] {
    let mut sessions = wallets.map(|w| w.session(90).expect("fresh wallet session"));
    let mut confirmed = None;
    for _ in 0..60 {
        let balances = std::thread::scope(|scope| {
            let reads = sessions.each_mut().map(|wallet| scope.spawn(move || {
                let mut read = |op| {
                    let reply = wallet.ask(op, op).expect("restore process exited or timed out");
                    harness_op(&[reply], op).unwrap_or_else(|_| panic!("restore read failed on {op}"))
                };
                read("refresh");
                read("balance")
            }));
            while reads.iter().any(|job| !job.is_finished()) {
                sim.run(500, 10_000);
            }
            reads.map(|job| job.join().expect("restore read thread"))
        });
        let totals = balances.each_ref().map(|b| b["atomic"].as_u64());
        if balances.iter().zip(totals).all(|(b, n)| n.is_some_and(|n| exact_final_cash(b, n))) {
            if let Some(previous) = confirmed {
                assert!(previous == totals, "a verified final balance changed across reads");
                return balances;
            }
            confirmed = Some(totals);
        } else {
            assert!(confirmed.is_none(), "a verified final balance became unavailable");
        }
        sim.run(500, 10_000);
    }
    panic!("restore never returned two independent complete final reads");
}

// Independent, exact final reads in the order payer, first payee, second
// payee. A missing answer must never become the loser's zero balance.
fn cash_choice(rows: &[[serde_json::Value; 3]; 2], opening: u64, amount: u64, fee: u64) -> Option<usize> {
    let change = opening.checked_sub(amount)?.checked_sub(fee)?;
    if fee == 0 || amount == 0 { return None; }
    (0..2).find(|&winner| rows.iter().all(|row| {
        exact_final_cash(&row[0], change) && exact_final_cash(&row[1 + winner], amount)
            && exact_final_cash(&row[2 - winner], 0)
    }))
}

fn cash_choice_screens(replies: &[Option<serde_json::Value>; 2], winner: usize) -> bool {
    if winner > 1 { return false; }
    let (Some(paid), Some(unpaid)) = (&replies[winner], &replies[1-winner]) else { return false };
    paid["ok"] == true && paid["sent_after_restore"] == true && paid["debits_verified"] == 1
        && unpaid["ok"] == false && unpaid["debits_verified"] == 0 && unpaid["conflict_verified"] == true
        && unpaid["sent_after_restore"] == true && unpaid["steps"].as_array().is_some_and(|steps| {
            let mut failed = steps.iter().filter(|step| step["ok"] != true);
            failed.next().is_some_and(|s| s["name"] == "the restored sender verifies the debit, fee and final spendable change")
                && failed.next().is_none()
        })
}

#[test]
fn cash_choice_needs_the_same_winner_and_no_phantom_balance() {
    let value = |n: u64| serde_json::json!({"balance_verified":true,"verdict":"verified","atomic":n,
        "final_atomic":n,"pending_atomic":0,"settling_atomic":0,"confirming_atomic":0,"pending_change_atomic":0});
    let first = [value(69),value(30),value(0)];
    let second = [value(69),value(0),value(30)];
    let good = [first.clone(),first.clone()];
    assert_eq!(cash_choice(&good,100,30,1),Some(0));
    let mut interrupted = good.clone();
    interrupted[1][0] = value(0);
    interrupted[1][0]["pending_atomic"] = serde_json::json!(100);
    assert!(cash_choice(&interrupted,100,30,1).is_none());
    assert_eq!(cash_choice(&[second.clone(),second.clone()],100,30,1),Some(1));
    assert!(cash_choice(&[first,second],100,30,1).is_none());
    let paid = Some(serde_json::json!({"ok":true,"sent_after_restore":true,"debits_verified":1}));
    let timeout = Some(serde_json::json!({"ok":false,"debits_verified":0}));
    assert!(!cash_choice_screens(&[paid.clone(),timeout],0));
    let refused = Some(serde_json::json!({"ok":false,"debits_verified":0,"conflict_verified":true,
        "sent_after_restore":true,"steps":[{"ok":false,"name":"the restored sender verifies the debit, fee and final spendable change"}]}));
    assert!(cash_choice_screens(&[paid.clone(),refused.clone()],0));
    assert!(!cash_choice_screens(&[paid.clone(),paid.clone()],0));
    assert!(!cash_choice_screens(&[paid.clone(),None],0));
    assert!(!cash_choice_screens(&[paid,refused],1));
    for peer in 0..2 {
        for (slot, bad) in [(0,value(70)),(1,value(29)),(2,value(30)),(2,serde_json::Value::Null)] {
            let mut changed = good.clone();
            changed[peer][slot] = bad;
            assert!(cash_choice(&changed,100,30,1).is_none());
        }
        let mut pending = good.clone();
        pending[peer][2]["atomic"] = serde_json::json!(30);
        pending[peer][2]["settling_atomic"] = serde_json::json!(30);
        assert!(cash_choice(&pending,100,30,1).is_none());
    }
}

// This scope owns only the two synthetic NetSim page processes, including
// cleanup on a failed assertion or an early simulator deadline.
struct CashPages([UiProc; 2]);
impl Drop for CashPages {
    fn drop(&mut self) {
        for ui in &mut self.0 {
            if !ui.exited() { let _ = ui.child.kill(); }
            let _ = ui.child.wait();
        }
    }
}

// Keep a first settled position per peer, across both the initial fold and
// the subsequent wallet rescans. A final credit may never switch payees.
fn cash_places(sim: &NetSim, outputs: &[WalletFunding; 2], trace: &mut PaymentTrace) -> Option<usize> {
    let mut winner = None;
    let mut complete = true;
    for (i, note) in outputs.iter().enumerate() {
        let notes = std::collections::BTreeSet::from([note.cm]);
        let views = [payment_view(sim, 0, &notes), payment_view(sim, 1, &notes)];
        for (peer, reads) in views.iter().enumerate() {
            assert_eq!(reads.len(), 1, "missing peer observation");
            trace.observe(note.cm, peer, reads[0].place);
            if matches!(reads[0].place, ReceiptPlace::Settled(..)) {
                assert!(winner.is_none() || winner == Some(i), "both payees received final funds");
                winner = Some(i);
            }
        }
        complete &= matching_receipts(&views[0], &views[1]) == 1
            || views.iter().all(|v| v[0].place == ReceiptPlace::Missing && !v[0].stored);
    }
    assert!(!trace.changed_settlement, "a settled payment moved or disappeared");
    winner.filter(|_| complete)
}

// Three independent local schedules. Only the disposable credit created
// by this test is present on the two installs. Each screen uses live_restore.
// Both independent requests must be ready before either submission proceeds.
#[test]
fn sim_ui_two_installs_one_credit_settles_once_on_both_peers() { two_install_round(0); }

#[test]
fn sim_ui_two_installs_reverse_release() { two_install_round(1); }

#[test]
fn sim_ui_two_installs_third_schedule() { two_install_round(2); }

// The same three independent schedules are separate compiled tests. Every
// one must have its own receipt in the single double-spend verdict.
fn two_install_round(round: u64) {
    const AMOUNT: u64 = 250_000_000;
    let fee = usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    let wall = std::time::Instant::now();
    {
        let mut sim = NetSim::testnet(2, Physics::from_env(), 73 + round).with_band_double().with_measured_final_step().boot_from_disk();
        assert!(sim.run_until_one_chain(0, 1), "the two local peers must agree before funding");
        PaymentConversions::begin(&sim);
        let mut funded = None;
        let (screen, _) = run_ui(&mut sim, "live_fund_report", 0, serde_json::json!({"wait_ms":90_000}), 90, |s,event| {
            let addr = event["address"].as_str().expect("opening address");
            let words = event["phrase"].as_str().expect("disposable test wallet");
            assert!(funded.is_none() && words.split_whitespace().count() == 24);
            funded = Some((addr.to_owned(), words.to_owned(), publish_wallet_credit(s, 0, addr, RESTORE_OPENING)));
        });
        assert!(screen["ok"] == true, "opening wallet did not complete");
        let (address, phrase, credit) = funded.expect("one opening credit");
        let receivers = [feature_wallet(&mut sim, 0, "choice_a"), feature_wallet(&mut sim, 1, "choice_b")];
        assert!(receivers[0].address != receivers[1].address);
        let urls = [sim.serve_rpc(0), sim.serve_rpc(1)];
        let wires = urls.each_ref().map(|url| {
            assert!(url.starts_with("http://127.0.0.1:"), "local simulator only");
            HoldProxy::start(url, "/submit_pq_tx")
        });
        let pages = CashPages(std::array::from_fn(|i| {
            UiProc::start("live_restore", &wires[i].url, &serde_json::json!({
                "address":address, "phrase":phrase, "opening_atomic":RESTORE_OPENING, "independent_installs":true,
                "amount":2.5, "fee_atomic":fee, "to":receivers[i].address, "wait_ms":90_000
            })).expect("start local wallet page")
        }));
        let pace = sim_pace_start(&sim);
        let mut gates = [None, None];
        let mut replies = [None, None];
        let mut notes = [PaidNotes::new(), PaidNotes::new()];
        let advance = |s: &mut NetSim| {
            assert!(wall.elapsed().as_secs() < 90, "cash concurrency deadline");
            s.run(500, 10_000);
            sim_pace(&pace, s);
        };
        while gates.iter().any(Option::is_none) {
            for i in 0..2 {
                while let Some(msg) = payment_message(&pages.0[i].rx, false, "local restore") {
                    if msg["t"] == "core" { collect_payment_notes(&msg, &mut notes[i]); }
                    assert!(msg.get("ok").is_none() || msg["t"] == "core", "install finished before both payments were ready");
                }
                if gates[i].is_none() { gates[i] = wires[i].rx.try_recv().ok(); }
            }
            if gates.iter().any(Option::is_none) { advance(&mut sim); }
        }
        let held = gates.map(Option::unwrap);
        let requests = held.each_ref().map(|(body,_)| crate::rpc_http::pq_tx_from_submit_body(body).ok().expect("native payment"));
        let inputs = requests.each_ref().map(|tx| crate::node::Node::spend_tuple_of(tx).expect("payment statement"));
        assert!(inputs[0].nullifier == inputs[1].nullifier && requests[0].id != requests[1].id,
            "two distinct payments must reference the same input");
        let outputs = requests.each_ref().map(|tx| {
            let bytes = tx.output_units().expect("payment outputs")[0];
            assert_eq!(bytes.len(), crate::cover::PQ_NOTE_BYTES);
            WalletFunding {cm:bytes[..32].try_into().unwrap(), digest:crate::hash::Hash32::hash(bytes), tx:tx.id}
        });
        assert!(outputs[0].cm != outputs[1].cm && outputs.iter().all(|o| o.cm != credit.cm));
        eprintln!("[two-installs] same change commitment: {}", inputs[0].out1_cm == inputs[1].out1_cm);
        let mut trace = PaymentTrace::default();
        let seq = |s: &NetSim, i| s.rt(i).node().served_seq();
        let before = seq(&sim, 0).max(seq(&sim, 1));
        for i in [0, 1] {
            let side = i ^ (round as usize & 1);
            wires[side].stop_holding();
            held[side].1.send(()).expect("both local submissions still waiting");
        }
        eprintln!("[two-installs] both submissions released after {} ms", wall.elapsed().as_millis());
        let winner = loop {
            for i in 0..2 {
                while let Some(msg) = payment_message(&pages.0[i].rx, replies[i].is_some(), "local install") {
                    if msg["t"] == "core" { collect_payment_notes(&msg, &mut notes[i]); }
                    else if msg.get("ok").is_some() {
                        eprintln!("[two-installs] round {round} side {i} confirmed={} conflict={}",
                            msg["debits_verified"] == 1, msg["conflict_verified"] == true);
                        replies[i] = Some(msg);
                    }
                }
            }
            let choice = cash_places(&sim, &outputs, &mut trace);
            if let Some(i) = choice {
                if replies.iter().all(Option::is_some) && (0..2).all(|p| seq(&sim,p) >= before + 16) {
                    break i;
                }
            }
            advance(&mut sim);
        };
        assert!(cash_choice_screens(&replies, winner), "only the actual winner may show confirmed payment");
        assert!(notes[winner].len() == 1 && notes[winner].get(&outputs[winner].cm) == Some(&(AMOUNT, outputs[winner])));
        let paired = [credit, outputs[winner]];
        assert!(saved_wallets_settled(&sim, &paired), "opening and winning transfer must share final history");
        let mut rows = Vec::new();
        for peer in 0..2 {
            let role = |kind| format!("cash_{round}_{peer}_{kind}");
            let payer = ui_wallet_on_node(&role(0), &phrase, &address, &urls[peer]);
            let a = receivers[0].restored_elsewhere_for_test(&role(1), &urls[peer]).expect("first receiver view");
            let b = receivers[1].restored_elsewhere_for_test(&role(2), &urls[peer]).expect("second receiver view");
            let balances = restored_cash_row(&mut sim, [&payer, &a, &b]);
            assert!(balances.iter().all(|b| b["balance_verified"] == true), "restore must independently verify all three balances");
            rows.push(balances);
            assert_eq!(cash_places(&sim, &outputs, &mut trace), Some(winner));
        }
        let both = rows.try_into().ok().expect("two independent sets of balances");
        assert_eq!(cash_choice(&both, RESTORE_OPENING, AMOUNT, fee), Some(winner), "peer and wallet outcomes differ");
        assert!(saved_wallets_settled(&sim, &paired), "settlement changed during restore");
    }
}

// One device, two separate wallets. Both peers independently find the
// exact sealed credits and their single folded placements. Only the page
// knows which local wallet is open. No saved identifier leaves the page.
fn saved_wallets_settled(sim: &NetSim, credits: &[WalletFunding]) -> bool {
    let [a, b] = credits else { return false };
    if a.cm == b.cm || a.tx == b.tx || a.digest == b.digest
        || sim.is_down(0) || sim.is_down(1) || !sim.one_chain_between(0, 1) {
        return false;
    }
    let mut required = std::collections::BTreeSet::new();
    let conversions = PaymentConversions::snapshot(sim);
    let mut transactions = std::collections::BTreeSet::new();
    for &original in credits {
        let Some(credit) = conversions.for_block(original) else { return false };
        if !transactions.insert(credit.tx) { return false; }
        let notes = std::collections::BTreeSet::from([credit.cm]);
        let left = payment_view(sim, 0, &notes);
        let right = payment_view(sim, 1, &notes);
        if left.len() != 1 || right.len() != 1 || matching_receipts(&left, &right) != 1 {
            return false;
        }
        let origin = funding_blocks(sim, 0, credit);
        let peer = funding_blocks(sim, 1, credit);
        if !origin.agrees(&peer, left[0].place) {
            return false;
        }
        required.extend(origin.folded.keys().copied());
    }
    // Two distinct credits may be carried by one payment block.
    let blocks: Vec<_> = required.into_iter().map(crate::hash::Hash32).collect();
    !blocks.is_empty() && sim.shared_final(&[0, 1], &blocks).is_some()
}

#[test]
fn sim_ui_many_seeds_switching_preserves_both_exact_final_balances() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 37).with_band_double().with_measured_final_step().boot_from_disk();
    assert!(sim.run_until_one_chain(0, 1), "both peers must be on one chain");
    PaymentConversions::begin(&sim);
    let mut credits = Vec::new();
    let mut recipients = Vec::<String>::new();
    // Two funding scans plus two switches. Both wallets appeared at 87 s under load.
    // Budget the entire journey separately from the per-action deadline.
    let (screen, _) = run_ui(&mut sim, "live_many_seeds", 0, serde_json::json!({"wait_ms": 90_000}), 300, |sim, event| {
        let (key, amount) = match credits.len() {
            0 => ("address", 3_000_000_000),
            1 => ("second_address", 500_000_000),
            _ => panic!("unexpected third funding request"),
        };
        let addr = event[key].as_str().expect("missing wallet address in funding order");
        assert!(!addr.trim().is_empty() && !recipients.iter().any(|prior| prior == addr), "invalid or repeated recipient");
        recipients.push(addr.to_owned());
        credits.push(publish_wallet_credit(sim, 0, addr, amount));
    });
    assert!(screen["ok"] == true && screen["switched_final"] == true, "the wallet did not switch, verify and lock");
    assert!(recipients.len() == 2 && screen["address"].as_str() == Some(recipients[0].as_str())
        && screen["second"].as_str() == Some(recipients[1].as_str()), "funded wallets differ from the reported pair");
    assert!(saved_wallets_settled(&sim, &credits), "both independent peers must confirm both credits in their shared final past");
}

/// ⭐⭐ R7 F2 — RESTORE FROM THE 24 WORDS: BALANCE AND HISTORY COME BACK. A new wallet in the shipped UI shows its 24 words
/// and is funded through node 0; a FRESH install (another process, empty data) restores those words: home opens in under
/// 1 s, rotates the paid address and recovers the original credit and history on node 1.
/// That fresh wallet spends 1 USDm to a different wallet on node 0 through common finality.
#[test]
fn sim_ui_restore_from_the_24_words_brings_back_the_balance_and_the_history() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 13).with_band_double().with_measured_final_step().boot_from_disk(); // the doubles every UI flow runs (their contract tests hold them to the provers)
    assert!(sim.run_until_one_chain(0, 1), "PRECONDITION: one chain");
    PaymentConversions::begin(&sim);
    let mut reported: Option<(String, String, WalletFunding)> = None;
    let (v1, _) = run_ui(&mut sim, "live_fund_report", 0, serde_json::json!({ "wait_ms": 900_000 }), 1_500, |sim, v| {
        if let (Some(addr), Some(phrase)) = (v.get("address").and_then(|a| a.as_str()), v.get("phrase").and_then(|p| p.as_str())) {
            assert!(reported.is_none(), "RESTORE: duplicate funding request");
            let funding = publish_wallet_credit(sim, 0, addr, RESTORE_OPENING);
            reported = Some((addr.to_string(), phrase.to_string(), funding));
        }
    });
    assert_eq!(v1["ok"], serde_json::json!(true), "⛔ R7 F2: the funding flow failed");
    let (address, phrase, funding) = reported.expect("the flow reported its address and words");
    pay_with_payee(&mut sim, PaymentNodes::Restored { address, phrase, funding },
        "live_restore", 100_000_000, 0, serde_json::json!({}));
}

/// The BTC price every simulated validator quotes in these flows ($60,000: one satoshi is 60,000 USDm atomic).
const SIM_BTC_PRICE: u128 = 60_000 * crate::liquidation::PRICE_SCALE;

/// The simulated price relays (§21): each serves its own network's body at the simulation's prices ($60,000 per BTC, $150 per
/// XMR), stamped with the simulated clock — what Bisq's and Haveno's pricenodes serve, read by the production parser.
fn sim_relay(i: usize, now_ms: u64) -> Option<Vec<u8>> {
    Some(crate::price_relay::sim_body(i, (SIM_BTC_PRICE / crate::liquidation::PRICE_SCALE) as f64, 150.0, now_ms))
}

/// Synthetic exchange wire formats. The runtime asks each configured network
/// separately. No precomputed mark or live exchange connection enters NetSim.
fn sim_exchange(network: crate::price_relay::Network) -> Option<Vec<u8>> {
    use crate::price_relay::Network;
    use serde_json::json;
    let rates = [("BTC", 60_000.0), ("XMR", 150.0), ("ETH", 3_000.0), ("SOL", 125.0), ("ZEC", 75.0)];
    let body = match network {
        Network::Kraken => {
            let mut result = json!({});
            for (coin, usd) in rates {
                let key = if coin == "BTC" { "XBT" } else { coin };
                result[format!("{key}USD")] = json!({"c":[usd.to_string()]});
            }
            json!({"error":[], "result":result})
        }
        Network::Coinbase => {
            let mut inverse = json!({});
            for (coin, usd) in rates {
                inverse[coin] = json!((1.0 / usd).to_string());
            }
            json!({"data":{"currency":"USD", "rates":inverse}})
        }
        Network::Bitfinex => serde_json::Value::Array(rates.into_iter()
            .map(|(coin, usd)| json!([format!("t{coin}USD"),0,0,0,0,0,0,usd])).collect()),
        Network::Gemini => serde_json::Value::Array(rates.into_iter()
            .map(|(coin, usd)| json!({"pair":format!("{coin}USD"), "price":usd.to_string()})).collect()),
        Network::Bisq | Network::Haveno | Network::Mempool => return None,
    };
    serde_json::to_vec(&body).ok()
}

/// Each simulated validator's price source: the simulated relays, sampled and read as a real validator samples the onion relays.
fn price_source(sim: &mut NetSim) {
    for i in 0..2 {
        sim.rt(i).set_sim_relays(sim_relay, sim_exchange);
    }
}

/// PRECONDITION for a priced flow: the chain has published its Bitcoin mark (the wallet's quote reads the chain's mark, never a
/// third party, so a flow driven before it shows "unavailable" and opens no confirmation).
fn bitcoin_priced(sim: &mut NetSim) {
    let mut t = 0u64;
    while (0..2).any(|i| sim.rt(i).node().price_mark_for(crate::peg::NATIVE_PEG_ASSET_ID).is_none()) && t < 900_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::NATIVE_PEG_ASSET_ID).is_some()), "PRECONDITION: both nodes hold the chain's Bitcoin mark");
}

/// The simulator's one-seat launch (`NetSim::sim_launch_dir`): node 0 holds the founding seat and its SAT custody weight from
/// block 1, as every rig and the live testnet launch (user 2026-12-06: "one bond at launch … the bridge is instantly active").
fn sim_launch() -> std::path::PathBuf {
    NetSim::sim_launch_dir().expect("the simulator's one-seat launch is made by the node's own launch command")
}

// Read both ledgers without advancing the mesh. Node 1 may provision
// a new validator identity during its first bond.
fn launch_positions(sim: &NetSim, founder: [u8; 32], before: Option<u128>) -> Option<u128> {
    if sim.is_down(0) || sim.is_down(1) || sim.rt(0).node().own_validator_id()? != founder { return None; }
    let current = sim.rt(1).node().own_validator_id()?;
    if current == founder { return None; }
    let seats = crate::defi_launch::genesis_seats();
    let views = [0, 1].map(|i| {
        let rt = sim.rt(i);
        let validators = rt.node().validators();
        let bonded = validators.bonded_ids();
        let original = seats.iter().filter(|(id, _, _, _)| bonded.contains(id)).count();
        (original, validators.bond_of(&founder), validators.bond_of(&current), validators.total_bond())
    });
    launch_weights(views, before)
}

fn launch_weights(views: [(usize, u128, u128, u128); 2], before: Option<u128>) -> Option<u128> {
    let (seats, founder, joined, total) = views[0];
    if views[0] != views[1] || seats != 1 || founder == 0 || founder.checked_add(joined)? != total {
        return None;
    }
    match before {
        None if joined == 0 => Some(founder),
        Some(prior) if prior == founder && joined == 3_000_000 => Some(total),
        _ => None,
    }
}

// The founding weight can exist at genesis without a locked note.
// Only the new operator's own SAT must have a matching lock on both peers.
fn joined_collateral(sim: &NetSim) -> Option<([u8; 32], Vec<u8>, u64)> {
    if sim.is_down(0) || sim.is_down(1) { return None; }
    let owner = sim.rt(1).node().own_validator_id()?;
    let read = |i| {
        let rt = sim.rt(i);
        let node = rt.node();
        let seats = node.validators();
        let note = node.bond_locked_note(&owner)?;
        let due = node.unbond_matures_at(&owner)?;
        (seats.is_bonded_custodian(&owner) && seats.own_weight(&owner) == 3_000_000
            && seats.delegated_to(&owner) == 0 && node.unbonding_due(&owner).is_none()
            && !note.is_empty()).then(|| (owner, note.to_vec(), due))
    };
    let first = read(0)?;
    (read(1)? == first).then_some(first)
}

#[test]
fn sim_launch_one_seat_keeps_the_founder_and_the_wallet_bond_on_both_peers() {
    let dir = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), 0x51_2026_1216, &dir)
        .with_band_double().with_measured_final_step().boot_from_disk_launched(&dir);
    let founder = sim.rt(0).node().own_validator_id().expect("launch identity");
    let opening = launch_positions(&sim, founder, None).expect("founding custody must be live on both first reads");
    sim.bond_custody_through_wallet(1, 900_000).expect("operator submits one SAT bond through its own wallet");
    let original = joined_collateral(&sim).expect("the seated operator must have the same lock on both ledgers");
    let boundary = (0..2).map(|i| sim.rt(i).node().tip_height()).max().expect("two heights");
    feature_until(&mut sim, "both peers retain the launch and the exact new bond past finality", 120, |s| {
        assert!(joined_collateral(s).as_ref() == Some(&original), "the operator or its bond changed before finality");
        if !s.one_chain_between(0, 1) || s.shared_final(&[0, 1], &[])? <= boundary { return None; }
        launch_positions(s, founder, Some(opening))
    });
}

fn one_chain_with_custody(sim: &mut NetSim) {
    let mut t = 0u64;
    while !(sim.one_chain_between(0, 1) && (0..2).all(|i| sim.rt(i).node().validators().bonded_ids().len() == 2)) && t < 600_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!(sim.one_chain_between(0, 1), "PRECONDITION: one chain");
    assert_eq!(sim.rt(0).node().validators().bonded_ids().len(), 2, "PRECONDITION: both daemons hold their seats");
}

/// ⭐⭐ R7 F6 — CASH OUT TO BITCOIN FROM THE SHIPPED WALLET, AND THE PEER HOLDS EVERY STAGED PIECE. A funded wallet in the
/// shipped UI opens Cash out: the privacy delay is on by default and both the quote and the one dollar confirmation say so;
/// Cancel sends nothing; with Auto-OPSEC off both say "next batch, less private"; back on, confirming STAGES the dollar pieces
/// (§19.4: an ordinary payment of each rung to the wallet's own one-time key, then its anonymous claim) and the screen shows
/// the plan's progress. The core's real answer names each piece's staged note, and node 1 — fed only by the mesh — holds
/// every one. Fails (never skips) when the ui-harness is not built.
/// TWO-PARTY-REVIEWED: the staged notes are asserted on the PEER node, through the simulated wire.
/// ⭐⭐ R7 A2/A3 DRIVEN ON A PRICED CHAIN — sell, SAT send, bond and unbond pressed on the shipped UI as a user presses them,
/// against a simulated node that publishes the chain's marks. Every press opens the ONE confirmation before the core is
/// asked; it shows the dollars and a warning; Cancel and Escape ask the core for nothing; Confirm reaches it once.
/// WHY HERE (2026-11-03): the wallet-crate pin drove this flow with NO node, and the Sell quote reads the chain's mark from
/// the node, so the press correctly refused to show dollars it does not have and every later step cascaded red
/// (`price marks: … Connection refused`). A dollar figure needs a priced chain; the claim is measured where one exists.
/// TWO-PARTY-REVIEWED: the UI drives a real wallet core against node 0 of a two-node simulated mesh.
#[test]
fn sim_ui_every_value_moving_press_shows_its_dollars_and_warning_before_the_core_is_asked() {
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xA2A3_2026_1103u64;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch).with_band_double().with_measured_final_step().with_sim_bitcoin(seed, 60_000).boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    bitcoin_priced(&mut sim);
    // the flow sells 5 USDm for XMR: the chain's Monero mark must be published too
    let mut t = 0u64;
    while (0..2).any(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_none()) && t < 900_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()), "PRECONDITION: both nodes hold the chain's Monero mark");
    let (verdict, _core) = run_ui(&mut sim, "value_moving_presses", 0, serde_json::json!({ "priced": true }), 1_800, |_, _| {});
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ R7 A2/A3: a value-moving press on the shipped UI failed: {verdict}");
    let invoked: Vec<String> = verdict["invoked"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect()).unwrap_or_default();
    for cmd in ["wallet_cash_out", "wallet_send_sat", "wallet_bond_sat"] {
        assert_eq!(invoked.iter().filter(|c| *c == cmd).count(), 1, "{cmd} reached the core once, after its Confirm: {invoked:?}");
    }
    assert!(!invoked.iter().any(|c| c == "wallet_unbond"), "Escape asked the core for nothing: {invoked:?}");
}

#[test]
fn sim_ui_cash_out_from_the_shipped_wallet_stages_every_piece_on_the_peer() {
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xF6_2026_1029u64;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch).with_band_double().with_measured_final_step().with_sim_bitcoin(seed, 60_000).boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    bitcoin_priced(&mut sim);
    let (verdict, core) = run_ui(&mut sim, "live_cash_out", 0, serde_json::json!({ "amount": 20, "wait_ms": 900_000, "quote_ms": 600_000, "burn_ms": 900_000 }), 2_400, |sim, v| {
        if let Some(addr) = v.get("address").and_then(|a| a.as_str()) {
            publish_wallet_credit(&sim, 0, addr, 2_500_000_000);
        }
    });
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ R7 F6: the shipped cash-out flow failed");
    let mut answers = core.iter().filter(|v| v["cmd"] == "wallet_cash_out");
    let answer = answers.next().expect("cash-out did not reach the core");
    assert!(answers.next().is_none(), "cash-out submitted twice");
    // The two fees per rung mean a $20 request can stage just one $10 rung.
    let cms = staged_cash_out(&answer["value"], 2_000_000_000, 1).expect("missing or inconsistent staged cash-out");
    for step in 0..=240 {
        let left = payment_view(&sim, 0, &cms);
        let right = payment_view(&sim, 1, &cms);
        if pay_peer_evidence(right.iter().all(|r| r.stored), sim.one_chain_between(0, 1), &left, &right) {
            return;
        }
        if step < 240 { sim.run(500, 10_000); }
    }
    panic!("⛔ R7 F6: both nodes must currently agree on every final staging receipt");
}

// A staging receipt proves neither the subsequent burn nor a Bitcoin payout.
// Reject the entire answer if a single expected piece cannot be accounted for.
fn staged_cash_out(plan: &serde_json::Value, requested: u64, count: usize) -> Option<std::collections::BTreeSet<[u8; 32]>> {
    let fee = usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    let fees = fee.checked_mul(2)?.checked_mul(u64::try_from(count).ok()?)?;
    let pieces = plan["pieces"].as_array()?;
    if count == 0 || pieces.len() != count || plan["asset"] != "BTC" || plan["fast"] != false
        || plan["parts_sent"] != count || plan["parts_total"] != count || plan["parts_pending"] != 0
        || btc_sats(&plan["usdm_requested"])? != requested || btc_sats(&plan["network_fee_usdm"])? != fees
        || btc_sats(&plan["app_fee_usdm"])? != requested / 1000 {
        return None;
    }
    let mut left = requested.checked_sub(fees)?;
    let price = plan["price"].as_str()?.parse::<u128>().ok()?;
    let scale = u128::from(plan["scale"].as_u64()?);
    let mut cms = std::collections::BTreeSet::new();
    let mut destinations = std::collections::BTreeSet::new();
    for p in pieces {
        let burn = p["burn_atomic"].as_u64()?;
        let value = u128::from(burn).checked_mul(scale)?.checked_div(price)?;
        let dest = p["payout_to"].as_str()?.trim();
        let cm: [u8; 32] = crate::rpc_http::hex_decode(p["escrow_cm_hex"].as_str()?)?.try_into().ok()?;
        if !matches!(p["status"].as_str()?, "staged" | "claimed" | "redeemed")
            || !crate::peg_pool::is_usd_denom(burn) || p["escrow_value"].as_u64()? != burn.checked_add(fee)?
            || value == 0 || value != u128::from(p["piece_atomic"].as_u64()?) || p["pay_after"].as_u64()? == 0
            || dest.is_empty() || !destinations.insert(dest) || cm == [0; 32] || !cms.insert(cm) {
            return None;
        }
        left = left.checked_sub(burn)?;
    }
    (left == btc_sats(&plan["remainder_usdm"])?).then_some(cms)
}

#[test]
fn cash_out_staging_rejects_partial_or_inconsistent_plans() {
    use serde_json::json;
    let piece = |id: &str| json!({
        "burn_atomic":1000000000, "escrow_value":1000100000, "piece_atomic":25000,
        "pay_after":12, "payout_to":id, "status":"staged", "escrow_cm_hex":id.repeat(32)
    });
    let plan = json!({"asset":"BTC", "fast":false, "usdm_requested":21, "price":"40000", "scale":1,
        "parts_sent":2, "parts_total":2, "parts_pending":0, "network_fee_usdm":0.004,
        "app_fee_usdm":0.021, "remainder_usdm":0.996, "pieces":[piece("01"),piece("02")]});
    let accepts = |p: &serde_json::Value| staged_cash_out(p, 2_100_000_000, 2).is_some();
    assert!(accepts(&plan));
    for (field, bad) in [
        ("escrow_cm_hex", json!(null)), ("escrow_cm_hex", json!("01".repeat(32))),
        ("escrow_cm_hex", json!("00".repeat(32))), ("payout_to", json!("01")), ("status", json!("pending")),
        ("piece_atomic", json!(24999)), ("burn_atomic", json!(999999999)), ("escrow_value", json!(1000000000)),
    ] {
        let mut changed = plan.clone();
        changed["pieces"][1][field] = bad;
        assert!(!accepts(&changed), "{field}");
    }
    for field in ["parts_sent", "network_fee_usdm", "app_fee_usdm", "remainder_usdm"] {
        let mut changed = plan.clone();
        changed[field] = json!(0);
        assert!(!accepts(&changed), "{field}");
    }
}

/// Whole satoshis of a decimal BTC amount as the page states it ("0.00041234" or a JSON number), never through a float.
fn btc_sats(v: &serde_json::Value) -> Option<u64> {
    let s = match v {
        serde_json::Value::String(s) => s.trim().to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let (whole, frac) = s.split_once('.').unwrap_or((s.as_str(), ""));
    if frac.len() > 8 || !whole.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let frac = format!("{frac:0<8}");
    whole.parse::<u64>().ok()?.checked_mul(100_000_000)?.checked_add(frac.parse::<u64>().ok()?)
}

/// ⭐⭐ R7 F5 — USDm BACK OUT TO BITCOIN, AND AN UNMINTED DEPOSIT RECLAIMED, FROM THE SHIPPED WALLET (`ui_live_btc_exit.py`
/// ported onto the simulator; realfunds "USDm back out to BTC (redeem; the BTC arrives)"). The shipped UI turns Auto-OPSEC off
/// through its warning, a direct deposit of exactly what the card asks is paid on simulated Bitcoin and mints, and the person
/// redeems the swap from its card to an outside address; a second deposit is paid with custodian node 1 STOPPED (nothing can
/// sweep or mint it) and a week of Bitcoin blocks mined, and the person reclaims it. THE PEER HOLDS IT: simulated Bitcoin — a
/// chain no node writes — holds the redeemed coin at the address the page named, and the depositor's own refund is confirmed.
/// TWO-PARTY-REVIEWED: the page's claims are judged on the foreign chain, never on the wallet's own word.
#[test]
fn sim_ui_btc_exit_redeems_to_bitcoin_and_reclaims_an_unminted_deposit() {
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xF5_2026_1209u64;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch).with_band_double().with_measured_final_step().with_sim_bitcoin(seed, 60_000).boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    bitcoin_priced(&mut sim);
    let (_, _, redeem_to) = crate::harness::mix_journey::vault("f5-redeem", 0);
    let mut reclaim_txid = String::new();
    let (verdict, _core) = run_ui(&mut sim, "live_btc_exit", 0, serde_json::json!({ "redeem_to": redeem_to, "usd": 40, "usd2": 25, "wait_ms": 900_000 }), 2_400, |sim, v| {
        if let Some(addr) = v.get("btc_deposit").and_then(|a| a.as_str()) {
            let dark = v.get("custodian_dark") == Some(&serde_json::json!(true));
            if dark {
                sim.stop_process(1).expect("custodian node 1 stops");
            }
            let sats = btc_sats(&v["btc_amount"]).unwrap_or_else(|| panic!("the card's Bitcoin amount reads: {v}"));
            sim.btc().fund(addr, sats).expect("simulated Bitcoin pays exactly what the card asks");
            sim.btc().mine(if dark { 1_010 } else { 1 });
        }
        if let Some(t) = v.get("reclaim_txid").and_then(|t| t.as_str()) {
            reclaim_txid = t.to_string();
            sim.btc().mine(1);
        }
    });
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ R7 F5: the shipped Bitcoin exit flow failed: {verdict}");
    let mut paid = 0;
    for _ in 0..360 {
        paid = sim.btc().received_sats(&redeem_to);
        if paid > 0 {
            break;
        }
        sim.run(1_000, 10_000);
    }
    assert!(paid > 0, "⛔ R7 F5: simulated Bitcoin never received the redeemed coin at the address the page named ({redeem_to})");
    assert!(!reclaim_txid.is_empty(), "⛔ R7 F5: the flow named no reclaim transaction");
    let confs = sim.btc().tx_confirmations(&reclaim_txid).unwrap_or(0);
    assert!(confs >= 1, "⛔ R7 F5: the depositor's own refund {reclaim_txid} is not confirmed on simulated Bitcoin ({confs})");
}

// Both exit journeys must account for the exact burns in the wallet's
// completed plan. Count alone cannot distinguish two equal-sized orders.
fn redemption_matches(
    order: &serde_json::Value, pairing: &serde_json::Value, tags: &std::collections::BTreeSet<[u8; 32]>,
) -> Option<bool> {
    let nonce: [u8; 32] = serde_json::from_value(pairing["nonce"].clone()).ok()?;
    let tag: [u8; 32] = serde_json::from_value(pairing["tag"].clone()).ok()?;
    let plan = &order["plan"];
    let asset = plan["asset"].as_str()?;
    let swap = order["redeem_swap_id"].as_str()?;
    let id = plan["plan_id"].as_str()?;
    let dest = order["redeem_to"].as_str()?;
    let budget = btc_sats(&plan["usdm_requested"])?;
    let change = btc_sats(&plan["remainder_usdm"])?;
    let fees = btc_sats(&plan["network_fee_usdm"])?;
    let pieces = plan["pieces"].as_array()?;
    if nonce == [0; 32] || tags.is_empty() || tags.len() != pieces.len()
        || budget != btc_sats(&order["usdm_set_aside"])? { return None; }
    let mut burns = Vec::new();
    for piece in pieces {
        if piece["payout_to"].as_str()? != dest { return None; }
        burns.push(piece["burn_atomic"].as_u64()?);
    }
    let bytes = serde_json::to_vec(&("redeem-v1", asset, swap, id, dest, budget, change, fees, burns, tags)).ok()?;
    Some(blake3::keyed_hash(&nonce, &bytes).as_bytes() == &tag)
}

// This isolated journey has one fresh Bitcoin destination. Each burn pays
// one output (payout_leg_outputs). Keep the private join inside the test.
type ChurnReleases = std::collections::BTreeMap<[u8; 32], Vec<[u8; 32]>>;

fn churn_credit_matches(
    paid: u64, coins: &[crate::btc_watch::ReserveCoin], a: &ChurnReleases, b: &ChurnReleases,
) -> bool {
    let mut outputs = std::collections::BTreeSet::new();
    let mut counts = std::collections::BTreeMap::new();
    let mut burns = std::collections::BTreeSet::new();
    let mut total = 0u64;
    for coin in coins {
        if !coin.matured() || coin.value_sats == 0 || !outputs.insert((coin.txid, coin.vout)) {
            return false;
        }
        let Some(sum) = total.checked_add(coin.value_sats) else { return false };
        total = sum;
        *counts.entry(coin.txid).or_insert(0usize) += 1;
    }
    paid > 0 && total == paid && counts.into_iter().all(|(tx, count)| {
        let Some(legs) = a.get(&tx) else { return false };
        b.get(&tx) == Some(legs) && legs.len() == count && legs.iter().all(|nf| burns.insert(*nf))
    })
}

#[test]
fn churn_credit_needs_two_matching_releases_and_spendable_outputs() {
    let tx = [1; 32];
    let id = [2; 32];
    let other = [3; 32];
    let a = ChurnReleases::from([(tx, vec![id, other])]);
    let coin = |vout, confirmations| crate::btc_watch::ReserveCoin { txid: tx, vout, value_sats: 100, confirmations };
    let pair = [coin(0, 1), coin(1, 1)];
    assert!(churn_credit_matches(200, &pair, &a, &a));
    assert!(!churn_credit_matches(200, &[], &a, &a));
    assert!(!churn_credit_matches(100, &pair[..1], &a, &a));
    assert!(!churn_credit_matches(201, &pair, &a, &a));
    assert!(!churn_credit_matches(200, &[coin(0, 0), coin(1, 1)], &a, &a));
    assert!(!churn_credit_matches(200, &[coin(0, 1), coin(0, 1)], &a, &a));
    assert!(!churn_credit_matches(200, &pair, &a, &ChurnReleases::new()));
    let different = ChurnReleases::from([(tx, vec![id, [4; 32]])]);
    assert!(!churn_credit_matches(200, &pair, &a, &different));
    let duplicate = ChurnReleases::from([(tx, vec![id, id])]);
    assert!(!churn_credit_matches(200, &pair, &duplicate, &duplicate));
}

/// ⭐⭐ CHURN-DEAD — A CUSTODIAN GONE FOR GOOD DOES NOT LOCK THE BRIDGE (A-F64, `churn_dead.py` ported onto the simulator). Three
/// nodes each bond their SAT as custody weight; node 2 — a custodian — stops for good BEFORE any deposit. Through the shipped wallet
/// on node 0 a Bitcoin deposit mints and the person redeems it to an address of their own: both on the two custodians that remain
/// (the custody leaf is k-of-n over the bonded set with k = ⌈2/3⌉ of the bond-weighted slots, so two of three equal bonds sign
/// without the third). Judged on simulated Bitcoin: the redeemed coin arrives at the address the page named. CONTROL: node 2 stayed
/// dark throughout. TWO-PARTY-REVIEWED: the page's claims are judged on the foreign chain.
#[test]
fn sim_ui_churn_dead_a_custodian_gone_for_good_and_a_deposit_still_mints_and_redeems() {
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xC4_2026_1209u64;
    let mut sim = NetSim::testnet(3, Physics::from_env(), seed).with_band_double().with_measured_final_step().with_sim_bitcoin(seed, 60_000).boot_from_disk();
    for i in 0..3 {
        sim.rt(i).set_sim_relays(sim_relay, sim_exchange);
    }
    let mut t = 0u64;
    while !((1..3).all(|j| sim.one_chain_between(0, j)) && (0..3).all(|i| sim.rt(i).node().validators().bonded_ids().len() == 3)) && t < 600_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..3).all(|i| sim.rt(i).node().validators().bonded_ids().len() == 3), "PRECONDITION: all three hold their seats on one chain");
    for i in 0..3 {
        assert!(sim.seat_sat_custody(i, 900_000), "PRECONDITION: node {i} bonds its SAT as custody weight on every node");
    }
    let mut t = 0u64;
    while (0..3).any(|i| sim.rt(i).node().price_mark_for(crate::peg::NATIVE_PEG_ASSET_ID).is_none()) && t < 900_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..3).all(|i| sim.rt(i).node().price_mark_for(crate::peg::NATIVE_PEG_ASSET_ID).is_some()), "PRECONDITION: the chain's Bitcoin mark");
    sim.stop_process(2).expect("custodian node 2 stops for good");
    let (_, _, redeem_to) = crate::harness::mix_journey::vault("c4-redeem", 0);
    let args = serde_json::json!({ "redeem_to": redeem_to, "usd": 40, "wait_ms": 900_000, "stop_after_redeem": true });
    let (verdict, core) = run_ui(&mut sim, "live_btc_exit", 0, args, 2_400, |sim, v| {
        if let Some(addr) = v.get("btc_deposit").and_then(|a| a.as_str()) {
            let sats = btc_sats(&v["btc_amount"]).unwrap_or_else(|| panic!("the card's Bitcoin amount reads: {v}"));
            sim.btc().fund(addr, sats).expect("simulated Bitcoin pays exactly what the card asks");
            sim.btc().mine(1);
        }
    });
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ CHURN-DEAD: with one custodian gone the deposit did not mint or the redeem did not pay: {verdict}");
    let mut orders = core.iter().filter(|v| v["cmd"] == "wallet_redeem_swap");
    let order = &orders.next().expect("missing redemption")["value"];
    assert!(orders.next().is_none() && order["ok"] == true && order["redeeming"] == true
        && order["redeem_to"].as_str() == Some(redeem_to.as_str())
        && order["plan"]["asset"] == "BTC", "CHURN-DEAD: inconsistent redemption receipt");
    let pieces = order["plan"]["pieces"].as_array().expect("missing redemption pieces").len();
    assert!(pieces > 0 && order["plan"]["parts_total"].as_u64() == Some(pieces as u64));
    let mut matched = false;
    for step in 0..=360 {
        let (paid, coins) = {
            let btc = sim.btc();
            (btc.received_sats(&redeem_to), btc.utxos(&redeem_to).expect("valid payout address"))
        };
        let read = |i: usize| {
            let rt = sim.rt(i);
            let node = rt.node();
            let ledger = node.ledger_here(crate::peg::NATIVE_PEG_ASSET_ID);
            let mut rows = ChurnReleases::new();
            for (asset, tx, burns, _) in &node.release_kept {
                if *asset == ledger && node.release_kept_fold.iter().any(|(key, at)|
                    *key == (ledger, *tx) && *at <= node.payout_final_height())
                    && burns.iter().all(|nf| !node.peg().release_pending(nf))
                {
                    assert!(rows.insert(*tx, burns.clone()).is_none(), "duplicate release record");
                }
            }
            rows
        };
        if coins.len() == pieces {
            let a = read(0);
            if churn_credit_matches(paid, &coins, &a, &read(1)) {
                let ids: std::collections::BTreeSet<_> = coins.iter().map(|c| c.txid).collect();
                let tags = ids.iter().flat_map(|id| a[id].iter().copied()).collect();
                assert!(redemption_matches(order, &verdict["redemption_pairing"], &tags) == Some(true),
                    "BTC releases disagree with the reopened wallet plan");
                matched = true;
                break;
            }
        }
        if step < 360 {
            sim.run(1_000, 10_000);
        }
    }
    assert!(matched, "CHURN-DEAD: spendable Bitcoin and both surviving nodes' final releases must agree");
    assert!(sim.is_down(2), "CONTROL: the gone custodian stayed dark");
}

/// A buy of `usdm` USDm with Bitcoin by wallet `w` (`buy BTC`), its deposit of `sats` paid on simulated Bitcoin (40 blocks), and the
/// mint — the bridge's inbound leg (`churn_dead.py`'s `deposit_and_mint`). Returns the swap id once `w` reads it minted.
fn btc_deposit_and_mint(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet, usdm: u64, sats: u64, what: &str) -> String {
    let buy = format!("buy BTC {usdm}");
    let r = feature_until(sim, &format!("{what}: the reserve giving a deposit address"), 480, |sim| {
        let l = run_meshing(sim, w, &[buy.as_str()]).ok()?;
        let line = l.iter().rev().find(|x| x.contains("\"op\":\"buy\""))?.clone();
        line.replace(' ', "").contains("\"reserve_ready\":true").then(|| serde_json::from_str::<serde_json::Value>(&line).ok()).flatten()
    });
    let (swap, addr) = (r["result"]["swap_id"].as_str().unwrap_or_default().to_string(), r["result"]["deposit_address"].as_str().unwrap_or_default().to_string());
    sim.btc().fund(&addr, sats).expect("simulated Bitcoin pays the deposit address");
    sim.btc().mine(40);
    swap
}

/// Whether wallet `w`'s `mint <swap>` answers minted now (one ask, a Bitcoin block mined first).
fn btc_minted(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet, swap: &str) -> bool {
    sim.btc().mine(1);
    run_meshing(sim, w, &[format!("mint {swap}").as_str()]).is_ok_and(|l| l.iter().any(|x| x.replace(' ', "").contains("\"minted\":true")))
}

/// ⭐⭐ MINT-STALE — WITH ONE OF THREE CUSTODIANS DARK THE BITCOIN MARK STOPS; TWO PRICE EPOCHS LATER A DEPOSIT DOES NOT MINT, AND A SALE
/// STILL PAYS (A-F69; the `mint-stale` check, `churn_dead.py`'s `stale_phase`, ported; lane speed5-tests 2026-12-11). Three nodes bond
/// equal custody; a wallet on node 0 mints 40 USDm from 60 BTC; node 2 stops for good. Two of three equal bonds are exactly 2/3 and a
/// mark needs strictly more (peg.rs `mark_tally_clears`), so no newer Bitcoin mark may land; once the chain clock is two price epochs
/// (`PRICE_EPOCH_MS`) past the standing mark, a 30 BTC deposit by a wallet on node 1 must NOT mint for 32 fold steps (the issuance
/// hold, `Node::issuance_hold_for`), and the first wallet's sale of 11 USDm must still pay Bitcoin (redemption reads the last mark,
/// never its age). Judged on simulated Bitcoin and each wallet's own answer.
/// TWO-PARTY-REVIEWED: three nodes, two wallets, and a foreign chain no node writes.
#[test]
fn sim_mint_stale_with_a_custodian_dark_the_mark_stops_a_deposit_does_not_mint_and_a_sale_still_pays() {
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xC5_2026_1211u64;
    let mut sim = NetSim::testnet(3, Physics::from_env(), seed).with_band_double().with_measured_final_step().with_sim_bitcoin(seed, 60_000).boot_from_disk();
    for i in 0..3 {
        sim.rt(i).set_sim_relays(sim_relay, sim_exchange);
    }
    feature_until(&mut sim, "PRECONDITION: all three hold their seats on one chain", 240, |s| {
        ((1..3).all(|j| s.one_chain_between(0, j)) && (0..3).all(|i| s.rt(i).node().validators().bonded_ids().len() == 3)).then_some(())
    });
    for i in 0..3 {
        assert!(sim.seat_sat_custody(i, 900_000), "PRECONDITION: node {i} bonds its SAT as custody weight on every node");
    }
    feature_until(&mut sim, "PRECONDITION: the chain's Bitcoin mark on every node", 360, |s| {
        (0..3).all(|i| s.rt(i).node().price_mark_for(crate::peg::NATIVE_PEG_ASSET_ID).is_some()).then_some(())
    });
    let a = feature_wallet(&mut sim, 0, "stale-a");
    let swap_a = btc_deposit_and_mint(&mut sim, &a, 40, 6_000_000_000, "mint-stale (before)");
    feature_until(&mut sim, "PRECONDITION: the first deposit mints with all three custodians up", 480, |s| btc_minted(s, &a, &swap_a).then_some(()));
    sim.stop_process(2).expect("custodian node 2 stops for good");
    let btc_mark = |sim: &NetSim| -> Option<u64> {
        feature_route(sim, 0, "GET", "/price_marks", "")["marks"].as_array()?.iter().find(|m| m["asset"] == "BTC")?["epoch"].as_u64()
    };
    let e0 = btc_mark(&sim).expect("PRECONDITION: node 0 stands on a Bitcoin mark");
    feature_until(&mut sim, "mint-stale: the chain clock two price epochs past the standing mark", 720, |s| {
        let e = btc_mark(s).unwrap_or(e0);
        assert!(e <= e0, "CALIBRATION (A-F69): a new Bitcoin mark (epoch {e}) landed with node 2 gone — two of three equal bonds cleared the tally, so no stale price arose");
        s.btc().mine(1);
        (s.rt(0).node().chain_time_ms() / crate::price_quote::PRICE_EPOCH_MS >= e0 + 2).then_some(())
    });
    let c = feature_wallet(&mut sim, 1, "stale-c");
    let swap_c = btc_deposit_and_mint(&mut sim, &c, 20, 3_000_000_000, "mint-stale (stale)");
    let start = sim.rt(0).node().served_seq();
    while sim.rt(0).node().served_seq() < start + 32 {
        assert!(!btc_minted(&mut sim, &c, &swap_c), "⛔ A-F69: a 30 BTC deposit minted at a price two epochs stale (mark epoch {e0})");
        sim.run(5_000, 10_000);
    }
    let (_, _, payout) = crate::harness::mix_journey::vault("stale-payout", 0);
    let off = wallet_op(&mut sim, &a, "autoopsec off", "autoopsec");
    assert!(off.is_ok(), "mint-stale: Auto-OPSEC did not turn off: {off:?}");
    let sell = format!("sellfast 11.0 BTC {payout}");
    let plan = wallet_op(&mut sim, &a, &sell, "sellfast").expect("one reviewed Bitcoin sale");
    feature_until(&mut sim, "⛔ mint-stale: the sale at the stale price going", 180, |s| {
        s.btc().mine(1);
        let status = wallet_op(s, &a, "cashoutprogress", "cashoutprogress").ok()?;
        custody_sale_complete(&plan, &status, "BTC", &payout).then_some(())
    });
    feature_until(&mut sim, "⛔ mint-stale: the sale at the stale price paying Bitcoin", 240, |s| {
        s.btc().mine(1);
        (s.btc().received_sats(&payout) > 0).then_some(())
    });
    assert!(sim.is_down(2), "CONTROL: the gone custodian stayed dark");
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Seats each node counts, read from each node's own validator set.
fn seats(sim: &NetSim) -> (usize, usize) {
    (sim.rt(0).node().validators().bonded_ids().len(), sim.rt(1).node().validators().bonded_ids().len())
}

/// Run until both nodes count `want` seats (or `limit_ms` simulated); the seats then.
fn run_until_seats(sim: &mut NetSim, want: usize, limit_ms: u64) -> (usize, usize) {
    let mut t = 0u64;
    while seats(sim) != (want, want) && t < limit_ms {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    seats(sim)
}

/// ⭐⭐⭐ `slash` (equivocation) ON THE SIMULATED MESH — `two_real_processes_slash_a_validator_whose_equivocation_one_of_them_was_told_of`
/// ported onto netsim (real node code, the production route `/report_equivocation`, simulated clock and transport). Both nodes
/// seat themselves; a watchtower that saw node 0's seat key sign two blocks at one height reports the pair to NODE 1 ONLY. The
/// evidence is a chain object, so the slash lands wherever its block folds — on node 0 too, which was never told. CONTROL: both
/// counted both seats first. TWO-PARTY-REVIEWED: the claim is each node's own validator set.
#[test]
fn sim_slash_an_equivocation_told_to_one_node_slashes_the_validator_on_both() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 0x51A5_2026_1209).with_band_double().with_measured_final_step().boot_from_disk();
    one_chain_with_custody(&mut sim);
    assert_eq!(seats(&sim), (2, 2), "CONTROL: both nodes count both seats before any report");
    let (pk, sk) = sim.rt(0).bridge_signer().map(|(p, s)| (p.to_vec(), s.to_vec())).expect("node 0 runs its seat key");
    let height = 7u64;
    let vote = |tag: &[u8]| {
        let block = crate::hash::Hash32::hash(tag);
        crate::validator::VoteCert {
            pubkey: pk.clone(),
            block,
            height,
            sig: crate::pqauth::ml_dsa_sign(&crate::pqauth::finality_vote_msg(&block, height), &sk).expect("the seat key signs a vote"),
        }
    };
    let (a, b) = (vote(b"sim-equivoc-x"), vote(b"sim-equivoc-y"));
    let body = format!(r#"{{"vote_a_hex":"{}","vote_b_hex":"{}"}}"#, hex_lower(&a.to_wire()), hex_lower(&b.to_wire()));
    let (code, reply) = sim.rpc(1, "POST", "/report_equivocation", &body);
    assert!(code == 200 && reply.contains("PUBLISHED"), "the evidence must be PUBLISHED as a chain object: {code} {reply}");
    let after = run_until_seats(&mut sim, 1, 600_000);
    assert_eq!(after.0, 1, "⛔⛔⛔ THE NODE THAT WAS NEVER TOLD (node 0) still counts the equivocator's seat — the evidence did not travel");
    assert_eq!(after, (1, 1), "⛔⛔⛔ the equivocator was not slashed on both nodes: every ≥2/3 denominator differs between honest nodes");
    let thief = crate::pqauth::pubkey_id(&pk);
    assert!((0..2).all(|i| !sim.rt(i).node().validators().bonded_ids().contains(&thief)), "⛔ the seat slashed is not the equivocator's");
    // a forged report (the second vote signed by another key) publishes nothing
    let (pk2, sk2) = crate::pqauth::ml_dsa_keypair();
    let forged = crate::validator::VoteCert {
        pubkey: pk2,
        block: crate::hash::Hash32::hash(b"sim-equivoc-z"),
        height,
        sig: crate::pqauth::ml_dsa_sign(&crate::pqauth::finality_vote_msg(&crate::hash::Hash32::hash(b"sim-equivoc-z"), height), &sk2).expect("sign"),
    };
    let body = format!(r#"{{"vote_a_hex":"{}","vote_b_hex":"{}"}}"#, hex_lower(&a.to_wire()), hex_lower(&forged.to_wire()));
    let (_, reply) = sim.rpc(1, "POST", "/report_equivocation", &body);
    assert!(!reply.contains("PUBLISHED"), "⛔ a pair of votes by two different keys was published as an equivocation: {reply}");
}

/// ⭐⭐⭐ `slash` (reserve theft) ON THE SIMULATED MESH — `two_real_processes_slash_a_reserve_thief_that_one_of_them_was_told_of`
/// ported onto netsim. Both seats sign the v2 theft message naming node 0's validator (2 of 2 ≥ ⅔ of the bond); the evidence is
/// reported to NODE 1 ONLY through `/slash_reserve_theft`; the route only publishes, and the block that carries it slashes at its
/// fold on both nodes. CONTROL: both counted both seats first; a certificate signed by the reporter alone (1 of 2) publishes
/// nothing that slashes. TWO-PARTY-REVIEWED: the claim is each node's own validator set.
#[test]
fn sim_slash_a_reserve_theft_told_to_one_node_slashes_the_thief_on_both() {
    // a theft is a CUSTODIAN's: the certificate's ⅔ is of the custody (SAT) bond (`bond_tally::verify_threshold` → `bond_of`), which a
    // membership seat does not carry. The launch's founding seat (node 0) holds the custody weight from block 1; node 1 holds none,
    // so node 1's signature alone is under ⅔ (the CONTROL below) and the two together meet it.
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), 0x51A5_2026_1209_0002, &launch).with_band_double().with_measured_final_step().boot_from_disk_launched(&launch);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 (the founding seat) holds SAT custody weight on both nodes");
    assert_eq!(seats(&sim), (2, 2), "CONTROL: both nodes count both seats before any report");
    let key = |i: usize| sim.rt(i).bridge_signer().map(|(p, s)| (p.to_vec(), s.to_vec())).expect("each node runs its seat key");
    let ((pk0, sk0), (pk1, sk1)) = (key(0), key(1));
    let thief = crate::pqauth::pubkey_id(&pk0);
    let (w0, w1) = {
        let rt = sim.rt(1);
        let v = rt.node().validators();
        (v.bond_of(&thief), v.bond_of(&crate::pqauth::pubkey_id(&pk1)))
    };
    assert!(!crate::quorum_math::two_thirds_met(w1, w0 + w1), "PRECONDITION: node 1's custody weight alone is under ⅔ ({w1} of {})", w0 + w1);
    let statement = crate::bond_tally::reserve_move_statement("BTC", b"tb1pSIMTHIEF", &usdm_decider::poseidon2_compress::lanes_of(&[5, 6, 7, 8]), &[0x5au8; 32], 3);
    // A-F114: under the constant chain a certificate is signed at the ledger's theft counter (valid once)
    let seq = sim.rt(1).node().theft_statement_seq();
    assert_eq!(seq, sim.rt(0).node().theft_statement_seq(), "PRECONDITION: both nodes stand at one theft counter");
    let msg = crate::theft_tx::theft_msg_at(&statement, &[thief], 100_000_000, seq);
    let attest = |keys: &[(&Vec<u8>, &Vec<u8>)]| {
        let mut out: Vec<u8> = Vec::new();
        for (pk, sk) in keys {
            let sig = crate::pqauth::ml_dsa_sign(&msg, sk).expect("a seat signs the theft statement");
            out.extend_from_slice(&(pk.len() as u16).to_le_bytes());
            out.extend_from_slice(pk);
            out.extend_from_slice(&(sig.len() as u16).to_le_bytes());
            out.extend_from_slice(&sig);
        }
        out
    };
    let body = |att: &[u8]| {
        format!(
            r#"{{"statement_hex":"{}","attestors_hex":"{}","offenders_hex":"{}","loss_sats":100000000}}"#,
            hex_lower(&statement),
            hex_lower(att),
            hex_lower(&thief)
        )
    };
    // CONTROL: the reporter's signature alone is 1 of 2 seats, under ⅔: no seat moves
    let _ = sim.rpc(1, "POST", "/slash_reserve_theft", &body(&attest(&[(&pk1, &sk1)])));
    sim.run(60_000, 10_000);
    assert_eq!(seats(&sim), (2, 2), "⛔ a theft certificate signed by 1 of 2 seats slashed a validator");
    let (code, reply) = sim.rpc(1, "POST", "/slash_reserve_theft", &body(&attest(&[(&pk0, &sk0), (&pk1, &sk1)])));
    assert!(code == 200 && reply.contains("PUBLISHED"), "the theft evidence must be PUBLISHED as a chain object: {code} {reply}");
    let after = run_until_seats(&mut sim, 1, 600_000);
    assert_eq!(after.0, 1, "⛔⛔⛔ THE NODE THAT WAS NEVER TOLD (node 0) still counts the thief's seat — the evidence did not travel");
    assert_eq!(after, (1, 1), "⛔⛔⛔ the thief was not slashed on both nodes: a slash applied where it was reported is the socket-mutation class");
    assert!((0..2).all(|i| !sim.rt(i).node().validators().bonded_ids().contains(&thief)), "⛔ the seat slashed is not the thief's");
}

/// Whole piconero of a decimal XMR amount as the page states it, never through a float.
fn xmr_atomic(v: &serde_json::Value) -> Option<u64> {
    let s = match v {
        serde_json::Value::String(s) => s.trim().to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let (whole, frac) = s.split_once('.').unwrap_or((s.as_str(), ""));
    if frac.len() > 12 || !whole.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let frac = format!("{frac:0<12}");
    whole.parse::<u64>().ok()?.checked_mul(1_000_000_000_000)?.checked_add(frac.parse::<u64>().ok()?)
}

// The simulator subtracts the measured transfer fee in destination order.
// Compare outputs as a multiset, since the wallet can list them in any order.
fn xmr_exit_batch(
    gross: &[u64], mut observed: Vec<u64>, receipt: Option<(u64, u64, u64, bool)>,
) -> Option<u64> {
    let (net, fee, depth, incoming) = receipt?;
    let count = gross.len() as u64;
    if count == 0 || fee == 0 || !incoming || depth < crate::xmr_watch::XMR_SPEND_LOCK_BLOCKS {
        return None;
    }
    let mut expected = gross.iter().enumerate().map(|(i, amount)|
        amount.checked_sub(fee / count + u64::from((i as u64) < fee % count)).filter(|v| *v > 0)
    ).collect::<Option<Vec<_>>>()?;
    observed.sort_unstable();
    expected.sort_unstable();
    (expected == observed && observed.iter().try_fold(0u64, |s, v| s.checked_add(*v))? == net).then_some(net)
}

#[test]
fn xmr_exit_batch_accounts_for_remainder_and_unlocked_credit() {
    let check = |out, receipt| xmr_exit_batch(&[100, 200, 100], out, receipt);
    let ok = Some((395, 5, 10, true));
    let out = || vec![99, 98, 198];
    assert_eq!(check(out(), ok), Some(395));
    assert_eq!(check(vec![99, 99, 197], ok), None);
    assert_eq!(check(vec![99, 198], ok), None);
    assert_eq!(check(out(), None), None);
    assert_eq!(check(out(), Some((395, 5, 9, true))), None);
    assert_eq!(check(out(), Some((395, 5, 10, false))), None);
    assert_eq!(check(out(), Some((395, 4, 10, true))), None);
    assert_eq!(check(out(), Some((396, 5, 10, true))), None);
}

/// ⭐⭐ R7 F5 — MONERO IN AND OUT THROUGH THE BRIDGE, FROM THE SHIPPED WALLET (`ui_live_xmr_exit.py` ported onto the simulator;
/// realfunds "buy USDm with XMR (deposit, mint)" and "USDm back out to XMR (redeem; the XMR arrives)"). The shipped UI turns
/// Auto-OPSEC off through its warning; a Monero deposit of exactly what the card asks is paid on simulated Monero to the swap's
/// integrated address of the custodians' k-of-n account and mints; the person redeems the swap from its card to a Monero address
/// of their own. THE PEER HOLDS IT: simulated Monero — a chain no node writes — holds the redeemed coin at that address.
/// TWO-PARTY-REVIEWED: the page's claims are judged on the foreign chain, never on the wallet's own word.
#[test]
fn sim_ui_xmr_exit_deposits_mints_and_redeems_to_monero() {
    let _serial = crate::xmr_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xF5_2026_1209_0001u64;
    // a Monero block every 5 simulated seconds: the deposit's confirmations cost simulated time only
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch).with_band_double().with_measured_final_step().with_sim_monero(seed, 5_000).boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    let mut t = 0u64;
    while !(0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()) && t < 900_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()), "PRECONDITION: both nodes hold the chain's Monero mark");
    let receiver = crate::xmr_rpc::WalletRpc::from_env().expect("fresh Monero recipient");
    let redeem_to = receiver.address().expect("Monero address");
    assert!(receiver.held_outputs().expect("recipient history").is_empty());
    type Rounds = std::collections::BTreeMap<[u8; 32], (String, Vec<[u8; 32]>, Vec<u64>)>;
    let mut rounds = Rounds::new();
    let observe = |s: &NetSim, rounds: &mut Rounds| {
        let rt = s.rt(0);
        for (id, pin) in rt.xmr_payout_lane().observed_rounds_for_test() {
            let Some(msg) = &pin.done else { continue };
            if !pin.dests.iter().any(|(address, _)| address == &redeem_to) { continue }
            // This journey seats one custodian, whose transfer relays one transaction.
            assert!(msg.id() == *id && msg.txids.len() == 1 && msg.legs.len() == pin.dests.len());
            assert!(pin.dests.iter().all(|(address, _)| address == &redeem_to));
            let gross: Vec<u64> = pin.dests.iter().map(|(_, amount)| *amount).collect();
            let row = (msg.txids[0].clone(), msg.legs.clone(), gross);
            assert!(rounds.insert(*id, row.clone()).is_none_or(|old| old == row), "XMR round changed");
        }
    };
    let (verdict, core) = run_ui_ticking(&mut sim, "live_xmr_exit", 0, serde_json::json!({ "redeem_to": redeem_to, "usd": 40, "wait_ms": 900_000 }), 2_400, |sim, v| {
        if let Some(addr) = v.get("xmr_deposit").and_then(|a| a.as_str()) {
            let atomic = xmr_atomic(&v["xmr_amount"]).unwrap_or_else(|| panic!("the card's Monero amount reads: {v}"));
            sim.xmr().fund(addr, atomic).expect("simulated Monero pays exactly what the card asks");
            sim.xmr().mine(1);
        }
    }, |s| observe(s, &mut rounds));
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ R7 F5: the shipped Monero exit flow failed: {verdict}");
    let mut calls = core.iter().filter(|v| v["cmd"] == "wallet_redeem_swap");
    let value = &calls.next().expect("no XMR redemption")["value"];
    assert!(calls.next().is_none() && value["ok"] == true && value["redeeming"] == true
        && value["redeem_to"].as_str() == Some(redeem_to.as_str()) && value["plan"]["asset"] == "XMR");
    let pieces = value["plan"]["pieces"].as_array().expect("redemption plan");
    assert!(!pieces.is_empty() && pieces.iter().all(|p| p["payout_to"].as_str() == Some(redeem_to.as_str())));
    for step in 0..=360 {
        observe(&sim, &mut rounds);
        let outputs = receiver.held_outputs().expect("recipient outputs");
        if outputs.len() == pieces.len() && outputs.iter().all(|o| o.unlocked && !o.frozen && !o.spent) {
            let mut seen = std::collections::BTreeSet::new();
            let mut burns = std::collections::BTreeSet::new();
            let mut total = 0u64;
            let mut ready = true;
            for (id, (tx, legs, gross)) in &rounds {
                assert!(seen.insert(tx) && legs.iter().all(|nf| burns.insert(*nf)), "repeated XMR payment");
                let amounts: Vec<_> = outputs.iter().filter(|o| &o.tx_hash == tx).map(|o| o.amount).collect();
                let receipt = receiver.transfer_fee(tx).expect("XMR receipt");
                let Some(net) = xmr_exit_batch(gross, amounts, receipt) else { ready = false; break };
                total = total.checked_add(net).expect("payout sum");
                let rt = sim.rt(0);
                let node = rt.node();
                let asset = node.ledger_here(crate::peg::COIN_XMR_ASSET_ID);
                ready &= node.release_kept.iter().any(|(a, t, b, _)| *a == asset && t == id && b == legs)
                    && node.release_kept_fold.iter().any(|(k, h)| *k == (asset, *id) && *h <= node.payout_final_height());
            }
            if ready && burns.len() == pieces.len() && (0..2).all(|i| {
                let rt = sim.rt(i);
                burns.iter().all(|nf| rt.node().burn_on_chain(nf) == Some(true) && !rt.node().peg().release_pending(nf))
            }) && sim.one_chain_between(0, 1)
                && sim.xmr().holding_balance(std::slice::from_ref(&redeem_to)) == (total, total)
            {
                assert!(redemption_matches(value, &verdict["redemption_pairing"], &burns) == Some(true),
                    "XMR releases disagree with the reopened wallet plan");
                return;
            }
        }
        if step < 360 { sim.run(1_000, 10_000); }
    }
    panic!("XMR exit missing matching unlocked outputs or a settled release");
}

// An empty book is evidence of removal only after both peers recorded
// the exact deposit funded by this wallet flow. Peers can fold on different ticks.
fn observe_xmr_deposit(sim: &NetSim, deposit: Option<[u8; 32]>, minted: &mut [bool; 2]) {
    if let Some(id) = deposit {
        for (i, seen) in minted.iter_mut().enumerate() {
            *seen |= sim.rt(i).node().peg().deposit_minted(&id);
        }
    }
}

/// ⭐⭐ XMR-REMINT — A MINTED MONERO DEPOSIT IS SWEPT INTO THE RESERVE AND LEAVES THE MINTED BOOK ON EVERY NODE (A-F114, XMR-DEPOSIT-BOOK;
/// the `xmr-remint` check, `net/xmr_remint.py`, ported; lane speed5-tests 2026-12-11). The xmr-bridge set-up through the mint, from the
/// shipped wallet (`live_xmr_exit`: the deposit of what the card asks mints, then the person redeems from the card). A deposit stands
/// in the minted book (`confidential_deposit_ids`) from its mint until a block-carried release sweeps it (`release_confirm`, the
/// only remover); so once the flow has minted, both nodes' books must come to hold NO deposit — the sweep folded on each.
/// TWO-PARTY-REVIEWED: each node's own peg ledger is read; the coins move on simulated Monero, a chain no node writes.
#[test]
fn sim_ui_xmr_remint_a_minted_deposit_is_swept_and_leaves_the_minted_book_on_both_nodes() {
    let _serial = crate::xmr_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xF5_2026_1211_0114u64;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch).with_band_double().with_measured_final_step().with_sim_monero(seed, 5_000).boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    let mut t = 0u64;
    while !(0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()) && t < 900_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()), "PRECONDITION: both nodes hold the chain's Monero mark");
    let redeem_to = crate::xmr_rpc::WalletRpc::from_env().expect("a Monero wallet of the person's own on the simulated chain").address().expect("its address");
    let deposit = std::cell::Cell::new(None);
    let mut foreign = None;
    let mut minted = [false; 2];
    let (verdict, _core) = run_ui_ticking(&mut sim, "live_xmr_exit", 0, serde_json::json!({ "redeem_to": redeem_to, "usd": 40, "wait_ms": 900_000 }), 2_400, |sim, v| {
        if let Some(addr) = v.get("xmr_deposit").and_then(|a| a.as_str()) {
            let atomic = xmr_atomic(&v["xmr_amount"]).unwrap_or_else(|| panic!("the card's Monero amount reads: {v}"));
            assert!(atomic > 0 && deposit.get().is_none(), "expected a single positive XMR deposit");
            let id = crate::peg::deposit_id_for_reserve_address(addr);
            assert!((0..2).all(|i| !sim.rt(i).node().peg().deposit_minted(&id)));
            deposit.set(Some(id));
            let funding = sim.xmr().fund(addr, atomic).expect("simulated Monero pays exactly what the card asks");
            foreign = Some((funding, atomic));
            sim.xmr().mine(1);
            assert_eq!(sim.xmr().received_atomic(addr), Some(atomic), "foreign deposit amount differs");
        }
    }, |s| observe_xmr_deposit(s, deposit.get(), &mut minted));
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ xmr-remint: the deposit never minted through the shipped wallet: {verdict}");
    let (funding, atomic) = foreign.expect("no XMR funding transaction");
    let books = |sim: &NetSim| -> Vec<usize> { (0..2).map(|i| sim.rt(i).node().peg().minted_deposit_count_for_test()).collect() };
    let mut seen = books(&sim);
    for _ in 0..720 {
        observe_xmr_deposit(&sim, deposit.get(), &mut minted);
        if minted == [true; 2] && seen.iter().all(|&n| n == 0) {
            break;
        }
        sim.xmr().mine(1);
        sim.run(5_000, 10_000);
        seen = books(&sim);
    }
    assert!(minted == [true; 2], "the funded XMR deposit was never observed minted on both peers");
    assert!(sim.xmr().confirmed_deposit_sweep(&funding, atomic),
        "the exact funded XMR output must reach its reserve net of the confirmed sweep fee");
    assert!(sim.one_chain_between(0, 1), "the peers disagree after the XMR sweep");
    assert!(seen.iter().all(|&n| n == 0), "⛔ A-F114 xmr-remint: the minted deposit never left the minted book (node 0, node 1 hold {seen:?}): custody never swept it");
}

/// ⭐⭐ UI-SWAP — HELD COINS SWAPPED AND PROVIDED THROUGH THE SAT POOLS, FROM THE SHIPPED WALLET (`ui_live_coin_swaps.py` ported onto
/// the simulator; AGENTS.md §1 TRUE NORTH STAR "swap" and "liquidity that funds itself"). Both SAT pools are opened by the launch files
/// the simulated chain is raised on; simulated Bitcoin and simulated Monero stand where the rig ran Core and monerod. The flow
/// `live_coin_swaps` reports the page's own Bitcoin address and the simulator pays it 0.01 BTC (one block); held BTC swaps to SAT and
/// the SAT shows; that SAT is deposited into the Bitcoin pool on the Earn page, becomes a position at the pool's deposit batch and is
/// withdrawn at its Earn batch, its SAT coming back; the page reports its Monero address and the simulator pays it 1 XMR (12 blocks,
/// Monero's unlock); held XMR swaps to BTC and the Bitcoin holding grows; held BTC swaps to XMR and the Monero holding grows. Every
/// claim is what the page shows; the coins arrive on chains no node writes. TWO-PARTY-REVIEWED: holdings are read from the foreign
/// chains through the wallet's own sources, never from the wallet's own word.
///
/// This test runs the flow's swap part (`part: "swap"`: held BTC → SAT, the SAT shows); the Earn part is
/// `sim_ui_sat_paid_to_the_wallet_is_provided_to_the_bitcoin_pool_and_withdrawn` and the Monero half
/// `sim_ui_held_monero_swaps_to_bitcoin_and_back_through_the_sat_pools`. A-F306 SPEED (lane speed5-tests, 2026-12-10): one flow
/// of both halves reached the Earn deposit at 264 s of wall (c55c56cd0) and could not finish inside the 600 s ceiling.
/// COIN-SWAPS-PROOF-SPEED (lane speed5-tests, 2026-12-10): the swap and the Earn steps are two tests. MEASURED why: on e84b564a1
/// the swap's SAT showed at 96 s of wall and the deposit was sent at 103 s; the position and the withdrawal (four more DeFi
/// batches, ~260 simulated seconds at ~3 simulated s a wall s) could not fit the 120 s end.
#[test]
fn sim_ui_held_bitcoin_swaps_to_sat_through_the_bitcoin_pool() {
    coin_swaps_half("swap");
}

/// ⭐⭐ UI-EARN — SAT A PERSON IS PAID IS PROVIDED TO THE BITCOIN POOL AND WITHDRAWN, FROM THE SHIPPED WALLET (`live_coin_swaps`
/// with `part: "earn"`): node 0's operator wallet (its rewards' own recipient, provisioned before the page's wallet exists, so the
/// page's wallet never holds a reward) pays the page 0.02 SAT from the Send screen's any-amount path, as `ui_flow.py
/// send_sat_notes` does on the rig; the SAT shows on the Earn page; half of that one note, typed, is quoted with no USDm cost;
/// Deposit opens one confirmation naming the dollars; the deposit becomes a position in the Bitcoin pool at its deposit batch; the
/// other half comes back as change; Withdraw opens one confirmation naming the share and its fees; the withdrawn SAT comes back.
/// TWO-PARTY-REVIEWED: every claim is what the page shows from the chain; the payer is another wallet, never the page's own word.
#[test]
fn sim_ui_sat_paid_to_the_wallet_is_provided_to_the_bitcoin_pool_and_withdrawn() {
    coin_swaps_half("earn");
}

/// ⭐⭐ UI-SWAP, THE MONERO HALF (`live_coin_swaps` with `part: "xmr"`): the page reports its Monero address and the simulator pays
/// it 1 XMR (12 blocks, Monero's unlock); held XMR swaps to BTC and the Bitcoin holding grows; held BTC swaps to XMR and the Monero
/// holding grows — each arrival read by the wallet from the simulated foreign chain. TWO-PARTY-REVIEWED: the same assertions the
/// whole flow makes for these steps, on the same launched two-node chain.
#[test]
fn sim_ui_held_monero_swaps_to_bitcoin_and_back_through_the_sat_pools() {
    coin_swaps_half("xmr");
}

/// The launched two-node chain with both SAT pools, simulated Bitcoin and Monero and both price marks, and one half of the shipped
/// `live_coin_swaps` flow run on it.
fn coin_swaps_half(part: &str) {
    let _btc_serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let _xmr_serial = crate::xmr_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0x5A_2026_1209u64;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch)
        .with_band_double()
        .with_measured_final_step()
        // COIN-SWAPS-PROOF-SPEED item 3 (lane speed5-tests, 2026-12-10; docs/COIN-SWAPS-PROOF-SPEED-DEEP-AUDIT-20261210.md): Bitcoin
        // mines every 5 s of simulated time, as the simulated Monero does. A swap's own payment still waits for its confirmation
        // (`btc_watch::required_confirmations`); only the up-to-60 s wait for the next block (~26-85 s of wall at the measured clock
        // pace) is gone. The claim is unchanged: a block interval is the simulator's parameter, not a chain rule.
        .with_sim_bitcoin(seed, 5_000)
        .with_sim_monero(seed, 5_000)
        .boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    // the Earn part's payer: node 0's operator wallet, made its rewards' recipient BEFORE the page's wallet exists (a test build
    // otherwise seals them to a recipient no wallet holds, `operator_wallet_provisions`), funded 1 USDm for the network fee every
    // payment pays (SAT-PRIV leg B); it holds the SAT node 0 mines from here on
    const PAY_SAT: u64 = 2_000_000; // 0.02 SAT: one first-era reward covers it (`satoshi::INITIAL_REWARD`)
    let payer = (part == "earn").then(|| {
        sim.operator_wallet_provisions(0);
        let url = sim.serve_rpc(0);
        let w = crate::harness::real_node_journey::wallet::RealWallet::create("earnpay", "operator0", &url).unwrap_or_else(|e| panic!("⛔ UI-EARN: the payer wallet: {e}"));
        publish_wallet_credit(&sim, 0, &w.address, 100_000_000);
        w
    });
    bitcoin_priced(&mut sim);
    if let Some(w) = payer.as_ref() {
        let sat_key: String = crate::satoshi::asset_tag().iter().flat_map(|l| l.to_le_bytes()).map(|b| format!("{b:02x}")).collect();
        let (mut sat, mut usdm, t0) = (0.0f64, 0u64, sim.now_ms());
        while (sat * 1e8 < PAY_SAT as f64 || usdm == 0) && sim.now_ms().saturating_sub(t0) < 900_000 {
            if let Ok(b) = run_meshing(&mut sim, w, &["refresh", "balance"]).and_then(|l| harness_op(&l, "balance")) {
                sat = b["result"]["assets"][&sat_key].as_f64().or_else(|| b["assets"][&sat_key].as_f64()).unwrap_or(0.0);
                usdm = b["result"]["atomic"].as_u64().or_else(|| b["atomic"].as_u64()).unwrap_or(0);
            }
            sim.run(1_000, 10_000);
        }
        assert!(sat * 1e8 >= PAY_SAT as f64 && usdm > 0, "PRECONDITION: node 0's operator wallet holds the SAT it pays and its fee money ({sat} SAT, {usdm} USDm atomic)");
    }
    // only the Monero half reads the chain's Monero mark (its XMR → BTC quote)
    let mut t = 0u64;
    while part == "xmr" && !(0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()) && t < 900_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!(part != "xmr" || (0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()), "PRECONDITION: both nodes hold the chain's Monero mark");
    let (verdict, _core) = run_ui(&mut sim, "live_coin_swaps", 0, serde_json::json!({ "wait_ms": 900_000, "part": part }), 2_400, |sim, v| {
        if let (Some(addr), Some(w)) = (v.get("address").and_then(|a| a.as_str()).filter(|_| v.get("want_sat").is_some()), payer.as_ref()) {
            let paid = run_meshing(sim, w, &["refresh", &format!("assetpay {addr} SAT {PAY_SAT}")]).and_then(|l| harness_op(&l, "assetpay"));
            eprintln!("[ui-sim] node 0's operator wallet pays the page {PAY_SAT} SAT atomic: {}", paid.as_ref().map(|_| "published".to_string()).unwrap_or_else(|e| e.clone()));
            paid.unwrap_or_else(|e| panic!("⛔ UI-EARN: the operator could not pay the page SAT: {e}"));
        }
        if let Some(addr) = v.get("btc_address").and_then(|a| a.as_str()) {
            sim.btc().fund(addr, 1_000_000).expect("simulated Bitcoin pays the page's own address 0.01 BTC");
            sim.btc().mine(1);
        }
        if let Some(addr) = v.get("xmr_address").and_then(|a| a.as_str()) {
            sim.xmr().fund(addr, 1_000_000_000_000).expect("simulated Monero pays the page's own address 1 XMR");
            sim.xmr().mine(12);
        }
        // ⭐ A-F306 SPEED (lane speed5-tests, 2026-12-10): a SAT deposit counts only in the first trading batch after the next Earn
        // window (`defi_earn::EARN_WINDOW_MS`, one hour of chain time); the page said it is queued for it. Simulated time is free:
        // the mesh's clock moves to five minutes before that window's boundary with no step between (`NetSim::skip_to`: what a
        // daemon sees after an idle stretch), and the chain runs those last minutes and the boundary at its own pace. No chain
        // constant changes. MEASURED why: 8b127d3ca reached the deposit at sim 600 s and the 600 s wall ceiling at sim 2,220 s
        // (3.7x), about 1,000 s of wall short of the window.
        // COIN-SWAPS-PROOF-SPEED (lane speed5-tests, 2026-12-10): the page says so for the deposit AND for the withdrawal (paid at
        // the next window's Earn batch), and the clock stops ONE minute before the boundary, not five: the wallet sends a queued
        // deposit only once the pool opens after the boundary, so the chain runs that minute and the boundary at its own pace.
        // MEASURED why: on 9074b2065 the five minutes cost ~50 s of the 120 s wall, and the withdrawal's window was never skipped
        // (an hour of chain time, ~600 s of wall at the measured ~6 simulated s per wall s).
        if v.get("earn_waits_window").is_some() {
            let w = crate::defi_earn::EARN_WINDOW_MS;
            let at = (sim.now_ms() / w + 1) * w;
            let to = at.saturating_sub(60_000);
            eprintln!("[ui-sim] the page waits for the Earn window at sim {} s: the clock moves from {} s to {} s", at / 1000, sim.now_ms() / 1000, to.max(sim.now_ms()) / 1000);
            sim.skip_to(to);
        }
    });
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ UI-SWAP: the shipped coin-swaps flow failed: {verdict}");
}

// The existing simulated Bisq and Haveno feeds carry only BTC and XMR. For this
// journey both also quote ETH at $3,000, in their respective native units.
fn eth_holding_relay(i: usize, now: u64) -> Option<Vec<u8>> {
    use serde_json::{json, Value};
    let body = sim_relay(i, now)?;
    let mut relay: Value = serde_json::from_slice(&body).ok()?;
    if let Some(rows) = relay["data"].as_array_mut() {
        rows.push(if rows.first()?.get("currencyCode").is_some() {
            json!({"currencyCode":"ETH","price":0.05,"timestampSec":now / 1000})
        } else {
            json!({"baseCurrencyCode":"XMR","counterCurrencyCode":"ETH","price":0.05,"timestampMs":now})
        });
    }
    serde_json::to_vec(&relay).ok()
}

fn eth_quantity(v: &serde_json::Value) -> Option<u128> {
    let digits = v.as_str()?.strip_prefix("0x")?;
    if digits.len() > 1 && digits.starts_with('0') || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(digits, 16).ok()
}

// Bind the wallet submission to a successful, finalized transfer. The fee
// shown at confirmation is a ceiling. Only actual gas belongs in the debit.
fn eth_transfer_matches(
    sent: &serde_json::Value, receipt: &serde_json::Value, finalized: &serde_json::Value,
    from: &str, to: &str, opening: u128, amount: u128, debit_balance: u128, credit_balance: u128,
) -> Option<()> {
    if sent["verdict"] != "PUBLISHED" || sent["sent_atomic"] != amount.to_string() { return None; }
    let cap = sent["fee_atomic"].as_str()?.parse::<u128>().ok()?;
    eth_settled_transfer(sent["txid"].as_str()?, cap, receipt, finalized, from, to, opening, amount, debit_balance, credit_balance)
}

fn eth_settled_transfer(
    tx: &str, cap: u128, receipt: &serde_json::Value, finalized: &serde_json::Value,
    from: &str, to: &str, opening: u128, amount: u128, debit_balance: u128, credit_balance: u128,
) -> Option<()> {
    let hash = |s: &str| s.len() == 66 && s.starts_with("0x") && s[2..].bytes().all(|c| c.is_ascii_hexdigit()) && s[2..].bytes().any(|c| c != b'0');
    let fee = eth_quantity(&receipt["gasUsed"])?.checked_mul(eth_quantity(&receipt["effectiveGasPrice"])?)?;
    let height = eth_quantity(&receipt["blockNumber"])?;
    (amount > 0 && hash(tx) && receipt["transactionHash"] == tx && receipt["status"] == "0x1"
        && receipt["from"].as_str()?.eq_ignore_ascii_case(from) && receipt["to"].as_str()?.eq_ignore_ascii_case(to)
        && !from.eq_ignore_ascii_case(to) && height > 0 && height == eth_quantity(&finalized["number"])?
        && hash(receipt["blockHash"].as_str()?) && receipt["blockHash"] == finalized["hash"]
        && fee > 0 && fee <= cap && opening.checked_sub(amount)?.checked_sub(fee)? == debit_balance
        && credit_balance == amount).then_some(())
}

// One-time reserve address on the simulated EVM. Compare actual gas and
// both final balances before the wallet asks for the USDm mint.
fn fund_eth_reserve(
    rpc: impl Fn(&str, serde_json::Value) -> Result<serde_json::Value, String>,
    from: &str, to: &str, atomic: u64,
) -> Result<(), String> {
    use serde_json::json;
    let qty = |v: &serde_json::Value| eth_quantity(v).ok_or_else(|| "invalid Ethereum quantity".to_string());
    let balance = |a: &str, at: &str| qty(&rpc("eth_getBalance", json!([a, at]))?);
    let opening = balance(from, "latest")?;
    if atomic == 0 || balance(to, "latest")? != 0 { return Err("expected a fresh reserve address".into()); }
    let amount = u128::from(atomic) * crate::eth_vault::WEI_PER_ATOM;
    let args = json!([{"from":from,"to":to,"value":format!("0x{amount:x}")}]);
    let gas = qty(&rpc("eth_estimateGas", args.clone())?)?;
    let cap = gas.checked_mul(qty(&rpc("eth_gasPrice", json!([]))?)?).ok_or("fee overflow")?;
    let tx = rpc("eth_sendTransaction", args)?;
    rpc("anvil_mine", json!(["0x46"]))?;
    let receipt = rpc("eth_getTransactionReceipt", json!([tx]))?;
    let tip = rpc("eth_getBlockByNumber", json!(["finalized",false]))?;
    if qty(&receipt["blockNumber"])? > qty(&tip["number"])? { return Err("deposit still pending".into()); }
    let block = rpc("eth_getBlockByNumber", json!([receipt["blockNumber"],false]))?;
    eth_settled_transfer(tx.as_str().ok_or("missing deposit transaction")?, cap, &receipt, &block, from, to, opening, amount,
        balance(from, "finalized")?, balance(to, "finalized")?).ok_or_else(|| "Ether deposit, gas or final balances differ".into())
}

#[test]
fn eth_payment_needs_the_exact_final_block_and_both_balances() {
    use serde_json::json;
    let tx = format!("0x{}", "ab".repeat(32));
    let block = format!("0x{}", "cd".repeat(32));
    let sent = json!({"verdict":"PUBLISHED","sent_atomic":"25","fee_atomic":"7","txid":tx});
    let receipt = json!({"transactionHash":tx,"status":"0x1","from":"payer","to":"receiver",
        "blockNumber":"0x9","blockHash":block,"gasUsed":"0x2","effectiveGasPrice":"0x3"});
    let final_block = json!({"number":"0x9","hash":block});
    let matches = |r: &serde_json::Value, f: &serde_json::Value, a, b| eth_transfer_matches(&sent, r, f, "payer", "receiver", 100, 25, a, b).is_some();
    assert!(matches(&receipt, &final_block, 69, 25));
    for (a, b) in [(68, 25), (70, 25), (69, 24), (69, 26)] {
        assert!(!matches(&receipt, &final_block, a, b));
    }
    for (field, value) in [("status","0x0"), ("transactionHash",&block[..]), ("blockHash",&tx[..]), ("blockNumber","0xa"),
        ("from","another"), ("to","another"), ("gasUsed","0x0"), ("effectiveGasPrice","0x4"), ("gasUsed","0xffffffffffffffffffffffffffffffff")] {
        let mut wrong = receipt.clone();
        wrong[field] = json!(value);
        assert!(!matches(&wrong, &final_block, 69, 25), "{field}");
    }
    let mut above_cap = receipt.clone();
    above_cap["effectiveGasPrice"] = json!("0x4");
    assert!(!matches(&above_cap, &final_block, 67, 25));
}

// Advance only the normal mesh clock while the second wallet is open.
// Never forward addresses or wallet report contents into progress logs.
struct NativeReceiver(UiProc, &'static str);

impl NativeReceiver {
    fn wait(&mut self, sim: &mut NetSim, until: std::time::Instant, field: &str) -> serde_json::Value {
        let pace = sim_pace_start(sim);
        while std::time::Instant::now() < until {
            loop {
                match self.0.rx.try_recv() {
                    Ok(v) if field != "credit" && v["t"] == "emit" && v.get(field).is_some() => return v[field].clone(),
                    Ok(v) if v.get("ok").is_some() => {
                        assert!(field == "credit" && v["ok"] == true && v[self.1] == true, "recipient stopped before {field}");
                        while std::time::Instant::now() < until {
                            if let Some(status) = self.0.child.try_wait().expect("recipient exit") {
                                assert!(status.success(), "recipient harness rejected the report");
                                return v[self.1].clone();
                            }
                            std::thread::yield_now();
                        }
                        panic!("recipient did not finish");
                    }
                    Ok(v) => assert!((v["t"] != "core" || v["cmd"] == "wallet_queued_sends") && v["step"]["ok"] != false,
                        "unexpected recipient action or failed step"),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(_) => panic!("recipient exited before {field}"),
                }
            }
            sim.run(500, 10_000);
            sim_pace(&pace, sim);
        }
        panic!("recipient timed out before {field}");
    }
}

impl Drop for NativeReceiver {
    fn drop(&mut self) {
        if !self.0.exited() {
            let _ = self.0.child.kill();
            let _ = self.0.child.wait();
        }
    }
}

/// Two shipped wallets read different accounts from a single simulated
/// Zcash ledger. Compare the payment in the recipient's wallet, the change
/// at the sender and the exact consumed and created notes. The confirmation
/// threshold is the foreign chain's simulated spendability rule.
#[test]
fn sim_ui_held_zcash_matches_the_reviewed_payment_and_payee_note() {
    use serde_json::json;
    use sha3::{Digest, Sha3_256};
    let start = std::time::Instant::now();
    let until = start + std::time::Duration::from_secs(90);
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), 0x2EC_2026_1213, &launch)
        .with_band_double().with_measured_final_step().boot_from_disk_launched(&launch);
    one_chain_with_custody(&mut sim);
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).expect("per-run receipt comparison");
    let nonce = hex_lower(&nonce);
    let dir = std::env::temp_dir().join(format!("sim-zec-wallet-{}-{}", std::process::id(), &nonce[..12]));
    let zec = super::zec_sim::ZecSim::start(&dir);
    // The independent payee needs a positive scanned tip even before any funding.
    zec.chain.lock().unwrap_or_else(|e| e.into_inner()).generate(1);
    let client = zec.light_bin();
    let flow = "live_zec_holding";
    let open = |url: String, args: serde_json::Value| {
        UiProc::start_with_clients(flow, &url, &args, crate::xmr_sim::installed(), Some((&zec.url, &client)))
            .expect("start isolated Zcash wallet")
    };
    let recipient = open(sim.serve_rpc(1), json!({"zec_receiver":true,"wait_ms":60_000}));
    let mut receiver = NativeReceiver(recipient, "zec_credit");
    let to = receiver.wait(&mut sim, until, "zec_address").as_str().filter(|s| !s.is_empty())
        .expect("empty receiving wallet").to_owned();
    let sender = open(sim.serve_rpc(0), json!({"zec_to":to, "zec_send":"0.25", "zec_check_nonce":nonce, "wait_ms":30_000}));
    let mut source = None;
    let mut comparison = None;
    let remaining = until.saturating_duration_since(std::time::Instant::now()).as_secs();
    let (report, core) = drive_started_ui(&mut sim, flow, sender, remaining, |_, event| {
        let mut chain = zec.chain.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(address) = event["zec_address"].as_str() {
            assert!(address != to && source.replace(address.to_owned()).is_none(), "distinct wallets funded once");
            chain.coinbase(address, 100_000_000);
            chain.generate(crate::zec_watch::CONFIRMATIONS - 1);
        } else {
            assert!(source.is_some() && event["zec_sent"] == true && comparison.is_none());
            comparison = Some(event["zec_check"].as_str().expect("wallet comparison").to_owned());
            chain.generate(crate::zec_watch::CONFIRMATIONS);
        }
    }, |_| {});
    assert!(report["ok"] == true && report["zec_change"] == true, "sender must see exact spendable change");
    let mut calls = core.iter().filter(|v| v["cmd"] == "wallet_zec_send");
    let answer = &calls.next().expect("one native submission")["value"];
    assert!(calls.next().is_none() && answer["verdict"] == "PUBLISHED" && answer["sent_atomic"] == "25000000"
        && answer["fee_atomic"] == "10000", "one reviewed input and two outputs");
    let id = answer["txid"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("one Zcash transaction");
    let expected = hex_lower(&Sha3_256::digest(format!("{nonce}{}", id.to_ascii_lowercase()).as_bytes()));
    assert!(comparison.as_ref() == Some(&expected), "the submitted transaction must be the one reviewed in this run");
    assert!(receiver.wait(&mut sim, until, "credit") == true);
    let same_payment = zec.chain.lock().unwrap_or_else(|e| e.into_inner()).wallet_payment(
        &source.expect("funded sender"), &to, hex32_of(Some(id)).expect("32-byte id"), 25_000_000, 10_000);
    assert!(same_payment && sim.one_chain_between(0, 1) && std::time::Instant::now() < until);
    for fact in ["debit", "fees", "credit", "final"] {
        eprintln!("[ui-step] {flow} wall {} s sim {} ms PASS outcome wallet_zec_send {fact}", start.elapsed().as_secs(), sim.now_ms());
    }
}

// Run only at the end of a paired journey, after the recipient process
// exits successfully and the foreign ledgers agree on the same transfer.
fn settled_native_send(sim: &NetSim, start: std::time::Instant, asset: &str) {
    assert!(sim.one_chain_between(0, 1), "native wallet nodes lost their shared history");
    assert!(matches!(asset, "btc" | "xmr" | "eth" | "sol"));
    for fact in ["debit", "fees", "credit", "final"] {
        eprintln!("[ui-step] live_{asset}_holding wall {} s sim {} ms PASS outcome wallet_{asset}_send {fact}",
            start.elapsed().as_secs(), sim.now_ms());
    }
}

// One input and two outputs in this Bitcoin journey. Derive the fee
// from the observed outputs on each ledger after the payee readback.
fn bitcoin_pair_agrees(
    opening: u64, approved: (u64, u64, u64), credit: u64, change: u64, confirmations: u64,
) -> bool {
    let (sent, fee, returned) = approved;
    confirmations >= 6 && sent > 0 && fee > 0 && credit == sent && change == returned
        && opening.checked_sub(credit).and_then(|v| v.checked_sub(change)) == Some(fee)
}

#[test]
fn bitcoin_pair_requires_confirmed_credit_and_exact_cost() {
    let agrees = |paid, change, depth| bitcoin_pair_agrees(1_000_000, (400_000, 308, 599_692), paid, change, depth);
    assert!(agrees(400_000, 599_692, 6));
    assert!(!agrees(400_000, 599_692, 5));
    assert!(!agrees(399_999, 599_693, 6));
    assert!(!agrees(400_000, 599_691, 6));
    assert!(!bitcoin_pair_agrees(999_999, (400_000, 308, 599_692), 400_000, 599_692, 6));
}

/// Two separate wallet installs, node watchers and Bitcoin UTXO sets.
/// Only the signed transaction crosses the simulated network. Six mined
/// blocks are an observation of confirmations, not irreversible finality.
#[test]
fn sim_ui_held_bitcoin_reconciles_both_wallets_and_the_peer_transaction() {
    let observation_start = std::time::Instant::now();
    use serde_json::json;
    use crate::btc_sim;
    let _serial = btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xb7_2026_1213;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch)
        .with_band_double().with_measured_final_step()
        .with_sim_bitcoin(seed, u64::MAX) // advance both foreign clocks explicitly at the wallet observations
        .boot_from_disk_launched(&launch);
    let peer = sim.as_node(1, || btc_sim::attach_peer(seed));
    let local = sim.as_node(0, || btc_sim::installed().expect("payer Bitcoin source"));
    assert!(!std::sync::Arc::ptr_eq(&local, &peer));
    assert!(sim.as_node(1, || btc_sim::installed().is_some_and(|s| std::sync::Arc::ptr_eq(&s, &peer))));
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "custody on both nodes");
    bitcoin_priced(&mut sim);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(110);
    let args = json!({"btc_receiver":true,"wait_ms":90_000});
    let mut receiver = NativeReceiver(UiProc::start("live_btc_holding", &sim.serve_rpc(1), &args).expect("second BTC wallet"), "btc_confirmed");
    let to = receiver.wait(&mut sim, until, "btc_address").as_str().expect("Bitcoin recipient").to_owned();
    let args = json!({"btc_paired":true,"btc_to":to,"btc_send":"0.004","wait_ms":90_000});
    let mut payer = None;
    let mut delivered = None;
    let remaining = until.saturating_duration_since(std::time::Instant::now()).as_secs();
    let (report, core) = run_ui(&mut sim, "live_btc_holding", 0, args, remaining, |sim, event| {
        if let Some(addr) = event["btc_address"].as_str() {
            assert!(addr != to && payer.replace(addr.to_owned()).is_none());
            let mut a = local.lock().expect("sender");
            let mut b = peer.lock().expect("receiver");
            assert!(a.utxos(addr).expect("valid source").is_empty() && b.utxos(&to).expect("valid destination").is_empty());
            assert!(a.fund(addr, 1_000_000).expect("fund locally") == b.fund(addr, 1_000_000).expect("peer funding"));
            for chain in [&mut *a, &mut *b] {
                chain.mine(1);
                assert_eq!(chain.received_sats(addr), 1_000_000);
                assert_eq!(chain.received_sats(&to), 0);
            }
        }
        if let Some(sent) = event["btc_sent"].as_bool() {
            assert!(sent && delivered.is_none());
            let wire = local.lock().expect("sender").last_wire.take().expect("signed transfer");
            let id = {
                let mut b = peer.lock().expect("receiver");
                assert!(b.utxos(&to).expect("recipient").is_empty(), "no credit before relay");
                b.broadcast(&wire).expect("peer validates the actual signed bytes")
            };
            assert_eq!(receiver.wait(sim, until, "btc_pending"), true);
            for engine in [&local, &peer] {
                let mut chain = engine.lock().expect("Bitcoin source");
                assert_eq!(chain.tx_confirmations(&id), Some(0));
                assert_eq!(chain.received_sats(&to), 0);
                chain.mine(6);
                assert_eq!(chain.tx_confirmations(&id), Some(6));
                assert!(chain.utxos(payer.as_deref().expect("funded payer")).expect("spent input").is_empty());
                let coins = chain.utxos(&to).expect("receiver");
                assert!(coins.len() == 1 && coins[0].value_sats == 400_000 && coins[0].vout == 0 &&
                    coins[0].confirmations == 6 && crate::btc_tx::txid_display_hex(&coins[0].txid) == id);
                assert_eq!(chain.tx_out(&id, 1).map(|o| o.0), Some(599_692));
                assert!(chain.tx_out(&id, 2).is_none());
            }
            delivered = Some(id);
        }
    });
    assert!(report["ok"] == true && report["btc_change"] == true);
    let mut answers = core.iter().filter(|r| r["cmd"] == "wallet_btc_send");
    let r = &answers.next().expect("one approved send")["value"];
    assert!(answers.next().is_none() && r["verdict"] == "PUBLISHED" && r["txid"] == delivered.expect("one peer delivery"));
    assert!(r["sent_sats"] == 400_000 && r["fee_sats"] == 308 && r["change_sats"] == 599_692);
    assert_eq!(receiver.wait(&mut sim, until, "credit"), true);
    let tx = r["txid"].as_str().expect("Bitcoin transaction");
    let terms = (r["sent_sats"].as_u64().expect("paid"), r["fee_sats"].as_u64().expect("fee"),
        r["change_sats"].as_u64().expect("change"));
    for engine in [&local, &peer] {
        let chain = engine.lock().expect("Bitcoin readback");
        let coins = chain.utxos(&to).expect("recipient outputs");
        let [coin] = coins.as_slice() else { panic!("expected one unspent recipient output") };
        let change = chain.tx_out(tx, 1).expect("change output").0;
        assert!(crate::btc_tx::txid_display_hex(&coin.txid) == tx && coin.vout == 0
            && chain.tx_out(tx, 2).is_none()
            && bitcoin_pair_agrees(1_000_000, terms, coin.value_sats, change, coin.confirmations));
    }
    settled_native_send(&sim, observation_start, "btc");
}

/// Two wallet processes use separate simulated Monero ledgers. The
/// recipient sees the transfer locked before either side may spend it.
/// This exercises the wallet RPC contract, not external Monero signatures.
#[test]
fn sim_ui_held_monero_reconciles_peer_unlock_fee_and_change() {
    let observation_start = std::time::Instant::now();
    use crate::xmr_sim::{self, SimMonero, SPEND_LOCK_BLOCKS};
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    const START: u64 = 1_000_000_000_000;
    const AMOUNT: u64 = 300_000_000_000;
    const FEE: u64 = 36_400_000;
    const CHANGE: u64 = START - AMOUNT - FEE;
    let _serial = xmr_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let until = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let seed = 0x78_2026_1213;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch)
        .with_band_double().with_measured_final_step()
        .with_sim_monero(seed, u64::MAX)
        .boot_from_disk_launched(&launch);
    let local = xmr_sim::installed().expect("payer chain");
    let peer = Arc::new(Mutex::new(SimMonero::new(seed)));
    assert!(!Arc::ptr_eq(&local, &peer));
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "custody on both nodes");
    let priced = |s: &NetSim| (0..2).all(|i| s.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some());
    for _ in 0..900 {
        if priced(&sim) || std::time::Instant::now() >= until { break; }
        sim.run(1_000, 10_000);
    }
    assert!(priced(&sim), "both nodes need the XMR mark");
    let child = UiProc::start_with_clients("live_xmr_holding", &sim.serve_rpc(1),
        &json!({"xmr_receiver":true, "wait_ms":15_000}), Some(Arc::clone(&peer)), None).expect("recipient wallet");
    let mut receiver = NativeReceiver(child, "xmr_unlocked");
    let to = receiver.wait(&mut sim, until, "xmr_address").as_str().expect("recipient address").to_owned();
    let args = json!({"xmr_paired":true, "xmr_send":"0.3", "xmr_to":to, "wait_ms":15_000});
    let mut payer = None;
    let mut delivered = None;
    let remaining = until.saturating_duration_since(std::time::Instant::now()).as_secs();
    let (report, core) = run_ui(&mut sim, "live_xmr_holding", 0, args, remaining, |sim, event| {
        if let Some(addr) = event["xmr_address"].as_str() {
            assert!(addr != to && payer.replace(addr.to_owned()).is_none());
            let mut a = local.lock().expect("payer chain");
            let mut b = peer.lock().expect("recipient chain");
            assert!(a.fund(addr, START).expect("payer funding") == b.fund(addr, START).expect("peer funding"));
            for chain in [&mut *a, &mut *b] {
                chain.mine(SPEND_LOCK_BLOCKS);
                assert_eq!(chain.holding_balance(&[addr.to_owned()]), (START, START));
                assert_eq!(chain.holding_balance(std::slice::from_ref(&to)), (0, 0));
            }
        }
        if let Some(sent) = event["xmr_sent"].as_bool() {
            assert!(sent && delivered.is_none());
            let from = std::slice::from_ref(payer.as_ref().expect("funded payer"));
            let recipient = std::slice::from_ref(&to);
            let tx = local.lock().expect("payer chain").pending_holding().expect("one wallet transfer");
            assert_eq!(tx.fee, FEE);
            {
                let mut b = peer.lock().expect("peer chain");
                assert_eq!(b.tx_confirmations(&tx.txid), None);
                assert_eq!(b.holding_balance(from), (START, START));
                b.relay_holding(from, &tx).expect("peer validates against its own outputs");
                assert!(b.relay_holding(from, &tx).is_err(), "duplicate delivery");
            }
            for engine in [&local, &peer] {
                let mut chain = engine.lock().expect("Monero ledger");
                assert_eq!(chain.tx_confirmations(&tx.txid), Some(0));
                chain.mine(SPEND_LOCK_BLOCKS - 1);
                assert_eq!(chain.holding_balance(recipient), (AMOUNT, 0));
                assert_eq!(chain.holding_balance(from), (CHANGE, 0));
            }
            assert_eq!(receiver.wait(sim, until, "xmr_locked"), true);
            for engine in [&local, &peer] {
                let mut chain = engine.lock().expect("Monero ledger");
                chain.mine(1);
                assert_eq!(chain.tx_confirmations(&tx.txid), Some(SPEND_LOCK_BLOCKS));
                assert_eq!(chain.holding_balance(recipient), (AMOUNT, AMOUNT));
                assert_eq!(chain.holding_balance(from), (CHANGE, CHANGE));
            }
            delivered = Some(crate::btc_tx::hex(&tx.txid));
        }
    });
    assert!(report["ok"] == true && report["xmr_change"] == true);
    let mut sends = core.iter().filter(|v| v["cmd"] == "wallet_xmr_send");
    let answer = &sends.next().expect("one approved send")["value"];
    assert!(sends.next().is_none() && answer["verdict"] == "PUBLISHED");
    assert!(answer["txid"] == delivered.expect("relayed transfer"));
    assert!(answer["sent_atomic"] == AMOUNT.to_string() && answer["fee_atomic"] == FEE.to_string());
    assert_eq!(receiver.wait(&mut sim, until, "credit"), true);
    settled_native_send(&sim, observation_start, "xmr");
}

// One signed transfer, on two independent SolChain states. Each RPC
// advances the simulator by a slot, so give both states the same sequence
// of requests and compare their answers before either wallet sees one.
fn final_sol_transfer(reply: &serde_json::Value, transaction: &serde_json::Value,
    from: &str, to: &str, before: [u64; 2], after: [u64; 2]) -> bool {
    let Some(signature) = reply["txid"].as_str().filter(|s| !s.is_empty()) else { return false };
    let meta = &transaction["meta"];
    let msg = &transaction["transaction"]["message"];
    let fee = crate::sol_payout::FEE_PER_SIGNATURE;
    let amount = 250_000_000u64;
    let Some(debit) = amount.checked_add(fee) else { return false };
    let correct = |values: &serde_json::Value, want: [u64; 2]| {
        values[0].as_u64() == Some(want[0]) && values[1].as_u64() == Some(want[1])
    };
    !from.is_empty() && !to.is_empty() && from != to && before == [1_000_000_000, 0]
        && reply["verdict"] == "PUBLISHED" && reply["sent_atomic"] == amount.to_string()
        && reply["fee_atomic"] == fee.to_string() && transaction["slot"].as_u64().is_some_and(|n| n > 0)
        && transaction["transaction"]["signatures"] == serde_json::json!([signature])
        && msg["header"]["numRequiredSignatures"] == 1 && msg["accountKeys"][0] == from && msg["accountKeys"][1] == to
        && meta.get("err").is_some_and(serde_json::Value::is_null) && meta["fee"] == fee
        && correct(&meta["preBalances"], before) && correct(&meta["postBalances"], after)
        && before[0].checked_sub(debit) == Some(after[0]) && after[1] == amount
}

#[test]
fn sim_ui_held_sol_reconciles_finalized_debit_fee_and_credit() {
    use serde_json::json;
    let start = std::time::Instant::now();
    let mut a = super::sol_sim::SolChain::default();
    let mut b = super::sol_sim::SolChain::default();
    let wire = super::eth_sim::SimServer::serve(move |method, params| {
        let left = a.handle(method, params);
        let right = b.handle(method, params);
        if left != right { return Err("Solana simulations disagree".to_owned()); }
        left
    });
    let rpc = crate::sol::SolRpc::at(&wire.url).expect("local Solana observer");
    let finalize = || {
        for _ in 0..=super::sol_sim::FINAL_LAG {
            jrpc(&wire.url, "getSlot", json!([])).expect("advance simulated slots");
        }
    };
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), 0x501_1216, &launch)
        .with_band_double().with_measured_final_step().boot_from_disk_launched(&launch);
    for i in 0..2 { sim.rt(i).set_sim_relays(sim_relay, sim_exchange); }
    one_chain_with_custody(&mut sim);
    feature_until(&mut sim, "both nodes price SOL", 180, |sim| {
        (0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::SOL_PRICE_ASSET_ID).is_some_and(|p| p.price>0)).then_some(())
    });
    let until = std::time::Instant::now() + std::time::Duration::from_secs(110);
    let receive = json!({"sol_sim":wire.url,"sol_receiver":true,"wait_ms":90000});
    let mut payee = NativeReceiver(UiProc::start("live_sol_holding", &sim.serve_rpc(1), &receive).expect("SOL payee"), "sol_final");
    let to = payee.wait(&mut sim, until, "sol_address").as_str().expect("SOL address").to_owned();
    let balances = |from:&str| {
        let (_, pair) = rpc.balances_from_slot(&[from.to_owned(), to.clone()], 0).expect("final SOL balances");
        <[u64; 2]>::try_from(pair).expect("two accounts")
    };
    let mut source = None;
    let args = json!({"sol_sim":wire.url,"sol_to":to,"sol_send":"0.25","wait_ms":90000});
    let (report, core) = run_ui(&mut sim, "live_sol_holding", 0, args,
        until.saturating_duration_since(std::time::Instant::now()).as_secs(), |_, event| {
            if let Some(addr) = event["sol_address"].as_str() {
                assert!(source.is_none() && addr != to && balances(addr) == [0,0]);
                jrpc(&wire.url, "requestAirdrop", json!([addr,1_000_000_000u64])).expect("simulated SOL funding");
                finalize();
                let before = balances(addr);
                assert!(before == [1_000_000_000,0]);
                source = Some((addr.to_owned(),before));
            }
            if let Some(ok) = event["sol_sent"].as_bool() {
                assert!(ok, "Solana wallet did not submit the reviewed payment");
                finalize();
            }
        });
    assert!(report["ok"] == true && report["sol_final"] == true);
    let (from, before) = source.expect("payer");
    let mut sent = core.iter().filter(|v| v["cmd"] == "wallet_sol_send");
    let reply = &sent.next().expect("SOL send")["value"];
    assert!(sent.next().is_none());
    assert_eq!(payee.wait(&mut sim, until, "credit"), true);
    let tx = jrpc(&wire.url, "getTransaction", json!([reply["txid"],{"commitment":"finalized","encoding":"json"}])).expect("SOL final transaction");
    assert!(final_sol_transfer(reply, &tx, &from, &to, before, balances(&from)));
    settled_native_send(&sim, start, "sol");
}

/// Two shipped wallets and two independent EVM databases. The simulated
/// wire forwards signed transaction bytes only. No balance or receipt is
/// copied. This checks peer execution, not Ethereum consensus.
#[test]
fn sim_ui_held_ether_reconciles_finalized_debit_gas_and_credit() {
    let observation_start = std::time::Instant::now();
    use serde_json::{json, Value};
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xe7_2026_1213;
    let eth = super::eth_sim::EthSim::start(seed);
    let peer = super::eth_sim::EthSim::start(seed);
    assert!(!std::sync::Arc::ptr_eq(&eth.chain, &peer.chain));
    let (local, remote) = (eth.chain.clone(), peer.chain.clone());
    let wire = super::eth_sim::SimServer::serve(move |method, args| {
        let answer = local.lock().expect("payer EVM").handle(method, args)?;
        if method == "eth_sendRawTransaction" {
            let accepted = remote.lock().expect("recipient EVM").handle(method, args)?;
            if answer != accepted {
                return Err("peers disagree on transfer hash".to_owned());
            }
        }
        Ok(answer)
    });
    let rpc = |method: &str, args: Value| {
        let a = eth.chain.lock().expect("payer EVM").handle(method, &args).expect("local observation");
        let b = peer.chain.lock().expect("recipient EVM").handle(method, &args).expect("peer observation");
        assert!(a == b, "independent EVMs disagree on {method}");
        b
    };
    let balance = |address: &str| eth_quantity(&rpc("eth_getBalance", json!([address, "finalized"]))).expect("wei");
    let finalize = || rpc("anvil_mine", json!([format!("0x{:x}", super::eth_sim::FINALIZED_LAG)]));
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch)
        .with_band_double().with_measured_final_step().with_sim_bitcoin(seed, 5_000).boot_from_disk_launched(&launch);
    for i in 0..2 {
        sim.rt(i).set_sim_relays(eth_holding_relay, sim_exchange);
    }
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "custody visible to both nodes");
    feature_until(&mut sim, "both nodes price Ether at the relay mark", 180, |sim| {
        (0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::ETH_PRICE_ASSET_ID).map(|p| p.price) == Some(300_000_000)).then_some(())
    });
    let until = std::time::Instant::now() + std::time::Duration::from_secs(110);
    let receiver_args = json!({"eth_sim":peer.url,"eth_receiver":true,"wait_ms":90_000});
    let mut receiver = NativeReceiver(UiProc::start("live_eth_holding", &sim.serve_rpc(1), &receiver_args).expect("second wallet"), "eth_final");
    let to = receiver.wait(&mut sim, until, "eth_address").as_str().expect("second wallet address").to_owned();
    let opening = 1_000_000_000_000_000_000u128;
    let mut sender = None;
    let mut published = None;
    let args = json!({"eth_sim":wire.url,"eth_to":to,"eth_send":"0.25","wait_ms":90_000});
    let remaining = until.saturating_duration_since(std::time::Instant::now()).as_secs();
    let (report, core) = run_ui(&mut sim, "live_eth_holding", 0, args, remaining, |_, event| {
        if let Some(addr) = event["eth_address"].as_str() {
            assert!(sender.replace(addr.to_owned()).is_none() && !addr.eq_ignore_ascii_case(&to));
            assert_eq!((balance(addr), balance(&to)), (0, 0));
            let funder = rpc("eth_accounts", json!([]));
            rpc("eth_sendTransaction", json!([{"from":funder[0],"to":addr,"value":format!("0x{opening:x}")}]));
            finalize();
            assert_eq!((balance(addr), balance(&to)), (opening, 0));
        }
        if let Some(sent) = event["eth_sent"].as_bool() {
            assert!(published.replace(sent).is_none());
        }
    });
    assert!(report["ok"] == true && published == Some(true), "wallet review and submission");
    let from = sender.expect("wallet receive address");
    let mut sends = core.iter().filter(|v| v["cmd"] == "wallet_eth_send");
    let sent = &sends.next().expect("one confirmed send")["value"];
    assert!(sends.next().is_none());
    let receipt = rpc("eth_getTransactionReceipt", json!([sent["txid"]]));
    assert_eq!(receiver.wait(&mut sim, until, "eth_pending"), true, "payee must see arrival without spendability");
    assert_eq!((balance(&from), balance(&to)), (opening, 0), "submission is not final");
    finalize();
    assert_eq!(receiver.wait(&mut sim, until, "credit"), true, "recipient must see the final spendable amount");
    let block = rpc("eth_getBlockByNumber", json!(["finalized", false]));
    assert_eq!(report["eth_remaining"], balance(&from).to_string(), "wallet reserves the actual mined debit including gas");
    eth_transfer_matches(sent, &receipt, &block, &from, &to, opening, opening / 4, balance(&from), balance(&to))
        .expect("final ETH transfer, exact payer debit including gas and exact recipient credit");
    settled_native_send(&sim, observation_start, "eth");
}

/// One JSON-RPC call to a foreign chain's own program on loopback (anvil, the Solana validator, zebrad, zec-light).
fn jrpc(url: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(300)).build();
    let v: serde_json::Value = agent
        .post(url)
        .send_json(serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
        .map_err(|e| format!("{method}: {e}"))?
        .into_json()
        .map_err(|e| format!("{method} json: {e}"))?;
    match v.get("error") {
        Some(e) if !e.is_null() => Err(format!("{method}: {e}")),
        _ => Ok(v["result"].clone()),
    }
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// ⭐ THE LOCAL FOREIGN CHAINS a native swap needs beside the simulated Bitcoin and Monero — each SIMULATED IN THIS PROCESS (lane
/// speed5-tests, 2026-12-11: no real foreign program runs in a quick proof; `net/sim_proof.py` fails a test that starts one as
/// REAL-WORK): Ethereum is the real EVM running the vault's own bytecode (`eth_sim`, in place of anvil), Solana Ed25519-checked
/// System transfers (`sol_sim`, in place of solana-test-validator), Zcash zec-light's own API with RedPallas-checked custody payouts
/// (`zec_sim`, in place of zebrad and Halo 2-proving zec-lights), with a FUNDER Zcash wallet holding a mined coinbase. Every node and
/// the wallet under test read them through their production sources (`MONEROUSD_ETH_RPC_URL`, `MONEROUSD_SOL_RPC_URL`,
/// `MONEROUSD_ZEC_LWD_URL(S)`, `MONEROUSD_ZEC_LIGHT_BIN`, `MONEROUSD_ZEC_LIGHT_URL`, loopback, which each source admits). Each stops
/// on drop and its folder is removed.
struct LocalChains {
    kids: Vec<Child>,
    dir: std::path::PathBuf,
    eth: String,
    /// the simulated Ethereum `eth` names (served from this process, stopped on drop)
    #[allow(dead_code)]
    eth_sim: super::eth_sim::EthSim,
    sol: String,
    /// the simulated Solana `sol` names
    #[allow(dead_code)]
    sol_sim: super::sol_sim::SolSim,
    /// the simulated Zcash `zrpc` and `lwd` name; `funder`, `payee` and `zec_view` are sessions of it
    zec_sim: super::zec_sim::ZecSim,
    /// the custodians' vault view (`MONEROUSD_ZEC_LIGHT_URL`)
    zec_view: String,
    zrpc: String,
    lwd: String,
    funder: String,
    funder_seed: String,
    eth_funder: String,
    /// A second zec-light wallet, made after the funder's coinbase (an account born at height 0 never syncs): the person's own
    /// Zcash wallet a custody proof takes the coin home to, nobody else pays it.
    payee: String,
    payee_addr: String,
}

impl Drop for LocalChains {
    fn drop(&mut self) {
        for k in &mut self.kids {
            if let Err(e) = k.kill() {
                eprintln!("[local-chains] a chain process was already gone: {e}");
            }
            if let Err(e) = k.wait() {
                eprintln!("[local-chains] a chain process was not reaped: {e}");
            }
        }
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!("[local-chains] {} was not removed: {e}", self.dir.display());
        }
    }
}

impl LocalChains {
    /// Wait until `url` answers `method` with a result, or (`any_reply`, for zec-light, which answers an unknown request with an
    /// error) with any HTTP reply at all.
    fn wait_answers(url: &str, method: &str, params: serde_json::Value, secs: u64, what: &str, any_reply: bool) {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(10)).build();
        let t = std::time::Instant::now();
        while t.elapsed().as_secs() < secs {
            let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
            let up = match agent.post(url).send_json(body) {
                Ok(r) => any_reply || r.into_json::<serde_json::Value>().is_ok_and(|v| v.get("error").is_none_or(|e| e.is_null())),
                Err(ureq::Error::Status(..)) => any_reply,
                Err(ureq::Error::Transport(_)) => false,
            };
            if up {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        panic!("⛔ the local {what} never answered on {url} within {secs} s");
    }

    fn start(seed: u64) -> LocalChains {
        let dir = std::env::temp_dir().join(format!("sim-native-{}-{seed:x}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("the local chains' folder");
        // Ethereum: the simulated chain in this process (the real EVM, `eth_sim`), never a real anvil
        let eth_sim = super::eth_sim::EthSim::start(seed);
        // Solana: the simulated chain in this process (`sol_sim`: Ed25519-checked System transfers), never a real validator
        let sol_sim = super::sol_sim::SolSim::start();
        // Zcash: the simulated chain in this process (`zec_sim`: zec-light's own API, custody payouts checked under each spend's rk),
        // never a real zebrad or a Halo 2-proving zec-light
        let zec_sim = super::zec_sim::ZecSim::start(&dir.join("zec"));
        let mut chains = LocalChains { kids: Vec::new(), dir: dir.clone(), eth: eth_sim.url.clone(), eth_sim, sol: sol_sim.url.clone(), sol_sim, zrpc: zec_sim.url.clone(), lwd: zec_sim.url.clone(), funder: zec_sim.session(), funder_seed: String::new(), eth_funder: String::new(), payee: zec_sim.session(), payee_addr: String::new(), zec_view: zec_sim.session(), zec_sim };
        // the FUNDER holds a mined coinbase (1,000 ZEC), deep enough to spend; the PAYEE is the person's own Zcash wallet
        chains.funder_seed = hexs(blake3::hash(format!("sim-native-zec-funder-{seed}").as_bytes()).as_bytes());
        let servers = chains.zec_servers();
        let funder = jrpc(&chains.funder, "init", serde_json::json!({ "seed_hex": chains.funder_seed, "servers": servers }))
            .expect("the funder wallet is made")["address"]
            .as_str()
            .expect("the funder's address")
            .to_string();
        chains.zec_sim.chain.lock().unwrap_or_else(|e| e.into_inner()).coinbase(&funder, 100_000_000_000);
        jrpc(&chains.zrpc, "generate", serde_json::json!([20])).expect("the simulated Zcash mines past the coinbase's depth");
        jrpc(&chains.funder, "sync", serde_json::json!({ "servers": servers })).expect("the funder syncs its coinbase");
        let payee_seed = hexs(blake3::hash(format!("sim-native-zec-payee-{seed}").as_bytes()).as_bytes());
        chains.payee_addr = jrpc(&chains.payee, "init", serde_json::json!({ "seed_hex": payee_seed, "servers": servers }))
            .expect("the payee wallet is made")["address"]
            .as_str()
            .expect("the payee's address")
            .to_string();
        Self::wait_answers(&chains.eth, "eth_chainId", serde_json::json!([]), 90, "simulated Ethereum", false);
        Self::wait_answers(&chains.sol, "getHealth", serde_json::json!([]), 120, "Solana validator", false);
        chains.eth_funder = jrpc(&chains.eth, "eth_accounts", serde_json::json!([])).expect("anvil's accounts")[0].as_str().expect("anvil's first prefunded account").to_string();
        chains
    }

    /// Name the chains to every node of this process and to the wallet it starts (each source admits loopback).
    fn name_to_this_process(&self) {
        std::env::set_var("MONEROUSD_ETH_RPC_URL", &self.eth);
        std::env::set_var("MONEROUSD_SOL_RPC_URL", &self.sol);
        std::env::set_var("MONEROUSD_ZEC_LWD_URLS", &self.lwd);
        std::env::set_var("MONEROUSD_ZEC_LWD_URL", &self.lwd);
        // the wallet's own light client is the simulated chain's stand-in; every custodian's vault view is a session of that chain
        std::env::set_var("MONEROUSD_ZEC_LIGHT_BIN", self.zec_sim.light_bin());
        std::env::set_var("MONEROUSD_ZEC_LIGHT_URL", &self.zec_view);
        std::env::set_var("MONEROUSD_ZEC_NET", "regtest");
    }

    fn zec_servers(&self) -> serde_json::Value {
        serde_json::json!([self.lwd, self.lwd, self.lwd])
    }
}

/// ⭐⭐ UI-NATIVE-SWAP — EVERY HELD COIN SWAPS TO EVERY OTHER ON ITS OWN CHAIN, AND THE POOLS PAY THEIR PROVIDER, FROM THE SHIPPED
/// WALLET (`ui_live_native_swaps.py` ported onto the simulator; AGENTS.md §1 TRUE NORTH STAR "swap" and "liquidity that funds
/// itself"). Simulated Bitcoin and Monero stand where the rig ran Core and monerod; Ethereum, Solana and Zcash are simulated in this
/// process too (`LocalChains`: `eth_sim`, `sol_sim`, `zec_sim`). The flow `live_native_swaps` reports the page's own address of every coin and each is paid on its own
/// chain; held BTC buys SAT; both sides go into the EMPTY SAT/ETH, SAT/SOL and SAT/ZEC pools from the Earn page (their first prices)
/// and SAT into the Monero pool; every held coin swaps to SAT, then to every other coin, each arrival read from the target coin's own
/// chain through the wallet's own source; the positions are withdrawn with the fees they earned; SAT is sold for every coin. A
/// custodian's Ethereum gas account is funded the moment its node derives it, as an operator does. Every claim is what the page shows.
/// TWO-PARTY-REVIEWED: every arrival is read from a chain no node writes, through the wallet's own source for that chain.
#[test]
fn sim_ui_every_held_coin_swaps_to_every_other_on_its_own_chain_and_the_pools_pay_their_provider() {
    let _btc_serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let _xmr_serial = crate::xmr_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0x5A_2026_1210u64;
    let chains = LocalChains::start(seed);
    chains.name_to_this_process();
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch)
        .with_band_double()
        .with_measured_final_step()
        .with_sim_bitcoin(seed, 5_000) // COIN-SWAPS-PROOF-SPEED item 3: as `coin_swaps_half`, Bitcoin mines every 5 s of simulated time
        .with_sim_monero(seed, 5_000)
        .boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    bitcoin_priced(&mut sim);
    let mut t = 0u64;
    while !(0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()) && t < 900_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::XMR_PEG_ASSET_ID).is_some()), "PRECONDITION: both nodes hold the chain's Monero mark");
    let mut gas_funded = std::collections::BTreeSet::new();
    let mut moved = std::time::Instant::now();
    let on_tick = |sim: &mut NetSim| {
        // the operator: each custodian's own Ethereum gas account, funded once its node derives it
        for i in 0..2 {
            let gas = sim.as_node(i, || {
                let d = crate::bridge::node_own_bridge_secret()?;
                crate::eth_vault::custodian_signing_key(&d).and_then(|k| crate::eth_vault::address_of_secret(&k))
            });
            if let Some(a) = gas.filter(|a| !gas_funded.contains(a)) {
                match jrpc(&chains.eth, "anvil_setBalance", serde_json::json!([format!("0x{}", hexs(&a)), "0x8ac7230489e80000"])) {
                    Ok(_) => {
                        eprintln!("[native-swaps] funded custodian {i}'s Ethereum gas account 0x{} with 10 ETH", hexs(&a));
                        gas_funded.insert(a);
                    }
                    Err(e) => eprintln!("[native-swaps] anvil did not fund custodian {i}'s gas account: {e}"),
                }
            }
        }
        // the chains keep moving on their own, every 5 s of wall (each one's confirmations keep coming)
        if moved.elapsed().as_secs() >= 5 {
            moved = std::time::Instant::now();
            sim.btc().mine(1);
            sim.xmr().mine(1);
            for (url, method, params) in [(&chains.eth, "anvil_mine", serde_json::json!(["0x2"])), (&chains.zrpc, "generate", serde_json::json!([1]))] {
                if let Err(e) = jrpc(url, method, params) {
                    eprintln!("[native-swaps] a local chain did not mine this pass: {e}");
                }
            }
        }
    };
    let on_emit = |sim: &mut NetSim, v: &serde_json::Value| {
        if let Some(addr) = v.get("btc_address").and_then(|a| a.as_str()) {
            let btc: f64 = v["btc"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0.01);
            let n = v["btc_outputs"].as_u64().unwrap_or(1).max(1);
            for _ in 0..n {
                sim.btc().fund(addr, (btc * 1e8).round() as u64 / n).expect("simulated Bitcoin pays the page's own address");
            }
            sim.btc().mine(1);
        }
        if let Some(addr) = v.get("xmr_address").and_then(|a| a.as_str()) {
            let n = v["xmr_outputs"].as_u64().unwrap_or(1).max(1);
            for _ in 0..n {
                sim.xmr().fund(addr, 1_000_000_000_000 / n).expect("simulated Monero pays the page's own address");
            }
            sim.xmr().mine(12);
        }
        if let Some(addr) = v.get("eth_address").and_then(|a| a.as_str()) {
            jrpc(&chains.eth, "eth_sendTransaction", serde_json::json!([{ "from": chains.eth_funder, "to": addr, "value": "0xde0b6b3a7640000" }])).expect("anvil pays the page's own address 1 ETH");
            jrpc(&chains.eth, "anvil_mine", serde_json::json!(["0x50"])).expect("anvil mines past its finalized lag");
        }
        if let Some(addr) = v.get("sol_address").and_then(|a| a.as_str()) {
            jrpc(&chains.sol, "requestAirdrop", serde_json::json!([addr, 2_000_000_000u64])).expect("the Solana validator's faucet pays the page's own address 2 SOL");
        }
        if let Some(addr) = v.get("zec_address").and_then(|a| a.as_str()) {
            let n = v["zec_outputs"].as_u64().unwrap_or(1).max(1);
            for k in 0..n {
                let mut sent = None;
                for _ in 0..2 {
                    jrpc(&chains.funder, "sync", serde_json::json!({ "servers": chains.zec_servers() })).expect("the funder syncs");
                    match jrpc(&chains.funder, "send", serde_json::json!({ "to": addr, "zat": 100_000_000 / n, "seed_hex": chains.funder_seed, "servers": chains.zec_servers() })) {
                        Ok(r) => {
                            sent = Some(r);
                            break;
                        }
                        Err(e) => {
                            eprintln!("[native-swaps] the Zcash funder could not pay note {} of {n} yet ({e}): ten more blocks", k + 1);
                            jrpc(&chains.zrpc, "generate", serde_json::json!([10])).expect("zebrad mines");
                        }
                    }
                }
                assert!(sent.is_some(), "⛔ the Zcash funder could not pay the page's own address (note {} of {n})", k + 1);
            }
            jrpc(&chains.zrpc, "generate", serde_json::json!([10])).expect("zebrad mines the page's notes ten deep");
        }
    };
    let (verdict, _core) = run_ui_ticking(&mut sim, "live_native_swaps", 0, serde_json::json!({ "wait_ms": 900_000 }), 3_000, on_emit, on_tick);
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ UI-NATIVE-SWAP: the shipped native-swaps flow failed: {verdict}");
}

/// One coin's own chain, as the custody proof pays into it, moves it and reads what ARRIVED on it (`scratchpad/net/coin_chains.py`'s
/// adapter shape, ported: BTC and XMR are the simulator's chains, ETH, SOL and ZEC the local programs of [`LocalChains`]). Every read
/// is of a chain no node writes.
struct CoinLeg<'a> {
    coin: &'static str,
    chains: Option<&'a LocalChains>,
    reserve: bool,
}

// The simulated faucet funds the fixture. Its finalized credit is
// independent of the native ledger observation and proves no wallet debit.
fn sol_deposit_credit(tx: &serde_json::Value, sig: &str, addr: &str, atomic: u64) -> bool {
    let meta = &tx["meta"];
    let msg = &tx["transaction"]["message"];
    let Some(pre) = meta["preBalances"][1].as_u64() else { return false };
    let Some(post) = meta["postBalances"][1].as_u64() else { return false };
    atomic > 0 && !sig.is_empty() && !addr.is_empty() && tx["slot"].as_u64().is_some_and(|s| s > 0)
        && tx["transaction"]["signatures"] == serde_json::json!([sig])
        && msg["header"]["numRequiredSignatures"] == 1 && msg["accountKeys"][1] == addr
        && meta.get("err").is_some_and(serde_json::Value::is_null)
        && meta["fee"] == crate::sol_payout::FEE_PER_SIGNATURE
        && post.checked_sub(pre) == Some(atomic)
}

impl CoinLeg<'_> {
    /// A coin the bridge mints USDm against (its deposit is a buy, its take-home a sale); the rest are held coins (a coin note).
    fn psm(&self) -> bool {
        self.reserve
    }

    fn local(&self) -> &LocalChains {
        self.chains.unwrap_or_else(|| panic!("⛔ {}'s local chain is not running", self.coin))
    }

    /// Pay `atomic` of the coin (its note's atom: sats, piconero, gwei, lamports, zatoshi) to `addr`, and bury it past the depth a
    /// node's watcher waits for.
    fn pay(&self, sim: &mut NetSim, addr: &str, atomic: u64) {
        match self.coin {
            "BTC" => {
                sim.btc().fund(addr, atomic).expect("simulated Bitcoin pays the deposit address");
                sim.btc().mine(1);
            }
            "XMR" => {
                sim.xmr().fund(addr, atomic).expect("simulated Monero pays the deposit address");
                sim.xmr().mine(12);
            }
            "ETH" => {
                let c = self.local();
                if self.psm() {
                    fund_eth_reserve(|method, args| jrpc(&c.eth, method, args), &c.eth_funder, addr, atomic)
                        .expect("the reserve receives exactly the quoted Ether");
                    return;
                }
                let wei = format!("0x{:x}", u128::from(atomic) * crate::eth_vault::WEI_PER_ATOM);
                jrpc(&c.eth, "eth_sendTransaction", serde_json::json!([{ "from": c.eth_funder, "to": addr, "value": wei }])).expect("anvil pays the deposit address");
                jrpc(&c.eth, "anvil_mine", serde_json::json!(["0x46"])).expect("anvil mines past its finalized lag");
            }
            "SOL" => {
                let url = &self.local().sol;
                let result = jrpc(url, "requestAirdrop", serde_json::json!([addr, atomic])).expect("the Solana faucet pays the deposit address");
                let sig = result.as_str().filter(|s| !s.is_empty()).expect("SolSim funding reference");
                // Each local RPC advances one slot. Observe this exact deposit
                // before a vault sweep can change the destination balance.
                let funded = (0..=super::sol_sim::FINAL_LAG).find_map(|_| {
                    let tx = jrpc(url, "getTransaction", serde_json::json!([sig, {
                        "commitment": "finalized", "encoding": "json", "maxSupportedTransactionVersion": 0
                    }])).expect("SolSim finalized deposit query");
                    (!tx.is_null()).then_some(tx)
                }).expect("missing finalized Solana deposit");
                assert!(sol_deposit_credit(&funded, sig, addr, atomic), "finalized deposit differs from quote");
            }
            "ZEC" => {
                let c = self.local();
                let mut sent = Err(String::new());
                for _ in 0..3 {
                    jrpc(&c.funder, "sync", serde_json::json!({ "servers": c.zec_servers() })).expect("the funder syncs");
                    sent = jrpc(&c.funder, "send", serde_json::json!({ "to": addr, "zat": atomic, "seed_hex": c.funder_seed, "servers": c.zec_servers() }));
                    if sent.is_ok() {
                        break;
                    }
                    jrpc(&c.zrpc, "generate", serde_json::json!([10])).expect("zebrad mines");
                }
                let payment = sent.expect("the Zcash funder pays the deposit address");
                jrpc(&c.zrpc, "generate", serde_json::json!([10])).expect("zebrad mines the deposit ten deep");
                if self.psm() {
                    let txid = hex32_of(payment["txids"][0].as_str()).expect("one Zcash funding transaction");
                    let fee = payment["fee_zat"].as_u64().expect("the funding fee");
                    assert_eq!(payment["sent_zat"].as_u64(), Some(atomic));
                    assert!(c.zec_sim.chain.lock().unwrap_or_else(|e| e.into_inner()).reserve_deposit(addr, txid, atomic, fee),
                        "missing the spendable vault deposit or exact funder change");
                }
            }
            other => panic!("⛔ {other} is not a coin of the custody proof"),
        }
    }

    /// The coin's chain keeps moving on its own (each confirmation keeps coming); Solana makes its own slots.
    fn tick(&self, sim: &mut NetSim) {
        match self.coin {
            "BTC" => sim.btc().mine(1),
            "XMR" => sim.xmr().mine(1),
            "ETH" => {
                if let Err(e) = jrpc(&self.local().eth, "anvil_mine", serde_json::json!(["0x3"])) {
                    eprintln!("[custody] anvil did not mine this pass: {e}");
                }
            }
            "ZEC" => {
                if let Err(e) = jrpc(&self.local().zrpc, "generate", serde_json::json!([1])) {
                    eprintln!("[custody] zebrad did not mine this pass: {e}");
                }
            }
            _ => {}
        }
    }

    /// What `addr` holds on the coin's own chain, in the coin note's atom.
    fn held(&self, sim: &mut NetSim, addr: &str) -> u64 {
        match self.coin {
            "BTC" => sim.btc().received_sats(addr),
            "XMR" => {
                // home_address uses the payee wallet's standard address. A lifetime
                // receipt includes locked and already spent outputs. Wait for unlock.
                let chain = sim.xmr();
                chain.received_atomic(addr).expect("missing XMR receipt observation");
                chain.holding_balance(&[addr.to_owned()]).1
            }
            "ETH" => {
                let v = jrpc(&self.local().eth, "eth_getBalance", serde_json::json!([addr, "finalized"])).expect("anvil answers a balance");
                let wei = u128::from_str_radix(v.as_str().and_then(|s| s.strip_prefix("0x")).expect("missing finalized ETH balance"), 16).expect("invalid finalized ETH balance");
                u64::try_from(wei / 1_000_000_000).expect("ETH balance exceeds the ledger range")
            }
            "SOL" => {
                let v = jrpc(&self.local().sol, "getBalance", serde_json::json!([addr, { "commitment": "finalized" }])).expect("the validator answers a balance");
                v["value"].as_u64().expect("missing finalized SOL balance")
            }
            "ZEC" => {
                let c = self.local();
                jrpc(&c.payee, "sync", serde_json::json!({ "servers": c.zec_servers() })).expect("the payee syncs");
                let b = jrpc(&c.payee, "balance", serde_json::json!({})).expect("the payee answers its balance");
                b["spendable_zat"].as_u64().expect("missing spendable ZEC balance")
            }
            other => panic!("⛔ {other} is not a coin of the custody proof"),
        }
    }

    /// An address of the person's own to take the coin home to, and what it holds now: an address nobody else pays, so what
    /// arrives there is only what the vault paid.
    fn home_address(&self, sim: &mut NetSim, tag: &str) -> (String, u64) {
        let h = blake3::hash(tag.as_bytes());
        let addr = match self.coin {
            "BTC" => crate::harness::mix_journey::vault(tag, 0).2,
            "XMR" => crate::xmr_rpc::WalletRpc::from_env().expect("a Monero wallet of the person's own").address().expect("its address"),
            "ETH" => format!("0x{}", hexs(&h.as_bytes()[..20])),
            "SOL" => bs58::encode(h.as_bytes()).into_string(),
            "ZEC" => self.local().payee_addr.clone(),
            other => panic!("⛔ {other} is not a coin of the custody proof"),
        };
        let base = self.held(sim, &addr);
        (addr, base)
    }
}

/// One wallet command through the real wallet while the mesh runs; its JSON result, or why not.
fn wallet_op(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet, line: &str, op: &str) -> Result<serde_json::Value, String> {
    run_meshing(sim, w, &[line]).and_then(|l| harness_op(&l, op))
}

/// Each custodian's own Ethereum gas account, funded once its node derives it, as an operator does (the native-swaps proof's step).
fn fund_custodian_gas(sim: &mut NetSim, leg: &CoinLeg, funded: &mut std::collections::BTreeSet<Vec<u8>>) {
    if leg.coin != "ETH" {
        return;
    }
    for i in 0..sim.node_count() {
        if sim.is_down(i) {
            continue;
        }
        let gas = sim.as_node(i, || {
            let d = crate::bridge::node_own_bridge_secret()?;
            crate::eth_vault::custodian_signing_key(&d).and_then(|k| crate::eth_vault::address_of_secret(&k))
        });
        if let Some(a) = gas.filter(|a| !funded.contains(&a.to_vec())) {
            match jrpc(&leg.local().eth, "anvil_setBalance", serde_json::json!([format!("0x{}", hexs(&a)), "0x8ac7230489e80000"])) {
                Ok(_) => {
                    funded.insert(a.to_vec());
                }
                Err(e) => eprintln!("[custody] anvil did not fund custodian {i}'s gas account: {e}"),
            }
        }
    }
}

fn btc_reserve_quote_matches(r: &serde_json::Value, sats: u64, minted: u64) -> bool {
    let wire = &r["deposit_quote"];
    sats > 0 && minted > 0 && r["reserve_ready"] == true && r["asset"] == "BTC"
        && r["deposit_atomic"].as_u64() == Some(sats) && btc_sats(&r["usdm_out"]) == Some(minted)
        && wire["asset"] == "BTC" && wire["decimals"] == 8 && wire["atomic"] == sats.to_string()
        && ["swap_id", "deposit_address"].iter().all(|&k| r[k].as_str().is_some_and(|s| !s.trim().is_empty()))
}

// The challenge contains no asset commitment, digest or expected amount.
// Each install derives all three independently from its own scan.
fn native_wallet_pair(
    coin: &str, amount: u64, note: ([u8; 32], [u8; 32]), nonce: [u8; 32],
    replies: &[serde_json::Value; 2],
) -> bool {
    if nonce == [0; 32] || amount == 0 || note.0 == [0; 32] { return false; }
    let Ok(bytes) = serde_json::to_vec(&("native-order-v1", coin, amount, note.0, note.1)) else { return false };
    let expected = *blake3::keyed_hash(&nonce, &bytes).as_bytes();
    replies.iter().all(|view| {
        serde_json::from_value::<[u8; 32]>(view["nonce"].clone()).ok() == Some(nonce)
            && serde_json::from_value::<[u8; 32]>(view["tag"].clone()).ok() == Some(expected)
    })
}

// A vault balance alone cannot name the payment. Read the mint carried
// by a folded block and match its note reference to the local record.
// Keep the note reference locally for the two wallet comparisons.
fn native_mint_block(node: &crate::node::Node, ledger: u32, deposit: &[u8; 32],
    pair: &(crate::spend_frontier::Digest4, crate::spend_frontier::Digest4),
    prior: &std::collections::BTreeSet<crate::block::BlockId>,
) -> Option<(crate::block::BlockId, crate::hash::Hash32, u64, ([u8; 32], [u8; 32]))> {
    use crate::chain_object::{self, Class};
    let mut found = None;
    for id in node.dag().block_ids() {
        if prior.contains(&id) || !node.block_record_folded_for_test(&id) { continue; }
        let entries = node.with_full_block(&id, |block|
            crate::block::credit_set_iter(&block.credit_set, node.credit_key_of(block).as_ref(), &block.wide_objects));
        let Some(Some(entries)) = entries else { continue };
        for blob in entries {
            let Some((Class::WrappedMint, payload)) = chain_object::unframe(&blob) else { continue };
            let (header, ..) = crate::wrapped_mint_tx::decode(payload)?;
            if header.deposit_id != *deposit { continue; }
            if found.is_some() || header.asset_id != ledger ||
                (header.new_reserve_commit, header.new_minted_commit) != *pair { return None; }
            let refs = chain_object::carriage_note_refs(&blob)?;
            let [(cm, digest)] = refs.as_slice() else { return None };
            let addr = crate::node::Node::da_record_id_for_block(&id, 0);
            let ordinal = node.da_record_ordinal(addr)?;
            if node.da_addr_at_ordinal(ordinal) != Some(addr) { return None; }
            let notes = node.record_row_for_test(&id)?;
            let refused = node.da_refused(addr);
            let mut matches = notes.iter().enumerate().filter(|(_, note)| note.starts_with(cm));
            let (slot, note) = matches.next()?;
            if matches.next().is_some() || refused.contains(&u16::try_from(slot).ok()?)
                || note.len() != crate::cover::PQ_NOTE_BYTES || crate::hash::Hash32::hash(note).0 != *digest { return None; }
            found = Some((id, crate::hash::Hash32::hash(&blob), ordinal, (*cm, *digest)));
        }
    }
    found
}

// One sample, with the same live observers as before the deposit.
// This checks the ledger update only. Quarterly cover needs its own proof.
fn coin_mint_observed<T: Copy + Eq>(before: (T, T), peers: &[usize], mut read: impl FnMut(usize) -> Option<(T, T)>) -> bool {
    let mut agreed = None;
    peers.len() >= 2 && peers.windows(2).all(|p| p[0] < p[1]) && peers.iter().all(|&i| {
        let Some(pair) = read(i) else { return false };
        pair.0 != before.0 && pair.1 != before.1 && *agreed.get_or_insert(pair) == pair
    })
}

/// Open one deposit as a person opens it, pay it on the coin's chain and wait for the mint. Ends FAIL at its bound, naming what
/// the wallet last said.
fn custody_deposit(sim: &mut NetSim, leg: &CoinLeg, w: &crate::harness::real_node_journey::wallet::RealWallet, gas: &mut std::collections::BTreeSet<Vec<u8>>, label: &str) -> String {
    custody_deposit_checked(sim, leg, w, gas, label, false)
}

fn custody_deposit_checked(sim: &mut NetSim, leg: &CoinLeg, w: &crate::harness::real_node_journey::wallet::RealWallet,
    gas: &mut std::collections::BTreeSet<Vec<u8>>, label: &str, require_cover: bool) -> String {
    let (line, op) = if leg.psm() { (format!("buy {} 20", leg.coin), "buy") } else { (format!("coindeposit {} 0.05", leg.coin), "coindeposit") };
    let mut last = String::new();
    let mut opened = None;
    for _ in 0..360 {
        fund_custodian_gas(sim, leg, gas);
        match wallet_op(sim, w, &line, op) {
            Ok(r) if r.get("deposit_address").is_some() && (!leg.psm() || r["reserve_ready"] == serde_json::json!(true)) => {
                opened = Some(r);
                break;
            }
            Ok(r) => last = r.to_string(),
            Err(e) => last = e,
        }
        leg.tick(sim);
        sim.run(5_000, 10_000);
    }
    let r = opened.unwrap_or_else(|| panic!("⛔ {label}: the {} deposit never opened (no deposit address): {last}", leg.coin));
    let swap = r["swap_id"].as_str().map_or_else(|| r["swap_id"].to_string(), str::to_string);
    let addr = r["deposit_address"].as_str().expect("the deposit address").to_string();
    let atomic = r["deposit_atomic"].as_u64().or_else(|| r["deposit_atomic"].as_str().and_then(|s| s.parse().ok())).expect("the amount to pay");
    if leg.psm() && leg.coin == "BTC" {
        assert!(btc_reserve_quote_matches(&r, atomic, 2_000_000_000), "Bitcoin quote and deposit differ");
    }
    let reserve = (leg.psm() && leg.chains.is_some()).then(|| {
        assert!(!addr.trim().is_empty() && atomic > 0 && r["swap_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(r["asset"] == leg.coin && btc_sats(&r["usdm_out"]) == Some(2_000_000_000));
        let id = crate::peg::deposit_id_for_reserve_address(&addr);
        assert!((1..=2).all(|i| !sim.rt(i).node().peg().deposit_minted(&id)), "reserve must start uncredited");
        id
    });
    let direct = (!leg.psm()).then(|| {
        let asset = crate::bridge_assets::by_ticker(leg.coin).expect("held coin").coin_ledger;
        let vault = r["vault"].as_u64().and_then(|x| u32::try_from(x).ok()).expect("deposit vault");
        let credited = r["coin_atomic"].as_u64().expect("exact native credit");
        let row = crate::bridge_assets::by_ticker(leg.coin).expect("registered coin");
        let sweep = if matches!(row.address_kind, crate::bridge_assets::AddressKind::NativeRest) {
            2 * crate::btc_tx::DEPOSIT_SWEEP_FEE_MIN_SATS
        } else { 0 };
        assert!(credited > 0 && r["asset"] == leg.coin && credited.checked_add(sweep) == Some(atomic));
        let id = crate::peg::deposit_id_for_reserve_address(&addr);
        let peers: Vec<_> = (0..3).filter(|&i| !sim.is_down(i)).collect();
        assert!(peers.len() >= 2);
        let before = sim.rt(peers[0]).node().peg().vault_pair(vault, asset).expect("registered ledger");
        assert!(peers.iter().all(|&i| {
            let rt = sim.rt(i);
            let peg = rt.node().peg();
            !peg.wrapped_deposit_minted(crate::peg::vault_ledger(vault, asset), &id)
                && !peg.deposit_minted(&id) && peg.vault_pair(vault, asset) == Some(before)
        }), "the deposit must start on matching uncredited ledgers");
        (asset, vault, id, peers, before)
    });
    // The two remaining custodians after either outage can be different.
    // Freeze the identities and both opening values before foreign payment.
    let native = direct.as_ref().map(|(asset, vault, _, peers, _)| {
        let seats = if peers.contains(&2) { [1, 2] } else { [0, 1] };
        let credit = r["coin_atomic"].as_u64().expect("native credit");
        let checks = seats.map(|i| {
            assert!(peers.contains(&i), "offline custodian at deposit");
            crate::node::tests::native_credit_check(sim.rt(i).node(), *vault, *asset, credit)
                .expect("fresh native position before mint")
        });
        assert!(checks[0].0 != checks[1].0, "duplicate custodian at deposit");
        let prior = sim.rt(peers[0]).node().dag().block_ids().into_iter().collect::<std::collections::BTreeSet<_>>();
        (seats, checks, prior)
    });
    let mut mint_evidence = None;
    let mut restored = None;
    let opening = require_cover.then(|| {
        let (asset, _, _, _, _) = direct.as_ref().expect("native ledger deposit required");
        let balances = [1, 2].map(|i| sim.rt(i).node().custodian_coin_reserve_value(*asset));
        assert!(balances[0].is_some() && balances[0] == balances[1], "custodians need matching opening reserves");
        balances[0].expect("known opening reserve")
    });
    leg.pay(sim, &addr, atomic);
    let mut confirmed = false;
    let mut witnessed = reserve.is_none() && direct.is_none();
    for _ in 0..360 {
        fund_custodian_gas(sim, leg, gas);
        // Sample during the wallet call, before a later sweep can retire the
        // deposit. Require both peers to hold this id in the same observation.
        let mut observe = |s: &NetSim| {
            if let Some(id) = reserve {
                witnessed |= (1..=2).all(|i| s.rt(i).node().peg().deposit_minted(&id));
            } else if let Some((asset, vault, id, peers, before)) = &direct {
                let matched = coin_mint_observed(*before, peers, |i| {
                    if s.is_down(i) { return None; }
                    let rt = s.rt(i);
                    let peg = rt.node().peg();
                    if !peg.wrapped_deposit_minted(crate::peg::vault_ledger(*vault, *asset), id) { return None; }
                    peg.vault_pair(*vault, *asset)
                });
                if matched && mint_evidence.is_none() {
                    let pair = s.rt(peers[0]).node().peg().vault_pair(*vault, *asset).expect("observed mint");
                    let tips = peers.iter().map(|&i|
                        s.rt(i).node().selected_tip().expect("mint observation tip")).collect::<Vec<_>>();
                    mint_evidence = Some((pair, tips));
                    witnessed = true;
                }
            }
        };
        if !confirmed {
            match run_meshing_observed(sim, w, &[&format!("mint {swap}")], &mut observe) {
                Ok(l) if harness_op(&l, "mint").is_ok_and(|reply| reply["minted"] == true) => confirmed = true,
                Ok(l) => last = l.join(" | "),
                Err(e) => last = e,
            }
        }
        observe(sim);
        if confirmed && witnessed {
            if let (Some((asset, vault, id, peers, before)), Some((seats, checks, prior))) = (&direct, &native) {
                let (pair, tips) = mint_evidence.as_ref().expect("deposit observed");
                let credited = coin_mint_observed(*before, peers, |i| {
                    if sim.is_down(i) { return None; }
                    sim.rt(i).node().peg().vault_pair(*vault, *asset).filter(|seen| seen == pair)
                }) && seats.iter().zip(checks).all(|(&i, (_, check))| check(sim.rt(i).node()));
                if !credited || sim.shared_final(peers, tips).is_none() {
                    last = if credited { "missing shared final mint" } else { "missing exact native reserve and minted credit" }.into();
                    leg.tick(sim);
                    sim.run(5_000, 10_000);
                    continue;
                }
                let ledger = crate::peg::vault_ledger(*vault, *asset);
                let mut observed = None;
                for &i in peers {
                    let row = native_mint_block(sim.rt(i).node(), ledger, id, pair, prior)
                        .expect("missing unique native mint and sealed note on a final peer");
                    assert!(*observed.get_or_insert(row) == row, "peers differ on the minted object, block or record");
                }
                let (block, _, _, note) = observed.expect("native mint observation");
                assert!(sim.shared_final(peers, &[block]).is_some(), "mint itself is outside the common final past");
                // Holder 0 only deposits with all three online. With 2
                // offline the holder is on 1. Restore on another live node.
                let other = if peers.contains(&2) { 2 } else { 0 };
                assert!(peers.contains(&other), "missing independent restore endpoint");
                let recovered = restored.get_or_insert_with(|| {
                    let url = sim.serve_rpc(other);
                    w.restored_elsewhere_for_test(&format!("direct-mint-{}", leg.coin), &url)
                        .expect("independent native wallet restore")
                });
                let mut nonce = [0u8; 32];
                getrandom::getrandom(&mut nonce).expect("fresh native comparison");
                let query = format!("bridgeview {} {}", leg.coin, hex_lower(&nonce));
                let views = [w, &*recovered].map(|wallet| {
                    run_meshing(sim, wallet, &["refresh", &query]).ok().and_then(|lines| {
                        harness_op(&lines, "refresh").ok()?;
                        harness_op(&lines, "bridgeview").ok()
                    }).unwrap_or(serde_json::Value::Null)
                });
                let amount = r["coin_atomic"].as_u64().expect("quoted credit");
                if !native_wallet_pair(leg.coin, amount, note, nonce, &views) {
                    last = "original and restored wallet must hold the same spendable native mint".into();
                    leg.tick(sim);
                    sim.run(5_000, 10_000);
                    continue;
                }
                assert!(sim.shared_final(peers, &[block]).is_some() && peers.iter().all(|&i|
                    sim.rt(i).node().peg().vault_pair(*vault, *asset).as_ref() == Some(pair)),
                    "native mint changed while restoring the wallet");
            }
            if let Some(opening) = opening {
                let (asset, vault, id, peers, before) = direct.as_ref().expect("native deposit");
                let expected = opening.checked_add(u128::from(r["coin_atomic"].as_u64().expect("credit"))).expect("bounded reserve");
                let (original, _) = mint_evidence.as_ref().expect("observed native deposit");
                let tips = [0, 1, 2].map(|i| sim.rt(i).node().selected_tip().expect("mint observation tip"));
                for attempt in 1..=360 {
                    let mut missing = "peers disagree on the changed reserve and minted pair";
                    let agrees = coin_mint_observed(*before, peers, |i| {
                        if sim.is_down(i) { missing = "peer is offline"; return None; }
                        let rt = sim.rt(i);
                        let peg = rt.node().peg();
                        if !peg.wrapped_deposit_minted(crate::peg::vault_ledger(*vault, *asset), id) {
                            missing = "deposit was not recorded on the native ledger";
                        } else if !peg.vault_ledger_moved(*vault, *asset) {
                            missing = "native ledger did not move";
                        } else if !peg.vaults_requiring_cover().contains(vault) {
                            missing = "vault absent from quarterly report";
                        } else if i != 0 && rt.node().custodian_coin_reserve_value(*asset) != Some(expected) {
                            missing = "custodian reserve differs from the expected credit";
                        } else if peg.custody_covered(*vault).is_none() {
                            missing = "no current proof for the funded vault";
                        } else {
                            return peg.vault_pair(*vault, *asset).filter(|pair| pair == original);
                        }
                        None
                    });
                    if agrees {
                        if sim.shared_final(peers, &tips).is_none() {
                            missing = "no shared final block after the deposit";
                        } else if !paired_vault_cover(sim, *vault) {
                            missing = "peer quarterly reports disagree or omit coverage";
                        } else if !paired_native_cover(sim, *vault, *asset) {
                            missing = "distinct custodians lack matching current commitments, prices or sufficient backing";
                        } else {
                            break;
                        }
                    }
                    assert!(attempt < 360, "{}: {missing}", leg.coin);
                    leg.tick(sim);
                    sim.run(5_000, 10_000);
                }
            }
            eprintln!("[custody] {label}: deposit minted");
            return swap;
        }
        if confirmed { last = "waiting for matching deposit ledgers".into(); }
        leg.tick(sim);
        sim.run(5_000, 10_000);
    }
    panic!("⛔ {label}: the {} deposit {swap} never minted: {last}", leg.coin);
}

// The original wallet has the order journal. A second install reconstructs
// its balance without that journal on a different node.
fn reserve_cash_matches(rows: &serde_json::Value, coin: &str, order: &str, amount: u64) -> bool {
    let Some(activity) = rows["activity"].as_array() else { return false };
    let mut matches = activity.iter().filter(|row| row["swap_id"] == order);
    let Some(row) = matches.next() else { return false };
    !order.is_empty() && matches.next().is_none() && rows["count"].as_u64() == Some(activity.len() as u64)
        && row["kind"] == "swap" && row["status"] == "confirmed" && row["swap_status"] == "minted"
        && row["direction"] == "in" && row["from_asset"] == coin && row["to_asset"] == "USDm"
        && row["amount"].as_u64() == Some(amount) && row["amount_atomic"] == amount.to_string()
        && btc_sats(&row["usdm"]) == Some(amount)
}

fn compared_cash(lines: &[String], nonce: [u8; 32], amount: u64) -> Option<[u8; 32]> {
    let balance = harness_op(lines, "balance").ok()?;
    let view = harness_op(lines, "cashview").ok()?;
    if amount == 0 || nonce == [0; 32] || !exact_final_cash(&balance, amount)
        || view["atomic"].as_u64() != Some(amount)
        || serde_json::from_value::<[u8; 32]>(view["nonce"].clone()).ok()? != nonce { return None; }
    serde_json::from_value::<[u8; 32]>(view["tag"].clone()).ok().filter(|t| *t != [0; 32])
}

// The two wallets use separate directories and nodes. No note, activity
// file or scan cache is copied to the restored wallet.
fn compare_installs(sim: &mut NetSim, original: &crate::harness::real_node_journey::wallet::RealWallet,
    recovered: &crate::harness::real_node_journey::wallet::RealWallet, amount: u64) -> bool {
    compare_cash_pair(original, recovered, amount, |wallet, query| {
        run_meshing(sim, wallet, &["refresh", "balance", query]).ok()
    })
}

// Use one fresh challenge per pair. Each callback reads its own wallet
// directory and node. Only compare the tags in memory.
pub(super) fn compare_cash_pair(
    original: &crate::harness::real_node_journey::wallet::RealWallet,
    recovered: &crate::harness::real_node_journey::wallet::RealWallet,
    amount: u64,
    mut observe: impl FnMut(&crate::harness::real_node_journey::wallet::RealWallet, &str) -> Option<Vec<String>>,
) -> bool {
    let mut nonce = [0u8; 32];
    if getrandom::getrandom(&mut nonce).is_err() { return false; }
    let query = format!("cashview {}", hex_lower(&nonce));
    let mut read = |wallet, role| {
        let lines = observe(wallet, &query).or_else(|| {
            eprintln!("[cash-pair] {role} missing wallet or activity observation");
            None
        })?;
        harness_op(&lines, "refresh").ok().or_else(|| {
            eprintln!("[cash-pair] {role} refresh failed");
            None
        })?;
        compared_cash(&lines, nonce, amount).or_else(|| {
            let exact = harness_op(&lines, "balance").is_ok_and(|b| exact_final_cash(&b, amount));
            eprintln!("[cash-pair] {role} receipt failed, exact verified final balance={exact}");
            None
        })
    };
    let Some(first) = read(original, "original") else { return false };
    let Some(second) = read(recovered, "recovered") else { return false };
    if first != second { eprintln!("[cash-pair] independent final receipt sets differ"); }
    first == second
}

// The activity row keeps the original mint even after the sale spends it.
// One $10 piece and two immediate network fees leave the wallet. The
// weekly interface fee is a separate accrual checked by custody_sale_billed.
fn reserve_change(minted: u64) -> u64 {
    minted.checked_sub(1_000_000_000)
        .and_then(|rest| rest.checked_sub(2 * usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC))
        .expect("the reserve sale must fit the original mint")
}

fn reserve_cash_views(sim: &mut NetSim, leg: &CoinLeg, holder: &crate::harness::real_node_journey::wallet::RealWallet,
    restored: &crate::harness::real_node_journey::wallet::RealWallet, order: &str, minted: u64, expected: u64) {
    for _ in 0..360 {
        if compare_installs(sim, holder, restored, expected)
            && sim.one_chain_between(1, 2)
            && wallet_op(sim, holder, "activity", "activity")
                .is_ok_and(|rows| reserve_cash_matches(&rows, leg.coin, order, minted)) {
            return;
        }
        leg.tick(sim);
        sim.run(5_000, 10_000);
    }
    panic!("reserve order and both final wallet balances did not agree");
}

// The $11 sale stages exactly one $10 rung. Reopening the wallet must
// progress that same order even when the first response still says pending.
// Check one accrual across the sale and a separate wallet process. The
// opening book can include mint fees. An accrual proves no publisher payout.
fn custody_sale_billed(plan: &serde_json::Value, progress: &serde_json::Value) -> bool {
    let read = |v: &serde_json::Value| -> Option<(u64, u64)> {
        if v["cash_bps"] != 10 { return None; }
        let amount = v["owed_atomic"].as_str()?;
        let owed = amount.parse::<u64>().ok()?;
        if amount != owed.to_string() { return None; }
        Some((owed, v["owed_since"].as_u64()?))
    };
    let Some((opening, start)) = read(&plan["fees_before"]) else { return false };
    let Some((closing, since)) = read(&plan["fees_after"]) else { return false };
    let Some(fee) = btc_sats(&plan["app_fee_usdm"]) else { return false };
    fee > 0 && opening.checked_add(fee) == Some(closing)
        && since > 0 && (start == 0 || since == start)
        && read(&progress["fees_reopened"]) == Some((closing, since))
}

fn custody_sale_complete(plan: &serde_json::Value, status: &serde_json::Value, coin: &str, to: &str) -> bool {
    let Some(id) = plan["plan_id"].as_str().filter(|id| !id.is_empty()) else { return false };
    let Some(plans) = status["plans"].as_array() else { return false };
    let mut matching = plans.iter().filter(|p| p["plan_id"] == id);
    let Some(current) = matching.next() else { return false };
    let fee = 2 * usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    // Submission includes the review and accrued fee. Progress reopens
    // the original quote. Its estimate is distinct from the final payout.
    let Some(review) = plan["review_id"].as_str() else { return false };
    if review.len() != 64 || !review.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || review.bytes().all(|b| b == b'0') || btc_sats(&plan["app_fee_usdm"]) != Some(1_100_000)
        || !plan["price"].as_str().and_then(|p| p.parse::<u128>().ok()).is_some_and(|p| p > 0)
        || !plan["scale"].as_u64().is_some_and(|n| n > 0) || plan["price_epoch"].as_u64().is_none()
        || ["price", "scale", "price_epoch"].iter().any(|k| plan[*k] != current[*k])
        || !plan["pieces"][0]["piece_atomic"].as_u64().is_some_and(|n| n > 0)
        || plan["pieces"][0]["piece_atomic"] != current["pieces"][0]["piece_atomic"]
    {
        return false;
    }
    matching.next().is_none() && !to.is_empty() && [plan, current].iter().all(|p| {
        p["asset"] == coin && p["fast"] == true && p["parts_total"] == 1
            && btc_sats(&p["usdm_requested"]) == Some(1_100_000_000)
            && btc_sats(&p["network_fee_usdm"]) == Some(fee)
            && btc_sats(&p["remainder_usdm"]) == 100_000_000u64.checked_sub(fee)
            && p["pieces"].as_array().is_some_and(|pieces| pieces.len() == 1
                && pieces[0]["payout_to"] == to && pieces[0]["pay_after"] == 0 && pieces[0]["burn_atomic"] == 1_000_000_000u64)
    }) && current["parts_sent"] == 1 && current["parts_pending"] == 0 && current["pieces"][0]["status"] == "redeemed"
}

#[test]
fn sim_usdm_bridge_reserve_round_trip_ether() {
    custody_proof("ETH", "usdm-bridge");
}

fn ether_release_agrees(
    burn: [u8; 32], log: &crate::eth_rpc::PayoutLog, peers: [Option<crate::eth_payout::FinalSale>; 2],
) -> bool {
    let [Some(a), Some(b)] = peers else { return false };
    a == b && a.burn == burn && a.contract == log.contract && a.recipient == log.to
        && a.net == log.wei && a.net > 0 && a.net.checked_add(a.cost) == Some(a.gross)
}

// The ETH reserve fixture has a fresh destination and a single burn.
// A quote uses a provisional price. Read the exact payment in wei from
// the vault's Paid event for this burn. SetAside is not a transfer.
fn exact_ether_sale(
    logs: &[crate::eth_rpc::PayoutLog], to: &[u8; 20], first: u64, last: u64, before: u128, after: u128,
    accepted: impl Fn(&crate::eth_rpc::PayoutLog) -> bool,
) -> bool {
    let [log] = logs else { return false };
    log.block > first && log.block <= last && &log.to == to && log.wei > 0
        && before.checked_add(log.wei) == Some(after) && accepted(log)
}

// The fixture uses one fresh destination per sale. Require one successful
// signature and the credit in that transaction, not an account total alone.
fn exact_sol_sale(
    movement: &crate::sol::SolMove, recipient: &str, first: u64, last: u64, reported: u64,
    before: u64, after: u64, reserve: impl Fn(&str) -> bool,
) -> bool {
    let [payer, to, ..] = movement.keys.as_slice() else { return false };
    movement.ok && movement.signers == 1 && movement.slot == reported
        && first < reported && reported <= last && payer != to && to == recipient
        && movement.fee == crate::sol_payout::FEE_PER_SIGNATURE && reserve(payer)
        && movement.received.is_some_and(|credit| credit > 0 && before.checked_add(credit) == Some(after)
            && credit.checked_add(movement.fee).is_some_and(|gross| movement.debited == Some(gross)))
}

#[test]
fn sim_usdm_bridge_reserve_round_trip_solana() {
    custody_proof("SOL", "usdm-bridge");
}

#[test]
fn sim_usdm_bridge_reserve_round_trip_zcash() {
    custody_proof("ZEC", "usdm-bridge");
}

// A final foreign output can precede the chain applying the vault release.
// These single-sale fixtures queue the custody round, distinct from the
// foreign transaction. Another release or an empty debt book is insufficient.
fn reserve_sale_released(node: &crate::node::Node, coin: u32, round: [u8; 32], burn: [u8; 32]) -> bool {
    if round == [0; 32] || burn == [0; 32] { return false; }
    let key = (node.ledger_here(coin), round);
    let mut paid = node.release_kept.iter().filter(|(_, _, burns, _)| burns.contains(&burn));
    let Some((asset, round, burns, swept)) = paid.next() else { return false };
    if paid.next().is_some() || (*asset, *round) != key || burns.as_slice() != [burn] || !swept.is_empty() {
        return false;
    }
    let mut folds = node.release_kept_fold.iter().filter(|(id, _)| *id == key);
    let Some((_, height)) = folds.next() else { return false };
    folds.next().is_none() && *height > 0 && *height <= node.payout_final_height()
        && node.burn_on_chain(&burn) == Some(true) && !node.peg().release_pending(&burn)
}

// The confirmed single-piece gross can differ from the earlier quote.
// Recompute its net using the actual confirmed fee and the signers' rule.
fn twin_net_matches(
    burn: [u8; 32], coins: &[crate::btc_watch::ReserveCoin], paid: u64, fee: Option<u64>,
    peers: [Option<([u8; 32], [u8; 32], u64)>; 2],
) -> bool {
    let [coin] = coins else { return false };
    let [Some(a), Some(b)] = peers else { return false };
    let Some(fee) = fee.filter(|n| *n > 0) else { return false };
    let Some(share) = crate::btc_payout::leg_fee_share(fee, 1) else { return false };
    burn != [0; 32] && a == b && a.0 == coin.txid && a.1 == burn
        && coin.confirmations >= crate::btc_watch::required_confirmations(a.2)
        && paid == coin.value_sats && crate::btc_payout::leg_paid_sats(a.2, share) == Some(paid)
}

fn twin_release_final(node: &crate::node::Node, vault: u32, tx: [u8; 32], burn: [u8; 32]) -> bool {
    let ledger = crate::peg::vault_ledger(vault, crate::peg::NATIVE_PEG_ASSET_ID);
    let mut kept = node.release_kept.iter().filter(|(_, _, burns, _)| burns.contains(&burn));
    let Some((l, id, burns, _)) = kept.next() else { return false };
    if kept.next().is_some() || (*l, *id) != (ledger, tx) || burns.as_slice() != [burn] { return false; }
    let mut folds = node.release_kept_fold.iter().filter(|(key, _)| *key == (ledger, tx));
    let Some((_, at)) = folds.next() else { return false };
    folds.next().is_none() && *at > 0 && *at <= node.payout_final_height()
        && node.burn_on_chain(&burn) == Some(true) && !node.peg().release_pending(&burn)
}

// Observe the two surviving nodes independently. This store belongs to
// one direct withdrawal and is bounded by its advertised piece count.
// A changed record for a previously observed burn invalidates the sample.
struct PeerSales<T> {
    peers: [usize; 2],
    limit: usize,
    rows: [std::collections::BTreeMap<[u8; 32], std::sync::Arc<T>>; 2],
}

impl<T: Eq> PeerSales<T> {
    fn new(peers: [usize; 2], limit: usize) -> Self {
        assert_ne!(peers[0], peers[1]);
        Self { peers, limit, rows: Default::default() }
    }

    fn record(&mut self, peer: usize, burn: [u8; 32], sale: T) {
        let Some(side) = self.peers.iter().position(|&p| p == peer) else { return };
        let rows = &mut self.rows[side];
        if let Some(prior) = rows.get(&burn) {
            assert!(prior.as_ref() == &sale, "peer changed a final payout");
            return;
        }
        assert!(rows.len() < self.limit, "peer reported extra direct payout burns");
        rows.insert(burn, std::sync::Arc::new(sale));
    }

    fn paired(&self) -> Vec<[std::sync::Arc<T>; 2]> {
        self.rows[0].iter().filter_map(|(burn, first)| {
            let other = self.rows[1].get(burn)?;
            (first == other).then(|| [first.clone(), other.clone()])
        }).collect()
    }
}

#[test]
fn direct_sales_survive_two_finalizations_between_polls() {
    let mut seen = PeerSales::new([0, 2], 5);
    for i in 1..=5 {
        seen.record(0, [i; 32], i);
        seen.record(0, [i; 32], i);
        seen.record(1, [i; 32], i);
    }
    assert!(seen.paired().is_empty());
    for i in (1..=5).rev() {
        seen.record(2, [i; 32], i);
    }
    assert_eq!(seen.paired().iter().map(|v| *v[0]).collect::<Vec<_>>(), [1, 2, 3, 4, 5]);
    let mut split = PeerSales::new([1, 2], 1);
    split.record(1, [1; 32], 7);
    split.record(2, [1; 32], 8);
    assert!(split.paired().is_empty());
}

use usdm_node_core::test_census::payouts::DirectSale;

#[test]
fn direct_credits_observe_every_round_inside_one_tick() {
    use usdm_node_core::test_census::payouts::{during_tick, observed, PayoutObserver};
    let rows = std::sync::Arc::new(std::sync::Mutex::new(PeerSales::new([0, 2], 5)));
    let sink = rows.clone();
    let observer: PayoutObserver = std::sync::Arc::new(move |i, sale| {
        let DirectSale::Zcash(s) = sale else { panic!("wrong asset") };
        sink.lock().unwrap().record(i, s.burn, s);
    });
    let emit = |i| observed(DirectSale::Zcash(crate::zec_payout::FinalSale {
        round: [i; 32], burn: [i; 32], txid: [i; 32], mined: 42, amount: 990_000,
        fee_limit: 10_000, recipient: "synthetic".into(),
    }));
    for peer in [2, 0] {
        during_tick(peer, &observer, || {
            for i in 1..=5 { emit(i); }
        });
        emit(6);
    }
    assert_eq!(rows.lock().unwrap().paired().len(), 5);
}

// Direct coin-note withdrawals can require multiple burns. Collect only
// matching, finalized observations from both surviving custodians. ETH uses
// wei throughout so sub-gwei change cannot disappear in a rounded balance.
#[derive(Clone, PartialEq, Eq)]
struct NativePiece {
    round: [u8; 32],
    burn: [u8; 32],
    foreign: Vec<u8>,
    net: u128,
    fee: u128,
}

fn native_delivery_complete(
    pieces: &[NativePiece], expected: &[u128], credit: u128, drained: bool,
    released: impl Fn(&NativePiece) -> bool,
) -> bool {
    if !drained || expected.is_empty() || pieces.len() != expected.len() { return false; }
    let mut gross = Vec::with_capacity(pieces.len());
    let mut total = 0u128;
    for (i, p) in pieces.iter().enumerate() {
        if p.burn == [0; 32] || p.round == [0; 32] || p.foreign.iter().all(|&byte| byte == 0)
            || p.net == 0 || p.fee == 0 || !released(p)
            || pieces[..i].iter().any(|q| q.burn == p.burn || q.round == p.round || q.foreign == p.foreign) {
            return false;
        }
        let Some(amount) = p.net.checked_add(p.fee) else { return false };
        let Some(sum) = total.checked_add(p.net) else { return false };
        total = sum;
        gross.push(amount);
    }
    gross.sort_unstable_by(|a, b| b.cmp(a));
    gross == expected && total == credit
}

#[test]
fn native_delivery_requires_all_distinct_final_pieces() {
    let pieces: Vec<_> = (1..=5).map(|i| NativePiece {
        burn: [i; 32], round: [10+i; 32], foreign: vec![20+i], net: 990_000, fee: 10_000,
    }).collect();
    let check = |p: &[NativePiece], got, drained| native_delivery_complete(p, &[1_000_000; 5], got, drained, |_| true);
    assert!(check(&pieces, 4_950_000, true));
    assert!(!check(&pieces[..1], 990_000, true));
    assert!(!check(&pieces, 4_950_000, false));
    assert!(!check(&pieces, 4_950_001, true));
    assert!(!native_delivery_complete(&pieces, &[1_000_000; 5], 4_950_000, true, |p| p.burn != [2; 32]));
    for i in 0..5 {
        let mut bad = pieces.clone();
        match i {
            0 => bad[1].foreign = pieces[0].foreign.clone(),
            1 => bad[1].burn = pieces[0].burn,
            2 => bad[1].round = pieces[0].round,
            3 => bad[1].fee += 1,
            _ => bad[1].net = u128::MAX,
        }
        assert!(!check(&bad, 4_950_000, true));
    }
}

/// A direct withdrawal must deliver every queued denomination, less its
/// measured cost. A USDm sale has its own wallet plan and release checks.
fn custody_take_home(sim: &mut NetSim, leg: &CoinLeg, w: &crate::harness::real_node_journey::wallet::RealWallet, gas: &mut std::collections::BTreeSet<Vec<u8>>, label: &str) {
    let (to, base) = leg.home_address(sim, &format!("custody-out-{}-{label}", leg.coin));
    let row = crate::bridge_assets::by_ticker(leg.coin).expect("registered custody asset");
    let coin = row.coin_ledger;
    let peers = if sim.is_down(2) { [0, 1] } else { [1, 2] };
    let opening_zec = peers.map(|i| {
        if leg.psm() || leg.coin != "ZEC" { return None; }
        sim.rt(i).final_zec_sale().map(|s| s.txid)
    });
    let sales = std::sync::Arc::new(std::sync::Mutex::new(PeerSales::new(peers, 0)));
    let mut pieces = Vec::new();
    let mut expected = Vec::new();
    let ethereum = (leg.coin == "ETH").then(|| {
        let rpc = crate::eth_rpc::EthRpc::at(&leg.local().eth).expect("local Ether observer");
        let recipient = crate::eth_vault::parse_address(&to).expect("Ether sale recipient");
        let first = rpc.finalized_block().expect("opening finalized block");
        let before = rpc.balance_at(&recipient, first).expect("opening wei");
        (rpc, recipient, first, before)
    });
    let solana = (leg.coin == "SOL").then(|| {
        let rpc = crate::sol::SolRpc::at(&leg.local().sol).expect("local Solana observer");
        let (first, amounts) = rpc.balances_from_slot(std::slice::from_ref(&to), 0).expect("opening finalized slot");
        assert!(amounts.as_slice() == [base] && base == 0, "fresh SOL payout destination required");
        (rpc, first)
    });
    let sale = if leg.psm() {
        wallet_op(sim, w, "autoopsec off", "autoopsec").expect("cash-out privacy selection");
        // A successful pending answer already created a durable sale. Never resubmit it.
        Some(wallet_op(sim, w, &format!("sellfast 11.0 {} {to}", leg.coin), "sellfast").expect("single sale submission"))
    } else {
        let unit = 10u64.checked_pow(row.decimals).expect("coin unit");
        assert_eq!(unit % 20, 0, "0.05 must be exact in this coin");
        let asked = unit / 20;
        let (denoms, retained) = crate::peg_pool::split_to_coin_denoms(coin, asked);
        assert!(retained == 0 && !denoms.is_empty(), "the entire withdrawal must be payable");
        expected = denoms.into_iter().map(|v| if ethereum.is_some() { crate::eth_vault::wei_of_atoms(v) } else { u128::from(v) }).collect();
        let asset = leg.coin;
        let prior = peers.map(|i| {
            let rt = sim.rt(i);
            match asset {
                "ETH" => rt.final_eth_sale().map(|s| s.burn),
                "SOL" => rt.final_sol_sale().map(|s| s.burn),
                "ZEC" => rt.final_zec_sale().map(|s| s.burn),
                _ => None,
            }
        });
        let sink = sales.clone();
        sink.lock().expect("withdrawal observer").limit = expected.len();
        assert!(sim.payout_observer.is_none(), "overlapping direct withdrawal");
        sim.payout_observer = Some(std::sync::Arc::new(move |i, sale| {
            if !peers.contains(&i) { return; }
            let burn = match (asset, &sale) {
                ("ETH", DirectSale::Ether(s)) => s.burn,
                ("SOL", DirectSale::Solana(s)) => s.burn,
                ("ZEC", DirectSale::Zcash(s)) => s.burn,
                _ => return,
            };
            if !prior.contains(&Some(burn)) {
                sink.lock().expect("withdrawal observer").record(i, burn, sale);
            }
        }));
        let reply = wallet_op(sim, w, &format!("coinwithdraw {} 0.05 {to}", leg.coin), "coinwithdraw")
            .unwrap_or_else(|e| panic!("the {} withdrawal did not queue: {e}", leg.coin));
        assert!(reply["queued"] == true && reply["coin"] == leg.coin && reply["withdraw_atomic"] == asked.to_string()
            && reply["pieces"].as_u64() == Some(expected.len() as u64), "withdrawal queue differs from the request");
        None
    };
    let mut complete = false;
    let mut got = 0;
    for _ in 0..720 {
        fund_custodian_gas(sim, leg, gas);
        got = leg.held(sim, &to).saturating_sub(base);
        if let Some(plan) = &sale {
            complete = wallet_op(sim, w, "cashoutprogress", "cashoutprogress").is_ok_and(|status| {
                if !custody_sale_complete(plan, &status, leg.coin, &to) {
                    return false;
                }
                assert!(custody_sale_billed(plan, &status), "the sale fee or weekly billing period changed on reopen");
                if leg.coin == "BTC" {
                    assert!(base == 0 && sim.is_down(0), "the destination must be fresh and the founder must stay offline");
                    let vault = crate::custody_vaults::twin_index(0).expect("first vault has a twin index");
                    let Some(current) = status["plans"].as_array().and_then(|ps| ps.iter().find(|p| p["plan_id"] == plan["plan_id"])) else { return false };
                    let Some(burn) = hex32_of(current["pieces"][0]["escrow_tag_hex"].as_str()) else { return false };
                    let peers = [1, 2].map(|i| sim.rt(i).twin_bitcoin_sale(vault));
                    let coins = sim.btc().utxos(&to).expect("Bitcoin payout destination");
                    let [coin] = coins.as_slice() else { return false };
                    let fee = sim.btc().confirmed_fee(&coin.txid);
                    return twin_net_matches(burn, &coins, got, fee, peers)
                        && sim.one_chain_between(1, 2)
                        && (1..=2).all(|i| twin_release_final(sim.rt(i).node(), vault, coin.txid, burn));
                }
                if leg.coin == "ZEC" {
                    let Some(current) = status["plans"].as_array().and_then(|ps| ps.iter().find(|p| p["plan_id"] == plan["plan_id"])) else { return false };
                    let Some(burn) = hex32_of(current["pieces"][0]["escrow_tag_hex"].as_str()) else { return false };
                    let Some(sale) = sim.rt(1).final_zec_sale().cloned() else { return false };
                    if got == 0 || sale.burn != burn || sale.recipient != to || sale.amount != got
                        || sim.rt(2).final_zec_sale() != Some(&sale) { return false; }
                    if !(1..=2).all(|i| reserve_sale_released(sim.rt(i).node(), coin, sale.round, burn))
                        || !sim.one_chain_between(1, 2) { return false; }
                    return leg.local().zec_sim.chain.lock().unwrap_or_else(|e| e.into_inner()).vault_sale(&sale);
                }
                if let Some((rpc, first)) = &solana {
                    if got == 0 { return false; }
                    let (last, balances) = rpc.balances_from_slot(std::slice::from_ref(&to), *first).expect("final SOL credit");
                    let [after] = balances.as_slice() else { return false };
                    let history = rpc.signatures_for(&to, None, 2, Some(last)).expect("SOL payment history");
                    let [(signature, true, slot)] = history.as_slice() else { return false };
                    if rpc.signature_finalized(signature) != Ok(Some((true, *slot))) { return false; }
                    let Ok(Some(movement)) = rpc.transaction_move(signature) else { return false };
                    let Some(current) = status["plans"].as_array().and_then(|ps| ps.iter().find(|p| p["plan_id"] == plan["plan_id"])) else { return false };
                    let Some(burn) = hex32_of(current["pieces"][0]["escrow_tag_hex"].as_str()) else { return false };
                    let Some(recipient) = crate::sol::parse_address(&to) else { return false };
                    let Some(round) = sim.rt(1).final_sol_sale().map(|s| s.round) else { return false };
                    let expected = crate::sol_payout::FinalSale {
                        round, burn, recipient, lamports: got, signature: signature.clone(), slot: *slot,
                    };
                    return got.checked_add(base) == Some(*after) && sim.one_chain_between(1, 2)
                        && exact_sol_sale(&movement, &to, *first, last, *slot, base, *after, |payer| {
                            (1..=2).all(|i| {
                                let runtime = sim.rt(i);
                                runtime.final_sol_sale() == Some(&expected)
                                    && reserve_sale_released(runtime.node(), coin, round, burn)
                                    && crate::sol_payout::observes_reserve_account(runtime.node(), payer)
                            })
                        });
                }
                let Some((rpc, recipient, first, before)) = &ethereum else { return true };
                if got == 0 { return false; }
                let Some(current) = status["plans"].as_array().and_then(|ps| ps.iter().find(|p| p["plan_id"] == plan["plan_id"])) else { return false };
                let Some(tag) = hex32_of(current["pieces"][0]["escrow_tag_hex"].as_str()) else { return false };
                let id = crate::eth_payout::payout_id(&tag);
                let last = rpc.finalized_block().expect("payout finalized block");
                let after = rpc.balance_at(recipient, last).expect("payout wei");
                let logs = rpc.sent_logs(&id, *first, last).expect("finalized Ether payment logs");
                exact_ether_sale(&logs, recipient, *first, last, *before, after, |log| {
                    let peers = [1, 2].map(|i| sim.rt(i).final_eth_sale());
                    let Some(sale) = peers[0] else { return false };
                    ether_release_agrees(tag, log, peers) && sim.one_chain_between(1, 2)
                        && (1..=2).all(|i| {
                            let runtime = sim.rt(i);
                            reserve_sale_released(runtime.node(), coin, sale.round, tag)
                                && crate::eth_payout::holds_payout_contract(runtime.node(), &log.contract)
                        })
                        && rpc.paid_at(&log.contract, &id, last) == Ok(true)
                })
            });
        } else {
            // Continue driving the wallet after the first credit. A drained
            // queue alone cannot establish delivery or the amount debited.
            let drained = wallet_op(sim, w, "defiprogress", "defiprogress")
                .is_ok_and(|s| s["payouts"].as_array().is_some_and(Vec::is_empty));
            let [a, b] = peers;
            let paired = {
                let history = sales.lock().expect("withdrawal observer");
                history.paired()
            };
            let mut credit = if ethereum.is_some() { 0 } else { u128::from(got) };
            for [left, right] in paired {
                let observed = (|| -> Option<NativePiece> {
                    if let Some((rpc, recipient, first, before)) = &ethereum {
                        let last = rpc.finalized_block().ok()?;
                        credit = rpc.balance_at(recipient, last).ok()?.checked_sub(*before)?;
                        let (DirectSale::Ether(sale), DirectSale::Ether(peer)) = (left.as_ref(), right.as_ref()) else { return None };
                        let views = [Some(*sale), Some(*peer)];
                        let id = crate::eth_payout::payout_id(&sale.burn);
                        let logs = rpc.sent_logs(&id, *first, last).ok()?;
                        let [log] = logs.as_slice() else { return None };
                        if log.block <= *first || log.block > last || log.to != *recipient
                            || !ether_release_agrees(sale.burn, log, views)
                            || !peers.iter().all(|&i| crate::eth_payout::holds_payout_contract(sim.rt(i).node(), &log.contract))
                            || rpc.paid_at(&log.contract, &id, last) != Ok(true) { return None; }
                        return Some(NativePiece { round: sale.round, burn: sale.burn, foreign: id.to_vec(), net: sale.net, fee: sale.cost });
                    }
                    if let Some((rpc, first)) = &solana {
                        let DirectSale::Solana(sale) = left.as_ref() else { return None };
                        if sale.recipient != crate::sol::parse_address(&to)?
                            || rpc.signature_finalized(&sale.signature) != Ok(Some((true, sale.slot))) { return None; }
                        let (last, balances) = rpc.balances_from_slot(std::slice::from_ref(&to), *first).ok()?;
                        if balances.as_slice() != [got] { return None; }
                        let movement = rpc.transaction_move(&sale.signature).ok()??;
                        if !exact_sol_sale(&movement, &to, *first, last, sale.slot, 0, sale.lamports, |payer|
                            peers.iter().all(|&i| crate::sol_payout::observes_reserve_account(sim.rt(i).node(), payer))) { return None; }
                        return Some(NativePiece { round: sale.round, burn: sale.burn, foreign: sale.signature.as_bytes().to_vec(),
                            net: u128::from(sale.lamports), fee: u128::from(movement.fee) });
                    }
                    let DirectSale::Zcash(sale) = left.as_ref() else { return None };
                    if leg.coin != "ZEC" || sale.recipient != to || sale.mined == 0
                        || opening_zec.contains(&Some(sale.txid))
                        || !leg.local().zec_sim.chain.lock().unwrap_or_else(|e| e.into_inner()).vault_sale(sale) { return None; }
                    Some(NativePiece { round: sale.round, burn: sale.burn, foreign: sale.txid.to_vec(),
                        net: u128::from(sale.amount), fee: u128::from(sale.fee_limit) })
                })();
                if let Some(piece) = observed {
                    if !pieces.contains(&piece) {
                        assert!(pieces.len() < expected.len(), "more distinct releases than queued pieces");
                        pieces.push(piece);
                    }
                }
            }
            complete = native_delivery_complete(&pieces, &expected, credit, drained, |p| {
                peers.iter().all(|&i| reserve_sale_released(sim.rt(i).node(), coin, p.round, p.burn))
            }) && sim.one_chain_between(a, b);
        }
        if got > 0 && complete {
            break;
        }
        leg.tick(sim);
        sim.run(5_000, 10_000);
    }
    if !leg.psm() {
        sim.payout_observer = None;
        let history = sales.lock().expect("withdrawal observer");
        assert!(complete, "{label}: direct {} withdrawal incomplete, peer burns {}/{}, paired {}, verified {} of {}",
            leg.coin, history.rows[0].len(), history.rows[1].len(), history.paired().len(), pieces.len(), expected.len());
    }
    assert!(complete, "the original cash-out plan did not reach redemption");
    assert!(got > 0, "⛔ {label}: no {} arrived at the person's address {to}", leg.coin);
    eprintln!("[custody] {label}: {got} {} atoms arrived on its own chain", leg.coin);
}

/// ⭐⭐ EVERY COIN'S CUSTODY WITH THE FOUNDER OR A CUSTODIAN GONE, ON THE SIMULATOR — `scratchpad/net/custody_coin.py` ported onto
/// netsim (lane speed5-tests, 2026-12-11; user: "create all test in one so they prove full stack for real user readiness"). One proof
/// for every coin of `bridge_assets::COINS` and every scenario; each pair is its own check:
///   churn-dead        three nodes each bond custody; a wallet on node 0 deposits and it mints; node 2 stops for good; that wallet
///                     takes a piece home and it ARRIVES; a wallet on node 1 deposits and it mints; past the next chain hour (new
///                     rosters dealt while node 2 is still drawn) a second piece ARRIVES.
///   founder-dark      node 0 holds the founding seat; nodes 1 and 2 bond; a wallet on node 1 deposits and it mints; node 0 stops
///                     for good; the wallet takes the coin home and it ARRIVES.
///   founder-dark-mint the same bonds; node 0 stops for good; a wallet on node 1 deposits and it mints.
/// The real wallet (`wallet-harness`, the commands a person's app sends) deposits and takes home; every arrival is read on the coin's
/// OWN chain. Simulated time is free: the hour crossing is simulated, never waited out. CONTROL: the stopped node stays dark.
/// TWO-PARTY-REVIEWED: every arrival is read from a chain no node writes; every mint is the wallet's own answer through a node.
fn custody_proof(coin: &'static str, scen: &str) {
    let row = crate::bridge_assets::by_ticker(coin).expect("registered custody asset");
    if scen == "cover-coins" {
        // No amount of advancing the network can add a ledger to a fixed proof statement.
        assert!(crate::peg::PegLedger::quarterly_statement_includes(row.coin_ledger),
            "{coin}: the quarterly proof statement omits the native ledger");
    }
    let _btc_serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let _xmr_serial = crate::xmr_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xC0_2026_1211u64 ^ (u64::from(coin.as_bytes()[0]) << 8) ^ scen.len() as u64;
    let local = matches!(coin, "ETH" | "SOL" | "ZEC").then(|| LocalChains::start(seed));
    if let Some(c) = &local {
        c.name_to_this_process();
    }
    use crate::bridge_assets::AddressKind;
    // Preserve the direct coin-note journeys as well as the independent USDm round trip.
    let reserve = scen != "cover-coins" && (scen == "usdm-bridge" || matches!(row.address_kind, AddressKind::NativeRest | AddressKind::Monero));
    assert!(!reserve || row.psm_ledger.is_some(), "the selected row has no USDm reserve");
    let leg = CoinLeg { coin, chains: local.as_ref(), reserve };
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(3, Physics::from_env(), seed, &launch)
        .with_band_double()
        .with_measured_final_step()
        .with_sim_bitcoin(seed, 5_000)
        .with_sim_monero(seed, 5_000)
        .boot_from_disk_launched(&launch);
    for i in 0..3 {
        sim.rt(i).set_sim_relays(sim_relay, sim_exchange);
    }
    let mut t = 0u64;
    while !((1..3).all(|j| sim.one_chain_between(0, j)) && (0..3).all(|i| sim.rt(i).node().validators().bonded_ids().len() == 3)) && t < 600_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!((0..3).all(|i| sim.rt(i).node().validators().bonded_ids().len() == 3), "PRECONDITION: all three hold their seats on one chain");
    let bonders: &[usize] = if scen == "churn-dead" { &[0, 1, 2] } else { &[1, 2] };
    for &i in bonders {
        assert!(sim.seat_sat_custody(i, 900_000), "PRECONDITION: node {i} bonds its SAT as custody weight on every node");
    }
    let marked = |sim: &NetSim| {
        (0..3).all(|i| sim.rt(i).node().price_mark_for(crate::peg::NATIVE_PEG_ASSET_ID).is_some())
            && (0..3).all(|i| sim.rt(i).node().price_mark_for(row.price_mark).is_some())
    };
    let mut t = 0u64;
    while !marked(&sim) && t < 900_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!(marked(&sim), "PRECONDITION: every node holds the chain's marks");
    let mut gas = std::collections::BTreeSet::new();
    let wallet = |sim: &mut NetSim, i: usize, role: &str| {
        let url = sim.serve_rpc(i);
        crate::harness::real_node_journey::wallet::RealWallet::create(&format!("custody-{coin}-{scen}-{role}"), role, &url).unwrap_or_else(|e| panic!("⛔ the real wallet: {e}"))
    };
    match scen {
        "cover-coins" => {
            let w = wallet(&mut sim, 1, "holder");
            custody_deposit_checked(&mut sim, &leg, &w, &mut gas, "native vault cover", true);
        }
        "usdm-bridge" => {
            let w = wallet(&mut sim, 1, "holder");
            let order = custody_deposit(&mut sim, &leg, &w, &mut gas, "native deposit for USDm");
            let url = sim.serve_rpc(2);
            let peer = w.restored_elsewhere_for_test(&format!("reserve-peer-{coin}"), &url).expect("reserve peer wallet");
            let minted = 2_000_000_000;
            reserve_cash_views(&mut sim, &leg, &w, &peer, &order, minted, minted);
            custody_take_home(&mut sim, &leg, &w, &mut gas, "USDm sale to native reserve");
            reserve_cash_views(&mut sim, &leg, &w, &peer, &order, minted, reserve_change(minted));
        }
        "churn-dead" => {
            let w0 = wallet(&mut sim, 0, "operator0");
            custody_deposit(&mut sim, &leg, &w0, &mut gas, "wallet on node 0, everyone up");
            sim.stop_process(2).expect("custodian node 2 stops for good");
            custody_take_home(&mut sim, &leg, &w0, &mut gas, "at once with node 2 gone");
            let w1 = wallet(&mut sim, 1, "operator1");
            custody_deposit(&mut sim, &leg, &w1, &mut gas, "wallet on node 1 with node 2 gone");
            for _ in 0..70 {
                fund_custodian_gas(&mut sim, &leg, &mut gas);
                leg.tick(&mut sim);
                sim.run(60_000, 10_000);
            }
            custody_take_home(&mut sim, &leg, &w1, &mut gas, "past the next chain hour with node 2 gone");
            assert!(sim.is_down(2), "CONTROL: the gone custodian stayed dark");
        }
        "founder-dark" => {
            let w1 = wallet(&mut sim, 1, "operator1");
            let opening = if coin == "BTC" {
                let twin = crate::custody_vaults::twin_index(0).expect("twin of the launch vault");
                feature_until(&mut sim, "both surviving peers serve the founder-free twin", 360, |s|
                    ((1..=2).all(|i| s.rt(i).node().twin_here() == Some(twin))
                        && s.rt(0).node().twin_here().is_none()).then_some(()));
                // Each distinct amount gets a new route. Never fund a parent quote.
                let (order, expected) = (20u64..28).find_map(|usd| {
                    let line = format!("buy BTC {usd}");
                    let quote = feature_until(&mut sim, "wallet Bitcoin deposit quote", 360, |s| {
                        let q = wallet_op(s, &w1, &line, "buy").ok()?;
                        (q["reserve_ready"] == true).then_some(q)
                    });
                    let vault = quote["vault"].as_u64().expect("missing Bitcoin deposit route");
                    if vault != u64::from(twin) {
                        assert_eq!(vault, 0, "unexpected vault in the one-parent fixture");
                        return None;
                    }
                    let amount = usd * 100_000_000;
                    let address = quote["deposit_address"].as_str().expect("deposit address");
                    let order = quote["swap_id"].as_str().expect("deposit order").to_owned();
                    let sats = quote["deposit_atomic"].as_u64().expect("quoted Bitcoin amount");
                    assert!(btc_reserve_quote_matches(&quote, sats, amount));
                    leg.pay(&mut sim, address, sats);
                    feature_until(&mut sim, "the twin-routed mint", 360, |s| {
                        leg.tick(s);
                        wallet_op(s, &w1, &format!("mint {order}"), "mint").ok()
                            .filter(|reply| reply["minted"] == true)
                    });
                    Some((order, amount))
                }).expect("no twin route in eight distinct Bitcoin quotes");
                let url = sim.serve_rpc(2);
                let peer = w1.restored_elsewhere_for_test("founder-dark-btc-peer", &url).expect("restore on independent peer");
                reserve_cash_views(&mut sim, &leg, &w1, &peer, &order, expected, expected);
                Some((peer, order, expected))
            } else {
                custody_deposit(&mut sim, &leg, &w1, &mut gas, "wallet on node 1, founder up");
                None
            };
            sim.stop_process(0).expect("the founding node stops for good");
            custody_take_home(&mut sim, &leg, &w1, &mut gas, "with the founder gone");
            if let Some((peer, order, minted)) = opening {
                reserve_cash_views(&mut sim, &leg, &w1, &peer, &order, minted, reserve_change(minted));
            }
            assert!(sim.is_down(0), "CONTROL: the founding node stayed dark");
        }
        "founder-dark-mint" => {
            sim.stop_process(0).expect("the founding node stops for good");
            let w1 = wallet(&mut sim, 1, "operator1");
            // Take the first ready quote after the outage. Do not choose a
            // route or substitute a deposit that was funded before the stop.
            let order = custody_deposit(&mut sim, &leg, &w1, &mut gas, "wallet on node 1 with the founder gone");
            if coin == "BTC" {
                let url = sim.serve_rpc(2);
                let peer = w1.restored_elsewhere_for_test("btc-mint-after-outage", &url).expect("restore after mint");
                reserve_cash_views(&mut sim, &leg, &w1, &peer, &order, 2_000_000_000, 2_000_000_000);
                assert!(sim.shared_final(&[1, 2], &[]).is_some(), "no common final past for surviving peers");
            }
            assert!(sim.is_down(0), "CONTROL: the founding node stayed dark");
        }
        other => panic!("⛔ {other} is not a custody scenario"),
    }
}

#[test]
fn sim_custody_cover_coins_btc() {
    custody_proof("BTC", "cover-coins");
}
#[test]
fn sim_custody_cover_coins_xmr() {
    custody_proof("XMR", "cover-coins");
}
#[test]
fn sim_custody_cover_coins_eth() {
    custody_proof("ETH", "cover-coins");
}
#[test]
fn sim_custody_cover_coins_sol() {
    custody_proof("SOL", "cover-coins");
}
#[test]
fn sim_custody_cover_coins_zec() {
    custody_proof("ZEC", "cover-coins");
}

#[test]
fn sim_custody_churn_dead_xmr() {
    custody_proof("XMR", "churn-dead");
}
#[test]
fn sim_custody_churn_dead_eth() {
    custody_proof("ETH", "churn-dead");
}
#[test]
fn sim_custody_churn_dead_sol() {
    custody_proof("SOL", "churn-dead");
}
#[test]
fn sim_custody_churn_dead_zec() {
    custody_proof("ZEC", "churn-dead");
}
#[test]
fn sim_custody_founder_dark_btc() {
    custody_proof("BTC", "founder-dark");
}

#[test]
fn sim_custody_founder_dark_xmr() {
    custody_proof("XMR", "founder-dark");
}
#[test]
fn sim_custody_founder_dark_eth() {
    custody_proof("ETH", "founder-dark");
}
#[test]
fn sim_custody_founder_dark_sol() {
    custody_proof("SOL", "founder-dark");
}
#[test]
fn sim_custody_founder_dark_zec() {
    custody_proof("ZEC", "founder-dark");
}
#[test]
fn sim_custody_founder_dark_mint_btc() {
    custody_proof("BTC", "founder-dark-mint");
}
#[test]
fn sim_custody_founder_dark_mint_xmr() {
    custody_proof("XMR", "founder-dark-mint");
}
#[test]
fn sim_custody_founder_dark_mint_eth() {
    custody_proof("ETH", "founder-dark-mint");
}
#[test]
fn sim_custody_founder_dark_mint_sol() {
    custody_proof("SOL", "founder-dark-mint");
}
#[test]
fn sim_custody_founder_dark_mint_zec() {
    custody_proof("ZEC", "founder-dark-mint");
}

/// ⭐⭐ R7 F4 — ADD MONEY WITH BITCOIN, PRIVATELY, FROM THE SHIPPED WALLET, AND THE PEER SERVES THE BALANCE. The shipped UI
/// (Auto-OPSEC on by default) shows one vault address after its dollar confirmation; the simulator funds it on simulated
/// Bitcoin while three other people mix beside it (users split across both nodes); the wallet mixes, deposits each private
/// unit and the USDm arrives on its home screen; then a FRESH install restores the same words through node 1 — fed only by the
/// mesh — and the balance comes back. Fails (never skips) when the ui-harness is not built.
/// TWO-PARTY-REVIEWED: the balance is read back through the PEER node by another process.
#[test]
fn sim_ui_add_money_with_bitcoin_mixes_mints_and_the_peer_serves_the_balance() {
    use crate::entry_mix as em;
    use crate::harness::mix_journey::{step, vault, User};
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xF4_2026_1029u64;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch).with_band_double().with_measured_final_step().with_sim_bitcoin(seed, 60_000).boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    bitcoin_priced(&mut sim);
    let denom = 100_000u64;
    let mut others: Vec<User> = (0..3)
        .map(|i| {
            let (secret, _, addr) = vault("f4-coin", i);
            let txid = sim.btc().fund(&addr, denom + 40_000).expect("funded");
            sim.btc().mine(1);
            let (_, out_spk, out_addr) = vault("f4-out", i);
            let (_, change_spk, _) = vault("f4-change", i);
            User { node: i % 2, secret, coin: (txid, 0, denom + 40_000), cred: em::Credential::fresh().expect("entropy"), out_spk, out_addr, change_spk, stage: 0, hash: String::new(), terms: None, epoch: 0 }
        })
        .collect();
    let mut reported: Option<(String, String)> = None;
    let url = sim.serve_rpc(0);
    let mut ui = UiProc::start("live_add_btc", &url, &serde_json::json!({ "btc": 0.0014, "wait_ms": 1_800_000 })).unwrap_or_else(|e| panic!("⛔ R7 F4: {e}"));
    let mut verdict = None::<serde_json::Value>;
    let wall = std::time::Instant::now();
    while wall.elapsed().as_secs() < 3_000 {
        while let Ok(v) = ui.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                Some("emit") => {
                    if let (Some(btc), Some(addr), Some(phrase)) = (v["btc_address"].as_str(), v["address"].as_str(), v["phrase"].as_str()) {
                        sim.btc().fund(btc, denom + 40_000).expect("the user's Bitcoin reaches the vault address");
                        sim.btc().mine(1);
                        reported = Some((addr.to_string(), phrase.to_string()));
                    }
                }
                _ if v.get("ok").is_some() => verdict = Some(v),
                _ => {}
            }
        }
        if ui.exited() && verdict.is_some() {
            break;
        }
        sim.run(2_000, 10_000);
        if reported.is_some() {
            for u in others.iter_mut() {
                step(&sim, u, denom);
            }
        }
    }
    let verdict = verdict.unwrap_or_else(|| panic!("⛔ R7 F4: the shipped add-money flow did not finish (stages {:?})", others.iter().map(|u| u.stage).collect::<Vec<_>>()));
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ R7 F4: the shipped add-money flow failed: {verdict}");
    let mint = verdict["mint_atomic"].as_u64().filter(|&n| n > 0).expect("BTC: missing final mint");
    let pairing = &verdict["mint_pairing"];
    let nonce = serde_json::from_value::<[u8; 32]>(pairing["nonce"].clone()).expect("BTC: missing mint comparison");
    let tag = serde_json::from_value::<[u8; 32]>(pairing["tag"].clone()).expect("BTC: missing final mint receipts");
    assert!(nonce != [0; 32] && tag != [0; 32], "BTC: invalid mint comparison");
    let ids = [0usize, 1].map(|i| sim.rt(i).node().own_validator_id().expect("BTC: missing validator identity"));
    let [founder, prior] = paired_custody_weights(&sim, &ids).expect("BTC: inconsistent opening custody");
    assert_eq!(prior, 0, "BTC: the incoming seat already had custody");
    // ⭐ BOND-FLOOR (A-F65, `bond_floor.py`): the bonded custody set still GROWS once the bridge holds coins — node 1, holding a
    // membership seat only, bonds the SAT it mined as custody weight now, with the minted deposit in custody, and both nodes hold it
    let vid1 = sim.rt(1).bridge_signer().map(|(p, _)| crate::pqauth::pubkey_id(p)).expect("node 1 runs its seat key");
    assert_eq!(sim.rt(0).node().validators().bond_of(&vid1), 0, "CONTROL: node 1 holds no custody weight before it bonds");
    assert!(sim.seat_sat_custody(1, 900_000), "⛔ BOND-FLOOR: a new custodian could not join while the bridge holds coins (A-F65)");
    let second = sim.rt(1).node().own_validator_id().expect("BTC: missing bonded identity");
    let ids = [ids[0], second];
    let expected = Some([founder, 3_000_000]);
    assert_eq!(paired_custody_weights(&sim, &ids), expected, "BTC: both peers must hold the exact new bond");
    let (address, phrase) = reported.expect("the flow reported its addresses and words");
    let (v2, _) = run_ui(&mut sim, "live_restore", 1, serde_json::json!({
        "phrase": phrase, "address": address, "wait_ms": 900_000, "mint_readback": true, "mint_atomic": mint, "mint_nonce": nonce
    }), 1_500, |_, _| {});
    assert_eq!(v2["ok"], serde_json::json!(true), "⛔ R7 F4: the peer did not serve the minted balance to a fresh restore");
    assert_eq!(v2["mint_atomic"].as_u64(), Some(mint), "BTC: restored final credit differs from the mint");
    assert!(v2["mint_pairing"] == *pairing, "BTC: restored wallet did not recover the original final mint notes");
    assert_eq!(paired_custody_weights(&sim, &ids), expected, "BTC: custody changed during restore");
    assert!(paired_vault_cover(&sim, 0), "BTC: peers lack matching current vault cover after mint and restore");
}

// The native-cover journey seats custodians 1 and 2. The caller has
// already checked the actual deposit and its shared final block.
fn paired_native_cover(sim: &NetSim, vault: u32, asset: u32) -> bool {
    if sim.is_down(1) || sim.is_down(2) || !sim.one_chain_between(1, 2) { return false; }
    let read = |i| crate::node::tests::observed_native_cover(sim.rt(i).node(), vault, asset);
    let (Some((a, left)), Some((b, right))) = (read(1), read(2)) else { return false };
    a != b && left == right
}

// Compare the cover shown to bonders with both peers' own ledger marks
// at restore. A historical short quarter need not be the current one.
// This observes a mark, not the reserve assets on a foreign chain.
fn paired_vault_cover(sim: &NetSim, funded: u32) -> bool {
    if sim.is_down(0) || sim.is_down(1) || !sim.one_chain_between(0, 1) {
        return false;
    }
    let read = |i: usize| {
        let (quarter, short, vaults) = {
            let rt = sim.rt(i);
            let peg = rt.node().peg();
            let q = peg.cover_period_open()?;
            let held = peg.vaults_requiring_cover();
            if !held.contains(&funded) || held.iter().any(|&v| peg.custody_covered(v) != Some(q)) {
                return None;
            }
            (q, peg.cover_short(), held)
        };
        let report = feature_route(sim, i, "POST", "/get_delegation_targets", "{}");
        let rows = report["cover_vaults"].as_array()?;
        if report["status"] != "OK" || report["cover_quarter"].as_u64() != Some(quarter)
            || report["cover_short"].as_u64() != Some(short) || short > crate::peg::COVER_STEP_MAX
            || report["cover_step_pct"].as_u64() != Some(crate::peg::COVER_STEP_PCT)
            || rows.len() != vaults.len()
            || !rows.iter().zip(&vaults).all(|(row, &v)| row["vault"].as_u64() == Some(u64::from(v)) && row["covered"] == true)
        {
            return None;
        }
        Some((quarter, short, vaults))
    };
    let Some(first) = read(0) else { return false };
    read(1) == Some(first)
}

/// ⭐⭐ R7 F11 — A USERNAME, A PROFILE AND A PRIVATE LETTER, FROM THE SHIPPED WALLET TO ANOTHER WALLET ON THE OTHER NODE. A
/// receiver wallet (UI on node 1) reports its address; a sender wallet (UI on node 0) claims @ada on the Pay screen through
/// its one dollar confirmation, publishes a profile and sends a sealed letter to the receiver. Asserted on node 1 — fed only
/// by the mesh — and on the receiver's own inbox read through node 1: the name resolves to the sender's address, the
/// profile is served, the letter arrives from the sender with its text. Fails (never skips) when the ui-harness is not built.
/// TWO-PARTY-REVIEWED: two wallets in two processes on two nodes; every assertion reads the OTHER side.
#[test]
fn sim_ui_a_username_a_profile_and_a_private_letter_reach_the_other_node() {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 0xF11_2026).with_band_double().with_measured_final_step().boot_from_disk(); // the doubles every UI flow runs
    assert!(sim.run_until_one_chain(0, 1), "PRECONDITION: one chain");
    let (url0, url1) = (sim.serve_rpc(0), sim.serve_rpc(1));
    let mut receiver_ui = UiProc::start("live_letter_receiver", &url1, &serde_json::json!({ "wait_ms": 1_200_000 }))
        .unwrap_or_else(|e| panic!("⛔ R7 F11: {e}"));
    let mut sender_ui: Option<UiProc> = None;
    let (mut receiver, mut sender) = (None::<String>, None::<String>);
    let (mut v_recv, mut v_send) = (None::<serde_json::Value>, None::<serde_json::Value>);
    let wall = std::time::Instant::now();
    while wall.elapsed().as_secs() < 2_400 && (v_recv.is_none() || v_send.is_none()) {
        while let Ok(v) = receiver_ui.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                Some("emit") => {
                    if let Some(addr) = v["receiver"].as_str() {
                        receiver = Some(addr.to_string());
                        sender_ui = Some(
                            UiProc::start("live_names_and_letter", &url0, &serde_json::json!({ "to": addr, "name": "ada" }))
                                .unwrap_or_else(|e| panic!("⛔ R7 F11: {e}")),
                        );
                    }
                }
                _ if v.get("ok").is_some() => v_recv = Some(v),
                _ => {}
            }
        }
        if let Some(ui) = sender_ui.as_mut() {
            while let Ok(v) = ui.rx.try_recv() {
                match v.get("t").and_then(|x| x.as_str()) {
                    Some("emit") => {
                        // the sender's flow claims, publishes and seals only once its credit shows (it pays the fees), so the faucet
                        // funds it the moment it names its address — as every other funded UI flow here. MEASURED (eb4bc571a): unfunded,
                        // the flow waited on "the credit shows on the home screen" until the test's wall ended it.
                        if let Some(addr) = v["sender"].as_str() {
                            publish_wallet_credit(&sim, 0, addr, 3_000_000_000);
                            sender = Some(addr.to_string());
                        }
                    }
                    _ if v.get("ok").is_some() => v_send = Some(v),
                    _ => {}
                }
            }
        }
        sim.run(500, 10_000);
    }
    let v_send = v_send.unwrap_or_else(|| panic!("⛔ R7 F11: the sender flow did not finish (receiver {receiver:?})"));
    assert_eq!(v_send["ok"], serde_json::json!(true), "⛔ R7 F11: the sender flow failed: {v_send}");
    let v_recv = v_recv.unwrap_or_else(|| panic!("⛔ R7 F11: the receiver flow did not finish"));
    assert_eq!(v_recv["ok"], serde_json::json!(true), "⛔ R7 F11: the receiver flow failed: {v_recv}");
    let _sender = sender.expect("the sender reported its address");
    // a @username binds the wallet's LOCATOR-FREE handle address (never its rotating receive address): the peer resolves @ada to
    // an address, and the profile signed for THAT address is the sender's ("Ada") — only the holder of its key can publish it
    // the registration and the signed profile reach the peer only through the blocks that carry them: run the mesh until the
    // peer resolves @ada AND serves that address's profile (a bound in SIMULATED time — two minutes of blocks — after which the
    // failure is real)
    let read = |sim: &NetSim| -> (Option<String>, String) {
        let (_, body) = sim.rpc(1, "POST", "/resolve_username", r#"{"name":"ada"}"#);
        let addr = serde_json::from_str::<serde_json::Value>(&body).ok().and_then(|j| j["address"].as_str().map(str::to_string));
        let profile = match &addr {
            Some(a) => sim.rpc(1, "POST", "/dir/profile", &format!(r#"{{"address":"{a}"}}"#)).1,
            None => body,
        };
        (addr, profile)
    };
    let mut t = 0u64;
    let (mut resolved, mut profile) = read(&sim);
    while !(resolved.is_some() && profile.contains("Ada")) && t < 120_000 {
        sim.run(1_000, 10_000);
        t += 1_000;
        (resolved, profile) = read(&sim);
    }
    assert!(resolved.is_some(), "⛔ R7 F11: the peer does not resolve @ada after two minutes of blocks: {profile}");
    assert!(profile.contains("Ada"), "⛔ R7 F11: the address @ada resolves to on the peer does not carry the sender's profile: {profile}");
    assert_eq!(v_recv["letter_msg"], serde_json::json!("hello from the shipped wallet"), "⛔ R7 F11: the letter's text did not arrive: {v_recv}");
}

/// ⭐⭐ R7 F8 + ADOPTABLE A4 — BORROW USDm AGAINST BITCOIN FROM THE SHIPPED WALLET, THEN REPAY IT. The shipped Borrow page (on
/// node 0) offers sizes and safety bands priced at the chain's Bitcoin mark; the confirmation names the liquidation price and
/// that the Bitcoin is not returned if it is liquidated; the deposit address appears and the simulator funds it on simulated
/// Bitcoin; custody mints the unit on both nodes; the loan shows what it owes and how far Bitcoin is from its liquidation
/// price; Repay burns the debt and the unit note and the close lands. Asserted on the PEER (node 1, fed only by the mesh):
/// the unit opened and then closed, and both nodes agree on the supply. Fails (never skips) when the ui-harness is not built.
/// TWO-PARTY-REVIEWED: the executor's node and its peer.
#[test]
fn sim_ui_borrow_against_bitcoin_and_repay_from_the_shipped_wallet_closes_the_unit_on_the_peer() {
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xF8_2026_1029u64;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch).with_band_double().with_measured_final_step().with_sim_bitcoin(seed, 60_000).boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    bitcoin_priced(&mut sim);
    let payout = "bcrt1qborrowpayout000000000000000000000000";
    let (verdict, core) = run_ui(&mut sim, "live_borrow", 0, serde_json::json!({ "payout": payout, "wait_ms": 1_500_000, "quote_ms": 300_000 }), 2_700, |sim, v| {
        if let Some(addr) = v.get("address").and_then(|a| a.as_str()) {
            publish_wallet_credit(&sim, 0, addr, 2_500_000_000);
        }
        if let (Some(btc_addr), Some(btc)) = (v.get("btc_address").and_then(|a| a.as_str()), v.get("btc").and_then(serde_json::Value::as_f64)) {
            let sats = (btc * 1e8).round() as u64;
            sim.btc().fund(btc_addr, sats).expect("the borrower's Bitcoin reaches the deposit address");
            sim.btc().mine(6);
        }
    });
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ R7 F8: the shipped borrow flow failed: {verdict}");
    assert!(core.iter().any(|v| v["cmd"] == "wallet_borrow_close" && v["value"]["relayed"] == serde_json::json!(true)), "⛔ R7 F8: the repayment never reached the node: {verdict}");
    // the unit OPENED on the peer (its deposit's base id is spent there — one deposit, one unit) and then CLOSED (its cell empty)
    let opened = core.iter().find(|v| v["cmd"] == "wallet_borrow_open").unwrap_or_else(|| panic!("⛔ R7 F8: the loan never reached the core: {verdict}"));
    let deposit = opened["value"]["deposit_address"].as_str().unwrap_or_else(|| panic!("⛔ R7 F8: the open named no deposit address: {opened}"));
    let base = crate::peg::deposit_id_for_reserve_address(deposit);
    let mut t = 0u64;
    let open_total = |sim: &NetSim, i: usize| sim.rt(i).node().peg().unit_book().open.iter().sum::<u64>();
    let settled = |sim: &NetSim| {
        sim.rt(1).node().peg().deposit_minted(&base) && open_total(sim, 1) == 0 && sim.rt(0).node().peg().minted_commit() == sim.rt(1).node().peg().minted_commit()
    };
    while t < 600_000 && !settled(&sim) {
        sim.run(1_000, 10_000);
        t += 1_000;
    }
    assert!(sim.rt(1).node().peg().deposit_minted(&base), "⛔ R7 F8: the unit never opened on the peer");
    assert_eq!(open_total(&sim, 1), 0, "⛔ R7 F8: the peer still holds the unit open after the repayment");
    assert_eq!(sim.rt(0).node().peg().minted_commit(), sim.rt(1).node().peg().minted_commit(), "⛔ R7 F8: the two nodes disagree on the supply after the close");
}


/// Run one `wallet-harness` command batch on another thread while the simulated mesh keeps running (a wallet's refresh needs
/// the node it asks to make progress under it — MEASURED 2026-11-01, h6-pins.log: a payer's faucet credit "never became
/// spendable (0 atomic)" because the test thread blocked in `run()` and no block was produced while it waited).
fn run_meshing(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet, cmds: &[&str]) -> Result<Vec<String>, String> {
    run_meshing_observed(sim, w, cmds, |_| {})
}

fn run_meshing_observed(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet,
    cmds: &[&str], mut observe: impl FnMut(&NetSim)) -> Result<Vec<String>, String> {
    let h = w.clone_handle();
    let owned: Vec<String> = cmds.iter().map(|c| c.to_string()).collect();
    let t = std::thread::spawn(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        h.run(&refs)
    });
    while !t.is_finished() {
        sim.run(500, 10_000);
        observe(sim);
    }
    t.join().unwrap_or_else(|_| Err("the wallet thread panicked".to_string()))
}

/// `pay_in_session` on another thread while the mesh runs (the same reason as [`run_meshing`]).
fn pay_meshing(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet, cmd: &str, op: &str, secs: u64) -> (bool, f64, String) {
    let h = w.clone_handle();
    let (cmd, op) = (cmd.to_string(), op.to_string());
    let t = std::thread::spawn(move || h.pay_in_session(&cmd, &op, secs));
    while !t.is_finished() {
        sim.run(500, 10_000);
    }
    t.join().unwrap_or_else(|_| (false, 0.0, "the wallet thread panicked".to_string()))
}

/// Lower-case hex of `bytes` (the shape `tappay` reads a charge in).
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The JSON a `wallet-harness` run answered for one op (`{"ok":true,"op":"<op>","result":{…}}`), or why it did not.
fn harness_op(lines: &[String], op: &str) -> Result<serde_json::Value, String> {
    let needle = format!("\"op\":\"{op}\"");
    let line = lines.iter().find(|l| l.contains(&needle)).ok_or_else(|| format!("the wallet never answered `{op}`: {lines:?}"))?;
    let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("`{op}` answered no JSON: {e}: {line}"))?;
    if v["ok"] != serde_json::json!(true) {
        return Err(format!("`{op}` failed: {line}"));
    }
    Ok(v["result"].clone())
}

/// The shipped wallet's OWN seed words as a `RealWallet` on another node: the flow reported the 24 words the create screen
/// showed, and this writes them to a fresh datadir's `seed.txt` — the file `RealWallet::reopened` reopens from, the exact
/// restore path the app uses. Nothing of the UI wallet's store is reachable from the new dir: what this wallet reads, it
/// reads from the node it is pointed at. Test-only (the harness tree is `#[cfg(test)]`).
fn ui_wallet_on_node(tag: &str, phrase: &str, address: &str, node_url: &str) -> crate::harness::real_node_journey::wallet::RealWallet {
    let dir = std::env::temp_dir().join(format!("usdmw_ui_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("ui wallet dir");
    std::fs::write(dir.join("seed.txt"), phrase).expect("seed.txt");
    crate::harness::real_node_journey::wallet::RealWallet::reopened(dir, node_url, address.to_string())
}

// Compare the independently restored wallet's position and its remaining
// cash together. A pending note or a different amount is not this stake.
fn stake_position(row: &serde_json::Value, expected: u64) -> bool {
    let active = expected != 0;
    let amount = expected.to_string();
    row["is_staking"] == active && row["can_unstake"] == active
        && row["my_stakes"].as_u64() == Some(u64::from(active))
        && row["staked"].as_u64() == Some(expected) && row["staked_atomic"] == amount
        && row["usdm"].as_f64() == Some(expected as f64 / 1e8)
        && row["ready_atomic"].as_u64() == Some(expected) && row["ready_text"] == amount
        && row["pending_atomic"].as_u64() == Some(0) && row["pending_text"] == "0"
}

// A single-note Earn journey. Only the native command stream determines
// the expected cash after exit. A zero harvest contributes no payment.
fn stake_return(core: &[serde_json::Value], funding: u64, principal: u64) -> Option<u64> {
    let mut actions = core.iter().filter(|row| row["cmd"] != "wallet_queued_sends");
    let mut next = |command: &str| {
        let row = actions.next()?;
        let r = row.get("value")?;
        (row["cmd"] == command && r["fee_atomic"] == "0" && r.get("error").is_none()).then_some(r)
    };
    let entry = next("wallet_stake")?;
    let claim = next("wallet_claim_stake_reward")?;
    let exit = next("wallet_unstake")?;
    if actions.next().is_some() || principal == 0 || principal > funding ||
        entry["published"] != true || entry["principal_atomic"] != principal.to_string() ||
        entry["reward_atomic"] != "0" || exit["principal_atomic"] != principal.to_string() ||
        exit["pending_atomic"] != "0" || exit["requested"].as_u64() != Some(1) ||
        exit["unstaked"].as_u64() != Some(1) {
        return None;
    }
    let reward = |row: &serde_json::Value| {
        let text = row["reward_atomic"].as_str()?;
        text.parse::<u64>().ok().filter(|v| v.to_string() == text)
    };
    let harvested = reward(claim)?;
    let count = u64::from(harvested != 0);
    if claim["requested"].as_u64() != Some(count) || claim["harvested"].as_u64() != Some(count) {
        return None;
    }
    funding.checked_add(harvested)?.checked_add(reward(exit)?)
}

#[test]
fn earn_peer_requires_exact_ready_stake_and_complete_exit() {
    let held = serde_json::json!({"is_staking":true, "can_unstake":true, "my_stakes":1,
        "staked":500000000, "staked_atomic":"500000000", "usdm":5.0,
        "ready_atomic":500000000, "ready_text":"500000000", "pending_atomic":0, "pending_text":"0"});
    assert!(stake_position(&held, 500_000_000));
    assert!(!stake_position(&held, 499_999_999));
    assert!(!stake_position(&held, 500_000_001));
    for key in held.as_object().expect("position").keys() {
        let mut bad = held.clone();
        bad[key] = serde_json::Value::Null;
        assert!(!stake_position(&bad, 500_000_000));
    }
    let empty = serde_json::json!({"is_staking":false, "can_unstake":false, "my_stakes":0, "staked":0, "staked_atomic":"0",
        "usdm":0.0, "ready_atomic":0, "ready_text":"0", "pending_atomic":0, "pending_text":"0"});
    assert!(stake_position(&empty, 0));
    let mut changed = held.clone();
    changed["usdm"] = 5.00000001.into();
    assert!(!stake_position(&changed, 500_000_000));
    changed["usdm"] = 5.0.into();
    changed["pending_atomic"] = 1.into();
    assert!(!stake_position(&changed, 500_000_000));

    let mut rows = vec![
        serde_json::json!({"cmd":"wallet_stake","value":{"published":true,"principal_atomic":"5","reward_atomic":"0","fee_atomic":"0"}}),
        serde_json::json!({"cmd":"wallet_claim_stake_reward","value":{"requested":1,"harvested":1,"reward_atomic":"2","fee_atomic":"0"}}),
        serde_json::json!({"cmd":"wallet_unstake","value":{"requested":1,"unstaked":1,"principal_atomic":"5","pending_atomic":"0","reward_atomic":"3","fee_atomic":"0"}}),
    ];
    assert_eq!(stake_return(&rows, 25, 5), Some(30));
    assert_eq!(stake_return(&rows, u64::MAX, 5), None);
    assert_eq!(stake_return(&rows[..2], 25, 5), None);
    for (i, key) in [(0,"published"),(0,"fee_atomic"),(1,"harvested"),(1,"reward_atomic"),(2,"pending_atomic"),(2,"principal_atomic")] {
        let mut changed = rows.clone();
        changed[i]["value"][key] = serde_json::Value::Null;
        assert_eq!(stake_return(&changed, 25, 5), None);
    }
    rows[1]["value"] = serde_json::json!({"requested":0,"harvested":0,"reward_atomic":"0","fee_atomic":"0"});
    assert_eq!(stake_return(&rows, 25, 5), Some(28));
    rows.push(rows[2].clone());
    assert_eq!(stake_return(&rows, 25, 5), None);
}

// A new private directory per journey. These empty markers only release
// the browser. The assertions that decide the result stay on the peer.
struct PeerSignals {
    dir: std::path::PathBuf,
    sent: Vec<&'static str>,
}

impl PeerSignals {
    fn new() -> Self {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
        let dir = std::env::temp_dir().join(format!("usdm-observed-{}-{nonce}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).expect("fresh peer observation directory");
        Self { dir, sent: Vec::new() }
    }

    fn confirm(&mut self, stage: &'static str) {
        assert!(!self.sent.contains(&stage), "duplicate peer observation");
        std::fs::create_dir(self.dir.join(stage)).expect("signal the browser after peer verification");
        self.sent.push(stage);
    }
}

impl Drop for PeerSignals {
    fn drop(&mut self) {
        for stage in &self.sent {
            let _ = std::fs::remove_dir(self.dir.join(stage));
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

#[test]
fn peer_signals_are_scoped_to_one_stage_and_cleaned_on_exit() {
    let mut signals = PeerSignals::new();
    let other = PeerSignals::new();
    let dir = signals.dir.clone();
    assert!(!dir.join("bonded").exists());
    signals.confirm("bonded");
    assert!(dir.join("bonded").is_dir());
    assert!(!dir.join("governance_open").exists());
    assert!(!other.dir.join("bonded").exists());
    signals.confirm("governance_open");
    drop(signals);
    assert!(!dir.exists());
    assert!(other.dir.is_dir());
}

/// ⭐ R7 F9 — STAKE USDm FROM THE SHIPPED EARN SCREEN, THE YIELD IN DOLLARS, THE UNSTAKE PATH, THE PEER READS THE STAKE.
///
/// The simulator funds the shipped wallet through node 0's faucet; the flow stakes from the Earn screen (the confirmation
/// names the dollars staked), waits until "Your stake" shows the amount once a block applies it, reads the holder yield IN
/// DOLLARS a year beside the live APR, then unstakes through its own confirmation. The flow reports the 24 words the create
/// screen showed and, once "Your stake" shows the amount, that it is staked; the simulator then reopens the SAME wallet by
/// its words against the PEER node (node 1) and reads the stake there — a stake only the UI's own node knew would read
/// `is_staking:false` on the peer. ADOPTABLE: every figure the user acts on is in dollars; nothing is lost by surprise
/// (Unstake names the principal it returns).
#[test]
fn sim_ui_stake_usdm_from_the_shipped_wallet_shows_the_yield_in_dollars_and_the_peer_reads_the_stake() {
    // A stake needs a seated custodian (MEASURED 2026-11-01, brb26/h8-pins.log: `"outcome":"NO_CUSTODIANS","published":false`
    // on a plain two-node mesh), so this mesh is raised the way F4/F6 raise theirs: custody seated, node 0's mined SAT bonded.
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), 0xF9_2026_1101, &launch).with_band_double().with_measured_final_step().boot_from_disk_launched(&launch);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    let url1 = sim.serve_rpc(1);
    // PRECONDITION, named: the staking terms the Earn screen reads (`/get_stake_tree`) must name a stake epoch — the epoch of
    // the selected tip's header, 0 on a chain's first day (MEASURED 2026-11-01, brb26/h4-pins.log: the route answered 0 for
    // "no tip" and for epoch 0 alike, and the wallet refused every stake; the route now says `null` for no tip only).
    let mut terms = String::new();
    for _ in 0..120 {
        terms = sim.rpc(0, "GET", "/get_stake_tree", "").1;
        if serde_json::from_str::<serde_json::Value>(&terms).ok().and_then(|j| j["stake_epoch"].as_u64()).is_some() {
            break;
        }
        sim.run(500, 10_000);
    }
    eprintln!("[f9] node 0's staking terms: {terms}");
    assert!(
        serde_json::from_str::<serde_json::Value>(&terms).ok().and_then(|j| j["stake_epoch"].as_u64()).is_some(),
        "PRECONDITION: node 0 names no stake epoch (no selected tip): {terms}"
    );
    const FUNDING: u64 = 2_500_000_000;
    let amount = 5u64;
    let principal = amount * 100_000_000;
    let mut signals = PeerSignals::new();
    let args = serde_json::json!({"amount":amount, "wait_ms":15_000, "opening_atomic":FUNDING,
        "stake_observed":signals.dir.join("staked")});
    let mut observer = None;
    let until = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let (verdict, core) = run_ui(&mut sim, "live_stake", 0, args, 15, |sim, v| {
        if let (Some(addr), Some(phrase)) = (v["address"].as_str(), v["phrase"].as_str()) {
            assert!(observer.is_none(), "duplicate funding request");
            let peer = ui_wallet_on_node("f9", phrase, addr, &url1);
            observer = Some(peer.session(15).expect("Earn peer wallet session"));
            publish_wallet_credit(sim, 0, addr, FUNDING);
        }
        if v["staked"] == true {
            assert!(signals.sent.is_empty(), "duplicate stake observation");
            let peer = observer.as_mut().expect("fresh peer wallet before the stake");
            assert!(await_stake_position(sim, peer, until, principal, FUNDING - principal),
                "Earn peer never verified the exact ready stake and final change");
            signals.confirm("staked");
        }
    });
    assert!(verdict["ok"] == true && signals.sent == ["staked"], "Earn journey or peer observation failed");
    let returned = stake_return(&core, FUNDING, principal).expect("one exact stake, harvest and full exit");
    assert!(await_stake_position(&mut sim, observer.as_mut().expect("Earn peer"), until, 0, returned),
        "Earn peer never verified a closed position and final principal plus rewards");
    let yield_usd = verdict["yield_usd"].as_str().or_else(|| verdict["result"]["yield_usd"].as_str()).unwrap_or("");
    assert!(yield_usd.starts_with('$'), "⛔ R7 F9: the Earn screen did not show the holder yield in dollars");
    // §17.6 (lane funds-brb33): never a button that fails after the press — Unstake is enabled only once the core's own dry run
    // says the stake can be spent, so the shipped flow's re-press loop must not have been needed. RED before (i10-f9.log): the
    // first press was refused "its member leg is not ready" and the flow pressed again until the chain folded the stake.
    let presses = verdict["presses"].as_u64().or_else(|| verdict["result"]["presses"].as_u64());
    assert_eq!(presses, Some(1), "⛔ R7 F9: the unstake needed {presses:?} presses — the Earn screen offered Unstake before the stake could be spent");
}

fn await_stake_position(
    sim: &mut NetSim, wallet: &mut super::real_node_journey::wallet::Session,
    until: std::time::Instant, principal: u64, cash: u64,
) -> bool {
    for _ in 0..60 {
        if std::time::Instant::now() >= until { break; }
        recipient_read(sim, wallet, "refresh");
        if stake_position(&recipient_read(sim, wallet, "mystake"), principal)
            && exact_final_cash(&recipient_read(sim, wallet, "balance"), cash)
            && sim.one_chain_between(0, 1) && std::time::Instant::now() < until {
            return true;
        }
        sim.run(500, 10_000);
    }
    false
}

// A fresh wallet starts with one faucet note or no notes. A tip, an unverified
// scan or an eventual total across several snapshots cannot settle the charge.
fn exact_final_cash(balance: &serde_json::Value, expected: u64) -> bool {
    balance["balance_verified"] == true && balance["verdict"] == "verified"
        && balance["atomic"].as_u64() == Some(expected)
        && balance["final_atomic"].as_u64() == Some(expected)
        && ["pending_atomic", "settling_atomic", "confirming_atomic", "pending_change_atomic"]
            .into_iter().all(|key| balance[key].as_u64() == Some(0))
}

#[test]
fn a_tap_requires_a_verified_exact_final_balance() {
    let value = serde_json::json!({"balance_verified":true,"verdict":"verified","atomic":250000000,"final_atomic":250000000,
                                  "pending_atomic":0,"settling_atomic":0,"confirming_atomic":0,"pending_change_atomic":0});
    assert!(exact_final_cash(&value, 250_000_000));
    for k in value.as_object().unwrap().keys() {
        let mut missing = value.clone();
        missing[k] = serde_json::Value::Null;
        assert!(!exact_final_cash(&missing, 250_000_000));
    }
    for difference in [249_999_999, 250_000_001] {
        assert!(!exact_final_cash(&value, difference));
    }
    let mut pending = value.clone();
    pending["pending_change_atomic"] = serde_json::json!(1);
    assert!(!exact_final_cash(&pending, 250_000_000));
}

// A restored terminal can have the right total balance for an unrelated
// sale. Only the exact finalized charge read on the peer counts.
fn exact_tap_watch(watch: &serde_json::Value, want: u64) -> bool {
    want > 0 && watch["paid"] == true && watch["authorized"] == false && watch["final"] == true
        && watch["received_atomic"].as_u64() == Some(want) && watch["amount_atomic"].as_u64() == Some(want)
}

// This fresh, independent install did not issue the signed charge. It
// must see the gross payment without opening a second weekly bill.
fn restored_terminal_unbilled(book: &serde_json::Value) -> bool {
    book["pos_bps"].as_u64() == Some(50) && book["owed_atomic"].as_str() == Some("0")
        && book["owed_since"].as_u64() == Some(0)
}

#[test]
fn a_restored_merchant_cannot_bill_the_terminal_again() {
    let clean = serde_json::json!({"pos_bps":50,"owed_atomic":"0","owed_since":0});
    assert!(restored_terminal_unbilled(&clean));
    for (key, value) in [("owed_atomic", serde_json::json!("1250000")), ("owed_since", serde_json::json!(1)),
        ("pos_bps", serde_json::Value::Null)] {
        let mut duplicate = clean.clone();
        duplicate[key] = value;
        assert!(!restored_terminal_unbilled(&duplicate));
    }
}

// Recover the merchant output from the submitted transaction, allowing
// only a full-to-tree conversion witnessed during this particular charge.
fn tap_credit(sim: &NetSim, submitted: crate::hash::Hash32) -> Option<WalletFunding> {
    let conversions = PaymentConversions::snapshot(sim);
    let target = conversions.rows.get(&submitted).map_or(submitted, |row| row.0);
    let rt = sim.rt(0);
    let node = rt.node();
    let mut carriers = Vec::new();
    for id in node.dag().block_ids() {
        if !node.dag().get(&id)?.tx_ids.contains(&target) || !node.block_record_folded_for_test(&id) { continue; }
        let output = node.with_full_block(&id, |block| {
            let mut matching = block.tx_bodies.iter()
                .filter_map(|raw| crate::chain_object::decode_exact::<crate::mempool::PqTx>(raw))
                .filter(|tx| tx.id == target);
            let tx = matching.next()?;
            if matching.next().is_some() || crate::mempool::PqTx::content_id(&tx.blob) != target { return None; }
            let cm = crate::node::Node::spend_tuple_of(&tx)?.out0_cm;
            let note = *tx.output_units()?.first()?;
            if note.len() != crate::cover::PQ_NOTE_BYTES || !note.starts_with(&cm) { return None; }
            Some(WalletFunding { tx: submitted, cm, digest: crate::hash::Hash32::hash(note) })
        })??;
        if conversions.for_block(output)?.tx != target { return None; }
        carriers.push((id, output));
    }
    drop(rt);
    // Parallel producers may carry identical bytes. Each carrier must
    // decode to the same output, and exactly one must have applied it.
    let (_, output) = *carriers.first()?;
    if carriers.iter().any(|(_, other)| *other != output) { return None; }
    let applied = funding_blocks(sim, 0, conversions.for_block(output)?);
    eprintln!("[tap] {} folded carrier(s), {} applied", carriers.len(), applied.folded.len());
    (applied.folded.len() == 1 && carriers.iter().any(|(id, _)| applied.folded.contains_key(&id.0)))
        .then_some(output)
}

/// ⭐ R7 F12 — A TAP-TO-PAY CHARGE FROM THE SHIPPED RECEIVE SCREEN IS PAID AND SETTLES ON THE PEER.
///
/// The merchant is the shipped wallet: its Receive screen names the 0.5 % merchant fee before any charge, Charge mints the
/// ML-DSA-signed charge and shows the terminal with the signed amount, and the page reports the charge it is advertising.
/// The payer is a second real wallet (`wallet-harness`) the simulator funds; it pays the charge through `tappay` — the one
/// path that moves a tap's money (`wallet_pos_pay`: verify the signed charge fail-closed, then the WHIR send). The merchant's
/// terminal reads "✓ Paid" from the chain, and the simulator reopens the MERCHANT by its words against the PEER node and
/// reads the payment in its balance there. The BLE radio is not simulated: the charge crosses here as the bytes the radio
/// would carry, and the payment is the same chain object either way.
#[test]
fn sim_ui_a_tap_to_pay_charge_from_the_shipped_wallet_is_paid_and_settles_on_the_peer() {
    use crate::harness::real_node_journey::wallet::RealWallet;
    let mut sim = NetSim::testnet(2, Physics::from_env(), 0xF12_2026_1101).with_band_double().with_measured_final_step().boot_from_disk();
    one_chain_with_custody(&mut sim);
    let url0 = sim.serve_rpc(0);
    let url1 = sim.serve_rpc(1);
    let amount = 2.5f64;
    // The payer: a real wallet on node 0, funded by the faucet, spendable before the merchant charges.
    let opening = 2_500_000_000u64;
    let want = 250_000_000u64;
    let payer = RealWallet::create("f12", "payer", &url0).unwrap_or_else(|e| panic!("⛔ R7 F12: {e}"));
    PaymentConversions::begin(&sim);
    let funding = publish_wallet_credit(&sim, 0, &payer.address, opening);
    let mut ready = false;
    for _ in 0..240 {
        if let Ok(r) = run_meshing(&mut sim, &payer, &["refresh", "balance"]).and_then(|l| harness_op(&l, "balance")) {
            if exact_final_cash(&r, opening) {
                ready = true;
                break;
            }
        }
        sim.run(500, 10_000);
    }
    assert!(ready, "the payer needs exactly one final faucet credit before the charge");
    let args = serde_json::json!({ "amount": amount, "wait_ms": 900_000 });
    let mut ui = UiProc::start("live_pos_charge", &url0, &args).unwrap_or_else(|e| panic!("⛔ R7 F12: {e}"));
    let (mut merchant, mut paid, mut verdict) = (None::<(String, String)>, None::<serde_json::Value>, None::<serde_json::Value>);
    let wall = std::time::Instant::now();
    while wall.elapsed().as_secs() < 2_400 {
        while let Ok(v) = ui.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                Some("emit") => {
                    if let (Some(addr), Some(phrase), Some(charge)) = (v.get("address").and_then(|a| a.as_str()), v.get("phrase").and_then(|p| p.as_str()), v.get("charge")) {
                        assert!(paid.is_none() && merchant.is_none(), "the terminal requested more than one payment");
                        assert!(payer.address != addr && charge["address"].as_str() == Some(addr), "wrong merchant");
                        assert!(charge["nonce"].as_str().is_some_and(|s| s.len() == 32) && charge["charge_id"] == charge["nonce"]);
                        assert_eq!(charge["amount_atomic"].as_u64(), Some(want));
                        merchant = Some((addr.to_string(), phrase.to_string()));
                        assert_eq!(charge["amount_usdm"].as_f64(), Some(amount), "the charge signed the amount the screen took: {charge}");
                        // THE PAYMENT: the payer pays the charge bytes the radio would have carried.
                        let hex = hex_of(&serde_json::to_vec(charge).expect("charge bytes"));
                        let (ok, _secs, reply) = pay_meshing(&mut sim, &payer, &format!("tappay {hex}"), "tappay", 420);
                        assert!(ok, "⛔ R7 F12: the payer could not pay the shipped wallet's charge: {reply}");
                        let r: serde_json::Value = serde_json::from_str(&reply).unwrap_or_default();
                        assert_eq!(r["result"]["paid"], serde_json::json!(true), "the payer refused the charge");
                        assert!(r["result"]["charge_id"] == charge["nonce"] && r["result"]["to"].as_str() == Some(addr)
                            && r["result"]["amount_atomic"].as_u64() == Some(want), "payment receipt does not match the signed charge");
                        paid = Some(r["result"].clone());
                    }
                }
                _ if v.get("ok").is_some() => verdict = Some(v),
                _ => {}
            }
        }
        if ui.exited() && verdict.is_some() {
            break;
        }
        sim.run(500, 10_000);
    }
    let verdict = verdict.expect("the shipped charge flow must finish");
    assert!(verdict["ok"] == true, "the shipped charge flow failed");
    let paid = paid.expect("missing tap payment");
    let fee = usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    assert!(paid["amount_usdm"].as_f64() == Some(amount) &&
        paid["pieces"].as_u64() == Some(1) && paid["fee_atomic"].as_u64() == Some(fee) &&
        paid["total_atomic"].as_u64() == want.checked_add(fee),
        "the signed charge, one input fee and actual debit must agree");
    // THE PEER HOLDS IT: the merchant, reopened by its words against node 1, reads the payment in its balance.
    let (addr, phrase) = merchant.expect("the merchant reported its words");
    let peer = ui_wallet_on_node("f12", &phrase, &addr, &url1);
    let change = opening - want - fee;
    let mut settled = false;
    for _ in 0..240 {
        let mut matches = |wallet: &RealWallet, expected| {
            run_meshing(&mut sim, wallet, &["refresh", "balance"]).and_then(|l| harness_op(&l, "balance"))
                .is_ok_and(|r| exact_final_cash(&r, expected))
        };
        if matches(&peer, want) && matches(&payer, change) && sim.one_chain_between(0, 1) {
            settled = true;
            break;
        }
        sim.run(500, 10_000);
    }
    assert!(settled, "payer debit, protocol fee, merchant credit or peer finality mismatch");
    // The restored wallet asks through node 1, independently of the
    // original screen and its fee ledger. Reopen once more for the repoll.
    let reference = paid["charge_id"].as_str().expect("missing signed charge reference");
    let query = format!("chargeawait {reference} {want}");
    let pairing = &verdict["cash_pairing"];
    let submitted = crate::hash::Hash32(hex32_of(paid["txid"].as_str()).expect("missing tap transaction"));
    let payment = tap_credit(&sim, submitted).expect("missing unique folded merchant output");
    assert!(cash_pairing_agrees(&PaidNotes::from([(payment.cm, (want, payment))]), pairing),
        "the final merchant note differs from the payer's transaction");
    let nonce = serde_json::from_value::<[u8; 32]>(pairing["nonce"].clone()).expect("merchant challenge");
    let tag = serde_json::from_value::<[u8; 32]>(pairing["tag"].clone()).expect("merchant cash comparison");
    let proof = format!("cashview {}", hex_lower(&nonce));
    let other_payer = payer.restored_elsewhere_for_test("tap-change", &url1).expect("independent payer restore");
    for _ in 0..2 {
        let replies = run_meshing(&mut sim, &peer, &["refresh", &query, "balance", &proof, "interfacefees"]).expect("peer charge read");
        assert!(harness_op(&replies, "interfacefees").is_ok_and(|book| restored_terminal_unbilled(&book)),
            "the restored merchant must not start another bill for this charge");
        assert!(harness_op(&replies, "chargeawait").is_ok_and(|r| exact_tap_watch(&r, want)),
            "the independent merchant could not confirm the same final charge");
        assert!(compared_cash(&replies, nonce, want) == Some(tag),
            "the gross merchant credit or final notes changed on reopen");
        assert!(compare_installs(&mut sim, &payer, &other_payer, change)
            && saved_wallets_settled(&sim, &[funding, payment]),
            "both installations must retain the original funding and merchant output in the same final history");
    }
    assert_eq!(verdict["merchant_fee_verified"], true, "missing exact merchant fee evidence");
    for fact in ["debit", "fees", "credit", "final"] {
        eprintln!("[ui-step] live_pos_charge wall {} s sim {} ms PASS outcome wallet_pos_pay {fact}", wall.elapsed().as_secs(), sim.now_ms());
    }
}

/// A 32-byte hex field of a wallet answer, or `None`.
fn hex32_of(s: Option<&str>) -> Option<[u8; 32]> {
    let s = s?.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// ⭐⭐ R7 F13 — A DSOL CALL FROM THE SHIPPED WALLET PAYS THE PUBLISHER ON THE PEER (§BR-12).
///
/// The PUBLISHER is a real wallet (`wallet-harness`) on node 1, funded by the faucet: it deploys the fixture contract with a
/// $0.50 publisher fee through the one deploy builder (`dsoldeploy`), and BOTH nodes' contract-state roots move to the deploy's
/// leaf (the object crossed the wire to node 0). The CALLER is the shipped wallet on node 0: the launchpad app's `dsolCall`
/// opens the one confirmation naming the publisher fee in dollars; the core verifies the app's manifest + storage against the
/// chain's root, proves the call as its own per-contract pseudonym and pays the fee into the publisher's public opening. The
/// simulator then asserts on node 1, fed only by the mesh: the contract-state root moved to the post-call leaf, and the
/// PUBLISHER's wallet, reading its own node, holds the fee in its balance (its ordinary scan found the public-seed note). The
/// dollars the dialog showed are the dollars the core paid.
/// TWO-PARTY-REVIEWED: the deploy is asserted on node 0 from node 1's object; the call on node 1 from node 0's object.
#[test]
fn sim_ui_a_dsol_call_from_the_shipped_wallet_pays_the_publisher_on_the_peer() {
    use crate::harness::real_node_journey::wallet::RealWallet;
    let mut sim = NetSim::testnet(2, Physics::from_env(), 0xF13_2026_1101).with_band_double().with_measured_final_step().boot_from_disk();
    one_chain_with_custody(&mut sim);
    let url0 = sim.serve_rpc(0);
    let url1 = sim.serve_rpc(1);
    let fee_usdm = 0.5f64;
    let fee_atomic = 50_000_000u64;
    let empty_root_hex = hex_of(&crate::spend_frontier::leaf_to_cm_bytes(crate::contract_state::empty_root()));
    // THE PUBLISHER on node 1, funded by the faucet.
    let publisher = RealWallet::create("f13", "publisher", &url1).unwrap_or_else(|e| panic!("⛔ R7 F13: {e}"));
    publish_wallet_credit(&sim, 1, &publisher.address, 2_500_000_000);
    let price = crate::dsol_deploy_tx::dsol_deploy_fee_atomic();
    let mut spendable = 0u64;
    for _ in 0..240 {
        if let Ok(r) = run_meshing(&mut sim, &publisher, &["refresh", "balance"]).and_then(|l| harness_op(&l, "balance")) {
            spendable = r["atomic"].as_u64().unwrap_or(0);
            if spendable >= 2_500_000_000 {
                break;
            }
        }
        sim.run(500, 10_000);
    }
    assert!(spendable >= 2_500_000_000, "PRECONDITION: the publisher's funding never became spendable ({spendable} atomic)");
    let code_hex = hex_of(&crate::dsol_call_tx::fixtures::program());
    let deploy_cmd = format!("dsoldeploy {code_hex} {} f13-fixture {fee_usdm}", crate::dsol_call_tx::fixtures::HEIGHT_CLASS);
    let dep = run_meshing(&mut sim, &publisher, &["refresh", &deploy_cmd])
        .and_then(|l| harness_op(&l, "dsoldeploy"))
        .unwrap_or_else(|e| panic!("⛔ R7 F13: the publisher could not deploy: {e}"));
    let cid = hex32_of(dep["cid"].as_str()).expect("the deploy names its cid");
    let leaf = crate::spend_frontier::cm_bytes_to_root(&hex32_of(dep["leaf_hex"].as_str()).expect("the deploy names its leaf")).expect("canonical");
    assert_eq!(dep["manifest"]["publisher_fee_atomic"].as_u64(), Some(fee_atomic), "the deploy carries the fee the publisher set: {dep}");
    let mut tree = crate::contract_state::ContractStateTree::new();
    tree.insert(cid, leaf);
    let want_root = hex_of(&crate::spend_frontier::leaf_to_cm_bytes(tree.root()));
    assert_ne!(want_root, empty_root_hex);
    // BOTH nodes fold the deploy (node 0 from the wire).
    let root_of = |sim: &NetSim, i: usize| -> String {
        serde_json::from_str::<serde_json::Value>(&sim.rpc(i, "GET", "/contract_state_root", "").1)
            .ok()
            .and_then(|v| v["root"].as_str().map(String::from))
            .unwrap_or_default()
    };
    let mut roots = (String::new(), String::new());
    for _ in 0..600 {
        roots = (root_of(&sim, 0), root_of(&sim, 1));
        if roots.0 == want_root && roots.1 == want_root {
            break;
        }
        sim.run(500, 10_000);
    }
    assert_eq!(roots, (want_root.clone(), want_root.clone()), "⛔ R7 F13: the deploy did not reach both nodes' contract-state roots (want {want_root})");
    // THE CALLER: the shipped wallet on node 0, handed the APP's call (the publisher's manifest, view key, code and path).
    let path = tree.path(&cid);
    let call = serde_json::json!({
        "cid": hex_of(&cid),
        "manifest": dep["manifest"].clone(),
        "view_ek": dep["view_ek_hex"].clone(),
        "code": code_hex,
        "entrypoint": "main",
        "argv": "",
        "height_class": crate::dsol_call_tx::fixtures::HEIGHT_CLASS,
        "storage": [],
        "state_path": { "mask": hex_of(&path.mask), "sibs": path.sibs.iter().map(|s| hex_of(s)).collect::<Vec<_>>() },
    });
    let args = serde_json::json!({ "call": call, "wait_ms": 900_000, "call_wait_ms": 900_000 });
    let mut ui = UiProc::start("live_dsol_call", &url0, &args).unwrap_or_else(|e| panic!("⛔ R7 F13: {e}"));
    let (mut funded, mut core, mut verdict) = (false, None::<serde_json::Value>, None::<serde_json::Value>);
    let wall = std::time::Instant::now();
    // ⭐ ON THE SIMULATED CLOCK (lane speed5-tests, 2026-12-11; user that day: "the netsim was incorrectly built in real time
    // equivalence to the production"). This pump paced the chain to WALL time (500 ms of chain per 500 ms of wall) because the
    // wallet proved each call for real (~60 s of WHIR, h6-f13-journey.log) and a free-running chain left the call epochs stale.
    // The wallet now proves with the DSOL double and waits on the published clock, so the chain runs at the one coupling every
    // UI pump keeps ([`sim_pace`]: simulated time at most SIM_SPEED_CAP x wall, the wallet's own nap floor).
    let pace = sim_pace_start(&sim);
    while wall.elapsed().as_secs() < 2_400 {
        while let Ok(v) = ui.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                Some("emit") => {
                    if let Some(addr) = v.get("address").and_then(|a| a.as_str()) {
                        publish_wallet_credit(&sim, 0, addr, 2_500_000_000);
                        funded = true;
                    }
                }
                Some("core") if v.get("cmd").and_then(|c| c.as_str()) == Some("dapp_provider_dsol_call") => core = Some(v["value"].clone()),
                _ if v.get("ok").is_some() => verdict = Some(v),
                _ => {}
            }
        }
        if ui.exited() && verdict.is_some() {
            break;
        }
        sim.run(500, 10_000);
        sim_pace(&pace, &sim);
    }
    let verdict = verdict.unwrap_or_else(|| panic!("⛔ R7 F13: the shipped call flow did not finish (funded {funded})"));
    assert_eq!(verdict["ok"], serde_json::json!(true), "⛔ R7 F13: the shipped call flow failed: {verdict}");
    let core = core.unwrap_or_else(|| panic!("⛔ R7 F13: the core never answered the call: {verdict}"));
    assert_eq!(core["status"].as_str(), Some("OK"), "⛔ R7 F13: the core refused the call: {core}");
    assert_eq!(core["publisher_fee_atomic"].as_u64(), Some(fee_atomic), "the core paid exactly the deployed fee: {core}");
    let shown = verdict["shown_fee_usd"].as_f64().or_else(|| verdict["result"]["shown_fee_usd"].as_f64()).unwrap_or(f64::NAN);
    assert!((shown - fee_usdm).abs() < 1e-9, "⛔ R7 F13: the dialog showed ${shown}, the core paid ${fee_usdm}: {verdict}");
    // THE PEER (node 1) folds the call: its root is the post-call leaf's.
    let storage_post = crate::spend_frontier::cm_bytes_to_root(&hex32_of(core["storage_post_hex"].as_str()).expect("the core names the post storage")).expect("canonical");
    let manifest = crate::dsol_deploy_tx::ContractManifest {
        code_id: hex32_of(dep["manifest"]["code_id"].as_str()).expect("code_id"),
        publisher_fee_le: fee_atomic.to_le_bytes(),
        publisher_spk: hex32_of(dep["manifest"]["publisher_spk"].as_str()).expect("publisher_spk"),
        deployer_id: hex32_of(dep["manifest"]["deployer_id"].as_str()).expect("deployer_id"),
        kc_commit: hex32_of(dep["manifest"]["kc_commit"].as_str()).expect("kc_commit"),
        height_class: u8::try_from(dep["manifest"]["height_class"].as_u64().expect("height_class")).expect("a class"),
    };
    let mut after = tree.clone();
    after.insert(cid, manifest.leaf(storage_post));
    let want_after = hex_of(&crate::spend_frontier::leaf_to_cm_bytes(after.root()));
    assert_ne!(want_after, want_root, "the call moved the storage (it SSTOREs)");
    let mut peer_root = String::new();
    for _ in 0..600 {
        peer_root = root_of(&sim, 1);
        if peer_root == want_after {
            break;
        }
        sim.run(500, 10_000);
    }
    assert_eq!(peer_root, want_after, "⛔ R7 F13: the PEER node's contract-state root did not move to the post-call leaf");
    // THE PUBLISHER IS PAID: its own node's scan finds the public-seed fee note; its balance grows by the fee.
    let before_fee = 2_500_000_000u64 - price - usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    let mut got = 0u64;
    for _ in 0..600 {
        if let Ok(r) = run_meshing(&mut sim, &publisher, &["refresh", "balance"]).and_then(|l| harness_op(&l, "balance")) {
            got = r["atomic"].as_u64().unwrap_or(0);
            if got >= before_fee + fee_atomic {
                break;
            }
        }
        sim.run(500, 10_000);
    }
    assert!(
        got >= before_fee + fee_atomic,
        "⛔ R7 F13: the publisher holds {got} atomic, not the {} the deploy left plus the ${fee_usdm} fee",
        before_fee + fee_atomic
    );
}

// ── EVERY ECOSYSTEM FEATURE OF `net/feature_e2e.py`, ON THE SIMULATOR (lane speed5-tests, 2026-12-11; user: "create all test in one so
// they prove full stack for real user readiness") ───────────────────────────────────────────────────────────────────────────────────
// Each is one features.tsv row's claim, decided by what the PEER node or a wallet on the other node holds. A command or route the
// release does not have ends the proof there, naming the missing piece (`⛔ NOT BUILT`): the test is the spec the build is written to.

const FEAT_USDM: u64 = 100_000_000;

/// A wallet on node `i` holding `usdm` USDm from the node's faucet, spendable (the rig's `funded`).
fn feature_funded(sim: &mut NetSim, i: usize, tag: &str, usdm: u64) -> crate::harness::real_node_journey::wallet::RealWallet {
    let w = feature_wallet(sim, i, tag);
    publish_wallet_credit(sim, i, &w.address, usdm * FEAT_USDM);
    let got = feature_until(sim, &format!("{tag}'s {usdm} USDm spendable"), 480, |sim| (feature_spendable(sim, &w) >= usdm * FEAT_USDM).then_some(()));
    let () = got;
    w
}

fn feature_wallet(sim: &mut NetSim, i: usize, tag: &str) -> crate::harness::real_node_journey::wallet::RealWallet {
    let url = sim.serve_rpc(i);
    crate::harness::real_node_journey::wallet::RealWallet::create(tag, tag, &url).unwrap_or_else(|e| panic!("⛔ the real wallet {tag}: {e}"))
}

// First operator on a fresh simulated daemon only. As in the Earn journey,
// start without the test build's preselected reward recipient. The operator
// must register through the real wallet and earn every SAT the test spends.
fn first_reward_wallet(sim: &mut NetSim, i: usize) -> crate::harness::real_node_journey::wallet::RealWallet {
    sim.operator_wallet_provisions(i);
    feature_wallet(sim, i, &format!("operator{i}"))
}

/// The wallet's own balance answer, refreshed (`{}` when it answered none).
fn feature_balance(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet) -> serde_json::Value {
    run_meshing(sim, w, &["refresh", "balance"]).and_then(|l| harness_op(&l, "balance")).unwrap_or_else(|_| serde_json::json!({}))
}

fn feature_spendable(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet) -> u64 {
    feature_balance(sim, w)["atomic"].as_u64().unwrap_or(0)
}

/// A token creation names the note's 24-byte asset tag separately from the asset id.
fn created_asset_tag(reply: &serde_json::Value) -> Option<&str> {
    let tag = reply["asset_tag_hex"].as_str()?;
    (reply["status"] == "OK" && tag.len() == 48 && tag.bytes().all(|b| b.is_ascii_hexdigit()) && tag.bytes().any(|b| b != b'0')).then_some(tag)
}

#[test]
fn a_created_asset_uses_its_wallet_tag_and_never_the_asset_id() {
    let mut made = serde_json::json!({"status":"OK","asset_id":"12".repeat(32),"asset_tag_hex":"ab".repeat(24)});
    assert_eq!(created_asset_tag(&made), Some("ab".repeat(24).as_str()));
    for invalid in ["12".repeat(32), "00".repeat(24), "zz".repeat(24), String::new()] {
        made["asset_tag_hex"] = invalid.into();
        assert!(created_asset_tag(&made).is_none());
    }
}

/// Run the mesh until `f` answers, for at most `rounds` passes of 5 simulated seconds; FAIL naming `what`.
fn feature_until<T>(sim: &mut NetSim, what: &str, rounds: u32, mut f: impl FnMut(&mut NetSim) -> Option<T>) -> T {
    for _ in 0..rounds {
        if let Some(v) = f(sim) {
            return v;
        }
        sim.run(5_000, 10_000);
    }
    panic!("⛔ {what}: not within {} simulated seconds", u64::from(rounds) * 5);
}

/// A command the feature's design names: its result, retried while the chain catches up; a command the shipped wallet core does
/// not know ends the proof naming the missing piece.
fn feature_need(sim: &mut NetSim, w: &crate::harness::real_node_journey::wallet::RealWallet, line: &str, op: &str, what: &str) -> serde_json::Value {
    let mut last = String::new();
    for _ in 0..120 {
        match run_meshing(sim, w, &["refresh", line]) {
            Ok(l) if l.iter().any(|x| x.contains("\"op\":\"unknown\"") || x.contains("unknown command")) => {
                panic!("⛔ NOT BUILT: {what} — the shipped wallet core has no `{}` command", line.split(' ').next().unwrap_or(line))
            }
            Ok(l) => match harness_op(&l, op) {
                Ok(r) => return r,
                Err(e) => last = e,
            },
            Err(e) => last = e,
        }
        sim.run(5_000, 10_000);
    }
    panic!("⛔ {what}: `{line}` never went: {last}");
}

/// A node route the feature names, parsed; a route the node does not serve ends the proof naming it.
fn feature_route(sim: &NetSim, i: usize, method: &str, path: &str, body: &str) -> serde_json::Value {
    let (code, reply) = sim.rpc(i, method, path, body);
    assert!(code != 404 && !reply.contains("NOT_FOUND"), "⛔ NOT BUILT: node {i} serves no {path} ({code})");
    serde_json::from_str(&reply).unwrap_or_else(|e| panic!("node {i}'s {path} answered no JSON ({e}): {reply}"))
}

/// Keep a single recipient process through confirmation. An invocation of
/// RealWallet::run exits after each batch, taking its background follower
/// down with it. On df978fdfd81d both recipients opened the exact note but all
/// four balance reads on the last process stopped before checking its depth.
/// Drive the peers during each bounded read, as run_meshing does. Never put
/// the receipt or the wallet's response into an assertion message.
fn recipient_read(
    sim: &mut NetSim,
    wallet: &mut super::real_node_journey::wallet::Session,
    cmd: &str,
) -> serde_json::Value {
    let op = cmd.split_ascii_whitespace().next().expect("a wallet read");
    assert!(matches!(op, "balance" | "refresh" | "assetfinal" | "mystake"));
    let line = std::thread::scope(|scope| {
        let pending = scope.spawn(move || wallet.ask(cmd, op));
        while !pending.is_finished() {
            sim.run(500, 10_000);
        }
        pending.join().expect("recipient read thread")
    }).unwrap_or_else(|| panic!("recipient exited or timed out on {op}"));
    harness_op(&[line], op).unwrap_or_else(|_| panic!("recipient refused {op}"))
}

/// Pay another person `atomic` of a non-USDm asset as the Send screen does (`assetpay`, across as many notes as it takes).
fn feature_pay_asset(
    sim: &mut NetSim,
    w: &crate::harness::real_node_journey::wallet::RealWallet,
    payee: &crate::harness::real_node_journey::wallet::RealWallet,
    tag: &str,
    atomic: u64,
) {
    // Send once. An uncertain reply cannot justify spending again. Only the
    // recipient's read can be repeated while the payment settles.
    let command = format!("assetpay {} {tag} {atomic}", payee.address);
    let sent = run_meshing(sim, w, &["refresh", &command]).and_then(|l| harness_op(&l, "assetpay"))
        .unwrap_or_else(|_| panic!("the asset payment did not return a publication receipt"));
    let receipt = asset_final_command(&sent, tag, atomic).expect("incomplete asset publication receipt");
    let mut receiver = payee.session(110).expect("open the receiving wallet");
    recipient_read(sim, &mut receiver, "refresh");
    feature_until(sim, "the payment's exact outputs FINAL on the receiving wallet", 480, |sim| {
        let result = recipient_read(sim, &mut receiver, &receipt);
        (result["final"] == true).then_some(())
    });
}

fn feature_mesh() -> NetSim {
    let mut sim = NetSim::testnet(2, Physics::from_env(), 0xFEA7_2026_1211).with_band_double().with_measured_final_step().boot_from_disk();
    one_chain_with_custody(&mut sim);
    sim
}

// A custody top-up and a delegation can give the same public weight.
// Compare the peer's own decomposition before advancing the wallet journey.
#[derive(Clone, Copy)]
struct GovernancePosition {
    id: [u8; 32],
    total: u128,
    own: u128,
    delegated: u128,
}

impl GovernancePosition {
    fn matches(&self, stage: usize, identity: Option<[u8; 32]>) -> bool {
        let (own, delegated) = match stage {
            0 if identity.is_none() => (450_000, 0),
            1 | 3 if identity == Some(self.id) => (550_000, 0),
            2 if identity == Some(self.id) => (550_000, 50_000),
            _ => return false,
        };
        self.id != [0; 32] && self.total == own + delegated && self.own == own && self.delegated == delegated
    }
}

#[test]
fn governance_credit_rejects_equal_totals_from_the_wrong_source() {
    let id = [1; 32];
    let first = GovernancePosition { id, total: 450_000, own: 450_000, delegated: 0 };
    assert!(first.matches(0, None));
    assert!(!first.matches(0, Some(id)));
    let raised = GovernancePosition { total: 550_000, own: 550_000, ..first };
    let delegated = GovernancePosition { total: 600_000, delegated: 50_000, ..raised };
    for (stage, row) in [(1, raised), (2, delegated), (3, raised)] {
        assert!(row.matches(stage, Some(id)));
        assert!(!row.matches(stage, None));
        assert!(!row.matches(stage, Some([2; 32])));
        assert!(!GovernancePosition { total: row.total + 1, ..row }.matches(stage, Some(id)));
        assert!(!GovernancePosition { own: row.own - 1, delegated: row.delegated + 1, ..row }.matches(stage, Some(id)));
    }
    assert!(!GovernancePosition { own: 600_000, delegated: 0, ..delegated }.matches(2, Some(id)));
    assert!(!delegated.matches(3, Some(id)));
    assert!(!raised.matches(4, Some(id)));
}

fn governance_peer_position(sim: &mut NetSim, stage: usize, identity: Option<[u8; 32]>,
    opening: &std::collections::HashSet<[u8; 32]>) -> [u8; 32] {
    // The wallet runs on node 1. Only its public identity comes from that
    // node. All three position amounts come from node 0's validator set.
    feature_until(sim, "the same fresh validator and exact peer custody split", 24, |s| {
        let id = s.rt(1).node().own_validator_id()?;
        if opening.contains(&id) || !s.one_chain_between(0, 1) {
            return None;
        }
        let peer = s.rt(0);
        let seats = peer.node().validators();
        let pos = GovernancePosition {
            id, total: seats.bond_of(&id), own: seats.own_weight(&id), delegated: seats.delegated_to(&id),
        };
        (seats.len() > opening.len() && seats.is_bonded_custodian(&id) && pos.matches(stage, identity)).then_some(id)
    })
}

type PeerProposal = ([u8; 32], &'static str, u64, u128, u128);

// Reject a duplicate or a conflicting ID as well as a late first read.
fn peer_width_matches(rows: &[PeerProposal], id: [u8; 32], validators: u128) -> bool {
    let mut candidates = rows.iter().filter(|p| p.0 == id || (p.1 == "dag_width" && p.2 == 64));
    candidates.next() == Some(&(id, "dag_width", 64, 0, validators)) && candidates.next().is_none()
}

#[test]
fn peer_opening_requires_one_exact_proposal_before_any_votes() {
    let id = [1; 32];
    let open = (id, "dag_width", 64, 0, 0);
    let voted = (id, "dag_width", 64, 0, 550_000);
    let conflict = ([2; 32], "dag_width", 64, 0, 0);
    let unrelated = ([3; 32], "dag_width", 32, 0, 0);
    assert!(peer_width_matches(&[open, unrelated], id, 0));
    assert!(peer_width_matches(&[voted, unrelated], id, 550_000));
    assert!(!peer_width_matches(&[open], id, 550_000));
    for rows in [vec![], vec![open, open], vec![voted], vec![conflict], vec![open, conflict],
        vec![(id, "dag_width", 64, 1, 0)], vec![(id, "dag_width", 65, 0, 0)],
        vec![(id, "mint_ratio_bps", 64, 0, 0)]] {
        assert!(!peer_width_matches(&rows, id, 0));
    }
}

// Both nodes must hold the full original note before and after the
// exit. Losing a seat to slashing or a stale snapshot cannot pass.
struct ValidatorExit {
    id: [u8; 32],
    note: Vec<u8>,
    maturity: u64,
    horizon: u64,
    window: u64,
}

impl ValidatorExit {
    fn advance_to_tick(sim: &mut NetSim, tick: u64) {
        let now = sim.rt(0).node().chain_tick();
        let wait_ms = tick.saturating_sub(now).checked_mul(crate::dag::MESH_TARGET_SPACING_MS).expect("lock interval");
        if wait_ms > 0 {
            sim.skip_to(sim.now_ms().checked_add(wait_ms).expect("simulated maturity time"));
        }
    }

    fn prepare(sim: &mut NetSim, id: [u8; 32]) -> Self {
        let maturity = sim.rt(0).node().unbond_matures_at(&id).expect("fresh collateral maturity");
        // Advance only the idle time. The nodes still have to produce
        // their own tip ticks, agree, and show the same mature bond.
        Self::advance_to_tick(sim, maturity);
        feature_until(sim, "both nodes show the same mature collateral", 24, |s| {
            if !s.one_chain_between(0, 1) { return None; }
            let read = |index| {
                let rt = s.rt(index);
                let n = rt.node();
                let v = n.validators();
                let note = n.bond_locked_note(&id)?;
                (n.unbond_matures_at(&id) == Some(maturity) && n.chain_tick() >= maturity &&
                    !note.is_empty() && n.unbonding_due(&id).is_none() && v.is_bonded_custodian(&id) &&
                    v.bond_of(&id) == 550_000 && v.own_weight(&id) == 550_000 && v.delegated_to(&id) == 0 &&
                    v.finality_weight_of(&id) == v.bond_of(&id) && !v.holds_finality_seat(&id))
                    .then(|| (note.to_vec(), n.unbond_horizon_blue(), n.unbond_ticks()))
            };
            let peer = read(0)?;
            if peer != read(1)? { return None; }
            let (note, horizon, window) = peer;
            Some(Self { id, note, maturity, horizon, window })
        })
    }

    fn intact(&self, amount: u128, note: &[u8], owner: &[u8], due_blue: u64, due_tick: u64) -> bool {
        amount == 550_000 && note == self.note && !note.is_empty() && !owner.is_empty() &&
            self.horizon > 0 && self.window > 0 && due_blue >= self.horizon &&
            due_tick.checked_sub(self.maturity).is_some_and(|delay| delay >= self.window)
    }

    fn held(&self, sim: &NetSim) -> bool {
        if !sim.one_chain_between(0, 1) { return false; }
        let read = |index| {
            let rt = sim.rt(index);
            let n = rt.node();
            let v = n.validators();
            let id = &self.id;
            if v.is_bonded_custodian(id) || v.bond_of(id) != 0 || v.own_weight(id) != 0 ||
                v.delegated_to(id) != 0 || v.finality_weight_of(id) != 0 || n.bond_locked_note(id).is_some() {
                return None;
            }
            let mut rows = n.unbonding_census().into_iter().filter(|(key,_)| key == id);
            let (_, row) = rows.next()?;
            (rows.next().is_none() && self.intact(row.amount, &row.note, &row.owner_clue, row.due_blue, row.due_tick) &&
                n.unbonding_due(id) == Some((row.due_blue, row.due_tick)) &&
                (n.chain_tick() < row.due_tick || n.selected_tip_blue_score()? < row.due_blue)).then_some(row)
        };
        read(0).is_some_and(|peer| read(1).as_ref() == Some(&peer))
    }
}

#[test]
fn exit_requires_the_original_full_bond_and_both_clocks() {
    let exit = ValidatorExit { id: [1; 32], note: vec![1, 2], maturity: 80, horizon: 40, window: 100 };
    assert!(exit.intact(550_000, &[1, 2], &[3], 51, 180));
    assert!(!exit.intact(549_999, &[1, 2], &[3], 51, 180));
    assert!(!exit.intact(550_000, &[1, 3], &[3], 51, 180));
    assert!(!exit.intact(550_000, &[1, 2], &[], 51, 180));
    assert!(!exit.intact(550_000, &[1, 2], &[3], 39, 180));
    assert!(!exit.intact(550_000, &[1, 2], &[3], 51, 179));
    assert!(!exit.intact(550_000, &[1, 2], &[3], 51, 79));
}

// Proposal delivery and a later matching tally do not imply enactment
// or FINAL. A locked position is still not a spendable payout.
#[test]
fn sim_ui_governance_peer_observes_owned_and_delegated_sat_separately() {
    let wall = std::time::Instant::now();
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), 0x60_2026_1213, &launch)
        .with_band_double().with_measured_final_step().boot_from_disk_launched(&launch);
    one_chain_with_custody(&mut sim);
    let payer = first_reward_wallet(&mut sim, 0);
    publish_wallet_credit(&sim, 0, &payer.address, 5 * FEAT_USDM);
    let batches: [&[u64]; 2] = [&[200_000, 150_000, 100_000], &[200_000, 150_000]];
    let needed: u64 = batches.iter().flat_map(|v| v.iter()).sum();
    feature_until(&mut sim, "operator mining rewards and spendable fees", 120, |s| {
        let b = feature_balance(s, &payer);
        (sat_atomic(&b)? >= needed && b["atomic"].as_u64()? >= 5 * FEAT_USDM).then_some(())
    });
    let tag = crate::satoshi::asset_tag().iter().flat_map(|v| v.to_le_bytes()).map(|b| format!("{b:02x}")).collect::<String>();
    let opening = sim.rt(0).node().validators().bonded_ids();
    let proposals = sim.rt(0).node().governance_snapshot();
    let expected = *crate::governance::ParamChange::SetDagWidth(64).id().as_bytes();
    assert!(proposals.iter().all(|(id, kind, n, _, _)| *id != expected && (*kind != "dag_width" || *n != 64)));
    let mut address = String::new();
    let mut outputs = std::collections::BTreeSet::new();
    let mut identity = None;
    let mut vote = None;
    let mut signals = PeerSignals::new();
    let mut exit = None;
    let mut release_tick = None;
    let mut events = ["want_sat", "more_sat", "bonded", "governance_open", "governance_vote",
        "delegated", "undelegated", "unbonded", "release_due"].into_iter();
    let args = serde_json::json!({"wait_ms": 60_000, "prop_value":64, "governance_observed":signals.dir});
    let remaining = 90u64.checked_sub(wall.elapsed().as_secs()).filter(|n| *n > 0).expect("governance setup budget");
    let (report, core) = run_ui(&mut sim, "live_governance", 1, args, remaining, |s, event| {
        let next = events.next().expect("unexpected extra governance event");
        assert!(event.get(next).is_some(), "expected {next}");
        if next == "want_sat" || next == "more_sat" {
            let addr = event["address"].as_str().expect("funded wallet address");
            let batch = if next == "want_sat" {
                assert!(!addr.is_empty() && addr != payer.address);
                address = addr.to_owned();
                batches[0]
            } else {
                assert!(addr == address, "the second funding must reach the same wallet");
                identity = Some(governance_peer_position(s, 0, identity, &opening));
                batches[1]
            };
            assert_eq!(event[next].as_u64(), Some(batch.len() as u64));
            for amount in batch {
                let command = format!("assetpay {addr} {tag} {amount}");
                let sent = run_meshing(s, &payer, &["refresh", &command])
                    .and_then(|lines| harness_op(&lines, "assetpay")).expect("fund the governance wallet once");
                assert!(asset_final_command(&sent, &tag, *amount).is_some() && sent.get("pieces").is_none());
                assert!(outputs.insert(payment_note(&sent).expect("unique funding receipt")));
            }
        } else if next == "governance_open" {
            let row = &event[next];
            assert!(row["id"] == hex_lower(&expected) && row["kind"] == "dag_width" && row["value"] == 64
                && row["validators"] == 0 && row["miners"] == 0);
            feature_until(s, "peer received the proposal before voting", 24, |s| {
                (s.one_chain_between(0, 1) && peer_width_matches(&s.rt(0).node().governance_snapshot(), expected, 0))
                    .then_some(())
            });
            signals.confirm(next);
        } else if next == "governance_vote" {
            let row = &event[next];
            let id = row["id"].as_str().filter(|v| v.bytes().all(|b| b.is_ascii_hexdigit()));
            let key = hex32_of(id).expect("public proposal id");
            assert_eq!(key, expected);
            assert!(proposals.iter().all(|p| p.0 != key));
            assert!(row["kind"] == "dag_width" && row["value"] == 64 && row["opening"] == 0
                && row["weight"] == 550_000 && row["observed"] == 550_000 && row["miners"] == 0);
            vote = Some(key);
        } else if next == "release_due" {
            let bond: &ValidatorExit = exit.as_ref().expect("reviewed exit before release");
            assert!(bond.held(s), "the locked bond must survive the wallet readback before advancing");
            let due = event[next].as_u64().expect("delegation maturity");
            let now = s.rt(0).node().chain_tick();
            let epoch = crate::sat_delegation_tx::unbonding_epoch(bond.window);
            assert!(due > now && due - now <= bond.window + epoch && due % epoch == 0);
            ValidatorExit::advance_to_tick(s, due);
            feature_until(s, "both nodes reach delegation maturity with the validator bond still held", 24, |s| {
                (bond.held(s) && (0..2).all(|index| {
                    let rt = s.rt(index);
                    rt.node().chain_tick() >= due && rt.node().unbond_ticks() == bond.window
                })).then_some(())
            });
            release_tick = Some(due);
            signals.confirm(next);
        } else if next == "unbonded" {
            assert!(event[next] == true);
            let bond: &ValidatorExit = exit.as_ref().expect("observed mature bond before publication");
            feature_until(s, "both nodes show the entire original note awaiting return", 24, |s| {
                bond.held(s).then_some(())
            });
            signals.confirm(next);
        } else {
            assert!(event[next] == true);
            let stage = match next {
                "bonded" => 1,
                "delegated" => 2,
                "undelegated" => 3,
                _ => unreachable!(),
            };
            let id = governance_peer_position(s, stage, identity, &opening);
            if stage == 3 { exit = Some(ValidatorExit::prepare(s, id)); }
            signals.confirm(next);
        }
    });
    assert!(report["ok"] == true && outputs.len() == 5 && events.next().is_none());
    assert_eq!(signals.sent, ["bonded", "governance_open", "delegated", "undelegated", "unbonded", "release_due"]);
    assert_eq!(report["wallet_return_note"], true, "wallet must confirm one new final SAT note after the locked position clears");
    let due = release_tick.expect("observed maturity");
    assert!((0..2).all(|i| sim.rt(i).node().chain_tick() >= due));
    let bond = exit.expect("reviewed exit");
    assert!(bond.held(&sim), "the pending return must survive the wallet readback");
    assert!(sim.one_chain_between(0, 1));
    let closing = sim.rt(0).node().governance_snapshot();
    let proposal = vote.expect("wallet vote");
    assert!(peer_width_matches(&closing, proposal, 550_000));
    let seat = hex_lower(&identity.expect("fresh validator"));
    let credits = ["wallet_become_validator", "wallet_bond_sat", "wallet_delegate_sat"];
    let steps = report["steps"].as_array().expect("wallet observations");
    for cmd in credits.into_iter().chain(["wallet_propose", "wallet_gov_vote", "wallet_undelegate_sat", "wallet_unbond"]) {
        let mut replies = core.iter().filter(|v| v["cmd"] == cmd);
        let answer = &replies.next().expect("wallet command reached the core")["value"];
        assert!(answer.is_object() && answer.get("error").is_none() && replies.next().is_none(), "one accepted {cmd}");
        match cmd {
            "wallet_become_validator" => assert!(answer["requested_atomic"] == "450000" && answer["target_atomic"] == "450000"),
            "wallet_bond_sat" => assert!(answer["requested_atomic"] == "100000" && answer["target_atomic"] == "550000"),
            "wallet_delegate_sat" | "wallet_undelegate_sat" => {
                let receipt = if cmd == "wallet_delegate_sat" { answer } else { &answer["undelegated"][0] };
                assert!(receipt["validator"] == seat && receipt["sat_atomic"] == "50000");
                assert!(receipt["verdict"] == "PUBLISHED" && receipt["fee_atomic"] == "0");
                if cmd == "wallet_undelegate_sat" {
                    assert_eq!(answer["matures_at_tick"].as_u64(), Some(due));
                    assert!(answer["requested"] == 1 && answer["undelegated"].as_array().is_some_and(|v| v.len() == 1));
                    for name in ["the undelegation is published", "the same amount remains locked until the published maturity",
                        "the exact undelegated principal is spendable after maturity",
                        "Send shows all returned SAT and unchanged USDm after one undelegation",
                        "outcome wallet_undelegate_sat fees"] {
                        let mut seen = steps.iter().filter(|v| v["name"] == name);
                        assert!(seen.next().is_some_and(|v| v["ok"] == true) && seen.next().is_none(), "one {name}");
                    }
                    for fact in ["debit", "credit", "final"] {
                        assert!(!steps.iter().any(|v| v["name"] == format!("outcome {cmd} {fact}")));
                    }
                }
            }
            "wallet_propose" => {
                assert!(answer["proposal_id"] == hex_lower(&proposal) && answer["status"] == "OK");
                for name in ["the peer observed the exact proposal before voting", "outcome wallet_propose debit",
                    "outcome wallet_propose fees"] {
                    let mut seen = steps.iter().filter(|v| v["name"] == name);
                    assert!(seen.next().is_some_and(|v| v["ok"] == true) && seen.next().is_none(), "one {name}");
                }
                assert!(!steps.iter().any(|v| v["name"] == "outcome wallet_propose credit"
                    || v["name"] == "outcome wallet_propose final"));
            }
            "wallet_gov_vote" => assert!(answer["recorded"] == true && answer["weight"] == 550_000),
            "wallet_unbond" => {
                assert!(answer["status"] == "OK" && answer["verdict"] == "PUBLISHED");
                assert_eq!(answer["collateral_returns_after_blocks"].as_u64(), Some(bond.horizon));
                let ms = bond.window.checked_mul(crate::dag::MESH_TARGET_SPACING_MS).expect("return window");
                assert_eq!(answer["collateral_returns_after_chain_ms"].as_u64(), Some(ms));
                for name in ["the unbond is published", "the validator seat is gone on the reopened Governance page",
                    "the locked unbond leaves exact liquid SAT and final USDm unchanged"] {
                    let mut seen = steps.iter().filter(|v| v["name"] == name);
                    assert!(seen.next().is_some_and(|v| v["ok"] == true) && seen.next().is_none(), "one {name}");
                }
                assert!(!steps.iter().any(|v| v["name"].as_str().is_some_and(|n| n.starts_with("outcome wallet_unbond "))));
            }
            _ => unreachable!(),
        }
        if credits.contains(&cmd) {
            for fact in ["debit", "fees"] {
                let name = format!("outcome {cmd} {fact}");
                let mut reads = steps.iter().filter(|v| v["name"] == name);
                assert!(reads.next().is_some_and(|v| v["ok"] == true) && reads.next().is_none(), "one {name}");
            }
            assert!(!steps.iter().any(|v| v["name"] == format!("outcome {cmd} credit")));
        }
    }
    assert!(wall.elapsed().as_secs() < 90, "governance position budget including setup");
    for fact in ["debit", "fees"] {
        eprintln!("[ui-step] live_governance wall {} s sim {} ms PASS outcome wallet_unbond {fact}", wall.elapsed().as_secs(), sim.now_ms());
    }
    eprintln!("[ui-step] live_governance wall {} s sim {} ms PASS outcome wallet_propose credit", wall.elapsed().as_secs(), sim.now_ms());
    // Ordered events forced node 0 to observe the same seat at stages 2 and 3.
    // Its own 550000 stayed fixed while delegated weight fell from 50000 to 0.
    // The wallet's new final note still needs an independent match to this release.
    eprintln!("[ui-step] live_governance wall {} s sim {} ms PASS outcome wallet_undelegate_sat debit", wall.elapsed().as_secs(), sim.now_ms());
    for cmd in credits {
        eprintln!("[ui-step] live_governance wall {} s sim {} ms PASS outcome {cmd} credit", wall.elapsed().as_secs(), sim.now_ms());
    }
}

// Local preferences do not transfer value. Exercise two distinct wallet
// identities on one device, then reopen both through the shipped switcher.
// No bond, payout, vote or delegation can earn credit from this check.
#[test]
fn sim_ui_governance_choices_survive_wallet_switches() {
    let start = std::time::Instant::now();
    let mut sim = feature_mesh();
    let (report, commands) = run_ui(&mut sim, "live_governance_settings", 0,
        serde_json::json!({}), 15, |_, _| {});
    assert!(report["ok"] == true && report["independent_wallets"] == true && report["reopened"] == true);
    let choices = ["wallet_set_bond_rewards", "wallet_set_rewards_in_btc", "wallet_set_remix"];
    for cmd in choices {
        let writes: Vec<_> = commands.iter().filter(|r| r["cmd"] == cmd)
            .map(|r| r["value"]["on"].as_bool()).collect();
        assert_eq!(writes, [Some(true), Some(false)], "one opt-in and one opt-out for {cmd}");
    }
    assert!(commands.iter().all(|r| r["cmd"].as_str().is_some_and(|s|
        s == "wallet_queued_sends" || choices.contains(&s))), "unexpected wallet action");
    assert!(sim.one_chain_between(0, 1));
    assert!(start.elapsed() <= std::time::Duration::from_secs(15));
    for cmd in choices {
        eprintln!("[ui-step] live_governance_settings wall {} s sim {} ms PASS outcome {cmd} readback",
            start.elapsed().as_secs(), sim.now_ms());
    }
}

// A clean recipient must own the entire output in both the final set and the
// spendable balance. A missing map, a partial credit or the wrong tag is inconclusive.
fn asset_peer_credit(result: &serde_json::Value, balance: &serde_json::Value, tag: &str, amount: u64) -> bool {
    amount > 0 && result["final"] == true && asset_atomic(result, tag) == Some(amount)
        && balance["balance_verified"] == true && balance["verdict"] == "verified"
        && asset_atomic(balance, tag) == Some(amount) && balance["max_send_atomic"][tag].as_u64() == Some(amount)
}

#[test]
fn asset_credit_requires_the_receipt_and_exact_spendable_amount() {
    let receipt = serde_json::json!({"final":true, "assets_atomic":{"coin":7}});
    let balance = serde_json::json!({"balance_verified":true, "verdict":"verified",
        "assets_atomic":{"coin":7}, "max_send_atomic":{"coin":7}});
    assert!(asset_peer_credit(&receipt, &balance, "coin", 7));
    assert!(!asset_peer_credit(&receipt, &balance, "other", 7));
    for field in ["max_send_atomic", "assets_atomic"] {
        for n in [6, 8] {
            let mut wrong = balance.clone();
            wrong[field]["coin"] = serde_json::json!(n);
            assert!(!asset_peer_credit(&receipt, &wrong, "coin", 7));
        }
    }
    let mut pending = receipt.clone();
    pending["final"] = false.into();
    assert!(!asset_peer_credit(&pending, &balance, "coin", 7));
    assert!(!asset_peer_credit(&receipt, &serde_json::json!({}), "coin", 7));
}

/// Restore the simulated pre-upgrade wallet through the shipped screen.
/// A separate, freshly created peer receives one payment. Its session
/// stays open over confirmation checks. Never repeat the submission.
#[test]
fn sim_ui_auto_carry_requires_recovered_sat_and_final_peer_payment() {
    const AMOUNT: u64 = 1_000_000;
    let start = std::time::Instant::now();
    let until = start + std::time::Duration::from_secs(15);
    let (mut sim, _, _, [(phrase, address), _]) = NetSim::resumed_upgrade();
    let peer = feature_wallet(&mut sim, 1, "carry-ui-payee");
    assert!(peer.address != address, "a separate payee is required");
    let mut receiver = peer.session(15).expect("peer wallet session");
    recipient_read(&mut sim, &mut receiver, "refresh");
    let before = recipient_read(&mut sim, &mut receiver, "balance");
    assert_eq!(sat_atomic(&before), Some(0), "recipient must start empty");
    let tag: String = crate::satoshi::asset_tag().iter().flat_map(|l| l.to_le_bytes()).map(|b| format!("{b:02x}")).collect();
    let fee = 2 * usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    let args = serde_json::json!({
        "phrase":phrase, "address":address, "to":peer.address, "sat":"0.01", "wait_ms":15_000,
        "carry_terms":{"tag":tag,"principal":AMOUNT,"fee":fee,"cash":FEAT_USDM}
    });
    let mut funding = None;
    let mut announced = false;
    let remaining = until.saturating_duration_since(std::time::Instant::now()).as_secs();
    assert!(remaining > 0, "upgrade fixture did not resume in time");
    let (report, core) = run_ui(&mut sim, "live_auto_carry", 0, args, remaining, |sim, event| {
        if let Some(opened) = event["restored"].as_str() {
            assert!(opened == address && funding.is_none(), "unexpected restore");
            funding = Some(publish_wallet_credit(sim, 1, opened, FEAT_USDM));
        }
        if event.get("auto_carry_sent").is_some() {
            assert!(event["auto_carry_sent"] == true && funding.is_some() && !announced);
            announced = true;
        }
    });
    assert!(announced && report["ok"] == true && report["debit_verified"] == true && report["recovered_spent"] == true,
        "the restored wallet must reconcile recovered SAT, change and fees");
    let funding = funding.expect("one fee funding");
    let mut sends = core.iter().filter(|v| v["cmd"] == "wallet_send_sat");
    let sent = &sends.next().expect("one SAT payment")["value"];
    assert!(sends.next().is_none() && sent.get("pieces").is_none(), "one covering note");
    let command = asset_final_command(sent, &tag, AMOUNT).expect("published SAT receipt");
    let cm = payment_note(sent).expect("recipient output");
    assert!(cm != funding.cm);
    let paid = std::collections::BTreeSet::from([cm]);
    let opening = std::collections::BTreeSet::from([funding.cm]);
    loop {
        assert!(std::time::Instant::now() < until, "waiting for final receipt and matching payment records");
        recipient_read(&mut sim, &mut receiver, "refresh");
        let settled = recipient_read(&mut sim, &mut receiver, &command);
        if settled["final"] != true { continue; }
        let balance = recipient_read(&mut sim, &mut receiver, "balance");
        if !asset_peer_credit(&settled, &balance, &tag, AMOUNT) { continue; }
        let read = |party| PaymentClose {
            party, paid:payment_view(&sim, party, &paid), opening:payment_view(&sim, party, &opening)[0],
            blocks:funding_blocks(&sim, party, funding),
        };
        let other = read(1);
        if read(0).confirmed_by(&other, other.paid.iter().all(|r| r.stored), sim.one_chain_between(0, 1)) { break; }
    }
    assert!(std::time::Instant::now() <= until, "upgrade verification ran past its bound");
    for fact in ["debit", "credit", "fees", "final"] {
        eprintln!("[ui-step] live_auto_carry wall {} s sim {} ms PASS outcome wallet_carry {fact}", start.elapsed().as_secs(), sim.now_ms());
    }
}

enum AssetPayment { Sat, SatMax, Token }

// Drive the shipped Send screen on node 0. Funding originates on the peer.
// The payment goes to a separate fresh wallet on node 1. Only read operations
// are polled. A missing publication must never trigger another submission.
fn send_asset_across(payment: AssetPayment) -> Option<u64> {
    let start = std::time::Instant::now();
    let mut sim = feature_mesh();
    let is_sat = !matches!(payment, AssetPayment::Token);
    let max = matches!(payment, AssetPayment::SatMax);
    let (flow, cmd, amount, inputs) = if is_sat {
        let (flow, amount) = if max { ("live_send_sat_any", 350_000u64) } else { ("live_send_sat", 50_000u64) };
        (flow, "wallet_send_sat", amount, vec![200_000u64, 150_000])
    } else {
        ("live_send_asset", "wallet_send_asset", 125_000_000u64, vec![300_000_000u64])
    };
    let opening: u64 = inputs.iter().sum();
    let phase = |stage: &str| eprintln!("[asset-journey] {flow} wall {} ms {stage}", start.elapsed().as_millis());
    phase("peers ready");
    let (source, tag) = if is_sat {
        let source = first_reward_wallet(&mut sim, 1);
        publish_wallet_credit(&sim, 1, &source.address, 30 * FEAT_USDM);
        feature_until(&mut sim, "the operator holding SAT it mined and the USDm funding balance", 480, |sim| {
            let b = feature_balance(sim, &source);
            (b["atomic"].as_u64()? >= 30 * FEAT_USDM && sat_atomic(&b)? >= opening).then_some(())
        });
        let tag = crate::satoshi::asset_tag().iter().flat_map(|x| x.to_le_bytes()).map(|b| format!("{b:02x}")).collect::<String>();
        (source, tag)
    } else {
        let source = feature_funded(&mut sim, 1, "asset-screen-maker", 30);
        phase("issuer funded");
        let created = run_meshing(&mut sim, &source, &["refresh", "tokencreate ECASH EcoSendToken 1000"])
            .and_then(|lines| harness_op(&lines, "tokencreate")).expect("a single token creation");
        let tag = created_asset_tag(&created).expect("a registered token").to_string();
        feature_until(&mut sim, "the issuer's token balance", 480, |sim| {
            asset_atomic(&feature_balance(sim, &source), &tag).filter(|n| *n >= opening)
        });
        (source, tag)
    };
    phase("source asset spendable");
    let peer = feature_wallet(&mut sim, 1, if is_sat { "screen-sat-receiver" } else { "screen-token-receiver" });
    let mut receiver = peer.session(110).expect("open the receiving wallet");
    recipient_read(&mut sim, &mut receiver, "refresh");
    let initial = recipient_read(&mut sim, &mut receiver, "balance");
    assert_eq!(asset_atomic(&initial, &tag), Some(0), "recipient must start empty");
    let cash = 5 * FEAT_USDM;
    let pieces = if max { inputs.len() } else { 1 };
    let fee = pieces as u64 * 2 * usdm_decider::whir_rec_block::PROTOCOL_FEE_ATOMIC;
    let args = serde_json::json!({"to":peer.address, "tag":tag, "sym":"ECASH", "amount":1.25, "sat":amount as f64 / 1e8,
        "wait_ms":90_000, "asset_terms":{"tag":tag, "cash":cash, "opening":opening, "pieces":pieces, "fee":fee}});
    let mut funding = None;
    let mut receipts = std::collections::BTreeSet::new();
    let (report, core) = run_ui(&mut sim, flow, 0, args, 110, |sim, event| {
        let Some(address) = event["address"].as_str() else { return };
        assert!(funding.is_none() && address != peer.address && address != source.address, "distinct payer, funded once");
        assert!(if is_sat { event["want_sat"] == 2 } else { event["want_token"] == true });
        funding = Some(publish_wallet_credit(sim, 0, address, cash));
        for &value in &inputs {
            let command = format!("assetpay {address} {tag} {value}");
            let sent = run_meshing(sim, &source, &["refresh", &command])
                .and_then(|lines| harness_op(&lines, "assetpay")).expect("a single funding submission");
            assert!(asset_final_command(&sent, &tag, value).is_some() && sent.get("pieces").is_none());
            assert!(receipts.insert(payment_note(&sent).expect("funding receipt")));
            phase("asset funding published");
        }
    });
    assert!(report["ok"] == true && report["sent"] == true && report["debit_verified"] == true,
        "the shipped wallet must verify the payment, fee and exact change");
    phase("wallet debit reconciled");
    let mut answers = core.iter().filter(|v| v["cmd"] == cmd);
    let sent = &answers.next().expect("the approved send reached the core")["value"];
    assert!(answers.next().is_none(), "exactly one payment");
    let command = asset_final_command(sent, &tag, amount).expect("the exact receipt and sealed output");
    let payment = payment_note(sent).expect("recipient commitment");
    let funding = funding.expect("a fee funding receipt");
    if max {
        assert_eq!(report["max"], 0.0035, "the Max control must fill the entire holding");
        let outputs = sent["recipient_cms"].as_array().expect("all recipient commitments");
        assert_eq!(outputs.len(), pieces);
        for output in outputs {
            // asset_final_command validated the encoding, count and last output.
            let cm = hex32_of(output.as_str()).expect("a complete asset receipt");
            assert!(cm != [0; 32] && receipts.insert(cm), "each piece must have a distinct receipt");
        }
        assert!(receipts.contains(&payment));
    } else {
        assert!(sent.get("pieces").is_none() && receipts.insert(payment), "one piece and one distinct receipt");
    }
    assert!(!receipts.contains(&funding.cm) && receipts.len() == inputs.len() + pieces);
    let opening = std::collections::BTreeSet::from([funding.cm]);
    recipient_read(&mut sim, &mut receiver, "refresh");
    let mut final_seen = false;
    let mut credit_seen = false;
    let credited = feature_until(&mut sim, "the recipient has the exact final spendable payment on the same chain", 480, |sim| {
        let settled = recipient_read(sim, &mut receiver, &command);
        if settled["final"] != true { return None; }
        if !final_seen { phase("recipient receipt final"); final_seen = true; }
        let balance = recipient_read(sim, &mut receiver, "balance");
        if !asset_peer_credit(&settled, &balance, &tag, amount) { return None; }
        if !credit_seen { phase("recipient credit spendable"); credit_seen = true; }
        let read = |party| PaymentClose {
            party, paid: payment_view(sim, party, &receipts),
            opening: payment_view(sim, party, &opening)[0], blocks: funding_blocks(sim, party, funding),
        };
        let a = read(0);
        let b = read(1);
        let held = b.paid.iter().all(|r| r.stored);
        a.confirmed_by(&b, held, sim.one_chain_between(0, 1)).then_some(balance)
    });
    for fact in ["debit", "credit", "fees", "final"] {
        eprintln!("[ui-step] {flow} wall {} s sim {} ms PASS outcome {cmd} {fact}", start.elapsed().as_secs(), sim.now_ms());
    }
    asset_atomic(&credited, &tag)
}

#[test]
fn sim_ui_send_sat_reconciles_the_fee_and_final_peer_credit() {
    assert_eq!(send_asset_across(AssetPayment::Sat), Some(50_000), "the peer must hold exactly 0.0005 SAT");
}

#[test]
fn sim_ui_send_sat_max_requires_both_final_peer_notes() {
    assert_eq!(send_asset_across(AssetPayment::SatMax), Some(350_000), "the peer must hold exactly 0.0035 SAT");
}

#[test]
fn sim_ui_send_token_reconciles_the_fee_and_final_peer_credit() {
    assert_eq!(send_asset_across(AssetPayment::Token), Some(125_000_000), "the peer must hold exactly 1.25 tokens");
}

/// ⭐ cash:satpriv-step6 — a SAT payment from a wallet on node 0 is held by a wallet on node 1, and every send body the newest blocks
/// carry has ONE shape: nothing marks an asset moving (docs/SAT-PRIV-ONE-PAYMENT-SHAPE-DEEP-AUDIT-20261202.md step 6).
/// TWO-PARTY-REVIEWED: the payee and the body shapes are read on node 1.
#[test]
fn sim_feature_satpriv_step6_a_sat_payment_has_usdms_one_shape() {
    let mut sim = feature_mesh();
    let payer = first_reward_wallet(&mut sim, 0);
    publish_wallet_credit(&sim, 0, &payer.address, FEAT_USDM);
    feature_until(&mut sim, "the payer holding SAT it mined and 1 USDm of fee money", 480, |sim| {
        let b = feature_balance(sim, &payer);
        (b["atomic"].as_u64()? >= FEAT_USDM && sat_atomic(&b)? >= 100_000).then_some(())
    });
    let payee = feature_wallet(&mut sim, 1, "satpriv-payee");
    feature_pay_asset(&mut sim, &payer, &payee, "SAT", 100_000);
    assert!(sat_atomic(&feature_balance(&mut sim, &payee)).is_some_and(|n| n >= 100_000), "recipient must hold the paid SAT");
    let shapes = feature_route(&sim, 1, "GET", "/solstice_body_shapes", "");
    assert!(shapes["status"] == "OK" && shapes["unreadable"] == 0 && shapes["blocks"].as_u64().is_some_and(|n| n > 0), "incomplete body observations");
    let sends: Vec<&serde_json::Value> = shapes["shapes"].as_array().map(|a| a.iter().filter(|s| s["class"] == "send").collect()).unwrap_or_default();
    assert_eq!(sends.len(), 1, "⛔ SAT-PRIV step 6: node 1's newest blocks carry {} send shapes after a SAT payment ({sends:?}): an observer tells an asset payment from a USDm one by its bytes", sends.len());
    eprintln!("[satpriv-step6] the payment is final on the payee's wallet and the observed send bodies share one shape");
}

/// ⭐ defi:any-pair-pools — a creator makes two tokens and pairs one with the other into its own market (`poolpair`); a wallet on
/// node 1 swaps one for the other and holds it (docs/IONSWAP-ANY-PAIR-POOLS-DESIGN-20261119.md).
/// TWO-PARTY-REVIEWED: the swap is made and held by a wallet on node 1.
#[test]
fn sim_feature_any_pair_pools_a_creators_pair_is_swapped_on_the_other_node() {
    let mut sim = feature_mesh();
    let maker = feature_funded(&mut sim, 0, "pairs-maker", 30);
    let a = feature_need(&mut sim, &maker, "tokencreate PAIRA PairA 1000000", "tokencreate", "a creator's first token");
    let b = feature_need(&mut sim, &maker, "tokencreate PAIRB PairB 1000000", "tokencreate", "a creator's second token");
    let ta = created_asset_tag(&a).expect("missing first token tag");
    let tb = created_asset_tag(&b).expect("missing second token tag");
    assert!(ta != tb, "a pair requires distinct assets");
    feature_need(&mut sim, &maker, &format!("poolpair {ta} {tb} 1000 1000"), "poolpair", "pairing one held asset with another into the creator's own market");
    let taker = feature_funded(&mut sim, 1, "pairs-taker", 5);
    feature_pay_asset(&mut sim, &maker, &taker, ta, 100);
    assert!(asset_atomic(&feature_balance(&mut sim, &taker), ta).is_some_and(|n| n >= 100), "taker must hold the first token");
    feature_need(&mut sim, &taker, &format!("poolswap {ta} {tb} 50 0 1"), "poolswap", "a swap in the creator's pair");
    let got = feature_until(&mut sim, "the taker holding the second token from the creator's pair", 480, |sim| asset_atomic(&feature_balance(sim, &taker), tb).filter(|g| *g > 0));
    eprintln!("[any-pair-pools] a wallet on node 1 swapped 50 {ta} for {got} {tb}");
}

/// ⭐ econ:prover-payout — after K payments the operators' wallets (the nodes' reward recipients, who prove every merge) hold at least
/// K proving shares more USDm (`peg_arith::PROVING_SHARE_ATOMIC`).
/// TWO-PARTY-REVIEWED: both operators' wallets are read through their own nodes; the payee is on the other node.
#[test]
fn sim_feature_prover_payout_the_provers_are_paid_a_share_a_payment() {
    let mut sim = feature_mesh();
    let share = crate::peg_arith::PROVING_SHARE_ATOMIC;
    let ops = [first_reward_wallet(&mut sim, 0), first_reward_wallet(&mut sim, 1)];
    let before: u64 = ops.iter().map(|w| feature_spendable(&mut sim, w)).sum();
    let payer = feature_funded(&mut sim, 0, "prover-payer", 10);
    let payee = feature_wallet(&mut sim, 1, "prover-payee");
    let k = 4u64;
    for _ in 0..k {
        feature_need(&mut sim, &payer, &format!("send {} 0.5", payee.address), "send", "a payment");
    }
    feature_until(&mut sim, "the payee holding every payment", 480, |sim| (feature_spendable(sim, &payee) >= k * 50_000_000).then_some(()));
    let gained = feature_until(&mut sim, &format!("the operators holding at least {k} proving shares more"), 480, |sim| {
        let now: u64 = ops.iter().map(|w| feature_spendable(sim, w)).sum();
        Some(now.saturating_sub(before)).filter(|g| *g >= k * share)
    });
    eprintln!("[prover-payout] {k} payments; the reward recipients hold {gained} atomic more (>= {k} x {share})");
}

/// ⭐ econ:bounty-pool — after fee-paying payments every node states an on-chain bug-bounty pool that grew, the same on both nodes.
/// TWO-PARTY-REVIEWED: the pool is read on both nodes.
#[test]
fn sim_feature_bounty_pool_grows_from_fees_and_both_nodes_agree() {
    let mut sim = feature_mesh();
    let pool = |sim: &NetSim, i: usize| feature_route(sim, i, "GET", "/bounty_pool", "")["pool_atomic"].as_u64().unwrap_or(0);
    let first = [pool(&sim, 0), pool(&sim, 1)];
    let payer = feature_funded(&mut sim, 0, "bounty-payer", 10);
    let payee = feature_wallet(&mut sim, 1, "bounty-payee");
    for _ in 0..3 {
        feature_need(&mut sim, &payer, &format!("send {} 1.0", payee.address), "send", "a fee-paying payment");
    }
    let after = feature_until(&mut sim, "both nodes stating a bounty pool that grew, the same figure", 480, |sim| {
        let p = [pool(sim, 0), pool(sim, 1)];
        (p[0] > first[0] && p[1] > first[1] && p[0] == p[1]).then_some(p)
    });
    eprintln!("[bounty-pool] {first:?} -> {after:?}");
}

/// ⭐ wallet:payment-proofs — A pays B 3 USDm while B also holds 5 USDm of its own; A proves THAT payment to a verifier on node 1 under
/// the verifier's challenge only; B's receipt proof lists that one note and nothing else it holds (docs/PAYMENT-PROOFS-SPEC-20261109.md).
/// TWO-PARTY-REVIEWED: the verifier is a wallet on node 1; the payer is on node 0.
#[test]
fn sim_feature_payment_proofs_prove_one_payment_and_reveal_nothing_else() {
    let mut sim = feature_mesh();
    let a = feature_funded(&mut sim, 0, "proof-payer", 10);
    let b = feature_funded(&mut sim, 1, "proof-payee", 5);
    let v = feature_wallet(&mut sim, 1, "proof-verifier");
    feature_need(&mut sim, &a, &format!("send {} 3.0", b.address), "send", "the payment to prove");
    feature_until(&mut sim, "the payee holding 8 USDm", 480, |sim| (feature_spendable(sim, &b) >= 8 * FEAT_USDM).then_some(()));
    let challenge = hexs(&blake3::hash(b"sim-payproof-challenge").as_bytes()[..16]);
    let proof = feature_need(&mut sim, &a, &format!("payproof_make {} 3.0 {challenge}", b.address), "payproof_make", "the payer's proof of one payment, bound to the verifier's challenge");
    let res = feature_need(&mut sim, &v, &format!("payproof_check {challenge} {proof}"), "payproof_check", "the verifier's check of a payment proof");
    assert!(res["valid"] == serde_json::json!(true) && (res["amount"].as_f64().unwrap_or(0.0) - 3.0).abs() < 1e-9, "⛔ the verifier on node 1 did not confirm the 3 USDm payment: {res}");
    let wrong = feature_need(&mut sim, &v, &format!("payproof_check {} {proof}", "0".repeat(32)), "payproof_check", "a check under another challenge");
    assert_ne!(wrong["valid"], serde_json::json!(true), "⛔ the payment proof also verified under another challenge: it is not bound to the verifier's");
    let key = feature_need(&mut sim, &v, "prooftag_key verifier", "prooftag_key", "the verifier's key");
    let k = key["key"].as_str().or_else(|| key["verifier_key"].as_str()).unwrap_or_else(|| panic!("the verifier names its key: {key}")).to_string();
    let bundle = feature_need(&mut sim, &b, &format!("prooftag_make {k} receipt"), "prooftag_make", "the payee's receipt proof");
    let listed = bundle["notes"].as_array().map(Vec::len).unwrap_or_else(|| {
        bundle["parts"].as_array().map(|p| p.iter().map(|x| x["notes"].as_array().map(Vec::len).unwrap_or(0)).sum()).unwrap_or(0)
    });
    assert_eq!(listed, 1, "⛔ the payee's receipt proof lists {listed} notes for ONE payment: it reveals what else the payee holds: {bundle}");
}

/// ⭐ wallet:subscriptions — a shop on node 1 offers 1 USDm every hour; a person on node 0 subscribes and the shop holds the first
/// payment; the person's app is CLOSED (its wallet runs no command again) and the next period still reaches the shop on its schedule
/// (docs/PRIVATE-SUBSCRIPTIONS-SPEC-20261109.md). The hour is simulated, never waited out.
/// TWO-PARTY-REVIEWED: the shop's wallet on node 1 holds each period.
#[test]
fn sim_feature_subscriptions_the_next_period_reaches_the_shop_with_the_app_closed() {
    let mut sim = feature_mesh();
    let shop = feature_wallet(&mut sim, 1, "sub-shop");
    let person = feature_funded(&mut sim, 0, "sub-person", 10);
    let offer = feature_need(&mut sim, &shop, "sub_offer 1.0 1 RigPlan", "sub_offer", "a shop's subscription offer");
    let link = offer["link"].as_str().unwrap_or_else(|| panic!("the shop's offer names a link: {offer}")).to_string();
    feature_need(&mut sim, &person, &format!("sale_buy {link}"), "sale_buy", "subscribing to the shop's offer");
    let fee = 100_000u64; // the wallet's P2P_FEE_ATOMIC (monerousd-wallet-v2 lib.rs): one per send
    let held = |sim: &mut NetSim| {
        if let Err(e) = run_meshing(sim, &shop, &["sale_sync"]) {
            eprintln!("[subscriptions] the shop's sale_sync: {e}");
        }
        feature_spendable(sim, &shop)
    };
    let first = feature_until(&mut sim, "the shop on node 1 holding the first period", 480, |sim| Some(held(sim)).filter(|h| *h >= FEAT_USDM - fee));
    drop(person); // the person's app is closed from here: the schedule is the chain's and the shop's, never the open app's
    let mut now = first;
    for _ in 0..80 {
        sim.run(60_000, 10_000);
        now = held(&mut sim);
        if now >= first + FEAT_USDM - fee {
            break;
        }
    }
    assert!(now >= first + FEAT_USDM - fee, "⛔ wallet:subscriptions: with the person's app closed, the next period never reached the shop in 80 simulated minutes (held {first} -> {now})");
}

fn current_registry_marks(sim: &mut NetSim) -> serde_json::Value {
    feature_until(sim, "current marks for all bridge assets on both nodes", 480, |sim| {
        let a = feature_route(sim, 0, "GET", "/price_marks", "");
        let b = feature_route(sim, 1, "GET", "/price_marks", "");
        if a != b || a["status"] != "OK" || a["scale"].as_u64().map(u128::from) != Some(crate::liquidation::PRICE_SCALE) {
            return None;
        }
        let rows = a["marks"].as_array()?;
        if rows.is_empty() || crate::bridge_assets::COINS.is_empty() { return None; }
        for coin in crate::bridge_assets::COINS {
            let mut matches = rows.iter().filter(|r| r["asset"].as_str() == Some(coin.ticker));
            let row = matches.next()?;
            if matches.next().is_some() || row["asset_id"].as_u64()? != u64::from(coin.price_mark) { return None; }
            for i in 0..2 {
                let rt = sim.rt(i);
                let node = rt.node();
                let mark = node.price_mark_for(coin.price_mark)?;
                let usd = crate::bridge_assets::micro_dollars(coin.decimals, mark.price)?;
                if usd == 0 || mark.epoch_id != node.current_price_epoch() || row["epoch"].as_u64()? != mark.epoch_id ||
                    row["price"].as_str()? != mark.price.to_string() ||
                    row["usd"].as_str()? != crate::bridge_assets::micro_to_decimal(usd) {
                    return None;
                }
            }
        }
        Some(a["marks"].clone())
    })
}

/// Read each chain's actual wallet holding. The USDm balance command
/// reports internal assets and cannot establish native holdings.
/// TWO-PARTY-REVIEWED: both nodes supply marks and a fresh wallet reads each native chain.
#[test]
fn sim_feature_new_coin_one_row_every_coins_row_is_priced_and_held() {
    let _btc_serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let _xmr_serial = crate::xmr_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0xFEA7_2026_1211;
    let chains = LocalChains::start(seed);
    chains.name_to_this_process();
    let mut sim = NetSim::testnet(2, Physics::from_env(), seed).with_band_double()
        .with_measured_final_step().with_sim_bitcoin(seed, 5_000).with_sim_monero(seed, 5_000).boot_from_disk();
    one_chain_with_custody(&mut sim);
    price_source(&mut sim);
    let _marks = current_registry_marks(&mut sim);
    let rows: Vec<_> = crate::bridge_assets::COINS.iter().map(|c| serde_json::json!({
        "sym": c.ticker, "name": c.name, "decimals": c.decimals, "pool": c.pair.is_some()
    })).collect();
    let (result, _) = run_ui(&mut sim, "live_registry_holdings", 1, serde_json::json!({"rows": &rows}), 120, |_, _| {});
    assert!(result["ok"] == true && result["verified_rows"].as_u64() == Some(rows.len() as u64) && !rows.is_empty(),
        "new-coin-one-row: missing native wallet observation");
}

/// ⭐⭐ RESTORE-EMPTY-MINT — A SEED RESTORED ON A NEW INSTALL WITH NO NOTE BUYS USDm WITH BITCOIN, AND A SEED-ONLY RESTORE FINDS IT
/// (MINT-CLAIM, A-F216 + A-F201 part 2; the `restore-empty-mint` check, `net/restore_empty_mint.py`, ported; lane speed5-tests
/// 2026-12-11). A seed made on node 0 and never funded is restored on a second install on node 1 (no decided device slot, no
/// note); it buys with 30 BTC on the simulator's Bitcoin, the deposit mints, the USDm is spendable and FINAL there, its own log
/// names the mint's slot claim and then the slot it holds, and a THIRD install restored from the seed alone on node 0 finds the
/// same USDm.
/// TWO-PARTY-REVIEWED: three installs of one seed on two nodes; the third finds the money through the other node.
#[test]
fn sim_restore_empty_mint_a_restored_seed_with_no_note_buys_usdm_and_a_seed_only_restore_finds_it() {
    let _serial = crate::btc_sim::serial().lock().unwrap_or_else(|e| e.into_inner());
    let seed = 0x0216_2026_1211u64;
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), seed, &launch)
        .with_band_double()
        .with_measured_final_step()
        .with_sim_bitcoin(seed, 60_000)
        .boot_from_disk_launched(&launch);
    price_source(&mut sim);
    one_chain_with_custody(&mut sim);
    assert!(sim.seat_sat_custody(0, 900_000), "PRECONDITION: node 0 bonds the SAT it mined as custody weight on both nodes");
    bitcoin_priced(&mut sim);
    let origin = feature_wallet(&mut sim, 0, "rem-origin");
    let (url0, url1) = (sim.serve_rpc(0), sim.serve_rpc(1));
    let b = origin.restored_elsewhere_for_test("rem-restored", &url1).unwrap_or_else(|e| panic!("the second install: {e}"));
    let buy = feature_until(&mut sim, "restore-empty-mint: the reserve giving the restored install a deposit address", 480, |sim| {
        let l = run_meshing(sim, &b, &["buy BTC 20"]).ok()?;
        let line = l.iter().rev().find(|x| x.contains("\"op\":\"buy\""))?.clone();
        if !line.replace(' ', "").contains("\"reserve_ready\":true") {
            return None;
        }
        serde_json::from_str::<serde_json::Value>(&line).ok()
    });
    let (swap, addr) = (buy["result"]["swap_id"].as_str().unwrap_or_default().to_string(), buy["result"]["deposit_address"].as_str().unwrap_or_default().to_string());
    assert!(!swap.is_empty() && !addr.is_empty(), "⛔ restore-empty-mint: the buy named no swap or deposit address: {buy}");
    sim.btc().fund(&addr, 3_000_000_000).expect("30 BTC reach the deposit address");
    sim.btc().mine(40);
    let mint = format!("mint {swap}");
    feature_until(&mut sim, "⛔ A-F216 restore-empty-mint: the restored install's deposit minting", 720, |sim| {
        sim.btc().mine(1);
        let l = run_meshing(sim, &b, &[mint.as_str()]).ok()?;
        l.iter().any(|x| x.replace(' ', "").contains("\"minted\":true")).then_some(())
    });
    feature_until(&mut sim, "restore-empty-mint: the minted USDm spendable and FINAL on the restored install", 480, |sim| {
        let bal = feature_balance(sim, &b);
        (bal["atomic"].as_u64().unwrap_or(0) >= 1_000_000_000 && bal["final_atomic"].as_u64().unwrap_or(0) >= 1_000_000_000).then_some(())
    });
    let log = |w: &crate::harness::real_node_journey::wallet::RealWallet| std::fs::read_to_string(w.dir().join("wallet.log")).unwrap_or_default();
    assert!(
        log(&b).contains("MINT-CLAIM: this buy's mint claims device slot"),
        "⛔ restore-empty-mint: the restored install minted, but its log names no mint claim: the mint did not carry its device-slot claim"
    );
    feature_until(&mut sim, "restore-empty-mint: the restored install taking the slot its mint claimed", 480, |sim| {
        let _ = run_meshing(sim, &b, &["refresh"]);
        log(&b).contains("this device holds slot").then_some(())
    });
    let c = origin.restored_elsewhere_for_test("rem-third", &url0).unwrap_or_else(|e| panic!("the third install: {e}"));
    feature_until(&mut sim, "⛔ restore-empty-mint: a third install restored from the seed alone on node 0 finding the USDm", 480, |sim| {
        (feature_spendable(sim, &c) >= 1_000_000_000).then_some(())
    });
}

// The launch has one SAT custodian and two voting seats. A membership
// seat alone carries no custody. Compare both exact positions with each
// peer's public total without holding a runtime lock across an RPC.
fn paired_custody_weights(sim: &NetSim, ids: &[[u8; 32]; 2]) -> Option<[u64; 2]> {
    if ids[0] == ids[1] || sim.is_down(0) || sim.is_down(1) || !sim.one_chain_between(0, 1) {
        return None;
    }
    let read = |i: usize| {
        let weights = {
            let rt = sim.rt(i);
            let node = rt.node();
            if node.own_validator_id()? != ids[i] { return None; }
            let seats = node.validators();
            let weights = [u64::try_from(seats.bond_of(&ids[0])).ok()?, u64::try_from(seats.bond_of(&ids[1])).ok()?];
            if weights[0] == 0 || seats.custody_ids().len() != 1 + usize::from(weights[1] > 0) { return None; }
            weights
        };
        let report = feature_route(sim, i, "POST", "/takeover_cost", "{}");
        let sum = weights[0].checked_add(weights[1])?;
        (report["status"] == "OK" && report["custody_total_sat"].as_u64() == Some(sum)).then_some(weights)
    };
    let first = read(0)?;
    (read(1)? == first).then_some(first)
}

/// The first SAT position is already present at launch. The shipped
/// wallet bonds 0.03 SAT to the second node via bond_custody_through_wallet.
/// TWO-PARTY-REVIEWED: both nodes independently report both positions.
#[test]
fn sim_custody_a_quorum_forms_from_the_chain_and_grows_when_a_second_seat_bonds() {
    let launch = sim_launch();
    let mut sim = NetSim::testnet_launched(2, Physics::from_env(), 0xB0_2026_1211, &launch).with_band_double().with_measured_final_step().boot_from_disk_launched(&launch);
    one_chain_with_custody(&mut sim);
    let ids = [0usize, 1].map(|i| sim.rt(i).node().own_validator_id().expect("custody: missing validator identity"));
    assert!(sim.seat_sat_custody(0, 900_000), "custody: the founding seat could not bond its SAT");
    let founding = feature_until(&mut sim, "custody: both nodes must agree on the sole founding SAT position", 240, |s| {
        let [founder, second] = paired_custody_weights(s, &ids)?;
        (second == 0).then_some(founder)
    });
    assert!(sim.seat_sat_custody(1, 900_000), "custody: a second seat could not bond its SAT");
    // The second wallet can provision its own validator during bonding.
    // The original founder stays pinned across that transition.
    let second = sim.rt(1).node().own_validator_id().expect("custody: missing bonded identity");
    let ids = [ids[0], second];
    feature_until(&mut sim, "custody: both nodes must retain the founder and credit exactly 0.03 SAT to the second seat", 240, |s| {
        (paired_custody_weights(s, &ids)? == [founding, 3_000_000]).then_some(())
    });
}

// The isolated new market contains one offer. A positive HTTP response
// and a slot count alone say nothing about whether it reached the peer.
fn same_book_ask(local: &serde_json::Value, peer: &serde_json::Value, expected: &serde_json::Value) -> bool {
    let Some(level) = expected["level"].as_u64().filter(|n| *n < 64) else { return false };
    let Some(expires) = expected["expires"].as_u64().filter(|n| *n > 0) else { return false };
    let Some(bps) = local["fill_fee_bps"].as_u64() else { return false };
    let price = 268_435_456u64;
    let cost = u128::from(price) + (u128::from(price) * u128::from(bps)).div_ceil(10_000);
    if expected["paid"].as_u64().map(u128::from) != Some(cost) || local != peer { return false; }
    let Some(orders) = local["orders"].as_array() else { return false };
    let [ask] = orders.as_slice() else { return false };
    let slots = crate::order_book::LEVEL_SLOTS as u64;
    local["status"] == "OK" && local["level"] == level && local["slots"] == slots &&
        local["empty"].as_u64().and_then(|n| n.checked_add(1)) == Some(slots) &&
        ask["lot"] == 8_589_934_592u64 && ask["pay_b"] == price &&
        ask["expires_at_height"] == crate::order_book::snap_expiry(expires) &&
        ask["nullifier"].as_str().is_some_and(|s| s.len()==64 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b!=b'0'))
}

#[test]
fn an_empty_or_different_level_cannot_confirm_an_order() {
    let slots = crate::order_book::LEVEL_SLOTS;
    let ask = serde_json::json!({"level":0,"expires":12345,"paid":268703892});
    let level = serde_json::json!({"status":"OK","level":0,"slots":slots,"empty":slots-1,"fill_fee_bps":10,
        "orders":[{"lot":8589934592u64,"pay_b":268435456,"expires_at_height":12352,"nullifier":"ab".repeat(32)}]});
    assert!(same_book_ask(&level,&level,&ask));
    let mut empty = level.clone();
    empty["orders"] = serde_json::json!([]);
    empty["empty"] = slots.into();
    assert!(!same_book_ask(&empty,&empty,&ask));
    for key in ["pay_b","lot","expires_at_height","nullifier"] {
        let mut changed = level.clone();
        changed["orders"][0][key] = 0.into();
        assert!(!same_book_ask(&changed,&changed,&ask));
    }
    let mut changed = level.clone();
    changed["orders"][0]["nullifier"] = "cd".repeat(32).into();
    assert!(!same_book_ask(&level,&changed,&ask));
    changed["fill_fee_bps"] = 12.into();
    assert!(!same_book_ask(&changed,&changed,&ask));
}

/// ⭐⭐ WEB3-CONNECT — A WEBSITE CONNECTS A WALLET BY THE USER'S OWN APPROVAL, READS ONLY WHAT WAS APPROVED, AND A REFUSED SITE GETS NOTHING
/// (the `web3-connect` check, `net/web3_connect.py`, ported; lane speed5-tests 2026-12-11). The node's site host is the production
/// `SovereignServer` loaded with this tree's `sites/` and mirroring node 0 (what `usdmd-node serve-sites` runs), on a free loopback port
/// the wallet core is told (`MONEROUSD_SOVEREIGN_PORT`). The shipped wallet page and the shipped IonSwap site run `live_web3_connect`:
/// every step of the flow must pass (connect by approval, nothing read before it, a token created from the site, another site's token
/// refused); THE PEER HOLDS IT: node 1's token registry moves and both nodes stand on one root, and node 1 answers the level of the
/// resting order the site posted.
/// TWO-PARTY-REVIEWED: the site and wallet act through node 0; the token and the order are read on node 1.
#[test]
fn sim_ui_web3_connect_a_site_connects_by_approval_creates_a_token_and_the_peer_holds_it() {
    let mut sim = feature_mesh();
    price_source(&mut sim);
    let (url0, url1) = (sim.serve_rpc(0), sim.serve_rpc(1));
    let sites = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("sites");
    let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).expect("a free loopback port for the site host");
    std::env::set_var("MONEROUSD_NODE_URL", &url0);
    std::env::set_var("MONEROUSD_SOVEREIGN_PORT", port.to_string());
    let mut server = crate::sovereign::SovereignServer::new();
    let loaded = server.load_all(&sites).unwrap_or_else(|e| panic!("FIXTURE: the site host could not load {}: {e}", sites.display()));
    assert!(!loaded.is_empty(), "FIXTURE: {} holds no site bundle", sites.display());
    std::thread::spawn(move || {
        if let Err(e) = crate::sovereign::serve_mirroring_tip(server, port) {
            eprintln!("[web3-connect] the site host on 127.0.0.1:{port} stopped: {e}");
        }
    });
    let node_site = format!("http://127.0.0.1:{port}");
    assert!((0..50).any(|_| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() || { std::thread::sleep(std::time::Duration::from_millis(100)); false }), "FIXTURE: the site host never answered on {node_site}");
    let registry = |sim: &NetSim, i: usize| feature_route(sim, i, "GET", "/get_info", "")["token_registry_root"].clone();
    let before1 = registry(&sim, 1);
    let mut signals = PeerSignals::new();
    let stages = ["first_pool", "buy", "sell", "claim", "lock", "unlock", "remove_locked", "remove", "second_pool", "swap", "book_ask"];
    let second_pool = stages.len() - 3;
    let mut cash = PeerSignals::new();
    let args = serde_json::json!({ "sites_dir": sites.display().to_string(), "symbol": "WC00001", "wait_ms": 600_000,
        "call_wait_ms": 900_000, "node_site": node_site, "pool_observed": signals.dir, "cash_observed": cash.dir });
    let mut ui = pay_wallet_pair(&mut sim, PaymentNodes::Peers, "live_web3_connect", 125_000_000, 0,
        serde_json::json!({}), Some((url0, url1, args)));
    cash.confirm("website_payment");
    // Compare the public state on both nodes while each isolated movement
    // is still visible. No order ids or wallet balances leave the browser driver.
    let check_pools = |sim: &mut NetSim, pools: &[serde_json::Value]| {
        for p in pools {
            for key in ["creator_owed_token_atomic","creator_owed_usdm_atomic","locked_shares"] {
                assert!(p[key].as_str().and_then(|v| v.parse::<u128>().ok()).is_some());
            }
            assert!(p["batch"].as_u64().is_some());
            assert!(p["token"].as_str().is_some_and(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())));
            assert!(p["settled_through"].as_u64().is_some());
            for key in ["token_atomic","usdm_atomic","shares"] {
                assert!(p[key].as_str().and_then(|v| v.parse::<u128>().ok()).is_some_and(|n| n > 0));
            }
        }
        feature_until(sim, "web3-connect: both nodes hold the observed reserves and creator fees", 240, |s| {
            for p in pools {
                let body = serde_json::json!({"token":p["token"]}).to_string();
                for i in 0..2 {
                    let read = feature_route(s, i, "POST", "/ion/pool", &body);
                    let row = &read["pool"];
                    // Compare the units and quantities. The displayed "passed"
                    // flag can change at the minute boundary between reads.
                    let expected = p["locks"].as_array()?;
                    let actual = row["locks"].as_array()?;
                    if expected.len() != actual.len() || expected.iter().zip(actual).any(|(a,b)| {
                        a["unit"].as_u64().is_none() || a["shares"].as_str().is_none() ||
                        a["unit"] != b["unit"] || a["shares"] != b["shares"]
                    }) { return None; }
                    if read["status"] != "OK" || read["ready"] != true || read["found"] != true || read["pending"] != 0 ||
                        row["settled_through"].as_u64()? < p["settled_through"].as_u64()? ||
                        ["token","token_atomic","usdm_atomic","shares","locked_shares","creator_owed_token_atomic","creator_owed_usdm_atomic","batch"].iter().any(|key| row[*key] != p[*key]) {
                        return None;
                    }
                }
            }
            Some(())
        });
    };
    let mut observed = Vec::new();
    let mut swap_pools = None;
    let (mut verdict, mut created) = (None::<serde_json::Value>, String::new());
    let wall = std::time::Instant::now();
    while wall.elapsed().as_secs() < 1_500 && verdict.is_none() {
        while let Ok(v) = ui.rx.try_recv() {
            match v.get("t").and_then(|x| x.as_str()) {
                Some("emit") => {
                    assert!(v.get("address").is_none(), "web3-connect: only the original funding is allowed");
                    if let Some(c) = v.get("created").and_then(|c| c.as_str()) {
                        created = c.to_string();
                    }
                    if let Some(o) = v.get("order_posted") {
                        assert!(signals.sent.last() == Some(&"swap") && !created.is_empty());
                        assert!(o["give"] == created && o["get"] == "0".repeat(48));
                        let body = serde_json::json!({"asset_a":o["give"],"asset_b":o["get"],"level":o["level"]}).to_string();
                        feature_until(&mut sim, "web3-connect: both books must hold the same priced offer before a fill", 240, |s| {
                            let local = feature_route(s, 0, "POST", "/book_level", &body);
                            let peer = feature_route(s, 1, "POST", "/book_level", &body);
                            same_book_ask(&local, &peer, o).then_some(())
                        });
                        signals.confirm("book_ask");
                    }
                    if let Some(p) = v.get("settled_pool") {
                        let index = observed.len();
                        assert!(index <= second_pool && v["stage"] == stages[index]);
                        if index > 0 {
                            assert!((p["token"] == observed[0]) == (index < second_pool), "unexpected pool for this stage");
                        }
                        check_pools(&mut sim, std::slice::from_ref(p));
                        observed.push(p["token"].clone());
                        signals.confirm(stages[index]);
                    }
                    if let Some(rows) = v.get("swap_pools") {
                        assert!(swap_pools.replace(rows.clone()).is_none(), "duplicate swap evidence");
                        let pair = rows.as_array().expect("public swap observations");
                        assert!(observed.len() == second_pool + 1 && pair.len() == 2);
                        assert!(pair[0]["token"] == observed[0] && pair[1]["token"] == observed[second_pool]);
                        check_pools(&mut sim, pair);
                        signals.confirm("swap");
                    }
                }
                _ if v.get("ok").is_some() || v.get("steps").is_some() => verdict = Some(v),
                _ => {}
            }
        }
        sim.run(500, 10_000);
    }
    let verdict = verdict.unwrap_or_else(|| panic!("⛔ web3-connect: the flow gave no verdict"));
    let first_bad = verdict["steps"].as_array().and_then(|s| s.iter().find(|x| x["ok"] != serde_json::json!(true)).cloned());
    assert!(first_bad.is_none() && verdict["ok"] == true && verdict["payment_verified"] == true,
        "web3-connect: connected-site payment or a later website step failed");
    assert!(!created.is_empty(), "⛔ web3-connect: the flow passed its steps and reported no created token");
    // Only public pool fields cross this boundary. A wallet's own receipt
    // cannot decide that a second node has applied the swap to both pools.
    let pools = swap_pools.expect("web3-connect requires a final two-pool swap");
    assert_eq!(signals.sent, stages, "all peer observations must precede the next wallet action");
    let pools = pools.as_array().expect("two observed pools");
    assert_eq!(pools.len(), 2);
    assert_ne!(pools[0]["token"], pools[1]["token"]);
    assert_eq!(observed.len(), second_pool + 1, "all trades and share movements must settle");
    assert!(observed[..second_pool].iter().all(|token| *token == pools[0]["token"]));
    assert!(observed[second_pool] == pools[1]["token"]);
    check_pools(&mut sim, pools);
    feature_until(&mut sim, "⛔ web3-connect: the token the site created in node 1's registry, both nodes on one root", 240, |s| {
        let (r0, r1) = (registry(s, 0), registry(s, 1));
        (r1 != before1 && r0 == r1).then_some(())
    });
}

/// ⭐ price — VALIDATORS PRICE AN ASSET AND BOTH NODES APPLY ONE MARK (the `price` check, `net/price.py`, ported; lane speed5-tests
/// 2026-12-11). Nobody types a price: the founding seat samples the price relays (the simulator's relay double, `price_source`)
/// and the mark is published at 2/3 of bond. Passes only when both nodes' `/price_marks` stand on one non-empty set of marks and
/// every registered bridge asset agrees with each node's own current mark, including its scale and epoch.
/// TWO-PARTY-REVIEWED: each node's own `/price_marks` route answers for itself.
#[test]
fn sim_price_validators_price_bitcoin_and_both_nodes_stand_on_one_mark() {
    let mut sim = feature_mesh();
    price_source(&mut sim);
    let marks = current_registry_marks(&mut sim);
    assert!(
        (0..2).all(|i| sim.rt(i).node().price_mark_for(crate::peg::NATIVE_PEG_ASSET_ID).is_some()),
        "⛔ price: the nodes agree on marks {marks} but not both hold the chain's Bitcoin mark"
    );
    // The wallet reads node 1. Judge its prices and the minimum backing
    // for 1.00000001 USDm with node 0's ledger, without a purchase.
    let wallet = feature_wallet(&mut sim, 1, "prices");
    let handle = wallet.clone_handle();
    let lines = sim.run_while(90, move || handle.run(&["bridgeprices"]))
        .expect("the wallet price read completed").expect("the wallet answered");
    let answer = harness_op(&lines, "bridgeprices").expect("wallet registry price read");
    let rows = answer.as_array().expect("wallet price rows");
    assert_eq!(rows.len(), crate::bridge_assets::COINS.len());
    let peer = sim.rt(0);
    let node = peer.node();
    for coin in crate::bridge_assets::COINS {
        let row = rows.iter().find(|r| r["display"]["asset"] == coin.ticker).expect("wallet priced this coin");
        let ledger = coin.psm_ledger.expect("the coin has a USDm ledger");
        let peg = node.peg();
        let mark = node.price_mark_for(coin.price_mark).expect("peer still holds the mark");
        let reference = peg.reference_price(ledger).expect("peer reference");
        let ratio = peg.required_ratio_bps(ledger).expect("peer ratio");
        let sweep = match coin.address_kind {
            crate::bridge_assets::AddressKind::NativeRest => 2 * crate::btc_tx::DEPOSIT_SWEEP_FEE_MIN_SATS,
            _ => 0,
        };
        let micro = crate::bridge_assets::micro_dollars(coin.decimals, mark.price).expect("peer display amount");
        assert!(price_wallet_matches(row, micro, mark.epoch_id, reference, ratio, sweep,
            |units| peg.mint_is_covered_by_priced_deposit(ledger, units, 100_000_001)),
            "wallet price or backing differs from the peer for {}", coin.ticker);
    }
    eprintln!("[price] both nodes and the wallet agree on the registry marks and minimum backing: {marks}");
}

fn price_wallet_matches(row: &serde_json::Value, micro: u128, epoch: u64, reference: u128, ratio: u32,
                        sweep: u64, covered: impl Fn(u128) -> bool) -> bool {
    let Some(units) = row["deposit"].as_u64().and_then(|d| d.checked_sub(sweep)).map(u128::from) else { return false };
    let Some(usd) = row["display"]["usd"].as_f64() else { return false };
    usd.is_finite() && micro > 0 && (usd * 1_000_000.0 - micro as f64).abs() < 1.0 &&
        row["display"]["epoch"].as_u64() == Some(epoch) && row["epoch"].as_u64() == Some(epoch) &&
        reference > 0 && row["reference"] == reference.to_string() &&
        row["scale"] == crate::liquidation::PRICE_SCALE.to_string() &&
        ratio > 0 && row["ratio"].as_u64() == Some(u64::from(ratio)) &&
        row["sweep"].as_u64() == Some(sweep) && units > 0 && covered(units) && !covered(units - 1)
}

/// ⭐ ops:signed-updates (the chain half; the byte-identical build half is decided by building the release twice, keyed by its
/// commit) — a node offers a release only once ≥ `BUILDERS_TO_OFFER` (3) builders of the set attest it, the attestations travel as
/// chain objects (posted to node 0, read on node 1), and an attestation by a key outside the set, or a signature over other bytes,
/// is refused at the door.
/// TWO-PARTY-REVIEWED: attestations are posted to node 0 and the offer is read on node 1.
#[test]
fn sim_feature_signed_updates_a_release_is_offered_only_at_three_builders() {
    use crate::release_attestation_tx::{attestation_msg, set_builders_for_test, ReleaseAttestationTx, BUILDERS_TO_OFFER};
    let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..4).map(|_| crate::pqauth::ml_dsa_keypair()).collect();
    set_builders_for_test(Some(keys[..3].iter().map(|(pk, _)| crate::pqauth::pubkey_id(pk)).collect()));
    let mut sim = feature_mesh();
    let release = *blake3::hash(b"sim-signed-updates-release").as_bytes();
    let (version, notes) = ("9.9.9-sim", "a release three builders reproduced");
    let attest = |k: &(Vec<u8>, Vec<u8>), version: &str| -> String {
        let sig = crate::pqauth::ml_dsa_sign(&attestation_msg(&release, version, notes, false), &k.1).expect("ML-DSA signs");
        let t = ReleaseAttestationTx { release_hash: release, version: "9.9.9-sim".into(), notes: notes.into(), emergency: false, builder_pk: k.0.clone(), sig };
        // The builder submits the canonical payload. The publishing node adds the chain frame.
        format!(r#"{{"object_hex":"{}"}}"#, hexs(&t.encode()))
    };
    let post = |sim: &NetSim, body: &str| sim.rpc(0, "POST", "/submit_release_attestation", body);
    let rel_hex = hexs(&release);
    let offered = |sim: &NetSim| -> Option<u64> {
        let v = feature_route(sim, 1, "GET", "/release_attestations", "");
        v["releases"].as_array()?.iter().find(|r| r["release_hash"].as_str() == Some(rel_hex.as_str()))?["builders"].as_u64()
    };
    // a key outside the builder set, and a signature over another version, are refused at the door
    let (code, body) = post(&sim, &attest(&keys[3], version));
    assert_eq!(code, 422, "a well-formed outsider must reach the builder check: {body}");
    assert!(body.contains("RELEASE_ATTESTATION_REFUSED"), "{body}");
    let (code, body) = post(&sim, &attest(&keys[0], "6.6.6-forged"));
    assert_eq!(code, 422, "a wrong-version signature must reach the signature check: {body}");
    assert!(body.contains("RELEASE_ATTESTATION_REFUSED"), "{body}");
    for k in &keys[..BUILDERS_TO_OFFER - 1] {
        let (code, body) = post(&sim, &attest(k, version));
        assert_eq!(code, 200, "a builder of the set attests: {body}");
    }
    sim.run(60_000, 10_000);
    assert_eq!(offered(&sim), None, "⛔ ops:signed-updates: node 1 offers a release only {} builders attest", BUILDERS_TO_OFFER - 1);
    let (code, body) = post(&sim, &attest(&keys[BUILDERS_TO_OFFER - 1], version));
    assert_eq!(code, 200, "the third builder attests: {body}");
    let n = feature_until(&mut sim, "node 1 offering the release three builders attest", 120, |sim| offered(sim));
    assert_eq!(n, BUILDERS_TO_OFFER as u64, "node 1 counts each builder once");
    set_builders_for_test(None);
}
