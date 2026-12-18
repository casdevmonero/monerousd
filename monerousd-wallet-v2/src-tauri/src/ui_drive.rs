// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
// ⭐ THE UI DRIVER (R7): drives the SHIPPED front end (`../dist`) in headless Chromium through `../ui-pins/driver.mjs`, with
// every `invoke` dispatched through `tauri::test`'s mock runtime into the real wallet core (`wallet_invoke_handler!()`).
// LAYER 1 (`ui_pins`, tests): no node — a value-moving command is recorded at the core's door and refused, never run.
// LAYER 2 (the `ui-harness` binary, `--features ui-harness`): the core talks to a REAL node the simulator serves, and a
// value-moving command RUNS (the `unattended-test` build compiles the biometric prompt out), so a flow's effect is asserted
// on the node and its peer by the simulator that spawned the harness.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

/// A flow's verdict as the driver reported it, plus what the harness itself saw on the wire.
pub struct FlowRun {
    pub report: serde_json::Value,
    pub invoked: Vec<String>,
}

#[cfg(test)]
#[test]
fn driver_success_requires_complete_matching_steps() {
    let run = |steps: serde_json::Value| FlowRun {
        report: serde_json::json!({"t":"result","ok":true,"steps":steps}),
        invoked: Vec::new(),
    };
    assert!(run(serde_json::json!([{"name":"read receipt","ok":true}])).ok());
    assert!(!run(serde_json::json!([])).ok());
    assert!(!run(serde_json::json!([{"name":"read receipt","ok":false}])).ok());
    assert!(!run(serde_json::json!([{"name":"read receipt"}])).ok());
    assert!(!run(serde_json::json!([{"ok":true}])).ok());
}

impl FlowRun {
    pub fn ok(&self) -> bool {
        self.report["t"] == "result" && self.report["ok"] == true &&
            self.report["steps"].as_array().is_some_and(|steps| !steps.is_empty() && steps.iter().all(|s| {
                s["ok"] == true && s["name"].as_str().is_some_and(|name| !name.trim().is_empty())
            }))
    }
    /// The names of the steps the driver reported as failed (a report with no step list fails as `<no steps>`).
    pub fn failed_steps(&self) -> Vec<String> {
        let Some(steps) = self.report.get("steps").and_then(|s| s.as_array()) else {
            return vec!["<no steps>".into()];
        };
        steps
            .iter()
            .filter(|s| s.get("ok").and_then(|v| v.as_bool()) != Some(true))
            .map(|s| match s.get("name").and_then(|n| n.as_str()) {
                Some(n) => n.to_string(),
                None => format!("<unnamed step {s}>"),
            })
            .collect()
    }
}

/// A core answer rewritten before the page sees it — the planted defect a harness must catch.
pub type Tamper = fn(&str, &mut serde_json::Value);

/// The wallet core is process-global (`WALLET`, the note store), so flows run one at a time.
pub static FLOW_LOCK: Mutex<()> = Mutex::new(());
/// The real HOME, captured before the harness isolates it (the driver finds its browser under it).
pub static REAL_HOME: OnceLock<String> = OnceLock::new();

/// A PID can outlive a test in the form of an earlier run's directory.
/// Claim an empty home atomically. A collision leaves the old install intact.
fn fresh_ui_home(root: &Path, pid: u32) -> std::io::Result<PathBuf> {
    use std::io::ErrorKind;
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    for slot in 0..=u16::MAX {
        let dir = root.join(format!("ui-pins-{pid}-{slot}"));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(ErrorKind::AlreadyExists, "no fresh UI test home"))
}

#[test]
fn reused_process_id_keeps_ui_installs_separate() {
    let first = fresh_ui_home(&std::env::temp_dir(), std::process::id()).unwrap();
    let marker = first.join("previous-install");
    std::fs::write(&marker, []).unwrap();
    let second = fresh_ui_home(&std::env::temp_dir(), std::process::id()).unwrap();
    assert_ne!(first, second);
    assert!(marker.exists() && !second.join("previous-install").exists());
    std::fs::remove_file(marker).unwrap();
    std::fs::remove_dir(first).unwrap();
    std::fs::remove_dir(second).unwrap();
}

/// Isolate the core from this machine once per process: a fresh per-process data dir and HOME (reserved together;
/// the seed file and note store never touch the user's real wallet), and a node URL on a closed loopback port (no node —
/// LAYER 1).
pub fn isolate_core() {
    isolate_core_with_node(None);
}

/// [`isolate_core`] with the node the core talks to: `None` = a closed loopback port (LAYER 1), `Some(url)` = a real node
/// (LAYER 2).
pub fn isolate_core_with_node(node_url: Option<&str>) {
    REAL_HOME.get_or_init(|| {
        let home = std::env::var("HOME").expect("HOME names the user's home (the driver's browser cache lives under it)");
        let dir = fresh_ui_home(&std::env::temp_dir(), std::process::id()).expect("fresh UI test home");
        let url = match node_url {
            Some(u) => u.to_string(),
            None => {
                let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
                let port = closed.local_addr().expect("its port").port();
                drop(closed);
                format!("http://127.0.0.1:{port}")
            }
        };
        std::env::set_var("MONEROUSD_WALLET_DATA", &dir);
        std::env::set_var("HOME", &dir);
        std::env::set_var("MONEROUSD_NODE_URL", &url);
        // the core's `node_url()` reads this ahead of its `LazyLock`, which an earlier test may have frozen at the live :27780
        // (a test binary only: the ui-harness binary sets the env before anything reads it)
        #[cfg(test)]
        let _ = crate::TEST_NODE_URL.set(url);
        home
    });
}

pub fn wallet_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("monerousd-wallet-v2").to_path_buf()
}

/// `playwright-core`: `MONEROUSD_PLAYWRIGHT_CORE`, else the nearest `monerousd-ide/node_modules/playwright-core` above
/// this crate. Missing is a FAILURE with its cause, never a skip.
pub fn playwright_core() -> PathBuf {
    if let Ok(p) = std::env::var("MONEROUSD_PLAYWRIGHT_CORE") {
        return PathBuf::from(p);
    }
    let mut d = Some(wallet_root());
    while let Some(dir) = d {
        let c = dir.join("monerousd-ide/node_modules/playwright-core");
        if c.join("package.json").is_file() {
            return c;
        }
        d = dir.parent().map(Path::to_path_buf);
    }
    panic!("playwright-core not found: set MONEROUSD_PLAYWRIGHT_CORE or install it under monerousd-ide/node_modules");
}

/// Answer one `invoke` through the shipped command list, as the desktop app's IPC would. An answer that is not JSON is
/// an error the page sees, never a null.
pub fn dispatch(
    wv: &tauri::WebviewWindow<tauri::test::MockRuntime>,
    cmd: &str,
    args: serde_json::Value,
) -> Result<serde_json::Value, serde_json::Value> {
    let req = tauri::webview::InvokeRequest {
        cmd: cmd.into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        url: "tauri://localhost".parse().expect("the app origin"),
        body: tauri::ipc::InvokeBody::Json(args),
        headers: Default::default(),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
    };
    let body = tauri::test::get_ipc_response(wv, req)?;
    body.deserialize::<serde_json::Value>()
        .map_err(|e| serde_json::Value::String(format!("UI_PIN: {cmd} answered a body that is not JSON: {e}")))
}

/// Drive one flow of `../ui-pins/driver.mjs` against the real core; `tamper` plants a defect in the core's answers.
pub fn drive(flow: &str, tamper: Option<Tamper>) -> FlowRun {
    drive_with(flow, tamper, None)
}

/// `drive` with `plant` naming a defect the driver plants in the served `app.js` (its `PLANTS`).
///
/// A value-moving command is recorded at the core's door and answered with a refusal, never run: the shipped core asks
/// for Touch ID before it moves value, and a harness must not raise the Mac's real system prompt. The claim these flows
/// make is what the page did BEFORE the core was asked, so the record at the door is the whole evidence.
pub fn drive_with(flow: &str, tamper: Option<Tamper>, plant: Option<&str>) -> FlowRun {
    drive_mode(flow, tamper, plant, false)
}

/// ⭐ LAYER 2: drive `flow` against the node the core was isolated to, RUNNING every value-moving command (the simulator
/// asserts its effect on the node and its peer).
pub fn drive_live(flow: &str) -> FlowRun {
    let mut run = drive_mode(flow, None, None, true);
    if matches!(flow, "live_send" | "live_send_change" | "live_restore") && run.ok()
        && run.report["debits_verified"].as_u64().is_some_and(|n| n > 0) {
        let pairing = (|| {
            let args: serde_json::Value = serde_json::from_str(&std::env::var("UI_PIN_ARGS").ok()?).ok()?;
            let opening = args["cash_opening_atomic"].as_u64()?;
            let scope = crate::receipt_scope().ok()?;
            let credits = crate::received_credits(&scope.0).ok()?;
            let nonce = rand::random::<[u8; 32]>();
            let tag = {
                let sent = crate::SENT_LOG.lock().ok()?;
                final_sender_tag(sent.iter().filter(|r| r.key_id == scope.1), &credits, opening, nonce)?
            };
            if crate::receipt_scope().ok()? != scope { return None; }
            let mut pairing = serde_json::json!({"nonce": nonce, "tag": tag});
            if flow == "live_send_change" || args["recover_change"] == true {
                // The check above already established one final unspent change.
                // Compare it with the folded second spend using a fresh challenge.
                let nonce = rand::random::<[u8; 32]>();
                let mut unspent = credits;
                unspent.retain(|c| !c.spent);
                let tag = final_cash_tag(&unspent, nonce)?;
                pairing["change"] = serde_json::json!({"nonce":nonce, "tag":tag});
            }
            Some(pairing)
        })();
        run.report["sender_pairing"] = pairing.unwrap_or(serde_json::Value::Null);
    }
    if run.ok() && ((flow == "live_receive_final" && run.report["credit_verified"] == true)
        || (flow == "live_pos_charge" && run.report["merchant_fee_verified"] == true)) {
        // Only the simulator receives a one-use comparison, never the page.
        // This isolated recipient has no opening cash and makes no sends.
        let pairing = crate::receipt_scope().ok().and_then(|scope| {
            let credits = crate::received_credits(&scope.0).ok()?;
            if crate::receipt_scope().ok()? != scope { return None; }
            let nonce = rand::random::<[u8; 32]>();
            let tag = final_cash_tag(&credits, nonce)?;
            Some(serde_json::json!({"nonce": nonce, "tag": tag}))
        });
        run.report["cash_pairing"] = pairing.unwrap_or(serde_json::Value::Null);
    }
    if matches!(flow, "live_add_btc" | "live_restore") && run.ok() && run.report.get("mint_atomic").is_some() {
        let pairing = (|| {
            let expected = run.report["mint_atomic"].as_u64()?;
            let scope = crate::receipt_scope().ok()?;
            let mut credits = crate::received_credits(&scope.0).ok()?;
            let original = flow == "live_add_btc";
            let nonce = if original {
                rand::random::<[u8; 32]>()
            } else {
                let args: serde_json::Value = serde_json::from_str(&std::env::var("UI_PIN_ARGS").ok()?).ok()?;
                serde_json::from_value::<[u8; 32]>(args["mint_nonce"].clone()).ok()?
            };
            let orders = original.then(|| {
                let owner = hex::encode(scope.1);
                crate::read_swaps().into_iter().filter(|s| s.key_id_hex == owner).collect::<Vec<_>>()
            });
            let tag = final_mint_tag(&mut credits, orders.as_deref(), expected, nonce)?;
            if crate::receipt_scope().ok()? != scope { return None; }
            Some(serde_json::json!({"nonce":nonce,"tag":tag}))
        })();
        run.report["mint_pairing"] = pairing.unwrap_or(serde_json::Value::Null);
    }
    if matches!(flow, "live_xmr_exit" | "live_btc_exit") && run.ok() {
        let pairing = (|| {
            let owner = crate::current_key_id_hex()?;
            let plans = crate::read_cashouts();
            let mut redemptions = plans.iter().filter(|p| p.key_id_hex == owner && p.redeems.is_some());
            let plan = redemptions.next()?;
            if redemptions.next().is_some() || crate::current_key_id_hex()? != owner { return None; }
            redemption_pairing(plan, rand::random())
        })();
        run.report["redemption_pairing"] = pairing.unwrap_or(serde_json::Value::Null);
    }
    run
}

// Only a one-use comparison leaves the wallet. Read the completed journal
// independently of the submission answer, before the test process exits.
fn redemption_pairing(plan: &crate::CashOutPlan, nonce: [u8; 32]) -> Option<serde_json::Value> {
    let swap = plan.redeems.as_deref()?;
    let dest = &plan.pieces.first()?.payout_to;
    if !crate::redeem_all_burned(plan) || swap.is_empty() || dest.is_empty() || plan.plan_id.is_empty() {
        return None;
    }
    let budget = crate::usdm_to_atomic(plan.usdm_requested).ok()?;
    let burns: Vec<_> = plan.pieces.iter().map(|p| p.burn_atomic).collect();
    let change = crate::cash_out_remainder(budget, burns.iter().copied())?;
    if crate::atomic_to_usdm(change) != plan.remainder_usdm { return None; }
    let mut tags = std::collections::BTreeSet::new();
    for p in &plan.pieces {
        let tag: [u8; 32] = hex::decode(&p.escrow_tag_hex).ok()?.try_into().ok()?;
        if &p.payout_to != dest || p.burn_atomic == 0 || tag == [0; 32] || !tags.insert(tag)
            || p.escrow_value != p.burn_atomic.checked_add(crate::P2P_FEE_ATOMIC)? { return None; }
    }
    let fees = u64::try_from(crate::cash_out_fees(burns.len())).ok()?;
    let bytes = serde_json::to_vec(&("redeem-v1", &plan.asset, swap, &plan.plan_id, dest, budget, change, fees, burns, tags)).ok()?;
    let tag = *blake3::keyed_hash(&nonce, &bytes).as_bytes();
    Some(serde_json::json!({"nonce":nonce,"tag":tag}))
}

// The original install joins the isolated deposit journal to its final
// notes. The restored install has only a scan. Compare both sets through
// the existing one-use cash tag without sending either note list.
fn final_mint_tag(
    credits: &mut Vec<crate::ReceivedCredit>, orders: Option<&[crate::SwapRec]>, expected: u64, nonce: [u8; 32],
) -> Option<[u8; 32]> {
    if expected == 0 || nonce == [0; 32] { return None; }
    let total = credits.iter().filter(|c| c.asset == crate::pq::USDM_ASSET_TAG)
        .try_fold(0u64, |sum, c| sum.checked_add(c.amount))?;
    if total != expected { return None; }
    let tag = final_cash_tag(credits, nonce)?;
    if let Some(swaps) = orders {
        let mut ids = std::collections::BTreeSet::new();
        if swaps.is_empty() || swaps.iter().any(|s| s.asset != "BTC" || s.swap_id.is_empty() || !ids.insert(&s.swap_id)) {
            return None;
        }
        let matched = crate::reconcile_mint_receipts(swaps, credits);
        if matched.len() != swaps.len() || credits.iter().any(|c| c.asset == crate::pq::USDM_ASSET_TAG) {
            return None;
        }
    }
    Some(tag)
}

// Test process only. Bind each amount to the actual note, independently of
// sender data. No commitment or amount list leaves the receiving wallet.
fn final_cash_tag(credits: &[crate::ReceivedCredit], nonce: [u8; 32]) -> Option<[u8; 32]> {
    let mut notes = std::collections::BTreeMap::new();
    for credit in credits.iter().filter(|c| c.asset == crate::pq::USDM_ASSET_TAG) {
        let cm = credit.cm?;
        if !credit.settled || credit.spent || credit.amount == 0 || cm == [0; 32] ||
            notes.insert(cm, credit.amount).is_some() {
            return None;
        }
    }
    cash_notes_tag(notes, nonce)
}

// The NetSim wallet binary and UI binary share this module. Only a
// per-comparison tag crosses the local pipe. Ignore spent history, but
// include each remaining note so equal totals cannot mask a different set.
pub fn unspent_cash_view(challenge: &str) -> Result<serde_json::Value, String> {
    let nonce = hex::decode(challenge).ok().and_then(|b| <[u8; 32]>::try_from(b).ok())
        .filter(|n| *n != [0; 32]).ok_or("Invalid cash comparison")?;
    let scope = crate::receipt_scope()?;
    let mut credits = crate::received_credits(&scope.0)?;
    if crate::receipt_scope()? != scope { return Err("Wallet changed during the comparison".into()); }
    credits.retain(|c| !c.spent && c.asset == crate::pq::USDM_ASSET_TAG);
    let amount = credits.iter().try_fold(0u64, |sum, c| sum.checked_add(c.amount)).ok_or("Invalid total")?;
    let tag = final_cash_tag(&credits, nonce).ok_or("Cash receipts incomplete")?;
    Ok(serde_json::json!({"nonce":nonce, "tag":tag, "atomic":amount}))
}

// A direct native mint creates an order leaf, never a cash note. Compare
// only the leaf this wallet can select, without exporting its identifiers.
pub fn unspent_bridge_view(coin: &str, challenge: &str) -> Result<serde_json::Value, String> {
    let nonce = hex::decode(challenge).ok().and_then(|b| <[u8; 32]>::try_from(b).ok())
        .filter(|n| *n != [0; 32]).ok_or("Invalid bridge comparison")?;
    let row = usdmd_node::bridge_assets::by_ticker(coin).ok_or("Unknown bridge asset")?;
    let asset = usdm_decider::whir_rec_block::wrapped_asset_tag_u32(row.coin_ledger);
    let scope = crate::receipt_scope()?;
    let balance = crate::wallet_balance_impl()?;
    if crate::receipt_scope()? != scope { return Err("Wallet changed during the comparison".into()); }
    let spent = crate::PROVEN_SPENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let leaves = crate::order_leaves::spendable(&scope.0, &spent);
    let mut held = leaves.iter().filter(|leaf| leaf.asset == asset);
    let leaf = held.next().ok_or("Missing bridge credit")?;
    let key = crate::asset_tag_hex(&asset);
    if held.next().is_some() || leaf.amount == 0 || leaf.cm() == [0; 32]
        || leaf.note.len() != usdmd_node::cover::PQ_NOTE_BYTES
        || balance["balance_verified"] != true || balance["verdict"] != "verified"
        || balance["bridge_coins_atomic"][&key].as_u64() != Some(leaf.amount)
        || crate::receipt_scope()? != scope { return Err("Incomplete direct mint comparison".into()); }
    let digest = usdmd_node::hash::Hash32::hash(&leaf.note).0;
    let bytes = serde_json::to_vec(&("native-order-v1", row.ticker, leaf.amount, leaf.cm(), digest))
        .map_err(|_| "Invalid bridge credit")?;
    let tag = *blake3::keyed_hash(&nonce, &bytes).as_bytes();
    Ok(serde_json::json!({"nonce":nonce,"tag":tag}))
}

// The one-input Send journeys start from one known note. Each later send
// must use the last change. Only a private comparison of paid notes leaves
// this fixture. The final change must also be present in the wallet scan.
fn final_sender_tag<'a>(rows: impl Iterator<Item=&'a crate::SentRec>, credits: &[crate::ReceivedCredit],
    mut balance: u64, nonce: [u8; 32]) -> Option<[u8; 32]> {
    let mut notes = std::collections::BTreeMap::new();
    let mut change: Option<&str> = None;
    for r in rows {
        let [input] = r.in_cms_hex.as_slice() else { return None };
        balance = balance.checked_sub(r.amount)?.checked_sub(crate::P2P_FEE_ATOMIC)?;
        if r.dropped || r.amount == 0 || r.recipient_cm == [0; 32] || input.is_empty()
            || change.is_some_and(|cm| cm != input.as_str()) || input == &r.change_cm_hex
            || r.change != balance || notes.insert(r.recipient_cm, r.amount).is_some() { return None; }
        change = Some(&r.change_cm_hex);
    }
    let mut remaining = credits.iter().filter(|c| c.asset == crate::pq::USDM_ASSET_TAG && !c.spent && c.amount != 0);
    let last = remaining.next()?;
    let cm = last.cm?;
    if !last.settled || remaining.next().is_some() || last.amount != balance || cm == [0; 32]
        || notes.contains_key(&cm) || change? != hex::encode(cm) { return None; }
    cash_notes_tag(notes, nonce)
}

fn cash_notes_tag(notes: std::collections::BTreeMap<[u8; 32], u64>, nonce: [u8; 32]) -> Option<[u8; 32]> {
    if notes.is_empty() { return None; }
    let mut hash = blake3::Hasher::new_keyed(&nonce);
    hash.update(b"netsim-final-cash-v1");
    for (cm, amount) in notes {
        hash.update(&cm);
        hash.update(&amount.to_le_bytes());
    }
    Some(*hash.finalize().as_bytes())
}

#[test]
fn final_cash_compares_each_amount_with_its_own_unspent_note() {
    let note = |id, amount| crate::ReceivedCredit { cm: Some([id; 32]), amount, asset: crate::pq::USDM_ASSET_TAG,
        settled: true, spent: false, reward: false, height: 8 };
    let seal = |rows: &[crate::ReceivedCredit]| final_cash_tag(rows, [1; 32]);
    let expected = seal(&[note(1, 3), note(2, 5)]);
    assert!(expected.is_some());
    assert_eq!(expected, seal(&[note(2, 5), note(1, 3)]));
    assert_ne!(expected, seal(&[note(1, 5), note(2, 3)]));
    assert_ne!(expected, seal(&[note(1, 3), note(3, 5)]));
    assert!(seal(&[note(1, 3), note(1, 5)]).is_none());
    assert!(seal(&[crate::ReceivedCredit { spent: true, ..note(1, 3) }]).is_none());
    assert!(seal(&[crate::ReceivedCredit { settled: false, ..note(1, 3) }]).is_none());
    assert!(seal(&[]).is_none());
}

// A controlled, otherwise idle wallet. Compare by commitment inside this
// process. Neither the page nor the simulator gets the wallet's note list.
fn delegation_note_returned(
    before: &[crate::ReceivedCredit], after: &[crate::ReceivedCredit],
    sat: [u64; 3], locked: [u64; 3], liquid: u64, principal: u64,
) -> bool {
    if sat == locked || liquid == 0 || principal == 0 { return false; }
    let snapshot = |credits: &[crate::ReceivedCredit]| {
        let mut seen = std::collections::BTreeSet::new();
        let mut ordinary = std::collections::BTreeMap::new();
        let mut pending = None;
        for c in credits.iter().filter(|c| c.asset == sat || c.asset == locked) {
            let cm = c.cm?;
            if cm == [0; 32] || !seen.insert(cm) { return None; }
            if c.spent { continue; }
            if c.amount == 0 || !c.settled || c.reward { return None; }
            if c.asset == sat {
                ordinary.insert(cm, c.amount);
            } else if pending.replace((cm, c.amount)).is_some() {
                return None;
            }
        }
        Some((seen, ordinary, pending))
    };
    let Some((seen, original, Some((_, due)))) = snapshot(before) else { return false };
    let Some((_, mut remaining, None)) = snapshot(after) else { return false };
    if due != principal || original.values().try_fold(0u64, |a, b| a.checked_add(*b)) != Some(liquid) {
        return false;
    }
    for (cm, amount) in original {
        if remaining.remove(&cm) != Some(amount) { return false; }
    }
    remaining.len() == 1 && remaining.iter().all(|(cm, amount)| !seen.contains(cm) && *amount == principal)
}

#[test]
fn delegation_requires_a_new_final_note_and_intact_opening_sat() {
    let (sat, locked) = ([1; 3], [2; 3]);
    let note = |id, asset, amount| crate::ReceivedCredit { cm: Some([id; 32]), amount, asset,
        settled: true, spent: false, reward: false, height: 1 };
    let check = |before: &[crate::ReceivedCredit], after: &[crate::ReceivedCredit]|
        delegation_note_returned(before, after, sat, locked, 200_000, 50_000);
    let old = || note(1, sat, 200_000);
    let waiting = || note(2, locked, 50_000);
    let paid = || note(3, sat, 50_000);
    let opening = [old(), waiting()];
    assert!(check(&opening, &[old(), paid()]));
    assert!(check(&opening, &[paid(), old(), crate::ReceivedCredit { spent: true, ..waiting() }]));
    assert!(!check(&[old()], &[old(), paid()]));
    assert!(!check(&[old(), note(2, [3; 3], 50_000)], &[old(), paid()]));
    assert!(!check(&[old(), note(2, locked, 49_999)], &[old(), paid()]));
    assert!(!check(&[old(), waiting(), crate::ReceivedCredit { spent: true, ..paid() }], &[old(), paid()]));
    assert!(!check(&opening, &[old(), waiting(), paid()]));
    assert!(!check(&opening, &[old(), paid(), paid()]));
    assert!(!check(&opening, &[note(4, sat, 200_000), paid()]));
    assert!(!check(&opening, &[note(1, sat, 199_999), note(3, sat, 50_001)]));
    assert!(!check(&opening, &[old(), note(3, sat, 20_000), note(4, sat, 30_000)]));
    for wrong in [
        note(0, sat, 50_000), note(2, sat, 50_000), note(3, [3; 3], 50_000), note(3, sat, 49_999),
        crate::ReceivedCredit { settled: false, ..paid() }, crate::ReceivedCredit { cm: None, ..paid() },
        crate::ReceivedCredit { spent: true, ..paid() }, crate::ReceivedCredit { reward: true, ..paid() },
    ] {
        assert!(!check(&opening, &[old(), wrong]));
    }
}

// Capture before NetSim advances the clock. The public maturity identifies
// the locked asset. Only the decision is passed back to the parent test.
struct DelegationRead {
    scope: ([u8; 32], [u8; 32]),
    locked: [u64; 3],
    opening: Vec<crate::ReceivedCredit>,
}

impl DelegationRead {
    fn capture(due: u64) -> Option<Self> {
        let scope = crate::receipt_scope().ok()?;
        let opening = crate::received_credits(&scope.0).ok()?;
        if due == 0 || crate::receipt_scope().ok()? != scope { return None; }
        Some(Self { scope, opening, locked: usdmd_node::sat_delegation_tx::unbonding_tag(due) })
    }

    fn returned(&self) -> bool {
        use std::time::Duration;
        let start = crate::sim_clock::Instant::now();
        let wall = std::time::Instant::now();
        let in_time = || start.elapsed() < Duration::from_secs(60) && wall.elapsed() < Duration::from_secs(8);
        let sat = usdmd_node::satoshi::asset_tag();
        while in_time() {
            if crate::receipt_scope().ok() != Some(self.scope) { return false; }
            let Ok(after) = crate::received_credits(&self.scope.0) else { return false };
            if crate::receipt_scope().ok() != Some(self.scope) { return false; }
            // The controlled journey has funded 350000 after validator
            // creation, added 100000 to custody and delegated 50000.
            if delegation_note_returned(&self.opening, &after, sat, self.locked, 200_000, 50_000) {
                return in_time();
            }
            if in_time() { crate::sim_clock::nap(Duration::from_secs(2)); }
        }
        false
    }
}

// Only the first nonzero, verified and entirely final credit counts.
// Preserve its source even when a later poll reaches normal work depth.
fn first_lock_credit(balance: &serde_json::Value, expected: u64) -> Option<bool> {
    if expected == 0 || balance["balance_verified"] != true || balance["verdict"] != "verified"
        || balance["atomic"].as_u64()? == 0 || balance["atomic"] != balance["final_atomic"]
        || balance["settling_atomic"].as_u64()? != 0 {
        return None;
    }
    Some(balance["final_atomic"].as_u64() == Some(expected)
        && balance["final_by_certificate_atomic"].as_u64() == Some(expected))
}

fn drive_mode(flow: &str, tamper: Option<Tamper>, plant: Option<&str>, live: bool) -> FlowRun {
    let _one = FLOW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !live {
        isolate_core();
    }
    let app = crate::ui_pin_app();
    let wv = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("the mock main webview");

    let root = wallet_root();
    let mut child = Command::new("node")
        .arg(root.join("ui-pins/driver.mjs"))
        .env("HOME", REAL_HOME.get().expect("captured"))
        .env("UI_PIN_DIST", root.join("dist"))
        .env("UI_PIN_FLOW", flow)
        .env("UI_PIN_PLAYWRIGHT", playwright_core())
        .env("UI_PIN_VALUE_MOVING", VALUE_MOVING.join(","))
        .env("UI_PIN_PLANT", plant.unwrap_or(""))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("node runs the UI driver");
    let stdin = Arc::new(Mutex::new(child.stdin.take().expect("driver stdin")));
    let stdout = BufReader::new(child.stdout.take().expect("driver stdout"));
    if live {
        // WEBSITE CONNECT: the door's events reach the shipped wallet page as the app's own events do (the driver hands
        // each `{t:"event"}` line to the page's listeners), so a website's request crosses the REAL door, the REAL
        // core and the REAL page.
        let pipe = Arc::clone(&stdin);
        crate::web3_bridge::set_emitter(move |name, payload| {
            let line = serde_json::json!({ "t": "event", "name": name, "payload": payload });
            if let Ok(mut w) = pipe.lock() {
                let _ = writeln!(w, "{line}").and_then(|_| w.flush());
            }
        });
        crate::web3_bridge::set_private_reader(crate::web3_private_read);
    }
    let invoked = Arc::new(Mutex::new(Vec::new()));
    let mut report = serde_json::json!({ "ok": false, "error": "the driver exited without a verdict" });
    let mut observed = Vec::new();
    let mut delegation = None;
    let mut release_events = 0usize;
    let first_lock = Arc::new(std::sync::OnceLock::<bool>::new());
    let lock_amount = (live && flow == "live_receive_final").then(|| {
        let a: serde_json::Value = serde_json::from_str(&std::env::var("UI_PIN_ARGS").ok()?).ok()?;
        let [one] = a["credit_amounts"].as_array()?.as_slice() else { return None };
        one.as_u64()
    }).flatten();
    for line in stdout.lines() {
        let line = line.expect("driver stdout line");
        let Ok(msg) = serde_json::from_str::<serde_json::Value>(&line) else {
            eprintln!("[ui-driver] unreadable message");
            continue;
        };
        match msg.get("t").and_then(|t| t.as_str()) {
            Some("invoke") => {
                let id = msg["id"].clone();
                let cmd = msg["cmd"].as_str().expect("an invoke names its command").to_string();
                let args = msg["args"].clone();
                invoked.lock().expect("the invoke log").push(cmd.clone());
                // The disconnected button test records the first press without
                // executing it. Give only that test one synthetic holding for
                // the second dialog. Live flows always use their own notes.
                #[cfg(test)]
                let sample_delegation = !live && flow == "delegate_sat" && cmd == "wallet_delegations" &&
                    invoked.lock().expect("the invoke log").iter().any(|name| name == "wallet_delegate_sat");
                // The disconnected review starts with a single synthetic SAT note.
                // A live wallet must supply its own balance, including its maximum.
                #[cfg(test)]
                let sample_sat = !live && flow == "delegate_sat" && cmd == "wallet_balance";
                // Only the disconnected consent test has no book. Its one
                // synthetic ask costs 2.50 USDm including the protocol fee.
                // Dispatch all live quotes normally. No execution is simulated.
                #[cfg(test)]
                let sample_swap = !live && flow == "swap_confirm" && cmd == "dapp_provider_swap_quote";
                let (wv, stdin) = (wv.clone(), Arc::clone(&stdin));
                let first_lock = Arc::clone(&first_lock);
                // The page fires invokes concurrently, as the desktop IPC lets it; each answer is tagged with its id.
                std::thread::spawn(move || {
                    let answer = if !live && VALUE_MOVING.contains(&cmd.as_str()) {
                        Err(serde_json::Value::String(format!("UI_PIN: {cmd} reached the core's door (recorded, not run)")))
                    } else {
                        dispatch(&wv, &cmd, args)
                    };
                    #[cfg(test)]
                    let answer = if sample_swap {
                        Ok(serde_json::json!({"liquidity":true,"rungs":1,"review":{
                            "assetA":"ab".repeat(24),"assetB":"00".repeat(24),"budget":"250000000",
                            "fromLevel":0,"span":64,"paid":"250000000","received":"100000000",
                            "trading":"249751","wallet":"625000","fills":[["249750249","249751","100000000"]]
                        }}))
                    } else if sample_sat {
                        Ok(serde_json::json!({"balance_verified":true,"verdict":"verified",
                            "spendable_sat_atomic":"50000000","max_delegate_sat_atomic":"50000000"}))
                    } else if sample_delegation {
                        Ok(serde_json::json!({"delegations":[{"state":"delegated","validator":"ab".repeat(32),"sat_atomic":"50000000"}],
                            "schedule":crate::UndelegationSchedule::new(100,usdmd_node::params::UNBONDING_BLOCKS_DEFAULT).ok()}))
                    } else { answer };
                    // LAYER 2: a value-moving command's REAL answer goes to the simulator at once (it reads, e.g., a send's
                    // recipient commitment to assert the peer holds it). ⛔ A QUEUED SEND'S ANSWER IS ITS RECORD: under the
                    // canonical chain a send answers `queued` after `QUEUED_ANSWER_MS` (800 ms) and goes out by itself; its real
                    // answer (the recipient commitment) is the `sent` entry `wallet_queued_sends` reads, which the page polls —
                    // that answer goes to the simulator too (MEASURED 12-09: the forged-proof test held a send 90 s, the core
                    // answered `queued`, and the test never saw the recipient note the payment carried)
                    if live && (VALUE_MOVING.contains(&cmd.as_str()) || cmd == "wallet_queued_sends") {
                        let v = match &answer {
                            Ok(v) => v.clone(),
                            Err(e) => serde_json::json!({ "error": e }),
                        };
                        println!("{}", serde_json::json!({ "t": "core", "cmd": cmd, "value": v }));
                    }
                    let ans = match answer {
                        Ok(mut v) => {
                            if let Some(t) = tamper {
                                t(&cmd, &mut v);
                            }
                            serde_json::json!({ "id": id, "ok": true, "value": v })
                        }
                        Err(e) => serde_json::json!({ "id": id, "ok": false, "value": e }),
                    };
                    let mut w = stdin.lock().expect("the driver pipe");
                    // Sample in the order replies reach the page. No note or amount leaves the wallet.
                    if cmd == "wallet_balance" && ans["ok"] == true {
                        if let Some(by_lock) = lock_amount.and_then(|amount| first_lock_credit(&ans["value"], amount)) {
                            let _ = first_lock.set(by_lock);
                        }
                    }
                    // A closed pipe means the driver already reported; its verdict stands.
                    if writeln!(w, "{ans}").and_then(|_| w.flush()).is_err() {
                        eprintln!("[ui-pins] the driver closed before the answer to {cmd}");
                    }
                });
            }
            Some("result") => {
                report = msg;
                break;
            }
            // LAYER 2: a live event from the flow (e.g. the wallet's address, for the simulator to fund) — forwarded at once
            Some("emit") => {
                if let Some(step) = msg.get("step") {
                    observed.push(step.clone());
                }
                if live {
                    if flow == "live_governance" && msg.get("release_due").is_some() {
                        release_events += 1;
                        delegation = msg["release_due"].as_u64().and_then(DelegationRead::capture);
                    }
                    println!("{line}");
                }
            }
            _ => eprintln!("[ui-driver] unexpected message type"),
        }
    }
    drop(stdin);
    let status = child.wait().expect("the driver exits");
    let invoked = invoked.lock().expect("the invoke log").clone();
    let complete = status.success() && report["flow"] == flow && report["steps"].as_array() == Some(&observed);
    if live && flow == "live_receive_final" {
        report["first_final_by_lock"] = serde_json::json!(first_lock.get().copied());
    }
    let mut run = FlowRun { report, invoked };
    let mut accepted = complete && run.ok();
    if live && flow == "live_governance" {
        // The page cannot supply this result. The ordinary non-simulation
        // governance flow does not request the maturity advance.
        let returned = accepted && release_events == 1 && delegation.is_some_and(|read| read.returned());
        run.report["wallet_return_note"] = serde_json::json!(returned);
        if release_events != 0 && !returned { accepted = false; }
    }
    run.report["ok"] = serde_json::json!(accepted);
    // The machine pipe carries the report. The log must not reproduce addresses or payment details.
    eprintln!("[ui-pins] {flow} (driver {status}) steps={} complete={complete} ok={accepted}", observed.len());
    run
}


/// Value movements and binding public actions. The user reviews each
/// action, including proposals and votes whose network fee is zero.
pub const VALUE_MOVING: [&str; 46] = [
    "wallet_send",
    // ⭐⭐ NATIVE HOLDINGS H1: Bitcoin sent from the person's own vault — behind the same dollar confirmation
    "wallet_btc_send",
    // S1: a held coin swapped over the bridge — behind the same dollar confirmation
    "wallet_btc_swap",
    // H2: Monero sent from the person's own Monero wallet — behind the same dollar confirmation
    "wallet_xmr_send",
    // S1b: held Monero swapped through the SAT pools — behind the same dollar confirmation
    "wallet_xmr_swap",
    // H3: Ether sent from the person's own key — behind the same dollar confirmation
    "wallet_eth_send",
    "wallet_eth_swap",
    "wallet_zec_send",
    "wallet_zec_swap",
    // E1c: liquidity provided from a held coin, and from a coin note on the chain — behind the same dollar confirmation
    "wallet_coin_earn",
    "wallet_earn_deposit",
    "wallet_earn_withdraw",
    // UI-SOL-SWAP: held SOL swapped through the SAT pools — behind the same dollar confirmation
    "wallet_sol_swap",
    "wallet_earn_deposit_coin",
    // H4: SOL sent from the person's own key — behind the same dollar confirmation
    "wallet_sol_send",
    // §BR-2: the depositor's own refund of a week-old deposit — it ends the swap, behind the same dollar confirmation
    "wallet_reclaim_deposit",
    "wallet_redeem_swap",
    // §BR-1: the cash-out burns one USDm piece per payout piece — behind the same dollar confirmation
    "wallet_cash_out",
    "wallet_send_sat",
    "wallet_send_asset",
    "wallet_stake",
    "wallet_claim_stake_reward",
    // §BR-3 17.6: unstaking returns the principal and its reward — behind the same confirmation
    "wallet_unstake",
    "wallet_bond_sat",
    // §BR-11 "Bond my rewards": switching it on consents to every later reward bond — behind the same confirmation
    "wallet_set_bond_rewards",
    // §BR-8 "Take my rewards in Bitcoin": switching it on consents to every later reward cash-out — behind the same confirmation
    "wallet_set_rewards_in_btc",
    // §BR-8 B8-b: the remixer moves the vault's Bitcoin through rounds — behind the same confirmation
    "wallet_set_remix",
    // §BR-3 17.5 layer 1: buying SAT from the repayment pot burns USDm — behind the same dollar confirmation
    "wallet_pot_buy",
    // §BR-15 Buy SAT: a sealed order burns USDm; a Bitcoin/Monero buy consents to the order its deposit's USDm places — each
    // behind the dollar confirmation naming the quote at the last price and the batch-price risk
    "wallet_buy_sat",
    "wallet_buy_sat_deposit",
    "wallet_buy_sat_private_btc",
    "wallet_sell_sat",
    // §BR-4: opening a loan and repaying it — each behind the dollar confirmation naming the liquidation price and the fees
    "wallet_borrow_open",
    "wallet_borrow_close",
    "wallet_unbond",
    // §BR-3 17.3: delegating and undelegating SAT — each behind the dollar confirmation naming the unbonding and the slash risk
    "wallet_delegate_sat",
    "wallet_undelegate_sat",
    // §22 4: "Become a validator" bonds the largest SAT note — behind the one-screen confirmation naming the fee and the slashes
    "wallet_become_validator",
    "wallet_propose",
    "wallet_gov_vote",
    // §BR-12: a @username owes its yearly interface fee — behind the same dollar confirmation
    "wallet_register_username",
    "wallet_buy_swap",
    "wallet_pos_pay",
    "dapp_provider_transfer",
    "dapp_provider_swap_execute",
    // §BR-12 F13: a launchpad app's DSOL call pays the publisher fee — behind the dollar confirmation naming that fee
    "dapp_provider_dsol_call",
];

