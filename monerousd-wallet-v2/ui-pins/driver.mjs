// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
// THE UI PIN DRIVER (§PRODUCT, R7) — the browser half of `src-tauri/src/ui_pins.rs`. It serves the SHIPPED `dist/` at the
// app's own origin, installs `window.__TAURI__.core.invoke` before any app script runs, and forwards every invoke over
// stdout as one JSON line `{t:"invoke",id,cmd,args}`; the Rust side answers on stdin `{id,ok,value}` from the REAL core
// through the shipped command list. It ends with one line `{t:"result",ok,steps,...}`. No test logic lives behind
// invoke: the page sees exactly what the core answered.
//
// Beside each flow's steps the driver records (and fails on) every request the page makes outside its own origin and
// every uncaught page error.
//
// THE DRIVEN A2/A3 CENSUS: every click records the `role="dialog"` it landed in (its text and its aria-describedby
// warning), and a value-moving invoke takes the record of the click that caused it. A value-moving invoke whose click
// was not inside a dialog showing a dollar figure and a warning fails the flow.
//
// Env: UI_PIN_DIST (the dist dir), UI_PIN_FLOW (a FLOWS key), UI_PIN_PLAYWRIGHT (a playwright-core dir),
// UI_PIN_VALUE_MOVING (comma-separated value-moving commands, from ui_pins.rs), UI_PIN_PLANT (a planted defect in the
// served app.js: `no_confirm` skips the dialog, `no_dollars` drops the $ from every amount — the census must fail).

import { nativeSwapStatus } from './native_swap_status.mjs';
import { moneroHolding, recoveredSat, carryOpening, carryDebit, potSettlement, potTermsShown, potSpendable, sendForm, cashHomeMatches, cashHistoryMatches, cashSentHistoryMatches, openingCredit, cashSpendableShown, assetSpendableShown, siteOpening } from './settlement.mjs';
import { zcashReceive, zcashHolding, zcashReview, zcashPending, zcashChange, zcashCredit } from './settlement.mjs';
import { refundRecorded, unbondReview, unbondLiquidUnchanged, delegationPosition, delegationReview, bondPosition, observeBondDebit, undelegationFees, undelegationReturned, stakeCash, bitcoinSatDelivery } from './settlement.mjs';
import { proposalAndVote, publicationShown } from './governance_vote.mjs';
import { borrowDeposit } from './borrow_deposit.mjs';
import { borrowReview, borrowSubmitted, borrowStatus, borrowOpening, borrowInstruction } from './settlement.mjs';
import { delegationPublication, bondReview, validatorReview, potReview, potHeld, assetPublication, confirmationView, bitcoinReview, bitcoinPending, bitcoinHolding, networkReview, networkPublication, finalCash, paymentConfirmation, paymentDebit, paymentReceipt, reopenedMaxPayment, nativeTransfer, nativeSpendable, etherCredit, merchantReceipt } from './settlement.mjs';
import { createRequire } from 'node:module';
import { installDialogObserver } from './dialogs.mjs';
import { WalletClock } from './wallet_clock.mjs';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { potConfirmation } from './settlement.mjs';
import { peerObservation, poolObservation } from './peer_observation.mjs';
import path from 'node:path';
import readline from 'node:readline';
import { openSync, readSync } from 'node:fs';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.UI_PIN_PLAYWRIGHT);
const DIST = path.resolve(process.env.UI_PIN_DIST);
const FLOW = process.env.UI_PIN_FLOW;
// The origin the app is served at in the harness; every other origin is a stray request.
const ORIGIN = 'http://tauri.localhost';
const STEP_TIMEOUT_MS = 15000;
const VALUE = (process.env.UI_PIN_VALUE_MOVING || '').split(',').filter(Boolean);
const PLANT = process.env.UI_PIN_PLANT || '';
const PLANTS = {
  no_confirm: ['await confirmCost(', 'await Promise.resolve(true, '],
  no_dollars: ["return '$' + n.toLocaleString('en-US'", "return '' + n.toLocaleString('en-US'"],
};
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.json': 'application/json', '.woff2': 'font/woff2', '.ico': 'image/x-icon' };

// ⭐ THE DRIVER AND THE PAGE WAIT ON THE SIMULATION'S CLOCK (lane speed5-tests, 2026-12-11; user that day: "the netsim was
// incorrectly built in real time equivalence to the production so the wallet waits will be netsim waits"). When the run names the
// simulation's published clock (MONEROUSD_SIM_CLOCK_FILE: 8 bytes, the simulated ms, written by harness::netsim at every step), every
// pause here ends once THAT clock has moved its length (no sooner than length / SIM_SPEED_CAP of wall, a stopped clock ends it after
// min(length, 2 s)), the wallet core's own `sim_clock::nap` rule; and the page's timers (setTimeout, setInterval, Date, rAF) run on
// Playwright's clock, advanced by exactly what the simulation advanced. Deadlines stay in wall time: they bound a failure, never a pass.
const SIM_CLOCK_FD = (() => { try { return process.env.MONEROUSD_SIM_CLOCK_FILE ? openSync(process.env.MONEROUSD_SIM_CLOCK_FILE, 'r') : null; } catch (_) { return null; } })();
const SIM_SPEED_CAP = 100;
function solFinalShown(n) {
  const a=document.getElementById('solAmt'), sub=document.getElementById('solSub');
  const available=document.querySelector('#solPanel .amt-avail b');
  const visible=el=>el?.checkVisibility({visibilityProperty:true,opacityProperty:true});
  if (![a,sub,available].every(visible)) return false;
  const home=(n/1e9).toLocaleString(undefined,{maximumFractionDigits:9})+' SOL';
  const units=String(n).padStart(10,'0');
  const exact=(units.slice(0,-9)+'.'+units.slice(-9)).replace(/0+$/,'').replace(/\.$/,'')+' SOL';
  return a.innerText.trim()===home && sub.innerText.startsWith('On Solana, held') &&
    available.innerText.trim()===exact;
}

function simNow() {
  if (SIM_CLOCK_FD === null) return null;
  const b = Buffer.alloc(8);
  try { return readSync(SIM_CLOCK_FD, b, 0, 8, 0) === 8 ? Number(b.readBigUInt64LE(0)) : null; } catch (_) { return null; }
}
const realSleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function pause(ms) {
  const s0 = simNow();
  if (s0 === null) return realSleep(ms);
  const t0 = Date.now(), due = s0 + ms, floor = ms / SIM_SPEED_CAP, stall = Math.min(ms, 2000);
  let last = s0, moved = Date.now();
  for (;;) {
    const n = simNow() ?? last;
    if (n !== last) { last = n; moved = Date.now(); }
    if ((n >= due && Date.now() - t0 >= floor) || Date.now() - moved >= stall) return;
    await realSleep(Math.max(1, Math.min(2, floor)));
  }
}
// The page's clock follows the simulation's: installed on the flow's context before its page opens, paused, and run forward by each
// step the simulation takes (every timer that falls due in that span fires, in order). No published clock: the page's real clock.
let idleUntil = 0;
let walletClock = null;
async function followSimClock(ctx, wallet = false) {
  const s0 = simNow();
  if (s0 === null) return async () => {};
  await ctx.clock.install();
  await ctx.clock.pauseAt(new Date(Date.now() + 5));
  let stop = false;
  const clock = new WalletClock(s0);
  if (wallet) walletClock = clock;
  const loop = (async () => {
    while (!stop) {
      await realSleep(10);
      const n = simNow();
      if (n !== null && n > clock.at) {
        const last = clock.at;
        const delta = clock.advance(n, performance.now());
        if (!delta) continue;
        // Only explicit simulated absences while collateral matures may
        // coalesce background page timers. All other intervals run in full.
        const idle = Math.max(0, Math.min(idleUntil,clock.at) - last);
        const d = delta - idle;
        try {
          clock.step = (async () => {
            if (idle) await ctx.clock.fastForward(idle);
            if (d) await ctx.clock.runFor(d);
          })();
          await clock.step;
        } catch (error) {
          if (!stop) throw error;
          /* the context closed */
        }
      }
    }
  })();
  return async () => { stop = true; await loop; if (walletClock === clock) walletClock = null; };
}

function send(o) { process.stdout.write(JSON.stringify(o) + '\n'); }

let nextId = 1;
const pending = new Map();
const invoked = [];
// The app's own events (the core speaking to its page): handed to the listeners the wallet page registered.
let walletPage = null;
function deliverEvent(name, payload) {
  if (!walletPage) return;
  walletPage.evaluate(([n, p]) => { for (const cb of ((window.__uiPinListeners || {})[n] || [])) { try { cb({ event: n, payload: p }); } catch (e) { console.error(e); } } }, [name, payload]).catch(() => {});
}
// ORPHAN-EXIT (2026-12-09): the driver lives only while the harness that started it does (its browser closes with this process).
// Gone = re-parented to launchd/init (pid 1): the harness always starts this driver itself.
setInterval(() => { if (process.ppid === 1) process.exit(3); }, 500).unref();
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.t === 'event') { deliverEvent(m.name, m.payload); return; }
  const p = pending.get(m.id);
  if (!p) return;
  pending.delete(m.id);
  if (m.ok) p.resolve(m.value); else p.reject(m.value);
});
// One invoke through the Rust side — the page's bridge and a flow's own "ask the core" both use it.
function invoke(cmd, args) {
  const id = nextId++;
  invoked.push(cmd);
  send({ t: 'invoke', id, cmd, args: args || {} });
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}

const steps = [];
const valueInvokes = [];
// STEPS-AS-THEY-HAPPEN (lane eco, 2026-12-07): each step is also sent the moment it is decided (an `emit` carrying it, which the
// harness forwards live), so a run stopped from outside before its `result` (its bound, a lap's stop) still records every step it
// reached. MEASURED why: fd13's ui-live-coin-swaps and ui-live-pot-buy (14:2x-14:41) were ended by their bound and filed "no verdict":
// the steps they had passed counted 0 on the board. The final `result` still carries the whole list, the one a finished run records.
function step(name, ok, detail) {
  const s = { name, ok: !!ok, detail: detail === undefined ? '' : String(detail) };
  steps.push(s);
  send({ t: 'emit', step: s });
}

// Click and report whether the confirmation dialog appeared (never throws: a missing dialog is a step verdict).
async function dialogAfter(page, selector, ms = 3000) {
  await page.click(selector);
  // `ms`: a confirmation that first asks the core a price (Monero builds the transaction to read its fee) opens later
  return page.waitForSelector('[role="dialog"]', { timeout: ms }).then(() => true, () => false);
}
async function dialogText(page) { return page.$eval('[role="dialog"]', (d) => d.innerText).catch(() => ''); }
async function answerDialog(page, yes) { if (await page.$('[role="dialog"]')) await page.click('[role="dialog"] [data-confirm="' + (yes ? 'yes' : 'no') + '"]'); }
async function reachedCore(cmd, ms = 5000) {
  for (const t = Date.now(); Date.now() - t < ms;) {
    if (valueInvokes.some((v) => v.cmd === cmd)) return true;
    await pause(50);
  }
  return false;
}
const oneLine = (t) => t.replace(/\s+/g, ' ').slice(0, 300);
// R7 LAYER 2: the flow's arguments (from the simulator) and a live event the harness forwards to it at once
const ARGS = JSON.parse(process.env.UI_PIN_ARGS || '{}');
// A fresh wallet per journey. Only the actual Send button supplies the request and its receipt.
const cashSends = [];
const assetSends = [];
const bitcoinRequests = [];
const nativeRequests = [];
const refundRequests = [];
let zecCard, zecQrInput;
const potRequests = [];
const satSaleRequests = [];
import { satChipMatches, satSaleReview } from './settlement.mjs';
import { depositReviewMatches, restoredOrder, restoredMintVisible } from './settlement.mjs';
const borrowCloses = [], borrowOpens = [];
let loanOffers, loanSnapshot;
import { earnSatRequest, earnSatPosition, earnSatChange, earnExitCredit } from './settlement.mjs';
const earnDeposits = [], earnExits = [];
const bondRequests = [], validatorRequests = [], unbondRequests = [], exitReads = [];
import { ionShareReview, ionShareDelivery, ionShareReceipts } from './settlement.mjs';
import { ionTradeReview, ionTradeDelivery } from './settlement.mjs';
import { bookAskReview, bookAskPosted } from './settlement.mjs';
import { bookTakeQuote, bookTakeReview, bookTakeAccepted } from './settlement.mjs';
import { ionAddReady, ionAddReview, ionAddReceipts, ionAddDelivery } from './settlement.mjs';
import { poolCreationMatches, ionSwapReview, ionSwapDelivery, sendCashAndSat } from './settlement.mjs';
const web3Creations = [];
const governanceRequests = [];
const stakeRequests = [];
const delegationRequests = [], withdrawalRequests = [];
let governanceSpendRead = null;
// Compare both observations to inputs supplied by the funding node. Never
// infer the opening value, price or fee from the wallet's publication reply.
async function assetOpening(expected) {
  const t = ARGS.asset_terms;
  if (!t) return true;
  const amount = Math.round(expected.amount * 1e8);
  const complete = Number.isSafeInteger(amount) && amount > 0 && amount / 1e8 === expected.amount &&
    Number.isSafeInteger(t.opening) && t.opening >= amount &&
    Number.isSafeInteger(t.fee) && t.fee > 0 && Number.isSafeInteger(t.cash) && t.cash >= t.fee &&
    Number.isSafeInteger(t.pieces) && t.pieces > 0 && /^[a-f0-9]{48}$/.test(t.tag) &&
    (expected.tag === undefined || expected.tag === t.tag) &&
    await awaitCash(b => finalCash(b, t.cash) && b.assets_atomic?.[t.tag] === t.opening && b.max_send_atomic?.[t.tag] === t.opening);
  step('the wallet holds the exact spendable opening asset and fee money', complete);
  return complete;
}

async function finishAsset(page, text, expected, termsMatch, t = ARGS.asset_terms) {
  const view=await page.$eval('[role="dialog"]',confirmationView).catch(()=>null);
  const recipient=!!expected.to && view?.unique && view.recipient===expected.to;
  step('the full recipient matches the intended asset payment',recipient);
  let accept = termsMatch && recipient;
  if (t) {
    const fee = (t.fee / 1e8).toFixed(8);
    const review = text.replace(/\s+/g, ' ');
    const feeMatch = review.includes('Network fee (maximum)') &&
      recipient &&
      review.includes('Up to ' + fee + ' paid in USDm for ' + t.pieces + (t.pieces === 1 ? ' note' : ' notes')) &&
      /cannot be undone/i.test(text);
    step('the approved network fee matches the independently priced payment', feeMatch);
    accept = accept && feeMatch;
  }
  await answerDialog(page, accept);
  const sent = accept && await submittedAsset(page, t ? { ...expected, pieces: t.pieces, fee: t.fee } : expected);
  if (!t) return { sent };
  const change = t.opening - Math.round(expected.amount * 1e8);
  const carried = t.recovered !== undefined;
  const debit_verified = sent && await awaitCash(async b => {
    const exact = carried ? carryDebit(b, t) : finalCash(b, t.cash - t.fee) &&
      b.assets_atomic && b.max_send_atomic && (b.assets_atomic[t.tag] ?? 0) === change && (b.max_send_atomic[t.tag] ?? 0) === change;
    if (!exact || assetSends.length !== 1) return false;
    const form = await sendForm(page, t.tag);
    return assetSends.length === 1 && assetSpendableShown(form, expected.tag, expected.tag ? ARGS.sym : 'SAT', change);
  });
  step('the payer verifies exact asset change and the final USDm fee debit', debit_verified);
  return { sent, debit_verified: !!debit_verified, ...(carried ? { recovered_spent: !!debit_verified } : {}) };
}

async function submittedAsset(page, expected) {
  const shown = await page.waitForFunction(sat => {
    const status = document.getElementById('sendStatus');
    if (status?.classList.contains('err')) return 'error';
    if (document.getElementById('btnSend')?.dataset.busy) return false;
    const text = status?.textContent || '';
    return / submitted(?: from \d+ notes)? · pending finality$/.test(text) &&
      (!sat || text.includes(' SAT submitted')) && 'pending';
  }, expected.tag === undefined, { timeout: 90000, polling: 100 }).then(h => h.jsonValue(), () => null);
  return shown === 'pending' && assetPublication(assetSends, expected);
}
import { bitcoinPoolCredit } from './settlement.mjs';
const swapCommands = [];
async function depositsConfirmed(start, from, targets, quantity, route, poll = {}) {
  // Share one funding read across this poll only. A later poll must recheck
  // the source debit, the minted orders and every destination together.
  if (!poll.funding) {
    const registry = await invoke('wallet_bridge_coins').catch(() => null);
    const history = await invoke('wallet_swap_history').catch(() => null);
    poll.funding = { commands: swapCommands.slice(start), targets, coins: registry?.coins, history: history?.swaps };
  }
  return nativeTransfer({ ...route, from, quantity, count: targets.length }, poll.funding);
}
const spentNullifiers = new Set();
let senderBalance;
const holdingOf = coin => invoke('wallet_' + coin.toLowerCase() + '_holding').catch(() => null);

async function readMoneroHolding(page, address, atomic, locked) {
  const end = Date.now() + ARGS.wait_ms;
  do {
    const h = await holdingOf('XMR');
    if (h?.xmr === atomic / 1e12 && nativeSpendable('XMR', h) === (locked ? 0n : BigInt(atomic))) {
      // Reopen the shipped receive panel to observe this balance immediately,
      // without waiting out the home card's thirty-second refresh interval.
      await page.click('#btnXmrReceive');
      await page.waitForSelector('#xmrHoldingPanel .addr-box', {timeout: Math.max(1, end - Date.now())});
      const [amount, sub, shown, locale] = await Promise.all([page.innerText('#xmrHoldingAmt'),
        page.innerText('#xmrHoldingSub'), page.innerText('#xmrHoldingPanel .addr-box'),
        page.evaluate(() => Intl.NumberFormat().resolvedOptions().locale)]);
      return shown.trim() === address && moneroHolding(h, address, atomic, locked, amount.trim(), sub.trim(), locale);
    }
    await pause(150);
  } while (Date.now() < end);
  return false;
}

async function readBitcoinHolding(page, sats, pending) {
  const visible = await page.waitForFunction(({sats, pending}) => {
    const sub = document.getElementById('btcHoldingSub')?.innerText || '';
    const amount = document.getElementById('btcHoldingAmt')?.innerText || '';
    return amount.trim() === (sats / 1e8).toLocaleString(undefined, {maximumFractionDigits:8}) + ' BTC' &&
      (pending ? sub.includes('arriving') : sub.startsWith('On Bitcoin,'));
  }, {sats, pending}, {timeout: ARGS.wait_ms || 90000, polling: 250}).then(() => true, () => false);
  if (!visible) return false;
  const h = await holdingOf('BTC');
  return bitcoinHolding(h, sats, pending, (await page.innerText('#btcHoldingAmt')).trim(), (await page.innerText('#btcHoldingSub')).trim());
}

async function readEtherCredit(page, address, quantity, pending) {
  const visible = await page.waitForFunction(arriving => {
    const status = document.getElementById('ethSub')?.innerText || '';
    return arriving ? status.includes('arriving') : status.startsWith('On Ethereum,');
  }, pending, { timeout: ARGS.wait_ms || 90000, polling: 250 }).then(() => true, () => false);
  if (!visible) return false;
  const holding = await holdingOf('ETH');
  const [amount, status] = await Promise.all([page.innerText('#ethAmt'), page.innerText('#ethSub')]);
  return etherCredit(holding, address, quantity, pending, amount.trim(), status.trim());
}
async function swapBalances(from, to) {
  const [source, destination] = await Promise.all([holdingOf(from), holdingOf(to)]);
  return { from, to, source, destination, start: swapCommands.length };
}
async function observePayout(route, quantity, readPage, opening, wait) {
  const end = Date.now() + wait;
  while (Date.now() < end) {
    const current = await readPage();
    if (current > opening) {
      if (route.from === 'XMR' && route.to === 'BTC') {
        const swapId = swapCommands[route.start]?.reply?.swap_id;
        const [spent, received, registry, history] = await Promise.all([
          holdingOf(route.from), invoke('wallet_btc_holding', {swapId}).catch(() => null),
          invoke('wallet_bridge_coins').catch(() => null), invoke('wallet_swap_history').catch(() => null)
        ]);
        if (bitcoinPoolCredit({...route, spent, received, quantity}, swapCommands.slice(route.start),
            registry?.coins, history?.swaps)) return true;
      } else {
        const { source: spent, destination: received } = await swapBalances(route.from, route.to);
        if (await depositsConfirmed(route.start, route.from, [route.to], quantity, { ...route, spent, received })) return true;
      }
    }
    await pause(20000);
  }
  return false;
}
// Only the local driver sees these timings. No dialog, recipient, amount,
// rejection text or extra verdict is copied to the simulator's logs.
let cashPress = null;
function paymentPhase(phase) {
  if (cashPress !== null) console.error('[payment-confirm] ' + phase + ' after ' + (Date.now() - cashPress) + ' ms');
}

async function confirmPayment(page, second) {
  const name = second ? 'the second Send opens one confirmation naming the dollars' : 'Send opens one confirmation naming the dollars';
  cashPress = Date.now();
  walletClock?.beginReview(performance.now());
  try {
    // Finish an already dispatched simulation tick before the physical press.
    await walletClock?.step;
    await page.click('#btnSend');
    paymentPhase('button pressed');
    const dialog = await page.waitForSelector('[role="dialog"]', { timeout: 3000 }).catch(() => null);
    if (!dialog) {
      const reason = await page.evaluate(() => {
        const button = document.getElementById('btnSend');
        const status = document.getElementById('sendStatus');
        if (button?.dataset.busy) return 'preparation still active';
        if (status?.classList.contains('err')) return 'preparation failed';
        return button?.disabled ? 'balance unavailable' : 'no confirmation';
      });
      paymentPhase(reason);
      step(name, false, reason);
      return false;
    }
    const view = await dialog.evaluate(confirmationView);
    const ok = view.unique && view.dollars && !!ARGS.to && view.recipient===ARGS.to && (ARGS.fee_atomic === undefined || paymentConfirmation(view,
      { amount: Number(second ? ARGS.amount2 : ARGS.amount), to: ARGS.to, feeAtomic: ARGS.fee_atomic }));
    paymentPhase(ok ? 'confirmed terms match' : 'confirmation mismatch');
    step(name, ok);
    if (!ok) return false;
    const approval = await dialog.$('[data-confirm="yes"]');
    await approval.click();
    return true;
  } catch (err) {
    paymentPhase('button or dialog unavailable');
    throw err;
  } finally {
    walletClock?.endReview();
    cashPress = null;
  }
}

// The mint and the fresh restore must independently read the same
// positive final amount from the wallet and the visible home screen.
async function finalMintBalance(page, expected) {
  if (expected !== undefined && (!Number.isSafeInteger(expected) || expected <= 0)) return null;
  let observed = null;
  const ready = await awaitCash(async b => {
    if (!(b.atomic > 0) || !finalCash(b, b.atomic) ||
        (expected !== undefined && b.atomic !== expected) ||
        !await page.evaluate(cashHomeMatches, {want:b.atomic, final:true})) return false;
    observed = b.atomic;
    return true;
  });
  return ready ? observed : null;
}

async function awaitCash(test, timeout = ARGS.wait_ms || 600000) {
  const end = Date.now() + timeout;
  do {
    const balance = await invoke('wallet_balance').catch(() => null);
    if (balance && await test(balance)) return true;
    await pause(1000);
  } while (Date.now() < end);
  return false;
}
// Wait for a decisive screen response. A refused submission is a failure immediately,
// even when a queued send would still have time to complete.
async function broadcastAfter(page, prior = '') {
  const result = await page.waitForFunction(previous => {
    const status = document.getElementById('sendStatus');
    const text = status?.textContent || '';
    if (!status || !text || text === previous) return false;
    if (status.classList.contains('err')) return 'refused';
    return /Broadcast|Confirmed/.test(text) && 'broadcast';
  }, prior, { timeout: 900000, polling: 500 }).catch(() => null);
  return !!result && (await result.jsonValue()) === 'broadcast';
}
// Fresh payer session. Compare the entire set of sent amounts including
// multiplicity. Activity is sorted by height and may include received change.
// The receipt and send-status checks below still establish each identity.
function confirmedSentHistory(report, commands, feeAtomic) {
  if (!Number.isSafeInteger(feeAtomic) || feeAtomic <= 0) return false;
  if (!Array.isArray(report?.activity) || report.error !== undefined || report.ok === false ||
      report.count !== report.activity.length || !commands.length) return false;
  const sent = report.activity.filter(r => r?.kind === 'sent');
  if (sent.length !== commands.length || sent.some(r => r.direction !== 'out' || r.status !== 'confirmed' ||
      !Number.isSafeInteger(r.amount) || r.amount <= 0 || r.amount_atomic !== String(r.amount) ||
      r.network_fee_atomic !== String(feeAtomic) || r.usdm !== r.amount / 1e8)) return false;
  const unmatched = [...sent];
  return commands.every(({request}) => {
    const target = activityRecipient(request?.to);
    if (!target) return false;
    const i = unmatched.findIndex(r => r.amount === Math.round(request.amountUsdm * 1e8) && r.to === target);
    if (i < 0) return false;
    unmatched.splice(i,1);
    return true;
  });
}

// The visible label is abbreviated locally. paymentDebit checks the full destination.
function activityRecipient(to) {
  if (typeof to !== 'string') return '';
  const chars = Array.from(to.trim());
  return chars.length > 16 ? chars.slice(0,8).join('') + '…' + chars.slice(-6).join('') : to.trim();
}

async function senderActivity(page, amounts) {
  const deadline = Date.now() + (ARGS.wait_ms || 60000);
  const remaining = () => Math.max(1,deadline-Date.now());
  const expected = { amounts:amounts.map(n=>Math.round(n*1e8)), fee:ARGS.fee_atomic, recipient:activityRecipient(ARGS.to) };
  const visible = await walletNavigation(page)('wallet',{timeout:remaining()})
    .then(()=>page.locator('[data-goto="activity"]:visible').click({timeout:remaining()}))
    .then(()=>page.waitForFunction(cashSentHistoryMatches,expected,{timeout:remaining(),polling:250}))
    .then(()=>true,()=>false);
  step('Activity shows each confirmed debit, recipient label and network fee',visible);
  return visible;
}

async function confirmDebit(page, index, amount, deadline = null, onConflict = null) {
  const command = cashSends[index];
  if (!command || cashSends.length !== index + 1) return false;
  // The app request can return before admission. The regular Send screen
  // has already watched this row. Never infer a debit from a queue id.
  let queue = null;
  if (command.reply?.queued) {
    for (;;) {
      queue = await invoke('wallet_queued_sends').catch(()=>null);
      if (deadline === null) break;
      const rows = Array.isArray(queue?.sends) ? queue.sends.filter(r=>r?.id===command.reply.id) : [];
      if (rows.length !== 1 || !['queued','sending'].includes(rows[0].state)) break;
      if (Date.now() >= deadline) return false;
      await pause(250);
    }
  }
  const receipt = paymentReceipt(command, queue);
  if (!receipt || spentNullifiers.has(receipt.nullifier_hex)) return false;
  const reported = new Set();
  const observe = name => {
    if (reported.has(name)) return;
    reported.add(name);
    step('payment ' + (index + 1) + ' · ' + name, true);
  };
  observe('distinct receipt received');
  let conflict = false;
  const completed = await awaitCash(async balance => {
    // The status read is independent of balance verification. A gap in the
    // record stream must never be confused with a missing confirmation.
    const status = balance.atomic < senderBalance ?
      await invoke('wallet_send_status', { nullifierHex: receipt.nullifier_hex }).catch(() => null) : null;
    if (status) observe('spend status returned');
    if (onConflict && status?.conflicting === true && status.confirmed === false && status.verdict === false &&
        status.inputs === 1 && status.sent_atomic === String(Math.round(amount * 1e8)) &&
        cashSends.length === index + 1 && command.request?.to === ARGS.to &&
        finalCash(balance, senderBalance - Math.round(amount * 1e8) - ARGS.fee_atomic)) {
      const refusal = page.locator('#sendStatus.err');
      if (!await refusal.isVisible() || await refusal.textContent() !== 'This payment didn’t go through. Another payment spent the same funds.') return false;
      conflict = true;
      onConflict();
      return true;
    }
    const after = paymentDebit({ to: ARGS.to, amount, feeAtomic: ARGS.fee_atomic,
      before: senderBalance, command, queue, status, balance, observe });
    if (after === null || cashSends.length !== index + 1) return false;
    const form = await page.evaluate(() => {
      const line = document.querySelector('#sendAmountField .amt-avail');
      return {visible:line?.checkVisibility({visibilityProperty:true}), line:line?.innerText.trim(),
        asset:document.getElementById('sendAsset')?.value, draft:document.getElementById('sendAmount')?.value};
    });
    if (!cashSpendableShown(form, after) || cashSends.length !== index + 1) return false;
    const history = await invoke('wallet_activity').catch(() => null);
    if (cashSends.length !== index + 1 || !confirmedSentHistory(history,cashSends,ARGS.fee_atomic)) return false;
    observe('Activity confirms each sent amount once');
    observe('Activity records the charged network fee');
    observe('Send shows the exact spendable change');
    senderBalance = after;
    spentNullifiers.add(receipt.nullifier_hex);
    return true;
  }, deadline === null ? undefined : Math.max(1,deadline-Date.now()));
  return completed && !conflict;
}
// The wallet's own node serves its pages and the native coins' marks from its site host on this computer. When a flow
// names that host (`node_site`), the wallet page is told its address before any script runs (as the core's network
// descriptor tells it later), and a request the page makes to it is a request to the wallet's own node, not a stray:
// it goes through to that process. Any other origin is still a stray and fails the flow.
const SITE_HOST = ARGS.node_site ? new URL(ARGS.node_site).origin : '';
function emit(o) { send(Object.assign({ t: 'emit' }, o)); }

function walletNavigation(page) {
  return (view, options) => page.locator(
    `.nav-item[data-view="${view}"]:visible,.m-bar-item[data-go="${view}"]:visible`
  ).click(options);
}

async function openMerchantEntry(page) {
  await walletNavigation(page)('send');
  // The desktop segment can flash before mobile.js lays out the tabs.
  // Wait for the control belonging to the active layout.
  await page.locator('html:not(.m-phone) #segRequest,html.m-phone .view[data-view="send"] .m-tab')
    .filter({hasText:/^POS$/}).click();
  const note = page.locator('#requestPanel #posFeeNote');
  await note.waitFor({state:'visible',timeout:15000});
  return (await note.innerText()).trim();
}

// The seed the create screen shows, word by word, as a person reads it. The shipped page lays the words in a numbered grid
// (`app.js` btnDoGenerate: each `<span class="seed-w"><i>N</i>word</span>`), whose textContent runs every number and word
// together ("1abandon2ability…"); a seed of one block of text (no grid) is read by whitespace. MEASURED 12-09: six ui_pins read
// the grid as "1 words" after the page moved to it (FIXTURE-DEFECT: the reader, not the page).
async function seedWords(page) {
  const cells = await page.$$eval('#createSeed .seed-w', (ws) => ws.map((w) => Array.from(w.childNodes)
    .filter((n) => n.nodeType === Node.TEXT_NODE).map((n) => n.textContent).join('').trim()));
  if (cells.length) return cells.filter(Boolean);
  const text = await page.textContent('#createSeed');
  return text.trim().split(/\s+/).filter(Boolean);
}

// The master key Settings reveals (two taps), hidden again after: WHICH wallet is open, read from the screen with no node.
async function masterKeyShown(page) {
  await page.click('.nav-item[data-view="settings"]');
  await page.click('#btnViewSeed');
  await page.click('#btnViewSeed');
  await page.waitForSelector('#viewSeedBox:not(.hidden)');
  const m = (await page.textContent('#viewSeedBox')).match(/[0-9a-f]{64}-[0-9a-f]{8}/);
  await page.click('#btnViewSeed');
  return m ? m[0] : '';
}

// ⭐ RECV-MARK-DERIVED (2026-12-11) — a RESTORED wallet with no node to ask cannot know which of its addresses were already
// paid, so the receive screen shows none and says so plainly (it shows once the node answers). Returns the text shown.
async function offlineRestoreShowsNoAddress(page, before) {
  await page.click('.nav-item[data-view="receive"]');
  await page.waitForFunction(() => { const t = document.getElementById('homeAddress').textContent.trim(); return t && t !== '—'; });
  const shown = (await page.textContent('#homeAddress')).trim();
  step('with no node to ask, the restored wallet shows no address it cannot prove unpaid, and says why',
    shown !== before && /still being found/.test(shown), oneLine(shown).slice(0, 120));
  return shown;
}

// Use the actual Rewards disclosure. The amount and Rewards panels
// are separate, initially collapsed details on the validator card.
async function revealRewards(page) {
  const summary = page.locator('details:has(#bondRewardsToggle) > summary');
  if (!await page.locator('#bondRewardsToggle').isVisible()) await summary.click();
}
const governanceChoices = [
  ['bondRewards','wallet_bond_rewards','wallet_set_bond_rewards', /Network fee\s*\$0\.00\b[\s\S]*21 days/],
  ['rewardsBtc','wallet_rewards_in_btc','wallet_set_rewards_in_btc', /Network fees per payout piece\s*\$0\.002\b[\s\S]*Bitcoin miner fees[\s\S]*privacy delay/],
  ['remix','wallet_remix','wallet_set_remix', /Example Bitcoin network fee per round\s*\$0\.30\b[\s\S]*fees vary/]
];
async function storedChoice(read,enabled) {
  const r=await invoke(read).catch(()=>null);
  return r?.on===enabled && !Object.hasOwn(r,'error') && (!Object.hasOwn(r,'ok') || r.ok===true);
}
async function readChoices(page, enabled) {
  await page.click('.nav-item[data-view="governance"]');
  await revealRewards(page);
  for (const [id, read] of governanceChoices) {
    const shown = await page.waitForFunction(([id,on]) => {
      const button = document.getElementById(id + 'Toggle');
      return button.getClientRects().length && !button.disabled && button.textContent === (on?'Turn off':'Turn on') &&
        document.getElementById(id+'State').innerText.trim() === (on?'on':'off');
    }, [id,enabled], {timeout:3000,polling:40}).then(()=>true,()=>false);
    if (!shown || !await storedChoice(read,enabled)) return false;
  }
  return true;
}
async function changeChoices(page, enabled, observe) {
  for (const [id, read, write, terms] of governanceChoices) {
    const selector = '#' + id + 'Toggle';
    const before = valueInvokes.filter(v => v.cmd === write).length;
    const opened = await dialogAfter(page, selector);
    const text = await dialogText(page);
    const reviewed = opened && (enabled ? terms.test(text) : /Fee to turn off\s*\$0\.00\b/.test(text));
    if (opened) await answerDialog(page, reviewed);
    const saved = reviewed && await page.waitForFunction(([id,on])=>{
      const button=document.getElementById(id+'Toggle'), label=document.getElementById(id+'State');
      if(button.disabled) return false;
      return {ok:!!button.getClientRects().length && !!label.getClientRects().length &&
        button.innerText.trim()===(on?'Turn off':'Turn on') && label.innerText.trim()===(on?'on':'off')};
    },[id,enabled],{timeout:3000,polling:40}).then(async handle=>{
      try {return (await handle.jsonValue()).ok;} finally {await handle.dispose();}
    },()=>false);
    const writes=valueInvokes.filter(v=>v.cmd===write).slice(before);
    const confirmed=saved && writes.length===1 && writes[0].on===enabled && await storedChoice(read,enabled);
    observe(write,!!confirmed);
    if (!confirmed) return false;
  }
  return true;
}

async function createWallet(page) {
  await page.goto(ORIGIN + '/index.html');
  await page.click('#btnCreate');
  await page.waitForSelector('#screen-create:not(.hidden)');
  await page.waitForSelector('#createSeed:not(.hidden)');
  await page.click('#btnContinueCreate');
  await page.waitForSelector('#screen-home:not(.hidden)');
}

// ⭐ XMR BUY (lane speed5-b4, 2026-12-07; live_xmr_exit and live_xmr_reclaim): the shipped Buy screen's Monero deposit — one
// confirmation in dollars that says an unminted deposit comes back, then the reserve deposit address and the exact Monero to send.
async function xmrDeposit(page, usd) {
  const depositLine = async () => page.evaluate(() => {
    const rows = Array.from(document.querySelectorAll('#buyRows .settings-row .settings-v')).map((e) => e.textContent || '');
    const m = rows.map((t) => t.match(/^([0-9.]+) XMR — send exactly/)).find(Boolean);
    return m ? m[1] : '';
  });
  await page.click('.nav-item[data-view="buy"]');
  await page.waitForSelector('#buyForm:not(.hidden)');
  await page.click('#buyAssetSeg [data-asset="XMR"]');
  await page.fill('#buyAmount', String(usd));
  const opened = await dialogAfter(page, '#btnBuyQuote');
  const text = await dialogText(page);
  const cardText = opened ? '' : ' | no dialog; the card reads: ' + oneLine(await page.textContent('#buyRows').catch(() => '(no #buyRows)')).slice(0, 240);
  step('Buy USDm with Monero opens one confirmation in dollars that says a deposit that never mints comes back to the person\'s own Monero', opened && /\$\s?\d/.test(text) && /take it back to your own Monero/.test(text), oneLine(text) + cardText);
  if (!opened) return {};
  await answerDialog(page, true);
  const shown = await page.waitForFunction(() => /\S{20,}/.test(((document.getElementById('buyDepAddr') || {}).textContent) || ''), null, { timeout: 180000, polling: 500 }).then(() => true, () => false);
  const addr = shown ? (await page.textContent('#buyDepAddr')).trim() : '';
  const amount = shown ? await depositLine() : '';
  const swapId = shown ? ((await page.textContent('#buyRows .swap-idbar b').catch(() => '')) || '').trim() : '';
  const failRead = shown ? '' : ' | the card reads: ' + String(await page.textContent('#buyRows').catch(() => '(no #buyRows)')).replace(/\s+/g, ' ').slice(0, 300);
  step('confirming shows the reserve deposit address and the exact Monero to send', shown && addr.length > 20 && Number(amount) > 0, addr.slice(0, 16) + ' · ' + amount + ' XMR · swap ' + swapId + failRead);
  const matches = shown && addr.length > 20 && depositReviewMatches(text,amount,'XMR');
  step('the saved deposit matches the reviewed Monero amount and wallet fee',matches);
  if (!matches) return {};
  return { addr, amount, swapId };
}

// ⭐ A-F244 — THE MONERO RECLAIM (lane speed5-b4, 2026-12-07): a buy asked back BEFORE it is paid (so every custodian holds the
// reclaim before the deposit matures and none proposes its mint, `Node::reclaim_held_for`), then paid: the custodians return
// everything that arrived to the person's own Monero subaddress the deposit's address commits to. THE PEER HOLDS IT: the person's
// own Monero holding shows the coin. Returns whether it did.
async function xmrReclaim(page, W) {
  const refundWait = Math.min(W || STEP_TIMEOUT_MS, STEP_TIMEOUT_MS);
  const d2 = await xmrDeposit(page, ARGS.usd2 || 25);
  if (!d2.addr) return false;
  const offered = await page.waitForSelector('#btnReclaimDeposit', { timeout: 30000 }).then(() => true, () => false);
  step('an unminted Monero deposit offers Reclaim my Monero (A-F244)', offered && /Reclaim my Monero/.test(await page.textContent('#btnReclaimDeposit').catch(() => '')),
    offered ? 'Reclaim is offered' : oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240));
  if (!offered) return false;
  const cOpened = await dialogAfter(page, '#btnReclaimDeposit', 60000);
  const cText = cOpened ? await dialogText(page) : oneLine(await page.textContent('#reclaimMsg').catch(() => ''));
  const reviewed = cOpened && cText.includes(d2.swapId) && /You get back/.test(cText) &&
    /everything that reached/.test(cText) && /\$\s?\d/.test(cText) && /network fees\s*\$\s?\d/.test(cText);
  step('Reclaim names the selected deposit, estimated Monero return and both network fees in dollars', reviewed);
  if (!reviewed) return false;
  await answerDialog(page, true);
  const asked = await page.waitForFunction(() => /Reclaim requested.*refund unverified/i.test(
    document.getElementById('buyRows')?.innerText || ''), null, {timeout:refundWait, polling:100}).then(() => true, () => false);
  const history = await invoke('wallet_swap_history');
  const saved = asked && refundRecorded(refundRequests, history?.swaps, d2.swapId, 'XMR');
  step('The reclaim request matches the deposit and its original Monero return address', saved);
  if (!saved) return false;
  const opening = await holdingOf('XMR');
  const prior = nativeSpendable('XMR', opening);
  if (prior === null) { step('Read spendable Monero before the refund', false); return false; }
  emit({ xmr_deposit: d2.addr, xmr_amount: d2.amount });
  const recorded = await page.waitForFunction(() => /Reclaim recorded · refund unverified/i.test(
    document.getElementById('buyRows')?.innerText || ''), null, {timeout:refundWait, polling:100}).then(() => true, () => false);
  const latest = await invoke('wallet_swap_history');
  const reclaimed = recorded && !/✓ Minted/.test(await page.innerText('#buyRows')) &&
    refundRecorded(refundRequests, latest?.swaps, d2.swapId, 'XMR', true);
  step('The selected deposit records a reclaim and no USDm mint', reclaimed);
  if (!reclaimed) return false;
  await page.click('.nav-item[data-view="wallet"]');
  const end = Date.now() + refundWait;
  let home = false;
  do {
    const h = await holdingOf('XMR'), current = nativeSpendable('XMR', h);
    if (current !== null && current > prior && h.receive_address === opening.receive_address) {
      const gain = current - prior;
      if (gain >= BigInt(refundRequests.at(-1).reply.amount_atomic)) break;
      await page.click('#btnXmrReceive');
      const shown = await page.waitForFunction(() => parseFloat((document.getElementById('xmrHoldingAmt')?.innerText || '')
        .replace(/[^0-9.]/g, '')) > 0, null, {timeout:Math.max(1,end-Date.now()),polling:100}).then(() => true, () => false);
      home = shown && !!h.receive_address && h.arriving_xmr === 0 && current <= BigInt(Number.MAX_SAFE_INTEGER) &&
        moneroHolding(h, h.receive_address, Number(current), false, (await page.innerText('#xmrHoldingAmt')).trim(),
          (await page.innerText('#xmrHoldingSub')).trim(), await page.evaluate(() => Intl.NumberFormat().resolvedOptions().locale));
      if (home) break;
    }
    await pause(500);
  } while (Date.now() < end);
  step('Spendable Monero increased in the same wallet after reclaim. Actual fees still require reconciliation.', home);
  return home;
}

// Each flow clicks what a user clicks and returns the facts the Rust pin checks against the core.
const FLOWS = {
  // A2 + A3 DRIVEN: sell, SAT send, bond and unbond pressed the way a user presses them. Each press opens the dialog
  // before the core is asked; the dialog shows the dollars; Cancel and Escape move nothing; Confirm reaches the core.
  async value_moving_presses(page) {
    await createWallet(page);
    step('home opens', true);
    // Sell 5 USDm for XMR (the one priced asset whose reference price needs no network call from the core). Stake is
    // not pressed: the core pauses it (DB-327) and the page disables the button, which is the right answer.
    await page.click('.nav-item[data-view="buy"]');
    await page.click('#buyModeSeg [data-mode="sell"]');
    await page.click('#sellAssetSeg [data-asset="XMR"]');
    await page.click('#sellDestSeg [data-dest="outside"]'); // a Monero cash-out pays an outside Monero address
    await page.fill('#sellAmount', '5');
    await page.fill('#sellPayoutAddr', '4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge');
    let shown = await dialogAfter(page, '#btnSellUsdm');
    const sellText = await dialogText(page);
    // no dialog: the Sell screen's own answer names why (a refused quote prints there)
    const sellWhy = shown ? '' : oneLine(await page.textContent('#sellRows').catch(() => '') || '');
    // A sale's dollars come from the chain's mark, read from the node. ARGS.priced: the flow runs on a chain that publishes
    // marks (harness::ui_layer2); without one the press must show no dollars it does not have and ask the core nothing.
    if (ARGS.priced) {
      step('Sell opens the confirmation before anything moves', shown && !valueInvokes.some((v) => v.cmd === 'wallet_cash_out'), sellWhy);
      step('the sell confirmation shows $5.00 and a warning', /\$5\.00/.test(sellText) && /cannot be undone/.test(sellText), oneLine(sellText));
      // §BR-14: the flat network fee is shown in dollars, to its third decimal, before anything moves
      step('the sell confirmation shows the $0.001 network fee', /Network fee/.test(sellText) && /\$0\.001/.test(sellText), oneLine(sellText));
      step('focus starts on Cancel', await page.evaluate(() => !!(document.activeElement && document.activeElement.dataset && document.activeElement.dataset.confirm === 'no')));
      await answerDialog(page, false);
      await pause(300);
      step('Cancel moves nothing', !valueInvokes.some((v) => v.cmd === 'wallet_cash_out') && !(await page.$('[role="dialog"]')));
      shown = await dialogAfter(page, '#btnSellUsdm');
      await answerDialog(page, true);
      step('Confirm asks the core to cash out', shown && await reachedCore('wallet_cash_out'));
    } else {
      step('with no chain price, Sell opens no confirmation and asks the core nothing', !shown && !valueInvokes.some((v) => v.cmd === 'wallet_cash_out'), sellWhy);
      await answerDialog(page, false);
    }

    await page.click('.nav-item[data-view="send"]');
    await page.selectOption('#sendAsset', 'SAT');
    await page.fill('#sendTo', 'usdm1qpzry9x8gf2tvdw0s3jn54khce6mua7l');
    await page.fill('#sendAmount', '2');
    shown = await dialogAfter(page, '#btnSend');
    const satText = await dialogText(page);
    step('the SAT send confirmation says plainly it has no dollar price and shows the fee in dollars',
      shown && /No dollar price available/.test(satText) && /\$0\.00/.test(satText) && /cannot be undone/.test(satText), oneLine(satText));
    await answerDialog(page, true);
    step('Confirm asks the core to send SAT', shown && await reachedCore('wallet_send_sat'));

    await page.click('.nav-item[data-view="governance"]');
    if (!await page.locator('#bondAmount').isVisible()) await page.click('details:has(#bondAmount) > summary');
    await page.fill('#bondAmount', '1');
    shown = await dialogAfter(page, '#btnBond');
    const bondText = await dialogText(page);
    step('the bond confirmation names the lock and the slashing risk', shown && /locked/.test(bondText) && /slashing/.test(bondText), oneLine(bondText));
    await answerDialog(page, true);
    step('Confirm asks the core to bond', shown && await reachedCore('wallet_bond_sat'));

    shown = await dialogAfter(page, '#btnUnbond');
    await page.keyboard.press('Escape');
    await pause(300);
    step('Escape on the unbond confirmation moves nothing', shown && !valueInvokes.some((v) => v.cmd === 'wallet_unbond') && !(await page.$('[role="dialog"]')));
    return { value_invokes: valueInvokes };
  },
  // R7 F3: the checksummed master key. Create a wallet, read its address and its master key from Settings → View recovery
  // seed, lock, then on the restore screen: a key with ONE mistyped character is refused by name and opens nothing; the
  // true key reopens the SAME address.
  async restore_master_key(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => { const t = document.getElementById('homeAddress').textContent.trim(); return t && t !== '—'; });
    const address = (await page.textContent('#homeAddress')).trim();
    await page.click('.nav-item[data-view="settings"]');
    await page.click('#btnViewSeed');
    await page.click('#btnViewSeed');
    await page.waitForSelector('#viewSeedBox:not(.hidden)');
    const box = await page.textContent('#viewSeedBox');
    const m = box.match(/[0-9a-f]{64}-[0-9a-f]{8}/);
    step('Settings shows a 64-hex master key with its 8-hex checksum', !!m, oneLine(box).slice(0, 80) + '…');
    const mk = m ? m[0] : '';
    await page.click('#btnLock');
    await page.waitForSelector('#screen-welcome:not(.hidden)');
    await page.click('#btnRestore');
    await page.waitForSelector('#screen-restore:not(.hidden)');
    const typo = mk ? (mk[10] === '0' ? mk.slice(0, 10) + '1' + mk.slice(11) : mk.slice(0, 10) + '0' + mk.slice(11)) : 'x';
    await page.fill('#restoreSeed', typo);
    await page.click('#btnDoRestore');
    await page.waitForFunction(() => /fail/i.test(document.getElementById('restoreMsg').textContent));
    const typoMsg = (await page.textContent('#restoreMsg')).trim();
    step('a master key with one mistyped character is refused by its checksum', /checksum/.test(typoMsg), oneLine(typoMsg));
    step('the refused key opened no wallet', await page.isVisible('#screen-restore') && !(await page.isVisible('#screen-home')));
    const t0 = Date.now();
    await page.fill('#restoreSeed', mk.toUpperCase());
    await page.click('#btnDoRestore');
    await page.waitForSelector('#screen-home:not(.hidden)');
    const restoreMs = Date.now() - t0;
    step('the true master key (any case) opens home in under 1 s', restoreMs < 1000, restoreMs + ' ms');
    const mkBack = await masterKeyShown(page);
    step('the restored wallet is the SAME wallet (Settings shows the same master key)', !!mk && mkBack === mk, mkBack.slice(0, 12) + '… vs ' + mk.slice(0, 12) + '…');
    const back = await offlineRestoreShowsNoAddress(page, address);
    return { address_shown: back, address_before: address, master_key_same: !!mk && mkBack === mk, restore_ms: restoreMs };
  },
  // R7 F2: restore from the 24 words — the phrase shown at creation, typed back after a lock, reopens the SAME wallet in
  // under a second; a phrase with one word changed opens nothing.
  async restore_phrase(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnCreate');
    await page.waitForSelector('#screen-create:not(.hidden)');
    await page.waitForSelector('#createSeed:not(.hidden)');
    const words = await seedWords(page);
    step('the phrase shown has 24 words', words.length === 24, words.length + ' words');
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => { const t = document.getElementById('homeAddress').textContent.trim(); return t && t !== '—'; });
    const address = (await page.textContent('#homeAddress')).trim();
    const mk = await masterKeyShown(page);
    await page.click('#btnLock');
    await page.waitForSelector('#screen-welcome:not(.hidden)');
    await page.click('#btnRestore');
    await page.waitForSelector('#screen-restore:not(.hidden)');
    const changed = words.slice();
    changed[5] = changed[5] === 'abandon' ? 'ability' : 'abandon';
    await page.fill('#restoreSeed', changed.join(' '));
    await page.click('#btnDoRestore');
    await pause(800);
    const opened = await page.isVisible('#screen-home');
    const mk1 = opened ? await masterKeyShown(page) : '';
    step('a phrase with one word changed does not reopen this wallet', !opened || (!!mk1 && mk1 !== mk), opened ? 'opened another wallet' : 'refused');
    if (opened) {
      await page.click('.nav-item[data-view="settings"]');
      await page.click('#btnLock');
      await page.waitForSelector('#screen-welcome:not(.hidden)');
      await page.click('#btnRestore');
      await page.waitForSelector('#screen-restore:not(.hidden)');
    }
    const t0 = Date.now();
    await page.fill('#restoreSeed', words.join(' '));
    await page.click('#btnDoRestore');
    await page.waitForSelector('#screen-home:not(.hidden)');
    const restoreMs = Date.now() - t0;
    step('the true phrase opens home in under 1 s', restoreMs < 1000, restoreMs + ' ms');
    const mkBack = await masterKeyShown(page);
    step('the restored wallet is the SAME wallet (Settings shows the same master key)', !!mk && mkBack === mk, mkBack.slice(0, 12) + '… vs ' + mk.slice(0, 12) + '…');
    const back = await offlineRestoreShowsNoAddress(page, address);
    return { address_shown: back, address_before: address, master_key_same: !!mk && mkBack === mk, restore_ms: restoreMs };
  },
  // AUTO-OPSEC (user 2026-10-28): on by default; turning it off shows ONE warning that the transactions will not be
  // private, Cancel keeps it on, confirming turns it off in the CORE, and turning it back on asks nothing.
  async auto_opsec_toggle(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="settings"]');
    await page.waitForFunction(() => document.getElementById('settingsOpsecState').textContent.trim() === 'on');
    step('Auto-OPSEC is on by default', true);
    const opened = await dialogAfter(page, '#settingsOpsecToggle');
    const text = await dialogText(page);
    step('turning it off opens a warning that the transactions will not be private', opened && /NOT be private/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel keeps it on', (await page.textContent('#settingsOpsecState')).trim() === 'on');
    await dialogAfter(page, '#settingsOpsecToggle');
    await answerDialog(page, true);
    await page.waitForFunction(() => /off/.test(document.getElementById('settingsOpsecState').textContent));
    const coreOff = await invoke('wallet_auto_opsec');
    step('confirming turns it off in the core', coreOff && coreOff.on === false, JSON.stringify(coreOff));
    await page.click('#settingsOpsecToggle');
    await pause(300);
    step('turning it back on asks nothing', !(await page.$('[role="dialog"]')));
    const coreOn = await invoke('wallet_auto_opsec');
    step('and the core is on again', coreOn && coreOn.on === true, JSON.stringify(coreOn));
    return { on_after: coreOn && coreOn.on };
  },
  // §BR-11 "BOND MY REWARDS": OFF by default; turning it on opens ONE confirmation naming the $0.00 cost and the 21-day
  // unbonding, Cancel keeps it off, and confirming sends the switch to the core.
  async bond_rewards_toggle(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="governance"]');
    await revealRewards(page);
    await page.waitForFunction(() => document.getElementById('bondRewardsState').textContent.trim() === 'off');
    step('Bond my rewards is off by default', true);
    const opened = await dialogAfter(page, '#bondRewardsToggle');
    const text = await dialogText(page);
    step('turning it on opens a confirmation naming $0.00 and the 21-day unbonding', opened && /\$0\.00/.test(text) && /21 days/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel keeps it off', (await page.textContent('#bondRewardsState')).trim() === 'off');
    // Confirming sends `wallet_set_bond_rewards` — a value-moving command, which this harness records at the core's door
    // and does not run (the Rust pin asserts it arrived only after the dialog above was answered).
    const reopened = await dialogAfter(page, '#bondRewardsToggle');
    await answerDialog(page, true);
    await pause(300);
    step('confirming sends the switch to the core through the same dialog', reopened);
    return { confirmed: reopened };
  },
  // §22 4 "Become a validator": ONE tap opens ONE confirmation naming the $0.00 fee, that the computer must stay online, the
  // 21-day exit and what each slash costs (delegators' SAT only for theft); Cancel sends nothing; confirming sends the one-tap
  // bond (value-moving: recorded at the core's door).
  async become_validator(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="governance"]');
    await page.waitForSelector('#btnBecomeValidator');
    const opened = await dialogAfter(page, '#btnBecomeValidator');
    const text = await dialogText(page);
    step('one tap opens one confirmation naming $0.00, staying online, the 21-day exit and what a slash costs',
      opened && /\$0\.00/.test(text) && /online/.test(text) && /21 days/.test(text) && /delegated/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel sends nothing', !valueInvokes.some((v) => v.cmd === 'wallet_become_validator') && !(await page.$('[role="dialog"]')));
    const again = await dialogAfter(page, '#btnBecomeValidator');
    await answerDialog(page, true);
    await pause(300);
    step('confirming sends the one-tap bond through the same dialog', again && valueInvokes.some((v) => v.cmd === 'wallet_become_validator'));
    return { confirmed: again };
  },
  // §BR-8 "Take my rewards in Bitcoin": off by default; turning it on opens one confirmation naming the per-piece network fee
  // and the privacy delay; Cancel keeps it off; confirming sends the switch (value-moving: recorded at the core's door).
  async rewards_btc_toggle(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="governance"]');
    await revealRewards(page);
    await page.waitForFunction(() => document.getElementById('rewardsBtcState').textContent.trim() === 'off');
    step('Take my rewards in Bitcoin is off by default', true);
    const opened = await dialogAfter(page, '#rewardsBtcToggle');
    const text = await dialogText(page);
    step('turning it on opens a confirmation naming the per-piece fee in dollars and the privacy delay', opened && /\$0\.00/.test(text) && /privacy delay/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel keeps it off', (await page.textContent('#rewardsBtcState')).trim() === 'off' && !valueInvokes.some((v) => v.cmd === 'wallet_set_rewards_in_btc'));
    const reopened = await dialogAfter(page, '#rewardsBtcToggle');
    await answerDialog(page, true);
    await pause(300);
    step('confirming sends the switch to the core through the same dialog', reopened && valueInvokes.some((v) => v.cmd === 'wallet_set_rewards_in_btc'));
    return { confirmed: reopened };
  },
  // §BR-8 B8-b the remixer: off by default; turning it on opens one confirmation naming the per-round Bitcoin fee in dollars;
  // Cancel keeps it off; confirming sends the switch (value-moving: recorded at the core's door).
  async remix_toggle(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="governance"]');
    await revealRewards(page);
    await page.waitForFunction(() => document.getElementById('remixState').textContent.trim() === 'off');
    step('remixing is off by default', true);
    const opened = await dialogAfter(page, '#remixToggle');
    const text = await dialogText(page);
    step('turning it on opens a confirmation naming the per-round fee in dollars', opened && /\$0\.30/.test(text) && /network fee/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel keeps it off', (await page.textContent('#remixState')).trim() === 'off' && !valueInvokes.some((v) => v.cmd === 'wallet_set_remix'));
    const reopened = await dialogAfter(page, '#remixToggle');
    await answerDialog(page, true);
    await pause(300);
    step('confirming sends the switch to the core', reopened && valueInvokes.some((v) => v.cmd === 'wallet_set_remix'));
    return { confirmed: reopened };
  },
  // R7 F7 — A SWAP THROUGH THE WALLET (IonSwap's provider call): the confirmation names what the user pays and receives in
  // dollars and the 0.25 % wallet fee BEFORE anything is built; Cancel sends nothing; confirming sends the fill to the core.
  async swap_confirm(page) {
    await createWallet(page);
    const otherHex = 'ab'.repeat(24);
    const ask = (budget) => page.evaluate(([b, other]) => {
      window.__swapDone = null;
      _dappProviderCall('swapExecute', { assetA: other, assetB: USDM_ASSET_TAG_HEX, budget: b, minOut: 100000000, fromLevel:0, span:64 })
        .then(() => { window.__swapDone = 'ok'; }, (e) => { window.__swapDone = String(e && (e.message || e)); });
    }, [budget, otherHex]);
    await ask(250000000);
    await page.waitForSelector('[role="dialog"]', { timeout: 5000 }).catch(() => null);
    const text = await dialogText(page);
    step('the swap opens a confirmation naming $2.50 paid and the 0.25 % wallet fee', /\$2\.50/.test(text) && /0\.25%/.test(text) && /Wallet fee/.test(text), oneLine(text));
    const shownFee = parseFloat(((text.match(/Wallet fee[^$]*\$\s?([0-9.]+)/) || [])[1]) || 'NaN');
    step('the wallet fee is shown in dollars and never under what is charged (0.25 % of $2.50 = $0.00625)', shownFee >= 0.00625 && shownFee < 0.01, oneLine(text));
    await answerDialog(page, false);
    await page.waitForFunction(() => window.__swapDone !== null, null, { timeout: 5000 }).catch(() => null);
    const declined = await page.evaluate(() => window.__swapDone);
    step('Cancel sends nothing and the app is told the user declined', /USER_DECLINED/.test(String(declined)) && !valueInvokes.some((v) => v.cmd === 'dapp_provider_swap_execute'), String(declined));
    await ask(250000000);
    await page.waitForSelector('[role="dialog"]', { timeout: 5000 }).catch(() => null);
    await answerDialog(page, true);
    await pause(300);
    step('confirming sends the swap to the core through the same dialog', valueInvokes.some((v) => v.cmd === 'dapp_provider_swap_execute'));
    return { declined };
  },
  // ⭐ R7 F13 — A DSOL CALL THROUGH THE WALLET shows the PUBLISHER FEE in dollars before confirming (§BR-12): the dialog names
  // the deployed fee the app handed over ($0.50; a second contract's $2.00 — the dollars follow the manifest, never a constant)
  // and the network fee; Cancel sends nothing and the app is told the user declined; confirming reaches the core's
  // `dapp_provider_dsol_call` through the same dialog. Driven through the provider call a launchpad app makes.
  async dsol_call_confirm(page) {
    await createWallet(page);
    const callFor = (feeAtomic, tag) => ({ cid: tag.repeat(32), manifest: { code_id: 'aa'.repeat(32), publisher_fee_atomic: feeAtomic, publisher_spk: 'bb'.repeat(32), deployer_id: 'cc'.repeat(32) },
      view_ek: 'dd'.repeat(1184), code: '01', entrypoint: 'main', argv: '', height_class: 14, storage: [], state_path: { mask: '00'.repeat(32), sibs: [] } });
    const ask = (call) => page.evaluate((c) => {
      window.__dsolDone = null;
      _dappProviderCall('dsolCall', { call: c }).then(() => { window.__dsolDone = 'ok'; }, (e) => { window.__dsolDone = String(e && (e.message || e)); });
    }, call);
    await ask(callFor(50000000, 'c1'));
    await page.waitForSelector('[role="dialog"]', { timeout: 5000 }).catch(() => null);
    let text = await dialogText(page);
    step('the call opens a confirmation naming the publisher fee in dollars ($0.50) and the network fee', /Publisher fee/.test(text) && /\$0\.50/.test(text) && /Network fee/.test(text), oneLine(text));
    await answerDialog(page, false);
    await page.waitForFunction(() => window.__dsolDone !== null, null, { timeout: 5000 }).catch(() => null);
    const declined = await page.evaluate(() => window.__dsolDone);
    step('Cancel sends nothing and the app is told the user declined', /USER_DECLINED/.test(String(declined)) && !valueInvokes.some((v) => v.cmd === 'dapp_provider_dsol_call'), String(declined));
    await ask(callFor(200000000, 'c2'));
    await page.waitForSelector('[role="dialog"]', { timeout: 5000 }).catch(() => null);
    text = await dialogText(page);
    step('a second contract\'s dialog shows ITS fee ($2.00): the dollars follow the manifest', /\$2\.00/.test(text) && !/\$0\.50/.test(text), oneLine(text));
    await answerDialog(page, true);
    step('confirming sends the call to the core through the same dialog', await reachedCore('dapp_provider_dsol_call'));
    return { declined };
  },
  // ⭐ R7 F13 LAYER 2 — CALL A DEPLOYED CONTRACT FROM THE SHIPPED WALLET (live, against a simulated node): a new wallet reports
  // its address (the simulator funds it), waits for the credit on the home screen, then calls ARGS.call through the provider's
  // one dollar confirmation naming the publisher fee; the core's real answer (the call's tx hash) reaches the simulator, which
  // asserts the PEER node's contract-state root moved and the publisher's wallet holds the fee note.
  async live_dsol_call(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnCreate');
    await page.waitForSelector('#screen-create:not(.hidden)');
    await page.waitForSelector('#createSeed:not(.hidden)');
    const words = await seedWords(page);
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address, phrase: words.join(' ') });
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await openingCredit(page, awaitCash, ARGS.opening_atomic);
    step('the credit shows on the home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return { address };
    await page.evaluate((c) => {
      window.__dsolDone = null;
      _dappProviderCall('dsolCall', { call: c }).then(() => { window.__dsolDone = 'ok'; }, (e) => { window.__dsolDone = String(e && (e.message || e)); });
    }, ARGS.call);
    const opened = await page.waitForSelector('[role="dialog"]', { timeout: 10000 }).then(() => true, () => false);
    const text = await dialogText(page);
    step('the call opens one confirmation naming the publisher fee in dollars', opened && /Publisher fee/.test(text) && /\$\s?\d/.test(text), oneLine(text));
    const shownFee = parseFloat(((text.match(/Publisher fee[^$]*\$\s?([0-9.]+)/) || [])[1]) || 'NaN');
    await answerDialog(page, true);
    const done = await page.waitForFunction(() => window.__dsolDone !== null, null, { timeout: ARGS.call_wait_ms || 900000, polling: 500 }).then(() => true, () => false);
    const result = await page.evaluate(() => window.__dsolDone);
    step('the core accepted the call and submitted it', done && result === 'ok', String(result));
    return { address, called: result === 'ok', shown_fee_usd: shownFee };
  },
  // ⭐ app:ide-deploy (A-F210; lane speed5-tests 2026-12-07): A PERSON DEPLOYS THE CONTRACT THEY BUILT IN THE IDE, THROUGH THEIR WALLET.
  // The IDE is the node's own (its site host serves ide-monerousd-org); the shipped wallet page is funded by the check, opens its site
  // door (#web3Arm, as live_web3_connect), and the IDE connects to it, compiles its first shipped template with its own compiler and
  // stdlib (app_ide.py's call), and deploys it with the IDE's own deploy call (pages/deploy.js `provider.deployContract`, what its
  // Deploy button runs after its preview). The wallet must show the deploy with its cost in dollars before anything moves, and the core
  // must publish it; the check that runs this flow asserts the PEER node's contract-state root took it (net/ui_flow.py).
  // A-F210 as read 2026-12-02: deployContract is implemented by no shipped wallet, so this flow is RED at the step that names it until
  // the wallet answers it.
  async live_ide_deploy(page) {
    const B = ARGS.node_site || 'http://127.0.0.1:27752';
    const ideCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    await followSimClock(ideCtx); // its timers too run on the simulation's clock (stopped when the browser closes)
    ideCtx.setDefaultTimeout(STEP_TIMEOUT_MS);
    const ide = await ideCtx.newPage();
    const ideErrors = [];
    ide.on('pageerror', (e) => ideErrors.push(String(e && e.message || e)));
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address });
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: ARGS.wait_ms || 600000, polling: 1000 }).then(() => true, () => false);
    step('the credit shows on the wallet\'s home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return { address };
    await page.click('.nav-item[data-view="browser"]');
    await page.waitForSelector('#web3Arm');
    await page.click('#web3Arm');
    await page.waitForFunction(() => /Ready/.test((document.getElementById('web3Said') || {}).textContent || ''));
    await ide.goto(B + '/ide-monerousd-org/');
    const mounted = await ide.waitForFunction(() => !!window.__monerousd_ide, null, { timeout: 90000 }).then(() => true, () => false);
    step('the IDE mounts from the node\'s own site host', mounted, ideErrors.slice(0, 2).join(' | '));
    if (!mounted) return { address };
    const hasProvider = await ide.evaluate(async () => {
      const base = location.pathname.replace(/[^/]*$/, '');
      const cs = await import(base + 'lib/connection-store.js');
      return !!cs.getProvider();
    });
    step('the IDE finds a wallet to deploy through (its provider)', hasProvider);
    if (!hasProvider) return { address };
    const connecting = ide.evaluate(async () => {
      const base = location.pathname.replace(/[^/]*$/, '');
      const cs = await import(base + 'lib/connection-store.js');
      try { await cs.connect(); return cs.isConnected() ? 'ok' : 'not connected'; } catch (e) { return String(e && (e.message || e)); }
    });
    const ask = await page.waitForSelector('[role="dialog"]', { timeout: 30000 }).then(() => true, () => false);
    const askText = ask ? await dialogText(page) : '';
    if (ask) await answerDialog(page, true);
    const linked = await connecting;
    step('the wallet names the IDE before it connects, and the IDE is connected after the approval', ask && linked === 'ok', oneLine(askText) + ' | ' + linked);
    if (linked !== 'ok') return { address };
    const built = await ide.evaluate(async () => {
      const base = location.pathname.replace(/[^/]*$/, '');
      const m = await import(base + 'templates/manifest.js');
      const c = await import(base + 'lib/dsol-compiler.js');
      for (const t of (m.DSOL_TEMPLATES || [])) {
        const files = Object.values(t).filter(Array.isArray).flat().filter((f) => f && typeof f.content === 'string' && /\.dsol$/.test(f.path || ''));
        for (const f of files) {
          try {
            const r = c.compileSource(f.content, { stdlibMap: m.STDLIB });
            if (r && r.bytecode && r.codeHash) { window.__ideDeployBuilt = r; return { id: t.id, file: f.path, codeHash: String(r.codeHash) }; }
          } catch (_) { /* the next template */ }
        }
      }
      return null;
    });
    step('the IDE compiles a shipped template with its own compiler', !!built, JSON.stringify(built || {}).slice(0, 160));
    if (!built) return { address };
    const deploying = ide.evaluate(async (name) => {
      const base = location.pathname.replace(/[^/]*$/, '');
      const p = await import(base + 'lib/provider.js');
      const r = window.__ideDeployBuilt;
      try { return { ok: await p.deployContract({ bytecode: r.bytecode, abi: r.abi, codeHash: r.codeHash, name, constructorArgs: [] }) }; }
      catch (e) { return { err: String(e && (e.message || e)) }; }
    }, built.id);
    const shown = await page.waitForSelector('[role="dialog"]', { timeout: 60000 }).then(() => true, () => false);
    const text = shown ? await dialogText(page) : '';
    step('the wallet shows the deploy and its cost in dollars before anything moves', shown && /\$\s?\d/.test(text), oneLine(text));
    if (shown) await answerDialog(page, true);
    const res = await deploying;
    const tx = res.ok && (res.ok.txHash || res.ok.tx_hash || res.ok.txid || res.ok.cid || res.ok.contractId);
    step('the wallet\'s core published the deploy and the IDE got its answer', !!tx && !res.err, JSON.stringify(res).slice(0, 200));
    emit({ deployed: tx || '', code_hash: built.codeHash });
    return { address, deployed: tx || '' };
  },
  // ⭐ WEBSITE CONNECT, LIVE (real nodes, the real core, the real door, the shipped wallet page AND the shipped site):
  // a browser page of IonSwap served by a host with NO node behind it (what a static official host is) connects to this
  // wallet, reads the chain through the wallet's node, is refused balances until the wallet's user allows that site,
  // and creates a token the wallet prices, approves and sends. Then that host is stopped, and the same pages served by
  // the node's own site host connect and read the chain the same way. The check that spawned this flow funds the
  // wallet and asserts the created token on the PEER node.
  async live_web3_connect(page) {
    const swapDeadline = Date.now() + (SIM_CLOCK_FD === null ? ARGS.call_wait_ms || 900000 : 85000);
    const http = await import('node:http');
    const SITES = path.resolve(ARGS.sites_dir);
    const DOOR = 'http://127.0.0.1:27751';
    const server = http.createServer(async (req, res) => {
      const u = new URL(req.url, 'http://x');
      const rel = path.normalize(decodeURIComponent(u.pathname.endsWith('/') ? u.pathname + 'index.html' : u.pathname));
      const file = path.join(SITES, rel);
      if (!file.startsWith(SITES + path.sep) || u.pathname.includes('/api/')) { res.writeHead(404); res.end(); return; }
      try { const body = await readFile(file); res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' }); res.end(body); }
      catch (_) { res.writeHead(404); res.end(); }
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const A = 'http://127.0.0.1:' + server.address().port; // the static-only host
    const B = ARGS.node_site || 'http://127.0.0.1:27752'; // the same pages, served by the node's own site host
    const siteCtx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    await followSimClock(siteCtx); // its timers too run on the simulation's clock (stopped when the browser closes)
    siteCtx.setDefaultTimeout(STEP_TIMEOUT_MS);
    let site = await siteCtx.newPage();
    const siteErrors = [];
    site.on('pageerror', (e) => siteErrors.push(String(e && e.message || e)));
    const rpc = (method, params, ms) => site.evaluate(([m, p, w]) => window.monerousd.rpc(m, p || {}, w || 30000).then((r) => ({ ok: r }), (e) => ({ err: String(e.message || e), hidden: e.hidden || '' })), [method, params, ms]);
    const approveInWallet = async (must, review) => {
      const shown = await page.waitForSelector('[role="dialog"]', { timeout: 30000 }).then(() => true, () => false);
      const text = shown ? await dialogText(page) : '';
      const ok = shown && must.every((m) => (m instanceof RegExp ? m.test(text) : text.includes(m))) &&
        (!review || review(await page.locator('[role="dialog"]').first().evaluate(confirmationView)));
      if (shown) await answerDialog(page, ok);
      return { ok, text: oneLine(text) };
    };

    // 1. the wallet, funded by the check that runs this flow
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address });
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: ARGS.wait_ms || 600000, polling: 1000 }).then(() => true, () => false);
    step('the credit shows on the wallet\'s home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return { address };

    // 2. the site with no wallet: it offers Connect, shows no dead end, and the wallet's door does not answer it
    await site.goto(A + '/ionswap-monerousd-org/#/pools');
    await site.waitForSelector('#connect-btn');
    await site.waitForSelector('[data-connect]');
    const before = await site.evaluate(() => ({ btn: document.getElementById('connect-btn').textContent.trim(), text: document.body.innerText }));
    step('with no wallet the site offers Connect wallet and no dead end', /Connect wallet/.test(before.btn) && !/inside the MoneroUSD wallet|Open in the (MoneroUSD )?wallet|Open IonSwap/i.test(before.text), before.btn);
    const shut = await site.evaluate(async (door) => { try { await fetch(door + '/connect', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }); return 'answered'; } catch (_) { return 'no answer'; } }, DOOR);
    step('the wallet\'s door does not answer a site before its user opens it', shut === 'no answer', shut);

    // 3. the user opens the door, the site asks, the wallet names the site, the user approves
    await page.click('.nav-item[data-view="browser"]');
    await page.waitForSelector('#web3Arm');
    await page.click('#web3Arm');
    await page.waitForFunction(() => /Ready/.test((document.getElementById('web3Said') || {}).textContent || ''));
    await site.click('#connect-btn');
    const ask = await approveInWallet([A.replace('http://', ''), /cannot see your address or your balances/]);
    step('the wallet names the site and says what it cannot see, before anything is shared', ask.ok, ask.text);
    const linked = await site.waitForFunction(() => /Connected/.test(document.getElementById('connect-btn').textContent), null, { timeout: 60000 }).then(() => true, () => false);
    step('the site is connected after the approval', linked, (await site.textContent('#connect-btn')).trim());
    if (!linked) return { address };
    const tokenA = await site.evaluate(() => { try { return JSON.parse(sessionStorage.getItem('monerousd.connect.session')).token; } catch (_) { return ''; } });

    // Request payment before granting balance access. The site learns
    // only submission status. The simulator checks both wallets and both
    // ledgers before the same payer can spend its change on later actions.
    let payment_verified = false;
    if (ARGS.cash_observed || SIM_CLOCK_FD !== null) {
      const amount = ARGS.amount, to = ARGS.to, feeAtomic = ARGS.fee_atomic;
      if (!ARGS.cash_observed || !to || !Number.isSafeInteger(feeAtomic) || feeAtomic <= 0 ||
          !(amount > 0) || address === to || cashSends.length) throw Error('Missing independent payment setup');
      const remaining = () => Math.max(1,swapDeadline-Date.now());
      const opening = await siteOpening(page,awaitCash,remaining,3000000000);
      step('the website payer starts with the exact final opening credit',opening);
      if (!opening) throw Error('Unverified website payment opening');
      senderBalance = 3000000000;
      const call = rpc('transfer',{to,amount:String(amount)},remaining());
      const approval = await approveInWallet([/asks you to send/],view=>view.unique &&
        paymentConfirmation(view,{to,amount,feeAtomic,site:A}));
      const response = await call;
      const cmd = cashSends[0];
      const submitted = approval.ok && !response.err && cashSends.length===1 &&
        cmd?.cmd==='dapp_provider_transfer' && response.ok && Object.keys(response.ok).length===1 &&
        response.ok.status===(cmd.reply?.queued===true?'settling':'pending');
      step('one reviewed website transfer returns submission status only',!!submitted);
      if (!submitted) throw Error('Unverified website payment submission');
      await page.click('.nav-item[data-view="send"]',{timeout:remaining()});
      const verified = await confirmDebit(page,0,amount,swapDeadline);
      step('the website payer confirms the exact debit, fee and spendable change',verified);
      if (!verified) throw Error('Unverified website payment debit');
      payment_verified = await poolObservation(ARGS.cash_observed,'website_payment',
        ()=>emit({website_payment:{ok:verified,debits_verified:cashSends.length}}),swapDeadline);
      step('the separate wallet received the matching spendable final payment on its own peer',payment_verified);
      if (!payment_verified) throw Error('Missing independent website payment confirmation');
      await page.click('.nav-item[data-view="browser"]',{timeout:remaining()});
    }

    // 4. the chain is read THROUGH THE WALLET'S NODE: this host has no node and answers no /api route
    const assets = await rpc('nativeAssets');
    const names = assets.ok && Array.isArray(assets.ok.assets) ? assets.ok.assets.map((a) => a.sym + ':' + (a.usd || 0)) : [];
    step('the site reads the chain\'s assets and prices through the wallet\'s node', names.length >= 2, names.join(' ') || assets.err);
    const height = await rpc('getHeight');
    step('the site reads the chain\'s height through the wallet\'s node', !!height.ok, JSON.stringify(height).slice(0, 140));

    // 5. protections on by default: a session name and no address; no balance until the user allows THIS site
    const me = await rpc('connect');
    step('connecting hands the site a session name and no address', !!(me.ok && me.ok.session && me.ok.address === ''), JSON.stringify(me).slice(0, 160));
    const hid = await rpc('assets');
    step('balances are hidden from the site by default', hid.hidden === 'balances', JSON.stringify(hid).slice(0, 160));
    await site.click('#connect-btn');
    // FIXTURE-DEFECT (lane eco, 2026-12-06): `[data-connect-balances]` names TWO buttons, the page's hidden note
    // (ionswap lib/native.js hiddenNote, first in page order) and the open connection dialog's (app.js drawPanel, appended last
    // to the body, an aria-modal dialog over the page). The bare selector took the first, under the dialog, and timed out at
    // 15 s (run 48, 5daae00bd). A person presses the dialog's button, the one in front; the product serves both (app.js click handler).
    await site.click('#connect-panel [data-connect-balances]');
    const grant = await approveInWallet([/asks to see your balances/, A]);
    step('the wallet asks before a site sees balances, naming the site', grant.ok, grant.text);
    let held = { err: 'not read' };
    for (const t = Date.now(); Date.now() - t < 60000;) { held = await rpc('assets'); if (held.ok) break; await pause(1500); }
    const holds = held.ok && Array.isArray(held.ok.assets) ? held.ok.assets.filter((a) => Number(a.atomic) > 0).length : 0;
    step('allowed, the site sees what the wallet holds', holds > 0, JSON.stringify(held).slice(0, 200));

    // 6. TRANSACT from the site: the page asks, the wallet prices it in dollars and asks, the core builds and sends it
    await site.goto(A + '/ionswap-monerousd-org/#/create');
    await site.waitForSelector('#crSym');
    await site.fill('#crSym', ARGS.symbol);
    await site.fill('#crName', 'Website Connect Check');
    // Keep the separate book lot and sales funded after depositing 1,000 tokens.
    const supply = '2000';
    await site.fill('#crSupply', supply);
    const priced = await site.waitForFunction(() => { const b = document.getElementById('crGo'); return b && !b.disabled; }, null, { timeout: 60000 }).then(() => true, () => false);
    step('the site shows the chain\'s creation price, read through the wallet', priced, oneLine(await site.textContent('#crFacts')));
    let tag = '', token = '';
    if (priced) {
      const before = web3Creations.length;
      await site.click('#crGo');
      const create = await approveInWallet([ARGS.symbol, /\$\s?\d/]);
      step('the wallet shows the creation and its price in dollars before anything moves', create.ok, create.text);
      const made = await site.waitForSelector('#crDone .cardtext', { timeout: ARGS.call_wait_ms || 900000 }).then(() => true, () => false);
      const links = made ? await site.locator('#crBtns a').evaluateAll(as => as.map(a => a.getAttribute('href'))) : [];
      const receipt = web3Creations[before];
      const matches = made && create.ok && web3Creations.length === before + 1 &&
        poolCreationMatches(receipt, ARGS.symbol, supply, links);
      if (matches) ({ asset_tag_hex:tag, asset_id:token } = receipt);
      step('the site shows the token the wallet created and sent', matches, matches ? 'market and pool match' : 'creation links or receipt missing or inconsistent');
      emit({ created: tag });
    }

    // 6b. ⛔ WALLET-FEATURES-E2E (2026-11-28): every other value-moving call a site can make, each asked from the site, shown by
    // the wallet with its dollars, approved, and carried out by the core: send an asset, publish a profile, register an @name,
    // create an NFT collection (and read the collection job until the NFT is made)
    const fromSite = async (method, params, must, review) => {
      const call = rpc(method, params, ARGS.call_wait_ms || 900000);
      const ap = await approveInWallet(must, review);
      return { ap, r: await call };
    };
    if (tag) {
      // 2^33 atomic (85.9 tokens): a power of two sits on the DEX's price grid as entered, so the note this send makes is exactly the
      // lot a resting order below spends (`dapp_provider_order_post` funds an order from a note of exactly its lot)
      const sa = await fromSite('sendAsset', { to: 'self', asset: tag, atomic: 8589934592 }, [/set aside/, /\$\s?\d/]);
      step('a site sends an asset: the wallet names it and its fee in dollars, and the core sends it', sa.ap.ok && !!sa.r.ok && !sa.r.err, sa.ap.text + ' | ' + JSON.stringify(sa.r).slice(0, 160));
    }
    const pr = await fromSite('profileSet', { display: 'Web3 Check', bio: 'a site set this profile', feeMicro: 0 }, [/Publish your profile/, /\$\s?\d/]);
    step('a site publishes the profile: the wallet shows its chain fee in dollars, and the core publishes it', pr.ap.ok && !!pr.r.ok && !pr.r.err, pr.ap.text + ' | ' + JSON.stringify(pr.r).slice(0, 160));
    const handle = 'w3c' + Date.now().toString(36);
    const dr = await fromSite('dirRegister', { kindGroup: false, key: handle, display: 'Web3 Check', topic: '' }, ['@' + handle, /\$\s?\d/]);
    step('a site registers an @name: the wallet names it and its fee in dollars, and the core publishes it', dr.ap.ok && !!dr.r.ok && !dr.r.err, dr.ap.text + ' | ' + JSON.stringify(dr.r).slice(0, 160));
    // a 1×1 PNG, the smallest picture an NFT may carry
    const artHex = '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c6360f8cf00000301010018dd8db00000000049454e44ae426082';
    const nsym = 'W3N' + (Date.now() % 100000);
    const cc = await fromSite('createCollection', { items: [{ symbol: nsym, name: 'Web3 Check NFT', artHex }] }, [/create 1 NFT/, /\$\s?\d/]);
    step('a site asks for an NFT collection: the wallet prices it in dollars and the core starts it', cc.ap.ok && !!cc.r.ok && !cc.r.err, cc.ap.text + ' | ' + JSON.stringify(cc.r).slice(0, 160));
    let job = {};
    for (const t = Date.now(); Date.now() - t < (ARGS.call_wait_ms || 900000);) {
      const p = await rpc('collectionProgress');
      job = p.ok || {};
      if (!job.running && ((job.made || []).length || (job.failed || []).length)) break;
      await pause(3000);
    }
    step('the NFT the site asked for is made', (job.made || []).length === 1 && !(job.failed || []).length, JSON.stringify(job).slice(0, 200));

    // 6c. ⛔ WALLET-FEATURES-E2E (user 2026-11-29: "get all the wallet features working e2e") — IONSWAP POOLS, from the site, on
    // the token it just made. After trading and collecting fees the wallet
    // locks shares for three chain minutes, unlocks part and withdraws the
    // rest of that lock. A plain withdrawal precedes the two-pool swap.
    const read = async (method,args) => (await rpc(method,args,Math.max(1,Math.min(30000,swapDeadline-Date.now())))).ok;
    const publicPool=({pool:p})=>({
      locks:p.locks.map(({unit,shares})=>({unit,shares})),
      token:p.token,token_atomic:p.token_atomic,usdm_atomic:p.usdm_atomic,
      shares:p.shares,locked_shares:p.locked_shares,batch:p.batch,settled_through:p.settled_through,
      creator_owed_token_atomic:p.creator_owed_token_atomic,creator_owed_usdm_atomic:p.creator_owed_usdm_atomic
    });
    const poolState=async token=>{
      const [position,pool]=await Promise.all([read('ionPosition',{token}),read('ionPool',{token})]);
      return {position,pool};
    };
    const observePool=async(stage,event)=>{
      const announce=()=>emit(event);
      if (SIM_CLOCK_FD===null && !ARGS.pool_observed) {
        // The external rig receives the same observations, without NetSim's private marker directory.
        announce();
        return;
      }
      const seen=await poolObservation(ARGS.pool_observed,stage,announce,swapDeadline);
      step('both nodes confirm the market state at '+stage,seen);
      if (!seen) throw Error('Missing independent market confirmation at '+stage);
    };
    const waitOrders=async(stage,token,ids,check)=>{
      while (Date.now()<swapDeadline) {
        const current=await read('ionOrders',{});
        if (Array.isArray(current?.orders)) {
          const rows=ids.map(id=>current.orders.find(o=>o?.order_id===id));
          if (rows.some(o=>o?.final===true && o.outcome!=='delivered')) break;
          if (rows.every(o=>o?.final===true)) {
            const after=await poolState(token);
            if (check(after,current)) {
              await observePool(stage,{stage,settled_pool:publicPool(after.pool)});
              return after;
            }
          }
        }
        await pause(1000);
      }
      return null;
    };
    const openPool = async (token,symbol,stage) => {
      const p={token,tokenAtomic:'100000000000',usdmAtomic:'200000000'};
      let before;
      while (Date.now()<swapDeadline) {
        before=await poolState(token);
        if (ionAddReady(p,symbol,before)) break;
        if (before.pool?.found) return {};
        await pause(1000);
      }
      if (!ionAddReady(p,symbol,before)) return {};
      const prior=await read('ionOrders',{});
      if (!Array.isArray(prior?.orders) || Date.now()>=swapDeadline) return {};
      let parts=0;
      const add=await fromSite('ionAdd',p,[/liquidity/,/\$\s?\d/],view=>{
        parts=ionAddReview(p,symbol,view);
        return parts>0 && BigInt(before.position.usdm)>=BigInt(p.usdmAtomic)+100000n*BigInt(parts);
      });
      const ids=add.ap.ok && !add.r.err && ionAddReceipts(add.r.ok,parts,prior);
      if (!ids) return {};
      const after=await waitOrders(stage,token,ids,(s,c)=>ionAddDelivery(p,ids,before,s,c));
      return {published:true,ok:!!after,after};
    };
    // Use the verified end state of each trade as the next one's start.
    const trade=async(stage,method,params,must,before)=>{
      if (!before || Date.now()>=swapDeadline) return null;
      const prior=await read('ionOrders',{});
      if (!Array.isArray(prior?.orders) || Date.now()>=swapDeadline) return null;
      const sent=await fromSite(method,params,must,view=>ionTradeReview(method,params,before.pool.pool,view));
      const ids=sent.ap.ok && !sent.r.err && ionAddReceipts(sent.r.ok,1,prior);
      if (!ids) return null;
      return waitOrders(stage,params.token,ids,(s,c)=>ionTradeDelivery(method,params,before,s,ids[0],c));
    };
    if (token) {
      const pooled = await openPool(token,ARGS.symbol,'first_pool');
      step('a site adds liquidity: the wallet shows both sides in dollars and the core sends it', !!pooled.published);
      step('the pool is published with the liquidity in it', !!pooled.ok);
      if (pooled.ok) {
        const buy = await trade('buy','ionBuy',{token,usdmAtomic:'20000000',minOut:'1'},[/buy/,/\$\s?\d/],pooled.after);
        step('a site buys from the pool: the wallet shows the dollars and the least it accepts, and the core sends it', !!buy);
        const sell = await trade('sell','ionSell',{token,tokenAtomic:'1000000000',minOut:'1'},[/sell/,/\$\s?\d/],buy);
        step('a site sells into the pool: the wallet shows the dollars and the core sends it', !!sell);
        const owed = sell?.pool.pool;
        const earned = !!owed && BigInt(owed.creator_owed_usdm_atomic)>0n && BigInt(owed.creator_owed_token_atomic)>0n;
        step('the trades paid the creator a fee the pool publishes', earned);
        const claim = earned && await trade('claim','ionClaim',{token},[/creator fees/,/\$\s?\d/],sell);
        step('the creator collects its fees: the wallet shows them in dollars and the core sends the claim', !!claim);
        const outcome=(cmd,seen)=>{
          for(const fact of ['debit','credit','fees','final'])
            step('outcome dapp_provider_ion_'+cmd+' '+fact,!!seen && !!ARGS.pool_observed,
              seen && ARGS.pool_observed ? 'Final wallet notes and both nodes agree' : 'Missing settlement evidence');
        };
        outcome('claim',claim);
        const shareAction=async(stage,method,params,must,before)=>{
          if (!before || Date.now()>=swapDeadline) return null;
          const prior=await read('ionOrders',{});
          if (!Array.isArray(prior?.orders) || Date.now()>=swapDeadline) return null;
          let parts=0;
          const sent=await fromSite(method,params,must,view=>{
            parts=ionShareReview(method,params,before,view);
            return parts>0 && BigInt(before.position.usdm)>=100001n*BigInt(parts);
          });
          const ids=sent.ap.ok && !sent.r.err && ionShareReceipts(sent.r.ok,parts,prior);
          if (!ids) return null;
          return waitOrders(stage,token,ids,(s,c)=>ionShareDelivery(method,params,before,s,ids,c));
        };
        const shares=claim ? BigInt(claim.position.shares) : 0n;
        step('this wallet holds shares of the pool',shares>0n);
        if (shares>0n) {
          // Use the chain clock and the same journey deadline. Keep each
          // intermediate position until both nodes have observed it.
          const nowUnit=(await read('ionPool',{token}))?.pool?.lock?.now_unit;
          if (!Number.isSafeInteger(nowUnit)) throw Error('Missing pool lock minute');
          const unlockUnit=nowUnit+3, lockedShares=shares/4n;
          const locked=await shareAction('lock','ionLock',
            {token,shares:String(lockedShares),fromUnit:0,untilUnit:unlockUnit},[/LOCK/,/Unlocks on/],claim);
          step('a site locks liquidity for three minutes: the wallet names the unlock minute and that nobody can take it out before',!!locked);
          step('the locked shares show in this wallet with their unlock minute',!!locked);
          outcome('lock',locked);
          let mature=false;
          while(locked && Date.now()<swapDeadline){
            const unit=(await read('ionPool',{token}))?.pool?.lock?.now_unit;
            if(Number.isSafeInteger(unit) && unit>=unlockUnit){mature=true;break;}
            await pause(1000);
          }
          step('the chain\'s clock reaches the unlock minute within the run',mature);
          const q=shares/8n;
          const un=mature && await shareAction('unlock','ionUnlock',
            {token,shares:String(q),unit:unlockUnit},[/unlock/i],locked);
          step('from the unlock minute on, a site unlocks part of it and stays in the pool: the wallet confirms and the core sends it',!!un);
          outcome('unlock',un);
          const rl=await shareAction('remove_locked','ionRemoveLocked',
            {token,shares:String(lockedShares-q),unit:unlockUnit},[/liquidity|Remove/i],un);
          step('and takes the rest of the locked liquidity out: both sides return to the wallet',!!rl);
          outcome('remove_locked',rl);
          const rm=await shareAction('remove','ionRemove',
            {token,shares:String(shares/2n)},[/liquidity out/,/\$\s?\d/],rl);
          step('a site takes liquidity out: the wallet shows both sides in dollars and the core sends it',!!rm);
          outcome('remove',rm);
          if(!rm) throw Error('Pool shares did not reconcile before the swap');
        }
        // a second token and pool, then a swap from one token to the other through both pools
        const sym2 = 'W3S' + (Date.now() % 100000);
        const supply2 = '1000000';
        const make2 = await fromSite('createToken', { symbol: sym2, name: 'Web3 Swap Check', supply: supply2 }, [/\$\s?\d/]);
        const second = make2.r.ok;
        const distinct = make2.ap.ok && !make2.r.err && poolCreationMatches(second, sym2, supply2) &&
          second.asset_id !== token && second.asset_tag_hex !== tag;
        step('a second token is created for the swap', !!distinct, distinct ? 'distinct token confirmed' : 'creation receipt mismatch');
        if (distinct) {
          const token2 = second.asset_id;
          await read('holdings',{}); // one read, so the new token is known to the page
          const pooled2 = await openPool(token2,sym2,'second_pool');
          step('the second pool is published', !!pooled2.ok);
          outcome('order',pooled.ok && buy && sell && pooled2.ok);
          if (pooled2.ok) {
            const params = {from:token,to:token2,tokenAtomic:'500000000',minUsdm:'1',minOut:'1'};
            const snapshot = async () => {
              const [a,b,source,target] = await Promise.all([
                read('ionPool',{token}),read('ionPool',{token:token2}),
                read('ionPosition',{token}),read('ionPosition',{token:token2})
              ]);
              return {a,b,source,target};
            };
            const prior = await read('ionOrders',{});
            const before = await snapshot();
            const sw = await fromSite('ionSwap',params,[/swap/,/\$\s?\d/],
              view=>ionSwapReview(params,before,view));
            const published = sw.ap.ok && !sw.r.err && sw.r.ok?.accepted === true &&
              /^[a-f0-9]{64}$/.test(sw.r.ok.order_id);
            step('a site swaps one token for another through both pools: dollars shown, the core sends it',published);
            let settled = false;
            while (published && Date.now()<swapDeadline) {
              const current = await read('ionOrders',{});
              const order = current?.orders?.find(o=>o.order_id===sw.r.ok.order_id);
              if (order?.final===true) {
                if (order.outcome!=='delivered') break;
                const after = await snapshot();
                settled = ionSwapDelivery(params,before,after,sw.r.ok,prior,current);
                if (settled) {
                  // Public reserves only. Never emit the order or either wallet balance.
                  await observePool('swap',{swap_pools:[after.a,after.b].map(publicPool)});
                  break;
                }
              }
              await pause(1000);
            }
            for (const fact of ['debit','credit','fees','delivery','final'])
              step('outcome dapp_provider_ion_swap '+fact,settled,'one new final order, both reserves and both wallet positions');
          }
        }
      }
    }

    // ⭐ G8 (dapp_provider_order_post; user 2026-11-29 "the real ecosystem testnet gate that doesnt miss any wallet features") — A
    // RESTING ORDER ON THE DEX from the site: give the created token (the note of exactly the lot that the send to self above made),
    // get USDm (asset tag zero); lot and price are powers of two, so the protocol grid keeps them as entered. The wallet names both
    // sides before anything is signed; the rig then reads the order on node 1's book (web3_connect.py).
    if (tag) {
      const hgt = (await rpc('getHeight')).ok || {};
      const expires = Number(hgt.height ?? hgt.blue_score ?? 0) + 10000;
      const ask = { give: tag, get: '0'.repeat(48), lot: '8589934592', pay: '268435456', expires: String(expires) };
      const op = await fromSite('orderPost', ask, [/post an order/], view=>bookAskReview(ask,view));
      const posted = op.ap.ok && !op.r.err && bookAskPosted(op.r.ok);
      step('a site posts a resting order: the wallet names what it gives and gets, and the core posts it to the book', posted,
        posted ? 'exact terms and local book acceptance' : 'review or resting receipt missing or inconsistent');
      let accepted = false;
      if (posted) {
        const pair = {assetA:tag,assetB:ask.get,fromLevel:0,span:64};
        // The price alone cannot fund the fill. Ask for the inclusive
        // cost before fixing the budget and output floor.
        const quote = await read('swapQuote',{...pair,budget:'300000000'});
        if (bookTakeQuote(ask,quote)) {
          await observePool('book_ask',{order_posted:{give:tag,get:ask.get,level:op.r.ok.level,expires,paid:quote.total_in}});
          const params = {...pair,budget:String(quote.total_in),minOut:ask.lot};
          const sx = await fromSite('swapExecute',params,[/swap/i],view=>bookTakeReview(ask,quote,view));
          accepted = sx.ap.ok && !sx.r.err && bookTakeAccepted(ask,quote,sx.r.ok);
        }
      }
      step('a site executes a taker swap against the book: the wallet names the budget and the least it accepts, and the core fills it',
        accepted,accepted ? 'one matching fill admitted, final delivery still requires wallet evidence' : 'quote, review or full acceptance missing');
    }

    // 7. THE HOST GOES DOWN: the same pages, served by the node's own site host, connect and read the chain the same way
    await new Promise((r) => { server.close(r); if (server.closeAllConnections) server.closeAllConnections(); });
    const down = await site.goto(A + '/ionswap-monerousd-org/', { timeout: 6000 }).then(() => 'still up', () => 'down');
    step('the static host is down', down === 'down', down);
    // the person opens the node-served copy in a new tab (the old tab is showing the browser's own error page)
    await site.close().catch(() => {});
    site = await siteCtx.newPage();
    site.on('pageerror', (e) => siteErrors.push(String(e && e.message || e)));
    await page.click('#web3Arm');
    await page.waitForFunction(() => /Ready/.test((document.getElementById('web3Said') || {}).textContent || ''));
    await site.goto(B + '/ionswap-monerousd-org/#/swap');
    await site.waitForSelector('#connect-btn');
    await site.click('#connect-btn');
    const ask2 = await approveInWallet([B.replace('http://', '')]);
    const linked2 = await site.waitForFunction(() => /Connected/.test(document.getElementById('connect-btn').textContent), null, { timeout: 60000 }).then(() => true, () => false);
    const assets2 = linked2 ? await rpc('nativeAssets') : { err: 'not connected' };
    step('with that host down, the node-served copy connects to the same wallet and reads the chain', ask2.ok && linked2 && !!assets2.ok, ask2.text + ' | ' + JSON.stringify(assets2).slice(0, 120));
    // 8. one site's session is its own: the first site's token does nothing from the second site
    const stolen = await site.evaluate(async ([door, tok]) => { try { const r = await fetch(door + '/rpc', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + tok }, body: JSON.stringify({ method: 'getHeight' }) }); return r.status; } catch (_) { return 0; } }, [DOOR, tokenA]);
    step('the first site\'s session token does nothing from another site', stolen === 401, String(stolen));
    step('the site pages raised no uncaught error', siteErrors.length === 0, siteErrors.join(' | '));
    await siteCtx.close();
    return { address, created: tag, payment_verified };
  },
  // §BR-3 17.3 DELEGATE SAT: a new wallet lists no delegation; Delegate with no amount is refused on screen; Delegate opens
  // ONE confirmation naming $0.00, the 21 days and the slash risk, Cancel sends nothing, confirming sends the delegation;
  // Undelegate all opens its own confirmation naming the 21 days.
  // ⭐ R7 F5 LAYER 2 — SEND FROM THE SHIPPED WALLET (live, against a simulated node): a new wallet reports its receive address
  // (the simulator funds it), waits until the home screen shows the credit, then pays ARGS.amount USDm to ARGS.to through the
  // Send screen's one dollar confirmation; the payment must be broadcast. The simulator then asserts the PEER node holds it.
  async live_send(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    step('the receive screen shows this wallet\'s address', address.length > 40, address.slice(0, 24));
    emit({ address });
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await page.waitForFunction(() => {
      const t = (document.getElementById('homeBalance') || {}).textContent || '';
      return parseFloat(t.replace(/[^0-9.]/g, '')) > 0;
    }, null, { timeout: ARGS.wait_ms || 600000, polling: 1000 }).then(() => true, () => false);
    step('the credit shows on the home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return { address };
    // ⭐ THE WHOLE CREDIT (lane o1, 2026-11-30): the step above asked only "> 0", and it passed reading 7.63 (Solstice run 2) and
    // 19.41 (run 5) for a 30 USDm credit while the core logged 3,000,000,000 atomic spendable. A person must see the amount they
    // received: the flow's funder pays 30 USDm (net/ui_flow.py), so the home screen must read it within one more minute.
    const whole = await page.waitForFunction(cashHomeMatches,{want:3000000000,final:false},
      {timeout:Math.min(60000,ARGS.wait_ms || 60000),polling:250}).then(()=>true,()=>false);
    step('the home screen shows the whole 30 USDm credit', whole, await page.textContent('#homeBalance'));
    if (ARGS.fee_atomic !== undefined) {
      const verified = whole && await awaitCash(b => finalCash(b, 3000000000));
      step('the sending wallet independently verifies its exact opening funds', verified);
      if (!verified) return { address };
      senderBalance = 3000000000;
    }
    await page.click('.nav-item[data-view="send"]');
    await page.fill('#sendTo', String(ARGS.to || ''));
    await page.fill('#sendAmount', String(ARGS.amount || ''));
    const opened = await confirmPayment(page, false);
    // ⭐ Q1 (lane o1, 2026-11-30): a send the core queued shows "Sending — proving…" until the queue entry is sent; the wait is the
    // core's own queue bound (900 s, `harness::send`), and the measured time to broadcast is the step's detail, so a slow send is seen
    // in the result, never hidden behind a pass (MEASURED Solstice e2fed3b4: still "Sending — proving your payment (178 s)" at 180 s)
    const tBroadcast = Date.now();
    const broadcast = opened && await broadcastAfter(page);
    step('the payment is broadcast', broadcast, `${Math.round((Date.now() - tBroadcast) / 1000)} s after Send: ` + oneLine(await page.textContent('#sendStatus')));
    if (ARGS.fee_atomic !== undefined) {
      const debited = broadcast && await confirmDebit(page, 0, Number(ARGS.amount));
      step('the sender confirms the spend, exact debit, fee and final change', debited);
      const shown = debited && (FLOW === 'live_send_change' || await senderActivity(page,[ARGS.amount]));
      return { address, debits_verified: shown ? 1 : 0 };
    }
    return { address };
  },
  // ⭐ CHANGE (the `change` check, lane speed5-tests 2026-12-11): the wallet holds ONE note (the funder's 30 USDm); it pays
  // ARGS.amount to ARGS.to (`live_send`), waits until its home screen shows the change spendable (30 − amount − one fee, nothing
  // settling), then pays ARGS.amount2 to the same payee out of that change alone (no other note exists) through the same Send
  // screen. The simulator asserts the payee's wallet on the OTHER node reads amount + amount2 spendable then FINAL.
  async live_send_change(page) {
    const first = await FLOWS.live_send(page);
    if (first.debits_verified !== 1) {
      step('the first payment has a verified fee and change before spending it',false);
      return first;
    }
    await page.click('.nav-item[data-view="wallet"]');
    const change = await page.waitForFunction(cashHomeMatches,{want:senderBalance,final:true},
      {timeout:ARGS.wait_ms || 600000,polling:250}).then(()=>true,()=>false);
    step('the change shows spendable on home, nothing settling', change, await page.textContent('#homeBalance'));
    if (!change) return first;
    await page.click('.nav-item[data-view="send"]');
    // Paste the second payment over the first amount, just as a shopper
    // can open a new USDm request with an unfinished payment on screen.
    await page.fill('#sendAmount', String(ARGS.amount));
    await page.fill('#sendTo', 'monerousd:' + ARGS.to + '?amount=' + encodeURIComponent(String(ARGS.amount2)));
    const linked = await page.inputValue('#sendTo') === ARGS.to && await page.inputValue('#sendAsset') === 'USDM' &&
      Number(await page.inputValue('#sendAmount')) === Number(ARGS.amount2);
    step('the USDm request replaces the previous draft before spending change', linked);
    if (!linked) return first;
    // the first send's "✓ Broadcast … tx <hash>" may still stand: the second is broadcast only when the status names ANOTHER tx
    const prior = (await page.textContent('#sendStatus')) || '';
    const opened = await confirmPayment(page, true);
    const t2 = Date.now();
    const broadcast = opened && await broadcastAfter(page, prior);
    step('the payment out of the change is broadcast', broadcast, `${Math.round((Date.now() - t2) / 1000)} s after Send: ` + oneLine(await page.textContent('#sendStatus')));
    if (ARGS.fee_atomic !== undefined) {
      const debited = broadcast && await confirmDebit(page, 1, Number(ARGS.amount2));
      step('the second confirmed debit spends the first change and pays its own fee', debited);
      if (debited && await senderActivity(page,[ARGS.amount,ARGS.amount2])) first.debits_verified = 2;
    }
    return first;
  },
  // ⭐ MAX-SEND (lane o1, 2026-12-02; user that day: "the wallet should be able to send your max usdm balance. if it cant you should make
  // it be able to"): the funded wallet (30 USDm, one note) taps Max on the Send screen; the box must fill the whole balance less the one
  // network fee its note pays (29.999 USDm, the core's `usdm_max_send`), the confirmation names the dollars, the send is broadcast, and
  // the home screen then reads nothing left. ui_flow.py asserts node 1's wallet HOLDS the 29.999 USDm.
  async live_send_max(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    step('the receive screen shows this wallet\'s address', address.length > 40, address.slice(0, 24));
    emit({ address });
    await page.click('.nav-item[data-view="wallet"]');
    const whole = await page.waitForFunction(cashHomeMatches,{want:3000000000,final:false},
      {timeout:ARGS.wait_ms || 600000,polling:250}).then(()=>true,()=>false);
    step('the home screen shows the whole 30 USDm credit', whole, await page.textContent('#homeBalance'));
    if (!whole) return { address };
    const total = (await page.textContent('#homeTotal').catch(() => '')) || '';
    step('the total balance reads the 30 USDm in dollars', /\$30\.00/.test(total), total);
    const opening = 3000000000;
    const verified = ARGS.amount === 29.999 && ARGS.fee_atomic === 100000 &&
      await awaitCash(b => finalCash(b, opening) && b.max_send_atomic?.['0'.repeat(48)] === opening - ARGS.fee_atomic);
    step('the sending wallet independently verifies its exact opening funds and maximum', verified);
    if (!verified) return { address };
    senderBalance = opening;
    await page.click('.nav-item[data-view="send"]');
    await page.fill('#sendTo', String(ARGS.to || ''));
    await page.click('#sendAmountField .amt-max');
    const filled = await page.waitForFunction(() => {
      const button = document.querySelector('#sendAmountField .amt-max');
      return button && !button.disabled;
    }, null, { timeout: 60000 }).then(() => page.inputValue('#sendAmount'), () => '');
    const maxLine = oneLine(await page.textContent('#sendAmountField .amt-avail'));
    const exact = filled === '29.999' && maxLine.includes('29.999 USDm') && maxLine.includes('$0.001 in USDm for 1 note');
    step('Max fills the whole balance less one $0.001 network fee', exact, filled + ' · ' + maxLine);
    if (!exact) return { address };
    const opened = await confirmPayment(page, false);
    const tBroadcast = Date.now();
    const broadcast = opened && await broadcastAfter(page);
    step('the whole balance is broadcast', broadcast, Math.round((Date.now() - tBroadcast) / 1000) + ' s after Send');
    const debited = broadcast && await confirmDebit(page, 0, ARGS.amount) && senderBalance === 0;
    step('the sender confirms the full debit, exact fee and zero change', debited);
    if (!debited) return { address, debits_verified: 0 };
    await page.click('.nav-item[data-view="wallet"]');
    const empty = await page.waitForFunction(() => {
      const text = document.getElementById('homeBalance')?.textContent || '';
      return /^\s*\$?\s*0(?:[.,]0+)?(?:\s*USDm)?\s*$/.test(text);
    }, null, { timeout: 120000, polling: 1000 }).then(() => true, () => false);
    step('the home screen reads nothing left to send', empty, await page.textContent('#homeBalance'));
    if (!empty) return { address };
    const command = cashSends[0];
    const original = paymentReceipt(command, await invoke('wallet_queued_sends'));
    const owner = (await invoke('wallet_saved'))?.open;
    await page.click('.nav-item[data-view="settings"]');
    await page.click('#btnLock');
    await page.waitForSelector('#screen-welcome:not(.hidden) #btnOpenSaved:not(.hidden)');
    const locked = (await invoke('wallet_saved'))?.open === null &&
      await page.evaluate(() => !document.querySelector('#activityRecovery')?.textContent &&
        !document.querySelector('#walletRecovery')?.textContent);
    step('locking the payer clears local payment notices', locked);
    if (!locked) return { address };
    await page.click('#btnOpenSaved');
    await page.waitForSelector('#screen-home:not(.hidden)');
    const same = typeof owner === 'string' && /^[a-f0-9]{16}$/.test(owner) && (await invoke('wallet_saved'))?.open === owner;
    const restored = same && await awaitCash(b => finalCash(b, 0)) &&
      reopenedMaxPayment(await invoke('wallet_queued_sends'), command, original);
    step('the same wallet reopens with zero final change and the original submission', restored);
    if (!restored) return { address };
    await page.click('.nav-item[data-view="activity"]');
    await page.click('#activityRecovery details > summary');
    const row = page.locator('#activityRecovery details .payment-recovery');
    const shown = await row.count() === 1 && await row.isVisible() && await row.innerText();
    const retained = !!shown && shown.includes('Requested $29.999 to ' + ARGS.to.slice(0,18)) &&
      shown.includes('Submitted on this device') && shown.includes('$0.001 in network fees') &&
      shown.includes('Recipient finality is unknown') && cashSends.length === 1;
    step('Activity identifies the local submission without claiming recipient finality or repeating the send', retained);
    return { address, max: Number(filled), debits_verified: retained ? 1 : 0 };
  },
  // ⭐⭐ NATIVE HOLDINGS H1 (AGENTS.md §1 TRUE NORTH STAR, 2026-11-28) — HOLD AND SEND BITCOIN under the wallet's own keys: Home
  // shows Your coins with the Bitcoin logo; Receive BTC shows an address of the person's own with its QR; the rig's real Bitcoin
  // Core pays it (`emit {btc_address}`); the holding shows the coin with its dollars; Send BTC opens ONE confirmation naming the
  // dollars and Bitcoin's fee, and the payment is sent on Bitcoin. The rig script then asserts Bitcoin Core HOLDS what was sent.
  async live_btc_holding(page) {
    await createWallet(page);
    await page.waitForSelector('#coinHoldingsCard');
    const logo = await page.$eval('#btcHoldingRow img.coin-logo', (i) => i.complete && i.naturalWidth > 0 && /BTC\.svg$/.test(i.src)).catch(() => false);
    step('Home shows Your coins with the Bitcoin logo', logo, await page.textContent('#btcHoldingRow').catch(() => ''));
    await page.click('#btnBtcReceive');
    const shown = await page.waitForSelector('#btcHoldingPanel .addr-box', { timeout: 120000 }).then(() => true, () => false);
    const btcAddr = shown ? (await page.textContent('#btcHoldingPanel .addr-box')).trim() : '';
    const qr = await page.waitForSelector('#btcHoldingPanel [data-dep-qr] svg', { timeout: 30000 }).then(() => true, () => false);
    step('Receive BTC shows an address of the person\'s own, with its QR', shown && btcAddr.length > 20 && qr);
    if (!btcAddr) return {};
    if (ARGS.btc_receiver || ARGS.btc_paired) {
      const h = await holdingOf('BTC');
      const empty = h?.receive_address === btcAddr && h.sats === 0 && nativeSpendable('BTC', h) === 0n;
      step('The Bitcoin wallet starts empty at its displayed address', empty);
      if (!empty) return {};
    }
    emit({ btc_address: btcAddr });
    if (ARGS.btc_receiver) {
      const pending = await readBitcoinHolding(page, 400000, true);
      step('The recipient sees 400000 sats arriving with zero spendable', pending);
      if (!pending) return {};
      emit({ btc_pending: true });
      const confirmed = await readBitcoinHolding(page, 400000, false);
      step('The recipient can spend exactly the confirmed Bitcoin payment', confirmed);
      return { btc_confirmed: confirmed };
    }
    if (ARGS.btc_paired) {
      const funded = await readBitcoinHolding(page, 1000000, false);
      step('The payer has exactly 1000000 confirmed satoshis', funded);
      if (!funded) return {};
    }
    const held = await page.waitForFunction(() => parseFloat(((document.getElementById('btcHoldingAmt') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: ARGS.wait_ms || 600000, polling: 2000 }).then(() => true, () => false);
    step('the Bitcoin received shows in the holding, with its dollars', held && /\$\s?\d/.test(await page.textContent('#btcHoldingUsd').catch(() => '')),
      oneLine(await page.textContent('#btcHoldingRow').catch(() => '')));
    if (!held) return {};
    // spendable at its first confirmation (the rig mines on the emit): Send reads the spendable amount
    await page.waitForFunction(() => !/arriving/.test((document.getElementById('btcHoldingSub') || {}).textContent || ''), null, { timeout: 300000, polling: 2000 }).catch(() => {});
    await page.click('#btnBtcSend');
    await page.waitForSelector('#btcSendTo');
    await page.fill('#btcSendTo', String(ARGS.btc_to || ''));
    await page.fill('#btcSendAmt', String(ARGS.btc_send || '0.004'));
    const opened = await dialogAfter(page, '#btcSendGo', 60000);
    const view = opened && await page.$eval('[role="dialog"]', confirmationView).catch(() => null);
    const btc = Number(ARGS.btc_send || '0.004');
    const reviewed = bitcoinReview(bitcoinRequests, ARGS.btc_to, btc, view);
    step('Send BTC shows the amount, destination, dollars, network fee and change', reviewed, 'reviewed terms');
    if (opened) await answerDialog(page, reviewed);
    const reported = reviewed && await page.waitForFunction(() => {
      const el = document.getElementById('btcSendStatus');
      if (el?.classList.contains('err')) return 'failed';
      return el?.getClientRects().length && el.innerText.includes('confirmation pending') && el.innerText.trim();
    }, null, { timeout: 180000, polling: 1000 }).then(h => h.jsonValue(), () => 'failed');
    const sent = reviewed && bitcoinPending(bitcoinRequests, ARGS.btc_to, btc, view.locale, reported);
    step('the wallet reports a matching Bitcoin submission pending confirmation', sent);
    emit({ btc_sent: sent });
    if (sent && ARGS.btc_paired) {
      const change = await readBitcoinHolding(page, 599692, false);
      step('The payer can spend the exact confirmed Bitcoin change after fees', change);
      return { btc_change: change };
    }
    return {};
  },
  // ⭐⭐ UI-SWAP (2026-11-28) — A HELD COIN SWAPPED AND PROVIDED, THROUGH THE SAT POOLS, FROM THE PAGES A PERSON USES (AGENTS.md §1 TRUE
  // NORTH STAR "swap" and "liquidity that funds itself"). On a launched rig (ui_live_coin_swaps.py: real Core, real monerod, both SAT
  // pools open and settling): the rig pays the page's own Bitcoin; held BTC swaps to SAT (Bitcoin row → Swap → To SAT, one dollar-first
  // confirmation) and the SAT shows; that SAT goes into the Bitcoin pool on the Earn page and becomes a position; the position is
  // withdrawn at the pool's Earn batch and its SAT comes back; the rig pays the page's own Monero; held XMR swaps to BTC and the
  // Bitcoin holding grows; held BTC swaps to XMR and the Monero holding grows. Every wait reads what the page shows.
  async live_coin_swaps(page) {
    const W = ARGS.wait_ms || 600000;
    const num = async (sel) => parseFloat(((await page.textContent(sel).catch(() => '')) || '').replace(/[^0-9.]/g, '')) || 0;
    const swapped = async (row, to, amount, go, status, okRe) => {
      await page.click(row);
      await page.waitForSelector(`[data-to="${to}"]`, { timeout: 60000 });
      await page.click(`[data-to="${to}"]`);
      await page.fill(amount.sel, String(amount.v));
      const opened = await dialogAfter(page, go, 120000);
      const text = await dialogText(page);
      if (opened) await answerDialog(page, true);
      const sent = opened && await page.waitForFunction(nativeSwapStatus, [status, to, okRe], { timeout: 300000, polling: 1000 })
        .then(async result => (await result.jsonValue()) === 'sent', () => false);
      return { opened, text, sent, said: oneLine(await page.textContent('#' + status).catch(() => '')) };
    };
    const satHeld = async () => {
      await page.click('.nav-item[data-view="earn"]');
      await page.click('#earnCoinSeg [data-coin="BTC"]');
      await page.click('#earnSideSeg [data-side="both"]');
      await page.waitForFunction(() => /SAT/.test((document.getElementById('earnHeld') || {}).textContent || ''), null, { timeout: 60000 }).catch(() => {});
      const t = (await page.textContent('#earnHeld').catch(() => '')) || '';
      const m = t.match(/and ([0-9.,]+) SAT/);
      return m ? parseFloat(m[1].replace(/,/g, '')) : 0;
    };
    const home = async () => { await page.click('.nav-item[data-view="wallet"]').catch(() => {}); };
    await createWallet(page);
    // ⭐ A-F306 SPEED (lane speed5-tests, 2026-12-10): ARGS.part runs one half — 'earn' (held BTC → SAT → a position in the
    // Bitcoin pool → withdrawn) or 'xmr' (held XMR → BTC → XMR) — each its own simulated test inside the quick proof's ceiling;
    // no part runs the whole flow (the rig). Neither half asserts less than it does in the whole.
    earnHalf: {
    if (ARGS.part === 'xmr') break earnHalf;
    // COIN-SWAPS-PROOF-SPEED (lane speed5-tests, 2026-12-10): 'swap' runs steps 1-2 (held BTC → SAT, the SAT shows) and ends; 'earn'
    // runs steps 3-4 from SAT this wallet is PAID (the simulator's operator wallet sends it from the Send screen's any-amount path,
    // `want_sat`, as `ui_flow.py send_sat_notes` does on the rig). MEASURED why: on e84b564a1 the swap alone took the page to 96 s of
    // wall (SAT shows at sim 579 s) and the deposit to 103 s, and the position and withdrawal (four more DeFi batches, ~260 simulated
    // seconds at ~3 simulated s a wall s) cannot fit the 120 s end. Together the two parts assert every step the whole flow does.
    let sat = 0;
    if (ARGS.part === 'earn') {
      await page.click('.nav-item[data-view="receive"]');
      await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
      emit({ address: (await page.textContent('#homeAddress')).trim(), want_sat: 1 });
      for (const t = Date.now(); Date.now() - t < W * 3 && sat <= 0; await pause(3000)) sat = await satHeld();
      step('the SAT paid to this wallet shows on the Earn page', sat > 0, String(sat));
      if (!(sat > 0)) return {};
    } else {
    // 1. held Bitcoin: the rig pays the page's own address
    await page.click('#btnBtcReceive');
    const shown = await page.waitForSelector('#btcHoldingPanel .addr-box', { timeout: 120000 }).then(() => true, () => false);
    const btcAddr = shown ? (await page.textContent('#btcHoldingPanel .addr-box')).trim() : '';
    if (!btcAddr) { step('Receive BTC shows an address', false); return {}; }
    emit({ btc_address: btcAddr });
    const held = await page.waitForFunction(() => parseFloat(((document.getElementById('btcHoldingAmt') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0
      && !/arriving/.test((document.getElementById('btcHoldingSub') || {}).textContent || ''), null, { timeout: W, polling: 2000 }).then(() => true, () => false);
    step('the Bitcoin the rig paid shows in the holding, spendable', held, oneLine(await page.textContent('#btcHoldingRow').catch(() => '')));
    if (!held) return {};
    // 2. BTC → SAT
    const start = swapCommands.length, opening = await holdingOf('BTC');
    const s1 = await swapped('#btnBtcSwap', 'SAT', { sel: '#btcSwapAmt', v: '0.003' }, '#btcSwapGo', 'btcSwapStatus', '✓ Swap to SAT sent');
    step('BTC → SAT opens one confirmation naming the dollars and Bitcoin\'s fee, and is sent', s1.opened && /SAT/.test(s1.text) && /Bitcoin network fee/.test(s1.text) && s1.sent, s1.said || oneLine(s1.text));
    const commands = swapCommands.slice(start), satSwapId = commands[0]?.reply?.swap_id;
    const registry = await invoke('wallet_bridge_coins').catch(()=>null);
    let delivered = false;
    for (const t = Date.now(); s1.sent && satSwapId && Date.now() - t < W * 3; await pause(3000)) {
      sat = await satHeld();
      if (!(sat > 0)) continue;
      const [balance, history, current, display] = await Promise.all([
        invoke('wallet_balance',{satSwapId}).catch(()=>null), invoke('wallet_swap_history').catch(()=>null),
        holdingOf('BTC'), page.innerText('#earnHeld').catch(()=>'')]);
      delivered = bitcoinSatDelivery(commands,registry?.coins,history?.swaps,opening,current,balance,display);
      if (delivered) break;
    }
    step('the SAT the swap bought shows in this wallet', delivered, delivered ? 'matched final SAT and exact Bitcoin debit' : 'purchase unverified');
    if (!delivered) return {};
    if (ARGS.part === 'swap') return {};
    } // the swap steps
    // 3. the SAT into the Bitcoin pool: a position
    await page.click('#earnSideSeg [data-side="sat"]');
    // A-F306 SAT-SPLIT: this wallet holds the swap's SAT (one note) and no USDm, and deposits HALF of it, typed as a person types
    // it: the order spends the note and lays the other half back as change (`defi_buy.rs plain_order_input`), so the page names no
    // USDm cost; the change comes back to this wallet (asserted once the position stands)
    const chip = await page.waitForSelector('#earnWholeNotes [data-sat-atomic]', { timeout: 60000 }).then(() => true, () => false);
    step('the Earn page offers this wallet\'s SAT notes and says any amount up to one needs no USDm', chip && /up to one note needs no USDm/.test(await page.textContent('#earnWholeNotes').catch(() => '')), oneLine(await page.textContent('#earnWholeNotes').catch(() => '')));
    if (!chip) return {};
    const noteAtomic = Number(await page.getAttribute('#earnWholeNotes [data-sat-atomic]', 'data-sat-atomic'));
    const earnOpening = await invoke('wallet_balance').catch(() => null);
    const receiptStart = earnDeposits.length;
    const halfAtomic = Math.floor(noteAtomic / 2);
    await page.fill('#earnAmount', (halfAtomic / 1e8).toFixed(8));
    await page.waitForFunction(() => /Your position would be worth/.test((document.getElementById('earnReceive') || {}).textContent || ''), null, { timeout: 60000 }).catch(() => {});
    const quote = await page.textContent('#earnReceive').catch(() => '');
    step('half of one note, typed, is quoted with no USDm cost (the rest comes back as change)', /Your position would be worth/.test(quote) && !/USDm/.test(quote), oneLine(quote));
    const d1 = await dialogAfter(page, '#btnEarnGo', 120000);
    const dt = await dialogText(page);
    await answerDialog(page, true);
    // A-F306: what the page said the deposit did (queued, preparing its exact note, sent, or refused) rides the step, so a run that
    // waits on the position afterwards names which of them it waits behind
    await page.waitForFunction(() => /queued|Making a note|sent for|waits a moment|appears below|nothing was spent|refused|not/i.test((document.getElementById('earnRows') || {}).textContent || ''), null, { timeout: 120000, polling: 1000 }).catch(() => {});
    const depositStatus = await page.innerText('#earnRows').catch(() => '');
    const said = oneLine(depositStatus);
    // a deposit not sent into the open batch (queued, or first making its exact note: wallet_earn_deposit answers `preparing`, and
    // the pass then holds it for the pool's next deposit batch, once an hour of chain time) waits for that batch: the simulation may
    // move its clock there. READ: the page says "Making a note of exactly this much SAT" and never "next deposit batch" when the
    // wallet holds no note of the exact amount (defi_buy.rs place_or_prepare_kind), so matching that phrase alone never jumped.
    const submitted = earnSatRequest(earnDeposits.slice(receiptStart), noteAtomic, dt, depositStatus);
    if (submitted && /queued|Making a note|waits a moment/i.test(said)) emit({ earn_waits_window: true });
    // the page's words first: the harness prints a step's first 160 characters, and the dialog text alone fills them
    step('Deposit SAT opens one confirmation naming the dollars, the half sold and the position', d1 && /Half is sold/.test(dt) && /Your position/.test(dt) && /\$\s?\d/.test(dt), 'the page then said: ' + said + ' · ' + oneLine(dt));
    step('the Earn receipt matches the approved SAT amount and stage', submitted);
    if (!submitted) return {};
    const receipt = earnDeposits[receiptStart].reply;
    const ownPosition = page.locator('#earnPositionRows [data-earn-id="' + receipt.earn_id + '"]');
    const visible = await ownPosition.locator('button.chip').waitFor({state:'visible', timeout:W * 9}).then(()=>true,()=>false);
    const positions = visible && await invoke('wallet_earn_positions').catch(()=>null);
    const pos = visible && earnSatPosition(receipt,positions?.positions,await ownPosition.innerText().catch(()=>''));
    step('the deposit becomes a position in the Bitcoin pool (the pool\'s next deposit batch)', pos);
    if (!pos) return {};
    const kept = await satHeld();
    const change = await invoke('wallet_balance').catch(()=>null);
    const exactChange = kept === (noteAtomic - halfAtomic) / 1e8 &&
      earnSatChange(noteAtomic,earnOpening,change,await page.innerText('#earnHeld').catch(()=>''));
    step('the other half of the note comes back to this wallet as change', exactChange);
    if (!exactChange) return {};
    // 4. withdraw it at the pool's Earn batch: its SAT comes back
    const before = kept;
    const selected = positions.positions.find(p=>p.earn_id===receipt.earn_id);
    const book = () => invoke('wallet_defi_book',{coin:'BTC',quoteCoin:0,quoteSat:0}).catch(()=>null);
    const beforeExit = await book(), exitStart = earnExits.length;
    await ownPosition.locator('button.chip').click();
    const d2 = await page.waitForSelector('[role="dialog"]', { timeout: 120000 }).then(() => true, () => false);
    const wt = await dialogText(page);
    await answerDialog(page, true);
    step('Withdraw opens one confirmation naming the share and the fees it earned',
      d2 && /Your share/.test(wt) && /Fees it earned/.test(wt) && /Withdrawal fee\s*\$0\.00(?!\d)/.test(wt), oneLine(wt));
    // COIN-SWAPS-PROOF-SPEED (lane speed5-tests, 2026-12-10): a withdrawal is paid at the pool's next EARN batch, the first batch of
    // the next Earn window (`defi_earn::EARN_WINDOW_MS`, one epoch of chain time); the simulation may move its clock there, as it
    // does for the deposit. The rig ignores the emit (its chain runs that hour).
    emit({ earn_waits_window: true });
    const observed = await page.waitForFunction(() => {
      const text = document.querySelector('#earnRows')?.innerText || '';
      return /Withdrawal final|status uncertain|already withdrawing/.test(text) && text;
    },null,{timeout:W*9,polling:100}).then(r=>r.jsonValue(),()=>'');
    const deliveredExit = observed.startsWith('Withdrawal final');
    const [afterExit, credited] = deliveredExit ? await Promise.all([book(),
      invoke('wallet_balance',{earnExitRef:selected.position_ref}).catch(()=>null)]) : [null,null];
    const exactExit = beforeExit?.sat_held_atomic===change.spendable_sat_atomic &&
      earnExitCredit(selected,earnExits.slice(exitStart),beforeExit,afterExit,credited,observed);
    const after = exactExit ? await satHeld() : before;
    step('the withdrawn position\'s SAT comes back to this wallet', exactExit && after > before &&
      after===Number(afterExit.sat_held_atomic)/1e8);
    if (!exactExit) return {};
    if (ARGS.part === 'earn') return {};
    } // earnHalf
    // 5. held Monero: the rig pays the page's own Monero address; XMR → BTC
    await home();
    await page.click('#btnXmrReceive');
    const xs = await page.waitForSelector('#xmrHoldingPanel .addr-box', { timeout: 180000 }).then(() => true, () => false);
    const xmrAddr = xs ? (await page.textContent('#xmrHoldingPanel .addr-box')).trim() : '';
    if (!xmrAddr) { step('Receive XMR shows an address', false); return {}; }
    emit({ xmr_address: xmrAddr });
    const xheld = await page.waitForFunction(() => parseFloat(((document.getElementById('xmrHoldingAmt') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0
      && !/unlocking/.test((document.getElementById('xmrHoldingSub') || {}).textContent || ''), null, { timeout: W, polling: 3000 }).then(() => true, () => false);
    step('the Monero the rig paid shows in the holding, unlocked', xheld, oneLine(await page.textContent('#xmrHoldingRow').catch(() => '')));
    if (!xheld) return {};
    const btc0 = await num('#btcHoldingAmt');
    const toBtc = await swapBalances('XMR', 'BTC');
    const s2 = await swapped('#btnXmrSwap', 'BTC', { sel: '#xmrSwapAmt', v: '0.3' }, '#xmrSwapGo', 'xmrSwapStatus', '✓ Swap to BTC sent');
    step('XMR → BTC opens one confirmation naming the dollars, and is sent', s2.opened && /BTC/.test(s2.text) && /\$\s?\d/.test(s2.text) && s2.sent, s2.said || oneLine(s2.text));
    const bitcoinPaid = s2.sent && await observePayout(toBtc, '0.3', async () => {
      await page.click('#btnBtcReceive');
      return num('#btcHoldingAmt');
    }, btc0, W * 6);
    step('the Bitcoin the Monero bought arrives in this wallet\'s own Bitcoin', bitcoinPaid);
    if (!bitcoinPaid) return {};
    // 6. BTC → XMR
    const xmr0 = await num('#xmrHoldingAmt');
    const toXmr = await swapBalances('BTC', 'XMR');
    const s3 = await swapped('#btnBtcSwap', 'XMR', { sel: '#btcSwapAmt', v: '0.002' }, '#btcSwapGo', 'btcSwapStatus', '✓ Swap to XMR sent');
    step('BTC → XMR opens one confirmation naming the dollars and Bitcoin\'s fee, and is sent', s3.opened && /XMR/.test(s3.text) && /Bitcoin network fee/.test(s3.text) && s3.sent, s3.said || oneLine(s3.text));
    const moneroPaid = s3.sent && await observePayout(toXmr, '0.002', async () => {
      await page.click('#btnXmrReceive');
      return num('#xmrHoldingAmt');
    }, xmr0, W * 6);
    step('the Monero the Bitcoin bought arrives in this wallet\'s own Monero', moneroPaid);
    if (ARGS.part === 'xmr') return {};
    // ⭐ G4/G5 (wallet_buy_sat_deposit, wallet_buy_sat_private_btc, wallet_sell_sat; user 2026-11-29 "the real ecosystem testnet gate
    // that doesnt miss any wallet features"): THE SAT MARKET FROM THE BUY PAGE'S SAT TAB. With Auto-OPSEC turned off through its
    // warning, Buy SAT with Bitcoin shows a reserve deposit address and the exact Bitcoin to send (the rig pays exactly that; the
    // deposit mints a coin note and its order fills at the next batch: the SAT held grows). With Auto-OPSEC on again the same press
    // makes the deposit private (a mix plan's vault address; the rig pays it) and the SAT grows again. Then Sell SAT for Bitcoin to
    // an address the rig owns: the order goes out, custody pays the coin, and the rig asserts Bitcoin Core received it.
    const satTab = async () => {
      await page.click('.nav-item[data-view="buy"]');
      await page.click('#buyModeSeg [data-mode="sat"]');
      await page.waitForSelector('#satForm:not(.hidden)');
      await page.click('#satCoinSeg [data-coin="BTC"]');
    };
    const opsec = async (on) => {
      await page.click('.nav-item[data-view="settings"]');
      await page.waitForSelector('#settingsOpsecToggle');
      const now = (await page.textContent('#settingsOpsecState').catch(() => '')) || '';
      if (/^on/.test(now.trim()) === on) return true;
      if (on) await page.click('#settingsOpsecToggle'); // turning it on asks nothing
      else if (await dialogAfter(page, '#settingsOpsecToggle')) await answerDialog(page, true); // turning it off asks once
      return page.waitForFunction((want) => (/^on/.test(((document.getElementById('settingsOpsecState') || {}).textContent || '').trim())) === want, on, { timeout: 30000 }).then(() => true, () => false);
    };
    const satGrows = async (from, ms) => {
      let now = from;
      for (const t = Date.now(); Date.now() - t < ms && now <= from; await pause(20000)) now = await satHeld();
      return now;
    };
    // G4a — a plain deposit (Auto-OPSEC off)
    step('Auto-OPSEC can be turned off through its warning', await opsec(false), oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    const sat0 = await satHeld();
    await satTab();
    await page.click('#satSideSeg [data-side="buy"]');
    await page.selectOption('#buySatMax', '3');
    await page.fill('#satAmount', String(ARGS.sat_buy_usd || 20));
    const d4 = await dialogAfter(page, '#btnSatGo', 60000);
    const d4t = await dialogText(page);
    step('Buy SAT with a Bitcoin deposit opens one confirmation in dollars naming the deposit and the price protection', d4 && /Buy SAT with BTC/.test(d4t) && /\$\s?\d/.test(d4t) && /maximum/i.test(d4t), oneLine(d4t));
    await answerDialog(page, true);
    const depShown = await page.waitForFunction(() => /\S{20,}/.test(((document.querySelector('#satRows .dep-block .addr-box') || {}).textContent) || ''), null, { timeout: 180000, polling: 500 }).then(() => true, () => false);
    const depAddr = depShown ? (await page.textContent('#satRows .dep-block .addr-box')).trim() : '';
    const depLine = depShown ? ((await page.textContent('#satRows .dep-block .field-label').catch(() => '')) || '') : '';
    const depAmt = (depLine.match(/Send exactly ([0-9.]+) BTC/) || [])[1] || '';
    step('the SAT deposit shows its reserve address and the exact Bitcoin to send', depShown && Number(depAmt) > 0, depAddr.slice(0, 16) + ' · ' + oneLine(depLine).slice(0, 60));
    if (!depShown || !(Number(depAmt) > 0)) return {};
    emit({ btc_deposit: depAddr, btc_amount: depAmt });
    const sat1 = await satGrows(sat0, W * 6);
    step('the deposit mints and its SAT order fills at the next batch: the SAT held grows', sat1 > sat0, `${sat0} → ${sat1}`);
    if (!(sat1 > sat0)) return {};
    // G4b — the private deposit (Auto-OPSEC on): the same press, a mix plan's vault address
    step('Auto-OPSEC turns back on', await opsec(true), oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    await satTab();
    await page.fill('#satAmount', String(ARGS.sat_buy_usd || 20));
    const d5 = await dialogAfter(page, '#btnSatGo', 60000);
    const d5t = await dialogText(page);
    step('with Auto-OPSEC on, Buy SAT with Bitcoin is the private deposit: one confirmation naming the mixing minutes and the fees in dollars', d5 && /privately/.test(d5t) && /\$\s?\d/.test(d5t) && /min/.test(d5t), oneLine(d5t));
    await answerDialog(page, true);
    const mixShown = await page.waitForFunction(() => /\S{20,}/.test(((document.querySelector('#buyRows .mix-plan .mono') || {}).textContent) || ''), null, { timeout: 120000, polling: 500 }).then(() => true, () => false);
    const mixAddr = mixShown ? (await page.textContent('#buyRows .mix-plan .mono')).trim() : '';
    step('the private deposit shows one vault address to send Bitcoin to', mixShown && mixAddr.length > 20, mixAddr.slice(0, 16));
    if (!mixShown) return {};
    emit({ btc_address: mixAddr });
    const sat2 = await satGrows(sat1, W * 9);
    step('the mixed deposit mints and its SAT order fills: the SAT held grows again', sat2 > sat1, `${sat1} → ${sat2}`);
    // G5 — Sell SAT for Bitcoin to an address the rig owns, with Auto-OPSEC off so the coin pays in the next batch (on, a piece pays in a
    // random batch within a day: the rig's assertion would wait on a clock, not on the chain)
    step('Auto-OPSEC off for the sell the rig asserts on Bitcoin', await opsec(false), oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    const sell = async (sat, to) => {
      const start = satSaleRequests.length;
      await satTab();
      await page.click('#satSideSeg [data-side="sell"]');
      await page.fill('#satAmount', String(sat));
      await page.fill('#satPayout', String(to || ''));
      const opened = await dialogAfter(page, '#btnSatGo', 60000);
      const text = await dialogText(page);
      const reviewed = opened && start === satSaleRequests.length && satSaleReview(String(sat),to,text);
      if (opened) await answerDialog(page,reviewed);
      const sent = reviewed && await page.waitForFunction(() => /Sell sent|Making a note of exactly|sell waits/.test((document.getElementById('satRows') || {}).textContent || ''), null, { timeout: 300000, polling: 1000 }).then(() => true, () => false) &&
        satSaleReview(String(sat),to,text,satSaleRequests.slice(start));
      return { opened, text, sent, said: oneLine(await page.textContent('#satRows').catch(() => '')) };
    };
    const s5 = await sell(ARGS.sat_sell || 100, ARGS.sat_sell_to || '');
    step('Sell SAT for Bitcoin opens one confirmation in dollars naming the address paid, and the order is sent', s5.opened && /Sell/.test(s5.text) && /\$\s?\d/.test(s5.text) && s5.text.includes(String(ARGS.sat_sell_to || '').slice(0, 10)) && s5.sent, oneLine(s5.text) + ' | ' + s5.said);
    emit({ sat_sold: s5.sent }); // the rig waits for Bitcoin Core to receive the coin at the address
    // G4c (wallet_buy_sat) — SAT bought with COIN HELD ON THIS CHAIN: with Auto-OPSEC on, a sell into the person's own vault (the
    // address left empty) claims its coin as a coin note that waits for its random payout batch; the Earn page shows it held, and the
    // SAT tab's Buy SAT then pays FROM THIS WALLET (no deposit address) and its order fills at the next batch
    step('Auto-OPSEC on for a sell into the person\'s own vault', await opsec(true), oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    // ⭐ SAT-ONLY-HOLDER + SAT-SELL-OWN-VAULT (lane o1, 2026-12-02): the own-vault sell is one TAP of one of the wallet's whole SAT notes
    // (no exact note to make, so no USDm fee: the reply says "Sell sent", never "Making a note"), the address left empty (Auto-OPSEC's
    // only Bitcoin payout; the page refused an empty address before, so this step could not pass)
    await satTab();
    await page.click('#satSideSeg [data-side="sell"]');
    const chipShown = await page.waitForSelector('#satWholeNotes:not(.hidden) [data-sat-atomic]', { timeout: 60000 }).then(() => true, () => false);
    const chipAtomic = chipShown ? await page.getAttribute('#satWholeNotes [data-sat-atomic]', 'data-sat-atomic') : null;
    if (chipShown) await page.click('#satWholeNotes [data-sat-atomic]');
    const chosen = await page.inputValue('#satAmount').catch(() => '');
    const chipSet = chipShown && satChipMatches(chipAtomic,chosen);
    step('the sell form offers this wallet\'s whole SAT notes, and one tap sets one note\'s exact amount', chipShown && chipSet && chipAtomic > 0, String(chipAtomic));
    const s6 = await sell(chipSet ? chosen : (ARGS.sat_sell_vault || 50), '');
    step('Sell SAT of one whole note into the own vault (no address) opens one confirmation naming the note and this wallet, and is sent with no note to make first',
      s6.opened && /Sell/.test(s6.text) && /whole note/.test(s6.text) && /in this wallet/.test(s6.text) && s6.sent && /Sell sent|sell waits/.test(s6.said) && !/Making a note/.test(s6.said), oneLine(s6.text) + ' | ' + s6.said);
    const coinHeld = async () => {
      await page.click('.nav-item[data-view="earn"]');
      await page.click('#earnCoinSeg [data-coin="BTC"]');
      await page.click('#earnSideSeg [data-side="coin"]');
      await page.waitForFunction(() => /You hold/.test((document.getElementById('earnHeld') || {}).textContent || ''), null, { timeout: 60000 }).catch(() => {});
      const m = ((await page.textContent('#earnHeld').catch(() => '')) || '').match(/You hold ([0-9.,]+) BTC on this chain/);
      return m ? parseFloat(m[1].replace(/,/g, '')) : 0;
    };
    let coinNotes = 0;
    for (const t = Date.now(); Date.now() - t < W * 6 && !(coinNotes > 0); await pause(15000)) coinNotes = await coinHeld();
    step('the claimed coin shows as held on this chain while its payout waits for its batch', coinNotes > 0, String(coinNotes));
    if (coinNotes > 0) {
      // ⭐⭐ NW1-SPLIT (lane eco, 2026-12-07): THE HELD COIN IS ACCOUNTED FOR. Every BTC this wallet holds on this chain is held (the
      // Earn page's "You hold"), handed to custody by a payout (the core's `wallet_defi_progress` payouts[].sent, the SAT tab's
      // "handed to custody"), or spent by an order. Once no BTC order that pays coin is open (no claim can arrive) and two readings
      // agree, held + handed is this wallet's BTC on this chain. The buy below spends ONE leaf for HALF of what is held and lays the
      // rest of that leaf back as this wallet's own leaf (the split's change), so after the fill held + handed is that total less
      // EXACTLY the order, whatever the payouts burn meanwhile. Without the change the leaf's other part is gone: the sum never
      // comes back to it and the step is red at its deadline.
      const btcBooks = async () => {
        const p = await invoke('wallet_defi_progress').catch(() => null);
        const sent = ((p && p.payouts) || []).filter((x) => x.coin === 'BTC').reduce((s, x) => s + Math.round(Number(x.sent) * 1e8), 0);
        const open = ((p && p.orders) || []).filter((o) => o.coin === 'BTC' && o.pays_coin).length;
        const held = Math.round((await coinHeld()) * 1e8);
        return { sent, open, held, total: held + sent };
      };
      let books = await btcBooks();
      let settled = false;
      for (const t = Date.now(); Date.now() - t < W * 6 && !settled; ) {
        await pause(15000);
        const again = await btcBooks();
        settled = again.open === 0 && books.open === 0 && again.total === books.total && again.held > 0;
        books = again;
      }
      step('before the split: no BTC claim is still open and the held coin reads the same twice', settled, JSON.stringify(books));
      if (books.held > 0) coinNotes = books.held / 1e8;
      const sat3 = await satHeld();
      await satTab();
      await page.click('#satSideSeg [data-side="buy"]');
      if (!/BTC/.test((await page.textContent('#satAmountUnit').catch(() => '')) || '')) await page.click('#satUnitToggle'); // enter the amount in the coin
      await page.selectOption('#buySatMax', '3');
      const dealt = Math.floor(Math.round(coinNotes * 1e8) * 0.5);
      await page.fill('#satAmount', (dealt / 1e8).toFixed(8));
      const d7 = await dialogAfter(page, '#btnSatGo', 60000);
      const d7t = await dialogText(page);
      step('Buy SAT with coin held on this chain opens one confirmation paying from this wallet, in dollars', d7 && /from this wallet/.test(d7t) && /\$\s?\d/.test(d7t), oneLine(d7t));
      await answerDialog(page, true);
      const ordered = await page.waitForFunction(() => /Order sent|Making a note of exactly|order waits/.test((document.getElementById('satRows') || {}).textContent || ''), null, { timeout: 300000, polling: 1000 }).then(() => true, () => false);
      step('the order spending the held coin is sent', ordered, oneLine(await page.textContent('#satRows').catch(() => '')));
      const sat4 = await satGrows(sat3, W * 6);
      step('the held coin\'s SAT order fills: the SAT held grows', sat4 > sat3, `${sat3} → ${sat4}`);
      // NW1-SPLIT: read until held + handed is the total before less exactly the order (the spent leaf leaves the reading once the node
      // proves it spent; a payout's rung moves from held to handed and leaves the sum alone)
      let now = books;
      for (const t = Date.now(); Date.now() - t < W * 3 && now.total !== books.total - dealt; await pause(15000)) now = await btcBooks();
      step('the swap spent exactly its order of the held coin: held + handed to custody is the total before less the order (the leaf\'s change is held)',
        settled && now.total === books.total - dealt, `held ${books.held} + handed ${books.sent} − order ${dealt} → held ${now.held} + handed ${now.sent}`);
    }
    emit({ swaps_done: true });
    return {};
  },
  // ⭐⭐ UI-NATIVE-SWAP (2026-11-28; EVERY PAIR, lane eco 2026-12-07) — EVERY HELD COIN SWAPPED TO EVERY OTHER, PROVIDED AND WITHDRAWN,
  // FROM THE PAGES (AGENTS.md §1 TRUE NORTH STAR; user 2026-12-07: "the milestones MUST include all of our supported assets and swaps
  // etc. … dont cut corners by just including btc and xmr"). On a launched rig with Bitcoin Core, monerod, anvil, solana-test-validator
  // and zebrad (ui_live_native_swaps.py) the rig pays the page's own address of all five coins at once, Bitcoin, Monero and Zcash in
  // several outputs (ui_flow.py `*_outputs`) so back-to-back sends never wait on their change. Held BTC buys SAT; on the Earn page the
  // person seeds the empty SAT/ETH, SAT/SOL and SAT/ZEC pools (both sides) and provides SAT into the SAT/XMR pool — the four deposits
  // placed together and waited for together (one deposit batch, never four). Each held coin swaps to SAT one at a time (the SAT held
  // is the one line they share). Then ROUNDS: in each, ONE source coin pays EVERY other coin at once; a round's targets are never its
  // source and every holding shows its total (holdings.rs: confirmed + arriving), so the growth a target shows is that round's one
  // swap into it, read from the coin's own chain — each pair is proven by its own arrival, two batches a round, never two a pair.
  // The swaps to SAT run with Auto-OPSEC on (the default); the rounds and the sells run with it off through its warning, because with it
  // on each payout piece pays in a random batch within a day. Then the four positions are withdrawn together and their SAT comes back;
  // SAT is sold for Monero, Ether, SOL and Zcash from the Trade SAT tab into the person's own holdings; Auto-OPSEC goes back on and
  // every coin swaps to USDm. Every wait reads the page.
  async live_registry_holdings(page) {
    await createWallet(page);
    const registry = await invoke('wallet_bridge_coins').catch(()=>null);
    const expected = ARGS.rows, rows = registry?.coins;
    const complete = Array.isArray(expected) && expected.length > 0 && Array.isArray(rows) &&
      rows.length === expected.length && new Set(expected.map(c=>c.sym)).size === expected.length &&
      expected.every(c => rows.filter(r=>r.sym===c.sym && r.name===c.name &&
        r.decimals===c.decimals && r.pool===c.pool).length === 1);
    step('the wallet lists each registered coin exactly once',complete);
    if (!complete) return {verified_rows:0};
    let verified = 0;
    for (const {sym,decimals} of expected) {
      const h = await holdingOf(sym);
      const atomic = nativeSpendable(sym,h);
      // The native unit can be finer than the pool unit. Compare the wallet's
      // numeric field with its integer balance at the native scale.
      const held = atomic !== null && Number.isInteger(decimals) && decimals >= 0 && decimals <= 18 &&
        BigInt(h.atomic_unit) >= 10n ** BigInt(decimals) &&
        h['spendable_'+sym.toLowerCase()] === Number(atomic) / Number(h.atomic_unit);
      step('the wallet reads native spendable units for '+sym,held);
      if (held) verified++;
    }
    return {verified_rows:verified};
  },
  async live_native_swaps(page) {
    const W = ARGS.wait_ms || 600000;
    const sleep = (ms) => pause(ms);
    const num = async (sel) => parseFloat(((await page.textContent(sel).catch(() => '')) || '').replace(/[^0-9.]/g, '')) || 0;
    // every coin's row: its amount, the line under it, the tap that re-reads it from its own chain, its Receive panel, its swap button
    // and the id its swap form's fields carry (`<id>SwapSeg`, `<id>SwapAmt`, `<id>SwapGo`, `<id>SwapStatus`)
    const C = {
      BTC: { name: 'Bitcoin', amt: 'btcHoldingAmt', sub: 'btcHoldingSub', row: '#btcHoldingRow', recv: '#btnBtcReceive', panel: '#btcHoldingPanel', swap: '#btnBtcSwap', id: 'btc', addr: /.{20,}/ },
      XMR: { name: 'Monero', amt: 'xmrHoldingAmt', sub: 'xmrHoldingSub', row: '#xmrHoldingRow', recv: '#btnXmrReceive', panel: '#xmrHoldingPanel', swap: '#btnXmrSwap', id: 'xmr', addr: /.{60,}/ },
      ETH: { name: 'Ether', amt: 'ethAmt', sub: 'ethSub', row: '#ethHoldingRow', recv: '#ethReceive', panel: '#ethPanel', swap: '#ethSwap', id: 'eth', addr: /^0x[0-9a-fA-F]{40}$/ },
      SOL: { name: 'SOL', amt: 'solAmt', sub: 'solSub', row: '#solHoldingRow', recv: '#solReceive', panel: '#solPanel', swap: '#solSwap', id: 'sol', addr: /^[1-9A-HJ-NP-Za-km-z]{32,44}$/ },
      ZEC: { name: 'Zcash', amt: 'zecAmt', sub: 'zecSub', row: '#zecHoldingRow', recv: '#zecReceive', panel: '#zecPanel', swap: '#zecSwap', id: 'zec', addr: /^u[a-z0-9]*1[0-9a-z]{20,}$/i },
    };
    const COINS = ['BTC', 'XMR', 'ETH', 'SOL', 'ZEC'];
    // ONE COIN'S FAILURE ENDS THAT COIN, NEVER THE FLOW (lane speed5-tests, 2026-12-07). A coin that showed no address, whose
    // payment never read spendable, or whose pool took no position is DEAD with its reason: its own later steps are not run
    // (the board reads them "not reached" behind that coin's failed step), and every other coin's steps are. MEASURED why: the
    // two coin loops below ended the whole flow at the first such coin, so 67 parts of 38 tasks read NOT DECIDED behind one
    // coin's red and a 10-hour flow had to be run again for each. Held BTC buying SAT stays the one step every pool waits on.
    const DEAD = {};
    const home = async () => { await page.click('.nav-item[data-view="wallet"]').catch(() => {}); };
    const held = async (coin) => { await home(); await page.click(C[coin].recv).catch(() => {}); return num('#' + C[coin].amt); };
    const spendable = (coin) => page.waitForFunction(([a, s]) => parseFloat(((document.getElementById(a) || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0
      && !/arriving|unlocking/.test((document.getElementById(s) || {}).textContent || ''), [C[coin].amt, C[coin].sub], { timeout: W, polling: 3000 }).then(() => true, () => false);
    const satHeld = async () => {
      await page.click('.nav-item[data-view="earn"]');
      await page.click('#earnCoinSeg [data-coin="BTC"]');
      await page.click('#earnSideSeg [data-side="both"]');
      await page.waitForFunction(() => /SAT/.test((document.getElementById('earnHeld') || {}).textContent || ''), null, { timeout: 60000 }).catch(() => {});
      const m = ((await page.textContent('#earnHeld').catch(() => '')) || '').match(/and ([0-9.,]+) SAT/);
      return m ? parseFloat(m[1].replace(/,/g, '')) : 0;
    };
    await createWallet(page);
    // 1. the rig pays the page's own address of every coin at once (ui_flow.py's handlers; `*_outputs` splits a payment into that
    //    many outputs, so the rounds below send back to back from confirmed outputs instead of waiting on each send's change)
    const PAY = { BTC: { btc: '0.05', btc_outputs: 5 }, XMR: { xmr_outputs: 6 }, ETH: {}, SOL: {}, ZEC: { zec_outputs: 8 } };
    for (const coin of COINS) {
      const c = C[coin];
      await home();
      await page.click(c.recv);
      // RECEIVE-WAITS-BY-ITSELF (2026-12-07): one tap; the page asks the coin's wallet again by itself until it names an address. With
      // none in 180 s the step's detail is the panel's own words (the wallet core's reason), so a red names its cause.
      const shown = await page.waitForSelector(c.panel + ' .addr-box', { timeout: 180000 }).then(() => true, () => false);
      const addr = shown ? (await page.textContent(c.panel + ' .addr-box')).trim() : '';
      const said = addr || oneLine((await page.textContent(c.panel, { timeout: 5000 }).catch(() => '')) || '')
        || oneLine((await page.textContent('#' + c.sub, { timeout: 5000 }).catch(() => '')) || '');
      // (a literal per coin: the board reads step('…') literals, never a name chosen by an expression; the words are the ones it recorded)
      if (coin === 'BTC') step(`Receive BTC shows the person's own address`, c.addr.test(addr), said);
      else if (coin === 'XMR') step(`Receive XMR shows the person's own address`, c.addr.test(addr), said);
      else if (coin === 'ETH') step(`Receive ETH shows the person's own address`, c.addr.test(addr), said);
      else if (coin === 'SOL') step(`Receive SOL shows the person's own address`, c.addr.test(addr), said);
      else step(`Receive ZEC shows the person's own address`, c.addr.test(addr), said);
      if (!addr) { DEAD[coin] = 'the wallet showed no address of its own: ' + said; continue; }
      emit(Object.assign({ [coin.toLowerCase() + '_address']: addr }, PAY[coin]));
    }
    for (const coin of COINS) {
      if (DEAD[coin]) continue;
      await home();
      const ok = await spendable(coin);
      // (a literal per coin: the board reads step('…') literals, never a name chosen by an expression)
      const words = oneLine(await page.textContent(C[coin].row).catch(() => ''));
      if (coin === 'BTC') step('the Bitcoin the rig paid shows, spendable', ok, words);
      else if (coin === 'XMR') step('the Monero the rig paid shows, spendable', ok, words);
      else if (coin === 'ETH') step('the Ether the rig paid shows, spendable', ok, words);
      else if (coin === 'SOL') step('the SOL the rig paid shows, spendable', ok, words);
      else step('the Zcash the rig paid shows, spendable', ok, words);
      if (!ok) DEAD[coin] = 'what the rig paid never read spendable: ' + words;
    }
    // Only retry a quote before approval while change is pending. Once a confirmation
    // opens, a missing response cannot establish that the transfer never occurred.
    const swapOut = async (from, to, amt) => {
      const c = C[from];
      for (let tries = 0; ; tries++) {
        await home();
        await page.click(c.swap);
        const offered = await page.waitForSelector(`#${c.id}SwapSeg [data-to="${to}"]`, { timeout: 60000 }).then(() => true, () => false);
        if (!offered) return { offered, opened: false, text: '', sent: false, said: `the ${c.name} row offers no swap to ${to}` };
        await page.click(`#${c.id}SwapSeg [data-to="${to}"]`);
        await page.fill(`#${c.id}SwapAmt`, String(amt));
        const opened = await dialogAfter(page, `#${c.id}SwapGo`, 120000);
        const text = await dialogText(page);
        if (opened) await answerDialog(page, true);
        const sent = opened && await page.waitForFunction(nativeSwapStatus, [`${c.id}SwapStatus`, to], { timeout: 300000, polling: 1000 })
          .then(async result => (await result.jsonValue()) === 'sent', () => false);
        const said = oneLine(await page.textContent(`#${c.id}SwapStatus`).catch(() => ''));
        if (!opened && tries === 0 && /spendable|unlock|confirm|arriv/i.test(said) && await spendable(from)) continue;
        return { offered, opened, text, sent, said };
      }
    };
    // what each source's confirmation names: the dollars for a coin with a mark (Bitcoin, Monero), the standard pieces and their network
    // fees for a coin cut into pieces (Ether, SOL, Zcash); and the target, always
    const named = (from, to, r) => r.opened && new RegExp(to).test(r.text)
      && (from === 'BTC' || from === 'XMR' ? /\$\s?\d/.test(r.text) : /standard piece/.test(r.text) && /network fees/.test(r.text));
    // 2. SAT for the pools: held BTC swapped to SAT
    const b2s = DEAD.BTC ? { sent: false, said: 'no Bitcoin is held — ' + DEAD.BTC } : await swapOut('BTC', 'SAT', '0.005');
    let sat = 0;
    for (const t = Date.now(); b2s.sent && Date.now() - t < W * 3 && sat <= 0; await sleep(15000)) sat = await satHeld();
    step('held BTC bought SAT (the pools\' other side)', b2s.sent && sat > 0, b2s.sent ? String(sat) : b2s.said);
    if (!(sat > 0)) return {};
    // 3. the four pools from the Earn page: both sides into each empty one (two confirmations: the SAT deposit, then the coin's), SAT
    //    into the Monero pool the launch priced (one confirmation: half is sold for Monero in the batch). Each deposit is placed (its
    //    words on the page say so) before the next; the four positions are then waited for together, each named by its pool.
    const deposit = async (coin, satAmt, coinAmt) => {
      await page.click('.nav-item[data-view="earn"]');
      await page.click(`#earnCoinSeg [data-coin="${coin}"]`);
      await page.click(`#earnSideSeg [data-side="${coinAmt == null ? 'sat' : 'both'}"]`);
      await page.fill('#earnAmount', String(satAmt));
      if (coinAmt != null) await page.fill('#earnCoinAmount', String(coinAmt));
      const d1 = await dialogAfter(page, '#btnEarnGo', 120000);
      const t1 = await dialogText(page);
      await answerDialog(page, true);
      let ok = d1 && /Half is sold/.test(t1), said = t1;
      if (coinAmt == null) {
        ok = ok && /Your position/.test(t1);
      } else {
        const d2 = await page.waitForFunction((n) => {
          const d = document.querySelector('[role="dialog"]'); return d && /Deposit/.test(d.innerText) && new RegExp(n).test(d.innerText);
        }, coin, { timeout: 120000 }).then(() => true, () => false);
        const t2 = await dialogText(page);
        await answerDialog(page, true);
        ok = ok && d2 && /Half buys SAT/.test(t2) && /network fees/.test(t2);
        said = t1 + ' | ' + t2;
      }
      const placed = await page.waitForFunction(() => /Your position appears below|could not|refused|Not /.test((document.getElementById('earnRows') || {}).textContent || ''), null, { timeout: 600000, polling: 2000 })
        .then(() => true, () => false);
      const words = oneLine(await page.textContent('#earnRows').catch(() => ''));
      const fine = ok && placed && /Your position appears below/.test(words);
      // (each name a literal of its own: the board reads step('…') literals, never a name chosen by an expression)
      if (coinAmt == null) step(`Deposit SAT into the ${coin} pool opens one confirmation naming the half sold and the position, and is placed`, fine, oneLine(said) + ' | ' + words);
      else step(`Deposit both sides into the ${coin} pool opens the SAT confirmation, then the ${coin} one with its network fees`, fine, oneLine(said) + ' | ' + words);
    };
    const share = Math.floor(sat * 0.2 * 1e4) / 1e4;
    if (!DEAD.ETH) await deposit('ETH', share, '0.1');
    if (!DEAD.SOL) await deposit('SOL', share, '0.5');
    if (!DEAD.ZEC) await deposit('ZEC', share, '0.2'); // G2: the SAT/ZEC pool (pair 4) takes its first providers the same way
    await deposit('XMR', share, null);
    // (the Monero pool takes SAT alone, so it does not wait on Monero being held)
    const POOLS = ['ETH', 'SOL', 'ZEC', 'XMR'].filter((p) => p === 'XMR' || !DEAD[p]), pos = {};
    for (const t = Date.now(); Date.now() - t < W * 9 && POOLS.some((p) => !pos[p]); await sleep(15000)) {
      await page.click('.nav-item[data-view="earn"]').catch(() => {});
      const rows = (await page.textContent('#earnPositionRows').catch(() => '')) || '';
      for (const p of POOLS) if (new RegExp(p + ' pool').test(rows)) pos[p] = true;
    }
    const posWords = oneLine(await page.textContent('#earnPositionRows').catch(() => ''));
    for (const p of POOLS) {
      if (p === 'XMR') step('the XMR pool takes the deposit: a position appears (its deposit batch)', !!pos[p], posWords);
      else step(`the ${p} pool takes its first providers: a position appears (its first deposit batch)`, !!pos[p], posWords);
    }
    for (const p of POOLS) if (!pos[p] && !DEAD[p]) DEAD[p] = 'its pool took no position, so nothing can be swapped through it';
    // 4. every held coin swapped to SAT, one at a time (the SAT held is the one line they share)
    // each coin's two steps written out (the board reads step('…') literals; a name chosen by an expression names no coin)
    const TO_SAT = {
      ETH: [(ok, d) => step('Ether → SAT opens one confirmation naming the pieces and the network fees, and is sent', ok, d),
        (ok, d) => step('the SAT the Ether bought arrives', ok, d)],
      SOL: [(ok, d) => step('SOL → SAT opens one confirmation naming the pieces and the network fees, and is sent', ok, d),
        (ok, d) => step('the SAT the SOL bought arrives', ok, d)],
      ZEC: [(ok, d) => step('Zcash → SAT opens one confirmation naming the pieces and the network fees, and is sent', ok, d),
        (ok, d) => step('the SAT the Zcash bought arrives', ok, d)],
      XMR: [(ok, d) => step('Monero → SAT opens one confirmation in dollars naming the SAT, and is sent', ok, d),
        (ok, d) => step('the SAT the Monero bought arrives', ok, d)],
    };
    for (const [coin, amt] of [['ETH', '0.01'], ['SOL', '0.1'], ['ZEC', '0.1'], ['XMR', '0.1']]) {
      if (DEAD[coin]) continue;
      const before = await satHeld();
      const r = await swapOut(coin, 'SAT', amt);
      TO_SAT[coin][0](named(coin, 'SAT', r) && r.sent, r.sent ? oneLine(r.text) : r.said || oneLine(r.text));
      let after = before;
      for (const t = Date.now(); r.sent && Date.now() - t < W * 6 && after <= before; await sleep(20000)) after = await satHeld();
      TO_SAT[coin][1](after > before, `${before} → ${after}`);
    }
    // 5. ⭐ ANY-TO-ANY — every coin to every other, on each coin's own chain (2026-12-02: "im suprised we havent gotten both deposits and
    //    withdrawals proven for all assets"; 2026-12-07: every asset and swap). One round a source: its swaps go out together, each
    //    target's holding is read before the round (no target is the round's source, so its sends never move it), and each target's
    //    growth is that pair's arrival, read from the coin's own chain (Core, monerod, anvil, solana-test-validator, zebrad).
    const AMT = { BTC: '0.001', XMR: '0.1', ETH: '0.01', SOL: '0.1', ZEC: '0.1' };
    // every pair's two steps written out, so the board reads each pair this flow performs (realfunds.py parse_driver reads each
    // step('…') literal; a template with two ${…} would be filled with one word twice and could name no pair)
    const PAIR = {
      'BTC ETH': [(ok, d) => step('BTC → ETH opens one confirmation in dollars naming the Ether that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Ether the Bitcoin bought arrives under the person\'s own key, on its own chain (the way out)', ok, d)],
      'BTC SOL': [(ok, d) => step('BTC → SOL opens one confirmation in dollars naming the SOL that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the SOL the Bitcoin bought arrives under the person\'s own key, on its own chain (the way out)', ok, d)],
      'BTC ZEC': [(ok, d) => step('BTC → ZEC opens one confirmation in dollars naming the Zcash that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Zcash the Bitcoin bought arrives under the person\'s own key, on its own chain (the way out)', ok, d)],
      'XMR ETH': [(ok, d) => step('Monero → ETH opens one confirmation naming the Ether that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Ether the Monero bought arrives under the person\'s own key, on its own chain', ok, d)],
      'XMR SOL': [(ok, d) => step('Monero → SOL opens one confirmation naming the SOL that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the SOL the Monero bought arrives under the person\'s own key, on its own chain', ok, d)],
      'XMR ZEC': [(ok, d) => step('Monero → ZEC opens one confirmation naming the Zcash that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Zcash the Monero bought arrives under the person\'s own key, on its own chain', ok, d)],
      'ETH BTC': [(ok, d) => step('Ether → BTC opens one confirmation naming the Bitcoin that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Bitcoin the Ether bought arrives under the person\'s own key, on its own chain', ok, d)],
      'ETH XMR': [(ok, d) => step('Ether → XMR opens one confirmation naming the Monero that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Monero the Ether bought arrives under the person\'s own key, on its own chain', ok, d)],
      'ETH SOL': [(ok, d) => step('Ether → SOL opens one confirmation naming the SOL that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the SOL the Ether bought arrives under the person\'s own key, on its own chain', ok, d)],
      'ETH ZEC': [(ok, d) => step('Ether → ZEC opens one confirmation naming the Zcash that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Zcash the Ether bought arrives under the person\'s own key, on its own chain', ok, d)],
      'SOL BTC': [(ok, d) => step('SOL → BTC opens one confirmation naming the Bitcoin that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Bitcoin the SOL bought arrives under the person\'s own key, on its own chain', ok, d)],
      'SOL XMR': [(ok, d) => step('SOL → XMR opens one confirmation naming the Monero that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Monero the SOL bought arrives under the person\'s own key, on its own chain', ok, d)],
      'SOL ETH': [(ok, d) => step('SOL → ETH opens one confirmation naming the Ether that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Ether the SOL bought arrives under the person\'s own key, on its own chain', ok, d)],
      'SOL ZEC': [(ok, d) => step('SOL → ZEC opens one confirmation naming the Zcash that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Zcash the SOL bought arrives under the person\'s own key, on its own chain', ok, d)],
      'ZEC BTC': [(ok, d) => step('Zcash → BTC opens one confirmation naming the Bitcoin that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Bitcoin the Zcash bought arrives under the person\'s own key, on its own chain', ok, d)],
      'ZEC XMR': [(ok, d) => step('Zcash → XMR opens one confirmation naming the Monero that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Monero the Zcash bought arrives under the person\'s own key, on its own chain', ok, d)],
      'ZEC ETH': [(ok, d) => step('Zcash → ETH opens one confirmation naming the Ether that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the Ether the Zcash bought arrives under the person\'s own key, on its own chain', ok, d)],
      'ZEC SOL': [(ok, d) => step('Zcash → SOL opens one confirmation naming the SOL that arrives under the person\'s own key, and is sent', ok, d),
        (ok, d) => step('the SOL the Zcash bought arrives under the person\'s own key, on its own chain', ok, d)],
    };
    const round = async (from, all) => {
      if (DEAD[from]) return;
      const targets = all.filter((to) => !DEAD[to]);
      const start = swapCommands.length;
      const source = await holdingOf(from);
      const before = {}, out = {}, destination = {};
      let got = {};
      for (const to of targets) {
        before[to] = await held(to);
        destination[to] = await holdingOf(to);
      }
      for (const to of targets) {
        const r = out[to] = await swapOut(from, to, AMT[from]);
        PAIR[from + ' ' + to][0](named(from, to, r) && r.sent, r.sent ? oneLine(r.text) : r.said || oneLine(r.text));
      }
      const live = targets.filter((to) => out[to].sent);
      for (const t = Date.now(); live.length && Date.now() - t < W * 6; await sleep(20000)) {
        got = {};
        const poll = {};
        for (const to of live) {
          const now = await held(to);
          if (!(Number.isFinite(before[to]) && Number.isFinite(now) && now > before[to])) continue;
          if (!('spent' in poll)) poll.spent = await holdingOf(from);
          const received = await holdingOf(to);
          const leg = { to, source, spent: poll.spent, destination: destination[to], received };
          if (await depositsConfirmed(start, from, live, AMT[from], leg, poll)) {
            got[to] = 'source debited, deposits minted, destination spendable';
          }
        }
        if (live.every(to => got[to])) break;
      }
      for (const to of targets) {
        PAIR[from + ' ' + to][1](!!got[to], got[to] || (out[to].sent ? `current debit, minted orders and spendable destination did not all match` : 'the swap was not sent: ' + out[to].said));
      }
    };
    // Auto-OPSEC off, through its one warning, for the payouts the rig reads on each coin's own chain: with it on (the default) each
    // payout piece pays in its own random batch within a day (`defi_buy::rung_route`, `peg::PAY_AFTER_MAX_MS` 86,400,000 ms, the same
    // on every network), so an arrival would wait on that clock, not on the chain. The swaps to SAT above ran with it on.
    const opsec = async (on) => {
      await page.click('.nav-item[data-view="settings"]');
      await page.waitForSelector('#settingsOpsecToggle');
      const now = (await page.textContent('#settingsOpsecState').catch(() => '')) || '';
      if (/^on/.test(now.trim()) === on) return true;
      if (on) await page.click('#settingsOpsecToggle'); // turning it on asks nothing
      else if (await dialogAfter(page, '#settingsOpsecToggle')) await answerDialog(page, true); // turning it off asks once
      return page.waitForFunction((want) => (/^on/.test(((document.getElementById('settingsOpsecState') || {}).textContent || '').trim())) === want, on, { timeout: 30000 }).then(() => true, () => false);
    };
    step('Auto-OPSEC off through its warning for the payouts read on each coin\'s own chain', await opsec(false), oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    await round('BTC', ['ETH', 'SOL', 'ZEC']);
    await round('XMR', ['ETH', 'SOL', 'ZEC']);
    await round('ETH', ['BTC', 'XMR', 'SOL', 'ZEC']);
    await round('SOL', ['BTC', 'XMR', 'ETH', 'ZEC']);
    await round('ZEC', ['BTC', 'XMR', 'ETH', 'SOL']);
    // 6. the four positions withdrawn together at their pools' Earn batch: each row's Withdraw names its share, and the SAT held grows
    //    by what the rows named, less half the smallest — so it grows that far only when EVERY position's SAT came back
    const shares = {};
    const satBefore = await satHeld();
    for (const p of POOLS.filter((x) => pos[x])) {
      await page.click('.nav-item[data-view="earn"]');
      const row = `#earnPositionRows .settings-row:has-text("${p} pool")`;
      const m = ((await page.textContent(row).catch(() => '')) || '').match(/pool\s*·\s*([0-9.,]+)\s*SAT/);
      shares[p] = m ? parseFloat(m[1].replace(/,/g, '')) : 0;
      const d = await dialogAfter(page, row + ' button.chip', 120000);
      const t = await dialogText(page);
      await answerDialog(page, true);
      step(`Withdraw the ${p} pool's position opens one confirmation naming the share and the fees it earned`, d && /Your share/.test(t) && /Fees it earned/.test(t), oneLine(t));
      // DEFI:EARN-FEES (lane eco, 2026-12-07; ecosystem/features.tsv defi:earn-fees): the provider's share GREW from the pool's own
      // trading fees. "Fees it earned" is the position's units times the rise of the pool's public income index since the position
      // entered (wallet defi_buy::earn_positions_blocking: (units · (income_index now − entry index)) >> INCOME_SHIFT, the index read
      // from this wallet's own node's /defi_book), shown as "<n> SAT, paid with the SAT". Every round above traded through these four
      // pools (each coin-to-coin swap is a SAT leg in the source's pool and one in the target's), and this wallet is each pool's only
      // provider, so a fee above zero is the chain paying its provider; zero is a red the flow names. (a literal per pool: the board
      // reads step('…') literals)
      const fee = (t.match(/([0-9][0-9.,]*) SAT, paid with the SAT/) || [])[1];
      const earned = d && !!fee && parseFloat(fee.replace(/,/g, '')) > 0;
      const feeSaid = fee ? `fees it earned: ${fee} SAT` : `no fee figure on the confirmation: ${oneLine(t)}`;
      if (p === 'ETH') step('the ETH pool\'s position earned fees from the swaps through it: its withdrawal names fees above zero', earned, feeSaid);
      else if (p === 'SOL') step('the SOL pool\'s position earned fees from the swaps through it: its withdrawal names fees above zero', earned, feeSaid);
      else if (p === 'ZEC') step('the ZEC pool\'s position earned fees from the swaps through it: its withdrawal names fees above zero', earned, feeSaid);
      else step('the XMR pool\'s position earned fees from the swaps through it: its withdrawal names fees above zero', earned, feeSaid);
    }
    const want = Object.values(shares).reduce((a, b) => a + b, 0), least = Math.min(...Object.values(shares));
    let satAfter = satBefore;
    for (const t = Date.now(); want > 0 && Date.now() - t < W * 9 && satAfter - satBefore < want - least / 2; await sleep(20000)) satAfter = await satHeld();
    step('the SAT withdrawn from every pool comes back to this wallet: every position\'s share',
      want > 0 && least > 0 && satAfter - satBefore >= want - least / 2, `${satBefore} → ${satAfter} (the rows named ${JSON.stringify(shares)})`);
    // 6b. SELL SAT FOR EVERY OTHER COIN from the Buy page's Trade SAT tab (its pools are the coin table's, `satPoolButtons`), the address
    //     left empty: the coin pays the person's own holding (`defi_buy::coin_payout_to`). Each sell is ONE tap of a whole SAT note (no
    //     USDm fee), the four placed together (four pools, four batches side by side), each proven by its coin's own holding growing.
    const satTab = async (coin) => {
      await page.click('.nav-item[data-view="buy"]');
      await page.click('#buyModeSeg [data-mode="sat"]');
      await page.waitForSelector('#satForm:not(.hidden)');
      await page.click(`#satCoinSeg [data-coin="${coin}"]`);
    };
    const SELL = {
      XMR: [(ok, d) => step('Sell SAT for Monero opens one confirmation naming one whole note and the person\'s own key, and is sent', ok, d),
        (ok, d) => step('SAT → Monero: the coin the SAT sold arrives under the person\'s own key, on its own chain', ok, d)],
      ETH: [(ok, d) => step('Sell SAT for Ether opens one confirmation naming one whole note and the person\'s own key, and is sent', ok, d),
        (ok, d) => step('SAT → Ether: the coin the SAT sold arrives under the person\'s own key, on its own chain', ok, d)],
      SOL: [(ok, d) => step('Sell SAT for SOL opens one confirmation naming one whole note and the person\'s own key, and is sent', ok, d),
        (ok, d) => step('SAT → SOL: the coin the SAT sold arrives under the person\'s own key, on its own chain', ok, d)],
      ZEC: [(ok, d) => step('Sell SAT for Zcash opens one confirmation naming one whole note and the person\'s own key, and is sent', ok, d),
        (ok, d) => step('SAT → Zcash: the coin the SAT sold arrives under the person\'s own key, on its own chain', ok, d)],
    };
    const sells = Object.keys(SELL).filter((c) => !DEAD[c]), sellBefore = {}, sellSent = {}, sellGot = {};
    for (const coin of sells) {
      sellBefore[coin] = await held(coin);
      await satTab(coin);
      await page.click('#satSideSeg [data-side="sell"]');
      const chip = await page.waitForSelector('#satWholeNotes:not(.hidden) [data-sat-atomic]', { timeout: 60000 }).then(() => true, () => false);
      if (!chip) { SELL[coin][0](false, 'the sell form offered no whole SAT note'); continue; }
      const chips = await page.$$('#satWholeNotes [data-sat-atomic]');
      await chips[chips.length - 1].click(); // the smallest note the form offers
      await page.fill('#satPayout', '');
      const opened = await dialogAfter(page, '#btnSatGo', 60000);
      const text = await dialogText(page);
      if (opened) await answerDialog(page, true);
      const sent = opened && await page.waitForFunction(() => /Sell sent|sell waits/.test((document.getElementById('satRows') || {}).textContent || ''), null, { timeout: 300000, polling: 1000 }).then(() => true, () => false);
      sellSent[coin] = sent;
      SELL[coin][0](opened && /Sell SAT for/.test(text) && /whole note/.test(text) && /under your own/.test(text) && sent,
        oneLine(text) + ' | ' + oneLine(await page.textContent('#satRows').catch(() => '')));
    }
    for (const t = Date.now(); sells.some((c) => sellSent[c] && !sellGot[c]) && Date.now() - t < W * 6; await sleep(20000)) {
      for (const coin of sells) {
        if (!sellSent[coin] || sellGot[coin]) continue;
        const now = await held(coin);
        if (now > sellBefore[coin]) sellGot[coin] = `${sellBefore[coin]} → ${now}`;
      }
    }
    for (const coin of sells) {
      SELL[coin][1](!!sellGot[coin], sellGot[coin] || (sellSent[coin] ? `${sellBefore[coin]} → ${await held(coin)}: nothing arrived` : 'the sell was not sent'));
    }
    // 7. every coin → USDm from its own row, one at a time (the USDm balance is the one line they share). Monero's goes to its own
    // reserve from the person's keys; Ether's, SOL's and Zcash's pools pay Monero to a fresh address of the person's own and Monero's
    // reserve mints it (holdings::rungs_swap, usdm_hops_tick) — with Auto-OPSEC still off for their payouts, as for the rounds above.
    // Bitcoin's private deposit runs after Auto-OPSEC is back on (its rounds are the private path the default takes).
    const usdm = async () => { await home(); return num('#homeBalance'); };
    // each coin's two steps written out (the board reads step('…') literals; a name chosen by an expression names no coin)
    const USDM = {
      BTC: [(ok, d) => step('Bitcoin → USDm opens one confirmation in dollars naming the USDm that arrives, and is sent', ok, d),
        (ok, d) => step('the USDm the Bitcoin bought arrives on the home screen', ok, d)],
      XMR: [(ok, d) => step('Monero → USDm opens one confirmation in dollars naming the USDm that arrives, and is sent', ok, d),
        (ok, d) => step('the USDm the Monero bought arrives on the home screen', ok, d)],
      ETH: [(ok, d) => step('Ether → USDm opens one confirmation in dollars naming the USDm that arrives, and is sent', ok, d),
        (ok, d) => step('the USDm the Ether bought arrives on the home screen', ok, d)],
      SOL: [(ok, d) => step('SOL → USDm opens one confirmation in dollars naming the USDm that arrives, and is sent', ok, d),
        (ok, d) => step('the USDm the SOL bought arrives on the home screen', ok, d)],
      ZEC: [(ok, d) => step('Zcash → USDm opens one confirmation in dollars naming the USDm that arrives, and is sent', ok, d),
        (ok, d) => step('the USDm the Zcash bought arrives on the home screen', ok, d)],
    };
    const toUsdm = async (coin, amt) => {
      if (DEAD[coin]) return;
      const before = await usdm();
      const r = await swapOut(coin, 'USDm', amt);
      USDM[coin][0](r.opened && /USDm/.test(r.text) && /\$\s?\d/.test(r.text) && r.sent, r.sent ? oneLine(r.text) : r.said || oneLine(r.text));
      let after = before;
      for (const t = Date.now(); r.sent && Date.now() - t < W * 6 && after <= before; await sleep(20000)) after = await usdm();
      USDM[coin][1](after > before, `${before} → ${after}`);
    };
    for (const [coin, amt] of [['XMR', '0.1'], ['ETH', '0.01'], ['SOL', '0.1'], ['ZEC', '0.1']]) await toUsdm(coin, amt);
    step('Auto-OPSEC turns back on, asking nothing', await opsec(true), oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    await toUsdm('BTC', '0.01');
    emit({ native_swaps_done: true });
    return {};
  },
  // ⭐⭐ NATIVE HOLDINGS H2 (2026-11-28) — HOLD AND SEND MONERO under keys from the wallet's own 24 words, through Monero's own
  // wallet program: the Monero row shows its logo; Receive shows the person's own Monero address and its QR; the rig's real
  // monerod pays it and mines it unlocked (`emit {xmr_address}`); the row shows the coin and its dollars; Send opens ONE
  // confirmation naming the dollars and Monero's own fee, and the payment is relayed on Monero. The rig script then asserts the
  // receiving Monero wallet HOLDS it.
  async live_xmr_holding(page) {
    await createWallet(page);
    await page.waitForSelector('#xmrHoldingRow', { state: 'attached' }); // COIN-SHELF: it may sit in the shut "Add a coin" list
    const logo = await page.$eval('#xmrHoldingRow img.coin-logo', (i) => i.complete && i.naturalWidth > 0 && /XMR\.svg$/.test(i.src)).catch(() => false);
    step('Home shows Your coins with the Monero logo', logo, await page.textContent('#xmrHoldingRow').catch(() => ''));
    await page.click('#btnXmrReceive');
    const shown = await page.waitForSelector('#xmrHoldingPanel .addr-box', { timeout: 180000 }).then(() => true, () => false);
    const xmrAddr = shown ? (await page.textContent('#xmrHoldingPanel .addr-box')).trim() : '';
    const qr = await page.waitForSelector('#xmrHoldingPanel [data-dep-qr] svg', { timeout: 30000 }).then(() => true, () => false);
    step('Receive shows the person\'s own Monero address, with its QR', shown && xmrAddr.length > 90 && qr);
    if (!xmrAddr) return {};
    if (ARGS.xmr_paired || ARGS.xmr_receiver) {
      const h = await holdingOf('XMR');
      const empty = h?.receive_address === xmrAddr && h.xmr === 0 && h.arriving_xmr === 0 && nativeSpendable('XMR', h) === 0n;
      step('The Monero wallet starts empty at its displayed address', empty);
      if (!empty) return {};
    }
    emit({ xmr_address: xmrAddr });
    if (ARGS.xmr_receiver) {
      const locked = await readMoneroHolding(page, xmrAddr, 300000000000, true);
      step('The recipient sees 0.3 XMR locked with zero spendable', locked);
      if (!locked) return {};
      emit({ xmr_locked:true });
      const unlocked = await readMoneroHolding(page, xmrAddr, 300000000000, false);
      step('The recipient can spend the exact transfer after ten confirmations', unlocked);
      return {xmr_unlocked:unlocked};
    }
    if (ARGS.xmr_paired) {
      const funded = await readMoneroHolding(page, xmrAddr, 1000000000000, false);
      step('The payer has exactly one unlocked XMR', funded);
      if (!funded) return {};
    }
    const spendable = await page.waitForFunction(() => {
      const sub = (document.getElementById('xmrHoldingSub') || {}).textContent || '';
      return parseFloat(((document.getElementById('xmrHoldingAmt') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0 && !/unlocking/.test(sub);
    }, null, { timeout: ARGS.wait_ms || 600000, polling: 3000 }).then(() => true, () => false);
    step('the Monero received shows in the holding, unlocked, with its dollars', spendable && /\$\s?\d/.test(await page.textContent('#xmrHoldingUsd').catch(() => '')),
      oneLine(await page.textContent('#xmrHoldingRow').catch(() => '')));
    if (!spendable) return {};
    await page.click('#btnXmrSend');
    await page.waitForSelector('#xmrSendTo');
    await page.fill('#xmrSendTo', String(ARGS.xmr_to || ''));
    await page.fill('#xmrSendAmt', String(ARGS.xmr_send || '0.3'));
    const opened = await dialogAfter(page, '#xmrSendGo', 120000);
    const text = await dialogText(page);
    const amount = String(ARGS.xmr_send || '0.3');
    const reviewed = opened && /Monero network fee/.test(text) && /\$\s?\d/.test(text) && !/No dollar price available/.test(text)
      && networkReview(nativeRequests, 'xmr', ARGS.xmr_to, amount, text);
    step('Send shows the exact Monero amount, recipient and network fee in the confirmation', reviewed);
    if (!reviewed) return {};
    await answerDialog(page, true);
    const reported = await page.waitForFunction(() => /XMR submitted on Monero · confirmation pending/.test((document.getElementById('xmrSendStatus') || {}).textContent || ''), null, { timeout: 120000, polling: 1000 })
      .then(() => true, () => false);
    const sent = reported && networkPublication(nativeRequests, 'xmr', ARGS.xmr_to, amount);
    step('Monero submission matches the reviewed destination, amount and fee. Confirmation pending.', sent);
    const check = sent && ARGS.xmr_check_nonce
      ? createHash('sha3-256').update(ARGS.xmr_check_nonce + nativeRequests[1].reply.txid.toLowerCase()).digest('hex') : null;
    emit({ xmr_sent: sent, xmr_check: check });
    if (sent && ARGS.xmr_paired) {
      const change = nativeRequests[1].reply.fee_atomic === '36400000' &&
        await readMoneroHolding(page, xmrAddr, 699963600000, false);
      step('The payer can spend the exact change after the Monero network fee', change);
      return {xmr_change:change};
    }
    return {};
  },
  // ⭐⭐ NATIVE HOLDINGS H3 (2026-11-28) — HOLD AND SEND ETHER under a key from the wallet's own 24 words: the Ether row shows its
  // logo; Receive shows the person's own address (EIP-55) and its QR; the rig's local Ethereum chain pays it (`emit
  // {eth_address}`); the row shows the coin; Send opens ONE confirmation naming the amount and Ethereum's fee, and the transfer is
  // sent. The rig script then asserts the receiving address HOLDS it on that chain.
  async live_eth_holding(page) {
    await createWallet(page);
    await page.waitForSelector('#ethHoldingRow', { state: 'attached' }); // COIN-SHELF: it may sit in the shut "Add a coin" list
    const logo = await page.$eval('#ethHoldingRow img.coin-logo', (i) => i.complete && i.naturalWidth > 0 && /ETH\.svg$/.test(i.src)).catch(() => false);
    step('Home shows Your coins with the Ether logo', logo, await page.textContent('#ethHoldingRow').catch(() => ''));
    await page.click('#ethReceive');
    const shown = await page.waitForSelector('#ethPanel .addr-box', { timeout: 120000 }).then(() => true, () => false);
    const addr = shown ? (await page.textContent('#ethPanel .addr-box')).trim() : '';
    const qr = await page.waitForSelector('#ethPanel [data-dep-qr] svg', { timeout: 30000 }).then(() => true, () => false);
    step('Receive shows the person\'s own Ethereum address (checksummed), with its QR', /^0x[0-9a-fA-F]{40}$/.test(addr) && /[A-F]/.test(addr) && qr);
    if (!addr) return {};
    if (ARGS.eth_receiver === true) {
      const opening = await holdingOf('ETH');
      const empty = opening?.receive_address === addr && opening.eth === 0 && nativeSpendable('ETH', opening) === 0n;
      step('The second Ether wallet starts empty', empty);
      if (!empty) return {};
      emit({ eth_address: addr });
      const pending = await readEtherCredit(page, addr, '0.25', true);
      step('The recipient sees 0.25 ETH arriving and cannot spend it yet', pending);
      if (!pending) return {};
      emit({ eth_pending: true });
      const final = await readEtherCredit(page, addr, '0.25', false);
      step('The same recipient can spend exactly 0.25 ETH after finalization', final);
      return { eth_final: final };
    }
    emit({ eth_address: addr });
    if (ARGS.eth_sim) {
      const funded = await readEtherCredit(page, addr, '1', false);
      step('The payer receives exactly one finalized Ether', funded);
      if (!funded) return {};
    }
    const held = await page.waitForFunction(() => parseFloat(((document.getElementById('ethAmt') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0
      && !/arriving/.test((document.getElementById('ethSub') || {}).textContent || ''), null, { timeout: ARGS.wait_ms || 600000, polling: 3000 }).then(() => true, () => false);
    step('the Ether received shows in the holding, spendable', held, oneLine(await page.textContent('#ethHoldingRow').catch(() => '')));
    if (!held) return {};
    // PRICE-SOURCES (2026-12-02): the rig script waits for the chain's ETH mark before this flow, so the holding shows its dollars
    step('the Ether held shows its dollars', /\$\s?\d/.test(await page.textContent('#ethUsd').catch(() => '')), oneLine(await page.textContent('#ethHoldingRow').catch(() => '')));
    await page.click('#ethSend');
    await page.waitForSelector('#ethTo');
    await page.fill('#ethTo', String(ARGS.eth_to || ''));
    await page.fill('#ethSendAmt', String(ARGS.eth_send || '0.25'));
    const opened = await dialogAfter(page, '#ethGo', 60000);
    const text = await dialogText(page);
    // the amount, Ethereum's fee line, and the dollars of both (PRICE-SOURCES: the chain has an ETH mark before this flow starts)
    const reviewed = opened && /ETH/.test(text) && /Ethereum network fee/.test(text) && /\$\s?\d/.test(text) && !/No dollar price available/.test(text)
      && networkReview(nativeRequests, 'eth', ARGS.eth_to, String(ARGS.eth_send || '0.25'), text);
    step('Send opens one confirmation naming the amount and Ethereum\'s fee in dollars', reviewed);
    if (!reviewed) return {};
    await answerDialog(page, true);
    const reported = await page.waitForFunction(() => /ETH submitted on Ethereum · confirmation pending/.test((document.getElementById('ethStatus') || {}).textContent || ''), null, { timeout: 180000, polling: 1000 })
      .then(() => true, () => false);
    const sent = reported && networkPublication(nativeRequests, 'eth', ARGS.eth_to, String(ARGS.eth_send || '0.25'));
    step('Ethereum submission matches the reviewed destination, amount and fee. Confirmation pending.', sent);
    emit({ eth_sent: sent });
    if (sent && ARGS.eth_sim) {
      const after = await holdingOf('ETH');
      const remaining = nativeSpendable('ETH', after);
      const reserved = after?.receive_address === addr && after.outgoing_pending === true &&
        remaining !== null && remaining > 0n && remaining < 750000000000000000n;
      step('The payer can no longer spend the submitted transfer or its gas', reserved);
      return { eth_remaining: reserved ? remaining.toString() : null };
    }
    return {};
  },
  // ⭐ NATIVE HOLDINGS H4 (2026-11-28) — HOLD AND SEND SOL under a key from the 24 words, against a local Solana chain
  // (ui_live_sol_holding.py raises Agave's solana-test-validator): Home shows the SOL logo, Receive shows the person's own address
  // (base58) and its QR, the faucet's 2 SOL shows spendable, Send opens ONE confirmation naming the amount and Solana's fee (and,
  // with no SOL price mark, the words that say so), and the SOL is sent from the person's own key. The rig script then asserts the
  // receiving address HOLDS it on the chain (the peer, never the reply).
  async live_sol_holding(page) {
    await createWallet(page);
    await page.waitForSelector('#solHoldingRow', { state: 'attached' }); // COIN-SHELF: it may sit in the shut "Add a coin" list
    const logo = await page.$eval('#solHoldingRow img.coin-logo', (i) => i.complete && i.naturalWidth > 0 && /SOL\.svg$/.test(i.src)).catch(() => false);
    step('Home shows Your coins with the SOL logo', logo, await page.textContent('#solHoldingRow').catch(() => ''));
    await page.click('#solReceive');
    const shown = await page.waitForSelector('#solPanel .addr-box', { timeout: 120000 }).then(() => true, () => false);
    const addr = shown ? (await page.textContent('#solPanel .addr-box')).trim() : '';
    const qr = await page.waitForSelector('#solPanel [data-dep-qr] svg', { timeout: 30000 }).then(() => true, () => false);
    step('Receive shows the person\'s own Solana address, with its QR', /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(addr) && qr, addr || oneLine(await page.textContent('#solSub').catch(() => '')));
    if (!addr) return {};
    const finalHolding = async expected => {
      const end = Date.now() + (ARGS.wait_ms || 90000);
      while (Date.now() < end) {
        const h = await holdingOf('SOL');
        if (h?.receive_address === addr && nativeSpendable('SOL',h) === BigInt(expected)
            && h.sol === expected / 1e9 && h.spendable_sol === h.sol &&
            h.arriving_sol === 0 && h.outgoing_pending === false) {
          await page.click('#solSend',{timeout:Math.max(1,end-Date.now())});
          if (await page.waitForFunction(solFinalShown,expected,{timeout:Math.min(1500,Math.max(1,end-Date.now()))}).then(()=>true,()=>false)) return true;
        }
        await page.waitForTimeout(200);
      }
      return false;
    };
    emit({ sol_address: addr });
    if (ARGS.sol_receiver === true) {
      const credit=await finalHolding(250000000);
      step('The second wallet can spend the final 0.25 SOL',credit);
      return {sol_final:credit};
    }
    const held = ARGS.sol_sim ? await finalHolding(1000000000) : await page.waitForFunction(() => parseFloat(((document.getElementById('solAmt') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0
      && !/arriving/.test((document.getElementById('solSub') || {}).textContent || ''), null, { timeout: ARGS.wait_ms || 600000, polling: 3000 }).then(() => true, () => false);
    step('the SOL received shows in the holding, spendable', held, oneLine(await page.textContent('#solHoldingRow').catch(() => '')));
    if (!held) return {};
    // PRICE-SOURCES (2026-12-02): SOL has a price mark (Haveno and the exchanges through Tor); the rig script waits for it first
    step('the SOL held shows its dollars', /\$\s?\d/.test(await page.textContent('#solUsd').catch(() => '')), oneLine(await page.textContent('#solHoldingRow').catch(() => '')));
    if (!ARGS.sol_sim) await page.click('#solSend');
    await page.waitForSelector('#solTo');
    await page.fill('#solTo', String(ARGS.sol_to || ''));
    await page.fill('#solSendAmt', String(ARGS.sol_send || '0.25'));
    const opened = await dialogAfter(page, '#solGo', 60000);
    const text = await dialogText(page);
    const reviewed = opened && /SOL/.test(text) && /Solana network fee/.test(text) && /\$\s?\d/.test(text) && !/No dollar price available/.test(text)
      && networkReview(nativeRequests, 'sol', ARGS.sol_to, String(ARGS.sol_send || '0.25'), text);
    step('Send opens one confirmation naming the amount and Solana\'s fee in dollars', reviewed);
    if (!reviewed) return {};
    await answerDialog(page, true);
    const reported = await page.waitForFunction(() => /SOL submitted on Solana · confirmation pending/.test((document.getElementById('solStatus') || {}).textContent || ''), null, { timeout: 180000, polling: 1000 })
      .then(() => true, () => false);
    const sent = reported && networkPublication(nativeRequests, 'sol', ARGS.sol_to, String(ARGS.sol_send || '0.25'));
    step('Solana submission matches the reviewed destination, amount and fee. Confirmation pending.', sent);
    emit({ sol_sent: sent });
    if (sent && ARGS.sol_sim) {
      const debit=await finalHolding(749995000);
      step('The sender can spend the exact remaining SOL after the fee',debit);
      return {sol_final:debit};
    }
    return {};
  },
  // ⭐ NATIVE HOLDINGS H5c (2026-11-28) — HOLD AND SEND SHIELDED ZCASH under a key from the 24 words, against a regtest zebrad
  // (ui_live_zec_holding.py raises it and its light-wallet endpoint): Home shows the Zcash logo, Receive shows the person's own unified
  // address (an Orchard receiver) and its QR, the funder's 1 ZEC shows spendable ten blocks deep, Send opens ONE confirmation naming
  // the amount and Zcash's fee in dollars (or the words that say there is no price), and the ZEC is sent shielded from the person's
  // own key. The rig script then asserts the payee's OWN view holds it (the peer, never the reply).
  async live_zec_holding(page) {
    await createWallet(page);
    const timeout = ARGS.wait_ms || STEP_TIMEOUT_MS;
    await page.waitForSelector('#zecHoldingRow', { state: 'attached' }); // COIN-SHELF: it may sit in the shut "Add a coin" list
    const logo = await page.$eval('#zecHoldingRow img.coin-logo', (i) => i.complete && i.naturalWidth > 0 && /ZEC\.svg$/.test(i.src)).catch(() => false);
    step('Home shows Your coins with the Zcash logo', logo, await page.textContent('#zecHoldingRow').catch(() => ''));
    await page.click('#zecReceive');
    const qr = await page.waitForSelector('#zecPanel [data-dep-qr] svg', { timeout }).then(() => true, () => false);
    const addr = qr && await page.isVisible('#zecPanel .addr-box') ? (await page.innerText('#zecPanel .addr-box')).trim() : '';
    const receive = qr && zcashReceive(zecCard, addr, zecQrInput);
    step('Receive shows the person\'s own shielded Zcash address, with its QR', receive);
    if (!receive) return {};
    if (ARGS.zec_receiver === true) {
      const opening = zecCard, deadline = Date.now() + timeout;
      emit({ zec_address: addr });
      let credited = false;
      while (Date.now() < deadline) {
        // Opening Send refreshes the holding before painting availability.
        // The recipient never enters an amount or requests a quote.
        await page.click('#zecSend',{timeout:Math.max(1,deadline-Date.now())});
        const view = await page.waitForFunction(() => {
          const amount = document.getElementById('zecAmt'), sub = document.getElementById('zecSub');
          const field = document.querySelector('#zecPanel .amt-avail b');
          if (![amount,sub,field].every(e => e?.checkVisibility({visibilityProperty:true})) ||
              field.innerText.trim() !== '0.25 ZEC') return;
          return {amount:amount.innerText.trim(),sub:sub.innerText.trim(),available:field.innerText.trim(),
            locale:Intl.NumberFormat().resolvedOptions().locale};
        },null,{timeout:Math.max(1,Math.min(350,deadline-Date.now())),polling:50}).then(h=>h.jsonValue(),()=>null);
        if (view) {
          credited = !nativeRequests.length && zcashCredit(opening,zecCard,addr,view);
          break;
        }
      }
      step('The receiving wallet scans the same Zcash address and can spend exactly 0.25 ZEC',credited);
      return {zec_credit:credited};
    }
    emit({ zec_address: addr });
    // The funding event precedes the next native read. Reopen Receive for
    // that read instead of waiting for the home card's 30-second cache.
    await page.click('#zecReceive');
    const displayed = await page.waitForFunction(() => {
      const amount = document.getElementById('zecAmt'), sub = document.getElementById('zecSub');
      if (sub?.innerText.startsWith('On Zcash,') && amount?.checkVisibility({visibilityProperty:true}) &&
          sub.checkVisibility({visibilityProperty:true}) && document.querySelector('#zecPanel .addr-box')) {
        return [amount.innerText.trim(), sub.innerText.trim(), Intl.NumberFormat().resolvedOptions().locale];
      }
    }, null, { timeout, polling: 100 }).then(handle => handle.jsonValue(), () => null);
    const held = !!displayed && (await page.innerText('#zecPanel .addr-box')).trim() === addr &&
      zcashHolding(zecCard, addr, ...displayed);
    step('The same address shows exactly 1 ZEC spendable after scanning through the agreed tip', held);
    if (!held) return {};
    await page.click('#zecSend');
    const available = await page.waitForSelector('#zecPanel .amt-avail b', { timeout, state:'visible' })
      .then(el => el.innerText(), () => '');
    const sameFunds = available.trim() === '1 ZEC' && zcashHolding(zecCard, addr, ...displayed);
    step('The Send form still shows exactly 1 ZEC spendable for the same scanned address', sameFunds);
    if (!sameFunds) return {};
    const before = zecCard;
    await page.fill('#zecTo', String(ARGS.zec_to || ''));
    await page.fill('#zecSendAmt', String(ARGS.zec_send || '0.25'));
    const opened = await dialogAfter(page, '#zecGo', timeout);
    const text = await dialogText(page);
    const view = opened && await page.$eval('[role="dialog"]', confirmationView);
    const reviewed = opened && /ZEC/.test(text) && /Zcash network fee/.test(text) && (/\$\s?\d/.test(text) || /No dollar price available/.test(text))
      && zcashReview(nativeRequests, ARGS.zec_to, String(ARGS.zec_send || '0.25'), text, view);
    step('Send opens one confirmation naming the amount, Zcash fee and maximum debit', reviewed);
    if (!reviewed) return {};
    await answerDialog(page, true);
    const reported = await page.waitForFunction(() => {
      const status = document.getElementById('zecStatus');
      if (status?.checkVisibility({visibilityProperty:true}) &&
          (status.classList.contains('err') || status.innerText.includes('submitted'))) return status.innerText.trim();
    }, null, { timeout, polling: 100 }).then(handle => handle.jsonValue(), () => '');
    const sent = zcashPending(nativeRequests, ARGS.zec_to, String(ARGS.zec_send || '0.25'), reported) &&
      await page.inputValue('#zecSendAmt') === '' && await page.inputValue('#zecPanel .amt-usd') === '';
    step('Zcash submission matches the reviewed destination, amount, fee and maximum debit. Confirmation pending.', sent);
    // Join this single submission to the independent temporary payee's
    // non-change note without emitting a reusable transaction identifier.
    const check = sent && typeof ARGS.zec_check_nonce === 'string' && /^[0-9a-f]{64}$/.test(ARGS.zec_check_nonce)
      ? createHash('sha3-256').update(ARGS.zec_check_nonce + nativeRequests[1].reply.txid.toLowerCase()).digest('hex') : null;
    emit({ zec_sent: sent, zec_check: check });
    if (!sent) return {};
    step('The reviewed Zcash submission has a comparison value for this run', !!check);
    if (!check) return {};
    const change = await page.waitForFunction(() => {
      const amount = document.getElementById('zecAmt'), sub = document.getElementById('zecSub');
      const available = document.querySelector('#zecPanel .amt-avail b');
      if (![amount, sub, available].every(e => e?.checkVisibility({visibilityProperty:true})) ||
          !sub.innerText.startsWith('On Zcash,') || amount.innerText.trim() === '1 ZEC' ||
          available.innerText.trim() === '1 ZEC') return;
      return {amount:amount.innerText.trim(), sub:sub.innerText.trim(), available:available.innerText.trim(),
        locale:Intl.NumberFormat().resolvedOptions().locale};
    }, null, { timeout:Math.min(timeout, 15000), polling:100 }).then(handle => handle.jsonValue(), () => null);
    const matched = !!change && zcashChange(nativeRequests, ARGS.zec_to, String(ARGS.zec_send || '0.25'), before, zecCard,
        {...change, opening:displayed});
    step('The later scan, Home and Send agree on exact spendable change after the payment and fee', matched);
    return {zec_change:matched};
  },
  // ⛔ WALLET-FEATURES-E2E (2026-11-28) — SEND SAT from the shipped Send screen: the wallet is sent two SAT notes by the node's
  // operator wallet (`want_sat`), the SAT shows as spendable, Send with the SAT asset opens ONE confirmation naming dollars
  // (the SAT's price at the market's last price, or the words that say there is none, and the $0.00 network fee), and the
  // transfer is published. The rig script then asserts node 1's wallet at ARGS.to HOLDS the SAT (the peer, never the reply).
  async live_send_sat(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address, want_sat: 2 });
    await page.click('.nav-item[data-view="governance"]');
    const satIn = await page.waitForFunction(() => parseFloat(((document.getElementById('bondAvail') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: ARGS.wait_ms || 600000, polling: 2000 }).then(() => true, () => false);
    step('the SAT sent to this wallet shows as spendable', satIn, await page.textContent('#bondAvail').catch(() => ''));
    if (!satIn) return { address };
    const expected = { to: ARGS.to, amount: Number(ARGS.sat || '0.0005') };
    if (!await assetOpening(expected)) return { address, debit_verified: false };
    await page.click('.nav-item[data-view="send"]');
    await page.selectOption('#sendAsset', 'SAT');
    await page.fill('#sendTo', String(ARGS.to || ''));
    await page.fill('#sendAmount', String(ARGS.sat || '0.0005'));
    const opened = await dialogAfter(page, '#btnSend');
    const text = await dialogText(page);
    const reviewed = opened && text.includes(expected.amount + ' SAT') && /\$\s?\d/.test(text) &&
      (!/No dollar price available/.test(text.split('Network fee')[0] || '') || /no price yet/.test(text));
    step('Send SAT opens one confirmation naming the SAT and the dollars', reviewed);
    const paid = await finishAsset(page, text, expected, reviewed);
    step('the SAT transfer is published', paid.sent, oneLine(await page.textContent('#sendStatus').catch(() => '')));
    return { address, ...paid };
  },
  // ⭐⭐ AUTO-CARRY THROUGH THE SHIPPED SCREENS (ui-live-auto-carry; lane eco, 2026-12-06; pillar 5 MONEY NEVER EXPIRES, user
  // 2026-12-02 "money that expires isnt money"; A-F211, A-F212 P2). On a chain the Solstice upgrade just migrated (the saved H240
  // halt, resumed on this build by net/upgrade.py), a person who held SAT before the upgrade opens the shipped wallet by their 24
  // words alone (ARGS.phrase: the bridge chain's operator, whose SAT was mined before the halt). NO page presses the carry (by design,
  // wallet-features.tsv `wallet_carry`): the detection pass makes each held pre-upgrade note's carry kit from the node's kept bridge
  // records and posts its carry by itself. The flow presses only what a person presses to open, see and spend: it keeps the page
  // open until the runner has read a carry the node PUBLISHED in this wallet core's own log (ARGS.carried_file; a refused carry or a
  // note out of reach ends the check there), then waits for the SAT to show as spendable and sends ARGS.sat to ARGS.to (a wallet on
  // the OTHER node) from the Send screen. net/ui_flow.py passes it only when the peer holds that SAT too.
  // ⭐ THE WALLET'S ONE INSTALL PRESS IS THE WHOLE UPGRADE (lane speed5-tests, 2026-12-07; feature upgrade:any-future, check
  // ui-live-staged-upgrade; docs/UPGRADABILITY-DEEP-AUDIT-20261202.md SELF-REVIEW 3). Runs from the saved halt (H-1) through
  // net/ui_live_staged_upgrade.py, which serves the next release on this machine's loopback (MONEROUSD_UPDATE_BASE) signed by the rig
  // release key this build trusts. The page: the banner offers Install, one confirmation says it is free, the press downloads and checks
  // the signed release and hands it to the system; nothing else is pressed. The runner judges the rest on the peer: the wallet's node
  // runs the new release from the replaced bundle on the SAME folder and both nodes pass H+4.
  async live_staged_upgrade(page) {
    await createWallet(page);
    const offered = await page.waitForFunction(() => {
      const b = document.getElementById('updateBanner');
      return !!b && !b.hidden && /Install/.test(b.textContent || '');
    }, null, { timeout: ARGS.offer_ms || 120000, polling: 1000 }).then(() => true, () => false);
    step('the wallet offers the next release with one Install button', offered, oneLine(await page.textContent('#updateBanner').catch(() => '(no #updateBanner)')));
    if (!offered) return {};
    const opened = await dialogAfter(page, '#updateBanner', 10000);
    const text = await dialogText(page);
    step('Install opens one confirmation that states the cost in dollars (free) before anything is downloaded', opened && /\$\s?0|free/i.test(text), oneLine(text));
    if (!opened) return {};
    await answerDialog(page, true);
    const t0 = Date.now();
    let said = '';
    while (Date.now() - t0 < (ARGS.install_ms || 600000)) {
      said = oneLine(await page.textContent('#updateBannerText').catch(() => ''));
      if (/Restarting|reopens on its own|switches on by itself|Update stopped/.test(said)) break;
      await pause(1000);
    }
    step('the one press checks the signed release and hands it over, with no second press', /Restarting|reopens on its own|switches on by itself/.test(said), said);
    emit({ installed: said });
    return { installed: said };
  },
  async live_auto_carry(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnRestore');
    await page.waitForSelector('#screen-restore:not(.hidden)');
    await page.fill('#restoreSeed', String(ARGS.phrase || ''));
    await page.click('#btnDoRestore');
    await page.waitForSelector('#screen-home:not(.hidden)');
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    step('the 24 words open the SAME wallet on the upgraded chain', address === ARGS.address);
    if (address !== ARGS.address) return {};
    emit({ restored: address });
    // The external runner also watches publication. NetSim reads the
    // wallet's final receipt-backed credit directly, with no file poll.
    const terms = ARGS.carry_terms, amount = String(ARGS.sat || '0.01');
    if (!terms || ARGS.carried_file) {
      const t0 = Date.now();
      let carried = '';
      while (Date.now() - t0 < (ARGS.wait_ms || 900000)) {
        carried = await readFile(String(ARGS.carried_file || '/nonexistent'), 'utf8').catch(() => '');
        if (carried) break;
        await pause(2000);
      }
      step('the restored wallet submitted a carry automatically', !!carried);
      if (!carried) return { address };
    }
    let opening;
    const recovered = await awaitCash(b => {
      if (!terms) return recoveredSat(b, amount);
      opening = carryOpening(b, terms, amount);
      return !!opening;
    });
    step('final spendable upgrade replacements cover the SAT payment', recovered);
    if (!recovered) return { address };
    await page.click('.nav-item[data-view="governance"]');
    const satIn = await page.waitForFunction(() => parseFloat(((document.getElementById('bondAvail') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: ARGS.wait_ms || 900000, polling: 2000 }).then(() => true, () => false);
    step('the carried SAT shows as spendable', satIn, await page.textContent('#bondAvail').catch(() => ''));
    if (!satIn) return { address };
    await page.click('.nav-item[data-view="send"]');
    await page.selectOption('#sendAsset', 'SAT');
    await page.fill('#sendTo', String(ARGS.to || ''));
    await page.fill('#sendAmount', String(ARGS.sat || '0.01'));
    const opened = await dialogAfter(page, '#btnSend');
    const text = await dialogText(page);
    const shown = Number(amount).toLocaleString(undefined, { maximumFractionDigits: 8 });
    const reviewed = opened && text.includes('Send ' + shown + ' SAT') && /\$\s?\d/.test(text);
    step('Send SAT opens one confirmation naming the payment and dollars', reviewed);
    const paid = await finishAsset(page, text, { to: ARGS.to, amount: Number(amount) }, reviewed, opening);
    step('the SAT payment was published and awaits recipient finality', paid.sent);
    if (paid.sent) emit({ auto_carry_sent: true });
    return { address, ...paid };
  },
  // ⭐⭐ THE FOUNDER DARK, FROM THE SELL PAGE (lane eco, 2026-12-06; user that day: "the origin node or orginating bond going down or
  // beig unseated should have zero effect on the chains functionality when we have other nodes"; claims onebond founder-free-vault.reaches).
  // Run by founder_dark.py after the founding node is stopped for good (ui_live_cash_out_dark.py): the page runs against node 1, the
  // seller's 24 words open the SAME wallet, the USDm minted under the founder-free twin shows, and the person cashes part of it out to an
  // outside Bitcoin address with Auto-OPSEC turned off through its own warning (the next batch). The runner then asserts Bitcoin Core
  // HOLDS the payout at that address: the twin signed it with the founder gone.
  async live_cash_out_dark(page) {
    const W = ARGS.wait_ms || 900000;
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnRestore');
    await page.waitForSelector('#screen-restore:not(.hidden)');
    await page.fill('#restoreSeed', String(ARGS.phrase || ''));
    await page.click('#btnDoRestore');
    await page.waitForSelector('#screen-home:not(.hidden)');
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    step('the seller\'s 24 words open the SAME wallet with the founding node dark', address === ARGS.address, address.slice(0, 16) + '…');
    if (address !== ARGS.address) return { address };
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await page.waitForFunction((min) => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) >= min,
      Number(ARGS.amount || 1), { timeout: W, polling: 2000 }).then(() => true, () => false);
    step('the USDm minted under the founder-free twin shows on the home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return { address };
    await page.click('.nav-item[data-view="buy"]');
    await page.click('#buyModeSeg [data-mode="sell"]');
    await page.waitForSelector('#sellForm:not(.hidden)');
    await page.click('#sellAssetSeg [data-asset="BTC"]');
    await page.click('#sellDestSeg [data-dest="outside"]');
    await page.waitForSelector('#sellPayoutAddr:not(.hidden)');
    await page.fill('#sellPayoutAddr', String(ARGS.payout || ''));
    const offAsked = await dialogAfter(page, '#sellOpsecToggle');
    const offText = await dialogText(page);
    step('turning Auto-OPSEC off warns that it will not be private', offAsked && /NOT be private/.test(offText), oneLine(offText));
    await answerDialog(page, true);
    await page.waitForFunction(() => /off/.test(document.getElementById('sellOpsecState').textContent));
    await page.fill('#sellAmount', String(ARGS.amount || ''));
    const priced = await page.waitForFunction(() => /next batch \(less private\)/.test((document.getElementById('sellReceiveCalc') || {}).textContent || ''), null, { timeout: ARGS.quote_ms || 120000, polling: 500 })
      .then(() => true, () => false);
    step('the quote names the pieces and the next batch before anything is asked', priced, oneLine(await page.textContent('#sellReceiveCalc')));
    if (!priced) return { address };
    const opened = await dialogAfter(page, '#btnSellUsdm');
    const text = await dialogText(page);
    step('Cash out opens one confirmation in dollars, naming the outside address and that Fast is on', opened && /\$\s?\d/.test(text) && /Fast is on/.test(text), oneLine(text));
    if (!opened) return { address };
    await answerDialog(page, true);
    const burned = await page.waitForFunction(() => /[1-9]\d* of \d+ pieces set aside/.test((document.getElementById('sellRows') || {}).textContent || ''), null, { timeout: ARGS.burn_ms || 600000, polling: 1000 })
      .then(() => true, () => false);
    step('confirming sets the pieces aside for the next batch', burned, oneLine(await page.textContent('#sellRows')));
    if (burned) emit({ cash_out_dark: true });
    return { address };
  },
  // ⭐ ANY-AMOUNT (lane o1, 2026-12-02; user that day: "All coins on our chain including sat should be able to be sent like that"): the
  // wallet is sent two SAT notes (0.002 and 0.0015, ui_flow.py `want_sat`); Max on the Send screen must fill all 0.0035 SAT held — more
  // than either note — and the send must go out across both notes. ui_flow.py asserts node 1's wallet holds exactly 0.0035 SAT.
  async live_send_sat_any(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address, want_sat: 2 });
    await page.click('.nav-item[data-view="governance"]');
    const both = await page.waitForFunction(() => parseFloat(((document.getElementById('bondAvail') || {}).textContent || '').replace(/[^0-9.]/g, '')) >= 0.0035 - 1e-9,
      null, { timeout: ARGS.wait_ms || 900000, polling: 2000 }).then(() => true, () => false);
    step('both SAT notes sent to this wallet show as spendable (0.0035 SAT)', both, await page.textContent('#bondAvail').catch(() => ''));
    if (!both) return { address };
    const expected = {to:ARGS.to, amount:0.0035, pieces:2, fee:400000};
    if (!await assetOpening(expected)) return {address, sent:false, debit_verified:false};
    await page.click('.nav-item[data-view="send"]');
    await page.selectOption('#sendAsset', 'SAT');
    await page.fill('#sendTo', String(ARGS.to || ''));
    await page.click('#sendAmountField .amt-max');
    const filled = await page.waitForFunction(() => document.getElementById('sendAmount')?.value || null, null, { timeout: ARGS.wait_ms || 60000 })
      .then((h) => h.jsonValue(), () => null);
    const max = page.locator('#sendAmountField .amt-avail');
    const exact = filled==='0.0035' && await max.isVisible() && await max.getAttribute('data-max')==='1' &&
      /^Max 0\.0035 SAT(?: ≈ \$[0-9.,]+)? · Network fee up to \$0\.004 in USDm for 2 notes$/.test((await max.innerText()).trim()) &&
      (!ARGS.asset_terms || (ARGS.asset_terms.opening===350000 && ARGS.asset_terms.pieces===2 && ARGS.asset_terms.fee===expected.fee));
    step('Max fills both SAT notes with the exact two-note fee ceiling',exact);
    if (!exact) return {address,sent:false,debit_verified:false};
    const opened = await dialogAfter(page, '#btnSend');
    const terms=opened && await page.$eval('[role="dialog"]',confirmationView).catch(()=>null);
    const amount = expected.amount.toLocaleString(terms?.locale,{maximumFractionDigits:8}) + ' SAT';
    const reviewed=terms?.unique && terms.title==='Send '+amount && terms.rows.length===2 &&
      terms.rows[0].label==='You send' && terms.rows[1].label==='Network fee (maximum)' &&
      terms.rows[1].value==='$0.004' && terms.rows[1].detail==='Up to 0.00400000 paid in USDm for 2 notes';
    step('Send SAT opens one confirmation naming the SAT', reviewed);
    if(!opened) return {address,sent:false,debit_verified:false};
    const paid = await finishAsset(page,await dialogText(page),expected,!!reviewed);
    step('the SAT goes out across both notes', paid.sent);
    return { address, max:Number(filled), ...paid };
  },
  // ⭐ SAT-ONLY-HOLDER (lane o1, 2026-12-02; docs/SAT-PRIV-ONE-PAYMENT-SHAPE-DEEP-AUDIT-20261202.md): a wallet holding ONLY SAT — two
  // notes, 0.002 and 0.0015 (ui_flow.py `want_sat`), and no USDm (`live_sat_only` is the one flow the faucet does not fund) — opens
  // Buy → Trade SAT → Sell for Bitcoin. The form offers its two whole notes, largest first; an amount above every note (0.003) is
  // refused ON THE PAGE before anything is spent (joining notes is a payment, whose USDm fee this wallet cannot pay); one tap on the 0.002 note with the
  // address left empty (Auto-OPSEC on, the default: this wallet's own vault) opens ONE confirmation naming the whole note and this
  // wallet, and the sell goes out with NO note to make first. ui_flow.py asserts the PEER: node 1's SAT book holds a sealed order.
  async live_sat_only(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address, want_sat: 2 });
    await page.click('.nav-item[data-view="governance"]');
    const both = await page.waitForFunction(() => parseFloat(((document.getElementById('bondAvail') || {}).textContent || '').replace(/[^0-9.]/g, '')) >= 0.0035 - 1e-9,
      null, { timeout: ARGS.wait_ms || 900000, polling: 2000 }).then(() => true, () => false);
    step('both SAT notes sent to this wallet show as spendable (0.0035 SAT)', both, await page.textContent('#bondAvail').catch(() => ''));
    if (!both) return { address };
    // SAT-PRIV: every payment pays its network fee in USDm, so a SAT send from a wallet holding no USDm is refused in plain words
    // (wallet `mint_fee_stamp`: the fee in dollars and the ways out), with nothing sent: the SAT held stays 0.0035
    await page.click('.nav-item[data-view="send"]');
    await page.selectOption('#sendAsset', 'SAT');
    await page.fill('#sendTo', address);
    await page.fill('#sendAmount', '0.001');
    if (await dialogAfter(page, '#btnSend', 10000)) await answerDialog(page, true);
    const sendSaid = await page.waitForFunction(() => { const t = (document.getElementById('sendStatus') || {}).textContent || ''; return /USDm|sent/i.test(t) ? t : null; },
      null, { timeout: 120000, polling: 1000 }).then((h) => h.jsonValue(), () => '');
    await page.click('.nav-item[data-view="governance"]');
    const kept = await page.waitForFunction(() => parseFloat(((document.getElementById('bondAvail') || {}).textContent || '').replace(/[^0-9.]/g, '')) >= 0.0035 - 1e-9,
      null, { timeout: 30000, polling: 1000 }).then(() => true, () => false);
    step('a SAT send from a wallet holding no USDm is refused in plain words naming the USDm fee, and nothing is sent', /USDm/.test(sendSaid) && /Nothing was sent/i.test(sendSaid) && kept, oneLine(sendSaid));
    await page.click('.nav-item[data-view="buy"]');
    await page.click('#buyModeSeg [data-mode="sat"]');
    await page.waitForSelector('#satForm:not(.hidden)');
    await page.click('#satCoinSeg [data-coin="BTC"]');
    await page.click('#satSideSeg [data-side="sell"]');
    const offered = await page.waitForFunction(() => [...document.querySelectorAll('#satWholeNotes:not(.hidden) [data-sat-atomic]')].map((c) => c.dataset.satAtomic).join(',') || null,
      null, { timeout: 60000, polling: 1000 }).then((h) => h.jsonValue(), () => '');
    step('the sell form offers exactly this wallet\'s two whole SAT notes, largest first', offered === '200000,150000', String(offered));
    // an amount above every note (A-F306 SAT-SPLIT: any amount up to one note spends it with change, no USDm): refused on the page
    // in plain words, with no confirmation and nothing spent — joining notes is a payment, which pays USDm
    await page.fill('#satAmount', '0.003');
    await page.fill('#satPayout', '');
    const partialDialog = await dialogAfter(page, '#btnSatGo', 5000);
    if (partialDialog) await answerDialog(page, false);
    const refused = await page.waitForFunction(() => { const t = (document.getElementById('satRows') || {}).textContent || ''; return /Nothing was spent/.test(t) ? t : null; },
      null, { timeout: 30000 }).then((h) => h.jsonValue(), () => '');
    step('an amount above every note is refused on the page in plain words, with no confirmation and nothing spent', !partialDialog && /USDm/.test(refused) && /more than any one of your notes/.test(refused), oneLine(refused));
    // one tap on the larger note, the address left empty
    await page.click('#satWholeNotes [data-sat-atomic="200000"]').catch(() => {});
    const set = await page.inputValue('#satAmount').catch(() => '');
    step('one tap sets that note\'s exact amount', Math.round(parseFloat(set || '0') * 1e8) === 200000, set);
    const opened = await dialogAfter(page, '#btnSatGo', 60000);
    const text = await dialogText(page);
    step('Sell SAT of one whole note opens one confirmation naming the whole note and this wallet as where the Bitcoin arrives', opened && /whole note/.test(text) && /in this wallet/.test(text), oneLine(text));
    if (!opened) return { address };
    await answerDialog(page, true);
    const said = await page.waitForFunction(() => { const t = (document.getElementById('satRows') || {}).textContent || ''; return /Sell sent|sell waits|Making a note|could not|refus|not open/i.test(t) ? t : null; },
      null, { timeout: 300000, polling: 1000 }).then((h) => h.jsonValue(), () => '');
    const out = /Sell sent|sell waits/.test(said) && !/Making a note/.test(said);
    step('the sell goes out with no note to make first, so no USDm fee', out, oneLine(said));
    if (!out) { emit({ sat_only_sold: false }); return { address }; }
    // the page stays open until the order is PLACED (handed to custody): a sell that waits for the pool's key (a young chain) goes out
    // from the page's own progress pass, so the flow ends only once the order list names it. LONG: a fresh rig's first custody key
    // forms after its first epoch; how long that takes on a rig is NOT MEASURED yet (run 37's rig had none at blue score 17)
    const placed = await page.waitForFunction(() => /Sell 0\.002 SAT for BTC|Sold for|came back/.test((document.getElementById('satOrderRows') || {}).textContent || ''),
      null, { timeout: ARGS.wait_ms || 1800000, polling: 2000 }).then(() => true, () => false);
    step('the order is placed with the pool, and the order list names it', placed, oneLine(await page.textContent('#satOrderRows').catch(() => '')));
    emit({ sat_only_sold: placed });
    return { address };
  },
  // ⭐ MANY SEEDS, ANY DEVICE (lane o1, 2026-12-02; AGENTS.md pillar 6, user that day: "users should be able to restore many different
  // seeds on the same device ... with different balances just like you can on ethereum and btc"). ONE device, two wallets: A is
  // created and funded 30 USDm (ui_flow.py's first drip); Settings → Add another wallet → Create makes B, funded 5 USDm
  // (`second_address`). Each shows only its own balance, Settings lists both and switches A ↔ B in one tap each, and after Lock the
  // welcome screen offers both. The steps assert what each wallet's own screen shows; the seeds live only in the page's core, so
  // no peer restores them (a wallet's balance is computed on its own device by design: no node knows it).
  async live_many_seeds(page) {
    const saved = () => invoke('wallet_saved').catch(() => null);
    const exact = (id, want) => awaitCash(async b =>
      finalCash(b, want) && (await saved())?.open === id &&
      await page.evaluate(cashHomeMatches, {want, final:true}));
    const addressNow = async () => {
      await page.click('.nav-item[data-view="receive"]');
      await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
      const a = (await page.textContent('#homeAddress')).trim();
      await page.click('.nav-item[data-view="wallet"]');
      return a;
    };
    await createWallet(page);
    const addrA = await addressNow();
    const first = await saved();
    const a = first?.open;
    if (!/^[0-9a-f]{16}$/.test(a) || first.wallets.length !== 1 || first.wallets[0].id !== a)
      throw Error('missing first wallet identity');
    emit({ address: addrA });
    const aFunded = await exact(a, 3000000000);
    step('wallet A holds its 30 USDm', aFunded, 'exact final balance');
    if (!aFunded) return { address: addrA };
    // B: Add another wallet (A locks; the welcome screen offers A), then Create
    await page.click('.nav-item[data-view="settings"]');
    await page.waitForSelector('#btnAddWallet');
    await page.click('#btnAddWallet');
    await page.waitForSelector('#screen-welcome:not(.hidden)');
    const offersA = await page.waitForSelector('#btnOpenSaved:not(.hidden)', { timeout: 15000 }).then(() => true, () => false);
    step('after Add another wallet, the welcome screen still offers wallet A', offersA, oneLine(await page.textContent('#btnOpenSaved').catch(() => '')));
    await page.click('#btnCreate');
    await page.waitForSelector('#createSeed:not(.hidden)');
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    const addrB = await addressNow();
    const second = await saved();
    const b = second?.open;
    if (!/^[0-9a-f]{16}$/.test(b) || b === a || second.wallets.length !== 2 ||
        ![a,b].every(id=>second.wallets.some(w=>w.id===id)) || !addrB || addrB === addrA)
      throw Error('wallet B did not open independently');
    step('wallet B is a different wallet from A', addrB !== addrA && a !== b, 'two distinct saved wallets');
    emit({ second_address: addrB });
    const bFunded = await exact(b, 500000000);
    step("wallet B holds its own 5 USDm, never A's 30", bFunded, 'exact final balance');
    if (!bFunded) return { address: addrA };
    // Settings lists both; A opens in one tap and shows A's money; B again shows B's
    const openRow = async (target, current) => {
      await page.click('.nav-item[data-view="settings"]');
      await page.waitForFunction(([id, other]) => {
        const rows = [...document.querySelectorAll('#walletsList .wallet-row')];
        return rows.length === 2 && rows.some(r=>r.dataset.id === id && r.querySelector('[data-w-open]')) &&
          rows.some(r=>r.dataset.id === other && !r.querySelector('[data-w-open]'));
      }, [target,current]);
      await page.click('#walletsList .wallet-row[data-id="' + target + '"] [data-w-open]');
      await page.waitForSelector('#screen-home:not(.hidden)');
    };
    await openRow(a,b);
    step('Settings lists both wallets saved on this device', second.wallets.length === 2, 'two wallets');
    const backA = await exact(a, 3000000000);
    step("switching to A shows A's 30 USDm", backA && (await addressNow()) !== addrB, 'exact final balance');
    await openRow(b,a);
    const backB = await exact(b, 500000000);
    step("switching back to B shows B's 5 USDm", backB && (await addressNow()) !== addrA, 'exact final balance');
    // Lock: the welcome screen offers both
    await page.click('.nav-item[data-view="settings"]');
    await page.click('#btnLock');
    await page.waitForSelector('#screen-welcome:not(.hidden)');
    const both = await page.waitForFunction(() => !document.getElementById('btnOpenSaved').classList.contains('hidden') && document.querySelectorAll('#savedWallets .saved-wallet').length === 1,
      null, { timeout: 15000 }).then(() => true, () => false);
    const locked = await saved();
    const secure = both && locked?.open === null && locked.wallets.length === 2 &&
      [a,b].every(id=>locked.wallets.some(w=>w.id===id));
    step('after Lock, the welcome screen offers both wallets', secure, 'locked with both wallets saved');
    return { address: addrA, second: addrB, switched_final: backA && backB && secure };
  },
  // ⭐ SEND A TOKEN FROM THE SEND SCREEN (lane eco, 2026-12-02; `wallet_send_asset`, app.js ANY-AMOUNT). The flow's fresh wallet reports
  // its address with `want_token`; net/ui_flow.py has a creator on node 1 send it 3 of a token made before the flow (ARGS.sym,
  // ARGS.tag). The token must show in Send's asset list as held; Send with it selected opens ONE confirmation naming the token and the
  // amount, saying it has no dollar price and that the network fee is paid in USDm, and confirming sends ARGS.amount to ARGS.to. The
  // check asserts the PEER (node 1's sink wallet) holds exactly that amount of the token.
  async live_send_asset(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address, want_token: true });
    await page.click('.nav-item[data-view="send"]');
    const held = await page.waitForFunction((sym) => {
      const sel = document.getElementById('sendAsset');
      const o = sel && Array.from(sel.options).find((x) => x.value.startsWith('tag:') && (x.dataset.symbol || '') === sym);
      return o ? o.value : null;
    }, String(ARGS.sym || ''), { timeout: ARGS.wait_ms || 900000, polling: 2000 }).then((h) => h.jsonValue(), () => null);
    step('the token sent to this wallet shows in the Send screen\'s assets', !!held, String(held || ''));
    if (!held) return { address };
    const expected = { to: ARGS.to, amount: Number(ARGS.amount), tag: held.slice(4) };
    if (!await assetOpening(expected)) return { address, debit_verified: false };
    await page.selectOption('#sendAsset', held);
    await page.fill('#sendTo', String(ARGS.to || ''));
    await page.fill('#sendAmount', String(ARGS.amount || ''));
    const opened = await dialogAfter(page, '#btnSend');
    const text = await dialogText(page);
    const reviewed = opened && text.includes(expected.amount + ' ' + ARGS.sym) &&
      /no dollar price/i.test(text) && /fee/i.test(text) && /paid in USDm/.test(text);
    step('Send opens one confirmation naming the token and the amount, its missing dollar price and the USDm network fee', reviewed);
    const paid = await finishAsset(page, text, expected, reviewed);
    step('the token goes out from this wallet', paid.sent, ((await page.textContent('#sendStatus').catch(() => '')) || '').replace(/\s+/g, ' ').slice(0, 200));
    return { address, ...paid };
  },
  // ⭐ R7 F9 LAYER 2 — stake USDm from the shipped Earn screen: the confirmation names the dollars staked, the Earn screen
  // shows the stake once a block applies it and the holder yield IN DOLLARS a year beside the live APR, and Unstake opens
  // its own confirmation and returns the principal. The flow reports its 24 words and address (the simulator funds it,
  // then reads the stake back through the PEER node with the same words) and returns what the screen showed.
  async live_stake(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnCreate');
    await page.waitForSelector('#screen-create:not(.hidden)');
    await page.waitForSelector('#createSeed:not(.hidden)');
    const words = await seedWords(page);
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: Math.min(15000, ARGS.wait_ms || 15000) });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address, phrase: words.join(' ') });
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: Math.min(15000, ARGS.wait_ms || 15000), polling: 100 }).then(() => true, () => false);
    step('the credit shows on the home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return { address };
    await page.click('.nav-item[data-view="earn"]');
    await page.waitForFunction(() => !(document.getElementById('btnStake') || { disabled: true }).disabled, null, { timeout: Math.min(15000, ARGS.wait_ms || 15000), polling: 100 }).catch(() => {});
    const paused = await page.$eval('#btnStake', (b) => b.disabled).catch(() => true);
    step('Stake is enabled (the core is not paused)', !paused, await page.textContent('#stakeStatus').catch(() => ''));
    const amount = Number(ARGS.amount || 5);
    let opening;
    const clean = await awaitCash(b => {
      if (!Number.isSafeInteger(b.atomic) || b.atomic < amount*1e8 ||
          !finalCash(b, ARGS.opening_atomic ?? b.atomic)) return false;
      opening = b;
      return true;
    }, 15000);
    step('stake funding is final and spendable', clean);
    if (!clean || paused) return {address};
    await page.fill('#stakeAmount', String(amount));
    const opened = await dialogAfter(page, '#btnStake');
    const text = await dialogText(page);
    const zeroFee = label => /Network fee\s*\$0\.00(?!\d)/.test(label);
    const exact = amount.toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:8});
    const approved = opened && /You stake/.test(text) && zeroFee(text) &&
      (await page.locator('.confirm-dialog .confirm-row b').first().textContent()) === '$'+exact;
    step('Stake opens one confirmation naming the dollars staked', approved, oneLine(text));
    if (opened) await answerDialog(page,approved);
    if (!approved) return {address};
    // ⛔ IN-FLIGHT ACTIONS (user 2026-11-28: "If i sent out stake tx it should show in my activity as a pending stake not dissapear
    // when swicthing pages"): while the stake runs, a page switch keeps it — Activity names it, and back on Earn its phase shows
    await page.click('.nav-item[data-view="wallet"]');
    const inActivity = await page.waitForFunction(() => /Stake/.test(((document.querySelector('.activity-list, #homeActivity, .activity-peek') || {}).textContent) || ''),
      null, { timeout: Math.min(15000, ARGS.wait_ms || 15000), polling: 100 }).then(() => true, () => false);
    step('the stake shows in Activity while it is in flight (a page switch keeps it)', inActivity,
      oneLine(await page.textContent('.activity-list, #homeActivity, .activity-peek').catch(() => '')));
    await page.click('.nav-item[data-view="earn"]');
    const phaseBack = await page.waitForFunction(() => ((document.getElementById('stakeStatus') || {}).textContent || '').trim().length > 0,
      null, { timeout: Math.min(15000, ARGS.wait_ms || 15000), polling: 100 }).then(() => true, () => false);
    step('back on Earn the stake names what it is waiting on', phaseBack, oneLine(await page.textContent('#stakeStatus').catch(() => '')));
    // published: the press's own "✓ Staked", or — when it finished while the page was away — the action record's "sent" phase
    const staked = await page.waitForFunction(() => /✓ Staked|sent — waiting for its block|in a block/.test((document.getElementById('stakeStatus') || {}).textContent || ''), null, { timeout: Math.min(15000, ARGS.wait_ms || 15000), polling: 100 })
      .then(() => true, () => false);
    step('the stake is published', staked, oneLine(await page.textContent('#stakeStatus')));
    if (!staked) return { address };
    // "Your stake" reads the amount once the next block applies it; the page re-reads the core on its own timer.
    const shown = await page.waitForFunction((want) => {
      const t = (document.getElementById('earnStaked') || {}).textContent || '';
      return t.split(' USDm')[0] === want && t.includes(' USDm');
    }, exact, { timeout: Math.min(15000,ARGS.wait_ms || 15000), polling:100 }).then(() => true, () => false);
    step('Your stake shows the staked USDm', shown, await page.textContent('#earnStaked'));
    const announceStake = () => emit({ staked:true });
    const [seen,debited] = await Promise.all([
      shown && (ARGS.stake_observed ? peerObservation(ARGS.stake_observed,announceStake) : announceStake()),
      shown && awaitCash(b=>stakeCash(stakeRequests,amount,opening.atomic,b,false),15000)
    ]);
    step('the stake debits its exact principal and no extra fee',debited);
    if (!debited) return {address};
    // Hold the position open until the independent wallet has actually read it.
    if (ARGS.stake_observed) {
      step('the peer observed the position before Harvest', seen);
      if (!seen) return {address};
    }
    const yieldUsd = (await page.textContent('#earnYieldUsd').catch(() => '')).trim();
    step('the holder yield is shown in dollars a year', /^\$\s?[\d,]+(\.\d+)?/.test(yieldUsd), yieldUsd + ' · live APR ' + (await page.textContent('#earnApr')).trim());
    // §17.6: the screen enables Unstake only once the core's own dry run says the stake can be spent now (the chain folded
    // it) — the flow waits for that, as the user would, and reports how long it took and what the screen said meanwhile.
    const tEnable = Date.now();
    const enabled = await page.waitForFunction(() => !(document.getElementById('btnUnstake') || { disabled: true }).disabled, null, { timeout: Math.min(15000, ARGS.wait_ms || 15000), polling: 100 }).then(() => true, () => false);
    const pendingShown = (await page.textContent('#earnStakePending').catch(() => '')).trim();
    step('Unstake is enabled once the stake is ready to spend', enabled, 'after ' + Math.round((Date.now() - tEnable) / 1000) + ' s' + (pendingShown ? ' · pending line read: ' + oneLine(pendingShown) : ''));
    // ⭐ HARVEST (`wallet_claim_stake_reward`, user 2026-11-29 "all wallet features need to work e2e"): its own button and one
    // confirmation; the core answers with the reward it paid, or says plainly that none has accrued yet — never an error
    const harvestOpened = await dialogAfter(page, '#btnClaimReward');
    const harvestText = await dialogText(page);
    const harvestOK = harvestOpened && /Harvest/.test(harvestText) && zeroFee(harvestText);
    step('Harvest opens one confirmation naming the network fee in dollars', harvestOK, oneLine(harvestText));
    if (harvestOpened) await answerDialog(page,harvestOK);
    if (!harvestOK) return {address};
    const harvested = await page.waitForFunction(() => document.querySelector('#claimStatus.err') ||
      /Harvest submitted|No reward accrued yet/.test(document.querySelector('#claimStatus').textContent), null, {timeout:15000,polling:100})
      .then(() => page.textContent('#claimStatus').catch(() => ''), () => '');
    const claim = stakeRequests[1]?.reply;
    const reported = claim?.harvested===0 ? harvested==='No reward accrued yet.' :
      claim?.harvested===1 && /^Harvest submitted for 1 of 1 stakes/.test(harvested);
    step('Harvest reports a submitted reward or no accrual',reported,oneLine(harvested));
    if (!reported) return {address};
    const unstakeOpened = await dialogAfter(page, '#btnUnstake');
    const unstakeText = await dialogText(page);
    const exitOK = unstakeOpened && /Unstake/.test(unstakeText) && zeroFee(unstakeText);
    step('Unstake opens its own confirmation',exitOK,oneLine(unstakeText));
    if (unstakeOpened) await answerDialog(page,exitOK);
    if (!exitOK) return {address};
    // A second press would hide an early enablement. A refusal is decisive.
    const answered = await page.waitForFunction(()=>document.querySelector('#claimStatus.err') ||
      document.querySelector('#claimStatus').textContent.startsWith('Unstake submitted'),null,
      {timeout:15000,polling:100}).then(()=>true,()=>false);
    const unstakeStatus = await page.innerText('#claimStatus');
    const presses = stakeRequests.filter(row=>row.cmd==='wallet_unstake').length;
    const unstaked = answered && presses===1 && unstakeStatus.startsWith('Unstake submitted for 1 of 1 stakes · '+amount+' USDm principal and ');
    step('the unstake is published and names the principal returned',unstaked,oneLine(unstakeStatus));
    const returned = unstaked && await awaitCash(b=>stakeCash(stakeRequests,amount,opening.atomic,b,true),15000);
    step('the full principal and both reported rewards are final and spendable',returned);
    return { address, amount, yield_usd: yieldUsd, presses };
  },
  // ⭐ R7 F12 LAYER 2 — the merchant half of tap-to-pay on the shipped Receive screen: the fee note names 0.5 %, Charge
  // mints a signed charge and shows the terminal with the signed amount; the flow reports the charge (the simulator's
  // payer wallet pays it over the tap protocol's payment path) and waits for the terminal to read "✓ Paid" from the chain.
  async live_pos_charge(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnCreate');
    await page.waitForSelector('#screen-create:not(.hidden)');
    await page.waitForSelector('#createSeed:not(.hidden)');
    const words = await seedWords(page);
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    const navigate = walletNavigation(page);
    await navigate('receive');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    const feeNote = await openMerchantEntry(page);
    step('the POS screen names the merchant fee of 0.5 % before any charge', /0\.5\s?%/.test(feeNote), oneLine(feeNote));
    const ledger = () => invoke('wallet_interface_fees_cmd').catch(() => null);
    const before = await ledger();
    const empty = finalCash(await invoke('wallet_balance').catch(() => null), 0);
    step('the merchant wallet is empty and the fee ledger is readable', empty && before?.pos_bps === 50 && before.owed_atomic === '0');
    if (!empty || before?.pos_bps !== 50 || before.owed_atomic !== '0') return {};
    const amount = Number(ARGS.amount || 2.5);
    await page.fill('#reqAmount', String(amount));
    const preview = page.locator('#posFeePreview');
    const previewText = await preview.isVisible() ? await preview.innerText() : '';
    await page.click('#btnRequest');
    const terminal = await page.locator('#posTerminal:visible, #posEntryError:visible').first()
      .waitFor({state:'visible', timeout:120000}).then(() => page.locator('#posTerminal').isVisible(), () => false);
    step('Charge shows the tap-to-pay terminal', terminal, await page.textContent(terminal ? '#posStatus' : '#posEntryError').catch(() => ''));
    if (!terminal) return {};
    const signed = (await page.textContent('#posAmount').catch(() => '')).trim();
    step('the terminal shows the amount the charge signed', parseFloat(signed.replace(/[^0-9.]/g, '')) === amount, signed);
    const charge = await page.evaluate(() => (typeof state !== 'undefined' && state.posCharge) || null);
    step('the page holds the signed charge it is advertising', !!(charge && charge.sig && charge.nonce), charge ? Object.keys(charge).join(',') : 'none');
    emit({ address, phrase: words.join(' '), charge });
    // ⛔⛔ A-F284: "✓ Paid" before FINAL is a defect — the screen reads Paid only once the payment is final, and says so
    const paid = await page.locator('#posStatus.ok, #posStatus.err').waitFor({state:'visible', timeout: ARGS.wait_ms || 600000})
      .then(() => page.locator('#posStatus.ok').isVisible(), () => false);
    const said = oneLine(await page.textContent('#posStatus').catch(() => ''));
    step('the terminal reads the payment from the chain', paid && /✓ Paid/.test(said), said);
    step('the terminal reads Paid only when the payment is FINAL (A-F284)', / · final · /.test(said), said);
    const after = await ledger();
    const watch = await page.evaluate(async c => {
      try { return await walletCore('wallet_await_charge', { nonce_hex: c.nonce, amount_atomic: c.amount_atomic }); } catch { return null; }
    }, charge);
    const repoll = await ledger();
    const credit = await invoke('wallet_balance').catch(() => null);
    const fee = page.locator('#posFeeAmount');
    const feeShown = await fee.isVisible() ? await fee.innerText() : '';
    const verified = paid && merchantReceipt({ invoice: charge, watch, before, after, repoll, credit, signed, previewText, feeShown, status:said });
    step('the signed charge has its exact final credit and one merchant fee after a repeat poll', verified);
    return { address, amount, status: said, merchant_fee_verified: verified };
  },
  // ⭐ PAY-FINAL (lane speed5-tests, 2026-12-09) — the PAYEE of the `pay` check in the shipped screens: a new wallet reports its
  // address; the payment of ARGS.amount USDm shows on home (spendable), then home stops showing any amount settling or confirming
  // — FINAL as the person reads it (the core's `settling_usdm` is 0, so its `final_atomic` holds the payment; app.js renders a
  // `.bal-pending` span in #homeBalanceSub while any is settling). A payment is complete only when final (user 2026-12-02).
  async live_receive_final(page) {
    await createWallet(page);
    const navigate = walletNavigation(page);
    await navigate('receive');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    step('the receive screen shows this wallet\'s address', address.length > 40, address.slice(0, 24));
    const empty = await awaitCash(b => finalCash(b, 0));
    step('the receiving wallet starts with a verified zero balance', empty);
    if (!empty) return { address, credit_verified: false };
    emit({ address });
    await navigate('wallet');
    const amount=Number(ARGS.amount), want=Math.round(amount*1e8);
    const deadline=Date.now()+(ARGS.wait_ms || 600000);
    const remaining=()=>Math.max(1,deadline-Date.now());
    // Observe the real balance from the start of the wait. A DOM poll alone
    // does not read the wallet. Waiting for the final render before the first
    // independent read can lose the pre-depth answer. Keep both screen checks.
    const home = final => awaitCash(async b => b.balance_verified === true &&
      b.verdict === 'verified' && b.atomic === want && (!final || finalCash(b,want)) &&
      await page.evaluate(cashHomeMatches,{want,final}), remaining());
    const credited = Number.isSafeInteger(want) && want>0 && want/1e8===amount && await home(false);
    step('the payment shows on home, spendable', credited, await page.textContent('#homeBalance'));
    if (!credited) return { address, credit_verified:false };
    const t0 = Date.now();
    const fin=await home(true);
    step('the payment reads FINAL on home (nothing settling)', fin, `${Math.round((Date.now() - t0) / 1000)} s after it showed: ` + oneLine(await page.textContent('#homeBalanceSub')));
    const confirmed=b=>finalCash(b,want) && b.usdm===amount && b.pending_usdm===0 &&
      b.settling_usdm===0 && b.pending_change_usdm===0;
    const credit=fin && await awaitCash(async b=>confirmed(b) && await page.evaluate(cashHomeMatches,{want,final:true}),remaining());
    step('the receiver independently verifies the exact spendable and final credit', credit);
    if (!credit) return {address,credit_verified:false};
    const opened=await navigate('send',{timeout:remaining()}).then(()=>true,()=>false);
    const spendable=opened && await awaitCash(async b=>{
      if (!confirmed(b)) return false;
      const form=await sendForm(page);
      return Date.now()<deadline && form.to==='' && !form.max && !form.tag && form.ticker==='USDm' &&
        cashSpendableShown(form,want);
    },remaining());
    step('Send shows the exact received USDm as spendable without a payment draft',spendable);
    if (spendable) {
      const credits = ARGS.credit_amounts ?? [want];
      if (!Array.isArray(credits) || !credits.every(n=>Number.isSafeInteger(n) && n>0) ||
          credits.reduce((a,b)=>a+b,0)!==want) return {address,credit_verified:false};
      const history = await navigate('wallet',{timeout:remaining()}).then(() =>
        page.locator('[data-goto="activity"]:visible').click({timeout:remaining()})).then(() =>
        page.waitForFunction(cashHistoryMatches,credits,{timeout:remaining(),polling:250})).then(()=>true,()=>false);
      step('Activity shows every exact final unspent payment',history);
      return {address,credit_verified:history};
    }
    return { address, credit_verified: spendable };
  },
  // ⭐ R7 F2 LAYER 2, run 1 — a new wallet in the shipped UI shows its 24 words; it reports them and its address (the
  // simulator funds it) and waits until the home screen shows the credit.
  async live_fund_report(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnCreate');
    await page.waitForSelector('#screen-create:not(.hidden)');
    await page.waitForSelector('#createSeed:not(.hidden)');
    const words = await seedWords(page);
    step('the phrase shown has 24 words', words.length === 24, words.length + ' words');
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address, phrase: words.join(' ') });
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: ARGS.wait_ms || 600000, polling: 1000 }).then(() => true, () => false);
    step('the credit shows on the home screen', funded, await page.textContent('#homeBalance'));
    return { address };
  },
  // ⭐ R7 F2 LAYER 2, run 2 — a FRESH install restores ARGS.phrase: home opens in under 1 s, the same address returns, the
  // balance comes back and the history lists the credit — all read from the chain through the simulated node.
  async live_restore(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnRestore');
    await page.waitForSelector('#screen-restore:not(.hidden)');
    const t0 = Date.now();
    await page.fill('#restoreSeed', String(ARGS.phrase || ''));
    await page.click('#btnDoRestore');
    await page.waitForSelector('#screen-home:not(.hidden)');
    const restoreMs = Date.now() - t0;
    step('the 24 words open home in under 1 s', restoreMs < 1000, restoreMs + ' ms');
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    await page.click('.nav-item[data-view="wallet"]');
    const balance = await openingCredit(page, awaitCash, ARGS.opening_atomic);
    step('the balance comes back from the chain', balance, await page.textContent('#homeBalance'));
    // FIXTURE-DEFECT (2026-12-09): this step asserted the restored wallet SHOWS the funded address again. The wallet rotates its
    // receive address once a payment to it lands (`lib.rs` wallet_address / current_receive_index, discovered from the chain so a
    // restore on another device never reuses an index): the funded address was PAID, so the restored wallet correctly shows the next
    // one. The claim is what a person needs: it is the SAME wallet (the money paid to the original address is back, the step above)
    // and it never re-shows a paid address (pillar 8: privacy never rests on the user).
    const rotated = /\S{40,}/.test(address) && address !== ARGS.address;
    step('the restored wallet is the same wallet and never re-shows its paid address', balance && rotated);
    const paired = ARGS.opening_atomic !== undefined || ARGS.fee_atomic !== undefined;
    const mint = ARGS.mint_readback === true && !paired && !ARGS.to;
    const restoredMint = mint && Number.isSafeInteger(ARGS.mint_atomic) ?
      await finalMintBalance(page,ARGS.mint_atomic) : null;
    if (mint) step('the restored home balance matches the original final mint',restoredMint !== null);
    if (paired) {
      const opening = ARGS.opening_atomic;
      const ready = balance && rotated && restoreMs < 1000 && !!ARGS.address && !!ARGS.to &&
        ARGS.to !== address && ARGS.to !== ARGS.address && Number.isSafeInteger(opening) && opening > 0 &&
        Number.isSafeInteger(ARGS.fee_atomic) && ARGS.fee_atomic > 0 && Number(ARGS.amount) > 0 &&
        await awaitCash(async b => finalCash(b,opening) && await page.evaluate(cashHomeMatches,{want:opening,final:true}));
      step('the restored wallet verifies the exact final opening and independent recipient', ready);
      if (!ready) return { restore_ms:restoreMs, debits_verified:0, sent_after_restore:false };
      senderBalance = opening;
    }
    await page.click('.nav-item[data-view="activity"]');
    const credit = await page.waitForFunction(paired ? cashHistoryMatches : () => {
      const l = document.getElementById('activityList');
      return l && l.querySelectorAll('.activity-row, [data-tx], li').length > 0 && !/Open to scan/.test(l.textContent);
    }, ARGS.opening_atomic, { timeout: 120000, polling: 1000 }).then(() => true, () => false);
    step('the history lists the credit', credit);
    if (!credit) return { restore_ms:restoreMs, debits_verified:0, sent_after_restore:false };
    // ⭐ CASH-RESTORE-SPENDS (lane eco, 2026-12-07; ecosystem/features.tsv cash:restore "a seed restored on another device finds every
    // note at once and spends immediately (A-F201: no slot wait)"): the flow above proved the restored install FINDS the money; nothing
    // proved it can SPEND it. The restored install's FIRST send, from the Send screen, goes to the payee net/ui_flow.py made on node 1
    // (ARGS.to); the step passes on broadcast inside the core's own send bound (900 s, `harness::send`) and names the seconds it took
    // (a fresh wallet's send measured 105 s on 12-07 08:20; A-F201's slot wait was 1-24 h, so the bound tells the two apart).
    // The separate bridge test reads the minted credit only. A payment
    // journey without a recipient must fail before any submission.
    if (!ARGS.to) {
      if (mint) return { address, restore_ms:restoreMs, mint_atomic:restoredMint };
      step('the restored install has a payment recipient', false);
      return { restore_ms:restoreMs, debits_verified:0, sent_after_restore:false };
    }
    await page.click('.nav-item[data-view="send"]');
    await page.fill('#sendTo', String(ARGS.to));
    await page.fill('#sendAmount', String(ARGS.amount || ''));
    const reviewed = await confirmPayment(page, false);
    step('the restored install\'s first Send opens one confirmation naming the dollars', reviewed);
    if (!reviewed) return { address, restore_ms:restoreMs, sent_after_restore:false };
    const tSend = Date.now();
    const sent = await broadcastAfter(page);
    const sendS = Math.round((Date.now() - tSend) / 1000);
    step('the restored install\'s first payment is broadcast with no slot wait', sent, `${sendS} s after Send: ` + oneLine(await page.textContent('#sendStatus')));
    let conflict_verified = false;
    const conflict = ARGS.independent_installs === true ? () => { conflict_verified = true; } : null;
    const debited = paired && sent && await confirmDebit(page, 0, Number(ARGS.amount), null, conflict);
    if (paired) step('the restored sender verifies the debit, fee and final spendable change', debited);
    return { address, restore_ms: restoreMs, sent_after_restore: sent, send_s: sendS,
      debits_verified:debited ? 1 : 0, conflict_verified };
  },
  // ⭐ R7 F6 LAYER 2 — CASH OUT TO BITCOIN FROM THE SHIPPED WALLET (live, against a simulated node priced by its validators):
  // a funded wallet opens Cash out; the privacy delay is on by default (Auto-OPSEC: each piece in a random batch within 24
  // hours); the quote and the one dollar confirmation say so; Cancel sends nothing; with Auto-OPSEC off the quote and the
  // dialog say "next batch, less private"; back on, confirming stages the pieces (§19.4) and the screen shows the plan's
  // honest progress (parts set aside of total, hours left). The simulator then asserts the PEER holds every staged note.
  // ⭐ §BR-4 (R7 F8) — with no price on the chain the Borrow page says so and opens no dialog.
  async borrow_no_price(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="borrow"]');
    const said = await page.waitForFunction(() => /not available yet/.test((document.getElementById('borrowStatus') || {}).textContent || ''), null, { timeout: 30000 })
      .then(() => true, () => false);
    step('with no price the Borrow page says borrowing is not available yet', said, oneLine(await page.textContent('#borrowStatus')));
    await page.click('#btnBorrow');
    await pause(300);
    step('Borrow with nothing to choose opens no dialog and sends nothing', !(await page.$('[role="dialog"]')) && !valueInvokes.some((v) => v.cmd === 'wallet_borrow_open'));
    return {};
  },
  // ⭐⭐ §BR-4 (R7 F8, A4) LIVE — borrow 10 USDm against Bitcoin from the shipped wallet, then repay it: the options are priced in
  // dollars, the confirmation names the liquidation price and that the Bitcoin is not returned if it is liquidated, Cancel
  // sends nothing; the deposit address appears (the simulator funds it); the loan shows as minted with its distance to
  // liquidation; Repay names the debt and the Bitcoin returned, and confirming relays the close.
  async live_borrow(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    emit({ address: (await page.textContent('#homeAddress')).trim() });
    await page.click('.nav-item[data-view="borrow"]');
    const priced = await page.waitForFunction(() => (document.getElementById('borrowSize') || {}).options && document.getElementById('borrowSize').options.length > 0, null, { timeout: ARGS.quote_ms || 600000, polling: 1000 })
      .then(() => true, () => false);
    step('the Borrow page offers sizes and safety bands priced in dollars', priced && /\$\s?\d/.test(await page.textContent('#borrowBand')), oneLine(await page.textContent('#borrowBand')));
    if (!priced) return {};
    // the size a person taps: the page's chips (#borrowSizes .bw-size); #borrowSize is the hidden mirror it keeps (MEASURED 12-11,
    // ecosystem run of 32674985b: selectOption on the hidden select timed out at 15 s, "the flow ran to its end" FAIL)
    await page.click('#borrowSizes .bw-size[data-l="0"]');
    await pause(200);
    let opened = await dialogAfter(page, '#btnBorrow');
    let text = await dialogText(page);
    step('Borrow opens one confirmation in dollars naming the liquidation price and that the Bitcoin is not returned if liquidated',
      opened && /\$\s?\d/.test(text) && /Liquidation price/.test(text) && /do not get it back/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    const cancelled = !borrowOpens.length && !valueInvokes.some((v) => v.cmd === 'wallet_borrow_open');
    step('Cancel sends nothing', cancelled);
    if (!cancelled) return {};
    const band = Number(await page.inputValue('#borrowBand'));
    const shown = await dialogAfter(page, '#btnBorrow');
    const terms = shown && /do not get it back/.test(await dialogText(page)) &&
      borrowOpening(loanOffers,band,await page.$eval('[role="dialog"]',confirmationView));
    step('the exact collateral, included sweep, principal, interest and wallet fee match the offer',!!terms);
    if (shown) await answerDialog(page,!!terms);
    if (!terms) return {};
    const instruction = await page.waitForFunction(borrowDeposit, null, { timeout: 120000, polling: 500 })
      .then(handle => handle.jsonValue(), () => null);
    const matched = borrowInstruction(borrowOpens,terms,instruction);
    step('confirming shows the deposit address and the exact Bitcoin to send', matched,
      matched ? 'The reviewed deposit matches the receipt and Copy.' : 'No matching visible Bitcoin instruction.');
    if (!matched) return {};
    const openedLoan = borrowOpens[0].reply;
    emit(instruction);
    const minted = await page.waitForFunction(() => /minted/.test((document.getElementById('borrowPositions') || {}).textContent || ''), null, { timeout: ARGS.wait_ms || 1800000, polling: 2000 })
      .then(() => true, () => false);
    step('the loan shows as open, with what it owes and how far Bitcoin is from its liquidation price', minted && /owes/.test(await page.textContent('#borrowPositions')) && /above it/.test(await page.textContent('#borrowPositions')),
      oneLine(await page.textContent('#borrowPositions')));
    if (!minted) return {};
    // the repayment needs one note covering the debt and the fee: the simulator's faucet credit is that note
    await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 11, null, { timeout: ARGS.wait_ms || 1800000, polling: 2000 }).catch(() => {});
    await page.fill('.borrow-payout', String(ARGS.payout || ''));
    opened = await dialogAfter(page, '.borrow-repay');
    text = await dialogText(page);
    const loan = loanSnapshot, view = opened && await page.$eval('[role="dialog"]',confirmationView).catch(()=>null);
    const reviewed = opened && !borrowCloses.length && /cannot be recovered/.test(text) &&
      borrowReview(openedLoan,loan,ARGS.payout,view);
    step('Repay opens one confirmation naming the debt in dollars, the Bitcoin returned and the address warning',
      reviewed);
    if (opened) await answerDialog(page, reviewed);
    if (!reviewed) return {};
    const status = await page.waitForFunction(borrowStatus, loan.positions[0].swap_id,
      {timeout:ARGS.wait_ms || 1800000,polling:100}).then(h=>h.jsonValue(),()=>null);
    step('the reviewed repayment is relayed with the exact fee and change, pending finality',
      borrowSubmitted(borrowCloses,loan.positions[0],ARGS.payout,status));
    return {};
  },
  async live_cash_out(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    emit({ address: (await page.textContent('#homeAddress')).trim() });
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: ARGS.wait_ms || 600000, polling: 1000 }).then(() => true, () => false);
    step('the credit shows on the home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return {};
    await page.click('.nav-item[data-view="buy"]');
    await page.click('#buyModeSeg [data-mode="sell"]');
    await page.waitForSelector('#sellForm:not(.hidden)');
    step('the privacy delay is on by default', /on/.test(await page.textContent('#sellOpsecState')) && /random batch within 24 hours/.test(await page.textContent('#sellOpsecHint')), oneLine(await page.textContent('#sellOpsecHint')));
    const quoteSays = async (re) => page.waitForFunction((src) => new RegExp(src).test((document.getElementById('sellReceiveCalc') || {}).textContent || ''), re.source, { timeout: ARGS.quote_ms || 120000, polling: 500 })
      .then(() => true, () => false);
    // ⛔ A-F241 (lane eco, 2026-12-06), the attack: an outside address that is no Bitcoin address (the text "None", which the wallet
    // once staged every piece to behind a claim the node refuses for ever) is refused on the page — the quote says so, Cash out opens
    // no confirmation, the reason shows, and the core is never asked to cash out
    await page.click('#sellDestSeg [data-dest="outside"]');
    await page.waitForSelector('#sellPayoutAddr:not(.hidden)');
    await page.fill('#sellPayoutAddr', 'None');
    await page.fill('#sellAmount', String(ARGS.amount || ''));
    const badQuoted = await quoteSays(/not a Bitcoin address/);
    const badOpened = await dialogAfter(page, '#btnSellUsdm');
    if (badOpened) await answerDialog(page, false);
    const badShown = await page.waitForFunction(() => /not a Bitcoin address/.test((document.getElementById('sellRows') || {}).textContent || ''), null, { timeout: 30000, polling: 500 })
      .then(() => true, () => false);
    step('⛔ A-F241: an outside address that is no Bitcoin address is refused before anything is set aside', badQuoted && !badOpened && badShown && !valueInvokes.some((v) => v.cmd === 'wallet_cash_out'),
      oneLine(await page.textContent('#sellReceiveCalc')) + ' | ' + oneLine((await page.textContent('#sellRows').catch(() => '')) || ''));
    await page.fill('#sellPayoutAddr', '');
    await page.click('#sellDestSeg [data-dest="vault"]');
    await page.fill('#sellAmount', '');
    await page.fill('#sellAmount', String(ARGS.amount || ''));
    const priced = await quoteSays(/piece[\s\S]*random batches/);
    step('the quote names the pieces and the random batches before anything is asked', priced, oneLine(await page.textContent('#sellReceiveCalc')));
    let opened = await dialogAfter(page, '#btnSellUsdm');
    let text = await dialogText(page);
    step('Cash out opens one confirmation in dollars naming the random batches within 24 hours', opened && /\$\s?\d/.test(text) && /random batch within 24 hours/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel sends nothing', !valueInvokes.some((v) => v.cmd === 'wallet_cash_out'));
    await dialogAfter(page, '#sellOpsecToggle');
    text = await dialogText(page);
    step('turning Auto-OPSEC off warns that it will not be private', /NOT be private/.test(text), oneLine(text));
    await answerDialog(page, true);
    await page.waitForFunction(() => /off/.test(document.getElementById('sellOpsecState').textContent));
    await page.fill('#sellAmount', '');
    await page.fill('#sellAmount', String(ARGS.amount || ''));
    step('with it off the quote says next batch, less private', await quoteSays(/next batch \(less private\)/), oneLine(await page.textContent('#sellReceiveCalc')));
    opened = await dialogAfter(page, '#btnSellUsdm');
    text = await dialogText(page);
    step('and the confirmation warns the timing can be matched', opened && /Fast is on/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    await page.click('#sellOpsecToggle');
    await page.waitForFunction(() => /on/.test(document.getElementById('sellOpsecState').textContent));
    await page.fill('#sellAmount', '');
    await page.fill('#sellAmount', String(ARGS.amount || ''));
    await quoteSays(/random batches/);
    await dialogAfter(page, '#btnSellUsdm');
    await answerDialog(page, true);
    // at least one piece really staged (§19.4: "0 of 3 pieces set aside" would mean every piece failed)
    const burned = await page.waitForFunction(() => /[1-9]\d* of \d+ pieces set aside/.test((document.getElementById('sellRows') || {}).textContent || ''), null, { timeout: ARGS.burn_ms || 600000, polling: 1000 })
      .then(() => true, () => false);
    step('confirming stages the pieces for their private claims', burned, oneLine(await page.textContent('#sellRows')));
    const progress = await page.waitForFunction(() => /parts set aside.*Payout unverified/.test((document.getElementById('cashOutPlans') || {}).textContent || '') && /h left/.test((document.getElementById('cashOutPlans') || {}).textContent || ''),
      null, { timeout: 60000, polling: 1000 }).then(() => true, () => false);
    const plans = oneLine(await page.textContent('#cashOutPlans'));
    step('the plan shows honest progress: parts set aside of total and the hours left', progress, plans);
    step('no piece of the cash-out failed', !/⚠/.test(plans), plans);
    return {};
  },
  // ⭐ R7 F4 LAYER 2 — ADD MONEY WITH BITCOIN, PRIVATELY, FROM THE SHIPPED WALLET (live, against a simulated node and simulated
  // Bitcoin): Auto-OPSEC on by default sends a Bitcoin deposit through the entry mix; the one confirmation names the dollars,
  // the Bitcoin network fees and the minutes; Cancel starts nothing; confirming shows ONE vault address to send to; the
  // simulator funds it on Bitcoin (other people mix beside it); the screen reports the rounds honestly; the USDm arrives on the
  // home screen. The simulator then asserts the PEER serves the balance to a fresh restore of the same words.
  // ⭐⭐ BTC EXIT (wallet_redeem_swap + wallet_reclaim_deposit; user 2026-11-29 "the real ecosystem testnet gate that doesnt miss any
  // wallet features"). On a rig with a real regtest Bitcoin Core and bonded custody (ui_live_btc_exit.py): Auto-OPSEC is turned OFF
  // through its own warning (a direct deposit has the §BR-2 refund leaf); a direct Bitcoin deposit mints USDm; the minted swap is
  // REDEEMED from its card to a Core address and the rig asserts Core received the payout. Then a second deposit is made, one
  // custodian goes dark (nothing can sweep or mint), Core mines a week of blocks, and the person RECLAIMS the deposit from the card:
  // the refund transaction is Bitcoin's own fact (the rig reads it confirmed). Every wait reads what the page shows.
  // ⭐⭐ MINT-CLAIM (A-F216, lane o1, 2026-12-03): a seed that never held money on this chain is RESTORED as a fresh install
  // (ARGS.phrase) and buys USDm with Bitcoin from the shipped Buy screen. Before MINT-CLAIM the mint never came: the restored install
  // could not claim its device slot with no note, and the mint's note needed one. Auto-OPSEC is turned off through its warning (a
  // direct deposit, as live_btc_exit); the rig's Core pays exactly what the card asks; the card must read ✓ Minted and the home
  // balance must match the exact mint and be FINAL. The rig also checks a seed-only restore on the other node.
  async live_restore_empty_mint(page) {
    const W = ARGS.wait_ms || 900000;
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnRestore');
    await page.waitForSelector('#screen-restore:not(.hidden)');
    await page.fill('#restoreSeed', String(ARGS.phrase || ''));
    await page.click('#btnDoRestore');
    const home = await page.waitForSelector('#screen-home:not(.hidden)', { timeout: 60000 }).then(() => true, () => false);
    step('the empty seed restores as a fresh install', home);
    if (!home) return {};
    await page.click('.nav-item[data-view="settings"]');
    await page.waitForSelector('#settingsOpsecToggle');
    const offAsked = await dialogAfter(page, '#settingsOpsecToggle');
    const offText = await dialogText(page);
    step('turning Auto-OPSEC off asks once, naming what is lost', offAsked && /NOT be private/.test(offText), oneLine(offText));
    await answerDialog(page, true);
    await page.click('.nav-item[data-view="buy"]');
    await page.waitForSelector('#buyForm:not(.hidden)');
    await page.click('#buyAssetSeg [data-asset="BTC"]');
    await page.fill('#buyAmount', String(ARGS.usd || 20));
    const opened = await dialogAfter(page, '#btnBuyQuote');
    const text = await dialogText(page);
    const cardText = opened ? '' : ' | no dialog; the card reads: ' + oneLine(await page.textContent('#buyRows').catch(() => '(no #buyRows)')).slice(0, 240);
    step('Buy USDm with Bitcoin opens one confirmation in dollars', opened && /\$\s?\d/.test(text), oneLine(text) + cardText);
    if (!opened) return {};
    await answerDialog(page, true);
    const shown = await page.waitForFunction(() => /\S{20,}/.test(((document.getElementById('buyDepAddr') || {}).textContent) || ''), null, { timeout: 180000, polling: 500 }).then(() => true, () => false);
    const addr = shown ? (await page.textContent('#buyDepAddr')).trim() : '';
    const amount = shown ? await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('#buyRows .settings-row .settings-v')).map((e) => e.textContent || '');
      const m = rows.map((t) => t.match(/^([0-9.]+) BTC — send exactly/)).find(Boolean);
      return m ? m[1] : '';
    }) : '';
    step('confirming shows the reserve deposit address and the exact Bitcoin to send', shown && addr.length > 20 && Number(amount) > 0, addr.slice(0, 16) + ' · ' + amount + ' BTC');
    const order = shown && addr.length > 20 && await restoredOrder(page,invoke,text,'BTC',amount,addr);
    step('the saved deposit matches the reviewed Bitcoin amount and wallet fee',!!order);
    if (!order) return {};
    emit({ btc_deposit: addr, btc_amount: amount });
    const minted = await page.waitForFunction(() => /✓ Minted/.test((document.getElementById('buyRows') || {}).textContent || ''), null, { timeout: W, polling: 2000 }).then(() => true, () => false);
    step('the restored install\'s deposit mints: the card reads ✓ Minted', minted, oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240));
    if (!minted) return {};
    const funded = await restoredMintVisible(page,invoke,order,W);
    step('the USDm shows on the restored install\'s home screen', funded, await page.textContent('#homeBalance'));
    return {};
  },
  // ⭐ EVERY COIN (user 2026-12-07: "the milestones MUST include all of our supported assets … dont cut corners by just including btc and
  // xmr"): MINT-CLAIM WITH MONERO — the realfunds task "buy USDm with XMR from a freshly restored install". A seed that never held money
  // on this chain is restored as a fresh install (ARGS.phrase) and buys USDm with Monero from the shipped Buy screen. Auto-OPSEC stays on
  // (its default): a Monero deposit goes to a reserve subaddress either way, and its confirmation must say a deposit that never mints
  // comes back to the person's own Monero (A-F244). monerod's miner pays exactly what the card asks (ui_flow.py's `xmr_deposit`); the card must read ✓ Minted and the home
  // balance must rise above zero. The rig then asserts a seed-only restore on the OTHER node holds the USDm
  // (net/ui_live_restore_empty_mint_xmr.py). Every step name is a literal of its own (the board reads step('…') literals).
  async live_restore_empty_mint_xmr(page) {
    const W = ARGS.wait_ms || 1800000;
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnRestore');
    await page.waitForSelector('#screen-restore:not(.hidden)');
    await page.fill('#restoreSeed', String(ARGS.phrase || ''));
    await page.click('#btnDoRestore');
    const home = await page.waitForSelector('#screen-home:not(.hidden)', { timeout: 60000 }).then(() => true, () => false);
    step('the empty seed restores as a fresh install that buys with Monero', home);
    if (!home) return {};
    // a Monero deposit is private by Monero itself (its row's DepositOpsec::OwnChainShielded: a one-time reserve address on a chain
    // that hides amounts and owners); the person keeps Auto-OPSEC on, the default, as Settings shows
    await page.click('.nav-item[data-view="settings"]');
    const opsecOn = await page.waitForFunction(() => ((document.getElementById('settingsOpsecState') || {}).textContent || '').trim() === 'on', null, { timeout: 30000, polling: 500 })
      .then(() => true, () => false);
    step('Auto-OPSEC stays on, the default, for the restored install\'s Monero deposit', opsecOn, oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    await page.click('.nav-item[data-view="buy"]');
    await page.waitForSelector('#buyForm:not(.hidden)');
    await page.click('#buyAssetSeg [data-asset="XMR"]');
    await page.fill('#buyAmount', String(ARGS.usd || 20));
    const opened = await dialogAfter(page, '#btnBuyQuote');
    const text = await dialogText(page);
    const cardText = opened ? '' : ' | no dialog; the card reads: ' + oneLine(await page.textContent('#buyRows').catch(() => '(no #buyRows)')).slice(0, 240);
    // A-F244: a Monero deposit that never mints is taken back to the person's own Monero (the confirmation's words since f6a1ff7cd)
    step('the restored install\'s Buy USDm with Monero opens one confirmation in dollars that says a deposit that never mints comes back to the person\'s own Monero',
      opened && /\$\s?\d/.test(text) && /take it back to your own Monero/.test(text), oneLine(text) + cardText);
    if (!opened) return {};
    await answerDialog(page, true);
    const shown = await page.waitForFunction(() => /\S{20,}/.test(((document.getElementById('buyDepAddr') || {}).textContent) || ''), null, { timeout: 180000, polling: 500 }).then(() => true, () => false);
    const addr = shown ? (await page.textContent('#buyDepAddr')).trim() : '';
    const amount = shown ? await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('#buyRows .settings-row .settings-v')).map((e) => e.textContent || '');
      const m = rows.map((t) => t.match(/^([0-9.]+) XMR — send exactly/)).find(Boolean);
      return m ? m[1] : '';
    }) : '';
    const cardNow = shown ? '' : ' | the card reads: ' + oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240);
    step('confirming shows the restored install a reserve Monero deposit address and the exact Monero to send', shown && addr.length > 20 && Number(amount) > 0,
      addr.slice(0, 16) + ' · ' + amount + ' XMR' + cardNow);
    const order = shown && addr.length > 20 && await restoredOrder(page,invoke,text,'XMR',amount,addr);
    step('the saved deposit matches the reviewed Monero amount and wallet fee',!!order);
    if (!order) return {};
    emit({ xmr_deposit: addr, xmr_amount: amount });
    const minted = await page.waitForFunction(() => /✓ Minted/.test((document.getElementById('buyRows') || {}).textContent || ''), null, { timeout: W, polling: 2000 }).then(() => true, () => false);
    step('the restored install\'s Monero deposit mints: the card reads ✓ Minted', minted, oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240));
    if (!minted) return {};
    const funded = await restoredMintVisible(page,invoke,order,W);
    step('the USDm the Monero bought shows on the restored install\'s home screen', funded, await page.textContent('#homeBalance'));
    return {};
  },
  async live_btc_exit(page) {
    const W = ARGS.wait_ms || 900000;
    await createWallet(page);
    // 1. Auto-OPSEC off, through its warning
    await page.click('.nav-item[data-view="settings"]');
    await page.waitForSelector('#settingsOpsecToggle');
    const offAsked = await dialogAfter(page, '#settingsOpsecToggle');
    const offText = await dialogText(page);
    step('turning Auto-OPSEC off asks once, naming what is lost', offAsked && /NOT be private/.test(offText), oneLine(offText));
    await answerDialog(page, true);
    const off = await page.waitForFunction(() => /off/.test((document.getElementById('settingsOpsecState') || {}).textContent || ''), null, { timeout: 30000 }).then(() => true, () => false);
    step('Settings shows Auto-OPSEC off', off, oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    const depositLine = async () => page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('#buyRows .settings-row .settings-v')).map((e) => e.textContent || '');
      const m = rows.map((t) => t.match(/^([0-9.]+) BTC — send exactly/)).find(Boolean);
      return m ? m[1] : '';
    });
    const deposit = async (usd) => {
      await page.click('.nav-item[data-view="buy"]');
      await page.waitForSelector('#buyForm:not(.hidden)');
      await page.click('#buyAssetSeg [data-asset="BTC"]');
      await page.fill('#buyAmount', String(usd));
      const opened = await dialogAfter(page, '#btnBuyQuote');
      const text = await dialogText(page);
      // ⛔ BUY-SEEN (lane o1, 2026-12-01): with no dialog, what the card says is recorded. MEASURED why (run 26, a25044885): the step
      // failed with an empty detail — the page fetched the price and then called no buy command, so `doBuyQuote` most likely wrote its
      // own "Swap unavailable: …" into #buyRows (its only branch that opens no dialog), which this step never read.
      const cardText = opened ? '' : ' | no dialog; the card reads: ' + oneLine(await page.textContent('#buyRows').catch(() => '(no #buyRows)')).slice(0, 240);
      step('Buy USDm with Bitcoin opens one confirmation in dollars that says Auto-OPSEC is off', opened && /\$\s?\d/.test(text) && /Auto-OPSEC is off/.test(text), oneLine(text) + cardText);
      await answerDialog(page, true);
      const shown = await page.waitForFunction(() => /\S{20,}/.test(((document.getElementById('buyDepAddr') || {}).textContent) || ''), null, { timeout: 180000, polling: 500 }).then(() => true, () => false);
      const addr = shown ? (await page.textContent('#buyDepAddr')).trim() : '';
      const amount = shown ? await depositLine() : '';
      const swapId = shown ? ((await page.textContent('#buyRows .swap-idbar b').catch(() => '')) || '').trim() : '';
      step('confirming shows the reserve deposit address and the exact Bitcoin to send', shown && addr.length > 20 && Number(amount) > 0, addr.slice(0, 16) + ' · ' + amount + ' BTC · swap ' + swapId);
      return { addr, amount, swapId };
    };
    // 2. a direct deposit mints USDm
    const d1 = await deposit(ARGS.usd || 40);
    if (!d1.addr) return {};
    emit({ btc_deposit: d1.addr, btc_amount: d1.amount });
    const minted = await page.waitForFunction(() => /✓ Minted/.test((document.getElementById('buyRows') || {}).textContent || ''), null, { timeout: W, polling: 2000 }).then(() => true, () => false);
    step('the deposit mints: the card reads ✓ Minted', minted, oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 200));
    if (!minted) return {};
    // 3. redeem it from the card to a Bitcoin address of the person's own
    // lane o1 2026-12-01: what the page holds when the field is not visible is MEASURED, never guessed. MEASURED why (run 25,
    // f7330aeee): the card read "✓ Minted" (the only branch that renders #redeemTo, app.js renderSwapCard) and the wait for the
    // field timed out at 30 s with no word of whether it existed, its size, or which view was open.
    const redeemField = await page.waitForSelector('#redeemTo', { timeout: 30000 }).then(() => true, () => false);
    if (!redeemField) {
      const seen = await page.evaluate(() => {
        const f = document.getElementById('redeemTo');
        const r = f ? f.getBoundingClientRect() : null;
        const cs = f ? getComputedStyle(f) : null;
        const rows = document.getElementById('buyRows');
        const view = (document.querySelector('.nav-item.active') || {}).dataset;
        return {
          exists: !!f,
          box: r ? [Math.round(r.width), Math.round(r.height)] : null,
          display: cs ? cs.display : null,
          visibility: cs ? cs.visibility : null,
          hidden_ancestor: f ? !!f.closest('.hidden, [hidden]') : null,
          active_view: view ? view.view : null,
          rows_head: rows ? (rows.textContent || '').replace(/\s+/g, ' ').slice(0, 300) : null,
        };
      }).catch((e) => ({ error: String(e) }));
      step('the minted card shows the redeem field', false, JSON.stringify(seen));
      return {};
    }
    // ⭐ lane eco 2026-12-07: the step is recorded when it passes too. It was written only on its failure, so the board judged it by
    // the last run that failed it (12-03, 5daae00bd) for ever, whatever later runs reached (lap12_e reached the redeem past it).
    step('the minted card shows the redeem field', true, 'the field is on the card');
    await page.fill('#redeemTo', String(ARGS.redeem_to || ''));
    const rOpened = await dialogAfter(page, '#btnRedeemSwap', 60000);
    const rText = await dialogText(page);
    step('Redeem opens one confirmation naming the USDm burned in dollars and the address paid', rOpened && /You burn/.test(rText) && /\$\s?\d/.test(rText) && rText.includes(String(ARGS.redeem_to || '').slice(0, 12)), oneLine(rText));
    await answerDialog(page, true);
    // ⭐ A-F246 (lane eco, 2026-12-07; docs/BTC-EXIT-REDEEM-DEEP-AUDIT-20261207.md): the redeem answers at once and the card follows
    // its parts (`data-st` on each `.cashout-piece`: pending → staged → claimed → redeemed); "✓ Redeemed" shows only once the chain
    // burned every part. Each stage is its own step, so a run shows how far the money got. The wait ends at a part the card shows
    // failed, or when no part moved for 15 min (a stall is certain), never at a fixed clock: on the measured rig a fresh note
    // waited 242 s for its span alone (cov8, lap12_e), and the old 300 s bound ended the run while the redeem was still moving.
    const rows = () => page.evaluate(() => {
      const el = document.getElementById('buyRows');
      return { text: (el && el.textContent) || '', parts: [...document.querySelectorAll('#buyRows .cashout-piece')].map((p) => p.dataset.st || '') };
    }).catch(() => ({ text: '', parts: [] }));
    const begun = await page.waitForFunction(() => /Redeeming|✓ Redeemed/.test((document.getElementById('buyRows') || {}).textContent || ''), null, { timeout: 30000, polling: 500 }).then(() => true, () => false);
    // the redeem's own answer is the card's #redeemMsg (the command's error, or "Redeeming"): named first, since the card's opening
    // 300 characters are the mint summary and hid it (12-09: a red read only "✓ Minted — …")
    const redeemSaid = await page.evaluate(() => ((document.getElementById('redeemMsg') || {}).textContent || '').trim()).catch(() => '');
    step('the redeem answers at once: the card shows its parts while the USDm is set aside', begun, (redeemSaid ? 'redeemMsg: ' + oneLine(redeemSaid).slice(0, 300) + ' | ' : '') + oneLine((await rows()).text).slice(0, 300));
    if (!begun) return {};
    const RANK = { pending: 0, staged: 1, claimed: 2, redeemed: 3 };
    let reached = 0, sig = '', moved = Date.now(), outcome = 'stalled', last = { text: '', parts: [] };
    for (;;) {
      last = await rows();
      if (/✓ Redeemed/.test(last.text)) { outcome = 'redeemed'; reached = 3; break; }
      if (last.parts.some((s) => s.startsWith('failed'))) { outcome = 'failed: ' + last.parts.join(','); break; }
      if (last.parts.length) reached = Math.max(reached, Math.min(...last.parts.map((s) => RANK[s] ?? 0)));
      const now = last.parts.join(',');
      if (now !== sig) { sig = now; moved = Date.now(); }
      if (Date.now() - moved > 900000) { outcome = 'stalled 15 min at ' + now; break; }
      await pause(2000);
    }
    const parts = oneLine(last.text).slice(0, 300);
    step('every part of the redeem is set aside for its burn', reached >= 1, parts);
    step('every part\'s private claim is sent to the custody set', reached >= 2, parts);
    const redeemed = outcome === 'redeemed';
    step('the swap is redeemed: its USDm burned and the payout on its way', redeemed, redeemed ? parts : outcome + ' · ' + parts);
    if (!redeemed) return {};
    emit({ redeemed: true }); // the rig waits for Bitcoin Core to hold the payout
    // a caller proving only the mint and the redeem (churn-dead: a custodian already gone for good) ends here
    if (ARGS.stop_after_redeem) return { redeem_to: ARGS.redeem_to };
    // 4. a second deposit; one custodian goes dark; a week of Bitcoin blocks; the person reclaims it
    const d2 = await deposit(ARGS.usd2 || 25);
    if (!d2.addr) return {};
    emit({ btc_deposit: d2.addr, btc_amount: d2.amount, custodian_dark: true });
    const reclaimBtn = await page.waitForSelector('#btnReclaimDeposit', { timeout: 120000 }).then(() => true, () => false);
    step('an unminted Bitcoin deposit offers Reclaim my Bitcoin', reclaimBtn);
    if (!reclaimBtn) return {};
    // the refund leaf opens 1,008 Bitcoin blocks after the deposit; the rig mines them, and the quote says how many remain until then
    let said = '';
    let opened = false;
    for (const t = Date.now(); Date.now() - t < W; await pause(10000)) {
      opened = await dialogAfter(page, '#btnReclaimDeposit', 20000);
      if (opened) break;
      said = oneLine(await page.textContent('#reclaimMsg').catch(() => ''));
      if (!/opens in/.test(said)) break;
    }
    const rcText = opened ? await dialogText(page) : '';
    const reviewed = opened && rcText.includes(d2.swapId) && /You get back/.test(rcText) &&
      /Bitcoin network fee\s*\$\s?\d/.test(rcText) && /You get back\s*\$\s?\d/.test(rcText);
    step('Reclaim names the selected Bitcoin refund and fee in dollars after the week', reviewed);
    if (!reviewed) return {};
    await answerDialog(page, true);
    const back = await page.waitForFunction(() => /refund (submitted|unverified)/i.test(
      document.getElementById('buyRows')?.innerText || ''), null, {timeout:Math.min(W,STEP_TIMEOUT_MS),polling:100}).then(() => true, () => false);
    const hist = await invoke('wallet_swap_history');
    const matched = back && refundRecorded(refundRequests, hist?.swaps, d2.swapId, 'BTC', true);
    step('The Bitcoin refund submission and history agree on the order, amount, fee and transaction', matched);
    if (!matched) return {};
    const txid = refundRequests.at(-1).reply.txid;
    emit({ reclaim_txid:txid });
    return { redeem_to: ARGS.redeem_to, reclaim_txid: txid };
  },
  // ⭐ G10 (wallet_pot_buy; user 2026-11-29 "the real ecosystem testnet gate that doesnt miss any wallet features") — BUY SAT FROM THE
  // REPAYMENT POT on the Earn page, on a rig where a custody theft was slashed (ui_live_pot_buy.py): the pot card shows the SAT and
  // its floor price, Buy SAT opens one dollar confirmation (the USDm paid is retired), the purchase goes to custody, and the SAT arrives.
  async live_pot_buy(page) {
    const W = ARGS.wait_ms || 15000;
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    emit({ address: (await page.textContent('#homeAddress')).trim() });
    await page.click('.nav-item[data-view="wallet"]');
    const opening = 3000000000;
    const funded = await page.waitForFunction(cashHomeMatches,{want:opening,final:true},
      {timeout:W,polling:100}).then(()=>true,()=>false) &&
      await awaitCash(b => finalCash(b, opening),W);
    step('the home screen and final balance agree on 30 USDm', funded);
    if (!funded) return {};
    await page.click('.nav-item[data-view="earn"]');
    const potShown = await page.waitForFunction(() => { const c = document.getElementById('potCard'); return c && !c.classList.contains('hidden') && /Pot: [0-9]/.test((document.getElementById('potAvail') || {}).textContent || ''); },
      null, { timeout: W }).then(() => true, () => false);
    const offer = potShown && await page.locator('#potAvail').isVisible() ? (await page.innerText('#potAvail')).trim() : '';
    step('after the theft the Earn page shows the repayment pot with its SAT and floor price', !!offer, oneLine(offer));
    if (!offer) return {};
    const satHeld = async () => {
      await page.click('#earnCoinSeg [data-coin="BTC"]');
      await page.click('#earnSideSeg [data-side="both"]');
      const display = await page.waitForFunction(() => {
        const held = document.getElementById('earnHeld');
        return held?.getClientRects().length && held.innerText.includes('SAT') && held.innerText.trim();
      }, null, { timeout: W, polling:100 }).then(h => h.jsonValue(), () => '');
      return potHeld(display);
    };
    const sat0 = await satHeld();
    step('The new buyer starts with zero available SAT', sat0 === 0n);
    if (sat0 !== 0n) return {};
    const amount = String(ARGS.pot_usdm || 5);
    await page.fill('#potAmount', amount);
    const opened = await dialogAfter(page, '#btnPotBuy', W);
    const text = opened ? await page.locator('[role="dialog"]').first().evaluate(potConfirmation) : '';
    const reviewed = opened && potReview(potRequests, amount, text, false, '', offer) &&
      potRequests[0].reply.input_atomic === String(opening);
    step('Buy SAT shows one confirmation for the funding note, USDm retired, SAT at the floor, fee and change', reviewed && /repayment pot/.test(text) && /\$\s?\d/.test(text) && /retired/.test(text));
    if (opened && !text) await page.keyboard.press('Escape');
    else if (opened) await answerDialog(page, reviewed);
    if (!reviewed) return {};
    const status = await page.waitForFunction(() => {
      const el = document.getElementById('potStatus');
      if (el?.classList.contains('err')) return 'failed';
      return el?.getClientRects().length && /confirmation pending|· final\./.test(el.innerText) && el.innerText.trim();
    }, null, { timeout: W, polling: 100 }).then(h => h.jsonValue(), () => 'failed');
    const sent = potReview(potRequests, amount, text, true, status, offer) &&
      await page.isVisible('#potTerms') && potTermsShown(potRequests[1].reply,await page.innerText('#potTerms')) &&
      await page.inputValue('#potAmount')==='';
    step('the approved purchase, fee and change remain visible with no repeat draft', sent);
    step('the purchase is sent to custody', sent);
    if (!sent) return {};
    emit({ pot_bought: true });
    const receipt = potRequests[1].reply;
    const {sat_cm, sat_atomic, change_cm, change_atomic} = receipt;
    const potReceipt = {sat_cm, sat_atomic, change_cm, change_atomic};
    let settled = false, observed;
    const deadline = Date.now() + W;
    while (Date.now() < deadline) {
      const balance = await invoke('wallet_balance', {potReceipt}).catch(() => null);
      if (balance?.pot_outputs_final === true) {
        const shown = await satHeld();
        const status = await page.innerText('#potStatus');
        const terms = page.locator('#potTerms');
        if (await terms.isVisible() && potSettlement(balance, receipt, opening, shown, status.trim(), await terms.innerText(),
            facts => { observed = facts; })) {
          settled = true;
          break;
        }
      }
      await pause(300);
    }
    step('the purchased SAT, USDm change and exact fee reconcile with the final wallet receipt', settled);
    const remaining=()=>Math.max(1,deadline-Date.now());
    const displayed = settled && Date.now()<deadline &&
      await page.click('.nav-item[data-view="wallet"]',{timeout:remaining()}).then(()=>true,()=>false) &&
      await page.waitForFunction(cashHomeMatches,{want:Number(change_atomic),final:true},
        {timeout:remaining(),polling:100}).then(()=>true,()=>false);
    step('Home shows the exact final USDm change after the purchase and its fee', displayed);
    const spendable = displayed && await potSpendable(page, receipt, deadline) && potRequests.length === 2;
    step('Send shows the exact SAT and USDm change available after one purchase', spendable);
    // All four observations come from one wallet scan of this purchase.
    // The independent node must also reconcile its inventory and debt.
    for (const fact of ['debit','fees','credit','final']) {
      step('outcome wallet_pot_buy ' + fact, spendable && observed?.[fact] === true,
        'One purchase with matched final outputs and available balances on Home, Earn and Send');
    }
    return {pot_sat_atomic:sat_atomic, pot_spend_atomic:receipt.spend_atomic, pot_settled:spendable,
      pot_input_atomic:receipt.input_atomic, pot_change_atomic:change_atomic, pot_fee_atomic:receipt.fee_atomic,
      pot_floor:receipt.floor, pot_available_atomic:potRequests[0].reply.pot_sat_atomic};
  },
  // ⭐ XMR EXIT (lane speed5-b4, 2026-12-07; realfunds tasks "buy USDm with XMR (deposit, mint)", "USDm back out to XMR (redeem; the
  // XMR arrives)", "reclaim an unminted XMR deposit"): the Monero twin of live_btc_exit, on the shipped Buy screen with Auto-OPSEC left
  // ON (the default; doBuyQuote has no separate private branch for Monero, whose sender is hidden on its own chain). A new install buys
  // USDm with Monero, the runner's monerod wallet pays the exact amount the card names, the card reads ✓ Minted, the person redeems it
  // from the card to a Monero address of their own (ARGS.redeem_to) and the card follows the parts to ✓ Redeemed; the runner then reads
  // the XMR at that address on monerod (THE PEER HOLDS IT). Last, a second buy is opened and NOT paid, and the step asks whether the
  // card offers the person a way back by their own key: today app.js offers Reclaim only for a co-signed Bitcoin deposit
  // (`q.asset === 'BTC'`), so this step is red, and stays red, until A-F244 is closed — the flow never sends coin it cannot get back.
  // MEASURED why it is written: the board counted all three tasks NO TEST (sweep batch rank 1) while the engine half, `xmr-bridge`, had
  // passed on real nodes (2026-12-01, a25044885) with no page ever pressed.
  async live_xmr_exit(page) {
    const W = ARGS.wait_ms || 900000;
    await createWallet(page);
    // 0. Auto-OPSEC off, through its warning (as live_btc_exit): with it on, each redeem piece pays at its own random batch within
    // 24 h of chain time (plan_cash_out's privacy delay), so "✓ Redeemed" cannot come inside a check; with it off the redeem pays at
    // the next batch, as its confirmation says (wallet_redeem_swap_blocking: fast = !auto_opsec_on()). MEASURED why (lap sx run 2,
    // 2026-12-07 12:33): the flow redeemed with Auto-OPSEC on and stood at staged,pending.
    await page.click('.nav-item[data-view="settings"]');
    await page.waitForSelector('#settingsOpsecToggle');
    const offAsked = await dialogAfter(page, '#settingsOpsecToggle');
    const offText = await dialogText(page);
    step('turning Auto-OPSEC off asks once, naming what is lost', offAsked && /NOT be private/.test(offText), oneLine(offText));
    await answerDialog(page, true);
    const off = await page.waitForFunction(() => /off/.test((document.getElementById('settingsOpsecState') || {}).textContent || ''), null, { timeout: 30000 }).then(() => true, () => false);
    step('Settings shows Auto-OPSEC off', off, oneLine(await page.textContent('#settingsOpsecState').catch(() => '')));
    if (!off) return {};
    const deposit = (usd) => xmrDeposit(page, usd);
    // 1. a deposit mints USDm
    const d1 = await deposit(ARGS.usd || 40);
    if (!d1.addr) return {};
    emit({ xmr_deposit: d1.addr, xmr_amount: d1.amount });
    const minted = await page.waitForFunction(() => /✓ Minted/.test((document.getElementById('buyRows') || {}).textContent || ''), null, { timeout: W, polling: 2000 }).then(() => true, () => false);
    step('the Monero deposit mints: the card reads ✓ Minted', minted, oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240));
    if (!minted) return {};
    // 2. redeem it from the card to a Monero address of the person's own
    const redeemField = await page.waitForSelector('#redeemTo', { timeout: 30000 }).then(() => true, () => false);
    step('the minted card shows the redeem field', redeemField, redeemField ? 'the field is on the card' : oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240));
    if (!redeemField) return {};
    await page.fill('#redeemTo', String(ARGS.redeem_to || ''));
    const rOpened = await dialogAfter(page, '#btnRedeemSwap', 60000);
    const rText = await dialogText(page);
    step('Redeem opens one confirmation naming the USDm burned in dollars and the Monero address paid', rOpened && /You burn/.test(rText) && /\$\s?\d/.test(rText) && rText.includes(String(ARGS.redeem_to || '').slice(0, 12)), oneLine(rText));
    if (!rOpened) return {};
    await answerDialog(page, true);
    // the card follows the redeem's parts (A-F246's shape, as live_btc_exit): the wait ends at a part the card shows failed, or when
    // no part moved for 15 min (a stall is certain), never at a fixed clock
    const rows = () => page.evaluate(() => {
      const el = document.getElementById('buyRows');
      return { text: (el && el.textContent) || '', parts: [...document.querySelectorAll('#buyRows .cashout-piece')].map((p) => p.dataset.st || '') };
    }).catch(() => ({ text: '', parts: [] }));
    const begun = await page.waitForFunction(() => /Redeeming|✓ Redeemed/.test((document.getElementById('buyRows') || {}).textContent || ''), null, { timeout: 30000, polling: 500 }).then(() => true, () => false);
    step('the redeem answers at once: the card shows its parts while the USDm is set aside', begun, oneLine((await rows()).text).slice(0, 300));
    if (!begun) return {};
    let sig = '', moved = Date.now(), outcome = 'stalled', last = { text: '', parts: [] };
    for (;;) {
      last = await rows();
      if (/✓ Redeemed/.test(last.text)) { outcome = 'redeemed'; break; }
      if (last.parts.some((s) => s.startsWith('failed'))) { outcome = 'failed: ' + last.parts.join(','); break; }
      const now = last.parts.join(',');
      if (now !== sig) { sig = now; moved = Date.now(); }
      if (Date.now() - moved > 900000) { outcome = 'stalled 15 min at ' + now; break; }
      await pause(2000);
    }
    const redeemed = outcome === 'redeemed';
    step('the swap is redeemed: its USDm burned and the Monero payout on its way', redeemed, (redeemed ? '' : outcome + ' · ') + oneLine(last.text).slice(0, 300));
    if (!redeemed) return {};
    emit({ redeemed: true }); // the rig waits for monerod to hold the payout at ARGS.redeem_to
    // 3. A-F244: the reclaim of an unminted deposit (xmrReclaim; its own check is live_xmr_reclaim)
    const home = await xmrReclaim(page, W);
    return { redeem_to: ARGS.redeem_to, reclaimed: home };
  },
  // ⭐ EVERY COIN — CASH OUT TO MONERO, PRIVATELY, TO THE PERSON'S OWN MONERO WALLET (XMR-CASH-OUT, lane eco 2026-12-07; realfunds task
  // "cash out privately to XMR (Auto-OPSEC on)"). The person buys USDm with Monero (so the reserve holds the Monero a cash-out pays
  // from), then cashes out from the Sell tab to Monero. Auto-OPSEC is on and the destination is the person's OWN Monero wallet by
  // default, a fresh subaddress a piece: the quote names the pieces, Monero's fee and the random batches; one confirmation in dollars;
  // confirming stages the pieces; the plan shows honest progress, each piece at its own address. Then a second cash-out, Auto-OPSEC
  // turned off through its warning, pays at the next batch, and its Monero ARRIVES in the person's own Monero holding (the holding row).
  async live_cash_out_xmr(page) {
    const W = ARGS.wait_ms || 1800000;
    await createWallet(page);
    // 1. a Monero deposit mints USDm (the reserve now holds the Monero the pieces are paid from)
    await page.click('.nav-item[data-view="buy"]');
    await page.waitForSelector('#buyForm:not(.hidden)');
    await page.click('#buyAssetSeg [data-asset="XMR"]');
    await page.fill('#buyAmount', String(ARGS.usd || 40));
    const bOpened = await dialogAfter(page, '#btnBuyQuote');
    const bText = await dialogText(page);
    // A-F244: a Monero deposit that never mints is taken back to the person's own Monero (the confirmation's words since f6a1ff7cd)
    step('Buy USDm with Monero opens one confirmation in dollars that says a deposit that never mints comes back to the person\'s own Monero', bOpened && /\$\s?\d/.test(bText) && /take it back to your own Monero/.test(bText),
      oneLine(bText) + (bOpened ? '' : ' | the card reads: ' + oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240)));
    if (!bOpened) return {};
    await answerDialog(page, true);
    const shown = await page.waitForFunction(() => /\S{20,}/.test(((document.getElementById('buyDepAddr') || {}).textContent) || ''), null, { timeout: 180000, polling: 500 }).then(() => true, () => false);
    const addr = shown ? (await page.textContent('#buyDepAddr')).trim() : '';
    const amount = shown ? await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('#buyRows .settings-row .settings-v')).map((e) => e.textContent || '');
      const m = rows.map((t) => t.match(/^([0-9.]+) XMR — send exactly/)).find(Boolean);
      return m ? m[1] : '';
    }) : '';
    step('confirming shows a reserve Monero deposit address and the exact Monero to send', shown && addr.length > 20 && Number(amount) > 0, addr.slice(0, 16) + ' · ' + amount + ' XMR');
    const matches = shown && addr.length > 20 && depositReviewMatches(bText,amount,'XMR');
    step('the saved deposit matches the reviewed Monero amount and wallet fee',matches);
    if (!matches) return {};
    emit({ xmr_deposit: addr, xmr_amount: amount });
    const minted = await page.waitForFunction(() => /✓ Minted/.test((document.getElementById('buyRows') || {}).textContent || ''), null, { timeout: W, polling: 2000 }).then(() => true, () => false);
    step('the Monero deposit mints: the card reads ✓ Minted', minted, oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240));
    if (!minted) return {};
    // 2. the private cash-out: Auto-OPSEC on, to the person's own Monero wallet (the defaults)
    await page.click('#buyModeSeg [data-mode="sell"]');
    await page.waitForSelector('#sellForm:not(.hidden)');
    await page.click('#sellAssetSeg [data-asset="XMR"]');
    const ownWords = oneLine(await page.textContent('#sellDestSeg [data-dest="vault"]').catch(() => ''));
    const ownActive = await page.$eval('#sellDestSeg [data-dest="vault"]', (b) => b.classList.contains('active')).catch(() => false);
    step('a Monero cash-out pays the person\'s own Monero wallet by default, with Auto-OPSEC on',
      ownActive && /My Monero wallet/.test(ownWords) && /on/.test(await page.textContent('#sellOpsecState')), ownWords + ' · ' + oneLine(await page.textContent('#sellOpsecState')));
    const quoteSays = async (re) => page.waitForFunction((src) => new RegExp(src).test((document.getElementById('sellReceiveCalc') || {}).textContent || ''), re.source, { timeout: ARGS.quote_ms || 120000, polling: 500 })
      .then(() => true, () => false);
    await page.fill('#sellAmount', String(ARGS.amount || 25));
    const priced = await quoteSays(/XMR in \d+ pieces?[\s\S]*Monero network fee[\s\S]*own fresh address of your Monero wallet[\s\S]*random batches/);
    step('the Monero quote names the pieces, Monero\'s fee, the person\'s own wallet and the random batches before anything is asked', priced, oneLine(await page.textContent('#sellReceiveCalc')));
    let opened = await dialogAfter(page, '#btnSellUsdm');
    let text = await dialogText(page);
    step('Cash out to Monero opens one confirmation in dollars naming the random batches, Monero\'s fee and the person\'s own wallet',
      opened && /\$\s?\d/.test(text) && /random batch within 24 hours/.test(text) && /Monero network fee/.test(text) && /fresh addresses of your own Monero wallet/.test(text), oneLine(text));
    if (!opened) return {};
    await answerDialog(page, true);
    const staged = await page.waitForFunction(() => /[1-9]\d* of \d+ pieces set aside/.test((document.getElementById('sellRows') || {}).textContent || ''), null, { timeout: ARGS.burn_ms || 600000, polling: 1000 })
      .then(() => true, () => false);
    step('confirming stages the Monero pieces for their private claims', staged, oneLine(await page.textContent('#sellRows')));
    // the newest plan is listed first; it is wholly set aside when its head reads "n of n parts set aside" (the runner stages each piece as
    // the change of the one before settles)
    const allSent = async (notPlan) => page.waitForFunction((not) => {
      const plan = document.querySelector('#cashOutPlans .cashout-plan');
      const m = (((plan && plan.querySelector('.cashout-head')) || {}).textContent || '').match(/(\d+) of (\d+) parts set aside/);
      const pieces = [...(plan?.querySelectorAll('.cashout-piece') || [])];
      return !!plan && plan.dataset.plan !== not && !!m && m[1] === m[2] && Number(m[2]) > 0 &&
        pieces.length === Number(m[2]) && pieces.every(p => ['staged','claimed','redeemed'].includes(p.dataset.st));
    }, notPlan || '', { timeout: W, polling: 2000 }).then(() => true, () => false);
    const progress = await page.waitForFunction(() => /parts set aside.*Payout unverified/.test((document.getElementById('cashOutPlans') || {}).textContent || '') && /h left/.test((document.getElementById('cashOutPlans') || {}).textContent || ''),
      null, { timeout: 60000, polling: 1000 }).then(() => true, () => false);
    // the newest plan is listed first: each of its pieces names its own address (no two share one)
    const dests = await page.evaluate(() => [...((document.querySelector('#cashOutPlans .cashout-plan') || document.createElement('div')).querySelectorAll('.cashout-piece code'))].map((c) => c.textContent || '')).catch(() => []);
    const plans = oneLine(await page.textContent('#cashOutPlans'));
    step('the Monero plan shows honest progress, every piece at its own fresh address of the person\'s wallet',
      progress && dests.length > 1 && new Set(dests).size === dests.length && !/⚠/.test(plans), dests.join(' ') + ' · ' + plans.slice(0, 240));
    step('every piece of the private Monero cash-out is set aside for its claim', await allSent(), oneLine(await page.textContent('#cashOutPlans')).slice(0, 300));
    const firstPlan = await page.$eval('#cashOutPlans .cashout-plan', (d) => d.dataset.plan || '').catch(() => '');
    // 3. a second cash-out at the next batch (Auto-OPSEC off, through its warning): its Monero arrives in the person's own holding
    await dialogAfter(page, '#sellOpsecToggle');
    text = await dialogText(page);
    step('turning Auto-OPSEC off for a Monero cash-out warns that it will not be private', /NOT be private/.test(text), oneLine(text));
    await answerDialog(page, true);
    await page.waitForFunction(() => /off/.test(document.getElementById('sellOpsecState').textContent));
    await page.fill('#sellAmount', '');
    await page.fill('#sellAmount', String(ARGS.amount2 || 12));
    step('with it off the Monero quote says next batch, less private', await quoteSays(/next batch \(less private\)/), oneLine(await page.textContent('#sellReceiveCalc')));
    opened = await dialogAfter(page, '#btnSellUsdm');
    text = await dialogText(page);
    step('and its confirmation warns the timing can be matched', opened && /Fast is on/.test(text), oneLine(text));
    if (!opened) return {};
    await answerDialog(page, true);
    // the newest plan listed first must be THIS one (never the private plan, already wholly set aside): the Sell tab's poll re-renders
    // the plans every 4 s
    step('confirming sets the next-batch Monero piece aside', await allSent(firstPlan), oneLine(await page.textContent('#sellRows')) + ' · ' + oneLine(await page.textContent('#cashOutPlans')).slice(0, 200));
    await page.click('.nav-item[data-view="wallet"]');
    await page.waitForSelector('#xmrHoldingRow', { state: 'attached' });
    const arrived = await page.waitForFunction(() => {
      const sub = (document.getElementById('xmrHoldingSub') || {}).textContent || '';
      return parseFloat(((document.getElementById('xmrHoldingAmt') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0 && !/unlocking/.test(sub);
    }, null, { timeout: W, polling: 3000 }).then(() => true, () => false);
    step('the cashed-out Monero arrives in the person\'s own Monero holding, unlocked, with its dollars',
      arrived && /\$\s?\d/.test(await page.textContent('#xmrHoldingUsd').catch(() => '')), oneLine(await page.textContent('#xmrHoldingRow').catch(() => '')));
    return {};
  },
  // ⭐ XMR RECLAIM (lane speed5-b4, 2026-12-07; realfunds task "reclaim an unminted XMR deposit", A-F244): a NEW install opens a Monero
  // buy on the shipped Buy screen, asks it back from the card before paying, the rig pays it, and the custodians return everything
  // that arrived to the person's own Monero (xmrReclaim). It is its own flow so the reclaim is decided whatever the redeem does: in
  // live_xmr_exit it runs after the redeem, and a redeem stalled in the cash-out parts left it never reached (MEASURED 2026-12-07 run
  // 2 of lap sx, 4b16add18: deposit and mint passed, the redeem stood 15 min at "staged,pending", the reclaim steps never ran).
  // ⭐ BUY USDm WITH MONERO PRIVATELY, THE DEFAULT (lane speed5-tests, 2026-12-07; realfunds task "buy USDm with XMR privately (Auto-OPSEC
  // on, the default)", check ui-live-add-xmr). Monero's own chain is the defence (bridge_assets DepositOpsec::OwnChainShielded): the private
  // buy is the default deposit, made with Auto-OPSEC on, to a one-time reserve address. A NEW install: Settings reads Auto-OPSEC on with
  // nothing pressed; the Buy screen's Monero deposit (one dollar confirmation); the rig's monerod pays the exact amount the card names
  // (ui_flow's `xmr_deposit` handler); the card reads ✓ Minted and the home screen shows the USDm.
  async live_add_xmr(page) {
    const W = ARGS.wait_ms || 1800000;
    await createWallet(page);
    await page.click('.nav-item[data-view="settings"]');
    await page.waitForSelector('#settingsOpsecState');
    const st = oneLine(await page.textContent('#settingsOpsecState').catch(() => ''));
    step('Auto-OPSEC stays on, the default, for the Monero deposit', /^on/i.test(st.trim()), st);
    const d = await xmrDeposit(page, ARGS.usd || 20);
    if (!d.addr) return {};
    emit({ xmr_deposit: d.addr, xmr_amount: d.amount });
    const minted = await page.waitForFunction(() => /✓ Minted/.test((document.getElementById('buyRows') || {}).textContent || ''), null, { timeout: W, polling: 2000 }).then(() => true, () => false);
    step('the private Monero deposit mints: the card reads ✓ Minted', minted, oneLine(await page.textContent('#buyRows').catch(() => '')).slice(0, 240));
    if (!minted) return {};
    await page.click('.nav-item[data-view="wallet"]');
    const shows = await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: 600000, polling: 1000 }).then(() => true, () => false);
    step('the USDm the Monero bought shows on the home screen', shows, await page.textContent('#homeBalance').catch(() => ''));
    return { minted };
  },
  async live_xmr_reclaim(page) {
    await createWallet(page);
    const home = await xmrReclaim(page, ARGS.wait_ms || 900000);
    return { reclaimed: home };
  },
  async live_add_btc(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnCreate');
    await page.waitForSelector('#screen-create:not(.hidden)');
    await page.waitForSelector('#createSeed:not(.hidden)');
    const words = await seedWords(page);
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const usdmAddress = (await page.textContent('#homeAddress')).trim();
    await page.click('.nav-item[data-view="buy"]');
    await page.waitForSelector('#buyForm:not(.hidden)');
    await page.click('#buyUnitToggle');
    await page.fill('#buyAmount', String(ARGS.btc || ''));
    let opened = await dialogAfter(page, '#btnBuyQuote');
    let text = await dialogText(page);
    step('Auto-OPSEC on by default: the deposit is the private one, its confirmation names the dollars, the Bitcoin fees and the minutes',
      opened && /privately/.test(text) && /\$\s?\d/.test(text) && /Bitcoin network fees/.test(text) && /min/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel starts nothing', !invoked.includes('wallet_mix_start'));
    await dialogAfter(page, '#btnBuyQuote');
    await answerDialog(page, true);
    const shown = await page.waitForFunction(() => /\S{40,}/.test(((document.querySelector('#buyRows .mix-plan .mono') || {}).textContent) || ''), null, { timeout: 60000, polling: 500 })
      .then(() => true, () => false);
    const address = shown ? (await page.textContent('#buyRows .mix-plan .mono')).trim() : '';
    step('confirming shows one vault address to send Bitcoin to', shown, address.slice(0, 16));
    if (!shown) return {};
    emit({ btc_address: address, address: usdmAddress, phrase: words.join(' ') });
    const rounds = await page.waitForFunction(() => /[1-9]\d* step\(s\) done/.test(((document.querySelector('#buyRows .mix-plan') || {}).textContent) || ''), null, { timeout: ARGS.wait_ms || 900000, polling: 1000 })
      .then(() => true, () => false);
    step('the screen reports the mixing rounds as they finish', rounds, oneLine(((await page.$eval('#buyRows', (d) => d.innerText).catch(() => '')) || '')));
    await page.click('.nav-item[data-view="wallet"]');
    const mint = await finalMintBalance(page);
    step('the USDm arrives on the home screen', mint !== null, await page.textContent('#homeBalance'));
    return {mint_atomic:mint};
  },
  // ⭐ ADOPTABLE A1 — GETTING USDm TAKES THREE TAPS OR FEWER FROM A FRESH INSTALL: every click is counted from the first page
  // load until a Bitcoin address that mints USDm is on screen; the address is the core's own open plan, and the costs are shown
  // in dollars (or said to be pending a price) beside it before anything is sent.
  // ⭐ §BR-15 R7 F16 — BUY SAT on the shipped Buy screen: "You get: SAT" offers USDm as a way to pay (and only then), the
  // receive line asks the core's book (the SAT market closed on a chain with no launch position says so, never a made-up
  // quote), the button reads "Buy SAT", and pressing it asks the core's book and opens no dialog while the market is closed —
  // nothing value-moving is sent. Leaving SAT takes USDm off the pay choices again.
  async buy_sat_screen(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="buy"]');
    await page.waitForSelector('#buyGetSat');
    step('Pay with USDm is hidden while buying USDm', await page.$eval('#buyPayUsdm', (b) => b.classList.contains('hidden')));
    await page.click('#buyGetSat');
    step('choosing SAT offers USDm as a way to pay', !(await page.$eval('#buyPayUsdm', (b) => b.classList.contains('hidden'))));
    step('the button reads Buy SAT', (await page.textContent('#btnBuyQuote')).trim() === 'Buy SAT');
    await page.click('#buyPayUsdm');
    await page.fill('#buyAmount', '25');
    await page.dispatchEvent('#buyAmount', 'input');
    const said = await page.waitForFunction(() => /SAT/.test((document.getElementById('buyReceiveCalc') || {}).textContent || ''), null, { timeout: 15000 })
      .then(() => true, () => false);
    const calc = oneLine(await page.textContent('#buyReceiveCalc'));
    step('the receive line answers from the core\'s book (a quote in SAT, or that the market is not open / not readable)', said && /SAT/.test(calc), calc);
    step('the core\'s book was asked', invoked.includes('wallet_defi_book'));
    await page.click('#btnBuyQuote');
    await pause(800);
    const rows = oneLine(await page.textContent('#buyRows'));
    step('with the market closed the press opens no dialog and sends nothing', !(await page.$('[role="dialog"]')) && !valueInvokes.some((v) => v.cmd === 'wallet_buy_sat'), rows);
    await page.click('#buyGetSeg [data-get="USDM"]');
    step('leaving SAT takes USDm off the pay choices', await page.$eval('#buyPayUsdm', (b) => b.classList.contains('hidden')));
    return {};
  },
  async add_money_three_taps(page) {
    let taps = 0;
    const tap = async (sel) => { taps += 1; await page.click(sel); };
    await page.goto(ORIGIN + '/index.html');
    await tap('#btnCreate');
    await page.waitForSelector('#createSeed:not(.hidden)');
    const words = await seedWords(page);
    step('the first tap shows the 24 words to write down', words.length === 24, words.length + ' words');
    await tap('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    await tap('#btnAddMoney');
    const shown = await page.waitForFunction(() => /\S{40,}/.test(((document.querySelector('#buyRows .mix-plan .mono') || {}).textContent) || ''), null, { timeout: 30000, polling: 250 })
      .then(() => true, () => false);
    const address = shown ? (await page.textContent('#buyRows .mix-plan .mono')).trim() : '';
    step('a Bitcoin address that mints USDm is on screen after ' + taps + ' taps (three or fewer)', shown && taps <= 3, address.slice(0, 16));
    const plans = await invoke('wallet_mix_progress');
    const held = ((plans && plans.plans) || []).some((p) => p.receive_address === address);
    step('the address is the core\'s own open deposit plan', held, JSON.stringify(plans).slice(0, 200));
    const costs = (await page.textContent('#addMoneyCosts')) || '';
    step('the costs are shown beside it before anything is sent', /Wallet fee/.test(costs) && /0\.10%/.test(costs) && (/\$\s?\d/.test(costs) || /shown in dollars as soon as/.test(costs)), oneLine(costs));
    return { taps };
  },
  // ⭐ R7 F11 LAYER 2, the RECEIVER — a new wallet reports its address and waits until its own inbox (the wallet's own read,
  // `wallet_letter_inbox`) holds a letter; it reports what arrived and from whom.
  async live_letter_receiver(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ receiver: address });
    let got = null;
    for (const t = Date.now(); Date.now() - t < (ARGS.wait_ms || 600000);) {
      const inbox = await invoke('wallet_letter_inbox').catch(() => null);
      const msgs = (inbox && (inbox.letters || inbox.messages || inbox.inbox)) || [];
      if (msgs.length) { got = msgs[0]; break; }
      await pause(2000);
    }
    step('a letter arrives in this wallet\'s own inbox', !!got, JSON.stringify(got).slice(0, 200));
    return { letter_from: got && got.from, letter_msg: got && got.msg };
  },
  // ⭐ R7 F11 LAYER 2, the SENDER — claims @ARGS.name on the Pay screen through its one dollar confirmation (the yearly fee
  // and the published-forever warning), publishes a profile, and sends a private letter to ARGS.to.
  // ⛔ WALLET-FEATURES-E2E (user 2026-11-28: "all wallet features should work e2e and never be switched off … all features in the wallet
  // e2e is the testnet gate"): the Governance page pressed end to end on real nodes — become a validator, bond a chosen amount, the
  // three reward / re-mix switches, propose a change, vote on it, unbond. The runner (net/ui_flow.py live_governance) pays this wallet
  // USDm and three SAT notes, followed by two more SAT notes after the validator step. Publication and local spendable
  // amounts are checked separately. The peer must still confirm the seat.
  async live_governance_settings(page) {
    const owner = async () => {
      const id = (await invoke('wallet_saved'))?.open;
      if (typeof id !== 'string' || !/^[a-f0-9]{16}$/.test(id)) throw new Error('Missing wallet identity');
      return id;
    };
    const reopen = async id => {
      await page.click('.nav-item[data-view="settings"]');
      await page.click('#walletsList .wallet-row[data-id="' + id + '"] [data-w-open]');
      await page.waitForSelector('.view.active[data-view="wallet"]');
      return await owner() === id;
    };
    await createWallet(page);
    const first = await owner();
    const report = (cmd,ok)=>step('outcome '+cmd+' readback',ok);
    const saved = await readChoices(page,false) && await changeChoices(page,true,report);
    step('all three choices start off and turn on after reviewing the costs',saved);
    if (!saved) return {};
    await page.click('.nav-item[data-view="settings"]');
    await page.click('#btnAddWallet');
    await page.waitForSelector('#screen-welcome:not(.hidden)');
    await page.click('#btnCreate');
    await page.waitForSelector('#createSeed:not(.hidden)');
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    const second = await owner();
    const independent_wallets = first !== second && await readChoices(page,false);
    step('a second wallet has its own preferences',independent_wallets);
    if (!independent_wallets) return {};
    const disabled = await reopen(first) && await readChoices(page,true) && await changeChoices(page,false,report);
    step('the first wallet retained its choices and accepts each opt-out',disabled);
    const reopened = disabled && await reopen(second) && await readChoices(page,false) &&
      await reopen(first) && await readChoices(page,false);
    step('after reopening both wallets the opt-outs remain in force',reopened);
    return { independent_wallets, reopened };
  },
  async live_governance(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    // three SAT notes, all bonded by "Become a validator" (it bonds the whole spendable SAT); the chosen bond and the delegation (G1)
    // spend the two notes asked for after it (GOV-BV-ALL-SAT)
    emit({ address, want_sat: 3 });
    await page.click('.nav-item[data-view="governance"]');
    // send_sat_notes pays 200000, 150000 and 100000 atomic. Acting on the
    // first arrival alone could leave two of the intended notes unbonded.
    const available = units => bondPosition(page, units, ARGS.wait_ms || 600000);
    const total = '450000', satIn = await available(total);
    step('the SAT sent to this wallet shows as spendable on Governance', satIn, await page.textContent('#bondAvail').catch(() => ''));
    if (!satIn) return { address };
    const ok = (sel, statusSel, re) => publicationShown(page, sel, statusSel, re, ARGS.wait_ms || 300000);
    const readDebit = async (cmd, records, opening) => observeBondDebit(cmd, records, opening,
      await invoke('wallet_balance').catch(()=>null), step);
    governanceSpendRead = {};
    const bvOpened = await dialogAfter(page, '#btnBecomeValidator');
    const firstOpening = governanceSpendRead.balance;
    governanceSpendRead = null;
    const terms = await dialogText(page), agreed = bvOpened && validatorReview(validatorRequests, total, terms);
    step('Become a validator opens one confirmation', agreed, oneLine(terms));
    if (bvOpened) await answerDialog(page, agreed);
    if (!agreed) return { address };
    const submitted = await ok('#btnBecomeValidator', '#bvStatus', 'Bond submitted.*confirmation pending');
    const message = await page.textContent('#bvStatus').catch(() => '');
    const published = submitted && validatorReview(validatorRequests, total, terms, message);
    step('becoming a validator is published', published, oneLine(message));
    if (!published) return { address };
    // This is a separate device preference. Decline it before the next action.
    const prompt = await dialogText(page);
    const offered = /Keep this computer awake/.test(prompt) && /\$0\.00/.test(prompt);
    step('keep-awake is a separate choice after publication', offered);
    if (!offered) return { address };
    await answerDialog(page, false);
    const consumed = await available('0');
    step('the first three notes leave the spendable SAT amount', consumed);
    if (!consumed || !await readDebit('wallet_become_validator',validatorRequests,firstOpening)) return { address };
    emit({ address, more_sat: 2 });
    const satAgain = await available('350000');
    step('the SAT received after becoming a validator shows as spendable', satAgain, await page.textContent('#bondAvail').catch(() => ''));
    if (!satAgain) return { address };
    const saved = await readChoices(page,false) && await changeChoices(page,true,
      (cmd,ok)=>step('outcome '+cmd+' readback',ok));
    if (!saved) return { address };
    // bond a chosen amount (the second SAT note)
    if (!await page.locator('#bondAmount').isVisible()) await page.click('details:has(#bondAmount) > summary');
    await page.fill('#bondAmount', String(ARGS.bond_sat || '0.001'));
    governanceSpendRead = {};
    const bOpened = await dialogAfter(page, '#btnBond');
    const bondText = await dialogText(page), requested = String(ARGS.bond_sat || '0.001');
    const bondFunds = {before:'350000', opening:governanceSpendRead.balance};
    const reviewed = bOpened && bondReview(bondRequests, requested, bondText, null, bondFunds);
    step('Bond this amount opens one confirmation', reviewed, oneLine(bondText));
    governanceSpendRead = {};
    if (bOpened) await answerDialog(page, reviewed);
    const pending = reviewed && await ok('#btnBond', '#bondStatus', 'Bond submitted.*confirmation pending');
    governanceSpendRead = null;
    const submittedBond = await page.innerText('#bondStatus').catch(() => '');
    bondFunds.confirmed = bondRequests[0]?.balance;
    const increased = pending && bondReview(bondRequests, requested, bondText, submittedBond, bondFunds) &&
      validatorRequests[0].reply.target_atomic === total && bondRequests[0].reply.target_atomic === String(BigInt(total) + BigInt(bondRequests[0].reply.requested_atomic));
    step('the chosen bond is published', increased, oneLine(submittedBond));
    if (!increased) return { address };
    // ⭐ G1 (wallet_delegate_sat / wallet_undelegate_sat, user 2026-11-29 "the real ecosystem testnet gate that doesnt miss any wallet
    // features"): the third SAT note is DELEGATED from the Delegate card to a seated validator (the page lists the seats the node
    // serves; empty id = any seat), with one confirmation naming the 21 days and the slash risk; then Undelegate all, its own
    // confirmation. The core refuses by name while no seat exists, so the flow waits for the page to list one (this wallet's own).
    const timeout = Math.min(15000, ARGS.wait_ms || 15000);
    const before = String(350000n - BigInt(bondRequests[0].reply.requested_atomic));
    const ownSeat = (await invoke('node_rpc',{path:'/validator_id',body:''}))?.validator_id_hex;
    const weight = bondRequests[0].reply.target_atomic;
    const seatListed = weight === '550000' && /^[0-9a-f]{64}$/.test(ownSeat) &&
      await bondPosition(page, before, timeout, {validator:ownSeat, weight});
    step('the Delegate card lists the new validator and shows the remaining spendable SAT', seatListed);
    if (!seatListed || !await readDebit('wallet_bond_sat',bondRequests,bondFunds.confirmed)) return { address };
    // An event alone does not hold the position open. In NetSim wait for
    // node 0 to read each state before a later action can overwrite it.
    const signals = ARGS.governance_observed;
    async function hold(stage, value=true) {
      const announce = () => emit({[stage]:value});
      if (!signals) { announce(); return true; }
      const idle = stage === 'undelegated' || stage === 'release_due';
      let seen;
      if (idle) idleUntil = Infinity;
      try {
        seen = await peerObservation(path.join(signals,stage),announce);
      } finally {
        if (idle) idleUntil = simNow() ?? 0;
      }
      if (stage !== 'governance_open') step('the peer observed the '+stage+' position',seen);
      return seen;
    }
    if (!await hold('bonded')) return { address };
    // Bracket both zero-fee actions after observing the chosen bond debit.
    const voted = await proposalAndVote(page, governanceRequests, String(ARGS.prop_value || 64), step,
      ()=>invoke('wallet_balance'), observation=>emit({governance_vote:observation}),
      signals ? row=>hold('governance_open',row) : undefined);
    if (!voted) return { address };
    let liquid, releaseReview;
    if (seatListed) {
      const amount = String(ARGS.delegate_sat || '0.0005');
      await page.locator('#delegateValidators .validator-row[data-vid="'+ownSeat+'"]').click({timeout});
      const validator = await page.inputValue('#delegateValidator');
      await page.fill('#delegateAmount', amount);
      governanceSpendRead = {};
      const dOpened = await dialogAfter(page, '#btnDelegate');
      const dText = await dialogText(page);
      const delegationOpening = governanceSpendRead.balance;
      const reviewed = dOpened && validator === ownSeat && delegationReview(delegationOpening,before,amount,validator,dText);
      governanceSpendRead = null;
      step('Delegate opens one confirmation naming the 21 days and the slash risk', reviewed, oneLine(dText));
      if (dOpened) await answerDialog(page, reviewed);
      const delegated = reviewed && await ok('#btnDelegate', '#delegateStatus', 'Delegation submitted.*confirmation pending') &&
        delegationPublication(delegationRequests, amount, validator, false, await page.innerText('#delegateStatus'));
      step('the delegation is published and names the SAT it delegated', delegated, oneLine(await page.textContent('#delegateStatus').catch(() => '')));
      const position = {before, amount, validator, timeout};
      const listed = delegated && await delegationPosition(page,position);
      step('one matching delegation and its exact spendable SAT debit are visible', listed);
      if (!listed) return { address };
      const withdrawalOpening = await invoke('wallet_balance').catch(()=>null);
      if (!observeBondDebit('wallet_delegate_sat',delegationRequests,delegationOpening,withdrawalOpening,step)) return { address };
      if (!await hold('delegated')) return { address };
      const unOpened = listed && await dialogAfter(page, '#btnUndelegate');
      const unText = await dialogText(page);
      const approved = unOpened && /21-day/.test(unText) && /Network fee\s*\$0\.00(?!\d)/.test(unText) &&
        unText.includes('Undelegate ' + amount + ' SAT?') && unText.includes(validator) && unText.includes('of chain time');
      step('Undelegate all opens its own confirmation naming the 21-day unbonding', approved, oneLine(unText));
      if (unOpened) await answerDialog(page, approved);
      const exitStatus = approved && await ok('#btnUndelegate', '#delegateStatus', 'Undelegation submitted.*confirmation pending') &&
        await page.innerText('#delegateStatus');
      const publishedExit = !!exitStatus && delegationPublication(withdrawalRequests, amount, validator, true, exitStatus) &&
        unText.includes('Current chain tick ' + withdrawalRequests[0].request.schedule.tip_tick + '.') &&
        unText.includes('Scheduled maturity at tick ' + withdrawalRequests[0].reply.matures_at_tick + ' in ');
      step('the undelegation is published', publishedExit, oneLine(await page.textContent('#delegateStatus').catch(() => '')));
      const locked = publishedExit && await delegationPosition(page,{...position,maturity:withdrawalRequests[0].reply.matures_at_tick});
      step('the same amount remains locked until the published maturity', locked);
      if (!locked) return { address };
      const fees = undelegationFees(withdrawalRequests,position,exitStatus,withdrawalOpening,
        await invoke('wallet_balance').catch(()=>null));
      step('outcome wallet_undelegate_sat fees',fees,'Liquid SAT stayed unchanged and final USDm increased only by the exact yield');
      if (!fees) return { address };
      releaseReview = {position,exitStatus,maturity:withdrawalRequests[0].reply.matures_at_tick};
      liquid = String(BigInt(before) - BigInt(withdrawalRequests[0].reply.undelegated[0].sat_atomic));
      if (!await hold('undelegated')) return { address };
    }
    // The node reports a publication and two release conditions. Neither
    // means the wallet has recovered its collateral.
    const exitPosition = {reads:exitReads, validator:ownSeat, custody:bondRequests[0].reply.target_atomic};
    const exitOpening = await invoke('wallet_balance').catch(()=>null);
    const liquidShown = unbondLiquidUnchanged(exitOpening,exitOpening,liquid) && await available(liquid);
    step('the spendable SAT and final USDm are known before unbond',liquidShown);
    if (!liquidShown) return { address };
    const uOpened = await dialogAfter(page, '#btnUnbond');
    const exitTerms = await dialogText(page);
    const exitReviewed = uOpened && await page.locator('.confirm-dialog').count() === 1 &&
      unbondReview(unbondRequests, exitTerms, null, exitPosition);
    step('Unbond opens one confirmation', exitReviewed);
    if (uOpened) await answerDialog(page, exitReviewed);
    const answered = exitReviewed && await page.waitForFunction(() => {
      const status = document.querySelector('#bondStatus');
      return status?.classList.contains('err') || status?.textContent.startsWith('Unbond submitted');
    }, null, {timeout:3000}).then(() => true, () => false);
    const receipt = page.locator('#bondStatus');
    const exitPublished = answered && await receipt.isVisible() &&
      unbondReview(unbondRequests, exitTerms, await receipt.innerText(), exitPosition);
    step('the unbond is published', exitPublished, 'Checked the selected validator, reviewed weights, fee and both return conditions');
    if (exitPublished && signals && await hold('unbonded')) {
      await page.click('.nav-item[data-view="wallet"]',{timeout});
      await page.click('.nav-item[data-view="governance"]',{timeout});
      const exited = await page.waitForFunction(()=>{
        const weight=document.querySelector('#govMyWeight');
        return weight?.getClientRects().length && weight.innerText.trim()==='0' &&
          document.querySelector('#validatorStatusCard')?.hidden===true &&
          document.querySelector('#govNetRows')?.innerText.includes('not bonded');
      },null,{timeout}).then(handle=>handle.dispose().then(()=>true),()=>false);
      step('the validator seat is gone on the reopened Governance page',exited);
      const intact = exited && await available(liquid) &&
        unbondLiquidUnchanged(exitOpening,await invoke('wallet_balance').catch(()=>null),liquid);
      step('the locked unbond leaves exact liquid SAT and final USDm unchanged',intact);
      if (!intact || !releaseReview) return { address };
      // The normal wallet detection pass must return the matured SAT.
      // Do not invoke a release action from the driver.
      if (!await hold('release_due',releaseReview.maturity)) return { address };
      const releaseDeadline = Date.now()+timeout;
      const cleared = await available(before) && await page.waitForFunction(()=>{
        const list = document.querySelector('#delegateList');
        return list?.getClientRects().length && list.innerText.trim()==='You have no delegated SAT.';
      },null,{timeout}).then(h=>h.dispose().then(()=>true),()=>false);
      const recovered = cleared && undelegationReturned(withdrawalRequests,releaseReview.position,
        releaseReview.exitStatus,exitOpening,await invoke('wallet_balance').catch(()=>null),
        await invoke('wallet_delegations').catch(()=>null));
      step('the exact undelegated principal is spendable after maturity',recovered);
      const displayed = recovered && await sendCashAndSat(page,String(exitOpening.atomic),before,releaseDeadline) &&
        withdrawalRequests.length===1;
      step('Send shows all returned SAT and unchanged USDm after one undelegation',displayed);
    }
    return { address };
  },
  async live_names_and_letter(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ sender: address });
    // the claim's fee is paid from this wallet: like a person, it claims once its money shows (lane o1, 2026-11-30: the flow claimed
    // before the rig's credit landed, from a wallet holding nothing)
    await page.click('.nav-item[data-view="wallet"]');
    const funded = await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0, null, { timeout: ARGS.wait_ms || 600000, polling: 1000 })
      .then(() => true, () => false);
    step('the credit shows on the home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return { sender: address };
    await page.click('.nav-item[data-view="send"]');
    await page.fill('#nameInput', String(ARGS.name || ''));
    const opened = await dialogAfter(page, '#btnClaimName');
    const text = await dialogText(page);
    step('claiming a @username opens one confirmation naming its yearly fee in dollars and that it is published', opened && /\$\s?\d/.test(text) && /published/.test(text), oneLine(text));
    await answerDialog(page, true);
    const claimed = await page.waitForFunction(() => /is yours/.test((document.getElementById('nameStatus') || {}).textContent || ''), null, { timeout: 180000, polling: 500 })
      .then(() => true, () => false);
    step('the @username is claimed', claimed, oneLine(await page.textContent('#nameStatus')));
    // ⭐ G7 (wallet_register_dir): a #group handle with a display name and a topic, priced by the chain and published from the same panel
    const group = 'g' + Date.now().toString(36).slice(-6);
    await page.fill('#groupInput', group);
    await page.fill('#groupDisplay', 'Shipped Wallet Group');
    await page.fill('#groupTopic', 'checks');
    const gOpened = await dialogAfter(page, '#btnClaimGroup');
    const gText = await dialogText(page);
    step('creating a #group opens one confirmation naming its chain fee in dollars and that it is published', gOpened && /#/.test(gText) && /\$\s?\d/.test(gText) && /published/.test(gText), oneLine(gText));
    await answerDialog(page, true);
    const grouped = await page.waitForFunction(() => /is published|Group sent/.test((document.getElementById('groupStatus') || {}).textContent || ''), null, { timeout: 180000, polling: 500 })
      .then(() => true, () => false);
    step('the #group handle is published (or on its way into a block)', grouped, oneLine(await page.textContent('#groupStatus').catch(() => '')));
    // NAMES-PROFILE-DIALOG (lane eco, 2026-12-07): a profile costs a chain fee, so the wallet asks in its own dialog (dollars and a
    // warning) before it publishes, and the person answers it; so does the flow. fd13's run awaited the call with that dialog
    // unanswered from ~15:57 until its bound ended it at 16:25 ("the harness printed nothing past the deadline"). Each call the Letter
    // app makes is bounded here, and a bound that runs out says which call gave no answer.
    await page.evaluate(() => { window.__profileOut = _dappProviderCall('profileSet', { display: 'Ada', bio: 'pays in USDm', feeMicro: 0, avatar: '' }).then(() => 'ok', (e) => String(e && (e.message || e))); });
    const pOpened = await page.waitForSelector('[role="dialog"]', { timeout: 30000 }).then(() => true, () => false);
    const pText = await dialogText(page);
    step('publishing the profile opens one confirmation naming its chain fee in dollars and that it is published', pOpened && /\$\s?\d/.test(pText) && /published/.test(pText), oneLine(pText));
    await answerDialog(page, true);
    const prof = await page.evaluate((ms) => Promise.race([window.__profileOut, new Promise((r) => setTimeout(() => r('the wallet gave no answer to profileSet within ' + ms / 1000 + ' s'), ms))]), 180000);
    step('the profile publishes', prof === 'ok', prof);
    const sent = await page.evaluate(([to, ms]) => Promise.race([_dappProviderCall('letterSend', { to, msg: 'hello from the shipped wallet' }).then((r) => JSON.stringify(r), (e) => 'ERR ' + String(e && (e.message || e))), new Promise((r) => setTimeout(() => r('ERR the wallet gave no answer to letterSend within ' + ms / 1000 + ' s'), ms))]), [String(ARGS.to || ''), 180000]);
    step('a private letter is sealed and relayed', !/^ERR/.test(sent), sent.slice(0, 160));
    return { sender: address };
  },
  // ⭐ NAMES (the `names` check, lane speed5-tests 2026-12-11: "a @username is ONE name on every node, and money sent to it reaches
  // its owner"): a new wallet reports its address (the simulator funds it), claims @ARGS.name from the Send screen's name panel once
  // its money shows, reports `claimed`, and STAYS OPEN — a payment to a name is answered by its owner's wallet (the payer asks the
  // published address for a one-time address by sealed letter, wallet `pay_name`). It then waits until its home reads ARGS.expect
  // USDm more than it held after the claim, spendable, and FINAL (nothing settling).
  async live_name_owner(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => /\S{40,}/.test((document.getElementById('homeAddress') || {}).textContent || ''), null, { timeout: 60000 });
    const address = (await page.textContent('#homeAddress')).trim();
    emit({ address });
    await page.click('.nav-item[data-view="wallet"]');
    const bal = () => page.evaluate(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) || 0);
    const funded = await page.waitForFunction(() => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) > 0,
      null, { timeout: ARGS.wait_ms || 600000, polling: 1000 }).then(() => true, () => false);
    step('the credit shows on the home screen', funded, await page.textContent('#homeBalance'));
    if (!funded) return { address };
    await page.click('.nav-item[data-view="send"]');
    await page.fill('#nameInput', String(ARGS.name || ''));
    const opened = await dialogAfter(page, '#btnClaimName');
    const text = await dialogText(page);
    step('claiming a @username opens one confirmation naming its yearly fee in dollars and that it is published', opened && /\$\s?\d/.test(text) && /published/.test(text), oneLine(text));
    await answerDialog(page, true);
    const claimed = await page.waitForFunction(() => /is yours/.test((document.getElementById('nameStatus') || {}).textContent || ''), null, { timeout: 180000, polling: 500 })
      .then(() => true, () => false);
    step('the @username is claimed', claimed, oneLine(await page.textContent('#nameStatus')));
    if (!claimed) return { address };
    await page.click('.nav-item[data-view="wallet"]');
    // the claim's fee settles first: the balance the payment is measured from is one with nothing settling
    const settled = await page.waitForFunction(() => { const s = document.getElementById('homeBalanceSub'); return !!s && !s.querySelector('.bal-pending'); },
      null, { timeout: ARGS.wait_ms || 600000, polling: 1000 }).then(() => true, () => false);
    step('the claim fee settles (nothing pending on home)', settled, oneLine(await page.textContent('#homeBalanceSub')));
    const before = await bal();
    emit({ claimed: String(ARGS.name || '') });
    const want = before + Number(ARGS.expect || 0) - 1e-9;
    const got = await page.waitForFunction((w) => parseFloat(((document.getElementById('homeBalance') || {}).textContent || '').replace(/[^0-9.]/g, '')) >= w,
      want, { timeout: ARGS.wait_ms || 600000, polling: 500 }).then(() => true, () => false);
    step('the payment to @' + ARGS.name + ' shows on its owner\'s home, spendable', got, `${before} → ` + await page.textContent('#homeBalance'));
    if (!got) return { address };
    const fin = await page.waitForFunction(() => {
      const s = document.getElementById('homeBalanceSub');
      return !!s && /\blive\b/.test(s.textContent || '') && !s.querySelector('.bal-pending');
    }, null, { timeout: ARGS.wait_ms || 600000, polling: 500 }).then(() => true, () => false);
    step('the payment to @' + ARGS.name + ' reads FINAL on its owner\'s home', fin, oneLine(await page.textContent('#homeBalanceSub')));
    return { address };
  },
  async delegate_sat(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="governance"]');
    await page.waitForSelector('#delegateCard');
    await page.waitForFunction(() => /no delegated SAT/.test(document.getElementById('delegateList').textContent));
    step('a new wallet lists no delegation', true);
    await page.click('#btnDelegate');
    await pause(200);
    const noAmt = (await page.textContent('#delegateStatus')).trim();
    step('Delegate with no amount is refused on screen, with no dialog', /Enter a SAT amount/.test(noAmt) && !(await page.$('[role="dialog"]')), noAmt);
    await page.fill('#delegateAmount', '0.5');
    const opened = await dialogAfter(page, '#btnDelegate');
    const text = await dialogText(page);
    step('Delegate opens a confirmation naming $0.00, the 21 days and the slash risk', opened && /\$0\.00/.test(text) && /21 days/.test(text) && /slashed/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel sends nothing', !valueInvokes.some((v) => v.cmd === 'wallet_delegate_sat') && !(await page.$('[role="dialog"]')));
    const again = await dialogAfter(page, '#btnDelegate');
    await answerDialog(page, true);
    await pause(300);
    step('confirming sends the delegation through the same dialog', again && valueInvokes.some((v) => v.cmd === 'wallet_delegate_sat'));
    const un = await dialogAfter(page, '#btnUndelegate');
    const unText = await dialogText(page);
    step('The synthetic 0.5 SAT holding opens its own confirmation naming the 21 days',
      un && unText.includes('Undelegate 0.5 SAT?') && unText.includes('ab'.repeat(32)) && /21-day/.test(unText) && /\$0\.00/.test(unText), oneLine(unText));
    await answerDialog(page, true);
    await pause(300);
    return { delegated: again, undelegated: un };
  },
  // §BR-3 17.6 STAKE USDm (R7 Earn): a new wallet's Stake is enabled with Claim and Unstake disabled (nothing staked); Stake
  // with no amount is refused on screen; Stake opens ONE confirmation naming the dollars, unstake-any-time and the fee pool,
  // Cancel sends nothing, confirming sends the stake.
  async stake_usdm(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="earn"]');
    await page.waitForFunction(() => { const b = document.getElementById('btnStake'); return b && !b.disabled; });
    const dis = await page.evaluate(() => [document.getElementById('btnClaimReward').disabled, document.getElementById('btnUnstake').disabled]);
    step('a new wallet can stake, and Claim and Unstake are disabled with nothing staked', dis[0] && dis[1], JSON.stringify(dis));
    await page.click('#btnStake');
    await pause(200);
    const noAmt = (await page.textContent('#stakeStatus')).trim();
    step('Stake with no amount is refused on screen, with no dialog', /positive amount/.test(noAmt) && !(await page.$('[role="dialog"]')), noAmt);
    await page.fill('#stakeAmount', '5');
    const opened = await dialogAfter(page, '#btnStake');
    const text = await dialogText(page);
    step('Stake opens a confirmation naming $5.00, unstake any time and the fee pool', opened && /\$5\.00/.test(text) && /unstake/.test(text) && /network fees/.test(text), oneLine(text));
    await answerDialog(page, false);
    await pause(300);
    step('Cancel sends nothing', !valueInvokes.some((v) => v.cmd === 'wallet_stake') && !(await page.$('[role="dialog"]')));
    const again = await dialogAfter(page, '#btnStake');
    await answerDialog(page, true);
    await pause(300);
    step('confirming sends the stake through the same dialog', again && valueInvokes.some((v) => v.cmd === 'wallet_stake'));
    return { staked: again };
  },
  // R7 F12: the merchant sees the POS fee (0.5 %, beside the card networks' 2–3 %) before charging anyone.
  async pos_fee_shown(page) {
    await createWallet(page);
    const html = await page.evaluate(() => { const n = document.getElementById('posFeeNote'); const e = document.getElementById('posEntry');
      return { text: n ? n.textContent : '', inEntry: !!(n && e && e.contains(n)) }; });
    step('the POS fee note sits on the entry screen, before any charge', html.inEntry, JSON.stringify(html));
    step('it names the 0.5 % fee and the card networks\' 2–3 %', /0\.5%/.test(html.text) && /2–3%/.test(html.text), html.text);
    return html;
  },
  // R7 F14: the Updates card reads the core: up to date (no release three builders attest), never an install button.
  async update_card(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="settings"]');
    await page.waitForFunction(() => /Up to date|Update available|could not check/.test(document.getElementById('updateState').textContent));
    const state = (await page.textContent('#updateState')).trim();
    step('the Updates card shows the core\'s answer', /Up to date \(v\d/.test(state), state);
    step('with nothing attested there is nothing to install', await page.$eval('#btnVerifyRelease', (b) => b.classList.contains('hidden')));
    step('the card was filled by the core\'s own command', invoked.includes('wallet_update_status'));
    return { state };
  },
  // R7 F15: the miner card shows the miner pool's payout in plain language beside "Bond my rewards".
  async miner_pool_shown(page) {
    await createWallet(page);
    await page.click('.nav-item[data-view="governance"]');
    await page.waitForFunction(() => !/Miner pool: —$/.test(document.getElementById('minerPoolLine').textContent));
    const line = (await page.textContent('#minerPoolLine')).trim();
    step('the miner pool line names its payout in plain language (or says plainly the node has not answered)', /per block this quarter|no payout this quarter yet|node has not answered/.test(line), line);
    step('Bond my rewards sits on the same card, off by default', (await page.textContent('#bondRewardsState')).trim() === 'off');
    return { line };
  },
  async create_opens_home(page) {
    await page.goto(ORIGIN + '/index.html');
    await page.click('#btnCreate');
    await page.waitForSelector('#screen-create:not(.hidden)');
    const t0 = Date.now();
    await page.waitForSelector('#createSeed:not(.hidden)');
    const genMs = Date.now() - t0;
    const words = await seedWords(page);
    step('the phrase shown has 24 words', words.length === 24, words.length + ' words');
    step('the continue button appears only after the phrase', await page.isVisible('#btnContinueCreate'));
    await page.click('#btnContinueCreate');
    await page.waitForSelector('#screen-home:not(.hidden)');
    step('home opens', true);
    await page.click('.nav-item[data-view="receive"]');
    await page.waitForFunction(() => {
      const t = document.getElementById('homeAddress').textContent.trim();
      return t && t !== '—';
    });
    const address = (await page.textContent('#homeAddress')).trim();
    step('the Receive view shows an address', address.length > 0, address.length + ' chars');
    return { address_shown: address, generate_ms: genMs };
  },
};

const result = { t: 'result', flow: FLOW, ok: false, steps, stray_requests: [], page_errors: [] };
let browser;
let stopSimClock = async () => {};
try {
  if (!FLOWS[FLOW]) throw new Error('no such flow: ' + FLOW);
  // ⭐ SHARED-BROWSER (lane speed5-tests, 2026-12-11; user that day: "make it where i can run all of the ecosystem proofs at the same
  // time almost instantly in the netsim … make it limitless"): when the run offers one browser (UI_PIN_BROWSER_WS, Playwright's own
  // launchServer/connect, started once by net/sim_proof.py through ui-pins/browser_server.mjs) this flow joins it and works only in
  // its own contexts, as it always has (cookies, storage and routes are per context), and closing disconnects it, which closes
  // exactly its contexts. Without it, a browser of its own, as before. MEASURED why: every UI quick proof launched a whole Chromium
  // (several processes, hundreds of MB), so 30 at once was a memory wall no prover double removes.
  browser = process.env.UI_PIN_BROWSER_WS ? await chromium.connect(process.env.UI_PIN_BROWSER_WS) : await chromium.launch({ headless: true });
  // ⭐ PHONE (lane speed5-tests, 2026-12-11; the `phone` check's netsim form): ARGS.viewport "phone" opens the shipped page as an
  // iPhone shows it (390 x 844 points, 3x, touch, a mobile browser), the layout the iOS app's web view renders; else the desktop's.
  const phone = ARGS.viewport === 'phone';
  // The desktop wallet repaints its sky for every simulated animation frame.
  // Use its shipped static background for timed cash and swap flows. Every
  // wallet timer still fires via runFor, including wallet and node refreshes.
  const timedMoney = ['live_send','live_send_change','live_send_max','live_receive_final','live_restore','live_fund_report',
    'live_coin_swaps','live_native_swaps'].includes(FLOW) && simNow() !== null;
  const ctx = await browser.newContext(phone
    ? { viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true }
    : { viewport: { width: 1280, height: 860 }, ...(timedMoney ? {reducedMotion:'reduce'} : {}) });
  ctx.setDefaultTimeout(STEP_TIMEOUT_MS);
  stopSimClock = await followSimClock(ctx, true);
  await ctx.route('**/*', async (route) => {
    const u = new URL(route.request().url());
    if (SITE_HOST && u.origin === SITE_HOST) return route.continue();
    if (u.origin !== ORIGIN) {
      result.stray_requests.push(u.href);
      return route.abort();
    }
    const rel = path.normalize(decodeURIComponent(u.pathname === '/' ? '/index.html' : u.pathname));
    const file = path.join(DIST, rel);
    if (!file.startsWith(DIST + path.sep)) return route.abort();
    try {
      let body = await readFile(file);
      if (PLANT && path.basename(file) === 'app.js') {
        const [from, to] = PLANTS[PLANT] || [];
        const src = body.toString('utf8');
        if (!from || !src.includes(from)) throw new Error('the plant ' + PLANT + ' found nothing to change');
        body = Buffer.from(src.split(from).join(to), 'utf8');
      }
      return route.fulfill({ status: 200, body, contentType: MIME[path.extname(file)] || 'application/octet-stream' });
    } catch (_) {
      return route.fulfill({ status: 404, body: '' });
    }
  });
  await ctx.exposeFunction('__uiPinInvoke', async (cmd, args, dialog) => {
    if (VALUE.includes(cmd)) valueInvokes.push(governanceChoices.some(([, ,write])=>cmd===write)
      ? {cmd,dialog,on:args?.on} : {cmd,dialog});
    if (cmd==='wallet_sell_sat') {
      const record={request:args};
      satSaleRequests.push(record);
      record.reply=await invoke(cmd,args);
      return record.reply;
    }
    if (FLOW === 'live_borrow') {
      if (cmd === 'wallet_borrow_options') return loanOffers = await invoke(cmd,args);
      if (cmd === 'wallet_borrow_open') {
        const record={request:args};
        borrowOpens.push(record);
        record.reply=await invoke(cmd,args);
        return record.reply;
      }
      if (cmd === 'wallet_borrow_positions') return loanSnapshot = await invoke(cmd,args);
      if (cmd === 'wallet_borrow_close') {
        const record={request:args};
        borrowCloses.push(record);
        record.reply=await invoke(cmd,args);
        return record.reply;
      }
    }
    if (FLOW === 'live_stake' && ['wallet_stake','wallet_claim_stake_reward','wallet_unstake'].includes(cmd)) {
      const record = {cmd, request:args};
      stakeRequests.push(record);
      record.reply = await invoke(cmd,args);
      return record.reply;
    }
    if (FLOW === 'live_web3_connect' && cmd === 'dapp_provider_create_token') {
      const reply = await invoke(cmd,args);
      web3Creations.push(reply);
      return reply;
    }
    if (FLOW === 'live_governance' && ['wallet_governance','wallet_propose','wallet_gov_vote'].includes(cmd)) {
      const record = {cmd, request:args};
      governanceRequests.push(record);
      record.reply = await invoke(cmd,args);
      return record.reply;
    }
    if (cmd === 'wallet_reclaim_deposit_quote' || cmd === 'wallet_reclaim_deposit') {
      const record = {cmd, request:args};
      refundRequests.push(record);
      record.reply = await invoke(cmd, args);
      return record.reply;
    }
    if (FLOW === 'live_zec_holding') {
      // Observe the read used by the page, without starting a second light client sync.
      if (cmd === 'wallet_zec_holding') {
        try { zecCard = await invoke(cmd, args); return zecCard; }
        catch (e) { zecCard = null; throw e; }
      }
      if (cmd === 'wallet_qr_svg' && args?.data?.startsWith('zcash:')) zecQrInput = args.data;
    }
    if (cashPress !== null && (cmd === 'wallet_balance' || cmd === 'wallet_support_fee')) {
      const start = cashPress;
      const name = cmd === 'wallet_balance' ? 'balance' : 'fee setting';
      paymentPhase(name + ' requested');
      try {
        const reply = await invoke(cmd, args);
        if (cashPress === start) paymentPhase(name + (cmd === 'wallet_balance' && reply?.balance_verified !== true ? ' unverified' : ' returned'));
        return reply;
      } catch (e) {
        if (cashPress === start) paymentPhase(name + ' failed');
        throw e;
      }
    }
    if (/^wallet_[a-z0-9]+_swap$/.test(cmd) && args?.to) {
      const order = { cmd, request: args };
      swapCommands.push(order);
      order.reply = await invoke(cmd, args);
      return order.reply;
    }
    if (cmd === 'wallet_pot_buy' || (cmd === 'wallet_repayment_pot' && args?.spendAtomic != null)) {
      const record = {cmd, request:args};
      potRequests.push(record);
      record.reply = await invoke(cmd, args);
      return record.reply;
    }
    if (/^wallet_(eth|sol|zec|xmr)_send(_quote)?$/.test(cmd)) {
      const record = { cmd, request: args };
      nativeRequests.push(record);
      record.reply = await invoke(cmd, args);
      return record.reply;
    }
    if (cmd === 'wallet_balance' && governanceSpendRead) {
      const read = governanceSpendRead;
      const serial = read.serial = (read.serial || 0) + 1;
      const balance = await invoke(cmd, args);
      if (read.serial === serial) read.balance = balance;
      return balance;
    }
    if (cmd === 'wallet_delegate_sat' || cmd === 'wallet_undelegate_sat') {
      const record = { cmd, request: args };
      (cmd === 'wallet_delegate_sat' ? delegationRequests : withdrawalRequests).push(record);
      record.reply = await invoke(cmd, args);
      return record.reply;
    }
    if (cmd === 'wallet_earn_deposit' || cmd === 'wallet_earn_deposit_coin') {
      const record = {cmd, request:args};
      earnDeposits.push(record);
      record.reply = await invoke(cmd,args);
      return record.reply;
    }
    if (cmd === 'wallet_earn_withdraw') {
      const record = {cmd,request:args};
      earnExits.push(record);
      record.reply = await invoke(cmd,args);
      return record.reply;
    }
    if (cmd === 'wallet_my_bond' && args?.reviewOnly === true) {
      const read = await invoke(cmd, args);
      exitReads.push(read);
      return read;
    }
    if (cmd === 'wallet_bond_sat' || cmd === 'wallet_become_validator' || cmd === 'wallet_unbond') {
      const record = { cmd, request: args };
      if (cmd === 'wallet_bond_sat') record.balance = governanceSpendRead?.balance;
      (cmd === 'wallet_unbond' ? unbondRequests : cmd === 'wallet_bond_sat' ? bondRequests : validatorRequests).push(record);
      record.reply = await invoke(cmd, args);
      return record.reply;
    }
    if (cmd === 'wallet_btc_send_quote' || cmd === 'wallet_btc_send') {
      const record = { cmd, request: args };
      bitcoinRequests.push(record);
      record.reply = await invoke(cmd, args);
      return record.reply;
    }
    if (cmd === 'wallet_send_sat' || cmd === 'wallet_send_asset') {
      const transfer = { cmd, request: args };
      assetSends.push(transfer);
      transfer.reply = await invoke(cmd, args);
      return transfer.reply;
    }
    if ((cmd !== 'wallet_send' && cmd !== 'dapp_provider_transfer') || ARGS.fee_atomic === undefined) return invoke(cmd, args);
    const sent = { cmd, request: args };
    cashSends.push(sent);
    sent.reply = await invoke(cmd, args);
    return sent.reply;
  });
  await ctx.addInitScript(installDialogObserver);
  await ctx.addInitScript((value) => {
    window.__uiPinListeners = {};
    window.__TAURI__ = { core: { invoke: (cmd, args) => {
      let d = null;
      if (value.includes(cmd)) d = window.__uiPinTakeReview(cmd, args);
      return window.__uiPinInvoke(cmd, args === undefined ? {} : args, d);
    } },
    // the app's event channel: the page registers, the harness delivers what the core emits
    event: { listen: (name, cb) => { (window.__uiPinListeners[name] = window.__uiPinListeners[name] || []).push(cb); return Promise.resolve(() => {}); } } };
  }, VALUE);
  await ctx.addInitScript((host) => { if (host) window.__MONEROUSD_SITE_HOST__ = host; }, SITE_HOST);
  const page = await ctx.newPage();
  walletPage = page;
  page.on('pageerror', (e) => result.page_errors.push(String(e && e.message || e)));
  // ⭐ COIN-SHELF (2026-12-02): a coin that holds nothing sits in the wallet's "Add a coin" list, shut. A person reaches its Receive, Send
  // or Swap by tapping that list's arrow first, so a tap on one of a coin's buttons taps the arrow first when the button is not on
  // screen (a real click on the real arrow; nothing is forced visible, and a button the list does not reveal still fails its click).
  // ⭐ SHUT-SHELF (lane eco, 2026-12-07): "not on screen" is read from the list itself — the button sits inside #coinsMoreInner while
  // the arrow says the list is shut — never from `page.isVisible`. Playwright counts a box clipped to nothing by the shut list's 0fr row
  // (and inert) as VISIBLE, so the arrow was never tapped and the click waited out its 15 s while the card and the arrow took it
  // (MEASURED lap 13c 07:19, ui-live-native-swaps: "#coinsMore intercepts pointer events"; no shelf flow had passed since 12-02).
  const COIN_BUTTON = /^#(btnBtc|btnXmr|eth|sol|zec)(Receive|Send|Swap)$/;
  const rawClick = page.click.bind(page);
  const inShutShelf = (sel) => page.$eval(sel, (el) => {
    const more = document.getElementById('coinsMore');
    return !!(el.closest('#coinsMoreInner') && more && !more.hidden && more.getAttribute('aria-expanded') !== 'true');
  }).catch(() => false);
  page.click = async (sel, opts) => {
    if (typeof sel === 'string' && COIN_BUTTON.test(sel) && await inShutShelf(sel)) {
      await rawClick('#coinsMore');
      // the list opens over .4 s and its coins fade in after up to .2 s: the click below waits until the button is stable and on top
    }
    return rawClick(sel, opts);
  };
  try {
    const facts = await FLOWS[FLOW](page);
    Object.assign(result, facts || {});
  } finally {
    const bare = valueInvokes.filter((v) => !(v.dialog && /\$\s?\d/.test(v.dialog.text) && v.dialog.warning.trim().length > 20));
    step('every value-moving invoke followed a click in a dialog showing dollars and a warning', bare.length === 0,
      bare.map((v) => v.cmd + (v.dialog ? ' missing price or warning' : ' no confirmation')).join(' | '));
  }
  step('the page made no request outside its own origin', result.stray_requests.length === 0, result.stray_requests.join(' '));
  step('no uncaught page error', result.page_errors.length === 0, result.page_errors.join(' | '));
  result.ok = steps.length > 0 && steps.every((s) => s.ok);
} catch (e) {
  step('the flow ran to its end', false, e && e.message || e);
  result.ok = false;
} finally {
  result.invoked = invoked;
  // A running clock command can wait for a page callback until its context closes.
  // Stop scheduling ticks and close this driver's connection together. The result must
  // reach stdout in full, even when cleanup fails or a large reply fills the pipe.
  let watchdog;
  try {
    await Promise.race([
      Promise.all([stopSimClock(), browser?.close()]),
      new Promise((_, reject) => {
        watchdog = setTimeout(() => reject(new Error('cleanup deadline')), 5000);
      })
    ]);
  } catch {
    result.ok = false;
    step('driver cleanup completed', false, 'browser or simulation clock did not shut down cleanly');
  } finally {
    clearTimeout(watchdog);
  }
  if (result.page_errors.length || result.stray_requests.length) result.ok = false;
  await new Promise((resolve, reject) => {
    process.stdout.write(JSON.stringify(result) + '\n', err => err ? reject(err) : resolve());
  });
  process.exit(0);
}
