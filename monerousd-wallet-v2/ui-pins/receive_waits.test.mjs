// ⛔ RECEIVE-WAITS-BY-ITSELF PIN (lane eco, 2026-12-07; pillar 9 NOTHING MANUAL). The page's OWN holding code (dist/app.js, cut out by its
// text, never a copy) runs with a minimal DOM. The wallet core REFUSES the holding's first two reads (as it does while Monero's own
// wallet program starts: "the Monero wallet did not answer within 60 s") and names an address at the third. Receive is tapped ONCE and
// nothing else is touched. Every site must:
//   1. say what it waits on while it waits (the core's own words are in the panel);
//   2. end showing the person's own address and its QR, with no second tap;
//   3. leave alone a panel the person moved on to while it waited (a Send form), and stop asking the core.
// Three sites, one rule: `coinHolding` (ETH, SOL, ZEC), `btcReceive`, `xmrReceive`.
// MEASURED why: lap14_a ui-live-native-swaps (1d81063e0, 2026-12-07 10:51) — "Receive XMR shows the person's own address" FAILED with no
// address in 180 s: the panel said "try ↻ Refresh" and asked nothing again.
// Run: node ui-pins/receive_waits.test.mjs [app.js]   (exit 0 = every site passes, 1 = a site needs a person's tap)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const appPath = process.argv[2] || path.join(here, '..', 'dist', 'app.js');
const app = fs.readFileSync(appPath, 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const REFUSAL = 'the Monero wallet did not answer within 60 s — nothing was read or sent';

// the text of the top-level declaration that starts with `head`, by brace depth (a `let`/`const` line is taken whole)
function textOf(head) {
  const start = app.indexOf(head);
  if (start < 0) return null;
  if (head.startsWith('let ') || head.startsWith('const ')) return app.slice(start, app.indexOf('\n', start) + 1);
  let depth = 0;
  for (let i = app.indexOf('{', start); i < app.length; i++) {
    if (app[i] === '{') depth++;
    else if (app[i] === '}') { depth--; if (depth === 0) return app.slice(start, i + 1); }
  }
  return null;
}

// the page's shared helpers, each taken when the page has it (the price helpers since PRICE-INSTANT; the receive wait since this fix,
// its retry pace shortened from seconds to 5 ms here so the pin runs in well under a second — the rule under test is unchanged)
const HELPERS = ['const _px = {};', 'function priceRemembered(', 'function priceRemember(', 'function heldRemembered(', 'function heldRemember(',
  'function heldKey(', 'function holdingCurrent(', 'function readHolding(',
  'function coinPrice(', 'function holdingUsdLine(', 'async function paintHolding(', 'const RECEIVE_RETRY_MS', 'let _receiveWaits',
  'async function receiveWhenReady('];

function heads(C) {
  const r = `render${C}Holding(`;
  return [`let _${C.toLowerCase()}HoldingAt`, app.includes(`async function ${r}`) ? `async function ${r}` : `function ${r}`].filter(h => app.includes(h))
    .concat(app.includes(`async function render${C}HoldingNow(`) ? [`async function render${C}HoldingNow(`] : [])
    .concat([`async function ${C.toLowerCase()}Receive() {`]);
}

// one site: `refusals` reads are refused before the core names an address (Infinity: it never does); `moveOn` puts a Send form in
// the panel after the first refusal, as a person who tapped Send would
async function run(name, ids, own, cmd, wire, refusals, moveOn) {
  const els = {};
  const mk = (id) => (els[id] = { id, textContent: '', innerHTML: '', listeners: {}, addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); } });
  ids.forEach(mk);
  // No open amount fields in this receive/card scenario.
  const document = {
    querySelectorAll(selector) {
      if (selector !== ".amt-field[data-ticker]:not([data-tag])") throw Error('Unexpected selector ' + selector);
      return [];
    },
    getElementById: (id) => els[id] || null, body: { contains: () => true } };
  const state = { net:'testnet', holdings:{ net:'testnet', reads:{} } };
  let reads = 0, qr = false;
  const seen = [];
  const store = {};
  const env = {
    document, state, localStorage: { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } },
    usdText: (v) => '$' + v, escapeHtml: (s) => String(s),
    depositBlockHtml: (t, a) => '<div class="addr-box">' + a + '</div>', fillDepositBlock: () => { qr = true; },
    walletCore: async (c) => {
      if (c !== cmd) return {};
      reads++;
      seen.push(els[api.panel].innerHTML);
      if (reads <= refusals) {
        if (moveOn && reads === 1) setTimeout(() => { els[api.panel].innerHTML = '<div id="sendForm">SEND</div>'; }, 0);
        throw new Error(REFUSAL);
      }
      return { receive_address: 'ADDR-' + name + '-0123456789abcdefghijk', usd: null, network: 'regtest' };
    },
  };
  const parts = HELPERS.filter((h) => app.includes(h)).concat(own).map(textOf);
  if (parts.some((p) => p == null)) return { ok: false, why: 'a function was not found: ' + own.filter((h) => textOf(h) == null).join(', ') };
  const code = parts.join('\n').replace(/const RECEIVE_RETRY_MS = \d+;/, 'const RECEIVE_RETRY_MS = 5;');
  const api = new Function(...Object.keys(env), code + '\n' + wire)(...Object.values(env));
  api.receive();                                     // ONE tap; nothing else is touched
  for (let t = 0; t < 400 && !/addr-box">ADDR-/.test(els[api.panel].innerHTML); t++) await sleep(5);
  await sleep(40);
  return { panel: els[api.panel].innerHTML, reads, qr, seen };
}

async function site(name, ids, own, cmd, wire) {
  const a = await run(name, ids, own, cmd, wire, 2, false);
  if (a.ok === false) return { name, ok: false, why: a.why };
  const filled = /addr-box">ADDR-/.test(a.panel) && a.qr;
  const said = a.seen.slice(1).some((p) => p.includes(REFUSAL));        // while it waited, the panel named the core's own refusal
  const b = await run(name, ids, own, cmd, wire, Infinity, true);
  const readsAtMove = 1;
  const leftAlone = b.panel === '<div id="sendForm">SEND</div>' && b.reads <= readsAtMove + 1;
  const ok = filled && said && leftAlone;
  return { name, ok, why: `address after ${a.reads} read(s) with no second tap: ${filled}` + ` | named what it waits on: ${said}` +
    ` | a Send form left alone and asking stopped: ${leftAlone} (${b.reads} read(s), panel ${JSON.stringify(b.panel.slice(0, 60))})` +
    (filled ? '' : ` | panel ${JSON.stringify(a.panel.slice(0, 90))}`) };
}

const results = [
  await site('SOL (coinHolding)', ['solAmt', 'solUsd', 'solSub', 'solPanel', 'solReceive', 'solSend'], ['function coinHolding(c) {'], 'wallet_sol_holding',
    `coinHolding({ id: 'sol', coin: 'SOL', name: 'SOL', chain: 'Solana', key: 'sol', arg: 'sol', digits: 9, cmd: 'wallet_sol_holding', quote: 'q', send: 's' });
     return { receive: () => document.getElementById('solReceive').listeners.click.forEach((f) => f()), panel: 'solPanel' };`),
  await site('BTC', ['btcHoldingAmt', 'btcHoldingSub', 'btcHoldingUsd', 'btcHoldingPanel'], heads('Btc'), 'wallet_btc_holding',
    `return { receive: () => btcReceive(), panel: 'btcHoldingPanel' };`),
  await site('XMR', ['xmrHoldingAmt', 'xmrHoldingSub', 'xmrHoldingUsd', 'xmrHoldingPanel'], heads('Xmr'), 'wallet_xmr_holding',
    `return { receive: () => xmrReceive(), panel: 'xmrHoldingPanel' };`),
];
for (const r of results) console.log((r.ok ? 'PASS ' : 'FAIL ') + r.name + ': ' + r.why);
process.exit(results.every((r) => r.ok) ? 0 : 1);
