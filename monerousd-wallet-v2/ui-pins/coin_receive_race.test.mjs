// ⛔ COIN-RECEIVE-RACE PIN (lane o1, 2026-12-01). The page's OWN holding code (dist/app.js, extracted by its text, never a copy) is run
// with a minimal DOM: the holding's first render is still waiting on the wallet core when the person taps Receive. The panel must show
// the person's own address and its QR, never "no … address to show yet". Three sites, one rule: `coinHolding` (ETH, SOL, ZEC),
// `renderBtcHolding` + `btcReceive`, `renderXmrHolding` + `xmrReceive`. MEASURED why (run 26, a25044885, ui-live-sol-holding): Receive
// showed no address in 120 s; the flow's record holds no wallet_sol_holding call of the click's own and no wallet_qr_svg, while the
// ETH run's Receive made both. Run: node ui-pins/coin_receive_race.test.mjs [app.js]  (exit 0 = every site passes, 1 = a race).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const appPath = process.argv[2] || path.join(here, '..', 'dist', 'app.js');
const app = fs.readFileSync(appPath, 'utf8');

// the text of the top-level declaration that starts with `head`, by brace depth (a `let` line is taken whole)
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

async function site(name, ids, heads, cmd, wire) {
  const els = {};
  const mk = (id) => (els[id] = { id, textContent: '', innerHTML: '', listeners: {}, addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); } });
  ids.forEach(mk);
  // No open amount fields in this receive/card scenario.
  const document = {
    querySelectorAll(selector) {
      if (selector !== ".amt-field[data-ticker]:not([data-tag])") throw Error('Unexpected selector ' + selector);
      return [];
    },
    getElementById: (id) => els[id] || null };
  const state = { net:'testnet', holdings:{ net:'testnet', reads:{} } };
  let release;
  const slow = new Promise((r) => { release = r; });
  const calls = [];
  const walletCore = async (c) => { calls.push(c); if (c === cmd) { await slow; return { receive_address: 'ADDR-' + name + '-0123456789abcdefghijk', usd: null, network: 'regtest' }; } return {}; };
  let qr = false;
  const store = {};
  const localStorage = { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
  const env = { document, state, walletCore, localStorage, usdText: (v) => '$' + v, escapeHtml: (s) => String(s),
    depositBlockHtml: (t, a) => '<div class="addr-box">' + a + '</div>', fillDepositBlock: () => { qr = true; } };
  // PRICE-INSTANT (2026-12-02): the holding renders paint through the page's shared price helpers, taken with them when present
  heads = PRICE_HELPERS.filter((h) => app.includes(h)).concat(heads);
  const parts = heads.map(textOf);
  if (parts.some((p) => p == null)) return { name, ok: false, why: 'a function was not found: ' + heads.filter((h, i) => parts[i] == null).join(', ') };
  const api = new Function(...Object.keys(env), parts.join('\n') + '\n' + wire)(...Object.values(env));
  api.render();                                         // the page's own first render: in flight, waiting on the wallet core
  const tapped = api.receive();                          // the person taps Receive before that answer arrives
  await new Promise((r) => setTimeout(r, 10));
  release();
  await tapped; await new Promise((r) => setTimeout(r, 20));
  const panel = els[api.panel].innerHTML;
  return { name, ok: /addr-box">ADDR-/.test(panel) && qr, why: panel.slice(0, 90) + ' | QR ' + qr + ' | calls ' + calls.join(',') };
}

// RECEIVE-WAITS-BY-ITSELF (2026-12-07): every Receive goes through the page's shared `receiveWhenReady`, taken with it when present
const PRICE_HELPERS = ['const _px = {};', 'function priceRemembered(', 'function priceRemember(', 'function heldRemembered(', 'function heldRemember(',
  'function heldKey(', 'function holdingCurrent(', 'function readHolding(',
  'function coinPrice(', 'function holdingUsdLine(', 'async function paintHolding(', 'const RECEIVE_RETRY_MS', 'let _receiveWaits',
  'async function receiveWhenReady('];

// the declarations of one coin's holding, each named by exactly one form (an `async` render before the fix, a plain one and its
// `…Now` after), so no text is taken twice
function heads(C) {
  const r = `render${C}Holding(`;
  return [`let _${C.toLowerCase()}HoldingAt`, app.includes(`async function ${r}`) ? `async function ${r}` : `function ${r}`].filter(h => app.includes(h))
    .concat(app.includes(`async function render${C}HoldingNow(`) ? [`async function render${C}HoldingNow(`] : [])
    .concat([`async function ${C.toLowerCase()}Receive() {`]);
}

const results = [
  await site('SOL (coinHolding)', ['solAmt', 'solUsd', 'solSub', 'solPanel', 'solReceive', 'solSend'], ['function coinHolding(c) {'], 'wallet_sol_holding',
    `const render = coinHolding({ id: 'sol', coin: 'SOL', name: 'SOL', chain: 'Solana', key: 'sol', arg: 'sol', digits: 9, cmd: 'wallet_sol_holding', quote: 'q', send: 's' });
     return { render: () => render(false), receive: () => { document.getElementById('solReceive').listeners.click.forEach((f) => f()); return new Promise((r) => setTimeout(r, 30)); }, panel: 'solPanel' };`),
  await site('BTC', ['btcHoldingAmt', 'btcHoldingSub', 'btcHoldingUsd', 'btcHoldingPanel'], heads('Btc'), 'wallet_btc_holding',
    `return { render: () => renderBtcHolding(false), receive: () => btcReceive(), panel: 'btcHoldingPanel' };`),
  await site('XMR', ['xmrHoldingAmt', 'xmrHoldingSub', 'xmrHoldingUsd', 'xmrHoldingPanel'], heads('Xmr'), 'wallet_xmr_holding',
    `return { render: () => renderXmrHolding(false), receive: () => xmrReceive(), panel: 'xmrHoldingPanel' };`),
];
for (const r of results) console.log((r.ok ? 'PASS ' : 'FAIL ') + r.name + ': ' + r.why);
process.exit(results.every((r) => r.ok) ? 0 : 1);
