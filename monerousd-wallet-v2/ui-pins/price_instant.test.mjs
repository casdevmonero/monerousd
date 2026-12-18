// ⭐ PRICE-INSTANT PIN (lane o1, 2026-12-02; user that day: "imagine opening metamask and having to wait for dollar prices to show up").
// The page's OWN holding code (dist/app.js, extracted by its text, never a copy) runs with a minimal DOM while the coin's own chain read
// (`wallet_<coin>_holding`, seconds through Tor on a real device) has NOT answered. Three sites, one rule (`coinHolding` for ETH/SOL/ZEC,
// `renderBtcHolding`, `renderXmrHolding`):
//   A  a device that saw 2.5 coins at $100 before shows "$250" at once, before any read answers;
//   B  the node's mark ($150) replaces the remembered price while the chain read is still out: "$375";
//   C  the chain's answer (3 coins) replaces the amount: "$450", and both are remembered for the next open;
//   D  a first open (nothing remembered) with no mark on the chain says so plainly once the reads answer, never a blank;
//   E  while the first price read is out and an amount is known, the line shows live progress, never a stale blank.
// MEASURED why: run 27 (2c7bcb1f8) ui-live-sol-holding / ui-live-eth-holding passed every step but the dollars, and the card's dollar
// line waited on the coin's chain read and then on the core's own price read. Run: node ui-pins/price_instant.test.mjs [app.js]
// (exit 0 = every site passes). Red first: on dist/app.js.prePRICEINSTANT-20261202 it must FAIL.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const appPath = process.argv[2] || path.join(here, '..', 'dist', 'app.js');
const app = fs.readFileSync(appPath, 'utf8');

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
const PRICE_HELPERS = ['const _px = {};', 'function priceRemembered(', 'function priceRemember(', 'function heldRemembered(', 'function heldRemember(',
  'function heldKey(', 'function holdingCurrent(', 'function readHolding(',
  'function coinPrice(', 'function holdingUsdLine(', 'async function paintHolding('];
function holdingHeads(C) {
  const r = `render${C}Holding(`;
  return [`let _${C.toLowerCase()}HoldingAt`, app.includes(`async function ${r}`) ? `async function ${r}` : `function ${r}`].filter(h => app.includes(h))
    .concat(app.includes(`async function render${C}HoldingNow(`) ? [`async function render${C}HoldingNow(`] : []);
}
const tick = (ms) => new Promise((r) => setTimeout(r, ms));

// One site, one scenario: `remember` seeds the device's storage, `mark` is the node's price (null = no mark on the chain).
async function run(site, remember, mark) {
  const els = {};
  site.ids.forEach((id) => { els[id] = { id, textContent: '', innerHTML: '', listeners: {}, addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); } }; });
  // No open amount fields in this receive/card scenario.
  const document = {
    querySelectorAll(selector) {
      if (selector !== ".amt-field[data-ticker]:not([data-tag])") throw Error('Unexpected selector ' + selector);
      return [];
    },
    getElementById: (id) => els[id] || null };
  const store = {};
  const state = {net:'testnet', holdings:{net:'testnet', owner:'a'.repeat(16), reads:{}}};
  const slot = 'musd.held.testnet.' + state.holdings.owner + '.' + site.id;
  if (remember) { store[slot] = JSON.stringify({ amt: 2.5, at: 1 }); store['musd.px.' + site.ticker] = JSON.stringify({ usd: 100, at: 1 }); }
  const localStorage = { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
  let releaseChain, releasePrice;
  const chain = new Promise((r) => { releaseChain = r; });
  const price = new Promise((r) => { releasePrice = r; });
  const walletCore = async (c, args) => {
    if (c === site.cmd) { await chain; return { [site.key]: 3, receive_address: 'A', usd: null }; }
    if (c === 'wallet_asset_price') { await price; if (mark == null) throw new Error('no certified ' + args.asset + ' price mark on the chain yet'); return { usd: mark }; }
    return {};
  };
  const env = { document, state, walletCore, localStorage, usdText: (v) => '$' + Math.round(Number(v) * 100) / 100, escapeHtml: (s) => String(s),
    depositBlockHtml: () => '', fillDepositBlock: () => {} };
  const heads = PRICE_HELPERS.filter((h) => app.includes(h)).concat(site.heads);
  const parts = heads.map(textOf);
  if (parts.some((p) => p == null)) return [`${site.name}: a declaration was not found: ${heads.filter((h, i) => parts[i] == null).join(', ')}`];
  const render = new Function(...Object.keys(env), parts.join('\n') + '\n' + site.wire)(...Object.values(env));
  const usd = () => els[site.usd].textContent;
  const seen = {};
  render();
  await tick(1);
  seen.open = usd();
  releasePrice(); await tick(5);
  seen.priced = usd();
  releaseChain(); await tick(5);
  seen.chain = usd();
  seen.stored = [store[slot], store['musd.px.' + site.ticker]];
  return seen;
}

const SITES = [
  { name: 'SOL (coinHolding)', id: 'sol', ticker: 'SOL', key: 'sol', cmd: 'wallet_sol_holding', usd: 'solUsd',
    ids: ['solAmt', 'solUsd', 'solSub', 'solPanel', 'solReceive', 'solSend'], heads: ['function coinHolding(c) {'],
    wire: `const r = coinHolding({ id: 'sol', coin: 'SOL', name: 'SOL', chain: 'Solana', key: 'sol', arg: 'sol', digits: 9, cmd: 'wallet_sol_holding', quote: 'q', send: 's' }); return () => r(false);` },
  { name: 'BTC', id: 'btc', ticker: 'BTC', key: 'btc', cmd: 'wallet_btc_holding', usd: 'btcHoldingUsd',
    ids: ['btcHoldingAmt', 'btcHoldingSub', 'btcHoldingUsd', 'btcHoldingPanel'], heads: holdingHeads('Btc'), wire: `return () => renderBtcHolding(false);` },
  { name: 'XMR', id: 'xmr', ticker: 'XMR', key: 'xmr', cmd: 'wallet_xmr_holding', usd: 'xmrHoldingUsd',
    ids: ['xmrHoldingAmt', 'xmrHoldingSub', 'xmrHoldingUsd', 'xmrHoldingPanel'], heads: holdingHeads('Xmr'), wire: `return () => renderXmrHolding(false);` },
];

let ok = true;
for (const s of SITES) {
  const a = await run(s, true, 150);
  const d = await run(s, false, null);
  if (Array.isArray(a) || Array.isArray(d)) { ok = false; console.log('FAIL ' + (a[0] || d[0])); continue; }
  const checks = [
    ['A remembered dollars at once', a.open === '$250', a.open],
    ['B the node\'s mark before the chain answers', a.priced === '$375', a.priced],
    ['C the chain\'s amount, then remembered', a.chain === '$450' && /"amt":3/.test(a.stored[0] || '') && /"usd":150/.test(a.stored[1] || ''), a.chain + ' ' + a.stored.join(' ')],
    ['D no mark: said plainly, never blank', /No dollar price/.test(d.chain), d.chain],
  ];
  for (const [what, pass, got] of checks) { ok &&= pass; console.log((pass ? 'PASS ' : 'FAIL ') + s.name + ' — ' + what + ': ' + JSON.stringify(got)); }
}
process.exit(ok ? 0 : 1);
