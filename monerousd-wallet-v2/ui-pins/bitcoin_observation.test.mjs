// Synthetic wallet and price reads. Check the actual card and the value returned to Receive.
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import assert from 'node:assert/strict';
const app = readFileSync(new URL('../dist/app.js', import.meta.url), 'utf8');
const part = (a, b) => app.slice(app.indexOf(a), app.indexOf(b, app.indexOf(a)));
const card = ['btcHoldingAmt', 'btcHoldingUsd', 'btcHoldingSub'].reduce((o, k) => ({ ...o, [k]: {} }), {});
const state = { net:'testnet', holdings:{ net:'testnet', reads:{} },
  btcHolding: { btc: 1, sats: 100000000, receive_address: 'old' } };
let releasePrice, total, ready = false;
const price = new Promise(r => { releasePrice = r; });
const walletCore = async cmd => {
  if (cmd === 'wallet_asset_price') return price;
  assert.equal(cmd, 'wallet_btc_holding');
  if (!ready) throw new Error('Bitcoin scan pending');
  return { btc: 0.004, sats: 400000, arriving_sats: 0, receive_address: 'current' };
};
const refreshed = [];
const fields = ['BTC','XMR'].map(ticker => ({dataset:{ticker}}));
const render = runInNewContext(part('const AMT_HOLDING = ', ';') + ';\n' + part('const _px = {};', '// ⭐ TOTAL-USD') +
  part('function renderBtcHolding(', '// ⛔ RECEIVE-WAITS-BY-ITSELF') + '\nrenderBtcHolding', {
    document: {
      getElementById: id => card[id],
      querySelectorAll(selector) {
        assert.equal(selector, ".amt-field[data-ticker]:not([data-tag])");
        return fields;
      }
    },
    amtAvail: f => refreshed.push([f.dataset.ticker,state.btcHolding?.sats ?? null]), state, walletCore, usdText: v => '$' + v,
    setTotalPart: (key, value) => { total = value; }
  });
const cold = await render(true);
releasePrice({ usd: 50000 });
await new Promise(r => setImmediate(r));
assert.ok(!cold && !state.btcHolding, 'Receive reused an address after a failed scan');
assert.match(card.btcHoldingSub.textContent, /scan pending/);
assert.equal(total, null, 'late price restored stale holding');
assert.doesNotMatch(card.btcHoldingUsd.textContent, /50000/);
ready = true;
assert.equal((await render(true)).receive_address, 'current');
assert.equal(total, 200);
assert.deepEqual(refreshed, [['BTC',null], ['BTC',400000]], 'only the current holding refreshes the form, even after a failed read');
assert.equal(card.btcHoldingUsd.textContent, '$200');
console.log('PASS Bitcoin card waits for an observed balance and ignores late prices');
