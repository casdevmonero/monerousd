// Exercise the shipped amount box with local synthetic responses.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const app = readFileSync(new URL('../dist/app.js', import.meta.url), 'utf8');
const section = start => {
  const i = app.indexOf(start);
  assert.ok(i >= 0);
  return app.slice(i, app.indexOf('\n}', i) + 2);
};
const state = { btcSwapTo: 'USDm' };
let malformed = false;
const walletCore = async (cmd, args) => {
  assert.equal(cmd, 'wallet_coin_max');
  assert.equal(args.coin, 'BTC');
  const pool = args.purpose === 'pool';
  return { coin: 'BTC', purpose: args.purpose === 'send' ? 'send' : 'swap', atomic_unit: '100000000',
    max_units: pool ? '997778' : '999778', fee_units: malformed ? '0' : pool ? '2222' : '222', max: 1 };
};
const max = runInNewContext([section('const AMT_DIGITS ='), section('function atomicDecimal('),
  section('async function amtMax('), 'amtMax'].join('\n'), { state, walletCore });
assert.equal((await max('BTC', 'send')).text, '0.00999778');
assert.equal((await max('BTC', 'swap')).feeText, '0.00000222');
state.btcSwapTo = 'SAT';
const swap = await max('BTC', 'swap');
assert.equal(swap.text, '0.00997778');
assert.equal(swap.feeText, '0.00002222');
const stale = max('BTC', 'swap');
state.btcSwapTo = 'USDm';
await assert.rejects(stale, /destination changed/);
malformed = true;
await assert.rejects(max('BTC', 'swap'), /inconsistent/);
