import assert from 'node:assert/strict';
import * as checks from './settlement.mjs';

const xmr = n => ({coin:'XMR', spendable_xmr:n/1e12, atomic_unit:'1000000000000', spendable_atomic:String(n)});
const btc = n => ({coin:'BTC', spendable_btc:n/1e8, atomic_unit:'100000000', spendable_atomic:String(n),
  arriving_sats:0, spendable_sats:n});
const input = [
  {from:'XMR', to:'BTC', quantity:'0.3', source:xmr(1e12), spent:xmr(699998000000),
    destination:btc(200), received:{...btc(30000), pool_delivery:{swap_id:'id', coin:'BTC',
      gross_atomic:'31234', retained_atomic:'1234', credited_atomic:'29800'}}},
  [{cmd:'wallet_xmr_swap', request:{to:'BTC', xmr:0.3}, reply:{to:'BTC', verdict:'PUBLISHED',
    txid:'ad'.repeat(32), swap_id:'id', fee_piconero:'500000', fee_xmr:0.0000005}}],
  [{sym:'XMR', decimals:12, pool:true}],
  [{swap_id:'id', asset:'XMR', status:'minted', mint_height:12, coin_atomic:300000000000, deposit_atomic:300001500000}]
];
const old = (route, commands, coins, history) => checks.nativeTransfer(route) &&
  checks.mintedOrders(commands, 'XMR', ['BTC'], route.quantity, coins, history);
const wrong = structuredClone(input);
wrong[0].received = btc(201);
assert.equal(old(...wrong), true);
assert.equal((checks.bitcoinPoolCredit || old)(...wrong), false, 'one unrelated satoshi is not the purchased BTC');
assert.equal(checks.bitcoinPoolCredit(...input), true);
for (const change of [
  ([r]) => r.received.pool_delivery.swap_id = 'other',
  ([r]) => r.received.pool_delivery.credited_atomic = '29799',
  ([r]) => r.received.arriving_sats = 1,
  ([r]) => r.spent = xmr(699998000001),
  ([r]) => r.spent = xmr(699997999999),
  ([,c]) => c[0].reply.fee_piconero = '500001',
  ([,c]) => c[0].reply.fee_piconero = null,
  ([,c]) => c[0].reply.txid = '',
  ([,,,h]) => h[0].deposit_atomic++,
  ([,,,h]) => h[0].status = 'refunded',
  ([,,,h]) => h.push(h[0])
]) {
  const copy = structuredClone(input);
  change(copy);
  assert.equal(checks.bitcoinPoolCredit(...copy), false, String(change));
}
console.log('Synthetic XMR to BTC credit and 12 negative cases passed');
