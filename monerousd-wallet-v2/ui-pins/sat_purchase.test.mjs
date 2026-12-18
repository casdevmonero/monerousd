import assert from 'node:assert/strict';
import { bitcoinSatDelivery } from './settlement.mjs';

// One synthetic source note. The command pays the deposit plus sweep
// and the miner fee. The SAT fee accrues separately on the wallet.
const holding=n=>({coin:'BTC',atomic_unit:'100000000',spendable_atomic:String(n),coins:1,
  spendable_btc:n/1e8,arriving_sats:0});
const args=[
  [{cmd:'wallet_btc_swap',request:{to:'SAT',btc:0.003,sendSats:302000,feeSats:308,changeSats:697692},
    reply:{verdict:'PUBLISHED',swap_id:'order',to:'SAT',txid:'ab'.repeat(32),sent_sats:302000,fee_sats:308}}],
  [{sym:'BTC',decimals:8,pool:true}],
  [{swap_id:'order',asset:'BTC',status:'minted',mint_height:10,coin_atomic:300000,deposit_atomic:302000}],
  holding(1000000),holding(697692),
  {balance_verified:true,verdict:'verified',spendable_sat_atomic:'1234567',final_sat_purchase:{
    swap_id:'order',source:'BTC',paid_atomic:'300000',sat_atomic:'1234567',fee_due_atomic:'3086'}},
  'You hold 0 BTC on this chain and 0.01234567 SAT.'
];
assert.ok(bitcoinSatDelivery(...args));
for(const mutate of [
  a=>delete a[5].final_sat_purchase,
  a=>a[5].final_sat_purchase.swap_id='other',
  a=>a[5].final_sat_purchase.fee_due_atomic='3087',
  a=>a[5].final_sat_purchase.paid_atomic='300001',
  a=>a[5].final_sat_purchase.source='XMR',
  a=>a[5].verdict='degraded',
  a=>a[5].spendable_sat_atomic='1234568',
  a=>a[0][0].request.changeSats++,
  a=>a[0][0].reply.fee_sats--,
  a=>a[0][0].reply.error='unknown',
  a=>a[0][0].reply.sent_sats--,
  a=>a[0].push(a[0][0]),
  a=>a[2].push(a[2][0]),
  a=>a[2][0].status='refunded',
  a=>a[2][0].funded_txid='another',
  a=>a[4]=holding(697693),
  a=>a[4].arriving_sats=1,
  a=>a[6]='You hold 0 BTC on this chain and 0.01234568 SAT.'
]){
  const changed=structuredClone(args);
  mutate(changed);
  assert.equal(bitcoinSatDelivery(...changed),false,String(mutate));
}
console.log('One matching purchase and 18 mismatches checked with synthetic replies.');
