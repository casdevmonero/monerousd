import assert from 'node:assert/strict';
import {earnExitCredit} from './settlement.mjs';

// Synthetic holdings from a single wallet, after a queued withdrawal.
const p={coin:'BTC',coin_decimals:8,position_ref:'11'.repeat(32),index:0,units_atomic:'91',status:'open'};
const receipt={position_ref:p.position_ref,coin:p.coin,units_atomic:p.units_atomic};
const command={cmd:'wallet_earn_withdraw',request:{index:0,positionRef:p.position_ref},
  reply:{...receipt,placed:false,waiting:'next batch'}};
const before={coin:p.coin,coin_decimals:8,sat_held_atomic:'100000001',coin_held_atomic:'9007199254740993'};
const after={...before,sat_held_atomic:'100000104',coin_held_atomic:'9007199254740994'};
const cash={atomic:0,final_atomic:0,confirming_atomic:0,settling_atomic:0,pending_atomic:0,
  pending_change_atomic:0,verdict:'verified',balance_verified:true,spendable_sat_atomic:after.sat_held_atomic,
  final_earn_exit:{...receipt,coin_decimals:8,coin_atomic:'1',share_sat_atomic:'100',income_sat_atomic:'3'}};
const status='Withdrawal final · 0.00000103 SAT including 0.00000003 SAT in earnings, plus 0.00000001 BTC in this wallet.';
const args=[p,[command],before,after,cash,status];
assert.equal(earnExitCredit(...args),true);
const now=structuredClone(args);
now[1][0].reply={...receipt,placed:true,waiting:null};
assert.equal(earnExitCredit(...now),true);
const changes=[
  a=>a[1].push(command),a=>a[1][0].request.index++,a=>a[1][0].request.positionRef='22'.repeat(32),
  a=>a[1][0].reply.units_atomic='92',a=>a[1][0].reply.error='refused',a=>a[1][0].reply.waiting='',
  a=>a[2].coin='XMR',a=>a[2].sat_held_atomic='100000000',a=>a[3].coin_held_atomic='9007199254740993',
  a=>a[3].sat_held_atomic='100000101',a=>a[4].final_earn_exit=null,a=>a[4].balance_verified=false,
  a=>a[4].final_earn_exit.position_ref='22'.repeat(32),a=>a[4].final_earn_exit.coin_atomic='0',
  a=>a[4].final_earn_exit.income_sat_atomic='2',a=>a[4].pending_atomic=1,a=>a[4].spendable_sat_atomic='100000103',
  a=>a[5]=status.replace('00000003','00000002'),a=>a[5]=status.replace('BTC','ETH')
];
for (const change of changes) {
  const copy=structuredClone(args);
  change(copy);
  assert.equal(earnExitCredit(...copy),false,String(change));
}
console.log('2 synthetic withdrawal states and '+changes.length+' rejection checks passed');
