// Local accounting checks only. Neither publication nor a balance delta proves finality.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as receipts from './settlement.mjs';

const sat = 'ab'.repeat(24), seat = 'ce'.repeat(32);
const balance = n => ({
  balance_verified:true, verdict:'verified', atomic:1000, final_atomic:1000,
  pending_atomic:0, confirming_atomic:0, settling_atomic:0, pending_change_atomic:0,
  spendable_sat_atomic:String(n), assets_atomic:n ? {[sat]:n} : {}, asset_units:n ? {[sat]:'SAT'} : {}
});
const published = {verdict:'PUBLISHED',fee_atomic:'0'};
test('an unbond leaves the entire liquid balance intact during the return lock',()=>{
  const check=(alter,expected=false)=>{
    const state={start:balance(200000),end:balance(200000),available:'200000'};
    alter(state);
    assert.equal(receipts.unbondLiquidUnchanged(state.start,state.end,state.available),expected,String(alter));
  };
  check(()=>{},true);
  for(const change of [
    s=>s.start=null, s=>s.end=null, s=>s.start.status='ERROR',
    s=>s.available='200001', s=>s.available=200000,
    s=>s.start=balance(199999), s=>s.end=balance(199999), s=>s.end=balance(750000),
    s=>s.end.assets_atomic[sat]--, s=>s.end.spendable_sat_atomic='200001',
    s=>s.end=balance(250000),s=>s.end.balance_verified=false,
    s=>s.end.atomic=s.end.final_atomic=999,s=>s.end.atomic=s.end.final_atomic=1001,
    s=>s.start.final_atomic--,s=>s.end.pending_change_atomic=1,s=>s.end.settling_atomic=1,
    s=>{s.end.asset_units={['ef'.repeat(24)]:'SAT'};s.end.assets_atomic={['ef'.repeat(24)]:200000};}
  ])check(change);
});
test('undelegation leaves the liquid SAT intact and accounts for USDm yield separately', () => {
  const position={before:'250000',amount:'0.0005',validator:seat};
  const status='Undelegation submitted for 0.0005 SAT · confirmation pending. Submitted yield 0.00000003 USDm · network fee $0.00. Scheduled maturity at chain tick 820. Check your spendable balance for the return.';
  const schedule={tip_tick:99,window_ticks:420,tick_ms:1000,matures_at_tick:820};
  const record={cmd:'wallet_undelegate_sat',request:{reviewed:[[seat,'50000']],schedule},
    reply:{requested:1,tip_tick:100,matures_at_tick:820,
      undelegated:[{...published,validator:seat,sat_atomic:'50000',yield_atomic:'3'}]}};
  const check=(change,expected=false)=>{
    const sample=structuredClone({records:[record],position,status,opening:balance(200000),
      closing:{...balance(200000),atomic:1003,final_atomic:1003}});
    change(sample);
    const s=sample;
    assert.equal(receipts.undelegationFees(s.records,s.position,s.status,s.opening,s.closing),expected,String(change));
  };
  check(()=>{},true);
  check(s=>{s.records[0].reply.undelegated[0].yield_atomic='0';s.closing=balance(200000);
    s.status=s.status.replace('0.00000003 USDm','0 USDm');},true);
  for (const change of [
    s=>s.records.push(s.records[0]), s=>{s.records[0].request.schedule.matures_at_tick--;},
    s=>{s.records[0].reply.undelegated[0].yield_atomic='03';},
    s=>{s.records[0].reply.undelegated[0].yield_atomic='4';},
    s=>{delete s.records[0].reply.undelegated[0].yield_atomic;},
    s=>{s.records[0].reply.undelegated[0].fee_atomic='1';},s=>{s.records[0].reply.queued=true;},
    s=>{s.status=s.status.replace('820','821');},s=>{s.position.before='249999';},
    s=>{s.status=s.status.replace('0.00000003 USDm','0.00000002 USDm');},
    s=>{s.status=s.status.replace('$0.00','$0.01');},
    s=>{s.position.validator='aa'.repeat(32);},s=>{s.position.amount='0.00050001';},
    s=>{s.opening=balance(200001);},s=>{s.opening.atomic=s.opening.final_atomic=1001;},
    s=>{s.closing.final_atomic=1000;},s=>{s.closing.atomic=s.closing.final_atomic=1002;},
    s=>{s.closing.pending_change_atomic=1;},s=>{s.closing.assets_atomic[sat]--;},
    s=>{s.closing.spendable_sat_atomic='250000';s.closing.assets_atomic[sat]=250000;},
    s=>{s.closing.asset_units={['cd'.repeat(24)]:'SAT'};s.closing.assets_atomic={['cd'.repeat(24)]:200000};},
    s=>{s.opening=null;},s=>{s.closing=null;}
  ]) check(change);
});
const cases = [
  ['wallet_become_validator',450000,0,{reviewedAtomic:'450000'},
   {...published,became_validator:true,requested_atomic:'450000',piece_atomic:'200000',weight_atomic:'200000',
     target_atomic:'450000',pieces_left:true,rebond:false}],
  ['wallet_bond_sat',350000,250000,{amountSat:'0.001'},
   {...published,requested_atomic:'100000',piece_atomic:'100000',weight_atomic:'550000',
     target_atomic:'550000',pieces_left:false,rebond:true}],
  ['wallet_delegate_sat',250000,200000,{amountSat:'0.0005',vidHex:seat},
   {...published,sat_atomic:'50000',validator:seat}],
];
for (const [cmd, before, after, request, reply] of cases) {
  test(cmd+' needs exact SAT movement and no USDm charge', () => {
    const check = (change, expected=false) => {
      const sample=structuredClone({opening:balance(before),closing:balance(after),records:[{cmd,request,reply}]});
      change(sample);
      const steps=[];
      const ok=receipts.observeBondDebit(cmd,sample.records,sample.opening,sample.closing,
        (name,passed)=>steps.push([name,passed]));
      assert.equal(ok,expected,String(change));
      assert.deepEqual(steps.map(s=>s[0]),['outcome '+cmd+' debit','outcome '+cmd+' fees']);
      assert.equal(steps.every(s=>s[1]),expected);
    };
    check(()=>{},true);
    for(const change of [
      s=>s.records.push(s.records[0]), s=>{s.records[0].cmd='wallet_unbond';},
      s=>{s.records[0].reply.queued=true;}, s=>{s.records[0].reply.fee_atomic='1';},
      s=>{s.records[0].reply.verdict='REJECTED';}, s=>{s.records[0].request={};},
      s=>{s.closing=balance(after+1);}, s=>{s.opening.spendable_sat_atomic=String(before+1);},
      s=>{s.closing.assets_atomic[sat]=after+1;}, s=>{delete s.closing.asset_units;},
      s=>{s.opening.asset_units['cb'.repeat(24)]='SAT';}, s=>{s.closing.settling_atomic=1;},
      s=>{s.closing.status='ERROR';}, s=>{s.opening.queued=true;},
      s=>{s.closing.pending_change_atomic=1;}, s=>{s.records[0].reply.status='REFUSED';},
      s=>{s.closing.atomic=s.closing.final_atomic=999;}, s=>{s.opening.balance_verified=false;},
      s=>{s.closing.error='unavailable';}, s=>{s.closing=null;}
    ]) check(change);
    if(after) check(s=>{
      s.closing.assets_atomic={['cd'.repeat(24)]:after};
      s.closing.asset_units={['cd'.repeat(24)]:'SAT'};
    });
  });
}
