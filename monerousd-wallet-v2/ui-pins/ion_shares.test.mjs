// Synthetic balances only. Each operation starts from a single provider.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as check from './settlement.mjs';
const token='ab'.repeat(32),id='cd'.repeat(32),other='ef'.repeat(32);
function state(free,locked,batch,tokenOut=0,cashOut=0,notes=[free]) {
  const locks=locked?[{unit:103,shares:String(locked),unlock_secs:6180}]:[];
  return {position:{shares:String(free),share_notes:notes.map(String),
    locked:locks.map(l=>({...l,notes:[l.shares]})),token:String(20000+tokenOut),
    usdm:String(1000000+cashOut-100001*batch)},
    pool:{status:'OK',ready:true,found:true,pending:0,pool:{
      kind:'pool',token,symbol:'ALP',locks,batch,settled_through:batch+10,locked_shares:'1000',
      token_atomic:String(11000-tokenOut),usdm_atomic:String(22000-cashOut),shares:String(free+locked+1000),
      creator_owed_token_atomic:'0',creator_owed_usdm_atomic:String(batch)}}};
}
const initial=state(10000,0,0), locked=state(7500,2500,1), unlocked=state(8750,1250,2,0,0,[7500,1250]);
const first=state(8750,0,3,1250,2500,[7500,1250]), last=state(3750,0,4,6250,12500,[2500,1250]);
for(const [method,kind,qty,from,until,a,b,paid] of [
  ['ionLock',6,2500,0,103,initial,locked,[['locked',2500]]],
  ['ionUnlock',7,1250,103,0,locked,unlocked,[['share',1250]]],
  ['ionRemoveLocked',3,1250,103,0,unlocked,first,[['token',1250],['usdm',2500]]],
  ['ionRemove',3,5000,0,0,first,last,[['usdm',10000],['token',5000]]]
]) test(method+' requires final delivery, the exact charges and matching public and private shares',()=>{
  const p={token,shares:String(qty),...(from?{unit:from}:{}),...(until?{untilUnit:until,fromUnit:0}:{})};
  const row={kind,token,shares:p.shares,hop:'',x:'0',y:'0',lock_from:from,lock_until:until,
    order_id:id,final:true,settled:true,outcome:'delivered',paid:paid.map(([asset,n])=>({asset,atomic:String(n)}))};
  const settle=(change={},after=b)=>check.ionShareDelivery(method,p,a,after,[id],{orders:[{...row,...change}]});
  assert.equal(settle(),true);
  for(const patch of [{final:false},{settled:false},{order_id:other},{token:other},{shares:'1'},{outcome:'refunded'},
    {lock_from:12},{lock_until:23},{paid:[]},{paid:row.paid.slice(1)},{paid:[...row.paid,...row.paid]}])
    assert.equal(settle(patch),false);
  for(const mutate of [s=>s.position.usdm='1',s=>s.position.token='1',s=>s.position.shares='1',
      s=>s.position.locked.push({}),s=>s.pool.pool.locks.push({}),s=>s.pool.pool.creator_owed_usdm_atomic='0',
      s=>s.pool.pool.token_atomic='9',s=>s.pool.pool.usdm_atomic='9',s=>s.pool.pending=1]){
    const altered=structuredClone(b);mutate(altered);
    assert.equal(settle({},altered),false);
  }
});
test('two share notes require both rounded payouts and both fees',()=>{
  const a=state(10000,0,0,0,0,[5000,5000]), b=state(4000,0,2,5454,5455);
  Object.assign(a.pool.pool,{token_atomic:'10001',usdm_atomic:'10003'});
  Object.assign(b.pool.pool,{token_atomic:'4547',usdm_atomic:'4548'});
  const order=(order_id,shares,x,y)=>({order_id,kind:3,token,shares,hop:'',x:'0',y:'0',
    lock_from:0,lock_until:0,settled:true,final:true,outcome:'delivered',
    paid:[{asset:'token',atomic:x},{asset:'usdm',atomic:y}]});
  const one=order(id,'5000','4545','4546'),two=order(other,'1000','909','909');
  const settle=(orders,result=b)=>check.ionShareDelivery('ionRemove',{token,shares:'6000'},a,result,[id,other],{orders});
  assert.ok(settle([two,one]));
  assert.equal(settle([one]),false);
  assert.equal(settle([one,one]),false);
  assert.equal(settle([one,order(other,'1000','910','910')]),false);
  const oneFee=structuredClone(b);
  oneFee.position.usdm=String(BigInt(b.position.usdm)+100001n);
  assert.equal(settle([one,two],oneFee),false);
});
test('only complete fresh withdrawal receipts',()=>{
  const r={accepted:true,complete:true,orders:[id,other],left_shares:'0'};
  const accepted=(patch={},orders=[])=>check.ionShareReceipts({...r,...patch},2,{orders});
  assert.deepEqual(accepted(),[id,other]);
  assert.equal(accepted({},[{order_id:other}]),null);
  for(const patch of [{complete:false},{orders:[id,id]},{orders:[other]},{left_shares:'1'},{ok:false},{accepted:false}])
    assert.equal(accepted(patch),null);
});
