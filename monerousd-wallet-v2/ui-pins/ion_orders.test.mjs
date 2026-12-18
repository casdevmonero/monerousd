// Offline arithmetic examples only. Never treated as node evidence.
import assert from 'node:assert/strict';
import test from 'node:test';
import * as check from './settlement.mjs';
const token='ab'.repeat(32), id='ef'.repeat(32), other='cd'.repeat(32);
const p={token,tokenAtomic:'10000',usdmAtomic:'40000'};
const receipt={accepted:true,order_id:id};
const order={...receipt,kind:2,token,hop:'',x:'10000',y:'40000',shares:'0',
  final:true,settled:true,outcome:'delivered',paid:[{asset:'share',atomic:'19000'}]};
const base={status:'OK',ready:true,pending:0};
const before={pool:{...base,found:false,asset:{symbol:'ALP'}},
  position:{token:'50000',usdm:'9007199254740993',shares:'0',share_notes:[],locked:[]}};
const after={pool:{...base,found:true,pool:{token,symbol:'ALP',kind:'pool',token_atomic:'10000',
  usdm_atomic:'40000',shares:'20000',locked_shares:'1000',settled_through:53}},
  position:{token:'40000',usdm:'9007199254600993',shares:'19000',share_notes:['19000'],locked:[]}};
const prior={orders:[]}, current={orders:[order]};
test('only new complete accepted parts qualify',()=>{
  const batch={status:'OK',parts_sent:2,orders:[receipt,{...receipt,order_id:other}]};
  assert.deepEqual(check.ionAddReceipts(batch,2,prior),[id,other]);
  assert.deepEqual(check.ionAddReceipts(receipt,1,prior),[id]);
  for(const change of [{parts_sent:1},{status:'PARTIAL'},{status:'UNCERTAIN'},{complete:false},
     {orders:[receipt,receipt]},{orders:[receipt,{...receipt,order_id:other,accepted:false}]},{left_usdm_atomic:'1'}])
    assert.equal(check.ionAddReceipts({...batch,...change},2,prior),null);
  assert.equal(check.ionAddReceipts(receipt,1,current),null);
  assert.equal(check.ionAddReceipts(receipt,2,prior),null);
});
test('new pool must reconcile exact balances, final order, available shares and reserves',()=>{
  const settled=({p:params=p,b=before,a=after,c=current})=>check.ionAddDelivery(params,[id],b,a,c);
  assert.ok(settled({}));
  for(const change of [{final:false},{settled:false},{outcome:'refunded'},{token:other},{order_id:other},
      {x:'10001'},{y:'40001'},{kind:1},{paid:[]},{paid:[...order.paid,...order.paid]}])
    assert.equal(settled({c:{orders:[{...order,...change}]}}),false);
  assert.equal(settled({c:{orders:[order,order]}}),false);
  for(const change of [{usdm:'9007199254600992'},{token:'39999'},{shares:'18999'},{share_notes:[]},{locked:[{}]}])
    assert.equal(settled({a:{...after,position:{...after.position,...change}}}),false);
  for(const change of [{locked_shares:'999'},{shares:'20001'},{token_atomic:'9999'},{usdm_atomic:'40001'}])
    assert.equal(settled({a:{...after,pool:{...after.pool,pool:{...after.pool.pool,...change}}}}),false);
  assert.equal(settled({b:after}),false);
});
test('second part returns exact excess token and pays its own fee',()=>{
  const more={...order,order_id:other,x:'10001',paid:[{asset:'share',atomic:'20000'},{asset:'token',atomic:'1'}]};
  const a={pool:{...after.pool,pool:{...after.pool.pool,shares:'40000',token_atomic:'20000',usdm_atomic:'80000'}},
    position:{...after.position,shares:'39000',share_notes:['20000','19000'],token:'30000',usdm:'9007199254460993'}};
  const valid=o=>check.ionAddDelivery({...p,tokenAtomic:'20001',usdmAtomic:'80000'},[id,other],before,a,{orders:[o,order]});
  assert.equal(valid(more),true);
  assert.equal(valid({...more,paid:more.paid.slice(0,1)}),false);
});

// Independent integer examples. A single 10001-unit input pays 31 in fees,
// with 5, 3 and 2 leaving the pool. The seller contributes one USDm unit too.
const fees={pool_bps:20,creator_bps:5,protocol_bps:3,publisher_bps:2,total_bps:30};
function state(x,y,cx,cy,held,cash,batch){
  return {pool:{...base,found:true,pool:{token,kind:'pool',symbol:'ALP',fee:fees,
    token_atomic:String(x),usdm_atomic:String(y),creator_owed_token_atomic:String(cx),creator_owed_usdm_atomic:String(cy),
    batch,settled_through:batch+2,shares:'1414213',locked_shares:'1000'}},
    position:{token:String(held),usdm:String(cash),shares:'1413213',locked:[]}};
}
const from=state(1000000,2000000,5,6,40000,200000,7);
for (const [method,params,kind,x,y,paid,to] of [
  ['ionBuy',{usdmAtomic:'10001',minOut:'1'},0,'0','10001',[['token','4960']],state(995040,2009991,5,11,44960,89999,8)],
  ['ionSell',{tokenAtomic:'10001',minOut:'1'},1,'10001','0',[['usdm','19743']],state(1009991,1980257,10,7,29999,119742,8)],
  ['ionClaim',{},5,'0','1',[['usdm','7'],['token','5']],state(1000000,2000000,0,0,40005,100006,8)]
]) test(method+' reconciles final credit, charges and creator accrual',()=>{
  const row={...order,kind,x,y,paid:paid.map(([asset,atomic])=>({asset,atomic}))};
  const settle=(updates={},result=to,terms=params)=>check.ionTradeDelivery(method,{token,...terms},from,result,id,{orders:[{...row,...updates}]});
  assert.equal(settle(),true);
  for (const change of [{order_id:other},{hop:other},{final:false},{outcome:'refunded'},{outcome:'fallback'},
     {settled:false},{kind:2},{paid:[]},{paid:[...row.paid,...row.paid]},{paid:[{asset:row.paid[0].asset,atomic:'1'}]}])
    assert.equal(settle(change),false);
  for (const key of ['token','usdm','shares']) {
    const a=structuredClone(to);
    a.position[key]=String(BigInt(a.position[key])+1n);
    assert.equal(settle({},a),false);
  }
  for (const key of ['token_atomic','usdm_atomic','creator_owed_token_atomic','creator_owed_usdm_atomic','shares']) {
    const a=structuredClone(to);
    a.pool.pool[key]=String(BigInt(a.pool.pool[key])+1n);
    assert.equal(settle({},a),false);
  }
  if (kind!==5) assert.equal(settle({},to,{...params,minOut:'99999'}),false);
});
