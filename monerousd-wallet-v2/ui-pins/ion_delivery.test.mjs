import {test} from 'node:test';
import assert from 'node:assert/strict';
import {ionSwapReview,ionSwapDelivery} from './settlement.mjs';

const from='ab'.repeat(32),to='cd'.repeat(32),id='ef'.repeat(32);
const terms={from,to,tokenAtomic:'500000000',minUsdm:'1',minOut:'1'};
const pool=(token,symbol,t,u)=>({status:'OK',ready:true,found:true,pending:0,
  pool:{token,symbol,token_atomic:t,usdm_atomic:u,shares:'90',settled_through:7,fee:{total_bps:30}}});
const read=(after)=>({
  a:pool(from,'ONE',after?'1499000000':'1000000000',after?'90000000':'100000000'),
  b:pool(to,'TWO',after?'900000000':'1000000000',after?'109990000':'100000000'),
  source:{usdm:after?'199899999':'200000000',token:after?'500000000':'1000000000'},
  target:{usdm:after?'199899999':'200000000',token:after?'200000000':'100000000'}
});
const view={unique:true,warned:true,rows:[
  {label:'You sell',detail:'5 ONE'},{label:'You receive (at least)',detail:'0.00000001 TWO'},
  {label:'If the second pool cannot fill, at least',value:'$0.00000001',detail:'0.00000001 USDm instead'},
  {label:'First pool fee included (0.30%)',detail:'0.015 ONE'},
  {label:'Second pool fee at the USDm minimum (0.30%)',value:'$0.00000001'},
  {label:'Creator payment',value:'$0.00000001',detail:'Maximum USDm debit $0.00100001'},
  {label:'Network fee',value:'$0.001'}
]};
const publication={accepted:true,order_id:id};
const row={order_id:id,token:from,hop:to,kind:1,x:terms.tokenAtomic,y:'0',shares:'0',
  settled:true,final:true,outcome:'delivered',paid:[{asset:'hop_token',atomic:'100000000'}]};
const receipt=(rows=[row],after=read(true),prior=[],submitted=publication)=>
  ionSwapDelivery(terms,read(false),after,submitted,{orders:prior},{orders:rows});
test('the review names both tokens, floors, pool fees, creator payment and network fee',()=>{
  assert.ok(ionSwapReview(terms,read(false),view));
  for(let i=0;i<7;i++){
    const wrong=structuredClone(view);
    Object.assign(wrong.rows[i],{value:'$0.00',detail:'wrong'});
    assert.equal(ionSwapReview(terms,read(false),wrong),false);
  }
});
test('one new final order, exact spendable delivery, network fee and two moved pools',()=>{
  assert.ok(receipt());
  assert.equal(receipt([row,row]),false);
  assert.equal(receipt([row],read(true),[row]),false);
  assert.equal(receipt([row],read(true),[],{...publication,accepted:false}),false);
  for (const diff of [{hop:from},{token:to},{x:'400000000'},{order_id:from},{final:false},{settled:false},
    {outcome:'fallback'},{outcome:'refunded'},{paid:[{asset:'usdm',atomic:'100000000'}]},
    {paid:[{asset:'hop_token',atomic:'99999999'}]}]) assert.equal(receipt([{...row,...diff}]),false);
  for(const change of [r=>r.source.token='500000001',r=>r.target.token='100000000',
    r=>r.source.usdm=r.target.usdm='199900000',r=>r.source.usdm=r.target.usdm='199899998',
    r=>r.source.usdm=r.target.usdm='200000000',r=>r.a.pending=1,r=>r.a.pool.token=to,
    r=>r.b.pool.token_atomic='900000001',r=>r.a.pool.usdm_atomic='100000000',r=>r.b.pool.shares='91']){
    const after=read(true);
    change(after);
    assert.equal(receipt([row],after),false);
  }
});
