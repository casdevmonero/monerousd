// Real confirmation page, synthetic swap quotes and a local command log.
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {confirmationView,bookTakeReview,bookTakeAccepted} from './settlement.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)), dist=path.resolve(here,'../dist');
let pkg=process.env.UI_PIN_PLAYWRIGHT;
for(let dir=here; !pkg && dir!==path.dirname(dir);dir=path.dirname(dir)){
  const candidate=path.join(dir,'monerousd-ide/node_modules/playwright-core');
  if(fs.existsSync(candidate)) pkg=candidate;
}
const {chromium}=createRequire(import.meta.url)(pkg || 'playwright-core');
const browser=await chromium.launch({headless:true});
try {
  const page=await browser.newPage(), origin='http://tauri.localhost', errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.setDefaultTimeout(1500);
  await page.route('**/*',route=>{
    const u=new URL(route.request().url()), file=path.join(dist,decodeURIComponent(u.pathname));
    if(u.origin!==origin || !file.startsWith(dist+path.sep) || !fs.existsSync(file))return route.abort();
    return route.fulfill({path:file});
  });
  await page.addInitScript(()=>{
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='dapp_provider_swap_quote'){
        window.reads.push(args);
        return {liquidity:true,rungs:1,...window.reply};
      }
      if(cmd!=='dapp_provider_swap_execute')throw Error('offline');
      window.writes.push(args);
      return {complete:false,settled_rungs:0};
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const token='ab'.repeat(24), usd='0'.repeat(48);
  const buy={assetA:token,assetB:usd,budget:'9007199254740993',minOut:'8589934592',fromLevel:0,span:64};
  const sell={...buy,assetA:usd,assetB:token,minOut:'1'};
  const quote={assetA:token,assetB:usd,budget:buy.budget,fromLevel:0,span:64,
    paid:'268703892',received:'8589934592',trading:'268436',wallet:'671759',
    fills:[['268435456','268436','8589934592']]};
  const sellQuote={...quote,assetA:usd,assetB:token,wallet:'21474836'};
  const half=['134217728','134218','4294967296'];
  const split={...quote,fills:[half,half]};
  const floor={...buy,minOut:half[2]};
  const uneven={...split,fills:[['134217728','134218','4294967295'],['134217728','134218','4294967297']]};
  const failures=[];
  const cases=[
    ['buy',buy,quote],['cancel',buy,quote],['sale',sell,sellQuote],
    ['aggregate floor',buy,split,{rungs:2}],['small first',floor,uneven,{rungs:2}],
    ['small last',floor,{...uneven,fills:[...uneven.fills].reverse()},{rungs:2}],
    ['split valid',floor,split,{rungs:2}],
    ['one ask',{...buy,oneOrder:true},{...quote,oneOrder:true}],
    ['wrong mode',{...buy,oneOrder:true},quote],
    ['two for one',{...floor,oneOrder:true},{...split,oneOrder:true},{rungs:2}],
    ['wrong leg',buy,sellQuote],['wrong budget',buy,{...quote,budget:'268703892'}],
    ['bad range',buy,{...quote,span:1}],['fee mismatch',buy,{...quote,trading:'268435'}],
    ['wallet fee too low',sell,{...sellQuote,wallet:'0'}],
    ['missing fill',buy,{...quote,fills:[]}],['refused',buy,quote,{ok:false}],
    ['empty',buy,quote,{liquidity:false}],['unsafe', {...buy,budget:Number(buy.budget)},quote],
    ['fraction',{...buy,budget:2.5},quote],['zero floor',{...buy,minOut:'0'},quote],
    ['stale',{...buy,minOut:'8589934593'},quote],['underfunded',{...buy,budget:'268435456'},{...quote,budget:'268435456'}],
    ['overflow',{...buy,budget:'18446744073709551616'},quote],
    ['same asset',{...buy,assetA:usd},quote],['bad count',buy,quote,{rungs:2}]
  ];
  for(const [name,p,review,patch] of cases){
    await page.evaluate(({p,reply})=>{
      Object.assign(window,{writes:[],reads:[],reply,result:null});
      _dappProviderCall('swapExecute',p).then(()=>window.result='ok',()=>window.result='no');
    },{p,reply:{review,...patch}});
    await page.waitForFunction(()=>window.result || document.querySelector('.confirm-dialog'));
    const d=page.locator('.confirm-dialog');
    const v=await d.count()?await d.evaluate(confirmationView):null;
    const prior=await page.evaluate(()=>writes.length);
    const submit=['buy','sale','split valid','one ask'].includes(name);
    if(v)await d.locator('[data-confirm="'+(submit?'yes':'no')+'"]').click();
    await page.waitForFunction(()=>window.result);
    const r=await page.evaluate(()=>({writes,reads,result}));
    try{
      assert.equal(prior,0);
      if(submit || name==='cancel'){
        assert.equal(r.reads[0].budget,buy.budget);
        assert.equal(r.reads[0].oneOrder,p.oneOrder);
        assert.ok(v.unique && v.warned);
        if(name==='split valid'){
          assert.equal(v.rows[5].detail,'42.94967296 · '+token);
          assert.equal(v.rows[6].detail,'1.34351946 USDm → 42.94967296 '+token);
          assert.deepEqual(v.rows[6].detail,v.rows[7].detail);
        }
        assert.equal(v.rows[0].detail,'2.68703892 · '+(name==='sale'?token:'USDm'));
        assert.equal(v.rows[1].detail,'85.89934592 · '+(name==='sale'?'USDm':token));
        assert.equal(v.rows[2].detail,'0.00268436 · '+(name==='sale'?token:'USDm'));
        assert.equal(v.rows[3].value,name==='sale'?'$0.21474836':'$0.00671759');
        assert.equal(v.rows[4].value,name==='sale'?'$85.68459756':'$2.69375651');
        if(name==='buy'){
          const ask={give:token,get:usd,pay:'268435456',lot:'8589934592'};
          const q={liquidity:true,rungs:1,total_in:268703892,total_out:8589934592};
          const fill={complete:true,planned_rungs:1,settled_rungs:1,refused:[],total_in:q.total_in,total_out:q.total_out,
            paid_atomic:'268703892',received_atomic:ask.lot,app_fee_atomic:'671759'};
          assert.equal(bookTakeReview(ask,q,v),true);
          assert.equal(bookTakeReview(ask,{...q,total_in:q.total_in+1},v),false);
          assert.equal(bookTakeAccepted(ask,q,fill),true);
          for(const bad of [{complete:false},{queued:true},{refused:['stale']},{settled_rungs:0},{app_fee_atomic:'671758'},
            {received_atomic:'1'},{paid_atomic:'268435456'},{planned_rungs:2}])
            assert.equal(bookTakeAccepted(ask,q,{...fill,...bad}),false);
        }
      }else assert.equal(v,null);
      assert.equal(r.result,submit?'ok':'no');
      assert.deepEqual(r.writes,submit?[{assetAHex:p.assetA,assetBHex:p.assetB,budget:p.budget,minOut:p.minOut,fromLevel:0,span:64,review}]:[]);
    }catch(e){failures.push([name,String(e.message).slice(0,95)]);}
  }
  console.log({cases:cases.length,failures});
  assert.deepEqual(failures,[]);
  assert.deepEqual(errors,[]);
}finally{await browser.close();}
