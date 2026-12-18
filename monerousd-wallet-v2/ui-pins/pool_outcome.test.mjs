// Real IonSwap site, synthetic pool reads and a local command log.
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';


const here=path.dirname(fileURLToPath(import.meta.url)), dist=path.resolve(here,'../../monerousd-node-zkdag/sites/ionswap-monerousd-org');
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
    const u=new URL(route.request().url()),file=path.join(dist,u.pathname);
    if(u.origin!==origin)return route.abort();
    if(u.pathname==='/')return route.fulfill({contentType:'text/html',body:'<main></main>'});
    if(!file.startsWith(dist+path.sep)||!fs.existsSync(file))return route.abort();
    return route.fulfill({path:file});
  });
  await page.goto(origin+'/');
  await page.evaluate(async()=>{
    const token='ab'.repeat(32),hop='cd'.repeat(32);
    const order=(n,asset,outcome,extra={})=>({order_id:String(n).repeat(64),kind:1,token,hop,
      x:'100000000',at:100+n,paid:[{asset,atomic:'100000000'}],outcome,
      settled:outcome==='delivered',final:outcome!=='pending',...extra});
    const orders=[
      order(1,'hop_token','delivered'),order(2,'usdm','fallback'),order(3,'token','refunded'),
      order(4,'hop_token','pending',{settled:true}),order(5,'usdm','delivered'),
      order(6,'token','pending',{kind:3,hop:'',settled:true}),
    ];
    window.monerousd={__walletBridge:true,rpc:async(method,p)=>{
      if(method==='ionOrders')return {orders};
      if(method==='ionPool')return {pool:{symbol:p.token===token?'ONE':'TWO'}};
      if(method==='nativeProgress')return {};
      throw Error('offline');
    }};
    (await import('/lib/native.js')).S.wallet=true;
    await (await import('/pages/activity.js')).default(document.querySelector('main'));
  });
  const chips=page.locator('#ionActs .chip');
  await chips.first().waitFor({state:'attached'});
  const observed=await chips.allTextContents();
  console.log('Local pool activity outcomes',JSON.stringify(observed));
  assert.deepEqual(observed,['Paid','USDm returned','Handed back','In flight','In flight','In flight']);
  const statuses=await page.evaluate(async()=>{
    const {reportOrder}=await import('/pages/pools.js');
    const id='ad'.repeat(32), one={accepted:true,order_id:id},box=document.createElement('div');
    const results=[];
    for(const r of [one,{status:'PARTIAL'},{complete:false},{status:'UNCERTAIN'},null,
        {status:'OK',parts_sent:2,orders:[one,one]}, {accepted:true,complete:true,left_shares:'0',orders:[id]}]){
      await reportOrder(box,async()=>r);
      results.push(box.innerText || box.textContent);
    }
    return results;
  });
  assert.match(statuses[0],/pending/);
  assert.match(statuses[6],/pending/);
  for(const s of statuses.slice(1,3))assert.match(s,/Partial/);
  for(const s of statuses.slice(3,6))assert.match(s,/uncertain/);
  assert.deepEqual(errors,[]);
}finally{await browser.close();}
