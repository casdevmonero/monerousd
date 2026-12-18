// Real confirmation page, synthetic pool reads and a local command log.
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';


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
    window.requests=[];
    window.__TAURI__={core:{invoke:async(cmd)=>{
      if(cmd!=='dapp_provider_ion_orders')throw Error('offline');
      return new Promise((resolve,reject)=>requests.push({resolve,reject}));
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const result=await page.evaluate(async()=>{
    const id='ab'.repeat(32);
    const paid=()=>({orders:[{order_id:id,final:true,settled:true,outcome:'delivered',paid:[{atomic:'1'}]}]});
    const ask=()=>_dappProviderCall('ionOrders',{}).catch(()=>'rejected');
    const check=ionDeliveryCheck({accepted:true,order_id:id});
    const facts={};
    const count=()=>requests.length;
    const respond=(start,fail=false)=>requests.slice(start).forEach(r=>fail?r.reject(Error('offline')):r.resolve(paid()));
    let start=count();
    const a=ask(),b=ask(),tray=check();
    facts.concurrent=count()-start;
    respond(start);
    const [left,right,delivery]=await Promise.all([a,b,tray]);
    left.orders.length=0;
    facts.independent=right.orders.length===1 && delivery==='landed';
    start=count();
    const next=ask();
    facts.refresh=count()-start;
    respond(start);await next;
    start=count();
    const errors=[ask(),ask()];
    respond(start,true);
    facts.errors=(await Promise.all(errors)).every(r=>r==='rejected');
    start=count();
    const again=ask();
    respond(start);
    facts.recovered=(await again)?.orders?.length===1 && count()===start+1;
    start=count();
    const old=ask();
    resetBalanceView();
    const fresh=ask();
    facts.separate=count()===start+2;
    requests[start].resolve(paid());
    facts.rejectOld=await old==='rejected';
    const pending=ask();
    facts.keepCurrent=count()===start+2;
    respond(start+1);
    facts.fresh=(await Promise.all([fresh,pending])).every(r=>r?.orders?.length===1);
    start=count();
    const prior=ask();
    state.net='other-network';
    const other=ask();
    respond(start);
    facts.network=await prior==='rejected' && (await other)?.orders?.length===1;
    state.openingWallet=true;
    start=count();
    const switching=ask();
    respond(start);
    facts.switching=await switching==='rejected' && count()===start;
    return facts;
  });
  console.log(JSON.stringify(result));
  assert.equal(result.concurrent,1);
  assert.equal(result.refresh,1);
  for(const value of Object.values(result))assert.ok(value);
  await page.clock.install();
  await page.evaluate(()=>{
    state.openingWallet=false;
    window.oldOrder=readIonOrders().then(()=>false,e=>/timed out/.test(e.message));
  });
  await page.clock.fastForward(25001);
  assert.equal(await page.evaluate(()=>oldOrder),true);
  const recovered=await page.evaluate(async()=>{
    const next=readIonOrders();
    requests.at(-2).resolve({orders:[{stale:true}]});
    requests.at(-1).resolve({orders:[]});
    return (await next).orders.length===0;
  });
  assert.ok(recovered);
  assert.deepEqual(errors,[]);
}finally{await browser.close();}
