// Real IonSwap token page and wallet dialog. Only the book and receipts are synthetic.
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
  const token='ab'.repeat(24), usd='0'.repeat(48);
  await page.addInitScript(()=>{
    window.posts=[];
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='dapp_provider_swap_quote'){
        const {assetAHex:assetA,assetBHex:assetB,budget,fromLevel,span,oneOrder}=args;
        return {liquidity:true,rungs:1,total_in:268703892,total_out:8589934592,shortfall:0,
          review:{assetA,assetB,budget,fromLevel,span,oneOrder,paid:'268703892',received:'8589934592',
            trading:'268436',wallet:assetB==='0'.repeat(48)?'671759':'21474836',
            fills:[['268435456','268436','8589934592']]}};
      }
      if(cmd!=='dapp_provider_swap_execute')throw Error('offline');
      window.posts.push(args);
      return {complete:true,planned_rungs:1,settled_rungs:1,refused:[],
        total_in:268703892,total_out:8589934592,app_fee_atomic:args.review.wallet,
        paid_atomic:'268703892',received_atomic:window.mismatch?'1':'8589934592'};
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const site=await browser.newPage(), root=path.resolve(here,'../../monerousd-node-zkdag/sites/ionswap-monerousd-org');
  const remote='http://ion.localhost', calls=[];
  site.setDefaultTimeout(2000);
  site.on('pageerror',e=>errors.push(e.message));
  await site.route('**/*',route=>{
    const url=new URL(route.request().url());
    if(url.origin!==remote)return route.abort();
    if(url.pathname==='/')return route.fulfill({contentType:'text/html',body:'<!doctype html><main></main>'});
    const file=path.join(root,decodeURIComponent(url.pathname));
    return file.startsWith(root+path.sep) && file.endsWith('.js') ? route.fulfill({path:file}) : route.abort();
  });
  await site.exposeFunction('rpc',async(method,p)=>{
    if(method==='assets')return {assets:[{tag:token,kind:'token',symbol:'ALP',atomic:0}]};
    if(method==='bookDepth')return {levels:[]};
    if(!['swapQuote','swapExecute'].includes(method))throw Error('offline');
    calls.push({method,p});
    return page.evaluate(({method,p})=>_dappProviderCall(method,p),{method,p});
  });
  await site.goto(remote+'/#/token?t='+token);
  await site.evaluate(async()=>{
    window.monerousd={__walletBridge:true,rpc:window.rpc};
    (await import('/lib/native.js')).S.wallet=true;
    await (await import('/pages/tokens.js')).default(document.querySelector('main'));
  });
  const enter=async amount=>{
    await site.fill('#mkAmt',amount);
    await site.waitForFunction(()=>!document.querySelector('#mkGo').disabled);
  };
  await enter('90071992.54740993');
  assert.equal(calls.at(-1).p.budget,'9007199254740993');
  assert.equal(calls.at(-1).p.oneOrder,true);
  assert.match(await site.innerText('#mkQuote'),/2\.68703892/);
  assert.match(await site.innerText('#mkQuote'),/85\.89934592/);
  const prior=calls.length;
  const disabled=await site.evaluate(()=>{
    const input=document.querySelector('#mkAmt'), button=document.querySelector('#mkGo');
    input.value='1.000000001';
    input.dispatchEvent(new Event('input',{bubbles:true}));
    button.click();
    return button.disabled;
  });
  assert.ok(disabled);
  await site.waitForFunction(()=>document.querySelector('#mkGo').textContent.includes('amount'));
  assert.equal(calls.length,prior);
  await enter('2.68703892');
  for(const wrong of [false,true]){
    await page.evaluate(x=>{window.mismatch=x;},wrong);
    if(wrong){
      await site.click('[data-side="sell"]');
      await site.waitForFunction(()=>!document.querySelector('#mkGo').disabled);
    }
    await site.click('#mkGo');
    await page.click('[data-confirm="yes"]');
    await site.waitForFunction(()=>!document.querySelector('#mkGo').disabled);
    const write=calls.filter(x=>x.method==='swapExecute').at(-1);
    assert.deepEqual(write.p,{assetA:wrong?usd:token,assetB:wrong?token:usd,budget:'268703892',minOut:'8589934592',fromLevel:0,span:64,oneOrder:true});
    const msg=await site.innerText('#mkMsg');
    if(wrong)assert.match(msg,/cannot verify/i);
    else assert.match(msg,/accepted.*final/i);
  }
  assert.equal(await page.evaluate(()=>posts.length),2);
  // The NFT pages use this same site method with a one-unit minimum.
  const refused=await site.evaluate(async({token,usd})=>{
    const {fill}=await import('/lib/dex.js');
    const r={complete:true,planned_rungs:1,settled_rungs:1,refused:[],total_in:400,total_out:1,
      paid_atomic:'400',received_atomic:'1',app_fee_atomic:'1'};
    const results=[];
    for(const extra of [{},{error:'denied'},{queued:true},{refused:['stale']},{status:'pending'},
      {paid_atomic:'401'},{received_atomic:'0'},{settled_rungs:0},{app_fee_atomic:'0'},{total_in:399}]){
      window.monerousd.rpc=async()=>({...r,...extra});
      try{await fill(token,usd,400,1);results.push(false);}
      catch{results.push(true);}
    }
    return results;
  },{token,usd});
  assert.deepEqual(refused,[false,...Array(9).fill(true)]);
  assert.deepEqual(errors,[]);
  console.log('Token page to wallet: exact input, edit invalidation, buy, sell and inconsistent receipt passed');
}finally{await browser.close();}
