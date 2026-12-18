// Real confirmation page, synthetic book terms and a local command log.
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {confirmationView, bookAskReview, bookAskPosted} from './settlement.mjs';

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
      if(cmd==='dapp_provider_order_terms'){
        window.quotes.push(args);
        return {give:args.giveHex,get:args.getHex,input:[args.lot,args.pay,args.expiresAtHeight],
          lot:'9007199254740992',pay:'268435456',expires:'12352',...window.patch};
      }
      if(cmd!=='dapp_provider_order_post')throw Error('offline');
      window.posts.push(args);
      return {resting:true,level:1};
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const give='ab'.repeat(24),get='0'.repeat(48);
  const p={give,get,lot:'9007199254740993',pay:'268435457',expires:'12345'};
  const failures=[];
  const receipt={resting:true,refused:null,level:0,nullifier:'ab'.repeat(32)};
  assert.equal(bookAskPosted(receipt),true);
  for(const bad of [{resting:false},{resting:1},{refused:'rejected'},{error:'failed'},
      {queued:true},{level:null},{level:64},{nullifier:'0'.repeat(64)}])
    assert.equal(bookAskPosted({...receipt,...bad}),false);
  for(const [name,input,patch] of [
    ['post',p,{}],['cancel',p,{}],['wrong asset',p,{get:give}],['zero',p,{pay:'0'}],
    ['larger lot',p,{lot:'9007199254740994'}],['expired',p,{expires:'12344'}],
    ['denied',p,{ok:false}],['wrong request',p,{input:[]}],['fraction',{...p,pay:1.5},{}],
    ['unsafe number',{...p,lot:Number(p.lot)},{}],['same asset',{...p,give:get},{}],
    ['overflow',{...p,lot:'18446744073709551616'},{}]
  ]){
    await page.evaluate(({input,patch})=>{
      Object.assign(window,{patch,quotes:[],posts:[],result:null});
      _dappProviderCall('orderPost',input).then(()=>window.result='ok',()=>window.result='no');
    },{input,patch});
    await page.waitForFunction(()=>window.result || document.querySelector('.confirm-dialog'));
    const dialog=page.locator('.confirm-dialog');
    const view=await dialog.count()?await dialog.evaluate(confirmationView):null;
    const prior=await page.evaluate(()=>posts.length);
    if(view)await dialog.locator('[data-confirm="'+(name==='post'?'yes':'no')+'"]').click();
    await page.waitForFunction(()=>window.result);
    const result=await page.evaluate(()=>({posts,quotes,result}));
    try{
      assert.equal(prior,0);
      if(['post','cancel'].includes(name)){
        assert.ok(view.unique && view.warned);
        assert.equal(result.quotes[0].lot,p.lot);
        assert.equal(view.rows[0].detail,'90071992.54740992 · '+give);
        assert.equal(view.rows[1].value,'$2.68435456');
        assert.equal(view.rows[2].detail,'Block 12352');
        assert.equal(view.rows[3].value,'$0.00');
        const ask={give,get,lot:'9007199254740992',pay:'268435456',expires:'12345'};
        assert.equal(bookAskReview(ask,view),true);
        for(const bad of [{give:'cd'.repeat(24)},{pay:'268435455'},{lot:p.lot},{expires:'12353'}])
          assert.equal(bookAskReview({...ask,...bad},view),false);
        const changed=structuredClone(view);
        changed.rows[3].value='$0.01';
        assert.equal(bookAskReview(ask,changed),false);
      }else assert.equal(view,null);
      assert.equal(result.result,name==='post'?'ok':'no');
      assert.deepEqual(result.posts,name==='post'?[{giveHex:give,getHex:get,lot:'9007199254740992',pay:'268435456',expiresAtHeight:'12352'}]:[]);
    }catch{ failures.push(name); }
  }
  console.log({cases:12,failures});
  assert.deepEqual(failures,[]);
  assert.deepEqual(errors,[]);
}finally{await browser.close();}
