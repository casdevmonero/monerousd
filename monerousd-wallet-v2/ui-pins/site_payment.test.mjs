import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {confirmationView,paymentConfirmation,siteOpening,cashHomeMatches} from './settlement.mjs';
import assert from 'node:assert/strict';


const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(here, '../dist');
let pkg = process.env.UI_PIN_PLAYWRIGHT;
for (let d = here; !pkg && d !== path.dirname(d); d = path.dirname(d)) {
  const p = path.join(d, 'monerousd-ide/node_modules/playwright-core');
  if (fs.existsSync(p)) pkg = p;
}
const { chromium } = createRequire(import.meta.url)(pkg || 'playwright-core');
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage();
  const origin = 'http://tauri.localhost';
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  await page.addInitScript(() => {
    // Exercise the installed form with synthetic local replies only.
    window.__TAURI__ = { core: { invoke: async (cmd, args) => {
      if (cmd==='web3_respond') {window.response=args;return true;}
      if (cmd === 'wallet_balance') return { balance_verified:true, verdict:'verified',
        atomic:500000000, final_atomic:500000000, usdm:5, pending_atomic:0, pending_usdm:0,
        settling_atomic:0, settling_usdm:0, pending_change_atomic:0, pending_change_usdm:0, confirming_atomic:0, assets:{} };
      if (cmd === 'wallet_support_fee') return {on:window.mode === 'split',bps:10};
      if (cmd === 'wallet_asset_send_quote') {
        const pieces = window.mode === 'split' || window.mode.startsWith('partial') ? 2 : 1;
        return {asset:args.assetTagHex, atomic:args.atomic, pieces,
          max_fee_atomic:window.mode === 'invalid quote' ? 1 : pieces * 100000};
      }
      if (cmd === 'dapp_provider_transfer') {
        window.calls.push(args);
        if (window.mode === 'lost') throw Error('connection closed');
        return window.answer;
      }
      if (cmd === 'wallet_queued_sends') return window.mode === 'queue conflict' ?
        {ok:false,sends:window.rows} : {sends:window.rows};
      if (cmd === 'wallet_send_status') return window.splitStatus ?? {confirmed:true, verdict:true};
      throw Error('offline');
    }}, event:{listen:async()=>()=>{}} };
  });
  await page.goto(origin + '/index.html');
  const to='fresh-local-recipient-'+'b'.repeat(70), site='http://127.0.0.1:17751';
  const request={to,amountUsdm:1.25,maxFeeAtomic:100000,supportFeeAtomic:0};
  const receipt={status:'pending',tx_hash:'21'.repeat(32),nullifier_hex:'31'.repeat(32),
    recipient_cm:'41'.repeat(32),sent_usdm:1.25,change_usdm:3.749,inputs:1,fee_usdm:0.001};
  const queued={ok:true,status:'settling',queued:true,id:'ab'.repeat(8)};
  const cases=[['direct',receipt,'pending'],['queued',queued,'settling'],['cancel',receipt],
    ['wrong fee',{...receipt,fee_usdm:0}],['wrong principal',{...receipt,sent_usdm:1.24}],
    ['failed',{...receipt,ok:false}],['uncertain',{...queued,status:'pending'}],
    ['bad id',{...queued,id:'unknown'}],['unsupported final',{...receipt,status:'final'}]];
  const issues=[];
  page.setDefaultTimeout(1300);
  for (const [name,answer,want] of cases) {
    await page.evaluate(({to,site,answer})=>{
      Object.assign(window,{mode:'valid',calls:[],answer,response:null});
      web3Answer({id:'site-read',method:'transfer',params:{to,amount:'1.25'},origin:site});
    },{to,site,answer});
    const dialog=page.locator('.confirm-dialog');
    const view=await dialog.evaluate(confirmationView);
    assert.deepEqual(await page.evaluate(()=>calls),[]);
    await dialog.locator('[data-confirm="'+(name==='cancel'?'no':'yes')+'"]').click();
    await page.waitForFunction(()=>window.response);
    const r=await page.evaluate(()=>({response,calls}));
    const expected={to,amount:1.25,feeAtomic:100000,site};
    try {
      assert.deepEqual(r.calls,name==='cancel'?[]:[request]);
      assert.equal(r.response.ok,!!want);
      assert.deepEqual(r.response.result,want?{status:want}:null);
      assert.ok(paymentConfirmation(view,expected));
      for(const wrong of [{site:site+'9'},{to:to+'x'},{feeAtomic:200000},{amount:1.26},{site:''}]){
        assert.equal(paymentConfirmation(view,{...expected,...wrong}),false);
      }
    } catch {issues.push(name);}
  }
  await page.evaluate(async()=>{
    showScreen('screen-home');
    switchView('wallet');
    await renderUsdBalance();
  });
  const exact = () => page.evaluate(cashHomeMatches,{want:500000000,final:true});
  await page.waitForFunction(cashHomeMatches,{want:500000000,final:true},{timeout:1200});
  await page.click('.nav-item[data-view="browser"]');
  assert.equal(await exact(),false,'the browser tab hides the opening balance');
  const read = async (test,ms)=>{
    const end=Date.now()+ms;
    do {
      if (await test(await page.evaluate(()=>window.__TAURI__.core.invoke('wallet_balance')))) return true;
      await new Promise(resolve=>setTimeout(resolve,30));
    } while (Date.now()<end);
    return false;
  };
  assert.equal(await siteOpening(page,read,()=>1200,500000000),true,'check the opening after linking a website');
  assert.equal(await exact(),true);
  assert.equal(await siteOpening(page,read,()=>1200,500000001),false);
  assert.deepEqual(errors,[]);
  console.log({cases:cases.length,issues});
  assert.deepEqual(issues,[]);
} finally { await browser.close(); }
