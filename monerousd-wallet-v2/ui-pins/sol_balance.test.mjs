// Run from scratchpad/net/sol_balance_sim.py with synthetic Rust holding responses.
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
const here=path.dirname(fileURLToPath(import.meta.url));
const dist=path.resolve(here,'../dist');
const {chromium}=createRequire(import.meta.url)(process.env.UI_PIN_PLAYWRIGHT ||
  path.resolve(here,'../../../../monerousd-ide/node_modules/playwright-core'));
const snapshots=JSON.parse(fs.readFileSync(0,'utf8'));
const browser=await chromium.launch({headless:true});
try {
  const page=await browser.newPage({locale:'en-US',reducedMotion:'reduce'});
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>{
    const u=new URL(route.request().url());
    const file=path.resolve(dist,'.'+u.pathname);
    if(u.origin!=='http://tauri.localhost'||!file.startsWith(dist+path.sep)||!fs.existsSync(file))
      return route.abort();
    return route.fulfill({path:file});
  });
  await page.addInitScript(()=>{
    window.submissions=0;
    window.__TAURI__={core:{invoke:async cmd=>{
      if(cmd==='wallet_saved')return {open:'simulation',wallets:[]};
      if(cmd==='wallet_asset_price')return {usd:100};
      if(cmd==='wallet_sol_holding'&&window.sample)return window.sample;
      if(cmd==='wallet_sol_send_quote')return {send_atomic:'1749989999',fee_atomic:'5001',send_usd:174.999,fee_usd:0.0005001};
      if(cmd==='wallet_sol_send')window.submissions++;
      throw Error('No local observation');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto('http://tauri.localhost/index.html');
  const result=await page.evaluate(async rows=>{
    await openNativeHoldings();
    const el=s=>document.getElementById('sol'+s);
    async function read(row){
      window.sample=row;
      await renderSolHolding(true);
      return [el('Amt').textContent,el('Sub').textContent,el('Usd').textContent];
    }
    const pending=await read(rows[0]);
    el('Send').click();
    await new Promise(r=>setTimeout(r,20));
    el('To').value='synthetic';
    el('SendAmt').value='1.749989999';
    const done=el('Go').onclick();
    await new Promise(r=>setTimeout(r,0));
    const dialog=document.querySelector('.confirm-dialog');
    dialog?.querySelector('[data-confirm="no"]').click();
    await done;
    const warning=el('Status').textContent;
    return {pending,dialog:!!dialog,warning,submissions:window.submissions,final:await read(rows[1]),
      rollback:await read(rows[2]),incoming:await read(rows[3]),credit:await read(rows[4]),
      missing:await read(null),unavailable:holdingUnits('SOL',9)===null};
  },snapshots);
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.pending,['1.749994999 SOL','Outgoing payment pending · spendable 1.749994999 SOL','$175.00']);
  assert.equal(result.dialog,false);
  assert.equal(result.submissions,0);
  assert.match(result.warning,/Only 1\.749994999 SOL is spendable/);
  assert.equal(result.final[0],result.pending[0]);
  assert.doesNotMatch(result.final[1],/pending/);
  assert.equal(result.rollback[0],'2 SOL');
  assert.match(result.incoming[1],/0\.250000001 SOL arriving/);
  assert.equal(result.credit[0],'0.250000001 SOL');
  assert.doesNotMatch(result.credit[1],/arriving/);
  assert.equal(result.missing[0],'— SOL');
  assert.equal(result.unavailable,true);
  console.log('SOL pending debit, one-unit fee shortfall, rollback, credit and missing read passed');
} finally {await browser.close()}
