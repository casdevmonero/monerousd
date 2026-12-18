import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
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
  const page = await browser.newPage({reducedMotion:'reduce'});
  const origin = 'http://tauri.localhost';
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  // Advance the same browser timers as the UI simulator. Only local synthetic replies.
  await page.clock.install({time:new Date('2026-01-01T00:00:00Z')});
  await page.clock.pauseAt(new Date('2026-01-01T00:00:02Z'));
  await page.addInitScript(() => {
    window.__SAT_STATUS_LOADED = true;
    window.rig = {id:null, block:1, balance:0, history:0, queue:0, reads:[], descriptors:[]};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_saved') return {open:rig.id,wallets:[]};
      if(cmd==='node_rpc' && args.path==='/get_info') {
        if (rig.wait) return new Promise(resolve=>rig.reads.push(resolve));
        return {height:rig.block, mesh_joined:true};
      }
      if(cmd==='wallet_network_info') {
        if(rig.waitNet) return new Promise(resolve=>rig.descriptors.push(resolve));
        return {net:'current',on_canonical:true};
      }
      if(cmd==='wallet_balance') {
        rig.balance++;
        return {balance_verified:false,verdict:'degraded'};
      }
      if(cmd==='wallet_activity'){rig.history++;return {activity:[]};}
      if(cmd==='wallet_queued_sends'){rig.queue++;return {recovery:[],active:[],recent:[]};}
      if(cmd==='wallet_lock'){rig.id=null;return {};}
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const counts=()=>page.evaluate(()=>[rig.balance,rig.history,rig.queue]);
  const reset=()=>page.evaluate(()=>{rig.balance=rig.history=rig.queue=0;});
  const failures=[];
  const check=(label,actual,expected)=>{
    if(JSON.stringify(actual)!==JSON.stringify(expected)) failures.push({label,actual,expected});
  };
  await reset();
  await page.clock.runFor(5000);
  check('no wallet on welcome',await counts(),[0,0,0]);
  await reset();
  await page.evaluate(async()=>{
    rig.id='a'.repeat(16);
    await openNativeHoldings();
    showScreen('screen-home');
    rig.wait=true;
    window.first=homeStatusPoll();
    window.second=homeStatusPoll();
  });
  check('one outstanding status read',await page.evaluate(()=>rig.reads.length),1);
  await page.evaluate(async()=>{
    rig.wait=false;
    resetWalletSessionState();
    rig.id='b'.repeat(16);
    await openNativeHoldings();
    rig.block=200;
    await homeStatusPoll();
    rig.reads.forEach(resolve=>resolve({height:901,mesh_joined:false}));
    await Promise.all([first,second]);
  });
  await page.clock.runFor(100);
  check('old response cannot overwrite new height',await page.innerText('#homeStatus'),'● block 200');
  check('old response cannot trigger balance reads',await counts(),[1,0,0]);
  await reset();
  await page.evaluate(async()=>{
    resetWalletSessionState();
    rig.waitNet=true;
    rig.block=301;
    await openNativeHoldings();
    window.late=homeStatusPoll();
  });
  check('network descriptor belongs to the new session',await page.evaluate(()=>rig.descriptors.length),1);
  await page.evaluate(async()=>{
    rig.waitNet=false;
    resetWalletSessionState();
    rig.id='c'.repeat(16);
    await openNativeHoldings();
    rig.block=400;
    await homeStatusPoll();
    rig.descriptors.forEach(resolve=>resolve({net:'previous',on_canonical:false}));
    await late;
  });
  await page.clock.runFor(100);
  check('late network reply discarded', await page.evaluate(()=>document.getElementById('homeConn').textContent.includes('current')),true);
  await reset();
  // A height notification and a scheduled wallet refresh arrive in the same turn.
  await page.clock.runFor(4800);
  await page.evaluate(async()=>{
    rig.block=401;
    await homeStatusPoll();
    renderBalanceLater();
  });
  await page.clock.runFor(100);
  check('same turn reads once',await counts(),[1,1,1]);
  await reset();
  await page.evaluate(async()=>{
    await renderUsdBalance();
    await renderUsdBalance();
  });
  check('explicit cash reads stay independent',await counts(),[2,0,0]);
  await reset();
  await page.evaluate(async()=>{
    rig.wait=true;
    window.old=homeStatusPoll();
    rig.wait=false;
    renderBalanceLater();
    await logoutWallet();
    rig.reads.at(-1)({height:503});
    await old;
  });
  const started=performance.now();
  await page.clock.runFor(10500);
  console.log('Locked, 10500 ms of browser time in',Math.round(performance.now()-started),'ms');
  check('no wallet polling after lock',await counts(),[0,0,0]);
  // Render the same wallet and advance every timer in both motion settings.
  // Compare call counts independently of wall time.
  await page.evaluate(async()=>{
    rig.id='a'.repeat(16);
    await openNativeHoldings();
    showScreen('screen-home');
    await homeStatusPoll();
  });
  await page.clock.runFor(500);
  await reset();
  await page.clock.runFor(5000);
  check('periodic reads resume after reopening',await counts(),[1,1,1]);
  assert.deepEqual(errors,[]);
  if(failures.length) console.log(JSON.stringify(failures));
  assert.deepEqual(failures,[]);
  console.log('PASS Home refresh, account changes, late replies, lock and direct balance reads');
} finally {await browser.close();}
