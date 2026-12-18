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
    // Local synthetic results from the queue and the independent Activity read.
    window.rig = {queue:[], active:[], recent:[], history:[], queries:0, sends:0};
    window.__TAURI__ = {core:{invoke:async(cmd,args) => {
      if (cmd === 'wallet_queued_sends') {
        if (!args?.recoveryOnly) throw Error('Activity requested raw payment receipts');
        rig.queries++;
        if (rig.hold) return new Promise(resolve => {rig.lateQueue = resolve;});
        if (rig.unreadable) throw Error('unavailable');
        return {recovery:rig.queue, active:rig.active, recent:rig.recent, ...rig.reply};
      }
      if (cmd === 'wallet_activity') {
        if (rig.hold) return new Promise(resolve => {rig.lateHistory = resolve;});
        if (rig.offline) throw Error('offline');
        return {activity:rig.history};
      }
      if (cmd === 'wallet_send') ++rig.sends;
      throw Error('offline');
    }}, event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin + '/index.html');
  const results = await page.evaluate(async () => {
    const checks=[];
    const check=(name, ok)=>checks.push({name, ok:!!ok});
    const text=id=>document.getElementById(id)?.textContent || '';
    const row={state:'interrupted', to:'receiver <b>demo</b>', atomic:'125000000',
      max_fee_atomic:'200000', at_ms:1700000000000, admitted:{atomic:'100000001',fee_atomic:'100000',pieces:1}};
    const dropped={kind:'sent',direction:'out',usdm:1.00000001,amount:100000001,to:'demo',status:'dropped'};
    const recovered = id=>/interrupted/i.test(text(id)) && text(id).includes('$1.25') && text(id).includes('$1.00000001') &&
      text(id).includes('$0.001') && /do not resend/i.test(text(id)) && /finality.*unknown/i.test(text(id));
    const a='activityRecovery', w='walletRecovery';
    state.view='activity';
    rig.queue=[row]; rig.history=[dropped];
    await loadActivity();
    check('exact request and admitted prefix',recovered(a));
    check('no resend instruction',!/send it again|money is back/i.test(text('activityList')));
    check('escaped recipient',text(a).includes('receiver <b>demo</b>') && !document.querySelector('#activityRecovery b'));
    check('no duplicate ledger entry',document.querySelectorAll('#activityList .activity-row').length===1 &&
      !document.querySelector('#activityRecovery .activity-row'));
    rig.offline=true; await loadActivity();
    check('independent of node history',recovered(a));
    rig.offline=false; rig.history=[];
    rig.queue=[{...row, admitted:null, max_fee_atomic:null}]; await loadActivity();
    check('no assumed progress after crash',/interrupted/i.test(text(a)) && !/accepted|\$0\.00/i.test(text(a)));
    rig.queue=[{...row,admitted:{...row.admitted,atomic:'125000000'}}]; await loadActivity();
    check('invalid progress never counted',/interrupted/i.test(text(a)) && !/accepted/i.test(text(a)));
    for (const pieces of [1, 2]) {
      const fee = String(pieces * 100000);
      rig.queue=[{...row,max_fee_atomic:fee,admitted:{pieces,atomic:row.atomic,fee_atomic:fee}}];
      await loadActivity();
      check('full admission without recipient confirmation '+pieces,/node accepted \$1\.25/i.test(text(a)) &&
        text(a).includes(pieces === 1 ? '$0.001' : '$0.002') && /recipient finality is unknown/i.test(text(a)) &&
        /do not resend/i.test(text(a)) && !/settled|confirmed|complete/i.test(text(a)));
    }
    rig.queue=[{...row,admitted:{pieces:2,atomic:'125000001',fee_atomic:'200000'}}]; await loadActivity();
    check('overstated admission refused',!/accepted/i.test(text(a)));
    rig.queue=[{...row,atomic:'9007199254740993',admitted:null}]; await loadActivity();
    check('amount beyond Number precision',text(a).replaceAll(',','').includes('$90071992.54740993'));
    rig.unreadable=true; await loadActivity();
    check('unreadable queue visible',/unavailable/i.test(text(a)));
    rig.unreadable=false; rig.queue=[]; await loadActivity();
    check('empty queue clears warning',!text(a));
    const waiting={...row,state:'queued',admitted:null,to:'payee <em>one</em>'};
    const sending={...row,state:'sending'};
    const submitted={...row,state:'sent',admitted:{pieces:2,atomic:row.atomic,fee_atomic:'200000'}};
    rig.offline=true; rig.active=[waiting,sending];
    await loadActivity();
    check('ongoing requests visible without node history',/queued/i.test(text(a)) && /sending/i.test(text(a)) &&
      /do not resend/i.test(text(a)) && text(a).includes('$1.25') && text(a).includes('$1.00000001') &&
      /at least/i.test(text(a)) && text(a).includes('$0.001') && !/interrupted|confirmed|settled/.test(text(a)));
    check('active recipients are escaped',text(a).includes('payee <em>one</em>') && !document.querySelector('#activityRecovery em'));
    rig.queue=[row]; state.view='wallet'; await loadWallet();
    check('home shows concurrent and interrupted requests separately',recovered(w) && /queued/i.test(text(w)) &&
      !document.querySelector('#walletRecovery .activity-row'));
    rig.queue=[]; rig.active=[]; rig.recent=[submitted]; state.view='activity'; await loadActivity();
    const saved=document.querySelector('#activityRecovery details');
    check('local submissions stay separate from confirmed history',saved && /on this device/i.test(saved.querySelector('summary').textContent) &&
      /submitted/i.test(text(a)) && /recipient finality is unknown/i.test(text(a)) &&
      text(a).includes('$1.25') && text(a).includes('$0.002') && !/confirmed|settled|paid in full/i.test(text(a)) &&
      !document.querySelector('#activityRecovery .activity-row'));
    if(saved) saved.open=true;
    await loadActivity();
    check('unchanged list stays expanded',document.querySelector('#activityRecovery details')?.open);
    for (const [label,reply,recent] of [['error',{error:'stale'},submitted], ['refused',{ok:false},submitted],
        ['bad record',{}, {...submitted,error:'lost'}], ['refused record',{}, {...submitted,ok:false}]]) {
      rig.reply=reply; rig.recent=[recent]; await loadActivity();
      check(label+' cannot confirm a submission',/unavailable|unknown/i.test(text(a)) && !/submitted|accepted/i.test(text(a)));
    }
    rig.reply={};
    rig.recent=[{...submitted,admitted:null},{...submitted,state:'failed',admitted:null}]; await loadActivity();
    check('no evidence of delivery from local states alone',/unknown/i.test(text(a)) && /error/i.test(text(a)) &&
      !/submitted|accepted|confirmed|settled|retry now/i.test(text(a)));
    rig.recent=[{...submitted,admitted:{...submitted.admitted,atomic:'100000001'}}]; await loadActivity();
    check('a partial receipt cannot substantiate the full request',/unknown/i.test(text(a)) && !/submitted|accepted/i.test(text(a)));
    rig.active=[submitted]; rig.recent=[]; await loadActivity();
    check('contradictory queue states refused',/unavailable/i.test(text(a)));
    rig.active=[]; rig.recent=[submitted]; rig.offline=false; await loadActivity();
    check('no second debit in the activity list',!document.querySelector('#activityList .activity-row') &&
      !/No activity yet/i.test(text('activityList')));
    rig.recent=[]; await loadActivity();
    check('retired notices clear',!text(a));
    const credit={kind:'received',direction:'in',amount_atomic:'9007199254740993',usdm:90071992.54740992,
      unit:'USDm',height:1400,status:'confirmed',settled:true,spent:false};
    rig.history=[credit,{...credit,unit:'SAT',height:null,amount_atomic:'1',usdm:1e-8,status:'pending',settled:false},
      {...credit,settled:undefined,amount_atomic:'125000000',usdm:1.25},
      {...credit,status:'pending',settled:true,amount_atomic:'900000000',usdm:9}];
    await loadActivity();
    const rows=[...document.querySelectorAll('#activityList .activity-row')];
    const detail=i=>rows[i].querySelector('.activity-meta').textContent;
    check('exact cash amount above safe integer',rows[0].textContent.replaceAll(',','').includes('90071992.54740993 USDm'));
    check('final requires evidence',/FINAL/.test(detail(0)) && !/FINAL/.test(detail(2)) && !/FINAL/.test(detail(3)));
    check('settling asset and unknown height',/pending/i.test(detail(1)) && !/block/i.test(detail(1)) &&
      rows[1].textContent.includes('0.00000001 SAT'));
    check('known height above one thousand',detail(0).replaceAll(',','').includes('block 1400'));
    rig.history=[];
    rig.queue=[row]; state.view='wallet'; await loadWallet();
    check('reopening shows a warning',recovered(w));
    state.view='activity'; rig.hold=true;
    const late=loadActivity();
    await new Promise(resolve=>setTimeout(resolve,10));
    resetWalletSessionState();
    rig.lateHistory?.({activity:[dropped]});
    rig.lateQueue?.({recovery:[row],active:[waiting],recent:[submitted]});
    await late;
    check('old wallet cannot repaint after switching',!text(w) && !text(a) && !text('activityList').includes('demo') &&
      !text('walletActivityPeek').includes('demo'));
    check('read only',rig.queries>0 && rig.sends===0);
    return checks;
  });
  console.log('Synthetic payment recovery',results.filter(x=>x.ok).length,'/',results.length);
  assert.deepEqual(errors,[]);
  assert.deepEqual(results.filter(x=>!x.ok).map(x=>x.name),[]);
} finally { await browser.close(); }
