import { bondReview, delegationPublication } from './settlement.mjs';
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
    window.__TAURI__ = {core:{invoke:async (cmd,request) => {
      if (cmd==='wallet_delegations') return {delegations:[]};
      if (cmd==='wallet_balance') {
        const b={verdict:'verified',balance_verified:true,spendable_sat_atomic:window.total,max_delegate_sat_atomic:window.total};
        window.reads?.push(b);
        return b;
      }
      if (!['wallet_bond_sat','wallet_delegate_sat'].includes(cmd)) throw Error('offline');
      const reply = window.receipt;
      window.calls.push({cmd,request,reply});
      return reply;
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const vid = 'ab'.repeat(32);
  const cases = await page.evaluate(async vid => {
    const results = [];
    for (const action of ['bond','delegate']) {
      const input = document.getElementById(action+'Amount');
      const status = document.getElementById(action+'Status');
      document.getElementById('delegateValidator').value = vid;
      for (const [text,units,shown=text] of [
        ['0.00000001','1'],['1e-8','1','0.00000001'],['1.000000010','100000001','1.00000001'],
        ['90071992.54740992','9007199254740992'],['90071992.54740993','9007199254740993'],
        ['184467440737.09551615','18446744073709551615'],['184467440737.09551616',null],
        ['-1',null],['1e-9',null],['1.000000001',null],['0',null]
      ]) {
        window.calls=[];
        window.total='18446744073709551615';
        window.reads=[];
        input.value=text;
        status.textContent='';
        window.receipt={verdict:'PUBLISHED',fee_atomic:'0',...(action==='bond'
          ? {requested_atomic:units,piece_atomic:units,weight_atomic:units,target_atomic:units,pieces_left:false,rebond:false}
          : {sat_atomic:units,validator:vid})};
        const done=action==='bond'?doBond():doDelegate();
        await new Promise(resolve=>setTimeout(resolve,0));
        const dialogs=[...document.querySelectorAll('.confirm-dialog')];
        const review=dialogs[0]?.innerText||'';
        for(const dialog of dialogs) dialog.querySelector('[data-confirm="yes"]').click();
        await done;
        const funds={before:window.total,opening:window.reads[0],confirmed:window.reads[1]};
        results.push({action,text,units,shown,review,count:dialogs.length,rows:window.calls,msg:status.textContent,funds});
      }
    }
    return results;
  },vid);
  assert.deepEqual(errors,[]);
  const failed=[];
  for (const {action,text,units,shown,review,count,rows,msg,funds} of cases) {
    if (units===null) {
      if (count || rows.length || !/whole base units/.test(msg)) failed.push([action,text,'invalid input accepted']);
      continue;
    }
    const check = (r, label=msg) => action==='bond' ? bondReview(r,shown,review,label,funds) : delegationPublication(r,shown,vid,false,label);
    if (count!==1 || rows.length!==1 || rows[0].request.amountSat!==shown || !review.includes(shown+' SAT') ||
        !/Network fee\s*\$0\.00/.test(review) || !msg.includes(shown+' SAT') || !msg.includes('confirmation pending') || !check(rows)) {
      failed.push([action,text,'amount or receipt']);
      continue;
    }
    if (check(rows,msg.replace(shown+' SAT','0 SAT')) || check(rows,msg.replace('confirmation pending','final'))) {
      failed.push([action,text,'wrong visible status']);
    }
    const changed=structuredClone(rows);
    changed[0].request.amountSat=Number(shown);
    if (check(changed)) failed.push([action,text,'numeric input']);
    changed[0].request.amountSat=shown+'1';
    if (check(changed)) failed.push([action,text,'changed amount']);
  }
  assert.deepEqual(failed,[]);
  console.log(cases.length+' synthetic SAT entry cases passed');
} finally { await browser.close(); }
