import { createRequire } from 'node:module';
import { validatorReview } from './settlement.mjs';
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
    window.__TAURI__ = { core: { invoke: async (cmd, args) => {
      const x = window.active;
      if (!x) throw Error('offline');
      if (cmd === 'wallet_balance') return x.balance;
      if (cmd === 'wallet_become_validator') {
        x.requests.push({cmd,request:args,reply:x.receipt});
        if (x.mode === 'lost') throw Error('response missing');
        if (x.mode === 'switch-after') x.change();
        return x.receipt;
      }
      if (cmd === 'wallet_set_keep_awake') {
        x.awake.push(args);
        if (x.mode === 'awake-error') throw Error('system setting unavailable');
        return {};
      }
      throw Error('offline');
    } }, event:{listen:async()=>()=>{}} };
  });
  await page.goto(origin + '/index.html');
  const cases = await page.evaluate(async () => {
    const results = [];
    const next = () => new Promise(r=>setTimeout(r,0));
    const btn = document.querySelector('#btnBecomeValidator'), st = document.querySelector('#bvStatus');
    for (const mode of ['accepted','large','reject','fee','wrong','bad-split','missing','partial','edit','switch-after','double',
                        'cancel','lost','awake-error','unverified','bad-number','overflow','stale-flag','not-a-validator',
                        'read degraded','read missing','read refused','read queued','read conflict','read pending',
                        'read zero','changed while reviewing','lost while reviewing','queued receipt','refused receipt','reason receipt']) {
      const amount = mode === 'large' ? '9007199254740993' : '100000001';
      const label = mode === 'large' ? '90071992.54740993' : '1.00000001';
      const x = window.active = {mode,requests:[],awake:[],change:()=>{_paymentRevision++;},
        balance:{balance_verified:true,verdict:'verified',spendable_sat_atomic:amount},
        receipt:{verdict:'PUBLISHED',became_validator:true,fee_atomic:'0',requested_atomic:amount,
          piece_atomic:amount,weight_atomic:amount,target_atomic:amount,pieces_left:false,rebond:false}};
      if (mode === 'reject') x.receipt.verdict='REJECTED';
      if (mode === 'missing') x.receipt=null;
      if (mode === 'fee') x.receipt.fee_atomic='1';
      if (mode === 'wrong') x.receipt.requested_atomic='100000002';
      if (mode === 'bad-split') x.receipt.target_atomic='200000002';
      if (mode === 'partial') Object.assign(x.receipt,{piece_atomic:'20000000',weight_atomic:'70000000',target_atomic:'150000001',pieces_left:true,rebond:true});
      if (mode === 'unverified') x.balance.balance_verified=false;
      if (mode === 'read degraded') x.balance.verdict='degraded';
      if (mode === 'read missing') delete x.balance.verdict;
      if (mode === 'read refused') x.balance.ok=false;
      if (mode === 'read queued') x.balance.queued=true;
      if (mode === 'read conflict') x.balance.verdict_reason='unconfirmed';
      if (mode === 'read pending') x.balance.status='PENDING';
      if (mode === 'read zero') Object.assign(x.balance,{spendable_sat_atomic:'0',balance_verified:false});
      if (mode === 'queued receipt') x.receipt.queued=true;
      if (mode === 'refused receipt') x.receipt.status='REJECTED';
      if (mode === 'reason receipt') x.receipt.reason='uncertain';
      if (mode === 'bad-number') x.balance.spendable_sat_atomic=100000001;
      if (mode === 'overflow') x.balance.spendable_sat_atomic='18446744073709551616';
      if (mode === 'stale-flag') x.receipt.pieces_left=true;
      if (mode === 'not-a-validator') x.receipt.became_validator=false;
      st.textContent='';btn.click(); if (mode === 'double') btn.click();
      await next();
      const dialogs=[...document.querySelectorAll('.confirm-dialog')], text=dialogs[0]?.innerText||'';
      if (mode==='edit') x.change();
      if (mode==='changed while reviewing') renderBondAvail({...x.balance,spendable_sat_atomic:'100000002'});
      if (mode==='lost while reviewing') renderBondAvail(null);
      for (const d of dialogs) d.querySelector(mode==='cancel'?'[data-confirm="no"]':'[data-confirm="yes"]').click();
      await next();
      const awake=[...document.querySelectorAll('.confirm-dialog')];
      for (const d of awake) d.querySelector('[data-confirm="no"]').click();
      await next();
      const message=st.textContent;
      const success=['accepted','partial','double','large','awake-error'].includes(mode);
      const abort=['unverified','bad-number','overflow','edit','cancel'].includes(mode);
      const ok=!btn.disabled && (mode.startsWith('read ') ? !dialogs.length && !x.requests.length && !awake.length && st.classList.contains('err') :
        mode.endsWith('while reviewing') ? dialogs.length===1 && !x.requests.length && !awake.length && st.classList.contains('err') :
        abort ? !x.requests.length && !awake.length :
        x.requests.length===1 && x.requests[0].request?.reviewedAtomic===amount &&
        dialogs.length===1 && text.includes(label+' SAT') && /\$0\.00/.test(text) &&
        (success ? awake.length===1 && x.awake.length===1 && !x.awake[0].on && /confirmation pending/i.test(message) &&
          message.includes(label+' SAT') && !st.classList.contains('err') &&
          (mode!=='partial' || message.includes('0.2 SAT') && message.includes('1.50000001 SAT')) &&
          (mode!=='awake-error' || /awake/i.test(message))
          : !awake.length && !x.awake.length && !/✓|confirmation pending/.test(message) &&
            (mode==='switch-after' || st.classList.contains('err'))));
      results.push({mode,ok,success,text,amount,requests:x.requests,message});
    }
    return results;
  });
  for (const c of cases) console.log(c.ok?'PASS':'FAIL',c.mode,c.ok?'':c.message.slice(0,68));
  assert.deepEqual(errors,[]);
  assert.deepEqual(cases.filter(c=>!c.ok).map(c=>c.mode),[]);
  for (const c of cases) {
    assert.equal(validatorReview(c.requests,c.amount,c.text,c.message),c.success,c.mode);
    if (!c.success) continue;
    assert.ok(validatorReview([],c.amount,c.text));
    for (const text of [c.text+' Extra fee $5',c.text.replace('no USDm is spent','USDm will be debited'),
        c.text.replace('Seven days','Three days'),c.text.replace('You bond','You withdraw')])
      assert.equal(validatorReview([],c.amount,text),false,'incorrect validator cost or action');
    assert.equal(validatorReview(c.requests,c.amount,c.text,c.message+' Confirmed.'),false);
    assert.equal(validatorReview(c.requests.concat(c.requests),c.amount,c.text,c.message),false);
    assert.equal(validatorReview(c.requests,c.amount,c.text.replace('$0.00','$1.00'),c.message),false);
    assert.equal(validatorReview(c.requests,c.amount,c.text.replace(/(\d[\d.]* SAT —)/,'1$1'),c.message),false);
    assert.equal(validatorReview(c.requests,c.amount,c.text,c.message.replace('Target weight','Unavailable')),false);
    assert.equal(validatorReview(c.requests,String(BigInt(c.amount)+1n),c.text,c.message),false);
  }
} finally {await browser.close();}
