// Local synthetic replies only. This pin cannot attest native settlement.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { networkPublication, networkReview } from './settlement.mjs';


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
    window.__TAURI__ = { core: { invoke: async (cmd,args) => {
      if (cmd === 'wallet_coin_max') return window.maxReply;
      if (cmd.endsWith('_send_quote')) { window.requests.push(args); return window.quote; }
      if (cmd.endsWith('_send')) {
        window.sends.push(args);
        if (window.deferSubmission) await new Promise(resolve => { window.releaseSubmission = resolve; });
        if (!window.reply) throw new Error('lost response');
        return window.reply;
      }
      throw new Error('offline');
    } }, event: { listen: async () => () => {} } };
  });
  await page.goto(origin+'/index.html');
  const cases=await page.evaluate(async () => {
    const cases=[], records=[];
    for (const [id,amount,atomic,fee,txid] of [
      ['eth','0.250000000000000001','250000000000000001','420000000000000','0x'+'ab'.repeat(32)],
      ['xmr','9007.199254740993','9007199254740993','10000001','ae'.repeat(32)],
      ['zec','0.25000001','25000001','10000','af'.repeat(32)],
      ['sol','0.250000001','250000001','5000','3'.repeat(88)]]) {
      const dest='synthetic-recipient-complete-address';
      const el=k=>document.getElementById(id==='xmr'
        ? ({Send:'btnXmrSend',To:'xmrSendTo',SendAmt:'xmrSendAmt',Go:'xmrSendGo',Status:'xmrSendStatus'})[k] : id+k);
      el('Send').click();
      await new Promise(resolve=>setTimeout(resolve,15));
      const coin=id.toUpperCase(), places={eth:18,xmr:12,zec:8,sol:9}[id];
      const field=el('SendAmt').closest('.amt-field');
      const key=AMT_HOLDING[coin][0];
      state[key] = {coin, ['spendable_'+id]:Number(amount), spendable_atomic:atomic, atomic_unit:'1'+'0'.repeat(places)};
      _px[coin]={usd:1,at:Date.now()};
      await amtAvail(field);
      cases.push([id,'exact available',field.querySelector('.amt-avail').textContent.includes(amount+' '+coin)]);
      const exact={coin,purpose:'send',max:Number(amount),max_units:atomic,fee_units:fee,
        atomic_unit:'1'+'0'.repeat(places),fee_usd:0.25};
      for (const [mode,reply] of [['exact max',exact],['wrong scale',{...exact,atomic_unit:'10'}],
          ['wrong asset',{...exact,coin:'other'}],['bad fee',{...exact,fee_units:'-1'}]]) {
        window.maxReply=reply;
        el('SendAmt').value='';
        field.querySelector('.amt-max').click();
        await new Promise(resolve=>setTimeout(resolve,5));
        const shown=field.querySelector('.amt-avail').textContent;
        cases.push([id,mode,mode==='exact max' ? el('SendAmt').value===amount &&
          shown.includes(amount+' '+coin) && shown.includes('$0.25') : !el('SendAmt').value && /could not read/i.test(shown)]);
      }
      const budget=BigInt(atomic)+BigInt(fee);
      for(const mode of ['publication','fraction','cancel','edited','fee missing','quote drift','receipt drift','invalid id','wrong verdict','lost','bad cost','no price',
          'short','unknown funds','balance changed','different coin']) {
        state[key]={coin:mode==='different coin'?'other':coin,atomic_unit:'1'+'0'.repeat(places),
          spendable_atomic:mode==='unknown funds'?null:String(mode==='short'?budget-1n:budget)};
        el('To').value=dest;
        el('SendAmt').value=amount+(mode==='fraction'?'1':'');
        window.sends=[]; window.requests=[];
        window.quote={send_atomic:mode==='quote drift'?'1':atomic,fee_atomic:mode==='fee missing'?null:fee,
          send_usd:mode==='no price'?null:100,fee_usd:mode==='bad cost'?-2:mode==='no price'?null:0.25};
        window.reply=mode==='lost'?null:{verdict:mode==='wrong verdict'?'REJECTED':'PUBLISHED',
          txid:mode==='invalid id'?'nonsense':txid,sent_atomic:atomic,fee_atomic:mode==='receipt drift'?'1':fee};
        const done=el('Go').onclick();
        await new Promise(r=>setTimeout(r,0));
        const dialog=document.querySelector('.confirm-dialog');
        const text=dialog?.innerText||'';
        if(mode==='edited') el('To').value='edited';
        if(mode==='balance changed') state[key].spendable_atomic=String(budget-1n);
        dialog?.querySelector(mode==='cancel'?'[data-confirm="no"]':'[data-confirm="yes"]').click();
        await done;
        const msg=el('Status').textContent;
        if(['short','unknown funds','balance changed','different coin'].includes(mode)) {
          cases.push([id,mode,!!dialog===(mode==='balance changed') && !window.sends.length && /Nothing was sent/.test(msg)]);
          continue;
        }
        const accepted=mode==='publication';
        const refuse=['fraction','cancel','edited','fee missing','quote drift','bad cost'].includes(mode);
        const debits={eth:'0.250420000000000001',xmr:'9007.199264740994',zec:'0.25010001',sol:'0.250005001'};
        const debit=debits[id]+' '+coin;
        if(accepted) cases.push([id,'combined debit in review and pending status',
          text.includes('Maximum debit') && text.includes('$100.25') && text.includes(debit) && msg.includes(debit)]);
        if(accepted || mode==='lost') cases.push([id,mode+' clears the submitted amount',
          el('SendAmt').value==='' && field.querySelector('.amt-usd').value==='']);
        if(mode==='no price') {
          cases.push([id,mode,window.sends.length===1 && (text.match(/No dollar price available/g)||[]).length===3 &&
            text.includes(debit) && /confirmation pending/i.test(msg)]);
          continue;
        }
        const good=accepted ? window.sends.length===1 && window.requests[0]?.sendAtomic===atomic &&
          window.sends[0]?.feeAtomic===fee && window.sends[0]?.sendAtomic===atomic &&
          text.includes(amount) && text.includes(dest) && text.includes('$0.25') &&
          text.includes({eth:'0.00042',zec:'0.0001',sol:'0.000005',xmr:'0.000010000001'}[id]) && /confirmation pending/i.test(msg)
          : refuse ? !window.sends.length : window.sends.length===1 && /uncertain/i.test(msg);
        if (accepted) records.push({id,dest,amount,text,rows:[
          {cmd:'wallet_'+id+'_send_quote',request:window.requests[0],reply:window.quote},
          {cmd:'wallet_'+id+'_send',request:window.sends[0],reply:window.reply}]});
        cases.push([id,mode,good]);
      }
    }
    const pause=()=>new Promise(r=>setTimeout(r,0));
    const el=k=>document.getElementById('zec'+k);
    const startPayment=async () => {
      el('To').value='synthetic-recipient';
      el('SendAmt').value='0.25';
      const result=el('Go').onclick();
      await pause();
      const dialog=document.querySelector('.confirm-dialog');
      dialog?.querySelector('[data-confirm="yes"]').click();
      await pause();
      return {dialog:!!dialog,result};
    };
    window.sends=[]; window.requests=[];
    state.zec={coin:'ZEC',atomic_unit:'100000000',spendable_atomic:'100000000'};
    window.quote={send_atomic:'25000000',fee_atomic:'15000',send_usd:25,fee_usd:0.015};
    window.reply={verdict:'PUBLISHED',sent_atomic:'25000000',fee_atomic:'15000',txid:'ab'.repeat(32)};
    window.deferSubmission=true;
    const pending=await startPayment();
    const release=window.releaseSubmission;
    window.deferSubmission=false;
    el('Send').click();
    await pause();
    const again=await startPayment();
    release?.();
    await Promise.all([pending.result,again.result]);
    cases.push(['zec','reopened send while first reply pending',pending.dialog && !again.dialog &&
      window.sends.length===1 && window.requests.length===1]);
    const fresh=await startPayment();
    await fresh.result;
    cases.push(['zec','new choice after first reply',fresh.dialog && window.sends.length===2]);
    window.deferSubmission=true;
    const detached=await startPayment();
    const endDetached=window.releaseSubmission;
    window.deferSubmission=false;
    document.getElementById('zecPanel').replaceChildren();
    el('Send').click();
    await pause();
    const rebuilt=await startPayment();
    const prevented=!rebuilt.dialog && /already being reviewed or submitted/.test(el('Status').textContent);
    el('SendAmt').value='0.125';
    endDetached?.();
    await Promise.all([detached.result,rebuilt.result]);
    cases.push(['zec','replaced form cannot repeat an in-flight request',detached.dialog && prevented &&
      window.sends.length===3 && window.requests.length===3 && el('SendAmt').value==='0.125']);
    return {checks:cases,records};
  });
  for (const [id,mode,ok] of cases.checks) console.log(ok?'PASS':'FAIL',id,mode);
  assert.deepEqual(errors,[]);
  assert.ok(cases.checks.every(x=>x[2]));
  assert.equal(cases.records.length,4);
  for(const {id,dest,amount,text,rows} of cases.records) {
    const visible = snapshot => networkReview(rows.slice(0,1),id,dest,amount,snapshot);
    assert.ok(visible(text), id+' synthetic review: '+text);
    assert.equal(visible(text.replace(dest,'another-address')),false);
    assert.equal(visible(text.replaceAll(amount,'0.3')),false);
    assert.equal(visible(text.replace(/At most [0-9.]+/, 'At most 1')),false);
    assert.equal(visible(text.replace(/[0-9.]+ (\w+) including the network fee/, '1 $1 including the network fee')),false);
    const matches=items=>networkPublication(items,id,dest,amount);
    assert.ok(matches(rows));
    assert.equal(matches(rows.slice(1)),false);
    assert.equal(matches([...rows,rows[1]]),false);
    for (const change of [r=>r[0].request.to='other',r=>r[1].request.feeAtomic='1',
        r=>r[1].reply.sent_atomic='1',r=>r[1].reply.txid='',r=>r[1].reply.verdict='REJECTED']) {
      const altered=structuredClone(rows);
      change(altered);
      assert.equal(matches(altered),false);
    }
    console.log('PASS',id,'independent publication checks');
  }
} finally { await browser.close(); }
