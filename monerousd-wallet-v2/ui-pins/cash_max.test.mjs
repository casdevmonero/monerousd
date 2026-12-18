import { createRequire } from 'node:module';
import { confirmationView, paymentConfirmation, paymentDebit, reopenedMaxPayment } from './settlement.mjs';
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
    window.__TAURI__ = { core: { invoke: async (cmd,args) => {
      const x = window.example;
      if (!x) throw Error('offline');
      if (cmd === 'wallet_balance') {
        x.reads=(x.reads||0)+1;
        return x.balance;
      }
      if (cmd === 'wallet_asset_send_quote') {
        x.asked.push(args);
        if (x.mode === 'unavailable') throw Error('missing');
        if (x.mode === 'switch') x.change();
        if (x.mode === 'edited') document.getElementById('sendAmount').value='1.25';
        return x.reply;
      }
      if (cmd === 'wallet_support_fee') return { on:false, bps:10 };
      if (cmd === 'wallet_send_status') return {confirmed:true, verdict:true, inputs:1, sent_atomic:'2999900000'};
      if (cmd === 'wallet_send') {
        x.sent++;
        if (x.mode !== 'send') throw Error('unexpected submission');
        const reply = {status:'pending', inputs:1, sent_usdm:29.999, fee_usdm:0.001, change_usdm:0,
          tx_hash:'31'.repeat(32), nullifier_hex:'21'.repeat(32), recipient_cm:'41'.repeat(32)};
        x.command = {request:args, reply};
        Object.assign(x.balance, {atomic:0, final_atomic:0, usdm:0, max_send_atomic:{['0'.repeat(48)]:0}});
        return reply;
      }
      throw Error('offline');
    } }, event: {listen:async()=>()=>{}} };
  });
  await page.goto(origin+'/index.html');
  const cases = await page.evaluate(async()=>{
    switchView('send');
    const results=[], zero='0'.repeat(48);
    const field=document.getElementById('sendAmountField');
    const button=field.querySelector('.amt-max'), input=document.getElementById('sendAmount'), line=field.querySelector('.amt-avail');
    const spendable=(atomic,extra={})=>({balance_verified:true,verdict:'verified',atomic,
      usdm:atomic/1e8, final_atomic:atomic, settling_atomic:0, settling_usdm:0, pending_atomic:0, pending_usdm:0,
      pending_change_atomic:0,pending_change_usdm:0,confirming_atomic:0,...extra});
    const rig=window.example={balance:spendable(2999900000),reads:0};
    const check=(mode,ok)=>results.push({mode,ok,text:line.textContent,value:input.value});
    await amtAvail(field);
    check('spendable does not round up to 30',line.textContent==='Spendable 29.999 USDm');
    rig.reads=0;
    rig.balance=spendable(1,{pending_change_atomic:99999999,pending_change_usdm:0.99999999});
    await renderUsdBalance();
    check('exclude change and preserve one spendable unit',rig.reads===1 &&
      line.textContent==='Spendable 0.00000001 USDm' && document.getElementById('homeBalance').textContent==='1.00');
    for(const change of [{balance_verified:false},{verdict:'degraded'},{final_atomic:2},{usdm:1}]) {
      rig.balance=spendable(1,change);
      await renderUsdBalance();
      check('clear unavailable '+Object.keys(change)[0],!line.querySelector('b') && !line.textContent.includes('Spendable '));
    }
    let finish;
    rig.balance=new Promise(resolve=>{finish=resolve;});
    const old=amtAvail(field);
    await Promise.resolve();
    rig.balance=spendable(123456789);
    await renderUsdBalance();
    finish(spendable(3000000000));
    await old;
    check('older read cannot repaint Send',line.textContent==='Spendable 1.23456789 USDm');
    resetBalanceView();
    check('no spendable balance from last wallet',!line.querySelector('b') && !line.textContent.includes('Spendable '));
    for(const [v,expected] of [[0,'$0.00'],[1e-15,'$0.001'],[0.00100000000001,'$0.002'],
        [0.00999999,'$0.01'],[0.07,'$0.07'],[0.07000000000001,'$0.08'],[0.00625,'$0.007'],
        [0.009,'$0.009'],[1234.56000001,'$1,234.57'],[Number.MIN_VALUE,'$0.001'],
        [-0.01,'No dollar price available'],[Infinity,'No dollar price available']]){
      check('cost ceiling '+v,usdCostText(v)===expected);
    }
    for (const mode of ['complete','dust','three','above-cent','last-unit','unverified','mismatch','wrong fee','wrong asset',
                        'unavailable','switch','edited','unsafe','missing','degraded','too much','wrong final','zero']) {
      const amount=mode==='last-unit'?1:mode==='three'?2499700000:mode==='above-cent'?250000001:mode==='zero'?0:2999900000;
      const n=mode==='three'?3:1;
      const balance=amount+n*100000+(mode==='dust'?100001:0);
      const x=window.example={mode,asked:[],sent:0,change:()=>{_paymentRevision++;},
        balance:{usdm:balance/1e8,atomic:balance,usdm_max_send:amount/1e8,
          max_send_atomic:{[zero]:amount},balance_verified:true,verdict:'verified',final_atomic:balance,
          settling_atomic:0,settling_usdm:0,pending_atomic:0,pending_usdm:0,pending_change_atomic:0,pending_change_usdm:0,confirming_atomic:0},
        reply:{asset:'USDM',atomic:amount,pieces:n,max_fee_atomic:n*100000}};
      if(mode==='above-cent') x.balance.usdm_max_send=2.5;
      if(mode==='unverified') x.balance.balance_verified=false;
      if(mode==='degraded') x.balance.verdict='degraded';
      if(mode==='wrong fee') x.reply.max_fee_atomic+=1;
      if(mode==='wrong asset') x.reply.asset='SAT';
      if(mode==='mismatch') x.reply.atomic-=1;
      if(mode==='missing') delete x.balance.max_send_atomic[zero];
      if(mode==='unsafe') x.balance.max_send_atomic[zero]=Number.MAX_SAFE_INTEGER+1;
      if(mode==='too much') x.balance.atomic-=1;
      if(mode==='wrong final') x.balance.final_atomic+=1;
      input.value=''; line.dataset.max=''; line.textContent='';
      button.click();
      for(let i=0;button.disabled && i<30;i++) await new Promise(r=>setTimeout(r,1));
      const good=['complete','dust','three','above-cent','last-unit'].includes(mode);
      const fee=n===1?'$0.001':'$0.003', amountText=mode==='last-unit'?'0.00000001':String(amount/1e8);
      const text=line.textContent;
      const ok=!x.sent && !button.disabled && (good ? x.asked.length===1 && x.asked[0]?.assetTagHex==='USDM' &&
        x.asked[0].atomic===amount && input.value===amountText && text.includes(amountText+' USDm') &&
        text.includes(fee+' in USDm for '+n+' note') :
        mode==='edited'?input.value==='1.25':!input.value && !text.startsWith('Max '));
      results.push({mode,ok,text,value:input.value});
    }
    return results;
  });
  for(const c of cases) console.log(c.ok?'PASS':'FAIL',c.mode,c.ok?'':c.value+' '+c.text.slice(0,94));
  await page.setViewportSize({width:360,height:580});
  const to = 'fixture-payee-'.padEnd(3200,'b')+'end';
  await page.evaluate(to=>{
    const x=window.example;
    x.mode='send'; x.asked=[];
    Object.assign(x.balance,{usdm:30,atomic:3000000000,final_atomic:3000000000,max_send_atomic:{['0'.repeat(48)]:2999900000}});
    x.reply={asset:'USDM',atomic:2999900000,pieces:1,max_fee_atomic:100000};
    document.getElementById('sendTo').value=to;
    document.getElementById('sendAsset').value='USDM';
    document.querySelector('#sendAmountField .amt-max').click();
  },to);
  await page.waitForFunction(()=>document.getElementById('sendAmount').value==='29.999',null,{timeout:2000});
  await page.evaluate(()=>{window.sentResult=doSend();});
  const dialog=await page.waitForSelector('[role="dialog"]',{timeout:3000});
  const view=await dialog.evaluate(confirmationView);
  assert.ok(paymentConfirmation(view,{to,amount:29.999,feeAtomic:100000}));
  const other=to.slice(0,2000)+'c'+to.slice(2001);
  assert.equal(paymentConfirmation(view,{to:other,amount:29.999,feeAtomic:100000}),false,
    'the review must distinguish recipients with matching beginnings and endings');
  assert.equal(view.recipient===to,true,'show the complete destination before approval');
  assert.ok(await dialog.evaluate(d=>{
    const r=d.querySelector('.confirm-recipient'), approve=d.querySelector('[data-confirm="yes"]');
    if (!r || r.scrollHeight<=r.clientHeight || r.clientHeight<32 || r.tabIndex!==0) return false;
    r.scrollTop=r.scrollHeight;
    return r.scrollTop>0 && r.scrollWidth<=r.clientWidth && d.scrollWidth<=d.clientWidth &&
      d.getBoundingClientRect().top>=0 && approve.getBoundingClientRect().bottom<=innerHeight;
  }), 'the full address can be reviewed without hiding fees or buttons on a phone');
  assert.equal(await dialog.evaluate(d=>{
    const r=d.querySelector('.confirm-recipient');
    r.after(r.cloneNode(true));
    return d.querySelectorAll('.confirm-recipient').length;
  }),2);
  assert.equal(paymentConfirmation(await dialog.evaluate(confirmationView),{to,amount:29.999,feeAtomic:100000}),false);
  await dialog.evaluate(d=>d.querySelectorAll('.confirm-recipient')[1].remove());
  await page.click('[role="dialog"] [data-confirm="yes"]');
  const x=await page.evaluate(async()=>{
    await window.sentResult;
    const {command,balance,asked,sent}=window.example;
    return {command,balance,asked,sent,text:document.getElementById('sendStatus').textContent};
  });
  assert.equal(x.sent,1);
  assert.equal(x.asked.length,2);
  assert.match(x.text,/Broadcast|Confirmed/);
  await page.evaluate(()=>renderUsdBalance());
  assert.equal(await page.innerText('#sendAmountField .amt-avail'),'Spendable 0 USDm');
  const debit={to,amount:29.999,before:3000000000,feeAtomic:100000,command:x.command,balance:x.balance,
    status:{confirmed:true,verdict:true,inputs:1,sent_atomic:'2999900000'}};
  assert.equal(paymentDebit(debit),0);
  assert.equal(paymentDebit({...debit,feeAtomic:99999}),null);
  assert.equal(paymentDebit({...debit,balance:{...x.balance,atomic:1,final_atomic:1}}),null);
  assert.equal(paymentDebit({...debit,status:{confirmed:false,verdict:false}}),null);
  const stored = {id:'ab'.repeat(8), state:'sent', to, atomic:2999900000, max_fee_atomic:100000, support_fee_atomic:0,
    admitted:{atomic:'2999900000',fee_atomic:'100000',pieces:1}, result:x.command.reply};
  const persisted = (rows,command=x.command) => reopenedMaxPayment({sends:rows},command,x.command.reply);
  assert.ok(persisted([stored]));
  assert.equal(reopenedMaxPayment({error:'lost',sends:[stored]},x.command,x.command.reply),false);
  const queued = {...x.command,reply:{ok:true,queued:true,status:'settling',id:stored.id}};
  assert.equal(persisted([stored],{...queued,reply:{...queued.reply,ok:false}}),false);
  assert.ok(persisted([stored],queued));
  assert.equal(persisted([{...stored,id:'bc'.repeat(8)}],queued),false);
  assert.equal(persisted([stored,stored]),false);
  for(const change of [{to:'someone else'},{atomic:2999900001},{support_fee_atomic:1},{max_fee_atomic:1},{state:'sending'},
      {admitted:null},{admitted:{...stored.admitted,pieces:2}},{result:{...stored.result,tx_hash:'fb'.repeat(32)}},
      {result:{...stored.result,change_usdm:0.001}},{result:{...stored.result,fee_usdm:0.002}}]) {
    assert.equal(persisted([{...stored,...change}]),false);
  }
  console.log('PASS local Max receipt and mismatched recovery records');
  console.log('PASS Max to confirmation, fresh quote, synthetic debit and zero change');
  assert.deepEqual(errors,[]);
  assert.deepEqual(cases.filter(c=>!c.ok).map(c=>c.mode),[]);
} finally { await browser.close(); }
