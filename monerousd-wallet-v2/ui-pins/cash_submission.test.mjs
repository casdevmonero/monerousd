import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { WalletClock } from './wallet_clock.mjs';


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
      if (window.mode==='app-asset' && cmd==='wallet_address') return {address:'synthetic-own-address'};
      if (window.mode==='app-asset' && cmd==='dapp_provider_send_asset') {
        window.calls.push(args);
        return {submitted:true};
      }
      if (cmd === 'wallet_balance') return { balance_verified:true, verdict:'verified',
        atomic:500000000, final_atomic:500000000, usdm:5, pending_atomic:0, pending_usdm:0,
        settling_atomic:0, settling_usdm:0, pending_change_atomic:0, pending_change_usdm:0, confirming_atomic:0, assets:{} };
      if (cmd === 'wallet_support_fee') return {on:window.mode === 'split',bps:10};
      if (cmd === 'wallet_asset_send_quote') {
        const pieces = window.mode === 'split' || window.mode.startsWith('partial') ? 2 : 1;
        return {asset:args.assetTagHex, atomic:args.atomic, pieces,
          max_fee_atomic:window.mode === 'invalid quote' ? 1 : pieces * 100000};
      }
      if (cmd === 'wallet_send' || cmd === 'dapp_provider_transfer') {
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
  const appChecks=await page.evaluate(async()=>{
    const asset='7a'.repeat(24), prefix='test-recipient-'.padEnd(80,'b');
    const checks=[];
    for (const [to,confirm] of [[prefix+'A',true],[prefix+'B',false],['self',true]]) {
      Object.assign(window,{mode:'app-asset',calls:[]});
      const job=_dappProviderCall('sendAsset',{asset,to,atomic:125000000}).catch(e=>String(e));
      for (let i=0;i<20 && !document.querySelector('.confirm-dialog');i++) await new Promise(r=>setTimeout(r,1));
      const d=document.querySelector('.confirm-dialog'), field=d?.querySelector('.confirm-recipient');
      const displayed=to==='self' ? !field && d?.innerText.includes('Nothing leaves this wallet') : field?.innerText===to;
      d?.querySelector(confirm?'[data-confirm="yes"]':'[data-confirm="no"]').click();
      const result=await job;
      checks.push(!!displayed && (confirm ? result?.submitted===true && calls.length===1 &&
        calls[0].to===(to==='self'?'synthetic-own-address':to) && calls[0].assetTagHex===asset &&
        calls[0].atomic===125000000 : !calls.length && String(result).includes('USER_DECLINED')));
    }
    delete window.mode;
    return checks;
  });
  assert.deepEqual(appChecks,[true,true,true]);
  // Finish a background refresh during the button's balance read or fee
  // quote. A review must use a fresh pair and never submit on its own.
  const races=await page.evaluate(async()=>{
    const stable=balanceWithPotReceipt, fee=cashReviewTerms, results=[];
    const dest=document.getElementById('sendTo'), input=document.getElementById('sendAmount');
    try {
      for (const when of ['balance','quote','edited','funds changed']) {
        Object.assign(window,{mode:'normal',calls:[]});
        state.view='send';
        document.getElementById('sendAsset').value='USDM';
        input.value='1.25';
        dest.value='synthetic-recipient';
        let reads=0, quotes=0;
        balanceWithPotReceipt=async()=>{
          const index=++reads, b=await stable();
          if (when==='balance' && index===1) await renderUsdBalance();
          if (when==='funds changed' && index>1) return {...b,usdm:1,atomic:100000000,final_atomic:100000000};
          return b;
        };
        cashReviewTerms=async(...args)=>{
          const terms=await fee(...args);
          if (++quotes===1 && when!=='balance') {
            if (when==='edited') dest.value='changed-recipient';
            await renderUsdBalance();
          }
          return terms;
        };
        let done=false;
        const task=doSend().finally(()=>{done=true;});
        for (let i=0;i<250 && !done && !document.querySelector('.confirm-dialog');i++)
          await new Promise(r=>setTimeout(r,5));
        const dialogs=document.querySelectorAll('.confirm-dialog');
        const shown=dialogs.length===1 && dialogs[0].querySelector('.confirm-recipient')?.innerText==='synthetic-recipient';
        dialogs[0]?.querySelector('[data-confirm="no"]')?.click();
        await task;
        results.push({when,shown,count:dialogs.length,calls:calls.length,reads,quotes});
      }
    } finally {balanceWithPotReceipt=stable;cashReviewTerms=fee;}
    return results;
  });
  assert.deepEqual(races.map(r=>[r.when,r.shown,r.count,r.calls]),[
    ['balance',true,1,0],['quote',true,1,0],['edited',false,0,0],['funds changed',false,0,0]]);
  assert.ok(races[0].reads>=3 && races[1].quotes===2);
  console.log('Payment review survives overlapping refreshes and stops on changed funds or recipient');
  console.log('App asset payee, cancellation and own-wallet allocation passed');
  const results = process.argv.includes('--app-assets') ? [] : await page.evaluate(async () => {
    const to = 'test-recipient-'.padEnd(80,'b'), units = 125000000;
    const input = document.getElementById('sendAmount'), dest = document.getElementById('sendTo');
    const st = document.getElementById('sendStatus');
    const receipt = {status:'pending', tx_hash:'31'.repeat(32), nullifier_hex:'21'.repeat(32),
      recipient_cm:'41'.repeat(32), sent_usdm:1.25, inputs:1, fee_usdm:0.001, change_usdm:3.749};
    const queued = {ok:true, queued:true, id:'ab'.repeat(8), status:'settling'};
    const row = {id:queued.id, state:'sent', atomic:units, to, result:receipt,
      max_fee_atomic:100000, support_fee_atomic:0, admitted:{pieces:1,atomic:String(units),fee_atomic:'100000'}};
    const admitted = {pieces:1,atomic:'100000001',fee_atomic:'100000'};
    const interrupted = { ...row, state:'interrupted', result:null, max_fee_atomic:200000, admitted };
    const modes = {
      'valid':[receipt], 'queued':[queued,[row]], 'interrupted':[queued,[{...row,state:'interrupted',result:null,admitted:null}]],
      'timeout':[queued,[{...row,state:'sending',result:null,admitted:null}]],
      'denied receipt':[{...receipt,ok:false}], 'conflict':[{...receipt,error:'uncertain'}],
      'invalid flag':[{...receipt,queued:0}], 'denied queue':[{...queued,ok:false},[row]],
      'wrong queue state':[{...queued,status:'failed'},[row]], 'queue conflict':[queued,[row]],
      'record conflict':[queued,[{...row,error:'unknown'}]],
      'wrong support':[queued,[{...row,support_fee_atomic:1}]],
      'missing reviewed fee':[queued,[{...row,max_fee_atomic:undefined}]],
      'wrong reviewed fee':[queued,[{...row,max_fee_atomic:200000}]],
      'sender prefix':[queued,[{...row,admitted}]], 'no admission':[queued,[{...row,admitted:null}]],
      'rejected result':[queued,[{...row,result:{...receipt,ok:false}}]],
      'split':[ {...receipt,inputs:2,fee_usdm:0.002,change_usdm:3.748} ],
      'partial':[queued,[interrupted]],
      'admitted':[queued,[{...interrupted,max_fee_atomic:100000,admitted:{...admitted,atomic:String(units)}}]],
      'partial bad fee':[queued,[{...interrupted,admitted:{...admitted,fee_atomic:'200000'}}]],
      'partial overstated':[queued,[{...interrupted,admitted:{...admitted,atomic:String(units)}}]],
      'invalid quote':[receipt], 'changed fee':[{...receipt,inputs:2,fee_usdm:0.002,change_usdm:3.748}],
      'failed':[queued,[{...row,state:'failed',result:{error:'connection lost'}}]],
      'same id':[queued,[row,row]], 'wrong destination':[queued,[{...row,to:'other'}]],
      'wrong units':[queued,[{...row,atomic:units+1}]], 'no result':[queued,[{...row,result:null}]],
      'no id':[{...queued,id:''}], 'lost':[null], 'empty':[{}], 'wrong amount':[{...receipt,sent_usdm:1.24}],
      'bad tx':[{...receipt,tx_hash:'0'.repeat(64)}], 'missing input':[{...receipt,nullifier_hex:''}],
      'missing output':[{...receipt,recipient_cm:null}], 'wrong state':[{...receipt,status:'refused'}],
      'wrong fee':[{...receipt,fee_usdm:0.002}], 'bad change':[{...receipt,change_usdm:-1}],
    };
    const out = [];
    const wait = window.setTimeout.bind(window);
    // Schedule one queue read immediately. Hold sender polls until a later form has been filled.
    const polls = [];
    const clock = performance.now.bind(performance);
    let offset = 0;
    performance.now = () => clock() + offset;
    window.setTimeout = (fn,ms,...args) => ms === 900 ? polls.push(fn) : wait(fn, ms === 1000 ? 1 : ms,...args);
    for (const [mode, [answer, rows]] of Object.entries(modes)) {
      Object.assign(window,{mode, answer, rows, calls:[]});
      if (mode === 'timeout') {
        Object.defineProperty(rows[0], 'state', {get() { offset = 901000; return 'sending'; }});
      }
      state.view = 'send';
      document.getElementById('sendAsset').value = 'USDM';
      dest.value = to; input.value = '1.25';
      st.textContent = '';
      const sent = doSend();
      for (let i = 0; i < 50 && !document.querySelector('.confirm-dialog'); i++) await new Promise(resolve => wait(resolve,2));
      const review = document.querySelector('.confirm-dialog')?.innerText;
      document.querySelector('.confirm-dialog [data-confirm="yes"]')?.click();
      await sent;
      const text = st.textContent;
      const positive = mode === 'valid' || mode === 'queued' || mode === 'split';
      if (mode === 'invalid quote') {
        out.push({mode,ok:!review && !window.calls.length && /fee/i.test(text),text});
        continue;
      }
      const cost = mode === 'split' || mode.startsWith('partial') ? 200000 : 100000;
      const ok = review.includes(to) && window.calls.length === 1 && window.calls[0].to === to && window.calls[0].amountUsdm === 1.25 &&
        window.calls[0].maxFeeAtomic === cost && review.includes('$' + (cost/1e8).toFixed(3)) &&
        window.calls[0].supportFeeAtomic === (mode === 'split' ? 125000 : 0) &&
        (mode === 'split' ? review.includes('$1.25325') && review.includes('$0.00125') :
          review.includes('$' + ((units + cost)/1e8).toFixed(3))) &&
        (positive ? /Broadcast/.test(text) && /pending/i.test(text) && !input.value && !dest.value &&
          (mode !== 'split' || /2 notes/.test(text) && /0\.002/.test(text)) :
          st.classList.contains('err') && !/Broadcast|Confirmed|nothing was sent|send it again/i.test(text) &&
          /do not (resend|repeat|send)/i.test(text) && input.value === '1.25' && dest.value === to);
      const reported = /accepted at least/i.test(text);
      const progress = mode === 'partial' ? reported && text.includes('$1.00000001') &&
        text.includes('$0.001') && /finality.*unknown/i.test(text) :
        mode === 'admitted' ? !reported && text.includes('accepted $1.25') && text.includes('$0.001') &&
          /recipient finality is unknown/i.test(text) : !/accepted/i.test(text);
      out.push({mode,ok:ok && progress,text});
      if (mode === 'split') {
        const poll = polls.length === 3 ? polls.pop() : null;
        const complete = {confirmed:true, verdict:true, inputs:2, sent_atomic:'125000000'};
        for (const [which,reply] of [['only last',{...complete,inputs:1}],['short',{...complete,sent_atomic:'124999999'}],
                                    ['unknown',{...complete,verdict:null}],['denied',{...complete,ok:false}],
                                    ['queued',{...complete,queued:true}],['unknown queue',{...complete,queued:null}],
                                    ['refused',{...complete,status:'REFUSED'}],['pending',{...complete,status:'pending'}],
                                    ['reason',{...complete,reason:'unverified'}],['incomplete',{...complete,verdict_reason:'incomplete'}],
                                    ['error',{...complete,error:'lost'}],['all',complete]]) {
          window.splitStatus = reply;
          if (poll) await poll();
          const shown = st.textContent;
          out.push({mode:'split '+which,text:shown,ok:!!poll && (which === 'all' ?
            /2 inputs spent/.test(shown) && /recipient finality unverified/.test(shown) : shown === text)});
        }
        delete window.splitStatus;
      }
    }
    dest.value = 'another'; dest.dispatchEvent(new Event('input'));
    st.textContent = 'New review';
    for (const poll of polls) await poll();
    out.push({mode:'previous status',ok:polls.length === 2 && st.textContent === 'New review', text:st.textContent});
    for (const site of [false,true]) {
      Object.assign(window,{mode:'split', calls:[], answer:{...receipt,inputs:2,fee_usdm:0.002,change_usdm:3.748}});
      const args = {to, amount:1.25};
      _veilGrants.set('synthetic',true);
      const request = site ? _veilSiteCall('synthetic','transfer',args) : _dappProviderCall('transfer',args);
      for (let i=0; i<50 && !document.querySelector('.confirm-dialog'); i++) await new Promise(r=>wait(r,2));
      const dialog = document.querySelector('.confirm-dialog');
      const text = dialog?.innerText || '';
      dialog?.querySelector('[data-confirm="yes"]').click();
      const response=await request;
      out.push({mode:site?'site fee':'app fee', text, ok:(!site || JSON.stringify(response)==='{"status":"pending"}') &&
        text.includes(to) && text.includes('$1.25325') && text.includes('$0.002') &&
        text.includes('$0.00125') && window.calls.length === 1 && window.calls[0].supportFeeAtomic === 125000 &&
        window.calls[0].maxFeeAtomic === 200000 && window.calls[0].to === to});
    }
    const big = await cashReviewTerms({atomic:8500000000000000,usdm:85000000},
      8000000000000001, 80000000.00000001, to);
    const confirmation = confirmCost({title:'Large split payment',lines:big.lines,confirmLabel:'Send'});
    const details = document.querySelector('.confirm-dialog').innerText;
    document.querySelector('.confirm-dialog [data-confirm="no"]').click();
    await confirmation;
    out.push({mode:'large total',ok:details.includes('$80,080,000.00200001'),text:details});
    // The core exports USDm links in decimal units. Opening a new request
    // must discard a prior amount, Max and non-cash selection together.
    const asset = document.getElementById('sendAsset'), field = document.getElementById('sendAmountField');
    const value = field.querySelector('.amt-usd'), line = field.querySelector('.amt-avail');
    const uri = 'monerousd:' + to;
    for (const [name, query, want, initial, direct] of [
      ['cash draft','?amount=1.25','1.25','USDM'],
      ['SAT draft','?amount=1%2E25','1.25','SAT'],
      ['final read','?amount=1.25','1.25','USDM',true],
      ['final SAT read','?amount=1.25','1.25','SAT',true],
      ['single unit','?amount=0.00000001','0.00000001','USDM'],
      ['missing amount','','','USDM'],['empty amount','?amount=','','USDM'],
      ['duplicate amount','?amount=1&amount=2','','USDM'],
      ['encoded duplicate','?amount=1&%61mount=2','','USDM',true],
      ['sub-unit','?amount=0.000000001','','USDM'],['invalid decimal','?amount=%xy','','USDM'],
      ['zero','?amount=0','','USDM'],['different asset','?asset=SAT&amount=1','','USDM'],
      ['unknown currency','?amount=1&currency=other','','USDM',true]
    ]) {
      window.mode='valid'; window.calls=[]; window.answer=receipt;
      state.view='send';
      asset.value=initial; asset.dispatchEvent(new Event('change'));
      await new Promise(r=>wait(r,0));
      input.value='3.99'; value.value='93'; line.dataset.max='1'; line.textContent='Max 3.99';
      st.textContent=''; dest.value=uri+query;
      if (!direct) dest.dispatchEvent(new Event('input',{bubbles:true}));
      const action=doSend();
      for (let i=0; i<6 && !document.querySelector('.confirm-dialog'); i++) await new Promise(r=>wait(r,1));
      const dialog=document.querySelector('.confirm-dialog'), text=dialog?.innerText||st.textContent;
      const fields = asset.value==='USDM' && field.dataset.ticker==='USDm' && field.dataset.mode==='coin' &&
        !value.value && !input.hidden && input.value===want && !line.dataset.max && !line.textContent.includes('Max 3.99');
      const exact = want && dialog && dest.value===to && text.includes('Send $'+want) &&
        text.includes('USDm') && dialog.querySelector('.confirm-recipient')?.innerText===to && text.includes('$0.001');
      const pay = want==='1.25' && exact;
      dialog?.querySelector(pay ? '[data-confirm=yes]' : '[data-confirm=no]').click();
      await action;
      const sent=window.calls;
      const ok=fields && (want ? exact : !dialog && st.classList.contains('err')) &&
        (pay ? sent.length===1 && sent[0].to===to && sent[0].amountUsdm===1.25 &&
          sent[0].maxFeeAtomic===100000 && /Broadcast/.test(st.textContent) : sent.length===0);
      out.push({mode:'link '+name,ok:!!ok,text});
    }
    for (const slug of ['pay?offer=1','sale?offer=1']) {
      dest.value='monerousd:'+slug;
      dest.dispatchEvent(new Event('input'));
      out.push({mode:slug,ok:dest.value==='monerousd:'+slug && !parsePayUri(dest.value),text:dest.value});
    }
    window.setTimeout = wait;
    delete performance.now;
    return out;
  });
  if (results.length) console.log('Synthetic USDm send form', results.filter(r => r.ok).length, '/', results.length);
  for (const {mode,text} of results.filter(r => !r.ok)) console.log(mode,text);
  assert.deepEqual(errors, []);
  assert.deepEqual(results.filter(r => !r.ok).map(r => r.mode), []);
  // The host wallet answers over real IPC. Advance the page's poll
  // timers across an in-flight quote, then test a truly stalled quote.
  // Neither case authorizes a transfer.
  await page.clock.install();
  await page.clock.pauseAt(new Date(Date.now()+50));
  await page.reload();
  await page.evaluate(async()=>{
    Object.assign(window,{mode:'normal',calls:[]});
    const fee=cashReviewTerms;
    window.holdReview=()=>new Promise(ready=>{
      cashReviewTerms=async(...args)=>{
        cashReviewTerms=fee;
        const terms=await fee(...args);
        return new Promise(resolve=>{ window.finishQuote=()=>resolve(terms); ready(); });
      };
      window.reviewTask=cashPaymentReview(()=>true,125000000,1.25,'synthetic-recipient');
    });
    await holdReview();
  });
  const clock=new WalletClock(100);
  clock.beginReview(0);
  assert.throws(()=>clock.beginReview(1));
  await page.clock.runFor(clock.advance(2600,130));
  assert.equal(clock.at,230);
  const onTime=await page.evaluate(async()=>{
    finishQuote();
    const review=await reviewTask;
    return [review?.quote?.max_fee_atomic,calls.length];
  });
  assert.deepEqual(onTime,[100000,0]);
  clock.endReview();
  const remaining=clock.advance(2600,131);
  assert.equal(remaining,2370);
  await page.clock.runFor(remaining);
  assert.equal(clock.advance(2600,132),0);
  assert.equal(clock.advance(2000,133),0);
  await page.evaluate(()=>holdReview());
  clock.beginReview(200);
  await page.clock.runFor(clock.advance(12100,2201));
  const held=await Promise.race([
    page.evaluate(async()=>{const review=await reviewTask; finishQuote(); return [review,calls.length];}),
    new Promise((_,reject)=>{const timer=setTimeout(()=>reject(Error('wallet deadline did not fire')),4000);timer.unref();})
  ]);
  assert.deepEqual(held,[null,0]);
  clock.endReview();
  assert.equal(clock.advance(12100,2202),7499);
  console.log('Wallet deadline and full page clock catch-up verified');
} finally { await browser.close(); }
