// Local synthetic replies only. This pin cannot attest native settlement.
import { potReview, potHeld, potSettlement, potSpendable, potConfirmation } from './settlement.mjs';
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
    window.__TAURI__ = {core: {invoke: async (cmd, args) => {
      if (cmd==='wallet_defi_book' && window.book) return {coin:'BTC',coin_decimals:8,coin_held_atomic:'100000000',...await window.book};
      if (cmd==='wallet_sat_status') return {sat_tag_hex:'ab'.repeat(24)};
      if (cmd==='wallet_balance' && window.snapshot) {
        window.requested = args?.potReceipt;
        return window.snapshot;
      }
      if (cmd === 'wallet_repayment_pot') {
        const base = {pot_sat:2, floor_usdm_per_sat:window.mode==='tiny floor' ? 0.000001 : 3,
          pot_sat_atomic:'200000000',floor:window.mode==='tiny floor'?'1':'3000000',scale:1000000,fee_atomic:'100000',
          ...window.offer};
        if (!args?.spendAtomic) return base;
        window.quotes.push(args);
        if (window.mode === 'empty') throw new Error('insufficient SAT');
        return window.quote;
      }
      if (cmd === 'wallet_pot_buy') {
        window.calls.push(args);
        if (!window.reply) throw new Error('lost response');
        return window.reply;
      }
      throw new Error('offline');
    }}, event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const results=await page.evaluate(async()=>{
    const list=[];
    for (const mode of ['pending','cancel','precision','edit','empty','fee missing','amount drift','lost','unrelayed','receipt drift','double',
      'tiny floor','fee drift','incorrect SAT','price drift','no output','duplicate output','no change receipt',
      'missing input','incorrect input','bad change','short change','oversized change','zeroed change','changed input',
      'large offer','wrong scale','missing units','offer fee mismatch','insufficient inventory','lost price','quote conflict','relay conflict',
      'refused offer','queued offer','refused quote','queued quote','refused relay','queued relay','relay with reason']) {
      // Independent cases reuse the same synthetic output IDs.
      resetWalletSessionState();
      window.mode=mode;window.calls=[];window.quotes=[];window.offer={};
      if(mode==='large offer')window.offer={pot_sat_atomic:'9007199254740993',floor:'9007199254740993',
        pot_sat:90071992.54740992,floor_usdm_per_sat:9007199254.740992};
      if(mode==='wrong scale')window.offer.scale=100;
      if(mode==='missing units')window.offer.pot_sat_atomic=undefined;
      if(mode==='offer fee mismatch')window.offer.fee_atomic='100001';
      if(mode==='lost price')window.offer.floor=null;
      if(mode==='refused offer')window.offer.status='REFUSED';
      if(mode==='queued offer')window.offer.queued=true;
      const input=document.querySelector('#potAmount'), status=document.querySelector('#potStatus');
      const terms={spend_atomic:'100000001',sat_atomic:'33333333',fee_atomic:'100000',floor:'3000000',
        input_atomic:'3000000000',change_atomic:'2899899999'};
      window.quote={...terms,pot_sat_atomic:'200000000',scale:1000000};
      if(mode==='insufficient inventory')window.quote.pot_sat_atomic='33333332';
      if(mode==='quote conflict')window.quote.error='unavailable';
      if(mode==='refused quote')window.quote.status='REFUSED';
      if(mode==='queued quote')window.quote.queued=true;
      if(mode==='missing input')delete window.quote.input_atomic;
      if(mode==='incorrect input')window.quote.input_atomic='3000000001';
      if(mode==='bad change')window.quote.change_atomic='02899899999';
      if(mode==='fee missing') delete window.quote.fee_atomic;
      if(mode==='amount drift') window.quote.spend_atomic='1';
      if(mode==='fee drift') window.quote.fee_atomic='100001';
      if(mode==='incorrect SAT') window.quote.sat_atomic='33333334';
      if(mode==='price drift') window.quote.floor='3000001';
      window.reply=mode==='lost'?null:{...terms,relayed:mode!=='unrelayed',sat:0.33333333,
        sat_cm:'ab'.repeat(32),change_cm:'cd'.repeat(32),change_atomic:'2899899999'};
      if(mode==='no output') delete window.reply.sat_cm;
      if(mode==='duplicate output') window.reply.change_cm=window.reply.sat_cm;
      if(mode==='no change receipt') delete window.reply.change_cm;
      if(mode==='short change')window.reply.change_atomic='2899899998';
      if(mode==='oversized change')window.reply.change_atomic='2899900000';
      if(mode==='zeroed change'){window.reply.change_atomic='0';window.reply.change_cm=null;}
      if(mode==='changed input'){window.reply.input_atomic='3000000001';window.reply.change_atomic='2899900000';}
      if(mode==='receipt drift') window.reply.sat_atomic='33333334';
      if(mode==='relay conflict')window.reply.ok=false;
      if(mode==='refused relay')window.reply.status='REFUSED';
      if(mode==='queued relay')window.reply.queued=true;
      if(mode==='relay with reason')window.reply.reason='refused';
      await refreshPot();
      const offer=document.getElementById('potAvail').textContent;
      if(mode==='large offer'){
        list.push([mode,offer==='Pot: 90,071,992.54740993 SAT at $9,007,199,254.740993 each · $0.001 network fee']);
        continue;
      }
      if(['wrong scale','missing units','offer fee mismatch','lost price','refused offer','queued offer'].includes(mode)){
        list.push([mode,!/Pot: [0-9]/.test(offer)&&document.getElementById('potCard').classList.contains('hidden')]);
        continue;
      }
      if (mode==='tiny floor') {
        list.push([mode,document.getElementById('potAvail').innerText.includes('$0.000001 each')]);
        continue;
      }
      input.value=mode==='precision'?'1.000000001':'1.00000001';
      status.textContent='';
      const first=doPotBuy();
      const second=mode==='double'?doPotBuy():null;
      await new Promise(resolve=>setTimeout(resolve,0));
      const dialogs=[...document.querySelectorAll('.confirm-dialog')];
      const text=dialogs[0]?.innerText||'';
      if(mode==='edit')input.value='2';
      for(const dialog of dialogs) dialog.querySelector(mode==='cancel'?'[data-confirm="no"]':'[data-confirm="yes"]').click();
      await Promise.all([first,second]);
      const sent=window.calls[0], message=status.textContent;
      const success=['pending','double'].includes(mode);
      const refused=['precision','edit','empty','fee missing','amount drift','cancel','fee drift','incorrect SAT','price drift',
        'missing input','incorrect input','bad change','quote conflict','insufficient inventory','queued quote','refused quote'].includes(mode);
      const good=success ? dialogs.length===1 && window.quotes.length===1 && window.calls.length===1 &&
        sent.spendAtomic===terms.spend_atomic && sent.satAtomic===terms.sat_atomic && sent.feeAtomic===terms.fee_atomic &&
        sent.inputAtomic===terms.input_atomic && sent.changeAtomic===terms.change_atomic &&
        text.includes('30 USDm note') && text.includes('28.99899999 USDm change') &&
        sent.floor===terms.floor && text.includes('$1.00000001') && text.includes('0.33333333 SAT') &&
        text.includes('$0.001') && text.includes('$1.00100001') && text.replace(/\s+/g,' ').includes('Floor per SAT $3.00 ') &&
        message==='Sent to custody · 0.33333333 SAT · confirmation pending.' && input.value===''
        : refused ? !window.calls.length && (['edit','cancel'].includes(mode) || !dialogs.length)
        : window.calls.length===1 && /uncertain/i.test(message) && input.value==='' &&
          message.includes('0.33333333 SAT requested') && message.includes('Do not repeat') &&
          document.getElementById('potTerms').textContent==='Reviewed 1.00000001 USDm + $0.001 fee · Expected change 28.99899999 USDm · Total $1.00100001 · Floor $3.00 per SAT';
      list.push([mode,good,mode==='pending'?{text,message,offer,records:[
        {cmd:'wallet_repayment_pot',request:window.quotes[0],reply:window.quote},
        {cmd:'wallet_pot_buy',request:sent,reply:window.reply}]}:null]);
    }
    return list;
  });
  for(const [mode,ok] of results)console.log(ok?'PASS':'FAIL',mode);
  const {text,message,records,offer}=results[0][2];
  const checked=(items,display,status=message)=>potReview(items,'1.00000001',display,true,status,offer);
  assert.ok(potReview(records.slice(0,1),'1.00000001',text,false,'',offer),text);
  for(const wrong of ['',offer.replace('2 SAT','2.00000001 SAT'),offer.replace('$3.00','$3.000001'),offer.replace('$0.001','$0.00100001')]){
    assert.equal(potReview(records,'1.00000001',text,true,message,wrong),false);
  }
  assert.ok(checked(records,text));
  const phoneProblems=[];
  for (const [width,height,large] of [[320,480],[568,320],[320,568],[320,480,true],[568,320,true]]) {
    await page.setViewportSize({width,height});
    const amount=large?'90071992.54740993':'1.00000001';
    const quote=large ? {...records[0].reply,spend_atomic:'9007199254740993',sat_atomic:'3002399751580331',
      pot_sat_atomic:'3002399751580331',input_atomic:'18446744073709551615',
      change_atomic:String(18446744073709551615n-9007199254740993n-100000n)} : records[0].reply;
    const review=[{cmd:'wallet_repayment_pot',request:{spendAtomic:quote.spend_atomic},reply:quote}];
    const market=large?'Pot: 30,023,997.51580331 SAT at $3.00 each · $0.001 network fee':offer;
    await page.evaluate(async ({quote,amount})=>{
      resetWalletSessionState();
      window.mode='pending'; window.calls=[]; window.quotes=[]; window.offer={pot_sat_atomic:quote.pot_sat_atomic}; window.quote=quote;
      await refreshPot();
      document.querySelector('#potAmount').value=amount;
      window.mobileReview=doPotBuy();
    },{quote,amount});
    const dialog=page.locator('.confirm-dialog');
    await dialog.waitFor({timeout:1200});
    const view=await dialog.evaluate(d=>{
      const buttons=[...d.querySelectorAll('[data-confirm]')];
      const shown=buttons.every(el=>{
        const b=el.getBoundingClientRect();
        return b.width>0 && b.height>0 && b.left>=0 && b.top>=0 && b.bottom<=innerHeight && b.right<=innerWidth &&
          el.contains(document.elementFromPoint(b.left+b.width/2,b.top+b.height/2));
      });
      const content=d.querySelector('.confirm-payment')||d;
      const reachable=content.clientHeight>0 && content.scrollWidth<=content.clientWidth+1 &&
        (content.scrollHeight<=content.clientHeight+1 || ['auto','scroll'].includes(getComputedStyle(content).overflowY));
      return {text:d.innerText,shown,reachable,buttons:buttons.map(el=>el.innerText)};
    });
    assert.equal(await dialog.evaluate(potConfirmation),view.text);
    await dialog.evaluate(d=>d.querySelector('[data-confirm="yes"]').disabled=true);
    assert.equal(await dialog.evaluate(potConfirmation),'');
    await dialog.evaluate(d=>d.querySelector('[data-confirm="yes"]').disabled=false);
    if(!view.shown || !view.reachable || view.buttons.join('|')!=='Cancel|Buy SAT' ||
       !potReview(review,amount,view.text,false,'',market)) phoneProblems.push([width,height,large,view.shown,view.reachable]);
    await page.keyboard.press('Escape');
    assert.equal(await page.evaluate(async()=>{await window.mobileReview; return window.calls.length;}),0);
  }
  await page.setViewportSize({width:1280,height:720});
  if(checked(records,text+' Additional fee $1')) phoneProblems.push('unexpected terms accepted');
  if(checked(records,text.replace(/Buy SAT\s*$/,'Requote'))) phoneProblems.push('wrong action accepted');
  assert.deepEqual(phoneProblems,[]);
  console.log('PASS phone purchase, full terms, reachable controls and cancellation');
  assert.equal(checked([...records,records[1]],text),false);
  for(const value of ['$1.00000001','$0.001','$1.00100001','0.33333333 SAT','$3.00','retired from the supply',
      '30 USDm note','28.99899999 USDm change']) {
    assert.equal(checked(records,text.replaceAll(value,'incorrect')),false);
  }
  for (const wrong of ['', message.replace('33333333','33333334'),message.replace('confirmation pending','final')]) {
    assert.equal(checked(records,text,wrong),false);
  }
  for(const alter of [r=>r[1].reply.relayed=false,r=>r[1].request.floor='1',r=>r[0].reply.fee_atomic='1',
      r=>r[1].request.inputAtomic='3000000001',r=>r[1].request.changeAtomic='0',
      r=>r[0].reply.change_atomic='2899899998',r=>r[1].reply.change_atomic='2899899998',r=>delete r[1].reply.input_atomic,
      r=>r[0].reply.pot_sat_atomic='199999999',r=>r[0].reply.scale=10000,r=>r[1].reply.ok=false,r=>r[0].reply.error='missing']) {
    const copy=structuredClone(records); alter(copy); assert.equal(checked(copy,text),false);
  }
  console.log('PASS independent review and relay comparisons');
  for (const patch of [{ok:false},{error:'unavailable'},{status:'REFUSED'},{status:null},{queued:true},{queued:0},{reason:'refused'}]) {
    for (const i of [0,1]) {
      const copy=structuredClone(records);
      Object.assign(copy[i].reply,patch);
      assert.equal(checked(copy,text),false,'conflicting quote or relay');
    }
  }
  const held = await page.evaluate(async () => {
    state.earnCoin='BTC';
    state.earnSide='both';
    const read=()=>document.getElementById('earnHeld').textContent;
    window.book={coin_held:1,sat_held:4,sat_held_atomic:'400000000'};
    await earnRecompute();
    const initial=read();
    let resolve;
    window.book=new Promise(done=>{resolve=done;});
    const prior=earnRecompute();
    const refreshing=read();
    window.book={coin_held:1,sat_held:4.33333333,sat_held_atomic:'433333333'};
    await earnRecompute();
    resolve({coin_held:1,sat_held:4,sat_held_atomic:'400000000'});
    await prior;
    const updated=read();
    window.book={coin_held:1,sat_held:0};
    await earnRecompute();
    const missing=read();
    window.book={coin_held:1,sat_held_atomic:'18446744073709551615'};
    await earnRecompute();
    const large=read();
    window.book={coin_held:1,sat_held:0,sat_held_atomic:'0'};
    await earnRecompute();
    return {initial,refreshing,updated,missing,large,zero:read()};
  });
  assert.match(held.initial,/and 4 SAT\.$/);
  assert.match(held.updated,/and 4\.33333333 SAT\.$/);
  assert.match(held.zero,/and 0 SAT\.$/);
  assert.doesNotMatch(held.refreshing,/and 4 SAT/);
  assert.doesNotMatch(held.missing,/and 0 SAT/);
  assert.equal(potHeld(held.updated)-potHeld(held.initial),BigInt(records[0].reply.sat_atomic));
  assert.equal(potHeld(held.zero),0n);
  assert.equal(potHeld(held.large),18446744073709551615n);
  assert.equal(potHeld(held.missing),null);
  assert.equal(potHeld(held.refreshing),null);
  assert.equal(potHeld(held.zero.replace('0 SAT','1,200.00000001 SAT')),120000000001n);
  for (const bad of ['1,00','184,467,440,737.09551616','0.000000001','-1']) {
    assert.equal(potHeld(held.zero.replace('0 SAT',bad+' SAT')),null);
  }
  console.log('PASS refreshed SAT distinguishes zero, missing, late and pending responses');
  const tag='ab'.repeat(24), receipt=records[1].reply;
  const balance={atomic:2899899999,final_atomic:2899899999,usdm:2899899999/1e8,settling_atomic:0,settling_usdm:0,
    pending_atomic:0,pending_usdm:0,confirming_atomic:0,pending_change_atomic:0,pending_change_usdm:0,
    verdict:'verified',balance_verified:true,pot_outputs_final:true,asset_units:{[tag]:'SAT'},
    assets_atomic:{[tag]:33333333},max_send_atomic:{[tag]:33333333},spendable_sat_atomic:'33333333'};
  const observed=await page.evaluate(async ({receipt,balance})=>{
    resetWalletSessionState();
    window.mode='pending';window.calls=[];window.quotes=[];
    window.reply=receipt;
    window.quote={...receipt,scale:1000000,pot_sat_atomic:'200000000'};
    await refreshPot();
    document.getElementById('potAmount').value='1.00000001';
    const action=doPotBuy();
    await new Promise(resolve=>setTimeout(resolve,0));
    document.querySelector('[data-confirm="yes"]').click();
    await action;
    const st=document.getElementById('potStatus');
    const read=async patch=>{
      window.snapshot={...balance,...patch};
      await renderUsdBalance();
      return st.textContent;
    };
    const pending=await read({pot_outputs_final:false});
    const termsBefore=document.getElementById('potTerms').textContent;
    window.offer={floor:'3000001'};
    await refreshPot();
    const market=document.getElementById('potAvail').textContent;
    const degraded=await read({balance_verified:false});
    const shortSat=await read({spendable_sat_atomic:'33333332'});
    const shortChange=await read({final_atomic:2899899998,settling_atomic:1,settling_usdm:0.00000001});
    const conflicts=[];
    for(const patch of [{error:'failed'},{ok:false},{queued:true},{status:'REFUSED'},{queued:null},{verdict_reason:'incomplete'}])
      conflicts.push(await read(patch));
    const final=await read({verdict_reason:''});
    return {pending,degraded,shortSat,shortChange,conflicts,final,termsBefore,market,requested:window.requested,terms:document.getElementById('potTerms').innerText};
  },{receipt,balance});
  assert.equal(observed.pending,message);
  assert.equal(observed.degraded,observed.pending);
  assert.equal(observed.shortSat,observed.pending);
  assert.equal(observed.shortChange,observed.pending);
  assert.deepEqual(observed.conflicts,Array(6).fill(observed.pending));
  assert.equal(observed.requested?.sat_cm,receipt.sat_cm);
  assert.equal(observed.requested?.change_cm,receipt.change_cm);
  const check=(patch={},r=receipt,shown=33333333n,status=observed.final,terms=observed.terms) =>
    potSettlement({...balance,...patch},r,3000000000,shown,status,terms);
  assert.ok(check());
  assert.equal(check({},{...receipt,floor:'3000001'}),false,'receipt floor must match the reviewed price');
  assert.match(observed.market,/\$3\.000001 each/);
  assert.equal(observed.termsBefore,observed.terms);
  assert.match(observed.terms,/ · Total \$1\.00100001 · Floor \$3\.00 per SAT$/);
  assert.equal(check({},{...receipt,floor:'3000001'},33333333n,observed.final,
    observed.terms.replace('$3.00 per SAT','$3.000001 per SAT')),false,'changed floor must still explain the fill');
  for(const patch of [{ok:false},{error:'unavailable'},{status:'REFUSED'},{queued:true},{queued:null},{reason:'refused'}]) {
    assert.equal(check(patch),false);
    assert.equal(check({},{...receipt,...patch}),false);
  }
  assert.equal(check({spendable_sat_atomic:'33333332'}),false,'one unavailable SAT unit must fail');
  for(const part of ['Purchase 1','1.00000001 USDm','$0.001 fee','28.99899999 USDm','Total $1.00100001','Floor $3.00 per SAT']){
    assert.equal(check({},receipt,33333333n,observed.final,observed.terms.replace(part,'incorrect')),false,part);
  }
  for(const patch of [{pot_outputs_final:false},{max_send_atomic:{}},{final_atomic:0},{atomic:2899900000},
      {assets_atomic:{[tag]:33333334}},{pending_change_atomic:1}]) assert.equal(check(patch),false);
  for(const patch of [{fee_atomic:'0'},{change_atomic:'1'},{sat_cm:''},{change_cm:receipt.sat_cm},{input_atomic:'3000000001'}])
    assert.equal(check({},{...receipt,...patch}),false);
  assert.equal(check({},receipt,33333332n),false);
  assert.equal(check({},receipt,33333333n,message),false);
  console.log('PASS only verified receipt balances and the exact displayed credit reconcile');
  await page.evaluate(async () => {
    await loadSatStatus();
    showScreen('screen-home');
    switchView('earn');
  });
  const shown = async (patch, expected=receipt) => {
    await page.evaluate(next => {window.snapshot=next;}, {...balance,...patch});
    return potSpendable(page, expected, Date.now()+1500);
  };
  assert.ok(await shown({}), 'both cash change and purchased SAT must appear on Send');
  assert.equal(await shown({atomic:2899899998,final_atomic:2899899998,usdm:28.99899998}), false);
  assert.equal(await shown({spendable_sat_atomic:'33333332',max_send_atomic:{[tag]:33333332}}), false);
  assert.equal(await shown({}, {...receipt,sat_atomic:'33333334'}), false);
  assert.ok(await shown({atomic:0,final_atomic:0,usdm:0}, {...receipt,change_atomic:'0'}));
  assert.equal(await potSpendable(page,receipt,Date.now()-1),false);
  assert.equal(await page.evaluate(()=>window.calls.length),1);
  console.log('PASS Send shows exact SAT and USDm change, including zero change, with no second purchase');
  assert.deepEqual(errors,[]);
  assert.deepEqual(results.filter(([,ok])=>!ok).map(([mode])=>mode),[]);
  assert.ok(results.every(([,ok])=>ok));
} finally { await browser.close(); }
