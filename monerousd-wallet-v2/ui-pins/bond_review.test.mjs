import { bondReview, observeBondDebit } from './settlement.mjs';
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
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_balance') {
        const snapshot=structuredClone(window.funds);
        window.reads?.push(snapshot);
        if(window.flipSession && window.reads.length===2) resetWalletSessionState();
        return snapshot;
      }
      if(cmd!=='wallet_bond_sat')throw new Error('offline');
      window.calls.push(args);
      if(!window.reply)throw new Error('lost response');
      return window.reply;
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const cases=await page.evaluate(async()=>{
    const out=[];
    for(const mode of ['pending','split top-up','reject','lost','empty','fee','wrong target','wrong amount','double','cancel','edit','subunit','invalid',
      'short','unverified','degraded','numeric','leading zero','overflow','balance error','changed','unreadable','other wallet','reply error']){
      // Invalidate delayed refreshes from the previous synthetic account.
      resetWalletSessionState();
      const input=document.getElementById('bondAmount'),status=document.getElementById('bondStatus');
      input.value=mode==='subunit'?'1.000000001':mode==='invalid'?'1x':'1.00000001';
      window.calls=[];
      window.reads=[];
      window.flipSession=mode==='other wallet';
      const before='9007199254740993';
      window.funds={verdict:'verified',balance_verified:true,spendable_sat_atomic:before,max_delegate_sat_atomic:'70000000',
        ...({short:{spendable_sat_atomic:'100000000'},unverified:{balance_verified:false},degraded:{verdict:'degraded'},
          numeric:{spendable_sat_atomic:150000000},'leading zero':{spendable_sat_atomic:'0123456789'},
          overflow:{spendable_sat_atomic:'18446744073709551616'},'balance error':{ok:false}}[mode])};
      const r={verdict:'PUBLISHED',requested_atomic:'100000001',piece_atomic:'100000001',weight_atomic:'100000001',
        target_atomic:'100000001',fee_atomic:'0',pieces_left:false,rebond:false};
      if(mode==='reject')r.verdict='REJECTED';
      if(mode==='fee')r.fee_atomic='1';
      if(mode==='reply error')r.error='unavailable';
      if(mode==='wrong target')r.target_atomic='100000000';
      if(mode==='wrong amount')r.requested_atomic='100000000';
      if(mode==='split top-up')Object.assign(r,{piece_atomic:'20000000',weight_atomic:'70000000',target_atomic:'150000001',pieces_left:true,rebond:true});
      window.reply=mode==='lost'?null:mode==='empty'?{}:r;
      status.textContent='';
      const first=doBond(), second=mode==='double'?doBond():null;
      await new Promise(resolve=>setTimeout(resolve,0));
      const dialogs=[...document.querySelectorAll('.confirm-dialog')],text=dialogs[0]?.innerText||'';
      if(mode==='edit')input.value='2';
      if(mode==='changed')window.funds.spendable_sat_atomic='9007199254740992';
      if(mode==='unreadable')window.funds.balance_verified=false;
      for(const dialog of dialogs)dialog.querySelector(mode==='cancel'?'[data-confirm="no"]':'[data-confirm="yes"]').click();
      await Promise.all([first,second]);
      const msg=status.textContent, success=['pending','double','split top-up'].includes(mode);
      const stop=['short','unverified','degraded','numeric','leading zero','overflow','balance error'].includes(mode);
      const ok=stop?!dialogs.length&&!window.calls.length&&status.classList.contains('err')&&/Nothing was submitted/.test(msg)
        :['changed','unreadable','other wallet'].includes(mode)?dialogs.length===1&&window.reads.length===2&&!window.calls.length&&
          (mode==='other wallet'||/Nothing was submitted/.test(msg))
        :success?window.calls.length===1 && dialogs.length===1 && window.calls[0].amountSat==='1.00000001' &&
        window.reads.length===2 && text.includes('Spendable now: 90071992.54740993 SAT · After full bond: 90071991.54740992 SAT') &&
        text.includes('1.00000001 SAT') && /\$0\.00/.test(text) && /pending/i.test(msg) &&
        (mode!=='split top-up'||(msg.includes('0.2 SAT') && msg.includes('1.00000001 SAT') && msg.includes('1.50000001 SAT')))
        :['subunit','invalid','edit','cancel'].includes(mode)?!window.calls.length
        :window.calls.length===1 && status.classList.contains('err') && input.value==='1.00000001' && !/✓/.test(msg);
      out.push({mode,ok,msg,text,before,counts:[dialogs.length,window.reads.length,window.calls.length],
        reads:window.reads,records:window.calls.map(request=>({cmd:'wallet_bond_sat',request,reply:window.reply}))});
    }
    return out;
  });
  for(const c of cases)console.log(c.ok?'PASS':'FAIL',c.mode,c.ok?'':[c.msg,c.counts]);
  assert.deepEqual(errors,[]);
  for (const c of cases) {
    const snapshot={before:c.before, opening:c.reads[0], confirmed:c.reads[1]};
    const check=(records=c.records,view=c.text,observations=snapshot)=>bondReview(records,'1.00000001',view,c.msg,observations);
    if (c.mode === 'pending' || c.mode === 'split top-up') {
      assert.ok(bondReview([], '1.00000001', c.text, null, {before:c.before,opening:c.reads[0]}), c.text);
      assert.ok(check());
      for (const text of [c.text+' Additional fee $1',c.text.replace('no USDm is spent','USDm will be debited'),
          c.text.replace(' — no live SAT dollar price',' at the wrong price'),c.text.replace('21 days','42 days')])
        assert.equal(check(c.records,text),false,'incorrect displayed bond terms');
      assert.equal(bondReview(c.records,'1.00000001',c.text,c.msg+' Confirmed.',snapshot),false);
      assert.equal(check(c.records.concat(c.records)),false);
      for(const [from,to] of [['90071992.54740993','90071992.54740992'],['90071991.54740992','90071991.54740991'],['$0.00','$0.01']])
        assert.equal(check(c.records,c.text.replace(from,to)),false,from);
      for(const patch of [{before:'9007199254740992'},{opening:null},{confirmed:null},
          {confirmed:{...snapshot.confirmed,balance_verified:false}},{opening:{...snapshot.opening,verdict:'degraded'}}])
        assert.equal(check(c.records,c.text,{...snapshot,...patch}),false);
    } else if (c.mode !== 'double') assert.equal(check(), false);
  }
  assert.ok(cases.every(c=>c.ok));
  // Drive the same 0.001 SAT increase used after the initial 450000-unit seat.
  const funded = await page.evaluate(async()=>{
    resetWalletSessionState();
    const tag='ab'.repeat(24);
    window.reads=[]; window.calls=[]; window.flipSession=false;
    window.funds={verdict:'verified',balance_verified:true,spendable_sat_atomic:'350000',
      asset_units:{[tag]:'SAT'},assets_atomic:{[tag]:350000},atomic:100,final_atomic:100,
      pending_atomic:0,settling_atomic:0,confirming_atomic:0,pending_change_atomic:0};
    window.reply={verdict:'PUBLISHED',requested_atomic:'100000',piece_atomic:'100000',weight_atomic:'550000',
      target_atomic:'550000',fee_atomic:'0',pieces_left:false,rebond:true};
    document.getElementById('bondAmount').value='0.001';
    const send=doBond();
    await new Promise(resolve=>setTimeout(resolve,0));
    const dialog=document.querySelector('.confirm-dialog'), text=dialog.innerText;
    dialog.querySelector('[data-confirm="yes"]').click();
    await send;
    const records=window.calls.map(request=>({cmd:'wallet_bond_sat',request,reply:window.reply}));
    const [opening,confirmed]=window.reads;
    const msg=document.getElementById('bondStatus').textContent;
    window.funds.spendable_sat_atomic='250000';
    window.funds.assets_atomic[tag]=250000;
    return {records,text,msg,opening,confirmed,closing:await walletCore('wallet_balance')};
  });
  assert.ok(bondReview(funded.records,'0.001',funded.text,funded.msg,{...funded,before:'350000'}));
  const observe=(closing)=>observeBondDebit('wallet_bond_sat',funded.records,funded.confirmed,closing,()=>{});
  assert.ok(observe(funded.closing));
  assert.equal(observe(funded.confirmed),false);
  assert.equal(observe({...funded.closing,atomic:99,final_atomic:99}),false);
  console.log('PASS exact top-up debit and zero fee from synthetic UI balances');
  assert.deepEqual(errors,[]);
}finally{await browser.close();}
