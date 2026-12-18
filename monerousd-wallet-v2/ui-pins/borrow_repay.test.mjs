// Only synthetic wallet replies. No requests leave the browser.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmationView, borrowReview, borrowSubmitted, borrowStatus } from './settlement.mjs';


const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(process.argv[2] || path.join(here, '..', 'dist'));
let pw = process.env.UI_PIN_PLAYWRIGHT;
for (let d = here; !pw && d !== path.dirname(d); d = path.dirname(d)) {
  const module = path.join(d, 'monerousd-ide/node_modules/playwright-core');
  if (fs.existsSync(module)) pw = module;
}
assert.ok(pw, 'Set UI_PIN_PLAYWRIGHT or install the IDE dependencies');
const browser = await createRequire(import.meta.url)(pw).chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const origin = 'http://tauri.localhost';
  await page.route('**/*', route => {
    const u = new URL(route.request().url());
    const file = path.resolve(dist, u.pathname === '/' ? 'index.html' : '.' + u.pathname);
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.addInitScript(()=>{
    window.rig={calls:[]};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_borrow_positions') {
        const p=structuredClone(rig.positions);
        if(rig.pause)await new Promise(resolve=>rig.resume=resolve);
        return p;
      }
      if(cmd!=='wallet_borrow_close') throw Error('offline');
      rig.calls.push(args);
      if(rig.lost)throw Error('offline');
      return structuredClone(rig.reply);
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin + '/');
  const result=await page.evaluate(async()=>{
    showScreen('screen-home');
    const out=[], check=(name,ok)=>out.push([name,!!ok]);
    const loan='test-loan', address='offline-return-address';
    const bill={principal_atomic:'1000000000',debt_atomic:'1000000001',fee_atomic:'100000',collateral_sats:'1234567'};
    const position={swap_id:loan,status:'minted',repayment:bill,usdm:10,debt_usdm:10.00000001,collateral_btc:0.01234567,
      liquidation_usd:1000,drop_pct:60,warning:false};
    const receipt={swap_id:loan,payout_to:address,repayment:bill,relayed:true,input_atomic:'1200000000',change_atomic:'199899999'};
    const box=document.getElementById('borrowPositions');
    const show=async(row=position)=>{
      rig.positions={positions:[row],usd_per_btc:50000};
      await renderBorrowPositions();
      return box.querySelector('.borrow-pos');
    };
    const flush=()=>new Promise(resolve=>setTimeout(resolve,0));
    await show();
    check('debt to the last unit',box.textContent.includes('owes 10.00000001 USDm'));
    await show({...position,repayment:{...bill,debt_atomic:'9007199254740993'}});
    check('large debt',box.textContent.includes('owes 90071992.54740993 USDm'));
    for(const patch of [{fee_atomic:'200000'},{debt_atomic:'999999999'},{debt_atomic:'18446744073709551615'},
      {debt_atomic:1000000001},{collateral_sats:'0'},{principal_atomic:'01000000000'}]){
      await show({...position,repayment:{...bill,...patch}});
      check('invalid terms '+JSON.stringify(patch),!box.querySelector('.borrow-repay'));
    }
    await show({...position,status:'closing'});
    check('pending on reload',/Repayment submitted/.test(box.textContent)&&/unconfirmed/.test(box.textContent)&&
      !/repaid|on its way back|owes/i.test(box.textContent)&&!box.querySelector('.borrow-repay'));
    for(const mode of ['exact','cancel','changed','switch','lost','wrong fee','wrong loan','wrong address','bad change','error','missing','not relayed']){
      const row=await show(), field=row.querySelector('.borrow-payout');
      field.value=address;rig.calls=[];rig.lost=mode==='lost';
      rig.reply={...receipt,...({'wrong fee':{repayment:{...bill,fee_atomic:'1'}},'wrong loan':{swap_id:'other'},
        'wrong address':{payout_to:'elsewhere'},'bad change':{change_atomic:'199900000'},error:{error:'unavailable'},'not relayed':{relayed:false}}[mode])};
      if(mode==='missing')rig.reply={};
      const done=doRepay(row,rig.positions);
      await flush();
      const dialog=document.querySelector('.confirm-dialog'), text=dialog?.innerText||'';
      if(mode==='exact'){
        for(const word of ['$10.00000001','$0.00000001','$0.001','$10.00100001','0.01234567 BTC',address])
          check('review '+word,text.includes(word));
        check('one fee',/Network fee\s*\$0\.001(?!\d)/.test(text)&&!text.includes('$0.002'));
        await renderBorrowPositions();
        check('poll retains active review',field.isConnected&&field.value===address);
      }
      if(mode==='changed')field.value='changed';
      if(mode==='switch')resetWalletSessionState();
      dialog?.querySelector('[data-confirm="'+(mode==='cancel'?'no':'yes')+'"]').click();
      await done;await flush();
      const msg=row.querySelector('.borrow-repay-status').textContent;
      if(['cancel','changed','switch'].includes(mode))check(mode,!rig.calls.length);
      else if(mode==='exact')check('matched relay, no finality claim',rig.calls.length===1&&rig.calls[0].swapId===loan&&
        rig.calls[0].payoutTo===address&&rig.calls[0].reviewed?.debt_atomic===bill.debt_atomic&&
        /Repayment submitted/.test(msg)&&msg.includes('10.00100001 USDm')&&msg.includes('1.99899999 USDm')&&!/repaid|on its way back/i.test(msg));
      else check(mode,rig.calls.length===1&&/unconfirmed/i.test(msg)&&!/repaid|on its way back/i.test(msg));
    }
    rig.pause=true;
    const prior=renderBorrowPositions();await flush();resetWalletSessionState();rig.resume();await prior;
    check('old response after wallet change',!box.textContent.includes('BTC')&&!box.querySelector('.borrow-repay'));
    return {checks:out.length,failed:out.filter(x=>!x[1]).map(x=>x[0])};
  });
  console.log(result);
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.failed,[]);
  await page.evaluate(async()=>{
    rig.pause=false;
    rig.lost=false;
    const p=rig.positions, loan=p.positions[0];
    rig.reply={relayed:true,repayment:loan.repayment,swap_id:loan.swap_id,payout_to:'synthetic',
      input_atomic:'1000100001',change_atomic:'0'};
    rig.calls=[];
    await renderBorrowPositions();
    document.querySelector('.borrow-payout').value='synthetic';
    await renderBorrowPositions();
    document.querySelector('.borrow-repay').click();
    document.querySelector('.borrow-repay').click();
  });
  const view=await page.$eval('[role="dialog"]',confirmationView);
  const snapshot=await page.evaluate(()=>rig.positions), pos=snapshot.positions[0];
  const open={swap_id:pos.swap_id,offer:{principal_atomic:'1000000000',collateral_sats:'1234567'}};
  await page.evaluate(()=>document.querySelectorAll('.view').forEach(el=>el.classList.toggle('active',el.dataset.view==='borrow')));
  const review=(reading=view)=>borrowReview(open,snapshot,'synthetic',reading);
  assert.ok(review(),JSON.stringify(view));
  for(let i=0;i<6;i++){
    const bad=structuredClone(view);
    if(i===5) bad.rows[i].detail+='x';else bad.rows[i].value+='.01';
    assert.equal(review(bad),false);
  }
  assert.equal(borrowReview({...open,swap_id:'wrong'},snapshot,'synthetic',view),false);
  for (const patch of [{principal_atomic:'1000000001'},{collateral_sats:'1234566'}])
    assert.equal(borrowReview({...open,offer:{...open.offer,...patch}},snapshot,'synthetic',view),false);
  await page.click('[data-confirm="yes"]',{timeout:2000});
  const observed=await page.evaluate(()=>({records:rig.calls.map(request=>({request,reply:rig.reply})),
    status:document.querySelector('.borrow-repay-status').innerText.trim()}));
  const relay=(records=observed.records,status=observed.status)=>borrowSubmitted(records,pos,'synthetic',status);
  assert.ok(relay());
  assert.equal(await page.evaluate(borrowStatus,pos.swap_id),observed.status);
  assert.equal(await page.evaluate(borrowStatus,'other'),null);
  await page.locator('.borrow-repay-status').evaluate(el=>el.style.visibility='hidden');
  assert.equal(await page.evaluate(borrowStatus,pos.swap_id),null);
  assert.equal(relay(observed.records.concat(observed.records)),false);
  assert.equal(relay(observed.records,'Repaid'),false);
  for(const patch of [{input_atomic:'1000100002'},{change_atomic:'1'},{relayed:false},{swap_id:'other'},
      {payout_to:'other'},{repayment:null},{error:'failed'}]){
    const changed=structuredClone(observed.records);
    Object.assign(changed[0].reply,patch);
    assert.equal(relay(changed),false);
  }
  assert.deepEqual(errors,[]);
  console.log('Real page observer accepted exact review, one relay and zero change. Rejected all 18 mismatches.');
} finally {await browser.close();}
