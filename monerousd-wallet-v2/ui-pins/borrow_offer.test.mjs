// Only synthetic wallet replies. No requests leave the browser.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { borrowDeposit } from './borrow_deposit.mjs';
import { borrowOpening, borrowInstruction, confirmationView } from './settlement.mjs';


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
      if(cmd==='wallet_borrow_options'){
        if(rig.quoteError)throw Error('synthetic internal detail');
        return structuredClone(rig.options);
      }
      if(cmd==='wallet_borrow_positions')return {positions:[]};
      if(cmd==='wallet_borrow_open'){
        rig.calls.push(args);
        if(rig.switched)resetWalletSessionState();
        return structuredClone(rig.reply);
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/');
  const result=await page.evaluate(async()=>{
    showScreen('screen-home');
    const offer={l:0,k:5,principal_atomic:'1000000000',collateral_sats:'40001',deposit_sats:'42001',
      sweep_sats:'2000',fee_atomic:'1000000',cash_bps:10,rate_bps:200,liquidation_word:'29500123456',scale:'1000000'};
    const option={l:0,k:5,offer,usdm:10,collateral_btc:0.00040001,collateral_usd:20.0005,deposit_btc:0.00042001,
      liquidation_usd:29500.123456,drop_pct:41};
    const book={price_word:'50000000000',usd_per_btc:50000,rate_apr_pct:2,cash_in_fee_pct:0.1,
      sweep_fee_btc:0.00002,default:{l:0,k:5},options:[option]};
    const address='test-only-'+'x'.repeat(54);
    const receipt={swap_id:'test-loan',deposit_address:address,deposit_btc:0.00042001,usdm:10,offer};
    const el=id=>document.getElementById(id), st=el('borrowStatus'), dep=el('borrowDeposit'), amount=el('borrowAmount');
    const checks=[],check=(name,ok)=>checks.push([name,!!ok]);
    const load=async(options=book)=>{
      rig.options=options;rig.calls=[];rig.reply=receipt;rig.switched=false;
      dep.replaceChildren();amount.value='10';await loadBorrow();
    };
    const flush=()=>new Promise(resolve=>setTimeout(resolve,0));
    const oldInterval=window.setInterval;
    let retry;
    window.setInterval=(fn,ms,...args)=>{
      if(ms===5000 && !retry)retry=fn;
      return oldInterval(fn,ms,...args);
    };
    rig.options=book;switchView('borrow');await flush();
    window.setInterval=oldInterval;
    rig.quoteError=true;
    await loadBorrow();
    check('lost quote disables stale approval without exposing raw errors',
      !borrowChoice() && el('btnBorrow').disabled && !el('borrowQuote').textContent &&
      st.textContent.includes('loan quote') && st.textContent.includes('automatically') &&
      !st.textContent.includes('synthetic internal detail'));
    rig.quoteError=false;
    retry();await flush();
    check('automatic recovery after a quote outage',
      !!borrowChoice() && !el('btnBorrow').disabled && st.textContent==='');
    for(const patch of [{deposit_sats:'42000'},{collateral_sats:'40000'},{sweep_sats:'2001'},
      {fee_atomic:'999999'},{principal_atomic:1000000000},{liquidation_word:'50000000001'},
      {deposit_sats:'18446744073709551616'},{scale:'0'},{k:6},{rate_bps:-1}]){
      await load({...book,options:[{...option,offer:{...offer,...patch}}]});
      check('bad opening '+JSON.stringify(patch),!borrowChoice()&&el('btnBorrow').disabled&&!el('borrowQuote').textContent);
    }
    for(const mode of ['cancel','edit','switch','bad total','wrong amount','wrong floor','blank id','bad address','error','late switch','success']){
      await load();
      if(mode==='edit'){
        amount.value='';borrowTyped();
        check('empty amount retires prior choice',!borrowChoice()&&!el('borrowQuote').textContent);
        amount.value='10';borrowTyped();
      }
      const opening=doBorrow();await flush();
      const dialog=document.querySelector('.confirm-dialog'), text=dialog?.innerText||'';
      if(mode==='success'){
        const q=el('borrowQuote').textContent;
        check('gross dollars on card',q.includes('0.00042001 BTC')&&q.includes('$21.0005')&&q.includes('0.00002000 BTC'));
        for(const detail of ['$21.0005','0.00042001 BTC','0.00002000 BTC','0.00040001 BTC','$1.00','$0.01','$29,500.123456','$0.20'])
          check('review '+detail,text.includes(detail));
        check('wallet fee timing',text.includes('once the deposit mints'));
      }
      if(mode==='edit'){amount.value='100';borrowTyped();}
      if(mode==='switch')resetWalletSessionState();
      if(mode==='late switch')rig.switched=true;
      rig.reply={...receipt,...({'bad total':{offer:{...offer,deposit_sats:'42000'}},
        'wrong amount':{offer:{...offer,principal_atomic:'1000000001'}},
        'wrong floor':{offer:{...offer,liquidation_word:'29500123457'}},'blank id':{swap_id:''},
        'bad address':{deposit_address:' '},error:{error:'unavailable'}}[mode])};
      dialog?.querySelector('[data-confirm="'+(mode==='cancel'?'no':'yes')+'"]').click();
      await opening;
      const issued=!!dep.querySelector('[data-dep-copy]');
      if(['cancel','edit','switch'].includes(mode))check(mode,!issued&&!rig.calls.length);
      else if(mode==='success') check(mode,issued&&rig.calls.length===1&&rig.calls[0].reviewed?.deposit_sats==='42001'&&
        dep.textContent.includes('0.00042001 BTC')&&dep.textContent.includes(address));
      else check(mode,!issued&&rig.calls.length===1);
      if(mode==='success')stopSwapPoll();
    }
    return {total:checks.length,failed:checks.filter(x=>!x[1]).map(x=>x[0])};
  });
  console.log(result);
  const output=await page.evaluate(borrowDeposit);
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.failed,[]);
  assert.deepEqual(output,{btc_address:'test-only-'+'x'.repeat(54),btc:0.00042001});
  const {book,orders}=await page.evaluate(()=>({book:rig.options,orders:rig.calls.map(request=>({request,reply:rig.reply}))}));
  await page.click('#btnBorrow',{timeout:2000});
  const view=await page.$eval('[role="dialog"]',confirmationView);
  const terms=borrowOpening(book,5,view);
  assert.ok(terms,JSON.stringify(view));
  assert.ok(borrowInstruction(orders,terms,output));
  for(let i=0;i<6;i++){
    const wrong=structuredClone(view);
    wrong.rows[i].value+='1';
    assert.equal(borrowOpening(book,5,wrong),null);
  }
  assert.equal(borrowOpening(book,6,view),null);
  assert.equal(borrowInstruction(orders.concat(orders),terms,output),false);
  for(const patch of [{btc_address:'other'},{btc:0.00042002},{btc:0.00042}])
    assert.equal(borrowInstruction(orders,terms,{...output,...patch}),false);
  for(const side of ['request','reply']){
    const modified=structuredClone(orders);
    modified[0][side][side==='request'?'reviewed':'offer'].sweep_sats='1999';
    assert.equal(borrowInstruction(modified,terms,output),false);
  }
  await page.click('[data-confirm="no"]',{timeout:2000});
  console.log('Exact review and card matched. Thirteen mismatches rejected before deposit.');
}finally{await browser.close();}
