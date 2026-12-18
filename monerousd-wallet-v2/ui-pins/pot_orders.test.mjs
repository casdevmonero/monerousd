// Offline Earn page. Synthetic purchases can complete in any order.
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
  const page = await browser.newPage({reducedMotion:'reduce'});
  const origin = 'http://tauri.localhost';
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  await page.clock.install({time:new Date('2026-01-01T00:00:00Z')});
  await page.clock.pauseAt(new Date('2026-01-01T00:00:02Z'));
  await page.addInitScript(()=>{
    window.rig={reads:[],calls:[],offers:[],final:[],tag:'ac'.repeat(24)};
    window.__TAURI__={core:{invoke:async(cmd,request)=>{
      if(cmd==='wallet_repayment_pot'){
        if(request?.spendAtomic){
          if(rig.pauseQuote)await new Promise(resume=>rig.resumeQuote=resume);
          const {spendAtomic:spend_atomic}=request;
          const change_atomic=rig.change?'123456789':'0';
          const input_atomic=String(BigInt(spend_atomic)+100000n+BigInt(change_atomic));
          return {spend_atomic,sat_atomic:spend_atomic,floor:'1000000',fee_atomic:'100000',input_atomic,change_atomic,
            pot_sat_atomic:'2000000000',scale:1000000};
        }
        if(rig.holdOffer)return new Promise(resolve=>rig.offers.push(resolve));
        if(rig.empty)return {pot_sat_atomic:'0',scale:1000000,floor:null,fee_atomic:'100000'};
        return {pot_sat_atomic:'2000000000',scale:1000000,floor:'1000000',fee_atomic:'100000',...rig.market};
      }
      if(cmd==='wallet_pot_buy'){
        rig.calls.push(request);
        if(rig.draft!=null)document.getElementById('potAmount').value=rig.draft;
        if(rig.lost)throw Error('offline');
        return {relayed:true,spend_atomic:request.spendAtomic,fee_atomic:request.feeAtomic,
          sat_atomic:request.satAtomic,floor:request.floor,sat_cm:rig.cm,change_cm:rig.change,
          input_atomic:request.inputAtomic,change_atomic:rig.change?'123456789':'0'};
      }
      if(cmd==='wallet_balance'){
        const r=request?.potReceipt;
        rig.reads.push(r||null);
        const b={atomic:500000000,usdm:5,final_atomic:500000000,pending_atomic:0,confirming_atomic:0,
          pending_change_atomic:0,settling_atomic:0,pending_usdm:0,pending_change_usdm:0,settling_usdm:0,
          verdict:'verified',balance_verified:true,asset_units:{[rig.tag]:'SAT'},
          assets_atomic:{[rig.tag]:600000000},max_send_atomic:{[rig.tag]:600000000},spendable_sat_atomic:'600000000',
          pot_outputs_final:!!r && rig.final.includes(r.sat_cm),...rig.patch};
        if(rig.defer && r)return new Promise(resolve=>{rig.release=()=>resolve(b);});
        return b;
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const observations=await page.evaluate(async()=>{
    showScreen('screen-home');
    state.holdings={net:state.net,reads:{}};
    state.view='earn';
    const el=id=>document.getElementById(id);
    const card=el('potCard'),st=el('potStatus');
    const pending=()=>card.textContent.match(/confirmation pending/g)?.length||0;
    const finals=()=>card.textContent.match(/· final\./g)?.length||0;
    const problems=[];
    let checks=0;
    const check=(condition,name)=>{checks++;if(!condition)problems.push(name);};
    const buy=async(amount,id,change,approve=true,during=null)=>{
      rig.cm=id.repeat(32);rig.change=change&&change.repeat(32);
      el('potAmount').value=amount;
      const press=doPotBuy();
      for(let i=0;i<8 && !document.querySelector('.confirm-dialog');i++)await Promise.resolve();
      const dialog=document.querySelector('.confirm-dialog');
      check(dialog?.innerText.includes('$0.001') && dialog.innerText.includes(amount+' SAT'),'fee and fill in review');
      check(dialog?.innerText.includes((change?'1.23456789':'0')+' USDm change'),'exact change in review');
      if(during)await during();
      dialog?.querySelector('[data-confirm="'+(approve?'yes':'no')+'"]').click();
      await press;
    };
    await refreshPot();
    await buy('1','ab','bc');
    check(pending()===1,'first order pending');
    check(el('potAmount').value==='','submitted amount is no longer a draft');
    rig.draft='4.5';
    await buy('2','cd',null);
    check(el('potAmount').value==='4.5','newer draft survives an earlier reply');
    rig.draft=null;
    check(pending()===2,'two pending purchases');
    check(el('potOrders').textContent.includes('1 USDm + $0.001 fee') &&
      el('potTerms').textContent.includes('2 USDm + $0.001 fee') &&
      el('potAvail').textContent.includes('$0.001 network fee') &&
      card.textContent.split('$0.001').length===4,'each order retains payment and fee separately from offer');
    check(card.textContent.includes('1.23456789 USDm') && card.textContent.includes('0 USDm'),'exact change including zero');
    rig.market={floor:'2550001'};
    await refreshPot();
    check(el('potAvail').textContent.includes('$2.550001 each') &&
      el('potOrders').textContent.endsWith('Total $1.001 · Floor $1.00 per SAT') &&
      el('potTerms').textContent.endsWith('Total $2.001 · Floor $1.00 per SAT'),
      'each order keeps its own approved floor and total after a new offer');
    rig.market={};
    await refreshPot();
    check(!card.innerHTML.includes(rig.cm),'receipt is never rendered');
    await buy('3','df',null,false);
    check(pending()===2 && rig.calls.length===2,'cancel keeps both receipts');
    check(el('potAmount').value==='3','cancel keeps the unsubmitted draft');
    rig.lost=true;
    await buy('3','df',null);
    rig.lost=false;
    check(pending()===2 && /uncertain/.test(st.textContent),'failed third request preserves both receipts');
    const uncertain=()=>card.textContent.includes('Reviewed 3 USDm + $0.001 fee · Expected change 0 USDm') &&
      card.textContent.includes('3 SAT requested') && card.textContent.includes('Do not repeat');
    check(uncertain() && el('potAmount').value==='' &&
      el('potTerms').textContent.endsWith('Total $3.001 · Floor $1.00 per SAT'),
      'lost reply keeps reviewed terms and clears only submitted draft');
    check(!card.innerHTML.includes('df'.repeat(32)),'unknown output is never displayed');
    rig.empty=true;await refreshPot();
    check(!card.classList.contains('hidden'),'empty offer still shows pending receipts');
    rig.reads=[];
    rig.final=['cd'.repeat(32)];
    rig.patch={balance_verified:false};
    await renderUsdBalance();await renderUsdBalance();
    check(!finals() && pending()===2,'unverified reads cannot finish either order');
    rig.patch={};
    await loadEarn({keepStatus:true});await loadEarn({keepStatus:true});
    check(rig.reads.length===4 && rig.reads.every(r=>r?.sat_cm),'one existing balance request per refresh');
    check(rig.reads.filter(r=>r?.sat_cm==='ab'.repeat(32)&&r.change_cm==='bc'.repeat(32)&&
      r.sat_atomic==='100000000'&&r.change_atomic==='123456789').length===2,'first output pair preserved');
    check(rig.reads.filter(r=>r?.sat_cm==='cd'.repeat(32)&&r.change_cm===null&&
      r.sat_atomic==='200000000'&&r.change_atomic==='0').length===2,'second output preserved');
    check(finals()===1 && pending()===1 && card.textContent.includes('Received 2 SAT') &&
      card.textContent.includes('1 SAT · confirmation pending'),'second settles independently');
    check(/uncertain/.test(st.textContent) && uncertain(),'older receipt cannot erase newer warning');
    await buy('4','ce',null,false);
    check(uncertain() && !el('potOrders').hidden && rig.calls.length===3,'later cancellation cannot erase uncertain purchase');
    rig.final.push('ab'.repeat(32));
    await renderUsdBalance();
    check(finals()===2 && !pending(),'both verified independently');
    await renderUsdBalance();
    check(!rig.reads.at(-1),'no repeat verification of final orders');
    await buy('1','ab','ef');
    check(!pending() && finals()===2 && /uncertain/.test(st.textContent),'reused output cannot back another purchase');
    await buy('1','ee','bb');
    check(pending()===1 && finals()===2,'same amount with new outputs is distinct');
    check(uncertain() && el('potOrders').textContent.includes('1 SAT requested') &&
      el('potTerms').textContent.includes('Purchase 3 ·'),'uncertain requests never count as receipts');
    rig.final.push('ee'.repeat(32));rig.defer=true;
    const prior=renderUsdBalance();
    rig.defer=false;
    rig.patch={pot_outputs_final:false};
    await renderUsdBalance();
    rig.release?.();await prior;
    check(pending()===1,'stale successful response cannot replace a more recent pending read');
    rig.patch={pot_outputs_final:false};
    rig.defer=true;
    const oldEarn=loadEarn({keepStatus:true});
    rig.defer=false;
    rig.patch={atomic:700000000,usdm:7,final_atomic:700000000,pot_outputs_final:false};
    await loadEarn({keepStatus:true});
    rig.release?.();await oldEarn;
    check(el('stakeAvail').textContent==='Spendable: 7 USDm','stale Earn read cannot roll back stake balance');
    rig.patch={};rig.defer=true;
    const old=renderUsdBalance();
    rig.holdOffer=true;
    const offer=refreshPot();
    resetWalletSessionState();
    rig.release?.();rig.offers[0]({pot_sat_atomic:'22200000000',scale:1000000,floor:'1000000',fee_atomic:'100000'});
    await Promise.all([old,offer]);
    check(!pending() && !finals() && !st.textContent && !card.textContent.includes('222 SAT') &&
      card.classList.contains('hidden'),'switch removes all orders and ignores old offer and receipt');
    check(!uncertain() && !card.textContent.includes('requested'),'switch removes uncertain terms');
    check(!el('stakeAvail').textContent.includes('USDm'),'switch clears stake balance');
    rig.empty=false;rig.holdOffer=false;rig.calls=[];rig.defer=false;
    await refreshPot();
    for(const patch of [{floor:'1000001'},{pot_sat_atomic:'99999999'},{fee_atomic:'100001'}]){
      rig.market={};
      await refreshPot();
      const before=rig.calls.length;
      await buy('1','dc',null,true,async()=>{rig.market=patch;await refreshPot();});
      check(rig.calls.length===before&&/Nothing was submitted/.test(st.textContent),
        'changed '+Object.keys(patch)[0]+' while confirming stops submission');
    }
    rig.market={};await refreshPot();
    const count=rig.calls.length;
    await buy('1','ca',null,true,async()=>{rig.market={pot_sat_atomic:'100000000'};await refreshPot();});
    check(rig.calls.length===count+1&&/confirmation pending/.test(st.textContent),'remaining inventory still covers exact approved fill');
    rig.pauseQuote=true;
    el('potAmount').value='1';
    const late=doPotBuy();
    rig.market={floor:'2000000'};await refreshPot();
    rig.resumeQuote();await late;
    check(el('potAvail').textContent.includes('$2.00 each')&&/Nothing was submitted/.test(st.textContent)&&
      rig.calls.length===count+1,'older quote cannot replace a newer floor');
    const abandoned=doPotBuy(), resumeOld=rig.resumeQuote;
    resetWalletSessionState();
    check(!el('btnPotBuy').disabled,'wallet switch retires the old request');
    el('potAmount').value='2';
    const fresh=doPotBuy();
    resumeOld();await abandoned;
    check(el('btnPotBuy').disabled&&/Checking/.test(st.textContent),'old wallet reply cannot unlock a newer request');
    resetWalletSessionState();rig.resumeQuote();await fresh;
    check(!el('btnPotBuy').disabled&&!st.textContent&&rig.calls.length===count+1,'no approval carries across wallets');
    Object.assign(rig,{pauseQuote:false,market:{},calls:[],reads:[],final:[],patch:{}});
    await refreshPot();
    await buy('1','11','12');
    rig.lost=true;
    for(let n=2;n<=11;n++)await buy(String(n),'13',null);
    check(rig.calls.length===11 && pending()===1 && finals()===0,'missing replies preserve the original pending receipt');
    check(card.textContent.split('SAT requested').length===9 && !card.textContent.includes('Reviewed 2 USDm') &&
      card.textContent.includes('Reviewed 4 USDm') && card.textContent.includes('Reviewed 11 USDm'),
      'retain the most recent eight warnings independently of real receipts');
    await doPotBuy();
    check(!document.querySelector('.confirm-dialog') && rig.calls.length===11,'another press cannot repeat a lost submission');
    rig.lost=false;rig.final=['11'.repeat(32)];rig.reads=[];
    await renderUsdBalance();
    check(rig.reads.length===1 && rig.reads[0]?.sat_cm===rig.final[0] && finals()===1 && !pending(),
      'only the genuine earlier output is polled and completed');
    await renderUsdBalance();
    check(!rig.reads.at(-1) && finals()===1,'uncertain requests cannot be polled as accepted purchases');
    return {problems,checks};
  });
  console.log(observations);
  assert.deepEqual(errors,[]);
  assert.deepEqual(observations.problems,[]);
}finally{await browser.close();}
