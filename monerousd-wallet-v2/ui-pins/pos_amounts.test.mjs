// Local tap-to-pay display contract, synthetic calls only. No actual BLE or payments.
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
  const page = await browser.newPage({reducedMotion:'reduce',locale:'en-US'});
  const origin = 'http://tauri.localhost';
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  page.setDefaultTimeout(2500);
  await page.clock.install({time:new Date('2026-01-01T00:00:00Z')});
  await page.clock.pauseAt(new Date('2026-01-01T00:00:02Z'));
  await page.addInitScript(()=>{
    const nonce='ab'.repeat(16), amount=100000001;
    const charge={charge_id:nonce,nonce,address:'synthetic-merchant',amount_atomic:amount,
      amount_usdm:amount/1e8,expiry_ms:Date.now()+120000};
    const verified={verified:true,charge_id:nonce,to:charge.address,amount_atomic:amount,amount_usdm:amount/1e8};
    const reply={paid:true,charge_id:nonce,to:charge.address,amount_atomic:amount,amount_usdm:amount/1e8,height:6,
      fee_atomic:200000,total_atomic:100200001,pieces:2};
    window.rig={charge,verified,reply,created:[],broadcasts:[],watches:[],paid:[],quoteCalls:[]};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_pos_charge'){
        rig.created.push(args);
        if(rig.wait)return new Promise(resolve=>{rig.sign=()=>resolve(charge);});
        return {...charge,...rig.merchant};
      }
      if(cmd==='moneropay_ble_start_merchant'){rig.broadcasts.push(args);return {};}
      if(cmd==='moneropay_ble_stop_merchant')return {};
      if(cmd==='wallet_await_charge'){rig.watches.push(args);return rig.watch;}
      if(cmd==='moneropay_ble_pay_nearby')return {charge};
      if(cmd==='wallet_pos_verify_charge')return {...verified,
        network_quote:{asset:'USDM',atomic:amount,pieces:2,max_fee_atomic:200000,...rig.quote},...rig.verify};
      if(cmd==='wallet_pos_pay'){rig.paid.push(args);return {...reply,...rig.result};}
      if(cmd==='wallet_asset_send_quote'){
        rig.quoteCalls.push(args);
        return {asset:'USDM',atomic:amount,pieces:2,max_fee_atomic:200000,...rig.quote};
      }
      if(cmd==='wallet_balance')return {balance_verified:true,verdict:'verified',atomic:500000000,usdm:5,final_atomic:500000000,
        pending_atomic:0,confirming_atomic:0,pending_change_atomic:0,settling_atomic:0,pending_usdm:0,pending_change_usdm:0,settling_usdm:0};
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const out=await page.evaluate(async()=>{
    showScreen('screen-home');state.view='send';
    const el=id=>document.getElementById(id), input=el('reqAmount'), status=el('posStatus');
    const checks=[];
    const check=(name,ok)=>checks.push([name,!!ok]);
    const flush=async()=>{for(let i=0;i<25;i++)await Promise.resolve();};
    const add=(name,value)=>{
      el('posAddName').value=name;
      el('posAddPrice').value=value;
      el('btnPosAdd').click();
    };
    add('A','1.005');
    add('B','0.00000001');
    add('invalid','0.000000019');
    const products=el('posProducts').querySelectorAll('.pos-product');
    check('reject fractional unit product',products.length===2);
    check('catalog precision',products[0]?.textContent.includes('1.005 USDm') && products[1]?.textContent.includes('0.00000001 USDm'));
    products[0]?.click();products[1]?.click();
    check('atomically accumulated total',input.value==='1.00500001' && el('posCartTotal').textContent==='1.00500001 USDm');
    const preview=(fee,net)=>{
      const p=el('posFeePreview');
      return p && (fee ? !p.hidden && p.textContent==='Merchant fee $'+fee+' · Net after weekly fee $'+net :
        p.hidden && p.textContent==='');
    };
    check('exact cart preview',preview('0.005025','0.99997501'));
    input.value='2';input.dispatchEvent(new Event('input'));
    check('manual edit clears old total',el('posCart').hidden && input.value==='2');
    check('updated manual preview',preview('0.01','1.99'));
    el('btnPosCartClear').click();
    check('cleared preview',preview());
    for(const [text,fee,net] of [['0.00000001','0.00','0.00000001'],['0.000002','0.00000001','0.00000199'],['1.000000001'],['0']]){
      input.value=text;input.dispatchEvent(new Event('input'));
      check('fee preview '+text,preview(fee,net));
    }
    for(const text of ['0.000000001','1.000000009','90071992.54740992','0','-1']){
      posReset();rig.created=[];input.value=text;
      await doRequest();check('reject '+text,!rig.created.length);
    }
    for(const mode of ['edit','switch','double']){
      posReset();rig.wait=true;rig.created=[];rig.broadcasts=[];
      input.value='1.00000001';
      const action=doRequest();
      if(mode==='edit')input.value='9';
      if(mode==='switch')resetWalletSessionState();
      if(mode==='double')el('btnRequest').click();
      rig.sign?.();await flush();
      check(mode,rig.created.length===1 && rig.broadcasts.length===(mode==='double'?1:0));
      rig.wait=false;
    }
    for(const [label,patch] of [['bad amount',{amount_atomic:100000002}],['expired',{expiry_ms:Date.now()-1}],['no expiry',{expiry_ms:null}]]){
      posReset();rig.broadcasts=[];rig.merchant=patch;
      input.value='1.00000001';await doRequest();
      check(label,!rig.broadcasts.length && !state.posCharge);
    }
    rig.merchant={};
    for(const [units,display,fee] of [[1,'0.00000001','0.00'],[199,'0.00000199','0.00'],[200,'0.000002','0.00000001'],
      [250000000,'2.50','0.0125'],[100000001,'1.00000001','0.005']]){
      posReset();rig.merchant={amount_atomic:units,amount_usdm:units/1e8};
      input.value=String(units/1e8);await doRequest();
      check(display+' exact signed amount',el('posAmount').textContent===display);
      check(display+' exact weekly fee',el('posFeeAmount')?.textContent==='Merchant fee $'+fee+' · billed weekly');
    }
    rig.watch={paid:true,final:false,authorized:false,amount_atomic:100000001,received_atomic:100000001};
    return checks;
  });
  await page.clock.fastForward(1001);
  out.push(['settling precision',/1\.00000001 USDm/.test(await page.textContent('#posStatus'))]);
  await page.evaluate(()=>{rig.watch.final=true;});
  await page.clock.fastForward(1001);
  out.push(['paid precision',/✓ Paid · 1\.00000001 USDm · final/.test(await page.textContent('#posStatus'))]);
  await page.setViewportSize({width:390,height:844});
  const tap=await page.evaluate(async()=>{
    posReset();
    const rows=[];
    const check=(name,ok)=>rows.push([name,!!ok]);
    const damaged=['wrong receipt','missing receipt','wrong merchant','wrong fee','missing fee','wrong pieces','wrong debit'];
    for(const mode of ['correct','cancel','unverified','destination','changed amount','wrong reference','bad quote','missing quote','stale','switched',...damaged]){
      rig.paid=[];rig.verify={};rig.quote={};rig.result={};rig.quoteCalls=[];
      if(mode==='unverified')rig.verify.verified=false;
      if(mode==='destination')rig.verify.to='different';
      if(mode==='changed amount')rig.verify.amount_atomic=100000002;
      if(mode==='wrong reference')rig.verify.charge_id='0'.repeat(32);
      if(mode==='bad quote')rig.quote.max_fee_atomic=1;
      if(mode==='missing quote')rig.verify.network_quote=null;
      if(mode==='wrong fee')rig.result.fee_atomic=100000;
      if(mode==='missing fee')rig.result.fee_atomic=null;
      if(mode==='wrong pieces')rig.result.pieces=1;
      if(mode==='wrong debit')rig.result.total_atomic=100200002;
      if(mode==='wrong receipt')rig.result.amount_atomic=100000000;
      if(mode==='missing receipt')rig.result.charge_id=null;
      if(mode==='wrong merchant')rig.result.to='different';
      let msg='',cls='';
      const done=awaitAndPayCharge((s,m)=>{msg=m;cls=s;});
      for(let i=0;i<32 && !document.querySelector('.confirm-dialog');i++)await Promise.resolve();
      const dialog=document.querySelector('.confirm-dialog'), text=dialog?.innerText||'';
      if(mode==='correct'){
        check('exact review',text.includes('$1.00000001') && text.includes('synthetic-merchant'));
        check('two network fees',text.includes('$0.002') && text.includes('$1.00200001') &&
          rig.quoteCalls.length===0);
      }
      if(mode==='switched')resetWalletSessionState();
      if(mode==='stale')rig.charge.expiry_ms=Date.now()-1;
      dialog?.querySelector('[data-confirm="'+(mode==='cancel'?'no':'yes')+'"]').click();
      await done;
      rig.charge.expiry_ms=Date.now()+120000;
      if(mode==='correct'){
        check('review reaches native wallet',rig.paid[0]?.maxFeeAtomic===200000);
        check('submitted fee and total',msg.includes('0.002') && msg.includes('1.00200001'));
        check('published is not final',rig.paid.length===1 && /pending/i.test(msg) &&
          msg.includes('1.00000001') && !/✓ Paid/.test(msg) && cls!=='ok');
      }
      else if(damaged.includes(mode))
        check(mode,rig.paid.length===1 && cls==='err' && !/✓ Paid/.test(msg));
      else check(mode,!rig.paid.length);
    }
    rig.verify={};rig.result={};rig.quote={};
    rig.verified.to=rig.charge.address='merchant0123'+'a'.repeat(4300)+'89012345';
    const long=awaitAndPayCharge(()=>{});
    for(let i=0;i<32 && !document.querySelector('.confirm-dialog');i++)await Promise.resolve();
    const dialog=document.querySelector('.confirm-dialog');
    const yes=dialog?.querySelector('[data-confirm="yes"]')?.getBoundingClientRect();
    check('long address keeps Pay and Cancel visible',yes && yes.top>=0 && yes.bottom<=innerHeight &&
      dialog.innerText.includes('merchant0123') && dialog.innerText.includes('89012345'));
    dialog?.querySelector('[data-confirm="no"]').click();
    await long;
    return rows;
  });
  const all=[...out,...tap],failed=all.filter(([,ok])=>!ok).map(([name])=>name);
  console.log({cases:all.length,failed});
  assert.deepEqual(errors,[]);
  assert.deepEqual(failed,[]);
}finally{await browser.close();}
