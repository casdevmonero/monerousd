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
  const page = await browser.newPage({locale:'en-US',viewport:{width:360,height:640}});
  const origin = 'http://tauri.localhost';
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) return route.abort();
    return route.fulfill({ path: file });
  });
  await page.addInitScript(() => {
    // Test-only preference and quotes. No native calls or sends.
    window.rig={value:{on:false,bps:10},writes:[],status:'normal'};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_support_fee'){
        if(rig.status==='offline') throw Error('unavailable');
        if(rig.status==='slow')return new Promise(done=>rig.resume=done);
        return structuredClone(rig.value);
      }
      if(cmd==='wallet_set_support_fee'){
        rig.writes.push(args.on);
        if(rig.status!=='ignored')rig.value={on:args.on,bps:10};
        return {on:args.on,bps:10};
      }
      if(cmd==='wallet_asset_send_quote')return {
        asset:'USDM',atomic:args.atomic,pieces:2,max_fee_atomic:200000,...rig.network};
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const result=await page.evaluate(async()=>{
    showScreen('screen-home');
    state.holdings={net:state.net,reads:{}};
    const el=id=>document.getElementById(id);
    const btn=el('settingsSupportToggle'),display=()=>el('settingsSupportState').textContent;
    const tick=()=>new Promise(resolve=>setTimeout(resolve,0));
    const failures=[];
    let count=0;
    const check=(name,ok)=>{count++;if(!ok)failures.push(name);};
    async function review(units){
      const cash=units+200000;
      const t=await cashReviewTerms({usdm:cash/1e8,atomic:cash},units,units/1e8,'synthetic-destination');
      const action=confirmCost({title:'Review',lines:t.lines,warning:WARN_IRREVERSIBLE});
      const d=document.querySelector('.confirm-dialog'),rows={};
      for(const r of d.querySelectorAll('.confirm-row'))rows[r.firstElementChild.innerText]=r.lastElementChild.innerText;
      const fits=d.querySelector('[data-confirm=yes]').getBoundingClientRect().bottom<=innerHeight;
      d.querySelector('[data-confirm=no]').click();
      await action;
      return {rows,fee:t.support,fits};
    }
    for(const r of [{on:true,bps:10,ok:false},{on:true,bps:10,error:'unknown'},
        {on:true,bps:9},{on:'false',bps:10},null]){
      rig.value=r;
      wireSupportFee();await tick();
      check('invalid setting '+JSON.stringify(r),display()==='Unavailable' && btn.textContent==='Retry');
      const before=rig.writes.length;
      btn.click();await tick();
      check('retry never changes setting',rig.writes.length===before);
      rig.value=r;
      const q=await review(125000000);
      check('no unverified fee',q.fee===0 && q.rows['Support unavailable']==='$0.00' && q.rows.Total==='$1.252');
    }
    rig.status='offline';
    wireSupportFee(); await tick();
    check('offline',display()==='Unavailable');
    rig.status='normal';rig.value={on:true,bps:10};
    for(const [units,fee,now,all] of [
      [999,0,'$0.00200999','$0.00200999'],[1000,1,'$0.00201','$0.00201001'],
      [1001,1,'$0.00201001','$0.00201002'],[125000000,125000,'$1.252','$1.25325'],
      [9007199254540989,9007199254540,'$90,071,992.54740989','$90,162,064.53995529']]){
      let q;
      try{q=await review(units);}catch{}
      check('exact fee '+units,q?.fee===fee && q.rows['Weekly support (0.10%)']===(fee===0?'$0.00':
        fee===1?'$0.00000001':fee===125000?'$0.00125':'$90,071.9925454'));
      check('debit and cost '+units,q?.rows['Payment with network fee']===now && q.rows['Total including support']===all && q.fits);
    }
    rig.network={ok:false};let rejected=false;
    try{await review(125000000);}catch{rejected=true;}
    check('contradictory fee quote',rejected);
    rig.network={};rig.writes=[];rig.value={on:false,bps:10};
    const press=async(yes,move=false)=>{
      btn.click();btn.click();await tick();
      const dialog=document.querySelector('.confirm-dialog'),text=dialog?.innerText||'';
      if(move)resetWalletSessionState();
      dialog?.querySelector(yes?'[data-confirm=yes]':'[data-confirm=no]').click();
      await tick();
      return text;
    };
    wireSupportFee();await tick();
    const example=await press(false);
    check('cancel before write',!rig.writes.length && example.includes('$0.10') && example.includes('0.10%'));
    await press(true);
    check('save once and read back',rig.writes.join()==='true' && display()==='on');
    rig.status='ignored';await press(true);
    check('write not retained',display()==='on' && /not saved/.test(el('settingsSupportHint')?.textContent));
    rig.status='normal';await press(true);
    check('disable',display()==='off' && rig.writes.join()==='true,false,false');
    const writes=rig.writes.length;
    await press(true,true);
    check('expired review',rig.writes.length===writes && btn.disabled && display()!=='off');
    state.holdings={net:state.net,reads:{}};
    rig.status='slow';wireSupportFee();await tick();
    resetWalletSessionState();
    state.holdings={net:state.net,reads:{}};
    rig.status='normal';rig.value={on:false,bps:10};wireSupportFee();await tick();
    rig.resume({on:true,bps:10});await tick();
    check('late reply after switch',display()==='off' && !btn.disabled);
    return {count,failures};
  });
  console.log(result);
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.failures,[]);
  await page.setViewportSize({width:320,height:568});
  const mobile=await page.evaluate(async()=>{
    rig.value={on:true,bps:10};
    const n=9007199254540989, cash=n+200000, to='synthetic-'.padEnd(3200,'b');
    const terms=await cashReviewTerms({usdm:cash/1e8,atomic:cash},n,n/1e8,to);
    const action=confirmCost({title:'Send '+usdAtomicText(n),lines:terms.lines,warning:WARN_IRREVERSIBLE,confirmLabel:'Send'});
    const dialog=document.querySelector('.confirm-dialog'),button=dialog.querySelector('[data-confirm=yes]');
    const box=e=>e.getBoundingClientRect();
    const payee=dialog.querySelector('.confirm-recipient');
    const fit={recipient:payee.innerText===to && payee.clientHeight>=32,
      width:dialog.scrollWidth<=dialog.clientWidth,
      actions:box(button).bottom<=innerHeight && box(button).top>=0,
      warning:box(dialog.querySelector('.confirm-warning')).bottom<=box(button).top,
      figures:[...dialog.querySelectorAll('.confirm-row b')].every(n=>box(n).right<=innerWidth)};
    const body=dialog.querySelector('.confirm-payment');
    body.scrollTop=body.scrollHeight;
    const total=body.querySelector('.confirm-row:last-child b');
    fit.total=total.innerText==='$90,162,064.53995529' && box(total).bottom<=box(body).bottom+1 &&
      box(total).top>=box(body).top;
    dialog.querySelector('[data-confirm=no]').click();
    await action;
    return fit;
  });
  console.log(mobile);
  assert.ok(Object.values(mobile).every(Boolean));
}finally{await browser.close();}
