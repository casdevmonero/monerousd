// Isolated shipped-page check. No node, seed material or external requests.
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
  await page.route('**/*', route => {
    const u = new URL(route.request().url());
    const file = path.resolve(dist, '.' + u.pathname);
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path:file });
  });
  await page.addInitScript(()=>{
    const rig=window.orders={rows:[],groups:{},calls:[]};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='purchase_list'){
        if(rig.delay) return new Promise(done=>rig.resolve=done);
        return {purchases:rig.rows};
      }
      if(cmd==='sale_groups') return rig.groups;
      if(cmd==='sale_downloads') return {downloads:[]};
      if(cmd==='sale_tracking_offers'||cmd==='sale_offers') return {offers:[]};
      if(cmd==='sale_pickups') return {pickups:[]};
      if(cmd==='sale_deposits') return rig.deposits||{};
      if(cmd==='checkout_status'){
        if(!rig.automatic)return {refunded:false};
        const refund=rig.automatic;
        rig.automatic=null;rig.rows=[];
        return {refunded:true,refund};
      }
      if(cmd==='purchase_reclaim'||cmd==='purchase_refund'){
        const id=args.id||args.code.split(':')[0], p=rig.rows.find(r=>r.id===id);
        rig.calls.push(id);
        if(rig.block)await new Promise(r=>{rig.resume=r;});
        if(rig.drop===id)throw Error('reply missing');
        const charge=BigInt(p.refund_fee_atomic);
        return {refund:{id,amount_atomic:p.amount_atomic,fee_atomic:String(charge),
          credit_atomic:String(BigInt(p.amount_atomic)-charge),status:'submitted',...rig.patch}};
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const results=await page.evaluate(async()=>{
    const t=window.orders, checks=[], check=(label,ok)=>checks.push([label,!!ok]);
    const el=id=>document.getElementById(id), box=el('goodsPurchases');
    const news=()=>el('goodsRefundNews')?.textContent||'';
    const tick=()=>new Promise(r=>setTimeout(r,0));
    const part=(n,amount,patch={})=>({id:String(n).repeat(32),role:'buyer',kind:'',title:'Synthetic order',
      amount:Number(amount),amount_atomic:amount,refund_fee_atomic:'100000',clock_refund:true,
      state:'locked',locked:true,deadline_ms:1500000000000,deadline_passed:true,...patch});
    const a=part(1,'100000001'),b=part(2,'200000000'),bond=part(3,'50000001',{kind:'bond'}),
      relay=part(4,'92000000',{kind:'bond',clock_refund:false});
    const button=()=>[...box.querySelectorAll('.goods-row-acts button')].find(b=>b.textContent.includes('Claim refund'));
    const show=async rows=>{
      resetWalletSessionState();
      t.rows=rows;t.groups=Object.fromEntries(rows.map(p=>[p.id,a.id]));t.calls=[];
      t.patch={};t.drop=null;t.block=false;
      await renderPurchases();
    };
    await show([a,b,bond,relay]);
    check('preview exact fee and net excluding a third-party bond',box.textContent.includes('$0.003')&&
      box.textContent.includes('$3.49700002')&&!!button());
    button()?.click();await tick();
    check('claim only the two parts and owned bond',t.calls.join() === [a.id,b.id,bond.id].join());
    check('pending credit never claims finality',news().includes('$3.49700002')&&news().includes('$0.003')&&
      /pending/i.test(news())&&!/sent to your wallet|is yours|received/i.test(box.textContent+news()));
    t.rows=[];await renderPurchases();
    check('pending result survives disappearance of the spent rows',!el('heldCard').hidden&&/pending/i.test(news()));
    await show([bond]);
    check('independently recover a remaining buyer bond',!!button()&&box.textContent.includes('$0.49900001'));
    button()?.click();await tick();
    check('bond receipt',t.calls.length===1&&news().includes('$0.49900001'));
    await show([relay]);check('relay bond stays unavailable',!button());
    await show([{...a,kind:'key'}]);
    button()?.click();await tick();
    check('download refund subtracts fee',news().includes('$0.99900001')&&/pending/i.test(news()));
    await show([a,b,bond]);t.drop=b.id;
    button()?.click();await tick();
    check('missing middle receipt preserves known credit',news().includes('$0.99900001')&&/uncertain/i.test(news())&&/do not/i.test(news()));
    for(const patch of [{fee_atomic:'1'},{credit_atomic:'99900000'},{id:b.id},{amount_atomic:'99999999'},{status:'failed'},
        {ok:false},{ok:1},{error:'rejected'},{queued:true}]){
      await show([a]);t.patch=patch;
      button()?.click();await tick();
      check('invalid '+Object.keys(patch)[0],/uncertain/i.test(news())&&!/sent to your wallet/i.test(box.textContent)&&
        !/refund submitted|\$0\.99900001/i.test(news()));
    }
    await show([a,b]);t.block=true;
    button()?.click();await tick();
    const old=button();
    const original=t.resume;
    resetWalletSessionState();t.block=false;original?.();await tick();
    old?.click();await tick();
    check('switch stops old batch and retires detached buttons',t.calls.length===1&&!box.textContent&&!news()&&el('heldCard').hidden);
    await show([a]);t.delay=true;
    const earlier=renderPurchases();t.delay=false;
    t.rows=[{...b,title:'Current order'}];await renderPurchases();
    t.resolve({purchases:[a]});await earlier;
    check('newest order list wins',box.textContent.includes('Current order')&&!box.textContent.includes('Synthetic order'));
    await show([a,b]);
    const code=box.querySelector('details input');
    const go=box.querySelector('details button');
    code.value=a.id+':synthetic '+relay.id+':synthetic';
    go.click();await tick();
    check('wrong order code refused before first command',!t.calls.length);
    code.value=b.id+':synthetic';code.dispatchEvent(new Event('input'));
    check('single-part preview changes with the selected code',box.querySelector('summary').textContent.includes('$1.999')&&
      box.querySelector('summary').textContent.includes('$0.001'));
    go.click();await tick();go.click();await tick();
    check('only the presented part is requested once',t.calls.length===1&&t.calls[0]===b.id&&news().includes('$1.999')&&!code.value);
    await show([a]);
    box.querySelector('details input').value=a.id+':synthetic';
    box.querySelector('details button').click();await tick();
    check('matching refund code uses the same accounting',news().includes('$0.99900001')&&t.calls.length===1);
    await show([a,b]);t.drop=b.id;
    const repeat=button();
    repeat.click();await tick();repeat.click();await tick();
    check('retired refund form cannot repeat partial submission',t.calls.length===2);
    await show([a,b]);
    const repeated=box.querySelector('details input');
    repeated.value=a.id+':sample '+a.id+':sample';
    box.querySelector('details button').click();await tick();
    check('duplicate order code refused before submission',!t.calls.length);
    t.automatic={id:a.id,amount_atomic:a.amount_atomic,fee_atomic:'100000',credit_atomic:'99900001',status:'submitted'};
    await show([a]);await tick();
    check('shop refund only shows requested net credit',!t.calls.length && news().includes('$0.99900001')&&
      /pending/i.test(news())&&!el('heldCard').hidden);
    t.automatic={id:b.id,amount_atomic:a.amount_atomic,fee_atomic:'100000',credit_atomic:'99900001',status:'submitted'};
    await show([a]);await tick();
    check('shop receipt for a different purchase never credits this order',/uncertain/i.test(news())&&!news().includes('$'));
    const seller=part(1,'300000000',{role:'seller'});
    await show([seller]);
    t.deposits={[a.id]:{amount_atomic:'9007199254740993',received_atomic:'9007199254740992'}};
    await renderSales();
    check('one-unit deposit shortfall never reads received',el('goodsSales').textContent.includes('deposit $90,071,992.54740993 pending'));
    t.deposits[a.id]={amount_atomic:9007199254740992,received_atomic:9007199254740992,
      amount_exact:'9007199254740993',received_exact:'9007199254740992'};
    await renderSales();
    check('wire decimal survives lossy numeric transport',el('goodsSales').textContent.includes('deposit $90,071,992.54740993 pending'));
    t.deposits[a.id].received_exact='9007199254740993';
    await renderSales();
    check('matching deposit has no final receipt',el('goodsSales').textContent.includes('detected, finality unverified'));
    const received={amount_exact:'50000000',received_exact:'50000000',final_exact:'50000000',
      final:true,received_parts:2};
    for (const [label,patch,want] of [
        ['verified deposit',{},'deposit $0.50 final'],
        ['short final amount',{final_exact:'49999999'},'unverified'],
        ['excess deposit',{received_exact:'50000001'},'amount mismatch'],
        ['unverified scan',{final:false},'unverified'],
        ['inconsistent scan',{error:'offline'},'unavailable'],
        ['conflicting price',{amount_atomic:50000001},'unavailable'],
        ['conflicting receipt',{received_atomic:49999999},'unavailable'],
        ['missing exact price',{amount_exact:undefined,amount_atomic:50000000},'unverified'],
        ['no outputs',{received_parts:0},'unverified']]) {
      t.deposits[a.id]={...received,...patch};
      await renderSales();
      const text=el('goodsSales').textContent;
      check(label,text.includes(want) && (label==='verified deposit')===text.includes('deposit $0.50 final') &&
        !/sale final|ready to ship/i.test(text));
    }
    resetWalletSessionState();
    check('no old sale after switch',!el('goodsSales').textContent);
    return checks;
  });
  for(const [name,ok] of results)console.log(ok?'PASS':'FAIL',name);
  assert.deepEqual(errors,[]);
  assert.deepEqual(results.filter(([,ok])=>!ok),[]);
} finally {await browser.close();}
