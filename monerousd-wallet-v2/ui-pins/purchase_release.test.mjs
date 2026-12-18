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
    const t=window.rig={rows:[],calls:[]};
    Object.defineProperty(navigator,'clipboard',{value:{writeText:async()=>t.calls.push('clipboard')}});
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='purchase_list')return {purchases:t.rows};
      if(cmd==='sale_groups'){
        if(t.route==='unknown')throw Error('unavailable');
        return t.route==='sale'?{[t.rows[0].id]:t.rows[0].id}:{};
      }
      if(cmd==='checkout_status')return {refunded:false};
      if(['sale_i_have_it','checkout_hand_over','purchase_code','purchase_check_code','purchase_release'].includes(cmd)){
        t.calls.push(cmd);
        if(t.pause===cmd)await new Promise(r=>t.resume=r);
        if(cmd===t.fail)throw Error('no response');
        if(cmd==='purchase_code')return (t.other||args.id)+':synthetic';
        if(cmd==='purchase_check_code')return t.valid;
        return t.answer;
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const results=await page.evaluate(async()=>{
    const t=window.rig, checks=[], check=(name,ok)=>checks.push([name,!!ok]);
    const id='a'.repeat(32),other='b'.repeat(32),amount_atomic='9007199254740993';
    const tick=()=>new Promise(r=>setTimeout(r,0));
    const el=id=>document.getElementById(id),buy=el('goodsPurchases'),sell=el('goodsSales');
    const news=()=>el('goodsReleaseNews')?.textContent||'';
    const show=async(route,patch={})=>{
      resetWalletSessionState();
      const seller=route==='seller';
      Object.assign(t,{route,calls:[],other:null,pause:null,fail:null,valid:true,answer:{},rows:[
        {id,title:'Order',amount_atomic,claim_fee_atomic:'100000',refund_fee_atomic:'100000',kind:'',
          role:seller?'seller':'buyer',locked:true,deadline_ms:1800000000000,shop_linked:route==='shop',...patch}]});
      await (seller?renderSales():renderPurchases());
    };
    const confirm=async()=>{buy.querySelector('.goods-row-acts button')?.click();await tick();};
    const called=()=>t.calls.join();
    const claim=async(code=id+':synthetic')=>{
      const input=sell.querySelector('input');
      if(input){input.value=code;input.dispatchEvent(new Event('input'));input.nextElementSibling.click();}
      await tick();
    };
    for(const [route,cmd,answer] of [['sale','sale_i_have_it',{sent:true}],['shop','checkout_hand_over',{handed_over:true}]]){
      await show(route);t.fail=cmd;await confirm();
      check(route+' decline or lost response stops the action',called()===cmd&&!/released to/i.test(buy.textContent));
      await show(route);await confirm();
      check(route+' missing acknowledgement stays uncertain',called()===cmd&&/uncertain/i.test(el('heldCard').textContent));
      await show(route);t.answer=answer;await confirm();
      check(route+' acknowledgement leaves credit unverified',called()===cmd&&/credit unverified/i.test(el('heldCard').textContent));
    }
    await show('unknown');await confirm();check('unavailable routing sends nothing',!called());
    await show('sale',{shop_linked:true});await confirm();check('conflicting routes send nothing',!called());
    await show('shop');t.answer={handed_over:true};await confirm();t.rows=[];await renderPurchases();
    check('buyer acknowledgement survives removal of the order',!el('heldCard').hidden&&/credit unverified/i.test(el('heldCard').textContent));
    await show('sale');t.pause='sale_i_have_it';t.answer={sent:true};await confirm();resetWalletSessionState();t.resume();await tick();
    check('delayed acknowledgement cannot reach a new wallet',!buy.textContent&&!el('goodsConfirmationNews')?.textContent);
    await show('manual');check('separate explicit reveal',/show release code/i.test(buy.textContent));await confirm();
    check('manual display leaves clipboard alone',called()==='purchase_code'&&buy.textContent.includes(':synthetic'));
    await show('manual');t.other=other;await confirm();check('wrong order never displayed',!buy.textContent.includes(':synthetic'));
    const release={status:'submitted',id,amount_atomic,fee_atomic:'100000',credit_atomic:'9007199254640993'};
    await show('manual',{kind:'bond',clock_refund:true});await confirm();
    check('standalone delivery bond has its own explicit release',called()==='purchase_code'&&buy.textContent.includes(':synthetic'));
    await show('seller',{kind:'bond'});t.answer={release};await claim();
    check('poster claims a bond on its own row',/pending/i.test(news())&&news().includes('54640993'));
    await show('seller',{claim_fee_atomic:null});await claim();check('unknown claim fee blocks submission',!called());
    await show('seller');t.pause='purchase_check_code';t.answer={release};await claim();await renderSales();await claim();
    check('no overlapping seller request on redraw',called()==='purchase_check_code');t.resume();await tick();
    check('one submission after validation',called()==='purchase_check_code,purchase_release');
    await show('seller');
    check('exact seller proceeds before claim',sell.textContent.includes('54640993')&&sell.textContent.includes('$0.001'));
    check('escrow alone never instructs a merchant to deliver',/finality unverified/i.test(sell.textContent)&&!/deliver the order/i.test(sell.textContent));
    await show('seller',{locked:false});await claim();
    check('no release control or delivery instruction while pending',!called()&&!/deliver only after/i.test(sell.textContent));
    for(const code of [other+':synthetic',id+':synthetic '+id+':synthetic']){
      await show('seller');await claim(code);check('no unrelated or duplicate claim',!called());
    }
    await show('seller');t.valid='true';await claim();check('strict native check',called()==='purchase_check_code');
    for(const patch of [{id:other},{fee_atomic:'1'},{credit_atomic:'9007199254640992'},{status:'unknown'}]){
      await show('seller');t.answer={release:{...release,...patch}};await claim();
      check('reject mismatched '+Object.keys(patch)[0],/uncertain/i.test(news())&&!/received|submitted/i.test(news()+sell.textContent));
    }
    await show('seller');t.fail='purchase_release';await claim();
    check('lost claim acknowledgement',/uncertain/i.test(news()));
    await show('seller');t.answer={release};await claim();t.rows=[];await renderSales();
    check('verified submission survives order removal',/pending/i.test(news())&&news().includes('54640993')&&news().includes('$0.001')&&!/received/i.test(news()));
    await show('seller');t.answer={release,error:'unconfirmed'};await claim();
    check('conflicting error never reads submitted',/uncertain/i.test(news()));
    await show('seller');t.pause='purchase_check_code';await claim();resetWalletSessionState();t.resume();await tick();
    check('wallet change before submission stops the claim',called()==='purchase_check_code'&&!news());
    await show('seller');t.pause='purchase_release';t.answer={release};await claim();resetWalletSessionState();t.resume();await tick();
    check('old result cannot reach a new wallet',!news()&&!sell.textContent);
    return checks;
  });
  for(const [name,ok] of results)console.log(ok?'PASS':'FAIL',name);
  assert.deepEqual(errors,[]);
  assert.deepEqual(results.filter(([,ok])=>!ok),[]);
} finally {await browser.close();}
