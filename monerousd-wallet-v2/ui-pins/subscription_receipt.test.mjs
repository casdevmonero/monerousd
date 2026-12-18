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
    const t=window.sub={rows:[],calls:[]};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='purchase_list')return {purchases:t.rows};
      if(cmd==='sale_groups'){
        if(t.unreadable)throw Error('offline');
        return Object.fromEntries(t.rows.map(p=>[p.id,p.id]));
      }
      if(cmd==='sale_cancel'){
        t.calls.push(args.id);
        if(t.pause)await new Promise(resolve=>t.resume=resolve);
        if(t.drop)throw Error('offline');
        return t.response;
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const results=await page.evaluate(async()=>{
    const t=window.sub,checks=[],check=(name,ok)=>checks.push([name,!!ok]);
    const id='a'.repeat(32),amount_atomic='9007199254740993';
    const receipt={id,status:'submitted',amount_atomic,fee_atomic:'100000',credit_atomic:'9007199254640993'};
    const el=id=>document.getElementById(id),box=el('goodsPurchases'),seller=el('goodsSales');
    const notice=()=>el('goodsSubscriptionNews')?.textContent||'';
    const show=async(patch={})=>{
      resetWalletSessionState();t.pause=false;t.drop=false;t.calls=[];
      t.rows=[{role:'buyer',kind:'sub',title:'Period',id,amount_atomic,amount:Number(amount_atomic),
        refund_fee_atomic:'100000',claim_fee_atomic:'100000',locked:true,state:'locked',
        deadline_passed:false,deadline_ms:1800000000000,shop_linked:false,clock_refund:false,...patch}];
      t.response={id,renewal_stopped:true,refund_status:'submitted',refund:{...receipt}};
      if(patch.role==='seller')await renderSales();else await renderPurchases();
    };
    const button=()=>[...box.querySelectorAll('button')].find(b=>b.textContent==='Cancel subscription');
    const tick=()=>new Promise(r=>setTimeout(r,0));
    const cancel=async()=>{button()?.click();await tick();};
    const gross='$90,071,992.54740993',net='$90,071,992.54640993';
    await show();
    check('buyer sees exact gross, cancellation proceeds and fee',box.textContent.includes(gross)&&box.textContent.includes(net)&&box.textContent.includes('$0.001'));
    await cancel();t.rows=[];await renderPurchases();
    check('a submitted refund is pending after the row leaves',!el('heldCard').hidden&&notice().includes(net)&&notice().includes('$0.001')&&
      /pending/i.test(notice())&&!/is refunded|stays paid|received/i.test(notice()+box.textContent));
    check('one cancellation for the selected period',t.calls.length===1&&t.calls[0]===id);
    await show({amount_atomic:'100001',amount:100001});
    check('one atomic unit survives the fee',box.textContent.includes('$0.00000001'));
    for(const patch of [{id:'b'.repeat(32)},{fee_atomic:'100001'},{credit_atomic:'9007199254640992'},{amount_atomic:'9007199254740992'},{status:'complete'}]){
      await show();Object.assign(t.response.refund,patch);await cancel();
      check('no credit for wrong '+Object.keys(patch)[0],/uncertain/i.test(notice())&&!notice().includes('$'));
    }
    for(const bad of [{returned:true,cancelled:true},{},null,{id,renewal_stopped:true,refund_status:'submitted',error:'failed',refund:receipt},
      {id:'b'.repeat(32),renewal_stopped:true,refund_status:'submitted',refund:receipt}]){
      await show();t.response=bad;await cancel();
      check('unverified response never implies cancellation or credit',/uncertain/i.test(notice())&&!/stopped|is refunded|stays paid|pending/i.test(notice()));
    }
    await show();t.response={id,renewal_stopped:true,refund_status:'uncertain'};await cancel();
    check('schedule removal separate from failed return',/renewal stopped/i.test(notice())&&/uncertain/i.test(notice())&&!/paid/i.test(notice()));
    await show();t.response.renewal_stopped=false;await cancel();
    check('separate refund after losing local schedule',/pending/i.test(notice())&&!/renewal stopped/i.test(notice()));
    await show({deadline_passed:true});
    check('time alone is no payment receipt',!/paid/i.test(box.textContent)&&!box.textContent.includes(net));
    t.response={id,renewal_stopped:true,refund_status:'period_started'};await cancel();
    check('current billing never reads as returned',/period has started/i.test(notice())&&!/paid|pending|\$/i.test(notice()));
    t.unreadable=true;await show({deadline_passed:true});
    check('unavailable sale grouping cannot hide the cancellation action',!!button());
    t.unreadable=false;
    await show({state:'requested',locked:false});t.response={id,renewal_stopped:true,refund_status:'uncertain'};
    check('unfunded request never promises a net return',!box.textContent.includes(net));await cancel();
    check('stop before funding leaves the credit unsettled',/renewal stopped/i.test(notice())&&/uncertain/i.test(notice()));
    resetWalletSessionState();check('last cancellation status clears on switching',!notice());
    await show();t.drop=true;await cancel();
    check('lost response keeps outcome open',/uncertain/i.test(notice())&&!/paid|stopped/i.test(notice()));
    await show();t.pause=true;const pressed=button();await cancel();await renderPurchases();await cancel();
    check('only one request while cancellation pending',t.calls.length===1);
    resetWalletSessionState();t.resume?.();await tick();pressed?.click();await tick();
    check('old reply and old controls cannot reach another wallet',!notice()&&!box.textContent&&t.calls.length===1);
    await show({role:'seller',deadline_passed:true});
    check('merchant sees expected net, fee and no settled claim',seller.textContent.includes(gross)&&seller.textContent.includes('$0.001')&&
      seller.textContent.includes(net)&&!/paid|collected automatically/i.test(seller.textContent));
    return checks;
  });
  for(const [name,ok] of results)console.log(ok?'PASS':'FAIL',name);
  assert.deepEqual(errors,[]);
  assert.deepEqual(results.filter(([,ok])=>!ok),[]);
} finally {await browser.close();}
