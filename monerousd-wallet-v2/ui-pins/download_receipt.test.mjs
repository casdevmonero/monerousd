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
    const t=window.downloadRig={rows:[],files:[],calls:[]};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='purchase_list')return {purchases:t.rows};
      if(cmd==='wallet_balance')return {verdict:'verified',balance_verified:true,atomic:100000000,usdm:1,final_atomic:100000000,
        pending_atomic:0,pending_usdm:0,settling_atomic:0,settling_usdm:0,pending_change_atomic:0,pending_change_usdm:0,confirming_atomic:0};
      if(cmd==='sale_read')return {amount_atomic:80000001,amount_usdm:80000001/1e8,mode:'download',
        funding:{mode:'download',amount_atomic:80000001,deposit_atomic:0,parts:2,funding_fee_atomic:'200000',
          funding_total_atomic:'80200001',refund_atomic:'79800001'},
        status:'open',title:'Report',merchant:'Shop',sentence:'Synthetic file'};
      if(cmd==='sale_buy')return t.purchase;
      if(cmd==='sale_groups')return t.groups;
      if(cmd==='sale_downloads'){
        if(t.unreadable)throw Error('no answer');
        return {downloads:t.files};
      }
      if(cmd==='sale_download'||cmd==='sale_download_saved'){
        t.calls.push([cmd,args.id]);
        if(t.hold)await new Promise(resolve=>t.resume=resolve);
        if(t.result)t.files=t.result;
        if(t.lost)throw Error('response lost');
        return t.answer;
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const results=await page.evaluate(async()=>{
    const t=window.downloadRig,checks=[],check=(name,ok)=>checks.push([name,!!ok]);
    const id='a'.repeat(32),other='b'.repeat(32);
    const el=id=>document.getElementById(id),box=el('goodsPurchases'),seller=el('goodsSales');
    const news=()=>el('goodsDownloadNews')?.textContent||'';
    const purchase={id,mode:'download',deposit_atomic:0,refund_atomic:'79800001',amount_atomic:80000001,parts:2,waiting_for_seller:true,funding_fee_atomic:'200000',
      funding_total_atomic:'80200001'};
    for(const patch of [{},{funding_fee_atomic:'100000'},{funding_total_atomic:'80200000'},{parts:1}]){
      t.purchase={...purchase,...patch};
      await goodsReviewLink('monerousd:sale?synthetic');
      check('review before download',el('goodsOfferSentence').textContent.includes('$0.80200001'));
      await goodsPayLink();
      const status=el('goodsLinkStatus').textContent;
      check('order amounts '+(Object.keys(patch)[0]||'match'), Object.keys(patch).length ? /uncertain/i.test(status) :
        status.includes('$0.80200001')&&status.includes('$0.002')&&/pending/i.test(status));
    }
    const ready={id,name:'report.pdf',bytes:1234,title:'Report',saved:null};
    const saved={...ready,saved:'/Downloads/report.pdf'};
    const order={role:'seller',kind:'key',title:'Report',id,amount_atomic:'9007199254740993',amount:9007199254740992,
      refund_fee_atomic:'100000',claim_fee_atomic:'100000',funding_fee_atomic:'100000',locked:true,state:'locked',
      deadline_passed:false,deadline_ms:1800000000000,shop_linked:false,clock_refund:false};
    const show=async(files=[ready],rows=[])=>{
      resetWalletSessionState();
      Object.assign(t,{files,rows,calls:[],hold:false,answer:{saved:saved.saved},unreadable:false,lost:false,result:null,
        groups:Object.fromEntries(rows.map(r=>[r.id,id]))});
      await renderPurchases();
      if(rows.some(r=>r.role==='seller'))await renderSales();
    };
    const tick=()=>new Promise(r=>setTimeout(r,0));
    const btn=()=>box.querySelector('.goods-row-acts button');
    const act=async()=>{btn()?.click();await tick();};
    await show([],[order]);
    check('escrow alone never reads paid',!/paid|collected automatically/i.test(seller.textContent)&&/unverified/i.test(seller.textContent));
    check('merchant sees gross, exact net and fee',seller.textContent.includes('$90,071,992.54740993')&&
      seller.textContent.includes('$90,071,992.54640993')&&seller.textContent.includes('$0.001'));
    await show([],[{...order,amount_atomic:'100001'}]);
    check('one atomic unit of merchant proceeds survives rounding',seller.textContent.includes('$0.00000001'));
    await show([],[{...order,locked:false}]);
    check('no proceeds on a missing escrow',!/expected|paid/i.test(seller.textContent));
    const part={...order,role:'buyer',amount_atomic:'50000001',clock_refund:true};
    await show([],[part,{...part,id:other,amount_atomic:'30000000'}]);
    check('two buyer funding fees and total shown together',box.textContent.includes('$0.002')&&box.textContent.includes('$0.80200001'));
    check('no manual delivery confirmation',!btn());
    await show([],[{...part,deadline_passed:true},{...part,id:other,amount_atomic:'30000000',deadline_passed:true}]);
    check('late purchase distinguishes net refund from total debit',box.textContent.includes('$0.79800001')&&box.textContent.includes('$0.80200001'));
    await show();await act();
    check('save acknowledgement without updated row stays open',/unverified/i.test(news())&&!/Download saved/i.test(box.textContent));
    await show();t.result=[saved];t.lost=true;await act();
    check('lost reply recovered from exact saved item',/Download saved/i.test(box.textContent)&&!news()&&t.calls.length===1);
    await show();t.result=[saved];await act();
    check('save has the right id and no final payment claim',t.calls[0]?.join()==='sale_download,'+id&&/Download saved/i.test(box.textContent)&&!/paid|payment received/i.test(box.textContent));
    await show([saved]);t.answer={ok:true};await act();
    check('acknowledgement cannot dismiss an item still present',/unverified/i.test(news())&&!!btn());
    await show([saved]);t.result=[];t.lost=true;await act();
    check('lost dismissal recovered by readback',!box.textContent&&!news()&&el('heldCard').hidden);
    for(const patch of [{id:other},{bytes:1235},{name:'unrelated.pdf'},{saved:'   '}]){
      await show();t.result=[{...saved,...patch}];await act();
      check('wrong '+Object.keys(patch)[0]+' never confirms this delivery',/unverified/i.test(news()));
      if(!patch.id)check('mismatched file never gets a saved badge',!/Download saved/i.test(box.textContent));
    }
    await show();t.hold=true;const old=btn();await act();await renderPurchases();await act();
    check('in-flight writes cannot be submitted twice on redraw',t.calls.length===1);
    resetWalletSessionState();t.resume?.();await tick();old?.click();await tick();
    check('a stale file cannot cross wallet sessions',!news()&&!box.textContent&&t.calls.length===1);
    await show();t.unreadable=true;await act();
    check('read failure keeps a visible warning',!el('heldCard').hidden&&/unverified/i.test(news()));
    return checks;
  });
  for(const [name,ok] of results)console.log(ok?'PASS':'FAIL',name);
  assert.deepEqual(errors,[]);
  assert.deepEqual(results.filter(([,ok])=>!ok),[]);
} finally {await browser.close();}
