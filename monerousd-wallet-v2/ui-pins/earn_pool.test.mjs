// Real confirmation page, synthetic pool reads and a local command log.
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {confirmationView} from './settlement.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)), dist=path.resolve(here,'../dist');
let pkg=process.env.UI_PIN_PLAYWRIGHT;
for(let dir=here; !pkg && dir!==path.dirname(dir);dir=path.dirname(dir)){
  const candidate=path.join(dir,'monerousd-ide/node_modules/playwright-core');
  if(fs.existsSync(candidate)) pkg=candidate;
}
const {chromium}=createRequire(import.meta.url)(pkg || 'playwright-core');
const browser=await chromium.launch({headless:true});
try {
  const page=await browser.newPage(), origin='http://tauri.localhost', errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.setDefaultTimeout(1500);
  await page.route('**/*',route=>{
    const u=new URL(route.request().url()), file=path.join(dist,decodeURIComponent(u.pathname));
    if(u.origin!==origin || !file.startsWith(dist+path.sep) || !fs.existsSync(file))return route.abort();
    return route.fulfill({path:file});
  });
  await page.addInitScript(()=>{
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      const pool=window.pool;
      if(cmd==='dapp_provider_ion_pools')return {pools:[pool]};
      if(cmd==='dapp_provider_ion_pool')return {status:'OK',ready:true,found:true,pool:pool.current||pool,
        order_cost:{network_atomic:'100000',creator_atomic:'1'}};
      if(cmd==='dapp_provider_ion_position' && args.addToken!=null){
        const parts=pool.parts || 1;
        return {add_quote:{token:args.token,token_atomic:args.addToken,usdm_atomic:args.addUsdm,
          parts,fee_atomic:String(parts*100000),...pool.patch}};
      }
      if(cmd==='dapp_provider_ion_position')return {shares:pool.shares,
        share_quote:{token:pool.token,unit:0,shares:pool.shares,parts:2,fee_atomic:'200000',
          removal:{reserves:args.removalPool,token_atomic:pool.token_atomic,usdm_atomic:pool.usdm_atomic}}};
      if(!['dapp_provider_ion_order','dapp_provider_ion_remove'].includes(cmd))throw Error('offline');
      window.sent.push({cmd,args});
      if(window.reply==='lost')throw Error('missing reply');
      return window.reply;
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const token='ab'.repeat(32), id='cd'.repeat(32), other='ef'.repeat(32);
  const pool={token,symbol:'ALP',kind:'pool',price_e12:1000000000000,token_atomic:'100000000',
    usdm_atomic:'100000000',shares:'100000000',locked_shares:'0',fee:{pool_bps:20},lock:{now_unit:100}};
  const single={accepted:true,order_id:id}, group={status:'OK',parts_sent:2,orders:[single,{...single,order_id:other}]};
  const removal={accepted:true,complete:true,left_shares:'0',orders:[id,other]};
  const issues=[];
  let cases=0;
  async function check(name,reply,expected,{amount='1',change={},remove=false,cancel=false,x,y}={}){
    // A refresh scheduled by an earlier page must not replace a later case's input.
    if(cases && cases%4===0) await page.reload();
    cases++;
    await page.evaluate(async({pool,reply})=>{
      Object.assign(window,{pool,reply,sent:[]});
      // Expose the real card without navigating the rest of wallet setup.
      const box=document.getElementById('lpTokenPools');
      document.body.appendChild(box);
      await renderTokenPools();
    },{pool:{...pool,...change},reply});
    const row=page.locator('#lpTokenPools .lp-row');
    if(remove)await row.locator('[data-remove]').evaluate(b=>b.click());
    else {
      await row.locator('[data-add]').evaluate(b=>b.click());
      await row.locator('input').evaluate((i,value)=>{i.value=value;i.dispatchEvent(new Event('input'));},amount);
      await row.locator('.lp-form button').evaluate(b=>b.click());
    }
    await page.waitForFunction(()=>document.querySelector('.confirm-dialog') ||
      /^(?!Opening).+/.test(document.querySelector('#lpTokenPools .send-status')?.textContent || ''));
    const dialog=page.locator('.confirm-dialog');
    const sheet=await dialog.count()?await dialog.evaluate(confirmationView):null;
    assert.equal(await page.evaluate(()=>sent.length),0);
    if(sheet)await dialog.locator('[data-confirm="'+(cancel||!expected?'no':'yes')+'"]').evaluate(b=>b.click());
    await page.waitForFunction(()=>!document.querySelector('#lpTokenPools .send-status')?.textContent.startsWith('Opening'));
    const sent=await page.evaluate(()=>window.sent);
    const status=await row.locator('.send-status').last().textContent();
    try {
      assert.equal(!!sheet,!!expected);
      assert.equal(sent.length,expected&&!cancel?1:0);
      if(!expected){assert.ok(status);return;}
      assert.ok(sheet.unique && sheet.warned);
      if(remove)assert.equal(sheet.rows.at(-2).detail,'Maximum USDm debit $0.00200002');
      else assert.equal(sheet.rows.some(r=>r.label==='Creator payment'),false);
      if(!remove){
        const parts=change.parts || 1;
        assert.match(sheet.rows.at(-1).label,/maximum network fee/i);
        assert.equal(sheet.rows.at(-1).value,'$0.00'+parts);
        if(amount==='1') assert.equal(sheet.rows.at(-2).value,'$1.00'+parts);
        if(y==='9007199254740993') assert.equal(sheet.rows.at(-2).value,'$90,071,992.54840993');
        assert.match(sheet.rows.at(-1).detail,new RegExp(parts+' orders? at \\$0\\.001'));
        if(!cancel)assert.equal(sent[0].args.parts,parts);
        if(x){
          assert.equal(sheet.rows[0].detail,amount+' USDm');
          assert.equal(sheet.rows[1].detail,x+' ALP');
          assert.equal(sent[0].args.x,String(BigInt(x.replace('.',''))));
          assert.equal(sent[0].args.y,y);
        }
      }
      assert.match(status,expected);
      if(remove && name==='removal')
        assert.ok(status.includes('network fee $0.002 · creator payment $0.00000002'));
      if(remove && name==='partial removal')
        assert.ok(status.includes('network fee $0.001 · creator payment $0.00000001'));
      if(!remove)assert.doesNotMatch(status,/creator payment/i);
      assert.doesNotMatch(status,/✓|next block|not sent|settled/i);
      assert.equal(await row.locator('.send-status.ok').count(),0);
    }catch(e){issues.push(name);console.log('FAIL',name,e.message.split('\n')[0]);}
  }
  const pending=/confirmation pending/i, uncertain=/uncertain/i, partial=/partial/i;
  await check('above safe integer',single,pending,{amount:'90071992.54740993',x:'90071992.54740993',y:'9007199254740993'});
  await check('ratio from exact reserves',single,pending,{amount:'0.00000003',x:'0.00000005',y:'3',
    change:{token_atomic:'3',usdm_atomic:'2',price_e12:666666666666}});
  await check('overprecision',single,null,{amount:'0.000000009'});
  await check('overflow',single,null,{amount:'184467440737.09551616'});
  await check('below token quantum',single,null,{amount:'0.00000001',change:{token_atomic:'1',usdm_atomic:'3'}});
  await check('malformed reserves',single,null,{change:{token_atomic:null}});
  await check('price changed',single,null,{change:{current:{...pool,token_atomic:'200000000'}}});
  await check('two fees',group,/\$0\.002.*confirmation pending/i,{change:{parts:2}});
  await check('partial addition',{...group,status:'PARTIAL',left_token_atomic:'1',left_usdm_atomic:'2'},partial,{change:{parts:3}});
  await check('unapproved count',group,uncertain);
  await check('interrupted addition',{...group,status:'UNCERTAIN'},uncertain,{change:{parts:3}});
  await check('amount plus fee would overflow',single,null,{amount:'184467440737.09551615'});
  await check('missing order',single,uncertain,{change:{parts:2}});
  for (const patch of [{fee_atomic:'100001'},{token:other},{usdm_atomic:'100000001'},{token_atomic:'1'},{parts:0}])
    await check('inconsistent quote '+Object.keys(patch)[0],single,null,{change:{patch}});
  await check('duplicate',{...group,orders:[single,single]},uncertain);
  await check('wrong count',{...group,parts_sent:1},uncertain);
  await check('contradictory',{...single,error:'unavailable'},uncertain);
  await check('missing receipt',null,uncertain);
  await check('lost reply','lost',uncertain);
  await check('zero id',{...single,order_id:'0'.repeat(64)},uncertain);
  await check('cancel',single,/^$/,{cancel:true});
  await check('removal',removal,pending,{remove:true});
  await check('partial removal',{...removal,orders:[id],complete:false,left_shares:'1'},partial,{remove:true});
  await check('mismatched remainder',{...removal,left_shares:'1'},uncertain,{remove:true});
  await check('missing removal id',{...removal,orders:['']},uncertain,{remove:true});
  await check('fewer receipts than approved',{...removal,orders:[id]},uncertain,{remove:true});
  await check('ambiguous single',{...single,left_usdm_atomic:'1'},uncertain);
  assert.deepEqual(errors,[]);
  console.log(cases+' Earn pool browser checks, failures '+JSON.stringify(issues));
  assert.deepEqual(issues,[]);
}finally{await browser.close();}
