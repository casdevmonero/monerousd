// Local synthetic plan reviews through the shipped Sell screen and app provider.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here=path.dirname(fileURLToPath(import.meta.url));
const dist=path.resolve(here,'../dist');
let pw=process.env.UI_PIN_PLAYWRIGHT;
for(let d=here; !pw && d!==path.dirname(d); d=path.dirname(d)){
  const p=path.join(d,'monerousd-ide/node_modules/playwright-core');
  if(fs.existsSync(p))pw=p;
}
const browser=await createRequire(import.meta.url)(pw).chromium.launch({headless:true});
try{
  const page=await browser.newPage({viewport:{width:390,height:844}});
  const origin='http://tauri.localhost',errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>{
    const u=new URL(route.request().url()),file=path.resolve(dist,'.'+u.pathname);
    if(u.origin!==origin || !file.startsWith(dist+path.sep) || !fs.existsSync(file))return route.abort();
    return route.fulfill({path:file});
  });
  await page.addInitScript(()=>{
    window.rig={calls:[],quotes:[],bad:{}};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_auto_opsec')return {on:true};
      if(cmd==='wallet_asset_price')return {usd:40000};
      if(cmd==='wallet_cash_out_quote'){
        rig.quotes.push(args);
        const xmr=args.asset==='XMR';
        return {review_id:'b'.repeat(64),usdm_requested:args.usdmAmount,asset:args.asset,fast:args.fast,
          network_fee_usdm:0.002,app_fee_atomic:'1000200',remainder_usdm:0.00000001,
          parts_total:1,pieces:[{burn_atomic:1000000000,piece_atomic:xmr?12345678901:25000,payout_to:args.payoutTo}],
          price:xmr?'81000000':'40000',scale:xmr?1000000000:1,
          bitcoin_fee_known:true,bitcoin_fee_sats:xmr?0:100,bitcoin_fee_sats_per_piece:xmr?0:100,...rig.bad};
      }
      if(cmd==='wallet_cash_out'){
        rig.calls.push(args);
        return {review_id:rig.changed?'d'.repeat(64):args.reviewId,plan_id:'synthetic',
          asset:args.asset,fast:args.fast,usdm_requested:args.usdmAmount,parts_total:1,parts_sent:1,
          parts_pending:0,pieces:[{status:'staged',burn_atomic:1000000000,payout_to:args.payoutTo,
            piece_atomic:args.asset==='BTC'?25000:12345678901,...rig.piece}],
          price:args.asset==='BTC'?'40000':'81000000',scale:args.asset==='BTC'?1:1000000000,
          network_fee_usdm:0.002,remainder_usdm:0.00000001,bitcoin_fee_known:true,
          bitcoin_fee_sats:args.asset==='BTC'?100:0,bitcoin_fee_sats_per_piece:args.asset==='BTC'?100:0,
          app_fee_usdm:0.010002,...rig.reply};
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const result=await page.evaluate(async()=>{
    BRIDGE_COINS=[{sym:'BTC',name:'Bitcoin',decimals:8,usdm:true,usdm_cashout:true,usdm_destination:'vault',deposit_opsec:'entry_mix'},
        {sym:'XMR',name:'Monero',decimals:12,usdm:true,usdm_cashout:true,usdm_destination:'subaddress',deposit_opsec:'own_chain_shielded'}];
    state.buyMode='sell';state.autoOpsec=true;state.sellDest='vault';state.view='buy';
    const problems=[];
    let checks=0;
    const check=(yes,name)=>{checks++;if(!yes)problems.push(name);};
    for(const provider of [false,true]){
      const badReplies=['wrong plan','changed address','changed units','changed burn','changed fee','changed remainder','wrong count','unstaged','missing piece'];
      for(const mode of ['BTC','XMR','decline','missing','invalid','wallet fee','network','stale','address','fraction',...badReplies]){
        const name=(provider?'app ':'Sell ')+mode;
        const coin=mode==='XMR'?'XMR':'BTC',amount=mode==='fraction'?'10.002000011':'10.00200001';
        state.sellAsset=coin;state.autoOpsec=true;state.sellDest='outside';
        const field=document.getElementById('sellAmount');
        field.value=amount;
        document.getElementById('sellPayoutAddr').value='local-destination';
        document.getElementById('btnSellUsdm').disabled=false;
        rig.calls=[];rig.quotes=[];rig.bad={};rig.changed=mode==='wrong plan';
        rig.reply={};rig.piece={};
        if(mode==='changed address')rig.piece.payout_to='other';
        if(mode==='changed units')rig.piece.piece_atomic=24999;
        if(mode==='changed burn')rig.piece.burn_atomic=999999999;
        if(mode==='changed fee')rig.reply.bitcoin_fee_sats=101;
        if(mode==='changed remainder')rig.reply.remainder_usdm=0;
        if(mode==='wrong count')rig.reply.parts_sent=2;
        if(mode==='unstaged')rig.piece.status='pending';
        if(mode==='missing piece')rig.reply.pieces=[];
        if(mode==='missing')rig.bad.review_id=null;
        if(mode==='invalid')rig.bad.review_id='0'.repeat(64);
        if(mode==='wallet fee')rig.bad.app_fee_atomic='1000201';
        if(mode==='network'){rig.bad.network_fee_usdm=0.001;rig.bad.remainder_usdm=0.00100001;}
        if(mode==='address')rig.bad.pieces=[{burn_atomic:1000000000,piece_atomic:25000,payout_to:'other'}];
        const action=(provider?_nativeSwapCall('nativeSwap',{from:'USDm',to:coin,usd:amount,payoutTo:'local-destination'}):doCashOut()).catch(()=>null);
        for(let i=0;i<50&&!document.querySelector('.confirm-dialog');i++)await Promise.resolve();
        const dialog=document.querySelector('.confirm-dialog'),text=dialog?.innerText||'';
        const shown=['BTC','XMR','decline','stale',...badReplies].includes(mode);
        check(Boolean(dialog)===shown,name+' review');
        if(shown){
          check(text.includes('$0.010002') && text.includes('$0.002') && text.includes('$0.00000001'),name+' exact fee and remainder');
          check(text.includes(coin==='BTC'?'0.000249 BTC':'0.012345678901 XMR'),name+' payout');
          check(rig.quotes.length===1,name+' one native plan');
          const bounds=dialog?.querySelector('[data-confirm=yes]')?.getBoundingClientRect();
          check(bounds&&bounds.top>=0&&bounds.bottom<=innerHeight,name+' visible action');
        }
        if(mode==='stale')state.autoOpsec=false;
        dialog?.querySelector(mode==='decline'?'[data-confirm=no]':'[data-confirm=yes]').click();
        const outcome=await action;
        if(['BTC','XMR',...badReplies].includes(mode)){
          const accepted=provider?outcome?.kind==='cashout':document.getElementById('sellRows').innerText.includes('1 of 1 pieces set aside');
          check(accepted===!badReplies.includes(mode),name+' plan reply');
          if(!provider && accepted)check(document.getElementById('sellRows').innerText.includes('Payout unverified'),name+' staging only');
          check(rig.calls.length===1 && rig.calls[0].reviewId==='b'.repeat(64) &&
          rig.calls[0].payoutTo==='local-destination' && rig.calls[0].fast===false,name+' exact handoff');
        }
        else check(!rig.calls.length,name+' no submission');
      }
    }
    const sample={asset:'BTC',price:'40000',scale:1,parts_total:1,parts_sent:1,
      pieces:[{status:'claimed',piece_atomic:25000}]};
    const shownPlan=cashOutPlanHtml(sample);
    for(const status of ['staged','claimed','redeemed']){
      const view=cashOutPlanHtml({...sample,pieces:[{...sample.pieces[0],status}]});
      check(view.includes('1 of 1 parts set aside')&&view.includes('Payout unverified'),status+' is not payout');
    }
    check(shownPlan.includes('Payout unverified')&&!shownPlan.includes('burned and paid')&&shownPlan.includes('$10'), 'gross estimate at own price and unverified payout');
    sample.pieces[0].status='pending';
    check(cashOutPlanHtml(sample).includes('0 of 1 parts set aside'),'progress follows actual pieces');
    const target=document.getElementById('cashOutPlans');
    let finish;
    window.__TAURI__.core.invoke=async cmd=>cmd==='wallet_cash_out_progress'?new Promise(resolve=>{finish=resolve;}):{usd:810};
    const read=renderCashOutPlans();
    for(let i=0;i<50&&!finish;i++)await Promise.resolve();
    _paymentRevision++;
    target.textContent='new wallet';
    finish({plans:[sample]});
    await read;
    check(target.textContent==='new wallet','ignore plans after wallet switch');
    return {problems,checks};
  });
  console.log(result);assert.deepEqual(errors,[]);assert.deepEqual(result.problems,[]);
} finally{await browser.close();}
