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
  await page.addInitScript(() => {
    const rig = window.shop = {calls:[], amount:125000001, terms:null, parts:2};
    window.__TAURI__ = {core:{invoke:async(cmd,args) => {
      switch(cmd) {
        case 'wallet_balance': return {usdm:(rig.balance??500000000)/1e8,atomic:rig.balance??500000000,final_atomic:rig.balance??500000000,verdict:'verified',
          balance_verified:true,pending_atomic:0,pending_usdm:0,settling_atomic:0,settling_usdm:0,
          confirming_atomic:0,pending_change_atomic:0,pending_change_usdm:0,assets:{}};
        case 'wallet_asset_send_quote': return {asset:'USDM',pieces:rig.parts,atomic:args.atomic,max_fee_atomic:rig.parts*100000};
        case 'sale_read': case 'checkout_offer': {
          const isSale=cmd==='sale_read';
          const offer={mode:isSale?'protected':'pay_now',status:'open',title:args.link.slice(-1),merchant:'seller',charge_id:'01'.repeat(16),
            amount_atomic:rig.amount,amount_usdm:rig.amount/1e8,deadline_ms:0,sentence:'Pay $1.25000001 for item '+args.link.slice(-1)+'.',
            ...rig.terms};
          if (rig.delay) return new Promise((resolve,reject)=>rig.delay.push({ok:()=>resolve(offer),fail:()=>reject(Error('old error'))}));
          return offer;
        }
        case 'checkout_pay': case 'sale_buy': {
          rig.calls.push({cmd,args});
          if (rig.pause) await new Promise(resolve=>{rig.resume=resolve;});
          if (rig.lost) throw Error('missing reply');
          return rig.reply;
        }
        case 'sale_offer': rig.created=args; return {link:'monerousd:sale?A',title:args.title,amount_atomic:125000001};
        case 'purchase_list': return {purchases:rig.rows||[]};
        case 'sale_groups': return {a:'order',b:'order'};
        default: throw Error('offline');
      }
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const results = await page.evaluate(async()=>{
    const cases=[], check=(name,ok)=>cases.push([name,!!ok]);
    const a='monerousd:pay?A', b='monerousd:pay?B', sale='monerousd:sale?C';
    const el=id=>document.getElementById(id), input=el('sendTo'), box=el('goodsOfferBox'), btn=el('btnGoodsPay');
    const read=()=>el('goodsOfferSentence').textContent, status=()=>el('goodsLinkStatus').textContent;
    const clear=()=>{input.value='';input.dispatchEvent(new Event('input'));};
    const tick=()=>new Promise(r=>setTimeout(r,0));
    showScreen('screen-home'); state.view='send';
    check('large input last digit',gUsd(9007199254740482)==='$90,071,992.54740482');
    check('u64 from decimal',gUsd('18446744073709551615')==='$184,467,440,737.09551615');
    check('inexact numeric input refused',!gUsd(9007199254740992).includes('$'));
    shop.rows=['9007199254740992','1'].map((amount,i)=>({role:'buyer',id:i?'b':'a',amount}));
    check('multi-note sum preserves each unit',gUsd((await gList('buyer'))[0].amount)==='$90,071,992.54740993');
    el('mxTitle').value='item';el('mxPrice').value='1.250000001';
    await mxCreate();
    check('fractional atomic price refused',!shop.created);
    delete shop.created;
    el('mxPrice').value='1.25000001';el('mxDeposit').value='0.000000001';
    await mxCreate();
    check('fractional atomic deposit refused',!shop.created);
    delete shop.created;
    el('mxDeposit').value='';el('mxBond').value='-1';
    await mxCreate();
    check('negative bond refused',!shop.created);
    el('mxBond').value='';await mxCreate();
    check('exact sale price',shop.created?.amountUsdm===1.25000001&&el('mxLinkTitle').textContent.includes('$1.25000001'));
    shop.delay=[];
    const first=goodsReviewLink(a), second=goodsReviewLink(b);
    shop.delay[1].ok();await second;shop.delay[0].ok();await first;
    check('newer link wins out-of-order replies',read().includes('item B')&&goods.offer?.link===b);
    input.value=a;input.dispatchEvent(new Event('input'));
    check('another link hides the old review immediately',box.style.display==='none'&&!goods.offer);
    clear();
    const late=goodsReviewLink(b);
    resetWalletSessionState();shop.delay[2].ok();await late;
    check('switch clears review and discards late response',!goods.offer&&!read()&&!status()&&box.style.display==='none'&&
      !el('payPanel').classList.contains('paying-link'));
    shop.delay=null;
    await goodsReviewLink(a);
    check('exact price, two fees and total before Pay',!btn.disabled&&read().includes('$1.25000001')&&
      read().includes('$0.002')&&read().includes('$1.25200001'));
    input.value=b;
    await goodsPayLink();
    check('displayed recipient must match the link',shop.calls.length===0);
    clear();
    for(const patch of [{amount_atomic:0},{amount_usdm:1.25},{amount_atomic:Number.MAX_SAFE_INTEGER+1},{mode:'unknown'},{status:'closed'}]){
      shop.terms=patch;
      await goodsReviewLink(a);
      shop.calls=[];
      await goodsPayLink();
      check('unusable terms '+JSON.stringify(patch),shop.calls.length===0);
      clear();
    }
    shop.terms=null;
    const receipt={paid:true,mode:'pay_now',charge_id:'01'.repeat(16),pieces:2,fee_atomic:200000,amount_atomic:125000001,total_atomic:125200001};
    for(const [name,reply] of [['submitted',receipt],['lost',null],['incomplete',{}],['wrong price',{...receipt,amount_atomic:125000000}],
        ['wrong fee',{...receipt,fee_atomic:100000}],['wrong total',{...receipt,total_atomic:125200000}],
        ['wrong pieces',{...receipt,pieces:1}],['wrong mode',{...receipt,mode:'protected'}]]){
      shop.calls=[];shop.reply=reply;shop.lost=!reply;
      await goodsReviewLink(a);
      await goodsPayLink();await goodsPayLink();
      const text=status();
      const review=shop.calls[0]?.args.review;
      check(name,shop.calls.length===1&&shop.calls[0].args.link===a&&review?.amount_atomic===125000001&&
        review.fee_atomic===200000&&review.pieces===2&&review.charge_id===receipt.charge_id&&
        !/payment is final|nothing was paid/i.test(text)&&!goods.offer&&
        (name==='submitted'?/submitted/i.test(text)&&/pending/i.test(text)&&text.includes('$1.25200001'):
        /do not (resend|pay|repeat)/i.test(text)));
      clear();
    }
    shop.pause=true;shop.calls=[];shop.reply=receipt;
    await goodsReviewLink(a);
    const sending=goodsPayLink();
    await tick();
    const other=goodsPayLink();
    await tick();
    clear();
    await goodsReviewLink(a);
    check('reopening a pending order cannot authorize another attempt',!goods.offer&&btn.disabled);
    input.value='ordinary-recipient';input.dispatchEvent(new Event('input'));
    shop.resume();await Promise.all([sending,other]);
    check('one payment per review and no late draft overwrite',shop.calls.length===1&&input.value==='ordinary-recipient'&&!status());
    shop.pause=false;clear();
    const escrow={mode:'protected',deadline_ms:1800000000000,fee_atomic:'100000',total_atomic:'125100001',
      refund_fee_atomic:'100000',refund_atomic:'124900001',pieces:1};
    const id='a'.repeat(32);
    const held={...escrow,submitted:true,id,amount_atomic:125000001,shop_told:true,funded:{kind:'funded',id}};
    for(const patch of [{fee_atomic:'100001'},{total_atomic:'125100000'},{refund_atomic:'124900000'},
      {refund_fee_atomic:'99999'},{pieces:2},{deadline_ms:0},{fee_atomic:null},{error:'unavailable'}]){
      shop.terms={...escrow,...patch};shop.calls=[];
      await goodsReviewLink(a);await goodsPayLink();
      check('reject changed escrow '+Object.keys(patch)[0],shop.calls.length===0);
      clear();
    }
    shop.terms=escrow;
    for(const [name,patch] of [['submitted',{}],['shop notice missing',{shop_told:false}],
      ['missing receipt',{funded:null}],['wrong order',{funded:{kind:'funded',id:'b'.repeat(32)}}],
      ['wrong fee',{fee_atomic:'99999'}],['wrong total',{total_atomic:'125100002'}],
      ['wrong refund',{refund_atomic:'124900002'}],['wrong deadline',{deadline_ms:1800000000001}],
      ['funding error',{funded:{...held.funded,error:'no'}}],['funding refused',{funded:{...held.funded,ok:false}}],
      ['conflicting paid',{paid:true}],
      ['legacy paid flag',{submitted:false,paid:true}],['conflicting reply',{error:'no response'}]]){
      shop.calls=[];shop.reply={...held,...patch};
      await goodsReviewLink(a);
      const summary=read();
      await goodsPayLink();await goodsPayLink();
      const approval=shop.calls[0]?.args.review;
      if(name==='submitted'){
        check('exact fee, total, refund and round trip cost before escrow',summary.includes('$0.001')&&
          summary.includes('$1.25100001')&&summary.includes('$1.24900001')&&summary.includes('$0.002'));
        check('one full protected review',Object.keys(escrow).every(k=>approval?.[k]===escrow[k]));
      }
      const expected=name==='submitted'||name==='shop notice missing';
      check('escrow '+name, shop.calls.length===1&& (expected ?
        /submitted/i.test(status())&&status().includes('$1.25100001')&&status().includes('$0.001')&&
          /pending/i.test(status())&&(name==='submitted'||/shop notice unconfirmed/i.test(status())) :
        /uncertain/i.test(status())&&/do not pay again/i.test(status())));
      clear();
    }
    const funding={mode:'protected',amount_atomic:125000001,parts:2,deposit_atomic:0,
      funding_fee_atomic:'200000',funding_total_atomic:'125200001',refund_atomic:'124800001'};
    const request={...funding,id,waiting_for_seller:true};
    shop.terms={deposit_atomic:0,funding};
    for(const balance of [125200000,125200001]){
      shop.balance=balance;
      await goodsReviewLink(sale);
      check('exact sale funding boundary '+balance,btn.disabled===(balance<125200001)&&!!goods.offer===(balance===125200001));
      clear();
    }
    delete shop.balance;
    for(const [label,patch] of [['missing',{parts:undefined}],['fee',{funding_fee_atomic:'100000'}],
      ['total',{funding_total_atomic:'125200002'}],['refund',{refund_atomic:'124800000'}],['deposit',{deposit_atomic:1}],
      ['over limit',{parts:17}],['zero',{parts:0}],['fractional',{parts:1.5}],['principal',{amount_atomic:125000002}]]){
      shop.terms={deposit_atomic:0,funding:{...funding,...patch}};
      shop.reply=request;shop.calls=[];
      await goodsReviewLink(sale);await goodsPayLink();
      check('invalid sale quote '+label,!shop.calls.length&&btn.disabled&&!goods.offer);
      clear();
    }
    shop.terms={deposit_atomic:0,funding};
    for(const [label,patch] of [['matching',{}],['new fee',{funding_fee_atomic:'100000'}],
      ['new total',{funding_total_atomic:'125200002'}],['more parts',{parts:3}],
      ['bad id',{id:'purchase-1'}],['missing return',{refund_atomic:undefined}],['conflict',{error:'no'}]]){
      shop.reply={...request,...patch}; shop.calls=[];
      await goodsReviewLink(sale);
      const text=read();
      await goodsPayLink();await goodsPayLink();
      if(label==='matching'){
        check('sale request is pending',/seller/i.test(status())&&!/final|paid/i.test(status())&&/pending/i.test(status()));
        check('split sale shows both fees and net return',text.includes('$0.002')&&text.includes('$1.25200001')&&
          text.includes('$1.24800001')&&text.includes('$0.004'));
        check('sale review crosses native boundary',Object.keys(funding).every(k=>shop.calls[0]?.args.review?.[k]===funding[k]));
      }
      check('sale reply '+label,shop.calls.length===1&&(label==='matching'?status().includes('$1.25200001'):
        /uncertain/i.test(status())&&/do not pay again/i.test(status())));
      clear();
    }
    const recurring={...funding,mode:'subscription',parts:1,funding_fee_atomic:'100000',
      funding_total_atomic:'125100001',refund_atomic:'124900001'};
    shop.terms={mode:'subscription',funding:recurring};
    shop.reply={...recurring,id,waiting_for_seller:true};
    await goodsReviewLink(sale);
    check('subscription per-period fees',/per period/i.test(read())&&read().includes('$1.25100001'));
    await goodsPayLink();
    check('subscription pending',/pending/i.test(status())&&status().includes('$1.25100001'));
    clear();
    const partial={...funding,deposit_atomic:25000000,funding_total_atomic:'100200001',refund_atomic:'99800001'};
    shop.terms={deposit_atomic:25000000,funding:partial};
    shop.reply={...partial,id,waiting_for_seller:true};
    shop.balance=125300000;
    await goodsReviewLink(sale);
    check('deposit cannot cover even its minimum fee',btn.disabled&&!goods.offer);
    clear();delete shop.balance;
    await goodsReviewLink(sale);
    check('deposit separated from escrow',read().includes('$1.00200001')&&read().includes('$0.25')&&
      /separate/i.test(read())&&read().includes('at least $1.25300001'));
    await goodsPayLink();
    check('escrow subtotal with deposit',/escrow/i.test(status())&&status().includes('$1.00200001')&&/separate/i.test(status()));
    clear();
    shop.terms={deposit_atomic:0,funding};
    await goodsReviewLink(sale);
    el('goodsRelay').value='old-collection';
    resetWalletSessionState();
    check('no old terms, relay or share link after lock',!read()&&!el('goodsRelay').value&&!goods.link&&!el('mxLink').value);
    return cases;
  });
  for(const [name,ok] of results)console.log(ok?'PASS':'FAIL',name);
  assert.deepEqual(errors,[]);
  assert.deepEqual(results.filter(([,ok])=>!ok),[]);
} finally { await browser.close(); }
