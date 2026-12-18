// Only synthetic wallet replies. No requests leave the browser.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {satSaleReview,satChipMatches} from './settlement.mjs';



const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(process.argv[2] || path.join(here, '..', 'dist'));
let pw = process.env.UI_PIN_PLAYWRIGHT;
for (let d = here; !pw && d !== path.dirname(d); d = path.dirname(d)) {
  const module = path.join(d, 'monerousd-ide/node_modules/playwright-core');
  if (fs.existsSync(module)) pw = module;
}
assert.ok(pw, 'Set UI_PIN_PLAYWRIGHT or install the IDE dependencies');
const browser = await createRequire(import.meta.url)(pw).chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const origin = 'http://tauri.localhost';
  await page.route('**/*', route => {
    const u = new URL(route.request().url());
    const file = path.resolve(dist, u.pathname === '/' ? 'index.html' : '.' + u.pathname);
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.addInitScript(()=>{
    window.rig={calls:[]};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_balance')return structuredClone(rig.balance);
      if(cmd==='wallet_asset_price')return {usd:50000};
      if(cmd==='wallet_defi_book'){
        const b=structuredClone(rig.book);
        rig.quotes.push(args);
        if(rig.delay)await new Promise(resolve=>rig.resume=resolve);
        return b;
      }
      if(cmd==='wallet_sell_sat'){
        rig.calls.push(args);
        if(rig.lost)throw Error('offline');
        if(rig.flip)resetWalletSessionState();
        return structuredClone(rig.reply);
      }
      throw Error('offline');
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/');
  const result=await page.evaluate(async()=>{
    showScreen('screen-home');
    const tag='ac'.repeat(24), target='synthetic-destination-1000000000000000000000000000001';
    const el=id=>document.getElementById(id), amt=el('satAmount'), dest=el('satPayout'), status=el('satRows');
    const huge='9007199254740993', shown='90071992.54740993', rows=[], samples=[];
    const check=(name,ok)=>rows.push([name,!!ok]), flush=()=>new Promise(resolve=>setTimeout(resolve,0));
    function estimate(amount) {
      const x=BigInt(amount), fee=(x*131n+65535n)/65536n;
      return {sat_atomic:amount,fee_atomic:String(fee),net_atomic:String(x-fee),coin_atomic:String(x-fee),
        price_num:'1',price_den:'1'};
    }
    function setup(){
      state.satSide='sell';state.satCoin='BTC';window.__ASSET_SYMBOLS={[tag]:'SAT'};
      rig.balance={verdict:'verified',balance_verified:true,usdm:0,whole_notes_atomic:{[tag]:[huge,'100000000']}};
      rig.quotes=[];
      rig.book={open:true,coin:'BTC',coin_decimals:8,sat_held_atomic:'9007199354740993',quote_coin:0.001,sell:estimate(huge)};
      rig.reply={placed:true,coin:'BTC',amount_atomic:huge,payout_to:target};
      rig.calls=[];rig.flip=false;rig.lost=false;amt.value=shown;dest.value=target;status.textContent='';
    }
    setup();await satWholeNotes();
    const chip=el('satWholeNotes').querySelector('button');
    check('whole amount',chip?.textContent===shown+' SAT'&&chip.dataset.satAtomic===huge);
    chip?.click();await flush();
    check('chip selects exact amount',amt.value===shown&&chip.classList.contains('chip-primary'));
    amt.value='90071992.54740992';satMarkWhole();
    check('adjacent amount is different',!chip?.classList.contains('chip-primary'));
    for(const mode of ['subunit','overflow','degraded','wrong book','short','unverified','unsafe note','cancel','edit','dest','network','wallet','late','double',
      'missing','fee','wrong fee','missing fee','wrong amount','wrong coin','wrong address','error','lost','bad phase','pending','own','split','success']){
      setup();
      if(mode==='subunit')amt.value='1.000000001';
      if(mode==='overflow')amt.value='184467440737.09551616';
      if(mode==='degraded')rig.balance.verdict='degraded';
      if(mode==='wrong book')rig.book.coin='ETH';
      if(mode==='short')rig.book.sat_held_atomic='9007199254740992';
      if(mode==='unverified')rig.balance.balance_verified=false;
      if(mode==='unsafe note')rig.balance.whole_notes_atomic[tag]=[Number(huge)];
      if(mode==='missing')rig.reply={};
      if(mode==='fee')rig.reply={...rig.reply,placed:false,preparing:true};
      if(mode==='wrong amount')rig.reply.amount_atomic='9007199254740992';
      if(mode==='wrong coin')rig.reply.coin='ETH';
      if(mode==='wrong address')rig.reply.payout_to=target+'x';
      if(mode==='error')rig.reply.ok=false;
      if(mode==='lost')rig.lost=true;
      if(mode==='late')rig.flip=true;
      if(mode==='bad phase')rig.reply.preparing=true;
      if(mode==='pending')rig.reply={...rig.reply,placed:false,preparing:true,waiting:'moment'};
      if(mode==='own')dest.value=rig.reply.payout_to='';
      if(mode==='split'){amt.value='90071992.54740992';rig.reply.amount_atomic='9007199254740992';rig.book.sell=estimate(rig.reply.amount_atomic);}
      rig.reply.fee_if_filled_atomic=rig.book.sell.fee_atomic;
      if(mode==='wrong fee')rig.reply.fee_if_filled_atomic='1';
      if(mode==='missing fee')delete rig.reply.fee_if_filled_atomic;
      const job=doSatGo(),second=mode==='double'?doSatGo():null;
      await flush();
      const dialogs=[...document.querySelectorAll('.confirm-dialog')],review=dialogs[0]?.innerText||'';
      if(mode==='success')check('exact visible order and full address',review.includes(shown+' SAT')&&review.includes(target)&&review.includes('whole note'));
      if(mode==='split')check('change instead of whole note',!review.includes('whole note')&&review.includes('rest comes back'));
      if(mode==='own')check('own vault',review.includes('under your own'));
      if(mode==='edit')amt.value='1';
      if(mode==='dest')dest.value=target+'x';
      if(mode==='wallet')resetWalletSessionState();
      if(mode==='network')state.satCoin='ETH';
      for(const dialog of dialogs)dialog.querySelector('[data-confirm="'+(mode==='cancel'?'no':'yes')+'"]').click();
      await Promise.all([job,second]);stopSatPoll();
      const message=status.textContent;
      if(mode==='success'){
        check('quote in exact SAT',rig.quotes.length===1&&rig.quotes[0].quoteSat===shown);
        check('approved pool fee',rig.calls[0]?.poolFeeAtomic===rig.book.sell.fee_atomic);
      }
      if (['success','own','pending','split'].includes(mode))samples.push({review,to:dest.value,amount:amt.value,
        records:rig.calls.map(request=>({request,reply:rig.reply}))});
      if(['subunit','overflow','degraded','wrong book','short','unverified','unsafe note'].includes(mode))check(mode,!dialogs.length&&!rig.calls.length);
      else if(['cancel','edit','dest','wallet','network'].includes(mode))check(mode,dialogs.length===1&&!rig.calls.length);
      else if(mode==='late')check(mode,rig.calls.length===1&&!message);
      else if(['own','success','split','double','pending'].includes(mode))check(mode,dialogs.length===1&&rig.calls.length===1&&
        rig.calls[0].sat===amt.value&&rig.calls[0].oneNote===true&&rig.calls[0].payoutTo===dest.value&&
        (mode==='pending'?/sell waits/.test(message):/Sell sent/.test(message)&&/pending/i.test(message)));
      else check(mode,rig.calls.length===1&&/unconfirmed/i.test(message)&&!/Sell sent/.test(message));
    }
    for(const [coin,decimals,paid] of [['BTC',8,'0.00000001'],['XMR',12,'0.000000000001'],['ETH',18,'0.000000000000000001']]){
      setup();
      state.satCoin=coin;
      amt.value='0.00000002';
      Object.assign(rig.book,{coin,coin_decimals:decimals,sell:estimate('2'),quote_coin:1/10**decimals});
      await satRecompute();
      const shown=el('satReceive').textContent;
      check(coin+' preview',shown.includes(paid+' '+coin)&&shown.includes('0.00000001 SAT'));
      const opening=doSatGo();await flush();
      const dialog=document.querySelector('.confirm-dialog'), text=dialog?.innerText||'';
      check(coin+' payout at native precision',text.includes(paid+' '+coin)&&text.includes('0.00000001 SAT')&&
        text.includes('Included pool fee')&&text.includes('no USDm fee'));
      dialog?.querySelector('[data-confirm="no"]').click();await opening;
    }
    for(const patch of [{sat_atomic:'9007199254740992'},{price_den:'0'},{fee_atomic:'0'},{net_atomic:'4'},
        {coin_atomic:'1'},{coin_atomic:1},{price_num:'-1'},{coin_atomic:'0'}]){
      setup();
      Object.assign(rig.book.sell,patch);
      const action=doSatGo();await flush();
      const dialog=document.querySelector('.confirm-dialog');
      dialog?.querySelector('[data-confirm="no"]').click();await action;
      check('malformed estimate '+JSON.stringify(patch),!dialog&&!rig.calls.length);
    }
    setup();
    rig.delay=true;
    const late=satRecompute();await flush();
    amt.value='';await satRecompute();const empty=el('satReceive').textContent;
    rig.resume();await late;
    check('obsolete estimate cannot replace cleared input',el('satReceive').textContent===empty);
    return {checks:rows.length,failed:rows.filter(x=>!x[1]).map(x=>x[0]),samples};
  });
  console.log(result.checks,result.failed);
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.failed,[]);
  assert.equal(satChipMatches('9007199254740993','90071992.54740993'),true);
  assert.equal(satChipMatches('9007199254740993','90071992.54740992'),false);
  for(const {review,to,amount,records} of result.samples) {
    assert.ok(satSaleReview(amount,to,review,records),review);
    assert.equal(satSaleReview(amount,to,review.replace(' SAT if filled',' SAT waived'),records),false);
    for(const [side,key] of [['request','poolFeeAtomic'],['reply','fee_if_filled_atomic']]){
      const changed=structuredClone(records);
      changed[0][side][key]='0';
      assert.equal(satSaleReview(amount,to,review,changed),false);
    }
    assert.equal(satSaleReview(amount,to+'x',review,records),false);
    assert.equal(satSaleReview(amount,to,review,records.concat(records)),false);
    records[0].reply.amount_atomic='1';
    assert.equal(satSaleReview(amount,to,review,records),false);
  }
  console.log('Matched four sale reviews and rejected adjacent units, wrong destinations and duplicate replies.');
}finally{await browser.close();}
