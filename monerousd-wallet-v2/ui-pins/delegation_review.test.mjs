import { delegationPublication, delegationReview } from './settlement.mjs';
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
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  await page.addInitScript(() => {
    window.funds = {balance_verified:true,verdict:'verified',spendable_sat_atomic:'300000005',
      max_delegate_sat_atomic:'190000003'};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_balance')return structuredClone(window.funds);
      if(cmd==='wallet_delegations'){
        if(window.slowList)return new Promise(resolve=>{window.returnList=resolve;});
        if(!window.preview)throw Error('unavailable');
        return {delegations:structuredClone(window.preview),schedule:structuredClone(window.schedule),...window.listFlags};
      }
      if(!['wallet_delegate_sat','wallet_undelegate_sat'].includes(cmd))throw new Error('offline');
      window.calls.push({cmd,request:args,reply:window.reply});
      if(window.slowSubmit)return new Promise(resolve=>{window.returnSubmit=resolve;});
      if(!window.reply)throw new Error('no response');
      return window.reply;
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const cases=await page.evaluate(async()=>{
    const out=[];
    for(const mode of ['apply','rejected','lost','different validator','amount drift','fee','duplicate','change','cancel','subunit',
      'withdraw','withdraw empty','withdraw incomplete','withdraw fee','withdraw duplicate','withdraw cancel',
      'withdraw wrong seat','withdraw shifted','withdraw reordered','withdraw wallet change',
      'withdraw missing yield','withdraw numeric yield','withdraw fractional yield','withdraw overflow yield',
      'withdraw mismatched yield','withdraw mismatched amount','withdraw charged','withdraw denied','withdraw large yield',
      'withdraw preview no clock','withdraw preview zero tick','withdraw preview too soon','withdraw preview stale',
      'withdraw preview unsafe tick','withdraw receipt later','withdraw receipt earlier','withdraw rewind','withdraw queued',
      'withdraw preview missing','withdraw preview none','withdraw preview overflow','withdraw preview fractional',
      'wrong balance verdict','lost balance','largest short','largest wrong type','largest too big','largest missing',
      'stale funds','wallet opening','contradictory','withdraw contradictory','withdraw row error']){
      const back=mode.startsWith('withdraw'), vid='ab'.repeat(32);
      const input=document.getElementById('delegateAmount'),validator=document.getElementById('delegateValidator');
      const status=document.getElementById('delegateStatus');
      input.value=mode==='subunit'?'0.000000001':'1.00000001';
      validator.value=vid;
      const item={verdict:'PUBLISHED',validator:vid,sat_atomic:'100000001',fee_atomic:'0',yield_atomic:'1'};
      window.funds = {balance_verified:true,verdict:'verified',spendable_sat_atomic:'300000005',max_delegate_sat_atomic:'190000003'};
      if(mode==='wrong balance verdict')funds.verdict='degraded';
      if(mode==='lost balance')funds.balance_verified=false;
      if(mode==='largest short')funds.max_delegate_sat_atomic='100000000';
      if(mode==='largest wrong type')funds.max_delegate_sat_atomic=190000003;
      if(mode==='largest too big')funds.max_delegate_sat_atomic='300000006';
      if(mode==='largest missing')delete funds.max_delegate_sat_atomic;
      const other='cd'.repeat(32);
      window.schedule={tip_tick:99,window_ticks:420,tick_ms:1000,matures_at_tick:820};
      window.listFlags={};
      if(mode==='withdraw preview no clock')window.schedule=null;
      if(mode==='withdraw preview zero tick')window.schedule.tick_ms=0;
      if(mode==='withdraw preview too soon')window.schedule.matures_at_tick=518;
      if(mode==='withdraw preview stale')window.listFlags={ok:false};
      if(mode==='withdraw preview unsafe tick')window.schedule.tip_tick=Number.MAX_SAFE_INTEGER+1;
      window.preview=[{state:'delegated',validator:vid,sat_atomic:'100000001'},
        {state:'unbonding',sat_atomic:'400000000'}, {state:'releasing',sat_atomic:'500000000'},
        {state:'delegated',validator:other,sat_atomic:'20000000'}];
      if(mode==='withdraw preview missing')window.preview=null;
      if(mode==='withdraw preview none')window.preview=[];
      if(mode==='withdraw preview overflow')window.preview[0].sat_atomic='18446744073709551615';
      if(mode==='withdraw preview fractional')window.preview[0].sat_atomic='0.001';
      window.calls=[];
      window.reply=back?{undelegated:[item,{...item,validator:other,sat_atomic:'20000000',yield_atomic:'2'}],requested:2,tip_tick:100,matures_at_tick:820}:item;
      if(mode==='withdraw missing yield')delete item.yield_atomic;
      if(mode==='withdraw numeric yield')item.yield_atomic=1;
      if(mode==='withdraw fractional yield')item.yield_atomic='0.00000001';
      if(mode==='withdraw overflow yield')item.yield_atomic='18446744073709551615';
      if(mode==='withdraw mismatched yield')window.reply.yield_atomic='4';
      if(mode==='withdraw mismatched amount')window.reply.sat_atomic='120000000';
      if(mode==='withdraw charged')window.reply.fee_atomic='1';
      if(mode==='withdraw denied')window.reply.verdict='REJECTED';
      if(mode==='withdraw large yield') {
        item.yield_atomic='9007199254740991';
        Object.assign(window.reply,{fee_atomic:'0',sat_atomic:'120000001',yield_atomic:'9007199254740993'});
      }
      if(mode==='withdraw receipt later')window.reply.matures_at_tick++;
      if(mode==='withdraw receipt earlier')window.reply.matures_at_tick--;
      if(mode==='withdraw rewind')window.reply.tip_tick=98;
      if(mode==='withdraw queued')window.reply.queued=true;
      if(mode==='withdraw wrong seat')item.validator=other;
      if(mode==='withdraw shifted'){item.sat_atomic='100000000';window.reply.undelegated[1].sat_atomic='20000001';}
      if(mode==='withdraw reordered')window.reply.undelegated.reverse();
      if(mode==='rejected')item.verdict='REJECTED';
      if(mode==='contradictory'||mode==='withdraw row error')item.error='refused';
      if(mode==='withdraw contradictory')window.reply.ok=false;
      if(mode==='lost')window.reply=null;
      if(mode==='different validator')item.validator='cd'.repeat(32);
      if(mode==='amount drift')item.sat_atomic='99';
      if(mode.endsWith('fee'))item.fee_atomic='1';
      if(mode==='withdraw empty')window.reply.undelegated=[];
      if(mode==='withdraw incomplete')window.reply.undelegated[1].verdict='REJECTED';
      status.textContent='';
      const action=back?doUndelegate:doDelegate;
      const first=action(),second=mode.endsWith('duplicate')?action():null;
      await new Promise(resolve=>setTimeout(resolve,0));
      const dialogs=[...document.querySelectorAll('.confirm-dialog')],text=dialogs[0]?.innerText||'';
      if(dialogs.length && !document.getElementById(back?'btnDelegate':'btnUndelegate').disabled)
        out.push({mode:'overlapping delegation controls',ok:false});
      if(mode==='change')validator.value='cd'.repeat(32);
      if(mode==='stale funds')renderBondAvail({...funds,spendable_sat_atomic:'300000004'});
      if(mode==='wallet opening')state.openingWallet=true;
      if(mode==='withdraw wallet change')_paymentRevision++;
      for(const dialog of dialogs)dialog.querySelector(mode.endsWith('cancel')?'[data-confirm="no"]':'[data-confirm="yes"]').click();
      await Promise.all([first,second]);
      state.openingWallet=false;
      const msg=status.textContent, records=window.calls;
      const pass=['apply','duplicate','withdraw','withdraw duplicate','withdraw reordered','withdraw large yield'].includes(mode);
      const ok=pass?records.length===1 && dialogs.length===1 && /pending/i.test(msg) && /\$0\.00/.test(text) &&
        (back?msg.includes('1.20000001 SAT')&&text.includes('1.20000001 SAT')&&text.includes('1.00000001 SAT')&&
          text.includes('0.2 SAT')&&text.includes(vid)&&text.includes(other)&&text.includes('21-day')&&
          text.includes('tick 820')&&text.includes('12 minutes 1 second')&&text.includes('tick 99')&&
          msg.includes('Submitted yield '+(mode==='withdraw large yield'?'90071992.54740993':'0.00000003')+' USDm · network fee $0.00.')&&
          msg.includes('tick 820')&&JSON.stringify(records[0].request.schedule)===JSON.stringify(window.schedule)&&
          JSON.stringify(records[0].request.reviewed)===JSON.stringify([[vid,'100000001'],[other,'20000000']])
        :/1\.00000001 SAT/.test(text)&&text.includes(vid)&&records[0].request.vidHex===vid&&
          text.includes('Spendable now: 3.00000005 SAT')&&text.includes('Largest note: 1.90000003 SAT')&&
          text.includes('After settlement: 2.00000004 SAT'))
        :mode.startsWith('largest')||mode.endsWith('balance')||mode==='wrong balance verdict'?
          !records.length&&!dialogs.length&&status.classList.contains('err')
        :mode==='stale funds'||mode==='wallet opening'?dialogs.length===1&&!records.length
        :mode.startsWith('withdraw preview')?!records.length&&!dialogs.length&&status.classList.contains('err')
        :mode==='subunit'||mode==='change'||mode==='withdraw wallet change'||mode.endsWith('cancel')?!records.length
        :records.length===1 && status.classList.contains('err')&&!/^(Un)?[Dd]elegated /.test(msg);
      out.push({mode,ok,msg,text,records});
    }
    return out;
  });
  for(const c of cases)console.log(c.ok?'PASS':'FAIL',c.mode,c.ok?'':c.msg);
  assert.deepEqual(errors,[]);
  assert.ok(!cases.some(c=>c.mode==='overlapping delegation controls'),'only one delegation review at once');
  const vid = 'ab'.repeat(32);
  const funding = {balance_verified:true,verdict:'verified',spendable_sat_atomic:'300000005',max_delegate_sat_atomic:'190000003'};
  const presented=cases.find(c=>c.mode==='apply').text;
  const confirms=(b,t)=>delegationReview(b,'300000005','1.00000001',vid,t);
  assert.ok(confirms(funding,presented),presented);
  for(const field of ['3.00000005','1.90000003','2.00000004','1.00000001','$0.00',vid,'21 days','slash']){
    assert.equal(confirms(funding,presented.replace(field,'other')),false,field);
  }
  for(const change of [{balance_verified:false},{verdict:'degraded'},{ok:false},{max_delegate_sat_atomic:'190000004'},
    {max_delegate_sat_atomic:'100000000'},{spendable_sat_atomic:'300000006'}])
    assert.equal(confirms({...funding,...change},presented),false);
  for(const c of cases.filter(c=>!c.mode.startsWith('withdraw'))){
    assert.equal(delegationPublication(c.records, '1.00000001', vid, false, c.msg), ['apply','duplicate'].includes(c.mode),c.mode);
  }
  const records=structuredClone(cases.find(c=>c.mode==='withdraw').records);
  const receipt = cases.find(c=>c.mode==='withdraw').msg.replace('1.20000001 SAT','1.00000001 SAT')
    .replace('0.00000003 USDm','0.00000001 USDm');
  const check=()=>delegationPublication(records,'1.00000001',vid,true,receipt);
  assert.equal(check(),false);
  records[0].reply.undelegated.pop();
  records[0].reply.requested=1;
  assert.equal(check(),false);
  records[0].request.reviewed=[[vid,'100000001']];
  assert.equal(check(),true);
  assert.equal(delegationPublication(records,'1.00000001',vid,true,receipt.replace('0.00000001 USDm','0 USDm')),false);
  assert.equal(delegationPublication(records,'1.00000001',vid,true,receipt.replace('$0.00','$0.01')),false);
  records[0].reply.undelegated[0].validator='cd'.repeat(32);
  assert.equal(check(),false);
  records[0].reply.undelegated[0].validator=vid;
  for (const patch of [{matures_at_tick:821},{matures_at_tick:819},{tip_tick:98},{queued:true},
      {fee_atomic:'1'},{yield_atomic:'2'},{sat_atomic:'100000000'},{verdict:'REJECTED'}]) {
    const r=structuredClone(records);
    Object.assign(r[0].reply,patch);
    assert.equal(delegationPublication(r,'1.00000001',vid,true,receipt),false);
  }
  records[0].reply.matures_at_tick=100;
  assert.equal(check(),false);
  assert.ok(cases.every(c=>c.ok));
  const boundary = await page.evaluate(async()=>{
    const el=id=>document.getElementById(id);
    const evidence=[];
    for(const [available,limit,amount] of [['9007199254740993','9007199254740992','90071992.54740992'],
        ['1','1','0.00000001'],['9007199254740993','9007199254740992','90071992.54740993']]){
      funds.spendable_sat_atomic=available;
      funds.max_delegate_sat_atomic=limit;
      el('delegateAmount').value=amount;
      el('delegateValidator').value='ab'.repeat(32);
      window.calls=[];
      const action=doDelegate();
      await new Promise(resolve=>setTimeout(resolve,0));
      const dialog=document.querySelector('.confirm-dialog');
      const text=dialog?.innerText||'';
      if(dialog)dialog.querySelector('[data-confirm="no"]').click();
      await action;
      evidence.push({text,status:el('delegateStatus').textContent,presses:calls.length});
    }
    return evidence;
  });
  assert.ok(boundary.every(item=>item.presses===0));
  assert.ok(boundary[0].text.includes('Spendable now: 90071992.54740993 SAT · Largest note: 90071992.54740992 SAT · After settlement: 0.00000001 SAT'));
  assert.ok(boundary[1].text.includes('After settlement: 0 SAT'));
  assert.ok(!boundary[2].text&&boundary[2].status.includes('90071992.54740992 SAT'));
  console.log('PASS single-unit change and exact boundary above safe integer');
  const stale = await page.evaluate(async()=>{
    const el = id=>document.getElementById(id);
    const vid='ab'.repeat(32);
    window.funds={balance_verified:true,verdict:'verified',spendable_sat_atomic:'150000001',max_delegate_sat_atomic:'100000001'};
    window.preview=[{state:'delegated',validator:vid,sat_atomic:'100000001'}];
    await refreshDelegations();
    window.slowList=true;
    const list=refreshDelegations();
    el('delegateAmount').value='1';
    el('delegateValidator').value=vid;
    el('delegateStatus').textContent='old wallet';
    resetWalletSessionState();
    window.slowList=false;
    returnList({delegations:preview});
    await list;
    const afterList=[el('delegateList').textContent,el('delegateStatus').textContent,
      el('delegateAmount').value,el('delegateValidator').value];
    window.slowSubmit=true;
    const action=doDelegate();
    await new Promise(resolve=>setTimeout(resolve,0));
    const dialog=document.querySelector('.confirm-dialog');
    if(dialog)dialog.querySelector('[data-confirm="no"]').click();
    await action;
    el('delegateAmount').value='1.00000001';
    el('delegateValidator').value=vid;
    const send=doDelegate();
    await new Promise(resolve=>setTimeout(resolve,0));
    document.querySelector('.confirm-dialog [data-confirm="yes"]').click();
    await new Promise(resolve=>setTimeout(resolve,0));
    resetWalletSessionState();
    returnSubmit({verdict:'PUBLISHED',validator:vid,sat_atomic:'100000001',fee_atomic:'0'});
    await send;
    return {afterList,afterSubmit:el('delegateStatus').textContent};
  });
  assert.deepEqual(stale,{afterList:['','','',''],afterSubmit:''});
  console.log('PASS previous wallet list, inputs and late submission cleared');
}finally{await browser.close();}
