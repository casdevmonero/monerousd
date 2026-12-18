// Advance only the browser clock. All balances and views are synthetic.
import { bondPosition, delegationPosition, undelegationFees, undelegationReturned, sendCashAndSat } from './settlement.mjs';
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
  await page.clock.install({time:new Date('2026-01-01T00:00:00Z')});
  await page.clock.pauseAt(new Date('2026-01-01T00:00:02Z'));
  await page.addInitScript(()=>{
    window.rig={balance:'350000',rows:[],calls:0,slow:false,late:[]};
    rig.bond={exact:{required:'100001',custody:'9007199254740993',finality:'1',weight:'9007199254740994',earned:'1'},
      lock:{tip:'9007199254740993',maturity:'9007199254740994'},
      retired:false,drawn:true,keep_awake:false,uptime_windows:0,uptime_active:0};
    rig.bondReads=0;
    window.__TAURI__={core:{invoke:async (cmd,args)=>{
      if(cmd==='node_rpc')return args.path==='/get_validator_bond_tree'?{validators:2}:{status:'OK'};
      if(cmd==='wallet_my_bond'||cmd==='wallet_sat_status'){
        rig.bondReads++;
        const validator=structuredClone(rig.bond);
        if(rig.holdBond)await new Promise(resolve=>rig.finishBond=resolve);
        return cmd==='wallet_sat_status'?{validator,reward_recipient:{mine:true},sat_tag_hex:'ab'.repeat(24)}:validator;
      }
      if(cmd==='wallet_balance') return {balance_verified:true,verdict:'verified',spendable_sat_atomic:rig.balance,
        max_delegate_sat_atomic:rig.largest,...rig.balanceFlags};
      if(cmd==='wallet_undelegate_sat' && rig.withdrawals) {
        const reply={requested:1,tip_tick:100,matures_at_tick:820,undelegated:[{verdict:'PUBLISHED',
          fee_atomic:'0',sat_atomic:'50000',validator:'cd'.repeat(32),yield_atomic:'1'}]};
        rig.withdrawals.push({cmd,request:args,reply});
        rig.rows=[{state:'unbonding',sat_atomic:'50000',matures_at_tick:820,days_left:721/86400}];
        rig.balanceFlags.atomic=rig.balanceFlags.final_atomic=1001;
        return reply;
      }
      if(cmd!=='wallet_delegations') throw Error('offline');
      rig.calls++;
      if(rig.fail)throw Error('unavailable');
      const snapshot=structuredClone({delegations:rig.rows,validators:rig.validators||[],validators_to_delegate_to:rig.validators?.length||0,...rig.listFlags});
      if(rig.slow)return new Promise(resolve=>rig.late.push(()=>resolve(snapshot)));
      return snapshot;
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  await page.evaluate(async()=>{
    showScreen('screen-home');state.holdings={net:state.net,reads:{}};state.view='governance';
    await loadGovernance();
    const vid='cd'.repeat(32);
    rig.validators=[{validator:vid,sat:90071992.54740992,sat_atomic:'9007199254740993'}];
    rig.rows=[{state:'delegated',validator:vid,sat_atomic:'50000',earned_atomic:'1',earned_usdm:0.00000001}];
    rig.balance='300000';
    rig.largest='160001';
    document.getElementById('delegateAmount').value='1.2';
    document.getElementById('delegateStatus').textContent='pending';
  });
  const tick=()=>page.clock.fastForward(5001);
  const view=()=>page.evaluate(()=>({
    rows:document.getElementById('delegateList').textContent,
    seats:document.querySelectorAll('#delegateValidators .validator-row').length,
    amount:document.getElementById('delegateAmount').value,
    balance:document.getElementById('bondAvail').dataset.atomic,
    limit:document.getElementById('delegateLimit').textContent,
    status:document.getElementById('delegateStatus').textContent,calls:rig.calls}));
  const problems=[];
  const check=(label,ok)=>{if(!ok)problems.push(label);};
  const panel=()=>page.evaluate(()=>{
    const value=id=>document.getElementById(id).textContent;
    return {reads:rig.bondReads,hero:value('govReqBondHero'),requirement:value('govReqBond'),
      terms:value('bvBond'),network:value('govNetRows'),earned:value('vsEarned'),
      maturity:document.getElementById('vsBondLock')?.textContent,
      weight:value('govMyWeight'),hidden:document.getElementById('validatorStatusCard').hidden};
  });
  const initial=await panel();
  check('one attached validator read',initial.reads===1);
  check('exact recorded lock',initial.maturity==='Chain tick 9007199254740993 · Bond maturity at tick 9007199254740994');
  check('minimum in SAT',initial.hero==='0.00100001 SAT' && initial.requirement.includes(initial.hero));
  check('all spendable notes',initial.terms.includes('all your spendable SAT'));
  check('no invented network total',!initial.network.includes('Total bonded'));
  check('exact custody and finality',initial.network.includes('90071992.54740993 SAT custody') &&
    initial.network.includes('0.00000001 USDm finality') && initial.weight.replace(/\D/g,'')==='9007199254740994');
  check('one atomic unit earned',!initial.hidden && initial.earned==='$0.00000001 USDm');
  await tick();
  const first=await view();
  check('arriving delegation',first.rows.includes('0.0005 SAT delegated') && first.seats===1 && first.balance==='300000');
  check('delegation limit differs from balance',first.limit==='Largest note available to delegate: 0.00160001 SAT');
  check('no form reset',first.amount==='1.2' && first.status==='pending');
  const seat=await page.locator('#delegateValidators .validator-row').first().textContent({timeout:1000});
  check('exact seat weight',seat.includes('90071992.54740993 SAT bonded'));
  check('chart and list agree',(await page.locator('#vxPlot .vx-bar').first().getAttribute('title',{timeout:500})).includes('90071992.54740993 SAT'));
  check('exact accrued reward',first.rows.includes('earned $0.00000001') && !first.rows.includes('paid to your balance'));
  check('amount tied to active validator',await page.locator('#delegateList [data-state="delegated"][data-atomic="50000"][data-validator]').count()===1);
  const observation={before:'350000',amount:'0.0005',validator:'cd'.repeat(32),timeout:150};
  await page.evaluate(()=>{
    document.querySelectorAll('.view').forEach(el=>el.classList.toggle('active',el.dataset.view==='governance'));
    document.querySelector('#delegateList').closest('details')?.setAttribute('open','');
  });
  check('one exact position and debit',await delegationPosition(page,observation));
  const target={validator:observation.validator,weight:'9007199254740993'};
  check('exact spendable SAT without a seat',await bondPosition(page,'300000',150));
  check('exact spendable SAT and seat',await bondPosition(page,'300000',150,target));
  check('one unit wrong weight',!await bondPosition(page,'300000',60,{...target,weight:'9007199254740992'}));
  check('wrong validator',!await bondPosition(page,'300000',60,{...target,validator:'ab'.repeat(32)}));
  const available=page.locator('#bondAvail'), original=await available.textContent();
  await available.evaluate(el=>el.textContent='Spendable: 0.00300001 SAT');
  check('right metadata but wrong visible balance',!await bondPosition(page,'300000',60,target));
  await available.evaluate((el,text)=>el.textContent=text,original);
  const validatorRow=page.locator('#delegateValidators .validator-row').first();
  await validatorRow.evaluate(el=>el.textContent=el.textContent.replace('90071992','190071992'));
  check('seat suffix is insufficient',!await bondPosition(page,'300000',60,target));
  await validatorRow.evaluate((el,text)=>el.textContent=text,seat);
  for(const patch of [{before:'349999'}, {before:'350001'}, {amount:'0.00050001'}, {validator:'ab'.repeat(32)}]){
    check('wrong position '+JSON.stringify(patch),!await delegationPosition(page,{...observation,...patch,timeout:45}));
  }
  await page.evaluate(()=>{const el=document.querySelector('#delegateList');el.append(el.firstElementChild.cloneNode(true));});
  check('duplicate position',!await delegationPosition(page,{...observation,timeout:45}));
  await page.evaluate(()=>{rig.slow=true;});
  await tick();await tick();
  check('one background read in flight',(await view()).calls===first.calls+1);
  await page.evaluate(async()=>{
    rig.slow=false;
    rig.listFlags={schedule:{tip_tick:2803,tick_ms:60000,window_ticks:420,matures_at_tick:8100}};
    rig.rows=[{state:'unbonding',sat_atomic:'50000',days_left:3,matures_at_tick:7123}];
    await refreshDelegations();
    for(const finish of rig.late.splice(0))finish();
  });
  check('newer read wins',(await view()).rows.includes('3 days'));
  check('unbonding names maturity',(await view()).rows.includes('chain tick 7123') &&
    await page.locator('#delegateList [data-state="unbonding"][data-atomic="50000"][data-maturity="7123"]').count()===1);
  check('still locked at exact maturity',await delegationPosition(page,{...observation,maturity:7123}));
  check('wrong release tick',!await delegationPosition(page,{...observation,maturity:7124,timeout:45}));
  check('unbonding no longer active',!await delegationPosition(page,{...observation,timeout:45}));
  await page.evaluate(()=>{rig.rows=[{state:'releasing',sat_atomic:'50000',matures_at_tick:7123}];});
  await tick();
  check('premature release indication refused',(await view()).rows==='Delegation status unavailable.');
  await page.evaluate(()=>{rig.listFlags.schedule.tip_tick=7123;});
  await tick();
  check('return pending',(await view()).rows==='0.0005 SAT · release pending since chain tick 7123. Check your spendable balance for the return.');
  check('release keeps maturity',await page.locator('#delegateList [data-state="releasing"][data-atomic="50000"][data-maturity="7123"]').count()===1);
  for (const flags of [{ok:false},{error:'failed'},{status:'PENDING'},{queued:true},{verdict_reason:'stale'},{reason:'unknown'}]) {
    await page.evaluate(f=>{rig.rows=[];rig.balanceFlags=f;rig.listFlags=f;},flags);
    await tick();
    const unknown=await view();
    check('no apparent release '+JSON.stringify(flags),unknown.rows.includes('unavailable') &&
      unknown.balance==='' && unknown.limit.endsWith('—') && unknown.seats===0);
  }
  await page.evaluate(()=>{rig.balanceFlags={verdict:undefined};rig.listFlags={};});
  await tick();
  check('missing balance verdict',(await view()).balance==='');
  await page.evaluate(()=>{rig.balanceFlags={};rig.balance='0';rig.largest='0';});
  await tick();
  check('verified empty balance',(await view()).balance==='0');
  await page.evaluate(()=>{rig.balance='300000';});
  await page.evaluate(()=>{rig.rows=[{state:'unbonding',sat_atomic:'50000',matures_at_tick:-1}];});
  await tick();
  check('bad maturity unavailable',(await view()).rows.includes('unavailable'));
  await page.evaluate(()=>{rig.fail=true;rig.largest='300001';});
  await tick();
  check('failed read is unknown',/unavailable/i.test((await view()).rows));
  check('impossible maximum cleared',(await view()).limit.endsWith('—'));
  await page.evaluate(()=>{rig.fail=false;rig.rows=[];rig.balance='350000';});
  await tick();
  const last=await view();
  check('recovered view',last.rows==='You have no delegated SAT.' && last.balance==='350000');
  // Drive a single approved withdrawal through the shipped page. The synthetic
  // wallet returns only the yield. Its principal must remain unavailable.
  const opening=await page.evaluate(async()=>{
    const tag='ab'.repeat(24);
    rig.withdrawals=[];
    rig.rows=[{state:'delegated',validator:'cd'.repeat(32),sat_atomic:'50000',earned_atomic:'1'}];
    rig.balance='300000';rig.largest='160001';
    rig.balanceFlags={asset_units:{[tag]:'SAT'},assets_atomic:{[tag]:300000},atomic:1000,final_atomic:1000,usdm:1000/1e8,
      pending_atomic:0,confirming_atomic:0,settling_atomic:0,pending_change_atomic:0,
      pending_usdm:0,settling_usdm:0,pending_change_usdm:0};
    rig.listFlags={schedule:{tip_tick:99,window_ticks:420,tick_ms:1000,matures_at_tick:820}};
    await Promise.all([refreshBondAvail(),refreshDelegations()]);
    return walletCore('wallet_balance');
  });
  check('before withdrawal',await delegationPosition(page,observation));
  await page.evaluate(()=>document.querySelector('#btnUndelegate').click());
  const dialog=page.locator('.confirm-dialog');
  const terms=await dialog.innerText({timeout:800});
  check('visible reviewed withdrawal',terms.includes('0.0005 SAT') && terms.includes('tick 820') &&
    terms.includes(observation.validator) && /Network fee\s*\$0\.00/.test(terms));
  await dialog.locator('[data-confirm="yes"]').evaluate(el=>el.click(),null,{timeout:800});
  check('withdrawal stays locked',await delegationPosition(page,{...observation,maturity:820}));
  const result=await page.evaluate(async()=>({records:rig.withdrawals,closing:await walletCore('wallet_balance'),
    status:document.getElementById('delegateStatus').innerText}));
  check('visible withdrawal and separate fee',undelegationFees(result.records,observation,result.status,opening,result.closing));
  check('the receipt separates pending yield from principal',result.status.includes('0.0005 SAT · confirmation pending. Submitted yield 0.00000001 USDm · network fee $0.00.'));
  check('different displayed maturity',!undelegationFees(result.records,observation,result.status.replace('820','821'),opening,result.closing));
  check('721 seconds on the chain clock is not a day',(await view()).rows===
    '0.0005 SAT unbonding · 12 minutes 1 second of chain time remaining · matures at chain tick 820');
  await page.evaluate(()=>{rig.listFlags.schedule.tip_tick=819;rig.rows[0].days_left=999;});
  await tick();
  check('one tick remaining despite stale day estimate',(await view()).rows.includes('1 second of chain time remaining'));
  await page.evaluate(()=>{rig.listFlags.schedule.tip_tick=820;});
  await tick();
  check('stale unbonding state refused at maturity',(await view()).rows==='Delegation status unavailable.');
  await page.evaluate(()=>{rig.rows[0].state='releasing';});
  await tick();
  const due=await view();
  check('maturity alone leaves the principal pending',due.rows.includes('release pending since chain tick 820') &&
    due.balance==='300000' && await bondPosition(page,'300000',500));
  await page.evaluate(()=>{rig.rows=[];});
  await tick();
  check('a missing position cannot supply the SAT credit',!await bondPosition(page,'350000',65));
  await page.evaluate(()=>{
    const tag='ab'.repeat(24);
    rig.balance='350000';rig.balanceFlags.assets_atomic[tag]=350000;
    rig.balanceFlags.max_send_atomic={[tag]:350000};
    rig.balanceFlags.usdm=rig.balanceFlags.atomic/1e8;
  });
  await tick();
  const readback=await page.evaluate(async()=>({balance:await walletCore('wallet_balance'),calls:rig.withdrawals.length}));
  check('exact spendable principal after release with no second submission',readback.calls===1 &&
    await bondPosition(page,'350000',500) && (await view()).rows==='You have no delegated SAT.' &&
    readback.balance.assets_atomic['ab'.repeat(24)]-result.closing.assets_atomic['ab'.repeat(24)]===50000 &&
    readback.balance.final_atomic===result.closing.final_atomic && readback.balance.atomic===result.closing.atomic);
  const released=await page.evaluate(()=>walletCore('wallet_delegations'));
  const returned=(b=readback.balance,d=released,r=result.records)=>
    undelegationReturned(r,observation,result.status,result.closing,b,d);
  check('scheduled principal returned',returned());
  check('a reserved SAT unit cannot count as a recovered principal',
    !returned({...readback.balance,max_send_atomic:{['ab'.repeat(24)]:349999}}));
  check('an absent selectable balance cannot prove recovery',
    !returned({...readback.balance,max_send_atomic:{}}));
  check('both positions absent but principal missing',!returned(result.closing));
  check('two publications',!returned(undefined,undefined,result.records.concat(result.records)));
  check('stale position',!returned(undefined,{...released,delegations:[{state:'releasing'}]}));
  check('no verified schedule',!returned(undefined,{...released,schedule:null}));
  for (const diff of [{tip_tick:819},{tick_ms:500},{window_ticks:419}]) {
    check('changed clock '+JSON.stringify(diff),!returned(undefined,{...released,schedule:{...released.schedule,...diff}}));
  }
  for (const diff of [{spendable_sat_atomic:'350001'},{balance_verified:false},{atomic:1002,final_atomic:1002},
      {final_atomic:1000},{assets_atomic:{['ab'.repeat(24)]:349999}},
      {asset_units:{['cd'.repeat(24)]:'SAT'},assets_atomic:{['cd'.repeat(24)]:350000}}]) {
    check('wrong release balance '+JSON.stringify(diff),!returned({...readback.balance,...diff}));
  }
  const callsAfterWithdrawal=(await view()).calls;
  await page.evaluate(()=>{state.view='send';});
  await tick();
  check('no hidden work',(await view()).calls===callsAfterWithdrawal);
  await page.evaluate(async()=>{await loadSatStatus();switchView('governance');});
  check('Send shows the exact restored SAT and the USDm yield after one exit',
    await sendCashAndSat(page,'1001','350000',Date.now()+1500));
  check('a different return cannot pass the Send check',
    !await sendCashAndSat(page,'1001','350001',Date.now()+1500));
  check('wrong USDm must fail even when the principal came back',
    !await sendCashAndSat(page,'1000','350000',Date.now()+1500));
  check('no second withdrawal was requested',await page.evaluate(()=>rig.withdrawals.length)===1);
  await page.evaluate(()=>switchView('governance'));
  const picked=await page.evaluate(()=>{
    const rows=Array.from({length:41},(_,i)=>({validator:(i+1).toString(16).padStart(64,'0'),sat_atomic:String(100-i)}));
    const redraw=()=>renderDelegations({validators:rows,validators_to_delegate_to:rows.length,delegations:[]});
    redraw();
    const plot=document.getElementById('vxPlot');
    plot.firstElementChild.click();
    rows[0].sat_atomic='101';
    redraw();
    return {count:plot.children.length,tail:plot.lastElementChild.title,chosen:document.getElementById('vxShare').textContent};
  });
  check('combined bars',picked.count===40 && picked.tail.includes('0.00000121 SAT'));
  check('selected weight stays current',picked.chosen.includes('0.00000101 SAT'));
  await page.evaluate(async()=>{
    state.view='governance';
    rig.bond.exact.required='0';rig.bond.exact.earned=null;rig.bond.lock.maturity=null;
    await loadGovernance();
  });
  const zero=await panel();
  check('no recorded lock',zero.maturity==='Chain tick 9007199254740993 · No bond lock reported');
  await page.evaluate(async()=>{rig.bond.lock={tip:'1'};await loadGovernance();});
  check('incomplete clock unknown',(await panel()).maturity==='—');
  check('explicit zero and unavailable earnings',zero.hero==='0 SAT' && zero.earned==='—');
  await page.evaluate(async()=>{
    rig.bond.exact.required='9007199254740993';rig.holdBond=true;
    rig.earlier=loadGovernance();
  });
  assert.equal(await page.evaluate(()=>!!rig.finishBond),true);
  await page.evaluate(async()=>{
    rig.holdBond=false;rig.bond=null;
    await loadGovernance();rig.finishBond();await rig.earlier;
  });
  const lost=await panel();
  check('stale reply cannot resurrect bond maturity',lost.maturity==='—');
  check('newer unavailable response clears old validator',lost.hero==='—' && lost.hidden && lost.weight==='—' && !lost.network.includes('SAT custody'));
  await page.evaluate(async()=>{
    rig.bond={exact:{required:'18446744073709551615'}};await loadGovernance();
  });
  check('u64 maximum',(await panel()).hero==='184467440737.09551615 SAT');
  await page.evaluate(()=>resetWalletSessionState());
  const cleared=await panel();
  check('clear maturity on wallet switch',cleared.maturity==='—');
  check('clear on wallet switch',cleared.hero==='—' && cleared.hidden && cleared.earned==='—' && cleared.weight==='—');
  console.log({problems});
  assert.deepEqual(errors,[]);
  assert.deepEqual(problems,[]);
}finally{await browser.close();}
