// Local browser with synthetic node replies. No signed or network vote.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { proposalAndVote } from './governance_vote.mjs';
import { peerObservation } from './peer_observation.mjs';
import { tmpdir } from 'node:os';
import { installDialogObserver } from './dialogs.mjs';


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
  const page = await browser.newPage({reducedMotion:'reduce'});
  await page.addInitScript(installDialogObserver);
  const origin = 'http://tauri.localhost';
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  page.setDefaultTimeout(2500);
  await page.addInitScript(() => {
    window.rig = { calls:[], rows:[], id:'ab'.repeat(32) };
    window.__TAURI__ = {core:{invoke:async(cmd,request) => {
      if(cmd==='wallet_my_bond') return {bond:940,usdm:0,sat:940};
      if(cmd==='wallet_governance') return structuredClone({status:'OK',proposals:rig.rows,dag_width:32,...rig.extra});
      if(cmd!=='wallet_propose' && cmd!=='wallet_gov_vote') throw Error('offline');
      const reply = cmd==='wallet_propose' ? rig.proposal : rig.vote;
      rig.calls.push({cmd,request,reply});
      if(rig.update) rig.update();
      return reply;
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const result = await page.evaluate(async () => {
    showScreen('screen-home');
    state.view='governance';
    const flush=()=>new Promise(resolve=>setTimeout(resolve,0));
    const q=sel=>document.querySelector(sel);
    const ps=q('#propStatus'), button=q('#btnPropose'), kind=q('#propKind'), value=q('#propValue');
    const base={id:rig.id,kind:'dag_width',value:64,miner_tally:0,validator_tally:10};
    const other={...base,id:'ac'.repeat(32),value:32};
    const select=()=>q('.gov-vote[data-pid="'+rig.id+'"]');
    const reset=async () => {
      rig.calls=[]; rig.rows=[other,{...base}]; rig.update=null;rig.extra={};
      rig.proposal={status:'OK',proposal_id:rig.id}; rig.vote={status:'OK',recorded:true,weight:5};
      kind.value='dag_width'; kind.dispatchEvent(new Event('change')); value.value='64';
      await loadGovernance();
    };
    const failures=[];
    let checks=0;
    const check=(ok,name)=>{checks++;if(!ok) failures.push(name);};
    const success=()=>ps.classList.contains('ok');
    const review=async (target,yes=true,change=()=>{})=>{
      target?.click(); await flush();
      const dialog=q('[role="dialog"]');
      const text=dialog?.textContent||'';
      if(dialog) {
        target.click();
        check(document.querySelectorAll('[role="dialog"]').length===1 && !rig.calls.length,'one review before sending');
        change();
        dialog.querySelector('[data-confirm="'+(yes?'yes':'no')+'"]').click();
        await flush();
      }
      return text;
    };
    await reset();
    check(!/Your vote|of 0\b|USDm bonded/.test(q('#govRows').textContent),'attached node weight is not wallet voting power');
    const disclosure=q('.view[data-view="governance"] #govProposeCard + .card-note').textContent;
    check(/validator key/i.test(disclosure) && !/spend key/.test(disclosure),'identify the actual validator key');
    for(const bad of ['1.5','2e2','9007199254740993']) {
      value.value=bad;
      check(!await review(button) && !rig.calls.length && !success(),'reject '+bad);
      rig.calls=[];
    }
    await reset();
    check((await review(button,false)).includes('64') && !rig.calls.length,'cancel');
    await reset();
    kind.value='stake_reward_apr_bps'; kind.dispatchEvent(new Event('change')); value.value='0';
    check((await review(button,false)).includes('Staking APR (bps) → 0') && !rig.calls.length,'zero APR is a valid review');
    await reset();
    await review(button,true,()=>{value.value='65';});
    check(!rig.calls.length,'edited while reviewing');
    for(const mode of ['empty','rejected','short','other','changed','duplicate','conflict','fee','snapshot error','snapshot refused',
                       'queued reply','queued read','row error','row rejected','invalid miner tally','ok']) {
      await reset();
      if(mode==='queued reply') rig.proposal.queued=true;
      if(mode==='queued read') rig.extra.queued=true;
      if(mode==='row error') rig.rows[1].error='unavailable';
      if(mode==='row rejected') rig.rows[1].status='REJECTED';
      if(mode==='invalid miner tally') rig.rows[1].miner_tally=-1;
      if(mode==='empty') rig.proposal={};
      if(mode==='rejected') rig.proposal.status='ERROR';
      if(mode==='short') rig.proposal.proposal_id=rig.id.slice(0,12);
      if(mode==='other') rig.proposal.proposal_id=other.id;
      if(mode==='changed') rig.update=()=>{rig.rows[1].kind='stake_lock_blocks';};
      if(mode==='duplicate') rig.update=()=>rig.rows.push(base);
      if(mode==='conflict') rig.proposal.error='offline';
      if(mode==='fee') rig.proposal.fee_atomic='1';
      if(mode==='snapshot error') rig.update=()=>{rig.extra.error='unavailable';};
      if(mode==='snapshot refused') rig.update=()=>{rig.extra.ok=false;};
      const text=await review(button);
      check(mode==='ok' ? success() && select() && !value.value && text.includes('DAG width') &&
        rig.calls.length===1 && rig.calls[0].request.value==='64' : !success() && value.value==='64','proposal '+mode);
    }
    for(const mode of ['false','zero','unsafe','missing','unchanged','different','missing row','conflict','fee','unconfirmed','understated',
                       'queued vote','declined tally','ok']) {
      await reset();
      if(mode==='queued vote') rig.vote.queued=true;
      if(mode==='false') rig.vote.recorded=false;
      if(mode==='zero') rig.vote.weight=0;
      if(mode==='unsafe') rig.vote.weight=Number.MAX_SAFE_INTEGER+1;
      if(mode==='missing') rig.vote={};
      if(mode==='conflict') rig.vote.ok=false;
      if(mode==='fee') rig.vote.fee_atomic='1';
      if(mode==='unconfirmed') rig.vote.error='not recorded';
      rig.update=()=>{if(mode==='missing row') rig.rows.pop();
        else if(mode==='understated'){rig.extra.error='unknown';rig.rows[1].validator_tally+=5;}
        else if(mode!=='unchanged') rig.rows[1].validator_tally+=mode==='different'?6:5;
        if(mode==='declined tally') rig.rows[1].ok=false;};
      const text=await review(select());
      check(mode==='ok' ? success() && text.includes(rig.id) && text.includes('64') &&
        rig.calls.length===1 && rig.calls[0].request.proposalId===rig.id &&
        rig.calls[0].request.kind==='dag_width' && rig.calls[0].request.value==='64' &&
        /15/.test(select()?.closest('.gp').innerText) : !success(),'vote '+mode);
    }
    await reset();
    await review(select(),true,()=>{rig.rows[1].value=128;});
    check(!rig.calls.length,'recheck reviewed value');
    for(const patch of [{ok:false},{status:'REJECTED'},{error:'unavailable'},{queued:true},{miner_tally:null}]) {
      await reset();
      await review(select(),true,()=>Object.assign(rig.rows[1],patch));
      check(!rig.calls.length && !success(),'no vote on a refused row '+Object.keys(patch)[0]);
    }
    await reset();
    await review(select(),true,resetWalletSessionState);
    check(!rig.calls.length && !success(),'wallet changed');
    check(!select()&&!value.value&&!ps.textContent,'wallet change removes the prior proposal and draft');
    await reset();
    rig.extra={ok:false};
    await review(select());
    check(!rig.calls.length&&!success(),'refused intervening read prevents signing');
    await reset();
    rig.extra={validator_total:100,miner_total:100};
    rig.rows[1].validator_tally=66;
    await loadGovernance();
    const tally=select()?.closest('.gp').querySelector('.gp-bar .gp-v');
    check(tally?.innerText==='66% · 66 of 100','exact visible validator tally');
    await reset();
    rig.vote.proposal_id=other.id;
    rig.update=()=>{rig.rows[1].validator_tally+=5;};
    await review(select());
    check(!success(),'vote receipt for wrong proposal');
    await reset();
    kind.value='withdraw_fee_band'; kind.dispatchEvent(new Event('change'));
    const ceiling=q('#propCeiling');
    if(ceiling) {
      value.value='6'; ceiling.value='2';
      check(!await review(button) && !rig.calls.length,'inverted fee range');
      value.value='2'; ceiling.value='6';
      const packed=2*2**32+6;
      rig.update=()=>{rig.rows[1]={...base,kind:'withdraw_fee_band',value:packed};};
      const text=await review(button);
      check(success() && text.includes('2–6 bps') && rig.calls[0]?.request.value===String(packed) &&
        select()?.closest('.gp').textContent.includes('2–6 bps'),'fee range encoded once');
      rig.calls=[];
      rig.update=()=>{rig.rows[1].validator_tally+=5;};
      const vote=await review(select());
      const reviewed=rig.calls[0]?.request;
      check(success() && vote.includes('2–6 bps') && reviewed?.proposalId===rig.id &&
        reviewed.kind==='withdraw_fee_band' && reviewed.value===String(packed),'bind both fee bounds to the vote');
    } else check(false,'fee range control');
    return {failures,checks};
  });
  console.log(result);
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.failures,[]);
  const records=[];
  await page.exposeFunction('observeAction', record=>{records.push(record);});
  await page.evaluate(() => {
    const core=window.__TAURI__.core, invoke=core.invoke;
    core.invoke=async(cmd,request)=>{
      if (cmd==='wallet_propose' || cmd==='wallet_gov_vote') {
        const review=window.__uiPinTakeReview(cmd,request);
        rig.reviews.push(review?.text.includes('$0.00') && review.warning.length>20 &&
          (cmd==='wallet_propose' ? review.text.includes('Create proposal') : review.text.includes(request.proposalId)));
      }
      const reply=await invoke(cmd,request);
      if(['wallet_governance','wallet_propose','wallet_gov_vote'].includes(cmd))
        await window.observeAction({cmd,request,reply});
      return reply;
    };
    switchView('governance');
  });
  const observations=[];
  for(const mode of ['peer silent','recorded','peer shape','refused','proposal fee','vote fee','proposal debit','vote debit','vote credit',
    'SAT change','unfinal','unknown','wrong tally','hidden tally','different status','wrong value','existing votes','miner changed',
    'wrong vote value','wrong vote kind','missing vote value']){
    const recorded=mode!=='refused';
    const valid=mode==='recorded'||mode==='peer shape';
    const weight=mode==='peer shape'?550000:5;
    await page.evaluate(({recorded,mode,weight})=>{
      rig.monitor?.disconnect();
      rig.reviews=[];
      // The node does not expose aggregate validator balances.
      rig.extra=mode==='peer shape'?{}:{validator_total:100,miner_total:100};
      rig.rows=[{kind:'dag_width',value:32,id:'cd'.repeat(32),validator_tally:0,miner_tally:0}];
      rig.calls=[];
      rig.proposal={status:'OK',proposal_id:rig.id};
      rig.vote={status:'OK',recorded,weight};
      rig.update=()=>{
        if(rig.calls.length===1) rig.rows.push({...rig.rows[0],value:64,id:rig.id,validator_tally:mode==='existing votes'?2:0});
        else {
          rig.rows[1].validator_tally+=weight;
          if(mode==='miner changed') rig.rows[1].miner_tally=1;
        }
      };
      rig.monitor=new MutationObserver(()=>{
        const dialog=document.querySelector('.confirm-dialog');
        const seen=rig.calls.length;
        if(dialog&&((mode==='proposal fee'&&!seen)||(mode==='vote fee'&&seen===1))){
          const fee=dialog.querySelector('.confirm-row b');
          if(fee?.textContent==='$0.00')fee.textContent='$0.001';
        }
        if(seen!==2||!document.querySelector('#propStatus.ok'))return;
        const target=document.querySelector('.gov-vote[data-pid="'+rig.id+'"]')?.closest('.gp');
        const tally=target?.querySelector('.gp-bar .gp-v'), status=document.querySelector('#propStatus');
        if(mode==='wrong tally' && tally?.textContent.startsWith('5%'))tally.textContent='6% · 6 of 100';
        if(mode==='hidden tally'&&tally)tally.hidden=true;
        if(mode==='different status' && status.textContent.includes(rig.id))status.textContent=status.textContent.replace(rig.id,rig.id.slice(0,-2)+'01');
        if(mode==='wrong value' && target?.querySelector('.gp-to')?.textContent==='→ 64')target.querySelector('.gp-to').textContent='→ 65';
      });
      rig.monitor.observe(document.body,{childList:true,subtree:true});
    },{recorded,mode,weight});
    const steps=[];
    let reads=0;
    const balance=async()=>{
      const read=reads++;
      if(mode==='unknown' && read===1) throw Error('read lost');
      const amount=9007199254740990+((mode==='proposal debit'&&read===1)||(mode==='vote debit'&&read===2)?-1:
        mode==='vote credit'&&read===2?1:0);
      return {balance_verified:true,verdict:'verified',atomic:amount,final_atomic:amount,
        pending_atomic:0,confirming_atomic:0,pending_change_atomic:0,settling_atomic:mode==='unfinal'&&read===2?1:0,
        spendable_sat_atomic:mode==='SAT change'&&read===2?'249999':'250000'};
    };
    const reports=[];
    const observeBalance=async()=>{
      if(reads===2) {
        const request=records.filter(r=>r.cmd==='wallet_gov_vote').at(-1)?.request;
        if(mode==='wrong vote value') request.value='65';
        if(mode==='wrong vote kind') request.kind='stake_lock_blocks';
        if(mode==='missing vote value') delete request.value;
      }
      return balance();
    };
    const openings=[], start=records.length;
    const observePeer=async opening=>{
      await new Promise(resolve=>setImmediate(resolve));
      assert.deepEqual(records.slice(start).filter(r=>r.cmd!=='wallet_governance').map(r=>r.cmd),['wallet_propose']);
      assert.deepEqual(await page.evaluate(()=>rig.reviews),[true]);
      const dir=fs.mkdtempSync(path.join(tmpdir(),'usdm-peer-'));
      const marker=path.join(dir,'governance_open');
      try {
        const seen=await peerObservation(marker,()=>{
          openings.push(opening);
          if(mode==='peer shape') setImmediate(()=>fs.mkdirSync(marker));
        },mode==='peer shape'?1000:25);
        if(seen) assert.equal(await peerObservation(marker,()=>assert.fail('reused signal')),false);
        else {
          fs.writeFileSync(marker,'');
          assert.equal(await peerObservation(marker,()=>assert.fail('stale file')),false);
        }
        return seen;
      } finally {
        if(fs.statSync(marker).isDirectory()) fs.rmdirSync(marker);
        else fs.unlinkSync(marker);
        fs.rmdirSync(dir);
      }
    };
    const ok=await proposalAndVote(page,records,'64',(...args)=>steps.push(args),observeBalance,obs=>reports.push(obs),
      mode.startsWith('peer ') ? observePeer : undefined);
    if(mode.startsWith('peer ')) {
      assert.deepEqual(openings,[{id:'ab'.repeat(32),kind:'dag_width',value:64,validators:0,miners:0}]);
      if(mode==='peer silent') {
        assert.equal(ok,false);
        assert.deepEqual(await page.evaluate(()=>rig.calls.map(c=>c.cmd)),['wallet_propose']);
        assert.deepEqual(await page.evaluate(()=>rig.reviews),[true]);
        assert.equal(steps.at(-1)[1],false);
      }
    }
    assert.ok(!steps.some(([k])=>/^outcome wallet_propose (credit|final)$/.test(k)));
    assert.deepEqual(reports, valid ? [{
      id:'ab'.repeat(32),kind:'dag_width',value:64,opening:0,weight,observed:weight,miners:0
    }] : [], 'only a matching, controlled vote supplies peer comparison inputs in '+mode);
    if(valid) assert.deepEqual(await page.evaluate(()=>rig.reviews),[true,true]);
    const calls=await page.evaluate(()=>rig.calls.map(c=>c.cmd));
    if(valid||mode==='refused'){
      assert.equal(ok,recorded,JSON.stringify(steps));
      assert.equal(steps.at(-1)[0],'outcome wallet_gov_vote readback',JSON.stringify(steps));
      assert.equal(steps.at(-1)[1],recorded);
      assert.equal(records.filter(r=>r.cmd==='wallet_gov_vote').at(-1).request.proposalId,'ab'.repeat(32));
    }
    observations.push([mode,ok===valid &&
      (!valid||(reads===3&&['fees','debit'].every(f=>steps.some(([k,v])=>k==='outcome wallet_propose '+f&&v)))) &&
      (mode!=='proposal fee'||!calls.length) && (mode!=='vote fee'||calls.length===1) &&
      (valid||!steps.some(([k,v])=>k==='outcome wallet_gov_vote readback'&&v))]);
  }
  console.log(observations);
  assert.deepEqual(observations.filter(([,passed])=>!passed),[]);
  assert.deepEqual(errors,[]);
  console.log('Proposal and vote driver checks passed with synthetic replies');
} finally {await browser.close();}
