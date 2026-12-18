// Offline staking amounts and receipts from the shipped page with synthetic replies.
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
  const page = await browser.newPage({reducedMotion:'reduce',locale:'en-US'});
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
  await page.clock.install({time:new Date('2026-01-01T00:00:00Z')});
  await page.clock.pauseAt(new Date('2026-01-01T00:00:02Z'));
  await page.addInitScript(()=>{
    window.rig={calls:[],holding:{usdm:1.00000001,staked_atomic:'100000001',is_staking:true,stake_paused:false,
      ready_text:'100000000',pending_text:'1',pending_usdm:1e-8,can_unstake:true,
      accrued_text:'1',accrued_usdm:1e-8,apr_pct:2,apr_bps:200}};
    window.__TAURI__={core:{invoke:async(cmd,args)=>{
      if(cmd==='wallet_my_stake') return structuredClone(rig.holding);
      if(cmd==='wallet_actions') return {actions:[]};
      if(!['wallet_stake','wallet_unstake','wallet_claim_stake_reward'].includes(cmd)) throw Error('offline');
      rig.calls.push({cmd,args});
      if(rig.wait)return new Promise(resolve=>rig.finish=resolve);
      return structuredClone(rig.reply);
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const result=await page.evaluate(async()=>{
    showScreen('screen-home');state.view='earn';
    const q=id=>document.getElementById(id), input=q('stakeAmount');
    const checks=[], check=(name,v)=>checks.push([name,!!v]);
    const flush=async()=>{for(let i=0;i<26;i++)await Promise.resolve();};
    await loadEarn();
    check('stake principal',q('earnStaked').textContent.startsWith('1.00000001 USDm'));
    check('pending amount',q('earnStakePending').textContent.includes('0.00000001 USDm'));
    check('accrued units',q('earnClaimable').textContent==='0.00000001 USDm');
    const base=rig.holding;
    rig.holding=null;
    await loadEarn();
    check('unavailable is not zero',q('earnStaked').textContent==='—' && q('earnClaimable').textContent==='—' && q('btnUnstake').disabled);
    rig.holding=base;
    const press=async(action,text,reply,mode)=>{
      state.view='earn';state.openingWallet=false;
      rig.calls=[];rig.reply=reply;rig.wait=mode==='late';rig.finish=null;
      const st=q(action===doStake?'stakeStatus':'claimStatus');
      st.textContent='';
      for(const name of ['btnStake','btnClaimReward','btnUnstake'])q(name).disabled=false;
      input.value=text;
      const done=action();
      await flush();
      const dialogs=[...document.querySelectorAll('.confirm-dialog')];
      const review=dialogs[0]?.innerText||'';
      if(mode==='edit')input.value='4';
      if(mode==='switch')resetWalletSessionState();
      if(mode==='double')void action();
      await flush();
      const count=document.querySelectorAll('.confirm-dialog').length;
      document.querySelectorAll('.confirm-dialog').forEach((d,i)=>d.querySelector('[data-confirm="'+(mode==='cancel'||i?'no':'yes')+'"]').click());
      await flush();
      if(mode==='late'){
        resetWalletSessionState();
        rig.finish?.(reply);
      }
      await done;await flush();
      return {count,review,calls:rig.calls.length,msg:st.textContent,error:st.classList.contains('err'),ok:st.classList.contains('ok')};
    };
    const entry={published:true,staked_usdm:1.00000001,principal_atomic:'100000001',fee_atomic:'0',reward_atomic:'0'};
    for(const bad of ['1.000000009','0.000000001','-1','0','90071992.54740992']){
      const r=await press(doStake,bad,entry);
      check('reject '+bad,!r.count&&!r.calls);
    }
    for(const mode of ['cancel','edit','double','switch','late','normal']){
      const r=await press(doStake,'1.00000001',entry,mode);
      check('entry '+mode,r.count===1 && r.calls===(['cancel','edit','switch'].includes(mode)?0:1) &&
        (!['late','switch'].includes(mode)||!r.msg));
      if(mode==='normal'){
        check('entry amounts',r.review.includes('$1.00000001') && /Network fee\s*\$0\.00(?!\d)/.test(r.review));
        check('entry pending',!r.ok && /waiting|pending/.test(r.msg));
      }
    }
    for(const patch of [{principal_atomic:'100000002'},{fee_atomic:'1'},{reward_atomic:'1'},{published:false},{principal_atomic:null}]){
      const r=await press(doStake,'1.00000001',{...entry,...patch});
      check('refuse wrong stake receipt '+JSON.stringify(patch),r.error&&!r.ok);
    }
    for(const action of [doUnstake,doClaim]){
      const back=action===doUnstake;
      const good={requested:1,fee_atomic:'0',reward_atomic:'1',reward_usdm:1e-8,...(back?
        {unstaked:1,principal_atomic:'100000000',principal_usdm:1,pending_atomic:'1'}:{harvested:1})};
      for(const mode of ['normal','cancel','double','switch','late','fee','missing','partial']){
        const reply={...good};
        if(mode==='fee')reply.fee_atomic='1';
        if(mode==='missing')delete reply.reward_atomic;
        if(mode==='partial')reply.requested=2;
        const r=await press(action,'1',reply,mode);
        const valid=['normal','double'].includes(mode);
        check(action.name+' '+mode,r.count===1 && r.calls===(['switch','cancel'].includes(mode)?0:1) &&
          !r.ok && (valid? /pending/.test(r.msg)&&r.msg.includes('0.00000001') :
          mode==='partial'? /1 of 2/.test(r.msg)&&r.error : mode==='cancel'||mode==='switch'||mode==='late'?!r.msg:r.error));
      }
    }
    return {total:checks.length,failed:checks.filter(v=>!v[1]).map(v=>v[0])};
  });
  console.log(result);
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.failed,[]);
}finally{await browser.close();}
