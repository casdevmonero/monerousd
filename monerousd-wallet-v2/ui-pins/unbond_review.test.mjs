// Offline validator exits. No validator, wallet credentials or network requests.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { unbondReview } from './settlement.mjs';
import { publicationShown } from './governance_vote.mjs';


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
  const origin = 'http://tauri.localhost';
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  page.setDefaultTimeout(3000);
  await page.addInitScript(()=>{
    window.rig={calls:[]};
    window.__TAURI__={core:{invoke:async(cmd,request)=>{
      if(cmd==='wallet_balance') return {balance_verified:true,spendable_sat_atomic:'200000000'};
      if(cmd==='wallet_my_bond') {
        if(request?.reviewOnly !== true) throw Error('exit review must not advance pending bonds');
        const snapshot=structuredClone(rig.position);
        rig.reads.push(snapshot);
        return snapshot;
      }
      if(!['wallet_unbond','wallet_bond_sat','wallet_become_validator'].includes(cmd)) throw Error('offline');
      rig.calls.push({cmd,request,reply:rig.reply});
      if(rig.switchAfter) resetWalletSessionState();
      if(rig.lost) throw Error('disconnected');
      return rig.reply;
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const result=await page.evaluate(async()=>{
    showScreen('screen-home');
    switchView('governance');
    const q=id=>document.getElementById(id);
    const exit=q('btnUnbond'),bond=q('btnBond'),become=q('btnBecomeValidator');
    const input=q('bondAmount'),status=q('bondStatus');
    exit.closest('details').open=true;
    const flush=()=>new Promise(resolve=>setTimeout(resolve,0));
    await flush();
    const rows=[];
    const check=(name,ok)=>rows.push([name,!!ok]);
    const receipt={status:'OK',verdict:'PUBLISHED',collateral_returns_after_blocks:173,
      collateral_returns_after_chain_ms:1814400000};
    const reviews=[];
    const dialogs=()=>Array.from(document.querySelectorAll('.confirm-dialog'));
    const position={validator_id:'ac'.repeat(32),exact:{custody:'9007199254740993',finality:'1',weight:'9007199254740994'},
      lock:{tip:'9007199254740995',maturity:'9007199254740995'}};
    const press=async(mode,reply,approve=true)=>{
      status.className='send-status';status.textContent='';
      input.value='1.25';
      Object.assign(rig,{calls:[],reply,position:structuredClone(position),reads:[],switchAfter:mode==='switched after',lost:mode==='lost'});
      if(mode==='no anchor')rig.position.lock.maturity=null;
      const primary=mode==='bond first'?bond:mode==='validator first'?become:exit;
      primary.click();
      await flush();
      if(['double','bond first','validator first'].includes(mode)){
        exit.click();bond.click();become.click();await flush();
      }
      const ds=dialogs(),text=ds[0]?.innerText||'';
      check(mode+' one review',ds.length===1);
      if(mode==='position changed'){
        rig.position.exact.custody='9007199254740992';
        rig.position.exact.weight='9007199254740993';
      }
      if(mode==='validator changed')rig.position.validator_id='bc'.repeat(32);
      if(mode==='lock changed')rig.position.lock.maturity='9007199254741002';
      if(mode==='rewound')rig.position.lock.tip='9007199254740994';
      if(mode==='advanced')rig.position.lock.tip='9007199254740996';
      if(mode==='switched before')resetWalletSessionState();
      if(mode==='network')state.net='other';
      if(mode==='escape')document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'}));
      for(const d of ds) if(d.isConnected)d.querySelector('[data-confirm="'+(approve?'yes':'no')+'"]').click();
      await flush();
      state.net='testnet';
      check(mode+' released controls', !dialogs().length && ![exit,bond,become].some(b=>b.disabled));
      const msg=status.textContent;
      const good=['published','double','partial day','one unit','advanced','no anchor'].includes(mode);
      const changed=['position changed','validator changed','lock changed','rewound'].includes(mode);
      const stopped=changed || ['escape','switched before','network','cancel','bond first','validator first'].includes(mode);
      if(changed)check(mode+' fresh review required',rig.reads.length===2 && status.classList.contains('err') && msg.includes('Nothing submitted'));
      if(stopped) check(mode+' no request',!rig.calls.length);
      else check(mode+' one command',rig.calls.length===1 && rig.calls[0]?.cmd==='wallet_unbond');
      if(mode.startsWith('switched'))check(mode+' clears old form and receipt',!msg && !input.value);
      if(good){
        const validator='Validator '+position.validator_id;
        check(mode+' identifies the exact validator before approval',text.split('\n').filter(s=>s.trim()===validator).length===1);
        check(mode+' keeps the reviewed position and fee visible',msg.includes(validator+'.') &&
          msg.includes('Reviewed weights 90071992.54740993 SAT custody · 0.00000001 USDm finality. Network fee $0.00.') &&
          !msg.includes('1.25 SAT'));
        const approved=rig.calls[0]?.request?.reviewed;
        check(mode+' sends the rechecked seat and exact terms', approved?.validator_id===position.validator_id &&
          approved.exact?.custody===position.exact.custody && approved.exact.finality===position.exact.finality &&
          approved.exact.weight===position.exact.weight && approved.lock?.tip===rig.position.lock.tip &&
          approved.lock.maturity===rig.position.lock.maturity);
        check(mode+' exact position and maturity',rig.reads.length===2 &&
          text.includes('90071992.54740993 SAT custody') && text.includes('0.00000001 USDm finality') &&
          text.includes('Chain tick 9007199254740995') &&
          text.includes(mode==='no anchor'?'No bond lock reported':'Bond maturity at tick 9007199254740995'));
        check(mode+' both waits disclosed before release',/slash/i.test(text) && /blocks/.test(text) &&
          /chain time/.test(text) && /\$0\.00/.test(text) && !text.includes('once a block carries') && !text.includes('1.25 SAT'));
        check(mode+' both exact waits',msg.includes(mode==='one unit'?'1 block ':'173 blocks ') &&
          msg.includes(mode==='partial day'?'21 days 1 ms':mode==='one unit'?'1 ms':'21 days') &&
          /confirmation pending/i.test(msg) && /slash/i.test(msg) && !status.classList.contains('ok') && !/✓/.test(msg));
      } else if(!stopped && mode!=='switched after') {
        check(mode+' no false verdict',status.classList.contains('err') && !/✓|not a bonded|confirmation pending/i.test(msg));
      }
      reviews.push({mode,text,msg,records:rig.calls,good,reads:rig.reads});
    };
    for(const [tip,maturity] of [['9007199254740995','9007199254741001'],['9007199254740992','9007199254740993']]) {
      Object.assign(rig,{calls:[],reply:receipt,position:{...position,lock:{tip,maturity}},reads:[]});
      status.textContent='';
      exit.click();await flush();
      check('locked until '+maturity,!dialogs().length && !rig.calls.length && !exit.disabled &&
        status.textContent.includes(tip) && status.textContent.includes(maturity) &&
        status.textContent.includes('Nothing submitted'));
      for(const d of dialogs()) d.querySelector('[data-confirm="no"]').click();
      await flush();
    }
    for(const mode of ['position changed','validator changed','lock changed','rewound','advanced','no anchor'])
      await press(mode,receipt);
    for(const mode of ['escape','cancel','switched before','switched after','network','bond first','validator first','double','lost'])
      await press(mode,receipt,!['cancel','bond first','validator first'].includes(mode));
    for(const [mode,patch] of Object.entries({
      'missing waits':{collateral_returns_after_blocks:undefined,collateral_returns_after_chain_ms:undefined},
      'no chain clock':{collateral_returns_after_chain_ms:null},'zero blocks':{collateral_returns_after_blocks:0},
      'negative':{collateral_returns_after_chain_ms:-1},'wrong type':{collateral_returns_after_blocks:'173'},
      'fraction':{collateral_returns_after_chain_ms:1.25},'unsafe':{collateral_returns_after_blocks:2**53},
      'bad status':{status:'ERROR'},'rejected':{verdict:'REJECTED'},'unknown':{verdict:undefined},
      'contradiction':{ok:false},'node error':{error:'unavailable'},'queued':{queued:true},'unexpected fee':{fee_atomic:'1'},
      'contradictory reason':{reason:'declined'},'conflicting verdict':{verdict_reason:'failed'},
      'partial day':{collateral_returns_after_chain_ms:1814400001},'one unit':{collateral_returns_after_blocks:1,collateral_returns_after_chain_ms:1},
      'published':{}
    }))await press(mode,{...receipt,...patch});
    const before=status.textContent;
    await loadGovernance({keepStatus:true});
    check('background refresh preserves publication',!!before && status.textContent===before);
    for(const [name,patch] of [['missing position',{exact:null}],['no clock',{lock:null}],
        ['refused position',{status:'REJECTED'}],['unavailable',{error:'unavailable'}],['queued position',{queued:true}],
        ['numeric tick',{lock:{tip:1,maturity:null}}],['incomplete clock',{lock:{tip:'1'}}],
        ['wrong weight',{exact:{...position.exact,weight:'42'}}],['no id',{validator_id:''}],
        ['declined read',{reason:'declined'}],['unconfirmed position',{verdict_reason:'pending'}]]) {
      rig.position={...position,...patch};rig.calls=[];rig.reads=[];
      status.textContent='';exit.click();await flush();
      check(name+' refuses before confirmation',!dialogs().length && !rig.calls.length && !exit.disabled &&
        status.classList.contains('err') && status.textContent.includes('Nothing submitted'));
      for(const d of dialogs()) d.querySelector('[data-confirm="no"]').click();
      await flush();
    }
    resetWalletSessionState();
    check('cleared after switch',!status.textContent && !q('bondAvail').dataset.atomic);
    return {failed:rows.filter(x=>!x[1]).map(x=>x[0]),checks:rows.length,reviews};
  });
  console.log(result.checks+' checks, '+result.failed.length+' failures',result.failed);
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.failed,[]);
  for(const {mode,text,msg,records,good,reads} of result.reviews){
    const position={reads,validator:'ac'.repeat(32),custody:'9007199254740993'};
    const verify=(events,terms,receipt)=>unbondReview(events,terms,receipt,position);
    assert.equal(verify(records,text,msg),good,mode+' '+text+' '+msg);
    if(!good)continue;
    const opening={...position,reads:reads.slice(0,1)};
    assert.ok(unbondReview([],text,null,opening));
    if(reads[0].lock.maturity!==null) {
      const early=structuredClone(opening);
      early.reads[0].lock.maturity='9007199254741001';
      assert.equal(unbondReview([],text.replace('Bond maturity at tick 9007199254740995',
        'Bond maturity at tick 9007199254741001'),null,early),false);
    }
    assert.equal(unbondReview(records,text,null,opening),false);
    assert.equal(unbondReview(records,text,msg,opening),false);
    assert.equal(unbondReview(records,text,msg,{...position,custody:'9007199254740992'}),false);
    assert.equal(unbondReview(records,text,msg,{...position,validator:'cd'.repeat(32)}),false);
    assert.equal(verify([...records,...records],text,msg),false);
    assert.equal(verify(records,text.replace('slashing',''),msg),false);
    assert.equal(verify(records,text.replace('90071992.54740993','90071992.54740992'),msg),false);
    assert.equal(verify(records,text.replace('Chain tick 9007199254740995','Chain tick 9007199254740994'),msg),false);
    assert.equal(verify(records,text.replace('$0.00','$0.009'),msg),false);
    assert.equal(verify(records,text,msg.replace('confirmation pending','returned')),false);
    const id=position.validator,other=id.slice(0,63)+'d';
    assert.equal(verify(records,text.replace(id,other),msg),false);
    assert.equal(verify(records,text+'\nValidator '+other,msg),false);
    assert.equal(verify(records,text,msg.replace(id,other)),false);
    assert.equal(verify(records,text,msg.replace('90071992.54740993','90071992.54740992')),false);
    assert.equal(verify(records,text,msg.replace('0.00000001 USDm','0.00000002 USDm')),false);
    assert.equal(verify(records,text,msg.replace('$0.00','$0.01')),false);
    for(const alter of [
      r=>{delete r.request.reviewed;},
      r=>{r.request.reviewed.validator_id='bc'.repeat(32);},
      r=>{r.request.reviewed.exact.custody='9007199254740992';},
      r=>{r.request.reviewed.exact.finality='2';},
      r=>{r.request.reviewed.exact.weight='9007199254740995';},
      r=>{r.request.reviewed.lock.tip='9007199254740994';},
      r=>{delete r.request.reviewed.lock.maturity;},
      r=>{r.request.reviewed.lock.maturity='9007199254741002';},
    ]) {
      const wrong=structuredClone(records);
      alter(wrong[0]);
      assert.equal(verify(wrong,text,msg),false);
    }
    for(const patch of [{ok:false},{error:'unknown'},{queued:true},{fee_atomic:1},{reason:'failed'},{verdict_reason:'pending'}]) {
      const wrong=structuredClone(records);
      Object.assign(wrong[0].reply,patch);
      assert.equal(verify(wrong,text,msg),false);
    }
    for(const read of [0,1]) {
      const stale=structuredClone(position);
      stale.reads[read].status='REJECTED';
      assert.equal(unbondReview(records,text,msg,stale),false);
    }
    for(const key of ['collateral_returns_after_blocks','collateral_returns_after_chain_ms']){
      const wrong = structuredClone(records);
      wrong[0].reply[key]++;
      assert.equal(verify(wrong,text,msg),false);
    }
  }
  console.log('Verified publication displays independently of the wallet');
  for(const [width,height] of [[320,568],[360,640]]){
    await page.setViewportSize({width,height});
    const layout=await page.evaluate(async()=>{
      const wait=()=>new Promise(r=>setTimeout(r,0));
      const id='af'.repeat(32);
      Object.assign(rig,{calls:[],reads:[],position:{validator_id:id,lock:{tip:'1',maturity:'1'},
        exact:{custody:'18446744073709551614',finality:'1',weight:'18446744073709551615'}},
        reply:{status:'OK',verdict:'PUBLISHED',collateral_returns_after_blocks:3632,
          collateral_returns_after_chain_ms:1814400000}});
      document.getElementById('btnUnbond').click();await wait();
      const dialog=document.querySelector('.confirm-dialog');
      const body=dialog?.querySelector('.confirm-payment');
      const visible=body?.innerText.includes(id) && body.innerText.includes('184467440737.09551614 SAT') &&
        body.clientHeight>0 && body.scrollWidth<=body.clientWidth+1 &&
        (body.scrollHeight<=body.clientHeight+1 || ['auto','scroll'].includes(getComputedStyle(body).overflowY)) &&
        [...dialog.querySelectorAll('[data-confirm]')].every(btn=>{
          const r=btn.getBoundingClientRect();
          return r.top>=0 && r.left>=0 && r.bottom<=innerHeight && r.right<=innerWidth;
        });
      dialog?.querySelector('[data-confirm="yes"]').click();await wait();
      const status=document.getElementById('bondStatus');
      return !!visible && rig.calls.length===1 && status.innerText.includes(id) &&
        status.innerText.includes('184467440737.09551614 SAT') && status.scrollWidth<=status.clientWidth+1;
    });
    assert.equal(layout,true,'unbond review and receipt fit at '+width);
  }
  for(const [label,expected] of [['err',false],['',true]]){
    await page.evaluate(label=>{
      const el=document.getElementById('bondStatus');
      el.className='send-status '+label;
      el.textContent='Bond submitted · confirmation pending';
    },label);
    const start=Date.now();
    assert.equal(await publicationShown(page,'#btnBond','#bondStatus','Bond submitted.*confirmation pending',2500),expected);
    assert.ok(Date.now()-start<1500);
  }
}finally{await browser.close();}
