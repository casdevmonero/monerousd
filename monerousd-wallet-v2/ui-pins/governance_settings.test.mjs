// Shipped Governance screen, synthetic local preferences only.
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
    window.choices = { mode:'normal', writes:[], stored:{} };
    window.__TAURI__ = {core:{invoke:async(cmd, args) => {
      const m = /^wallet_(set_)?(bond_rewards|rewards_in_btc|remix)$/.exec(cmd);
      if (!m) throw new Error('offline');
      const k = m[2];
      if (m[1]) {
        choices.writes.push([k,args.on]);
        if (window.recordChoice) await window.recordChoice(cmd,args.on);
        if (choices.mode !== 'unpersisted' && choices.refuse!==k) choices.stored[k] = args.on;
        return {on:args.on};
      }
      if (choices.mode === 'unavailable') throw new Error('no preference');
      if (choices.mode === 'invalid') return {on:'off'};
      if (choices.mode === 'contradictory') return {on:false,ok:false,error:'unavailable'};
      return {on:choices.stored[k] ?? false,fee_atomic:'200000',tally_atomic:'9007199254740993'};
    }},event:{listen:async()=>()=>{}}};
  });
  await page.goto(origin+'/index.html');
  const observations = await page.evaluate(async () => {
    state.holdings = {net:state.net, reads:{}};
    state.view = 'governance';
    const rows = [];
    const flush = () => new Promise(resolve=>setTimeout(resolve,0));
    for (const [id, name, refresh] of [['bondRewards','bond_rewards',wireBondRewards],
        ['rewardsBtc','rewards_in_btc',wireRewardsBtc],['remix','remix',wireRemix]]) {
      const button=document.getElementById(id+'Toggle');
      const display=()=>document.getElementById(id+'State').textContent.trim();
      const press=async (approve=true, switchWallet=false) => {
        button.click();
        await flush();
        const text=document.querySelector('[role=dialog]')?.textContent || '';
        if(switchWallet) resetWalletSessionState();
        document.querySelector('[data-confirm="'+(approve?'yes':'no')+'"]')?.click();
        await flush();
        return text;
      };
      const expect=(ok,what)=>rows.push([id,what,!!ok]);
      choices.writes=[];
      for(const mode of ['unavailable','invalid','contradictory']){
        choices.mode=mode;refresh();await flush();
        expect(!['on','off'].includes(display()),mode);
      }
      choices.mode='normal';refresh();await flush();
      expect(display()==='off','default off');
      const text=await press(false);
      expect(text.includes('$')&&!choices.writes.length&&display()==='off','cancel');
      if(id==='rewardsBtc') expect(text.includes('$0.002')&&text.includes('Bitcoin miner fees'),'fee');
      choices.mode='unpersisted';
      await press();
      expect(display()==='off'&&/not saved|could not save/i.test(document.getElementById(id+'Hint').textContent),'lost write');
      choices.mode='normal';
      await press();
      expect(display()==='on'&&choices.stored[name]===true,'persisted on');
      if(id==='rewardsBtc') expect(document.getElementById(id+'Hint').textContent.includes('90071992.54740993'),'atomic precision');
      await press();
      expect(display()==='off'&&choices.stored[name]===false,'persisted off');
      const n=choices.writes.length;
      await press(true,true);
      expect(n===choices.writes.length,'expired review');
      state.holdings={net:state.net,reads:{}};
    }
    return rows;
  });
  assert.deepEqual(errors,[]);
  assert.deepEqual(observations.filter(row=>!row[2]),[]);
  console.log('PASS',observations.length,'governance readback and approval assertions');
  // Run the driver's actual controls, including the collapsed Rewards section.
  const source=fs.readFileSync(path.join(here,'driver.mjs'),'utf8');
  const section=(begin,end)=>source.slice(source.indexOf(begin),source.indexOf(end,source.indexOf(begin)));
  const writes=[];
  await page.exposeFunction('recordChoice',(cmd,on)=>writes.push({cmd,on}));
  const controls=new Function('invoke','valueInvokes',
    section('async function dialogAfter(', 'async function reachedCore(') +
    section('async function revealRewards(', 'async function createWallet(') +
    'return {readChoices,changeChoices};')(cmd=>page.evaluate(c=>walletCore(c),cmd),writes);
  await page.evaluate(()=>{showScreen('screen-home');choices.stored={};choices.mode='normal';});
  page.setDefaultTimeout(3000);
  for(const enabled of [true,false]){
    assert.equal(await controls.readChoices(page,!enabled),true);
    const observed=[];
    assert.equal(await controls.changeChoices(page,enabled,(cmd,ok)=>observed.push([cmd,ok])),true);
    assert.deepEqual(observed,[['wallet_set_bond_rewards',true],['wallet_set_rewards_in_btc',true],['wallet_set_remix',true]]);
    assert.equal(await controls.readChoices(page,enabled),true);
  }
  assert.equal(writes.length,6);
  await page.evaluate(()=>{choices.refuse='rewards_in_btc';});
  const partial=[];
  assert.equal(await controls.changeChoices(page,true,(cmd,ok)=>partial.push([cmd,ok])),false);
  assert.deepEqual(partial,[['wallet_set_bond_rewards',true],['wallet_set_rewards_in_btc',false]]);
  assert.equal(writes.length,8);
  console.log('PASS separate per-command results after a failed second save');
  assert.deepEqual(errors,[]);
  console.log('PASS the page driver confirmed three opt-ins and three opt-outs with independent readback');
} finally { await browser.close(); }
