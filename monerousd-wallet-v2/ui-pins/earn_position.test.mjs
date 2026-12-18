// Offline synthetic positions, including units above JavaScript's exact integer range.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { earnSatRequest, earnSatPosition, earnSatChange } from './settlement.mjs';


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
  page.setDefaultTimeout(2200);
  await page.addInitScript(() => {
    window.calls = [];
    window.positions = [];
    window.__TAURI__ = {core:{invoke:async(cmd,a) => {
      if (cmd === 'wallet_defi_book') return {price_coin_per_sat:0.1, earn_every:8};
      if (cmd === 'wallet_earn_positions') {
        if (window.pauseRead) await new Promise(resolve => { window.releaseRead = resolve; });
        return {positions:window.positions};
      }
      if (cmd === 'wallet_defi_progress') return {orders:window.otherOrders || []};
      if (cmd === 'wallet_balance' && a?.earnExitRef==='ab'.repeat(32)) return window.exitBalance;
      if (cmd === 'wallet_asset_price') return {usd:window.price};
      if (cmd === 'wallet_earn_withdraw') {
        calls.push(a.index);
        window.reviewedExit=a;
        return window.receipt ?? {placed:true,position_ref:'ab'.repeat(32),coin:'XMR',units_atomic:'5501'};
      }
      throw Error('offline');
    }},event:{listen:async () => () => {}}};
  });
  await page.goto(origin + '/index.html');
  await page.evaluate(() => { showScreen('screen-home'); switchView('earn'); stopEarnPoll(); });
  const entry = {index:0,status:'open',coin:'XMR',position_ref:'ab'.repeat(32),units_atomic:'5501',coin_decimals:12,withdraw_sat:1.00000001,
    withdraw_coin:0.000000000001,income_sat:0.00000001,deposited_sat:1.00000001,
    withdraw_sat_atomic:'100000001',withdraw_coin_atomic:'1',income_sat_atomic:'1',deposited_sat_atomic:'100000001'};
  const display = async (rows,price = null) => page.evaluate(async ([ps,px]) => {
    state.earnCoin = 'XMR';
    positions = ps; window.price = px;
    await renderEarnPositions({positions});
    await renderLpHero();
    const text = id => document.getElementById(id).innerText;
    return {mine:text('lpHeroMine'),fees:text('lpHeroFees'),rows:text('earnPositionRows')};
  },[rows,price]);
  const failures = [];
  // A single odd-sized note leaves one extra unit of change. A second
  // position in the same pool is not evidence for the submitted one.
  const note = 200000003, id = 'earn-'+'91'.repeat(16);
  const receipt = {earn_id:id,coin:'BTC',side:'sat',amount_atomic:'100000001',placed:true};
  const record = {cmd:'wallet_earn_deposit',request:{coin:'BTC',sat:'1.00000001'},reply:receipt};
  const terms = 'You deposit\n1.00000001 SAT from this wallet';
  const status = 'SAT deposit sent for this hour’s deposit batch. 1.00000001 SAT · confirmation pending.';
  assert.equal(earnSatRequest([record],note,terms,status),true);
  assert.equal(earnSatRequest([record,record],note,terms,status),false);
  for(const patch of [{amount_atomic:'100000000'},{earn_id:null},{coin:'XMR'},{side:'coin'},
      {placed:false},{waiting:'moment'},{error:'declined'}])
    assert.equal(earnSatRequest([{...record,reply:{...receipt,...patch}}],note,terms,status),false);
  const queued = {...receipt,placed:false,preparing:true,waiting:'deposit_batch'};
  assert.equal(earnSatRequest([{...record,reply:queued}],note,terms,status),false);
  assert.equal(earnSatRequest([{...record,reply:queued}],note,terms,'SAT deposit queued for the next batch. 1.00000001 SAT awaiting submission.'),true);
  const position = {...entry,earn_id:id,coin:'BTC',coin_decimals:8,units_atomic:'9007199254740993',deposited_coin_atomic:null};
  const other = {...position,index:1,position_ref:'ac'.repeat(32),earn_id:'earn-'+'92'.repeat(16)};
  await display([other,position]);
  const located = page.locator('#earnPositionRows [data-earn-id="'+id+'"]');
  assert.equal(await located.count(),1);
  assert.equal(await located.locator('button.chip').count(),1);
  const shown = await located.innerText();
  assert.equal(earnSatPosition(receipt,[other,position],shown),true);
  for(const rows of [[other],[position,position],[{...position,status:'withdrawing'}],
      [{...position,deposited_sat_atomic:'100000000'}],[{...position,units_atomic:'0'}],[{...position,income_sat_atomic:null}]])
    assert.equal(earnSatPosition(receipt,rows,shown),false);
  const cash = n => ({atomic:0,final_atomic:0,confirming_atomic:0,settling_atomic:0,pending_atomic:0,
    pending_change_atomic:0,verdict:'verified',balance_verified:true,spendable_sat_atomic:String(n)});
  const held = 'You hold 0 BTC on this chain and 1.00000002 SAT.';
  assert.equal(earnSatChange(note,cash(note),cash(100000002),held),true);
  for(const n of [100000001,100000003,100099999])
    assert.equal(earnSatChange(note,cash(note),cash(n),held),false);
  assert.equal(earnSatChange(note,cash(note),cash(100000002),held.replace('002','001')),false);
  assert.equal(earnSatChange(note,cash(note),{...cash(100000002),pending_change_atomic:1},held),false);
  console.log('Verified synthetic receipt, matched position and exact SAT change');
  const check = (ok,why,actual) => { if (!ok) failures.push([why,actual]); };
  const exact = '1.00000001 SAT + 0.000000000001 XMR';
  let seen = await display([entry]);
  check(seen.mine === exact && seen.fees === '0.00000001 SAT', 'summary', seen);
  check(seen.rows.includes(exact) && seen.rows.includes('Fees earned: 0.00000001 SAT') &&
    seen.rows.includes('deposited 1.00000001 SAT'), 'card', seen.rows);
  await page.click('#earnPositionRows button');
  const dialog = await page.innerText('.confirm-dialog');
  check(dialog.includes(exact) && dialog.includes('0.00000001 SAT, paid with the SAT') &&
    dialog.includes('Withdrawal fee') && dialog.includes('$0.00'), 'withdrawal',dialog.slice(0,210));
  await page.click('.confirm-dialog [data-confirm="no"]');
  assert.deepEqual(await page.evaluate(() => calls),[]);
  const big = {...entry, index:1, position_ref:'bc'.repeat(32),withdraw_sat_atomic:'9007199254740993',withdraw_sat:90071992.54740992,
    income_sat_atomic:'9007199254740993',income_sat:90071992.54740992};
  seen = await display([big,entry]);
  check(seen.rows.includes('90071992.54740993 SAT') && seen.fees === '90071992.54740994 SAT' &&
    seen.mine === '90071993.54740994 SAT + 0.000000000002 XMR', 'exact sum',seen);
  for (const width of [1280,375]) {
    await page.setViewportSize({width,height:812});
    const widths = await page.evaluate(() => ['lpHeroMine','lpHeroFees','earnPositionRows'].map(id => {
      const el = document.getElementById(id);
      return [el.clientWidth,el.scrollWidth];
    }));
    check(widths.every(([room,need]) => room > 0 && need <= room + 1),'unclipped at '+width,widths);
  }
  await page.setViewportSize({width:1280,height:900});
  seen = await display([entry],100);
  check(seen.fees.includes('0.00000001 SAT') && !seen.fees.includes('$0.000'), 'tiny priced fee',seen.fees);
  await page.click('#earnPositionRows button');
  const priced = await page.innerText('.confirm-dialog');
  check(priced.includes('<$0.001') && !priced.includes('$0.000'),'tiny fee confirmation',priced.slice(0,140));
  await page.click('.confirm-dialog [data-confirm="no"]');
  for (const bad of [null,'1.0','-1',1,'18446744073709551616']) {
    seen = await display([{...entry,income_sat_atomic:bad,income_sat:0}]);
    check(seen.fees === 'Unavailable' && seen.rows.includes('Fees earned: Unavailable') &&
      await page.locator('#earnPositionRows button:enabled').count() === 0, 'unavailable income '+bad, seen);
  }
  seen = await display([{...entry,income_sat_atomic:'0',income_sat:0}]);
  check(seen.fees === '0 SAT', 'verified zero',seen.fees);
  await page.click('#earnPositionRows button');
  await page.click('.confirm-dialog [data-confirm="yes"]');
  await page.waitForFunction(() => calls.length === 1);
  assert.deepEqual(await page.evaluate(() => calls),[0]);
  await page.waitForFunction(() => document.getElementById('earnRows').innerText.includes('Withdrawal sent'));
  check(await page.evaluate(()=>reviewedExit.positionRef==='ab'.repeat(32)),
    'the withdrawal names the reviewed position, even if row zero changes',null);
  check((await page.innerText('#earnRows')).includes('confirmation pending'),'acknowledged does not mean credited',null);
  const credit = {...cash(100000004),final_earn_exit:{position_ref:entry.position_ref,units_atomic:'5501',
    coin:'XMR',coin_decimals:12,share_sat_atomic:'100000001',income_sat_atomic:'3',coin_atomic:'1'}};
  const post = value=>page.evaluate(async value=>{
    window.exitBalance=value;await refreshEarn();return document.getElementById('earnRows').innerText;
  },value);
  for(const value of [{...credit,balance_verified:false},{...credit,spendable_sat_atomic:'100000003'},
      ...[{position_ref:'bc'.repeat(32)},{coin_atomic:'0'},{income_sat_atomic:null},{coin_decimals:8},{units_atomic:'5500'}]
        .map(patch=>({...credit,final_earn_exit:{...credit.final_earn_exit,...patch}}))])
    check((await post(value)).includes('confirmation pending'),'unmatched credit stays pending',null);
  await page.evaluate(()=>{window.otherOrders=[{kind:'deposit',coin:'BTC',paid:1,sell:true,status:'open'}];});
  const completed = await post(credit);
  await page.evaluate(()=>{window.otherOrders=[];});
  check(completed==='Withdrawal final · 1.00000004 SAT including 0.00000003 SAT in earnings, plus 0.000000000001 XMR in this wallet.',
    'final exact amounts from both legs',completed);
  await page.evaluate(() => { window.receipt = {}; });
  await page.click('#earnPositionRows button');
  await page.click('.confirm-dialog [data-confirm="yes"]');
  await page.waitForFunction(() => calls.length === 2);
  check((await page.innerText('#earnRows')).includes('status uncertain'),'empty withdrawal reply',await page.innerText('#earnRows'));
  for(const patch of [{position_ref:'ac'.repeat(32)},{units_atomic:'5502'},{coin:'BTC'},{error:'refused'},{waiting:'queued'}]){
    await display([entry]);
    await page.evaluate(patch=>{
      window.receipt={placed:true,position_ref:'ab'.repeat(32),coin:'XMR',units_atomic:'5501',...patch};
      document.getElementById('earnRows').textContent='';
    },patch);
    await page.click('#earnPositionRows button');
    await page.click('.confirm-dialog [data-confirm="yes"]');
    await page.waitForFunction(()=>!!document.getElementById('earnRows').innerText);
    check((await page.innerText('#earnRows')).includes('status uncertain'),'mismatched receipt',patch);
  }
  await display([{...entry,position_ref:null}]);
  check(await page.locator('#earnPositionRows button').count()===0,'unidentified position cannot be selected',null);
  await page.evaluate(() => { window.pauseRead = true; window.delayed = refreshEarn(); });
  await page.waitForFunction(() => !!window.releaseRead);
  await page.evaluate(async () => { resetNativeHoldings(); window.releaseRead(); await window.delayed; });
  const cleared = await page.evaluate(() => ['lpHeroMine','lpHeroFees','earnPositionRows'].every(id =>
    !document.getElementById(id).textContent.includes('SAT')));
  check(cleared,'wallet switch',cleared);
  assert.deepEqual(errors,[]);
  if (failures.length) console.log(JSON.stringify(failures));
  assert.equal(failures.length,0);
  console.log('PASS Earn exact share, deposit, fee, total, missing or malformed income, verified zero, review, cancellation and wallet switch');
} finally { await browser.close(); }
