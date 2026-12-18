// Only the shipped page and synthetic numbers. No network or wallet.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import * as settlement from './settlement.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(here, '../dist');
let pkg = process.env.UI_PIN_PLAYWRIGHT;
for (let dir = here; !pkg && dir !== path.dirname(dir); dir = path.dirname(dir)) {
  const p = path.join(dir, 'monerousd-ide/node_modules/playwright-core');
  if (fs.existsSync(p)) pkg = p;
}
const { chromium } = createRequire(import.meta.url)(pkg || 'playwright-core');
const browser = await chromium.launch({headless:true});
try {
  const origin = 'http://tauri.localhost';
  for (const locale of ['ar-EG','en-US','de-DE','bn-BD']) {
    const page = await browser.newPage({locale});
    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      const file = path.resolve(dist, '.' + url.pathname);
      if (url.origin !== origin || !file.startsWith(dist+path.sep) || !fs.existsSync(file)) return route.abort();
      return route.fulfill({path:file});
    });
    await page.goto(origin+'/index.html');
    await page.evaluate(() => {
      document.body.innerHTML='<div id="homeBalance"></div><div id="homeBalanceSub">live</div><div id="activityList"></div>';
    });
    const render = (amount, patch={}) => page.evaluate(([amount,patch]) => {
      const list = document.getElementById('activityList');
      list.innerHTML = activityRowHtml({kind:'received',direction:'in',amount_atomic:amount,
        unit:'USDm',height:29,status:'confirmed',settled:true,spent:false,...patch});
      for (const effect of list.getAnimations({subtree:true})) effect.finish();
      return {activity:list.querySelector('.activity-amt').innerText, home:cashBalanceText(amount)};
    }, [amount,patch]);
    for (const [units, decimal] of [
      ['1','0.00000001'],['100000001','1.00000001'],['3000000000','30.00'],
      ['9007199254740991','90071992.54740991'],['9007199254740993','90071992.54740993'],
      ['18446744073709551615','184467440737.09551615']
    ]) {
      const formatted = await page.evaluate(s=>new Intl.NumberFormat(undefined,
          {minimumFractionDigits:2,maximumFractionDigits:8}).format(s),decimal);
      const row = await render(units);
      assert.equal(row.home,formatted);
      assert.equal(row.activity,'+'+formatted+' USDm',locale+' received '+units);
      const sent = await render(units,{kind:'sent',direction:'out'});
      assert.equal(sent.activity,'−'+formatted+' USDm',locale+' sent '+units);
    }
    const want=9007199254740991;
    await page.evaluate(n=>{ document.getElementById('homeBalance').textContent=cashBalanceText(n); },want);
    const read = patch=>test=>test({atomic:want,balance_verified:true,verdict:'verified',...patch});
    assert.equal(await settlement.openingCredit(page,read({})),true);
    assert.equal(await settlement.openingCredit(page,read({}),want),true);
    assert.equal(await settlement.openingCredit(page,read({}),want-1),false);
    for (const patch of [{atomic:0},{atomic:want-1},{queued:true},{balance_verified:false}]) {
      assert.equal(await settlement.openingCredit(page,read(patch)),false);
    }
    const observed = () => page.evaluate(settlement.cashHistoryMatches,want);
    await render(String(want));
    assert.equal(await observed(),true,locale+' exact receive '+await page.locator('.activity-row').innerText());
    for (const patch of [{amount_atomic:String(want-1)}, {unit:'SAT'}, {settled:false},
                         {spent:true}, {status:'pending'}, {direction:'out'}]) {
      await render(String(want),patch);
      assert.equal(await observed(),false);
    }
    await render(String(want));
    await page.locator('.activity-amt').evaluate(el=>{el.hidden=true;});
    assert.equal(await observed(),false);
    await render(String(want));
    await page.locator('.activity-row').evaluate(el=>el.after(el.cloneNode(true)));
    assert.equal(await observed(),false);
    const pair=[300000000,500000000];
    const paired=async values=>page.evaluate(values=>{
      const list=document.getElementById('activityList');
      list.innerHTML=values.map(n=>activityRowHtml({kind:'received',direction:'in',amount_atomic:String(n),
        unit:'USDm',height:30,status:'confirmed',settled:true,spent:false})).join('');
      for (const animation of list.getAnimations({subtree:true})) animation.finish();
    },values);
    for (const [rows,expected] of [[pair,true],[[...pair].reverse(),true],[[800000000],false],
        [[400000000,400000000],false],[[300000000,500000000,500000000],false]]) {
      await paired(rows);
      assert.equal(await page.evaluate(settlement.cashHistoryMatches,pair),expected);
    }
    await paired([400000000,400000000]);
    assert.equal(await page.evaluate(settlement.cashHistoryMatches,[400000000,400000000]),true);
    const sender = {amounts:pair,fee:100000,recipient:'payment1…123456'};
    const checkSent = () => page.evaluate(settlement.cashSentHistoryMatches,sender);
    for (const patch of [{},{to:'payment1…654321'},{network_fee_atomic:'99999'},{amount_atomic:'299999999'},
                         {status:'pending'},{status:'dropped'},{unit:'SAT'},{kind:'staked'}]) {
      await page.evaluate(([s,patch])=>{
        const list=document.getElementById('activityList');
        const row={kind:'sent',direction:'out',status:'confirmed',to:s.recipient,network_fee_atomic:String(s.fee)};
        list.innerHTML=activityRowHtml({kind:'received',direction:'in',amount_atomic:'3000000000'})+
          activityRowHtml({...row,amount_atomic:String(s.amounts[1])})+
          activityRowHtml({...row,amount_atomic:String(s.amounts[0]),...patch});
        for (const effect of list.getAnimations({subtree:true})) effect.finish();
      },[sender,patch]);
      assert.equal(await checkSent(),!Object.keys(patch).length,locale+' outgoing '+JSON.stringify(patch));
      if (!Object.keys(patch).length) {
        await page.locator('.activity-meta').last().evaluate(el=>{el.hidden=true;});
        assert.equal(await checkSent(),false);
      }
    }
    console.log(locale,'single credit, six multi-payment and nine sender comparisons');
    await page.close();
  }
} finally { await browser.close(); }
