// Local synthetic replies only. This pin cannot attest native settlement.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { networkPublication, networkReview } from './settlement.mjs';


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
  page.setDefaultTimeout(3500);
  // An offline Rust test can supply the actual coin_max_reply and zec_publication.
  // The amounts below are independent expectations in zatoshis.
  const fixture = process.argv[2] ? JSON.parse(fs.readFileSync(process.argv[2], 'utf8')) : {
    max:{coin:'ZEC',purpose:'send',atomic_unit:'100000000',max_units:'985000',fee_units:'15000',fee_usd:0.015},
    receipt:{verdict:'PUBLISHED',txid:'ab'.repeat(32),sent_atomic:'985000',fee_atomic:'15000'}
  };
  await page.addInitScript(({max,receipt}) => {
    window.records = [];
    window.__TAURI__ = {core:{invoke:async(cmd,request) => {
      if (cmd === 'wallet_saved') return {open:'a'.repeat(16),wallets:[]};
      if (cmd === 'wallet_asset_price') return {usd:100};
      if (cmd === 'wallet_zec_holding') {
        if (window.readError) throw Error('no current scan');
        if (records.length === 2) return {coin:'ZEC',zec:0.002,spendable_zec:0,arriving_zec:0.002,
          spendable_atomic:'0',atomic_unit:'100000000'};
        return {coin:'ZEC',zec:0.012,spendable_zec:0.01,arriving_zec:0.002,
          spendable_atomic:'1000000',atomic_unit:'100000000'};
      }
      if (cmd === 'wallet_balance') return {assets_atomic:{synthetic:50000000},max_send_atomic:{synthetic:50000000},
        atomic:0,usdm:0,final_atomic:0,settling_atomic:0,settling_usdm:0,pending_atomic:0,pending_usdm:0,
        confirming_atomic:0,pending_change_atomic:0,pending_change_usdm:0,balance_verified:true,verdict:'verified'};
      if (cmd === 'wallet_coin_max' && request.coin === 'ZEC' && request.purpose === 'send') return max;
      if (cmd === 'wallet_zec_send_quote' || cmd === 'wallet_zec_send') {
        const reply = cmd === 'wallet_zec_send_quote' ?
          {send_atomic:request.sendAtomic,fee_atomic:'15000',send_usd:0.985,fee_usd:0.015} : receipt;
        records.push({cmd,request,reply});
        return reply;
      }
      throw Error('offline');
    }}, event:{listen:async () => () => {}}};
  }, fixture);
  await page.goto(origin + '/index.html');
  await page.evaluate(async () => {
    showScreen('screen-home');
    await openNativeHoldings();
    await renderZecHolding(true);
  });
  const dest = 'synthetic-zec-recipient';
  assert.equal(await page.innerText('#zecAmt'), '0.012 ZEC');
  assert.match(await page.innerText('#zecSub'), /0\.002 ZEC arriving/);
  await page.click('#zecSend');
  await page.fill('#zecTo', dest);
  const available = page.locator('#zecPanel .amt-avail');
  assert.match(await available.innerText(), /Spendable 0\.01 ZEC/);
  await page.click('#zecPanel .amt-max');
  assert.equal(await page.inputValue('#zecSendAmt'), '0.00985');
  assert.match(await available.innerText(), /Max 0\.00985 ZEC.*Network fee up to 0\.00015 ZEC/);
  await page.click('#zecGo');
  const review = await page.innerText('.confirm-dialog');
  const before = await page.evaluate(() => records);
  assert.ok(networkReview(before,'zec',dest,'0.00985',review), review);
  assert.equal(before.length,1);
  await page.click('.confirm-dialog [data-confirm="yes"]');
  const rows = await page.evaluate(() => records);
  assert.ok(networkPublication(rows,'zec',dest,'0.00985'));
  assert.equal(BigInt(rows[1].request.sendAtomic) + BigInt(rows[1].request.feeAtomic), 1_000_000n);
  assert.match(await page.innerText('#zecStatus'), /0\.00985 ZEC submitted on Zcash · confirmation pending/);
  await page.evaluate(() => renderZecHolding(true));
  assert.equal(await page.innerText('#zecAmt'),'0.002 ZEC');
  assert.equal(await available.locator('b').innerText(),'0 ZEC');
  assert.match(await available.innerText(),/\$0\.00/);
  await page.evaluate(async () => {
    window.readError=true;
    await renderZecHolding(true);
  });
  assert.equal(await available.locator('b').count(),0);
  await page.evaluate(async () => {
    const f=document.querySelector('#zecPanel .amt-field');
    f.dataset.tag='synthetic';
    await amtAvail(f);
  });
  assert.equal(await available.innerText(),'Spendable 0.5 ZEC');
  assert.deepEqual(errors,[]);
  console.log('PASS synthetic ZEC Max, pending funds excluded, exact review, one submission, confirmation pending');
} finally { await browser.close(); }
