// Local synthetic replies only. This pin cannot attest Bitcoin settlement.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { bitcoinPublication, confirmationView, bitcoinReview, bitcoinPending } from './settlement.mjs';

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
    window.__TAURI__ = { core: { invoke: async (cmd, args) => {
      if (cmd === 'wallet_btc_send_quote') {
        window.quoted.push(args);
        return window.quote;
      }
      if (cmd === 'wallet_btc_send') {
        window.sent.push(args);
        if (!window.receipt) throw new Error('transport interrupted');
        return window.receipt;
      }
      throw new Error('offline');
    } }, event: { listen: async () => () => {} } };
  });
  await page.goto(origin + '/index.html');
  const {checks, actual} = await page.evaluate(async () => {
    const tests = [];
    const good = { verdict:'PUBLISHED', sent_sats:400000, fee_sats:308, change_sats:599692, txid:'bc'.repeat(32) };
    const run = async (name, opts, verify) => {
      btcSendForm();
      const el = id => document.getElementById('btcSend' + id);
      el('To').value = 'local-synthetic-destination';
      el('Amt').value = opts.amt || '0.004';
      window.quoted = [];
      window.sent = [];
      window.quote = {send_sats:400000, fee_sats:308, change_sats:599692, fee_rate_sat_vb:2,
        inputs:1, usd_per_btc:100000, send_usd:400, fee_usd:0.308, ...opts.quote};
      window.receipt = opts.lost ? null : {...good, ...opts.receipt};
      const done = el('Go').onclick();
      await new Promise(resolve => setTimeout(resolve, 0));
      const dialog = document.querySelector('.confirm-dialog');
      const text = dialog?.textContent || '';
      if (opts.changed) el('To').value = 'edited';
      dialog?.querySelector(opts.cancel ? '[data-confirm="no"]' : '[data-confirm="yes"]').click();
      await done;
      tests.push([name, Boolean(verify(window.sent, el('Status').textContent, text))]);
    };
    await run('exact quote and publication pending confirmation', {}, (s,msg,t) =>
      s.length === 1 && s[0].sendSats === 400000 && s[0].feeSats === 308 && s[0].changeSats === 599692 &&
      t.includes('308 sats') && t.includes('$0.31') && t.includes('local-synthetic-destination') &&
      /pending/i.test(msg) && msg.includes('bcbcbcbc'));
    const actual = [{cmd:'wallet_btc_send_quote', request:window.quoted[0], reply:window.quote},
      {cmd:'wallet_btc_send', request:window.sent[0], reply:window.receipt}];
    await run('total debit excludes change and includes fee', {cancel:true}, (s,msg,t) =>
      t.includes('Total spent$400.31') && t.includes('0.00400308 BTC') && !s.length);
    await run('dollars derived from one price', {cancel:true,quote:{send_usd:9,fee_usd:0}}, (s,msg,t) =>
      t.includes('You send$400.00') && t.includes('Bitcoin network fee$0.31') && !s.length);
    await run('missing price never shown as free', {cancel:true,quote:{usd_per_btc:null}}, (s,msg,t) =>
      t.split('No dollar price available').length === 4 && !t.includes('$') && !s.length);
    await run('sub-cent fee and total rounded up', {cancel:true,quote:{usd_per_btc:2000}}, (s,msg,t) =>
      t.includes('Bitcoin network fee$0.007') && t.includes('Total spent$8.01') && !s.length);
    for (const [name, opts] of [['fractional satoshi',{amt:'0.004000001'}], ['wrong amount',{quote:{send_sats:400001}}],
      ['missing fee',{quote:{fee_sats:null}}], ['missing change',{quote:{change_sats:null}}]]) {
      await run(name, opts, (s,msg,t) => !s.length && !t && msg.length > 0);
    }
    await run('edited address', {changed:true}, (s,msg,t) => t && !s.length && /changed/i.test(msg));
    await run('cancel', {cancel:true}, (s,msg,t) => t && !s.length);
    for (const [name, opts] of [['lost reply',{lost:true}], ['wrong fee',{receipt:{fee_sats:309}}],
      ['wrong change',{receipt:{change_sats:0}}], ['wrong amount receipt',{receipt:{sent_sats:1}}],
      ['no publication',{receipt:{verdict:'REJECTED'}}], ['bad identifier',{receipt:{txid:'00'.repeat(32)}}]]) {
      await run(name, opts, (s,msg) => s.length === 1 && /check.*before/i.test(msg) && !/✓|not sent/i.test(msg));
    }
    return {checks:tests, actual};
  });
  const verifies = rows => bitcoinPublication(rows, 'local-synthetic-destination', 0.004);
  assert.equal(verifies(actual), true);
  assert.equal(verifies(actual.concat(actual[1])), false);
  for (const key of ['fee_sats', 'change_sats', 'sent_sats', 'txid', 'verdict']) {
    const altered = structuredClone(actual);
    delete altered[1].reply[key];
    assert.equal(verifies(altered), false);
  }
  assert.equal(bitcoinPublication(actual, 'different', 0.004), false);
  console.log('PASS independent driver checks for exact submission, duplicate, incomplete or unrelated replies');
  const to = 'local-synthetic-destination';
  for (const [price, fee, change] of [[100000,308,599692], [2000,308,0], [3000,331,9000], [null,308,0]]) {
    await page.evaluate(({actual,to,price,fee,change}) => {
      btcSendForm();
      window.sent = [];
      window.quoted = [];
      window.quote = {...actual[0].reply, usd_per_btc:price, fee_sats:fee, change_sats:change};
      window.receipt = {...actual[1].reply, fee_sats:fee, change_sats:change};
      document.getElementById('btcSendTo').value = to;
      document.getElementById('btcSendAmt').value = '0.004';
      window.done = document.getElementById('btcSendGo').onclick();
    }, {actual,to,price,fee,change});
    const view = await page.$eval('[role="dialog"]', confirmationView);
    const quote = await page.evaluate(() => window.quoted.map(request => ({cmd:'wallet_btc_send_quote',request,reply:window.quote})));
    const review = (terms, rows = quote) => bitcoinReview(rows, to, 0.004, terms);
    assert.equal(review(view), price !== null);
    if (price === null) {
      await page.click('[data-confirm="no"]');
      assert.equal(await page.evaluate(async () => { await window.done; return window.sent.length; }), 0);
      continue;
    }
    assert.equal(review(view, quote.concat(quote)), false);
    for (const field of ['fee_sats','send_sats','change_sats','fee_rate_sat_vb','usd_per_btc']) {
      const changed = structuredClone(quote);
      changed[0].reply[field] += 1000;
      assert.equal(review(view, changed), false, field);
    }
    for (const i of [0,1,2]) for (const key of ['value','detail','label']) {
      const altered = structuredClone(view);
      altered.rows[i][key] += '0';
      assert.equal(review(altered), false, key);
    }
    assert.equal(review({...view,warned:false}), false);
    assert.equal(review({...view,unique:false}), false);
    await page.click('[data-confirm="yes"]');
    const {sent,status} = await page.evaluate(async () => {
      await window.done;
      return {sent:window.sent.map(request => ({cmd:'wallet_btc_send',request,reply:window.receipt})),
        status:document.getElementById('btcSendStatus').textContent};
    });
    const pending = text => bitcoinPending(quote.concat(sent), to, 0.004, view.locale, text);
    assert.equal(pending(status), true);
    assert.equal(pending(status.replace('bcbcbcbc','abababab')), false);
    assert.equal(pending(status.replace('confirmation pending','confirmed')), false);
  }
  console.log('PASS visible quote, fee, change, total, unavailable price and pending reference checks');
  for (const [name,ok] of checks) console.log(ok ? 'PASS' : 'FAIL', name);
  assert.deepEqual(errors, []);
  assert.ok(checks.every(([,ok]) => ok));
} finally { await browser.close(); }
