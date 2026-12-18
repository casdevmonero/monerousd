// Local browser regression. The shipped forms run in Chromium with a synthetic wallet core.
// No wallet, chain or external requests. Submission and recipient finality are separate events.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { nativeSwapStatus } from './native_swap_status.mjs';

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
  await page.route('**/*', async route => {
    const u = new URL(route.request().url());
    const file = path.join(dist, decodeURIComponent(u.pathname));
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  // The form reads the native coin table before it can offer a target. Use the
  // candidate serializer output when supplied, or the offline pool fixture.
  const coins = process.argv[2] ? JSON.parse(fs.readFileSync(process.argv[2], 'utf8')).coins
    : ['BTC','XMR','ETH','SOL','ZEC'].map(sym => ({sym, pool:true}));
  await page.addInitScript(rows => {
    window.__TAURI__ = { core: { invoke: async (cmd, args) => {
      if (cmd === 'wallet_bridge_coins') return {coins:rows};
      if (cmd === 'wallet_btc_send_quote') {
        window.priced = Math.round(args.btc * 1e8);
        return {send_sats:window.priced, fee_sats:window.miner, fee_rate_sat_vb:2, inputs:1,
          change_sats:2000000-window.priced-308, usd_per_btc:100000, fee_usd:0.308};
      }
      if (cmd.endsWith('_swap_quote')) return window.quote;
      if (cmd.endsWith('_swap')) {
        window.submissions.push({cmd, args});
        if (!window.receipt) throw new Error('connection interrupted after the first piece');
        return window.receipt;
      }
      throw new Error('no node');
    } }, event: { listen: async () => () => {} } };
  }, coins);
  await page.goto(origin + '/index.html');
  const checks = await page.evaluate(async () => {
    const tests = [];
    const check = (name, ok) => tests.push([name, Boolean(ok)]);
    const pieces = [0.01, 0.001];
    const good = { verdict: 'PUBLISHED', to: 'SAT', pieces: pieces.map((piece, i) =>
      ({piece, txid: 'transfer-' + i, swap_id: 'order-' + i})) };
    async function run(k, receipt, mode = 'normal', target = 'SAT') {
      const multi = !['btc','xmr'].includes(k);
      const amount = multi ? 0.011 : mode === 'fractional' ? 0.010000001 : 0.01;
      const coin = k.toUpperCase();
      window.submissions = [];
      window.receipt = receipt;
      window.quote = { to: target, [k]: amount, send_usd: 45, receive_sat: 1, swap_usd: 45, fee_usd: 1 };
      if (k === 'btc') {
        window.priced = null;
        window.miner = mode === 'missing miner fee' ? undefined : 308;
        const sweep = target === 'USDm' ? 0 : 2000;
        Object.assign(window.quote,{send_usd:1000,usd_per_btc:100000,deposit_sats:1000000+sweep,
          sweep_sats:mode==='wrong sweep'?1:sweep});
        if (receipt) window.receipt={sent_sats:1000000+sweep,fee_sats:308,...receipt};
      }
      if (multi) Object.assign(window.quote, { pieces, pieces_n: 2, ['swap_' + k]: amount,
        ['kept_' + k]: 0, ['fee_' + k]: 0.00001, piece_fee_atomic: k === 'eth' ? '5000000000000' : '5000', piece_fee_is_max: k === 'eth' });
      if (mode === 'wrong target') window.quote.to = 'BAD';
      if (mode === 'wrong amount') window.quote[multi ? 'swap_' + k : k] = 99;
      if (mode === 'wrong count') window.quote.pieces_n = 1;
      if (mode === 'unexpected pieces') Object.assign(window.quote, { pieces: [], pieces_n: 0 });
      state[k + 'SwapTo'] = target;
      if (k === 'btc') await btcSwapForm();
      else if (k === 'xmr') await xmrSwapForm();
      else await coinSwapForm({ id:k, coin, chain:coin, key:k, digits:9,
        quote:'wallet_' + k + '_swap_quote', swap:'wallet_' + k + '_swap', render: () => {} });
      const el = p => document.getElementById(k + 'Swap' + p);
      el('Amt').value = String(amount);
      const actions = [el('Go').onclick()];
      if (mode === 'edited') el('Amt').value = '0.2';
      if (mode === 'double') actions.push(el('Go').onclick());
      await new Promise(resolve => setTimeout(resolve, 0));
      const dialogs = [...document.querySelectorAll('.confirm-dialog')];
      const terms = dialogs[0]?.innerText.replace(/\s+/g,' ') || '';
      if (mode === 'changed during confirmation') el('Amt').value = '0.25';
      for (const d of dialogs) d.querySelector('[data-confirm="' + (mode === 'cancel' ? 'no' : 'yes') + '"]').click();
      await Promise.all(actions);
      return { status:el('Status').textContent, ok:el('Status').classList.contains('ok'),
        sends:window.submissions.length, dialogs:dialogs.length, ready:!el('Go').disabled,
        terms, priced:window.priced, request:window.submissions[0]?.args };
    }
    const uncertain = x => !x.ok && x.sends === 1 && /may have|may already/i.test(x.status) && !/not swapped/i.test(x.status);
    for (const k of ['eth','sol','zec']) {
      const valid = await run(k, {...good, ['kept_' + k]:0});
      check(k + ' complete receipt awaits settlement', valid.ok && valid.sends === 1 && /pending|await/i.test(valid.status));
    }
    const eth = {...good, kept_eth:0};
    for (const [name, bad] of Object.entries({
      interrupted:null, rejected:{...eth, verdict:'REJECTED'}, empty:{...eth, pieces:[]},
      partial:{...eth, pieces:eth.pieces.slice(0,1)}, wrongTarget:{...eth,to:'BTC'},
      wrongChange:{...eth, kept_eth:1}, changed:{...eth, pieces:[eth.pieces[0],{...eth.pieces[1],piece:0.01}]},
      duplicate:{...eth,pieces:[eth.pieces[0],{...eth.pieces[1],txid:eth.pieces[0].txid}]},
      duplicateOrder:{...eth,pieces:[eth.pieces[0],{...eth.pieces[1],swap_id:eth.pieces[0].swap_id}]}
    })) check(name + ' is never a confirmed submission', uncertain(await run('eth',bad)));
    const btcReceipt={to:'SAT',verdict:'PUBLISHED',txid:'tx',swap_id:'swap'};
    for (const target of ['SAT','XMR','USDm']) {
      const r=await run('btc',{...btcReceipt,to:target,plan:{plan_id:'sample'}},'normal',target);
      const sweep=target==='USDm'?0:2000, deposit=1000000+sweep;
      check(target+' prices the full Bitcoin deposit',r.ok && r.priced===deposit && r.request.sendSats===deposit &&
        r.request.feeSats===308 && r.request.changeSats===2000000-deposit-308);
      check(target+' exact BTC debit and rounded costs',r.terms.includes('Bitcoin network fee $0.31') &&
        r.terms.includes(sweep?'0.01002308 BTC':'0.01000308 BTC') &&
        r.terms.includes(sweep?'$1,002.31':'$1,000.31') && r.terms.includes('Bitcoin sweep fee')===!!sweep);
    }
    for(const mode of ['fractional','wrong sweep','missing miner fee']) {
      const r=await run('btc',btcReceipt,mode);
      check('BTC refuses '+mode,!r.sends&&!r.dialogs&&!r.ok);
    }
    for (const change of [{sent_sats:1000000},{fee_sats:309}]) {
      check('BTC uncertain on changed '+Object.keys(change)[0],uncertain(await run('btc',{...btcReceipt,...change})));
    }
    for (const k of ['btc','xmr','eth']) {
      const r = k === 'eth' ? eth : {to:'SAT', verdict:'PUBLISHED', txid:'tx', swap_id:'swap'};
      const twice = await run(k,r,'double');
      check(k + ' repeated tap has one confirmation and one submission', twice.ok && twice.sends === 1 && twice.dialogs === 1 && twice.ready);
      const cancelled = await run(k,r,'cancel');
      check(k + ' cancellation sends nothing', !cancelled.ok && !cancelled.sends && cancelled.ready);
      const changed = await run(k,r,'changed during confirmation');
      check(k + ' approval cannot submit an edited form', changed.dialogs === 1 && !changed.sends && !changed.ok && changed.ready);
      for (const mode of ['wrong target','wrong amount','edited', ...(k === 'eth' ? ['wrong count'] : ['unexpected pieces'])]) {
        const bad = await run(k,r,mode);
        check(k + ' refuses quote with ' + mode, !bad.dialogs && !bad.sends && !bad.ok && bad.ready);
      }
      if (k !== 'eth') {
        check(k + ' missing transfer reference', uncertain(await run(k,{...r,txid:' '})));
        check(k + ' missing order reference', uncertain(await run(k,{...r,swap_id:null})));
        check(k + ' wrong output', uncertain(await run(k,{...r,to:'USDm'})));
        const mint = await run(k,k === 'btc' ? {verdict:'PUBLISHED',to:'USDm',plan:{plan_id:'MIX-TEST'},txid:'tx'} : {...r,to:'USDm'},'normal','USDm');
        check(k + ' reserve submission awaits settlement', mint.ok && mint.sends === 1 && /pending|await/i.test(mint.status));
      }
    }
    for (const receipt of [eth, {...eth, pieces:[]}, null]) {
      window.receipt = receipt;
      window.quote = {to:'SAT', pieces, pieces_n:2, swap_eth:0.011, kept_eth:0, fee_eth:0.00001, swap_usd:45, fee_usd:1,
        piece_fee_atomic:'5000000000000', piece_fee_is_max:true};
      const rows = document.createElement('div');
      const order = doBuySatFromHolding('ETH',0.011,rows).catch(e => { rows.textContent = e.message; });
      await new Promise(resolve => setTimeout(resolve, 0));
      document.querySelector('.confirm-dialog [data-confirm="yes"]')?.click();
      await order;
      check('SAT buy ' + (receipt === eth ? 'pending' : receipt ? 'empty' : 'interrupted'), receipt === eth
        ? /pending|await/i.test(rows.textContent) : /may have|may already/i.test(rows.textContent));
    }
    return tests;
  });
  for (const [id, to, prefix] of [['btcSwapStatus','USDm','✓ Swap to USDm sent'],['xmrSwapStatus','USDm'],['solSwapStatus','SAT']]) {
    const args = [id, to, prefix];
    checks.push([id + ' driver reads the real submission', await page.evaluate(nativeSwapStatus, args) === 'sent']);
    checks.push([id + ' driver refuses another target', !await page.evaluate(nativeSwapStatus, [id, 'OTHER'])]);
  }
  checks.push(['driver distinguishes a quote error', await page.evaluate(nativeSwapStatus, ['ethSwapStatus','SAT']) === 'error']);
  for (const [name, ok] of checks) console.log(ok ? 'ok' : 'FAIL', name);
  console.log(checks.filter(([,ok]) => ok).length + '/' + checks.length + ' synthetic wallet checks passed');
  assert.equal(checks.filter(([,ok]) => !ok).length, 0);
} finally { await browser.close(); }
