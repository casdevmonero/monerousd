// Synthetic local replies only. A refund receipt does not prove a foreign-chain credit.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { refundRecorded } from './settlement.mjs';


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
  page.setDefaultTimeout(2500);
  await page.addInitScript(() => {
    window.__TAURI__ = {core:{invoke:async(cmd,args) => {
      if (cmd === 'wallet_asset_price') return {usd:args.asset === 'BTC' ? 10000 : 250};
      if (cmd === 'wallet_reclaim_deposit_quote') { rig.quotes.push(args.swapId); return rig.quote; }
      if (cmd === 'wallet_reclaim_deposit') { rig.requests.push(args.swapId); return rig.reply; }
      if (cmd === 'wallet_swap_history') return {swaps:[]};
      throw Error('offline');
    }},event:{listen:async () => () => {}}};
  });
  await page.goto(origin+'/index.html');
  const results = await page.evaluate(async () => {
    showScreen('screen-home');
    switchView('buy');
    const failures = [];
    let count = 0;
    const check = (ok,why) => {count++; if (!ok) failures.push(why);};
    const dest = 'a'.repeat(95);
    const el = id => document.getElementById(id);
    const run = async (monero,patch={},response={},mode='approve') => {
      const id = 'order-' + count;
      const asset = monero ? 'XMR' : 'BTC', n = monero ? '123456789013' : '10001';
      const row = {swap_id:id,asset,deposit_atomic:Number(n),deposit_address:'synthetic',status:'cancelled',
        pay_usd:2,usdm_out:1,deposit_quote:{asset,atomic:n,decimals:monero ? 12 : 8},
        ...(monero ? {xmr_way_back:{refund_to:dest,reclaim_atomic:null}} : {depositor_index:0})};
      const terms = monero ? {to:dest,piconero:Number(n),amount_atomic:n,fee_piconero:1011,fee_from_amount:true,asked:false}
        : {sats:10001,fee_sats:101,keep_sats:9900,dust:false,confirmations:1008,refund_blocks:1008};
      const receipt = monero ? {reclaiming:true,piconero:Number(n),amount_atomic:n,to:dest}
        : {reclaimed:true,txid:'ab'.repeat(32),to:'vault',sats:9900,fee_sats:101};
      window.rig = {quotes:[],requests:[],quote:{swap_id:id,asset,opens_in_blocks:0,...terms,...patch},
        reply:{swap_id:id,asset,...receipt,...response}};
      state.activeSwap = id;
      renderSwapCard(row);
      const button = el('btnReclaimDeposit');
      const pending = button.onclick();
      if (mode === 'double') button.click();
      const flush = () => new Promise(resolve => setTimeout(resolve,0));
      await flush();
      const dialog = document.querySelector('.confirm-dialog');
      const text = dialog?.innerText || '';
      if (mode === 'change') state.activeSwap = 'different-order';
      if (dialog) dialog.querySelector('[data-confirm="'+(mode==='cancel'?'no':'yes')+'"]').click();
      await flush();
      if (document.querySelector('.confirm-dialog')) document.querySelector('.confirm-dialog [data-confirm="no"]').click();
      await pending;
      const msg = el('reclaimMsg')?.textContent || '';
      return {text,msg,asked:rig.requests.length,quotes:rig.quotes.length,id,row};
    };
    for (const xmr of [false,true]) {
      const r = await run(xmr);
      check(r.asked === 1 && r.text.includes(r.id), 'review names the selected order '+xmr);
      check(!/✓|went back/.test(r.msg) && /refund unverified/i.test(r.msg),'publication is pending '+xmr);
      if (xmr) {
        check(r.text.includes('0.123456789013 XMR') && r.text.includes('0.000000001011 XMR') &&
          r.text.includes('0.123456788002 XMR') && r.text.includes(dest),'gross, fees, estimated net and full destination');
      } else {
        check(r.text.includes('0.000099 BTC') && r.text.includes('0.00000101 BTC') && r.text.includes('$0.02'),
          'exact vault return and fee rounded up');
      }
      renderSwapCard({...r.row,status:'reclaimed'});
      const card = el('buyRows').textContent;
      check(/refund unverified/i.test(card) && !/✓ Reclaimed|went back/.test(card),'no false completion '+xmr);
      for (const mode of ['cancel','change','double']) {
        const rr = await run(xmr,{},{},mode);
        check(rr.quotes === 1 && rr.asked === (mode === 'double' ? 1 : 0), mode+' '+xmr);
      }
      for (const patch of [{swap_id:'other'}, {asset:'other'}, ...(xmr ?
          [{to:'b'.repeat(95)}, {asked:true}, {amount_atomic:'123456789014'}, {fee_piconero:0}, {fee_piconero:123456789013}] :
          [{fee_sats:102},{keep_sats:9901},{confirmations:1007},{opens_in_blocks:1},{dust:true}])]) {
        const bad = await run(xmr,patch);
        check(!bad.text && !bad.asked,'wrong quote '+JSON.stringify(patch));
      }
      for (const patch of [{swap_id:'other'}, {asset:'other'}, ...(xmr ?
          [{reclaiming:false},{amount_atomic:'123456789014'},{to:'b'.repeat(95)}] :
          [{reclaimed:false},{sats:9901},{fee_sats:102},{txid:'0'.repeat(64)}])]) {
        const bad = await run(xmr,{},patch);
        check(bad.asked === 1 && /uncertain/i.test(bad.msg),'wrong receipt '+JSON.stringify(patch));
      }
    }
    return {count,failures};
  });
  console.log('Synthetic refund checks',results.count,'failed',results.failures.length,results.failures.slice(0,10));
  assert.deepEqual(errors,[]);
  assert.deepEqual(results.failures,[]);
  for (const asset of ['BTC','XMR']) {
    const xmr = asset === 'XMR', id = 'local-order', to = 'a'.repeat(95), txid = 'ef'.repeat(32);
    const common = {asset,swap_id:id};
    const terms = xmr ? {asked:false,fee_from_amount:true,amount_atomic:'10001',fee_piconero:100,
      piconero:10001,to} : {dust:false,sats:10001,keep_sats:9900,fee_sats:101,confirmations:1008,refund_blocks:1008};
    const receipt = xmr ? {reclaiming:true,amount_atomic:'10001',piconero:10001,to} :
      {reclaimed:true,sats:9900,fee_sats:101,txid,to:'vault'};
    const commands = [
      {cmd:'wallet_reclaim_deposit_quote',request:{swapId:id},reply:{...common,...terms,opens_in_blocks:0}},
      {cmd:'wallet_reclaim_deposit',request:{swapId:id},reply:{...common,...receipt}}
    ];
    const row = {...common,status:'reclaimed',deposit_atomic:10001,...(xmr ?
      {xmr_way_back:{reclaim_atomic:10001,refund_to:to}} : {reclaim:[0,txid]})};
    const recorded = (requests,rows) => refundRecorded(requests,rows,id,asset,true);
    assert.ok(recorded(commands,[row]));
    assert.ok(!recorded(commands,[row,row]));
    assert.ok(!recorded([...commands,commands[1]],[row]));
    assert.ok(!recorded(commands,[{...row,status:'minted'}]));
    assert.ok(!recorded(commands,[{...row,swap_id:'other'}]));
    assert.ok(!recorded(commands,[{...row,reclaim:[0,'aa'.repeat(32)],xmr_way_back:{reclaim_atomic:10000,refund_to:to}}]));
    for (const bad of [{asset:'other'},{swap_id:'other'},xmr ? {piconero:10002} : {sats:9901}]) {
      const copy = structuredClone(commands);
      Object.assign(copy[1].reply,bad);
      assert.ok(!recorded(copy,[row]));
    }
  }
  console.log('PASS refund requests and recorded orders, including wrong and duplicate receipts');
} finally { await browser.close(); }
