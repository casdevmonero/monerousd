// Isolated shipped-page check. No node, seed material or external requests.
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
  await page.route('**/*', route => {
    const u = new URL(route.request().url());
    const file = path.resolve(dist, '.' + u.pathname);
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path:file });
  });
  await page.addInitScript(() => {
    window.__SAT_STATUS_LOADED = true;
    window.scopeTest = {wallet:null, requests:[], prices:[]};
    for (const id of ['btc', 'xmr', 'eth', 'sol', 'zec']) {
      localStorage.setItem('musd.held.' + id, JSON.stringify({amt:91}));
      localStorage.setItem('musd.px.' + id.toUpperCase(), JSON.stringify({usd:100}));
    }
    window.__TAURI__ = {core:{invoke:async (cmd,args) => {
      if (scopeTest.respond?.[cmd]) return scopeTest.respond[cmd](args);
      if (cmd === 'wallet_saved') return {open:scopeTest.wallet, wallets:[]};
      if (cmd === 'wallet_open_saved') { scopeTest.wallet = args.id; return {}; }
      if (cmd === 'wallet_lock') { scopeTest.wallet = null; return {}; }
      if (cmd === 'wallet_address') {
        if (scopeTest.delayAddress) return new Promise(resolve => { scopeTest.deliver = resolve; });
        return {address:'receive-' + scopeTest.wallet};
      }
      if (cmd === 'wallet_qr_svg') {
        if (scopeTest.delayQr) return new Promise(resolve => { scopeTest.qr = resolve; });
        return '<svg data-receive="' + args.data + '"></svg>';
      }
      if (cmd === 'wallet_my_username') return {owned:true, name:'name-' + scopeTest.wallet};
      if (cmd === 'wallet_asset_price') return new Promise(resolve => scopeTest.prices.push(resolve));
      const id = /^wallet_(btc|xmr|eth|sol|zec)_holding$/.exec(cmd)?.[1];
      if (id) return new Promise((resolve,reject) => {
        scopeTest.requests.push({id, wallet:scopeTest.wallet, resolve, reject});
      });
      throw new Error('offline');
    }}, event:{listen:async () => () => {}}};
  });
  await page.goto(origin + '/index.html');
  const result = await page.evaluate(async () => {
    const a = 'a'.repeat(16), b = 'b'.repeat(16);
    const ids = ['btc','xmr','eth','sol','zec'];
    const field = id => ['btc','xmr'].includes(id) ? id + 'Holding' : id;
    const el = (id, part) => document.getElementById(field(id) + part);
    const flush = () => new Promise(resolve => setTimeout(resolve, 0));
    const read = () => ids.map(id => ({
      amount:el(id,'Amt').textContent, usd:el(id,'Usd').textContent, panel:el(id,'Panel').textContent,
      address:state[field(id)]?.receive_address || '', total:_totalParts.get(id)?.usd ?? null,
      held:!!_shelfHeld[id]
    }));
    const respond = (rows, n) => rows.forEach(r => r.resolve({
      [r.id]:n, sats:n*1e8, receive_address:'local-'+n
    }));
    await openSavedWallet(a);
    await flush();
    const legacy = read();
    respond(scopeTest.requests.splice(0), 2);
    await flush();
    const first = read();
    scopeTest.delayQr = true;
    await loadReceive();
    scopeTest.delayQr = false;
    scopeTest.delayAddress = true;
    const previous = loadReceive();
    scopeTest.delayAddress = false;
    for (const id of ids) el(id,'Panel').textContent = 'old receive address';
    for (const render of [renderBtcHolding,renderXmrHolding,renderEthHolding,renderSolHolding,renderZecHolding]) render(true);
    const delayed = scopeTest.requests.splice(0);
    await openSavedWallet(b);
    await flush();
    const second = read();
    const address = () => document.getElementById('homeAddress').textContent;
    const cleared = !address().includes(a) && !document.getElementById('recvUsername').textContent.includes(a);
    await loadReceive();
    scopeTest.qr('<svg data-receive="previous"></svg>');
    await flush();
    const oldQr = document.querySelector('#recvQr svg')?.dataset.receive !== 'receive-' + b;
    scopeTest.deliver({address:'receive-' + a});
    await previous;
    const correct = address() === 'receive-' + b;
    const reads = scopeTest.requests.splice(0);
    respond(reads, 3);
    await flush();
    respond(delayed.slice(0,3), 7);
    delayed.slice(3).forEach(r => r.reject(new Error('older wallet')));
    scopeTest.prices.splice(0).forEach(resolve => resolve({usd:150}));
    await flush();
    const late = read();
    await logoutWallet();
    const locked = read();
    await openSavedWallet(a);
    await flush();
    const reopened = read();
    return {legacy, first, second, late, locked, reopened, cleared, oldQr, correct,
      delayed:delayed.length, reads:reads.filter(r => r.wallet === b).length};
  });
  const blank = r => !r.address && !r.panel && !r.held && r.total === null && !/\d/.test(r.amount + r.usd);
  assert.ok(result.legacy.every(blank), 'unscoped device amounts appeared in the first wallet');
  assert.ok(result.first.every(r => r.total === 200 && r.address === 'local-2'));
  assert.equal(result.delayed, 5);
  assert.ok(result.second.every(blank), 'old address, balance or shelf carried into the next wallet');
  assert.ok(result.cleared && result.correct && !result.oldQr, 'Receive retained a previous wallet identity');
  assert.equal(result.reads, 5, 'new wallet waited on previous reads');
  assert.ok(result.late.every(r => r.total === 450 && r.address === 'local-3' && r.held));
  assert.ok(result.locked.every(blank), 'lock retained a native balance');
  assert.ok(result.reopened.every(r => r.total === 300 && !r.address && r.held), 'same wallet lost instant prices');
  assert.deepEqual(errors, []);
  console.log('PASS five native cards across restore, wallet switch, delayed replies, lock and reopen');
  const cases = await page.evaluate(async () => {
    const rig = scopeTest, tag = '54'.repeat(24), a = 'a'.repeat(16), b = 'b'.repeat(16);
    const get = id => document.getElementById(id), field = get('sendAmountField');
    const usd = field.querySelector('.amt-usd'), coin = get('sendAmount'), choice = get('sendAsset');
    const dest = get('sendTo'), status = get('sendStatus'), btn = get('btnSend'), max = field.querySelector('.amt-max');
    const tick = () => new Promise(resolve => setTimeout(resolve,0));
    const submitted = [], checks = [];
    const check = (name,ok) => checks.push([name,!!ok]);
    const balance = {balance_verified:true, verdict:'verified', atomic:500000000, final_atomic:500000000, usdm:5,
      pending_atomic:0, pending_usdm:0, settling_atomic:0, settling_usdm:0, pending_change_atomic:0,
      pending_change_usdm:0, confirming_atomic:0, assets:{[tag]:3}, assets_atomic:{[tag]:300000000},
      max_send_atomic:{[tag]:300000000}, asset_send_fee_usdm:0.002};
    const quote = args => ({asset:args.assetTagHex, atomic:args.atomic, pieces:1,
      max_fee_atomic:args.assetTagHex === 'USDM' ? 100000 : 200000});
    rig.respond = {
      wallet_balance:() => rig.wallet === a ? balance : rig.other || {verdict:'degraded',balance_verified:false},
      wallet_support_fee:() => ({on:false}), wallet_asset_send_quote:quote,
      wallet_send_asset:() => { submitted.push(rig.wallet); return new Promise(r => {rig.release = r;}); },
      wallet_send:() => { submitted.push(rig.wallet); return {}; }
    };
    const select = asset => { choice.value = asset; choice.dispatchEvent(new Event('change')); };
    const prepare = async asset => {
      await openSavedWallet(a);
      state.view = 'send';
      await loadSend();
      select(asset);
      await tick();
      dest.value = 'synthetic-payee';
      coin.value = '1.25';
    };
    const review = async () => {
      btn.click();
      for (let i=0; i<15 && !document.querySelector('[data-confirm=yes]'); i++) await tick();
      const yes = document.querySelector('[data-confirm=yes]');
      if (!yes) throw Error('Missing Send review ' + status.textContent);
      return yes;
    };
    const blank = () => choice.value === 'USDM' && choice.options.length === 2 && !field.dataset.tag &&
      !coin.value && !usd.value && !coin.readOnly && !coin.hidden && usd.hidden && !dest.value &&
      !field.classList.contains('amt-nft') && field.dataset.ticker === 'USDm' && !status.textContent &&
      !status.dataset.balanceHint && !btn.dataset.busy && !document.querySelector('.confirm-dialog') &&
      get('heldAssetsCard').hidden && !get('heldAssets').children.length;
    await prepare('tag:' + tag);
    check('asset present before switch', choice.value === 'tag:' + tag && !get('heldAssetsCard').hidden);
    const yes = await review();
    status.dataset.balanceHint = 'prior balance';
    let finish;
    rig.respond.wallet_open_saved = ({id}) => new Promise(resolve => {finish = () => {rig.wallet=id;resolve({});};});
    const switching = openSavedWallet(b);
    check('no old approval, holdings or draft during open', blank());
    finish();
    await switching;
    delete rig.respond.wallet_open_saved;
    check('unverified second wallet starts empty', blank());
    yes.click();
    await tick();
    check('detached approval cannot submit or update the second wallet', blank() && !submitted.length);
    await prepare('USDM');
    const cash = await review();
    await logoutWallet();
    check('lock dismisses cash review', blank());
    cash.click();
    await tick();
    check('detached cash approval stays cancelled', !submitted.length);
    await prepare('SAT');
    usd.value = '27.19';
    field.dataset.mode = 'usd'; coin.hidden = true; usd.hidden = false;
    select('tag:' + tag);
    check('switching out of dollar entry uses fresh token units', !coin.hidden && usd.hidden && !usd.value &&
      !coin.value && field.dataset.mode === 'coin' && field.querySelector('.amt-unit').textContent === choice.selectedOptions[0].dataset.symbol);
    await logoutWallet();
    check('lock clears both entry modes', blank());
    await prepare('tag:' + tag);
    const approve = await review();
    approve.click();
    await tick();
    if (submitted.length !== 1 || submitted[0] !== a || !rig.release) throw Error('Expected one synthetic submission');
    await openSavedWallet(b);
    check('old pending submission does not occupy new Send button', !btn.dataset.busy && !btn.disabled);
    rig.other = {...balance, assets:{}, assets_atomic:{}, max_send_atomic:{['0'.repeat(48)]:499900000}};
    state.view = 'send';
    await loadSend();
    dest.value = 'second-payee'; coin.value = '1.5';
    const pending = await review(), message = status.textContent;
    rig.release({});
    await tick();
    check('old reply cannot unlock a new in-flight payment', pending.isConnected && btn.dataset.busy && btn.disabled &&
      status.textContent === message && coin.value === '1.5' && dest.value === 'second-payee');
    document.querySelector('[data-confirm=no]').click();
    await tick();
    check('new wallet controls its own review', !btn.dataset.busy && !btn.disabled && submitted.length === 1);
    await logoutWallet();
    await prepare('tag:' + tag);
    rig.respond.wallet_asset_send_quote = args => new Promise(resolve => {rig.completeMax = () => resolve(quote(args));});
    max.click();
    await tick();
    if (!rig.completeMax) throw Error('Expected delayed Max quote');
    const previousMax = rig.completeMax;
    await openSavedWallet(b);
    state.view = 'send';
    await loadSend();
    check('new wallet owns its Max control', !max.disabled && !max.classList.contains('busy'));
    const line = field.querySelector('.amt-avail');
    max.click();
    await tick();
    if (previousMax === rig.completeMax) throw Error('Second Max quote did not start');
    const next = line.textContent;
    previousMax();
    await tick();
    check('old Max cannot change new amount or enable next request', max.disabled && max.classList.contains('busy') &&
      line.dataset.max === '1' && line.textContent === next && !coin.value);
    rig.completeMax();
    await tick();
    check('only the new Max fills this wallet', !max.disabled && coin.value === '4.999' && line.textContent.includes('4.999 USDm'));
    // The core has opened A. Its response reaches the page only after a
    // later successful lock. Neither a late success nor a late error owns Home.
    for (const ok of [true, false]) {
      await openSavedWallet(b);
      let finishOpen;
      rig.respond.wallet_open_saved = ({id}) => new Promise((resolve,reject) => {
        rig.wallet = id;
        finishOpen = () => ok ? resolve({}) : reject(Error('synthetic failure'));
      });
      const previous = openSavedWallet(a);
      await logoutWallet();
      check('lock releases opening state before the delayed ' + (ok ? 'reply' : 'error'), !state.openingWallet);
      finishOpen();
      await previous;
      await tick();
      check('lock survives delayed open ' + (ok ? 'reply' : 'error'), !rig.wallet && !state.holdings &&
        get('screen-home').classList.contains('hidden') && !get('screen-welcome').classList.contains('hidden') && blank());
      delete rig.respond.wallet_open_saved;
    }
    return checks;
  });
  for (const [name,ok] of cases) console.log(ok?'PASS':'FAIL',name);
  assert.deepEqual(cases.filter(([,ok])=>!ok),[]);
  assert.deepEqual(errors,[]);
} finally { await browser.close(); }
