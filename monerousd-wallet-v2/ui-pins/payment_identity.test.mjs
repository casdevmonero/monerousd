// Synthetic replies and virtual time only. Exercise the wallet's shipped Pay and Receive views.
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
  page.setDefaultTimeout(2900);
  await page.clock.install({time:new Date('2026-01-01T00:00:00Z')});
  await page.clock.pauseAt(new Date('2026-01-01T00:00:02Z'));
  await page.addInitScript(() => {
    const rig = window.rig = {calls:[], name:null, delay:0, address:'abcdef-synthetic-1234'};
    window.__TAURI__ = {core:{invoke:async (cmd,args) => {
      rig.calls.push(cmd);
      if (cmd === 'wallet_saved') return {open:'a'.repeat(16),wallets:[]};
      if (cmd === 'wallet_balance') {
        if (rig.offline) throw Error('balance unavailable');
        return {balance_verified:false,verdict:'degraded'};
      }
      if (cmd === 'wallet_address') {
        if (rig.noAddress) throw Error('unavailable');
        return {address:rig.address};
      }
      if (cmd === 'wallet_my_username') {
        const name = rig.name;
        if (rig.delay) await new Promise(r => setTimeout(r,rig.delay));
        if (rig.noName) throw Error('identity unavailable');
        return {name,owned:!!name};
      }
      if (cmd === 'wallet_qr_svg') return '<svg data-mark="'+args.data+'"></svg>';
      throw Error('offline');
    }},event:{listen:async () => () => {}}};
  });
  await page.goto(origin+'/index.html');
  const failures = [];
  const check = (pass,why,obs) => { if (!pass) failures.push([why,obs]); };
  await page.evaluate(async () => {
    await openNativeHoldings();
    showScreen('screen-home');
    state.view = 'send';
    rig.calls = [];
    // A saved wallet trace reported one 2556 ms name lookup. Use a fixed
    // delay on every synthetic lookup so serial requests are measurable.
    rig.delay = 2556;
    rig.start = performance.now();
    rig.task = loadSend().then(() => { rig.elapsed = performance.now() - rig.start; });
  });
  await page.clock.runFor(5300);
  const observe = () => page.evaluate(() => {
    const el = id => document.getElementById(id);
    const count = cmd => rig.calls.filter(c => c === cmd).length;
    return {
      names:count('wallet_my_username'), addresses:count('wallet_address'), balances:count('wallet_balance'),
      qrReads:count('wallet_qr_svg'), holder:el('dcHolder').textContent, label:el('myUsernameBox').textContent,
      handle:state.myUsername, receive:el('recvUsername').textContent, hidden:el('recvName').hidden,
      copy:!el('btnCopyAddr').disabled, address:el('homeAddress').textContent,
      qr:el('recvQr').querySelector('svg')?.dataset.mark, elapsed:rig.elapsed
    };
  });
  let s = await observe();
  console.log('Synthetic Pay lookups',s.names,'address reads',s.addresses,'balance scans',s.balances,'elapsed virtual ms',s.elapsed);
  check(s.names === 1 && s.addresses === 1 && s.balances === 1 && s.elapsed <= 2560 && s.qrReads === 1,
    'one post-scan address and ownership read',s);
  check(s.holder === 'abcdef…1234' && s.hidden && s.copy && s.qr === s.address,'unclaimed',s);
  await page.evaluate(async () => {
    rig.delay = 0; rig.name = 'first'; rig.calls = [];
    await loadSend();
  });
  s = await observe();
  check(s.names === 1 && s.addresses === 1 && s.qrReads === 0 && s.holder === '@first' && s.label.includes('@first') &&
    s.handle === 'first' && s.receive === '@first' && !s.hidden,'same address, new name',s);
  await page.evaluate(async () => { rig.noName = true; await loadSend(); rig.noName = false; });
  s = await observe();
  check(!s.handle && s.hidden && !s.receive && !s.label && s.holder === 'abcdef…1234','unavailable ownership',s);
  await page.evaluate(() => {
    rig.delay = 1000; rig.name = 'late'; rig.pending = loadSend();
  });
  await page.clock.runFor(50);
  await page.evaluate(async () => {
    rig.name = 'current'; rig.delay = 0; await loadReceive();
  });
  await page.clock.runFor(1100);
  s = await observe();
  check(s.handle === 'current' && s.receive === '@current' && s.holder === '@current' && s.label.includes('@current'),
    'obsolete Pay reply after Receive refreshed',s);
  await page.evaluate(async () => {
    rig.name = null; rig.address = 'rotate-synthetic-5678'; rig.calls = [];
    await renderUsdBalance();
  });
  s = await observe();
  check(s.addresses === 1 && s.qrReads === 1 && s.address === 'rotate-synthetic-5678' && s.qr === s.address &&
    s.holder === 'rotate…5678' && !s.handle && s.hidden && !s.receive, 'post-payment address rotation',s);
  await page.evaluate(async () => {
    rig.offline = true; rig.noAddress = true; await loadSend();
  });
  s = await observe();
  check(!s.copy && !s.qr && !s.holder.includes('rotate'), 'offline balance and unavailable address',s);
  await page.evaluate(() => {
    rig.delay = 500; rig.name = 'previous'; rig.offline = false; rig.noAddress = false; rig.pending = loadSend();
  });
  await page.clock.runFor(50);
  await page.evaluate(() => { resetWalletSessionState(); });
  await page.clock.runFor(1200);
  s = await observe();
  check(!s.copy && !s.holder && !s.handle && !s.receive && !s.qr && !s.label,'wallet switch',s);
  assert.deepEqual(errors,[]);
  if (failures.length) console.log(JSON.stringify(failures));
  assert.equal(failures.length,0);
  console.log('PASS Pay and Receive identity, rotation, delayed responses, failures and switch');
} finally { await browser.close(); }
