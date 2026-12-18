// ⭐ AMOUNT-BOX + TOTAL-USD PIN (lane o1, 2026-12-02; user that day: "add a "max" button to the amount boxes for all assets that allows
// you to send the max for that asset minus fees … make the coin balance you hold noticeable like on metamask … add a usd conversion for
// sending held assets so they can send in usd … the amount spendable should also show the live usd value … the value of all assets …
// should show up as the total balance in the amount of dollars" · "the wallet should be able to send your max usdm balance").
// The SHIPPED page (dist/, served as the app serves it) runs in headless Chromium with a stand-in wallet core that answers like the real
// one (the reply keys of lib.rs `wallet_balance` and holdings.rs `wallet_btc_holding` / `wallet_coin_max`). It asserts what a person sees:
//   A  the hero's big figure is everything held in dollars: 25 USDm + 0.0125 BTC at $100,000 = $1,275.00; USDm stays its own line;
//   B  the Bitcoin row's amount and dollars are there, and its Send form says what is spendable in BTC and in dollars;
//   C  Max fills the most the send door admits (the core's `wallet_coin_max`), and names the fee in dollars;
//   D  a ⇅ flip takes dollars: $50 typed fills 0.0005 BTC into the box the form reads (`#btcSendAmt`);
//   E  the Send page uses the quoted fee for the three inputs at the exact USDm maximum.
// The full-stack proof against real nodes is the live UI flow (driver.mjs `send_max`); this pin decides the page's own behaviour in
// seconds. Run: node ui-pins/amount_box.test.mjs [dist-dir]   (exit 0 = all pass). Red first: on the page before AMOUNT-BOX it FAILS.
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const DIST = path.resolve(process.argv[2] || path.join(here, '..', 'dist'));
const require = createRequire(import.meta.url);
function playwrightCore() {
  if (process.env.MONEROUSD_PLAYWRIGHT_CORE) return process.env.MONEROUSD_PLAYWRIGHT_CORE;
  for (let d = here; d !== path.dirname(d); d = path.dirname(d)) {
    const c = path.join(d, 'monerousd-ide/node_modules/playwright-core');
    if (fs.existsSync(path.join(c, 'package.json'))) return c;
  }
  for (const c of ['/Users/<user>/Desktop/connect/monerousd-ide/node_modules/playwright-core']) if (fs.existsSync(c)) return c;
  throw new Error('playwright-core not found: set MONEROUSD_PLAYWRIGHT_CORE');
}
const { chromium } = require(playwrightCore());
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json', '.woff2': 'font/woff2' };
const ORIGIN = 'http://wallet.pin';

const SAT_TAG = '5341540000000000' + '0'.repeat(32), TOKEN_TAG = '544f4b0000000000' + '1'.repeat(32);
const results = [];
const check = (name, ok, seen) => { results.push({ name, ok: !!ok }); console.log((ok ? 'PASS ' : 'FAIL ') + name + ': ' + JSON.stringify(seen)); };

const browser = await chromium.launch({ headless: true });
const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
ctx.setDefaultTimeout(8000);
await ctx.route('**/*', async (route) => {
  const u = new URL(route.request().url());
  if (u.origin !== ORIGIN) return route.abort();
  const file = path.join(DIST, path.normalize(decodeURIComponent(u.pathname === '/' ? '/index.html' : u.pathname)));
  if (!file.startsWith(DIST + path.sep)) return route.abort();
  try { return route.fulfill({ status: 200, body: fs.readFileSync(file), contentType: MIME[path.extname(file)] || 'application/octet-stream' }); }
  catch (_) { return route.fulfill({ status: 404, body: '' }); }
});
const calls = [];
const submitted = [];
let wrongAmount = false;
let feeFault = '';
let assetMode = '';
let directoryReady = false;
const approvals = [];
const held = n => assetMode==='large' ? 9007199254500011 : n;
const liquid = n => assetMode==='reserved' ? 1 : held(n);
await ctx.exposeFunction('__pinInvoke', (cmd, args) => {
  calls.push(cmd);
  switch (cmd) {
    case 'node_rpc':
      if (args.path === '/dir/asset' && directoryReady && JSON.parse(args.body).tag === TOKEN_TAG) {
        return { found: true, name: 'Local collectible', kind: 'nft', symbol: 'CARD' };
      }
      return { found: false };
    case 'wallet_asset_send_quote': {
      if (feeFault === 'missing') throw new Error('no quote');
      if (args.assetTagHex === 'USDM' && args.atomic === 2499700000) return { atomic: args.atomic, pieces: 3, asset: 'USDM', max_fee_atomic: 300000 };
      const pieces = args.atomic === 600000000 ? 6 : [550000000, 13000000000].includes(args.atomic) ? 2 : 1;
      return { atomic: args.atomic, pieces, asset: args.assetTagHex, max_fee_atomic: pieces * 200000 + (feeFault === 'wrong' ? 1 : 0) };
    }
    case 'wallet_send_sat': case 'wallet_send_asset': {
      const atomic = cmd === 'wallet_send_asset' ? args.atomic : Math.round(args.amountSat * 1e8);
      submitted.push([cmd, atomic]);
      approvals.push(args.maxFeeAtomic);
      if (assetMode === 'lost') throw Error('connection lost');
      if (assetMode === 'partial') throw Error('PARTIAL: some inputs were admitted');
      if (atomic === 600000000) {
        const recipient_cms=Array.from({length:6},(_,n)=>(10+n).toString().repeat(32));
        return {verdict:'PUBLISHED',atomic,pieces:6,recipient_cms,recipient_cm:recipient_cms.at(-1)};
      }
      if (atomic === 550000000) return { verdict: 'PUBLISHED', atomic, pieces: 2, recipient_cm: 'bb'.repeat(32),
        recipient_cms: ['aa'.repeat(32), 'bb'.repeat(32)] };
      return { verdict: 'PUBLISHED', atomic: wrongAmount ? atomic + 1 : atomic, recipient_cm: 'a1'.repeat(32) };
    }
    case 'wallet_defi_book': return { quote_coin: 0 };
    // 130 SAT held in several notes (the largest 90) and 7 of a token: ANY-AMOUNT's Max is everything held of each
    case 'wallet_balance': return { usdm: 25, atomic: 2500000000, usdm_max_send: 24.997,
      max_send_atomic: { ['0'.repeat(48)]: 2499700000, [SAT_TAG]: liquid(13000000000),
        [TOKEN_TAG]: liquid(700000000) },
      assets: {}, assets_atomic: { [SAT_TAG]: held(13000000000), [TOKEN_TAG]: held(700000000) }, asset_send_fee_usdm: 0.002,
      pending_usdm: 0, pending_change_usdm: 0, settling_usdm: 0, owned_notes: 3, scanned_notes: 3, balance_verified: assetMode!=='degraded',
      pending_atomic: 0, pending_change_atomic: 0, settling_atomic: 0, confirming_atomic: 0, final_atomic: 2500000000, verdict: 'verified' };
    case 'wallet_sat_status': return { sat_tag_hex: SAT_TAG };
    case 'wallet_asset_price': return args.asset === 'BTC' ? { usd: 100000 } : Promise.reject(new Error('no certified ' + args.asset + ' price mark on the chain yet'));
    case 'wallet_btc_holding': return { coin:'BTC', btc: 0.0125, sats: 1250000, spendable_btc: 0.0125, spendable_sats:1250000,
      atomic_unit:'100000000', spendable_atomic:'1250000', arriving_sats: 0, receive_address: 'tb1qpin', network: 'regtest', usd: 1250 };
    case 'wallet_coin_max': return args.coin === 'BTC' ? { coin: 'BTC', purpose: args.purpose, max: 0.0124, fee: 0.0000084,
      atomic_unit:'100000000', max_units:'1240000', fee_units:'840', usd_per: 100000, max_usd: 1240, fee_usd: 0.84 } : Promise.reject(new Error('no ' + args.coin));
    case 'wallet_xmr_holding': case 'wallet_eth_holding': case 'wallet_sol_holding': case 'wallet_zec_holding':
      return { [cmd.split('_')[1]]: 0, ['spendable_' + cmd.split('_')[1]]: 0, usd: null };
    default: return Promise.reject(new Error('the pin answers no ' + cmd));
  }
});
await ctx.addInitScript(() => {
  window.__TAURI__ = { core: { invoke: (cmd, args) => window.__pinInvoke(cmd, args || {}) },
    event: { listen: () => Promise.resolve(() => {}) } };
});
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(String(e && e.message || e)));
await page.goto(ORIGIN + '/index.html');
await page.evaluate(() => { localStorage.clear(); openHome(); renderBalance(); });

// A — the total in dollars, USDm on its own line
const total = await page.waitForFunction(() => { const t = (document.getElementById('homeTotal') || {}).textContent || ''; return t === '$1,275.00' ? t : null; }, null, { timeout: 8000 }).then((h) => h.jsonValue()).catch(() => null);
check('A the hero totals every holding in dollars', total === '$1,275.00', total || await page.evaluate(() => (document.getElementById('homeTotal') || {}).textContent || '(no #homeTotal)'));
// Read the exact figure immediately after Home paints the total.
const usdmLine = await page.waitForFunction(() => { const t = ((document.getElementById('homeBalance') || {}).textContent || '').trim(); return /^25(\.00)?$/.test(t) ? t : null; }, null, { timeout: 5000 })
  .then((h) => h.jsonValue()).catch(() => page.evaluate(() => (document.getElementById('homeBalance') || {}).textContent));
check('A USDm stays its own figure (#homeBalance)', /^25(\.00)?$/.test(String(usdmLine).trim()), usdmLine);

// B — the Bitcoin row, then its Send form's spendable line in BTC and dollars
const row = await page.evaluate(() => [document.getElementById('btcHoldingAmt').textContent, document.getElementById('btcHoldingUsd').textContent]);
check('B the Bitcoin held shows its amount and dollars', /0\.0125 BTC/.test(row[0]) && /\$1,250/.test(row[1]), row);
await page.click('#btnBtcSend');
const avail = await page.waitForFunction(() => { const a = document.querySelector('#btcHoldingPanel .amt-avail'); return a && /Spendable/.test(a.textContent) ? a.textContent : null; }, null, { timeout: 5000 }).then((h) => h.jsonValue()).catch(() => null);
check('B Send says what is spendable in BTC and in dollars', avail && /0\.0125 BTC/.test(avail) && /\$1,250\.00/.test(avail), avail);

// C — Max fills what the send door admits, and names the fee in dollars
const max = await page.$('#btcHoldingPanel .amt-max');
if (max) await max.click();
const filled = await page.waitForFunction(() => { const v = (document.getElementById('btcSendAmt') || {}).value; return v ? v : null; }, null, { timeout: 5000 }).then((h) => h.jsonValue()).catch(() => null);
const maxLine = await page.evaluate(() => (document.querySelector('#btcHoldingPanel .amt-avail') || {}).textContent || '');
check('C Max fills the most the send admits', filled === '0.0124', filled);
check('C Max names its dollars and its fee', /Max/.test(maxLine) && /\$1,240\.00/.test(maxLine) && /\$0\.84/.test(maxLine), maxLine);

// D — enter dollars: $50 at $100,000 a coin is 0.0005 BTC in the box the form reads
const flip = await page.$('#btcHoldingPanel .amt-flip');
if (flip) await flip.click();
const usdBox = await page.$('#btcHoldingPanel .amt-usd');
if (usdBox) await usdBox.fill('50');
const fromUsd = await page.evaluate(() => (document.getElementById('btcSendAmt') || {}).value);
check('D $50 typed sends 0.0005 BTC', fromUsd === '0.0005', fromUsd);
for (const [dollars, expected] of [['0.21','0.0000021'], ['0.209999999999999999','0.00000209'], ['2.1e-1','0.0000021']]) {
  await usdBox.fill(dollars);
  const value = await page.inputValue('#btcSendAmt');
  check('D exact whole satoshis for $' + dollars, value === expected, value);
}

// E — the Send page's Max is USDm's sendable max, never the raw balance
await page.evaluate(() => switchView('send'));
const usdmMax = await page.$('#sendAmountField .amt-max');
if (usdmMax) await usdmMax.click();
const sendAmt = await page.waitForFunction(() => { const v = (document.getElementById('sendAmount') || {}).value; return v ? v : null; }, null, { timeout: 5000 }).then((h) => h.jsonValue()).catch(() => null);
check('E Max on the Send page fills 24.997 USDm (25 less three $0.001 fees)', sendAmt === '24.997', sendAmt);
const cashLine = await page.textContent('#sendAmountField .amt-avail');
check('E USDm Max prices three inputs', cashLine.includes('$0.003 in USDm for 3 notes'), cashLine);

// F — ANY-AMOUNT: SAT's Max is everything held across its notes (130), never only the largest note (90)
await page.evaluate(() => loadSatStatus().then(() => renderBalance()));
await page.waitForFunction(() => [...document.getElementById('sendAsset').options].some((o) => o.value.startsWith('tag:')), null, { timeout: 5000 }).catch(() => null);
await page.selectOption('#sendAsset', 'SAT');
const satMax = await page.$('#sendAmountField .amt-max');
if (satMax) await satMax.click();
const satAmt = await page.waitForFunction(() => { const v = (document.getElementById('sendAmount') || {}).value; return v ? v : null; }, null, { timeout: 5000 }).then((h) => h.jsonValue()).catch(() => null);
check('F SAT Max sends all 130 SAT held, across its notes', satAmt === '130', satAmt);
const maxInfo = async () => {
  await page.waitForFunction(() => !document.querySelector('#sendAmountField .amt-max').disabled);
  return page.textContent('#sendAmountField .amt-avail');
};
const satInfo = await maxInfo();
check('F SAT Max shows the fee for both inputs', satInfo.includes('$0.004') && /2 notes/.test(satInfo), satInfo);
// G — the Send picker offers every asset held: the token is there by name, and picking it reads its own holding
const opts = await page.evaluate(() => [...document.getElementById('sendAsset').options].map((o) => o.value + '=' + o.textContent));
check('G the Send picker lists the held token', opts.some((o) => o.startsWith('tag:' + '544f4b')), opts);
await page.selectOption('#sendAsset', 'tag:' + TOKEN_TAG).catch(() => {});
const tokAvail = await page.waitForFunction(() => { const a = document.querySelector('#sendAmountField .amt-avail'); return a && /Spendable/.test(a.textContent) ? a.textContent : null; }, null, { timeout: 5000 }).then((h) => h.jsonValue()).catch(() => null);
check('G the token\'s own holding shows as spendable', tokAvail && /\b7\b/.test(tokAvail), tokAvail);
for (feeFault of ['missing','wrong','']) {
  await page.fill('#sendAmount','0.5');
  await page.click('#sendAmountField .amt-max');
  const line = await maxInfo(), value = await page.inputValue('#sendAmount');
  check('G token Max ' + (feeFault ? 'refuses a ' + feeFault + ' fee quote' : 'shows its quoted network fee'),
    feeFault ? value === '0.5' && /fee/i.test(line) && !/no network fee/i.test(line)
      : value === '7' && line.includes('$0.002') && /1 note\b/.test(line), [value, line]);
}
check('Max and conversions never submit a payment', submitted.length === 0, submitted.length);

// Exercise the shipped form and its real confirmation. Only the local wallet boundary is synthetic.
async function submit(asset, value, changeRecipient = false) {
  await page.selectOption('#sendAsset', asset);
  await page.fill('#sendTo', 'synthetic-local-recipient');
  await page.fill('#sendAmount', value);
  const prior = submitted.length;
  await page.click('#btnSend');
  await page.waitForFunction(() => !!document.querySelector('[data-confirm="yes"]') || !document.querySelector('#btnSend').dataset.busy);
  const dialog = await page.$('[data-confirm="yes"]');
  const review = dialog ? await page.textContent('[role="dialog"]') : '';
  if (dialog) {
    if (changeRecipient === 'directory') {
      directoryReady = true;
      await page.evaluate(async tag => {
        await chainAssetRecord(tag);
        syncSendAssets(await walletCore('wallet_balance'));
      }, TOKEN_TAG);
    } else if (changeRecipient) await page.evaluate(() => {
      const field = document.querySelector('#sendTo');
      field.value = 'other-local-recipient';
      field.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await dialog.click();
  }
  await page.waitForFunction(() => !document.querySelector('#btnSend').dataset.busy);
  return { reviewed: !!dialog, review, fees: approvals.slice(prior), calls: submitted.slice(prior), status: await page.textContent('#sendStatus') };
}
for (const [asset, cmd] of [['tag:' + TOKEN_TAG, 'wallet_send_asset'], ['SAT', 'wallet_send_sat']]) {
  assetMode = 'large';
  const big = await submit(asset,'90071992.54500011');
  const shown = await page.evaluate(()=>new Intl.NumberFormat(undefined,{maximumFractionDigits:8}).format('90071992.54500011'));
  check(cmd+' review and publication preserve the same last atomic unit',
    big.reviewed && big.review.split(shown).length === 3 && big.status.includes(shown) &&
    big.calls.length === 1 && big.calls[0][1] === 9007199254500011,big);
  assetMode = '';
  const tooSmall = await submit(asset, '0.000000009');
  check(cmd + ' rejects fractional atomic units before review', !tooSmall.reviewed && !tooSmall.calls.length, tooSmall);
  const stale = await submit(asset, '1.01', true);
  check(cmd + ' requires the same reviewed recipient', stale.reviewed && !stale.calls.length, stale);
  const ok = await submit(asset, '0.00000001');
  check(cmd + ' submits one atomic unit once and reports pending finality',
    ok.reviewed && JSON.stringify(ok.calls) === JSON.stringify([[cmd, 1]]) && /pending finality/i.test(ok.status), ok);
  check(cmd+' clears the submitted draft', !(await page.inputValue('#sendAmount')) && !(await page.inputValue('#sendTo')), 'submitted');
  const six=await submit(asset,'6');
  check(cmd+' displays the full six-note maximum fee',six.review.includes('$0.012') && six.fees[0]===1200000,six.review);
  for(assetMode of ['reserved','degraded']){
    await page.evaluate(()=>renderUsdBalance());
    const line=await page.textContent('#sendAmountField .amt-avail');
    check(cmd+' spendable '+assetMode,assetMode==='reserved'?line.includes('Spendable 0.00000001 '):!line.includes('Spendable '),line);
    const blocked=await submit(asset,'1');
    check(cmd+' refuses an unavailable amount '+assetMode,!blocked.reviewed && !blocked.calls.length,blocked.status);
  }
  for(assetMode of ['lost','partial']){
    const uncertain=await submit(asset,'1');
    check(cmd+' uncertain '+assetMode,uncertain.reviewed && uncertain.calls.length===1 &&
      /do not (repeat|resend)/i.test(uncertain.status) && !/failed:|nothing was sent/i.test(uncertain.status) &&
      !(await page.inputValue('#sendAmount')) && !(await page.inputValue('#sendTo')),uncertain.status);
  }
  assetMode='';
  wrongAmount = true;
  const mismatch = await submit(asset, '1.00000001');
  wrongAmount = false;
  check(cmd + ' distinguishes an inconsistent amount from publication',
    mismatch.calls.length === 1 && /check.*before/i.test(mismatch.status) && !/✓/.test(mismatch.status), mismatch);
  const split = await submit(asset, '5.5');
  check(cmd + ' prices and binds both inputs before submission',
    split.review.includes('$0.004') && split.fees.length === 1 && split.fees[0] === 400000 && /from 2 notes/.test(split.status), split.status);
  for (feeFault of ['missing', 'wrong']) {
    const invalid = await submit(asset, '1');
    check(cmd + ' stops before approval for a ' + feeFault + ' fee quote',
      !invalid.reviewed && !invalid.calls.length && /fee/i.test(invalid.status), invalid.status);
  }
  feeFault = '';
}
const late = await submit('tag:' + TOKEN_TAG, '1', 'directory');
check('directory metadata arriving during review invalidates the old amount', late.reviewed && !late.calls.length, late.status);
const identity = await page.evaluate(() => {
  const sel = document.getElementById('sendAsset'), f = document.getElementById('sendAmountField');
  return [sel.value, sel.selectedOptions[0].dataset.symbol, f.dataset.ticker, f.querySelector('.amt-coin').readOnly];
});
check('late asset details update the selected tag, symbol and amount units',
  JSON.stringify(identity) === JSON.stringify(['tag:' + TOKEN_TAG, 'CARD', 'CARD', true]), identity);
check('the page threw nothing', errors.length === 0, errors.slice(0, 3));
// PIN_SHOTS=<dir>: the home screen and the Bitcoin Send form after Max, at a desktop and a phone width, for a person to look at
if (process.env.PIN_SHOTS) {
  for (const [w, h, tag] of [[1280, 900, 'desktop'], [375, 812, 'phone']]) {
    await page.setViewportSize({ width: w, height: h });
    await page.evaluate(() => { switchView('wallet'); window.scrollTo(0, 0); document.querySelectorAll('main, .main, .content, .views').forEach((e) => { e.scrollTop = 0; }); });
    await page.waitForTimeout(400);
    await page.screenshot({ path: path.join(process.env.PIN_SHOTS, 'home-' + tag + '.png'), fullPage: false });
    const form = await page.$('#btcHoldingPanel');
    if (form) { await form.scrollIntoViewIfNeeded(); await page.waitForTimeout(200); await page.screenshot({ path: path.join(process.env.PIN_SHOTS, 'btcsend-' + tag + '.png') }); }
    await page.evaluate(() => switchView('send'));
    await page.waitForTimeout(300);
    const box = await page.$('#sendAmountField');
    if (box) { await box.scrollIntoViewIfNeeded(); await page.waitForTimeout(200); }
    await page.screenshot({ path: path.join(process.env.PIN_SHOTS, 'send-' + tag + '.png') });
  }
}
await browser.close();
const bad = results.filter((r) => !r.ok);
console.log(bad.length ? `RED: ${bad.length} of ${results.length} failed` : `GREEN: all ${results.length} passed`);
process.exit(bad.length ? 1 : 0);
