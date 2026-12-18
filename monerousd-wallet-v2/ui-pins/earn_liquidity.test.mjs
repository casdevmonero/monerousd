// ⭐ EARN LIQUIDITY PIN (lane speed5-tests, 2026-12-10; user: "Users should be able to deposit liquidity straight from the earn page in
// the wallet. That wallet shouldnt be just for staking it should be for adding liquidity. And the adding liquidity front end should look
// high quality like the rest of the wallet with moving designs"). The shipped page (dist/, served as the harness serves it, in the
// harness's own headless Chromium) is opened on its Earn view with a wallet core that answers the Earn reads with fixed figures:
//   1. the liquidity card leads the Earn view, the stake heading follows it, and every id the UI driver uses is on the page;
//   2. the hero names the chosen pool, shows its price and THIS wallet's own position, and a tap on another pool's tile moves it there;
//   3. on a phone the Earn tabs start with Liquidity;
//   4. ONE ID, ONE BOX: opening Governance leaves the Earn page's deposit status (#earnRows) as it was, and writes its validator set
//      into its own box (#govNetRows). RED on the page before 2026-12-10: Governance read `earnRows`, which the Earn page carried first,
//      and wrote "Reading the validator set…" over a deposit's status.
// Run: node ui-pins/earn_liquidity.test.mjs [dist]   (exit 0 = all hold, 1 = one does not, 2 = no test)
// Env: UI_PIN_PLAYWRIGHT (a playwright-core dir), else the nearest monerousd-ide/node_modules/playwright-core above this file.
import { createRequire } from 'node:module';
import { installDialogObserver } from './dialogs.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const DIST = path.resolve(process.argv[2] || path.join(here, '..', 'dist'));
const require = createRequire(import.meta.url);
function playwrightCore() {
  if (process.env.UI_PIN_PLAYWRIGHT) return process.env.UI_PIN_PLAYWRIGHT;
  for (let d = here; d !== path.dirname(d); d = path.dirname(d)) {
    const c = path.join(d, 'monerousd-ide/node_modules/playwright-core');
    if (fs.existsSync(c)) return c;
  }
  throw new Error('playwright-core not found: set UI_PIN_PLAYWRIGHT');
}
const { chromium } = require(playwrightCore());

// the ids `driver.mjs` reads on the Earn page (its live_coin_swaps flow): the redesign keeps every one
const DRIVER_IDS = ['earnCoinSeg', 'earnSideSeg', 'earnAmount', 'earnWholeNotes', 'btnEarnGo', 'earnRows', 'earnPositionRows', 'earnHeld', 'earnReceive'];

const ORIGIN = 'http://tauri.localhost';
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png',
  '.json': 'application/json', '.woff2': 'font/woff2', '.ico': 'image/x-icon' };
const fails = [];
const check = (ok, what) => { console.log((ok ? 'ok   ' : 'FAIL ') + what); if (!ok) fails.push(what); };
const browser = await chromium.launch({ headless: true });
let code = 1;
try {
  const open = async (viewport) => {
    const ctx = await browser.newContext({ viewport });
    await ctx.addInitScript(installDialogObserver);
    await ctx.route('**/*', async (route) => {
      const u = new URL(route.request().url());
      if (u.origin !== ORIGIN) return route.abort();
      const file = path.join(DIST, path.normalize(decodeURIComponent(u.pathname === '/' ? '/index.html' : u.pathname)));
      if (!file.startsWith(DIST + path.sep)) return route.abort();
      try { return route.fulfill({ status: 200, body: fs.readFileSync(file), contentType: MIME[path.extname(file)] || 'application/octet-stream' }); }
      catch (_) { return route.fulfill({ status: 404, body: '' }); }
    });
    // a wallet core that answers the Earn page's reads; anything else is refused at once, as a core with no node behind it does
    await ctx.addInitScript(() => {
      window.__TAURI__ = { core: { invoke: async (cmd, a) => {
        if (cmd === 'wallet_defi_book') return (a && a.coin) === 'BTC' ? { price_coin_per_sat: 0.0000062, earn_every: 8 } : { price_coin_per_sat: 0, earn_every: 8 };
        if (cmd === 'wallet_earn_positions') return { positions: [{ index:0, coin:'BTC', coin_decimals:8, status:'open',
          withdraw_sat:74.2385, withdraw_coin:0.00074624, income_sat:0.41, deposited_sat:149,
          withdraw_sat_atomic:'7423850000', withdraw_coin_atomic:'74624', income_sat_atomic:'41000000', deposited_sat_atomic:'14900000000' }] };
        if (cmd === 'wallet_defi_progress') return { orders: [] };
        throw new Error('no node behind this core: ' + cmd);
      } }, event: { listen: () => Promise.resolve(() => {}) } };
    });
    const page = await ctx.newPage();
    await page.goto(ORIGIN + '/');
    await page.waitForSelector('#lpCard, #earnCoinSeg', { state: 'attached', timeout: 15000 });
    await page.evaluate(() => { showScreen('screen-home'); switchView('earn'); });
    await page.waitForTimeout(1500); // the view's fade and the Earn reads
    return { ctx, page };
  };

  const { ctx, page } = await open({ width: 1280, height: 900 });
  const layout = await page.evaluate((ids) => {
    const view = document.querySelector('.view[data-view="earn"]');
    const kids = [...view.children].map((e) => e.id || e.className);
    return { kids, missing: ids.filter((i) => !document.getElementById(i)), earnRowsCount: document.querySelectorAll('#earnRows').length };
  }, DRIVER_IDS);
  if (!layout.kids.length) { console.log('NO TEST: the Earn view has no children'); code = 2; }
  else {
    const lp = layout.kids.indexOf('lpCard'), sh = layout.kids.indexOf('stakeHead'), st = layout.kids.indexOf('stakeCard');
    check(lp >= 0 && lp === layout.kids.findIndex((k) => /card/.test(k) || k === 'lpCard'), 'the liquidity card is the Earn view\'s first card (' + layout.kids.join(' | ') + ')');
    check(sh > lp && st > sh, 'the stake heading and the stake card follow the liquidity card');
    check(layout.missing.length === 0, 'every id the UI driver reads on the Earn page is on it' + (layout.missing.length ? ' (missing: ' + layout.missing.join(', ') + ')' : ''));
    check(layout.earnRowsCount === 1, 'one element carries the id earnRows (found ' + layout.earnRowsCount + ')');

    const txt = (id) => `(document.getElementById('${id}') || {}).textContent || ''`;
    const heroRead = new Function(`return { pair: ${txt('lpHeroPair')}, price: ${txt('lpHeroPrice')}, mine: ${txt('lpHeroMine')}, fees: ${txt('lpHeroFees')},
      logo: (document.getElementById('lpHeroCoin') || { getAttribute: () => '' }).getAttribute('src') || '',
      active: ((document.querySelector('#earnCoinSeg .seg-btn.active') || {}).dataset || {}).coin };`);
    const hero = await page.evaluate(heroRead);
    check(/Bitcoin/.test(hero.pair) && /BTC\.svg$/.test(hero.logo), 'the hero names the chosen pool, Bitcoin (' + hero.pair + ')');
    check(/0\.0000062/.test(hero.price), 'the hero shows the pool\'s price (' + hero.price + ')');
    check(/74\.2385/.test(hero.mine) && /0\.41/.test(hero.fees), 'the hero shows this wallet\'s own liquidity and fees (' + hero.mine + ' · ' + hero.fees + ')');
    await page.click('#earnCoinSeg [data-coin="XMR"]');
    await page.waitForTimeout(400);
    const moved = await page.evaluate(heroRead);
    check(moved.active === 'XMR' && /Monero/.test(moved.pair) && /XMR\.svg$/.test(moved.logo), 'a tap on the Monero tile moves the hero to the SAT / Monero pool (' + moved.pair + ')');
    check(moved.mine === 'None yet', 'the Monero pool shows no position for this wallet (' + moved.mine + ')');

    // 4. ONE ID, ONE BOX
    const gov = await page.evaluate(async () => {
      const box = document.getElementById('earnRows');
      box.innerHTML = '<div id="pinDepositStatus">a deposit is on its way</div>';
      await loadGovernance();
      return { earnKept: !!document.getElementById('pinDepositStatus'), govText: (document.getElementById('govNetRows') || {}).textContent || '' };
    });
    check(gov.earnKept, 'opening Governance leaves the Earn page\'s deposit status as it was');
    check(/validator|could not|node/i.test(gov.govText), 'Governance writes its validator set into its own box (' + gov.govText.slice(0, 60) + ')');

    // Exercise the real buttons and confirmation dialogs. The core records calls without moving funds.
    await page.evaluate(() => {
      const original = window.__TAURI__.core.invoke;
      window.probe = { notes: 2, calls: [], reviews: [], price: null };
      window.__TAURI__.core.invoke = async (cmd, a) => {
        const p = window.probe;
        if (cmd === 'wallet_defi_book') return { open:true, coin:a.coin, coin_decimals:9,
          coin_held:p.notes, coin_held_atomic:String(BigInt(p.notes)*10n**9n), sat_held:3, sat_held_atomic:'300000000', price_coin_per_sat:0.5 };
        if (cmd === 'wallet_balance') return { usdm: 1 };
        if (cmd === 'wallet_asset_price') return { usd: p.price };
        if (cmd === 'wallet_eth_holding') return { spendable_eth: p.balance ?? 2 };
        if (cmd === 'wallet_coin_earn_quote') return p.noQuote ? null : { coin: a.coin, deposit: p.deposit ?? 1, kept: 0.001, fee: 0.002, fee_usd: null, deposit_usd: null, pieces_n: p.count ?? 1, pieces: p.pieces ?? [1],
          piece_fee_atomic: '2000000000000000', piece_fee_is_max: a.coin === 'ETH' };
        if (cmd === 'wallet_earn_quote_coin' || cmd === 'wallet_earn_quote') {
          const sell = cmd === 'wallet_earn_quote';
          const [whole,fraction='']=String(sell?a.sat:a.amount).split('.');
          const units=BigInt(whole+fraction.padEnd(sell?8:9,'0'));
          p.quoted = Number(a.amount);
          p.request = a;
          return {coin:a.coin,coin_decimals:9,side:sell?'sat':'coin',
            deposit_atomic:String(units),sold_atomic:String(units/2n),acquired_atomic:'1',
            refund_sat_atomic:sell?'1':'0',withdraw_sat_atomic:'99999998',withdraw_coin_atomic:'1',
            price_coin_per_sat:0.5,sold_coin:Number(a.amount)/2,sold_for_sat:1e-8,sold_sat:0.5,
            sold_for_coin:1e-9,withdraw_sat:0.99999998,withdraw_coin:1e-9,...p.override};
        }
        if (['wallet_earn_deposit', 'wallet_earn_deposit_coin', 'wallet_coin_earn'].includes(cmd)) {
          p.calls.push(cmd);
          p.reviews.push(window.__uiPinTakeReview(cmd, a));
          p.submitted=a;
          if (p.failCoin && cmd !== 'wallet_earn_deposit') throw new Error('Coin submission interrupted');
          if (cmd === 'wallet_coin_earn') return { verdict: 'PUBLISHED', coin: a.coin, kept: 0.001, pieces: p.receipts };
          if (p.response) return p.response;
          const sell=cmd==='wallet_earn_deposit';
          const [whole,frac='']=String(sell?a.sat:a.amount).split('.');
          return { placed:false, preparing:true, waiting:'deposit_batch', coin:a.coin, side:sell?'sat':'coin',
            amount_atomic:String(BigInt(whole+frac.padEnd(sell?8:9,'0'))), earn_id:'earn-'+(sell?'ab':'cd').repeat(16) };
        }
        return original(cmd, a);
      };
    });
    await page.click('#earnCoinSeg [data-coin="ETH"]');
    await page.click('#earnSideSeg [data-side="coin"]');
    await page.fill('#earnCoinAmount', '1.001');
    const dialog = page.locator('.confirm-dialog').first();
    const answer = async (yes) => dialog.locator('[data-confirm="' + (yes ? 'yes' : 'no') + '"]').click({ timeout: 4000 });
    const ask = async () => {
      await page.click('#btnEarnGo', { timeout: 4000 });
      return dialog.innerText({ timeout: 4000 });
    };
    const notes = await ask();
    check(!/network fees|from your own Ether/.test(notes) && /from this wallet/.test(notes), 'a note deposit shows the source the wallet will use');
    check(!/\$0\.00/.test(notes) && /No dollar price available/.test(notes), 'a missing price is never shown as a zero-dollar deposit');
    await answer(true);
    check((await page.evaluate(() => probe.calls.join())) === 'wallet_earn_deposit_coin', 'the confirmed note deposit uses only the note command');
    const complete = () => page.waitForFunction(() => !document.getElementById('btnEarnGo').disabled, null, {timeout:2500});
    await page.fill('#earnCoinAmount','1.000000001');
    const tiny = await ask();
    await answer(true); await complete();
    check(tiny.includes('1.000000001 ETH from this wallet') && tiny.includes('0.00000001 SAT') &&
      tiny.includes('0.99999998 SAT + 0.000000001 ETH') &&
      await page.evaluate(()=>probe.request.amount==='1.000000001' && probe.submitted.amount===probe.request.amount),
      'one extra gwei survives the on-chain quote, review and deposit');
    await page.click('#earnSideSeg [data-side="sat"]');
    await page.evaluate(()=>{probe.price=2;});
    await page.fill('#earnAmount','1.00000001');
    const odd = await ask();
    await answer(true); await complete();
    check(odd.includes('1.00000001 SAT from this wallet') && odd.includes('0.00000001 SAT returned') &&
      odd.includes('0.000000001 ETH') && odd.includes('$0.001') &&
      await page.evaluate(()=>probe.request.sat==='1.00000001' && probe.submitted.sat===probe.request.sat),
      'odd SAT deposit discloses the returned unit, estimated cost and the exact amount submitted');
    const invalidTerms = await page.evaluate(async()=>{
      const input=document.getElementById('earnAmount');
      const rejected=[];
      for(const [text,override] of [['0.000000001',{}],['1.00000001',{sold_atomic:'50000001'}],
          ['1.00000001',{coin:'OTHER'}],['1.00000001',{refund_sat_atomic:'100000001'}],
          ['1.00000001',{withdraw_coin_atomic:null}],['1.00000001',{deposit_atomic:'100000000'}]]){
        probe.calls=[];probe.override=override;input.value=text;
        await doEarnGo();
        rejected.push(!probe.calls.length && !document.querySelector('.confirm-dialog'));
      }
      delete probe.override;
      return rejected;
    });
    check(invalidTerms.every(Boolean),'fractional base units and inconsistent deposit terms never reach approval');
    await ask();
    await page.evaluate(()=>{document.getElementById('earnAmount').value='2';});
    await answer(true);await complete();
    check(await page.evaluate(()=>!probe.calls.length),'a changed deposit needs a new review');
    const statuses = await page.evaluate(async()=>{
      const rows=[];
      const receipt={placed:true,coin:'ETH',side:'sat',amount_atomic:'200000000',earn_id:'earn-'+'ab'.repeat(16)};
      for(const change of [null,{amount_atomic:'200000001'},{coin:'BTC'},{side:'coin'},{earn_id:''},
          {waiting:'deposit_batch'},{placed:false},{placed:false,preparing:true,waiting:'unknown'},{}]){
        probe.response=change===null?{}:{...receipt,...change};
        probe.calls=[];
        const done=doEarnGo();
        await new Promise(resolve=>setTimeout(resolve,0));
        const button=document.querySelector('.confirm-dialog [data-confirm="yes"]');
        if(!button) throw Error('missing review');
        button.click();
        await done;
        rows.push(document.getElementById('earnRows').innerText);
      }
      delete probe.response;
      return rows;
    });
    check(statuses.slice(0,-1).every(s=>/uncertain/i.test(s) && /do not repeat/i.test(s) && !/deposit sent|appears below/i.test(s)),
      'missing or mismatched receipts stay uncertain and never show a sent deposit');
    check(/2 SAT/.test(statuses.at(-1)) && /confirmation pending/i.test(statuses.at(-1)),
      'a custody acknowledgement names the exact deposit and stays pending');
    await page.evaluate(()=>{probe.price=null;});
    await page.click('#earnSideSeg [data-side="coin"]');
    await page.fill('#earnCoinAmount','1.001');
    await page.evaluate(() => { probe.notes = 0; probe.calls = []; });
    const native = await ask();
    check(/0\.002 ETH/.test(native) && /0\.001 ETH/.test(native) && /1 ETH from your own/.test(native)
      && await page.evaluate(() => probe.quoted === 1), 'the native confirmation prices only the pieces sent and shows the actual fee and remainder');
    await answer(false);
    check(await page.evaluate(() => !probe.calls.length), 'cancelling does not submit a native deposit');
    const refused = await page.evaluate(async () => {
      const rejected = async () => {
        try { await earnFunding('ETH', await walletCore('wallet_defi_book',{coin:'ETH'}), '1.001'); return false; }
        catch (e) { return /deposit quote/.test(e.message); }
      };
      probe.noQuote = true;
      const absent = await rejected();
      probe.noQuote = false;
      probe.pieces = [0.9];
      const inconsistent = await rejected();
      probe.pieces = [0.5, 0.5];
      const wrongCount = await rejected();
      delete probe.pieces;
      return { absent, inconsistent, wrongCount };
    });
    check(refused.absent, 'a missing native quote cannot become a deposit with no fees');
    check(refused.inconsistent && refused.wrongCount, 'the number and sum of pieces must match the quoted deposit');
    const one = { piece: 0.5, txid: 'sim-tx', swap_id: 'sim-order' };
    const two = { piece: 0.5, txid: 'sim-tx-2', swap_id: 'sim-order-2' };
    for (const [reason, receipts] of [['missing', []], ['repeated transfer', [one, { ...two, txid: one.txid }]],
      ['repeated order', [one, { ...two, swap_id: one.swap_id }]], ['wrong amount', [one, { ...two, piece: 0.4 }]],
      ['complete', [one, two]]]) {
      await page.evaluate(rows => { probe.receipts = rows; probe.pieces = [0.5, 0.5]; probe.count = 2; }, receipts);
      await ask();
      await answer(true);
      await page.waitForFunction(() => !document.getElementById('btnEarnGo').disabled, null, { timeout: 4000 });
      const msg = await page.innerText('#earnRows');
      check(reason === 'complete' ? /submitted from your own key in 2 standard pieces/.test(msg) && /awaiting/i.test(msg)
        : /receipt/i.test(msg) && /do not repeat/i.test(msg) && !/Your position appears below/.test(msg),
        'the deposit message reflects the transfer receipts (' + reason + ')');
    }
    await page.evaluate(() => { probe.calls = []; delete probe.pieces; delete probe.count; });
    await page.evaluate(async () => { probe.deposit = 1.2; await doEarnGo(); });
    check(/does not match/.test(await page.innerText('#earnRows')) && await page.evaluate(() => !probe.calls.length),
      'an inconsistent piece total refuses the action before either side moves');
    await page.evaluate(async () => { probe.deposit = 1; probe.balance = 1.001; await doEarnGo(); });
    check(/network fees require/.test(await page.innerText('#earnRows')) && await page.evaluate(() => !probe.calls.length),
      'a balance insufficient for network fees stops before confirmation');
    await page.evaluate(() => { probe.balance = 2; probe.price = 100; probe.failCoin = true; });
    await page.click('#earnSideSeg [data-side="both"]');
    await page.fill('#earnAmount', '1');
    const sat = await ask();
    check(/\$50/.test(sat), 'a priced SAT deposit still shows its value');
    await page.evaluate(() => doEarnGo());
    check(await page.locator('.confirm-dialog').count() === 1, 'a repeat press during confirmation cannot open another order');
    await answer(true);
    await dialog.getByText('Half buys SAT', { exact: true }).waitFor({ timeout: 4000 });
    await answer(false);
    check(await page.evaluate(() => !probe.calls.length), 'cancelling the second confirmation submits neither deposit');
    check(await page.evaluate(() => !window.__uiPinTakeReview('wallet_earn_deposit', {coin:'ETH'})),
      'Cancel cannot supply either deposit approval');
    await ask();
    await answer(true);
    await dialog.getByText('Half buys SAT', { exact: true }).waitFor({ timeout: 4000 });
    await answer(true);
    await page.getByText(/Coin submission interrupted/).first().waitFor({ timeout: 4000 });
    await page.evaluate(() => renderEarnFlight({ orders: [{ kind: 'deposit', sell: true, paid: 1, coin: 'ETH', status: 'open' }] }));
    const after = await page.locator('.view[data-view="earn"]').innerText();
    check(/SAT deposit queued/.test(after) && /Coin submission interrupted/.test(after) && /do not repeat/i.test(after),
      'a second-leg error keeps the first receipt visible through a progress refresh and warns against repeating it');
    check(await page.evaluate(() => probe.calls.join() === 'wallet_earn_deposit,wallet_coin_earn'), 'each approved side submits once');
    check(await page.evaluate(() => {
      const [sat, coin] = probe.reviews.slice(-2);
      return /First, deposit SAT/.test(sat?.text) && /Then, deposit/.test(coin?.text) &&
        [sat,coin].every(r => r.warning.trim().length > 20 && /\$\s?\d/.test(r.text)) &&
        !window.__uiPinTakeReview('wallet_coin_earn', {coin:'ETH'});
    }), 'each deposit consumes its own dollar confirmation and warning once');
  }
  await ctx.close();

  // 3. the phone's Earn tabs
  const phone = await open({ width: 375, height: 812 });
  const tabs = await phone.page.evaluate(() => [...document.querySelectorAll('.view[data-view="earn"] .m-tabs button, .view[data-view="earn"] .m-tabs [role="tab"]')].map((b) => b.textContent.trim()));
  check(tabs[0] === 'Liquidity', 'on a phone the Earn tabs start with Liquidity (' + tabs.join(', ') + ')');
  await phone.ctx.close();
  if (code !== 2) code = fails.length ? 1 : 0;
  console.log(code === 0 ? 'PASS: the Earn page leads with liquidity and Governance keeps to its own box' : code === 2 ? '' : 'FAIL: ' + fails.length + ' check(s) did not hold');
} finally {
  await browser.close();
}
process.exit(code);
