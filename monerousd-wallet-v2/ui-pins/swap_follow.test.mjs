// Browser regression with local replies. No node, keys or payments.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(process.argv[2] || path.join(here, '..', 'dist'));
const origin = 'http://tauri.localhost';
const browser = await createRequire(import.meta.url)(process.env.UI_PIN_PLAYWRIGHT).chromium.launch({ headless: true });
try {
  const page = await browser.newPage();
  await page.route('**/*', route => {
    const u = new URL(route.request().url());
    const file = path.resolve(dist, u.pathname === '/' ? 'index.html' : '.' + u.pathname);
    if (u.origin !== origin || !file.startsWith(dist + path.sep) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ path: file });
  });
  await page.addInitScript(() => {
    window.__TAURI__ = {core:{invoke:async () => { throw new Error('offline'); }},event:{listen:async () => () => {}}};
  });
  await page.goto(origin + '/');
  const errors = await page.evaluate(async () => {
    const failed = [];
    const check = (condition, why) => { if (!condition) failed.push(why); };
    const rows = document.getElementById('buyRows');
    const history = document.getElementById('swapHistory');
    const saved = id => ({swap_id:id, status:'minted', asset:'BTC', pay_usd:20.00400002, usdm_out:10.00200001, mint_height:200});
    const paid = id => ({...saved(id), credit_final:true, credit_atomic:'1000200001'});
    state.view = 'buy';
    state.buyMode = 'buy';
    const ticks = new Map();
    const schedule = window.setTimeout, cancel = window.clearTimeout;
    let seq = -1;
    window.setTimeout = (fn, ms, ...args) => {
      if (ms !== 2500) return schedule(fn, ms, ...args);
      ticks.set(--seq, fn);
      return seq;
    };
    window.clearTimeout = handle => { if (!ticks.delete(handle)) cancel(handle); };
    const tick = () => {
      const [id, fn] = [...ticks].at(-1);
      ticks.delete(id);
      return fn();
    };
    const defer = () => {
      let resolve;
      const promise = new Promise(finish => { resolve = finish; });
      return {promise, resolve};
    };
    const wait = () => new Promise(resolve => schedule(resolve, 0));
    let list = {swaps:[saved('first'),saved('second'),{...saved('exit'),status:'redeemed'}]};
    const statuses = [];
    let mint = {};
    window.__TAURI__.core.invoke = async (cmd, args) => {
      if (cmd === 'wallet_swap_history') return list;
      if (cmd === 'wallet_try_mint') return mint;
      if (cmd === 'wallet_swap_status') {
        const answer = defer();
        statuses.push({ id:args.swapId, answer });
        return answer.promise;
      }
      throw new Error('offline');
    };
    await renderSwapHistory();
    check(!history.querySelector('.swap-hist-status.ok'), 'a saved stage alone displayed success');
    check(history.textContent.includes('10.00200001 USDm'), 'history rounded the credited amount');
    check(/payout unverified/i.test(history.textContent), 'history treated a burn as a payout');
    const [one,two] = history.querySelectorAll('.swap-hist-row');
    one.click();
    two.click();
    await wait();
    statuses[1].answer.resolve(paid('second'));
    await wait();
    statuses[0].answer.resolve(paid('first'));
    await wait();
    check(rows.textContent.includes('second') && !rows.textContent.includes('first'), 'late first selection replaced second');
    stopSwapPoll();
    ticks.clear();
    state.activeSwap = 'second';
    startSwapPoll('second');
    const pending = tick();
    await wait();
    statuses.at(-1).answer.resolve(paid('wrong-order'));
    await pending;
    check(!rows.textContent.includes('wrong-order'), 'mismatched receipt was shown');
    check(ticks.size === 1, 'missing receipt stopped tracking the selected order');
    stopSwapPoll();
    ticks.clear();
    const hold = defer();
    mint = hold.promise;
    state.activeSwap = 'old';
    startSwapPoll('old');
    const old = tick();
    const before = statuses.length;
    mint = {};
    state.activeSwap = 'new';
    startSwapPoll('new');
    hold.resolve({minted:false,pending_sats:7});
    await wait();
    check(statuses.length === before, 'stale deposit launched another status lookup');
    if (statuses.length > before) statuses.at(-1).answer.resolve(paid('old'));
    await old;
    check(ticks.size === 1 && !rows.textContent.includes('old') && _liveSwapStage === 0,
      'the replaced poll changed the new order or cancelled its timer');
    stopSwapPoll();
    ticks.clear();
    state.activeSwap = 'new';
    startSwapPoll('new');
    const reading = tick();
    await wait();
    const late = defer();
    list = late.promise;
    const historyRead = renderSwapHistory();
    resetWalletSessionState();
    statuses.at(-1).answer.resolve(paid('new'));
    late.resolve({swaps:[saved('prior-wallet')]});
    await Promise.all([reading,historyRead]);
    check(!rows.querySelector('.swap-idbar') && !history.querySelector('.swap-hist-row') && !ticks.size,
      'the previous wallet restored its card, history or timer');
    const submitted = [];
    window.__TAURI__.core.invoke = async (cmd, args) => {
      if (cmd === 'wallet_cash_out_quote') return {
        redeem_swap_id:args.redeemSwapId, review_id:'a'.repeat(64), app_fee_atomic:'1000200',
        asset:'BTC', fast:args.fast, usdm_requested:10.00200001, price:40000, scale:1, parts_total:1,
        bitcoin_fee_sats:100, bitcoin_fee_known:true, network_fee_usdm:0.002, remainder_usdm:0.00000001,
        pieces:[{burn_atomic:1000000000, piece_atomic:25000, payout_to:args.payoutTo}]
      };
      if (cmd === 'wallet_redeem_swap') submitted.push(args);
      throw new Error('offline');
    };
    for (const change of ['destination', 'wallet', 'order', 'unchanged']) {
      state.activeSwap = 'review';
      const q = paid('review');
      renderSwapCard(q);
      const field = rows.querySelector('#redeemTo');
      field.value = 'local-test-recipient';
      const request = doRedeemSwap(q);
      await wait();
      const dialog = document.querySelector('[role=dialog]');
      check(dialog?.textContent.includes('10.00200001 USDm'), 'rounded redemption review');
      check(dialog?.textContent.includes('10 USDm') && dialog.textContent.includes('0.00000001 USDm') &&
        dialog.textContent.includes('0.000249 BTC') && dialog.textContent.includes('$0.002'), 'unreconciled redeem costs');
      if (change === 'destination') field.value = 'another-local-recipient';
      if (change === 'wallet') resetWalletSessionState();
      if (change === 'order') state.activeSwap = 'another';
      dialog?.querySelector('[data-confirm=yes]').click();
      await request;
      check(submitted.length === (change === 'unchanged' ? 1 : 0), 'redeem command after ' + change);
      if (change === 'unchanged') check(submitted[0]?.reviewId === 'a'.repeat(64) &&
        submitted[0].swapId === 'review', 'approval omitted the terms of this order');
      submitted.length = 0;
    }
    const onward = {...paid('review'),then_pay:{asset:'XMR',status:'sent'}};
    renderSwapCard(onward);
    check(!rows.querySelector('#btnRedeemSwap') && !rows.textContent.includes('✓ Swapped') &&
      rows.textContent.includes('Payout unverified'), 'a second-leg request cannot prove settlement or release another redeem');
    renderSwapCard({...onward,then_pay:{asset:'XMR',status:'pending'}});
    check(rows.textContent.includes('Waiting for this swap') && !rows.querySelector('#btnRedeemSwap'),
      'pending automatic payout must wait for its own credit');
    renderSwapCard({...onward,then_pay:{asset:'XMR',status:'recorded'}});
    check(rows.textContent.includes('Cash-out plan recorded') && rows.textContent.includes('Payout unverified') &&
      !rows.querySelector('#btnRedeemSwap') && !rows.textContent.includes('✓ Swapped'), 'recorded plan is not a payout');
    renderSwapCard(paid('review'));
    rows.querySelector('#redeemTo').value = 'local-test-recipient';
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const q = await invoke(cmd, args);
      if (cmd === 'wallet_cash_out_quote') q.pieces[0].payout_to = 'different';
      return q;
    };
    const wrong = doRedeemSwap(paid('review'));
    await wait();
    check(!document.querySelector('[role=dialog]'), 'wrong payout destination reached approval');
    document.querySelector('[data-confirm=no]')?.click();
    await wrong;
    check(!submitted.length, 'mismatched plan was submitted');
    for (const patch of [{review_id:null},{review_id:'invalid'},{redeem_swap_id:'other'}]) {
      window.__TAURI__.core.invoke = async (cmd, args) => ({...await invoke(cmd,args),...patch});
      const pendingReview = doRedeemSwap(paid('review'));
      await wait();
      check(!document.querySelector('[role=dialog]'), 'missing or unbound quote reached review');
      document.querySelector('[data-confirm=no]')?.click();
      await pendingReview;
    }
    for (const match of [false,true]) {
      window.__TAURI__.core.invoke = async (cmd, args) => {
        if (cmd !== 'wallet_redeem_swap') return invoke(cmd,args);
        return {ok:true, redeeming:true, redeem_to:args.redeemTo, redeem_swap_id:args.swapId,
          review_id:match ? args.reviewId : 'b'.repeat(64), usdm_set_aside:10.00200001,
          plan:{asset:'BTC',usdm_requested:10.00200001}};
      };
      rows.replaceChildren();
      renderSwapCard(paid('review'));
      rows.querySelector('#redeemTo').value = 'local-test-recipient';
      const req = doRedeemSwap(paid('review'));
      await wait();
      document.querySelector('[data-confirm=yes]')?.click();
      await req;
      check(rows.textContent.includes(match ? 'Redeeming' : 'Redemption unverified'), 'wrong confirmation for recorded review');
      stopSwapPoll();
    }
    return failed;
  });
  assert.deepEqual(errors, []);
  console.log('Buy keeps late history, deposit and status replies out of the selected order and wallet.');
} finally {
  await browser.close();
}
